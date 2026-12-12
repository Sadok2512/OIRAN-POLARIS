//! 0.9.14 (Analyzer 2.67.31, lot 6a, cœur OIRAN-POLARIS #14 7646818032) —
//! journal local (spool) de la sonde autonome `oiran-probe`, prêt pour le
//! transport du lot 7.
//!
//! - Append-only, en segments : `{racine}/{sonde}/{run}/seg-{seq:08}.jsonl`.
//!   Un segment s'écrit dans `….jsonl.part` ; à sa fermeture (taille atteinte
//!   ou `close`) il est synchronisé, renommé en `.jsonl`, et sa somme SHA-256
//!   écrite à côté (`.sha256`). Un segment fermé n'est plus jamais réécrit.
//! - Chaque ligne est écrite d'un bloc ; si l'écriture échoue en cours de
//!   ligne, le `.part` est tronqué à la dernière ligne complète.
//! - Curseur d'accusé `{racine}/{sonde}/ack.json` : `(run, seq, offset)` du
//!   dernier octet accusé par le central (lot 7), écrit atomiquement.
//! - `disk-safety` : avant d'ouvrir un segment et toutes les
//!   `GATE_EVERY_LINES` lignes, l'état du système de fichiers est évalué ;
//!   au-delà du seuil d'arrêt, l'écriture s'arrête proprement
//!   (`SPOOL_DISK_FULL`), le segment en cours est fermé tel quel.
//! - Aucun pcap n'est jamais écrit ici : seules des lignes d'events.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use event_schema::sha256_hex;

/// Évalue l'espace disque toutes les N lignes (et à chaque ouverture).
pub const GATE_EVERY_LINES: usize = 256;

/// Décide si l'écriture peut continuer sous `root` (disque).
pub type DiskGate = Box<dyn FnMut(&Path) -> Result<(), String> + Send>;

/// 0.9.15 (lot 6b) — seuil d'arrêt du disque du spool, réglable par
/// `OIRAN_PROBE_DISK_STOP_PERCENT` (1 à 99) ; sinon la politique par défaut de
/// `disk-safety`. Le même seuil sert à `--check` et à l'écriture.
pub const DISK_STOP_PERCENT_ENV: &str = "OIRAN_PROBE_DISK_STOP_PERCENT";

pub fn disk_policy() -> disk_safety::Policy {
    let mut policy = disk_safety::Policy::default();
    if let Some(percent) = std::env::var(DISK_STOP_PERCENT_ENV).ok().and_then(|text| text.trim().parse::<u8>().ok()).filter(|percent| (1..=99).contains(percent)) {
        policy.stop_percent = percent;
        policy.hard_limit_percent = percent;
        policy.warning_percent = policy.warning_percent.min(percent);
        policy.information_percent = policy.information_percent.min(percent);
    }
    policy
}

/// L'espace disque sous `root` permet-il d'écrire ? (`disk_safety::assess`).
pub fn disk_allows_writing(root: &Path) -> Result<(), String> {
    let decision = disk_safety::assess(disk_safety::measure_path(root), disk_policy());
    if decision.new_capture_allowed {
        Ok(())
    } else {
        Err(format!("SPOOL_DISK_FULL: {}", decision.reason))
    }
}

/// Barrière réelle : `disk_safety::assess` sur le système de fichiers du spool.
pub fn disk_safety_gate() -> DiskGate {
    Box::new(|root: &Path| disk_allows_writing(root))
}

/// Position dans le spool.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SpoolCursor {
    pub run: String,
    pub seq: u64,
    pub offset: u64,
}

pub struct ProbeSpool {
    probe_dir: PathBuf,
    run: String,
    seq: u64,
    max_segment_bytes: u64,
    current: Option<(File, u64, usize)>,
    gate: DiskGate,
    root: PathBuf,
    closed: Vec<PathBuf>,
}

impl ProbeSpool {
    /// Ouvre le spool de `probe_id` sous `root` pour le run `run`. Le premier
    /// segment prend le `seq` suivant le dernier segment existant du run.
    pub fn open(root: &Path, probe_id: &str, run: &str, max_segment_bytes: u64, gate: DiskGate) -> Result<Self, String> {
        let valid = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if !valid(probe_id) || !valid(run) || probe_id.starts_with('.') || run.starts_with('.') {
            return Err("SPOOL_NAME_INVALID".into());
        }
        let probe_dir = root.join(probe_id);
        let run_dir = probe_dir.join(run);
        fs::create_dir_all(&run_dir).map_err(|error| error.to_string())?;
        let last = fs::read_dir(&run_dir)
            .map_err(|error| error.to_string())?
            .filter_map(Result::ok)
            .filter_map(|entry| segment_seq(&entry.file_name().to_string_lossy()))
            .max();
        Ok(Self {
            probe_dir,
            run: run.to_owned(),
            seq: last.map_or(1, |seq| seq + 1),
            max_segment_bytes: max_segment_bytes.max(1),
            current: None,
            gate,
            root: root.to_path_buf(),
            closed: Vec::new(),
        })
    }

    fn part_path(&self, seq: u64) -> PathBuf {
        self.probe_dir.join(&self.run).join(format!("seg-{seq:08}.jsonl.part"))
    }

    /// Ajoute une ligne (sans fin de ligne).
    pub fn append(&mut self, line: &str) -> Result<(), String> {
        if line.contains('\n') {
            return Err("SPOOL_LINE_HAS_NEWLINE".into());
        }
        if self.current.is_none() {
            (self.gate)(&self.root)?;
            let file = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(self.part_path(self.seq))
                .map_err(|error| error.to_string())?;
            self.current = Some((file, 0, 0));
        } else if self.current.as_ref().is_some_and(|(_, _, lines)| lines % GATE_EVERY_LINES == 0) {
            if let Err(error) = (self.gate)(&self.root) {
                self.close()?;
                return Err(error);
            }
        }
        let path = self.part_path(self.seq);
        let (file, bytes, lines) = self.current.as_mut().expect("open segment");
        let mut record = Vec::with_capacity(line.len() + 1);
        record.extend_from_slice(line.as_bytes());
        record.push(b'\n');
        if let Err(error) = file.write_all(&record) {
            // Jamais de ligne partielle : retour à la dernière ligne complète.
            let _ = file.set_len(*bytes);
            return Err(format!("SPOOL_WRITE_FAILED {}: {error}", path.display()));
        }
        *bytes += record.len() as u64;
        *lines += 1;
        if *bytes >= self.max_segment_bytes {
            self.close()?;
        }
        Ok(())
    }

    /// Ferme le segment en cours : synchronisation, renommage en `.jsonl`,
    /// somme SHA-256 à côté. Sans segment ouvert, ne fait rien.
    pub fn close(&mut self) -> Result<(), String> {
        let Some((file, _, _)) = self.current.take() else { return Ok(()) };
        file.sync_all().map_err(|error| error.to_string())?;
        drop(file);
        let part = self.part_path(self.seq);
        let done = part.with_extension("");
        fs::rename(&part, &done).map_err(|error| error.to_string())?;
        let digest = sha256_hex(&fs::read(&done).map_err(|error| error.to_string())?);
        write_atomic(&done.with_extension("sha256"), format!("{digest}\n").as_bytes())?;
        self.closed.push(done);
        self.seq += 1;
        Ok(())
    }

    /// Segments fermés pendant cette ouverture, dans l'ordre.
    pub fn closed_segments(&self) -> &[PathBuf] {
        &self.closed
    }

    /// Curseur d'accusé persistant (`None` s'il n'a jamais été écrit).
    pub fn ack_cursor(&self) -> Result<Option<SpoolCursor>, String> {
        read_ack(&self.probe_dir)
    }

    /// Enregistre l'accusé du central (lot 7), écriture atomique.
    pub fn acknowledge(&self, cursor: &SpoolCursor) -> Result<(), String> {
        write_ack(&self.probe_dir, cursor)
    }
}

/// 0.2.0 (lot 7b) — curseur d'accusé du répertoire d'une sonde
/// (`<spool>/<probe_id>`), lu aussi par l'envoi vers le central.
pub fn read_ack(probe_dir: &Path) -> Result<Option<SpoolCursor>, String> {
    match fs::read(probe_dir.join("ack.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// 0.2.0 (lot 7b) — écrit le curseur d'accusé, de façon atomique.
pub fn write_ack(probe_dir: &Path, cursor: &SpoolCursor) -> Result<(), String> {
    let bytes = serde_json::to_vec(cursor).map_err(|error| error.to_string())?;
    write_atomic(&probe_dir.join("ack.json"), &bytes)
}

/// 0.2.0 (lot 7b) — ordre total des runs d'un spool : `r<secondes>` par
/// valeur numérique (longueur puis texte), les autres noms après, par texte.
pub fn run_order_key(run: &str) -> (bool, usize, String) {
    let numeric = run.strip_prefix('r').is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()));
    (!numeric, run.len(), run.to_owned())
}

/// Un segment fermé du spool (`.jsonl` + `.sha256`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosedSegment {
    pub run: String,
    pub seq: u64,
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
}

/// 0.2.0 (lot 7b) — segments fermés de la sonde, dans l'ordre `(run, seq)`,
/// strictement après le curseur d'accusé. Un segment sans `.sha256` (fermeture
/// interrompue) arrête la liste : rien après lui n'est envoyé avant lui.
pub fn segments_after(probe_dir: &Path, after: Option<&SpoolCursor>) -> Result<Vec<ClosedSegment>, String> {
    let mut runs: Vec<String> = match fs::read_dir(probe_dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    runs.sort_by_key(|run| run_order_key(run));
    let mut segments = Vec::new();
    for run in runs {
        if let Some(cursor) = after {
            if run_order_key(&run) < run_order_key(&cursor.run) {
                continue;
            }
        }
        let mut seqs: Vec<u64> = fs::read_dir(probe_dir.join(&run))
            .map_err(|error| error.to_string())?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.ends_with(".jsonl").then(|| segment_seq(&name)).flatten()
            })
            .collect();
        seqs.sort_unstable();
        for seq in seqs {
            if after.is_some_and(|cursor| cursor.run == run && seq <= cursor.seq) {
                continue;
            }
            let path = probe_dir.join(&run).join(format!("seg-{seq:08}.jsonl"));
            let Ok(sha) = fs::read_to_string(path.with_extension("sha256")) else {
                return Ok(segments);
            };
            let size = fs::metadata(&path).map_err(|error| error.to_string())?.len();
            segments.push(ClosedSegment { run: run.clone(), seq, path, sha256: sha.trim().to_owned(), size });
        }
    }
    Ok(segments)
}

/// `seg-00000042.jsonl` → 42 (segments fermés ou en cours).
fn segment_seq(name: &str) -> Option<u64> {
    let stem = name.strip_prefix("seg-")?;
    let digits = stem.split('.').next()?;
    (digits.len() == 8 && digits.bytes().all(|byte| byte.is_ascii_digit())).then(|| digits.parse().ok())?
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension("tmp");
    {
        let mut file = File::create(&temporary).map_err(|error| error.to_string())?;
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
    }
    fs::rename(&temporary, path).map_err(|error| error.to_string())
}
