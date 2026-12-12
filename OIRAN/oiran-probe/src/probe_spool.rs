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

/// 0.3.0 (lot 7b.1, cœur OIRAN-POLARIS #14 7649656960) — plafond du spool
/// d'une sonde, en octets (`OIRAN_PROBE_SPOOL_MAX_BYTES`) ; vérifié par
/// `--check` (au moins deux segments).
pub const SPOOL_MAX_BYTES_ENV: &str = "OIRAN_PROBE_SPOOL_MAX_BYTES";
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Octets du spool d'une sonde : segments fermés, sommes et segment en cours.
pub fn spool_bytes(probe_dir: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    let runs = match fs::read_dir(probe_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.to_string()),
    };
    for run in runs.filter_map(Result::ok).filter(|entry| entry.path().is_dir()) {
        for entry in fs::read_dir(run.path()).map_err(|error| error.to_string())?.filter_map(Result::ok) {
            if segment_seq(&entry.file_name().to_string_lossy()).is_some() {
                total += entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);
            }
        }
    }
    Ok(total)
}

/// Le plus ancien segment fermé ET accusé (ordre `(run, seq)`, au plus le
/// curseur d'accusé), ou `None`. Un segment non accusé n'est jamais rendu.
pub fn oldest_acknowledged(probe_dir: &Path) -> Result<Option<(String, u64, PathBuf)>, String> {
    let Some(cursor) = read_ack(probe_dir)? else { return Ok(None) };
    let mut runs: Vec<String> = match fs::read_dir(probe_dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect(),
        Err(error) => return Err(error.to_string()),
    };
    runs.sort_by_key(|run| run_order_key(run));
    for run in runs {
        if run_order_key(&run) > run_order_key(&cursor.run) {
            break;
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
        if let Some(&seq) = seqs.first() {
            if run != cursor.run || seq <= cursor.seq {
                return Ok(Some((run.clone(), seq, probe_dir.join(&run).join(format!("seg-{seq:08}.jsonl")))));
            }
        }
    }
    Ok(None)
}

/// Retire le plus ancien segment accusé (fichier et somme) ; rend ses octets,
/// ou `None` s'il n'y a aucun segment accusé à retirer.
pub fn remove_oldest_acknowledged(probe_dir: &Path) -> Result<Option<u64>, String> {
    let Some((run, seq, path)) = oldest_acknowledged(probe_dir)? else { return Ok(None) };
    let sidecar = path.with_extension("sha256");
    let bytes = fs::metadata(&path).map(|metadata| metadata.len()).unwrap_or(0) + fs::metadata(&sidecar).map(|metadata| metadata.len()).unwrap_or(0);
    fs::remove_file(&path).map_err(|error| error.to_string())?;
    match fs::remove_file(&sidecar) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    eprintln!("{}", serde_json::json!({"event": "PROBE_SPOOL_ACKNOWLEDGED_SEGMENT_REMOVED", "run": run, "seq": seq, "bytes": bytes}));
    Ok(Some(bytes))
}

/// 0.3.0 (lot 7b.1) — barrière d'écriture du spool avec rétention : au-delà
/// du plafond `max_bytes`, ou si le disque refuse, les segments ACCUSÉS les plus
/// anciens sont retirés d'abord ; l'écriture ne s'arrête que s'il ne reste
/// plus que des segments non accusés (`SPOOL_FULL_UNACKNOWLEDGED`, ou le refus
/// du disque). Un segment non accusé n'est jamais retiré.
pub fn retention_gate(probe_id: String, max_bytes: u64, mut disk: DiskGate) -> DiskGate {
    Box::new(move |root: &Path| {
        let probe_dir = root.join(&probe_id);
        while spool_bytes(&probe_dir)? > max_bytes {
            if remove_oldest_acknowledged(&probe_dir)?.is_none() {
                return Err(format!("SPOOL_FULL_UNACKNOWLEDGED: spool above {max_bytes} bytes with only unacknowledged segments"));
            }
        }
        loop {
            match disk(root) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if remove_oldest_acknowledged(&probe_dir)?.is_none() {
                        return Err(error);
                    }
                }
            }
        }
    })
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

#[cfg(test)]
mod retention_tests {
    use super::*;

    fn segment(probe_dir: &Path, run: &str, seq: u64, bytes: usize) {
        let directory = probe_dir.join(run);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("seg-{seq:08}.jsonl"));
        fs::write(&path, vec![b'x'; bytes]).unwrap();
        fs::write(path.with_extension("sha256"), "00\n").unwrap();
    }

    fn present(probe_dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        for run in fs::read_dir(probe_dir).unwrap().filter_map(Result::ok).filter(|entry| entry.path().is_dir()) {
            for entry in fs::read_dir(run.path()).unwrap().filter_map(Result::ok) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".jsonl") {
                    found.push(format!("{}/{name}", run.file_name().to_string_lossy()));
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn retention_removes_the_oldest_acknowledged_segments_and_never_an_unacknowledged_one_7b1() {
        let root = std::env::temp_dir().join(format!("oiran-probe-7b1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let probe_dir = root.join("probe-a");
        // r9 < r10 numériquement ; accusé jusqu'à r10/1.
        segment(&probe_dir, "r10", 1, 1000);
        segment(&probe_dir, "r10", 2, 1000);
        segment(&probe_dir, "r9", 1, 1000);
        segment(&probe_dir, "r9", 2, 1000);
        write_ack(&probe_dir, &SpoolCursor { run: "r10".into(), seq: 1, offset: 1000 }).unwrap();
        assert_eq!(spool_bytes(&probe_dir).unwrap(), 4 * 1003);
        let mut gate = retention_gate("probe-a".into(), 2 * 1003, Box::new(|_| Ok(())));
        // Sous le plafond après deux retraits : r9/1 puis r9/2 (les plus anciens accusés).
        gate(&root).unwrap();
        assert_eq!(present(&probe_dir), vec!["r10/seg-00000001.jsonl", "r10/seg-00000002.jsonl"]);
        // Plafond plus bas : r10/1 (accusé) part, r10/2 (non accusé) reste, et l'écriture s'arrête.
        let mut tight = retention_gate("probe-a".into(), 1003, Box::new(|_| Ok(())));
        tight(&root).unwrap();
        assert_eq!(present(&probe_dir), vec!["r10/seg-00000002.jsonl"]);
        let mut tighter = retention_gate("probe-a".into(), 1000, Box::new(|_| Ok(())));
        assert!(tighter(&root).unwrap_err().starts_with("SPOOL_FULL_UNACKNOWLEDGED"));
        assert_eq!(present(&probe_dir), vec!["r10/seg-00000002.jsonl"], "an unacknowledged segment is never removed");
        // Disque qui refuse : rien d'accusé à retirer → refus du disque rendu tel quel.
        let mut disk = retention_gate("probe-a".into(), u64::MAX, Box::new(|_| Err("SPOOL_DISK_FULL: test".to_owned())));
        assert_eq!(disk(&root).unwrap_err(), "SPOOL_DISK_FULL: test");
        assert_eq!(present(&probe_dir), vec!["r10/seg-00000002.jsonl"]);
        let _ = fs::remove_dir_all(&root);
    }
}
