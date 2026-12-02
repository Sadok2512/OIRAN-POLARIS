//! X2b-4d-3a (ordre #10 7326304023) — écriture d'une époque N3 close : son
//! pcapng, puis ses événements, prêts pour le cycle de publication (3b).
//!
//! * Les événements viennent en dernier : leur fichier dit l'époque complète.
//! * Rien n'est jamais remplacé. Une relance dans la même époque en retrouve
//!   les fichiers : le second morceau est perdu et compté (E1), car ses
//!   événements citeraient les paquets du premier.
//! * Au-delà du plafond d'octets, le pcapng n'est pas écrit : les événements le
//!   sont, et leurs paquets sont « non conservés » (E3).
//!
//! Le cycle de publication lit ces époques (3b) ; rien ne les écrit encore.

use crate::n3_epoch_file::write_new;
use crate::n3_inline::ClosedEpoch;
use event_schema::ProbeStamp;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Suffixe du fichier d'événements d'une époque.
pub const EVENTS_SUFFIX: &str = ".events.jsonl";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochOutcome {
    Written {
        /// `None` : au-delà du plafond, pcapng non écrit.
        pcap_bytes: Option<u64>,
        event_bytes: u64,
    },
    /// Aucun événement : rien n'est écrit.
    Empty,
    /// E1 — un fichier de cette époque existe déjà : rien n'est écrit.
    LostToRestart,
    /// P24 — plafond d'octets d'événements atteint : les événements suivants
    /// sont refusés et comptés. Aucun : aucun fichier.
    Capped {
        pcap_bytes: Option<u64>,
        event_bytes: u64,
        refused_events: usize,
    },
}

/// Nom du fichier d'événements d'une époque, sous `directory`.
pub fn events_path(directory: &Path, capture_id: &str) -> PathBuf {
    directory.join(format!("{}{EVENTS_SUFFIX}", capture_id.replace(':', "_")))
}

/// X2b-4d-3b — époques écrites d'un worker, à publier.
#[derive(Clone, Debug)]
pub(crate) struct EpochSource {
    pub events_dir: PathBuf,
    /// Répertoire des pcapng : le seul que les événements peuvent citer.
    pub pcap_dir: PathBuf,
    pub probe_id: String,
    /// Taille d'un fichier d'événements : au-delà, refusé.
    pub max_event_bytes: u64,
    /// K1 — époques au manifeste : au-delà, refusées et comptées.
    pub max_epochs: usize,
    /// K5 — au plus une publication par période.
    pub publication_period: std::time::Duration,
}

/// Fichiers d'événements, dans l'ordre des noms, et l'époque que chaque nom
/// désigne. `None` : le nom n'en désigne aucune.
pub(crate) fn epoch_files(source: &EpochSource) -> Result<Vec<(String, Option<String>)>, String> {
    let entries = match std::fs::read_dir(&source.events_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.map_err(|error| format!("N3_EPOCH_SCAN: {error}"))?,
    };
    let mut files = Vec::new();
    for entry in entries {
        let name = entry.map_err(|error| format!("N3_EPOCH_SCAN: {error}"))?;
        // Un nom non UTF-8 ou provisoire n'est pas un fichier d'époque.
        let Some(name) = name.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let stem = name.strip_suffix(EVENTS_SUFFIX);
        let Some(stem) = stem.filter(|stem| !stem.starts_with('.')) else {
            continue;
        };
        // Un seul nom par époque : celui que `events_path` lui donne.
        let epoch = Some(stem.replace('_', ":")).filter(|epoch| {
            event_schema::valid_inline_n3_capture_id(epoch)
                && events_path(Path::new(""), epoch) == Path::new(&name)
        });
        files.push((name, epoch));
    }
    files.sort();
    Ok(files)
}

/// X4c-3b — jeu N3 dont les époques publiées entrent dans un jeu de contrôle.
#[derive(Clone, Debug)]
pub(crate) struct JoinSource {
    pub epochs: EpochSource,
    /// Jeu publié de la sonde N3.
    pub dataset_dir: PathBuf,
    /// Les dernières époques publiées seulement. Zéro : inactif (F4).
    pub max_epochs: usize,
    /// Événements joints du jeu de contrôle. Zéro : inactif.
    pub max_events: usize,
    /// X5-c2 — époques jointes au plus par cycle ; les autres attendent.
    pub max_per_cycle: usize,
}

/// X5-c2 (ordre #13 7337502207) — époques d'une période K5 (300 s d'époques
/// de 60 s) : la fenêtre et le plafond par cycle n'en valent jamais moins.
pub(crate) const MIN_JOIN_EPOCHS: usize = 5;

impl JoinSource {
    /// X5-c2 (A2) — une fenêtre ou un plafond plus petits qu'une période
    /// laisseraient sortir des époques avant leur tour. Inactive : valide.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.max_epochs == 0 || self.max_events == 0 {
            return Ok(());
        }
        if self.max_epochs < MIN_JOIN_EPOCHS {
            return Err("N3_JOIN_WINDOW");
        }
        if self.max_per_cycle < MIN_JOIN_EPOCHS {
            return Err("N3_JOIN_PER_CYCLE");
        }
        Ok(())
    }
}

/// X5-c2 — choix d'un cycle de jointure, et ce qu'il laisse.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct JoinPlan {
    /// Candidates, les plus anciennes d'abord : `(nom, époque)`. Le plafond
    /// par cycle compte les jointures réussies (CLAUDE1 7337962353 §2).
    pub candidates: Vec<(String, String)>,
    /// Comptes du cycle.
    pub counts: JoinCounts,
}

/// X4c-3f (ordre #13 7338875208, CLAUDE1 7338076067) — refus de jointure
/// mémorisés d'un worker de contrôle : état du fichier au refus, et code. Un
/// fichier inchangé n'est pas rouvert ; son refus est recompté à chaque cycle.
#[derive(Debug, Default)]
pub(crate) struct JoinMemory {
    /// `(répertoire d'événements, nom)` → `(état du fichier, code)`.
    pub refused: BTreeMap<(PathBuf, String), (Option<(u64, i64, i64)>, &'static str)>,
    /// Fichiers d'époque ouverts par la jointure.
    pub reads: u64,
}

/// X4c-3f (CLAUDE1 7338979551 §2) — un refus n'est mémorisé que pour un fichier
/// inchangé depuis au moins une seconde : `ctime` avance par pas d'horloge, et
/// un changement dans le même pas garderait le même état, jamais relu.
pub(crate) fn settled_since(changed_ns: i128, now_ns: i128) -> bool {
    now_ns - changed_ns >= 1_000_000_000
}

/// X4c-3f — le fichier `name` n'a pas changé depuis au moins une seconde.
pub(crate) fn file_settled(source: &EpochSource, name: &str) -> bool {
    let Ok(metadata) = source.events_dir.join(name).symlink_metadata() else {
        return false;
    };
    let changed = i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_nanos() as i128);
    settled_since(changed, now)
}

/// X5-c2 — ce qu'un cycle de jointure n'a pas pu joindre ; jamais additionnés.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct JoinCounts {
    /// Époques sorties de la fenêtre sans avoir été jointes, encore dans la
    /// rétention : perdues pour la jointure (A2).
    pub window_missed: usize,
    /// Époques de la fenêtre, non jointes, dont le début précède la rétention
    /// (X4c-3c) : jamais jointes.
    pub retention_skipped: usize,
}

/// X5-c2 (A2, CLAUDE1 7337395482) — parmi les époques publiées, triées de la
/// plus ancienne à la plus récente : les `max_epochs` dernières seulement,
/// jamais une époque déjà jointe ni hors rétention (`oldest` : identité de la
/// coupure, à la seconde). Identités de même sonde et de largeur fixe : l'ordre
/// du texte est celui du temps.
pub(crate) fn join_plan(
    published: &[(String, String)],
    max_epochs: usize,
    oldest: Option<&str>,
    joined: &dyn Fn(&str) -> bool,
) -> JoinPlan {
    let older = published.len().saturating_sub(max_epochs);
    let retained = |epoch: &str| oldest.is_none_or(|oldest| epoch >= oldest);
    let mut plan = JoinPlan::default();
    for (index, (name, epoch)) in published.iter().enumerate() {
        if joined(name) {
            continue;
        }
        if !retained(epoch) {
            // Hors fenêtre et hors rétention : ni l'un ni l'autre ici.
            if index >= older {
                plan.counts.retention_skipped += 1;
            }
            continue;
        }
        if index < older {
            plan.counts.window_missed += 1;
        } else {
            plan.candidates.push((name.clone(), epoch.clone()));
        }
    }
    plan
}

/// Époques publiées du jeu N3, de la plus ancienne à la plus récente ; la
/// fenêtre est celle de `join_plan` (X5-c2). Jeu absent : aucune. Le manifeste
/// n'arrive qu'avec les événements.
pub(crate) fn joinable(source: &JoinSource) -> Result<Vec<(String, String)>, &'static str> {
    #[derive(serde::Deserialize)]
    struct Published {
        checksums: std::collections::BTreeMap<String, String>,
    }
    let bytes = match std::fs::read(source.dataset_dir.join("dataset_manifest.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.map_err(|_| "N3_JOIN_MANIFEST")?,
    };
    let published: Published = serde_json::from_slice(&bytes).map_err(|_| "N3_JOIN_MANIFEST")?;
    // Clé et valeur s'accordent (K3) : le nom que `events_path` donne à l'époque.
    let mut epochs = published
        .checksums
        .into_iter()
        .filter(|(name, epoch)| {
            event_schema::valid_inline_n3_capture_id(epoch)
                && events_path(Path::new(""), epoch) == Path::new(name)
        })
        .collect::<Vec<_>>();
    epochs.sort();
    Ok(epochs)
}

/// Refus mémorisés d'un worker : au-delà, refusés de même mais relus.
pub(crate) const MAX_REMEMBERED_REFUSALS: usize = 4_096;

/// Ce qui distingue un fichier d'époque de lui-même changé : taille et date de
/// changement (droits compris).
pub(crate) fn file_stamp(source: &EpochSource, name: &str) -> Option<(u64, i64, i64)> {
    let metadata = source.events_dir.join(name).symlink_metadata().ok()?;
    Some((metadata.len(), metadata.ctime(), metadata.ctime_nsec()))
}

/// Date du répertoire d'événements, si elle est assez ancienne pour qu'un
/// fichier créé depuis en ait forcément une autre (R4).
pub(crate) fn settled_directory(source: &EpochSource) -> Option<(i64, i64)> {
    let metadata = std::fs::metadata(&source.events_dir).ok()?;
    let age = metadata.modified().ok()?.elapsed().ok()?;
    let settled = age >= std::time::Duration::from_secs(1);
    settled.then(|| (metadata.mtime(), metadata.mtime_nsec()))
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CopyError {
    /// Époque refusée entière ; le puits a pu recevoir des lignes.
    Refused(&'static str),
    Sink(String),
}

/// Époques et octets des pcapng de `directory`.
fn pcap_files(directory: &Path) -> Result<Vec<(String, u64)>, String> {
    let failed = |error: std::io::Error| format!("N3_EPOCH_SCAN: {error}");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let name = entry.file_name();
        let stem = name.to_str().and_then(|name| name.strip_suffix(".pcapng"));
        if let Some(stem) = stem {
            let size = entry.metadata().map_err(failed)?.len();
            files.push((stem.to_owned(), size));
        }
    }
    Ok(files)
}

/// E3 — octets que les pcapng de `directory` laissent sous `limit`.
pub fn remaining_pcap_bytes(directory: &Path, limit: u64) -> Result<u64, String> {
    let files = pcap_files(directory)?;
    let used = files.iter().map(|(_, size)| *size);
    Ok(used.fold(limit, u64::saturating_sub))
}

/// K4 — pcapng d'époque sans fichier d'événements : sans suite, un arrêt les a
/// séparés. Comptés, jamais retirés.
pub(crate) fn orphan_pcaps(source: &EpochSource) -> Result<usize, String> {
    let files = pcap_files(&source.pcap_dir)?;
    let orphans = files.iter().filter(|(stem, _)| {
        event_schema::valid_inline_n3_capture_id(&stem.replace('_', ":"))
            && !source
                .events_dir
                .join(format!("{stem}{EVENTS_SUFFIX}"))
                .exists()
    });
    Ok(orphans.count())
}

/// Contrôle l'époque `capture_id` du fichier `name` et remet ses lignes au
/// puits. Au premier défaut, l'époque entière est refusée : à l'appelant de
/// retirer ce que le puits a reçu.
pub(crate) fn copy_epoch(
    source: &EpochSource,
    name: &str,
    capture_id: &str,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<usize, CopyError> {
    let refused = |code| CopyError::Refused(code);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source.events_dir.join(name))
        .map_err(|_| refused("N3_EPOCH_FILE"))?;
    let metadata = file.metadata().map_err(|_| refused("N3_EPOCH_FILE"))?;
    // SAFETY : `geteuid` n'a ni argument ni échec.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(refused("N3_EPOCH_FILE"));
    }
    if metadata.len() > source.max_event_bytes {
        return Err(refused("N3_EPOCH_SIZE"));
    }
    let pcap_dir = source.pcap_dir.canonicalize();
    let pcap_dir = pcap_dir.map_err(|_| refused("N3_EPOCH_PCAP_DIR"))?;
    let pcap_name = format!("{}.pcapng", capture_id.replace(':', "_"));
    let cites_its_pcap = |packet: &Value| {
        let path = packet["source_file"].as_str().map(Path::new);
        path.is_some_and(|path| {
            path.file_name()
                .is_some_and(|name| name == pcap_name.as_str())
                && path
                    .parent()
                    .and_then(|parent| parent.canonicalize().ok())
                    .is_some_and(|parent| parent == pcap_dir)
        })
    };
    // Borné même si le fichier grossit pendant la lecture.
    let mut reader = BufReader::new(file.take(metadata.len()));
    let mut identifiers = BTreeSet::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line);
        if read.map_err(|_| refused("N3_EPOCH_FILE"))? == 0 {
            return Ok(identifiers.len());
        }
        let event: Value = serde_json::from_slice(&line).map_err(|_| refused("N3_EPOCH_LINE"))?;
        let records =
            session_engine::load_jsonl(&line[..]).map_err(|_| refused("N3_EPOCH_LINE"))?;
        if line.last() != Some(&b'\n') || records.len() != 1 {
            return Err(refused("N3_EPOCH_LINE"));
        }
        if event["capture_id"] != capture_id {
            return Err(refused("N3_EPOCH_CAPTURE"));
        }
        if event["probe_id"] != source.probe_id.as_str() {
            return Err(refused("N3_EPOCH_PROBE"));
        }
        let packets = event["packet_references"].as_array();
        if !packets.is_some_and(|packets| packets.iter().all(cites_its_pcap)) {
            return Err(refused("N3_EPOCH_SOURCE"));
        }
        let identifier = event["event_id"].as_str().unwrap_or_default();
        if identifier.is_empty() || !identifiers.insert(identifier.to_owned()) {
            return Err(refused("N3_EPOCH_DUPLICATE"));
        }
        sink(&line).map_err(CopyError::Sink)?;
    }
}

/// P24 — `write_epoch`, événements au plus `event_budget` octets.
pub fn write_epoch_within(
    epoch: &ClosedEpoch,
    events_directory: &Path,
    stamp: &ProbeStamp,
    pcap_budget: u64,
    event_budget: u64,
) -> Result<EpochOutcome, String> {
    if epoch.events.is_empty() {
        return Ok(EpochOutcome::Empty);
    }
    let mut lines = String::new();
    let mut kept = 0;
    for event in &epoch.events {
        let line = crate::stamped_event_line(event, stamp)?;
        if (lines.len() + line.len() + 1) as u64 > event_budget {
            break;
        }
        lines.push_str(&line);
        lines.push('\n');
        kept += 1;
    }
    let refused_events = epoch.events.len() - kept;
    if refused_events == 0 {
        return write_epoch(epoch, events_directory, stamp, pcap_budget);
    }
    // Une époque sans événement n'a pas de pcapng à citer.
    if kept == 0 {
        let capped = EpochOutcome::Capped {
            pcap_bytes: None,
            event_bytes: 0,
            refused_events,
        };
        return Ok(capped);
    }
    let outcome = write_lines(epoch, events_directory, &lines, pcap_budget)?;
    Ok(match outcome {
        EpochOutcome::Written {
            pcap_bytes,
            event_bytes,
        } => EpochOutcome::Capped {
            pcap_bytes,
            event_bytes,
            refused_events,
        },
        other => other,
    })
}

/// Écrit l'époque : pcapng à `epoch.path` s'il tient dans `pcap_budget`
/// octets, puis événements marqués `stamp` sous `events_directory`.
pub fn write_epoch(
    epoch: &ClosedEpoch,
    events_directory: &Path,
    stamp: &ProbeStamp,
    pcap_budget: u64,
) -> Result<EpochOutcome, String> {
    if epoch.events.is_empty() {
        return Ok(EpochOutcome::Empty);
    }
    let events = events_path(events_directory, &epoch.capture_id);
    for path in [&epoch.path, &events] {
        // Un lien mort compte aussi : le nom est pris.
        if path.symlink_metadata().is_ok() {
            return Ok(EpochOutcome::LostToRestart);
        }
    }
    let mut lines = String::new();
    for event in &epoch.events {
        lines.push_str(&crate::stamped_event_line(event, stamp)?);
        lines.push('\n');
    }
    write_lines(epoch, events_directory, &lines, pcap_budget)
}

/// Écrit le pcapng puis les lignes d'événements déjà marquées.
fn write_lines(
    epoch: &ClosedEpoch,
    events_directory: &Path,
    lines: &str,
    pcap_budget: u64,
) -> Result<EpochOutcome, String> {
    let events = events_path(events_directory, &epoch.capture_id);
    for path in [&epoch.path, &events] {
        if path.symlink_metadata().is_ok() {
            return Ok(EpochOutcome::LostToRestart);
        }
    }
    let pcap = epoch.packets.encode();
    let pcap_bytes = (pcap.len() as u64 <= pcap_budget).then_some(pcap.len() as u64);
    if pcap_bytes.is_some() {
        write_new(&epoch.path, &pcap).map_err(|error| format!("N3_EPOCH_WRITE_PCAP: {error}"))?;
    }
    // Un échec ici perd l'époque et laisse son pcapng : à compter par
    // l'appelant, sans attendre une relance.
    write_new(&events, lines.as_bytes())
        .map_err(|error| format!("N3_EPOCH_WRITE_EVENTS: {error}"))?;
    Ok(EpochOutcome::Written {
        pcap_bytes,
        event_bytes: lines.len() as u64,
    })
}
