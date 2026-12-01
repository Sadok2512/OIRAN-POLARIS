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
//! Rien n'appelle encore ce module.

use crate::n3_epoch_file::write_new;
use crate::n3_inline::ClosedEpoch;
use event_schema::ProbeStamp;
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
}

/// Nom du fichier d'événements d'une époque, sous `directory`.
pub fn events_path(directory: &Path, capture_id: &str) -> PathBuf {
    directory.join(format!("{}{EVENTS_SUFFIX}", capture_id.replace(':', "_")))
}

// Preuve : interface seule.
#[allow(dead_code)]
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
}

#[allow(dead_code)]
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

#[allow(dead_code)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CopyError {
    /// Époque refusée entière ; le puits a pu recevoir des lignes.
    Refused(&'static str),
    Sink(String),
}

/// Preuve : aucune époque n'est lue par le cycle.
#[allow(dead_code)]
pub(crate) fn copy_epoch(
    _source: &EpochSource,
    _name: &str,
    _capture_id: &str,
    _sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<usize, CopyError> {
    Ok(0)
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
    let failed = |error: std::io::Error| format!("N3_EPOCH_WRITE: {error}");
    let pcap = epoch.packets.encode();
    let pcap_bytes = (pcap.len() as u64 <= pcap_budget).then_some(pcap.len() as u64);
    if pcap_bytes.is_some() {
        write_new(&epoch.path, &pcap).map_err(failed)?;
    }
    write_new(&events, lines.as_bytes()).map_err(failed)?;
    Ok(EpochOutcome::Written {
        pcap_bytes,
        event_bytes: lines.len() as u64,
    })
}
