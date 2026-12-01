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
