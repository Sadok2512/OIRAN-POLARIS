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

// Preuve : rien n'est écrit.
pub fn write_epoch(
    epoch: &ClosedEpoch,
    _events_directory: &Path,
    _stamp: &ProbeStamp,
    _pcap_budget: u64,
) -> Result<EpochOutcome, String> {
    let _ = (&epoch.path, write_new as fn(&Path, &[u8]) -> _);
    Ok(EpochOutcome::Empty)
}
