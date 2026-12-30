//! 0.13.0 (Analyzer 2.67.70-b, C2, cœur OIRAN-POLARIS #16 7894377314 §3 C2)
//! — what became of each protected NAS message, per NAS scope (the scope of a
//! probe worker is `continuous-<probe>`): deciphered, not deciphered for want
//! of a key (and why), or deciphering that failed. Counts only: never an
//! identity, a key or a message.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Outcome of one protected NAS message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Deciphered,
    /// No authentication seen for this UE: no SUCI, no K_SEAF read on the
    /// SBI, no RAND or K_ASME, or no Security Mode Command.
    NoAuthSeen,
    /// The K_SEAF (or K_ASME) of this UE is older than the vault keeps one.
    KeyExpired,
    /// The ngKSI of the Security Mode Command is not the one of the
    /// Authentication Request whose key is held.
    NgksiMismatch,
    /// Keys are not admitted on this path (not the CONTROL worker, C0).
    NotAdmitted,
    /// A context was held, but no plain NAS came out of it.
    DecipherFailed,
    /// The carrier gives no UE identifier.
    NoUe,
    /// 0.13.1 (C2, cœur #16 7897938119) — a key restored in the scope of a
    /// worker that is not CONTROL (memfd handoff), dropped when it starts.
    HandoffKeyDropped,
}

/// Counts of one scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NasCounters {
    pub deciphered: u64,
    pub no_auth_seen: u64,
    pub key_expired: u64,
    pub ngksi_mismatch: u64,
    pub not_admitted: u64,
    pub decipher_failed: u64,
    pub no_ue: u64,
    pub handoff_keys_dropped: u64,
    /// 0.14.0 (Analyzer 2.68.1, cœur #17 r297, voie b) — messages that wait
    /// for their K_SEAF in this scope now (in memory only); not a total.
    pub pending_key: u64,
}

impl NasCounters {
    /// Protected messages left ciphered for want of a key.
    pub fn ciphered_no_key(&self) -> u64 {
        self.no_auth_seen + self.key_expired + self.ngksi_mismatch + self.not_admitted
    }
}

fn counters() -> &'static Mutex<HashMap<String, NasCounters>> {
    static COUNTERS: OnceLock<Mutex<HashMap<String, NasCounters>>> = OnceLock::new();
    COUNTERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Counts one outcome in `scope`.
pub fn count(scope: &str, outcome: Outcome) {
    count_n(scope, outcome, 1);
}

/// Counts `n` times one outcome in `scope`.
pub fn count_n(scope: &str, outcome: Outcome, n: u64) {
    let mut all = counters().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = all.entry(scope.to_owned()).or_default();
    let slot = match outcome {
        Outcome::Deciphered => &mut entry.deciphered,
        Outcome::NoAuthSeen => &mut entry.no_auth_seen,
        Outcome::KeyExpired => &mut entry.key_expired,
        Outcome::NgksiMismatch => &mut entry.ngksi_mismatch,
        Outcome::NotAdmitted => &mut entry.not_admitted,
        Outcome::DecipherFailed => &mut entry.decipher_failed,
        Outcome::NoUe => &mut entry.no_ue,
        Outcome::HandoffKeyDropped => &mut entry.handoff_keys_dropped,
    };
    *slot = slot.saturating_add(n);
}

/// Counts of `scope` since the process started.
pub fn of(scope: &str) -> NasCounters {
    let all = counters().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut counts = all.get(scope).copied().unwrap_or_default();
    drop(all);
    counts.pending_key = crate::nas_keys::pending_count(scope);
    counts
}
