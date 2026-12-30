//! 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294 §2, §3) — the SAs of
//! the process, their admission per worker, and the counters.
//!
//! - The table is installed once, at startup, from the operator's memfd.
//! - Only a thread inside the CONTROL worker reads it (`worker(.., true)`).
//!   Anywhere else (another worker, a file import, a test outside a worker)
//!   the read is refused and counted: the packet stays ciphered, `esp_no_sa`.
//! - Counters are numbers only, per worker scope, since the process started.

use crate::sa::{LoadReport, SaTable};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

static TABLE: OnceLock<SaTable> = OnceLock::new();

/// The outcome of the intake at startup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadState {
    /// A memfd was handed over and parsed.
    pub installed: bool,
    pub report: LoadReport,
    /// Why a handed-over descriptor was refused (`not_a_memfd`,
    /// `not_sealed`, `write_sealed`, `empty`, `too_large`, `unreadable`).
    pub refused: Option<&'static str>,
}

fn load_state_cell() -> &'static Mutex<LoadState> {
    static STATE: OnceLock<Mutex<LoadState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(LoadState::default()))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Parses `content` and installs the table, once per process. The caller
/// wipes `content` afterwards (`intake::SecretBuf`).
pub fn install(content: &[u8]) -> Result<LoadReport, &'static str> {
    let (table, report) = SaTable::parse(content);
    TABLE.set(table).map_err(|_| "already_installed")?;
    let mut state = lock(load_state_cell());
    state.installed = true;
    state.report = report;
    Ok(report)
}

/// Records why a handed-over descriptor was refused.
pub fn record_refusal(reason: &'static str) {
    lock(load_state_cell()).refused = Some(reason);
}

pub fn load_state() -> LoadState {
    *lock(load_state_cell())
}

thread_local! {
    /// The worker running on this thread: its scope and whether it is CONTROL.
    static WORKER: RefCell<Option<(String, bool)>> = const { RefCell::new(None) };
    /// Decodings that check a segment (their events are thrown away): their
    /// counts do not go to the worker, which counts each packet once.
    static UNCOUNTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Leaves the uncounted section when dropped.
pub struct UncountedGuard(());

impl Drop for UncountedGuard {
    fn drop(&mut self) {
        UNCOUNTED.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

/// Until the guard drops, decodings on this thread add nothing to the
/// worker's counters (a segment's check before it is published).
pub fn uncounted() -> UncountedGuard {
    UNCOUNTED.with(|cell| cell.set(cell.get() + 1));
    UncountedGuard(())
}

/// Restores the previous worker of the thread when dropped.
pub struct WorkerGuard {
    previous: Option<(String, bool)>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        WORKER.with(|cell| *cell.borrow_mut() = previous);
    }
}

/// The worker of `scope` runs on this thread; `admitted` only for CONTROL.
pub fn worker(scope: &str, admitted: bool) -> WorkerGuard {
    let previous = WORKER.with(|cell| cell.borrow_mut().replace((scope.to_owned(), admitted)));
    WorkerGuard { previous }
}

/// The scope whose counters the decoding on this thread adds to: the
/// worker's, unless the decoding only checks a segment (`uncounted`).
pub fn current_scope() -> Option<String> {
    if UNCOUNTED.with(std::cell::Cell::get) > 0 {
        return None;
    }
    WORKER.with(|cell| cell.borrow().as_ref().map(|(scope, _)| scope.clone()))
}

/// The SA table, for the CONTROL worker only. `Err(())` anywhere else: the
/// caller counts the refusal and leaves the packet ciphered.
pub fn table_for_this_worker() -> Result<&'static SaTable, ()> {
    let admitted = WORKER.with(|cell| cell.borrow().as_ref().is_some_and(|(_, admitted)| *admitted));
    if !admitted {
        return Err(());
    }
    static EMPTY: OnceLock<SaTable> = OnceLock::new();
    Ok(TABLE.get().unwrap_or_else(|| EMPTY.get_or_init(SaTable::default)))
}

/// What became of IPsec packets: numbers only, never an SPI, a sequence
/// number, an address or a byte of payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub esp_seen: u64,
    pub esp_in_udp: u64,
    pub esp_decrypted: u64,
    pub esp_no_sa: u64,
    pub esp_auth_failed: u64,
    pub esp_replay_dropped: u64,
    pub esp_malformed: u64,
    pub ike_seen: u64,
    /// ESP packets that reached a path where SAs are not admitted (a worker
    /// that is not CONTROL, or no worker): never deciphered there.
    pub sa_refused_not_control: u64,
}

impl Counters {
    pub fn add(&mut self, other: &Counters) {
        self.esp_seen += other.esp_seen;
        self.esp_in_udp += other.esp_in_udp;
        self.esp_decrypted += other.esp_decrypted;
        self.esp_no_sa += other.esp_no_sa;
        self.esp_auth_failed += other.esp_auth_failed;
        self.esp_replay_dropped += other.esp_replay_dropped;
        self.esp_malformed += other.esp_malformed;
        self.ike_seen += other.ike_seen;
        self.sa_refused_not_control += other.sa_refused_not_control;
    }

    /// `IPSEC_NOT_PRESENT` without any ESP, `IPSEC_NO_SA` when some ESP had
    /// no SA here; otherwise none.
    pub fn reason(&self) -> Option<&'static str> {
        if self.esp_seen == 0 {
            Some("IPSEC_NOT_PRESENT")
        } else if self.esp_no_sa > 0 {
            Some("IPSEC_NO_SA")
        } else {
            None
        }
    }
}

fn counters() -> &'static Mutex<HashMap<String, Counters>> {
    static COUNTERS: OnceLock<Mutex<HashMap<String, Counters>>> = OnceLock::new();
    COUNTERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Adds the counts of one decoding to `scope`.
pub fn count(scope: &str, delta: &Counters) {
    if *delta == Counters::default() {
        return;
    }
    lock(counters()).entry(scope.to_owned()).or_default().add(delta);
}

/// Counts of `scope` since the process started.
pub fn counters_of(scope: &str) -> Counters {
    lock(counters()).get(scope).copied().unwrap_or_default()
}

/// Counts of every scope since the process started.
pub fn counters_total() -> Counters {
    let mut total = Counters::default();
    for counts in lock(counters()).values() {
        total.add(counts);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_read_by_the_control_worker_only() {
        assert!(table_for_this_worker().is_err(), "outside a worker");
        {
            let _worker = worker("continuous-session", false);
            assert!(table_for_this_worker().is_err(), "a worker that is not CONTROL");
            {
                let _inner = worker("continuous-ctrl", true);
                assert!(table_for_this_worker().is_ok());
                assert_eq!(current_scope().as_deref(), Some("continuous-ctrl"));
            }
            assert!(table_for_this_worker().is_err(), "the previous worker is restored");
        }
        assert_eq!(current_scope(), None);
        // A segment check reads the SAs but counts nothing for the worker.
        let _worker = worker("continuous-ctrl", true);
        {
            let _check = uncounted();
            assert!(table_for_this_worker().is_ok());
            assert_eq!(current_scope(), None);
        }
        assert_eq!(current_scope().as_deref(), Some("continuous-ctrl"));
    }

    #[test]
    fn counters_add_per_scope_and_give_their_reason() {
        let scope = "store-test-scope";
        assert_eq!(counters_of(scope).reason(), Some("IPSEC_NOT_PRESENT"));
        count(scope, &Counters { esp_seen: 3, esp_decrypted: 2, esp_no_sa: 1, ..Counters::default() });
        count(scope, &Counters { ike_seen: 1, ..Counters::default() });
        let counts = counters_of(scope);
        assert_eq!((counts.esp_seen, counts.esp_decrypted, counts.esp_no_sa, counts.ike_seen), (3, 2, 1, 1));
        assert_eq!(counts.reason(), Some("IPSEC_NO_SA"));
        assert_eq!(Counters { esp_seen: 1, esp_decrypted: 1, ..Counters::default() }.reason(), None);
        assert!(counters_total().esp_seen >= 3);
    }
}
