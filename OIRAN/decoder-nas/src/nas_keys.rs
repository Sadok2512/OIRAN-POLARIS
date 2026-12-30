//! 0.7.0 (Analyzer 2.52.0, OIRAN-POLARIS #13 7438337637 §2; key rule
//! 7435550412) — the NAS security context of each UE, built from what the
//! decoders observe, in memory only.
//!
//! * K_SEAF and the SUPI it belongs to are read by `decoder-sbi` in the
//!   Nausf 5G-AKA confirmation (or EAP session) response and kept in a
//!   bounded vault keyed by the subscriber pseudonym.
//! * For each UE (its gNB address and RAN UE NGAP ID), this module follows
//!   the subscriber pseudonym of the Registration Request (SUCI with the null
//!   scheme), the ABBA of the Authentication Request, the ciphering algorithm
//!   of the Security Mode Command and the uplink / downlink NAS COUNT
//!   (sequence numbers and overflow, TS 24.501 §4.4.3.1).
//! * A ciphered 5GMM message is deciphered once K_AMF and then K_NASenc can
//!   be derived. The deciphered payload is kept only when it is a valid plain
//!   NAS message. Integrity is not verified (NIA not implemented).
//!
//! 0.11.0 — the contexts of the continuous flows can be handed to the next
//! process through memory (`handoff`).
//!
//! Nothing here is written to disk, logged, formatted or served. The types
//! that hold a key or a SUPI derive nothing and are wiped on `Drop`.
//! `nas_keys_never_reach_an_output_0_7_0` guards this file's shape.
//! Not covered: EPS (no S6a AIA is captured on the lab), a registration by
//! 5G-GUTI (no SUCI to bind the UE to its K_SEAF), integrity.

use crate::nas_crypto::{
    k_amf_from_k_seaf, k_nas_enc_5g_boxed, k_nas_enc_eps_boxed, NasCipher, NasEncKey, SessionKey,
};
use crate::{
    decode_deciphered_with_offset, decode_with_offset, NasCipherContext, NasMessage, EPD_5GMM,
};
use event_schema::{DecodeStatus, PseudonymKey};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

pub mod handoff;

const VAULT_CAPACITY: usize = 4096;
const VAULT_TTL: Duration = Duration::from_secs(12 * 3600);
const UE_CAPACITY: usize = 65_536;
const UE_TTL: Duration = Duration::from_secs(24 * 3600);

/// The decimal SUPI digits, the P0 input of K_AMF: kept with the key and
/// wiped with it.
struct SupiDigits(Vec<u8>);

impl Drop for SupiDigits {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

struct SeafEntry {
    // 0.7.1 (CLAUDE1 #14 7444365699 remark 1) — boxed: the vault moves the
    // pointer, never the key bytes, when it grows.
    k_seaf: Box<SessionKey>,
    supi: SupiDigits,
    stored: Instant,
}

/// 0.9.1 (Analyzer 2.58.1-r5, CLAUDE1 OIRAN-POLARIS #14 7455841816) — the NAS
/// scope: every UE context and every K_SEAF / K_ASME is kept under one, so
/// that nothing decoded in one scope deciphers anything in another.
/// - **Service** (`service_scope`): set by the probe worker for its whole
///   continuous flow (`continuous-<probe>`); common to its interfaces (the
///   K_SEAF read on SBI serves N2) and to its segments (the context of a UE
///   survives a rotation); never purged.
/// - **Capture** (`capture_scope`): set by `oiran-decode` for one decoding,
///   on its `capture_id`, when no service scope is set; purged when it opens
///   and when it closes, so decoding the same capture twice gives the same
///   events.
///
/// Outside both (direct decoder calls, unit tests) the scope is empty.
const SCOPE_SEPARATOR: char = '\u{1f}';

thread_local! {
    static SERVICE_SCOPE: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    static CAPTURE_SCOPE: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    static READ_THROUGH_SCOPE: std::cell::RefCell<Option<String>> =
        std::cell::RefCell::new(None);
}

/// 0.9.3 (Analyzer 2.59.1, Sadok OIRAN-POLARIS #14 7465572764, CLAUDE2
/// 7465051232) — a scope read, never written, when the current scope lacks
/// a key or a UE context: Live Trace decodes in its own scope and reads
/// through to the ingestion's (`continuous-<probe>`), so a UE attached
/// before the trace is deciphered live. Its K_SEAF and K_ASME are read in
/// place; its UE context is copied (without the derived key, derived again
/// in the current scope) at the first message of that UE, and then evolves
/// in the current scope only: the ingestion's COUNTs never move.
pub struct ReadThroughGuard {
    previous: Option<String>,
}

impl Drop for ReadThroughGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        READ_THROUGH_SCOPE.with(|cell| *cell.borrow_mut() = previous);
    }
}

/// Reads through to `scope` for the current thread until the guard drops.
pub fn read_through_scope(scope: &str) -> ReadThroughGuard {
    let previous = READ_THROUGH_SCOPE.with(|cell| cell.borrow_mut().replace(scope.to_owned()));
    ReadThroughGuard { previous }
}

fn read_through() -> Option<String> {
    READ_THROUGH_SCOPE
        .with(|cell| cell.borrow().clone())
        .filter(|scope| *scope != current_scope())
}

/// Restores the previous scope of its kind when dropped (and purges a
/// capture scope).
pub struct ScopeGuard {
    service: bool,
    purge: Option<String>,
    previous: Option<String>,
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        if let Some(scope) = self.purge.take() {
            purge_scope(&scope);
        }
        let previous = self.previous.take();
        if self.service {
            SERVICE_SCOPE.with(|cell| *cell.borrow_mut() = previous);
        } else {
            CAPTURE_SCOPE.with(|cell| *cell.borrow_mut() = previous);
        }
    }
}

/// The scope of a probe's continuous flow, for the current thread.
pub fn service_scope(scope: &str) -> ScopeGuard {
    let previous = SERVICE_SCOPE.with(|cell| cell.borrow_mut().replace(scope.to_owned()));
    ScopeGuard {
        service: true,
        purge: None,
        previous,
    }
}

/// 0.11.0 (Analyzer 2.67.65) — leaves the service scope of the current thread
/// until the guard drops: a decoding whose events are thrown away (the checks
/// of a segment at its ingestion) neither reads nor moves the contexts of the
/// flow, which follow the published decoding only.
pub fn outside_service_scope() -> ScopeGuard {
    let previous = SERVICE_SCOPE.with(|cell| cell.borrow_mut().take());
    ScopeGuard {
        service: true,
        purge: None,
        previous,
    }
}

/// The scope of one decoding, for the current thread. Under a service scope
/// it changes nothing that is read (the service scope prevails) and purges
/// nothing.
pub fn capture_scope(capture_id: &str) -> ScopeGuard {
    open_capture_scope(capture_id, true, true)
}

/// The scope of one decoding whose owner purges it (`purge_scope_of`) when
/// the decoding ends: `oiran-decode` gives each decoding a unique scope,
/// kept from one step of an incremental decoding to the next. Two decodings
/// of the same capture, even on two threads at once, never share a scope.
pub fn decoding_scope(scope: &str) -> ScopeGuard {
    open_capture_scope(scope, false, false)
}

/// Drops every UE context, K_SEAF and K_ASME of a scope that has ended.
pub fn purge_scope_of(scope: &str) {
    purge_scope(scope);
}

fn open_capture_scope(capture_id: &str, purge_on_open: bool, purge_on_close: bool) -> ScopeGuard {
    let in_service = SERVICE_SCOPE.with(|cell| cell.borrow().is_some());
    let previous = CAPTURE_SCOPE.with(|cell| cell.borrow_mut().replace(capture_id.to_owned()));
    if !in_service && purge_on_open {
        purge_scope(capture_id);
    }
    let purge = (!in_service && purge_on_close).then(|| capture_id.to_owned());
    ScopeGuard {
        service: false,
        purge,
        previous,
    }
}

fn current_scope() -> String {
    SERVICE_SCOPE
        .with(|cell| cell.borrow().as_ref().map(|scope| scope.to_owned()))
        .or_else(|| CAPTURE_SCOPE.with(|cell| cell.borrow().as_ref().map(|scope| scope.to_owned())))
        .unwrap_or_default()
}

/// 0.12.0 (Analyzer 2.67.70-a, C0, cœur OIRAN-POLARIS #16 7894435280,
/// 7894482963) — the keys are loaded and read in the CONTROL worker only.
/// - `worker_key_admission(false)`: the worker of a probe that is not
///   CONTROL; no K_SEAF / K_ASME is stored, none is read.
/// - `session_path()`: the SESSION path of any worker (PFCP, GTPv2-C, SBI
///   `nsmf` / `npcf`), even on a combined CONTROL + SESSION probe: same refusal.
/// Outside a worker (file import, tests) nothing changes. Each refusal is
/// counted (`refused_key_access`), never logged.
thread_local! {
    static WORKER_ADMITS: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static SESSION_PATH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static SESSION_PATH_ENTRIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

static REFUSED_KEY_ACCESS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Restores the previous admission of the thread when dropped.
pub struct AdmissionGuard {
    previous: Option<bool>,
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        WORKER_ADMITS.with(|cell| cell.set(self.previous));
    }
}

/// The admission of the probe worker running on this thread.
pub fn worker_key_admission(admitted: bool) -> AdmissionGuard {
    let previous = WORKER_ADMITS.with(|cell| cell.replace(Some(admitted)));
    AdmissionGuard { previous }
}

/// Leaves the SESSION path when dropped.
pub struct SessionPathGuard(());

impl Drop for SessionPathGuard {
    fn drop(&mut self) {
        SESSION_PATH.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

/// Decoding on the SESSION path until the guard drops.
pub fn session_path() -> SessionPathGuard {
    SESSION_PATH.with(|cell| cell.set(cell.get() + 1));
    SESSION_PATH_ENTRIES.with(|cell| cell.set(cell.get() + 1));
    SessionPathGuard(())
}

/// Entries on the SESSION path on this thread, since it started: shows that a
/// decoding went through it.
pub fn session_path_entries() -> u64 {
    SESSION_PATH_ENTRIES.with(std::cell::Cell::get)
}

/// Keys may be stored and read on this thread now.
pub fn keys_allowed() -> bool {
    WORKER_ADMITS.with(std::cell::Cell::get) != Some(false) && SESSION_PATH.with(std::cell::Cell::get) == 0
}

fn refuse_key_access() {
    REFUSED_KEY_ACCESS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The keys and UE contexts of the scope of a worker that is not CONTROL,
/// dropped when it starts (what a memfd handoff restored there). Each key
/// dropped counts as a refusal; returns that number.
pub fn refuse_scope_keys(scope: &str) -> usize {
    let mut keys = 0;
    lock(vault()).retain(|key, _| {
        let drop = in_scope(scope, key);
        keys += usize::from(drop);
        !drop
    });
    lock(asme_vault()).retain(|(owner, _), _| {
        let drop = owner == scope;
        keys += usize::from(drop);
        !drop
    });
    lock(ues()).retain(|key, _| !in_scope(scope, key));
    REFUSED_KEY_ACCESS.fetch_add(keys as u64, std::sync::atomic::Ordering::Relaxed);
    // 0.13.1 (C2, cœur #16 7897938119) — counted in that scope, and served.
    crate::nas_counters::count_n(scope, crate::nas_counters::Outcome::HandoffKeyDropped, keys as u64);
    keys
}

/// Stores and reads of a key refused outside the CONTROL path, since start.
pub fn refused_key_access() -> u64 {
    REFUSED_KEY_ACCESS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Refusal of a key read outside the CONTROL path (an error of the message).
pub const KEYS_NOT_ADMITTED: &str = "NAS keys are not admitted on this path: CONTROL worker only";

/// `scope` + separator + `key`: the key of a UE context or a K_SEAF.
fn scoped(scope: &str, key: &str) -> String {
    let mut out = String::with_capacity(scope.len() + 1 + key.len());
    out.push_str(scope);
    out.push(SCOPE_SEPARATOR);
    out.push_str(key);
    out
}

fn in_scope(scope: &str, key: &str) -> bool {
    key.strip_prefix(scope)
        .is_some_and(|rest| rest.starts_with(SCOPE_SEPARATOR))
}

/// Drops every UE context, K_SEAF and K_ASME of a scope (boxed keys are
/// wiped by their `Drop`).
fn purge_scope(scope: &str) {
    lock(pending()).retain(|entry| {
        let keep = entry.scope != scope;
        if !keep {
            lock(dropped()).push(entry.ticket);
        }
        keep
    });
    lock(ues()).retain(|key, _| !in_scope(scope, key));
    lock(vault()).retain(|key, _| !in_scope(scope, key));
    lock(asme_vault()).retain(|(owner, _), _| owner != scope);
}

fn vault() -> &'static Mutex<HashMap<String, SeafEntry>> {
    static VAULT: OnceLock<Mutex<HashMap<String, SeafEntry>>> = OnceLock::new();
    VAULT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Stores the K_SEAF read on the SBI for a subscriber. `supi_digits` are the
/// decimal IMSI digits of the SUPI. The caller wipes its own buffers after
/// the call; nothing is returned.
pub fn store_k_seaf(subscriber_pseudonym: &str, k_seaf: &[u8; 32], supi_digits: &[u8]) {
    if !keys_allowed() {
        refuse_key_access();
        return;
    }
    if supi_digits.is_empty() || !supi_digits.iter().all(u8::is_ascii_digit) {
        return;
    }
    let entry = SeafEntry {
        k_seaf: SessionKey::boxed_from(k_seaf),
        supi: SupiDigits(supi_digits.to_vec()),
        stored: Instant::now(),
    };
    let scope = current_scope();
    let key = scoped(&scope, subscriber_pseudonym);
    let mut vault = lock(vault());
    vault.retain(|_, entry| entry.stored.elapsed() < VAULT_TTL);
    if vault.len() >= VAULT_CAPACITY && !vault.contains_key(&key) {
        let oldest = vault
            .iter()
            .min_by_key(|(_, entry)| entry.stored)
            .map(|(name, _)| name.clone());
        if let Some(oldest) = oldest {
            vault.remove(&oldest);
        }
    }
    vault.insert(key, entry);
    // A new K_SEAF means a new authentication: the derived keys of the UEs
    // of this subscriber, in this scope, are derived again at their next
    // ciphered message.
    drop(vault);
    for (ue, state) in lock(ues()).iter_mut() {
        if in_scope(&scope, ue) && state.subscriber.as_deref() == Some(subscriber_pseudonym) {
            state.key = None;
        }
    }
    // 0.14.0 (2.68.1, r297) — the messages of this subscriber that wait in
    // this scope can be deciphered (`take_released`).
    for entry in lock(pending()).iter_mut() {
        if entry.scope == scope && entry.subscriber == subscriber_pseudonym {
            entry.ready = true;
        }
    }
}

/// 0.8.0 (Analyzer 2.55.0, OIRAN-POLARIS #14 7445493921) — the K_ASME of an
/// E-UTRAN vector, read by `decoder-diameter` in an S6a AIA, keyed by the
/// vector's RAND: the UE whose Authentication Request carries that RAND uses
/// that K_ASME, without any subscriber identity.
struct AsmeEntry {
    k_asme: Box<SessionKey>,
    stored: Instant,
}

fn asme_vault() -> &'static Mutex<HashMap<(String, [u8; 16]), AsmeEntry>> {
    static ASME: OnceLock<Mutex<HashMap<(String, [u8; 16]), AsmeEntry>>> = OnceLock::new();
    ASME.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Stores the K_ASME of one E-UTRAN vector under its RAND. The caller wipes
/// its own buffers after the call; nothing is returned.
pub fn store_k_asme(rand: &[u8; 16], k_asme: &[u8; 32]) {
    if !keys_allowed() {
        refuse_key_access();
        return;
    }
    let entry = AsmeEntry {
        k_asme: SessionKey::boxed_from(k_asme),
        stored: Instant::now(),
    };
    let scope = current_scope();
    let key = (scope.to_owned(), *rand);
    let mut vault = lock(asme_vault());
    vault.retain(|_, entry| entry.stored.elapsed() < VAULT_TTL);
    if vault.len() >= VAULT_CAPACITY && !vault.contains_key(&key) {
        let oldest = vault
            .iter()
            .min_by_key(|(_, entry)| entry.stored)
            .map(|((owner, rand), _)| (owner.to_owned(), *rand));
        if let Some(oldest) = oldest {
            vault.remove(&oldest);
        }
    }
    vault.insert(key, entry);
    drop(vault);
    for (ue, state) in lock(ues()).iter_mut() {
        if in_scope(&scope, ue) && state.rand.as_ref() == Some(rand) {
            state.key = None;
        }
    }
}

/// The NAS COUNT of one direction: the 8-bit sequence number of each
/// protected message and the overflow, incremented when it wraps.
#[derive(Default)]
struct Count {
    overflow: u16,
    last: Option<u8>,
}

impl Count {
    /// 0.9.0 (Analyzer 2.58.1, CLAUDE1 OIRAN-POLARIS #14 7454837959) — the
    /// overflow of a received sequence number, read from its distance to the
    /// last one (modulo 256):
    /// - equal: a duplicate (SCTP retransmission, packet seen by two vTAPs),
    ///   same overflow, nothing moves;
    /// - 1 to 127 ahead: the next messages; a wrap from 255 to 0 counts one
    ///   overflow;
    /// - 128 or more ahead, i.e. behind: a late or reordered packet, read in
    ///   its own window (the previous overflow when it precedes the last
    ///   wrap), and the state does not move.
    ///
    /// Until 0.8.0, any smaller number counted an overflow, so one late
    /// packet shifted the COUNT of that direction for good.
    fn observe(&mut self, sequence: u8) -> u16 {
        let Some(last) = self.last else {
            self.last = Some(sequence);
            return self.overflow;
        };
        let ahead = sequence.wrapping_sub(last);
        if ahead == 0 {
            return self.overflow;
        }
        if ahead < 128 {
            if sequence < last {
                self.overflow = self.overflow.wrapping_add(1);
            }
            self.last = Some(sequence);
            return self.overflow;
        }
        if sequence > last {
            self.overflow.saturating_sub(1)
        } else {
            self.overflow
        }
    }
}

/// 0.9.0 — every NAS message left ciphered carries one of these reasons, or
/// one of `ensure_key`'s.
const NO_UE: &str = "not deciphered: the carrier gives no UE identifier (RAN UE NGAP ID or eNB UE S1AP ID), so no UE NAS security context applies";
const NO_SEQUENCE: &str =
    "not deciphered: the NAS sequence number of the protected message is unreadable";
const NO_CONTEXT: &str =
    "not deciphered: the UE NAS security context has no ciphering algorithm or key";
const NO_PLAIN: &str = "deciphering with the UE NAS security context did not yield a valid plain NAS message: NAS COUNT, BEARER or direction mismatch";
/// 0.13.0 (C2) — the key held for this subscriber is older than the vault
/// keeps one.
pub const KEY_EXPIRED: &str = "not deciphered: the K_SEAF (or K_ASME) held for this UE has expired";
/// 0.13.0 (C2) — exact match of the key and the UE: the ngKSI of the Security
/// Mode Command must be the one of the Authentication Request.
pub const NGKSI_MISMATCH: &str =
    "not deciphered: the ngKSI of the Security Mode Command is not the one of the Authentication Request";

/// 0.13.0 (C2) — the counter of a refusal of `ensure_key`.
fn no_key_outcome(missing: &str) -> crate::nas_counters::Outcome {
    use crate::nas_counters::Outcome;
    if missing == KEYS_NOT_ADMITTED {
        Outcome::NotAdmitted
    } else if missing == KEY_EXPIRED {
        Outcome::KeyExpired
    } else if missing == NGKSI_MISMATCH {
        Outcome::NgksiMismatch
    } else {
        Outcome::NoAuthSeen
    }
}

/// 0.13.0 (C2) — how long a K_SEAF or K_ASME is held. A thread may shorten it
/// (tests only call `shorten_vault_ttl`; no `cfg(test)` here, so that the
/// output guard keeps reading this whole file).
fn vault_ttl() -> Duration {
    VAULT_TTL_OVERRIDE.with(std::cell::Cell::get).unwrap_or(VAULT_TTL)
}

thread_local! {
    static VAULT_TTL_OVERRIDE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Shortens the key lifetime seen by this thread (expiry guards).
pub fn shorten_vault_ttl(ttl: Option<Duration>) {
    VAULT_TTL_OVERRIDE.with(|cell| cell.set(ttl));
}

/// A protected 5GMM or EMM message whose inner message is unread.
fn is_ciphered(message: &NasMessage, payload: &[u8]) -> bool {
    message.status == DecodeStatus::EncryptedOrProtected
        && message.message_type.is_none()
        && payload
            .first()
            .is_some_and(|first| *first == EPD_5GMM || first & 0x0f == 0x07)
}

struct UeSecurity {
    subscriber: Option<String>,
    abba: Vec<u8>,
    cipher: Option<NasCipher>,
    // 0.7.1 — boxed, as `SeafEntry::k_seaf`.
    key: Option<Box<NasEncKey>>,
    // 0.7.1 (CLAUDE1 #14 7444365699 remark 2) — the BEARER of the first
    // successful deciphering, then the only one tried for this UE.
    bearer: Option<u8>,
    // 0.8.0 — EPS: the UE speaks EMM; its K_ASME is the one of this RAND.
    eps: bool,
    rand: Option<[u8; 16]>,
    // 0.13.0 (C2) — ngKSI of the Authentication Request and of the Security
    // Mode Command (not handed over: learnt again at the next of each).
    auth_ngksi: Option<u8>,
    command_ngksi: Option<u8>,
    uplink: Count,
    downlink: Count,
    seen: Instant,
}

impl UeSecurity {
    fn new() -> Self {
        Self {
            subscriber: None,
            // TS 33.501 Annex A.7.1: ABBA 0x0000 unless the network sends
            // another value in the Authentication Request.
            abba: vec![0x00, 0x00],
            cipher: None,
            key: None,
            bearer: None,
            eps: false,
            rand: None,
            auth_ngksi: None,
            command_ngksi: None,
            uplink: Count::default(),
            downlink: Count::default(),
            seen: Instant::now(),
        }
    }
}

/// 0.9.3 — the copy of a UE context read through (`read_through_scope`):
/// everything but the derived key.
fn inherited_context(from: &UeSecurity) -> UeSecurity {
    let count = |count: &Count| Count {
        overflow: count.overflow,
        last: count.last,
    };
    UeSecurity {
        subscriber: from.subscriber.clone(),
        abba: from.abba.clone(),
        cipher: from.cipher,
        key: None,
        bearer: from.bearer,
        eps: from.eps,
        rand: from.rand,
        auth_ngksi: from.auth_ngksi,
        command_ngksi: from.command_ngksi,
        uplink: count(&from.uplink),
        downlink: count(&from.downlink),
        seen: Instant::now(),
    }
}

fn ues() -> &'static Mutex<HashMap<String, UeSecurity>> {
    static UES: OnceLock<Mutex<HashMap<String, UeSecurity>>> = OnceLock::new();
    UES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The plain 5GMM view of a NAS PDU: the PDU itself under security header 0,
/// its payload under an integrity-only header (1 or 3), `None` otherwise.
fn plain_5gmm(payload: &[u8]) -> Option<&[u8]> {
    if payload.first() != Some(&EPD_5GMM) || payload.len() < 3 {
        return None;
    }
    match payload[1] & 0x0f {
        0 => Some(payload),
        1 | 3 if payload.len() >= 10 && payload[7] == EPD_5GMM && payload[8] & 0x0f == 0 => {
            Some(&payload[7..])
        }
        _ => None,
    }
}

/// Learns from one NAS PDU of the UE; returns the NAS COUNT overflow of a
/// protected 5GMM PDU.
fn learn(
    state: &mut UeSecurity,
    payload: &[u8],
    message: &NasMessage,
    downlink: bool,
) -> Option<u16> {
    if let Some(subscriber) = message
        .identifiers
        .iter()
        .find(|value| value.name == "subscriber_pseudonym")
    {
        if state.subscriber.as_deref() != Some(subscriber.value.as_str()) {
            state.subscriber = Some(subscriber.value.clone());
            state.key = None;
        }
    }
    let mut overflow = None;
    let header = payload.get(1).map_or(0, |octet| octet & 0x0f);
    if payload.first() == Some(&EPD_5GMM) && (1..=4).contains(&header) && payload.len() >= 7 {
        // A Security Mode Command under header 3 starts a new NAS security
        // context: both counts restart (TS 24.501 §4.4.3.1).
        if header == 3 && payload.get(9) == Some(&0x5d) {
            state.uplink = Count::default();
            state.downlink = Count::default();
        }
        let count = if downlink {
            &mut state.downlink
        } else {
            &mut state.uplink
        };
        overflow = Some(count.observe(payload[6]));
    }
    if let Some(plain) = plain_5gmm(payload) {
        match plain[2] {
            // Authentication Request: ngKSI, then ABBA (LV), TS 24.501 §8.2.1.
            0x56 if plain.len() >= 5 => {
                // 0.13.0 (C2) — ngKSI: the low half of the octet after the
                // message type (TSC and key set identifier).
                if state.auth_ngksi != Some(plain[3] & 0x0f) {
                    state.auth_ngksi = Some(plain[3] & 0x0f);
                    state.key = None;
                }
                let length = usize::from(plain[4]);
                if let Some(abba) = plain.get(5..5 + length) {
                    if abba.len() >= 2 && state.abba != abba {
                        state.abba = abba.to_vec();
                        state.key = None;
                    }
                }
            }
            // Security Mode Command: selected NAS security algorithms,
            // ciphering in the high nibble, TS 24.501 §8.2.25.
            0x5d if plain.len() >= 4 => {
                state.cipher = NasCipher::from_identity(plain[3] >> 4);
                // 0.13.0 (C2) — ngKSI after the selected algorithms.
                state.command_ngksi = plain.get(4).map(|octet| octet & 0x0f);
                state.key = None;
            }
            _ => {}
        }
    }
    if let Some(eps) = learn_eps(state, payload, downlink) {
        overflow = Some(eps);
    }
    overflow
}

/// 0.8.0 (Analyzer 2.55.0) — EPS: an EMM PDU (protocol discriminator 7).
/// Returns the NAS COUNT overflow of a protected EMM PDU; learns the RAND of
/// the Authentication Request (TS 24.301 §8.2.7) and the EEA of the Security
/// Mode Command (§8.2.20).
fn learn_eps(state: &mut UeSecurity, payload: &[u8], downlink: bool) -> Option<u16> {
    let first = *payload.first()?;
    if first & 0x0f != 0x07 {
        return None;
    }
    state.eps = true;
    let header = first >> 4;
    let mut overflow = None;
    if (1..=4).contains(&header) && payload.len() >= 6 {
        // A Security Mode Command under header 3 starts a new EPS security
        // context: both counts restart.
        if header == 3 && payload.get(6) == Some(&0x07) && payload.get(7) == Some(&0x5d) {
            state.uplink = Count::default();
            state.downlink = Count::default();
        }
        let count = if downlink {
            &mut state.downlink
        } else {
            &mut state.uplink
        };
        overflow = Some(count.observe(payload[5]));
    }
    let plain = match header {
        0 => payload,
        1 | 3 if payload.len() >= 8 && payload[6] == 0x07 => &payload[6..],
        _ => return overflow,
    };
    match plain.get(1) {
        // Authentication Request: NAS KSI, RAND (16 octets), AUTN (LV).
        Some(0x52) if plain.len() >= 19 => {
            let mut rand = [0u8; 16];
            rand.copy_from_slice(&plain[3..19]);
            if state.rand != Some(rand) {
                state.rand = Some(rand);
                state.key = None;
            }
        }
        // Security Mode Command: selected NAS security algorithms, the EEA
        // in bits 7 to 5.
        Some(0x5d) if plain.len() >= 3 => {
            state.cipher = NasCipher::from_identity((plain[2] >> 4) & 0x07);
            state.key = None;
        }
        _ => {}
    }
    overflow
}

/// Derives K_NASenc for the UE when it is not already known.
fn ensure_key(state: &mut UeSecurity) -> Result<(), &'static str> {
    let Some(cipher) = state.cipher else {
        return Err("no Security Mode Command seen for this UE: NAS ciphering algorithm unknown");
    };
    if !keys_allowed() {
        refuse_key_access();
        state.key = None;
        return Err(KEYS_NOT_ADMITTED);
    }
    if state.key.is_some() {
        return Ok(());
    }
    if state.eps {
        let Some(rand) = state.rand else {
            return Err(
                "no Authentication Request (RAND) seen for this UE: its K_ASME cannot be found",
            );
        };
        let vault = lock(asme_vault());
        let entry = vault
            .get(&(current_scope(), rand))
            .or_else(|| read_through().and_then(|scope| vault.get(&(scope, rand))));
        let Some(entry) = entry else {
            return Err("no K_ASME read in an S6a AIA for this RAND");
        };
        if entry.stored.elapsed() >= vault_ttl() {
            return Err(KEY_EXPIRED);
        }
        state.key = Some(k_nas_enc_eps_boxed(&entry.k_asme, cipher));
        return Ok(());
    }
    let Some(subscriber) = state.subscriber.as_deref() else {
        return Err("no SUCI (null scheme) seen for this UE: its K_SEAF cannot be found");
    };
    if let (Some(authenticated), Some(commanded)) = (state.auth_ngksi, state.command_ngksi) {
        if authenticated != commanded {
            return Err(NGKSI_MISMATCH);
        }
    }
    let vault = lock(vault());
    let entry = vault
        .get(&scoped(&current_scope(), subscriber))
        .or_else(|| read_through().and_then(|scope| vault.get(&scoped(&scope, subscriber))));
    let Some(entry) = entry else {
        return Err(NO_K_SEAF);
    };
    if entry.stored.elapsed() >= vault_ttl() {
        return Err(KEY_EXPIRED);
    }
    let Ok(supi) = std::str::from_utf8(&entry.supi.0) else {
        return Err("SUPI of the stored K_SEAF is not decimal");
    };
    let k_amf = k_amf_from_k_seaf(&entry.k_seaf, supi, &state.abba);
    state.key = Some(k_nas_enc_5g_boxed(&k_amf, cipher));
    Ok(())
}

/// Decodes a NAS PDU seen on the N2 association of `ue` (gNB address and RAN
/// UE NGAP ID; `None` when unknown), learns the UE's NAS security context
/// from it and, for a ciphered 5GMM message, deciphers it with that context
/// when it is complete. Without a complete context the message stays
/// « Protected 5GMM message » and its error says what is missing.
pub fn decode_tracked(
    ue: Option<&str>,
    downlink: bool,
    payload: &[u8],
    source_offset: usize,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    let mut message = decode_with_offset(payload, source_offset, pseudonym_key);
    let Some(ue) = ue else {
        if is_ciphered(&message, payload) {
            message.errors.push(NO_UE.into());
            crate::nas_counters::count(&current_scope(), crate::nas_counters::Outcome::NoUe);
        }
        return message;
    };
    let carrier = ue;
    let ue = scoped(&current_scope(), ue);
    let ue = ue.as_str();
    let mut ues = lock(ues());
    if !ues.contains_key(ue) {
        // 0.9.3 — a UE known only in the read-through scope: its context is
        // copied, never shared.
        let inherited = read_through()
            .and_then(|scope| ues.get(&scoped(&scope, carrier)).map(inherited_context));
        if let Some(context) = inherited {
            ues.insert(ue.to_owned(), context);
        }
    }
    if !ues.contains_key(ue) {
        ues.retain(|_, state| state.seen.elapsed() < UE_TTL);
        if ues.len() >= UE_CAPACITY {
            let oldest = ues
                .iter()
                .min_by_key(|(_, state)| state.seen)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                ues.remove(&oldest);
            }
        }
    }
    let state = ues.entry(ue.to_owned()).or_insert_with(UeSecurity::new);
    state.seen = Instant::now();
    let overflow = learn(state, payload, &message, downlink);
    if !is_ciphered(&message, payload) {
        return message;
    }
    let scope = current_scope();
    let Some(overflow) = overflow else {
        message.errors.push(NO_SEQUENCE.into());
        crate::nas_counters::count(&scope, crate::nas_counters::Outcome::DecipherFailed);
        return message;
    };
    if let Err(missing) = ensure_key(state) {
        // 0.14.0 (Analyzer 2.68.1, cœur #17 r297, voie b) — only the K_SEAF
        // is missing, in the worker's service scope: the message waits for
        // it, in memory, and is deciphered when it arrives.
        if missing == NO_K_SEAF && in_service_scope() {
            let subscriber = state.subscriber.clone().unwrap_or_default();
            park(&scope, ue, &subscriber, payload, source_offset, downlink, overflow);
            // The protected copy is the one the direct path emits without a
            // key (same event, same reason): the wait shows in the counters.
            message.errors.push(missing.into());
            return message;
        }
        message.errors.push(missing.into());
        crate::nas_counters::count(&scope, no_key_outcome(missing));
        return message;
    }
    match decipher_with_state(state, payload, source_offset, overflow, downlink, pseudonym_key) {
        Some(deciphered) => {
            crate::nas_counters::count(&scope, crate::nas_counters::Outcome::Deciphered);
            deciphered
        }
        None if state.key.is_none() || state.cipher.is_none() => {
            message.errors.push(NO_CONTEXT.into());
            crate::nas_counters::count(&scope, crate::nas_counters::Outcome::DecipherFailed);
            message
        }
        None => {
            message.errors.push(NO_PLAIN.into());
            crate::nas_counters::count(&scope, crate::nas_counters::Outcome::DecipherFailed);
            message
        }
    }
}

/// The deciphering of one ciphered message with the UE's context, at the
/// overflow observed when it was seen (0.14.0: shared by the direct path and
/// the release of a waiting message). `None` without a key or a plain result.
fn decipher_with_state(
    state: &mut UeSecurity,
    payload: &[u8],
    source_offset: usize,
    overflow: u16,
    downlink: bool,
    pseudonym_key: &PseudonymKey,
) -> Option<NasMessage> {
    let (Some(cipher), Some(key)) = (state.cipher, state.key.as_deref()) else {
        return None;
    };
    // BEARER: the NAS connection identifier of 3GPP access. Open5GS and
    // UERANSIM use 1, a strict reading of TS 33.501 §6.4.3.1 gives 0: both
    // are tried until one deciphers a valid plain NAS message, then only that
    // one for this UE (0.7.1).
    let candidates: Vec<u8> = match state.bearer {
        Some(bearer) => vec![bearer],
        // EPS: BEARER 0 (Open5GS, srsRAN), then 1.
        None if state.eps => vec![0, 1],
        None => vec![1, 0],
    };
    // 0.9.0 — the observed overflow first, then its neighbours: a wrap
    // missed with lost packets (one ahead) or a late packet across a wrap
    // (one behind). A success one ahead becomes the overflow of that
    // direction.
    let overflows = [
        Some(overflow),
        overflow.checked_add(1),
        overflow.checked_sub(1),
    ];
    for candidate in overflows.into_iter().flatten() {
        for &bearer in &candidates {
            let context = NasCipherContext {
                cipher,
                key,
                overflow: candidate,
                bearer,
                direction: u8::from(downlink),
            };
            let deciphered =
                decode_deciphered_with_offset(payload, source_offset, &context, pseudonym_key);
            // 0.9.2 — un clair ESM n'est retenu qu'au COUNT observé : son
            // contrôle d'en-tête est plus faible qu'un EMM, les débordements
            // voisins multiplieraient les faux clairs.
            let esm = deciphered.epd & 0x0f == crate::EPD_EPS_SM;
            if deciphered.message_type.is_some() && (!esm || candidate == overflow) {
                state.bearer = Some(bearer);
                if candidate > overflow {
                    let count = if downlink {
                        &mut state.downlink
                    } else {
                        &mut state.uplink
                    };
                    count.overflow = candidate;
                }
                return Some(deciphered);
            }
        }
    }
    None
}

/// 0.14.0 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297, voie b) — at most
/// this many messages wait for their key in one scope; the oldest one leaves
/// as `NO_AUTH_SEEN` when another arrives.
pub const PENDING_CAPACITY: usize = 1024;

const NO_K_SEAF: &str = "no K_SEAF read on the SBI for this subscriber";

/// 0.14.0 — a ciphered message waiting for its subscriber's K_SEAF: the
/// ciphered bytes and what its deciphering needs, in memory only. No
/// `Debug`, `Clone` nor serde: it is never written, logged or handed over.
struct Pending {
    ticket: u64,
    scope: String,
    ue: String,
    subscriber: String,
    payload: Vec<u8>,
    source_offset: usize,
    downlink: bool,
    overflow: u16,
    ready: bool,
}

fn pending() -> &'static Mutex<std::collections::VecDeque<Pending>> {
    static PENDING: OnceLock<Mutex<std::collections::VecDeque<Pending>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
}

fn dropped() -> &'static Mutex<Vec<u64>> {
    static DROPPED: OnceLock<Mutex<Vec<u64>>> = OnceLock::new();
    DROPPED.get_or_init(|| Mutex::new(Vec::new()))
}

static NEXT_TICKET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

thread_local! {
    static PARKED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn in_service_scope() -> bool {
    SERVICE_SCOPE.with(|cell| cell.borrow().is_some())
}

/// Puts a message in wait, in arrival order; at the bound the oldest one of
/// the scope leaves as `NO_AUTH_SEEN`.
fn park(scope: &str, ue: &str, subscriber: &str, payload: &[u8], source_offset: usize, downlink: bool, overflow: u16) {
    let mut all = lock(pending());
    if all.iter().filter(|entry| entry.scope == scope).count() >= PENDING_CAPACITY {
        if let Some(position) = all.iter().position(|entry| entry.scope == scope) {
            if let Some(old) = all.remove(position) {
                crate::nas_counters::count(scope, crate::nas_counters::Outcome::NoAuthSeen);
                lock(dropped()).push(old.ticket);
            }
        }
    }
    let ticket = NEXT_TICKET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    all.push_back(Pending {
        ticket,
        scope: scope.to_owned(),
        ue: ue.to_owned(),
        subscriber: subscriber.to_owned(),
        payload: payload.to_vec(),
        source_offset,
        downlink,
        overflow,
        ready: false,
    });
    PARKED.with(|cell| cell.set(Some(ticket)));
}

/// 0.14.0 — the ticket of the message the last `decode_tracked` call on this
/// thread put in wait, if any (the carrier keeps what rebuilds its event).
pub fn take_parked_ticket() -> Option<u64> {
    PARKED.with(std::cell::Cell::take)
}

/// 0.14.0 — tickets of waiting messages that left without being deciphered
/// (bound, purge, no context): their carrier forgets them.
pub fn take_dropped_tickets() -> Vec<u64> {
    std::mem::take(&mut *lock(dropped()))
}

/// 0.14.0 — messages waiting in `scope` (deciphered or dropped ones excluded).
pub fn pending_count(scope: &str) -> u64 {
    lock(pending()).iter().filter(|entry| entry.scope == scope).count() as u64
}

/// 0.14.0 — a waiting message, deciphered now that its K_SEAF is known.
pub struct Released {
    pub ticket: u64,
    pub message: NasMessage,
}

/// 0.14.0 — deciphers the messages of the current scope whose K_SEAF has
/// arrived, in their arrival order (the order of the capture), never by
/// time. Each counts as deciphered, or as failed and dropped.
pub fn take_released(pseudonym_key: &PseudonymKey) -> Vec<Released> {
    let scope = current_scope();
    let ready: Vec<Pending> = {
        let mut all = lock(pending());
        let mut kept = std::collections::VecDeque::with_capacity(all.len());
        let mut ready = Vec::new();
        for entry in all.drain(..) {
            if entry.ready && entry.scope == scope {
                ready.push(entry);
            } else {
                kept.push_back(entry);
            }
        }
        *all = kept;
        ready
    };
    let mut out = Vec::new();
    for entry in ready {
        let mut ues = lock(ues());
        let Some(state) = ues.get_mut(&entry.ue) else {
            crate::nas_counters::count(&scope, crate::nas_counters::Outcome::NoAuthSeen);
            lock(dropped()).push(entry.ticket);
            continue;
        };
        if let Err(missing) = ensure_key(state) {
            crate::nas_counters::count(&scope, no_key_outcome(missing));
            lock(dropped()).push(entry.ticket);
            continue;
        }
        match decipher_with_state(state, &entry.payload, entry.source_offset, entry.overflow, entry.downlink, pseudonym_key) {
            Some(message) => {
                crate::nas_counters::count(&scope, crate::nas_counters::Outcome::Deciphered);
                out.push(Released { ticket: entry.ticket, message });
            }
            None => {
                crate::nas_counters::count(&scope, crate::nas_counters::Outcome::DecipherFailed);
                lock(dropped()).push(entry.ticket);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use event_schema::pseudonym_subscriber_digits;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// K_SEAF and SUPI of the srsRAN KDF vector `test_generate_k_amf`
    /// (K_AMF 46237e…, checked in `nas_crypto`). Fabricated data only.
    const K_SEAF: &str = "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548";
    const SUPI: &[u8] = b"901700000021309";

    fn k_seaf() -> [u8; 32] {
        let mut key = [0u8; 32];
        key.copy_from_slice(&hex(K_SEAF));
        key
    }

    /// Registration Request carrying the SUCI (null scheme) of SUPI
    /// 901700000021309 (MCC 901, MNC 70, MSIN 0000021309).
    fn registration_request() -> Vec<u8> {
        let suci = [
            0x01, 0x09, 0xf1, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x31, 0x90,
        ];
        let mut payload = vec![0x7e, 0x00, 0x41, 0x79, 0x00, suci.len() as u8];
        payload.extend(suci);
        payload
    }

    /// Authentication Request (plain): ngKSI 0, ABBA 0x0000.
    const AUTHENTICATION_REQUEST: [u8; 7] = [0x7e, 0x00, 0x56, 0x00, 0x02, 0x00, 0x00];

    /// Security Mode Command under header 3 (new context), sequence 0:
    /// 128-NEA2 / 128-NIA2, ngKSI 0, replayed UE security capabilities.
    const SECURITY_MODE_COMMAND: [u8; 15] = [
        0x7e, 0x03, 0x11, 0x22, 0x33, 0x44, 0x00, 0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xf0, 0xf0,
    ];

    /// Configuration Update Command (7e0054) ciphered with 128-NEA2 under
    /// K_NASenc derived from the K_SEAF above (ABBA 0x0000), downlink NAS
    /// COUNT 1, BEARER 1 then 0. Computed by the independent Python
    /// reference checked against the 3GPP / ETSI-SAGE test sets.
    fn ciphered_cuc(bearer: u8) -> Vec<u8> {
        let mut payload = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        payload.extend(hex(if bearer == 1 { "6c7626" } else { "162795" }));
        payload
    }

    /// 0.7.0 — fabricated flow, no lab key: K_SEAF stored as read on the SBI,
    /// then on N2 the Registration Request (SUCI), the Authentication Request
    /// (ABBA), the Security Mode Command (NEA2) and a ciphered downlink 5GMM
    /// message, deciphered with the UE's context.
    #[test]
    fn decode_tracked_deciphers_with_the_ue_context_0_7_0() {
        let key = PseudonymKey::from_bytes([0x5a; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        for (ue, bearer) in [("10.0.0.1|0.7.0-a", 1u8), ("10.0.0.1|0.7.0-b", 0)] {
            let request = decode_tracked(Some(ue), false, &registration_request(), 0, &key);
            assert!(request
                .identifiers
                .iter()
                .any(|value| value.name == "subscriber_pseudonym" && value.value == subscriber));
            decode_tracked(Some(ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            let command = decode_tracked(Some(ue), true, &SECURITY_MODE_COMMAND, 0, &key);
            assert_eq!(command.message_name, "Security Mode Command");
            let message = decode_tracked(Some(ue), true, &ciphered_cuc(bearer), 0, &key);
            assert_eq!(
                message.message_name, "Configuration Update Command",
                "bearer {bearer}"
            );
            assert!(message
                .identifiers
                .iter()
                .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
        }
    }

    /// 0.12.0 (Analyzer 2.67.70-a, C0, cœur #16 7894435280, 7894482963) —
    /// the keys are stored and read in the CONTROL worker only: a worker that
    /// is not CONTROL stores none and reads none, and neither does the SESSION
    /// path of a combined CONTROL + SESSION worker. Each refusal is counted.
    #[test]
    fn keys_are_loaded_and_read_only_on_the_control_path_c0() {
        let key = PseudonymKey::from_bytes([0x3c; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let flow = |ue: &str| {
            decode_tracked(Some(ue), false, &registration_request(), 0, &key);
            decode_tracked(Some(ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(Some(ue), true, &SECURITY_MODE_COMMAND, 0, &key);
            decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key)
        };
        let deciphered = |message: &NasMessage| message.message_name == "Configuration Update Command";
        // Worker not CONTROL: the K_SEAF is not stored, nothing deciphers.
        {
            let _scope = service_scope("continuous-c0-session");
            let _admission = worker_key_admission(false);
            let before = refused_key_access();
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            assert!(lock(vault()).keys().all(|name| !in_scope("continuous-c0-session", name)));
            let message = flow("10.0.0.1|c0-session");
            assert!(!deciphered(&message));
            assert!(message.errors.iter().any(|error| error == KEYS_NOT_ADMITTED));
            assert!(refused_key_access() >= before + 2);
        }
        // CONTROL worker: stored and deciphered.
        {
            let _scope = service_scope("continuous-c0-control");
            let _admission = worker_key_admission(true);
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            assert!(deciphered(&flow("10.0.0.1|c0-control")));
            // Combined probe, SESSION path: nothing stored, nothing read, even
            // though this worker is CONTROL and holds the key.
            let session = session_path();
            let before = refused_key_access();
            store_k_asme(&[0x11; 16], &k_seaf());
            assert!(lock(asme_vault()).keys().all(|(scope, rand)| scope != "continuous-c0-control" || rand != &[0x11; 16]));
            let message = flow("10.0.0.1|c0-control-session");
            assert!(!deciphered(&message));
            assert!(refused_key_access() >= before + 2);
            drop(session);
            assert!(keys_allowed());
            assert!(deciphered(&flow("10.0.0.1|c0-control-after")));
        }
        // Outside a worker (file import): unchanged.
        assert!(keys_allowed());
        purge_scope_of("continuous-c0-control");
        purge_scope_of("continuous-c0-session");
    }

    /// 0.12.0 (C0, cœur #16 7894842005) — the key of a file import stays in
    /// the scope of that import: a continuous scope never sees it, while the
    /// import runs or after it. And what a handoff restored in the scope of a
    /// worker that is not CONTROL is dropped at its start, each key counted.
    #[test]
    fn a_file_import_key_is_never_visible_in_a_continuous_scope_c0() {
        let key = PseudonymKey::from_bytes([0x4d; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let flow = |ue: &str| {
            decode_tracked(Some(ue), false, &registration_request(), 0, &key);
            decode_tracked(Some(ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(Some(ue), true, &SECURITY_MODE_COMMAND, 0, &key);
            decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key).message_name
        };
        let import = decoding_scope("c0-file-import");
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        assert_eq!(flow("10.0.0.1|c0-import"), "Configuration Update Command", "the import deciphers its own NAS");
        {
            let _continuous = service_scope("continuous-c0-file");
            let _admission = worker_key_admission(true);
            assert_eq!(flow("10.0.0.1|c0-continuous-during"), "Protected 5GMM message");
        }
        drop(import);
        purge_scope_of("c0-file-import");
        {
            let _continuous = service_scope("continuous-c0-file");
            let _admission = worker_key_admission(true);
            assert_eq!(flow("10.0.0.1|c0-continuous-after"), "Protected 5GMM message");
        }
        // Handoff restored into a non-CONTROL scope: dropped and counted.
        {
            let _restored = service_scope("continuous-c0-restored");
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            store_k_asme(&[0x22; 16], &k_seaf());
        }
        let before = refused_key_access();
        assert_eq!(refuse_scope_keys("continuous-c0-restored"), 2);
        assert!(refused_key_access() >= before + 2);
        // 0.13.1 (C2) — counted in that scope, nowhere else.
        assert_eq!(crate::nas_counters::of("continuous-c0-restored").handoff_keys_dropped, 2);
        assert_eq!(crate::nas_counters::of("continuous-c0-file").handoff_keys_dropped, 0);
        assert!(lock(vault()).keys().all(|name| !in_scope("continuous-c0-restored", name)));
        purge_scope_of("continuous-c0-file");
    }

    /// 0.14.0 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297, voie b) — in
    /// the worker's service scope, a ciphered message that only lacks its
    /// K_SEAF waits for it (`nas_pending_key`), in arrival order, and is
    /// deciphered when the key arrives; at the bound the oldest one leaves as
    /// NO_AUTH_SEEN and its ticket is dropped. Outside a service scope (a
    /// segment check, a file import) nothing waits: NO_AUTH_SEEN at once.
    #[test]
    fn waiting_nas_are_deciphered_when_their_key_arrives_and_leave_at_the_bound_2_68_1() {
        use crate::nas_counters::of;
        let key = PseudonymKey::from_bytes([0x72; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let ue = "10.0.0.4|wait";
        let prepare = || {
            decode_tracked(Some(ue), false, &registration_request(), 0, &key);
            decode_tracked(Some(ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(Some(ue), true, &SECURITY_MODE_COMMAND, 0, &key);
        };
        {
            let scope = "continuous-wait-2-68-1";
            let _scope = service_scope(scope);
            let _admission = worker_key_admission(true);
            prepare();
            let mut tickets = Vec::new();
            for _ in 0..3 {
                decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
                tickets.push(take_parked_ticket().expect("parked"));
            }
            assert!(tickets.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!((of(scope).pending_key, of(scope).no_auth_seen), (3, 0));
            assert!(take_released(&key).is_empty(), "no key yet");
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            let released = take_released(&key);
            assert_eq!(released.iter().map(|entry| entry.ticket).collect::<Vec<_>>(), tickets, "arrival order");
            assert!(released.iter().all(|entry| entry.message.message_name == "Configuration Update Command"));
            assert_eq!((of(scope).deciphered, of(scope).pending_key), (3, 0));
            purge_scope_of(scope);
        }
        {
            let scope = "continuous-bound-2-68-1";
            let _scope = service_scope(scope);
            let _admission = worker_key_admission(true);
            prepare();
            take_dropped_tickets();
            let mut first = None;
            for index in 0..=PENDING_CAPACITY {
                decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
                let ticket = take_parked_ticket();
                if index == 0 {
                    first = ticket;
                }
            }
            assert_eq!((of(scope).pending_key, of(scope).no_auth_seen), (PENDING_CAPACITY as u64, 1));
            // Other tests run in parallel and may drop tickets of their own.
            assert!(take_dropped_tickets().contains(&first.unwrap()), "the oldest leaves");
            purge_scope_of(scope);
            assert_eq!(of(scope).pending_key, 0);
            assert!(take_dropped_tickets().len() >= PENDING_CAPACITY, "a purge drops every waiting message");
        }
        {
            // Appariement exact : la K_SEAF d'un abonné ne libère que ses NAS,
            // jamais ceux d'un autre abonné en attente au même moment.
            let scope = "continuous-pairing-2-68-1";
            let _scope = service_scope(scope);
            let _admission = worker_key_admission(true);
            let other_supi: &[u8] = b"901700000021308";
            let mut other_request = registration_request();
            let last = other_request.len() - 1;
            other_request[last] = 0x80;
            let other_ue = "10.0.0.4|wait-other";
            prepare();
            decode_tracked(Some(other_ue), false, &other_request, 0, &key);
            decode_tracked(Some(other_ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(Some(other_ue), true, &SECURITY_MODE_COMMAND, 0, &key);
            decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
            let mine = take_parked_ticket().expect("parked");
            decode_tracked(Some(other_ue), true, &ciphered_cuc(1), 0, &key);
            let other = take_parked_ticket().expect("parked");
            assert_ne!(pseudonym_subscriber_digits(&key, other_supi), subscriber);
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            let released: Vec<u64> = take_released(&key).iter().map(|entry| entry.ticket).collect();
            assert_eq!(released, vec![mine], "only the NAS of the subscriber whose key arrived");
            assert_eq!(of(scope).pending_key, 1, "the other subscriber still waits");
            assert!(!released.contains(&other));
            purge_scope_of(scope);
        }
        {
            let scope = "sha256:capture-2-68-1";
            let _scope = capture_scope(scope);
            let _admission = worker_key_admission(true);
            prepare();
            let message = decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
            assert!(take_parked_ticket().is_none());
            assert!(message.errors.iter().any(|error| error == NO_K_SEAF));
            assert_eq!((of(scope).pending_key, of(scope).no_auth_seen), (0, 1));
        }
    }

    /// 0.14.0 (Analyzer 2.68.1, cœur #17 r297) — a waiting NAS lives in memory
    /// only: the code of this module writes no file and logs nothing,
    /// `Pending` derives nothing that copies or prints it, and the memfd
    /// handoff to the next process carries no waiting message.
    #[test]
    fn waiting_nas_are_never_written_logged_or_handed_over_2_68_1() {
        let code = include_str!("nas_keys.rs").split("#[cfg(test)]").next().unwrap();
        for word in ["std::fs", "fs::", "File::", "OpenOptions", "eprintln!", "println!", "dbg!"] {
            assert!(!code.contains(word), "nas_keys.rs: {word}");
        }
        let lines: Vec<&str> = code.lines().collect();
        let at = lines.iter().position(|line| line.starts_with("struct Pending")).expect("struct Pending");
        assert!(lines[..at].iter().rev().take_while(|line| line.starts_with("///") || line.starts_with("#[")).all(|line| !line.starts_with("#[derive")), "Pending derives nothing");
        let handoff = include_str!("nas_keys/handoff.rs").split("#[cfg(test)]").next().unwrap();
        assert!(!handoff.contains("pending") && !handoff.contains("Pending"), "the handoff carries no waiting message");
    }

    /// 0.13.0 (Analyzer 2.67.70-b, C2, cœur #16 7894377314) — the key and the
    /// UE match by exact identifiers: the ngKSI of the Security Mode Command
    /// must be the one of the Authentication Request (NGKSI_MISMATCH), an
    /// expired K_SEAF deciphers nothing (KEY_EXPIRED), and every protected
    /// message is counted in its scope with its reason. Never a plain message
    /// without a key (false positive).
    #[test]
    fn nas_is_deciphered_only_with_its_exact_key_and_every_outcome_is_counted_c2() {
        use crate::nas_counters::{of, NasCounters};
        let key = PseudonymKey::from_bytes([0x71; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let mut command_ngksi_1 = SECURITY_MODE_COMMAND;
        command_ngksi_1[11] = 0x01;
        let flow = |ue: &str, command: &[u8], ciphered: &[u8]| {
            decode_tracked(Some(ue), false, &registration_request(), 0, &key);
            decode_tracked(Some(ue), true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(Some(ue), true, command, 0, &key);
            decode_tracked(Some(ue), true, ciphered, 0, &key)
        };
        let deciphered = |message: &NasMessage| message.message_name == "Configuration Update Command";
        let scope = "continuous-c2-counters";
        let _scope = service_scope(scope);
        let _admission = worker_key_admission(true);
        // No K_SEAF yet: nothing deciphered. 0.14.0 (2.68.1, r297 voie b) —
        // in the worker's service scope the message waits for its key.
        let message = flow("10.0.0.3|c2-none", &SECURITY_MODE_COMMAND, &ciphered_cuc(1));
        assert!(!deciphered(&message) && message.identifiers.iter().all(|value| value.value != "deciphered"), "false positive without a key");
        assert!(message.errors.iter().any(|error| error == NO_K_SEAF), "the protected copy is the direct path's");
        assert_eq!(of(scope), NasCounters { pending_key: 1, ..NasCounters::default() });
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        // The key arrives: the waiting message is deciphered.
        let released = take_released(&key);
        assert_eq!(released.len(), 1);
        assert!(deciphered(&released[0].message));
        assert_eq!(of(scope), NasCounters { deciphered: 1, ..NasCounters::default() });
        // ngKSI of the command differs from the one of the authentication.
        let message = flow("10.0.0.3|c2-ngksi", &command_ngksi_1, &ciphered_cuc(1));
        assert!(!deciphered(&message));
        assert!(message.errors.iter().any(|error| error == NGKSI_MISMATCH));
        assert_eq!(of(scope).ngksi_mismatch, 1);
        // Exact match: deciphered and counted.
        assert!(deciphered(&flow("10.0.0.3|c2-exact", &SECURITY_MODE_COMMAND, &ciphered_cuc(1))));
        assert_eq!(of(scope).deciphered, 2);
        // A context held, no plain NAS out of it: DecipherFailed.
        let mut broken = ciphered_cuc(1);
        let last = broken.len() - 1;
        broken[last] ^= 0xa5;
        broken[last - 1] ^= 0x5a;
        let message = flow("10.0.0.3|c2-broken", &SECURITY_MODE_COMMAND, &broken);
        if !deciphered(&message) && message.errors.iter().any(|error| error == NO_PLAIN) {
            assert_eq!(of(scope).decipher_failed, 1);
        }
        // Expired key: KEY_EXPIRED, never deciphered.
        shorten_vault_ttl(Some(Duration::ZERO));
        let message = flow("10.0.0.3|c2-expired", &SECURITY_MODE_COMMAND, &ciphered_cuc(1));
        shorten_vault_ttl(None);
        assert!(!deciphered(&message));
        assert!(message.errors.iter().any(|error| error == KEY_EXPIRED));
        assert_eq!(of(scope).key_expired, 1);
        // No UE identifier.
        decode_tracked(None, true, &ciphered_cuc(1), 0, &key);
        assert_eq!(of(scope).no_ue, 1);
        // Not CONTROL: NOT_ADMITTED.
        {
            let _refused = worker_key_admission(false);
            assert!(!deciphered(&flow("10.0.0.3|c2-refused", &SECURITY_MODE_COMMAND, &ciphered_cuc(1))));
        }
        assert_eq!(of(scope).not_admitted, 1);
        // 0.14.0 — NGKSI_MISMATCH, KEY_EXPIRED, NOT_ADMITTED; the message that
        // waited for its K_SEAF was deciphered when the key arrived.
        assert_eq!(of(scope).ciphered_no_key(), 3);
        // Another scope counts nothing of these.
        assert_eq!(of("continuous-c2-elsewhere"), NasCounters::default());
        purge_scope_of(scope);
    }

    /// 0.7.0 — without the K_SEAF of the subscriber, or without a Security
    /// Mode Command, or without a known UE, the message stays protected and
    /// its error names what is missing.
    #[test]
    fn decode_tracked_says_what_is_missing_0_7_0() {
        let key = PseudonymKey::from_bytes([0x6b; 32]);
        let ue = "10.0.0.1|0.7.0-missing";
        let no_command = decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
        assert_eq!(no_command.message_name, "Protected 5GMM message");
        assert!(no_command
            .errors
            .iter()
            .any(|error| error.contains("no Security Mode Command")));
        decode_tracked(Some(ue), false, &registration_request(), 0, &key);
        decode_tracked(Some(ue), true, &SECURITY_MODE_COMMAND, 0, &key);
        let no_key = decode_tracked(Some(ue), true, &ciphered_cuc(1), 0, &key);
        assert_eq!(no_key.message_name, "Protected 5GMM message");
        assert!(no_key
            .errors
            .iter()
            .any(|error| error.contains("no K_SEAF")));
        let no_ue = decode_tracked(None, true, &ciphered_cuc(1), 0, &key);
        assert_eq!(no_ue.message_name, "Protected 5GMM message");
    }

    /// 0.7.1 (CLAUDE1 #14 7444365699 remark 2) — once a UE deciphers with a
    /// BEARER, only that BEARER is tried: a message ciphered with the other
    /// one stays protected (NAS COUNT 2, ciphertexts from the Python
    /// reference).
    #[test]
    fn bearer_is_frozen_per_ue_after_the_first_success_0_7_1() {
        let key = PseudonymKey::from_bytes([0x7c; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        let ue = Some("10.0.0.1|0.7.1-bearer");
        decode_tracked(ue, false, &registration_request(), 0, &key);
        decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
        decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
        let first = decode_tracked(ue, true, &ciphered_cuc(1), 0, &key);
        assert_eq!(first.message_name, "Configuration Update Command");
        let mut other_bearer = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        other_bearer.extend(hex("411cda"));
        let second = decode_tracked(ue, true, &other_bearer, 0, &key);
        assert_eq!(second.message_name, "Protected 5GMM message");
    }

    /// 0.7.1 (CLAUDE1 #14 7444365699 remark 1) — the stored keys are boxed:
    /// the tables move pointers, never key bytes.
    #[test]
    fn stored_keys_are_boxed_0_7_1() {
        let source = include_str!("nas_keys.rs");
        let production = &source[..source.find("#[cfg(test)]").unwrap()];
        assert!(production.contains("    k_seaf: Box<SessionKey>,"));
        assert!(production.contains("    key: Option<Box<NasEncKey>>,"));
        assert!(production.contains("    k_asme: Box<SessionKey>,"));
    }

    /// 0.8.0 (Analyzer 2.55.0, OIRAN-POLARIS #14 7445493921) — fabricated EPS
    /// flow, no lab key: K_ASME of the srsRAN KDF vector stored under a RAND
    /// (as read in an S6a AIA), then the Authentication Request carrying that
    /// RAND, the Security Mode Command (EEA2) and a ciphered downlink EMM
    /// Information (07 61, NAS COUNT 1, BEARER 0; ciphertext from the Python
    /// reference). A UE without Authentication Request stays protected.
    #[test]
    fn decode_tracked_deciphers_eps_with_the_k_asme_of_its_rand_0_8_0() {
        let key = PseudonymKey::from_bytes([0x4e; 32]);
        let mut k_asme = [0u8; 32];
        k_asme.copy_from_slice(&hex(
            "d5ef4d8f33266902295d42f322a2f2cf11fb2ccc124c09b4d88d361597037990",
        ));
        let rand = [0xa5u8; 16];
        store_k_asme(&rand, &k_asme);
        let mut authentication = vec![0x07, 0x52, 0x00];
        authentication.extend(rand);
        authentication.push(0x10);
        authentication.extend([0u8; 16]);
        let command = [
            0x37, 0x11, 0x22, 0x33, 0x44, 0x00, 0x07, 0x5d, 0x22, 0x00, 0x02, 0xe0, 0xe0,
        ];
        let ciphered = [0x27, 0x11, 0x22, 0x33, 0x44, 0x01, 0xd1, 0x5d];
        let ue = Some("10.0.0.3|0.8.0-eps");
        decode_tracked(ue, true, &authentication, 0, &key);
        let smc = decode_tracked(ue, true, &command, 0, &key);
        assert_eq!(smc.message_name, "Security Mode Command");
        let message = decode_tracked(ue, true, &ciphered, 0, &key);
        assert_eq!(message.message_name, "EMM Information");
        assert!(message
            .identifiers
            .iter()
            .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
        let other = Some("10.0.0.3|0.8.0-eps-no-rand");
        decode_tracked(other, true, &command, 0, &key);
        let missing = decode_tracked(other, true, &ciphered, 0, &key);
        assert_eq!(missing.message_name, "Protected EPS EMM message");
        assert!(missing.errors.iter().any(|error| error.contains("RAND")));
    }

    /// 2.58.3 (Sadok OIRAN-POLARIS #14 7464719033 §2, CLAUDE2 7457869049) —
    /// an attach's ESM Information Request is an ESM message (PD 2) under an
    /// EMM security header: deciphered (EEA2, downlink COUNT 1, BEARER 0,
    /// fabricated K_ASME), it is served as « ESM Information Request ».
    /// Until 0.9.1, only an EMM plain was accepted and it stayed protected
    /// with « did not yield ».
    #[test]
    fn a_ciphered_esm_under_an_emm_header_is_deciphered_2_58_3() {
        let key = PseudonymKey::from_bytes([0x5e; 32]);
        let mut k_asme = [0u8; 32];
        k_asme.copy_from_slice(&hex(
            "d5ef4d8f33266902295d42f322a2f2cf11fb2ccc124c09b4d88d361597037990",
        ));
        let rand = [0xb7u8; 16];
        store_k_asme(&rand, &k_asme);
        let mut authentication = vec![0x07, 0x52, 0x00];
        authentication.extend(rand);
        authentication.push(0x10);
        authentication.extend([0u8; 16]);
        let command = [
            0x37, 0x11, 0x22, 0x33, 0x44, 0x00, 0x07, 0x5d, 0x22, 0x00, 0x02, 0xe0, 0xe0,
        ];
        // ESM Information Request: EBI 0, PD 2, PTI 1, type 0xd9.
        let mut esm = [0x02u8, 0x01, 0xd9];
        let nas_key = crate::nas_crypto::k_nas_enc_eps(
            &crate::nas_crypto::SessionKey::from_bytes(k_asme),
            crate::nas_crypto::NasCipher::Nea2,
        );
        crate::nas_crypto::nas_decipher(
            crate::nas_crypto::NasCipher::Nea2,
            &nas_key,
            1,
            0,
            1,
            &mut esm,
        );
        let mut ciphered = vec![0x27, 0x11, 0x22, 0x33, 0x44, 0x01];
        ciphered.extend(esm);
        let ue = Some("10.0.0.4|2.58.3-esm");
        decode_tracked(ue, true, &authentication, 0, &key);
        decode_tracked(ue, true, &command, 0, &key);
        let message = decode_tracked(ue, true, &ciphered, 0, &key);
        assert_eq!(message.message_name, "ESM Information Request");
        assert!(message
            .identifiers
            .iter()
            .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
    }

    /// 0.7.0, rewritten in 0.9.0 (CLAUDE1 #14 7454837959): a wrap counts
    /// one overflow, a duplicate and a late packet move nothing, and a late
    /// packet from before the wrap is read in the previous window.
    #[test]
    fn count_overflow_follows_the_sequence_number_0_7_0() {
        let mut count = Count::default();
        for sequence in 0..=255u8 {
            assert_eq!(count.observe(sequence), 0, "{sequence}");
        }
        assert_eq!(count.observe(0), 1, "wrap");
        assert_eq!(count.observe(0), 1, "retransmission");
        assert_eq!(count.observe(255), 0, "late, before the wrap");
        assert_eq!(count.observe(1), 1);
        assert_eq!(count.observe(0), 1, "late, after the wrap");
        assert_eq!(count.observe(2), 1);
    }

    /// 0.9.0 (Analyzer 2.58.1, CLAUDE1 #14 7454837959, Sadok 7454846903) —
    /// duplicates and late protected packets (sequence 0 after 1) do not
    /// shift the downlink COUNT: the next message (COUNT 2, BEARER 0,
    /// ciphertext from the Python reference) still deciphers, and the late
    /// packet that does not decipher says why. Until 0.8.0 the late packet
    /// counted an overflow and every later message stayed protected.
    #[test]
    fn late_and_duplicate_packets_keep_the_nas_count_2_58_1() {
        let key = PseudonymKey::from_bytes([0x3d; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        let ue = Some("10.0.0.1|2.58.1-late");
        decode_tracked(ue, false, &registration_request(), 0, &key);
        decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
        decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
        for pass in ["first", "duplicate"] {
            let message = decode_tracked(ue, true, &ciphered_cuc(0), 0, &key);
            assert_eq!(
                message.message_name, "Configuration Update Command",
                "{pass}"
            );
        }
        // Two late packets around a duplicate: the naive count of 0.8.0
        // shifts the overflow by 2, beyond the neighbours tried.
        let late = [0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x00, 0xa3, 0x5f, 0x11];
        for round in ["late", "duplicate", "late again"] {
            if round == "duplicate" {
                let message = decode_tracked(ue, true, &ciphered_cuc(0), 0, &key);
                assert_eq!(message.message_name, "Configuration Update Command");
                continue;
            }
            let late = decode_tracked(ue, true, &late, 0, &key);
            assert_eq!(late.message_name, "Protected 5GMM message", "{round}");
            assert!(late
                .errors
                .iter()
                .any(|error| error.contains("did not yield")));
        }
        let mut next = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        next.extend(hex("411cda"));
        let next = decode_tracked(ue, true, &next, 0, &key);
        assert_eq!(next.message_name, "Configuration Update Command");
    }

    /// 0.9.0 (Sadok 7454846903 §2) — a ciphered NAS message whose carrier
    /// gives no UE identifier says so.
    #[test]
    fn a_ciphered_nas_without_ue_says_why_2_58_1() {
        let key = PseudonymKey::from_bytes([0x2c; 32]);
        let message = decode_tracked(None, true, &ciphered_cuc(1), 0, &key);
        assert_eq!(message.message_name, "Protected 5GMM message");
        assert!(message
            .errors
            .iter()
            .any(|error| error.contains("no UE identifier")));
        let plain = decode_tracked(None, true, &AUTHENTICATION_REQUEST, 0, &key);
        assert!(!plain
            .errors
            .iter()
            .any(|error| error.contains("no UE identifier")));
    }

    /// 2.58.1-r5 (CLAUDE1 OIRAN-POLARIS #14 7455841816) — the NAS scope.
    /// 1. Two captures: the K_SEAF read in one never deciphers the other.
    /// 2. The same capture decoded twice: the second pass inherits nothing
    ///    (the scope is purged), so it gives the same result.
    /// 3. One service flow: the K_SEAF read on SBI in one segment deciphers
    ///    N2 in another, and the UE context survives the rotation.
    #[test]
    fn nas_scopes_isolate_captures_and_share_a_service_flow_2_58_1_r5() {
        let key = PseudonymKey::from_bytes([0x1e; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let ue = Some("10.0.0.1|2.58.1-r5");
        let setup = || {
            decode_tracked(ue, false, &registration_request(), 0, &key);
            decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
        };
        let message = || decode_tracked(ue, true, &ciphered_cuc(1), 0, &key);
        {
            let _sbi = capture_scope("cap-sbi-r5");
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
        }
        {
            let _n2 = capture_scope("cap-n2-r5");
            setup();
            let other = message();
            assert_eq!(other.message_name, "Protected 5GMM message", "isolated");
            assert!(other.errors.iter().any(|error| error.contains("no K_SEAF")));
        }
        for pass in ["first", "second"] {
            let _capture = capture_scope("cap-both-r5");
            if pass == "first" {
                store_k_seaf(&subscriber, &k_seaf(), SUPI);
                setup();
                assert_eq!(message().message_name, "Configuration Update Command");
            } else {
                let alone = message();
                assert_eq!(alone.message_name, "Protected 5GMM message", "purged");
                assert!(alone
                    .errors
                    .iter()
                    .any(|error| error.contains("no Security Mode Command")));
            }
        }
        let _service = service_scope("continuous-probe-r5");
        {
            let _sbi = capture_scope("sha256:sbi-segment");
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
        }
        {
            let _n2 = capture_scope("sha256:n2-segment-1");
            setup();
        }
        let _n2 = capture_scope("sha256:n2-segment-2");
        assert_eq!(
            message().message_name,
            "Configuration Update Command",
            "service"
        );
    }

    /// 0.9.3 (Analyzer 2.59.1, Sadok OIRAN-POLARIS #14 7465572764) — Live
    /// Trace reads through to the ingestion's scope: the K_SEAF read on SBI
    /// and the Security Mode Command seen by the ingestion (UE attached
    /// before the trace) decipher, in the live scope and in another segment,
    /// the ciphered uplink that follows. Without the read-through it stays
    /// protected; the ingestion's context does not move.
    #[test]
    fn live_trace_reads_through_the_ingestion_scope_2_59_1() {
        let key = PseudonymKey::from_bytes([0x2f; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let carrier = "10.0.0.1|2.59.1-live";
        let ue = Some(carrier);
        let ingestion = "continuous-ingestion-2.59.1";
        {
            let _service = service_scope(ingestion);
            {
                let _sbi = capture_scope("sha256:sbi-segment-2.59.1");
                store_k_seaf(&subscriber, &k_seaf(), SUPI);
            }
            let _n2 = capture_scope("sha256:n2-segment-2.59.1-a");
            decode_tracked(ue, false, &registration_request(), 0, &key);
            decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
        }
        // Registration Complete (7e0043), uplink NAS COUNT 0, BEARER 1,
        // 128-NEA2 under the K_NASenc of the fabricated K_SEAF.
        let mut plain = [0x7e, 0x00, 0x43];
        let k_amf = crate::nas_crypto::k_amf_from_k_seaf(
            &crate::nas_crypto::SessionKey::from_bytes(k_seaf()),
            std::str::from_utf8(SUPI).unwrap(),
            &[0x00, 0x00],
        );
        let nas_key = crate::nas_crypto::k_nas_enc_5g(&k_amf, crate::nas_crypto::NasCipher::Nea2);
        crate::nas_crypto::nas_decipher(
            crate::nas_crypto::NasCipher::Nea2,
            &nas_key,
            0,
            1,
            0,
            &mut plain,
        );
        let mut uplink = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x00];
        uplink.extend(plain);
        {
            let _alone = service_scope("live-trace-2.59.1-alone");
            let protected = decode_tracked(ue, false, &uplink, 0, &key);
            assert_eq!(protected.message_name, "Protected 5GMM message");
        }
        {
            let _live = service_scope("live-trace-2.59.1");
            let _through = read_through_scope(ingestion);
            let _n2 = capture_scope("sha256:n2-segment-2.59.1-b");
            let message = decode_tracked(ue, false, &uplink, 0, &key);
            assert_eq!(message.message_name, "Registration Complete");
            assert!(message
                .identifiers
                .iter()
                .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
        }
        // CLAUDE1 7465582970 — the live decoding wrote nothing in the
        // ingestion's context: its uplink COUNT is untouched, and the
        // ingestion still deciphers the same uplink itself.
        let untouched = lock(ues())[&scoped(ingestion, carrier)]
            .uplink
            .last
            .is_none();
        assert!(untouched, "the ingestion's COUNT moved");
        {
            let _service = service_scope(ingestion);
            let _n2 = capture_scope("sha256:n2-segment-2.59.1-c");
            let message = decode_tracked(ue, false, &uplink, 0, &key);
            assert_eq!(message.message_name, "Registration Complete", "ingestion");
        }
        for scope in [ingestion, "live-trace-2.59.1", "live-trace-2.59.1-alone"] {
            purge_scope_of(scope);
        }
    }

    /// 0.11.0 — one flow, handed to the next process and taken back there
    /// (the tables are emptied in between): the next ciphered message is
    /// deciphered, with the COUNT where it was. K_NASenc is not in the bytes.
    /// An unknown version, a wrong length or checksum, a truncated or foreign
    /// content installs nothing. Entries past 12 h are left out, and ages keep
    /// running across two handoffs.
    #[test]
    fn contexts_are_handed_to_the_next_process_0_11_0() {
        use super::handoff::{begin_publication, commit_publication, export_scopes, resume};
        let key = PseudonymKey::from_bytes([0x2b; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let scope = "continuous-handoff-0.11.0";
        // The other tests of this process have their own continuous flows.
        let export = || export_scopes(|name| name == scope || name == "live-trace-0.11.0");
        let ue = Some("10.0.0.1|0.11.0");
        let _service = service_scope(scope);
        let message = || decode_tracked(ue, true, &ciphered_cuc(1), 0, &key).message_name;
        store_k_seaf(&subscriber, &k_seaf(), SUPI);
        store_k_asme(&[7; 16], &[9; 32]);
        decode_tracked(ue, false, &registration_request(), 0, &key);
        decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
        decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
        assert_eq!(message(), "Configuration Update Command");
        {
            // A scope that is not a continuous flow stays here.
            let _other = service_scope("live-trace-0.11.0");
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
        }
        let k_nas_enc = k_nas_enc_5g_boxed(
            &k_amf_from_k_seaf(&SessionKey::from_bytes(k_seaf()), std::str::from_utf8(SUPI).unwrap(), &[0, 0]),
            NasCipher::Nea2,
        );
        let (bytes, counts) = export().unwrap();
        let bytes = bytes.as_slice().to_vec();
        assert_eq!((counts.k_seaf, counts.k_asme, counts.ue_contexts), (1, 1, 1));
        assert!(bytes.windows(32).any(|window| window == k_seaf()));
        assert!(!bytes.windows(16).any(|window| window == k_nas_enc.test_bytes()), "K_NASenc is never handed over");
        assert!(!bytes.windows(10).any(|window| window == b"live-trace"));

        let altered = |at: usize, value: u8| {
            let mut bytes = bytes.clone();
            bytes[at] ^= value;
            bytes
        };
        purge_scope_of(scope);
        for (reason, bad) in [
            ("format_unknown", altered(0, 1)),
            ("version_unknown", altered(8, 2)),
            ("length_mismatch", altered(12, 1)),
            ("checksum_mismatch", altered(20, 1)),
            ("checksum_mismatch", altered(bytes.len() - 1, 1)),
            ("length_mismatch", bytes[..bytes.len() - 1].to_vec()),
            ("truncated", bytes[..30].to_vec()),
            ("format_unknown", Vec::new()),
        ] {
            assert_eq!(resume(&bad), Err(reason));
            assert!(export().is_none(), "{reason}: nothing taken");
        }
        assert_eq!(message(), "Protected 5GMM message");
        purge_scope_of(scope);

        // Taken back by the next process.
        let resumed = resume(&bytes).unwrap();
        assert_eq!((resumed.k_seaf, resumed.k_asme, resumed.ue_contexts, resumed.expired), (1, 1, 1, 0));
        assert_eq!(message(), "Configuration Update Command");

        // 13 hours in between: the keys are past their 12 h, the UE context
        // is not past its 24 h. Then 25 hours: nothing is left.
        let later = |hours: u64| {
            let mut bytes = bytes.clone();
            let at = 52 + 4 + 4 + scope.len();
            let taken = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) - hours * 3_600_000;
            bytes[at..at + 8].copy_from_slice(&taken.to_le_bytes());
            let digest = event_schema::sha256_hex(&bytes[52..]);
            for index in 0..32 {
                bytes[20 + index] = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16).unwrap();
            }
            bytes
        };
        purge_scope_of(scope);
        let resumed = resume(&later(13)).unwrap();
        assert_eq!((resumed.entries(), resumed.ue_contexts, resumed.expired), (1, 1, 2));
        assert_eq!(resumed.max_age_seconds / 3600, 13);
        // Handed over again: 13 h of age stay 13 h.
        let (again, _) = export().unwrap();
        purge_scope_of(scope);
        assert_eq!(resume(again.as_slice()).unwrap().max_age_seconds / 3600, 13);
        purge_scope_of(scope);
        assert_eq!(resume(&later(25)).unwrap().entries(), 0);
        purge_scope_of(scope);

        // During a publication, the export gives the contexts of the last
        // published state; after its commit, the current ones.
        assert!(resume(&bytes).is_ok());
        begin_publication(scope);
        store_k_asme(&[8; 16], &[9; 32]);
        let during = export().unwrap().1;
        assert_eq!(during.k_asme, 1, "the new key belongs to an unpublished segment");
        begin_publication(scope);
        store_k_asme(&[6; 16], &[9; 32]);
        let failed: Result<(), &str> = commit_publication(scope, || Err("disk"));
        assert!(failed.is_err());
        begin_publication(scope);
        assert_eq!(export().unwrap().1.k_asme, 2, "a failed commit keeps the published state");
        begin_publication(scope);
        store_k_asme(&[5; 16], &[9; 32]);
        commit_publication(scope, || Ok::<_, ()>(())).unwrap();
        assert_eq!(export().unwrap().1.k_asme, 4);
        purge_scope_of(scope);
    }

    /// 0.11.0 (Analyzer 2.67.65) — a segment checked twice at its ingestion,
    /// then decoded for the publication: the checks leave the COUNT of the UE
    /// where it was, so every ciphered message is deciphered, however many
    /// messages the UE has in a segment.
    #[test]
    fn ingestion_checks_leave_the_flow_contexts_untouched_0_11_0() {
        let key = PseudonymKey::from_bytes([0x5b; 32]);
        let subscriber = pseudonym_subscriber_digits(&key, SUPI);
        let k_nas_enc = k_nas_enc_5g_boxed(
            &k_amf_from_k_seaf(&SessionKey::from_bytes(k_seaf()), std::str::from_utf8(SUPI).unwrap(), &[0, 0]),
            NasCipher::Nea2,
        );
        let pdu = |count: u32| {
            let mut plain = [0x7e, 0x00, 0x54];
            crate::nas_crypto::nas_decipher(NasCipher::Nea2, &k_nas_enc, count, 1, 1, &mut plain);
            let mut pdu = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, count as u8];
            pdu.extend(plain);
            pdu
        };
        let ue = Some("10.0.0.1|checks-0.11.0");
        for per_segment in [50u32, 100, 200, 255, 1000] {
            let scope = ["continuous-checks-0.11.0-", &per_segment.to_string()].concat();
            let _service = service_scope(&scope);
            store_k_seaf(&subscriber, &k_seaf(), SUPI);
            decode_tracked(ue, false, &registration_request(), 0, &key);
            decode_tracked(ue, true, &AUTHENTICATION_REQUEST, 0, &key);
            decode_tracked(ue, true, &SECURITY_MODE_COMMAND, 0, &key);
            let segment = |number: u32| {
                let messages = (0..per_segment).map(|index| pdu(1 + number * per_segment + index));
                messages.filter(|pdu| decode_tracked(ue, true, pdu, 0, &key).message_name == "Configuration Update Command").count()
            };
            let mut deciphered = 0;
            for number in 0..10 {
                for check in ["checks-0.11.0-source", "checks-0.11.0-copy"] {
                    let _outside = outside_service_scope();
                    let _check = capture_scope(check);
                    assert_eq!(segment(number), 0, "a check has no key");
                }
                deciphered += segment(number);
            }
            println!("messages_per_segment={per_segment} deciphered={deciphered}");
            assert_eq!(deciphered, 10 * per_segment as usize);
            purge_scope_of(&scope);
        }
    }

    /// Sadok 7435550412 — the production part of this file has no output,
    /// file or formatting call, and the types holding a key or a SUPI derive
    /// nothing and implement nothing but `Drop`. 0.11.0 — and `handoff.rs`,
    /// whose only derived type is `HandoffCounts` (counters).
    #[test]
    fn nas_keys_never_reach_an_output_0_7_0() {
        let handoff = include_str!("nas_keys/handoff.rs");
        let counters = "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]\npub struct HandoffCounts {\n    pub k_seaf: usize,\n    pub k_asme: usize,\n    pub ue_contexts: usize,";
        assert_eq!(handoff.matches(counters).count(), 1);
        for holder in ["pub struct SecretBytes", "struct Section", "struct Writer", "struct Reader"] {
            let before = handoff[..handoff.find(holder).unwrap()].trim_end().lines().last().unwrap();
            assert!(!before.trim_start().starts_with("#["), "{holder} carries an attribute");
        }
        for source in [include_str!("nas_keys.rs"), &handoff.replace(counters, "#[cfg(test)]").replacen("#[cfg(test)]", "", 1)] {
            no_output(source.split("#[cfg(test)]").next().unwrap());
        }
    }

    fn no_output(production: &str) {
        let lines: Vec<&str> = production.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for holder in ["SupiDigits", "SeafEntry", "AsmeEntry", "UeSecurity"] {
                if line.starts_with(&format!("struct {holder}")) {
                    assert!(
                        !lines[index.saturating_sub(1)]
                            .trim_start()
                            .starts_with("#["),
                        "{holder} carries an attribute"
                    );
                }
                if line.contains(&format!("for {holder}")) {
                    assert!(
                        line.starts_with(&format!("impl Drop for {holder}")),
                        "{line}"
                    );
                }
            }
            for forbidden in [
                "println!",
                "eprintln!",
                "print!(",
                "dbg!",
                "log::",
                "tracing::",
                "std::fs",
                "File::",
                "write!",
                "writeln!",
                "format!",
                "to_string",
                "serde",
                "std::fmt",
                "Debug",
                "Display",
                "Clone",
            ] {
                assert!(
                    !line.contains(forbidden),
                    "line {} of nas_keys.rs: {forbidden}",
                    index + 1
                );
            }
        }
    }
}
