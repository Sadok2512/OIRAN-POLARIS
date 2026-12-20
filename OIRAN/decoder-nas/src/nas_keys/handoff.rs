//! 0.11.0 (Analyzer 2.67.65, cœur OIRAN-POLARIS #14 7699707754, 7700151361 ;
//! accord de Sadok) — the NAS security contexts of the continuous flows, as
//! bytes handed from one Analyzer process to the next through memory.
//!
//! Content: the K_SEAF, the K_ASME and the UE contexts of the `continuous-*`
//! scopes, each with its age, so that the 12 h and 24 h limits keep running.
//! Never K_NASenc: it is derived again (`ensure_key`), as `inherited_context`
//! does. Nothing here writes a file, a log or a text; every buffer is wiped
//! when dropped. `nas_keys_never_reach_an_output_0_7_0` guards this file too.
//!
//! The NAS COUNT of a UE must match the last PUBLISHED segment: segments
//! decoded by a publication that does not complete are decoded again by the
//! next process. `begin_publication` keeps the contexts as they were before
//! the publication, `commit_publication` drops that copy with the commit, and
//! `export` takes the copy when there is one.

use super::*;
use event_schema::Sha256Hasher;
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"OIRANNAS";
const VERSION: u32 = 1;
const HEADER: usize = 8 + 4 + 8 + 32;
const CONTINUOUS_PREFIX: &str = "continuous-";
const NONE: u8 = 0xff;

/// Bytes that hold keys: wiped on drop, never grown in place.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn zeroed(length: usize) -> Self {
        Self(vec![0; length])
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

/// What a handoff carries or what a resume took, without any key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandoffCounts {
    pub k_seaf: usize,
    pub k_asme: usize,
    pub ue_contexts: usize,
    /// Resume only: entries past their limit, not taken.
    pub expired: usize,
    /// Resume only: the age of the oldest entry taken.
    pub max_age_seconds: u64,
}

impl HandoffCounts {
    pub fn entries(&self) -> usize {
        self.k_seaf + self.k_asme + self.ue_contexts
    }
}

struct Section {
    bytes: SecretBytes,
    counts: HandoffCounts,
}

fn checkpoints() -> &'static Mutex<HashMap<String, Section>> {
    static CHECKPOINTS: OnceLock<Mutex<HashMap<String, Section>>> = OnceLock::new();
    CHECKPOINTS.get_or_init(|| Mutex::new(HashMap::new()))
}

static COMMIT: Mutex<()> = Mutex::new(());

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// Measures, then writes into a buffer of exactly that size: no reallocation
/// leaves a copy of a key behind.
struct Writer<'a> {
    out: Option<&'a mut [u8]>,
    at: usize,
}

impl Writer<'_> {
    fn raw(&mut self, bytes: &[u8]) {
        if let Some(out) = self.out.as_deref_mut() {
            out[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        }
        self.at += bytes.len();
    }
    fn u8(&mut self, value: u8) {
        self.raw(&[value]);
    }
    fn u32(&mut self, value: usize) {
        self.raw(&(value as u32).to_le_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }
    fn bytes(&mut self, bytes: &[u8]) {
        self.u32(bytes.len());
        self.raw(bytes);
    }
    fn age(&mut self, since: Instant) {
        self.u64(since.elapsed().as_millis() as u64);
    }
    fn count(&mut self, count: &Count) {
        self.raw(&count.overflow.to_le_bytes());
        self.u8(u8::from(count.last.is_some()));
        self.u8(count.last.unwrap_or(0));
    }
}

fn exact(write: impl Fn(&mut Writer)) -> SecretBytes {
    let mut measure = Writer { out: None, at: 0 };
    write(&mut measure);
    let mut bytes = SecretBytes::zeroed(measure.at);
    write(&mut Writer {
        out: Some(bytes.as_mut_slice()),
        at: 0,
    });
    bytes
}

/// The unexpired contexts of one scope.
fn section(scope: &str) -> Section {
    let ues = lock(ues());
    let vault = lock(vault());
    let asme = lock(asme_vault());
    let taken_at = now_ms();
    let name = |key: &str| key.len() - scope.len() - SCOPE_SEPARATOR.len_utf8();
    let seaf: Vec<_> = vault
        .iter()
        .filter(|(key, entry)| in_scope(scope, key) && entry.stored.elapsed() < VAULT_TTL)
        .collect();
    let asme: Vec<_> = asme
        .iter()
        .filter(|((owner, _), entry)| owner == scope && entry.stored.elapsed() < VAULT_TTL)
        .collect();
    let contexts: Vec<_> = ues
        .iter()
        .filter(|(key, state)| in_scope(scope, key) && state.seen.elapsed() < UE_TTL)
        .collect();
    let counts = HandoffCounts {
        k_seaf: seaf.len(),
        k_asme: asme.len(),
        ue_contexts: contexts.len(),
        ..HandoffCounts::default()
    };
    let bytes = exact(|out| {
        out.bytes(scope.as_bytes());
        out.u64(taken_at);
        out.u32(seaf.len());
        for (key, entry) in &seaf {
            out.bytes(&key.as_bytes()[key.len() - name(key)..]);
            entry.k_seaf.hand_over_to(&mut |key| out.raw(key));
            out.bytes(&entry.supi.0);
            out.age(entry.stored);
        }
        out.u32(asme.len());
        for ((_, rand), entry) in &asme {
            out.raw(rand);
            entry.k_asme.hand_over_to(&mut |key| out.raw(key));
            out.age(entry.stored);
        }
        out.u32(contexts.len());
        for (key, state) in &contexts {
            out.bytes(&key.as_bytes()[key.len() - name(key)..]);
            out.u8(u8::from(state.subscriber.is_some()));
            out.bytes(state.subscriber.as_deref().unwrap_or("").as_bytes());
            out.bytes(&state.abba);
            out.u8(state.cipher.map_or(NONE, NasCipher::identity));
            out.u8(state.bearer.unwrap_or(NONE));
            out.u8(u8::from(state.eps));
            out.u8(u8::from(state.rand.is_some()));
            out.raw(&state.rand.unwrap_or([0; 16]));
            out.count(&state.uplink);
            out.count(&state.downlink);
            out.age(state.seen);
        }
    });
    Section { bytes, counts }
}

/// Before a publication of `scope` decodes its new segments: keeps the
/// contexts as they are, which is what the published data set reflects. The
/// copy of a publication that failed is kept: its segments come back.
pub fn begin_publication(scope: &str) {
    if !scope.starts_with(CONTINUOUS_PREFIX) {
        return;
    }
    let known = lock(checkpoints()).contains_key(scope);
    if !known {
        let section = section(scope);
        lock(checkpoints()).insert(scope.to_owned(), section);
    }
}

/// Runs `commit` (the write that marks the segments as published) and, when
/// it succeeds, drops the copy kept by `begin_publication`. An export never
/// falls between the two.
pub fn commit_publication<T, E>(scope: &str, commit: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let _commit = lock(&COMMIT);
    let committed = commit()?;
    lock(checkpoints()).remove(scope);
    Ok(committed)
}

/// Waits, at most `limit`, for a commit in progress and forbids any later
/// one: the process is about to exit. `false` when the limit is reached.
pub fn freeze_commits(limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        match COMMIT.try_lock() {
            Ok(guard) => {
                std::mem::forget(guard);
                return true;
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                std::mem::forget(poisoned.into_inner());
                return true;
            }
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::sync::TryLockError::WouldBlock) => return false,
        }
    }
}

/// The contexts of every continuous flow, for the next process. `None` when
/// there is nothing to hand over.
pub fn export() -> Option<(SecretBytes, HandoffCounts)> {
    export_scopes(|_| true)
}

pub(super) fn export_scopes(wanted: impl Fn(&str) -> bool) -> Option<(SecretBytes, HandoffCounts)> {
    let mut scopes: Vec<String> = Vec::new();
    {
        let ues = lock(ues());
        let vault = lock(vault());
        let asme = lock(asme_vault());
        let owners = ues
            .keys()
            .chain(vault.keys())
            .filter_map(|key| key.split(SCOPE_SEPARATOR).next())
            .chain(asme.keys().map(|(owner, _)| owner.as_str()))
            .filter(|scope| scope.starts_with(CONTINUOUS_PREFIX) && wanted(scope));
        for scope in owners {
            if !scopes.iter().any(|known| known == scope) {
                scopes.push(scope.to_owned());
            }
        }
    }
    scopes.sort();
    let mut kept = lock(checkpoints());
    let sections: Vec<Section> = scopes
        .iter()
        .map(|scope| kept.remove(scope).unwrap_or_else(|| section(scope)))
        .collect();
    let mut counts = HandoffCounts::default();
    for section in &sections {
        counts.k_seaf += section.counts.k_seaf;
        counts.k_asme += section.counts.k_asme;
        counts.ue_contexts += section.counts.ue_contexts;
    }
    if counts.entries() == 0 {
        return None;
    }
    let payload: usize = 4 + sections
        .iter()
        .map(|section| section.bytes.as_slice().len())
        .sum::<usize>();
    let mut bytes = SecretBytes::zeroed(HEADER + payload);
    let mut out = Writer {
        out: Some(bytes.as_mut_slice()),
        at: HEADER,
    };
    out.u32(sections.len());
    for section in &sections {
        out.raw(section.bytes.as_slice());
    }
    let digest = checksum(&bytes.as_slice()[HEADER..]);
    let mut out = Writer {
        out: Some(bytes.as_mut_slice()),
        at: 0,
    };
    out.raw(MAGIC);
    out.raw(&VERSION.to_le_bytes());
    out.u64(payload as u64);
    out.raw(&digest);
    Some((bytes, counts))
}

fn checksum(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(payload);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finish_bytes_zeroizing());
    digest
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn raw(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, tail) = (self.0.get(..length)?, self.0.get(length..)?);
        self.0 = tail;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.raw(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|bytes| bytes[0])
    }
    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn length(&mut self) -> Option<usize> {
        self.array().map(|bytes| u32::from_le_bytes(bytes) as usize)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let length = self.length()?;
        self.raw(length)
    }
    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }
    fn count(&mut self) -> Option<Count> {
        let overflow = u16::from_le_bytes(self.array()?);
        let known = self.flag()?;
        let last = self.u8()?;
        Some(Count {
            overflow,
            last: known.then_some(last),
        })
    }
}

/// The parsed content, installed only once all of it is valid.
#[derive(Default)]
struct Parsed {
    seaf: Vec<(String, SeafEntry)>,
    asme: Vec<((String, [u8; 16]), AsmeEntry)>,
    ues: Vec<(String, UeSecurity)>,
    counts: HandoffCounts,
}

impl Parsed {
    /// When an entry of this age was stored, on this process's clock. `None`
    /// (counted) past its limit.
    fn since(&mut self, age: Duration, limit: Duration) -> Option<Instant> {
        let since = (age < limit).then(|| Instant::now().checked_sub(age)).flatten();
        match since {
            Some(_) => {
                self.counts.max_age_seconds = self.counts.max_age_seconds.max(age.as_secs());
            }
            None => self.counts.expired += 1,
        }
        since
    }
}

fn parse(payload: &[u8]) -> Option<Parsed> {
    let mut parsed = Parsed::default();
    let mut reader = Reader(payload);
    for _ in 0..reader.length()? {
        let scope = reader.text()?;
        if !scope.starts_with(CONTINUOUS_PREFIX) || scope.contains(SCOPE_SEPARATOR) {
            return None;
        }
        let elapsed = Duration::from_millis(now_ms().saturating_sub(reader.u64()?));
        let age = |reader: &mut Reader| Some(Duration::from_millis(reader.u64()?).saturating_add(elapsed));
        for _ in 0..reader.length()? {
            let name = reader.text()?;
            let k_seaf = SessionKey::boxed_from(reader.raw(32)?.try_into().ok()?);
            let supi = SupiDigits(reader.bytes()?.to_vec());
            let age = age(&mut reader)?;
            if let Some(stored) = parsed.since(age, VAULT_TTL) {
                parsed.seaf.push((scoped(scope, name), SeafEntry { k_seaf, supi, stored }));
            }
        }
        for _ in 0..reader.length()? {
            let rand = reader.array()?;
            let k_asme = SessionKey::boxed_from(reader.raw(32)?.try_into().ok()?);
            let age = age(&mut reader)?;
            if let Some(stored) = parsed.since(age, VAULT_TTL) {
                parsed.asme.push(((scope.to_owned(), rand), AsmeEntry { k_asme, stored }));
            }
        }
        for _ in 0..reader.length()? {
            let name = reader.text()?;
            let subscribed = reader.flag()?;
            let subscriber = reader.text()?;
            let abba = reader.bytes()?.to_vec();
            let cipher = match reader.u8()? {
                NONE => None,
                identity => Some(NasCipher::from_identity(identity)?),
            };
            let bearer = reader.u8()?;
            let eps = reader.flag()?;
            let has_rand = reader.flag()?;
            let rand = reader.array()?;
            let uplink = reader.count()?;
            let downlink = reader.count()?;
            let age = age(&mut reader)?;
            if let Some(seen) = parsed.since(age, UE_TTL) {
                parsed.ues.push((
                    scoped(scope, name),
                    UeSecurity {
                        subscriber: subscribed.then(|| subscriber.to_owned()),
                        abba,
                        cipher,
                        key: None,
                        bearer: (bearer != NONE).then_some(bearer),
                        eps,
                        rand: has_rand.then_some(rand),
                        auth_ngksi: None,
                        command_ngksi: None,
                        uplink,
                        downlink,
                        seen,
                    },
                ));
            }
        }
    }
    let within = parsed.seaf.len() <= VAULT_CAPACITY && parsed.asme.len() <= VAULT_CAPACITY && parsed.ues.len() <= UE_CAPACITY;
    (reader.0.is_empty() && within).then_some(parsed)
}

/// Takes the contexts handed over by the previous process. All or nothing:
/// an unknown version, a wrong length or checksum, or content that does not
/// parse installs nothing. Expired entries are left out.
pub fn resume(bytes: &[u8]) -> Result<HandoffCounts, &'static str> {
    let mut header = Reader(bytes);
    if header.raw(MAGIC.len()) != Some(MAGIC.as_slice()) {
        return Err("format_unknown");
    }
    if header.array().map(u32::from_le_bytes) != Some(VERSION) {
        return Err("version_unknown");
    }
    let length = header.u64().ok_or("truncated")?;
    let digest: [u8; 32] = header.array().ok_or("truncated")?;
    if header.0.len() as u64 != length {
        return Err("length_mismatch");
    }
    if checksum(header.0) != digest {
        return Err("checksum_mismatch");
    }
    let parsed = parse(header.0).ok_or("content_invalid")?;
    let counts = HandoffCounts {
        k_seaf: parsed.seaf.len(),
        k_asme: parsed.asme.len(),
        ue_contexts: parsed.ues.len(),
        ..parsed.counts
    };
    lock(vault()).extend(parsed.seaf);
    lock(asme_vault()).extend(parsed.asme);
    lock(ues()).extend(parsed.ues);
    Ok(counts)
}
