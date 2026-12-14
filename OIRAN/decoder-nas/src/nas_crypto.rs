//! 0.5.0 (Analyzer 2.50.0, Sadok OIRAN-POLARIS #13 7438337637 §2) — NAS
//! confidentiality for the 5G key lot: key derivation K_SEAF → K_AMF →
//! K_NASenc (TS 33.501 Annex A.7 / A.8, KDF of TS 33.220 Annex B.2) and the
//! three ciphering algorithms 128-NEA1 (SNOW 3G), 128-NEA2 (AES-128-CTR) and
//! 128-NEA3 (ZUC) of TS 33.501 Annex D / TS 33.401 Annex B.
//!
//! Session keys (Sadok 7435550412): read in memory only, never written to
//! disk, never logged, never in a report nor served by the API. The key
//! types below therefore implement no `Debug`, `Display`, `Clone`, serde
//! nor accessor: their bytes only leave this module as keystream XORed into
//! a NAS payload, and `Drop` zeroises them. `session_keys_never_reach_an_output_0_5_0`
//! guards this shape and the absence of any consumer outside `decoder-nas`.
//!
//! Integrity (NIA1/2/3) is not implemented: a deciphered message stays
//! PARTIAL, « integrity not verified ».

use event_schema::Sha256Hasher;

/// A 256-bit NAS session key (K_SEAF or K_AMF in 5GS, K_ASME in EPS).
pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 0.7.1 (Analyzer 2.53.0, CLAUDE1 OIRAN-POLARIS #14 7444365699 remark 1)
    /// — the key written directly in a heap box: a table that stores the box
    /// moves only its pointer, never the key bytes, when it grows.
    pub fn boxed_from(bytes: &[u8; 32]) -> Box<Self> {
        let mut key = Box::new(Self([0u8; 32]));
        key.0.copy_from_slice(bytes);
        key
    }

    /// 0.11.0 — writes the key into the buffer handed to the next process
    /// (`nas_keys::handoff`, its only caller; guarded below).
    pub(crate) fn hand_over_to(&self, out: &mut impl FnMut(&[u8])) {
        out(&self.0)
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The 128-bit NAS ciphering key K_NASenc.
pub struct NasEncKey([u8; 16]);

impl Drop for NasEncKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// NAS ciphering algorithm identity (TS 33.501 §5.11.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasCipher {
    Nea0,
    Nea1,
    Nea2,
    Nea3,
}

impl NasCipher {
    pub fn from_identity(identity: u8) -> Option<Self> {
        match identity {
            0 => Some(Self::Nea0),
            1 => Some(Self::Nea1),
            2 => Some(Self::Nea2),
            3 => Some(Self::Nea3),
            _ => None,
        }
    }

    pub fn identity(self) -> u8 {
        match self {
            Self::Nea0 => 0,
            Self::Nea1 => 1,
            Self::Nea2 => 2,
            Self::Nea3 => 3,
        }
    }
}

/// K_AMF = KDF(K_SEAF, FC 0x6D, P0 = SUPI digits, P1 = ABBA) — TS 33.501 A.7.
pub fn k_amf_from_k_seaf(k_seaf: &SessionKey, supi_digits: &str, abba: &[u8]) -> SessionKey {
    SessionKey(kdf(&k_seaf.0, 0x6d, &[supi_digits.as_bytes(), abba]))
}

/// K_NASenc = the 128 least significant bits of
/// KDF(K_AMF, FC 0x69, P0 = 0x01 « N-NAS-enc-alg », P1 = algorithm identity)
/// — TS 33.501 A.8.
pub fn k_nas_enc_5g(k_amf: &SessionKey, cipher: NasCipher) -> NasEncKey {
    let mut full = kdf(&k_amf.0, 0x69, &[&[0x01], &[cipher.identity()]]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&full[16..]);
    wipe(&mut full);
    NasEncKey(key)
}

/// 0.7.1 (Analyzer 2.53.0) — `k_nas_enc_5g` written directly in a heap box,
/// for the same reason as `SessionKey::boxed_from`.
pub fn k_nas_enc_5g_boxed(k_amf: &SessionKey, cipher: NasCipher) -> Box<NasEncKey> {
    let mut full = kdf(&k_amf.0, 0x69, &[&[0x01], &[cipher.identity()]]);
    let mut key = Box::new(NasEncKey([0u8; 16]));
    key.0.copy_from_slice(&full[16..]);
    wipe(&mut full);
    key
}

/// 0.6.0 (Analyzer 2.51.0, Sadok 7438337637 §3) — EPS: K_NASenc = the 128
/// least significant bits of KDF(K_ASME, FC 0x15, P0 = 0x01 « NAS-enc-alg »,
/// P1 = algorithm identity) — TS 33.401 A.7. 128-EEA1/2/3 are the same
/// algorithms as 128-NEA1/2/3 (TS 33.501 Annex D).
pub fn k_nas_enc_eps(k_asme: &SessionKey, cipher: NasCipher) -> NasEncKey {
    let mut full = kdf(&k_asme.0, 0x15, &[&[0x01], &[cipher.identity()]]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&full[16..]);
    wipe(&mut full);
    NasEncKey(key)
}

/// 0.8.0 (Analyzer 2.55.0) — `k_nas_enc_eps` written directly in a heap box.
pub fn k_nas_enc_eps_boxed(k_asme: &SessionKey, cipher: NasCipher) -> Box<NasEncKey> {
    let mut full = kdf(&k_asme.0, 0x15, &[&[0x01], &[cipher.identity()]]);
    let mut key = Box::new(NasEncKey([0u8; 16]));
    key.0.copy_from_slice(&full[16..]);
    wipe(&mut full);
    key
}

/// Deciphers (or ciphers: the operation is its own inverse) a whole-octet
/// NAS payload in place. `count` is the 32-bit NAS COUNT (overflow << 8 |
/// sequence number), `bearer` the NAS connection identifier (0 for 3GPP
/// access, TS 33.501 §6.4.3.1; 0 in EPS) and `direction` 0 uplink / 1
/// downlink.
pub fn nas_decipher(
    cipher: NasCipher,
    key: &NasEncKey,
    count: u32,
    bearer: u8,
    direction: u8,
    data: &mut [u8],
) {
    match cipher {
        NasCipher::Nea0 => {}
        NasCipher::Nea1 => {
            let b = (u32::from(bearer & 0x1f) << 27) | (u32::from(direction & 1) << 26);
            let mut snow = Snow3g::new(&key.0, [b, count, b, count]);
            xor_words(data, || snow.next_word());
        }
        NasCipher::Nea2 => {
            let mut round_keys = aes128_round_keys(&key.0);
            let mut block = [0u8; 16];
            block[..4].copy_from_slice(&count.to_be_bytes());
            block[4] = ((bearer & 0x1f) << 3) | ((direction & 1) << 2);
            let mut counter = u128::from_be_bytes(block);
            for chunk in data.chunks_mut(16) {
                let mut stream = aes128_encrypt(&round_keys, &counter.to_be_bytes());
                for (byte, key_byte) in chunk.iter_mut().zip(stream.iter()) {
                    *byte ^= key_byte;
                }
                wipe(&mut stream);
                counter = counter.wrapping_add(1);
            }
            for round_key in round_keys.iter_mut() {
                wipe(round_key);
            }
        }
        NasCipher::Nea3 => {
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&count.to_be_bytes());
            iv[4] = ((bearer & 0x1f) << 3) | ((direction & 1) << 2);
            iv.copy_within(0..8, 8);
            let mut zuc = Zuc::new(&key.0, &iv);
            xor_words(data, || zuc.next_word());
        }
    }
}

fn xor_words(data: &mut [u8], mut next_word: impl FnMut() -> u32) {
    for chunk in data.chunks_mut(4) {
        let mut word = next_word().to_be_bytes();
        for (byte, key_byte) in chunk.iter_mut().zip(word.iter()) {
            *byte ^= key_byte;
        }
        wipe(&mut word);
    }
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

fn wipe_words(words: &mut [u32]) {
    for word in words.iter_mut() {
        unsafe { std::ptr::write_volatile(word, 0) };
    }
}

/// HMAC-SHA-256 (RFC 2104) on the workspace's [`Sha256Hasher`].
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut hasher = Sha256Hasher::new();
        hasher.update(key);
        block[..32].copy_from_slice(&hasher.finish_bytes_zeroizing());
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for index in 0..64 {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let mut inner = Sha256Hasher::new();
    inner.update(&inner_pad);
    inner.update(data);
    let mut inner_digest = inner.finish_bytes_zeroizing();
    let mut outer = Sha256Hasher::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    let digest = outer.finish_bytes_zeroizing();
    wipe(&mut block);
    wipe(&mut inner_pad);
    wipe(&mut outer_pad);
    wipe(&mut inner_digest);
    digest
}

/// KDF of TS 33.220 Annex B.2: HMAC-SHA-256(key, FC || P0 || L0 || … ).
fn kdf(key: &[u8; 32], fc: u8, parameters: &[&[u8]]) -> [u8; 32] {
    let mut input = vec![fc];
    for parameter in parameters {
        input.extend_from_slice(parameter);
        input.extend_from_slice(&(parameter.len() as u16).to_be_bytes());
    }
    hmac_sha256(key, &input)
}

// ---------------------------------------------------------------------------
// SNOW 3G (ETSI/SAGE UEA2 & UIA2 Document 2), as used by 128-NEA1.
// Tables generated from srsRAN_4G lib/src/common/s3g.cc; SR is the AES S-box.

fn mul_x(value: u8, constant: u8) -> u8 {
    if value & 0x80 != 0 {
        (value << 1) ^ constant
    } else {
        value << 1
    }
}

fn mul_x_pow(mut value: u8, power: u32, constant: u8) -> u8 {
    for _ in 0..power {
        value = mul_x(value, constant);
    }
    value
}

fn mul_alpha(c: u8) -> u32 {
    u32::from_be_bytes([
        mul_x_pow(c, 23, 0xa9),
        mul_x_pow(c, 245, 0xa9),
        mul_x_pow(c, 48, 0xa9),
        mul_x_pow(c, 239, 0xa9),
    ])
}

fn div_alpha(c: u8) -> u32 {
    u32::from_be_bytes([
        mul_x_pow(c, 16, 0xa9),
        mul_x_pow(c, 39, 0xa9),
        mul_x_pow(c, 6, 0xa9),
        mul_x_pow(c, 64, 0xa9),
    ])
}

fn snow_mix(table: &[u8; 256], w: u32, constant: u8) -> u32 {
    let a = [
        table[(w >> 24) as usize],
        table[((w >> 16) & 0xff) as usize],
        table[((w >> 8) & 0xff) as usize],
        table[(w & 0xff) as usize],
    ];
    let x = [
        mul_x(a[0], constant),
        mul_x(a[1], constant),
        mul_x(a[2], constant),
        mul_x(a[3], constant),
    ];
    u32::from_be_bytes([
        x[0] ^ a[1] ^ a[2] ^ x[3] ^ a[3],
        x[0] ^ a[0] ^ x[1] ^ a[2] ^ a[3],
        a[0] ^ x[1] ^ a[1] ^ x[2] ^ a[3],
        a[0] ^ a[1] ^ x[2] ^ a[2] ^ x[3],
    ])
}

struct Snow3g {
    lfsr: [u32; 16],
    fsm: [u32; 3],
}

impl Snow3g {
    fn new(key: &[u8; 16], iv: [u32; 4]) -> Self {
        let k = |i: usize| {
            let at = 4 * (3 - i);
            u32::from_be_bytes([key[at], key[at + 1], key[at + 2], key[at + 3]])
        };
        let (k0, k1, k2, k3) = (k(0), k(1), k(2), k(3));
        let ones = u32::MAX;
        let mut snow = Self {
            lfsr: [
                k0 ^ ones,
                k1 ^ ones,
                k2 ^ ones,
                k3 ^ ones,
                k0,
                k1,
                k2,
                k3,
                k0 ^ ones,
                k1 ^ ones ^ iv[3],
                k2 ^ ones ^ iv[2],
                k3 ^ ones,
                k0 ^ iv[1],
                k1,
                k2,
                k3 ^ iv[0],
            ],
            fsm: [0; 3],
        };
        for _ in 0..32 {
            let f = snow.clock_fsm();
            snow.clock_lfsr(f);
        }
        snow.clock_fsm();
        snow.clock_lfsr(0);
        snow
    }

    fn clock_fsm(&mut self) -> u32 {
        let f = self.lfsr[15].wrapping_add(self.fsm[0]) ^ self.fsm[1];
        let r = self.fsm[1].wrapping_add(self.fsm[2] ^ self.lfsr[5]);
        self.fsm[2] = snow_mix(&SQ, self.fsm[1], 0x69);
        self.fsm[1] = snow_mix(&SR, self.fsm[0], 0x1b);
        self.fsm[0] = r;
        f
    }

    fn clock_lfsr(&mut self, f: u32) {
        let s0 = self.lfsr[0];
        let s11 = self.lfsr[11];
        let v = (s0 << 8)
            ^ mul_alpha((s0 >> 24) as u8)
            ^ self.lfsr[2]
            ^ (s11 >> 8)
            ^ div_alpha((s11 & 0xff) as u8)
            ^ f;
        self.lfsr.copy_within(1..16, 0);
        self.lfsr[15] = v;
    }

    fn next_word(&mut self) -> u32 {
        let z = self.clock_fsm() ^ self.lfsr[0];
        self.clock_lfsr(0);
        z
    }
}

impl Drop for Snow3g {
    fn drop(&mut self) {
        wipe_words(&mut self.lfsr);
        wipe_words(&mut self.fsm);
    }
}

// ---------------------------------------------------------------------------
// ZUC (ETSI/SAGE 128-EEA3 & 128-EIA3 Document 2), as used by 128-NEA3.
// Tables generated from srsRAN_4G lib/src/common/zuc.cc.

fn add_m(a: u32, b: u32) -> u32 {
    let c = a + b;
    (c & 0x7fff_ffff) + (c >> 31)
}

fn mul_by_pow2(x: u32, k: u32) -> u32 {
    ((x << k) | (x >> (31 - k))) & 0x7fff_ffff
}

fn zuc_l1(x: u32) -> u32 {
    x ^ x.rotate_left(2) ^ x.rotate_left(10) ^ x.rotate_left(18) ^ x.rotate_left(24)
}

fn zuc_l2(x: u32) -> u32 {
    x ^ x.rotate_left(8) ^ x.rotate_left(14) ^ x.rotate_left(22) ^ x.rotate_left(30)
}

fn zuc_sbox(w: u32) -> u32 {
    u32::from_be_bytes([
        ZUC_S0[(w >> 24) as usize],
        ZUC_S1[((w >> 16) & 0xff) as usize],
        ZUC_S0[((w >> 8) & 0xff) as usize],
        ZUC_S1[(w & 0xff) as usize],
    ])
}

struct Zuc {
    lfsr: [u32; 16],
    r1: u32,
    r2: u32,
    x: [u32; 4],
}

impl Zuc {
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut lfsr = [0u32; 16];
        for index in 0..16 {
            lfsr[index] =
                (u32::from(key[index]) << 23) | (ZUC_EK_D[index] << 8) | u32::from(iv[index]);
        }
        let mut zuc = Self {
            lfsr,
            r1: 0,
            r2: 0,
            x: [0; 4],
        };
        for _ in 0..32 {
            zuc.bit_reorganization();
            let w = zuc.f();
            zuc.clock_lfsr(Some(w >> 1));
        }
        zuc.bit_reorganization();
        zuc.f();
        zuc.clock_lfsr(None);
        wipe_words(&mut lfsr);
        zuc
    }

    fn bit_reorganization(&mut self) {
        let s = self.lfsr;
        self.x[0] = ((s[15] & 0x7fff_8000) << 1) | (s[14] & 0xffff);
        self.x[1] = ((s[11] & 0xffff) << 16) | (s[9] >> 15);
        self.x[2] = ((s[7] & 0xffff) << 16) | (s[5] >> 15);
        self.x[3] = ((s[2] & 0xffff) << 16) | (s[0] >> 15);
    }

    fn f(&mut self) -> u32 {
        let w = (self.x[0] ^ self.r1).wrapping_add(self.r2);
        let w1 = self.r1.wrapping_add(self.x[1]);
        let w2 = self.r2 ^ self.x[2];
        let u = zuc_l1((w1 << 16) | (w2 >> 16));
        let v = zuc_l2((w2 << 16) | (w1 >> 16));
        self.r1 = zuc_sbox(u);
        self.r2 = zuc_sbox(v);
        w
    }

    fn clock_lfsr(&mut self, u: Option<u32>) {
        let s = self.lfsr;
        let mut f = s[0];
        for (index, power) in [(0usize, 8u32), (4, 20), (10, 21), (13, 17), (15, 15)] {
            f = add_m(f, mul_by_pow2(s[index], power));
        }
        if let Some(u) = u {
            f = add_m(f, u);
        }
        self.lfsr.copy_within(1..16, 0);
        self.lfsr[15] = f;
    }

    fn next_word(&mut self) -> u32 {
        self.bit_reorganization();
        let z = self.f() ^ self.x[3];
        self.clock_lfsr(None);
        z
    }
}

impl Drop for Zuc {
    fn drop(&mut self) {
        wipe_words(&mut self.lfsr);
        wipe_words(&mut self.x);
        self.r1 = 0;
        self.r2 = 0;
    }
}

// ---------------------------------------------------------------------------
// AES-128 (FIPS 197), encryption only, as used by 128-NEA2 in CTR mode.

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn xtime(a: u8) -> u8 {
    mul_x(a, 0x1b)
}

fn aes128_round_keys(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut words = [[0u8; 4]; 44];
    for index in 0..4 {
        words[index].copy_from_slice(&key[4 * index..4 * index + 4]);
    }
    for index in 4..44 {
        let mut t = words[index - 1];
        if index % 4 == 0 {
            t = [
                SR[t[1] as usize] ^ AES_RCON[index / 4 - 1],
                SR[t[2] as usize],
                SR[t[3] as usize],
                SR[t[0] as usize],
            ];
        }
        for byte in 0..4 {
            words[index][byte] = words[index - 4][byte] ^ t[byte];
        }
    }
    let mut round_keys = [[0u8; 16]; 11];
    for round in 0..11 {
        for column in 0..4 {
            round_keys[round][4 * column..4 * column + 4]
                .copy_from_slice(&words[4 * round + column]);
        }
    }
    for word in words.iter_mut() {
        wipe(word);
    }
    round_keys
}

fn aes128_encrypt(round_keys: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut state = [0u8; 16];
    for index in 0..16 {
        state[index] = input[index] ^ round_keys[0][index];
    }
    for round in 1..11 {
        // SubBytes and ShiftRows (column-major state).
        let mut next = [0u8; 16];
        for index in 0..16 {
            let row = index % 4;
            let column = index / 4;
            next[index] = SR[state[row + 4 * ((column + row) % 4)] as usize];
        }
        if round != 10 {
            for column in 0..4 {
                let a = [
                    next[4 * column],
                    next[4 * column + 1],
                    next[4 * column + 2],
                    next[4 * column + 3],
                ];
                next[4 * column] = xtime(a[0]) ^ xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
                next[4 * column + 1] = a[0] ^ xtime(a[1]) ^ xtime(a[2]) ^ a[2] ^ a[3];
                next[4 * column + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ xtime(a[3]) ^ a[3];
                next[4 * column + 3] = xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xtime(a[3]);
            }
        }
        for index in 0..16 {
            state[index] = next[index] ^ round_keys[round][index];
        }
    }
    state
}

const SR: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];
const SQ: [u8; 256] = [
    0x25, 0x24, 0x73, 0x67, 0xd7, 0xae, 0x5c, 0x30, 0xa4, 0xee, 0x6e, 0xcb, 0x7d, 0xb5, 0x82, 0xdb,
    0xe4, 0x8e, 0x48, 0x49, 0x4f, 0x5d, 0x6a, 0x78, 0x70, 0x88, 0xe8, 0x5f, 0x5e, 0x84, 0x65, 0xe2,
    0xd8, 0xe9, 0xcc, 0xed, 0x40, 0x2f, 0x11, 0x28, 0x57, 0xd2, 0xac, 0xe3, 0x4a, 0x15, 0x1b, 0xb9,
    0xb2, 0x80, 0x85, 0xa6, 0x2e, 0x02, 0x47, 0x29, 0x07, 0x4b, 0x0e, 0xc1, 0x51, 0xaa, 0x89, 0xd4,
    0xca, 0x01, 0x46, 0xb3, 0xef, 0xdd, 0x44, 0x7b, 0xc2, 0x7f, 0xbe, 0xc3, 0x9f, 0x20, 0x4c, 0x64,
    0x83, 0xa2, 0x68, 0x42, 0x13, 0xb4, 0x41, 0xcd, 0xba, 0xc6, 0xbb, 0x6d, 0x4d, 0x71, 0x21, 0xf4,
    0x8d, 0xb0, 0xe5, 0x93, 0xfe, 0x8f, 0xe6, 0xcf, 0x43, 0x45, 0x31, 0x22, 0x37, 0x36, 0x96, 0xfa,
    0xbc, 0x0f, 0x08, 0x52, 0x1d, 0x55, 0x1a, 0xc5, 0x4e, 0x23, 0x69, 0x7a, 0x92, 0xff, 0x5b, 0x5a,
    0xeb, 0x9a, 0x1c, 0xa9, 0xd1, 0x7e, 0x0d, 0xfc, 0x50, 0x8a, 0xb6, 0x62, 0xf5, 0x0a, 0xf8, 0xdc,
    0x03, 0x3c, 0x0c, 0x39, 0xf1, 0xb8, 0xf3, 0x3d, 0xf2, 0xd5, 0x97, 0x66, 0x81, 0x32, 0xa0, 0x00,
    0x06, 0xce, 0xf6, 0xea, 0xb7, 0x17, 0xf7, 0x8c, 0x79, 0xd6, 0xa7, 0xbf, 0x8b, 0x3f, 0x1f, 0x53,
    0x63, 0x75, 0x35, 0x2c, 0x60, 0xfd, 0x27, 0xd3, 0x94, 0xa5, 0x7c, 0xa1, 0x05, 0x58, 0x2d, 0xbd,
    0xd9, 0xc7, 0xaf, 0x6b, 0x54, 0x0b, 0xe0, 0x38, 0x04, 0xc8, 0x9d, 0xe7, 0x14, 0xb1, 0x87, 0x9c,
    0xdf, 0x6f, 0xf9, 0xda, 0x2a, 0xc4, 0x59, 0x16, 0x74, 0x91, 0xab, 0x26, 0x61, 0x76, 0x34, 0x2b,
    0xad, 0x99, 0xfb, 0x72, 0xec, 0x33, 0x12, 0xde, 0x98, 0x3b, 0xc0, 0x9b, 0x3e, 0x18, 0x10, 0x3a,
    0x56, 0xe1, 0x77, 0xc9, 0x1e, 0x9e, 0x95, 0xa3, 0x90, 0x19, 0xa8, 0x6c, 0x09, 0xd0, 0xf0, 0x86,
];
const ZUC_S0: [u8; 256] = [
    0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
    0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
    0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
    0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
    0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
    0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
    0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
    0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
    0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
    0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
    0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
    0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
    0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
    0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
    0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
    0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60,
];
const ZUC_S1: [u8; 256] = [
    0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
    0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
    0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
    0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
    0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
    0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
    0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
    0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
    0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
    0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
    0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
    0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
    0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
    0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
    0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
    0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2,
];
const ZUC_EK_D: [u32; 16] = [
    0x44d7, 0x26bc, 0x626b, 0x135e, 0x5789, 0x35e2, 0x7135, 0x09af, 0x4d78, 0x2f13, 0x6bc4, 0x1af1,
    0x5e26, 0x3c4d, 0x789a, 0x47ac,
];

#[cfg(test)]
mod tests {
    use super::*;

    impl NasEncKey {
        pub(crate) fn test_bytes(&self) -> [u8; 16] {
            self.0
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn key16(text: &str) -> NasEncKey {
        let mut key = [0u8; 16];
        key.copy_from_slice(&hex(text));
        NasEncKey(key)
    }

    fn key32(text: &str) -> SessionKey {
        let mut key = [0u8; 32];
        key.copy_from_slice(&hex(text));
        SessionKey(key)
    }

    /// Test sets 1 and 2 of each algorithm: TS 33.401 Annex C.1 (128-EEA2),
    /// C.3 (128-EEA1, SNOW 3G test data of ETSI/SAGE) and the ETSI/SAGE
    /// 128-EEA3 implementors' test data (Document 3). NEA1/2/3 are the same
    /// algorithms (TS 33.501 Annex D). Values extracted by script from
    /// srsRAN_4G lib/test/common/test_eea{1,2,3}.cc. Lengths are in bits;
    /// the unused bits of the last octet are masked on both sides.
    #[test]
    fn nea1_nea2_nea3_match_the_3gpp_test_sets_0_5_0() {
        let sets: [(NasCipher, &str, u32, u8, u8, usize, &str, &str); 6] = [
            (
                NasCipher::Nea1,
                "d3c5d592327fb11c4035c6680af8c6d1",
                0x398a59b4,
                0x15,
                1,
                253,
                "981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0",
                "5d5bfe75eb04f68ce0a12377ea00b37d47c6a0ba06309155086a859c4341b378",
            ),
            (
                NasCipher::Nea1,
                "2bd6459f82c440e0952c49104805ff48",
                0xc675a64b,
                0x0c,
                1,
                798,
                "7ec61272743bf1614726446a6c38ced166f6ca76eb5430044286346cef130f92922b03450d3a9975e5bd2ea0eb55ad8e1b199e3ec4316020e9a1b285e762795359b7bdfd39bef4b2484583d5afe082aee638bf5fd5a606193901a08f4ab41aab9b134880",
                "3f67850714b8da69efb727ed7a6c0c50714ad736c4f5600006e3525be807c467c677ff864af45fba09c27cde38f87a1f84d59ab255408f2c7b82f9ead41a1fe65eabebfbc1f3a4c56c9a26fcf7b3d66d0220ee4775bc58170a2b12f3431d11b344d6e36c",
            ),
            (
                NasCipher::Nea2,
                "d3c5d592327fb11c4035c6680af8c6d1",
                0x398a59b4,
                0x15,
                1,
                253,
                "981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0",
                "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78",
            ),
            (
                NasCipher::Nea2,
                "2bd6459f82c440e0952c49104805ff48",
                0xc675a64b,
                0x0c,
                1,
                798,
                "7ec61272743bf1614726446a6c38ced166f6ca76eb5430044286346cef130f92922b03450d3a9975e5bd2ea0eb55ad8e1b199e3ec4316020e9a1b285e762795359b7bdfd39bef4b2484583d5afe082aee638bf5fd5a606193901a08f4ab41aab9b134880",
                "5961605353c64bdca15b195e288553a910632506d6200aa790c4c806c99904cf2445cc50bb1cf168a49673734e081b57e324ce5259c0e78d4cd97b870976503c0943f2cb5ae8f052c7b7d392239587b8956086bcab18836042e2e6ce42432a17105c53d0",
            ),
            (
                NasCipher::Nea3,
                "173d14ba5003731d7a60049470f00a29",
                0x66035492,
                0x0f,
                0,
                193,
                "6cf65340735552ab0c9752fa6f9025fe0bd675d9005875b200",
                "a6c85fc66afb8533aafc2518dfe784940ee1e4b030238cc800",
            ),
            (
                NasCipher::Nea3,
                "e5bd3ea0eb55ade866c6ac58bd54302a",
                0x00056823,
                0x18,
                1,
                800,
                "14a8ef693d678507bbe7270a7f67ff5006c3525b9807e467c4e56000ba338f5d429559036751822246c80d3b38f07f4be2d8ff5805f5132229bde93bbbdcaf382bf1ee972fbf9977bada8945847a2a6c9ad34a667554e04d1f7fa2c33241bd8f01ba220d",
                "131d43e0dea1be5c5a1bfd971d852cbf712d7b4f57961fea3208afa8bca433f456ad09c7417e58bc69cf8866d1353f74865e80781d202dfb3ecff7fcbc3b190fe82a204ed0e350fc0f6f2613b2f2bca6df5a473a57a4a00d985ebad880d6f23864a07b01",
            ),
        ];
        for (cipher, key, count, bearer, direction, bits, plain, cipher_text) in sets {
            let mut data = hex(plain);
            nas_decipher(cipher, &key16(key), count, bearer, direction, &mut data);
            let mut expected = hex(cipher_text);
            if bits % 8 != 0 {
                let mask = 0xffu8 << (8 - bits % 8);
                *data.last_mut().unwrap() &= mask;
                *expected.last_mut().unwrap() &= mask;
            }
            assert_eq!(data, expected, "{cipher:?} count {count:#x} {bits} bits");
        }
    }

    /// RFC 4231 §4.2 and §4.3 (the KDF primitive).
    #[test]
    fn hmac_sha256_matches_rfc4231_0_5_0() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There").to_vec(),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    /// KDF vectors. TS 33.501 publishes no test data for Annex A; these are
    /// the interoperability vectors of srsRAN_4G
    /// lib/test/common/test_security_kdf.cc (test_generate_k_amf,
    /// test_generate_k_amf_2, test_generate_nas_5g), extracted by script.
    #[test]
    fn k_amf_and_k_nas_enc_match_the_kdf_vectors_0_5_0() {
        for (k_seaf, supi, k_amf) in [
            (
                "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548",
                "901700000021309",
                "46237ef051d6a16a3927525fa65cc39544cdfd7990b946ad796530e6d787a0da",
            ),
            (
                "302ab7c94fae97e043b370d3eb1f5468f6a1d455d656a4cab351eacfb9f7e136",
                "001010123456780",
                "8f2a5d6c12608d8a0a8d330a719dee07226b47417b661af58490eab07aa437a4",
            ),
        ] {
            let derived = k_amf_from_k_seaf(&key32(k_seaf), supi, &[0x00, 0x00]);
            assert_eq!(derived.0.to_vec(), hex(k_amf), "SUPI class test vector");
        }
        let k_amf = key32("7d861852b42a86b596fe22c8f50b9b895a1e21716b61b8d122785e25bafc0d07");
        // NEA0 (identity 0) enc key, and the 128-NIA2 int key through the
        // same KDF (P0 = 0x02): the 256-bit outputs of the vector.
        assert_eq!(
            kdf(&k_amf.0, 0x69, &[&[0x01], &[0x00]]).to_vec(),
            hex("83856a0181595521c9d32a193f59c8a8fc7e99b98b8c04201f4f9d81433b6b38")
        );
        assert_eq!(
            kdf(&k_amf.0, 0x69, &[&[0x02], &[0x02]]).to_vec(),
            hex("25c58e27e7d2c495f3d735293a82bffaa53ee884b98d366b0289231ec4191ed3")
        );
        assert_eq!(
            k_nas_enc_5g(&k_amf, NasCipher::Nea0).0.to_vec(),
            hex("83856a0181595521c9d32a193f59c8a8fc7e99b98b8c04201f4f9d81433b6b38")[16..].to_vec()
        );
    }

    /// Fabricated capture: a plain Configuration Update Command (7e0054)
    /// ciphered under each algorithm with K_NASenc derived from the K_AMF
    /// test vector above, NAS COUNT 0x0105, bearer 0, downlink. The
    /// expected ciphertexts were computed by an independent Python
    /// reference checked against all 17 srsRAN test sets.
    #[test]
    fn fabricated_nas_round_trips_under_nea1_nea2_nea3_0_5_0() {
        let k_amf = key32("7d861852b42a86b596fe22c8f50b9b895a1e21716b61b8d122785e25bafc0d07");
        for (cipher, cipher_text) in [
            (NasCipher::Nea1, "debc15"),
            (NasCipher::Nea2, "4a3ffe"),
            (NasCipher::Nea3, "73ab64"),
        ] {
            let key = k_nas_enc_5g(&k_amf, cipher);
            let mut data = vec![0x7e, 0x00, 0x54];
            nas_decipher(cipher, &key, 0x0105, 0, 1, &mut data);
            assert_eq!(data, hex(cipher_text), "{cipher:?}");
            nas_decipher(cipher, &key, 0x0105, 0, 1, &mut data);
            assert_eq!(data, vec![0x7e, 0x00, 0x54], "{cipher:?}");
        }
    }

    /// 0.6.0 (§3) — EPS KDF vector: srsRAN_4G test_generate_k_nas (K_ASME →
    /// K_NASenc for EEA0, K_NASint for 128-EIA1; 256-bit outputs). TS 33.401
    /// publishes no test data for Annex A: interoperability vector,
    /// declared. Then a fabricated TAU Complete (07 4a) round trip under
    /// EEA1/2/3, NAS COUNT 0x0105, bearer 0, uplink, expected ciphertexts
    /// from the independent Python reference.
    #[test]
    fn k_nas_enc_eps_matches_the_kdf_vector_and_round_trips_0_6_0() {
        let k_asme = key32("d5ef4d8f33266902295d42f322a2f2cf11fb2ccc124c09b4d88d361597037990");
        assert_eq!(
            kdf(&k_asme.0, 0x15, &[&[0x01], &[0x00]]).to_vec(),
            hex("cf7a27beab1e78bf5bb1f95b05829a72e4cf7fecbad4b8c37db4a190e119225c")
        );
        assert_eq!(
            kdf(&k_asme.0, 0x15, &[&[0x02], &[0x01]]).to_vec(),
            hex("b855871d17d4a717e931d9a6069c6e54b79408e243dd367dc8c6392295b3b451")
        );
        assert_eq!(
            k_nas_enc_eps(&k_asme, NasCipher::Nea0).0.to_vec(),
            hex("cf7a27beab1e78bf5bb1f95b05829a72e4cf7fecbad4b8c37db4a190e119225c")[16..].to_vec()
        );
        for (cipher, cipher_text) in [
            (NasCipher::Nea1, "c4b8"),
            (NasCipher::Nea2, "ecbd"),
            (NasCipher::Nea3, "cc5c"),
        ] {
            let key = k_nas_enc_eps(&k_asme, cipher);
            let mut data = vec![0x07, 0x4a];
            nas_decipher(cipher, &key, 0x0105, 0, 0, &mut data);
            assert_eq!(data, hex(cipher_text), "{cipher:?}");
            nas_decipher(cipher, &key, 0x0105, 0, 0, &mut data);
            assert_eq!(data, vec![0x07, 0x4a], "{cipher:?}");
        }
    }

    #[test]
    fn wipe_zeroes_key_material_0_5_0() {
        let mut bytes = [0xa5u8; 16];
        wipe(&mut bytes);
        assert_eq!(bytes, [0u8; 16]);
        let mut words = [0xdead_beefu32; 4];
        wipe_words(&mut words);
        assert_eq!(words, [0u32; 4]);
    }

    /// Sadok 7435550412 — a session key never reaches a log, a file or an
    /// output. Structural guard: the key types derive and implement nothing
    /// but `Drop`, the production part of this module has no output, file
    /// or formatting call, and no crate outside `decoder-nas` uses the key
    /// API yet (the SBI → NAS wiring lot must extend this guard).
    #[test]
    fn session_keys_never_reach_an_output_0_5_0() {
        // 0.11.0 — the one way a stored key leaves its box is the in-memory
        // handoff, which stores K_SEAF and K_ASME only.
        assert_eq!(include_str!("nas_crypto.rs").split("#[cfg(test)]").next().unwrap().matches("fn hand_over_to").count(), 1);
        assert_eq!(include_str!("nas_keys.rs").split("#[cfg(test)]").next().unwrap().matches("hand_over_to").count(), 0);
        assert_eq!(include_str!("nas_keys/handoff.rs").matches(".hand_over_to(").count(), 2);
        let source = include_str!("nas_crypto.rs");
        let production = &source[..source.find("#[cfg(test)]").unwrap()];
        let lines: Vec<&str> = production.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for key_type in ["SessionKey", "NasEncKey"] {
                if line.starts_with(&format!("pub struct {key_type}")) {
                    assert!(
                        !lines[index.saturating_sub(1)]
                            .trim_start()
                            .starts_with("#["),
                        "{key_type} carries an attribute: {}",
                        lines[index - 1]
                    );
                }
                if line.contains(&format!("for {key_type}")) {
                    assert!(
                        line.starts_with(&format!("impl Drop for {key_type}")),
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
                "impl fmt",
                "Debug for",
                "Display for",
                "Clone for",
                "-> &[u8",
            ] {
                assert!(
                    !line.contains(forbidden),
                    "line {} of nas_crypto.rs: {forbidden}",
                    index + 1
                );
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut consumers = Vec::new();
        let mut pending = vec![root];
        while let Some(dir) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                // `file_type` does not follow symbolic links: no loop.
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    if !matches!(
                        name.as_str(),
                        "target" | "node_modules" | ".git" | "decoder-nas"
                    ) {
                        pending.push(path);
                    }
                } else if kind.is_file() && name.ends_with(".rs") {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    if text.contains("nas_crypto")
                        || text.contains("NasEncKey")
                        || text.contains("decode_deciphered")
                    {
                        consumers.push(path.display().to_string());
                    }
                }
            }
        }
        assert!(
            consumers.is_empty(),
            "session-key API used outside decoder-nas: {consumers:?}"
        );
    }
}
