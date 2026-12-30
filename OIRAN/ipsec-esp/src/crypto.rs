//! 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294) — the primitives of
//! ESP: AES-128/192/256 (FIPS-197), GCM (NIST SP 800-38D, as RFC 4106 uses
//! it), CBC (RFC 3602), SHA-1 and SHA-256 (FIPS 180-4) and HMAC (RFC 2104).
//!
//! Pure Rust, no dependency. Every type that holds key material (the AES key
//! schedule, a hash state fed with a key, a raw key) implements no `Debug`,
//! `Display`, `Clone` nor serde, and wipes its bytes when dropped.

/// Overwrites `bytes` with zeroes; the compiler may not elide the writes.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn wipe_words(words: &mut [u32]) {
    for word in words.iter_mut() {
        unsafe { std::ptr::write_volatile(word, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn wipe_u128(value: &mut u128) {
    unsafe { std::ptr::write_volatile(value, 0) };
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Equality in a time that depends on the length only.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

// ---------------------------------------------------------------- AES

/// GF(2^8) product modulo x^8 + x^4 + x^3 + x + 1, without branch.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    let mut bit = 0;
    while bit < 8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let high = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(high));
        b >>= 1;
        bit += 1;
    }
    product
}

/// The S-box and its inverse, computed from their definition (FIPS-197
/// §5.1.1): multiplicative inverse through the powers of the generator 3,
/// then the affine map.
const fn build_sboxes() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];
    let mut x = 1u8;
    let mut power = 0;
    while power < 255 {
        exp[power] = x;
        log[x as usize] = power as u8;
        x = gmul(x, 3);
        power += 1;
    }
    let mut sbox = [0u8; 256];
    let mut inverse = [0u8; 256];
    let mut value = 0;
    while value < 256 {
        let inv = if value == 0 { 0 } else { exp[(255 - log[value] as usize) % 255] };
        let s = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        sbox[value] = s;
        inverse[s as usize] = value as u8;
        value += 1;
    }
    (sbox, inverse)
}

const SBOXES: ([u8; 256], [u8; 256]) = build_sboxes();
const SBOX: [u8; 256] = SBOXES.0;
const INV_SBOX: [u8; 256] = SBOXES.1;
const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// An expanded AES key (128, 192 or 256 bits). The first round key is the
/// key itself: dropping the schedule wipes it.
pub struct Aes {
    round_keys: [[u8; 16]; 15],
    rounds: u8,
}

impl Drop for Aes {
    fn drop(&mut self) {
        for round_key in self.round_keys.iter_mut() {
            wipe(round_key);
        }
    }
}

impl Aes {
    /// `None` unless the key is 16, 24 or 32 bytes long.
    pub fn new(key: &[u8]) -> Option<Self> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut words = [[0u8; 4]; 60];
        for (index, word) in words.iter_mut().take(nk).enumerate() {
            word.copy_from_slice(&key[4 * index..4 * index + 4]);
        }
        for index in nk..total {
            let mut t = words[index - 1];
            if index % nk == 0 {
                t = [
                    SBOX[t[1] as usize] ^ RCON[index / nk],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
            } else if nk > 6 && index % nk == 4 {
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
            }
            for byte in 0..4 {
                words[index][byte] = words[index - nk][byte] ^ t[byte];
            }
            wipe(&mut t);
        }
        let mut aes = Aes { round_keys: [[0u8; 16]; 15], rounds: rounds as u8 };
        for round in 0..=rounds {
            for column in 0..4 {
                aes.round_keys[round][4 * column..4 * column + 4].copy_from_slice(&words[4 * round + column]);
            }
        }
        for word in words.iter_mut() {
            wipe(word);
        }
        Some(aes)
    }

    fn add_round_key(&self, state: &mut [u8; 16], round: usize) {
        for (byte, key) in state.iter_mut().zip(&self.round_keys[round]) {
            *byte ^= key;
        }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let rounds = usize::from(self.rounds);
        let mut state = *block;
        self.add_round_key(&mut state, 0);
        for round in 1..=rounds {
            let mut next = [0u8; 16];
            for (index, slot) in next.iter_mut().enumerate() {
                let (row, column) = (index % 4, index / 4);
                *slot = SBOX[state[row + 4 * ((column + row) % 4)] as usize];
            }
            if round != rounds {
                for column in 0..4 {
                    let a = [next[4 * column], next[4 * column + 1], next[4 * column + 2], next[4 * column + 3]];
                    next[4 * column] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
                    next[4 * column + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
                    next[4 * column + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
                    next[4 * column + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
                }
            }
            state = next;
            self.add_round_key(&mut state, round);
        }
        state
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let rounds = usize::from(self.rounds);
        let mut state = *block;
        self.add_round_key(&mut state, rounds);
        for round in (0..rounds).rev() {
            let mut next = [0u8; 16];
            for row in 0..4 {
                for column in 0..4 {
                    next[row + 4 * ((column + row) % 4)] = INV_SBOX[state[row + 4 * column] as usize];
                }
            }
            state = next;
            self.add_round_key(&mut state, round);
            if round != 0 {
                for column in 0..4 {
                    let a = [state[4 * column], state[4 * column + 1], state[4 * column + 2], state[4 * column + 3]];
                    state[4 * column] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
                    state[4 * column + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
                    state[4 * column + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
                    state[4 * column + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
                }
            }
        }
        state
    }
}

// ---------------------------------------------------------------- GCM

/// Product in GF(2^128) with the bit order of SP 800-38D §6.3, without branch.
fn gf_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe1 << 120;
    let mut z = 0u128;
    let mut v = y;
    for bit in 0..128 {
        z ^= v & 0u128.wrapping_sub((x >> (127 - bit)) & 1);
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(v & 1));
    }
    z
}

fn ghash_update(h: u128, y: &mut u128, data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        *y = gf_mul(*y ^ u128::from_be_bytes(block), h);
    }
}

/// The GCM tag (SP 800-38D §7.1 steps 5-6) of `ciphertext` and `aad`, for
/// the pre-counter block `j0`.
pub(crate) fn gcm_tag(aes: &Aes, j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut y = 0u128;
    ghash_update(h, &mut y, aad);
    ghash_update(h, &mut y, ciphertext);
    let lengths = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    y = gf_mul(y ^ lengths, h);
    wipe_u128(&mut h);
    let tag = (u128::from_be_bytes(aes.encrypt_block(j0)) ^ y).to_be_bytes();
    wipe_u128(&mut y);
    tag
}

/// AES-GCM authenticated decryption (SP 800-38D §7.2) with a 96-bit nonce.
/// The tag is checked before any plaintext is produced; `None` on mismatch.
pub fn gcm_open(aes: &Aes, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
    if tag.is_empty() || tag.len() > 16 {
        return None;
    }
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let mut expected = gcm_tag(aes, &counter, aad, ciphertext);
    let authentic = ct_eq(&expected[..tag.len()], tag);
    wipe(&mut expected);
    if !authentic {
        return None;
    }
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (index, chunk) in ciphertext.chunks(16).enumerate() {
        let block = (index as u32).wrapping_add(2);
        counter[12..].copy_from_slice(&block.to_be_bytes());
        let mut stream = aes.encrypt_block(&counter);
        plaintext.extend(chunk.iter().zip(stream.iter()).map(|(c, s)| c ^ s));
        wipe(&mut stream);
    }
    Some(plaintext)
}

/// AES-CBC decryption (RFC 3602), no padding removed; `None` unless the
/// ciphertext is a whole number of blocks.
pub fn cbc_decrypt(aes: &Aes, iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() % 16 != 0 {
        return None;
    }
    let mut previous = *iv;
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let decrypted = aes.decrypt_block(&block);
        plaintext.extend(decrypted.iter().zip(previous.iter()).map(|(d, p)| d ^ p));
        previous = block;
    }
    Some(plaintext)
}

// ---------------------------------------------------------------- SHA

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    Sha1,
    Sha256,
}

impl HashKind {
    pub fn output_len(self) -> usize {
        match self {
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// A SHA-1 or SHA-256 computation. Its state may derive from a key (HMAC):
/// it is wiped when dropped.
pub struct Hasher {
    kind: HashKind,
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Drop for Hasher {
    fn drop(&mut self) {
        wipe_words(&mut self.state);
        wipe(&mut self.buffer);
    }
}

impl Hasher {
    pub fn new(kind: HashKind) -> Self {
        let state = match kind {
            HashKind::Sha1 => [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, 0, 0, 0],
            HashKind::Sha256 => [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
        };
        Hasher { kind, state, buffer: [0u8; 64], buffered: 0, length: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (index, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([block[4 * index], block[4 * index + 1], block[4 * index + 2], block[4 * index + 3]]);
        }
        match self.kind {
            HashKind::Sha1 => {
                for index in 16..80 {
                    w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
                }
                let [mut a, mut b, mut c, mut d, mut e, ..] = self.state;
                for (index, word) in w.iter().enumerate() {
                    let (f, k) = match index {
                        0..=19 => ((b & c) | (!b & d), 0x5a827999),
                        20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                        40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                        _ => (b ^ c ^ d, 0xca62c1d6),
                    };
                    let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
                    e = d;
                    d = c;
                    c = b.rotate_left(30);
                    b = a;
                    a = t;
                }
                for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e]) {
                    *slot = slot.wrapping_add(value);
                }
            }
            HashKind::Sha256 => {
                for index in 16..64 {
                    let s0 = w[index - 15].rotate_right(7) ^ w[index - 15].rotate_right(18) ^ (w[index - 15] >> 3);
                    let s1 = w[index - 2].rotate_right(17) ^ w[index - 2].rotate_right(19) ^ (w[index - 2] >> 10);
                    w[index] = w[index - 16].wrapping_add(s0).wrapping_add(w[index - 7]).wrapping_add(s1);
                }
                let mut v = self.state;
                for index in 0..64 {
                    let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
                    let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
                    let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[index]).wrapping_add(w[index]);
                    let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
                    let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
                    let t2 = s0.wrapping_add(maj);
                    v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
                }
                for (slot, value) in self.state.iter_mut().zip(v) {
                    *slot = slot.wrapping_add(value);
                }
                wipe_words(&mut v);
            }
        }
        wipe_words(&mut w);
    }

    /// The digest; the first `output_len()` bytes of the array are meaningful.
    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.length.wrapping_mul(8);
        self.update_padding(bits);
        let mut out = [0u8; 32];
        let words = self.kind.output_len() / 4;
        for (index, word) in self.state.iter().take(words).enumerate() {
            out[4 * index..4 * index + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn update_padding(&mut self, bits: u64) {
        let mut tail = [0u8; 72];
        tail[0] = 0x80;
        let pad = if self.buffered < 56 { 56 - self.buffered } else { 120 - self.buffered };
        tail[pad..pad + 8].copy_from_slice(&bits.to_be_bytes());
        let length = self.length;
        self.update(&tail[..pad + 8]);
        self.length = length;
    }
}

/// HMAC (RFC 2104) of the concatenation of `parts`. Every key-derived block
/// is wiped before return.
pub fn hmac(kind: HashKind, key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut hasher = Hasher::new(kind);
        hasher.update(key);
        let mut digest = hasher.finalize();
        block[..kind.output_len()].copy_from_slice(&digest[..kind.output_len()]);
        wipe(&mut digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut pad = [0u8; 64];
    for (slot, byte) in pad.iter_mut().zip(block.iter()) {
        *slot = byte ^ 0x36;
    }
    let mut inner = Hasher::new(kind);
    inner.update(&pad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();
    for (slot, byte) in pad.iter_mut().zip(block.iter()) {
        *slot = byte ^ 0x5c;
    }
    let mut outer = Hasher::new(kind);
    outer.update(&pad);
    outer.update(&inner_digest[..kind.output_len()]);
    wipe(&mut pad);
    wipe(&mut block);
    wipe(&mut inner_digest);
    outer.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|byte| byte.is_ascii_hexdigit()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn block(text: &str) -> [u8; 16] {
        hex(text).try_into().unwrap()
    }

    #[test]
    fn the_sboxes_match_fips_197() {
        assert_eq!((SBOX[0x00], SBOX[0x01], SBOX[0x53], SBOX[0xff]), (0x63, 0x7c, 0xed, 0x16));
        for value in 0..256 {
            assert_eq!(INV_SBOX[SBOX[value] as usize] as usize, value);
        }
    }

    /// FIPS-197 Appendix C.1, C.2, C.3: one block each way per key size.
    #[test]
    fn aes_matches_fips_197_appendix_c() {
        let plaintext = block("00112233445566778899aabbccddeeff");
        for (key, ciphertext) in [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let aes = Aes::new(&hex(key)).unwrap();
            assert_eq!(aes.encrypt_block(&plaintext), block(ciphertext), "{key}");
            assert_eq!(aes.decrypt_block(&block(ciphertext)), plaintext, "{key}");
        }
        assert!(Aes::new(&[0u8; 15]).is_none());
    }

    /// The GCM test cases of McGrew and Viega, « The Galois/Counter Mode of
    /// Operation », Appendix B, to which RFC 4106 §9 refers: cases 3 and 4
    /// (AES-128) and 15 and 16 (AES-256), 96-bit IV.
    #[test]
    fn gcm_matches_the_test_cases_rfc_4106_refers_to() {
        let p = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
        let c128 = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
        let c256 = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad";
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let nonce: [u8; 12] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let cases = [
            ("feffe9928665731c6d6a8f9467308308", 64, &[][..], c128, "4d5c2af327cd64a62cf35abd2ba6fab4"),
            ("feffe9928665731c6d6a8f9467308308", 60, &aad[..], c128, "5bc94fbc3221a5db94fae95ae7121a47"),
            ("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", 64, &[][..], c256, "b094dac5d93471bdec1a502270e3cc6c"),
            ("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", 60, &aad[..], c256, "76fc6ece0f4e1768cddf8853bb2d551b"),
        ];
        for (key, length, aad, ciphertext, tag) in cases {
            let aes = Aes::new(&hex(key)).unwrap();
            let ciphertext = &hex(ciphertext)[..length];
            let tag = hex(tag);
            assert_eq!(gcm_open(&aes, &nonce, aad, ciphertext, &tag), Some(hex(p)[..length].to_vec()), "{key} {length}");
            let mut forged = tag.clone();
            forged[15] ^= 1;
            assert_eq!(gcm_open(&aes, &nonce, aad, ciphertext, &forged), None, "forged tag");
        }
    }

    /// RFC 3602 §4, cases 1 and 2.
    #[test]
    fn cbc_matches_rfc_3602() {
        let aes = Aes::new(&hex("06a9214036b8a15b512e03d534120006")).unwrap();
        let iv = block("3dafba429d9eb430b422da802c9fac41");
        assert_eq!(cbc_decrypt(&aes, &iv, &hex("e353779c1079aeb82708942dbe77181a")), Some(b"Single block msg".to_vec()));
        let aes = Aes::new(&hex("c286696d887c9aa0611bbb3e2025a45a")).unwrap();
        let iv = block("562e17996d093d28ddb3ba695a2e6f58");
        assert_eq!(
            cbc_decrypt(&aes, &iv, &hex("d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1")),
            Some(hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
        );
        assert_eq!(cbc_decrypt(&aes, &iv, &[0u8; 15]), None);
    }

    #[test]
    fn sha_matches_fips_180_examples() {
        let digest = |kind, data: &[u8]| {
            let mut hasher = Hasher::new(kind);
            hasher.update(data);
            hasher.finalize()[..HashKind::output_len(kind)].to_vec()
        };
        assert_eq!(digest(HashKind::Sha1, b"abc"), hex("a9993e364706816aba3e25717850c26c9cd0d89d"));
        assert_eq!(digest(HashKind::Sha256, b"abc"), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(digest(HashKind::Sha1, long), hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
        assert_eq!(digest(HashKind::Sha256, long), hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    }

    /// HMAC-SHA-1-96 (RFC 2404): RFC 2404 refers to the HMAC-SHA-1 test
    /// cases of RFC 2202 §3; cases 1, 2 and 6, truncated to 96 bits.
    #[test]
    fn hmac_sha1_96_matches_rfc_2404() {
        let mac = |key: &[u8], data: &[u8]| hmac(HashKind::Sha1, key, &[data])[..12].to_vec();
        assert_eq!(mac(&[0x0b; 20], b"Hi There"), hex("b617318655057264e28bc0b6"));
        assert_eq!(mac(b"Jefe", b"what do ya want for nothing?"), hex("effcdf6ae5eb2fa2d27416d5"));
        assert_eq!(
            mac(&[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First"),
            hex("aa4ae5e15272d00e95705637")
        );
    }

    /// RFC 4868 §2.7.2.1 (HMAC-SHA-256-128 with a 32-byte key), test cases
    /// 1 and 2 (« PRF-1 », « PRF-2 » keys are the authenticator keys of §2.7.2).
    #[test]
    fn hmac_sha256_128_matches_rfc_4868() {
        let mac = |key: &[u8], data: &[u8]| hmac(HashKind::Sha256, key, &[data])[..16].to_vec();
        assert_eq!(mac(&[0x0b; 32], b"Hi There"), hex("198a607eb44bfbc69903a0f1cf2bbdc5"));
        assert_eq!(
            mac(b"JefeJefeJefeJefeJefeJefeJefeJefe", b"what do ya want for nothing?"),
            hex("167f928588c5cc2eef8e3093caa0e87c")
        );
    }

    #[test]
    fn ct_eq_compares_whole_slices() {
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    /// Dropping an expanded key wipes it: no byte of the key, nor of its
    /// schedule, stays where the schedule lived.
    #[test]
    fn a_dropped_key_schedule_is_wiped() {
        let key = hex("8badf00d8badf00d8badf00d8badf00d8badf00d8badf00d8badf00d8badf00d");
        let mut slot = std::mem::MaybeUninit::new(Aes::new(&key).unwrap());
        let bytes = |slot: &std::mem::MaybeUninit<Aes>| {
            unsafe { std::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), std::mem::size_of::<Aes>()) }.to_vec()
        };
        assert!(bytes(&slot).windows(16).any(|window| window == &key[..16]), "the schedule starts with the key");
        unsafe { std::ptr::drop_in_place(slot.as_mut_ptr()) };
        let after = bytes(&slot);
        assert!(after[..15 * 16].iter().all(|byte| *byte == 0), "round keys wiped");
    }
}
