//! 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294 §2) — the security
//! associations handed over by the operator, read from the memfd content.
//!
//! One SA per line, `name=value` fields separated by blanks, `#` starts a
//! comment line:
//!
//! ```text
//! spi=0x00001001 dst=<address> [src=<address>] mode=tunnel enc=aes-gcm-128 enc_key=<hex>
//! spi=0x00001002 dst=<address> mode=tunnel enc=aes-cbc-128 enc_key=<hex> auth=hmac-sha1-96 auth_key=<hex>
//! spi=0x00001003 dst=<address> mode=transport enc=null auth=hmac-sha256-128 auth_key=<hex>
//! ```
//!
//! - `enc`: `aes-gcm-128` / `aes-gcm-256` (RFC 4106, 16-byte ICV; the key
//!   carries its 4-byte salt last, 20 or 36 bytes), `aes-cbc-128` / `-192` /
//!   `-256` (RFC 3602), `null` (RFC 2410).
//! - `auth`: `hmac-sha1-96` (RFC 2404, 20-byte key) or `hmac-sha256-128`
//!   (RFC 4868, 32-byte key); required with CBC and NULL, refused with GCM.
//! - Lookup by (SPI, destination), and the source when the line gives one.
//!   Two lines with the same (SPI, destination) are ambiguous: both are
//!   refused, never one of them picked.
//!
//! Nothing here holds a key in a `String`, implements `Debug`, `Clone` or
//! serde, nor tells a key in an error: a refused line is only counted.

use crate::crypto::{self, Aes, HashKind};
use std::net::IpAddr;

/// Raw key bytes, wiped when dropped.
pub(crate) struct KeyBytes {
    bytes: [u8; 64],
    len: u8,
}

impl Drop for KeyBytes {
    fn drop(&mut self) {
        crypto::wipe(&mut self.bytes);
    }
}

impl KeyBytes {
    /// Hex digits into key bytes, without any intermediate copy; `None` on a
    /// digit that is not hex, an odd count or more than 64 bytes.
    pub(crate) fn from_hex(text: &[u8]) -> Option<Self> {
        if text.len() % 2 != 0 || text.len() > 128 {
            return None;
        }
        let mut key = KeyBytes { bytes: [0u8; 64], len: (text.len() / 2) as u8 };
        for (index, pair) in text.chunks(2).enumerate() {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            key.bytes[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Some(key)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tunnel,
    Transport,
}

/// The 4-byte salt of an AES-GCM key (RFC 4106 §8.1), wiped when dropped.
pub(crate) struct Salt(pub(crate) [u8; 4]);

impl Drop for Salt {
    fn drop(&mut self) {
        crypto::wipe(&mut self.0);
    }
}

pub(crate) enum Cipher {
    Gcm { aes: Aes, salt: Salt },
    Cbc { aes: Aes },
    Null,
}

pub(crate) struct Integrity {
    pub(crate) kind: HashKind,
    pub(crate) icv_len: usize,
    pub(crate) key: KeyBytes,
}

/// One inbound SA. Its keys live in memory only and are wiped on drop (by
/// `Aes`, `Salt` and `KeyBytes`).
pub struct SecurityAssociation {
    pub(crate) spi: u32,
    pub(crate) destination: IpAddr,
    pub(crate) source: Option<IpAddr>,
    pub(crate) mode: Mode,
    pub(crate) cipher: Cipher,
    pub(crate) integrity: Option<Integrity>,
}

/// What a load gave, in numbers only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    pub loaded: usize,
    pub invalid: usize,
    pub ambiguous: usize,
}

/// The SAs of the process, looked up by (SPI, destination).
#[derive(Default)]
pub struct SaTable {
    entries: Vec<SecurityAssociation>,
}

impl SaTable {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The SA of `spi` towards `destination`, if the source matches the one
    /// the SA names (when it names one).
    pub(crate) fn find(&self, spi: u32, source: IpAddr, destination: IpAddr) -> Option<&SecurityAssociation> {
        self.entries
            .iter()
            .find(|sa| sa.spi == spi && sa.destination == destination)
            .filter(|sa| sa.source.map_or(true, |expected| expected == source))
    }

    /// Parses the memfd content. Never fails: a refused line is counted.
    pub fn parse(content: &[u8]) -> (SaTable, LoadReport) {
        let mut report = LoadReport::default();
        let mut entries = Vec::new();
        for line in content.split(|byte| *byte == b'\n') {
            let line = trim(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            match parse_line(line) {
                Some(sa) => entries.push(sa),
                None => report.invalid += 1,
            }
        }
        let mut table = SaTable { entries: Vec::with_capacity(entries.len()) };
        let key = |sa: &SecurityAssociation| (sa.spi, sa.destination);
        let keys: Vec<(u32, IpAddr)> = entries.iter().map(key).collect();
        for sa in entries {
            if keys.iter().filter(|other| **other == key(&sa)).count() > 1 {
                report.ambiguous += 1;
            } else {
                table.entries.push(sa);
            }
        }
        report.loaded = table.entries.len();
        (table, report)
    }
}

fn trim(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_line(line: &[u8]) -> Option<SecurityAssociation> {
    let mut spi = None;
    let mut destination = None;
    let mut source = None;
    let mut mode = None;
    let mut enc: Option<&[u8]> = None;
    let mut enc_key: Option<KeyBytes> = None;
    let mut auth: Option<&[u8]> = None;
    let mut auth_key: Option<KeyBytes> = None;
    for field in line.split(|byte| byte.is_ascii_whitespace()).filter(|field| !field.is_empty()) {
        let at = field.iter().position(|byte| *byte == b'=')?;
        let (name, value) = (&field[..at], &field[at + 1..]);
        let fresh = match name {
            b"spi" => spi.replace(parse_spi(value)?).is_none(),
            b"dst" => destination.replace(parse_address(value)?).is_none(),
            b"src" => source.replace(parse_address(value)?).is_none(),
            b"mode" => mode
                .replace(match value {
                    b"tunnel" => Mode::Tunnel,
                    b"transport" => Mode::Transport,
                    _ => return None,
                })
                .is_none(),
            b"enc" => enc.replace(value).is_none(),
            b"enc_key" => enc_key.replace(KeyBytes::from_hex(value)?).is_none(),
            b"auth" => auth.replace(value).is_none(),
            b"auth_key" => auth_key.replace(KeyBytes::from_hex(value)?).is_none(),
            _ => return None,
        };
        if !fresh {
            return None;
        }
    }
    let destination = destination?;
    if source.is_some_and(|source: IpAddr| source.is_ipv4() != destination.is_ipv4()) {
        return None;
    }
    let cipher = match (enc?, enc_key.as_ref().map(KeyBytes::as_slice)) {
        (b"aes-gcm-128", Some(key)) if key.len() == 20 => gcm(key)?,
        (b"aes-gcm-256", Some(key)) if key.len() == 36 => gcm(key)?,
        (b"aes-cbc-128", Some(key)) if key.len() == 16 => Cipher::Cbc { aes: Aes::new(key)? },
        (b"aes-cbc-192", Some(key)) if key.len() == 24 => Cipher::Cbc { aes: Aes::new(key)? },
        (b"aes-cbc-256", Some(key)) if key.len() == 32 => Cipher::Cbc { aes: Aes::new(key)? },
        (b"null", None) => Cipher::Null,
        _ => return None,
    };
    drop(enc_key);
    let integrity = match (auth, auth_key) {
        (None, None) => None,
        (Some(b"hmac-sha1-96"), Some(key)) if key.as_slice().len() == 20 => {
            Some(Integrity { kind: HashKind::Sha1, icv_len: 12, key })
        }
        (Some(b"hmac-sha256-128"), Some(key)) if key.as_slice().len() == 32 => {
            Some(Integrity { kind: HashKind::Sha256, icv_len: 16, key })
        }
        _ => return None,
    };
    // GCM carries its own integrity; CBC and NULL need an HMAC (RFC 4303
    // §3.2: no SA without integrity is decoded here).
    match (&cipher, &integrity) {
        (Cipher::Gcm { .. }, None) | (Cipher::Cbc { .. } | Cipher::Null, Some(_)) => {}
        _ => return None,
    }
    Some(SecurityAssociation { spi: spi?, destination, source, mode: mode?, cipher, integrity })
}

fn gcm(key: &[u8]) -> Option<Cipher> {
    let (aes_key, salt) = key.split_at(key.len() - 4);
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(salt);
    Some(Cipher::Gcm { aes: Aes::new(aes_key)?, salt: Salt(bytes) })
}

/// SPI in hex (`0x…`) or decimal; 0 to 255 are reserved (RFC 4303 §2.1).
fn parse_spi(value: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(value).ok()?;
    let spi = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    (spi > 255).then_some(spi)
}

fn parse_address(value: &[u8]) -> Option<IpAddr> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GCM_KEY: &str = "feffe9928665731c6d6a8f9467308308cafebabe";
    const CBC_KEY: &str = "06a9214036b8a15b512e03d534120006";
    const SHA1_KEY: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

    fn table(text: &str) -> (SaTable, LoadReport) {
        SaTable::parse(text.as_bytes())
    }

    #[test]
    fn each_line_is_one_sa_and_refusals_are_counted() {
        let text = format!(
            "# bench\n\
             spi=0x1001 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY}\n\
             spi=4098 dst=2001:db8::1 src=2001:db8::2 mode=transport enc=aes-cbc-128 enc_key={CBC_KEY} auth=hmac-sha1-96 auth_key={SHA1_KEY}\n\
             \n\
             spi=0x1003 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY} auth=hmac-sha1-96 auth_key={SHA1_KEY}\n\
             spi=0x1004 dst=192.0.2.1 mode=tunnel enc=aes-cbc-128 enc_key={CBC_KEY}\n\
             spi=0x1005 dst=192.0.2.1 mode=tunnel enc=null\n\
             spi=0x10 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY}\n\
             spi=0x1006 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY} enc_key={GCM_KEY}\n\
             spi=0x1007 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key=zz\n\
             spi=0x1008 dst=192.0.2.1 src=2001:db8::2 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY}\n\
             spi=0x1009 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY} colour=blue\n"
        );
        let (table, report) = table(&text);
        assert_eq!(report, LoadReport { loaded: 2, invalid: 8, ambiguous: 0 });
        assert!(table.find(0x1001, "198.51.100.1".parse().unwrap(), "192.0.2.1".parse().unwrap()).is_some());
        let v6 = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(table.find(4098, v6("2001:db8::2"), v6("2001:db8::1")).is_some());
        assert!(table.find(4098, v6("2001:db8::3"), v6("2001:db8::1")).is_none(), "the named source is checked");
        assert!(table.find(0x1001, v6("2001:db8::2"), v6("2001:db8::1")).is_none(), "another destination");
    }

    /// Two SAs on the same (SPI, destination): neither is kept.
    #[test]
    fn an_ambiguous_spi_refuses_every_sa_that_shares_it() {
        let text = format!(
            "spi=0x2001 dst=192.0.2.1 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY}\n\
             spi=0x2001 dst=192.0.2.1 src=192.0.2.9 mode=tunnel enc=aes-cbc-128 enc_key={CBC_KEY} auth=hmac-sha1-96 auth_key={SHA1_KEY}\n\
             spi=0x2001 dst=192.0.2.2 mode=tunnel enc=aes-gcm-128 enc_key={GCM_KEY}\n"
        );
        let (table, report) = table(&text);
        assert_eq!(report, LoadReport { loaded: 1, invalid: 0, ambiguous: 2 });
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(table.find(0x2001, address("192.0.2.9"), address("192.0.2.1")).is_none());
        assert!(table.find(0x2001, address("192.0.2.9"), address("192.0.2.2")).is_some());
    }

    /// Dropping raw key bytes wipes them.
    #[test]
    fn dropped_key_bytes_are_wiped() {
        let mut slot = std::mem::MaybeUninit::new(KeyBytes::from_hex(SHA1_KEY.as_bytes()).unwrap());
        let bytes = |slot: &std::mem::MaybeUninit<KeyBytes>| {
            unsafe { std::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), std::mem::size_of::<KeyBytes>()) }.to_vec()
        };
        assert!(bytes(&slot).windows(20).any(|window| window == [0x0b; 20]));
        unsafe { std::ptr::drop_in_place(slot.as_mut_ptr()) };
        assert!(bytes(&slot)[..64].iter().all(|byte| *byte == 0));
    }
}
