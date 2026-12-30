//! 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294 §1) — inbound ESP
//! processing (RFC 4303 §3.4): SA lookup, anti-replay check, integrity check
//! BEFORE anything is deciphered or used, then decryption and the trailer.
//! A packet that fails is counted by the caller, never decoded.

use crate::crypto::{self, cbc_decrypt, gcm_open};
use crate::sa::{Cipher, Mode, SaTable, SecurityAssociation};
use std::collections::HashMap;
use std::net::IpAddr;

/// What a packet that passed every check carries.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// An IP packet (IPv4 or IPv6), to decode as any captured packet: the
    /// inner packet of a tunnel-mode SA, or the transport payload under a
    /// header rebuilt from the outer addresses.
    Packet(Vec<u8>),
    /// A dummy packet (next header 59, RFC 4303 §2.6): authentic, empty.
    Dummy,
}

/// Why a packet is not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No SA for (SPI, destination), or SAs are not admitted here.
    NoSa,
    /// The ICV does not match (or the GCM tag): never deciphered.
    AuthFailed,
    /// Outside the window or already received (RFC 4303 §3.4.3).
    Replay,
    /// Authentic, but its layout is not one of ESP.
    Malformed,
}

/// RFC 4303 §3.4.3 window of 64 packets, without extended sequence numbers.
#[derive(Clone, Copy, Default)]
struct ReplayWindow {
    top: u32,
    bitmap: u64,
}

const WINDOW: u32 = 64;

impl ReplayWindow {
    fn admits(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.top {
            return true;
        }
        let behind = self.top - seq;
        behind < WINDOW && self.bitmap & (1u64 << behind) == 0
    }

    fn record(&mut self, seq: u32) {
        if seq > self.top {
            let shift = seq - self.top;
            self.bitmap = if shift >= WINDOW { 0 } else { self.bitmap << shift };
            self.bitmap |= 1;
            self.top = seq;
        } else {
            self.bitmap |= 1u64 << (self.top - seq);
        }
    }
}

/// The replay windows of one decoding, per SA. The packets reach it in the
/// order of the capture (probe_id, capture_id, seq), never sorted by time.
#[derive(Default)]
pub struct ReplayWindows {
    windows: HashMap<(u32, IpAddr), ReplayWindow>,
}

impl SaTable {
    /// Opens the ESP packet `esp` (from the SPI to the ICV), seen from
    /// `source` to `destination` (the outer addresses).
    pub fn open(&self, windows: &mut ReplayWindows, source: IpAddr, destination: IpAddr, esp: &[u8]) -> Result<Opened, Refusal> {
        if esp.len() < 8 {
            return Err(Refusal::Malformed);
        }
        let spi = u32::from_be_bytes([esp[0], esp[1], esp[2], esp[3]]);
        let seq = u32::from_be_bytes([esp[4], esp[5], esp[6], esp[7]]);
        let sa = self.find(spi, source, destination).ok_or(Refusal::NoSa)?;
        let window = windows.windows.entry((spi, destination)).or_default();
        if !window.admits(seq) {
            return Err(Refusal::Replay);
        }
        let plaintext = decipher(sa, esp)?;
        window.record(seq);
        payload(sa, source, destination, &plaintext)
    }
}

/// Integrity first, then decryption.
fn decipher(sa: &SecurityAssociation, esp: &[u8]) -> Result<Vec<u8>, Refusal> {
    let icv_len = match &sa.cipher {
        Cipher::Gcm { .. } => 16,
        Cipher::Cbc { .. } | Cipher::Null => sa.integrity.as_ref().map_or(0, |integrity| integrity.icv_len),
    };
    let iv_len = match &sa.cipher {
        Cipher::Gcm { .. } => 8,
        Cipher::Cbc { .. } => 16,
        Cipher::Null => 0,
    };
    // Header, IV, at least the two trailer bytes, ICV.
    if esp.len() < 8 + iv_len + 2 + icv_len {
        return Err(Refusal::Malformed);
    }
    let (covered, icv) = esp.split_at(esp.len() - icv_len);
    if let Some(integrity) = &sa.integrity {
        let mut mac = crypto::hmac(integrity.kind, integrity.key.as_slice(), &[covered]);
        let authentic = crypto::ct_eq(&mac[..icv_len], icv);
        crypto::wipe(&mut mac);
        if !authentic {
            return Err(Refusal::AuthFailed);
        }
    }
    let (header, rest) = covered.split_at(8);
    let (iv, ciphertext) = rest.split_at(iv_len);
    match &sa.cipher {
        Cipher::Gcm { aes, salt } => {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&salt.0);
            nonce[4..].copy_from_slice(iv);
            let opened = gcm_open(aes, &nonce, header, ciphertext, icv);
            crypto::wipe(&mut nonce[..4]);
            opened.ok_or(Refusal::AuthFailed)
        }
        Cipher::Cbc { aes } => {
            let iv: [u8; 16] = iv.try_into().map_err(|_| Refusal::Malformed)?;
            cbc_decrypt(aes, &iv, ciphertext).ok_or(Refusal::Malformed)
        }
        Cipher::Null => Ok(ciphertext.to_vec()),
    }
}

/// The trailer (RFC 4303 §2.4, §2.6), then the IP packet to decode.
fn payload(sa: &SecurityAssociation, source: IpAddr, destination: IpAddr, plaintext: &[u8]) -> Result<Opened, Refusal> {
    let [.., pad_len, next_header] = plaintext else {
        return Err(Refusal::Malformed);
    };
    let end = plaintext
        .len()
        .checked_sub(2 + usize::from(*pad_len))
        .ok_or(Refusal::Malformed)?;
    let data = &plaintext[..end];
    match (*next_header, sa.mode) {
        (59, _) => Ok(Opened::Dummy),
        (4, Mode::Tunnel) if data.first().is_some_and(|byte| byte >> 4 == 4) => Ok(Opened::Packet(data.to_vec())),
        (41, Mode::Tunnel) if data.first().is_some_and(|byte| byte >> 4 == 6) => Ok(Opened::Packet(data.to_vec())),
        (4 | 41, _) | (_, Mode::Tunnel) => Err(Refusal::Malformed),
        (protocol, Mode::Transport) => Ok(Opened::Packet(with_ip_header(source, destination, protocol, data))),
    }
}

/// A minimal IP header from the outer addresses, around a transport payload.
fn with_ip_header(source: IpAddr, destination: IpAddr, protocol: u8, data: &[u8]) -> Vec<u8> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = (20 + data.len()) as u16;
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&total.to_be_bytes());
            header[8] = 64;
            header[9] = protocol;
            header[12..16].copy_from_slice(&source.octets());
            header[16..20].copy_from_slice(&destination.octets());
            let mut sum = 0u32;
            for pair in header.chunks(2) {
                sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            header[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            [&header[..], data].concat()
        }
        (source, destination) => {
            let to_v6 = |address: IpAddr| match address {
                IpAddr::V6(address) => address,
                IpAddr::V4(address) => address.to_ipv6_mapped(),
            };
            let mut header = [0u8; 40];
            header[0] = 0x60;
            header[4..6].copy_from_slice(&(data.len() as u16).to_be_bytes());
            header[6] = protocol;
            header[7] = 64;
            header[8..24].copy_from_slice(&to_v6(source).octets());
            header[24..40].copy_from_slice(&to_v6(destination).octets());
            [&header[..], data].concat()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hmac, Aes, HashKind};

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|byte| byte.is_ascii_hexdigit()).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The ESP packets of draft-mcgrew-gcm-test-01 §4 with a 4-octet
    /// sequence number (AES-128 and AES-256): the ICV is checked and the
    /// payload deciphered as the draft gives it, trailer included. The draft
    /// writes 01 as next header, so the test stops before the trailer.
    #[test]
    fn esp_gcm_packets_of_the_gcm_test_draft() {
        for (enc, salted, esp, plaintext) in crate::vectors::GCM_ESP_PACKETS {
            let text = format!("spi=0x{:08x} dst=192.0.2.2 mode=tunnel enc={enc} enc_key={salted}\n", spi_of(esp));
            let (table, report) = SaTable::parse(text.as_bytes());
            assert_eq!(report.loaded, 1, "{enc}");
            let sa = table.find(spi_of(esp), address("192.0.2.1"), address("192.0.2.2")).unwrap();
            assert_eq!(decipher(sa, &hex(esp)), Ok(hex(plaintext)), "{enc}");
            let mut forged = hex(esp);
            forged[20] ^= 1;
            assert_eq!(decipher(sa, &forged), Err(Refusal::AuthFailed), "{enc}: one ciphertext bit");
        }
    }

    fn spi_of(esp_hex: &str) -> u32 {
        let bytes = hex(esp_hex);
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// An ESP packet built here: CBC + HMAC (RFC 3602 key, RFC 2202 key),
    /// NULL + HMAC-SHA-256-128, in both modes.
    fn seal_cbc(key: &[u8], auth: HashKind, auth_key: &[u8], spi: u32, seq: u32, iv: [u8; 16], inner: &[u8], next_header: u8) -> Vec<u8> {
        let mut plain = inner.to_vec();
        let pad = (16 - (plain.len() + 2) % 16) % 16;
        plain.extend((1..=pad as u8).collect::<Vec<_>>());
        plain.extend([pad as u8, next_header]);
        let aes = Aes::new(key).unwrap();
        let mut previous = iv;
        let mut esp = [&spi.to_be_bytes()[..], &seq.to_be_bytes()[..], &iv[..]].concat();
        for chunk in plain.chunks(16) {
            let mut block = [0u8; 16];
            for index in 0..16 {
                block[index] = chunk[index] ^ previous[index];
            }
            previous = aes.encrypt_block(&block);
            esp.extend(previous);
        }
        let icv_len = if auth == HashKind::Sha1 { 12 } else { 16 };
        let mac = hmac(auth, auth_key, &[&esp]);
        esp.extend(&mac[..icv_len]);
        esp
    }

    fn seal_null(auth_key: &[u8], spi: u32, seq: u32, inner: &[u8], next_header: u8) -> Vec<u8> {
        let mut esp = [&spi.to_be_bytes()[..], &seq.to_be_bytes()[..], inner, &[0u8, next_header][..]].concat();
        let mac = hmac(HashKind::Sha256, auth_key, &[&esp]);
        esp.extend(&mac[..16]);
        esp
    }

    const CBC_KEY: &str = "06a9214036b8a15b512e03d534120006";
    const SHA1_KEY: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
    const SHA256_KEY: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

    fn ipv4_udp() -> Vec<u8> {
        // 20-byte IPv4 header (UDP), 8-byte UDP header, 4 bytes of data.
        hex("4500 0020 0000 0000 4011 0000 c000 0201 c000 0202 0868 0868 000c 0000 dead beef")
    }

    fn bench_table() -> SaTable {
        let text = format!(
            "spi=0x3001 dst=192.0.2.2 mode=tunnel enc=aes-cbc-128 enc_key={CBC_KEY} auth=hmac-sha1-96 auth_key={SHA1_KEY}\n\
             spi=0x3002 dst=192.0.2.2 mode=transport enc=null auth=hmac-sha256-128 auth_key={SHA256_KEY}\n"
        );
        let (table, report) = SaTable::parse(text.as_bytes());
        assert_eq!(report.loaded, 2);
        table
    }

    #[test]
    fn cbc_hmac_tunnel_and_null_transport_open() {
        let table = bench_table();
        let (src, dst) = (address("192.0.2.1"), address("192.0.2.2"));
        let mut windows = ReplayWindows::default();
        let esp = seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3001, 1, [7u8; 16], &ipv4_udp(), 4);
        assert_eq!(table.open(&mut windows, src, dst, &esp), Ok(Opened::Packet(ipv4_udp())));
        let udp = &ipv4_udp()[20..];
        let esp = seal_null(&hex(SHA256_KEY), 0x3002, 1, udp, 17);
        let Ok(Opened::Packet(packet)) = table.open(&mut windows, src, dst, &esp) else { panic!("null transport") };
        assert_eq!((&packet[..1], packet[9], &packet[12..20], &packet[20..]), (&[0x45][..], 17, &hex("c0000201c0000202")[..], udp));
        let dummy = seal_null(&hex(SHA256_KEY), 0x3002, 2, &[], 59);
        assert_eq!(table.open(&mut windows, src, dst, &dummy), Ok(Opened::Dummy));
    }

    /// A packet whose ICV is wrong is refused before decryption; one byte of
    /// ciphertext changed is caught by the ICV too.
    #[test]
    fn a_wrong_icv_is_refused_and_never_deciphered() {
        let table = bench_table();
        let (src, dst) = (address("192.0.2.1"), address("192.0.2.2"));
        let good = seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3001, 5, [7u8; 16], &ipv4_udp(), 4);
        let mut bad_icv = good.clone();
        *bad_icv.last_mut().unwrap() ^= 0x80;
        let mut bad_body = good.clone();
        bad_body[30] ^= 1;
        let mut windows = ReplayWindows::default();
        assert_eq!(table.open(&mut windows, src, dst, &bad_icv), Err(Refusal::AuthFailed));
        assert_eq!(table.open(&mut windows, src, dst, &bad_body), Err(Refusal::AuthFailed));
        // A refused packet does not move the window: the authentic one passes.
        assert_eq!(table.open(&mut windows, src, dst, &good), Ok(Opened::Packet(ipv4_udp())));
    }

    #[test]
    fn unknown_spi_or_destination_has_no_sa() {
        let table = bench_table();
        let esp = seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3999, 1, [7u8; 16], &ipv4_udp(), 4);
        let mut windows = ReplayWindows::default();
        assert_eq!(table.open(&mut windows, address("192.0.2.1"), address("192.0.2.2"), &esp), Err(Refusal::NoSa));
        let esp = seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3001, 1, [7u8; 16], &ipv4_udp(), 4);
        assert_eq!(table.open(&mut windows, address("192.0.2.1"), address("192.0.2.3"), &esp), Err(Refusal::NoSa));
        assert_eq!(table.open(&mut windows, address("192.0.2.1"), address("192.0.2.2"), &esp[..7]), Err(Refusal::Malformed));
    }

    /// RFC 4303 §3.4.3: a duplicate, or a packet 64 behind the highest seen,
    /// is dropped; a late packet inside the window passes once.
    #[test]
    fn the_replay_window_drops_duplicates_and_old_packets() {
        let table = bench_table();
        let (src, dst) = (address("192.0.2.1"), address("192.0.2.2"));
        let seal = |seq| seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3001, seq, [7u8; 16], &ipv4_udp(), 4);
        let mut windows = ReplayWindows::default();
        let outcomes: Vec<bool> = [1u32, 3, 2, 3, 100, 37, 36, 0]
            .iter()
            .map(|seq| table.open(&mut windows, src, dst, &seal(*seq)).is_ok())
            .collect();
        assert_eq!(outcomes, [true, true, true, false, true, true, false, false]);
        assert_eq!(table.open(&mut windows, src, dst, &seal(37)), Err(Refusal::Replay));
        // Another decoding has its own windows.
        assert!(table.open(&mut ReplayWindows::default(), src, dst, &seal(37)).is_ok());
    }

    /// The bench sealing round-trips through `open` for each algorithm, and
    /// its GCM matches the draft packet (same key, salt, IV, payload).
    #[test]
    fn bench_sealing_round_trips() {
        let (enc, salted, esp, plaintext) = crate::vectors::GCM_ESP_PACKETS[0];
        assert_eq!(enc, "aes-gcm-128");
        let draft = hex(esp);
        let plain = hex(plaintext);
        let (inner, trailer) = plain.split_at(plain.len() - 2);
        assert_eq!(trailer, [0, 1]);
        let iv: [u8; 8] = draft[8..16].try_into().unwrap();
        assert_eq!(crate::bench::seal_gcm(&hex(salted), 0xa5f8, 10, iv, inner, 1), Some(draft));
        let text = format!(
            "spi=0x4001 dst=192.0.2.2 mode=tunnel enc=aes-gcm-256 enc_key={}11223344\n\
             spi=0x4002 dst=192.0.2.2 mode=tunnel enc=aes-cbc-256 enc_key={} auth=hmac-sha256-128 auth_key={SHA256_KEY}\n",
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let (table, _) = SaTable::parse(text.as_bytes());
        let (src, dst) = (address("192.0.2.1"), address("192.0.2.2"));
        let gcm = crate::bench::seal_gcm(&hex(&format!("{}11223344", "ab".repeat(32))), 0x4001, 1, [9; 8], &ipv4_udp(), 4).unwrap();
        let cbc = crate::bench::seal_cbc_hmac(&hex(&"cd".repeat(32)), &hex(SHA256_KEY), true, 0x4002, 1, [3; 16], &ipv4_udp(), 4).unwrap();
        let mut windows = ReplayWindows::default();
        assert_eq!(table.open(&mut windows, src, dst, &gcm), Ok(Opened::Packet(ipv4_udp())));
        assert_eq!(table.open(&mut windows, src, dst, &cbc), Ok(Opened::Packet(ipv4_udp())));
    }

    #[test]
    fn a_tunnel_sa_refuses_a_transport_payload() {
        let table = bench_table();
        let esp = seal_cbc(&hex(CBC_KEY), HashKind::Sha1, &hex(SHA1_KEY), 0x3001, 1, [7u8; 16], &ipv4_udp()[20..], 17);
        assert_eq!(
            table.open(&mut ReplayWindows::default(), address("192.0.2.1"), address("192.0.2.2"), &esp),
            Err(Refusal::Malformed)
        );
    }
}
