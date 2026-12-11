//! 0.17.0 (Analyzer 2.67.0, cœur OIRAN-POLARIS #14 7583757263 §1 ; plan
//! CLAUDE2 7584785111) — le SNI du premier paquet Initial QUIC d'un client
//! (RFC 9000 §17.2.2, RFC 9001 §5).
//!
//! Les clés de protection d'un Initial ne sont pas un secret : elles sont
//! dérivées du Destination Connection ID que le client envoie en clair, avec
//! le sel public de la version 1 (RFC 9001 §5.2). La charge est déchiffrée en
//! AES-128 mode compteur (le flux de clé de AES-128-GCM) ; l'étiquette
//! d'authentification n'est PAS vérifiée : seul le SNI est lu, jamais publié
//! (catégorie seulement, comme pour TLS sur TCP). Seules les trames CRYPTO du
//! paquet lu sont assemblées depuis l'offset 0 : un ClientHello réparti sur
//! deux paquets rend `None` (déclaré).

use event_schema::Sha256Hasher;

// Primitives publiques (FIPS 197, RFC 2104) : les clés d'un Initial QUIC ne
// sont pas des secrets. Volontairement séparées du module de chiffrement NAS
// de `decoder-nas`, réservé aux clés de session (garde
// `session_keys_never_reach_an_output_0_5_0`).

const SBOX: [u8; 256] = [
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

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

/// Un bloc AES-128 chiffré avec `key` (FIPS 197).
pub(crate) fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut words = [[0u8; 4]; 44];
    for index in 0..4 {
        words[index].copy_from_slice(&key[4 * index..4 * index + 4]);
    }
    for index in 4..44 {
        let mut t = words[index - 1];
        if index % 4 == 0 {
            t = [
                SBOX[t[1] as usize] ^ RCON[index / 4 - 1],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
                SBOX[t[0] as usize],
            ];
        }
        for byte in 0..4 {
            words[index][byte] = words[index - 4][byte] ^ t[byte];
        }
    }
    let round_key = |round: usize, index: usize| words[4 * round + index / 4][index % 4];
    let mut state = [0u8; 16];
    for index in 0..16 {
        state[index] = block[index] ^ round_key(0, index);
    }
    for round in 1..11 {
        let mut next = [0u8; 16];
        for index in 0..16 {
            let row = index % 4;
            let column = index / 4;
            next[index] = SBOX[state[row + 4 * ((column + row) % 4)] as usize];
        }
        if round != 10 {
            for column in 0..4 {
                let a = [next[4 * column], next[4 * column + 1], next[4 * column + 2], next[4 * column + 3]];
                next[4 * column] = xtime(a[0]) ^ xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
                next[4 * column + 1] = a[0] ^ xtime(a[1]) ^ xtime(a[2]) ^ a[2] ^ a[3];
                next[4 * column + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ xtime(a[3]) ^ a[3];
                next[4 * column + 3] = xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xtime(a[3]);
            }
        }
        for index in 0..16 {
            state[index] = next[index] ^ round_key(round, index);
        }
    }
    state
}

/// HMAC-SHA-256 (RFC 2104) sur le `Sha256Hasher` de l'espace de travail.
fn hmac_sha256_digest(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut hasher = Sha256Hasher::new();
        hasher.update(key);
        block[..32].copy_from_slice(&hasher.finish_bytes());
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256Hasher::new();
    inner.update(&block.map(|byte| byte ^ 0x36));
    inner.update(data);
    let inner_digest = inner.finish_bytes();
    let mut outer = Sha256Hasher::new();
    outer.update(&block.map(|byte| byte ^ 0x5c));
    outer.update(&inner_digest);
    outer.finish_bytes()
}

/// Sel initial de QUIC version 1 (RFC 9001 §5.2).
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Les clés client d'un Initial (RFC 9001 §5.1).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// HKDF-Expand-Label de TLS 1.3 (RFC 8446 §7.1), contexte vide, longueur ≤ 32.
fn expand_label(secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    // Une seule itération HKDF-Expand suffit : length ≤ 32 octets.
    info.push(1);
    hmac_sha256_digest(secret, &info)[..length].to_vec()
}

/// Les clés client dérivées d'un DCID (RFC 9001 §5.2).
pub(crate) fn client_initial_keys(dcid: &[u8]) -> InitialKeys {
    let initial_secret = hmac_sha256_digest(&INITIAL_SALT_V1, dcid);
    let client = expand_label(&initial_secret, "client in", 32);
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    keys.key.copy_from_slice(&expand_label(&client, "quic key", 16));
    keys.iv.copy_from_slice(&expand_label(&client, "quic iv", 12));
    keys.hp.copy_from_slice(&expand_label(&client, "quic hp", 16));
    keys
}

/// Entier à longueur variable de QUIC (RFC 9000 §16).
fn varint(bytes: &[u8], position: &mut usize) -> Option<u64> {
    let first = *bytes.get(*position)?;
    let length = 1usize << (first >> 6);
    let slice = bytes.get(*position..*position + length)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &slice[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    *position += length;
    Some(value)
}

/// Le message Handshake ClientHello (type 1) porté par les trames CRYPTO
/// d'un Initial client QUIC v1, déchiffré ; `None` si le datagramme n'est
/// pas un tel Initial, ou si le ClientHello n'y est pas entier.
pub(crate) fn initial_client_hello(datagram: &[u8]) -> Option<Vec<u8>> {
    let first = *datagram.first()?;
    // En-tête long (bit 7), bit fixe (bit 6), type Initial (bits 5-4 = 0).
    if first & 0xc0 != 0xc0 || (first & 0x30) != 0 {
        return None;
    }
    if datagram.get(1..5)? != [0, 0, 0, 1] {
        return None;
    }
    let mut position = 5;
    let dcid_len = usize::from(*datagram.get(position)?);
    position += 1;
    if dcid_len > 20 {
        return None;
    }
    let dcid = datagram.get(position..position + dcid_len)?;
    position += dcid_len;
    let scid_len = usize::from(*datagram.get(position)?);
    position += 1 + scid_len;
    let token_len = usize::try_from(varint(datagram, &mut position)?).ok()?;
    position += token_len;
    let length = usize::try_from(varint(datagram, &mut position)?).ok()?;
    let pn_offset = position;
    let packet_end = pn_offset.checked_add(length)?;
    if packet_end > datagram.len() || length < 20 {
        return None;
    }
    let keys = client_initial_keys(dcid);
    // Protection d'en-tête (RFC 9001 §5.4.2) : échantillon à pn_offset + 4.
    let mut sample = [0u8; 16];
    sample.copy_from_slice(datagram.get(pn_offset + 4..pn_offset + 20)?);
    let mask = aes128_encrypt_block(&keys.hp, &sample);
    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(unmasked_first & 0x03) + 1;
    let mut packet_number = 0u64;
    for index in 0..pn_len {
        packet_number = (packet_number << 8) | u64::from(datagram[pn_offset + index] ^ mask[1 + index]);
    }
    let payload_start = pn_offset + pn_len;
    // Charge chiffrée, sans l'étiquette AEAD de 16 octets.
    let ciphertext = datagram.get(payload_start..packet_end.checked_sub(16)?)?;
    // Nonce = IV ⊕ numéro de paquet (RFC 9001 §5.3) ; compteur GCM depuis 2.
    let mut nonce = keys.iv;
    for (index, byte) in packet_number.to_be_bytes().iter().enumerate() {
        nonce[4 + index] ^= byte;
    }
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (block_index, chunk) in ciphertext.chunks(16).enumerate() {
        let mut counter = [0u8; 16];
        counter[..12].copy_from_slice(&nonce);
        counter[12..].copy_from_slice(&((block_index as u32) + 2).to_be_bytes());
        let stream = aes128_encrypt_block(&keys.key, &counter);
        plaintext.extend(chunk.iter().zip(stream.iter()).map(|(c, k)| c ^ k));
    }
    // Trames : PADDING, PING, ACK ignorés ; CRYPTO assemblées depuis 0.
    let mut crypto: Vec<(u64, &[u8])> = Vec::new();
    let mut cursor = 0usize;
    while cursor < plaintext.len() {
        let frame = varint(&plaintext, &mut cursor)?;
        match frame {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                for _ in 0..2 {
                    varint(&plaintext, &mut cursor)?;
                }
                let ranges = varint(&plaintext, &mut cursor)?;
                varint(&plaintext, &mut cursor)?;
                for _ in 0..ranges {
                    varint(&plaintext, &mut cursor)?;
                    varint(&plaintext, &mut cursor)?;
                }
                if frame == 0x03 {
                    for _ in 0..3 {
                        varint(&plaintext, &mut cursor)?;
                    }
                }
            }
            0x06 => {
                let offset = varint(&plaintext, &mut cursor)?;
                let len = usize::try_from(varint(&plaintext, &mut cursor)?).ok()?;
                let data = plaintext.get(cursor..cursor + len)?;
                cursor += len;
                crypto.push((offset, data));
            }
            _ => break,
        }
    }
    crypto.sort_by_key(|(offset, _)| *offset);
    let mut assembled = Vec::new();
    for (offset, data) in crypto {
        if offset as usize != assembled.len() {
            break;
        }
        assembled.extend_from_slice(data);
    }
    if assembled.first() != Some(&1) || assembled.len() < 4 {
        return None;
    }
    let hello_len = (usize::from(assembled[1]) << 16) | (usize::from(assembled[2]) << 8) | usize::from(assembled[3]);
    if assembled.len() < 4 + hello_len {
        return None;
    }
    assembled.truncate(4 + hello_len);
    Some(assembled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let clean: String = text.split_whitespace().collect();
        (0..clean.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&clean[index..index + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001 annexe A.1 — clés client dérivées du DCID 8394c8f03e515708.
    #[test]
    fn client_initial_keys_match_rfc_9001_a1_0_17_0() {
        let keys = client_initial_keys(&hex("8394c8f03e515708"));
        assert_eq!(keys.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let mask = aes128_encrypt_block(&keys.hp, &hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap());
        assert_eq!(mask[..5].to_vec(), hex("437b9aec36"));
    }

    /// RFC 9001 annexe A.2 — le paquet Initial protégé du client donne son
    /// ClientHello, dont le SNI est « example.com ».
    #[test]
    fn protected_client_initial_of_rfc_9001_a2_yields_its_client_hello_0_17_0() {
        let packet = hex(include_str!("quic_rfc9001_a2.hex"));
        assert_eq!(packet.len(), 1200);
        let hello = initial_client_hello(&packet).expect("ClientHello");
        assert_eq!(hello[0], 1);
        assert_eq!(hello.len(), 4 + 0xed);
        assert_eq!(crate::n6_traffic::client_hello_server_name(&hello), Some("example.com"));
        // Un octet de version altéré : plus un Initial v1.
        let mut other = packet.clone();
        other[4] = 2;
        assert!(initial_client_hello(&other).is_none());
        // Un en-tête court : rien.
        assert!(initial_client_hello(&[0x40, 1, 2, 3]).is_none());
    }
}
