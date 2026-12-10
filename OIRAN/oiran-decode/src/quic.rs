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

use decoder_nas::nas_crypto::{aes128_encrypt_block, hmac_sha256_digest};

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
