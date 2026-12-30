//! 0.1.0 — sealing of ESP packets with the caller's own key, for tests and
//! the bench (the same layout the generator writes). It never reads the SA
//! table of the process and returns no key.

use crate::crypto::{self, Aes, HashKind};

fn trailer(inner: &[u8], next_header: u8, block: usize) -> Vec<u8> {
    let mut plain = inner.to_vec();
    let pad = (block - (plain.len() + 2) % block) % block;
    plain.extend(1..=pad as u8);
    plain.extend([pad as u8, next_header]);
    plain
}

/// AES-GCM ESP (RFC 4106): `salted_key` is the AES key followed by its salt.
pub fn seal_gcm(salted_key: &[u8], spi: u32, seq: u32, iv: [u8; 8], inner: &[u8], next_header: u8) -> Option<Vec<u8>> {
    let (key, salt) = salted_key.split_at(salted_key.len().checked_sub(4)?);
    let aes = Aes::new(key)?;
    let plain = trailer(inner, next_header, 4);
    let header = [spi.to_be_bytes(), seq.to_be_bytes()].concat();
    let mut counter = [0u8; 16];
    counter[..4].copy_from_slice(salt);
    counter[4..12].copy_from_slice(&iv);
    let mut ciphertext = Vec::with_capacity(plain.len());
    for (index, chunk) in plain.chunks(16).enumerate() {
        counter[12..].copy_from_slice(&((index as u32) + 2).to_be_bytes());
        let stream = aes.encrypt_block(&counter);
        ciphertext.extend(chunk.iter().zip(stream.iter()).map(|(p, s)| p ^ s));
    }
    // The tag, computed as `gcm_open` checks it.
    counter[12..].copy_from_slice(&1u32.to_be_bytes());
    let tag = crypto::gcm_tag(&aes, &counter, &header, &ciphertext);
    crypto::wipe(&mut counter);
    Some([&header[..], &iv[..], &ciphertext[..], &tag[..]].concat())
}

/// AES-CBC + HMAC-SHA1-96 (`sha256 == false`) or HMAC-SHA-256-128 ESP.
pub fn seal_cbc_hmac(key: &[u8], auth_key: &[u8], sha256: bool, spi: u32, seq: u32, iv: [u8; 16], inner: &[u8], next_header: u8) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    let plain = trailer(inner, next_header, 16);
    let mut esp = [&spi.to_be_bytes()[..], &seq.to_be_bytes()[..], &iv[..]].concat();
    let mut previous = iv;
    for chunk in plain.chunks(16) {
        let mut block = [0u8; 16];
        for index in 0..16 {
            block[index] = chunk[index] ^ previous[index];
        }
        previous = aes.encrypt_block(&block);
        esp.extend(previous);
    }
    let (kind, icv) = if sha256 { (HashKind::Sha256, 16) } else { (HashKind::Sha1, 12) };
    let mac = crypto::hmac(kind, auth_key, &[&esp]);
    esp.extend(&mac[..icv]);
    Some(esp)
}

/// NULL + HMAC ESP (RFC 2410).
pub fn seal_null_hmac(auth_key: &[u8], sha256: bool, spi: u32, seq: u32, inner: &[u8], next_header: u8) -> Vec<u8> {
    let mut esp = [&spi.to_be_bytes()[..], &seq.to_be_bytes()[..], &trailer(inner, next_header, 4)[..]].concat();
    let (kind, icv) = if sha256 { (HashKind::Sha256, 16) } else { (HashKind::Sha1, 12) };
    let mac = crypto::hmac(kind, auth_key, &[&esp]);
    esp.extend(&mac[..icv]);
    esp
}
