//! 0.1.0 — public test vectors only (cœur r294 §4).
//!
//! The AES-GCM ESP packets of draft-mcgrew-gcm-test-01 §4 (« Test Cases for
//! the use of Galois/Counter Mode (GCM) and Galois Message Authentication
//! Code (GMAC) in IPsec ESP and AH »), the two with a 4-octet sequence
//! number: AES-128 (SPI 0000a5f8) and AES-256 (SPI 4a2cbfe3). The key is
//! followed by its salt (the first 4 octets of the nonce, RFC 4106 §4). The
//! plaintext is the whole ESP payload, padding and trailer included; the
//! draft writes 01 as next header (its own value, kept as is).

/// (enc, enc_key ‖ salt, packet from the SPI to the ICV, plaintext).
pub(crate) const GCM_ESP_PACKETS: [(&str, &str, &str, &str); 2] = [
    (
        "aes-gcm-128",
        "feffe9928665731c6d6a8f9467308308cafebabe",
        "0000a5f80000000afacedbaddecaf888deb22cd9b07c72c16e3a65beeb8df304a5a5897d33ae530f1ba76d5d114d2a5c\
         3de81827c10e9a4f51330d0eec416642cfbb85a5b47e48a4ec3b9ba95d918bd183b70d3aa8bc6ee4c309e9d85a41ad4a",
        "4500003e698f000080114dccc0a80102c0a801010a980035002a2343b2d0010000010000000000000373697009637962\
         65726369747902646b00000100010001",
    ),
    (
        "aes-gcm-256",
        "abbccddef00112233445566778899aababbccddef00112233445566778899aab11223344",
        "4a2cbfe3000000020102030405060708ff425c9b724599df7a3bcd510194e00d6a78107f1b0b1cbf06efae9d65a5d763\
         748a637985771d347f0545659f14e99def842d8eb335f4eecfdbf831824b4c4915956c96",
        "4500003069a6400080062690c0a801029389155e0a9e008b2dc57ee0000000007002400020bf0000020405b401010402\
         01020201",
    ),
];
