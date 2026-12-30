//! ipsec-esp 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294, lot B) —
//! ESP decryption (RFC 4303) in the CONTROL worker only.
//!
//! - Algorithms: AES-GCM-128/256 (RFC 4106), AES-CBC (RFC 3602) with
//!   HMAC-SHA1-96 (RFC 2404) or HMAC-SHA-256-128 (RFC 4868), NULL (RFC 2410)
//!   with one of these HMACs.
//! - Integrity is checked before use; a packet that fails is counted, never
//!   decoded.
//! - SAs come from a sealed memfd handed over at startup, read once and
//!   zeroed; keys live in memory only and are wiped on drop. They are never
//!   written to disk, logged, reported, served by the API nor sent to
//!   another probe: no type here implements `Debug`, `Display`, `Clone` or
//!   serde over a key, and no function returns one.
//! - Only the CONTROL worker reads the SAs (`store::worker`).

pub mod bench;
mod crypto;
pub mod esp;
pub mod intake;
pub mod sa;
pub mod store;
#[cfg(test)]
mod vectors;

pub use esp::{Opened, Refusal, ReplayWindows};
pub use sa::{LoadReport, SaTable};
pub use store::Counters;

/// The name of the descriptor in systemd's `LISTEN_FDNAMES`.
pub const FD_NAME: &str = "oiran-ipsec-sa";

#[cfg(test)]
mod guards {
    /// No source of this crate opens a path, reads the environment or writes
    /// a file: the SAs come from the memfd only, and nothing leaves memory.
    #[test]
    fn no_path_no_environment_no_file_in_this_crate() {
        let sources = [
            ("bench.rs", include_str!("bench.rs")),
            ("crypto.rs", include_str!("crypto.rs")),
            ("esp.rs", include_str!("esp.rs")),
            ("intake.rs", include_str!("intake.rs")),
            ("sa.rs", include_str!("sa.rs")),
            ("store.rs", include_str!("store.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ];
        let forbidden = ["std::fs", "File::", "env::var", "OpenOptions", "println!", "eprintln!", "dbg!", "log::", "tracing::", "Serialize"];
        for (name, source) in sources {
            // Tests may create a file to prove it is refused; only the code
            // above `#[cfg(test)]` is checked.
            let code = source.split("#[cfg(test)]").next().unwrap();
            for word in forbidden {
                assert!(!code.contains(word), "{name}: {word}");
            }
        }
    }

    /// The types that hold key material derive nothing that could copy or
    /// print it (`Debug`, `Clone`, `Copy`, serde), and each wipes on drop.
    #[test]
    fn key_holders_derive_nothing_and_wipe_on_drop() {
        let holders = [
            (include_str!("crypto.rs"), "pub struct Aes", true),
            (include_str!("crypto.rs"), "pub struct Hasher", true),
            (include_str!("sa.rs"), "pub(crate) struct KeyBytes", true),
            (include_str!("sa.rs"), "pub(crate) struct Salt", true),
            (include_str!("sa.rs"), "pub(crate) enum Cipher", false),
            (include_str!("sa.rs"), "pub(crate) struct Integrity", false),
            (include_str!("sa.rs"), "pub struct SecurityAssociation", false),
            (include_str!("sa.rs"), "pub struct SaTable", false),
            (include_str!("intake.rs"), "pub struct SecretBuf", true),
        ];
        for (source, holder, wipes) in holders {
            let lines: Vec<&str> = source.lines().collect();
            let at = lines.iter().position(|line| line.starts_with(holder)).unwrap_or_else(|| panic!("{holder} not found"));
            for line in lines[..at].iter().rev().take_while(|line| line.starts_with("///") || line.starts_with("#[")) {
                for word in ["Debug", "Clone", "Copy", "Serialize"] {
                    assert!(!(line.starts_with("#[derive") && line.contains(word)), "{holder}: {line}");
                }
            }
            if wipes {
                let name = holder.split_whitespace().last().unwrap();
                let drop_at = lines.iter().position(|line| *line == format!("impl Drop for {name} {{")).unwrap_or_else(|| panic!("{name}: no Drop"));
                let body: String = lines[drop_at..].iter().take_while(|line| **line != "}").copied().collect();
                assert!(body.contains("wipe"), "{name}: Drop does not wipe");
            }
        }
    }
}
