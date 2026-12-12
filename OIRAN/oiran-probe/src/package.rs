//! 0.4.0 (Analyzer 2.67.42, lot P, cœur OIRAN-POLARIS #14 7651348778) —
//! paquet versionné et signé de la sonde (`oiran-package`).
//!
//! * `keygen` : paire ed25519 hors dépôt — clé privée PKCS#8 PEM créée en
//!   0600, clé publique SPKI PEM (seule la publique est versionnée, par
//!   l'opérateur qui la produit ; aucune clé n'est générée dans le dépôt).
//! * `build` : tar ustar `oiran-probe-<version>.tar` (`VERSION`,
//!   `bin/oiran-probe` 0755, `share/` : unité, modèle d'env, complément
//!   réseau, script d'installation), sa SHA-256 (`.sha256`) et sa signature
//!   ed25519 brute de 64 octets sur le tar (`.sig`), vérifiable par
//!   `openssl pkeyutl -verify -rawin` (script d'installation).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ring::signature::{Ed25519KeyPair, KeyPair};

/// Préfixe DER d'une clé publique ed25519 en SubjectPublicKeyInfo.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

pub fn valid_version(version: &str) -> bool {
    (1..=64).contains(&version.len())
        && version.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
        && version.bytes().next().is_some_and(|byte| byte.is_ascii_digit())
}

fn create(path: &Path, mode: u32, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|error| format!("{}: {error}", path.display()))
}

/// `keygen` : `signing.key` (0600) et `signing.pub.pem` dans `directory`.
pub fn keygen(directory: &Path) -> Result<(PathBuf, PathBuf), String> {
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let random = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).map_err(|_| "KEYGEN_FAILED".to_owned())?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "KEYGEN_FAILED".to_owned())?;
    let private = directory.join("signing.key");
    let public = directory.join("signing.pub.pem");
    create(&private, 0o600, pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8.as_ref().to_vec())).as_bytes())?;
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    create(&public, 0o644, pem::encode(&pem::Pem::new("PUBLIC KEY", spki)).as_bytes())?;
    Ok((private, public))
}

fn load_key(path: &Path) -> Result<Ed25519KeyPair, String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).map_err(|_| "SIGNING_KEY_MISSING".to_owned())?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("SIGNING_KEY_PERMISSIONS_NOT_0600".into());
    }
    let text = std::fs::read_to_string(path).map_err(|_| "SIGNING_KEY_UNREADABLE".to_owned())?;
    let block = pem::parse(text).map_err(|_| "SIGNING_KEY_INVALID".to_owned())?;
    if block.tag() != "PRIVATE KEY" {
        return Err("SIGNING_KEY_INVALID".into());
    }
    Ed25519KeyPair::from_pkcs8_maybe_unchecked(block.contents()).map_err(|_| "SIGNING_KEY_INVALID".to_owned())
}

/// Une entrée tar ustar (propriétaire 0, date 0).
fn tar_entry(archive: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let mut field = |offset: usize, text: &str| header[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    field(100, &format!("{mode:07o}\0"));
    field(108, "0000000\0");
    field(116, "0000000\0");
    field(124, &format!("{:011o}\0", data.len()));
    field(136, &format!("{:011o}\0", 0));
    field(156, "0");
    field(257, "ustar\0");
    field(263, "00");
    header[148..156].copy_from_slice(b"        ");
    let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    archive.extend_from_slice(&header);
    archive.extend_from_slice(data);
    archive.resize(archive.len().div_ceil(512) * 512, 0);
}

pub struct BuildInputs<'a> {
    pub version: &'a str,
    pub binary: &'a Path,
    /// Répertoire `deployment/` : unité, modèle d'env, complément, script.
    pub deployment: &'a Path,
    pub signing_key: &'a Path,
    pub out: &'a Path,
}

/// Fichiers de `deployment/` mis dans `share/` du paquet.
pub const SHARED_FILES: [&str; 4] = ["oiran-probe.service", "oiran-probe.env.example", "oiran-probe.central.conf.example", "oiran-probe-install.sh"];

/// `build` : tar, `.sha256`, `.sig` ; rend le chemin du tar.
pub fn build(inputs: &BuildInputs<'_>) -> Result<PathBuf, String> {
    if !valid_version(inputs.version) {
        return Err("VERSION_INVALID".into());
    }
    let key = load_key(inputs.signing_key)?;
    let mut archive = Vec::new();
    tar_entry(&mut archive, "VERSION", 0o644, format!("{}\n", inputs.version).as_bytes());
    tar_entry(&mut archive, "bin/oiran-probe", 0o755, &std::fs::read(inputs.binary).map_err(|error| format!("{}: {error}", inputs.binary.display()))?);
    for name in SHARED_FILES {
        let path = inputs.deployment.join(name);
        let mode = if name.ends_with(".sh") { 0o755 } else { 0o644 };
        tar_entry(&mut archive, &format!("share/{name}"), mode, &std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    archive.extend_from_slice(&[0u8; 1024]);
    std::fs::create_dir_all(inputs.out).map_err(|error| error.to_string())?;
    let tar = inputs.out.join(format!("oiran-probe-{}.tar", inputs.version));
    create(&tar, 0o644, &archive)?;
    create(&tar.with_extension("tar.sha256"), 0o644, format!("{}\n", event_schema::sha256_hex(&archive)).as_bytes())?;
    create(&tar.with_extension("tar.sig"), 0o644, key.sign(&archive).as_ref())?;
    Ok(tar)
}
