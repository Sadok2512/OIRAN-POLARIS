//! 0.2.0 (Analyzer 2.67.36, lot 7c, cœur OIRAN-POLARIS #14 7648825633) —
//! enrôlement hors ligne au central (`oiran-enroll`).
//!
//! * `init` crée l'AC du déploiement (`ca.pem`, `ca.key` 0600) et le
//!   certificat du central (`central.pem`, `central.key` 0600, SAN DNS = nom
//!   TLS du central). Refuse d'écraser une AC existante.
//! * `probe` émet, pour une sonde, un certificat dont le `probe_id` est dans
//!   le sujet (CN) et dans le SAN DNS, et l'empaquette avec l'AC publique, la
//!   clé TLS de la sonde et **la clé de pseudonyme du déploiement** (lot 4) en
//!   UN fichier tar 0600, entrées 0600. La clé de pseudonyme doit exister
//!   (0600, 32 octets) : l'outil ne la génère jamais.
//! * La copie du paquet sur la sonde est un geste opérateur : rien ici
//!   n'ouvre de connexion ni ne lance de commande.
//! * Aucune clé n'est écrite sur la sortie ni journalisée : la sortie ne porte
//!   que l'id, le chemin du paquet et l'empreinte du certificat (public).
//!
//! L'AC est ré-instanciée depuis `ca.key` et `ca.json` (nom, validité) : même
//! nom distinctif, même clé, donc même émetteur et même identifiant de clé
//! d'autorité pour les certificats émis (rcgen 0.13 ne relit pas un
//! certificat PEM sans x509-parser, absent du cache hors ligne).

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

const CA_YEARS: i32 = 10;
const LEAF_YEARS: i32 = 2;

fn civil_from_days(days: i64) -> (i32, u8, u8) {
    // Howard Hinnant, « days_from_civil » inverse.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (yoe + era * 400 + i64::from(month <= 2)) as i32;
    (year, month, day)
}

/// Validité : de la veille (horloges décalées) à `years` ans plus tard.
fn validity_dates(years: i32) -> ((i32, u8, u8), (i32, u8, u8)) {
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs() / 86_400).unwrap_or(0) as i64;
    let (year, month, day) = civil_from_days(days - 1);
    ((year, month, day), (year + years, month, day.min(28)))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|error| format!("{}: {error}", path.display()))
}

fn write_public(path: &Path, text: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).map_err(|error| format!("{}: {error}", path.display()))
}

fn ca_params(common_name: &str, not_before: (i32, u8, u8), not_after: (i32, u8, u8)) -> Result<CertificateParams, String> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    Ok(params)
}

fn leaf_params(name: &str, usage: ExtendedKeyUsagePurpose) -> Result<CertificateParams, String> {
    let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(|error| format!("{name}: {error}"))?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let (not_before, not_after) = validity_dates(LEAF_YEARS);
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    Ok(params)
}

/// `init` : AC du déploiement et certificat du central, dans `directory`.
pub fn init(directory: &Path, central_name: &str) -> Result<serde_json::Value, String> {
    if rustls::pki_types::ServerName::try_from(central_name).map(|name| !matches!(name, rustls::pki_types::ServerName::DnsName(_))).unwrap_or(true) {
        return Err("CENTRAL_NAME_NOT_A_DNS_NAME".into());
    }
    if directory.join("ca.key").exists() {
        return Err("CA_ALREADY_EXISTS".into());
    }
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).map_err(|error| error.to_string())?;
    let ca_key = KeyPair::generate().map_err(|error| error.to_string())?;
    let (not_before, not_after) = validity_dates(CA_YEARS);
    let common_name = "OIRAN deployment CA";
    let ca = ca_params(common_name, not_before, not_after)?.self_signed(&ca_key).map_err(|error| error.to_string())?;
    write_private(&directory.join("ca.key"), ca_key.serialize_pem().as_bytes())?;
    write_public(&directory.join("ca.pem"), &ca.pem())?;
    write_public(
        &directory.join("ca.json"),
        &serde_json::json!({"common_name": common_name, "not_before": [not_before.0, not_before.1, not_before.2], "not_after": [not_after.0, not_after.1, not_after.2]}).to_string(),
    )?;
    let central_key = KeyPair::generate().map_err(|error| error.to_string())?;
    let central = leaf_params(central_name, ExtendedKeyUsagePurpose::ServerAuth)?.signed_by(&central_key, &ca, &ca_key).map_err(|error| error.to_string())?;
    write_private(&directory.join("central.key"), central_key.serialize_pem().as_bytes())?;
    write_public(&directory.join("central.pem"), &central.pem())?;
    write_public(&directory.join("issued.json"), "[]")?;
    Ok(serde_json::json!({
        "ca": directory.join("ca.pem"),
        "central_certificate": directory.join("central.pem"),
        "central_name": central_name,
        "ca_certificate_sha256": event_schema::sha256_hex(ca.der()),
    }))
}

fn load_ca(directory: &Path) -> Result<(rcgen::Certificate, KeyPair), String> {
    let key_path = directory.join("ca.key");
    let mode = std::fs::metadata(&key_path).map_err(|_| "CA_MISSING".to_owned())?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err("CA_KEY_PERMISSIONS_NOT_0600".into());
    }
    let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path).map_err(|error| error.to_string())?).map_err(|_| "CA_KEY_INVALID".to_owned())?;
    let description: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(directory.join("ca.json")).map_err(|_| "CA_MISSING".to_owned())?).map_err(|_| "CA_DESCRIPTION_INVALID".to_owned())?;
    let date = |field: &str| -> Result<(i32, u8, u8), String> {
        let values = description[field].as_array().filter(|values| values.len() == 3).ok_or("CA_DESCRIPTION_INVALID")?;
        Ok((values[0].as_i64().ok_or("CA_DESCRIPTION_INVALID")? as i32, values[1].as_u64().ok_or("CA_DESCRIPTION_INVALID")? as u8, values[2].as_u64().ok_or("CA_DESCRIPTION_INVALID")? as u8))
    };
    let common_name = description["common_name"].as_str().ok_or("CA_DESCRIPTION_INVALID")?;
    let certificate = ca_params(common_name, date("not_before")?, date("not_after")?)?.self_signed(&key).map_err(|error| error.to_string())?;
    Ok((certificate, key))
}

/// Clé de pseudonyme du déploiement : fichier régulier, 0600, 32 octets.
fn deployment_key(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "PSEUDONYM_KEY_MISSING".to_owned())?;
    if !metadata.is_file() {
        return Err("PSEUDONYM_KEY_NOT_A_FILE".into());
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("PSEUDONYM_KEY_PERMISSIONS_NOT_0600".into());
    }
    let bytes = std::fs::read(path).map_err(|_| "PSEUDONYM_KEY_UNREADABLE".to_owned())?;
    if bytes.len() != 32 {
        return Err("PSEUDONYM_KEY_LENGTH_NOT_32".into());
    }
    Ok(bytes)
}

/// Une entrée tar ustar, mode 0600, propriétaire 0.
fn tar_entry(archive: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let mut field = |offset: usize, text: &str| header[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    field(100, "0000600\0");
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

/// `probe` : certificat de sonde et paquet 0600 (tar) pour l'opérateur.
pub fn enroll_probe(directory: &Path, probe_id: &str, pseudonym_key: &Path, bundle: &Path) -> Result<serde_json::Value, String> {
    if !crate::valid_probe_id(probe_id) {
        return Err("PROBE_ID_INVALID".into());
    }
    if bundle.exists() {
        return Err("BUNDLE_ALREADY_EXISTS".into());
    }
    let issued_path = directory.join("issued.json");
    let mut issued: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&issued_path).map_err(|_| "CA_MISSING".to_owned())?).map_err(|_| "ISSUED_REGISTER_INVALID".to_owned())?;
    if issued.iter().any(|entry| entry["probe_id"] == probe_id) {
        return Err("PROBE_ALREADY_ENROLLED".into());
    }
    let key_bytes = deployment_key(pseudonym_key)?;
    let (ca, ca_key) = load_ca(directory)?;
    let ca_pem = std::fs::read_to_string(directory.join("ca.pem")).map_err(|_| "CA_MISSING".to_owned())?;
    let probe_key = KeyPair::generate().map_err(|error| error.to_string())?;
    let certificate = leaf_params(probe_id, ExtendedKeyUsagePurpose::ClientAuth)?.signed_by(&probe_key, &ca, &ca_key).map_err(|error| error.to_string())?;
    let mut archive = Vec::new();
    tar_entry(&mut archive, "ca.pem", ca_pem.as_bytes());
    tar_entry(&mut archive, "probe.pem", certificate.pem().as_bytes());
    tar_entry(&mut archive, "probe.key", probe_key.serialize_pem().as_bytes());
    tar_entry(&mut archive, "deployment.key", &key_bytes);
    archive.extend_from_slice(&[0u8; 1024]);
    write_private(bundle, &archive)?;
    let fingerprint = event_schema::sha256_hex(certificate.der());
    issued.push(serde_json::json!({"probe_id": probe_id, "certificate_sha256": fingerprint}));
    let temporary = issued_path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&temporary);
    write_public(&temporary, &serde_json::Value::from(issued).to_string())?;
    std::fs::rename(&temporary, &issued_path).map_err(|error| error.to_string())?;
    Ok(serde_json::json!({"probe_id": probe_id, "bundle": PathBuf::from(bundle), "certificate_sha256": fingerprint}))
}

/// 0.3.0 (R1 point 2, cœur OIRAN-POLARIS #14 7670988686) — libère
/// l'inscription d'un certificat qui n'a jamais quitté le central : son
/// paquet a expiré sans être téléchargé, puis a été effacé. Seule l'entrée
/// de CE certificat (même `probe_id` et même empreinte) est retirée : un
/// réenrôlement postérieur n'est jamais touché. Rend `true` si une entrée a
/// été retirée.
pub fn release_undelivered(directory: &Path, probe_id: &str, certificate_sha256: &str) -> Result<bool, String> {
    let issued_path = directory.join("issued.json");
    let mut issued: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&issued_path).map_err(|_| "CA_MISSING".to_owned())?).map_err(|_| "ISSUED_REGISTER_INVALID".to_owned())?;
    let before = issued.len();
    issued.retain(|entry| !(entry["probe_id"] == probe_id && entry["certificate_sha256"] == certificate_sha256));
    if issued.len() == before {
        return Ok(false);
    }
    let temporary = issued_path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&temporary);
    write_public(&temporary, &serde_json::Value::from(issued).to_string())?;
    std::fs::rename(&temporary, &issued_path).map_err(|error| error.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn civil_dates_follow_the_gregorian_calendar_7c() {
        assert_eq!(super::civil_from_days(0), (1970, 1, 1));
        assert_eq!(super::civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(super::civil_from_days(20_799), (2026, 12, 12));
    }
}
