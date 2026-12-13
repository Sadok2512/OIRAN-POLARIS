//! 2.67.57 (R1, cœur OIRAN-POLARIS #14 7661201386) — enrôlement d'une sonde
//! depuis l'API.
//!
//! `POST /probes/{id}/enroll` signe le certificat de la sonde avec l'AC du
//! déploiement (`oiran_ingest::enroll::enroll_probe`, la même fonction que
//! `oiran-enroll probe`) et dépose le paquet dans `<répertoire>/pending/`.
//! L'API rend un **lien à usage unique, valable 15 min** ; le jeton n'est
//! gardé que par son SHA-256. Le premier téléchargement sert le paquet puis
//! l'efface ; un jeton expiré efface aussi son paquet. Le contenu du paquet
//! (clé privée de la sonde, clé de pseudonymisation) n'est jamais journalisé
//! ni rendu ailleurs que dans ce téléchargement.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const LINK_TTL: Duration = Duration::from_secs(15 * 60);

struct Pending {
    probe_id: String,
    bundle: PathBuf,
    expires: Instant,
    /// 2.67.59 — empreinte du certificat du paquet : libérée dans
    /// `issued.json` si le lien expire sans téléchargement.
    certificate_sha256: String,
}

pub struct EnrollDesk {
    dir: Option<PathBuf>,
    pseudonym_key: PathBuf,
    ttl: Duration,
    /// SHA-256 du jeton → paquet en attente.
    pending: Mutex<HashMap<String, Pending>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IssueError {
    NotConfigured,
    /// Code de refus de `enroll_probe` (`PROBE_ALREADY_ENROLLED`, …).
    Refused(String),
    Storage,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TakeError {
    Unknown,
    Expired,
    Storage,
}

pub struct Issued {
    pub token: String,
    pub certificate_sha256: String,
    pub expires_in: Duration,
}

impl EnrollDesk {
    pub fn new(dir: Option<PathBuf>, pseudonym_key: PathBuf) -> Self {
        Self { dir, pseudonym_key, ttl: LINK_TTL, pending: Mutex::new(HashMap::new()) }
    }

    pub fn issue(&self, probe_id: &str) -> Result<Issued, IssueError> {
        let dir = self.dir.as_ref().ok_or(IssueError::NotConfigured)?;
        self.sweep();
        let token = hex(&random_bytes::<32>().map_err(|_| IssueError::Storage)?);
        let key = event_schema::sha256_hex(token.as_bytes());
        let pending_dir = dir.join("pending");
        std::fs::create_dir_all(&pending_dir).map_err(|_| IssueError::Storage)?;
        set_private_dir(&pending_dir)?;
        let bundle = pending_dir.join(format!("{}.tar", &key[..32]));
        let report = oiran_ingest::enroll::enroll_probe(dir, probe_id, &self.pseudonym_key, &bundle)
            .map_err(IssueError::Refused)?;
        let certificate_sha256 = report["certificate_sha256"].as_str().unwrap_or_default().to_owned();
        self.pending.lock().unwrap_or_else(|poison| poison.into_inner()).insert(
            key,
            Pending {
                probe_id: probe_id.to_owned(),
                bundle,
                expires: Instant::now() + self.ttl,
                certificate_sha256: certificate_sha256.clone(),
            },
        );
        Ok(Issued { token, certificate_sha256, expires_in: self.ttl })
    }

    /// Sert le paquet une seule fois. Un jeton d'une autre sonde n'est pas
    /// consommé (404, comme un jeton inconnu).
    pub fn take(&self, probe_id: &str, token: &str) -> Result<Vec<u8>, TakeError> {
        let key = event_schema::sha256_hex(token.as_bytes());
        let pending = {
            let mut map = self.pending.lock().unwrap_or_else(|poison| poison.into_inner());
            match map.get(&key) {
                Some(entry) if entry.probe_id == probe_id => map.remove(&key).expect("present"),
                _ => return Err(TakeError::Unknown),
            }
        };
        if Instant::now() >= pending.expires {
            self.expire(&pending);
            return Err(TakeError::Expired);
        }
        let mut bytes = Vec::new();
        let read = std::fs::File::open(&pending.bundle).and_then(|mut file| file.read_to_end(&mut bytes));
        let _ = std::fs::remove_file(&pending.bundle);
        read.map_err(|_| TakeError::Storage)?;
        Ok(bytes)
    }

    /// Efface les paquets dont le lien a expiré.
    pub fn sweep(&self) {
        let now = Instant::now();
        let expired: Vec<Pending> = {
            let mut map = self.pending.lock().unwrap_or_else(|poison| poison.into_inner());
            let keys: Vec<String> = map.iter().filter(|(_, entry)| now >= entry.expires).map(|(key, _)| key.clone()).collect();
            keys.iter().filter_map(|key| map.remove(key)).collect()
        };
        for pending in &expired {
            self.expire(pending);
        }
    }

    /// 2.67.59 (cœur OIRAN-POLARIS #14 7670988686) — un lien expiré sans
    /// téléchargement : le paquet est effacé, aucun certificat n'a quitté le
    /// central, son inscription dans `issued.json` est libérée (réenrôlement
    /// possible). La révocation d'une sonde installée reste en R4.
    fn expire(&self, pending: &Pending) {
        let _ = std::fs::remove_file(&pending.bundle);
        if let Some(dir) = &self.dir {
            if let Err(code) = oiran_ingest::enroll::release_undelivered(dir, &pending.probe_id, &pending.certificate_sha256) {
                eprintln!("{}", serde_json::json!({"event": "PROBE_ENROLL_RELEASE_FAILED", "probe_id": pending.probe_id, "code": code}));
            }
        }
    }

    /// Expire tous les liens (garde de la réponse 410 par le routeur).
    #[cfg(test)]
    pub fn expire_all(&self) {
        let now = Instant::now();
        for entry in self.pending.lock().unwrap_or_else(|poison| poison.into_inner()).values_mut() {
            entry.expires = now;
        }
    }

    #[cfg(test)]
    pub fn pending_dir(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join("pending"))
    }
}

/// Commande d'installation, sans secret : le paquet téléchargé est son seul
/// argument ; le script l'efface après l'installation (cœur 7670286011).
pub fn install_command(probe_id: &str) -> String {
    format!("oiran-probe-install.sh enroll --bundle oiran-probe-{probe_id}-enroll.tar")
}

fn set_private_dir(path: &Path) -> Result<(), IssueError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|_| IssueError::Storage)
}

fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
