//! Root-only identity evidence kept outside every published dataset.
//!
//! Values in this module must never be formatted with `Debug` or written to
//! application logs.  The HTTP adapter exposes them only after the operator
//! role has been verified.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::RwLock,
};

const LEGACY_SCHEMA_VERSION: &str = "oiran.identity-vault.v1";
const SCHEMA_VERSION: &str = "oiran.identity-vault.v2";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_id: Option<String>,
    pub session_id: String,
    pub subscriber_pseudonym: Option<String>,
    pub kind: String,
    pub value: String,
    pub value_type: Option<String>,
    pub role: String,
    pub event_id: String,
    pub capture_id: String,
    pub packet_number: u64,
    /// 2.15.0 (ANR1 #10 6883006379, règle Sadok 2026-11-14) —
    /// valeur en clair accessoire du `value` pseudonymisé,
    /// réservée **exclusivement** aux kinds autorisés par la
    /// politique privacy du repo : SUPI dérivé d'un SUCI
    /// null-scheme (`protectionScheme=0`) et IMSI EPS en clair
    /// (NAS EMM Attach Request / Identity Response non chiffré).
    /// Ne doit JAMAIS être rempli pour GUTI/TMSI/IMEI/MSISDN.
    /// Exposé uniquement par la route `/api/v1/sessions*` servie
    /// à l'UI authentifiée ; `apply_privacy_mask` / `forbidden_list`
    /// tests continuent de s'appliquer partout ailleurs (logs,
    /// snapshots, exports). Default `None` → aucun clear-text
    /// publié par défaut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleartext: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct VaultDocument {
    schema_version: String,
    observations: Vec<IdentityObservation>,
    #[serde(skip)]
    value_index: BTreeMap<String, Vec<usize>>,
}

impl VaultDocument {
    fn rebuild_index(&mut self) {
        self.value_index.clear();
        for (index, observation) in self.observations.iter().enumerate() {
            if observation.dataset_id.is_none() {
                continue;
            }
            for key in lookup_keys(&observation.value) {
                self.value_index.entry(key).or_default().push(index);
            }
        }
    }
}

fn lookup_keys(value: &str) -> BTreeSet<String> {
    let trimmed = value.trim();
    let mut keys = BTreeSet::from([trimmed.to_ascii_lowercase()]);
    let without_prefix = trimmed
        .strip_prefix("imsi-")
        .or_else(|| trimmed.strip_prefix("IMSI-"))
        .unwrap_or(trimmed);
    let digits = without_prefix
        .chars()
        .filter(char::is_ascii_digit)
        .collect::<String>();
    if digits.len() >= 5 {
        keys.insert(digits);
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
    {
        keys.insert(format!("0x{hex:08x}"));
    }
    keys
}

pub struct IdentityVault {
    path: PathBuf,
    document: RwLock<VaultDocument>,
}

impl IdentityVault {
    pub fn load(
        legacy_path: PathBuf,
        migration_owners: impl FnOnce() -> Result<BTreeMap<String, String>, String>,
    ) -> Result<Self, String> {
        let path = legacy_path.with_extension("v2.json");
        let parent = legacy_path
            .parent()
            .ok_or("identity vault path has no parent")?;
        if parent.exists() {
            ensure_private_directory(parent)?;
        } else {
            fs::create_dir_all(parent).map_err(|error| access_error(parent, &error))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|error| access_error(parent, &error))?;
            ensure_private_directory(parent)?;
        }
        let mut document = if path.exists() {
            read_document(&path, SCHEMA_VERSION)?
        } else {
            let mut document = if legacy_path.exists() {
                let mut document = read_document(&legacy_path, LEGACY_SCHEMA_VERSION)?;
                if !document.observations.is_empty() {
                    let owners = migration_owners()?;
                    for observation in &mut document.observations {
                        observation.dataset_id = owners.get(&observation.session_id).cloned();
                    }
                }
                document
            } else {
                VaultDocument::default()
            };
            document.schema_version = SCHEMA_VERSION.into();
            persist(&path, &document)?;
            document
        };
        document.rebuild_index();
        Ok(Self {
            path,
            document: RwLock::new(document),
        })
    }

    pub fn upsert(&self, observations: Vec<IdentityObservation>) -> Result<(), String> {
        if observations.is_empty() {
            return Ok(());
        }
        let mut current = self
            .document
            .write()
            .map_err(|_| "identity vault lock poisoned")?;
        let mut document = current.clone();
        let mut known = document
            .observations
            .iter()
            .map(|item| {
                (
                    item.dataset_id.clone(),
                    item.session_id.clone(),
                    item.kind.clone(),
                    item.value.clone(),
                    item.event_id.clone(),
                    item.packet_number,
                )
            })
            .collect::<BTreeSet<_>>();
        for observation in observations {
            let key = (
                observation.dataset_id.clone(),
                observation.session_id.clone(),
                observation.kind.clone(),
                observation.value.clone(),
                observation.event_id.clone(),
                observation.packet_number,
            );
            if known.insert(key) {
                document.observations.push(observation);
            }
        }
        document.observations.sort_by(|left, right| {
            left.capture_id
                .cmp(&right.capture_id)
                .then_with(|| left.packet_number.cmp(&right.packet_number))
                .then_with(|| left.event_id.cmp(&right.event_id))
                .then_with(|| left.kind.cmp(&right.kind))
        });
        document.rebuild_index();
        persist(&self.path, &document)?;
        *current = document;
        Ok(())
    }

    pub fn for_session(
        &self,
        dataset_id: &str,
        session_id: &str,
    ) -> Result<Vec<IdentityObservation>, String> {
        let document = self
            .document
            .read()
            .map_err(|_| "identity vault lock poisoned")?;
        Ok(document
            .observations
            .iter()
            .filter(|observation| {
                observation.session_id == session_id
                    && observation.dataset_id.as_deref() == Some(dataset_id)
            })
            .cloned()
            .collect())
    }

    /// 2.59.2 (Sadok OIRAN-POLARIS #14 7465558493) — les observations d'un
    /// abonné (tracé en Live), par son pseudonyme d'abonné.
    pub fn for_subscribers(
        &self,
        pseudonyms: &BTreeSet<String>,
    ) -> Result<Vec<IdentityObservation>, String> {
        let document = self
            .document
            .read()
            .map_err(|_| "identity vault lock poisoned")?;
        Ok(document
            .observations
            .iter()
            .filter(|observation| {
                observation
                    .subscriber_pseudonym
                    .as_ref()
                    .is_some_and(|pseudonym| pseudonyms.contains(pseudonym))
            })
            .cloned()
            .collect())
    }

    pub fn unattributed_observations(&self) -> usize {
        self.document
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .observations
            .iter()
            .filter(|item| item.dataset_id.is_none())
            .count()
    }

    pub fn lookup(&self, query: &str) -> Result<Vec<IdentityObservation>, String> {
        let document = self
            .document
            .read()
            .map_err(|_| "identity vault lock poisoned")?;
        let indices = lookup_keys(query)
            .into_iter()
            .filter_map(|key| document.value_index.get(&key))
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>();
        Ok(indices
            .into_iter()
            .filter_map(|index| document.observations.get(index).cloned())
            .collect())
    }

    pub fn pseudonyms_for_value(&self, query: &str) -> Result<Vec<String>, String> {
        let mut values = self
            .lookup(query)?
            .into_iter()
            .filter_map(|observation| observation.subscriber_pseudonym)
            .collect::<Vec<_>>();
        values.sort();
        values.dedup();
        Ok(values)
    }
}

fn read_document(path: &Path, schema: &str) -> Result<VaultDocument, String> {
    ensure_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| access_error(path, &error))?;
    let document: VaultDocument =
        serde_json::from_slice(&bytes).map_err(|_| "identity vault is invalid")?;
    if document.schema_version != schema {
        return Err("identity vault schema is unsupported".into());
    }
    Ok(document)
}

fn access_error(path: &Path, error: &std::io::Error) -> String {
    let mode = fs::metadata(path)
        .map(|metadata| format!("{:04o}", metadata.permissions().mode() & 0o7777))
        .unwrap_or_else(|_| "UNAVAILABLE".into());
    format!(
        "ACCESS_CHECK_FAILED path={} mode={mode} error={error}",
        path.display()
    )
}

fn ensure_private_directory(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| access_error(path, &error))?;
    let mode = metadata.permissions().mode() & 0o777;
    let service_uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || mode != 0o700 || metadata.uid() != service_uid {
        return Err(format!(
            "ACCESS_CHECK_FAILED path={} mode={mode:04o} owner_uid={} service_uid={service_uid} required=directory-0700-service-owned",
            path.display(), metadata.uid()
        ));
    }
    Ok(())
}

fn ensure_private_file(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| error.to_string())?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(format!(
            "ACCESS_CHECK_FAILED path={} mode={mode:04o} required=file-0600",
            path.display()
        ));
    }
    let service_uid = unsafe { libc::geteuid() };
    if metadata.uid() != service_uid {
        return Err(format!(
            "ACCESS_CHECK_FAILED path={} mode={mode:04o} owner_uid={} service_uid={service_uid} required=service-owned",
            path.display(),
            metadata.uid()
        ));
    }
    Ok(())
}

fn persist(path: &Path, document: &VaultDocument) -> Result<(), String> {
    let temporary = path.with_extension("json.next");
    let bytes = serde_json::to_vec(document).map_err(|_| "identity vault serialization failed")?;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|error| access_error(&temporary, &error))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| access_error(&temporary, &error))?;
    file.write_all(&bytes)
        .map_err(|error| access_error(&temporary, &error))?;
    file.sync_all()
        .map_err(|error| access_error(&temporary, &error))?;
    fs::rename(&temporary, path).map_err(|error| access_error(path, &error))?;
    ensure_private_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn root() -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("oiran-identity-vault-{suffix}"))
    }

    fn observation() -> IdentityObservation {
        IdentityObservation {
            dataset_id: Some("test-dataset".into()),
            session_id: "test-session".into(),
            subscriber_pseudonym: Some("psn-test-only".into()),
            kind: "imsi".into(),
            value: ["001", "01", "012", "345", "6789"].concat(),
            value_type: Some("IMSI".into()),
            role: "presented".into(),
            event_id: "event-test".into(),
            capture_id: "capture-test".into(),
            packet_number: 7,
            cleartext: None,
        }
    }

    #[test]
    fn migration_keeps_legacy_vault_bytes_for_rollback() {
        let root = root();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let legacy_path = root.join("vault.json");
        let mut observations = Vec::new();
        for id in ["unique", "shared", "absent"] {
            let mut item = observation();
            item.session_id = id.into();
            item.dataset_id = None;
            observations.push(item);
        }
        let legacy = VaultDocument {
            schema_version: LEGACY_SCHEMA_VERSION.into(),
            observations,
            ..VaultDocument::default()
        };
        persist(&legacy_path, &legacy).unwrap();
        let legacy_hash = crate::sha256_hex(&fs::read(&legacy_path).unwrap());

        let vault = IdentityVault::load(legacy_path.clone(), || {
            Ok(BTreeMap::from([("unique".into(), "test-dataset".into())]))
        })
        .unwrap();
        assert_eq!(vault.unattributed_observations(), 2);
        assert_eq!(
            vault.for_session("test-dataset", "unique").unwrap().len(),
            1
        );
        assert!(vault
            .for_session("test-dataset", "shared")
            .unwrap()
            .is_empty());
        assert_eq!(vault.lookup(&observation().value).unwrap().len(), 1);
        assert!(root.join("vault.v2.json").is_file());

        let mut item_a = observation();
        item_a.session_id = "shared".into();
        let mut item_b = item_a.clone();
        item_b.dataset_id = Some("another-dataset".into());
        vault
            .upsert(vec![item_a.clone(), item_b.clone(), item_a])
            .unwrap();
        drop(vault);

        let reopened =
            IdentityVault::load(legacy_path.clone(), || panic!("v2 already exists")).unwrap();
        assert_eq!(reopened.lookup(&observation().value).unwrap().len(), 3);
        assert_eq!(
            reopened
                .for_session("test-dataset", "shared")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            reopened
                .for_session("another-dataset", "shared")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(reopened.unattributed_observations(), 2);
        let legacy_after = fs::read(&legacy_path).unwrap();
        assert_eq!(crate::sha256_hex(&legacy_after), legacy_hash);
        assert_eq!(
            read_document(&legacy_path, LEGACY_SCHEMA_VERSION)
                .unwrap()
                .observations
                .len(),
            3
        );
    }

    #[test]
    fn vault_is_0600_deduplicated_and_searchable() {
        let root = root();
        let path = root.join("identity-vault.json");
        let vault = IdentityVault::load(path.clone(), || Ok(BTreeMap::new())).unwrap();
        vault.upsert(vec![observation(), observation()]).unwrap();
        assert_eq!(
            fs::metadata(path.with_extension("v2.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            vault
                .for_session("test-dataset", "test-session")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(vault.lookup(&observation().value).unwrap().len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn wider_existing_permissions_fail_closed() {
        let root = root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("identity-vault.json");
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = match IdentityVault::load(path.clone(), || Ok(BTreeMap::new())) {
            Ok(_) => panic!("insecure vault unexpectedly accepted"),
            Err(error) => error,
        };
        assert!(error.contains("ACCESS_CHECK_FAILED"));
        assert!(error.contains(&format!("path={}", path.display())));
        assert!(error.contains("mode=0644"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn existing_parent_mode_is_never_rewritten() {
        let root = root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let error = match IdentityVault::load(root.join("vault.json"), || Ok(BTreeMap::new())) {
            Ok(_) => panic!("insecure directory unexpectedly accepted"),
            Err(error) => error,
        };
        assert!(error.contains("mode=0755"));
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn indexed_lookup_is_bounded_with_ten_thousand_observations() {
        let root = root();
        let vault =
            IdentityVault::load(root.join("identity-vault.json"), || Ok(BTreeMap::new())).unwrap();
        let observations = (0..10_000_u64)
            .map(|index| {
                let mut item = observation();
                item.session_id = format!("test-session-{index:05}");
                item.event_id = format!("test-event-{index:05}");
                item.packet_number = index + 1;
                item.value = format!("00101{index:010}");
                item
            })
            .collect::<Vec<_>>();
        let sought = observations[9_999].value.clone();
        vault.upsert(observations).unwrap();
        let started = std::time::Instant::now();
        let found = vault.lookup(&sought).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].session_id, "test-session-09999");
        let _ = fs::remove_dir_all(root);
    }
}
