use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

const REGISTRY_SCHEMA_VERSION: &str = "1.0";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredInterface {
    pub interface: String,
    pub role: String,
    pub bpf_filter: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbeInput {
    pub probe_id: String,
    pub probe_type: String,
    pub name: String,
    pub host: String,
    pub mgmt_ip: String,
    pub site: String,
    pub interfaces: Vec<RegisteredInterface>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbeRecord {
    pub probe_id: String,
    pub probe_type: String,
    pub name: String,
    pub host: String,
    pub mgmt_ip: String,
    pub site: String,
    pub interfaces: Vec<RegisteredInterface>,
    #[serde(default)]
    pub last_heartbeat_epoch_s: Option<u64>,
}

impl From<ProbeInput> for ProbeRecord {
    fn from(value: ProbeInput) -> Self {
        Self {
            probe_id: value.probe_id,
            probe_type: value.probe_type,
            name: value.name,
            host: value.host,
            mgmt_ip: value.mgmt_ip,
            site: value.site,
            interfaces: value.interfaces,
            last_heartbeat_epoch_s: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RegistryDocument {
    schema_version: String,
    probes: Vec<ProbeRecord>,
}

pub struct ProbeRegistry {
    path: PathBuf,
    local_id: String,
    document: RwLock<RegistryDocument>,
}

/// 2.67.69 (point f, cœur #16 7864874324) — corps de `PATCH /probes/{id}` :
/// les interfaces seulement (tout autre champ est refusé).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfacesPatch {
    pub interfaces: Vec<RegisteredInterface>,
}

/// 2.67.69 — refus de `ProbeRegistry::update_interfaces`.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    NotFound,
    Local,
    Invalid,
    Storage,
}

/// 2.67.61 — refus de `ProbeRegistry::remove`.
#[derive(Debug, PartialEq, Eq)]
pub enum RemoveError {
    NotFound,
    Local,
    Storage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateError {
    Duplicate,
    Invalid,
    /// P15 — la sonde empêcherait le prochain démarrage (`check_local_id`).
    LocalIdMismatch,
    Storage,
}

impl ProbeRegistry {
    pub fn check_configured_local_id(path: &Path, local_id: &str) -> Result<(), String> {
        if !path.exists() {
            return Ok(());
        }
        let bytes = fs::read(path).map_err(|error| error.to_string())?;
        let document: RegistryDocument = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        validate_document(&document)?;
        check_local_id(&document, local_id)
    }

    pub fn load_for_probe(path: PathBuf, identity: &live_probe::ProbeIdentity) -> Result<Self, String> {
        let document = if path.exists() {
            let bytes = fs::read(&path).map_err(|error| error.to_string())?;
            let parsed: RegistryDocument =
                serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
            validate_document(&parsed)?;
            if identity.is_configured() {
                check_local_id(&parsed, identity.local_id())?;
            }
            enforce_private_mode(&path)?;
            parsed
        } else {
            let document = RegistryDocument {
                schema_version: REGISTRY_SCHEMA_VERSION.into(),
                probes: vec![initial_local_probe(identity.local_id())],
            };
            write_atomic(&path, &document)?;
            document
        };
        Ok(Self {
            path,
            local_id: identity.local_id().into(),
            document: RwLock::new(document),
        })
    }

    pub fn list(&self) -> Vec<ProbeRecord> {
        self.document
            .read()
            .map(|document| document.probes.clone())
            .unwrap_or_default()
    }

    pub fn get(&self, probe_id: &str) -> Option<ProbeRecord> {
        self.document.read().ok().and_then(|document| {
            document
                .probes
                .iter()
                .find(|probe| probe.probe_id == probe_id)
                .cloned()
        })
    }

    /// 2.67.61 (cœur OIRAN-POLARIS #14 7674692034) — retire une sonde du
    /// registre (écriture atomique, comme `create`). La sonde locale ne se
    /// retire jamais.
    pub fn remove(&self, probe_id: &str) -> Result<ProbeRecord, RemoveError> {
        if probe_id == self.local_id {
            return Err(RemoveError::Local);
        }
        let mut document = self.document.write().map_err(|_| RemoveError::Storage)?;
        let Some(position) = document.probes.iter().position(|probe| probe.probe_id == probe_id) else {
            return Err(RemoveError::NotFound);
        };
        let mut next = document.clone();
        let record = next.probes.remove(position);
        write_atomic(&self.path, &next).map_err(|_| RemoveError::Storage)?;
        *document = next;
        Ok(record)
    }

    /// 2.67.69 (point f) — remplace les interfaces (rôle, filtre) d'une sonde
    /// distribuée, avec la même validation qu'à la création ; rien d'autre ne
    /// change. La sonde locale garde les interfaces de sa machine.
    pub fn update_interfaces(&self, probe_id: &str, interfaces: Vec<RegisteredInterface>) -> Result<ProbeRecord, UpdateError> {
        if probe_id == self.local_id {
            return Err(UpdateError::Local);
        }
        let mut document = self.document.write().map_err(|_| UpdateError::Storage)?;
        let Some(position) = document.probes.iter().position(|probe| probe.probe_id == probe_id) else {
            return Err(UpdateError::NotFound);
        };
        let mut next = document.clone();
        let record = &mut next.probes[position];
        record.interfaces = interfaces;
        validate_input(&ProbeInput {
            probe_id: record.probe_id.clone(),
            probe_type: record.probe_type.clone(),
            name: record.name.clone(),
            host: record.host.clone(),
            mgmt_ip: record.mgmt_ip.clone(),
            site: record.site.clone(),
            interfaces: record.interfaces.clone(),
        })
        .map_err(|_| UpdateError::Invalid)?;
        let record = record.clone();
        write_atomic(&self.path, &next).map_err(|_| UpdateError::Storage)?;
        *document = next;
        Ok(record)
    }

    pub fn create(&self, input: ProbeInput) -> Result<ProbeRecord, CreateError> {
        validate_input(&input).map_err(|_| CreateError::Invalid)?;
        let mut document = self.document.write().map_err(|_| CreateError::Storage)?;
        if document
            .probes
            .iter()
            .any(|probe| probe.probe_id == input.probe_id)
        {
            return Err(CreateError::Duplicate);
        }
        let record = ProbeRecord::from(input);
        // P15 — sans configuration aussi : elle empêcherait la première
        // déclaration. Seule la nouvelle sonde est jugée ici.
        if claims_local_id(&record, &self.local_id) {
            return Err(CreateError::LocalIdMismatch);
        }
        let mut next = document.clone();
        next.probes.push(record.clone());
        next.probes
            .sort_by(|left, right| left.probe_id.cmp(&right.probe_id));
        write_atomic(&self.path, &next).map_err(|_| CreateError::Storage)?;
        *document = next;
        Ok(record)
    }
}

pub fn validate_input(input: &ProbeInput) -> Result<(), String> {
    if !(3..=48).contains(&input.probe_id.len())
        || !input
            .probe_id
            .bytes()
            .all(|value| value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-')
    {
        return Err("probe_id must match [a-z0-9-]{3,48}".into());
    }
    if input.probe_type != "virtual" && input.probe_type != "physical" {
        return Err("probe_type must be virtual or physical".into());
    }
    for (field, value) in [
        ("name", input.name.as_str()),
        ("host", input.host.as_str()),
        ("site", input.site.as_str()),
    ] {
        if value.trim().is_empty() || value.len() > 128 || contains_forbidden_control(value) {
            return Err(format!("{field} is invalid"));
        }
    }
    input
        .mgmt_ip
        .parse::<IpAddr>()
        .map_err(|_| "mgmt_ip must be an IP address".to_string())?;
    if input.interfaces.is_empty() || input.interfaces.len() > 16 {
        return Err("interfaces must contain between 1 and 16 entries".into());
    }
    let mut unique_interfaces = BTreeSet::new();
    for interface in &input.interfaces {
        if interface.interface.is_empty()
            || interface.interface.len() > 64
            || !interface.interface.bytes().all(|value| {
                value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_' | b'.' | b':')
            })
        {
            return Err("interface is invalid".into());
        }
        // 2.67.69 (point f) — SBI admis ; NAS reste porté par N2 (pas de N1).
        if !matches!(interface.role.as_str(), "N2" | "N3" | "N4" | "S1" | "N6" | "SBI") {
            return Err("interface role is invalid".into());
        }
        if interface.bpf_filter.trim().is_empty()
            || interface.bpf_filter.len() > 512
            || contains_forbidden_control(&interface.bpf_filter)
        {
            return Err("bpf_filter is invalid".into());
        }
        if !unique_interfaces.insert(interface.interface.as_str()) {
            return Err("duplicate interface".into());
        }
    }
    Ok(())
}

fn contains_forbidden_control(value: &str) -> bool {
    value
        .bytes()
        .any(|byte| matches!(byte, b'\n' | b'\r' | b'\0'))
}

fn validate_document(document: &RegistryDocument) -> Result<(), String> {
    if document.schema_version != REGISTRY_SCHEMA_VERSION {
        return Err("unsupported probe registry schema".into());
    }
    let mut unique = BTreeSet::new();
    for probe in &document.probes {
        validate_input(&ProbeInput {
            probe_id: probe.probe_id.clone(),
            probe_type: probe.probe_type.clone(),
            name: probe.name.clone(),
            host: probe.host.clone(),
            mgmt_ip: probe.mgmt_ip.clone(),
            site: probe.site.clone(),
            interfaces: probe.interfaces.clone(),
        })?;
        if !unique.insert(probe.probe_id.as_str()) {
            return Err("duplicate probe id in registry".into());
        }
    }
    Ok(())
}

fn check_local_id(document: &RegistryDocument, expected: &str) -> Result<(), String> {
    let mut probes = document.probes.iter();
    if probes.any(|probe| claims_local_id(probe, expected)) {
        return Err("PROBE_REGISTRY_LOCAL_ID_MISMATCH".into());
    }
    Ok(())
}

/// La sonde se dit locale sans porter l'identifiant local attendu.
fn claims_local_id(probe: &ProbeRecord, expected: &str) -> bool {
    (probe.host == "localhost" && probe.mgmt_ip == "127.0.0.1"
        || probe.probe_id == live_probe::LEGACY_LOCAL_PROBE_ID)
        && probe.probe_id != expected
}

fn initial_local_probe(local_id: &str) -> ProbeRecord {
    ProbeRecord {
        probe_id: local_id.into(),
        probe_type: "virtual".into(),
        name: "OIRAN Local Rust vProbe".into(),
        host: "localhost".into(),
        mgmt_ip: "127.0.0.1".into(),
        site: "local-lab".into(),
        interfaces: vec![
            RegisteredInterface {
                interface: "br-oiran-n2".into(),
                role: "N2".into(),
                bpf_filter: "sctp and port 38412".into(),
            },
            RegisteredInterface {
                interface: "br-oiran-n3".into(),
                role: "N3".into(),
                bpf_filter: "udp port 2152".into(),
            },
            RegisteredInterface {
                interface: "br-oiran-n4".into(),
                role: "N4".into(),
                bpf_filter: "udp port 8805".into(),
            },
        ],
        last_heartbeat_epoch_s: None,
    }
}

fn write_atomic(path: &Path, document: &RegistryDocument) -> Result<(), String> {
    let parent = path.parent().ok_or("probe registry has no parent")?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let generation = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("probe registry file name is invalid")?;
    let temporary = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        generation
    ));
    let bytes = serde_json::to_vec_pretty(document).map_err(|error| error.to_string())?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|error| error.to_string())?;
    file.write_all(&bytes).map_err(|error| error.to_string())?;
    file.write_all(b"\n").map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::rename(&temporary, path).map_err(|error| error.to_string())?;
    enforce_private_mode(path)?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn enforce_private_mode(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn input(probe_id: &str, host: &str, mgmt_ip: &str) -> ProbeInput {
        ProbeInput {
            probe_id: probe_id.into(),
            probe_type: "virtual".into(),
            name: "Lab probe".into(),
            host: host.into(),
            mgmt_ip: mgmt_ip.into(),
            site: "lab".into(),
            interfaces: vec![RegisteredInterface {
                interface: "eth0".into(),
                role: "N2".into(),
                bpf_filter: "sctp".into(),
            }],
        }
    }

    /// P15 (ordre #10 7325548285) — une sonde qui empêcherait le prochain
    /// démarrage est refusée, avec ou sans configuration, et rien n'est écrit.
    #[test]
    fn a_probe_that_would_prevent_the_next_start_is_refused_p15() {
        let declared = BTreeSet::from(["probe-a".to_string()]);
        let configured = live_probe::ProbeIdentity::configured(
            Some(("probe-a".into(), true)),
            declared,
            BTreeMap::new(),
        );
        for (label, identity) in [
            ("configured", configured),
            ("default", live_probe::ProbeIdentity::default()),
        ] {
            let name = format!("oiran-p15-{}-{label}", std::process::id());
            let root = std::env::temp_dir().join(name);
            let path = root.join("probes.json");
            let local_id = identity.local_id().to_string();
            let registry = ProbeRegistry::load_for_probe(path.clone(), &identity).unwrap();
            let before = fs::read(&path).unwrap();
            let legacy = live_probe::LEGACY_LOCAL_PROBE_ID;
            let mut refused = vec![input("probe-b", "localhost", "127.0.0.1")];
            // L'ancien identifiant local, porté par une autre sonde.
            if local_id != legacy {
                refused.push(input(legacy, "probe-host", "::2"));
            }
            for probe in refused {
                let outcome = registry.create(probe).map_err(|error| format!("{error:?}"));
                assert_eq!(outcome.err().as_deref(), Some("LocalIdMismatch"), "{label}");
            }
            assert_eq!(fs::read(&path).unwrap(), before, "{label}");
            assert_eq!(registry.list().len(), 1, "{label}");
            // Les deux conditions ensemble seulement ; le démarrage suivant passe.
            for (id, host, ip) in [
                ("probe-c", "localhost", "::2"),
                ("probe-d", "probe-host", "127.0.0.1"),
            ] {
                assert!(registry.create(input(id, host, ip)).is_ok(), "{label} {id}");
            }
            // Déjà là : un double reste un double.
            let duplicate = registry.create(input(&local_id, "localhost", "127.0.0.1"));
            assert_eq!(duplicate, Err(CreateError::Duplicate), "{label}");
            let next_start = ProbeRegistry::check_configured_local_id(&path, &local_id);
            assert_eq!(next_start, Ok(()), "{label}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}
