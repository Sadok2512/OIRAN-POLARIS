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

/// 2.67.70-a (C0, cœur #16 7894435280, 7894482963) — rôle d'une sonde sur
/// son site : deux nodes fixes (`CONTROL`, `SESSION`), les autres
/// `ADDITIONAL`. Une même sonde peut tenir les deux rôles fixes (mode
/// combiné) ; `ADDITIONAL` ne se combine pas.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum NodeRole {
    Control,
    Session,
    Additional,
}

impl NodeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Control => "CONTROL",
            Self::Session => "SESSION",
            Self::Additional => "ADDITIONAL",
        }
    }

    /// Rôles d'interface admis par ce rôle de sonde (r206). `SBI` générique
    /// (un pont qui porte tous les NF) reste au `CONTROL` tant que le vTAP par
    /// conteneur (C1) n'existe pas (r208) ; `S1` générique en `ADDITIONAL`.
    pub fn admits(self, interface_role: &str) -> bool {
        match self {
            // 2.67.70-f (DEV #16 7898950255) — table de r209 : S6a au
            // CONTROL, S5-C et Sxab à la SESSION.
            Self::Control => matches!(interface_role, "N2" | "SBI-AMF" | "SBI-AUSF" | "SBI-UDM" | "S1-MME" | "S6a" | "SBI"),
            Self::Session => matches!(interface_role, "N4" | "SBI-SMF" | "SBI-PCF" | "S11" | "S5-C" | "Sxab"),
            // 2.67.70-j (cœur #16 7942131382, r253) — IMS (SIP + RTP sur le
            // pont N6) à l'ADDITIONAL seulement.
            Self::Additional => matches!(interface_role, "N3" | "N6" | "N9" | "S1-U" | "S5-U" | "S1" | "IMS"),
        }
    }
}

/// Rôles d'interface du registre.
pub const INTERFACE_ROLES: &[&str] = &[
    "N2", "N3", "N4", "N6", "N9", "S1", "S1-MME", "S1-U", "S11", "S5-C", "S5-U", "S6a", "Sxab", "SBI", "SBI-AMF",
    "SBI-AUSF", "SBI-UDM", "SBI-SMF", "SBI-PCF", "IMS",
];

/// Refus d'un rôle de sonde, avec sa raison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoleError {
    /// Rôle absent à la création ou après un PATCH d'une sonde distante
    /// (r209 : facultatif à la lecture seulement).
    Required,
    /// Combinaison refusée (vide, double, `ADDITIONAL` avec un autre).
    InvalidCombination,
    /// Interface hors du rôle de sa sonde (422).
    OutsideRole { interface: String, role: String },
    /// Le site a déjà ce rôle fixe (409).
    AlreadyHeld { node_role: NodeRole, site: String, holder: String },
}

impl RoleError {
    pub fn reason(&self) -> String {
        match self {
            Self::Required => {
                "node_role is required: [CONTROL], [SESSION], [CONTROL, SESSION] or [ADDITIONAL]".into()
            }
            Self::InvalidCombination => {
                "node_role must be [CONTROL], [SESSION], [CONTROL, SESSION] or [ADDITIONAL]".into()
            }
            Self::OutsideRole { interface, role } => {
                format!("interface {interface} with role {role} is not admitted by the node_role of this probe")
            }
            Self::AlreadyHeld { node_role, site, holder } => {
                format!("site {site} already has its {} node: {holder}", node_role.as_str())
            }
        }
    }
}

/// Rôles normalisés (triés) ; `None` si la combinaison est refusée.
pub fn normalized_node_role(roles: &[NodeRole]) -> Option<Vec<NodeRole>> {
    let mut sorted = roles.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != roles.len() || sorted.is_empty() {
        return None;
    }
    match sorted.as_slice() {
        [NodeRole::Control] | [NodeRole::Session] | [NodeRole::Additional] => Some(sorted),
        [NodeRole::Control, NodeRole::Session] => Some(sorted),
        _ => None,
    }
}

/// Interfaces d'une sonde admises par son rôle (union en mode combiné).
pub fn check_interfaces_for_role(roles: &[NodeRole], interfaces: &[RegisteredInterface]) -> Result<(), RoleError> {
    for interface in interfaces {
        if !roles.iter().any(|role| role.admits(&interface.role)) {
            return Err(RoleError::OutsideRole {
                interface: interface.interface.clone(),
                role: interface.role.clone(),
            });
        }
    }
    Ok(())
}

/// Un seul `CONTROL` et un seul `SESSION` par site : `probe` contre les
/// autres sondes de `probes`.
fn check_unique_fixed_roles(probes: &[ProbeRecord], probe: &ProbeRecord) -> Result<(), RoleError> {
    let Some(roles) = probe.node_role.as_ref() else {
        return Ok(());
    };
    for fixed in [NodeRole::Control, NodeRole::Session] {
        if !roles.contains(&fixed) {
            continue;
        }
        let holder = probes.iter().find(|other| {
            other.probe_id != probe.probe_id
                && other.site == probe.site
                && other.node_role.as_ref().is_some_and(|roles| roles.contains(&fixed))
        });
        if let Some(holder) = holder {
            return Err(RoleError::AlreadyHeld {
                node_role: fixed,
                site: probe.site.clone(),
                holder: holder.probe_id.clone(),
            });
        }
    }
    Ok(())
}

fn control_probes_of(probes: &[ProbeRecord], local_id: &str) -> BTreeSet<String> {
    let control = probes.iter().filter(|probe| probe.holds(NodeRole::Control) || local_control_until_split(probes, probe, local_id));
    control.map(|probe| probe.probe_id.clone()).collect()
}

/// 2.67.70-a (C0, DEV #16 7895035470) — la sonde locale sans rôle porte N2
/// et le SBI du lab jusqu'au découpage (r209) : son worker garde les clés
/// tant qu'elle porte N2 et qu'aucune sonde de son site ne tient `CONTROL`.
pub fn local_control_until_split(probes: &[ProbeRecord], probe: &ProbeRecord, local_id: &str) -> bool {
    probe.probe_id == local_id
        && probe.node_role.is_none()
        && probe.interfaces.iter().any(|interface| interface.role == "N2")
        && !probes.iter().any(|other| other.site == probe.site && other.holds(NodeRole::Control))
}

/// Le rôle de `probe` : combinaison, interfaces, unicité sur son site.
pub fn check_node_role(probes: &[ProbeRecord], probe: &ProbeRecord) -> Result<(), RoleError> {
    let Some(roles) = probe.node_role.as_ref() else {
        return Ok(());
    };
    if normalized_node_role(roles).as_deref() != Some(roles.as_slice()) {
        return Err(RoleError::InvalidCombination);
    }
    check_interfaces_for_role(roles, &probe.interfaces)?;
    check_unique_fixed_roles(probes, probe)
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
    /// 2.67.70-a (C0) — obligatoire à la création (r209) ; `Option` pour
    /// répondre 422 `NODE_ROLE_REQUIRED` plutôt qu'une erreur de schéma.
    #[serde(default)]
    pub node_role: Option<Vec<NodeRole>>,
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
    /// 2.67.70-a (C0) — rôles normalisés ; absent dans les registres d'avant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_role: Option<Vec<NodeRole>>,
}

impl ProbeRecord {
    /// La sonde tient le rôle `role` (déclaré).
    pub fn holds(&self, role: NodeRole) -> bool {
        self.node_role.as_ref().is_some_and(|roles| roles.contains(&role))
    }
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
            node_role: value.node_role.map(|roles| normalized_node_role(&roles).unwrap_or(roles)),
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
/// les interfaces et, depuis 2.67.70-a (C0), le rôle (tout autre champ est
/// refusé ; au moins l'un des deux).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfacesPatch {
    #[serde(default)]
    pub interfaces: Option<Vec<RegisteredInterface>>,
    /// 2.67.70-h (DEV #16 7903672023) — absent : rôle inchangé ; `null` :
    /// rôle effacé (sonde locale seulement, retour d'un découpage) ; liste :
    /// rôle posé.
    #[serde(default, deserialize_with = "present_or_null")]
    pub node_role: Option<Option<Vec<NodeRole>>>,
    /// 2.67.70-a (C0, cœur #16 7896008997) — changement de site : l'unicité
    /// des rôles fixes est jugée sur le site cible.
    #[serde(default)]
    pub site: Option<String>,
}

/// Un champ présent, `null` compris : `Some(None)` pour `null`.
fn present_or_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// 2.67.69 — refus de `ProbeRegistry::update_interfaces`.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    NotFound,
    Local,
    Invalid,
    Role(RoleError),
    Storage,
}

/// 2.67.61 — refus de `ProbeRegistry::remove`.
#[derive(Debug, PartialEq, Eq)]
pub enum RemoveError {
    NotFound,
    Local,
    Storage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateError {
    Duplicate,
    Invalid,
    /// 2.67.70-a (C0) — rôle refusé (409 si déjà tenu, 422 sinon).
    Role(RoleError),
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

    /// 2.67.70-a (C0) — sondes `CONTROL` d'un registre sur disque, lues avant
    /// le démarrage des workers ; aucun registre : aucune.
    pub fn control_probes_in(path: &Path, local_id: &str) -> Result<BTreeSet<String>, String> {
        let probes = if path.exists() {
            let bytes = fs::read(path).map_err(|error| error.to_string())?;
            let document: RegistryDocument = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
            validate_document(&document)?;
            document.probes
        } else {
            // Le registre naîtra avec la sonde locale (`load_for_probe`).
            vec![initial_local_probe(local_id)]
        };
        Ok(control_probes_of(&probes, local_id))
    }

    /// Fichier du registre.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 2.67.70-a (C0) — sondes `CONTROL` du registre.
    pub fn control_probes(&self) -> BTreeSet<String> {
        control_probes_of(&self.list(), &self.local_id)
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
    pub fn update_interfaces(&self, probe_id: &str, patch: InterfacesPatch) -> Result<ProbeRecord, UpdateError> {
        // 2.67.70-f (DEV #16 7898950255, r217) — la sonde locale reçoit son
        // rôle et ses interfaces de registre par PATCH, mêmes règles ; son
        // site ne change pas.
        if probe_id == self.local_id && patch.site.is_some() {
            return Err(UpdateError::Local);
        }
        if patch.interfaces.is_none() && patch.node_role.is_none() && patch.site.is_none() {
            return Err(UpdateError::Invalid);
        }
        let mut document = self.document.write().map_err(|_| UpdateError::Storage)?;
        let Some(position) = document.probes.iter().position(|probe| probe.probe_id == probe_id) else {
            return Err(UpdateError::NotFound);
        };
        let mut next = document.clone();
        let record = &mut next.probes[position];
        if let Some(interfaces) = patch.interfaces {
            record.interfaces = interfaces;
        }
        let cleared = match patch.node_role {
            Some(Some(roles)) => {
                record.node_role = Some(normalized_node_role(&roles).unwrap_or(roles));
                false
            }
            // 2.67.70-h — `null` efface le rôle de la sonde locale seulement.
            Some(None) if probe_id == self.local_id => {
                record.node_role = None;
                true
            }
            Some(None) => return Err(UpdateError::Role(RoleError::Required)),
            None => false,
        };
        if let Some(site) = patch.site {
            record.site = site;
        }
        validate_input(&ProbeInput {
            probe_id: record.probe_id.clone(),
            probe_type: record.probe_type.clone(),
            name: record.name.clone(),
            host: record.host.clone(),
            mgmt_ip: record.mgmt_ip.clone(),
            site: record.site.clone(),
            interfaces: record.interfaces.clone(),
            node_role: None,
        })
        .map_err(|_| UpdateError::Invalid)?;
        let record = record.clone();
        if record.node_role.is_none() && !cleared {
            return Err(UpdateError::Role(RoleError::Required));
        }
        check_node_role(&next.probes, &record).map_err(UpdateError::Role)?;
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
        if record.node_role.is_none() {
            return Err(CreateError::Role(RoleError::Required));
        }
        check_node_role(&document.probes, &record).map_err(CreateError::Role)?;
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
        // 2.67.70-a (C0) — rôles d'interface par NF et par plan (r206).
        if !INTERFACE_ROLES.contains(&interface.role.as_str()) {
            return Err("interface role is invalid".into());
        }
        if interface.bpf_filter.trim().is_empty()
            || interface.bpf_filter.len() > 512
            || contains_forbidden_control(&interface.bpf_filter)
        {
            return Err("bpf_filter is invalid".into());
        }
        // 2.67.70-i (DEV #16 7905435590) — un même pont sous deux rôles
        // distincts (S11 et S5-C sur br-oiran-s11) ; le même rôle deux fois
        // sur un pont reste refusé.
        if !unique_interfaces.insert((interface.interface.as_str(), interface.role.as_str())) {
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
            node_role: None,
        })?;
        if !unique.insert(probe.probe_id.as_str()) {
            return Err("duplicate probe id in registry".into());
        }
        check_node_role(&document.probes, probe).map_err(|error| error.reason())?;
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

/// 2.67.70-k (cœur #16 r264, lot A) — ESP (IPv4 et IPv6) et IKE (UDP 500 et
/// 4500), ajoutés au filtre par défaut. Le compte se lit dans le `ipsec` de
/// `decode_reports` ; rien n'est déchiffré.
pub const IPSEC_FILTER_SUFFIX: &str = " or ip proto 50 or ip6 proto 50 or udp port 500 or udp port 4500";
/// 2.67.70-k — filtre par défaut de N2, d'un registre neuf seulement.
pub const DEFAULT_N2_FILTER: &str = "(sctp and port 38412) or ip proto 50 or ip6 proto 50 or udp port 500 or udp port 4500";
/// 2.67.70-k — filtre par défaut de N3, d'un registre neuf seulement.
pub const DEFAULT_N3_FILTER: &str = "(udp port 2152) or ip proto 50 or ip6 proto 50 or udp port 500 or udp port 4500";

/// Sonde locale d'un registre NEUF (fichier absent). Un registre en service
/// n'est jamais réécrit par ce défaut.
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
                bpf_filter: DEFAULT_N2_FILTER.into(),
            },
            RegisteredInterface {
                interface: "br-oiran-n3".into(),
                role: "N3".into(),
                bpf_filter: DEFAULT_N3_FILTER.into(),
            },
            RegisteredInterface {
                interface: "br-oiran-n4".into(),
                role: "N4".into(),
                bpf_filter: "udp port 8805".into(),
            },
        ],
        last_heartbeat_epoch_s: None,
        node_role: None,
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
            // 2.67.70-a (C0) — rôle obligatoire à la création : une sonde
            // additionnelle N3, que l'unicité par site ne limite pas.
            interfaces: vec![RegisteredInterface {
                interface: "eth0".into(),
                role: "N3".into(),
                bpf_filter: "udp port 2152".into(),
            }],
            node_role: Some(vec![NodeRole::Additional]),
        }
    }

    /// 2.67.70-k (cœur #16 r264, lot A) — un registre NEUF donne à N2 et N3
    /// de la sonde locale un filtre qui laisse passer ESP et IKE. Un
    /// registre en service se recharge avec ses filtres, inchangés.
    #[test]
    fn a_new_registry_lets_ipsec_through_n2_and_n3_an_old_one_keeps_its_filters_k() {
        let identity = live_probe::ProbeIdentity::default();
        let root = std::env::temp_dir().join(format!("oiran-k-filters-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let filter = |registry: &ProbeRegistry, role: &str| {
            let local = registry.get(identity.local_id()).unwrap();
            local.interfaces.iter().find(|interface| interface.role == role).unwrap().bpf_filter.clone()
        };
        let fresh = ProbeRegistry::load_for_probe(root.join("new.json"), &identity).unwrap();
        assert_eq!(filter(&fresh, "N2"), DEFAULT_N2_FILTER);
        assert_eq!(filter(&fresh, "N3"), DEFAULT_N3_FILTER);
        assert_eq!(filter(&fresh, "N4"), "udp port 8805", "N4 unchanged");
        for default in [DEFAULT_N2_FILTER, DEFAULT_N3_FILTER] {
            assert!(default.ends_with(IPSEC_FILTER_SUFFIX), "{default}");
        }
        // Registre en service : filtres d'avant k, relus tels quels.
        let mut old = initial_local_probe(identity.local_id());
        old.interfaces[0].bpf_filter = "sctp and port 38412".into();
        old.interfaces[1].bpf_filter = "udp port 2152".into();
        let path = root.join("old.json");
        write_atomic(&path, &RegistryDocument { schema_version: REGISTRY_SCHEMA_VERSION.into(), probes: vec![old] }).unwrap();
        let before = fs::read(&path).unwrap();
        let reloaded = ProbeRegistry::load_for_probe(path.clone(), &identity).unwrap();
        assert_eq!(filter(&reloaded, "N2"), "sctp and port 38412");
        assert_eq!(filter(&reloaded, "N3"), "udp port 2152");
        assert_eq!(fs::read(&path).unwrap(), before, "a registry in service is not rewritten");
        fs::remove_dir_all(root).unwrap();
    }

    /// 2.67.70-a (C0, r209) — un registre d'avant C0 se recharge : ses sondes
    /// restent sans rôle. Un PATCH d'une sonde distante doit lui en donner un
    /// (422 `Required` sinon), et rien n'est écrit sur un refus.
    #[test]
    fn a_registry_without_roles_reloads_and_a_patch_must_give_one_c0() {
        let identity = live_probe::ProbeIdentity::default();
        let root = std::env::temp_dir().join(format!("oiran-c0-legacy-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("probes.json");
        let mut legacy = serde_json::to_value(RegistryDocument {
            schema_version: REGISTRY_SCHEMA_VERSION.into(),
            probes: vec![initial_local_probe(identity.local_id()), ProbeRecord::from(input("probe-old", "probe-host", "::2"))],
        })
        .unwrap();
        // Un registre d'avant C0 : aucun champ `node_role`.
        for probe in legacy["probes"].as_array_mut().unwrap() {
            probe.as_object_mut().unwrap().remove("node_role");
        }
        assert!(!legacy.to_string().contains("node_role"));
        fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let registry = ProbeRegistry::load_for_probe(path.clone(), &identity).unwrap();
        assert!(registry.list().iter().all(|probe| probe.node_role.is_none()));
        assert_eq!(ProbeRegistry::control_probes_in(&path, identity.local_id()).unwrap(), BTreeSet::from([identity.local_id().to_string()]));
        let before = fs::read(&path).unwrap();
        let interfaces = input("probe-old", "probe-host", "::2").interfaces;
        let only_interfaces = InterfacesPatch { interfaces: Some(interfaces.clone()), node_role: None, site: None };
        let remote_null = InterfacesPatch { interfaces: None, node_role: Some(None), site: None };
        assert_eq!(registry.update_interfaces("probe-old", remote_null), Err(UpdateError::Role(RoleError::Required)), "null on a remote probe");
        assert_eq!(registry.update_interfaces("probe-old", only_interfaces), Err(UpdateError::Role(RoleError::Required)));
        assert_eq!(fs::read(&path).unwrap(), before);
        let with_role = InterfacesPatch { interfaces: None, node_role: Some(Some(vec![NodeRole::Additional])), site: None };
        let patched = registry.update_interfaces("probe-old", with_role).unwrap();
        assert_eq!(patched.node_role, Some(vec![NodeRole::Additional]));
        assert_eq!(ProbeRegistry::control_probes_in(&path, identity.local_id()).unwrap(), BTreeSet::from([identity.local_id().to_string()]));
        fs::remove_dir_all(root).unwrap();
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
