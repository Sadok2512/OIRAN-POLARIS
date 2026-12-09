//! 2.20.0 — chargeur de `polaris.toml` (multi-sonde PRO 400G).
//!
//! Design : `OIRAN/docs/architecture/PHASE1-2.md` §3.3. Ce module
//! **ne change rien au comportement runtime 2.19.x** :
//!
//! * Si aucun fichier `polaris.toml` n'est présent (env
//!   `POLARIS_CONFIG` non défini ET fichier par défaut absent),
//!   `resolve_default_path()` renvoie `None` et l'application utilise les
//!   constantes historiques (bridges `br-oiran-*`, IPs lab,
//!   `CONTINUOUS_CAPTURE_ID`, …).
//!
//! * Si un `polaris.toml` est trouvé, il est parsé et exposé via
//!   `AppState` (câblage effectif dans les lots 2.20.1+ ; en 2.20.0
//!   on expose uniquement le parseur et les tests). La présence du
//!   fichier ne doit pas CHANGER les sessions/ids/callflows d'un
//!   dataset existant — c'est l'invariant iso-comportement.
//!
//! Format attendu :
//! ```toml
//! [[probes]]
//! id       = "lab-vprobe"
//! local    = true
//! engine   = "pcap_rotating"          # ou live_pcap|af_xdp|dpdk
//! probe_type = "vprobe"               # ou "phy"
//! rotation_dir = "/var/lib/oiran/rotation"   # pcap_rotating only
//! interfaces = [
//!   { label = "N2",  device = "br-oiran-n2",  filter = "sctp and port 38412", decoder = "ngap" },
//!   { label = "SBI", device = "br-oiran-sbi", filter = "tcp port 7777",       decoder = "sbi"  },
//! ]
//!
//! [endpoints]
//! "192.0.2.10"  = { nf = "SMF", plmn = "00101" }
//! "198.51.100.20" = { nf = "AMF", plmn = "00101" }
//! ```
//!
//! Vie privée : le fichier NE contient JAMAIS d'identité (pas de
//! IMSI/SUPI/IMEI/…). Il décrit la topologie de capture et le
//! mapping endpoint → NF, rien d'autre. Un endpoint dupliqué ou un
//! probe_id dupliqué déclenche une erreur de parsing (pas de fusion
//! silencieuse).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Chemin par défaut recherché si `POLARIS_CONFIG` n'est pas défini.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/polaris.toml";

/// Var env qui, si présente, surclasse `DEFAULT_CONFIG_PATH`. Priorité :
/// env > chemin par défaut > `None` (iso-comportement 2.19.x).
pub const CONFIG_ENV_VAR: &str = "POLARIS_CONFIG";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolarisConfig {
    #[serde(default)]
    pub probes: Vec<ProbeConfig>,
    #[serde(default)]
    pub endpoints: BTreeMap<String, EndpointConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeConfig {
    pub id: String,
    pub engine: String,
    #[serde(default)]
    pub local: bool,
    #[serde(default)]
    pub stamp_events: bool,
    /// P20 (ordre #10 7326042179 §3) — sonde locale seulement, et seulement si
    /// aucune sonde vTAP n'est déclarée : le worker local garde la lecture vTAP
    /// d'une installation sans `polaris.toml` (`OIRAN_VTAP_OUT_DIRS`, sinon
    /// `/var/lib/oiran/vtap`, toute sonde de manifeste). Absente : un fichier
    /// sans sonde vTAP arrête cette lecture.
    #[serde(default)]
    pub inherit_vtap: bool,
    #[serde(default)]
    pub legacy_event_probe_ids: Vec<String>,
    #[serde(default)]
    pub probe_type: Option<String>,
    #[serde(default)]
    pub rotation_dir: Option<PathBuf>,
    /// 2.21.0 — `engine = "vtap"` uniquement : répertoire où l'agent
    /// `polaris-vtap` dépose `vtap_SBI_*.pcap` + `.vtap.json`.
    #[serde(default)]
    pub out_dir: Option<PathBuf>,
    /// M3d-2a (ordre #10 7310486995) — racine source de l'import continu de
    /// CETTE sonde (collecteur). Optionnelle : sans elle, la sonde locale garde
    /// la source actuelle (`OIRAN_CONTINUOUS_IMPORT_SOURCE`). Interdite sur une
    /// sonde vTAP, dont la source est `out_dir`. Absolue, présente sur disque,
    /// et disjointe des autres racines (`validate_source_roots`).
    #[serde(default)]
    pub source_root: Option<PathBuf>,
    /// X4c-1 (ordre #10 7319794147) — sonde de contrôle (N2, N4) à laquelle
    /// cette sonde N3 en ligne est appariée. Déclaré, jamais déduit : deux
    /// réseaux réemploient les mêmes TEID (`validate_control_probes`).
    #[serde(default)]
    pub control_probe: Option<String>,
    /// X5-d3b2b (ordre #13 7337502207) — démarre l'écrivain en ligne de cette
    /// sonde N3. Absent ou faux : rien ne démarre (inactif par défaut).
    #[serde(default)]
    pub inline_writer: bool,
    /// X5-d3b2b (E3) — octets de pcapng de l'écrivain, à vie ; requis avec
    /// `inline_writer`, sans valeur par défaut.
    #[serde(default)]
    pub inline_pcap_bytes: Option<u64>,
    #[serde(default)]
    pub interfaces: Vec<ProbeInterfaceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeInterfaceConfig {
    pub label: String,
    pub device: String,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub decoder: Option<String>,
    /// 2.20.0 — champs destinés à 2.20.1 (hardware).
    #[serde(default)]
    pub physical_link: Option<String>,
    #[serde(default)]
    pub timestamp_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointConfig {
    pub nf: String,
    #[serde(default)]
    pub plmn: Option<String>,
}

#[derive(Debug)]
pub enum PolarisConfigError {
    Io(std::io::Error, PathBuf),
    Parse(toml::de::Error, PathBuf),
    DuplicateProbeId(String),
    InvalidProbeIdentity(&'static str),
    UnknownEngine { probe_id: String, engine: String },
    /// 2.21.0 — `probe_type` déclaré incohérent avec le moteur (ex.
    /// `engine = "vtap"` + `probe_type = "phy"`) : refus, pas de
    /// correction silencieuse.
    ProbeTypeMismatch { probe_id: String, declared: String, expected: String },
    /// 2.21.0 — champ requis par le moteur absent (`out_dir` pour vtap).
    MissingField { probe_id: String, field: &'static str },
}

impl std::fmt::Display for PolarisConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e, p) => write!(f, "polaris.toml io error at {}: {e}", p.display()),
            Self::Parse(e, p) => write!(f, "polaris.toml parse error at {}: {e}", p.display()),
            Self::InvalidProbeIdentity(reason) => write!(f, "polaris.toml: {reason}"),
            Self::DuplicateProbeId(id) => {
                write!(f, "polaris.toml: duplicate probe id `{id}`")
            }
            Self::UnknownEngine { probe_id, engine } => write!(
                f,
                "polaris.toml: probe `{probe_id}` has unknown engine `{engine}` \
                 (must be pcap_rotating|live_pcap|af_xdp|dpdk|vtap)"
            ),
            Self::ProbeTypeMismatch { probe_id, declared, expected } => write!(
                f,
                "polaris.toml: probe `{probe_id}` declares probe_type `{declared}` \
                 but its engine implies `{expected}`"
            ),
            Self::MissingField { probe_id, field } => {
                write!(f, "polaris.toml: probe `{probe_id}` requires `{field}`")
            }
        }
    }
}

impl std::error::Error for PolarisConfigError {}

impl PolarisConfig {
    /// Résout le chemin de config selon la convention env > default.
    /// Renvoie `None` si aucun n'est utilisable — chemin iso-comportement.
    pub fn resolve_path(env_value: Option<&str>) -> Option<PathBuf> {
        if let Some(path) = env_value {
            if !path.is_empty() {
                // 2.21.0 (revue) : une variable explicite pointant vers un
                // fichier absent n'est PLUS remplacée en silence par
                // /etc/polaris.toml — le chemin est rendu tel quel et
                // `load_from_file` échoue en `Io` (garde visible).
                return Some(PathBuf::from(path));
            }
        }
        let default = PathBuf::from(DEFAULT_CONFIG_PATH);
        if default.exists() {
            Some(default)
        } else {
            None
        }
    }

    /// Lit la var env `POLARIS_CONFIG` puis le chemin par défaut.
    /// Aucun fichier → `Ok(None)` (iso-comportement 2.19.x).
    pub fn resolve_default_path() -> Option<PathBuf> {
        let env_value = std::env::var(CONFIG_ENV_VAR).ok();
        Self::resolve_path(env_value.as_deref())
    }

    /// Charge depuis un fichier précis + validation. Renvoie
    /// `PolarisConfigError` sur IO / parsing / duplicate / engine
    /// inconnu.
    pub fn load_from_file(path: &Path) -> Result<Self, PolarisConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| PolarisConfigError::Io(e, path.to_owned()))?;
        Self::load_from_str(&text, path)
    }

    /// Charge + valide depuis une &str (utile pour les tests).
    pub fn load_from_str(text: &str, path: &Path) -> Result<Self, PolarisConfigError> {
        let config: Self = toml::from_str(text)
            .map_err(|e| PolarisConfigError::Parse(e, path.to_owned()))?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn probe_identity(&self) -> live_probe::ProbeIdentity {
        let local = self.probes.iter().find(|probe| probe.local)
            .map(|probe| (probe.id.clone(), probe.stamp_events));
        let declared = self.probes.iter().map(|probe| probe.id.clone()).collect();
        let vtap = self.probes.iter().filter(|probe| {
            live_probe::capture_source::CaptureSourceKind::parse(&probe.engine)
                == Some(live_probe::capture_source::CaptureSourceKind::Vtap)
        }).filter_map(|probe| probe.out_dir.clone().map(|dir| (probe.id.clone(), dir))).collect();
        // M3d-2a — racines source par sonde, canonisées (validées au chargement).
        let sources = self
            .probes
            .iter()
            .filter_map(|probe| {
                probe
                    .source_root
                    .as_deref()
                    .map(|root| (probe.id.clone(), comparable_root(root)))
            })
            .collect();
        let inherit_vtap = self.probes.iter().any(|probe| probe.inherit_vtap);
        let control = self
            .probes
            .iter()
            .filter_map(|probe| Some((probe.id.clone(), probe.control_probe.clone()?)))
            .collect();
        // X5-d3b2b — écrivains en ligne déclarés, validés au chargement.
        let inline_writers = self
            .probes
            .iter()
            .filter(|probe| probe.inline_writer)
            .filter_map(|probe| {
                let interface = probe.interfaces.first()?;
                let decl = live_probe::n3_writer::InlineWriterDecl {
                    device: interface.device.clone(),
                    interface: interface.label.clone(),
                    pcap_bytes: probe.inline_pcap_bytes?,
                };
                Some((probe.id.clone(), decl))
            })
            .collect();
        live_probe::ProbeIdentity::configured(local, declared, vtap)
            .with_source_roots(sources)
            .with_inherited_vtap(inherit_vtap)
            .with_control_probes(control)
            .with_inline_writers(inline_writers)
    }

    /// M3d-2c-i (compléments CLAUDE1 7310621449, cœur 7310796073 §4) — règles
    /// face à la source du collecteur local (`OIRAN_CONTINUOUS_IMPORT_SOURCE`) :
    /// la `source_root` d'une autre sonde ne la recoupe pas (deux workers
    /// liraient les mêmes segments) ; la sonde locale qui déclare aussi une
    /// `source_root` désigne ce MÊME répertoire, sinon refus au démarrage.
    pub(crate) fn check_continuous_import_source(
        &self,
        source: &Path,
    ) -> Result<(), PolarisConfigError> {
        let source = comparable_root(source);
        for probe in &self.probes {
            let Some(root) = probe.source_root.as_deref() else {
                continue;
            };
            let root = comparable_root(root);
            if probe.local {
                if root != source {
                    return Err(PolarisConfigError::InvalidProbeIdentity(
                        "local source_root differs from the continuous import source",
                    ));
                }
            } else if roots_overlap(&root, &source) {
                return Err(PolarisConfigError::InvalidProbeIdentity(
                    "source_root overlaps the continuous import source",
                ));
            }
        }
        Ok(())
    }

    /// M3d-2a (R5, 7310247541) — aucune racine source dans la racine de capture
    /// de l'Analyzer, ni autour d'elle : les bases `root/continuous-*` y vivent,
    /// un worker lirait la base d'un autre.
    pub(crate) fn check_source_roots_outside(
        &self,
        capture_root: &Path,
    ) -> Result<(), PolarisConfigError> {
        let capture_root = comparable_root(capture_root);
        let overlaps = self
            .probes
            .iter()
            .filter_map(|probe| probe.source_root.as_deref())
            .any(|root| roots_overlap(&comparable_root(root), &capture_root));
        if overlaps {
            return Err(PolarisConfigError::InvalidProbeIdentity(
                "source_root overlaps the capture root",
            ));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), PolarisConfigError> {
        if self.probes.iter().filter(|probe| probe.local).count() > 1 {
            return Err(PolarisConfigError::InvalidProbeIdentity("multiple local probes"));
        }
        let declared: BTreeSet<_> = self.probes.iter().map(|probe| probe.id.as_str()).collect();
        let mut aliases = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for probe in &self.probes {
            if !live_probe::valid_probe_id(&probe.id) {
                return Err(PolarisConfigError::InvalidProbeIdentity("invalid probe id"));
            }
            if !probe.local && (probe.stamp_events || !probe.legacy_event_probe_ids.is_empty()) {
                return Err(PolarisConfigError::InvalidProbeIdentity("local stamp options on a nonlocal probe"));
            }
            for id in &probe.legacy_event_probe_ids {
                if !live_probe::valid_probe_id(id) || declared.contains(id.as_str()) || !aliases.insert(id) {
                    return Err(PolarisConfigError::InvalidProbeIdentity("invalid or conflicting legacy probe id"));
                }
            }
            if !seen.insert(probe.id.clone()) {
                return Err(PolarisConfigError::DuplicateProbeId(probe.id.clone()));
            }
            let Some(kind) = live_probe::capture_source::CaptureSourceKind::parse(&probe.engine)
            else {
                return Err(PolarisConfigError::UnknownEngine {
                    probe_id: probe.id.clone(),
                    engine: probe.engine.clone(),
                });
            };
            if let Some(declared) = probe.probe_type.as_deref() {
                if declared != kind.probe_type() {
                    return Err(PolarisConfigError::ProbeTypeMismatch {
                        probe_id: probe.id.clone(),
                        declared: declared.to_string(),
                        expected: kind.probe_type().to_string(),
                    });
                }
            }
            if kind == live_probe::capture_source::CaptureSourceKind::Vtap && probe.out_dir.is_none() {
                return Err(PolarisConfigError::MissingField {
                    probe_id: probe.id.clone(),
                    field: "out_dir",
                });
            }
        }
        if !self.probes.iter().any(|probe| probe.local) {
            return Err(PolarisConfigError::InvalidProbeIdentity("missing local = true probe"));
        }
        // P20 — la clé n'a qu'un sens : garder la lecture vTAP du worker local.
        if self.probes.iter().any(|probe| probe.inherit_vtap) {
            let mut inheriting = self.probes.iter().filter(|probe| probe.inherit_vtap);
            if inheriting.any(|probe| !probe.local) {
                return Err(PolarisConfigError::InvalidProbeIdentity(
                    "inherit_vtap on a nonlocal probe",
                ));
            }
            let vtap = Some(live_probe::capture_source::CaptureSourceKind::Vtap);
            if self.probes.iter().any(|probe| {
                live_probe::capture_source::CaptureSourceKind::parse(&probe.engine) == vtap
            }) {
                return Err(PolarisConfigError::InvalidProbeIdentity(
                    "inherit_vtap with a declared vtap probe",
                ));
            }
        }
        // M3d-2h-ii (7311330570 §3) — plusieurs sondes vTAP : chacune a son
        // worker (refus M3a « more than one vtap probe » levé).
        validate_control_probes(&self.probes)?;
        validate_inline_writers(&self.probes)?;
        validate_source_roots(&self.probes)
    }

    /// X4c-1 — sonde de contrôle appariée à la sonde N3 `probe_id`.
    pub fn control_probe(&self, probe_id: &str) -> Option<&str> {
        self.probes
            .iter()
            .find(|probe| probe.id == probe_id)?
            .control_probe
            .as_deref()
    }

    /// Nombre de sondes configurées. 0 → iso-comportement.
    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    /// Lookup endpoint → NF. Utilisé en 2.20.1+ pour remplacer les
    /// hardcodes `192.0.2.10`/`198.51.100.20` dans `decoder-sbi`.
    pub fn nf_for_endpoint(&self, address: &str) -> Option<&EndpointConfig> {
        self.endpoints.get(address)
    }
}

/// X4c-1 (ordre #10 7319794147) — une sonde N3 en ligne est une sonde non
/// locale AF_XDP, ou AF_PACKET qui déclare `control_probe`. Elle nomme une
/// sonde de contrôle déclarée (pcap ou AF_PACKET), ni elle-même, ni appariée,
/// ni vouée au N3, et n'a que des interfaces N3. `control_probe` est refusé ailleurs.
fn validate_control_probes(probes: &[ProbeConfig]) -> Result<(), PolarisConfigError> {
    use live_probe::capture_source::CaptureSourceKind;
    let kind = |probe: &ProbeConfig| CaptureSourceKind::parse(&probe.engine);
    let refused = |reason| Err(PolarisConfigError::InvalidProbeIdentity(reason));
    for probe in probes {
        let Some(target) = probe.control_probe.as_deref() else {
            if !probe.local && kind(probe) == Some(CaptureSourceKind::AfXdp) {
                return Err(PolarisConfigError::MissingField {
                    probe_id: probe.id.clone(),
                    field: "control_probe",
                });
            }
            continue;
        };
        if probe.local
            || !matches!(
                kind(probe),
                Some(CaptureSourceKind::AfXdp | CaptureSourceKind::LiveInterface)
            )
        {
            return refused("control_probe outside an in-line N3 probe");
        }
        if probe.interfaces.is_empty() || probe.interfaces.iter().any(|item| item.label != "N3") {
            return refused("control_probe requires N3 interfaces only");
        }
        // Une sonde N3 n'est pas cible : appariée elle-même, ou qui déclare une
        // interface N3. Moteurs du plan de contrôle seulement.
        let control = probes.iter().find(|other| other.id == target);
        if !control.is_some_and(|other| {
            // C5 — elle verrait le même trafic deux fois.
            let captures_n3 = other.interfaces.iter().any(|item| item.label == "N3");
            other.control_probe.is_none()
                && !captures_n3
                && matches!(
                    kind(other),
                    Some(CaptureSourceKind::PcapRotating | CaptureSourceKind::LiveInterface)
                )
        }) {
            return refused("control_probe does not name a control probe");
        }
    }
    Ok(())
}

/// X5-d3b2b (ordre #13 7337502207) — `inline_writer` : une sonde N3 en ligne
/// AF_PACKET appariée (`control_probe`), non locale, à une seule interface
/// N3, horodatée par le noyau, avec son budget de pcapng. AF_XDP attend X4b.
fn validate_inline_writers(probes: &[ProbeConfig]) -> Result<(), PolarisConfigError> {
    use live_probe::capture_source::CaptureSourceKind;
    let refused = |reason| Err(PolarisConfigError::InvalidProbeIdentity(reason));
    for probe in probes.iter().filter(|probe| probe.inline_writer) {
        let kind = CaptureSourceKind::parse(&probe.engine);
        if kind != Some(CaptureSourceKind::LiveInterface) {
            return refused("inline_writer requires engine live_interface");
        }
        if probe.local || probe.control_probe.is_none() {
            return refused("inline_writer requires a paired, non-local N3 probe");
        }
        let [interface] = probe.interfaces.as_slice() else {
            return refused("inline_writer requires exactly one N3 interface");
        };
        if interface.label != "N3" {
            return refused("inline_writer requires exactly one N3 interface");
        }
        if interface.timestamp_source.as_deref() == Some("hw_ptp") {
            return refused("inline_writer refuses hw_ptp timestamps");
        }
        if !probe.inline_pcap_bytes.is_some_and(|bytes| bytes > 0) {
            return refused("inline_writer requires inline_pcap_bytes");
        }
    }
    // X5-d3b2c (CLAUDE1 7338617113) — un groupe `PACKET_FANOUT` par écrivain.
    let writers = probes.iter().filter(|probe| probe.inline_writer);
    let mut groups = std::collections::BTreeSet::new();
    for probe in writers {
        if !groups.insert(live_probe::n3_writer::inline_fanout_id(&probe.id)) {
            return refused("inline_writer fanout group collides with another probe");
        }
    }
    Ok(())
}

/// M3d-2a — chemin comparable : canonisé s'il existe, tel quel sinon.
fn comparable_root(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// M3d-2a — deux racines se recoupent si l'une contient l'autre (ou si elles
/// sont égales). Comparaison par composants, comme `Path::starts_with`.
fn roots_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// M3d-2a (ordre #10 7310486995, R5 et réserve 7310334973) — règles des
/// racines source par sonde. Sans aucune `source_root`, rien n'est vérifié :
/// les configurations existantes chargent comme avant. Une `source_root` est
/// absolue, présente sur disque, hors sonde vTAP, et ne recoupe ni une autre
/// `source_root` ni un `out_dir` ou une `rotation_dir` EXISTANTS. Un `out_dir`
/// ou une `rotation_dir` absents du disque ne sont pas comparés : leur contrôle
/// reste différé à l'ingestion, comme aujourd'hui.
fn validate_source_roots(probes: &[ProbeConfig]) -> Result<(), PolarisConfigError> {
    let mut sources = Vec::new();
    for probe in probes {
        let Some(root) = probe.source_root.as_deref() else {
            continue;
        };
        if live_probe::capture_source::CaptureSourceKind::parse(&probe.engine)
            == Some(live_probe::capture_source::CaptureSourceKind::Vtap)
        {
            return Err(PolarisConfigError::InvalidProbeIdentity(
                "source_root on a vtap probe",
            ));
        }
        if !root.is_absolute() {
            return Err(PolarisConfigError::InvalidProbeIdentity(
                "source_root must be absolute",
            ));
        }
        match root.canonicalize() {
            Ok(canonical) if canonical.is_dir() => sources.push(canonical),
            _ => {
                return Err(PolarisConfigError::InvalidProbeIdentity(
                    "source_root does not exist",
                ))
            }
        }
    }
    if sources.is_empty() {
        return Ok(());
    }
    let existing: Vec<PathBuf> = probes
        .iter()
        .flat_map(|probe| [probe.out_dir.as_deref(), probe.rotation_dir.as_deref()])
        .flatten()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    for (index, source) in sources.iter().enumerate() {
        if sources[index + 1..]
            .iter()
            .chain(&existing)
            .any(|other| roots_overlap(source, other))
        {
            return Err(PolarisConfigError::InvalidProbeIdentity(
                "overlapping probe roots",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(name: &str) -> PathBuf {
        PathBuf::from(format!("/tmp/polaris-config-test-{name}.toml"))
    }

    #[test]
    fn empty_config_requires_a_local_probe() {
        let text = "";
        assert!(matches!(
            PolarisConfig::load_from_str(text, &tmp_path("empty")),
            Err(PolarisConfigError::InvalidProbeIdentity("missing local = true probe"))
        ));
    }

    /// P20 — clé lue, transmise, et refusée là où elle n'a pas de sens.
    #[test]
    fn inherit_vtap_is_for_the_local_probe_without_any_vtap_probe_p20() {
        let load = |local: &str, other: &str| {
            let text = format!(
                "[[probes]]\nid = \"probe-a\"\nengine = \"pcap_rotating\"\nlocal = true\n{local}\n\
                 [[probes]]\nid = \"probe-b\"\n{other}\n"
            );
            PolarisConfig::load_from_str(&text, &tmp_path("p20"))
                .map(|config| config.probe_identity().inherits_vtap())
                .map_err(|error| error.to_string())
        };
        let plain = "engine = \"pcap_rotating\"";
        assert_eq!(load("", plain), Ok(false));
        assert_eq!(load("inherit_vtap = false", plain), Ok(false));
        assert_eq!(load("inherit_vtap = true", plain), Ok(true));
        let nonlocal = load("", "engine = \"pcap_rotating\"\ninherit_vtap = true");
        let refused = "polaris.toml: inherit_vtap on a nonlocal probe";
        assert_eq!(nonlocal, Err(refused.to_owned()));
        let vtap = "engine = \"vtap\"\nout_dir = \"/absent\"";
        assert_eq!(load("", vtap), Ok(false));
        let refused = "polaris.toml: inherit_vtap with a declared vtap probe";
        assert_eq!(load("inherit_vtap = true", vtap), Err(refused.to_owned()));
        // La sonde locale elle-même déclarée vTAP.
        let text = "[[probes]]\nid = \"probe-a\"\nengine = \"vtap\"\nout_dir = \"/absent\"\n\
                    local = true\ninherit_vtap = true\n";
        let own = PolarisConfig::load_from_str(text, &tmp_path("p20-own"));
        let own = own.map(|_| ()).map_err(|error| error.to_string());
        assert_eq!(own, Err(refused.to_owned()));
        assert!(load("inherit_vtap = \"yes\"", plain).is_err());
    }

    #[test]
    fn parse_single_probe_with_two_interfaces_and_endpoints() {
        let text = r#"
[[probes]]
id = "lab-vprobe"
local = true
engine = "pcap_rotating"
probe_type = "vprobe"
rotation_dir = "/var/lib/oiran/rotation"
interfaces = [
  { label = "N2",  device = "br-oiran-n2",  filter = "sctp and port 38412", decoder = "ngap" },
  { label = "SBI", device = "br-oiran-sbi", filter = "tcp port 7777",       decoder = "sbi"  },
]

[endpoints]
"192.0.2.10"  = { nf = "SMF", plmn = "00101" }
"198.51.100.20" = { nf = "AMF", plmn = "00101" }
"#;
        let config =
            PolarisConfig::load_from_str(text, &tmp_path("single")).expect("parses");
        assert_eq!(config.probe_count(), 1);
        let probe = &config.probes[0];
        assert_eq!(probe.id, "lab-vprobe");
        assert_eq!(probe.engine, "pcap_rotating");
        assert_eq!(probe.probe_type.as_deref(), Some("vprobe"));
        assert_eq!(probe.interfaces.len(), 2);
        assert_eq!(probe.interfaces[0].label, "N2");
        assert_eq!(probe.interfaces[0].device, "br-oiran-n2");
        assert_eq!(probe.interfaces[1].decoder.as_deref(), Some("sbi"));
        let smf = config.nf_for_endpoint("192.0.2.10").unwrap();
        assert_eq!(smf.nf, "SMF");
        assert_eq!(smf.plmn.as_deref(), Some("00101"));
    }

    #[test]
    fn duplicate_probe_id_is_rejected() {
        let text = r#"
[[probes]]
id = "probe-a"
engine = "pcap_rotating"

[[probes]]
id = "probe-a"
engine = "live_pcap"
"#;
        let err = PolarisConfig::load_from_str(text, &tmp_path("dup")).unwrap_err();
        match err {
            PolarisConfigError::DuplicateProbeId(id) => assert_eq!(id, "probe-a"),
            other => panic!("expected DuplicateProbeId, got {other}"),
        }
    }

    #[test]
    fn unknown_engine_is_rejected_with_probe_id() {
        let text = r#"
[[probes]]
id = "probe-x"
engine = "magic_pipe"
"#;
        let err = PolarisConfig::load_from_str(text, &tmp_path("engine")).unwrap_err();
        match err {
            PolarisConfigError::UnknownEngine { probe_id, engine } => {
                assert_eq!(probe_id, "probe-x");
                assert_eq!(engine, "magic_pipe");
            }
            other => panic!("expected UnknownEngine, got {other}"),
        }
    }

    /// 2.21.0 (revue) — une variable `POLARIS_CONFIG` explicite vers un
    /// fichier absent est une ERREUR visible, jamais un repli silencieux
    /// sur `/etc/polaris.toml` ni un `Ok(None)`. (Remplace le test 2.20.0
    /// qui figeait ce repli et dépendait de l'absence de /etc/polaris.toml.)
    #[test]
    fn explicit_env_path_to_missing_file_is_an_error_not_a_silent_fallback() {
        assert_eq!(
            PolarisConfig::resolve_path(Some("/no/such/polaris/config/for/test")),
            Some(PathBuf::from("/no/such/polaris/config/for/test"))
        );
        let err = PolarisConfig::load_from_file(Path::new("/no/such/polaris/config/for/test"))
            .unwrap_err();
        assert!(matches!(err, PolarisConfigError::Io(..)), "{err}");
    }

    /// M3d-2a — répertoire de test neuf, propre au processus.
    fn m3d2a_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("polaris-m3d2a-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn m3d2a_two_probes(local_extra: &str, other: &str) -> String {
        format!(
            "[[probes]]\nid = \"oiran-vprobe-local-01\"\nlocal = true\nengine = \"pcap_rotating\"\n{local_extra}\n\n[[probes]]\nid = \"probe-b\"\n{other}\n"
        )
    }

    /// M3d-2a (ordre #10 7310486995, R5 et réserve 7310334973) — les racines
    /// source par sonde sont absolues, présentes sur disque, hors sonde vTAP,
    /// et ne se recoupent ni entre elles ni avec un `out_dir` ou une
    /// `rotation_dir` existants. Un `out_dir` absent ne bloque pas le
    /// chargement (comparaison différée, comme aujourd'hui).
    #[test]
    fn probe_source_roots_are_validated_at_load_m3d2a() {
        let base = m3d2a_dir("roots");
        let a = base.join("a");
        let nested = a.join("b");
        let c = base.join("c");
        let vtap = base.join("vtap");
        for dir in [&nested, &c, &vtap] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let load = |text: String| PolarisConfig::load_from_str(&text, &tmp_path("m3d2a"));
        let refused = |text: String, reason: &str| {
            let result = load(text.clone());
            assert!(
                matches!(&result, Err(PolarisConfigError::InvalidProbeIdentity(got)) if *got == reason),
                "attendu {reason:?} pour\n{text}\nobtenu {result:?}"
            );
        };
        let root = |path: &Path| format!("source_root = \"{}\"", path.display());
        // Racines imbriquées, puis identiques.
        refused(
            m3d2a_two_probes(
                &root(&a),
                &format!("engine = \"pcap_rotating\"\n{}", root(&nested)),
            ),
            "overlapping probe roots",
        );
        refused(
            m3d2a_two_probes(
                &root(&c),
                &format!("engine = \"pcap_rotating\"\n{}", root(&c)),
            ),
            "overlapping probe roots",
        );
        // Recoupement avec l'`out_dir` existant d'une sonde vTAP.
        refused(
            m3d2a_two_probes(
                &root(&base),
                &format!("engine = \"vtap\"\nout_dir = \"{}\"", vtap.display()),
            ),
            "overlapping probe roots",
        );
        // Racine absente, relative, ou posée sur une sonde vTAP.
        refused(
            m3d2a_two_probes(&root(&base.join("absent")), "engine = \"pcap_rotating\""),
            "source_root does not exist",
        );
        refused(
            m3d2a_two_probes(
                "source_root = \"relative/dir\"",
                "engine = \"pcap_rotating\"",
            ),
            "source_root must be absolute",
        );
        refused(
            m3d2a_two_probes(
                "",
                &format!(
                    "engine = \"vtap\"\nout_dir = \"{}\"\n{}",
                    vtap.display(),
                    root(&c)
                ),
            ),
            "source_root on a vtap probe",
        );
        // Accepté : racines disjointes, et `out_dir` vTAP absent du disque.
        assert!(load(m3d2a_two_probes(
            &root(&a),
            &format!(
                "engine = \"vtap\"\nout_dir = \"{}\"",
                base.join("absent-vtap").display()
            )
        ))
        .is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// M3d-2a — le registre porte la racine source canonisée de chaque sonde,
    /// et une racine source dans la racine de capture est refusée.
    #[test]
    fn probe_identity_carries_source_roots_outside_the_capture_root_m3d2a() {
        let base = m3d2a_dir("identity");
        let source = base.join("collector-b");
        let capture_root = base.join("captures");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(capture_root.join("inner")).unwrap();
        let text = m3d2a_two_probes(
            "",
            &format!(
                "engine = \"pcap_rotating\"\nsource_root = \"{}\"",
                source.display()
            ),
        );
        let config = PolarisConfig::load_from_str(&text, &tmp_path("m3d2a-identity")).unwrap();
        let identity = config.probe_identity();
        assert_eq!(
            identity.source_root("probe-b"),
            Some(source.canonicalize().unwrap().as_path())
        );
        assert_eq!(identity.source_root("oiran-vprobe-local-01"), None);
        assert!(config.check_source_roots_outside(&capture_root).is_ok());
        let inside = m3d2a_two_probes(
            "",
            &format!(
                "engine = \"pcap_rotating\"\nsource_root = \"{}\"",
                capture_root.join("inner").display()
            ),
        );
        let config = PolarisConfig::load_from_str(&inside, &tmp_path("m3d2a-inside")).unwrap();
        assert!(matches!(
            config.check_source_roots_outside(&capture_root),
            Err(PolarisConfigError::InvalidProbeIdentity(
                "source_root overlaps the capture root"
            ))
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// M3a (ordre #10 7304988076 §4) — un worker continu unique par base : une
    /// configuration à deux sondes vTAP est refusée au chargement.
    #[test]
    fn two_vtap_probes_load_one_worker_each_m3d2h() {
        let text = r#"
[[probes]]
id = "oiran-vprobe-local-01"
local = true
engine = "pcap_rotating"

[[probes]]
id = "lab-vtap-a"
engine = "vtap"
out_dir = "/tmp/vtap-a"

[[probes]]
id = "lab-vtap-b"
engine = "vtap"
out_dir = "/tmp/vtap-b"
"#;
        // M3d-2h-ii (7311330570 §3, changement déclaré) — chaque sonde vTAP a
        // son worker : la configuration à deux sondes vTAP charge.
        assert!(
            PolarisConfig::load_from_str(text, &tmp_path("m3a-two-vtap")).is_ok(),
            "deux sondes vTAP : chargement accepté",
        );
    }

    #[test]
    fn vtap_probe_requires_out_dir_and_coherent_probe_type() {
        let ok = r#"
[[probes]]
id = "lab-vtap"
local = true
engine = "vtap"
probe_type = "vtap"
out_dir = "/var/lib/oiran/vtap"
interfaces = [ { label = "SBI", device = "vtap", decoder = "sbi" } ]
"#;
        let config = PolarisConfig::load_from_str(ok, &tmp_path("vtap-ok")).expect("vtap ok");
        assert_eq!(config.probes[0].out_dir.as_deref(), Some(Path::new("/var/lib/oiran/vtap")));
        let missing = "[[probes]]\nid = \"lab-vtap\"\nengine = \"vtap\"\n";
        assert!(matches!(
            PolarisConfig::load_from_str(missing, &tmp_path("vtap-missing")),
            Err(PolarisConfigError::MissingField { field: "out_dir", .. })
        ));
        let mismatch = "[[probes]]\nid = \"lab-vtap\"\nengine = \"vtap\"\nprobe_type = \"phy\"\nout_dir = \"/x\"\n";
        assert!(matches!(
            PolarisConfig::load_from_str(mismatch, &tmp_path("vtap-mismatch")),
            Err(PolarisConfigError::ProbeTypeMismatch { .. })
        ));
        let pcap_phy = "[[probes]]\nid = \"lab-pcap\"\nengine = \"pcap_rotating\"\nprobe_type = \"phy\"\n";
        assert!(matches!(
            PolarisConfig::load_from_str(pcap_phy, &tmp_path("pcap-phy")),
            Err(PolarisConfigError::ProbeTypeMismatch { .. })
        ));
    }

    /// X4c-1 (CLAUDE1 7319952659, R1 et R2) — la cible est une sonde de
    /// contrôle : ni AF_XDP, ni DPDK, ni vouée au N3, locale ou non.
    #[test]
    fn a_control_probe_is_not_an_n3_probe_x4c1() {
        for (engine, label, accepted) in [
            ("pcap_rotating", "N2", true),
            ("live_interface", "N2", true),
            ("af_xdp", "N2", false),
            ("dpdk", "N2", false),
            ("pcap_rotating", "N3", false),
            ("live_interface", "N3", false),
        ] {
            let text = format!(
                r#"
[[probes]]
id = "control-a"
local = true
engine = "{engine}"
interfaces = [{{ label = "{label}", device = "br0" }}]

[[probes]]
id = "n3-a"
engine = "af_xdp"
control_probe = "control-a"
interfaces = [{{ label = "N3", device = "mirror0" }}]
"#
            );
            let loaded = PolarisConfig::load_from_str(&text, &tmp_path("x4c1-target"));
            assert_eq!(loaded.is_ok(), accepted, "{engine} {label}");
        }
    }

    /// X4c-3a (C5) — une sonde de contrôle qui capture aussi N3 verrait le même
    /// trafic deux fois : refusée comme cible, même parmi d'autres plans.
    #[test]
    fn a_control_probe_captures_no_n3_x4c3a() {
        for (interfaces, accepted) in [
            (vec!["N2", "N4"], true),
            (vec!["N2", "N3", "N4"], false),
            (vec![], true),
        ] {
            let interfaces = interfaces
                .iter()
                .map(|label| format!("{{ label = \"{label}\", device = \"br0\" }}"))
                .collect::<Vec<_>>()
                .join(", ");
            let text = format!(
                "[[probes]]\nid = \"control-a\"\nlocal = true\nengine = \"pcap_rotating\"\n\
                 interfaces = [{interfaces}]\n\n[[probes]]\nid = \"n3-a\"\nengine = \"af_xdp\"\n\
                 control_probe = \"control-a\"\n\
                 interfaces = [{{ label = \"N3\", device = \"mirror0\" }}]\n"
            );
            let loaded = PolarisConfig::load_from_str(&text, &tmp_path("x4c3a"));
            assert_eq!(loaded.is_ok(), accepted, "{interfaces}");
        }
    }

    /// X4c-1 — l'appariement déclaré se relit par sonde.
    #[test]
    fn the_declared_pairing_is_read_per_probe_x4c1() {
        let text = r#"
[[probes]]
id = "control-a"
local = true
engine = "pcap_rotating"

[[probes]]
id = "n3-a"
engine = "af_xdp"
control_probe = "control-a"
interfaces = [{ label = "N3", device = "mirror0" }]
"#;
        let config = PolarisConfig::load_from_str(text, &tmp_path("x4c1-read")).unwrap();
        assert_eq!(config.control_probe("n3-a"), Some("control-a"));
        assert_eq!(config.control_probe("control-a"), None);
        assert_eq!(config.control_probe("absent-a"), None);
    }

    /// X4c-1 (ordre #10 7319794147) — l'appariement d'une sonde N3 en ligne à
    /// sa sonde de contrôle est déclaré, jamais déduit.
    #[test]
    fn an_inline_n3_probe_names_its_control_probe_x4c1() {
        let load = |probes: &str| {
            let text = format!(
                r#"
[[probes]]
id = "control-a"
local = true
engine = "pcap_rotating"

[[probes]]
id = "vtap-a"
engine = "vtap"
out_dir = "/tmp/vtap"
{probes}"#
            );
            PolarisConfig::load_from_str(&text, &tmp_path("x4c1"))
                .map_err(|error| error.to_string())
        };
        let n3 = |id: &str, engine: &str, control: &str, label: &str| {
            format!(
                r#"
[[probes]]
id = "{id}"
engine = "{engine}"
{control}
interfaces = [{{ label = "{label}", device = "mirror0" }}]
"#
            )
        };
        let control = r#"control_probe = "control-a""#;
        for engine in ["af_xdp", "live_interface"] {
            assert!(load(&n3("n3-a", engine, control, "N3")).is_ok());
        }
        // Deux sondes N3 (deux liens) pour une sonde de contrôle.
        let both = n3("n3-a", "af_xdp", control, "N3") + &n3("n3-b", "af_xdp", control, "N3");
        assert!(load(&both).is_ok());
        // Sans appariement : une sonde AF_PACKET reste ce qu'elle était.
        assert!(load(&n3("live-a", "live_interface", "", "N2")).is_ok());
        let target = |id: &str| format!(r#"control_probe = "{id}""#);
        for (case, probes) in [
            ("af_xdp sans appariement", n3("n3-a", "af_xdp", "", "N3")),
            (
                "cible inconnue",
                n3("n3-a", "af_xdp", &target("absent-a"), "N3"),
            ),
            (
                "cible elle-même",
                n3("n3-a", "af_xdp", &target("n3-a"), "N3"),
            ),
            ("cible vTAP", n3("n3-a", "af_xdp", &target("vtap-a"), "N3")),
            (
                "cible N3",
                n3("n3-a", "af_xdp", control, "N3") + &n3("n3-b", "af_xdp", &target("n3-a"), "N3"),
            ),
            ("interface de contrôle", n3("n3-a", "af_xdp", control, "N2")),
            ("moteur pcap", n3("n3-a", "pcap_rotating", control, "N3")),
            (
                "sans interface",
                n3("n3-a", "af_xdp", control, "N3").replace("interfaces = [", "# ["),
            ),
        ] {
            let error = load(&probes).err().unwrap_or_default();
            assert!(error.contains("control_probe"), "{case}: {error:?}");
        }
        // Une sonde locale ne peut pas être la sonde N3.
        let local = r#"
[[probes]]
id = "n3-a"
local = true
engine = "af_xdp"
control_probe = "control-a"
interfaces = [{ label = "N3", device = "mirror0" }]

[[probes]]
id = "control-a"
engine = "pcap_rotating"
"#;
        let error = PolarisConfig::load_from_str(local, &tmp_path("x4c1-local"))
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(error.contains("control_probe"), "{error:?}");
    }

    /// 2.20.0 — chaque engine valide listé par `CaptureSourceKind`
    /// est accepté par le validateur (contrat partagé). Un alias
    /// (`pcap`, `af_packet`, …) est aussi accepté.
    #[test]
    fn validator_accepts_every_capture_source_kind_including_aliases() {
        for engine in [
            "pcap_rotating",
            "pcap",
            "live_pcap",
            "af_packet",
            "live_interface",
            "af_xdp",
            "xdp",
            "dpdk",
            "vtap",
        ] {
            let text = format!(
                r#"
[[probes]]
id = "lab-probe"
local = true
engine = "{engine}"
out_dir = "/tmp/vtap"
"#
            );
            PolarisConfig::load_from_str(&text, &tmp_path(&format!("engine-{engine}")))
                .expect("engine accepted");
        }
    }

    /// X5-d3b2b (ordre #13 7337502207) — l'écrivain en ligne d'une sonde N3 se
    /// déclare explicitement (`inline_writer`), seulement pour une sonde
    /// AF_PACKET appariée, à une interface N3, horodatée par le noyau, avec son
    /// budget de pcapng ; sans déclaration, aucun écrivain n'est porté.
    #[test]
    fn an_inline_writer_is_declared_explicitly_x5d3b2b() {
        let load = |probe: &str| {
            let text = format!(
                r#"
[[probes]]
id = "control-a"
local = true
engine = "pcap_rotating"
{probe}"#
            );
            PolarisConfig::load_from_str(&text, &tmp_path("x5d3b2b"))
                .map_err(|error| error.to_string())
        };
        let n3 = |extra: &str| {
            format!(
                r#"
[[probes]]
id = "n3-a"
engine = "live_interface"
control_probe = "control-a"
{extra}
interfaces = [{{ label = "N3", device = "mirror0" }}]
"#
            )
        };
        let writer = "inline_writer = true\ninline_pcap_bytes = 1073741824";
        let zero = "inline_writer = true\ninline_pcap_bytes = 0";
        let quiet = load(&n3("")).unwrap();
        assert_eq!(quiet.probe_identity().inline_writers().count(), 0);
        let declared = load(&n3(writer)).unwrap();
        let identity = declared.probe_identity();
        let writers = identity.inline_writers();
        let writers = writers.map(|(probe, decl)| (probe.to_owned(), decl.clone()));
        let wanted = live_probe::n3_writer::InlineWriterDecl {
            device: "mirror0".into(),
            interface: "N3".into(),
            pcap_bytes: 1 << 30,
        };
        let wanted = vec![("n3-a".to_owned(), wanted)];
        assert_eq!(writers.collect::<Vec<_>>(), wanted);
        let one = r#"device = "mirror0" }"#;
        let ptp = r#"device = "mirror0", timestamp_source = "hw_ptp" }"#;
        let two = r#"device = "mirror0" }, { label = "N3", device = "mirror1" }"#;
        let pairing = r#"control_probe = "control-a""#;
        for (case, probe) in [
            ("af_xdp", n3(writer).replace("live_interface", "af_xdp")),
            ("sans appariement", n3(writer).replace(pairing, "")),
            ("sans budget", n3("inline_writer = true")),
            ("budget nul", n3(zero)),
            ("hw_ptp", n3(writer).replace(one, ptp)),
            ("deux interfaces", n3(writer).replace(one, two)),
        ] {
            let error = load(&probe).err().unwrap_or_default();
            assert!(error.contains("inline_writer"), "{case}: {error:?}");
        }
    }

    /// X5-d3b2c (CLAUDE1 7338617113) — deux écrivains déclarés ne partagent
    /// jamais un groupe `PACKET_FANOUT` : la collision est refusée au
    /// chargement, deux groupes distincts passent.
    #[test]
    fn inline_writers_never_share_a_fanout_group_x5d3b2c() {
        let load = |names: [&str; 2]| {
            let mut text = r#"
[[probes]]
id = "control-a"
local = true
engine = "pcap_rotating"
"#
            .to_owned();
            for (name, device) in names.into_iter().zip(["mirror0", "mirror1"]) {
                text += &format!(
                    r#"
[[probes]]
id = "{name}"
engine = "live_interface"
control_probe = "control-a"
inline_writer = true
inline_pcap_bytes = 1073741824
interfaces = [{{ label = "N3", device = "{device}" }}]
"#
                );
            }
            PolarisConfig::load_from_str(&text, &tmp_path("x5d3b2c"))
                .map_err(|error| error.to_string())
        };
        let distinct = load(["n3-a", "n3-b"]).map(|config| {
            let identity = config.probe_identity();
            identity.inline_writers().count()
        });
        assert_eq!(distinct, Ok(2));
        let error = load(["n3-7", "n3-287"]).err().unwrap_or_default();
        assert!(error.contains("fanout"), "{error:?}");
    }
}
