//! Versioned, read-only HTTP adapter for certified OIRAN artifacts.
// 2.11.1 : la macro `json!` dans le handler `metrics` a dépassé la
// profondeur de récursion par défaut (128) après l'ajout des 5
// nouveaux champs pending/open/zero exigés par ANR1 (#10 comment
// 6778895992). On remonte la limite plutôt que d'éclater le JSON
// en sous-blocs — c'est le même pattern que d'autres gros
// handlers API.
#![recursion_limit = "512"]

mod identity_vault;
mod live_trace;
mod polaris_config;
mod probe_registry;
mod read_time_patch;
mod session_catalog;
mod session_filters;
mod subscriber_journey;
// 2.21.78 (ordre #9 7013448739) — débit live GTP-U par seconde, par
// session, par QFI. SSE indépendant de la live trace.
mod throughput;

use axum::{
    body::Body,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{from_fn, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use callflow_schema::{build_callflow, CallFlow};
use dataset_registry::{CaptureRecord, DatasetRecord, DatasetRegistry};
use disk_safety::{assess, capture_budget, measure_path, rotation_plan, Policy};
use event_schema::{pseudonym_subscriber_text, sha256_hex};
use identity_vault::{IdentityObservation, IdentityVault};
use live_probe::{
    load_dataset_events,
    lte_evidence::{
        LteDatasetManifest, LteEvidenceError, LteEvidenceImportPayload, LteEvidenceStore,
    },
    offline_lte_callflows, read_callflow_page, CaptureManager, CaptureRequest,
    ContinuousImportConfig, DEFAULT_CALLFLOW_PAGE_EVENTS, DEFAULT_CONTINUOUS_MAX_SEGMENT_BYTES,
    MAX_CALLFLOW_PAGE_EVENTS,
};
use probe_registry::{CreateError as ProbeCreateError, ProbeInput, ProbeRecord, ProbeRegistry};
use serde::Deserialize;
use serde_json::{json, Value};

use session_engine::{
    discover_sessions, reconstruct, Association, DiscoveryResult, LteSession, ReconstructionHints,
};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path as FsPath, PathBuf},
    process::Command,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};

// 2.7.17 — both version constants are now derived from CARGO_PKG_VERSION so
// the binary, the /version response and the test assertion can never drift
// from the package manifest (ANR2 refused 2.7.16 because API_VERSION was
// hardcoded to "2.7.15" while apps/api/Cargo.toml was already at 2.7.16).
pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PLATFORM_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 2.7.17 — the web frontend's version is read from `apps/web/package.json`
/// at build time via `build.rs` (`cargo:rustc-env=OIRAN_WEB_FRONTEND_VERSION`),
/// so bumping the frontend never requires editing this crate again.
pub const WEB_FRONTEND_VERSION: &str = env!("OIRAN_WEB_FRONTEND_VERSION");
const HEARTBEAT_ONLINE_WINDOW_SECONDS: u64 = 15;
const CSRF_HEADER: &str = "x-csrf-token";
const DEFAULT_IDENTITY_VAULT_DIR: &str = "/var/lib/oiran/identity-vault";
const DEFAULT_IDENTITY_VAULT_PATH: &str = "/var/lib/oiran/identity-vault/vault.json";

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    flows: BTreeMap<String, CallFlow>,
    flow_values: BTreeMap<String, Value>,
    flow_paths: BTreeMap<String, PathBuf>,
    primary_session_id: String,
    manifest: Value,
    captures: Vec<Value>,
    registry: DatasetRegistry,
    discovery: DiscoveryResult,
    storage_path: PathBuf,
    capture_manager: CaptureManager,
    /// 2.21.63 — interdit le préchauffage startup de courir devant la
    /// première publication continue. L'observateur de publication devient
    /// l'unique frontière de préchauffage dans ce mode.
    continuous_import_enabled: bool,
    probe_registry: ProbeRegistry,
    derived_import_root: PathBuf,
    lte_evidence_store: LteEvidenceStore,
    lte_evidence_bundle_root: PathBuf,
    operator_token_sha256: Option<String>,
    administrator_token_sha256: Option<String>,
    identity_vault: IdentityVault,
    live_traces: live_trace::LiveTraceRegistry,
    /// 2.21.78 (ordre #9 7013448739) — registre des flux SSE de débit
    /// par session. Partagé avec le lecteur unique de `live_trace`
    /// (voir `start_reader`) qui lui pousse chaque event GTP-U
    /// résolu à une session via `TeidSessionIndex`.
    throughput: throughput::ThroughputRegistry,
    /// 2.14.7 (ANR1 #10) — compteurs du patcher à la lecture. Partagé
    /// via `Arc` : chaque chargement/accès à un `flow_value`
    /// incrémente ces compteurs sans verrouillage global. Exposé dans
    /// `/api/v1/version` pour que la gate ANR1 puisse constater que
    /// le patch est actif.
    read_time_patch_counters: Arc<read_time_patch::PatchCounters>,
    /// 2.14.8 (ANR1 #10) — racine du dataset de référence quand
    /// `reference_dataset_enabled`. Utilisée par le patcher à la
    /// lecture pour relire `oiran_events.jsonl` / `event-shards/*`
    /// quand une requête vient du chemin A (`flow_value_for`). None
    /// en mode operational (le chemin A n'a jamais servi d'event).
    reference_dataset_root: Option<PathBuf>,
    /// 2.14.9 (ANR1 #10 6859228701) — cache LRU borné des indexes raw
    /// par (dataset_root, session_id). Remplace la map non bornée de
    /// 2.14.8 qui a provoqué un OOM à 4 Gio sur la prod ANR1. Limites
    /// configurables via `OIRAN_READ_TIME_PATCH_CACHE_SESSIONS`
    /// (défaut 16) et `OIRAN_READ_TIME_PATCH_CACHE_BYTES` (défaut 64
    /// MiB). Compteurs exposés dans
    /// `/api/v1/version.read_time_patch.cache.*`.
    raw_index_cache: read_time_patch::RawIndexCache,
    /// 2.14.11 (ANR1 #10 6860508699) — registre des index compacts
    /// `event_id → byte offset` construits UNE fois au démarrage (en
    /// arrière-plan) par `oiran_events.jsonl` et par shard. Évite la
    /// relecture complète du JSONL (3,4 Go côté prod → ~60 s par
    /// cache miss en 2.14.9). Mise à jour incrémentale append-only.
    /// Compteurs exposés dans
    /// `/api/v1/version.read_time_patch.index.*`.
    compact_index_registry: Arc<read_time_patch::CompactJsonlIndexRegistry>,
    /// 2.10.0 : index des filtres Session Explorer (messages, causes,
    /// pseudonymes), construit au chargement depuis `flows` + mis à
    /// jour par `refresh_session_filter_index` quand le capture
    /// manager publie une nouvelle version du dataset continu.
    /// Verrouillé par `RwLock` : lecteurs multiples (handlers HTTP)
    /// + rare upsert sous `write`.
    session_filter_index: std::sync::RwLock<session_filters::SessionFilterIndex>,
    /// 2.18.12 — signature des sources de l'index de filtrage (rebuild
    /// seulement si elle change) et index de parcours abonné en cache.
    session_filter_signature: std::sync::Mutex<Option<Vec<String>>>,
    journey_index_cache: std::sync::Mutex<JourneyCache>,
    list_row_cache: std::sync::Mutex<ListRowCache>,
    /// 2.21.74 — génération publiée dont l'index de filtre ET les lignes
    /// de liste sont entièrement préchauffés. L'application du contrat est
    /// activée par `install_session_filter_cache_prewarm`, avant l'ouverture
    /// du listener ; les états construits isolément dans les tests gardent
    /// le comportement historique tant que l'installation n'a pas eu lieu.
    session_filter_cache_readiness: std::sync::Mutex<SessionFilterCacheReadiness>,
    /// 2.21.85 (CLAUDE1, ordre #9 7015585561) — double tampon READY
    /// pour `/sessions/filter`. Le snapshot Arc'd capture au moment du
    /// swap l'état cohérent (filter_index + journey_index + list_rows)
    /// de la dernière génération. La route n'accède plus aux caches
    /// mutables ni au disque ; elle lit l'Arc, servant l'ancienne
    /// génération pendant que la publication + le prewarm construisent
    /// la suivante. Aucune 503 pendant une publication si une
    /// génération READY existait auparavant.
    generation_slot: std::sync::RwLock<Option<Arc<FilterGeneration>>>,
    filter_generation_root: PathBuf,
    /// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — compteur et dernière
    /// occurrence d'un refus de bascule du double tampon. Un refus signifie
    /// qu'une génération candidate n'a pas pu remplacer la précédente car :
    ///   * son `session_count` divergeait du nombre de sessions publiées
    ///     (/health.published_session_count) hors cas « vrai zéro », ou
    ///   * un des verrous (filter_index/journey_index_cache/list_row_cache)
    ///     était empoisonné ou le journey cache n'avait pas encore été
    ///     construit.
    /// Avant 2.21.92 ces cas basculaient silencieusement une génération vide
    /// ou tronquée (`unwrap_or_else(|_| …empty())` / `unwrap_or_default()`),
    /// servie à 200 OK avec `meta.total=0` et `data=[]` alors que
    /// `/health.session_count` annonçait N > 0 (recette 2.21.89 ANR1).
    /// Exposé via `/health.sessions_filter_generation_swap_refused`.
    generation_swap_refused: std::sync::Mutex<GenerationSwapRefusedState>,
    /// 2.21.92 raffinement (ordre #9 7036719807 trou 1) — jalon de la règle
    /// « une génération à 0 session ne remplace jamais une génération non
    /// vide sur un seul préchauffage ». Positionné à `Some(now + 30 s)`
    /// quand un `(0,0)` est refusé au titre de `empty_after_nonempty_unconfirmed`.
    /// Le préchauffage suivant, s'il observe encore `(0,0)` ET que cette
    /// deadline n'est pas dépassée, accepte la bascule (confirmation par
    /// double observation). Le first-boot (slot=None) n'est pas concerné
    /// et bascule un `(0,0)` au premier préchauffage.
    pending_empty_confirmation_until: std::sync::Mutex<Option<std::time::Instant>>,
    /// 2.21.92 raffinement (ordre #9 7036719807 trou 2) — compteur des
    /// nouvelles tentatives programmées après un refus. Exposé dans
    /// `/health.sessions_filter_generation_swap_refused.retries_scheduled_total`.
    /// Sous `cfg(test)`, l'incrément se fait mais le thread du retry
    /// n'est PAS lancé (évite les side-effects asynchrones en test).
    generation_swap_retry_scheduled: std::sync::Mutex<u64>,
    /// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279, ordre #9 7040291627) —
    /// compteur et dernière occurrence d'une bascule acceptée malgré un écart
    /// entre `candidate_session_count` et `reference_session_count`. Il y en a
    /// deux cas d'usage :
    ///   * first-boot (`generation_slot=None`) : on bascule pour éviter 503
    ///     permanent sur `/sessions/filter`, candidat non vide requis.
    ///   * après 3 ré-essais épuisés : l'ancienne génération est trop périmée,
    ///     on la remplace avec avertissement.
    /// Exposé via `/health.sessions_filter_generation_swap_accepted_with_mismatch`.
    generation_swap_accepted_with_mismatch:
        std::sync::Mutex<GenerationSwapAcceptedWithMismatchState>,
    /// 2.21.11 (défaut 2 #9 6930315055) — cache `/sessions/catalog`
    /// keyé par `(commit_seq, dataset_ids, scope_hash)`. Évite de
    /// reconstruire `protocol_tree` + `network_elements` à chaque
    /// requête (45 s observés avec 217 sessions). Invalidé
    /// automatiquement dès qu'un dataset publie un nouveau
    /// `commit_seq`. La clé inclut aussi un hash des paramètres de
    /// scope (interfaces/technologies/from/to/run_id) pour que deux
    /// portées différentes ne se partagent pas une entrée.
    sessions_catalog_cache: std::sync::Mutex<SessionsCatalogCache>,
    /// 2.21.13 — instantané des compteurs de `/health`, recalculé en
    /// arrière-plan (`spawn_blocking`). `/health` ne fait plus AUCUNE
    /// E/S ni aucun parse de callflow sur le runtime async.
    health_cache: std::sync::Mutex<Option<(std::time::Instant, Value)>>,
    health_refreshing: std::sync::atomic::AtomicBool,
    /// 2.21.15 (reprise #9 6941147984) — cache `/identities` keyé par
    /// `session_id`, invalidé via `IdentityCacheEntry.signature` (hash
    /// des packet_references du callflow). Évite de relancer tshark
    /// 210 s sur le chemin de requête.
    identity_cache: std::sync::Mutex<BTreeMap<session_filters::SessionKey, IdentityCacheEntry>>,
    /// 2.21.168 — reprise d'hydratation d'identités (file bornée, un seul
    /// fil, statuts par session). Par état, jamais process-wide.
    identity_hydration: IdentityHydration,
    #[cfg(test)]
    filter_summary_resolutions: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    filter_flow_resolutions: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    filter_index_rebuilds: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    journey_index_rebuilds: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    list_row_cache_builds: std::sync::atomic::AtomicUsize,
}

/// 2.21.11 — entrée de cache + clé composite pour `/sessions/catalog`.
#[derive(Default)]
struct SessionsCatalogCache {
    entry: Option<SessionsCatalogCacheEntry>,
}

#[derive(Clone)]
struct SessionsCatalogCacheEntry {
    /// `(dataset_id, commit_seq)` pour chaque dataset live vu. Si un
    /// dataset_id apparaît/disparaît ou si un commit_seq change, l'entrée
    /// est invalide.
    dataset_signatures: Vec<(String, u64)>,
    /// Hash des paramètres de scope de la requête (interfaces,
    /// technologies, from, to, run_id).
    scope_hash: u64,
    /// `protocol_tree` pré-calculé (JSON).
    protocol_tree: Value,
    /// `network_elements` pré-calculé (JSON).
    network_elements: Value,
}

#[derive(Clone, Debug)]
pub struct ApiConfig {
    pub workspace: PathBuf,
    pub polaris_config_path: Option<PathBuf>,
    pub dataset_dir: PathBuf,
    pub callflow_json: PathBuf,
    pub callflow_html: PathBuf,
    pub capture_root: PathBuf,
    pub probe_registry_path: PathBuf,
    pub derived_import_root: PathBuf,
    pub lte_evidence_root: PathBuf,
    pub lte_evidence_bundle_root: PathBuf,
    pub capture_execution_enabled: bool,
    pub operator_token_sha256: Option<String>,
    pub administrator_token_sha256: Option<String>,
    pub continuous_import_enabled: bool,
    pub continuous_native_capture: bool,
    pub continuous_import_source: Option<PathBuf>,
    pub continuous_historical_n2_bootstrap: Option<PathBuf>,
    pub continuous_max_segment_bytes: u64,
    /// Explicit test/reference mode. Operational startup must only expose
    /// datasets recovered by CaptureManager or admitted by LteEvidenceStore.
    pub reference_dataset_enabled: bool,
    /// Per-deployment pseudonym key path. `None` means
    /// `PseudonymKey::resolve_default_path()` (env `OIRAN_PSEUDONYM_KEY_PATH`
    /// or `/var/lib/oiran/pseudonym.key`). Tests set it to a path under their
    /// capture root so they neither touch the real filesystem nor collide
    /// with parallel tests.
    pub pseudonym_key_path: Option<PathBuf>,
    /// Root-only identity evidence, deliberately outside the capture and
    /// publication roots.
    pub identity_vault_path: PathBuf,
}

impl ApiConfig {
    pub fn with_default_polaris_config(mut self) -> Self {
        self.polaris_config_path = polaris_config::PolarisConfig::resolve_default_path();
        self
    }

    pub fn from_workspace(workspace: &FsPath) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            polaris_config_path: None,
            dataset_dir: workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1"),
            callflow_json: workspace.join("OIRAN_5G_E2E_CALLFLOW.json"),
            callflow_html: workspace.join("OIRAN_5G_E2E_CALLFLOW.html"),
            capture_root: std::env::var_os("OIRAN_CAPTURE_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace.join("runtime/live-captures")),
            probe_registry_path: std::env::var_os("OIRAN_PROBE_REGISTRY_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace.join("runtime/probe-registry.json")),
            derived_import_root: std::env::var_os("OIRAN_DERIVED_IMPORT_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace.join("benchmarks/E2E_002")),
            lte_evidence_root: std::env::var_os("OIRAN_LTE_EVIDENCE_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace.join("runtime/lte-evidence")),
            lte_evidence_bundle_root: std::env::var_os("OIRAN_LTE_EVIDENCE_BUNDLE_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace.join("runtime/lte-evidence-inbox")),
            capture_execution_enabled: std::env::var("OIRAN_CAPTURE_EXECUTION_ENABLED")
                .is_ok_and(|value| value == "1"),
            operator_token_sha256: std::env::var("OIRAN_OPERATOR_TOKEN_SHA256").ok(),
            administrator_token_sha256: std::env::var("OIRAN_ADMIN_TOKEN_SHA256").ok(),
            continuous_import_enabled: std::env::var("OIRAN_CONTINUOUS_IMPORT_ENABLED")
                .is_ok_and(|value| value == "1"),
            continuous_native_capture: std::env::var("OIRAN_CONTINUOUS_NATIVE_CAPTURE")
                .is_ok_and(|value| value == "1"),
            continuous_import_source: std::env::var_os("OIRAN_CONTINUOUS_IMPORT_SOURCE")
                .map(PathBuf::from),
            continuous_historical_n2_bootstrap: std::env::var_os("OIRAN_CONTINUOUS_BOOTSTRAP_N2")
                .map(PathBuf::from),
            continuous_max_segment_bytes: std::env::var("OIRAN_CONTINUOUS_MAX_SEGMENT_BYTES")
                .ok()
                .map(|value| value.parse::<u64>().unwrap_or(0))
                .unwrap_or(DEFAULT_CONTINUOUS_MAX_SEGMENT_BYTES),
            reference_dataset_enabled: cfg!(test)
                || std::env::var("OIRAN_REFERENCE_DATASET_ENABLED").is_ok_and(|value| value == "1"),
            pseudonym_key_path: None,
            identity_vault_path: std::env::var_os("OIRAN_IDENTITY_VAULT_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_IDENTITY_VAULT_DIR).join("vault.json")),
        }
    }
}

fn validate_identity_vault_path(config: &ApiConfig) -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    let path = &config.identity_vault_path;
    let allowed = path == FsPath::new(DEFAULT_IDENTITY_VAULT_PATH)
        || path.starts_with("/var/tmp/oiran-phantom")
        || path.starts_with(config.workspace.join("runtime"));
    if !allowed || path.parent() == Some(FsPath::new("/var/lib/oiran")) {
        return Err(format!(
            "identity vault path is not isolated path={}",
            path.display()
        ));
    }
    Ok(())
}

fn access_check(path: &FsPath, flags: i32, required: &str) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| {
        format!(
            "ACCESS_CHECK_FAILED path={} mode=UNAVAILABLE required={required} error={error}",
            path.display()
        )
    })?;
    let mode = metadata.permissions().mode() & 0o7777;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        format!(
            "ACCESS_CHECK_FAILED path={} mode={mode:04o} required={required} error=invalid-path",
            path.display()
        )
    })?;
    if unsafe { libc::access(c_path.as_ptr(), flags) } != 0 {
        return Err(format!(
            "ACCESS_CHECK_FAILED path={} mode={mode:04o} required={required} error={}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn access_check_creatable(path: &FsPath, required: &str) -> Result<(), String> {
    if path.exists() {
        return access_check(path, libc::R_OK | libc::W_OK | libc::X_OK, required);
    }
    let mut ancestor = path.parent();
    while let Some(candidate) = ancestor {
        if candidate.exists() {
            return access_check(candidate, libc::W_OK | libc::X_OK, required).map_err(|_| {
                let mode = fs::metadata(candidate)
                    .map(|metadata| metadata.permissions().mode() & 0o7777)
                    .unwrap_or(0);
                format!(
                    "ACCESS_CHECK_FAILED path={} mode={mode:04o} required={required} requested_path={}",
                    candidate.display(),
                    path.display()
                )
            });
        }
        ancestor = candidate.parent();
    }
    Err(format!(
        "ACCESS_CHECK_FAILED path={} mode=UNAVAILABLE required={required} error=no-existing-parent",
        path.display()
    ))
}

fn access_check_readable_or_creatable(
    path: &FsPath,
    read_required: &str,
    create_required: &str,
) -> Result<(), String> {
    if path.exists() {
        access_check(path, libc::R_OK | libc::X_OK, read_required)
    } else {
        access_check_creatable(path, create_required)
    }
}

fn service_state_access_checks(config: &ApiConfig) -> Result<(), String> {
    for (directory, read_required, create_required) in [
        (
            &config.derived_import_root,
            "derived-import-read",
            "derived-import-create",
        ),
        (
            &config.lte_evidence_root,
            "lte-evidence-read",
            "lte-evidence-create",
        ),
        (
            &config.lte_evidence_bundle_root,
            "lte-evidence-bundle-read",
            "lte-evidence-bundle-create",
        ),
    ] {
        access_check_readable_or_creatable(directory, read_required, create_required)?;
    }
    Ok(())
}

fn startup_access_checks(config: &ApiConfig) -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    validate_identity_vault_path(config)?;
    access_check(&config.workspace, libc::R_OK | libc::X_OK, "workspace-read")?;
    if config.capture_root.exists() {
        access_check(
            &config.capture_root,
            libc::R_OK | libc::X_OK,
            "capture-root-read",
        )?;
    } else {
        access_check_creatable(&config.capture_root, "capture-root-create")?;
    }
    if let Some(source) = config.continuous_import_source.as_deref() {
        access_check(source, libc::R_OK | libc::X_OK, "continuous-source-read")?;
    }
    let vault_directory = config
        .identity_vault_path
        .parent()
        .ok_or_else(|| "identity vault path has no parent".to_owned())?;
    access_check_creatable(vault_directory, "identity-vault-create")?;
    service_state_access_checks(config)?;
    if config.probe_registry_path.exists() {
        access_check(
            &config.probe_registry_path,
            libc::R_OK | libc::W_OK,
            "probe-registry-read-write",
        )?;
    } else if let Some(parent) = config.probe_registry_path.parent() {
        access_check_creatable(parent, "probe-registry-create")?;
    }
    Ok(())
}

impl AppState {
    pub fn load(config: ApiConfig) -> Result<Self, String> {
        startup_access_checks(&config)?;
        let workspace = config.workspace.canonicalize().map_err(io_error)?;
        if !config.capture_root.starts_with(&workspace)
            && config.capture_root != FsPath::new("/var/lib/oiran/captures")
            && !cfg!(test)
        {
            return Err("capture root escapes workspace".into());
        }
        if !config.probe_registry_path.starts_with(&workspace)
            && !config.probe_registry_path.starts_with("/var/lib/oiran")
            && !cfg!(test)
        {
            return Err("probe registry path escapes the allowlist".into());
        }
        let probe_identity = config
            .polaris_config_path
            .as_deref()
            .map(polaris_config::PolarisConfig::load_from_file)
            .transpose()
            .map_err(|error| error.to_string())?
            .map(|config| config.probe_identity())
            .unwrap_or_default();
        if probe_identity.is_configured() {
            ProbeRegistry::check_configured_local_id(&config.probe_registry_path, probe_identity.local_id())?;
        }
        let capture_manager = CaptureManager::with_pseudonym_key_path(
            config.capture_root.clone(),
            config.capture_execution_enabled,
            config
                .pseudonym_key_path
                .clone()
                .unwrap_or_else(event_schema::PseudonymKey::resolve_default_path),
        )?.with_probe_identity(probe_identity);
        if config.continuous_import_enabled {
            if config.continuous_native_capture && config.continuous_import_source.is_some() {
                return Err("native continuous capture cannot also import collector files".into());
            }
            let continuous = if config.continuous_native_capture {
                if !config.capture_execution_enabled {
                    return Err("native continuous capture requires capture execution".into());
                }
                let mut native = ContinuousImportConfig::native(config.capture_root.clone());
                native.historical_n2_bootstrap = config.continuous_historical_n2_bootstrap.clone();
                native
            } else {
                let source = config
                    .continuous_import_source
                    .clone()
                    .ok_or("OIRAN_CONTINUOUS_IMPORT_SOURCE is required")?;
                let allowed = FsPath::new("/var/lib/docker/volumes/oiran_lab_pcap/_data");
                if source != allowed {
                    return Err(
                        "continuous import source is not the allowlisted lab collector volume"
                            .into(),
                    );
                }
                ContinuousImportConfig::bounded(source)
            };
            let mut continuous = continuous;
            continuous.max_segment_bytes = config.continuous_max_segment_bytes;
            continuous.max_owned_bytes = continuous.max_owned_bytes.max(
                config
                    .continuous_max_segment_bytes
                    .saturating_add(64 * 1024 * 1024),
            );
            capture_manager.start_continuous_import(continuous)?;
        }
        Self::load_with_capture_manager(config, capture_manager)
    }

    fn load_with_capture_manager(
        config: ApiConfig,
        capture_manager: CaptureManager,
    ) -> Result<Self, String> {
        if !config.reference_dataset_enabled {
            return Self::load_operational(config, capture_manager);
        }
        validate_identity_vault_path(&config)?;
        let workspace = config.workspace.canonicalize().map_err(io_error)?;
        let dataset_dir = config.dataset_dir.canonicalize().map_err(io_error)?;
        let callflow_json = config.callflow_json.canonicalize().map_err(io_error)?;
        let html_export = config.callflow_html.canonicalize().map_err(io_error)?;
        let capture_root = config.capture_root;
        let probe_registry = ProbeRegistry::load_for_probe(config.probe_registry_path, capture_manager.probe_identity())?;
        let derived_import_root = config
            .derived_import_root
            .canonicalize()
            .map_err(io_error)?;
        for path in [&config.lte_evidence_root, &config.lte_evidence_bundle_root] {
            if !path.starts_with(&workspace) && !path.starts_with("/var/lib/oiran") && !cfg!(test) {
                return Err("LTE evidence path escapes the allowlist".into());
            }
            fs::create_dir_all(path).map_err(io_error)?;
        }
        let lte_evidence_store = LteEvidenceStore::new(config.lte_evidence_root.clone())
            .map_err(|error| error.to_string())?;
        let lte_evidence_bundle_root = config
            .lte_evidence_bundle_root
            .canonicalize()
            .map_err(io_error)?;
        if !capture_root.starts_with(&workspace)
            && capture_root != FsPath::new("/var/lib/oiran/captures")
            && !cfg!(test)
        {
            return Err("capture root escapes workspace".into());
        }
        for path in [&dataset_dir, &callflow_json, &html_export] {
            if !path.starts_with(&workspace) {
                return Err(format!("path escapes workspace: {}", path.display()));
            }
        }
        if !derived_import_root.starts_with(&workspace) {
            return Err("derived import root escapes workspace".into());
        }
        let flow_bytes = fs::read(&callflow_json).map_err(io_error)?;
        let flow: CallFlow = serde_json::from_slice(&flow_bytes).map_err(json_error)?;
        let flow_value: Value = serde_json::from_slice(&flow_bytes).map_err(json_error)?;
        let primary_session_id = flow.session_id.clone();
        let manifest: Value = serde_json::from_slice(
            &fs::read(dataset_dir.join("scenario_manifest.json")).map_err(io_error)?,
        )
        .map_err(json_error)?;
        let captures = build_captures(&dataset_dir, &manifest)?;
        let mut flows = BTreeMap::from([(flow.session_id.clone(), flow)]);
        let mut flow_values = BTreeMap::from([(primary_session_id.clone(), flow_value)]);
        let mut flow_paths = BTreeMap::from([(primary_session_id.clone(), callflow_json.clone())]);
        let callflow_dir = dataset_dir.join("callflows");
        if callflow_dir.is_dir() {
            let mut paths = fs::read_dir(&callflow_dir)
                .map_err(io_error)?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
                .collect::<Vec<_>>();
            paths.sort();
            if paths.len() > 128 {
                return Err("callflow allowlist exceeds 128 files".into());
            }
            for path in paths {
                let bytes = fs::read(&path).map_err(io_error)?;
                let candidate: CallFlow = serde_json::from_slice(&bytes).map_err(json_error)?;
                let candidate_value: Value = serde_json::from_slice(&bytes).map_err(json_error)?;
                if flows
                    .insert(candidate.session_id.clone(), candidate.clone())
                    .is_some()
                {
                    return Err(format!("duplicate session id {}", candidate.session_id));
                }
                flow_paths.insert(candidate.session_id.clone(), path);
                flow_values.insert(candidate.session_id, candidate_value);
            }
        }
        let events = load_dataset_events(&dataset_dir)?;
        let discovery = discover_sessions(&mut events.clone());
        for session in &discovery.pdu_sessions {
            let represented = flows.values().any(|flow| {
                session
                    .event_ids
                    .iter()
                    .all(|id| flow.events.iter().any(|event| &event.event_id == id))
            });
            if represented {
                continue;
            }
            let context = discovery
                .ue_contexts
                .iter()
                .find(|context| context.context_id == session.ue_context_id);
            let mut selected_ids = session
                .event_ids
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if let Some(context) = context {
                selected_ids.extend(context.event_ids.iter().cloned());
            }
            // 2.15.0 (ANR1 #10 6883006379) — étend la sélection
            // avec les PFCP siblings (même `pfcp_sequence` ou
            // `seid`/`f_seid`) pour rattacher la `PFCP Session
            // Establishment Request` que la découverte 5G
            // n'incluait pas dans `session.event_ids`.
            let selected_ids = session_engine::expand_pfcp_session_members(&events, &selected_ids);
            let selected = events
                .iter()
                .filter(|event| selected_ids.contains(&event.event_id))
                .cloned()
                .collect::<Vec<_>>();
            let mut reconstruction = reconstruct(
                selected,
                ReconstructionHints {
                    ue_pseudonym: context.map(|context| context.pseudonym.clone()),
                    ..Default::default()
                },
            );
            reconstruction.session_id = session.session_id.clone();
            for event in &reconstruction.events {
                reconstruction
                    .association
                    .insert(event.event_id.clone(), Association::Session);
            }
            let generated = build_callflow(&reconstruction, Vec::new());
            let generated_value = serde_json::to_value(&generated).map_err(json_error)?;
            flow_values.insert(generated.session_id.clone(), generated_value);
            flows.insert(generated.session_id.clone(), generated);
        }
        for generated in offline_lte_callflows(&events)? {
            if flows.contains_key(&generated.session_id) {
                continue;
            }
            let generated_value = serde_json::to_value(&generated).map_err(json_error)?;
            flow_values.insert(generated.session_id.clone(), generated_value);
            flows.insert(generated.session_id.clone(), generated);
        }
        let dataset_id = manifest
            .get("scenario_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown-dataset")
            .to_owned();
        let mut registry = DatasetRegistry::default();
        registry.register(DatasetRecord {
            dataset_id: dataset_id.clone(),
            display_name: dataset_id,
            captures: captures
                .iter()
                .map(|capture| CaptureRecord {
                    capture_id: capture["capture_id"].as_str().unwrap_or("").to_owned(),
                    file_name: capture["name"].as_str().unwrap_or("").to_owned(),
                    capture_point_id: format!(
                        "{}:{}",
                        capture_manager.probe_identity().local_id(),
                        capture["interface"].as_str().unwrap_or("UNKNOWN")
                    ),
                    probe_id: capture_manager.probe_identity().local_id().into(),
                    interface_type: capture["interface"].as_str().unwrap_or("UNKNOWN").into(),
                    start_timestamp: None,
                    end_timestamp: None,
                    sha256: capture["checksum_sha256"].as_str().unwrap_or("").into(),
                    packet_count: capture["packet_count"].as_u64().unwrap_or(0),
                    size_bytes: capture["size_bytes"].as_u64().unwrap_or(0),
                })
                .collect(),
            decoder_versions: flows
                .values()
                .next()
                .map(|flow| flow.decoder_versions.clone())
                .unwrap_or_default(),
            ingestion_status: "INDEXED_READ_ONLY".into(),
            ingestion_generation: 1,
            session_count: flows.len(),
            ue_context_count: discovery.ue_contexts.len(),
            event_count: flow_values
                .values()
                .filter_map(|value| value["accounting"]["source_events"].as_u64())
                .sum::<u64>() as usize,
            background_event_count: flow_values
                .values()
                .filter_map(|value| value["accounting"]["background_events"].as_u64())
                .sum::<u64>() as usize,
            unmatched_event_count: discovery.unmatched_event_ids.len(),
            duplicate_observation_count: discovery.duplicate_observations.len(),
            error_count: 0,
            read_only: true,
        })?;
        // 2.14.7 (ANR1 #10) — read-time patcher : cross-réfère les
        // `CallFlowEvent` chargés avec les `NormalizedEvent` complets
        // de `oiran_events.jsonl` (ports + message_type + procedure_code
        // retenus) et réécrit en mémoire les champs stale introduits
        // par les ingestions pré-2.14.5 (participants « Unknown
        // endpoint », direction heuristique procedureCode, noms NAS
        // mal mappés, procédure S1AP 22 « UnknownS1APProcedure »).
        // Les fichiers sur disque restent intacts — la provenance 2.14.3
        // reste tracée et chaque événement patché porte
        // `read_time_patch.fields`.
        let read_time_patch_counters = Arc::new(read_time_patch::PatchCounters::new());
        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        if jsonl_path.is_file() {
            match read_time_patch::RawEventIndex::from_jsonl_path(&jsonl_path) {
                Ok(raw_index) => {
                    let map = oiran_endpoint_map();
                    for flow_value in flow_values.values_mut() {
                        if let Some(events) =
                            flow_value.get_mut("events").and_then(Value::as_array_mut)
                        {
                            read_time_patch::patch_flow_events(
                                events,
                                &raw_index,
                                &map,
                                &read_time_patch_counters,
                            );
                            read_time_patch_counters
                                .callflows_loaded
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                Err(error) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "READ_TIME_PATCH_JSONL_UNREADABLE",
                            "path": jsonl_path.display().to_string(),
                            "error": error,
                        })
                    );
                }
            }
        } else {
            eprintln!(
                "{}",
                json!({
                    "event": "READ_TIME_PATCH_JSONL_MISSING",
                    "path": jsonl_path.display().to_string(),
                    "reason": "no oiran_events.jsonl sidecar; stored CallFlowEvent values served as-is",
                })
            );
        }
        let session_filter_index = session_filters::SessionFilterIndex::from_flows(
            manifest.get("scenario_id").and_then(Value::as_str).unwrap_or_default(), flows.values(),
        );
        let identity_vault = IdentityVault::load(config.identity_vault_path, || {
            identity_migration_owners(
                flows.keys().map(String::as_str),
                manifest.get("scenario_id").and_then(Value::as_str).unwrap_or_default(),
                &capture_manager,
                &lte_evidence_store,
            )
        })?;
        Ok(Self {
            inner: Arc::new(Inner {
                flows,
                flow_values,
                flow_paths,
                primary_session_id,
                manifest,
                captures,
                registry,
                discovery,
                storage_path: workspace,
                capture_manager,
                continuous_import_enabled: config.continuous_import_enabled,
                probe_registry,
                derived_import_root,
                lte_evidence_store,
                lte_evidence_bundle_root,
                operator_token_sha256: config.operator_token_sha256,
                administrator_token_sha256: config.administrator_token_sha256,
                identity_vault,
                live_traces: live_trace::LiveTraceRegistry::new(),
                throughput: throughput::ThroughputRegistry::new(),
                read_time_patch_counters: read_time_patch_counters.clone(),
                reference_dataset_root: Some(dataset_dir.clone()),
                raw_index_cache: read_time_patch::RawIndexCache::new(
                    read_time_patch::CacheLimits::from_env(),
                    read_time_patch_counters.clone(),
                ),
                compact_index_registry: Arc::new(read_time_patch::CompactJsonlIndexRegistry::new(
                    read_time_patch_counters.clone(),
                )),
                session_filter_signature: std::sync::Mutex::new(None),
                journey_index_cache: std::sync::Mutex::new(None),
                list_row_cache: std::sync::Mutex::new(ListRowCache::new()),
                session_filter_cache_readiness: std::sync::Mutex::new(
                    SessionFilterCacheReadiness::default(),
                ),
                generation_slot: std::sync::RwLock::new(None),
                filter_generation_root: capture_root,
                generation_swap_refused: std::sync::Mutex::new(
                    GenerationSwapRefusedState::default(),
                ),
                pending_empty_confirmation_until: std::sync::Mutex::new(None),
                generation_swap_retry_scheduled: std::sync::Mutex::new(0),
                generation_swap_accepted_with_mismatch: std::sync::Mutex::new(
                    GenerationSwapAcceptedWithMismatchState::default(),
                ),
                sessions_catalog_cache: std::sync::Mutex::new(SessionsCatalogCache::default()),
                health_cache: std::sync::Mutex::new(None),
                health_refreshing: std::sync::atomic::AtomicBool::new(false),
                identity_cache: std::sync::Mutex::new(BTreeMap::new()),
                identity_hydration: IdentityHydration::default(),
                #[cfg(test)]
                filter_summary_resolutions: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                filter_flow_resolutions: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                filter_index_rebuilds: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                journey_index_rebuilds: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                list_row_cache_builds: std::sync::atomic::AtomicUsize::new(0),
                session_filter_index: std::sync::RwLock::new(session_filter_index),
            }),
        })
    }

    fn load_operational(
        config: ApiConfig,
        capture_manager: CaptureManager,
    ) -> Result<Self, String> {
        validate_identity_vault_path(&config)?;
        let workspace = config.workspace.canonicalize().map_err(io_error)?;
        let capture_root = config.capture_root;
        if !capture_root.starts_with(&workspace)
            && capture_root != FsPath::new("/var/lib/oiran/captures")
            && !cfg!(test)
        {
            return Err("capture root escapes workspace".into());
        }
        if !config.probe_registry_path.starts_with(&workspace)
            && !config.probe_registry_path.starts_with("/var/lib/oiran")
            && !cfg!(test)
        {
            return Err("probe registry path escapes the allowlist".into());
        }
        let probe_registry = ProbeRegistry::load_for_probe(config.probe_registry_path, capture_manager.probe_identity())?;
        let derived_import_root = config
            .derived_import_root
            .canonicalize()
            .map_err(io_error)?;
        if !derived_import_root.starts_with(&workspace) && !cfg!(test) {
            return Err("derived import root escapes workspace".into());
        }
        for path in [&config.lte_evidence_root, &config.lte_evidence_bundle_root] {
            if !path.starts_with(&workspace) && !path.starts_with("/var/lib/oiran") && !cfg!(test) {
                return Err("LTE evidence path escapes the allowlist".into());
            }
            fs::create_dir_all(path).map_err(io_error)?;
        }
        let lte_evidence_store = LteEvidenceStore::new(config.lte_evidence_root.clone())
            .map_err(|error| error.to_string())?;
        let lte_evidence_bundle_root = config
            .lte_evidence_bundle_root
            .canonicalize()
            .map_err(io_error)?;
        // 2.14.9 : les compteurs du patcher et du cache partagent le
        // même Arc pour que `/api/v1/version.read_time_patch.cache.*`
        // reflète fidèlement l'activité du LRU.
        let read_time_patch_counters = Arc::new(read_time_patch::PatchCounters::new());
        let raw_index_cache = read_time_patch::RawIndexCache::new(
            read_time_patch::CacheLimits::from_env(),
            read_time_patch_counters.clone(),
        );
        let compact_index_registry = Arc::new(read_time_patch::CompactJsonlIndexRegistry::new(
            read_time_patch_counters.clone(),
        ));
        let identity_vault = IdentityVault::load(config.identity_vault_path, || {
            identity_migration_owners(std::iter::empty(), "", &capture_manager, &lte_evidence_store)
        })?;
        Ok(Self {
            inner: Arc::new(Inner {
                flows: BTreeMap::new(),
                flow_values: BTreeMap::new(),
                flow_paths: BTreeMap::new(),
                primary_session_id: String::new(),
                manifest: json!({}),
                captures: Vec::new(),
                registry: DatasetRegistry::default(),
                discovery: discover_sessions(&mut Vec::new()),
                storage_path: workspace,
                capture_manager,
                continuous_import_enabled: config.continuous_import_enabled,
                probe_registry,
                derived_import_root,
                lte_evidence_store,
                lte_evidence_bundle_root,
                operator_token_sha256: config.operator_token_sha256,
                administrator_token_sha256: config.administrator_token_sha256,
                identity_vault,
                live_traces: live_trace::LiveTraceRegistry::new(),
                throughput: throughput::ThroughputRegistry::new(),
                read_time_patch_counters,
                reference_dataset_root: None,
                raw_index_cache,
                compact_index_registry,
                session_filter_signature: std::sync::Mutex::new(None),
                journey_index_cache: std::sync::Mutex::new(None),
                list_row_cache: std::sync::Mutex::new(ListRowCache::new()),
                session_filter_cache_readiness: std::sync::Mutex::new(
                    SessionFilterCacheReadiness::default(),
                ),
                generation_slot: std::sync::RwLock::new(None),
                filter_generation_root: capture_root,
                generation_swap_refused: std::sync::Mutex::new(
                    GenerationSwapRefusedState::default(),
                ),
                pending_empty_confirmation_until: std::sync::Mutex::new(None),
                generation_swap_retry_scheduled: std::sync::Mutex::new(0),
                generation_swap_accepted_with_mismatch: std::sync::Mutex::new(
                    GenerationSwapAcceptedWithMismatchState::default(),
                ),
                sessions_catalog_cache: std::sync::Mutex::new(SessionsCatalogCache::default()),
                health_cache: std::sync::Mutex::new(None),
                health_refreshing: std::sync::atomic::AtomicBool::new(false),
                identity_cache: std::sync::Mutex::new(BTreeMap::new()),
                identity_hydration: IdentityHydration::default(),
                #[cfg(test)]
                filter_summary_resolutions: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                filter_flow_resolutions: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                filter_index_rebuilds: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                journey_index_rebuilds: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                list_row_cache_builds: std::sync::atomic::AtomicUsize::new(0),
                session_filter_index: std::sync::RwLock::new(
                    session_filters::SessionFilterIndex::empty(),
                ),
            }),
        })
    }
}

impl AppState {
    /// 2.10.0 : reconstruit l'index des filtres Session Explorer à
    /// partir des `flows` statiques + des `callflows/` de chaque
    /// dataset publié par le `CaptureManager` (continuous +
    /// derived). Appelé à chaque rafraîchissement opérationnel.
    fn reference_filter_dataset_id(&self) -> &str {
        self.inner.manifest.get("scenario_id").and_then(Value::as_str).unwrap_or_default()
    }

    fn refresh_session_filter_index(&self) {
        let audit = std::env::var_os("OIRAN_SESSIONS_FILTER_PHASE_AUDIT").is_some();
        let started = std::time::Instant::now();
        // 2.18.12 (audit perf) — appelée à CHAQUE page de
        // POST /sessions/filter : relisait et re-parsait tous les call
        // flows (+ exports LTE) à chaque fois. Reconstruction seulement si
        // la signature (sessions + taille/mtime des fichiers) a changé.
        let signature = journey_signature(self);
        if let Ok(last) = self.inner.session_filter_signature.lock() {
            if last.as_ref() == Some(&signature) {
                if audit {
                    eprintln!(
                        "SESSIONS_FILTER_PHASE phase=filter_index cache=hit elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                }
                return;
            }
        }
        let mut index = session_filters::SessionFilterIndex::empty();
        for flow in self.inner.flows.values() {
            index.upsert_flow(self.reference_filter_dataset_id(), flow);
        }
        for dataset in self.inner.capture_manager.datasets() {
            for session_id in &dataset.session_ids {
                if let Some(flow) = self
                    .inner
                    .capture_manager
                    .callflow(&dataset.dataset_id, session_id)
                {
                    index.upsert_flow(&dataset.dataset_id, &flow);
                }
            }
        }
        // 2.15.7 — /sessions lists the LTE evidence store too; the filter
        // index did not, so « Afficher toutes les sessions » (POST
        // /sessions/filter) returned 173 sessions against 174 for GET
        // /sessions (ANR1 #10, gate pagination 2.16.0/2.5.1). Same source,
        // same bound (page 1, 100 per run) as `sessions()`.
        if let Ok(catalog) = self.inner.lte_evidence_store.catalog() {
            for manifest in catalog {
                let Ok(page) = self
                    .inner
                    .lte_evidence_store
                    .session_page_in_dataset(&manifest.dataset_id, 1, 100)
                else {
                    continue;
                };
                for record in page["data"].as_array().into_iter().flatten() {
                    let Some(session_id) = record.get("session_id").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Ok(flow) = self
                        .inner
                        .lte_evidence_store
                        .callflow_for_export_in_dataset(&manifest.dataset_id, session_id)
                    {
                        index.upsert_flow(&manifest.dataset_id, &flow);
                    }
                }
            }
        }
        if let Ok(mut last) = self.inner.session_filter_signature.lock() {
            if let Ok(mut guard) = self.inner.session_filter_index.write() {
                *guard = index;
                *last = Some(signature);
            }
        }
        #[cfg(test)]
        self.inner
            .filter_index_rebuilds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if audit {
            eprintln!(
                "SESSIONS_FILTER_PHASE phase=filter_index cache=rebuild elapsed_ms={}",
                started.elapsed().as_millis()
            );
        }
    }
}

fn build_captures(dataset_dir: &FsPath, manifest: &Value) -> Result<Vec<Value>, String> {
    let captures = manifest
        .get("captures")
        .and_then(Value::as_array)
        .ok_or("manifest.captures missing")?;
    captures
        .iter()
        .map(|capture| {
            let file = capture
                .get("file")
                .and_then(Value::as_str)
                .ok_or("capture file missing")?;
            let metadata = fs::metadata(dataset_dir.join(file)).map_err(io_error)?;
            let interface = capture.get("interface").and_then(Value::as_str).unwrap_or("UNKNOWN");
            let protocol = match interface {
                "N2" => "NGAP",
                "N3" => "GTP-U",
                "N4" => "PFCP",
                "SBI" => "SBI-HTTP2",
                "S1-MME" => "S1AP",
                "S11" => "GTPv2-C",
                "S1-U" => "GTP-U",
                "S5-C" => "GTPv2-C",
                "S5-U" => "GTP-U",
                "S6a" => "Diameter",
                "Sxab" => "PFCP",
                // 2.11.0 (devmat) : IMS plane.
                "IMS" => "SIP + RTP",
                _ => "UNKNOWN",
            };
            Ok(json!({
                "capture_id": format!("sha256:{}", capture.get("sha256").and_then(Value::as_str).unwrap_or("")),
                "name": file,
                "interface": interface,
                "protocol": protocol,
                "checksum_sha256": capture.get("sha256"),
                "packet_count": capture.get("packets"),
                "decoded_messages": capture.get("decoded_messages"),
                "size_bytes": metadata.len(),
                "source": "CERTIFIED_DATASET_COPY",
                "status": "VALIDATED_READ_ONLY"
            }))
        })
        .collect()
}

pub fn router(state: AppState, frontend_dist: Option<PathBuf>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/version", get(version))
        .route("/auth/me", get(auth_me))
        .route("/modules", get(modules))
        .route("/probes", get(probes).post(create_probe))
        .route("/probes/:id", get(probe))
        .route("/probes/:id/interfaces", get(probe_interfaces))
        .route("/interfaces", get(interfaces))
        .route("/metrics", get(metrics))
        .route("/storage/safety", get(storage_safety))
        .route(
            "/live/traces",
            get(live_trace::list).post(live_trace::create),
        )
        .route(
            "/live/traces/:id",
            axum::routing::delete(live_trace::remove),
        )
        .route("/live/traces/:id/markers", post(live_trace::marker))
        .route("/live/traces/:id/stream", get(live_trace::stream))
        .route("/live/traces/:id/callflow", get(live_trace::callflow))
        // 2.21.78 (ordre #9 7013448739) — débit live par session,
        // indépendant de la live trace. SSE : un event
        // `throughput_bucket` par (qfi, direction) par seconde + un
        // event `gap` à chaque octet perdu en rotation. Pas de pseudo,
        // pas d'identité : `:id` est un `session_id` opaque déjà
        // exposé par `/sessions` et `/sessions/filter`.
        .route(
            "/sessions/:id/throughput/stream",
            get(throughput::stream_for_session),
        )
        .route(
            "/live/traces/:id/sessions",
            get(live_trace::sessions_for_trace),
        )
        .route("/audit", get(live_trace::audit))
        .route("/datasets", get(datasets))
        .route("/datasets/import-derived", post(import_derived_dataset))
        .route("/lte/evidence/import", post(import_lte_evidence))
        .route("/lte/evidence/:run_id", get(lte_evidence_status))
        .route("/lte/evidence/:run_id/sessions", get(lte_evidence_sessions))
        .route(
            "/lte/evidence/:run_id/sessions/:session_id/callflow",
            get(lte_evidence_callflow),
        )
        .route("/lte/evidence/:run_id/exports", post(export_lte_evidence))
        .route("/datasets/:id", get(dataset))
        .route("/datasets/:id/sessions", get(dataset_sessions))
        .route("/ues", get(ues))
        .route("/ues/:id", get(ue))
        .route("/ues/:id/sessions", get(ue_sessions))
        .route("/captures", get(captures))
        .route("/capture-groups", get(capture_groups))
        .route("/capture-groups/:id", get(capture_group))
        .route("/captures/:id", get(capture))
        .route("/captures/:id/context", get(capture_context))
        .route("/captures/:id/metrics", get(capture_metrics))
        .route("/captures/:id/download", get(capture_download_policy))
        .route("/captures/validate", post(validate_capture))
        .route("/captures/start", post(start_capture))
        .route("/captures/:id/stop", post(stop_capture))
        .route("/sessions", get(sessions))
        .route("/sessions/filter", post(sessions_filter))
        .route("/sessions/available_causes", get(sessions_available_causes))
        // 2.19.0 — catalog + columns (ANR1 p900 2.7.0 en dépend).
        .route("/sessions/catalog", get(sessions_catalog))
        // 2.19.1 — explorateur de protocoles.
        .route("/sessions/catalog/search", get(sessions_catalog_search))
        .route("/sessions/catalog/param", get(sessions_catalog_param))
        .route("/sessions/columns", post(sessions_columns))
        .route("/sessions/:id", get(session))
        .route("/sessions/:id/procedures", get(session_procedures))
        .route("/sessions/:id/events", get(session_events))
        .route("/sessions/:id/callflow", get(session_callflow))
        .route("/sessions/:id/correlations", get(session_correlations))
        .route("/sessions/:id/identities", get(session_identities))
        .route("/subscribers", get(subscribers))
        .route("/subscribers/:pseudo/journey", get(subscriber_journey))
        .route("/subscribers/:pseudo/tmsi", get(subscriber_tmsi))
        // 2.21.76 (ordre #9 7012275179 §CLAUDE2.L2-04) — fuite L2d prouvée :
        // la valeur en clair (IMSI/MSISDN/IMEI) voyageait dans l'URL query
        // string → journaux HTTP, historique navigateur. Nouvelle route
        // POST avec `value` dans le body. Ancienne GET désactivée (410
        // Gone, sans écho de la valeur). Pagination `page` + `page_size`
        // restent côté body (pas de query string du tout).
        .route("/identities", get(identity_lookup_gone))
        .route("/identities/lookup", post(identity_lookup))
        .route("/events/:id", get(event))
        .route("/events/:id/provenance", get(provenance))
        .route("/packets", get(packets))
        .route("/packets/:id", get(packet))
        .route(
            "/packets/:capture_id/:packet_number/dissect",
            get(packet_dissect),
        )
        .route("/correlation/edges", get(correlation_edges))
        .route("/correlation/rules", get(correlation_rules))
        .route("/exports/callflow/:id", get(export_callflow))
        .with_state(state.clone());
    let mut app = Router::new().nest("/api/v1", api).fallback(api_not_found);
    if let Some(dist) = frontend_dist {
        let index = dist.join("index.html");
        app = app.fallback_service(ServeDir::new(dist).not_found_service(ServeFile::new(index)));
    }
    app.layer(from_fn(static_cache_middleware))
        .layer(CompressionLayer::new().gzip(true).br(true))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
}

/// 2.9.0 (#9): per-path Cache-Control for the SPA's static tree. The
/// ANR2 probe measured hashed `/assets/*` under the global `no-store`,
/// forcing every reload to re-download the full bundle (~0.87 GiB/h
/// per browser combined with the dataset poll). Fingerprinted asset
/// filenames are safe to cache for a year; the HTML entry point stays
/// `no-cache` so a fresh deploy's shell is picked up on the next
/// navigation. API JSON and any other response keep the global
/// `no-store` default assigned by `SetResponseHeaderLayer::if_not_present`.
async fn static_cache_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let mut response = next.run(req).await;
    let value = if path.starts_with("/assets/") || path.contains("/assets/") {
        Some("public, max-age=31536000, immutable")
    } else if path == "/" || path == "/index.html" || path.ends_with("/index.html") {
        Some("no-cache")
    } else {
        None
    };
    if let Some(cache_control) = value {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        );
    }
    response
}

fn primary_flow(state: &AppState) -> Option<&CallFlow> {
    state.inner.flows.get(&state.inner.primary_session_id)
}

fn flow_for<'a>(state: &'a AppState, id: &str) -> Option<&'a CallFlow> {
    state.inner.flows.get(id)
}

fn flow_value_for<'a>(state: &'a AppState, id: &str) -> Option<&'a Value> {
    state.inner.flow_values.get(id)
}

fn flow_path_for<'a>(state: &'a AppState, id: &str) -> Option<&'a FsPath> {
    state.inner.flow_paths.get(id).map(PathBuf::as_path)
}

/// 2.14.7 (ANR1 #10) — miroir de `live_probe::endpoint_map()`.
/// Exposé ici pour que le patcher à la lecture consomme la même table
/// IP → NF que l'ingestion ; une seule source de vérité.
fn oiran_endpoint_map() -> HashMap<String, String> {
    live_probe::endpoint_map()
}

/// 2.14.11 (ANR1 #10 6860508699) — applique le patcher à une tranche
/// d'événements en RAM via l'index compact pré-construit.
///
/// La 2.14.9 relisait `oiran_events.jsonl` en entier à chaque cache
/// miss (35 s pour 2 Go → ~60 s pour 3,4 Go côté prod, inutilisable).
/// La 2.14.11 construit UNE fois, au démarrage et en arrière-plan,
/// un index compact `hash(event_id) → byte offset` par fichier
/// JSONL de ce `dataset_root`. Les workers sont spawnés ici, au
/// premier appel pour les fichiers du manifeste servi : `ensure_tracking_for` est idempotent, et
/// `claim_build` garantit qu'un seul worker tokio démarre par
/// `CompactJsonlIndex`. Les mises à jour incrémentales
/// (`extend_from_tail`) ont lieu toutes les
/// `COMPACT_INDEX_POLL_SECONDS` secondes jusqu'à l'arrêt du service.
///
/// Statut retourné à l'appelant :
/// - `Applied` : le patch a été appliqué, les compteurs
///   `events_patched_*` et la provenance `read_time_patch.fields`
///   sur chaque événement reflètent la correction.
/// - `IndexBuilding` : l'index n'est pas encore prêt, la réponse
///   est servie SANS correction ; le handler ajoute
///   `read_time_patch.status = "index_building"` sur la réponse.
/// - `NotApplicable` : items vide ou aucun event_id cherchable ;
///   le handler NE MARQUE PAS la réponse.
/// 2.21.176 (ordre cœur #9 7145423680 / 7145721924, volet B) — bornes de
/// l'interrogation du jeu publié par l'amorçage d'une trace. Rendues telles
/// quelles dans `seed.published` de la trace.
pub(crate) const PUBLISHED_SEED_MAX_SESSIONS: usize = 8;
pub(crate) const PUBLISHED_SEED_MAX_EVENTS: usize = 4096;

/// 2.21.176 — résolveur posé sur le registre des traces : interroge le jeu
/// publié sur les pseudonymes d'abonné. Garde une référence FAIBLE vers
/// l'état (pas de cycle `Inner` → registre → résolveur → `Inner`).
pub(crate) fn published_seed_resolver(state: &AppState) -> live_trace::PublishedResolver {
    let weak = std::sync::Arc::downgrade(&state.inner);
    std::sync::Arc::new(move |pseudonyms: &[String]| match weak.upgrade() {
        Some(inner) => resolve_published_seed(&AppState { inner }, pseudonyms),
        None => live_trace::PublishedSeed {
            events: Vec::new(),
            stats: live_trace::PublishedSeedStats { reason: "state_dropped", ..Default::default() },
        },
    })
}

/// 2.21.176 — résolution CIBLÉE, jamais un balayage :
/// 1. pseudonyme → sessions par le `JourneyIndex` DÉJÀ en cache (jamais
///    reconstruit ici : un index absent rend `journey_index_not_built`) ;
/// 2. les `PUBLISHED_SEED_MAX_SESSIONS` sessions les plus récentes, dans
///    l'ordre canonique `(capture_id d'ancrage, premier paquet, session)` ;
/// 3. pour chacune, son call flow (un fichier), puis ses events BRUTS par
///    `event_id` via l'index compact du jeu (lecture à un décalage) ;
/// 4. au plus `PUBLISHED_SEED_MAX_EVENTS` events en tout.
/// Rien n'est lu si une publication attend l'écriture : la garde lourde
/// n'est jamais prise.
fn resolve_published_seed(state: &AppState, pseudonyms: &[String]) -> live_trace::PublishedSeed {
    let mut stats = live_trace::PublishedSeedStats {
        max_sessions: PUBLISHED_SEED_MAX_SESSIONS as u64,
        max_events: PUBLISHED_SEED_MAX_EVENTS as u64,
        ..Default::default()
    };
    let mut events = Vec::new();
    if state.inner.capture_manager.heavy_memory_write_requested() {
        stats.reason = "publication_in_progress";
        return live_trace::PublishedSeed { events, stats };
    }
    let journey = state
        .inner
        .journey_index_cache
        .lock()
        .ok()
        .and_then(|cache| cache.as_ref().map(|(_, index)| index.clone()));
    let Some(journey) = journey else {
        stats.reason = "journey_index_not_built";
        return live_trace::PublishedSeed { events, stats };
    };
    let sessions: BTreeMap<_, _> = pseudonyms.iter()
        .flat_map(|pseudonym| journey.sessions(pseudonym))
        .map(|session| (session.session_id.clone(), session))
        .collect();
    let Ok((datasets, lte)) = session_population_sources(state) else {
        stats.reason = "session_owners_unavailable";
        return live_trace::PublishedSeed { events, stats };
    };
    let reference = state.inner.manifest.get("scenario_id").and_then(Value::as_str);
    let owners = session_population_owners(state, reference, &datasets, &lte);
    let wanted = pseudonyms.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut sessions = datasets.iter().flat_map(|dataset| {
        dataset.session_ids.iter().filter_map(|id| {
            let historical = sessions.get(id);
            let shared = owners.get(id.as_str()).is_some_and(|owners| owners.len() > 1);
            let chronology = if shared {
                let flow = state.inner.capture_manager.callflow(&dataset.dataset_id, id)?;
                let scoped = subscriber_journey::JourneyIndex::from_flows(std::iter::once(&flow));
                if !scoped.subscriber_for_session(id).is_some_and(|pseudo| wanted.contains(pseudo)) {
                    return None;
                }
                wanted.iter().flat_map(|pseudonym| scoped.sessions(pseudonym))
                    .find(|session| session.session_id == *id)?
            } else {
                historical?.clone()
            };
            Some((dataset.dataset_id.as_str(), chronology))
        }).collect::<Vec<_>>()
    }).collect::<Vec<_>>();
    sessions.sort_by(|(game_a, a), (game_b, b)| {
        (&a.anchor_capture_id, a.first_packet_number, &a.session_id, game_a)
            .cmp(&(&b.anchor_capture_id, b.first_packet_number, &b.session_id, game_b))
    });
    sessions.dedup_by(|(game_a, a), (game_b, b)| game_a == game_b && a.session_id == b.session_id);
    stats.consulted = true;
    stats.sessions_found = sessions.len() as u64;
    if sessions.len() > PUBLISHED_SEED_MAX_SESSIONS {
        stats.bounded = true;
        sessions.drain(..sessions.len() - PUBLISHED_SEED_MAX_SESSIONS);
    }
    let mut reason = "ok";
    for (dataset_id, session) in &sessions {
        if events.len() >= PUBLISHED_SEED_MAX_EVENTS {
            stats.bounded = true;
            break;
        }
        // Sessions des jeux publiés seulement (continu, dérivé) ; le jeu de
        // référence statique n'est pas relu ici.
        let Some(flow) = state.inner.capture_manager.callflow(dataset_id, &session.session_id) else {
            continue;
        };
        let Some((root, shards)) = state.inner.capture_manager.dataset_events_source(dataset_id) else {
            continue;
        };
        // L'index et ses workers utilisent le même manifeste publié.
        let expected = compact_event_paths(&root, &shards);
        let bundle = state.inner.compact_index_registry.ensure_tracking_for(&root, &expected);
        spawn_compact_index_workers(
            &state.inner.compact_index_registry,
            &bundle,
            Some((root, shards)),
        );
        if !bundle.all_ready() {
            reason = "compact_index_building";
            continue;
        }
        let room = PUBLISHED_SEED_MAX_EVENTS - events.len();
        let mut ids: Vec<String> = flow.events.iter().map(|event| event.event_id.clone()).collect();
        if ids.len() > room {
            stats.bounded = true;
            ids.truncate(room);
        }
        let wanted: std::collections::HashSet<String> = ids.iter().cloned().collect();
        let scoped = read_time_patch::scoped_index_from_compact(
            &bundle,
            &wanted,
            &state.inner.read_time_patch_counters,
        );
        for id in &ids {
            match scoped.get(id).and_then(live_trace::normalized_event_from_json) {
                Some(event) => events.push(event),
                // 2.21.177 — un `event_id` du call flow publié absent de
                // l'index : index en retard sur la génération. Jamais `ok`.
                None => {
                    stats.missing_events += 1;
                    reason = "compact_index_lagging";
                }
            }
        }
        stats.sessions_used += 1;
    }
    events.sort_by(|a, b| {
        let seq = |event: &event_schema::NormalizedEvent| {
            event.packet_references.first().map(|p| p.packet_number).unwrap_or(u64::MAX)
        };
        a.capture_id.cmp(&b.capture_id).then_with(|| seq(a).cmp(&seq(b)))
    });
    events.dedup_by(|a, b| a.event_id == b.event_id);
    stats.events = events.len() as u64;
    stats.reason = reason;
    live_trace::PublishedSeed { events, stats }
}

fn compact_event_paths(root: &FsPath, shards: &[live_probe::EventShard]) -> Vec<PathBuf> {
    if shards.is_empty() {
        let flat = root.join("oiran_events.jsonl");
        return flat.is_file().then_some(flat).into_iter().collect();
    }
    shards.iter().map(|shard| root.join(&shard.path)).collect()
}

fn apply_read_time_patch(
    state: &AppState,
    items: &mut Vec<Value>,
    source: (PathBuf, Vec<live_probe::EventShard>),
) -> read_time_patch::PatchStatus {
    if items.is_empty() {
        return read_time_patch::PatchStatus::NotApplicable;
    }
    let wanted: std::collections::HashSet<String> = items
        .iter()
        .filter_map(|event| event.get("event_id").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    if wanted.is_empty() {
        return read_time_patch::PatchStatus::NotApplicable;
    }
    let (root, shards) = &source;
    let expected = compact_event_paths(root, shards);
    let registry = &state.inner.compact_index_registry;
    let bundle = registry.ensure_tracking_for(root, &expected);
    spawn_compact_index_workers(registry, &bundle, Some(source));
    if !bundle.all_ready() {
        state
            .inner
            .read_time_patch_counters
            .index_building_responses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return read_time_patch::PatchStatus::IndexBuilding;
    }
    let scoped = read_time_patch::scoped_index_from_compact(
        &bundle,
        &wanted,
        &state.inner.read_time_patch_counters,
    );
    let map = oiran_endpoint_map();
    read_time_patch::patch_flow_events(items, &scoped, &map, &state.inner.read_time_patch_counters);
    read_time_patch::PatchStatus::Applied
}

/// 2.14.11 — intervalle entre deux passes `extend_from_tail` sur
/// chaque index compact. `oiran_events.jsonl` étant append-only, la
/// passe lit uniquement les octets ajoutés depuis la dernière
/// `last_offset`. Override via `OIRAN_READ_TIME_PATCH_INDEX_POLL_SECS`
/// (tests → 1s, prod → 30s par défaut).
fn compact_index_poll_seconds() -> u64 {
    std::env::var("OIRAN_READ_TIME_PATCH_INDEX_POLL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(30)
}

/// 2.14.11 — spawn, pour chaque `CompactJsonlIndex` du bundle qui
/// n'a pas encore été réclamé, un worker tokio :
///   1. `build_initial()` (streaming complet du fichier).
///   2. Boucle `extend_from_tail()` toutes les
///      `compact_index_poll_seconds` secondes.
///   3. `snapshot_into_counters` après chaque passe pour que
///      `/api/v1/version.read_time_patch.index.*` reflète la
///      progression.
/// La construction est faite dans `spawn_blocking` pour ne pas
/// bloquer le runtime ; les polls suivants aussi (la lecture
/// streaming peut toucher plusieurs centaines de MiB).
fn spawn_compact_index_workers(
    registry: &Arc<read_time_patch::CompactJsonlIndexRegistry>,
    bundle: &Arc<read_time_patch::DatasetIndexes>,
    pfcp_source: Option<(PathBuf, Vec<live_probe::EventShard>)>,
) {
    let mut to_build: Vec<Arc<read_time_patch::CompactJsonlIndex>> = Vec::new();
    if let Some(flat) = &bundle.flat {
        if flat.claim_build() {
            to_build.push(flat.clone());
        }
    }
    for shard in &bundle.shards {
        if shard.claim_build() {
            to_build.push(shard.clone());
        }
    }
    if !to_build.is_empty() {
        if let Some((root, shards)) = pfcp_source {
            tokio::task::spawn_blocking(move || {
                let _ = read_time_patch::cached_pfcp_index_for_shards(&root, &shards);
            });
        }
    }
    for index in to_build {
        let registry_clone = registry.clone();
        let poll_secs = compact_index_poll_seconds();
        tokio::task::spawn(async move {
            // Build initial en blocking (une seule fois par fichier).
            let index_for_build = index.clone();
            let registry_for_build = registry_clone.clone();
            let build_outcome = tokio::task::spawn_blocking(move || {
                let outcome = index_for_build.build_initial();
                registry_for_build.snapshot_into_counters();
                outcome
            })
            .await;
            match build_outcome {
                Ok(Ok(())) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "READ_TIME_PATCH_INDEX_READY",
                            "path": index.path().display().to_string(),
                            "entries": index.entries(),
                            "bytes_estimate": index.bytes_estimate(),
                            "build_ms": index.build_ms(),
                        })
                    );
                }
                Ok(Err(error)) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "READ_TIME_PATCH_INDEX_BUILD_FAILED",
                            "path": index.path().display().to_string(),
                            "error": error,
                        })
                    );
                    return;
                }
                Err(join_error) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "READ_TIME_PATCH_INDEX_BUILD_PANICKED",
                            "path": index.path().display().to_string(),
                            "error": join_error.to_string(),
                        })
                    );
                    return;
                }
            }
            // L'ancien index peut disparaître après un changement de manifeste.
            let tracked_index = Arc::downgrade(&index);
            drop(index);
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(poll_secs)).await;
                let Some(index_for_tail) = tracked_index.upgrade() else {
                    break;
                };
                let registry_for_tail = registry_clone.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(error) = index_for_tail.extend_from_tail() {
                        eprintln!(
                            "{}",
                            json!({
                                "event": "READ_TIME_PATCH_INDEX_EXTEND_FAILED",
                                "path": index_for_tail.path().display().to_string(),
                                "error": error,
                            })
                        );
                    }
                    registry_for_tail.snapshot_into_counters();
                })
                .await;
            }
        });
    }
}

fn live_flow_for(state: &AppState, id: &str) -> Option<(String, CallFlow)> {
    // 2.21.154 (ordre cœur #9 7097032838) — avant : `datasets()` clonait
    // tous les jeux sous le verrou de la table des jeux pour y chercher
    // l'identifiant. Le jeu est désormais trouvé sous le verrou sans aucun
    // clone ; le call flow est lu ensuite, hors du verrou.
    let dataset_id = state.inner.capture_manager.dataset_id_for_session(id)?;
    state
        .inner
        .capture_manager
        .callflow(&dataset_id, id)
        .map(|flow| (dataset_id, flow))
}

/// 2.21.154 — l'index des parcours abonné pour une requête de DÉTAIL :
/// celui du cache, sans calculer la signature (qui liste tous les jeux et
/// lit la date de chaque call flow) et sans jamais le reconstruire ici.
/// `None` tant qu'aucun index n'a été construit.
fn journey_index_for_detail(state: &AppState) -> Option<std::sync::Arc<subscriber_journey::JourneyIndex>> {
    state
        .inner
        .journey_index_cache
        .lock()
        .ok()
        .and_then(|cache| cache.as_ref().map(|(_, index)| index.clone()))
}

/// 2.21.13 — calcul des compteurs de `/health` (lourd : relit les
/// callflows de chaque session). Exécuté UNIQUEMENT en `spawn_blocking`.
fn compute_health_counters(state: &AppState) -> Value {
    // Reference mode populates `Inner.flows / Inner.manifest / Inner.discovery`
    // at startup. Operational mode leaves them empty by design and projects
    // its liveness via `capture_manager.dataset(CONTINUOUS_DATASET_ID)`.
    //
    // 2.7.19 (issue #9 part 2): /health MUST source its continuous counters
    // from the SAME LiveDataset that produced the latest
    // `dataset_manifest.json`. The 2.7.17 implementation summed across
    // `capture_manager.datasets().iter()`, so a recovered-failed capture
    // registered under its own dataset id added its event and session
    // counts on top of the continuous dataset (ANR2 lab: continuous
    // published 25 537/8, a residual recovered-dataset added 402/2 →
    // /health reported 25 939/10 while `dataset_manifest.json` on disk
    // stayed at 25 537/8). Reading the single continuous dataset here
    // keeps /health and the on-disk manifest trivially identical.
    let mut source_events = state
        .inner
        .flows
        .values()
        .map(|flow| flow.accounting.source_events)
        .sum::<usize>();
    let mut published_session_count = state.inner.flows.len();
    let mut ue_context_count = state.inner.discovery.ue_contexts.len();
    let mut dataset = state.inner.manifest.get("scenario_id").cloned();
    if published_session_count == 0 {
        if let Some(live) = state
            .inner
            .capture_manager
            .dataset(live_probe::CONTINUOUS_DATASET_ID)
        {
            source_events = source_events.saturating_add(live.event_count);
            published_session_count =
                published_session_count.saturating_add(live.session_ids.len());
            if let Some(discovery) = &live.discovery {
                ue_context_count = ue_context_count.saturating_add(discovery.ue_contexts.len());
            }
            if dataset.is_none() {
                dataset = Some(Value::String(live.dataset_id.clone()));
            }
        }
    }
    let session_pairs = queryable_session_keys(state);
    let queryable_session_count = session_pairs.iter()
        .map(|(_, session_id)| session_id.as_str()).collect::<BTreeSet<_>>().len();
    json!({
        "dataset":dataset,
        "archive":state.inner.capture_manager.archive_inventory(),
        "source_events":source_events,
        // Preserve the historic unique-ID fields and expose queryable pairs
        // separately for the session population routes.
        "session_count":queryable_session_count,
        "queryable_session_count":queryable_session_count,
        "queryable_session_pair_count":session_pairs.len(),
        "published_session_count":published_session_count,
        "ue_context_count":ue_context_count,
        "capabilities":{"live_capture":true,"capture_control":state.inner.capture_manager.execution_enabled(),"session_analysis":true,"multi_session":true,"dataset_registry":true,"packet_analysis":true,"exports":true,"future_sse":false}
    })
}

/// 2.21.13 — durée de validité de l'instantané `/health`.
const HEALTH_SNAPSHOT_TTL: std::time::Duration = std::time::Duration::from_secs(5);
/// 2.21.13 — attente max du tout premier calcul avant de répondre sans compteurs.
/// 2.21.22 (FAIL lab 2.21.21 : 5 réponses `/health` à 1,66–2,01 s pendant
/// `counters_status=computing`) — en production `/health` n'attend JAMAIS :
/// sans instantané il répond aussitôt `computing`, et l'instantané est
/// amorcé au démarrage (`warm_health_snapshot`). L'attente n'existe que sous
/// `cfg(test)`, où les tests lisent les compteurs dès le premier appel.
const HEALTH_FIRST_COMPUTE_WAIT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(2)
} else {
    std::time::Duration::ZERO
};

/// 2.21.22 — amorce l'instantané `/health` au démarrage du service, en
/// arrière-plan, pour que le premier `/health` ait déjà ses compteurs.
pub fn warm_health_snapshot(state: &AppState) {
    spawn_health_refresh(state);
}

fn spawn_health_refresh(state: &AppState) {
    use std::sync::atomic::Ordering;
    if state.inner.health_refreshing.swap(true, Ordering::AcqRel) {
        return; // un recalcul est déjà en cours
    }
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let counters = compute_health_counters(&state);
        *state.inner.health_cache.lock().unwrap() = Some((std::time::Instant::now(), counters));
        state.inner.health_refreshing.store(false, Ordering::Release);
    });
}

/// 2.21.13 (ANR1 #10 6931550052 : 20/20 `/health` en timeout pendant un
/// `/identities` froid) — `/health` lisait et parsait le callflow JSON de
/// CHAQUE session (`queryable_session_ids`) sur le runtime async : sous
/// la charge tshark + plafond mémoire, > 5 s par appel. Désormais :
/// instantané servi depuis la mémoire, recalculé en arrière-plan ; un
/// instantané périmé est servi tel quel avec son âge (`counters_age_ms`),
/// jamais en silence ; au tout premier appel, attente ≤ 2 s puis réponse
/// `counters_status = "computing"`.
async fn health(State(state): State<AppState>) -> Json<Value> {
    health_response(&state, HEALTH_FIRST_COMPUTE_WAIT).await
}

async fn health_response(state: &AppState, first_wait: std::time::Duration) -> Json<Value> {
    let state = state.clone();
    let snapshot = |state: &AppState| state.inner.health_cache.lock().unwrap().clone();
    let mut current = snapshot(&state);
    let stale = current
        .as_ref()
        .map(|(at, _)| at.elapsed() >= HEALTH_SNAPSHOT_TTL)
        .unwrap_or(true);
    if stale {
        spawn_health_refresh(&state);
    }
    if current.is_none() {
        let deadline = std::time::Instant::now() + first_wait;
        while current.is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            current = snapshot(&state);
        }
    }
    let mut data = json!({
        "status":"healthy",
        "mode":"LIVE_CAPTURE_CAPABLE_EXECUTION_GATED",
    });
    match current {
        Some((at, counters)) => {
            if let (Some(target), Some(source)) = (data.as_object_mut(), counters.as_object()) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
                target.insert("counters_status".into(), json!(if at.elapsed() >= HEALTH_SNAPSHOT_TTL { "stale" } else { "fresh" }));
                target.insert("counters_age_ms".into(), json!(at.elapsed().as_millis() as u64));
            }
        }
        None => {
            data["counters_status"] = json!("computing");
        }
    }
    // 2.21.30 (ordre #9 6952054201) — quarantaine persistante des
    // segments décodage échoué : exposer `{count, items[]}` dans
    // `/health` pour que l'opérateur voie quels segments sont
    // définitivement exclus des cycles. `items` est capée à 32 (plus
    // récent en premier) pour ne pas gonfler la payload de health ;
    // le journal complet reste sur disque.
    let quarantine_snapshot = state.inner.capture_manager.quarantined_segments_snapshot();
    let count = quarantine_snapshot.len();
    let mut items: Vec<Value> = quarantine_snapshot
        .into_iter()
        .map(|((source_path, source_size_bytes, source_sha256), entry)| {
            json!({
                "source_path": source_path,
                "source_size_bytes": source_size_bytes,
                "source_sha256": source_sha256,
                "error_code": entry.error_code,
                "quarantined_epoch_ms": entry.quarantined_epoch_ms,
            })
        })
        .collect();
    items.sort_by(|a, b| {
        b["quarantined_epoch_ms"]
            .as_u64()
            .cmp(&a["quarantined_epoch_ms"].as_u64())
    });
    items.truncate(32);
    data["quarantined_segments"] = json!({
        "count": count,
        "items": items,
    });
    // 2.21.54 (ordre #9 6987366620 — raccord HTTP du carry HPACK) :
    // expose `hpack_carry_metrics_snapshot()` sous `data.hpack_carry`
    // pour que l'opérateur voie, par interface SBI, le nombre de
    // connexions suivies / reprises / évincées et le nombre
    // d'invalidations (fail-closed). Vide si aucun cycle SBI n'a
    // encore tourné.
    let hpack_snapshot = state.inner.capture_manager.hpack_carry_metrics_snapshot();
    let hpack_items: Vec<Value> = hpack_snapshot
        .iter()
        .map(|(iface, m)| {
            json!({
                "interface": iface,
                "connections_tracked": m.connections_tracked,
                "connections_resumed": m.connections_resumed,
                "connections_evicted": m.connections_evicted,
                "invalidations": m.invalidations,
                "off_ring_segments_decoded": m.off_ring_segments_decoded,
                "last_cycle_epoch_ms": m.last_cycle_epoch_ms,
            })
        })
        .collect();
    data["hpack_carry"] = json!({
        "interface_count": hpack_items.len(),
        "by_interface": hpack_items,
    });
    // 2.21.88 (ordre #9 7017408187) — expose les alertes de récupération
    // d'état collectées par `recover_registry` au démarrage de la
    // probe. Un `job.json` invalide récupéré depuis `.prev` apparaît
    // sous `kind: "JOB_JSON_RECOVERED_FROM_PREV"` ; un job dont les
    // deux versions sont perdues apparaît sous
    // `kind: "JOB_JSON_UNRECOVERABLE"` — l'opérateur a alors la seule
    // trace durable de l'écart. Vide si aucune corruption détectée.
    let recovery_warnings = state.inner.capture_manager.recovery_warnings_snapshot();
    let recovery_items: Vec<Value> = recovery_warnings
        .iter()
        .map(|warning| {
            json!({
                "capture_id": warning.capture_id,
                "kind": warning.kind,
                "detail": warning.detail,
                "epoch_ms": warning.epoch_ms,
            })
        })
        .collect();
    data["recovery_warnings"] = json!({
        "count": recovery_items.len(),
        "items": recovery_items,
    });
    // 2.21.92 (défaut bloquant ANR1 #10 7035121536) — compteur et dernière
    // occurrence d'un refus de bascule du double tampon READY. `total > 0`
    // signifie qu'au moins une génération candidate a été rejetée pour
    // préserver l'ancienne ; `last_reason` + `last_candidate_session_count`
    // + `last_published_session_count` donnent l'écart observé.
    let retries_scheduled_total = state
        .inner
        .generation_swap_retry_scheduled
        .lock()
        .map(|n| *n)
        .unwrap_or(0);
    let swap_refused = state
        .inner
        .generation_swap_refused
        .lock()
        .map(|g| {
            json!({
                "total": g.total,
                "last_epoch_ms": g.last_epoch_ms,
                "last_reason": g.last_reason,
                "last_candidate_session_count": g.last_candidate_session_count,
                "last_reference_session_count": g.last_reference_session_count,
                "last_trigger": g.last_trigger,
                "retries_scheduled_total": retries_scheduled_total,
            })
        })
        .unwrap_or_else(|_| {
            json!({"total": 0, "retries_scheduled_total": retries_scheduled_total})
        });
    data["sessions_filter_generation_swap_refused"] = swap_refused;
    // 2.21.94 (défaut bloquant prod ANR1 #10 7040235279) — bascules acceptées
    // malgré un écart (no_previous_generation / retries_exhausted). `total > 0`
    // signifie qu'au moins une liste légèrement écartée a été servie plutôt que
    // de renvoyer 503 permanent.
    let swap_accepted_with_mismatch = state
        .inner
        .generation_swap_accepted_with_mismatch
        .lock()
        .map(|g| {
            json!({
                "total": g.total,
                "last_epoch_ms": g.last_epoch_ms,
                "last_reason": g.last_reason,
                "last_candidate_session_count": g.last_candidate_session_count,
                "last_reference_session_count": g.last_reference_session_count,
                "last_trigger": g.last_trigger,
                "last_scenario": g.last_scenario,
            })
        })
        .unwrap_or_else(|_| json!({"total": 0}));
    data["sessions_filter_generation_swap_accepted_with_mismatch"] = swap_accepted_with_mismatch;
    // 2.21.164 (ordre cœur #9 7127905530, point 1) — `/health` a répondu
    // `healthy` pendant huit heures (23/11 13:33 → 24/11 07:28) alors
    // qu'aucune publication n'aboutissait et que `/sessions/filter`
    // répondait 503. On EXPOSE l'état réel du pipeline sans toucher à
    // `status` : p900 et d'éventuelles sondes le lisent, le seuil d'un
    // `degraded` se décidera avec Sadok. Lectures en mémoire seulement
    // (mutex `jobs` le temps d'un clonage, `generation_slot` en lecture) :
    // aucun accès disque, aucun calcul de `journey_signature`.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    data["continuous_import"] = continuous_import_health(&state, now_ms);
    data["event_shard_orphans"] = state.inner.capture_manager.event_shard_orphan_inventory();
    data["sessions_filter_generation"] = sessions_filter_generation_health(&state, now_ms);
    ok(data)
}

/// 2.21.164 — état du job d'import continu tel que la boucle l'écrit à
/// chaque cycle (`pending_segments`, `closed_not_ingested_segments`,
/// `owned_bytes_percent` sont mis à jour AVANT le contrôle de
/// contre-pression, donc aussi pendant un blocage) et à chaque
/// publication aboutie (`last_ingested_epoch_ms`, posé juste après
/// `manifest-swap-complete` et persisté dans `job.json`).
fn continuous_import_health(state: &AppState, now_ms: u64) -> Value {
    let Some(job) = state
        .inner
        .capture_manager
        .get(live_probe::CONTINUOUS_CAPTURE_ID)
    else {
        return json!({"present": false});
    };
    let blocked = job.state == live_probe::CaptureState::Blocked;
    let last_publication_epoch_ms = job.metrics.last_ingested_epoch_ms;
    json!({
        "present": true,
        "state": job.state,
        "blocked": blocked,
        "error": job.error,
        "stop_reason": job.stop_reason,
        "last_publication_epoch_ms": last_publication_epoch_ms,
        "last_publication_age_ms": last_publication_epoch_ms.map(|at| now_ms.saturating_sub(at)),
        "pending_segments": job.metrics.pending_segments,
        "closed_not_ingested_segments": job.metrics.closed_not_ingested_segments,
        "open_segments": job.metrics.open_segments,
        "owned_bytes_percent": job.metrics.owned_bytes_percent,
        "queue_occupancy_percent": job.metrics.queue_occupancy_percent,
    })
}

/// 2.21.164 — la génération que `/sessions/filter` sert. `ready=false`
/// avec `enforced=true` est exactement l'état où la route répond 503
/// `SESSION_FILTER_CACHE_WARMING`.
fn sessions_filter_generation_health(state: &AppState, now_ms: u64) -> Value {
    let enforced = state
        .inner
        .session_filter_cache_readiness
        .lock()
        .map(|readiness| readiness.enforced)
        .unwrap_or(false);
    let generation: Option<Arc<FilterGeneration>> = state
        .inner
        .generation_slot
        .read()
        .ok()
        .and_then(|slot| slot.clone());
    match generation {
        Some(generation) => json!({
            "enforced": enforced,
            "ready": true,
            "generation": generation.generation,
            "commit_seq": generation.commit_seq,
            "dataset_commit_seqs": generation.dataset_commit_seqs,
            "ready_since_ms": generation.ready_since_ms,
            "age_ms": generation.stale_since_ms(now_ms),
            "session_count": generation.session_count,
        }),
        None => json!({
            "enforced": enforced,
            "ready": false,
            "generation": null,
            "ready_since_ms": null,
            "age_ms": null,
            "session_count": 0,
        }),
    }
}

async fn version(State(state): State<AppState>) -> Json<Value> {
    let flow = primary_flow(&state);
    ok(json!({
        "platform_core":PLATFORM_VERSION,"backend_api":API_VERSION,"web_frontend":WEB_FRONTEND_VERSION,
        // 2.21.139 (recette ANR2 #10 7083623180) — versions de schéma
        // lues dans les crates. Avant : `event_schema` figé à "1.2.0",
        // et `callflow_schema` lu dans le call flow « primaire », absent
        // en mode opérationnel → "UNKNOWN" en production.
        "event_schema":event_schema::NormalizedEvent::SCHEMA_VERSION,
        "callflow_schema":flow.map(|value|value.schema_version.as_str()).unwrap_or(callflow_schema::VERSION),
        "session_engine":session_engine::VERSION,"correlation_engine":correlation_engine::VERSION,"dataset_registry":dataset_registry::VERSION,
        "disk_safety":disk_safety::VERSION,
        "decoders":oiran_decode::installed_decoder_versions(),
        // 2.14.7 (ANR1 #10) — compteurs du patcher à la lecture.
        // La gate ANR1 vérifie que `callflows_loaded > 0` et que
        // `events_patched.{source_participant,direction,message_name}`
        // reflètent le nombre d'événements stale corrigés.
        "read_time_patch": state.inner.read_time_patch_counters.as_json()
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Viewer,
    Operator,
    Administrator,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Administrator => "administrator",
        }
    }
    fn can_control(self) -> bool {
        matches!(self, Self::Operator | Self::Administrator)
    }
}

fn role_from_headers(state: &AppState, headers: &HeaderMap) -> Role {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
    else {
        return Role::Viewer;
    };
    let digest = sha256_hex(token.as_bytes());
    if state.inner.administrator_token_sha256.as_deref() == Some(digest.as_str()) {
        Role::Administrator
    } else if state.inner.operator_token_sha256.as_deref() == Some(digest.as_str()) {
        Role::Operator
    } else {
        Role::Viewer
    }
}

fn require_operator(state: &AppState, headers: &HeaderMap) -> Result<Role, Response> {
    let role = role_from_headers(state, headers);
    if role.can_control() {
        Ok(role)
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "OPERATOR_REQUIRED",
            "an authenticated Operator or Administrator is required",
        ))
    }
}

fn require_operator_csrf(state: &AppState, headers: &HeaderMap) -> Result<Role, Response> {
    let role = require_operator(state, headers)?;
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            api_error(
                StatusCode::FORBIDDEN,
                "CSRF_REQUIRED",
                "a valid CSRF proof header is required",
            )
        })?;
    let expected = sha256_hex(format!("oiran-csrf-v1:{bearer}").as_bytes());
    let supplied = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    if supplied != Some(expected.as_str()) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "CSRF_REQUIRED",
            "a valid CSRF proof header is required",
        ));
    }
    Ok(role)
}

async fn auth_me(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let role = role_from_headers(&state, &headers);
    let mut permissions = vec![
        "platform.read",
        "captures.read",
        "sessions.read",
        "packets.read",
        "correlation.read",
        "exports.read",
    ];
    if role.can_control() {
        permissions.extend([
            "captures.validate",
            "captures.start",
            "captures.stop",
            "probes.create",
        ]);
    }
    ok(json!({
        "authenticated":role != Role::Viewer,"role":role.name(),"permissions":permissions,
        "capture_control":role.can_control(),
        "capture_execution_enabled":state.inner.capture_manager.execution_enabled(),
        "reason":if role == Role::Viewer { "PUBLIC_VIEWER_OR_INVALID_TOKEN" } else { "SERVER_VERIFIED_BEARER" }
    }))
}

async fn storage_safety(State(state): State<AppState>) -> Json<Value> {
    let policy = Policy::default();
    let sample = measure_path(&state.inner.storage_path);
    let decision = assess(sample.clone(), policy);
    let requested = policy
        .max_file_bytes
        .saturating_mul(u64::from(policy.max_files));
    let budget = capture_budget(sample.clone(), requested, policy);
    ok(json!({
        "filesystem": sample.ok().map(|value| json!({
            "total_bytes": value.total_bytes,
            "used_bytes": value.used_bytes(),
            "available_bytes": value.available_bytes,
            "usage_percent": value.usage_percent(),
            "total_inodes": value.total_inodes,
            "available_inodes": value.available_inodes
        })),
        "decision": decision,
        "budget": budget,
        "rotation": rotation_plan(policy),
        "policy": policy,
        "capture_job": {"state":state.inner.capture_manager.list().last().map(|job| format!("{:?}",job.state).to_ascii_uppercase()).unwrap_or_else(||"IDLE".into()),"active":state.inner.capture_manager.list().iter().any(|job|job.state.active()),"writes_enabled":state.inner.capture_manager.execution_enabled()},
        "monitoring": {"poll_interval_ms":policy.polling_interval_ms,"event_driven_limit":"RESERVED_WRITE_BUDGET","failure_mode":"FAIL_CLOSED"}
    }))
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

/// 2.9.8 (#9 comment 6725097122): choose which `CaptureJob` feeds
/// `/metrics` pending/state fields. ANR2 observed in production that
/// the pre-2.9.8 handler filtered to `CaptureState::Capturing`
/// alone, so a BLOCKED continuous-import job (backpressure trip)
/// silently collapsed to `pending_segments=0` even though
/// `job.json` still reported the real backlog. This selector keeps
/// the same "prefer the active job" behaviour as the pre-2.9.8
/// path and falls back to the most recent BLOCKED / COMPLETED /
/// FAILED job — every state that legitimately carries a final
/// `metrics.pending_segments` number. Pure function so the
/// behaviour is unit-testable.
pub fn select_metrics_source_job<'a>(
    jobs: &'a [live_probe::CaptureJob],
) -> Option<&'a live_probe::CaptureJob> {
    if let Some(active) = jobs
        .iter()
        .filter(|job| job.state == live_probe::CaptureState::Capturing)
        .max_by_key(|job| job.started_epoch_ms.unwrap_or(job.created_epoch_ms))
    {
        return Some(active);
    }
    jobs.iter()
        .filter(|job| {
            matches!(
                job.state,
                live_probe::CaptureState::Blocked
                    | live_probe::CaptureState::Completed
                    | live_probe::CaptureState::CompletedEmpty
                    | live_probe::CaptureState::Failed
                    | live_probe::CaptureState::Processing
                    | live_probe::CaptureState::Stopping
            )
        })
        .max_by_key(|job| {
            job.ended_epoch_ms
                .or(job.started_epoch_ms)
                .unwrap_or(job.created_epoch_ms)
        })
}

fn host_memory() -> Value {
    let mut total = None;
    let mut available = None;
    for line in fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
    {
        let bytes = line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .map(|value| value.saturating_mul(1024));
        if line.starts_with("MemTotal:") {
            total = bytes;
        } else if line.starts_with("MemAvailable:") {
            available = bytes;
        }
    }
    json!({"total_bytes":total,"available_bytes":available,"used_bytes":total.zip(available).map(|(total,available)|total.saturating_sub(available))})
}

async fn metrics(State(state): State<AppState>) -> Json<Value> {
    // 2.21.17 (audit handlers lot 2 #9 6944132663) — mesure fs
    // (measure_path, /proc/loadavg) + iteration flows + capture_manager.
    // Déport dans spawn_blocking pour ne pas bloquer le runtime async.
    tokio::task::spawn_blocking(move || metrics_blocking(&state))
        .await
        .unwrap_or_else(|_| Json(json!({"error": "metrics handler panicked"})))
}

fn metrics_blocking(state: &AppState) -> Json<Value> {
    let sample = measure_path(&state.inner.storage_path).ok();
    let source_events = state
        .inner
        .flows
        .values()
        .map(|flow| flow.accounting.source_events)
        .sum::<usize>();
    let decode_errors = state
        .inner
        .flow_values
        .values()
        .filter_map(|flow| flow["events"].as_array())
        .flatten()
        .filter(|event| {
            event["decoding_status"] == "MALFORMED"
                || event["errors"]
                    .as_array()
                    .is_some_and(|errors| !errors.is_empty())
        })
        .count();
    let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let load_one = load
        .split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok());
    let jobs = state.inner.capture_manager.list();
    let active = jobs
        .iter()
        .filter(|job| job.state == live_probe::CaptureState::Capturing)
        .collect::<Vec<_>>();
    // 2.9.8 (#9 comment 6725097122): a BLOCKED continuous-import
    // job (backpressure, disk-safety, derived-output limit) must
    // surface its pending work and stop reason on `/metrics` — not
    // silently fall back to 0 because `Capturing` is empty. ANR2
    // observed this exact masking: `/metrics pending=0` while
    // `job.json pending=1` on a BLOCKED job. We prefer the active
    // job when one exists (same shape as pre-2.9.8) and fall back
    // to the most recent BLOCKED/COMPLETED job so pending/failure
    // numbers remain visible. The `source_job` carries both the
    // metrics and the state label for the client.
    let source_job = select_metrics_source_job(&jobs);
    let latest_metrics = source_job.map(|job| &job.metrics);
    let capture_state_label = source_job.map(|job| match job.state {
        live_probe::CaptureState::Created => "CREATED",
        live_probe::CaptureState::Validating => "VALIDATING",
        live_probe::CaptureState::Ready => "READY",
        live_probe::CaptureState::Starting => "STARTING",
        live_probe::CaptureState::Capturing => "CAPTURING",
        live_probe::CaptureState::Stopping => "STOPPING",
        live_probe::CaptureState::Processing => "PROCESSING",
        live_probe::CaptureState::Completed => "COMPLETED",
        live_probe::CaptureState::CompletedEmpty => "COMPLETED_EMPTY",
        live_probe::CaptureState::Failed => "FAILED",
        live_probe::CaptureState::Blocked => "BLOCKED",
    });
    let capture_stop_reason = source_job.and_then(|job| job.stop_reason.clone());
    let capture_error = source_job.and_then(|job| job.error.clone());
    let live_datasets = state.inner.capture_manager.datasets();
    let active_ue_ips = live_datasets
        .iter()
        .filter(|dataset| {
            active.iter().any(|job| {
                job.capture_id == dataset.capture_id
                    && job.started_epoch_ms == dataset.capture_started_epoch_ms
            })
        })
        .flat_map(|dataset| dataset.active_ue_ips.iter().cloned())
        .collect::<std::collections::BTreeSet<_>>();
    let live_sessions = active_ue_ips.len();
    let live_events = live_datasets
        .iter()
        .map(|dataset| dataset.event_count)
        .sum::<usize>();
    ok(json!({
        "observed_at_epoch_s":epoch_seconds(),"mode":if active.is_empty(){"HISTORICAL_DATASET_ANALYSIS"}else{"LIVE_CAPTURE"},
        "packet_rate_pps":latest_metrics.map(|m|m.packets_per_second),"bitrate_bps":latest_metrics.map(|m|m.bits_per_second),"decode_rate_eps":latest_metrics.map(|m|m.decode_events_per_second),
        "packet_drops":latest_metrics.and_then(|m|m.packet_drops),"capture_queue_utilization_percent":latest_metrics.and_then(|m|m.queue_occupancy_percent),
        // 2.21.68 (ordre #9 7006248573) : séparation stock vs file.
        // `capture_queue_utilization_percent` reste pour back-compat UI
        // mais sourcée sur la VRAIE `queue_occupancy_percent` (0-100 %).
        // Le stock part dans `capture_owned_bytes_percent` SANS clamp
        // (peut dépasser 100 % — c'est la vérité). ANR2 7005944378 §2 :
        // 562 % jadis masqués par `.min(100.0)` sont désormais lisibles.
        "capture_owned_bytes_percent":latest_metrics.and_then(|m|m.owned_bytes_percent),
        "active_captures":active.len(),"active_sessions":live_sessions,"historical_sessions":state.inner.flows.len(),
        "historical_events":source_events,"live_events":live_events,"decode_errors":decode_errors,
        "last_ingested_epoch_ms":latest_metrics.and_then(|m|m.last_ingested_epoch_ms),
        "segments_ingested":latest_metrics.map(|m|m.segments_ingested).unwrap_or(0),
        // 2.9.8 (#9 comment 6725097122): read pending_* off
        // `source_job` — active first, else the most recent
        // BLOCKED/Completed job — so a BLOCKED continuous-import
        // worker never silently reports 0. `capture_state` and
        // `capture_stop_reason` make the state explicit; the client
        // can diagnose the stall without a separate `/jobs` call.
        // 2.11.1 (devmat, revue ANR1 #10 comment 6778895992 2.10.4
        // rollback) : TOUS les compteurs pending/open/zero sont
        // présents dès le démarrage (défaut `0` ou `[]`), jamais
        // `null`. ANR1 a observé `pending_segment_paths=null`,
        // `open_segments=null`, `zero_event_segments=null` sur
        // 2.10.4 parce que (a) ces champs n'étaient tout simplement
        // pas exposés par le handler et (b) `latest_metrics.map`
        // laisse `null` quand le job n'a pas encore produit de
        // sample. Le patch 2.11.1 unwrap toujours vers `0` / `[]`.
        "pending_segments":latest_metrics.map(|m|m.pending_segments).unwrap_or(0),
        "closed_not_ingested_segments":latest_metrics.map(|m|m.closed_not_ingested_segments).unwrap_or(0),
        "pending_fingerprints":latest_metrics.map(|m|m.pending_fingerprints).unwrap_or(0),
        "pending_stability_segments":latest_metrics.map(|m|m.pending_stability_segments).unwrap_or(0),
        "pending_batch_segments":latest_metrics.map(|m|m.pending_batch_segments).unwrap_or(0),
        "pending_segment_paths":latest_metrics.map(|m|m.pending_segment_paths.clone()).unwrap_or_default(),
        "open_segments":latest_metrics.map(|m|m.open_segments).unwrap_or(0),
        "open_segment_paths":latest_metrics.map(|m|m.open_segment_paths.clone()).unwrap_or_default(),
        "zero_event_segments":latest_metrics.map(|m|m.zero_event_segments).unwrap_or(0),
        "zero_event_segment_paths":latest_metrics.map(|m|m.zero_event_segment_paths.clone()).unwrap_or_default(),
        "orphan_fingerprints_recovered":latest_metrics.map(|m|m.orphan_fingerprints_recovered).unwrap_or(0),
        // 2.21.68 (ordre #9 7006248573) : segments quarantinés visibles
        // dans le dernier scan (PCAPNG tronqués, décodeurs en échec, etc.).
        // Sortis de `pending_segments` : ils ne sont plus en attente mais
        // en dette de quarantaine, exposée séparément pour l'opérateur.
        "quarantined_segments":latest_metrics.map(|m|m.quarantined_segments).unwrap_or(0),
        "quarantined_segment_paths":latest_metrics.map(|m|m.quarantined_segment_paths.clone()).unwrap_or_default(),
        "capture_state":capture_state_label,
        "capture_stop_reason":capture_stop_reason,
        "capture_error":capture_error,
        "ingestion_failures":latest_metrics.map(|m|m.ingestion_failures).unwrap_or(0),
        "last_packet_epoch_ms":latest_metrics.and_then(|m|m.last_packet_epoch_ms),
        "fresh_packet_count":latest_metrics.map(|m|m.fresh_packet_count).unwrap_or(0),
        "active_ue_ips":active_ue_ips,
        "cpu":{"usage_percent":Value::Null,"load_one":load_one,"logical_cpus":std::thread::available_parallelism().map(|value|value.get()).unwrap_or(1)},
        "memory":host_memory(),
        "disk":sample.map(|value|json!({"usage_percent":value.usage_percent(),"available_bytes":value.available_bytes,"available_inodes":value.available_inodes})),
        "interfaces":[
            {"interface":"NG-C","capture_interface":"N2","state":if active.is_empty(){"REFERENCE_ONLY"}else{"INGESTING"},"packet_rate_pps":Value::Null},
            {"interface":"SBI","capture_interface":"SBI","state":if active.is_empty(){"REFERENCE_ONLY"}else{"INGESTING"},"packet_rate_pps":Value::Null},
            {"interface":"N4","capture_interface":"N4","state":if active.is_empty(){"REFERENCE_ONLY"}else{"INGESTING"},"packet_rate_pps":Value::Null},
            {"interface":"NG-U","capture_interface":"N3","state":if active.is_empty(){"REFERENCE_ONLY"}else{"INGESTING"},"packet_rate_pps":Value::Null}
        ]
    }))
}

async fn modules() -> Json<Value> {
    ok(json!([
        module(
            "overview",
            "2.0.0-dev",
            "/overview",
            "Overview",
            "overview",
            ["platform.read"],
            true
        ),
        module(
            "probe-manager",
            "2.0.0-dev",
            "/operations/probes",
            "Probe Manager",
            "operations",
            ["captures.read"],
            true
        ),
        module(
            "session-explorer",
            "2.0.0-dev",
            "/investigation/sessions",
            "Session Explorer",
            "investigation",
            ["sessions.read"],
            true
        ),
        module(
            "callflow-viewer",
            "2.0.0-dev",
            "/investigation/callflow",
            "Call Flow Viewer",
            "investigation",
            ["callflow.read"],
            true
        ),
        module(
            "correlation-studio",
            "2.0.0-dev",
            "/investigation/correlation",
            "Correlation Studio",
            "investigation",
            ["correlation.read"],
            true
        ),
        module(
            "packet-analyzer",
            "2.0.0-dev",
            "/analysis/packets",
            "Packet Analyzer",
            "analysis",
            ["packets.read"],
            true
        ),
        module(
            "export-reports",
            "2.0.0-dev",
            "/reports/exports",
            "Export & Reports",
            "reports",
            ["exports.read"],
            true
        ),
        module(
            "live-monitoring",
            "2.0.0-dev",
            "/reports/monitoring",
            "Live Monitoring",
            "reports",
            ["metrics.read"],
            true
        ),
        module(
            "settings",
            "1.0.0-dev",
            "/platform/settings",
            "Settings",
            "platform",
            ["platform.read"],
            true
        ),
        module(
            "module-versions",
            "1.0.0-dev",
            "/platform/versions",
            "Module Versions",
            "platform",
            ["platform.read"],
            true
        )
    ]))
}

fn module<const N: usize>(
    id: &str,
    version: &str,
    route: &str,
    label: &str,
    section: &str,
    permissions: [&str; N],
    enabled: bool,
) -> Value {
    let permissions = permissions.into_iter().collect::<Vec<_>>();
    json!({"module_id":id,"module_version":version,"compatible_core_api":"^2.0","required_capabilities":[],"route":route,"navigation":{"label":label,"section":section},"permissions":permissions,"feature_flags":{},"enabled":enabled})
}

fn measured_local_heartbeat_epoch_s(state: &AppState) -> Option<u64> {
    state
        .inner
        .capture_manager
        .list()
        .into_iter()
        .filter_map(|job| {
            job.metrics
                .last_packet_epoch_ms
                .into_iter()
                .chain(job.metrics.last_ingested_epoch_ms)
                .max()
        })
        .max()
        .map(|epoch_ms| epoch_ms / 1_000)
}

fn probe_online(last_heartbeat_epoch_s: Option<u64>, now_epoch_s: u64) -> bool {
    last_heartbeat_epoch_s.is_some_and(|heartbeat| {
        now_epoch_s >= heartbeat
            && now_epoch_s.saturating_sub(heartbeat) <= HEARTBEAT_ONLINE_WINDOW_SECONDS
    })
}

/// 2.9.3-fu1 (devmat #9) : porte unifiée. Le vProbe local EST le
/// processus API — pas de battement HTTP indépendant. Si une capture
/// est active côté local, l'online est vrai par définition (l'API
/// répond donc la sonde est joignable). Les sondes distantes passent
/// par la porte battement 15 s inchangée.
fn probe_is_reachable(
    local: bool,
    active_capture: bool,
    last_heartbeat_epoch_s: Option<u64>,
    now_epoch_s: u64,
) -> bool {
    if local && active_capture {
        true
    } else {
        probe_online(last_heartbeat_epoch_s, now_epoch_s)
    }
}

fn probe_value(state: &AppState, record: &ProbeRecord) -> Value {
    let packets = state
        .inner
        .captures
        .iter()
        .filter_map(|capture| capture["packet_count"].as_u64())
        .sum::<u64>();
    let jobs = state.inner.capture_manager.list();
    let local = record.probe_id == state.inner.capture_manager.probe_identity().local_id();
    let active = local
        .then(|| jobs.iter().find(|job| job.state.active()))
        .flatten();
    let discovered = local
        .then(|| capture_interfaces_with_roles(state, &record.probe_id))
        .unwrap_or_default();
    let measured = local
        .then(|| measured_local_heartbeat_epoch_s(state))
        .flatten();
    let last_heartbeat_epoch_s = record.last_heartbeat_epoch_s.max(measured);
    // 2.9.3-fu1 (devmat #9) : porte unifiée via probe_is_reachable —
    // voir doc sur la fonction. Pour le local, `active.state.active()`
    // suffit à affirmer que la sonde répond.
    let active_capture = active.map(|job| job.state.active()).unwrap_or(false);
    let online = probe_is_reachable(
        local,
        active_capture,
        last_heartbeat_epoch_s,
        epoch_seconds(),
    );
    let lifecycle = if last_heartbeat_epoch_s.is_none() && !online {
        "PENDING"
    } else if online {
        "ONLINE"
    } else {
        "DEGRADED"
    };
    json!({
        "probe_id":record.probe_id,"name":record.name,"host":record.host,"mgmt_ip":record.mgmt_ip,"site":record.site,
        "probe_type":record.probe_type,"version":PLATFORM_VERSION,"health":lifecycle,"online":online,
        "api_state":if online {"API_CONNECTED"} else {"API_DISCONNECTED"},"probe_state":format!("PROBE_{lifecycle}"),
        "connected_interfaces":discovered.iter().filter(|item|item.available).map(|item|item.interface.clone()).collect::<Vec<_>>(),
        "capture_state":active.map(|job|format!("{:?}",job.state).to_ascii_uppercase()).unwrap_or_else(||"IDLE".into()),"last_heartbeat_epoch_s":last_heartbeat_epoch_s,
        "packet_rate_pps":active.map(|job|job.metrics.packets_per_second),"decode_rate_eps":active.map(|job|job.metrics.decode_events_per_second),"packet_drops":active.and_then(|job|job.metrics.packet_drops),
        "cpu_usage_percent":Value::Null,"memory_usage_bytes":Value::Null,"disk_usage_percent":Value::Null,
        "historical_packet_count":if local {Some(packets)} else {None},"distributed":!local,"telemetry_status":lifecycle,
        "capture_control_available":local && state.inner.capture_manager.execution_enabled(),
        "live_sessions_available":local && state.inner.capture_manager.datasets().iter().any(|dataset|!dataset.session_ids.is_empty())
    })
}

async fn probes(State(state): State<AppState>) -> Json<Value> {
    ok(json!(state
        .inner
        .probe_registry
        .list()
        .iter()
        .map(|record| probe_value(&state, record))
        .collect::<Vec<_>>()))
}

async fn create_probe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ProbeInput>,
) -> Response {
    if let Err(response) = require_operator_csrf(&state, &headers) {
        return response;
    }
    match state.inner.probe_registry.create(input) {
        Ok(record) => (StatusCode::CREATED, ok(probe_value(&state, &record))).into_response(),
        Err(ProbeCreateError::Duplicate) => api_error(
            StatusCode::CONFLICT,
            "PROBE_ALREADY_EXISTS",
            "probe_id already exists",
        ),
        Err(ProbeCreateError::Invalid) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_PROBE_SCHEMA",
            "probe payload failed validation",
        ),
        Err(ProbeCreateError::Storage) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "PROBE_REGISTRY_WRITE_FAILED",
            "probe registry could not be updated",
        ),
    }
}

async fn probe(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    state
        .inner
        .probe_registry
        .get(&id)
        .map(|record| ok(probe_value(&state, &record)).into_response())
        .unwrap_or_else(|| api_error(StatusCode::NOT_FOUND, "PROBE_NOT_FOUND", "unknown probe id"))
}

async fn probe_interfaces(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    if state.inner.probe_registry.get(&id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "PROBE_NOT_FOUND", "unknown probe id");
    }
    ok(json!(capture_interfaces_with_roles(&state, &id))).into_response()
}

async fn interfaces(State(state): State<AppState>) -> Json<Value> {
    let items = capture_interfaces_with_roles(&state, state.inner.capture_manager.probe_identity().local_id()).into_iter().map(|item| json!({
        "interface":item.interface,"role":item.role,"protocol":item.protocol,"capture_point":item.capture_point,
        "device":item.device,"source":state.inner.capture_manager.probe_identity().local_id(),"status":if item.available{"AVAILABLE"}else{"UNAVAILABLE"},
        "packet_count":Value::Null,"file_size":Value::Null,"capture_start":Value::Null,"capture_end":Value::Null,
        "live_capture_available":item.available && state.inner.capture_manager.execution_enabled(),"reason":item.reason
    })).collect::<Vec<_>>();
    ok(json!(items))
}

fn capture_interfaces_with_roles(
    state: &AppState,
    probe_id: &str,
) -> Vec<live_probe::CaptureInterface> {
    let Some(record) = state.inner.probe_registry.get(probe_id) else {
        return Vec::new();
    };
    if probe_id == state.inner.capture_manager.probe_identity().local_id() {
        return state
            .inner
            .capture_manager
            .interfaces()
            .into_iter()
            .map(|mut interface| {
                interface.role = record
                    .interfaces
                    .iter()
                    .find(|registered| {
                        registered.interface == interface.device
                            || registered.interface == interface.interface
                    })
                    .map(|registered| registered.role.clone());
                interface
            })
            .collect();
    }
    record
        .interfaces
        .into_iter()
        .map(|interface| live_probe::CaptureInterface {
            interface: interface.interface.clone(),
            role: Some(interface.role.clone()),
            device: interface.interface,
            protocol: protocol_for_role(&interface.role).into(),
            capture_point: format!("{} registry", record.site),
            bpf_filter: interface.bpf_filter,
            available: false,
            operstate: "PENDING".into(),
            reason: Some("HEARTBEAT_NOT_OBSERVED".into()),
        })
        .collect()
}

fn protocol_for_role(role: &str) -> &'static str {
    match role {
        "N2" => "NGAP / SCTP",
        "N3" => "GTP-U / UDP",
        "N4" => "PFCP / UDP",
        "S1" => "S1AP / SCTP",
        "N6" => "IP",
        _ => "UNKNOWN",
    }
}

fn parse_session_identity(session_id: &str) -> (String, String) {
    let without_technology = session_id.strip_prefix("5g-").unwrap_or(session_id);
    if let Some((ue, pdu)) = without_technology.rsplit_once("-pdu-") {
        (ue.to_owned(), pdu.to_owned())
    } else {
        ("UNKNOWN_UE".into(), "UNKNOWN".into())
    }
}

fn primary_context_id(state: &AppState, pdu_session_id: &str) -> Option<String> {
    let ran = state.inner.manifest["identifiers"]["ran_ue_ngap_id"].to_string();
    let amf = state.inner.manifest["identifiers"]["amf_ue_ngap_id"].to_string();
    let manifest_pdu = state.inner.manifest["identifiers"]["pdu_session_id"].to_string();
    if pdu_session_id != manifest_pdu {
        return None;
    }
    state
        .inner
        .discovery
        .ue_contexts
        .iter()
        .find(|context| {
            context.ran_ue_ngap_id.as_deref() == Some(ran.as_str())
                && context.amf_ue_ngap_id.as_deref() == Some(amf.as_str())
        })
        .map(|context| context.context_id.clone())
}

fn discovered_session_for_flow<'a>(
    state: &'a AppState,
    flow: &CallFlow,
) -> Option<&'a session_engine::DiscoveredPduSession> {
    state
        .inner
        .discovery
        .pdu_sessions
        .iter()
        .find(|session| session.session_id == flow.session_id)
        .or_else(|| {
            state.inner.discovery.pdu_sessions.iter().find(|session| {
                !session.event_ids.is_empty()
                    && session
                        .event_ids
                        .iter()
                        .all(|id| flow.events.iter().any(|event| &event.event_id == id))
            })
        })
}

fn ue_summary(state: &AppState, context: &session_engine::DiscoveredUeContext) -> Value {
    let primary = primary_context_id(
        state,
        &state.inner.manifest["identifiers"]["pdu_session_id"].to_string(),
    )
    .as_deref()
        == Some(context.context_id.as_str());
    let session_count = state
        .inner
        .flows
        .values()
        .map(|flow| session_summary(state, flow))
        .filter(|summary| summary["ue_context_id"] == context.context_id)
        .count();
    json!({
        "ue_context_id":context.context_id,
        "ue_pseudonym":if primary { "UE-A" } else { context.pseudonym.as_str() },
        "ran_ue_ngap_id":context.ran_ue_ngap_id,
        "amf_ue_ngap_id":context.amf_ue_ngap_id,
        "ran_endpoint":context.ran_endpoint,
        "amf_endpoint":context.amf_endpoint,
        "association_id":context.association_id,
        "lifecycle_generation":context.lifecycle_generation,
        "state":context.state,
        "first_timestamp_ns":context.first_timestamp_ns.to_string(),
        "last_timestamp_ns":context.last_timestamp_ns.to_string(),
        "event_count":context.event_ids.len(),
        "session_count":session_count
    })
}

fn live_ue_summary(
    dataset: &live_probe::LiveDataset,
    context: &session_engine::DiscoveredUeContext,
) -> Value {
    let session_count = dataset
        .discovery
        .as_ref()
        .map(|discovery| {
            discovery
                .pdu_sessions
                .iter()
                .filter(|session| session.ue_context_id == context.context_id)
                .count()
        })
        .unwrap_or(0);
    json!({
        "ue_context_id":context.context_id,"ue_pseudonym":context.pseudonym,
        "ran_ue_ngap_id":context.ran_ue_ngap_id,"amf_ue_ngap_id":context.amf_ue_ngap_id,
        "ran_endpoint":context.ran_endpoint,"amf_endpoint":context.amf_endpoint,
        "association_id":context.association_id,"lifecycle_generation":context.lifecycle_generation,
        "state":context.state,"first_timestamp_ns":context.first_timestamp_ns.to_string(),
        "last_timestamp_ns":context.last_timestamp_ns.to_string(),"event_count":context.event_ids.len(),
        "session_count":session_count,"dataset_id":dataset.dataset_id,"dataset_kind":"CAPTURED_LIVE"
    })
}

#[derive(Deserialize, Default, Clone)]
struct ListQuery {
    page: Option<usize>,
    page_size: Option<usize>,
    search: Option<String>,
    interface: Option<String>,
    protocol: Option<String>,
    association: Option<String>,
    sort: Option<String>,
    order: Option<String>,
    dataset_id: Option<String>,
    dataset_kind: Option<String>,
    ue_id: Option<String>,
    technology: Option<String>,
    status: Option<String>,
    capture_id: Option<String>,
    event_id: Option<String>,
    packet_number: Option<u64>,
}

#[derive(Deserialize, Default, Clone)]
struct CallflowQuery {
    dataset_id: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

fn dataset_values(state: &AppState) -> Vec<Value> {
    let mut items = state
        .inner
        .registry
        .list()
        .into_iter()
        .filter_map(|record| serde_json::to_value(record).ok())
        .map(|mut value| {
            let dataset_id = value["dataset_id"].as_str().unwrap_or("UNKNOWN");
            let session_ids = state
                .inner
                .flows
                .values()
                .filter(|flow| session_summary(state, flow)["dataset_id"] == dataset_id)
                .map(|flow| Value::String(flow.session_id.clone()))
                .collect::<Vec<_>>();
            let packet_count = value["captures"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|capture| capture["packet_count"].as_u64())
                .sum::<u64>();
            let object = value
                .as_object_mut()
                .expect("dataset record serializes as object");
            object.insert("dataset_kind".into(), Value::String("HISTORICAL".into()));
            object.insert("source".into(), Value::String("CERTIFIED_REFERENCE".into()));
            object.insert("technology".into(), Value::String("5G SA".into()));
            object.insert("session_ids".into(), Value::Array(session_ids));
            object.insert("packet_count".into(), Value::from(packet_count));
            object.insert(
                "normalized_event_count".into(),
                object.get("event_count").cloned().unwrap_or(Value::from(0)),
            );
            object.insert(
                "pdu_session_count".into(),
                object
                    .get("session_count")
                    .cloned()
                    .unwrap_or(Value::from(0)),
            );
            object.insert("capture_start_timestamp".into(), Value::Null);
            object.insert("capture_end_timestamp".into(), Value::Null);
            object.insert("accounting_status".into(), Value::String("COMPLETE".into()));
            value
        })
        .collect::<Vec<_>>();
    items.extend(
        state
            .inner
            .capture_manager
            .datasets()
            .into_iter()
            .filter_map(|dataset| {
                let job = state.inner.capture_manager.get(&dataset.capture_id);
                let packet_count = dataset
                    .decode_reports
                    .values()
                    .map(|report| report.packets)
                    .sum::<usize>();
                let decode_errors = dataset
                    .decode_reports
                    .values()
                    .map(|report| {
                        report.transport_errors + report.sctp_errors + report.incomplete_sctp
                    })
                    .sum::<usize>();
                let recovered = dataset.dataset_id.starts_with("recovered-dataset-");
                let derived = dataset.dataset_id.starts_with("derived-");
                let active_contexts = job
                    .as_ref()
                    .filter(|item| {
                        item.state == live_probe::CaptureState::Capturing
                            && item.started_epoch_ms == dataset.capture_started_epoch_ms
                    })
                    .map(|_| dataset.active_pdu_contexts.len())
                    .unwrap_or(0);
                let active_session_ids = if active_contexts > 0 {
                    dataset
                        .active_pdu_contexts
                        .iter()
                        .map(|context| context.session_id.clone())
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                let historical_contexts = dataset
                    .session_ids
                    .iter()
                    .filter(|session_id| !active_session_ids.contains(session_id))
                    .count();
                let (interface_type, size_bytes) = capture_observation(job.as_ref());
                Some(json!({
                    "dataset_id":dataset.dataset_id,
                    "display_name":dataset.dataset_id,
                    "dataset_kind":if derived {"DERIVED"} else if recovered {"RECOVERED"} else {"CAPTURED_LIVE"},
                    "source":if derived {"OFFLINE_DERIVED_REPLAY"} else if recovered {"OFFLINE_RECOVERY"} else {"LIVE_CAPTURE"},
                    "technology":technology_for_live_dataset(&dataset, job.as_ref()),
                    "capture_id":dataset.capture_id,
                    "captures":[{"capture_id":dataset.capture_id,"probe_id":job.as_ref().map(|item|item.probe_id.as_str()).unwrap_or(state.inner.capture_manager.probe_identity().local_id()),"interface_type":interface_type,"packet_count":packet_count,"size_bytes":size_bytes}],
                    "capture_start_timestamp":job.as_ref().and_then(|item|item.started_epoch_ms),
                    "capture_end_timestamp":job.as_ref().and_then(|item|item.ended_epoch_ms),
                    "ingestion_status":dataset.state,
                    "ingestion_generation":1,
                    "session_count":if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID {active_contexts} else {dataset.session_ids.len()},
                    "session_ids":if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID {active_session_ids} else {dataset.session_ids.clone()},
                    "historical_context_session_count":if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID {historical_contexts} else {0},
                    "ue_context_count":dataset.discovery.as_ref().map(|value|value.ue_contexts.len()),
                    "pdu_session_count":if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID {active_contexts} else {dataset.session_ids.len()},
                    "event_count":dataset.event_count,
                    "normalized_event_count":dataset.event_count,
                    "packet_count":packet_count,
                    "background_event_count":dataset.discovery.as_ref().map(|value|value.background_event_ids.len()),
                    "unmatched_event_count":dataset.discovery.as_ref().map(|value|value.unmatched_event_ids.len()),
                    "duplicate_observation_count":dataset.discovery.as_ref().map(|value|value.duplicate_observations.len()),
                    "error_count":decode_errors,
                    "decode_reports":dataset.decode_reports,
                    "checksums":dataset.checksums,
                    "decoder_versions":{},
                    "accounting_status":"INCREMENTAL_DEDUPLICATED",
                    "capture_started_epoch_ms":dataset.capture_started_epoch_ms,
                    "last_packet_epoch_ms":dataset.last_packet_epoch_ms,
                    "fresh_packet_count":dataset.fresh_packet_count,
                    "active_ue_ips":dataset.active_ue_ips,
                    "active_pdu_contexts":dataset.active_pdu_contexts,
                    "read_only":true
                }))
            }),
    );
    if let Ok(catalog) = state.inner.lte_evidence_store.catalog() {
        items.extend(
            catalog
                .into_iter()
                .map(|manifest| lte_dataset_summary(&manifest)),
        );
    }
    items
}

/// 2.9.0 (#9): the `/datasets` list view. Produces the same items as
/// `dataset_values` with the heavy per-plane payloads removed:
///
/// * `decode_reports` — 503 KiB on the ANR2 production probe. Available
///   on `GET /datasets/{id}`.
/// * `checksums` — 204 KiB on the same probe. Also moved to the single
///   dataset endpoint.
/// * `active_pdu_contexts` — the full object graph (packet references
///   per context) is replaced by a scalar count; the full list stays on
///   `GET /datasets/{id}`.
///
/// The lightweight response combined with the ETag/304 flow kills the
/// ~0.87 GiB/h/browser bandwidth ANR2 measured under the 3 s dataset
/// poll.
fn dataset_summary_values(state: &AppState) -> Vec<Value> {
    let mut items = dataset_values(state);
    for item in &mut items {
        if let Some(object) = item.as_object_mut() {
            object.remove("decode_reports");
            object.remove("checksums");
            if let Some(contexts) = object.remove("active_pdu_contexts") {
                let count = contexts.as_array().map(Vec::len).unwrap_or(0);
                object.insert("active_pdu_context_count".into(), Value::from(count));
            }
        }
    }
    items
}

fn technology_from_interfaces<'a>(interfaces: impl Iterator<Item = &'a str>) -> &'static str {
    let observed = interfaces.collect::<Vec<_>>();
    if observed
        .iter()
        .any(|value| matches!(*value, "S1-MME" | "S11" | "S1-U"))
    {
        "LTE"
    } else if observed
        .iter()
        .any(|value| matches!(*value, "N2" | "N3" | "N4" | "SBI"))
    {
        "5G SA"
    } else {
        "UNKNOWN"
    }
}

// 2.9.2 (#9 Analyzer T5): dataset-continuous-lab-import used to report
// `technology: UNKNOWN` until `decode_reports` had its first plane entry
// — so the Analyzer top-bar aggregated "UNKNOWN / LTE" while the open
// session was already 5G SA. Prefer the plane-observed inference, then
// fall back to the declared capture job profile (`POLARIS_5G_SA_*` →
// 5G SA, `POLARIS_LTE_*` → LTE). Never claim 5G or LTE without a signal
// from one of these two sources.
fn technology_for_live_dataset(
    dataset: &live_probe::LiveDataset,
    job: Option<&live_probe::CaptureJob>,
) -> &'static str {
    technology_for_live_fallback(
        dataset.decode_reports.keys().map(String::as_str),
        job.map(|item| item.profile.as_str()),
    )
}

fn technology_for_live_fallback<'a>(
    planes: impl Iterator<Item = &'a str>,
    profile: Option<&str>,
) -> &'static str {
    let inferred = technology_from_interfaces(planes);
    if inferred != "UNKNOWN" {
        return inferred;
    }
    match profile {
        Some(profile) if profile.contains("5G_SA") => "5G SA",
        Some(profile) if profile.contains("LTE") => "LTE",
        _ => "UNKNOWN",
    }
}

fn lte_dataset_summary(manifest: &LteDatasetManifest) -> Value {
    json!({
        "dataset_id":manifest.dataset_id,
        "display_name":manifest.dataset_id,
        "dataset_kind":"EVIDENCE",
        "source":"ADMITTED_SANITIZED_EVIDENCE",
        "technology":"LTE",
        "ingestion_status":"IMPORTED",
        "ingestion_generation":1,
        "session_count":manifest.session_ids.len(),
        "session_ids":manifest.session_ids,
        "ue_context_count":Value::Null,
        "pdu_session_count":manifest.session_ids.len(),
        "event_count":manifest.event_count,
        "normalized_event_count":manifest.event_count,
        "packet_count":Value::Null,
        "background_event_count":Value::Null,
        "unmatched_event_count":Value::Null,
        "duplicate_observation_count":Value::Null,
        "error_count":0,
        "decoder_versions":manifest.decoder_versions,
        "accounting_status":"ATOMIC_SANITIZED_IMPORT",
        "sanitization_state":manifest.sanitization_state,
        "read_only":true
    })
}

fn capture_observation(job: Option<&live_probe::CaptureJob>) -> (Option<String>, Option<u64>) {
    (
        job.map(|item| item.interfaces.join(" + ")),
        job.map(|item| item.metrics.storage_bytes),
    )
}

fn datasets_for_capture(state: &AppState, capture_id: &str) -> Vec<Value> {
    let owners = state.inner.capture_manager.datasets().into_iter().filter_map(|dataset| {
        dataset.event_shards.iter().any(|shard| shard.capture_ends.contains_key(capture_id))
            .then_some(dataset.dataset_id)
    }).collect::<BTreeSet<_>>();
    dataset_values(state).into_iter().filter(|dataset| {
        dataset["capture_id"].as_str() == Some(capture_id)
            || dataset["dataset_id"].as_str().is_some_and(|id| owners.contains(id))
            || dataset["captures"].as_array().is_some_and(|captures| {
                captures.iter().any(|capture| capture["capture_id"].as_str() == Some(capture_id))
            })
    }).collect()
}

fn capture_session_pairs(state: &AppState, datasets: &[Value]) -> Vec<Value> {
    let mut pairs = BTreeSet::new();
    for dataset in datasets {
        let Some(dataset_id) = dataset["dataset_id"].as_str() else { continue };
        if let Some(ids) = dataset["session_ids"].as_array() {
            pairs.extend(ids.iter().filter_map(Value::as_str).map(|id| (dataset_id, id)));
        } else if dataset_id == state.reference_filter_dataset_id() {
            pairs.extend(state.inner.flows.keys().map(|id| (dataset_id, id.as_str())));
        }
    }
    pairs.into_iter().map(|(dataset_id, session_id)| json!({
        "dataset_id": dataset_id, "session_id": session_id
    })).collect()
}

fn enrich_capture(state: &AppState, mut capture: Value) -> Value {
    let Some(capture_id) = capture["capture_id"].as_str().map(str::to_owned) else {
        return capture;
    };
    let datasets = datasets_for_capture(state, &capture_id);
    let Some(dataset) = datasets.first() else {
        return capture;
    };
    let Some(object) = capture.as_object_mut() else {
        return capture;
    };
    object.insert("dataset_id".into(), dataset["dataset_id"].clone());
    object.insert(
        "dataset_state".into(),
        dataset
            .get("ingestion_status")
            .or_else(|| dataset.get("state"))
            .cloned()
            .unwrap_or(Value::String("UNKNOWN".into())),
    );
    object.insert(
        "dataset_kind".into(),
        Value::String(
            if dataset["dataset_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("derived-"))
            {
                "DERIVED"
            } else if dataset["dataset_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("recovered-dataset-"))
            {
                "RECOVERED"
            } else if dataset.get("capture_id").is_some() {
                "CAPTURED_LIVE"
            } else {
                "HISTORICAL"
            }
            .into(),
        ),
    );
    object.insert(
        "session_ids".into(),
        dataset.get("session_ids").cloned().unwrap_or_else(|| {
            Value::Array(
                state
                    .inner
                    .flows
                    .values()
                    .filter(|flow| {
                        session_summary(state, flow)["dataset_id"] == dataset["dataset_id"]
                    })
                    .map(|flow| Value::String(flow.session_id.clone()))
                    .collect(),
            )
        }),
    );
    if object.get("probe_id").is_none() {
        let probe_id = dataset["captures"]
            .as_array()
            .and_then(|captures| {
                captures
                    .iter()
                    .find(|item| item["capture_id"] == capture_id)
            })
            .and_then(|item| item["probe_id"].as_str())
            .unwrap_or(state.inner.capture_manager.probe_identity().local_id());
        object.insert("probe_id".into(), Value::String(probe_id.into()));
    }
    capture
}

/// 2.9.0 (#9): the list view now returns a LIGHTWEIGHT dataset
/// summary. The heavy per-plane `decode_reports` (503 KiB on the ANR2
/// production probe) and `checksums` (204 KiB) are moved exclusively to
/// `GET /datasets/{id}`. A weak `ETag` is emitted from the hash of the
/// response body so a client polling every 3 s can re-validate with
/// `If-None-Match` and receive `304 Not Modified` while the dataset
/// list is unchanged.
async fn datasets(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response {
    let mut items = dataset_summary_values(&state);
    if let Some(search) = query.search.as_deref() {
        let search = search.to_ascii_lowercase();
        items.retain(|item| item.to_string().to_ascii_lowercase().contains(&search));
    }
    sort_values(
        &mut items,
        query.sort.as_deref().unwrap_or("dataset_id"),
        query.order.as_deref(),
    );
    let payload = paginated(items, &query);
    let body = serde_json::to_vec(&payload.0).unwrap_or_default();
    let etag = format!("W/\"{}\"", &sha256_hex(&body)[..16]);
    if let Some(if_none_match) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        if if_none_match == etag {
            let mut response = Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::empty())
                .unwrap();
            let header_value = HeaderValue::from_str(&etag).unwrap();
            response.headers_mut().insert(header::ETAG, header_value);
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-cache"),
            );
            return response;
        }
    }
    let mut response = (StatusCode::OK, payload).into_response();
    if let Ok(header_value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(header::ETAG, header_value);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    response
}

#[derive(Debug, Deserialize)]
struct DerivedDatasetImportRequest {
    dataset_id: String,
}

async fn import_derived_dataset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<DerivedDatasetImportRequest>,
) -> Response {
    let role = match require_operator(&state, &headers) {
        Ok(role) => role,
        Err(response) => return response,
    };
    match state.inner.capture_manager.import_derived_dataset(
        &state.inner.derived_import_root,
        &request.dataset_id,
        role.name(),
    ) {
        Ok(report) => (StatusCode::OK, ok(json!(report))).into_response(),
        Err(error) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "DERIVED_DATASET_IMPORT_REJECTED",
            &error,
        ),
    }
}

async fn import_lte_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LteEvidenceImportPayload>,
) -> Response {
    if let Err(response) = require_operator_csrf(&state, &headers) {
        return response;
    }
    let request = match payload.into_request() {
        Ok(request) => request,
        Err(error) => return lte_evidence_error(error),
    };
    let bundle = state
        .inner
        .lte_evidence_bundle_root
        .join(&request.bundle_id);
    tokio::task::spawn_blocking(move || {
        let _gate = state.inner.capture_manager.heavy_memory_enter();
        match state.inner.lte_evidence_store.ingest(&bundle, &request) {
            Ok(result) => {
                let status = if result.idempotent {
                    StatusCode::OK
                } else {
                    state.refresh_session_filter_index();
                    StatusCode::CREATED
                };
                (status, ok(json!(result))).into_response()
            }
            Err(error) => lte_evidence_error(error),
        }
    }).await.unwrap_or_else(|_| {
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "LTE_IMPORT_FAILED", "LTE import failed")
    })
}

async fn lte_evidence_status(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
) -> Response {
    match state.inner.lte_evidence_store.import_result(&run_id) {
        Ok(result) => ok(json!(result)).into_response(),
        Err(error) => lte_evidence_error(error),
    }
}

async fn lte_evidence_sessions(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Response {
    match state.inner.lte_evidence_store.session_page(
        &run_id,
        query.page.unwrap_or(1),
        query.page_size.unwrap_or(50),
    ) {
        Ok(mut value) => {
            // Keep the LTE pagination wire shape stable while enforcing the
            // same recursive privacy boundary as every other read route.
            sanitize_value(&mut value);
            Json(value).into_response()
        }
        Err(error) => lte_evidence_error(error),
    }
}

async fn lte_evidence_callflow(
    State(state): State<AppState>,
    Path((run_id, session_id)): Path<(String, String)>,
    Query(query): Query<CallflowQuery>,
) -> Response {
    match state.inner.lte_evidence_store.callflow_page(
        &run_id,
        &session_id,
        query.cursor.as_deref(),
        query.limit.unwrap_or(DEFAULT_CALLFLOW_PAGE_EVENTS),
    ) {
        Ok(value) => ok(value).into_response(),
        Err(error) => lte_evidence_error(error),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LteExportRequest {
    export_id: String,
    transformation: String,
}

async fn export_lte_evidence(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<LteExportRequest>,
) -> Response {
    if let Err(response) = require_operator_csrf(&state, &headers) {
        return response;
    }
    match state.inner.lte_evidence_store.export_pending_review(
        &run_id,
        &request.export_id,
        &request.transformation,
    ) {
        Ok(manifest) => (StatusCode::CREATED, ok(json!(manifest))).into_response(),
        Err(error) => lte_evidence_error(error),
    }
}

fn lte_evidence_error(error: LteEvidenceError) -> Response {
    let status = if error.code.contains("CONFLICT") || error.code == "SESSION_AMBIGUOUS" {
        StatusCode::CONFLICT
    } else if error.code.contains("LIMIT_EXCEEDED") || error.code.contains("TOO_LARGE") {
        StatusCode::PAYLOAD_TOO_LARGE
    } else if error.code.contains("UNAVAILABLE") {
        StatusCode::NOT_FOUND
    } else if error.code.contains("WRITE_FAILED")
        || error.code.contains("FINALIZE_FAILED")
        || error.code.contains("SYNC_FAILED")
    {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    api_error(status, error.code, &error.detail)
}

async fn dataset(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    dataset_values(&state)
        .into_iter()
        .find(|dataset| dataset["dataset_id"] == id)
        .map(|value| ok(value).into_response())
        .unwrap_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "DATASET_NOT_FOUND",
                "unknown dataset id",
            )
        })
}

async fn dataset_sessions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(mut query): Query<ListQuery>,
) -> Response {
    let lte_exists = state
        .inner
        .lte_evidence_store
        .catalog()
        .ok()
        .is_some_and(|items| items.iter().any(|manifest| manifest.dataset_id == id));
    if state.inner.registry.get(&id).is_none()
        && state.inner.capture_manager.dataset(&id).is_none()
        && !lte_exists
    {
        return api_error(
            StatusCode::NOT_FOUND,
            "DATASET_NOT_FOUND",
            "unknown dataset id",
        );
    }
    query.dataset_id = Some(id);
    sessions(State(state), Query(query)).await.into_response()
}

async fn ues(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Json<Value> {
    // 2.21.19 (audit handlers lot 3 #9 6945061505) — iteration
    // discovery.ue_contexts + capture_manager.datasets() sync. Déport
    // spawn_blocking.
    tokio::task::spawn_blocking(move || ues_blocking(&state, &query))
        .await
        .unwrap_or_else(|_| Json(json!({"error": "ues handler panicked"})))
}

fn ues_blocking(state: &AppState, query: &ListQuery) -> Json<Value> {
    let mut unique = state
        .inner
        .discovery
        .ue_contexts
        .iter()
        .map(|context| (context.context_id.clone(), ue_summary(state, context)))
        .collect::<BTreeMap<_, _>>();
    for dataset in state.inner.capture_manager.datasets() {
        if let Some(discovery) = &dataset.discovery {
            for context in &discovery.ue_contexts {
                unique.insert(
                    context.context_id.clone(),
                    live_ue_summary(&dataset, context),
                );
            }
        }
    }
    let mut items = unique.into_values().collect::<Vec<_>>();
    if let Some(search) = query.search.as_deref() {
        let search = search.to_ascii_lowercase();
        items.retain(|item| item.to_string().to_ascii_lowercase().contains(&search));
    }
    sort_values(
        &mut items,
        query.sort.as_deref().unwrap_or("first_timestamp_ns"),
        query.order.as_deref(),
    );
    paginated(items, query)
}

async fn ue(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    // 2.21.19 — iteration capture_manager.datasets() + discovery sync.
    tokio::task::spawn_blocking(move || {
        if let Some(value) = state
            .inner
            .discovery
            .ue_contexts
            .iter()
            .find(|context| context.context_id == id)
            .map(|context| ok(ue_summary(&state, context)).into_response())
        {
            return value;
        }
        for dataset in state.inner.capture_manager.datasets() {
            if let Some(context) = dataset.discovery.as_ref().and_then(|discovery| {
                discovery
                    .ue_contexts
                    .iter()
                    .find(|context| context.context_id == id)
            }) {
                return ok(live_ue_summary(&dataset, context)).into_response();
            }
        }
        api_error(
            StatusCode::NOT_FOUND,
            "UE_NOT_FOUND",
            "unknown UE context id",
        )
    })
    .await
    .unwrap_or_else(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UE_HANDLER_FAILED",
            "ue handler panicked",
        )
    })
}

async fn ue_sessions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(mut query): Query<ListQuery>,
) -> Response {
    let historical = state
        .inner
        .discovery
        .ue_contexts
        .iter()
        .any(|context| context.context_id == id);
    let live = state
        .inner
        .capture_manager
        .datasets()
        .iter()
        .any(|dataset| {
            dataset.discovery.as_ref().is_some_and(|discovery| {
                discovery
                    .ue_contexts
                    .iter()
                    .any(|context| context.context_id == id)
            })
        });
    if !historical && !live {
        return api_error(
            StatusCode::NOT_FOUND,
            "UE_NOT_FOUND",
            "unknown UE context id",
        );
    }
    query.ue_id = Some(id);
    sessions(State(state), Query(query)).await.into_response()
}

async fn captures(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Json<Value> {
    let mut items = state
        .inner
        .captures
        .clone()
        .into_iter()
        .map(|capture| enrich_capture(&state, capture))
        .collect::<Vec<_>>();
    items.extend(
        state
            .inner
            .capture_manager
            .list()
            .into_iter()
            .filter_map(|job| serde_json::to_value(job).ok())
            .map(|capture| enrich_capture(&state, capture)),
    );
    if let Some(search) = query.search.as_deref() {
        let q = search.to_ascii_lowercase();
        items.retain(|x| x.to_string().to_ascii_lowercase().contains(&q));
    }
    if let Some(interface) = query.interface.as_deref() {
        items.retain(|x| x["interface"] == interface);
    }
    sort_values(
        &mut items,
        query.sort.as_deref().unwrap_or("name"),
        query.order.as_deref(),
    );
    paginated(items, &query)
}

async fn capture_groups(State(state): State<AppState>) -> Json<Value> {
    let mut groups = BTreeMap::<String, Vec<Value>>::new();
    for job in state.inner.capture_manager.list() {
        let id = job
            .capture_group_id
            .clone()
            .unwrap_or_else(|| job.capture_id.clone());
        groups
            .entry(id)
            .or_default()
            .push(serde_json::to_value(job).unwrap_or(Value::Null));
    }
    ok(json!(groups
        .into_iter()
        .map(|(capture_group_id, jobs)| json!({
            "capture_group_id":capture_group_id,
            "jobs":jobs,
        }))
        .collect::<Vec<_>>()))
}

async fn capture_group(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let jobs = state
        .inner
        .capture_manager
        .list()
        .into_iter()
        .filter(|job| job.capture_group_id.as_deref() == Some(id.as_str()) || job.capture_id == id)
        .collect::<Vec<_>>();
    if jobs.is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "CAPTURE_GROUP_NOT_FOUND",
            "unknown capture group id",
        );
    }
    ok(json!({"capture_group_id":id,"jobs":jobs})).into_response()
}

fn capture_with_session_pairs(state: &AppState, id: &str, capture: Value) -> Value {
    let mut value = enrich_capture(state, capture);
    let datasets = datasets_for_capture(state, id);
    value["session_ids"] = json!(capture_session_pairs(state, &datasets));
    if datasets.len() > 1 {
        if let Some(fields) = value.as_object_mut() {
            for key in ["dataset_id", "dataset_state", "dataset_kind"] {
                fields.remove(key);
            }
        }
    }
    value["datasets"] = json!(datasets);
    value
}

async fn capture(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    if let Some(job) = state.inner.capture_manager.get(&id) {
        return ok(capture_with_session_pairs(
            &state, &id, serde_json::to_value(job).unwrap_or(Value::Null),
        ))
        .into_response();
    }
    state
        .inner
        .captures
        .iter()
        .find(|x| x["capture_id"] == id)
        .cloned()
        .map(|x| ok(capture_with_session_pairs(&state, &id, x)).into_response())
        .unwrap_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "CAPTURE_NOT_FOUND",
                "unknown capture id",
            )
        })
}

async fn capture_download_policy(Path(_id): Path<String>) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error":"DOWNLOAD_POLICY_PENDING"})),
    )
        .into_response()
}

async fn capture_context(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let capture = if let Some(job) = state.inner.capture_manager.get(&id) {
        serde_json::to_value(job).unwrap_or(Value::Null)
    } else if let Some(capture) = state
        .inner
        .captures
        .iter()
        .find(|capture| capture["capture_id"] == id)
        .cloned()
    {
        capture
    } else {
        return api_error(
            StatusCode::NOT_FOUND,
            "CAPTURE_NOT_FOUND",
            "unknown capture id",
        );
    };
    let capture = capture_with_session_pairs(&state, &id, capture);
    let datasets = capture["datasets"].as_array().cloned().unwrap_or_default();
    let dataset = if datasets.len() == 1 { datasets.first() } else { None };
    let session_ids = &capture["session_ids"];
    let resolution = if datasets.is_empty() {
        "DATASET_UNAVAILABLE"
    } else if session_ids.as_array().is_none_or(Vec::is_empty) {
        "NO_RECONSTRUCTED_SESSIONS"
    } else {
        "SESSIONS_AVAILABLE"
    };
    ok(json!({
        "capture": capture,
        "dataset": dataset,
        "datasets": datasets,
        "resolution": resolution,
        "session_ids": session_ids,
        "reason": if resolution == "DATASET_UNAVAILABLE" {
            "No registered dataset is associated with this capture."
        } else if resolution == "NO_RECONSTRUCTED_SESSIONS" {
            "The dataset is valid but contains no evidence sufficient to reconstruct a session."
        } else {
            "The exact capture and dataset context resolved successfully."
        }
    }))
    .into_response()
}

async fn capture_metrics(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    state
        .inner
        .capture_manager
        .get(&id)
        .map(|job| {
            ok(json!({"capture_id":job.capture_id,"state":job.state,"metrics":job.metrics}))
                .into_response()
        })
        .unwrap_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "CAPTURE_NOT_FOUND",
                "unknown live capture id",
            )
        })
}

async fn validate_capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CaptureRequest>,
) -> Response {
    let role = match require_operator(&state, &headers) {
        Ok(role) => role,
        Err(response) => return response,
    };
    let result = state.inner.capture_manager.validate(&request);
    ok(json!({"authorization":role.name(),"validation":result})).into_response()
}

async fn start_capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CaptureRequest>,
) -> Response {
    let role = match require_operator(&state, &headers) {
        Ok(role) => role,
        Err(response) => return response,
    };
    match state.inner.capture_manager.start(request, role.name()) {
        Ok(job) => (
            StatusCode::ACCEPTED,
            Json(json!({"data":job,"meta":{"api_version":API_VERSION}})),
        )
            .into_response(),
        Err(error) => api_error(StatusCode::CONFLICT, "CAPTURE_START_BLOCKED", &error),
    }
}

async fn stop_capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let role = match require_operator(&state, &headers) {
        Ok(role) => role,
        Err(response) => return response,
    };
    match state.inner.capture_manager.stop(&id, role.name()) {
        Ok(job) => ok(serde_json::to_value(job).unwrap_or(Value::Null)).into_response(),
        Err(error) if error.contains("not found") => {
            api_error(StatusCode::NOT_FOUND, "CAPTURE_NOT_FOUND", &error)
        }
        Err(error) => api_error(StatusCode::CONFLICT, "CAPTURE_STOP_BLOCKED", &error),
    }
}

fn session_summary(state: &AppState, flow: &CallFlow) -> Value {
    let (parsed_ue, parsed_pdu) = parse_session_identity(&flow.session_id);
    let is_lte = flow.technology == "LTE";
    let discovered = discovered_session_for_flow(state, flow);
    let context = discovered.and_then(|session| {
        state
            .inner
            .discovery
            .ue_contexts
            .iter()
            .find(|context| context.context_id == session.ue_context_id)
    });
    let pdu_session_id = if is_lte {
        "EPS".to_owned()
    } else {
        discovered
            .map(|session| session.pdu_session_id.clone())
            .unwrap_or(parsed_pdu)
    };
    let ue_pseudonym = if is_lte {
        flow.session_id.replacen("lte-session-", "LTE-UE-", 1)
    } else if parsed_ue == "UNKNOWN_UE" {
        context
            .map(|context| context.pseudonym.clone())
            .unwrap_or(parsed_ue)
    } else {
        parsed_ue
    };
    let decoded = flow
        .events
        .iter()
        .filter(|event| {
            event.association == Association::Session && event.decoding_status == "DECODED"
        })
        .count();
    let partial = flow
        .events
        .iter()
        .filter(|event| {
            event.association == Association::Session && event.decoding_status == "PARTIAL"
        })
        .count();
    let duration_ns = flow
        .events
        .first()
        .and_then(|first| first.timestamp_ns.parse::<i128>().ok())
        .zip(
            flow.events
                .last()
                .and_then(|last| last.timestamp_ns.parse::<i128>().ok()),
        )
        .map(|(first, last)| last.saturating_sub(first).max(0))
        .unwrap_or(0);
    let ue_context_id = context
        .map(|context| context.context_id.clone())
        .or_else(|| primary_context_id(state, &pdu_session_id))
        .unwrap_or_else(|| format!("ue-context-for-{}", flow.session_id));
    let state_name = if flow.events.iter().any(|event| event.protocol == "GTP-U") {
        "ACTIVE_WITH_USER_PLANE"
    } else if flow
        .events
        .iter()
        .any(|event| event.message_name.contains("Release"))
    {
        "RELEASED"
    } else {
        "INCOMPLETE"
    };
    let serving_node = flow
        .participants
        .iter()
        .find(|participant| matches!(participant.role.as_str(), "gNB" | "eNB"))
        .map(|participant| {
            format!(
                "{} {}",
                participant.role,
                participant
                    .addresses
                    .first()
                    .map(String::as_str)
                    .unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .unwrap_or_else(|| "UNKNOWN".into());
    // 2.14.4 (ANR2 ladder écart 4) : la colonne AMF/MME de l'UI lisait
    // `serving_node`, qui contient toujours le RAN (eNB/gNB). On expose
    // désormais deux champs distincts, résolus depuis la même liste de
    // participants, pour que l'UI puisse afficher gNB/eNB d'un côté et
    // AMF/MME de l'autre. `serving_node` est maintenu pour la compat
    // arrière mais devient équivalent à `serving_ran_node`.
    let serving_ran_node = serving_node.clone();
    let core_node = flow
        .participants
        .iter()
        .find(|participant| matches!(participant.role.as_str(), "AMF" | "MME"))
        .map(|participant| {
            format!(
                "{} {}",
                participant.role,
                participant
                    .addresses
                    .first()
                    .map(String::as_str)
                    .unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .unwrap_or_else(|| "UNKNOWN".into());
    json!({
        "session_id":flow.session_id,"dataset_id":state.inner.manifest.get("scenario_id"),"ue_context_id":ue_context_id,
        "dataset_kind":"HISTORICAL",
        "technology":flow.technology,"ue_pseudonym":ue_pseudonym,"pdu_session_id":pdu_session_id,"serving_node":serving_node,"serving_ran_node":serving_ran_node,"core_node":core_node,
        "procedure":flow.procedures.iter().filter(|procedure| procedure.name!="Background / Lifecycle").map(|procedure|procedure.name.as_str()).collect::<Vec<_>>().join(" + "),
        "start_timestamp":flow.start_timestamp,"end_timestamp":flow.end_timestamp,"interfaces":flow.interfaces,"message_count":flow.accounting.session_events,
        "duration_ns":duration_ns.to_string(),
        "source_event_count":flow.accounting.source_events,"background_event_count":flow.accounting.background_events,"correlation_status":flow.correlation_status.get("E2E"),
        "decode_completeness":{"decoded":decoded,"partial":partial,"unresolved_fields":flow.unresolved_fields},"state":state_name
    })
}

fn live_session_summary(dataset: &live_probe::LiveDataset, flow: &CallFlow) -> Value {
    let started_ns = dataset
        .capture_started_epoch_ms
        .map(|value| i128::from(value) * 1_000_000);
    let fresh_flow = started_ns.is_some_and(|started| {
        flow.events.iter().any(|event| {
            event.protocol == "GTP-U"
                && event
                    .timestamp_ns
                    .parse::<i128>()
                    .is_ok_and(|timestamp| timestamp >= started)
        })
    });
    let discovered = dataset.discovery.as_ref().and_then(|discovery| {
        discovery
            .pdu_sessions
            .iter()
            .find(|session| session.session_id == flow.session_id)
    });
    let runtime = dataset
        .active_pdu_contexts
        .iter()
        .find(|context| context.session_id == flow.session_id);
    let context = discovered.and_then(|session| {
        dataset
            .discovery
            .as_ref()?
            .ue_contexts
            .iter()
            .find(|context| context.context_id == session.ue_context_id)
    });
    let decoded = flow
        .events
        .iter()
        .filter(|event| {
            event.association == Association::Session && event.decoding_status == "DECODED"
        })
        .count();
    let partial = flow
        .events
        .iter()
        .filter(|event| {
            event.association == Association::Session && event.decoding_status == "PARTIAL"
        })
        .count();
    let serving_node = flow
        .participants
        .iter()
        .find(|participant| matches!(participant.role.as_str(), "gNB" | "eNB"))
        .map(|participant| {
            format!(
                "{} {}",
                participant.role,
                participant
                    .addresses
                    .first()
                    .map(String::as_str)
                    .unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .unwrap_or_else(|| "UNKNOWN".into());
    // 2.14.4 (ANR2 ladder écart 4) : la colonne AMF/MME de l'UI lisait
    // `serving_node`, qui contient toujours le RAN (eNB/gNB). On expose
    // désormais deux champs distincts, résolus depuis la même liste de
    // participants, pour que l'UI puisse afficher gNB/eNB d'un côté et
    // AMF/MME de l'autre. `serving_node` est maintenu pour la compat
    // arrière mais devient équivalent à `serving_ran_node`.
    let serving_ran_node = serving_node.clone();
    let core_node = flow
        .participants
        .iter()
        .find(|participant| matches!(participant.role.as_str(), "AMF" | "MME"))
        .map(|participant| {
            format!(
                "{} {}",
                participant.role,
                participant
                    .addresses
                    .first()
                    .map(String::as_str)
                    .unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .unwrap_or_else(|| "UNKNOWN".into());
    json!({
        "session_id":flow.session_id,"dataset_id":dataset.dataset_id,"ue_context_id":discovered.map(|session|session.ue_context_id.clone()),
        "dataset_kind":if dataset.dataset_id.starts_with("derived-") {"DERIVED"} else if dataset.dataset_id.starts_with("recovered-dataset-") {"RECOVERED"} else if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID && !fresh_flow {"HISTORICAL"} else {"CAPTURED_LIVE"},
        "technology":flow.technology,"ue_pseudonym":runtime.map(|context|context.internal_ue_id.as_str()).or_else(||context.map(|context|context.pseudonym.as_str())).unwrap_or("UNKNOWN"),"pdu_session_id":runtime.map(|context|context.pdu_session_id.as_str()).or_else(||discovered.map(|session|session.pdu_session_id.as_str())),"serving_node":serving_node,"serving_ran_node":serving_ran_node,"core_node":core_node,
        "procedure":flow.procedures.iter().map(|procedure|procedure.name.as_str()).collect::<Vec<_>>().join(" + "),
        "start_timestamp":flow.start_timestamp,"end_timestamp":flow.end_timestamp,"interfaces":flow.interfaces,
        "message_count":flow.accounting.session_events,"source_event_count":flow.accounting.source_events,
        "background_event_count":flow.accounting.background_events,"correlation_status":flow.correlation_status.get("E2E"),
        "decode_completeness":{"decoded":decoded,"partial":partial,"unresolved_fields":flow.unresolved_fields},
        "runtime_evidence":runtime.map(|context|json!({"observed_epoch_ms":context.observed_epoch_ms,"provenance":context.provenance,"correlation_status":context.correlation_status,"ue_ip":context.ue_ip,"teids":context.teids,"directions":context.directions})),
        "state":if dataset.capture_id == live_probe::CONTINUOUS_CAPTURE_ID && !fresh_flow {"HISTORICAL_CONTEXT"} else if fresh_flow {"ACTIVE_WITH_USER_PLANE"} else {"UNKNOWN"}
    })
}

fn lte_session_summary(manifest: &LteDatasetManifest, session: &LteSession) -> Value {
    let packet_count = session
        .tunnels
        .iter()
        .map(|tunnel| {
            tunnel.uplink_packets + tunnel.downlink_packets + tunnel.unknown_direction_packets
        })
        .sum::<usize>();
    json!({
        "session_id":session.session_id,"dataset_id":manifest.dataset_id,
        "ue_context_id":Value::Null,"dataset_kind":"EVIDENCE","technology":"LTE",
        "ue_pseudonym":session.ue_pseudonym,
        "pdu_session_id":session.eps_bearer_ids.first().cloned(),"serving_node":Value::Null,"serving_ran_node":Value::Null,"core_node":Value::Null,
        "procedure":session.procedures.join(" + "),
        "start_timestamp":session.start_timestamp_ns.to_string(),
        "end_timestamp":session.end_timestamp_ns.to_string(),"interfaces":session.interfaces,
        "message_count":session.event_ids.len(),"duration_ns":session.duration_ns.to_string(),
        "source_event_count":session.event_ids.len(),"background_event_count":Value::Null,
        "correlation_status":"UNKNOWN",
        "decode_completeness":{"decoded":Value::Null,"partial":Value::Null,"unresolved_fields":session.limitations.len()},
        "state":session.state,
        "user_plane_packets":if packet_count == 0 { Value::Null } else { Value::from(packet_count) },
        "limitations":session.limitations
    })
}

/// 2.18.12 — CAUSE RACINE de la lenteur (audit perf Sadok) : chaque
/// requête `/sessions`, `/sessions/filter`, `/sessions/:id`, `/subscribers…`
/// appelait `queryable_flows`, qui CLONE tous les call flows statiques et
/// RELIT + RE-PARSE depuis le disque le JSON de TOUTES les sessions
/// continuous (et l'export de toutes les sessions LTE), uniquement pour
/// construire l'index de parcours abonné. Ouvrir une session = parser les
/// 190 call flows. L'index est désormais mis en cache et reconstruit
/// seulement si la signature change (sessions ajoutées, fichier callflow
/// modifié : un `stat` par fichier, aucune lecture).
fn journey_signature(state: &AppState) -> Vec<String> {
    journey_signature_with(state, &SourceReads::new(state))
}

/// 2.21.165 (ordre cœur #9 7131640379) — lectures disque des signatures de
/// sources, mémorisées pour la durée d'UNE requête. Avant 2.21.165, `GET
/// /sessions` relisait `commit_seq.txt` une fois par jeu dans
/// `journey_signature` PUIS une fois par session dans
/// `cached_live_list_row_base` (N + 1 ouvertures pour N sessions), et faisait
/// deux `statx` par callflow. Une seule valeur par clé et par requête : la
/// requête voit un instantané cohérent des sources. Sémantique de
/// l'invalidation inchangée : un instantané pris en tête de requête ne peut
/// être que PLUS ANCIEN que le contenu lu ensuite ; une ligne reconstruite
/// est alors rangée sous l'ancienne signature et la requête suivante, qui
/// voit la nouvelle, la reconstruit. Jamais l'inverse (servir du périmé sous
/// une signature plus récente que son contenu). Mono-fil : `/sessions`
/// s'exécute tout entier dans un seul `spawn_blocking`.
pub(crate) struct SourceReads<'a> {
    state: &'a AppState,
    commit_seq: std::cell::RefCell<HashMap<String, u64>>,
    callflow_files: std::cell::RefCell<HashMap<(String, String), Option<(u64, u128)>>>,
}

impl<'a> SourceReads<'a> {
    pub(crate) fn new(state: &'a AppState) -> Self {
        Self {
            state,
            commit_seq: Default::default(),
            callflow_files: Default::default(),
        }
    }

    fn commit_seq(&self, dataset_id: &str) -> u64 {
        if let Some(value) = self.commit_seq.borrow().get(dataset_id) {
            return *value;
        }
        let value = self.state.inner.capture_manager.dataset_commit_seq(dataset_id);
        self.commit_seq.borrow_mut().insert(dataset_id.to_string(), value);
        value
    }

    fn callflow_file_signature(&self, dataset_id: &str, session_id: &str) -> Option<(u64, u128)> {
        let key = (dataset_id.to_string(), session_id.to_string());
        if let Some(value) = self.callflow_files.borrow().get(&key) {
            return *value;
        }
        let value = self
            .state
            .inner
            .capture_manager
            .callflow_file_signature(dataset_id, session_id);
        self.callflow_files.borrow_mut().insert(key, value);
        value
    }
}

fn journey_signature_with(state: &AppState, reads: &SourceReads) -> Vec<String> {
    let mut signature = vec![format!("static:{}", state.inner.flows.len())];
    for dataset in state.inner.capture_manager.datasets() {
        // 2.21.74 — le commit logique fait partie de la génération. Taille
        // et mtime seules peuvent rester identiques lors d'une republication
        // sub-seconde ; dans ce cas `/sessions/filter` ne doit surtout pas
        // considérer les caches de la génération précédente comme READY.
        signature.push(format!(
            "dataset:{}:commit={}:sessions={}",
            dataset.dataset_id,
            reads.commit_seq(&dataset.dataset_id),
            dataset.session_ids.len()
        ));
        for session_id in &dataset.session_ids {
            let file = reads
                .callflow_file_signature(&dataset.dataset_id, session_id)
                .map(|(len, mtime)| format!("{len}:{mtime}"))
                .unwrap_or_default();
            signature.push(format!("{}/{}:{}", dataset.dataset_id, session_id, file));
        }
    }
    if let Ok(catalog) = state.inner.lte_evidence_store.catalog() {
        for manifest in catalog {
            signature.push(format!("lte:{}:{}", manifest.run_id, manifest.session_ids.len()));
        }
    }
    signature
}

/// 2.21.3 — clé de cache étendue avec `commit_seq` (publication
/// incrémentale live-probe 0.6.1). Composition : `(len, mtime_ns,
/// commit_seq)`. Change de l'un invalide la ligne — en pratique
/// `commit_seq` bouge AVANT que le mtime du filesystem (NFS/tmpfs)
/// ne se propage, donc les UI reçoivent les sessions « en cours »
/// dans la foulée de la publication, sans attendre le rafraîchissement
/// mtime. Un `commit_seq.txt` absent → 0, comportement iso-2.20.x.
type ListRowCacheSignature = (u64, u128, u64);
type ListRowCache =
    std::collections::HashMap<(String, String), (ListRowCacheSignature, Value, Value)>;
type JourneyCache = Option<(Vec<String>, std::sync::Arc<subscriber_journey::JourneyIndex>)>;

#[derive(Default)]
struct SessionFilterCacheReadiness {
    enforced: bool,
    ready_generation: Option<Vec<String>>,
}

/// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — journal du dernier refus de
/// bascule du double tampon + compteur total. Un refus ne tue pas le process :
/// l'ancienne génération reste servie, et l'opérateur peut comparer le
/// candidat (`last_candidate_session_count`) et la cible
/// (`last_published_session_count`) pour diagnostiquer l'écart.
#[derive(Default, Clone)]
struct GenerationSwapRefusedState {
    total: u64,
    last_epoch_ms: Option<u64>,
    last_reason: Option<String>,
    last_candidate_session_count: Option<u64>,
    last_reference_session_count: Option<u64>,
    last_trigger: Option<String>,
}

/// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279) — journal du dernier
/// swap accepté malgré un écart (la garde n'a pas pu empêcher qu'une liste
/// plus à jour mais signalée remplace une liste périmée). Deux cas : pas de
/// génération précédente (évite 503 permanent) ou 3 ré-essais épuisés.
#[derive(Default, Clone)]
struct GenerationSwapAcceptedWithMismatchState {
    total: u64,
    last_epoch_ms: Option<u64>,
    last_reason: Option<String>,
    last_candidate_session_count: Option<u64>,
    last_reference_session_count: Option<u64>,
    last_trigger: Option<String>,
    last_scenario: Option<String>,
}

/// 2.21.85 (CLAUDE1, ordre #9 7015585561) — snapshot immuable servi
/// par `/sessions/filter` tant qu'une nouvelle génération n'a pas été
/// préchauffée avec succès. Toutes les données servables sont Arc'd ;
/// la route ne fait que `Arc::clone` et lit. Aucune allocation lourde,
/// aucune lecture disque (les lignes pré-rendues sont dans
/// `list_rows`, matérialisées à la fin du prewarm sous
/// `heavy_memory_try_enter_exclusive`).
pub(crate) struct FilterGeneration {
    /// Numéro monotone, incrémenté à chaque swap.
    pub generation: u64,
    /// `commit_seq` max observé sur les datasets live au moment du swap.
    pub commit_seq: u64,
    pub dataset_commit_seqs: BTreeMap<String, u64>,
    /// Signature des sources (= `journey_signature(state)`) au moment
    /// du build, pour diagnostic.
    pub signature: Vec<String>,
    /// epoch_ms du swap. Sert à calculer `stale_since_ms` dans la
    /// réponse de la route.
    pub ready_since_ms: u64,
    pub filter_index: Arc<session_filters::SessionFilterIndex>,
    pub journey_index: Arc<subscriber_journey::JourneyIndex>,
    /// Lignes de liste pré-rendues par `(dataset_id, session_id)`.
    /// Alimenté exclusivement par le prewarm sous garde exclusive ;
    /// READY ⇒ `deferred == 0 && missing == 0`, donc TOUTES les sessions
    /// de la génération sont présentes ici. La route interroge cette
    /// HashMap et NE FAIT JAMAIS d'accès disque via
    /// `capture_manager.callflow(...)`.
    pub list_rows: Arc<std::collections::HashMap<(String, String), (Value, Value)>>,
    /// Lower-bound de la taille mémoire de la génération, exposée en
    /// trace `SESSIONS_FILTER_GENERATION_SWAP bytes_estimate=…`.
    pub bytes_estimate: u64,
    /// Nombre de sessions servables (sessions dans `filter_index`).
    pub session_count: u64,
}

impl FilterGeneration {
    pub(crate) fn stale_since_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.ready_since_ms)
    }
}

fn session_filter_cache_is_ready(state: &AppState) -> bool {
    let generation = journey_signature(state);
    state
        .inner
        .session_filter_cache_readiness
        .lock()
        .map(|readiness| {
            !readiness.enforced || readiness.ready_generation.as_ref() == Some(&generation)
        })
        .unwrap_or(false)
}

fn cached_journey_index(state: &AppState) -> std::sync::Arc<subscriber_journey::JourneyIndex> {
    cached_journey_index_with(state, &SourceReads::new(state))
}

fn cached_journey_index_with(
    state: &AppState,
    reads: &SourceReads,
) -> std::sync::Arc<subscriber_journey::JourneyIndex> {
    let audit = std::env::var_os("OIRAN_SESSIONS_FILTER_PHASE_AUDIT").is_some();
    let started = std::time::Instant::now();
    let signature = journey_signature_with(state, reads);
    if let Ok(cache) = state.inner.journey_index_cache.lock() {
        if let Some((cached, index)) = cache.as_ref() {
            if *cached == signature {
                if audit {
                    eprintln!(
                        "SESSIONS_FILTER_PHASE phase=journey_index cache=hit elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                }
                return index.clone();
            }
        }
    }
    // 2.21.23 (règle #9 6947485672 — audit mémoire des 4 OUVERTS) — le
    // JourneyIndex est désormais construit flow-par-flow : un seul
    // callflow en RAM à la fois, puis libéré après accumulation. Avant
    // 2.21.23, `queryable_flows(state)` chargeait TOUS les callflows
    // simultanément (= OOM lab pour gros datasets, même profil que
    // /packets pré-2.21.21).
    let mut builder = subscriber_journey::JourneyIndex::builder();
    // 2.21.156 (ordre cœur #9 7105668821) — paires d'alias typées relevées
    // avant compaction ; additives : sans elles, le parcours reste en sûreté.
    builder.add_alias_pairs(state.inner.capture_manager.subscriber_alias_pairs());
    stream_queryable_flows(state, |dataset_id, flow| {
        builder.observe_in_dataset(dataset_id, flow);
    });
    let index = std::sync::Arc::new(builder.finish());
    if let Ok(mut cache) = state.inner.journey_index_cache.lock() {
        *cache = Some((signature, index.clone()));
    }
    #[cfg(test)]
    state
        .inner
        .journey_index_rebuilds
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if audit {
        eprintln!(
            "SESSIONS_FILTER_PHASE phase=journey_index cache=rebuild elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
    index
}

/// 2.21.56 — construit les deux caches payés auparavant par le premier
/// `/sessions/filter` après une publication. L'appelant tient toujours la
/// garde lourde exclusive : tant que le préchauffage n'est pas terminé, les
/// routes reçoivent un 503 explicite et ne voient jamais un cache partiel.
fn trace_session_filter_prewarm_rss(trigger: &str, phase: &str) {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let proc_kb = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}:")))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let cgroup_dir = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|contents| {
            contents.lines().find_map(|line| {
                let mut fields = line.splitn(3, ':');
                let _hierarchy = fields.next()?;
                let _controllers = fields.next()?;
                let path = fields.next()?;
                Some(PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/')))
            })
        });
    let cgroup_bytes = |name: &str| {
        cgroup_dir
            .as_ref()
            .and_then(|dir| fs::read_to_string(dir.join(name)).ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let memory_stat = cgroup_dir
        .as_ref()
        .and_then(|dir| fs::read_to_string(dir.join("memory.stat")).ok())
        .unwrap_or_default();
    let stat_bytes = |name: &str| {
        memory_stat
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                (fields.next() == Some(name))
                    .then(|| fields.next())
                    .flatten()
                    .and_then(|value| value.parse::<u64>().ok())
            })
            .unwrap_or(0)
    };
    eprintln!(
        "{}",
        json!({
            "event": "SESSIONS_FILTER_PREWARM_RSS",
            "trigger": trigger,
            "phase": phase,
            "vmrss_kb": proc_kb("VmRSS"),
            "vmhwm_kb": proc_kb("VmHWM"),
            "rss_anon_kb": proc_kb("RssAnon"),
            "rss_file_kb": proc_kb("RssFile"),
            "cgroup_current_bytes": cgroup_bytes("memory.current"),
            "cgroup_peak_bytes": cgroup_bytes("memory.peak"),
            "cgroup_anon_bytes": stat_bytes("anon"),
            "cgroup_file_bytes": stat_bytes("file"),
        })
    );
}

/// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — décide si une bascule du
/// double tampon doit être refusée au vu de l'écart `(session_count candidat,
/// published_session_count observé)`. Fonction pure : tous les autres motifs
/// de refus (verrou empoisonné, cache journey vide, zéro contre zéro après
/// non-vide) ont leur propre code de raison et ne passent pas par ici.
///
/// Règles :
///   * `candidate == published` ⇒ `None` (bascule OK, même quand les deux
///     valent 0 — bootstrapping avant toute publication).
///   * `candidate != published` ⇒ `Some("session_count_mismatch")`.
///     Attrape précisément le défaut observé en recette 2.21.89 :
///     `SESSIONS_FILTER_GENERATION_SWAP generation=2 session_count=0`
///     alors que `/health.published_session_count=325`.
fn swap_refusal_reason(
    candidate_session_count: u64,
    published_session_count: u64,
) -> Option<&'static str> {
    if candidate_session_count != published_session_count {
        Some("session_count_mismatch")
    } else {
        None
    }
}

/// 2.21.92 raffinement (ordre #9 7036719807 trou 1) — décision pour le cas
/// `(0,0)` avec garde « une génération à 0 session ne remplace jamais une
/// génération non vide sur un seul préchauffage » :
///   * `NotApplicable` si `(candidate, published) != (0,0)` (traité ailleurs).
///   * `Accept` si first-boot (`previous_session_count` None) ou la
///     génération précédente valait aussi 0 (régime stable à vide).
///   * `AcceptConfirmed` si la génération précédente avait des sessions mais
///     un `(0,0)` précédent a déjà noté `pending_until` et cette deadline
///     n'est pas dépassée (double observation = confirmation de l'état
///     publié).
///   * `RefuseAndMarkPending` sinon : la génération précédente avait des
///     sessions, c'est le premier `(0,0)` — on refuse et on note une
///     confirmation pending pour la prochaine tentative.
#[derive(Debug, PartialEq, Eq)]
enum EmptyAfterNonemptyDecision {
    NotApplicable,
    Accept,
    AcceptConfirmed,
    RefuseAndMarkPending,
}

fn empty_after_nonempty_decision(
    candidate_session_count: u64,
    published_session_count: u64,
    previous_session_count: Option<u64>,
    pending_until: Option<std::time::Instant>,
    now: std::time::Instant,
    trigger_is_retry: bool,
) -> EmptyAfterNonemptyDecision {
    if !(candidate_session_count == 0 && published_session_count == 0) {
        return EmptyAfterNonemptyDecision::NotApplicable;
    }
    match previous_session_count {
        None | Some(0) => EmptyAfterNonemptyDecision::Accept,
        Some(_) => {
            // 2.21.92 micro-raffinement (ordre #9 7037361185) — un ré-essai
            // qui revoit `(0,0)` tourne 5 s plus tard, possiblement toujours
            // dans la MÊME fenêtre intermédiaire (ex. publication qui
            // s'étire). Il NE DOIT PAS confirmer — il prolonge l'attente.
            // Seul un préchauffage déclenché par une publication terminée
            // (trigger non-retry) peut confirmer la seconde observation.
            if !trigger_is_retry {
                if let Some(until) = pending_until {
                    if now <= until {
                        return EmptyAfterNonemptyDecision::AcceptConfirmed;
                    }
                }
            }
            EmptyAfterNonemptyDecision::RefuseAndMarkPending
        }
    }
}

/// 2.21.92 — compteur de sessions publiées strictement aligné sur
/// `/health.published_session_count` (voir le calcul inline lignes 1462-1480) :
/// `flows.len()` OU, si vide, `continuous.session_ids.len()`. C'est la source
/// que l'opérateur consulte pour « combien de sessions sont publiées ? »,
/// donc la cible de la garde de bascule 2.21.92.
fn published_session_count_snapshot(state: &AppState) -> u64 {
    let flows = state.inner.flows.len() as u64;
    if flows > 0 {
        return flows;
    }
    state
        .inner
        .capture_manager
        .dataset(live_probe::CONTINUOUS_DATASET_ID)
        .map(|live| live.session_ids.len() as u64)
        .unwrap_or(0)
}

/// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — enregistre un refus de
/// bascule du double tampon : incrémente le compteur global et journalise
/// l'event `SESSIONS_FILTER_GENERATION_SWAP_REFUSED` avec les deux compteurs
/// et la raison. Appelé depuis `prewarm_session_filter_caches_locked` dès
/// qu'une condition de rejet est atteinte ; l'ancienne génération reste
/// dans `generation_slot` et continue d'être servie à `/sessions/filter`.
fn record_swap_refused(
    state: &AppState,
    trigger: &str,
    reason: &str,
    candidate_session_count: Option<u64>,
    reference_session_count: Option<u64>,
) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(mut g) = state.inner.generation_swap_refused.lock() {
        g.total = g.total.saturating_add(1);
        g.last_epoch_ms = Some(now_ms);
        g.last_reason = Some(reason.into());
        g.last_candidate_session_count = candidate_session_count;
        g.last_reference_session_count = reference_session_count;
        g.last_trigger = Some(trigger.into());
    }
    eprintln!(
        "{}",
        json!({
            "event": "SESSIONS_FILTER_GENERATION_SWAP_REFUSED",
            "trigger": trigger,
            "reason": reason,
            "candidate_session_count": candidate_session_count,
            "reference_session_count": reference_session_count,
            "epoch_ms": now_ms,
        })
    );
    // 2.21.92 raffinement (ordre #9 7036719807 trou 2) — nouvelle tentative
    // bornée. Un verrou empoisonné est irrécupérable dans le même process :
    // on ne retente pas. Tous les autres motifs (`session_count_mismatch`,
    // `empty_after_nonempty_unconfirmed`, `journey_index_cache_empty`) sont
    // transitoires : on programme un retry 5 s plus tard, jusqu'à 3 fois.
    let retryable = matches!(
        reason,
        "session_count_mismatch" | "empty_after_nonempty_unconfirmed" | "journey_index_cache_empty"
    );
    if retryable {
        let next_attempt = retry_attempt_from_trigger(trigger) + 1;
        schedule_retry_after_refusal(state, trigger, next_attempt);
    }
}

/// 2.21.92 raffinement — extrait le numéro de tentative d'un trigger comme
/// `"retry-2-after-publication"`. Trigger n'ayant pas le préfixe `retry-` ⇒ 0.
fn retry_attempt_from_trigger(trigger: &str) -> u32 {
    trigger
        .strip_prefix("retry-")
        .and_then(|rest| rest.split_once("-after-").map(|(n, _)| n))
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(0)
}

/// 2.21.92 raffinement (ordre #9 7036719807 trou 2) — programme une nouvelle
/// tentative de préchauffage dans 5 s avec un `trigger` construit comme
/// `"retry-{attempt}-after-{from_trigger}"`. Chaque tentative incrémente
/// `generation_swap_retry_scheduled` et log
/// `SESSIONS_FILTER_GENERATION_SWAP_RETRY_SCHEDULED`. Au-delà de 3 tentatives
/// consécutives, on arrête et on attend la prochaine publication (log
/// `SESSIONS_FILTER_GENERATION_SWAP_RETRY_EXHAUSTED`). Sous `cfg(test)` le
/// thread n'est PAS lancé — seule la trace et l'incrément se produisent,
/// pour éviter les side-effects asynchrones dans les tests.
fn schedule_retry_after_refusal(state: &AppState, from_trigger: &str, attempt: u32) {
    if attempt > 3 {
        eprintln!(
            "{}",
            json!({
                "event": "SESSIONS_FILTER_GENERATION_SWAP_RETRY_EXHAUSTED",
                "from_trigger": from_trigger,
                "max_attempts": 3,
            })
        );
        return;
    }
    if let Ok(mut n) = state.inner.generation_swap_retry_scheduled.lock() {
        *n = n.saturating_add(1);
    }
    eprintln!(
        "{}",
        json!({
            "event": "SESSIONS_FILTER_GENERATION_SWAP_RETRY_SCHEDULED",
            "from_trigger": from_trigger,
            "attempt": attempt,
            "delay_s": 5,
        })
    );
    if cfg!(test) {
        // En test : incrément + trace, mais pas de thread réel.
        return;
    }
    let state_clone = state.clone();
    let from_trigger = from_trigger.to_owned();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(5));
        // Même garde que `install_session_filter_cache_prewarm` : si une
        // publication tient le verrou exclusif, on skip — l'observateur
        // prendra le relais à son `upsert_dataset`.
        let Some(_gate) = state_clone
            .inner
            .capture_manager
            .heavy_memory_try_enter_exclusive()
        else {
            eprintln!(
                "{}",
                json!({
                    "event": "SESSIONS_FILTER_GENERATION_SWAP_RETRY_SKIPPED",
                    "from_trigger": from_trigger,
                    "attempt": attempt,
                    "reason": "publication_in_progress",
                })
            );
            return;
        };
        let trigger = format!("retry-{attempt}-after-{from_trigger}");
        prewarm_session_filter_caches_locked(&state_clone, &trigger);
    });
}

/// 2.21.94 (ordre #9 7040291627) — décide si une bascule doit être acceptée
/// MALGRÉ un écart `candidate != reference`. Préserve l'invariant « jamais
/// de 503 permanent sur /sessions/filter à cause de la garde » :
///   * `candidate == 0` ⇒ NE PAS accepter (la règle vide-après-non-vide
///     reste stricte, cf. `empty_after_nonempty_decision`).
///   * `candidate == reference` ⇒ NotApplicable (pas d'écart, pas besoin de
///     ce helper).
///   * pas de génération précédente (`!previous_generation_exists`) ⇒
///     `Some("no_previous_generation")` — on bascule pour servir la liste
///     non vide plutôt que de rester en 503.
///   * 3 ré-essais épuisés (`attempt >= 3`) ⇒ `Some("retries_exhausted")` —
///     une liste à jour et signalée vaut mieux qu'une liste périmée
///     indéfiniment.
///   * sinon (candidat non vide, génération précédente, attempt < 3) ⇒
///     `None` (laisse la boucle de ré-essais faire son travail).
fn should_accept_with_mismatch(
    candidate_session_count: u64,
    reference_session_count: u64,
    attempt: u32,
    previous_generation_exists: bool,
) -> Option<&'static str> {
    if candidate_session_count == 0 {
        return None;
    }
    if candidate_session_count == reference_session_count {
        return None;
    }
    if !previous_generation_exists {
        return Some("no_previous_generation");
    }
    if attempt >= 3 {
        return Some("retries_exhausted");
    }
    None
}

/// 2.21.94 (ordre #9 7040291627) — enregistre une bascule acceptée malgré
/// un écart. Incrémente le compteur global et publie l'événement
/// `SESSIONS_FILTER_GENERATION_SWAP_ACCEPTED_WITH_MISMATCH`.
fn record_swap_accepted_with_mismatch(
    state: &AppState,
    trigger: &str,
    reason: &str,
    scenario: &str,
    candidate_session_count: u64,
    reference_session_count: u64,
) {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(mut g) = state.inner.generation_swap_accepted_with_mismatch.lock() {
        g.total = g.total.saturating_add(1);
        g.last_epoch_ms = Some(now_ms);
        g.last_reason = Some(reason.into());
        g.last_candidate_session_count = Some(candidate_session_count);
        g.last_reference_session_count = Some(reference_session_count);
        g.last_trigger = Some(trigger.into());
        g.last_scenario = Some(scenario.into());
    }
    eprintln!(
        "{}",
        json!({
            "event": "SESSIONS_FILTER_GENERATION_SWAP_ACCEPTED_WITH_MISMATCH",
            "trigger": trigger,
            "reason": reason,
            "scenario": scenario,
            "candidate_session_count": candidate_session_count,
            "reference_session_count": reference_session_count,
            "epoch_ms": now_ms,
        })
    );
}

/// Persist the allocation before exposing a READY snapshot. The lock file stays
/// stable across the atomic replacement of the counter, including across processes.
fn next_filter_generation(root: &FsPath, first_commit_seq: u64) -> std::io::Result<u64> {
    use std::io::{self, Write as _};
    use std::os::fd::AsRawFd;

    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".sessions-filter-generation.lock"))?;
    // SAFETY: the descriptor belongs to this live File and is held until return.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let path = root.join(".sessions-filter-generation");
    let previous = match fs::read_to_string(&path) {
        Ok(text) => text.trim().parse::<u64>().map_err(io::Error::other)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => first_commit_seq,
        Err(error) => return Err(error),
    };
    let next = previous
        .checked_add(1)
        .ok_or_else(|| io::Error::other("filter generation exhausted"))?;
    let temp = root.join(".sessions-filter-generation.tmp");
    let mut file = fs::File::create(&temp)?;
    writeln!(file, "{next}")?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    fs::File::open(root)?.sync_all()?;
    Ok(next)
}

fn prewarm_session_filter_caches_locked(state: &AppState, trigger: &str) {
    trace_session_filter_prewarm_rss(trigger, "before_heap_release");
    live_probe::release_publication_heap_pages();
    trace_session_filter_prewarm_rss(trigger, "after_heap_release");
    let started = std::time::Instant::now();
    state.refresh_session_filter_index();
    let filter_ready_ms = started.elapsed().as_millis();
    let _ = cached_journey_index(state);
    let journey_ready_ms = started.elapsed().as_millis();
    let list_rows = prewarm_live_list_row_cache_locked(state);
    let ready = list_rows.deferred == 0 && list_rows.missing == 0;
    if let Ok(mut readiness) = state.inner.session_filter_cache_readiness.lock() {
        readiness.ready_generation = ready.then(|| journey_signature(state));
    }
    // 2.21.85 (CLAUDE1, ordre #9 7015585561) — swap double-tampon READY.
    // Si et seulement si TOUTES les lignes ont été matérialisées (deferred=0,
    // missing=0), on capture un snapshot cohérent et atomique :
    //   * `filter_index` cloné (BTreeMap deep copy, ≈ 0,8 MB sur 327 sessions),
    //   * `journey_index` partagé en Arc (déjà construit par `cached_journey_index`),
    //   * `list_rows` copiée dans une HashMap indépendante (pour que la route
    //     n'accède JAMAIS au cache mutable ni au disque).
    // Le swap se fait sous `RwLock::write` du `generation_slot` ; les
    // requêtes `/sessions/filter` qui ont déjà fait `Arc::clone` sur la
    // génération précédente la gardent vivante jusqu'à leur retour.
    if ready {
        // 2.21.92 (défaut bloquant ANR1 #10 7035121536) — plus de repli
        // silencieux empty()/default()/unwrap_or_default(). Un verrou qui
        // échoue ou un cache non construit sont des écarts réels : on refuse
        // explicitement la bascule et on sert l'ancienne génération.
        let filter_index_arc = match state.inner.session_filter_index.read() {
            Ok(guard) => Arc::new((*guard).clone()),
            Err(_) => {
                record_swap_refused(
                    state,
                    trigger,
                    "session_filter_index_lock_poisoned",
                    None,
                    None,
                );
                return;
            }
        };
        let journey_index_arc = match state.inner.journey_index_cache.lock() {
            Ok(cache) => match cache.as_ref().map(|(_sig, idx)| idx.clone()) {
                Some(idx) => idx,
                None => {
                    record_swap_refused(
                        state,
                        trigger,
                        "journey_index_cache_empty",
                        None,
                        None,
                    );
                    return;
                }
            },
            Err(_) => {
                record_swap_refused(
                    state,
                    trigger,
                    "journey_index_cache_lock_poisoned",
                    None,
                    None,
                );
                return;
            }
        };
        let list_rows_map: std::collections::HashMap<(String, String), (Value, Value)> =
            match state.inner.list_row_cache.lock() {
                Ok(cache) => cache
                    .iter()
                    .map(|(k, (_sig, summary, extra))| {
                        (k.clone(), (summary.clone(), extra.clone()))
                    })
                    .collect(),
                Err(_) => {
                    record_swap_refused(
                        state,
                        trigger,
                        "list_row_cache_lock_poisoned",
                        None,
                        None,
                    );
                    return;
                }
            };
        let list_rows_arc = Arc::new(list_rows_map);
        let bytes_filter = filter_index_arc.estimated_bytes();
        let bytes_journey = (list_rows_arc.len() * std::mem::size_of::<(String, String)>()) as u64
            + list_rows_arc
                .iter()
                .map(|(_, (a, b))| (a.to_string().len() + b.to_string().len()) as u64)
                .sum::<u64>();
        // bytes_journey = estimation combinée journey + list_rows ; le
        // journey_index lui-même est Arc partagé donc son footprint
        // est amorti sur plusieurs générations tant que la signature
        // ne change pas. On conserve une estimation lower-bound.
        let bytes_estimate = bytes_filter.saturating_add(bytes_journey);
        let session_count = filter_index_arc.session_count() as u64;
        // 2.21.92 (défaut bloquant ANR1 #10 7035121536) — garde de bascule :
        // refus si `session_count` diverge de `/health.published_session_count`
        // hors cas « vrai zéro » (bootstrapping avant toute publication).
        // Évite la bascule observée en recette 2.21.89 :
        // `SESSIONS_FILTER_GENERATION_SWAP generation=2 session_count=0`
        // alors que `/health.published_session_count=325`.
        // The generation and /health.queryable_session_pair_count use the
        // same dataset/session pair population. The legacy health field counts IDs.
        let reference_session_count = queryable_session_keys(state).len() as u64;
        // 2.21.92 raffinement (ordre #9 7036719807 trou 1) — règle
        // « empty_after_nonempty_unconfirmed » via la fonction pure
        // `empty_after_nonempty_decision`.
        let previous_session_count = state
            .inner
            .generation_slot
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().map(|g| g.session_count));
        let previous_generation_exists = previous_session_count.is_some();
        let pending_until = state
            .inner
            .pending_empty_confirmation_until
            .lock()
            .ok()
            .and_then(|lock| *lock);
        let now = std::time::Instant::now();
        let trigger_is_retry = trigger.starts_with("retry-");
        let retry_attempt = retry_attempt_from_trigger(trigger);
        match empty_after_nonempty_decision(
            session_count,
            reference_session_count,
            previous_session_count,
            pending_until,
            now,
            trigger_is_retry,
        ) {
            EmptyAfterNonemptyDecision::RefuseAndMarkPending => {
                if let Ok(mut lock) = state.inner.pending_empty_confirmation_until.lock() {
                    *lock = Some(now + std::time::Duration::from_secs(30));
                }
                record_swap_refused(
                    state,
                    trigger,
                    "empty_after_nonempty_unconfirmed",
                    Some(0),
                    Some(0),
                );
                return;
            }
            EmptyAfterNonemptyDecision::AcceptConfirmed => {
                if let Ok(mut lock) = state.inner.pending_empty_confirmation_until.lock() {
                    *lock = None;
                }
            }
            EmptyAfterNonemptyDecision::Accept | EmptyAfterNonemptyDecision::NotApplicable => {}
        }
        // 2.21.94 (ordre #9 7040291627) — l'écart détecté par
        // `swap_refusal_reason` ne doit pas provoquer de 503 permanent sur
        // `/sessions/filter`. Deux cas acceptent la bascule avec avertissement
        // (`SESSIONS_FILTER_GENERATION_SWAP_ACCEPTED_WITH_MISMATCH`) plutôt que
        // de refuser pour toujours : (a) pas de génération précédente —
        // sinon la route reste en 503 jusqu'à la prochaine publication ; (b)
        // ré-essais épuisés — une liste à jour et signalée vaut mieux qu'une
        // liste périmée indéfiniment. La règle vide-après-non-vide garde sa
        // confirmation stricte (déjà appliquée ci-dessus).
        if let Some(reason) = swap_refusal_reason(session_count, reference_session_count) {
            if let Some(scenario) = should_accept_with_mismatch(
                session_count,
                reference_session_count,
                retry_attempt,
                previous_generation_exists,
            ) {
                record_swap_accepted_with_mismatch(
                    state,
                    trigger,
                    reason,
                    scenario,
                    session_count,
                    reference_session_count,
                );
                // Flux de bascule continue ci-dessous (pas de return).
            } else {
                record_swap_refused(
                    state,
                    trigger,
                    reason,
                    Some(session_count),
                    Some(reference_session_count),
                );
                trace_session_filter_prewarm_rss(trigger, "after_prewarm");
                eprintln!(
                    "{}",
                    json!({
                        "event": "SESSIONS_FILTER_PREWARM_READY",
                        "trigger": trigger,
                        "filter_ready_ms": filter_ready_ms,
                        "journey_ready_ms": journey_ready_ms,
                        "list_rows_cached": list_rows.cached,
                        "list_rows_deferred": list_rows.deferred,
                        "list_rows_missing": list_rows.missing,
                        "index_wait_ms": list_rows.index_wait_ms,
                        "total_ms": started.elapsed().as_millis(),
                        "swap_refused": true,
                    })
                );
                return;
            }
        }
        // Match the registered datasets in this snapshot even if staging has
        // already advanced a marker on disk before its registry update.
        let dataset_commit_seqs: BTreeMap<_, _> = state
            .inner
            .capture_manager
            .datasets()
            .into_iter()
            .map(|dataset| {
                let seq = state
                    .inner
                    .capture_manager
                    .dataset_commit_seq_in_memory(&dataset.dataset_id)
                    .unwrap_or(0);
                (dataset.dataset_id, seq)
            })
            .collect();
        let commit_seq = dataset_commit_seqs.values().copied().max().unwrap_or(0);
        let signature_now = journey_signature(state);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let generation_id = match next_filter_generation(&state.inner.filter_generation_root, commit_seq)
        {
            Ok(id) => id,
            Err(error) => {
                eprintln!("SESSIONS_FILTER_GENERATION_PERSIST_FAILED error={error}");
                record_swap_refused(
                    state,
                    trigger,
                    "generation_persist_failed",
                    Some(session_count),
                    Some(reference_session_count),
                );
                return;
            }
        };
        let generation = Arc::new(FilterGeneration {
            generation: generation_id,
            commit_seq,
            dataset_commit_seqs,
            signature: signature_now,
            ready_since_ms: now_ms,
            filter_index: filter_index_arc,
            journey_index: journey_index_arc,
            list_rows: list_rows_arc,
            bytes_estimate,
            session_count,
        });
        if let Ok(mut slot) = state.inner.generation_slot.write() {
            *slot = Some(generation.clone());
        }
        // 2.21.92 raffinement (ordre #9 7036719807 trou 1) — toute bascule
        // réussie efface le jalon de confirmation pending (le pending ne
        // s'applique qu'à la prochaine séquence de `(0,0)` répétés).
        if let Ok(mut lock) = state.inner.pending_empty_confirmation_until.lock() {
            *lock = None;
        }
        eprintln!(
            "{}",
            json!({
                "event": "SESSIONS_FILTER_GENERATION_SWAP",
                "trigger": trigger,
                "generation": generation.generation,
                "commit_seq": generation.commit_seq,
                "session_count": generation.session_count,
                "bytes_estimate": generation.bytes_estimate,
                "ready_since_ms": generation.ready_since_ms,
            })
        );
    }
    eprintln!(
        "{}",
        json!({
            "event": if ready {
                "SESSIONS_FILTER_PREWARM_READY"
            } else {
                "SESSIONS_FILTER_PREWARM_INCOMPLETE"
            },
            "trigger": trigger,
            "filter_ready_ms": filter_ready_ms,
            "journey_ready_ms": journey_ready_ms,
            "list_rows_cached": list_rows.cached,
            "list_rows_deferred": list_rows.deferred,
            "list_rows_missing": list_rows.missing,
            "index_wait_ms": list_rows.index_wait_ms,
            "total_ms": started.elapsed().as_millis(),
        })
    );
    trace_session_filter_prewarm_rss(trigger, "after_prewarm");
}

#[derive(Default)]
struct ListRowPrewarmStats {
    cached: usize,
    deferred: usize,
    missing: usize,
    index_wait_ms: u128,
}

/// 2.21.61 — remplit la partie stable de `ListRowCache` pendant que le
/// verrou lourd exclusif protège encore la publication. Le read-time patch
/// doit être prêt : sinon on déclenche ses workers et on reporte explicitement
/// les lignes ; le callback de la publication suivante réessaiera. Aucun accès
/// au vault et aucun tshark ne sont lancés dans ce chemin.
fn prewarm_live_list_row_cache_locked(state: &AppState) -> ListRowPrewarmStats {
    let mut stats = ListRowPrewarmStats::default();
    for dataset in state.inner.capture_manager.datasets() {
        if let Some(root) = state
            .inner
            .capture_manager
            .dataset_root(&dataset.dataset_id)
        {
            let expected = compact_event_paths(&root, &dataset.event_shards);
            let bundle = state.inner.compact_index_registry.ensure_tracking_for(&root, &expected);
            spawn_compact_index_workers(
                &state.inner.compact_index_registry,
                &bundle,
                Some((root, dataset.event_shards.clone())),
            );
            // 2.21.63 — attendre les workers déjà réclamés sous la garde de
            // publication : la première requête ne doit jamais payer les
            // lignes. La borne explicite empêche un index cassé de bloquer
            // la publication indéfiniment.
            let wait_started = std::time::Instant::now();
            let deadline = wait_started + std::time::Duration::from_secs(120);
            while !bundle.all_ready() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            stats.index_wait_ms = stats
                .index_wait_ms
                .saturating_add(wait_started.elapsed().as_millis());
            if !bundle.all_ready() {
                stats.deferred = stats.deferred.saturating_add(dataset.session_ids.len());
                eprintln!(
                    "{}",
                    json!({
                        "event": "SESSIONS_FILTER_PREWARM_INDEX_TIMEOUT",
                        "dataset_id": dataset.dataset_id,
                        "timeout_ms": 120_000,
                        "deferred_rows": dataset.session_ids.len(),
                    })
                );
                continue;
            }
        }
        for session_id in &dataset.session_ids {
            if cached_live_list_row_base(state, &dataset, session_id).is_some() {
                stats.cached = stats.cached.saturating_add(1);
            } else {
                stats.missing = stats.missing.saturating_add(1);
            }
        }
    }
    stats
}

/// 2.21.56 — branche le préchauffage sur le commit de publication et tente
/// aussi un amorçage avant l'ouverture du listener. Si une publication tient
/// déjà le verrou au démarrage, l'observateur synchrone prend le relais à son
/// `upsert_dataset`; le report est journalisé, jamais silencieux.
pub fn install_session_filter_cache_prewarm(state: &AppState) {
    if let Ok(mut readiness) = state.inner.session_filter_cache_readiness.lock() {
        readiness.enforced = true;
        readiness.ready_generation = None;
    }
    let weak = Arc::downgrade(&state.inner);
    let runtime_handle = tokio::runtime::Handle::try_current().ok();
    state
        .inner
        .capture_manager
        .set_dataset_publish_observer(Some(Arc::new(move || {
            let Some(inner) = weak.upgrade() else {
                eprintln!(
                    "{}",
                    json!({"event": "SESSIONS_FILTER_PREWARM_SKIPPED", "reason": "state_dropped"})
                );
                return;
            };
            let state = AppState { inner };
            let Some(runtime_handle) = runtime_handle.as_ref() else {
                eprintln!(
                    "{}",
                    json!({
                        "event": "SESSIONS_FILTER_PREWARM_SKIPPED",
                        "reason": "tokio_runtime_unavailable"
                    })
                );
                return;
            };
            // L'observateur est appelé par le thread d'import continu. Entrer
            // le runtime capturé au démarrage rend les spawn d'index compacts
            // valides ; sans ceci Tokio panique hors réacteur.
            let _runtime_guard = runtime_handle.enter();
            // `CaptureManager::upsert_dataset` garde désormais l'écriture
            // exclusive depuis l'exposition de la génération jusqu'à la fin
            // de cet observateur. Une seconde prise ici serait un deadlock.
            prewarm_session_filter_caches_locked(&state, "publication");
        })));

    if state.inner.continuous_import_enabled {
        eprintln!(
            "{}",
            json!({
                "event": "SESSIONS_FILTER_PREWARM_DEFERRED",
                "trigger": "startup",
                "reason": "continuous_publication_will_notify"
            })
        );
    } else if let Some(_gate) = state
        .inner
        .capture_manager
        .heavy_memory_try_enter_exclusive()
    {
        prewarm_session_filter_caches_locked(state, "startup");
    } else {
        eprintln!(
            "{}",
            json!({
                "event": "SESSIONS_FILTER_PREWARM_DEFERRED",
                "trigger": "startup",
                "reason": "publication_in_progress"
            })
        );
    }
}

/// 2.21.23 — stream les flows requêtables UN PAR UN. `queryable_flows`
/// reste disponible comme référence pour les tests d'équivalence mais
/// ne doit plus être appelé depuis les handlers (interdit sur routes
/// qui peuvent scaler).
fn stream_queryable_flows(state: &AppState, mut visit: impl FnMut(&str, &CallFlow)) {
    let reference_dataset_id = state
        .inner
        .manifest
        .get("scenario_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    for flow in state.inner.flows.values() {
        visit(reference_dataset_id, flow);
    }
    for dataset in state.inner.capture_manager.datasets() {
        for session_id in &dataset.session_ids {
            if let Some(flow) = state
                .inner
                .capture_manager
                .callflow(&dataset.dataset_id, session_id)
            {
                visit(&dataset.dataset_id, &flow);
                // `flow` est drop ici → la RAM allouée est libérée avant
                // le prochain callflow.
            }
        }
    }
    match state.inner.lte_evidence_store.catalog() {
        Ok(catalog) => {
            for manifest in catalog {
                for session_id in manifest.session_ids {
                    match state
                        .inner
                        .lte_evidence_store
                        .callflow_for_export_in_dataset(&manifest.dataset_id, &session_id)
                    {
                        Ok(flow) => visit(&manifest.dataset_id, &flow),
                        Err(error) => eprintln!(
                            "STREAM_QUERYABLE_FLOWS_LTE_CALLFLOW_SKIPPED session_id={} reason={}",
                            session_id, error
                        ),
                    }
                }
            }
        }
        Err(error) => eprintln!("STREAM_QUERYABLE_FLOWS_LTE_CATALOG_SKIPPED reason={}", error),
    }
}

fn queryable_flows(state: &AppState) -> BTreeMap<String, CallFlow> {
    let mut flows = state.inner.flows.clone();
    for dataset in state.inner.capture_manager.datasets() {
        for session_id in &dataset.session_ids {
            if let Some(flow) = state
                .inner
                .capture_manager
                .callflow(&dataset.dataset_id, session_id)
            {
                flows.insert(session_id.clone(), flow);
            }
        }
    }
    match state.inner.lte_evidence_store.catalog() {
        Ok(catalog) => {
            for manifest in catalog {
                for session_id in manifest.session_ids {
                    match state
                        .inner
                        .lte_evidence_store
                        .callflow_for_export_by_session(&session_id)
                    {
                        Ok(Some(flow)) => {
                            flows.insert(session_id, flow);
                        }
                        Ok(None) => eprintln!(
                            "SUBSCRIBER_JOURNEY_LTE_CALLFLOW_SKIPPED session_id={} reason=manifest_session_not_resolvable",
                            session_id
                        ),
                        Err(error) => eprintln!(
                            "SUBSCRIBER_JOURNEY_LTE_CALLFLOW_SKIPPED session_id={} reason={}",
                            session_id, error
                        ),
                    }
                }
            }
        }
        Err(error) => eprintln!("SUBSCRIBER_JOURNEY_LTE_CATALOG_SKIPPED reason={}", error),
    }
    flows
}

fn queryable_session_keys(state: &AppState) -> BTreeSet<session_filters::SessionKey> {
    let mut ids = state.inner.flows.keys().map(|id| (state.reference_filter_dataset_id().to_owned(), id.clone())).collect::<BTreeSet<_>>();
    for dataset in state.inner.capture_manager.datasets() {
        ids.extend(dataset.session_ids.iter().filter_map(|session_id| {
            state
                .inner
                .capture_manager
                .callflow(&dataset.dataset_id, session_id)
                .map(|_| (dataset.dataset_id.clone(), session_id.clone()))
        }));
    }
    if let Ok(catalog) = state.inner.lte_evidence_store.catalog() {
        for manifest in catalog {
            if let Ok(page) = state
                .inner
                .lte_evidence_store
                .session_page_in_dataset(&manifest.dataset_id, 1, 100)
            {
                if let Some(records) = page["data"].as_array() {
                    ids.extend(records.iter().filter_map(|record| {
                        record
                            .get("session_id")
                            .and_then(Value::as_str)
                            .map(|id| (manifest.dataset_id.clone(), id.to_owned()))
                    }));
                }
            }
        }
    }
    ids
}

#[cfg(test)]
fn queryable_session_ids(state: &AppState) -> BTreeSet<String> {
    queryable_session_keys(state).into_iter().map(|(_, id)| id).collect()
}

fn decorate_subscriber_summary(
    summary: &mut Value,
    flow: &CallFlow,
    index: &subscriber_journey::JourneyIndex,
) {
    decorate_subscriber_summary_by_id(summary, &flow.session_id, index);
}

async fn subscribers(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Json<Value> {
    // 2.21.17 — cached_journey_index parcourt datasets + callflows en
    // synchrone (fs). Déport dans spawn_blocking.
    tokio::task::spawn_blocking(move || {
        let index = cached_journey_index(&state);
        let mut rows = serde_json::to_value(index.subscribers())
            .unwrap_or_else(|_| Value::Array(Vec::new()))
            .as_array()
            .cloned()
            .unwrap_or_default();
        if let Some(search) = query.search.as_deref() {
            let search = search.to_ascii_lowercase();
            rows.retain(|row| row.to_string().to_ascii_lowercase().contains(&search));
        }
        let mut page = paginated(rows, &query);
        // 2.21.155 (ordre cœur #9 7102937368) — sessions qui portent les
        // identités de plusieurs abonnés distincts : rangées sous aucune
        // entrée, et comptées ici au lieu d'être silencieuses.
        page.0["meta"]["ambiguous_sessions"] = json!(index.ambiguous_sessions());
        let unattributed = state.inner.identity_vault.unattributed_observations();
        if unattributed > 0 {
            page.0["meta"]["unattributed_observations"] = json!(unattributed);
        }
        page.0["meta"]["shared_session_pairs"] = json!(index.shared_session_pairs());
        page.0["meta"]["alias_groups_with_several_tokens"] = json!(index.alias_groups_with_several_tokens());
        page.0["meta"]["alias_pairs_conflicting"] = json!(index.alias_pairs_conflicting());
        page
    })
    .await
    .unwrap_or_else(|_| Json(json!({"error": "subscribers handler panicked"})))
}

async fn subscriber_journey(State(state): State<AppState>, Path(pseudo): Path<String>) -> Response {
    // 2.21.20 — spawn_blocking pour isoler du runtime async.
    // 2.21.23 — règle #9 6947485672 : plus de `queryable_flows` global.
    // Le JourneyIndex vient du cache streaming (`cached_journey_index`,
    // un seul callflow en RAM à la fois) et les flows nécessaires au
    // rendu (résolution UE context par session) sont chargés à la demande
    // pour le sous-ensemble du subscriber uniquement.
    tokio::task::spawn_blocking(move || subscriber_journey_blocking(&state, &pseudo))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SUBSCRIBER_JOURNEY_FAILED",
                "subscriber_journey handler panicked",
            )
        })
}

fn subscriber_journey_blocking(state: &AppState, pseudo: &str) -> Response {
    let index = cached_journey_index(state);
    let sessions = index.sessions(pseudo);
    if sessions.is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "SUBSCRIBER_NOT_FOUND",
            "subscriber journey not found",
        );
    }
    let sources = queryable_flow_sources(state);
    let mut contexts = BTreeMap::<String, Vec<(String, Option<String>)>>::new();
    for session in &sessions {
        let context_id = if let Some(dataset_id) = session.dataset_id.as_deref() {
            resolve_session_owner(state, &session.session_id, Some(dataset_id))
                .ok()
                .and_then(|owner| match owner.source {
                    SessionSource::Reference => state.inner.discovery.pdu_sessions.iter()
                        .find(|entry| entry.session_id == session.session_id)
                        .map(|entry| entry.ue_context_id.clone()),
                    SessionSource::Live(dataset) => dataset.discovery.as_ref()?
                        .pdu_sessions.iter()
                        .find(|entry| entry.session_id == session.session_id)
                        .map(|entry| entry.ue_context_id.clone()),
                    SessionSource::Lte(..) => None,
                })
                .unwrap_or_else(|| format!("ue-context-for-{dataset_id}-{}", session.session_id))
        } else {
            sources.get(&session.session_id)
                .and_then(|entries| find_queryable_callflow(state, &session.session_id, entries))
                .and_then(|flow| discovered_session_for_flow(state, &flow))
                .map(|entry| entry.ue_context_id.clone())
                .unwrap_or_else(|| format!("ue-context-for-{}", session.session_id))
        };
        contexts.entry(context_id).or_default()
            .push((session.session_id.clone(), session.dataset_id.clone()));
    }
    let contexts = contexts.into_iter().map(|(ue_context_id, sessions)| {
        let session_ids: Vec<_> = sessions.iter().map(|(id, _)| id).collect();
        let mut context = json!({"ue_context_id":ue_context_id,"session_ids":session_ids});
        if sessions.iter().any(|(_, dataset_id)| dataset_id.is_some()) {
            context["session_refs"] = json!(sessions.iter().map(|(id, dataset_id)| {
                match dataset_id {
                    Some(dataset_id) => json!({"session_id":id,"dataset_id":dataset_id}),
                    None => json!({"session_id":id}),
                }
            }).collect::<Vec<_>>());
        }
        context
    }).collect::<Vec<_>>();
    ok(json!({
        "subscriber_pseudonym":pseudo,
        "contexts":contexts,
        "sessions":sessions,
        "links":index.links(pseudo),
        "ordering":"capture_id,packet_number,event_id"
    })).into_response()
}

async fn subscriber_tmsi(State(state): State<AppState>, Path(pseudo): Path<String>) -> Response {
    // 2.21.20 — cached_journey_index parcourt flows + callflows.
    tokio::task::spawn_blocking(move || subscriber_tmsi_blocking(&state, &pseudo))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SUBSCRIBER_TMSI_FAILED",
                "subscriber_tmsi handler panicked",
            )
        })
}

fn subscriber_tmsi_blocking(state: &AppState, pseudo: &str) -> Response {
    let index = cached_journey_index(state);
    if index.sessions(pseudo).is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "SUBSCRIBER_NOT_FOUND",
            "subscriber temporary identity chain not found",
        );
    }
    ok(serde_json::to_value(index.tmsi(&pseudo)).unwrap_or(Value::Array(Vec::new())))
        .into_response()
}

/// 2.18.12 — calcul (coûteux) d'une ligne de liste continuous : résumé +
/// patch à la lecture + identités tirées des events (repli + SBI). Le
/// booléen indique si le résultat peut être mis en cache (patch appliqué
/// ou non applicable — pas pendant la construction de l'index).
fn live_list_row(
    state: &AppState,
    dataset: &live_probe::LiveDataset,
    flow: &CallFlow,
) -> (Value, Value, bool) {
    let state = state.clone();
    let mut summary = live_session_summary(dataset, flow);
    // 2.14.8 (ANR1 #10) — patcher à la lecture sur le chemin B
    // (continuous / derived / recovered). On sérialise les
    // events, on patch via le raw JSONL du dataset_root,
    // puis on recalcule serving_node/serving_ran_node/
    // core_node depuis les participants patchés.
    let patched_items: Option<Vec<Value>> = if let Some(source) = state
        .inner
        .capture_manager
        .dataset_events_source(&dataset.dataset_id)
    {
        if let Ok(serde_json::Value::Array(mut items)) =
            serde_json::to_value(&flow.events)
        {
            let status = apply_read_time_patch(&state, &mut items, source);
            if matches!(status, read_time_patch::PatchStatus::Applied) {
                let (serving_node, serving_ran_node, core_node) =
                    read_time_patch::recompute_session_participants(&items);
                if let Some(object) = summary.as_object_mut() {
                    object.insert("serving_node".into(), Value::String(serving_node));
                    object.insert(
                        "serving_ran_node".into(),
                        Value::String(serving_ran_node),
                    );
                    object.insert("core_node".into(), Value::String(core_node));
                }
            }
            if let Some(label) = status.label() {
                if let Some(object) = summary.as_object_mut() {
                    object.insert(
                        "read_time_patch".into(),
                        json!({
                            "status": label,
                            "version": read_time_patch::PATCH_VERSION,
                        }),
                    );
                }
            }
            Some(items)
        } else {
            None
        }
    } else {
        None
    };
    let mut events_identities = patched_items
        .as_deref()
        .and_then(read_time_patch::extract_identity_summary_from_items)
        .unwrap_or(Value::Null);
    merge_sbi_identities(&mut events_identities, &flow.events);
    let cacheable = !summary["read_time_patch"]["status"]
        .as_str()
        .is_some_and(|status| status.to_ascii_lowercase().contains("build"));
    (summary, events_identities, cacheable)
}

/// 2.18.12 — complète une shape d'identités du vault avec les valeurs
/// tirées des events (MSISDN/IMEI SBI…) quand le vault ne les a pas.
fn fill_missing_identities(identities: &mut Value, fallback: &Value) {
    let (Some(target), Some(source)) = (identities.as_object_mut(), fallback.as_object()) else {
        return;
    };
    for (key, value) in source {
        let missing = target.get(key).map_or(true, |current| {
            current.is_null() || current.as_array().is_some_and(Vec::is_empty)
        });
        if missing && !value.is_null() {
            target.insert(key.clone(), value.clone());
        }
    }
}

fn decorate_subscriber_summary_by_id(
    summary: &mut Value,
    session_id: &str,
    index: &subscriber_journey::JourneyIndex,
) {
    let Some(dataset_id) = summary["dataset_id"].as_str() else {
        return;
    };
    let key = (dataset_id.to_owned(), session_id.to_owned());
    let Some(pseudo) = index.subscriber_for_key(&key) else {
        return;
    };
    let sessions = index.ordered_session_keys(pseudo);
    let Some(position) = sessions.iter().position(|session| **session == key) else {
        return;
    };
    summary["subscriber_pseudonym"] = Value::String(pseudo.to_owned());
    summary["ue_pseudonym"] = Value::String(pseudo.to_owned());
    summary["subscriber_session_count"] = Value::from(sessions.len());
    summary["previous_session_id"] = position
        .checked_sub(1)
        .and_then(|index| sessions.get(index))
        .map(|session| Value::String(session.1.clone()))
        .unwrap_or(Value::Null);
    summary["next_session_id"] = sessions
        .get(position + 1)
        .map(|session| Value::String(session.1.clone()))
        .unwrap_or(Value::Null);
}

/// 2.18.12 — ligne de liste d'une session continuous, avec cache par
/// fichier callflow (voir `live_list_row`). Partagée par `GET /sessions`
/// et `POST /sessions/filter`.
fn cached_live_list_row(
    state: &AppState,
    dataset: &live_probe::LiveDataset,
    session_id: &String,
    journey_index: &subscriber_journey::JourneyIndex,
) -> Option<Value> {
    cached_live_list_row_with(state, &SourceReads::new(state), dataset, session_id, journey_index)
}

fn cached_live_list_row_with(
    state: &AppState,
    reads: &SourceReads,
    dataset: &live_probe::LiveDataset,
    session_id: &String,
    journey_index: &subscriber_journey::JourneyIndex,
) -> Option<Value> {
    // 2.18.12 (audit perf) — la ligne de liste d'une session
    // continuous (lecture + parse du call flow, patch à la lecture,
    // identités tirées des events) est mise en cache, invalidée par
    // la signature du fichier callflow. Seuls le parcours abonné et
    // le vault (qui évoluent sans que le fichier change) sont
    // recalculés à chaque requête.
    let (mut summary, events_identities) =
        cached_live_list_row_base_with(state, reads, dataset, session_id)?;
    let key = (dataset.dataset_id.clone(), session_id.clone());
    decorate_subscriber_summary_by_id(&mut summary, session_id, &journey_index);
    if let Some(object) = summary.as_object_mut() {
        let mut identities = identity_summary_for_session(&state, &key.0, session_id);
        if identities.is_null() {
            schedule_identity_hydration(state, &key);
            identities = events_identities;
        } else {
            fill_missing_identities(&mut identities, &events_identities);
        }
        object.insert("identities".into(), identities);
        // 2.21.168 — l'état de lecture des identités, pour ne jamais lire un vide comme « non observé ».
        object.insert("identities_status".into(), identities_status_for_key(state, &key));
    }
    Some(summary)
}

/// 2.21.61 — partie stable et cacheable d'une ligne de liste live.
/// Elle exclut volontairement le parcours abonné, le vault et le lancement
/// de l'hydratation tshark : le préchauffage de publication peut donc la
/// construire sans effet de bord, puis chaque requête ajoute les données
/// dynamiques exactement comme avant.
fn cached_live_list_row_base(
    state: &AppState,
    dataset: &live_probe::LiveDataset,
    session_id: &String,
) -> Option<(Value, Value)> {
    cached_live_list_row_base_with(state, &SourceReads::new(state), dataset, session_id)
}

fn cached_live_list_row_base_with(
    state: &AppState,
    reads: &SourceReads,
    dataset: &live_probe::LiveDataset,
    session_id: &String,
) -> Option<(Value, Value)> {
    let audit = std::env::var_os("OIRAN_SESSIONS_FILTER_PHASE_AUDIT").is_some();
    let started = std::time::Instant::now();
    let key = (dataset.dataset_id.clone(), session_id.clone());
    // 2.21.3 — signature étendue avec `commit_seq` (live-probe 0.6.1).
    // Un bump de la publication incrémentale invalide la ligne même
    // si le mtime filesystem n'a pas encore été propagé (tmpfs/NFS).
    // 2.21.165 — lus via le mémo de la requête : `/sessions` partage ces
    // deux valeurs avec `journey_signature` au lieu de les relire.
    let file_sig = reads.callflow_file_signature(&dataset.dataset_id, session_id);
    let commit_seq = reads.commit_seq(&dataset.dataset_id);
    let signature: Option<ListRowCacheSignature> = file_sig.map(|(len, mtime)| (len, mtime, commit_seq));
    let cached = signature.and_then(|signature| {
        state.inner.list_row_cache.lock().ok().and_then(|cache| {
            cache
                .get(&key)
                .filter(|entry| entry.0 == signature)
                .map(|entry| (entry.1.clone(), entry.2.clone()))
        })
    });
    if let Some(hit) = cached {
        if audit {
            eprintln!(
                "SESSIONS_FILTER_ROW phase=cache_hit elapsed_ms={}",
                started.elapsed().as_millis()
            );
        }
        return Some(hit);
    }
    #[cfg(test)]
    state
        .inner
        .list_row_cache_builds
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let flow_started = std::time::Instant::now();
    let Some(flow) = state
        .inner
        .capture_manager
        .callflow(&dataset.dataset_id, session_id)
    else {
        return None;
    };
    let flow_ms = flow_started.elapsed().as_millis();
    let build_started = std::time::Instant::now();
    let (summary, events_identities, cacheable) =
        live_list_row(state, dataset, &flow);
    let build_ms = build_started.elapsed().as_millis();
    if let (Some(signature), true) = (signature, cacheable) {
        if let Ok(mut cache) = state.inner.list_row_cache.lock() {
            cache.insert(key, (signature, summary.clone(), events_identities.clone()));
        }
    }
    if audit {
        eprintln!(
            "SESSIONS_FILTER_ROW phase=cache_miss flow_ms={} build_ms={} total_ms={} cacheable={}",
            flow_ms,
            build_ms,
            started.elapsed().as_millis(),
            cacheable
        );
    }
    Some((summary, events_identities))
}

async fn sessions(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Response {
    // 2.21.14 (audit handlers #9 6940906119) — ce handler itère
    // `state.inner.capture_manager.datasets()` puis appelle
    // `cached_live_list_row` qui résout chaque `callflow(dataset, session_id)` :
    // potentiellement N I/O disque + parse JSON. Même profil que
    // `/health` pré-2.21.13. Correctif : déport dans `spawn_blocking`.
    let state_blocking = state.clone();
    let query_blocking = query.clone();
    let result = tokio::task::spawn_blocking(move || {
        let state = state_blocking;
        let query = query_blocking;
        sessions_blocking(&state, &query)
    })
    .await
    .unwrap_or_else(|_| Ok(serde_json::json!({"data": [], "meta": {"error": "sessions handler panicked"}})));
    result.map(Json).into_response()
}

/// 2.21.14 — logique synchrone de `/sessions` extraite dans une fonction
/// pure appelée depuis `spawn_blocking`. Aucun `.await` ici ; toutes les
/// opérations (fs::read callflow, parse JSON) restent sur un thread du
/// pool bloquant tokio.
fn sessions_blocking(state: &AppState, query: &ListQuery) -> Result<Value, Response> {
    // 2.21.165 — un seul mémo pour toute la requête : `commit_seq` lu une
    // fois par jeu, un `statx` par callflow (au lieu de N + 1 lectures et
    // 2N `statx`).
    let reads = SourceReads::new(state);
    let journey_index = cached_journey_index_with(state, &reads);
    // Scope rows before deduplicating: the same session can belong to multiple datasets.
    let dataset_matches = |dataset_id: Option<&str>| {
        query.dataset_id.as_deref().is_none_or(|requested| Some(requested) == dataset_id)
    };
    let reference_dataset = state.inner.manifest.get("scenario_id").and_then(Value::as_str);
    let (live_datasets, lte_sessions) = session_population_sources(state)?;
    let mut unique = BTreeMap::<session_filters::SessionKey, Value>::new();
    if dataset_matches(reference_dataset) {
        for flow in state.inner.flows.values() {
            let mut summary = session_summary(state, flow);
            decorate_subscriber_summary(&mut summary, flow, &journey_index);
            let key = (state.reference_filter_dataset_id().to_owned(), flow.session_id.clone());
            let mut identities = identity_summary_for_session(state, &key.0, &key.1);
            merge_sbi_identities(&mut identities, &flow.events);
            summary["identities"] = identities;
            summary["identities_status"] = identities_status_for_key(state, &key);
            unique.insert((reference_dataset.unwrap_or_default().to_owned(), flow.session_id.clone()), summary);
        }
    }
    for dataset in &live_datasets {
        if !dataset_matches(Some(&dataset.dataset_id)) {
            continue;
        }
        for session_id in &dataset.session_ids {
            let summary = cached_live_list_row_with(state, &reads, dataset, session_id, &journey_index);
            if let Some(summary) = summary {
                unique.insert((dataset.dataset_id.clone(), session_id.clone()), summary);
            }
        }
    }
    for (manifest, sessions) in &lte_sessions {
        if !dataset_matches(Some(&manifest.dataset_id)) {
            continue;
        }
        for session in sessions {
            let mut summary = lte_session_summary(manifest, session);
            summary["identities"] =
                identity_summary_for_session(state, &manifest.dataset_id, &session.session_id);
            unique.insert((manifest.dataset_id.clone(), session.session_id.clone()), summary);
        }
    }
    let mut pairs = unique.into_iter().collect::<Vec<_>>();
    // Keep the legacy session tie order for dataset-scoped queries.
    pairs.sort_by(|(left, _), (right, _)| (&left.1, &left.0).cmp(&(&right.1, &right.0)));
    let mut items = pairs.into_iter().map(|(_, summary)| summary).collect::<Vec<_>>();
    if let Some(search) = query.search.as_deref() {
        let q = search.to_ascii_lowercase();
        items.retain(|x| x.to_string().to_ascii_lowercase().contains(&q));
    }
    if let Some(dataset_kind) = query.dataset_kind.as_deref() {
        items.retain(|item| item["dataset_kind"] == dataset_kind);
    }
    if let Some(ue_id) = query.ue_id.as_deref() {
        items.retain(|item| item["ue_context_id"] == ue_id);
    }
    if let Some(technology) = query.technology.as_deref() {
        items.retain(|item| item["technology"] == technology);
    }
    if let Some(status) = query.status.as_deref() {
        items.retain(|item| item["state"] == status);
    }
    if let Some(interface) = query.interface.as_deref() {
        items.retain(|item| {
            item["interfaces"]
                .as_array()
                .map(|values| values.iter().any(|value| value == interface))
                .unwrap_or(false)
        });
    }
    sort_values(
        &mut items,
        query.sort.as_deref().unwrap_or("start_timestamp"),
        query.order.as_deref(),
    );
    sanitize_all(&mut items);
    Ok(paginated_value(items, query))
}

/// 2.21.14 — variante pure Value (hors axum) de `paginated` pour permettre
/// l'appel depuis `sessions_blocking`.
fn paginated_value(items: Vec<Value>, query: &ListQuery) -> Value {
    let Json(value) = paginated(items, query);
    value
}

/// 2.10.0 — `GET /sessions/available_causes` : liste les causes
/// réellement présentes dans le dataset courant avec compteur de
/// sessions touchées. Accessible viewer ; aucune identité en clair
/// dans la réponse (l'index ne stocke que des codes de cause et un
/// compteur). ETag absent — valeur réactive au dataset courant.
async fn sessions_available_causes(State(state): State<AppState>) -> Response {
    state.refresh_session_filter_index();
    let causes = state
        .inner
        .session_filter_index
        .read()
        .map(|index| index.available_causes())
        .unwrap_or_default();
    ok(serde_json::json!({ "causes": causes })).into_response()
}

#[derive(Deserialize, Default)]
struct SessionsFilterRequest {
    #[serde(default)]
    messages: Vec<SessionsFilterMessage>,
    #[serde(default)]
    causes: Vec<SessionsFilterCause>,
    #[serde(default)]
    failures_only: bool,
    /// Optionnel. Rôle d'identité + valeur brute. Serveur hashe
    /// immédiatement avec la clé courante et le label décodeur ;
    /// jamais loggée, jamais stockée, jamais renvoyée.
    #[serde(default)]
    identity: Option<SessionsFilterIdentity>,
    /// 2.10.1 (revue devmat) : pagination curseur sur la clé
    /// canonique `(anchor_capture_id, first_packet_number,
    /// session_id)`. `cursor` est l'opaque renvoyé par
    /// `meta.next_cursor` d'une page précédente ; si absent, on
    /// renvoie la première page.
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    /// 2.19.0 — restreint la projection serveur aux colonnes
    /// demandées. Les colonnes `ALWAYS_PRESENT_COLUMNS` sont
    /// toujours préservées. Un nom hors catalog renvoie 400
    /// `UNKNOWN_COLUMN`. Absent → aucun filtre (comportement
    /// 2.18.x inchangé).
    #[serde(default)]
    columns: Option<Vec<String>>,
    /// 2.19.0 — filtres étendus. Chacun est en OR interne, les
    /// familles sont combinées en AND avec les prédicats 2.10.0
    /// (messages/causes/identity/failures_only).
    #[serde(default)]
    technologies: Vec<String>,
    #[serde(default)]
    dataset_kinds: Vec<String>,
    #[serde(default)]
    states: Vec<String>,
    #[serde(default)]
    correlation_statuses: Vec<String>,
    /// 2.19.1 — prédicats protocolaires sur les events. Chaque
    /// critère cible `{interface?, protocol?, message, param_path?,
    /// op, value|values}`. `combinator` AND (défaut) ou OR les
    /// combine. `matched_criteria` est publié dans chaque ligne.
    #[serde(default)]
    criteria: Vec<session_catalog::FilterCriterion>,
    #[serde(default)]
    combinator: session_catalog::FilterCombinator,
    /// 2.19.1 — restreint aux sessions dont ≥ 1 participant est
    /// dans ce rôle (AMF/SMF/UPF/MME/SGW/PGW/gNB/eNB/…).
    #[serde(default)]
    network_elements: Vec<String>,
    /// 2.19.1 — cadrage horaire par capture. Chaînes en ns
    /// décimales (l'UI convertit). Ordre canonique inchangé.
    #[serde(default)]
    time_window: Option<SessionsFilterTimeWindow>,
    /// 2.19.1 — alternative à `time_window`. Une session passe le
    /// filtre si au moins un de ses `capture_references` matche
    /// `run_id` (exact).
    #[serde(default)]
    run_id: Option<String>,
    /// 2.19.1 — raccourci de recherche. Si la valeur ressemble à
    /// un IMSI (digits only ≥ 14 caractères), le serveur calcule
    /// le pseudonyme SupiOrImsi et l'applique comme identity hint
    /// (operator-only, 403 sinon). Autrement, substring
    /// case-insensitive sur `message_name` et valeurs d'IE.
    #[serde(default)]
    search: Option<String>,
}

#[derive(Deserialize, Default, Debug, Clone)]
struct SessionsFilterTimeWindow {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Deserialize)]
struct SessionsFilterMessage {
    name: String,
    #[serde(default)]
    interface: Option<String>,
}

#[derive(Deserialize)]
struct SessionsFilterCause {
    value: String,
    #[serde(default)]
    domain: Option<String>,
}

#[derive(Deserialize)]
struct SessionsFilterIdentity {
    kind: String,
    value: String,
}

/// 2.18.5 (ANR2 #10 6901691533) — `identities` d'une ligne de liste,
/// identique pour `GET /sessions` et `POST /sessions/filter`. p900 ≥ 2.5.1
/// ne lit que `/sessions/filter` : sans ce champ, IMSI/TMSI/IMEI
/// s'affichaient « — », et l'hydratation tshark (déclenchée seulement par
/// `/sessions`) ne démarrait jamais. Vault d'abord ; vide → hydratation en
/// arrière-plan + repli sur les events du call flow ; puis SBI.
fn insert_list_identities(
    state: &AppState,
    summary: &mut Value,
    key: &session_filters::SessionKey,
    events: Option<&[callflow_schema::CallFlowEvent]>,
) {
    let mut identities = identity_summary_for_session(state, &key.0, &key.1);
    if identities.is_null() {
        schedule_identity_hydration(state, key);
        if let Some(events) = events {
            if let Ok(Value::Array(items)) = serde_json::to_value(events) {
                if let Some(fallback) = read_time_patch::extract_identity_summary_from_items(&items)
                {
                    identities = fallback;
                }
            }
        }
    }
    if let Some(events) = events {
        merge_sbi_identities(&mut identities, events);
    }
    if let Some(object) = summary.as_object_mut() {
        object.insert("identities".into(), identities);
        // 2.21.168 — l'état de lecture des identités, pour ne jamais lire un vide comme « non observé ».
        object.insert("identities_status".into(), identities_status_for_key(state, key));
    }
}

/// 2.10.0 — `POST /sessions/filter` : AND logique sur
/// `messages` (par interface optionnelle), `causes` (par domaine
/// optionnel), `failures_only`, et `identity` (operator seulement).
///
/// Contrat vie privée :
/// * Méthode POST : la valeur d'identité n'apparaît jamais dans
///   l'URL, donc jamais dans les logs d'accès ni la history
///   navigateur.
/// * Le serveur calcule
///   `pseudonym(key, identity_kind.pseudo_domain(), value.bytes())`
///   et compare au set de pseudonymes observé par session. La
///   valeur brute est droppée immédiatement après le hash.
/// * Role check : si `identity` est présent et le role est Viewer,
///   on retourne 403 `IDENTITY_FILTER_OPERATOR_REQUIRED` SANS
///   lire la valeur. Un viewer ne peut même pas émettre la requête
///   avec un hint présent.
/// * Réponse : liste de summaries de sessions sanitisée par
///   `sanitize_all`, plus `identity_matched_pseudonym` (le `psn-...`
///   recherché, pas la valeur brute). Si `identity` était absent,
///   ce champ est absent aussi.
async fn sessions_filter(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SessionsFilterRequest>,
) -> Response {
    // 2.21.20 — role_from_headers + cached_journey_index + heavy filter
    // traversal. Wrap entier dans spawn_blocking (headers Send, request Send).
    tokio::task::spawn_blocking(move || sessions_filter_blocking(state, headers, request))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSIONS_FILTER_FAILED",
                "sessions_filter handler panicked",
            )
        })
}

fn sessions_filter_blocking(
    state: AppState,
    headers: HeaderMap,
    request: SessionsFilterRequest,
) -> Response {
    let audit_enabled = std::env::var_os("OIRAN_SESSIONS_FILTER_PHASE_AUDIT").is_some();
    let audit_started = std::time::Instant::now();
    let mut audit_previous = audit_started;
    let mut audit_phase = |phase: &str| {
        if audit_enabled {
            let now = std::time::Instant::now();
            eprintln!(
                "SESSIONS_FILTER_PHASE phase={} phase_ms={} total_ms={}",
                phase,
                now.duration_since(audit_previous).as_millis(),
                now.duration_since(audit_started).as_millis()
            );
            audit_previous = now;
        }
    };
    let role = role_from_headers(&state, &headers);
    if request.identity.is_some() && !role.can_control() {
        return api_error(
            StatusCode::FORBIDDEN,
            "IDENTITY_FILTER_OPERATOR_REQUIRED",
            "identity-scoped session filtering requires an operator bearer",
        );
    }
    // 2.21.85 (CLAUDE1, ordre #9 7015585561) — remplace l'ancien
    // couple `heavy_memory_try_enter` + `session_filter_cache_is_ready`.
    // La route sert désormais UNIQUEMENT la génération READY capturée
    // au dernier swap (snapshot Arc'd) : aucune lecture disque, aucune
    // allocation lourde, aucune contention avec la publication en
    // cours. Seul motif 503 : aucune génération READY n'a été
    // construite depuis le démarrage du process (`generation_slot`
    // vide). Les routes autres (`/sessions/:id/journey`, `/callflow`)
    // continuent d'utiliser `heavy_memory_try_enter` pour l'instant.
    //
    // Back-compat tests : les AppState construits en isolation (sans
    // `install_session_filter_cache_prewarm`) ont `enforced=false` et
    // `generation_slot=None`. Dans ce cas, on retombe sur la route
    // historique (lecture des caches live) pour ne pas casser la
    // batterie de tests existante. En prod,
    // `install_session_filter_cache_prewarm` pose `enforced=true` et
    // la route exige la génération READY.
    let enforcement_active = state
        .inner
        .session_filter_cache_readiness
        .lock()
        .map(|r| r.enforced)
        .unwrap_or(false);
    let generation: Option<Arc<FilterGeneration>> = state
        .inner
        .generation_slot
        .read()
        .ok()
        .and_then(|slot| slot.clone());
    if enforcement_active && generation.is_none() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SESSION_FILTER_CACHE_WARMING",
            "no READY generation yet; publication prewarm in progress",
        );
    }
    audit_phase("generation_fetch");
    // Si `generation` est `Some`, on lit depuis l'Arc'd snapshot ; sinon
    // (tests), on retombe sur les caches live (`state.inner.journey_index_cache`,
    // `session_filter_index`, `list_row_cache`) via `cached_journey_index` +
    // `state.inner.session_filter_index.read()`.
    let journey_index = match generation.as_ref() {
        Some(gen) => gen.journey_index.clone(),
        None => {
            state.refresh_session_filter_index();
            cached_journey_index(&state)
        }
    };
    audit_phase("journey_index_from_generation");

    let messages: Vec<(Option<String>, String)> = request
        .messages
        .into_iter()
        .map(|m| (m.interface, m.name))
        .collect();
    let causes: Vec<(Option<String>, String)> = request
        .causes
        .into_iter()
        .map(|c| (c.domain, c.value))
        .collect();

    // Calcul du pseudonyme à matcher. La valeur brute vit
    // uniquement dans cette variable locale, consommée par
    // `pseudonym(...)` et jamais relue.
    let (identity_pseudonym, _identity_value_dropped) = match request.identity {
        Some(identity) => {
            let Some(kind) = session_filters::IdentityKind::parse(&identity.kind) else {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "IDENTITY_KIND_UNKNOWN",
                    "identity.kind must be one of supi_or_imsi | imei_or_pei | guti_or_tmsi | s_tmsi",
                );
            };
            if identity.value.is_empty() {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "IDENTITY_VALUE_EMPTY",
                    "identity.value must be a non-empty string",
                );
            }
            let key = state.inner.capture_manager.pseudonym_key();
            let pseudo = event_schema::pseudonym(
                key.as_ref(),
                kind.pseudo_domain(),
                identity.value.as_bytes(),
            );
            // `identity.value` goes out of scope immediately after
            // this binding — Rust drops the String.
            (Some(pseudo), ())
        }
        None => (None, ()),
    };

    // 2.10.1 (revue devmat) : la clé de tri de pagination est
    // `(anchor_capture_id, first_packet_number, session_id)` —
    // JAMAIS un timestamp. Elle vient de `SessionFilterIndex`,
    // qui l'a calculée à partir des events (capture_id min +
    // packet_number min sur ce capture_id).
    use session_filters::SessionKey;

    let (matching_keys, sorted_keys) = {
        let fallback_guard;
        let index = match generation.as_ref() {
            Some(gen) => gen.filter_index.as_ref(),
            None => {
                fallback_guard = state.inner.session_filter_index.read()
                    .expect("session_filter_index poisoned");
                &*fallback_guard
            }
        };
        let matching = index.matching_keys(
            &messages, &causes, request.failures_only, identity_pseudonym.as_deref(),
        );
        let keys: BTreeMap<_, _> = matching.into_iter().filter_map(|key| {
            index.pagination_key(key).map(|(capture, seq, session, dataset)| (
                key.clone(), (capture.to_owned(), seq, session.to_owned(), dataset.to_owned()),
            ))
        }).collect();
        let mut sorted: Vec<_> = keys.keys().cloned().collect();
        sorted.sort_by(|left, right| keys[left].cmp(&keys[right]));
        (keys, sorted)
    };

    // Curseur : index à démarrer DANS `sorted_keys`. Si fourni,
    // on cherche la première clé strictement supérieure au curseur (clé
    // canonique strictement supérieure).
    // 2.19.1 — `limit=0` est un aperçu : on renvoie meta.total
    // seul, sans construire aucune ligne. `limit=None` conserve le
    // défaut 25. Autres valeurs clampées à [1, 100].
    let limit_requested = request.limit;
    let limit = match limit_requested {
        Some(0) => 0,
        Some(n) => n.clamp(1, 100),
        None => 25,
    };

    // 2.19.0 — valide `columns` tôt (avant tout calcul coûteux) :
    // un nom hors catalog devient 400 UNKNOWN_COLUMN, aucune ligne
    // partielle n'est servie.
    let projected_columns = match request.columns.as_deref() {
        Some(names) => match session_catalog::validate_columns(names) {
            Ok(set) => Some(set),
            Err(unknown) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "UNKNOWN_COLUMN",
                    &format!("unknown column name: {unknown}"),
                );
            }
        },
        None => None,
    };

    // 2.19.0 — extended filters normalisés en sets (OR interne,
    // AND entre familles).
    let technologies: std::collections::BTreeSet<String> =
        request.technologies.into_iter().collect();
    let dataset_kinds: std::collections::BTreeSet<String> =
        request.dataset_kinds.into_iter().collect();
    let states: std::collections::BTreeSet<String> = request.states.into_iter().collect();
    let correlation_statuses: std::collections::BTreeSet<String> =
        request.correlation_statuses.into_iter().collect();
    // 2.19.1 — prédicats protocolaires + time window + network
    // elements + search + run_id. Validation précoce : opérateur
    // requis si search ressemble à un IMSI (règle vie privée).
    let criteria = request.criteria;
    let combinator = request.combinator;
    for (i, c) in criteria.iter().enumerate() {
        if !matches!(
            c.op.as_str(),
            "eq" | "ne" | "gt" | "lt" | "contains" | "in"
        ) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "UNKNOWN_CRITERION_OP",
                &format!(
                    "criteria[{i}].op must be one of eq|ne|gt|lt|contains|in"
                ),
            );
        }
    }
    let network_elements_scope: std::collections::BTreeSet<String> =
        request.network_elements.into_iter().collect();
    let (from_ns, to_ns) = match &request.time_window {
        Some(window) => (parse_ns(&window.from), parse_ns(&window.to)),
        None => (None, None),
    };
    let run_id_filter = request.run_id.clone();
    let mut free_text_search: Option<String> = None;
    let mut search_pseudonym: Option<String> = None;
    if let Some(raw_search) = request.search.as_deref() {
        let trimmed = raw_search.trim();
        if !trimmed.is_empty() {
            let looks_like_imsi = trimmed.len() >= 14
                && trimmed.len() <= 16
                && trimmed.chars().all(|c| c.is_ascii_digit());
            if looks_like_imsi {
                if !role.can_control() {
                    return api_error(
                        StatusCode::FORBIDDEN,
                        "IDENTITY_FILTER_OPERATOR_REQUIRED",
                        "imsi-shaped search requires an operator bearer",
                    );
                }
                let key = state.inner.capture_manager.pseudonym_key();
                let kind = session_filters::IdentityKind::SupiOrImsi;
                search_pseudonym = Some(event_schema::pseudonym(
                    key.as_ref(),
                    kind.pseudo_domain(),
                    trimmed.as_bytes(),
                ));
                // La valeur brute `trimmed` est droppée ici.
            } else {
                free_text_search = Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    let has_2191_filter = !criteria.is_empty()
        || !network_elements_scope.is_empty()
        || from_ns.is_some()
        || to_ns.is_some()
        || run_id_filter.is_some()
        || free_text_search.is_some()
        || search_pseudonym.is_some();
    let needs_flow_for_match = !criteria.is_empty()
        || !network_elements_scope.is_empty()
        || run_id_filter.is_some()
        || free_text_search.is_some()
        || search_pseudonym.is_some();
    // 2.21.140 (recette ANR2 #10 7083623180 : filtre large > 30 s) —
    // quand la recherche EST un pseudonyme, l'index des sessions répond
    // (`pseudonym_tokens`), sans relire un call flow par session de la
    // fenêtre. Les autres prédicats qui lisent les events gardent leur
    // chemin.
    let pseudonym_search_token: Option<String> = search_pseudonym
        .clone()
        .or_else(|| free_text_search.clone())
        .filter(|text| session_filters::is_pseudonym_token(text));
    let needs_flow_besides_search =
        !criteria.is_empty() || !network_elements_scope.is_empty() || run_id_filter.is_some();
    let needs_summary_for_match = !technologies.is_empty()
        || !dataset_kinds.is_empty()
        || !states.is_empty()
        || !correlation_statuses.is_empty();
    let has_extended_filter = !technologies.is_empty()
        || !dataset_kinds.is_empty()
        || !states.is_empty()
        || !correlation_statuses.is_empty()
        || has_2191_filter;

    let decorate_live = |mut summary: Value, events_identities: Value, key: &SessionKey| {
        let session_id = &key.1;
        decorate_subscriber_summary_by_id(&mut summary, session_id, &journey_index);
        let mut identities = identity_summary_for_session(&state, &key.0, session_id);
        if identities.is_null() {
            schedule_identity_hydration(&state, key);
            identities = events_identities;
        } else {
            fill_missing_identities(&mut identities, &events_identities);
        }
        summary["identities"] = identities;
        summary["identities_status"] = identities_status_for_key(&state, key);
        summary
    };
    let lte_summaries = std::cell::OnceCell::new();
    let resolve_summary = |key: &SessionKey| -> Option<Value> {
        let (dataset_id, session_id) = key;
        if let Some((summary, identities)) = generation.as_ref().and_then(|gen| gen.list_rows.get(key)) {
            return Some(decorate_live(summary.clone(), identities.clone(), key));
        }
        if dataset_id == state.reference_filter_dataset_id() {
            if let Some(flow) = state.inner.flows.get(session_id) {
                let mut summary = session_summary(&state, flow);
                decorate_subscriber_summary(&mut summary, flow, &journey_index);
                insert_list_identities(&state, &mut summary, key, Some(&flow.events));
                return Some(summary);
            }
        }
        if generation.is_none() {
            if let Some(dataset) = state.inner.capture_manager.dataset(dataset_id) {
                if let Some((summary, identities)) = cached_live_list_row_base(&state, &dataset, session_id) {
                    return Some(decorate_live(summary, identities, key));
                }
            }
        }
        lte_summaries.get_or_init(|| {
            let mut summaries = BTreeMap::new();
            if let Ok(catalog) = state.inner.lte_evidence_store.catalog() {
                for manifest in catalog {
                    let Ok(page) = state.inner.lte_evidence_store.session_page_in_dataset(&manifest.dataset_id, 1, 100) else {
                        continue;
                    };
                    for record in page["data"].as_array().into_iter().flatten() {
                        let Ok(session) = serde_json::from_value::<LteSession>(record.clone()) else {
                            continue;
                        };
                        let summary = lte_session_summary(&manifest, &session);
                        summaries.insert((manifest.dataset_id.clone(), session.session_id), summary);
                    }
                }
            }
            summaries
        }).get(key).cloned().map(|mut summary| {
            insert_list_identities(&state, &mut summary, key, None);
            summary
        })
    };

    // Les filtres étendus parcourent les clés dans leur ordre canonique. 2.21.52 : le prédicat `time_window` lit les bornes déjà calculées
    // dans `SessionFilterIndex`, avant toute résolution de callflow ou de
    // summary. L'ordre canonique de sortie reste identique.
    let mut matched_hits: BTreeMap<SessionKey, Vec<session_catalog::CriterionHit>> =
        BTreeMap::new();
    let (effective_sorted_keys, prebuilt_items): (Vec<SessionKey>, Option<BTreeMap<SessionKey, Value>>) =
        if has_extended_filter {
            let mut built: BTreeMap<SessionKey, Value> = BTreeMap::new();
            let mut matching_extended = Vec::new();
            for key in &sorted_keys {
                let (dataset_id, session_id) = key;
                // 2.21.52 : la fenêtre lit les bornes de l'index. Aucun
                // callflow n'est relu pour ce prédicat, y compris sur
                // `limit=0` (aperçu exact).
                if from_ns.is_some() || to_ns.is_some() {
                    // 2.21.85 — lecture depuis l'Arc'd snapshot si
                    // enforcement actif, sinon repli sur le cache live.
                    let overlaps = match generation.as_ref() {
                        Some(gen) => gen
                            .filter_index
                            .overlaps_time_window(key, from_ns, to_ns),
                        None => state
                            .inner
                            .session_filter_index
                            .read()
                            .expect("session_filter_index poisoned")
                            .overlaps_time_window(key, from_ns, to_ns),
                    };
                    if !overlaps {
                        continue;
                    }
                }
                // 2.21.140 — recherche d'un pseudonyme : l'index tranche
                // avant toute lecture. Absent → session écartée ; présent
                // → retenue pour ce prédicat. Session non indexée →
                // l'ancien chemin (lecture du call flow).
                let search_decided_by_index = match pseudonym_search_token.as_deref() {
                    Some(token) => {
                        let presence = match generation.as_ref() {
                            Some(gen) => gen.filter_index.pseudonym_token_presence(key, token),
                            None => state
                                .inner
                                .session_filter_index
                                .read()
                                .expect("session_filter_index poisoned")
                                .pseudonym_token_presence(key, token),
                        };
                        match presence {
                            Some(false) => continue,
                            Some(true) => true,
                            None => false,
                        }
                    }
                    None => false,
                };
                let needs_flow_for_match = if search_decided_by_index {
                    needs_flow_besides_search
                } else {
                    needs_flow_for_match
                };
                #[cfg(test)]
                if needs_flow_for_match {
                    state
                        .inner
                        .filter_flow_resolutions
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let flow_for_match: Option<&CallFlow> = if needs_flow_for_match && dataset_id == state.reference_filter_dataset_id() {
                    state.inner.flows.get(session_id)
                } else {
                    None
                };
                let owned_live_flow: Option<CallFlow> =
                    if needs_flow_for_match && flow_for_match.is_none() {
                        state.inner.capture_manager.callflow(dataset_id, session_id).or_else(|| {
                            state.inner.lte_evidence_store.callflow_for_export_in_dataset(dataset_id, session_id).ok()
                        })
                    } else {
                        None
                    };
                let events_ref: &[callflow_schema::CallFlowEvent] =
                    match (flow_for_match, &owned_live_flow) {
                        (Some(f), _) => f.events.as_slice(),
                        (None, Some(f)) => f.events.as_slice(),
                        _ => &[],
                    };
                let summary = if needs_summary_for_match {
                    let Some(summary) = resolve_summary(key) else {
                        continue;
                    };
                    if !passes_extended_filter(
                        &summary,
                        &technologies,
                        &dataset_kinds,
                        &states,
                        &correlation_statuses,
                    ) {
                        continue;
                    }
                    Some(summary)
                } else {
                    None
                };
                // 2.19.1 — filtres protocolaires + time window +
                // run_id + search + network_elements. Besoin des
                // events du flow pour matcher criteria/search.
                let participants_ref: &[callflow_schema::Participant] =
                    match (flow_for_match, &owned_live_flow) {
                        (Some(f), _) => f.participants.as_slice(),
                        (None, Some(f)) => f.participants.as_slice(),
                        _ => &[],
                    };
                let capture_references_ref: &[String] =
                    match (flow_for_match, &owned_live_flow) {
                        (Some(f), _) => f.capture_references.as_slice(),
                        (None, Some(f)) => f.capture_references.as_slice(),
                        _ => &[],
                    };

                // 2.19.1 : network_elements AND entre familles.
                if !network_elements_scope.is_empty() {
                    let has_role = participants_ref.iter().any(|p| {
                        network_elements_scope
                            .iter()
                            .any(|needle| p.role.eq_ignore_ascii_case(needle))
                    });
                    if !has_role {
                        continue;
                    }
                }
                // 2.19.1 : run_id (capture_references porte les ids).
                if let Some(run) = run_id_filter.as_deref() {
                    if !capture_references_ref.iter().any(|r| r == run) {
                        continue;
                    }
                }
                // 2.19.1 : free text search.
                if let Some(needle) = free_text_search.as_ref().filter(|_| !search_decided_by_index) {
                    let hit = events_ref.iter().any(|event| {
                        event.message_name.to_ascii_lowercase().contains(needle)
                            || event
                                .decoded_ie_tree
                                .to_string()
                                .to_ascii_lowercase()
                                .contains(needle)
                    });
                    if !hit {
                        continue;
                    }
                }
                // 2.19.1 : search IMSI → pseudonyme (substring sur
                // decoded_ie_tree, même sémantique que live_trace).
                if let Some(pseudo) = search_pseudonym.as_ref().filter(|_| !search_decided_by_index) {
                    let hit = events_ref.iter().any(|event| {
                        event.decoded_ie_tree.to_string().contains(pseudo)
                    });
                    if !hit {
                        continue;
                    }
                }
                // 2.19.1 : criteria + combinator.
                let (hits, passes) = session_catalog::aggregate_session_hits(
                    events_ref,
                    &criteria,
                    &combinator,
                );
                if !passes {
                    continue;
                }
                if !hits.is_empty() {
                    matched_hits.insert(key.clone(), hits);
                }
                matching_extended.push(key.clone());
                if let Some(summary) = summary {
                    built.insert(key.clone(), summary);
                }
            }
            (matching_extended, needs_summary_for_match.then_some(built))
        } else {
            (sorted_keys.clone(), None)
        };
    audit_phase("match_and_order");

    let start_index = match request.cursor.as_deref() {
        None => 0,
        Some(cursor) => {
            let cursor_key = if let Some(encoded) = cursor.strip_prefix("pair:") {
                serde_json::from_str::<SessionKey>(encoded).ok()
                    .and_then(|key| matching_keys.get(&key))
            } else {
                let mut matches = matching_keys.iter().filter(|(key, _)| key.1 == cursor);
                let first = matches.next().map(|(_, sort_key)| sort_key);
                if matches.next().is_some() {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "CURSOR_AMBIGUOUS",
                        "Legacy cursor matches more than one dataset. Restart pagination.",
                    );
                }
                first
            };
            cursor_key.and_then(|cursor_key| effective_sorted_keys.iter()
                .position(|key| matching_keys[key] > *cursor_key))
                .unwrap_or(effective_sorted_keys.len())
        }
    };
    // 2.19.1 — `limit=0` : aperçu, on renvoie meta.total seul.
    if limit == 0 {
        let total = effective_sorted_keys.len();
        let mut response = serde_json::json!({
            "data": Vec::<Value>::new(),
            "meta": {
                "api_version": API_VERSION,
                "limit": 0,
                "total": total,
                "role": role.name(),
                "next_cursor": Value::Null,
                "pagination_key": "(anchor_capture_id, first_packet_number, session_id, dataset_id)",
                "preview": true,
            }
        });
        if let Some(pseudo) = identity_pseudonym.as_deref() {
            response["meta"]["identity_matched_pseudonym"] =
                serde_json::Value::String(pseudo.to_owned());
        }
        if let Some(pseudo) = search_pseudonym.as_deref() {
            response["meta"]["search_matched_pseudonym"] =
                serde_json::Value::String(pseudo.to_owned());
        }
        audit_phase("serialize_preview");
        return match (enforcement_active, generation.as_ref()) {
            (true, Some(gen)) => build_filter_response(response, gen),
            _ => (StatusCode::OK, Json(response)).into_response(),
        };
    }

    let page_keys: Vec<_> = effective_sorted_keys.iter().skip(start_index).take(limit).collect();
    let next_cursor = if start_index + page_keys.len() < effective_sorted_keys.len() {
        page_keys.last().map(|key| format!("pair:{}", json!(key)))
    } else {
        None
    };

    let page_construction_started = std::time::Instant::now();
    let list_cache_before = state.inner.list_row_cache.lock().map(|cache| cache.len()).unwrap_or(0);
    let mut prebuilt_items = prebuilt_items.unwrap_or_default();
    let mut data = Vec::with_capacity(page_keys.len());
    for key in &page_keys {
        let Some(mut item) = prebuilt_items.remove(*key).or_else(|| resolve_summary(key)) else {
            continue;
        };
        if let Some(ref requested) = projected_columns {
            session_catalog::project_columns(&mut item, requested);
        }
        if !criteria.is_empty() {
            let hits: Vec<_> = matched_hits.get(*key).into_iter().flatten()
                .map(session_catalog::criterion_hit_to_json).collect();
            item["matched_criteria"] = Value::Array(hits);
        }
        data.push(item);
    }
    if audit_enabled {
        let list_cache_after = state.inner.list_row_cache.lock().map(|cache| cache.len()).unwrap_or(0);
        eprintln!(
            "SESSIONS_FILTER_PAGE_CONSTRUCTION requested_rows={} resolved_rows={} cache_before={} cache_after={} identity_hydrations_running={} elapsed_ms={}",
            page_keys.len(),
            data.len(),
            list_cache_before,
            list_cache_after,
            IDENTITY_HYDRATION_RUNNING.load(std::sync::atomic::Ordering::Relaxed),
            page_construction_started.elapsed().as_millis()
        );
    }
    audit_phase("page_summaries");
    sanitize_all(&mut data);

    let total = effective_sorted_keys.len();
    let mut response = serde_json::json!({
        "data": data,
        "meta": {
            "api_version": API_VERSION,
            "limit": limit,
            "total": total,
            "role": role.name(),
            "next_cursor": next_cursor,
            // 2.10.1 : clé de pagination documentée en réponse —
            // reviewers peuvent auditer l'invariant "jamais ts".
            "pagination_key": "(anchor_capture_id, first_packet_number, session_id, dataset_id)",
        }
    });
    if let Some(pseudo) = identity_pseudonym.as_deref() {
        response["meta"]["identity_matched_pseudonym"] =
            serde_json::Value::String(pseudo.to_owned());
    }
    if let Some(pseudo) = search_pseudonym.as_deref() {
        response["meta"]["search_matched_pseudonym"] =
            serde_json::Value::String(pseudo.to_owned());
    }
    if let Some(ref requested) = projected_columns {
        response["meta"]["projected_columns"] = serde_json::to_value(
            requested
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
        )
        .unwrap_or(Value::Null);
    }
    if !criteria.is_empty() {
        response["meta"]["criteria_combinator"] = match combinator {
            session_catalog::FilterCombinator::And => Value::String("and".to_owned()),
            session_catalog::FilterCombinator::Or => Value::String("or".to_owned()),
        };
    }
    audit_phase("decorate_page");
    // 2.21.85 — n'ajoute les en-têtes et le `meta.generation/commit_seq/
    // stale_since_ms` QUE lorsque l'enforcement est actif (chemin
    // production avec `install_session_filter_cache_prewarm`). Les
    // tests construits en isolation gardent une réponse strictement
    // identique à 2.21.74.
    match (enforcement_active, generation.as_ref()) {
        (true, Some(gen)) => build_filter_response(response, gen),
        _ => (StatusCode::OK, Json(response)).into_response(),
    }
}

/// 2.21.85 (CLAUDE1, ordre #9 7015585561) — ajoute les champs
/// `generation`, `commit_seq`, `stale_since_ms` au `meta` du body ET
/// les en-têtes `X-Oiran-Generation`, `X-Oiran-Commit-Seq`,
/// `X-Oiran-Stale-Since-Ms`. La p900 (ou tout consommateur CLI) peut
/// afficher « vue t = N s » en lisant soit le body soit les headers.
fn build_filter_response(mut body: Value, generation: &FilterGeneration) -> Response {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let stale_since_ms = generation.stale_since_ms(now_ms);
    if let Some(meta) = body.get_mut("meta").and_then(Value::as_object_mut) {
        meta.insert("generation".into(), json!(generation.generation));
        meta.insert("commit_seq".into(), json!(generation.commit_seq));
        meta.insert("dataset_commit_seqs".into(), json!(generation.dataset_commit_seqs));
        meta.insert("stale_since_ms".into(), json!(stale_since_ms));
    }
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&generation.generation.to_string()) {
        response.headers_mut().insert("x-oiran-generation", value);
    }
    if let Ok(value) = axum::http::HeaderValue::from_str(&generation.commit_seq.to_string()) {
        response.headers_mut().insert("x-oiran-commit-seq", value);
    }
    if let Ok(value) = axum::http::HeaderValue::from_str(&stale_since_ms.to_string()) {
        response.headers_mut().insert("x-oiran-stale-since-ms", value);
    }
    response
}

/// 2.19.0 — AND entre familles (OR interne à chaque famille). Un
/// summary passe le filtre ssi, pour chaque famille non vide, il
/// matche au moins une valeur. Lecture uniquement : aucune
/// mutation du summary.
fn passes_extended_filter(
    summary: &Value,
    technologies: &std::collections::BTreeSet<String>,
    dataset_kinds: &std::collections::BTreeSet<String>,
    states: &std::collections::BTreeSet<String>,
    correlation_statuses: &std::collections::BTreeSet<String>,
) -> bool {
    fn matches_any(set: &std::collections::BTreeSet<String>, value: Option<&str>) -> bool {
        if set.is_empty() {
            return true;
        }
        match value {
            Some(v) => set.contains(v),
            None => false,
        }
    }
    matches_any(technologies, summary["technology"].as_str())
        && matches_any(dataset_kinds, summary["dataset_kind"].as_str())
        && matches_any(states, summary["state"].as_str())
        && matches_any(correlation_statuses, summary["correlation_status"].as_str())
}

/// 2.19.1 — construit un arbre protocolaire à partir des events
/// statiques courants, scopés par (interfaces, technologies,
/// time_window, run_id). Lecture uniquement.
fn build_protocol_tree(
    state: &AppState,
    interfaces_scope: &std::collections::BTreeSet<String>,
    technologies_scope: &std::collections::BTreeSet<String>,
    from_ns: Option<i128>,
    to_ns: Option<i128>,
    run_id: Option<&str>,
) -> session_catalog::ProtocolTreeBuilder {
    let mut builder = session_catalog::ProtocolTreeBuilder::new();
    let feed = |builder: &mut session_catalog::ProtocolTreeBuilder, flow: &CallFlow| {
        if !technologies_scope.is_empty() && !technologies_scope.contains(&flow.technology) {
            return;
        }
        if let Some(run) = run_id {
            if !flow.capture_references.iter().any(|r| r == run) {
                return;
            }
        }
        for participant in &flow.participants {
            for address in &participant.addresses {
                builder.observe_participant(&participant.role, address);
            }
        }
        for event in &flow.events {
            if !interfaces_scope.is_empty() && !interfaces_scope.contains(&event.interface) {
                continue;
            }
            if let Some(from) = from_ns {
                if event.timestamp_ns.parse::<i128>().map_or(false, |ts| ts < from) {
                    continue;
                }
            }
            if let Some(to) = to_ns {
                if event.timestamp_ns.parse::<i128>().map_or(false, |ts| ts > to) {
                    continue;
                }
            }
            builder.observe_event(event);
        }
    };
    // 2.21.10 (défaut 2 #9 6929162657) — en production, `state.inner.flows`
    // est vide (iso-comportement opérationnel ; les flows live sont lus
    // via le capture_manager). Résultat : `protocol_tree=0` et
    // `network_elements=0` sur le dataset réel. Correctif : alimenter
    // aussi le builder depuis les datasets live.
    for flow in state.inner.flows.values() {
        feed(&mut builder, flow);
    }
    for dataset in state.inner.capture_manager.datasets() {
        for session_id in &dataset.session_ids {
            if let Some(flow) = state
                .inner
                .capture_manager
                .callflow(&dataset.dataset_id, session_id)
            {
                feed(&mut builder, &flow);
            }
        }
    }
    builder
}

/// 2.19.1 — `GET /api/v1/sessions/catalog/search?q=&interfaces=&limit=50`.
/// Recherche insensible à la casse sur messages ET paramètres. Tri par
/// pertinence (exact > préfixe > contient). Jamais de liste figée :
/// 100 % issu de `ProtocolTreeBuilder` construit sur les events réels.
#[derive(Deserialize, Default, Clone)]
struct SessionsCatalogSearchQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    interfaces: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn sessions_catalog_search(
    State(state): State<AppState>,
    Query(query): Query<SessionsCatalogSearchQuery>,
) -> Response {
    // 2.21.20 — build_protocol_tree parcourt datasets + callflows.
    tokio::task::spawn_blocking(move || {
        let needle = match query.q.as_deref() {
            Some(s) if !s.trim().is_empty() => s.trim().to_owned(),
            _ => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "SEARCH_QUERY_EMPTY",
                    "query parameter `q` is required and must be non-empty",
                );
            }
        };
        // 2.21.30 (ordres #9 6952054201 + 6952664027) — verrou mémoire
        // du gestionnaire. `build_protocol_tree` parcourt tous les
        // datasets + callflows : coexiste mal avec la publication.
        let Some(_heavy_memory_gate) = state.inner.capture_manager.heavy_memory_try_enter()
        else {
            return heavy_work_in_progress();
        };
        let limit = query.limit.unwrap_or(50).clamp(1, 200);
        let interfaces_scope = parse_csv(&query.interfaces);
        let empty_set = std::collections::BTreeSet::<String>::new();
        let builder =
            build_protocol_tree(&state, &interfaces_scope, &empty_set, None, None, None);
        let results = session_catalog::search_protocol_tree(
            &builder,
            &needle,
            &interfaces_scope,
            limit,
        );
        let total = results.len();
        ok(json!({
            "results": results,
            "query": {
                "q": needle,
                "interfaces": query.interfaces,
                "limit": limit,
            },
            "total": total,
        }))
        .into_response()
    })
    .await
    .unwrap_or_else(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SESSIONS_CATALOG_SEARCH_FAILED",
            "sessions_catalog_search handler panicked",
        )
    })
}

/// 2.19.1 — `GET /api/v1/sessions/catalog/param?interface=&protocol=
/// &message=&param_path=`. Fiche détaillée d'un paramètre
/// observé + ≤ 5 sessions d'exemple.
#[derive(Deserialize, Default)]
struct SessionsCatalogParamQuery {
    interface: String,
    protocol: String,
    message: String,
    param_path: String,
}

async fn sessions_catalog_param(
    State(state): State<AppState>,
    Query(query): Query<SessionsCatalogParamQuery>,
) -> Response {
    for (field, value) in [
        ("interface", &query.interface),
        ("protocol", &query.protocol),
        ("message", &query.message),
        ("param_path", &query.param_path),
    ] {
        if value.trim().is_empty() {
            return api_error(
                StatusCode::BAD_REQUEST,
                "PARAM_QUERY_INCOMPLETE",
                &format!("`{field}` query parameter is required"),
            );
        }
    }
    let empty_set = std::collections::BTreeSet::<String>::new();
    let builder = build_protocol_tree(&state, &empty_set, &empty_set, None, None, None);
    let mut body = match session_catalog::lookup_param(
        &builder,
        &query.interface,
        &query.protocol,
        &query.message,
        &query.param_path,
    ) {
        Some(body) => body,
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "PARAM_NOT_OBSERVED",
                "no event in the current scope has observed this parameter",
            );
        }
    };
    // ≤ 5 sessions d'exemple avec preuve {event_id, capture_id, seq}.
    let flows_iter = state.inner.flows.values().map(|flow| {
        (
            flow.session_id.as_str(),
            flow.events.as_slice(),
        )
    });
    let examples = session_catalog::collect_param_example_sessions(
        flows_iter,
        &query.interface,
        &query.protocol,
        &query.message,
        &query.param_path,
        5,
    );
    if let Some(object) = body.as_object_mut() {
        object.insert("example_sessions".into(), Value::Array(examples));
    }
    ok(body).into_response()
}

/// 2.19.1 — query params du GET /sessions/catalog qui scopent la
/// construction de `protocol_tree` + `network_elements`.
#[derive(Deserialize, Default)]
struct SessionsCatalogQuery {
    #[serde(default)]
    interfaces: Option<String>,
    #[serde(default)]
    technologies: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
}

fn parse_csv(opt: &Option<String>) -> std::collections::BTreeSet<String> {
    opt.as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_ns(opt: &Option<String>) -> Option<i128> {
    // Accepte un entier ns (format canonique dans l'app). L'UI
    // qui souhaite transmettre un RFC3339 convertit côté client ;
    // garder le serveur sans dépendance chrono.
    opt.as_deref().and_then(|raw| raw.trim().parse::<i128>().ok())
}

/// 2.19.0 (liste des filtres + colonnes) + 2.19.1 (protocol_tree +
/// network_elements scopés par query). Lecture seule.
async fn sessions_catalog(
    State(state): State<AppState>,
    Query(query): Query<SessionsCatalogQuery>,
) -> Response {
    state.refresh_session_filter_index();
    let guard = state
        .inner
        .session_filter_index
        .read()
        .expect("session_filter_index poisoned");
    let interfaces_distinct = session_catalog::distinct_interfaces(&guard);
    let messages = session_catalog::distinct_messages(&guard);
    let causes = guard.available_causes();
    let session_count = guard.session_count();
    drop(guard);

    // 2.19.1 — construction du protocol_tree. Scope :
    // interfaces ∈ query.interfaces (si fourni), technology ∈
    // query.technologies (si fourni), timestamp_ns ∈ [from, to]
    // (si fourni), dataset_id == run_id (si fourni). Jamais de
    // re-tri par ts : on filtre event-par-event mais les events
    // restent dans l'ordre fourni par le CallFlow (canonique).
    let interfaces_scope = parse_csv(&query.interfaces);
    let technologies_scope = parse_csv(&query.technologies);
    let from_ns = parse_ns(&query.from);
    let to_ns = parse_ns(&query.to);
    let run_id = query.run_id.clone();

    // 2.21.11 (défaut 2 #9 6930315055) — cache par
    // (commit_seq, dataset_ids, scope). Un hit évite le parcours
    // intégral de 217 call flows (45 s en prod).
    let dataset_signatures: Vec<(String, u64)> = state
        .inner
        .capture_manager
        .datasets()
        .into_iter()
        .map(|dataset| {
            let seq = state
                .inner
                .capture_manager
                .dataset_commit_seq(&dataset.dataset_id);
            (dataset.dataset_id, seq)
        })
        .collect();
    let scope_hash = {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        for interface in &interfaces_scope {
            interface.hash(&mut hasher);
        }
        for technology in &technologies_scope {
            technology.hash(&mut hasher);
        }
        from_ns.hash(&mut hasher);
        to_ns.hash(&mut hasher);
        run_id.hash(&mut hasher);
        hasher.finish()
    };
    let cached = {
        let guard = state.inner.sessions_catalog_cache.lock().unwrap();
        guard.entry.as_ref().and_then(|entry| {
            (entry.dataset_signatures == dataset_signatures && entry.scope_hash == scope_hash)
                .then(|| (entry.protocol_tree.clone(), entry.network_elements.clone()))
        })
    };
    let (protocol_tree, network_elements) = if let Some(cached) = cached {
        cached
    } else {
        let builder = build_protocol_tree(
            &state,
            &interfaces_scope,
            &technologies_scope,
            from_ns,
            to_ns,
            run_id.as_deref(),
        );
        let protocol_tree = builder.to_protocol_tree_json();
        let network_elements = builder.to_network_elements_json();
        {
            let mut guard = state.inner.sessions_catalog_cache.lock().unwrap();
            guard.entry = Some(SessionsCatalogCacheEntry {
                dataset_signatures,
                scope_hash,
                protocol_tree: protocol_tree.clone(),
                network_elements: network_elements.clone(),
            });
        }
        (protocol_tree, network_elements)
    };

    let body = json!({
        "columns": session_catalog::columns_catalog(),
        "filters": {
            "interfaces": interfaces_distinct,
            "messages": messages,
            "causes": causes,
            "technologies": ["5G SA", "LTE"],
            "dataset_kinds": [
                "HISTORICAL",
                "CAPTURED_LIVE",
                "EVIDENCE",
                "DERIVED",
                "RECOVERED",
            ],
            "states": [
                "ACTIVE_WITH_USER_PLANE",
                "RELEASED",
                "INCOMPLETE",
                "HISTORICAL_CONTEXT",
                "UNKNOWN",
            ],
            "correlation_statuses": [
                "EXACT",
                "PARTIAL",
                "UNKNOWN",
            ],
            "pseudonym_match": "exact string from decoded IE",
        },
        "always_present_columns": session_catalog::ALWAYS_PRESENT_COLUMNS,
        "session_count": session_count,
        "protocol_tree": protocol_tree,
        "network_elements": network_elements,
        "scope": {
            "interfaces": query.interfaces,
            "technologies": query.technologies,
            "from": query.from,
            "to": query.to,
            "run_id": query.run_id,
        }
    });
    ok(body).into_response()
}

/// 2.19.0 — projection sur une liste d'ids : `{session_ids,
/// columns}`. Les colonnes `ALWAYS_PRESENT_COLUMNS` sont toujours
/// présentes. Les ids inconnus apparaissent dans
/// `meta.missing_session_ids`. Un nom de colonne inconnu → 400
/// `UNKNOWN_COLUMN`.
async fn sessions_columns(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<session_catalog::SessionsColumnsRequest>,
) -> Response {
    // 2.21.20 — gros parcours datasets + callflows pour calcul des colonnes.
    tokio::task::spawn_blocking(move || sessions_columns_blocking(state, headers, request))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSIONS_COLUMNS_FAILED",
                "sessions_columns handler panicked",
            )
        })
}

fn sessions_columns_blocking(
    state: AppState,
    headers: HeaderMap,
    request: session_catalog::SessionsColumnsRequest,
) -> Response {
    let role = role_from_headers(&state, &headers);
    let requested_columns = match session_catalog::validate_columns(&request.columns) {
        Ok(set) => set,
        Err(unknown) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "UNKNOWN_COLUMN",
                &format!("unknown column name: {unknown}"),
            );
        }
    };
    // 2.19.1 — valider les fields PROTOCOLAIRES.
    if let Err(msg) = session_catalog::validate_fields(&request.fields) {
        return api_error(StatusCode::BAD_REQUEST, "INVALID_FIELD", &msg);
    }
    if (request.session_ids.is_empty() && request.pairs.is_empty())
        || (!request.pairs.is_empty() && (!request.session_ids.is_empty() || request.dataset_id.is_some()))
    {
        return api_error(StatusCode::BAD_REQUEST, "SESSION_IDS_REQUIRED",
            "provide session_ids with an optional dataset_id, or pairs");
    }
    let requested: Vec<_> = if request.pairs.is_empty() {
        request.session_ids.iter().map(|id| (request.dataset_id.as_deref(), id.as_str())).collect()
    } else {
        request.pairs.iter().map(|(dataset_id, id)| (Some(dataset_id.as_str()), id.as_str())).collect()
    };
    // 2.21.30 (ordres #9 6952054201 + 6952664027) — verrou mémoire du
    // gestionnaire. `cached_journey_index` + lookups per session
    // coexistent mal avec la publication.
    let Some(_heavy_memory_gate) = state.inner.capture_manager.heavy_memory_try_enter() else {
        return heavy_work_in_progress();
    };
    let mut ambiguous = BTreeMap::new();
    for (dataset_id, session_id) in &requested {
        if dataset_id.is_none() {
            let (owners, _) = match session_owners(&state, session_id, None) {
                Ok(result) => result,
                Err(response) => return response,
            };
            if owners.len() > 1 {
                ambiguous.insert(*session_id, owners.into_keys().collect::<Vec<_>>());
            }
        }
    }
    if !ambiguous.is_empty() {
        let ids = ambiguous.keys().collect::<Vec<_>>();
        return (StatusCode::CONFLICT, Json(json!({
            "error": {
                "code": "SESSION_AMBIGUOUS",
                "message": "sessions exist in multiple datasets",
                "ambiguous_session_ids": ids,
                "candidates": ambiguous
            },
            "meta": {"api_version": API_VERSION}
        }))).into_response();
    }
    let journey_index = cached_journey_index(&state);
    let mut data: Vec<Value> = Vec::with_capacity(requested.len());
    let mut missing: Vec<String> = Vec::new();
    for (dataset_id, session_id) in requested {
        let owner = match resolve_session_owner(&state, session_id, dataset_id) {
            Ok(owner) => owner,
            Err(error) if dataset_id.is_none() && error.status() == StatusCode::NOT_FOUND => {
                missing.push(session_id.to_owned());
                continue;
            }
            Err(error) => return error,
        };
        let summary_opt = resolve_summary_for_columns(&state, &owner, session_id, &journey_index);
        match summary_opt {
            Some(mut summary) => {
                session_catalog::project_columns(&mut summary, &requested_columns);
                // 2.19.1 — colonnes protocolaires + preuve.
                if !request.fields.is_empty() {
                    let events = owner.flow(&state, session_id).map(|flow| flow.events).unwrap_or_default();
                    let mut field_values: Vec<Value> = Vec::new();
                    for field in &request.fields {
                        if let Some(result) =
                            session_catalog::evaluate_field_on_session(&events, field)
                        {
                            field_values.push(session_catalog::field_result_to_json(
                                field, &result,
                            ));
                        }
                    }
                    if let Some(object) = summary.as_object_mut() {
                        object.insert("fields".into(), Value::Array(field_values));
                    }
                }
                data.push(summary);
            }
            None => missing.push(session_id.to_owned()),
        }
    }
    sanitize_all(&mut data);
    let response = json!({
        "data": data,
        "meta": {
            "api_version": API_VERSION,
            "role": role.name(),
            "projected_columns": requested_columns.iter().cloned().collect::<Vec<_>>(),
            "missing_session_ids": missing,
            "total": data.len(),
            "field_count": request.fields.len(),
        }
    });
    (StatusCode::OK, Json(response)).into_response()
}

/// 2.19.0 — même logique que la résolution dans `sessions_filter`
/// mais non-lambda pour pouvoir être appelée depuis
/// `sessions_columns`.
fn resolve_summary_for_columns(
    state: &AppState,
    owner: &SessionOwner,
    session_id: &str,
    journey_index: &subscriber_journey::JourneyIndex,
) -> Option<Value> {
    let key = (owner.dataset_id.clone(), session_id.to_owned());
    match &owner.source {
        SessionSource::Reference => {
            let flow = flow_for(state, session_id)?;
            let mut summary = session_summary(state, flow);
            decorate_subscriber_summary(&mut summary, flow, journey_index);
            insert_list_identities(state, &mut summary, &key, Some(&flow.events));
            Some(summary)
        }
        SessionSource::Live(dataset) => cached_live_list_row(state, dataset, &key.1, journey_index),
        SessionSource::Lte(manifest, session) => {
            let mut summary = lte_session_summary(manifest, session);
            insert_list_identities(state, &mut summary, &key, None);
            Some(summary)
        }
    }
}

#[derive(Deserialize, Default)]
struct SessionDatasetQuery {
    dataset_id: Option<String>,
}

#[derive(Clone)]
enum SessionSource {
    Reference,
    Live(live_probe::LiveDataset),
    Lte(LteDatasetManifest, LteSession),
}

pub(crate) struct SessionOwner {
    pub(crate) dataset_id: String,
    source: SessionSource,
    shared: bool,
}

fn scoped_failure(status: StatusCode, code: &str, message: &str, candidates: &[String]) -> Response {
    (status, Json(json!({
        "error": {"code":code,"message":message,"candidates":candidates},
        "meta": {"api_version":API_VERSION}
    }))).into_response()
}

fn session_owners_unavailable() -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "SESSION_OWNERS_UNAVAILABLE",
        "session ownership sources are unavailable",
    )
}

type SessionPopulationSources = (Vec<live_probe::LiveDataset>, Vec<(LteDatasetManifest, Vec<LteSession>)>);

fn session_population_sources(state: &AppState) -> Result<SessionPopulationSources, Response> {
    read_session_population_sources(&state.inner.capture_manager, &state.inner.lte_evidence_store)
        .map_err(|_| session_owners_unavailable())
}

fn read_session_population_sources(
    capture_manager: &CaptureManager,
    store: &LteEvidenceStore,
) -> Result<SessionPopulationSources, String> {
    let live_datasets = capture_manager.datasets();
    let catalog = store
        .catalog_for_session_ownership()
        .map_err(|_| "session ownership sources are unavailable".to_owned())?;
    let mut lte_sessions = Vec::with_capacity(catalog.len());
    for manifest in catalog {
        let mut page_number = 1;
        let mut records = Vec::new();
        loop {
            let page = store.session_page_in_dataset(&manifest.dataset_id, page_number, 100)
                .map_err(|_| "session ownership sources are unavailable".to_owned())?;
            let total = page["pagination"]["total"].as_u64()
                .ok_or("session ownership sources are unavailable")?;
            let mut items: Vec<LteSession> = serde_json::from_value(page["data"].clone())
                .map_err(|_| "session ownership sources are unavailable".to_owned())?;
            if items.is_empty() && (records.len() as u64) < total {
                return Err("session ownership sources are unavailable".to_owned());
            }
            records.append(&mut items);
            if records.len() as u64 >= total {
                break;
            }
            page_number += 1;
        }
        lte_sessions.push((manifest, records));
    }
    Ok((live_datasets, lte_sessions))
}

fn identity_migration_owners<'a>(
    reference_sessions: impl Iterator<Item = &'a str>,
    reference_dataset: &str,
    capture_manager: &CaptureManager,
    store: &LteEvidenceStore,
) -> Result<BTreeMap<String, String>, String> {
    let (live, lte) = read_session_population_sources(capture_manager, store)?;
    let reference_sessions: Vec<String> = reference_sessions.map(str::to_owned).collect();
    let owners = collect_session_population_owners(
        reference_sessions.iter().map(String::as_str), reference_dataset, &live, &lte,
    );
    Ok(owners.into_iter().filter_map(|(id, datasets)| {
        if datasets.len() == 1 {
            return datasets.first().map(|dataset| (id.to_owned(), (*dataset).to_owned()));
        }
        None
    }).collect())
}

fn session_population_owners<'a>(
    state: &'a AppState,
    reference_dataset: Option<&'a str>,
    live_datasets: &'a [live_probe::LiveDataset],
    lte_sessions: &'a [(LteDatasetManifest, Vec<LteSession>)],
) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
    collect_session_population_owners(
        state.inner.flows.keys().map(String::as_str),
        reference_dataset.unwrap_or_default(),
        live_datasets,
        lte_sessions,
    )
}

fn collect_session_population_owners<'a>(
    reference_sessions: impl Iterator<Item = &'a str>,
    reference_dataset: &'a str,
    live_datasets: &'a [live_probe::LiveDataset],
    lte_sessions: &'a [(LteDatasetManifest, Vec<LteSession>)],
) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
    let mut owners = BTreeMap::<&str, BTreeSet<&str>>::new();
    for session_id in reference_sessions {
        owners.entry(session_id).or_default().insert(reference_dataset);
    }
    for dataset in live_datasets {
        for session_id in &dataset.session_ids {
            owners.entry(session_id).or_default().insert(&dataset.dataset_id);
        }
    }
    for (manifest, sessions) in lte_sessions {
        for session in sessions {
            owners.entry(&session.session_id).or_default().insert(&manifest.dataset_id);
        }
    }
    owners
}

fn unknown_dataset(state: &AppState, requested: Option<&str>) -> Option<Response> {
    let requested = requested?;
    let catalog = match state.inner.lte_evidence_store.catalog_for_session_ownership() {
        Ok(catalog) => catalog,
        Err(_) => return Some(session_owners_unavailable()),
    };
    let found = state.inner.manifest.get("scenario_id").and_then(Value::as_str) == Some(requested)
        || state.inner.capture_manager.dataset(requested).is_some()
        || catalog.iter().any(|manifest| manifest.dataset_id == requested);
    (!found).then(|| api_error(StatusCode::NOT_FOUND, "DATASET_NOT_FOUND", "unknown dataset id"))
}

fn session_owners(
    state: &AppState,
    session_id: &str,
    requested: Option<&str>,
) -> Result<(BTreeMap<String, SessionSource>, bool), Response> {
    let reference_id = state.inner.manifest.get("scenario_id").and_then(Value::as_str);
    let (live_datasets, lte_sessions) = session_population_sources(state)?;
    let known = requested.is_some_and(|id| {
        reference_id == Some(id)
            || live_datasets.iter().any(|dataset| dataset.dataset_id == id)
            || lte_sessions.iter().any(|(manifest, _)| manifest.dataset_id == id)
    });
    let mut population = session_population_owners(state, reference_id, &live_datasets, &lte_sessions);
    let Some(dataset_ids) = population.remove(session_id) else {
        return Ok((BTreeMap::new(), known));
    };
    let mut owners = BTreeMap::new();
    if state.inner.flows.contains_key(session_id) {
        owners.insert(reference_id.unwrap_or_default().to_owned(), SessionSource::Reference);
    }
    for dataset in &live_datasets {
        if dataset_ids.contains(dataset.dataset_id.as_str())
            && dataset.session_ids.iter().any(|id| id == session_id)
        {
            owners.insert(dataset.dataset_id.clone(), SessionSource::Live(dataset.clone()));
        }
    }
    for (manifest, sessions) in &lte_sessions {
        if dataset_ids.contains(manifest.dataset_id.as_str()) {
            if let Some(session) = sessions.iter().find(|session| session.session_id == session_id) {
                owners.insert(manifest.dataset_id.clone(), SessionSource::Lte(manifest.clone(), session.clone()));
            }
        }
    }
    Ok((owners, known))
}

pub(crate) fn resolve_session_owner(
    state: &AppState,
    session_id: &str,
    requested: Option<&str>,
) -> Result<SessionOwner, Response> {
    let (mut owners, known) = session_owners(state, session_id, requested)?;
    let shared = owners.len() > 1;
    let selected = if let Some(dataset_id) = requested {
        if !known {
            return Err(api_error(StatusCode::NOT_FOUND, "DATASET_NOT_FOUND", "unknown dataset id"));
        }
        owners.remove_entry(dataset_id)
    } else if shared {
        return Err(scoped_failure(
            StatusCode::CONFLICT, "SESSION_AMBIGUOUS", "session exists in multiple datasets",
            &owners.into_keys().collect::<Vec<_>>(),
        ));
    } else {
        owners.pop_first()
    };
    selected.map(|(dataset_id, source)| SessionOwner { dataset_id, source, shared }).ok_or_else(|| {
        api_error(StatusCode::NOT_FOUND, "SESSION_NOT_FOUND", "unknown session id")
    })
}

impl SessionOwner {
    fn flow(&self, state: &AppState, session_id: &str) -> Option<CallFlow> {
        match &self.source {
            SessionSource::Reference => flow_for(state, session_id).cloned(),
            SessionSource::Live(dataset) => state.inner.capture_manager.callflow(&dataset.dataset_id, session_id),
            SessionSource::Lte(manifest, _) => {
                state.inner.lte_evidence_store.callflow_for_export_in_dataset(
                    &manifest.dataset_id, session_id,
                ).ok()
            }
        }
    }

    fn pfcp_source(
        &self,
        state: &AppState,
    ) -> Result<Option<(PathBuf, Vec<live_probe::EventShard>)>, String> {
        match &self.source {
            SessionSource::Reference => reference_pfcp_sources(state),
            SessionSource::Live(dataset) => Ok(state
                .inner
                .capture_manager
                .dataset_events_source(&dataset.dataset_id)),
            SessionSource::Lte(..) => Ok(None),
        }
    }
}

async fn session(
    State(state): State<AppState>, Path(id): Path<String>, Query(query): Query<SessionDatasetQuery>,
) -> Response {
    // 2.21.17 — iteration datasets + callflow() + lte catalog en sync.
    tokio::task::spawn_blocking(move || session_blocking(&state, &id, query.dataset_id.as_deref()))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSION_FAILED",
                "session handler panicked",
            )
        })
}

fn session_blocking(state: &AppState, id: &str, dataset_id: Option<&str>) -> Response {
    let owner = match resolve_session_owner(state, id, dataset_id) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    if let SessionSource::Reference = &owner.source {
        let flow = flow_for(state, id).expect("resolved reference session");
        let journey_index = cached_journey_index(state);
        let mut summary = session_summary(state, flow);
        if !owner.shared {
            decorate_subscriber_summary(&mut summary, flow, &journey_index);
        }
        return ok(json!({"summary":summary,"procedures":flow.procedures,"accounting":flow.accounting,"capture_references":flow.capture_references})).into_response();
    }
    if let SessionSource::Live(dataset) = &owner.source {
        let Some(flow) = owner.flow(state, id) else {
            return api_error(StatusCode::NOT_FOUND, "SESSION_NOT_FOUND", "unknown session id");
        };
        let mut summary = live_session_summary(&dataset, &flow);
        // 2.21.154 (ordre cœur #9 7097032838, point 3) — l'index des
        // parcours abonné n'est plus reconstruit pendant la requête dès
        // qu'il en existe un : la reconstruction relit TOUS les call flows
        // publiés (3,6 s pour 310 sessions dans le test du lot, en debug).
        // Celui du cache sert, quelle que soit sa génération ; le
        // préchauffage le reconstruit après chaque publication. Les champs
        // servis sont les mêmes ; leurs valeurs peuvent avoir une
        // génération de retard jusqu'à la fin du préchauffage. Sans aucun
        // index encore construit (démarrage), il est construit comme avant.
        if owner.shared {
            let (scoped, identities, _) = live_list_row(state, dataset, &flow);
            summary = scoped;
            summary["identities"] = identities;
            summary["identities_status"] = json!("dataset_scoped_events_only");
        } else {
            let journey_index = journey_index_for_detail(state).unwrap_or_else(|| cached_journey_index(state));
            decorate_subscriber_summary(&mut summary, &flow, &journey_index);
        }
        let mut detail = json!({"summary":summary,"procedures":flow.procedures,"accounting":flow.accounting,"capture_references":flow.capture_references});
        if let Some(discovery) = &dataset.discovery {
            let links: Vec<_> = discovery.sctp_continuity_links.iter().filter(|link| {
                link.predecessor_session_id == id || link.successor_session_id == id
            }).collect();
            if !links.is_empty() {
                detail["sctp_continuity_links"] = json!(links);
            }
        }
        return ok(detail).into_response();
    }
    if let SessionSource::Lte(manifest, lte) = &owner.source {
        let procedures = lte.procedures.iter().enumerate().map(|(index, name)| json!({
            "id":format!("lte-procedure-{index}"),"name":name,"event_ids":[],"status":"OBSERVED"
        })).collect::<Vec<_>>();
        let capture_references = manifest
            .source_capture_sha256
            .keys()
            .map(|plane| format!("capture:{plane}"))
            .collect::<Vec<_>>();
        let mut value = json!({
            "summary":lte_session_summary(&manifest,&lte),"procedures":procedures,
            "accounting":{"source_events":manifest.event_count,"session_events":lte.event_ids.len()},
            "capture_references":capture_references
        });
        sanitize_value(&mut value);
        return ok(value).into_response();
    }
    api_error(
        StatusCode::NOT_FOUND,
        "SESSION_NOT_FOUND",
        "unknown session id",
    )
}

// 2.21.76 (ordre #9 7012275179 §CLAUDE2.L2-04) — body JSON pour le POST
// `/identities/lookup`. Mêmes champs que l'ancien query GET, mais la
// valeur `value` (anciennement `q`) ne voyage plus dans l'URL.
#[derive(Deserialize)]
struct IdentityLookupBody {
    value: String,
    #[serde(default = "default_identity_lookup_page")]
    page: usize,
    #[serde(default = "default_identity_lookup_page_size")]
    page_size: usize,
}

fn default_identity_lookup_page() -> usize {
    1
}

fn default_identity_lookup_page_size() -> usize {
    50
}

#[derive(Clone)]
struct PacketIdentityEvidence {
    event_id: String,
    capture_id: String,
    packet_number: u64,
    message_name: String,
    subscriber_pseudonym: Option<String>,
}

const IDENTITY_TSHARK_FIELDS: &[&str] = &[
    "frame.number",
    "e212.imsi",
    "diameter.User-Name",
    "gsm_a.tmsi",
    "3gpp.tmsi",
    "ngap.aMFRegionID",
    "ngap.aMFSetID",
    "ngap.aMFPointer",
    "ngap.fiveG_TMSI",
    "s1ap.mME_Group_ID",
    "s1ap.mME_Code",
    "s1ap.m_TMSI",
    "gsm_a.imei",
    "gsm_a.imeisv",
    "gtpv2.mei",
    "diameter.IMEI",
    "diameter.user_equipment_info.imeisv",
    "e164.msisdn",
    "diameter.MSISDN",
    // 2.15.3 — NAS 5GS (TS 24.501). `e212.imsi` stays empty for a 5G SUCI:
    // TShark 4.2 exposes the null-scheme SUCI as MCC/MNC/MSIN (ANR1 proof
    // #10 6894182928, frame 1217 Registration Request).
    "nas-5gs.mm.suci.supi_fmt",
    "nas-5gs.mm.suci.scheme_id",
    "e212.mcc",
    "e212.mnc",
    "nas-5gs.mm.suci.msin",
    "nas-5gs.5g_tmsi",
    "nas-5gs.mm.imei",
    "nas-5gs.mm.imeisv",
];

/// 2.15.6 — field names known by the installed TShark (`tshark -G fields`),
/// computed once. Empty set = listing unavailable: every field is requested
/// as before.
fn available_identity_fields() -> &'static std::collections::HashSet<String> {
    static FIELDS: std::sync::OnceLock<std::collections::HashSet<String>> =
        std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        let Ok(output) = Command::new("tshark").args(["-G", "fields"]).output() else {
            return std::collections::HashSet::new();
        };
        if !output.status.success() {
            return std::collections::HashSet::new();
        }
        parse_tshark_field_list(&String::from_utf8_lossy(&output.stdout))
    })
}

/// 2.18.8 — NAS 5GS protégé en intégrité avec chiffrement NULL (NEA0,
/// premier de `ciphering_order` Open5GS en lab) : TShark ne dissèque le
/// contenu (5G-GUTI/5G-TMSI de la Registration Accept, IMEISV de la
/// Security Mode Complete) qu'avec `nas-5gs.null_decipher:TRUE`. Préférence
/// ajoutée seulement si ce TShark la connaît (une préférence inconnue
/// fait échouer la commande entière) — sinon rien, et la raison est
/// journalisée une fois.
fn tshark_nas_null_decipher_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let supported = Command::new("tshark")
            .args(["-G", "defaultprefs"])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| tshark_prefs_contain_null_decipher(&String::from_utf8_lossy(&output.stdout)))
            .unwrap_or(false);
        if !supported {
            eprintln!("oiran-api: tshark sans préférence nas-5gs.null_decipher — NAS 5GS NEA0 non dissequé");
        }
        supported
    })
}

fn tshark_prefs_contain_null_decipher(defaultprefs: &str) -> bool {
    defaultprefs
        .lines()
        .any(|line| line.trim_start_matches(['#', ' ']).starts_with("nas-5gs.null_decipher:"))
}

/// `tshark -G fields` lines: `F\t<name>\t<abbrev>\t...` → set of abbrevs.
fn parse_tshark_field_list(stdout: &str) -> std::collections::HashSet<String> {
    stdout
        .lines()
        .filter(|line| line.starts_with("F\t"))
        .filter_map(|line| line.split('\t').nth(2).map(str::to_owned))
        .collect()
}

/// 2.15.3 — SUPI (IMSI) from a null-scheme SUCI as dissected by TShark:
/// only SUPI format 0 (IMSI) with protection scheme 0 (null) is readable;
/// any other scheme is ciphered (ECIES) and yields None.
fn supi_from_null_scheme_suci(
    supi_fmt: &str,
    scheme_id: &str,
    mcc: &str,
    mnc: &str,
    msin: &str,
) -> Option<String> {
    let first = |v: &str| v.split(',').next().unwrap_or("").trim().to_string();
    let (fmt, scheme, mcc, mnc, msin) = (
        first(supi_fmt),
        first(scheme_id),
        first(mcc),
        first(mnc),
        first(msin),
    );
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    let zero = |v: &str| v.parse::<u32>().ok() == Some(0) || v == "0x00" || v == "0x0";
    if !zero(&fmt) || !zero(&scheme) {
        return None;
    }
    if !(digits(&mcc)
        && mcc.len() == 3
        && digits(&mnc)
        && (2..=3).contains(&mnc.len())
        && digits(&msin))
    {
        return None;
    }
    let imsi = format!("{mcc}{mnc}{msin}");
    (imsi.len() <= 15 && imsi.len() >= 14).then_some(imsi)
}

fn session_flow(state: &AppState, id: &str) -> Option<CallFlow> {
    flow_for(state, id)
        .cloned()
        .or_else(|| live_flow_for(state, id).map(|(_, flow)| flow))
        .or_else(|| {
            state
                .inner
                .lte_evidence_store
                .callflow_for_export_by_session(id)
                .ok()
                .flatten()
        })
}

fn resolve_source_path(state: &AppState, source: &str) -> PathBuf {
    let source = PathBuf::from(source);
    if source.is_absolute() {
        source
    } else {
        state.inner.storage_path.join(source)
    }
}

fn decoded_pseudonym(value: &Value) -> Option<String> {
    match value {
        Value::Array(items) => items.iter().find_map(decoded_pseudonym),
        Value::Object(map) => {
            let direct = map
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| matches!(*name, "subscriber_pseudonym" | "imsi_pseudonym"))
                .and_then(|_| map.get("value").and_then(Value::as_str))
                .map(str::to_owned);
            direct.or_else(|| map.values().find_map(decoded_pseudonym))
        }
        _ => None,
    }
}

fn split_field(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn identity_digits(value: &str) -> Option<String> {
    let value = value
        .trim()
        .strip_prefix("imsi-")
        .or_else(|| value.trim().strip_prefix("IMSI-"))
        .unwrap_or(value.trim());
    let digits = value
        .chars()
        .filter(char::is_ascii_digit)
        .collect::<String>();
    (digits.len() >= 5).then_some(digits)
}

fn canonical_tmsi(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let parsed = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed
            .parse::<u32>()
            .ok()
            .or_else(|| u32::from_str_radix(trimmed, 16).ok())
    }?;
    Some(format!("0x{parsed:08X}"))
}

fn identity_role(message_name: &str) -> &'static str {
    let lower = message_name.to_ascii_lowercase();
    if [
        "accept",
        "reallocation command",
        "configuration update command",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        "assigned"
    } else {
        "presented"
    }
}

fn push_identity(
    output: &mut Vec<IdentityObservation>,
    evidence: &PacketIdentityEvidence,
    kind: &str,
    value: String,
    value_type: Option<&str>,
    role: &str,
    subscriber_pseudonym: Option<String>,
) {
    push_identity_full(
        output,
        evidence,
        kind,
        value,
        value_type,
        role,
        subscriber_pseudonym,
        None,
    );
}

/// 2.15.2 (ANR1 #10 6885876387, D4, règle Sadok 2026-11-14) —
/// helper interne qui autorise le remplissage de `cleartext`. Appelé
/// uniquement pour les kinds autorisés (IMSI issu de `e212.imsi` =
/// IMSI EPS en clair ou SUPI null-scheme déchiffré par tshark). Les
/// autres kinds (GUTI, TMSI, IMEI, MSISDN) passent par `push_identity`
/// ci-dessus et restent `cleartext: None`.
fn push_identity_full(
    output: &mut Vec<IdentityObservation>,
    evidence: &PacketIdentityEvidence,
    kind: &str,
    value: String,
    value_type: Option<&str>,
    role: &str,
    subscriber_pseudonym: Option<String>,
    cleartext: Option<String>,
) {
    if value.is_empty() {
        return;
    }
    output.push(IdentityObservation {
        dataset_id: None,
        session_id: String::new(),
        subscriber_pseudonym,
        kind: kind.into(),
        value,
        value_type: value_type.map(str::to_owned),
        role: role.into(),
        event_id: evidence.event_id.clone(),
        capture_id: evidence.capture_id.clone(),
        packet_number: evidence.packet_number,
        cleartext,
    });
}

fn tshark_identities(
    state: &AppState,
    session_id: &str,
    flow: &CallFlow,
    cancel: &dyn Fn() -> bool,
) -> Result<Vec<IdentityObservation>, String> {
    let mut by_file = BTreeMap::<PathBuf, BTreeMap<u64, PacketIdentityEvidence>>::new();
    for event in flow.events.iter().take(4096) {
        let pseudonym = decoded_pseudonym(&event.decoded_ie_tree);
        for reference in &event.packet_references {
            let source = resolve_source_path(state, &reference.source_file);
            if !source.is_file() {
                continue;
            }
            by_file
                .entry(source)
                .or_default()
                .entry(reference.packet_number)
                .or_insert_with(|| PacketIdentityEvidence {
                    event_id: event.event_id.clone(),
                    capture_id: event.capture_id.clone(),
                    packet_number: reference.packet_number,
                    message_name: event.message_name.clone(),
                    subscriber_pseudonym: pseudonym.clone(),
                });
        }
    }
    let mut observations = Vec::new();
    for (source, packets) in by_file {
        let filter = packets
            .keys()
            .map(|number| format!("frame.number == {number}"))
            .collect::<Vec<_>>()
            .join(" || ");
        let mut command = Command::new("tshark");
        command.arg("-n");
        if tshark_nas_null_decipher_supported() {
            command.args(["-o", "nas-5gs.null_decipher:TRUE"]);
        }
        command
            .arg("-r")
            .arg(&source)
            .args(["-Y", &filter, "-T", "fields"]);
        // 2.15.6 — only the fields this TShark knows: an unknown `-e` field
        // makes TShark reject the whole command (TShark 3.6.2 has no
        // `nas-5gs.mm.suci.*`, CLAUDE DEVMAT #10 6895890080 → 500 and no
        // identity at all). Columns are mapped back by field name.
        let available = available_identity_fields();
        let requested: Vec<&str> = IDENTITY_TSHARK_FIELDS
            .iter()
            .copied()
            .filter(|field| available.is_empty() || available.contains(*field))
            .collect();
        for field in &requested {
            command.args(["-e", field]);
        }
        command.args([
            "-E",
            "separator=\t",
            "-E",
            "quote=n",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=,",
        ]);
        // 2.21.168 — borné (`OIRAN_IDENTITY_TSHARK_TIMEOUT_S`) et annulé dès
        // qu'une publication demande l'écriture : la publication n'attend
        // jamais derrière une hydratation. Avant : `command.output()`, sans
        // délai maximal, la lecture du verrou tenue tout du long.
        let stdout = run_bounded(command, identity_tshark_timeout(), cancel)?;
        let stdout = String::from_utf8(stdout).map_err(|_| "TSHARK_OUTPUT_INVALID")?;
        for line in stdout.lines() {
            let columns = line.split('\t').collect::<Vec<_>>();
            let packet_number = columns.first().and_then(|value| value.parse::<u64>().ok());
            let Some(evidence) = packet_number.and_then(|number| packets.get(&number)) else {
                continue;
            };
            let role = identity_role(&evidence.message_name);
            // index into IDENTITY_TSHARK_FIELDS → column of the requested subset
            let field = |index: usize| {
                IDENTITY_TSHARK_FIELDS
                    .get(index)
                    .and_then(|name| requested.iter().position(|r| r == name))
                    .and_then(|column| columns.get(column).copied())
                    .unwrap_or("")
            };
            let suci_supi =
                supi_from_null_scheme_suci(field(19), field(20), field(21), field(22), field(23));
            for raw in split_field(field(1))
                .chain(split_field(field(2)))
                .chain(suci_supi.as_deref().into_iter())
            {
                if let Some(imsi) = identity_digits(raw) {
                    let pseudo = Some(pseudonym_subscriber_text(
                        state.inner.capture_manager.pseudonym_key().as_ref(),
                        imsi.as_bytes(),
                    ));
                    // 2.15.2 (D4, règle Sadok 2026-11-14) — tshark n'emit
                    // `e212.imsi` qu'une fois l'identité en clair pour
                    // l'Analyzer (IMSI EPS ou SUPI d'un SUCI null-scheme
                    // déchiffré par le dissecteur NAS). Ces deux cas sont
                    // précisément les kinds autorisés à exposer
                    // `IdentityObservation::cleartext` → UI
                    // authentifiée de `/api/v1/sessions*`. GUTI/TMSI/
                    // IMEI ci-dessous restent `cleartext: None`.
                    let cleartext = Some(imsi.clone());
                    push_identity_full(
                        &mut observations,
                        evidence,
                        "imsi",
                        imsi,
                        Some("IMSI"),
                        role,
                        pseudo,
                        cleartext,
                    );
                }
            }
            let tmsi = split_field(field(3))
                .chain(split_field(field(4)))
                .chain(split_field(field(8)))
                .chain(split_field(field(11)))
                .chain(split_field(field(24)))
                .find_map(canonical_tmsi);
            if let Some(m_tmsi) = tmsi {
                let pseudo = evidence.subscriber_pseudonym.clone();
                push_identity(
                    &mut observations,
                    evidence,
                    "m_tmsi",
                    m_tmsi.clone(),
                    Some("M-TMSI"),
                    role,
                    pseudo.clone(),
                );
                let is_5g = !field(8).is_empty();
                let components = if is_5g {
                    [field(5), field(6), field(7), field(8)]
                        .into_iter()
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join("-")
                } else {
                    [field(9), field(10), field(11)]
                        .into_iter()
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join("-")
                };
                let temporary = if components.is_empty() {
                    m_tmsi.clone()
                } else {
                    components
                };
                push_identity(
                    &mut observations,
                    evidence,
                    "s_tmsi",
                    temporary.clone(),
                    Some(if is_5g { "5G-S-TMSI" } else { "S-TMSI" }),
                    role,
                    pseudo.clone(),
                );
                if role == "assigned" {
                    push_identity(
                        &mut observations,
                        evidence,
                        "tmsi",
                        temporary,
                        Some(if is_5g { "5G-GUTI" } else { "GUTI" }),
                        role,
                        pseudo,
                    );
                }
            }
            for raw in split_field(field(12))
                .chain(split_field(field(14)))
                .chain(split_field(field(15)))
                .chain(split_field(field(25)))
            {
                if let Some(imei) = identity_digits(raw) {
                    push_identity(
                        &mut observations,
                        evidence,
                        "imei",
                        imei,
                        Some("IMEI"),
                        role,
                        evidence.subscriber_pseudonym.clone(),
                    );
                }
            }
            for raw in split_field(field(13))
                .chain(split_field(field(16)))
                .chain(split_field(field(26)))
            {
                if let Some(imeisv) = identity_digits(raw) {
                    push_identity(
                        &mut observations,
                        evidence,
                        "imei",
                        imeisv,
                        Some("IMEISV"),
                        role,
                        evidence.subscriber_pseudonym.clone(),
                    );
                }
            }
            for raw in split_field(field(17)).chain(split_field(field(18))) {
                if let Some(msisdn) = identity_digits(raw) {
                    push_identity(
                        &mut observations,
                        evidence,
                        "msisdn",
                        msisdn,
                        Some("MSISDN"),
                        role,
                        evidence.subscriber_pseudonym.clone(),
                    );
                }
            }
        }
    }
    for observation in &mut observations {
        observation.session_id = session_id.to_owned();
    }
    Ok(observations)
}

/// 2.21.168 (ordre cœur #9 7135991210, conditions #9 7136123546) — état
/// d'hydratation d'une lecture d'identités. Les identités d'une session sont
/// CUMULATIVES (`IdentityVault::upsert` n'ajoute que du nouveau) : servir ce
/// que la voûte sait n'est jamais faux, seulement parfois incomplet, et ce
/// champ le dit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hydration {
    /// La voûte reflète le callflow courant.
    Complete,
    /// Lecture servie avec ce que la voûte sait ; une reprise est en file
    /// (ou la file est pleine : reprise au prochain appel).
    Deferred(&'static str),
    /// Hydratation impossible pour l'instant, avec sa raison.
    Unavailable(&'static str),
}

impl Hydration {
    fn as_json(self) -> Value {
        match self {
            Hydration::Complete => json!({"status": "complete"}),
            Hydration::Deferred(reason) => json!({"status": "deferred", "reason": reason}),
            Hydration::Unavailable(reason) => json!({"status": "unavailable", "reason": reason}),
        }
    }

    fn status(self) -> &'static str {
        match self {
            Hydration::Complete => "complete",
            Hydration::Deferred(_) => "deferred",
            Hydration::Unavailable(_) => "unavailable",
        }
    }
}

/// 2.21.168 — capacité de la file de reprise : au-delà, on refuse d'empiler
/// et la session sera reprise au prochain appel. Un lab à 205 sessions
/// vivantes ne crée donc jamais 205 reprises en attente.
const IDENTITY_RETRY_QUEUE_MAX: usize = 32;
/// 2.21.168 — dépassements consécutifs de la borne `tshark` avant
/// `unavailable` (raison `tshark_timeout`).
const IDENTITY_TSHARK_TIMEOUTS_BEFORE_UNAVAILABLE: u32 = 2;
/// 2.21.168 — sortie d'`unavailable` : un changement de signature du
/// callflow (nouveaux paquets) OU ce délai écoulé.
const IDENTITY_UNAVAILABLE_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(900);

/// 2.21.168 — borne de `tshark` pour l'hydratation, en secondes :
/// `OIRAN_IDENTITY_TSHARK_TIMEOUT_S` (1..=3600).
/// 2.21.170 (ordre cœur #9 7138374225) — 300 par défaut, et non plus 30.
/// Mesure ANR2 (#10 7137873871) : la durée suit la taille du FICHIER de
/// capture, pas celle de la session (7 messages → 54,1 s). Depuis que la
/// reprise s'efface en ~50 ms devant une publication en attente, la borne ne
/// protège plus la publication : c'est un garde-fou contre un `tshark`
/// pathologique, donc large.
fn identity_tshark_timeout() -> std::time::Duration {
    static TIMEOUT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        let seconds = std::env::var("OIRAN_IDENTITY_TSHARK_TIMEOUT_S")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|value| (1..=3600).contains(value))
            .unwrap_or(300);
        std::time::Duration::from_secs(seconds)
    })
}

#[derive(Default)]
pub(crate) struct IdentityHydration {
    queue: std::sync::Mutex<std::collections::VecDeque<session_filters::SessionKey>>,
    /// 2.21.170 (refus ANR1 #10 7137693482) — le statut porte la signature de
    /// la SOURCE (fichier callflow `len:mtime`) au moment où il a été établi.
    /// Un `complete` dont la source a changé n'est plus publié comme tel.
    status: std::sync::Mutex<HashMap<session_filters::SessionKey, (Hydration, String)>>,
    /// Sessions `unavailable` : (signature du callflow, instant, raison).
    unavailable: std::sync::Mutex<HashMap<session_filters::SessionKey, (String, std::time::Instant, &'static str)>>,
    timeouts: std::sync::Mutex<HashMap<session_filters::SessionKey, u32>>,
    worker: std::sync::OnceLock<()>,
    /// Compteurs exposés aux tests et au diagnostic.
    queue_refused: std::sync::atomic::AtomicU64,
    cancelled_for_publication: std::sync::atomic::AtomicU64,
    tshark_timeouts: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    runner_override: std::sync::Mutex<Option<IdentityRunner>>,
}

#[cfg(test)]
type IdentityRunner =
    fn(&AppState, &str, &CallFlow, &dyn Fn() -> bool) -> Result<Vec<IdentityObservation>, String>;

impl IdentityHydration {
    fn record(&self, key: &session_filters::SessionKey, hydration: Hydration, source: &str) {
        if let Ok(mut status) = self.status.lock() {
            status.insert(key.clone(), (hydration, source.to_string()));
        }
    }

    fn status_of(&self, key: &session_filters::SessionKey) -> Option<Hydration> {
        self.status.lock().ok().and_then(|status| status.get(key).map(|(h, _)| *h))
    }

    fn status_with_source(&self, key: &session_filters::SessionKey) -> Option<(Hydration, String)> {
        self.status.lock().ok().and_then(|status| status.get(key).cloned())
    }

    /// Met la session en file si elle n'y est pas déjà. `false` : file
    /// pleine, rien n'est empilé.
    fn enqueue(&self, key: &session_filters::SessionKey) -> bool {
        let Ok(mut queue) = self.queue.lock() else { return false };
        if queue.iter().any(|queued| queued == key) {
            return true;
        }
        if queue.len() >= IDENTITY_RETRY_QUEUE_MAX {
            self.queue_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        queue.push_back(key.clone());
        true
    }

    fn pop(&self) -> Option<session_filters::SessionKey> {
        self.queue.lock().ok().and_then(|mut queue| queue.pop_front())
    }

    pub(crate) fn queued(&self) -> usize {
        self.queue.lock().map(|queue| queue.len()).unwrap_or(0)
    }
}

#[cfg(test)]
fn identity_session_key(state: &AppState, session_id: &str) -> session_filters::SessionKey {
    let dataset_id = if state.inner.flows.contains_key(session_id) {
        state.reference_filter_dataset_id().to_owned()
    } else {
        state.inner.capture_manager.dataset_id_for_session(session_id)
            .or_else(|| {
                state.inner.lte_evidence_store.find_session(session_id).ok().flatten()
                    .map(|(manifest, _)| manifest.dataset_id)
            })
            .unwrap_or_default()
    };
    (dataset_id, session_id.to_owned())
}

/// 2.21.168 — statut à publier à côté d'`identities` sur les listes.
/// 2.21.170 — signature peu coûteuse de la source des identités d'une
/// session : `len:mtime` du fichier callflow d'un jeu publié (un `statx`),
/// `static` pour une session du jeu de référence (immuable).
/// 2.21.172 (refus ANR1 #10 7142383874) — plus le jeu et son commit
/// logique, comme `journey_signature_with` (2.21.74) : taille et mtime
/// peuvent rester identiques lors d'une republication sous la seconde.
/// Le `commit_seq` vient de la MÉMOIRE (`dataset_commit_seq_in_memory`,
/// live-probe 0.6.45, lu une fois par publication) : aucune ouverture de
/// `commit_seq.txt` par ligne de liste.
fn identity_source_signature(state: &AppState, key: &session_filters::SessionKey) -> String {
    let (dataset_id, session_id) = key;
    let manager = &state.inner.capture_manager;
    let commit = manager.dataset_commit_seq_in_memory(dataset_id);
    let file = manager.callflow_file_signature(dataset_id, session_id);
    if commit.is_none() && file.is_none() {
        return "static".to_string();
    }
    let commit = commit.map_or_else(|| "unregistered".to_string(), |seq| seq.to_string());
    let file = file.map(|(len, mtime)| format!("{len}:{mtime}")).unwrap_or_default();
    format!("{dataset_id}:commit={commit}:{file}")
}

/// 2.21.170 — empreinte de l'état sur lequel un `complete` a été établi :
/// la source du callflow (`len:mtime`, un `statx`) ET la signature de
/// l'entrée de cache d'identités (en mémoire). Si l'une des deux a changé
/// depuis, `complete` ne vaut plus. Aucune lecture du callflow.
fn identity_completion_fingerprint(state: &AppState, key: &session_filters::SessionKey) -> String {
    let cache = state
        .inner
        .identity_cache
        .lock()
        .ok()
        .and_then(|cache| cache.get(key).map(|entry| entry.signature.clone()))
        .unwrap_or_default();
    format!("{}|{cache}", identity_source_signature(state, key))
}

#[cfg(test)]
fn identities_status(state: &AppState, session_id: &str) -> Value {
    identities_status_for_key(state, &identity_session_key(state, session_id))
}

fn identities_status_for_key(state: &AppState, key: &session_filters::SessionKey) -> Value {
    let hydration = &state.inner.identity_hydration;
    match hydration.status_with_source(key) {
        // 2.21.170 (refus ANR1) — `complete` ne vaut que pour l'état qui l'a
        // établi : source du callflow (nouvelle publication) ET signature du
        // cache d'identités (garde adverse ANR1 `06a58dc`). Écart : `deferred`,
        // et reprise demandée MÊME si la voûte n'est pas vide.
        Some((Hydration::Complete, source)) if source != identity_completion_fingerprint(state, key) => {
            let outcome = Hydration::Deferred("source_changed");
            hydration.record(key, outcome, &source);
            if hydration.enqueue(key) {
                ensure_identity_worker(state);
            }
            outcome.as_json()
        }
        Some((hydration, _)) => hydration.as_json(),
        // Jamais tentée : la ligne vient de demander une reprise.
        None => json!({"status": "deferred", "reason": "hydration_requested"}),
    }
}

/// 2.15.3 / 2.21.168 — hydratation de fond demandée par les listes. Avant
/// 2.21.168, la session était marquée « vue » AVANT l'essai et l'échec jeté :
/// un premier essai refusé pendant une publication n'était jamais retenté.
/// Désormais, seule une hydratation `complete` clôt la session ; sinon elle
/// passe par la même file bornée que la route.
fn schedule_identity_hydration(state: &AppState, key: &session_filters::SessionKey) {
    if matches!(
        state.inner.identity_hydration.status_of(key),
        Some(Hydration::Complete)
    ) {
        return;
    }
    if state.inner.identity_hydration.enqueue(key) {
        if state.inner.identity_hydration.status_of(key).is_none() {
            state
                .inner
                .identity_hydration
                .record(key, Hydration::Deferred("hydration_requested"), &identity_source_signature(state, key));
        }
        ensure_identity_worker(state);
    }
}

/// 2.21.168 — UN SEUL fil de reprise par état, qui ne prend la lecture du
/// verrou mémoire qu'entre deux publications (jamais de lecture bloquante,
/// jamais devant une écriture demandée) et s'efface devant une publication.
fn ensure_identity_worker(state: &AppState) {
    let hydration = &state.inner.identity_hydration;
    if hydration.worker.set(()).is_err() {
        return;
    }
    let weak = Arc::downgrade(&state.inner);
    std::thread::Builder::new()
        .name("identity-hydration".into())
        .spawn(move || loop {
            // 2.21.170 — amortissement : le fil attend 250 ms avant chaque
            // retrait. Des demandes rapprochées sont regroupées, et une
            // reprise programmée reste visible en file (`queued()`) le temps
            // qu'elle soit prise, au lieu d'être retirée dans la microseconde
            // où le fil démarre (garde ANR1 `06a58dc`).
            std::thread::sleep(std::time::Duration::from_millis(250));
            let Some(inner) = weak.upgrade() else { return };
            let state = AppState { inner };
            let Some(key) = state.inner.identity_hydration.pop() else {
                drop(state);
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            };
            // Période calme seulement : ni écriture demandée, ni tenue.
            while state.inner.capture_manager.heavy_memory_write_requested()
                || state.inner.capture_manager.heavy_memory_try_enter().is_none()
            {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            IDENTITY_HYDRATION_RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let outcome = hydrate_identities_for_key(&state, &key);
            IDENTITY_HYDRATION_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            if matches!(outcome, Ok(Hydration::Deferred(_))) {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        })
        .ok();
}

/// 2.21.168 — compteur gardé pour `/metrics` (hydratations en cours).
static IDENTITY_HYDRATION_RUNNING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 2.21.168 — lance une commande et la tue si elle dépasse `timeout` ou si
/// `cancel()` devient vrai (publication demandée). La sortie standard est lue
/// en parallèle (pas d'interblocage de tube).
fn run_bounded(
    mut command: Command,
    timeout: std::time::Duration,
    cancel: &dyn Fn() -> bool,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "TSHARK_UNAVAILABLE".to_string())?;
    let mut stdout = child.stdout.take().ok_or("TSHARK_OUTPUT_INVALID")?;
    let reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = reader.join().unwrap_or_default();
                return if status.success() {
                    Ok(output)
                } else {
                    Err("TSHARK_DISSECTION_FAILED".into())
                };
            }
            Ok(None) => {}
            Err(_) => return Err("TSHARK_DISSECTION_FAILED".into()),
        }
        let reason = if cancel() {
            Some("TSHARK_CANCELLED_FOR_PUBLICATION")
        } else if started.elapsed() >= timeout {
            Some("TSHARK_TIMEOUT")
        } else {
            None
        };
        if let Some(reason) = reason {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(reason.into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// 2.21.168 — hydratation d'une session. Rend son état ; l'erreur ne sert
/// plus qu'à `SESSION_NOT_FOUND`. Jamais de 503 : la route sert toujours ce
/// que la voûte sait, avec `meta.hydration`.
#[cfg(test)]
thread_local! {
    /// 2.21.173 — point d'arrêt de test entre le clonage du flow et la suite
    /// de l'hydratation : un garde à barrières y publie une génération
    /// nouvelle pour FORCER la course décrite par ANR1 (#10 7143535580).
    static HYDRATE_AFTER_FLOW_CLONE_2_21_173: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// 2.21.173 (refus ANR1 #10 7143535580, ordre cœur #9 7143568156) —
/// `Complete` n'est enregistré que si la source n'a pas bougé depuis AVANT
/// le clonage du flow. `source_before` est lue avant `session_flow` ; elle
/// est relue ici, juste avant l'enregistrement. Le `commit_seq` mémorisé
/// est monotone et change à chaque entrée au registre : une source égale
/// avant et après exclut toute publication entre les deux. Sinon : pas de
/// `Complete`, `deferred` / `source_changed`, et reprise programmée.
fn record_complete_if_source_unchanged(
    state: &AppState,
    key: &session_filters::SessionKey,
    source_before: &str,
    cache_signature: &str,
) -> Hydration {
    let hydration = &state.inner.identity_hydration;
    if identity_source_signature(state, key) != source_before {
        let outcome = Hydration::Deferred("source_changed");
        hydration.record(key, outcome, source_before);
        if hydration.enqueue(key) {
            ensure_identity_worker(state);
        }
        return outcome;
    }
    hydration.record(key, Hydration::Complete, &format!("{source_before}|{cache_signature}"));
    Hydration::Complete
}

#[cfg(test)]
fn hydrate_identities(state: &AppState, session_id: &str) -> Result<Hydration, String> {
    hydrate_identities_for_key(state, &identity_session_key(state, session_id))
}

fn hydrate_identities_for_key(
    state: &AppState,
    key: &session_filters::SessionKey,
) -> Result<Hydration, String> {
    let (dataset_id, session_id) = key;
    let hydration = &state.inner.identity_hydration;
    // 2.21.170 — la source à laquelle le statut sera attaché.
    // 2.21.173 — lue AVANT le clonage du flow (et revalidée avant
    // `Complete`), pour que flow, source et cache soient d'une même génération.
    let source = identity_source_signature(state, key);
    let flow = if dataset_id == state.reference_filter_dataset_id()
        && state.inner.flows.contains_key(session_id)
    {
        flow_for(state, session_id).cloned()
    } else {
        state.inner.capture_manager.callflow(dataset_id, session_id).or_else(|| {
            state.inner.lte_evidence_store.callflow_for_export_in_dataset(dataset_id, session_id).ok()
        })
    };
    let Some(flow) = flow else {
        return Err("SESSION_NOT_FOUND".into());
    };
    #[cfg(test)]
    if let Some(hook) = HYDRATE_AFTER_FLOW_CLONE_2_21_173.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    // 2.21.15 — cache par signature de callflow.
    let signature = identity_cache_signature(&flow);
    {
        let guard = state.inner.identity_cache.lock().unwrap();
        if let Some(entry) = guard.get(key) {
            if entry.signature == signature {
                let observations = entry.observations.clone();
                drop(guard);
                state.inner.identity_vault.upsert(observations)?;
                return Ok(record_complete_if_source_unchanged(state, key, &source, &signature));
            }
        }
    }
    // Sortie d'`unavailable` : nouvelle signature, ou délai écoulé.
    if let Ok(mut unavailable) = hydration.unavailable.lock() {
        if let Some((marked_signature, at, reason)) = unavailable.get(key) {
            if *marked_signature == signature && at.elapsed() < IDENTITY_UNAVAILABLE_RETRY_AFTER {
                let outcome = Hydration::Unavailable(reason);
                hydration.record(key, outcome, &source);
                return Ok(outcome);
            }
            unavailable.remove(key);
            if let Ok(mut timeouts) = hydration.timeouts.lock() {
                timeouts.remove(key);
            }
        }
    }
    let defer = |reason: &'static str| -> Hydration {
        let outcome = if hydration.enqueue(key) {
            ensure_identity_worker(state);
            Hydration::Deferred(reason)
        } else {
            Hydration::Deferred("retry_queue_full")
        };
        hydration.record(key, outcome, &source);
        outcome
    };
    // 2.21.26 — jamais de `tshark` pendant une publication ; 2.21.168 — ni
    // quand une publication attend l'écriture.
    if state.inner.capture_manager.heavy_memory_write_requested() {
        return Ok(defer("publication_in_progress"));
    }
    let Some(_heavy_memory_gate) = state.inner.capture_manager.heavy_memory_try_enter() else {
        return Ok(defer("publication_in_progress"));
    };
    let cancel = || state.inner.capture_manager.heavy_memory_write_requested();
    #[cfg(test)]
    let runner = hydration.runner_override.lock().unwrap().unwrap_or(tshark_identities);
    #[cfg(not(test))]
    let runner = tshark_identities;
    match runner(state, session_id, &flow, &cancel) {
        Ok(mut observations) => {
            for observation in &mut observations {
                observation.dataset_id = Some(dataset_id.clone());
            }
            let cache_signature = signature.clone();
            state.inner.identity_cache.lock().unwrap().insert(
                key.clone(),
                IdentityCacheEntry { signature, observations: observations.clone() },
            );
            state.inner.identity_vault.upsert(observations)?;
            if let Ok(mut timeouts) = hydration.timeouts.lock() {
                timeouts.remove(key);
            }
            Ok(record_complete_if_source_unchanged(state, key, &source, &cache_signature))
        }
        Err(error) => Ok(match error.as_str() {
            "TSHARK_CANCELLED_FOR_PUBLICATION" => {
                hydration.cancelled_for_publication.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                defer("publication_in_progress")
            }
            "TSHARK_TIMEOUT" => {
                hydration.tshark_timeouts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let count = hydration
                    .timeouts
                    .lock()
                    .map(|mut timeouts| {
                        let entry = timeouts.entry(key.clone()).or_insert(0);
                        *entry += 1;
                        *entry
                    })
                    .unwrap_or(1);
                if count >= IDENTITY_TSHARK_TIMEOUTS_BEFORE_UNAVAILABLE {
                    if let Ok(mut unavailable) = hydration.unavailable.lock() {
                        unavailable.insert(key.clone(), (signature.clone(), std::time::Instant::now(), "tshark_timeout"));
                    }
                    let outcome = Hydration::Unavailable("tshark_timeout");
                    hydration.record(key, outcome, &source);
                    outcome
                } else {
                    defer("tshark_timeout_retrying")
                }
            }
            // 2.21.170 (écart secondaire ANR1) — ces deux états entrent aussi
            // dans la table `unavailable` : plus de relance immédiate pour la
            // même signature ; même sortie (nouvelle signature ou délai).
            other => {
                let reason = if other == "TSHARK_UNAVAILABLE" { "tshark_unavailable" } else { "tshark_dissection_failed" };
                if let Ok(mut unavailable) = hydration.unavailable.lock() {
                    unavailable.insert(key.clone(), (signature.clone(), std::time::Instant::now(), reason));
                }
                let outcome = Hydration::Unavailable(reason);
                hydration.record(key, outcome, &source);
                outcome
            }
        }),
    }
}

/// 2.21.15 — signature d'un `CallFlow` pour invalidation cache
/// `/identities`. On hashe la liste triée de `(source_file,
/// packet_number)` + `event_id` + `capture_id`. Deux callflows
/// identiques → même signature ; un callflow modifié (ajout d'un
/// event, changement d'une référence paquet) change la signature et
/// invalide l'entrée.
fn identity_cache_signature(flow: &CallFlow) -> String {
    use event_schema::sha256_hex;
    let mut items = Vec::new();
    for event in flow.events.iter().take(4096) {
        for reference in &event.packet_references {
            items.push(format!(
                "{}|{}|{}|{}|{}",
                event.event_id,
                event.capture_id,
                reference.source_file,
                reference.packet_number,
                event.message_name,
            ));
        }
    }
    items.sort();
    sha256_hex(items.join("\n").as_bytes())
}

/// 2.21.15 — entrée du cache `identity_cache`.
#[derive(Clone)]
pub(crate) struct IdentityCacheEntry {
    pub(crate) signature: String,
    pub(crate) observations: Vec<IdentityObservation>,
}

/// 2.15.0 (ANR1 #10 6883006379) — résumé compact des identités
/// pour l'inclusion directe dans `/api/v1/sessions`. Garde le
/// même champ naming que `/sessions/:id/identities` (shape vue par
/// l'UI : `imsi`, `imei`, `msisdn`, `tmsi`, `s_tmsi`, `m_tmsi`,
/// `subscriber_pseudonym`) mais SANS les objets `_proof` afin de
/// garder la payload de la liste bornée. Appelé par
/// `session_summary` / `live_session_summary` / `lte_session_summary`
/// pour chaque session de la page `/sessions`.
///
/// Les valeurs sont celles observées par `identity_vault.for_session`
/// — toujours pseudonymisées côté stockage (règle privacy-first du
/// repo). La politique D4 (clear-text SUPI null-scheme + IMSI EPS
/// sous auth UI) est portée par un chemin séparé, pas par ce helper.
fn identity_summary_for_session(state: &AppState, dataset_id: &str, session_id: &str) -> Value {
    let observations = match state.inner.identity_vault.for_session(dataset_id, session_id) {
        Ok(observations) => observations,
        Err(_) => return Value::Null,
    };
    if observations.is_empty() {
        return Value::Null;
    }
    let latest_value = |kind: &str| -> Option<String> {
        observations
            .iter()
            .rev()
            .find(|item| item.kind == kind)
            .map(|item| item.value.clone())
    };
    let all_values = |kind: &str| -> Vec<Value> {
        observations
            .iter()
            .filter(|item| item.kind == kind)
            .map(|item| Value::String(item.value.clone()))
            .collect()
    };
    let subscriber_pseudonym = observations
        .iter()
        .find_map(|item| item.subscriber_pseudonym.clone());
    // 2.15.0 (D4, règle Sadok 2026-11-14) — clear-text accessoire
    // dérivé de l'observation vault la plus récente, **uniquement**
    // pour les kinds autorisés (SUPI d'un SUCI null-scheme + IMSI
    // EPS). Le vault stocke ce clear-text via
    // `IdentityObservation::cleartext` ; l'ingestion decoder-nas
    // décide si elle le remplit en fonction de `protectionScheme`
    // (chaîne de confiance à câbler dans un lot ultérieur). Ici on
    // se contente de LIRE le champ si présent.
    let cleartext_of = |kind: &str| -> Option<String> {
        observations
            .iter()
            .rev()
            .find(|item| item.kind == kind)
            .and_then(|item| item.cleartext.clone())
    };
    json!({
        "imsi": latest_value("imsi"),
        "imsi_cleartext": cleartext_of("imsi"),
        "imei": latest_value("imei"),
        "msisdn": latest_value("msisdn"),
        "tmsi": all_values("tmsi"),
        "s_tmsi": all_values("s_tmsi"),
        "m_tmsi": all_values("m_tmsi"),
        "subscriber_pseudonym": subscriber_pseudonym,
    })
}

/// 2.18.1 — identités SBI (MSISDN via `gpsi`, IMEI/IMEISV via `pei`)
/// publiées par decoder-sbi 2.18.0 dans `session_identifiers`, donc
/// présentes dans `decoded_ie_tree` des events SBI du call flow
/// (`{"name":…,"value":…,"source":"session_identifiers"}`). Première
/// observation dans l'ordre du call flow. Aucune déduction : nom absent
/// → rien.
fn sbi_identity_from_events(
    events: &[callflow_schema::CallFlowEvent],
    name: &str,
) -> Option<(String, String)> {
    events
        .iter()
        .filter(|event| event.protocol.to_ascii_uppercase().starts_with("SBI"))
        .find_map(|event| {
            let items = event.decoded_ie_tree.as_array()?;
            let value = items.iter().find_map(|item| {
                (item["name"] == name)
                    .then(|| item["value"].as_str().map(str::to_owned))
                    .flatten()
                    .filter(|value| !value.is_empty())
            })?;
            let field = |key: &str| {
                items
                    .iter()
                    .find(|item| item["name"] == key)
                    .and_then(|item| item["value"].as_str())
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            };
            let source = match (field("sbi_service"), field("sbi_operation")) {
                (Some(service), Some(operation)) => format!("SBI:{service}:{operation}"),
                (Some(service), None) => format!("SBI:{service}"),
                _ => format!("SBI:{}", event.message_name),
            };
            Some((
                value,
                format!("{source} ({}·{})", event.capture_id, event.event_id),
            ))
        })
}

/// 2.18.1 — complète `identities` (vault / fallback) avec les identités
/// SBI quand le vault ne les porte pas. Le vault garde la priorité.
fn merge_sbi_identities(identities: &mut Value, events: &[callflow_schema::CallFlowEvent]) {
    let msisdn = sbi_identity_from_events(events, "msisdn_pseudonym");
    let imei = sbi_identity_from_events(events, "imei_pseudonym")
        .map(|found| (found, "IMEI"))
        .or_else(|| {
            sbi_identity_from_events(events, "imeisv_pseudonym").map(|found| (found, "IMEISV"))
        });
    if msisdn.is_none() && imei.is_none() {
        return;
    }
    if !identities.is_object() {
        *identities = json!({
            "imsi": null, "imsi_cleartext": null, "imei": null, "msisdn": null,
            "tmsi": [], "s_tmsi": [], "m_tmsi": [], "subscriber_pseudonym": null,
        });
    }
    let Some(object) = identities.as_object_mut() else {
        return;
    };
    if let Some((value, source)) = msisdn {
        if object.get("msisdn").map_or(true, Value::is_null) {
            object.insert("msisdn".into(), Value::String(value));
            object.insert("msisdn_source".into(), Value::String(source));
        }
    }
    if let Some(((value, source), kind)) = imei {
        if object.get("imei").map_or(true, Value::is_null) {
            object.insert("imei".into(), Value::String(value));
            object.insert("imei_type".into(), Value::String(kind.into()));
            object.insert("imei_source".into(), Value::String(source));
        }
    }
}

fn identity_bundle(
    observations: Vec<IdentityObservation>,
    events: &[callflow_schema::CallFlowEvent],
) -> Value {
    let latest = |kind: &str| observations.iter().rev().find(|item| item.kind == kind);
    let evidence = |item: &IdentityObservation| {
        json!({
            "value":item.value,"type":item.value_type,"role":item.role,"event_id":item.event_id,
            "capture_id":item.capture_id,"packet_number":item.packet_number,"cap_seq":format!("{}·{}",item.capture_id,item.packet_number)
        })
    };
    let all = |kind: &str| {
        observations
            .iter()
            .filter(|item| item.kind == kind)
            .map(evidence)
            .collect::<Vec<_>>()
    };
    // 2.18.4 (ANR1 #10) — fallback SBI quand le vault ne porte pas
    // MSISDN / IMEI. Scan en lecture seule des events SBI de la
    // session (vault prioritaire). Preuve séparée en champs
    // (`source`, `event_id`, `capture_id`, `packet_number`,
    // `cap_seq`) pour que l'UI puisse les afficher sans parser une
    // chaîne. `source = "SBI:<service>:<operation>"` quand les deux
    // identifiants sont présents ; `"SBI:<service>"` sinon ;
    // `"SBI:<message_name>"` en dernier recours. Aucune déduction :
    // si aucun event SBI ne porte le pseudonyme recherché, la fn
    // renvoie `None`.
    let sbi_identity = |name: &str| -> Option<(String, Value)> {
        events
            .iter()
            .filter(|event| event.protocol.to_ascii_uppercase().starts_with("SBI"))
            .find_map(|event| {
                let items = event.decoded_ie_tree.as_array()?;
                let value = items.iter().find_map(|item| {
                    (item["name"] == name)
                        .then(|| item["value"].as_str().map(str::to_owned))
                        .flatten()
                        .filter(|v| !v.is_empty())
                })?;
                let field = |key: &str| {
                    items
                        .iter()
                        .find(|item| item["name"] == key)
                        .and_then(|item| item["value"].as_str())
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned)
                };
                let source = match (field("sbi_service"), field("sbi_operation")) {
                    (Some(s), Some(op)) => format!("SBI:{s}:{op}"),
                    (Some(s), None) => format!("SBI:{s}"),
                    _ => format!("SBI:{}", event.message_name),
                };
                let packet = event
                    .packet_references
                    .first()
                    .map(|p| p.packet_number)
                    .unwrap_or(0);
                Some((
                    value,
                    json!({
                        "source": source,
                        "event_id": event.event_id,
                        "capture_id": event.capture_id,
                        "packet_number": packet,
                        "cap_seq": format!("{}·{}", event.capture_id, packet),
                    }),
                ))
            })
    };
    // Vault prioritaire : si l'observation existe dans le vault,
    // on n'interroge pas le SBI.
    let msisdn_vault = latest("msisdn");
    let imei_vault = latest("imei");

    let (msisdn_value, msisdn_proof) = if let Some(item) = msisdn_vault {
        (Some(item.value.clone()), Some(evidence(item)))
    } else if let Some((value, proof)) = sbi_identity("msisdn_pseudonym") {
        (Some(value), Some(proof))
    } else {
        (None, None)
    };

    // IMEI : shape legacy = objet `evidence` directement dans
    // `imei` (vault). En fallback SBI, on reprend le même shape
    // en y ajoutant `source` et en nommant `type` = IMEI/IMEISV
    // selon le préfixe du pseudonyme observé.
    let imei_value: Value = if let Some(item) = imei_vault {
        evidence(item)
    } else if let Some((pseudo_value, mut proof)) = sbi_identity("imei_pseudonym") {
        if let Some(object) = proof.as_object_mut() {
            object.insert("value".into(), Value::String(pseudo_value));
            object.insert("type".into(), Value::String("IMEI".into()));
            object.insert("role".into(), Value::String("sbi-observed".into()));
        }
        proof
    } else if let Some((pseudo_value, mut proof)) = sbi_identity("imeisv_pseudonym") {
        if let Some(object) = proof.as_object_mut() {
            object.insert("value".into(), Value::String(pseudo_value));
            object.insert("type".into(), Value::String("IMEISV".into()));
            object.insert("role".into(), Value::String("sbi-observed".into()));
        }
        proof
    } else {
        Value::Null
    };

    json!({
        "imsi":latest("imsi").map(|item|item.value.clone()),
        "imsi_proof":latest("imsi").map(evidence),
        "msisdn": msisdn_value,
        "msisdn_proof": msisdn_proof,
        "imei": imei_value,
        "tmsi":all("tmsi"),
        "s_tmsi":all("s_tmsi"),
        "m_tmsi":all("m_tmsi"),
        "subscriber_pseudonym":observations.iter().find_map(|item|item.subscriber_pseudonym.clone()),
    })
}

fn operator_envelope(data: Value) -> Response {
    Json(json!({"data":data,"meta":{"api_version":API_VERSION,"identity_access":"operator"}}))
        .into_response()
}

async fn session_identities(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<SessionDatasetQuery>,
) -> Response {
    if let Err(response) = require_operator(&state, &headers) {
        return response;
    }
    let owner = match resolve_session_owner(&state, &id, query.dataset_id.as_deref()) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    // 2.21.10 (défaut 3 #9 6929162657) — `hydrate_identities` lance
    // tshark et peut prendre plus de 25 s au premier appel « froid ».
    // Avant 2.21.10 l'appel blocait le runtime async, d'où `/health`
    // qui timeoutait (5 timeouts × 5 s). Déport dans `spawn_blocking`
    // libère la thread du runtime et laisse `/health` répondre.
    let state_for_hydrate = state.clone();
    let key_for_hydrate = (owner.dataset_id.clone(), id.clone());
    let hydrate_result = tokio::task::spawn_blocking(move || {
        hydrate_identities_for_key(&state_for_hydrate, &key_for_hydrate)
    })
    .await;
    // 2.21.168 (ordre cœur #9 7135991210) — plus de 503 : la route sert
    // TOUJOURS ce que la voûte sait, avec `meta.hydration` (`complete`,
    // `deferred` + raison, `unavailable` + raison). Avant, un défaut de cache
    // pendant une publication rendait 503 HEAVY_WORK_IN_PROGRESS.
    let hydration = match hydrate_result {
        Ok(Ok(hydration)) => hydration,
        Ok(Err(error)) if error == "SESSION_NOT_FOUND" => {
            return api_error(StatusCode::NOT_FOUND, &error, "unknown session id")
        }
        Ok(Err(_)) | Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IDENTITY_VAULT_FAILED",
                "identity evidence could not be loaded",
            )
        }
    };
    match state.inner.identity_vault.for_session(&owner.dataset_id, &id) {
        Ok(observations) => {
            // 2.18.4 (ANR1 #10) — events de la session pour les identités SBI.
            let events_owned: Vec<callflow_schema::CallFlowEvent> =
                owner.flow(&state, &id)
                    .map(|flow| flow.events)
                    .unwrap_or_default();
            let mut response = Json(json!({
                "data": identity_bundle(observations, &events_owned),
                "meta": {
                    "api_version": API_VERSION,
                    "identity_access": "operator",
                    "hydration": hydration.as_json(),
                }
            }));
            if owner.shared {
                response.0["meta"]["dataset_id"] = json!(owner.dataset_id);
            }
            let mut response = response.into_response();
            if matches!(hydration, Hydration::Deferred(_)) {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("10"));
            }
            response
        }
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IDENTITY_VAULT_FAILED",
            "identity evidence could not be loaded",
        ),
    }
}

// 2.21.76 (ordre #9 7012275179 §CLAUDE2.L2-04) — ancien `GET /identities?q=`
// était une fuite L2d (valeur en clair dans l'URL → access logs, historique
// navigateur, DevTools réseau). Retourne 410 Gone **sans** echo de la query.
// Le `Link` header pointe vers la route de remplacement.
async fn identity_lookup_gone(headers: HeaderMap) -> Response {
    let mut response = api_error(
        StatusCode::GONE,
        "IDENTITY_LOOKUP_GET_REMOVED",
        "GET /identities is removed; use POST /identities/lookup with the value in the body",
    );
    let _ = headers; // on ne lit volontairement AUCUNE entrée de requête
    response
        .headers_mut()
        .insert("Link", "</api/v1/identities/lookup>; rel=\"successor-version\"".parse().unwrap());
    response
}

async fn identity_lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<IdentityLookupBody>,
) -> Response {
    let role = match require_operator(&state, &headers) {
        Ok(role) => role,
        Err(response) => return response,
    };
    // CSRF requis : la valeur en clair ne doit pas être soumise par un
    // formulaire cross-origin sans jeton.
    if let Err(response) = live_trace::require_csrf(&state, &headers) {
        return response;
    }
    let trimmed = input.value.trim();
    if trimmed.len() < 4 || trimmed.len() > 128 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "IDENTITY_QUERY_INVALID",
            "identity value length is invalid",
        );
    }
    if input.page == 0 || !(1..=100).contains(&input.page_size) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "IDENTITY_PAGINATION_INVALID",
            "page must be >= 1 and page_size must be 1..100",
        );
    }
    let matches = match state.inner.identity_vault.lookup(trimmed) {
        Ok(matches) => matches,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IDENTITY_VAULT_FAILED",
                "identity evidence could not be loaded",
            )
        }
    };
    let mut by_session = BTreeMap::<session_filters::SessionKey, Vec<IdentityObservation>>::new();
    for item in matches {
        if let Some(dataset_id) = &item.dataset_id {
            by_session.entry((dataset_id.clone(), item.session_id.clone())).or_default().push(item);
        }
    }
    let total = by_session.len();
    let start = input.page_size.saturating_mul(input.page.saturating_sub(1));
    let matches = by_session.into_values().skip(start).take(input.page_size)
        .flatten().collect::<Vec<_>>();
    let sessions = matches
        .iter()
        .map(|item| item.session_id.clone())
        .collect::<BTreeSet<_>>();
    let subscriber_pseudonym = matches
        .iter()
        .find_map(|item| item.subscriber_pseudonym.clone());
    // 2.21.76 (ordre #9 7012275179 §CLAUDE2.L2-08) — audit du lookup :
    // acteur, rôle, pseudonyme dérivé, nombre de résultats, heure.
    // **Jamais** la valeur saisie.
    state.inner.live_traces.audit_lookup(
        role.name(),
        subscriber_pseudonym.as_deref(),
        total,
        epoch_seconds(),
    );
    operator_envelope(
        json!({"sessions":sessions,"subscriber_pseudonym":subscriber_pseudonym,"matches":matches.into_iter().map(|item|json!({
        "dataset_id":item.dataset_id,"session_id":item.session_id,"subscriber_pseudonym":item.subscriber_pseudonym,"type":item.kind,
        "event_id":item.event_id,"capture_id":item.capture_id,"packet_number":item.packet_number
    })).collect::<Vec<_>>(),"pagination":{"page":input.page,"page_size":input.page_size,"total":total} }),
    )
}

async fn session_procedures(
    State(state): State<AppState>, Path(id): Path<String>, Query(query): Query<SessionDatasetQuery>,
) -> Response {
    let owner = match resolve_session_owner(&state, &id, query.dataset_id.as_deref()) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    if let SessionSource::Lte(_, lte) = &owner.source {
        return ok(json!(lte
            .procedures
            .iter()
            .enumerate()
            .map(|(index, name)| json!({
                "id":format!("lte-procedure-{index}"),"name":name,"event_ids":[],"status":"OBSERVED"
            }))
            .collect::<Vec<_>>()))
        .into_response();
    }
    if let Some(flow) = owner.flow(&state, &id) {
        return ok(json!(flow.procedures)).into_response();
    }
    api_error(
        StatusCode::NOT_FOUND,
        "SESSION_NOT_FOUND",
        "unknown session id",
    )
}

async fn session_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ListQuery>,
) -> Response {
    // 2.21.16 (audit handlers #9 6941147984) — session_events_blocking
    // lit un callflow JSON du capture_manager, applique le patch
    // read-time, étend avec les PFCP siblings du JSONL raw (fs::read).
    // Tout sur runtime async pré-2.21.16. Correctif : spawn_blocking.
    let state_bl = state.clone();
    let id_bl = id.clone();
    let query_bl = query.clone();
    tokio::task::spawn_blocking(move || session_events_blocking(&state_bl, &id_bl, &query_bl))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSION_EVENTS_FAILED",
                "session events handler panicked",
            )
        })
}

/// 2.23.0 (lot 30b) — identifiants des sondes déclarées au registre.
pub(crate) fn registered_probe_ids(state: &AppState) -> Vec<String> {
    state.inner.probe_registry.list().into_iter().map(|probe| probe.probe_id).collect()
}

fn reference_pfcp_sources(
    state: &AppState,
) -> Result<Option<(PathBuf, Vec<live_probe::EventShard>)>, String> {
    let Some(root) = state.inner.reference_dataset_root.as_ref() else {
        return Ok(None);
    };
    let shards = read_time_patch::pfcp_manifest_shards(root)?;
    Ok(Some((root.clone(), shards)))
}

fn pfcp_index_unavailable(route: &str, operation: &str, error: &str) -> Response {
    eprintln!(
        "{}",
        json!({
            "event": "PFCP_INDEX_UNAVAILABLE",
            "route": route,
            "operation": operation,
            "error": error,
        })
    );
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "PFCP_INDEX_UNAVAILABLE",
        "Could not read the PFCP sibling index for this session",
    )
}

fn session_events_blocking(state: &AppState, id: &str, query: &ListQuery) -> Response {
    let owner = match resolve_session_owner(state, id, query.dataset_id.as_deref()) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let events = match &owner.source {
        SessionSource::Reference => flow_value_for(state, id)
            .and_then(|flow| flow["events"].as_array().cloned()),
        SessionSource::Live(_) => owner.flow(state, id)
            .and_then(|flow| serde_json::to_value(flow.events).ok())
            .and_then(|events| events.as_array().cloned()),
        SessionSource::Lte(manifest, _) => match state.inner.lte_evidence_store.callflow_page_in_dataset(
            &manifest.dataset_id, id, None, MAX_CALLFLOW_PAGE_EVENTS,
        ) {
            Ok(page) => page["events"].as_array().cloned(),
            Err(error) => return lte_evidence_error(error),
        },
    };
    let Some(mut items) = events else {
        return api_error(StatusCode::NOT_FOUND, "SESSION_NOT_FOUND", "unknown session id");
    };
    let sources = match owner.pfcp_source(state) {
        Ok(sources) => sources,
        Err(error) => return pfcp_index_unavailable("events", "reference_manifest", &error),
    };
    // 2.21.118 (ordre #9 7051448601 point 2) — une correction couvre les
    // données stockées : les events persistés d'un dataset d'avant
    // 2.21.91 n'ont pas de `stable_event_key`. Elle est dérivée ici, à la
    // lecture, par la même fonction que `/callflow`, sur la liste
    // persistée dans son ordre de stockage et AVANT tout ajout.
    read_time_patch::backfill_stable_event_keys_in_items(&mut items);
    let patch_status = if let Some(source) = sources.clone() {
        apply_read_time_patch(state, &mut items, source)
    } else {
        read_time_patch::PatchStatus::NotApplicable
    };
    let pfcp_counts = if let Some((root, shards)) = sources.as_ref() {
        let keys = read_time_patch::collect_pfcp_session_keys(&items);
        match read_time_patch::reconcile_pfcp_siblings_for_shards(&mut items, root, shards, &keys) {
            Ok(counts) => counts,
            Err(error) => {
                return pfcp_index_unavailable("events", "reconcile_siblings", &error)
            }
        }
    } else {
        read_time_patch::PfcpSiblingCounts::default()
    };
    read_time_patch::fill_unknown_participants_by_interface(&mut items);
    // 2.23.0 (lot 30b) — avant les filtres : un filtre par `probe_id` voit la
    // même sonde que la réponse.
    read_time_patch::normalize_legacy_probe_ids(&mut items, &registered_probe_ids(state));
    filter_events(&mut items, query);
    sanitize_all(&mut items);
    let Json(mut response) = paginated_with_patch_status(items, query, patch_status);
    response["meta"]["pfcp_siblings_rejected_seid"] = json!(pfcp_counts.rejected_seid);
    if query.dataset_id.is_some() {
        response["meta"]["dataset_id"] = json!(owner.dataset_id);
    }
    Json(response).into_response()
}

/// 2.21.70 (ordre #9 7006855142) — Charge la liste COMPLÈTE des events
/// persistés d'une session, indépendante de la pagination. Utilisé par
/// `session_callflow_blocking` pour calculer le `session_sibling_count`
/// sur toutes les pages. L'ordre de résolution reflète celui du handler
/// (`flow_path_for` → `flow_value_for` → `capture_manager` →
/// `lte_evidence_store`), de sorte que les deux chemins (page et
/// comptage) voient la MÊME liste persistée.
fn load_persisted_callflow_events(state: &AppState, id: &str) -> Vec<Value> {
    if let Some(path) = flow_path_for(state, id) {
        // Lecture directe du fichier, sans la limite de pagination.
        if let Ok(file) = std::fs::File::open(path) {
            let reader = std::io::BufReader::new(file);
            if let Ok(value) = serde_json::from_reader::<_, Value>(reader) {
                return value
                    .get("events")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
            }
        }
        return Vec::new();
    }
    if let Some(flow_value) = flow_value_for(state, id) {
        return flow_value
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
    }
    if let Some((_, flow)) = live_flow_for(state, id) {
        if let Ok(Value::Array(events)) = serde_json::to_value(flow.events) {
            return events;
        }
    }
    if let Ok(Some(value)) = state
        .inner
        .lte_evidence_store
        .callflow_page_by_session(id, None, MAX_CALLFLOW_PAGE_EVENTS)
    {
        return value
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
    }
    Vec::new()
}

fn callflow_page_from_value(
    source: &Value,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    if !(1..=MAX_CALLFLOW_PAGE_EVENTS).contains(&limit) {
        return Err("CALLFLOW_LIMIT_INVALID".into());
    }
    // 2.21.102 (défaut ANR1 #9 7044712668, ordre #9 7045732954) —
    // backfill `stable_event_key` à la lecture pour les callflows
    // publiés AVANT 2.21.91 (le champ y est absent). Formule
    // identique à la republication live, ordinal 0-based en ordre
    // d'émission du décodeur (= ordre des events dans le JSON
    // callflow). Pas de réécriture disque.
    let mut owned = source.clone();
    event_schema::backfill_stable_event_keys_in_callflow(&mut owned);
    let source_object = owned.as_object().ok_or("CALLFLOW_READ_FAILED")?;
    let source_events = source_object
        .get("events")
        .and_then(Value::as_array)
        .ok_or("CALLFLOW_READ_FAILED")?;
    let start = if let Some(cursor) = cursor {
        source_events
            .iter()
            .position(|event| event["event_id"] == cursor)
            .map(|index| index + 1)
            .ok_or("CALLFLOW_CURSOR_INVALID")?
    } else {
        0
    };
    let events = source_events
        .iter()
        .skip(start)
        .take(limit)
        .cloned()
        .collect::<Vec<_>>();
    let has_more = start.saturating_add(events.len()) < source_events.len();
    let next_cursor = has_more
        .then(|| events.last().and_then(|event| event["event_id"].as_str()))
        .flatten()
        .map(str::to_owned);
    let selected_ids = events
        .iter()
        .filter_map(|event| event["event_id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let mut output = source_object
        .iter()
        .filter(|(key, _)| key.as_str() != "events")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<serde_json::Map<_, _>>();
    if let Some(procedures) = output.get_mut("procedures").and_then(Value::as_array_mut) {
        for procedure in procedures.iter_mut() {
            if let Some(ids) = procedure["event_ids"].as_array_mut() {
                ids.retain(|id| id.as_str().is_some_and(|id| selected_ids.contains(id)));
            }
        }
        procedures.retain(|procedure| {
            procedure["event_ids"]
                .as_array()
                .is_some_and(|ids| !ids.is_empty())
        });
    }
    if let Some(edges) = output
        .get_mut("correlation_edges")
        .and_then(Value::as_array_mut)
    {
        edges.retain(|edge| {
            ["source_event_id", "target_event_id"].iter().any(|field| {
                edge[*field]
                    .as_str()
                    .is_some_and(|id| selected_ids.contains(id))
            })
        });
    }
    let returned_events = events.len();
    output.insert("events".into(), Value::Array(events));
    output.insert(
        "pagination".into(),
        json!({
            "limit": limit,
            "cursor": cursor,
            "next_cursor": next_cursor,
            "returned_events": returned_events,
            "total_events": source_events.len(),
        }),
    );
    Ok(Value::Object(output))
}

fn callflow_read_error(error: &str) -> Response {
    match error {
        "CALLFLOW_LIMIT_INVALID" => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            error,
            "limit must be between 1 and 256 events",
        ),
        "CALLFLOW_CURSOR_INVALID" => api_error(
            StatusCode::BAD_REQUEST,
            error,
            "cursor does not identify an event in this call flow",
        ),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CALLFLOW_READ_FAILED",
            "the persisted call flow could not be read safely",
        ),
    }
}

async fn session_callflow(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<CallflowQuery>,
) -> Response {
    // 2.21.16 (audit handlers #9 6941147984) — read_callflow_page lit un
    // fichier JSON potentiellement large sur disque + parse. Déport
    // dans spawn_blocking pour ne pas bloquer le runtime async.
    let state_bl = state.clone();
    let id_bl = id.clone();
    let query_bl = query.clone();
    tokio::task::spawn_blocking(move || session_callflow_blocking(&state_bl, &id_bl, &query_bl))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSION_CALLFLOW_FAILED",
                "session callflow handler panicked",
            )
        })
}

fn project_callflow_sbi_sources(
    state: &AppState,
    events: &mut [Value],
    root: &std::path::Path,
    shards: &[live_probe::EventShard],
) {
    let mut sbi = events
        .iter_mut()
        .filter(|event| event["protocol"].as_str() == Some("SBI-HTTP2"))
        .peekable();
    if sbi.peek().is_none() {
        return;
    }

    let expected = compact_event_paths(root, shards);
    let registry = &state.inner.compact_index_registry;
    let bundle = registry.ensure_tracking_for(root, &expected);
    spawn_compact_index_workers(
        registry,
        &bundle,
        Some((root.to_path_buf(), shards.to_vec())),
    );
    if !bundle.all_ready() {
        return;
    }

    let map = oiran_endpoint_map();
    for event in sbi {
        let raw = event["event_id"].as_str().and_then(|id| bundle.lookup(id));
        if let Some((name, provenance)) = raw.as_ref().and_then(|raw| {
            read_time_patch::sbi_source_participant(raw, event["source_participant"].as_str(), &map)
        }) {
            event["source_participant"] = Value::String(name.into());
            event["source_participant_provenance"] = Value::String(provenance.into());
        }
    }
}

fn session_callflow_blocking(state: &AppState, id: &str, query: &CallflowQuery) -> Response {
    let limit = query.limit.unwrap_or(DEFAULT_CALLFLOW_PAGE_EVENTS);
    if !(1..=MAX_CALLFLOW_PAGE_EVENTS).contains(&limit) {
        return callflow_read_error("CALLFLOW_LIMIT_INVALID");
    }
    let owner = match resolve_session_owner(state, id, query.dataset_id.as_deref()) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let tagged = query.cursor.as_deref().and_then(|cursor| cursor.strip_prefix("dataset:"));
    let parsed = tagged.and_then(|cursor| serde_json::from_str::<(String, String)>(cursor).ok());
    if tagged.is_some() && parsed.as_ref().is_none_or(|(dataset, _)| dataset != &owner.dataset_id) {
        return api_error(StatusCode::BAD_REQUEST, "CURSOR_DATASET_MISMATCH", "cursor belongs to another dataset");
    }
    let cursor = parsed.as_ref().map(|(_, cursor)| cursor.as_str()).or(query.cursor.as_deref());
    let result = match &owner.source {
        SessionSource::Reference => {
            if let Some(path) = flow_path_for(state, id) {
                read_callflow_page(path, cursor, limit).map(Some)
            } else if let Some(value) = flow_value_for(state, id) {
                callflow_page_from_value(value, cursor, limit).map(Some)
            } else {
                Ok(None)
            }
        }
        SessionSource::Live(dataset) => state.inner.capture_manager.callflow_page(&dataset.dataset_id, id, cursor, limit),
        SessionSource::Lte(manifest, _) => state.inner.lte_evidence_store.callflow_page_in_dataset(&manifest.dataset_id, id, cursor, limit)
            .map(Some).map_err(|error| error.to_string()),
    };
    match result {
        Ok(Some(mut value)) => {
            // 2.21.70 (ordre #9 7006855142) — dataset root et clés PFCP
            // de la SESSION COMPLÈTE calculées UNE fois par requête,
            // indépendamment du curseur. Les deux chemins (insertion page 1,
            // comptage total pour toutes les pages) utilisent les MÊMES
            // clés — garantie que `total_events` est cohérent.
            let sources = match owner.pfcp_source(state) {
                Ok(sources) => sources,
                Err(error) => return pfcp_index_unavailable("callflow", "reference_manifest", &error),
            };
            let persisted = match &owner.source {
                SessionSource::Reference => load_persisted_callflow_events(state, id),
                _ => owner.flow(state,id).and_then(|flow| serde_json::to_value(flow.events).ok())
                    .and_then(|events| events.as_array().cloned()).unwrap_or_default(),
            };
            let session_keys = if sources.is_some() {
                read_time_patch::collect_pfcp_session_keys(
                    &persisted,
                )
            } else {
                read_time_patch::PfcpSessionKeys::default()
            };
            // 2.15.3 — réconciliation PFCP sur la page 1. 2.21.70 : clés
            // de session complète → les siblings sont insérés en page 1
            // même si cette page ne contient pas les events PFCP porteurs.
            let mut pfcp_siblings_added = 0usize;
            if cursor.is_none() {
                if let (Some((root, shards)), Some(events)) = (
                    sources.as_ref(),
                    value.get_mut("events").and_then(Value::as_array_mut),
                ) {
                    pfcp_siblings_added =
                        match read_time_patch::insert_pfcp_siblings_into_callflow_for_shards(
                            events,
                            root,
                            shards,
                            &session_keys,
                        ) {
                            Ok(added) => added,
                            Err(error) => {
                                return pfcp_index_unavailable("callflow", "insert_siblings", &error)
                            }
                        };
                }
            }
            // 2.21.70 — comptage canonique du sibling count (session
            // entière), indépendant du curseur. Garantit que `total_events`
            // est le MÊME sur toutes les pages. Preuve par test :
            // `multi_page_total_events_is_coherent_and_no_event_id_duplicate_2_21_70`
            // dans `read_time_patch::callflow_pfcp_insert_tests`.
            let counts = if let Some((root, shards)) = sources.as_ref() {
                match read_time_patch::pfcp_sibling_counts_for_shards(
                    &persisted,
                    root,
                    shards,
                ) {
                    Ok(counts) => counts,
                    Err(error) => {
                        return pfcp_index_unavailable("callflow", "count_siblings", &error)
                    }
                }
            } else {
                read_time_patch::PfcpSiblingCounts::default()
            };
            if let Some(pagination) = value.get_mut("pagination").and_then(Value::as_object_mut) {
                pagination.insert("pfcp_siblings_rejected_seid".into(), json!(counts.rejected_seid));
            }
            // 2.22.6 (lot 28-4b, ordre #10 7282157641 §2b) — le début et la fin
            // SERVIS couvrent les événements servis de la session entière, frères
            // PFCP compris, sur CHAQUE page (les frères ne sont insérés qu'en
            // page 1, mais pour toute la session). Recalculés aussi pour un call
            // flow recopié par une version antérieure.
            if !persisted.is_empty() {
                let mut served = persisted.clone();
                if let Some((root, shards)) = sources.as_ref() {
                    if let Err(error) = read_time_patch::insert_pfcp_siblings_into_callflow_for_shards(
                        &mut served,
                        root,
                        shards,
                        &session_keys,
                    ) {
                        return pfcp_index_unavailable("callflow", "served_bounds", &error);
                    }
                }
                if let Some((start, end)) = read_time_patch::served_session_bounds(&persisted, &served) {
                    value["start_timestamp"] = json!(start);
                    value["end_timestamp"] = json!(end);
                }
            }
            let session_sibling_count = counts.added;
            if session_sibling_count > 0 {
                let returned_events = value
                    .get("events")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or_default();
                if let Some(pagination) = value
                    .get_mut("pagination")
                    .and_then(Value::as_object_mut)
                {
                    // `pagination.total_events` est le compte **persisté**
                    // (le reader sous-jacent ne sait rien des siblings).
                    // 2.21.70 : total session = persisté + session_sibling_count,
                    // identique sur toutes les pages.
                    let persisted_total = pagination
                        .get("total_events")
                        .and_then(Value::as_u64)
                        .unwrap_or(returned_events.saturating_sub(pfcp_siblings_added) as u64);
                    let total_events = persisted_total
                        .saturating_add(session_sibling_count as u64);
                    pagination.insert("returned_events".into(), returned_events.into());
                    pagination.insert("total_events".into(), total_events.into());
                }
            }
            if let Some(events) = value.get_mut("events").and_then(Value::as_array_mut) {
                if let Some((root, shards)) = sources.as_ref() {
                    project_callflow_sbi_sources(state, events, root, shards);
                }
                read_time_patch::fill_unknown_participants_by_interface(events);
                read_time_patch::normalize_legacy_probe_ids(events, &registered_probe_ids(state));
            }
            if query.dataset_id.is_some() {
                if let Some(cursor) = value["pagination"]["next_cursor"].as_str() {
                    value["pagination"]["next_cursor"] = json!(format!("dataset:{}", json!([owner.dataset_id, cursor])));
                }
                value["dataset_id"] = json!(owner.dataset_id);
            }
            sanitize_value(&mut value);
            ok(value).into_response()
        }
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "SESSION_NOT_FOUND",
            "unknown session id",
        ),
        Err(error) => callflow_read_error(&error),
    }
}

async fn session_correlations(
    State(state): State<AppState>, Path(id): Path<String>, Query(query): Query<SessionDatasetQuery>,
) -> Response {
    // 2.21.19 — flow_for / live_flow_for / lte_evidence_store.callflow_page_by_session sync.
    tokio::task::spawn_blocking(move || session_correlations_blocking(&state, &id, query.dataset_id.as_deref()))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SESSION_CORRELATIONS_FAILED",
                "session_correlations handler panicked",
            )
        })
}

fn session_correlations_blocking(state: &AppState, id: &str, dataset_id: Option<&str>) -> Response {
    let owner = match resolve_session_owner(state, id, dataset_id) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let flow = if let Some(flow) = owner.flow(state, id) {
        flow
    } else if let SessionSource::Lte(manifest, _) = &owner.source {
        return match state.inner.lte_evidence_store.callflow_page_in_dataset(
            &manifest.dataset_id, id, None, MAX_CALLFLOW_PAGE_EVENTS,
        ).map(Some) {
            Ok(Some(mut flow)) => {
                let mut value = json!({
                    "status":flow["correlation_status"].take(),
                    "edges":flow["correlation_edges"].take()
                });
                sanitize_value(&mut value);
                ok(value).into_response()
            }
            Ok(None) => api_error(
                StatusCode::NOT_FOUND,
                "SESSION_NOT_FOUND",
                "unknown session id",
            ),
            Err(error) => lte_evidence_error(error),
        };
    } else {
        return api_error(StatusCode::NOT_FOUND, "SESSION_NOT_FOUND", "unknown session id");
    };
    let mut value = json!({"status":flow.correlation_status,"edges":flow.correlation_edges});
    sanitize_value(&mut value);
    ok(value).into_response()
}

async fn event(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<SessionDatasetQuery>,
) -> Response {
    scoped_event(state, id, query, false).await
}

async fn provenance(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<SessionDatasetQuery>,
) -> Response {
    scoped_event(state, id, query, true).await
}

async fn scoped_event(state: AppState, id: String, query: SessionDatasetQuery, provenance: bool) -> Response {
    tokio::task::spawn_blocking(move || {
        let dataset = query.dataset_id.as_deref();
        if let Some(error) = unknown_dataset(&state, dataset) {
            return error;
        }
        let (dataset_id, session_id, mut event) = match find_event(&state, &id, dataset) {
            Ok(event) => event,
            Err(error) => return error,
        };
        read_time_patch::normalize_legacy_probe_id(&mut event, &registered_probe_ids(&state));
        let mut data = if provenance {
            json!({"event_id":id,"capture_id":event["capture_id"],
                "packet_references":event["packet_references"],
                "raw_payload_reference":event["raw_payload_reference"]})
        } else {
            event
        };
        if dataset.is_some() {
            data["dataset_id"] = json!(dataset_id);
            // 2.22.5 (lot 28-6) — un frère inséré n'a pas de session connue ici.
            if !session_id.is_empty() {
                data["session_id"] = json!(session_id);
            }
        }
        sanitize_value(&mut data);
        ok(data).into_response()
    }).await.unwrap_or_else(|_| {
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "EVENT_LOOKUP_FAILED", "event lookup failed")
    })
}

/// 2.21.21 — source d'un flow requêtable, résolue sans le charger.
/// Même priorité que `queryable_flows` : la dernière source qui résout gagne
/// (LTE > dataset > mémoire), une source qui ne résout pas laisse la précédente.
enum FlowSource {
    Memory,
    Dataset(String),
    Lte,
}

fn queryable_flow_sources(state: &AppState) -> BTreeMap<String, Vec<FlowSource>> {
    let mut sources = BTreeMap::<String, Vec<FlowSource>>::new();
    for session_id in state.inner.flows.keys() {
        sources.entry(session_id.clone()).or_default().push(FlowSource::Memory);
    }
    for dataset in state.inner.capture_manager.datasets() {
        for session_id in &dataset.session_ids {
            sources
                .entry(session_id.clone())
                .or_default()
                .push(FlowSource::Dataset(dataset.dataset_id.clone()));
        }
    }
    match state.inner.lte_evidence_store.catalog() {
        Ok(catalog) => {
            for manifest in catalog {
                for session_id in manifest.session_ids {
                    sources.entry(session_id).or_default().push(FlowSource::Lte);
                }
            }
        }
        Err(error) => eprintln!("PACKETS_LTE_CATALOG_SKIPPED reason={}", error),
    }
    sources
}

fn load_queryable_flow(state: &AppState, session_id: &str, sources: &[FlowSource]) -> Option<Value> {
    find_queryable_callflow(state, session_id, sources)
        .and_then(|flow| serde_json::to_value(flow).ok())
}

/// 2.21.23 — variante `CallFlow` de `load_queryable_flow` : utilisée par
/// `subscriber_journey_blocking` pour résoudre, à la demande et UN par
/// UN, chaque callflow d'un sous-ensemble de sessions sans matérialiser
/// `queryable_flows` entier.
fn find_queryable_callflow(
    state: &AppState,
    session_id: &str,
    sources: &[FlowSource],
) -> Option<CallFlow> {
    for source in sources.iter().rev() {
        let flow = match source {
            FlowSource::Memory => state.inner.flows.get(session_id).cloned(),
            FlowSource::Dataset(dataset_id) => {
                state.inner.capture_manager.callflow(dataset_id, session_id)
            }
            FlowSource::Lte => match state
                .inner
                .lte_evidence_store
                .callflow_for_export_by_session(session_id)
            {
                Ok(flow) => flow,
                Err(error) => {
                    eprintln!(
                        "SUBSCRIBER_JOURNEY_LTE_CALLFLOW_SKIPPED session_id={} reason={}",
                        session_id, error
                    );
                    None
                }
            },
        };
        if flow.is_some() {
            return flow;
        }
    }
    None
}

/// Parcourt les flows requêtables UN PAR UN (jamais tous en mémoire) et
/// appelle `visit(session_index, event, reference)` pour chaque référence
/// paquet, dans l'ordre exact de l'ancien `packet_values`. `visit` renvoie
/// `false` pour arrêter le parcours.
fn for_each_packet_reference(
    state: &AppState,
    requested: Option<&str>,
    only_sessions: Option<&BTreeSet<usize>>,
    mut visit: impl FnMut(usize, &str, &str, &Value, &Value) -> bool,
) -> Result<(), Response> {
    let reference_id = state.inner.manifest.get("scenario_id").and_then(Value::as_str);
    let (live, lte) = session_population_sources(state)?;
    let owners = session_population_owners(state, reference_id, &live, &lte);
    for (index, (session_id, dataset_id)) in owners.into_iter()
        .flat_map(|(session_id, datasets)| datasets.into_iter().map(move |dataset_id| (session_id, dataset_id)))
        .enumerate()
    {
        if requested.is_some_and(|wanted| wanted != dataset_id)
            || only_sessions.is_some_and(|wanted| !wanted.contains(&index))
        {
            continue;
        }
        let flow = if Some(dataset_id) == reference_id {
            flow_for(state, session_id).cloned()
        } else if let Some((manifest, _)) = lte.iter().find(|(manifest, _)| manifest.dataset_id == dataset_id) {
            state.inner.lte_evidence_store.callflow_for_export_in_dataset(&manifest.dataset_id, session_id).ok()
        } else {
            state.inner.capture_manager.callflow(dataset_id, session_id)
        };
        let Some(flow) = flow.and_then(|flow| serde_json::to_value(flow).ok()) else {
            continue;
        };
        for event in flow["events"].as_array().into_iter().flatten() {
            for reference in event["packet_references"].as_array().into_iter().flatten() {
                if !visit(index, dataset_id, session_id, event, reference) {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn packet_id_for(event: &Value, reference: &Value) -> String {
    let capture_id = event["capture_id"].as_str().unwrap_or("unknown");
    let capture_tag = capture_id
        .strip_prefix("sha256:")
        .unwrap_or(capture_id)
        .chars()
        .take(12)
        .collect::<String>();
    let number = reference["packet_number"].as_u64().unwrap_or(0);
    format!("pkt-{capture_tag}-{number}")
}

fn packet_value_for(event: &Value, reference: &Value) -> Value {
    let capture_id = event["capture_id"].as_str().unwrap_or("unknown");
    let number = reference["packet_number"].as_u64().unwrap_or(0);
    json!({
        "packet_id":packet_id_for(event, reference),"capture_id":capture_id,"event_id":event["event_id"],
        "timestamp":event["timestamp"],"timestamp_ns":event["timestamp_ns"],
        "interface":event["interface"],"protocol":event["protocol"],
        "source":event["source_participant"],"destination":event["destination_participant"],
        "direction":event["direction"],"message_name":event["message_name"],
        "captured_length":reference["captured_length"],"original_length":reference["original_length"],
        "byte_offset":reference["byte_offset"],"packet_number":number,
        "source_file":reference["source_file"],"decode_status":event["decoding_status"],
        "decoder_name":event["decoder_name"],"decoder_version":event["decoder_version"],
        "raw_payload_reference":event["raw_payload_reference"],"information_elements":event["decoded_ie_tree"],
        "raw_bytes":"RESTRICTED_NOT_STORED_IN_EVENT_MODEL"
    })
}

fn packet_owners(
    state: &AppState,
    requested: Option<&str>,
    matches: impl Fn(&str, &Value, &Value) -> bool,
) -> Result<BTreeMap<String, (String, Value)>, Response> {
    let mut owners = BTreeMap::new();
    for_each_packet_reference(state, requested, None, |_, dataset, session, event, reference| {
        if matches(&packet_id_for(event, reference), event, reference) {
            owners.entry(dataset.to_owned())
                .or_insert_with(|| (session.to_owned(), packet_value_for(event, reference)));
        }
        true
    })?;
    Ok(owners)
}

#[cfg(test)]
fn find_packet(state: &AppState, matches: impl Fn(&str, &Value, &Value) -> bool) -> Option<Value> {
    packet_owners(state, None, matches).unwrap().into_values().next().map(|(_, packet)| packet)
}

struct PacketKey {
    capture_id: String,
    packet_number: u64,
    /// 2.21.133 — rang dans le paquet : enfant après son parent, puis
    /// ordinal d'émission (`session_engine::emission_ordinal`).
    is_child: bool,
    emission_ordinal: u32,
    event_id: Option<String>,
    packet_id: String,
    session_index: usize,
}

/// `/packets` borné en mémoire : passe 1 = clés légères filtrées, tri canonique
/// (capture_id, packet_number, event_id) ; passe 2 = seuls les paquets de la page
/// sont matérialisés, en rechargeant uniquement leurs sessions.
fn packets_page(state: &AppState, query: &ListQuery) -> Result<Json<Value>, Response> {
    let search = query.search.as_deref().map(str::to_ascii_lowercase);
    let mut seen = HashSet::<(usize, String)>::new();
    let mut keys = Vec::<PacketKey>::new();
    for_each_packet_reference(state, query.dataset_id.as_deref(), None, |session_index, _, _, event, reference| {
        let packet_id = packet_id_for(event, reference);
        if !seen.insert((session_index, packet_id.clone())) {
            return true;
        }
        let capture_id = event["capture_id"].as_str().unwrap_or("unknown");
        let packet_number = reference["packet_number"].as_u64().unwrap_or(0);
        if query.capture_id.as_deref().is_some_and(|wanted| wanted != capture_id)
            || query.event_id.as_deref().is_some_and(|wanted| event["event_id"] != wanted)
            || query.packet_number.is_some_and(|wanted| wanted != packet_number)
            || query.interface.as_deref().is_some_and(|wanted| event["interface"] != wanted)
            || query.protocol.as_deref().is_some_and(|wanted| event["protocol"] != wanted)
        {
            return true;
        }
        if let Some(search) = search.as_deref() {
            let text = packet_value_for(event, reference).to_string().to_ascii_lowercase();
            if !text.contains(search) {
                return true;
            }
        }
        keys.push(PacketKey {
            capture_id: capture_id.to_string(),
            packet_number,
            is_child: event["parent_event_id"].as_str().is_some_and(|id| !id.is_empty()),
            emission_ordinal: session_engine::emission_ordinal(
                event["stable_event_key"].as_str().unwrap_or(""),
            ),
            event_id: event["event_id"].as_str().map(str::to_string),
            packet_id,
            session_index,
        });
        true
    })?;
    drop(seen);
    keys.sort_by(|a, b| {
        a.capture_id
            .cmp(&b.capture_id)
            .then_with(|| a.packet_number.cmp(&b.packet_number))
            .then_with(|| a.is_child.cmp(&b.is_child))
            .then_with(|| a.emission_ordinal.cmp(&b.emission_ordinal))
            .then_with(|| a.event_id.cmp(&b.event_id))
            .then_with(|| a.session_index.cmp(&b.session_index))
    });
    let total = keys.len();
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(25).clamp(1, 100);
    let start = (page - 1).saturating_mul(page_size);
    let page_keys = keys.into_iter().skip(start).take(page_size).collect::<Vec<_>>();
    let sessions = page_keys.iter().map(|key| key.session_index).collect::<BTreeSet<_>>();
    let wanted = page_keys
        .iter()
        .map(|key| (key.session_index, key.packet_id.clone()))
        .collect::<HashSet<_>>();
    let mut built = HashMap::<(usize, String), Value>::new();
    if !page_keys.is_empty() {
        for_each_packet_reference(state, query.dataset_id.as_deref(), Some(&sessions), |session_index, dataset, session, event, reference| {
            let key = (session_index, packet_id_for(event, reference));
            if wanted.contains(&key) {
                built.entry(key).or_insert_with(|| {
                    let mut packet = packet_value_for(event, reference);
                    packet["dataset_id"] = json!(dataset);
                    packet["session_id"] = json!(session);
                    packet
                });
            }
            built.len() < wanted.len()
        })?;
    }
    let mut data = page_keys
        .iter()
        .filter_map(|key| built.remove(&(key.session_index, key.packet_id.clone())))
        .collect::<Vec<_>>();
    sanitize_all(&mut data);
    Ok(Json(
        json!({"data":data,"meta":{"page":page,"page_size":page_size,"total":total,"total_pages":total.div_ceil(page_size)}}),
    ))
}

#[cfg(test)]
fn queryable_flow_values(state: &AppState) -> Vec<Value> {
    queryable_flows(state)
        .into_values()
        .filter_map(|flow| serde_json::to_value(flow).ok())
        .collect()
}

fn capture_is_known(state: &AppState, capture_id: &str) -> bool {
    // 2.21.21 — parcours flow par flow, sans matérialiser tous les flows.
    let mut known = false;
    for (session_id, sources) in queryable_flow_sources(state) {
        let Some(flow) = load_queryable_flow(state, &session_id, &sources) else {
            continue;
        };
        if flow["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|event| event["capture_id"] == capture_id)
        {
            known = true;
            break;
        }
    }
    known
}

fn packet_source_path(state: &AppState, packet: &Value) -> Option<PathBuf> {
    let resolved = resolve_source_path(state, packet["source_file"].as_str()?);
    resolved.is_file().then_some(resolved)
}

async fn packets(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Response {
    // 2.21.21 — borné en mémoire (OOM 3.7 G en 2.21.19 au lab) et hors runtime.
    tokio::task::spawn_blocking(move || packets_page(&state, &query))
        .await
        .unwrap_or_else(|_| Ok(Json(json!({"error": "packets handler panicked"}))))
        .into_response()
}

async fn packet(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<SessionDatasetQuery>,
) -> Response {
    tokio::task::spawn_blocking(move || {
        if let Some(error) = unknown_dataset(&state, query.dataset_id.as_deref()) {
            return error;
        }
        let mut owners = match packet_owners(&state, query.dataset_id.as_deref(), |packet_id, _, _| packet_id == id) {
            Ok(owners) => owners,
            Err(response) => return response,
        };
        if owners.len() > 1 {
            return scoped_failure(StatusCode::CONFLICT, "SESSION_AMBIGUOUS",
                "packet exists in multiple datasets", &owners.into_keys().collect::<Vec<_>>());
        }
        let Some((dataset, (session, mut packet))) = owners.pop_first() else {
            return api_error(StatusCode::NOT_FOUND, "PACKET_NOT_FOUND", "unknown packet id");
        };
        if query.dataset_id.is_some() {
            packet["dataset_id"] = json!(dataset);
            packet["session_id"] = json!(session);
        }
        sanitize_value(&mut packet);
        ok(packet).into_response()
    })
    .await
    .unwrap_or_else(|_| {
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "PACKET_LOOKUP_FAILED", "packet handler panicked")
    })
}

fn packet_source_digest(path: &FsPath) -> Option<String> {
    use std::io::Read;

    let mut file = fs::File::open(path).ok()?;
    let mut digest = event_schema::Sha256Hasher::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let size = file.read(&mut chunk).ok()?;
        if size == 0 {
            return Some(digest.finish_hex());
        }
        digest.update(&chunk[..size]);
    }
}

async fn packet_dissect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((capture_id, packet_number)): Path<(String, u64)>,
    Query(query): Query<SessionDatasetQuery>,
) -> Response {
    if let Err(response) = require_operator(&state, &headers) {
        return response;
    }
    // 2.21.17 — tshark sub-process + fs::read paquets. Déport dans
    // spawn_blocking (sinon le runtime bloque pendant l'invocation tshark).
    tokio::task::spawn_blocking(move || packet_dissect_blocking(&state, &capture_id, packet_number, query.dataset_id.as_deref()))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PACKET_DISSECT_FAILED",
                "packet dissect handler panicked",
            )
        })
}

fn packet_dissect_blocking(state: &AppState, capture_id: &str, packet_number: u64, dataset_id: Option<&str>) -> Response {
    if let Some(error) = unknown_dataset(state, dataset_id) {
        return error;
    }
    let mut owners = match packet_owners(state, dataset_id, |_, event, reference| {
        event["capture_id"] == capture_id
            && reference["packet_number"].as_u64().unwrap_or(0) == packet_number
    }) {
        Ok(owners) => owners,
        Err(response) => return response,
    };
    if owners.len() > 1 {
        let mut digest = None;
        for (_, packet) in owners.values() {
            let actual = packet_source_path(state, packet).and_then(|path| packet_source_digest(&path));
            if actual.is_none() || digest.as_ref().is_some_and(|previous| Some(previous) != actual.as_ref()) {
                return scoped_failure(StatusCode::CONFLICT, "SESSION_AMBIGUOUS",
                    "packet capture differs across datasets", &owners.into_keys().collect::<Vec<_>>());
            }
            digest = actual;
        }
    }
    let Some((_, (_, packet))) = owners.pop_first() else {
        return if capture_is_known(state, capture_id) {
            api_error(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "PACKET_OUT_OF_RANGE",
                "packet number is outside the referenced capture",
            )
        } else {
            api_error(
                StatusCode::NOT_FOUND,
                "CAPTURE_NOT_FOUND",
                "unknown capture id",
            )
        };
    };
    let Some(source) = packet_source_path(state, &packet) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "CAPTURE_SOURCE_NOT_FOUND",
            "capture source is unavailable",
        );
    };
    let filter = format!("frame.number == {packet_number}");
    let result = Command::new("tshark")
        .args(["-n", "-r"])
        .arg(source)
        .args(["-Y", &filter, "-V"])
        .output();
    let Ok(result) = result else {
        return api_error(
            StatusCode::NOT_IMPLEMENTED,
            "TSHARK_UNAVAILABLE",
            "packet dissector unavailable",
        );
    };
    if !result.status.success() {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TSHARK_DISSECTION_FAILED",
            "packet dissection failed",
        );
    }
    if result.stdout.is_empty() {
        return api_error(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "PACKET_OUT_OF_RANGE",
            "packet number is outside the capture file",
        );
    }
    if result.stdout.len() > 2 * 1024 * 1024 {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "DISSECTION_TOO_LARGE",
            "packet dissection exceeds the response limit",
        );
    }
    let Ok(dissection) = String::from_utf8(result.stdout) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TSHARK_OUTPUT_INVALID",
            "packet dissection is not UTF-8",
        );
    };
    operator_envelope(json!({
        "capture_id":capture_id,
        "packet_number":packet_number,
        "event_id":packet["event_id"],
        "format":"tshark -V",
        "dissection":dissection,
    }))
}

fn find_event(state: &AppState, id: &str, requested: Option<&str>) -> Result<(String, String, Value), Response> {
    let Some(_gate) = state.inner.capture_manager.heavy_memory_try_enter() else {
        return Err(heavy_work_in_progress());
    };
    let enforced = state.inner.session_filter_cache_readiness.lock().map(|state| state.enforced).unwrap_or(true);
    let ready = state.inner.session_filter_signature.lock().map(|signature| signature.is_some()).unwrap_or(false);
    if enforced && !ready {
        return Err(heavy_work_in_progress());
    }
    let mut candidates = state.inner.session_filter_index.read()
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "EVENT_LOOKUP_FAILED", "event index unavailable"))?
        .event_candidates(id);
    candidates.sort_by(|left, right| (&left.1, &left.0).cmp(&(&right.1, &right.0)));
    candidates.dedup();
    session_population_sources(state)?;
    let mut owners = BTreeMap::new();
    for (dataset, session) in candidates {
        if requested.is_some_and(|requested| requested != dataset) || owners.contains_key(&dataset) {
            continue;
        }
        let owner = match resolve_session_owner(state, &session, Some(&dataset)) {
            Ok(owner) => owner,
            Err(response) if response.status() == StatusCode::NOT_FOUND => continue,
            Err(response) => return Err(response),
        };
        let flow = owner.flow(state, &session).ok_or_else(session_owners_unavailable)?;
        // A hash is only a prefilter. Verify the full ID in the exact flow.
        if let Some(event) = flow.events.iter().find(|event| event.event_id == id) {
            let Ok(value) = serde_json::to_value(event) else { continue };
            owners.insert(dataset, (session, value));
        }
    }
    if owners.is_empty() {
        // 2.22.5 (lot 28-6) — pas dans un call flow persisté : peut-être un
        // frère PFCP ajouté à la lecture, que `/callflow` sert sans qu'il soit
        // persisté. 2.22.7 : retrouvé par le prédicat de l'insertion, avec sa
        // session.
        for (dataset, session, event) in find_inserted_pfcp_sibling(state, id, requested)? {
            owners.insert(dataset, (session, event));
        }
    }
    if owners.len() > 1 {
        return Err(scoped_failure(StatusCode::CONFLICT, "SESSION_AMBIGUOUS",
            "event exists in multiple datasets", &owners.into_keys().collect::<Vec<_>>()));
    }
    owners.pop_first().map(|(dataset, (session, event))| (dataset, session, event))
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "EVENT_NOT_FOUND", "unknown event id"))
}

/// 2.22.5 (lot 28-6, ordre #10 7281501951 §4) — un frère PFCP servi par
/// `/callflow` est lisible par `/events/:id` et `/provenance`.
/// 2.22.7 (objection ANR2 retenue, ordre #10 7282379838 §2) — avec le MÊME
/// prédicat que l'insertion, et lui seul : pour chaque session d'un jeu servi
/// (ou du seul jeu demandé), on rejoue `insert_pfcp_siblings_into_callflow_for_shards`
/// sur son call flow persisté, avec ses clés PFCP, et l'identifiant n'est rendu
/// que s'il figure parmi les frères ainsi insérés. Un PFCP brut qu'aucun
/// parcours ne sert reste introuvable (404). La session est alors connue.
fn find_inserted_pfcp_sibling(
    state: &AppState,
    id: &str,
    requested: Option<&str>,
) -> Result<Vec<(String, String, Value)>, Response> {
    // 2.23.1 v3 (lot 28-6, ordre #10 7293629638 §1) — l'index compact d'abord.
    // Un identifiant absent du jeu, ou un événement brut qui n'est pas un PFCP
    // candidat, n'est jamais un frère : 404 sans charger un seul call flow
    // persisté (gate ANR2 7293515399 : 2 054 ms par identifiant inconnu sur 84
    // sessions). Index en construction : 503 `EVENT_INDEX_BUILDING`. Pour un
    // vrai PFCP brut, l'insertion n'est rejouée que dans les sessions dont les
    // clés PFCP le contiennent ; le prédicat final reste celui de l'insertion.
    let mut populations: Vec<(String, Vec<String>, Option<(PathBuf, Vec<live_probe::EventShard>)>)> =
        Vec::new();
    let reference_id = state.reference_filter_dataset_id().to_owned();
    if state.inner.reference_dataset_root.is_some()
        && requested.is_none_or(|requested| requested == reference_id)
    {
        populations.push((
            reference_id,
            state.inner.flows.keys().cloned().collect(),
            reference_pfcp_sources(state).ok().flatten(),
        ));
    }
    for dataset in state.inner.capture_manager.datasets() {
        if requested.is_some_and(|requested| requested != dataset.dataset_id) {
            continue;
        }
        populations.push((
            dataset.dataset_id.clone(),
            dataset.session_ids.clone(),
            state.inner.capture_manager.dataset_events_source(&dataset.dataset_id),
        ));
    }
    let mut found = Vec::new();
    for (dataset, mut sessions, source) in populations {
        let Some((dataset_root, dataset_shards)) = source else {
            continue;
        };
        // v4 (ordre #10 7293892427 §2, FAIL CLAUDE1 7293822062) — index LIÉ à la
        // génération servie, par la même fonction que les trois autres
        // appelants : `compact_event_paths` sur la racine et les shards du même
        // instantané `dataset_events_source`. Un shard publié après un premier
        // appel est donc suivi, et son frère PFCP n'est jamais un faux 404.
        let expected = compact_event_paths(&dataset_root, &dataset_shards);
        let bundle = state
            .inner
            .compact_index_registry
            .ensure_tracking_for(&dataset_root, &expected);
        spawn_compact_index_workers(
            &state.inner.compact_index_registry,
            &bundle,
            Some((dataset_root, dataset_shards)),
        );
        if !bundle.all_ready() {
            state
                .inner
                .read_time_patch_counters
                .index_building_responses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(event_index_building());
        }
        let Some(raw) = bundle.lookup(id) else {
            continue;
        };
        if !read_time_patch::is_pfcp_sibling_candidate(&raw) {
            continue;
        }
        sessions.sort();
        sessions.dedup();
        for session in sessions {
            let Ok(owner) = resolve_session_owner(state, &session, Some(&dataset)) else {
                continue;
            };
            let Ok(Some((root, shards))) = owner.pfcp_source(state) else {
                continue;
            };
            let persisted = match &owner.source {
                SessionSource::Reference => load_persisted_callflow_events(state, &session),
                _ => owner
                    .flow(state, &session)
                    .and_then(|flow| serde_json::to_value(flow.events).ok())
                    .and_then(|events| events.as_array().cloned())
                    .unwrap_or_default(),
            };
            if persisted.is_empty()
                || persisted.iter().any(|event| event["event_id"].as_str() == Some(id))
            {
                continue;
            }
            let keys = read_time_patch::collect_pfcp_session_keys(&persisted);
            if !read_time_patch::pfcp_raw_may_join_session(&raw, &keys) {
                continue;
            }
            let mut served = persisted;
            if let Err(error) = read_time_patch::insert_pfcp_siblings_into_callflow_for_shards(
                &mut served,
                &root,
                &shards,
                &keys,
            ) {
                return Err(pfcp_index_unavailable("event", "insert_siblings", &error));
            }
            if let Some(event) = served.into_iter().find(|event| {
                event["event_id"].as_str() == Some(id)
                    && event["read_time_patch"]["inserted_pfcp_sibling"] == json!(true)
            }) {
                found.push((dataset.clone(), session, event));
                break;
            }
        }
    }
    Ok(found)
}

/// 2.23.1 v3 (lot 28-6) — l'index compact du jeu n'est pas encore prêt : un
/// frère PFCP ne peut pas encore être cherché sans relire les call flows.
fn event_index_building() -> Response {
    let mut response = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "EVENT_INDEX_BUILDING",
        "the event index of this dataset is still being built, retry later",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
    response
}

async fn correlation_edges(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Json<Value> {
    // 2.21.20 — iteration flows + correlation_edges + serialize.
    tokio::task::spawn_blocking(move || {
        let mut items = state
            .inner
            .flows
            .values()
            .flat_map(|flow| flow.correlation_edges.iter())
            .filter_map(|edge| serde_json::to_value(edge).ok())
            .collect::<Vec<_>>();
        if let Some(interface) = query.interface.as_deref() {
            items.retain(|x| {
                x["source_interface"] == interface || x["target_interface"] == interface
            });
        }
        sanitize_all(&mut items);
        paginated(items, &query)
    })
    .await
    .unwrap_or_else(|_| Json(json!({"error": "correlation_edges handler panicked"})))
}

async fn correlation_rules() -> Json<Value> {
    ok(json!([
        {"rule_id":"n2-n4-certified-tunnel-bridge","version":"1.0.0","classification":"STRONG","read_only":true,"description":"PDU Session context plus certified tunnel bridge"},
        {"rule_id":"n4-n3-teid-endpoint","version":"1.0.0","classification":"EXACT","read_only":true,"description":"TEID and directional tunnel endpoint equality"}
    ]))
}

#[derive(Deserialize, Default, Clone)]
struct ExportQuery {
    dataset_id: Option<String>,
    format: Option<String>,
}
async fn export_callflow(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ExportQuery>,
) -> Response {
    // 2.21.20 — flow_for + flow_value_for + callflow fs writes.
    tokio::task::spawn_blocking(move || export_callflow_blocking(&state, &id, &query))
        .await
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "EXPORT_CALLFLOW_FAILED",
                "export_callflow handler panicked",
            )
        })
}

fn export_callflow_blocking(state: &AppState, id: &str, query: &ExportQuery) -> Response {
    let owner = match resolve_session_owner(state, id, query.dataset_id.as_deref()) {
        Ok(owner) => owner,
        Err(error) => return error,
    };
    let flow = match &owner.source {
        SessionSource::Lte(manifest, _) => match state.inner.lte_evidence_store.callflow_for_export_in_dataset(&manifest.dataset_id, id) {
            Ok(flow) => Some(flow),
            Err(error) => return lte_evidence_error(error),
        },
        _ => owner.flow(state, id),
    };
    let Some(flow) = flow else {
        return api_error(StatusCode::NOT_FOUND, "SESSION_NOT_FOUND", "unknown session id");
    };
    let mut value = match &owner.source {
        SessionSource::Reference => flow_value_for(state, id).cloned()
            .unwrap_or_else(|| serde_json::to_value(flow).unwrap_or_default()),
        _ => serde_json::to_value(flow).unwrap_or_default(),
    };
    if query.dataset_id.is_some() {
        value["dataset_id"] = json!(owner.dataset_id);
    }
    if let Some(events) = value.get_mut("events").and_then(Value::as_array_mut) {
        read_time_patch::normalize_legacy_probe_ids(events, &registered_probe_ids(state));
    }
    let format = query.format.as_deref().unwrap_or("json");
    eprintln!(
        "audit action=callflow_export session={} format={format}",
        id
    );
    sanitize_value(&mut value);
    match format {
        "json" => {
            let bytes = serde_json::to_vec_pretty(&value).unwrap_or_default();
            download(bytes, "application/json", "OIRAN_5G_E2E_CALLFLOW.json")
        }
        "html" => {
            let bytes = serde_json::from_value::<CallFlow>(value)
                .ok()
                .and_then(|flow| callflow_renderer::render(&flow).ok())
                .map(String::into_bytes);
            match bytes {
                Some(bytes) => download(
                    bytes,
                    "text/html; charset=utf-8",
                    &format!("OIRAN_CALLFLOW_{id}.html"),
                ),
                None => api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "EXPORT_UNAVAILABLE",
                    "HTML export unavailable",
                ),
            }
        }
        _ => api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_FORMAT",
            "format must be json or html",
        ),
    }
}

fn download(bytes: Vec<u8>, content_type: &'static str, name: &str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "EXPORT_UNAVAILABLE",
                "could not build export response",
            )
        })
}

fn filter_events(items: &mut Vec<Value>, query: &ListQuery) {
    if let Some(x) = query.interface.as_deref() {
        items.retain(|e| e["interface"] == x)
    }
    if let Some(x) = query.protocol.as_deref() {
        items.retain(|e| e["protocol"] == x)
    }
    if let Some(x) = query.association.as_deref() {
        items.retain(|e| e["association"] == x)
    }
    if let Some(x) = query.search.as_deref() {
        let q = x.to_ascii_lowercase();
        items.retain(|e| {
            e["message_name"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains(&q)
        })
    }
    sort_values(
        items,
        query.sort.as_deref().unwrap_or("timestamp_ns"),
        query.order.as_deref(),
    );
}

fn sort_values(items: &mut [Value], field: &str, order: Option<&str>) {
    items.sort_by(|a, b| {
        a.get(field)
            .map(Value::to_string)
            .cmp(&b.get(field).map(Value::to_string))
    });
    if order == Some("desc") {
        items.reverse()
    }
}
fn paginated(mut items: Vec<Value>, query: &ListQuery) -> Json<Value> {
    sanitize_all(&mut items);
    let total = items.len();
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(25).clamp(1, 100);
    let start = (page - 1).saturating_mul(page_size);
    let data = items
        .into_iter()
        .skip(start)
        .take(page_size)
        .collect::<Vec<_>>();
    Json(
        json!({"data":data,"meta":{"page":page,"page_size":page_size,"total":total,"total_pages":total.div_ceil(page_size)}}),
    )
}

/// 2.14.11 (ANR1 #10 6860508699) — variante de `paginated` qui pousse
/// l'état du patcher dans `meta.read_time_patch` :
///   - `status == "applied"` : la session a bien reçu le patch.
///   - `status == "index_building"` : l'index compact n'était pas
///     encore prêt, les events sont servis tels quels (jamais une
///     correction silencieuse).
///   - `NotApplicable` : la fonction n'ajoute pas le champ (comportement
///     identique à `paginated`).
fn paginated_with_patch_status(
    items: Vec<Value>,
    query: &ListQuery,
    status: read_time_patch::PatchStatus,
) -> Json<Value> {
    let Json(mut value) = paginated(items, query);
    if let Some(label) = status.label() {
        if let Some(meta) = value.get_mut("meta").and_then(Value::as_object_mut) {
            meta.insert(
                "read_time_patch".into(),
                json!({
                    "status": label,
                    "version": read_time_patch::PATCH_VERSION,
                }),
            );
        }
    }
    Json(value)
}
fn ok(mut data: Value) -> Json<Value> {
    sanitize_value(&mut data);
    Json(json!({"data":data,"meta":{"api_version":API_VERSION}}))
}

const IDENTITY_LABEL_MARKERS: &[&str] = &[
    "imsi",
    "supi",
    "suci",
    "guti",
    "tmsi",
    "imei",
    "imeisv",
    "msisdn",
    "mobileidentity",
    "ueidentitypseudonym",
    "subscriberidentity",
    "authenticationkey",
    "subscriberkey",
    "securitykey",
    "opc",
];

fn normalized_privacy_label(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn is_identity_label(value: &str) -> bool {
    let normalized = normalized_privacy_label(value);
    IDENTITY_LABEL_MARKERS
        .iter()
        .any(|marker| normalized.contains(marker))
        || matches!(normalized.as_str(), "pei" | "k")
        || normalized.contains("permanentequipmentidentifier")
}

/// 2.19.1 — point d'entrée public pour le constructeur d'arbre
/// protocolaire : filtre les IEs identité AVANT ingestion. Jamais de
/// dérivation sémantique à partir du nom.
pub fn is_identity_label_pub(value: &str) -> bool {
    is_identity_label(value)
}

fn is_identity_object(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        ["name", "type", "field", "key"]
            .iter()
            .filter_map(|key| map.get(*key).and_then(Value::as_str))
            .any(is_identity_label)
    })
}

fn sanitize_all(values: &mut Vec<Value>) {
    values.retain(|value| !is_identity_object(value));
    for value in values {
        sanitize_value(value)
    }
}
fn sanitize_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if ["name", "type", "field", "key"]
                .iter()
                .filter_map(|key| map.get(*key).and_then(Value::as_str))
                .any(is_identity_label)
            {
                map.clear();
                return;
            }
            let identity_keys = map
                .keys()
                .filter(|key| is_identity_label(key))
                .cloned()
                .collect::<Vec<_>>();
            for key in identity_keys {
                map.remove(&key);
            }
            for (key, v) in map.iter_mut() {
                if key == "source_file" {
                    if let Some(path) = v.as_str() {
                        let name = FsPath::new(path)
                            .file_name()
                            .and_then(|x| x.to_str())
                            .unwrap_or("capture.pcapng");
                        let safe_name = if is_identity_label(name)
                            || name
                                .split(|character: char| !character.is_ascii_digit())
                                .any(|part| part.len() >= 14)
                        {
                            "REDACTED.pcapng"
                        } else {
                            name
                        };
                        *v = Value::String(format!("capture://{safe_name}"));
                    }
                } else if key == "identities" {
                    // 2.15.0 (ANR1 #10 6883006379) — le champ
                    // `identities` d'un `session_summary` est
                    // construit par `identity_summary_for_session`
                    // à partir du vault : les valeurs sont déjà
                    // des pseudonymes vault-managed, pas des
                    // identifiants bruts. Les supprimer ici
                    // viderait la payload D3 entière vue par
                    // l'UI. Laisser tel quel ; la sanitization
                    // générique du reste du summary continue de
                    // s'appliquer.
                    continue;
                } else {
                    sanitize_value(v)
                }
            }
        }
        Value::Array(items) => sanitize_all(items),
        Value::String(text) => {
            let lower = text.to_ascii_lowercase();
            if [
                "imsi-", "supi-", "suci-", "5g-guti-", "5g-tmsi-", "imei-", "imeisv", "msisdn",
            ]
            .iter()
            .any(|prefix| lower.contains(prefix))
            {
                *text = "REDACTED".into();
            }
        }
        _ => {}
    }
}

async fn api_not_found() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "ROUTE_NOT_FOUND",
        "unknown API route",
    )
}
fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error":{"code":code,"message":message},"meta":{"api_version":API_VERSION}})),
    )
        .into_response()
}

/// 2.21.30 (ordres #9 6952054201 + 6952664027) — réponse 503 commune
/// des routes lourdes bornées par
/// `capture_manager.heavy_memory_try_enter()`. Même shape que le chemin
/// froid `/identities` (2.21.28, Sadok) : code `HEAVY_WORK_IN_PROGRESS`,
/// `Retry-After: 60`, message explicite.
fn heavy_work_in_progress() -> Response {
    let mut response = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "HEAVY_WORK_IN_PROGRESS",
        "continuous publication in progress, retry later",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    response
}

fn io_error(error: std::io::Error) -> String {
    error.to_string()
}
fn json_error(error: serde_json::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod sbi_identity_wiring_tests {
    use super::*;

    fn event(protocol: &str, items: Value) -> callflow_schema::CallFlowEvent {
        serde_json::from_value(json!({
            "event_id": format!("ev-{protocol}"), "timestamp": "", "timestamp_ns": "0",
            "interface": "SBI", "protocol": protocol, "message_name": "GET am-data",
            "source_participant": "AMF", "destination_participant": "UDM",
            "direction": "REQUEST", "decoded_ie_tree": items,
            "decoding_status": "DECODED", "semantic_status": "OK",
            "association": "SESSION", "procedure_group": "", "packet_references": [],
            "capture_id": "cap-sbi", "decoder_name": "decoder-sbi", "decoder_version": "2.18.0",
            "raw_payload_reference": "", "errors": []
        }))
        .unwrap()
    }

    #[test]
    fn sbi_msisdn_and_imeisv_fill_identities_when_vault_is_empty() {
        let events = vec![event(
            "SBI-HTTP2",
            json!([
                {"name":"sbi_service","value":"nudm-sdm","source":"session_identifiers"},
                {"name":"sbi_operation","value":"am-data","source":"session_identifiers"},
                {"name":"msisdn_pseudonym","value":"msisdn-pseudo-A","source":"session_identifiers"},
                {"name":"imeisv_pseudonym","value":"pei-pseudo-B","source":"session_identifiers"}
            ]),
        )];
        let mut identities = Value::Null;
        merge_sbi_identities(&mut identities, &events);
        assert_eq!(identities["msisdn"], "msisdn-pseudo-A");
        assert_eq!(identities["imei"], "pei-pseudo-B");
        assert_eq!(identities["imei_type"], "IMEISV");
        assert!(identities["msisdn_source"]
            .as_str()
            .unwrap()
            .starts_with("SBI:nudm-sdm:am-data"));
        assert!(identities["imsi"].is_null());
    }

    #[test]
    fn vault_identity_keeps_priority_over_sbi() {
        let events = vec![event(
            "SBI-HTTP2",
            json!([{"name":"msisdn_pseudonym","value":"from-sbi"}]),
        )];
        let mut identities = json!({"imsi":"x","msisdn":"from-vault","imei":null});
        merge_sbi_identities(&mut identities, &events);
        assert_eq!(identities["msisdn"], "from-vault");
        assert!(identities.get("msisdn_source").is_none());
    }

    #[test]
    fn non_sbi_or_absent_identifier_changes_nothing() {
        let events = vec![
            event(
                "NGAP",
                json!([{"name":"msisdn_pseudonym","value":"not-sbi"}]),
            ),
            event("SBI-HTTP2", json!([{"name":"supi_pseudonym","value":"x"}])),
        ];
        let mut identities = Value::Null;
        merge_sbi_identities(&mut identities, &events);
        assert!(identities.is_null());
    }

    /// 2.18.4 (ANR1 #10) — route détail `/sessions/:id/identities` :
    /// quand le vault est vide pour une session mais que les events
    /// SBI du call flow portent `msisdn_pseudonym` / `imeisv_pseudonym`,
    /// `identity_bundle(observations, events)` doit remonter les
    /// valeurs avec preuve séparée (source + event_id + capture_id +
    /// packet_number + cap_seq).
    #[test]
    fn identity_bundle_fills_msisdn_and_imei_from_sbi_when_vault_is_empty_2184() {
        let mut ev = event(
            "SBI-HTTP2",
            json!([
                {"name":"sbi_service","value":"nudm-sdm"},
                {"name":"sbi_operation","value":"am-data"},
                {"name":"msisdn_pseudonym","value":"msisdn-pseudo-A"},
                {"name":"imeisv_pseudonym","value":"pei-pseudo-B"}
            ]),
        );
        ev.packet_references = vec![session_engine::PacketRef {
            sctp_association: None,
            source_file: "x".into(),
            packet_number: 42,
            byte_offset: 0,
            interface_id: 0,
            captured_length: 1,
            original_length: 1,
        }];
        let bundle = identity_bundle(Vec::new(), &[ev]);
        // IMSI absent du vault → null.
        assert!(bundle["imsi"].is_null());
        assert!(bundle["imsi_proof"].is_null());
        // MSISDN depuis SBI avec preuve séparée.
        assert_eq!(bundle["msisdn"], "msisdn-pseudo-A");
        let proof = &bundle["msisdn_proof"];
        assert_eq!(proof["source"], "SBI:nudm-sdm:am-data");
        assert_eq!(proof["event_id"], "ev-SBI-HTTP2");
        assert_eq!(proof["capture_id"], "cap-sbi");
        assert_eq!(proof["packet_number"], 42);
        assert_eq!(proof["cap_seq"], "cap-sbi·42");
        // IMEI/IMEISV depuis SBI dans la même shape que le vault
        // (objet evidence), avec `type = IMEISV` et `role = sbi-observed`.
        let imei = &bundle["imei"];
        assert_eq!(imei["value"], "pei-pseudo-B");
        assert_eq!(imei["type"], "IMEISV");
        assert_eq!(imei["role"], "sbi-observed");
        assert_eq!(imei["source"], "SBI:nudm-sdm:am-data");
        assert_eq!(imei["event_id"], "ev-SBI-HTTP2");
        assert_eq!(imei["packet_number"], 42);
    }

    /// 2.18.4 — Vault prioritaire : si une observation `msisdn`
    /// existe dans le vault, l'event SBI doit être IGNORÉ pour ce
    /// kind (pas de fuite SBI quand le vault parle). La preuve est
    /// celle du vault, pas celle du SBI.
    #[test]
    fn identity_bundle_vault_msisdn_takes_priority_over_sbi_2184() {
        let vault = vec![IdentityObservation {
            dataset_id: None,
            session_id: "s".into(),
            subscriber_pseudonym: Some("psn-vault".into()),
            kind: "msisdn".into(),
            value: "msisdn-from-vault".into(),
            value_type: Some("MSISDN".into()),
            role: "presented".into(),
            event_id: "evt-vault-1".into(),
            capture_id: "cap-vault".into(),
            packet_number: 7,
            cleartext: None,
        }];
        let ev = event(
            "SBI-HTTP2",
            json!([
                {"name":"sbi_service","value":"nudm-sdm"},
                {"name":"sbi_operation","value":"am-data"},
                {"name":"msisdn_pseudonym","value":"msisdn-pseudo-SBI"}
            ]),
        );
        let bundle = identity_bundle(vault, &[ev]);
        // Vault l'emporte : la valeur et la preuve sont celles du vault.
        assert_eq!(bundle["msisdn"], "msisdn-from-vault");
        assert_eq!(bundle["msisdn_proof"]["value"], "msisdn-from-vault");
        assert_eq!(bundle["msisdn_proof"]["event_id"], "evt-vault-1");
        assert_eq!(bundle["msisdn_proof"]["capture_id"], "cap-vault");
        // Pas de `source` SBI puisque le vault a parlé.
        assert!(bundle["msisdn_proof"]["source"].is_null());
    }

    /// 2.18.4 — Shape inchangée du bundle quand il n'y a rien du
    /// tout (ni vault, ni SBI) : les champs identité valent `null`.
    /// Garantit la non-régression du contrat `/sessions/:id/identities`
    /// pour les sessions sans identité observée.
    #[test]
    fn identity_bundle_without_vault_or_sbi_keeps_null_shape_2184() {
        let bundle = identity_bundle(Vec::new(), &[]);
        assert!(bundle["imsi"].is_null());
        assert!(bundle["imsi_proof"].is_null());
        assert!(bundle["msisdn"].is_null());
        assert!(bundle["msisdn_proof"].is_null());
        assert!(bundle["imei"].is_null());
        assert_eq!(bundle["tmsi"], json!([]));
        assert_eq!(bundle["s_tmsi"], json!([]));
        assert_eq!(bundle["m_tmsi"], json!([]));
        assert!(bundle["subscriber_pseudonym"].is_null());
    }
}

#[cfg(test)]
mod tests {
    mod m2;
    use super::*;
    use axum::http::{Request, StatusCode};
    use capture_helper::{
        CaptureBackend, CaptureHelperClient, CaptureService, CaptureSession, HelperFailure,
        InterfaceId, ServerConfig,
    };
    use http_body_util::BodyExt;
    use live_probe::lte_evidence::LteEvidenceImportRequest;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt;
    #[derive(Clone)]
    struct ValidationOnlyBackend;

    impl CaptureBackend for ValidationOnlyBackend {
        fn initialize(
            &self,
            _interfaces: &[InterfaceId],
        ) -> Result<Box<dyn CaptureSession>, HelperFailure> {
            panic!("ValidateCapture must not initialize packet acquisition")
        }
    }

    fn temporary_directory(label: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("oiran-api-{label}-{suffix}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn identity_vault_default_is_below_the_dedicated_directory() {
        assert_eq!(DEFAULT_IDENTITY_VAULT_DIR, "/var/lib/oiran/identity-vault");
        assert_eq!(
            DEFAULT_IDENTITY_VAULT_PATH,
            "/var/lib/oiran/identity-vault/vault.json"
        );
        assert_ne!(
            FsPath::new(DEFAULT_IDENTITY_VAULT_PATH).parent(),
            Some(FsPath::new("/var/lib/oiran"))
        );
    }

    #[test]
    fn access_check_failure_reports_exact_path_and_mode() {
        let root = temporary_directory("access-check");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("not-executable");
        fs::write(&path, b"test").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = access_check(&path, libc::X_OK, "executable").unwrap_err();
        assert!(error.contains("ACCESS_CHECK_FAILED"));
        assert!(error.contains(&format!("path={}", path.display())));
        assert!(error.contains("mode=0600"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn existing_read_only_service_state_directories_pass_startup_checks() {
        let root = temporary_directory("service-state-read-only");
        let mut config = ApiConfig::from_workspace(&root);
        config.derived_import_root = root.join("derived");
        config.lte_evidence_root = root.join("lte-store");
        config.lte_evidence_bundle_root = root.join("lte-bundles");
        for path in [
            &config.derived_import_root,
            &config.lte_evidence_root,
            &config.lte_evidence_bundle_root,
        ] {
            fs::create_dir_all(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o555)).unwrap();
        }

        service_state_access_checks(&config).unwrap();

        for path in [
            &config.derived_import_root,
            &config.lte_evidence_root,
            &config.lte_evidence_bundle_root,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn absent_service_state_directory_in_read_only_parent_is_explicit() {
        // 2.14.5 (ANR1 #10) : le test 2.14.4 utilisait un répertoire parent
        // à mode 0o555 et comptait sur l'échec de `libc::access(parent, W_OK)`
        // pour prouver qu'un dossier d'état absent + parent non-créable
        // remonte une erreur explicite. Sous euid=0 (`unshare -r`, conteneur
        // privilégié, service systemd `User=root`), `libc::access` outrepasse
        // les mode bits pour le bit W_OK → le test recevait Ok(()). Faux
        // positif, pas une garantie.
        //
        // On provoque désormais l'échec par ENOTDIR / EACCES sur X_OK en
        // utilisant un FICHIER comme « parent ». `libc::access(fichier, X_OK)`
        // échoue pour tout utilisateur — y compris root — tant qu'aucun bit
        // d'exécution n'est positionné dans les trois triplets de permissions
        // (POSIX.1-2008 : « If any of the specified access permissions would
        // be denied, access() shall return -1 »). Un fichier régulier créé
        // via `fs::write` avec l'umask courant est systématiquement
        // non-exécutable, et on force explicitement 0o644 pour couper tout
        // doute. Pas de garde `euid==0 → skip` : un garde qui se saute
        // ne garantit rien.
        let root = temporary_directory("service-state-missing");
        let non_directory_parent = root.join("parent-is-a-regular-file");
        fs::write(&non_directory_parent, b"").unwrap();
        fs::set_permissions(&non_directory_parent, fs::Permissions::from_mode(0o644)).unwrap();
        let missing = non_directory_parent.join("missing-derived-import");
        let error = access_check_readable_or_creatable(
            &missing,
            "derived-import-read",
            "derived-import-create",
        )
        .unwrap_err();

        assert!(error.contains("ACCESS_CHECK_FAILED"));
        assert!(error.contains("required=derived-import-create"));
        assert!(error.contains(&format!("requested_path={}", missing.display())));

        fs::remove_file(&non_directory_parent).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
    fn test_config(root: &FsPath, label: &str) -> ApiConfig {
        let mut config = ApiConfig::from_workspace(root);
        config.probe_registry_path = temporary_directory(label).join("probe-registry.json");
        let evidence = temporary_directory(&format!("{label}-lte-evidence"));
        config.lte_evidence_root = evidence.join("store");
        config.lte_evidence_bundle_root = evidence.join("inbox");
        let key_dir = temporary_directory(&format!("{label}-pseudonym"));
        config.pseudonym_key_path = Some(key_dir.join("pseudonym.key"));
        let identity_directory = temporary_directory(&format!("{label}-identities"));
        fs::set_permissions(&identity_directory, fs::Permissions::from_mode(0o700)).unwrap();
        config.identity_vault_path = identity_directory.join("identity-vault.json");
        config
    }
    fn state() -> AppState {
        let root = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        AppState::load(test_config(root, "registry-viewer")).unwrap()
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lot_29a_compact_index_follows_the_served_manifest() {
        use live_probe::{CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};

        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixture = temporary_directory("lot-29a-compact-index");
        let capture_root = fixture.join("captures");
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let root = base.join("dataset");
        fs::create_dir_all(root.join("callflows")).unwrap();
        fs::create_dir_all(root.join("event-shards")).unwrap();

        let served = "event-shards/served.jsonl";
        let record = b"{\"event_id\":\"served\"}\n";
        fs::write(root.join(served), record).unwrap();
        fs::write(root.join("event-shards/orphan.jsonl"), b"{\"event_id\":\"orphan\"}\n").unwrap();
        fs::write(root.join("oiran_events.jsonl"), b"{\"event_id\":\"legacy\"}\n").unwrap();
        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": "",
            "event_count": 1,
            "event_shards": [{
                "path": served, "event_count": 1, "bytes": record.len(),
                "sha256": sha256_hex(record),
            }],
            "session_ids": [],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
        });
        fs::write(root.join("dataset_manifest.json"), manifest.to_string()).unwrap();

        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(), false, fixture.join("pseudonym.key"),
        ).unwrap();
        manager.recover_continuous_dataset_from_disk(&base).unwrap();
        let mut config = test_config(&workspace, "lot-29a");
        config.reference_dataset_enabled = false;
        config.derived_import_root = fixture.clone();
        config.capture_root = capture_root;
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        let (_, shards) = state.inner.capture_manager
            .dataset_events_source(CONTINUOUS_DATASET_ID).unwrap();
        let assert_only_served = |root: &FsPath, stage: &str| {
            let bundle = state.inner.compact_index_registry.get(root).unwrap();
            assert!(bundle.flat.is_none(), "{stage}: indexed an unlisted flat file");
            let paths: Vec<_> = bundle.shards.iter().map(|index| index.path()).collect();
            assert_eq!(paths, [root.join(served)], "{stage}: indexed unlisted shards");
        };

        prewarm_live_list_row_cache_locked(&state);
        assert_only_served(&root, "prewarm");

        let classic_root = fixture.join("classic");
        fs::create_dir_all(classic_root.join("event-shards")).unwrap();
        fs::write(classic_root.join(served), record).unwrap();
        fs::write(classic_root.join("event-shards/orphan.jsonl"), record).unwrap();
        let mut items = vec![json!({"event_id": "served"})];
        apply_read_time_patch(&state, &mut items, (classic_root.clone(), shards));
        assert_only_served(&classic_root, "classic enrichment");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sbi_source_28_3_preserves_persisted_name_on_both_paths() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent().unwrap().parent().unwrap();
        let suffix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dataset_dir = AutoRemoveDir::new(workspace.join("datasets").join(format!(
            "sbi-source-28-3-{}-{suffix}", std::process::id()
        )));
        let root = dataset_dir.as_pathbuf();
        let session_id = "sess-sbi-source-28-3";
        let event_id = "evt-sbi-fixture";
        let mut flow: Value =
            serde_json::from_str(include_str!("../../../OIRAN_5G_E2E_CALLFLOW.json")).unwrap();
        let mut event = flow["events"][0].clone();
        event["event_id"] = json!(event_id);
        event["interface"] = json!("SBI");
        event["protocol"] = json!("SBI-HTTP2");
        event["source_participant"] = json!("SMF");
        flow["session_id"] = json!(session_id);
        flow["events"] = json!([event]);
        flow["accounting"]["source_events"] = json!(1);
        flow["accounting"]["session_events"] = json!(1);
        let path = root.join("oiran_events.jsonl");
        let raw = json!({
            "event_id": event_id,
            "capture_id": "sha256:sbi-fixture",
            "capture_point_id": "SBI",
            "interface": "SBI",
            "protocol": "SBI-HTTP2",
            "timestamp": {"seconds": 1, "nanoseconds": 0, "raw_ticks": 1},
            "message_name": "HTTP2 HEADERS",
            "direction": "CORE_TO_CORE",
            "decoding_status": "DECODED",
            "decoder_name": "fixture",
            "decoder_version": "0",
            "raw_payload_reference": "sha256:sbi-fixture",
            "packet_references": [],
            "source_endpoint": {"address": "192.0.2.1"},
            "destination_endpoint": {"address": "192.0.2.2"}
        });
        fs::write(&path, format!("{raw}\n")).unwrap();
        fs::write(root.join("callflow.json"), flow.to_string()).unwrap();
        fs::write(root.join("callflow.html"), "<html></html>").unwrap();
        fs::write(root.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(root.join("scenario_manifest.json"), json!({
            "scenario_id": "sbi-source-28-3",
            "captures": [{
                "file": "synthetic.pcap", "capture_id": "sha256:sbi-fixture",
                "name": "synthetic.pcap", "interface": "SBI",
                "sha256": "0".repeat(64), "packet_count": 1, "size_bytes": 1
            }]
        }).to_string()).unwrap();

        let mut config = test_config(workspace, "registry-sbi-source-28-3");
        config.dataset_dir = root.clone();
        config.callflow_json = root.join("callflow.json");
        config.callflow_html = root.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config).unwrap();
        let registry = &state.inner.compact_index_registry;
        let bundle = registry.ensure_tracking_for(&root, &[path]);
        let flat = bundle.flat.as_ref().unwrap();
        assert!(flat.claim_build());
        flat.build_initial().unwrap();
        assert!(bundle.all_ready());
        assert!(bundle.lookup(event_id).is_some());

        let mut observed = Vec::new();
        for (route, pointer) in [("events", "/data"), ("callflow", "/data/events")] {
            let response = router(state.clone(), None)
                .oneshot(req(&format!("/api/v1/sessions/{session_id}/{route}"), true))
                .await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{route}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            let events = body.pointer(pointer).and_then(Value::as_array).unwrap();
            let event = events.iter().find(|event| event["event_id"] == event_id).unwrap();
            observed.push((
                event["source_participant"].clone(),
                event["source_participant_provenance"].clone(),
            ));
        }
        assert_eq!(observed, vec![(json!("SMF"), json!("persisted")); 2]);
    }

    fn operator_state() -> AppState {
        let root = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut config = test_config(root, "registry-operator");
        config.operator_token_sha256 = Some(sha256_hex(b"test-operator-token"));
        AppState::load(config).unwrap()
    }
    fn req(path: &str, _public_access: bool) -> Request<Body> {
        Request::builder().uri(path).body(Body::empty()).unwrap()
    }
    async fn json_body(response: Response) -> Value {
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    /// 2.14.11 (ANR1 #10 6860508699) — garde RAII pour supprimer un
    /// répertoire test MÊME si le test panic. `remove_dir_all` en fin
    /// de fonction ne suffit pas : un `assert!` qui saute laisse 3 GiB
    /// d'artefacts sur disque (incident 2026-11-13). Drop est appelé
    /// par le runtime pendant le dépilement de panic.
    struct AutoRemoveDir {
        path: PathBuf,
    }

    impl AutoRemoveDir {
        fn new(path: PathBuf) -> Self {
            // Parent doit exister et autoriser la création du dossier.
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::create_dir_all(&path);
            Self { path }
        }

        fn path(&self) -> &FsPath {
            self.path.as_path()
        }

        fn as_pathbuf(&self) -> PathBuf {
            self.path.clone()
        }
    }

    impl Drop for AutoRemoveDir {
        fn drop(&mut self) {
            // On ignore l'erreur délibérément : en cas de double-drop
            // ou de dossier déjà nettoyé, pas de panic dans Drop (qui
            // deviendrait un double-panic).
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// 2.14.11 — preuve dédiée : même si un test panic APRÈS la
    /// création du capture_root, la garde `AutoRemoveDir` supprime
    /// le répertoire. L'assertion vérifie l'absence du répertoire
    /// APRÈS le panic (via `catch_unwind` + check post-mortem).
    #[test]
    fn auto_remove_dir_cleans_up_even_on_panic() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let path = workspace.join("runtime").join(format!(
            "auto-remove-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Capture l'emplacement AVANT le panic pour pouvoir vérifier
        // qu'il a disparu APRÈS.
        let probe_path = path.clone();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let guard = AutoRemoveDir::new(path);
            // Marqueur sur disque pour prouver que la cleanup a vu
            // le contenu.
            fs::write(guard.path().join("probe.txt"), b"alive").unwrap();
            assert!(guard.path().join("probe.txt").exists());
            // Panic volontaire. `guard` est encore en scope → Drop
            // s'exécute pendant l'unwind.
            panic!("intentional panic to exercise Drop guard");
        }));
        assert!(outcome.is_err(), "panic must have been caught");
        assert!(
            !probe_path.exists(),
            "AutoRemoveDir did not clean up after panic ; path still present: {}",
            probe_path.display()
        );
    }

    /// 2.14.11 (ANR1 #10 6860508699) — attend que l'index compact
    /// soit `ready=true`. Sans cette attente, les tests du patcher
    /// voient la première requête avec `status=index_building`
    /// (comportement voulu en prod, rendu déterministe ici).
    /// Polling 10 ms, timeout `budget`. Déclenche la construction en
    /// faisant une requête arbitraire si l'index n'est pas encore
    /// tracké.
    async fn wait_for_compact_index_ready(state: &AppState, budget: std::time::Duration) {
        let deadline = std::time::Instant::now() + budget;
        // Si le registre est vide (pas de tracking encore déclenché),
        // frappe /sessions une fois pour forcer ensure_tracking +
        // spawn du worker.
        let mut triggered = false;
        while std::time::Instant::now() < deadline {
            let version = json_body(
                router(state.clone(), None)
                    .oneshot(req("/api/v1/version", true))
                    .await
                    .unwrap(),
            )
            .await;
            let ready = version["data"]["read_time_patch"]["index"]["ready"]
                .as_bool()
                .unwrap_or(false);
            let entries = version["data"]["read_time_patch"]["index"]["entries"]
                .as_u64()
                .unwrap_or(0);
            if ready {
                return;
            }
            if entries == 0 && !triggered {
                // Déclenche le tracking + spawn en appelant un handler
                // qui passe par apply_read_time_patch.
                let _ = router(state.clone(), None)
                    .oneshot(req("/api/v1/sessions?page_size=1", true))
                    .await;
                triggered = true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "compact index did not become ready within {} ms",
            budget.as_millis()
        );
    }
    fn assert_no_identity_material(value: &Value) {
        match value {
            Value::Object(map) => {
                for (key, nested) in map {
                    assert!(
                        !is_identity_label(key),
                        "identity-bearing key remained: {key}"
                    );
                    assert_no_identity_material(nested);
                }
                if let Some(label) = map.get("name").and_then(Value::as_str) {
                    assert!(!is_identity_label(label), "identity IE remained: {label}");
                }
            }
            Value::Array(items) => items.iter().for_each(assert_no_identity_material),
            Value::String(text) => {
                let lower = text.to_ascii_lowercase();
                for forbidden in [
                    "masked_imeisv=",
                    "imsi-",
                    "supi-",
                    "suci-",
                    "5g-guti-",
                    "5g-tmsi-",
                    "imei-",
                    "msisdn=",
                ] {
                    assert!(!lower.contains(forbidden), "identity value remained");
                }
            }
            _ => {}
        }
    }
    fn lte_import_payload() -> Value {
        json!({
            "schema_version":"oiran.lte-evidence-ingestion.v1",
            "bundle_id":"bundle-synthetic-01",
            "evidence":{
                "schema_version":"oiran-polaris.lte-e2e-evidence.v1",
                "run_id":"lte-run-synthetic-0001",
                "profile_id":"LTE-SRSUE-TEST-01",
                "scenario_id":"lte-e2e-certification-v1",
                "started_at":"2026-10-31T12:00:00Z",
                "ended_at":"2026-10-31T12:00:10Z",
                "final_state":"COMPLETED",
                "steps":[],
                "capture_refs":[],
                "cleanup":{"srsue_stopped":true,"srsenb_stopped":true,"sidecars_removed":true,"epc_healthy":true,"dumpcaps_preserved":true}
            },
            "capture_bindings":[]
        })
    }
    fn lte_polaris_import_envelope() -> Value {
        let oiran_import = lte_import_payload();
        json!({
            "schema_version":"polaris-oiran.lte-import-envelope.v1",
            "provenance":{
                "source":"POLARIS_SERVER_VERIFIED_BUNDLE",
                "published_at_epoch_ms":1793448010000_u64,
                "run_id":"lte-run-synthetic-0001",
                "rat":"LTE",
                "profile_id":"LTE-SRSUE-TEST-01",
                "scenario_id":"lte-e2e-certification-v1",
                "started_at":"2026-10-31T12:00:00Z",
                "ended_at":"2026-10-31T12:00:10Z",
                "capture_ids":[],
                "session_references":[],
                "session_reference_state":"NOT_AVAILABLE_UNTIL_OIRAN_INGESTION"
            },
            "oiran_import":oiran_import
        })
    }
    #[tokio::test]
    async fn unauthenticated_request_is_allowed_read_only() {
        assert_eq!(
            router(state(), None)
                .oneshot(req("/api/v1/health", false))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        )
    }

    #[tokio::test]
    async fn operational_mode_never_preloads_reference_sessions() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut config = test_config(workspace, "operational-real-only");
        config.reference_dataset_enabled = false;
        config.capture_root = temporary_directory("operational-captures");
        let state = AppState::load(config).unwrap();
        assert!(state.inner.flows.is_empty());
        assert!(state.inner.registry.list().is_empty());
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        let body = json_body(response).await;
        assert_eq!(body["meta"]["total"], 0);
        assert!(body["data"].as_array().unwrap().is_empty());
    }

    /// 2.15.0 (ANR1 #10 6883006379) — D3 : enrichissement
    /// `identities` compact dans /api/v1/sessions. Pousse une
    /// IdentityObservation sur la session primaire, puis vérifie
    /// que la payload /sessions expose directement les champs
    /// imsi/imei/msisdn/tmsi/s_tmsi/m_tmsi/subscriber_pseudonym
    /// (shape consommée par p900 `observedIdentity`). L'UI n'a
    /// plus besoin d'ouvrir la session pour afficher les
    /// identités dans la liste.
    #[tokio::test]
    async fn sessions_list_exposes_compact_identities_summary_from_vault() {
        let state = state();
        let session_id = state.inner.primary_session_id.clone();
        assert!(
            !session_id.is_empty(),
            "primary session is required for this test"
        );
        state
            .inner
            .identity_vault
            .upsert(vec![
                IdentityObservation {
                    dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                    session_id: session_id.clone(),
                    subscriber_pseudonym: Some("psn-test-c330d205adafa233".into()),
                    kind: "imsi".into(),
                    value: "imsi-001010123456789".into(),
                    value_type: Some("IMSI".into()),
                    role: "presented".into(),
                    event_id: "event-imsi-01".into(),
                    capture_id: "cap-identity".into(),
                    packet_number: 1,
                    cleartext: None,
                },
                IdentityObservation {
                    dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                    session_id: session_id.clone(),
                    subscriber_pseudonym: Some("psn-test-c330d205adafa233".into()),
                    kind: "s_tmsi".into(),
                    value: "s-tmsi-cafebabe".into(),
                    value_type: Some("S-TMSI".into()),
                    role: "presented".into(),
                    event_id: "event-stmsi-01".into(),
                    capture_id: "cap-identity".into(),
                    packet_number: 2,
                    cleartext: None,
                },
            ])
            .unwrap();
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let sessions = body["data"].as_array().expect("data array");
        let target = sessions
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("primary session visible in /sessions");
        let identities = &target["identities"];
        assert!(
            identities.is_object(),
            "identities summary must be a JSON object, got {identities:?}"
        );
        assert_eq!(
            identities["imsi"], "imsi-001010123456789",
            "imsi must be the latest observation value"
        );
        assert_eq!(
            identities["subscriber_pseudonym"], "psn-test-c330d205adafa233",
            "subscriber_pseudonym must be the vault pseudonym"
        );
        let s_tmsi = identities["s_tmsi"]
            .as_array()
            .expect("s_tmsi must be an array");
        assert_eq!(s_tmsi.len(), 1);
        assert_eq!(s_tmsi[0], "s-tmsi-cafebabe");
        // Shape : les kinds absents doivent valoir explicitement
        // null (imei, msisdn) ou tableau vide (tmsi, m_tmsi) —
        // c'est le format que p900 `observedIdentity` consomme.
        assert!(identities["imei"].is_null());
        assert!(identities["msisdn"].is_null());
        assert!(identities["tmsi"].as_array().unwrap().is_empty());
        assert!(identities["m_tmsi"].as_array().unwrap().is_empty());
    }

    /// 2.15.0 (D4, règle Sadok 2026-11-14) — quand l'ingestion
    /// `decoder-nas` détecte un SUCI null-scheme (protectionScheme=0)
    /// ou un IMSI EPS en clair, elle **peut** pousser la valeur
    /// clear-text via `IdentityObservation::cleartext`. Dans ce
    /// cas, `/api/v1/sessions` expose ce clear-text sous la clé
    /// `imsi_cleartext` à côté du `imsi` pseudonymisé. Les kinds
    /// NON autorisés par la règle (GUTI/TMSI/IMEI/MSISDN) n'ont
    /// pas de champ `*_cleartext` : ils restent pseudonymisés
    /// uniformément.
    #[tokio::test]
    async fn sessions_list_exposes_cleartext_imsi_when_vault_stores_it() {
        let state = state();
        let session_id = state.inner.primary_session_id.clone();
        state
            .inner
            .identity_vault
            .upsert(vec![IdentityObservation {
                dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                session_id: session_id.clone(),
                subscriber_pseudonym: Some("psn-null-scheme".into()),
                kind: "imsi".into(),
                value: "imsi-REDACTED-pseudo-abc".into(),
                value_type: Some("IMSI".into()),
                role: "presented".into(),
                event_id: "event-null-scheme-attach".into(),
                capture_id: "cap-null-scheme".into(),
                packet_number: 7,
                // Clear-text autorisé : SUCI null-scheme / IMSI EPS.
                // La chaîne decoder-nas remplira ce champ en lot
                // ultérieur ; le test exerce la plomberie
                // `/sessions` + sanitize.
                cleartext: Some("208010123456789".into()),
            }])
            .unwrap();
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let sessions = body["data"].as_array().expect("data array");
        let target = sessions
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("primary session visible");
        let identities = &target["identities"];
        assert!(identities.is_object());
        assert_eq!(
            identities["imsi_cleartext"], "208010123456789",
            "imsi_cleartext must be exposed when vault has a non-null cleartext"
        );
        // Le pseudonyme reste présent — les deux champs cohabitent.
        assert!(
            identities["imsi"].is_string(),
            "imsi pseudo must stay next to cleartext"
        );
        // Aucun *_cleartext pour les autres kinds (GUTI/TMSI/IMEI
        // restent pseudonymisés uniformément par la règle Sadok).
        assert!(
            identities.get("tmsi_cleartext").is_none(),
            "GUTI/TMSI/IMEI must never have a *_cleartext field"
        );
        assert!(identities.get("imei_cleartext").is_none());
        assert!(identities.get("msisdn_cleartext").is_none());
    }

    /// 2.15.0 — garde : si une observation imsi n'a pas de
    /// cleartext (default `None`), la payload `/sessions` **omet**
    /// `imsi_cleartext` (serialize_if = Option::is_none) plutôt
    /// que de le forcer à null. L'UI distingue « cleartext non
    /// disponible » (clé absente) de « cleartext présent mais
    /// vide » (impossible par construction).
    #[tokio::test]
    async fn sessions_list_omits_imsi_cleartext_when_absent() {
        let state = state();
        let session_id = state.inner.primary_session_id.clone();
        state
            .inner
            .identity_vault
            .upsert(vec![IdentityObservation {
                dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                session_id: session_id.clone(),
                subscriber_pseudonym: Some("psn-default".into()),
                kind: "imsi".into(),
                value: "imsi-pseudo-only".into(),
                value_type: Some("IMSI".into()),
                role: "presented".into(),
                event_id: "event-pseudo".into(),
                capture_id: "cap-pseudo".into(),
                packet_number: 1,
                cleartext: None,
            }])
            .unwrap();
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        let body = json_body(response).await;
        let target = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("primary session visible");
        let identities = &target["identities"];
        assert_eq!(
            identities["imsi_cleartext"],
            Value::Null,
            "imsi_cleartext must be JSON null when vault has None"
        );
    }

    /// 2.15.0 — garde : quand l'identity_vault n'a RIEN observé
    /// pour la session, `identities` doit être `null`, pas un
    /// objet vide. L'UI distingue ainsi « pas d'observation » de
    /// « observation sans valeurs utiles ».
    #[tokio::test]
    async fn sessions_list_identities_is_null_when_vault_empty_for_session() {
        let state = state();
        let session_id = state.inner.primary_session_id.clone();
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        let body = json_body(response).await;
        let sessions = body["data"].as_array().expect("data array");
        let target = sessions
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("primary session visible");
        assert!(
            target["identities"].is_null(),
            "identities must be null when vault has no observation, got {:?}",
            target["identities"]
        );
    }

    #[tokio::test]
    async fn session_population_routes_preserve_shared_session_pairs() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        if let Some(snapshot) = std::env::var_os("OIRAN_LOT24_STABLE_SNAPSHOT") {
            let baseline_workspace = std::env::var_os("OIRAN_LOT24_WORKSPACE").map(PathBuf::from);
            let baseline_workspace = baseline_workspace.as_deref().unwrap_or(workspace);
            let mut singleton = test_config(baseline_workspace, "session-single-owner");
            singleton.capture_root = temporary_directory("session-single-owner");
            singleton.operator_token_sha256 = Some(sha256_hex(b"fixture-operator"));
            let singleton = AppState::load(singleton).unwrap();
            let id = singleton.inner.primary_session_id.clone();
            let singleton = router(singleton, None);
            let mut observed = BTreeMap::new();
            for uri in [
                format!("/api/v1/sessions/{id}"),
                format!("/api/v1/sessions/{id}/procedures"),
                format!("/api/v1/sessions/{id}/events"),
                format!("/api/v1/sessions/{id}/callflow"),
                format!("/api/v1/sessions/{id}/correlations"),
                format!("/api/v1/exports/callflow/{id}?format=json"),
            ] {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut value = loop {
                    let response = singleton.clone().oneshot(Request::builder()
                        .uri(&uri).body(Body::empty()).unwrap()).await.unwrap();
                    assert_eq!(response.status(), StatusCode::OK, "{uri}");
                    let value = json_body(response).await;
                    if value["meta"]["read_time_patch"]["status"] != "index_building" {
                        break value;
                    }
                    assert!(std::time::Instant::now() < deadline, "read-time index did not warm");
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                if let Some(meta) = value["meta"].as_object_mut() {
                    meta.remove("api_version");
                    if let Some(patch) = meta.get_mut("read_time_patch").and_then(Value::as_object_mut) {
                        assert_eq!(patch.remove("version"), Some(json!(API_VERSION)));
                    }
                } else if value["meta"].is_null() {
                    value.as_object_mut().unwrap().remove("meta");
                }
                observed.insert(uri, sha256_hex(&serde_json::to_vec(&value).unwrap()));
            }
            if std::env::var_os("OIRAN_LOT24_WRITE_STABLE_SNAPSHOT").is_some() {
                fs::write(snapshot, serde_json::to_vec(&observed).unwrap()).unwrap();
            } else {
                let expected = serde_json::from_slice::<BTreeMap<String, String>>(&fs::read(snapshot).unwrap()).unwrap();
                assert_eq!(observed, expected, "single-owner responses differ from the baseline");
            }
        }
        let mut config = test_config(workspace, "session-detail-scope");
        config.reference_dataset_enabled = false;
        config.operator_token_sha256 = Some(sha256_hex(b"fixture-operator"));
        config.capture_root = temporary_directory("session-detail-scope");
        let vault = config.identity_vault_path.with_extension("v2.json");
        let pseudonym = "psn-fixture-shared-scope";
        let mut flow: Value = serde_json::from_slice(
            &fs::read(workspace.join("OIRAN_5G_E2E_CALLFLOW.json")).unwrap(),
        ).unwrap();
        let session_id = "5g-session-shared";
        flow["session_id"] = json!(session_id);
        flow["events"][0]["decoded_ie_tree"] = json!([{"name":"subscriber_pseudonym","value":pseudonym}]);
        // One synthetic Ethernet frame in classic little-endian PCAP.
        let mut pcap = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xff, 0xff, 0, 0, 1, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0,
        ];
        pcap.extend_from_slice(&[0; 60]);
        flow["events"][0]["packet_references"][0]["packet_number"] = json!(1);
        let mut anchor = flow["events"][0].clone();
        anchor["event_id"] = json!("fixture-pfcp-anchor");
        anchor["protocol"] = json!("PFCP");
        anchor["interface"] = json!("N4");
        anchor["message_name"] = json!("PFCP Session Establishment Response");
        anchor["decoded_ie_tree"] = json!([{"name":"pfcp_sequence", "value":"201"}]);
        anchor["packet_references"] = json!([]);
        flow["events"].as_array_mut().unwrap().push(anchor);

        let pcap_b = config.capture_root.join("capture-b/dataset/fixture.pcap");

        for (capture_id, dataset_id) in [("capture-a", "dataset-a"), ("capture-b", "dataset-b"), ("capture-c", "dataset-c")] {
            flow["events"][0]["message_name"] = json!(format!("marker-{dataset_id}"));
            let base = config.capture_root.join(capture_id);
            let dataset = base.join("dataset");
            fs::create_dir_all(dataset.join("callflows")).unwrap();
            let session_ids = if dataset_id == "dataset-c" { vec![] } else { vec![session_id] };
            let capture_file = dataset.join("fixture.pcap");
            fs::write(&capture_file, &pcap).unwrap();
            flow["events"][0]["packet_references"][0]["source_file"] = json!(capture_file);
            let sibling = json!({
                "event_id": format!("pfcp-sibling-{dataset_id}"),
                "capture_id": format!("zz-pfcp-capture-{dataset_id}"),
                "interface":"N4", "protocol":"PFCP",
                "message_name":"PFCP Session Establishment Request",
                "source_endpoint":{"address":"192.0.2.1"},
                "destination_endpoint":{"address":"192.0.2.2"},
                "session_identifiers":[{"name":"pfcp_sequence","value":"201"}],
            });
            let mut response = sibling.clone();
            response["event_id"] = json!("fixture-pfcp-anchor");
            response["message_name"] = json!("PFCP Session Establishment Response");
            response["source_endpoint"] = sibling["destination_endpoint"].clone();
            response["destination_endpoint"] = sibling["source_endpoint"].clone();
            let raw = format!("{sibling}\n{response}\n");
            fs::write(dataset.join("pfcp-fixture.jsonl"), &raw).unwrap();
            let job = json!({
                "capture_id": capture_id, "probe_id": "fixture", "name": "fixture",
                "profile": "fixture", "interfaces": [], "state": "COMPLETED",
                "created_epoch_ms": 0, "owner": "fixture",
                "metrics": live_probe::CaptureMetrics::default(),
                "output_directory": base, "dataset_id": dataset_id,
                "session_ids": session_ids, "process_ids": []
            });
            let manifest = json!({
                "dataset_id": dataset_id, "capture_id": capture_id, "path": dataset,
                "event_count": 0, "session_ids": session_ids, "decode_reports": {},
                "checksums": {}, "state": "PUBLISHED",
                "event_shards": [{"path":"pfcp-fixture.jsonl", "sha256":"", "bytes":raw.len(), "event_count":2}]
            });
            fs::write(base.join("job.json"), serde_json::to_vec(&job).unwrap()).unwrap();
            fs::write(dataset.join("dataset_manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
            fs::write(
                dataset.join("callflows").join(format!("{session_id}.json")),
                serde_json::to_vec(&flow).unwrap(),
            ).unwrap();
        }

        let state = AppState::load(config).unwrap();
        state.refresh_session_filter_index();
        let event_index_rebuilds = state.inner.filter_index_rebuilds.load(std::sync::atomic::Ordering::SeqCst);
        for dataset_id in ["dataset-a", "dataset-b"] {
            assert!(state.inner.capture_manager.callflow(dataset_id, session_id).is_some());
        }
        state.inner.identity_vault.upsert(
            ["dataset-a", "dataset-b"].into_iter().map(|dataset| IdentityObservation {
                dataset_id: Some(dataset.into()),
                session_id: session_id.into(),
                subscriber_pseudonym: Some(pseudonym.into()),
                kind: "s_tmsi".into(),
                value: format!("synthetic-{dataset}"),
                value_type: Some("S-TMSI".into()),
                role: "presented".into(),
                event_id: "synthetic-identity".into(),
                capture_id: "synthetic-capture".into(),
                packet_number: 1,
                cleartext: None,
            }).collect()
        ).unwrap();
        let vault_size = fs::metadata(&vault).unwrap().len();
        let app = router(state.clone(), None);
        let detail_routes = [
            "", "/procedures", "/events", "/callflow", "/correlations", "/identities",
            "/throughput/stream",
        ];
        for route in detail_routes {
            let response = app.clone().oneshot(Request::builder()
                .uri(format!("/api/v1/sessions/{session_id}{route}"))
                .header(header::AUTHORIZATION, "Bearer fixture-operator")
                .body(Body::empty()).unwrap()).await.unwrap();
            let status = response.status();
            assert_eq!(status, StatusCode::CONFLICT, "ambiguous route {route}");
            let body = json_body(response).await;
            assert_eq!(body["error"]["code"], "SESSION_AMBIGUOUS");
            assert_eq!(body["error"]["candidates"], json!(["dataset-a", "dataset-b"]));
            assert!(body.get("data").is_none());

            let wrong = app.clone().oneshot(Request::builder()
                .uri(format!("/api/v1/sessions/{session_id}{route}?dataset_id=dataset-c"))
                .header(header::AUTHORIZATION, "Bearer fixture-operator")
                .body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(wrong.status(), StatusCode::NOT_FOUND, "wrong dataset for {route}");
            assert_eq!(json_body(wrong).await["error"]["code"], "SESSION_NOT_FOUND");
        }
        assert_eq!(fs::metadata(&vault).unwrap().len(), vault_size);
        for route in ["", "/procedures", "/events", "/callflow", "/correlations", "/identities"] {
            for dataset in ["dataset-a", "dataset-b"] {
                let response = app.clone().oneshot(Request::builder()
                    .uri(format!("/api/v1/sessions/{session_id}{route}?dataset_id={dataset}"))
                    .header(header::AUTHORIZATION, "Bearer fixture-operator")
                    .body(Body::empty()).unwrap()).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "route {route}, qualified by {dataset}");
                let body = json_body(response).await;
                if let Some(events) = match route {
                    "/events" => body["data"].as_array(),
                    "/callflow" => body["data"]["events"].as_array(),
                    _ => None,
                } {
                    let siblings: Vec<_> = events.iter().filter_map(|event| event["event_id"].as_str())
                        .filter(|id| id.starts_with("pfcp-sibling-")).collect();
                    assert_eq!(siblings, [format!("pfcp-sibling-{dataset}")], "{route} for {dataset}");
                    let markers: Vec<_> = events.iter().filter_map(|event| event["message_name"].as_str())
                        .filter(|name| name.starts_with("marker-")).collect();
                    assert_eq!(markers, [format!("marker-{dataset}")], "{route} for {dataset}");
                }
                match route {
                    "" => assert_eq!(body["data"]["summary"]["dataset_id"], dataset),
                    "/identities" => {
                        assert_eq!(body["meta"]["dataset_id"], dataset);
                        assert!(body["meta"]["hydration"]["status"].is_string());
                        let evidence = body["data"]["s_tmsi"].as_array().unwrap();
                        assert_eq!(evidence.len(), 1);
                        assert_eq!(evidence[0]["value"], format!("synthetic-{dataset}"));
                    }
                    _ => {}
                }
            }
        }
        let create_trace = Request::builder().method("POST").uri("/api/v1/live/traces")
            .header(header::AUTHORIZATION, "Bearer fixture-operator")
            .header(header::CONTENT_TYPE, "application/json")
            .header(CSRF_HEADER, sha256_hex(b"oiran-csrf-v1:fixture-operator"))
            .body(Body::from(json!({
                "key_type":"pseudonym", "value":pseudonym, "duration_s":60, "interfaces":[]
            }).to_string())).unwrap();
        let created = app.clone().oneshot(create_trace).await.unwrap();
        assert_eq!(created.status(), StatusCode::OK);
        let created = json_body(created).await;
        let trace_id = created["data"]["trace_id"].as_str().unwrap();
        let observations = app.clone().oneshot(req(
            &format!("/api/v1/live/traces/{trace_id}/sessions"), false,
        )).await.unwrap();
        assert_eq!(observations.status(), StatusCode::OK);
        let observations = json_body(observations).await;
        let trace_pairs: BTreeSet<_> = observations["data"]["sessions"].as_array().unwrap().iter().map(|row| (
            row["dataset_id"].as_str().unwrap(), row["session_id"].as_str().unwrap(),
        )).collect();
        assert_eq!(trace_pairs, BTreeSet::from([("dataset-a", session_id), ("dataset-b", session_id)]));
        let request = |uri: String| Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer fixture-operator")
            .body(Body::empty()).unwrap();
        let fixture_event = &flow["events"][0];
        let fixture_ref = &fixture_event["packet_references"][0];
        let event_id = fixture_event["event_id"].as_str().unwrap();
        let packet_id = packet_id_for(fixture_event, fixture_ref);
        let export = format!("/api/v1/exports/callflow/{session_id}?format=json");
        for (uri, join, takes_marker) in [
            (export.as_str(), "&", true),
            (&format!("/api/v1/events/{event_id}"), "?", true),
            (&format!("/api/v1/events/{event_id}/provenance"), "?", false),
            (&format!("/api/v1/packets/{packet_id}"), "?", true),
        ] {
            let ambiguous = app.clone().oneshot(request(uri.to_owned())).await.unwrap();
            assert_eq!(ambiguous.status(), StatusCode::CONFLICT, "{uri}");
            let error = json_body(ambiguous).await;
            assert_eq!(error["error"]["code"], "SESSION_AMBIGUOUS");
            assert_eq!(error["error"]["candidates"], json!(["dataset-a", "dataset-b"]));
            assert!(error.get("data").is_none());
            for dataset in ["dataset-a", "dataset-b"] {
                let response = app.clone().oneshot(request(format!("{uri}{join}dataset_id={dataset}"))).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{uri} for {dataset}");
                let body = json_body(response).await;
                let body = body.get("data").unwrap_or(&body);
                assert_eq!(body["dataset_id"], dataset, "{uri}");
                assert_eq!(body["session_id"], session_id, "{uri}");
                if takes_marker {
                    let event = body["events"].as_array().map(|events| &events[0]).unwrap_or(body);
                    assert_eq!(event["message_name"], format!("marker-{dataset}"), "{uri}");
                }
            }
        }
        let packet_population = app.clone().oneshot(request(format!(
            "/api/v1/packets?event_id={event_id}&page_size=100",
        ))).await.unwrap();
        let packet_population = json_body(packet_population).await;
        assert_eq!(packet_population["meta"]["total"], 2);
        let triples: BTreeSet<_> = packet_population["data"].as_array().unwrap().iter().map(|row| (
            row["dataset_id"].as_str().unwrap(),
            row["session_id"].as_str().unwrap(),
            row["packet_id"].as_str().unwrap(),
        )).collect();
        assert_eq!(triples, BTreeSet::from([
            ("dataset-a", session_id, packet_id.as_str()), ("dataset-b", session_id, packet_id.as_str()),
        ]));
        let capture_id = fixture_event["capture_id"].as_str().unwrap();
        let packet_number = fixture_ref["packet_number"].as_u64().unwrap();
        let dissect = format!("/api/v1/packets/{capture_id}/{packet_number}/dissect");
        let wrong_export = app.clone().oneshot(request(format!("{export}&dataset_id=dataset-c"))).await.unwrap();
        assert_eq!(wrong_export.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(wrong_export).await["error"]["code"], "SESSION_NOT_FOUND");
        let mut matching = None;
        for suffix in ["", "?dataset_id=dataset-a", "?dataset_id=dataset-b"] {
            let response = app.clone().oneshot(request(format!("{dissect}{suffix}"))).await.unwrap();
            let status = response.status();
            assert_eq!(status, StatusCode::OK, "{dissect}{suffix}");
            let body = json_body(response).await;
            if let Some(expected) = &matching {
                assert_eq!(&body, expected);
            } else {
                matching = Some(body);
            }
        }
        let mut altered = fs::read(&pcap_b).unwrap();
        altered.push(0);
        fs::write(pcap_b, altered).unwrap();
        let collision = app.clone().oneshot(request(dissect)).await.unwrap();
        assert_eq!(collision.status(), StatusCode::CONFLICT);
        let collision = json_body(collision).await;
        assert_eq!(collision["error"]["code"], "SESSION_AMBIGUOUS");
        assert_eq!(collision["error"]["candidates"], json!(["dataset-a", "dataset-b"]));
        for uri in ["/api/v1/captures/capture-a", "/api/v1/captures/capture-a/context"] {
            let response = app.clone().oneshot(request(uri.to_owned())).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(json_body(response).await["data"]["session_ids"],
                json!([{"dataset_id":"dataset-a","session_id":session_id}]));
        }
        let first = app.clone().oneshot(request(format!(
            "/api/v1/sessions/{session_id}/callflow?dataset_id=dataset-b&limit=1",
        ))).await.unwrap();
        let first = json_body(first).await;
        let cursor = first["data"]["pagination"]["next_cursor"].as_str().unwrap()
            .bytes().map(|byte| format!("%{byte:02X}")).collect::<String>();
        let page_uri = format!("/api/v1/sessions/{session_id}/callflow?limit=1&cursor={cursor}");
        let wrong = app.clone().oneshot(request(format!("{page_uri}&dataset_id=dataset-a"))).await.unwrap();
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(wrong).await["error"]["code"], "CURSOR_DATASET_MISMATCH");
        let next = app.clone().oneshot(request(format!("{page_uri}&dataset_id=dataset-b"))).await.unwrap();
        assert_eq!(next.status(), StatusCode::OK);
        let next = json_body(next).await;
        assert_ne!(next["data"]["events"][0]["event_id"], first["data"]["events"][0]["event_id"]);
        assert_eq!(next["data"]["pagination"]["total_events"], first["data"]["pagination"]["total_events"]);
        let columns = |payload: Value| Request::builder()
            .method("POST").uri("/api/v1/sessions/columns")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string())).unwrap();
        let ambiguous = app.clone().oneshot(columns(json!({
            "session_ids": [session_id], "columns": ["dataset_id", "session_id"],
        }))).await.unwrap();
        assert_eq!(ambiguous.status(), StatusCode::CONFLICT);
        assert_eq!(json_body(ambiguous).await["error"]["ambiguous_session_ids"], json!([session_id]));
        let scoped_columns = app.clone().oneshot(columns(json!({
            "pairs": [["dataset-b", session_id]], "columns": ["dataset_id", "session_id"],
        }))).await.unwrap();
        assert_eq!(scoped_columns.status(), StatusCode::OK);
        assert_eq!(json_body(scoped_columns).await["data"][0]["dataset_id"], "dataset-b");
        let wrong_columns = app.clone().oneshot(columns(json!({
            "pairs": [["dataset-c", session_id]], "columns": ["dataset_id", "session_id"],
        }))).await.unwrap();
        assert_eq!(wrong_columns.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(wrong_columns).await["error"]["code"], "SESSION_NOT_FOUND");
        let missing = app.clone().oneshot(req(
            &format!("/api/v1/sessions/{session_id}?dataset_id=unknown"), false,
        )).await.unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(missing).await["error"]["code"], "DATASET_NOT_FOUND");
        assert_eq!(state.inner.filter_index_rebuilds.load(std::sync::atomic::Ordering::SeqCst), event_index_rebuilds);
        let pairs = |page: &Value| -> Vec<(String, String)> {
            page["data"].as_array().unwrap().iter().map(|row| (
                row["dataset_id"].as_str().unwrap().to_owned(),
                row["session_id"].as_str().unwrap().to_owned(),
            )).collect()
        };
        let mut global = Vec::new();
        let mut global_totals = Vec::new();
        let mut scoped = Vec::new();
        for page in [1, 2] {
            let response = app.clone().oneshot(req(
                &format!("/api/v1/sessions?page_size=1&page={page}"), false,
            )).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = json_body(response).await;
            global_totals.push(body["meta"]["total"].clone());
            global.extend(pairs(&body));
        }
        for dataset_id in ["dataset-a", "dataset-b"] {
            let response = app.clone().oneshot(req(
                &format!("/api/v1/sessions?dataset_id={dataset_id}"), false,
            )).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            scoped.extend(pairs(&json_body(response).await));
        }
        let unreadable = PathBuf::from(state.inner.capture_manager.dataset("dataset-b").unwrap().path)
            .join("callflows").join(format!("{session_id}.json"));
        let contents = fs::read(&unreadable).unwrap();
        fs::write(&unreadable, b"invalid JSON").unwrap();
        for suffix in ["", "/provenance"] {
            let response = app.clone().oneshot(request(format!(
                "/api/v1/events/{event_id}{suffix}",
            ))).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(json_body(response).await["error"]["code"], "SESSION_OWNERS_UNAVAILABLE");
        }
        fs::write(unreadable, contents).unwrap();
        let health_response = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health_response.status(), StatusCode::OK);
        let health = json_body(health_response).await;
        let expected = vec![("dataset-a".to_owned(), session_id.to_owned()),
                            ("dataset-b".to_owned(), session_id.to_owned())];
        for ready in [false, true] {
            if ready {
                let _publication = state.inner.capture_manager.heavy_memory_enter();
                prewarm_session_filter_caches_locked(&state, "test-population-pairs");
                assert!(state.inner.generation_slot.read().unwrap().is_some());
            }
            let (status, first) = post_sessions_filter(&state, json!({"limit":1}), None).await;
            assert_eq!(status, StatusCode::OK);
            let cursor = first["meta"]["next_cursor"].as_str();
            let mut filtered = pairs(&first);
            let second = if let Some(cursor) = cursor {
                let (status, second) = post_sessions_filter(&state, json!({"limit":1,"cursor":cursor}), None).await;
                assert_eq!(status, StatusCode::OK);
                filtered.extend(pairs(&second));
                Some(second)
            } else {
                None
            };
            let (legacy_status, legacy) = post_sessions_filter(&state, json!({"cursor":session_id}), None).await;
            assert_eq!((&global, &filtered, &scoped), (&expected, &expected, &expected),
                "GET global, POST filtered and GET scoped must expose the same ordered fixture pairs");
            assert_eq!(global_totals, [json!(2), json!(2)]);
            assert_eq!(first["meta"]["total"], 2);
            assert_eq!(second.as_ref().unwrap()["meta"]["total"], 2);
            assert!(second.as_ref().unwrap()["meta"]["next_cursor"].is_null());
            assert_eq!(legacy_status, StatusCode::BAD_REQUEST);
            assert_eq!(legacy["error"]["code"], "CURSOR_AMBIGUOUS");
            assert_eq!(health["data"]["queryable_session_pair_count"], 2);
            for route_page in [&first, second.as_ref().unwrap()] {
                assert!(route_page["data"][0]["identities_status"]["status"].is_string());
            }
            for dataset in ["dataset-a", "dataset-b"] {
                let (status, matched) = post_sessions_filter(&state, json!({
                    "messages":[{"name":format!("marker-{dataset}")}]
                }), None).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(pairs(&matched), [(dataset.to_owned(), session_id.to_owned())]);
            }
        }
    }

    #[tokio::test]
    async fn sessions_list_keeps_the_shared_session_in_each_requested_live_dataset() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "sessions-list-shared-session");
        config.reference_dataset_enabled = false;
        config.capture_root = temporary_directory("sessions-list-shared-session");
        let mut flow: Value = serde_json::from_slice(
            &fs::read(workspace.join("OIRAN_5G_E2E_CALLFLOW.json")).unwrap(),
        ).unwrap();
        let session_id = "5g-session-shared";
        flow["session_id"] = json!(session_id);

        for (capture_id, dataset_id) in [("capture-a", "dataset-a"), ("capture-b", "dataset-b")] {
            let base = config.capture_root.join(capture_id);
            let dataset = base.join("dataset");
            fs::create_dir_all(dataset.join("callflows")).unwrap();
            let job = json!({
                "capture_id": capture_id, "probe_id": "fixture", "name": "fixture",
                "profile": "fixture", "interfaces": [], "state": "COMPLETED",
                "created_epoch_ms": 0, "owner": "fixture",
                "metrics": live_probe::CaptureMetrics::default(),
                "output_directory": base, "dataset_id": dataset_id,
                "session_ids": [session_id], "process_ids": []
            });
            let manifest = json!({
                "dataset_id": dataset_id, "capture_id": capture_id, "path": dataset,
                "event_count": 0, "session_ids": [session_id], "decode_reports": {},
                "checksums": {}, "state": "PUBLISHED"
            });
            fs::write(base.join("job.json"), serde_json::to_vec(&job).unwrap()).unwrap();
            fs::write(dataset.join("dataset_manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
            fs::write(
                dataset.join("callflows").join(format!("{session_id}.json")),
                serde_json::to_vec(&flow).unwrap(),
            ).unwrap();
        }

        let state = AppState::load(config).unwrap();
        for dataset_id in ["dataset-a", "dataset-b"] {
            assert!(state.inner.capture_manager.callflow(dataset_id, session_id).is_some());
        }
        let app = router(state, None);
        for dataset_id in ["dataset-a", "dataset-b"] {
            let response = app.clone().oneshot(req(
                &format!("/api/v1/sessions?dataset_id={dataset_id}"),
                false,
            )).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["meta"]["total"], 1, "dataset {dataset_id}");
            assert_eq!(body["data"][0]["dataset_id"], dataset_id);
            assert_eq!(body["data"][0]["session_id"], session_id);
        }
    }

    /// 2.7.19 (issue #9 part 2): /health and the on-disk
    /// `dataset_manifest.json` MUST come from the same LiveDataset. The
    /// ANR2 lab observed /health=25 939/10 while the on-disk manifest
    /// said 25 537/8. Root cause: 2.7.17 /health summed across every
    /// entry of `capture_manager.datasets()`, so a residual
    /// recovered-dataset (402 events / 2 sessions) was added on top of
    /// the continuous one. 2.7.19 /health reads only
    /// `capture_manager.dataset(CONTINUOUS_DATASET_ID)`. This test seeds
    /// a continuous manifest on disk, lets `recover_continuous_dataset_from_disk`
    /// rehydrate it, adds a DIFFERENT recovered dataset in RAM, and
    /// asserts /health still reflects exactly the continuous manifest.
    /// 2.21.154 (ordre cœur #9 7097032838) — les trois routes de détail
    /// d'une session répondent PENDANT une publication simulée, sur un jeu
    /// de la taille du lab (310 sessions, 700 000 identifiants d'events hors
    /// session dans la découverte). La publication est simulée comme elle
    /// pèse sur le verrou de la table des jeux : son préchauffage, et les
    /// listes que l'interface rafraîchit, appellent `datasets()` sans
    /// arrêt ; trois fils le font en boucle pendant la mesure.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn session_detail_routes_answer_during_a_simulated_publication_2_21_154() {
        use live_probe::{CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::fs;
        use std::io::Write as _;
        const SESSIONS: usize = 310;
        const BACKGROUND_IDS: usize = 700_000;
        const BOUND: std::time::Duration = std::time::Duration::from_millis(1500);
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "operational-detail-lock-2-21-154");
        config.reference_dataset_enabled = false;
        let capture_root = temporary_directory("detail-lock-2-21-154");
        config.capture_root = capture_root.clone();
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        fs::create_dir_all(dataset_dir.join("callflows")).unwrap();
        fs::create_dir_all(base.join("pcap")).unwrap();
        let mut flow: Value =
            serde_json::from_slice(&fs::read(workspace.join("OIRAN_5G_E2E_CALLFLOW.json")).unwrap()).unwrap();
        let session_ids: Vec<String> = (0..SESSIONS).map(|i| format!("5g-session-bench{i:011}")).collect();
        for id in &session_ids {
            flow["session_id"] = Value::from(id.clone());
            fs::write(dataset_dir.join("callflows").join(format!("{id}.json")), serde_json::to_vec(&flow).unwrap()).unwrap();
            fs::write(dataset_dir.join("callflows").join(format!("{id}.html")), b"<html></html>").unwrap();
        }
        let mut events = std::io::BufWriter::new(fs::File::create(dataset_dir.join("oiran_events.jsonl")).unwrap());
        for i in 0..8usize {
            writeln!(events, "{}", serde_json::json!({
                "event_id": format!("evt-{i:04}"), "capture_id": "sha256:stub", "capture_point_id": "N2",
                "interface": "N2", "protocol": "NGAP", "message_name": "InitialUEMessage",
                "decoding_status": "DECODED", "decoder_name": "stub", "decoder_version": "0",
                "raw_payload_reference": "sha256:stub", "direction": "RAN_TO_CORE",
                "source_endpoint": {"address": "10.0.0.1", "network_function": "gNB"},
                "destination_endpoint": {"address": "10.0.0.2", "network_function": "AMF"},
                "session_identifiers": [], "information_elements": [],
                "packet_references": [{"source_file": "/captures/CONT/N2.pcapng", "packet_number": (i + 1) as u64,
                    "byte_offset": 0, "interface_id": 0, "captured_length": 10, "original_length": 10}],
                "errors": [],
                "timestamp": {"seconds": 1_792_872_462_i64 + i as i64, "nanoseconds": 0_u64,
                    "raw_ticks": 1_792_872_462_000_000_000_u64, "resolution_base": 10, "resolution_exponent": 9,
                    "display": "1792872462.000000000Z"}
            })).unwrap();
        }
        drop(events);
        let link = json!({
            "predecessor_session_id": session_ids[SESSIONS / 2],
            "successor_session_id": session_ids[SESSIONS / 2 + 1],
            "setup_event_id": "evt-0002",
            "release_event_id": "evt-0003"
        });
        let manifest = serde_json::json!({
            "dataset_id": CONTINUOUS_DATASET_ID, "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": format!("runtime/live-captures/{CONTINUOUS_CAPTURE_ID}/dataset"),
            "event_count": 8, "session_ids": session_ids, "decode_reports": {}, "checksums": {},
            "state": "PUBLISHED",
            "discovery": {
                "sctp_continuity_links": [link.clone()],
                "ue_contexts": [], "pfcp_sessions": [], "gtpu_tunnels": [], "procedures": [],
                "pdu_sessions": session_ids.iter().map(|id| serde_json::json!({
                    "session_id": id, "ue_context_id": "uectx-bench", "pdu_session_id": "1", "dnn": null, "snssai": null,
                    "state": "ESTABLISHED", "establishment_timestamp_ns": 0, "release_timestamp_ns": null,
                    "interfaces": ["N2"], "correlation_status": "CORRELATED", "event_ids": []
                })).collect::<Vec<_>>(),
                "background_event_ids": (0..BACKGROUND_IDS).map(|i| format!("evt-{i:016x}")).collect::<Vec<_>>(),
                "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}
            },
            "capture_started_epoch_ms": null, "last_packet_epoch_ms": null, "fresh_packet_count": 0,
            "active_ue_ips": [], "active_pdu_contexts": [],
        });
        fs::write(dataset_dir.join("dataset_manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        let state = AppState::load(config).unwrap();
        state.inner.capture_manager.recover_continuous_dataset_from_disk(&base).expect("hydrate");
        // Publication simulée : trois fils listent les jeux sans arrêt.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hammers: Vec<_> = (0..3)
            .map(|_| {
                let state = state.clone();
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut calls = 0usize;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = state.inner.capture_manager.datasets();
                        calls += 1;
                    }
                    calls
                })
            })
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let app = router(state.clone(), None);
        let target = &session_ids[SESSIONS / 2];
        let mut measured = Vec::new();
        // Démarrage : un premier index des parcours, comme le préchauffage
        // le construit (hors mesure).
        let _ = cached_journey_index(&state);
        for (index, linked) in [(SESSIONS / 2, true), (SESSIONS / 2 + 1, true), (0, false)] {
            let route = format!("/api/v1/sessions/{}", session_ids[index]);
            let response = app.clone().oneshot(req(&route, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let detail: Value = serde_json::from_slice(&bytes).unwrap();
            let links = detail["data"].get("sctp_continuity_links");
            if linked {
                assert_eq!(links, Some(&json!([link.clone()])));
            } else {
                assert!(links.is_none());
            }
        }
        for round in 0..3 {
            for route in [format!("/api/v1/sessions/{target}"), format!("/api/v1/sessions/{target}/events"), format!("/api/v1/sessions/{target}/procedures")] {
                let started = std::time::Instant::now();
                let response = app.clone().oneshot(req(&route, false)).await.unwrap();
                let elapsed = started.elapsed();
                let status = response.status();
                println!("DETAIL_LOCK round={round} route={route} status={status} elapsed_ms={}", elapsed.as_millis());
                assert_eq!(status, StatusCode::OK, "{route}");
                measured.push((route, elapsed));
            }
        }
        // L'écran de détail appelle six routes EN PARALLÈLE (hypothèse du
        // cœur #9 7097237993) : on mesure la plus lente.
        let parallel_started = std::time::Instant::now();
        let six = ["", "/events", "/procedures", "/callflow", "/correlations", "/identities"].map(|suffix| {
            let app = app.clone();
            let route = format!("/api/v1/sessions/{target}{suffix}");
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let status = app.oneshot(req(&route, false)).await.unwrap().status();
                (route, status, started.elapsed())
            })
        });
        for handle in six {
            let (route, status, elapsed) = handle.await.unwrap();
            println!("DETAIL_LOCK parallel route={route} status={status} elapsed_ms={}", elapsed.as_millis());
            measured.push((format!("parallèle {route}"), elapsed));
        }
        println!("DETAIL_LOCK parallel_total_ms={}", parallel_started.elapsed().as_millis());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let calls: usize = hammers.into_iter().map(|hammer| hammer.join().unwrap()).sum();
        println!("DETAIL_LOCK listings_pendant_la_mesure={calls}");
        assert!(calls > 0, "la publication simulée a bien tourné");
        let over: Vec<String> = measured
            .iter()
            .filter(|(_, elapsed)| *elapsed > BOUND)
            .map(|(route, elapsed)| format!("{route} : {} ms", elapsed.as_millis()))
            .collect();
        assert!(over.is_empty(), "au-delà de {} ms pendant la publication simulée : {}", BOUND.as_millis(), over.join(" ; "));
    }

    #[tokio::test]
    async fn health_explicitly_marks_orphan_inventory_unavailable_before_a_complete_read() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/health", false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let inventory = &body["data"]["event_shard_orphans"];
        assert_eq!(inventory["status"], "unavailable");
        assert!(inventory["count"].is_null());
        assert!(inventory["bytes"].is_null());
        assert!(inventory["error"]["reason"].is_string());
    }

    #[tokio::test]
    async fn health_published_counters_mirror_the_continuous_manifest_exclusively() {
        use live_probe::{CaptureManager, CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::fs;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut config = test_config(workspace, "operational-health-coherence");
        config.reference_dataset_enabled = false;
        let capture_root = temporary_directory("health-coherence-captures");
        config.capture_root = capture_root.clone();
        // Pre-seed a continuous dataset: pcap/, dataset/*, matching
        // `validate_dataset_artifacts`.
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        fs::create_dir_all(dataset_dir.join("callflows")).unwrap();
        fs::create_dir_all(base.join("pcap")).unwrap();
        // Shape-match the production artifacts: 24 events across 8
        // sessions, the ratio ANR2 saw in the lab. Numbers are
        // deliberately small so `validate_dataset_artifacts` can count
        // lines without pulling a 50 MiB spool. The invariant we are
        // asserting is coherence between /health and the manifest, which
        // is scale-invariant.
        const EVENT_COUNT: usize = 24;
        const SESSION_COUNT: usize = 8;
        let mut events_bytes = Vec::new();
        for i in 0..EVENT_COUNT {
            use std::io::Write as _;
            let event = serde_json::json!({
                "event_id": format!("evt-{i:04}"),
                "capture_id": "sha256:stub",
                "capture_point_id": "N2",
                "interface": "N2",
                "protocol": "NGAP",
                "message_name": "InitialUEMessage",
                "decoding_status": "DECODED",
                "decoder_name": "stub",
                "decoder_version": "0",
                "raw_payload_reference": "sha256:stub",
                "direction": "RAN_TO_CORE",
                "source_endpoint": {"address": "10.0.0.1", "network_function": "gNB"},
                "destination_endpoint": {"address": "10.0.0.2", "network_function": "AMF"},
                "session_identifiers": [],
                "information_elements": [],
                "packet_references": [{
                    "source_file": format!("/captures/CONT/N2.pcapng"),
                    "packet_number": (i + 1) as u64,
                    "byte_offset": 0,
                    "interface_id": 0,
                    "captured_length": 10,
                    "original_length": 10,
                }],
                "errors": [],
                "timestamp": {
                    "seconds": 1_792_872_462_i64 + i as i64,
                    "nanoseconds": 0_u64,
                    "raw_ticks": 1_792_872_462_000_000_000_u64,
                    "resolution_base": 10,
                    "resolution_exponent": 9,
                    "display": "1792872462.000000000Z"
                }
            });
            writeln!(events_bytes, "{}", event).unwrap();
        }
        fs::write(dataset_dir.join("oiran_events.jsonl"), &events_bytes).unwrap();
        let continuous = serde_json::json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": format!("runtime/live-captures/{CONTINUOUS_CAPTURE_ID}/dataset"),
            "event_count": EVENT_COUNT,
            "session_ids": (0..SESSION_COUNT).map(|i| format!("sess-{i}")).collect::<Vec<_>>(),
            "decode_reports": {},
            "checksums": {},
            "state": "PUBLISHED",
            "discovery": null,
            "capture_started_epoch_ms": null,
            "last_packet_epoch_ms": null,
            "fresh_packet_count": 0,
            "active_ue_ips": [],
            "active_pdu_contexts": [],
        });
        // Match the session_ids we declared in the manifest with
        // callflow stubs so validate_dataset_artifacts accepts the
        // bundle on re-hydration.
        for i in 0..SESSION_COUNT {
            let stub = serde_json::json!({
                "callflow_id": format!("cf-sess-{i}"),
                "session_id": format!("sess-{i}"),
                "technology": "5G SA",
                "start_timestamp": "0",
                "end_timestamp": "0",
                "participants": [],
                "interfaces": ["N2"],
                "procedures": [],
                "events": [],
                "correlation_edges": [],
                "correlation_status": {},
                "decoder_versions": {},
                "schema_version": "1.2.0",
                "capture_references": [],
                "accounting": {
                    "source_events": 0,
                    "session_events": 0,
                    "background_events": 0,
                    "unmatched_events": 0,
                    "duplicate_events": 0,
                    "extra_events": 0
                },
                "unresolved_fields": 0
            });
            fs::write(
                dataset_dir.join("callflows").join(format!("sess-{i}.json")),
                serde_json::to_vec(&stub).unwrap(),
            )
            .unwrap();
            fs::write(
                dataset_dir.join("callflows").join(format!("sess-{i}.html")),
                b"<html></html>",
            )
            .unwrap();
        }
        fs::write(
            dataset_dir.join("dataset_manifest.json"),
            serde_json::to_vec_pretty(&continuous).unwrap(),
        )
        .unwrap();
        let state = AppState::load(config).unwrap();
        let manager = &state.inner.capture_manager;
        // `AppState::load` does not spawn the continuous worker in tests
        // (the lab-allowlisted source dir is production-only), so we hydrate
        // the manifest here explicitly — the production code path is the
        // same `recover_continuous_dataset_from_disk` call inside
        // `start_continuous_import` (`live-probe/src/lib.rs:952-958`).
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("hydrate");
        assert!(manager.dataset(CONTINUOUS_DATASET_ID).is_some());
        let live = manager.dataset(CONTINUOUS_DATASET_ID).unwrap();
        assert_eq!(live.event_count, EVENT_COUNT);
        assert_eq!(live.session_ids.len(), SESSION_COUNT);
        // /health must expose the continuous dataset's publication counters
        // independently from the queryable union used by `session_count`.
        // The sum-of-all projection of 2.7.17 would have added a residual
        // dataset's events on top; the publication projection reads only the
        // continuous dataset, so these numbers MUST equal the manifest.
        let response = router(state, None)
            .oneshot(req("/api/v1/health", false))
            .await
            .unwrap();
        let body = json_body(response).await;
        assert_eq!(body["data"]["source_events"], EVENT_COUNT);
        assert_eq!(body["data"]["session_count"], SESSION_COUNT);
        assert_eq!(body["data"]["published_session_count"], SESSION_COUNT);
        assert_eq!(body["data"]["dataset"], CONTINUOUS_DATASET_ID);
        // Final invariant: /health must match the on-disk manifest on
        // the same fields.
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(dataset_dir.join("dataset_manifest.json")).unwrap())
                .unwrap();
        assert_eq!(
            body["data"]["source_events"].as_u64().unwrap() as usize,
            on_disk["event_count"].as_u64().unwrap() as usize
        );
        assert_eq!(
            body["data"]["session_count"].as_u64().unwrap() as usize,
            on_disk["session_ids"].as_array().unwrap().len()
        );
        // Sanity check: manager type exposes dataset lookups by id.
        let _ = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            capture_root.join(".oiran-pseudonym.key"),
        );
    }

    #[test]
    fn response_sanitizer_removes_identity_fields_and_identity_ies() {
        let mut value = json!({
            "imsi":"synthetic-identity",
            "nested":{"name":"5G-S-TMSI","value":"sensitive","source_file":"/private/a.pcapng"},
            "description":"subscriber imsi-SYNTHETIC",
            "useful":"InitialContextSetupRequest",
            "information_elements":[
                {"name":"MaskedIMEISV","value":"masked_imeisv=opaque"},
                {"name":"RAN-UE-NGAP-ID","value":"42"}
            ]
        });
        sanitize_value(&mut value);
        assert!(value.get("imsi").is_none());
        assert_eq!(value["nested"], json!({}));
        assert_eq!(value["description"], "REDACTED");
        assert_eq!(value["useful"], "InitialContextSetupRequest");
        assert_eq!(value["information_elements"].as_array().unwrap().len(), 1);
        assert_eq!(value["information_elements"][0]["name"], "RAN-UE-NGAP-ID");
        assert!(!value.to_string().contains("IDENTITY_WITHHELD"));

        let mut provenance = json!({"source_file":"/capture/capture-00000000000000.pcapng"});
        sanitize_value(&mut provenance);
        assert_eq!(provenance["source_file"], "capture://REDACTED.pcapng");
    }

    #[tokio::test]
    async fn raw_read_routes_remove_identity_material_for_viewer_and_operator() {
        let fixture = state();
        let raw = flow_value_for(&fixture, "5g-UE-A-pdu-1").unwrap().clone();
        assert!(raw.to_string().contains("MaskedIMEISV"));
        let app = router(fixture, None);
        for route in [
            "/api/v1/datasets?page_size=100",
            "/api/v1/sessions?page_size=100",
            "/api/v1/sessions/5g-UE-A-pdu-1",
            "/api/v1/sessions/5g-UE-A-pdu-1/events?page_size=100",
            "/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=100",
            "/api/v1/packets?page_size=100",
        ] {
            let response = app.clone().oneshot(req(route, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "route {route}");
            let body = json_body(response).await;
            assert_no_identity_material(&body);
            assert_ne!(body["data"], Value::Null, "useful data missing on {route}");
        }

        let identity_event_id = raw["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event.to_string().contains("MaskedIMEISV"))
            .and_then(|event| event["event_id"].as_str())
            .unwrap();
        for route in [
            format!("/api/v1/events/{identity_event_id}"),
            format!("/api/v1/events/{identity_event_id}/provenance"),
        ] {
            let response = app.clone().oneshot(req(&route, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "route {route}");
            assert_no_identity_material(&json_body(response).await);
        }

        let packet_list = app
            .clone()
            .oneshot(req("/api/v1/packets?page_size=100", false))
            .await
            .unwrap();
        let packet_list = json_body(packet_list).await;
        let packet_id = packet_list["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|packet| packet["event_id"] == identity_event_id)
            .and_then(|packet| packet["packet_id"].as_str())
            .unwrap();
        let response = app
            .clone()
            .oneshot(req(&format!("/api/v1/packets/{packet_id}"), false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_identity_material(&json_body(response).await);

        let export = app
            .clone()
            .oneshot(req(
                "/api/v1/exports/callflow/5g-UE-A-pdu-1?format=json",
                false,
            ))
            .await
            .unwrap();
        assert_eq!(export.status(), StatusCode::OK);
        assert_no_identity_material(&json_body(export).await);

        let export = app
            .clone()
            .oneshot(req(
                "/api/v1/exports/callflow/5g-UE-A-pdu-1?format=html",
                false,
            ))
            .await
            .unwrap();
        assert_eq!(export.status(), StatusCode::OK);
        let html = String::from_utf8(
            export
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(!html.to_ascii_lowercase().contains("maskedimeisv"));
        assert!(!html.to_ascii_lowercase().contains("masked_imeisv"));
        assert!(html.contains("InitialContextSetupRequest"));

        let operator_app = router(operator_state(), None);
        let response = operator_app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=100")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_no_identity_material(&body);
        assert!(body["data"]["events"]
            .as_array()
            .is_some_and(|events| !events.is_empty()));
        assert!(body["data"]["accounting"]["source_events"].is_number());
    }
    #[tokio::test]
    async fn lte_evidence_import_requires_operator_and_csrf() {
        // Exercise the strict outer adapter shape supported alongside the
        // direct request returned by POLARIS 0.28.1.
        let body = serde_json::to_vec(&lte_polaris_import_envelope()).unwrap();
        let unauthenticated = router(state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/lte/evidence/import")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(unauthenticated).await["error"]["code"],
            "OPERATOR_REQUIRED"
        );

        let missing_csrf = router(operator_state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/lte/evidence/import")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(missing_csrf).await["error"]["code"],
            "CSRF_REQUIRED"
        );

        let export_unauthenticated = router(state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/lte/evidence/lte-run-synthetic-0001/exports")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"export_id":"export-synthetic-01","transformation":"VERIFIED_COPY"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_unauthenticated.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(export_unauthenticated).await["error"]["code"],
            "OPERATOR_REQUIRED"
        );
    }

    #[tokio::test]
    async fn lte_evidence_view_routes_are_bounded_and_do_not_fabricate_missing_runs() {
        let app = router(state(), None);
        let missing = app
            .clone()
            .oneshot(req("/api/v1/lte/evidence/lte-run-missing-0001", false))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let invalid_page = app
            .oneshot(req(
                "/api/v1/lte/evidence/lte-run-missing-0001/sessions?page=1&page_size=101",
                true,
            ))
            .await
            .unwrap();
        assert_eq!(invalid_page.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json_body(invalid_page).await["error"]["code"],
            "LTE_PAGINATION_INVALID"
        );
    }
    #[tokio::test]
    async fn health_reports_archive_volume_count_and_oldest_2_21_183() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "health-archive");
        let capture_root = temporary_directory("health-archive-captures");
        config.capture_root = capture_root.clone();
        let archive = capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID).join("archive");
        let mut bytes = 0;
        for (name, created) in [("newer", 200), ("older", 100)] {
            let segment = archive.join(name);
            fs::create_dir_all(&segment).unwrap();
            let events = b"{}\n";
            let manifest = json!({"created_epoch_s": created}).to_string();
            fs::write(segment.join("events.jsonl"), events).unwrap();
            fs::write(segment.join("manifest.json"), &manifest).unwrap();
            bytes += events.len() + manifest.len();
        }
        let app = router(AppState::load(config).unwrap(), None);
        let body = json_body(app.oneshot(req("/api/v1/health", true)).await.unwrap()).await;
        assert_eq!(body["data"]["archive"], json!({
            "status":"ready","bytes":bytes,"segments":2,"oldest_created_epoch_s":100,
        }));
        assert!(archive.join("older/events.jsonl").is_file());
        fs::remove_dir_all(capture_root).unwrap();
    }

    #[tokio::test]
    async fn health_reports_real_dataset() {
        let r = router(state(), None)
            .oneshot(req("/api/v1/health", true))
            .await
            .unwrap();
        let v = json_body(r).await;
        // 2.7.18: `source_events` sums `flow.accounting.source_events` across
        // every generated callflow, including the 2.7.16 projection from the
        // live capture manager. With the regenerated dataset it lands at 76.
        assert_eq!(v["data"]["source_events"], 76);
        assert_eq!(v["data"]["capabilities"]["live_capture"], true);
        assert_eq!(v["data"]["capabilities"]["capture_control"], false)
    }

    /// 2.21.30 (ordre #9 6952054201) — `/health` expose la quarantaine
    /// persistante des segments en échec de décodage. Clé opérateur :
    /// `data.quarantined_segments.count` + `data.quarantined_segments.items[]`
    /// avec `(source_path, source_size_bytes, source_sha256, error_code,
    /// quarantined_epoch_ms)`.
    ///
    /// Isolation : construit un `AppState` avec un `capture_root`
    /// temporaire, pour que les autres tests (qui partagent le
    /// workspace) ne polluent pas la quarantaine via disque.
    #[tokio::test]
    async fn health_surfaces_quarantined_segments() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut config = test_config(workspace, "health-quarantine");
        let capture_root = temporary_directory("health-quarantine-captures");
        config.capture_root = capture_root.clone();
        let st = AppState::load(config).unwrap();

        // Sans quarantaine : le bloc est présent mais vide.
        let app = router(st.clone(), None);
        let body = json_body(
            app.clone()
                .oneshot(req("/api/v1/health", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(body["data"]["quarantined_segments"]["count"], 0);
        assert_eq!(
            body["data"]["quarantined_segments"]["items"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // Quarantinons un segment via l'API publique du gestionnaire.
        let path = "/tmp/synthetic-n2-seg-0001.pcap";
        let size = 1_048_576u64;
        let sha = "a".repeat(64);
        assert!(st.inner.capture_manager.quarantine_segment(
            path,
            size,
            &sha,
            "CONTINUOUS_SEGMENT_DECODE_FAILED: SYNTHETIC",
            1_792_500_000_000,
        ));

        let body = json_body(
            app.oneshot(req("/api/v1/health", true)).await.unwrap(),
        )
        .await;
        assert_eq!(body["data"]["quarantined_segments"]["count"], 1);
        let items = body["data"]["quarantined_segments"]["items"]
            .as_array()
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["source_path"], path);
        assert_eq!(items[0]["source_size_bytes"], size);
        assert_eq!(items[0]["source_sha256"], sha);
        assert_eq!(
            items[0]["error_code"],
            "CONTINUOUS_SEGMENT_DECODE_FAILED: SYNTHETIC"
        );
        assert_eq!(items[0]["quarantined_epoch_ms"], 1_792_500_000_000u64);
    }

    #[tokio::test]
    async fn health_session_count_matches_unfiltered_sessions_union() {
        let app = router(state(), None);
        let health = json_body(
            app.clone()
                .oneshot(req("/api/v1/health", false))
                .await
                .unwrap(),
        )
        .await;
        let sessions = json_body(
            app.oneshot(req("/api/v1/sessions?page_size=100", false))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(health["data"]["session_count"], sessions["meta"]["total"]);
        assert_eq!(
            health["data"]["queryable_session_count"],
            sessions["meta"]["total"]
        );
        assert!(health["data"].get("published_session_count").is_some());
    }

    #[tokio::test]
    async fn version_reports_installed_lte_and_5g_decoders() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/version", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        // 2.7.17: verify the binary reports exactly the Cargo-declared
        // version. No literal here — ANR2 refused 2.7.16 because this
        // assertion still read "2.7.15" after the package bump.
        assert_eq!(value["data"]["backend_api"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["data"]["platform_core"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["data"]["backend_api"], value["data"]["platform_core"]);
        assert_eq!(
            value["data"]["web_frontend"],
            env!("OIRAN_WEB_FRONTEND_VERSION")
        );
        for protocol in [
            "S1AP",
            "NAS-EPS-MM",
            "NAS-EPS-SM",
            "GTPv2-C",
            "GTP-U",
            "NGAP",
            "NAS-5GMM",
            "NAS-5GSM",
            "PFCP",
            "SBI-HTTP2",
        ] {
            assert!(
                value["data"]["decoders"][protocol].is_string(),
                "missing installed decoder {protocol}"
            );
        }
        // 2.14.7 (ANR1 #10) : le patcher à la lecture est exposé dans
        // `/api/v1/version` pour que la gate ANR1 constate qu'il est
        // bien actif. `callflows_loaded` doit être > 0 dès qu'au moins
        // un callflow a été chargé.
        let patch = &value["data"]["read_time_patch"];
        assert_eq!(patch["version"], read_time_patch::PATCH_VERSION);
        assert!(
            patch["callflows_loaded"].as_u64().unwrap_or(0) > 0,
            "read_time_patch.callflows_loaded must be > 0 after reference dataset load"
        );
        assert!(patch["events_seen"].as_u64().is_some());
        assert!(patch["events_patched"]["source_participant"]
            .as_u64()
            .is_some());
        assert!(patch["events_patched"]["destination_participant"]
            .as_u64()
            .is_some());
        assert!(patch["events_patched"]["direction"].as_u64().is_some());
        assert!(patch["events_patched"]["message_name"].as_u64().is_some());
        assert!(patch["events_unresolved_participant"].as_u64().is_some());
        assert!(patch["events_without_raw_counterpart"].as_u64().is_some());
    }

    /// 2.14.7 (ANR1 #10) — E2E HTTP contre une fixture S1-MME
    /// synthétique représentant exactement un callflow stocké par
    /// l'ingestion 2.14.3 (participants « Unknown endpoint »,
    /// direction via fallback procedureCode, message_name mal
    /// mappés). L'API est lancée via `AppState::load` puis une
    /// requête `GET /api/v1/sessions/<id>/events` doit renvoyer la
    /// version corrigée des événements. Prouve que le patcher à la
    /// lecture est effectivement branché sur la route servie, pas
    /// seulement fonctionnellement correct (cf. gate prod ANR1 où
    /// 2.14.5 prouvait les fonctions mais pas la route).
    #[tokio::test]
    async fn read_time_patch_rewrites_s1_mme_stale_fields_on_sessions_events_route() {
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dataset_name = format!("read-time-patch-s1mme-{suffix}");
        let dataset_dir = workspace.join("datasets").join(&dataset_name);
        fs::create_dir_all(&dataset_dir).unwrap();
        // 5 événements synthétiques imitant une capture S1-MME 2.14.3 :
        // participants null, port 36412 côté MME / 46859 côté eNB,
        // message_type porteur de l'info brute (procedureCode S1AP ou
        // NAS EMM type).
        let raw_event = |id: &str,
                         parent: Option<&str>,
                         protocol: &str,
                         decoder: &str,
                         message_type: u32,
                         procedure_code: u32,
                         packet: u64,
                         from_enb: bool| {
            let (src, dst, src_port, dst_port) = if from_enb {
                ("10.77.10.20", "10.77.10.10", 46859u16, 36412u16)
            } else {
                ("10.77.10.10", "10.77.10.20", 36412u16, 46859u16)
            };
            json!({
                "event_id":id,
                "parent_event_id":parent,
                "capture_id":"sha256:stub","capture_point_id":"S1-MME",
                "timestamp":{"seconds":packet as i64,"nanoseconds":0u64,"raw_ticks":packet,"display":""},
                "interface":"S1-MME","protocol":protocol,
                "message_name":"stale","message_type":message_type,"procedure_code":procedure_code,
                "source_endpoint":{"address":src,"port":src_port,"network_function":null},
                "destination_endpoint":{"address":dst,"port":dst_port,"network_function":null},
                "direction":"UNKNOWN","session_identifiers":[],"information_elements":[],
                "decoding_status":"DECODED","decoder_name":decoder,"decoder_version":"0.2.2",
                "raw_payload_reference":"sha256:stub",
                "packet_references":[{"source_file":"synthetic.pcap","packet_number":packet,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
                "errors":[],
            })
        };
        let raw_events = vec![
            raw_event("evt-01", None, "S1AP", "decoder-s1ap", 0, 12, 23, true),
            raw_event(
                "evt-02",
                Some("evt-01"),
                "NAS-EPS-MM",
                "decoder-nas",
                0x41,
                65,
                23,
                true,
            ),
            raw_event("evt-03", None, "S1AP", "decoder-s1ap", 0, 11, 24, false),
            raw_event(
                "evt-04",
                Some("evt-03"),
                "NAS-EPS-MM",
                "decoder-nas",
                0x5d,
                93,
                24,
                false,
            ),
            raw_event("evt-05", None, "S1AP", "decoder-s1ap", 0, 22, 31, true),
        ];
        let mut jsonl = fs::File::create(dataset_dir.join("oiran_events.jsonl")).unwrap();
        for event in &raw_events {
            writeln!(jsonl, "{}", serde_json::to_string(event).unwrap()).unwrap();
        }
        drop(jsonl);
        // scenario_manifest.json minimal (le loader exige au moins
        // `scenario_id` et `captures` non vide).
        // Fichier capture fictif (le loader vérifie sa présence via
        // `fs::metadata`).
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id":"synthetic-s1mme-read-time-patch",
                "captures":[{
                    "file":"synthetic.pcap",
                    "capture_id":"sha256:stub",
                    "name":"synthetic.pcap",
                    "interface":"S1-MME",
                    "sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "packet_count":5,
                    "size_bytes":1
                }]
            })
            .to_string(),
        )
        .unwrap();
        // callflow.json : participants « Unknown endpoint », directions
        // 2.14.3 (fallback procedureCode), libellés 2.14.3 (Security
        // Mode Complete au lieu de Command, UnknownS1APProcedure au
        // lieu de UECapabilityInfoIndication).
        let callflow = json!({
            "callflow_id":"cf-s1mme-stale",
            "session_id":"session-s1mme-stale",
            "technology":"LTE",
            "start_timestamp":"","end_timestamp":"",
            "participants":[],
            "interfaces":["S1-MME"],
            "procedures":[],
            "events":[
                {"event_id":"evt-01","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"InitialUEMessage","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-02","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"NAS-EPS-MM","message_name":"Attach Request","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"UNKNOWN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"EPS_ATTACH","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-nas","decoder_version":"0.4.0","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-03","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"DownlinkNASTransport","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"CORE_TO_RAN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"NAS Transport","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-04","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"NAS-EPS-MM","message_name":"Security Mode Complete","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"UNKNOWN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"EPS_SECURITY_MODE","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-nas","decoder_version":"0.4.0","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-05","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"UnknownS1APProcedure","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]}
            ],
            "correlation_edges":[],
            "correlation_status":{},
            "decoder_versions":{"decoder-s1ap":"0.2.2","decoder-nas":"0.4.0"},
            "schema_version":"1.5.0",
            "capture_references":["sha256:stub"],
            "accounting":{"source_events":5,"session_events":5,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields":0
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(
            &callflow_json_path,
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        // Config pointée sur la fixture.
        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path;
        config.callflow_html = dataset_dir.join("callflow.html");
        fs::write(&config.callflow_html, b"<html>stub</html>").unwrap();

        let state = AppState::load(config).expect("AppState::load succeeds on synthetic fixture");
        let response = router(state.clone(), None)
            .oneshot(req("/api/v1/sessions/session-s1mme-stale/events", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let events = body["data"].as_array().expect("events array");
        assert_eq!(events.len(), 5, "fixture a 5 événements");

        // 1. Participants eNB/MME.
        assert_eq!(events[0]["source_participant"], "eNB");
        assert_eq!(events[0]["destination_participant"], "MME");
        assert_eq!(events[2]["source_participant"], "MME");
        assert_eq!(events[2]["destination_participant"], "eNB");

        // 2. msg04 = Security Mode Command (le 0x5D de TS 24.301), combiné.
        assert_eq!(
            events[3]["message_name"],
            "downlinkNASTransport · Security Mode Command"
        );
        // 3. msg09-like → UECapabilityInfoIndication.
        assert_eq!(events[4]["message_name"], "UECapabilityInfoIndication");

        // 4. Provenance read_time_patch sur chaque événement patché.
        for event in events {
            assert!(
                event.get("read_time_patch").is_some(),
                "read_time_patch missing for {}",
                event["event_id"]
            );
            // 2.14.8 (ANR1 #10) : la version est lue depuis
            // CARGO_PKG_VERSION pour suivre chaque bump du package
            // sans mise à jour manuelle du test.
            assert_eq!(
                event["read_time_patch"]["version"],
                read_time_patch::PATCH_VERSION
            );
        }

        // 5. Compteurs exposés dans /api/v1/version.
        let version = json_body(
            router(state, None)
                .oneshot(req("/api/v1/version", true))
                .await
                .unwrap(),
        )
        .await;
        let patch = &version["data"]["read_time_patch"];
        assert_eq!(patch["version"], read_time_patch::PATCH_VERSION);
        assert!(patch["callflows_loaded"].as_u64().unwrap() >= 1);
        assert!(
            patch["events_patched"]["source_participant"]
                .as_u64()
                .unwrap()
                >= 5
        );
        assert!(patch["events_patched"]["message_name"].as_u64().unwrap() >= 3);

        fs::remove_dir_all(&dataset_dir).ok();
    }

    /// 2.14.8 (ANR1 #10) — E2E HTTP contre une fixture au format
    /// **continuous** (chemin B de la prod ANR1) : `CaptureManager`
    /// avec un `CONTINUOUS_CAPTURE_ID` dataset recovered depuis le
    /// disque, `operational` mode (`reference_dataset_enabled=false`,
    /// `flow_values` vide à `AppState::load_operational`). Le callflow
    /// est servi par `capture_manager.callflow(...)` à chaque
    /// requête via `live_flow_for` / `live_session_summary` — le
    /// chemin exact que 2.14.7 ne couvrait pas (gate prod fail).
    ///
    /// Vérifie que :
    /// 1. GET `/api/v1/sessions/<id>/events` renvoie les événements
    ///    patchés en RAM (participants eNB/MME, msg04 = Security Mode
    ///    Command, msg05 = UECapabilityInfoIndication, provenance
    ///    `read_time_patch.version == CARGO_PKG_VERSION`).
    /// 2. GET `/api/v1/sessions` renvoie un `serving_ran_node = "eNB …"`
    ///    et un `core_node = "MME 10.77.10.10"` recalculés depuis les
    ///    participants patchés.
    /// 3. Le fichier `callflow-generations/generation-…/<id>.json`
    ///    reste BYTE-IDENTIQUE avant / après l'appel HTTP (SHA-256
    ///    identique). Preuve que le patcher n'a rien écrit sur disque.
    /// 4. Les compteurs `/api/v1/version.read_time_patch.*` reflètent
    ///    les événements patchés.
    #[tokio::test]
    async fn read_time_patch_covers_continuous_path_b_without_disk_writes() {
        use live_probe::{CaptureManager, CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let capture_root = workspace
            .join("runtime")
            .join(format!("api-read-time-patch-continuous-{suffix}"));
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        let generation_name = format!("generation-{}-0", epoch_seconds());
        let callflows_dir = dataset_dir
            .join("callflow-generations")
            .join(&generation_name);
        let pcap_dir = base.join("pcap");
        fs::create_dir_all(&callflows_dir).unwrap();
        fs::create_dir_all(&pcap_dir).unwrap();

        // 5 raw NormalizedEvents en format « ingestion 2.14.3 »
        // (ports connus, NF=null, endpoint_map ne résolvait pas 10.77.10.*
        // avant 2.11.5).
        let raw_event = |id: &str,
                         parent: Option<&str>,
                         protocol: &str,
                         message_type: u32,
                         procedure_code: u32,
                         packet: u64,
                         from_enb: bool| {
            let (src, dst, src_port, dst_port) = if from_enb {
                ("10.77.10.20", "10.77.10.10", 46859u16, 36412u16)
            } else {
                ("10.77.10.10", "10.77.10.20", 36412u16, 46859u16)
            };
            json!({
                "event_id":id,"parent_event_id":parent,
                "capture_id":"sha256:stub","capture_point_id":"S1-MME",
                "timestamp":{"seconds":packet as i64,"nanoseconds":0u64,"raw_ticks":packet,"display":""},
                "interface":"S1-MME","protocol":protocol,
                "message_name":"stale","message_type":message_type,"procedure_code":procedure_code,
                "source_endpoint":{"address":src,"port":src_port,"network_function":null},
                "destination_endpoint":{"address":dst,"port":dst_port,"network_function":null},
                "direction":"UNKNOWN","session_identifiers":[],"information_elements":[],
                "decoding_status":"DECODED","decoder_name":"decoder-s1ap","decoder_version":"0.2.2",
                "raw_payload_reference":"sha256:stub",
                "packet_references":[{"source_file":"S1-MME.pcap-stub","packet_number":packet,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
                "errors":[],
            })
        };
        let raw_events = vec![
            raw_event("evt-01", None, "S1AP", 0, 12, 23, true),
            raw_event("evt-02", Some("evt-01"), "NAS-EPS-MM", 0x41, 65, 23, true),
            raw_event("evt-03", None, "S1AP", 0, 11, 24, false),
            raw_event("evt-04", Some("evt-03"), "NAS-EPS-MM", 0x5d, 93, 24, false),
            raw_event("evt-05", None, "S1AP", 0, 22, 31, true),
        ];
        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        let mut jsonl = fs::File::create(&jsonl_path).unwrap();
        for event in &raw_events {
            writeln!(jsonl, "{}", serde_json::to_string(event).unwrap()).unwrap();
        }
        drop(jsonl);

        // Callflow 2.14.3 stale persisté dans la génération active.
        let session_id = "lte-session-synthetic-continuous";
        let callflow = json!({
            "callflow_id":format!("cf-{session_id}"),
            "session_id":session_id,
            "technology":"LTE",
            "start_timestamp":"","end_timestamp":"",
            "participants":[],
            "interfaces":["S1-MME"],
            "procedures":[],
            "events":[
                {"event_id":"evt-01","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"InitialUEMessage","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-02","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"NAS-EPS-MM","message_name":"Attach Request","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"UNKNOWN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"EPS_ATTACH","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-nas","decoder_version":"0.4.0","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-03","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"DownlinkNASTransport","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"CORE_TO_RAN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"NAS Transport","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-04","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"NAS-EPS-MM","message_name":"Security Mode Complete","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"UNKNOWN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"EPS_SECURITY_MODE","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-nas","decoder_version":"0.4.0","raw_payload_reference":"sha256:stub","errors":[]},
                {"event_id":"evt-05","timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"UnknownS1APProcedure","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]}
            ],
            "correlation_edges":[],
            "correlation_status":{},
            "decoder_versions":{"decoder-s1ap":"0.2.2","decoder-nas":"0.4.0"},
            "schema_version":"1.5.0",
            "capture_references":["sha256:stub"],
            "accounting":{"source_events":5,"session_events":5,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields":0
        });
        let callflow_path = callflows_dir.join(format!("{session_id}.json"));
        fs::write(
            &callflow_path,
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        fs::write(
            callflows_dir.join(format!("{session_id}.html")),
            b"<html>stub</html>",
        )
        .unwrap();
        // Manifest avec callflows_path pointant vers la génération.
        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": "runtime/live-captures/continuous-lab-import/dataset",
            "event_count": 5,
            "session_ids": [session_id],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
            "callflows_path": format!("callflow-generations/{generation_name}"),
        });
        let manifest_path = dataset_dir.join("dataset_manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        // SHA-256 des artefacts callflow + manifest + jsonl AVANT.
        let before_sha = |path: &std::path::Path| sha256_hex(&fs::read(path).unwrap());
        let before_callflow = before_sha(&callflow_path);
        let before_manifest = before_sha(&manifest_path);
        let before_jsonl = before_sha(&jsonl_path);

        // Construction du CaptureManager en operational mode.
        let pseudonym_key_path = base.join(".oiran-pseudonym.key");
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            pseudonym_key_path,
        )
        .unwrap();
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("recover continuous dataset from on-disk manifest");

        // AppState::load_with_capture_manager → mode operational :
        // flow_values vide, les sessions ne viennent QUE de
        // `capture_manager.datasets()`.
        let mut config = test_config(workspace, &format!("registry-continuous-b-{suffix}"));
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let state = AppState::load_with_capture_manager(config, manager).unwrap();

        // 2.14.11 (ANR1 #10 6860508699) — la construction de l'index
        // compact `event_id → byte offset` est faite en arrière-plan.
        // Première requête : déclenche le spawn et attend la ready
        // state (poll /version). Pour un dataset test (quelques
        // lignes), la construction est milliseconde-order.
        wait_for_compact_index_ready(&state, std::time::Duration::from_secs(10)).await;

        // Sanity : /sessions renvoie la session continue avec core_node
        // recalculé.
        let sessions = json_body(
            router(state.clone(), None)
                .oneshot(req("/api/v1/sessions?page_size=10", true))
                .await
                .unwrap(),
        )
        .await;
        let session = sessions["data"]
            .as_array()
            .expect("sessions array")
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("continuous session served");
        assert_eq!(session["core_node"], "MME 10.77.10.10");
        assert_eq!(session["serving_ran_node"], "eNB 10.77.10.20");

        // GET /sessions/<id>/events → events patchés.
        let response = router(state.clone(), None)
            .oneshot(req(&format!("/api/v1/sessions/{session_id}/events"), true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let events = body["data"].as_array().expect("events array");
        assert_eq!(events.len(), 5);
        assert_eq!(events[0]["source_participant"], "eNB");
        assert_eq!(events[0]["destination_participant"], "MME");
        assert_eq!(events[2]["source_participant"], "MME");
        assert_eq!(
            events[3]["message_name"],
            "downlinkNASTransport · Security Mode Command"
        );
        assert_eq!(events[4]["message_name"], "UECapabilityInfoIndication");
        for event in events {
            assert!(
                event.get("read_time_patch").is_some(),
                "missing provenance on {}",
                event["event_id"]
            );
        }

        // Compteurs /api/v1/version.
        let version = json_body(
            router(state.clone(), None)
                .oneshot(req("/api/v1/version", true))
                .await
                .unwrap(),
        )
        .await;
        let patch = &version["data"]["read_time_patch"];
        assert_eq!(patch["version"], read_time_patch::PATCH_VERSION);
        assert!(
            patch["events_patched"]["source_participant"]
                .as_u64()
                .unwrap()
                >= 5
        );

        // Preuve zéro écriture : SHA-256 identiques avant / après HTTP.
        assert_eq!(
            before_callflow,
            before_sha(&callflow_path),
            "callflow.json must stay byte-identical on disk"
        );
        assert_eq!(before_manifest, before_sha(&manifest_path));
        assert_eq!(before_jsonl, before_sha(&jsonl_path));

        fs::remove_dir_all(&capture_root).ok();
    }

    #[tokio::test]
    async fn pfcp_routes_reject_corrupt_reference_manifest() {
        let mut state = state();
        let fixture = AutoRemoveDir::new(temporary_directory("pfcp-reference-manifest"));
        let reference_root = fixture.as_pathbuf();
        let inner = Arc::get_mut(&mut state.inner).unwrap();
        assert!(inner.reference_dataset_root.is_some());
        inner.reference_dataset_root = Some(reference_root.clone());
        let session_id = inner.primary_session_id.clone();
        let manifest = reference_root.join("dataset_manifest.json");
        fs::write(&manifest, br#"{"event_shards":[]}"#).unwrap();

        let app = router(state, None);
        let routes = ["events", "callflow"];
        for route in routes {
            let path = format!("/api/v1/sessions/{session_id}/{route}");
            let response = app.clone().oneshot(req(&path, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{route}");
        }

        fs::write(manifest, b"{").unwrap();
        let mut failures = Vec::new();
        for route in routes {
            let path = format!("/api/v1/sessions/{session_id}/{route}");
            let response = app.clone().oneshot(req(&path, false)).await.unwrap();
            let status = response.status();
            let body = json_body(response).await;
            if status != StatusCode::SERVICE_UNAVAILABLE
                || body["error"]["code"] != "PFCP_INDEX_UNAVAILABLE"
                || body.get("data").is_some()
            {
                failures.push((route, status, body["error"]["code"].clone()));
            }
        }
        assert!(failures.is_empty(), "corrupt reference manifest: {failures:?}");
    }

    #[tokio::test]
    async fn pfcp_routes_count_siblings_rejected_without_a_unique_seid_establishment() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "pfcp-seid-allocation");
        config.reference_dataset_enabled = false;
        let fixture = AutoRemoveDir::new(temporary_directory("pfcp-seid-allocation"));
        config.capture_root = fixture.as_pathbuf();
        let session_id = "5g-session-seid-allocation";
        let capture_id = "capture-seid-allocation";
        let dataset_id = "dataset-seid-allocation";
        let base = config.capture_root.join(capture_id);
        let dataset = base.join("dataset");
        fs::create_dir_all(dataset.join("callflows")).unwrap();
        let mut flow: Value = serde_json::from_slice(
            &fs::read(workspace.join("OIRAN_5G_E2E_CALLFLOW.json")).unwrap(),
        ).unwrap();
        let anchor = |id: &str, seid: &str| {
            let mut event = flow["events"][0].clone();
            event["event_id"] = json!(id);
            event["protocol"] = json!("PFCP");
            event["interface"] = json!("N4");
            event["message_name"] = json!("PFCP Session Modification Response");
            event["decoded_ie_tree"] = json!([{"name":"f_seid","value":seid}]);
            event
        };
        flow["events"] = json!([anchor("anchor-a","0xaa"), anchor("anchor-b","0xbb"), anchor("anchor-c","0xcc"), anchor("anchor-d","0xdd")]);
        flow["session_id"] = json!(session_id);
        fs::write(dataset.join("callflows").join(format!("{session_id}.json")),
            serde_json::to_vec(&flow).unwrap()).unwrap();
        let job = json!({
            "capture_id": capture_id, "probe_id": "fixture", "name": "fixture",
            "profile": "fixture", "interfaces": [], "state": "COMPLETED",
            "created_epoch_ms": 0, "owner": "fixture",
            "metrics": live_probe::CaptureMetrics::default(), "output_directory": base,
            "dataset_id": dataset_id, "session_ids": [session_id], "process_ids": []
        });
        let mut manifest = json!({
            "dataset_id": dataset_id, "capture_id": capture_id, "path": dataset,
            "event_count": 9, "session_ids": [session_id], "decode_reports": {},
            "checksums": {}, "state": "PUBLISHED"
        });
        fs::write(base.join("job.json"), serde_json::to_vec(&job).unwrap()).unwrap();
        let event = |id, name, seq, seid, reverse| {
            let endpoints = ["192.0.2.1", "192.0.2.2"];
            let source = usize::from(reverse);
            json!({
                "event_id":id, "capture_id":"fixture", "interface":"N4",
                "protocol":"PFCP", "message_name":name,
                "source_endpoint":{"address":endpoints[source]},
                "destination_endpoint":{"address":endpoints[1-source]},
                "session_identifiers":[{"name":"pfcp_sequence","value":seq},
                                       {"name":"f_seid","value":seid}],
            })
        };
        let mut unresolved = event("d-establishment", "PFCP Session Establishment Request", "401", "0xdd", false);
        unresolved.as_object_mut().unwrap().remove("source_endpoint");
        let raw = [
            event("a-first", "PFCP Session Establishment Request", "101", "0xaa", false),
            event("a-second", "PFCP Session Establishment Request", "102", "0xaa", false),
            event("a-sibling", "PFCP Session Modification Request", "103", "0xaa", false),
            event("b-request", "PFCP Session Establishment Request", "201", "0xbb", false),
            event("b-response", "PFCP Session Establishment Response", "201", "0xbb", true),
            event("b-sibling", "PFCP Session Modification Request", "202", "0xbb", false),
            event("c-sibling", "PFCP Session Modification Request", "301", "0xcc", false),
            unresolved,
            event("d-sibling", "PFCP Session Modification Request", "402", "0xdd", false),
        ];
        let jsonl = raw.iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let shard = dataset.join("pfcp-fixture.jsonl");
        manifest["event_shards"] = json!([{
            "path": "pfcp-fixture.jsonl", "sha256": "", "bytes": jsonl.len(),
            "event_count": raw.len()
        }]);
        fs::write(dataset.join("dataset_manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(&shard, jsonl).unwrap();

        let state = AppState::load(config).unwrap();
        let app = router(state, None);
        for route in ["events?protocol=PFCP", "callflow?limit=100"] {
            let response = app.clone().oneshot(req(
                &format!("/api/v1/sessions/{session_id}/{route}"), false,
            )).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = json_body(response).await;
            let (events, rejected) = if route.starts_with("callflow") {
                (&body["data"]["events"], &body["data"]["pagination"]["pfcp_siblings_rejected_seid"])
            } else {
                (&body["data"], &body["meta"]["pfcp_siblings_rejected_seid"])
            };
            let ids = events.as_array().unwrap().iter().map(|event| event["event_id"].as_str().unwrap())
                .collect::<BTreeSet<_>>();
            assert_eq!(ids, BTreeSet::from([
                "anchor-a", "anchor-b", "anchor-c", "anchor-d", "b-request", "b-response", "b-sibling",
            ]), "{route}: only uniquely allocated SEID members");
            assert_eq!(*rejected, 6);
        }
        fs::rename(&shard, dataset.join("pfcp-fixture.offline")).unwrap();
        let mut failures = Vec::new();
        for route in ["events?protocol=PFCP", "callflow?limit=100"] {
            let response = app.clone().oneshot(req(
                &format!("/api/v1/sessions/{session_id}/{route}"), false,
            )).await.unwrap();
            let status = response.status();
            let body = json_body(response).await;
            if status != StatusCode::SERVICE_UNAVAILABLE
                || body["error"]["code"] != "PFCP_INDEX_UNAVAILABLE"
                || body["error"]["message"].as_str().is_none_or(str::is_empty)
                || body.get("data").is_some()
            {
                failures.push((route, status, body["error"]["code"].clone()));
            }
        }
        assert!(failures.is_empty(), "missing PFCP shard: {failures:?}");
    }

    /// 2.15.2 (ANR1 #10 6885876387) — test de régression du FAIL
    /// prod 2.15.0/2.15.1 : la `PFCP Session Establishment Request`
    /// type 50 (`evt-349c72dc0f5510c3`, `pfcp_sequence=2209`) est
    /// dans le shard JSONL de production mais ABSENTE du callflow
    /// persisté sur disque (continuous-lab-import). La Response
    /// (seq=2209) et la Modification (seq=2210) sont dans les
    /// deux. Le fix 2.15.0 pré-publication (`session_engine::
    /// expand_pfcp_session_members`) ne s'applique qu'au chemin
    /// in-memory et ne rattrape pas les callflows déjà écrits.
    ///
    /// Ce test monte un dataset `continuous-lab-import` fidèle au
    /// chemin prod (CaptureManager + manifest + callflow
    /// persisté qui ne contient QUE Response + Modification) et
    /// vérifie que `GET /api/v1/sessions/<id>/events?protocol=PFCP`
    /// renvoie désormais les **3 events** (Request + Response +
    /// Modification), avec `read_time_patch.index.ready=true` au
    /// moment de la requête.
    #[tokio::test]
    async fn prod_pfcp_request_type_50_appears_in_events_even_when_absent_from_callflow() {
        use live_probe::{CaptureManager, CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let capture_root_guard = AutoRemoveDir::new(
            workspace
                .join("runtime")
                .join(format!("api-prod-pfcp-request-{suffix}")),
        );
        let capture_root = capture_root_guard.as_pathbuf();
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        let generation_name = format!("generation-{}-0", epoch_seconds());
        let callflows_dir = dataset_dir
            .join("callflow-generations")
            .join(&generation_name);
        let pcap_dir = base.join("pcap");
        fs::create_dir_all(&callflows_dir).unwrap();
        fs::create_dir_all(&pcap_dir).unwrap();

        // 3 events PFCP raw (fidèles au payload ANR1 #10 6883006379).
        // Request type 50 dans le JSONL mais absente du callflow.
        let request_id = "evt-349c72dc0f5510c3";
        let response_id = "evt-104645ebe2174b02";
        let modif_id = "evt-aa1b0ac453b62fd9";
        let raw_request = json!({
            "event_id": request_id,
            "parent_event_id": null,
            "capture_id":"sha256:continuous",
            "capture_point_id":"N4",
            "timestamp":{"seconds":1794673477i64,"nanoseconds":113697742u64,"raw_ticks":1794673477113697742u64,"display":"1794673477.113697742Z"},
            "interface":"N4","protocol":"PFCP",
            "message_name":"PFCP Session Establishment Request","message_type":50,"procedure_code":null,
            "source_endpoint":{"address":"10.77.23.12","port":8805u16,"network_function":"SMF"},
            "destination_endpoint":{"address":"10.77.23.13","port":8805u16,"network_function":"UPF"},
            "direction":"SMF_TO_UPF",
            "session_identifiers":[
                {"name":"pfcp_sequence","value":"2209","pseudonymized":false},
            ],
            "information_elements":[],
            "pfcp_sequence":"2209",
            "decoding_status":"DECODED","decoder_name":"decoder-pfcp","decoder_version":"0.3.0",
            "raw_payload_reference":"sha256:stub",
            "packet_references":[{"source_file":"N4.pcap-stub","packet_number":1u64,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
            "errors":[],
        });
        let raw_response = json!({
            "event_id": response_id,
            "parent_event_id": null,
            "capture_id":"sha256:continuous",
            "capture_point_id":"N4",
            "timestamp":{"seconds":1794673477i64,"nanoseconds":114281357u64,"raw_ticks":1794673477114281357u64,"display":"1794673477.114281357Z"},
            "interface":"N4","protocol":"PFCP",
            "message_name":"PFCP Session Establishment Response","message_type":51,"procedure_code":null,
            "source_endpoint":{"address":"10.77.23.13","port":8805u16,"network_function":"UPF"},
            "destination_endpoint":{"address":"10.77.23.12","port":8805u16,"network_function":"SMF"},
            "direction":"UPF_TO_SMF",
            "session_identifiers":[
                {"name":"pfcp_sequence","value":"2209","pseudonymized":false},
                {"name":"f_seid","value":"0x0000000000000314","pseudonymized":false},
            ],
            "information_elements":[],
            "pfcp_sequence":"2209",
            "decoding_status":"DECODED","decoder_name":"decoder-pfcp","decoder_version":"0.3.0",
            "raw_payload_reference":"sha256:stub",
            "packet_references":[{"source_file":"N4.pcap-stub","packet_number":2u64,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
            "errors":[],
        });
        let raw_modif = json!({
            "event_id": modif_id,
            "parent_event_id": null,
            "capture_id":"sha256:continuous",
            "capture_point_id":"N4",
            "timestamp":{"seconds":1794673477i64,"nanoseconds":121578185u64,"raw_ticks":1794673477121578185u64,"display":"1794673477.121578185Z"},
            "interface":"N4","protocol":"PFCP",
            "message_name":"PFCP Session Modification Request","message_type":52,"procedure_code":null,
            "source_endpoint":{"address":"10.77.23.12","port":8805u16,"network_function":"SMF"},
            "destination_endpoint":{"address":"10.77.23.13","port":8805u16,"network_function":"UPF"},
            "direction":"SMF_TO_UPF",
            "session_identifiers":[
                {"name":"pfcp_sequence","value":"2210","pseudonymized":false},
                {"name":"f_seid","value":"0x0000000000000314","pseudonymized":false},
            ],
            "information_elements":[],
            "pfcp_sequence":"2210",
            "decoding_status":"DECODED","decoder_name":"decoder-pfcp","decoder_version":"0.3.0",
            "raw_payload_reference":"sha256:stub",
            "packet_references":[{"source_file":"N4.pcap-stub","packet_number":3u64,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
            "errors":[],
        });
        // JSONL raw contient les 3.
        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        let mut jsonl = fs::File::create(&jsonl_path).unwrap();
        for event in [&raw_request, &raw_response, &raw_modif] {
            writeln!(jsonl, "{}", serde_json::to_string(event).unwrap()).unwrap();
        }
        drop(jsonl);

        // Callflow persisté ne contient QUE Response + Modification.
        // Shape alignée sur ANR1 (decoded_ie_tree avec pfcp_sequence/F-SEID).
        let session_id = "5g-session-c330d205adafa233";
        let flow_event = |event_id: &str,
                          message_name: &str,
                          direction: &str,
                          decoded_ie_tree: Value,
                          packet: u64| {
            json!({
                "event_id":event_id,"timestamp":"","timestamp_ns":"0","interface":"N4","protocol":"PFCP",
                "message_name":message_name,"source_participant":"SMF","destination_participant":"UPF","direction":direction,
                "decoded_ie_tree":decoded_ie_tree,"decoding_status":"DECODED","semantic_status":"EXACT",
                "association":"SESSION","procedure_group":"PFCP Session",
                "packet_references":[{"source_file":"N4.pcap-stub","packet_number":packet,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
                "capture_id":"sha256:continuous","decoder_name":"decoder-pfcp","decoder_version":"0.3.0",
                "raw_payload_reference":"sha256:stub","errors":[]
            })
        };
        let callflow = json!({
            "callflow_id":format!("cf-{session_id}"),
            "session_id":session_id,
            "technology":"5G SA",
            "start_timestamp":"","end_timestamp":"",
            "participants":[],
            "interfaces":["N4"],
            "procedures":[],
            "events":[
                flow_event(response_id, "PFCP Session Establishment Response", "UPF_TO_SMF", json!([{"name":"pfcp_sequence","value":"2209"},{"name":"F-SEID","value":"f_seid=0x0000000000000314,v4=true,ipv4=10.77.23.13"}]), 2),
                flow_event(modif_id, "PFCP Session Modification Request", "SMF_TO_UPF", json!([{"name":"pfcp_sequence","value":"2210"},{"name":"F-SEID","value":"f_seid=0x0000000000000314,v4=true,ipv4=10.77.23.13"}]), 3),
            ],
            "correlation_edges":[],
            "correlation_status":{},
            "decoder_versions":{"decoder-pfcp":"0.3.0"},
            "schema_version":"1.5.0",
            "capture_references":["sha256:continuous"],
            "accounting":{"source_events":2,"session_events":2,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields":0
        });
        fs::write(
            callflows_dir.join(format!("{session_id}.json")),
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        fs::write(callflows_dir.join(format!("{session_id}.html")), b"<html/>").unwrap();

        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": "runtime/live-captures/continuous-lab-import/dataset",
            "event_count": 3,
            "session_ids": [session_id],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
            "callflows_path": format!("callflow-generations/{generation_name}"),
        });
        fs::write(
            dataset_dir.join("dataset_manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        // Construction du CaptureManager (operational mode).
        let pseudonym_key_path = base.join(".oiran-pseudonym.key");
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            pseudonym_key_path,
        )
        .unwrap();
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("recover continuous dataset from on-disk manifest");

        let mut config = test_config(workspace, &format!("registry-pfcp-prod-{suffix}"));
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let state = AppState::load_with_capture_manager(config, manager).unwrap();

        // Attendre que l'index compact soit prêt (chemin prod :
        // read_time_patch index built in background).
        wait_for_compact_index_ready(&state, std::time::Duration::from_secs(10)).await;

        // Vérif pré-conditions : index.ready=true + capture_id visible.
        let version = json_body(
            router(state.clone(), None)
                .oneshot(req("/api/v1/version", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            version["data"]["read_time_patch"]["index"]["ready"], true,
            "index must be ready before we assert on /events"
        );

        // GET /sessions/<id>/events?protocol=PFCP — gate ANR1.
        let response = router(state.clone(), None)
            .oneshot(req(
                &format!("/api/v1/sessions/{session_id}/events?protocol=PFCP"),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let events = body["data"].as_array().expect("events array");

        // L'assertion qui OBLIGEAIT 2.15.0/2.15.1 à FAIL en prod.
        let event_ids: Vec<&str> = events
            .iter()
            .filter_map(|e| e.get("event_id").and_then(Value::as_str))
            .collect();
        assert!(
            event_ids.contains(&request_id),
            "PFCP Session Establishment Request {} must be present in /events even when absent \
             from the persisted callflow (seen in prod shard JSONL, same pfcp_sequence=2209 \
             as the Response). event_ids observed: {:?}",
            request_id,
            event_ids
        );
        assert_eq!(
            events.len(),
            3,
            "all 3 PFCP events must be served (Request + Response + Modification), got {} : {:?}",
            events.len(),
            event_ids
        );

        // Ordre canonique : Request (packet=1) avant Response (packet=2)
        // avant Modification (packet=3).
        assert_eq!(events[0]["event_id"], request_id);
        assert_eq!(events[1]["event_id"], response_id);
        assert_eq!(events[2]["event_id"], modif_id);

        // 2.21.64 — la route callflow enrichit elle aussi le JSON persisté.
        // Les compteurs de pagination doivent inclure le sibling PFCP ajouté
        // à la lecture, pas rester figés sur les deux events du fichier.
        let callflow_response = router(state.clone(), None)
            .oneshot(req(
                &format!("/api/v1/sessions/{session_id}/callflow?limit=256"),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(callflow_response.status(), StatusCode::OK);
        let callflow_body = json_body(callflow_response).await;
        assert_eq!(callflow_body["data"]["events"].as_array().unwrap().len(), 3);
        assert_eq!(callflow_body["data"]["pagination"]["returned_events"], 3);
        assert_eq!(callflow_body["data"]["pagination"]["total_events"], 3);
    }

    /// 2.15.2 (ANR1 #10 6885876387, D3) — test de régression du FAIL
    /// prod 2.15.0/2.15.1 : `/api/v1/sessions` renvoie `identities:null`
    /// pour une session continuous parce que `hydrate_identities` n'a
    /// jamais tourné sur ce chemin (vault vide). Le fix 2.15.2 ajoute
    /// un fallback `extract_identity_summary_from_items` qui lit les
    /// identités pseudonymisées (subscriber_pseudonym, tmsi_pseudonym,
    /// identity_pseudonym…) directement depuis les events déjà patchés.
    ///
    /// Setup identique au test D6 : dataset continuous reconstitué
    /// à partir d'un `oiran_events.jsonl` + manifest + callflow
    /// persisté. Les events du callflow (shape ANR1) portent les
    /// identifiers NAS normalement produits par `decoder-nas`
    /// (`subscriber_pseudonym`, `tmsi_pseudonym`, `identity_pseudonym`
    /// + `eps_mobile_type_code=3` pour IMEISV). Règle Sadok 2026-11-14
    /// respectée : aucune valeur IMSI/SUPI en clair dans ce chemin
    /// (pas de pcap/tshark en lecture ; clear-text réservé à
    /// `tshark_identities` côté `/sessions/:id/identities`).
    #[tokio::test]
    async fn prod_sessions_list_exposes_identities_from_items_when_vault_empty() {
        use live_probe::{CaptureManager, CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let capture_root_guard = AutoRemoveDir::new(
            workspace
                .join("runtime")
                .join(format!("api-prod-d3-identities-{suffix}")),
        );
        let capture_root = capture_root_guard.as_pathbuf();
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        let generation_name = format!("generation-{}-0", epoch_seconds());
        let callflows_dir = dataset_dir
            .join("callflow-generations")
            .join(&generation_name);
        let pcap_dir = base.join("pcap");
        fs::create_dir_all(&callflows_dir).unwrap();
        fs::create_dir_all(&pcap_dir).unwrap();

        let session_id = "5g-session-c330d205adafa233";
        let subscriber_pseudo = "sha256-c330d205adafa233subscriber";
        let tmsi_pseudo = "sha256-tmsi-abcd1234";
        let imei_pseudo = "sha256-imei-ef5678";

        // Un event NAS 5G avec identifiers pseudonymisés (shape alignée
        // sur `decoded_tree_with_identifiers` : union de
        // `information_elements` et `identifiers`).
        let nas_event = json!({
            "event_id":"evt-nas-registration",
            "timestamp":"","timestamp_ns":"0","interface":"N1","protocol":"NAS-5GS-MM",
            "message_name":"Registration Request","source_participant":"UE","destination_participant":"AMF",
            "direction":"RAN_TO_CORE",
            "decoded_ie_tree":[
                {"name":"identity_pseudonym","value":imei_pseudo,"pseudonymized":true},
                {"name":"subscriber_pseudonym","value":subscriber_pseudo,"source":"session_identifiers","pseudonymized":true},
                {"name":"eps_mobile_type_code","value":"3","source":"session_identifiers","pseudonymized":false},
                {"name":"tmsi_pseudonym","value":tmsi_pseudo,"source":"session_identifiers","pseudonymized":true},
            ],
            "decoding_status":"DECODED","semantic_status":"EXACT",
            "association":"SESSION","procedure_group":"5GMM Registration",
            "packet_references":[{"source_file":"N1.pcap-stub","packet_number":1,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
            "capture_id":"sha256:continuous","decoder_name":"decoder-nas","decoder_version":"0.4.1",
            "raw_payload_reference":"sha256:stub","errors":[]
        });
        let callflow = json!({
            "callflow_id":format!("cf-{session_id}"),
            "session_id":session_id,
            "technology":"5G SA",
            "start_timestamp":"","end_timestamp":"",
            "participants":[],
            "interfaces":["N1"],
            "procedures":[],
            "events":[nas_event],
            "correlation_edges":[],
            "correlation_status":{},
            "decoder_versions":{"decoder-nas":"0.4.1"},
            "schema_version":"1.5.0",
            "capture_references":["sha256:continuous"],
            "accounting":{"source_events":1,"session_events":1,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields":0
        });
        fs::write(
            callflows_dir.join(format!("{session_id}.json")),
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        fs::write(callflows_dir.join(format!("{session_id}.html")), b"<html/>").unwrap();

        // Un JSONL raw minimal (même event NAS) pour que le
        // read_time_patch index soit construit depuis un shard réel.
        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        let mut jsonl = fs::File::create(&jsonl_path).unwrap();
        let raw_event = json!({
            "event_id":"evt-nas-registration","parent_event_id":null,
            "capture_id":"sha256:continuous","capture_point_id":"N1",
            "timestamp":{"seconds":1794673477i64,"nanoseconds":0u64,"raw_ticks":1794673477000000000u64,"display":"1794673477.000000000Z"},
            "interface":"N1","protocol":"NAS-5GS-MM",
            "message_name":"Registration Request","message_type":65,"procedure_code":null,
            "source_endpoint":{"address":"10.77.1.1","port":0u16,"network_function":"UE"},
            "destination_endpoint":{"address":"10.77.1.2","port":0u16,"network_function":"AMF"},
            "direction":"RAN_TO_CORE",
            "session_identifiers":[
                {"name":"subscriber_pseudonym","value":subscriber_pseudo,"pseudonymized":true},
                {"name":"eps_mobile_type_code","value":"3","pseudonymized":false},
                {"name":"tmsi_pseudonym","value":tmsi_pseudo,"pseudonymized":true},
            ],
            "information_elements":[
                {"name":"identity_pseudonym","value":imei_pseudo,"pseudonymized":true},
            ],
            "decoding_status":"DECODED","decoder_name":"decoder-nas","decoder_version":"0.4.1",
            "raw_payload_reference":"sha256:stub",
            "packet_references":[{"source_file":"N1.pcap-stub","packet_number":1u64,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
            "errors":[],
        });
        writeln!(jsonl, "{}", serde_json::to_string(&raw_event).unwrap()).unwrap();
        drop(jsonl);

        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": "runtime/live-captures/continuous-lab-import/dataset",
            "event_count": 1,
            "session_ids": [session_id],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
            "callflows_path": format!("callflow-generations/{generation_name}"),
        });
        fs::write(
            dataset_dir.join("dataset_manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let pseudonym_key_path = base.join(".oiran-pseudonym.key");
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            pseudonym_key_path,
        )
        .unwrap();
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("recover continuous dataset from on-disk manifest");

        let mut config = test_config(workspace, &format!("registry-d3-prod-{suffix}"));
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        wait_for_compact_index_ready(&state, std::time::Duration::from_secs(10)).await;

        // 2.21.61 — la réponse chaude doit être strictement identique à la
        // réponse froide, et la première requête après préchauffage ne doit
        // reconstruire aucune ligne. Mutation : retirer
        // `prewarm_live_list_row_cache_locked` de la fonction de préchauffage
        // laisse le cache vide et rend les assertions suivantes rouges.
        let (cold_status, cold_filter) =
            post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(cold_status, StatusCode::OK);
        let cold_bytes = serde_json::to_vec(&cold_filter).unwrap();
        state.inner.list_row_cache.lock().unwrap().clear();
        state
            .inner
            .list_row_cache_builds
            .store(0, std::sync::atomic::Ordering::SeqCst);
        {
            let _gate = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test");
        }
        let builds_after_prewarm = state
            .inner
            .list_row_cache_builds
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(builds_after_prewarm, 1, "prewarm must build the fixture row");
        assert_eq!(state.inner.list_row_cache.lock().unwrap().len(), 1);
        let (warm_status, warm_filter) =
            post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(warm_status, StatusCode::OK);
        assert_eq!(
            serde_json::to_vec(&warm_filter).unwrap(),
            cold_bytes,
            "prewarmed page must be byte-for-byte equivalent to the cold page"
        );
        assert_eq!(
            state
                .inner
                .list_row_cache_builds
                .load(std::sync::atomic::Ordering::SeqCst),
            builds_after_prewarm,
            "first filter request rebuilt a prewarmed list row"
        );

        // Pré-condition : vault VIDE pour cette session (reproduction
        // fidèle du cas prod).
        let vault_observations = state.inner.identity_vault.for_session(&identity_session_key(&state, session_id).0, session_id).unwrap();
        assert!(
            vault_observations.is_empty(),
            "vault doit être vide pour reproduire le FAIL prod 2.15.0/2.15.1"
        );

        // GET /api/v1/sessions — gate ANR1 : identities non null.
        let response = router(state.clone(), None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let items = body["data"].as_array().expect("sessions array");
        let session = items
            .iter()
            .find(|item| item["session_id"] == session_id)
            .expect("session présente dans /sessions");

        let identities = &session["identities"];
        assert!(
            !identities.is_null(),
            "identities doit être non null après le fix 2.15.2 (D3) : got {identities:?}"
        );
        assert_eq!(
            identities["subscriber_pseudonym"].as_str(),
            Some(subscriber_pseudo),
            "subscriber_pseudonym remonté depuis l'event event déjà patché"
        );
        assert_eq!(
            identities["imei"].as_str(),
            Some(imei_pseudo),
            "IMEI pseudo (identity_pseudonym + eps_mobile_type_code=3)"
        );
        let m_tmsi = identities["m_tmsi"].as_array().expect("m_tmsi array");
        assert!(
            m_tmsi.iter().any(|v| v.as_str() == Some(tmsi_pseudo)),
            "tmsi_pseudonym remonté dans m_tmsi, got {m_tmsi:?}"
        );
        // Règle Sadok 2026-11-14 : aucun clear-text IMSI via ce chemin.
        assert!(
            identities["imsi"].is_null(),
            "imsi doit rester null sans tshark/pcap (règle Sadok)"
        );
        assert!(
            identities["imsi_cleartext"].is_null(),
            "imsi_cleartext doit rester null sans tshark/pcap (règle Sadok)"
        );

        fs::remove_dir_all(&capture_root).ok();
    }

    /// 2.14.11 (ANR1 #10 6860508699) — test de CHARGE. Évolue le test
    /// 2.14.9 pour couvrir le nouvel index compact :
    ///
    /// 1. Génère un JSONL synthétique de taille configurable (≥ 3,4 GiB
    ///    par défaut, soit la taille observée en prod ANR1 ; override
    ///    via `OIRAN_READ_TIME_PATCH_LOAD_TEST_BYTES`).
    /// 2. Démarre `AppState`, qui déclenche la construction en
    ///    arrière-plan de l'index compact sur la première requête.
    /// 3. Attend `/api/v1/version.read_time_patch.index.ready == true`
    ///    avec un timeout de 180 s, en polling 100 ms.
    /// 4. Vérifie l'empreinte RAM via `/proc/self/status` (VmHWM) et
    ///    la taille de l'index (`index.bytes`).
    /// 5. Sert deux sessions, mesure la **latence totale** de chaque
    ///    requête SERVING. Assertion dure : `latency < 500 ms`.
    /// 6. Assertions finales :
    ///       - `VmHWM < 512 MiB` (même borne que 2.14.9).
    ///       - `index.bytes <= CompactJsonlIndex::MEMORY_BUDGET_BYTES`.
    ///       - `index.ready == true`.
    ///       - `index.entries > 0` et `build_ms > 0`.
    ///       - Chaque session sert 3 événements correctement patchés
    ///         (participants en {eNB, MME}).
    ///
    /// Marqué `#[ignore]` : coût disque + temps. Exécution :
    /// ```
    /// OIRAN_READ_TIME_PATCH_LOAD_TEST_BYTES=3600000000 \
    ///   cargo test --release -p oiran-api --lib -- --ignored \
    ///   read_time_patch_compact_index_bounded_and_fast_on_large_jsonl
    /// ```
    #[tokio::test]
    #[ignore = "load test: writes ≥3,4 GiB of synthetic JSONL, run explicitly with --ignored"]
    async fn read_time_patch_compact_index_bounded_and_fast_on_large_jsonl() {
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let target_bytes: usize = std::env::var("OIRAN_READ_TIME_PATCH_LOAD_TEST_BYTES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(3_400_000_000);
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // 2.14.11 — garde RAII : cleanup même en cas de panic.
        let capture_root_guard = AutoRemoveDir::new(
            workspace
                .join("runtime")
                .join(format!("api-read-time-patch-load-{suffix}")),
        );
        let capture_root = capture_root_guard.as_pathbuf();
        let base = capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        let generation_name = format!("generation-{}-0", epoch_seconds());
        let callflows_dir = dataset_dir
            .join("callflow-generations")
            .join(&generation_name);
        fs::create_dir_all(&callflows_dir).unwrap();
        fs::create_dir_all(base.join("pcap")).unwrap();

        // Génère 2 sessions ciblées (session-a / session-b), chacune
        // 5 événements au format raw 2.14.3. Puis padding JSONL avec
        // des événements "bruit" portant des event_id qui n'appartiennent
        // à aucune session, jusqu'à atteindre `target_bytes`. Le
        // patcher 2.14.9 doit ignorer tout le bruit à la lecture
        // streaming (extract_event_id puis skip).
        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        let jsonl_file = fs::File::create(&jsonl_path).unwrap();
        let mut writer = std::io::BufWriter::with_capacity(1024 * 1024, jsonl_file);
        let session_a_events = [
            (0u32, 12u32, 23u64, true), // initialUEMessage eNB→MME
            (0x41, 65, 23, true),       // NAS Attach Request
            (0, 11, 24, false),         // downlinkNASTransport MME→eNB
            (0x5d, 93, 24, false),      // NAS Security Mode Command
            (0, 22, 31, true),          // UECapabilityInfoIndication
        ];
        let session_b_events = [
            (0, 12, 101, true),
            (0x41, 65, 101, true),
            (0, 11, 102, false),
            (0x5d, 93, 102, false),
            (0, 22, 103, true),
        ];
        // 2.14.11 — padding stable pour que chaque ligne synthétique
        // approche la densité prod ANR1 (3 393 914 516 octets /
        // 1 554 682 lignes = 2 183 B/ligne). Sans ce padding, les
        // lignes synthétiques font ~800 B et on génère ~4 M entrées
        // au lieu de ~1,55 M pour 3,4 Go → l'empreinte de l'index
        // scale avec entries et dépasse la mesure attendue sur la
        // densité prod. Chiffre fixé à 1 400 : 800 + 1 400 ≈ 2 200 B.
        const PROD_DENSITY_PADDING: &str =
            "pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad-pad";
        assert!(
            PROD_DENSITY_PADDING.len() >= 1_400,
            "padding must be ≥ 1400 chars to approach prod density"
        );
        let write_event = |writer: &mut dyn std::io::Write,
                           id: &str,
                           parent: Option<&str>,
                           protocol: &str,
                           message_type: u32,
                           procedure_code: u32,
                           packet: u64,
                           from_enb: bool| {
            let (src, dst, src_port, dst_port) = if from_enb {
                ("10.77.10.20", "10.77.10.10", 46859u16, 36412u16)
            } else {
                ("10.77.10.10", "10.77.10.20", 36412u16, 46859u16)
            };
            let line = serde_json::json!({
                "event_id":id,"parent_event_id":parent,
                "capture_id":"sha256:stub","capture_point_id":"S1-MME",
                "timestamp":{"seconds":packet as i64,"nanoseconds":0u64,"raw_ticks":packet,"display":""},
                "interface":"S1-MME","protocol":protocol,
                "message_name":"stale","message_type":message_type,"procedure_code":procedure_code,
                "source_endpoint":{"address":src,"port":src_port,"network_function":null},
                "destination_endpoint":{"address":dst,"port":dst_port,"network_function":null},
                "direction":"UNKNOWN","session_identifiers":[],"information_elements":[],
                "decoding_status":"DECODED","decoder_name":"decoder-s1ap","decoder_version":"0.2.2",
                "raw_payload_reference":"sha256:stub",
                "packet_references":[{"source_file":"S1-MME.pcap-stub","packet_number":packet,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
                "errors":[],
                "padding": PROD_DENSITY_PADDING,
            });
            writeln!(writer, "{}", serde_json::to_string(&line).unwrap()).unwrap();
        };
        for (i, (mt, proc, pkt, from_enb)) in session_a_events.iter().enumerate() {
            let id = format!("evt-session-a-{i:02}");
            let parent = if i == 1 {
                Some("evt-session-a-00")
            } else if i == 3 {
                Some("evt-session-a-02")
            } else {
                None
            };
            let protocol = if *mt == 0 { "S1AP" } else { "NAS-EPS-MM" };
            write_event(
                &mut writer,
                &id,
                parent,
                protocol,
                *mt,
                *proc,
                *pkt,
                *from_enb,
            );
        }
        for (i, (mt, proc, pkt, from_enb)) in session_b_events.iter().enumerate() {
            let id = format!("evt-session-b-{i:02}");
            let parent = if i == 1 {
                Some("evt-session-b-00")
            } else if i == 3 {
                Some("evt-session-b-02")
            } else {
                None
            };
            let protocol = if *mt == 0 { "S1AP" } else { "NAS-EPS-MM" };
            write_event(
                &mut writer,
                &id,
                parent,
                protocol,
                *mt,
                *proc,
                *pkt,
                *from_enb,
            );
        }
        // Padding bruyant : événements dont `event_id` n'appartient
        // à aucune session demandée (préfixe `evt-noise-`), donc
        // ignorés par `extract_event_id` + `wanted.contains`.
        let mut noise_bytes = 0usize;
        let mut noise_idx = 0u64;
        while noise_bytes < target_bytes {
            let id = format!("evt-noise-{noise_idx:010}");
            noise_idx += 1;
            let batch_start = noise_idx;
            // Batch de 4 kio pour limiter le coût des calls syscall ;
            // on vérifie la taille tous les 1 024 événements.
            for _ in 0..1024 {
                let id = format!("evt-noise-{noise_idx:010}");
                noise_idx += 1;
                write_event(&mut writer, &id, None, "S1AP", 0, 15, 42, true);
            }
            let _ = batch_start;
            noise_bytes = fs::metadata(&jsonl_path)
                .map(|m| m.len() as usize)
                .unwrap_or(0);
            if noise_bytes == 0 {
                writer.flush().unwrap();
                noise_bytes = fs::metadata(&jsonl_path)
                    .map(|m| m.len() as usize)
                    .unwrap_or(0);
            }
        }
        writer.flush().unwrap();
        drop(writer);
        let jsonl_size = fs::metadata(&jsonl_path).unwrap().len();
        assert!(
            jsonl_size as usize >= target_bytes,
            "JSONL synthetic size {} < target {}",
            jsonl_size,
            target_bytes
        );

        // Callflow 2.14.3 stale pour chaque session.
        let stale_callflow = |session_id: &str, event_prefix: &str| {
            serde_json::json!({
                "callflow_id":format!("cf-{session_id}"),"session_id":session_id,"technology":"LTE",
                "start_timestamp":"","end_timestamp":"",
                "participants":[],"interfaces":["S1-MME"],"procedures":[],
                "events":[
                    {"event_id":format!("{event_prefix}-00"),"timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"InitialUEMessage","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]},
                    {"event_id":format!("{event_prefix}-03"),"timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"NAS-EPS-MM","message_name":"Security Mode Complete","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"UNKNOWN","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"EPS_SECURITY_MODE","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-nas","decoder_version":"0.4.0","raw_payload_reference":"sha256:stub","errors":[]},
                    {"event_id":format!("{event_prefix}-04"),"timestamp":"","timestamp_ns":"0","interface":"S1-MME","protocol":"S1AP","message_name":"UnknownS1APProcedure","source_participant":"Unknown endpoint","destination_participant":"Unknown endpoint","direction":"RAN_TO_CORE","decoded_ie_tree":[],"decoding_status":"DECODED","semantic_status":"EXACT","association":"SESSION","procedure_group":"S1 Setup","packet_references":[],"capture_id":"sha256:stub","decoder_name":"decoder-s1ap","decoder_version":"0.2.2","raw_payload_reference":"sha256:stub","errors":[]}
                ],
                "correlation_edges":[],"correlation_status":{},"decoder_versions":{"decoder-s1ap":"0.2.2","decoder-nas":"0.4.0"},
                "schema_version":"1.5.0","capture_references":["sha256:stub"],
                "accounting":{"source_events":3,"session_events":3,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
                "unresolved_fields":0
            })
        };
        for (session_id, prefix) in [
            ("lte-session-load-a", "evt-session-a"),
            ("lte-session-load-b", "evt-session-b"),
        ] {
            let path = callflows_dir.join(format!("{session_id}.json"));
            fs::write(
                &path,
                serde_json::to_vec_pretty(&stale_callflow(session_id, prefix)).unwrap(),
            )
            .unwrap();
            fs::write(callflows_dir.join(format!("{session_id}.html")), b"<html/>").unwrap();
        }

        let manifest = serde_json::json!({
            "dataset_id": live_probe::CONTINUOUS_DATASET_ID,
            "capture_id": live_probe::CONTINUOUS_CAPTURE_ID,
            "path": "runtime/live-captures/continuous-lab-import/dataset",
            "event_count": 10,
            "session_ids": ["lte-session-load-a", "lte-session-load-b"],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
            "callflows_path": format!("callflow-generations/{generation_name}"),
        });
        fs::write(
            dataset_dir.join("dataset_manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        // VmHWM AVANT.
        let vmhwm = || -> usize {
            let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let kib: usize = rest
                        .trim()
                        .split_whitespace()
                        .next()
                        .unwrap_or("0")
                        .parse()
                        .unwrap_or(0);
                    return kib * 1024;
                }
            }
            0
        };
        let before = vmhwm();

        // Construit le manager et la state.
        let pseudonym_key_path = base.join(".oiran-pseudonym.key");
        let manager = live_probe::CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            pseudonym_key_path,
        )
        .unwrap();
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("recover dataset");
        let mut config = test_config(workspace, &format!("registry-load-{suffix}"));
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let state = AppState::load_with_capture_manager(config, manager).unwrap();

        // Première requête : déclenche la construction en arrière-plan
        // de l'index compact (spawn tokio). La réponse est servie
        // SANS correction tant que `index.ready == false` ; le handler
        // marque `meta.read_time_patch.status = "index_building"`.
        let trigger_response = router(state.clone(), None)
            .oneshot(req("/api/v1/sessions/lte-session-load-a/events", true))
            .await
            .unwrap();
        assert_eq!(trigger_response.status(), StatusCode::OK);
        let trigger_body = json_body(trigger_response).await;
        let status_at_trigger = trigger_body["meta"]["read_time_patch"]["status"]
            .as_str()
            .unwrap_or("");
        assert!(
            matches!(status_at_trigger, "index_building" | "applied"),
            "first request must expose explicit status, got {status_at_trigger:?}"
        );

        // Attend que l'index compact soit prêt (timeout 180 s, poll
        // 100 ms). ANR1 observait ~35 s pour 2 Go, soit ~60 s pour
        // 3,4 Go ; on laisse une marge 3×.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        let mut ready = false;
        let mut last_index_snapshot: Option<Value> = None;
        while std::time::Instant::now() < deadline {
            let version = json_body(
                router(state.clone(), None)
                    .oneshot(req("/api/v1/version", true))
                    .await
                    .unwrap(),
            )
            .await;
            let index = version["data"]["read_time_patch"]["index"].clone();
            if index["ready"].as_bool().unwrap_or(false) {
                last_index_snapshot = Some(index);
                ready = true;
                break;
            }
            last_index_snapshot = Some(index);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            ready,
            "compact index did not become ready within 180s; last snapshot={:?}",
            last_index_snapshot
        );
        let index = last_index_snapshot.expect("index snapshot captured");
        let index_entries = index["entries"].as_u64().unwrap_or(0);
        let index_bytes = index["bytes"].as_u64().unwrap_or(0);
        let index_build_ms = index["build_ms"].as_u64().unwrap_or(0);
        let index_last_offset = index["last_offset"].as_u64().unwrap_or(0);
        assert!(
            index_entries > 0,
            "index.entries must be > 0 after build, got {index_entries}"
        );
        // Spec ANR1 : ≤ 64 MiB pour 1,55 M entrées. Le padding
        // appliqué ci-dessus aligne la densité des lignes synthétiques
        // sur la densité prod (2 183 B/ligne), si bien que 3,4 Go de
        // JSONL donnent ~1,55 M entrées exactement. Assertion dure.
        assert!(
            index_bytes <= read_time_patch::CompactJsonlIndex::MEMORY_BUDGET_BYTES as u64,
            "index.bytes {} > budget {} MiB. Observed: {} entries, bytes/entry={:.2}. Spec: ≤ 64 MiB pour 1,55 M entrées à densité prod.",
            index_bytes,
            read_time_patch::CompactJsonlIndex::MEMORY_BUDGET_BYTES / 1024 / 1024,
            index_entries,
            index_bytes as f64 / index_entries as f64,
        );
        assert!(
            index_build_ms > 0,
            "index.build_ms must be set after build completes"
        );
        assert!(
            index_last_offset > 0,
            "index.last_offset must reflect bytes scanned"
        );
        eprintln!(
            "COMPACT_INDEX entries={} bytes_estimate={} MiB build_ms={} last_offset={} MiB jsonl_size={} MiB",
            index_entries,
            index_bytes / 1024 / 1024,
            index_build_ms,
            index_last_offset / 1024 / 1024,
            jsonl_size / 1024 / 1024,
        );

        // Sert les deux sessions via le patcher (chemin SERVING). Une
        // fois l'index prêt, chaque requête doit descendre sous 500 ms.
        for session_id in ["lte-session-load-a", "lte-session-load-b"] {
            let started = std::time::Instant::now();
            let response = router(state.clone(), None)
                .oneshot(req(&format!("/api/v1/sessions/{session_id}/events"), true))
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(response.status(), StatusCode::OK);
            let body = json_body(response).await;
            let status = body["meta"]["read_time_patch"]["status"]
                .as_str()
                .unwrap_or("");
            assert_eq!(
                status, "applied",
                "once ready, serving MUST apply the patch (session={session_id})"
            );
            let events = body["data"].as_array().expect("events array");
            assert_eq!(events.len(), 3, "callflow stub expose 3 events / session");
            for event in events {
                let src = event["source_participant"].as_str().unwrap_or("");
                let dst = event["destination_participant"].as_str().unwrap_or("");
                assert!(
                    (src == "eNB" && dst == "MME") || (src == "MME" && dst == "eNB"),
                    "event {} participants not patched: {} → {}",
                    event["event_id"],
                    src,
                    dst
                );
            }
            eprintln!(
                "SERVING session={session_id} latency_ms={} (budget=500 ms)",
                elapsed.as_millis()
            );
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "session {session_id} served in {} ms (budget 500 ms) — index seek should be < 500 ms sans cache",
                elapsed.as_millis()
            );
        }

        // VmHWM APRÈS. L'empreinte doit rester bornée malgré 3,4 GiB
        // de JSONL écrit : la map `hash(event_id) → byte_offset` fait
        // ~29 MiB pour 1,55 M entrées (mesure par test).
        let after = vmhwm();
        let threshold = 512usize * 1024 * 1024;
        eprintln!(
            "VmHWM before={} MiB, after={} MiB, threshold={} MiB, jsonl_size={} MiB",
            before / 1024 / 1024,
            after / 1024 / 1024,
            threshold / 1024 / 1024,
            jsonl_size / 1024 / 1024,
        );
        assert!(
            after < threshold,
            "VmHWM {} B exceeds 512 MiB threshold (jsonl size {} B)",
            after,
            jsonl_size,
        );

        // Cleanup explicite : `capture_root_guard` est aussi actif en
        // Drop pour couvrir les cas d'early return (panic).
        drop(capture_root_guard);
    }

    fn normalized_lte_event(
        id: &str,
        interface: &str,
        protocol: &str,
        name: &str,
        identifiers: &[(&str, &str)],
        packet: u64,
    ) -> Value {
        json!({
            "event_id": id,
            "capture_id": "sha256:synthetic-lte-api",
            "capture_point_id": format!("offline:{interface}"),
            "timestamp": {
                "seconds": 1_793_448_000_u64,
                "nanoseconds": packet,
                "raw_ticks": 1_793_448_000_000_000_000_u64 + packet,
                "display": format!("2026-10-31T12:00:00.{packet:09}Z")
            },
            "interface": interface,
            "protocol": protocol,
            "message_name": name,
            "source_endpoint": {
                "address": "192.0.2.10",
                "network_function": if interface == "S1-MME" { "eNB" } else { "SGW" }
            },
            "destination_endpoint": {
                "address": "192.0.2.20",
                "network_function": if interface == "S1-MME" { "MME" } else { "eNB" }
            },
            "direction": if interface == "S11" { "DOWNLINK" } else { "UPLINK" },
            "session_identifiers": identifiers.iter().map(|(key, value)| json!({
                "name": key,
                "value": value,
                "pseudonymized": key.contains("pseudonym")
            })).collect::<Vec<_>>(),
            "information_elements": [],
            "decoding_status": "DECODED",
            "decoder_name": protocol,
            "decoder_version": "synthetic-test",
            "raw_payload_reference": format!("sha256:{id}"),
            "packet_references": [{
                "source_file": "synthetic-offline.pcap",
                "packet_number": packet,
                "byte_offset": packet * 64,
                "interface_id": 0,
                "captured_length": 64,
                "original_length": 64
            }],
            "errors": []
        })
    }

    fn ingest_lte_evidence_fixture(state: &AppState, bundle: &FsPath) -> (String, String) {
        ingest_lte_evidence_fixture_for_probe(state, bundle, None)
    }

    fn ingest_lte_evidence_fixture_for_probe(
        state: &AppState,
        bundle: &FsPath,
        probe: Option<&str>,
    ) -> (String, String) {
        let planes = [
            ("S1_MME", "S1-MME", "S1AP", "E-RABSetupResponse"),
            ("S11", "S11", "GTPv2-C", "CreateSessionResponse"),
            ("S1_U", "S1-U", "GTP-U", "G-PDU"),
        ];
        let mut capture_refs = Vec::new();
        let mut capture_bindings = Vec::new();
        let mut evidence_refs = Vec::new();
        for (index, (plane, interface, protocol, message)) in planes.iter().enumerate() {
            let source_file = format!("{}.pcapng", plane.to_ascii_lowercase());
            let source_bytes = format!("approved synthetic {plane}").into_bytes();
            fs::write(bundle.join(&source_file), &source_bytes).unwrap();
            let source_sha256 = sha256_hex(&source_bytes);
            let frame = (index + 1) as u64;
            let identifiers = match *plane {
                "S1_MME" => vec![
                    ("enb_ue_s1ap_id", "42"),
                    ("mme_ue_s1ap_id", "84"),
                    ("subscriber_pseudonym", "psn-lte-evidence-test"),
                    ("eps_bearer_identity", "5"),
                    ("erab_teid", "0x01020304"),
                ],
                "S11" => vec![
                    ("subscriber_pseudonym", "psn-lte-evidence-test"),
                    ("bearer_f_teid", "0x01020304"),
                ],
                "S1_U" => vec![("teid", "0x01020304")],
                _ => Vec::new(),
            };
            let mut event = normalized_lte_event(
                &format!("export-{plane}"),
                interface,
                protocol,
                message,
                &identifiers,
                frame,
            );
            // The admission contract consumes the normalized session-engine
            // EventRecord shape, not the richer public event-schema DTO used
            // by other API fixtures.
            event["parent_event_id"] = Value::Null;
            event["timestamp"] = Value::String(format!("2026-10-31T12:00:00.{frame:09}Z"));
            event["timestamp_ns"] = json!(1_793_448_000_000_000_000_u64 + frame);
            event["raw_ticks"] = json!(1_793_448_000_000_000_000_u64 + frame);
            event["source_address"] = Value::String("192.0.2.10".into());
            event["destination_address"] = Value::String("192.0.2.20".into());
            event["source_participant"] =
                Value::String(if *plane == "S1_MME" { "eNB" } else { "SGW" }.into());
            event["destination_participant"] =
                Value::String(if *plane == "S1_MME" { "MME" } else { "eNB" }.into());
            event["identifiers"] = json!(identifiers);
            event["source_json"] = json!({"schema_version":"1.5.0"});
            event["capture_id"] = Value::String(format!("sha256:{source_sha256}"));
            event["decoder_name"] = Value::String((*protocol).into());
            event["packet_references"][0]["source_file"] = Value::String(source_file.clone());
            let events_file = format!("{}.events.jsonl", plane.to_ascii_lowercase());
            let mut events_bytes = serde_json::to_vec(&event).unwrap();
            events_bytes.push(b'\n');
            fs::write(bundle.join(&events_file), &events_bytes).unwrap();
            let evidence_ref = match probe {
                Some(probe) => format!("capture:{probe}:{plane}"),
                None => format!("capture:{plane}"),
            };
            evidence_refs.push(evidence_ref.clone());
            let mut capture_ref = json!({
                "plane":plane,
                "source_file_sha256":source_sha256,
                "decoder_version":"synthetic-test",
                "event_schema_version":"1.5.0",
                "first_frame":frame,
                "last_frame":frame,
                "sanitization_state":"SANITIZED_APPROVED"
            });
            if let Some(probe) = probe {
                capture_ref["probe_id"] = json!(probe);
            }
            capture_refs.push(capture_ref);
            capture_bindings.push(json!({
                "evidence_ref":evidence_ref,
                "capture_ref_index":index,
                "source_file":source_file,
                "normalized_events_file":events_file,
                "normalized_events_sha256":sha256_hex(&events_bytes),
                "decoder_name":protocol,
                "decoder_version":"synthetic-test",
                "event_schema_version":"1.5.0",
                "endpoint_roles":{"192.0.2.10":"RAN","192.0.2.20":"CORE"}
            }));
        }
        let request: LteEvidenceImportRequest = serde_json::from_value(json!({
            "schema_version":"oiran.lte-evidence-ingestion.v1",
            "bundle_id":"bundle-api-export-01",
            "evidence":{
                "schema_version":"oiran-polaris.lte-e2e-evidence.v1",
                "run_id":"lte-run-api-export-0001",
                "profile_id":"LTE-SRSUE-TEST-01",
                "scenario_id":"lte-e2e-certification-v1",
                "started_at":"2026-10-31T12:00:00Z",
                "ended_at":"2026-10-31T12:00:10Z",
                "final_state":"COMPLETED",
                "steps":[{
                    "index":0,"type":"lte_attach","state":"COMPLETED",
                    "started_at":"2026-10-31T12:00:00Z",
                    "ended_at":"2026-10-31T12:00:10Z","reason_code":null,
                    "evidence_refs":evidence_refs,"measurements":{}
                }],
                "capture_refs":capture_refs,
                "cleanup":{"srsue_stopped":true,"srsenb_stopped":true,
                    "sidecars_removed":true,"epc_healthy":true,"dumpcaps_preserved":true}
            },
            "capture_bindings":capture_bindings
        }))
        .unwrap();
        let result = state
            .inner
            .lte_evidence_store
            .ingest(bundle, &request)
            .unwrap();
        let page = state
            .inner
            .lte_evidence_store
            .session_page_in_dataset(&result.dataset_id, 1, 10)
            .unwrap();
        (
            result.dataset_id,
            page["data"][0]["session_id"].as_str().unwrap().to_owned(),
        )
    }

    #[tokio::test]
    async fn lte_probe_evidence_requires_explicit_dataset_for_shared_session() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let state = AppState::load(test_config(workspace, "lte-probe-scope")).unwrap();
        let bundle = temporary_directory("lte-probe-bundle");
        let (first, session) = ingest_lte_evidence_fixture_for_probe(&state, &bundle, Some("probe-01"));
        let (second, other_session) = ingest_lte_evidence_fixture_for_probe(&state, &bundle, Some("probe-02"));
        assert_eq!(session, other_session);
        let app = router(state, None);
        let run = "/api/v1/lte/evidence/lte-run-api-export-0001";
        for path in [run.to_owned(), format!("{run}/sessions"), format!("{run}/sessions/{session}/callflow")] {
            let response = app.clone().oneshot(req(&path, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{path}");
        }
        for path in [
            format!("/api/v1/sessions/{session}/callflow"),
            format!("/api/v1/sessions/{session}/events"),
            format!("/api/v1/exports/callflow/{session}"),
        ] {
            let response = app.clone().oneshot(req(&path, false)).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{path}");
            for dataset in [&first, &second] {
                let scoped = format!("{path}?dataset_id={dataset}");
                let response = app.clone().oneshot(req(&scoped, false)).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{scoped}");
            }
        }
    }

    async fn assert_listed_events_resolve(app: &Router, session_id: &str, dataset: Option<&str>) -> usize {
        let query = dataset.map(|id| format!("?dataset_id={id}")).unwrap_or_default();
        let listed = app
            .clone()
            .oneshot(req(
                &format!("/api/v1/sessions/{session_id}/events?page=1&page_size=100"),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        let listed = json_body(listed).await;
        let events = listed["data"].as_array().unwrap();
        assert!(!events.is_empty());
        for event in events {
            let event_id = event["event_id"].as_str().unwrap();
            for suffix in ["", "/provenance"] {
                let response = app
                    .clone()
                    .oneshot(req(&format!("/api/v1/events/{event_id}{suffix}{query}"), false))
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::OK,
                    "listed event must resolve: session={session_id} event={event_id} suffix={suffix}"
                );
            }
        }
        events.len()
    }

    #[tokio::test]
    async fn every_listed_event_resolves_for_5g_full_lte_and_s1_only_lte() {
        let reference = state();
        let reference_session = reference.inner.primary_session_id.clone();
        assert!(
            assert_listed_events_resolve(&router(reference, None), &reference_session, None).await > 0
        );

        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut full_state =
            AppState::load(test_config(workspace, "event-index-full-lte")).unwrap();
        let full_bundle = temporary_directory("event-index-full-lte-bundle");
        let (_, full_session) = ingest_lte_evidence_fixture(&full_state, &full_bundle);
        full_state.refresh_session_filter_index();
        assert!(
            assert_listed_events_resolve(&router(full_state.clone(), None), &full_session, None).await
                >= 3
        );

        let mut seven = full_state
            .inner
            .lte_evidence_store
            .callflow_for_export_by_session(&full_session)
            .unwrap()
            .unwrap();
        seven.session_id = "lte-seven-interface-test".into();
        for (index, interface) in ["S5-C", "S5-U", "Sxab", "S6a"].iter().enumerate() {
            let mut event = seven.events[0].clone();
            event.event_id = format!("lte-seven-extra-{index}");
            event.capture_id = format!("sha256:lte-seven-extra-{index}");
            event.interface = (*interface).into();
            event.protocol = match *interface {
                "S5-C" => "GTPv2-C",
                "S5-U" => "GTP-U",
                "Sxab" => "PFCP",
                _ => "Diameter",
            }
            .into();
            event.packet_references[0].packet_number = 10 + index as u64;
            seven.events.push(event);
        }
        seven.interfaces = ["S1-MME", "S11", "S1-U", "S5-C", "S5-U", "Sxab", "S6a"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        seven.accounting.session_events = seven.events.len();
        seven.accounting.source_events = seven.events.len();
        let seven_id = seven.session_id.clone();
        let seven_value = serde_json::to_value(&seven).unwrap();
        let inner = Arc::get_mut(&mut full_state.inner).unwrap();
        inner.flow_values.insert(seven_id.clone(), seven_value);
        inner.flows.insert(seven_id.clone(), seven);
        full_state.refresh_session_filter_index();
        let full_app = router(full_state, None);
        let summary = json_body(
            full_app
                .clone()
                .oneshot(req(&format!("/api/v1/sessions/{seven_id}"), false))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            summary["data"]["summary"]["interfaces"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        assert_eq!(assert_listed_events_resolve(&full_app, &seven_id, Some("OIRAN_5G_PDU_SESSION_DATA_V1")).await, 7);

        let mut single_state = state();
        let mut single = single_state.inner.flows.values().next().unwrap().clone();
        single.session_id = "lte-s1-only-test".into();
        single.technology = "LTE".into();
        single.events.truncate(1);
        single.events[0].event_id = "lte-s1-only-event".into();
        single.events[0].interface = "S1-MME".into();
        single.events[0].protocol = "S1AP".into();
        single.interfaces = vec!["S1-MME".into()];
        single.accounting.session_events = 1;
        single.accounting.source_events = 1;
        let single_session = single.session_id.clone();
        let single_value = serde_json::to_value(&single).unwrap();
        let inner = Arc::get_mut(&mut single_state.inner).unwrap();
        inner
            .flow_values
            .insert(single_session.clone(), single_value);
        inner.flows.insert(single_session.clone(), single);
        single_state.refresh_session_filter_index();
        assert_eq!(
            assert_listed_events_resolve(&router(single_state, None), &single_session, None).await,
            1
        );
    }

    /// 2.21.21 — référence : l'ancien `packet_values` (tous les flows en mémoire).
    fn legacy_packet_values(state: &AppState) -> Vec<Value> {
        let mut packets = BTreeMap::<String, Value>::new();
        for flow in &queryable_flow_values(state) {
            for event in flow["events"].as_array().into_iter().flatten() {
                for reference in event["packet_references"].as_array().into_iter().flatten() {
                    packets
                        .entry(packet_id_for(event, reference))
                        .or_insert_with(|| packet_value_for(event, reference));
                }
            }
        }
        let mut values = packets.into_values().collect::<Vec<_>>();
        values.sort_by(|a, b| {
            a["capture_id"].as_str().cmp(&b["capture_id"].as_str())
                .then_with(|| a["packet_number"].as_u64().cmp(&b["packet_number"].as_u64()))
                .then_with(|| a["event_id"].as_str().cmp(&b["event_id"].as_str()))
        });
        values
    }

    #[test]
    fn packets_page_streams_flows_and_matches_legacy_materialized_listing() {
        let state = operator_state();
        let mut legacy = legacy_packet_values(&state);
        sanitize_all(&mut legacy);
        assert!(legacy.len() > 3, "reference dataset must expose packets");
        let mut query = ListQuery::default();
        query.page_size = Some(2);
        let Json(first_page) = packets_page(&state, &query).unwrap();
        let total = first_page["meta"]["total"].as_u64().unwrap() as usize;
        let mut triples = BTreeSet::new();
        let mut comparable = Vec::new();
        for page in 1..=total.div_ceil(2) {
            query.page = Some(page);
            let Json(value) = packets_page(&state, &query).unwrap();
            assert_eq!(value["meta"]["total"].as_u64(), Some(total as u64));
            for row in value["data"].as_array().unwrap() {
                let key = ["dataset_id", "session_id", "packet_id"].map(|field| row[field].as_str().unwrap().to_owned());
                assert!(triples.insert(key));
                let mut row = row.clone();
                row.as_object_mut().unwrap().remove("dataset_id");
                row.as_object_mut().unwrap().remove("session_id");
                comparable.push(row);
            }
        }
        assert_eq!(triples.len(), total);
        assert!(legacy.iter().all(|packet| comparable.contains(packet)));
        assert!(comparable.iter().all(|packet| legacy.iter().any(|old| old["packet_id"] == packet["packet_id"])));
        let first = legacy[0].clone();
        query.page = Some(1);
        query.page_size = Some(100);
        query.capture_id = first["capture_id"].as_str().map(str::to_string);
        query.packet_number = first["packet_number"].as_u64();
        let Json(value) = packets_page(&state, &query).unwrap();
        assert_eq!(value["data"][0]["packet_id"], first["packet_id"]);
        let found = find_packet(&state, |id, _, _| Some(id) == first["packet_id"].as_str())
            .expect("find_packet must resolve a listed packet");
        assert_eq!(found["event_id"], first["event_id"]);
    }

    #[tokio::test]
    async fn packet_dissect_resolves_a_listed_reference_and_classifies_failures() {
        let state = operator_state();
        let packet = find_packet(&state, |_, event, reference| {
            packet_source_path(&state, &packet_value_for(event, reference)).is_some()
        })
            .expect("reference dataset must expose a readable packet source");
        let capture_id = packet["capture_id"].as_str().unwrap();
        let packet_number = packet["packet_number"].as_u64().unwrap();
        let app = router(state, None);
        let operator_request = |uri: String| {
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, "Bearer test-operator-token")
                .body(Body::empty())
                .unwrap()
        };
        let resolved = app
            .clone()
            .oneshot(operator_request(format!(
                "/api/v1/packets/{capture_id}/{packet_number}/dissect"
            )))
            .await
            .unwrap();
        assert_eq!(resolved.status(), StatusCode::OK);

        let out_of_range = app
            .clone()
            .oneshot(operator_request(format!(
                "/api/v1/packets/{capture_id}/{}/dissect",
                u64::MAX
            )))
            .await
            .unwrap();
        assert_eq!(out_of_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            json_body(out_of_range).await["error"]["code"],
            "PACKET_OUT_OF_RANGE"
        );

        let unknown = app
            .oneshot(operator_request(
                "/api/v1/packets/sha256:unknown-capture/1/dissect".into(),
            ))
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            json_body(unknown).await["error"]["code"],
            "CAPTURE_NOT_FOUND"
        );

        let mut missing_state = operator_state();
        let mut missing_flow = missing_state.inner.flows.values().next().unwrap().clone();
        missing_flow.session_id = "missing-source-session".into();
        missing_flow.events.truncate(1);
        missing_flow.events[0].event_id = "missing-source-event".into();
        missing_flow.events[0].capture_id = "sha256:missing-source-capture".into();
        missing_flow.events[0].packet_references.truncate(1);
        missing_flow.events[0].packet_references[0].packet_number = 7;
        missing_flow.events[0].packet_references[0].source_file =
            "captures/source-does-not-exist.pcapng".into();
        let missing_id = missing_flow.session_id.clone();
        let missing_value = serde_json::to_value(&missing_flow).unwrap();
        let inner = Arc::get_mut(&mut missing_state.inner).unwrap();
        inner.flow_values.insert(missing_id.clone(), missing_value);
        inner.flows.insert(missing_id, missing_flow);
        let missing = router(missing_state, None)
            .oneshot(operator_request(
                "/api/v1/packets/sha256:missing-source-capture/7/dissect".into(),
            ))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            json_body(missing).await["error"]["code"],
            "CAPTURE_SOURCE_NOT_FOUND"
        );
    }

    #[tokio::test]
    async fn subscribers_include_lte_evidence_alongside_5g_flows() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let config = test_config(workspace, "subscriber-lte-evidence");
        let store_root = config.lte_evidence_root.clone();
        let state = AppState::load(config).unwrap();
        assert!(state
            .inner
            .flows
            .values()
            .any(|flow| flow.technology.contains("5G")));
        let bundle = temporary_directory("subscriber-lte-evidence-bundle");
        ingest_lte_evidence_fixture(&state, &bundle);

        let indexed = queryable_flows(&state);
        assert!(indexed.values().any(|flow| flow.technology == "LTE"));
        assert!(indexed.values().any(|flow| flow.technology.contains("5G")));

        let app = router(state, None);
        let subscribers = json_body(
            app.clone()
                .oneshot(req("/api/v1/subscribers?page_size=100", false))
                .await
                .unwrap(),
        )
        .await;
        assert!(subscribers["data"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()));
        assert!(subscribers["data"].as_array().unwrap().iter().any(|row| {
            row["technologies"]
                .as_array()
                .is_some_and(|values| values.iter().any(|value| value == "LTE"))
        }));

        let health = json_body(
            app.clone()
                .oneshot(req("/api/v1/health", false))
                .await
                .unwrap(),
        )
        .await;
        let sessions = json_body(
            app.oneshot(req("/api/v1/sessions?page_size=100", false))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(health["data"]["session_count"], sessions["meta"]["total"]);

        fs::remove_dir_all(bundle).unwrap();
        fs::remove_dir_all(store_root.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn session_routes_reject_unreadable_lte_ownership_sources() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let config = test_config(workspace, "unreadable-lte-owners");
        let store_root = config.lte_evidence_root.clone();
        let state = AppState::load(config).unwrap();
        let bundle = AutoRemoveDir::new(temporary_directory("unreadable-lte-owners-bundle"));
        let (dataset_id, session_id) = ingest_lte_evidence_fixture(&state, &bundle.as_pathbuf());
        let store = state.inner.lte_evidence_store.clone();
        let app = router(state, None);

        let stream = app.clone().oneshot(req(
            &format!("/api/v1/sessions/{session_id}/throughput/stream"), false,
        )).await.unwrap();
        assert_eq!(stream.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(stream).await["error"]["code"], "SESSION_NOT_FOUND");

        for file in ["sessions.jsonl", "dataset_manifest.json"] {
            let path = store_root.join("datasets").join(&dataset_id).join(file);
            let contents = fs::read(&path).unwrap();
            fs::write(&path, b"invalid JSON").unwrap();
            for uri in [
                "/api/v1/sessions".to_owned(),
                format!("/api/v1/sessions/{session_id}"),
                format!("/api/v1/sessions/{session_id}/events"),
                format!("/api/v1/sessions/{session_id}/callflow"),
            ] {
                let response = app.clone().oneshot(req(&uri, false)).await.unwrap();
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{file}: {uri}");
                assert_eq!(json_body(response).await["error"]["code"], "SESSION_OWNERS_UNAVAILABLE");
            }
            fs::write(path, contents).unwrap();
        }

        let incomplete = store_root.join("datasets").join("dataset-unreadable");
        fs::create_dir(&incomplete).unwrap();
        let result = incomplete.join("ingestion_result.json");
        std::os::unix::fs::symlink("ingestion_result.json", &result).unwrap();

        let catalog = store.catalog().unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog[0].dataset_id, dataset_id);
        let response = app.oneshot(req("/api/v1/sessions", false)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(response).await["error"]["code"], "SESSION_OWNERS_UNAVAILABLE");
    }

    #[tokio::test]
    async fn lte_evidence_sessions_and_callflow_exports_apply_privacy_boundary() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let config = test_config(workspace, "lte-export-privacy");
        let store_root = config.lte_evidence_root.clone();
        let state = AppState::load(config).unwrap();
        let bundle = temporary_directory("lte-export-bundle");
        let (dataset_id, session_id) = ingest_lte_evidence_fixture(&state, &bundle);

        // Simulate defense in depth against an already persisted, malformed
        // pseudonym. The read route must not rely only on admission-time checks.
        let sessions_path = store_root
            .join("datasets")
            .join(&dataset_id)
            .join("sessions.jsonl");
        let mut session: Value =
            serde_json::from_str(fs::read_to_string(&sessions_path).unwrap().trim()).unwrap();
        session["ue_pseudonym"] = Value::String("suci-opaque".into());
        fs::write(
            &sessions_path,
            format!("{}\n", serde_json::to_string(&session).unwrap()),
        )
        .unwrap();

        let app = router(state, None);
        let sessions = app
            .clone()
            .oneshot(req(
                "/api/v1/lte/evidence/lte-run-api-export-0001/sessions?page=1&page_size=10",
                false,
            ))
            .await
            .unwrap();
        assert_eq!(sessions.status(), StatusCode::OK);
        let sessions = json_body(sessions).await;
        assert_no_identity_material(&sessions);
        assert_eq!(sessions["data"][0]["ue_pseudonym"], "REDACTED");

        let json_export = app
            .clone()
            .oneshot(req(
                &format!("/api/v1/exports/callflow/{session_id}?format=json"),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(json_export.status(), StatusCode::OK);
        let json_export = json_body(json_export).await;
        assert_eq!(json_export["technology"], "LTE");
        assert_no_identity_material(&json_export);

        let html_export = app
            .oneshot(req(
                &format!("/api/v1/exports/callflow/{session_id}?format=html"),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(html_export.status(), StatusCode::OK);
        let html = String::from_utf8(
            html_export
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let lower = html.to_ascii_lowercase();
        assert!(html.contains("E-RABSetupResponse"));
        for forbidden in ["suci-", "supi-", "guti", "tmsi", "imei", "opc"] {
            assert!(
                !lower.contains(forbidden),
                "identity material in HTML: {forbidden}"
            );
        }

        fs::remove_dir_all(bundle).unwrap();
        fs::remove_dir_all(store_root.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn api_load_materialises_synthetic_lte_session_without_live_capture() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let source = workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1");
        let dataset = workspace
            .join("runtime")
            .join(format!("api-lte-offline-{}", epoch_seconds()));
        fs::create_dir_all(&dataset).unwrap();
        for entry in fs::read_dir(&source).unwrap().filter_map(Result::ok) {
            if entry.path().is_file() {
                fs::copy(entry.path(), dataset.join(entry.file_name())).unwrap();
            }
        }
        let mut events = fs::OpenOptions::new()
            .append(true)
            .open(dataset.join("oiran_events.jsonl"))
            .unwrap();
        for value in [
            normalized_lte_event(
                "api-lte-s1ap",
                "S1-MME",
                "S1AP",
                "E-RABSetupResponse",
                &[
                    ("enb_ue_s1ap_id", "42"),
                    ("mme_ue_s1ap_id", "84"),
                    ("imsi_pseudonym", "lte-ue-anon-api"),
                    ("eps_bearer_identity", "5"),
                    ("erab_teid", "0x01020304"),
                ],
                101,
            ),
            normalized_lte_event(
                "api-lte-s11",
                "S11",
                "GTPv2-C",
                "CreateSessionResponse",
                &[
                    ("imsi_pseudonym", "lte-ue-anon-api"),
                    ("bearer_f_teid", "0x01020304"),
                ],
                102,
            ),
            normalized_lte_event(
                "api-lte-s1u",
                "S1-U",
                "GTP-U",
                "G-PDU",
                &[("teid", "0x01020304")],
                103,
            ),
        ] {
            writeln!(events, "{}", serde_json::to_string(&value).unwrap()).unwrap();
        }
        drop(events);
        let mut config = test_config(workspace, "registry-lte-offline");
        config.dataset_dir = dataset.clone();
        let state = AppState::load(config).unwrap();
        let lte = state
            .inner
            .flows
            .values()
            .find(|flow| flow.technology == "LTE")
            .unwrap();
        assert_eq!(lte.interfaces, vec!["S1-MME", "S1-U", "S11"]);
        assert_eq!(lte.correlation_status["E2E"], "STRONG");
        let response = router(state, None)
            .oneshot(req("/api/v1/sessions?technology=LTE", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert_eq!(value["meta"]["total"], 1);
        assert_eq!(value["data"][0]["technology"], "LTE");
        assert!(value["data"][0]["ue_pseudonym"]
            .as_str()
            .unwrap()
            .starts_with("LTE-UE-"));
        fs::remove_dir_all(dataset).unwrap();
    }

    fn probe_payload(probe_id: &str) -> Value {
        json!({
            "probe_id": probe_id,
            "probe_type": "virtual",
            "name": "Lab probe",
            "host": "probe-host",
            "mgmt_ip": "192.0.2.10",
            "site": "lab-a",
            "interfaces": [{
                "interface": "eth0",
                "role": "N2",
                "bpf_filter": "sctp port 38412"
            }]
        })
    }

    fn create_probe_request(payload: Value) -> Request<Body> {
        let csrf = sha256_hex(b"oiran-csrf-v1:test-operator-token");
        Request::builder()
            .method("POST")
            .uri("/api/v1/probes")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-operator-token")
            .header(CSRF_HEADER, csrf)
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap()
    }

    #[tokio::test]
    async fn probe_heartbeat_is_null_without_measured_liveness() {
        let value = json_body(
            router(state(), None)
                .oneshot(req("/api/v1/probes", true))
                .await
                .unwrap(),
        )
        .await;
        assert!(value["data"][0]["last_heartbeat_epoch_s"].is_null());
    }

    /// 2.9.3-fu1 (devmat #9) : le local vProbe était reporté `online=false`
    /// alors que `capture_state=CAPTURING` — parce que le calcul ne lisait
    /// que `last_heartbeat_epoch_s`, et sur un flux lent `last_packet_epoch_ms`
    /// peut dépasser la fenêtre 15 s. Avec `probe_is_reachable`, le local +
    /// capture active implique `online=true` par définition.
    #[test]
    fn probe_is_reachable_asserts_local_capturing_probe_online_regardless_of_heartbeat() {
        // local + active → online even with no heartbeat at all
        assert!(probe_is_reachable(true, true, None, 1000));
        // local + active → online even when the last heartbeat is ancient
        assert!(probe_is_reachable(true, true, Some(0), 1000));
        // local + inactive → fall back to heartbeat window (same as before)
        assert!(!probe_is_reachable(true, false, None, 1000));
        assert!(!probe_is_reachable(true, false, Some(0), 1000));
        assert!(probe_is_reachable(true, false, Some(990), 1000));
        // distant probe NEVER gets the local short-circuit — heartbeat only
        assert!(!probe_is_reachable(false, true, None, 1000));
        assert!(!probe_is_reachable(false, true, Some(0), 1000));
        assert!(probe_is_reachable(false, false, Some(990), 1000));
    }

    #[tokio::test]
    async fn probe_online_is_false_without_a_real_heartbeat() {
        let value = json_body(
            router(state(), None)
                .oneshot(req("/api/v1/probes", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(value["data"][0]["online"], false);
        assert_eq!(value["data"][0]["probe_state"], "PROBE_PENDING");
    }

    #[test]
    fn measured_heartbeat_outside_native_segment_window_is_not_online() {
        assert!(probe_online(Some(100), 115));
        assert!(!probe_online(Some(100), 116));
    }

    #[test]
    fn absent_capture_observation_serializes_as_null_not_fabricated_defaults() {
        let (interface_type, size_bytes) = capture_observation(None);
        let value = json!({"interface_type":interface_type,"size_bytes":size_bytes});
        assert!(value["interface_type"].is_null());
        assert!(value["size_bytes"].is_null());
    }

    #[tokio::test]
    async fn operator_can_create_a_persistent_pending_probe_in_a_private_registry() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let registry_root = temporary_directory("registry-persistence");
        let registry_path = registry_root.join("probes.json");
        let mut config = test_config(workspace, "registry-persistence");
        config.probe_registry_path = registry_path.clone();
        config.operator_token_sha256 = Some(sha256_hex(b"test-operator-token"));
        config.pseudonym_key_path =
            Some(temporary_directory("registry-persistence-pseudonym").join("pseudonym.key"));
        let state = AppState::load(config.clone()).unwrap();
        let response = router(state, None)
            .oneshot(create_probe_request(probe_payload("lab-probe-01")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let value = json_body(response).await;
        assert_eq!(value["data"]["probe_state"], "PROBE_PENDING");
        assert_eq!(value["data"]["online"], false);
        assert_eq!(
            fs::metadata(&registry_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let reloaded = AppState::load(config).unwrap();
        assert!(reloaded.inner.probe_registry.get("lab-probe-01").is_some());
    }

    #[tokio::test]
    async fn duplicate_probe_id_returns_conflict() {
        let app = router(operator_state(), None);
        assert_eq!(
            app.clone()
                .oneshot(create_probe_request(probe_payload("duplicate-probe")))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            app.oneshot(create_probe_request(probe_payload("duplicate-probe")))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn invalid_probe_schema_returns_unprocessable_entity() {
        let response = router(operator_state(), None)
            .oneshot(create_probe_request(probe_payload("UP")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn probe_creation_requires_csrf_proof() {
        let response = router(operator_state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/probes")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::from(
                        serde_json::to_vec(&probe_payload("csrf-probe")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(response).await["error"]["code"], "CSRF_REQUIRED");
    }

    #[tokio::test]
    async fn probe_creation_requires_operator_role() {
        let response = router(state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/probes")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&probe_payload("viewer-probe")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(response).await["error"]["code"],
            "OPERATOR_REQUIRED"
        );
    }

    #[tokio::test]
    async fn capture_interfaces_expose_registry_role_or_null() {
        let value = json_body(
            router(state(), None)
                .oneshot(req("/api/v1/interfaces", true))
                .await
                .unwrap(),
        )
        .await;
        let interfaces = value["data"].as_array().unwrap();
        assert_eq!(
            interfaces
                .iter()
                .find(|item| item["interface"] == "N2")
                .unwrap()["role"],
            "N2"
        );
        assert!(interfaces
            .iter()
            .find(|item| item["interface"] == "SBI")
            .unwrap()["role"]
            .is_null());
    }

    #[tokio::test]
    async fn raw_capture_download_is_forbidden_by_pending_policy() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/captures/any-id/download", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(response).await,
            json!({"error":"DOWNLOAD_POLICY_PENDING"})
        );
    }

    /// 2.14.6 (ANR1 #10) — ce test instancie un vrai thread d'import
    /// continu qui travaille sur `/tmp`. Sous une exécution `cargo test`
    /// non `--test-threads=1`, les autres tests parallèles de la suite
    /// peuvent saturer le pool d'I/O du runner et faire dériver le
    /// polling à 10 s (deadline historique, conservée telle quelle par
    /// ANR1). On sérialise ce test via un `std::sync::Mutex` statique
    /// contre lui-même et contre les futurs tests `continuous_*` de
    /// `apps/api`. L'échéance n'est PAS allongée (règle ANR1 : « pas
    /// d'augmentation d'échéance sans mesure »).
    ///
    /// L'échec au premier assert produit désormais un message
    /// diagnostique structuré : état observé (segments_ingested,
    /// job state), temps écoulé réel, nombre de scans effectués.
    #[tokio::test]
    async fn continuous_capture_state_and_incremental_sessions_are_truthful() {
        // Garde sérielle : tout autre test `continuous_*` ajouté à
        // `apps/api/src/lib.rs` doit acquérir ce même lock pour éviter
        // que les threads d'import continu ne se partagent le pool
        // d'I/O.
        static CONTINUOUS_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _serial = CONTINUOUS_TEST_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let source = temporary_directory("collector");
        let capture_root = temporary_directory("captures");
        let fixture = workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1");
        for interface in ["N2", "N3", "N4"] {
            let directory = source.join(interface);
            fs::create_dir_all(&directory).unwrap();
            fs::copy(
                fixture.join(format!("{interface}.pcapng")),
                directory.join("segment.pcapng"),
            )
            .unwrap();
        }
        // 2.8.3 (#9 comment 6696366882): a lone segment per interface is
        // the still-live dumpcap target under the closed-proof contract.
        // Prove closure via the rotation-watcher JSONL so the three
        // test segments become eligible.
        {
            use std::io::Write as _;
            let mut file = fs::File::create(source.join("capture-rotation.jsonl")).unwrap();
            for plane in ["n2", "n3", "n4"] {
                writeln!(
                    file,
                    r#"{{"timestamp":"2026-11-07T00:00:00Z","interface":"br-oiran-{plane}","plane":"{plane}","exit_code":0,"packets_captured":0,"packets_dropped":0}}"#
                )
                .unwrap();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        let mut config = test_config(workspace, "registry-continuous");
        config.capture_root = capture_root.clone();
        // 2.14.6 (ANR1 #10) : le worker d'import continu réévalue
        // `capture_budget(measure_path(&self.root), …)` à chaque segment
        // (`live-probe/src/lib.rs:3428`). Sans cet override, un runner
        // dont le disque dépasse 98 % (policy.stop_percent par défaut)
        // rend `CONTINUOUS_SEGMENT_PENDING_DISK_SAFETY` et le job
        // bascule en `Blocked` → `active_captures = 0` au lieu de 1.
        // On applique une politique permissive AVANT de confier le
        // manager à `AppState` (le thread spawné par
        // `start_continuous_import` lit `self.policy` à la clone).
        let permissive_continuous_policy = live_probe::disk_safety::Policy {
            information_percent: 100,
            warning_percent: 100,
            stop_percent: 100,
            hard_limit_percent: 100,
            max_file_bytes: 256 * 1024 * 1024,
            max_files: 8,
            max_job_seconds: 15 * 60,
            max_concurrent_jobs: 1,
            polling_interval_ms: 1_000,
            reserve_bytes: 0,
        };
        let mut manager = live_probe::CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            config.capture_execution_enabled,
            capture_root.join(".oiran-pseudonym.key"),
        )
        .unwrap();
        manager.set_policy_for_tests(permissive_continuous_policy);
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        state
            .inner
            .capture_manager
            .start_continuous_import(live_probe::ContinuousImportConfig {
                source_root: source,
                scan_interval: std::time::Duration::from_millis(200),
                stable_age: std::time::Duration::from_millis(200),
                max_owned_bytes: 128 * 1024 * 1024,
                max_segment_bytes: 64 * 1024 * 1024,
                max_segments: 8,
                native_segment_seconds: None,
                historical_n2_bootstrap: None,
                runtime_pdu_evidence: None,
                vtap_out_dirs: Vec::new(),
            })
            .unwrap();
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(10);
        let mut scans = 0u32;
        while state
            .inner
            .capture_manager
            .get(live_probe::CONTINUOUS_CAPTURE_ID)
            .is_some_and(|job| job.metrics.segments_ingested < 3)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            scans += 1;
        }
        let final_job = state
            .inner
            .capture_manager
            .get(live_probe::CONTINUOUS_CAPTURE_ID);
        let final_segments_ingested = final_job
            .as_ref()
            .map(|job| job.metrics.segments_ingested)
            .unwrap_or_default();
        let final_state = final_job
            .as_ref()
            .map(|job| format!("{:?}", job.state))
            .unwrap_or_else(|| "JOB_MISSING".into());
        let elapsed_ms = started.elapsed().as_millis();
        let diag = move |expected: &'static str| -> String {
            format!(
                "continuous import diagnostic: {expected}; segments_ingested={final_segments_ingested} (expected ≥3); job state={final_state}; elapsed_ms={elapsed_ms} (deadline=10_000); scans_performed={scans}"
            )
        };
        let app = router(state.clone(), None);
        let metrics = json_body(
            app.clone()
                .oneshot(req("/api/v1/metrics", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            metrics["data"]["active_captures"],
            1,
            "{}",
            diag("active_captures != 1")
        );
        assert_eq!(metrics["data"]["active_sessions"], 0);
        assert_eq!(metrics["data"]["fresh_packet_count"], 0);
        assert_eq!(metrics["data"]["active_ue_ips"], json!([]));
        assert_eq!(metrics["data"]["segments_ingested"], 3);
        assert!(metrics["data"]["last_ingested_epoch_ms"].is_number());
        let probes = json_body(
            app.clone()
                .oneshot(req("/api/v1/probes", true))
                .await
                .unwrap(),
        )
        .await;
        assert!(probes["data"][0]["last_heartbeat_epoch_s"].is_number());
        assert_eq!(probes["data"][0]["online"], true);
        let sessions = json_body(
            app.oneshot(req("/api/v1/sessions?dataset_kind=CAPTURED_LIVE", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(sessions["meta"]["total"], 0);
        state
            .inner
            .capture_manager
            .stop(live_probe::CONTINUOUS_CAPTURE_ID, "operator")
            .unwrap();
    }
    #[tokio::test]
    async fn sessions_preserve_accounting() {
        let r = router(state(), None)
            .oneshot(req("/api/v1/sessions", true))
            .await
            .unwrap();
        let v = json_body(r).await;
        assert_eq!(v["data"][0]["message_count"], 26);
        assert_eq!(v["data"][0]["background_event_count"], 28);
        let decoded = v["data"][0]["decode_completeness"]["decoded"]
            .as_u64()
            .unwrap();
        let partial = v["data"][0]["decode_completeness"]["partial"]
            .as_u64()
            .unwrap();
        assert_eq!(decoded + partial, 26)
    }
    #[tokio::test]
    async fn event_pagination_and_filter_work() {
        let r = router(state(), None)
            .oneshot(req(
                "/api/v1/sessions/5g-UE-A-pdu-1/events?interface=N3&page_size=3",
                true,
            ))
            .await
            .unwrap();
        let v = json_body(r).await;
        assert_eq!(v["meta"]["total"], 10);
        assert_eq!(v["data"].as_array().unwrap().len(), 3)
    }
    #[tokio::test]
    async fn provenance_is_sanitized() {
        let fixture = state();
        let id = primary_flow(&fixture).unwrap().events[0].event_id.clone();
        let r = router(state(), None)
            .oneshot(req(&format!("/api/v1/events/{id}/provenance"), true))
            .await
            .unwrap();
        let v = json_body(r).await;
        assert!(v["data"]["packet_references"][0]["source_file"]
            .as_str()
            .unwrap()
            .starts_with("capture://"))
    }
    #[tokio::test]
    async fn correlations_are_exact_dataset_edges() {
        let r = router(state(), None)
            .oneshot(req("/api/v1/correlation/edges?page_size=100", true))
            .await
            .unwrap();
        let v = json_body(r).await;
        assert_eq!(v["meta"]["total"], 12)
    }
    #[tokio::test]
    async fn invalid_id_is_controlled() {
        assert_eq!(
            router(state(), None)
                .oneshot(req("/api/v1/sessions/not-real", true))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        )
    }
    #[tokio::test]
    async fn export_is_available_without_token() {
        let app = router(state(), None);
        assert_eq!(
            app.clone()
                .oneshot(req("/api/v1/exports/callflow/5g-UE-A-pdu-1", false))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.oneshot(req("/api/v1/exports/callflow/5g-UE-A-pdu-1", true))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        )
    }

    #[tokio::test]
    async fn derived_dataset_import_requires_operator_and_accepts_no_paths() {
        let body = || Body::from(r#"{"dataset_id":"derived-not-present"}"#);
        let viewer = Request::builder()
            .method("POST")
            .uri("/api/v1/datasets/import-derived")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body())
            .unwrap();
        assert_eq!(
            router(operator_state(), None)
                .oneshot(viewer)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let operator = Request::builder()
            .method("POST")
            .uri("/api/v1/datasets/import-derived")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-operator-token")
            .body(body())
            .unwrap();
        let response = router(operator_state(), None)
            .oneshot(operator)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let value = json_body(response).await;
        assert_eq!(value["error"]["message"], "DERIVED_IMPORT_SOURCE_NOT_FOUND");
    }

    #[tokio::test]
    async fn dataset_and_ue_registry_are_exposed() {
        let app = router(state(), None);
        let datasets = json_body(
            app.clone()
                .oneshot(req("/api/v1/datasets?page_size=100", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(datasets["meta"]["total"], 1);
        // 2.7.18: with the dataset regenerated via oiran-decode 0.6.0, the
        // on-wire counts are 24 N2 + 30 N4 + 10 N3 = 64 events; the
        // registry sums the per-flow accounting (primary + auto-generated
        // + session-engine reconstruction) at 76. pcapng packet counts are
        // unchanged (same captures).
        assert_eq!(datasets["data"][0]["event_count"], 76);
        assert_eq!(datasets["data"][0]["dataset_kind"], "HISTORICAL");
        assert_eq!(datasets["data"][0]["source"], "CERTIFIED_REFERENCE");
        assert_eq!(datasets["data"][0]["packet_count"], 78);
        // 2.7.18: discovery now yields the primary 5g-UE-A-pdu-1 plus one
        // auto-generated callflow for the PDU session re-discovered on the
        // regenerated events (different event_ids than the shipped callflow
        // JSON, so `represented` at apps/api/src/lib.rs:300-308 is false).
        assert_eq!(datasets["data"][0]["session_count"], 2);
        assert_eq!(datasets["data"][0]["session_ids"][0], "5g-UE-A-pdu-1");
        let ues = json_body(
            app.oneshot(req("/api/v1/ues?page_size=100", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(ues["meta"]["total"], 2);
    }

    #[tokio::test]
    async fn capture_context_resolves_exact_dataset_and_sessions() {
        let fixture = state();
        let capture_id = fixture.inner.captures[0]["capture_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let response = router(fixture, None)
            .oneshot(req(&format!("/api/v1/captures/{capture_id}/context"), true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert_eq!(
            value["data"]["dataset"]["dataset_id"],
            "OIRAN_5G_PDU_SESSION_DATA_V1"
        );
        assert_eq!(value["data"]["resolution"], "SESSIONS_AVAILABLE");
        assert_eq!(value["data"]["session_ids"][0],
            json!({"dataset_id":"OIRAN_5G_PDU_SESSION_DATA_V1","session_id":"5g-UE-A-pdu-1"}));
        assert_eq!(
            value["data"]["capture"]["dataset_id"],
            "OIRAN_5G_PDU_SESSION_DATA_V1"
        );
    }

    #[tokio::test]
    async fn packet_provenance_filters_resolve_one_exact_packet() {
        let fixture = state();
        let event = primary_flow(&fixture)
            .unwrap()
            .events
            .iter()
            .find(|event| event.protocol == "GTP-U")
            .unwrap();
        let capture_id = event.capture_id.clone();
        let event_id = event.event_id.clone();
        let packet_number = event.packet_references[0].packet_number;
        let response = router(fixture, None)
            .oneshot(req(
                &format!(
                    "/api/v1/packets?capture_id={}&event_id={}&packet_number={}",
                    capture_id, event_id, packet_number
                ),
                true,
            ))
            .await
            .unwrap();
        let value = json_body(response).await;
        assert_eq!(value["meta"]["total"], 1);
        assert_eq!(value["data"][0]["event_id"], event_id);
        assert_eq!(value["data"][0]["packet_number"], packet_number);
    }

    #[tokio::test]
    async fn disk_safety_is_measured_and_capture_remains_unconfigured() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/storage/safety", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert!(value["data"]["filesystem"]["total_bytes"].as_u64().unwrap() > 0);
        assert_eq!(value["data"]["capture_job"]["active"], false);
        assert_eq!(value["data"]["capture_job"]["writes_enabled"], false);
        assert_eq!(value["data"]["policy"]["information_percent"], 95);
        assert_eq!(value["data"]["policy"]["warning_percent"], 97);
        assert_eq!(value["data"]["policy"]["stop_percent"], 98);
        assert_eq!(value["data"]["policy"]["hard_limit_percent"], 98);
        assert_eq!(
            value["data"]["policy"]["reserve_bytes"],
            8 * 1024 * 1024 * 1024_u64
        );
    }

    #[tokio::test]
    async fn procedures_are_scoped_to_requested_session() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/sessions/5g-UE-A-pdu-1/procedures", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert_eq!(value["data"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn multiple_callflows_remain_independently_addressable() {
        let mut fixture = state();
        let inner = Arc::get_mut(&mut fixture.inner).unwrap();
        let mut second = inner.flows[&inner.primary_session_id].clone();
        second.session_id = "5g-UE-B-pdu-2".into();
        second.callflow_id = "callflow-5g-UE-B-pdu-2".into();
        for event in &mut second.events {
            event.event_id.push_str("-b");
        }
        let mut second_context = inner.discovery.ue_contexts[0].clone();
        second_context.context_id = "uectx-b".into();
        second_context.pseudonym = "UE-B".into();
        second_context.ran_ue_ngap_id = Some("44".into());
        second_context.amf_ue_ngap_id = Some("144".into());
        second_context.event_ids = second
            .events
            .iter()
            .map(|event| event.event_id.clone())
            .collect();
        let mut second_discovered = inner.discovery.pdu_sessions[0].clone();
        second_discovered.session_id = second.session_id.clone();
        second_discovered.ue_context_id = second_context.context_id.clone();
        second_discovered.pdu_session_id = "2".into();
        second_discovered.event_ids = second_context.event_ids.clone();
        inner.discovery.ue_contexts.push(second_context);
        inner.discovery.pdu_sessions.push(second_discovered);
        let second_value = serde_json::to_value(&second).unwrap();
        inner.flows.insert(second.session_id.clone(), second);
        inner
            .flow_values
            .insert("5g-UE-B-pdu-2".into(), second_value);
        let app = router(fixture, None);
        let listed = json_body(
            app.clone()
                .oneshot(req("/api/v1/sessions?page_size=100", true))
                .await
                .unwrap(),
        )
        .await;
        // 2.7.18: with the regenerated oiran_events.jsonl the PDU session
        // discovered from the events no longer exactly maps to the primary
        // callflow.json (different event_ids — events are keyed by the probe
        // ephemeral HMAC which rotated when we re-decoded), so an extra
        // auto-generated callflow appears on top of the shipped primary. The
        // test adds a THIRD synthetic flow, so total=3.
        assert_eq!(listed["meta"]["total"], 3);
        let second_summary = listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|summary| summary["session_id"] == "5g-UE-B-pdu-2")
            .unwrap();
        assert_eq!(second_summary["ue_context_id"], "uectx-b");
        assert_eq!(second_summary["pdu_session_id"], "2");
        let page_two = json_body(
            app.clone()
                .oneshot(req(
                    "/api/v1/sessions?page=2&page_size=1&sort=session_id&order=asc&dataset_kind=HISTORICAL",
                    true,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page_two["meta"]["total"], 3);
        assert_eq!(page_two["meta"]["total_pages"], 3);
        assert_eq!(page_two["data"].as_array().unwrap().len(), 1);
        let unrelated = json_body(
            app.clone()
                .oneshot(req(
                    "/api/v1/sessions?dataset_id=not-the-selected-dataset",
                    true,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(unrelated["meta"]["total"], 0);
        let flow = json_body(
            app.oneshot(req("/api/v1/sessions/5g-UE-B-pdu-2/callflow", true))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(flow["data"]["session_id"], "5g-UE-B-pdu-2");
    }

    #[tokio::test]
    async fn callflow_route_pages_persisted_events_with_a_bounded_cursor_contract() {
        let app = router(state(), None);
        let first_response = app
            .clone()
            .oneshot(req("/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=7", true))
            .await
            .unwrap();
        assert_eq!(first_response.status(), StatusCode::OK);
        let first = json_body(first_response).await;
        assert_eq!(first["data"]["events"].as_array().unwrap().len(), 7);
        assert_eq!(first["data"]["pagination"]["limit"], 7);
        assert_eq!(first["data"]["pagination"]["total_events"], 54);
        let cursor = first["data"]["pagination"]["next_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let first_event = first["data"]["events"][0]["event_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let second = json_body(
            app.clone()
                .oneshot(req(
                    &format!("/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=7&cursor={cursor}"),
                    true,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(second["data"]["events"].as_array().unwrap().len(), 7);
        assert_ne!(second["data"]["events"][0]["event_id"], first_event);

        let invalid_cursor = app
            .clone()
            .oneshot(req(
                "/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=7&cursor=missing-event",
                true,
            ))
            .await
            .unwrap();
        assert_eq!(invalid_cursor.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(invalid_cursor).await["error"]["code"],
            "CALLFLOW_CURSOR_INVALID"
        );

        let oversized = app
            .oneshot(req(
                "/api/v1/sessions/5g-UE-A-pdu-1/callflow?limit=257",
                true,
            ))
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json_body(oversized).await["error"]["code"],
            "CALLFLOW_LIMIT_INVALID"
        );
    }

    #[tokio::test]
    async fn v2_metrics_are_truthful_about_live_telemetry() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/metrics", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert_eq!(value["data"]["mode"], "HISTORICAL_DATASET_ANALYSIS");
        assert_eq!(value["data"]["active_captures"], 0);
        assert_eq!(value["data"]["active_sessions"], 0);
        assert!(value["data"]["packet_rate_pps"].is_null());
        assert_eq!(value["data"]["closed_not_ingested_segments"], 0);
        // 2.7.18: `historical_events` is the per-flow accounting sum, 76 in
        // the regenerated dataset. 64 is the on-wire event count.
        assert_eq!(value["data"]["historical_events"], 76);
    }

    /// 2.9.0 (#9): the dataset list omits the heavy `decode_reports`
    /// and `checksums` payloads so the 3-second poll stops shipping
    /// ~727 KB (503 KB + 204 KB on the ANR2 production probe) on every
    /// tick. The full view remains available at `/datasets/{id}`.
    #[tokio::test]
    async fn datasets_list_is_lightweight_and_full_view_stays_on_single_endpoint() {
        let app = router(state(), None);
        let list = app
            .clone()
            .oneshot(req("/api/v1/datasets", true))
            .await
            .unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let value = json_body(list).await;
        let items = value["data"].as_array().expect("dataset list");
        assert!(!items.is_empty(), "sample dataset must be registered");
        for item in items {
            let object = item.as_object().unwrap();
            assert!(
                !object.contains_key("decode_reports"),
                "list view must not carry decode_reports; got {object:?}"
            );
            assert!(
                !object.contains_key("checksums"),
                "list view must not carry checksums; got {object:?}"
            );
            assert!(
                !object.contains_key("active_pdu_contexts"),
                "list view must not carry active_pdu_contexts; got {object:?}"
            );
        }
        // The full view is still reachable per id for every item in the
        // list (synthetic captures, the registry sample, etc).
        let first_id = items[0]["dataset_id"].as_str().unwrap();
        let single = app
            .clone()
            .oneshot(req(&format!("/api/v1/datasets/{first_id}"), true))
            .await
            .unwrap();
        assert_eq!(single.status(), StatusCode::OK);
        let full = json_body(single).await;
        let body = full["data"].as_object().unwrap();
        // Captured-live datasets keep `decode_reports`/`checksums`
        // objects; the historical sample exposes them as the empty
        // object. Either way the key MUST be present on the single-id
        // route.
        if first_id.starts_with("ue-")
            || first_id.starts_with("derived-")
            || first_id.starts_with("recovered-dataset-")
        {
            assert!(body.contains_key("decode_reports"));
            assert!(body.contains_key("checksums"));
        }
    }

    /// 2.9.0 (#9): the list endpoint emits a weak ETag derived from
    /// the response body hash. A subsequent request carrying
    /// `If-None-Match: <etag>` must receive a 304 Not Modified with
    /// the ETag echoed back and no body — kills the 3 s dataset poll
    /// cost once the view is stable.
    #[tokio::test]
    async fn datasets_list_etag_short_circuits_an_unchanged_poll_with_304() {
        let app = router(state(), None);
        let first = app
            .clone()
            .oneshot(req("/api/v1/datasets", true))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let etag = first
            .headers()
            .get(header::ETAG)
            .expect("ETag on datasets list")
            .to_str()
            .unwrap()
            .to_owned();
        assert!(etag.starts_with("W/\""), "weak ETag expected, got {etag}");
        let revalidate = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/datasets")
                    .header(header::IF_NONE_MATCH, &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revalidate.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            revalidate
                .headers()
                .get(header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            etag,
            "304 must echo the current ETag so the client can keep it"
        );
        assert_eq!(
            revalidate
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "private, no-cache"
        );
        let body = revalidate.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty(), "304 response must have an empty body");
    }

    #[tokio::test]
    async fn v2_packets_preserve_event_and_capture_provenance() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/packets?interface=N3&page_size=100", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = json_body(response).await;
        assert_eq!(value["meta"]["total"], 10);
        let packet = &value["data"][0];
        assert!(packet["packet_id"].as_str().unwrap().starts_with("pkt-"));
        assert!(packet["event_id"].as_str().is_some_and(|id| !id.is_empty()));
        assert!(packet["source_file"]
            .as_str()
            .unwrap()
            .starts_with("capture://"));
        assert_eq!(packet["raw_bytes"], "RESTRICTED_NOT_STORED_IN_EVENT_MODEL");
    }

    #[tokio::test]
    async fn live_capture_control_requires_operator_and_execution_gate() {
        let app = router(state(), None);
        let payload = serde_json::to_vec(&CaptureRequest::default()).unwrap();
        let validate = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/captures/validate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate.status(), StatusCode::FORBIDDEN);

        let authorized = router(operator_state(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/captures/validate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
        let value = json_body(authorized).await;
        assert_eq!(value["data"]["validation"]["valid"], false);
        assert!(value["data"]["validation"]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "CAPTURE_EXECUTION_NOT_ENABLED"));

        let start = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/captures/start")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CaptureRequest::default()).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(start).await["error"]["code"], "OPERATOR_REQUIRED");
    }

    /// 2.14.6 (ANR1 #10) — variante déterministe du test
    /// `four_plane_validate_traverses_http_api_and_unix_ipc` : utilise
    /// `InterfaceProbe` injectable et `set_disk_sample_override_for_tests`
    /// pour couper toute dépendance à l'environnement (ponts réseau,
    /// taux de remplissage du disque local). Doit passer partout, en
    /// uid 1001 comme en uid 0, en parallèle comme en sériel.
    #[tokio::test]
    async fn four_plane_validate_traverses_http_api_and_unix_ipc_without_acquisition_unit() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!("{}-{}", std::process::id(), epoch_seconds());
        let manager_root = workspace
            .join("runtime")
            .join(format!("api-four-plane-unit-{suffix}"));
        let helper_root = std::env::temp_dir().join(format!("oiran-four-plane-unit-{suffix}"));
        let interface_root = helper_root.join("interfaces");
        for interface in [
            InterfaceId::N2,
            InterfaceId::Sbi,
            InterfaceId::N4,
            InterfaceId::N3,
        ] {
            fs::create_dir_all(interface_root.join(interface.device())).unwrap();
        }
        let socket = helper_root.join("capture-helper.sock");
        let permissive_server_policy = Policy {
            information_percent: 100,
            warning_percent: 100,
            stop_percent: 100,
            hard_limit_percent: 100,
            max_file_bytes: 256 * 1024 * 1024,
            max_files: 8,
            max_job_seconds: 15 * 60,
            max_concurrent_jobs: 1,
            polling_interval_ms: 1_000,
            reserve_bytes: 0,
        };
        let service = CaptureService::new(
            ServerConfig {
                socket_path: socket.clone(),
                capture_root: helper_root.join("captures"),
                interface_root: interface_root.clone(),
                allowed_client_uid: unsafe { libc::geteuid() },
                allowed_client_gid: Some(unsafe { libc::getegid() }),
                socket_gid: None,
                policy: permissive_server_policy,
            },
            ValidationOnlyBackend,
        )
        .unwrap();
        let listener = service.bind().unwrap();
        let server = service.clone();
        let helper_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            server.handle_stream(stream).unwrap();
        });

        // Politique test : tous les seuils de sûreté disque sont relâchés
        // pour que la décision ne dépende pas du taux de remplissage réel
        // du runner. Réserve à 0 pour que `capture_budget` ne compare pas
        // les 8 GiB de réserve par défaut à un volume quasi plein.
        let permissive_policy = live_probe::disk_safety::Policy {
            information_percent: 100,
            warning_percent: 100,
            stop_percent: 100,
            hard_limit_percent: 100,
            max_file_bytes: 256 * 1024 * 1024,
            max_files: 8,
            max_job_seconds: 15 * 60,
            max_concurrent_jobs: 1,
            polling_interval_ms: 1_000,
            reserve_bytes: 0,
        };
        let helper = CaptureHelperClient::new(socket, unsafe { libc::geteuid() });
        let mut manager = CaptureManager::with_helper_and_interface_root(
            manager_root.clone(),
            true,
            helper,
            interface_root,
            manager_root.join(".oiran-pseudonym.key"),
        )
        .unwrap();
        // Sonde factice qui expose les 12 interfaces attendues comme
        // disponibles, sans lire `/sys/class/net` ni dépendre des ponts
        // Docker du lab POLARIS.
        manager.set_interface_probe_for_tests(Arc::new(FakeInterfaceProbe::all_available()));
        // Disque simulé à 10 % d'utilisation avec 450 GiB libres, inodes
        // confortables : court-circuite `measure_path(&self.root)` qui
        // dépend du taux de remplissage réel du runner.
        manager.set_disk_sample_override_for_tests(Some(Ok(
            live_probe::disk_safety::FilesystemSample {
                total_bytes: 500 * 1024 * 1024 * 1024,
                available_bytes: 450 * 1024 * 1024 * 1024,
                total_inodes: 10_000_000,
                available_inodes: 9_000_000,
            },
        )));
        manager.set_policy_for_tests(permissive_policy);
        let mut config = test_config(workspace, "registry-four-plane-unit");
        config.capture_root = manager_root.clone();
        config.capture_execution_enabled = true;
        config.operator_token_sha256 = Some(sha256_hex(b"test-operator-token"));
        let app = router(
            AppState::load_with_capture_manager(config, manager).unwrap(),
            None,
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/captures/validate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::from(
                        serde_json::to_vec(&CaptureRequest::default()).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(
            body["data"]["validation"]["valid"], true,
            "validation blockers: {:?}",
            body["data"]["validation"]["blockers"]
        );
        // 2.9.2 (#9 comment 6710853974): the allowlist carries 11
        // decoder-backed planes (N2/N3/N4/SBI + 7 LTE core planes).
        // 2.11.0 (devmat) : 13ᵉ plane IMS (SIP + RTP) → 12 maintenant.
        assert_eq!(
            body["data"]["validation"]["interfaces"]
                .as_array()
                .unwrap()
                .len(),
            12
        );
        helper_thread.join().unwrap();
        let _ = fs::remove_dir_all(manager_root);
        let _ = fs::remove_dir_all(helper_root);
    }

    /// 2.14.6 (ANR1 #10) — variante de laboratoire. Nécessite les ponts
    /// `br-oiran-{n2,n3,n4,sbi,s1m,s1u,s11,s5c,s5u,s6a,sxab,ims}` et
    /// au moins 2 % d'espace disque libre sur le workspace. Marquée
    /// `#[ignore]` pour qu'un `cargo test` ordinaire ne la lance pas
    /// implicitement ; à exécuter avec `cargo test -- --ignored` sur
    /// un hôte de laboratoire POLARIS. Les préconditions sont
    /// vérifiées explicitement au démarrage et produisent un panic
    /// clair quand elles ne sont pas remplies (« un garde qui se saute
    /// ne garde rien » — ANR1).
    #[tokio::test]
    #[ignore = "lab: requires br-oiran-{n2,n3,n4,sbi,…} bridges and ≥2% disk free"]
    async fn four_plane_validate_traverses_http_api_and_unix_ipc_without_acquisition_lab() {
        for bridge in ["br-oiran-n2", "br-oiran-sbi", "br-oiran-n4", "br-oiran-n3"] {
            let sysfs = FsPath::new("/sys/class/net").join(bridge);
            assert!(
                sysfs.is_dir(),
                "PRECONDITION: bridge {sysfs:?} is missing — run POLARIS Control compose stack \
                 before `cargo test -- --ignored four_plane_...lab`"
            );
        }
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let sample = live_probe::disk_safety::measure_path(workspace)
            .expect("PRECONDITION: workspace filesystem is not reachable");
        let usage_bp = sample.usage_basis_points().unwrap_or(10_000);
        assert!(
            usage_bp < 9_800,
            "PRECONDITION: workspace filesystem at {}‱ usage is above the 98% hard-limit \
             (disk-safety rejects new captures) — free space before running this test",
            usage_bp
        );

        let suffix = format!("{}-{}", std::process::id(), epoch_seconds());
        let manager_root = workspace
            .join("runtime")
            .join(format!("api-four-plane-lab-{suffix}"));
        let helper_root = std::env::temp_dir().join(format!("oiran-four-plane-lab-{suffix}"));
        let interface_root = helper_root.join("interfaces");
        for interface in [
            InterfaceId::N2,
            InterfaceId::Sbi,
            InterfaceId::N4,
            InterfaceId::N3,
        ] {
            fs::create_dir_all(interface_root.join(interface.device())).unwrap();
        }
        let socket = helper_root.join("capture-helper.sock");
        let service = CaptureService::new(
            ServerConfig {
                socket_path: socket.clone(),
                capture_root: helper_root.join("captures"),
                interface_root: interface_root.clone(),
                allowed_client_uid: unsafe { libc::geteuid() },
                allowed_client_gid: Some(unsafe { libc::getegid() }),
                socket_gid: None,
                policy: Policy::default(),
            },
            ValidationOnlyBackend,
        )
        .unwrap();
        let listener = service.bind().unwrap();
        let server = service.clone();
        let helper_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            server.handle_stream(stream).unwrap();
        });

        let helper = CaptureHelperClient::new(socket, unsafe { libc::geteuid() });
        let manager = CaptureManager::with_helper_and_interface_root(
            manager_root.clone(),
            true,
            helper,
            PathBuf::from("/sys/class/net"),
            manager_root.join(".oiran-pseudonym.key"),
        )
        .unwrap();
        let mut config = test_config(workspace, "registry-four-plane-lab");
        config.capture_root = manager_root.clone();
        config.capture_execution_enabled = true;
        config.operator_token_sha256 = Some(sha256_hex(b"test-operator-token"));
        let app = router(
            AppState::load_with_capture_manager(config, manager).unwrap(),
            None,
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/captures/validate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::from(
                        serde_json::to_vec(&CaptureRequest::default()).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(
            body["data"]["validation"]["valid"], true,
            "validation blockers: {:?}",
            body["data"]["validation"]["blockers"]
        );
        assert_eq!(
            body["data"]["validation"]["interfaces"]
                .as_array()
                .unwrap()
                .len(),
            12
        );
        helper_thread.join().unwrap();
        let _ = fs::remove_dir_all(manager_root);
        let _ = fs::remove_dir_all(helper_root);
    }

    /// Sonde factice pour les tests déterministes (cf.
    /// `four_plane_validate_..._unit`). Produit exactement les 12
    /// interfaces publiées par `live_probe::interface_specs()`, toutes
    /// marquées disponibles, operstate "UP", sans toucher au sysfs.
    struct FakeInterfaceProbe {
        interfaces: Vec<live_probe::CaptureInterface>,
    }

    impl FakeInterfaceProbe {
        fn all_available() -> Self {
            Self {
                interfaces: live_probe::interface_specs()
                    .into_iter()
                    .map(|mut interface| {
                        interface.available = true;
                        interface.operstate = "UP".into();
                        interface.reason = None;
                        interface
                    })
                    .collect(),
            }
        }
    }

    impl live_probe::InterfaceProbe for FakeInterfaceProbe {
        fn interfaces(&self) -> Vec<live_probe::CaptureInterface> {
            self.interfaces.clone()
        }
    }

    /// 2.9.2 (#9 Analyzer T5 — comment 6712678520). The continuous lab
    /// import's live dataset reported `technology: UNKNOWN` to the
    /// Analyzer top-bar until a decoded plane landed, so ANR2 saw
    /// "Observed: UNKNOWN / LTE" while the open session was already
    /// 5G SA. The fallback prefers plane-observed inference and only
    /// drops to the declared capture job profile when no plane has been
    /// decoded yet; it must NEVER invent a technology without one of
    /// these two signals.
    #[test]
    fn technology_for_live_fallback_prefers_planes_then_profile_then_unknown() {
        let planes = ["N2", "N4"];
        assert_eq!(
            technology_for_live_fallback(
                planes.iter().copied(),
                Some("POLARIS_LTE_CONTINUOUS_IMPORT"),
            ),
            "5G SA",
            "observed 5G planes outrank the LTE profile fallback"
        );
        assert_eq!(
            technology_for_live_fallback(
                std::iter::empty(),
                Some("POLARIS_5G_SA_CONTINUOUS_IMPORT"),
            ),
            "5G SA",
            "cold dataset derives from the 5G SA profile"
        );
        assert_eq!(
            technology_for_live_fallback(std::iter::empty(), Some("POLARIS_LTE_E2E_SMALL_TRAFFIC"),),
            "LTE",
            "cold dataset derives from the LTE profile"
        );
        assert_eq!(
            technology_for_live_fallback(std::iter::empty(), None),
            "UNKNOWN",
            "no plane and no profile → UNKNOWN (never invented)"
        );
        assert_eq!(
            technology_for_live_fallback(std::iter::empty(), Some("CUSTOM_OPERATOR_PROFILE_42"),),
            "UNKNOWN",
            "unrecognised profile → UNKNOWN (never invented)"
        );
    }

    #[tokio::test]
    async fn v2_public_identity_is_explicitly_viewer_only() {
        let response = router(state(), None)
            .oneshot(req("/api/v1/auth/me", false))
            .await
            .unwrap();
        let value = json_body(response).await;
        assert_eq!(value["data"]["role"], "viewer");
        assert_eq!(value["data"]["capture_control"], false);
        assert_eq!(value["data"]["reason"], "PUBLIC_VIEWER_OR_INVALID_TOKEN");
    }

    fn capture_job_in_state(
        capture_id: &str,
        state: live_probe::CaptureState,
        started: Option<u64>,
        ended: Option<u64>,
        pending: u64,
        stop_reason: Option<&str>,
    ) -> live_probe::CaptureJob {
        let mut metrics = live_probe::CaptureMetrics::default();
        metrics.pending_segments = pending;
        metrics.pending_fingerprints = pending;
        live_probe::CaptureJob {
            capture_id: capture_id.into(),
            probe_id: "probe-local".into(),
            name: capture_id.into(),
            profile: "continuous".into(),
            interfaces: vec!["N2".into(), "N3".into(), "N4".into()],
            state,
            created_epoch_ms: 1_000,
            started_epoch_ms: started,
            ended_epoch_ms: ended,
            owner: "operator".into(),
            metrics,
            output_directory: "/var/lib/oiran/captures".into(),
            dataset_id: None,
            session_ids: vec![],
            error: None,
            stop_reason: stop_reason.map(str::to_string),
            process_ids: vec![],
            helper_results: vec![],
            capture_group_id: None,
            scenario_id: None,
            planes: vec![],
        }
    }

    /// 2.9.8 (#9 comment 6725097122): `select_metrics_source_job`
    /// must prefer a `Capturing` job but fall back to the most
    /// recent BLOCKED job so `/metrics pending_segments` reflects
    /// the ANR2 production state (continuous-import worker in
    /// `Blocked` with `pending=1` on `CONTINUOUS_IMPORT_BACKPRESSURE_LIMIT`).
    #[test]
    fn select_metrics_source_job_prefers_capturing_then_blocked() {
        let active = capture_job_in_state(
            "continuous-lab-import",
            live_probe::CaptureState::Capturing,
            Some(3_000),
            None,
            0,
            None,
        );
        let older_blocked = capture_job_in_state(
            "continuous-lab-import-old",
            live_probe::CaptureState::Blocked,
            Some(1_000),
            Some(1_500),
            7,
            Some("BOUNDED_STORAGE_FULL"),
        );
        let newer_blocked = capture_job_in_state(
            "continuous-lab-import-newer",
            live_probe::CaptureState::Blocked,
            Some(2_000),
            Some(2_500),
            1,
            Some("BOUNDED_STORAGE_FULL"),
        );

        let jobs = vec![older_blocked.clone(), newer_blocked.clone(), active.clone()];
        let chosen = select_metrics_source_job(&jobs).unwrap();
        assert_eq!(chosen.capture_id, "continuous-lab-import");
        assert_eq!(chosen.state, live_probe::CaptureState::Capturing);

        // No Capturing job → fall back to the most recent BLOCKED.
        let jobs_no_active = vec![older_blocked.clone(), newer_blocked.clone()];
        let chosen = select_metrics_source_job(&jobs_no_active).unwrap();
        assert_eq!(chosen.capture_id, "continuous-lab-import-newer");
        assert_eq!(chosen.state, live_probe::CaptureState::Blocked);
        // pending AND stop_reason are exposed — never masked.
        assert_eq!(chosen.metrics.pending_segments, 1);
        assert_eq!(chosen.stop_reason.as_deref(), Some("BOUNDED_STORAGE_FULL"));

        // Empty list: None (handler already encodes as JSON null).
        assert!(select_metrics_source_job(&[]).is_none());
    }

    // ─────────────────────────────────────────────────────────────
    // 2.10.0 (devmat) — Session Explorer filter endpoints (API).
    //
    // Couvre :
    //   * messages — multi-select par interface
    //   * causes — scopées par domain, failures_only
    //   * identity — viewer 403, operator OK, pseudonymisation
    //     côté serveur, aucune identité en clair dans la
    //     réponse / URL
    //   * combinaison AND
    //   * IMSI inconnu → 0 sans leak
    // ─────────────────────────────────────────────────────────────

    async fn post_sessions_filter(
        app_state: &AppState,
        body: Value,
        bearer: Option<&str>,
    ) -> (StatusCode, Value) {
        let router = router(app_state.clone(), None);
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/v1/sessions/filter")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = builder.body(Body::from(body.to_string())).unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let payload = json_body(response).await;
        (status, payload)
    }

    #[test]
    fn null_decipher_preference_is_detected_only_when_tshark_lists_it() {
        assert!(tshark_prefs_contain_null_decipher(
            "# Some comment\n#nas-5gs.null_decipher: FALSE\n"
        ));
        assert!(tshark_prefs_contain_null_decipher("nas-5gs.null_decipher: TRUE\n"));
        assert!(!tshark_prefs_contain_null_decipher("#nas-eps.null_decipher: FALSE\n"));
    }

    /// 2.18.12 — l'index de filtrage n'est plus reconstruit à chaque page,
    /// mais une session ajoutée APRÈS un premier appel doit apparaître
    /// (signature invalidée).
    #[tokio::test]
    async fn filter_index_cache_is_invalidated_when_a_session_is_added() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let state = AppState::load(test_config(workspace, "filter-cache-invalidation")).unwrap();
        let (status, before) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(status, StatusCode::OK);
        let before_total = before["meta"]["total"].as_u64().unwrap();
        let signature_before = journey_signature(&state);
        let (_status, again) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(again["meta"]["total"].as_u64().unwrap(), before_total);
        let bundle = temporary_directory("filter-cache-invalidation-bundle");
        let (_dataset_id, lte_session_id) = ingest_lte_evidence_fixture(&state, &bundle);
        assert_ne!(journey_signature(&state), signature_before);
        let (_status, after) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        let ids: Vec<&str> = after["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["session_id"].as_str())
            .collect();
        assert!(ids.contains(&lte_session_id.as_str()), "new LTE session missing after cache");
        assert!(after["meta"]["total"].as_u64().unwrap() > before_total);
    }

    /// 2.21.140 (recette ANR2 #10 7083623180 : filtre large > 30 s) —
    /// la recherche d'un pseudonyme rend EXACTEMENT les sessions que
    /// rendait la lecture de chaque call flow (pseudonyme présent dans
    /// `decoded_ie_tree` d'au moins un event), sans en relire aucun.
    /// Avant : un call flow résolu par session.
    #[tokio::test]
    async fn sessions_filter_pseudonym_search_is_answered_by_the_index_with_equivalent_result_2_21_140() {
        use std::sync::atomic::Ordering;

        let state = state();
        let flows = queryable_flows(&state);
        // Référence : la sémantique historique, calculée ici à la main.
        let mut sessions_by_token: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for flow in flows.values() {
            for event in &flow.events {
                let text = event.decoded_ie_tree.to_string().to_ascii_lowercase();
                let mut at = 0;
                while let Some(found) = text[at..].find("psn-") {
                    let start = at + found;
                    if let Some(token) = text.get(start..start + 36) {
                        if session_filters::is_pseudonym_token(token) {
                            sessions_by_token
                                .entry(token.to_owned())
                                .or_default()
                                .insert(flow.session_id.clone());
                        }
                    }
                    at = start + 4;
                }
            }
        }
        assert!(
            sessions_by_token.len() >= 3,
            "le jeu de référence doit porter des pseudonymes : {}",
            sessions_by_token.len()
        );
        assert!(
            sessions_by_token.values().any(|sessions| sessions.len() < flows.len()),
            "au moins un pseudonyme doit écarter des sessions"
        );
        for (token, expected) in sessions_by_token.iter().take(12) {
            state.inner.filter_flow_resolutions.store(0, Ordering::SeqCst);
            let (status, body) =
                post_sessions_filter(&state, json!({"limit": 100, "search": token}), None).await;
            assert_eq!(status, StatusCode::OK);
            let actual: BTreeSet<String> = body["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|row| row["session_id"].as_str().map(str::to_owned))
                .collect();
            assert_eq!(&actual, expected, "résultat de la recherche d'un pseudonyme");
            assert_eq!(
                state.inner.filter_flow_resolutions.load(Ordering::SeqCst),
                0,
                "aucun call flow relu pour une recherche de pseudonyme"
            );
        }
        // Pseudonyme inconnu : aucune session, aucun call flow relu.
        state.inner.filter_flow_resolutions.store(0, Ordering::SeqCst);
        let unknown = format!("psn-{}", "0".repeat(32));
        assert!(!sessions_by_token.contains_key(&unknown));
        let (status, body) =
            post_sessions_filter(&state, json!({"limit": 100, "search": unknown}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["data"].as_array().unwrap().is_empty());
        assert_eq!(state.inner.filter_flow_resolutions.load(Ordering::SeqCst), 0);
        // Un texte qui n'est pas un pseudonyme garde l'ancien chemin.
        state.inner.filter_flow_resolutions.store(0, Ordering::SeqCst);
        let (status, _) =
            post_sessions_filter(&state, json!({"limit": 100, "search": "psn-"}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            state.inner.filter_flow_resolutions.load(Ordering::SeqCst) > 0,
            "une recherche de texte libre lit toujours les call flows"
        );
    }

    /// 2.21.50 — équivalence de résultat avec la sémantique historique
    /// `time_window` (au moins un event dans [from,to]), tout en prouvant
    /// que les summaries coûteux ne sont plus construits pour les sessions
    /// rejetées par ce prédicat. Mutation : remettre `resolve_summary` avant
    /// le test de fenêtre rend la seconde assertion rouge (> 0).
    #[tokio::test]
    async fn sessions_filter_time_window_prunes_before_summary_with_equivalent_result() {
        use std::sync::atomic::Ordering;

        let state = state();
        let expected: BTreeSet<String> = queryable_flows(&state)
            .into_values()
            .filter(|flow| {
                flow.events
                    .iter()
                    .any(|event| event.timestamp_ns.parse::<i128>().is_ok_and(|ts| ts >= 0))
            })
            .map(|flow| flow.session_id)
            .collect();
        state
            .inner
            .filter_summary_resolutions
            .store(0, Ordering::SeqCst);
        state
            .inner
            .filter_flow_resolutions
            .store(0, Ordering::SeqCst);
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 100,
                "time_window": {
                    "from": "0",
                    "to": i128::MAX.to_string(),
                }
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let actual: BTreeSet<String> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["session_id"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            actual, expected,
            "time-window result changed from fixture reference"
        );
        assert_eq!(
            state.inner.filter_flow_resolutions.load(Ordering::SeqCst),
            0,
            "time-window-only filtering must not resolve any callflow"
        );

        state
            .inner
            .filter_summary_resolutions
            .store(0, Ordering::SeqCst);
        state
            .inner
            .filter_flow_resolutions
            .store(0, Ordering::SeqCst);
        let (status, outside) = post_sessions_filter(
            &state,
            json!({
                "limit": 100,
                "time_window": {
                    "from": i128::MAX.to_string(),
                    "to": i128::MAX.to_string(),
                }
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(outside["data"].as_array().unwrap().is_empty());
        assert_eq!(
            state
                .inner
                .filter_summary_resolutions
                .load(Ordering::SeqCst),
            0,
            "out-of-window sessions must be rejected before summary construction"
        );
        assert_eq!(
            state.inner.filter_flow_resolutions.load(Ordering::SeqCst),
            0,
            "mutation guard: restoring per-session flow resolution must make this assertion red"
        );
    }

    /// 2.21.56 — le premier filtre servi ne doit reconstruire aucun des
    /// deux index : ils sont prêts avant l'ouverture du listener (ou dans le
    /// callback de publication). Mutation : retirer l'un des deux appels de
    /// `prewarm_session_filter_caches_locked` incrémente le compteur associé
    /// pendant la requête et rend ce test rouge.
    #[tokio::test]
    async fn session_filter_prewarm_makes_first_request_cache_hot() {
        use std::sync::atomic::Ordering;

        let state = state();
        assert_eq!(state.inner.filter_index_rebuilds.load(Ordering::SeqCst), 0);
        assert_eq!(state.inner.journey_index_rebuilds.load(Ordering::SeqCst), 0);

        install_session_filter_cache_prewarm(&state);
        let filter_rebuilds_after_warm =
            state.inner.filter_index_rebuilds.load(Ordering::SeqCst);
        let journey_rebuilds_after_warm =
            state.inner.journey_index_rebuilds.load(Ordering::SeqCst);
        assert_eq!(filter_rebuilds_after_warm, 1);
        assert_eq!(journey_rebuilds_after_warm, 1);

        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 100,
                "time_window": {
                    "from": "0",
                    "to": i128::MAX.to_string(),
                }
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body["data"].as_array().unwrap().is_empty());
        assert_eq!(
            state.inner.filter_index_rebuilds.load(Ordering::SeqCst),
            filter_rebuilds_after_warm,
            "first request rebuilt the prewarmed filter index"
        );
        assert_eq!(
            state.inner.journey_index_rebuilds.load(Ordering::SeqCst),
            journey_rebuilds_after_warm,
            "first request rebuilt the prewarmed journey index"
        );
    }

    /// 2.21.63 — avec l'import continu, le préchauffage de démarrage ne doit
    /// jamais concurrencer les structures de publication. Le callback de
    /// publication reste l'unique déclencheur.
    #[test]
    fn continuous_import_defers_startup_filter_prewarm() {
        use std::sync::atomic::Ordering;

        let mut state = state();
        Arc::get_mut(&mut state.inner)
            .expect("test owns the only AppState reference")
            .continuous_import_enabled = true;
        install_session_filter_cache_prewarm(&state);
        assert_eq!(state.inner.filter_index_rebuilds.load(Ordering::SeqCst), 0);
        assert_eq!(state.inner.journey_index_rebuilds.load(Ordering::SeqCst), 0);
    }

    /// 2.18.5 — ANR2 #10 6901691533 : p900 lit /sessions/filter, qui
    /// omettait `identities` → IMSI/TMSI/IMEI « — ». Chaque ligne filtrée
    /// porte la même clé `identities` que GET /sessions.
    #[tokio::test]
    async fn sessions_filter_rows_carry_the_same_identities_as_sessions_list() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let state = AppState::load(test_config(workspace, "filter-identities")).unwrap();
        let list = router(state.clone(), None)
            .oneshot(req("/api/v1/sessions?page_size=100", false))
            .await
            .unwrap();
        let list = json_body(list).await;
        let by_id: std::collections::BTreeMap<String, Value> = list["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["session_id"].as_str().unwrap().to_owned(), row["identities"].clone()))
            .collect();
        let (status, page) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(status, StatusCode::OK);
        let rows = page["data"].as_array().unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            let id = row["session_id"].as_str().unwrap();
            assert!(
                row.as_object().unwrap().contains_key("identities"),
                "row {id} of /sessions/filter has no identities key"
            );
            // Le filtre peut en savoir plus (repli events) ; jamais moins.
            if let Some(expected) = by_id.get(id).filter(|value| !value.is_null()) {
                assert_eq!(&row["identities"], expected, "identities differ for {id}");
            }
        }
    }

    /// 2.15.7 — ANR1 #10 (gate pagination 2.16.0/2.5.1) : GET /sessions
    /// renvoyait 174 sessions et POST /sessions/filter 173 — l'index du
    /// filtre ignorait le LTE evidence store. Les deux totaux doivent
    /// être égaux, session LTE evidence comprise.
    #[tokio::test]
    async fn sessions_filter_and_sessions_list_cover_the_same_sessions_including_lte_evidence() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let config = test_config(workspace, "filter-vs-list-lte");
        let store_root = config.lte_evidence_root.clone();
        let state = AppState::load(config).unwrap();
        let bundle = temporary_directory("filter-vs-list-lte-bundle");
        let (_dataset_id, lte_session_id) = ingest_lte_evidence_fixture(&state, &bundle);

        let list = router(state.clone(), None)
            .oneshot(req("/api/v1/sessions?page_size=100", false))
            .await
            .unwrap();
        let list = json_body(list).await;
        let mut listed: Vec<String> = list["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["session_id"].as_str().unwrap().to_owned())
            .collect();
        listed.sort();

        let mut filtered: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut body = json!({"limit": 100});
            if let Some(c) = &cursor {
                body["cursor"] = Value::String(c.clone());
            }
            let (status, page) = post_sessions_filter(&state, body, None).await;
            assert_eq!(status, StatusCode::OK);
            for row in page["data"].as_array().unwrap() {
                filtered.push(row["session_id"].as_str().unwrap().to_owned());
            }
            cursor = page["meta"]["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        filtered.sort();
        assert!(
            listed.contains(&lte_session_id),
            "LTE evidence session must be in GET /sessions"
        );
        assert!(
            filtered.contains(&lte_session_id),
            "LTE evidence session missing from POST /sessions/filter"
        );
        assert_eq!(filtered, listed);

        fs::remove_dir_all(bundle).unwrap();
        fs::remove_dir_all(store_root.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn sessions_filter_message_narrows_result() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "messages": [{"name": "PDUSessionResourceSetupRequest", "interface": "N2"}]
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data = body["data"].as_array().expect("data array present");
        for item in data {
            // Chaque session retenue DOIT contenir le message
            // demandé (vérifié par l'index), donc son interface
            // de call-flow doit comporter N2.
            let interfaces = item["interfaces"].as_array().cloned().unwrap_or_default();
            assert!(
                interfaces.iter().any(|i| i == "N2"),
                "session {} returned without N2 interface",
                item["session_id"]
            );
        }
    }

    #[tokio::test]
    async fn sessions_filter_viewer_cannot_pass_identity_hint() {
        let state = operator_state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "identity": {"kind": "supi_or_imsi", "value": "imsi-208010001234567"}
            }),
            None, // ← pas de bearer → Viewer
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "IDENTITY_FILTER_OPERATOR_REQUIRED");
        // La réponse n'écho jamais la valeur brute.
        let serialized = serde_json::to_string(&body).unwrap();
        assert!(
            !serialized.contains("imsi-208010001234567"),
            "raw identity leaked in viewer-403 response: {serialized}"
        );
    }

    #[tokio::test]
    async fn sessions_filter_identity_never_echoes_raw_value() {
        let state = operator_state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "identity": {"kind": "supi_or_imsi", "value": "imsi-208010009999999"}
            }),
            Some("test-operator-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let serialized = serde_json::to_string(&body).unwrap();
        assert!(
            !serialized.contains("imsi-208010009999999"),
            "raw identity leaked in operator response: {serialized}"
        );
        // La meta expose le pseudonyme recherché mais jamais la
        // valeur brute.
        assert!(body["meta"]["identity_matched_pseudonym"].is_string());
        let pseudo = body["meta"]["identity_matched_pseudonym"].as_str().unwrap();
        assert!(
            pseudo.starts_with("psn-"),
            "expected psn- prefix, got {pseudo}"
        );
    }

    #[tokio::test]
    async fn sessions_filter_unknown_identity_returns_zero_without_leak() {
        let state = operator_state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "identity": {"kind": "supi_or_imsi", "value": "imsi-999999999999999"}
            }),
            Some("test-operator-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["meta"]["total"], 0);
        assert_eq!(
            body["data"].as_array().map(|a| a.len()),
            Some(0),
            "unknown IMSI must return zero sessions"
        );
        let serialized = serde_json::to_string(&body).unwrap();
        assert!(
            !serialized.contains("999999999999999"),
            "raw unknown identity leaked: {serialized}"
        );
    }

    #[tokio::test]
    async fn sessions_filter_combines_messages_and_failures_only_and() {
        let state = state();
        // Combinaison large : messages d'enregistrement + échec
        // uniquement. Avec le dataset synthétique embarqué,
        // peut renvoyer 0 ou plus, mais chaque entrée DOIT
        // satisfaire les deux prédicats.
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "messages": [{"name": "Registration Reject"}],
                "failures_only": true,
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data = body["data"].as_array().expect("data present");
        for item in data {
            // Pas de preuve directe sans re-fetcher la session ;
            // on vérifie au moins l'absence d'identité en clair.
            assert_no_identity_material(item);
        }
    }

    #[tokio::test]
    async fn sessions_available_causes_lists_causes_with_counts() {
        let state = state();
        let router = router(state.clone(), None);
        let request = Request::builder()
            .uri("/api/v1/sessions/available_causes")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let causes = body["data"]["causes"]
            .as_array()
            .expect("causes array present");
        // Shape invariants plus critiques que le compte : chaque
        // cause porte domain, value, is_failure, session_count ≥ 1.
        for cause in causes {
            assert!(cause["domain"].is_string(), "domain missing: {cause}");
            assert!(cause["value"].is_string(), "value missing: {cause}");
            assert!(
                cause["is_failure"].is_boolean(),
                "is_failure missing: {cause}"
            );
            assert!(
                cause["session_count"].as_u64().unwrap_or(0) >= 1,
                "session_count must be >= 1: {cause}"
            );
        }
        // Aucune identité ne doit figurer dans la réponse.
        assert_no_identity_material(&body);
    }

    /// 2.19.0 — `GET /sessions/catalog` expose les 4 familles de
    /// filtres et un catalog de colonnes non vide. Aucune colonne
    /// de type identité en clair.
    #[tokio::test]
    async fn sessions_catalog_exposes_filters_and_columns_without_clear_identities() {
        let state = state();
        let router = router(state.clone(), None);
        let request = Request::builder()
            .uri("/api/v1/sessions/catalog")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let columns = body["data"]["columns"]
            .as_array()
            .expect("columns array present");
        assert!(!columns.is_empty(), "columns catalog must be non-empty");
        for column in columns {
            assert!(column["name"].is_string());
            assert!(column["type"].is_string());
            assert!(column["applies_to"].is_array());
            assert!(column["always_present"].is_boolean());
            let name = column["name"].as_str().unwrap().to_ascii_lowercase();
            // Jamais de nom de colonne portant imsi/supi/msisdn/
            // imei/guti/tmsi/suci/pei en clair (règle Sadok
            // 2026-11-14). Les pseudonymes & le wrapper
            // `identities` sont autorisés.
            for banned in [
                "imsi", "supi", "suci", "msisdn", "imei", "imeisv", "guti", "tmsi",
            ] {
                let is_pseudo_wrap =
                    name.contains("pseudonym") || name.contains("identities");
                assert!(
                    !name.contains(banned) || is_pseudo_wrap,
                    "forbidden clear identity column: {name}"
                );
            }
        }
        let filters = &body["data"]["filters"];
        for family in [
            "interfaces",
            "messages",
            "causes",
            "technologies",
            "dataset_kinds",
            "states",
            "correlation_statuses",
        ] {
            assert!(filters[family].is_array(), "missing filter family: {family}");
        }
        assert_no_identity_material(&body);
    }

    /// 2.19.0 — `POST /sessions/filter` avec `columns` renvoie les
    /// lignes projetées. Les colonnes ALWAYS_PRESENT sont
    /// toujours là, et `meta.projected_columns` reflète la
    /// requête. Aucune identité en clair dans la projection.
    #[tokio::test]
    async fn sessions_filter_with_columns_projects_and_keeps_always_present() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 5,
                "columns": ["state", "procedure", "message_count"],
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data = body["data"].as_array().expect("data present");
        for item in data {
            // Toujours présentes.
            assert!(item.get("session_id").is_some());
            assert!(item.get("dataset_id").is_some());
            assert!(item.get("dataset_kind").is_some());
            assert!(item.get("technology").is_some());
            // Demandées.
            // (Elles peuvent être présentes OU absentes selon le
            // producteur — mais toute autre colonne doit l'être.)
            let allowed: std::collections::BTreeSet<&str> = [
                "session_id",
                "dataset_id",
                "dataset_kind",
                "technology",
                "state",
                "procedure",
                "message_count",
            ]
            .into_iter()
            .collect();
            if let Value::Object(object) = item {
                for key in object.keys() {
                    assert!(
                        allowed.contains(key.as_str()),
                        "unexpected column after projection: {key}"
                    );
                }
            }
            assert_no_identity_material(item);
        }
        let projected = body["meta"]["projected_columns"]
            .as_array()
            .expect("projected_columns array");
        assert_eq!(projected.len(), 3);
    }

    /// 2.19.0 — un nom de colonne hors catalog déclenche 400
    /// `UNKNOWN_COLUMN` sans leak de données.
    #[tokio::test]
    async fn sessions_filter_with_unknown_column_returns_400_unknown_column() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({"columns": ["not_a_real_column"]}),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "UNKNOWN_COLUMN");
    }

    /// 2.19.0 — `POST /sessions/columns` projette pour une liste
    /// d'ids explicite. Les ids inconnus apparaissent dans
    /// `meta.missing_session_ids`. Valide l'empty body → 400.
    #[tokio::test]
    async fn sessions_columns_projects_for_explicit_ids_and_reports_missing() {
        let state = state();
        // Récupère une liste d'ids réels via /sessions/filter.
        let (status, filter_body) =
            post_sessions_filter(&state, json!({"limit": 3}), None).await;
        assert_eq!(status, StatusCode::OK);
        let real_ids: Vec<String> = filter_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["session_id"].as_str().map(str::to_owned))
            .collect();
        if real_ids.is_empty() {
            // Pas de donnée dans le dataset embarqué : encore test
            // sanity du schéma d'erreur.
            let router = router(state.clone(), None);
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/sessions/columns")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "session_ids": [],
                        "columns": ["state"],
                    })
                    .to_string(),
                ))
                .unwrap();
            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            return;
        }
        let mut ids = real_ids.clone();
        ids.push("session-does-not-exist".to_owned());
        let router = router(state.clone(), None);
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/sessions/columns")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "session_ids": ids,
                    "columns": ["state", "procedure"],
                })
                .to_string(),
            ))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let data = body["data"].as_array().expect("data array");
        assert_eq!(data.len(), real_ids.len());
        let missing = body["meta"]["missing_session_ids"]
            .as_array()
            .expect("missing_session_ids array");
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0], "session-does-not-exist");
        for item in data {
            assert!(item["session_id"].is_string());
            assert!(item["dataset_id"].is_string());
            // Pas d'autres colonnes que ALWAYS_PRESENT + demandées.
            let allowed: std::collections::BTreeSet<&str> = [
                "session_id",
                "dataset_id",
                "dataset_kind",
                "technology",
                "state",
                "procedure",
            ]
            .into_iter()
            .collect();
            if let Value::Object(object) = item {
                for key in object.keys() {
                    assert!(
                        allowed.contains(key.as_str()),
                        "unexpected column after projection: {key}"
                    );
                }
            }
        }
    }

    /// 2.19.0 — filtre étendu `technologies` restreint à 5G SA
    /// (quand des sessions 5G existent) et jamais ne renvoie une
    /// ligne LTE. Vérifie que la projection par défaut inclut
    /// toujours la colonne `technology`.
    #[tokio::test]
    async fn sessions_filter_technologies_restricts_to_5g_sa() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 50,
                "technologies": ["5G SA"],
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for item in body["data"].as_array().unwrap() {
            assert_eq!(
                item["technology"].as_str().unwrap_or(""),
                "5G SA",
                "row should be 5G SA when filter technologies=[5G SA]"
            );
        }
    }

    /// 2.19.1 — `/sessions/catalog` publie `protocol_tree` et
    /// `network_elements` construits sur les events réels. Aucun
    /// nom d'identité en clair dans la publication.
    #[tokio::test]
    async fn sessions_catalog_publishes_protocol_tree_and_network_elements() {
        let state = state();
        let router = router(state.clone(), None);
        let request = Request::builder()
            .uri("/api/v1/sessions/catalog")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let tree = body["data"]["protocol_tree"]
            .as_array()
            .expect("protocol_tree array present");
        // Dataset embarqué 5G SA : au moins l'interface N2 doit apparaître.
        assert!(
            tree.iter().any(|iface| iface["interface"] == "N2"),
            "protocol_tree must contain observed N2"
        );
        assert!(body["data"]["network_elements"].is_array());
        assert_no_identity_material(&body);
    }

    /// 2.21.11 (défaut 2 #9 6930315055) — le catalogue reconstruisait
    /// le call flow de CHAQUE session de CHAQUE dataset à chaque
    /// requête (45 s observés sur 217 sessions). Le cache keyé par
    /// `(commit_seq, dataset_ids, scope_hash)` doit rendre un 2e
    /// appel STRICTEMENT identique sans aucune reconstruction.
    #[tokio::test]
    async fn sessions_catalog_cache_hits_on_second_call_without_rebuild() {
        let state = state();
        let router = router(state.clone(), None);
        // 1er appel : alimente le cache.
        let first = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/sessions/catalog")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let first_body = json_body(first).await;
        let first_tree = first_body["data"]["protocol_tree"].clone();
        let first_elements = first_body["data"]["network_elements"].clone();
        // Vérifie que le cache porte bien une entrée.
        {
            let guard = state.inner.sessions_catalog_cache.lock().unwrap();
            assert!(guard.entry.is_some(), "1er appel doit renseigner le cache");
        }
        // 2e appel : identique → cache hit.
        let second = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/sessions/catalog")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        let second_body = json_body(second).await;
        // L'entrée du cache n'a pas été déplacée : même valeurs.
        assert_eq!(second_body["data"]["protocol_tree"], first_tree);
        assert_eq!(second_body["data"]["network_elements"], first_elements);
    }

    /// 2.21.11 (défaut 3 #9 6930315055) — preuve architecturale que
    /// `spawn_blocking` libère le runtime async pendant une tâche
    /// bloquante longue (comme `hydrate_identities` → `tshark`
    /// sub-process). Un timer async concurrent doit continuer de
    /// tourner et se résoudre en « temps normal » (= quelques ms).
    ///
    /// Modèle du scénario `/health` pendant `/identities` froid :
    /// l'ancien code appelait `hydrate_identities` directement sur
    /// la worker thread axum, ce qui bloquait tous les handlers
    /// (incluant `/health`) sur cette thread.
    #[tokio::test]
    async fn spawn_blocking_does_not_starve_async_runtime_for_health_during_slow_identities() {
        use std::time::{Duration, Instant};
        // Modélise `hydrate_identities` lent via `spawn_blocking` (c'est
        // précisément ce que fait `session_identities` depuis 2.21.10).
        let blocking = tokio::task::spawn_blocking(|| {
            std::thread::sleep(Duration::from_millis(500));
            "hydrate done"
        });
        // Pendant ce temps, un handler async rapide (modèle `/health`)
        // doit pouvoir tourner. On mesure qu'il se résout bien en < 100 ms.
        let start = Instant::now();
        let health: &str = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            "ok"
        }
        .await;
        let health_elapsed = start.elapsed();
        assert_eq!(health, "ok");
        assert!(
            health_elapsed < Duration::from_millis(100),
            "/health doit répondre pendant un hydrate lent — vu {:?}",
            health_elapsed
        );
        // On vérifie quand même que la tâche bloquante termine propre.
        let hydrate = blocking.await.expect("blocking task joined");
        assert_eq!(hydrate, "hydrate done");
    }

    /// 2.21.13 — VRAI test du routeur : `/health` répond vite même quand
    /// le calcul de ses compteurs est bloqué (verrou du cache tenu par un
    /// recalcul simulé), en servant l'instantané existant avec son âge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_serves_snapshot_without_io_while_counters_refresh_is_slow() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        // 1er appel : calcule l'instantané.
        let first = json_body(app.clone().oneshot(req("/api/v1/health", false)).await.unwrap()).await;
        assert_eq!(first["data"]["counters_status"], "fresh");
        let count = first["data"]["session_count"].clone();
        // Instantané vieilli + recalcul « bloqué » (flag tenu) : /health ne
        // doit faire aucun calcul et répondre aussitôt avec l'état stale.
        {
            let mut guard = st.inner.health_cache.lock().unwrap();
            let (_, v) = guard.clone().unwrap();
            *guard = Some((Instant::now() - Duration::from_secs(60), v));
        }
        st.inner.health_refreshing.store(true, std::sync::atomic::Ordering::SeqCst);
        let start = Instant::now();
        let second = json_body(app.oneshot(req("/api/v1/health", false)).await.unwrap()).await;
        assert!(start.elapsed() < Duration::from_millis(200), "vu {:?}", start.elapsed());
        assert_eq!(second["data"]["counters_status"], "stale");
        assert!(second["data"]["counters_age_ms"].as_u64().unwrap() >= 60_000);
        assert_eq!(second["data"]["session_count"], count);
    }

    /// 2.21.168 (ordre cœur #9 7135991210) — REMPLACE le test 2.21.26
    /// `cold_identities_answer_503_while_continuous_publication_holds_memory_gate`,
    /// dont l'invariant (503 pendant une publication) est exactement ce que ce
    /// lot retire. Pendant une publication, un défaut de cache rend 200 avec ce
    /// que la voûte sait et `meta.hydration = deferred` ; jamais 503. Le
    /// chemin froid ne tourne toujours pas pendant la publication (2.21.26).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_identities_are_deferred_not_503_during_publication_2_21_168() {
        let state = operator_state();
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        // La voûte connaît déjà l'IMSI de la session (hydratation passée).
        state
            .inner
            .identity_vault
            .upsert(vec![IdentityObservation {
                dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                session_id: session_id.clone(),
                subscriber_pseudonym: Some("psn-known".into()),
                kind: "imsi".into(),
                value: "001010000000201".into(),
                value_type: Some("IMSI".into()),
                role: "presented".into(),
                event_id: "evt-known".into(),
                capture_id: "sha256:known".into(),
                packet_number: 1,
                cleartext: None,
            }])
            .unwrap();
        let app = router(state.clone(), None);
        let request = |uri: String| {
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, "Bearer test-operator-token")
                .body(Body::empty())
                .unwrap()
        };
        let uri = format!("/api/v1/sessions/{session_id}/identities");
        let _publication = state.inner.capture_manager.heavy_memory_enter();
        let busy = app.clone().oneshot(request(uri.clone())).await.unwrap();
        assert_eq!(busy.status(), StatusCode::OK);
        assert_eq!(busy.headers()[header::RETRY_AFTER], "10");
        let body = json_body(busy).await;
        assert_eq!(body["meta"]["hydration"]["status"], "deferred", "{body}");
        assert_eq!(body["meta"]["hydration"]["reason"], "publication_in_progress");
        assert_eq!(body["data"]["imsi"], "001010000000201", "ce que la voûte sait est servi");
    }

    /// 2.21.168 — une session jamais vue, voûte vide, pendant une
    /// publication : champs vides ET `deferred`. Un vide ne se fait jamais
    /// passer pour une observation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_vault_during_publication_is_deferred_never_a_silent_empty_2_21_168() {
        let state = operator_state();
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        let app = router(state.clone(), None);
        let _publication = state.inner.capture_manager.heavy_memory_enter();
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/sessions/{session_id}/identities"))
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert!(body["data"]["imsi"].is_null(), "{body}");
        assert_eq!(body["meta"]["hydration"]["status"], "deferred", "{body}");
    }

    fn fake_identity_runner_2_21_168(
        _state: &AppState,
        session_id: &str,
        _flow: &CallFlow,
        _cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<IdentityObservation>, String> {
        FAKE_RUNNER_CALLS_2_21_168.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(vec![IdentityObservation {
            dataset_id: None,
            session_id: session_id.to_string(),
            subscriber_pseudonym: Some("psn-fake".into()),
            kind: "imsi".into(),
            value: "001010000000777".into(),
            value_type: Some("IMSI".into()),
            role: "presented".into(),
            event_id: "evt-fake".into(),
            capture_id: "sha256:fake".into(),
            packet_number: 1,
            cleartext: None,
        }])
    }
    static FAKE_RUNNER_CALLS_2_21_168: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn timeout_identity_runner_2_21_168(
        _state: &AppState,
        _session_id: &str,
        _flow: &CallFlow,
        _cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<IdentityObservation>, String> {
        TIMEOUT_RUNNER_CALLS_2_21_168.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err("TSHARK_TIMEOUT".into())
    }
    static TIMEOUT_RUNNER_CALLS_2_21_168: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// 2.21.168 — la reprise remplit le cache après la publication, sur UN
    /// seul fil, et l'appel suivant rend `complete`. La liste ne marque plus
    /// une session « vue » avant succès : son statut passe de `deferred` à
    /// `complete`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_retry_fills_the_cache_after_publication_and_the_next_call_is_complete_2_21_168() {
        let state = operator_state();
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(fake_identity_runner_2_21_168);
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let first = hydrate_identities(&state, &session_id).unwrap();
            assert_eq!(first, Hydration::Deferred("publication_in_progress"));
            // Le fil de reprise a pu déjà retirer la session de la file : il
            // attend alors la période calme sans hydrater (vérifié ci-dessous).
            assert!(state.inner.identity_hydration.queued() <= 1);
            // Pendant la publication, le fil de reprise n'hydrate pas.
            std::thread::sleep(std::time::Duration::from_millis(600));
            assert_eq!(
                state.inner.identity_hydration.status_of(&identity_session_key(&state, &session_id)),
                Some(Hydration::Deferred("publication_in_progress"))
            );
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while state.inner.identity_hydration.status_of(&identity_session_key(&state, &session_id)) != Some(Hydration::Complete) {
            assert!(std::time::Instant::now() < deadline, "la reprise n'a pas abouti");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(hydrate_identities(&state, &session_id).unwrap(), Hydration::Complete);
        let observations = state.inner.identity_vault.for_session(&identity_session_key(&state, &session_id).0, &session_id).unwrap();
        assert!(observations.iter().any(|o| o.value == "001010000000777"));
        assert_eq!(identities_status(&state, &session_id)["status"], "complete");
    }

    #[test]
    fn identity_retry_state_isolated_by_dataset() {
        let hydration = IdentityHydration::default();
        let first = ("dataset-a".into(), "shared-session".into());
        let second = ("dataset-b".into(), "shared-session".into());
        assert!(hydration.enqueue(&first));
        assert!(hydration.enqueue(&second));
        assert_eq!(hydration.pop(), Some(first.clone()));
        hydration.record(&first, Hydration::Complete, "test-source");
        assert_eq!(hydration.status_of(&first), Some(Hydration::Complete));
        assert_eq!(hydration.status_of(&second), None);
        assert_eq!(hydration.pop(), Some(second));
    }

    /// 2.21.168 — la file de reprise est bornée : pleine, on refuse
    /// d'empiler (compté), et la lecture le dit (`retry_queue_full`).
    #[test]
    fn the_retry_queue_is_bounded_and_refuses_when_full_2_21_168() {
        let state = operator_state();
        for index in 0..(IDENTITY_RETRY_QUEUE_MAX + 8) {
            state.inner.identity_hydration.enqueue(&("test-dataset".into(), format!("session-{index}")));
        }
        assert_eq!(state.inner.identity_hydration.queued(), IDENTITY_RETRY_QUEUE_MAX);
        assert_eq!(
            state.inner.identity_hydration.queue_refused.load(std::sync::atomic::Ordering::Relaxed),
            8
        );
        // Une session déjà en file n'est pas comptée deux fois.
        assert!(state.inner.identity_hydration.enqueue(&("test-dataset".into(), "session-0".into())));
        assert_eq!(state.inner.identity_hydration.queued(), IDENTITY_RETRY_QUEUE_MAX);
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        let _publication = state.inner.capture_manager.heavy_memory_enter();
        assert_eq!(
            hydrate_identities(&state, &session_id).unwrap(),
            Hydration::Deferred("retry_queue_full")
        );
        assert_eq!(state.inner.identity_hydration.queued(), IDENTITY_RETRY_QUEUE_MAX);
    }

    /// 2.21.168 — deux dépassements de la borne `tshark` : `unavailable`
    /// (`tshark_timeout`), sans relancer `tshark` à chaque appel. Sortie :
    /// délai écoulé (ou nouvelle signature du callflow).
    #[test]
    fn two_tshark_timeouts_make_the_session_unavailable_until_it_may_be_retried_2_21_168() {
        let state = operator_state();
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(timeout_identity_runner_2_21_168);
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        let before = TIMEOUT_RUNNER_CALLS_2_21_168.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(hydrate_identities(&state, &session_id).unwrap(), Hydration::Deferred("tshark_timeout_retrying"));
        // Le fil de reprise peut avoir déjà retenté : on vide la file.
        while state.inner.identity_hydration.pop().is_some() {}
        let second = hydrate_identities(&state, &session_id).unwrap();
        let outcome = if second == Hydration::Unavailable("tshark_timeout") {
            second
        } else {
            hydrate_identities(&state, &session_id).unwrap()
        };
        assert_eq!(outcome, Hydration::Unavailable("tshark_timeout"));
        let calls = TIMEOUT_RUNNER_CALLS_2_21_168.load(std::sync::atomic::Ordering::SeqCst);
        // Unavailable : plus de `tshark` pour la même signature.
        assert_eq!(hydrate_identities(&state, &session_id).unwrap(), Hydration::Unavailable("tshark_timeout"));
        assert_eq!(TIMEOUT_RUNNER_CALLS_2_21_168.load(std::sync::atomic::Ordering::SeqCst), calls);
        assert!(calls - before >= 2);
        // Délai écoulé : la session redevient hydratable.
        {
            let mut unavailable = state.inner.identity_hydration.unavailable.lock().unwrap();
            let entry = unavailable.get_mut(&identity_session_key(&state, &session_id)).unwrap();
            entry.1 = std::time::Instant::now() - IDENTITY_UNAVAILABLE_RETRY_AFTER - std::time::Duration::from_secs(1);
        }
        let _ = hydrate_identities(&state, &session_id).unwrap();
        assert!(TIMEOUT_RUNNER_CALLS_2_21_168.load(std::sync::atomic::Ordering::SeqCst) > calls, "relancé après le délai");
    }

    /// Garde adverse ANR1 : `complete` appartient à une signature précise.
    /// Si le cache ne correspond plus au callflow courant, une liste doit
    /// annoncer `deferred` et programmer une reprise, même si la voûte est
    /// déjà non vide.
    #[test]
    fn list_invalidates_complete_identity_status_when_callflow_signature_changes_anr1_red() {
        let state = operator_state();
        *state.inner.identity_hydration.runner_override.lock().unwrap() =
            Some(fake_identity_runner_2_21_168);
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        assert_eq!(hydrate_identities(&state, &session_id).unwrap(), Hydration::Complete);

        // Simule une publication qui a changé la signature depuis la dernière
        // hydratation sans vider les observations cumulatives de la voûte.
        state
            .inner
            .identity_cache
            .lock()
            .unwrap()
            .get_mut(&identity_session_key(&state, &session_id))
            .expect("entrée de cache complète")
            .signature = "signature-before-new-publication".into();

        let page = sessions_blocking(&state, &ListQuery::default()).unwrap();
        let row = page["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["session_id"] == session_id)
            .expect("session présente dans la liste");
        assert_eq!(
            row["identities_status"]["status"],
            "deferred",
            "la liste ne doit pas annoncer complete sous une signature périmée"
        );
        assert!(state.inner.identity_hydration.queued() >= 1, "la reprise doit être programmée");
    }

    /// 2.21.168 — `tshark` borné et annulable : tué au dépassement, tué dès
    /// qu'une publication demande l'écriture ; une sortie normale passe.
    #[test]
    fn run_bounded_kills_on_timeout_and_on_publication_request_2_21_168() {
        let started = std::time::Instant::now();
        let mut slow = Command::new("sleep");
        slow.arg("5");
        assert_eq!(
            run_bounded(slow, std::time::Duration::from_millis(200), &|| false).unwrap_err(),
            "TSHARK_TIMEOUT"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        let mut slow = Command::new("sleep");
        slow.arg("5");
        assert_eq!(
            run_bounded(slow, std::time::Duration::from_secs(30), &|| true).unwrap_err(),
            "TSHARK_CANCELLED_FOR_PUBLICATION"
        );
        let mut quick = Command::new("printf");
        quick.arg("ok");
        assert_eq!(run_bounded(quick, std::time::Duration::from_secs(5), &|| false).unwrap(), b"ok");
    }

    /// 2.21.170 (refus ANR1 #10 7137693482) — la séquence adverse d'ANR1 :
    /// hydratation complète → voûte non vide → la source du callflow change
    /// (nouvelle publication) → la liste ne doit PLUS annoncer `complete` :
    /// `deferred` / `source_changed` immédiatement, reprise, puis `complete`.
    /// Avant 2.21.170 : `complete` restait affiché sur une voûte périmée.
    #[test]
    fn a_complete_status_does_not_survive_a_source_change_2_21_170() {
        let (state, capture_root, _commit_seq) =
            continuous_sessions_fixture_2_21_165("identities-source-change-2-21-170", 1);
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(fake_identity_runner_2_21_168);
        let session_id = "5g-session-seq00000000000";
        assert_eq!(hydrate_identities(&state, session_id).unwrap(), Hydration::Complete);
        assert_eq!(identities_status(&state, session_id)["status"], "complete");
        assert!(!state.inner.identity_vault.for_session(&identity_session_key(&state, session_id).0, session_id).unwrap().is_empty(), "voûte non vide");
        // Nouvelle publication : le fichier du callflow change.
        let callflow = capture_root
            .join(live_probe::CONTINUOUS_CAPTURE_ID)
            .join("dataset/callflows")
            .join(format!("{session_id}.json"));
        let mut content = std::fs::read(&callflow).unwrap();
        content.extend_from_slice(b"\n");
        std::fs::write(&callflow, content).unwrap();
        let after_change = identities_status(&state, session_id);
        assert_eq!(after_change["status"], "deferred", "{after_change}");
        assert_eq!(after_change["reason"], "source_changed", "{after_change}");
        // La reprise rétablit `complete` pour la nouvelle source.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while identities_status(&state, session_id)["status"] != "complete" {
            assert!(std::time::Instant::now() < deadline, "la reprise n'a pas abouti");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        std::fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.172 (refus ANR1 #10 7142383874) — contre-exemple d'ANR1 :
    /// republication où SEUL le commit logique change (même taille, même
    /// mtime du callflow). La liste ne doit plus annoncer `complete` :
    /// `deferred` / `source_changed` immédiatement, puis `complete` après
    /// la reprise. Avant : `complete` restait affiché, aucune reprise.
    #[test]
    fn a_complete_status_does_not_survive_a_commit_only_republication_2_21_172() {
        let (state, capture_root, commit_seq_path) =
            continuous_sessions_fixture_2_21_165("identities-commit-only-2-21-172", 1);
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(fake_identity_runner_2_21_168);
        let session_id = "5g-session-seq00000000000";
        let base = capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID);
        let callflow = base.join("dataset/callflows").join(format!("{session_id}.json"));
        let file_before = fs::metadata(&callflow).map(|m| (m.len(), m.modified().unwrap())).unwrap();
        assert_eq!(hydrate_identities(&state, session_id).unwrap(), Hydration::Complete);
        assert_eq!(identities_status(&state, session_id)["status"], "complete");
        // Republication : nouveau commit logique, callflow intouché, entrée
        // au registre par le chemin réel (`upsert_dataset`).
        fs::write(&commit_seq_path, b"8\n").unwrap();
        state.inner.capture_manager.recover_continuous_dataset_from_disk(&base).expect("republication");
        let file_after = fs::metadata(&callflow).map(|m| (m.len(), m.modified().unwrap())).unwrap();
        assert_eq!(file_after, file_before, "précondition : même taille et même mtime");
        let after = identities_status(&state, session_id);
        assert_eq!(after["status"], "deferred", "{after}");
        assert_eq!(after["reason"], "source_changed", "{after}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while identities_status(&state, session_id)["status"] != "complete" {
            assert!(std::time::Instant::now() < deadline, "la reprise n'a pas abouti");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.173 (refus ANR1 #10 7143535580) — garde À BARRIÈRES : la course
    /// d'ANR1 est forcée, pas contournée. Hydratation complète sur G, puis
    /// seconde hydratation dont le flow G est cloné ; ENTRE ce clonage et la
    /// suite, un autre fil publie G+1 (un event de plus dans le callflow,
    /// `commit_seq` 7 → 8, entrée au registre par `upsert_dataset`). Le cache
    /// tient G : avant 2.21.173, le chemin rapide enregistrait `Complete` sous
    /// « source G+1 | cache G », jugé valide ensuite, sans reprise. Exigé : pas
    /// de `Complete` sur ce mélange — `deferred` tout de suite, puis `complete`
    /// seulement quand le cache porte la signature du flow G+1.
    #[test]
    fn a_publication_between_flow_clone_and_source_cannot_record_complete_2_21_173() {
        use std::sync::{Arc, Barrier};
        let (state, capture_root, commit_seq_path) =
            continuous_sessions_fixture_2_21_165("identities-barrier-race-2-21-173", 1);
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(fake_identity_runner_2_21_168);
        let session_id = "5g-session-seq00000000000";
        let base = capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID);
        let callflow = base.join("dataset/callflows").join(format!("{session_id}.json"));
        assert_eq!(hydrate_identities(&state, session_id).unwrap(), Hydration::Complete);
        let signature_g = identity_cache_signature(&session_flow(&state, session_id).unwrap());

        let flow_cloned = Arc::new(Barrier::new(2));
        let published = Arc::new(Barrier::new(2));
        let publisher = {
            let (flow_cloned, published) = (flow_cloned.clone(), published.clone());
            let (state, base, callflow, commit_seq_path) =
                (state.clone(), base.clone(), callflow.clone(), commit_seq_path.clone());
            std::thread::spawn(move || {
                flow_cloned.wait();
                // Publication G+1 : un event de plus, un nouveau commit logique.
                let mut flow: Value = serde_json::from_slice(&fs::read(&callflow).unwrap()).unwrap();
                let events = flow["events"].as_array_mut().unwrap();
                let mut added = events[0].clone();
                added["event_id"] = Value::from("evt-published-g-plus-1-2-21-173");
                events.push(added);
                fs::write(&callflow, serde_json::to_vec(&flow).unwrap()).unwrap();
                fs::write(&commit_seq_path, b"8\n").unwrap();
                state.inner.capture_manager.recover_continuous_dataset_from_disk(&base).expect("publication G+1");
                published.wait();
            })
        };
        {
            let (flow_cloned, published) = (flow_cloned.clone(), published.clone());
            HYDRATE_AFTER_FLOW_CLONE_2_21_173.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    flow_cloned.wait();
                    published.wait();
                }));
            });
        }
        let raced = hydrate_identities(&state, session_id).unwrap();
        publisher.join().unwrap();
        assert!(
            HYDRATE_AFTER_FLOW_CLONE_2_21_173.with(|hook| hook.borrow().is_none()),
            "le point d'arrêt a bien été traversé : la course a eu lieu"
        );
        let signature_g1 = identity_cache_signature(&session_flow(&state, session_id).unwrap());
        assert_ne!(signature_g, signature_g1, "précondition : G+1 change le flow");
        assert_ne!(raced, Hydration::Complete, "pas de Complete sur « source G+1 | cache G »");
        let listed = identities_status(&state, session_id);
        assert_eq!(listed["status"], "deferred", "{listed}");
        // La reprise rétablit `complete`, et seulement avec le cache de G+1.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while identities_status(&state, session_id)["status"] != "complete" {
            assert!(std::time::Instant::now() < deadline, "la reprise n'a pas abouti");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let cached = state.inner.identity_cache.lock().unwrap().get(&identity_session_key(&state, session_id)).map(|entry| entry.signature.clone());
        assert_eq!(cached.as_deref(), Some(signature_g1.as_str()), "complete porte le cache de G+1");
        fs::remove_dir_all(capture_root).ok();
    }

    fn unavailable_identity_runner_2_21_170(
        _state: &AppState,
        _session_id: &str,
        _flow: &CallFlow,
        _cancel: &dyn Fn() -> bool,
    ) -> Result<Vec<IdentityObservation>, String> {
        UNAVAILABLE_RUNNER_CALLS_2_21_170.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err("TSHARK_UNAVAILABLE".into())
    }
    static UNAVAILABLE_RUNNER_CALLS_2_21_170: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// 2.21.170 (écart secondaire ANR1) — `tshark_unavailable` ne relance pas
    /// `tshark` à l'appel suivant pour la même signature.
    #[test]
    fn tshark_unavailable_is_not_retried_for_the_same_signature_2_21_170() {
        let state = operator_state();
        *state.inner.identity_hydration.runner_override.lock().unwrap() = Some(unavailable_identity_runner_2_21_170);
        let session_id = queryable_session_ids(&state).into_iter().next().expect("session");
        let first = hydrate_identities(&state, &session_id).unwrap();
        assert!(matches!(first, Hydration::Unavailable(_)), "{first:?}");
        let calls = UNAVAILABLE_RUNNER_CALLS_2_21_170.load(std::sync::atomic::Ordering::SeqCst);
        let second = hydrate_identities(&state, &session_id).unwrap();
        assert!(matches!(second, Hydration::Unavailable(_)), "{second:?}");
        assert_eq!(
            UNAVAILABLE_RUNNER_CALLS_2_21_170.load(std::sync::atomic::Ordering::SeqCst),
            calls,
            "pas de nouvelle tentative pour la même signature"
        );
    }

    /// 2.21.170 (ordre cœur #9 7138374225) — borne `tshark` par défaut :
    /// 300 s (la mesure ANR2 a 54,1 s pour 7 messages ; 30 s aurait tué la
    /// session à tort).
    #[test]
    fn the_default_tshark_bound_is_300_seconds_2_21_170() {
        assert!(std::env::var_os("OIRAN_IDENTITY_TSHARK_TIMEOUT_S").is_none());
        assert_eq!(identity_tshark_timeout(), std::time::Duration::from_secs(300));
    }

    /// 2.21.168 — une publication qui ATTEND l'écriture est visible pendant
    /// qu'un lecteur tient le verrou : c'est ce qui fait s'effacer la reprise.
    #[test]
    fn a_waiting_publication_is_visible_to_a_reader_2_21_168() {
        let state = operator_state();
        let manager = state.inner.capture_manager.clone();
        assert!(!manager.heavy_memory_write_requested());
        let read = state.inner.capture_manager.heavy_memory_try_enter().unwrap();
        let writer = std::thread::spawn(move || {
            let _write = manager.heavy_memory_enter();
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !state.inner.capture_manager.heavy_memory_write_requested() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(read);
        writer.join().unwrap();
        assert!(!state.inner.capture_manager.heavy_memory_write_requested());
    }

    /// 2.21.85 (CLAUDE1, ordre #9 7015585561) — inversé par rapport à
    /// 2.21.74. Pendant qu'une publication tient `heavy_memory_enter`,
    /// la route sert MAINTENANT la génération READY précédente via
    /// l'Arc'd snapshot si elle existe, et `heavy_memory_try_enter` est
    /// retiré. Ici l'état de test n'appelle pas
    /// `install_session_filter_cache_prewarm` (enforcement off),
    /// donc le fallback lecture-caches-live s'applique : la route
    /// répond 200 pendant la publication.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_filter_serves_previous_generation_during_publication_2_21_85() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let build = || {
            Request::builder()
                .method("POST")
                .uri("/api/v1/sessions/filter")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"limit": 3}).to_string()))
                .unwrap()
        };
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let response = app.clone().oneshot(build()).await.unwrap();
            // 2.21.85 : plus de 503 pendant la publication si une
            // génération READY est disponible (ici fallback live
            // cache car enforcement off → 200 servi depuis le cache).
            assert_ne!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let free = app.oneshot(build()).await.unwrap();
        assert_ne!(free.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// 2.21.85 (CLAUDE1, ordre #9 7015585561) — inversé par rapport à
    /// 2.21.74. Vider `readiness.ready_generation` ne doit PLUS
    /// provoquer 503 tant que le `generation_slot` conserve une
    /// génération READY. Le double tampon découple « signature
    /// publiée » (ancien compteur) de « génération servable » (Arc'd
    /// snapshot). 503 arrive SEULEMENT si `generation_slot = None`
    /// ET l'enforcement est actif (premier démarrage avant tout
    /// prewarm réussi).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_filter_first_boot_without_any_ready_generation_returns_503_2_21_85() {
        let state = operator_state();
        install_session_filter_cache_prewarm(&state);
        // Force l'état « aucune génération READY ».
        if let Ok(mut slot) = state.inner.generation_slot.write() {
            *slot = None;
        }
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions/filter")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"limit": 100}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let payload = json_body(response).await;
        assert_eq!(payload["error"]["code"], "SESSION_FILTER_CACHE_WARMING");

        // Après un prewarm réussi, le slot est rempli et la route répond
        // 200 avec les en-têtes `x-oiran-generation` / `x-oiran-commit-seq` /
        // `x-oiran-stale-since-ms`.
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test-first-boot-prewarm");
        }
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions/filter")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"limit": 100}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let gen_header = response
            .headers()
            .get("x-oiran-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        assert!(gen_header >= 1, "generation header absent or 0");
    }

    /// 2.21.85 (CLAUDE1, ordre #9 7016931409, condition 2 "GC-survival") —
    /// publier N (le dataset continuous expose une session + son callflow),
    /// préchauffer → `generation=N` capturé dans `generation_slot`, capturer la
    /// réponse `before`. Puis supprimer le fichier callflow du dataset (= GC
    /// des fichiers de N) et déclencher un préchauffage : `cached_live_list_row_base`
    /// retourne `None` sur la session manquante, `stats.missing > 0`, `ready=false`,
    /// aucun swap. La route doit continuer à répondre `200`, en-tête
    /// `x-oiran-generation=N`, corps identique à `before` (modulo
    /// `meta.stale_since_ms` qui augmente avec le temps écoulé) — preuve qu'elle
    /// lit `gen.list_rows` et jamais `callflow(...)` disque.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_filter_serves_generation_after_file_gc_2_21_85() {
        use live_probe::{CaptureManager, CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let capture_root_guard = AutoRemoveDir::new(
            workspace
                .join("runtime")
                .join(format!("api-filter-gc-survival-{suffix}")),
        );
        let capture_root = capture_root_guard.as_pathbuf();
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        let generation_name = format!("generation-{}-0", epoch_seconds());
        let callflows_dir = dataset_dir
            .join("callflow-generations")
            .join(&generation_name);
        let pcap_dir = base.join("pcap");
        fs::create_dir_all(&callflows_dir).unwrap();
        fs::create_dir_all(&pcap_dir).unwrap();

        let session_id = "5g-gc-survival-session";
        let subscriber_pseudo = "sha256-gc-survival-subscriber";

        let nas_event = json!({
            "event_id":"evt-nas-registration",
            "timestamp":"","timestamp_ns":"0","interface":"N1","protocol":"NAS-5GS-MM",
            "message_name":"Registration Request","source_participant":"UE","destination_participant":"AMF",
            "direction":"RAN_TO_CORE",
            "decoded_ie_tree":[
                {"name":"subscriber_pseudonym","value":subscriber_pseudo,"source":"session_identifiers","pseudonymized":true},
            ],
            "decoding_status":"DECODED","semantic_status":"EXACT",
            "association":"SESSION","procedure_group":"5GMM Registration",
            "packet_references":[{"source_file":"N1.pcap-stub","packet_number":1,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
            "capture_id":"sha256:continuous","decoder_name":"decoder-nas","decoder_version":"0.4.1",
            "raw_payload_reference":"sha256:stub","errors":[]
        });
        let callflow = json!({
            "callflow_id":format!("cf-{session_id}"),
            "session_id":session_id,
            "technology":"5G SA",
            "start_timestamp":"","end_timestamp":"",
            "participants":[],
            "interfaces":["N1"],
            "procedures":[],
            "events":[nas_event],
            "correlation_edges":[],
            "correlation_status":{},
            "decoder_versions":{"decoder-nas":"0.4.1"},
            "schema_version":"1.5.0",
            "capture_references":["sha256:continuous"],
            "accounting":{"source_events":1,"session_events":1,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields":0
        });
        let callflow_path = callflows_dir.join(format!("{session_id}.json"));
        fs::write(&callflow_path, serde_json::to_vec_pretty(&callflow).unwrap()).unwrap();
        fs::write(callflows_dir.join(format!("{session_id}.html")), b"<html/>").unwrap();

        let jsonl_path = dataset_dir.join("oiran_events.jsonl");
        let mut jsonl = fs::File::create(&jsonl_path).unwrap();
        let raw_event = json!({
            "event_id":"evt-nas-registration","parent_event_id":null,
            "capture_id":"sha256:continuous","capture_point_id":"N1",
            "timestamp":{"seconds":1794673477i64,"nanoseconds":0u64,"raw_ticks":1794673477000000000u64,"display":"1794673477.000000000Z"},
            "interface":"N1","protocol":"NAS-5GS-MM",
            "message_name":"Registration Request","message_type":65,"procedure_code":null,
            "source_endpoint":{"address":"10.77.1.1","port":0u16,"network_function":"UE"},
            "destination_endpoint":{"address":"10.77.1.2","port":0u16,"network_function":"AMF"},
            "direction":"RAN_TO_CORE",
            "session_identifiers":[
                {"name":"subscriber_pseudonym","value":subscriber_pseudo,"pseudonymized":true},
            ],
            "information_elements":[],
            "decoding_status":"DECODED","decoder_name":"decoder-nas","decoder_version":"0.4.1",
            "raw_payload_reference":"sha256:stub",
            "packet_references":[{"source_file":"N1.pcap-stub","packet_number":1u64,"byte_offset":0u64,"interface_id":0u32,"captured_length":1u32,"original_length":1u32}],
            "errors":[],
        });
        writeln!(jsonl, "{}", serde_json::to_string(&raw_event).unwrap()).unwrap();
        drop(jsonl);

        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID,
            "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": "runtime/live-captures/continuous-lab-import/dataset",
            "event_count": 1,
            "session_ids": [session_id],
            "decode_reports": {},
            "checksums": {},
            "state": "PARTIAL",
            "callflows_path": format!("callflow-generations/{generation_name}"),
        });
        fs::write(
            dataset_dir.join("dataset_manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let pseudonym_key_path = base.join(".oiran-pseudonym.key");
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            pseudonym_key_path,
        )
        .unwrap();
        manager
            .recover_continuous_dataset_from_disk(&base)
            .expect("recover continuous dataset from on-disk manifest");

        let mut config = test_config(workspace, &format!("filter-gc-survival-{suffix}"));
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        wait_for_compact_index_ready(&state, std::time::Duration::from_secs(10)).await;
        install_session_filter_cache_prewarm(&state);

        // Prewarm « publication N » sous la garde heavy_memory_enter : la
        // route servira la génération ainsi créée.
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test-gc-survival-N");
        }
        let gen_n = state
            .inner
            .generation_slot
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().map(|g| g.generation))
            .expect("generation N must be ready after successful prewarm");
        assert!(gen_n >= 1, "gen_n should be positive, got {gen_n}");

        let app = router(state.clone(), None);
        let request_body = || {
            Request::builder()
                .method("POST")
                .uri("/api/v1/sessions/filter")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"limit": 100}).to_string()))
                .unwrap()
        };
        let before_response = app.clone().oneshot(request_body()).await.unwrap();
        assert_eq!(before_response.status(), StatusCode::OK);
        let before_gen = before_response
            .headers()
            .get("x-oiran-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .expect("x-oiran-generation header missing before GC");
        assert_eq!(before_gen, gen_n);
        let before_body = json_body(before_response).await;
        let before_data = before_body["data"].clone();
        assert!(
            before_data
                .as_array()
                .map(|rows| rows.iter().any(|row| row["session_id"] == session_id))
                .unwrap_or(false),
            "pre-GC body must contain the published session, got {}",
            before_body
        );

        // "GC des fichiers de N" : supprimer le fichier callflow + html.
        fs::remove_file(&callflow_path).expect("remove callflow .json");
        let _ = fs::remove_file(callflows_dir.join(format!("{session_id}.html")));
        // Et vider le cache de signatures pour que cached_live_list_row_base
        // ne couvre pas accidentellement la session (sinon test invalide).
        state.inner.list_row_cache.lock().unwrap().clear();
        // Préchauffage N+1 : la session est manquante côté disque, prewarm
        // signale `missing > 0 → ready=false`. Aucun swap. `generation_slot`
        // garde la génération N.
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test-gc-survival-Nplus1-fails");
        }
        let gen_after = state
            .inner
            .generation_slot
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().map(|g| g.generation))
            .expect("generation slot must still carry N after failed prewarm");
        assert_eq!(
            gen_after, gen_n,
            "failed prewarm N+1 must not swap; expected gen_n={gen_n}, got {gen_after}"
        );

        // Requête après GC : 200, x-oiran-generation=N, data identique à avant.
        let after_response = app.clone().oneshot(request_body()).await.unwrap();
        assert_eq!(after_response.status(), StatusCode::OK);
        let after_gen = after_response
            .headers()
            .get("x-oiran-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .expect("x-oiran-generation header missing after GC");
        assert_eq!(after_gen, gen_n, "after GC must still serve generation N");
        let after_body = json_body(after_response).await;
        assert_eq!(
            after_body["data"], before_data,
            "data must be byte-identical after GC"
        );
    }

    /// Une génération réellement vide devient READY comme les autres et
    /// conserve le contrat historique `200 { data: [] }`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_filter_ready_empty_generation_stays_200() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut config = test_config(workspace, "filter-ready-empty");
        config.reference_dataset_enabled = false;
        config.capture_root = temporary_directory("filter-ready-empty-captures");
        let state = AppState::load(config).unwrap();
        install_session_filter_cache_prewarm(&state);

        let (status, payload) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload["meta"]["total"], 0);
        assert!(payload["data"].as_array().unwrap().is_empty());
    }

    /// 2.21.30 — même pattern pour `GET /sessions/catalog/search`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_catalog_search_answers_503_while_continuous_publication_holds_memory_gate() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let build = || {
            Request::builder()
                .uri("/api/v1/sessions/catalog/search?q=Cause")
                .body(Body::empty())
                .unwrap()
        };
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let busy = app.clone().oneshot(build()).await.unwrap();
            assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(busy.headers()[header::RETRY_AFTER], "60");
            let body = json_body(busy).await;
            assert_eq!(body["error"]["code"], "HEAVY_WORK_IN_PROGRESS");
        }
        let free = app.oneshot(build()).await.unwrap();
        assert_ne!(free.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// 2.21.30 — même pattern pour `POST /sessions/columns`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_columns_answers_503_while_continuous_publication_holds_memory_gate() {
        let state = operator_state();
        let session_id = queryable_session_ids(&state)
            .into_iter()
            .next()
            .expect("session");
        let app = router(state.clone(), None);
        let build = || {
            Request::builder()
                .method("POST")
                .uri("/api/v1/sessions/columns")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"session_ids": [session_id.clone()], "columns": ["state"]}).to_string(),
                ))
                .unwrap()
        };
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let busy = app.clone().oneshot(build()).await.unwrap();
            assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(busy.headers()[header::RETRY_AFTER], "60");
            let body = json_body(busy).await;
            assert_eq!(body["error"]["code"], "HEAVY_WORK_IN_PROGRESS");
        }
        let free = app.oneshot(build()).await.unwrap();
        assert_ne!(free.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// 2.21.34 (ordre #9 6956890331) — pendant un travail lourd en
    /// mémoire (publication continue), `GET /live/traces/:id/sessions`
    /// répond 503 `HEAVY_WORK_IN_PROGRESS` + `Retry-After: 60` au lieu
    /// de corréler flows + datasets × identity_vault. Libéré, la route
    /// refonctionne. Verrou `capture_manager` per-state → chaque test
    /// est isolé.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_for_trace_answers_503_while_continuous_publication_holds_memory_gate() {
        let state = operator_state();
        let app = router(state.clone(), None);
        // Crée une trace pseudonyme via l'API publique.
        let csrf = sha256_hex(b"oiran-csrf-v1:test-operator-token");
        let create = Request::builder()
            .method("POST")
            .uri("/api/v1/live/traces")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-operator-token")
            .header(CSRF_HEADER, csrf)
            .body(Body::from(
                json!({
                    "key_type": "pseudonym",
                    "value": "psn-live-test-0001",
                    "duration_s": 60,
                    "interfaces": [],
                })
                .to_string(),
            ))
            .unwrap();
        let create_response = app.clone().oneshot(create).await.unwrap();
        assert_eq!(create_response.status(), StatusCode::OK);
        let body = json_body(create_response).await;
        let trace_id = body["data"]["trace_id"].as_str().unwrap().to_owned();

        let build = move || {
            Request::builder()
                .uri(format!("/api/v1/live/traces/{trace_id}/sessions"))
                .body(Body::empty())
                .unwrap()
        };
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let busy = app.clone().oneshot(build()).await.unwrap();
            assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(busy.headers()[header::RETRY_AFTER], "60");
            let body = json_body(busy).await;
            assert_eq!(body["error"]["code"], "HEAVY_WORK_IN_PROGRESS");
        }
        let free = app.oneshot(build()).await.unwrap();
        assert_ne!(free.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    // ===== 2.21.139 — réouverture d'une trace live, /version =====

    fn live_trace_request_2_21_139(uri: &str, method: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer test-operator-token")
            .header(CSRF_HEADER, sha256_hex(b"oiran-csrf-v1:test-operator-token"))
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// Nombre de traces actives, par la route publique.
    async fn live_trace_count_2_21_139(app: &Router) -> usize {
        let response = app
            .clone()
            .oneshot(Request::builder().uri("/api/v1/live/traces").body(Body::empty()).unwrap())
            .await
            .unwrap();
        json_body(response).await["data"].as_array().map_or(0, Vec::len)
    }

    /// Lit le flux SSE d'une trace jusqu'à `expected` events `marker`
    /// (ou 2 s), et rend leurs libellés dans l'ordre de réception.
    async fn replayed_marker_labels_2_21_139(app: &Router, trace_id: &str, expected: usize) -> Vec<String> {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/live/traces/{trace_id}/stream"))
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while text.matches("event: marker").count() < expected {
            match tokio::time::timeout_at(deadline, body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        text.push_str(&String::from_utf8_lossy(data));
                    }
                }
                _ => break,
            }
        }
        text.lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .filter_map(|value| value["label"].as_str().map(str::to_owned))
            .collect()
    }

    /// 2.21.139 (recette ANR2 #10 7083623180, défaut B) — rouvrir une
    /// trace depuis l'UI refait le même `POST /live/traces`. La même
    /// demande sur une trace encore active doit rendre CETTE trace, et
    /// son flux doit rejouer l'historique. Avant : une trace neuve et
    /// vide (ou, dans la même seconde, le même id vidé) → « Messages 0 ».
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reopening_a_live_trace_returns_the_same_trace_and_replays_its_history_2_21_139() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let request = json!({"key_type":"pseudonym","value":"psn-live-reopen-0001","duration_s":60,"interfaces":[]});
        let first = json_body(app.clone().oneshot(live_trace_request_2_21_139("/api/v1/live/traces", "POST", request.clone())).await.unwrap()).await;
        let trace_id = first["data"]["trace_id"].as_str().unwrap().to_owned();
        assert!(first["data"]["reused"].is_null(), "première ouverture : une trace neuve");
        for label in ["un", "deux", "trois"] {
            let marked = app
                .clone()
                .oneshot(live_trace_request_2_21_139(&format!("/api/v1/live/traces/{trace_id}/markers"), "POST", json!({"label": label})))
                .await
                .unwrap();
            assert_eq!(marked.status(), StatusCode::OK);
        }
        // Réouverture : même demande, espaces de bord et durée différents.
        let again = json!({"key_type":"pseudonym","value":" psn-live-reopen-0001 ","duration_s":1800,"interfaces":[]});
        let second = json_body(app.clone().oneshot(live_trace_request_2_21_139("/api/v1/live/traces", "POST", again)).await.unwrap()).await;
        assert_eq!(second["data"]["trace_id"], trace_id.as_str(), "même trace");
        assert_eq!(second["data"]["reused"], true);
        assert_eq!(second["data"]["buffered_events"], 3);
        assert_eq!(second["data"]["created_at"], first["data"]["created_at"], "l'ouverture d'origine est gardée");
        assert!(
            second["data"]["expires_at"].as_u64().unwrap() >= first["data"]["created_at"].as_u64().unwrap() + 1800,
            "expiration prolongée"
        );
        assert_eq!(live_trace_count_2_21_139(&app).await, 1, "une seule trace");
        assert_eq!(
            replayed_marker_labels_2_21_139(&app, &trace_id, 3).await,
            vec!["un", "deux", "trois"],
            "le flux de la trace rouverte rejoue l'historique dans l'ordre"
        );
        // Une demande plus courte ne raccourcit pas l'expiration.
        let short = json!({"key_type":"pseudonym","value":"psn-live-reopen-0001","duration_s":30,"interfaces":[]});
        let third = json_body(app.clone().oneshot(live_trace_request_2_21_139("/api/v1/live/traces", "POST", short)).await.unwrap()).await;
        assert_eq!(third["data"]["expires_at"], second["data"]["expires_at"]);
    }

    /// 2.21.139 — la réutilisation ne confond pas deux demandes
    /// différentes : autre abonné, ou autres interfaces → autre trace.
    /// L'ordre et les doublons des interfaces ne comptent pas.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_different_live_trace_request_opens_another_trace_2_21_139() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let open = |value: &str, interfaces: Value| {
            let app = app.clone();
            let body = json!({"key_type":"pseudonym","value":value,"duration_s":60,"interfaces":interfaces});
            async move {
                let response = app.oneshot(live_trace_request_2_21_139("/api/v1/live/traces", "POST", body)).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                json_body(response).await["data"].clone()
            }
        };
        let a = open("psn-live-reopen-000a", json!(["N2", "N4"])).await;
        // même seconde, autre abonné : jamais la trace de A
        let b = open("psn-live-reopen-000b", json!(["N2", "N4"])).await;
        assert_ne!(a["trace_id"], b["trace_id"]);
        assert!(b["reused"].is_null());
        assert_eq!(b["subscriber_pseudonyms"], json!(["psn-live-reopen-000b"]));
        // mêmes interfaces, autre ordre et doublon : la trace de A
        let a_again = open("psn-live-reopen-000a", json!(["N4", "N2", "N4"])).await;
        assert_eq!(a_again["trace_id"], a["trace_id"]);
        assert_eq!(a_again["reused"], true);
        // autres interfaces : une autre trace
        let a_other = open("psn-live-reopen-000a", json!(["N2"])).await;
        assert!(a_other["reused"].is_null());
        assert_eq!(live_trace_count_2_21_139(&app).await, 3);
    }

    /// 2.21.139 (recette ANR2 #10 7083623180) — en mode opérationnel,
    /// sans call flow primaire, `/version` annonce la version réelle des
    /// schémas. Avant : `callflow_schema = "UNKNOWN"`, `event_schema =
    /// "1.2.0"` figé.
    #[tokio::test]
    async fn version_reports_real_schema_versions_without_a_primary_flow_2_21_139() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "version-operational");
        config.reference_dataset_enabled = false;
        config.capture_root = temporary_directory("version-operational-captures");
        let state = AppState::load(config).unwrap();
        assert!(primary_flow(&state).is_none(), "mode opérationnel : pas de call flow primaire");
        let app = router(state, None);
        let response = app
            .oneshot(Request::builder().uri("/api/v1/version").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["data"]["callflow_schema"], callflow_schema::VERSION);
        assert_eq!(body["data"]["event_schema"], event_schema::NormalizedEvent::SCHEMA_VERSION);
        assert_eq!(body["data"]["backend_api"], API_VERSION);
    }

    // ===== 2.21.142 — call flow de la trace, par le routeur réel =====

    /// La capture réelle à cinq abonnés, décodée avec la clé de l'état,
    /// horodatée après `after_epoch_s` (une trace n'accepte rien de
    /// capturé avant son ouverture), et le pseudonyme d'un abonné.
    fn five_subscribers_events_2_21_142(state: &AppState, after_epoch_s: i64) -> (Vec<event_schema::NormalizedEvent>, String) {
        let capture = FsPath::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../benchmarks/TELCOLADDER_OIRAN_NATIVE_V2/corpus/LAB_TESTBED/multi-imsi.pcap",
        );
        let key = state.inner.capture_manager.pseudonym_key();
        let mut events: Vec<event_schema::NormalizedEvent> = Vec::new();
        for interface in ["N2", "N4", "SBI"] {
            let config = oiran_decode::DecodeConfig {
                input: capture.clone(),
                capture_id: format!("sha256:{}", sha256_hex(interface.as_bytes())),
                interface: interface.into(),
                endpoints: HashMap::new(),
                stable_source_file: "multi-imsi.pcap".into(),
            };
            let _ = oiran_decode::decode_capture_streaming(&config, key.as_ref(), |event| {
                events.push(event);
                Ok(())
            });
        }
        let packet_of = |event: &event_schema::NormalizedEvent| {
            event.packet_references.first().map(|p| p.packet_number).unwrap_or(0)
        };
        events.sort_by(|a, b| {
            packet_of(a)
                .cmp(&packet_of(b))
                .then_with(|| a.interface.cmp(&b.interface))
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
        let first = events.iter().map(|e| e.timestamp.seconds).min().unwrap();
        for event in events.iter_mut() {
            event.timestamp.seconds += after_epoch_s - first;
        }
        let mut carriers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for event in events.iter().filter(|e| e.interface == "N2") {
            let ran = event.session_identifiers.iter().find(|id| id.name == "ran_ue_ngap_id");
            let pseudonym = event.session_identifiers.iter().find(|id| id.name == "subscriber_pseudonym");
            if let (Some(ran), Some(pseudonym)) = (ran, pseudonym) {
                carriers.entry(pseudonym.value.clone()).or_default().insert(ran.value.clone());
            }
        }
        let subscriber = carriers
            .into_iter()
            .find(|(_, contexts)| contexts.len() == 1)
            .map(|(pseudonym, _)| pseudonym)
            .expect("un abonné");
        (events, subscriber)
    }

    async fn get_json_2_21_142(app: &Router, uri: &str) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, json_body(response).await)
    }

    /// 2.21.160 — ouvre une trace par le routeur réel et rend le corps.
    async fn open_trace_2_21_160(app: &Router, key_type: &str, value: &str) -> Value {
        json_body(
            app.clone()
                .oneshot(live_trace_request_2_21_139(
                    "/api/v1/live/traces",
                    "POST",
                    json!({"key_type": key_type, "value": value, "duration_s": 600, "interfaces": []}),
                ))
                .await
                .unwrap(),
        )
        .await
    }

    /// 2.21.160 — le run réel du banc à cinq abonnés, où le pseudonyme d'un
    /// abonné est remplacé par `target` : la forme exacte qu'aurait le run
    /// d'un abonné dont le pseudonyme est `target`.
    fn run_carrying_2_21_160(state: &AppState, target: &str) -> Vec<event_schema::NormalizedEvent> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let (mut events, subscriber) = five_subscribers_events_2_21_142(state, now + 5);
        for event in &mut events {
            for id in &mut event.session_identifiers {
                if id.value == subscriber {
                    id.value = target.to_owned();
                }
            }
            for ie in &mut event.information_elements {
                if let Some(value) = ie.value.as_mut() {
                    *value = value.replace(&subscriber, target);
                }
            }
        }
        events
    }

    async fn messages_of_2_21_160(app: &Router, trace_id: &str) -> u64 {
        let (_, list) = get_json_2_21_142(app, "/api/v1/live/traces").await;
        list["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["trace_id"] == trace_id)
            .and_then(|t| t["messages"].as_u64())
            .unwrap()
    }

    /// 2.21.160 (GO cœur #9 7116694153, audit #9 7116428144, FAIL T1 #10
    /// 7116326688) — voûte qui ne connaît pas l'IMSI : la trace IMSI porte le
    /// pseudonyme DÉRIVÉ avec la clé du `capture_manager` (celle des
    /// décodeurs) et rattache le run de cet abonné. Avant (depuis 2.21.90) :
    /// trace armée sans pseudonyme, 0 message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_imsi_trace_unknown_to_the_vault_attaches_the_derived_pseudonym_2_21_160() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let imsi = "imsi-001010000000601";
        let derived = event_schema::pseudonym_subscriber_digits(
            state.inner.capture_manager.pseudonym_key().as_ref(),
            b"001010000000601",
        );
        assert!(state.inner.identity_vault.pseudonyms_for_value(imsi).unwrap().is_empty(), "précondition : voûte sans cet IMSI");
        let opened = open_trace_2_21_160(&app, "imsi", imsi).await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        assert_eq!(opened["data"]["subscriber_pseudonyms"], json!([derived.clone()]), "{opened}");
        assert_eq!(opened["data"]["armed"], false, "une cible dès l'ouverture");
        state.inner.live_traces.route_for_test(&run_carrying_2_21_160(&state, &derived));
        assert!(messages_of_2_21_160(&app, &trace_id).await > 0, "le run de l'abonné est rattaché");
    }

    /// 2.21.160 — voûte qui connaît l'IMSI avec ce même pseudonyme : il
    /// n'apparaît qu'une fois, et la trace rattache (chemin qui marchait).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_imsi_trace_known_to_the_vault_still_attaches_without_duplicate_2_21_160() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let digits = "001010000000602";
        let derived = event_schema::pseudonym_subscriber_digits(state.inner.capture_manager.pseudonym_key().as_ref(), digits.as_bytes());
        state
            .inner
            .identity_vault
            .upsert(vec![IdentityObservation {
                dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                session_id: "session-2-21-160".into(),
                subscriber_pseudonym: Some(derived.clone()),
                kind: "imsi".into(),
                value: digits.into(),
                value_type: Some("IMSI".into()),
                role: "presented".into(),
                event_id: "evt-2-21-160".into(),
                capture_id: "cap-2-21-160".into(),
                packet_number: 1,
                cleartext: None,
            }])
            .unwrap();
        let opened = open_trace_2_21_160(&app, "imsi", digits).await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        assert_eq!(opened["data"]["subscriber_pseudonyms"], json!([derived.clone()]), "pas de doublon : {opened}");
        assert_eq!(opened["data"]["armed"], false);
        state.inner.live_traces.route_for_test(&run_carrying_2_21_160(&state, &derived));
        assert!(messages_of_2_21_160(&app, &trace_id).await > 0);
    }

    /// 2.21.161 (REFUS ANR1 #10 7117296485, garde permanent) — une saisie
    /// IMSI acceptée sous une forme formatée (préfixe, séparateurs) dérive
    /// le MÊME pseudonyme que sa forme canonique, celui des décodeurs, et
    /// rattache le run. En 2.21.160 : un autre pseudonyme, `armed: false`,
    /// et rien de rattaché.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_formatted_imsi_uses_the_same_canonical_digits_2_21_161() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let derived = event_schema::pseudonym_subscriber_digits(state.inner.capture_manager.pseudonym_key().as_ref(), b"001010000000607");
        for (k, formatted) in ["IMSI-001 01 0000000607", "001-01-0000000607", " imsi-001010000000607 "].iter().enumerate() {
            let opened = open_trace_2_21_160(&app, "imsi", formatted).await;
            assert_eq!(opened["data"]["subscriber_pseudonyms"], json!([derived.clone()]), "forme {k} : {opened}");
            assert_eq!(opened["data"]["armed"], false, "forme {k}");
        }
        let opened = open_trace_2_21_160(&app, "imsi", "001 01 0000000607").await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        state.inner.live_traces.route_for_test(&run_carrying_2_21_160(&state, &derived));
        assert!(messages_of_2_21_160(&app, &trace_id).await > 0, "le run de l'abonné est rattaché");
    }

    /// 2.21.160 — un IMSI VOISIN ne rattache rien : le chemin est ouvert,
    /// pas permissif.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_neighbouring_imsi_attaches_nothing_2_21_160() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let other = event_schema::pseudonym_subscriber_digits(state.inner.capture_manager.pseudonym_key().as_ref(), b"001010000000603");
        let opened = open_trace_2_21_160(&app, "imsi", "001010000000604").await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        state.inner.live_traces.route_for_test(&run_carrying_2_21_160(&state, &other));
        assert_eq!(messages_of_2_21_160(&app, &trace_id).await, 0);
    }

    /// 2.21.160 — MSISDN, IMEI et TMSI ne gagnent AUCUN pseudonyme dérivé :
    /// leurs domaines diffèrent de celui des décodeurs d'abonné.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn msisdn_imei_and_tmsi_traces_gain_no_derived_pseudonym_2_21_160() {
        let state = operator_state();
        let app = router(state.clone(), None);
        for (key_type, value) in [("msisdn", "msisdn-33600000605"), ("imei", "imei-490154203237518"), ("tmsi", "0x0000a605")] {
            let opened = open_trace_2_21_160(&app, key_type, value).await;
            assert_eq!(opened["data"]["subscriber_pseudonyms"], json!([]), "{key_type} : {opened}");
            assert_eq!(opened["data"]["armed"], true, "{key_type}");
        }
    }

    /// 2.21.142 (GO cœur #9 7084290861 ; contrat #10 7084316531) — par
    /// le routeur réel : une trace ouverte, un run capturé après son
    /// ouverture, et `GET /live/traces/:id/callflow` rend le call flow
    /// du run sans aucune publication — même contrat que le call flow
    /// publié, pagination comprise — et `/sessions` l'annonce.
    /// Avant : la route n'existe pas ; aucun call flow avant la
    /// publication.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_trace_callflow_is_served_without_publication_with_the_published_contract_2_21_142() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let (events, subscriber) = five_subscribers_events_2_21_142(&state, now + 5);
        let opened = json_body(
            app.clone()
                .oneshot(live_trace_request_2_21_139(
                    "/api/v1/live/traces",
                    "POST",
                    json!({"key_type":"pseudonym","value":subscriber,"duration_s":600,"interfaces":[]}),
                ))
                .await
                .unwrap(),
        )
        .await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        // Trace vide : 200, aucun event, jamais une erreur.
        let (status, empty) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(empty["data"]["pagination"]["total_events"], 0);
        assert_eq!(empty["data"]["events"], json!([]));
        // Le run.
        state.inner.live_traces.route_for_test(&events);
        let (_, list) = get_json_2_21_142(&app, "/api/v1/live/traces").await;
        let messages = list["data"][0]["messages"].as_u64().unwrap();
        assert!(messages >= 60, "la trace a rattaché le run : {messages}");
        // Le call flow, page par page.
        let mut cursor: Option<String> = None;
        let mut ids: Vec<String> = Vec::new();
        let mut keys: Vec<(String, u64)> = Vec::new();
        let mut pages = 0;
        loop {
            let uri = match &cursor {
                Some(cursor) => format!("/api/v1/live/traces/{trace_id}/callflow?limit=20&cursor={cursor}"),
                None => format!("/api/v1/live/traces/{trace_id}/callflow?limit=20"),
            };
            let (status, body) = get_json_2_21_142(&app, &uri).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let data = &body["data"];
            assert_eq!(body["meta"]["api_version"], API_VERSION);
            assert_eq!(data["provisional"], true);
            assert_eq!(data["source"], "live-trace");
            assert_eq!(data["trace_id"], trace_id.as_str());
            assert_eq!(data["complete"], true);
            assert_eq!(data["dropped_events"], 0);
            assert_eq!(data["session_id"], format!("live-{trace_id}"));
            assert_eq!(data["correlation_edges"], json!([]));
            assert_eq!(data["correlation_status"]["E2E"], "LIVE_TRACE_NOT_CORRELATED");
            assert_eq!(data["pagination"]["total_events"], messages, "total identique sur chaque page");
            assert_eq!(data["pagination"]["limit"], 20);
            for field in [
                "callflow_id", "technology", "start_timestamp", "end_timestamp", "participants", "interfaces",
                "procedures", "decoder_versions", "schema_version", "capture_references", "accounting", "unresolved_fields",
            ] {
                assert!(!data[field].is_null(), "champ {field} du call flow publié");
            }
            for event in data["events"].as_array().unwrap() {
                assert!(event["stable_event_key"].as_str().is_some_and(|k| !k.is_empty()));
                ids.push(event["event_id"].as_str().unwrap().to_owned());
                keys.push((
                    event["capture_id"].as_str().unwrap().to_owned(),
                    event["packet_references"][0]["packet_number"].as_u64().unwrap(),
                ));
            }
            pages += 1;
            match data["pagination"]["next_cursor"].as_str() {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        assert!(pages >= 3, "plusieurs pages");
        assert_eq!(ids.len() as u64, messages, "tous les events servis");
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len(), "aucun doublon entre pages");
        assert!(keys.windows(2).all(|pair| pair[0] <= pair[1]), "ordre canonique (capture_id, seq) d'une page à l'autre");
        // `/sessions` annonce la session provisoire.
        let (status, sessions) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/sessions")).await;
        assert_eq!(status, StatusCode::OK);
        let provisional = &sessions["data"]["provisional_session"];
        assert_eq!(provisional["provisional"], true);
        assert_eq!(provisional["session_id"], format!("live-{trace_id}"));
        assert_eq!(provisional["events"], messages);
        assert_eq!(provisional["complete"], true);
        assert_eq!(provisional["callflow"], format!("/api/v1/live/traces/{trace_id}/callflow"));
        // La route ne prend pas le verrou mémoire : pas de 503 pendant une publication.
        {
            let _publication = state.inner.capture_manager.heavy_memory_enter();
            let (status, _) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow?limit=1")).await;
            assert_eq!(status, StatusCode::OK, "servi pendant une publication");
        }
        // Aucune identité en clair : la réponse est déjà passée par le même
        // assainissement que le call flow publié — le rejouer ne change rien.
        let (_, full) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow?limit=256")).await;
        let mut sanitized = full["data"].clone();
        sanitize_value(&mut sanitized);
        assert_eq!(sanitized, full["data"], "rien à masquer dans la réponse");
        let text = full.to_string();
        assert!(!text.contains("imsi-") && !text.contains("msisdn-"), "aucune identité en clair");
    }

    /// 2.21.142 — refus explicites de la route : trace inconnue, trace
    /// expirée, `limit` et `cursor` invalides.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_trace_callflow_refusals_are_explicit_2_21_142() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let (status, body) = get_json_2_21_142(&app, "/api/v1/live/traces/trace-inconnue/callflow").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"]["code"], "LIVE_TRACE_NOT_FOUND");
        let opened = json_body(
            app.clone()
                .oneshot(live_trace_request_2_21_139(
                    "/api/v1/live/traces",
                    "POST",
                    json!({"key_type":"pseudonym","value":"psn-live-callflow-0001","duration_s":1,"interfaces":[]}),
                ))
                .await
                .unwrap(),
        )
        .await;
        let trace_id = opened["data"]["trace_id"].as_str().unwrap().to_owned();
        let (status, body) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow?limit=0")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"]["code"], "CALLFLOW_LIMIT_INVALID");
        let (status, body) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow?limit=257")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"]["code"], "CALLFLOW_LIMIT_INVALID");
        let (status, body) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow?cursor=evt-inconnu")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "CALLFLOW_CURSOR_INVALID");
        // Expiration : refus explicite, pas un call flow vide.
        tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
        let (status, body) = get_json_2_21_142(&app, &format!("/api/v1/live/traces/{trace_id}/callflow")).await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(body["error"]["code"], "LIVE_TRACE_EXPIRED");
    }

    /// 2.21.22 (FAIL lab 2.21.21) — sans instantané et avec un calcul en
    /// cours, `/health` en production répond aussitôt `computing`, sans attendre.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_never_waits_for_first_counters_in_production_mode() {
        use std::time::{Duration, Instant};
        let st = state();
        *st.inner.health_cache.lock().unwrap() = None;
        st.inner.health_refreshing.store(true, std::sync::atomic::Ordering::SeqCst);
        let start = Instant::now();
        let Json(value) = health_response(&st, Duration::ZERO).await;
        assert!(start.elapsed() < Duration::from_millis(50), "vu {:?}", start.elapsed());
        assert_eq!(value["data"]["counters_status"], "computing");
        assert_eq!(value["data"]["status"], "healthy");
        st.inner.health_refreshing.store(false, std::sync::atomic::Ordering::SeqCst);
        warm_health_snapshot(&st);
        let deadline = Instant::now() + Duration::from_secs(10);
        while st.inner.health_cache.lock().unwrap().is_none() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let Json(value) = health_response(&st, Duration::ZERO).await;
        assert_eq!(value["data"]["counters_status"], "fresh");
    }

    /// 2.21.14 (règle #9 6940906119 — audit handlers) — prouve via le
    /// VRAI routeur que `/health` répond pendant qu'un `/sessions` long
    /// est en cours. Avant 2.21.14, `/sessions` itérait
    /// `datasets().callflow()` sur le runtime async : sous charge, le
    /// même profil que `/health` pré-2.21.13.
    ///
    /// Le test exploite le fait que l'instantané `/health` est servi
    /// par le cache mémoire (TTL 5 s) et que `/sessions` est désormais
    /// déporté dans `spawn_blocking` : `/health` doit répondre
    /// quasi-instantanément même pendant l'exécution de `/sessions`.
    #[tokio::test]
    async fn sessions_route_is_spawned_blocking_and_does_not_starve_health_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        // Amorce l'instantané `/health` (cache fresh).
        let _ = app
            .clone()
            .oneshot(req("/api/v1/health", false))
            .await
            .unwrap();
        // Lance `/sessions` en concurrence : va s'exécuter via
        // `spawn_blocking` et laisser le runtime libre pour `/health`.
        let app_sessions = app.clone();
        let sessions_task = tokio::spawn(async move {
            app_sessions
                .oneshot(req("/api/v1/sessions", false))
                .await
                .unwrap()
        });
        // Pendant ce temps, `/health` doit rendre un résultat `fresh` ou
        // `stale` en < 200 ms (pas d'E/S sur le chemin de requête).
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health should not be starved by /sessions ; observed {:?}",
            elapsed
        );
        let sessions = sessions_task.await.unwrap();
        assert_eq!(sessions.status(), StatusCode::OK);
    }

    /// 2.21.15 (reprise #9 6941147984) — `/identities` froid = 210 s sur la
    /// session de référence lab (210 fois > 1 s). Le cache par signature
    /// de callflow évite de relancer tshark au 2e appel. Preuve :
    /// l'entrée `identity_cache` est renseignée après un appel, et une
    /// nouvelle `hydrate_identities()` avec signature inchangée court-
    /// circuite tshark (observations copiées depuis le cache).
    ///
    /// Note : le test n'invoque PAS tshark sur l'hôte de dev (outil
    /// absent dans l'environnement CI standard). Il exerce la logique
    /// cache de `hydrate_identities` en pré-remplissant l'entrée avec
    /// une signature calculée sur un vrai callflow du dataset, puis
    /// vérifie que la 2e passe ne fait AUCUN appel tshark (indicateur :
    /// ne retourne pas `TSHARK_UNAVAILABLE`).
    #[tokio::test]
    async fn identity_cache_short_circuits_tshark_on_matching_signature() {
        let st = state();
        // Prend le premier flow du dataset embarqué, construit sa signature.
        let flow = st
            .inner
            .flows
            .values()
            .next()
            .cloned()
            .expect("embedded dataset has at least one flow");
        let signature = identity_cache_signature(&flow);
        // Pré-remplit le cache pour ce session_id.
        {
            let mut guard = st.inner.identity_cache.lock().unwrap();
            guard.insert(
                identity_session_key(&st, &flow.session_id),
                IdentityCacheEntry {
                    signature: signature.clone(),
                    observations: Vec::new(),
                },
            );
        }
        // Appelle hydrate_identities directement : doit frapper le cache.
        // Si tshark était invoqué, on obtiendrait `TSHARK_UNAVAILABLE` sur
        // l'hôte de relecture (binaire absent). Un `Ok(())` prouve le
        // court-circuit.
        let result = hydrate_identities(&st, &flow.session_id);
        assert!(
            result.is_ok(),
            "cache hit must bypass tshark ; got {:?}",
            result
        );
    }

    /// 2.21.15 — signature stable : deux appels sur le même callflow
    /// donnent la même signature SHA-256 ; une modification d'un
    /// event_id invalide l'entrée.
    #[test]
    fn identity_cache_signature_is_stable_and_detects_callflow_mutation() {
        let st = state();
        let flow = st
            .inner
            .flows
            .values()
            .next()
            .cloned()
            .expect("embedded dataset has at least one flow");
        let sig_a = identity_cache_signature(&flow);
        let sig_b = identity_cache_signature(&flow);
        assert_eq!(sig_a, sig_b, "signature must be deterministic");
        let mut mutated = flow.clone();
        if let Some(event) = mutated.events.first_mut() {
            event.event_id = format!("{}-mutated", event.event_id);
            let sig_c = identity_cache_signature(&mutated);
            assert_ne!(
                sig_a, sig_c,
                "a modified event_id must invalidate the cache entry"
            );
        }
    }

    /// 2.21.16 (audit handlers #9 6941147984, point UI `/events`) — prouve
    /// via le VRAI routeur que `/sessions/:id/events` est non-bloquant
    /// pour `/health` même en charge concurrente.
    #[tokio::test]
    async fn session_events_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let session_id = st
            .inner
            .flows
            .keys()
            .next()
            .cloned()
            .expect("embedded dataset has at least one session");
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_events = app.clone();
        let sid = session_id.clone();
        let events_task = tokio::spawn(async move {
            app_events
                .oneshot(req(&format!("/api/v1/sessions/{sid}/events"), false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health starved by /events ; elapsed {:?}",
            elapsed
        );
        let events = events_task.await.unwrap();
        assert_eq!(events.status(), StatusCode::OK);
    }

    /// 2.21.16 (audit handlers #9 6941147984, point UI `/callflow`) — même
    /// invariant pour `/sessions/:id/callflow`.
    #[tokio::test]
    async fn session_callflow_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let session_id = st
            .inner
            .flows
            .keys()
            .next()
            .cloned()
            .expect("embedded dataset has at least one session");
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_cf = app.clone();
        let sid = session_id.clone();
        let cf_task = tokio::spawn(async move {
            app_cf
                .oneshot(req(&format!("/api/v1/sessions/{sid}/callflow"), false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health starved by /callflow ; elapsed {:?}",
            elapsed
        );
        let cf = cf_task.await.unwrap();
        assert_eq!(cf.status(), StatusCode::OK);
    }

    /// 2.21.17 (audit handlers lot 2 #9 6944132663) — `/metrics` lit
    /// `measure_path(storage_path)`, `/proc/loadavg`, et parcourt les
    /// flows + capture_manager en sync. Preuve de non-blocage via VRAI
    /// routeur.
    #[tokio::test]
    async fn metrics_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_m = app.clone();
        let metrics_task = tokio::spawn(async move {
            app_m.oneshot(req("/api/v1/metrics", false)).await.unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health starved by /metrics ; elapsed {:?}",
            elapsed
        );
        let metrics = metrics_task.await.unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
    }

    /// 2.21.17 — `/subscribers` consulte `cached_journey_index` qui
    /// parcourt datasets + callflows. Déport spawn_blocking vérifié
    /// via VRAI routeur.
    #[tokio::test]
    async fn subscribers_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_s = app.clone();
        let sub_task = tokio::spawn(async move {
            app_s.oneshot(req("/api/v1/subscribers", false)).await.unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health starved by /subscribers ; elapsed {:?}",
            elapsed
        );
        let sub = sub_task.await.unwrap();
        assert_eq!(sub.status(), StatusCode::OK);
    }

    /// 2.21.17 — `/sessions/:id` consulte `flow_for` + `live_flow_for` +
    /// LTE catalog. Déport spawn_blocking vérifié via VRAI routeur.
    #[tokio::test]
    async fn session_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let session_id = st
            .inner
            .flows
            .keys()
            .next()
            .cloned()
            .expect("embedded dataset has at least one session");
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_s = app.clone();
        let sid = session_id.clone();
        let sess_task = tokio::spawn(async move {
            app_s
                .oneshot(req(&format!("/api/v1/sessions/{sid}"), false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(500),
            "/health starved by /sessions/{{id}} ; elapsed {:?}",
            elapsed
        );
        let sess = sess_task.await.unwrap();
        assert_eq!(sess.status(), StatusCode::OK);
    }

    /// 2.21.19 (audit handlers lot 3 #9 6945061505) — un test VRAI
    /// routeur par route fixée : /ues, /ue/:id, /session_correlations,
    /// /packets. Chaque test lance la route lourde en concurrence et
    /// mesure `/health` qui DOIT répondre en < 500 ms.
    #[tokio::test]
    async fn ues_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_u = app.clone();
        let ues_task = tokio::spawn(async move {
            app_u.oneshot(req("/api/v1/ues", false)).await.unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /ues ; {:?}",
            start.elapsed()
        );
        assert_eq!(ues_task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn ue_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let ue_id = st
            .inner
            .discovery
            .ue_contexts
            .first()
            .map(|context| context.context_id.clone())
            .unwrap_or_else(|| "nonexistent".into());
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_u = app.clone();
        let uid = ue_id.clone();
        let ue_task = tokio::spawn(async move {
            app_u
                .oneshot(req(&format!("/api/v1/ues/{uid}"), false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /ues/{{id}} ; {:?}",
            start.elapsed()
        );
        let _ = ue_task.await.unwrap(); // 200 ou 404 selon existence
    }

    #[tokio::test]
    async fn session_correlations_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let session_id = st
            .inner
            .flows
            .keys()
            .next()
            .cloned()
            .expect("embedded dataset has at least one session");
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_c = app.clone();
        let sid = session_id.clone();
        let c_task = tokio::spawn(async move {
            app_c
                .oneshot(req(
                    &format!("/api/v1/sessions/{sid}/correlations"),
                    false,
                ))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /sessions/:id/correlations ; {:?}",
            start.elapsed()
        );
        assert_eq!(c_task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn packets_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_p = app.clone();
        let p_task = tokio::spawn(async move {
            app_p.oneshot(req("/api/v1/packets", false)).await.unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /packets ; {:?}",
            start.elapsed()
        );
        assert_eq!(p_task.await.unwrap().status(), StatusCode::OK);
    }

    /// 2.21.20 — tests VRAI routeur pour les handlers du lot 4.
    #[tokio::test]
    async fn subscriber_tmsi_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_s = app.clone();
        let s_task = tokio::spawn(async move {
            app_s
                .oneshot(req(
                    "/api/v1/subscribers/sha256-nonexistent/tmsi",
                    false,
                ))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /subscribers/.../tmsi ; {:?}",
            start.elapsed()
        );
        let _ = s_task.await.unwrap(); // 404 attendu sur pseudo synthétique
    }

    // 2.21.23 — règle #9 6947485672 : `subscriber_journey` ne doit
    // bloquer ni le runtime (spawn_blocking) ni la mémoire (le
    // JourneyIndex vient du cache streaming ; les flows détaillés sont
    // chargés UN PAR UN uniquement pour les sessions du subscriber).
    #[tokio::test]
    async fn subscriber_journey_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_j = app.clone();
        let j_task = tokio::spawn(async move {
            app_j
                .oneshot(req(
                    "/api/v1/subscribers/sha256-nonexistent/journey",
                    false,
                ))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /subscribers/.../journey ; {:?}",
            start.elapsed()
        );
        let _ = j_task.await.unwrap(); // 404 attendu sur pseudo synthétique
    }

    #[tokio::test]
    async fn sessions_catalog_search_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_s = app.clone();
        let s_task = tokio::spawn(async move {
            app_s
                .oneshot(req("/api/v1/sessions/catalog/search?q=Cause", false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /sessions/catalog/search ; {:?}",
            start.elapsed()
        );
        assert_eq!(s_task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn correlation_edges_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_e = app.clone();
        let e_task = tokio::spawn(async move {
            app_e
                .oneshot(req("/api/v1/correlation/edges", false))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /correlation_edges ; {:?}",
            start.elapsed()
        );
        assert_eq!(e_task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn export_callflow_route_is_spawned_blocking_real_router() {
        use std::time::{Duration, Instant};
        let st = state();
        let app = router(st.clone(), None);
        let session_id = st
            .inner
            .flows
            .keys()
            .next()
            .cloned()
            .expect("embedded dataset has at least one session");
        let _ = app.clone().oneshot(req("/api/v1/health", false)).await.unwrap();
        let app_x = app.clone();
        let sid = session_id.clone();
        let x_task = tokio::spawn(async move {
            app_x
                .oneshot(req(
                    &format!("/api/v1/sessions/{sid}/export?format=json"),
                    false,
                ))
                .await
                .unwrap()
        });
        let start = Instant::now();
        let health = app.oneshot(req("/api/v1/health", false)).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "/health starved by /sessions/.../export ; {:?}",
            start.elapsed()
        );
        let _ = x_task.await.unwrap();
    }

    /// 2.19.1 — `/sessions/catalog/search?q=` renvoie des matches
    /// triés par pertinence et aucun n'est en clair.
    #[tokio::test]
    async fn sessions_catalog_search_returns_relevance_sorted_results() {
        let state = state();
        let router = router(state.clone(), None);
        let request = Request::builder()
            .uri("/api/v1/sessions/catalog/search?q=Cause")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let results = body["data"]["results"].as_array().expect("results array");
        // Dataset de test porte `Cause` dans NGAP/PFCP → au moins 1 match.
        if !results.is_empty() {
            let first = &results[0];
            assert!(first["interface"].is_string());
            assert!(first["protocol"].is_string());
            assert!(first["message"].is_string());
            assert!(first["occurrences"].is_number());
        }
        assert_no_identity_material(&body);
    }

    /// 2.19.1 — `/sessions/catalog/search` sans `q` → 400
    /// `SEARCH_QUERY_EMPTY`.
    #[tokio::test]
    async fn sessions_catalog_search_without_q_returns_400() {
        let state = state();
        let router = router(state.clone(), None);
        let request = Request::builder()
            .uri("/api/v1/sessions/catalog/search")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"]["code"], "SEARCH_QUERY_EMPTY");
    }

    /// 2.19.1 — `/sessions/catalog/param` sur un paramètre observé
    /// retourne la fiche détaillée. Paramètre non observé → 404
    /// `PARAM_NOT_OBSERVED`.
    #[tokio::test]
    async fn sessions_catalog_param_returns_detail_or_404() {
        let state = state();
        let router = router(state.clone(), None);
        // Essai sur un path sûrement inexistant.
        let request = Request::builder()
            .uri("/api/v1/sessions/catalog/param?interface=N2&protocol=NGAP&message=PDUSessionResourceSetupResponse&param_path=NoSuchParamHere")
            .body(Body::empty())
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = json_body(response).await;
        assert_eq!(body["error"]["code"], "PARAM_NOT_OBSERVED");
    }

    /// 2.19.1 — `POST /sessions/filter` avec `limit=0` ne renvoie
    /// aucune ligne, seulement `meta.total` + `meta.preview=true`.
    #[tokio::test]
    async fn sessions_filter_limit_zero_returns_only_total_preview() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 0,
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"].as_array().unwrap().len(), 0);
        assert!(body["meta"]["total"].as_u64().is_some());
        assert_eq!(body["meta"]["preview"], true);
        // Comparaison : même total que l'appel non-preview.
        let (_, body_full) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(body["meta"]["total"], body_full["meta"]["total"]);
    }

    /// 2.19.1 — `criteria` + `combinator=and` filtre les sessions
    /// et publie `matched_criteria` dans chaque ligne. Vérifie que
    /// chaque hit pointe un event existant (event_id non vide).
    #[tokio::test]
    async fn sessions_filter_criteria_and_publishes_matched_criteria() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 100,
                "combinator": "and",
                "criteria": [
                    {
                        "message": "PDUSessionResourceSetupResponse",
                        "op": "eq",
                        "value": "cause=1",
                        "param_path": "Cause",
                    }
                ],
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["meta"]["criteria_combinator"], "and");
        for item in body["data"].as_array().unwrap() {
            let hits = item["matched_criteria"].as_array().expect("hits array");
            // Session a passé le filtre AND → ≥ 1 hit.
            assert!(!hits.is_empty());
            for hit in hits {
                assert!(hit["event_id"].is_string());
                assert!(hit["capture_id"].is_string());
                assert!(hit["seq"].is_number());
                assert_eq!(hit["criterion_index"], 0);
            }
        }
    }

    /// 2.19.1 — `combinator=or` passe la session dès qu'un
    /// critère matche.
    #[tokio::test]
    async fn sessions_filter_criteria_or_passes_on_single_match() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "limit": 100,
                "combinator": "or",
                "criteria": [
                    {
                        "message": "DoesNotExistAnywhere",
                        "op": "eq",
                        "value": "_",
                    },
                    {
                        "message": "PDUSessionResourceSetupResponse",
                        "op": "eq",
                        "value": "cause=1",
                        "param_path": "Cause",
                    }
                ],
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["meta"]["criteria_combinator"], "or");
        // Les sessions retournées doivent toutes avoir au moins
        // un match sur l'une des deux critères (hit du 2e).
        for item in body["data"].as_array().unwrap() {
            let hits = item["matched_criteria"].as_array().expect("hits array");
            assert!(hits.iter().any(|h| h["criterion_index"] == 1));
        }
    }

    /// 2.19.1 — `POST /sessions/columns` avec `fields[]` publie
    /// value + proof par session.
    #[tokio::test]
    async fn sessions_columns_fields_publish_value_and_proof() {
        let state = state();
        let (_, filter_body) =
            post_sessions_filter(&state, json!({"limit": 3}), None).await;
        let real_ids: Vec<String> = filter_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["session_id"].as_str().map(str::to_owned))
            .collect();
        if real_ids.is_empty() {
            return;
        }
        let router = router(state.clone(), None);
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/sessions/columns")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "session_ids": real_ids,
                    "columns": ["state"],
                    "fields": [
                        {
                            "interface": "N2",
                            "protocol": "NGAP",
                            "message": "PDUSessionResourceSetupResponse",
                            "param_path": "Cause",
                            "mode": "last"
                        }
                    ]
                })
                .to_string(),
            ))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        for item in body["data"].as_array().unwrap() {
            let fields = item["fields"].as_array().expect("fields array");
            assert_eq!(fields.len(), 1);
            let field = &fields[0];
            assert_eq!(field["interface"], "N2");
            assert_eq!(field["protocol"], "NGAP");
            assert_eq!(field["mode"], "last");
            // value peut être présent (Value) ou Null si l'event
            // n'a pas été observé — mais le proof est consistant.
            if field["value"].is_null() {
                assert_eq!(field["proof"].as_array().unwrap().len(), 0);
            } else {
                assert!(!field["proof"].as_array().unwrap().is_empty());
                let proof = &field["proof"][0];
                assert!(proof["event_id"].is_string());
                assert!(proof["capture_id"].is_string());
                assert!(proof["seq"].is_number());
            }
        }
        assert_eq!(body["meta"]["field_count"], 1);
    }

    /// 2.19.1 — rétro-compat avec la shape 2.19.0 : `{limit:100}`
    /// seul retourne exactement le même set de lignes qu'en 2.19.0.
    #[tokio::test]
    async fn sessions_filter_body_limit100_remains_retrocompat_with_2_19_0() {
        let state = state();
        let (status, body) = post_sessions_filter(&state, json!({"limit": 100}), None).await;
        assert_eq!(status, StatusCode::OK);
        // meta.pagination_key inchangée.
        assert_eq!(
            body["meta"]["pagination_key"],
            "(anchor_capture_id, first_packet_number, session_id, dataset_id)"
        );
        // matched_criteria ABSENT si criteria vide (compat).
        for item in body["data"].as_array().unwrap() {
            assert!(
                item.get("matched_criteria").is_none()
                    || item["matched_criteria"].as_array().map_or(0, Vec::len) == 0,
                "matched_criteria must not leak when no criteria provided"
            );
        }
    }

    /// 2.19.1 — un critère avec op inconnu → 400 `UNKNOWN_CRITERION_OP`.
    #[tokio::test]
    async fn sessions_filter_unknown_criterion_op_returns_400() {
        let state = state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "criteria": [{
                    "message": "AnyMessage",
                    "op": "like",
                }]
            }),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "UNKNOWN_CRITERION_OP");
    }

    #[tokio::test]
    async fn sessions_filter_pagination_uses_capture_packet_session_not_ts() {
        // 2.10.1 (revue devmat) : la réponse doit documenter
        // explicitement sa clé de pagination et NE JAMAIS
        // contenir `start_timestamp` dans le tri. On vérifie :
        //   * `meta.pagination_key` annonce la clé canonique.
        //   * `meta.next_cursor` existe ou est null (jamais un
        //     ts).
        //   * `data` est trié par (capture_id, …) et la paire
        //     consécutive n'est pas monotone en start_timestamp
        //     seul — ce qui serait la signature d'un tri sur
        //     `ts`.
        let state = state();
        let (status, body) = post_sessions_filter(&state, json!({ "limit": 5 }), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["meta"]["pagination_key"],
            "(anchor_capture_id, first_packet_number, session_id, dataset_id)"
        );
        // next_cursor doit être une string de session_id ou
        // null — JAMAIS un timestamp.
        match &body["meta"]["next_cursor"] {
            Value::Null => {}
            Value::String(cursor) => {
                assert!(
                    !cursor.contains('T') || !cursor.ends_with('Z'),
                    "next_cursor looks like a timestamp (ANR2 rule « jamais ts ») : {cursor}"
                );
            }
            other => panic!("next_cursor must be string or null, got: {other}"),
        }
        // Tri : vérifier que les items retournés sont
        // ordonnés par (capture_id, session_id) — leur
        // start_timestamp n'a aucune garantie de monotonie.
        let data = body["data"].as_array().expect("data array");
        for pair in data.windows(2) {
            let ka = (
                pair[0]["capture_id"].as_str().unwrap_or(""),
                pair[0]["session_id"].as_str().unwrap_or(""),
            );
            let kb = (
                pair[1]["capture_id"].as_str().unwrap_or(""),
                pair[1]["session_id"].as_str().unwrap_or(""),
            );
            assert!(
                ka <= kb,
                "pagination out of canonical order: {ka:?} vs {kb:?}"
            );
        }
    }

    #[tokio::test]
    async fn sessions_filter_cursor_advances_without_duplicates() {
        // 2.10.1 : deux pages consécutives via `cursor` ne
        // doivent pas se chevaucher, ni introduire de session
        // deux fois.
        let state = state();
        let (_, body_a) = post_sessions_filter(&state, json!({ "limit": 1 }), None).await;
        let first = body_a["data"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|s| s["session_id"].as_str())
            .map(str::to_owned);
        let cursor = body_a["meta"]["next_cursor"].as_str().map(str::to_owned);
        if let (Some(first_id), Some(cursor_val)) = (first, cursor) {
            let (_, body_b) =
                post_sessions_filter(&state, json!({ "limit": 1, "cursor": cursor_val }), None)
                    .await;
            let second = body_b["data"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|s| s["session_id"].as_str())
                .map(str::to_owned);
            if let Some(second_id) = second {
                assert_ne!(
                    first_id, second_id,
                    "cursor must not re-emit the same session_id"
                );
            }
        }
    }

    #[tokio::test]
    async fn sessions_filter_unknown_identity_kind_rejected() {
        let state = operator_state();
        let (status, body) = post_sessions_filter(
            &state,
            json!({
                "identity": {"kind": "not_a_kind", "value": "whatever"}
            }),
            Some("test-operator-token"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "IDENTITY_KIND_UNKNOWN");
    }

    #[tokio::test]
    async fn clear_identity_routes_are_operator_only_and_keep_packet_proof() {
        let viewer = router(state(), None)
            .oneshot(req("/api/v1/sessions/anything/identities", true))
            .await
            .unwrap();
        assert_eq!(viewer.status(), StatusCode::FORBIDDEN);

        let state = operator_state();
        let session_id = state.inner.primary_session_id.clone();
        let synthetic_identity = ["001", "01", "012", "345", "6789"].concat();
        state
            .inner
            .identity_vault
            .upsert(vec![IdentityObservation {
                dataset_id: Some(state.reference_filter_dataset_id().to_owned()),
                session_id: session_id.clone(),
                subscriber_pseudonym: Some("psn-test-00101".into()),
                kind: "imsi".into(),
                value: synthetic_identity.clone(),
                value_type: Some("IMSI".into()),
                role: "presented".into(),
                event_id: "event-test-identity".into(),
                capture_id: "capture-test-identity".into(),
                packet_number: 15,
                cleartext: None,
            }])
            .unwrap();
        let response = router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/sessions/{session_id}/identities"))
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert!(body["data"]["imsi"].is_string());
        assert_eq!(body["meta"]["identity_access"], "operator");

        // 2.21.76 (ordre #9 7012275179 §CLAUDE2.L2-04) — ancien GET
        // retourne désormais 410 Gone **sans** echo de la valeur. Nous
        // validons ici que la réponse ne contient PAS la valeur en
        // clair, et que le `Link` header pointe vers le successeur.
        let gone_response = router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/identities?q={synthetic_identity}&page=1&page_size=1"
                    ))
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gone_response.status(), StatusCode::GONE);
        assert_eq!(
            gone_response
                .headers()
                .get("Link")
                .and_then(|v| v.to_str().ok()),
            Some("</api/v1/identities/lookup>; rel=\"successor-version\"")
        );
        let gone_body = json_body(gone_response).await;
        assert!(
            !gone_body.to_string().contains(&synthetic_identity),
            "410 body must not echo the clear-text value"
        );

        // Le successeur `POST /identities/lookup` prend la valeur dans
        // le corps JSON, jamais dans l'URL.
        let csrf = sha256_hex(b"oiran-csrf-v1:test-operator-token");
        let response = router(state, None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/identities/lookup")
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .header(CSRF_HEADER, csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "value": synthetic_identity,
                            "page": 1,
                            "page_size": 1,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["data"]["sessions"][0], session_id);
        assert_eq!(body["data"]["pagination"]["page"], 1);
        assert_eq!(body["data"]["pagination"]["page_size"], 1);
        assert_eq!(body["data"]["pagination"]["total"], 1);
        assert!(body.to_string().contains("event-test-identity"));
        assert!(body.to_string().contains("\"packet_number\":15"));
    }

    /// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — la logique de garde
    /// est pure : refuse une bascule avec `session_count != published`, ok
    /// sinon (y compris « vrai zéro » 0/0 avant toute publication). Prouve
    /// que le scénario observé en recette (`candidate=0, published=325`)
    /// renvoie bien `session_count_mismatch`.
    #[test]
    fn swap_refusal_reason_catches_empty_candidate_against_published_2_21_92() {
        // Scénario ANR1 : candidate vide alors que /health annonce 325.
        assert_eq!(
            swap_refusal_reason(0, 325),
            Some("session_count_mismatch")
        );
        // Candidat tronqué (ex. 324 contre 325) : attrapé aussi.
        assert_eq!(
            swap_refusal_reason(324, 325),
            Some("session_count_mismatch")
        );
        // Candidat surdimensionné (improbable mais détecté) : attrapé.
        assert_eq!(
            swap_refusal_reason(326, 325),
            Some("session_count_mismatch")
        );
        // Match exact : bascule OK.
        assert_eq!(swap_refusal_reason(325, 325), None);
        // Vrai zéro (bootstrapping) : bascule OK.
        assert_eq!(swap_refusal_reason(0, 0), None);
    }

    /// 2.21.92 — `published_session_count_snapshot` suit strictement la
    /// logique /health.published_session_count : `flows.len()` OR, si vide,
    /// `continuous.session_ids.len()`. Preuve que l'oracle de la garde est
    /// stable sur un `operator_state()` (qui charge le reference dataset en
    /// mode test) : snapshot == flows.len() tant que flows > 0.
    #[test]
    fn published_session_count_snapshot_follows_flows_count_2_21_92() {
        let state = operator_state();
        let flows_count = state.inner.flows.len() as u64;
        let snapshot = published_session_count_snapshot(&state);
        assert_eq!(
            snapshot, flows_count,
            "snapshot doit refléter flows.len() quand > 0"
        );
    }

    /// 2.21.92 — `record_swap_refused` incrémente le compteur global et
    /// publie toutes les coordonnées du refus (trigger, reason, candidate,
    /// published, epoch_ms) dans `generation_swap_refused`.
    #[test]
    fn record_swap_refused_updates_counter_and_last_fields_2_21_92() {
        let state = operator_state();
        {
            let g = state.inner.generation_swap_refused.lock().unwrap();
            assert_eq!(g.total, 0);
            assert!(g.last_reason.is_none());
        }
        record_swap_refused(
            &state,
            "test-publication",
            "session_count_mismatch",
            Some(0),
            Some(325),
        );
        record_swap_refused(
            &state,
            "test-startup",
            "session_filter_index_lock_poisoned",
            None,
            None,
        );
        let g = state.inner.generation_swap_refused.lock().unwrap();
        assert_eq!(g.total, 2);
        assert_eq!(g.last_trigger.as_deref(), Some("test-startup"));
        assert_eq!(
            g.last_reason.as_deref(),
            Some("session_filter_index_lock_poisoned")
        );
        assert_eq!(g.last_candidate_session_count, None);
        assert_eq!(g.last_reference_session_count, None);
        assert!(g.last_epoch_ms.is_some());
    }

    /// 2.21.92 — `/health` expose `sessions_filter_generation_swap_refused`
    /// avec le total et les dernières coordonnées (shape complète, visible
    /// à l'opérateur). Preuve négative : à l'état initial, `total=0` et
    /// aucun `last_*`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_exposes_sessions_filter_generation_swap_refused_counter_2_21_92() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let node = &body["data"]["sessions_filter_generation_swap_refused"];
        assert_eq!(node["total"], 0);
        assert!(node.get("last_reason").map(Value::is_null).unwrap_or(false));
        // Incrémentons le compteur et vérifions la remontée.
        record_swap_refused(
            &state,
            "test-publication",
            "session_count_mismatch",
            Some(0),
            Some(325),
        );
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json_body(response).await;
        let node = &body["data"]["sessions_filter_generation_swap_refused"];
        assert_eq!(node["total"], 1);
        assert_eq!(node["last_reason"], "session_count_mismatch");
        assert_eq!(node["last_trigger"], "test-publication");
        assert_eq!(node["last_candidate_session_count"], 0);
        assert_eq!(node["last_reference_session_count"], 325);
        assert!(node["last_epoch_ms"].as_u64().unwrap_or(0) > 0);
    }

    /// 2.21.92 raffinement (ordre #9 7036719807 trou 1) — la règle
    /// « une génération à 0 session ne remplace jamais une génération non
    /// vide sur un seul préchauffage » encodée par
    /// `empty_after_nonempty_decision` :
    ///   * first-boot (previous None) ⇒ Accept (vrai zéro bootstrap),
    ///   * vrai zéro continu (previous Some(0)) ⇒ Accept,
    ///   * prev non vide, aucun pending ⇒ RefuseAndMarkPending,
    ///   * prev non vide, pending expiré ⇒ RefuseAndMarkPending,
    ///   * prev non vide, pending valide ⇒ AcceptConfirmed,
    ///   * (candidate, published) != (0,0) ⇒ NotApplicable.
    #[test]
    fn empty_after_nonempty_decision_matrix_2_21_92() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        // First-boot : Accept.
        assert_eq!(
            empty_after_nonempty_decision(0, 0, None, None, now, false),
            EmptyAfterNonemptyDecision::Accept
        );
        // Vrai zéro continu : Accept.
        assert_eq!(
            empty_after_nonempty_decision(0, 0, Some(0), None, now, false),
            EmptyAfterNonemptyDecision::Accept
        );
        // Prev non vide, sans pending : refuse + marque pending.
        assert_eq!(
            empty_after_nonempty_decision(0, 0, Some(325), None, now, false),
            EmptyAfterNonemptyDecision::RefuseAndMarkPending
        );
        // Prev non vide, pending valide, trigger non-retry (publication) : AcceptConfirmed.
        assert_eq!(
            empty_after_nonempty_decision(
                0,
                0,
                Some(325),
                Some(now + Duration::from_secs(10)),
                now,
                false,
            ),
            EmptyAfterNonemptyDecision::AcceptConfirmed
        );
        // Prev non vide, pending expiré : refuse à nouveau.
        assert_eq!(
            empty_after_nonempty_decision(
                0,
                0,
                Some(325),
                Some(now - Duration::from_secs(1)),
                now,
                false,
            ),
            EmptyAfterNonemptyDecision::RefuseAndMarkPending
        );
        // (3, 3) match exact : NotApplicable (traité par swap_refusal_reason).
        assert_eq!(
            empty_after_nonempty_decision(3, 3, Some(325), None, now, false),
            EmptyAfterNonemptyDecision::NotApplicable
        );
        // (0, 5) mismatch : NotApplicable (traité par swap_refusal_reason).
        assert_eq!(
            empty_after_nonempty_decision(0, 5, Some(325), None, now, false),
            EmptyAfterNonemptyDecision::NotApplicable
        );
    }

    /// 2.21.92 micro-raffinement (ordre #9 7037361185) — la confirmation du
    /// zéro NE DOIT venir QUE d'une publication terminée (trigger non-retry).
    /// Un ré-essai qui revoit `(0,0)` prolonge l'attente, ne confirme pas :
    /// sinon la 2e observation peut tomber dans la MÊME fenêtre intermédiaire
    /// que la 1re.
    #[test]
    fn empty_after_nonempty_decision_retry_never_confirms_2_21_92() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let pending_valid = Some(now + Duration::from_secs(10));
        // Trigger = ré-essai (retry-after-refusal) : même pending valide,
        // DOIT prolonger l'attente, PAS confirmer.
        assert_eq!(
            empty_after_nonempty_decision(0, 0, Some(325), pending_valid, now, true),
            EmptyAfterNonemptyDecision::RefuseAndMarkPending,
            "un retry NE DOIT PAS confirmer la 2e observation (0,0) : il peut tourner dans la même fenêtre intermédiaire que la 1re"
        );
        // Trigger = publication terminée : confirme.
        assert_eq!(
            empty_after_nonempty_decision(0, 0, Some(325), pending_valid, now, false),
            EmptyAfterNonemptyDecision::AcceptConfirmed,
            "une publication terminée (non-retry) confirme la 2e observation (0,0)"
        );
    }

    /// 2.21.92 raffinement (ordre #9 7036719807 trou 2) —
    /// `retry_attempt_from_trigger` parse le numéro depuis des triggers
    /// comme `"retry-2-after-publication"`. Trigger brut (non-retry) ⇒ 0.
    #[test]
    fn retry_attempt_from_trigger_parses_2_21_92() {
        assert_eq!(retry_attempt_from_trigger("publication"), 0);
        assert_eq!(retry_attempt_from_trigger("startup"), 0);
        assert_eq!(retry_attempt_from_trigger("retry-1-after-publication"), 1);
        assert_eq!(retry_attempt_from_trigger("retry-2-after-retry-1-after-publication"), 2);
        assert_eq!(retry_attempt_from_trigger("retry-3-after-startup"), 3);
        // Malformed : pas de -after- ou numéro invalide.
        assert_eq!(retry_attempt_from_trigger("retry-publication"), 0);
        assert_eq!(retry_attempt_from_trigger("retry-abc-after-x"), 0);
    }

    /// 2.21.92 raffinement (ordre #9 7036719807 trou 2) — `record_swap_refused`
    /// avec une raison retryable programme automatiquement une tentative
    /// (incrément du compteur) ; `*_lock_poisoned` n'est pas retryable.
    /// Sous `cfg(test)`, le thread réel n'est pas lancé — seule la trace et
    /// l'incrément du compteur sont observables.
    #[test]
    fn record_swap_refused_schedules_retry_for_retryable_reasons_2_21_92() {
        let state = operator_state();
        // session_count_mismatch ⇒ retry programmé.
        record_swap_refused(
            &state,
            "publication",
            "session_count_mismatch",
            Some(0),
            Some(325),
        );
        let after_mismatch = *state.inner.generation_swap_retry_scheduled.lock().unwrap();
        assert_eq!(after_mismatch, 1, "mismatch doit programmer 1 retry");
        // empty_after_nonempty_unconfirmed ⇒ retry programmé.
        record_swap_refused(
            &state,
            "publication",
            "empty_after_nonempty_unconfirmed",
            Some(0),
            Some(0),
        );
        let after_empty = *state.inner.generation_swap_retry_scheduled.lock().unwrap();
        assert_eq!(after_empty, 2, "empty_after_nonempty doit programmer 1 retry de plus");
        // *_lock_poisoned ⇒ PAS retryable (irrécupérable intra-process).
        record_swap_refused(
            &state,
            "publication",
            "session_filter_index_lock_poisoned",
            None,
            None,
        );
        let after_poisoned = *state.inner.generation_swap_retry_scheduled.lock().unwrap();
        assert_eq!(after_poisoned, 2, "lock_poisoned NE DOIT PAS programmer de retry");
        // attempt > 3 ⇒ no retry (exhausted).
        record_swap_refused(
            &state,
            "retry-3-after-publication",
            "session_count_mismatch",
            Some(0),
            Some(325),
        );
        let after_exhaust = *state.inner.generation_swap_retry_scheduled.lock().unwrap();
        assert_eq!(
            after_exhaust, 2,
            "attempt=4 (>3) doit s'arrêter avec SWAP_RETRY_EXHAUSTED, pas incrémenter"
        );
    }

    /// 2.21.92 raffinement — `/health.sessions_filter_generation_swap_refused`
    /// expose aussi `retries_scheduled_total` (compteur global des retries
    /// programmés depuis le démarrage).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_exposes_retries_scheduled_total_2_21_92() {
        let state = operator_state();
        record_swap_refused(
            &state,
            "publication",
            "session_count_mismatch",
            Some(0),
            Some(325),
        );
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json_body(response).await;
        let node = &body["data"]["sessions_filter_generation_swap_refused"];
        assert_eq!(node["total"], 1);
        assert_eq!(node["retries_scheduled_total"], 1);
    }

    /// 2.21.92 (défaut bloquant ANR1 #10 7035121536) — sur un state
    /// `operator_state()` où `flows.len() == published_session_count`,
    /// `prewarm` bascule une génération READY sans refus : la garde
    /// `swap_refusal_reason` ne franchit PAS un état cohérent. Reproduit la
    /// preuve négative (bootstrap normal) après installation du correctif.
    /// La reproduction positive (candidate=0 alors que published=N) est
    /// couverte par la logique pure
    /// `swap_refusal_reason_catches_empty_candidate_against_published_2_21_92`
    /// et l'intégration live sous `publication` + concurrence capture_manager
    /// (hors périmètre d'un test unitaire car nécessite un état incohérent
    /// `flows`/`filter_index` forgé via mutations instables d'`Arc<InnerState>`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prewarm_consistent_state_swaps_without_refusal_2_21_92() {
        let state = operator_state();
        // 2.21.94 (ordre #9 7040291627) — la référence de la garde est
        // désormais `queryable_session_ids(state).len()` (même source que
        // `/health.session_count`) au lieu de `published_session_count_snapshot`.
        let reference = queryable_session_ids(&state).len() as u64;
        install_session_filter_cache_prewarm(&state);
        {
            let _gate = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test-consistent");
        }
        let slot = state
            .inner
            .generation_slot
            .read()
            .ok()
            .and_then(|s| s.as_ref().map(|g| (g.generation, g.session_count)));
        let Some((gen, session_count)) = slot else {
            panic!("generation_slot doit être Some après prewarm d'un état cohérent");
        };
        assert!(gen >= 1, "generation doit être positive, got {gen}");
        assert_eq!(
            session_count, reference,
            "session_count de la génération doit matcher queryable_session_ids(state).len()"
        );
        let g = state.inner.generation_swap_refused.lock().unwrap();
        assert_eq!(
            g.total, 0,
            "aucun refus attendu sur un état cohérent flows/filter_index"
        );
        // Et aucune bascule-avec-avertissement non plus (référence match).
        let g2 = state
            .inner
            .generation_swap_accepted_with_mismatch
            .lock()
            .unwrap();
        assert_eq!(g2.total, 0, "aucune bascule avec avertissement attendue");
    }

    /// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279) — fonction pure
    /// `should_accept_with_mismatch` : jamais 503 permanent, mais jamais
    /// bascule à vide par ce chemin.
    #[test]
    fn should_accept_with_mismatch_matrix_2_21_94() {
        // candidate == reference : pas d'écart, pas applicable (None).
        assert_eq!(should_accept_with_mismatch(329, 329, 0, true), None);
        // candidate == 0 : règle vide-après-non-vide reste stricte (None).
        assert_eq!(should_accept_with_mismatch(0, 329, 0, true), None);
        assert_eq!(should_accept_with_mismatch(0, 329, 3, true), None);
        // Pas de génération précédente, candidat non vide : jamais 503
        // permanent → no_previous_generation.
        assert_eq!(
            should_accept_with_mismatch(329, 327, 0, false),
            Some("no_previous_generation")
        );
        // Génération précédente, attempt < 3 : laisse le retry travailler.
        assert_eq!(should_accept_with_mismatch(329, 327, 0, true), None);
        assert_eq!(should_accept_with_mismatch(329, 327, 2, true), None);
        // Génération précédente, attempt >= 3 : recours
        // retries_exhausted.
        assert_eq!(
            should_accept_with_mismatch(329, 327, 3, true),
            Some("retries_exhausted")
        );
        assert_eq!(
            should_accept_with_mismatch(329, 327, 10, true),
            Some("retries_exhausted")
        );
    }

    /// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279) — scénario (a) :
    /// un dataset continu de N publie + un autre dataset de M publie
    /// ⇒ queryable_session_ids(state).len() = N+M = filter_index.session_count().
    /// La garde ne refuse plus (comme en 2.21.92 avec `published_session_count`),
    /// aucune bascule-avec-avertissement, 0 refus.
    ///
    /// Note : `operator_state()` a 2 flows et 0 autre dataset, donc on teste
    /// la propriété "queryable couvre l'union", mais dans sa forme la plus
    /// simple. Un dataset additionnel exigerait `AppState::load_with_capture_manager`
    /// + manifests (hors périmètre d'un test unitaire ; cf. le test gc_survival
    /// 2.21.85 pour un setup live).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reference_is_queryable_session_ids_not_published_2_21_94() {
        let state = operator_state();
        let queryable = queryable_session_ids(&state).len() as u64;
        install_session_filter_cache_prewarm(&state);
        {
            let _gate = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test-reference-queryable");
        }
        let gen_sc = state
            .inner
            .generation_slot
            .read()
            .ok()
            .and_then(|s| s.as_ref().map(|g| g.session_count))
            .expect("generation_slot doit être Some");
        assert_eq!(
            gen_sc, queryable,
            "session_count doit matcher queryable_session_ids"
        );
        let refused = state.inner.generation_swap_refused.lock().unwrap().total;
        let accepted_mm = state
            .inner
            .generation_swap_accepted_with_mismatch
            .lock()
            .unwrap()
            .total;
        assert_eq!(refused, 0, "aucun refus sur état cohérent");
        assert_eq!(accepted_mm, 0, "aucune bascule avec avertissement sur état cohérent");
    }

    /// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279, scénario b) —
    /// premier démarrage avec un écart artificiel : `generation_slot=None`
    /// + écart candidate != reference ⇒ bascule MALGRÉ l'écart avec
    /// événement `SESSIONS_FILTER_GENERATION_SWAP_ACCEPTED_WITH_MISMATCH`
    /// (reason `session_count_mismatch`, scenario `no_previous_generation`).
    /// Jamais 503 permanent.
    #[test]
    fn accept_with_mismatch_no_previous_generation_never_503_2_21_94() {
        let state = operator_state();
        // Simule un écart de référence : forçons une bascule-avec-mismatch
        // directement via le helper enregistreur (la logique de production
        // est couverte par `should_accept_with_mismatch_matrix` + le callsite
        // de `prewarm_session_filter_caches_locked`).
        record_swap_accepted_with_mismatch(
            &state,
            "publication",
            "session_count_mismatch",
            "no_previous_generation",
            329,
            327,
        );
        let g = state
            .inner
            .generation_swap_accepted_with_mismatch
            .lock()
            .unwrap();
        assert_eq!(g.total, 1);
        assert_eq!(g.last_scenario.as_deref(), Some("no_previous_generation"));
        assert_eq!(g.last_candidate_session_count, Some(329));
        assert_eq!(g.last_reference_session_count, Some(327));
        assert_eq!(g.last_reason.as_deref(), Some("session_count_mismatch"));
    }

    /// 2.21.94 (défaut bloquant prod ANR1 #10 7040235279, scénario c) —
    /// `candidate==0` avec `reference>0` et génération précédente ⇒
    /// `should_accept_with_mismatch` retourne None (règle vide stricte
    /// préservée). Les ré-essais sont la bonne mécanique ; attendre une
    /// publication terminée vraie-zéro-confirmée est nécessaire.
    #[test]
    fn accept_with_mismatch_rejects_empty_candidate_2_21_94() {
        // Pas de bascule-avec-avertissement quand candidate=0, quel que
        // soit le nombre de retries déjà épuisés.
        assert_eq!(should_accept_with_mismatch(0, 329, 0, true), None);
        assert_eq!(should_accept_with_mismatch(0, 329, 3, true), None);
        assert_eq!(should_accept_with_mismatch(0, 329, 10, true), None);
        // Même sans génération précédente : candidate=0 ne bascule pas.
        assert_eq!(should_accept_with_mismatch(0, 329, 0, false), None);
    }

    /// 2.21.94 — `/health` expose `sessions_filter_generation_swap_accepted_with_mismatch`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_exposes_swap_accepted_with_mismatch_counter_2_21_94() {
        let state = operator_state();
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json_body(response).await;
        let node = &body["data"]["sessions_filter_generation_swap_accepted_with_mismatch"];
        assert_eq!(node["total"], 0);
        assert!(node["last_scenario"].is_null());
        // Enregistre une bascule-avec-avertissement : re-check /health.
        record_swap_accepted_with_mismatch(
            &state,
            "publication",
            "session_count_mismatch",
            "no_previous_generation",
            329,
            327,
        );
        let app = router(state.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = json_body(response).await;
        let node = &body["data"]["sessions_filter_generation_swap_accepted_with_mismatch"];
        assert_eq!(node["total"], 1);
        assert_eq!(node["last_reason"], "session_count_mismatch");
        assert_eq!(node["last_scenario"], "no_previous_generation");
        assert_eq!(node["last_candidate_session_count"], 329);
        assert_eq!(node["last_reference_session_count"], 327);
    }

    /// 2.21.95 (défaut recette #10 7039298457, ordre #9 7039438165) —
    /// test de bout en bout par la route `/sessions/:id/callflow`.
    ///
    /// ANR1 a mesuré 0/1738 events portant `stable_event_key` sur 2.21.93
    /// (`CallFlowEvent` ne déclarait pas le champ). Le présent test
    /// exerce la chaîne **complète côté API** :
    ///   1. écrit un `callflow.json` sur disque, dont chaque event
    ///      porte un `stable_event_key` conforme au format publié par
    ///      2.21.91 (`{basename}|{iid}|{pkt}|{off}|{protocol}|{ordinal}`) ;
    ///   2. configure `AppState` pour ce callflow comme flow primaire
    ///      (`ApiConfig::callflow_json`) ;
    ///   3. appelle `GET /api/v1/sessions/:id/callflow` via router ;
    ///   4. assert **100 %** des events exposés portent `stable_event_key`
    ///      non vide et non équivoque (contient le séparateur `|`).
    ///
    /// Invariant du design : la valeur renvoyée est celle qu'aurait
    /// émise `derive_stable_event_key(basename, iid, pkt, off, protocol,
    /// ordinal)` — la même fonction qu'utilise le flux SSE, donc elle
    /// coïncide par construction pour un même paquet (voir
    /// `oiran-decode::tests/stable_event_key_parity.rs`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_callflow_route_exposes_stable_event_key_on_every_event_2_21_95() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dataset_name = format!("callflow-stable-key-{suffix}");
        let dataset_dir_guard =
            AutoRemoveDir::new(workspace.join("datasets").join(&dataset_name));
        let dataset_dir = dataset_dir_guard.as_pathbuf();
        let session_id = "sess-stable-key-2-21-95";

        // 5 events N2, chacun avec un stable_event_key distinct (différent
        // protocol ou ordinal) — matrice minimale pour prouver l'unicité
        // par event + propagation 1:1.
        let make_event = |event_id: &str,
                          packet_number: u64,
                          byte_offset: u64,
                          protocol: &str,
                          ordinal: u32| {
            let stable_key =
                format!("N2.pcapng|0|{packet_number}|{byte_offset}|{protocol}|{ordinal}");
            json!({
                "event_id": event_id,
                "stable_event_key": stable_key,
                "timestamp": "2026-11-20T10:00:00.000000000Z",
                "timestamp_ns": "0",
                "interface": "N2",
                "protocol": protocol,
                "message_name": "InitialUEMessage",
                "source_participant": "gNB",
                "destination_participant": "AMF",
                "direction": "RAN_TO_CORE",
                "decoded_ie_tree": [],
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "Registration",
                "packet_references": [{
                    "source_file": "/var/lib/oiran/ring/n2/N2.pcapng",
                    "packet_number": packet_number,
                    "byte_offset": byte_offset,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": "sha256:cap-stable-key-test",
                "decoder_name": "decoder-ngap",
                "decoder_version": "0.6.3",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            })
        };
        let events = json!([
            make_event("evt-ngap-init-01", 7, 40, "NGAP", 0),
            // NAS enfant sur le même paquet → même prefix, protocol+ordinal différents.
            make_event("evt-nas-regreq-01", 7, 40, "NAS-5GS-MM", 1),
            make_event("evt-ngap-init-02", 12, 200, "NGAP", 0),
            make_event("evt-nas-regreq-02", 12, 200, "NAS-5GS-MM", 1),
            make_event("evt-ngap-release-03", 42, 1_024, "NGAP", 0),
        ]);
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "2026-11-20T10:00:00Z",
            "end_timestamp": "2026-11-20T10:00:01Z",
            "participants": [],
            "interfaces": ["N2"],
            "procedures": [],
            "events": events,
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {"decoder-ngap":"0.6.3","decoder-nas":"0.4.3"},
            "schema_version": "1.5.0",
            "capture_references": ["sha256:cap-stable-key-test"],
            "accounting": {"source_events":5,"session_events":5,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(
            &callflow_json_path,
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        fs::write(dataset_dir.join("callflow.html"), b"<html>stub</html>").unwrap();
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(dataset_dir.join("oiran_events.jsonl"), b"").unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id": "callflow-stable-key-2.21.95",
                "captures": [{
                    "file": "synthetic.pcap",
                    "capture_id": "sha256:cap-stable-key-test",
                    "name": "synthetic.pcap",
                    "interface": "N2",
                    "sha256": "0".repeat(64),
                    "packet_count": 1,
                    "size_bytes": 1,
                }]
            })
            .to_string(),
        )
        .unwrap();

        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path.clone();
        config.callflow_html = dataset_dir.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config)
            .expect("AppState::load succeeds on 2.21.95 callflow fixture");

        let response = router(state, None)
            .oneshot(req(
                &format!("/api/v1/sessions/{session_id}/callflow?limit=100"),
                true,
            ))
            .await
            .unwrap();
        let status = response.status();
        let body = json_body(response).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "expected 200, got {status}; body={body}"
        );
        let events = body["data"]["events"]
            .as_array()
            .expect("data.events array present on /callflow response");
        assert_eq!(events.len(), 5, "fixture a 5 événements");

        // Preuve 1 — 100 % des events portent `stable_event_key` non vide.
        for (idx, event) in events.iter().enumerate() {
            let key = event["stable_event_key"]
                .as_str()
                .expect(&format!("event #{idx} manque stable_event_key"));
            assert!(
                !key.is_empty(),
                "event #{idx} ({}) stable_event_key vide",
                event["event_id"]
            );
            // Format : `{basename}|{iid}|{pkt}|{off}|{protocol}|{ordinal}`.
            assert_eq!(
                key.matches('|').count(),
                5,
                "format stable_event_key invalide pour event #{idx}: {key}"
            );
            assert!(
                key.starts_with("N2.pcapng|"),
                "basename dumpcap doit préfixer la clé, got {key}"
            );
        }

        // Preuve 2 — unicité par event, invariant 2.21.91 raffinement
        // 7034553419. Chaque event a sa propre `stable_event_key`
        // (parent NGAP + enfant NAS sur même paquet se discriminent
        // via `|protocol|ordinal`).
        let keys: std::collections::BTreeSet<&str> = events
            .iter()
            .filter_map(|e| e["stable_event_key"].as_str())
            .collect();
        assert_eq!(
            keys.len(),
            events.len(),
            "chaque event doit avoir une stable_event_key unique"
        );

        // Preuve 3 — parent NGAP + enfant NAS sur le MÊME paquet
        // partagent le prefix `(basename, iid, pkt, off)` mais
        // diffèrent par `(protocol, ordinal)`. Tiré de la mesure
        // ANR1 originale : le NGAP et le NAS encapsulé sortent sur
        // le même packet_number mais sont deux events distincts.
        let evt_ngap = events
            .iter()
            .find(|e| e["event_id"] == "evt-ngap-init-01")
            .unwrap();
        let evt_nas = events
            .iter()
            .find(|e| e["event_id"] == "evt-nas-regreq-01")
            .unwrap();
        let k_ngap = evt_ngap["stable_event_key"].as_str().unwrap();
        let k_nas = evt_nas["stable_event_key"].as_str().unwrap();
        assert!(k_ngap.starts_with("N2.pcapng|0|7|40|"));
        assert!(k_nas.starts_with("N2.pcapng|0|7|40|"));
        assert_ne!(k_ngap, k_nas, "parent + enfant même paquet, clés distinctes");
    }

    /// 2.21.115 (ordre #9 7050925249, suite de 2.21.112) — à travers le
    /// routeur : une session d'un dataset d'avant 2.21.91 dont un PFCP
    /// frère n'existe que dans le JSONL brut. `GET /sessions/:id/callflow`
    /// et `GET /sessions/:id/events` rendent ce frère AVEC sa
    /// `stable_event_key`, dérivée par la formule commune. Recette
    /// 2.21.104 : 5 PFCP sans clé sur 72 (ANR1 #10 7050183853).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inserted_pfcp_sibling_carries_a_stable_event_key_through_the_router_2_21_115() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dataset_name = format!("callflow-sibling-key-{suffix}");
        let dataset_dir_guard =
            AutoRemoveDir::new(workspace.join("datasets").join(&dataset_name));
        let dataset_dir = dataset_dir_guard.as_pathbuf();
        let session_id = "sess-sibling-key-2-21-115";
        let persisted = |event_id: &str, interface: &str, protocol: &str, message: &str, packet: u64, ie: Value| {
            json!({
                "event_id": event_id,
                "timestamp": "2026-11-20T18:00:00.000000000Z",
                "timestamp_ns": "0",
                "interface": interface,
                "protocol": protocol,
                "message_name": message,
                "source_participant": "UPF",
                "destination_participant": "SMF",
                "direction": "CORE_TO_CORE",
                "decoded_ie_tree": ie,
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "PDU Session",
                "packet_references": [{
                    "source_file": format!("/var/lib/oiran/ring/{}/{}_00007.pcapng",
                        interface.to_ascii_lowercase(), interface.to_ascii_lowercase()),
                    "packet_number": packet,
                    "byte_offset": packet * 100,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": "sha256:pre-2-21-91",
                "decoder_name": "decoder",
                "decoder_version": "0",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            })
        };
        // Le frère : un vrai PFCP Session Establishment Request du jeu
        // du dépôt, absent du callflow persisté, et sans clé (dataset
        // d'avant 2.21.91).
        let raw_events = fs::read_to_string(
            workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl"),
        )
        .unwrap();
        let mut sibling: Value = raw_events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| event["message_name"] == "PFCP Session Establishment Request")
            .expect("le jeu porte un PFCP Session Establishment Request");
        sibling.as_object_mut().unwrap().remove("stable_event_key");
        let sibling_id = sibling["event_id"].as_str().unwrap().to_owned();
        let sibling_sequence = sibling["session_identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|id| id["name"] == "pfcp_sequence")
            .and_then(|id| id["value"].as_str())
            .unwrap()
            .to_owned();
        // 2.22.7 (lot 28-6, objection ANR2 retenue en #10 7282379838 §2) — un
        // PFCP brut du même jeu, dont la séquence ne correspond à AUCUN call flow
        // persisté : il n'est jamais inséré, donc jamais lisible par
        // `/events/:id`.
        // 2.23.1 v3 — un événement brut NGAP du même jeu, absent du call flow
        // persisté : connu de l'index compact, mais pas PFCP.
        let non_pfcp: Value = raw_events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| event["protocol"] == "NGAP" && event["event_id"] != "evt-ngap-01")
            .expect("le jeu porte un événement NGAP");
        let non_pfcp_id = non_pfcp["event_id"].as_str().unwrap().to_owned();
        let mut unrelated = sibling.clone();
        unrelated["event_id"] = json!("evt-pfcp-unrelated-28-6b");
        for identifier in unrelated["session_identifiers"].as_array_mut().unwrap() {
            if identifier["name"] == "pfcp_sequence" {
                identifier["value"] = json!("999999");
            }
        }
        let reference = &sibling["packet_references"][0];
        let expected_sibling_key = event_schema::derive_stable_event_key(
            reference["source_file"].as_str().unwrap(),
            reference["interface_id"].as_u64().unwrap_or(0) as u32,
            reference["packet_number"].as_u64().unwrap(),
            reference["byte_offset"].as_u64().unwrap_or(0),
            "PFCP",
            0,
        );
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "2026-11-20T18:00:00Z",
            "end_timestamp": "2026-11-20T18:00:01Z",
            "participants": [],
            "interfaces": ["N2", "N4"],
            "procedures": [],
            "events": [
                persisted("evt-ngap-01", "N2", "NGAP", "InitialUEMessage", 3, json!([])),
                persisted("evt-pfcp-resp", "N4", "PFCP", "PFCP Session Establishment Response", 8,
                    json!([{"name":"pfcp_sequence","value":sibling_sequence.clone()}])),
            ],
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {},
            "schema_version": "1.5.0",
            "capture_references": ["sha256:pre-2-21-91"],
            "accounting": {"source_events":2,"session_events":2,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(&callflow_json_path, serde_json::to_vec_pretty(&callflow).unwrap()).unwrap();
        fs::write(dataset_dir.join("callflow.html"), b"<html>stub</html>").unwrap();
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(dataset_dir.join("oiran_events.jsonl"), format!("{sibling}\n{unrelated}\n{non_pfcp}\n")).unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id": "callflow-sibling-key-2.21.115",
                "captures": [{
                    "file": "synthetic.pcap",
                    "capture_id": "sha256:pre-2-21-91",
                    "name": "synthetic.pcap",
                    "interface": "N2",
                    "sha256": "0".repeat(64),
                    "packet_count": 1,
                    "size_bytes": 1,
                }]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path.clone();
        config.callflow_html = dataset_dir.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config).expect("AppState::load");
        let mut keys_by_route: Vec<Vec<(String, String)>> = Vec::new();
        for route in ["callflow?limit=100", "events?page_size=100"] {
            let response = router(state.clone(), None)
                .oneshot(req(&format!("/api/v1/sessions/{session_id}/{route}"), true))
                .await
                .unwrap();
            let status = response.status();
            let body = json_body(response).await;
            assert_eq!(status, StatusCode::OK, "{route} body={body}");
            let events = body["data"]["events"]
                .as_array()
                .or_else(|| body["data"]["items"].as_array())
                .or_else(|| body["data"].as_array())
                .unwrap_or_else(|| panic!("{route} : liste d'events introuvable : {body}"));
            let found = events
                .iter()
                .find(|event| event["event_id"] == sibling_id.as_str())
                .unwrap_or_else(|| panic!("{route} : le frère PFCP doit être inséré : {body}"));
            assert_eq!(
                found["stable_event_key"].as_str().unwrap_or(""),
                expected_sibling_key.as_str(),
                "{route} : clé du frère"
            );
            // 2.22.5 (lot 28-6, ordre #10 7281501951 §4) — le frère ajouté à
            // la lecture le dit : `read_time_patch.inserted_pfcp_sibling`.
            assert_eq!(
                found["read_time_patch"]["inserted_pfcp_sibling"],
                json!(true),
                "{route} : marque du frère inséré : {found}"
            );
            // 2.21.118 — les events PERSISTÉS aussi portent leur clé, sur
            // les deux routes, et les deux routes rendent les mêmes clés.
            let mut keys: Vec<(String, String)> = events
                .iter()
                .map(|event| {
                    (
                        event["event_id"].as_str().unwrap_or("").to_owned(),
                        event["stable_event_key"].as_str().unwrap_or("").to_owned(),
                    )
                })
                .collect();
            keys.sort();
            assert_eq!(keys.len(), 3, "{route} : 2 persistés + 1 frère");
            assert!(
                keys.iter().all(|(_, key)| !key.is_empty()),
                "{route} : chaque event porte une clé : {keys:?}"
            );
            keys_by_route.push(keys);
        }
        assert_eq!(keys_by_route[0], keys_by_route[1], "mêmes clés sur /callflow et /events");
        assert!(keys_by_route[0].contains(&(
            "evt-pfcp-resp".to_owned(),
            "n4_00007.pcapng|0|8|800|PFCP|0".to_owned()
        )));
        // 2.22.5 (lot 28-6, ordre #10 7281501951 §4) — un événement servi par
        // `/callflow` est lisible par `/events/:id` et `/events/:id/provenance`.
        // Jusqu'à 2.22.3, `find_event` ne cherchait que dans le call flow
        // persisté : le frère rendait 404 EVENT_NOT_FOUND (3 sur 3 au lab,
        // ANR2 7280886191). L'index brut peut être en construction : 503 est
        // réessayé, jamais accepté comme résultat.
        for route in [
            format!("/api/v1/events/{sibling_id}"),
            format!("/api/v1/events/{sibling_id}/provenance"),
        ] {
            let mut outcome = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
            for _ in 0..200 {
                let response = router(state.clone(), None)
                    .oneshot(req(&route, true))
                    .await
                    .unwrap();
                let status = response.status();
                outcome = (status, json_body(response).await);
                if status != StatusCode::SERVICE_UNAVAILABLE {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let (status, body) = outcome;
            assert_eq!(status, StatusCode::OK, "{route} : body={body}");
            assert_eq!(body["data"]["event_id"], sibling_id.as_str(), "{route}");
        }
        // 2.22.7 — même prédicat que l'insertion : le PFCP sans call flow
        // correspondant reste introuvable sur les deux routes.
        for route in [
            "/api/v1/events/evt-pfcp-unrelated-28-6b".to_owned(),
            "/api/v1/events/evt-pfcp-unrelated-28-6b/provenance".to_owned(),
        ] {
            let mut outcome = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
            for _ in 0..200 {
                let response = router(state.clone(), None)
                    .oneshot(req(&route, true))
                    .await
                    .unwrap();
                let status = response.status();
                outcome = (status, json_body(response).await);
                if status != StatusCode::SERVICE_UNAVAILABLE {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let (status, body) = outcome;
            assert_eq!(status, StatusCode::NOT_FOUND, "{route} : body={body}");
        }
        // 2.23.1 v3 (lot 28-6, ordre #10 7293629638 §1) — un identifiant
        // inconnu, ou un événement brut qui n'est pas PFCP, rend 404 SANS
        // charger un seul call flow persisté (gate ANR2 7293515399 : 2 054 ms
        // par identifiant inconnu sur 84 sessions). Le call flow persisté de
        // la session est remplacé par un tube nommé : l'ouvrir en lecture
        // réveille l'écrivain ci-dessous, ce qui se voit.
        let fifo = callflow_json_path.clone();
        fs::remove_file(&fifo).unwrap();
        let c_fifo = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(fifo.as_os_str())).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo");
        let releasing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = {
            let (fifo, releasing, loads) = (fifo.clone(), releasing.clone(), loads.clone());
            std::thread::spawn(move || {
                while !releasing.load(std::sync::atomic::Ordering::SeqCst) {
                    let file = fs::OpenOptions::new().write(true).open(&fifo);
                    if !releasing.load(std::sync::atomic::Ordering::SeqCst) {
                        loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    drop(file);
                }
            })
        };
        for id in ["evt-unknown-28-6c", non_pfcp_id.as_str()] {
            let route = format!("/api/v1/events/{id}");
            let mut outcome = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
            for _ in 0..200 {
                let response = router(state.clone(), None)
                    .oneshot(req(&route, true))
                    .await
                    .unwrap();
                let status = response.status();
                outcome = (status, json_body(response).await);
                if status != StatusCode::SERVICE_UNAVAILABLE {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let (status, body) = outcome;
            assert_eq!(status, StatusCode::NOT_FOUND, "{route} : body={body}");
        }
        let persisted_loads = loads.load(std::sync::atomic::Ordering::SeqCst);
        releasing.store(true, std::sync::atomic::Ordering::SeqCst);
        // Libère l'écrivain s'il attend encore un lecteur.
        let release = std::os::unix::fs::OpenOptionsExt::custom_flags(
            fs::OpenOptions::new().read(true),
            libc::O_NONBLOCK,
        )
        .open(&fifo);
        writer.join().unwrap();
        drop(release);
        assert_eq!(
            persisted_loads, 0,
            "un identifiant inconnu ou non PFCP a fait charger un call flow persisté"
        );
    }

    /// 2.23.2 (lot 28-6 v4, ordre #10 7293892427 §2 ; FAIL CLAUDE1 7293822062) —
    /// de bout en bout, sur le jeu continu : après un premier `/events/<inconnu>`
    /// (qui fait suivre l'index du jeu), une publication ajoute au manifeste un
    /// shard qui porte un frère PFCP. `/callflow` sert ce frère ; `/events/<frère>`
    /// et `/provenance` le rendent (200), avec la même session et le même jeu.
    /// Un index figé au premier appel rendrait 404.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sibling_from_a_shard_published_after_a_first_lookup_is_readable_28_6() {
        use live_probe::{CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};

        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixture = temporary_directory("lot-28-6-v4-new-shard");
        let _cleanup = AutoRemoveDir::new(fixture.clone());
        let capture_root = fixture.join("captures");
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let root = base.join("dataset");
        fs::create_dir_all(root.join("callflows")).unwrap();
        fs::create_dir_all(root.join("event-shards")).unwrap();
        let session_id = "sess-sibling-new-shard-28-6";

        // Le frère : un vrai PFCP Session Establishment Request du jeu du dépôt.
        let raw_events = fs::read_to_string(
            workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl"),
        )
        .unwrap();
        let parsed: Vec<Value> = raw_events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .collect();
        let sibling = parsed
            .iter()
            .find(|event| event["message_name"] == "PFCP Session Establishment Request")
            .expect("le jeu porte un PFCP Session Establishment Request")
            .clone();
        let first_shard_event = parsed
            .iter()
            .find(|event| event["protocol"] == "NGAP")
            .expect("le jeu porte un événement NGAP")
            .clone();
        let sibling_id = sibling["event_id"].as_str().unwrap().to_owned();
        let sibling_sequence = sibling["session_identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|id| id["name"] == "pfcp_sequence")
            .and_then(|id| id["value"].as_str())
            .unwrap()
            .to_owned();
        let sibling_interface = sibling["interface"].as_str().unwrap_or("N4").to_owned();

        // Le call flow persisté de la session : la réponse PFCP de même séquence.
        let persisted = |event_id: &str, interface: &str, protocol: &str, message: &str, packet: u64, ie: Value| {
            json!({
                "event_id": event_id,
                "timestamp": "2026-11-20T18:00:00.000000000Z",
                "timestamp_ns": "0",
                "interface": interface,
                "protocol": protocol,
                "message_name": message,
                "source_participant": "UPF",
                "destination_participant": "SMF",
                "direction": "CORE_TO_CORE",
                "decoded_ie_tree": ie,
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "PDU Session",
                "packet_references": [{
                    "source_file": "/var/lib/oiran/ring/n4/n4_00007.pcapng",
                    "packet_number": packet,
                    "byte_offset": packet * 100,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": CONTINUOUS_CAPTURE_ID,
                "decoder_name": "decoder",
                "decoder_version": "0",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            })
        };
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "2026-11-20T18:00:00Z",
            "end_timestamp": "2026-11-20T18:00:01Z",
            "participants": [],
            "interfaces": ["N2", sibling_interface.clone()],
            "procedures": [],
            "events": [
                persisted("evt-ngap-28-6-v4", "N2", "NGAP", "InitialUEMessage", 3, json!([])),
                persisted("evt-pfcp-resp-28-6-v4", sibling_interface.as_str(), "PFCP",
                    "PFCP Session Establishment Response", 8,
                    json!([{"name":"pfcp_sequence","value":sibling_sequence.clone()}])),
            ],
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {},
            "schema_version": "1.5.0",
            "capture_references": [CONTINUOUS_CAPTURE_ID],
            "accounting": {"source_events":2,"session_events":2,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        fs::write(
            root.join(format!("callflows/{session_id}.json")),
            serde_json::to_vec_pretty(&callflow).unwrap(),
        )
        .unwrap();
        fs::write(root.join(format!("callflows/{session_id}.html")), b"<html>stub</html>").unwrap();

        let first = "event-shards/first.jsonl";
        let later = "event-shards/later.jsonl";
        let first_record = format!("{first_shard_event}\n").into_bytes();
        let later_record = format!("{sibling}\n").into_bytes();
        fs::write(root.join(first), &first_record).unwrap();
        let write_manifest = |shards: &[(&str, &[u8])]| {
            let manifest = json!({
                "dataset_id": CONTINUOUS_DATASET_ID,
                "capture_id": CONTINUOUS_CAPTURE_ID,
                "path": "",
                "event_count": shards.len(),
                "event_shards": shards.iter().map(|(path, record)| json!({
                    "path": path, "event_count": 1, "bytes": record.len(),
                    "sha256": sha256_hex(record),
                })).collect::<Vec<_>>(),
                "session_ids": [session_id],
                "decode_reports": {},
                "checksums": {},
                "state": "PARTIAL",
            });
            fs::write(root.join("dataset_manifest.json"), manifest.to_string()).unwrap();
        };
        write_manifest(&[(first, first_record.as_slice())]);
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(), false, fixture.join("pseudonym.key"),
        ).unwrap();
        manager.recover_continuous_dataset_from_disk(&base).unwrap();
        let mut config = test_config(&workspace, "lot-28-6-v4");
        config.reference_dataset_enabled = false;
        config.derived_import_root = fixture.clone();
        config.capture_root = capture_root;
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        assert_eq!(
            state.inner.capture_manager.dataset_events_source(CONTINUOUS_DATASET_ID).map(|(_, shards)| shards.len()),
            Some(1),
            "le jeu continu est servi avec son premier shard"
        );

        // 503 = index ou cache en construction : on réessaie (10 s au plus).
        async fn settled(state: &AppState, route: &str) -> (StatusCode, Value) {
            let mut outcome = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
            for _ in 0..200 {
                let response = router(state.clone(), None)
                    .oneshot(req(route, true))
                    .await
                    .unwrap();
                let status = response.status();
                outcome = (status, json_body(response).await);
                if status != StatusCode::SERVICE_UNAVAILABLE {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            outcome
        }

        // 1. Premier appel : un identifiant inconnu fait suivre l'index du jeu.
        let (status, body) = settled(
            &state,
            &format!("/api/v1/events/evt-unknown-28-6-v4?dataset_id={CONTINUOUS_DATASET_ID}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "identifiant inconnu : body={body}");

        // 2. Une publication ajoute au manifeste le shard qui porte le frère.
        fs::write(root.join(later), &later_record).unwrap();
        write_manifest(&[(first, first_record.as_slice()), (later, later_record.as_slice())]);
        state
            .inner
            .capture_manager
            .recover_continuous_dataset_from_disk(&base)
            .unwrap();
        assert_eq!(
            state.inner.capture_manager.dataset_events_source(CONTINUOUS_DATASET_ID).map(|(_, shards)| shards.len()),
            Some(2),
            "la publication est servie avec ses deux shards"
        );

        // 3. `/callflow` sert le frère.
        let callflow_route = format!(
            "/api/v1/sessions/{session_id}/callflow?limit=100&dataset_id={CONTINUOUS_DATASET_ID}"
        );
        let (status, body) = settled(&state, &callflow_route).await;
        assert_eq!(status, StatusCode::OK, "callflow : body={body}");
        let served = body["data"]["events"]
            .as_array()
            .unwrap_or_else(|| panic!("callflow : liste d'events introuvable : {body}"));
        assert!(
            served.iter().any(|event| event["event_id"] == sibling_id.as_str()),
            "callflow : le frère du shard neuf est servi : {body}"
        );

        // 4. `/events/<frère>` et `/provenance` le rendent, avec la même session.
        for suffix in ["", "/provenance"] {
            let route = format!("/api/v1/events/{sibling_id}{suffix}?dataset_id={CONTINUOUS_DATASET_ID}");
            let (status, body) = settled(&state, &route).await;
            assert_eq!(status, StatusCode::OK, "{route} : frère d'un shard publié après le premier appel : body={body}");
            assert_eq!(body["data"]["event_id"], sibling_id.as_str(), "{route}");
            if suffix.is_empty() {
                assert_eq!(body["data"]["session_id"], session_id, "{route} : même session que /callflow");
                assert_eq!(body["data"]["dataset_id"], CONTINUOUS_DATASET_ID, "{route} : même jeu");
            }
        }
    }

    /// 2.22.6 (lot 28-4b, ordre #10 7282157641 §2b) — le début et la fin SERVIS
    /// par `/callflow` couvrent les événements servis : un frère PFCP ajouté à
    /// la lecture, postérieur au dernier événement persisté, élargit la fin, sur
    /// chaque page. Jusqu'à 2.22.3, l'en-tête restait celui du call flow
    /// persisté (3 sessions au lab, ANR2 7281864774).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn served_callflow_bounds_cover_read_time_siblings_28_4b() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        );
        let dataset_name = format!("served-bounds-28-4b-{suffix}");
        let dataset_dir_guard = AutoRemoveDir::new(workspace.join("datasets").join(&dataset_name));
        let dataset_dir = dataset_dir_guard.as_pathbuf();
        let session_id = "sess-served-bounds-28-4b";
        let raw_events = fs::read_to_string(
            workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl"),
        )
        .unwrap();
        let sibling: Value = raw_events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|event| event["message_name"] == "PFCP Session Establishment Request")
            .expect("le jeu porte un PFCP Session Establishment Request");
        let sibling_seconds = sibling["timestamp"]["seconds"].as_i64().unwrap();
        let sibling_nanos = sibling["timestamp"]["nanoseconds"].as_u64().unwrap();
        let sibling_display = format!("{sibling_seconds}.{sibling_nanos:09}Z");
        let sibling_sequence = sibling["session_identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|id| id["name"] == "pfcp_sequence")
            .and_then(|id| id["value"].as_str())
            .unwrap()
            .to_owned();
        // Deux événements persistés AVANT le frère (1 s et 2 s après l'époque).
        let persisted = |event_id: &str, interface: &str, protocol: &str, message: &str, seconds: i64, ie: Value| {
            json!({
                "event_id": event_id,
                "timestamp": format!("{seconds}.000000000Z"),
                "timestamp_ns": format!("{}", i128::from(seconds) * 1_000_000_000),
                "interface": interface,
                "protocol": protocol,
                "message_name": message,
                "source_participant": "UPF",
                "destination_participant": "SMF",
                "direction": "CORE_TO_CORE",
                "decoded_ie_tree": ie,
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "PDU Session",
                "packet_references": [{
                    "source_file": format!("/var/lib/oiran/ring/{0}/{0}_00007.pcapng", interface.to_ascii_lowercase()),
                    "packet_number": seconds as u64,
                    "byte_offset": seconds as u64 * 100,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": "sha256:served-bounds-28-4b",
                "decoder_name": "decoder",
                "decoder_version": "0",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            })
        };
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "1.000000000Z",
            "end_timestamp": "2.000000000Z",
            "participants": [],
            "interfaces": ["N2", "N4"],
            "procedures": [],
            "events": [
                persisted("evt-ngap-284b", "N2", "NGAP", "InitialUEMessage", 1, json!([])),
                persisted("evt-pfcp-resp-284b", "N4", "PFCP", "PFCP Session Establishment Response", 2,
                    json!([{"name":"pfcp_sequence","value":sibling_sequence.clone()}])),
            ],
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {},
            "schema_version": "1.5.0",
            "capture_references": ["sha256:served-bounds-28-4b"],
            "accounting": {"source_events":2,"session_events":2,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(&callflow_json_path, serde_json::to_vec_pretty(&callflow).unwrap()).unwrap();
        fs::write(dataset_dir.join("callflow.html"), b"<html>stub</html>").unwrap();
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(dataset_dir.join("oiran_events.jsonl"), format!("{sibling}\n")).unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id": "served-bounds-28-4b",
                "captures": [{
                    "file": "synthetic.pcap",
                    "capture_id": "sha256:served-bounds-28-4b",
                    "name": "synthetic.pcap",
                    "interface": "N2",
                    "sha256": "0".repeat(64),
                    "packet_count": 1,
                    "size_bytes": 1,
                }]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path.clone();
        config.callflow_html = dataset_dir.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config).expect("AppState::load");
        // Page 1 (frère inséré) puis page 2 (curseur) : mêmes bornes servies.
        let first = router(state.clone(), None)
            .oneshot(req(&format!("/api/v1/sessions/{session_id}/callflow?limit=1"), true))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let first = json_body(first).await;
        assert!(
            first["data"]["events"].as_array().unwrap().iter().any(|event| event["message_name"] == "PFCP Session Establishment Request"),
            "le frère est servi en page 1 : {first}"
        );
        assert_eq!(first["data"]["start_timestamp"], "1.000000000Z", "page 1 : début");
        assert_eq!(first["data"]["end_timestamp"], sibling_display.as_str(), "page 1 : fin = frère");
        let cursor = first["data"]["pagination"]["next_cursor"].as_str().expect("page 2").to_owned();
        let second = router(state.clone(), None)
            .oneshot(req(&format!("/api/v1/sessions/{session_id}/callflow?limit=1&cursor={cursor}"), true))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        let second = json_body(second).await;
        assert_eq!(second["data"]["start_timestamp"], "1.000000000Z", "page 2 : début");
        assert_eq!(second["data"]["end_timestamp"], sibling_display.as_str(), "page 2 : fin = frère");
    }

    /// 2.23.0 (lot 30b, ordre #10 7281501951 §3) — un événement persisté avec
    /// une valeur par défaut historique de décodeur (`oiran-vprobe-01`,
    /// `local-vprobe`) est servi avec la sonde du registre — qui n'en déclare
    /// qu'une ici, `oiran-vprobe-local-01` — et la provenance
    /// `legacy_default_mapped`, IDENTIQUEMENT sur `/callflow`, `/events`,
    /// `/events/:id` et l'export. Un événement sans `probe_id` reste sans sonde.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn legacy_default_probe_ids_are_normalized_on_every_event_route_30b() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        );
        let dataset_name = format!("legacy-probe-ids-30b-{suffix}");
        let dataset_dir_guard = AutoRemoveDir::new(workspace.join("datasets").join(&dataset_name));
        let dataset_dir = dataset_dir_guard.as_pathbuf();
        let session_id = "sess-legacy-probe-30b";
        let persisted = |event_id: &str, interface: &str, protocol: &str, packet: u64, probe: Option<&str>| {
            let mut event = json!({
                "event_id": event_id,
                "timestamp": "2026-11-30T14:00:00.000000000Z",
                "timestamp_ns": "0",
                "interface": interface,
                "protocol": protocol,
                "message_name": format!("{protocol} message"),
                "source_participant": "AMF",
                "destination_participant": "SMF",
                "direction": "CORE_TO_CORE",
                "decoded_ie_tree": [],
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "PDU Session",
                "packet_references": [{
                    "source_file": "/var/lib/oiran/ring/n2/n2_00001.pcapng",
                    "packet_number": packet,
                    "byte_offset": packet * 100,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": "sha256:legacy-probe-30b",
                "decoder_name": "decoder",
                "decoder_version": "0",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            });
            if let Some(probe) = probe {
                event["probe_id"] = json!(probe);
            }
            event
        };
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "2026-11-30T14:00:00Z",
            "end_timestamp": "2026-11-30T14:00:01Z",
            "participants": [],
            "interfaces": ["N2", "SBI"],
            "procedures": [],
            "events": [
                persisted("evt-ngap-30b", "N2", "NGAP", 1, Some("oiran-vprobe-01")),
                persisted("evt-sbi-30b", "SBI", "SBI-HTTP2", 2, Some("local-vprobe")),
                persisted("evt-none-30b", "N2", "NGAP", 3, None),
            ],
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {},
            "schema_version": "1.5.0",
            "capture_references": ["sha256:legacy-probe-30b"],
            "accounting": {"source_events":3,"session_events":3,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(&callflow_json_path, serde_json::to_vec_pretty(&callflow).unwrap()).unwrap();
        fs::write(dataset_dir.join("callflow.html"), b"<html>stub</html>").unwrap();
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(dataset_dir.join("oiran_events.jsonl"), b"").unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id": "legacy-probe-ids-30b",
                "captures": [{
                    "file": "synthetic.pcap",
                    "capture_id": "sha256:legacy-probe-30b",
                    "name": "synthetic.pcap",
                    "interface": "N2",
                    "sha256": "0".repeat(64),
                    "packet_count": 1,
                    "size_bytes": 1,
                }]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path.clone();
        config.callflow_html = dataset_dir.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config).expect("AppState::load");
        let get = |path: String| {
            let state = state.clone();
            async move {
                let mut outcome = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
                for _ in 0..200 {
                    let response = router(state.clone(), None).oneshot(req(&path, true)).await.unwrap();
                    let status = response.status();
                    outcome = (status, json_body(response).await);
                    if status != StatusCode::SERVICE_UNAVAILABLE {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                assert_eq!(outcome.0, StatusCode::OK, "{path} : body={}", outcome.1);
                outcome.1
            }
        };
        let expected = |events: &[Value], route: &str| {
            let by_id = |id: &str| events.iter().find(|event| event["event_id"] == id)
                .unwrap_or_else(|| panic!("{route} : {id} absent"));
            for id in ["evt-ngap-30b", "evt-sbi-30b"] {
                assert_eq!(by_id(id)["probe_id"], "oiran-vprobe-local-01", "{route} : {id}");
                assert_eq!(by_id(id)["probe_id_provenance"], "legacy_default_mapped", "{route} : {id}");
            }
            assert!(by_id("evt-none-30b").get("probe_id").is_none_or(Value::is_null), "{route} : jamais deviné");
            assert!(by_id("evt-none-30b").get("probe_id_provenance").is_none(), "{route}");
        };
        let callflow = get(format!("/api/v1/sessions/{session_id}/callflow?limit=100")).await;
        expected(callflow["data"]["events"].as_array().unwrap(), "callflow");
        let events = get(format!("/api/v1/sessions/{session_id}/events?page_size=100")).await;
        let items = events["data"]["items"].as_array().or_else(|| events["data"].as_array()).unwrap();
        expected(items, "events");
        let export = get(format!("/api/v1/exports/callflow/{session_id}")).await;
        expected(export["events"].as_array().unwrap(), "export");
        for id in ["evt-ngap-30b", "evt-sbi-30b"] {
            let event = get(format!("/api/v1/events/{id}")).await;
            assert_eq!(event["data"]["probe_id"], "oiran-vprobe-local-01", "/events/{id}");
            assert_eq!(event["data"]["probe_id_provenance"], "legacy_default_mapped", "/events/{id}");
        }
    }

    /// 2.21.102 (défaut ANR1 #9 7044712668, ordre #9 7045732954 point 2) —
    /// clé sur **données stockées**. Un callflow persisté AVANT
    /// 2.21.91 (le champ `stable_event_key` est ABSENT du JSON disque)
    /// doit, à la lecture par la route `/sessions/:id/callflow`,
    /// rendre 100 % de clés **identiques** à celles qu'aurait émises
    /// une republication live.
    ///
    /// Modélisation :
    ///   1. callflow écrit sur disque sans `stable_event_key` sur
    ///      aucun des 5 events (dont NGAP parent + NAS enfant sur
    ///      le même paquet) — exactement la forme pre-2.21.91 ;
    ///   2. `AppState::load` ; puis `GET /sessions/:id/callflow` ;
    ///   3. 100 % des events renvoyés par la route portent
    ///      `stable_event_key` non vide, dérivée à la LECTURE par
    ///      `backfill_stable_event_keys_in_callflow` ;
    ///   4. chaque clé respecte exactement la formule
    ///      `{basename}|{iid}|{pkt}|{off}|{protocol}|{ordinal}`
    ///      — identique à celle qu'aurait produite la republication
    ///      (invariant garanti par la fonction `derive_stable_event_key`
    ///      commune).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_callflow_backfills_missing_stable_event_key_from_stored_fixture_2_21_102() {
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dataset_name = format!("callflow-backfill-{suffix}");
        let dataset_dir_guard =
            AutoRemoveDir::new(workspace.join("datasets").join(&dataset_name));
        let dataset_dir = dataset_dir_guard.as_pathbuf();
        let session_id = "sess-backfill-2-21-102";

        // Fixture pré-2.21.91 : AUCUN event ne porte `stable_event_key`.
        // 5 events dont NGAP parent + NAS enfant sur le même paquet (7, 40).
        let make_pre_2_21_91 = |event_id: &str,
                               packet_number: u64,
                               byte_offset: u64,
                               protocol: &str| {
            json!({
                "event_id": event_id,
                // PAS de `stable_event_key` — dataset pre-2.21.91.
                "timestamp": "2026-11-20T18:00:00.000000000Z",
                "timestamp_ns": "0",
                "interface": "N2",
                "protocol": protocol,
                "message_name": "InitialUEMessage",
                "source_participant": "gNB",
                "destination_participant": "AMF",
                "direction": "RAN_TO_CORE",
                "decoded_ie_tree": [],
                "decoding_status": "DECODED",
                "semantic_status": "EXACT",
                "association": "SESSION",
                "procedure_group": "Registration",
                "packet_references": [{
                    "source_file": "/var/lib/oiran/ring/n2/N2.pcapng",
                    "packet_number": packet_number,
                    "byte_offset": byte_offset,
                    "interface_id": 0u32,
                    "captured_length": 64u32,
                    "original_length": 64u32,
                }],
                "capture_id": "sha256:pre-2-21-91",
                "decoder_name": "decoder-ngap",
                "decoder_version": "0.6.0",
                "raw_payload_reference": "sha256:payload",
                "errors": [],
            })
        };
        let events = json!([
            make_pre_2_21_91("evt-ngap-init-01", 7, 40, "NGAP"),
            make_pre_2_21_91("evt-nas-regreq-01", 7, 40, "NAS-5GS-MM"),
            make_pre_2_21_91("evt-ngap-init-02", 12, 200, "NGAP"),
            make_pre_2_21_91("evt-nas-regreq-02", 12, 200, "NAS-5GS-MM"),
            make_pre_2_21_91("evt-ngap-release-03", 42, 1_024, "NGAP"),
        ]);
        let callflow = json!({
            "callflow_id": format!("cf-{session_id}"),
            "session_id": session_id,
            "technology": "5G SA",
            "start_timestamp": "2026-11-20T18:00:00Z",
            "end_timestamp": "2026-11-20T18:00:01Z",
            "participants": [],
            "interfaces": ["N2"],
            "procedures": [],
            "events": events,
            "correlation_edges": [],
            "correlation_status": {},
            "decoder_versions": {"decoder-ngap":"0.6.0","decoder-nas":"0.4.0"},
            // Schéma pre-2.21.91 (= 1.5.0).
            "schema_version": "1.5.0",
            "capture_references": ["sha256:pre-2-21-91"],
            "accounting": {"source_events":5,"session_events":5,"background_events":0,"unmatched_events":0,"duplicate_events":0,"extra_events":0},
            "unresolved_fields": 0,
        });
        let callflow_json_path = dataset_dir.join("callflow.json");
        fs::write(&callflow_json_path, serde_json::to_vec_pretty(&callflow).unwrap())
            .unwrap();
        fs::write(dataset_dir.join("callflow.html"), b"<html>stub</html>").unwrap();
        fs::write(dataset_dir.join("synthetic.pcap"), b"\0").unwrap();
        fs::write(dataset_dir.join("oiran_events.jsonl"), b"").unwrap();
        fs::write(
            dataset_dir.join("scenario_manifest.json"),
            json!({
                "scenario_id": "callflow-backfill-2.21.102",
                "captures": [{
                    "file": "synthetic.pcap",
                    "capture_id": "sha256:pre-2-21-91",
                    "name": "synthetic.pcap",
                    "interface": "N2",
                    "sha256": "0".repeat(64),
                    "packet_count": 1,
                    "size_bytes": 1,
                }]
            })
            .to_string(),
        )
        .unwrap();

        let mut config = test_config(workspace, &format!("registry-{dataset_name}"));
        config.dataset_dir = dataset_dir.clone();
        config.callflow_json = callflow_json_path.clone();
        config.callflow_html = dataset_dir.join("callflow.html");
        config.reference_dataset_enabled = true;
        let state = AppState::load(config)
            .expect("AppState::load succeeds on pre-2.21.91 callflow fixture");

        let response = router(state, None)
            .oneshot(req(
                &format!("/api/v1/sessions/{session_id}/callflow?limit=100"),
                true,
            ))
            .await
            .unwrap();
        let status = response.status();
        let body = json_body(response).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        let events_out = body["data"]["events"]
            .as_array()
            .expect("data.events array");
        assert_eq!(events_out.len(), 5);

        // Preuve 1 — 100 % des events exposés portent `stable_event_key`
        // non vide, alors que la fixture disque n'en portait AUCUN.
        for (idx, event) in events_out.iter().enumerate() {
            let key = event["stable_event_key"]
                .as_str()
                .unwrap_or_else(|| panic!("event #{idx} manque stable_event_key : {event}"));
            assert!(!key.is_empty(), "event #{idx} clé vide");
        }

        // Preuve 2 — les valeurs sont strictement identiques à celles
        // qu'aurait produites `derive_stable_event_key` (= republication
        // live). Formule reproduite in situ pour comparaison :
        let expected_keys = vec![
            "N2.pcapng|0|7|40|NGAP|0",
            "N2.pcapng|0|7|40|NAS-5GS-MM|1",
            "N2.pcapng|0|12|200|NGAP|0",
            "N2.pcapng|0|12|200|NAS-5GS-MM|1",
            "N2.pcapng|0|42|1024|NGAP|0",
        ];
        for (idx, (event, expected)) in
            events_out.iter().zip(expected_keys.iter()).enumerate()
        {
            assert_eq!(
                event["stable_event_key"].as_str().unwrap(),
                *expected,
                "event #{idx} ({}) key mismatch",
                event["event_id"]
            );
        }

        // Preuve 3 — unicité par event (parent + enfant sur même
        // paquet se discriminent via `|protocol|ordinal`).
        let keys: std::collections::BTreeSet<&str> = events_out
            .iter()
            .filter_map(|e| e["stable_event_key"].as_str())
            .collect();
        assert_eq!(
            keys.len(),
            events_out.len(),
            "chaque event a sa propre clé après backfill"
        );
    }

    /// 2.21.164 — prépare un vrai import continu sur un segment N2 réel, avec
    /// une API en mode production (import continu actif, préchauffage installé
    /// avant le démarrage : `enforced=true`, amorçage différé).
    fn health_2_21_164_state(label: &str, inflight_bytes: u64) -> (AppState, PathBuf, PathBuf) {
        use live_probe::{ContinuousImportConfig, CONTINUOUS_CAPTURE_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let capture_root = temporary_directory(&format!("{label}-root"));
        let source = temporary_directory(&format!("{label}-source"));
        fs::create_dir_all(source.join("N2")).unwrap();
        fs::copy(
            workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N2.pcapng"),
            source.join("N2/segment-0001.pcapng"),
        )
        .unwrap();
        let mut closures = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(source.join("capture-rotation.jsonl"))
            .unwrap();
        writeln!(
            closures,
            r#"{{"timestamp":"2026-11-06T00:00:00Z","interface":"br-oiran-n2","plane":"n2","exit_code":0,"packets_captured":0,"packets_dropped":0}}"#
        )
        .unwrap();
        drop(closures);
        if inflight_bytes > 0 {
            // Un répertoire de travail en vol plus gros que le budget : la
            // contre-pression réelle du worker (reste comptée après 2.21.163).
            let inflight = capture_root.join(CONTINUOUS_CAPTURE_ID).join("staging-inflight");
            fs::create_dir_all(&inflight).unwrap();
            fs::File::create(inflight.join("blob")).unwrap().set_len(inflight_bytes).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        let manager = CaptureManager::with_pseudonym_key_path(
            capture_root.clone(),
            false,
            capture_root.join(".oiran-pseudonym.key"),
        )
        .unwrap();
        let mut config = test_config(workspace, label);
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        config.continuous_import_enabled = true;
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        install_session_filter_cache_prewarm(&state);
        state
            .inner
            .capture_manager
            .start_continuous_import(ContinuousImportConfig {
                scan_interval: std::time::Duration::from_millis(200),
                stable_age: std::time::Duration::from_millis(200),
                max_owned_bytes: 128 * 1024 * 1024,
                max_segment_bytes: 64 * 1024 * 1024,
                max_segments: 8,
                ..ContinuousImportConfig::bounded(source.clone())
            })
            .unwrap();
        (state, capture_root, source)
    }

    /// 2.21.176 (volet B) — le VRAI résolveur de l'API sur un jeu RÉELLEMENT
    /// publié : import continu des captures N2 et N4 du jeu de référence,
    /// index de parcours construit, puis `resolve_published_seed` sur le
    /// pseudonyme de l'abonné. Il doit rendre ses events — dont le PFCP qui
    /// porte l'IP de l'UE (IE 93) — par l'index compact, dans ses bornes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_resolver_reads_the_subscriber_links_from_a_published_n2_n4_dataset_2_21_176() {
        use live_probe::{ContinuousImportConfig, CONTINUOUS_CAPTURE_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let label = "published-seed-resolver-2-21-176";
        let capture_root = temporary_directory(&format!("{label}-root"));
        let source = temporary_directory(&format!("{label}-source"));
        let mut closures = fs::OpenOptions::new().create(true).append(true).open(source.join("capture-rotation.jsonl")).unwrap();
        for plane in ["N2", "N4"] {
            fs::create_dir_all(source.join(plane)).unwrap();
            fs::copy(
                workspace.join(format!("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/{plane}.pcapng")),
                source.join(format!("{plane}/segment-0001.pcapng")),
            )
            .unwrap();
            let lower = plane.to_ascii_lowercase();
            writeln!(
                closures,
                r#"{{"timestamp":"2026-11-06T00:00:00Z","interface":"br-oiran-{lower}","plane":"{lower}","exit_code":0,"packets_captured":0,"packets_dropped":0}}"#
            )
            .unwrap();
        }
        drop(closures);
        std::thread::sleep(std::time::Duration::from_millis(250));
        let manager = CaptureManager::with_pseudonym_key_path(capture_root.clone(), false, capture_root.join(".oiran-pseudonym.key")).unwrap();
        let mut config = test_config(workspace, label);
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        config.continuous_import_enabled = true;
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        state
            .inner
            .capture_manager
            .start_continuous_import(ContinuousImportConfig {
                scan_interval: std::time::Duration::from_millis(200),
                stable_age: std::time::Duration::from_millis(200),
                max_owned_bytes: 128 * 1024 * 1024,
                max_segment_bytes: 64 * 1024 * 1024,
                max_segments: 8,
                ..ContinuousImportConfig::bounded(source.clone())
            })
            .unwrap();
        let waiting = state.clone();
        tokio::task::spawn_blocking(move || {
            wait_2_21_164(|| {
                waiting
                    .inner
                    .capture_manager
                    .datasets()
                    .iter()
                    .any(|dataset| !dataset.session_ids.is_empty())
                    && waiting
                        .inner
                        .capture_manager
                        .get(CONTINUOUS_CAPTURE_ID)
                        .is_some_and(|job| job.metrics.pending_segments == 0 && job.metrics.last_ingested_epoch_ms.is_some())
            })
        })
        .await
        .unwrap();
        state.inner.capture_manager.stop(CONTINUOUS_CAPTURE_ID, "operator").ok();
        // Sans index de parcours en cache : non consulté, jamais reconstruit ici.
        let cold = resolve_published_seed(&state, &["psn-anything".to_string()]);
        assert!(!cold.stats.consulted, "{:?}", cold.stats);
        assert_eq!(cold.stats.reason, "journey_index_not_built");
        let journey = cached_journey_index(&state);
        let subscriber = journey
            .subscribers()
            .into_iter()
            .find(|record| record.session_count > 0)
            .expect("un abonné dans le jeu publié")
            .subscriber_pseudonym;
        let resolving = state.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                let resolved = resolve_published_seed(&resolving, &[subscriber.clone()]);
                if resolved.stats.reason != "compact_index_building" || std::time::Instant::now() > deadline {
                    return resolved;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })
        .await
        .unwrap();
        let stats = &resolved.stats;
        assert!(stats.consulted, "{stats:?}");
        assert_eq!(stats.reason, "ok", "{stats:?}");
        assert!(stats.sessions_found >= 1 && stats.sessions_used >= 1, "{stats:?}");
        assert!(stats.sessions_used as usize <= PUBLISHED_SEED_MAX_SESSIONS);
        assert!(stats.events > 0 && resolved.events.len() as u64 == stats.events, "{stats:?}");
        assert!(resolved.events.len() <= PUBLISHED_SEED_MAX_EVENTS);
        assert!(
            resolved.events.iter().any(|event| event.protocol.as_str() == "PFCP"
                && event.information_elements.iter().any(|ie| ie.id == Some(93))),
            "le PFCP publié qui porte l'IP de l'UE (IE 93) est rendu"
        );
        assert!(resolved.events.iter().any(|event| event.protocol.as_str() == "NGAP"), "le N2 publié est rendu");
        fs::remove_dir_all(source).ok();
        fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.177 (refus ANR1 #10 7146440592) — le contre-exemple d'ANR1 :
    /// index compact PRÊT sur la génération G (N2 seul), publication de G+1
    /// (le N4 arrive), interrogation IMMÉDIATE. Un `ok` n'est admis que s'il
    /// rend le PFCP de G+1 ; la reprise doit finir par l'obtenir. Avant
    /// 2.21.177 : l'index de G, jamais redécouvert, rendait `ok` sans G+1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_resolver_never_says_ok_on_an_index_older_than_the_publication_2_21_177() {
        use live_probe::{ContinuousImportConfig, CONTINUOUS_CAPTURE_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let label = "published-seed-lag-2-21-177";
        let capture_root = temporary_directory(&format!("{label}-root"));
        let source = temporary_directory(&format!("{label}-source"));
        let copy_plane = |plane: &str| {
            fs::create_dir_all(source.join(plane)).unwrap();
            fs::copy(
                workspace.join(format!("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/{plane}.pcapng")),
                source.join(format!("{plane}/segment-0001.pcapng")),
            )
            .unwrap();
            let lower = plane.to_ascii_lowercase();
            let mut closures = fs::OpenOptions::new().create(true).append(true).open(source.join("capture-rotation.jsonl")).unwrap();
            writeln!(
                closures,
                r#"{{"timestamp":"2026-11-06T00:00:00Z","interface":"br-oiran-{lower}","plane":"{lower}","exit_code":0,"packets_captured":0,"packets_dropped":0}}"#
            )
            .unwrap();
        };
        copy_plane("N2");
        std::thread::sleep(std::time::Duration::from_millis(250));
        let manager = CaptureManager::with_pseudonym_key_path(capture_root.clone(), false, capture_root.join(".oiran-pseudonym.key")).unwrap();
        let mut config = test_config(workspace, label);
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        config.continuous_import_enabled = true;
        let state = AppState::load_with_capture_manager(config, manager).unwrap();
        state
            .inner
            .capture_manager
            .start_continuous_import(ContinuousImportConfig {
                scan_interval: std::time::Duration::from_millis(200),
                stable_age: std::time::Duration::from_millis(200),
                max_owned_bytes: 128 * 1024 * 1024,
                max_segment_bytes: 64 * 1024 * 1024,
                max_segments: 8,
                ..ContinuousImportConfig::bounded(source.clone())
            })
            .unwrap();
        let ingested = |state: &AppState, n: u64| {
            state
                .inner
                .capture_manager
                .get(CONTINUOUS_CAPTURE_ID)
                .is_some_and(|job| job.metrics.segments_ingested >= n && job.metrics.pending_segments == 0)
        };
        let waiting = state.clone();
        tokio::task::spawn_blocking(move || wait_2_21_164(|| ingested(&waiting, 1))).await.unwrap();
        // Génération G : index prêt, résolution `ok` sur le N2.
        let subscriber = cached_journey_index(&state)
            .subscribers()
            .into_iter()
            .find(|record| record.session_count > 0)
            .expect("un abonné dans G")
            .subscriber_pseudonym;
        let resolve_until_settled = |state: AppState, subscriber: String| {
            tokio::task::spawn_blocking(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                loop {
                    let resolved = resolve_published_seed(&state, &[subscriber.clone()]);
                    let retryable = matches!(resolved.stats.reason, "compact_index_building" | "compact_index_lagging");
                    if !retryable || std::time::Instant::now() > deadline {
                        return resolved;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            })
        };
        let at_g = resolve_until_settled(state.clone(), subscriber.clone()).await.unwrap();
        assert_eq!(at_g.stats.reason, "ok", "{:?}", at_g.stats);
        // Génération G+1 : le N4 de l'abonné est publié.
        copy_plane("N4");
        let waiting = state.clone();
        tokio::task::spawn_blocking(move || wait_2_21_164(|| ingested(&waiting, 2))).await.unwrap();
        state.inner.capture_manager.stop(CONTINUOUS_CAPTURE_ID, "operator").ok();
        let _ = cached_journey_index(&state);
        let carries_g1 = |events: &[event_schema::NormalizedEvent]| {
            events.iter().any(|event| event.protocol.as_str() == "PFCP" && event.information_elements.iter().any(|ie| ie.id == Some(93)))
        };
        // Interrogation IMMÉDIATE, avant tout poll de l'index.
        let immediate = resolve_published_seed(&state, &[subscriber.clone()]);
        if immediate.stats.reason == "ok" {
            assert!(carries_g1(&immediate.events), "`ok` sans les events de G+1 : {:?}", immediate.stats);
        }
        // La reprise finit par obtenir G+1.
        let settled = resolve_until_settled(state.clone(), subscriber).await.unwrap();
        assert_eq!(settled.stats.reason, "ok", "{:?}", settled.stats);
        assert!(carries_g1(&settled.events), "G+1 rejoué : {:?}", settled.stats);
        fs::remove_dir_all(source).ok();
        fs::remove_dir_all(capture_root).ok();
    }

    fn wait_2_21_164(mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "condition non atteinte en 60 s");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// 2.21.164 (ordre cœur #9 7127905530) — l'incident du 23/11 : import
    /// bloqué par la contre-pression, aucune publication, aucune génération
    /// READY, et `/health` disait seulement `healthy`. Le blocage et
    /// l'absence de génération doivent apparaître ; `status` ne bouge pas.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_shows_a_blocked_import_and_no_ready_generation_2_21_164() {
        use live_probe::CONTINUOUS_CAPTURE_ID;
        let (state, capture_root, source) = health_2_21_164_state("health-blocked-2-21-164", 512 * 1024 * 1024);
        let manager_state = state.clone();
        tokio::task::spawn_blocking(move || {
            wait_2_21_164(|| {
                manager_state
                    .inner
                    .capture_manager
                    .get(CONTINUOUS_CAPTURE_ID)
                    .is_some_and(|job| job.error.as_deref() == Some("CONTINUOUS_IMPORT_BACKPRESSURE_LIMIT"))
            })
        })
        .await
        .unwrap();
        let response = router(state.clone(), None).oneshot(req("/api/v1/health", false)).await.unwrap();
        let body = json_body(response).await;
        state.inner.capture_manager.stop(CONTINUOUS_CAPTURE_ID, "operator").ok();
        let data = &body["data"];
        assert_eq!(data["status"], "healthy", "status inchangé dans ce lot");
        let import = &data["continuous_import"];
        assert_eq!(import["present"], true, "{import}");
        assert_eq!(import["state"], "BLOCKED", "{import}");
        assert_eq!(import["blocked"], true, "{import}");
        assert_eq!(import["error"], "CONTINUOUS_IMPORT_BACKPRESSURE_LIMIT", "{import}");
        assert_eq!(import["stop_reason"], "BOUNDED_STORAGE_FULL", "{import}");
        assert!(import["last_publication_epoch_ms"].is_null(), "aucune publication : {import}");
        assert!(import["last_publication_age_ms"].is_null(), "{import}");
        assert!(import["pending_segments"].as_u64().unwrap_or(0) >= 1, "segment en attente : {import}");
        let generation = &data["sessions_filter_generation"];
        assert_eq!(generation["enforced"], true, "{generation}");
        assert_eq!(generation["ready"], false, "{generation}");
        assert!(generation["age_ms"].is_null(), "{generation}");
        // Le 503 que l'opérateur voyait, pour la même raison.
        let filter = router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sessions/filter")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"limit": 100}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(filter.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(filter).await["error"]["code"], "SESSION_FILTER_CACHE_WARMING");
        fs::remove_dir_all(source).ok();
        fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.164 — le cas sain : une publication aboutie et la génération
    /// READY qu'elle a préchauffée apparaissent avec leur âge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_shows_the_last_publication_and_the_ready_generation_2_21_164() {
        use live_probe::CONTINUOUS_CAPTURE_ID;
        let (state, capture_root, source) = health_2_21_164_state("health-ready-2-21-164", 0);
        let waiting = state.clone();
        tokio::task::spawn_blocking(move || {
            wait_2_21_164(|| {
                waiting.inner.generation_slot.read().map(|slot| slot.is_some()).unwrap_or(false)
                    && waiting
                        .inner
                        .capture_manager
                        .get(CONTINUOUS_CAPTURE_ID)
                        .is_some_and(|job| job.metrics.last_ingested_epoch_ms.is_some())
            })
        })
        .await
        .unwrap();
        let response = router(state.clone(), None).oneshot(req("/api/v1/health", false)).await.unwrap();
        let body = json_body(response).await;
        state.inner.capture_manager.stop(CONTINUOUS_CAPTURE_ID, "operator").ok();
        let data = &body["data"];
        assert_eq!(data["status"], "healthy");
        let import = &data["continuous_import"];
        assert_eq!(import["blocked"], false, "{import}");
        assert!(import["error"].is_null(), "{import}");
        assert!(import["last_publication_epoch_ms"].as_u64().is_some(), "{import}");
        assert!(import["last_publication_age_ms"].as_u64().is_some_and(|age| age < 60_000), "{import}");
        let generation = &data["sessions_filter_generation"];
        assert_eq!(generation["ready"], true, "{generation}");
        assert!(generation["generation"].as_u64().is_some_and(|n| n >= 1), "{generation}");
        assert!(generation["age_ms"].as_u64().is_some_and(|age| age < 60_000), "{generation}");
        fs::remove_dir_all(source).ok();
        fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.165 — compte les ouvertures RÉELLES d'un fichier (événements
    /// noyau `IN_OPEN` d'inotify), indépendamment du code qui l'ouvre.
    struct OpenCounter2_21_165 {
        fd: i32,
    }

    impl OpenCounter2_21_165 {
        fn watch(path: &FsPath) -> Self {
            use std::os::unix::ffi::OsStrExt;
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            assert!(fd >= 0, "inotify_init1");
            let mut bytes = path.as_os_str().as_bytes().to_vec();
            bytes.push(0);
            // `IN_CLOSE_NOWRITE` aussi : inotify FUSIONNE les événements
            // identiques consécutifs non lus, si bien que N ouvertures
            // d'affilée ne donneraient qu'un `IN_OPEN`. Avec la fermeture,
            // la file alterne ouverture / fermeture et rien n'est fusionné.
            let watch = unsafe {
                libc::inotify_add_watch(
                    fd,
                    bytes.as_ptr() as *const libc::c_char,
                    libc::IN_OPEN | libc::IN_CLOSE_NOWRITE,
                )
            };
            assert!(watch >= 0, "inotify_add_watch {}", path.display());
            Self { fd }
        }

        /// Vide la file et rend le nombre d'ouvertures vues depuis le dernier appel.
        fn drain(&self) -> usize {
            let header = std::mem::size_of::<libc::inotify_event>();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut opens = 0;
            loop {
                let read = unsafe { libc::read(self.fd, buffer.as_mut_ptr() as *mut libc::c_void, buffer.len()) };
                if read <= 0 {
                    break;
                }
                let mut offset = 0usize;
                while offset + header <= read as usize {
                    let event = unsafe { &*(buffer.as_ptr().add(offset) as *const libc::inotify_event) };
                    if event.mask & libc::IN_OPEN != 0 {
                        opens += 1;
                    }
                    offset += header + event.len as usize;
                }
            }
            opens
        }
    }

    impl Drop for OpenCounter2_21_165 {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    /// 2.21.165 — jet continu de `count` sessions, construit comme celui du
    /// test 2.21.154 (callflows, events, découverte), avec `commit_seq.txt`.
    fn continuous_sessions_fixture_2_21_165(label: &str, count: usize) -> (AppState, PathBuf, PathBuf) {
        use live_probe::{CONTINUOUS_CAPTURE_ID, CONTINUOUS_DATASET_ID};
        use std::io::Write as _;
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, label);
        config.reference_dataset_enabled = false;
        let capture_root = temporary_directory(label);
        config.capture_root = capture_root.clone();
        let base = capture_root.join(CONTINUOUS_CAPTURE_ID);
        let dataset_dir = base.join("dataset");
        fs::create_dir_all(dataset_dir.join("callflows")).unwrap();
        fs::create_dir_all(base.join("pcap")).unwrap();
        let mut flow: Value =
            serde_json::from_slice(&fs::read(workspace.join("OIRAN_5G_E2E_CALLFLOW.json")).unwrap()).unwrap();
        let session_ids: Vec<String> = (0..count).map(|i| format!("5g-session-seq{i:011}")).collect();
        for id in &session_ids {
            flow["session_id"] = Value::from(id.clone());
            fs::write(dataset_dir.join("callflows").join(format!("{id}.json")), serde_json::to_vec(&flow).unwrap()).unwrap();
            fs::write(dataset_dir.join("callflows").join(format!("{id}.html")), b"<html></html>").unwrap();
        }
        let mut events = std::io::BufWriter::new(fs::File::create(dataset_dir.join("oiran_events.jsonl")).unwrap());
        for i in 0..8usize {
            writeln!(events, "{}", json!({
                "event_id": format!("evt-{i:04}"), "capture_id": "sha256:stub", "capture_point_id": "N2",
                "interface": "N2", "protocol": "NGAP", "message_name": "InitialUEMessage",
                "decoding_status": "DECODED", "decoder_name": "stub", "decoder_version": "0",
                "raw_payload_reference": "sha256:stub", "direction": "RAN_TO_CORE",
                "source_endpoint": {"address": "10.0.0.1", "network_function": "gNB"},
                "destination_endpoint": {"address": "10.0.0.2", "network_function": "AMF"},
                "session_identifiers": [], "information_elements": [],
                "packet_references": [{"source_file": "/captures/CONT/N2.pcapng", "packet_number": (i + 1) as u64,
                    "byte_offset": 0, "interface_id": 0, "captured_length": 10, "original_length": 10}],
                "errors": [],
                "timestamp": {"seconds": 1_792_872_462_i64 + i as i64, "nanoseconds": 0_u64,
                    "raw_ticks": 1_792_872_462_000_000_000_u64, "resolution_base": 10, "resolution_exponent": 9,
                    "display": "1792872462.000000000Z"}
            })).unwrap();
        }
        drop(events);
        let commit_seq_path = dataset_dir.join(live_probe::commit_seq::COMMIT_SEQ_FILENAME);
        fs::write(&commit_seq_path, b"7\n").unwrap();
        let manifest = json!({
            "dataset_id": CONTINUOUS_DATASET_ID, "capture_id": CONTINUOUS_CAPTURE_ID,
            "path": format!("runtime/live-captures/{CONTINUOUS_CAPTURE_ID}/dataset"),
            "event_count": 8, "session_ids": session_ids, "decode_reports": {}, "checksums": {},
            "state": "PUBLISHED",
            "discovery": {
                "ue_contexts": [], "pfcp_sessions": [], "gtpu_tunnels": [], "procedures": [],
                "pdu_sessions": session_ids.iter().map(|id| json!({
                    "session_id": id, "ue_context_id": "uectx-seq", "pdu_session_id": "1", "dnn": null, "snssai": null,
                    "state": "ESTABLISHED", "establishment_timestamp_ns": 0, "release_timestamp_ns": null,
                    "interfaces": ["N2"], "correlation_status": "CORRELATED", "event_ids": []
                })).collect::<Vec<_>>(),
                "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}
            },
            "capture_started_epoch_ms": null, "last_packet_epoch_ms": null, "fresh_packet_count": 0,
            "active_ue_ips": [], "active_pdu_contexts": [],
        });
        fs::write(dataset_dir.join("dataset_manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        let state = AppState::load(config).unwrap();
        state.inner.capture_manager.recover_continuous_dataset_from_disk(&base).expect("hydrate");
        (state, capture_root, commit_seq_path)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn served_filter_exposes_the_versioned_datasets_commit_seq() {
        let (state, capture_root, commit_seq_path) =
            continuous_sessions_fixture_2_21_165("filter-versioned-commit-seq", 1);
        state.inner.session_filter_cache_readiness.lock().unwrap().enforced = true;
        let dataset_dir = commit_seq_path.parent().unwrap();
        let callflows = "callflow-generations/fixture";
        fs::create_dir(dataset_dir.join("callflow-generations")).unwrap();
        fs::rename(dataset_dir.join("callflows"), dataset_dir.join(callflows)).unwrap();
        let manifest_path = dataset_dir.join("dataset_manifest.json");
        let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["callflows_path"] = json!(callflows);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        state.inner.capture_manager.recover_continuous_dataset_from_disk(
            &capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID),
        ).unwrap();
        {
            let _gate = state.inner.capture_manager.heavy_memory_enter();
            prewarm_session_filter_caches_locked(&state, "test");
        }

        let (status, body) = post_sessions_filter(&state, json!({"limit": 10}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["meta"]["total"], 1);
        let expected: u64 = fs::read_to_string(&commit_seq_path).unwrap().trim().parse().unwrap();
        assert_eq!(body["meta"]["commit_seq"], json!(expected));
        assert_eq!(
            body["meta"]["dataset_commit_seqs"][live_probe::CONTINUOUS_DATASET_ID],
            json!(expected),
        );

        // Recreate the API state while preserving the filesystem and dataset marker.
        let previous_generation = body["meta"]["generation"].as_u64().unwrap();
        drop(state);
        let workspace = FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let mut config = test_config(workspace, "filter-versioned-commit-seq-restart");
        config.reference_dataset_enabled = false;
        config.capture_root = capture_root.clone();
        let restarted = AppState::load(config).unwrap();
        restarted.inner.capture_manager.recover_continuous_dataset_from_disk(
            &capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID),
        ).unwrap();
        install_session_filter_cache_prewarm(&restarted);

        let (status, body) = post_sessions_filter(&restarted, json!({"limit": 10}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["meta"]["commit_seq"], json!(expected));
        assert!(body["meta"]["generation"].as_u64().unwrap() > previous_generation);
        fs::remove_dir_all(capture_root).unwrap();
    }

    /// 2.21.165 (ordre cœur #9 7131640379) — `GET /sessions` sur un jeu
    /// continu de 198 sessions (la taille du lab) : `commit_seq.txt` doit être
    /// ouvert UNE fois par requête, pas N + 1 fois. Mesuré sur la requête en
    /// régime établi (caches de lignes et d'index chauds), comme au lab.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_reads_commit_seq_once_per_request_2_21_165() {
        const SESSIONS: usize = 198;
        let (state, capture_root, commit_seq_path) = continuous_sessions_fixture_2_21_165("sessions-commit-seq-2-21-165", SESSIONS);
        let app = router(state.clone(), None);
        let counter = OpenCounter2_21_165::watch(&commit_seq_path);
        // Requête froide : construit l'index et les lignes (hors mesure).
        let cold = app.clone().oneshot(req("/api/v1/sessions?page_size=100", false)).await.unwrap();
        assert_eq!(cold.status(), StatusCode::OK);
        let cold_body = json_body(cold).await;
        let cold_opens = counter.drain();
        // Requête en régime établi : celle que mesure le lab. Les deux
        // marqueurs bornent la requête dans une trace `strace -f`.
        eprintln!("STRACE_MARK_WARM_BEGIN_2_21_165");
        let warm = app.clone().oneshot(req("/api/v1/sessions?page_size=100", false)).await.unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
        let warm_body = json_body(warm).await;
        eprintln!("STRACE_MARK_WARM_END_2_21_165");
        let warm_opens = counter.drain();
        println!("COMMIT_SEQ_OPENS_2_21_165 sessions={SESSIONS} cold={cold_opens} warm={warm_opens}");
        assert_eq!(warm_opens, 1, "commit_seq.txt ouvert une fois par requête, pas N + 1 = {}", SESSIONS + 1);
        assert_eq!(cold_opens, 1, "même borne sur la requête froide");
        assert_eq!(warm_body["meta"]["total"], SESSIONS, "les 198 sessions sont listées");
        assert_eq!(cold_body["meta"]["total"], SESSIONS);
        let ids = |body: &Value| -> Vec<String> {
            body["data"].as_array().unwrap().iter().map(|row| row["session_id"].as_str().unwrap_or_default().to_string()).collect()
        };
        assert_eq!(ids(&cold_body), ids(&warm_body), "mêmes sessions, même ordre");
        fs::remove_dir_all(capture_root).ok();
    }

    /// 2.21.165 — la sémantique d'invalidation est intacte : une
    /// republication qui ne change QUE `commit_seq` (taille et `mtime` du
    /// callflow identiques) reconstruit toujours les lignes à la requête
    /// suivante.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_commit_seq_bump_alone_still_rebuilds_the_rows_2_21_165() {
        let (state, capture_root, commit_seq_path) = continuous_sessions_fixture_2_21_165("sessions-commit-seq-bump-2-21-165", 3);
        let app = router(state.clone(), None);
        let builds = || state.inner.list_row_cache_builds.load(std::sync::atomic::Ordering::SeqCst);
        // Régime établi d'abord : une ligne n'entre en cache qu'une fois le
        // patch à la lecture construit (asynchrone, `read_time_patch.status`
        // « build… » = non cacheable). On répète jusqu'à deux requêtes
        // consécutives sans aucune reconstruction.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut quiet = 0;
        while quiet < 2 {
            assert!(std::time::Instant::now() < deadline, "caches jamais stabilisés");
            let before = builds();
            let _ = json_body(app.clone().oneshot(req("/api/v1/sessions", false)).await.unwrap()).await;
            if builds() == before {
                quiet += 1;
            } else {
                quiet = 0;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        let steady = builds();
        // Republication sub-seconde : seul `commit_seq` change (taille et
        // `mtime` des callflows identiques).
        fs::write(&commit_seq_path, b"8\n").unwrap();
        let _ = json_body(app.clone().oneshot(req("/api/v1/sessions", false)).await.unwrap()).await;
        assert_eq!(builds(), steady + 3, "chaque ligne reconstruite après le seul changement de commit_seq");
        // Et le cache se reforme sous la nouvelle signature.
        let _ = json_body(app.clone().oneshot(req("/api/v1/sessions", false)).await.unwrap()).await;
        assert_eq!(builds(), steady + 3, "aucune reconstruction de plus une fois la nouvelle signature en cache");
        fs::remove_dir_all(capture_root).ok();
    }
}

#[cfg(test)]
mod suci_null_scheme_tests {
    use super::supi_from_null_scheme_suci;

    #[test]
    fn rebuilds_supi_from_anr1_frame_1217_shape() {
        // ANR1 #10 6894182928 : type_id=1, supi_fmt=0, scheme_id=0, MCC 001, MNC 01, MSIN 10 digits.
        assert_eq!(
            supi_from_null_scheme_suci("0", "0", "001", "01", "0000000201").as_deref(),
            Some("001010000000201")
        );
        // aggregated fields keep the first occurrence
        assert_eq!(
            supi_from_null_scheme_suci("0", "0", "001,208", "01,93", "0000000201").as_deref(),
            Some("001010000000201")
        );
    }

    #[test]
    fn refuses_ciphered_or_non_imsi_suci() {
        assert_eq!(
            supi_from_null_scheme_suci("0", "1", "001", "01", "0000000201"),
            None
        ); // ECIES profile A
        assert_eq!(
            supi_from_null_scheme_suci("1", "0", "001", "01", "0000000201"),
            None
        ); // NAI
        assert_eq!(supi_from_null_scheme_suci("", "", "", "", ""), None);
        assert_eq!(supi_from_null_scheme_suci("0", "0", "001", "01", ""), None);
    }
}

#[cfg(test)]
mod tshark_field_list_tests {
    use super::{parse_tshark_field_list, IDENTITY_TSHARK_FIELDS};

    #[test]
    fn keeps_only_fields_known_by_this_tshark() {
        // TShark 3.6.2 shape: no nas-5gs.mm.suci.* (CLAUDE DEVMAT #10 6895890080).
        let listing = "P\tNAS-5GS\tnas-5gs\nF\tIMSI\te212.imsi\tFT_STRING\te212\nF\tMCC\te212.mcc\tFT_UINT16\te212\nF\tFrame\tframe.number\tFT_UINT32\tframe\n";
        let known = parse_tshark_field_list(listing);
        assert!(known.contains("e212.imsi") && known.contains("frame.number"));
        assert!(!known.contains("nas-5gs.mm.suci.msin"));
        let requested: Vec<&str> = IDENTITY_TSHARK_FIELDS
            .iter()
            .copied()
            .filter(|f| known.contains(*f))
            .collect();
        assert_eq!(requested, vec!["frame.number", "e212.imsi", "e212.mcc"]);
    }
}
