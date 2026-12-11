//! 2.41.0 (cœur OIRAN-POLARIS #13 7415800993 §B.3 ; contrat CLAUDE2 7416638573
//! amendé 7416685267 après la relecture CLAUDE1 7416657441) — persistance des
//! Dashboards.
//!
//! - **Propriétaire** : un tableau porte `owner_role` (`operator` |
//!   `administrator`), `visibility` (`private` | `shared`) et, depuis 2.59.4
//!   (Sadok OIRAN-POLARIS #14 7479239075), `owner_user_id` quand il est créé
//!   par une session de compte : `private` = ce compte + Administrator ;
//!   `shared` = Operator et Administrator, écrit par ce compte et
//!   l'Administrator (voir [`Owner`]). Sans `owner_user_id` (avant 2.59.4,
//!   jeton partagé), la règle du rôle reste. Le Viewer public ne lit rien
//!   (401, côté route).
//! - **Aucune valeur de données** : un tableau ne contient que des
//!   identifiants de KPI et de la mise en page ; le texte libre est refusé s'il
//!   ressemble à une identité d'abonné.
//! - `archived: true` sort le tableau de la liste. DELETE retire le tableau
//!   du magasin actif après l'enregistrement d'une copie de récupération 0600.
//! - **Fichier** : JSON `{schema_version, dashboards}`, 0600, écrit de façon
//!   atomique (temporaire, `sync`, `rename`) ; un fichier illisible n'est
//!   jamais écrasé (503 en lecture comme en écriture).

mod visual;

use serde_json::{json, Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const SCHEMA_VERSION: u64 = 1;
/// Tableaux non archivés.
pub(crate) const MAX_ACTIVE: usize = 200;
/// Archives comprises.
pub(crate) const MAX_TOTAL: usize = 1_000;
pub(crate) const MAX_WIDGETS: usize = 24;
pub(crate) const MAX_BODY_BYTES: usize = 64 * 1024;
/// 2.41.2 (CLAUDE1 OIRAN-POLARIS #13 7416935750 §2) — taille sérialisée du
/// magasin : borne le clone et le `fsync` de chaque écriture.
pub(crate) const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 80;
const MAX_DESCRIPTION_CHARS: usize = 500;
const MAX_TITLE_CHARS: usize = 80;
const GRID_COLUMNS: u64 = 12;
const MAX_GRID_Y: u64 = 1_000;
const MAX_WIDGET_HEIGHT: u64 = 100;
/// Mêmes bornes que `/kpi/series` (`kpi_series::MIN_STEP_S`, `MAX_BUCKETS`).
const MIN_STEP_S: u64 = crate::kpi_series::MIN_STEP_S;
const MAX_BUCKETS: u64 = crate::kpi_series::MAX_BUCKETS as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnerRole {
    Operator,
    Administrator,
}

impl OwnerRole {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Administrator => "administrator",
        }
    }
}

/// 2.59.4 (Sadok OIRAN-POLARIS #14 7479239075) — le propriétaire d'une
/// lecture ou d'une écriture : le rôle et, pour une session de compte
/// (`/auth/login`), le compte. Le jeton partagé d'un rôle n'a pas de compte.
///
/// Un objet qui porte `owner_user_id` appartient à ce compte : privé, seuls
/// ce compte et l'Administrator le lisent ; partagé, tous le lisent ; seuls
/// ce compte et l'Administrator l'écrivent. Un objet sans `owner_user_id`
/// (créé avant 2.59.4 ou par un jeton partagé) reste propriété de son
/// `owner_role`, avec la règle d'avant : rien n'est réattribué sur disque.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Owner {
    pub role: OwnerRole,
    pub user_id: Option<String>,
}

impl From<OwnerRole> for Owner {
    fn from(role: OwnerRole) -> Self {
        Self {
            role,
            user_id: None,
        }
    }
}

impl From<&Owner> for Owner {
    fn from(owner: &Owner) -> Self {
        owner.clone()
    }
}

impl Owner {
    pub(crate) fn account(role: OwnerRole, user_id: impl Into<String>) -> Self {
        Self {
            role,
            user_id: Some(user_id.into()),
        }
    }

    /// Le compte de l'objet s'il en a un, sinon son rôle.
    pub(crate) fn owns(&self, object: &Value) -> bool {
        match object.get("owner_user_id").and_then(Value::as_str) {
            Some(owner) => self.user_id.as_deref() == Some(owner),
            None => object["owner_role"] == self.role.name(),
        }
    }

    pub(crate) fn can_read(&self, object: &Value) -> bool {
        self.role == OwnerRole::Administrator
            || object["visibility"] == "shared"
            || self.owns(object)
    }

    pub(crate) fn can_write(&self, object: &Value) -> bool {
        self.role == OwnerRole::Administrator || self.owns(object)
    }

    /// Le propriétaire d'un objet créé : `owner_role`, et `owner_user_id`
    /// pour une session de compte.
    pub(crate) fn stamp(&self, object: &mut Map<String, Value>) {
        object.insert("owner_role".into(), Value::String(self.role.name().into()));
        if let Some(user_id) = &self.user_id {
            object.insert("owner_user_id".into(), Value::String(user_id.clone()));
        }
    }

    /// Les champs de propriété d'un objet stocké, recopiés tels quels lors
    /// d'un enregistrement (jamais un `owner_user_id` nul ajouté).
    pub(crate) fn keep(stored: &Value, object: &mut Map<String, Value>) {
        for key in ["owner_role", "owner_user_id"] {
            if let Some(value) = stored.get(key) {
                object.insert(key.into(), value.clone());
            }
        }
    }
}

/// Une erreur à code stable ; `status` est un code HTTP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DashboardError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

fn error(status: u16, code: &'static str, message: impl Into<String>) -> DashboardError {
    DashboardError {
        status,
        code,
        message: message.into(),
    }
}

enum StoreState {
    Ready(Vec<Value>),
    /// Le fichier existe mais ne se relit pas : il n'est jamais écrasé.
    Unreadable,
}

pub(crate) struct DashboardStore {
    path: PathBuf,
    state: Mutex<StoreState>,
    /// Garde : fait échouer la prochaine écriture APRÈS la création du
    /// temporaire (le nettoyage est exercé, y compris sous root).
    #[cfg(test)]
    pub(crate) fail_next_write: std::sync::atomic::AtomicBool,
    /// Garde 2.41.2 : une écriture lente (ms), verrou tenu, pour prouver que
    /// les routes ne bloquent pas un worker tokio.
    #[cfg(test)]
    pub(crate) write_delay_ms: std::sync::atomic::AtomicU64,
}

impl DashboardStore {
    /// Charge le magasin. Un fichier absent = magasin vide (rien n'est écrit
    /// avant la première création) ; un fichier illisible = 503 partout.
    pub(crate) fn load(path: PathBuf) -> Self {
        let state = match fs::read(&path) {
            Ok(bytes) => match parse_document(&bytes) {
                Some(dashboards) => StoreState::Ready(dashboards),
                None => StoreState::Unreadable,
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                StoreState::Ready(Vec::new())
            }
            Err(_) => StoreState::Unreadable,
        };
        Self {
            path,
            state: Mutex::new(state),
            #[cfg(test)]
            fail_next_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            write_delay_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn with_ready<T>(
        &self,
        f: impl FnOnce(&mut Vec<Value>) -> Result<T, DashboardError>,
    ) -> Result<T, DashboardError> {
        let mut state = self.state.lock().map_err(|_| {
            error(
                503,
                "DASHBOARD_STORE_UNREADABLE",
                "dashboard store lock poisoned",
            )
        })?;
        match &mut *state {
            StoreState::Ready(dashboards) => f(dashboards),
            StoreState::Unreadable => Err(error(
                503,
                "DASHBOARD_STORE_UNREADABLE",
                "the dashboard store file cannot be read; it is left untouched",
            )),
        }
    }

    /// La liste autorisée : tableaux visibles et non archivés, sans widgets,
    /// du plus récent au plus ancien.
    pub(crate) fn list(&self, owner: impl Into<Owner>) -> Result<Value, DashboardError> {
        let owner = owner.into();
        self.with_ready(|dashboards| {
            let mut visible: Vec<&Value> = dashboards
                .iter()
                .filter(|dashboard| owner.can_read(dashboard))
                .filter(|dashboard| dashboard["archived"] != Value::Bool(true))
                .collect();
            visible.sort_by(|left, right| {
                let key = |d: &Value| {
                    d["updated_at_ns"]
                        .as_str()
                        .unwrap_or("")
                        .parse::<u128>()
                        .unwrap_or(0)
                };
                key(*right)
                    .cmp(&key(*left))
                    .then_with(|| left["id"].as_str().cmp(&right["id"].as_str()))
            });
            Ok(Value::Array(visible.into_iter().map(summary).collect()))
        })
    }

    /// Un tableau complet ; 404 s'il n'existe pas OU n'est pas visible.
    pub(crate) fn get(&self, owner: impl Into<Owner>, id: &str) -> Result<Value, DashboardError> {
        let owner = owner.into();
        self.with_ready(|dashboards| {
            dashboards
                .iter()
                .find(|dashboard| dashboard["id"] == id && owner.can_read(dashboard))
                .map(served)
                .ok_or_else(not_found)
        })
    }

    pub(crate) fn create(&self, owner: impl Into<Owner>, body: &Value) -> Result<Value, DashboardError> {
        self.create_checked(owner, body, &UserKpiUnits::new())
    }

    /// 2.58.1-r3 — `create`, avec l'unité de chaque KPI utilisateur nommé
    /// par un widget, lue dans le magasin des KPI utilisateur pour le rôle.
    pub(crate) fn create_checked(
        &self,
        owner: impl Into<Owner>,
        body: &Value,
        units: &UserKpiUnits,
    ) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let input = validate(body, false, units)?;
        self.with_ready(|dashboards| {
            let active = dashboards
                .iter()
                .filter(|dashboard| dashboard["archived"] != Value::Bool(true))
                .count();
            if active >= MAX_ACTIVE {
                return Err(error(
                    409,
                    "DASHBOARD_LIMIT",
                    format!("at most {MAX_ACTIVE} active dashboards"),
                ));
            }
            if dashboards.len() >= MAX_TOTAL {
                return Err(error(
                    409,
                    "DASHBOARD_STORE_FULL",
                    format!("at most {MAX_TOTAL} dashboards, archives included"),
                ));
            }
            let now = now_ns();
            let mut dashboard = Map::new();
            dashboard.insert("id".into(), Value::String(uuid_v4()?));
            owner.stamp(&mut dashboard);
            dashboard.insert("revision".into(), json!(1));
            dashboard.insert("created_at_ns".into(), Value::String(now.clone()));
            dashboard.insert("updated_at_ns".into(), Value::String(now));
            dashboard.insert("archived".into(), Value::Bool(false));
            apply(&mut dashboard, input);
            let dashboard = Value::Object(dashboard);
            let mut next = dashboards.clone();
            next.push(dashboard.clone());
            self.persist(&next)?;
            *dashboards = next;
            Ok(served(&dashboard))
        })
    }

    /// Enregistrement complet ; `revision` doit être la révision courante.
    pub(crate) fn update(
        &self,
        owner: impl Into<Owner>,
        id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        self.update_checked(owner, id, body, &UserKpiUnits::new())
    }

    /// 2.58.1-r3 — `update`, avec les unités des KPI utilisateur.
    pub(crate) fn update_checked(
        &self,
        owner: impl Into<Owner>,
        id: &str,
        body: &Value,
        units: &UserKpiUnits,
    ) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let input = validate(body, true, units)?;
        self.with_ready(|dashboards| {
            let Some(index) = dashboards
                .iter()
                .position(|dashboard| dashboard["id"] == id && owner.can_read(dashboard))
            else {
                return Err(not_found());
            };
            // 2.41.2 (CLAUDE1 7416935750 §1) — écrire = rôle propriétaire ou
            // Administrator ; voir un tableau partagé ne donne pas le droit
            // de le modifier, l'archiver ou le rendre privé.
            if !owner.can_write(&dashboards[index]) {
                return Err(error(
                    403,
                    "DASHBOARD_NOT_OWNER",
                    "only the owner or an Administrator can save this dashboard",
                ));
            }
            let stored_visual = dashboards[index].get("visual").is_some()
                || dashboards[index]["widgets"].as_array().is_some_and(|widgets| widgets.iter().any(|widget| widget.get("graph").is_some()));
            let mixed = dashboards[index]["visual"].get("columns").is_some();
            if mixed && input.visual.as_ref().and_then(|visual| visual.get("columns")).and_then(Value::as_u64).is_none() {
                return Err(error(409, "DASHBOARD_VISUAL_CLIENT_REQUIRED", "use a mixed dashboard client to update this dashboard"));
            }
            if stored_visual && input.visual.is_none() {
                return Err(error(409, "DASHBOARD_VISUAL_CLIENT_REQUIRED", "use a visual dashboard client to update this dashboard"));
            }
            let current = dashboards[index]["revision"].as_u64().unwrap_or(0);
            if input.revision != Some(current) {
                return Err(error(
                    409,
                    "DASHBOARD_REVISION_CONFLICT",
                    format!("the dashboard is at revision {current}; reload before saving"),
                ));
            }
            let was_archived = dashboards[index]["archived"] == Value::Bool(true);
            if was_archived && !input.archived {
                let active = dashboards
                    .iter()
                    .filter(|dashboard| dashboard["archived"] != Value::Bool(true))
                    .count();
                if active >= MAX_ACTIVE {
                    return Err(error(
                        409,
                        "DASHBOARD_LIMIT",
                        format!("at most {MAX_ACTIVE} active dashboards"),
                    ));
                }
            }
            let mut next = dashboards.clone();
            let Some(dashboard) = next[index].as_object_mut() else {
                return Err(error(
                    503,
                    "DASHBOARD_STORE_UNREADABLE",
                    "stored dashboard is not an object",
                ));
            };
            dashboard.insert("revision".into(), json!(current + 1));
            dashboard.insert("updated_at_ns".into(), Value::String(now_ns()));
            dashboard.insert("archived".into(), Value::Bool(input.archived));
            apply(dashboard, input);
            self.persist(&next)?;
            let out = served(&next[index]);
            *dashboards = next;
            Ok(out)
        })
    }

    pub(crate) fn delete(
        &self,
        owner: impl Into<Owner>,
        id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let revision = body.as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("revision"))
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("a dashboard revision is required"))?;
        self.with_ready(|dashboards| {
            let index = dashboards.iter()
                .position(|dashboard| dashboard["id"] == id && owner.can_read(dashboard))
                .ok_or_else(not_found)?;
            if !owner.can_write(&dashboards[index]) {
                return Err(error(403, "DASHBOARD_NOT_OWNER", "only the owner or an Administrator can delete this dashboard"));
            }
            if dashboards[index]["revision"].as_u64() != Some(revision) {
                return Err(error(409, "DASHBOARD_REVISION_CONFLICT", "reload the dashboard before deleting"));
            }
            self.back_up_deleted_dashboard(&dashboards[index])?;
            let mut next = dashboards.clone();
            next.remove(index);
            self.persist(&next)?;
            *dashboards = next;
            Ok(json!({"id": id, "deleted": true}))
        })
    }

    fn deleted_store_path(&self) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".deleted");
        PathBuf::from(path)
    }

    fn back_up_deleted_dashboard(&self, dashboard: &Value) -> Result<(), DashboardError> {
        let path = self.deleted_store_path();
        let unavailable = || error(503, "DASHBOARD_DELETE_BACKUP_UNAVAILABLE", "the dashboard recovery copy could not be saved");
        let mut records = match fs::read(&path) {
            Ok(bytes) => parse_document(&bytes).ok_or_else(unavailable)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(unavailable()),
        };
        let mut copy = dashboard.clone();
        copy["deleted_at_ns"] = Value::String(now_ns());
        if let Some(record) = records.iter_mut().find(|record| record["id"] == copy["id"]) {
            *record = copy;
        } else {
            records.push(copy);
        }
        let bytes = serde_json::to_vec_pretty(&json!({"schema_version": SCHEMA_VERSION, "dashboards": records}))
            .map_err(|_| unavailable())?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(409, "DASHBOARD_DELETE_BACKUP_FULL", "the dashboard recovery store is full"));
        }
        write_atomic(&path, &bytes, false).map_err(|_| unavailable())
    }

    /// Écrit le document complet ; en cas d'échec, l'ancien fichier reste
    /// intact et le temporaire est supprimé.
    fn persist(&self, dashboards: &[Value]) -> Result<(), DashboardError> {
        let document = json!({"schema_version": SCHEMA_VERSION, "dashboards": dashboards});
        let bytes = serde_json::to_vec_pretty(&document)
            .map_err(|message| error(503, "DASHBOARD_STORE_WRITE_FAILED", message.to_string()))?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(
                409,
                "DASHBOARD_STORE_FULL",
                format!("the dashboard store is limited to {MAX_STORE_BYTES} bytes"),
            ));
        }
        #[cfg(test)]
        std::thread::sleep(std::time::Duration::from_millis(
            self.write_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst),
        ));
        #[cfg(test)]
        let fail = self
            .fail_next_write
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let fail = false;
        write_atomic(&self.path, &bytes, fail)
            .map_err(|message| error(503, "DASHBOARD_STORE_WRITE_FAILED", message))
    }
}

fn not_found() -> DashboardError {
    error(
        404,
        "DASHBOARD_NOT_FOUND",
        "no visible dashboard with this id",
    )
}

fn summary(dashboard: &Value) -> Value {
    json!({
        "id": dashboard["id"],
        "name": dashboard["name"],
        "description": dashboard["description"],
        "visibility": dashboard["visibility"],
        "owner_role": dashboard["owner_role"],
        "owner_user_id": dashboard["owner_user_id"],
        "archived": dashboard["archived"],
        "revision": dashboard["revision"],
        "updated_at_ns": dashboard["updated_at_ns"],
        "widget_count": dashboard["widgets"].as_array().map_or(0, Vec::len),
    })
}

/// Le tableau servi : chaque widget dit si son KPI est encore servi
/// (relecture CLAUDE1 7416657441 §3) ; jamais un rejet du fichier.
fn served(dashboard: &Value) -> Value {
    let mut out = dashboard.clone();
    if let Some(widgets) = out.get_mut("widgets").and_then(Value::as_array_mut) {
        for widget in widgets {
            let available = widget["kpi"].as_str().is_some_and(|kpi| {
                crate::kpi_catalog::serves_series(kpi)
                    || crate::user_kpis::user_kpi_id(kpi).is_some()
            });
            if let Some(object) = widget.as_object_mut() {
                object.insert("kpi_available".into(), Value::Bool(available));
            }
        }
    }
    out
}

fn parse_document(bytes: &[u8]) -> Option<Vec<Value>> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    if document["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return None;
    }
    let dashboards = document["dashboards"].as_array()?;
    dashboards
        .iter()
        .all(|dashboard| dashboard["id"].is_string() && dashboard.is_object())
        .then(|| dashboards.clone())
}

/// Un corps validé.
struct Input {
    name: String,
    description: String,
    visibility: &'static str,
    widgets: Vec<Value>,
    revision: Option<u64>,
    archived: bool,
    visual: Option<Value>,
}

fn apply(dashboard: &mut Map<String, Value>, input: Input) {
    dashboard.insert("name".into(), Value::String(input.name));
    dashboard.insert("description".into(), Value::String(input.description));
    dashboard.insert("visibility".into(), Value::String(input.visibility.into()));
    dashboard.insert("widgets".into(), Value::Array(input.widgets));
    if let Some(visual) = input.visual { dashboard.insert("visual".into(), visual); } else { dashboard.remove("visual"); }
}

fn invalid(message: impl Into<String>) -> DashboardError {
    error(400, "DASHBOARD_FIELD_INVALID", message)
}

fn check_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), DashboardError> {
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(error(
            400,
            "DASHBOARD_FIELD_UNKNOWN",
            format!("unknown {what} field `{key}`"),
        )),
        None => Ok(()),
    }
}

fn text(
    object: &Map<String, Value>,
    key: &str,
    max_chars: usize,
    required: bool,
) -> Result<String, DashboardError> {
    let value = match object.get(key) {
        None | Some(Value::Null) if !required => return Ok(String::new()),
        None | Some(Value::Null) => return Err(invalid(format!("`{key}` is required"))),
        Some(Value::String(value)) => value.trim().to_owned(),
        Some(_) => return Err(invalid(format!("`{key}` must be a string"))),
    };
    if required && value.is_empty() {
        return Err(invalid(format!("`{key}` must not be empty")));
    }
    if value.chars().count() > max_chars {
        return Err(invalid(format!(
            "`{key}` is longer than {max_chars} characters"
        )));
    }
    if text_has_identity(&value) {
        return Err(error(
            400,
            "DASHBOARD_TEXT_IDENTITY",
            format!("`{key}` looks like a subscriber identity; it is not stored"),
        ));
    }
    Ok(value)
}

fn unsigned(object: &Map<String, Value>, key: &str) -> Result<u64, DashboardError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(format!("`{key}` must be a non-negative integer")))
}

/// 2.58.1-r3 (FAIL CLAUDE1 OIRAN-POLARIS #14 7455138097 (c)) — l'unité de
/// chaque KPI utilisateur (`user:<id>`) nommé par un widget ou une série de
/// graphique : `%` s'il a un « divisé par », sinon `sessions` ou `messages`.
pub(crate) type UserKpiUnits = std::collections::HashMap<String, &'static str>;

fn validate(body: &Value, update: bool, units: &UserKpiUnits) -> Result<Input, DashboardError> {
    let Some(object) = body.as_object() else {
        return Err(invalid("the body must be a JSON object"));
    };
    let allowed: &[&str] = if update {
        &[
            "name",
            "description",
            "visibility",
            "widgets",
            "revision",
            "archived",
            "visual",
        ]
    } else {
        &["name", "description", "visibility", "widgets", "visual"]
    };
    check_keys(object, allowed, "dashboard")?;
    let name = text(object, "name", MAX_NAME_CHARS, true)?;
    let description = text(object, "description", MAX_DESCRIPTION_CHARS, false)?;
    let visibility = match object.get("visibility") {
        None | Some(Value::Null) => "private",
        Some(Value::String(value)) if value == "private" => "private",
        Some(Value::String(value)) if value == "shared" => "shared",
        Some(_) => return Err(invalid("`visibility` must be `private` or `shared`")),
    };
    let widgets_in = match object.get("widgets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err(invalid("`widgets` must be an array")),
    };
    if widgets_in.len() > MAX_WIDGETS {
        return Err(error(
            400,
            "DASHBOARD_TOO_MANY_WIDGETS",
            format!("at most {MAX_WIDGETS} widgets"),
        ));
    }
    let mut widgets = Vec::with_capacity(widgets_in.len());
    for widget in &widgets_in {
        widgets.push(validate_widget_with(widget, units)?);
    }
    let visual = object.get("visual").cloned();
    if let Some(value) = visual.as_ref() { visual::validate_visual(value)?; }
    if widgets.iter().any(|widget| widget.get("content").is_some())
        && visual.as_ref().and_then(|value| value.get("columns")).and_then(Value::as_u64).is_none() {
        return Err(invalid("mixed widgets require dashboard columns"));
    }
    let has_graphs = widgets.iter().any(|widget| widget.get("graph").is_some() || widget.get("content").is_some());
    if has_graphs {
        let mut ids = std::collections::HashSet::new();
        for (index, widget) in widgets.iter().enumerate() {
            if let Some(id) = widget["graph"]["id"].as_str().or_else(||widget["content"]["id"].as_str()) {
                if !ids.insert(id) { return Err(invalid("duplicate visual graph id")); }
            }
            let coords = |item: &Value| {
                let l = &item["layout"];
                (l["x"].as_u64().unwrap_or_default(), l["y"].as_u64().unwrap_or_default(),
                 l["w"].as_u64().unwrap_or_default(), l["h"].as_u64().unwrap_or_default())
            };
            let (x,y,w,h) = coords(widget);
            if widgets[..index].iter().any(|other| {
                let (ox,oy,ow,oh) = coords(other);
                x < ox+ow && ox < x+w && y < oy+oh && oy < y+h
            }) { return Err(invalid("visual graph layout overlaps another widget")); }
        }
    }
    let revision = if update {
        Some(unsigned(object, "revision")?)
    } else {
        None
    };
    let archived = match object.get("archived") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(invalid("`archived` must be a boolean")),
    };
    Ok(Input {
        name,
        description,
        visibility,
        widgets,
        revision,
        archived,
        visual,
    })
}

fn validate_widget(widget: &Value) -> Result<Value, DashboardError> {
    validate_widget_with(widget, &UserKpiUnits::new())
}

fn validate_widget_with(widget: &Value, units: &UserKpiUnits) -> Result<Value, DashboardError> {
    let Some(object) = widget.as_object() else {
        return Err(invalid("a widget must be a JSON object"));
    };
    check_keys(
        object,
        &["kpi", "title", "step_s", "window_s", "layout", "graph", "content"],
        "widget",
    )?;
    let kpi = match object.get("kpi") {
        Some(Value::String(kpi)) => kpi.clone(),
        _ => return Err(invalid("`kpi` must be a string")),
    };
    // 2.52.0-r2 (fusion de la production 2.42.2 `fba006f`) — le graphique
    // visuel est validé (2.42.1/2.42.2), puis le KPI : identifiant interne ou
    // code `computed` du catalogue (2.44.0), ou vide pour un graphique sans
    // série. Les séries d'un graphique restent limitées à `KPI_IDS`
    // (`visual::validate_graph`).
    let graph = object.get("graph");
    let content = object.get("content");
    if let Some(value) = content {
        if graph.is_some() { return Err(invalid("a content widget cannot also be a graph")); }
        visual::validate_content(value, &kpi)?;
    }
    if let Some(value) = graph {
        visual::validate_graph(value, &kpi, units)?;
    }
    // 2.58.1-r2 (FAIL CLAUDE1 #14 7455022239 §1) — ou un KPI utilisateur
    // `user:<uuid>` : son existence et sa visibilité pour le rôle sont lues
    // dans le magasin des KPI utilisateur avant l'enregistrement
    // (`unknown_user_kpi_widget`, lib.rs).
    if !(crate::kpi_catalog::serves_series(&kpi)
        || crate::user_kpis::user_kpi_id(&kpi).is_some()
        || kpi.is_empty() && (graph.is_some() || content.is_some()))
    {
        return Err(error(
            400,
            "KPI_UNKNOWN",
            format!("`{kpi}` is not a served KPI"),
        ));
    }
    let title = text(object, "title", MAX_TITLE_CHARS, false)?;
    let step_s = unsigned(object, "step_s")?;
    if step_s < MIN_STEP_S {
        return Err(error(
            400,
            "KPI_STEP_INVALID",
            format!("`step_s` is at least {MIN_STEP_S}"),
        ));
    }
    let window_s = unsigned(object, "window_s")?;
    if window_s == 0 {
        return Err(error(
            400,
            "KPI_WINDOW_INVALID",
            "`window_s` must be positive",
        ));
    }
    if window_s.div_ceil(step_s) > MAX_BUCKETS {
        return Err(error(
            400,
            "KPI_TOO_MANY_BUCKETS",
            format!("at most {MAX_BUCKETS} buckets per widget"),
        ));
    }
    let Some(layout) = object.get("layout").and_then(Value::as_object) else {
        return Err(invalid("`layout` must be an object {x, y, w, h}"));
    };
    check_keys(layout, &["x", "y", "w", "h"], "layout")?;
    let (x, y, w, h) = (
        unsigned(layout, "x")?,
        unsigned(layout, "y")?,
        unsigned(layout, "w")?,
        unsigned(layout, "h")?,
    );
    if w == 0 || h == 0 || x.checked_add(w).map_or(true, |end| end > GRID_COLUMNS) || y > MAX_GRID_Y || h > MAX_WIDGET_HEIGHT {
        return Err(error(
            400,
            "DASHBOARD_LAYOUT_INVALID",
            format!("layout must fit a {GRID_COLUMNS}-column grid"),
        ));
    }
    let mut result = json!({
        "kpi": kpi,
        "title": title,
        "step_s": step_s,
        "window_s": window_s,
        "layout": {"x": x, "y": y, "w": w, "h": h},
    });
    if let Some(value) = graph { result["graph"] = value.clone(); }
    if let Some(value) = content { result["content"] = value.clone(); }
    Ok(result)
}

/// Relecture CLAUDE1 7416657441 §1 — une identité d'abonné tapée en texte
/// libre : 10 chiffres ou plus (séparés ou non par espace, point ou tiret),
/// un pseudonyme `psn-` + 32 hex, ou un préfixe d'identité. Déclaré : une
/// date-heure écrite en chiffres (« 2026-12-04 10 ») est aussi refusée.
pub(crate) fn text_has_identity(text: &str) -> bool {
    let mut digits = 0usize;
    for character in text.chars() {
        if character.is_ascii_digit() {
            digits += 1;
            if digits >= 10 {
                return true;
            }
        } else if !(digits > 0 && matches!(character, ' ' | '.' | '-')) {
            digits = 0;
        }
    }
    let lower = text.to_ascii_lowercase();
    if ["imsi-", "imei-", "imeisv-", "msisdn-", "supi-"]
        .iter()
        .any(|prefix| lower.contains(prefix))
    {
        return true;
    }
    lower.match_indices("psn-").any(|(index, _)| {
        let rest = &lower[index + 4..];
        rest.len() >= 32 && rest[..32].chars().all(|c| c.is_ascii_hexdigit())
    })
}

pub(crate) fn now_ns() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
        .to_string()
}

/// UUID v4 depuis `/dev/urandom` (16 octets) ; jamais de repli prévisible.
pub(crate) fn uuid_v4() -> Result<String, DashboardError> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| {
            error(
                503,
                "DASHBOARD_ID_UNAVAILABLE",
                "no system randomness for the dashboard id",
            )
        })?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    fail_after_temporary: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "dashboard store has no parent directory".to_owned())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "dashboard store file name is invalid".to_owned())?;
    let temporary = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        now_ns()
    ));
    let result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        if fail_after_temporary {
            return Err("injected write failure".to_owned());
        }
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.write_all(b"\n").map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
        fs::rename(&temporary, path).map_err(|error| error.to_string())?;
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_store(label: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "oiran-dashboards-{label}-{}-{}",
            std::process::id(),
            now_ns()
        ));
        fs::create_dir_all(&directory).unwrap();
        directory.join("dashboards.json")
    }

    fn widget(kpi: &str) -> Value {
        json!({"kpi": kpi, "title": "t", "step_s": 60, "window_s": 3600,
               "layout": {"x": 0, "y": 0, "w": 6, "h": 4}})
    }

    fn body(name: &str, visibility: &str) -> Value {
        json!({"name": name, "description": "d", "visibility": visibility,
               "widgets": [widget("kpi.sessions.total")]})
    }

    fn files_in(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// 2.41.0 — création, réouverture du magasin, relecture identique ; le
    /// fichier est en 0600 et porte `schema_version`.
    #[test]
    fn dashboards_persist_across_a_reload_2_41_0() {
        let path = temporary_store("persist");
        let store = DashboardStore::load(path.clone());
        let created = store
            .create(OwnerRole::Operator, &body("Cœur 5G", "shared"))
            .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4", "UUID v4");
        assert_eq!(created["revision"], 1);
        let reloaded = DashboardStore::load(path.clone());
        assert_eq!(reloaded.get(OwnerRole::Operator, &id).unwrap(), created);
        let document: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["schema_version"], SCHEMA_VERSION);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(files_in(&path), vec!["dashboards.json".to_owned()]);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 (CLAUDE1 7416657441 §1) — une identité tapée en texte libre est
    /// refusée et rien n'est écrit.
    #[test]
    fn identity_in_free_text_is_refused_without_writing_2_41_0() {
        let path = temporary_store("identity");
        let store = DashboardStore::load(path.clone());
        for name in [
            "appels 208930000000001",
            "UE 2089 3000 0000 001",
            "psn-0123456789abcdef0123456789abcdef",
            "trace IMSI-x",
        ] {
            let refused = store
                .create(OwnerRole::Operator, &body(name, "private"))
                .unwrap_err();
            assert_eq!(refused.code, "DASHBOARD_TEXT_IDENTITY", "{name}");
        }
        let mut titled = body("ok", "private");
        titled["widgets"][0]["title"] = json!("msisdn-33612345678");
        assert_eq!(
            store.create(OwnerRole::Operator, &titled).unwrap_err().code,
            "DASHBOARD_TEXT_IDENTITY"
        );
        assert!(!path.exists(), "rien n'est écrit");
        assert!(!text_has_identity("Taux PDU 5G, tranche 60 s"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 — un tableau privé de l'Administrator est invisible pour
    /// l'Operator (liste et 404) ; partagé, il devient visible.
    #[test]
    fn private_dashboards_follow_the_owner_role_2_41_0() {
        let path = temporary_store("visibility");
        let store = DashboardStore::load(path.clone());
        let created = store
            .create(OwnerRole::Administrator, &body("admin", "private"))
            .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(store.list(OwnerRole::Operator).unwrap(), json!([]));
        assert_eq!(store.get(OwnerRole::Operator, &id).unwrap_err().status, 404);
        assert_eq!(
            store
                .update(
                    OwnerRole::Operator,
                    &id,
                    &json!({"name": "x", "revision": 1})
                )
                .unwrap_err()
                .status,
            404
        );
        let mut shared = body("admin", "shared");
        shared["revision"] = json!(1);
        store
            .update(OwnerRole::Administrator, &id, &shared)
            .unwrap();
        assert_eq!(
            store.list(OwnerRole::Operator).unwrap()[0]["id"],
            id.as_str()
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.2 (CLAUDE1 7416935750 §1) — l'Operator voit le tableau partagé de
    /// l'Administrator mais ne peut ni le modifier ni le rendre privé.
    #[test]
    fn only_the_owner_role_or_an_administrator_writes_2_41_2() {
        let path = temporary_store("owner");
        let store = DashboardStore::load(path.clone());
        let created = store
            .create(OwnerRole::Administrator, &body("admin", "shared"))
            .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let before = fs::read(&path).unwrap();
        let mut hide = body("admin", "private");
        hide["revision"] = json!(1);
        let refused = store.update(OwnerRole::Operator, &id, &hide).unwrap_err();
        assert_eq!((refused.status, refused.code), (403, "DASHBOARD_NOT_OWNER"));
        assert_eq!(fs::read(&path).unwrap(), before, "rien n'est écrit");
        assert_eq!(store.get(OwnerRole::Operator, &id).unwrap(), created);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 — une révision périmée donne 409 et ne change rien ; l'archive
    /// sort le tableau de la liste sans le supprimer.
    #[test]
    fn stale_revision_conflicts_and_archive_keeps_the_dashboard_2_41_0() {
        let path = temporary_store("revision");
        let store = DashboardStore::load(path.clone());
        let created = store
            .create(OwnerRole::Operator, &body("v1", "private"))
            .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let mut v2 = body("v2", "private");
        v2["revision"] = json!(1);
        assert_eq!(
            store.update(OwnerRole::Operator, &id, &v2).unwrap()["revision"],
            2
        );
        let before = fs::read(&path).unwrap();
        let conflict = store.update(OwnerRole::Operator, &id, &v2).unwrap_err();
        assert_eq!(
            (conflict.status, conflict.code),
            (409, "DASHBOARD_REVISION_CONFLICT")
        );
        assert_eq!(fs::read(&path).unwrap(), before, "rien n'est écrit");
        let mut archived = body("v2", "private");
        archived["revision"] = json!(2);
        archived["archived"] = json!(true);
        store.update(OwnerRole::Operator, &id, &archived).unwrap();
        assert_eq!(store.list(OwnerRole::Operator).unwrap(), json!([]));
        assert_eq!(
            store.get(OwnerRole::Operator, &id).unwrap()["archived"],
            true
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 — la validation : KPI inconnu, clé inconnue, 25 widgets, 501
    /// tranches, mise en page hors grille.
    #[test]
    fn dashboard_bodies_are_validated_2_41_0() {
        let path = temporary_store("validation");
        let store = DashboardStore::load(path.clone());
        let code = |body: Value| store.create(OwnerRole::Operator, &body).unwrap_err().code;
        let mut unknown_kpi = body("x", "private");
        unknown_kpi["widgets"][0]["kpi"] = json!("kpi.unknown");
        assert_eq!(code(unknown_kpi), "KPI_UNKNOWN");
        // 2.44.0 — un code `computed` du catalogue est accepté ; un code
        // `not_computed` ne sert aucune valeur : refusé.
        let mut not_computed = body("x", "private");
        // 2.59.0 — APP_WEB est calculé : APP_VPN reste `not_computed`.
        // 2.67.0 — APP_VPN est calculé : PLT_UNKNOWN_TRAFFIC_SHARE reste
        // `not_computed`.
        not_computed["widgets"][0]["kpi"] = json!("PLT_UNKNOWN_TRAFFIC_SHARE");
        assert_eq!(code(not_computed), "KPI_UNKNOWN");
        let mut unknown_key = body("x", "private");
        unknown_key["owner_role"] = json!("administrator");
        assert_eq!(code(unknown_key), "DASHBOARD_FIELD_UNKNOWN");
        let mut widget_key = body("x", "private");
        widget_key["widgets"][0]["filters"] = json!({"imsi": "x"});
        assert_eq!(code(widget_key), "DASHBOARD_FIELD_UNKNOWN");
        let mut many = body("x", "private");
        many["widgets"] = Value::Array(vec![widget("kpi.sessions.total"); 25]);
        assert_eq!(code(many), "DASHBOARD_TOO_MANY_WIDGETS");
        let mut buckets = body("x", "private");
        buckets["widgets"][0]["window_s"] = json!(501 * 60);
        assert_eq!(code(buckets), "KPI_TOO_MANY_BUCKETS");
        let mut layout = body("x", "private");
        layout["widgets"][0]["layout"]["x"] = json!(8);
        assert_eq!(code(layout), "DASHBOARD_LAYOUT_INVALID");
        let mut revision_on_create = body("x", "private");
        revision_on_create["revision"] = json!(1);
        assert_eq!(code(revision_on_create), "DASHBOARD_FIELD_UNKNOWN");
        assert!(!path.exists(), "rien n'est écrit");
        let mut by_code = body("x", "private");
        by_code["widgets"][0]["kpi"] = json!("NR_DATA_DROP_RATE");
        assert!(store.create(OwnerRole::Operator, &by_code).is_ok());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 (CLAUDE1 7416657441 §3) — un magasin qui cite un KPI retiré se
    /// relit en entier ; le widget est marqué `kpi_available: false`.
    #[test]
    fn a_removed_kpi_is_marked_not_rejected_2_41_0() {
        let path = temporary_store("removed-kpi");
        fs::write(
            &path,
            serde_json::to_vec(&json!({"schema_version": 1, "dashboards": [{
                "id": "00000000-0000-4000-8000-000000000001", "name": "old",
                "description": "", "visibility": "shared", "owner_role": "operator",
                "archived": false, "revision": 3, "created_at_ns": "1", "updated_at_ns": "2",
                "widgets": [widget("kpi.retired"), widget("kpi.sessions.total")]
            }]}))
            .unwrap(),
        )
        .unwrap();
        let store = DashboardStore::load(path.clone());
        let served = store
            .get(OwnerRole::Operator, "00000000-0000-4000-8000-000000000001")
            .unwrap();
        assert_eq!(served["widgets"][0]["kpi_available"], false);
        assert_eq!(served["widgets"][1]["kpi_available"], true);
        assert_eq!(
            store
                .list(OwnerRole::Operator)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 (CLAUDE1 7416657441 §5) — un échec d'écriture rend 503, laisse
    /// l'ancien fichier et la mémoire intacts, et ne laisse aucun temporaire.
    /// Un fichier illisible n'est jamais écrasé.
    #[test]
    fn write_failures_and_unreadable_files_leave_the_store_intact_2_41_0() {
        let path = temporary_store("write-failure");
        let store = DashboardStore::load(path.clone());
        store
            .create(OwnerRole::Operator, &body("kept", "private"))
            .unwrap();
        let before = fs::read(&path).unwrap();
        store
            .fail_next_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = store
            .create(OwnerRole::Operator, &body("lost", "private"))
            .unwrap_err();
        assert_eq!(
            (failed.status, failed.code),
            (503, "DASHBOARD_STORE_WRITE_FAILED")
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            files_in(&path),
            vec!["dashboards.json".to_owned()],
            "aucun temporaire"
        );
        assert_eq!(
            store
                .list(OwnerRole::Operator)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        fs::write(&path, b"{ not json").unwrap();
        let unreadable = DashboardStore::load(path.clone());
        assert_eq!(
            unreadable.list(OwnerRole::Operator).unwrap_err().status,
            503
        );
        assert_eq!(
            unreadable
                .create(OwnerRole::Operator, &body("x", "private"))
                .unwrap_err()
                .code,
            "DASHBOARD_STORE_UNREADABLE"
        );
        assert_eq!(fs::read(&path).unwrap(), b"{ not json", "jamais écrasé");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.41.0 (CLAUDE1 7416657441 §4) — 200 tableaux actifs au plus ;
    /// archiver libère une place.
    #[test]
    fn active_limit_counts_unarchived_dashboards_2_41_0() {
        let path = temporary_store("limit");
        let dashboards: Vec<Value> = (0..MAX_ACTIVE)
            .map(|index| {
                json!({"id": format!("00000000-0000-4000-8000-{index:012}"), "name": "n",
                       "description": "", "visibility": "private", "owner_role": "operator",
                       "archived": false, "revision": 1, "created_at_ns": "1",
                       "updated_at_ns": "1", "widgets": []})
            })
            .collect();
        fs::write(
            &path,
            serde_json::to_vec(&json!({"schema_version": 1, "dashboards": dashboards})).unwrap(),
        )
        .unwrap();
        let store = DashboardStore::load(path.clone());
        assert_eq!(
            store
                .create(OwnerRole::Operator, &body("x", "private"))
                .unwrap_err()
                .code,
            "DASHBOARD_LIMIT"
        );
        let archive = json!({"name": "n", "revision": 1, "archived": true});
        store
            .update(
                OwnerRole::Operator,
                "00000000-0000-4000-8000-000000000000",
                &archive,
            )
            .unwrap();
        store
            .create(OwnerRole::Operator, &body("x", "private"))
            .unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

#[cfg(test)]
mod visual_contract_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn widget() -> Value {
        let series = |id: &str, kpi: &str, axis: &str, kind: &str| json!({
            "id": id, "kpi": kpi, "alias": "", "color": "#0E7490", "kind":kind,
            "axis":axis, "visible":true, "dash":"solid", "width":1.75, "opacity":1,
            "pointSize":3, "pointShape":"circle", "barWidth":0.65
        });
        let axis = json!({"title":"","min":null,"max":null,"decimals":2,"logarithmic":false});
        json!({
            "kpi":"kpi.sessions.total","title":"Network","window_s":86400,"step_s":300,
            "layout":{"x":0,"y":0,"w":6,"h":5},
            "graph":{"id":"3f499ffe-4752-4c5d-8497-99c6b232480a","kind":"cartesian",
                "series":[series("3f499ffe-4752-4c5d-8497-99c6b232480b","kpi.sessions.total","left","line"),
                          series("3f499ffe-4752-4c5d-8497-99c6b232480c","kpi.sessions.failed","left","bar"),
                          series("3f499ffe-4752-4c5d-8497-99c6b232480d","kpi.sessions.failure_ratio","right","points")],
                "axes":{"left":axis,"right":axis},
                "time":{"mode":"absolute","from":"2026-01-01T10:00:00.000Z","to":"2026-01-02T10:00:00.000Z","zone":"UTC"},
                "aggregation":"1d","showTitle":true,"legend":true,"grid":true,"tooltip":true,"thresholds":[]}
        })
    }

    #[test]
    fn mixed_dashboard_reopens_and_requires_mixed_client_to_write() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "oiran-mixed-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("dashboards.json");
        let store = DashboardStore::load(path.clone());
        let separator = json!({
            "kpi":"","title":"","window_s":3600,"step_s":900,
            "layout":{"x":0,"y":0,"w":12,"h":1},
            "content":{"type":"separator","id":"3f499ffe-4752-4c5d-8497-99c6b232480a","color":"#0E7490",
                       "line":"dashed","thickness":2,"width":100,"align":"center","before":3,"after":3,"opacity":1}
        });
        let saved = store.create(OwnerRole::Operator,&json!({
            "name":"Mixed","visual":{"columns":2},"widgets":[separator.clone()]
        })).unwrap();
        let id = saved["id"].as_str().unwrap();
        let reopened = DashboardStore::load(path);
        let restored = reopened.get(OwnerRole::Operator,id).unwrap();
        assert_eq!(restored["widgets"][0]["content"],separator["content"]);
        assert_eq!(restored["widgets"][0]["layout"],separator["layout"]);
        assert_eq!(reopened.update(OwnerRole::Operator,id,&json!({
            "name":"Old client","visual":{},"widgets":[],"revision":saved["revision"]
        })).unwrap_err().status,409);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mixed_widget_content_round_trips_and_rejects_invalid_fields() {
        let header = json!({
            "type":"header","id":"3f499ffe-4752-4c5d-8497-99c6b232480a","text":"Network",
            "subtitle":"Daily","size":18,"weight":600,"icon":true,"background":false,
            "border":true,"padding":12,"align":"left","color":"#0E7490"
        });
        let mut input = json!({
            "kpi":"","title":"","window_s":3600,"step_s":900,
            "layout":{"x":0,"y":0,"w":12,"h":2},"content":header
        });
        assert_eq!(validate_widget(&input).unwrap()["content"], header);
        input["content"]["script"] = json!("invalid");
        assert_eq!(validate_widget(&input).unwrap_err().status,400);
        input["content"] = json!({"type":"value","id":"3f499ffe-4752-4c5d-8497-99c6b232480b",
            "range":{"mode":"relative","minutes":60,"zone":"UTC"},"precision":2,
            "align":"left","color":"","size":20,"icon":false,"unit":true,"background":true,
            "border":true,"trend":"none","desired":"increase","reduction":"sum"});
        input["kpi"] = json!("kpi.sessions.failure_ratio");
        assert_eq!(validate_widget(&input).unwrap_err().status,400);
        input["kpi"] = json!("kpi.sessions.total");
        assert_eq!(validate_widget(&input).unwrap()["content"],input["content"]);
    }

    /// 2.59.11 (ordre Sadok OIRAN-POLARIS #14 7514191787, contrat relevé par
    /// CLAUDE1 7514172735 et CLAUDE2 7514201437) — l'éditeur de widgets de la
    /// Web 2.10.82 (commits Lovable) écrit de nouveaux champs de contenu et
    /// des bornes élargies. Un contenu par type, portant chaque champ à la
    /// borne MAXIMALE de l'éditeur, doit faire l'aller-retour ; avant 2.59.11,
    /// le serveur répondait 400 et le tableau n'était pas enregistré.
    #[test]
    fn widget_content_written_by_the_lovable_editor_round_trips_2_59_11() {
        let box_fields = json!({"valign":"bottom","backgroundColor":"#112233","borderColor":"#445566","borderWidth":6,"radius":24});
        let with_box = |mut content: Value| {
            for (key, value) in box_fields.as_object().unwrap() { content[key] = value.clone(); }
            content
        };
        let header = with_box(json!({
            "type":"header","id":"3f499ffe-4752-4c5d-8497-99c6b232480a","text":"Network","subtitle":"Daily",
            "size":40,"weight":700,"icon":true,"iconName":"gauge","iconSize":40,"iconColor":"#0E7490",
            "subtitleSize":24,"subtitleWeight":700,"subtitleColor":"#0E7490","gap":32,"before":40,"after":40,
            "background":true,"border":true,"padding":48,"align":"right","color":"#0E7490"
        }));
        let text = with_box(json!({
            "type":"text","id":"3f499ffe-4752-4c5d-8497-99c6b232480b","title":"Notes","text":"Line",
            "size":28,"weight":700,"lineHeight":2.4,"span":12,"background":true,"border":true,"padding":48,
            "align":"center","color":""
        }));
        let value = with_box(json!({
            "type":"value","id":"3f499ffe-4752-4c5d-8497-99c6b232480c",
            "range":{"mode":"relative","minutes":60,"zone":"UTC"},"precision":6,"size":56,"weight":700,
            "align":"left","color":"","icon":true,"unit":true,"background":true,"border":true,
            "trend":"none","desired":"increase","reduction":"latest"
        }));
        for (kpi, content) in [("", header), ("", text), ("kpi.sessions.total", value)] {
            let input = json!({
                "kpi":kpi,"title":"","window_s":3600,"step_s":900,
                "layout":{"x":0,"y":0,"w":12,"h":2},"content":content
            });
            let saved = validate_widget(&input).unwrap_or_else(|error| panic!("{}: {:?}", content["type"], error.message));
            assert_eq!(saved["content"], content);
        }
    }

    /// 2.59.11 (arbitrage cœur OIRAN-POLARIS #14 7514443948) — le contrat
    /// reste FERMÉ : une garde négative par nouvelle borne. Contenu de base
    /// valide par type ; on n'y change qu'UN champ, hors de la borne de
    /// l'éditeur, et le serveur doit répondre 400.
    fn refused_2_59_11(kind: &str, key: &str, bad: Value) {
        let (kpi, mut content) = match kind {
            "header" => ("", json!({"type":"header","id":"3f499ffe-4752-4c5d-8497-99c6b232480a","text":"Network","subtitle":"Daily",
                "size":18,"weight":600,"icon":true,"background":false,"border":true,"padding":12,"align":"left","color":"#0E7490"})),
            "text" => ("", json!({"type":"text","id":"3f499ffe-4752-4c5d-8497-99c6b232480b","title":"Notes","text":"Line",
                "size":13,"background":false,"border":false,"padding":12,"align":"left","color":""})),
            _ => ("kpi.sessions.total", json!({"type":"value","id":"3f499ffe-4752-4c5d-8497-99c6b232480c",
                "range":{"mode":"relative","minutes":60,"zone":"UTC"},"precision":2,"size":23,"align":"left","color":"",
                "icon":false,"unit":true,"background":true,"border":true,"trend":"none","desired":"increase","reduction":"latest"})),
        };
        let input = |content: &Value| json!({"kpi":kpi,"title":"","window_s":3600,"step_s":900,
            "layout":{"x":0,"y":0,"w":12,"h":2},"content":content});
        assert!(validate_widget(&input(&content)).is_ok(), "{kind} base content is valid");
        content[key] = bad.clone();
        assert_eq!(validate_widget(&input(&content)).map(|_| ()).unwrap_err().status, 400, "{kind}.{key}={bad} must be refused");
    }

    #[test]
    fn widget_content_refuses_valign_outside_top_center_bottom_2_59_11() {
        refused_2_59_11("header", "valign", json!("middle"));
    }

    #[test]
    fn widget_content_refuses_icon_name_outside_header_icons_2_59_11() {
        refused_2_59_11("header", "iconName", json!("skull"));
    }

    #[test]
    fn widget_content_refuses_header_weight_800_2_59_11() {
        refused_2_59_11("header", "weight", json!(800));
    }

    #[test]
    fn widget_content_refuses_subtitle_weight_450_2_59_11() {
        refused_2_59_11("header", "subtitleWeight", json!(450));
    }

    #[test]
    fn widget_content_refuses_text_weight_800_2_59_11() {
        refused_2_59_11("text", "weight", json!(800));
    }

    #[test]
    fn widget_content_refuses_value_weight_800_2_59_11() {
        refused_2_59_11("value", "weight", json!(800));
    }

    #[test]
    fn widget_content_refuses_radius_25_2_59_11() {
        refused_2_59_11("header", "radius", json!(25));
    }

    #[test]
    fn widget_content_refuses_border_width_7_2_59_11() {
        refused_2_59_11("header", "borderWidth", json!(7));
    }

    #[test]
    fn widget_content_refuses_border_color_without_hash_2_59_11() {
        refused_2_59_11("header", "borderColor", json!("red"));
    }

    #[test]
    fn widget_content_refuses_background_color_without_hash_2_59_11() {
        refused_2_59_11("header", "backgroundColor", json!("red"));
    }

    #[test]
    fn widget_content_refuses_icon_size_41_2_59_11() {
        refused_2_59_11("header", "iconSize", json!(41));
    }

    #[test]
    fn widget_content_refuses_gap_33_2_59_11() {
        refused_2_59_11("header", "gap", json!(33));
    }

    #[test]
    fn widget_content_refuses_line_height_2_5_2_59_11() {
        refused_2_59_11("text", "lineHeight", json!(2.5));
    }

    #[test]
    fn widget_content_refuses_header_size_41_2_59_11() {
        refused_2_59_11("header", "size", json!(41));
    }

    #[test]
    fn widget_content_refuses_subtitle_size_25_2_59_11() {
        refused_2_59_11("header", "subtitleSize", json!(25));
    }

    #[test]
    fn widget_content_refuses_header_padding_49_2_59_11() {
        refused_2_59_11("header", "padding", json!(49));
    }

    #[test]
    fn widget_content_refuses_text_size_29_2_59_11() {
        refused_2_59_11("text", "size", json!(29));
    }

    #[test]
    fn widget_content_refuses_text_padding_49_2_59_11() {
        refused_2_59_11("text", "padding", json!(49));
    }

    #[test]
    fn widget_content_refuses_value_size_57_2_59_11() {
        refused_2_59_11("value", "size", json!(57));
    }

    #[test]
    fn widget_content_refuses_unknown_field_2_59_11() {
        refused_2_59_11("header", "script", json!("x"));
    }

    #[test]
    fn dimensional_chart_settings_round_trip() {
        let mut input = widget();
        let kpi = json!("user:3f499ffe-4752-4c5d-8497-99c6b232480a");
        input["kpi"] = kpi.clone();
        let graph = &mut input["graph"];
        graph["series"].as_array_mut().unwrap().truncate(1);
        graph["series"][0]["kpi"] = kpi;
        graph["dimensions"] = json!(["cause", "cell_id"]);
        graph["dimensionDisplay"] = json!("percent-bars");
        assert_eq!(validate_widget(&input).unwrap()["graph"], input["graph"]);
        input["graph"]["dimensions"] = json!(["cause", "cause"]);
        assert_eq!(validate_widget(&input).unwrap_err().status, 400);
    }

    #[test]
    fn numeric_axis_requires_aligned_buckets_and_scatter_series() {
        let mut input = widget();
        let id = input["graph"]["series"][0]["id"].clone();
        input["graph"]["xSeries"] = id;
        input["graph"]["series"][1]["kind"] = json!("points");
        assert_eq!(validate_widget(&input).unwrap()["graph"], input["graph"]);
        input["graph"]["series"][1]["aggregation"] = json!("1h");
        assert_eq!(validate_widget(&input).unwrap_err().status, 400);
    }

    #[test]
    fn advanced_chart_settings_round_trip_and_reject_invalid_styles() {
        let mut input = widget();
        let graph = &mut input["graph"];
        graph["crosshair"] = json!(false);
        graph["refreshSeconds"] = json!(60);
        graph["histogram"] = json!({"bins": 9, "percent": true});
        graph["series"][0]["kind"] = json!("area-points");
        graph["series"][0]["areaOpacity"] = json!(0.15);
        graph["series"][0]["areaColor"] = json!("#0E7490");
        graph["series"][0]["areaBorder"] = json!(false);
        graph["series"][1]["kind"] = json!("step");
        graph["series"][1]["barRadius"] = json!(3);
        graph["series"][1]["maxBarWidth"] = json!(34);
        graph["series"][1]["barLabels"] = json!(true);
        assert_eq!(validate_widget(&input).unwrap()["graph"], input["graph"]);
        input["graph"]["histogram"]["width"] = json!(2);
        assert_eq!(validate_widget(&input).unwrap_err().status, 400);
        input["graph"]["histogram"] = json!({"bins": 8});
        input["graph"]["series"][0]["areaOpacity"] = json!(1.1);
        assert_eq!(validate_widget(&input).unwrap_err().status, 400);
    }

    /// 2.59.5 (relecture CLAUDE1 OIRAN-POLARIS #14 7485895555 §2) —
    /// `kpi.causes.top` s'affiche aussi en graphique cartésien, seul dans
    /// son graphique comme en camembert, anneau ou tableau.
    #[test]
    fn causes_top_is_a_single_series_cartesian_graph_2_59_5() {
        let mut input = widget();
        input["kpi"] = json!("kpi.causes.top");
        let mut series = input["graph"]["series"][0].clone();
        series["kpi"] = json!("kpi.causes.top");
        series["kind"] = json!("bar");
        input["graph"]["series"] = json!([series.clone()]);
        assert_eq!(validate_widget(&input).unwrap()["graph"]["kind"], "cartesian");
        let mut other = input["graph"]["series"][0].clone();
        other["id"] = json!("3f499ffe-4752-4c5d-8497-99c6b232480e");
        other["kpi"] = json!("kpi.sessions.total");
        input["graph"]["series"] = json!([series, other]);
        assert_eq!(validate_widget(&input).unwrap_err().status, 400);
    }

    #[test]
    fn visual_axes_reject_counts_mixed_with_milliseconds() {
        let mut graph = widget();
        graph["graph"]["series"].as_array_mut().unwrap().truncate(2);
        graph["graph"]["series"][1]["kpi"] = json!("kpi.pdu.setup_ms");
        assert_eq!(validate_widget(&graph).unwrap_err().status, 400);
        graph["graph"]["series"][1]["axis"] = json!("right");
        assert!(validate_widget(&graph).is_ok());
    }

    /// 2.54.0 (CLAUDE1 OIRAN-POLARIS #14 7444442744) — seconds and means per
    /// flow never share an axis with a count; a `*.by_cause` KPI is refused
    /// in a graph series.
    #[test]
    fn visual_axes_separate_seconds_and_per_flow_from_counts_2_54_0() {
        for other in [
            "kpi.sessions.duration_s",
            "kpi.call.duration_s",
            "kpi.transport.tcp.zero_window_per_flow",
        ] {
            let mut graph = widget();
            graph["graph"]["series"].as_array_mut().unwrap().truncate(2);
            graph["graph"]["series"][1]["kpi"] = json!(other);
            assert_eq!(validate_widget(&graph).unwrap_err().status, 400, "{other}");
            graph["graph"]["series"][1]["axis"] = json!("right");
            assert!(validate_widget(&graph).is_ok(), "{other}");
        }
        let mut graph = widget();
        graph["graph"]["series"].as_array_mut().unwrap().truncate(2);
        graph["graph"]["series"][1]["kpi"] = json!("kpi.release.nr.by_cause");
        graph["graph"]["series"][1]["axis"] = json!("right");
        assert_eq!(validate_widget(&graph).unwrap_err().status, 400);
    }

    #[test]
    fn visual_palette_accepts_tokens_and_rejects_unknown_names() {
        let mut graph = widget();
        graph["graph"]["series"][0]["color"] = json!("kpi-accent");
        assert!(validate_widget(&graph).is_ok());
        graph["graph"]["series"][0]["color"] = json!("untrusted-token");
        assert!(validate_widget(&graph).is_err());
    }

    #[test]
    fn deleted_dashboard_stays_absent_after_reloading_the_store() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "oiran-delete-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("dashboards.json");
        let store = DashboardStore::load(path.clone());
        let mut visual_widget = widget();
        let graph = visual_widget["graph"].as_object_mut().unwrap();
        graph.insert("xGrid".into(), json!(true));
        graph.insert("showThresholds".into(), json!(false));
        graph.insert("seriesLabels".into(), json!(true));
        graph.insert("showCurrent".into(), json!(true));
        let created = store.create(OwnerRole::Operator, &json!({
            "name":"Visual selection", "widgets":[visual_widget.clone()], "visual":{}
        })).unwrap();
        let id = created["id"].as_str().unwrap();
        assert_eq!(created["widgets"][0]["graph"], visual_widget["graph"]);
        let backup_path = store.deleted_store_path();
        fs::write(&backup_path, b"broken recovery store").unwrap();
        let blocked = store.delete(OwnerRole::Operator, id, &json!({"revision":1})).unwrap_err();
        assert_eq!(blocked.code, "DASHBOARD_DELETE_BACKUP_UNAVAILABLE");
        assert!(store.get(OwnerRole::Operator, id).is_ok());
        fs::remove_file(&backup_path).unwrap();
        store.delete(OwnerRole::Operator, id, &json!({"revision":1})).unwrap();
        drop(store);
        let reopened = DashboardStore::load(path);
        assert!(reopened.list(OwnerRole::Operator).unwrap().as_array().unwrap().is_empty());
        assert_eq!(reopened.get(OwnerRole::Operator, id).unwrap_err().status,404);
        let backup = parse_document(&fs::read(&backup_path).unwrap()).unwrap();
        assert_eq!(backup.len(), 1);
        assert_eq!(backup[0]["id"], id);
        assert_eq!(backup[0]["widgets"][0]["graph"], visual_widget["graph"]);
        assert!(backup[0]["deleted_at_ns"].as_str().is_some());
        assert_eq!(fs::metadata(backup_path).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn visual_graph_display_settings_round_trip() {
        let options = [
            ("xGrid", true),
            ("showThresholds", false),
            ("seriesLabels", true),
            ("showCurrent", true),
        ];
        for (field, value) in options {
            let mut input = widget();
            input["graph"][field] = json!(value);
            let validated = validate_widget(&input).expect(field);
            assert_eq!(validated["graph"][field], json!(value));
            input["graph"][field] = json!("invalid");
            assert!(validate_widget(&input).is_err(), "{field} accepts a non-Boolean");
        }
    }

    #[test]
    fn visual_widgets_persist_and_old_client_cannot_erase_them() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("oiran-visual-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let path = dir.join("dashboards.json");
        let store = DashboardStore::load(path.clone());
        let graph = widget();
        let visual = json!({"aggregation":"1M","time":{"mode":"relative","minutes":1440,"zone":"UTC"}});
        let created = store.create(OwnerRole::Operator, &json!({"name":"Network view","widgets":[graph],"visual":visual})).unwrap();
        drop(store);
        let id = created["id"].as_str().unwrap();
        let store = DashboardStore::load(path);
        assert_eq!(store.get(OwnerRole::Operator, id).unwrap()["widgets"][0]["graph"], graph["graph"]);
        assert_eq!(store.get(OwnerRole::Operator, id).unwrap()["visual"], visual);
        let old = store.update(OwnerRole::Operator, id, &json!({"name":"Network view","revision":1,"widgets":[]})).unwrap_err();
        assert_eq!(old.code, "DASHBOARD_VISUAL_CLIENT_REQUIRED");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn visual_graphs_validate_axes_overlap_and_identity_strings() {
        let mut graph = widget();
        assert!(validate_widget(&graph).is_ok());
        graph["graph"]["series"][2]["axis"] = json!("left");
        assert!(validate_widget(&graph).is_err());
        let mut graph = widget();
        graph["graph"]["series"][2]["alias"] = json!("123456789012345");
        assert!(validate_widget(&graph).is_err());
        let mut second = widget();
        second["graph"]["id"] = json!("3f499ffe-4752-4c5d-8497-99c6b232480f");
        assert!(validate(
            &json!({"name":"Invalid overlap","widgets":[widget(),second]}),
            false,
            &UserKpiUnits::new()
        )
        .is_err());
    }
}
