//! 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §7, contrat CLAUDE2 7465468506)
//! — requêtes enregistrées côté serveur, sur le modèle des Dashboards et des
//! KPI utilisateur.
//!
//! - **Propriétaire** : un rôle (`owner_role`) tant que la connexion par
//!   utilisateur (§6) n'est pas posée. `private` = rôle propriétaire +
//!   Administrator ; `shared` = Operator et Administrator. Le Viewer ne lit
//!   rien (401, côté route).
//! - **Corps** : `query` est un corps de `POST /sessions/filter`, validé par
//!   le même désérialiseur (côté route) ; une clé inconnue est refusée.
//! - **Aucune identité** (option prudente) : le critère `identity` (valeur
//!   brute hachée à la volée par `/sessions/filter`, jamais stockée) est
//!   refusé, comme toute chaîne qui ressemble à une identité d'abonné ou à un
//!   pseudonyme `psn-…` (`dashboards::text_has_identity`) :
//!   `SAVED_QUERY_IDENTITY_FORBIDDEN`. `cursor` (une page) est refusé.
//! - **Fichier** : JSON `{schema_version, queries}`, 0600, écrit de façon
//!   atomique ; un fichier illisible n'est jamais écrasé (503). DELETE garde
//!   une copie de récupération (`<magasin>.deleted`, 0600).

use crate::dashboards::{self, DashboardError, OwnerRole};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

pub(crate) const SCHEMA_VERSION: u64 = 1;
/// Requêtes par rôle propriétaire (par utilisateur une fois le §6 posé).
pub(crate) const MAX_PER_OWNER: usize = 200;
pub(crate) const MAX_TOTAL: usize = 1_000;
pub(crate) const MAX_QUERY_BYTES: usize = 16 * 1024;
pub(crate) const MAX_BODY_BYTES: usize = 32 * 1024;
pub(crate) const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 80;
const MAX_DESCRIPTION_CHARS: usize = 500;

/// Les clés d'un corps de `/sessions/filter` qu'une requête enregistrée peut
/// porter (`identity` et `cursor` exclus).
pub(crate) const QUERY_KEYS: &[&str] = &[
    "messages",
    "causes",
    "failures_only",
    "limit",
    "columns",
    "technologies",
    "dataset_kinds",
    "states",
    "correlation_statuses",
    "criteria",
    "combinator",
    "network_elements",
    "time_window",
    "run_id",
    "search",
];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn error(status: u16, code: &'static str, message: impl Into<String>) -> DashboardError {
    DashboardError {
        status,
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> DashboardError {
    error(400, "SAVED_QUERY_INVALID", message)
}

fn not_found() -> DashboardError {
    error(
        404,
        "SAVED_QUERY_NOT_FOUND",
        "no visible saved query with this id",
    )
}

fn identity_forbidden() -> DashboardError {
    error(
        400,
        "SAVED_QUERY_IDENTITY_FORBIDDEN",
        "a saved query never holds a subscriber identity nor a pseudonym",
    )
}

enum StoreState {
    Ready(Vec<Value>),
    Unreadable,
}

pub(crate) struct SavedQueryStore {
    path: PathBuf,
    state: Mutex<StoreState>,
}

fn parse_document(bytes: &[u8]) -> Option<Vec<Value>> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    if document["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return None;
    }
    document["queries"].as_array().cloned()
}

fn is_visible(query: &Value, role: OwnerRole) -> bool {
    match role {
        OwnerRole::Administrator => true,
        OwnerRole::Operator => query["visibility"] == "shared" || query["owner_role"] == "operator",
    }
}

fn can_write(query: &Value, role: OwnerRole) -> bool {
    match role {
        OwnerRole::Administrator => true,
        OwnerRole::Operator => query["owner_role"] == "operator",
    }
}

/// 2.59.0-r1 (FAIL de contrat CLAUDE3 OIRAN-POLARIS #14 7466728150, CLAUDE1
/// 7466740385) — la garde anti-identité suit le schéma de `/sessions/filter`
/// au lieu d'un motif aveugle (qui refusait une borne de période en
/// nanosecondes, une IP ou un TEID de 10 chiffres et plus) :
/// - `time_window.from` / `to` : une borne en nanosecondes (chiffres seuls)
///   passe ; toute autre forme est refusée ;
/// - `criteria[]` : un critère dont le `param_path` désigne une identité
///   (IMSI, SUPI, SUCI, MSISDN, GPSI, IMEI, PEI, TMSI, GUTI, pseudonyme) est
///   refusé quelle que soit sa valeur ; ailleurs, une IP, un TEID ou un SEID
///   passent ;
/// - `search`, `run_id` : préfixes d'identité et `psn-…` refusés, ainsi
///   qu'une suite de 14 à 16 chiffres (longueur d'un IMSI ou d'un IMEI) ; un
///   horodatage (13 ou 19 chiffres) passe ;
/// - toute autre chaîne (clés comprises) : préfixes d'identité et `psn-…`.
fn holds_identity(query: &Map<String, Value>) -> Result<bool, DashboardError> {
    for (key, value) in query {
        let found = match key.as_str() {
            // MUTATION 2.59.0-r1 : la période retombe sous le motif aveugle.
            "time_window" => any_string(value, &dashboards::text_has_identity),
            "criteria" => value.as_array().into_iter().flatten().any(|criterion| {
                criterion
                    .get("param_path")
                    .and_then(Value::as_str)
                    .is_some_and(is_identity_path)
                    || any_string(criterion, &|text| has_identity_prefix(text))
            }),
            "search" | "run_id" => any_string(value, &|text| {
                has_identity_prefix(text) || has_identity_length_digits(text)
            }),
            _ => any_string(value, &|text| has_identity_prefix(text)),
        };
        if found || has_identity_prefix(key) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_time_window(value: &Value) -> Result<(), DashboardError> {
    let Some(window) = value.as_object() else {
        return Ok(());
    };
    for bound in ["from", "to"] {
        match window.get(bound) {
            None | Some(Value::Null) => {}
            Some(Value::String(text))
                if !text.is_empty()
                    && text.len() <= 20
                    && text.bytes().all(|byte| byte.is_ascii_digit()) => {}
            _ => {
                return Err(invalid(format!(
                    "`query.time_window.{bound}` is a time bound in nanoseconds (digits)"
                )))
            }
        }
    }
    Ok(())
}

/// Un chemin de paramètre qui désigne une identité d'abonné ou d'équipement.
fn is_identity_path(path: &str) -> bool {
    let normalized: String = path
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "imsi",
        "supi",
        "suci",
        "msisdn",
        "gpsi",
        "imei",
        "pei",
        "tmsi",
        "guti",
        "pseudonym",
        "subscriber",
        "identity",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
}

/// Une forme préfixée d'identité (`imsi-`, `msisdn-`…) ou un pseudonyme
/// `psn-` suivi de 32 hexadécimaux.
fn has_identity_prefix(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "imsi-", "imei-", "imeisv-", "msisdn-", "supi-", "suci-", "gpsi-", "pei-", "nai-",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
        || lower.match_indices("psn-").any(|(index, _)| {
            let rest = &lower[index + 4..];
            rest.len() >= 32 && rest[..32].chars().all(|c| c.is_ascii_hexdigit())
        })
}

/// Une suite de 14 à 16 chiffres (séparateurs ` ` `.` `-` tolérés entre
/// eux) : la longueur d'un IMSI ou d'un IMEI / IMEISV.
fn has_identity_length_digits(text: &str) -> bool {
    let mut run = 0usize;
    let ended = |run: usize| (14..=16).contains(&run);
    let mut previous_digit = false;
    for character in text.chars() {
        if character.is_ascii_digit() {
            run += 1;
            previous_digit = true;
        } else if previous_digit && matches!(character, ' ' | '.' | '-') {
            previous_digit = false;
        } else {
            if ended(run) {
                return true;
            }
            run = 0;
            previous_digit = false;
        }
    }
    ended(run)
}

fn any_string(value: &Value, test: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::String(text) => test(text),
        Value::Array(items) => items.iter().any(|item| any_string(item, test)),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, item)| test(key) || any_string(item, test)),
        _ => false,
    }
}

impl SavedQueryStore {
    /// Fichier absent : magasin vide ; illisible : 503 partout, jamais écrasé.
    pub(crate) fn load(path: PathBuf) -> Self {
        let state = match fs::read(&path) {
            Ok(bytes) => match parse_document(&bytes) {
                Some(queries) => StoreState::Ready(queries),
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
        }
    }

    fn with_ready<T>(
        &self,
        f: impl FnOnce(&mut Vec<Value>) -> Result<T, DashboardError>,
    ) -> Result<T, DashboardError> {
        let mut state = lock(&self.state);
        match &mut *state {
            StoreState::Ready(queries) => f(queries),
            StoreState::Unreadable => Err(error(
                503,
                "SAVED_QUERY_STORE_UNREADABLE",
                "the saved query store file cannot be read; it is left untouched",
            )),
        }
    }

    pub(crate) fn list(&self, role: OwnerRole) -> Result<Value, DashboardError> {
        self.with_ready(|queries| {
            Ok(Value::Array(
                queries
                    .iter()
                    .filter(|query| is_visible(query, role))
                    .cloned()
                    .collect(),
            ))
        })
    }

    pub(crate) fn get(&self, role: OwnerRole, id: &str) -> Result<Value, DashboardError> {
        self.with_ready(|queries| {
            queries
                .iter()
                .find(|query| query["id"] == id && is_visible(query, role))
                .cloned()
                .ok_or_else(not_found)
        })
    }

    /// `query_parses` : le désérialiseur de `/sessions/filter` (côté route).
    pub(crate) fn create(
        &self,
        role: OwnerRole,
        body: &Value,
        query_parses: &dyn Fn(&Value) -> bool,
    ) -> Result<Value, DashboardError> {
        let (fields, _) = validate(body, false, query_parses)?;
        self.with_ready(|queries| {
            let owned = queries
                .iter()
                .filter(|query| query["owner_role"] == role.name())
                .count();
            if owned >= MAX_PER_OWNER || queries.len() >= MAX_TOTAL {
                return Err(error(
                    409,
                    "SAVED_QUERY_LIMIT",
                    format!("at most {MAX_PER_OWNER} saved queries per owner, {MAX_TOTAL} in all"),
                ));
            }
            let now = dashboards::now_ns();
            let mut query = fields;
            query.insert("id".into(), Value::String(dashboards::uuid_v4()?));
            query.insert("owner_role".into(), Value::String(role.name().into()));
            query.insert("revision".into(), json!(1));
            query.insert("created_at_ns".into(), Value::String(now.clone()));
            query.insert("updated_at_ns".into(), Value::String(now));
            let query = Value::Object(query);
            let mut next = queries.clone();
            next.push(query.clone());
            self.persist(&next)?;
            *queries = next;
            Ok(query)
        })
    }

    pub(crate) fn update(
        &self,
        role: OwnerRole,
        id: &str,
        body: &Value,
        query_parses: &dyn Fn(&Value) -> bool,
    ) -> Result<Value, DashboardError> {
        let (fields, revision) = validate(body, true, query_parses)?;
        self.with_ready(|queries| {
            let index = queries
                .iter()
                .position(|query| query["id"] == id && is_visible(query, role))
                .ok_or_else(not_found)?;
            if !can_write(&queries[index], role) {
                return Err(error(
                    403,
                    "SAVED_QUERY_NOT_OWNER",
                    "only the owner role or an Administrator can save this query",
                ));
            }
            let current = queries[index]["revision"].as_u64().unwrap_or(0);
            if revision != Some(current) {
                return Err(error(
                    409,
                    "SAVED_QUERY_REVISION_CONFLICT",
                    format!("the query is at revision {current}; reload before saving"),
                ));
            }
            let mut query = fields;
            for key in ["id", "owner_role", "created_at_ns"] {
                query.insert(key.into(), queries[index][key].clone());
            }
            query.insert("revision".into(), json!(current + 1));
            query.insert("updated_at_ns".into(), Value::String(dashboards::now_ns()));
            let query = Value::Object(query);
            let mut next = queries.clone();
            next[index] = query.clone();
            self.persist(&next)?;
            *queries = next;
            Ok(query)
        })
    }

    /// Suppression après copie de récupération (`<magasin>.deleted`, 0600) ;
    /// si la copie échoue, la requête reste.
    pub(crate) fn delete(
        &self,
        role: OwnerRole,
        id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        let revision = body
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("revision"))
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("a query revision is required"))?;
        self.with_ready(|queries| {
            let index = queries
                .iter()
                .position(|query| query["id"] == id && is_visible(query, role))
                .ok_or_else(not_found)?;
            if !can_write(&queries[index], role) {
                return Err(error(
                    403,
                    "SAVED_QUERY_NOT_OWNER",
                    "only the owner role or an Administrator can delete this query",
                ));
            }
            if queries[index]["revision"].as_u64() != Some(revision) {
                return Err(error(
                    409,
                    "SAVED_QUERY_REVISION_CONFLICT",
                    "reload the query before deleting",
                ));
            }
            self.back_up_deleted(&queries[index])?;
            let mut next = queries.clone();
            next.remove(index);
            self.persist(&next)?;
            *queries = next;
            Ok(json!({"id": id, "deleted": true}))
        })
    }

    fn back_up_deleted(&self, query: &Value) -> Result<(), DashboardError> {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".deleted");
        let path = PathBuf::from(path);
        let unavailable = || {
            error(
                503,
                "SAVED_QUERY_DELETE_BACKUP_UNAVAILABLE",
                "the query recovery copy could not be saved",
            )
        };
        let mut records = match fs::read(&path) {
            Ok(bytes) => parse_document(&bytes).ok_or_else(unavailable)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(unavailable()),
        };
        let mut copy = query.clone();
        copy["deleted_at_ns"] = Value::String(dashboards::now_ns());
        records.retain(|record| record["id"] != copy["id"]);
        records.push(copy);
        let bytes = serde_json::to_vec_pretty(
            &json!({"schema_version": SCHEMA_VERSION, "queries": records}),
        )
        .map_err(|_| unavailable())?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(
                409,
                "SAVED_QUERY_DELETE_BACKUP_FULL",
                "the query recovery store is full",
            ));
        }
        dashboards::write_atomic(&path, &bytes, false).map_err(|_| unavailable())
    }

    fn persist(&self, queries: &[Value]) -> Result<(), DashboardError> {
        let bytes = serde_json::to_vec_pretty(
            &json!({"schema_version": SCHEMA_VERSION, "queries": queries}),
        )
        .map_err(|message| error(503, "SAVED_QUERY_STORE_WRITE_FAILED", message.to_string()))?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(
                409,
                "SAVED_QUERY_STORE_FULL",
                format!("the saved query store is limited to {MAX_STORE_BYTES} bytes"),
            ));
        }
        dashboards::write_atomic(&self.path, &bytes, false)
            .map_err(|message| error(503, "SAVED_QUERY_STORE_WRITE_FAILED", message))
    }
}

fn text(
    object: &Map<String, Value>,
    key: &str,
    max_chars: usize,
    required: bool,
) -> Result<Option<String>, DashboardError> {
    match object.get(key) {
        None | Some(Value::Null) if !required => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if (required && trimmed.is_empty())
                || trimmed.chars().count() > max_chars
                || trimmed.chars().any(char::is_control)
            {
                return Err(invalid(format!(
                    "`{key}` is empty, too long or not plain text"
                )));
            }
            if dashboards::text_has_identity(trimmed) {
                return Err(identity_forbidden());
            }
            Ok(Some(trimmed.to_owned()))
        }
        _ => Err(invalid(format!("`{key}` must be a string"))),
    }
}

/// Les champs validés du magasin et la révision d'une mise à jour.
fn validate(
    body: &Value,
    update: bool,
    query_parses: &dyn Fn(&Value) -> bool,
) -> Result<(Map<String, Value>, Option<u64>), DashboardError> {
    let object = body
        .as_object()
        .ok_or_else(|| invalid("the body must be a JSON object"))?;
    let allowed: &[&str] = if update {
        &["name", "description", "visibility", "query", "revision"]
    } else {
        &["name", "description", "visibility", "query"]
    };
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(format!("unknown field `{key}`")));
    }
    let revision = if update {
        Some(
            object
                .get("revision")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("a query revision is required"))?,
        )
    } else {
        None
    };
    let mut fields = Map::new();
    let name = text(object, "name", MAX_NAME_CHARS, true)?.unwrap_or_default();
    fields.insert("name".into(), Value::String(name));
    if let Some(description) = text(object, "description", MAX_DESCRIPTION_CHARS, false)? {
        fields.insert("description".into(), Value::String(description));
    }
    let visibility = match object.get("visibility") {
        None | Some(Value::Null) => "private",
        Some(Value::String(text)) if text == "private" || text == "shared" => text.as_str(),
        _ => return Err(invalid("`visibility` must be one of private, shared")),
    };
    fields.insert("visibility".into(), Value::String(visibility.into()));
    let query = object
        .get("query")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("`query` must be a /sessions/filter body (a JSON object)"))?;
    if query.contains_key("identity") {
        return Err(identity_forbidden());
    }
    if let Some(key) = query.keys().find(|key| !QUERY_KEYS.contains(&key.as_str())) {
        return Err(invalid(format!(
            "`query` holds an unknown or unsaved key `{key}`"
        )));
    }
    let query = Value::Object(query.clone());
    if serde_json::to_vec(&query).map_or(usize::MAX, |bytes| bytes.len()) > MAX_QUERY_BYTES {
        return Err(invalid(format!(
            "`query` is limited to {MAX_QUERY_BYTES} bytes"
        )));
    }
    if holds_identity(query.as_object().expect("query is an object"))? {
        return Err(identity_forbidden());
    }
    if !query_parses(&query) {
        return Err(invalid("`query` is not a valid /sessions/filter body"));
    }
    fields.insert("query".into(), query);
    Ok((fields, revision))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (SavedQueryStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "oiran-saved-queries-{}",
            dashboards::uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("saved_queries.json");
        (SavedQueryStore::load(path.clone()), path)
    }

    fn parses(_: &Value) -> bool {
        true
    }

    /// 2.59.0-r1 (FAIL de contrat CLAUDE3 OIRAN-POLARIS #14 7466728150,
    /// CLAUDE1 7466740385) — les valeurs légitimes du corps de
    /// `/sessions/filter` passent : une période en nanosecondes, un critère
    /// IP, TEID ou SEID, un horodatage dans `search` ; une identité en valeur
    /// d'un critère d'identité, un IMSI dans `search`, un `psn-…` ou une
    /// forme préfixée restent refusés ; une borne qui n'est pas en
    /// nanosecondes est invalide.
    #[test]
    fn legitimate_filter_values_are_saved_and_identities_refused_2_59_0_r1() {
        let (store, path) = store();
        let accepted = [
            json!({"time_window": {"from": "1765000000000000000", "to": "1765003600000000000"}}),
            json!({"criteria": [{"interface": "N3", "message": "Traffic flow",
                                 "param_path": "ue_ip", "op": "eq", "value": "10.200.100.123"}]}),
            json!({"criteria": [{"interface": "S11", "message": "CreateSessionRequest",
                                 "param_path": "teid", "op": "in",
                                 "values": ["4294967295", "1234567890"]}]}),
            json!({"criteria": [{"interface": "N4", "message": "PFCP Session Establishment Request",
                                 "param_path": "seid", "op": "eq", "value": "18446744073709551615"}]}),
            json!({"search": "1765000000000", "run_id": "run-1765000000000000000"}),
        ];
        for query in accepted {
            let body = json!({"name": "ordinaire", "query": query});
            assert!(
                store.create(OwnerRole::Operator, &body, &parses).is_ok(),
                "{body}"
            );
        }
        let refused = [
            json!({"criteria": [{"message": "Registration Request", "param_path": "supi",
                                 "op": "eq", "value": "001010123456789"}]}),
            json!({"criteria": [{"message": "Registration Request",
                                 "param_path": "msisdn_pseudonym", "op": "eq", "value": "x"}]}),
            json!({"search": "001010123456789"}),
            json!({"search": "490154203237518 0"}),
            json!({"search": "psn-0123456789abcdef0123456789abcdef"}),
            json!({"messages": [{"interface": "N2", "message": "msisdn-33600000001"}]}),
        ];
        for query in refused {
            let body = json!({"name": "identité", "query": query});
            assert_eq!(
                store
                    .create(OwnerRole::Operator, &body, &parses)
                    .unwrap_err()
                    .code,
                "SAVED_QUERY_IDENTITY_FORBIDDEN",
                "{body}"
            );
        }
        for window in [
            json!({"from": "2026-12-06"}),
            json!({"to": 1765000000000000000u64}),
        ] {
            let body = json!({"name": "x", "query": {"time_window": window}});
            assert_eq!(
                store
                    .create(OwnerRole::Operator, &body, &parses)
                    .unwrap_err()
                    .code,
                "SAVED_QUERY_INVALID",
                "{body}"
            );
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §7) — création, lecture
    /// par rôle, révision, suppression avec copie de récupération ; refus
    /// d'une identité (brute, `imsi-…` ou pseudonyme), du critère `identity`,
    /// d'une clé inconnue et d'un corps que le désérialiseur refuse.
    #[test]
    fn saved_queries_are_stored_per_role_without_identity_2_59_0() {
        let (store, path) = store();
        let body = json!({"name": "Échecs N2", "visibility": "private",
                          "query": {"failures_only": true,
                                    "messages": [{"interface": "N2",
                                                  "message": "UEContextReleaseRequest"}]}});
        let created = store.create(OwnerRole::Operator, &body, &parses).unwrap();
        assert_eq!(created["owner_role"], "operator");
        assert_eq!(created["revision"], 1);
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(
            store
                .list(OwnerRole::Operator)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list(OwnerRole::Administrator)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Une requête privée d'un Administrator n'est pas vue par un Operator.
        store
            .create(OwnerRole::Administrator, &body, &parses)
            .unwrap();
        assert_eq!(
            store
                .list(OwnerRole::Operator)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Révision.
        let mut update = body.clone();
        update["revision"] = json!(1);
        update["visibility"] = json!("shared");
        assert_eq!(
            store
                .update(OwnerRole::Operator, &id, &update, &parses)
                .unwrap()["revision"],
            2
        );
        assert_eq!(
            store
                .update(OwnerRole::Operator, &id, &update, &parses)
                .unwrap_err()
                .code,
            "SAVED_QUERY_REVISION_CONFLICT"
        );
        // Le fichier est relu à l'identique, 0600.
        let reloaded = SavedQueryStore::load(path.clone());
        assert_eq!(
            reloaded.get(OwnerRole::Operator, &id).unwrap()["revision"],
            2
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Aucune identité, à aucune profondeur ; ni `identity`, ni `cursor`.
        for query in [
            json!({"identity": {"role": "supi_or_imsi", "value": "x"}}),
            json!({"search": "001010123456789"}),
            json!({"criteria": [{"message": "Registration Request",
                                 "param_path": "supi", "op": "eq",
                                 "value": "imsi-001010123456789"}]}),
            json!({"search": "psn-0123456789abcdef0123456789abcdef"}),
        ] {
            let body = json!({"name": "x", "query": query});
            assert_eq!(
                store
                    .create(OwnerRole::Operator, &body, &parses)
                    .unwrap_err()
                    .code,
                "SAVED_QUERY_IDENTITY_FORBIDDEN",
                "{body}"
            );
        }
        for body in [
            json!({"name": "x", "query": {"cursor": "abc"}}),
            json!({"name": "x", "query": {"unknown": 1}}),
            json!({"name": "x", "query": []}),
            json!({"name": "x", "owner_role": "administrator", "query": {}}),
        ] {
            assert_eq!(
                store
                    .create(OwnerRole::Operator, &body, &parses)
                    .unwrap_err()
                    .code,
                "SAVED_QUERY_INVALID",
                "{body}"
            );
        }
        let refused = |_: &Value| false;
        assert_eq!(
            store
                .create(
                    OwnerRole::Operator,
                    &json!({"name": "x", "query": {}}),
                    &refused
                )
                .unwrap_err()
                .code,
            "SAVED_QUERY_INVALID"
        );
        // Suppression : copie de récupération, puis retrait.
        assert_eq!(
            store
                .delete(OwnerRole::Operator, &id, &json!({"revision": 2}))
                .unwrap()["deleted"],
            true
        );
        let mut deleted = path.as_os_str().to_owned();
        deleted.push(".deleted");
        assert!(std::fs::read_to_string(PathBuf::from(deleted))
            .unwrap()
            .contains(&id));
        assert_eq!(
            store.get(OwnerRole::Operator, &id).unwrap_err().code,
            "SAVED_QUERY_NOT_FOUND"
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
