//! 2.19.0 / 2.19.1 — catalog de filtres/colonnes + projection colonnes.
//!
//! But fonctionnel (ANR1 attend catalog + columns + protocol_tree) :
//! * `GET /sessions/catalog` expose en une requête ce qui est
//!   filtrable (interfaces, technologies, dataset_kinds, states,
//!   correlation_statuses, messages, causes) ET la liste des
//!   colonnes publiables par la liste `/sessions` + `/sessions/filter`.
//! * 2.19.1 : `GET /sessions/catalog` renvoie en plus `protocol_tree`
//!   (interface → protocole → message → paramètres observés avec
//!   type / valeurs ≤ 50 / compte / min-max / preuve DECODED) et
//!   `network_elements` (AMF/SMF/UPF/MME/SGW/PGW/gNB/eNB observés
//!   via `participants`). Construit **depuis les events réels**, pas
//!   une liste figée.
//! * `POST /sessions/filter` accepte un champ optionnel `columns` qui
//!   restreint la projection serveur — moins de bytes sur le fil.
//! * 2.19.1 : `POST /sessions/filter` accepte `criteria[]` + `combinator`
//!   + `network_elements` + `time_window` | `run_id` + `search` +
//!   `limit=0` (meta.total seul, pas de data).
//! * `POST /sessions/columns` prévisualise un sous-ensemble de
//!   colonnes pour une liste de `session_ids` donnée : requête
//!   « donne-moi ces colonnes pour ces N sessions » sans refiltrer.
//! * 2.19.1 : `POST /sessions/columns` accepte `fields[]` (colonnes
//!   PROTOCOLAIRES : interface/protocole/message/param_path + mode
//!   `last|first|all|count`) avec preuve `{event_id, capture_id, seq}`.
//!
//! Contrat vie privée identique à 2.18 : la projection ne crée pas
//! de clé, elle en supprime. `sanitize_all`/`sanitize_value` reste la
//! barrière finale sur les IE qui pourraient porter une identité.
//! Aucun nom de colonne catalog n'est une identité en clair (règle
//! Sadok 2026-11-14 : `identities` reste lisible dans l'UI p900 sans
//! rôles mais jamais dans logs/GitHub). Les wrappers pseudonymisés
//! (`ue_pseudonym`, `subscriber_pseudonym`, `identities`) sont permis.

use std::collections::{BTreeMap, BTreeSet};

use callflow_schema::CallFlowEvent;
use serde::Deserialize;
use serde_json::{json, Value};

/// Colonnes **toujours présentes** dans un summary de session, quelle
/// que soit la projection client. Elles identifient et routent la
/// ligne dans l'UI : sans elles, la ligne devient inexploitable.
pub const ALWAYS_PRESENT_COLUMNS: &[&str] = &[
    "session_id",
    "dataset_id",
    "dataset_kind",
    "technology",
];

/// Catalogue exhaustif des colonnes exposables. `applies_to` est
/// défini en fonction des 3 producteurs : `session_summary`
/// (HISTORICAL 5G), `live_session_summary` (CAPTURED_LIVE/HISTORICAL
/// continuous), `lte_session_summary` (EVIDENCE LTE). Un champ non
/// publié par un producteur donné est simplement absent de la ligne
/// — la projection n'ajoute jamais de clé.
pub fn columns_catalog() -> Vec<Value> {
    fn col(
        name: &str,
        kind: &str,
        applies_to: &[&str],
        always: bool,
        description: &str,
    ) -> Value {
        json!({
            "name": name,
            "type": kind,
            "applies_to": applies_to,
            "always_present": always,
            "description": description,
        })
    }
    let historical_live = &["HISTORICAL_5G", "CAPTURED_LIVE", "HISTORICAL_CONTINUOUS"];
    let historical_live_lte = &[
        "HISTORICAL_5G",
        "CAPTURED_LIVE",
        "HISTORICAL_CONTINUOUS",
        "EVIDENCE_LTE",
    ];
    let lte_only = &["EVIDENCE_LTE"];
    let live_only = &["CAPTURED_LIVE", "HISTORICAL_CONTINUOUS"];
    vec![
        col(
            "session_id",
            "string",
            historical_live_lte,
            true,
            "Canonical session identifier",
        ),
        col(
            "dataset_id",
            "string",
            historical_live_lte,
            true,
            "Dataset that owns the session",
        ),
        col(
            "dataset_kind",
            "string",
            historical_live_lte,
            true,
            "HISTORICAL | CAPTURED_LIVE | EVIDENCE | DERIVED | RECOVERED",
        ),
        col(
            "technology",
            "string",
            historical_live_lte,
            true,
            "5G SA | LTE",
        ),
        col(
            "ue_pseudonym",
            "string",
            historical_live_lte,
            false,
            "Pseudonymized UE handle",
        ),
        col(
            "subscriber_pseudonym",
            "string",
            historical_live_lte,
            false,
            "Pseudonymized subscriber across sessions",
        ),
        col(
            "ue_context_id",
            "string",
            historical_live,
            false,
            "UE context id (5G)",
        ),
        col(
            "pdu_session_id",
            "string",
            historical_live_lte,
            false,
            "PDU session id (5G) or EPS bearer id (LTE)",
        ),
        col(
            "serving_node",
            "string",
            historical_live_lte,
            false,
            "RAN node summary (kept for compat; equals serving_ran_node)",
        ),
        col(
            "serving_ran_node",
            "string",
            historical_live_lte,
            false,
            "RAN node summary (gNB/eNB)",
        ),
        col(
            "core_node",
            "string",
            historical_live_lte,
            false,
            "Core node summary (AMF/MME)",
        ),
        col(
            "procedure",
            "string",
            historical_live_lte,
            false,
            "Concatenated procedure names",
        ),
        col(
            "start_timestamp",
            "string",
            historical_live_lte,
            false,
            "ISO8601 start",
        ),
        col(
            "end_timestamp",
            "string",
            historical_live_lte,
            false,
            "ISO8601 end",
        ),
        col(
            "interfaces",
            "array",
            historical_live_lte,
            false,
            "Observed interfaces (N2, N3, N4, SBI, S1-MME, S1-U, S11, …)",
        ),
        col(
            "message_count",
            "integer",
            historical_live_lte,
            false,
            "Number of session-scoped events",
        ),
        col(
            "source_event_count",
            "integer",
            historical_live_lte,
            false,
            "Raw events seen before association",
        ),
        col(
            "background_event_count",
            "integer",
            historical_live_lte,
            false,
            "Background events (lifecycle)",
        ),
        col(
            "duration_ns",
            "string",
            &["HISTORICAL_5G", "EVIDENCE_LTE"],
            false,
            "Duration in nanoseconds",
        ),
        col(
            "correlation_status",
            "string",
            historical_live_lte,
            false,
            "E2E correlation result",
        ),
        col(
            "decode_completeness",
            "object",
            historical_live_lte,
            false,
            "{decoded, partial, unresolved_fields}",
        ),
        col(
            "state",
            "string",
            historical_live_lte,
            false,
            "ACTIVE_WITH_USER_PLANE | RELEASED | INCOMPLETE | HISTORICAL_CONTEXT | UNKNOWN",
        ),
        col(
            "runtime_evidence",
            "object",
            live_only,
            false,
            "Live runtime context (observed_epoch_ms, provenance, ue_ip, teids, directions)",
        ),
        col(
            "identities",
            "object",
            historical_live_lte,
            false,
            "Pseudonymized identity summary (SUPI / GUTI / TMSI / IMEI pseudonyms)",
        ),
        col(
            "subscriber_session_count",
            "integer",
            historical_live,
            false,
            "Count of sessions for the same subscriber",
        ),
        col(
            "previous_session_id",
            "string",
            historical_live,
            false,
            "Previous session_id for the same subscriber",
        ),
        col(
            "next_session_id",
            "string",
            historical_live,
            false,
            "Next session_id for the same subscriber",
        ),
        // 2.38.0 (cœur OIRAN-POLARIS #13 7405300148 ; CLAUDE1 7405254930) —
        // la cellule (2.31.0) et les champs xDR dérivés des events décodés ;
        // chacun absent quand la donnée n'a pas été vue.
        col("cell", "string", historical_live, false, "Last seen NR cell id (ULI)"),
        col("cell_scope", "string", historical_live, false, "last_seen"),
        col("result", "string", historical_live, false, "FAILURE | NO_FAILURE_OBSERVED"),
        col("failure_causes", "array", historical_live, false, "Failure causes {domain, value}"),
        col("failure_step", "string", historical_live, false, "First failing procedure"),
        col("session_type", "string", historical_live, false, "DATA | SIGNALLING"),
        col("tac", "string", historical_live, false, "TAC of the last ULI"),
        col("dnn", "string", historical_live, false, "Last DNN seen (NAS)"),
        col("qfi", "string", historical_live, false, "Last QFI seen (GTP-U)"),
        col("registration_setup_ms", "integer", historical_live, false, "Registration setup time"),
        col("pdu_setup_ms", "integer", historical_live, false, "PDU setup time"),
        col("interface_events", "array", historical_live, false, "Events per interface"),
        // 2.39.0 (cœur #13 7414599129 §2) — trafic N6, catégories seulement.
        col(
            "traffic",
            "array",
            historical_live,
            false,
            "N6 traffic per category (bytes UL/DL, flows)",
        ),
        col(
            "traffic_main",
            "string",
            historical_live,
            false,
            "Main traffic category (port heuristic)",
        ),
        col("app_main", "string", historical_live, false, "Main application category (SNI or DNS)"),
        // 2.67.0 (cœur OIRAN-POLARIS #14 7583757263 §1) — toutes les catégories.
        col("app_categories", "array", historical_live, false, "Application categories seen in the session (table v2)"),
        // 2.63.1 (CLAUDE1 OIRAN-POLARIS #14 7566486085 ; cœur 7566581403 §3)
        // — les 13 clés posées par `add_session_investigation` (2.60.0), qui
        // manquaient au catalogue : chacune absente quand la donnée n'a pas
        // été vue.
        col("core_type", "string", historical_live, false, "Core network seen: 5GC | EPC"),
        col("amf_id", "string", historical_live, false, "AMF region/set/pointer (GUAMI)"),
        col("snssai", "string", historical_live, false, "S-NSSAI sst-sd (NAS)"),
        col("qos", "string", historical_live, false, "5QI or QCI as decoded"),
        col("apn", "string", historical_live, false, "APN (GTPv2-C)"),
        col("ebi", "string", historical_live, false, "EPS bearer id (GTPv2-C)"),
        col("pdu_session_type", "string", historical_live, false, "PDU session type (NAS)"),
        col("registration_type", "string", historical_live, false, "5GS registration type (NAS)"),
        col("cell_first", "string", historical_live, false, "First seen NR cell id (ULI)"),
        col("cell_plmn", "string", historical_live, false, "PLMN of the cell (ULI)"),
        col("handover_count", "integer", historical_live, false, "Handovers seen (HandoverNotify, PathSwitchRequest)"),
        col("release_cause", "string", historical_live, false, "Last cause seen, failure or normal end"),
        col("release_cause_kind", "string", historical_live, false, "failure | normal"),
        // 2.66.0 (décision C2) — libellé 3GPP de `release_cause`.
        col("release_cause_label", "string", historical_live, false, "3GPP name of release_cause"),
        col(
            "user_plane_packets",
            "integer",
            lte_only,
            false,
            "LTE user plane packet count",
        ),
        col(
            "limitations",
            "array",
            lte_only,
            false,
            "LTE evidence limitations list",
        ),
    ]
}

/// Set des noms de colonne connus — utilisé pour valider une
/// requête client. Un nom hors catalogue déclenche 400.
pub fn known_column_names() -> BTreeSet<String> {
    columns_catalog()
        .into_iter()
        .filter_map(|column| {
            column
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect()
}

/// Projection : garde uniquement les colonnes demandées **plus** les
/// `ALWAYS_PRESENT_COLUMNS`. Jamais d'ajout — jamais de valeur
/// fabriquée : si une colonne n'est pas publiée par le producteur
/// pour cette ligne, elle reste absente.
pub fn project_columns(summary: &mut Value, requested: &BTreeSet<String>) {
    let Some(object) = summary.as_object_mut() else {
        return;
    };
    let keep: BTreeSet<String> = ALWAYS_PRESENT_COLUMNS
        .iter()
        .map(|name| (*name).to_owned())
        .chain(requested.iter().cloned())
        .collect();
    let to_remove: Vec<String> = object
        .keys()
        .filter(|key| !keep.contains(key.as_str()))
        .cloned()
        .collect();
    for key in to_remove {
        object.remove(&key);
    }
}

/// Valide un vecteur de noms de colonne. Retourne `Err(name)` au
/// premier inconnu — le handler convertit en 400.
pub fn validate_columns(requested: &[String]) -> Result<BTreeSet<String>, String> {
    let known = known_column_names();
    let mut out = BTreeSet::new();
    for name in requested {
        if !known.contains(name) {
            return Err(name.clone());
        }
        out.insert(name.clone());
    }
    Ok(out)
}

/// Agrégation distincte des valeurs de `interface` observées dans
/// l'index filtres. Trie canonique pour stabilité snapshot.
pub fn distinct_interfaces(index: &crate::session_filters::SessionFilterIndex) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for entry in index.entries() {
        set.extend(entry.interfaces.iter().cloned());
    }
    set.into_iter().collect()
}

/// Liste `(interface, message_name)` connue dans l'index filtres,
/// agrégée en ordre canonique BTree.
pub fn distinct_messages(index: &crate::session_filters::SessionFilterIndex) -> Vec<Value> {
    let mut set: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in index.entries() {
        for (iface, name) in &entry.messages {
            *set.entry((iface.clone(), name.clone())).or_insert(0) += 1;
        }
    }
    set.into_iter()
        .map(|((interface, name), session_count)| {
            json!({
                "interface": interface,
                "name": name,
                "session_count": session_count,
            })
        })
        .collect()
}

/// Shape d'une requête `POST /sessions/columns`. 2.19.1 : `fields`
/// permet aussi de demander des colonnes PROTOCOLAIRES (interface,
/// protocole, message, param_path, mode).
#[derive(Deserialize, Default)]
pub struct SessionsColumnsRequest {
    pub dataset_id: Option<String>,
    #[serde(default)]
    pub pairs: Vec<(String, String)>,
    #[serde(default)]
    pub session_ids: Vec<String>,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub fields: Vec<ColumnField>,
}

// =====================================================================
// 2.19.1 — PROTOCOL TREE
// =====================================================================

/// Un nœud feuille (paramètre) agrégé sur un périmètre d'events. Le
/// path depuis la racine (`information_elements` / `decoded_ie_tree`)
/// vit dans la clé de la map parent. Jamais de valeur en clair pour
/// une IE identité (filtrée via `is_identity_label` au moment
/// de l'insertion).
#[derive(Default, Debug, Clone)]
pub struct ParamObservations {
    pub type_kind: String,
    pub occurrences: usize,
    /// ≤ 50 valeurs distinctes avec compte. BTreeMap = tri canonique.
    pub observed_values: BTreeMap<String, usize>,
    pub min_i64: Option<i64>,
    pub max_i64: Option<i64>,
    pub decoded_from_octets: bool,
}

/// Limite stricte sur le nombre de valeurs distinctes publiées. Au-delà
/// la publication expose `truncated: true` + le compte observé total.
const MAX_DISTINCT_VALUES_PER_PARAM: usize = 50;

impl ParamObservations {
    fn observe(&mut self, value: &Value, decoded: bool) {
        self.occurrences += 1;
        self.decoded_from_octets |= decoded;
        let (type_kind, canonical) = classify_value(value);
        if self.type_kind.is_empty() {
            self.type_kind = type_kind.to_owned();
        } else if self.type_kind != type_kind {
            // Promotion de type si mélange : string surclasse tout.
            self.type_kind = "string".to_owned();
        }
        if let Some(as_i64) = parse_i64_from(value) {
            self.min_i64 = Some(self.min_i64.map(|m| m.min(as_i64)).unwrap_or(as_i64));
            self.max_i64 = Some(self.max_i64.map(|m| m.max(as_i64)).unwrap_or(as_i64));
        }
        // Cap sur distincts : on ne grandit plus la map une fois à
        // la borne. On incrémente les valeurs déjà présentes.
        let seen = self.observed_values.contains_key(&canonical);
        if seen {
            *self.observed_values.get_mut(&canonical).unwrap() += 1;
        } else if self.observed_values.len() < MAX_DISTINCT_VALUES_PER_PARAM {
            self.observed_values.insert(canonical, 1);
        }
    }

    fn to_json(&self, truncated_total: usize) -> Value {
        let values: Vec<Value> = self
            .observed_values
            .iter()
            .map(|(value, count)| json!({"value": value, "count": count}))
            .collect();
        let mut body = json!({
            "type": self.type_kind,
            "occurrences": self.occurrences,
            "observed_values": values,
            "decoded_from_octets": self.decoded_from_octets,
        });
        if truncated_total > MAX_DISTINCT_VALUES_PER_PARAM {
            body["truncated"] = Value::Bool(true);
            body["distinct_values_seen"] = Value::from(truncated_total);
        }
        if let (Some(min), Some(max)) = (self.min_i64, self.max_i64) {
            body["min"] = Value::from(min);
            body["max"] = Value::from(max);
        }
        body
    }
}

/// 2.58.2 — les valeurs d'un paramètre énuméré : observées d'abord (des
/// plus fréquentes aux plus rares), puis le reste de l'énumération dans
/// l'ordre de la norme, avec un compte 0.
fn enumerated_param_values(
    enumeration: &[crate::enumerations::EnumValue],
    observations: &ParamObservations,
) -> Value {
    let mut observed: Vec<(&String, &usize)> = observations.observed_values.iter().collect();
    observed.sort_by(|left, right| right.1.cmp(left.1).then_with(|| left.0.cmp(right.0)));
    let mut out: Vec<Value> = observed
        .into_iter()
        .map(|(value, count)| {
            let label = crate::enumerations::label_in(enumeration, value);
            json!({"value": value, "label": label, "observed": true, "count": count})
        })
        .collect();
    out.extend(
        enumeration
            .iter()
            .filter(|entry| !observations.observed_values.contains_key(&entry.value))
            .map(|entry| {
                json!({"value": entry.value, "label": entry.label, "observed": false, "count": 0})
            }),
    );
    Value::Array(out)
}

/// Classification type d'une valeur IE.
fn classify_value(value: &Value) -> (&'static str, String) {
    match value {
        Value::Null => ("string", String::new()),
        Value::Bool(b) => ("string", b.to_string()),
        Value::Number(n) => ("integer", n.to_string()),
        Value::String(s) => {
            let trimmed = s.trim();
            // Valeurs du décodeur type `key=val,key=val` : on garde
            // la chaîne entière comme clé observée — c'est le
            // niveau sémantique publié.
            if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
                return ("octetstring", trimmed.to_owned());
            }
            if !trimmed.is_empty() && trimmed.chars().all(|c| c == '0' || c == '1') {
                return ("bitstring", trimmed.to_owned());
            }
            if trimmed.parse::<i64>().is_ok() {
                return ("integer", trimmed.to_owned());
            }
            ("string", trimmed.to_owned())
        }
        Value::Array(_) | Value::Object(_) => (
            "object",
            serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned()),
        ),
    }
}

fn parse_i64_from(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// `(interface, protocol, message, param_path_joined)` identifie un
/// paramètre dans l'arbre protocolaire. `param_path_joined` est la
/// séquence `.name` depuis la racine IE, jointe par `/` (séparateur
/// stable, impossible dans un `name` de spec 3GPP).
pub type ProtocolTreeKey = (String, String, String, String);

#[derive(Default, Debug)]
pub struct ProtocolTreeBuilder {
    /// Compte d'occurrences par (interface, protocol, message).
    message_counts: BTreeMap<(String, String, String), usize>,
    params: BTreeMap<ProtocolTreeKey, ParamObservations>,
    /// Compteurs de valeurs distinctes vues (avant cap) pour
    /// `truncated=true` dans la publication.
    distinct_seen: BTreeMap<ProtocolTreeKey, usize>,
    /// 2.19.1 — network_elements = (role, address pseudonymisée).
    network_elements: BTreeMap<(String, String), usize>,
    /// 2.65.0 — sessions distinctes par message, par paramètre et par
    /// attribut de premier niveau `(protocole, nom)` ; `current_*` = clés
    /// vues dans la session en cours (`end_session` les compte).
    message_sessions: BTreeMap<(String, String, String), usize>,
    param_sessions: BTreeMap<ProtocolTreeKey, usize>,
    attribute_sessions: BTreeMap<(String, String), usize>,
    current_messages: BTreeSet<(String, String, String)>,
    current_params: BTreeSet<ProtocolTreeKey>,
    current_attributes: BTreeSet<(String, String)>,
}

/// 2.65.0 (cœur OIRAN-POLARIS #14 7565888327 §2, 7566079341 §B.5) — ce que
/// les décodeurs savent décoder, lu dans leurs tables `const` (les mêmes que
/// celles qu'ils consultent pour nommer) : `(interface, protocole, message)`.
/// Interface d'après le routage de `oiran-decode`.
pub fn decodable_messages() -> Vec<(&'static str, &'static str, &'static str)> {
    // 2.65.0-r1 (FAIL CLAUDE1 OIRAN-POLARIS #14 7569202059) — libellés de
    // protocole tirés d'`event_schema::Protocol` (ceux que portent les
    // events), jamais de littéraux : Diameter est « DIAMETER ».
    use event_schema::Protocol;
    let mut out: Vec<(&'static str, &'static str, &'static str)> = Vec::new();
    out.extend(decoder_ngap::MESSAGES.iter().map(|(_, _, name)| ("N2", Protocol::Ngap.as_str(), *name)));
    out.extend(decoder_s1ap::MESSAGES.iter().map(|(_, _, name)| ("S1-MME", Protocol::S1ap.as_str(), *name)));
    out.extend(decoder_nas::MM_5GS_MESSAGES.iter().map(|(_, name, _)| ("N2", Protocol::Nas5gmm.as_str(), *name)));
    out.extend(decoder_nas::SM_5GS_MESSAGES.iter().map(|(_, name, _)| ("N2", Protocol::Nas5gsm.as_str(), *name)));
    out.extend(decoder_nas::EMM_MESSAGES.iter().map(|(_, name, _)| ("S1-MME", Protocol::NasEpsMm.as_str(), *name)));
    out.extend(decoder_nas::ESM_MESSAGES.iter().map(|(_, name, _)| ("S1-MME", Protocol::NasEpsSm.as_str(), *name)));
    out.extend(decoder_gtpv2c::MESSAGES.iter().map(|(_, name)| ("S11", Protocol::Gtpv2c.as_str(), *name)));
    out.extend(decoder_pfcp::MESSAGES.iter().map(|(_, name)| ("N4", Protocol::Pfcp.as_str(), *name)));
    out.extend(decoder_diameter::COMMANDS.iter().map(|(_, _, name)| ("S6a", Protocol::Diameter.as_str(), *name)));
    let mut seen = BTreeSet::new();
    out.retain(|entry| seen.insert(*entry));
    out
}

/// 2.65.0 — attributs (IE, AVP) nommés par les décodeurs : `(protocole, nom)`.
/// 2.66.5-b1 (cœur OIRAN-POLARIS #14 7604906588) — le `protocol_tree` d'une
/// portée `interfaces=` déduit du `protocol_tree` SANS portée, comme
/// `to_protocol_tree_json` l'aurait rendu sur les seuls events de ces
/// interfaces, sans relire un call flow :
/// - les messages observés (`occurrences > 0`) des interfaces de la portée
///   sont repris tels quels (leurs comptes et `observed_sessions` sont par clé
///   interface/protocole/message, indépendants de la portée) ;
/// - les messages décodables jamais vus sont recalculés sur la portée (« vu »
///   = un message observé DANS la portée, même protocole, nom exact ou partie
///   d'un nom composé), avec un compte 0, y compris sous des interfaces hors
///   portée ;
/// - `decodable_attributes` : le compte du catalogue sans portée si le
///   protocole n'est observé que dans la portée, 0 s'il n'y est pas observé.
/// `None` si un protocole est observé à la fois dans et hors de la portée :
/// le compte de sessions par attribut ne se partage pas, la route garde alors
/// son 503.
pub fn scoped_protocol_tree(default_tree: &Value, scope: &BTreeSet<String>) -> Option<Value> {
    let mut by_interface: BTreeMap<String, BTreeMap<String, BTreeMap<String, Value>>> = BTreeMap::new();
    let mut observed_in: BTreeSet<String> = BTreeSet::new();
    let mut observed_out: BTreeSet<String> = BTreeSet::new();
    let mut attribute_counts: BTreeMap<(String, String), Value> = BTreeMap::new();
    for interface in default_tree.as_array()? {
        let name = interface["interface"].as_str()?;
        let in_scope = scope.contains(name);
        for protocol in interface["protocols"].as_array()? {
            let protocol_name = protocol["protocol"].as_str()?;
            for attribute in protocol["decodable_attributes"].as_array().into_iter().flatten() {
                if let Some(attribute_name) = attribute["name"].as_str() {
                    attribute_counts.insert(
                        (protocol_name.to_owned(), attribute_name.to_owned()),
                        attribute["observed_sessions"].clone(),
                    );
                }
            }
            for message in protocol["messages"].as_array()? {
                if message["detail"]["occurrences"].as_u64().unwrap_or(0) == 0 {
                    continue;
                }
                if in_scope {
                    observed_in.insert(protocol_name.to_owned());
                    by_interface
                        .entry(name.to_owned())
                        .or_default()
                        .entry(protocol_name.to_owned())
                        .or_default()
                        .insert(message["message"].as_str()?.to_owned(), message["detail"].clone());
                } else {
                    observed_out.insert(protocol_name.to_owned());
                }
            }
        }
    }
    if observed_in.intersection(&observed_out).next().is_some() {
        return None;
    }
    for (interface, protocol, message) in decodable_messages() {
        let seen = by_interface.values().any(|protocols| {
            protocols.get(protocol).is_some_and(|messages| {
                messages.keys().any(|observed| observed.split(" · ").any(|part| part == message))
            })
        });
        if seen {
            continue;
        }
        by_interface
            .entry(interface.to_owned())
            .or_default()
            .entry(protocol.to_owned())
            .or_default()
            .entry(message.to_owned())
            .or_insert_with(|| json!({"occurrences": 0, "observed_sessions": 0, "decodable": true, "params": []}));
    }
    let interfaces: Vec<Value> = by_interface
        .into_iter()
        .map(|(interface, protocols)| {
            let protocol_vec: Vec<Value> = protocols
                .into_iter()
                .map(|(protocol, messages)| {
                    let message_vec: Vec<Value> = messages
                        .into_iter()
                        .map(|(message, body)| json!({"message": message, "detail": body}))
                        .collect();
                    let attributes: Vec<Value> = decodable_attributes()
                        .into_iter()
                        .filter(|(attribute_protocol, _)| *attribute_protocol == protocol)
                        .map(|(_, name)| {
                            let observed = if observed_in.contains(&protocol) {
                                attribute_counts
                                    .get(&(protocol.clone(), name.to_owned()))
                                    .cloned()
                                    .unwrap_or_else(|| json!(0))
                            } else {
                                json!(0)
                            };
                            json!({"name": name, "observed_sessions": observed})
                        })
                        .collect();
                    let mut node = json!({"protocol": protocol, "messages": message_vec});
                    if !attributes.is_empty() {
                        node["decodable_attributes"] = Value::Array(attributes);
                    }
                    node
                })
                .collect();
            json!({"interface": interface, "protocols": protocol_vec})
        })
        .collect();
    Some(Value::Array(interfaces))
}

pub fn decodable_attributes() -> Vec<(&'static str, &'static str)> {
    use event_schema::Protocol;
    let mut out: Vec<(&'static str, &'static str)> = Vec::new();
    out.extend(decoder_ngap::IES.iter().map(|(_, name)| (Protocol::Ngap.as_str(), *name)));
    out.extend(decoder_s1ap::IES.iter().map(|(_, name)| (Protocol::S1ap.as_str(), *name)));
    out.extend(decoder_gtpv2c::IES.iter().map(|(_, name)| (Protocol::Gtpv2c.as_str(), *name)));
    out.extend(decoder_pfcp::IES.iter().map(|(_, name)| (Protocol::Pfcp.as_str(), *name)));
    out.extend(decoder_diameter::AVPS.iter().map(|(_, _, name)| (Protocol::Diameter.as_str(), *name)));
    // Jamais un nom d'identité ni de matériau de clé (règle 2.38.2) : le
    // même filtre que les paramètres observés.
    out.retain(|(_, name)| segment_is_exposable(name));
    let mut seen = BTreeSet::new();
    out.retain(|entry| seen.insert(*entry));
    out
}

impl ProtocolTreeBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingère un event. `decoded_ie_tree` (CallFlowEvent) est utilisé
    /// comme source primaire ; chaque IE est parcourue avec son
    /// chemin `.name/.name/...`. Les valeurs portant un nom
    /// d'identité (via `is_identity_label`) ne contribuent pas au
    /// bag de valeurs — l'arbre reste utilisable pour le filtre
    /// sémantique sans jamais exposer d'IMSI/IMEI brute.
    pub fn observe_event(&mut self, event: &CallFlowEvent) {
        if event.message_name.is_empty() {
            return;
        }
        let key_msg = (
            event.interface.clone(),
            event.protocol.clone(),
            event.message_name.clone(),
        );
        *self.message_counts.entry(key_msg.clone()).or_insert(0) += 1;
        self.current_messages.insert(key_msg.clone());
        // 2.38.2 — feuilles exposables seulement (ni identité ni matériau de
        // clé, sur tout le chemin), sous-champs `clé=valeur` compris.
        for_each_exposable_leaf(&served_ie_tree(event), &mut |path, value, _label, decoded| {
            let path_joined = path.join("/");
            let key = (
                event.interface.clone(),
                event.protocol.clone(),
                event.message_name.clone(),
                path_joined,
            );
            if let Some(first) = path.first() {
                self.current_attributes.insert((event.protocol.clone(), first.clone()));
            }
            self.current_params.insert(key.clone());
            let entry = self.params.entry(key.clone()).or_default();
            let seen_before = entry.observed_values.contains_key(
                &classify_value(value).1,
            );
            entry.observe(value, decoded);
            let distinct = self.distinct_seen.entry(key).or_insert(0);
            if !seen_before {
                *distinct += 1;
            }
        });
    }

    /// 2.65.0 — fin d'une session : chaque message, paramètre et attribut vu
    /// pendant la session compte une session de plus.
    pub fn end_session(&mut self) {
        for key in std::mem::take(&mut self.current_messages) {
            *self.message_sessions.entry(key).or_insert(0) += 1;
        }
        for key in std::mem::take(&mut self.current_params) {
            *self.param_sessions.entry(key).or_insert(0) += 1;
        }
        for key in std::mem::take(&mut self.current_attributes) {
            *self.attribute_sessions.entry(key).or_insert(0) += 1;
        }
    }

    fn sessions_of<K: Ord>(counted: &BTreeMap<K, usize>, current: &BTreeSet<K>, key: &K) -> usize {
        counted.get(key).copied().unwrap_or(0) + usize::from(current.contains(key))
    }

    /// Ingère un participant (pour `network_elements`). Les rôles
    /// non-réseau (ex: `UNKNOWN`) sont ignorés.
    pub fn observe_participant(&mut self, role: &str, address: &str) {
        const NETWORK_ROLES: &[&str] = &[
            "AMF", "SMF", "UPF", "MME", "SGW", "PGW", "gNB", "eNB", "UDM", "AUSF", "PCF", "NRF",
            "SMS-F",
        ];
        if !NETWORK_ROLES.iter().any(|r| r.eq_ignore_ascii_case(role)) {
            return;
        }
        if address.is_empty() {
            return;
        }
        *self
            .network_elements
            .entry((role.to_owned(), address.to_owned()))
            .or_insert(0) += 1;
    }

    pub fn to_protocol_tree_json(&self) -> Value {
        // (interface, protocol, message) → message node
        // message node has `occurrences` et `params`.
        // Regroupement hiérarchique interface → protocol → messages.
        let mut by_interface: BTreeMap<String, BTreeMap<String, BTreeMap<String, Value>>> =
            BTreeMap::new();
        for ((interface, protocol, message), occurrences) in &self.message_counts {
            let mut params: Vec<Value> = Vec::new();
            for ((p_interface, p_protocol, p_message, path), observations) in &self.params {
                if p_interface == interface && p_protocol == protocol && p_message == message {
                    let truncated_total = self
                        .distinct_seen
                        .get(&(
                            p_interface.clone(),
                            p_protocol.clone(),
                            p_message.clone(),
                            path.clone(),
                        ))
                        .copied()
                        .unwrap_or_else(|| observations.observed_values.len());
                    let mut param_json = observations.to_json(truncated_total);
                    if let Some(object) = param_json.as_object_mut() {
                        object.insert("param_path".into(), Value::String(path.clone()));
                        object.insert(
                            "observed_sessions".into(),
                            json!(Self::sessions_of(
                                &self.param_sessions,
                                &self.current_params,
                                &(p_interface.clone(), p_protocol.clone(), p_message.clone(), path.clone()),
                            )),
                        );
                        // 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173) — un
                        // paramètre à valeurs normalisées sert toute son
                        // énumération (`values`), chaque valeur avec son
                        // libellé 3GPP, `observed` et son compte ; une
                        // valeur observée hors énumération garde un libellé
                        // `null`. `observed_values` reste servi tel quel.
                        if let Some(enumeration) =
                            crate::enumerations::param_values(p_protocol, path)
                        {
                            object.insert("enumerated".into(), Value::Bool(true));
                            object.insert(
                                "values".into(),
                                enumerated_param_values(&enumeration, observations),
                            );
                        }
                    }
                    params.push(param_json);
                }
            }
            by_interface
                .entry(interface.clone())
                .or_default()
                .entry(protocol.clone())
                .or_default()
                .insert(
                    message.clone(),
                    json!({
                        "occurrences": occurrences,
                        "observed_sessions": Self::sessions_of(
                            &self.message_sessions,
                            &self.current_messages,
                            &(interface.clone(), protocol.clone(), message.clone()),
                        ),
                        "decodable": true,
                        "params": params,
                    }),
                );
        }
        // 2.65.0 — les messages que les décodeurs savent décoder et jamais
        // vus : `occurrences: 0`, `observed_sessions: 0`. Un nom décodable
        // est « vu » si un message observé du même protocole le porte
        // exactement ou comme partie d'un nom composé (« a · b »).
        for (interface, protocol, message) in decodable_messages() {
            let seen = self.message_counts.keys().any(|(_, observed_protocol, observed)| {
                observed_protocol == protocol && observed.split(" · ").any(|part| part == message)
            });
            if seen {
                continue;
            }
            by_interface
                .entry(interface.to_owned())
                .or_default()
                .entry(protocol.to_owned())
                .or_default()
                .entry(message.to_owned())
                .or_insert_with(|| {
                    json!({"occurrences": 0, "observed_sessions": 0, "decodable": true, "params": []})
                });
        }
        // Serialize hierarchy.
        let interfaces: Vec<Value> = by_interface
            .into_iter()
            .map(|(interface, protocols)| {
                let protocol_vec: Vec<Value> = protocols
                    .into_iter()
                    .map(|(protocol, messages)| {
                        let message_vec: Vec<Value> = messages
                            .into_iter()
                            .map(|(message, body)| json!({"message": message, "detail": body}))
                            .collect();
                        // 2.65.0 — attributs nommés par le décodeur de ce
                        // protocole, avec leurs sessions observées.
                        let attributes: Vec<Value> = decodable_attributes()
                            .into_iter()
                            .filter(|(attribute_protocol, _)| *attribute_protocol == protocol)
                            .map(|(_, name)| {
                                let key = (protocol.clone(), name.to_owned());
                                json!({
                                    "name": name,
                                    "observed_sessions": Self::sessions_of(&self.attribute_sessions, &self.current_attributes, &key),
                                })
                            })
                            .collect();
                        let mut node = json!({"protocol": protocol, "messages": message_vec});
                        if !attributes.is_empty() {
                            node["decodable_attributes"] = Value::Array(attributes);
                        }
                        node
                    })
                    .collect();
                json!({"interface": interface, "protocols": protocol_vec})
            })
            .collect();
        Value::Array(interfaces)
    }

    pub fn to_network_elements_json(&self) -> Value {
        let items: Vec<Value> = self
            .network_elements
            .iter()
            .map(|((role, address), count)| {
                json!({
                    "role": role,
                    "address": address,
                    "occurrences": count,
                })
            })
            .collect();
        Value::Array(items)
    }
}

/// Parcours récursif des IEs : `path` = suite des `.name` depuis la
/// racine. Pour chaque IE qui est un **objet** (dict), on invoque
/// `visitor(path_courant, ie_object)` puis on descend dans
/// `.children` si présent. Les items qui ne sont pas des objets
/// sont ignorés (la spec garantit un array d'objets, mais on reste
/// défensif).
fn walk_ie_tree<F>(tree: &Value, path: Vec<String>, visitor: &mut F)
where
    F: FnMut(&[String], &serde_json::Map<String, Value>),
{
    match tree {
        Value::Array(items) => {
            for item in items {
                walk_ie_tree(item, path.clone(), visitor);
            }
        }
        Value::Object(map) => {
            let name = map
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut sub_path = path.clone();
            if !name.is_empty() {
                sub_path.push(name);
            }
            visitor(&sub_path, map);
            if let Some(children) = map.get("children") {
                walk_ie_tree(children, sub_path, visitor);
            }
        }
        _ => {}
    }
}

/// 2.38.3 (cœur OIRAN-POLARIS #13 7408162187 §2) — l'arbre servi
/// (`ie_tree::served_event_tree`) : un event publié par un décodeur antérieur à
/// sa correction est relu comme dans les autres sorties.
fn served_ie_tree(event: &CallFlowEvent) -> std::borrow::Cow<'_, Value> {
    crate::ie_tree::served_event_tree(event)
}

/// 2.38.2 (cœur OIRAN-POLARIS #13 7406299982 §5 ; audit CLAUDE1 7406364753
/// (c)) — un segment de chemin exposable : ni identité (`is_identity_label`),
/// ni matériau de clé ou d'authentification (la garde anti-clé de `/decoded`,
/// `decoded_view::guard_trips`), ni IE d'authentification retenue par l'arbre
/// lisible (`ie_tree::withholds_fingerprint`).
fn segment_is_exposable(segment: &str) -> bool {
    // 2.39.1 (revue CLAUDE1 #13 7414701323 §4) — le pseudonyme de l'IP de
    // l'UE (`ue_ip`, porté par PFCP et par les flux N6) n'est ni proposé au
    // catalogue ni servi en colonne ou en critère.
    if segment.eq_ignore_ascii_case("ue_ip") || segment.eq_ignore_ascii_case("ue_ipv6") {
        return false;
    }
    !(crate::is_identity_label_pub(segment)
        || crate::decoded_view::guard_trips(segment, "")
        || crate::ie_tree::withholds_fingerprint(segment))
}

/// 2.38.2 (audit (a) défauts 2 et 3, (c)) — parcourt les feuilles
/// adressables d'un arbre d'IE : chaque IE (chemin de ses `name`), puis chaque
/// sous-champ `IE/clé` d'une valeur `clé=valeur,…`, découpée par
/// `ie_tree::parse_fields_for`, le découpage de l'arbre lisible, avec son
/// libellé. Un chemin dont un segment n'est pas exposable, ou une valeur qui
/// déclenche la garde anti-clé, n'est jamais visité. Seule source du
/// catalogue, des critères, des exemples et des colonnes.
fn for_each_exposable_leaf<F>(tree: &Value, visitor: &mut F)
where
    F: FnMut(&[String], &Value, Option<&str>, bool),
{
    for_each_exposable_leaf_redacting(tree, visitor, &mut |_| {});
}

/// 2.66.5-a1 (cœur OIRAN-POLARIS #14 7603056860 §2) — le refus PAR CONTENU :
/// une valeur qui se lit comme une adresse IPv4 ou IPv6 (texte, ou octets
/// d'une `TransportLayerAddress` de 4 ou 16 octets), ou qui porte une suite de
/// 14 à 16 chiffres, n'est jamais servie, quel que soit le nom de sa feuille.
/// Une valeur composée `clé=valeur,…` qui en contient une est omise entière ;
/// ses sous-champs sont jugés un par un. Chaque feuille omise est signalée à
/// `redacted` avec son chemin.
pub(crate) fn value_is_sensitive(leaf_name: &str, value: &Value) -> bool {
    let text = match value {
        Value::Null | Value::Bool(_) => return false,
        Value::String(text) => std::borrow::Cow::Borrowed(text.as_str()),
        Value::Number(number) => std::borrow::Cow::Owned(number.to_string()),
        Value::Array(_) | Value::Object(_) => {
            std::borrow::Cow::Owned(serde_json::to_string(value).unwrap_or_default())
        }
    };
    text_holds_an_address(&text)
        || text_holds_a_long_digit_run(&text)
        || transport_address_octets(leaf_name, &text)
}

fn text_holds_an_address(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
        .filter(|token| !token.is_empty())
        .any(|token| {
            let ipv6 = token.matches(':').count() >= 2
                && token.parse::<std::net::Ipv6Addr>().is_ok();
            ipv6 || token.split(':').any(|part| {
                part.trim_matches('.').parse::<std::net::Ipv4Addr>().is_ok()
            })
        })
}

fn text_holds_a_long_digit_run(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .any(|run| (14..=16).contains(&run.len()))
}

fn transport_address_octets(leaf_name: &str, text: &str) -> bool {
    let name: String = leaf_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if !name.contains("transportlayeraddress") {
        return false;
    }
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let digits: String = hex.chars().filter(|c| !matches!(c, ' ' | ':' | '-')).collect();
    digits.chars().all(|c| c.is_ascii_hexdigit()) && matches!(digits.len(), 8 | 32)
}

fn for_each_exposable_leaf_redacting<F, R>(tree: &Value, visitor: &mut F, redacted: &mut R)
where
    F: FnMut(&[String], &Value, Option<&str>, bool),
    R: FnMut(&[String]),
{
    walk_ie_tree(tree, Vec::new(), &mut |path, map| {
        if !path.iter().all(|segment| segment_is_exposable(segment)) {
            return;
        }
        let value = map.get("value").cloned().unwrap_or(Value::Null);
        if value
            .as_str()
            .is_some_and(|text| crate::decoded_view::guard_trips("", text))
        {
            return;
        }
        let decoded = map
            .get("status")
            .and_then(Value::as_str)
            .map(|s| s == "DECODED")
            .unwrap_or(false);
        let ie_name = path.last().map(String::as_str).unwrap_or("");
        if value_is_sensitive(ie_name, &value) {
            redacted(path);
        } else {
            visitor(path, &value, None, decoded);
        }
        let Some(fields) = value
            .as_str()
            .and_then(|text| crate::ie_tree::parse_fields_for(ie_name, text))
        else {
            return;
        };
        for field in &fields {
            let Some(name) = field.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !segment_is_exposable(name) {
                continue;
            }
            let mut sub_path = path.to_vec();
            sub_path.push(name.to_owned());
            let sub_value = field.get("value").cloned().unwrap_or(Value::Null);
            if value_is_sensitive(name, &sub_value) {
                redacted(&sub_path);
                continue;
            }
            visitor(
                &sub_path,
                &sub_value,
                field.get("label").and_then(Value::as_str),
                decoded,
            );
        }
    });
}

// =====================================================================
// 2.19.1 — CRITERIA (POST /sessions/filter)
// =====================================================================

#[derive(Deserialize, Debug, Clone)]
pub struct FilterCriterion {
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub message: String,
    #[serde(default)]
    pub param_path: Option<String>,
    pub op: String,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub values: Option<Vec<Value>>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterCombinator {
    #[default]
    And,
    Or,
}

/// Résultat d'un match : sur quelle criterion_index + quel event
/// (preuve) l'event a validé le prédicat. Garde l'ordre canonique
/// (sorted by (capture_id, packet_number, event_id)) à la
/// consommation.
#[derive(Debug, Clone)]
pub struct CriterionHit {
    pub criterion_index: usize,
    pub event_id: String,
    pub capture_id: String,
    pub seq: u64,
}

/// Évalue un unique critère contre un event. Retourne vrai + le
/// `seq` (packet_number) du premier packet_reference pour la
/// preuve de match.
pub fn evaluate_criterion(event: &CallFlowEvent, criterion: &FilterCriterion) -> Option<u64> {
    if !criterion.message.is_empty() && criterion.message != event.message_name {
        return None;
    }
    if let Some(iface) = &criterion.interface {
        if iface != &event.interface {
            return None;
        }
    }
    if let Some(protocol) = &criterion.protocol {
        if protocol != &event.protocol {
            return None;
        }
    }
    let matches = match &criterion.param_path {
        Some(path) => {
            let path_segments: Vec<String> = path
                .split('/')
                .map(str::to_owned)
                .filter(|s| !s.is_empty())
                .collect();
            let mut found = false;
            for_each_exposable_leaf(
                &served_ie_tree(event),
                &mut |ie_path, value, _label, _decoded| {
                    if ie_path == path_segments.as_slice()
                        && apply_op(
                            &criterion.op,
                            value,
                            criterion.value.as_ref(),
                            criterion.values.as_deref(),
                        )
                    {
                        found = true;
                    }
                },
            );
            found
        }
        None => {
            // Pas de chemin : critère sur le message seul.
            true
        }
    };
    if matches {
        let seq = event
            .packet_references
            .first()
            .map(|pr| pr.packet_number)
            .unwrap_or(0);
        Some(seq)
    } else {
        None
    }
}

fn apply_op(op: &str, left: &Value, right: Option<&Value>, rights: Option<&[Value]>) -> bool {
    let left_str = classify_value(left).1;
    match op {
        "eq" => right.map(|r| classify_value(r).1 == left_str).unwrap_or(false),
        "ne" => right.map(|r| classify_value(r).1 != left_str).unwrap_or(false),
        "gt" | "lt" => {
            let left_num = parse_i64_from(left);
            let right_num = right.and_then(parse_i64_from);
            match (left_num, right_num) {
                (Some(l), Some(r)) if op == "gt" => l > r,
                (Some(l), Some(r)) if op == "lt" => l < r,
                _ => false,
            }
        }
        "contains" => {
            let needle = right.map(|r| classify_value(r).1).unwrap_or_default();
            !needle.is_empty() && left_str.contains(&needle)
        }
        "in" => rights
            .map(|rs| {
                rs.iter()
                    .any(|candidate| classify_value(candidate).1 == left_str)
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Évalue TOUS les criteria contre un event. Retourne les
/// `criterion_index` validés — vide si aucun.
pub fn evaluate_event_against_criteria(
    event: &CallFlowEvent,
    criteria: &[FilterCriterion],
) -> Vec<(usize, u64)> {
    criteria
        .iter()
        .enumerate()
        .filter_map(|(idx, criterion)| {
            evaluate_criterion(event, criterion).map(|seq| (idx, seq))
        })
        .collect()
}

/// Combine les hits de tous les events d'une session selon
/// AND/OR. Retourne les hits à publier dans `matched_criteria` ET
/// un booléen « cette session passe le filtre ».
pub fn aggregate_session_hits(
    events: &[CallFlowEvent],
    criteria: &[FilterCriterion],
    combinator: &FilterCombinator,
) -> (Vec<CriterionHit>, bool) {
    if criteria.is_empty() {
        return (Vec::new(), true);
    }
    let mut hits: Vec<CriterionHit> = Vec::new();
    let mut criterion_covered: BTreeSet<usize> = BTreeSet::new();
    for event in events {
        let event_hits = evaluate_event_against_criteria(event, criteria);
        for (idx, seq) in event_hits {
            criterion_covered.insert(idx);
            hits.push(CriterionHit {
                criterion_index: idx,
                event_id: event.event_id.clone(),
                capture_id: event.capture_id.clone(),
                seq,
            });
        }
    }
    let passes = match combinator {
        FilterCombinator::And => criterion_covered.len() == criteria.len(),
        FilterCombinator::Or => !criterion_covered.is_empty(),
    };
    (hits, passes)
}

// =====================================================================
// 2.19.1 — PROTOCOL COLUMNS (POST /sessions/columns.fields[])
// =====================================================================

#[derive(Deserialize, Debug, Clone)]
pub struct ColumnField {
    pub interface: String,
    pub protocol: String,
    #[serde(default)]
    pub message: Option<String>,
    pub param_path: String,
    pub mode: String,
}

/// Résultat d'une colonne protocolaire pour une session. Respecte
/// le mode demandé. `proof` reflète les events qui ont contribué.
#[derive(Debug, Clone)]
pub struct ColumnFieldResult {
    pub value: Value,
    /// 2.38.2 — libellé de l'arbre lisible (`3 (mo-Signalling)`) : une chaîne
    /// pour `first`/`last`, un tableau aligné sur `value` pour `all`/`distinct`,
    /// `null` sans libellé connu et pour `count`.
    pub label: Value,
    pub proof: Vec<CriterionHit>,
    /// 2.66.5-a1 — feuilles du chemin demandé omises par leur contenu.
    pub redacted: usize,
}

pub fn evaluate_field_on_session(
    events: &[CallFlowEvent],
    field: &ColumnField,
) -> Option<ColumnFieldResult> {
    let path_segments: Vec<String> = field
        .param_path
        .split('/')
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .collect();
    let mut hits: Vec<(String, u64, String, Value, Value)> = Vec::new();
    let mut redacted = 0usize;
    for event in events {
        if event.interface != field.interface || event.protocol != field.protocol {
            continue;
        }
        if let Some(message) = &field.message {
            if event.message_name != *message {
                continue;
            }
        }
        for_each_exposable_leaf_redacting(
            &served_ie_tree(event),
            &mut |ie_path, value, label, _decoded| {
                if ie_path == path_segments.as_slice() {
                    let seq = event
                        .packet_references
                        .first()
                        .map(|pr| pr.packet_number)
                        .unwrap_or(0);
                    hits.push((
                        event.capture_id.clone(),
                        seq,
                        event.event_id.clone(),
                        value.clone(),
                        label.map_or(Value::Null, |label| Value::String(label.to_owned())),
                    ));
                }
            },
            &mut |ie_path| {
                if ie_path == path_segments.as_slice() {
                    redacted += 1;
                }
            },
        );
    }
    if hits.is_empty() {
        return Some(ColumnFieldResult {
            redacted,
            value: Value::Null,
            label: Value::Null,
            proof: Vec::new(),
        });
    }
    // Ordre canonique : (capture_id, seq, event_id).
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let pick_proof = |i: usize| CriterionHit {
        criterion_index: 0,
        event_id: hits[i].2.clone(),
        capture_id: hits[i].0.clone(),
        seq: hits[i].1,
    };
    let result = match field.mode.as_str() {
        "last" => ColumnFieldResult {
            redacted,
            value: hits.last().map(|h| h.3.clone()).unwrap_or(Value::Null),
            label: hits.last().map(|h| h.4.clone()).unwrap_or(Value::Null),
            proof: vec![pick_proof(hits.len() - 1)],
        },
        "first" => ColumnFieldResult {
            redacted,
            value: hits.first().map(|h| h.3.clone()).unwrap_or(Value::Null),
            label: hits.first().map(|h| h.4.clone()).unwrap_or(Value::Null),
            proof: vec![pick_proof(0)],
        },
        "all" => {
            let values: Vec<Value> = hits.iter().map(|h| h.3.clone()).collect();
            let labels: Vec<Value> = hits.iter().map(|h| h.4.clone()).collect();
            let proofs: Vec<CriterionHit> = (0..hits.len()).map(pick_proof).collect();
            ColumnFieldResult {
                redacted,
                value: Value::Array(values),
                label: Value::Array(labels),
                proof: proofs,
            }
        }
        // 2.38.2 (audit CLAUDE1 7406364753 (b)) — valeurs uniques dans l'ordre
        // d'apparition ; la preuve garde chaque event qui a contribué.
        "distinct" => {
            let mut seen = BTreeSet::new();
            let mut values = Vec::new();
            let mut labels = Vec::new();
            for hit in &hits {
                if seen.insert(classify_value(&hit.3).1) {
                    values.push(hit.3.clone());
                    labels.push(hit.4.clone());
                }
            }
            ColumnFieldResult {
                redacted,
                value: Value::Array(values),
                label: Value::Array(labels),
                proof: (0..hits.len()).map(pick_proof).collect(),
            }
        }
        "count" => ColumnFieldResult {
            redacted,
            value: Value::from(hits.len()),
            label: Value::Null,
            proof: (0..hits.len()).map(pick_proof).collect(),
        },
        _ => ColumnFieldResult {
            redacted,
            value: Value::Null,
            label: Value::Null,
            proof: Vec::new(),
        },
    };
    Some(result)
}

// =====================================================================
// 2.66.5-a — POST /sessions/attribute-values (cœur OIRAN-POLARIS #14
// 7600615028 ordre 2 ; contrat 7555745590 §B, forme 7556226360)
// =====================================================================

/// Nombre maximal de sessions par requête : la page du Web.
pub const ATTRIBUTE_VALUES_SESSION_LIMIT: usize = 200;
/// Nombre maximal de valeurs distinctes servies par session.
pub const ATTRIBUTE_VALUES_PER_SESSION: usize = 5;

#[derive(Deserialize, Debug, Clone)]
pub struct AttributeValuesRequest {
    pub interface: String,
    pub protocol: String,
    pub message: String,
    pub param_path: String,
    #[serde(default)]
    pub session_ids: Vec<String>,
    /// 2.66.5-a2 (cœur #14 7606145034 §2) — jeu des sessions demandées,
    /// facultatif ; nécessaire pour un jeu fictif `SYNTH-*`, exclu par défaut.
    #[serde(default)]
    pub dataset_id: Option<String>,
    /// 2.67.20 (lot `SESSION_AMBIGUOUS`, cœur OIRAN-POLARIS #14 7638902340 ;
    /// audit DEV 7639001321) — paires `(dataset_id, session_id)`, comme
    /// `SessionsColumnsRequest::pairs` : un `session_id` n'est pas unique entre
    /// jeux, une sélection à cheval sur deux jeux s'exprime par paires.
    /// Exclusif de `session_ids` et `dataset_id`.
    #[serde(default)]
    pub pairs: Vec<(String, String)>,
}

/// Segment d'un chemin qui nomme une adresse IP : jamais servi en colonne
/// d'attribut (contrat 7555745590 §B : IP, IMEI, clé, SUCI, K/OPc/RES/XRES
/// refusés ; les identités et les clés sont déjà refusées par
/// `param_path_is_exposable`).
fn segment_names_an_address(segment: &str) -> bool {
    let normalized: String = segment
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    ["transportlayeraddress", "ipaddress", "ipv4", "ipv6", "ueip", "pdnaddress", "pduaddress"]
        .iter()
        .any(|marker| normalized.contains(marker))
}

/// Un attribut affichable en colonne : chemin exposable (ni identité, ni
/// matériau de clé) et aucun segment d'adresse IP.
pub fn attribute_is_displayable(param_path: &str) -> bool {
    param_path_is_exposable(param_path)
        && !param_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .any(segment_names_an_address)
}

/// Valeurs d'un attribut dans UNE session : `None` si l'attribut n'y est pas
/// vu (la session est alors absente de la réponse). Sinon
/// `{values, distinct_total, occurrences, truncated}` : valeurs distinctes
/// (au plus 5) dans l'ordre canonique `(capture_id, seq)` de leur première
/// apparition, nombre total de distinctes, occurrences doublons compris,
/// `truncated = distinct_total > values.len()`. Même parcours de feuilles
/// que les colonnes protocolaires (`for_each_exposable_leaf`), même clé de
/// dédoublonnage que leur mode `distinct` (`classify_value`).
pub fn attribute_values_on_session(
    events: &[CallFlowEvent],
    interface: &str,
    protocol: &str,
    message: &str,
    param_path: &str,
) -> (Option<Value>, usize) {
    let path_segments: Vec<&str> = param_path.split('/').filter(|s| !s.is_empty()).collect();
    let mut hits: Vec<(&str, u64, &str, Value)> = Vec::new();
    let mut redacted = 0usize;
    for event in events {
        if event.interface != interface
            || event.protocol != protocol
            || event.message_name != message
        {
            continue;
        }
        let seq = event
            .packet_references
            .first()
            .map(|reference| reference.packet_number)
            .unwrap_or(0);
        let wanted = |ie_path: &[String]| {
            ie_path.len() == path_segments.len()
                && ie_path.iter().zip(&path_segments).all(|(a, b)| a == b)
        };
        for_each_exposable_leaf_redacting(
            &served_ie_tree(event),
            &mut |ie_path, value, _label, _decoded| {
                if wanted(ie_path) {
                    hits.push((event.capture_id.as_str(), seq, event.event_id.as_str(), value.clone()));
                }
            },
            &mut |ie_path| {
                if wanted(ie_path) {
                    redacted += 1;
                }
            },
        );
    }
    if hits.is_empty() {
        return (None, redacted);
    }
    // Ordre canonique (capture_id, seq), event_id pour départager.
    hits.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    let occurrences = hits.len();
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    for (_, _, _, value) in hits {
        if seen.insert(classify_value(&value).1) && values.len() < ATTRIBUTE_VALUES_PER_SESSION {
            values.push(value);
        }
    }
    let distinct_total = seen.len();
    let body = serde_json::json!({
        "values": values,
        "distinct_total": distinct_total,
        "occurrences": occurrences,
        "truncated": distinct_total > values.len(),
    });
    (Some(body), redacted)
}

pub fn validate_fields(fields: &[ColumnField]) -> Result<(), String> {
    for (i, f) in fields.iter().enumerate() {
        if f.interface.is_empty() {
            return Err(format!("fields[{i}].interface is required"));
        }
        if f.protocol.is_empty() {
            return Err(format!("fields[{i}].protocol is required"));
        }
        if f.param_path.is_empty() {
            return Err(format!("fields[{i}].param_path is required"));
        }
        if !matches!(f.mode.as_str(), "last" | "first" | "all" | "distinct" | "count") {
            return Err(format!(
                "fields[{i}].mode must be one of last|first|all|distinct|count"
            ));
        }
    }
    Ok(())
}

/// 2.38.2 (cœur OIRAN-POLARIS #13 7406299982 §5 ; audit CLAUDE1 7406364753 (c))
/// — un chemin `IE/…/champ` est exposable s'il ne nomme ni une identité ni un
/// matériau de clé ou d'authentification.
pub fn param_path_is_exposable(param_path: &str) -> bool {
    param_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .all(segment_is_exposable)
}

/// 2.38.2 — premier champ demandé dont le chemin n'est pas exposable.
pub fn unexposable_field(fields: &[ColumnField]) -> Option<String> {
    fields
        .iter()
        .position(|field| !param_path_is_exposable(&field.param_path))
        .map(|index| format!("fields[{index}].param_path is not exposable"))
}

/// 2.38.3 (CLAUDE1 OIRAN-POLARIS #13 7406645539 ; cœur 7407046163 §1) — premier
/// critère de `/sessions/filter` dont le chemin n'est pas exposable.
pub fn unexposable_criterion(criteria: &[FilterCriterion]) -> Option<String> {
    criteria
        .iter()
        .position(|criterion| {
            criterion
                .param_path
                .as_deref()
                .is_some_and(|path| !param_path_is_exposable(path))
        })
        .map(|index| format!("criteria[{index}].param_path is not exposable"))
}

pub fn criterion_hit_to_json(hit: &CriterionHit) -> Value {
    json!({
        "criterion_index": hit.criterion_index,
        "event_id": hit.event_id,
        "capture_id": hit.capture_id,
        "seq": hit.seq,
    })
}

// =====================================================================
// 2.19.1 — PROTOCOL CATALOG SEARCH + PARAM
// =====================================================================

/// Classe un match sur le nom (message ou paramètre). Pertinence
/// décroissante : exact (1000), préfixe (500), contient (100). Comparaison
/// insensible à la casse ; la casse d'origine est préservée pour l'affichage.
///
/// 2.38.2 (audit CLAUDE1 7406364753 (a) défaut 1) — comparaison sur la forme
/// normalisée (alphanumérique, minuscules) : « establishment cause » trouve
/// `RRC-Establishment-Cause` et `RRCEstablishmentCause`. À défaut, tous les
/// mots de la saisie présents dans le nom (50).
fn relevance_score(haystack: &str, needle: &str) -> i32 {
    let hay = normalized_search_label(haystack);
    let words: Vec<String> = needle
        .split(char::is_whitespace)
        .map(normalized_search_label)
        .filter(|word| !word.is_empty())
        .collect();
    if hay.is_empty() || words.is_empty() {
        return 0;
    }
    let n = words.concat();
    if hay == n {
        1000
    } else if hay.starts_with(&n) {
        500
    } else if hay.contains(&n) {
        100
    } else if words.iter().all(|word| hay.contains(word.as_str())) {
        50
    } else {
        0
    }
}

fn normalized_search_label(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// Résultat d'un `/sessions/catalog/search`. Matches sur message
/// ET sur paramètre fusionnés, triés par pertinence décroissante
/// puis par (interface, protocol, message, param_path) stable.
pub fn search_protocol_tree(
    builder: &ProtocolTreeBuilder,
    needle: &str,
    interfaces_scope: &BTreeSet<String>,
    limit: usize,
) -> Vec<Value> {
    if needle.trim().is_empty() {
        return Vec::new();
    }
    let needle_trimmed = needle.trim();
    let mut rows: Vec<(i32, Value, String, String, String, String)> = Vec::new();
    // 1) Match sur message_name.
    for ((interface, protocol, message), occurrences) in &builder.message_counts {
        if !interfaces_scope.is_empty() && !interfaces_scope.contains(interface) {
            continue;
        }
        let score = relevance_score(message, needle_trimmed);
        if score == 0 {
            continue;
        }
        rows.push((
            score,
            json!({
                "interface": interface,
                "protocol": protocol,
                "message": message,
                "param_path": Value::Null,
                "type": "message",
                "occurrences": occurrences,
            }),
            interface.clone(),
            protocol.clone(),
            message.clone(),
            String::new(),
        ));
    }
    // 2) Match sur param_path (dernier segment ou segment contenant).
    for ((interface, protocol, message, path), observations) in &builder.params {
        if !interfaces_scope.is_empty() && !interfaces_scope.contains(interface) {
            continue;
        }
        let last_segment = path.rsplit('/').next().unwrap_or(path);
        let score = relevance_score(last_segment, needle_trimmed)
            .max(relevance_score(path, needle_trimmed));
        if score == 0 {
            continue;
        }
        rows.push((
            score,
            json!({
                "interface": interface,
                "protocol": protocol,
                "message": message,
                "param_path": path,
                "type": observations.type_kind,
                "occurrences": observations.occurrences,
            }),
            interface.clone(),
            protocol.clone(),
            message.clone(),
            path.clone(),
        ));
    }
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(&b.3))
            .then(a.4.cmp(&b.4))
            .then(a.5.cmp(&b.5))
    });
    rows.into_iter()
        .take(limit)
        .map(|(_, body, ..)| body)
        .collect()
}

/// Lookup d'un paramètre précis dans l'arbre. Retourne la fiche
/// détaillée (type, observed_values ≤50, min/max, occurrences, flag
/// `decoded_from_octets`, `truncated`+`distinct_values_seen` si
/// dépassement). Les `example_sessions` sont ajoutés par le
/// handler qui a l'accès aux events.
pub fn lookup_param(
    builder: &ProtocolTreeBuilder,
    interface: &str,
    protocol: &str,
    message: &str,
    param_path: &str,
) -> Option<Value> {
    let key = (
        interface.to_owned(),
        protocol.to_owned(),
        message.to_owned(),
        param_path.to_owned(),
    );
    let obs = builder.params.get(&key)?;
    let truncated_total = builder
        .distinct_seen
        .get(&key)
        .copied()
        .unwrap_or_else(|| obs.observed_values.len());
    let mut body = obs.to_json(truncated_total);
    if let Some(object) = body.as_object_mut() {
        object.insert("interface".into(), Value::String(interface.to_owned()));
        object.insert("protocol".into(), Value::String(protocol.to_owned()));
        object.insert("message".into(), Value::String(message.to_owned()));
        object.insert("param_path".into(), Value::String(param_path.to_owned()));
    }
    Some(body)
}

/// Rend `message_counts` + `params` accessibles au handler pour
/// collecter des exemples sans ré-ingester les events.
impl ProtocolTreeBuilder {
    pub fn knows_message(&self, interface: &str, protocol: &str, message: &str) -> bool {
        self.message_counts
            .contains_key(&(interface.to_owned(), protocol.to_owned(), message.to_owned()))
    }

    pub fn knows_param(
        &self,
        interface: &str,
        protocol: &str,
        message: &str,
        param_path: &str,
    ) -> bool {
        self.params.contains_key(&(
            interface.to_owned(),
            protocol.to_owned(),
            message.to_owned(),
            param_path.to_owned(),
        ))
    }
}

/// Scanne les events d'un flow pour collecter les ≤ N tuples
/// `(session_id, event_id, capture_id, seq)` qui portent le
/// paramètre `(interface, protocol, message, param_path)`.
/// Ordre canonique (capture_id, seq, event_id).
pub fn collect_param_example_sessions<'a, F>(
    flows: F,
    interface: &str,
    protocol: &str,
    message: &str,
    param_path: &str,
    max: usize,
) -> Vec<Value>
where
    F: IntoIterator<Item = (&'a str, &'a [CallFlowEvent])>,
{
    let path_segments: Vec<String> = param_path
        .split('/')
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .collect();
    let mut hits: Vec<(String, u64, String, String)> = Vec::new();
    for (session_id, events) in flows {
        for event in events {
            if event.interface != interface
                || event.protocol != protocol
                || event.message_name != message
            {
                continue;
            }
            let mut found = false;
            for_each_exposable_leaf(
                &served_ie_tree(event),
                &mut |ie_path, _value, _label, _decoded| {
                    if ie_path == path_segments.as_slice() {
                        found = true;
                    }
                },
            );
            if !found {
                continue;
            }
            let seq = event
                .packet_references
                .first()
                .map(|pr| pr.packet_number)
                .unwrap_or(0);
            hits.push((
                event.capture_id.clone(),
                seq,
                event.event_id.clone(),
                session_id.to_owned(),
            ));
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    hits.into_iter()
        .take(max)
        .map(|(capture_id, seq, event_id, session_id)| {
            json!({
                "session_id": session_id,
                "event_id": event_id,
                "capture_id": capture_id,
                "seq": seq,
            })
        })
        .collect()
}

pub fn field_result_to_json(field: &ColumnField, result: &ColumnFieldResult) -> Value {
    let proof: Vec<Value> = result
        .proof
        .iter()
        .map(|p| {
            json!({
                "event_id": p.event_id,
                "capture_id": p.capture_id,
                "seq": p.seq,
            })
        })
        .collect();
    json!({
        "interface": field.interface,
        "protocol": field.protocol,
        "message": field.message,
        "param_path": field.param_path,
        "mode": field.mode,
        "value": result.value,
        "label": result.label,
        "proof": proof,
        "redacted": result.redacted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_present_columns_remain_after_projection() {
        let mut summary = json!({
            "session_id": "s1",
            "dataset_id": "d1",
            "dataset_kind": "HISTORICAL",
            "technology": "5G SA",
            "ue_pseudonym": "psn-aaa",
            "state": "ACTIVE_WITH_USER_PLANE",
            "procedure": "PDUSessionEstablishment",
            "message_count": 42,
        });
        let requested: BTreeSet<String> = ["state"].into_iter().map(String::from).collect();
        project_columns(&mut summary, &requested);
        let object = summary.as_object().unwrap();
        assert!(object.contains_key("session_id"));
        assert!(object.contains_key("dataset_id"));
        assert!(object.contains_key("dataset_kind"));
        assert!(object.contains_key("technology"));
        assert!(object.contains_key("state"));
        assert!(!object.contains_key("procedure"));
        assert!(!object.contains_key("message_count"));
        assert!(!object.contains_key("ue_pseudonym"));
    }

    #[test]
    fn projection_does_not_invent_missing_columns() {
        let mut summary = json!({
            "session_id": "s1",
            "dataset_id": "d1",
            "dataset_kind": "HISTORICAL",
            "technology": "5G SA",
        });
        let requested: BTreeSet<String> = ["user_plane_packets"]
            .into_iter()
            .map(String::from)
            .collect();
        project_columns(&mut summary, &requested);
        let object = summary.as_object().unwrap();
        assert!(!object.contains_key("user_plane_packets"));
        assert_eq!(object.len(), 4, "only always-present survive");
    }

    #[test]
    fn validate_columns_rejects_unknown_name() {
        let error = validate_columns(&["state".into(), "not_a_real_column".into()]).unwrap_err();
        assert_eq!(error, "not_a_real_column");
    }

    #[test]
    fn validate_columns_accepts_all_catalog_names() {
        let names: Vec<String> = known_column_names().into_iter().collect();
        let accepted = validate_columns(&names).unwrap();
        assert_eq!(accepted.len(), known_column_names().len());
    }

    #[test]
    fn catalog_never_lists_clear_identity_columns() {
        // Règle Sadok 2026-11-14 : aucune colonne nommée imsi/supi/
        // msisdn/imei/guti/tmsi/suci en clair dans le catalog.
        let forbidden = [
            "imsi", "supi", "suci", "msisdn", "imei", "imeisv", "guti", "tmsi", "pei",
        ];
        for column in columns_catalog() {
            let name = column
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            for banned in &forbidden {
                assert!(
                    !name.contains(banned)
                        || name.contains("pseudonym")
                        || name.contains("identities"),
                    "forbidden clear identity column name: {name}"
                );
            }
        }
    }

    // 2.19.1 tests — protocol tree, criteria, fields, search, param.

    use callflow_schema::{CallFlow, CallFlowEvent, EventAccounting, Participant};
    use session_engine::{Association, PacketRef};

    fn mk_event(
        id: &str,
        interface: &str,
        protocol: &str,
        message_name: &str,
        decoded_ie_tree: Value,
        capture_id: &str,
        packet_number: u64,
    ) -> CallFlowEvent {
        CallFlowEvent {
            event_id: id.into(),
            stable_event_key: String::new(),
            timestamp: "2026-11-16T00:00:00.000000000Z".into(),
            timestamp_ns: "0".into(),
            interface: interface.into(),
            protocol: protocol.into(),
            message_name: message_name.into(),
            source_participant: "gNB".into(),
            destination_participant: "AMF".into(),
            direction: "RAN_TO_CORE".into(),
            decoded_ie_tree: decoded_ie_tree.into(),
            decoding_status: "DECODED".into(),
            semantic_status: "NORMAL".into(),
            association: Association::Session,
            procedure_group: "test".into(),
            packet_references: vec![PacketRef {
                rotation_index: None,
                original_segment_name: None,
                sctp_association: None,
                source_file: "x".into(),
                packet_number,
                byte_offset: 0,
                interface_id: 0,
                captured_length: 64,
                original_length: 64,
            }],
            capture_id: capture_id.into(),
            decoder_name: "test".into(),
            decoder_version: "test".into(),
            raw_payload_reference: "sha256:x".into(),
            errors: vec![],
            probe_id: None,
            probe_type: None,
            physical_link: None,
            timestamp_source: None,
        }
    }

    fn mk_flow(session_id: &str, events: Vec<CallFlowEvent>) -> CallFlow {
        CallFlow {
            callflow_id: format!("cf-{session_id}"),
            session_id: session_id.into(),
            technology: "5G SA".into(),
            start_timestamp: "2026-11-16T00:00:00.000000000Z".into(),
            end_timestamp: "2026-11-16T00:00:00.000000000Z".into(),
            participants: vec![
                Participant {
                    id: "gNB".into(),
                    role: "gNB".into(),
                    addresses: vec!["10.0.0.1".into()],
                },
                Participant {
                    id: "AMF".into(),
                    role: "AMF".into(),
                    addresses: vec!["198.51.100.20".into()],
                },
            ],
            interfaces: vec!["N2".into()],
            procedures: vec![],
            events,
            correlation_edges: vec![],
            correlation_status: Default::default(),
            decoder_versions: Default::default(),
            schema_version: "1.5.0".into(),
            capture_references: vec!["run-001".into()],
            accounting: EventAccounting {
                source_events: 0,
                session_events: 0,
                background_events: 0,
                unmatched_events: 0,
                duplicate_events: 0,
                extra_events: 0,
            },
            unresolved_fields: 0,
        }
    }

    /// 2.19.1 — `ProtocolTreeBuilder` publie les valeurs réellement
    /// observées (≤ 50, comptées), min/max numériques, et le flag
    /// `decoded_from_octets=true` pour une IE marquée DECODED.
    #[test]
    fn protocol_tree_publishes_observed_values_and_min_max() {
        let event_a = mk_event(
            "e1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([
                {"name": "RAN-UE-NGAP-ID", "value": "4", "status": "DECODED"},
                {"name": "Cause", "value": "cause=1", "status": "DECODED"},
            ]),
            "cap-a",
            7,
        );
        let event_b = mk_event(
            "e2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([
                {"name": "RAN-UE-NGAP-ID", "value": "9", "status": "DECODED"},
                {"name": "Cause", "value": "cause=42", "status": "DECODED"},
            ]),
            "cap-a",
            12,
        );
        let mut builder = ProtocolTreeBuilder::new();
        for e in [&event_a, &event_b] {
            builder.observe_event(e);
        }
        let tree = builder.to_protocol_tree_json();
        // Shape : array of interfaces → protocols → messages.
        let n2 = tree
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["interface"] == "N2")
            .unwrap();
        let ngap = n2["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["protocol"] == "NGAP")
            .unwrap();
        // 2.65.0 — l'arbre porte aussi les messages décodables jamais vus :
        // le nœud observé est cherché par son nom.
        let message = ngap["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|message| message["message"] == "PDUSessionResourceSetupResponse")
            .unwrap();
        assert_eq!(message["message"], "PDUSessionResourceSetupResponse");
        assert_eq!(message["detail"]["occurrences"], 2);
        let params = message["detail"]["params"].as_array().unwrap();
        let ran_ue = params
            .iter()
            .find(|p| p["param_path"] == "RAN-UE-NGAP-ID")
            .unwrap();
        assert_eq!(ran_ue["occurrences"], 2);
        assert_eq!(ran_ue["decoded_from_octets"], true);
        assert_eq!(ran_ue["min"], 4);
        assert_eq!(ran_ue["max"], 9);
        // 2 valeurs distinctes {"4","9"} chacune comptée 1.
        let values = ran_ue["observed_values"].as_array().unwrap();
        assert_eq!(values.len(), 2);
    }

    /// 2.19.1 — tous les opérateurs (eq, ne, gt, lt, contains, in).
    #[test]
    fn criteria_operators_match_expected_events() {
        let event = mk_event(
            "e1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "42", "status": "DECODED"}]),
            "cap-a",
            1,
        );
        let eq_crit = FilterCriterion {
            interface: Some("N2".into()),
            protocol: Some("NGAP".into()),
            message: "PDUSessionResourceSetupResponse".into(),
            param_path: Some("Cause".into()),
            op: "eq".into(),
            value: Some(json!("42")),
            values: None,
        };
        assert!(evaluate_criterion(&event, &eq_crit).is_some());
        let ne_crit = FilterCriterion { op: "ne".into(), value: Some(json!("99")), ..eq_crit.clone() };
        assert!(evaluate_criterion(&event, &ne_crit).is_some());
        let gt_crit = FilterCriterion { op: "gt".into(), value: Some(json!("40")), ..eq_crit.clone() };
        assert!(evaluate_criterion(&event, &gt_crit).is_some());
        let lt_crit = FilterCriterion { op: "lt".into(), value: Some(json!("100")), ..eq_crit.clone() };
        assert!(evaluate_criterion(&event, &lt_crit).is_some());
        let contains_crit = FilterCriterion {
            op: "contains".into(),
            value: Some(json!("4")),
            ..eq_crit.clone()
        };
        assert!(evaluate_criterion(&event, &contains_crit).is_some());
        let in_crit = FilterCriterion {
            op: "in".into(),
            value: None,
            values: Some(vec![json!("1"), json!("42"), json!("99")]),
            ..eq_crit.clone()
        };
        assert!(evaluate_criterion(&event, &in_crit).is_some());
        // Non-match : cause doit être 99.
        let no_match = FilterCriterion {
            op: "eq".into(),
            value: Some(json!("99")),
            ..eq_crit
        };
        assert!(evaluate_criterion(&event, &no_match).is_none());
    }

    /// 2.19.1 — AND / OR combinator + matched_criteria pointe le
    /// bon event.
    #[test]
    fn criteria_combinator_and_or_and_matched_hits_point_events() {
        let event_a = mk_event(
            "ea",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "42", "status": "DECODED"}]),
            "cap-a",
            10,
        );
        let event_b = mk_event(
            "eb",
            "N2",
            "NGAP",
            "InitialContextSetupResponse",
            json!([{"name": "Cause", "value": "1", "status": "DECODED"}]),
            "cap-a",
            20,
        );
        let events = vec![event_a.clone(), event_b.clone()];
        let crit1 = FilterCriterion {
            interface: None,
            protocol: None,
            message: "PDUSessionResourceSetupResponse".into(),
            param_path: Some("Cause".into()),
            op: "eq".into(),
            value: Some(json!("42")),
            values: None,
        };
        let crit2 = FilterCriterion {
            interface: None,
            protocol: None,
            message: "InitialContextSetupResponse".into(),
            param_path: Some("Cause".into()),
            op: "eq".into(),
            value: Some(json!("1")),
            values: None,
        };
        // AND : les 2 crit doivent chacun matcher ≥ 1 event.
        let (hits_and, passes_and) =
            aggregate_session_hits(&events, &[crit1.clone(), crit2.clone()], &FilterCombinator::And);
        assert!(passes_and);
        assert_eq!(hits_and.len(), 2);
        // matched_hits pointent les bons events.
        assert!(hits_and
            .iter()
            .any(|h| h.event_id == "ea" && h.criterion_index == 0 && h.seq == 10));
        assert!(hits_and
            .iter()
            .any(|h| h.event_id == "eb" && h.criterion_index == 1 && h.seq == 20));

        // OR : un seul critère suffit.
        let crit_absent = FilterCriterion {
            interface: None,
            protocol: None,
            message: "DoesNotExist".into(),
            param_path: None,
            op: "eq".into(),
            value: None,
            values: None,
        };
        let (_hits_or, passes_or) = aggregate_session_hits(
            &events,
            &[crit_absent, crit1.clone()],
            &FilterCombinator::Or,
        );
        assert!(passes_or);

        // AND avec un critère absent → passes=false.
        let (_hits, passes) = aggregate_session_hits(
            &events,
            &[crit1, FilterCriterion {
                interface: None,
                protocol: None,
                message: "DoesNotExist".into(),
                param_path: None,
                op: "eq".into(),
                value: None,
                values: None,
            }],
            &FilterCombinator::And,
        );
        assert!(!passes);
    }

    /// 2.19.1 — les 4 modes de `ColumnField` et la preuve
    /// `{event_id, capture_id, seq}` en ordre canonique.
    /// 2.66.5-a (cœur #14 7556226360) — 8 valeurs distinctes, servies dans
    /// l'ordre canonique `(capture_id, seq)` même si les events arrivent dans
    /// le désordre : `values` de longueur 5, `distinct_total` 8, `occurrences`
    /// doublons compris, `truncated` vrai. Attribut absent → `None`.
    #[test]
    fn attribute_values_are_canonical_distinct_and_truncated_2_66_5_a() {
        let cause = |id: &str, value: &str, capture: &str, seq: u64| {
            mk_event(
                id,
                "N2",
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([{"name": "Cause", "value": value, "status": "DECODED"}]),
                capture,
                seq,
            )
        };
        // Ordre d'arrivée volontairement non canonique ; "3" vu deux fois.
        let events = vec![
            cause("e9", "8", "cap-b", 5),
            cause("e1", "3", "cap-a", 90),
            cause("e2", "1", "cap-a", 10),
            cause("e3", "2", "cap-a", 20),
            cause("e4", "3", "cap-a", 30),
            cause("e5", "4", "cap-a", 40),
            cause("e6", "5", "cap-a", 50),
            cause("e7", "6", "cap-a", 60),
            cause("e8", "7", "cap-a", 70),
            mk_event("x", "N2", "NGAP", "InitialUEMessage",
                json!([{"name": "Cause", "value": "99", "status": "DECODED"}]), "cap-a", 1),
        ];
        let (body, redacted) = attribute_values_on_session(
            &events, "N2", "NGAP", "PDUSessionResourceSetupResponse", "Cause",
        );
        let body = body.expect("attribute seen");
        assert_eq!(redacted, 0);
        assert_eq!(body["values"], json!(["1", "2", "3", "4", "5"]));
        assert_eq!(body["distinct_total"], 8);
        assert_eq!(body["occurrences"], 9);
        assert_eq!(body["truncated"], true);
        assert!(attribute_values_on_session(
            &events, "N2", "NGAP", "PDUSessionResourceSetupResponse", "NoSuchParam",
        )
        .0
        .is_none());
        for refused in ["TransportLayerAddress", "IE/ipv4_address", "UE-IP", "IMEISV", "SUCI", "OPc", "RES*"] {
            assert!(!attribute_is_displayable(refused), "{refused} must be refused");
        }
        assert!(attribute_is_displayable("Cause"));
    }

    /// 2.66.5-a1 (cœur #14 7603056860 §2) — ce que le refus par contenu
    /// omet, et ce qu'il laisse passer. Adresses construites à l'exécution.
    #[test]
    fn sensitive_values_are_read_by_content_2_66_5_a1() {
        let ipv4 = std::net::Ipv4Addr::new(192, 0, 2, 41).to_string();
        let ipv6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x29).to_string();
        let digits15 = "1".repeat(15);
        let hex = |octets: &[u8]| octets.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let ipv4_octets = hex(&std::net::Ipv4Addr::new(192, 0, 2, 42).octets());
        let ipv6_octets = format!(
            "0x{}",
            hex(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x29).octets())
        );
        let sensitive = [
            ("NeutralLeaf", json!(ipv4)),
            ("NeutralLeaf", json!(ipv6)),
            ("NeutralLeaf", json!(format!("{ipv4}:2152"))),
            ("NeutralLeaf", json!(format!("erab_id=5,transport_layer_address={ipv4},erab_teid=0x01020304"))),
            ("NeutralLeaf", json!(digits15)),
            ("NeutralLeaf", json!(format!("id={}", "2".repeat(14)))),
            ("TransportLayerAddress", json!(ipv4_octets)),
            ("transportLayerAddress", json!(ipv6_octets)),
        ];
        for (name, value) in &sensitive {
            assert!(value_is_sensitive(name, value), "{name}={value} must be omitted");
        }
        let served = [
            ("gTP-TEID", json!("0x01020304")),
            ("NeutralLeaf", json!(ipv4_octets)),
            ("NeutralLeaf", json!("2.66.5")),
            ("NeutralLeaf", json!("1".repeat(13))),
            ("NeutralLeaf", json!("1".repeat(19))),
            ("NeutralLeaf", json!("12:34:56")),
            ("Cause", json!(42)),
            ("NeutralLeaf", json!("radioNetwork=user-inactivity")),
        ];
        for (name, value) in &served {
            assert!(!value_is_sensitive(name, value), "{name}={value} must be served");
        }
        // La feuille omise est comptée sur le chemin demandé, jamais servie.
        let event = mk_event(
            "e1", "N2", "NGAP", "GuardMessageA1",
            json!([{"name": "NeutralLeaf", "value": ipv4, "status": "DECODED"}]),
            "cap-a", 1,
        );
        let (body, redacted) = attribute_values_on_session(
            std::slice::from_ref(&event), "N2", "NGAP", "GuardMessageA1", "NeutralLeaf",
        );
        assert!(body.is_none());
        assert_eq!(redacted, 1);
        let field = ColumnField {
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message: Some("GuardMessageA1".into()),
            param_path: "NeutralLeaf".into(),
            mode: "last".into(),
        };
        let result = evaluate_field_on_session(std::slice::from_ref(&event), &field).unwrap();
        assert!(result.value.is_null());
        assert_eq!(result.redacted, 1);
    }

    /// 2.66.5-b1 (cœur #14 7604906588) — la portée `interfaces=` déduite de
    /// l'arbre sans portée est égale à l'arbre construit sur les seuls events
    /// de la portée ; un protocole observé dans et hors de la portée → `None`.
    #[test]
    fn scoped_protocol_tree_equals_a_scoped_build_2_66_5_b1() {
        let ngap = |id: &str, message: &str| mk_event(id, "N2", "NGAP", message,
            json!([{"name": "AMF-UE-NGAP-ID", "value": "7", "status": "DECODED"}]), "cap-a", 1);
        let pfcp = |id: &str, message: &str| mk_event(id, "N4", "PFCP", message,
            json!([{"name": "Cause", "value": "1", "status": "DECODED"}]), "cap-a", 2);
        let sessions = vec![
            vec![ngap("a1", "InitialUEMessage"), pfcp("a2", "Session Establishment Request")],
            vec![ngap("b1", "DownlinkNASTransport · InitialContextSetupRequest")],
        ];
        let build = |scope: Option<&str>, sessions: &[Vec<CallFlowEvent>]| {
            let mut builder = ProtocolTreeBuilder::new();
            for events in sessions {
                for event in events {
                    if scope.is_none_or(|interface| event.interface == interface) {
                        builder.observe_event(event);
                    }
                }
                builder.end_session();
            }
            builder.to_protocol_tree_json()
        };
        let default_tree = build(None, &sessions);
        for interface in ["N2", "N4", "N3"] {
            let scope = BTreeSet::from([interface.to_owned()]);
            assert_eq!(
                scoped_protocol_tree(&default_tree, &scope),
                Some(build(Some(interface), &sessions)),
                "scope {interface}"
            );
        }
        // Même protocole sur deux interfaces : pas de déduction.
        let mut shared = sessions.clone();
        shared.push(vec![mk_event("c1", "N3", "NGAP", "InitialUEMessage",
            json!([{"name": "AMF-UE-NGAP-ID", "value": "8", "status": "DECODED"}]), "cap-a", 3)]);
        let shared_tree = build(None, &shared);
        assert_eq!(scoped_protocol_tree(&shared_tree, &BTreeSet::from(["N2".to_owned()])), None);
    }

    #[test]
    fn column_field_modes_last_first_all_count_with_proof() {
        let e1 = mk_event(
            "e1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "1", "status": "DECODED"}]),
            "cap-a",
            10,
        );
        let e2 = mk_event(
            "e2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "42", "status": "DECODED"}]),
            "cap-a",
            30,
        );
        let events = vec![e1, e2];
        let base = ColumnField {
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message: Some("PDUSessionResourceSetupResponse".into()),
            param_path: "Cause".into(),
            mode: "last".into(),
        };
        let last = evaluate_field_on_session(&events, &base).unwrap();
        assert_eq!(last.value, json!("42"));
        assert_eq!(last.proof[0].event_id, "e2");
        assert_eq!(last.proof[0].seq, 30);

        let first = evaluate_field_on_session(
            &events,
            &ColumnField { mode: "first".into(), ..base.clone() },
        )
        .unwrap();
        assert_eq!(first.value, json!("1"));
        assert_eq!(first.proof[0].event_id, "e1");

        let all = evaluate_field_on_session(
            &events,
            &ColumnField { mode: "all".into(), ..base.clone() },
        )
        .unwrap();
        assert_eq!(all.value, json!(["1", "42"]));
        assert_eq!(all.proof.len(), 2);

        let count = evaluate_field_on_session(
            &events,
            &ColumnField { mode: "count".into(), ..base.clone() },
        )
        .unwrap();
        assert_eq!(count.value, json!(2));

        // Absent → value Null.
        let absent = evaluate_field_on_session(
            &events,
            &ColumnField {
                param_path: "MissingParam".into(),
                ..base
            },
        )
        .unwrap();
        assert_eq!(absent.value, Value::Null);
        assert!(absent.proof.is_empty());
    }

    /// 2.19.1 — recherche : exact > préfixe > contient, insensible
    /// à la casse. Scope `interfaces` applique.
    #[test]
    fn search_protocol_tree_orders_by_relevance_and_scopes_by_interface() {
        let events = vec![
            mk_event(
                "e1",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([{"name": "Cause", "value": "1", "status": "DECODED"}]),
                "cap-a",
                1,
            ),
            mk_event(
                "e2",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                json!([{"name": "Cause", "value": "1", "status": "DECODED"}]),
                "cap-b",
                2,
            ),
        ];
        let mut builder = ProtocolTreeBuilder::new();
        for e in &events {
            builder.observe_event(e);
        }
        let results = search_protocol_tree(&builder, "Cause", &BTreeSet::new(), 50);
        // "Cause" matche exactement le param path → score max.
        assert!(!results.is_empty());
        assert_eq!(results[0]["param_path"], "Cause");
        // Scope N2 uniquement : exclut PFCP.
        let n2_only: BTreeSet<String> = ["N2".into()].into_iter().collect();
        let scoped = search_protocol_tree(&builder, "Cause", &n2_only, 50);
        for row in scoped {
            assert_eq!(row["interface"], "N2");
        }
    }

    /// 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173) — un paramètre à valeurs
    /// normalisées (`Cause` NGAP) sert toute son énumération : la valeur
    /// observée (radioNetwork 0) marquée observée avec son compte, et une
    /// valeur jamais vue (user-inactivity) avec son libellé 3GPP et un
    /// compte nul.
    #[test]
    fn enumerated_params_serve_every_standard_value_2_58_2() {
        let event = mk_event(
            "e-enum",
            "N2",
            "NGAP",
            "UEContextReleaseRequest",
            json!([{"name": "Cause", "value": "cause_category=radio_network,cause_value=0",
                    "status": "DECODED"}]),
            "cap-enum",
            1,
        );
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&event);
        let tree = builder.to_protocol_tree_json();
        // 2.65.0 — nœud observé cherché par son nom (l'arbre porte aussi
        // les messages décodables jamais vus).
        let ngap = tree[0]["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .find(|protocol| protocol["protocol"] == "NGAP")
            .unwrap();
        let message = ngap["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|message| message["message"] == "UEContextReleaseRequest")
            .unwrap();
        let param = &message["detail"]["params"][0];
        assert_eq!(param["param_path"], "Cause");
        let values = param["values"].as_array().expect("enumerated values");
        assert_eq!(values.len(), 45 + 2 + 4 + 7 + 6);
        assert_eq!(
            values[0],
            json!({"value": "cause_category=radio_network,cause_value=0",
                   "label": "radioNetwork · unspecified (0)", "observed": true, "count": 1})
        );
        assert!(values.contains(&json!({
            "value": "cause_category=radio_network,cause_value=20",
            "label": "radioNetwork · user-inactivity (20)", "observed": false, "count": 0})));
    }

    /// 2.59.4-r1 (audit CLAUDE1 OIRAN-POLARIS #14 7481124753 D1, incident
    /// Sadok 7480957743) — une IE à valeur `clé=N` publie deux paramètres :
    /// l'IE (valeur indexée `clé=N`) et son sous-champ `IE/clé` (valeur
    /// indexée `N`). Chaque paramètre énuméré sert des valeurs à la forme
    /// indexée de SON chemin : une valeur observée appartient à
    /// l'énumération (libellé 3GPP), un critère `eq` sur elle trouve l'event,
    /// une valeur non observée n'en trouve aucun, et le sous-champ RRC sert
    /// `4` (mo-Data), jamais `rrc_establishment_cause=4`, qui ne peut rien
    /// rendre. Couvre RRC NGAP et S1AP, Result-Code et
    /// Experimental-Result-Code Diameter, Cause PFCP (CLAUDE1 7481285531).
    #[test]
    fn enumerated_values_follow_the_indexed_form_of_each_path_2_59_4_r1() {
        let events = vec![
            mk_event("ngap", "N2", "NGAP", "InitialUEMessage",
                json!([{"id": 90, "name": "RRCEstablishmentCause", "value": "rrc_establishment_cause=3", "status": "DECODED"}]),
                "cap-a", 1),
            mk_event("s1ap", "S1-MME", "S1AP", "InitialUEMessage",
                json!([{"id": 134, "name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=3", "status": "DECODED"}]),
                "cap-a", 2),
            mk_event("dia", "S6a", "Diameter", "Update-Location-Answer",
                json!([{"name": "Result-Code", "value": "result_code=2001", "status": "DECODED"}]),
                "cap-a", 3),
            mk_event("pfcp", "N4", "PFCP", "Session Establishment Response",
                json!([{"name": "Cause", "value": "cause=1", "status": "DECODED"}]),
                "cap-a", 4),
            mk_event("dia-exp", "S6a", "Diameter", "Authentication-Information-Answer",
                json!([{"name": "Experimental-Result-Code", "value": "experimental_result_code=5001", "status": "DECODED"}]),
                "cap-a", 5),
        ];
        let mut builder = ProtocolTreeBuilder::new();
        for event in &events {
            builder.observe_event(event);
        }
        let tree = builder.to_protocol_tree_json();
        let mut enumerated = Vec::new();
        for interface in tree.as_array().unwrap() {
            for protocol in interface["protocols"].as_array().unwrap() {
                for message in protocol["messages"].as_array().unwrap() {
                    for param in message["detail"]["params"].as_array().into_iter().flatten() {
                        if param["enumerated"] == true {
                            enumerated.push((
                                interface["interface"].as_str().unwrap_or_default().to_owned(),
                                protocol["protocol"].as_str().unwrap_or_default().to_owned(),
                                message["message"].as_str().unwrap_or_default().to_owned(),
                                param.clone(),
                            ));
                        }
                    }
                }
            }
        }
        let paths: BTreeSet<String> = enumerated
            .iter()
            .map(|(_, _, _, param)| param["param_path"].as_str().unwrap().to_owned())
            .collect();
        for path in [
            "RRCEstablishmentCause",
            "RRCEstablishmentCause/rrc_establishment_cause",
            "RRC-Establishment-Cause/rrc_establishment_cause",
            "Result-Code/result_code",
            "Experimental-Result-Code/experimental_result_code",
            "Cause/cause",
        ] {
            assert!(paths.contains(path), "{path} is not an enumerated parameter: {paths:?}");
        }
        for (interface, protocol, message, param) in &enumerated {
            let path = param["param_path"].as_str().unwrap();
            for value in param["values"].as_array().unwrap() {
                let criterion = FilterCriterion {
                    interface: Some(interface.clone()),
                    protocol: Some(protocol.clone()),
                    message: message.clone(),
                    param_path: Some(path.to_owned()),
                    op: "eq".into(),
                    value: Some(value["value"].clone()),
                    values: None,
                };
                if value["observed"] != true {
                    // Une valeur non observée ne rend aucun event.
                    assert!(
                        events.iter().all(|event| evaluate_criterion(event, &criterion).is_none()),
                        "{path}: the non-observed value {} matches an event",
                        value["value"]
                    );
                    continue;
                }
                assert!(
                    value["label"].is_string(),
                    "{path}: the observed value {} is not in the enumeration served for this path",
                    value["value"]
                );
                assert!(
                    events.iter().any(|event| evaluate_criterion(event, &criterion).is_some()),
                    "{path}: filtering on the observed value {} finds no event",
                    value["value"]
                );
            }
        }
        let rrc = &enumerated
            .iter()
            .find(|(interface, _, _, param)| {
                interface == "N2"
                    && param["param_path"] == "RRCEstablishmentCause/rrc_establishment_cause"
            })
            .unwrap()
            .3;
        let values = rrc["values"].as_array().unwrap();
        assert!(
            values.iter().all(|value| !value["value"]
                .as_str()
                .unwrap_or_default()
                .starts_with("rrc_establishment_cause=")),
            "the sub-field serves the IE form, which it never indexes"
        );
        let mo_data = values.iter().find(|value| value["value"] == "4").expect("mo-Data (4)");
        assert_eq!(mo_data["observed"], false);
        assert!(mo_data["label"].as_str().unwrap().ends_with("(4)"), "{mo_data}");
    }

    /// 2.19.1 — fiche param : type, observed_values ≤ 50, min/max.
    #[test]
    fn lookup_param_returns_type_and_observed_values_bag() {
        let event = mk_event(
            "e1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "42", "status": "DECODED"}]),
            "cap-a",
            1,
        );
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&event);
        let body = lookup_param(
            &builder,
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            "Cause",
        )
        .unwrap();
        assert_eq!(body["type"], "integer");
        assert_eq!(body["occurrences"], 1);
        assert_eq!(body["min"], 42);
        assert_eq!(body["max"], 42);
        let values = body["observed_values"].as_array().unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0]["value"], "42");
        assert_eq!(values[0]["count"], 1);
    }

    /// 2.19.1 — `collect_param_example_sessions` renvoie ≤ N
    /// exemples triés (capture_id, seq, event_id).
    #[test]
    fn param_example_sessions_are_bounded_and_canonically_ordered() {
        let e_late = mk_event(
            "e-late",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "42", "status": "DECODED"}]),
            "cap-a",
            100,
        );
        let e_early = mk_event(
            "e-early",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            json!([{"name": "Cause", "value": "1", "status": "DECODED"}]),
            "cap-a",
            10,
        );
        let flow_a = mk_flow("s1", vec![e_late]);
        let flow_b = mk_flow("s2", vec![e_early]);
        let examples = collect_param_example_sessions(
            [
                (flow_a.session_id.as_str(), flow_a.events.as_slice()),
                (flow_b.session_id.as_str(), flow_b.events.as_slice()),
            ],
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            "Cause",
            5,
        );
        assert_eq!(examples.len(), 2);
        // Ordre canonique : seq=10 avant seq=100.
        assert_eq!(examples[0]["seq"], 10);
        assert_eq!(examples[0]["session_id"], "s2");
        assert_eq!(examples[1]["seq"], 100);
    }

    /// 2.19.1 — les IEs identité (imsi/supi/imei/…) ne contribuent
    /// PAS aux observed_values de l'arbre.
    #[test]
    fn protocol_tree_excludes_clear_identity_ies_from_value_bag() {
        let event = mk_event(
            "e1",
            "N2",
            "NAS-5GMM",
            "Registration Request",
            json!([
                {"name": "imsi", "value": "001011234567890", "status": "DECODED"},
                {"name": "Cause", "value": "42", "status": "DECODED"},
            ]),
            "cap-a",
            1,
        );
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&event);
        let body = lookup_param(&builder, "N2", "NAS-5GMM", "Registration Request", "imsi");
        assert!(
            body.is_none(),
            "imsi path must never be ingested into the tree"
        );
        // Mais Cause est bien là.
        assert!(lookup_param(&builder, "N2", "NAS-5GMM", "Registration Request", "Cause").is_some());
    }

    /// 2.19.1 — observed_values est plafonné à `MAX_DISTINCT_VALUES_PER_PARAM` et
    /// `truncated=true` + `distinct_values_seen` signalés.
    #[test]
    fn protocol_tree_caps_distinct_values_and_signals_truncation() {
        let mut builder = ProtocolTreeBuilder::new();
        for i in 0..120 {
            let event = mk_event(
                "eX",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([{"name": "Cause", "value": format!("{i}"), "status": "DECODED"}]),
                "cap-a",
                i as u64,
            );
            builder.observe_event(&event);
        }
        let body = lookup_param(
            &builder,
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            "Cause",
        )
        .unwrap();
        let values = body["observed_values"].as_array().unwrap();
        assert_eq!(values.len(), MAX_DISTINCT_VALUES_PER_PARAM);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["distinct_values_seen"], 120);
    }

    /// 2.38.2 (cœur #13 7406299982 ; audit CLAUDE1 7406364753 (a)) — la
    /// recherche ignore casse, espaces et tirets : « establishment cause »
    /// trouve l'IE S1AP et l'IE NGAP, et le sous-champ `clé=valeur`.
    #[test]
    fn catalog_search_finds_establishment_cause_in_s1ap_and_ngap_2_38_2() {
        let events = rrc_cause_events_2_38_2();
        let mut builder = ProtocolTreeBuilder::new();
        for event in &events {
            builder.observe_event(event);
        }
        let results = search_protocol_tree(&builder, "establishment cause", &BTreeSet::new(), 50);
        let paths: Vec<(String, String)> = results
            .iter()
            .filter_map(|row| {
                Some((
                    row["protocol"].as_str()?.to_owned(),
                    row["param_path"].as_str()?.to_owned(),
                ))
            })
            .collect();
        for expected in [
            ("S1AP", "RRC-Establishment-Cause"),
            ("S1AP", "RRC-Establishment-Cause/rrc_establishment_cause"),
            ("NGAP", "RRCEstablishmentCause"),
            ("NGAP", "RRCEstablishmentCause/rrc_establishment_cause"),
        ] {
            assert!(
                paths.contains(&(expected.0.to_owned(), expected.1.to_owned())),
                "{expected:?} missing from {paths:?}"
            );
        }
    }

    /// 2.38.2 (audit (a) défauts 2 et 3) — la colonne d'un sous-champ sert sa
    /// valeur et son libellé, celui de l'arbre de décodage. S1AP : aucun
    /// libellé tant que l'échelle de la valeur publiée n'est pas tranchée.
    #[test]
    fn protocol_column_on_a_sub_field_serves_value_and_label_2_38_2() {
        let events = rrc_cause_events_2_38_2();
        let ngap = ColumnField {
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message: Some("InitialUEMessage".into()),
            param_path: "RRCEstablishmentCause/rrc_establishment_cause".into(),
            mode: "last".into(),
        };
        let result = evaluate_field_on_session(&events, &ngap).unwrap();
        let served = field_result_to_json(&ngap, &result);
        assert_eq!(served["value"], json!("3"));
        assert_eq!(served["label"], json!("3 (mo-Signalling)"));
        assert_eq!(served["proof"][0]["event_id"], "ngap-1");
        let s1ap = ColumnField {
            interface: "S1-MME".into(),
            protocol: "S1AP".into(),
            message: Some("InitialUEMessage".into()),
            param_path: "RRC-Establishment-Cause/rrc_establishment_cause".into(),
            mode: "last".into(),
        };
        let result = evaluate_field_on_session(&events, &s1ap).unwrap();
        let served = field_result_to_json(&s1ap, &result);
        // 2.38.3 (cœur #13 7408162187 §2) — changement de garde déclaré : la
        // cause S1AP est l'index (décodeur 0.3.3), étiquetée par TS 36.413.
        assert_eq!(served["value"], json!("3"));
        assert_eq!(served["label"], json!("3 (mo-Signalling)"));
    }

    /// 2.38.2 (audit (b)) — `distinct` : valeurs uniques dans l'ordre
    /// d'apparition ; la preuve garde chaque event qui a contribué.
    #[test]
    fn protocol_column_distinct_deduplicates_in_order_2_38_2() {
        let events: Vec<CallFlowEvent> = [("e1", "1", 10), ("e2", "42", 20), ("e3", "1", 30)]
            .into_iter()
            .map(|(id, cause, seq)| {
                mk_event(
                    id,
                    "N2",
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([{"name": "Cause", "value": cause, "status": "DECODED"}]),
                    "cap-a",
                    seq,
                )
            })
            .collect();
        let field = ColumnField {
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message: None,
            param_path: "Cause".into(),
            mode: "distinct".into(),
        };
        assert!(validate_fields(std::slice::from_ref(&field)).is_ok());
        let result = evaluate_field_on_session(&events, &field).unwrap();
        assert_eq!(result.value, json!(["1", "42"]));
        assert_eq!(result.proof.len(), 3);
    }

    /// 2.38.2 (cœur §5 ; audit (c)) — ni matériau de clé ni identité dans le
    /// catalogue ; une colonne qui les demande est refusée, et l'évaluation
    /// ne les lit jamais. `Result`, `ResourceSetup`, `Cause` restent exposables.
    #[test]
    fn key_material_and_identities_never_reach_catalog_or_columns_2_38_2() {
        let event = mk_event(
            "nas-1",
            "N1",
            "5GMM",
            "Authentication request",
            json!([
                {"name": "RAND", "value": "rand_sha256=0f", "status": "DECODED"},
                {"name": "AUTN", "value": "autn_sha256=1e", "status": "DECODED"},
                {"name": "Authentication response parameter", "value": "res_len=16", "status": "DECODED"},
                {"name": "IMSI", "value": "imsi=00101", "status": "DECODED"},
                {"name": "ngKSI", "value": "tsc=0,ksi=1", "status": "DECODED"},
            ]),
            "cap-a",
            5,
        );
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&event);
        let tree = builder.to_protocol_tree_json().to_string();
        for forbidden in [
            "RAND",
            "AUTN",
            "Authentication response parameter",
            "IMSI",
            "rand_sha256",
            "autn_sha256",
        ] {
            assert!(
                !tree.contains(forbidden),
                "{forbidden} reached the catalog: {tree}"
            );
        }
        assert!(tree.contains("ngKSI/ksi"), "{tree}");
        for needle in ["rand", "autn", "imsi"] {
            assert!(
                search_protocol_tree(&builder, needle, &BTreeSet::new(), 50).is_empty(),
                "{needle}"
            );
        }
        for path in [
            "RAND",
            "AUTN",
            "RAND/rand_sha256",
            "Authentication response parameter",
            "IMSI/imsi",
            "KAUSF",
            "RES*",
            "XRES",
            "CK",
            "IK",
            "KgNB",
        ] {
            assert!(!param_path_is_exposable(path), "{path}");
        }
        for path in [
            "Cause",
            "Result",
            "ResourceSetup",
            "RRCEstablishmentCause/rrc_establishment_cause",
            "ngKSI/ksi",
        ] {
            assert!(param_path_is_exposable(path), "{path}");
        }
        let rand = ColumnField {
            interface: "N1".into(),
            protocol: "5GMM".into(),
            message: None,
            param_path: "RAND".into(),
            mode: "all".into(),
        };
        let cause = ColumnField {
            param_path: "Cause".into(),
            ..rand.clone()
        };
        assert_eq!(
            unexposable_field(&[cause.clone(), rand.clone()]).as_deref(),
            Some("fields[1].param_path is not exposable")
        );
        assert_eq!(unexposable_field(&[cause]), None);
        let result = evaluate_field_on_session(std::slice::from_ref(&event), &rand).unwrap();
        assert_eq!(result.value, Value::Null);
        assert!(result.proof.is_empty());
    }

    fn rrc_cause_events_2_38_2() -> Vec<CallFlowEvent> {
        vec![
            mk_event(
                "s1ap-1",
                "S1-MME",
                "S1AP",
                "InitialUEMessage",
                json!([{"id": 134, "name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=3", "status": "DECODED"}]),
                "cap-a",
                3,
            ),
            mk_event(
                "ngap-1",
                "N2",
                "NGAP",
                "InitialUEMessage",
                json!([{"id": 90, "name": "RRCEstablishmentCause", "value": "rrc_establishment_cause=3", "status": "DECODED"}]),
                "cap-b",
                4,
            ),
        ]
    }

    /// 2.38.3 (cœur #13 7408162187 §2) — un event S1AP déjà publié par
    /// `decoder-s1ap` < 0.3.3 (`octet >> 3`, index doublé) est réinterprété à la
    /// lecture : le catalogue, les critères et les colonnes servent l'index et
    /// son libellé TS 36.413.
    #[test]
    fn protocol_column_reinterprets_a_stored_s1ap_rrc_cause_2_38_3() {
        let mut stored = mk_event(
            "s1ap-legacy",
            "S1-MME",
            "S1AP",
            "InitialUEMessage",
            json!([{"id": 134, "name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=6", "status": "DECODED"}]),
            "cap-a",
            3,
        );
        stored.decoder_name = "decoder-s1ap".into();
        stored.decoder_version = "0.3.2".into();
        let field = ColumnField {
            interface: "S1-MME".into(),
            protocol: "S1AP".into(),
            message: Some("InitialUEMessage".into()),
            param_path: "RRC-Establishment-Cause/rrc_establishment_cause".into(),
            mode: "last".into(),
        };
        let events = vec![stored.clone()];
        let served =
            field_result_to_json(&field, &evaluate_field_on_session(&events, &field).unwrap());
        assert_eq!(served["value"], json!("3"));
        assert_eq!(served["label"], json!("3 (mo-Signalling)"));
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&stored);
        let body = lookup_param(
            &builder,
            "S1-MME",
            "S1AP",
            "InitialUEMessage",
            "RRC-Establishment-Cause/rrc_establishment_cause",
        )
        .unwrap();
        assert_eq!(body["observed_values"][0]["value"], "3", "{body}");
        let criterion = FilterCriterion {
            interface: Some("S1-MME".into()),
            protocol: Some("S1AP".into()),
            message: "InitialUEMessage".into(),
            param_path: Some("RRC-Establishment-Cause/rrc_establishment_cause".into()),
            op: "eq".into(),
            value: Some(json!("3")),
            values: None,
        };
        assert_eq!(evaluate_criterion(&stored, &criterion), Some(3));
    }

    /// 2.39.1 (revue CLAUDE1 #13 7414701323 §4) — `ue_ip` (pseudonyme de l'IP
    /// de l'UE) n'entre pas au catalogue et n'est pas exposable, ni comme IE
    /// ni comme sous-champ `clé=valeur` ; les catégories N6 le sont.
    #[test]
    fn ue_ip_pseudonym_is_not_exposable_2_39_1() {
        for path in ["ue_ip", "UE_IP", "ue_ipv6", "Create PDR/PDI/UE IP Address/ue_ip"] {
            assert!(!param_path_is_exposable(path), "{path}");
        }
        for path in ["traffic_category", "app_category", "Create PDR/PDI/UE IP Address"] {
            assert!(param_path_is_exposable(path), "{path}");
        }
        let flow = mk_event(
            "n6-1",
            "N6",
            "N6-FLOW",
            "Traffic flow",
            json!([
                {"name": "ue_ip", "value": "psn-0123456789abcdef0123456789abcdef", "status": "DECODED"},
                {"name": "traffic_category", "value": "Web (TLS)", "status": "DECODED"},
                {"name": "app_category", "value": "Video", "status": "DECODED"}
            ]),
            "cap-a",
            1,
        );
        let mut builder = ProtocolTreeBuilder::new();
        builder.observe_event(&flow);
        let tree = builder.to_protocol_tree_json().to_string();
        assert!(!tree.contains("ue_ip") && !tree.contains("psn-"), "{tree}");
        assert!(tree.contains("traffic_category") && tree.contains("app_category"), "{tree}");
    }
}
