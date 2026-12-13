//! 2.58.0 (Sadok OIRAN-POLARIS #14 7446364540) — KPI définis par
//! l'utilisateur.
//!
//! - **Index** : chaque session de l'index des filtres porte, par minute,
//!   le nombre d'occurrences de chaque (interface, message), et de chaque
//!   (interface, message, attribut, valeur) pour une liste blanche
//!   d'attributs de signalisation (`ATTRIBUTES` : causes, types). Une valeur
//!   qui ressemble à une identité, une adresse, un pseudonyme ou une clé
//!   n'est jamais retenue (`is_signalling_value`). Les chaînes sont
//!   internées (au plus `INTERNER_CAPACITY`, au-delà « (other) »).
//! - **Définition** : nom, interface, message, attribut (ou aucun), valeurs
//!   (toutes ou une sélection), regroupement (aucun ou par valeur), compte
//!   des messages ou des sessions, et « divisé par » un autre KPI
//!   utilisateur (dénominateur nul : valeur absente, jamais 0). Le temps n'en
//!   fait pas partie : la période et le pas restent dans le widget.
//! - **Magasin** : comme les Dashboards (propriétaire `Owner` : compte ou rôle, `private` ou
//!   `shared`, révision, écriture atomique 0600, suppression après copie de
//!   récupération), fichier `user_kpis.json` à côté du magasin des
//!   Dashboards.
//! - **Série** : `GET /api/v1/kpi/series?kpi=user:<id>`, mêmes tranches que
//!   les KPI du catalogue, résolution d'une minute.

use crate::dashboards::{self, DashboardError, Owner};
use crate::kpi_series::{validated_buckets, Bucketing};
use crate::session_filters::SessionFilterEntry;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

pub(crate) const SCHEMA_VERSION: u64 = 1;
pub(crate) const MAX_ACTIVE: usize = 500;
pub(crate) const MAX_STORE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MINUTE_NS: i128 = 60_000_000_000;
/// Chaînes internées (messages, attributs, valeurs) ; au-delà, « (other) ».
pub(crate) const INTERNER_CAPACITY: usize = 100_000;
/// Séries d'un KPI groupé par valeur : les plus fréquentes.
pub(crate) const MAX_GROUPS: usize = 20;
/// 2.58.3 (Sadok OIRAN-POLARIS #14 7464719033 §9) — au-delà de la plus
/// grande énumération servie (GTPv2-C, 75 valeurs ; NGAP 64) : une sélection
/// de toute une liste tient. Jusqu'en 2.58.2 : 50.
pub(crate) const MAX_VALUES: usize = 256;
/// 2.58.0-r2 (réserve CLAUDE1 #14 7446732520) — borne de l'index : au plus
/// 4 M lignes par génération (96 Mio à 24 octets), 4 096 par session. Une
/// session au-delà n'est pas comptée, et la série le dit
/// (`index_truncated`).
pub(crate) const MAX_INDEX_ROWS: usize = 4_000_000;
pub(crate) const MAX_SESSION_ROWS: usize = 4_096;
/// Independent budget keeps dimensional rows from evicting legacy KPI rows.
pub(crate) const MAX_DIMENSION_ROWS: usize = 1_000_000;
const MAX_NAME_CHARS: usize = 80;
const MAX_DESCRIPTION_CHARS: usize = 500;
const MAX_MESSAGE_CHARS: usize = 120;
const OTHER: &str = "(other)";
const SEPARATOR: char = '\u{1f}';

/// Attributs de signalisation : la cause (domaine et valeur, comme l'index
/// des causes) et des champs de type lus dans les IE décodés.
pub(crate) const ATTRIBUTES: [&str; 6] = [
    "cause",
    "registration_type",
    "attach_type",
    "update_type",
    "rrc_establishment_cause",
    "pdu_session_type",
];
const FIELD_ATTRIBUTES: [&str; 5] = [
    "registration_type",
    "attach_type",
    "update_type",
    "rrc_establishment_cause",
    "pdu_session_type",
];

/// Une ligne de l'index : (minute UTC, message, attribut, valeur, nombre).
/// L'attribut 0 compte le message lui-même.
pub(crate) type Occurrence = (i64, u32, u32, u32, u32);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Interner {
    ids: HashMap<Arc<str>, u32>,
    names: Vec<Arc<str>>,
}

fn init_interner() -> Mutex<Interner> {
    let empty: Arc<str> = Arc::from("");
    Mutex::new(Interner {
        ids: HashMap::from([(empty.clone(), 0)]),
        names: vec![empty],
    })
}

fn interner() -> &'static Mutex<Interner> {
    static INTERNER: OnceLock<Mutex<Interner>> = OnceLock::new();
    INTERNER.get_or_init(init_interner)
}

fn dimension_interner() -> &'static Mutex<Interner> {
    static INTERNER: OnceLock<Mutex<Interner>> = OnceLock::new();
    INTERNER.get_or_init(init_interner)
}

fn intern(text: &str) -> u32 {
    intern_in(interner(), text)
}

fn intern_in(store: &Mutex<Interner>, text: &str) -> u32 {
    let mut interner = lock(store);
    if let Some(id) = interner.ids.get(text) {
        return *id;
    }
    let text = if interner.names.len() >= INTERNER_CAPACITY {
        OTHER
    } else {
        text
    };
    if let Some(id) = interner.ids.get(text) {
        return *id;
    }
    let id = interner.names.len() as u32;
    let name: Arc<str> = Arc::from(text);
    interner.names.push(name.clone());
    interner.ids.insert(name, id);
    id
}

fn id_of(text: &str) -> Option<u32> {
    lock(interner()).ids.get(text).copied()
}

/// 2.66.5 (cœur OIRAN-POLARIS #14 7591080190 §2) — les noms des deux tables
/// d'internement, dans l'ordre des identifiants : l'instantané de génération
/// les écrit pour qu'un autre processus retraduise ses identifiants. Les
/// tables ne font que croître : les noms lus après une génération couvrent
/// tous ses identifiants.
pub(crate) fn interner_names() -> (Vec<Arc<str>>, Vec<Arc<str>>) {
    (lock(interner()).names.clone(), lock(dimension_interner()).names.clone())
}

/// 2.66.5 — la table de traduction « identifiant écrit → identifiant de ce
/// processus », en internant chaque nom écrit (la chaîne vide reste 0).
pub(crate) fn translation(main: &[String], dimensions: &[String]) -> (Vec<u32>, Vec<u32>) {
    (
        main.iter().map(|name| intern_in(interner(), name)).collect(),
        dimensions.iter().map(|name| intern_in(dimension_interner(), name)).collect(),
    )
}

/// 2.66.5 — des lignes retraduites, retriées et fusionnées comme `freeze`
/// (deux noms écrits peuvent devenir « (other) » ici). `dimension` : la
/// valeur (4e champ) vient de la table des dimensions. Un identifiant hors
/// table rend `None` : l'instantané est alors ignoré.
pub(crate) fn translate_rows(
    rows: &[Occurrence],
    main: &[u32],
    dimensions: &[u32],
    dimension: bool,
) -> Option<Arc<[Occurrence]>> {
    let mut merged = BTreeMap::<(i64, u32, u32, u32), u32>::new();
    for &(minute, message, attribute, value, count) in rows {
        let message = *main.get(message as usize)?;
        let attribute = *main.get(attribute as usize)?;
        let value = if dimension {
            *dimensions.get(value as usize)?
        } else {
            *main.get(value as usize)?
        };
        let slot = merged.entry((minute, message, attribute, value)).or_default();
        *slot = slot.saturating_add(count);
    }
    Some(freeze(merged))
}

fn name_of(id: u32) -> Arc<str> {
    name_in(interner(), id)
}

fn name_in(store: &Mutex<Interner>, id: u32) -> Arc<str> {
    lock(store)
        .names
        .get(id as usize)
        .cloned()
        .unwrap_or_else(|| Arc::from(""))
}

fn message_key(interface: &str, message: &str) -> String {
    format!("{interface}{SEPARATOR}{message}")
}

/// 2.58.0-r2 — une adresse IP (v4, v6, avec ou sans port) dans un texte :
/// par jeton, et toute suite de quatre nombres séparés par des points.
fn has_address(text: &str) -> bool {
    let separators = |c: char| {
        c.is_whitespace() || matches!(c, '=' | ',' | ';' | '/' | '[' | ']' | '(' | ')' | '-')
    };
    let token_hit = text.split(separators).any(|token| {
        token.parse::<std::net::IpAddr>().is_ok() || token.parse::<std::net::SocketAddr>().is_ok()
    });
    let dotted_quad = text
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|run| run.split('.').filter(|part| !part.is_empty()).count() >= 4);
    token_hit || dotted_quad
}

/// Ni identité (10 chiffres ou plus, préfixe d'identité, pseudonyme), ni
/// adresse IP, ni jeton de clé, ni caractère de contrôle.
fn is_plain_signalling(text: &str, max_chars: usize) -> bool {
    !text.is_empty()
        && text.chars().count() <= max_chars
        && !text.chars().any(char::is_control)
        && !text.contains(SEPARATOR)
        && !text.contains("psn-")
        && !dashboards::text_has_identity(text)
        && !crate::decoded_view::guard_trips("", text)
        && !has_address(text)
}

/// Une valeur d'attribut de signalisation : courte et sans identité,
/// adresse ni clé.
pub(crate) fn is_signalling_value(value: &str) -> bool {
    is_plain_signalling(value, 64)
}

/// 2.58.0-r2 (CLAUDE1 OIRAN-POLARIS #14 7446732520) — le nom de message
/// indexé : sans le discriminant de flux de `decoder-sbi`
/// (` [conn=<ip>:<port>-<ip>:<port>/stream=<n>]`, et tout suffixe ` […]`),
/// puis refusé s'il porte encore une identité, une adresse ou une clé.
pub(crate) fn message_label(name: &str) -> Option<&str> {
    let label = name.split_once(" [").map_or(name, |(head, _)| head).trim();
    is_plain_signalling(label, MAX_MESSAGE_CHARS).then_some(label)
}

fn is_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

/// 2.58.0-r2, revu en 2.58.1-r2 (réserve CLAUDE1 #14 7446824395, FAIL
/// 7455022239 §2) — admission d'une session dans l'index borné : le nombre
/// de ses lignes **gardées** (les plus récentes, au plus `MAX_SESSION_ROWS`
/// et la place restante sous `MAX_INDEX_ROWS`) et le nouveau total ; les
/// lignes de la session remplacée sont rendues. Jusqu'en 2.58.1, une
/// session au-delà de la borne était exclue entièrement.
pub(crate) fn admit(index_rows: usize, replaced_rows: usize, rows: usize) -> (usize, usize) {
    let retained = index_rows.saturating_sub(replaced_rows);
    let kept = rows
        .min(MAX_SESSION_ROWS)
        .min(MAX_INDEX_ROWS.saturating_sub(retained));
    (kept, retained + kept)
}

/// 2.58.1-r2 (FAIL CLAUDE1 #14 7455022239 §1) — un code de KPI utilisateur
/// (`user:<uuid>`) ; son existence et sa visibilité pour le rôle se lisent
/// dans le magasin (`UserKpiStore::get`).
pub(crate) fn user_kpi_id(kpi: &str) -> Option<&str> {
    kpi.strip_prefix("user:").filter(|id| is_uuid(id))
}

/// 2.58.1-r2 (CLAUDE3 #14 7455004434) — la définition validée d'un aperçu,
/// sans enregistrement.
pub(crate) fn preview_definition(body: &Value) -> Result<Value, DashboardError> {
    validate(body, false, None).map(|(fields, _)| Value::Object(fields))
}

pub(crate) fn no_occurrences() -> Arc<[Occurrence]> {
    Arc::from(Vec::new())
}

/// Les attributs de signalisation d'un event : ses causes, puis les champs de
/// type de ses IE décodés.
fn signalling_attributes(
    event: &callflow_schema::CallFlowEvent,
    causes: &[(String, String, bool)],
) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (domain, value, _) in causes {
        let text = format!("{domain} {value}");
        if is_signalling_value(&text) {
            out.push(("cause", text));
        }
    }
    for item in event.decoded_ie_tree.value().as_array().cloned().unwrap_or_default() {
        let Some(text) = item.get("value").and_then(Value::as_str) else {
            continue;
        };
        for part in text.split(',') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            if let Some(attribute) = FIELD_ATTRIBUTES.iter().find(|name| **name == key) {
                if is_signalling_value(value) {
                    out.push((*attribute, value.to_owned()));
                }
            }
        }
    }
    out
}

const EVENT_DIMENSIONS: &str = "_event_dimensions";

fn event_cell(event: &callflow_schema::CallFlowEvent) -> Option<String> {
    let mut cells = BTreeSet::new();
    for ie in event.decoded_ie_tree.value().as_array().cloned().unwrap_or_default() {
        if ie["name"] != "UserLocationInformation" {
            continue;
        }
        let Some(fields) = ie["value"].as_str().and_then(crate::ie_tree::parse_fields) else {
            continue;
        };
        for field in fields {
            let (rat, limit) = match field["name"].as_str() {
                Some("nr_cell_id") => ("NR", 1u64 << 36),
                Some("eutra_cell_id" | "e_utra_cell_id") => ("LTE", 1u64 << 28),
                _ => continue,
            };
            let Some(raw) = field["value"].as_str() else { continue };
            let number = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => raw.parse(),
            };
            if let Ok(number) = number {
                if number < limit {
                    cells.insert(format!("{rat} 0x{number:X}"));
                }
            }
        }
    }
    (cells.len() == 1).then(|| cells.into_iter().next()).flatten()
}

/// Ajoute un event aux occurrences d'une session en construction.
pub(crate) fn record_event(
    occurrences: &mut BTreeMap<(i64, u32, u32, u32), u32>,
    dimensions: &mut BTreeMap<(i64, u32, u32, u32), u32>,
    event: &callflow_schema::CallFlowEvent,
    causes: &[(String, String, bool)],
) {
    let Some(label) = message_label(&event.message_name) else {
        return;
    };
    if !is_interface_name(&event.interface) {
        return;
    }
    let Ok(at) = event.timestamp_ns.parse::<i128>() else {
        return;
    };
    let minute = at.div_euclid(MINUTE_NS) as i64;
    let message = intern(&message_key(&event.interface, label));
    *occurrences.entry((minute, message, 0, 0)).or_default() += 1;
    let mut seen = BTreeSet::new();
    let attributes = signalling_attributes(event, causes);
    let cell = event_cell(event);
    if !attributes.is_empty() || cell.is_some() {
        let mut signature: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (attribute, value) in &attributes {
            signature.entry(attribute).or_default().insert(value.clone());
        }
        if let Some(cell) = cell {
            signature.entry("cell_id").or_default().insert(cell);
        }
        let signature = serde_json::to_string(&signature).expect("serializable dimension signature");
        *dimensions.entry((minute, message, intern(EVENT_DIMENSIONS), intern_in(dimension_interner(), &signature))).or_default() += 1;
    }
    for (attribute, value) in attributes {
        let key = (minute, message, intern(attribute), intern(&value));
        if seen.insert(key) {
            *occurrences.entry(key).or_default() += 1;
        }
    }
}

/// La forme stockée dans l'entrée : triée par minute, partagée entre les
/// copies de l'index (24 octets par ligne).
pub(crate) fn freeze(occurrences: BTreeMap<(i64, u32, u32, u32), u32>) -> Arc<[Occurrence]> {
    occurrences
        .into_iter()
        .map(|((minute, message, attribute, value), count)| {
            (minute, message, attribute, value, count)
        })
        .collect::<Vec<_>>()
        .into()
}

/// `GET /api/v1/kpi/dimensions` : interfaces, messages (avec leur nombre
/// d'occurrences) et attributs observés pour chaque message.
pub(crate) fn dimensions<'a>(entries: impl Iterator<Item = &'a SessionFilterEntry>) -> Value {
    let mut messages: BTreeMap<u32, (u64, BTreeMap<u32, u64>)> = BTreeMap::new();
    for entry in entries {
        for &(_, message, attribute, _, count) in entry.user_kpi_occurrences.iter() {
            let slot = messages.entry(message).or_default();
            if attribute == 0 {
                slot.0 += u64::from(count);
            } else {
                *slot.1.entry(attribute).or_default() += u64::from(count);
            }
        }
    }
    // (interface, message) → (compte, attribut → compte), observés.
    let mut observed: BTreeMap<(String, String), (u64, BTreeMap<String, u64>)> = BTreeMap::new();
    for (message, (count, attributes)) in messages {
        let key = name_of(message);
        let Some((interface, name)) = key.split_once(SEPARATOR) else {
            continue;
        };
        let attributes = attributes
            .into_iter()
            .map(|(attribute, count)| (name_of(attribute).to_string(), count))
            .collect();
        observed.insert((interface.to_owned(), name.to_owned()), (count, attributes));
    }
    // 2.58.2 (Sadok OIRAN-POLARIS #14 7461507879) — les messages que les
    // décodeurs connaissent, observés ou non, avec les attributs que la
    // norme leur donne ; un message ou un attribut observé garde son compte.
    let mut interfaces: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for (interface, message) in known_messages() {
        interfaces
            .entry(interface.to_owned())
            .or_default()
            .insert(message, Value::Null);
    }
    for (interface, message) in observed.keys() {
        interfaces
            .entry(interface.clone())
            .or_default()
            .insert(message.clone(), Value::Null);
    }
    for (interface, messages) in interfaces.iter_mut() {
        for (message, slot) in messages.iter_mut() {
            let seen = observed.get(&(interface.clone(), message.clone()));
            let mut attributes: BTreeMap<String, u64> = applicable_attributes(message)
                .into_iter()
                .map(|attribute| (attribute.to_owned(), 0))
                .collect();
            if let Some((_, counts)) = seen {
                for (attribute, count) in counts {
                    attributes.insert(attribute.clone(), *count);
                }
            }
            let attributes: Vec<Value> = attributes
                .into_iter()
                .map(|(name, count)| json!({"name": name, "count": count, "observed": count > 0}))
                .collect();
            let count = seen.map_or(0, |(count, _)| *count);
            *slot = json!({"name": message, "count": count, "observed": seen.is_some(),
                           "attributes": attributes});
        }
    }
    json!({
        "interfaces": interfaces
            .into_iter()
            .map(|(name, messages)| {
                json!({"name": name, "messages": messages.into_values().collect::<Vec<_>>()})
            })
            .collect::<Vec<_>>(),
        "attributes": ATTRIBUTES,
    })
}

/// 2.58.2 — les messages que publient les décodeurs NGAP (N2) et S1AP
/// (S1-MME), au nom exact des events : les messages du protocole
/// (`message_name` de chaque décodeur), puis les messages NAS portés par
/// InitialUEMessage, UplinkNASTransport et DownlinkNASTransport
/// (`combined_message_name`, « porteur · message NAS »). Les noms non mappés
/// des décodeurs sont écartés.
fn known_messages() -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for code in 0..=u8::MAX {
        for kind in [
            decoder_ngap::PduKind::Initiating,
            decoder_ngap::PduKind::SuccessfulOutcome,
            decoder_ngap::PduKind::UnsuccessfulOutcome,
        ] {
            let name = decoder_ngap::message_name(code, kind);
            if name != "UnknownNGAPProcedure" {
                out.push(("N2", name.to_owned()));
            }
        }
        for kind in [
            decoder_s1ap::PduKind::Initiating,
            decoder_s1ap::PduKind::SuccessfulOutcome,
            decoder_s1ap::PduKind::UnsuccessfulOutcome,
        ] {
            let name = decoder_s1ap::message_name(code, kind);
            if !name.contains("non mappé") {
                out.push(("S1-MME", name));
            }
        }
    }
    let carriers = [
        "InitialUEMessage",
        "UplinkNASTransport",
        "DownlinkNASTransport",
    ];
    for message_type in 0..=u8::MAX {
        let names = [
            ("N2", decoder_nas::mm_name(message_type).0),
            ("N2", decoder_nas::sm_name_5g(message_type).0),
            ("S1-MME", decoder_nas::mm_eps_name(message_type).0),
        ];
        for (interface, name) in names {
            if name.starts_with("Unknown") {
                continue;
            }
            for carrier in carriers {
                out.push((
                    interface,
                    decoder_s1ap::combined_message_name(carrier, name),
                ));
            }
        }
    }
    out
}

/// 2.58.2 — les attributs que la norme donne à un message (parmi
/// `ATTRIBUTES`) : la cause d'un message de libération, d'échec, de rejet
/// ou d'annulation ; le type d'enregistrement, d'attachement ou de mise à
/// jour de leur requête ; le type de session PDU ; la cause d'établissement
/// RRC d'un InitialUEMessage.
fn applicable_attributes(message: &str) -> Vec<&'static str> {
    let (carrier, nas) = match message.split_once(" · ") {
        Some((carrier, nas)) => (carrier, Some(nas)),
        None => (message, None),
    };
    let mut out = Vec::new();
    match nas {
        None => {
            if [
                "Release",
                "Failure",
                "Cancel",
                "ErrorIndication",
                "NonDelivery",
                "Required",
            ]
            .iter()
            .any(|word| carrier.contains(word))
            {
                out.push("cause");
            }
            if carrier == "InitialUEMessage" {
                out.push("rrc_establishment_cause");
            }
            if matches!(
                carrier,
                "InitialContextSetupRequest" | "PDUSessionResourceSetupRequest"
            ) {
                out.push("pdu_session_type");
            }
        }
        Some(nas) => {
            if [
                "Reject",
                "Deregistration",
                "Detach",
                "Status",
                "Failure",
                "Release",
            ]
            .iter()
            .any(|word| nas.contains(word))
            {
                out.push("cause");
            }
            if nas == "Registration Request" {
                out.push("registration_type");
            }
            if nas == "Attach Request" {
                out.push("attach_type");
            }
            if nas == "Tracking Area Update Request" {
                out.push("update_type");
            }
            if nas.starts_with("PDU Session Establishment") {
                out.push("pdu_session_type");
            }
        }
    }
    out
}

/// `GET /api/v1/kpi/dimensions/values` : les valeurs d'un attribut pour un
/// message. 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173) — pour un attribut
/// énuméré, **toute** l'énumération normalisée (`enumerations`), chaque
/// valeur avec son libellé 3GPP, `observed` et son compte (0 si jamais vue) ;
/// les valeurs observées hors énumération gardent un libellé `null`. Les
/// valeurs observées viennent d'abord, des plus fréquentes aux plus rares ;
/// les autres suivent dans l'ordre de la norme. Sans énumération : les
/// valeurs observées seules (au plus 200), comme jusqu'en 2.58.1.
pub(crate) fn values<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    interface: &str,
    message: &str,
    attribute: &str,
) -> Value {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    if let (Some(message), Some(attribute)) =
        (id_of(&message_key(interface, message)), id_of(attribute))
    {
        let mut by_id: BTreeMap<u32, u64> = BTreeMap::new();
        for entry in entries {
            for &(_, row_message, row_attribute, value, count) in entry.user_kpi_occurrences.iter()
            {
                if row_message == message && row_attribute == attribute {
                    *by_id.entry(value).or_default() += u64::from(count);
                }
            }
        }
        for (value, count) in by_id {
            counts.insert(name_of(value).to_string(), count);
        }
    }
    let mut observed: Vec<(String, u64)> = counts
        .iter()
        .map(|(value, count)| (value.clone(), *count))
        .collect();
    observed.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let Some(enumeration) = enumerated_values(interface, message, attribute, &counts) else {
        return Value::Array(
            observed
                .into_iter()
                .take(200)
                .map(|(value, count)| json!({"value": value, "count": count}))
                .collect(),
        );
    };
    let mut out: Vec<Value> = observed
        .iter()
        .map(|(value, count)| {
            let label = crate::enumerations::label_in(&enumeration, value);
            json!({"value": value, "label": label, "observed": true, "count": count})
        })
        .collect();
    out.extend(
        enumeration
            .iter()
            .filter(|entry| !counts.contains_key(&entry.value))
            .map(|entry| {
                json!({"value": entry.value, "label": entry.label, "observed": false, "count": 0})
            }),
    );
    Value::Array(out)
}

/// 2.58.2 — l'énumération d'un attribut de KPI, aux valeurs que l'index
/// enregistre : `<domaine> <valeur publiée>` pour une cause, la valeur seule
/// pour un champ de type. Les domaines de cause sont ceux observés pour ce
/// message, sinon ceux de son interface (le NAS pour un message NAS composé
/// « porteur · message »).
fn enumerated_values(
    interface: &str,
    message: &str,
    attribute: &str,
    observed: &BTreeMap<String, u64>,
) -> Option<Vec<crate::enumerations::EnumValue>> {
    if attribute != "cause" {
        return crate::enumerations::field_values(attribute);
    }
    let mut domains: BTreeSet<String> = observed
        .keys()
        .filter_map(|value| value.split_once(' ').map(|(domain, _)| domain.to_owned()))
        .collect();
    if domains.is_empty() {
        let nas = message.contains(" · ");
        let defaults: &[&str] = match (interface, nas) {
            ("N2", false) => &["NGAP"],
            ("N2", true) => &["5GMM", "5GSM"],
            ("S1-MME", false) => &["S1AP"],
            ("S1-MME", true) => &["EMM", "ESM"],
            ("N4" | "Sxab", _) => &["PFCP"],
            ("S11" | "S5-C", _) => &["GTPV2"],
            _ => &[],
        };
        domains.extend(defaults.iter().map(|domain| (*domain).to_owned()));
    }
    let mut out = Vec::new();
    for domain in domains {
        for entry in crate::enumerations::cause_values(&domain).unwrap_or_default() {
            out.push(crate::enumerations::EnumValue {
                value: format!("{domain} {}", entry.value),
                label: entry.label,
            });
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Ce qu'une définition sélectionne, en identifiants internés.
struct Selector {
    message: Option<u32>,
    attribute: Option<u32>,
    values: Option<BTreeSet<u32>>,
    by_value: bool,
    sessions: bool,
}

impl Selector {
    fn of(definition: &Value) -> Self {
        let interface = definition["interface"].as_str().unwrap_or("");
        let message = definition["message"].as_str().unwrap_or("");
        let attribute = definition["attribute"].as_str();
        Self {
            message: id_of(&message_key(interface, message)),
            // Un attribut jamais observé : aucune ligne ne correspond.
            attribute: attribute.map(|name| id_of(name).unwrap_or(u32::MAX)),
            values: definition["values"].as_array().map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(id_of)
                    .collect()
            }),
            by_value: definition["group_by"] == "value",
            sessions: definition["count"] == "sessions",
        }
    }

    /// Le groupe d'une ligne (sa valeur, ou 0 sans regroupement), `None` si
    /// la ligne n'est pas sélectionnée.
    fn group(&self, message: u32, attribute: u32, value: u32) -> Option<u32> {
        if self.message != Some(message) {
            return None;
        }
        match self.attribute {
            None => (attribute == 0).then_some(0),
            Some(wanted) => {
                let selected = attribute == wanted
                    && self
                        .values
                        .as_ref()
                        .map_or(true, |values| values.contains(&value));
                selected.then_some(if self.by_value { value } else { 0 })
            }
        }
    }
}

/// Les comptes d'un sélecteur par (groupe, tranche).
struct Tally {
    selector: Selector,
    counts: BTreeMap<u32, Vec<u64>>,
    session_hits: BTreeSet<(u32, usize)>,
}

impl Tally {
    fn new(selector: Selector) -> Self {
        Self {
            selector,
            counts: BTreeMap::new(),
            session_hits: BTreeSet::new(),
        }
    }

    fn add(
        &mut self,
        slots: usize,
        message: u32,
        attribute: u32,
        value: u32,
        slot: usize,
        count: u32,
    ) {
        let Some(group) = self.selector.group(message, attribute, value) else {
            return;
        };
        if self.selector.sessions && !self.session_hits.insert((group, slot)) {
            return;
        }
        let amount = if self.selector.sessions {
            1
        } else {
            u64::from(count)
        };
        self.counts.entry(group).or_insert_with(|| vec![0; slots])[slot] += amount;
    }

    /// Une session compte au plus une fois par groupe et par tranche.
    fn end_session(&mut self) {
        self.session_hits.clear();
    }
}

/// La série d'un KPI utilisateur sur `[from_ns, to_ns)`. Le dénominateur
/// (« divisé par ») est compté sans son propre « divisé par » ; il ne peut
/// pas être groupé par valeur.
pub(crate) fn series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    code: &str,
    definition: &Value,
    denominator: Option<&Value>,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Value, &'static str> {
    let buckets = validated_buckets(from_ns, to_ns, bucketing)?;
    let slots = buckets.len();
    if denominator.is_some_and(|denominator| denominator["group_by"] == "value") {
        return Err("USER_KPI_DENOMINATOR_GROUPED");
    }
    let mut numerator = Tally::new(Selector::of(definition));
    let mut divisor = denominator.map(|denominator| Tally::new(Selector::of(denominator)));
    let first_minute = from_ns.div_euclid(MINUTE_NS) as i64;
    let last_minute = (to_ns - 1).div_euclid(MINUTE_NS) as i64;
    for entry in entries {
        let rows = &entry.user_kpi_occurrences;
        let start = rows.partition_point(|row| row.0 < first_minute);
        for &(minute, message, attribute, value, count) in rows[start..].iter() {
            if minute > last_minute {
                break;
            }
            let Some(slot) = buckets.slot(i128::from(minute) * MINUTE_NS) else {
                continue;
            };
            numerator.add(slots, message, attribute, value, slot, count);
            if let Some(divisor) = divisor.as_mut() {
                divisor.add(slots, message, attribute, value, slot, count);
            }
        }
        numerator.end_session();
        if let Some(divisor) = divisor.as_mut() {
            divisor.end_session();
        }
    }
    let denominators: Option<Vec<u64>> = divisor.map(|divisor| {
        divisor
            .counts
            .get(&0)
            .cloned()
            .unwrap_or_else(|| vec![0; slots])
    });
    let points = |counts: &[u64]| -> Vec<Value> {
        (0..slots)
            .map(|slot| {
                let value = match &denominators {
                    Some(denominators) if denominators[slot] == 0 => Value::Null,
                    Some(denominators) => {
                        json!(counts[slot] as f64 / denominators[slot] as f64)
                    }
                    None => json!(counts[slot]),
                };
                buckets.stamp(slot, json!({ "value": value }))
            })
            .collect()
    };
    let mut out = buckets.window(code, from_ns);
    out["kind"] = json!("user");
    out["resolution_s"] = json!(60);
    out["ratio"] = json!(denominators.is_some());
    if numerator.selector.by_value {
        let mut groups: Vec<(u32, Vec<u64>)> = numerator.counts.into_iter().collect();
        groups.sort_by(|left, right| {
            let total = |counts: &[u64]| counts.iter().sum::<u64>();
            total(&right.1)
                .cmp(&total(&left.1))
                .then_with(|| left.0.cmp(&right.0))
        });
        out["series"] = groups
            .iter()
            .take(MAX_GROUPS)
            .map(|(value, counts)| {
                json!({"value": &*name_of(*value), "points": points(counts.as_slice())})
            })
            .collect();
    } else {
        let counts = numerator
            .counts
            .get(&0)
            .cloned()
            .unwrap_or_else(|| vec![0; slots]);
        out["points"] = Value::Array(points(counts.as_slice()));
    }
    Ok(out)
}

/// Explicit dimension grouping partitions each matching message into one tuple.
pub(crate) fn dimensional_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    code: &str,
    definition: &Value,
    dimensions: &str,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Value, &'static str> {
    let fields: Vec<&str> = dimensions.split(',').collect();
    if fields.is_empty() || fields.len() > 2
        || fields.iter().any(|field| !ATTRIBUTES.contains(field) && *field != "cell_id")
        || fields.len() == 2 && fields[0] == fields[1] {
        return Err("KPI_DIMENSIONS_INVALID");
    }
    if definition["count"] == "sessions" || definition["divided_by"].is_string() {
        return Err("KPI_DIMENSIONS_NON_ADDITIVE");
    }
    if from_ns.rem_euclid(MINUTE_NS) != 0 || to_ns.rem_euclid(MINUTE_NS) != 0
        || matches!(bucketing, Bucketing::Step(step) if step % 60 != 0) {
        return Err("KPI_DIMENSIONS_MINUTE_ALIGNMENT");
    }
    let buckets = validated_buckets(from_ns, to_ns, bucketing)?;
    let slots = buckets.len();
    let selector = Selector::of(definition);
    let signature_id = id_of(EVENT_DIMENSIONS);
    let filter_field = definition["attribute"].as_str();
    let filter_values = definition["values"].as_array();
    let mut summaries: BTreeMap<Vec<Option<String>>, Vec<u64>> = BTreeMap::new();
    let mut signatures: BTreeMap<u32, Option<BTreeMap<String, BTreeSet<String>>>> = BTreeMap::new();
    let mut all_messages = vec![0u64; slots];
    let mut signature_messages = vec![0u64; slots];
    let mut totals = vec![0u64; slots];
    let mut partial = false;
    let first_minute = from_ns.div_euclid(MINUTE_NS) as i64;
    let last_minute = (to_ns - 1).div_euclid(MINUTE_NS) as i64;
    for entry in entries {
        let rows_in_range = |rows: &[Occurrence]| {
            rows.partition_point(|row| row.0 < first_minute)..rows.partition_point(|row| row.0 <= last_minute)
        };
        let totals_in_range = &entry.user_kpi_occurrences[rows_in_range(&entry.user_kpi_occurrences)];
        let dimensions = &entry.user_kpi_dimension_occurrences[rows_in_range(&entry.user_kpi_dimension_occurrences)];
        for &(minute, message, attribute, value, count) in totals_in_range.iter().chain(dimensions) {
            if selector.message != Some(message) || (attribute != 0 && Some(attribute) != signature_id) { continue; }
            let Some(slot) = buckets.slot(i128::from(minute) * MINUTE_NS) else { continue };
            let count = u64::from(count);
            if attribute == 0 {
                all_messages[slot] += count;
                continue;
            }
            signature_messages[slot] += count;
            let Some(signature) = signatures.entry(value).or_insert_with(|| serde_json::from_str(&name_in(dimension_interner(), value)).ok()) else { partial = true; continue };
            let matching = |field: &str, value: &String| filter_field != Some(field)
                || filter_values.map_or(true, |values| values.iter().any(|item| item.as_str() == Some(value)));
            if filter_field.is_some_and(|field| !signature.get(field).is_some_and(|values| values.iter().any(|value| matching(field, value)))) {
                continue;
            }
            let key = fields.iter().map(|field| {
                let mut values = signature.get(*field).into_iter().flatten().filter(|value| matching(field, value));
                match (values.next(), values.next()) {
                    (Some(value), None) => Some(value.clone()),
                    (Some(_), Some(_)) => Some("(multiple)".into()),
                    _ => None,
                }
            }).collect::<Vec<_>>();
            totals[slot] += count;
            summaries.entry(key).or_insert_with(|| vec![0; slots])[slot] += count;
        }
    }
    if filter_field.is_none() {
        for slot in 0..slots {
            partial |= signature_messages[slot] > all_messages[slot];
            let unclassified = all_messages[slot].saturating_sub(signature_messages[slot]);
            if unclassified > 0 {
                summaries.entry(vec![None; fields.len()]).or_insert_with(|| vec![0; slots])[slot] += unclassified;
            }
            totals[slot] = all_messages[slot];
        }
    }
    let points = |counts: &[u64]| -> Vec<Value> {
        counts.iter().enumerate().map(|(slot, count)| buckets.stamp(slot, json!({"value":count}))).collect()
    };
    let mut groups: Vec<_> = summaries.into_iter().collect();
    groups.sort_by(|left, right| right.1.iter().sum::<u64>().cmp(&left.1.iter().sum::<u64>()).then_with(|| left.0.cmp(&right.0)));
    const MAX_DIMENSION_SERIES: usize = 100;
    let remainder = if groups.len() > MAX_DIMENSION_SERIES { groups.split_off(MAX_DIMENSION_SERIES - 1) } else { Vec::new() };
    let mut series: Vec<_> = groups.into_iter().map(|(key, counts)| {
        let label = key.iter().map(|value| value.as_deref().unwrap_or("(unknown)")).collect::<Vec<_>>().join(" · ");
        json!({"id": json!(key).to_string(), "dimensions": key, "value": label, "points": points(&counts)})
    }).collect();
    if !remainder.is_empty() {
        let mut counts = vec![0; slots];
        for (_, group) in remainder {
            for (slot, count) in group.into_iter().enumerate() { counts[slot] += count; }
        }
        series.push(json!({"id":"other", "value":"(other)", "points":points(&counts)}));
    }
    let mut out = buckets.window(code, from_ns);
    out["kind"] = json!("user");
    out["dimensions"] = json!(fields);
    out["additive"] = json!(true);
    out["partial"] = json!(partial);
    out["groups_combined"] = json!(series.iter().any(|group| group["id"] == "other"));
    out["series"] = json!(series);
    out["points"] = json!(points(&totals));
    out["resolution_s"] = json!(60);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Magasin des définitions.

fn error(status: u16, code: &'static str, message: impl Into<String>) -> DashboardError {
    DashboardError {
        status,
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> DashboardError {
    error(400, "USER_KPI_FIELD_INVALID", message)
}

fn not_found() -> DashboardError {
    error(
        404,
        "USER_KPI_NOT_FOUND",
        "no visible user KPI with this id",
    )
}

enum StoreState {
    Ready(Vec<Value>),
    Unreadable,
}

pub(crate) struct UserKpiStore {
    path: PathBuf,
    state: Mutex<StoreState>,
}

fn parse_document(bytes: &[u8]) -> Option<Vec<Value>> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    if document["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return None;
    }
    document["kpis"].as_array().cloned()
}

impl UserKpiStore {
    /// Fichier absent : magasin vide ; illisible : 503 partout, jamais écrasé.
    pub(crate) fn load(path: PathBuf) -> Self {
        let state = match fs::read(&path) {
            Ok(bytes) => match parse_document(&bytes) {
                Some(kpis) => StoreState::Ready(kpis),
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
            StoreState::Ready(kpis) => f(kpis),
            StoreState::Unreadable => Err(error(
                503,
                "USER_KPI_STORE_UNREADABLE",
                "the user KPI store file cannot be read; it is left untouched",
            )),
        }
    }

    pub(crate) fn list(&self, owner: impl Into<Owner>) -> Result<Value, DashboardError> {
        let owner = owner.into();
        self.with_ready(|kpis| {
            Ok(Value::Array(
                kpis.iter()
                    .filter(|kpi| owner.can_read(kpi))
                    .cloned()
                    .collect(),
            ))
        })
    }

    pub(crate) fn get(&self, owner: impl Into<Owner>, id: &str) -> Result<Value, DashboardError> {
        let owner = owner.into();
        self.with_ready(|kpis| {
            kpis.iter()
                .find(|kpi| kpi["id"] == id && owner.can_read(kpi))
                .cloned()
                .ok_or_else(not_found)
        })
    }

    pub(crate) fn create(&self, owner: impl Into<Owner>, body: &Value) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let (fields, _) = validate(body, false, None)?;
        self.with_ready(|kpis| {
            if kpis.len() >= MAX_ACTIVE {
                return Err(error(
                    409,
                    "USER_KPI_LIMIT",
                    format!("at most {MAX_ACTIVE} user KPIs"),
                ));
            }
            let now = dashboards::now_ns();
            let mut kpi = fields;
            kpi.insert("id".into(), Value::String(dashboards::uuid_v4()?));
            owner.stamp(&mut kpi);
            kpi.insert("revision".into(), json!(1));
            kpi.insert("created_at_ns".into(), Value::String(now.clone()));
            kpi.insert("updated_at_ns".into(), Value::String(now));
            let kpi = Value::Object(kpi);
            let mut next = kpis.clone();
            next.push(kpi.clone());
            self.persist(&next)?;
            *kpis = next;
            Ok(kpi)
        })
    }

    pub(crate) fn update(
        &self,
        owner: impl Into<Owner>,
        id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let (fields, revision) = validate(body, true, Some(id))?;
        self.with_ready(|kpis| {
            let index = kpis
                .iter()
                .position(|kpi| kpi["id"] == id && owner.can_read(kpi))
                .ok_or_else(not_found)?;
            if !owner.can_write(&kpis[index]) {
                return Err(error(
                    403,
                    "USER_KPI_NOT_OWNER",
                    "only the owner or an Administrator can save this KPI",
                ));
            }
            let current = kpis[index]["revision"].as_u64().unwrap_or(0);
            if revision != Some(current) {
                return Err(error(
                    409,
                    "USER_KPI_REVISION_CONFLICT",
                    format!("the KPI is at revision {current}; reload before saving"),
                ));
            }
            let mut kpi = fields;
            for key in ["id", "created_at_ns"] {
                kpi.insert(key.into(), kpis[index][key].clone());
            }
            Owner::keep(&kpis[index], &mut kpi);
            kpi.insert("revision".into(), json!(current + 1));
            kpi.insert("updated_at_ns".into(), Value::String(dashboards::now_ns()));
            let kpi = Value::Object(kpi);
            let mut next = kpis.clone();
            next[index] = kpi.clone();
            self.persist(&next)?;
            *kpis = next;
            Ok(kpi)
        })
    }

    /// Suppression après copie de récupération (`<magasin>.deleted`, 0600) ;
    /// si la copie échoue, le KPI reste.
    pub(crate) fn delete(
        &self,
        owner: impl Into<Owner>,
        id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        let owner = owner.into();
        let revision = body
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("revision"))
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("a KPI revision is required"))?;
        self.with_ready(|kpis| {
            let index = kpis
                .iter()
                .position(|kpi| kpi["id"] == id && owner.can_read(kpi))
                .ok_or_else(not_found)?;
            if !owner.can_write(&kpis[index]) {
                return Err(error(
                    403,
                    "USER_KPI_NOT_OWNER",
                    "only the owner or an Administrator can delete this KPI",
                ));
            }
            if kpis[index]["revision"].as_u64() != Some(revision) {
                return Err(error(
                    409,
                    "USER_KPI_REVISION_CONFLICT",
                    "reload the KPI before deleting",
                ));
            }
            self.back_up_deleted(&kpis[index])?;
            let mut next = kpis.clone();
            next.remove(index);
            self.persist(&next)?;
            *kpis = next;
            Ok(json!({"id": id, "deleted": true}))
        })
    }

    fn back_up_deleted(&self, kpi: &Value) -> Result<(), DashboardError> {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".deleted");
        let path = PathBuf::from(path);
        let unavailable = || {
            error(
                503,
                "USER_KPI_DELETE_BACKUP_UNAVAILABLE",
                "the KPI recovery copy could not be saved",
            )
        };
        let mut records = match fs::read(&path) {
            Ok(bytes) => parse_document(&bytes).ok_or_else(unavailable)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(unavailable()),
        };
        let mut copy = kpi.clone();
        copy["deleted_at_ns"] = Value::String(dashboards::now_ns());
        records.retain(|record| record["id"] != copy["id"]);
        records.push(copy);
        let bytes =
            serde_json::to_vec_pretty(&json!({"schema_version": SCHEMA_VERSION, "kpis": records}))
                .map_err(|_| unavailable())?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(
                409,
                "USER_KPI_DELETE_BACKUP_FULL",
                "the KPI recovery store is full",
            ));
        }
        dashboards::write_atomic(&path, &bytes, false).map_err(|_| unavailable())
    }

    fn persist(&self, kpis: &[Value]) -> Result<(), DashboardError> {
        let bytes =
            serde_json::to_vec_pretty(&json!({"schema_version": SCHEMA_VERSION, "kpis": kpis}))
                .map_err(|message| {
                    error(503, "USER_KPI_STORE_WRITE_FAILED", message.to_string())
                })?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(error(
                409,
                "USER_KPI_STORE_FULL",
                format!("the user KPI store is limited to {MAX_STORE_BYTES} bytes"),
            ));
        }
        dashboards::write_atomic(&self.path, &bytes, false)
            .map_err(|message| error(503, "USER_KPI_STORE_WRITE_FAILED", message))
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
                || trimmed.contains(SEPARATOR)
            {
                return Err(invalid(format!(
                    "`{key}` is empty, too long or not plain text"
                )));
            }
            if dashboards::text_has_identity(trimmed) {
                return Err(invalid(format!("`{key}` looks like a subscriber identity")));
            }
            Ok(Some(trimmed.to_owned()))
        }
        _ => Err(invalid(format!("`{key}` must be a string"))),
    }
}

fn choice(
    object: &Map<String, Value>,
    key: &str,
    allowed: &[&str],
    default: &str,
) -> Result<String, DashboardError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(default.to_owned()),
        Some(Value::String(text)) if allowed.contains(&text.as_str()) => Ok(text.clone()),
        _ => Err(invalid(format!(
            "`{key}` must be one of {}",
            allowed.join(", ")
        ))),
    }
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// La définition validée (champs du magasin) et la révision d'une mise à
/// jour.
fn validate(
    body: &Value,
    update: bool,
    own_id: Option<&str>,
) -> Result<(Map<String, Value>, Option<u64>), DashboardError> {
    let Some(object) = body.as_object() else {
        return Err(invalid("the body must be a JSON object"));
    };
    let allowed = [
        "name",
        "description",
        "visibility",
        "interface",
        "message",
        "attribute",
        "values",
        "group_by",
        "count",
        "divided_by",
        "revision",
    ];
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(format!("unknown field `{key}`")));
    }
    let revision = if update {
        Some(
            object
                .get("revision")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("`revision` is required"))?,
        )
    } else {
        if object.contains_key("revision") {
            return Err(invalid("`revision` is only for an update"));
        }
        None
    };
    let name = text(object, "name", MAX_NAME_CHARS, true)?;
    let description = text(object, "description", MAX_DESCRIPTION_CHARS, false)?;
    let visibility = choice(object, "visibility", &["private", "shared"], "private")?;
    let interface = text(object, "interface", 32, true)?.unwrap_or_default();
    if !interface
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(invalid(
            "`interface` must be an interface name such as N2 or S1-MME",
        ));
    }
    let message = text(object, "message", MAX_MESSAGE_CHARS, true)?;
    if message.as_deref().and_then(message_label) != message.as_deref() {
        return Err(invalid(
            "`message` must be a message name without address, identity or flow suffix",
        ));
    }
    let attribute = match object.get("attribute") {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) if ATTRIBUTES.contains(&name.as_str()) => Some(name.clone()),
        _ => {
            return Err(invalid(format!(
                "`attribute` must be null or one of {}",
                ATTRIBUTES.join(", ")
            )))
        }
    };
    let values = match object.get("values") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            if attribute.is_none() || items.is_empty() || items.len() > MAX_VALUES {
                return Err(invalid(format!(
                    "`values` needs an attribute and holds 1 to {MAX_VALUES} values"
                )));
            }
            let mut values = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(value) if is_signalling_value(value) => {
                        values.push(Value::String(value.to_owned()))
                    }
                    _ => return Err(invalid("a value is not a signalling value")),
                }
            }
            Some(values)
        }
        _ => return Err(invalid("`values` must be null or an array of strings")),
    };
    let group_by = choice(object, "group_by", &["none", "value"], "none")?;
    if group_by == "value" && attribute.is_none() {
        return Err(invalid("`group_by: value` needs an attribute"));
    }
    let count = choice(object, "count", &["messages", "sessions"], "messages")?;
    let divided_by = match object.get("divided_by") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) if is_uuid(id) && Some(id.as_str()) != own_id => Some(id.clone()),
        _ => return Err(invalid("`divided_by` must be null or another user KPI id")),
    };
    let mut fields = Map::new();
    fields.insert("name".into(), json!(name));
    fields.insert("description".into(), json!(description));
    fields.insert("visibility".into(), json!(visibility));
    fields.insert("interface".into(), json!(interface));
    fields.insert("message".into(), json!(message));
    fields.insert("attribute".into(), json!(attribute));
    fields.insert("values".into(), json!(values));
    fields.insert("group_by".into(), json!(group_by));
    fields.insert("count".into(), json!(count));
    fields.insert("divided_by".into(), json!(divided_by));
    Ok((fields, revision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboards::OwnerRole;

    fn event(
        interface: &str,
        message: &str,
        at_s: i128,
        ies: Value,
    ) -> callflow_schema::CallFlowEvent {
        serde_json::from_value(json!({
            "event_id": format!("ev-{message}-{at_s}"), "timestamp": "",
            "timestamp_ns": (at_s * 1_000_000_000).to_string(), "interface": interface,
            "protocol": "NGAP", "message_name": message,
            "source_participant": "A", "destination_participant": "B",
            "direction": "UPLINK", "decoded_ie_tree": ies,
            "decoding_status": "DECODED", "semantic_status": "OK",
            "association": "SESSION", "procedure_group": "",
            "packet_references": [], "capture_id": "cap-user-kpi",
            "decoder_name": "test", "decoder_version": "test",
            "raw_payload_reference": "", "errors": []
        }))
        .unwrap()
    }

    fn session(
        rows: &[(&callflow_schema::CallFlowEvent, &[(&str, &str, bool)])],
    ) -> SessionFilterEntry {
        let mut occurrences = BTreeMap::new();
        let mut dimensions = BTreeMap::new();
        for (event, causes) in rows {
            let causes: Vec<(String, String, bool)> = causes
                .iter()
                .map(|(domain, value, failure)| ((*domain).into(), (*value).into(), *failure))
                .collect();
            record_event(&mut occurrences, &mut dimensions, event, &causes);
        }
        SessionFilterEntry {
            interfaces: vec!["N2".into()],
            messages: BTreeSet::new(),
            causes: BTreeSet::new(),
            pseudonyms: BTreeSet::new(),
            pseudonym_tokens: BTreeSet::new(),
            has_failure: false,
            first_timestamp_ns: None,
            last_timestamp_ns: None,
            anchor_capture_id: "cap-user-kpi".into(),
            first_packet_number: 1,
            procedures: Default::default(),
            user_kpi_occurrences: freeze(occurrences),
            user_kpi_dimension_occurrences: freeze(dimensions),
        }
    }

    #[test]
    fn dimensional_totals_match_decoded_lab_capture() {
        let fixture: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"), "/../../OIRAN_5G_E2E_CALLFLOW.json"
        ))).unwrap();
        let events: Vec<callflow_schema::CallFlowEvent> =
            serde_json::from_value(fixture["events"].clone()).unwrap();
        let message = "UEContextReleaseCommand";
        let matching_times: Vec<i128> = events.iter()
            .filter(|event| event.interface == "N2" && event.message_name == message)
            .map(|event| event.timestamp_ns.parse().unwrap())
            .collect();
        assert!(!matching_times.is_empty());
        let from = matching_times.iter().min().unwrap().div_euclid(MINUTE_NS) * MINUTE_NS;
        let to = matching_times.iter().max().unwrap().div_euclid(MINUTE_NS) * MINUTE_NS + 2 * MINUTE_NS;
        let extracted: Vec<_> = events.iter().map(crate::session_filters::extract_event_causes).collect();
        let input_causes: Vec<Vec<_>> = extracted.iter().map(|causes| causes.iter()
            .map(|(domain, value, failure)| (domain.as_str(), value.as_str(), *failure)).collect()).collect();
        let rows: Vec<_> = events.iter().zip(input_causes.iter().map(Vec::as_slice)).collect();
        let entries = [session(&rows)];
        let definition = json!({"interface":"N2","message":message,"count":"messages"});
        let data = dimensional_series(entries.iter(), "user:lab", &definition, "cause,cell_id",
            from, to, Bucketing::Step(60)).unwrap();
        for (index, point) in data["points"].as_array().unwrap().iter().enumerate() {
            let start = point["t_ns"].as_str().unwrap().parse::<i128>().unwrap();
            let expected = matching_times.iter().filter(|at| (start..start + MINUTE_NS).contains(at)).count() as u64;
            let sum: u64 = data["series"].as_array().unwrap().iter().map(|group|
                group["points"][index]["value"].as_u64().unwrap()).sum();
            assert_eq!(sum, expected);
            assert_eq!(point["value"], expected);
        }
    }

    #[test]
    fn dimensional_release_stacks_match_independent_message_counts() {
        let message = "UEContextReleaseCommand-dimensions";
        let radio = ("NGAP", "radioNetwork:user-inactivity", true);
        let nas = ("NGAP", "nas:deregister", true);
        let cell = |cell: &str| json!([{"name":"UserLocationInformation",
            "value":format!("plmn=001-01,nr_cell_id={cell},tac=0x1")}]);
        let first = session(&[
            (&event("N2", message, 61, cell("0x10")), &[radio]),
            (&event("N2", message, 62, cell("0x20")), &[radio]),
            (&event("N2", message, 63, json!([])), &[]),
            (&event("N2", message, 124, cell("0x10")), &[nas]),
            (&event("N2", message, 125, cell("0x10")), &[radio, nas]),
            (&event("N2", "DifferentMessage-dimensions", 126, cell("0x10")), &[radio]),
        ]);
        let entries = [first];
        let definition = json!({"interface":"N2","message":message,"count":"messages"});
        for step in [60, 120] {
            let from = MINUTE_NS;
            let to = 3 * MINUTE_NS;
            let grouped = dimensional_series(entries.iter(), "user:test", &definition, "cause,cell_id", from, to, Bucketing::Step(step)).unwrap();
            let ungrouped = series(entries.iter(), "user:test", &definition, None, from, to, Bucketing::Step(step)).unwrap();
            assert_eq!(grouped["points"], ungrouped["points"]);
            assert_eq!(grouped["partial"], false);
            let groups = grouped["series"].as_array().unwrap();
            assert_eq!(groups.len(), 5);
            assert!(groups.iter().any(|group| group["dimensions"] == json!([null, null])));
            assert!(groups.iter().any(|group| group["dimensions"] == json!(["(multiple)", "NR 0x10"])));
            for (index, point) in ungrouped["points"].as_array().unwrap().iter().enumerate() {
                let sum: u64 = groups.iter().map(|group| {
                    let segment = &group["points"][index];
                    assert_eq!(segment["t_ns"], point["t_ns"]);
                    segment["value"].as_u64().unwrap()
                }).sum();
                assert_eq!(Some(sum), point["value"].as_u64());
            }
        }
        let ratio = json!({"interface":"N2","message":message,"count":"messages","divided_by":"other"});
        assert_eq!(dimensional_series(entries.iter(),"user:test",&ratio,"cause",MINUTE_NS,2*MINUTE_NS,Bucketing::Step(60)),Err("KPI_DIMENSIONS_NON_ADDITIVE"));
    }

    /// 2.58.0 (Sadok #14 7446364540) — la recette de l'ordre : N2 / UE
    /// Context Release Request / cause / toutes / par valeur ; puis compte
    /// des sessions, sélection de valeurs, et taux sur un autre KPI
    /// (dénominateur nul : valeur absente, jamais 0). Données fabriquées.
    #[test]
    fn user_kpi_series_counts_messages_values_sessions_and_ratios_2_58_0() {
        let release = "UEContextReleaseRequest-2.58.0";
        let setup = "InitialContextSetupRequest-2.58.0";
        let radio = ("NGAP", "radioNetwork:user-inactivity", true);
        let nas = ("NGAP", "nas:deregister", true);
        let first = session(&[
            (&event("N2", setup, 60, json!([])), &[]),
            (&event("N2", release, 61, json!([])), &[radio]),
            (&event("N2", release, 62, json!([])), &[radio]),
        ]);
        let second = session(&[
            (&event("N2", setup, 65, json!([])), &[]),
            (&event("N2", release, 130, json!([])), &[nas]),
        ]);
        let entries = [first, second];
        let definition = |values: Value, group_by: &str, count: &str| {
            json!({"interface": "N2", "message": release, "attribute": "cause",
                   "values": values, "group_by": group_by, "count": count})
        };
        let window = (60 * 1_000_000_000, 180 * 1_000_000_000);
        let run = |definition: &Value, denominator: Option<&Value>| {
            series(
                entries.iter(),
                "user:test",
                definition,
                denominator,
                window.0,
                window.1,
                Bucketing::Step(60),
            )
            .unwrap()
        };
        let points = |series: &Value| -> Vec<Value> {
            series
                .as_array()
                .unwrap()
                .iter()
                .map(|point| point["value"].clone())
                .collect()
        };
        // Par valeur : deux séries, la plus fréquente d'abord.
        let by_value = run(&definition(Value::Null, "value", "messages"), None);
        assert_eq!(
            by_value["series"][0]["value"],
            "NGAP radioNetwork:user-inactivity"
        );
        assert_eq!(
            points(&by_value["series"][0]["points"]),
            vec![json!(2), json!(0)]
        );
        assert_eq!(
            points(&by_value["series"][1]["points"]),
            vec![json!(0), json!(1)]
        );
        // Sessions : la première session compte une fois dans sa minute.
        let sessions = run(&definition(Value::Null, "none", "sessions"), None);
        assert_eq!(points(&sessions["points"]), vec![json!(1), json!(1)]);
        // Une valeur sélectionnée.
        let selected = run(
            &definition(json!(["NGAP nas:deregister"]), "none", "messages"),
            None,
        );
        assert_eq!(points(&selected["points"]), vec![json!(0), json!(1)]);
        // Taux : releases / setups ; la deuxième minute n'a aucun setup.
        let setups = json!({"interface": "N2", "message": setup, "attribute": null,
                            "group_by": "none", "count": "messages"});
        let ratio = run(&definition(Value::Null, "none", "messages"), Some(&setups));
        assert_eq!(points(&ratio["points"]), vec![json!(1.0), Value::Null]);
        // Un dénominateur groupé par valeur est refusé.
        let grouped = definition(Value::Null, "value", "messages");
        assert_eq!(
            series(
                entries.iter(),
                "user:test",
                &setups,
                Some(&grouped),
                window.0,
                window.1,
                Bucketing::Step(60)
            )
            .unwrap_err(),
            "USER_KPI_DENOMINATOR_GROUPED"
        );
    }

    /// 2.58.0 — aucune identité, adresse, pseudonyme ni clé dans les valeurs
    /// d'attribut retenues, ni dans une définition enregistrée.
    #[test]
    fn user_kpi_values_never_hold_an_identity_2_58_0() {
        for value in [
            "imsi-001010000000001",
            "001010000000001",
            "psn-0123456789abcdef0123456789abcdef",
            "10.45.0.7",
            "2001:db8::1",
            "kasme",
        ] {
            assert!(!is_signalling_value(value), "{value}");
        }
        assert!(is_signalling_value("1") && is_signalling_value("NGAP radioNetwork:release"));
        let tainted = session(&[(
            &event(
                "N2",
                "RegistrationRequest-2.58.0",
                60,
                json!([{"name": "5GS registration type", "value": "registration_type=imsi-001010000000001,ngksi=7"},
                       {"name": "type", "value": "registration_type=1"}]),
            ),
            &[],
        )]);
        let values = values(
            std::iter::once(&tainted),
            "N2",
            "RegistrationRequest-2.58.0",
            "registration_type",
        );
        // 2.58.2 — l'énumération complète suit ; la seule valeur observée
        // est « 1 », jamais l'identité.
        assert_eq!(
            values[0],
            json!({"value": "1", "label": "5GS registration type · initial registration (1)",
                   "observed": true, "count": 1})
        );
        assert!(values
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| !entry["value"].as_str().unwrap().contains("imsi")));
        let body = json!({"name": "Release", "interface": "N2", "message": "UEContextReleaseRequest",
                          "attribute": "cause", "values": ["imsi-001010000000001"]});
        assert_eq!(validate(&body, false, None).unwrap_err().status, 400);
        let named = json!({"name": "001010000000001", "interface": "N2", "message": "M"});
        assert_eq!(validate(&named, false, None).unwrap_err().status, 400);
    }

    /// 2.58.0-r2 (CLAUDE1 OIRAN-POLARIS #14 7446732520) — un event SBI non
    /// classé porte `[conn=<ip>:<port>-<ip>:<port>/stream=<n>]` dans son nom :
    /// `/kpi/dimensions` ne sert ni adresse ni nom propre à un flux, et un nom
    /// qui contient une adresse n'est pas indexé. Données fabriquées.
    #[test]
    fn user_kpi_message_names_carry_no_address_nor_flow_2_58_0_r2() {
        let sbi = |name: &str, at_s: i128| {
            let mut event = event("SBI-r2", name, at_s, json!([]));
            event.protocol = "HTTP2".into();
            event
        };
        let entry = session(&[
            (
                &sbi("UnsupportedSbiOperation [conn=10.45.0.7:7777-10.45.0.9:29510/stream=3]", 60),
                &[],
            ),
            (
                &sbi("UnsupportedSbiOperation [conn=10.45.0.7:7777-10.45.0.9:29510/stream=5]", 61),
                &[],
            ),
            (
                &sbi("HpackContextUnavailable:POST [conn=[2001:db8::7]:7777-[2001:db8::9]:80/stream=1]", 62),
                &[],
            ),
            (&sbi("EchoRequest 10.45.0.7", 63), &[]),
        ]);
        let served = dimensions(std::iter::once(&entry));
        let text = served.to_string();
        for forbidden in ["10.45.0", "2001:db8", "conn=", "stream="] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        let interface = served["interfaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|interface| interface["name"] == "SBI-r2")
            .unwrap();
        let mut messages = interface["messages"].as_array().unwrap().clone();
        messages.sort_by_key(|message| message["name"].as_str().unwrap_or("").to_owned());
        assert_eq!(
            Value::Array(messages),
            json!([
                {"name": "HpackContextUnavailable:POST", "count": 1, "observed": true,
                 "attributes": []},
                {"name": "UnsupportedSbiOperation", "count": 2, "observed": true,
                 "attributes": []}
            ])
        );
    }

    /// 2.58.0-r2 (réserve CLAUDE1 #14 7446732520), revue en 2.58.1-r2 —
    /// l'index est borné : une session garde au plus `MAX_SESSION_ROWS`
    /// lignes, et pas plus que la place restante sous `MAX_INDEX_ROWS` ; une
    /// session remplacée rend ses lignes. Une définition dont le message porte une adresse ou
    /// un suffixe de flux est refusée.
    #[test]
    fn user_kpi_index_is_bounded_and_definitions_name_plain_messages_2_58_0_r2() {
        // 2.58.1-r2 — les lignes gardées, puis le total.
        assert_eq!(
            admit(0, 0, MAX_SESSION_ROWS),
            (MAX_SESSION_ROWS, MAX_SESSION_ROWS)
        );
        assert_eq!(
            admit(0, 0, MAX_SESSION_ROWS + 1),
            (MAX_SESSION_ROWS, MAX_SESSION_ROWS)
        );
        assert_eq!(admit(MAX_INDEX_ROWS - 10, 0, 11), (10, MAX_INDEX_ROWS));
        assert_eq!(admit(MAX_INDEX_ROWS - 10, 0, 10), (10, MAX_INDEX_ROWS));
        assert_eq!(admit(MAX_INDEX_ROWS, 100, 50), (50, MAX_INDEX_ROWS - 50));
        assert_eq!(admit(MAX_INDEX_ROWS, 0, 50), (0, MAX_INDEX_ROWS));
        for message in [
            "UnsupportedSbiOperation [conn=10.45.0.7:7777-10.45.0.9:29510/stream=3]",
            "EchoRequest 10.45.0.7",
            "Probe fe80::1",
        ] {
            let body = json!({"name": "SBI", "interface": "SBI", "message": message});
            assert_eq!(
                validate(&body, false, None).unwrap_err().status,
                400,
                "{message}"
            );
        }
        let plain = json!({"name": "SBI", "interface": "SBI",
                           "message": "HpackContextUnavailable:POST"});
        assert!(validate(&plain, false, None).is_ok());
    }

    /// 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173) — la liste des valeurs d'un
    /// attribut énuméré ne dépend pas du réseau : sans aucune observation,
    /// la cause d'un message N2 sert toute l'énumération NGAP, au format que
    /// l'index enregistre, chaque valeur non observée et à 0 ; une
    /// observation la marque observée, en tête.
    #[test]
    fn kpi_values_serve_the_whole_enumeration_2_58_2() {
        let message = "UEContextReleaseRequest-2.58.2";
        let none = values(std::iter::empty(), "N2", message, "cause");
        let none = none.as_array().unwrap();
        assert_eq!(none.len(), 45 + 2 + 4 + 7 + 6);
        assert!(none
            .iter()
            .all(|entry| entry["observed"] == false && entry["count"] == 0));
        assert!(none.contains(&json!({
            "value": "NGAP cause_category=radio_network,cause_value=20",
            "label": "radioNetwork · user-inactivity (20)", "observed": false, "count": 0})));
        let seen = session(&[(
            &event("N2", message, 60, json!([])),
            &[("NGAP", "cause_category=radio_network,cause_value=0", true)],
        )]);
        let one = values(std::iter::once(&seen), "N2", message, "cause");
        assert_eq!(
            one[0],
            json!({"value": "NGAP cause_category=radio_network,cause_value=0",
                   "label": "radioNetwork · unspecified (0)", "observed": true, "count": 1})
        );
        assert_eq!(one.as_array().unwrap().len(), none.len());
    }

    /// 2.58.2 (Sadok OIRAN-POLARIS #14 7461507879) — les listes de l'écran
    /// ne dépendent pas du réseau : sans aucune observation, N2 propose les
    /// messages que le décodeur connaît (dont UEContextReleaseRequest et un
    /// message NAS porté), chacun avec ses attributs normalisés, non
    /// observés ; et une définition sur ce message et une cause jamais vus
    /// est valide.
    #[test]
    fn kpi_dimensions_list_known_messages_and_attributes_2_58_2() {
        let served = dimensions(std::iter::empty());
        let n2 = served["interfaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|interface| interface["name"] == "N2")
            .expect("N2 always listed");
        let message = |name: &str| {
            n2["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|message| message["name"] == name)
                .cloned()
        };
        let release = message("UEContextReleaseRequest").expect("known NGAP message");
        assert_eq!(release["observed"], false);
        assert_eq!(release["count"], 0);
        assert_eq!(
            release["attributes"],
            json!([{"name": "cause", "count": 0, "observed": false}])
        );
        let registration = message("initialUEMessage · Registration Request").expect("known NAS");
        assert!(registration["attributes"]
            .as_array()
            .unwrap()
            .contains(&json!({"name": "registration_type", "count": 0, "observed": false})));
        let body = json!({"name": "Release request par cause", "interface": "N2",
                          "message": "UEContextReleaseRequest", "attribute": "cause",
                          "values": ["NGAP cause_category=radio_network,cause_value=20"],
                          "group_by": "value"});
        assert!(validate(&body, false, None).is_ok());
    }

    /// 2.58.3 (Sadok OIRAN-POLARIS #14 7464719033 §9) — une définition peut
    /// sélectionner toute une énumération (les 64 causes NGAP) ; au-delà de
    /// la borne, 400. Jusqu'en 2.58.2, plus de 50 valeurs étaient refusées.
    #[test]
    fn a_kpi_selects_a_whole_enumeration_2_58_3() {
        let causes: Vec<String> = (0..64)
            .map(|value| format!("NGAP cause_category=radio_network,cause_value={value}"))
            .collect();
        let body = json!({"name": "Toutes les causes NGAP", "interface": "N2",
                          "message": "UEContextReleaseRequest", "attribute": "cause",
                          "values": causes, "group_by": "value"});
        assert!(validate(&body, false, None).is_ok());
        let too_many: Vec<String> = (0..257).map(|value| format!("v{value}")).collect();
        let body = json!({"name": "Trop", "interface": "N2",
                          "message": "UEContextReleaseRequest", "attribute": "cause",
                          "values": too_many});
        assert_eq!(validate(&body, false, None).unwrap_err().status, 400);
    }

    /// 2.58.0 — le magasin : création, lecture par rôle, révision, et
    /// suppression après copie de récupération.
    #[test]
    fn user_kpi_store_follows_roles_revisions_and_recoverable_delete_2_58_0() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "oiran-user-kpi-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("user_kpis.json");
        let store = UserKpiStore::load(path.clone());
        let body = json!({"name": "Release request par cause", "interface": "N2",
                          "message": "UEContextReleaseRequest", "attribute": "cause",
                          "group_by": "value"});
        let created = store.create(OwnerRole::Administrator, &body).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(
            store.get(OwnerRole::Operator, &id).unwrap_err().status,
            404,
            "private"
        );
        let mut shared = body.clone();
        shared["visibility"] = json!("shared");
        shared["revision"] = json!(1);
        store
            .update(OwnerRole::Administrator, &id, &shared)
            .unwrap();
        assert_eq!(store.get(OwnerRole::Operator, &id).unwrap()["revision"], 2);
        assert_eq!(
            store
                .delete(OwnerRole::Operator, &id, &json!({"revision": 2}))
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            store
                .delete(OwnerRole::Administrator, &id, &json!({"revision": 1}))
                .unwrap_err()
                .status,
            409
        );
        store
            .delete(OwnerRole::Administrator, &id, &json!({"revision": 2}))
            .unwrap();
        drop(store);
        let reloaded = UserKpiStore::load(path.clone());
        assert_eq!(
            reloaded
                .get(OwnerRole::Administrator, &id)
                .unwrap_err()
                .status,
            404
        );
        let mut recovery = path.as_os_str().to_owned();
        recovery.push(".deleted");
        let copy = parse_document(&fs::read(PathBuf::from(recovery)).unwrap()).unwrap();
        assert_eq!(copy[0]["id"], id.as_str());
        let _ = fs::remove_dir_all(dir);
    }
}
