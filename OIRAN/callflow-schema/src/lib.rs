//! Canonical, UI-independent OIRAN Call Flow schema.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use session_engine::{
    Association, EventRecord, LteSession, PacketRef, PfcpSession, Reconstruction, UeContext,
};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Participant {
    pub id: String,
    pub role: String,
    pub addresses: Vec<String>,
}

/// callflow-schema 1.12.0 (Analyzer 2.67.54, cœur OIRAN-POLARIS #14
/// 7666147065, option A) — l'arbre d'IE d'un event de call flow, tenu en JSON
/// compact (`Box<RawValue>`, à peu près sa taille sur disque) au lieu d'un
/// `serde_json::Value` (78 % de la mémoire d'un `CallFlow`, mesure 7665819860).
/// Le contenu n'est accessible QUE par cet accesseur : `value` en rend l'arbre
/// (relu à la demande), `modify` le modifie. La forme sérialisée est celle de
/// l'arbre (`Value`), donc les call flows écrits et servis ne changent pas à
/// l'octet ; l'aller-retour `Value` → JSON compact → `Value` est exact.
#[derive(Clone, Debug)]
pub struct CompactTree(Box<serde_json::value::RawValue>);

impl CompactTree {
    pub fn from_value(value: &Value) -> Self {
        CompactTree(serde_json::value::to_raw_value(value).expect("an IE tree serializes"))
    }

    /// L'arbre, relu à la demande.
    pub fn value(&self) -> Value {
        serde_json::from_str(self.0.get()).expect("a compact IE tree parses")
    }

    /// Modifie l'arbre (relu, modifié, recompacté) ; rend le résultat de `edit`.
    pub fn modify<R>(&mut self, edit: impl FnOnce(&mut Value) -> R) -> R {
        let mut value = self.value();
        let result = edit(&mut value);
        *self = CompactTree::from_value(&value);
        result
    }

    /// Le JSON compact de l'arbre.
    pub fn as_json(&self) -> &str {
        self.0.get()
    }
}

impl Default for CompactTree {
    fn default() -> Self {
        CompactTree::from_value(&Value::Null)
    }
}

impl PartialEq for CompactTree {
    fn eq(&self, other: &Self) -> bool {
        self.0.get() == other.0.get()
    }
}

impl From<Value> for CompactTree {
    fn from(value: Value) -> Self {
        CompactTree::from_value(&value)
    }
}

impl Serialize for CompactTree {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CompactTree {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(CompactTree::from_value(&Value::deserialize(deserializer)?))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallFlowEvent {
    pub event_id: String,
    /// 2.21.95 (défaut recette #10 7039298457, ordre #9 7039438165) —
    /// clé de corrélation live↔publi propagée depuis `EventRecord`
    /// (session-engine 0.5.25) et in fine depuis `NormalizedEvent`
    /// (event-schema 1.6.0). `skip_serializing_if = "String::is_empty"`
    /// préserve la sortie bit-identique aux call flows émis depuis un
    /// JSONL pré-2.21.91 (qui ne portent pas le champ).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stable_event_key: String,
    pub timestamp: String,
    pub timestamp_ns: String,
    pub interface: String,
    pub protocol: String,
    pub message_name: String,
    pub source_participant: String,
    pub destination_participant: String,
    pub direction: String,
    /// 1.12.0 (Analyzer 2.67.54) — arbre d'IE COMPACT : lu par
    /// `CompactTree::value`, modifié par `CompactTree::modify`.
    pub decoded_ie_tree: CompactTree,
    pub decoding_status: String,
    pub semantic_status: String,
    pub association: Association,
    pub procedure_group: String,
    pub packet_references: Vec<PacketRef>,
    pub capture_id: String,
    pub decoder_name: String,
    pub decoder_version: String,
    pub raw_payload_reference: String,
    pub errors: Vec<String>,
    /// 2.20.0 — modèle multi-sonde propagé depuis `EventRecord`.
    /// `skip_serializing_if=Option::is_none` conserve la sortie
    /// bit-identique aux call flows 2.19.x qui ne portent pas ces
    /// champs. Design : `OIRAN/docs/architecture/PHASE1-2.md` §3.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_source: Option<String>,
}

fn decoded_tree_with_identifiers(event: &EventRecord) -> Value {
    let mut tree = event.information_elements.clone();
    let identifiers = event.identifiers.iter().map(|(name, value)| {
        serde_json::json!({"name":name,"value":value,"source":"session_identifiers"})
    });
    if let Some(items) = tree.as_array_mut() {
        items.extend(identifiers);
    } else {
        tree = Value::Array(identifiers.collect());
    }
    tree
}

/// 1.5.2 (POLARIS 2.21.154, décision du cœur #9 7098608248 et
/// 7099347809) — nom sous lequel un IMEISV masqué est servi. Le décodeur
/// NGAP émet l'IE 34 (*Masked IMEISV*) sous la forme
/// `subscriber_pseudonym=psn-…` et le promeut en identifiant de session
/// `subscriber_pseudonym` (hérité par l'enfant NAS). Ce jeton désigne un
/// ÉQUIPEMENT, commun à tous les terminaux d'un même modèle : servi sous
/// un nom d'abonné, il reliait des UE différents dans le parcours abonné.
pub const MASKED_IMEISV_PSEUDONYM: &str = "masked_imeisv_pseudonym";

/// 1.5.2 — identifiant NGAP de l'IE *Masked IMEISV* (TS 38.413 §9.3.1.54).
const NGAP_MASKED_IMEISV_IE: u64 = 34;

/// 1.5.3 (POLARIS 2.21.155) — nom sous lequel une 5G-S-TMSI est servie.
/// Le décodeur NGAP émet l'IE 26 (*5G-S-TMSI*) sous la forme
/// `subscriber_pseudonym=psn-…` et la promeut en identifiant de session
/// `subscriber_pseudonym`. C'est une identité TEMPORAIRE, que l'AMF
/// réattribue : servie sous un nom d'abonné, une même valeur reliait des
/// UE différents dans le parcours abonné. Le parcours sait traiter
/// `s_tmsi_pseudonym` comme une identité temporaire.
pub const S_TMSI_PSEUDONYM: &str = "s_tmsi_pseudonym";

/// 1.5.3 — identifiant NGAP de l'IE *5G-S-TMSI* (TS 38.413 §9.3.3.20).
const NGAP_5G_S_TMSI_IE: u64 = 26;

/// 1.5.3 — jetons de 5G-S-TMSI portés par des arbres d'IE : valeurs
/// `psn-…` de toute IE d'identifiant 26. Lecture seule.
pub fn s_tmsi_tokens<'a>(trees: impl IntoIterator<Item = &'a Value>) -> BTreeSet<String> {
    ngap_ie_tokens(trees, NGAP_5G_S_TMSI_IE)
}

/// 1.5.2 — jetons d'IMEISV masqué portés par des arbres d'IE : valeurs
/// `psn-…` de toute IE d'identifiant 34. Lecture seule.
pub fn masked_imeisv_tokens<'a>(trees: impl IntoIterator<Item = &'a Value>) -> BTreeSet<String> {
    ngap_ie_tokens(trees, NGAP_MASKED_IMEISV_IE)
}

fn ngap_ie_tokens<'a>(trees: impl IntoIterator<Item = &'a Value>, ie_id: u64) -> BTreeSet<String> {
    fn walk(value: &Value, ie_id: u64, out: &mut BTreeSet<String>) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| walk(item, ie_id, out)),
            Value::Object(map) => {
                if map.get("id").and_then(Value::as_u64) == Some(ie_id) {
                    if let Some(text) = map.get("value").and_then(Value::as_str) {
                        for field in text.split(',') {
                            let candidate = field.split_once('=').map(|(_, value)| value).unwrap_or(field).trim();
                            if candidate.starts_with("psn-") {
                                out.insert(candidate.to_owned());
                            }
                        }
                    }
                }
                map.values().for_each(|item| walk(item, ie_id, out));
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    for tree in trees {
        walk(tree, ie_id, &mut out);
    }
    out
}

/// 1.5.2 — renomme en `masked_imeisv_pseudonym` toute entrée
/// `{"name": "subscriber_pseudonym", "value": <jeton>}`, et tout texte
/// `subscriber_pseudonym=<jeton>` (IE 34 brute), dont le jeton est dans
/// `tokens`, où qu'ils soient dans `value`. Rend le nombre d'entrées
/// renommées. Les autres valeurs, et les vrais pseudonymes d'abonné, ne
/// changent pas. Correction à la lecture : rien de stocké n'est réécrit.
pub fn relabel_masked_imeisv(value: &mut Value, tokens: &BTreeSet<String>) -> usize {
    relabel_subscriber_tokens(value, tokens, MASKED_IMEISV_PSEUDONYM)
}

/// 1.5.3 — même renommage que `relabel_masked_imeisv`, vers `name`.
pub fn relabel_subscriber_tokens(value: &mut Value, tokens: &BTreeSet<String>, name: &str) -> usize {
    if tokens.is_empty() {
        return 0;
    }
    match value {
        // Forme texte de l'IE 34 brute : `subscriber_pseudonym=psn-…`.
        Value::String(text) => {
            let mut renamed = 0;
            for token in tokens {
                let from = format!("subscriber_pseudonym={token}");
                if text.contains(&from) {
                    *text = text.replace(&from, &format!("{name}={token}"));
                    renamed += 1;
                }
            }
            renamed
        }
        Value::Array(items) => items.iter_mut().map(|item| relabel_subscriber_tokens(item, tokens, name)).sum(),
        Value::Object(map) => {
            let mut renamed = 0;
            let is_imeisv = map.get("name").and_then(Value::as_str) == Some("subscriber_pseudonym")
                && map.get("value").and_then(Value::as_str).is_some_and(|token| tokens.contains(token));
            if is_imeisv {
                map.insert("name".into(), Value::from(name));
                renamed += 1;
            }
            renamed + map.values_mut().map(|item| relabel_subscriber_tokens(item, tokens, name)).sum::<usize>()
        }
        _ => 0,
    }
}

/// 1.6.0 (Analyzer 2.67.26, lot 3c-1, cœur OIRAN-POLARIS #14 7643291063,
/// option B) — noms par domaine des identités qui ne sont PAS un abonné. Ils ne
/// sont jamais servis par l'API (`IDENTITY_LABEL_MARKERS`).
pub const IMEI_PSEUDONYM: &str = "imei_pseudonym";
pub const MSISDN_PSEUDONYM: &str = "msisdn_pseudonym";

/// 1.6.0 — jetons des identités non-abonné publiées sous `subscriber_pseudonym`
/// avant 2.67.26 : IE GTPv2-C 75 (MEI) et 76 (MSISDN), AVP Diameter 701
/// (MSISDN), toutes nommées `identity_pseudonym` dans l'arbre. Rend
/// `(MEI, MSISDN)`.
///
/// 1.7.0 (Analyzer 2.67.27, lot 3c-2) — rend aussi, en troisième, les jetons de
/// S-TMSI de S1AP (IE `identity_pseudonym` 96 et 43, publiés sous
/// `subscriber_pseudonym` avant 2.67.27), qui n'avaient aucun ré-étiquetage.
pub fn equipment_and_number_tokens<'a>(trees: impl IntoIterator<Item = &'a Value>) -> NonSubscriberTokens {
    fn walk(value: &Value, out: &mut NonSubscriberTokens) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| walk(item, out)),
            Value::Object(map) => {
                if map.get("name").and_then(Value::as_str) == Some("identity_pseudonym") {
                    let target = match map.get("id").and_then(Value::as_u64) {
                        Some(75) => Some(&mut out.0),
                        Some(76 | 701) => Some(&mut out.1),
                        Some(96 | 43) => Some(&mut out.2),
                        _ => None,
                    };
                    if let (Some(target), Some(text)) = (target, map.get("value").and_then(Value::as_str)) {
                        for field in text.split(',') {
                            let candidate = field.split_once('=').map(|(_, value)| value).unwrap_or(field).trim();
                            if candidate.starts_with("psn-") {
                                target.insert(candidate.to_owned());
                            }
                        }
                    }
                }
                map.values().for_each(|item| walk(item, out));
            }
            _ => {}
        }
    }
    let mut out = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for tree in trees {
        walk(tree, &mut out);
    }
    out
}

/// 1.7.0 — `(MEI, MSISDN, S-TMSI S1AP)`.
pub type NonSubscriberTokens = (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>);

/// 1.6.0 — correction à la lecture : MEI et MSISDN des events publiés avant
/// 2.67.26 ne sont plus servis comme `subscriber_pseudonym` (identifiant et
/// forme texte `subscriber_pseudonym=` de l'AVP 701). Rien de stocké n'est
/// réécrit.
pub fn relabel_equipment_and_number(value: &mut Value, tokens: &NonSubscriberTokens) -> usize {
    // L'IE elle-même (`identity_pseudonym`, id 75 / 76 / 701) prend aussi son
    // nom de domaine : sa valeur n'est plus servie.
    fn rename_ies(value: &mut Value) -> usize {
        match value {
            Value::Array(items) => items.iter_mut().map(rename_ies).sum(),
            Value::Object(map) => {
                let mut renamed = 0;
                if map.get("name").and_then(Value::as_str) == Some("identity_pseudonym") {
                    let name = match map.get("id").and_then(Value::as_u64) {
                        Some(75) => Some(IMEI_PSEUDONYM),
                        Some(76 | 701) => Some(MSISDN_PSEUDONYM),
                        Some(96 | 43) => Some(S_TMSI_PSEUDONYM),
                        _ => None,
                    };
                    if let Some(name) = name {
                        map.insert("name".into(), Value::from(name));
                        renamed += 1;
                    }
                }
                renamed + map.values_mut().map(rename_ies).sum::<usize>()
            }
            _ => 0,
        }
    }
    relabel_subscriber_tokens(value, &tokens.0, IMEI_PSEUDONYM)
        + relabel_subscriber_tokens(value, &tokens.1, MSISDN_PSEUDONYM)
        + relabel_subscriber_tokens(value, &tokens.2, S_TMSI_PSEUDONYM)
        + rename_ies(value)
}

/// 1.5.2 — applique `relabel_masked_imeisv` à tout un call flow, avec les
/// jetons d'IMEISV masqué trouvés dans ses events (l'enfant NAS, qui
/// hérite de l'identifiant sans porter l'IE 34, est couvert par son
/// parent présent dans le même call flow).
pub fn relabel_masked_imeisv_in_flow(flow: &mut CallFlow) -> usize {
    // 1.12.0 — jetons accumulés event par event (unions), arbres relus un
    // par un : aucun moment où tous les arbres sont tenus en `Value`.
    let mut tokens = BTreeSet::new();
    let mut temporary = BTreeSet::new();
    for event in &flow.events {
        let tree = event.decoded_ie_tree.value();
        tokens.extend(masked_imeisv_tokens(std::iter::once(&tree)));
        temporary.extend(s_tmsi_tokens(std::iter::once(&tree)));
    }
    flow.events
        .iter_mut()
        .map(|event| {
            event.decoded_ie_tree.modify(|tree| {
                relabel_masked_imeisv(tree, &tokens)
                    + relabel_subscriber_tokens(tree, &temporary, S_TMSI_PSEUDONYM)
            })
        })
        .sum()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorrelationEdge {
    pub edge_id: String,
    pub source_event_id: String,
    pub target_event_id: String,
    pub source_interface: String,
    pub target_interface: String,
    pub matching_identifiers: Vec<String>,
    pub rule_id: String,
    pub rule_version: String,
    pub evidence_description: String,
    pub packet_references: Vec<PacketRef>,
    pub confidence: String,
    /// Typed evidence keeps an exact tunnel observation distinct from an
    /// exact UE/session identity relationship.
    #[serde(default = "unknown_evidence_type")]
    pub evidence_type: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// 2.7.26: deterministic, sorted list of every `rule_id` that
    /// derived this edge for the same canonical pair. When two rules
    /// (e.g. `pfcp-outer-header-matches-gtpu-tunnel` and
    /// `n4-n3-discovered-teid-endpoint`) compute the same N4↔N3 link
    /// from independent evidence paths, the edge is published once
    /// with both names here instead of twice. Empty on edges built by
    /// legacy code paths that have not yet been routed through
    /// `fold_overlapping_edges`; the `rule_id` field is always set
    /// and always reproduced in this list.
    #[serde(default)]
    pub matched_rules: Vec<String>,
}

fn unknown_evidence_type() -> String {
    "UNKNOWN".into()
}

/// 2.7.26: canonical-key dedup. Collapses every edge sharing
/// `(min(source_event_id, target_event_id), max(…), interfaces in
/// matching order, evidence_type)` into a single edge whose
/// `matched_rules` lists every contributing `rule_id` (sorted,
/// deterministic). The primary `rule_id` is the alphabetically-first
/// contributor so the publication output is byte-identical across
/// runs. Confidence is lifted to the highest of the overlapping
/// rules (`EXACT > STRONG > POSSIBLE > WEAK`). Matching identifiers
/// are union-ed and sorted.
///
/// The dedup never relies on timestamps: the canonical key is built
/// from `(event_id, interface, evidence_type)` only, matching the
/// `canonical_sort_key = (capture_id, packet_number, event_id)`
/// invariant used by `session_engine::deterministic_sort`.
pub fn fold_overlapping_edges(mut edges: Vec<CorrelationEdge>) -> Vec<CorrelationEdge> {
    for edge in &mut edges {
        if !edge.matched_rules.iter().any(|rule| rule == &edge.rule_id) {
            edge.matched_rules.push(edge.rule_id.clone());
        }
        edge.matched_rules.sort();
        edge.matched_rules.dedup();
    }
    edges.sort_by(|left, right| canonical_edge_key(left).cmp(&canonical_edge_key(right)));
    let mut folded: Vec<CorrelationEdge> = Vec::with_capacity(edges.len());
    for edge in edges {
        if let Some(last) = folded.last_mut() {
            if canonical_edge_key(last) == canonical_edge_key(&edge) {
                for rule in &edge.matched_rules {
                    if !last.matched_rules.iter().any(|existing| existing == rule) {
                        last.matched_rules.push(rule.clone());
                    }
                }
                last.matched_rules.sort();
                last.matched_rules.dedup();
                for id in &edge.matching_identifiers {
                    if !last.matching_identifiers.iter().any(|existing| existing == id) {
                        last.matching_identifiers.push(id.clone());
                    }
                }
                last.matching_identifiers.sort();
                last.matching_identifiers.dedup();
                for limitation in &edge.limitations {
                    if !last
                        .limitations
                        .iter()
                        .any(|existing| existing == limitation)
                    {
                        last.limitations.push(limitation.clone());
                    }
                }
                if confidence_rank(&edge.confidence) > confidence_rank(&last.confidence) {
                    last.confidence = edge.confidence.clone();
                    last.evidence_type = edge.evidence_type.clone();
                    last.evidence_description = edge.evidence_description.clone();
                    last.scope = edge.scope.clone();
                    last.rule_id = edge.rule_id.clone();
                    last.rule_version = edge.rule_version.clone();
                }
                let primary = last
                    .matched_rules
                    .first()
                    .cloned()
                    .unwrap_or_else(|| last.rule_id.clone());
                last.rule_id = primary;
                last.edge_id = format!(
                    "edge-{}-{}-{}",
                    last.rule_id, last.source_event_id, last.target_event_id
                );
                continue;
            }
        }
        let mut edge = edge;
        let primary = edge
            .matched_rules
            .first()
            .cloned()
            .unwrap_or_else(|| edge.rule_id.clone());
        edge.rule_id = primary;
        edge.edge_id = format!(
            "edge-{}-{}-{}",
            edge.rule_id, edge.source_event_id, edge.target_event_id
        );
        folded.push(edge);
    }
    folded.sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    folded
}

/// 2.7.26: "link type" in the canonical key is the plane pair
/// (`N4↔N3`, `N2↔N4`, …), not the `evidence_type` detail class
/// (`EXACT_TUNNEL_MATCH` vs `EXACT_CONTEXT_MATCH`). Two rules that
/// describe the same event pair from different evidence paths must
/// fold into one edge with `matched_rules` listing both — the
/// evidence_type / description of the primary rule wins
/// deterministically, and `fold_overlapping_edges` keeps the union
/// of `matching_identifiers`.
fn canonical_edge_key(edge: &CorrelationEdge) -> (String, String, String, String) {
    if edge.source_event_id <= edge.target_event_id {
        (
            edge.source_event_id.clone(),
            edge.target_event_id.clone(),
            edge.source_interface.clone(),
            edge.target_interface.clone(),
        )
    } else {
        (
            edge.target_event_id.clone(),
            edge.source_event_id.clone(),
            edge.target_interface.clone(),
            edge.source_interface.clone(),
        )
    }
}

fn confidence_rank(value: &str) -> u8 {
    match value {
        "EXACT" => 3,
        "STRONG" => 2,
        "POSSIBLE" => 1,
        _ => 0,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Procedure {
    pub id: String,
    pub name: String,
    pub event_ids: Vec<String>,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventAccounting {
    pub source_events: usize,
    pub session_events: usize,
    pub background_events: usize,
    pub unmatched_events: usize,
    pub duplicate_events: usize,
    pub extra_events: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallFlow {
    pub callflow_id: String,
    pub session_id: String,
    pub technology: String,
    pub start_timestamp: String,
    pub end_timestamp: String,
    pub participants: Vec<Participant>,
    pub interfaces: Vec<String>,
    pub procedures: Vec<Procedure>,
    pub events: Vec<CallFlowEvent>,
    pub correlation_edges: Vec<CorrelationEdge>,
    pub correlation_status: BTreeMap<String, String>,
    pub decoder_versions: BTreeMap<String, String>,
    pub schema_version: String,
    pub capture_references: Vec<String>,
    pub accounting: EventAccounting,
    pub unresolved_fields: usize,
}

/// callflow-schema 1.5.6 (lot 28-4b, ordre #10 7282157641 §2a) — même règle
/// que `build_callflow` (28-4) pour un call flow DÉJÀ construit : début et fin
/// = minimum et maximum numériques de `timestamp_ns` sur les événements
/// `Association::Session`, le premier dans l'ordre des événements départageant
/// les égalités. Une heure affichée vide est reconstruite depuis `timestamp_ns`
/// (règle 1.5.4). `None` si aucun événement `Session` n'a de `timestamp_ns`
/// lisible. Les événements ne sont pas modifiés.
pub fn session_time_bounds(events: &[CallFlowEvent]) -> Option<(String, String)> {
    let mut start: Option<(i128, usize)> = None;
    let mut end: Option<(i128, usize)> = None;
    for (index, event) in events.iter().enumerate() {
        if event.association != Association::Session {
            continue;
        }
        let Ok(timestamp_ns) = event.timestamp_ns.trim().parse::<i128>() else {
            continue;
        };
        if start.map_or(true, |(earliest, _)| timestamp_ns < earliest) {
            start = Some((timestamp_ns, index));
        }
        if end.map_or(true, |(latest, _)| timestamp_ns > latest) {
            end = Some((timestamp_ns, index));
        }
    }
    let display = |(timestamp_ns, index): (i128, usize)| {
        let event = &events[index];
        if event.timestamp.is_empty() {
            format!(
                "{}.{:09}Z",
                timestamp_ns.div_euclid(1_000_000_000),
                timestamp_ns.rem_euclid(1_000_000_000)
            )
        } else {
            event.timestamp.clone()
        }
    };
    Some((display(start?), display(end?)))
}

pub fn build_callflow(reconstruction: &Reconstruction, edges: Vec<CorrelationEdge>) -> CallFlow {
    build_callflow_from(
        reconstruction.events.iter(),
        reconstruction.events.len(),
        &reconstruction.association,
        &reconstruction.session_id,
        reconstruction.duplicate_event_ids.len(),
        edges,
    )
}

/// callflow-schema 1.8.0 (Analyzer 2.67.48, cœur OIRAN-POLARIS #14
/// 7658739155) — même call flow que `build_callflow`, à l'octet, en
/// CONSOMMANT la reconstruction : chaque event est relâché dès que son
/// `CallFlowEvent` est construit, au lieu de garder les deux copies de toute
/// la session jusqu'à la fin (mesure : environ 30 Ko par event d'une session
/// géante en phase 10).
pub fn build_callflow_owned(mut reconstruction: Reconstruction, edges: Vec<CorrelationEdge>) -> CallFlow {
    let events = std::mem::take(&mut reconstruction.events);
    let count = events.len();
    build_callflow_from(
        events.into_iter(),
        count,
        &reconstruction.association,
        &reconstruction.session_id,
        reconstruction.duplicate_event_ids.len(),
        edges,
    )
}

fn build_callflow_from<E: std::borrow::Borrow<EventRecord>>(
    source: impl Iterator<Item = E>,
    source_events: usize,
    association_of: &BTreeMap<String, Association>,
    session_id: &str,
    duplicate_events: usize,
    edges: Vec<CorrelationEdge>,
) -> CallFlow {
    let mut aggregates = Aggregates::default();
    let mut unresolved_fields = 0usize;
    let mut events = Vec::new();
    for event in source {
        let event: &EventRecord = event.borrow();
        let association = association_for(association_of, event);
        aggregates.observe(event, association);
        unresolved_fields += unresolved_in(event);
        events.push(callflow_event(event, association));
    }
    let head = aggregates.finish(association_of, session_id, source_events, duplicate_events, edges);
    CallFlow {
        callflow_id: head.callflow_id,
        session_id: head.session_id,
        technology: head.technology,
        start_timestamp: head.start_timestamp,
        end_timestamp: head.end_timestamp,
        participants: head.participants,
        interfaces: head.interfaces,
        procedures: head.procedures,
        events,
        correlation_edges: head.correlation_edges,
        correlation_status: head.correlation_status,
        decoder_versions: head.decoder_versions,
        schema_version: head.schema_version,
        capture_references: head.capture_references,
        accounting: head.accounting,
        unresolved_fields,
    }
}

fn association_for(association_of: &BTreeMap<String, Association>, event: &EventRecord) -> Association {
    association_of
        .get(&event.event_id)
        .copied()
        .unwrap_or(Association::Unmatched)
}

/// IE d'un event dont le statut n'est pas `DECODED`.
fn unresolved_in(event: &EventRecord) -> usize {
    event
        .information_elements
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|ie| ie.get("status").and_then(Value::as_str) != Some("DECODED"))
                .count()
        })
        .unwrap_or(0)
}

fn callflow_timestamp(event: &EventRecord) -> String {
    if event.timestamp.is_empty() {
        let seconds = event.timestamp_ns.div_euclid(1_000_000_000);
        let nanos = event.timestamp_ns.rem_euclid(1_000_000_000);
        format!("{seconds}.{nanos:09}Z")
    } else {
        event.timestamp.clone()
    }
}

fn callflow_event(event: &EventRecord, association: Association) -> CallFlowEvent {
    CallFlowEvent {
        event_id: event.event_id.clone(),
        // 2.21.95 — propagation du champ depuis EventRecord.
        stable_event_key: event.stable_event_key.clone(),
        timestamp: callflow_timestamp(event),
        timestamp_ns: event.timestamp_ns.to_string(),
        interface: event.interface.clone(),
        protocol: event.protocol.clone(),
        message_name: event.message_name.clone(),
        source_participant: event.source_participant.clone(),
        destination_participant: event.destination_participant.clone(),
        direction: event.direction.clone(),
        decoded_ie_tree: decoded_tree_with_identifiers(event).into(),
        decoding_status: event.decoding_status.clone(),
        semantic_status: semantic_status(
            &event.message_name,
            &event.decoding_status,
            &event.information_elements,
        ),
        association,
        procedure_group: procedure_group(&event.protocol, &event.message_name),
        packet_references: event.packet_references.clone(),
        capture_id: event.capture_id.clone(),
        decoder_name: event.decoder_name.clone(),
        decoder_version: event.decoder_version.clone(),
        raw_payload_reference: event.raw_payload_reference.clone(),
        errors: event.errors.clone(),
        probe_id: event.probe_id.clone(),
        probe_type: event.probe_type.clone(),
        physical_link: event.physical_link.clone(),
        timestamp_source: event.timestamp_source.clone(),
    }
}

/// Agrégats d'un call flow, observés event par event dans l'ordre du call
/// flow ; ne lisent ni `information_elements` ni `source_json` (champs que
/// la passe légère de 2.67.49 ne garde pas).
#[derive(Default)]
struct Aggregates {
    participants: BTreeMap<String, BTreeSet<String>>,
    interfaces: BTreeSet<String>,
    captures: BTreeSet<String>,
    decoder_versions: BTreeMap<String, String>,
    procedures: BTreeMap<String, Vec<String>>,
    session_start: Option<(i128, String)>,
    session_end: Option<(i128, String)>,
}

/// Tout le call flow sauf `events` et `unresolved_fields`.
struct CallFlowHead {
    callflow_id: String,
    session_id: String,
    technology: String,
    start_timestamp: String,
    end_timestamp: String,
    participants: Vec<Participant>,
    interfaces: Vec<String>,
    procedures: Vec<Procedure>,
    correlation_edges: Vec<CorrelationEdge>,
    correlation_status: BTreeMap<String, String>,
    decoder_versions: BTreeMap<String, String>,
    schema_version: String,
    capture_references: Vec<String>,
    accounting: EventAccounting,
}

impl Aggregates {
    fn observe(&mut self, event: &EventRecord, association: Association) {
        self.participants
            .entry(event.source_participant.clone())
            .or_default()
            .insert(event.source_address.clone());
        self.participants
            .entry(event.destination_participant.clone())
            .or_default()
            .insert(event.destination_address.clone());
        self.interfaces.insert(event.interface.clone());
        self.captures.insert(event.capture_id.clone());
        self.decoder_versions
            .insert(event.decoder_name.clone(), event.decoder_version.clone());
        self.procedures
            .entry(procedure_group(&event.protocol, &event.message_name))
            .or_default()
            .push(event.event_id.clone());
        if association == Association::Session {
            // Premier event à égalité : comparaison stricte, comme avant.
            if self
                .session_start
                .as_ref()
                .map_or(true, |(timestamp_ns, _)| event.timestamp_ns < *timestamp_ns)
            {
                self.session_start = Some((event.timestamp_ns, callflow_timestamp(event)));
            }
            if self
                .session_end
                .as_ref()
                .map_or(true, |(timestamp_ns, _)| event.timestamp_ns > *timestamp_ns)
            {
                self.session_end = Some((event.timestamp_ns, callflow_timestamp(event)));
            }
        }
    }

    fn finish(
        self,
        association_of: &BTreeMap<String, Association>,
        session_id: &str,
        source_events: usize,
        duplicate_events: usize,
        edges: Vec<CorrelationEdge>,
    ) -> CallFlowHead {
        let session_events = association_of
            .values()
            .filter(|x| **x == Association::Session)
            .count();
        let background_events = association_of
            .values()
            .filter(|x| **x == Association::Background)
            .count();
        let unmatched_events = association_of
            .values()
            .filter(|x| **x == Association::Unmatched)
            .count();
        let mut correlation_status = BTreeMap::new();
        correlation_status.insert("N2_N4".into(), confidence_for(&edges, "N2", "N4"));
        correlation_status.insert("N2_SBI".into(), confidence_for(&edges, "N2", "SBI"));
        correlation_status.insert("SBI_N4".into(), confidence_for(&edges, "SBI", "N4"));
        correlation_status.insert("N4_N3".into(), confidence_for(&edges, "N4", "N3"));
        // 2.17.0 (ANR1 #10 E2E 5G) — jonctions IMS exposées dans le même
        // BTreeMap. Alimentées par `correlation-engine::ims_edges_from_events`
        // (deux règles : `sip-pfcp-ue-ipv4-pseudonym-match` pour N4↔IMS,
        // `rtp-sip-call-id-match` pour le lien intra-IMS). Si aucune
        // capture IMS n'est présente dans la session, `confidence_for`
        // renvoie "UNKNOWN" — la chaîne E2E composite ci-dessous
        // n'exige IMS que s'il est effectivement observé.
        correlation_status.insert("N4_IMS".into(), confidence_for(&edges, "N4", "IMS"));
        correlation_status.insert("IMS_RTP".into(), confidence_for(&edges, "IMS", "IMS"));
        let proven = |key: &str| {
            matches!(
                correlation_status.get(key).map(String::as_str),
                Some("EXACT" | "STRONG")
            )
        };
        let observed = |key: &str| {
            !matches!(
                correlation_status.get(key).map(String::as_str),
                None | Some("UNKNOWN")
            )
        };
        // E2E data-plane : la chaîne N2 → SBI → N4 → N3 reste la ligne
        // de base (STRONG dès qu'elle est prouvée).
        let data_plane_proven =
            proven("N2_SBI") && proven("SBI_N4") && proven("N4_N3");
        // Branche IMS composite : le voice plane étend la chaîne E2E
        // quand il est observé. UNKNOWN s'il est absent ; STRONG si
        // (data-plane prouvé) ET (N4↔IMS prouvé). Un IMS observé mais
        // non prouvé (data-plane manquant, SIP↔PFCP absent) n'est pas
        // suffisant pour revendiquer E2E STRONG mais déclare OUVERT au
        // sens « capture existante, lien à prouver ».
        let e2e = if data_plane_proven && proven("N4_IMS") {
            "STRONG"
        } else if data_plane_proven {
            "STRONG"
        } else if observed("N4_IMS") || observed("N2_SBI") || observed("SBI_N4") {
            "OPEN"
        } else {
            "UNKNOWN"
        };
        correlation_status.insert("E2E".into(), e2e.into());
        let participant_list = self
            .participants
            .into_iter()
            .map(|(role, addresses)| Participant {
                id: role.to_ascii_lowercase().replace(' ', "-"),
                role,
                addresses: addresses.into_iter().collect(),
            })
            .collect();
        let procedure_list = self
            .procedures
            .into_iter()
            .map(|(name, event_ids)| Procedure {
                id: name.to_ascii_lowercase().replace(' ', "-"),
                name,
                event_ids,
                status: "OBSERVED".into(),
            })
            .collect();
        CallFlowHead {
            callflow_id: format!("cf-{session_id}"),
            session_id: session_id.to_owned(),
            technology: "5G SA".into(),
            start_timestamp: self.session_start.map(|(_, timestamp)| timestamp).unwrap_or_default(),
            end_timestamp: self.session_end.map(|(_, timestamp)| timestamp).unwrap_or_default(),
            participants: participant_list,
            interfaces: self.interfaces.into_iter().collect(),
            procedures: procedure_list,
            correlation_edges: edges,
            correlation_status,
            decoder_versions: self.decoder_versions,
            schema_version: VERSION.into(),
            capture_references: self.captures.into_iter().collect(),
            accounting: EventAccounting {
                source_events,
                session_events,
                background_events,
                unmatched_events,
                duplicate_events,
                extra_events: 0,
            },
        }
    }
}

/// callflow-schema 1.9.0 (Analyzer 2.67.49, cœur OIRAN-POLARIS #14
/// 7659934403) — call flow écrit en deux passes, sans `CallFlow` entier en
/// mémoire. Le plan est construit sur la reconstruction LÉGÈRE de la session
/// (events sans `information_elements` hors PFCP ni `source_json`, dans
/// l'ordre canonique) ; chaque écriture relit ensuite les events complets un
/// par un, dans le même ordre, par `fetch(k)`. Mêmes octets que
/// `serde_json::to_writer[_pretty](&build_callflow(..))`.
pub struct StreamedCallFlow<F> {
    head: CallFlowHead,
    association: BTreeMap<String, Association>,
    events: usize,
    fetch: std::cell::RefCell<F>,
    unresolved_fields: std::cell::Cell<usize>,
}

impl<F: FnMut(usize) -> Result<EventRecord, String>> StreamedCallFlow<F> {
    /// `light` : reconstruction de la session sur les events légers (ordre et
    /// association du call flow) ; `fetch(k)` rend le k-ième event COMPLET
    /// dans l'ordre de `light.events`.
    pub fn new(light: Reconstruction, edges: Vec<CorrelationEdge>, fetch: F) -> Self {
        let mut aggregates = Aggregates::default();
        for event in &light.events {
            aggregates.observe(event, association_for(&light.association, event));
        }
        let events = light.events.len();
        let head = aggregates.finish(
            &light.association,
            &light.session_id,
            events,
            light.duplicate_event_ids.len(),
            edges,
        );
        StreamedCallFlow {
            head,
            association: light.association,
            events,
            fetch: std::cell::RefCell::new(fetch),
            unresolved_fields: std::cell::Cell::new(0),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.head.session_id
    }
}

struct StreamedEvents<'a, F>(&'a StreamedCallFlow<F>);

impl<F: FnMut(usize) -> Result<EventRecord, String>> Serialize for StreamedEvents<'_, F> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeSeq};
        let flow = self.0;
        flow.unresolved_fields.set(0);
        let mut fetch = flow.fetch.borrow_mut();
        let mut seq = serializer.serialize_seq(Some(flow.events))?;
        for index in 0..flow.events {
            let event = (fetch)(index).map_err(S::Error::custom)?;
            flow.unresolved_fields
                .set(flow.unresolved_fields.get() + unresolved_in(&event));
            seq.serialize_element(&callflow_event(&event, association_for(&flow.association, &event)))?;
        }
        seq.end()
    }
}

impl<F: FnMut(usize) -> Result<EventRecord, String>> Serialize for StreamedCallFlow<F> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // Mêmes champs, même ordre que `#[derive(Serialize)] CallFlow`.
        let head = &self.head;
        let mut state = serializer.serialize_struct("CallFlow", 16)?;
        state.serialize_field("callflow_id", &head.callflow_id)?;
        state.serialize_field("session_id", &head.session_id)?;
        state.serialize_field("technology", &head.technology)?;
        state.serialize_field("start_timestamp", &head.start_timestamp)?;
        state.serialize_field("end_timestamp", &head.end_timestamp)?;
        state.serialize_field("participants", &head.participants)?;
        state.serialize_field("interfaces", &head.interfaces)?;
        state.serialize_field("procedures", &head.procedures)?;
        state.serialize_field("events", &StreamedEvents(self))?;
        state.serialize_field("correlation_edges", &head.correlation_edges)?;
        state.serialize_field("correlation_status", &head.correlation_status)?;
        state.serialize_field("decoder_versions", &head.decoder_versions)?;
        state.serialize_field("schema_version", &head.schema_version)?;
        state.serialize_field("capture_references", &head.capture_references)?;
        state.serialize_field("accounting", &head.accounting)?;
        state.serialize_field("unresolved_fields", &self.unresolved_fields.get())?;
        state.end()
    }
}

/// callflow-schema 1.10.0 (Analyzer 2.67.51, cœur OIRAN-POLARIS #14
/// 7661020732) — lit un call flow persisté en flux : chaque event est
/// désérialisé en `CallFlowEvent` et passé à `on_event`, puis relâché ; rend
/// l'en-tête (le `CallFlow` sans ses events). Accepte et refuse exactement ce
/// que `#[derive(Deserialize)] CallFlow` accepte et refuse : champ manquant ou
/// en double refusé, champ inconnu ignoré, forme tableau acceptée ; données
/// après le document refusées. Une erreur peut survenir après des appels à
/// `on_event` : l'appelant jette alors ce qu'il a observé.
pub fn stream_callflow<R: std::io::Read>(
    reader: R,
    mut on_event: impl FnMut(CallFlowEvent),
) -> Result<CallFlow, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let head = serde::de::DeserializeSeed::deserialize(
        CallFlowStreamSeed { on_event: &mut on_event },
        &mut deserializer,
    )?;
    deserializer.end()?;
    Ok(head)
}

const CALLFLOW_FIELDS: &[&str] = &["callflow_id", "session_id", "technology", "start_timestamp", "end_timestamp", "participants", "interfaces", "procedures", "events", "correlation_edges", "correlation_status", "decoder_versions", "schema_version", "capture_references", "accounting", "unresolved_fields"];

struct CallFlowStreamSeed<'a> {
    on_event: &'a mut dyn FnMut(CallFlowEvent),
}

struct EventsSeed<'a>(&'a mut dyn FnMut(CallFlowEvent));

impl<'de> serde::de::DeserializeSeed<'de> for EventsSeed<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> serde::de::Visitor<'de> for EventsSeed<'_> {
    type Value = ();
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(event) = seq.next_element::<CallFlowEvent>()? {
            (self.0)(event);
        }
        Ok(())
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for CallFlowStreamSeed<'_> {
    type Value = CallFlow;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<CallFlow, D::Error> {
        deserializer.deserialize_struct("CallFlow", CALLFLOW_FIELDS, self)
    }
}

impl<'de> serde::de::Visitor<'de> for CallFlowStreamSeed<'_> {
    type Value = CallFlow;
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("struct CallFlow")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<CallFlow, A::Error> {
        use serde::de::Error;
        let mut callflow_id: Option<String> = None;
        let mut session_id: Option<String> = None;
        let mut technology: Option<String> = None;
        let mut start_timestamp: Option<String> = None;
        let mut end_timestamp: Option<String> = None;
        let mut participants: Option<Vec<Participant>> = None;
        let mut interfaces: Option<Vec<String>> = None;
        let mut procedures: Option<Vec<Procedure>> = None;
        let mut correlation_edges: Option<Vec<CorrelationEdge>> = None;
        let mut correlation_status: Option<BTreeMap<String, String>> = None;
        let mut decoder_versions: Option<BTreeMap<String, String>> = None;
        let mut schema_version: Option<String> = None;
        let mut capture_references: Option<Vec<String>> = None;
        let mut accounting: Option<EventAccounting> = None;
        let mut unresolved_fields: Option<usize> = None;
        let mut events_seen = false;
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            match key.as_ref() {
                    "callflow_id" => {
                        if callflow_id.is_some() {
                            return Err(A::Error::duplicate_field("callflow_id"));
                        }
                        callflow_id = Some(map.next_value()?);
                    }
                    "session_id" => {
                        if session_id.is_some() {
                            return Err(A::Error::duplicate_field("session_id"));
                        }
                        session_id = Some(map.next_value()?);
                    }
                    "technology" => {
                        if technology.is_some() {
                            return Err(A::Error::duplicate_field("technology"));
                        }
                        technology = Some(map.next_value()?);
                    }
                    "start_timestamp" => {
                        if start_timestamp.is_some() {
                            return Err(A::Error::duplicate_field("start_timestamp"));
                        }
                        start_timestamp = Some(map.next_value()?);
                    }
                    "end_timestamp" => {
                        if end_timestamp.is_some() {
                            return Err(A::Error::duplicate_field("end_timestamp"));
                        }
                        end_timestamp = Some(map.next_value()?);
                    }
                    "participants" => {
                        if participants.is_some() {
                            return Err(A::Error::duplicate_field("participants"));
                        }
                        participants = Some(map.next_value()?);
                    }
                    "interfaces" => {
                        if interfaces.is_some() {
                            return Err(A::Error::duplicate_field("interfaces"));
                        }
                        interfaces = Some(map.next_value()?);
                    }
                    "procedures" => {
                        if procedures.is_some() {
                            return Err(A::Error::duplicate_field("procedures"));
                        }
                        procedures = Some(map.next_value()?);
                    }
                    "events" => {
                        if events_seen {
                            return Err(A::Error::duplicate_field("events"));
                        }
                        events_seen = true;
                        map.next_value_seed(EventsSeed(&mut *self.on_event))?;
                    }
                    "correlation_edges" => {
                        if correlation_edges.is_some() {
                            return Err(A::Error::duplicate_field("correlation_edges"));
                        }
                        correlation_edges = Some(map.next_value()?);
                    }
                    "correlation_status" => {
                        if correlation_status.is_some() {
                            return Err(A::Error::duplicate_field("correlation_status"));
                        }
                        correlation_status = Some(map.next_value()?);
                    }
                    "decoder_versions" => {
                        if decoder_versions.is_some() {
                            return Err(A::Error::duplicate_field("decoder_versions"));
                        }
                        decoder_versions = Some(map.next_value()?);
                    }
                    "schema_version" => {
                        if schema_version.is_some() {
                            return Err(A::Error::duplicate_field("schema_version"));
                        }
                        schema_version = Some(map.next_value()?);
                    }
                    "capture_references" => {
                        if capture_references.is_some() {
                            return Err(A::Error::duplicate_field("capture_references"));
                        }
                        capture_references = Some(map.next_value()?);
                    }
                    "accounting" => {
                        if accounting.is_some() {
                            return Err(A::Error::duplicate_field("accounting"));
                        }
                        accounting = Some(map.next_value()?);
                    }
                    "unresolved_fields" => {
                        if unresolved_fields.is_some() {
                            return Err(A::Error::duplicate_field("unresolved_fields"));
                        }
                        unresolved_fields = Some(map.next_value()?);
                    }
                    _ => {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
        }
        if !events_seen {
            return Err(A::Error::missing_field("events"));
        }
        Ok(CallFlow {
            callflow_id: callflow_id.ok_or_else(|| A::Error::missing_field("callflow_id"))?,
            session_id: session_id.ok_or_else(|| A::Error::missing_field("session_id"))?,
            technology: technology.ok_or_else(|| A::Error::missing_field("technology"))?,
            start_timestamp: start_timestamp.ok_or_else(|| A::Error::missing_field("start_timestamp"))?,
            end_timestamp: end_timestamp.ok_or_else(|| A::Error::missing_field("end_timestamp"))?,
            participants: participants.ok_or_else(|| A::Error::missing_field("participants"))?,
            interfaces: interfaces.ok_or_else(|| A::Error::missing_field("interfaces"))?,
            procedures: procedures.ok_or_else(|| A::Error::missing_field("procedures"))?,
            events: Vec::new(),
            correlation_edges: correlation_edges.ok_or_else(|| A::Error::missing_field("correlation_edges"))?,
            correlation_status: correlation_status.ok_or_else(|| A::Error::missing_field("correlation_status"))?,
            decoder_versions: decoder_versions.ok_or_else(|| A::Error::missing_field("decoder_versions"))?,
            schema_version: schema_version.ok_or_else(|| A::Error::missing_field("schema_version"))?,
            capture_references: capture_references.ok_or_else(|| A::Error::missing_field("capture_references"))?,
            accounting: accounting.ok_or_else(|| A::Error::missing_field("accounting"))?,
            unresolved_fields: unresolved_fields.ok_or_else(|| A::Error::missing_field("unresolved_fields"))?,
        })
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<CallFlow, A::Error> {
        use serde::de::Error;
        let callflow_id: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(0, &self))?;
        let session_id: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(1, &self))?;
        let technology: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(2, &self))?;
        let start_timestamp: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(3, &self))?;
        let end_timestamp: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(4, &self))?;
        let participants: Vec<Participant> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(5, &self))?;
        let interfaces: Vec<String> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(6, &self))?;
        let procedures: Vec<Procedure> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(7, &self))?;
        seq.next_element_seed(EventsSeed(&mut *self.on_event))?.ok_or_else(|| A::Error::invalid_length(8, &self))?;
        let correlation_edges: Vec<CorrelationEdge> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(9, &self))?;
        let correlation_status: BTreeMap<String, String> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(10, &self))?;
        let decoder_versions: BTreeMap<String, String> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(11, &self))?;
        let schema_version: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(12, &self))?;
        let capture_references: Vec<String> = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(13, &self))?;
        let accounting: EventAccounting = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(14, &self))?;
        let unresolved_fields: usize = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(15, &self))?;
        Ok(CallFlow {
            callflow_id,
            session_id,
            technology,
            start_timestamp,
            end_timestamp,
            participants,
            interfaces,
            procedures,
            events: Vec::new(),
            correlation_edges,
            correlation_status,
            decoder_versions,
            schema_version,
            capture_references,
            accounting,
            unresolved_fields,
        })
    }
}

/// callflow-schema 1.9.0 (Analyzer 2.67.49, cœur 7659934403) — valide un
/// call flow persisté comme `serde_json::from_slice::<CallFlow>` (mêmes
/// champs, mêmes types, chaque event désérialisé en `CallFlowEvent`), mais en
/// lecture en flux : chaque event est relâché dès qu'il est validé, le
/// document n'est jamais tenu entier en mémoire. Rend le nombre d'events.
pub fn validate_callflow_reader<R: std::io::Read>(reader: R) -> Result<usize, serde_json::Error> {
    // 1.10.0 (Analyzer 2.67.51) — même lecture que `stream_callflow`.
    let mut count = 0usize;
    stream_callflow(reader, |_| count += 1)?;
    Ok(count)
}

/// callflow-schema 1.11.0 (Analyzer 2.67.52a, cœur OIRAN-POLARIS #14
/// 7664280396) — en-tête d'un call flow dont tous les events sont
/// `Association::Session` (bloc d'un call flow de bout en bout), construit en
/// observant les events un par un, dans l'ordre du call flow. `finish` rend
/// exactement `build_callflow(&reconstruction, vec![])` SANS ses events, pour
/// une reconstruction de ces events où chaque identifiant est `Session` et
/// sans doublon déclaré ; `session_event` rend chacun de ses events.
#[derive(Default)]
pub struct SessionCallFlowHead {
    aggregates: Aggregates,
    ids: BTreeSet<String>,
    unresolved_fields: usize,
    events: usize,
}

impl SessionCallFlowHead {
    pub fn observe(&mut self, event: &EventRecord) {
        self.aggregates.observe(event, Association::Session);
        self.unresolved_fields += unresolved_in(event);
        self.events += 1;
        self.ids.insert(event.event_id.clone());
    }

    pub fn finish(self, session_id: &str) -> CallFlow {
        let association: BTreeMap<String, Association> =
            self.ids.into_iter().map(|id| (id, Association::Session)).collect();
        let head = self
            .aggregates
            .finish(&association, session_id, self.events, 0, Vec::new());
        CallFlow {
            callflow_id: head.callflow_id,
            session_id: head.session_id,
            technology: head.technology,
            start_timestamp: head.start_timestamp,
            end_timestamp: head.end_timestamp,
            participants: head.participants,
            interfaces: head.interfaces,
            procedures: head.procedures,
            events: Vec::new(),
            correlation_edges: head.correlation_edges,
            correlation_status: head.correlation_status,
            decoder_versions: head.decoder_versions,
            schema_version: head.schema_version,
            capture_references: head.capture_references,
            accounting: head.accounting,
            unresolved_fields: self.unresolved_fields,
        }
    }

    /// L'event du call flow pour `event` (association `Session`).
    pub fn session_event(event: &EventRecord) -> CallFlowEvent {
        callflow_event(event, Association::Session)
    }
}

/// 2.67.49 — event allégé pour la passe de plan : `source_json` et, hors
/// PFCP, `information_elements` retirés (seuls les tunnels PFCP lisent les IE
/// dans `reconstruct`).
pub fn light_event(mut event: EventRecord) -> EventRecord {
    event.source_json = Value::Null;
    if !event.protocol.eq_ignore_ascii_case("PFCP") {
        event.information_elements = Value::Null;
    }
    event
}

pub fn build_lte_callflow(
    session: &LteSession,
    source_events: &[EventRecord],
    edges: Vec<CorrelationEdge>,
) -> CallFlow {
    let selected = session.event_ids.iter().collect::<BTreeSet<_>>();
    let mut records = source_events
        .iter()
        .filter(|event| selected.contains(&event.event_id))
        .collect::<Vec<_>>();
    // 2.7.13 PRESENTATION ORDER (ladder display only). The canonical
    // processing order is `(capture_id, seq, event_id)` (see
    // `session_engine::canonical_sort_key`); the ladder reorders those
    // already-decided events by `timestamp_ns` purely as a human view.
    // No session / correlation / dedup decision depends on this order:
    // the records have already been selected into `session.event_ids`
    // upstream.
    // 1.5.1 (POLARIS 2.21.133) — dans un même paquet : parent avant
    // enfant, puis ordinal d'émission, puis `event_id`
    // (`session_engine::in_packet_order`). L'`event_id` seul mettait un
    // NAS avant le NGAP / S1AP qui le porte une fois sur deux.
    records.sort_by_key(|event| {
        (
            event.timestamp_ns,
            event.packet_number(),
            session_engine::in_packet_order(event),
        )
    });
    let mut participants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut interfaces = BTreeSet::new();
    let mut captures = BTreeSet::new();
    let mut decoder_versions = BTreeMap::new();
    let mut procedures: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unresolved_fields = 0usize;
    let mut events = Vec::new();
    for event in &records {
        participants
            .entry(event.source_participant.clone())
            .or_default()
            .insert(event.source_address.clone());
        participants
            .entry(event.destination_participant.clone())
            .or_default()
            .insert(event.destination_address.clone());
        interfaces.insert(event.interface.clone());
        captures.insert(event.capture_id.clone());
        decoder_versions.insert(event.decoder_name.clone(), event.decoder_version.clone());
        let group = lte_procedure_group(&event.protocol, &event.message_name);
        procedures
            .entry(group.clone())
            .or_default()
            .push(event.event_id.clone());
        if event.decoding_status != "DECODED" {
            unresolved_fields += 1;
        }
        events.push(CallFlowEvent {
            event_id: event.event_id.clone(),
            // 2.21.95 — propagation du champ depuis EventRecord.
            stable_event_key: event.stable_event_key.clone(),
            timestamp: event.timestamp.clone(),
            timestamp_ns: event.timestamp_ns.to_string(),
            interface: event.interface.clone(),
            protocol: event.protocol.clone(),
            message_name: event.message_name.clone(),
            source_participant: event.source_participant.clone(),
            destination_participant: event.destination_participant.clone(),
            direction: event.direction.clone(),
            decoded_ie_tree: decoded_tree_with_identifiers(event).into(),
            decoding_status: event.decoding_status.clone(),
            semantic_status: semantic_status(
                &event.message_name,
                &event.decoding_status,
                &event.information_elements,
            ),
            association: Association::Session,
            procedure_group: group,
            packet_references: event.packet_references.clone(),
            capture_id: event.capture_id.clone(),
            decoder_name: event.decoder_name.clone(),
            decoder_version: event.decoder_version.clone(),
            raw_payload_reference: event.raw_payload_reference.clone(),
            errors: event.errors.clone(),
            probe_id: event.probe_id.clone(),
            probe_type: event.probe_type.clone(),
            physical_link: event.physical_link.clone(),
            timestamp_source: event.timestamp_source.clone(),
        });
    }
    let mut correlation_status = BTreeMap::new();
    correlation_status.insert(
        "S1_MME_S11".into(),
        confidence_for(&edges, "S1-MME", "S11"),
    );
    correlation_status.insert(
        "S11_S1_U".into(),
        confidence_for(&edges, "S11", "S1-U"),
    );
    correlation_status.insert(
        "S5_C_S5_U".into(),
        confidence_for(&edges, "S5-C", "S5-U"),
    );
    correlation_status.insert(
        "SXAB_S5_U".into(),
        confidence_for(&edges, "Sxab", "S5-U"),
    );
    correlation_status.insert(
        "S1_MME_S6A".into(),
        confidence_for(&edges, "S1-MME", "S6a"),
    );
    let e2e = if matches!(
        correlation_status.get("S1_MME_S11").map(String::as_str),
        Some("EXACT" | "STRONG")
    ) && matches!(
        correlation_status.get("S11_S1_U").map(String::as_str),
        Some("EXACT" | "STRONG")
    ) {
        "STRONG"
    } else {
        "UNKNOWN"
    };
    correlation_status.insert("E2E".into(), e2e.into());
    CallFlow {
        callflow_id: format!("cf-{}", session.session_id),
        session_id: session.session_id.clone(),
        technology: "LTE".into(),
        start_timestamp: events
            .first()
            .map(|event| event.timestamp.clone())
            .unwrap_or_default(),
        end_timestamp: events
            .last()
            .map(|event| event.timestamp.clone())
            .unwrap_or_default(),
        participants: participants
            .into_iter()
            .map(|(role, addresses)| Participant {
                id: role.to_ascii_lowercase().replace(' ', "-"),
                role,
                addresses: addresses.into_iter().collect(),
            })
            .collect(),
        interfaces: interfaces.into_iter().collect(),
        procedures: procedures
            .into_iter()
            .map(|(name, event_ids)| Procedure {
                id: name.to_ascii_lowercase().replace(' ', "-"),
                name,
                event_ids,
                status: "OBSERVED".into(),
            })
            .collect(),
        events,
        correlation_edges: edges,
        correlation_status,
        decoder_versions,
        schema_version: VERSION.into(),
        capture_references: captures.into_iter().collect(),
        accounting: EventAccounting {
            source_events: source_events.len(),
            session_events: records.len(),
            background_events: 0,
            unmatched_events: source_events.len().saturating_sub(records.len()),
            duplicate_events: 0,
            extra_events: 0,
        },
        unresolved_fields,
    }
}

fn lte_procedure_group(protocol: &str, name: &str) -> String {
    if protocol == "GTP-U" {
        "LTE User Plane".into()
    } else if protocol == "PFCP" {
        "Sxab Bearer Control".into()
    } else if protocol == "Diameter" {
        "S6a Subscriber Control".into()
    } else if protocol == "GTPv2-C" {
        "S11 Bearer Control".into()
    } else if name.contains("Attach") {
        "EPS Attach".into()
    } else if name.contains("Detach") || name.contains("Release") {
        "EPS Release".into()
    } else if name.contains("E-RAB") || name.contains("ContextSetup") {
        "E-RAB and Context".into()
    } else {
        "S1 Signalling".into()
    }
}

// 2.9.2 (#9 comment 6712678520): the pair confidence is interface-order
// agnostic. The fold's `canonical_edge_key` already compares pairs
// bidirectionally, but this helper used to require
// `edge.source_interface == a && edge.target_interface == b` strictly.
// `sbi-n2-tunnel-match` emits edges as (SBI, N2) while
// `ngap-sbi-context-association` emits them as (N2, SBI); the strict
// comparison hid the former from the "N2_SBI" status key so ANR2 saw
// `N2_SBI: UNKNOWN` even with an EXACT SBI↔N2 tunnel-match edge present.
fn confidence_for(edges: &[CorrelationEdge], a: &str, b: &str) -> String {
    let mut value = "UNKNOWN";
    for edge in edges {
        let matches_forward =
            edge.source_interface == a && edge.target_interface == b;
        let matches_reverse =
            edge.source_interface == b && edge.target_interface == a;
        if matches_forward || matches_reverse {
            value = match (value, edge.confidence.as_str()) {
                (_, "EXACT") => "EXACT",
                ("UNKNOWN", "STRONG") => "STRONG",
                ("UNKNOWN", "POSSIBLE") => "POSSIBLE",
                ("UNKNOWN", "OPEN") => "OPEN",
                (x, _) => x,
            };
        }
    }
    value.into()
}

fn procedure_group(protocol: &str, name: &str) -> String {
    if protocol == "SBI-HTTP2" {
        if name.contains("SMContext") {
            "SM Context".into()
        } else if name.contains("N1N2") {
            "N1/N2 Transfer".into()
        } else {
            "SBI Services".into()
        }
    } else if protocol == "GTP-U" {
        "User Plane".into()
    } else if name.contains("Heartbeat") || name.contains("Deletion") || name.contains("Release") {
        "Background / Lifecycle".into()
    } else if name.contains("PFCP Session") {
        "PFCP Session".into()
    } else if name.contains("PDUSession") {
        "PDU Session Resource Setup".into()
    } else {
        "UE Registration and Context".into()
    }
}

fn semantic_status(name: &str, decoding: &str, information_elements: &Value) -> String {
    if decoding != "DECODED" {
        "PARTIAL".into()
    } else if name.contains("Reject") || name.contains("Failure") {
        "FAILURE".into()
    } else if information_elements
        .as_array()
        .into_iter()
        .flatten()
        .filter(|ie| {
            ie.get("name")
                .and_then(Value::as_str)
                .map(|n| n.ends_with("Cause") || n == "Cause")
                .unwrap_or(false)
        })
        .filter_map(|ie| ie.get("value").and_then(Value::as_str))
        .any(|value| value.starts_with("cause=") && value != "cause=1")
    {
        "FAILURE".into()
    } else if name.contains("Response") || name.contains("Complete") {
        "SUCCESS".into()
    } else {
        "NORMAL".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1.9.0 (Analyzer 2.67.49, cœur OIRAN-POLARIS #14 7659934403) — le call
    /// flow en deux passes (plan sur les events légers, events complets relus
    /// un par un) se sérialise comme `build_callflow`, à l'octet, en JSON
    /// indenté ET compact, deux fois de suite (le compteur d'IE non résolues
    /// repart de zéro) ; l'association de `reconstruct` est gardée.
    #[test]
    fn streamed_callflow_is_byte_identical_2_67_49() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let mut events = session_engine::load_path(&fixture).unwrap();
        events.reverse();
        events[3].timestamp.clear();
        let duplicate = events[5].clone();
        events.push(duplicate);
        let full = session_engine::reconstruct(events.clone(), session_engine::ReconstructionHints::default());
        assert!(full.association.values().any(|value| *value == Association::Session));
        assert!(full.association.values().any(|value| *value != Association::Session));
        assert!(!full.duplicate_event_ids.is_empty());
        let expected = build_callflow(&full, Vec::new());
        assert!(expected.unresolved_fields > 0);
        let mut sorted = events.clone();
        session_engine::deterministic_sort(&mut sorted);
        let light = session_engine::reconstruct(events.into_iter().map(light_event).collect(), session_engine::ReconstructionHints::default());
        assert_eq!(light.association, full.association);
        let flow = StreamedCallFlow::new(light, Vec::new(), |index: usize| Ok(sorted[index].clone()));
        for _ in 0..2 {
            assert_eq!(serde_json::to_vec_pretty(&flow).unwrap(), serde_json::to_vec_pretty(&expected).unwrap());
            assert_eq!(serde_json::to_vec(&flow).unwrap(), serde_json::to_vec(&expected).unwrap());
        }
    }

    /// 1.12.0 (Analyzer 2.67.54, cœur OIRAN-POLARIS #14 7666147065) — aucun
    /// lecteur ne touche l'arbre d'IE d'un `CallFlowEvent` sans passer par son
    /// accesseur : dans tout le dépôt, `.decoded_ie_tree` (champ, pas clé JSON)
    /// n'est suivi que de `.value()`, `.modify(`, `.as_json()`, `.clone()`,
    /// d'une affectation ou d'une construction. Le contenu de `CompactTree`
    /// est privé : le compilateur refuse tout autre chemin, ce test refuse un
    /// contournement textuel (et compte les accès, pour qu'il ne passe pas à
    /// vide).
    #[test]
    fn ie_tree_is_read_only_through_its_accessor_2_67_54() {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
                if path.is_dir() {
                    if !matches!(name, "target" | "node_modules" | ".git" | "runtime") {
                        files(&path, out);
                    }
                } else if name.ends_with(".rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
        let mut sources = Vec::new();
        files(&root, &mut sources);
        let allowed = [".value()", ".modify(", ".as_json()", ".clone()", "=", ",", ")", ";", ":"];
        let mut accesses = 0usize;
        let mut offending = Vec::new();
        for path in sources {
            let text = std::fs::read_to_string(&path).unwrap();
            let mut rest = text.as_str();
            while let Some(at) = rest.find(".decoded_ie_tree") {
                let after = rest[at + ".decoded_ie_tree".len()..].trim_start();
                // Texte (commentaire, chaîne) et JavaScript du gabarit HTML de
                // `callflow-renderer` (longueur de l'arbre lue en JS) : pas Rust.
                let in_text = after.starts_with(['`', '"']);
                let in_template = path.ends_with("callflow-renderer/src/lib.rs") && after.starts_with(".length");
                let is_field = !in_text && !in_template && !after.starts_with(|c: char| c.is_alphanumeric() || c == '_');
                if is_field {
                    accesses += 1;
                    if !allowed.iter().any(|token| after.starts_with(token)) {
                        offending.push(format!("{}: {}", path.display(), after.chars().take(40).collect::<String>()));
                    }
                }
                rest = &rest[at + 1..];
            }
        }
        assert!(accesses > 50, "accesses scanned: {accesses}");
        assert!(offending.is_empty(), "IE tree touched outside its accessor: {offending:#?}");
    }

    /// 1.11.0 (Analyzer 2.67.52a) — en-tête et events construits event par
    /// event = `build_callflow` d'une reconstruction tout `Session`, à l'octet ;
    /// identifiant répété compris.
    #[test]
    fn session_head_matches_build_callflow_2_67_52a() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let mut events = session_engine::load_path(&fixture).unwrap();
        events[2].timestamp.clear();
        let repeated = events[4].clone();
        events.push(repeated);
        let reconstruction = Reconstruction {
            session_id: "e2e-x:probe".into(),
            ue: UeContext { pseudonym: String::new(), amf_ue_ngap_id: None, ran_ue_ngap_id: None, pdu_session_id: None, state: String::new() },
            pfcp: PfcpSession { smf_f_seid: None, upf_f_seid: None, pdr_ids: Vec::new(), far_ids: Vec::new(), qer_ids: Vec::new(), state: String::new() },
            tunnels: Vec::new(),
            association: events.iter().map(|event| (event.event_id.clone(), Association::Session)).collect(),
            events: events.clone(),
            duplicate_event_ids: Vec::new(),
        };
        let expected = build_callflow(&reconstruction, Vec::new());
        assert!(expected.unresolved_fields > 0);
        let mut head = SessionCallFlowHead::default();
        for event in &events {
            head.observe(event);
        }
        let mut built = head.finish("e2e-x:probe");
        built.events = events.iter().map(SessionCallFlowHead::session_event).collect();
        assert_eq!(serde_json::to_vec(&built).unwrap(), serde_json::to_vec(&expected).unwrap());
    }

    /// 1.10.0 (Analyzer 2.67.51, cœur OIRAN-POLARIS #14 7661020732) — la lecture
    /// en flux rend le même call flow que `from_slice::<CallFlow>` : mêmes
    /// events, dans l'ordre, et même en-tête ; forme tableau comprise.
    #[test]
    fn streamed_read_matches_from_slice_2_67_51() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let events = session_engine::load_path(&fixture).unwrap();
        let flow = build_callflow(&session_engine::reconstruct(events, session_engine::ReconstructionHints::default()), Vec::new());
        assert!(flow.events.len() > 10);
        let pretty = serde_json::to_vec_pretty(&flow).unwrap();
        let mut value = serde_json::to_value(&flow).unwrap();
        let fields: Vec<Value> = CALLFLOW_FIELDS.iter().map(|name| value[*name].take()).collect();
        let positional = serde_json::to_vec(&Value::Array(fields)).unwrap();
        for bytes in [pretty, positional] {
            let reference = serde_json::from_slice::<CallFlow>(&bytes).unwrap();
            let mut streamed_events = Vec::new();
            let mut head = stream_callflow(bytes.as_slice(), |event| streamed_events.push(event)).unwrap();
            head.events = streamed_events;
            assert_eq!(serde_json::to_vec(&head).unwrap(), serde_json::to_vec(&reference).unwrap());
        }
        let mut duplicate = serde_json::to_value(&flow).unwrap().to_string();
        duplicate.insert_str(1, "\"technology\":\"x\",");
        assert!(serde_json::from_slice::<CallFlow>(duplicate.as_bytes()).is_err());
        assert!(stream_callflow(duplicate.as_bytes(), |_| ()).is_err());
    }

    /// 1.9.0 (Analyzer 2.67.49) — la validation en flux accepte et refuse
    /// exactement ce que `from_slice::<CallFlow>` accepte et refuse.
    #[test]
    fn streamed_validation_matches_from_slice_2_67_49() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let events = session_engine::load_path(&fixture).unwrap();
        let flow = build_callflow(&session_engine::reconstruct(events, session_engine::ReconstructionHints::default()), Vec::new());
        let valid = serde_json::to_string_pretty(&flow).unwrap();
        let mut value: Value = serde_json::from_str(&valid).unwrap();
        let mut cases = vec![valid.clone(), format!("{valid}\n"), format!("{valid} x"), valid[..valid.len() / 2].to_owned()];
        let mut extra = value.clone();
        extra["unknown_field"] = Value::from(1);
        cases.push(extra.to_string());
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("unresolved_fields");
        cases.push(missing.to_string());
        let mut bad_event = value.clone();
        bad_event["events"][3]["association"] = Value::from("NOT_AN_ASSOCIATION");
        cases.push(bad_event.to_string());
        let mut missing_in_event = value.clone();
        missing_in_event["events"][1].as_object_mut().unwrap().remove("decoding_status");
        cases.push(missing_in_event.to_string());
        value["events"] = Value::from(7);
        cases.push(value.to_string());
        let mut verdicts = Vec::new();
        for (index, case) in cases.iter().enumerate() {
            let reference = serde_json::from_slice::<CallFlow>(case.as_bytes());
            let streamed = validate_callflow_reader(case.as_bytes());
            assert_eq!(streamed.is_ok(), reference.is_ok(), "case {index}: {:?} / {:?}", streamed.as_ref().err(), reference.as_ref().err().map(ToString::to_string));
            if let Ok(reference) = reference {
                assert_eq!(streamed.unwrap(), reference.events.len());
            }
            verdicts.push(cases[index].len() > 0 && serde_json::from_slice::<CallFlow>(case.as_bytes()).is_ok());
        }
        assert_eq!(verdicts, vec![true, true, false, false, true, false, false, false, false]);
        // Événements en double : refusés des deux côtés.
        let mut twice = serde_json::to_value(&flow).unwrap().to_string();
        twice.insert_str(1, "\"events\":[],");
        assert!(serde_json::from_slice::<CallFlow>(twice.as_bytes()).is_err());
        assert!(validate_callflow_reader(twice.as_bytes()).is_err());
    }

    /// 1.8.0 (Analyzer 2.67.48, cœur OIRAN-POLARIS #14 7658739155) — le call
    /// flow construit en consommant la reconstruction est identique, à
    /// l'octet une fois sérialisé, à celui de `build_callflow` (même code).
    #[test]
    fn owned_build_is_byte_identical_2_67_48() {
        let events: Vec<EventRecord> = (0..40)
            .map(|index| {
                let mut event = lte_event(&format!("evt-{index:016x}"), if index % 3 == 0 { "N2" } else { "N4" }, if index % 3 == 0 { "NGAP" } else { "PFCP" }, &format!("message {index}"), 1_000 + index as i128 * 7);
                event.information_elements = serde_json::json!([{"name": "ie", "value": index.to_string(), "status": if index % 5 == 0 { "PARTIAL" } else { "DECODED" }}]);
                event
            })
            .collect();
        let mut reconstruction = session_engine::reconstruct(events, session_engine::ReconstructionHints::default());
        reconstruction.session_id = "5g-session-owned".into();
        let edges = Vec::new();
        let borrowed = serde_json::to_vec_pretty(&build_callflow(&reconstruction, edges.clone())).unwrap();
        let owned = serde_json::to_vec_pretty(&build_callflow_owned(reconstruction, edges)).unwrap();
        assert_eq!(owned, borrowed);
    }

    fn lte_event(id: &str, interface: &str, protocol: &str, name: &str, timestamp: i128) -> EventRecord {
        EventRecord {
            event_id: id.into(),
            stable_event_key: format!("synthetic.json|0|{timestamp}|0|{protocol}|0"),
            parent_event_id: None,
            capture_id: "synthetic-lte".into(),
            capture_point_id: interface.into(),
            timestamp: format!("2026-10-31T12:00:00.{timestamp:09}Z"),
            timestamp_ns: timestamp,
            raw_ticks: timestamp as u64,
            interface: interface.into(),
            protocol: protocol.into(),
            message_name: name.into(),
            source_address: "192.0.2.1".into(),
            destination_address: "192.0.2.2".into(),
            source_participant: "eNB".into(),
            destination_participant: "MME".into(),
            direction: "RAN_TO_CORE".into(),
            identifiers: vec![],
            information_elements: serde_json::json!([]),
            decoding_status: "DECODED".into(),
            decoder_name: format!("decoder-{}", protocol.to_ascii_lowercase()),
            decoder_version: "test".into(),
            raw_payload_reference: "sha256:synthetic".into(),
            packet_references: vec![PacketRef {
                rotation_index: None,
                original_segment_name: None,
                sctp_association: None,
                source_file: "synthetic.json".into(),
                packet_number: timestamp as u64,
                byte_offset: 0,
                interface_id: 0,
                captured_length: 64,
                original_length: 64,
            }],
            errors: vec![],
            source_json: serde_json::json!({}),
            probe_id: None,
            probe_type: None,
            physical_link: None,
            timestamp_source: None,
        }
    }

    #[allow(dead_code)]
    fn callflow_event_marker() {}

    #[test]
    fn schema_round_trip_has_required_fields() {
        let accounting = EventAccounting {
            source_events: 0,
            session_events: 0,
            background_events: 0,
            unmatched_events: 0,
            duplicate_events: 0,
            extra_events: 0,
        };
        let flow = CallFlow {
            callflow_id: "c".into(),
            session_id: "s".into(),
            technology: "5G SA".into(),
            start_timestamp: "a".into(),
            end_timestamp: "b".into(),
            participants: vec![],
            interfaces: vec![],
            procedures: vec![],
            events: vec![],
            correlation_edges: vec![],
            correlation_status: BTreeMap::new(),
            decoder_versions: BTreeMap::new(),
            schema_version: VERSION.into(),
            capture_references: vec![],
            accounting,
            unresolved_fields: 0,
        };
        let json = serde_json::to_string(&flow).unwrap();
        let decoded: CallFlow = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.schema_version, VERSION);
        assert_eq!(decoded.technology, "5G SA");
    }

    #[test]
    fn partial_decode_is_not_colored_success() {
        assert_eq!(
            semantic_status("Response", "PARTIAL", &serde_json::json!([])),
            "PARTIAL"
        );
        assert_eq!(
            semantic_status("Response", "DECODED", &serde_json::json!([])),
            "SUCCESS"
        );
        assert_eq!(
            semantic_status(
                "Response",
                "DECODED",
                &serde_json::json!([{"name":"Cause","value":"cause=64"}])
            ),
            "FAILURE"
        );
    }

    #[test]
    fn session_start_uses_the_earliest_timestamp_in_canonical_order_28_4() {
        let mut first = lte_event("canonical-first", "N2", "NGAP", "InitialUEMessage", 30);
        first.capture_id = "capture-a".into();
        let mut earlier = lte_event("earliest", "N2", "NGAP", "UplinkNASTransport", 10);
        earlier.capture_id = "capture-b".into();
        earlier.timestamp.clear();
        let mut reconstruction = session_engine::reconstruct(
            vec![earlier, first],
            session_engine::ReconstructionHints::default(),
        );
        for event in &reconstruction.events {
            reconstruction
                .association
                .insert(event.event_id.clone(), Association::Session);
        }

        let flow = build_callflow(&reconstruction, Vec::new());

        assert_eq!(
            flow.events
                .iter()
                .map(|event| event.event_id.as_str())
                .collect::<Vec<_>>(),
            ["canonical-first", "earliest"],
        );
        assert_eq!(flow.start_timestamp, flow.events[1].timestamp);
    }

    #[test]
    fn session_time_bounds_match_build_callflow_for_a_built_flow_28_4b() {
        let records = [
            ("latest", "capture-a", 30),
            ("tied", "capture-b", 30),
            ("earlier", "capture-c", 10),
            ("unmatched", "capture-d", 40),
        ];
        let events = records.into_iter().map(|(id, capture, nanos)| {
            let mut event = lte_event(id, "N2", "NGAP", "UplinkNASTransport", nanos);
            event.capture_id = capture.into();
            event
        });
        let mut reconstruction = session_engine::reconstruct(
            events.collect(),
            session_engine::ReconstructionHints::default(),
        );
        for (id, _, _) in records {
            let association = if id == "unmatched" { Association::Unmatched } else { Association::Session };
            reconstruction.association.insert(id.into(), association);
        }
        let mut flow = build_callflow(&reconstruction, Vec::new());
        let built = (flow.start_timestamp.clone(), flow.end_timestamp.clone());
        assert_eq!(session_time_bounds(&flow.events), Some(built.clone()));
        // Un call flow recopié avec des bornes anciennes (ordre canonique) :
        // le recalcul rend les bornes numériques, sans toucher aux événements.
        flow.start_timestamp = "stale-start".into();
        flow.end_timestamp = "stale-end".into();
        let events_before = serde_json::to_value(&flow.events).unwrap();
        assert_eq!(session_time_bounds(&flow.events), Some(built));
        assert_eq!(serde_json::to_value(&flow.events).unwrap(), events_before);
        // Aucun événement `Session` : rien à recalculer.
        for event in &mut flow.events {
            event.association = Association::Unmatched;
        }
        assert_eq!(session_time_bounds(&flow.events), None);
    }

    #[test]
    fn session_end_uses_latest_session_timestamp_in_canonical_order_28_4() {
        let records = [
            ("latest", "capture-a", 30),
            ("tied", "capture-b", 30),
            ("earlier", "capture-c", 10),
            ("unmatched", "capture-d", 40),
        ];
        let events = records.into_iter().map(|(id, capture, nanos)| {
            let mut event = lte_event(id, "N2", "NGAP", "UplinkNASTransport", nanos);
            event.capture_id = capture.into();
            event.timestamp = format!("{id}-timestamp");
            event
        });
        let mut reconstruction = session_engine::reconstruct(
            events.collect(),
            session_engine::ReconstructionHints::default(),
        );
        for (id, _, _) in records {
            let association = if id == "unmatched" {
                Association::Unmatched
            } else {
                Association::Session
            };
            reconstruction.association.insert(id.into(), association);
        }

        let flow = build_callflow(&reconstruction, Vec::new());

        assert_eq!(
            flow.events
                .iter()
                .map(|event| event.event_id.as_str())
                .collect::<Vec<_>>(),
            ["latest", "tied", "earlier", "unmatched"],
        );
        assert_eq!(flow.start_timestamp, "earlier-timestamp");
        assert_eq!(flow.end_timestamp, "latest-timestamp");
    }

    #[test]
    fn lte_callflow_preserves_timestamp_order_and_session_scope() {
        let events = vec![
            lte_event("later", "S1-U", "GTP-U", "G-PDU", 30),
            lte_event("first", "S1-MME", "S1AP", "InitialUEMessage", 10),
            lte_event("middle", "S11", "GTPv2-C", "CreateSessionResponse", 20),
        ];
        let session = LteSession {
            session_id: "lte-session-a".into(),
            technology: "LTE".into(),
            ue_pseudonym: "subscriber-opaque-a".into(),
            enb_ue_s1ap_id: Some("41".into()),
            mme_ue_s1ap_id: Some("7".into()),
            eps_bearer_ids: vec!["5".into()],
            s11_f_teids: vec!["0x01020304".into()],
            tunnels: vec![],
            procedures: vec![],
            interfaces: vec!["S1-MME".into(), "S11".into(), "S1-U".into()],
            state: "ACTIVE_WITH_USER_PLANE".into(),
            start_timestamp_ns: 10,
            end_timestamp_ns: 30,
            duration_ns: 20,
            event_ids: vec!["first".into(), "middle".into(), "later".into()],
            limitations: vec![],
        };
        let flow = build_lte_callflow(&session, &events, vec![]);
        assert_eq!(flow.technology, "LTE");
        assert_eq!(flow.events.iter().map(|event| event.event_id.as_str()).collect::<Vec<_>>(), vec!["first", "middle", "later"]);
        assert_eq!(flow.start_timestamp, "2026-10-31T12:00:00.000000010Z");
        assert_eq!(flow.end_timestamp, "2026-10-31T12:00:00.000000030Z");
        assert_eq!(flow.accounting.session_events, 3);
        assert_eq!(flow.correlation_status["E2E"], "UNKNOWN");
    }

    /// 1.5.1 (POLARIS 2.21.133) — ladder LTE : un S1AP et le NAS qu'il
    /// porte (même paquet, même horodatage) sortent parent puis enfant,
    /// même quand l'`event_id` de l'enfant est le plus petit. Avant, c'est
    /// l'`event_id` qui départageait : NAS avant S1AP.
    #[test]
    fn lte_ladder_puts_the_s1ap_before_its_nas_2_21_133() {
        let parent = lte_event("evt-ffff", "S1-MME", "S1AP", "InitialUEMessage", 10);
        let mut child = lte_event("evt-0001", "S1-MME", "NAS-EPS", "Attach Request", 10);
        child.parent_event_id = Some("evt-ffff".into());
        child.stable_event_key = "synthetic.json|0|10|0|NAS-EPS|1".into();
        let session = LteSession {
            session_id: "lte-session-b".into(),
            technology: "LTE".into(),
            ue_pseudonym: "subscriber-opaque-b".into(),
            enb_ue_s1ap_id: None,
            mme_ue_s1ap_id: None,
            eps_bearer_ids: vec![],
            s11_f_teids: vec![],
            tunnels: vec![],
            procedures: vec![],
            interfaces: vec!["S1-MME".into()],
            state: "ACTIVE".into(),
            start_timestamp_ns: 10,
            end_timestamp_ns: 10,
            duration_ns: 0,
            event_ids: vec!["evt-ffff".into(), "evt-0001".into()],
            limitations: vec![],
        };
        let flow = build_lte_callflow(&session, &[child, parent], vec![]);
        assert_eq!(
            flow.events.iter().map(|event| event.event_id.as_str()).collect::<Vec<_>>(),
            vec!["evt-ffff", "evt-0001"]
        );
    }

    /// 2.9.2 — ANR2 #9 comment 6712678520. `sbi-n2-tunnel-match`
    /// emits its edge as `(source=SBI, target=N2)` while the
    /// `ngap-sbi-context-association` sibling emits
    /// `(source=N2, target=SBI)`. The status key is `N2_SBI` and
    /// `confidence_for("N2","SBI")` must now accept BOTH directions —
    /// otherwise an EXACT SBI↔N2 tunnel match stays hidden behind
    /// `N2_SBI: UNKNOWN` as ANR2 observed on
    /// `tpl-small-traffic-e2bea97912f9`.
    #[test]
    fn confidence_for_pair_is_interface_order_agnostic() {
        let edge = CorrelationEdge {
            edge_id: "edge-sbi-n2".into(),
            source_event_id: "evt-sbi".into(),
            target_event_id: "evt-n2".into(),
            source_interface: "SBI".into(),
            target_interface: "N2".into(),
            matching_identifiers: vec![
                "endpoint_ip=10.77.22.13".into(),
                "teid=0x12a6".into(),
            ],
            rule_id: "sbi-n2-tunnel-match".into(),
            rule_version: "2.0.0".into(),
            evidence_description: "SBI↔N2 tunnel match".into(),
            packet_references: vec![],
            confidence: "EXACT".into(),
            evidence_type: "EXACT_TUNNEL_MATCH".into(),
            scope: "tunnel-only".into(),
            limitations: vec![],
            matched_rules: vec!["sbi-n2-tunnel-match".into()],
        };
        assert_eq!(confidence_for(&[edge.clone()], "N2", "SBI"), "EXACT");
        assert_eq!(confidence_for(&[edge], "SBI", "N2"), "EXACT");
    }

    /// 2.20.0 — invariant iso-comportement : un `CallFlowEvent` qui
    /// ne porte PAS les 4 champs multi-sonde (probe_id, probe_type,
    /// physical_link, timestamp_source) doit sérialiser sans ces
    /// clés. L'UI et les snapshots 2.19.x restent bit-identiques.
    #[test]
    fn call_flow_event_without_multi_probe_fields_omits_them_in_serialization() {
        let event = CallFlowEvent {
            event_id: "e1".into(),
            stable_event_key: String::new(),
            timestamp: "2026-11-16T00:00:00.000000000Z".into(),
            timestamp_ns: "0".into(),
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message_name: "InitialUEMessage".into(),
            source_participant: "gNB".into(),
            destination_participant: "AMF".into(),
            direction: "RAN_TO_CORE".into(),
            decoded_ie_tree: serde_json::json!([]).into(),
            decoding_status: "DECODED".into(),
            semantic_status: "NORMAL".into(),
            association: Association::Session,
            procedure_group: "Registration".into(),
            packet_references: vec![],
            capture_id: "cap-a".into(),
            decoder_name: "decoder-ngap".into(),
            decoder_version: "test".into(),
            raw_payload_reference: "sha256:x".into(),
            errors: vec![],
            probe_id: None,
            probe_type: None,
            physical_link: None,
            timestamp_source: None,
        };
        let json = serde_json::to_value(&event).unwrap();
        let object = json.as_object().unwrap();
        for new_key in ["probe_id", "probe_type", "physical_link", "timestamp_source"] {
            assert!(
                !object.contains_key(new_key),
                "field {new_key} must be absent when None (iso-comportement 2.19.x)"
            );
        }
    }

    /// 2.20.0 — quand les 4 champs multi-sonde SONT fournis, ils
    /// apparaissent dans la sérialisation. Jamais d'invention : si
    /// la source les pose, on les transporte sans mutation.
    #[test]
    fn call_flow_event_with_multi_probe_fields_serializes_them() {
        let event = CallFlowEvent {
            event_id: "e1".into(),
            stable_event_key: String::new(),
            timestamp: "2026-11-16T00:00:00.000000000Z".into(),
            timestamp_ns: "0".into(),
            interface: "N2".into(),
            protocol: "NGAP".into(),
            message_name: "InitialUEMessage".into(),
            source_participant: "gNB".into(),
            destination_participant: "AMF".into(),
            direction: "RAN_TO_CORE".into(),
            decoded_ie_tree: serde_json::json!([]).into(),
            decoding_status: "DECODED".into(),
            semantic_status: "NORMAL".into(),
            association: Association::Session,
            procedure_group: "Registration".into(),
            packet_references: vec![],
            capture_id: "cap-a".into(),
            decoder_name: "decoder-ngap".into(),
            decoder_version: "test".into(),
            raw_payload_reference: "sha256:x".into(),
            errors: vec![],
            probe_id: Some("lab-vprobe".into()),
            probe_type: Some("vprobe".into()),
            physical_link: None,
            timestamp_source: Some("kernel".into()),
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["probe_id"], "lab-vprobe");
        assert_eq!(json["probe_type"], "vprobe");
        assert_eq!(json["timestamp_source"], "kernel");
        // physical_link reste None → absent.
        assert!(json.as_object().unwrap().get("physical_link").is_none());
    }

    /// 2.21.95 (défaut recette #10 7039298457, ordre #9 7039438165) —
    /// ANR1 a mesuré 0/1738 events portant `stable_event_key` sur le
    /// candidat 2.21.93. La conversion `EventRecord → CallFlowEvent`
    /// doit propager le champ ; la sérialisation doit l'émettre quand
    /// il est non vide et l'omettre sinon (contrat backward-compat).
    #[test]
    fn call_flow_event_propagates_stable_event_key_from_event_record() {
        let reconstruction = Reconstruction {
            session_id: "s-2-21-95".into(),
            ue: UeContext {
                pseudonym: String::new(),
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: None,
                pdu_session_id: None,
                state: "INACTIVE".into(),
            },
            pfcp: PfcpSession {
                smf_f_seid: None,
                upf_f_seid: None,
                pdr_ids: vec![],
                far_ids: vec![],
                qer_ids: vec![],
                state: "INACTIVE".into(),
            },
            tunnels: vec![],
            events: vec![lte_event("evt-ngap", "N2", "NGAP", "InitialUEMessage", 1)],
            association: BTreeMap::from([("evt-ngap".into(), Association::Session)]),
            duplicate_event_ids: vec![],
        };
        let flow = build_callflow(&reconstruction, vec![]);
        assert_eq!(flow.events.len(), 1);
        assert!(
            !flow.events[0].stable_event_key.is_empty(),
            "stable_event_key doit être propagé depuis EventRecord"
        );
        assert_eq!(
            flow.events[0].stable_event_key,
            "synthetic.json|0|1|0|NGAP|0",
            "format exact `(basename, iid, pkt, off, protocol, ordinal)`"
        );
        // Bit-level — la sérialisation JSON contient la clé.
        let serialized = serde_json::to_value(&flow).unwrap();
        assert_eq!(
            serialized["events"][0]["stable_event_key"],
            "synthetic.json|0|1|0|NGAP|0"
        );
    }

    /// 2.21.95 — contrat backward-compat : un `EventRecord` issu d'un
    /// JSONL pré-2.21.91 (sans `stable_event_key` dans la source) donne
    /// `CallFlowEvent.stable_event_key = ""`, et la sérialisation
    /// JSON omet le champ (`skip_serializing_if = "String::is_empty"`).
    #[test]
    fn call_flow_event_omits_stable_event_key_when_empty_backward_compat() {
        let mut record = lte_event("evt-legacy", "N2", "NGAP", "InitialUEMessage", 1);
        record.stable_event_key = String::new();
        let reconstruction = Reconstruction {
            session_id: "s-legacy".into(),
            ue: UeContext {
                pseudonym: String::new(),
                amf_ue_ngap_id: None,
                ran_ue_ngap_id: None,
                pdu_session_id: None,
                state: "INACTIVE".into(),
            },
            pfcp: PfcpSession {
                smf_f_seid: None,
                upf_f_seid: None,
                pdr_ids: vec![],
                far_ids: vec![],
                qer_ids: vec![],
                state: "INACTIVE".into(),
            },
            tunnels: vec![],
            events: vec![record],
            association: BTreeMap::from([("evt-legacy".into(), Association::Session)]),
            duplicate_event_ids: vec![],
        };
        let flow = build_callflow(&reconstruction, vec![]);
        assert_eq!(flow.events[0].stable_event_key, "");
        let serialized = serde_json::to_value(&flow).unwrap();
        assert!(
            serialized["events"][0]
                .as_object()
                .unwrap()
                .get("stable_event_key")
                .is_none(),
            "champ vide → omis (contrat pré-2.21.91 préservé)"
        );
    }

    /// 2.21.95 — contrat de désérialisation : un callflow JSON émis
    /// par 2.21.95 est relu sans perte (round-trip symétrique).
    #[test]
    fn call_flow_event_round_trips_stable_event_key_through_serde() {
        let json = serde_json::json!({
            "event_id": "evt-X",
            "stable_event_key": "capture.pcapng|0|42|100|NGAP|0",
            "timestamp": "2026-11-20T00:00:00Z",
            "timestamp_ns": "0",
            "interface": "N2",
            "protocol": "NGAP",
            "message_name": "InitialUEMessage",
            "source_participant": "gNB",
            "destination_participant": "AMF",
            "direction": "RAN_TO_CORE",
            "decoded_ie_tree": [],
            "decoding_status": "DECODED",
            "semantic_status": "NORMAL",
            "association": "SESSION",
            "procedure_group": "Registration",
            "packet_references": [],
            "capture_id": "sha256:cap",
            "decoder_name": "decoder-ngap",
            "decoder_version": "test",
            "raw_payload_reference": "sha256:payload",
            "errors": [],
        });
        let event: CallFlowEvent = serde_json::from_value(json).unwrap();
        assert_eq!(event.stable_event_key, "capture.pcapng|0|42|100|NGAP|0");
    }
}

#[cfg(test)]
mod masked_imeisv_tests_1_5_2 {
    use super::*;

    #[test]
    fn the_masked_imeisv_is_relabelled_and_real_subscribers_are_untouched_1_5_2() {
        let imeisv = "psn-0123456789abcdef0123456789abcdef";
        let imsi = "psn-ffffffffffffffffffffffffffffffff";
        let mut ngap = serde_json::json!([
            {"id": 34, "name": "identity_pseudonym", "value": format!("subscriber_pseudonym={imeisv}")},
            {"name": "subscriber_pseudonym", "value": imeisv, "source": "session_identifiers"},
            {"name": "subscriber_pseudonym", "value": imsi, "source": "session_identifiers"}
        ]);
        let mut nas_child = serde_json::json!([{"name": "subscriber_pseudonym", "value": imeisv, "source": "session_identifiers"}]);
        let tokens = masked_imeisv_tokens([&ngap]);
        assert_eq!(tokens, BTreeSet::from([imeisv.to_owned()]));
        assert_eq!(relabel_masked_imeisv(&mut ngap, &tokens), 2);
        assert_eq!(relabel_masked_imeisv(&mut nas_child, &tokens), 1, "l'enfant NAS est couvert par le jeton de son parent");
        assert_eq!(ngap[1]["name"], MASKED_IMEISV_PSEUDONYM);
        assert_eq!(ngap[2]["name"], "subscriber_pseudonym", "le vrai pseudonyme d'abonné ne change pas");
        assert_eq!(nas_child[0]["name"], MASKED_IMEISV_PSEUDONYM);
        assert_eq!(ngap[0]["value"], format!("{MASKED_IMEISV_PSEUDONYM}={imeisv}"), "la forme texte de l'IE 34 est renommée aussi");
        // Sans IE 34, rien n'est renommé.
        let mut alone = serde_json::json!([{"name": "subscriber_pseudonym", "value": imsi}]);
        let none = masked_imeisv_tokens([&alone]);
        assert!(none.is_empty());
        assert_eq!(relabel_masked_imeisv(&mut alone, &none), 0);
    }
}

#[cfg(test)]
mod s_tmsi_tests_1_5_3 {
    use super::*;

    #[test]
    fn the_5g_s_tmsi_is_relabelled_as_a_temporary_identity_1_5_3() {
        let tmsi = "psn-11111111111111111111111111111111";
        let imsi = "psn-22222222222222222222222222222222";
        let mut ngap = serde_json::json!([
            {"id": 26, "name": "identity_pseudonym", "value": format!("subscriber_pseudonym={tmsi}")},
            {"name": "subscriber_pseudonym", "value": tmsi, "source": "session_identifiers"},
            {"name": "subscriber_pseudonym", "value": imsi, "source": "session_identifiers"}
        ]);
        let tokens = s_tmsi_tokens([&ngap]);
        assert_eq!(tokens, BTreeSet::from([tmsi.to_owned()]));
        assert!(masked_imeisv_tokens([&ngap]).is_empty(), "l'IE 26 n'est pas un IMEISV");
        assert_eq!(relabel_subscriber_tokens(&mut ngap, &tokens, S_TMSI_PSEUDONYM), 2);
        assert_eq!(ngap[1]["name"], S_TMSI_PSEUDONYM);
        assert_eq!(ngap[2]["name"], "subscriber_pseudonym", "le vrai pseudonyme d'abonné ne change pas");
        assert_eq!(ngap[0]["value"], format!("{S_TMSI_PSEUDONYM}={tmsi}"));
    }
}
