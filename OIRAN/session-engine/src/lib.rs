//! Deterministic reconstruction of UE, PDU, PFCP and GTP-U state from normalized events.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

mod ie_tree;
pub use ie_tree::{IeItem, IeTree};
mod sctp_continuity;
pub use sctp_continuity::SctpContinuityLink;
mod source_facts;
pub use source_facts::{SbiSource, SourceFacts};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const LTE_CROSS_PLANE_WINDOW_NS: i128 = 300_000_000_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PacketRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sctp_association: Option<std::sync::Arc<event_schema::SctpAssociationProvenance>>,
    pub source_file: String,
    pub packet_number: u64,
    pub byte_offset: u64,
    pub interface_id: u32,
    pub captured_length: u32,
    pub original_length: u32,
    /// 0.5.63 (Analyzer 2.67.33, lot 6a.2) — provenance de segment du paquet,
    /// tous protocoles (voir `event_schema::PacketReference`).
    /// 0.5.64 (Analyzer 2.67.47) — interné : un nom par segment, partagé.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "event_schema::deserialize_interned")]
    pub original_segment_name: Option<std::sync::Arc<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_index: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventRecord {
    pub event_id: String,
    /// 2.21.95 (défaut recette #10 7039298457, ordre #9 7039438165) —
    /// clé de corrélation live↔publi propagée depuis le JSONL d'events
    /// (`NormalizedEvent::stable_event_key`, event-schema 1.6.0). Vide
    /// → l'event provient d'un JSONL antérieur à 1.6.0. `serde(default)`
    /// tolère les anciens formats (iso-comportement 2.21.93 pour les
    /// datasets pré-2.21.91).
    #[serde(default)]
    pub stable_event_key: String,
    pub parent_event_id: Option<String>,
    pub capture_id: String,
    pub capture_point_id: String,
    pub timestamp: String,
    pub timestamp_ns: i128,
    pub raw_ticks: u64,
    pub interface: String,
    pub protocol: String,
    pub message_name: String,
    pub source_address: String,
    pub destination_address: String,
    pub source_participant: String,
    pub destination_participant: String,
    pub direction: String,
    pub identifiers: Vec<(String, String)>,
    /// 0.5.68 (Analyzer 2.67.62) — voir `IeTree` : arbre, ou JSON compact pour
    /// un représentant de publication.
    pub information_elements: IeTree,
    pub decoding_status: String,
    pub decoder_name: String,
    pub decoder_version: String,
    pub raw_payload_reference: String,
    pub packet_references: Vec<PacketRef>,
    pub errors: Vec<String>,
    /// 0.5.69 (Analyzer 2.67.64) — champs typés, voir `SourceFacts`.
    pub source_json: SourceFacts,
    /// 2.20.0 — modèle multi-sonde PRO 400G. Les 4 champs ci-dessous
    /// sont OPTIONNELS : absent du JSONL → `None`, emission JSONL
    /// skip quand `None` (`skip_serializing_if`). La sortie reste
    /// bit-identique aux events 2.19.x qui ne portent pas ces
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

#[cfg(test)]
#[test]
fn persisted_packet_refs_accept_legacy_rows_and_round_trip_sctp_provenance() {
    let legacy = serde_json::json!({
        "source_file": "fixture", "packet_number": 1, "byte_offset": 2,
        "interface_id": 0, "captured_length": 16, "original_length": 16,
    });
    let packet: PacketRef = serde_json::from_value(legacy.clone()).unwrap();
    assert!(packet.sctp_association.is_none());
    assert_eq!(serde_json::to_value(packet).unwrap(), legacy);
    let mut current = legacy;
    current["sctp_association"] = serde_json::json!({
        "association_id": "sctp-fixture", "association_generation": 4, "verification_tag": 9,
    });
    let packet: PacketRef = serde_json::from_value(current.clone()).unwrap();
    let provenance = packet.sctp_association.as_ref().unwrap();
    assert_eq!((provenance.first_tsn, provenance.last_tsn), (None, None));
    assert_eq!(serde_json::to_value(packet).unwrap(), current);

    current["sctp_association"]["first_tsn"] = serde_json::json!(u32::MAX);
    current["sctp_association"]["last_tsn"] = serde_json::json!(0);
    let packet: PacketRef = serde_json::from_value(current.clone()).unwrap();
    let provenance = packet.sctp_association.as_ref().unwrap();
    assert_eq!((provenance.first_tsn, provenance.last_tsn), (Some(u32::MAX), Some(0)));
    assert_eq!(serde_json::to_value(packet).unwrap(), current);
    current["sctp_association"]["original_segment_name"] = serde_json::json!("n2_20261119T231700Z_00019_20261120171703.pcapng");
    current["sctp_association"]["rotation_index"] = serde_json::json!(19);
    let packet: PacketRef = serde_json::from_value(current.clone()).unwrap();
    assert_eq!(serde_json::to_value(packet).unwrap(), current);
}

impl EventRecord {
    pub fn identifier_values(&self, name: &str) -> Vec<&str> {
        self.identifiers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub fn first_identifier(&self, name: &str) -> Option<&str> {
        self.identifiers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn packet_number(&self) -> u64 {
        self.packet_references
            .first()
            .map(|p| p.packet_number)
            .unwrap_or(0)
    }
    pub fn has_provenance(&self) -> bool {
        !self.capture_id.is_empty()
            && !self.raw_payload_reference.is_empty()
            && !self.packet_references.is_empty()
            && self
                .packet_references
                .iter()
                .all(|p| p.packet_number > 0 && !p.source_file.is_empty())
    }
}

/// 0.5.68 — octets demandés pour les nœuds d'un objet `serde_json` (arbre B de
/// la bibliothèque standard : 11 clés, 11 valeurs, lien au parent et deux
/// compteurs par nœud). Exact jusqu'à 11 entrées ; au-delà, le moins de nœuds
/// possible (minorant).
fn json_object_node_bytes(entries: usize) -> usize {
    const SLOTS: usize = 11;
    const NODE: usize = SLOTS * std::mem::size_of::<(String, Value)>() + 2 * std::mem::size_of::<usize>();
    entries.div_ceil(SLOTS) * NODE
}

/// Breakdown used by the publication RSS harness. Every value is a retained
/// byte lower bound derived from `size_of` for inline/vector storage plus the
/// owned capacities reachable from the named field. Allocator metadata is not
/// guessed. 0.5.68 (Analyzer 2.67.62) — un objet JSON compte ses NŒUDS d'arbre
/// B entiers (11 cases, même pour 3 clés), et non ses seules entrées : l'ancien
/// compte rendait la moitié du tas réel (mesure 7679817908). La provenance SCTP
/// partagée est comptée une fois par allocation.
pub fn publication_projection_field_bytes(events: &[EventRecord]) -> BTreeMap<&'static str, usize> {
    fn add(map: &mut BTreeMap<&'static str, usize>, key: &'static str, value: usize) {
        let current = map.entry(key).or_default();
        *current = current.saturating_add(value);
    }
    fn value_bytes(value: &Value) -> usize {
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => 0,
            Value::String(value) => value.capacity(),
            Value::Array(values) => {
                values.capacity() * std::mem::size_of::<Value>()
                    + values.iter().map(value_bytes).sum::<usize>()
            }
            Value::Object(values) => {
                json_object_node_bytes(values.len())
                    + values
                        .iter()
                        .map(|(key, value)| key.capacity() + value_bytes(value))
                        .sum::<usize>()
            }
        }
    }
    let mut bytes = BTreeMap::new();
    let mut shared = HashSet::new();
    add(
        &mut bytes,
        "event_record_inline",
        events.len() * std::mem::size_of::<EventRecord>(),
    );
    for event in events {
        for (key, value) in [
            ("event_id", &event.event_id),
            // 2.21.95 — RSS accounting pour le champ ajouté. Taille ≈
            // 4× celle de `event_id` (basename|iid|pkt|off|proto|ord)
            // mais capacity peut être 0 pour les datasets pré-2.21.91.
            ("stable_event_key", &event.stable_event_key),
            ("capture_id", &event.capture_id),
            ("capture_point_id", &event.capture_point_id),
            ("timestamp", &event.timestamp),
            ("interface", &event.interface),
            ("protocol", &event.protocol),
            ("message_name", &event.message_name),
            ("source_address", &event.source_address),
            ("destination_address", &event.destination_address),
            ("source_participant", &event.source_participant),
            ("destination_participant", &event.destination_participant),
            ("direction", &event.direction),
            ("decoding_status", &event.decoding_status),
            ("decoder_name", &event.decoder_name),
            ("decoder_version", &event.decoder_version),
            ("raw_payload_reference", &event.raw_payload_reference),
        ] {
            add(&mut bytes, key, value.capacity());
        }
        if let Some(value) = &event.parent_event_id {
            add(&mut bytes, "parent_event_id", value.capacity());
        }
        add(
            &mut bytes,
            "identifiers_vec",
            event.identifiers.capacity() * std::mem::size_of::<(String, String)>(),
        );
        for (name, value) in &event.identifiers {
            add(&mut bytes, "identifier_names", name.capacity());
            add(&mut bytes, "identifier_values", value.capacity());
        }
        add(
            &mut bytes,
            "information_elements",
            event.information_elements.heap_bytes(value_bytes, |text| text),
        );
        add(
            &mut bytes,
            "packet_references_vec",
            event.packet_references.capacity() * std::mem::size_of::<PacketRef>(),
        );
        for packet in &event.packet_references {
            add(&mut bytes, "packet_reference_paths", packet.source_file.capacity());
            if let Some(association) = &packet.sctp_association {
                if shared.insert(std::sync::Arc::as_ptr(association)) {
                    add(
                        &mut bytes,
                        "packet_reference_sctp",
                        std::mem::size_of::<event_schema::SctpAssociationProvenance>()
                            + 2 * std::mem::size_of::<usize>()
                            + association.association_id.capacity(),
                    );
                }
            }
        }
        add(
            &mut bytes,
            "errors",
            event.errors.capacity() * std::mem::size_of::<String>()
                + event.errors.iter().map(String::capacity).sum::<usize>(),
        );
        add(&mut bytes, "source_json", event.source_json.heap_bytes(value_bytes));
        for (key, value) in [
            ("probe_id", event.probe_id.as_ref()),
            ("probe_type", event.probe_type.as_ref()),
            ("physical_link", event.physical_link.as_ref()),
            ("timestamp_source", event.timestamp_source.as_ref()),
        ] {
            if let Some(value) = value {
                add(&mut bytes, key, value.capacity());
            }
        }
    }
    bytes
}

fn lte_subscriber_pseudonym(event: &EventRecord) -> Option<&str> {
    event
        .first_identifier("subscriber_pseudonym")
        .or_else(|| event.first_identifier("imsi_pseudonym"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UeContext {
    pub pseudonym: String,
    pub amf_ue_ngap_id: Option<String>,
    pub ran_ue_ngap_id: Option<String>,
    pub pdu_session_id: Option<String>,
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PfcpSession {
    pub smf_f_seid: Option<String>,
    pub upf_f_seid: Option<String>,
    pub pdr_ids: Vec<String>,
    pub far_ids: Vec<String>,
    pub qer_ids: Vec<String>,
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GtpuTunnel {
    pub teid: String,
    pub endpoint: Option<String>,
    pub direction: String,
    pub packet_count: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Association {
    Session,
    Background,
    Unmatched,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reconstruction {
    pub session_id: String,
    pub ue: UeContext,
    pub pfcp: PfcpSession,
    pub tunnels: Vec<GtpuTunnel>,
    pub events: Vec<EventRecord>,
    pub association: BTreeMap<String, Association>,
    pub duplicate_event_ids: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ReconstructionHints {
    pub ue_pseudonym: Option<String>,
    pub uplink_teid: Option<String>,
    pub downlink_teid: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredUeContext {
    pub context_id: String,
    pub pseudonym: String,
    pub ran_ue_ngap_id: Option<String>,
    pub amf_ue_ngap_id: Option<String>,
    pub ran_endpoint: String,
    pub amf_endpoint: String,
    pub association_id: String,
    pub lifecycle_generation: u32,
    pub state: String,
    pub first_timestamp_ns: i128,
    pub last_timestamp_ns: i128,
    pub event_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredPduSession {
    pub session_id: String,
    pub ue_context_id: String,
    pub pdu_session_id: String,
    pub dnn: Option<String>,
    pub snssai: Option<String>,
    pub state: String,
    pub establishment_timestamp_ns: i128,
    pub release_timestamp_ns: Option<i128>,
    pub interfaces: Vec<String>,
    pub correlation_status: String,
    pub event_ids: Vec<String>,
    /// 2.21.49 — events SBI rattachés à cette session par FENÊTRE DE
    /// TEMPS (dernier recours, voir `attach_sbi_to_sessions`), distincts
    /// des rattachements par clé exacte. L'UI les marque comme tels.
    /// 0.5.59 (lot B2) — la fenêtre de temps est retirée : la liste reste
    /// dans le schéma (lecture des données publiées) mais n'est plus remplie.
    #[serde(default)]
    pub sbi_time_window_event_ids: Vec<String>,
    /// 0.5.70 (Analyzer 2.67.67, cœur OIRAN-POLARIS #16 7738527956, A) —
    /// session d'un contexte UE ouvert AVANT la capture (aucun
    /// `InitialUEMessage` dans l'anneau) : état `OBSERVED`. Absent (faux) des
    /// sessions ordinaires, qui gardent leurs octets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub opened_before_capture: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredPfcpSession {
    pub pfcp_session_id: String,
    pub smf_endpoint: String,
    pub upf_endpoint: String,
    pub seids: Vec<String>,
    pub pdr_ids: Vec<String>,
    pub far_ids: Vec<String>,
    pub tunnel_ids: Vec<String>,
    pub state: String,
    pub first_timestamp_ns: i128,
    pub last_timestamp_ns: i128,
    pub event_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredGtpuTunnel {
    pub tunnel_id: String,
    pub teid: String,
    pub source_endpoint: String,
    pub destination_endpoint: String,
    pub direction: String,
    pub related_pfcp_session: Option<String>,
    pub first_timestamp_ns: i128,
    pub last_timestamp_ns: i128,
    pub packet_count: usize,
    pub byte_count: u64,
    pub event_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcedureInstance {
    pub procedure_id: String,
    pub procedure_type: String,
    pub ue_context_id: String,
    pub pdu_session_id: Option<String>,
    pub start_timestamp_ns: i128,
    pub end_timestamp_ns: i128,
    pub event_ids: Vec<String>,
    pub result: String,
    pub start_event_id: String,
    pub end_event_id: Option<String>,
    pub duration_ns: i128,
    pub failure_cause: Option<String>,
    pub missing_evidence: Vec<String>,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveryResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sctp_continuity_links: Vec<SctpContinuityLink>,
    pub ue_contexts: Vec<DiscoveredUeContext>,
    pub pdu_sessions: Vec<DiscoveredPduSession>,
    pub pfcp_sessions: Vec<DiscoveredPfcpSession>,
    pub gtpu_tunnels: Vec<DiscoveredGtpuTunnel>,
    pub procedures: Vec<ProcedureInstance>,
    pub background_event_ids: Vec<String>,
    pub unmatched_event_ids: Vec<String>,
    /// 0.5.48 (Analyzer 2.67.1, option (b) du cœur 7616015300) — parmi
    /// `unmatched_event_ids`, ceux d'un contexte UE 5G sans PDU ni ouverture
    /// dans la capture (raison `CONTEXT_OPENED_BEFORE_CAPTURE`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_opened_before_capture_event_ids: Vec<String>,
    /// 0.5.52 (Analyzer 2.67.5, lot Paging, option (d1)) — parmi
    /// `unmatched_event_ids`, les Paging NGAP sans réponse de l'UE (raison
    /// `PAGING_WITHOUT_RESPONSE`), avec leur instant : le registre hors
    /// session de l'Analyzer les ajoute au dénominateur de NR-019.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paging_without_response: Vec<PagingWithoutResponse>,
    /// 0.5.56 (Analyzer 2.67.13, lot X2-2 EN-DC, cœur OIRAN-POLARIS #14
    /// 7628065279) — les ajouts de SgNB sans clé S1 (aucun E-RAB en PDCP au
    /// SgNB) : hors de toute session, avec leur issue, pour le registre hors
    /// session (`sgnb_additions_outside_session`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sgnb_additions_outside_session: Vec<SgnbAdditionOutsideSession>,
    /// 0.5.57 (Analyzer 2.67.14, cœur 7629103213) — les `SgNBAdditionRequest`
    /// non rattachés de raison `SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT`
    /// (comptés dans la trace `PARTIAL`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sgnb_addition_without_unique_context_event_ids: Vec<String>,
    pub duplicate_observations: Vec<String>,
    pub event_accounting: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LteTunnelCounters {
    pub teid: String,
    pub uplink_packets: usize,
    pub downlink_packets: usize,
    pub unknown_direction_packets: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LteSession {
    pub session_id: String,
    pub technology: String,
    pub ue_pseudonym: String,
    pub enb_ue_s1ap_id: Option<String>,
    pub mme_ue_s1ap_id: Option<String>,
    pub eps_bearer_ids: Vec<String>,
    pub s11_f_teids: Vec<String>,
    pub tunnels: Vec<LteTunnelCounters>,
    pub procedures: Vec<String>,
    pub interfaces: Vec<String>,
    pub state: String,
    pub start_timestamp_ns: i128,
    pub end_timestamp_ns: i128,
    pub duration_ns: i128,
    pub event_ids: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug)]
struct LteContext<'a> {
    capture_id: String,
    enb: Option<String>,
    mme: Option<String>,
    s1_events: Vec<&'a EventRecord>,
    pseudonym: Option<String>,
    erab_teids: BTreeSet<String>,
    s11_events: Vec<&'a EventRecord>,
    s1u_events: Vec<&'a EventRecord>,
    s5c_events: Vec<&'a EventRecord>,
    s5u_events: Vec<&'a EventRecord>,
    sxab_events: Vec<&'a EventRecord>,
    s6a_events: Vec<&'a EventRecord>,
}

/// 0.5.45 (Analyzer 2.66.6, cœur OIRAN-POLARIS #14 7609646386 ordre 9 ; audit
/// DEV 7610006399) — un handover donne au même UE un nouvel `enb_ue_s1ap_id`
/// (eNB cible) et garde son `mme_ue_s1ap_id` : avant 0.5.45, chaque côté était
/// une session. Deux contextes de la MÊME capture et du MÊME `mme` fusionnent
/// SEULEMENT si une procédure de handover les enchaîne, en ordre canonique
/// `(capture_id, seq)` (jamais `ts`) :
/// - X2 (cœur #14 7610183427) : le `PathSwitchRequest` du contexte cible
///   porte l'IE 88 `source_mme_ue_s1ap_id` (decoder-s1ap 0.7.1) ÉGAL au `mme`
///   de la source, et le MME y répond (`PathSwitchRequestAcknowledge` ou
///   `PathSwitchRequestFailure`, option (a) du cœur 7610825909) avec ce `mme` ;
/// - S1 : le contexte cible contient `HandoverNotify` ; la source contient un
///   `HandoverRequired` antérieur, et un `HandoverRequest` portant ce `mme`
///   tombe entre les deux dans la capture ;
/// - dans les deux cas, la source est encore OUVERTE (aucun
///   `UEContextReleaseComplete`/`Command` avant le PathSwitchRequest ou le
///   HandoverRequired) et UNIQUE (sinon, aucune fusion).
/// Jamais par le `mme` seul : un identifiant réutilisé après libération, sans
/// handover, ne fusionne rien (`4g-mme-id-reuse`). La session fusionnée garde
/// l'`enb` (donc le `session_id`) de la source ; events S1 et TEID E-RAB sont
/// unis.
/// 0.5.53 (Analyzer 2.67.8, cœur OIRAN-POLARIS #14 7623258915) — relie le
/// contexte 5G cible d'un handover N2 à son contexte source, puis les fond.
/// Lien SEULEMENT par la suite, en ordre canonique `(capture_id, seq)` :
/// la source porte `HandoverRequired` (son AMF-UE-NGAP-ID vaut X) ; la cible
/// porte, après lui, `HandoverRequest` avec l'AMF-UE-NGAP-ID X, puis
/// `HandoverNotify`. La source est encore ouverte au `HandoverRequired` (aucun
/// `UEContextRelease*` avant) et UNIQUE au sens des groupes déjà reliés
/// (union-find) ; sinon aucune fusion. Jamais par l'AMF-UE-NGAP-ID seul : un
/// identifiant réutilisé sans cette suite ne relie rien.
fn merge_n2_handover_contexts(
    contexts: &mut Vec<DiscoveredUeContext>,
    event_context: &mut BTreeMap<String, String>,
    event_by_id: &BTreeMap<String, &EventRecord>,
) {
    let events_of = |context: &DiscoveredUeContext| -> Vec<&EventRecord> {
        let mut events: Vec<&EventRecord> = context
            .event_ids
            .iter()
            .filter_map(|id| event_by_id.get(id).copied())
            .filter(|event| protocol_is(event, "NGAP"))
            .collect();
        events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        events
    };
    let per_context: Vec<Vec<&EventRecord>> = contexts.iter().map(events_of).collect();
    fn first<'e>(events: &[&'e EventRecord], name: &str) -> Option<&'e EventRecord> {
        events.iter().find(|event| event.message_name == name).copied()
    }
    // (instant du Notify, cible, sources candidates)
    let mut links = Vec::new();
    for (target, events) in per_context.iter().enumerate() {
        let (Some(request), Some(notify)) = (first(events, "HandoverRequest"), first(events, "HandoverNotify")) else {
            continue;
        };
        let Some(amf) = request.first_identifier("amf_ue_ngap_id") else {
            continue;
        };
        if key_before(&canonical_sort_key(notify), &canonical_sort_key(request)) {
            continue;
        }
        let candidates: Vec<usize> = per_context
            .iter()
            .enumerate()
            .filter(|(index, source)| {
                *index != target
                    && source.iter().any(|required| {
                        required.message_name == "HandoverRequired"
                            && required.first_identifier("amf_ue_ngap_id") == Some(amf)
                            && key_before(&canonical_sort_key(required), &canonical_sort_key(request))
                            && !source.iter().any(|release| {
                                release.message_name.starts_with("UEContextRelease")
                                    && key_before(&canonical_sort_key(release), &canonical_sort_key(required))
                            })
                    })
            })
            .map(|(index, _)| index)
            .collect();
        links.push((canonical_sort_key(notify), target, candidates));
    }
    // 0.5.58 (Analyzer 2.67.19, lot Xn-1, cœur OIRAN-POLARIS #14 7637524716) —
    // continuité à travers un handover Xn, même règle que le X2 de la 2.66.6 :
    // le PathSwitchRequest du contexte cible porte l'IE 100
    // `source_amf_ue_ngap_id` ÉGAL à l'AMF-UE-NGAP-ID X de la source, et l'AMF
    // y répond (Acknowledge ou Failure) avec X, après lui. La source porte X
    // avant le PathSwitchRequest et n'a aucun `UEContextRelease*` avant lui ;
    // elle est UNIQUE au sens des groupes déjà reliés. Jamais par X seul.
    for (target, events) in per_context.iter().enumerate() {
        let Some(switch) = events.iter().find(|event| {
            event.message_name == "PathSwitchRequest" && event.first_identifier("source_amf_ue_ngap_id").is_some()
        }) else {
            continue;
        };
        let amf = switch.first_identifier("source_amf_ue_ngap_id").unwrap_or_default();
        let at = canonical_sort_key(switch);
        let Some(answer) = events.iter().find(|event| {
            matches!(event.message_name.as_str(), "PathSwitchRequestAcknowledge" | "PathSwitchRequestFailure")
                && event.first_identifier("amf_ue_ngap_id") == Some(amf)
                && key_before(&at, &canonical_sort_key(event))
        }) else {
            continue;
        };
        let candidates: Vec<usize> = per_context
            .iter()
            .enumerate()
            .filter(|(index, source)| {
                *index != target
                    && source.iter().any(|known| {
                        known.first_identifier("amf_ue_ngap_id") == Some(amf) && key_before(&canonical_sort_key(known), &at)
                    })
                    && !source.iter().any(|release| {
                        release.message_name.starts_with("UEContextRelease") && key_before(&canonical_sort_key(release), &at)
                    })
            })
            .map(|(index, _)| index)
            .collect();
        links.push((canonical_sort_key(answer), target, candidates));
    }
    links.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parent: Vec<usize> = (0..contexts.len()).collect();
    fn root(parent: &mut [usize], mut index: usize) -> usize {
        while parent[index] != index {
            parent[index] = parent[parent[index]];
            index = parent[index];
        }
        index
    }
    for (_, target, candidates) in links {
        let target_root = root(&mut parent, target);
        let mut groups: Vec<usize> = candidates
            .into_iter()
            .map(|index| root(&mut parent, index))
            .filter(|group| *group != target_root)
            .collect();
        groups.sort_unstable();
        groups.dedup();
        if let [source_root] = groups.as_slice() {
            parent[target_root] = *source_root;
        }
    }
    // Fusion : chaque contexte rejoint la racine de son groupe (la source).
    let roots: Vec<usize> = (0..contexts.len()).map(|index| root(&mut parent, index)).collect();
    let ids: Vec<String> = contexts.iter().map(|context| context.context_id.clone()).collect();
    for index in 0..contexts.len() {
        let group = roots[index];
        if group == index {
            continue;
        }
        let moved = std::mem::take(&mut contexts[index].event_ids);
        let (first, last) = (contexts[index].first_timestamp_ns, contexts[index].last_timestamp_ns);
        for event_id in &moved {
            event_context.insert(event_id.clone(), ids[group].clone());
        }
        let source = &mut contexts[group];
        source.event_ids.extend(moved);
        source.first_timestamp_ns = source.first_timestamp_ns.min(first);
        source.last_timestamp_ns = source.last_timestamp_ns.max(last);
    }
    let mut index = 0;
    contexts.retain(|_| {
        let keep = roots[index] == index;
        index += 1;
        keep
    });
}

/// 0.5.58 (Analyzer 2.67.19, lot Xn-1, cœur OIRAN-POLARIS #14 7637524716) —
/// rattache les messages XnAP d'un handover Xn au contexte 5G de l'UE, comme
/// `attach_x2_events` le fait pour X2 en LTE.
/// - Le `HandoverRequest` porte, dans `UEContextInfoHORequest`, le
///   `ng-c-UE-reference` de l'UE (`xn_amf_ue_ngap_id`, même forme que l'IE 10
///   NGAP). Il rejoint le contexte 5G UNIQUE dont un event NGAP porte cet
///   AMF-UE-NGAP-ID ; dans la même capture, ce contexte doit avoir un event
///   NGAP avant lui et aucun `UEContextRelease*` avant lui. Entre deux
///   captures, seule l'unicité est vérifiée.
/// - Les messages suivants rejoignent le même contexte par la paire d'ID XnAP
///   source / cible dans la MÊME association Xn, en ordre canonique ; la paire
///   est fermée par `UEContextRelease`, `HandoverCancel` ou
///   `HandoverPreparationFailure`.
/// - Jamais par l'ID XnAP seul.
fn attach_xn_events(
    contexts: &mut [DiscoveredUeContext],
    event_context: &mut BTreeMap<String, String>,
    event_by_id: &BTreeMap<String, &EventRecord>,
) {
    let mut xn: Vec<&EventRecord> = event_by_id
        .values()
        .copied()
        .filter(|event| protocol_is(event, "XnAP") && event.interface == "Xn")
        .collect();
    if xn.is_empty() {
        return;
    }
    xn.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
    let ngap_of: Vec<Vec<&EventRecord>> = contexts
        .iter()
        .map(|context| {
            context
                .event_ids
                .iter()
                .filter_map(|id| event_by_id.get(id).copied())
                .filter(|event| protocol_is(event, "NGAP"))
                .collect()
        })
        .collect();
    type Association = (String, String, String);
    let association = |event: &EventRecord| -> Association {
        let (a, b) = (event.source_address.as_str(), event.destination_address.as_str());
        (event.capture_id.clone(), a.min(b).to_owned(), a.max(b).to_owned())
    };
    let mut open: BTreeMap<(Association, String), (usize, Option<String>)> = BTreeMap::new();
    let mut attached: Vec<(usize, String)> = Vec::new();
    for event in xn {
        let Some(source_id) = event.first_identifier("source_ng_ran_ue_xnap_id") else { continue };
        let key = (association(event), source_id.to_owned());
        let owner = if event.message_name == "HandoverRequest" {
            open.remove(&key);
            let Some(amf) = event.first_identifier("xn_amf_ue_ngap_id") else { continue };
            let at = canonical_sort_key(event);
            let owners: Vec<usize> = ngap_of
                .iter()
                .enumerate()
                .filter(|(_, ngap)| {
                    let carries = ngap.iter().any(|known| known.first_identifier("amf_ue_ngap_id") == Some(amf));
                    let same_capture = ngap.iter().any(|known| same_order_scope(known, event));
                    carries
                        && (!same_capture
                            || (ngap.iter().any(|known| key_before(&canonical_sort_key(known), &at))
                                && !ngap.iter().any(|known| {
                                    known.message_name.starts_with("UEContextRelease") && key_before(&canonical_sort_key(known), &at)
                                })))
                })
                .map(|(index, _)| index)
                .collect();
            let [owner] = owners[..] else { continue };
            open.insert(key.clone(), (owner, None));
            owner
        } else {
            let Some((owner, known_target)) = open.get_mut(&key) else { continue };
            match (known_target.as_deref(), event.first_identifier("target_ng_ran_ue_xnap_id")) {
                (Some(known), Some(target)) if known != target => continue,
                (None, Some(target)) => *known_target = Some(target.to_owned()),
                _ => {}
            }
            *owner
        };
        attached.push((owner, event.event_id.clone()));
        if matches!(event.message_name.as_str(), "UEContextRelease" | "HandoverCancel" | "HandoverPreparationFailure") {
            open.remove(&key);
        }
    }
    for (owner, event_id) in attached {
        let context = &mut contexts[owner];
        if !context.event_ids.contains(&event_id) {
            event_context.insert(event_id.clone(), context.context_id.clone());
            context.event_ids.push(event_id);
        }
    }
}

fn merge_lte_handover_contexts<'a>(
    contexts: Vec<LteContext<'a>>,
    lte: &[&'a EventRecord],
) -> Vec<LteContext<'a>> {
    type Key<'k> = CanonicalKey<'k>;
    let first_of = |context: &LteContext<'a>, name: &str| -> Option<Key<'a>> {
        context
            .s1_events
            .iter()
            .filter(|event| event.message_name == name)
            .map(|event| canonical_sort_key(*event))
            .min()
    };
    let start_of = |context: &LteContext<'a>| -> Option<Key<'a>> {
        context.s1_events.iter().map(|event| canonical_sort_key(*event)).min()
    };
    // Un contexte source est encore OUVERT à `at` s'il n'a ni
    // `UEContextReleaseComplete` ni `UEContextReleaseCommand` avant `at` :
    // c'est ce qui protège un identifiant réutilisé après libération.
    let open_at = |context: &LteContext<'a>, at: &Key<'a>| {
        !context.s1_events.iter().any(|event| {
            matches!(event.message_name.as_str(), "UEContextReleaseComplete" | "UEContextReleaseCommand")
                && key_before(&canonical_sort_key(*event), at)
        })
    };
    // Les liens possibles `(instant, cible, sources candidates)`, traités
    // ensuite dans l'ordre canonique : une source doit être UNIQUE au sens des
    // groupes déjà reliés (deux contextes déjà joints par un handover
    // précédent ne sont pas une ambiguïté) ; sinon aucune fusion.
    let mut links: Vec<(Key<'a>, usize, Vec<usize>)> = Vec::new();
    for (target, context) in contexts.iter().enumerate() {
        let Some(mme) = context.mme.as_deref() else { continue };
        let candidates = |at: Key<'a>| {
            contexts
                .iter()
                .enumerate()
                .filter(|(index, other)| {
                    *index != target
                        && other.capture_id == context.capture_id
                        && other.mme.as_deref() == Some(mme)
                        && other.enb != context.enb
                        && start_of(other).is_some_and(|start| key_before(&start, &at))
                        && open_at(other, &at)
                })
                .map(|(index, _)| index)
                .collect::<Vec<_>>()
        };
        // X2 (cœur #14 7610183427 §1, option (a) 7610825909) : le
        // PathSwitchRequest de la cible porte l'IE 88 SourceMME-UE-S1AP-ID ÉGAL
        // au `mme` de la source, et le MME y répond — Acknowledge OU Failure —
        // avec ce même `mme` (un X2 refusé reste un essai du même UE, prouvé
        // par l'IE 88). Le `mme` partagé seul ne suffit pas.
        let x2 = context.s1_events.iter().find_map(|event| {
            (event.message_name == "PathSwitchRequest"
                && event.first_identifier("source_mme_ue_s1ap_id") == Some(mme))
            .then(|| canonical_sort_key(*event))
        });
        let acknowledged = |at: &Key<'a>| {
            context.s1_events.iter().any(|event| {
                matches!(
                    event.message_name.as_str(),
                    "PathSwitchRequestAcknowledge" | "PathSwitchRequestFailure"
                )
                    && event.first_identifier("mme_ue_s1ap_id") == Some(mme)
                    && key_before(at, &canonical_sort_key(*event))
            })
        };
        if let Some(switch) = x2.filter(|switch| acknowledged(switch)) {
            links.push((switch, target, candidates(switch)));
            continue;
        }
        // S1 (§3) : HandoverRequired (source, encore ouverte) →
        // HandoverRequest portant ce `mme` → HandoverNotify (cible).
        if let Some(notify) = first_of(context, "HandoverNotify") {
            let sources: Vec<usize> = candidates(notify)
                .into_iter()
                .filter(|index| {
                    let other = &contexts[*index];
                    other.s1_events.iter().any(|required| {
                        let at = canonical_sort_key(*required);
                        required.message_name == "HandoverRequired"
                            && key_before(&at, &notify)
                            && open_at(other, &at)
                            && lte.iter().any(|event| {
                                event.capture_id == context.capture_id
                                    && event.message_name == "HandoverRequest"
                                    && event.first_identifier("mme_ue_s1ap_id") == Some(mme)
                                    && key_before(&at, &canonical_sort_key(*event))
                                    && key_before(&canonical_sort_key(*event), &notify)
                            })
                    })
                })
                .collect();
            links.push((notify, target, sources));
        }
    }
    if links.is_empty() {
        return contexts;
    }
    // Union des contextes reliés (union-find) : chaque lien de handover joint
    // ses deux contextes, quel que soit son sens. Un aller-retour vers un eNB
    // qui réutilise son identifiant relie deux fois les mêmes contextes, sans
    // effet : aucun contexte n'est perdu. Le représentant d'un groupe est le
    // contexte qui commence le premier (ordre canonique), dont la session garde
    // l'`enb`, donc le `session_id`.
    let mut parent: Vec<usize> = (0..contexts.len()).collect();
    fn find(parent: &mut [usize], mut index: usize) -> usize {
        while parent[index] != index {
            parent[index] = parent[parent[index]];
            index = parent[index];
        }
        index
    }
    let starts: Vec<Option<Key<'a>>> = contexts.iter().map(start_of).collect();
    links.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, target, candidates) in &links {
        let left = find(&mut parent, *target);
        let mut groups: Vec<usize> = candidates.iter().map(|index| find(&mut parent, *index)).collect();
        groups.sort_unstable();
        groups.dedup();
        groups.retain(|group| *group != left);
        let [right] = groups[..] else { continue };
        // Le groupe garde pour racine celui qui commence le premier.
        let (keep, drop) = if (starts[left], left) <= (starts[right], right) { (left, right) } else { (right, left) };
        parent[drop] = keep;
    }
    let roots: Vec<usize> = (0..contexts.len()).map(|index| find(&mut parent, index)).collect();
    let mut merged: BTreeMap<usize, LteContext<'a>> = BTreeMap::new();
    let mut absorbed: Vec<(usize, LteContext<'a>)> = Vec::new();
    for (index, context) in contexts.into_iter().enumerate() {
        if roots[index] == index {
            merged.insert(index, context);
        } else {
            absorbed.push((roots[index], context));
        }
    }
    for (root, context) in absorbed {
        let target = merged.get_mut(&root).expect("a union-find root is its own representative");
        target.s1_events.extend(context.s1_events);
        target.erab_teids.extend(context.erab_teids);
        if target.pseudonym.is_none() {
            target.pseudonym = context.pseudonym;
        }
    }
    let mut out: Vec<LteContext<'a>> = merged.into_values().collect();
    for context in &mut out {
        context.s1_events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        context.s1_events.dedup_by(|a, b| a.event_id == b.event_id);
    }
    out
}

/// 0.5.45 (Analyzer 2.66.6) — un event S1AP qui ne porte que le `mme` (sans
/// `enb`) rejoint le contexte de ce `mme` dans sa capture, après la fusion des
/// handovers.
/// 0.5.46 (Analyzer 2.66.6-b, cœur OIRAN-POLARIS #14 7610825909) — le contexte
/// doit être UNIQUE parmi ceux qui sont commencés et encore OUVERTS à
/// l'instant de l'event (aucun `UEContextReleaseComplete`/`Command` avant lui,
/// en ordre canonique `(capture_id, seq)`) : un `UEContextReleaseCommand` qui ne
/// porte que le `mme` rejoint l'UE qui l'utilise à cet instant, même si le
/// `mme` est réutilisé plus tard par un autre UE. Plusieurs contextes ouverts :
/// ambiguïté, aucun rattachement. Les events sont traités dans l'ordre
/// canonique : un `Command` rattaché ferme son contexte pour les suivants.
fn attach_mme_only_events<'a>(contexts: &mut [LteContext<'a>], lte: &[&'a EventRecord]) {
    for event in lte.iter().copied().filter(|event| {
        protocol_is(event, "S1AP")
            && event.interface == "S1-MME"
            && event.first_identifier("enb_ue_s1ap_id").is_none()
    }) {
        let Some(mme) = event.first_identifier("mme_ue_s1ap_id") else { continue };
        let at = canonical_sort_key(event);
        let owners: Vec<usize> = contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.capture_id == event.capture_id
                    && context.enb.is_some()
                    && context.mme.as_deref() == Some(mme)
                    && context.s1_events.iter().any(|known| key_before(&canonical_sort_key(*known), &at))
                    && !context.s1_events.iter().any(|known| {
                        matches!(known.message_name.as_str(), "UEContextReleaseComplete" | "UEContextReleaseCommand")
                            && key_before(&canonical_sort_key(*known), &at)
                    })
            })
            .map(|(index, _)| index)
            .collect();
        if let [owner] = owners[..] {
            let context = &mut contexts[owner];
            if !context.s1_events.iter().any(|known| known.event_id == event.event_id) {
                context.s1_events.push(event);
                context.s1_events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            }
        }
    }
}

/// 0.5.55 (Analyzer 2.67.12, lot X2-1, cœur OIRAN-POLARIS #14 7626289512) —
/// rattache les messages X2AP d'un handover X2 au contexte LTE de l'UE.
/// - Le `HandoverRequest` porte, dans `UE-ContextInformation`, le
///   `mME-UE-S1AP-ID` de l'UE (`x2_mme_ue_s1ap_id`, même forme que l'IE 0
///   S1AP). Il rejoint le contexte LTE UNIQUE (avec `enb`) de ce `mme` ; si
///   ce contexte est dans la même capture, il doit avoir des events avant le
///   `HandoverRequest` et aucune libération S1 (`UEContextRelease*`) avant
///   lui. Entre deux captures, l'ordre canonique ne s'applique pas : seule
///   l'unicité du `mme` est vérifiée (comme le rattachement S11 par TEID).
/// - Les messages suivants rejoignent le même contexte par la paire Old /
///   New eNB UE X2AP ID dans la MÊME association X2 (capture et paire
///   d'adresses), en ordre canonique `(capture_id, seq)` : la paire est
///   ouverte par ce `HandoverRequest`, le New ID est fixé au premier message
///   qui le porte, et la paire est fermée par `UEContextRelease`,
///   `HandoverCancel` ou `HandoverPreparationFailure`.
/// - Jamais par l'ID X2AP seul : un ID réutilisé par un autre UE n'est
///   rattaché qu'à travers son propre `HandoverRequest`.
/// 0.5.57 (Analyzer 2.67.14) — rend les `SgNBAdditionRequest` avec TEID
/// S1-U sans contexte LTE unique (`SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT`).
fn attach_x2_events<'a>(contexts: &mut [LteContext<'a>], lte: &[&'a EventRecord]) -> Vec<String> {
    let mut without_unique_context = Vec::new();
    type Association = (String, String, String);
    let association = |event: &EventRecord| -> Association {
        let (a, b) = (event.source_address.as_str(), event.destination_address.as_str());
        (event.capture_id.clone(), a.min(b).to_owned(), a.max(b).to_owned())
    };
    let mut open: BTreeMap<(Association, String), (usize, Option<String>)> = BTreeMap::new();
    // 0.5.56 (lot X2-2) — EN-DC : (association, MeNB UE X2AP ID) ->
    // (propriétaire, SgNB UE X2AP ID connu).
    let mut endc: BTreeMap<(Association, String), (usize, Option<String>)> = BTreeMap::new();
    let open_at = |context: &LteContext<'a>, event: &EventRecord| {
        let at = canonical_sort_key(event);
        context.capture_id != event.capture_id
            || (context.s1_events.iter().any(|known| key_before(&canonical_sort_key(*known), &at))
                && !context.s1_events.iter().any(|known| {
                    matches!(known.message_name.as_str(), "UEContextReleaseComplete" | "UEContextReleaseCommand")
                        && key_before(&canonical_sort_key(*known), &at)
                }))
    };
    for event in lte.iter().copied().filter(|event| protocol_is(event, "X2AP") && event.interface == "X2") {
        // 0.5.56 (lot X2-2, cœur OIRAN-POLARIS #14 7628065279) — EN-DC : le
        // `SgNBAdditionRequest` rejoint le contexte LTE UNIQUE dont un TEID
        // E-RAB (`erab_teids`) égale un `s1-UL-GTPtunnelEndpoint` de l'IE
        // 205 (`sgnb_s1_ul_teid`, E-RAB en PDCP au SgNB), ouvert s'il est
        // dans la même capture ; les messages suivants, par la paire MeNB /
        // SgNB UE X2AP ID dans la même association. Jamais par l'ID seul. Une
        // requête sans TEID (PDCP au MeNB) reste hors session
        // (`sgnb_additions_outside_session`).
        if let Some(menb) = event.first_identifier("menb_ue_x2ap_id") {
            let key = (association(event), menb.to_owned());
            let owner = if event.message_name == "SgNBAdditionRequest" {
                endc.remove(&key);
                let teids: BTreeSet<String> =
                    event.identifier_values("sgnb_s1_ul_teid").into_iter().filter_map(normalized_lte_teid).collect();
                if teids.is_empty() {
                    continue;
                }
                let owners: Vec<usize> = contexts
                    .iter()
                    .enumerate()
                    .filter(|(_, context)| {
                        context.enb.is_some()
                            && context.erab_teids.iter().any(|teid| teids.contains(teid))
                            && open_at(context, event)
                    })
                    .map(|(index, _)| index)
                    .collect();
                let [owner] = owners[..] else {
                    without_unique_context.push(event.event_id.clone());
                    continue;
                };
                endc.insert(key.clone(), (owner, None));
                owner
            } else {
                let Some((owner, known_sgnb)) = endc.get_mut(&key) else { continue };
                match (known_sgnb.as_deref(), event.first_identifier("sgnb_ue_x2ap_id")) {
                    (Some(known), Some(sgnb)) if known != sgnb => continue,
                    (None, Some(sgnb)) => *known_sgnb = Some(sgnb.to_owned()),
                    _ => {}
                }
                *owner
            };
            let context = &mut contexts[owner];
            if !context.s1_events.iter().any(|known| known.event_id == event.event_id) {
                context.s1_events.push(event);
                context.s1_events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            }
            if matches!(
                event.message_name.as_str(),
                "SgNBAdditionRequestReject" | "SgNBReleaseRequestAcknowledge" | "SgNBReleaseConfirm"
            ) {
                endc.remove(&key);
            }
            continue;
        }
        let Some(old) = event.first_identifier("old_enb_ue_x2ap_id") else { continue };
        let key = (association(event), old.to_owned());
        let owner = if event.message_name == "HandoverRequest" {
            open.remove(&key);
            let Some(mme) = event.first_identifier("x2_mme_ue_s1ap_id") else { continue };
            let at = canonical_sort_key(event);
            let owners: Vec<usize> = contexts
                .iter()
                .enumerate()
                .filter(|(_, context)| {
                    context.enb.is_some()
                        && context.mme.as_deref() == Some(mme)
                        && (context.capture_id != event.capture_id
                            || (context.s1_events.iter().any(|known| key_before(&canonical_sort_key(*known), &at))
                                && !context.s1_events.iter().any(|known| {
                                    matches!(known.message_name.as_str(), "UEContextReleaseComplete" | "UEContextReleaseCommand")
                                        && key_before(&canonical_sort_key(*known), &at)
                                })))
                })
                .map(|(index, _)| index)
                .collect();
            let [owner] = owners[..] else { continue };
            open.insert(key.clone(), (owner, None));
            owner
        } else {
            let Some((owner, known_new)) = open.get_mut(&key) else { continue };
            match (known_new.as_deref(), event.first_identifier("new_enb_ue_x2ap_id")) {
                (Some(known), Some(new)) if known != new => continue,
                (None, Some(new)) => *known_new = Some(new.to_owned()),
                _ => {}
            }
            *owner
        };
        let context = &mut contexts[owner];
        if !context.s1_events.iter().any(|known| known.event_id == event.event_id) {
            context.s1_events.push(event);
            context.s1_events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        }
        if matches!(event.message_name.as_str(), "UEContextRelease" | "HandoverCancel" | "HandoverPreparationFailure") {
            open.remove(&key);
        }
    }
    without_unique_context
}

fn normalized_lte_teid(value: &str) -> Option<String> {
    let raw = value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches('0');
    let raw = if raw.is_empty() { "0" } else { raw };
    u32::from_str_radix(raw, 16)
        .ok()
        .map(|value| format!("0x{value:x}"))
}

/// 2.7.13: cross-plane S1-MME/S11/S1-U join no longer gates on a
/// timestamp window — that would compare ts across captures, which is
/// forbidden. The join relies entirely on structural keys
/// (MME/eNB-UE-S1AP-ID, E-RAB TEIDs, F-TEID, pseudonym when present).
/// The predicate kept its shape for API compatibility and now accepts
/// any non-empty related set so a context with no S1 anchor is still
/// rejected downstream by the TEID intersection check.
fn within_lte_window(_event: &EventRecord, related: &[&EventRecord]) -> bool {
    !related.is_empty()
}

fn protocol_is(event: &EventRecord, expected: &str) -> bool {
    event.protocol.eq_ignore_ascii_case(expected)
}

fn protocol_is_any(event: &EventRecord, expected: &[&str]) -> bool {
    expected.iter().any(|value| protocol_is(event, value))
}

fn protocol_starts_with(event: &EventRecord, prefix: &str) -> bool {
    event.protocol.get(..prefix.len())
        .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
}

fn same_gtpv2c_transaction(left: &EventRecord, right: &EventRecord) -> bool {
    if !protocol_is(left, "GTPv2-C")
        || !protocol_is(right, "GTPv2-C")
        || left.capture_id != right.capture_id
        || left.first_identifier("gtpv2c_sequence")
            != right.first_identifier("gtpv2c_sequence")
    {
        return false;
    }
    let left_procedure = left
        .message_name
        .trim_end_matches("Request")
        .trim_end_matches("Response");
    let right_procedure = right
        .message_name
        .trim_end_matches("Request")
        .trim_end_matches("Response");
    let same_endpoints = (left.source_address == right.source_address
        && left.destination_address == right.destination_address)
        || (left.source_address == right.destination_address
            && left.destination_address == right.source_address);
    left.first_identifier("gtpv2c_sequence").is_some()
        && left_procedure == right_procedure
        && same_endpoints
}

/// Builds a deterministic LTE preparation view from normalized S1AP/EPS NAS,
/// S11 and S1-U events. It deliberately does not infer UE identity from timing
/// and does not claim an S1AP/S11 bridge until an explicit bearer identifier is
/// emitted by both decoders.
pub fn discover_lte_sessions(events: &[EventRecord]) -> Vec<LteSession> {
    discover_lte(events).0
}

/// 0.5.57 (Analyzer 2.67.14, cœur OIRAN-POLARIS #14 7629103213) — les
/// `SgNBAdditionRequest` X2AP qui portent un TEID S1-U (PDCP au SgNB) mais ne
/// trouvent pas de contexte LTE UNIQUE (aucun, ou plusieurs avec ce TEID) :
/// non rattachés, raison `SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT`. La
/// découverte LTE n'est refaite que si le jeu contient un tel message.
pub fn sgnb_additions_without_unique_context(events: &[EventRecord]) -> Vec<String> {
    let any = events.iter().any(|event| {
        protocol_is(event, "X2AP")
            && event.message_name == "SgNBAdditionRequest"
            && event.first_identifier("sgnb_s1_ul_teid").is_some()
    });
    if any {
        discover_lte(events).1
    } else {
        Vec::new()
    }
}

fn discover_lte(events: &[EventRecord]) -> (Vec<LteSession>, Vec<String>) {
    let mut lte = events
        .iter()
        .filter(|event| {
            matches!(
                event.interface.as_str(),
                "S1-MME" | "S11" | "S1-U" | "S5-C" | "S5-U" | "Sxab" | "S6a"
                    // 0.5.55 (Analyzer 2.67.12, lot X2-1) — X2-C.
                    | "X2"
            )
                && protocol_is_any(event, &[
                    "S1AP", "NAS-EPS-MM", "NAS-EPS-SM", "GTPv2-C",
                    // 0.5.55 — X2AP, rattaché par `attach_x2_events`.
                    "X2AP",
                    "GTP-U", "PFCP", "DIAMETER",
                    // 0.5.49 (Analyzer 2.67.2, Ordre 11) — les flux
                    // utilisateur LTE (S1-U), rattachés par leur `teid`.
                    "N6-FLOW",
                ])
        })
        .collect::<Vec<_>>();
    // 2.7.13: canonical (capture_id, seq, event_id). ts never influences
    // a session-discovery decision.
    lte.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
    // 2.7.15: consolidate S1AP contexts by the structural eNB UE S1AP
    // identity. The pre-2.7.15 code (session-engine/src/lib.rs:313-319)
    // inserted every observed `(capture_id, enb, mme)` triple, so an
    // `InitialUEMessage` event (which carries `enb_ue_s1ap_id` but no
    // `mme_ue_s1ap_id` — the MME has not yet allocated one) created a
    // distinct context from the rest of the exchange. ANR3 observed
    // this on a real P4 import (issue #10 comment 6636015016): a single
    // Attach→Detach flow produced one 24-event session (matching the
    // `(enb, None)` context) and a second 22-event session missing both
    // `InitialUEMessage` and the NAS `Attach Request` child, matching
    // `(enb, Some(mme))`. The consolidation groups S1AP events by
    // `(capture_id, enb)`, resolves the canonical set of `mme` values
    // observed on that enb, and emits one context per `(enb, mme)` only
    // when the mme is actually assigned. A context with `mme=None` is
    // retained only when NO S1AP event on that enb ever carried a mme
    // identifier (fully anonymous exchange). Two distinct UEs — with
    // distinct `enb_ue_s1ap_id` values — still yield two contexts.
    let mut mme_by_enb: BTreeMap<(String, Option<String>), BTreeSet<String>> = BTreeMap::new();
    for event in lte.iter().filter(|event| protocol_is(event, "S1AP")) {
        let enb = event.first_identifier("enb_ue_s1ap_id").map(str::to_owned);
        let mme = event.first_identifier("mme_ue_s1ap_id").map(str::to_owned);
        if enb.is_none() && mme.is_none() {
            continue;
        }
        let entry = mme_by_enb
            .entry((event.capture_id.clone(), enb))
            .or_default();
        if let Some(value) = mme {
            entry.insert(value);
        }
    }
    // 0.5.45 (Analyzer 2.66.6) — un `mme` déjà porté par un contexte AVEC
    // `enb` dans la capture n'ouvre pas en plus un contexte sans `enb` : les
    // messages qui ne portent que le `mme` (HandoverRequest, …) ouvraient une
    // session de plus par UE, qui admettait tous les events de ce `mme` et
    // rendait ambiguë la source d'un handover S1. Ils sont rattachés après
    // la fusion (`attach_mme_only_events`). Un échange sans aucun `enb` garde
    // son contexte comme avant.
    let mme_with_enb: BTreeSet<(String, String)> = mme_by_enb
        .iter()
        .filter(|((_, enb), _)| enb.is_some())
        .flat_map(|((capture_id, _), mme_values)| {
            mme_values.iter().map(move |mme| (capture_id.clone(), mme.clone()))
        })
        .collect();
    let mut contexts: BTreeSet<(String, Option<String>, Option<String>)> = BTreeSet::new();
    for ((capture_id, enb), mme_values) in mme_by_enb {
        if mme_values.is_empty() {
            contexts.insert((capture_id, enb, None));
        } else {
            for mme in mme_values {
                if enb.is_none() && mme_with_enb.contains(&(capture_id.clone(), mme.clone())) {
                    continue;
                }
                contexts.insert((capture_id.clone(), enb.clone(), Some(mme)));
            }
        }
    }
    let lte_contexts = contexts
        .into_iter()
        .map(|(capture_id, enb, mme)| {
            // 2.7.15: structural match. The enb check is strict. The mme
            // check accepts an event with no `mme_ue_s1ap_id` (e.g. the
            // InitialUEMessage and the NAS Attach Request child it
            // envelopes, which the MME has not yet assigned a mme id to)
            // as long as the enb matches; otherwise the mme values must
            // be equal. If the enclosing context was built with mme=None
            // (no mme was ever observed for that enb), any event sharing
            // the enb is admitted.
            let matches_context = |event: &&EventRecord| {
                if event.capture_id != capture_id || event.interface != "S1-MME" {
                    return false;
                }
                let enb_ok = match (enb.as_deref(), event.first_identifier("enb_ue_s1ap_id")) {
                    (Some(ctx_enb), Some(evt_enb)) => ctx_enb == evt_enb,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if !enb_ok {
                    return false;
                }
                match (mme.as_deref(), event.first_identifier("mme_ue_s1ap_id")) {
                    (Some(ctx_mme), Some(evt_mme)) => ctx_mme == evt_mme,
                    (Some(_), None) => true,
                    (None, _) => true,
                }
            };
            let s1_events = lte
                .iter()
                .copied()
                .filter(matches_context)
                .collect::<Vec<_>>();
            let pseudonym = s1_events
                .iter()
                .find_map(|event| lte_subscriber_pseudonym(event))
                .map(str::to_owned);
            let erab_teids = s1_events
                .iter()
                .flat_map(|event| event.identifier_values("erab_teid"))
                .filter_map(normalized_lte_teid)
                .collect();
            LteContext {
                capture_id,
                enb,
                mme,
                s1_events,
                pseudonym,
                erab_teids,
                s11_events: Vec::new(),
                s1u_events: Vec::new(),
                s5c_events: Vec::new(),
                s5u_events: Vec::new(),
                sxab_events: Vec::new(),
                s6a_events: Vec::new(),
            }
        })
        .collect::<Vec<_>>();
    // 0.5.45 (Analyzer 2.66.6, cœur OIRAN-POLARIS #14 7609646386 ordre 9) —
    // continuité d'un UE à travers un handover : voir
    // `merge_lte_handover_contexts`. Avant le rattachement S11, pour que les
    // TEID E-RAB des deux côtés du handover soient ceux d'une seule session.
    let mut lte_contexts = merge_lte_handover_contexts(lte_contexts, &lte);
    attach_mme_only_events(&mut lte_contexts, &lte);
    // 0.5.55 (Analyzer 2.67.12, lot X2-1) — les messages X2AP du handover X2,
    // après la fusion source + cible (2.66.6) : voir `attach_x2_events`.
    let sgnb_without_unique_context = attach_x2_events(&mut lte_contexts, &lte);

    // An S11 event crosses capture provenance when its bearer TEID set
    // uniquely matches one S1 context's E-RAB TEIDs inside the cross-plane
    // window. The opaque subscriber pseudonym, when present on both sides,
    // must agree; when either side has no subscriber identifier the TEID
    // match alone is the bridge (2.7.6: imports can run without any IMSI
    // anywhere in the trace, so correlation MUST fall back to structural
    // keys — see `s1_s11_s1u_correlate_by_teid_without_any_subscriber_identifier`).
    for event in lte.iter().copied().filter(|event| event.interface == "S11") {
        let event_teids = ["f_teid", "bearer_f_teid"]
            .into_iter()
            .flat_map(|name| event.identifier_values(name))
            .filter_map(normalized_lte_teid)
            .collect::<BTreeSet<_>>();
        if event_teids.is_empty() {
            continue;
        }
        let event_pseudonym = lte_subscriber_pseudonym(event);
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                let exact_pseudonym = matches!(
                    (context.pseudonym.as_deref(), event_pseudonym),
                    (Some(context_pseudonym), Some(event_pseudonym))
                        if context_pseudonym == event_pseudonym
                );
                let exact_bearer = !context.erab_teids.is_disjoint(&event_teids);
                // A subscriber can legitimately have several historical S1
                // contexts in an append-only dataset. When bearer evidence
                // is present it is the session key; the subscriber proof is
                // only a fallback when neither side exposes an E-RAB/F-TEID.
                let context_has_bearer = !context.erab_teids.is_empty();
                (if context_has_bearer && !event_teids.is_empty() {
                    exact_bearer
                } else {
                    exact_pseudonym
                })
                    && within_lte_window(event, &context.s1_events)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s11_events.push(event);
        }
    }

    // 0.5.47 (Analyzer 2.66.6-c, cœur OIRAN-POLARIS #14 7612625591 §3) — un
    // message S11 sans F-TEID (DeleteSessionRequest) est désigné par son TEID
    // d'en-tête : celui que le pair a annoncé comme F-TEID de contrôle dans
    // la CreateSession du contexte (le SGW dans sa CreateSessionResponse pour
    // une requête du MME). Propriétaire UNIQUE, sinon non rattaché. La
    // réponse suit par la règle de transaction ci-dessous.
    for event in lte.iter().copied().filter(|event| event.interface == "S11") {
        if !event.identifier_values("f_teid").is_empty()
            || !event.identifier_values("bearer_f_teid").is_empty()
            || lte_contexts
                .iter()
                .any(|context| context.s11_events.iter().any(|owned| owned.event_id == event.event_id))
        {
            continue;
        }
        let Some(header) = event.first_identifier("gtpv2c_teid").and_then(normalized_lte_teid) else {
            continue;
        };
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s11_events.iter().any(|owned| {
                    owned.message_name.to_ascii_lowercase().replace(' ', "").contains("createsession")
                        && owned
                            .identifier_values("f_teid")
                            .into_iter()
                            .filter_map(normalized_lte_teid)
                            .any(|teid| teid == header)
                })
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s11_events.push(event);
        }
    }

    // 0.5.43 (Analyzer 2.66.3, cœur OIRAN-POLARIS #14 7585466302 §2) — the
    // S11 Create Session Request carries the MME control F-TEID only, never
    // the E-RAB TEID that owns its response: it stayed out of the LTE
    // session. Same companion rule as S5-C below: once one half is uniquely
    // owned, its other half is admitted by the exact GTPv2-C transaction
    // (capture, sequence, procedure, endpoint pair). Structural only.
    for event in lte.iter().copied().filter(|event| event.interface == "S11") {
        if lte_contexts
            .iter()
            .any(|context| context.s11_events.iter().any(|owned| owned.event_id == event.event_id))
        {
            continue;
        }
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context
                    .s11_events
                    .iter()
                    .any(|owned| same_gtpv2c_transaction(event, owned))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s11_events.push(event);
        }
    }

    // 0.5.43 — a rejected Create Session (cause ≥ 64) carries no bearer
    // F-TEID at all: its request is admitted by the S11 control F-TEID
    // (`f_teid`, the MME tunnel of this UE) already owned by exactly one
    // context through an earlier transaction, then its response by the
    // transaction rule above. Bearer F-TEIDs never take part here.
    let control_teids = |event: &EventRecord| {
        event
            .identifier_values("f_teid")
            .into_iter()
            .filter_map(normalized_lte_teid)
            .collect::<BTreeSet<_>>()
    };
    for event in lte.iter().copied().filter(|event| event.interface == "S11") {
        if lte_contexts
            .iter()
            .any(|context| context.s11_events.iter().any(|owned| owned.event_id == event.event_id))
        {
            continue;
        }
        let teids = control_teids(event);
        if teids.is_empty() {
            continue;
        }
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s11_events.iter().any(|owned| {
                    owned.capture_id == event.capture_id && !control_teids(owned).is_disjoint(&teids)
                }) && within_lte_window(event, &context.s1_events)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s11_events.push(event);
        }
    }
    for event in lte.iter().copied().filter(|event| event.interface == "S11") {
        if lte_contexts
            .iter()
            .any(|context| context.s11_events.iter().any(|owned| owned.event_id == event.event_id))
        {
            continue;
        }
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context
                    .s11_events
                    .iter()
                    .any(|owned| same_gtpv2c_transaction(event, owned))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s11_events.push(event);
        }
    }

    // A user-plane TEID is admitted only when the already established
    // S1/S11 chain assigns it to one context. Reused TEIDs stay unmatched.
    for event in lte
        .iter()
        .copied()
        .filter(|event| event.interface == "S1-U")
    {
        let Some(teid) = event.first_identifier("teid").and_then(normalized_lte_teid) else {
            continue;
        };
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s11_events.iter().any(|control| {
                    ["f_teid", "bearer_f_teid"]
                        .into_iter()
                        .flat_map(|name| control.identifier_values(name))
                        .filter_map(normalized_lte_teid)
                        .any(|candidate| candidate == teid)
                }) && within_lte_window(event, &context.s11_events)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s1u_events.push(event);
        }
    }

    // S5-C is owned by the unique S11 context sharing a normalized F-TEID.
    for event in lte.iter().copied().filter(|event| event.interface == "S5-C") {
        let event_teids = ["f_teid", "bearer_f_teid"]
            .into_iter()
            .flat_map(|name| event.identifier_values(name))
            .filter_map(normalized_lte_teid)
            .collect::<BTreeSet<_>>();
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s11_events.iter().any(|control| {
                    ["f_teid", "bearer_f_teid"]
                        .into_iter()
                        .flat_map(|name| control.identifier_values(name))
                        .filter_map(normalized_lte_teid)
                        .any(|teid| event_teids.contains(&teid))
                })
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s5c_events.push(event);
        }
    }

    // A Create Session request and response do not necessarily repeat every
    // U-plane F-TEID. Once one half is uniquely owned through S11, admit its
    // companion only by the exact GTPv2-C transaction key: capture,
    // sequence, procedure and unordered endpoint pair. This is structural;
    // timestamps never participate.
    for event in lte.iter().copied().filter(|event| event.interface == "S5-C") {
        if lte_contexts
            .iter()
            .any(|context| context.s5c_events.iter().any(|owned| owned.event_id == event.event_id))
        {
            continue;
        }
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context
                    .s5c_events
                    .iter()
                    .any(|owned| same_gtpv2c_transaction(event, owned))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s5c_events.push(event);
        }
    }

    // S5-U is owned by the unique S5-C bearer F-TEID.
    for event in lte.iter().copied().filter(|event| event.interface == "S5-U") {
        let Some(teid) = event.first_identifier("teid").and_then(normalized_lte_teid) else {
            continue;
        };
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s5c_events.iter().any(|control| {
                    ["f_teid", "bearer_f_teid"]
                        .into_iter()
                        .flat_map(|name| control.identifier_values(name))
                        .filter_map(normalized_lte_teid)
                        .any(|candidate| candidate == teid)
                })
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s5u_events.push(event);
        }
    }

    // Sxab PFCP is admitted only when one LTE context owns a matching S5-U TEID.
    for event in lte.iter().copied().filter(|event| event.interface == "Sxab") {
        let event_teids = ["teid", "f_teid"]
            .into_iter()
            .flat_map(|name| event.identifier_values(name))
            .filter_map(normalized_lte_teid)
            .collect::<BTreeSet<_>>();
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                context.s5u_events.iter().any(|user| {
                    user.first_identifier("teid")
                        .and_then(normalized_lte_teid)
                        .is_some_and(|teid| event_teids.contains(&teid))
                })
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].sxab_events.push(event);
        }
    }

    // S6a carries no bearer key. Its only admissible bridge is the exact,
    // common-domain subscriber pseudonym. The EPS identity can first appear
    // on GTPv2-C/S11, so compare both the S1 context and its owned S11
    // events. Raw identity is never surfaced.
    for event in lte.iter().copied().filter(|event| event.interface == "S6a") {
        let Some(pseudonym) = lte_subscriber_pseudonym(event) else { continue };
        let has_owned_s11_match = lte_contexts.iter().any(|context| {
            context
                .s11_events
                .iter()
                .filter_map(|control| lte_subscriber_pseudonym(control))
                .any(|control_pseudonym| control_pseudonym == pseudonym)
        });
        let owners = lte_contexts
            .iter()
            .enumerate()
            .filter(|(_, context)| {
                let via_owned_s11 = context
                        .s11_events
                        .iter()
                        .filter_map(|control| lte_subscriber_pseudonym(control))
                        .any(|control_pseudonym| control_pseudonym == pseudonym);
                if has_owned_s11_match {
                    via_owned_s11
                } else {
                    context.pseudonym.as_deref() == Some(pseudonym)
                }
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if let [owner] = owners.as_slice() {
            lte_contexts[*owner].s6a_events.push(event);
        }
    }

    let mut sessions = Vec::new();
    for context in lte_contexts {
        let LteContext {
            capture_id,
            enb,
            mme,
            s1_events,
            pseudonym,
            s11_events: s11,
            s1u_events: s1u,
            s5c_events: s5c,
            s5u_events: s5u,
            sxab_events: sxab,
            s6a_events: s6a,
            ..
        } = context;
        let mut associated = s1_events;
        let ue_pseudonym = pseudonym
            .unwrap_or_else(|| stable_id("LTE-UE", &format!("{capture_id}|{:?}|{:?}", enb, mme)));
        associated.extend(s11.iter().copied());
        let collect_ids = |source: &[&EventRecord], names: &[&str]| {
            source
                .iter()
                .flat_map(|event| {
                    event
                        .identifiers
                        .iter()
                        .filter(|(name, _)| names.contains(&name.as_str()))
                        .map(|(_, value)| value.clone())
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        };
        let eps_bearer_ids =
            collect_ids(&associated, &["eps_bearer_identity", "ebi", "bearer_ebi"]);
        let s11_f_teids = collect_ids(&s11, &["f_teid", "bearer_f_teid"]);
        associated.extend(s1u.iter().copied());
        associated.extend(s5c.iter().copied());
        associated.extend(s5u.iter().copied());
        associated.extend(sxab.iter().copied());
        associated.extend(s6a.iter().copied());
        // 2.7.13: canonical (capture_id, seq, event_id) — associated bundle
        // mixes events from S1-MME, S11 and S1-U captures.
        associated.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        associated.dedup_by(|left, right| left.event_id == right.event_id);
        let mut tunnel_map: BTreeMap<String, LteTunnelCounters> = BTreeMap::new();
        // 0.5.49 — un flux `N6-FLOW` est dans la session, pas dans les
        // compteurs de paquets du tunnel.
        for event in s1u.iter().filter(|event| !protocol_is(event, "N6-FLOW")) {
            let teid = event.first_identifier("teid").unwrap();
            let counters = tunnel_map
                .entry(teid.to_owned())
                .or_insert(LteTunnelCounters {
                    teid: teid.to_owned(),
                    uplink_packets: 0,
                    downlink_packets: 0,
                    unknown_direction_packets: 0,
                    bytes: 0,
                });
            match event.direction.as_str() {
                "UPLINK" | "RAN_TO_CORE" => counters.uplink_packets += 1,
                "DOWNLINK" | "CORE_TO_RAN" => counters.downlink_packets += 1,
                _ => counters.unknown_direction_packets += 1,
            }
            counters.bytes += event
                .packet_references
                .first()
                .map(|packet| u64::from(packet.captured_length))
                .unwrap_or(0);
        }
        let procedures = associated
            .iter()
            .map(|event| event.message_name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let interfaces = associated
            .iter()
            .map(|event| event.interface.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let released = procedures
            .iter()
            .any(|name| name.contains("Detach") || name == "UEContextReleaseComplete");
        let bearer_ready = procedures
            .iter()
            .any(|name| name == "E-RABSetupResponse" || name == "InitialContextSetupResponse");
        let state = if released {
            "RELEASED"
        } else if bearer_ready && !tunnel_map.is_empty() {
            "ACTIVE_WITH_USER_PLANE"
        } else {
            "INCOMPLETE"
        };
        let start_timestamp_ns = associated
            .first()
            .map(|event| event.timestamp_ns)
            .unwrap_or(0);
        let end_timestamp_ns = associated
            .last()
            .map(|event| event.timestamp_ns)
            .unwrap_or(0);
        sessions.push(LteSession {
            session_id: stable_id(
                "lte-session",
                &format!("{capture_id}|{ue_pseudonym}|{:?}|{:?}", enb, mme),
            ),
            technology: "LTE".into(),
            ue_pseudonym,
            enb_ue_s1ap_id: enb,
            mme_ue_s1ap_id: mme,
            eps_bearer_ids,
            s11_f_teids,
            tunnels: tunnel_map.into_values().collect(),
            procedures,
            interfaces,
            state: state.into(),
            start_timestamp_ns,
            end_timestamp_ns,
            duration_ns: end_timestamp_ns.saturating_sub(start_timestamp_ns),
            event_ids: associated
                .iter()
                .map(|event| event.event_id.clone())
                .collect(),
            limitations: vec![
                "Offline synthetic certification only; real LTE evidence requires ANR1".into(),
                "S11 association requires a unique S1 context sharing an opaque pseudonym and E-RAB/F-TEID; S1-U requires a uniquely owned S11 F-TEID".into(),
                "Cross-plane evidence is bounded to 300 seconds and preserves each source capture_id".into(),
                "No timestamp-only S1AP/S11/S1-U identity association is performed".into(),
            ],
        });
    }
    sessions.sort_by(|left, right| left.session_id.cmp(&right.session_id));
    (sessions, sgnb_without_unique_context)
}

pub fn load_jsonl<R: BufRead>(reader: R) -> Result<Vec<EventRecord>, String> {
    let mut events = Vec::new();
    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("line {}: {e}", line_no + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| format!("line {}: invalid JSON: {e}", line_no + 1))?;
        events.push(parse_event(value).map_err(|e| format!("line {}: {e}", line_no + 1))?);
    }
    // 2.21.102 (ordre #9 7045732954) — backfill `stable_event_key` à
    // la LECTURE pour les events stockés qui ne la portent pas (dataset
    // pré-2.21.91 ou JSONL émis avant event-schema 1.6.0). Même formule
    // que `derive_stable_event_key`. Dérivation en ORDRE DE FICHIER
    // (= ordre d'émission du décodeur live), avant `deterministic_sort`
    // pour que les ordinaux coïncident avec ceux de la republication
    // live.
    backfill_stable_event_keys(&mut events);
    deterministic_sort(&mut events);
    Ok(events)
}

/// 2.21.102 (défaut ANR1 #9 7044712668, ordre #9 7045732954) —
/// renseigne `stable_event_key` pour chaque event dont le champ est
/// vide, en conservant intacts ceux qui le portent déjà. Appelé par
/// les lecteurs de JSONL stockés (`load_jsonl`, `load_jsonl_slim`,
/// `load_path_streaming_index`) et par `apps/api::callflow` /
/// `live-probe::callflow_page` pour patcher les callflows persistés
/// AVANT 2.21.91 **sans réécriture disque**.
///
/// La formule et les champs sont identiques à
/// [`event_schema::derive_stable_event_key`] :
/// `{basename}|{iid}|{pkt}|{off}|{protocol}|{ordinal}`. L'ordinal est
/// le rang 0-based dans l'ordre d'émission (= ordre des events dans
/// `oiran_events.jsonl`, qui est l'ordre où le décodeur les a produits).
/// Événement sans `packet_references` : clé laissée vide (écart
/// déclaré OUVERT au caller).
pub fn backfill_stable_event_keys(events: &mut [EventRecord]) {
    // 0.5.27 (POLARIS 2.21.133) — l'ordinal n'est plus le rang de LECTURE.
    // Un stockage trié (fichier trié par `event_id`, callflow dans l'ordre
    // du ladder) mettait un enfant avant son parent une fois sur deux, et
    // la clé dérivée n'égalait alors pas celle du décodeur (55 events sur
    // 522 sur une capture réelle). Les events d'un même paquet sont
    // numérotés dans l'ordre d'émission reconstitué : chaque parent, suivi
    // de ses enfants ; à défaut de parenté, l'ordre de lecture.
    let mut by_packet: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, event) in events.iter().enumerate() {
        if let Some(packet) = event.packet_references.first() {
            by_packet
                .entry(event_schema::packet_lookup_key(
                    &packet.source_file,
                    packet.interface_id,
                    packet.packet_number,
                    packet.byte_offset,
                ))
                .or_default()
                .push(index);
        }
    }
    for members in by_packet.values() {
        let order = event_schema::emission_order(members.len(), |position| {
            let event = &events[members[position]];
            (event.event_id.as_str(), event.parent_event_id.as_deref())
        });
        for (ordinal, position) in order.into_iter().enumerate() {
            let event = &mut events[members[position]];
            if !event.stable_event_key.is_empty() {
                continue;
            }
            let Some(packet) = event.packet_references.first() else {
                continue;
            };
            event.stable_event_key = event_schema::derive_stable_event_key(
                &packet.source_file,
                packet.interface_id,
                packet.packet_number,
                packet.byte_offset,
                &event.protocol,
                ordinal as u32,
            );
        }
    }
}

pub fn load_path(path: &std::path::Path) -> Result<Vec<EventRecord>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    load_jsonl(io::BufReader::new(file))
}

/// Bounded publication-time index. The complete event bodies remain in the
/// JSONL file; RAM contains only the set of event ids plus the latest compact
/// state-changing/correlation observation for each semantic key.
pub struct StreamingEventIndex {
    pub events: Vec<EventRecord>,
    pub event_ids: BTreeSet<String>,
    pub source_event_count: usize,
}

/// Streams a published JSONL without ever materialising the dataset as a
/// `Vec<EventRecord>`. This is the input used by continuous publication for
/// session discovery. Repeated observations with the same protocol state,
/// endpoints and stable identifiers replace one another, leaving one compact
/// representative; full records are reloaded from disk by event id when the
/// corresponding session call flow is written.
pub fn load_path_streaming_index(path: &std::path::Path) -> Result<StreamingEventIndex, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader = io::BufReader::new(file);
    let mut event_ids = BTreeSet::new();
    let mut representatives = BTreeMap::<String, EventRecord>::new();
    let mut source_event_count = 0usize;
    let mut superseded = Vec::new();
    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("line {}: {e}", line_no + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| format!("line {}: invalid JSON: {e}", line_no + 1))?;
        let mut event = parse_event(value).map_err(|e| format!("line {}: {e}", line_no + 1))?;
        source_event_count = source_event_count.saturating_add(1);
        if !event_ids.insert(event.event_id.clone()) {
            continue;
        }
        collect_superseded(&event, &mut superseded);
        compact_publication_event(&mut event);
        let key = publication_semantic_key(&event);
        representatives.insert(key, event);
    }
    let mut events = representatives.into_values().collect::<Vec<_>>();
    drop_superseded(&mut events, &superseded);
    deterministic_sort(&mut events);
    Ok(StreamingEventIndex {
        events,
        event_ids,
        source_event_count,
    })
}

/// 2.9.18-fu3 (devmat, ANR2 #9 comment 6750859966) : variante
/// `BTreeSet<String>`-less pour le pipeline de publication continu.
/// ANR2 a prouvé que `event_ids` à 2 M entrées (≈ 200 MiB) sous
/// `MemoryMax=256 MiB` conduisait à l'OOM. Le caller construit
/// désormais un `SpillingEventIdSet` disk-backed en parallèle de
/// cette fonction.
///
/// Garanties mémoire : identique à `load_path_streaming_index`
/// moins le set d'event_ids ; les représentants compacts
/// (`BTreeMap<key, EventRecord>`) sont les seuls états scalant
/// avec le nombre d'événements sémantiquement uniques.
pub struct StreamingRepresentativesIndex {
    pub events: Vec<EventRecord>,
    pub source_event_count: usize,
    /// 0.5.31 (POLARIS 2.21.154) — jetons d'IMEISV masqué (IE NGAP 34)
    /// relevés sur les events bruts AVANT compaction, qui retire cette IE.
    /// Ils désignent des équipements : la lecture s'en sert pour ne jamais
    /// servir ces jetons sous le nom `subscriber_pseudonym`.
    pub masked_imeisv_tokens: BTreeSet<String>,
    /// 0.5.33 (POLARIS 2.21.155) — jetons de 5G-S-TMSI (IE NGAP 26),
    /// relevés de même avant compaction. Identités TEMPORAIRES : la
    /// lecture les sert sous `s_tmsi_pseudonym`.
    pub s_tmsi_tokens: BTreeSet<String>,
    /// 0.5.34 (POLARIS 2.21.156) — paires d'alias d'abonné prouvées par un
    /// message Diameter (AVP 1 + AVP 701), relevées avant compaction.
    pub subscriber_alias_pairs: BTreeSet<(String, String)>,
    /// 0.5.42 (oiran-api 2.59.26) — vrai si les représentants ont été allégés
    /// (`slim_representative`) : plus de `slim_above` représentants distincts.
    pub slimmed: bool,
}

/// 0.5.31 (POLARIS 2.21.154) — ajoute à `out` les jetons `psn-…` portés
/// par l'IE NGAP 34 (*Masked IMEISV*) d'un event, avant sa compaction.
pub fn collect_masked_imeisv_tokens(event: &EventRecord, out: &mut BTreeSet<String>) {
    collect_ngap_ie_tokens(event, 34, out);
}

/// 0.5.34 (POLARIS 2.21.156, ordre cœur #9 7105668821) — LA SEULE preuve
/// d'équivalence entre deux identités d'abonné : dans UN MÊME message
/// Diameter, une AVP 1 (*User-Name*, sans vendeur : l'IMSI) et une AVP 701
/// (*MSISDN*, vendeur 10415) — TS 29.272, données d'abonnement de cet IMSI.
///
/// Reconnaissance par contenu : le protocole de l'event, l'identifiant de
/// l'IE (= code de l'AVP lu dans le message, `decoder-diameter::emit_avp`)
/// et le jeton `psn-…` de sa valeur ; jamais par nom d'IE. Le vendeur
/// n'est pas recopié dans l'IE : il est vérifié par le décodeur, qui
/// n'émet un pseudonyme que pour les couples exacts `(1, aucun)` et
/// `(701, 10415)` (`decoder-diameter::decode_avp`) ; garde :
/// `only_user_name_without_vendor_and_msisdn_of_vendor_10415_carry_a_pseudonym_2_21_156`.
///
/// Exactement une valeur de chaque côté, distinctes ; sinon aucune paire
/// (plusieurs AVP 1 différentes : rien n'est réuni). Une autre paire
/// n'entre que par un lot, nommée.
pub fn diameter_subscriber_alias_pair(protocol: &str, information_elements: &Value) -> Option<(String, String)> {
    if !protocol.eq_ignore_ascii_case("DIAMETER") {
        return None;
    }
    fn token(value: &str) -> Option<String> {
        let start = value.find("psn-")?;
        let token: String = value[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        (token.len() > 4).then_some(token)
    }
    fn walk(value: &Value, user_names: &mut BTreeSet<String>, msisdns: &mut BTreeSet<String>) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| walk(item, user_names, msisdns)),
            Value::Object(map) => {
                let found = map.get("value").and_then(Value::as_str).and_then(token);
                match (map.get("id").and_then(Value::as_u64), found) {
                    (Some(1), Some(t)) => {
                        user_names.insert(t);
                    }
                    (Some(701), Some(t)) => {
                        msisdns.insert(t);
                    }
                    _ => {}
                }
                map.values().for_each(|item| walk(item, user_names, msisdns));
            }
            _ => {}
        }
    }
    let (mut user_names, mut msisdns) = (BTreeSet::new(), BTreeSet::new());
    walk(information_elements, &mut user_names, &mut msisdns);
    if user_names.len() != 1 || msisdns.len() != 1 {
        return None;
    }
    let user_name = user_names.into_iter().next()?;
    let msisdn = msisdns.into_iter().next()?;
    if user_name == msisdn {
        return None;
    }
    Some(if user_name < msisdn { (user_name, msisdn) } else { (msisdn, user_name) })
}

/// 0.5.34 — relève la paire typée d'un event avant sa compaction.
pub fn collect_subscriber_alias_pairs(event: &EventRecord, out: &mut BTreeSet<(String, String)>) {
    if !protocol_is(event, "DIAMETER") {
        return;
    }
    if let Some(pair) = diameter_subscriber_alias_pair(&event.protocol, &event.information_elements.value()) {
        out.insert(pair);
    }
}

/// 0.5.33 (POLARIS 2.21.155) — ajoute à `out` les jetons `psn-…` portés
/// par l'IE NGAP 26 (*5G-S-TMSI*) d'un event, avant sa compaction.
pub fn collect_s_tmsi_tokens(event: &EventRecord, out: &mut BTreeSet<String>) {
    collect_ngap_ie_tokens(event, 26, out);
}

fn collect_ngap_ie_tokens(event: &EventRecord, ie_id: u64, out: &mut BTreeSet<String>) {
    if !protocol_is(event, "NGAP") {
        return;
    }
    for item in event.information_elements.items() {
        if item.id != Some(ie_id) {
            continue;
        }
        for field in item.value.as_deref().unwrap_or("").split(',') {
            let candidate = field.split_once('=').map(|(_, value)| value).unwrap_or(field).trim();
            if candidate.starts_with("psn-") {
                out.insert(candidate.to_owned());
            }
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct SpilledRepresentative {
    key: String,
    ordinal: u64,
    event: EventRecord,
}

static REPRESENTATIVE_RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 2.21.151 — octets comptés pour une allocation de `capacity` octets
/// demandés : la demande, arrondie au plus petit bloc de l'allocateur,
/// plus son en-tête. Zéro si rien n'est alloué.
fn allocation_bytes(capacity: usize) -> usize {
    if capacity == 0 {
        0
    } else {
        capacity.max(24).saturating_add(16)
    }
}

fn string_heap_bytes(value: &str, capacity: usize) -> usize {
    allocation_bytes(capacity.max(value.len()))
}

/// 2.21.151 — majorant des octets alloués par un arbre JSON. Un objet
/// `serde_json` est un arbre B : un nœud tient onze entrées de 56 octets
/// et peut n'être rempli qu'à moitié ; on compte 160 octets par entrée,
/// et au moins un nœud entier (648) pour un objet non vide.
fn json_heap_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => string_heap_bytes(text, text.capacity()),
        Value::Array(items) => allocation_bytes(items.capacity().saturating_mul(std::mem::size_of::<Value>()))
            .saturating_add(items.iter().map(json_heap_bytes).sum::<usize>()),
        Value::Object(map) => {
            if map.is_empty() {
                return 0;
            }
            let entries = map
                .iter()
                .map(|(key, item)| string_heap_bytes(key, key.capacity()).saturating_add(json_heap_bytes(item)))
                .sum::<usize>();
            entries.saturating_add(map.len().saturating_mul(160).max(648))
        }
    }
}

/// 2.21.151 — majorant des octets alloués sur le tas par un enregistrement
/// retenu (hors sa place dans le tableau `records`, comptée à part). La
/// déstructuration est exhaustive : un champ ajouté à `EventRecord` sans
/// être compté ici ne compile pas.
fn retained_heap_bytes(record: &SpilledRepresentative) -> usize {
    let SpilledRepresentative { key, ordinal: _, event } = record;
    let EventRecord {
        event_id,
        stable_event_key,
        parent_event_id,
        capture_id,
        capture_point_id,
        timestamp,
        timestamp_ns: _,
        raw_ticks: _,
        interface,
        protocol,
        message_name,
        source_address,
        destination_address,
        source_participant,
        destination_participant,
        direction,
        identifiers,
        information_elements,
        decoding_status,
        decoder_name,
        decoder_version,
        raw_payload_reference,
        packet_references,
        errors,
        source_json,
        probe_id,
        probe_type,
        physical_link,
        timestamp_source,
    } = event;
    let text = |value: &String| string_heap_bytes(value, value.capacity());
    let optional = |value: &Option<String>| value.as_ref().map(text).unwrap_or(0);
    let mut bytes = text(key);
    for value in [
        event_id,
        stable_event_key,
        capture_id,
        capture_point_id,
        timestamp,
        interface,
        protocol,
        message_name,
        source_address,
        destination_address,
        source_participant,
        destination_participant,
        direction,
        decoding_status,
        decoder_name,
        decoder_version,
        raw_payload_reference,
    ] {
        bytes = bytes.saturating_add(text(value));
    }
    for value in [parent_event_id, probe_id, probe_type, physical_link, timestamp_source] {
        bytes = bytes.saturating_add(optional(value));
    }
    bytes = bytes.saturating_add(allocation_bytes(
        identifiers.capacity().saturating_mul(std::mem::size_of::<(String, String)>()),
    ));
    for (name, value) in identifiers {
        bytes = bytes.saturating_add(text(name)).saturating_add(text(value));
    }
    bytes = bytes.saturating_add(allocation_bytes(
        packet_references.capacity().saturating_mul(std::mem::size_of::<PacketRef>()),
    ));
    for reference in packet_references {
        bytes = bytes.saturating_add(text(&reference.source_file));
        if let Some(association) = &reference.sctp_association {
            bytes = bytes.saturating_add(allocation_bytes(
                std::mem::size_of::<event_schema::SctpAssociationProvenance>()
                    + 2 * std::mem::size_of::<usize>(),
            )).saturating_add(text(&association.association_id));
        }
    }
    bytes = bytes.saturating_add(allocation_bytes(errors.capacity().saturating_mul(std::mem::size_of::<String>())));
    for error in errors {
        bytes = bytes.saturating_add(text(error));
    }
    bytes
        .saturating_add(information_elements.heap_bytes(json_heap_bytes, allocation_bytes))
        .saturating_add(allocation_bytes(source_json.heap_bytes(json_heap_bytes)))
}

/// 2.21.151 — pour le test du plafond : un allocateur qui compte, par
/// fil, les octets réellement demandés et encore vivants. C'est la mesure
/// indépendante du compteur de production.
#[cfg(test)]
mod test_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
        static BASELINE: Cell<isize> = const { Cell::new(0) };
        static MAX_RUN_BUFFER: Cell<isize> = const { Cell::new(0) };
        static MERGE_START: Cell<isize> = const { Cell::new(0) };
    }

    fn add(delta: isize) {
        let _ = LIVE.try_with(|live| live.set(live.get() + delta));
    }

    pub struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pointer = System.alloc(layout);
            if !pointer.is_null() {
                add(layout.size() as isize);
            }
            pointer
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            System.dealloc(pointer, layout);
            add(-(layout.size() as isize));
        }
        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let moved = System.realloc(pointer, layout, new_size);
            if !moved.is_null() {
                add(new_size as isize - layout.size() as isize);
            }
            moved
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// Les octets demandés et encore vivants de ce fil.
    pub fn live() -> isize {
        LIVE.with(Cell::get)
    }

    /// Début de la passe : les octets vivants du fil à cet instant.
    pub fn start_run_buffer() {
        BASELINE.with(|baseline| baseline.set(LIVE.with(Cell::get)));
    }

    /// Après chaque enregistrement gardé : octets vivants depuis le début.
    pub fn note_run_buffer() {
        let held = LIVE.with(Cell::get) - BASELINE.with(Cell::get);
        MAX_RUN_BUFFER.with(|max| max.set(max.get().max(held)));
    }

    /// Avant la fusion : octets vivants depuis le début de la passe.
    pub fn note_merge_start() {
        MERGE_START.with(|held| held.set(LIVE.with(Cell::get) - BASELINE.with(Cell::get)));
    }

    pub fn merge_start() -> usize {
        MERGE_START.with(Cell::get).max(0) as usize
    }

    pub fn reset_max_run_buffer() {
        MAX_RUN_BUFFER.with(|max| max.set(0));
    }

    pub fn max_run_buffer() -> usize {
        MAX_RUN_BUFFER.with(Cell::get).max(0) as usize
    }
}

fn flush_representative_run(
    staging_dir: &Path,
    run_index: usize,
    records: &mut Vec<SpilledRepresentative>,
) -> Result<PathBuf, String> {
    // 2.21.151 — tri sur place. `sort_by` (stable) alloue un tampon de la
    // moitié du tableau, hors plafond ; `(clé, ordinal)` est unique, donc
    // le tri instable rend exactement le même ordre.
    records.sort_unstable_by(|left, right| {
        left.key
            .cmp(&right.key)
            .then_with(|| left.ordinal.cmp(&right.ordinal))
    });
    let path = staging_dir.join(format!("run-{run_index:06}.jsonl"));
    let file = fs::File::create(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut writer = BufWriter::new(file);
    let mut offset = 0usize;
    while offset < records.len() {
        let key = records[offset].key.clone();
        let mut last = offset;
        while last + 1 < records.len() && records[last + 1].key == key {
            last += 1;
        }
        serde_json::to_writer(&mut writer, &records[last]).map_err(|error| error.to_string())?;
        writer.write_all(b"\n").map_err(|error| error.to_string())?;
        offset = last + 1;
    }
    writer.flush().map_err(|error| error.to_string())?;
    records.clear();
    Ok(path)
}

struct RepresentativeRunReader {
    path: PathBuf,
    lines: io::Lines<BufReader<fs::File>>,
    current: Option<SpilledRepresentative>,
}

impl RepresentativeRunReader {
    fn open(path: PathBuf) -> Result<Self, String> {
        let file = fs::File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut reader = Self {
            path,
            lines: BufReader::new(file).lines(),
            current: None,
        };
        reader.advance()?;
        Ok(reader)
    }

    fn advance(&mut self) -> Result<(), String> {
        self.current = match self.lines.next() {
            Some(Ok(line)) => Some(
                serde_json::from_str(&line)
                    .map_err(|error| format!("{}: {error}", self.path.display()))?,
            ),
            Some(Err(error)) => return Err(format!("{}: {error}", self.path.display())),
            None => None,
        };
        Ok(())
    }
}

/// Disk-backed equivalent of `load_paths_streaming_representatives_with_progress`.
///
/// Input order is recorded as a monotonic ordinal. Each sorted run retains the
/// greatest ordinal for a semantic key; the external merge applies the same
/// rule across runs. This is exactly the legacy BTreeMap `insert` contract:
/// the last observation in manifest/shard order wins. Only `memory_cap_bytes`
/// of serialized run records are accumulated before spilling.
pub fn load_paths_spilling_representatives_with_progress<F>(
    paths: &[PathBuf],
    staging_root: &Path,
    memory_cap_bytes: usize,
    progress: F,
) -> Result<StreamingRepresentativesIndex, String>
where
    F: FnMut(usize, usize),
{
    load_paths_spilling_representatives_slim_above(paths, staging_root, memory_cap_bytes, None, progress)
}

/// 0.5.42 (oiran-api 2.59.26, cœur OIRAN-POLARIS #14 7545444679) — même passe ;
/// avec `slim_above = Some(seuil)`, le nombre de représentants distincts est
/// compté au fil du scan (empreinte 128 bits de la clé sémantique) et, s'il
/// dépasse le seuil, chaque représentant est allégé AU MOMENT où il est créé
/// (`slim_representative`) — l'allègement en place ne rendait aucune page.
/// Si le compte final contredit la décision (collision d'empreinte), la passe
/// est refaite sans allègement : le résultat ne dépend que du vrai compte.
pub fn load_paths_spilling_representatives_slim_above<F>(
    paths: &[PathBuf],
    staging_root: &Path,
    memory_cap_bytes: usize,
    slim_above: Option<usize>,
    mut progress: F,
) -> Result<StreamingRepresentativesIndex, String>
where
    F: FnMut(usize, usize),
{
    let index = load_paths_spilling_representatives_inner(paths, staging_root, memory_cap_bytes, slim_above, &mut progress)?;
    match slim_above {
        Some(limit) if index.slimmed && index.events.len() <= limit => {
            drop(index);
            load_paths_spilling_representatives_inner(paths, staging_root, memory_cap_bytes, None, &mut progress)
        }
        _ => Ok(index),
    }
}

fn load_paths_spilling_representatives_inner(
    paths: &[PathBuf],
    staging_root: &Path,
    memory_cap_bytes: usize,
    slim_above: Option<usize>,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<StreamingRepresentativesIndex, String> {
    if memory_cap_bytes == 0 {
        return Err("representative run memory cap must be greater than zero".into());
    }
    let sequence = REPRESENTATIVE_RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let staging_dir = staging_root.join(format!(
        "representatives-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&staging_dir)
        .map_err(|error| format!("{}: {error}", staging_dir.display()))?;

    #[cfg(test)]
    test_alloc::start_run_buffer();
    let mut records = Vec::<SpilledRepresentative>::new();
    let mut retained_bytes = 0usize;
    let mut masked_imeisv_tokens = BTreeSet::<String>::new();
    let mut s_tmsi_tokens = BTreeSet::<String>::new();
    let mut subscriber_alias_pairs = BTreeSet::<(String, String)>::new();
    let mut run_paths = Vec::<PathBuf>::new();
    let mut source_event_count = 0usize;
    let mut superseded = Vec::new();
    let mut ordinal = 0u64;
    let mut distinct_keys: HashSet<u128> = HashSet::new();
    for path in paths {
        let file = fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        let mut line_no = 0usize;
        let mut consumed_bytes = 0u64;
        let mut advised_bytes = 0u64;
        loop {
            line.clear();
            let read = reader
                .read_line(&mut line)
                .map_err(|error| format!("{} line {}: {error}", path.display(), line_no + 1))?;
            if read == 0 {
                break;
            }
            line_no = line_no.saturating_add(1);
            consumed_bytes = consumed_bytes.saturating_add(read as u64);
            if line.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(&line).map_err(|error| {
                format!("{} line {}: invalid JSON: {error}", path.display(), line_no)
            })?;
            let mut event = parse_event(value)
                .map_err(|error| format!("{} line {}: {error}", path.display(), line_no))?;
            source_event_count = source_event_count.saturating_add(1);
            ordinal = ordinal.saturating_add(1);
            collect_masked_imeisv_tokens(&event, &mut masked_imeisv_tokens);
            collect_s_tmsi_tokens(&event, &mut s_tmsi_tokens);
            collect_subscriber_alias_pairs(&event, &mut subscriber_alias_pairs);
            collect_superseded(&event, &mut superseded);
            compact_publication_event(&mut event);
            let record = SpilledRepresentative {
                key: publication_semantic_key(&event),
                ordinal,
                event,
            };
            if slim_above.is_some() {
                distinct_keys.insert(key_fingerprint(&record.key));
            }
            // 2.21.151 / session-engine 0.5.30 (relecture ANR1 #10
            // 7087035661, FAIL de 2.21.150) — le plafond porte sur la
            // MÉMOIRE retenue, pas sur la longueur du JSON sérialisé.
            // 2.21.150 (comme le code d'avant 2.21.148) comptait
            // `serde_json::to_vec(&record).len()` : un objet JSON de
            // trente octets occupe plusieurs centaines d'octets une fois
            // en arbre. `retained_heap_bytes` majore les octets alloués
            // par l'enregistrement ; s'y ajoute le tableau `records`
            // lui-même, à sa capacité. Garantie, vérifiée par un test qui
            // compte les octets réellement alloués : avant l'écriture
            // d'un passage, la mémoire retenue ne dépasse pas le plafond
            // de plus d'un enregistrement.
            retained_bytes = retained_bytes.saturating_add(retained_heap_bytes(&record));
            records.push(record);
            #[cfg(test)]
            test_alloc::note_run_buffer();
            let buffered = retained_bytes
                .saturating_add(records.capacity().saturating_mul(std::mem::size_of::<SpilledRepresentative>()));
            if buffered >= memory_cap_bytes {
                let path = flush_representative_run(&staging_dir, run_paths.len(), &mut records)?;
                run_paths.push(path);
                retained_bytes = 0;
                // La capacité est rendue : elle compte dans le plafond.
                records = Vec::new();
            }
            if source_event_count % 100_000 == 0 {
                progress(source_event_count, 0);
            }
            if consumed_bytes.saturating_sub(advised_bytes) >= 16 * 1024 * 1024 {
                advise_file_range_no_longer_needed(
                    &file,
                    advised_bytes,
                    consumed_bytes.saturating_sub(advised_bytes),
                );
                advised_bytes = consumed_bytes;
            }
        }
        advise_file_range_no_longer_needed(
            &file,
            advised_bytes,
            consumed_bytes.saturating_sub(advised_bytes),
        );
    }
    if !records.is_empty() {
        let path = flush_representative_run(&staging_dir, run_paths.len(), &mut records)?;
        run_paths.push(path);
    }
    // 0.5.68 (Analyzer 2.67.62) — `flush` vide le tableau mais garde sa
    // capacité : elle restait vivante pendant toute la fusion.
    drop(records);
    #[cfg(test)]
    test_alloc::note_merge_start();

    let mut readers = run_paths
        .iter()
        .cloned()
        .map(RepresentativeRunReader::open)
        .collect::<Result<Vec<_>, _>>()?;
    // 0.5.42 (2.59.26 ; relecture CLAUDE1 7545620132 §2) — réservé d'emblée à
    // une borne haute CALCULÉE : `source_event_count`, le nombre d'events lus
    // (chaque représentant en vient). Plus de recopie du tableau à chaque
    // doublement. Une telle réservation dépasse le seuil `mmap` de la glibc :
    // ses pages jamais écrites ne sont pas résidentes. Le tableau n'est ensuite
    // ni recopié ni `shrink_to_fit` (qui referait une copie complète).
    let slimmed = slim_above.is_some_and(|limit| distinct_keys.len() > limit);
    drop(distinct_keys);
    let mut events = Vec::<EventRecord>::with_capacity(source_event_count);
    loop {
        let Some(next_key) = readers
            .iter()
            .filter_map(|reader| reader.current.as_ref().map(|record| record.key.as_str()))
            .min()
            .map(str::to_owned)
        else {
            break;
        };
        let mut winner: Option<SpilledRepresentative> = None;
        for reader in &mut readers {
            if reader.current.as_ref().is_some_and(|record| record.key == next_key) {
                let candidate = reader.current.take().expect("checked above");
                if winner
                    .as_ref()
                    .is_none_or(|current| candidate.ordinal > current.ordinal)
                {
                    winner = Some(candidate);
                }
                reader.advance()?;
            }
        }
        let mut representative = winner.expect("at least one run owns the minimum key").event;
        if slimmed {
            slim_representative(&mut representative);
        }
        events.push(representative);
        // session-engine 0.5.41 (oiran-api 2.59.24) — la fusion des passages
        // remplit `events` : une trace tous les 100 000 représentants, et
        // juste avant le tri (traces mémoire de la publication).
        if events.len() % 100_000 == 0 {
            progress(source_event_count, events.len());
        }
    }
    progress(source_event_count, events.len());
    drop_superseded(&mut events, &superseded);
    deterministic_sort(&mut events);
    progress(source_event_count, events.len());

    for path in run_paths {
        fs::remove_file(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    fs::remove_dir(&staging_dir)
        .map_err(|error| format!("{}: {error}", staging_dir.display()))?;
    Ok(StreamingRepresentativesIndex {
        events,
        source_event_count,
        masked_imeisv_tokens,
        s_tmsi_tokens,
        subscriber_alias_pairs,
        slimmed,
    })
}

/// 2.21.63 / session-engine 0.5.24 — une publication physique parcourt des
/// centaines de shards immuables. Rendre chaque fichier propre au noyau dès
/// sa dernière ligne évite que leur page cache s'accumule jusqu'à EOF et
/// chevauche les structures de reconstruction.
#[cfg(target_family = "unix")]
fn advise_file_range_no_longer_needed(file: &fs::File, offset: u64, len: u64) {
    use std::os::fd::AsRawFd;

    let _ = unsafe {
        libc::posix_fadvise(
            file.as_raw_fd(),
            offset.min(i64::MAX as u64) as libc::off_t,
            len.min(i64::MAX as u64) as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        )
    };
}

#[cfg(not(target_family = "unix"))]
fn advise_file_range_no_longer_needed(_file: &fs::File, _offset: u64, _len: u64) {}

pub fn load_path_streaming_representatives(
    path: &std::path::Path,
) -> Result<StreamingRepresentativesIndex, String> {
    load_path_streaming_representatives_with_progress(path, |_, _| {})
}

/// Charge les représentants de publication et rend la passe observable sans
/// conserver un second index en mémoire. Le callback reçoit
/// `(événements_lus, représentants_retenus)` tous les 100 000 événements puis
/// une dernière fois à EOF. Il est volontairement synchrone : le caller peut
/// publier une trace RSS/progression sans modifier l'ordre canonique.
pub fn load_path_streaming_representatives_with_progress<F>(
    path: &std::path::Path,
    progress: F,
) -> Result<StreamingRepresentativesIndex, String>
where
    F: FnMut(usize, usize),
{
    load_paths_streaming_representatives_with_progress(&[path.to_path_buf()], progress)
}

/// Stream an immutable-shard dataset without materialising or concatenating
/// its JSONL files. Shards are visited in manifest order; representatives are
/// finally sorted by the canonical event key, never by timestamp.
pub fn load_paths_streaming_representatives_with_progress<F>(
    paths: &[std::path::PathBuf],
    mut progress: F,
) -> Result<StreamingRepresentativesIndex, String>
where
    F: FnMut(usize, usize),
{
    let mut representatives = BTreeMap::<String, EventRecord>::new();
    let mut source_event_count = 0usize;
    let mut masked_imeisv_tokens = BTreeSet::<String>::new();
    let mut s_tmsi_tokens = BTreeSet::<String>::new();
    let mut subscriber_alias_pairs = BTreeSet::<(String, String)>::new();
    let mut superseded = Vec::new();
    for path in paths {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let reader = io::BufReader::new(file);
        for (line_no, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| format!("{} line {}: {e}", path.display(), line_no + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(&line).map_err(|e| {
                format!("{} line {}: invalid JSON: {e}", path.display(), line_no + 1)
            })?;
            let mut event = parse_event(value)
                .map_err(|e| format!("{} line {}: {e}", path.display(), line_no + 1))?;
            source_event_count = source_event_count.saturating_add(1);
            collect_masked_imeisv_tokens(&event, &mut masked_imeisv_tokens);
            collect_s_tmsi_tokens(&event, &mut s_tmsi_tokens);
            collect_subscriber_alias_pairs(&event, &mut subscriber_alias_pairs);
            collect_superseded(&event, &mut superseded);
            compact_publication_event(&mut event);
            let key = publication_semantic_key(&event);
            // A shard list is the logical concatenation of its immutable
            // files. Match the monolithic reader's last-observation-wins
            // contract exactly: retaining the first observation made a
            // historical shard shadow later LTE/5G evidence.
            representatives.insert(key, event);
            if source_event_count % 100_000 == 0 {
                progress(source_event_count, representatives.len());
            }
        }
    }
    progress(source_event_count, representatives.len());
    let mut events = representatives.into_values().collect::<Vec<_>>();
    drop_superseded(&mut events, &superseded);
    deterministic_sort(&mut events);
    Ok(StreamingRepresentativesIndex {
        events,
        source_event_count,
        masked_imeisv_tokens,
        s_tmsi_tokens,
        subscriber_alias_pairs,
        slimmed: false,
    })
}

fn compact_publication_event(event: &mut EventRecord) {
    const STABLE_IDENTIFIERS: &[&str] = &[
        // 0.5.52 (lot Paging) — jeton canonique de 5G-S-TMSI (pseudonyme).
        "s_tmsi_token",
        "enb_ue_s1ap_id",
        "mme_ue_s1ap_id",
        // 0.5.45 (Analyzer 2.66.6) — l'IE 88 d'un PathSwitchRequest (decoder-s1ap
        // 0.7.1) : la continuité X2 la lit après la compaction.
        "source_mme_ue_s1ap_id",
        // 0.5.58 (Analyzer 2.67.19, lot Xn-1) — l'IE 100 NGAP du
        // PathSwitchRequest : la continuité Xn la lit après la compaction.
        "source_amf_ue_ngap_id",
        // 0.5.58 (lot Xn-1) — les clés du rattachement Xn (`attach_xn_events`).
        "source_ng_ran_ue_xnap_id",
        "target_ng_ran_ue_xnap_id",
        "xn_amf_ue_ngap_id",
        // 0.5.55 (Analyzer 2.67.12, lot X2-1) — les clés du rattachement X2
        // (`attach_x2_events`), lues après la compaction.
        "old_enb_ue_x2ap_id",
        "new_enb_ue_x2ap_id",
        "x2_mme_ue_s1ap_id",
        // 0.5.56 (Analyzer 2.67.13, lot X2-2 EN-DC) — et celles de l'EN-DC.
        "menb_ue_x2ap_id",
        "sgnb_ue_x2ap_id",
        "sgnb_s1_ul_teid",
        "erab_teid",
        "f_teid",
        "bearer_f_teid",
        "f_teid_iface",
        "bearer_f_teid_iface",
        "ebi",
        "bearer_ebi",
        "gtpv2c_sequence",
        // 0.5.47 (Analyzer 2.66.6-c, cœur #14 7612625591 §3) — le TEID d'en-tête
        // GTPv2-C (decoder-gtpv2c l'expose déjà) : il désigne la
        // DeleteSessionRequest et la réponse d'une transaction sans F-TEID.
        "gtpv2c_teid",
        "pfcp_sequence",
        "ran_ue_ngap_id",
        "amf_ue_ngap_id",
        "pdu_session_id",
        "dnn",
        "network_instance",
        "snssai",
        "s_nssai",
        "seid",
        "f_seid",
        "pdr_id",
        "far_id",
        "qer_id",
        "teid",
        // 2.21.51 (ANR2 #10 6983842360) — le lookup SBI par tunnel lit
        // `gtp_teid` (n2SmInfo décodé) : la compaction le jetait, donc
        // 0 rattachement par clé exacte sur les représentants publiés.
        "gtp_teid",
        "tunnel_endpoint_ip",
        "tunnel_direction",
        "transport_layer_address",
        "ue_ip",
        "inner_source_ip",
        "inner_destination_ip",
        "qfi",
        "sm_context_reference",
        "subscriber_pseudonym",
        "imsi_pseudonym",
        "tmsi_pseudonym",
        // 0.5.61 (Analyzer 2.67.27, lot 3c, cœur OIRAN-POLARIS #14 7643291063
        // option B) — identités par domaine, gardées à la publication pour le
        // raccord à l'intérieur du moteur (jamais servies par l'API). Les
        // `msisdn_pseudonym` / `imei_pseudonym` du lot 3c-1 (2.67.26) étaient
        // jetés ici : écart du 3c-1, fermé.
        "s_tmsi_pseudonym",
        "masked_imeisv_pseudonym",
        "msisdn_pseudonym",
        "imei_pseudonym",
    ];
    event
        .identifiers
        .retain(|(name, _)| STABLE_IDENTIFIERS.contains(&name.as_str()));
    event.identifiers.sort();
    if protocol_is_any(event, &["PFCP", "NGAP"]) {
        let protocol = event.protocol.clone();
        event.information_elements.modify(|tree| if let Some(items) = tree.as_array_mut() {
            items.retain(|item| {
                // 0.5.43 — les IE lues par le registre restent aussi.
                if is_ledger_ie(&protocol, item) {
                    return true;
                }
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                [
                    "teid",
                    "ipv4",
                    "seid",
                    "pdr",
                    "far",
                    "qer",
                    "network_instance",
                    "dnn",
                    "snssai",
                    "s_nssai",
                ]
                .iter()
                .any(|needle| name.contains(needle) || value.contains(needle))
            });
        });
    } else if event.interface == "N3" && protocol_is(event, "GTP-U") && event.message_name == "G-PDU" {
        event.information_elements.modify(|tree| if let Some(items) = tree.as_array_mut() {
            items.retain(|item| matches!(
                item.get("name").and_then(Value::as_str),
                Some("aggregate_duplex_consistent" | "aggregate_packet_count" |
                     "aggregate_wire_bytes" | "aggregate_first_seen_ns" | "aggregate_last_seen_ns")
            ));
        });
    } else if protocol_is(event, "N6-FLOW") {
        // 0.5.43 — un event N6-FLOW n'a que des comptes, des durées et sa
        // classification (aucun domaine) : tout est lu par le registre.
    } else if is_ledger_protocol(event) {
        let protocol = event.protocol.clone();
        event.information_elements.modify(|tree| if let Some(items) = tree.as_array_mut() {
            items.retain(|item| is_ledger_ie(&protocol, item));
        });
    } else {
        event.information_elements = Value::Array(Vec::new()).into();
    }
    if event.packet_references.len() > 2 {
        let last = event.packet_references.last().cloned();
        event.packet_references.truncate(1);
        if let Some(last) = last {
            if event
                .packet_references
                .first()
                .map_or(true, |first| first.packet_number != last.packet_number)
            {
                event.packet_references.push(last);
            }
        }
    }
    event.timestamp.clear();
    event.decoding_status.clear();
    event.decoder_name.clear();
    event.decoder_version.clear();
    event.raw_payload_reference.clear();
    event.errors.clear();
    // Schema compatibility is checked while the full JSONL is decoded. None
    // of the publication discovery/correlation passes reads it afterwards,
    // whereas retaining one copy per representative keeps a JSON object node,
    // key and value alive for the whole publication. Procedure and SBI stay:
    // both are consumed by downstream discovery/correlation.
    event.source_json.remove_schema_version();
}

/// 0.5.43 (Analyzer 2.66.3, cœur OIRAN-POLARIS #14 7585466302 §2) — les
/// protocoles dont le registre des procédures (`procedure_kpis`) et les
/// causes (`session_filters::extract_event_causes`) lisent des IE.
fn is_ledger_protocol(event: &EventRecord) -> bool {
    protocol_is_any(event, &["S1AP", "GTPv2-C"])
        || protocol_starts_with(event, "NAS-")
}

/// 0.5.43 — une IE lue par le registre ou par les causes, gardée dans le
/// représentant de publication (les callflows LTE, et les 5G sous le seuil
/// en mémoire, sont construits depuis ces représentants). Liste fermée,
/// relevée sur les lecteurs de l'Analyzer 2.66.2 :
/// - toute cause (nom qui finit par `cause`, hors cause d'établissement RRC) ;
/// - NGAP : listes de PDU sessions 55, 58, 71, 72, 74, 75 et 79 (0.5.51 :
///   et 54, 62, 63, 64, 65, 131, modification de session PDU) ;
/// - S1AP : listes d'E-RAB 16, 24, 28, 29 et 48 ;
/// - NAS 5GMM : le type d'enregistrement (`registration_type=`) ;
/// - NAS EMM : le corps du Service Request court.
fn is_ledger_ie(protocol: &str, item: &Value) -> bool {
    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
    let normalized = name.to_ascii_lowercase().replace([' ', '-'], "_");
    if normalized.ends_with("cause") && !normalized.contains("establishment") {
        return true;
    }
    let id = item.get("id").and_then(Value::as_u64);
    let protocol = protocol.to_ascii_uppercase();
    match protocol.as_str() {
        // 0.5.51 (Analyzer 2.67.4, lot NGAP-2) — et les listes de la
        // modification de session PDU, lues par le registre : 54, 62, 63, 64,
        // 65 et 131.
        // 0.5.54 (Analyzer 2.67.9, lot 6, cœur #14 7623258915) — et l'IE
        // 142, volumes du RAT secondaire (EN-DC, NR-DC) du Secondary RAT Data
        // Usage Report : sans elle, la publication les retirait.
        "NGAP" => matches!(id, Some(54 | 55 | 58 | 62 | 63 | 64 | 65 | 71 | 72 | 74 | 75 | 79 | 131 | 142)),
        "S1AP" => matches!(id, Some(16 | 24 | 28 | 29 | 48)),
        "NAS-5GMM" | "NAS-5GS-MM" | "NAS-5GS" => item
            .get("value")
            .and_then(Value::as_str)
            .is_some_and(|value| value.contains("registration_type=")),
        "NAS-EPS-MM" => name == "EPS Service Request body",
        _ => false,
    }
}

fn publication_semantic_key(event: &EventRecord) -> String {
    // 2.11.12: la représentation garde tous les identifiants stables ci-dessus,
    // mais la *clé* ne doit contenir que l'état durable d'une session/tunnel.
    // Les numéros de transaction GTPv2/PFCP et les identifiants PDR/FAR/QER
    // changent à chaque message. Les inclure ici empêchait la compaction et
    // retenait pratiquement tout le JSONL de production sous forme d'objets Rust
    // + String (4,2 GiB anonymes observés avant la phase 01). Ils restent bien
    // présents dans EventRecord pour la découverte/corrélation.
    const SEMANTIC_KEY_IDENTIFIERS: &[&str] = &[
        "enb_ue_s1ap_id",
        "mme_ue_s1ap_id",
        "source_mme_ue_s1ap_id",
        "erab_teid",
        "f_teid",
        "bearer_f_teid",
        "f_teid_iface",
        "bearer_f_teid_iface",
        "ebi",
        "bearer_ebi",
        "ran_ue_ngap_id",
        "amf_ue_ngap_id",
        "pdu_session_id",
        "dnn",
        "network_instance",
        "snssai",
        "s_nssai",
        "seid",
        "f_seid",
        "teid",
        "tunnel_endpoint_ip",
        "tunnel_direction",
        "transport_layer_address",
        "ue_ip",
        "inner_source_ip",
        "inner_destination_ip",
        "qfi",
        "sm_context_reference",
        "subscriber_pseudonym",
        "imsi_pseudonym",
        // 0.5.47 (Analyzer 2.66.6-c) — voir `STABLE_IDENTIFIERS`.
        "gtpv2c_teid",
    ];
    let identifiers = event
        .identifiers
        .iter()
        .filter(|(name, _)| SEMANTIC_KEY_IDENTIFIERS.contains(&name.as_str()))
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("|");
    let tunnel_material = event
        .information_elements
        .items()
        .iter()
        .filter_map(|item| item.value.as_deref())
        .flat_map(|value| value.split(','))
        .filter_map(|part| {
            let (name, value) = part.split_once('=')?;
            let name = name.trim().to_ascii_lowercase();
            [
                "teid",
                "ipv4",
                "seid",
                "network_instance",
                "dnn",
                "snssai",
                "s_nssai",
            ]
            .contains(&name.as_str())
            .then(|| format!("{name}={}", value.trim()))
        })
        .collect::<Vec<String>>()
        .join("|");
    // Setup/establishment messages are procedure occurrences, not periodic
    // state samples. Two packets with the same tunnel/session material are
    // both legitimate (for example a second PDU resource setup in one UE
    // context). Preserve their canonical packet occurrence while keeping
    // high-volume PFCP modifications and GTP-U data compacted.
    //
    // 2.18.3 (ANR1 #10 6898944250) — SBI-HTTP2 ajouté : la clé
    // semantic pré-2.18.3 ne distinguait pas deux opérations SBI
    // consécutives sur la même PDU session (même pseudonyme, même
    // pdu_session_id, même message_name « CreateSMContext » → même
    // clé → `representatives.insert` ne gardait que le dernier).
    // Résultat prod : pour la session `5g-session-99e8a9a6f5a0d5af`,
    // les events SBI étaient PERDUS avant `discover_sessions` →
    // `attach_sbi_to_sessions` avait 0 event SBI à rattacher →
    // callflow `9 N2 / 2 N3 / 8 N4 / 0 SBI` observé par Sadok.
    // Les events SBI sont des procédures (pas des échantillons
    // périodiques comme GTP-U) ; on les préserve tous par
    // `(capture_id, packet_number)`.
    let procedure = event
        .message_name
        .to_ascii_lowercase()
        .replace(' ', "")
        .replace('-', "");
    // 2.21.36 — tout NGAP / NAS est une procédure de signalisation (faible
    // volume) : chaque occurrence est préservée. Avant, deux essais du même
    // UE (mêmes identifiants, mêmes adresses) partageaient une clé et le
    // second écrasait les events N2 du premier (« last observation wins »).
    // 0.5.43 (Analyzer 2.66.3) — de même pour S1AP, le NAS EPS et les flux
    // N6 (un event par flux, borné par `MAX_FLOWS_PER_CAPTURE`) : deux Attach
    // Reject, ou deux flux N6 d'un UE, ne partagent plus un représentant.
    let preserve_occurrence = protocol_is(event, "NGAP")
        || protocol_is_any(event, &["NAS-5GMM", "NAS-5GSM", "NAS-EPS-MM", "NAS-EPS-SM", "S1AP", "N6-FLOW"])
        // 0.5.55 (Analyzer 2.67.12, lot X2-1) — X2AP : procédures du handover
        // X2, Old/New eNB UE X2AP ID réutilisés d'un UE à l'autre ; chaque
        // occurrence est préservée.
        || protocol_is(event, "X2AP")
        // 0.5.58 (Analyzer 2.67.19, lot Xn-1) — de même pour XnAP.
        || protocol_is(event, "XnAP")
        // 0.5.47 (Analyzer 2.66.6-c, audit DEV 7612774557) — TOUT message
        // GTPv2-C hors Echo est une procédure : ModifyBearerResponse,
        // DeleteSessionRequest et DeleteSessionResponse ne portent pas de
        // F-TEID ; avant, toutes celles d'une capture au même `ebi` se
        // repliaient en un représentant, sans être comptées perdues. Les Echo
        // (battements) restent repliés (coût mémoire, 2.11.12).
        || (protocol_is(event, "GTPv2-C") && !procedure.starts_with("echo"))
        || (protocol_is(event, "PFCP") && procedure.contains("sessionestablishment"))
        || protocol_is(event, "SBI-HTTP2");
    let distinct_procedure_occurrence = preserve_occurrence
        .then(|| {
            event.packet_references.first().map_or_else(
                || event.event_id.clone(),
                |packet| format!("{}:{}", event.capture_id, packet.packet_number),
            )
        })
        .unwrap_or_default();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        event.capture_point_id,
        event.interface,
        event.protocol,
        event.message_name,
        event.source_address,
        event.destination_address,
        event.direction,
        event.parent_event_id.as_deref().unwrap_or(""),
        identifiers,
        tunnel_material,
        distinct_procedure_occurrence,
    )
}

/// 2.7.24: like `load_path` but drops `information_elements` for every
/// event whose `protocol` is NOT in the IE-reading set
/// (`PFCP`, `NGAP`). Those two protocols are the only ones whose IEs
/// drive session discovery (`collect_pfcp_tunnels`) and
/// cross-interface correlation (`tunnel_key`/`tunnel_keys` in
/// `correlation-engine`); for everything else the IE tree is a pure
/// render-time payload. Dropping it for N3/GTP-U, SBI, S1AP, GTPv2-C,
/// NAS, etc., halves to triples per-event memory on real datasets
/// where these protocols dominate — the key memory win for 2.7.24.
///
/// The per-session `reconstruct` + `build_callflow` path still needs
/// full IEs; that is done later via `load_events_by_ids` which uses
/// the heavy `load_path` and holds only a few hundred events in RAM
/// at a time.
pub fn load_path_slim(path: &std::path::Path) -> Result<Vec<EventRecord>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    load_jsonl_slim(io::BufReader::new(file))
}

pub fn load_jsonl_slim<R: BufRead>(reader: R) -> Result<Vec<EventRecord>, String> {
    let mut events = Vec::new();
    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("line {}: {e}", line_no + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&line)
            .map_err(|e| format!("line {}: invalid JSON: {e}", line_no + 1))?;
        let mut event =
            parse_event(value).map_err(|e| format!("line {}: {e}", line_no + 1))?;
        if !protocol_is_any(&event, &["PFCP", "NGAP"]) {
            event.information_elements = Value::Array(Vec::new()).into();
        }
        events.push(event);
    }
    // 2.21.102 — même backfill que load_jsonl sur le chemin slim.
    backfill_stable_event_keys(&mut events);
    deterministic_sort(&mut events);
    Ok(events)
}

/// 0.5.66 (Analyzer 2.67.55, cœur OIRAN-POLARIS #14 7668404875) — lecture
/// ALLÉGÉE d'une ligne d'event pour les clés de bout en bout
/// (`correlation_engine::e2e::EventKeyIndex`) : seuls les champs que lisent
/// `event_keys` / `lte_event_keys` sont tenus (identifiant, capture, point de
/// capture, interface, protocole, identifiants de session, nom et valeur de
/// chaque IE, références paquet, sonde) ; les autres champs obligatoires de
/// `parse_event` sont exigés avec le même type mais non gardés. Les champs
/// non lus de l'event rendu sont vides. Une ligne que cette lecture refuse
/// est relue par `load_jsonl` (l'appelant), qui décide comme avant.
pub fn parse_event_for_keys(line: &str) -> Result<EventRecord, String> {
    #[derive(Deserialize)]
    struct Timestamp {
        #[allow(dead_code)]
        seconds: i64,
        #[allow(dead_code)]
        nanoseconds: u64,
        #[allow(dead_code)]
        raw_ticks: u64,
    }
    /// Une IE : seuls `name` et `value` sont gardés, tels quels ; une IE qui
    /// n'est pas un objet n'en garde aucun (`Value::get` rendrait `None`).
    struct NameValue(serde_json::Map<String, Value>);
    impl<'de> Deserialize<'de> for NameValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = NameValue;
                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("an information element")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<NameValue, A::Error> {
                    let mut kept = serde_json::Map::new();
                    while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                        if key == "name" || key == "value" {
                            kept.insert(key.into_owned(), map.next_value::<Value>()?);
                        } else {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(NameValue(kept))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<NameValue, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(NameValue(serde_json::Map::new()))
                }
                fn visit_str<E>(self, _: &str) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
                fn visit_bool<E>(self, _: bool) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
                fn visit_i64<E>(self, _: i64) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
                fn visit_u64<E>(self, _: u64) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
                fn visit_f64<E>(self, _: f64) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
                fn visit_unit<E>(self) -> Result<NameValue, E> { Ok(NameValue(serde_json::Map::new())) }
            }
            deserializer.deserialize_any(Visitor)
        }
    }
    #[derive(Deserialize)]
    struct KeyFields {
        event_id: String,
        /// 0.5.72 (Analyzer 2.67.69, point h) — ordre dans le paquet et
        /// nature d'ouverture / fermeture, lus par le moteur e2e.
        #[serde(default)]
        stable_event_key: String,
        #[serde(default)]
        parent_event_id: Option<String>,
        capture_id: String,
        capture_point_id: String,
        interface: String,
        protocol: String,
        message_name: String,
        #[allow(dead_code)]
        direction: String,
        #[allow(dead_code)]
        decoding_status: String,
        #[allow(dead_code)]
        decoder_name: String,
        #[allow(dead_code)]
        decoder_version: String,
        #[allow(dead_code)]
        raw_payload_reference: String,
        #[allow(dead_code)]
        timestamp: Timestamp,
        #[allow(dead_code)]
        source_endpoint: serde::de::IgnoredAny,
        #[allow(dead_code)]
        destination_endpoint: serde::de::IgnoredAny,
        #[serde(default)]
        session_identifiers: Option<Vec<Value>>,
        #[serde(default)]
        information_elements: Option<Vec<NameValue>>,
        packet_references: Vec<PacketRef>,
        #[serde(default)]
        probe_id: Option<Value>,
    }
    let fields: KeyFields = serde_json::from_str(line).map_err(|error| error.to_string())?;
    let identifiers = fields
        .session_identifiers
        .unwrap_or_default()
        .iter()
        .filter_map(|x| Some((x.get("name")?.as_str()?.to_owned(), x.get("value")?.as_str()?.to_owned())))
        .collect();
    Ok(EventRecord {
        event_id: fields.event_id,
        stable_event_key: fields.stable_event_key,
        parent_event_id: fields.parent_event_id,
        capture_id: fields.capture_id,
        capture_point_id: fields.capture_point_id,
        timestamp: String::new(),
        timestamp_ns: 0,
        raw_ticks: 0,
        interface: fields.interface,
        protocol: fields.protocol,
        message_name: fields.message_name,
        source_address: String::new(),
        destination_address: String::new(),
        source_participant: String::new(),
        destination_participant: String::new(),
        direction: String::new(),
        identifiers,
        information_elements: match fields.information_elements {
            Some(items) => Value::Array(items.into_iter().map(|item| Value::Object(item.0)).collect()),
            None => Value::Array(Vec::new()),
        }
        .into(),
        decoding_status: String::new(),
        decoder_name: String::new(),
        decoder_version: String::new(),
        raw_payload_reference: String::new(),
        packet_references: fields.packet_references,
        errors: Vec::new(),
        source_json: Value::Null.into(),
        probe_id: fields.probe_id.as_ref().and_then(Value::as_str).map(str::to_owned),
        probe_type: None,
        physical_link: None,
        timestamp_source: None,
    })
}

/// 0.5.65 (Analyzer 2.67.49) — public : relecture d'un event complet par position.
pub fn parse_event(v: Value) -> Result<EventRecord, String> {
    // 2.21.148 / session-engine 0.5.28 — les deux sous-arbres les plus
    // lourds d'un event (IE décodés, références de paquet) sont SORTIS de
    // l'arbre lu, au lieu d'être recopiés en profondeur puis jetés avec
    // lui. Même valeur, une allocation complète de moins par event.
    let mut v = v;
    let (owned_information_elements, owned_packet_references) = match v.as_object_mut() {
        Some(map) => (map.remove("information_elements"), map.remove("packet_references")),
        None => (None, None),
    };
    let v = v;
    let string = |path: &[&str]| -> Result<String, String> {
        let mut p = &v;
        for key in path {
            p = p
                .get(*key)
                .ok_or_else(|| format!("missing {}", path.join(".")))?;
        }
        p.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| format!("{} is not a string", path.join(".")))
    };
    let timestamp = v.get("timestamp").ok_or("missing timestamp")?;
    let seconds = timestamp
        .get("seconds")
        .and_then(Value::as_i64)
        .ok_or("missing timestamp.seconds")?;
    let nanos = timestamp
        .get("nanoseconds")
        .and_then(Value::as_u64)
        .ok_or("missing timestamp.nanoseconds")?;
    let raw_ticks = timestamp
        .get("raw_ticks")
        .and_then(Value::as_u64)
        .ok_or("missing timestamp.raw_ticks")?;
    let endpoint = |name: &str| -> Result<(String, String), String> {
        let e = v.get(name).ok_or_else(|| format!("missing {name}"))?;
        Ok((
            e.get("address")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_owned(),
            e.get("network_function")
                .and_then(Value::as_str)
                .unwrap_or("Unknown endpoint")
                .to_owned(),
        ))
    };
    let (source_address, source_participant) = endpoint("source_endpoint")?;
    let (destination_address, destination_participant) = endpoint("destination_endpoint")?;
    let identifiers = v
        .get("session_identifiers")
        .and_then(Value::as_array)
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|x| {
            Some((
                x.get("name")?.as_str()?.to_owned(),
                x.get("value")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    let packet_references: Vec<PacketRef> = serde_json::from_value(
        owned_packet_references.ok_or("missing packet_references")?,
    )
    .map_err(|e| format!("invalid packet_references: {e}"))?;
    let errors = v
        .get("errors")
        .and_then(Value::as_array)
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    // Keep only the top-level fields consumed after normalization. Retaining
    // the complete source JSON duplicated the (potentially large)
    // information-elements tree already stored on EventRecord and caused the
    // continuous importer to exceed its 256 MiB service cgroup while building
    // session/call-flow indexes.
    let mut compact_source = serde_json::Map::new();
    for key in ["schema_version", "procedure"] {
        if let Some(value) = v.get(key) {
            compact_source.insert(key.to_string(), value.clone());
        }
    }
    if v.get("interface").and_then(Value::as_str) == Some("N2")
        && packet_references.first().and_then(|reference| reference.sctp_association.as_ref())
            .is_some_and(|association| association.first_tsn.is_some() && association.last_tsn.is_some())
    {
        if let (Some(source), Some(destination)) = (
            v.pointer("/source_endpoint/port").and_then(Value::as_u64),
            v.pointer("/destination_endpoint/port").and_then(Value::as_u64),
        ) {
            compact_source.insert("sctp_ports".into(), serde_json::json!([source, destination]));
        }
    }
    // Publication only reads these three SBI attributes when proving an SCP
    // forwarded request (correlation-engine::correlate_sbi_routing). Keeping
    // the other eight metadata fields in every SBI representative retained
    // most of the real-lab RSS even though none participates in discovery,
    // correlation or callflow construction.
    if let Some(sbi) = v.get("sbi").and_then(Value::as_object) {
        let mut compact_sbi = serde_json::Map::new();
        for key in ["request_uri", "http_method", "operation"] {
            if let Some(value) = sbi.get(key) {
                compact_sbi.insert(key.to_string(), value.clone());
            }
        }
        if !compact_sbi.is_empty() {
            compact_source.insert("sbi".to_string(), Value::Object(compact_sbi));
        }
    }
    // 2.20.0 — lit les champs multi-sonde optionnels s'ils sont
    // présents dans le JSONL. Absent → None (iso-comportement
    // 2.19.x : rien n'est émis en retour).
    let opt_string = |path: &[&str]| -> Option<String> {
        let mut p = &v;
        for key in path {
            p = p.get(*key)?;
        }
        p.as_str().map(ToOwned::to_owned)
    };
    Ok(EventRecord {
        event_id: string(&["event_id"])?,
        // 2.21.95 — lit `stable_event_key` émis par event-schema 1.6.0.
        // Absent (JSONL pré-2.21.91) → chaîne vide, préservée telle
        // quelle dans la sortie (`skip_serializing_if = "String::is_empty"`
        // côté CallFlowEvent).
        stable_event_key: v
            .get("stable_event_key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        parent_event_id: v
            .get("parent_event_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        capture_id: string(&["capture_id"])?,
        capture_point_id: string(&["capture_point_id"])?,
        timestamp: timestamp
            .get("display")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        timestamp_ns: i128::from(seconds) * 1_000_000_000 + i128::from(nanos),
        raw_ticks,
        interface: string(&["interface"])?,
        protocol: string(&["protocol"])?,
        message_name: string(&["message_name"])?,
        source_address,
        destination_address,
        source_participant,
        destination_participant,
        direction: string(&["direction"])?,
        identifiers,
        information_elements: owned_information_elements.unwrap_or(Value::Array(Vec::new())).into(),
        decoding_status: string(&["decoding_status"])?,
        decoder_name: string(&["decoder_name"])?,
        decoder_version: string(&["decoder_version"])?,
        raw_payload_reference: string(&["raw_payload_reference"])?,
        packet_references,
        errors,
        source_json: Value::Object(compact_source).into(),
        probe_id: opt_string(&["probe_id"]),
        probe_type: opt_string(&["probe_type"]),
        physical_link: opt_string(&["physical_link"]),
        timestamp_source: opt_string(&["timestamp_source"]),
    })
}

/// 2.7.13: the canonical processing order inside OIRAN is
/// `(capture_id, packet_number, event_id)`. The timestamp is NEVER used
/// for a processing decision, and no two events from different captures
/// are compared by `timestamp_ns`. Call flow ladder rendering may, as a
/// presentation step, order events by `timestamp_ns` — see
/// `callflow-schema::build_ladder_records_for_display` for the only
/// place that is allowed to do so, and the explicit comment at that
/// call site.
///
/// 0.5.27 (POLARIS 2.21.133) — ordre DANS un même paquet. Jusqu'ici
/// l'`event_id` départageait seul deux events d'un même paquet. C'est un
/// hachage : entre un message NGAP / S1AP et le NAS qu'il porte, l'ordre
/// était arbitraire (sur une capture réelle à cinq abonnés, 26 enfants
/// sur 58 passaient avant leur parent). Désormais, dans un même paquet :
///   1. parent avant enfant, par structure (`parent_event_id`) ;
///   2. puis l'ordinal d'émission lu en fin de `stable_event_key`
///      (`…|protocole|ordinal`) quand la clé est présente ;
///   3. puis l'`event_id`, comme avant.
/// La clé reste une comparaison de valeurs portées par chaque event :
/// l'ordre est total et ne dépend pas des autres events présents.
///
/// 0.5.59 (Analyzer 2.67.21, lots B1 + B2, cœur OIRAN-POLARIS #14
/// 7640117078 ; audit DEV 7639473075) — la clé commence par `probe_id`
/// (vide pour un event sans sonde) : l'ordre canonique est
/// `(probe_id, capture_id, seq)`. Elle range les events de façon totale et
/// déterministe, mais elle ne dit « avant / après » qu'à l'intérieur d'une
/// même `(probe_id, capture_id)` : `seq` est le numéro du paquet dans SON
/// fichier, et `capture_id` une empreinte. Toute décision d'ordre passe par
/// `key_before`.
///
/// 0.5.60 (Analyzer 2.67.22, lot B5-seq, cœur OIRAN-POLARIS #14
/// 7640568185) — les fichiers TOURNÉS d'une même sonde redeviennent
/// comparables : un event qui porte le nom de son segment dumpcap
/// (`sctp_association.original_segment_name`,
/// `{iface}_{run}_{seq}_{horodatage}.pcapng`, avec `rotation_index` égal au
/// `seq` du nom — posé par l'import continu) a pour portée d'ordre
/// `(probe_id, anneau {iface})`, rangée par `(run, seq, paquet)`. Sinon la
/// portée reste `(probe_id, capture_id)`. Deux sondes ne sont jamais
/// comparables.
pub fn canonical_sort_key<'a>(event: &'a EventRecord) -> CanonicalKey<'a> {
    let probe = event.probe_id.as_deref().unwrap_or("");
    match ring_position(event) {
        Some((ring, run, seq)) => (probe, true, ring, run, seq, event.packet_number(), in_packet_order(event)),
        None => (probe, false, event.capture_id.as_str(), "", 0, event.packet_number(), in_packet_order(event)),
    }
}

/// 0.5.60 — `(probe_id, anneau ?, anneau ou capture_id, run, seq du segment,
/// paquet, ordre dans le paquet)`. Les trois premiers champs sont la portée.
pub type CanonicalKey<'a> = (&'a str, bool, &'a str, &'a str, u64, u64, InPacketOrder<'a>);

/// 0.5.60 — deux events ont-ils la même portée d'ordre (même sonde, même
/// anneau ou même capture) ?
pub fn same_order_scope(a: &EventRecord, b: &EventRecord) -> bool {
    let (left, right) = (canonical_sort_key(a), canonical_sort_key(b));
    (left.0, left.1, left.2) == (right.0, right.1, right.2)
}

/// 0.5.60 — position de l'event dans l'anneau dumpcap de sa sonde :
/// `(iface, run, seq)` lus dans `original_segment_name`, seulement si le
/// `rotation_index` posé à l'import est égal au `seq` du nom.
pub fn ring_position(event: &EventRecord) -> Option<(&str, &str, u64)> {
    let packet = event.packet_references.first()?;
    // 0.5.63 (lot 6a.2) — la provenance SCTP d'abord ; sinon celle du paquet,
    // posée pour tous les protocoles par le décodage d'un segment.
    let (name, rotation) = match packet.sctp_association.as_ref() {
        Some(association) if association.original_segment_name.is_some() => {
            (association.original_segment_name.as_deref()?, association.rotation_index)
        }
        _ => (packet.original_segment_name.as_deref()?, packet.rotation_index),
    };
    let (ring, run, seq) = parse_ring_segment_name(name)?;
    (rotation == Some(seq)).then_some((ring, run, seq))
}

/// 0.5.60 — `{iface}_{YYYYMMDDTHHMMSSZ}_{NNNNN}_{YYYYMMDDHHMMSS}.pcapng`
/// (format de `live-probe::parse_ring_filename`) → `(iface, run, seq)` ;
/// `None` pour tout autre nom.
pub fn parse_ring_segment_name(name: &str) -> Option<(&str, &str, u64)> {
    let file = name.rsplit('/').next()?;
    let stem = file.strip_suffix(".pcapng").or_else(|| file.strip_suffix(".pcap"))?;
    // 0.5.75 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297 point 1) — la
    // forme dumpcap `{préfixe}_{NNNNN}_{AAAAMMJJHHMMSS}` (trois parts
    // exactement, préfixe sans `_`) : anneau = préfixe, `run` vide,
    // `seq` = `NNNNN`. Ordre par numéro de segment, jamais par horodatage.
    if let Some(order) = parse_dumpcap_segment_stem(stem) {
        return Some(order);
    }
    let mut parts = stem.split('_');
    let (ring, run, seq, started) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let run_ok = run.len() == 16
        && digits(&run[0..8])
        && &run[8..9] == "T"
        && digits(&run[9..15])
        && &run[15..16] == "Z";
    if parts.next().is_some() || ring.is_empty() || !run_ok || !digits(seq) || started.len() != 14 || !digits(started) {
        return None;
    }
    Some((ring, run, seq.parse().ok()?))
}

/// 0.5.75 (Analyzer 2.68.1, r297) — `{préfixe}_{NNNNN}_{AAAAMMJJHHMMSS}`
/// → `(préfixe, "", NNNNN)` ; `None` pour toute autre forme.
fn parse_dumpcap_segment_stem(stem: &str) -> Option<(&str, &str, u64)> {
    let mut parts = stem.split('_');
    let (prefix, seq, started) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if parts.next().is_some() || prefix.is_empty() || !digits(seq) || started.len() != 14 || !digits(started) {
        return None;
    }
    Some((prefix, "", seq.parse().ok()?))
}

/// 0.5.59 (lot B1) — `a` précède `b` SEULEMENT s'ils sont dans la même
/// `(probe_id, capture_id)` et que `a` vient avant ; entre deux sondes ou deux
/// captures, l'ordre n'existe pas et la réponse est `false`. Une règle qui
/// exige « X avant Y » ne relie donc jamais deux captures par la comparaison
/// de leurs empreintes ; une règle qui interdit « X avant Y » ne compte que
/// les X de la même capture.
pub fn key_before(a: &CanonicalKey<'_>, b: &CanonicalKey<'_>) -> bool {
    // 0.5.60 — même portée : sonde, nature (anneau / capture) et nom.
    a.0 == b.0 && a.1 == b.1 && a.2 == b.2 && a < b
}

/// 0.5.27 — rang d'un event parmi ceux de son paquet : `(enfant ?,
/// ordinal d'émission, event_id)`. Utilisé par `canonical_sort_key` et
/// par l'ordre d'affichage du ladder (`callflow-schema`).
pub type InPacketOrder<'a> = (bool, u32, &'a str);

pub fn in_packet_order<'a>(event: &'a EventRecord) -> InPacketOrder<'a> {
    (
        event.parent_event_id.is_some(),
        emission_ordinal(&event.stable_event_key),
        event.event_id.as_str(),
    )
}

/// 0.5.27 — ordinal d'émission porté par une `stable_event_key`
/// (`{fichier}|{iid}|{paquet}|{offset}|{protocole}|{ordinal}`).
/// `u32::MAX` si la clé est absente ou mal formée : l'event se range
/// alors après ceux qui en portent une, puis par `event_id`.
pub fn emission_ordinal(stable_event_key: &str) -> u32 {
    stable_event_key
        .rsplit('|')
        .next()
        .and_then(|last| last.parse::<u32>().ok())
        .unwrap_or(u32::MAX)
}

/// 0.5.75 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297, r298) — un NAS qui a
/// attendu sa K_SEAF est republié déchiffré ; son premier event nomme, par
/// cet identifiant, les events de sa copie protégée publiée plus tôt. Les
/// lecteurs ne servent jamais cette copie : tous passent par `hide_superseded`
/// (événements) ou `superseded_ids_of` (valeurs JSON), jamais par une règle à
/// eux.
pub const SUPERSEDES_EVENT_ID: &str = "supersedes_event_id";

/// 0.5.75 — les ID masqués, sous leurs deux formes : celle que porte
/// l'identifiant (ID calculé par le décodeur) et la même portée par la sonde
/// de l'event qui remplace (`event_schema::probe_scoped_event_id`), les deux
/// copies venant de la même sonde.
pub fn superseded_ids_of<'a>(pairs: impl IntoIterator<Item = (Option<&'a str>, &'a str)>) -> HashSet<String> {
    let mut hidden = HashSet::new();
    for (probe, id) in pairs {
        hidden.insert(id.to_owned());
        if let Some(probe) = probe.filter(|probe| !probe.is_empty()) {
            hidden.insert(event_schema::probe_scoped_event_id(id, probe));
        }
    }
    hidden
}

/// 0.5.75 — retire les copies protégées remplacées ; rend leur nombre.
pub fn hide_superseded(events: &mut Vec<EventRecord>) -> usize {
    let hidden = superseded_ids_of(events.iter().flat_map(|event| {
        event.identifier_values(SUPERSEDES_EVENT_ID).into_iter().map(move |id| (event.probe_id.as_deref(), id))
    }));
    if hidden.is_empty() {
        return 0;
    }
    let before = events.len();
    events.retain(|event| !hidden.contains(&event.event_id));
    before - events.len()
}

/// 0.5.75 — relevé, avant tout compactage, des copies qu'un event remplace
/// (sonde de l'event, ID nommé) ; les représentants compactés n'ont plus cet
/// identifiant.
fn collect_superseded(event: &EventRecord, out: &mut Vec<(Option<String>, String)>) {
    for id in event.identifier_values(SUPERSEDES_EVENT_ID) {
        out.push((event.probe_id.clone(), id.to_owned()));
    }
}

/// 0.5.75 — retire des représentants les copies relevées par
/// `collect_superseded`.
fn drop_superseded(events: &mut Vec<EventRecord>, pairs: &[(Option<String>, String)]) {
    if pairs.is_empty() {
        return;
    }
    let hidden = superseded_ids_of(pairs.iter().map(|(probe, id)| (probe.as_deref(), id.as_str())));
    events.retain(|event| !hidden.contains(&event.event_id));
}

pub fn deterministic_sort(events: &mut [EventRecord]) {
    // session-engine 0.5.42 (oiran-api 2.59.26, cœur OIRAN-POLARIS #14
    // 7545444679) — même ordre que `sort_by` (tri STABLE sur la même clé),
    // mais on trie une permutation d'indices : le tri par fusion ne recopie
    // plus n/2 `EventRecord` (688 octets chacun) dans un tampon.
    let order = deterministic_order(events);
    apply_order(events, order);
}

/// 0.5.65 (Analyzer 2.67.49, cœur OIRAN-POLARIS #14 7659934403) — la
/// permutation de `deterministic_sort` : `order[k]` = position d'origine de
/// l'event qui va en `k`. Sert à relire les events complets d'une session
/// dans l'ordre canonique sans les tenir tous en mémoire.
pub fn deterministic_order(events: &[EventRecord]) -> Vec<usize> {
    let keys: Vec<_> = events.iter().map(canonical_sort_key).collect();
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
    order
}

/// Range `events` selon `order` (`order[k]` = position d'origine de
/// l'event qui va en `k`), en place, par échanges.
fn apply_order<T>(items: &mut [T], order: Vec<usize>) {
    let mut target = vec![0usize; order.len()];
    for (position, origin) in order.into_iter().enumerate() {
        target[origin] = position;
    }
    for index in 0..items.len() {
        while target[index] != index {
            let destination = target[index];
            items.swap(index, destination);
            target.swap(index, destination);
        }
    }
}

/// session-engine 0.5.42 (oiran-api 2.59.26) — allège les représentants de
/// publication quand ils partent sur le chemin disque de la phase 10 (au-delà
/// du seuil en mémoire, les callflows sont relus depuis les events complets) :
/// les items d'IE ne gardent que `id`, `name` et `value` — les seules clés lues
/// par la découverte et la corrélation (phases 02 à 08) — et chaque `Vec` est
/// ramené à sa longueur. Rien n'est retiré d'autre.
pub fn slim_representatives_for_disk_path(events: &mut [EventRecord]) {
    events.iter_mut().for_each(slim_representative);
}

/// Un représentant resserré : chaque item d'IE est RECONSTRUIT (nouvelle
/// table au plus juste) avec TOUTES ses clés, et chaque `Vec` est ramené à sa
/// longueur. 2.59.26-r1 (FAIL CLAUDE1 OIRAN-POLARIS #14 7545999799) : le
/// contenu ne change plus du tout — en 2.59.26, `length`, `raw_sha256` et
/// `status` étaient retirés, or les callflows LTE (`offline_lte_callflows`) et
/// runtime (`runtime_pdu_callflow`) des phases 07-08 recopient les IE des
/// représentants dans le JSON publié.
pub fn slim_representative(event: &mut EventRecord) {
    // 0.5.68 (Analyzer 2.67.62) — les IE passent en JSON compact, contenu
    // identique (jusque-là : chaque objet reconstruit au plus juste).
    event.information_elements.compact();
    event.identifiers.shrink_to_fit();
    event.packet_references.shrink_to_fit();
    event.errors.shrink_to_fit();
}

fn key_fingerprint(key: &str) -> u128 {
    let mut hasher = event_schema::Sha256Hasher::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finish_bytes();
    u128::from_be_bytes(digest[..16].try_into().expect("16 bytes"))
}

/// 2.15.0 (ANR1 #10 6883006379) — étend un ensemble d'`event_id`
/// sélectionnés avec les PFCP siblings observés dans la même
/// slice d'events : tout event PFCP qui partage un `pfcp_sequence`
/// ou un `seid`/`f_seid` non nul avec un event déjà dans la
/// sélection est tiré dans la sélection.
///
/// Corrige le défaut mesuré en prod : le `shard JSONL contenait
/// un `PFCP Session Establishment Request` (type 50,
/// `pfcp_sequence=2209`) qui n'était **pas** dans
/// `session.event_ids` (parce que la découverte 5G de la session
/// s'ancre sur N2 et ne connaît pas les SEIDs avant d'avoir vu
/// la Response/Modification), alors que la `Response` et la
/// `Modification` **étaient** dans la sélection. Résultat : la
/// Request disparaissait du callflow côté UI alors que le shard
/// la contenait.
///
/// Les callers doivent passer **tous** les events disponibles
/// au niveau de l'agrégation (la slice non filtrée) et
/// l'ensemble initial `selection`. Le résultat est un nouveau
/// `BTreeSet` qui inclut `selection` + les PFCP siblings. Ordre
/// canonique `(capture_id, packet_number, event_id)` garanti par
/// `canonical_sort_key` / `deterministic_sort` à l'étape
/// `reconstruct` qui suit — aucune décision n'est prise ici en
/// fonction de `timestamp_ns`.
pub fn expand_pfcp_session_members(
    events: &[EventRecord],
    selection: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut known_seqs: BTreeSet<String> = BTreeSet::new();
    let mut known_seids: BTreeSet<String> = BTreeSet::new();
    for event in events {
        if !selection.contains(&event.event_id) {
            continue;
        }
        if !protocol_is(event, "PFCP") {
            continue;
        }
        if let Some(seq) = event.first_identifier("pfcp_sequence") {
            known_seqs.insert(seq.to_owned());
        }
        for name in ["seid", "f_seid"] {
            for v in event.identifier_values(name) {
                if v != "0x0000000000000000" {
                    known_seids.insert(v.to_owned());
                }
            }
        }
    }
    let mut expanded = selection.clone();
    if known_seqs.is_empty() && known_seids.is_empty() {
        return expanded;
    }
    for event in events {
        if expanded.contains(&event.event_id) {
            continue;
        }
        if !protocol_is(event, "PFCP") {
            continue;
        }
        let seq_match = event
            .first_identifier("pfcp_sequence")
            .map(|seq| known_seqs.contains(seq))
            .unwrap_or(false);
        let seid_match = ["seid", "f_seid"].iter().any(|name| {
            event
                .identifier_values(name)
                .into_iter()
                .any(|v| v != "0x0000000000000000" && known_seids.contains(v))
        });
        if seq_match || seid_match {
            expanded.insert(event.event_id.clone());
        }
    }
    expanded
}

pub fn reconstruct(mut events: Vec<EventRecord>, hints: ReconstructionHints) -> Reconstruction {
    deterministic_sort(&mut events);
    let duplicate_event_ids = duplicate_ids(&events);
    let pdu_anchor = events
        .iter()
        .find(|e| protocol_is(e, "NGAP") && e.message_name.contains("PDUSessionResourceSetup"));
    let ran = pdu_anchor
        .and_then(|e| e.first_identifier("ran_ue_ngap_id"))
        .map(ToOwned::to_owned);
    let amf = pdu_anchor
        .and_then(|e| e.first_identifier("amf_ue_ngap_id"))
        .map(ToOwned::to_owned);
    let pdu = pdu_anchor
        .and_then(|e| e.first_identifier("pdu_session_id"))
        .map(ToOwned::to_owned);
    let pseudonym = hints.ue_pseudonym.unwrap_or_else(|| {
        format!(
            "UE-{:08x}",
            stable_hash(format!("{:?}|{:?}", ran, amf).as_bytes()) as u32
        )
    });

    let mut pfcp_sequences = BTreeSet::new();
    let mut seids = BTreeSet::new();
    for e in &events {
        if protocol_is(e, "PFCP")
            && (e.message_name.contains("Session Establishment")
                || e.message_name.contains("Session Modification"))
        {
            if let Some(x) = e.first_identifier("pfcp_sequence") {
                pfcp_sequences.insert(x.to_owned());
            }
            for name in ["seid", "f_seid"] {
                for x in e.identifier_values(name) {
                    if x != "0x0000000000000000" {
                        seids.insert(x.to_owned());
                    }
                }
            }
        }
    }
    let teid_records = collect_pfcp_tunnels(&events);
    let mut association = BTreeMap::new();
    for e in &events {
        let value = if protocol_is(e, "NGAP") {
                let same_ran = ran
                    .as_deref()
                    .map(|x| e.identifier_values("ran_ue_ngap_id").contains(&x))
                    .unwrap_or(false);
                let same_amf = amf
                    .as_deref()
                    .map(|x| e.identifier_values("amf_ue_ngap_id").contains(&x))
                    .unwrap_or(false);
                if same_ran || same_amf {
                    Association::Session
                } else {
                    Association::Background
                }
            } else if protocol_is(e, "PFCP") {
                let session_message = e.message_name.contains("Session Establishment")
                    || e.message_name.contains("Session Modification")
                    || e.message_name.contains("Session Deletion");
                let same_seq = e
                    .first_identifier("pfcp_sequence")
                    .map(|x| pfcp_sequences.contains(x))
                    .unwrap_or(false);
                let same_seid = e
                    .identifiers
                    .iter()
                    .any(|(n, x)| (n == "seid" || n == "f_seid") && seids.contains(x));
                if session_message && (same_seq || same_seid) {
                    Association::Session
                } else {
                    Association::Background
                }
            } else if protocol_is(e, "GTP-U") {
                let teid = e.first_identifier("teid");
                if teid_records.iter().any(|(t, endpoint)| {
                    Some(t.as_str()) == teid
                        && (endpoint.is_none()
                            || endpoint.as_ref() == Some(&e.source_address)
                            || endpoint.as_ref() == Some(&e.destination_address))
                }) {
                    Association::Session
                } else {
                    Association::Unmatched
                }
            } else {
                Association::Unmatched
        };
        association.insert(e.event_id.clone(), value);
    }

    let mut tunnels = Vec::new();
    for (teid, endpoint) in teid_records {
        let matching: Vec<_> = events
            .iter()
            .filter(|e| protocol_is(e, "GTP-U") && e.first_identifier("teid") == Some(&teid))
            .collect();
        if matching.is_empty() {
            continue;
        }
        let direction = matching
            .first()
            .map(|e| e.direction.clone())
            .unwrap_or_else(|| "UNKNOWN".into());
        tunnels.push(GtpuTunnel {
            teid,
            endpoint,
            direction,
            packet_count: matching.len(),
        });
    }
    if tunnels.is_empty() {
        for (teid, direction) in [
            (hints.uplink_teid, "UPLINK"),
            (hints.downlink_teid, "DOWNLINK"),
        ] {
            if let Some(teid) = teid {
                let packet_count = events
                    .iter()
                    .filter(|e| e.first_identifier("teid") == Some(teid.as_str()))
                    .count();
                tunnels.push(GtpuTunnel {
                    teid,
                    endpoint: None,
                    direction: direction.into(),
                    packet_count,
                });
            }
        }
    }
    tunnels.sort_by(|a, b| a.teid.cmp(&b.teid));

    let ids = |name: &str| -> Vec<String> {
        let mut values = BTreeSet::new();
        for e in &events {
            if association.get(&e.event_id) == Some(&Association::Session) {
                for x in e.identifier_values(name) {
                    values.insert(x.to_owned());
                }
            }
        }
        values.into_iter().collect()
    };
    let f_seids = ids("f_seid");
    let has_pdu_response = events
        .iter()
        .any(|e| e.message_name == "PDUSessionResourceSetupResponse");
    let has_user_plane = tunnels.iter().any(|t| t.packet_count > 0);
    Reconstruction {
        session_id: format!(
            "5g-{}-pdu-{}",
            pseudonym,
            pdu.as_deref().unwrap_or("unknown")
        ),
        ue: UeContext {
            pseudonym,
            amf_ue_ngap_id: amf,
            ran_ue_ngap_id: ran,
            pdu_session_id: pdu,
            state: if has_pdu_response && has_user_plane {
                "ACTIVE_WITH_USER_PLANE"
            } else if has_pdu_response {
                "ACTIVE_NO_USER_PLANE_OBSERVED"
            } else {
                "INCOMPLETE"
            }
            .into(),
        },
        pfcp: PfcpSession {
            smf_f_seid: f_seids.first().cloned(),
            upf_f_seid: f_seids.get(1).cloned(),
            pdr_ids: ids("pdr_id"),
            far_ids: ids("far_id"),
            qer_ids: ids("qer_id"),
            state: if events
                .iter()
                .any(|e| e.message_name == "PFCP Session Establishment Response")
            {
                "ESTABLISHED"
            } else {
                "INCOMPLETE"
            }
            .into(),
        },
        tunnels,
        events,
        association,
        duplicate_event_ids,
    }
}

/// Discovers independently scoped UE, PDU, PFCP and GTP-U state without assuming
/// a single subscriber or a single PDU session. The function is deterministic and
/// side-effect free so repeated ingestion of the same observations is idempotent.
pub fn discover_sessions(events: &mut Vec<EventRecord>) -> DiscoveryResult {
    discover_sessions_with_progress(events, &mut |_| {})
}

/// session-engine 0.5.41 (oiran-api 2.59.24, cœur OIRAN-POLARIS #14
/// 7537246301 §2) — même découverte, avec `progress(étape)` appelé à la fin
/// de chaque étape interne, pour les traces mémoire de la publication.
/// Aucun effet sur le résultat.
pub fn discover_sessions_with_progress(
    events: &mut Vec<EventRecord>,
    progress: &mut dyn FnMut(&str),
) -> DiscoveryResult {
    // 0.5.75 (2.68.1, r298) — jamais une copie protégée remplacée.
    hide_superseded(events);
    deterministic_sort(events);
    progress("sorted");
    let duplicate_observations = duplicate_observation_keys(events);
    progress("duplicate-observations");
    let mut seen = HashSet::new();
    events.retain(|event| seen.insert(observation_key(event)));
    progress("deduplicated");

    let mut contexts: Vec<DiscoveredUeContext> = Vec::new();
    let mut event_context: BTreeMap<String, String> = BTreeMap::new();
    let mut generations: BTreeMap<String, u32> = BTreeMap::new();

    for event in events.iter().filter(|event| protocol_is(event, "NGAP")) {
        let ran = event.first_identifier("ran_ue_ngap_id").map(str::to_owned);
        let amf = event.first_identifier("amf_ue_ngap_id").map(str::to_owned);
        if ran.is_none() && amf.is_none() {
            continue;
        }
        let (ran_endpoint, amf_endpoint) = ngap_endpoints(event);
        let association_id = format!(
            "{}:{}:{}",
            event.capture_point_id, ran_endpoint, amf_endpoint
        );
        // 2.21.36 — InitialUEMessage et InitialContextSetupRequest ouvrent
        // une NOUVELLE connexion logique UE (TS 38.413 §8.3.1 / §8.6.1) :
        // ils ne prolongent jamais un contexte déjà établi. Sinon deux essais
        // successifs du même UE, avec identifiants NGAP réutilisés et sans
        // release observée, étaient fusionnés dans la session du premier.
        let opens_new_connection = event.message_name.contains("InitialUEMessage");
        let restarts_context_setup = event.message_name.contains("InitialContextSetupRequest");
        // Le contexte le plus RÉCENT gagne (`rposition`) : après ouverture
        // d'une nouvelle connexion, les messages suivants la prolongent, pas
        // l'ancienne restée non libérée.
        let matching = contexts.iter().rposition(|context| {
            !opens_new_connection
                && !(restarts_context_setup && context.state == "ACTIVE")
                && context.state != "RELEASED"
                && context.association_id == association_id
                && ((ran.is_some() && context.ran_ue_ngap_id == ran)
                    || (amf.is_some() && context.amf_ue_ngap_id == amf))
        });
        let index = if let Some(index) = matching {
            index
        } else {
            let identity = format!(
                "{}|{}|{}",
                association_id,
                ran.as_deref().unwrap_or("unknown"),
                amf.as_deref().unwrap_or("unknown")
            );
            let generation = generations.entry(identity.clone()).or_default();
            *generation += 1;
            let context_id = stable_id("uectx", &format!("{identity}|{generation}"));
            contexts.push(DiscoveredUeContext {
                pseudonym: stable_id("UE", &context_id),
                context_id,
                ran_ue_ngap_id: ran.clone(),
                amf_ue_ngap_id: amf.clone(),
                ran_endpoint: ran_endpoint.clone(),
                amf_endpoint: amf_endpoint.clone(),
                association_id: association_id.clone(),
                lifecycle_generation: *generation,
                state: "OBSERVED".into(),
                first_timestamp_ns: event.timestamp_ns,
                last_timestamp_ns: event.timestamp_ns,
                event_ids: Vec::new(),
            });
            contexts.len() - 1
        };
        let context = &mut contexts[index];
        if context.ran_ue_ngap_id.is_none() {
            context.ran_ue_ngap_id = ran;
        }
        if context.amf_ue_ngap_id.is_none() {
            context.amf_ue_ngap_id = amf;
        }
        context.last_timestamp_ns = event.timestamp_ns;
        context.event_ids.push(event.event_id.clone());
        event_context.insert(event.event_id.clone(), context.context_id.clone());
        if event.message_name.contains("UEContextReleaseComplete") {
            context.state = "RELEASED".into();
        } else if event.message_name.contains("InitialUEMessage") {
            context.state = "REGISTERING".into();
        } else if event.message_name.contains("InitialContextSetupResponse") {
            context.state = "ACTIVE".into();
        }
    }

    progress("ngap-contexts");
    // NAS events are logical children of an NGAP event and inherit the exact UE
    // context of that parent. They never create a context from time proximity.
    // Iterate to resolve a nested 5GSM child whose direct parent is a 5GMM event.
    let mut unresolved_nas = events
        .iter()
        .filter(|event| protocol_is_any(event, &["NAS-5GMM", "NAS-5GSM"]))
        .collect::<Vec<_>>();
    loop {
        let before = unresolved_nas.len();
        unresolved_nas.retain(|event| {
            let Some(parent) = event.parent_event_id.as_ref() else {
                return true;
            };
            let Some(context_id) = event_context.get(parent).cloned() else {
                return true;
            };
            let Some(context) = contexts
                .iter_mut()
                .find(|value| value.context_id == context_id)
            else {
                return true;
            };
            context.last_timestamp_ns = context.last_timestamp_ns.max(event.timestamp_ns);
            context.event_ids.push(event.event_id.clone());
            event_context.insert(event.event_id.clone(), context_id);
            false
        });
        if unresolved_nas.is_empty() || unresolved_nas.len() == before {
            break;
        }
    }

    progress("nas-resolved");
    let event_by_id: BTreeMap<_, _> = events
        .iter()
        .map(|event| (event.event_id.clone(), event))
        .collect();
    progress("event-index");
    // 0.5.52 (Analyzer 2.67.5, lot Paging, cœur OIRAN-POLARIS #14 7621435460,
    // option (d1)) — un Paging NGAP n'a aucun identifiant d'UE NGAP. Il
    // rejoint le contexte 5G dont l'`InitialUEMessage` porte le même jeton
    // canonique de 5G-S-TMSI (`s_tmsi_token`, decoder-ngap 0.12.0) : le
    // premier, en ordre canonique `(capture_id, seq)`, APRÈS le Paging et
    // AVANT le Paging suivant du même jeton. Aucune horloge. Sans réponse :
    // non rattaché, raison `PAGING_WITHOUT_RESPONSE`, listé avec son instant
    // pour le registre hors session (NR-019).
    let mut paging_without_response: Vec<PagingWithoutResponse> = Vec::new();
    {
        let token = |event: &EventRecord| event.first_identifier("s_tmsi_token").map(str::to_owned);
        let mut pagings: Vec<&EventRecord> = events
            .iter()
            .filter(|event| protocol_is(event, "NGAP") && event.message_name == "Paging")
            .collect();
        pagings.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        let mut answers: Vec<&EventRecord> = events
            .iter()
            .filter(|event| {
                protocol_is(event, "NGAP")
                    && event.message_name.split(" · ").any(|part| part == "InitialUEMessage")
                    && token(event).is_some()
            })
            .collect();
        answers.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        for (index, paging) in pagings.iter().enumerate() {
            let owner = token(paging).and_then(|paging_token| {
                let next_paging = pagings[index + 1..]
                    .iter()
                    .find(|other| token(other).as_deref() == Some(paging_token.as_str()));
                answers
                    .iter()
                    .find(|answer| {
                        token(answer).as_deref() == Some(paging_token.as_str())
                            && key_before(&canonical_sort_key(paging), &canonical_sort_key(answer))
                            && next_paging.is_none_or(|next| key_before(&canonical_sort_key(answer), &canonical_sort_key(next)))
                    })
                    .and_then(|answer| event_context.get(&answer.event_id).cloned())
            });
            match owner.and_then(|context_id| contexts.iter_mut().find(|context| context.context_id == context_id)) {
                Some(context) => {
                    context.event_ids.push(paging.event_id.clone());
                    event_context.insert(paging.event_id.clone(), context.context_id.clone());
                }
                None => paging_without_response.push(PagingWithoutResponse {
                    event_id: paging.event_id.clone(),
                    timestamp_ns: paging.timestamp_ns,
                }),
            }
        }
    }
    // 0.5.53 (Analyzer 2.67.8, lot « continuité HO N2 », cœur OIRAN-POLARIS
    // #14 7623258915) — un handover N2 coupe l'UE en deux contextes 5G
    // (source et cible, autre association SCTP, autre RAN-UE-NGAP-ID). Même
    // règle que la 2.66.6 en LTE (`merge_lte_handover_contexts`).
    merge_n2_handover_contexts(&mut contexts, &mut event_context, &event_by_id);
    // 0.5.58 (Analyzer 2.67.19, lot Xn-1) — les messages XnAP du handover Xn,
    // après la fusion source + cible : voir `attach_xn_events`.
    attach_xn_events(&mut contexts, &mut event_context, &event_by_id);
    let mut pdu_sessions = Vec::new();
    // 0.5.48 (Analyzer 2.67.1, lot B1 — cœur OIRAN-POLARIS #14 7615289108,
    // audit DEV 7615119069) : un contexte UE 5G SANS aucune PDU devient une
    // session de signalisation. Avant, ses events comptaient « rattachés »
    // (`event_context`) sans qu'aucune session ne les publie : perte
    // silencieuse. Clé stable `stable_id("5g-signalling", context_id)`,
    // `context_id` étant lui-même stable (identité NGAP + rang de génération
    // du contexte). Ajoutées APRÈS le rattachement SBI, PFCP et GTP-U, et hors
    // des liens de continuité SCTP : les règles des sessions PDU ne changent
    // pas.
    //
    // Option (b) du cœur (7616015300) : une session de signalisation est une
    // TENTATIVE de l'UE — publiée seulement si le contexte a son ouverture
    // (`InitialUEMessage`) dans la capture. Un contexte sans ouverture (fin
    // d'un contexte ouvert avant la capture) n'est pas une session : ses
    // events passent en non rattachés, raison
    // `CONTEXT_OPENED_BEFORE_CAPTURE`.
    let mut signalling_sessions = Vec::new();
    let mut opened_before_capture: Vec<String> = Vec::new();
    let mut procedures = Vec::new();
    // 0.5.70 (Analyzer 2.67.67, cœur #16 7738527956, A) — identités NGAP
    // (association, RAN-UE-NGAP-ID, AMF-UE-NGAP-ID) déjà prises par une
    // session observée : la première de chaque identité, en ordre des
    // contextes, a la clé de l'identité seule (`observed_session_key`).
    let mut observed_identities: HashSet<String> = HashSet::new();
    for context in &contexts {
        let mut pdu_events: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
        let mut context_only = Vec::new();
        for id in &context.event_ids {
            let Some(event) = event_by_id.get(id) else {
                continue;
            };
            if let Some(pdu_id) = event.first_identifier("pdu_session_id") {
                pdu_events.entry(pdu_id.to_owned()).or_default().push(event);
            } else {
                context_only.push(*event);
            }
        }
        procedures.extend(discover_procedures(context, None, &context_only));
        let opened_in_capture = context_only.iter().any(|event| {
            protocol_is(event, "NGAP") && event.message_name.split(" · ").any(|part| part == "InitialUEMessage")
        });
        // 0.5.70 (A) — règle (b) renversée : un contexte sans PDU ni
        // ouverture devient une session `OBSERVED`, `opened_before_capture`,
        // s'il a au moins un message ni d'arrière-plan ni de libération
        // (`Release`). Sinon (fin de contexte seule) : règle (b), non rattaché.
        let observed = pdu_events.is_empty()
            && !opened_in_capture
            && context_only.iter().any(|event| !is_background(event) && !event.message_name.contains("Release"));
        if pdu_events.is_empty() && !opened_in_capture && !observed {
            opened_before_capture.extend(context_only.iter().map(|event| event.event_id.clone()));
        }
        if observed {
            let mut related = context_only.clone();
            related.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            let released = related.iter().find(|event| {
                event.message_name.contains("UEContextReleaseComplete")
                    || event.message_name.contains("UEContextReleaseCommand")
            });
            let mut interfaces = related
                .iter()
                .map(|event| event.interface.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            interfaces.sort();
            signalling_sessions.push(DiscoveredPduSession {
                session_id: observed_session_key(context, &related, &mut observed_identities),
                ue_context_id: context.context_id.clone(),
                pdu_session_id: String::new(),
                dnn: None,
                snssai: None,
                state: if released.is_some() { "RELEASED" } else { "OBSERVED" }.into(),
                establishment_timestamp_ns: related[0].timestamp_ns,
                release_timestamp_ns: released.map(|event| event.timestamp_ns),
                interfaces,
                correlation_status: "SIGNALLING_ONLY".into(),
                event_ids: related.iter().map(|event| event.event_id.clone()).collect(),
                sbi_time_window_event_ids: Vec::new(),
                opened_before_capture: true,
            });
        }
        if pdu_events.is_empty() && opened_in_capture && context_only.iter().any(|event| !is_background(event)) {
            let mut related = context_only.clone();
            related.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            let released = related.iter().find(|event| {
                event.message_name.contains("UEContextReleaseComplete")
                    || event.message_name.contains("UEContextReleaseCommand")
            });
            let mut interfaces = related
                .iter()
                .map(|event| event.interface.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            interfaces.sort();
            signalling_sessions.push(DiscoveredPduSession {
                session_id: stable_id("5g-signalling", &context.context_id),
                ue_context_id: context.context_id.clone(),
                pdu_session_id: String::new(),
                dnn: None,
                snssai: None,
                state: if released.is_some() { "RELEASED" } else { "SIGNALLING" }.into(),
                establishment_timestamp_ns: related[0].timestamp_ns,
                release_timestamp_ns: released.map(|event| event.timestamp_ns),
                interfaces,
                correlation_status: "SIGNALLING_ONLY".into(),
                event_ids: related.iter().map(|event| event.event_id.clone()).collect(),
                sbi_time_window_event_ids: Vec::new(),
                opened_before_capture: false,
            });
        }
        for (pdu_id, mut related) in pdu_events {
            // 2.7.13: canonical (capture_id, seq, event_id) — ts never
            // drives a PDU session lifecycle decision.
            related.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            let session_key = format!("{}|pdu={pdu_id}", context.context_id);
            let session_id = stable_id("5g-session", &session_key);
            let released = related
                .iter()
                .find(|event| event.message_name.contains("Release"));
            let established = related.iter().any(|event| {
                event
                    .message_name
                    .contains("PDUSessionResourceSetupResponse")
                    || event.message_name.contains("PDUSessionEstablishmentAccept")
            });
            let mut interfaces = related
                .iter()
                .map(|event| event.interface.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            interfaces.sort();
            let dnn = first_identifier_from(&related, &["dnn", "network_instance"]);
            let snssai = first_identifier_from(&related, &["snssai", "s_nssai"]);
            let session = DiscoveredPduSession {
                session_id: session_id.clone(),
                ue_context_id: context.context_id.clone(),
                pdu_session_id: pdu_id.clone(),
                dnn,
                snssai,
                state: if released.is_some() {
                    "RELEASED"
                } else if established {
                    "ACTIVE"
                } else {
                    "INCOMPLETE"
                }
                .into(),
                establishment_timestamp_ns: related[0].timestamp_ns,
                release_timestamp_ns: released.map(|event| event.timestamp_ns),
                interfaces,
                correlation_status: "UNKNOWN".into(),
                event_ids: related.iter().map(|event| event.event_id.clone()).collect(),
                sbi_time_window_event_ids: Vec::new(),
                opened_before_capture: false,
            };
            procedures.extend(discover_procedures(context, Some(&session), &related));
            pdu_sessions.push(session);
        }
    }

    progress("pdu-sessions");
    let pfcp_sessions = discover_pfcp_sessions(&events);
    progress("pfcp-sessions");
    let mut gtpu_tunnels = discover_gtpu_tunnels(&events, &pfcp_sessions);
    // 0.5.73 (Analyzer 2.67.69, point g) — flux N3 classés, rattachés au
    // tunnel qui porte le même couple exact (extrémité, TEID).
    let n3_flow_counters = attach_n3_flows_to_tunnels(&events, &mut gtpu_tunnels);
    progress("gtpu-tunnels");

    // 2.9.9 (#9 comment 6725858177) : attachment SBI à la session.
    // ANR2 a prouvé que les 25 événements SBI de la fenêtre callflow
    // de `5g-session-5e3fc8ce83936ea0` n'étaient rattachés à aucune
    // session. La règle : clé exacte, jamais par `ts`.
    //
    // Clés acceptées, dans l'ordre :
    //   1. `(subscriber_pseudonym, pdu_session_id)` — SBI JSON body
    //      publie SUPI/PEI pseudonymisé + pduSessionId ; la session
    //      5G le porte via ses événements NGAP+NAS.
    //   2. `(tunnel_endpoint_ip, gtp_teid)` normalisés — SBI
    //      `n2SmInfo` carry la UL NG-U TNL Information ; la session
    //      N2 publie le même couple sur son
    //      `PDUSessionResourceSetupRequest`.
    //
    // La règle est fail-closed : un SBI qui n'a ni (pseudonyme,
    // pduSessionId) ni (TEID, IP) reste non rattaché et compte en
    // `unmatched`. Aucun critère temporel n'est utilisé.
    let sbi_counted = !pdu_sessions.is_empty();
    let mut sbi_counters = attach_sbi_to_sessions(&events, &mut pdu_sessions, &mut event_context);
    progress("sbi-attached");
    // 0.5.70 (Analyzer 2.67.67, cœur #16 7738527956, B) — SBI restés sans
    // session : une session `SBI_ONLY` par (pseudonyme, pduSessionId).
    let (sbi_only_sessions, sbi_only_events) =
        sbi_only_sessions(&events, &mut event_context, &sbi_counters.ambiguous_with_candidates);
    // Ces events étaient comptés ambigus par le rattachement (ils ont un
    // pseudonyme) quand il a tourné : ils passent à `sbi_attached_sbi_only`,
    // la somme des compteurs SBI reste le nombre de SBI.
    if sbi_counted {
        sbi_counters.unattached_ambiguous -= sbi_only_events;
    }

    // 0.5.48 (option (b)) — les events d'un contexte sans PDU ni ouverture
    // ne sont plus « rattachés » : ils sont comptés non rattachés (ou
    // d'arrière-plan), avec leur raison.
    for event_id in &opened_before_capture {
        event_context.remove(event_id);
    }
    // 0.5.67 (cœur OIRAN-POLARIS #14 7670286011) — mêmes ensembles, sans
    // recherche linéaire : les events PFCP et GTP-U sont indexés une fois
    // (avant : `Vec::contains` sur chaque session PFCP et chaque tunnel pour
    // chaque event, 139 à 271 s au lab), et le contexte est lu directement
    // (`contains_key`) au lieu d'un clone de toutes ses clés.
    let mut background_event_ids = Vec::new();
    let mut unmatched_event_ids = Vec::new();
    {
        let in_user_plane_sessions: HashSet<&str> = pfcp_sessions
            .iter()
            .flat_map(|session| session.event_ids.iter())
            .chain(gtpu_tunnels.iter().flat_map(|tunnel| tunnel.event_ids.iter()))
            .map(String::as_str)
            .collect();
        for event in events.iter() {
            if event_context.contains_key(&event.event_id)
                || in_user_plane_sessions.contains(event.event_id.as_str())
            {
                continue;
            }
            if is_background(event) {
                background_event_ids.push(event.event_id.clone());
            } else {
                unmatched_event_ids.push(event.event_id.clone());
            }
        }
    }
    progress("accounted");
    let session_associated = events.len() - background_event_ids.len() - unmatched_event_ids.len();
    let mut event_accounting = BTreeMap::new();
    event_accounting.insert("source_events".into(), events.len());
    event_accounting.insert("session_events".into(), session_associated);
    event_accounting.insert("background_events".into(), background_event_ids.len());
    event_accounting.insert("unmatched_events".into(), unmatched_event_ids.len());
    let unmatched_set: HashSet<&String> = unmatched_event_ids.iter().collect();
    let context_opened_before_capture_event_ids: Vec<String> = opened_before_capture
        .into_iter()
        .filter(|event_id| unmatched_set.contains(event_id))
        .collect();
    event_accounting.insert(
        format!("unmatched_{CONTEXT_OPENED_BEFORE_CAPTURE}"),
        context_opened_before_capture_event_ids.len(),
    );
    paging_without_response.retain(|paging| unmatched_set.contains(&paging.event_id));
    event_accounting.insert(format!("unmatched_{PAGING_WITHOUT_RESPONSE}"), paging_without_response.len());
    // 0.5.57 (Analyzer 2.67.14, cœur OIRAN-POLARIS #14 7629103213) — ajouts de
    // SgNB avec TEID sans contexte LTE unique : non rattachés, comptés.
    let sgnb_addition_without_unique_context_event_ids = sgnb_additions_without_unique_context(events);
    let sgnb_additions_outside_session =
        sgnb_additions_outside_session(events, &sgnb_addition_without_unique_context_event_ids);
    event_accounting.insert(
        format!("unmatched_{SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT}"),
        sgnb_addition_without_unique_context_event_ids.len(),
    );
    event_accounting.insert("sbi_attached_exact_key".into(), sbi_counters.by_exact_key);
    // 0.5.59 (lot B2) — plus aucun rattachement par fenêtre de temps : le
    // compteur historique reste publié, toujours à 0, à côté du nouveau.
    event_accounting.insert("sbi_attached_time_window".into(), 0);
    event_accounting.insert("sbi_attached_same_context".into(), sbi_counters.by_same_context);
    event_accounting.insert(
        "sbi_unattached_ambiguous".into(),
        sbi_counters.unattached_ambiguous,
    );
    event_accounting.insert("sbi_unattached_no_key".into(), sbi_counters.unattached_no_key);
    event_accounting.insert("sbi_attached_sbi_only".into(), sbi_only_events);
    event_accounting.insert(
        "duplicate_observations".into(),
        duplicate_observations.len(),
    );
    // 0.5.73 (point g) — publiés seulement s'il y a des flux N3 : les jeux
    // sans flux N3 gardent leur comptabilité à l'octet.
    if n3_flow_counters.0 + n3_flow_counters.1 > 0 {
        event_accounting.insert("n3_flows_attached_exact_tunnel".into(), n3_flow_counters.0);
        event_accounting.insert("n3_flows_unattached_no_unique_tunnel".into(), n3_flow_counters.1);
    }

    contexts.sort_by(|a, b| a.context_id.cmp(&b.context_id));
    // 0.5.48 — liens de continuité SCTP calculés sur les sessions PDU seules,
    // comme avant ; les sessions de signalisation s'ajoutent ensuite.
    let sctp_continuity_links = sctp_continuity::links(&pdu_sessions, &event_by_id);
    pdu_sessions.extend(signalling_sessions);
    pdu_sessions.extend(sbi_only_sessions);
    pdu_sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    procedures.sort_by(|a, b| a.procedure_id.cmp(&b.procedure_id));
    DiscoveryResult {
        sctp_continuity_links,
        ue_contexts: contexts,
        pdu_sessions,
        pfcp_sessions,
        gtpu_tunnels,
        procedures,
        background_event_ids,
        unmatched_event_ids,
        context_opened_before_capture_event_ids,
        paging_without_response,
        sgnb_additions_outside_session,
        sgnb_addition_without_unique_context_event_ids,
        duplicate_observations,
        event_accounting,
    }
}

/// 2.67.67 (cœur OIRAN-POLARIS #16 7738527956) — découverte de 2.67.67
/// rendue à sa forme de 2.67.66, pour les gardes d'identité : les sessions
/// observées (A) et `SBI_ONLY` (B) sont retirées, leurs events reviennent
/// en arrière-plan ou non rattachés (raison `CONTEXT_OPENED_BEFORE_CAPTURE`
/// pour A), dans l'ordre de la découverte, et les compteurs reviennent
/// (`sbi_attached_sbi_only` retiré, rendu à `sbi_unattached_ambiguous`
/// quand le rattachement SBI tournait). Rend aussi le nombre de sessions
/// A et B retirées. Si l'empreinte du résultat est celle de 2.67.57/61,
/// 2.67.67 n'a rien changé d'autre que ces sessions.
#[doc(hidden)]
pub fn discovery_as_of_2_67_66(
    mut discovery: DiscoveryResult,
    events: &[EventRecord],
) -> (DiscoveryResult, usize, usize) {
    let by_id: std::collections::HashMap<&str, &EventRecord> = events.iter().map(|event| (event.event_id.as_str(), event)).collect();
    let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut discovery.pdu_sessions)
        .into_iter()
        .partition(|session| session.opened_before_capture || session.correlation_status == "SBI_ONLY");
    discovery.pdu_sessions = kept;
    let observed = removed.iter().filter(|session| session.opened_before_capture).count();
    let sbi_only = removed.len() - observed;
    let mut background: HashSet<String> = discovery.background_event_ids.iter().cloned().collect();
    let mut unmatched: HashSet<String> = discovery.unmatched_event_ids.iter().cloned().collect();
    let mut tail: HashSet<String> = discovery.context_opened_before_capture_event_ids.iter().cloned().collect();
    let mut tail_contexts: HashSet<String> = HashSet::new();
    let (mut moved_background, mut moved_unmatched, mut moved_tail) = (0usize, 0usize, 0usize);
    let mut sbi_only_events: HashSet<&str> = HashSet::new();
    for session in &removed {
        if session.opened_before_capture {
            tail_contexts.insert(session.ue_context_id.clone());
        }
        for id in &session.event_ids {
            if !session.opened_before_capture && !sbi_only_events.insert(id.as_str()) {
                continue;
            }
            if is_background_as_of_2_67_67(by_id[id.as_str()]) {
                moved_background += usize::from(background.insert(id.clone()));
            } else {
                moved_unmatched += usize::from(unmatched.insert(id.clone()));
                if session.opened_before_capture {
                    moved_tail += usize::from(tail.insert(id.clone()));
                }
            }
        }
    }
    discovery.background_event_ids = events.iter().filter(|event| background.contains(&event.event_id)).map(|event| event.event_id.clone()).collect();
    discovery.unmatched_event_ids = events.iter().filter(|event| unmatched.contains(&event.event_id)).map(|event| event.event_id.clone()).collect();
    // Ordre de 2.67.66 : contextes dans leur ordre de création (premier
    // event dans la découverte), puis leurs events dans l'ordre du contexte.
    let position: std::collections::HashMap<&str, usize> = events.iter().enumerate().map(|(index, event)| (event.event_id.as_str(), index)).collect();
    let mut contexts: Vec<&DiscoveredUeContext> = discovery
        .ue_contexts
        .iter()
        .filter(|context| tail_contexts.contains(&context.context_id) || context.event_ids.iter().any(|id| tail.contains(id)))
        .collect();
    contexts.sort_by_key(|context| context.event_ids.first().and_then(|id| position.get(id.as_str()).copied()).unwrap_or(usize::MAX));
    discovery.context_opened_before_capture_event_ids =
        contexts.iter().flat_map(|context| context.event_ids.iter()).filter(|id| tail.contains(*id)).cloned().collect();
    let accounting = &mut discovery.event_accounting;
    let sbi_only_attached = accounting.remove("sbi_attached_sbi_only").unwrap_or(0);
    *accounting.get_mut("session_events").unwrap() -= moved_background + moved_unmatched;
    *accounting.get_mut("background_events").unwrap() += moved_background;
    *accounting.get_mut("unmatched_events").unwrap() += moved_unmatched;
    *accounting.get_mut("unmatched_context_opened_before_capture").unwrap() += moved_tail;
    if discovery.pdu_sessions.iter().any(|session| !session.pdu_session_id.is_empty()) {
        *accounting.get_mut("sbi_unattached_ambiguous").unwrap() += sbi_only_attached;
    }
    (discovery, observed, sbi_only)
}

/// 0.5.71 (Analyzer 2.67.67a, cœur OIRAN-POLARIS #16 7756631733) — rend à
/// une découverte 2.67.67a sa forme 2.67.67 : les events de gestion des
/// fonctions réseau classés arrière-plan par 0.5.71
/// (`is_network_function_management`), et qui ne l'étaient pas avant,
/// retournent aux non rattachés, dans l'ordre des events, avec leurs
/// compteurs. Rend aussi leur nombre. Pour les gardes d'identité : seul ce
/// classement doit bouger. Composer avec `discovery_as_of_2_67_66` pour la
/// forme 2.67.66.
#[doc(hidden)]
pub fn discovery_as_of_2_67_67(
    mut discovery: DiscoveryResult,
    events: &[EventRecord],
) -> (DiscoveryResult, usize) {
    let reclassified: HashSet<&str> = events
        .iter()
        .filter(|event| is_network_function_management(event) && !is_background_as_of_2_67_67(event))
        .map(|event| event.event_id.as_str())
        .collect();
    let (moved, background): (Vec<String>, Vec<String>) = std::mem::take(&mut discovery.background_event_ids)
        .into_iter()
        .partition(|id| reclassified.contains(id.as_str()));
    discovery.background_event_ids = background;
    let mut unmatched: HashSet<String> = discovery.unmatched_event_ids.iter().cloned().collect();
    unmatched.extend(moved.iter().cloned());
    discovery.unmatched_event_ids = events
        .iter()
        .filter(|event| unmatched.contains(&event.event_id))
        .map(|event| event.event_id.clone())
        .collect();
    let accounting = &mut discovery.event_accounting;
    *accounting.get_mut("background_events").unwrap() -= moved.len();
    *accounting.get_mut("unmatched_events").unwrap() += moved.len();
    (discovery, moved.len())
}

/// 0.5.70 (Analyzer 2.67.67, cœur OIRAN-POLARIS #16 7738527956, A) — clé
/// stable d'une session observée (contexte ouvert avant la capture). Elle ne
/// dépend ni du rang du contexte dans l'anneau (`context_id` en dépend), ni
/// de son premier message vu (ses plus anciens messages sortent justement de
/// l'anneau) : identité NGAP (association, RAN-UE-NGAP-ID, AMF-UE-NGAP-ID)
/// seule pour la première session observée de cette identité ; pour une
/// suivante de la même identité dans la même découverte (cas rare : même
/// identité réutilisée sans ouverture), l'identifiant de son premier event
/// NGAP s'y ajoute.
fn observed_session_key(
    context: &DiscoveredUeContext,
    related: &[&EventRecord],
    taken: &mut HashSet<String>,
) -> String {
    let identity = format!(
        "{}|{}|{}",
        context.association_id,
        context.ran_ue_ngap_id.as_deref().unwrap_or("unknown"),
        context.amf_ue_ngap_id.as_deref().unwrap_or("unknown")
    );
    if taken.insert(identity.clone()) {
        return stable_id("5g-observed", &identity);
    }
    let first_ngap = related
        .iter()
        .find(|event| protocol_is(event, "NGAP"))
        .map_or("", |event| event.event_id.as_str());
    stable_id("5g-observed", &format!("{identity}|{first_ngap}"))
}

/// 0.5.70 (Analyzer 2.67.67, cœur OIRAN-POLARIS #16 7738527956, B) — SBI
/// restés sans session après `attach_sbi_to_sessions` : une session
/// `SBI_ONLY` par clé exacte (pseudonyme IMSI/SUPI, pduSessionId). Les SBI
/// du même pseudonyme sans pduSessionId (`GetSmData`, `SubscribeDataChange`)
/// rejoignent les sessions `SBI_ONLY` de ce pseudonyme (lien abonné, comme
/// 2.18.7) ; sans session de ce pseudonyme, ils restent non rattachés. Un
/// SBI ambigu par candidats (plusieurs sessions PDU de contextes différents)
/// n'est jamais repris : B ne sert que les SBI sans aucune session. Aucun
/// contexte UE (`ue_context_id` vide), aucun lien par le temps. Rend aussi le
/// nombre d'events rattachés.
fn sbi_only_sessions(
    events: &[EventRecord],
    event_context: &mut BTreeMap<String, String>,
    ambiguous_with_candidates: &HashSet<String>,
) -> (Vec<DiscoveredPduSession>, usize) {
    let mut sbi_events = events
        .iter()
        .filter(|event| {
            protocol_is(event, "SBI-HTTP2")
                && !event_context.contains_key(&event.event_id)
                && !ambiguous_with_candidates.contains(&event.event_id)
        })
        .collect::<Vec<_>>();
    sbi_events.sort_by(|left, right| canonical_sort_key(left).cmp(&canonical_sort_key(right)));
    let pseudo_of = |event: &EventRecord| {
        event
            .first_identifier("subscriber_pseudonym")
            .map(str::to_owned)
            .or_else(|| sbi_uri_subscriber_pseudonym(event))
    };
    let mut groups: BTreeMap<(String, String), Vec<&EventRecord>> = BTreeMap::new();
    let mut subscriber_only: Vec<(String, &EventRecord)> = Vec::new();
    for event in sbi_events {
        let Some(pseudo) = pseudo_of(event) else { continue };
        match event.first_identifier("pdu_session_id") {
            Some(pdu) => groups.entry((pseudo, pdu.to_owned())).or_default().push(event),
            None => subscriber_only.push((pseudo, event)),
        }
    }
    for (pseudo, event) in subscriber_only {
        for ((group_pseudo, _), members) in groups.range_mut((pseudo.clone(), String::new())..) {
            if *group_pseudo != pseudo {
                break;
            }
            members.push(event);
        }
    }
    let mut attached: BTreeSet<&str> = BTreeSet::new();
    let mut sessions = Vec::new();
    for ((pseudo, pdu), mut members) in groups {
        members.sort_by(|left, right| canonical_sort_key(left).cmp(&canonical_sort_key(right)));
        members.dedup_by(|left, right| left.event_id == right.event_id);
        let session_id = stable_id("sbi-only", &format!("{pseudo}|{pdu}"));
        let released = members.iter().find(|event| event.message_name.contains("Release"));
        let interfaces = members
            .iter()
            .map(|event| event.interface.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        for event in &members {
            attached.insert(event.event_id.as_str());
            event_context.entry(event.event_id.clone()).or_insert_with(|| session_id.clone());
        }
        sessions.push(DiscoveredPduSession {
            session_id,
            ue_context_id: String::new(),
            pdu_session_id: pdu,
            dnn: None,
            snssai: None,
            state: if released.is_some() { "RELEASED" } else { "OBSERVED" }.into(),
            establishment_timestamp_ns: members[0].timestamp_ns,
            release_timestamp_ns: released.map(|event| event.timestamp_ns),
            interfaces,
            correlation_status: "SBI_ONLY".into(),
            event_ids: members.iter().map(|event| event.event_id.clone()).collect(),
            sbi_time_window_event_ids: Vec::new(),
            opened_before_capture: false,
        });
    }
    (sessions, attached.len())
}

/// 2.9.9 (#9 comment 6725858177) : règle de rattachement SBI →
/// session par clé exacte. Jamais par timestamp.
///
/// Pour chaque session PDU, on prépare deux index :
///   * `pseudo_pdu`   → (`subscriber_pseudonym`, `pdu_session_id`).
///     Scan des events de la session (NGAP + NAS) ; si l'un porte
///     un `subscriber_pseudonym`, il devient une clé de rattachement
///     pour un SBI qui publie le même pseudo + le même pduSessionId.
///   * `tunnel`       → (`tunnel_endpoint_ip`, `gtp_teid`)
///     normalisés via `event_schema`. SBI `CreateSMContext` /
///     `UpdateSMContext` / `N1N2MessageTransfer` carry la UL NG-U
///     TNL Information extraite du `n2SmInfo` ; la session N2
///     publie le même couple sur son `PDUSessionResourceSetupRequest`.
///
/// Un SBI qui match par l'une des deux clés est ajouté à
/// `session.event_ids` + inscrit dans `event_context` sous le
/// `ue_context_id` de la session. Les deux index étant construits
/// sur des IE strictement présentes (pseudonyme OU tuple tunnel),
/// l'attache est **exacte** — un timing n'intervient à aucun moment.
/// 2.21.55 (ANR2 #10 6988143045, B1) — les SBI stockés avant le
/// catalogue courant (`UnsupportedSbiOperation`, ex. PUT
/// `nudm-uecm/.../smf-registrations/<PDU>`) n'exportent pas
/// `subscriber_pseudonym`, alors que l'URI sanitisée par le décodeur le
/// porte déjà : `subscriber-psn-<32 hex>` (`decoder-sbi::sanitize_uri`,
/// même domaine que l'identifiant). Lecture stricte, fail-closed : un
/// seul segment `subscriber-psn-` de 32 hex minuscules, sinon `None`.
/// Aucune identité en clair n'est lue (l'URI stockée est déjà
/// pseudonymisée). Appliqué à la publication : couvre le stock existant.
fn sbi_uri_subscriber_pseudonym(event: &EventRecord) -> Option<String> {
    let uri = event.source_json.sbi()?.request_uri?;
    let path = uri.split('?').next().unwrap_or(uri);
    let mut found: Option<&str> = None;
    for segment in path.split('/') {
        let Some(pseudo) = segment.strip_prefix("subscriber-") else {
            continue;
        };
        let hex = pseudo.strip_prefix("psn-")?;
        if hex.len() != 32 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        if found.is_some_and(|previous| previous != pseudo) {
            return None;
        }
        found = Some(pseudo);
    }
    found.map(str::to_owned)
}

/// 2.21.49 — résultat comptable du rattachement SBI (exposé dans
/// `DiscoveryResult.event_accounting`).
#[derive(Default)]
struct SbiAttachCounters {
    by_exact_key: usize,
    // 0.5.59 (lot B2) — remplace `by_time_window` : candidats par clé, tous
    // du même contexte UE, sans fenêtre de temps.
    by_same_context: usize,
    unattached_ambiguous: usize,
    /// 2.21.57 — SBI sans aucune clé (ni pseudonyme, ni PDU, ni tunnel) :
    /// jamais rattachables, désormais comptés pour que la somme des quatre
    /// compteurs égale le nombre total de SBI (comparaison entre versions).
    unattached_no_key: usize,
    /// 0.5.70 (2.67.67, B) — SBI laissés non rattachés parce que PLUSIEURS
    /// sessions candidates de contextes différents existaient (ambigus par
    /// candidats) : jamais repris par `sbi_only_sessions`.
    ambiguous_with_candidates: HashSet<String>,
}

/// 2.21.49 — marge autour de la vie d'une session pour le rattachement
/// par fenêtre de temps (SBI d'enregistrement émis juste avant le N2 de
/// la session, SBI de libération juste après).

fn attach_sbi_to_sessions(
    events: &[EventRecord],
    pdu_sessions: &mut Vec<DiscoveredPduSession>,
    event_context: &mut BTreeMap<String, String>,
) -> SbiAttachCounters {
    let mut counters = SbiAttachCounters::default();
    if pdu_sessions.is_empty() {
        return counters;
    }
    // Snapshot de lookup event_id → &EventRecord.
    let event_by_id: BTreeMap<_, _> = events
        .iter()
        .map(|event| (event.event_id.clone(), event))
        .collect();

    // Index (pseudo, pdu_session_id) → session_index.
    // 2.21.49 — ensembles : une clé n'est EXACTE que si elle désigne une
    // seule session (au lab, `(pseudonyme, PDU 1)` et les TEID se répètent
    // d'un essai à l'autre — ANR2 #10 6972508696 : TEID 0xf124 dans 30
    // sessions, `(pseudonyme, 1)` dans 136).
    let mut pseudo_pdu: BTreeMap<(String, String), BTreeSet<usize>> = BTreeMap::new();
    // Index (tunnel_endpoint_ip_norm, gtp_teid_norm) → sessions.
    let mut tunnel_idx: BTreeMap<(String, String), BTreeSet<usize>> = BTreeMap::new();
    // 2.18.7 (ANR1 #10 6901968948) — Index pseudo → ensemble de
    // sessions. Fallback pour les events SBI qui portent le
    // `subscriber_pseudonym` mais PAS de `pdu_session_id` (ex.
    // Nudm_SDM `am-data`, Nudm_UECM `registrations`, Npcf
    // `am-policy-data`) ni de tunnel `(ip, teid)` (pas de
    // n2SmInfo). Avant 2.18.7 : ces events n'étaient attachés à
    // AUCUNE session malgré un match abonné prouvé par la trace
    // Live. On relie désormais ces events à TOUTES les sessions
    // du même pseudonyme — l'abonné est le seul lien légitime
    // disponible, et attacher à plusieurs sessions concurrentes
    // reste correct (c'est bien l'abonné qui porte l'opération).
    let mut pseudo_only: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // 2.18.11 (ANR2 #10 — 0 SBI rattaché alors que 4 SBI portent le
    // pseudonyme exact de la session) : les events d'une PDU session
    // (N2 PDUSessionResourceSetup, N4, N3) ne portent PAS le SUPI ;
    // le `subscriber_pseudonym` vit sur le NAS de Registration du MÊME
    // UE context (SUCI null-scheme). `pseudo_only` restait donc vide.
    // On indexe aussi les pseudonymes portés par n'importe quel event
    // du UE context exact de la session (lien `event_context`, jamais
    // de proximité temporelle).
    let mut context_pseudos: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for event in events {
        if let (Some(context_id), Some(pseudo)) = (
            event_context.get(&event.event_id),
            event.first_identifier("subscriber_pseudonym"),
        ) {
            context_pseudos
                .entry(context_id.as_str())
                .or_default()
                .insert(pseudo);
        }
    }
    for (idx, session) in pdu_sessions.iter().enumerate() {
        if let Some(pseudos) = context_pseudos.get(session.ue_context_id.as_str()) {
            for pseudo in pseudos {
                let entry = pseudo_only.entry((*pseudo).to_owned()).or_default();
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
                // 2.21.51 (ANR2 #10 6983842360 : `pseudo_pdu_keys=0`) —
                // les events N2/N4/N3 d'une PDU session ne portent pas le
                // SUPI ; le pseudonyme vit sur le NAS du MÊME contexte UE
                // (lien `event_context` exact). Sans cette entrée, la clé
                // `(pseudonyme, PDU)` n'existait jamais.
                pseudo_pdu
                    .entry(((*pseudo).to_owned(), session.pdu_session_id.clone()))
                    .or_default()
                    .insert(idx);
            }
        }
    }
    for (idx, session) in pdu_sessions.iter().enumerate() {
        let pdu_id = session.pdu_session_id.clone();
        for event_id in &session.event_ids {
            let Some(event) = event_by_id.get(event_id).copied() else {
                continue;
            };
            if let Some(pseudo) = event.first_identifier("subscriber_pseudonym") {
                let entry = pseudo_only.entry(pseudo.to_owned()).or_default();
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
                pseudo_pdu
                    .entry((pseudo.to_owned(), pdu_id.clone()))
                    .or_default()
                    .insert(idx);
            }
            // 2.9.15 (#9 comment 6728928219) : ANR2 a prouvé que le
            // N2 `PDUSessionResourceSetupRequest` publie son tuple
            // sous des noms `item_0_tunnel_ip_ul` +
            // `item_0_gtp_teid_ul` (préfixe `item_0_`, suffixe
            // directional `_ul` / `_dl`), pas sous
            // `tunnel_endpoint_ip` / `gtp_teid` plats. La lecture
            // pré-2.9.15 ne trouvait rien côté N2 → `tunnel_idx`
            // vide → SBI jamais rattaché par tunnel. Correctif :
            // scanner TOUS les identifiers du N2 pour les paires
            // `*tunnel_(ip|endpoint_ip)_(ul|dl)?` ↔
            // `*gtp_teid_(ul|dl)?` avec le MÊME préfixe.
            //
            // Règle : pour chaque identifier dont le nom se
            // termine par `tunnel_endpoint_ip`, `tunnel_ip_ul`,
            // `tunnel_ip_dl` ou `tunnel_ip`, chercher un pair
            // teid avec le MÊME préfixe + suffixe teid (adapté
            // depuis `correlation-engine::directional_tunnel_components`
            // pour la cohérence inter-modules).
            //
            // `event.identifiers` est un `Vec<(String, String)>` ;
            // on construit une BTreeMap `name → value` locale
            // (peu d'entrées par événement) pour chercher les
            // paires.
            use std::collections::BTreeMap;
            let named: BTreeMap<&str, &str> = event
                .identifiers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            index_tunnel_names(&named, idx, &mut tunnel_idx);

            // 2.9.17 (#9 comment 6738246907) : ANR2 a prouvé que
            // sur le run `5g-session-936f7625b33cbfd1` la 2.9.16
            // laissait toujours SBI OUVERT. Cause : decoder-ngap
            // n'exporte PAS `item_0_tunnel_ip_ul` /
            // `item_0_gtp_teid_ul` dans `session_identifiers` —
            // l'enum de bare-keys au `decoder-ngap:834-847`
            // n'inclut que `tunnel_ip_ul`, `gtp_teid_ul` bruts et
            // `item_0_*` ne matche pas (deux clés différentes).
            // Les valeurs vivent alors uniquement dans la chaîne
            // composite d'une InformationElement (ex. « UL NG-U
            // UP TNL Information ») :
            //   `item_0_tunnel_ip_ul=10.77.22.13,item_0_gtp_teid_ul=0x25fb,...`
            //
            // Correctif : parser chaque `information_elements[*]
            // .value` du N2/NAS, extraire les mêmes paires
            // directional (préfixe commun + suffix
            // tunnel_ip_ul/gtp_teid_ul), et indexer.
            for ie in event.information_elements.items() {
                let Some(value) = ie.value.as_deref() else {
                    continue;
                };
                let parsed: BTreeMap<&str, &str> = value
                    .split(',')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(k, v)| (k.trim(), v.trim()))
                    .collect();
                index_tunnel_names(&parsed, idx, &mut tunnel_idx);
            }

            // 2.17.1 (ANR1 #10 E2E-5G) — fix SBI continuous perdu.
            // Les sessions découvertes depuis le plan utilisateur
            // seul (GTP-U N3 sans N2 associé — cas prod
            // `5g-session-99e8a9a6f5a0d5af`) n'ont AUCUN event N2
            // qui publierait `tunnel_endpoint_ip`/`gtp_teid` →
            // `tunnel_idx` reste vide pour cette session → les
            // events SBI qui portent pourtant le même tuple
            // `(tunnel_endpoint_ip, gtp_teid)` ne sont jamais
            // rattachés. decoder-gtpu émet `teid` (sans préfixe
            // `gtp_`) + `tunnel_endpoint_ip` dans ses
            // `session_identifiers` (voir decoder-gtpu/src/lib.rs:
            // 158-171). On les indexe ici avec le MÊME alias
            // `gtp_teid` que celui qu'attendent les SBI (lookup
            // ligne 1980-1982 ci-dessous).
            if event.protocol.eq_ignore_ascii_case("GTP-U") {
                if let (Some(ip_raw), Some(teid_raw)) = (
                    event.first_identifier("tunnel_endpoint_ip"),
                    event.first_identifier("teid"),
                ) {
                    let normalized_ip = event_schema::normalize_ip(ip_raw);
                    let normalized_teid = event_schema::normalize_teid_hex(teid_raw);
                    if let Some(teid) = normalized_teid {
                        tunnel_idx
                            .entry((normalized_ip, teid))
                            .or_default()
                            .insert(idx);
                    }
                }
            }
        }
    }

    // 0.5.59 (Analyzer 2.67.21, lot B2, cœur OIRAN-POLARIS #14 7640117078) —
    // la fenêtre de vie ±2 s (2.21.49) est RETIRÉE : elle comparait l'heure
    // d'un event SBI à celle des events N2/N3/N4, ce qui suppose une seule
    // horloge pour toutes les interfaces ; en multi-sonde, deux horloges.
    // Le SBI se rattache par clés seulement, ou pas du tout.

    let mut sbi_events = events
        .iter()
        .filter(|event| protocol_is(event, "SBI-HTTP2"))
        .collect::<Vec<_>>();
    sbi_events.sort_by(|left, right| canonical_sort_key(left).cmp(&canonical_sort_key(right)));
    // 0.5.74 (Analyzer 2.67.69-d, 2.67.68 point SMF, cœur #16 7820552037) —
    // référence de contexte SM ouverte : (portée d'ordre, référence) →
    // session. Ouverte par le `CreateSMContext` (201, `Location`) rattaché à
    // une seule session, fermée par son `ReleaseSMContext`, dans l'ordre
    // canonique d'une même portée `(probe_id, capture_id | anneau)`. Entre ces
    // deux bornes, une opération qui porte la même référence se rattache à
    // cette session (clé exacte). Jamais par le temps, jamais entre portées.
    let mut open_sm_contexts: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    let sm_scope = |event: &EventRecord| {
        let key = canonical_sort_key(event);
        format!("{}\u{1f}{}\u{1f}{}", key.0, key.1, key.2)
    };
    for event in sbi_events {
        if event_context.contains_key(&event.event_id) {
            continue;
        }
        let sm_reference = event.first_identifier("sm_context_reference").map(|reference| (sm_scope(event), reference.to_owned()));
        let pdu_id = event.first_identifier("pdu_session_id").map(str::to_owned);
        let pseudo = event
            .first_identifier("subscriber_pseudonym")
            .map(str::to_owned)
            .or_else(|| sbi_uri_subscriber_pseudonym(event));
        // Règle des sondes pro : 1) clé exacte UNIQUE ; 2) sinon, parmi les
        // sessions candidates par clé (et le même PDU), seulement si elles
        // sont toutes du MÊME contexte UE (0.5.59 : sans fenêtre de temps) ;
        // sinon non rattaché (fail-closed).
        let mut key_candidates: Option<BTreeSet<usize>> = None;
        let mut had_tunnel_key = false;
        if let (Some(pseudo), Some(pdu_id)) = (&pseudo, &pdu_id) {
            if let Some(indices) = pseudo_pdu.get(&(pseudo.clone(), pdu_id.clone())) {
                key_candidates = Some(indices.clone());
            }
        }
        if key_candidates.as_ref().is_none_or(|set| set.len() != 1) {
            let ip = event
                .first_identifier("tunnel_endpoint_ip")
                .map(event_schema::normalize_ip);
            let teid = event
                .first_identifier("gtp_teid")
                .and_then(event_schema::normalize_teid_hex);
            if let (Some(ip), Some(teid)) = (ip, teid) {
                had_tunnel_key = true;
                if let Some(indices) = tunnel_idx.get(&(ip, teid)) {
                    key_candidates = Some(match key_candidates {
                        Some(previous) if indices.len() != 1 => {
                            let both = previous
                                .intersection(indices)
                                .copied()
                                .collect::<BTreeSet<_>>();
                            if both.is_empty() {
                                previous
                            } else {
                                both
                            }
                        }
                        _ => indices.clone(),
                    });
                }
            }
        }
        // 0.5.74 — la référence de contexte SM ouverte départage (clé exacte).
        if key_candidates.as_ref().is_none_or(|set| set.len() != 1) {
            if let Some(owner) = sm_reference.as_ref().and_then(|reference| open_sm_contexts.get(reference)) {
                key_candidates = Some(BTreeSet::from([*owner]));
            }
        }
        let mut method_same_context = false;
        let targets: Vec<usize> = match key_candidates {
            Some(set) if set.len() == 1 => set.into_iter().collect(),
            other => {
                let pool: Vec<usize> = match other {
                    Some(set) => set.into_iter().collect(),
                    None => pseudo
                        .as_deref()
                        .and_then(|value| pseudo_only.get(value))
                        .cloned()
                        .unwrap_or_default(),
                };
                let inside = pool
                    .into_iter()
                    .filter(|idx| {
                        pdu_id
                            .as_ref()
                            .is_none_or(|pdu| &pdu_sessions[*idx].pdu_session_id == pdu)
                    })
                    .collect::<BTreeSet<_>>();
                // Plusieurs sessions candidates : acceptable seulement si
                // elles appartiennent au MÊME contexte UE (sessions PDU
                // concurrentes d'un même enregistrement : l'opération abonné
                // les concerne toutes). Contextes différents → ambigu.
                let contexts = inside
                    .iter()
                    .map(|idx| pdu_sessions[*idx].ue_context_id.as_str())
                    .collect::<BTreeSet<_>>();
                if !inside.is_empty() && contexts.len() == 1 {
                    method_same_context = true;
                    inside.into_iter().collect()
                } else {
                    if !inside.is_empty() {
                        counters.ambiguous_with_candidates.insert(event.event_id.clone());
                    }
                    if pseudo.is_some() || pdu_id.is_some() || had_tunnel_key {
                        counters.unattached_ambiguous += 1;
                    } else {
                        counters.unattached_no_key += 1;
                    }
                    Vec::new()
                }
            }
        };
        if targets.is_empty() {
            continue;
        }
        if let (Some(reference), [owner]) = (sm_reference, targets.as_slice()) {
            match event.message_name.as_str() {
                "CreateSMContext" if !method_same_context => {
                    open_sm_contexts.insert(reference, *owner);
                }
                "ReleaseSMContext" => {
                    open_sm_contexts.remove(&reference);
                }
                _ => {}
            }
        }
        if method_same_context {
            counters.by_same_context += 1;
        } else {
            counters.by_exact_key += 1;
        }
        for idx in targets {
            let session = &mut pdu_sessions[idx];
            session.event_ids.push(event.event_id.clone());
            if !session.interfaces.iter().any(|iface| iface == &event.interface) {
                session.interfaces.push(event.interface.clone());
                session.interfaces.sort();
            }
            event_context
                .entry(event.event_id.clone())
                .or_insert_with(|| session.ue_context_id.clone());
        }
    }
    counters
}

/// 2.18.0 (ANR1 #10 E2E-5G — SBI identities) — agrégat compact des
/// identités abonné/équipement observées pour UNE session, dérivé des
/// events SBI rattachés par `attach_sbi_to_sessions`. Shape prévue
/// pour être consommée par `lib.rs::identity_summary_for_session`
/// (ou son équivalent) **sans modifier** la pipeline tshark → vault
/// existante. Chaque champ documente la source SBI (service +
/// opération + event_id) pour que l'UI puisse afficher la preuve.
///
/// Invariant « jamais d'hypothèse » : un champ est `None` tant
/// qu'aucun event SBI rattaché à la session ne publie l'identifiant
/// correspondant. Un seul event → un seul `source_event_id` ;
/// plusieurs events → la 1re observation canonique
/// `(capture_id, packet_number, event_id)` est retenue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SbiIdentitySummary {
    pub msisdn_pseudonym: Option<SbiIdentityValue>,
    pub imei_pseudonym: Option<SbiIdentityValue>,
    pub imeisv_pseudonym: Option<SbiIdentityValue>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbiIdentityValue {
    pub value: String,
    /// Chaîne lisible `"SBI:<service>:<operation>"` ou simplement
    /// `"SBI"` si l'event ne porte pas les deux. Permet à l'UI de
    /// montrer la source sans dévoiler le payload.
    pub source: String,
    pub source_event_id: String,
    pub capture_id: String,
    pub packet_number: u64,
}

/// 2.18.0 — Collecte les identités SBI observées dans la fenêtre
/// d'une session PDU. Rattachement par subscriber_pseudonym : seuls
/// les events SBI appartenant déjà à `session.event_ids` sont
/// scannés, ce qui garantit que le match SUPI est déjà prouvé par
/// `attach_sbi_to_sessions`.
///
/// La fonction est pure (aucun side-effect) et testable isolément
/// sans `lib.rs`. Elle sera appelée côté lib.rs au moment de
/// construire `/api/v1/sessions/:id.identities` — voir rapport #10
/// pour la ligne exacte à toucher.
pub fn collect_sbi_identities_for_session(
    session: &DiscoveredPduSession,
    events: &[EventRecord],
) -> SbiIdentitySummary {
    let event_by_id: BTreeMap<_, _> = events
        .iter()
        .map(|event| (event.event_id.as_str(), event))
        .collect();
    let mut summary = SbiIdentitySummary::default();
    for event_id in &session.event_ids {
        let Some(event) = event_by_id.get(event_id.as_str()).copied() else {
            continue;
        };
        if !protocol_is(event, "SBI-HTTP2") {
            continue;
        }
        let source = sbi_identity_source(event);
        let capture_id = event.capture_id.clone();
        let packet_number = event.packet_number();
        if summary.msisdn_pseudonym.is_none() {
            if let Some(value) = event.first_identifier("msisdn_pseudonym") {
                summary.msisdn_pseudonym = Some(SbiIdentityValue {
                    value: value.to_owned(),
                    source: source.clone(),
                    source_event_id: event.event_id.clone(),
                    capture_id: capture_id.clone(),
                    packet_number,
                });
            }
        }
        if summary.imei_pseudonym.is_none() {
            if let Some(value) = event.first_identifier("imei_pseudonym") {
                summary.imei_pseudonym = Some(SbiIdentityValue {
                    value: value.to_owned(),
                    source: source.clone(),
                    source_event_id: event.event_id.clone(),
                    capture_id: capture_id.clone(),
                    packet_number,
                });
            }
        }
        if summary.imeisv_pseudonym.is_none() {
            if let Some(value) = event.first_identifier("imeisv_pseudonym") {
                summary.imeisv_pseudonym = Some(SbiIdentityValue {
                    value: value.to_owned(),
                    source: source.clone(),
                    source_event_id: event.event_id.clone(),
                    capture_id,
                    packet_number,
                });
            }
        }
    }
    summary
}

fn sbi_identity_source(event: &EventRecord) -> String {
    let service = event
        .first_identifier("sbi_service")
        .map(str::to_owned);
    let operation = event
        .first_identifier("sbi_operation")
        .map(str::to_owned);
    match (service.as_deref(), operation.as_deref()) {
        (Some(service), Some(op)) if !service.is_empty() && !op.is_empty() => {
            format!("SBI:{service}:{op}")
        }
        (Some(service), _) if !service.is_empty() => format!("SBI:{service}"),
        _ => event
            .message_name
            .is_empty()
            .then(|| "SBI".to_owned())
            .unwrap_or_else(|| format!("SBI:{}", event.message_name)),
    }
}

/// 2.9.17 (#9 comment 6738246907) : scanne une map name→value
/// pour les paires directional
/// `*tunnel_(endpoint_ip|ip_ul|ip_dl|ip)` ↔
/// `*gtp_teid(_ul|_dl)?` avec le MÊME préfixe. Mutualisé entre
/// `session_identifiers` (bare keys) et le parse des IE
/// composites (`decoder-ngap` emits `item_0_tunnel_ip_ul=…,
/// item_0_gtp_teid_ul=…` dans une seule chaîne value).
fn index_tunnel_names(
    named: &std::collections::BTreeMap<&str, &str>,
    session_idx: usize,
    tunnel_idx: &mut std::collections::BTreeMap<(String, String), std::collections::BTreeSet<usize>>,
) {
    for (name, value) in named.iter() {
        let (prefix, ip_norm) = if let Some(prefix) = name.strip_suffix("tunnel_endpoint_ip") {
            (prefix, event_schema::normalize_ip(value))
        } else if let Some(prefix) = name.strip_suffix("tunnel_ip_ul") {
            (prefix, event_schema::normalize_ip(value))
        } else if let Some(prefix) = name.strip_suffix("tunnel_ip_dl") {
            (prefix, event_schema::normalize_ip(value))
        } else if let Some(prefix) = name.strip_suffix("tunnel_ip") {
            (prefix, event_schema::normalize_ip(value))
        } else {
            continue;
        };
        let teid_candidates: [String; 4] = [
            format!("{prefix}gtp_teid"),
            format!("{prefix}gtp_teid_ul"),
            format!("{prefix}gtp_teid_dl"),
            format!("{prefix}teid"),
        ];
        for teid_name in &teid_candidates {
            if let Some(teid_raw) = named.get(teid_name.as_str()) {
                if let Some(teid_norm) = event_schema::normalize_teid_hex(teid_raw) {
                    tunnel_idx
                        .entry((ip_norm.clone(), teid_norm))
                        .or_default()
                        .insert(session_idx);
                }
            }
        }
    }
}

fn ngap_endpoints(event: &EventRecord) -> (String, String) {
    if event.source_participant == "gNB" {
        (
            event.source_address.clone(),
            event.destination_address.clone(),
        )
    } else if event.destination_participant == "gNB" {
        (
            event.destination_address.clone(),
            event.source_address.clone(),
        )
    } else {
        let mut endpoints = [
            event.source_address.clone(),
            event.destination_address.clone(),
        ];
        endpoints.sort();
        (endpoints[0].clone(), endpoints[1].clone())
    }
}

fn first_identifier_from(events: &[&EventRecord], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        events
            .iter()
            .find_map(|event| event.first_identifier(name).map(str::to_owned))
    })
}

fn discover_procedures(
    context: &DiscoveredUeContext,
    session: Option<&DiscoveredPduSession>,
    events: &[&EventRecord],
) -> Vec<ProcedureInstance> {
    let mut groups: BTreeMap<&str, Vec<&EventRecord>> = BTreeMap::new();
    let nas_parents = events
        .iter()
        .filter(|event| protocol_starts_with(event, "NAS-5G"))
        .filter_map(|event| event.parent_event_id.as_deref())
        .collect::<BTreeSet<_>>();
    for event in events {
        if protocol_is(event, "NGAP")
            && nas_parents.contains(event.event_id.as_str())
            && (event.message_name.contains("NAS") || event.message_name.contains("InitialUE"))
        {
            continue;
        }
        let kind = if protocol_starts_with(event, "NAS-5G") {
            event.source_json.procedure().unwrap_or("OTHER_NAS")
        } else if event.message_name.contains("PDU") {
            "PDU_SESSION"
        } else if event.message_name.contains("Context") {
            "UE_CONTEXT"
        } else if event.message_name.contains("NAS") || event.message_name.contains("InitialUE") {
            "REGISTRATION"
        } else {
            "OTHER_SIGNALING"
        };
        groups.entry(kind).or_default().push(event);
    }
    let mut procedures = Vec::new();
    for (kind, ordered) in groups {
        let mut current = Vec::new();
        for event in ordered {
            if is_explicit_start(kind, &event.message_name) && !current.is_empty() {
                procedures.push(build_procedure(context, session, kind, &current));
                current.clear();
            }
            current.push(event);
            if is_explicit_terminal(kind, &event.message_name) {
                procedures.push(build_procedure(context, session, kind, &current));
                current.clear();
            }
        }
        if !current.is_empty() {
            procedures.push(build_procedure(context, session, kind, &current));
        }
    }
    procedures
}

fn build_procedure(
    context: &DiscoveredUeContext,
    session: Option<&DiscoveredPduSession>,
    kind: &str,
    events: &[&EventRecord],
) -> ProcedureInstance {
    let end = events.last().copied().unwrap_or(events[0]);
    let has_failure = end.message_name.contains("Reject") || end.message_name.contains("Failure");
    let has_success = is_explicit_success(kind, &end.message_name);
    let result = if has_failure {
        "FAILURE"
    } else if has_success {
        "SUCCESS"
    } else {
        "INCOMPLETE"
    };
    let failure_cause = events.iter().find_map(|event| {
        event
            .first_identifier("5gmm_cause")
            .or_else(|| event.first_identifier("5gsm_cause"))
            .map(str::to_owned)
    });
    let start = events[0];
    let key = format!(
        "{}|{}|{}|{}",
        context.context_id,
        session
            .map(|value| value.session_id.as_str())
            .unwrap_or("none"),
        kind,
        start.timestamp_ns
    );
    ProcedureInstance {
        procedure_id: stable_id("procedure", &key),
        procedure_type: kind.into(),
        ue_context_id: context.context_id.clone(),
        pdu_session_id: session.map(|value| value.session_id.clone()),
        start_timestamp_ns: start.timestamp_ns,
        end_timestamp_ns: end.timestamp_ns,
        event_ids: events.iter().map(|event| event.event_id.clone()).collect(),
        result: result.into(),
        start_event_id: start.event_id.clone(),
        end_event_id: (result != "INCOMPLETE").then(|| end.event_id.clone()),
        duration_ns: end.timestamp_ns - start.timestamp_ns,
        failure_cause,
        missing_evidence: if result == "INCOMPLETE" {
            vec![format!(
                "no explicit completion or failure observed for {kind}"
            )]
        } else {
            Vec::new()
        },
        evidence: if result == "INCOMPLETE" {
            "POSSIBLE"
        } else {
            "EXACT"
        }
        .into(),
    }
}

fn is_explicit_start(kind: &str, message: &str) -> bool {
    match kind {
        "REGISTRATION" => message == "Registration Request",
        "AUTHENTICATION" => message == "Authentication Request",
        "SECURITY_MODE" => message == "Security Mode Command",
        "PDU_SESSION_ESTABLISHMENT" => message == "PDU Session Establishment Request",
        "PDU_SESSION_MODIFICATION" => {
            message.contains("Modification Request") || message.contains("Modification Command")
        }
        "PDU_SESSION_RELEASE" => {
            message.contains("Release Request") || message.contains("Release Command")
        }
        "DEREGISTRATION" => message == "Deregistration Request",
        _ => false,
    }
}

fn is_explicit_terminal(kind: &str, message: &str) -> bool {
    message.contains("Reject") || message.contains("Failure") || is_explicit_success(kind, message)
}

fn is_explicit_success(kind: &str, message: &str) -> bool {
    match kind {
        "REGISTRATION" => message == "Registration Complete",
        "AUTHENTICATION" => message == "Authentication Response",
        "SECURITY_MODE" => message == "Security Mode Complete",
        "PDU_SESSION_ESTABLISHMENT" | "PDU_SESSION" => {
            message.contains("Establishment Accept") || message.contains("ResourceSetupResponse")
        }
        "PDU_SESSION_MODIFICATION" => message == "PDU Session Modification Complete",
        "PDU_SESSION_RELEASE" => message == "PDU Session Release Complete",
        "DEREGISTRATION" => message == "Deregistration Accept",
        _ => {
            message.contains("Response")
                || message.contains("Complete")
                || message.contains("Accept")
        }
    }
}

fn discover_pfcp_sessions(events: &[EventRecord]) -> Vec<DiscoveredPfcpSession> {
    #[derive(Default)]
    struct Pending<'a> {
        scope: String,
        transaction: String,
        events: Vec<&'a EventRecord>,
        seids: BTreeSet<String>,
    }

    let mut ordered = events
        .iter()
        .filter(|event| protocol_is(event, "PFCP") && event.message_name.contains("Session"))
        .collect::<Vec<_>>();
    // 2.7.13: canonical (capture_id, seq, event_id) — PFCP session
    // reconstruction stays deterministic without a cross-capture ts
    // comparison.
    ordered.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
    let mut sessions: Vec<Pending<'_>> = Vec::new();
    for event in ordered {
        let scope = endpoint_scope(event);
        let transaction = event
            .first_identifier("pfcp_sequence")
            .unwrap_or("unknown")
            .to_owned();
        let event_seids = identifier_set(&[event], &["seid", "f_seid"])
            .into_iter()
            .filter(|value| value != "0x0000000000000000")
            .collect::<BTreeSet<_>>();
        let by_seid = sessions
            .iter()
            .position(|session| session.scope == scope && !session.seids.is_disjoint(&event_seids));
        let by_transaction = sessions
            .iter()
            .position(|session| session.scope == scope && session.transaction == transaction);
        let index = by_seid.or(by_transaction).unwrap_or_else(|| {
            sessions.push(Pending {
                scope: scope.clone(),
                transaction: transaction.clone(),
                events: Vec::new(),
                seids: BTreeSet::new(),
            });
            sessions.len() - 1
        });
        sessions[index].events.push(event);
        sessions[index].seids.extend(event_seids);
    }

    sessions
        .into_iter()
        .map(|session| {
            let mut events = session.events;
            let state = if events
                .iter()
                .any(|event| event.message_name.contains("Deletion Response"))
            {
                "DELETED"
            } else if events
                .iter()
                .any(|event| event.message_name.contains("Establishment Response"))
            {
                "ESTABLISHED"
            } else {
                "INCOMPLETE"
            };
            let key = format!(
                "{}|{}|{}",
                session.scope,
                session.seids.iter().cloned().collect::<Vec<_>>().join(","),
                events[0].timestamp_ns
            );
            let (smf_endpoint, upf_endpoint) = pfcp_endpoints(events[0]);
            DiscoveredPfcpSession {
                pfcp_session_id: stable_id("pfcp", &key),
                smf_endpoint,
                upf_endpoint,
                seids: session.seids.into_iter().collect(),
                pdr_ids: identifier_set(&events, &["pdr_id"]),
                far_ids: identifier_set(&events, &["far_id"]),
                tunnel_ids: collect_pfcp_tunnels(
                    &events
                        .iter()
                        .map(|event| (*event).clone())
                        .collect::<Vec<_>>(),
                )
                .into_iter()
                .map(|(teid, endpoint)| stable_id("pfcp-tunnel", &format!("{teid}|{endpoint:?}")))
                .collect(),
                state: state.into(),
                first_timestamp_ns: events[0].timestamp_ns,
                last_timestamp_ns: events.last().unwrap().timestamp_ns,
                event_ids: events.iter().map(|event| event.event_id.clone()).collect(),
            }
        })
        .collect()
}

fn pfcp_endpoints(event: &EventRecord) -> (String, String) {
    if event.source_participant == "SMF" || event.destination_participant == "UPF" {
        (
            event.source_address.clone(),
            event.destination_address.clone(),
        )
    } else if event.destination_participant == "SMF" || event.source_participant == "UPF" {
        (
            event.destination_address.clone(),
            event.source_address.clone(),
        )
    } else {
        (
            event.source_address.clone(),
            event.destination_address.clone(),
        )
    }
}

/// 0.5.73 (Analyzer 2.67.69, point g, cœur #16 7864874324) — un flux
/// `N6-FLOW` de l'interface N3 (`oiran-decode` 0.27.0) porte ses couples
/// exacts (extrémité de destination, TEID) en IE `gtpu_tunnel`. Chaque couple
/// rattache le flux au tunnel GTP-U unique de même destination et même TEID
/// (normalisés) ; un couple sans tunnel, ou porté par plusieurs tunnels, ne
/// rattache rien. Aucun critère de temps. Rend (flux rattachés, non rattachés).
fn attach_n3_flows_to_tunnels(events: &[EventRecord], tunnels: &mut [DiscoveredGtpuTunnel]) -> (usize, usize) {
    let mut index: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (position, tunnel) in tunnels.iter().enumerate() {
        if let Some(teid) = event_schema::normalize_teid_hex(&tunnel.teid) {
            index.entry((event_schema::normalize_ip(&tunnel.destination_endpoint), teid)).or_default().push(position);
        }
    }
    let (mut attached, mut unattached) = (0usize, 0usize);
    for event in events.iter().filter(|event| event.interface == "N3" && protocol_is(event, "N6-FLOW")) {
        let mut owners = BTreeSet::new();
        for item in event.information_elements.items() {
            if item.name.as_deref() != Some("gtpu_tunnel") {
                continue;
            }
            let Some(value) = item.value.as_deref() else { continue };
            let parts: BTreeMap<&str, &str> = value.split(',').filter_map(|part| part.split_once('=')).map(|(k, v)| (k.trim(), v.trim())).collect();
            let (Some(endpoint), Some(teid)) = (parts.get("tunnel_endpoint_ip"), parts.get("gtp_teid").and_then(|teid| event_schema::normalize_teid_hex(teid))) else { continue };
            if let Some([only]) = index.get(&(event_schema::normalize_ip(endpoint), teid)).map(Vec::as_slice) {
                owners.insert(*only);
            }
        }
        if owners.is_empty() {
            unattached += 1;
            continue;
        }
        attached += 1;
        for owner in owners {
            let ids = &mut tunnels[owner].event_ids;
            if !ids.contains(&event.event_id) {
                ids.push(event.event_id.clone());
            }
        }
    }
    (attached, unattached)
}

fn discover_gtpu_tunnels(
    events: &[EventRecord],
    pfcp_sessions: &[DiscoveredPfcpSession],
) -> Vec<DiscoveredGtpuTunnel> {
    let mut groups: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    for event in events.iter().filter(|event| protocol_is(event, "GTP-U")) {
        let Some(teid) = event.first_identifier("teid") else {
            continue;
        };
        let key = format!(
            "{}|{}|{}|{}",
            event.source_address, event.destination_address, teid, event.direction
        );
        groups.entry(key).or_default().push(event);
    }
    groups
        .into_iter()
        .map(|(key, mut events)| {
            // 2.7.13: canonical (capture_id, seq, event_id) — GTP-U
            // tunnel aggregation uses structural order.
            events.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            let teid = events[0].first_identifier("teid").unwrap().to_owned();
            let tunnel_id = stable_id("tunnel", &key);
            let endpoint_candidates = [&events[0].source_address, &events[0].destination_address]
                .into_iter()
                .map(|endpoint| {
                    stable_id(
                        "pfcp-tunnel",
                        &format!("{teid}|{:?}", Some(endpoint.clone())),
                    )
                })
                .collect::<BTreeSet<_>>();
            let related = pfcp_sessions
                .iter()
                .filter(|session| {
                    session
                        .tunnel_ids
                        .iter()
                        .any(|candidate| endpoint_candidates.contains(candidate))
                })
                .collect::<Vec<_>>();
            let related_pfcp_session =
                (related.len() == 1).then(|| related[0].pfcp_session_id.clone());
            DiscoveredGtpuTunnel {
                tunnel_id,
                teid,
                source_endpoint: events[0].source_address.clone(),
                destination_endpoint: events[0].destination_address.clone(),
                direction: events[0].direction.clone(),
                related_pfcp_session,
                first_timestamp_ns: events[0].timestamp_ns,
                last_timestamp_ns: events.last().unwrap().timestamp_ns,
                packet_count: events.len(),
                byte_count: events
                    .iter()
                    .flat_map(|event| &event.packet_references)
                    .map(|packet| u64::from(packet.captured_length))
                    .sum(),
                event_ids: events.iter().map(|event| event.event_id.clone()).collect(),
            }
        })
        .collect()
}

fn identifier_set(events: &[&EventRecord], names: &[&str]) -> Vec<String> {
    events
        .iter()
        .flat_map(|event| names.iter().flat_map(|name| event.identifier_values(name)))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn endpoint_scope(event: &EventRecord) -> String {
    let mut endpoints = [
        event.source_address.as_str(),
        event.destination_address.as_str(),
    ];
    endpoints.sort();
    format!("{}|{}", endpoints[0], endpoints[1])
}

/// Un message de nœud (sans contexte UE) : jamais « non rattaché ».
/// 0.5.44 (Analyzer 2.66.5, cœur OIRAN-POLARIS #14 7591080190 §1) — les noms
/// RÉELS des décodeurs NGAP et S1AP (`NGSetupRequest`, `S1SetupResponse`,
/// mises à jour de configuration) : la forme « NG Setup » ne correspondait à
/// aucun message publié, et chaque NGSetup rendait la publication `PARTIAL`.
fn is_background(event: &EventRecord) -> bool {
    is_background_as_of_2_67_67(event) || is_network_function_management(event)
}

/// 0.5.71 (Analyzer 2.67.67a, cœur OIRAN-POLARIS #16 7756631733) — gestion
/// des fonctions réseau, jamais d'un UE : Nnrf_NFManagement (enregistrement,
/// battement `UpdateNFInstance`, retrait, lecture, abonnements et
/// notifications NFStatus) et Diameter `Device-Watchdog`, sous leur nom
/// décodé ou agrégé (`… (aggregated)`). Classée arrière-plan au lieu de non
/// rattachée ; aucune donnée retirée, seul le classement change.
const NF_MANAGEMENT_SBI_OPERATIONS: &[&str] = &[
    "UpdateNFInstance",
    "RegisterNFInstance",
    "DeregisterNFInstance",
    "GetNFInstance",
    "NFStatusSubscribe",
    "NFStatusUnsubscribe",
    "NFStatusNotify",
    "NFStatusUpdate",
];

fn is_network_function_management(event: &EventRecord) -> bool {
    let name = event.message_name.as_str();
    let named = |operation: &str| {
        name.strip_prefix(operation)
            .is_some_and(|rest| rest.is_empty() || rest == " (aggregated)")
    };
    (protocol_is(event, "SBI-HTTP2") && NF_MANAGEMENT_SBI_OPERATIONS.iter().any(|operation| named(operation)))
        || (protocol_is(event, "DIAMETER") && name.starts_with("Device-Watchdog"))
}

/// Classement d'arrière-plan de 2.67.67 (session-engine 0.5.70), pour
/// `discovery_as_of_2_67_67` et le seuil des sessions observées.
fn is_background_as_of_2_67_67(event: &EventRecord) -> bool {
    const NODE_PROCEDURES: &[&str] = &[
        "NGSetup",
        "S1Setup",
        "RANConfigurationUpdate",
        "AMFConfigurationUpdate",
        "ENBConfigurationUpdate",
        "MMEConfigurationUpdate",
        // 0.5.50 (Analyzer 2.67.3, lot NGAP-1, cœur 7619243151) — noms que
        // decoder-ngap 0.10.0 produit enfin (codes 20, 22, 23) ; les codes 0
        // et 35 (`AMF`/`RANConfigurationUpdate…`) étaient listés plus haut
        // mais sortaient `UnknownNGAPProcedure` : non rattachés au lab.
        "NGReset",
        "OverloadStart",
        "OverloadStop",
    ];
    event.message_name.contains("Heartbeat")
        || event.message_name.contains("Association Setup")
        || event.message_name.contains("NG Setup")
        || (protocol_is_any(event, &["NGAP", "S1AP"])
            && NODE_PROCEDURES
                .iter()
                .any(|procedure| event.message_name.starts_with(procedure)))
}

fn observation_key(event: &EventRecord) -> String {
    let packets = event
        .packet_references
        .iter()
        .map(|packet| format!("{}:{}", packet.source_file, packet.packet_number))
        .collect::<Vec<_>>()
        .join("|");
    format!("{}|{}|{packets}", event.capture_id, probe_agnostic_event_key(event.probe_id.as_deref(), &event.stable_event_key, &event.event_id))
}

/// 0.5.62 (Analyzer 2.67.30, lot B5-id, cœur OIRAN-POLARIS #14 7646333844) —
/// identité d'un event INDÉPENDANTE de la forme de son ID : dans un même jeu
/// continu coexistent des events d'avant 2.67.30 (ID sans sonde, clé
/// `fichier|…`) et d'après (ID porté par la sonde, clé `{sonde}:fichier|…`).
/// La clé stable, privée du préfixe `{sonde}:` de SA sonde, est la même sous
/// les deux formes et unique par event ; sans clé stable, l'`event_id`.
pub fn probe_agnostic_event_key<'a>(probe_id: Option<&str>, stable_event_key: &'a str, event_id: &'a str) -> &'a str {
    if stable_event_key.is_empty() {
        return event_id;
    }
    probe_id
        .filter(|probe| !probe.is_empty())
        .and_then(|probe| stable_event_key.strip_prefix(probe).and_then(|rest| rest.strip_prefix(':')))
        .unwrap_or(stable_event_key)
}

fn duplicate_observation_keys(events: &[EventRecord]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut duplicates = BTreeSet::new();
    for event in events {
        let key = observation_key(event);
        if !seen.insert(key.clone()) {
            duplicates.insert(key);
        }
    }
    duplicates.into_iter().collect()
}

impl DiscoveredPfcpSession {
    pub fn has_tunnel_endpoint(&self, teid: &str, endpoint: &str) -> bool {
        let id = stable_id("pfcp-tunnel", &format!("{teid}|{:?}", Some(endpoint)));
        self.tunnel_ids.contains(&id)
    }
}

/// 0.5.52 (Analyzer 2.67.5, lot Paging) — raison d'un Paging NGAP non
/// rattaché : aucun `InitialUEMessage` du même jeton de 5G-S-TMSI ne le suit
/// avant le Paging suivant de ce jeton.
pub const PAGING_WITHOUT_RESPONSE: &str = "paging_without_response";

/// 0.5.52 — un Paging sans réponse et son instant (registre hors session).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PagingWithoutResponse {
    pub event_id: String,
    pub timestamp_ns: i128,
}

/// 0.5.56 (Analyzer 2.67.13, lot X2-2) — un ajout de SgNB hors session : sa
/// requête, son instant et son issue (`true` : Acknowledge ; `false` :
/// Reject).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SgnbAdditionOutsideSession {
    pub event_id: String,
    pub timestamp_ns: i128,
    pub success: bool,
    /// 0.5.57 (Analyzer 2.67.14) — `SGNB_ADDITION_WITHOUT_S1_KEY` (PDCP au
    /// MeNB) ou `SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT` (TEID sans contexte
    /// LTE unique).
    #[serde(default)]
    pub reason: String,
}

/// 0.5.57 (Analyzer 2.67.14) — raison d'un ajout de SgNB hors session : aucun
/// E-RAB en PDCP au SgNB, donc aucune clé S1.
pub const SGNB_ADDITION_WITHOUT_S1_KEY: &str = "sgnb_addition_without_s1_key";

/// 0.5.57 (Analyzer 2.67.14, cœur OIRAN-POLARIS #14 7629103213) — raison d'un
/// ajout de SgNB non rattaché : il porte un TEID S1-U, mais aucun contexte
/// LTE unique ne le porte (aucun, ou plusieurs).
pub const SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT: &str = "sgnb_addition_without_unique_context";

/// 0.5.56 (Analyzer 2.67.13, lot X2-2, cœur OIRAN-POLARIS #14 7628065279) —
/// les `SgNBAdditionRequest` X2AP sans aucun `sgnb_s1_ul_teid` (tous leurs
/// E-RAB en PDCP au MeNB : aucune clé S1, aucune session LTE), réglés par
/// l'`Acknowledge` ou le `Reject` de la même paire (association X2, MeNB UE
/// X2AP ID), en ordre canonique. Une requête sans réponse n'est pas rendue.
/// 0.5.57 (Analyzer 2.67.14) — et ceux qui portent un TEID sans contexte
/// LTE unique (`without_unique_context`, ids d'event), même règlement.
pub fn sgnb_additions_outside_session(
    events: &[EventRecord],
    without_unique_context: &[String],
) -> Vec<SgnbAdditionOutsideSession> {
    let ambiguous: BTreeSet<&str> = without_unique_context.iter().map(String::as_str).collect();
    let mut x2: Vec<&EventRecord> =
        events.iter().filter(|event| protocol_is(event, "X2AP") && event.interface == "X2").collect();
    x2.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
    let mut open: BTreeMap<(String, String, String, String), (String, i128, &'static str)> = BTreeMap::new();
    let mut outside = Vec::new();
    for event in x2 {
        let Some(menb) = event.first_identifier("menb_ue_x2ap_id") else { continue };
        let (a, b) = (event.source_address.as_str(), event.destination_address.as_str());
        let key = (event.capture_id.clone(), a.min(b).to_owned(), a.max(b).to_owned(), menb.to_owned());
        match event.message_name.as_str() {
            "SgNBAdditionRequest" => {
                open.remove(&key);
                if event.first_identifier("sgnb_s1_ul_teid").is_none() {
                    open.insert(key, (event.event_id.clone(), event.timestamp_ns, SGNB_ADDITION_WITHOUT_S1_KEY));
                } else if ambiguous.contains(event.event_id.as_str()) {
                    open.insert(key, (event.event_id.clone(), event.timestamp_ns, SGNB_ADDITION_WITHOUT_UNIQUE_CONTEXT));
                }
            }
            "SgNBAdditionRequestAcknowledge" | "SgNBAdditionRequestReject" => {
                if let Some((event_id, timestamp_ns, reason)) = open.remove(&key) {
                    outside.push(SgnbAdditionOutsideSession {
                        event_id,
                        timestamp_ns,
                        success: event.message_name == "SgNBAdditionRequestAcknowledge",
                        reason: reason.into(),
                    });
                }
            }
            _ => {}
        }
    }
    outside
}

/// 0.5.48 (Analyzer 2.67.1, option (b) du cœur 7616015300) — raison d'un
/// event non rattaché : il appartient à un contexte UE 5G sans PDU dont
/// l'ouverture (`InitialUEMessage`) n'est pas dans la capture.
pub const CONTEXT_OPENED_BEFORE_CAPTURE: &str = "context_opened_before_capture";

fn stable_id(prefix: &str, value: &str) -> String {
    format!("{prefix}-{:016x}", stable_hash(value.as_bytes()))
}

fn collect_pfcp_tunnels(events: &[EventRecord]) -> Vec<(String, Option<String>)> {
    let mut result = BTreeSet::new();
    for e in events.iter().filter(|e| protocol_is(e, "PFCP")) {
        for item in e.information_elements.items() {
            let Some(value) = item.value.as_deref() else {
                continue;
            };
            let teid = component(value, "teid");
            if let Some(teid) = teid {
                result.insert((teid, component(value, "ipv4")));
            }
        }
    }
    result.into_iter().collect()
}

pub fn component(value: &str, key: &str) -> Option<String> {
    value.split(',').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k.trim() == key).then(|| v.trim().to_owned())
    })
}

fn duplicate_ids(events: &[EventRecord]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut dup = BTreeSet::new();
    for e in events {
        if !seen.insert(&e.event_id) {
            dup.insert(e.event_id.clone());
        }
    }
    dup.into_iter().collect()
}

fn stable_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |mut h, b| {
        h ^= u64::from(*b);
        h.wrapping_mul(0x100000001b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.5.44 — les procédures de nœud NGAP et S1AP, sous les noms que les
    /// décodeurs publient, sont de l'arrière-plan ; un message d'UE ne l'est
    /// pas.
    #[test]
    fn node_procedures_under_their_decoder_names_are_background_0_5_44() {
        for (protocol, name) in [
            ("NGAP", "NGSetupRequest"),
            ("NGAP", "NGSetupResponse"),
            ("NGAP", "RANConfigurationUpdate"),
            ("NGAP", "AMFConfigurationUpdateAcknowledge"),
            ("S1AP", "S1SetupRequest"),
            ("S1AP", "S1SetupResponse"),
            ("S1AP", "ENBConfigurationUpdate"),
            ("S1AP", "MMEConfigurationUpdateAcknowledge"),
            ("PFCP", "PFCP Association Setup Request"),
            ("PFCP", "PFCP Heartbeat Request"),
        ] {
            assert!(is_background(&event("e", protocol, name, &[], 1)), "{protocol} {name}");
        }
        for (protocol, name) in [
            ("NGAP", "InitialUEMessage"),
            ("NGAP", "PDUSessionResourceSetupRequest"),
            ("S1AP", "InitialContextSetupRequest"),
            ("NAS-5GMM", "NGSetupRequest-like name"),
        ] {
            assert!(!is_background(&event("e", protocol, name, &[], 1)), "{protocol} {name}");
        }
    }

    #[test]
    fn compact_projection_drops_only_unread_schema_metadata() {
        let mut record = event("schema-audit", "NAS-5GS", "RegistrationRequest", &[], 1);
        record.source_json = serde_json::json!({
            "schema_version": "1.5.0",
            "procedure": "REGISTRATION",
            "sbi": {"operation": "CreateSMContext"}
        }).into();

        compact_publication_event(&mut record);

        assert!(record.source_json.schema_version().is_none());
        assert_eq!(record.source_json.procedure(), Some("REGISTRATION"));
        assert_eq!(record.source_json.sbi().unwrap().operation, Some("CreateSMContext"));
    }

    #[test]
    fn sbi_publication_projection_is_equivalent_for_consumed_fields() {
        let base = serde_json::json!({
            "event_id": "evt-sbi-equivalence",
            "capture_id": "cap-sbi",
            "capture_point_id": "SBI",
            "timestamp": {"seconds": 1, "nanoseconds": 2, "raw_ticks": 3, "display": "1.000000002Z"},
            "interface": "SBI",
            "protocol": "SBI-HTTP2",
            "message_name": "CreateSMContext",
            "source_endpoint": {"address": "10.0.0.1", "network_function": "SCP"},
            "destination_endpoint": {"address": "10.0.0.2", "network_function": "SMF"},
            "direction": "CORE_TO_CORE",
            "session_identifiers": [],
            "information_elements": [],
            "decoding_status": "DECODED",
            "decoder_name": "decoder-sbi",
            "decoder_version": "1",
            "raw_payload_reference": "sha256:test",
            "packet_references": [{"source_file": "SBI.pcapng", "packet_number": 1, "byte_offset": 0, "interface_id": 0, "captured_length": 64, "original_length": 64}],
            "errors": [],
            "sbi": {
                "request_uri": "/nsmf-pdusession/v1/sm-contexts/1",
                "http_method": "POST",
                "operation": "CreateSMContext",
                "tcp_connection_id": "discarded",
                "http2_stream_id": 17,
                "consumer_nf": "SCP",
                "producer_nf": "SMF",
                "service": "nsmf-pdusession",
                "http_status": 201,
                "scp_transit": true,
                "transaction_duration_ns": 42
            }
        });
        let full = parse_event(base.clone()).expect("full SBI event parses");
        let mut already_compact = base;
        already_compact["sbi"] = serde_json::json!({
            "request_uri": "/nsmf-pdusession/v1/sm-contexts/1",
            "http_method": "POST",
            "operation": "CreateSMContext"
        });
        let compact = parse_event(already_compact).expect("compact SBI event parses");

        assert_eq!(full.source_json, compact.source_json);
        assert_eq!(full.source_json.to_value()["sbi"].as_object().unwrap().len(), 3);
        assert!(full.source_json.to_value()["sbi"].get("tcp_connection_id").is_none());
    }

    #[test]
    fn streaming_index_preserves_distinct_setup_occurrences() {
        use std::io::Write;

        let path = std::env::temp_dir().join(format!(
            "oiran-streaming-index-{}-{}.jsonl",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let mut writer = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
        for packet in 1..=2 {
            let record = serde_json::json!({
                "event_id": format!("event-{packet}"),
                "capture_id": "cap",
                "capture_point_id": "N2",
                "timestamp": {"seconds":1,"nanoseconds":packet,"raw_ticks":packet,"display":"1Z"},
                "interface": "N2",
                "protocol": "NGAP",
                "message_name": "PDUSessionResourceSetupResponse",
                "source_endpoint": {"address":"a","network_function":"gNB"},
                "destination_endpoint": {"address":"b","network_function":"AMF"},
                "direction": "RAN_TO_CORE",
                "session_identifiers": [
                    {"name":"ran_ue_ngap_id","value":"41","pseudonymized":false},
                    {"name":"amf_ue_ngap_id","value":"73","pseudonymized":false},
                    {"name":"pdu_session_id","value":"1","pseudonymized":false},
                    {"name":"enb_ue_s1ap_id","value":"9","pseudonymized":false},
                    {"name":"mme_ue_s1ap_id","value":"10","pseudonymized":false},
                    {"name":"erab_teid","value":"0x7804","pseudonymized":false},
                    {"name":"bearer_f_teid","value":"0x7f6f","pseudonymized":false}
                ],
                "information_elements": [
                    {"name":"TEID","value":"0x01020304"},
                    {"name":"large-render-only-payload","value":"x".repeat(16_384)}
                ],
                "decoding_status": "DECODED",
                "decoder_name": "test",
                "decoder_version": "1",
                "raw_payload_reference": "sha256:test",
                "packet_references": [{"source_file":"x","packet_number":packet,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
                "errors": []
            });
            writeln!(writer, "{record}").unwrap();
        }
        writer.flush().unwrap();

        let index = load_path_streaming_index(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(index.source_event_count, 2);
        assert_eq!(index.event_ids.len(), 2);
        assert!(index.event_ids.contains("event-1"));
        assert!(index.event_ids.contains("event-2"));
        assert_eq!(index.events.len(), 2, "both setup packets are legitimate events");
        let representative = &index.events[1];
        assert_eq!(representative.event_id, "event-2");
        assert!(representative.timestamp.is_empty());
        assert!(representative.raw_payload_reference.is_empty());
        assert!(representative
            .information_elements
            .value()
            .as_array()
            .unwrap()
            .iter()
            .all(|value| value["name"] != "large-render-only-payload"));
        for name in ["enb_ue_s1ap_id", "mme_ue_s1ap_id", "erab_teid", "bearer_f_teid"] {
            assert!(representative.first_identifier(name).is_some(), "{name} compacted away");
        }
    }

    #[test]
    fn publication_key_ignores_transaction_ids_but_representative_keeps_them() {
        use std::io::Write;

        let path = std::env::temp_dir().join(format!(
            "oiran-publication-key-{}-{}.jsonl",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let mut writer = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
        for (packet, sequence, pdr) in [(1, "100", "1"), (2, "101", "2")] {
            let record = serde_json::json!({
                "event_id": format!("event-{packet}"),
                "capture_id": "cap",
                "capture_point_id": "N4",
                "timestamp": {"seconds":1,"nanoseconds":packet,"raw_ticks":packet,"display":"1Z"},
                "interface": "N4",
                "protocol": "PFCP",
                "message_name": "SessionModificationRequest",
                "source_endpoint": {"address":"a","network_function":"SMF"},
                "destination_endpoint": {"address":"b","network_function":"UPF"},
                "direction": "CORE_TO_CORE",
                "session_identifiers": [
                    {"name":"seid","value":"42","pseudonymized":false},
                    {"name":"teid","value":"0x01020304","pseudonymized":false},
                    {"name":"pfcp_sequence","value":sequence,"pseudonymized":false},
                    {"name":"pdr_id","value":pdr,"pseudonymized":false}
                ],
                "information_elements": [
                    {"name":"Create PDR","value":format!("pdr_id={pdr},far_id={pdr},teid=0x01020304,ipv4=10.0.0.2")}
                ],
                "decoding_status": "DECODED",
                "decoder_name": "test",
                "decoder_version": "1",
                "raw_payload_reference": "sha256:test",
                "packet_references": [{"source_file":"x","packet_number":packet,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
                "errors": []
            });
            writeln!(writer, "{record}").unwrap();
        }
        writer.flush().unwrap();

        let mut progress = Vec::new();
        let index = load_path_streaming_representatives_with_progress(&path, |read, retained| {
            progress.push((read, retained));
        })
        .unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(index.source_event_count, 2);
        assert_eq!(index.events.len(), 1, "transaction ids must not defeat compaction");
        assert_eq!(progress.last(), Some(&(2, 1)));
        let representative = &index.events[0];
        assert!(representative.first_identifier("pfcp_sequence").is_some());
        assert!(representative.first_identifier("pdr_id").is_some());
    }

    /// Gate mémoire 2.11.12. Exécution volontairement explicite :
    /// `cargo test -p session-engine --release publication_scale_1_5m -- --ignored --nocapture`
    ///
    /// Le profil reproduit le facteur aggravant de production : gros IE de
    /// rendu, 1,5 M observations, séquence/identifiant de règle variant à
    /// chaque message, mais seulement 4 096 états de session/tunnel durables.
    #[test]
    #[ignore = "scale gate: writes about 3.9 GB and parses 1.5 M events"]
    fn publication_scale_1_5m_stays_below_two_gib() {
        use std::io::Write;

        const EVENT_COUNT: usize = 1_500_000;
        const STATE_COUNT: usize = 4_096;
        const TWO_GIB_KB: u64 = 2 * 1024 * 1024;
        let path = std::env::temp_dir().join(format!(
            "oiran-publication-scale-{}-{}.jsonl",
            std::process::id(),
            std::thread::current().name().unwrap_or("scale")
        ));
        let mut writer = std::io::BufWriter::with_capacity(
            1024 * 1024,
            std::fs::File::create(&path).unwrap(),
        );
        let render_payload = "x".repeat(1_500);
        for packet in 0..EVENT_COUNT {
            let state = packet % STATE_COUNT;
            let record = serde_json::json!({
                "event_id": format!("synthetic-{packet:08x}"),
                "capture_id": "synthetic-production-profile",
                "capture_point_id": "N4",
                "timestamp": {"seconds":1,"nanoseconds":packet % 1_000_000_000,"raw_ticks":packet,"display":"synthetic"},
                "interface": "N4",
                "protocol": "PFCP",
                "message_name": "SessionModificationRequest",
                "source_endpoint": {"address":"10.0.0.1","network_function":"SMF"},
                "destination_endpoint": {"address":"10.0.0.2","network_function":"UPF"},
                "direction": "CORE_TO_CORE",
                "session_identifiers": [
                    {"name":"seid","value":format!("{state}"),"pseudonymized":false},
                    {"name":"teid","value":format!("0x{state:08x}"),"pseudonymized":false},
                    {"name":"pfcp_sequence","value":format!("{packet}"),"pseudonymized":false},
                    {"name":"pdr_id","value":format!("{packet}"),"pseudonymized":false}
                ],
                "information_elements": [
                    {"name":"F-TEID","value":format!("teid=0x{state:08x},ipv4=10.0.0.2")},
                    {"name":"render_payload","value":render_payload}
                ],
                "decoding_status": "DECODED",
                "decoder_name": "synthetic",
                "decoder_version": "1",
                "raw_payload_reference": "sha256:synthetic",
                "packet_references": [{"source_file":"synthetic","packet_number":packet,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
                "errors": []
            });
            writeln!(writer, "{record}").unwrap();
        }
        writer.flush().unwrap();
        drop(writer);
        let input_bytes = std::fs::metadata(&path).unwrap().len();

        let index = load_path_streaming_representatives_with_progress(&path, |read, retained| {
            if read % 100_000 == 0 {
                eprintln!(
                    "PUBLICATION_SCALE_PROGRESS scanned_events={read} retained_events={retained}"
                );
            }
        })
        .unwrap();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let vmhwm_kb = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap();
        std::fs::remove_file(&path).unwrap();

        eprintln!(
            "PUBLICATION_SCALE_RESULT source_events={} representatives={} input_bytes={} vmhwm_kb={vmhwm_kb}",
            index.source_event_count,
            index.events.len(),
            input_bytes,
        );
        assert_eq!(index.source_event_count, EVENT_COUNT);
        assert_eq!(index.events.len(), STATE_COUNT);
        assert!(
            vmhwm_kb < TWO_GIB_KB,
            "VmHWM {vmhwm_kb} KiB must remain below 2 GiB"
        );
    }

    fn event(
        id: &str,
        protocol: &str,
        name: &str,
        ids: &[(&str, &str)],
        packet: u64,
    ) -> EventRecord {
        let source = format!(
            r#"{{"event_id":"{id}","capture_id":"cap","capture_point_id":"{protocol}","timestamp":{{"seconds":1,"nanoseconds":{packet},"raw_ticks":{packet},"display":"1.00000000{packet}Z"}},"interface":"{protocol}","protocol":"{protocol}","message_name":"{name}","source_endpoint":{{"address":"a","network_function":"gNB"}},"destination_endpoint":{{"address":"b","network_function":"AMF"}},"direction":"UNKNOWN","session_identifiers":[],"information_elements":[],"decoding_status":"DECODED","decoder_name":"d","decoder_version":"1","raw_payload_reference":"sha256:x","packet_references":[{{"source_file":"x","packet_number":{packet},"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}}],"errors":[]}}"#
        );
        let mut e = parse_event(serde_json::from_str(&source).unwrap()).unwrap();
        e.identifiers = ids
            .iter()
            .map(|(a, b)| ((*a).into(), (*b).into()))
            .collect();
        e
    }

    /// 0.5.76 (Analyzer 2.68.1-r1, cœur OIRAN-POLARIS #17 r298) — la
    /// découverte ne rattache jamais une copie protégée remplacée : sous son
    /// ID brut, ni sous l'ID porté par la sonde de l'event qui la remplace.
    /// Elle sert aussi les chemins qui chargent les events complets, hors des
    /// chargeurs de la publication (import, relecture d'un jeu).
    #[test]
    fn discovery_never_attaches_a_superseded_protected_copy_2_68_1() {
        let ngap = event("e-ngap", "NGAP", "InitialUEMessage", &[("ran_ue_ngap_id", "1")], 1);
        let protected = event("e-protected", "NAS-5GMM", "initialUEMessage · NAS chiffré", &[("ran_ue_ngap_id", "1")], 2);
        let mut scoped_protected = event("raw-x", "NAS-5GMM", "uplinkNASTransport · NAS chiffré", &[("ran_ue_ngap_id", "1")], 3);
        scoped_protected.event_id = event_schema::probe_scoped_event_id("raw-x", "probe-1");
        let mut released = event("e-released", "NAS-5GMM", "initialUEMessage · Registration request", &[("ran_ue_ngap_id", "1"), (SUPERSEDES_EVENT_ID, "e-protected"), (SUPERSEDES_EVENT_ID, "raw-x")], 4);
        released.probe_id = Some("probe-1".into());
        let mut events = vec![ngap, protected, scoped_protected.clone(), released];
        let discovery = discover_sessions(&mut events);
        let text = serde_json::to_string(&discovery).unwrap();
        assert!(!text.contains("\"e-protected\"") && !text.contains(&scoped_protected.event_id), "a superseded copy is never attached");
        assert_eq!(events.len(), 2, "the input keeps neither copy");
        assert!(events.iter().any(|event| event.event_id == "e-released"));
    }

    /// 0.5.73 (Analyzer 2.67.69, point g, cœur #16 7864874324) — un flux N3
    /// classé se rattache au tunnel unique qui porte le même couple exact
    /// (extrémité de destination, TEID), forme normalisée comprise ; un
    /// couple porté par deux tunnels (TEID réutilisé), un TEID seul, une
    /// autre extrémité ou un flux S1-U ne rattachent rien. Comptes publiés.
    #[test]
    fn n3_flows_attach_to_the_tunnel_of_their_exact_pair_2_67_69() {
        let tunnel = |id: &str, source: &str, destination: &str, teid: &str| DiscoveredGtpuTunnel {
            tunnel_id: id.into(),
            teid: teid.into(),
            source_endpoint: source.into(),
            destination_endpoint: destination.into(),
            direction: "UPLINK".into(),
            related_pfcp_session: None,
            first_timestamp_ns: 0,
            last_timestamp_ns: 0,
            packet_count: 1,
            byte_count: 1,
            event_ids: vec![format!("{id}-gpdu")],
        };
        let flow = |id: &str, interface: &str, pairs: &[&str], packet: u64| {
            let mut flow = event(id, "N6-FLOW", "Traffic flow", &[("ue_ip", "psn-ue")], packet);
            flow.interface = interface.into();
            let items: Vec<serde_json::Value> = pairs.iter().map(|pair| serde_json::json!({"name": "gtpu_tunnel", "value": pair})).chain(std::iter::once(serde_json::json!({"name": "app_category", "value": "Web"}))).collect();
            flow.information_elements = serde_json::Value::Array(items).into();
            flow
        };
        let mut tunnels = vec![
            tunnel("t-up", "ran-a", "core-a", "0x2a"),
            tunnel("t-down", "core-a", "ran-a", "0x2b"),
            tunnel("t-reused-1", "ran-b", "core-b", "0x7"),
            tunnel("t-reused-2", "ran-c", "core-b", "0x7"),
        ];
        let events = vec![
            flow("f-exact", "N3", &["tunnel_endpoint_ip=core-a,gtp_teid=0x0000002a", "tunnel_endpoint_ip=ran-a,gtp_teid=0x0000002b"], 1),
            flow("f-reused", "N3", &["tunnel_endpoint_ip=core-b,gtp_teid=0x00000007"], 2),
            flow("f-other-endpoint", "N3", &["tunnel_endpoint_ip=core-x,gtp_teid=0x0000002a"], 3),
            flow("f-teid-only", "N3", &["gtp_teid=0x0000002a"], 4),
            flow("f-lte", "S1-U", &["tunnel_endpoint_ip=core-a,gtp_teid=0x0000002a"], 5),
        ];
        let counts = attach_n3_flows_to_tunnels(&events, &mut tunnels);
        assert_eq!(counts, (1, 3), "1 attached, 3 N3 flows without a unique tunnel; the S1-U flow is not an N3 flow");
        let ids = |position: usize| tunnels[position].event_ids.clone();
        assert_eq!(ids(0), vec!["t-up-gpdu", "f-exact"]);
        assert_eq!(ids(1), vec!["t-down-gpdu", "f-exact"], "uplink and downlink pairs of one flow");
        assert_eq!((ids(2).len(), ids(3).len()), (1, 1), "a reused pair attaches nothing");
        assert_eq!(tunnels[0].packet_count, 1, "the flow is not a tunnel packet");
        // Par la découverte : comptes publiés seulement avec des flux N3.
        let mut plain = vec![event("p", "PFCP", "PFCP Heartbeat Request", &[], 1)];
        assert!(!discover_sessions(&mut plain).event_accounting.contains_key("n3_flows_attached_exact_tunnel"));
    }

    /// 0.5.63 (Analyzer 2.67.33, lot 6a.2, cœur OIRAN-POLARIS #14 7647296075)
    /// — MESURE déclarée : la provenance de segment posée sur TOUS les events
    /// étend la portée d'anneau aux interfaces non SCTP. Une session PFCP à
    /// cheval sur deux fichiers tournés d'une même sonde (l'empreinte du
    /// fichier de la réponse rangée AVANT celle de la requête) : sans
    /// provenance, l'ordre suit les empreintes et la session commence par la
    /// réponse ; avec la provenance, elle commence par la requête (ordre
    /// d'anneau), et son ID — qui lit l'heure du premier event — change.
    #[test]
    fn segment_provenance_orders_non_sctp_events_by_their_ring_0_5_63() {
        let pfcp = |id: &str, name: &str, packet: u64, seconds: i128, capture: &str, segment: Option<(&str, u64)>| {
            let mut event = event(id, "PFCP", name, &[("seid", "0x0000000000000001"), ("pfcp_sequence", "7")], packet);
            event.interface = "N4".into();
            event.probe_id = Some("probe-1".into());
            event.capture_id = capture.into();
            event.timestamp_ns = seconds * 1_000_000_000;
            if let Some((name, rotation)) = segment {
                event.packet_references[0].original_segment_name = Some(name.into());
                event.packet_references[0].rotation_index = Some(rotation);
            }
            event
        };
        let (first, second) = ("n4_20261212T000000Z_00001_20261212000000.pcapng", "n4_20261212T000000Z_00002_20261212000500.pcapng");
        let run = |with_provenance: bool| {
            let mut events = vec![
                pfcp("req", "PFCP Session Establishment Request", 9, 100, "sha256:bbbb", with_provenance.then_some((first, 1))),
                pfcp("resp", "PFCP Session Establishment Response", 1, 101, "sha256:aaaa", with_provenance.then_some((second, 2))),
            ];
            let discovery = discover_sessions(&mut events);
            assert_eq!(discovery.pfcp_sessions.len(), 1);
            discovery.pfcp_sessions[0].clone()
        };
        let (hash_order, ring_order) = (run(false), run(true));
        assert_eq!(hash_order.event_ids.first().map(String::as_str), Some("resp"), "without provenance: digest order");
        assert_eq!(ring_order.event_ids.first().map(String::as_str), Some("req"), "with provenance: ring order");
        assert_ne!(hash_order.pfcp_session_id, ring_order.pfcp_session_id, "the PFCP session id follows the first event");
    }

    /// 0.5.60 (Analyzer 2.67.22, lot B5-seq, cœur OIRAN-POLARIS #14
    /// 7640568185) — handover N2 à cheval sur deux fichiers TOURNÉS d'une même
    /// sonde (capture_id = empreinte de chaque fichier, l'empreinte de la cible
    /// rangée AVANT celle de la source) : les segments portent leur nom dumpcap
    /// et leur `rotation_index`, l'ordre `(run, seq, paquet)` de l'anneau les
    /// rend comparables → 1 contexte. Mêmes noms de segment sur deux sondes →
    /// 2 contextes. Un `rotation_index` qui ne correspond pas au nom → portée
    /// capture, 2 contextes. Un run plus récent vient après un run plus ancien,
    /// quel que soit le `seq`.
    #[test]
    fn rotated_files_of_one_probe_are_ordered_by_their_ring_0_5_60() {
        let scenario = |source: (&str, &str, &str, u64), target: (&str, &str, &str, u64)| {
            let n2 = |id: &str, name: &str, ids: &[(&str, &str)], packet: u64, gnb: &str, (probe, capture, segment, rotation): (&str, &str, &str, u64)| {
                let mut event = event(id, "NGAP", name, ids, packet);
                event.interface = "N2".into();
                event.capture_point_id = "N2".into();
                event.source_address = gnb.into();
                event.probe_id = Some(probe.into());
                event.capture_id = capture.into();
                event.packet_references[0].sctp_association = Some(std::sync::Arc::new(event_schema::SctpAssociationProvenance {
                    association_id: "assoc-fixture".into(),
                    association_generation: 1,
                    verification_tag: 0,
                    first_tsn: None,
                    last_tsn: None,
                    original_segment_name: Some(segment.into()),
                    rotation_index: Some(rotation),
                }));
                event
            };
            let mut events = vec![
                n2("s1", "InitialUEMessage", &[("ran_ue_ngap_id", "1")], 7, "gnb-source", source),
                n2("s2", "InitialContextSetupRequest", &[("ran_ue_ngap_id", "1"), ("amf_ue_ngap_id", "1000")], 8, "gnb-source", source),
                n2("s3", "HandoverRequired", &[("ran_ue_ngap_id", "1"), ("amf_ue_ngap_id", "1000")], 9, "gnb-source", source),
                n2("t1", "HandoverRequest", &[("amf_ue_ngap_id", "1000")], 1, "gnb-target", target),
                n2("t2", "HandoverRequestAcknowledge", &[("amf_ue_ngap_id", "1000"), ("ran_ue_ngap_id", "2")], 2, "gnb-target", target),
                n2("t3", "HandoverNotify", &[("amf_ue_ngap_id", "1000"), ("ran_ue_ngap_id", "2")], 3, "gnb-target", target),
            ];
            discover_sessions(&mut events).ue_contexts.len()
        };
        let first = "n2_20261211T230000Z_00001_20261211230000.pcapng";
        let second = "n2_20261211T230000Z_00002_20261211230500.pcapng";
        let next_run = "n2_20261212T000000Z_00001_20261212000000.pcapng";
        let late_seq = "n2_20261211T230000Z_00009_20261211234000.pcapng";
        assert_eq!(scenario(("probe-1", "sha256:bbbb", first, 1), ("probe-1", "sha256:aaaa", second, 2)), 1, "rotated files of one probe");
        assert_eq!(scenario(("probe-1", "sha256:bbbb", late_seq, 9), ("probe-1", "sha256:aaaa", next_run, 1)), 1, "a later run comes after an earlier one");
        assert_eq!(scenario(("probe-1", "sha256:aaaa", second, 2), ("probe-1", "sha256:bbbb", first, 1)), 2, "target segment before source segment");
        assert_eq!(scenario(("probe-1", "sha256:bbbb", first, 1), ("probe-2", "sha256:aaaa", second, 2)), 2, "two probes");
        assert_eq!(scenario(("probe-1", "sha256:bbbb", first, 7), ("probe-1", "sha256:aaaa", second, 2)), 2, "rotation_index differs from the name");
        assert_eq!(parse_ring_segment_name(first), Some(("n2", "20261211T230000Z", 1)));
        // 0.5.75 (2.68.1, r297) — la forme dumpcap : préfixe, `run` vide, `seq`.
        assert_eq!(parse_ring_segment_name("/vol/n2/n2_00042_20261229100000.pcapng"), Some(("n2", "", 42)));
        let (dump_first, dump_second) = ("n2_00001_20261211230000.pcap", "n2_00002_20261211230500.pcap");
        assert_eq!(scenario(("probe-1", "sha256:bbbb", dump_first, 1), ("probe-1", "sha256:aaaa", dump_second, 2)), 1, "dumpcap form: rotated files of one probe");
        assert_eq!(scenario(("probe-1", "sha256:aaaa", dump_second, 2), ("probe-1", "sha256:bbbb", dump_first, 1)), 2, "dumpcap form: target segment before source segment");
        for name in ["n2_x_00001_20261211230000.pcap", "n2_00001_2026121123000.pcap", "_00001_20261211230000.pcap", "n2_0000a_20261211230000.pcap"] {
            assert_eq!(parse_ring_segment_name(name), None, "{name}");
        }
        for name in ["N2.pcap-abcdef.pcapng", "n2_20261211T230000Z_00001.pcapng", "n2_2026121T230000Z_00001_20261211230000.pcapng", "n2_20261211T230000Z_x1_20261211230000.pcapng"] {
            assert_eq!(parse_ring_segment_name(name), None, "{name}");
        }
    }

    /// 0.5.59 (Analyzer 2.67.21, lot B1, cœur OIRAN-POLARIS #14 7640117078) —
    /// l'ordre n'existe qu'à l'intérieur d'une même `(probe_id, capture_id)`.
    /// Handover N2 complet (source : Initial UE, ICS, HandoverRequired ; cible :
    /// HandoverRequest, Acknowledge, Notify) :
    /// - source et cible dans la même capture de la même sonde → 1 contexte ;
    /// - source et cible dans deux captures → 2 contextes, QUEL QUE SOIT l'ordre
    ///   des empreintes (`sha256:aaa…` avant ou après `sha256:bbb…`) : la règle
    ///   « Required avant Request » ne se décide plus en comparant deux
    ///   empreintes. Avant 0.5.59, l'un des deux sens fusionnait, l'autre non ;
    /// - même nom de capture sur deux sondes → 2 contextes.
    /// La clé `(probe_id, capture_id, seq)` range toujours les events de façon
    /// totale (`deterministic_sort`).
    #[test]
    fn n2_handover_order_exists_only_inside_one_probe_capture_0_5_59() {
        let scenario = |source: (&str, &str), target: (&str, &str)| {
            let n2 = |id: &str, name: &str, ids: &[(&str, &str)], packet: u64, gnb: &str, (probe, capture): (&str, &str)| {
                let mut event = event(id, "NGAP", name, ids, packet);
                event.interface = "N2".into();
                event.capture_point_id = "N2".into();
                event.source_address = gnb.into();
                event.probe_id = Some(probe.into());
                event.capture_id = capture.into();
                event
            };
            let mut events = vec![
                n2("s1", "InitialUEMessage", &[("ran_ue_ngap_id", "1")], 1, "gnb-source", source),
                n2("s2", "InitialContextSetupRequest", &[("ran_ue_ngap_id", "1"), ("amf_ue_ngap_id", "1000")], 2, "gnb-source", source),
                n2("s3", "HandoverRequired", &[("ran_ue_ngap_id", "1"), ("amf_ue_ngap_id", "1000")], 3, "gnb-source", source),
                n2("t1", "HandoverRequest", &[("amf_ue_ngap_id", "1000")], 4, "gnb-target", target),
                n2("t2", "HandoverRequestAcknowledge", &[("amf_ue_ngap_id", "1000"), ("ran_ue_ngap_id", "2")], 5, "gnb-target", target),
                n2("t3", "HandoverNotify", &[("amf_ue_ngap_id", "1000"), ("ran_ue_ngap_id", "2")], 6, "gnb-target", target),
            ];
            discover_sessions(&mut events).ue_contexts.len()
        };
        let (a, b) = ("sha256:aaaa", "sha256:bbbb");
        assert_eq!(scenario(("probe-1", a), ("probe-1", a)), 1, "same probe, same capture: one context");
        assert_eq!(scenario(("probe-1", a), ("probe-1", b)), 2, "source capture hash before target hash");
        assert_eq!(scenario(("probe-1", b), ("probe-1", a)), 2, "source capture hash after target hash");
        assert_eq!(scenario(("probe-1", a), ("probe-2", a)), 2, "same capture name on two probes");
        let x = event("x", "NGAP", "InitialUEMessage", &[], 9);
        let mut y = event("y", "NGAP", "InitialUEMessage", &[], 1);
        y.probe_id = Some("probe-2".into());
        assert!(!key_before(&canonical_sort_key(&x), &canonical_sort_key(&y)));
        assert!(!key_before(&canonical_sort_key(&y), &canonical_sort_key(&x)));
        assert!(canonical_sort_key(&x) < canonical_sort_key(&y), "total order: empty probe first");
    }

    /// 0.5.45 (Analyzer 2.66.6, cœur #14 7610183427) — continuité LTE à
    /// travers un handover X2 :
    /// - IE 88 `source_mme_ue_s1ap_id` égal au `mme` de la source et
    ///   Acknowledge → 1 session ; idem avec Failure (X2 refusé) ;
    /// - aller-retour vers un eNB qui réutilise son identifiant → 1 session,
    ///   aucun contexte perdu (union des contextes reliés) ;
    /// - IE 88 DIFFÉRENT (variante de la mutation M2) → 2 sessions ;
    /// - source déjà libérée avant le PathSwitchRequest → 2 sessions ;
    /// - même `mme` réutilisé par un 2ᵉ UE sans handover → 2 sessions (jamais
    ///   par le `mme` seul).
    #[test]
    fn lte_handover_continuity_0_5_45() {
        let s1 = |id: &str, name: &str, ids: &[(&str, &str)], packet: u64| {
            let mut event = event(id, "S1AP", name, ids, packet);
            event.interface = "S1-MME".into();
            event
        };
        let attach = vec![
            s1("a1", "InitialUEMessage", &[("enb_ue_s1ap_id", "100")], 1),
            s1("a2", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 2),
        ];
        let switch = |source_mme: &str, base: u64, enb: &str| {
            vec![
                s1(&format!("s{base}"), "PathSwitchRequest", &[("enb_ue_s1ap_id", enb), ("source_mme_ue_s1ap_id", source_mme)], base),
                s1(&format!("k{base}"), "PathSwitchRequestAcknowledge", &[("enb_ue_s1ap_id", enb), ("mme_ue_s1ap_id", "7")], base + 1),
            ]
        };
        let x2 = [attach.clone(), switch("7", 3, "200")].concat();
        assert_eq!(discover_lte_sessions(&x2).len(), 1, "X2 with IE 88 = source mme: one session");
        // Option (a) : un X2 refusé (Failure) rejoint aussi la session.
        let refused = [
            attach.clone(),
            vec![
                s1("f3", "PathSwitchRequest", &[("enb_ue_s1ap_id", "200"), ("source_mme_ue_s1ap_id", "7")], 3),
                s1("f4", "PathSwitchRequestFailure", &[("enb_ue_s1ap_id", "200"), ("mme_ue_s1ap_id", "7")], 4),
            ],
        ]
        .concat();
        assert_eq!(discover_lte_sessions(&refused).len(), 1, "refused X2 (Failure, IE 88 = source mme): one session");
        let ping_pong = [x2.clone(), switch("7", 5, "100")].concat();
        assert_eq!(discover_lte_sessions(&ping_pong).len(), 1, "X2 back to an eNB reusing its id: one session, none lost");
        let other_source = [attach.clone(), switch("8", 3, "200")].concat();
        assert_eq!(discover_lte_sessions(&other_source).len(), 2, "IE 88 differs from the source mme: no merge");
        let released = [
            attach.clone(),
            vec![s1("r1", "UEContextReleaseComplete", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 3)],
            switch("7", 4, "200"),
        ]
        .concat();
        assert_eq!(discover_lte_sessions(&released).len(), 2, "source released before the path switch: no merge");
        let reuse = vec![
            s1("b1", "InitialUEMessage", &[("enb_ue_s1ap_id", "100")], 1),
            s1("b2", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 2),
            s1("b3", "UEContextReleaseComplete", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 3),
            s1("b4", "InitialUEMessage", &[("enb_ue_s1ap_id", "300")], 4),
            s1("b5", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "300"), ("mme_ue_s1ap_id", "7")], 5),
        ];
        assert_eq!(discover_lte_sessions(&reuse).len(), 2, "mme reused without handover: two sessions");
        // 0.5.46 (Analyzer 2.66.6-b) — un UEContextReleaseCommand qui ne porte
        // que le `mme` rejoint le contexte UNIQUE et OUVERT de ce `mme` à son
        // instant, même quand le `mme` est réutilisé ensuite par un autre UE.
        let released_twice = vec![
            s1("c1", "InitialUEMessage", &[("enb_ue_s1ap_id", "100")], 1),
            s1("c2", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 2),
            s1("c3", "UEContextReleaseCommand", &[("mme_ue_s1ap_id", "7")], 3),
            s1("c4", "UEContextReleaseComplete", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 4),
            s1("c5", "InitialUEMessage", &[("enb_ue_s1ap_id", "300")], 5),
            s1("c6", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "300"), ("mme_ue_s1ap_id", "7")], 6),
            s1("c7", "UEContextReleaseCommand", &[("mme_ue_s1ap_id", "7")], 7),
            s1("c8", "UEContextReleaseComplete", &[("enb_ue_s1ap_id", "300"), ("mme_ue_s1ap_id", "7")], 8),
        ];
        let sessions = discover_lte_sessions(&released_twice);
        assert_eq!(sessions.len(), 2);
        let owner_of = |id: &str| sessions.iter().position(|session| session.event_ids.iter().any(|event| event == id));
        assert_eq!(owner_of("c3"), owner_of("c2"), "first command with the first UE");
        assert_eq!(owner_of("c7"), owner_of("c6"), "second command with the second UE");
        assert_ne!(owner_of("c2"), owner_of("c6"));
        // Deux contextes OUVERTS avec ce `mme` : ambiguïté, aucun rattachement.
        let ambiguous = vec![
            s1("d1", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "100"), ("mme_ue_s1ap_id", "7")], 1),
            s1("d2", "InitialContextSetupRequest", &[("enb_ue_s1ap_id", "300"), ("mme_ue_s1ap_id", "7")], 2),
            s1("d3", "UEContextReleaseCommand", &[("mme_ue_s1ap_id", "7")], 3),
        ];
        let sessions = discover_lte_sessions(&ambiguous);
        assert!(sessions.iter().all(|session| !session.event_ids.iter().any(|event| event == "d3")), "ambiguous: not attached");
    }

    #[test]
    fn sctp_continuity_links_pdu_fragments_without_moving_events() {
        let ids = [("ran_ue_ngap_id", "6"), ("amf_ue_ngap_id", "6"), ("pdu_session_id", "1")];
        let make = |id: &str, name: &str, second: bool, packet: u64, tsn, generation| {
            let mut event = event(id, "NGAP", name, &ids, packet);
            event.interface = "N2".into();
            event.capture_point_id = "N2".into();
            event.capture_id = if second { "aaa-behind" } else { "zzz-ahead" }.into();
            event.source_address = "192.0.2.1".into();
            event.destination_address = "192.0.2.2".into();
            event.source_json = serde_json::json!({"sctp_ports": [38412, 34829]}).into();
            let reference = &mut event.packet_references[0];
            reference.source_file = if second {
                "n2_20261119T231700Z_00020_20261120181703.pcapng"
            } else {
                "n2_20261119T231700Z_00019_20261120171703.pcapng"
            }.into();
            let original_segment_name = Some(std::mem::replace(&mut reference.source_file, "N2.pcap-abcdef.pcapng".into()).into());
            reference.sctp_association = Some(std::sync::Arc::new(event_schema::SctpAssociationProvenance {
                association_id: "wire-association".into(),
                association_generation: generation,
                verification_tag: 17,
                first_tsn: Some(tsn),
                last_tsn: Some(tsn),
                original_segment_name,
                rotation_index: Some(if second { 20 } else { 19 }),
            }));
            event
        };
        let mut active = make("active", "InitialContextSetupResponse", false, 1, 7, 4);
        let mut opening = make("opening", "InitialContextSetupRequest", true, 1, 4, 0);
        active.identifiers.pop();
        opening.identifiers.pop();
        let mut close = make("close", "UEContextReleaseComplete", true, 4, 2, 0);
        close.identifiers.pop();
        let mut setup = make("setup", "PDUSessionResourceSetupRequest", false, 2, u32::MAX, 4);
        let release = make("release", "PDUSessionResourceReleaseCommand", true, 2, 0, 0);
        let mut reopen = make("reopen", "PDUSessionResourceSetupRequest", true, 3, 1, 0);
        setup.identifiers.push(("gtp_teid".into(), "0x3754".into()));
        reopen.identifiers.push(("gtp_teid".into(), "0x59d4".into()));
        let events = vec![reopen, release, setup, opening, close, active];
        let report = |events: &[EventRecord]| {
            serde_json::to_value(discover_sessions(&mut events.to_vec())).unwrap()
        };
        let mut measured = report(&events);
        let sessions = measured["pdu_sessions"].as_array().unwrap();
        let session_for = |id: &str| {
            sessions.iter().find(|session| session["event_ids"].as_array().unwrap().iter().any(|value| value == id))
                .unwrap()["session_id"].clone()
        };
        let predecessor = session_for("setup");
        let successor = session_for("release");
        assert_ne!(predecessor, successor);
        assert_eq!(session_for("reopen"), successor);
        assert_eq!(measured["sctp_continuity_links"], serde_json::json!([{
            "predecessor_session_id": predecessor,
            "successor_session_id": successor,
            "setup_event_id": "setup",
            "release_event_id": "release"
        }]));

        let mut historical = events.clone();
        for event in &mut historical {
            event.packet_references[0].sctp_association = None;
        }
        let historical_result = report(&historical);
        assert!(historical_result.get("sctp_continuity_links").is_none());
        measured.as_object_mut().unwrap().remove("sctp_continuity_links");
        // 0.5.60 (lot B5-seq, cœur #14 7640568185) — MIGRÉ (déclaré) : avec
        // la provenance, les segments 19 et 20 se rangent dans l'ordre de
        // l'anneau (19 puis 20) ; sans elle, dans l'ordre des empreintes
        // (`aaa-behind` du segment 20 avant `zzz-ahead` du 19). Les sessions
        // ont le même contenu ; seul le numéro de génération des deux
        // contextes, donc leurs ID, suit désormais l'anneau. On compare après
        // avoir renommé les ID de `measured` vers ceux de la session de même
        // contenu dans `historical`.
        let mut renamed = serde_json::to_string(&measured).unwrap();
        let by_content = |report: &Value| -> Vec<(Vec<String>, String, String)> {
            let mut rows: Vec<_> = report["pdu_sessions"].as_array().unwrap().iter().map(|session| {
                let mut ids: Vec<String> = session["event_ids"].as_array().unwrap().iter().map(|id| id.as_str().unwrap().to_owned()).collect();
                ids.sort();
                (ids, session["session_id"].as_str().unwrap().to_owned(), session["ue_context_id"].as_str().unwrap().to_owned())
            }).collect();
            rows.sort();
            rows
        };
        let (now, before) = (by_content(&measured), by_content(&historical_result));
        assert_eq!(now.iter().map(|row| &row.0).collect::<Vec<_>>(), before.iter().map(|row| &row.0).collect::<Vec<_>>(), "same sessions by content");
        let mut renames: Vec<(String, String)> = Vec::new();
        for (row_now, row_before) in now.iter().zip(&before) {
            renames.push((row_now.1.clone(), row_before.1.clone()));
            renames.push((row_now.2.clone(), row_before.2.clone()));
        }
        let mut contexts: Vec<(&str, &str)> = Vec::new();
        for ue in measured["ue_contexts"].as_array().unwrap() {
            let context = ue["context_id"].as_str().unwrap();
            if let Some((_, old)) = renames.iter().find(|(new, _)| new == context) {
                let old_ue = historical_result["ue_contexts"].as_array().unwrap().iter().find(|ue| ue["context_id"] == old.as_str()).unwrap();
                contexts.push((ue["pseudonym"].as_str().unwrap(), old_ue["pseudonym"].as_str().unwrap()));
            }
        }
        renames.extend(contexts.into_iter().map(|(a, b)| (a.to_owned(), b.to_owned())));
        // Les ID de procédure dérivent du contexte : appariés par contenu.
        for procedure in measured["procedures"].as_array().unwrap() {
            let twin = historical_result["procedures"].as_array().unwrap().iter().find(|other| {
                other["procedure_type"] == procedure["procedure_type"] && other["event_ids"] == procedure["event_ids"]
            });
            if let Some(twin) = twin {
                renames.push((procedure["procedure_id"].as_str().unwrap().to_owned(), twin["procedure_id"].as_str().unwrap().to_owned()));
            }
        }
        for (index, (new, _)) in renames.iter().enumerate() {
            renamed = renamed.replace(new.as_str(), &format!("@@{index}@@"));
        }
        for (index, (_, old)) in renames.iter().enumerate() {
            renamed = renamed.replace(&format!("@@{index}@@"), old);
        }
        // Les listes de sessions, contextes et procédures suivent l'ordre de
        // traitement : comparées triées.
        fn sorted(value: &Value) -> Value {
            match value {
                Value::Array(items) => {
                    let mut items: Vec<Value> = items.iter().map(sorted).collect();
                    if items.iter().all(Value::is_object) {
                        items.sort_by_key(|item| item.to_string());
                    }
                    Value::Array(items)
                }
                Value::Object(map) => Value::Object(map.iter().map(|(key, item)| (key.clone(), sorted(item))).collect()),
                other => other.clone(),
            }
        }
        let mut renamed: Value = serde_json::from_str(&renamed).unwrap();
        let mut historical_result = historical_result.clone();
        let generations = |report: &mut Value| -> Vec<u64> {
            let mut all: Vec<u64> = report["ue_contexts"].as_array_mut().unwrap().iter_mut().map(|ue| {
                ue.as_object_mut().unwrap().remove("lifecycle_generation").and_then(|value| value.as_u64()).unwrap()
            }).collect();
            all.sort();
            all
        };
        assert_eq!(generations(&mut renamed), generations(&mut historical_result), "same generations, renumbered");
        assert_eq!(sorted(&renamed), sorted(&historical_result), "only the additive link and the generation numbering may differ");
        assert_ne!(measured["pdu_sessions"], historical_result["pdu_sessions"], "the ring order numbers the generations chronologically");

        for mismatch in ["tsn", "tag", "direction", "port", "generation", "rotation", "missing"] {
            let mut adverse = events.clone();
            let target_id = if mismatch == "generation" { "reopen" } else { "release" };
            let event = adverse.iter_mut().find(|event| event.event_id == target_id).unwrap();
            let reference = &mut event.packet_references[0];
            let association = std::sync::Arc::make_mut(reference.sctp_association.as_mut().unwrap());
            match mismatch {
                "tsn" => association.first_tsn = Some(1),
                "tag" => association.verification_tag += 1,
                "direction" => std::mem::swap(&mut event.source_address, &mut event.destination_address),
                "port" => event.source_json.modify(|source| source["sctp_ports"][0] = serde_json::json!(38413)),
                "generation" => association.association_generation += 1,
                "rotation" => association.rotation_index = Some(22),
                "missing" => association.first_tsn = None,
                _ => unreachable!(),
            }
            assert!(report(&adverse).get("sctp_continuity_links").is_none(), "{mismatch}");
        }
    }

    /// 2.9.9 (#9 comment 6725858177) — `attach_sbi_to_sessions`
    /// rattache un SBI à sa PDU session par clé exacte. ANR2 a
    /// publié sur le run `5g-session-5e3fc8ce83936ea0` :
    ///   * NGAP `PDUSessionResourceSetupRequest` : PDU 1,
    ///     `subscriber_pseudonym=psn-aaa…` (ex. valeur ANR2 pour
    ///     N2), tunnel UL `0xd4a6` / `10.77.22.13`.
    ///   * NGAP `PDUSessionResourceSetupResponse` : PDU 1.
    ///   * SBI `CreateSMContext` : PDU 1,
    ///     `subscriber_pseudonym` SBI body — doit MATCHER le N2
    ///     via `(pseudo, pdu_session_id)`.
    ///   * SBI `N1N2MessageTransfer` : PDU 1 + tunnel `0xd4a6` /
    ///     `10.77.22.13` — doit MATCHER par TEID/IP même si le
    ///     `subscriber_pseudonym` SBI diffère (cas réel ANR2).
    ///
    /// Négatif : SBI avec TEID ≠ `0xd4a7` + pseudo différent → non
    /// rattaché, reste dans `unmatched`.
    /// 2.9.15 (#9 comment 6728928219) — ANR2 a prouvé que
    /// `attach_sbi_to_sessions` 2.9.9 ne rattachait toujours pas
    /// le SBI à la session sur le run réel
    /// `tpl-small-traffic-276467540950` /
    /// `5g-session-5f3245de7580dee3`. La clé est présente et
    /// identique dans les trois événements (TEID 0x25fb, IP
    /// 10.77.22.13), mais le N2 publie son tuple sous
    /// `item_0_tunnel_ip_ul` + `item_0_gtp_teid_ul` (préfixe +
    /// suffixe directionnel) et non pas comme `tunnel_endpoint_ip`
    /// plat. La lecture pré-2.9.15 ne trouvait rien côté session
    /// → `tunnel_idx` vide → SBI jamais rattaché.
    ///
    /// 2.9.15 : `attach_sbi_to_sessions` scanne désormais TOUS
    /// les identifiers N2/NAS pour les paires
    /// `*tunnel_(endpoint_ip|ip_ul|ip_dl|ip)` ↔ `*gtp_teid(_ul|_dl)?`
    /// avec le MÊME préfixe. Les shapes `item_0_…` produites par
    /// l'ANR2 déclenchent désormais l'indexation.
    #[test]
    fn sbi_attach_matches_item_0_directional_tunnel_names_anr2_6728928219() {
        // N2 PDUSessionResourceSetupRequest avec les noms
        // RÉELS publiés par ANR2 sur le run du 2026-11-08 :
        //   item_0_tunnel_ip_ul = 10.77.22.13
        //   item_0_gtp_teid_ul  = 0x25fb
        let n2 = event(
            "evt-1e27eff0f6589f86",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
                ("item_0_tunnel_ip_ul", "10.77.22.13"),
                ("item_0_gtp_teid_ul", "0x25fb"),
            ],
            1,
        );
        let n2_resp = event(
            "evt-n2-resp",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
            ],
            2,
        );
        // SBI N1N2MessageTransfer publie le tuple sous les noms
        // PLATS `tunnel_endpoint_ip` / `gtp_teid`.
        let sbi = event(
            "evt-45eedbe889db2938",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x25fb"),
            ],
            3,
        );
        let events = vec![n2, n2_resp, sbi];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 1);
        let session = &discovery.pdu_sessions[0];
        assert!(
            session.event_ids.iter().any(|id| id == "evt-45eedbe889db2938"),
            "SBI evt-45eedbe889db2938 doit être rattaché par (item_0_tunnel_ip_ul, item_0_gtp_teid_ul) normalisés ; event_ids={:?}",
            session.event_ids
        );
        assert!(
            session.interfaces.iter().any(|i| i == "SBI-HTTP2"),
            "SBI-HTTP2 doit apparaître dans session.interfaces"
        );
    }

    /// 2.9.17 (#9 comment 6738246907) — Rejoue le run réel
    /// `5g-session-936f7625b33cbfd1`. ANR2 a prouvé que 2.9.16
    /// laissait toujours SBI OUVERT parce que
    /// `decoder-ngap:834-847` n'ajoute dans `session_identifiers`
    /// que les bare keys (`tunnel_ip_ul`, `gtp_teid_ul`), pas les
    /// préfixées `item_0_tunnel_ip_ul` qu'il produit dans la chaîne
    /// composite d'une IE (ex. « UL NG-U UP TNL Information »).
    ///
    /// 2.9.17 étend `attach_sbi_to_sessions` pour parser aussi les
    /// IE composites. Le test insère les event_id réels d'ANR2 et
    /// place le tuple TEID/IP dans un IE value, PAS dans
    /// session_identifiers — la forme exacte produite par
    /// `decoder-ngap::append_sureq_item_summary`.
    #[test]
    fn sbi_attach_reads_tunnel_from_information_elements_anr2_6738246907_2_9_17() {
        // Helper inline : construit un event avec IE composite.
        fn event_with_ie_value(
            id: &str,
            protocol: &str,
            name: &str,
            ids: &[(&str, &str)],
            ie_value: &str,
            packet: u64,
        ) -> EventRecord {
            let mut e = event(id, protocol, name, ids, packet);
            e.information_elements = serde_json::json!([
                {
                    "id": 74,
                    "name": "UL NG-U UP TNL Information",
                    "value": ie_value,
                    "length": ie_value.len() as u64,
                }
            ]).into();
            e
        }

        // N2 PDUSessionResourceSetupRequest : session_identifiers
        // ne porte QUE pdu_session_id (bare) ; le tuple TEID/IP
        // est dans la chaîne value d'une IE sous forme
        // `item_0_tunnel_ip_ul=…,item_0_gtp_teid_ul=…`.
        let n2_req = event_with_ie_value(
            "evt-n2-936f7625",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
            ],
            "item_0_pdu_session_id=1,item_0_sst=1,item_0_tunnel_ip_ul=10.77.22.13,item_0_gtp_teid_ul=0x9ab3,item_0_pdu_session_type=IPv4",
            1,
        );
        let n2_resp = event(
            "evt-n2-resp-936f7625",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
            ],
            2,
        );
        // SBI N1N2MessageTransfer : tuple plat dans
        // session_identifiers (décodeur SBI 2.9.9+ fait les deux).
        let sbi = event(
            "evt-sbi-936f7625",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x9ab3"),
            ],
            3,
        );
        let events = vec![n2_req, n2_resp, sbi];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 1, "une PDU session");
        let session = &discovery.pdu_sessions[0];
        assert!(
            session.event_ids.iter().any(|id| id == "evt-sbi-936f7625"),
            "SBI doit être rattaché via le tuple extrait de l'IE composite ; event_ids={:?}",
            session.event_ids
        );
        assert!(
            session.interfaces.iter().any(|i| i == "SBI-HTTP2"),
            "interfaces doit inclure SBI-HTTP2"
        );
    }

    #[test]
    fn sbi_attach_rules_match_anr2_production_shapes_2_9_9() {
        let shared_pseudo = "psn-fakeanr2n2sbi0000000000000000";
        let n2_request = event(
            "evt-n2-req",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
                ("subscriber_pseudonym", shared_pseudo),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0xd4a6"),
            ],
            1,
        );
        let n2_response = event(
            "evt-n2-resp",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
            ],
            2,
        );
        let sbi_create = event(
            "evt-sbi-create",
            "SBI-HTTP2",
            "CreateSMContext",
            &[
                ("pdu_session_id", "1"),
                ("subscriber_pseudonym", shared_pseudo),
            ],
            3,
        );
        // ANR2 réel : URI SBI porte un pseudo DIFFÉRENT du pseudo
        // body (dérivation sur IE différentes), mais le tuple
        // (IP, TEID) extrait du `n2SmInfo` est le même que N2.
        let sbi_n1n2 = event(
            "evt-sbi-n1n2",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            &[
                ("pdu_session_id", "1"),
                ("subscriber_pseudonym", "psn-sbi-uri-divergent-dddddddddddd"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                // 2.9.9 : forme non-paddée. La normalisation
                // partagée l'égalise avec le N4 0x0000d4a6.
                ("gtp_teid", "0xd4a6"),
            ],
            4,
        );
        // Négatif : TEID différent + pseudo différent → non rattaché.
        let sbi_outsider = event(
            "evt-sbi-outsider",
            "SBI-HTTP2",
            "CreateSMContext",
            &[
                ("pdu_session_id", "1"),
                ("subscriber_pseudonym", "psn-another-subscriber-00000000"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0xd4a7"),
            ],
            5,
        );

        let events = vec![n2_request, n2_response, sbi_create, sbi_n1n2, sbi_outsider];
        let discovery = discover_sessions(&mut events.clone());
        // 2.67.67 (B) — le SBI d'un autre abonné, sans aucune session
        // candidate, forme sa propre session `SBI_ONLY` : jamais rattaché à
        // la session N2.
        let (sbi_only, n2_sessions): (Vec<_>, Vec<_>) =
            discovery.pdu_sessions.iter().partition(|session| session.correlation_status == "SBI_ONLY");
        assert_eq!(n2_sessions.len(), 1, "une seule PDU session");
        assert_eq!(sbi_only.len(), 1);
        assert_eq!(sbi_only[0].event_ids, vec!["evt-sbi-outsider".to_owned()]);
        assert!(sbi_only[0].ue_context_id.is_empty());
        let session = n2_sessions[0];
        assert_eq!(session.pdu_session_id, "1");
        // Les deux SBI valides sont rattachés via respectivement
        // (pseudo, pduSessionId) et (TEID, IP).
        assert!(
            session.event_ids.iter().any(|id| id == "evt-sbi-create"),
            "SBI CreateSMContext doit être rattaché par (pseudo, pduSessionId)"
        );
        assert!(
            session.event_ids.iter().any(|id| id == "evt-sbi-n1n2"),
            "SBI N1N2MessageTransfer doit être rattaché par (TEID, IP)"
        );
        // Le SBI avec TEID ≠ et pseudo différent reste non rattaché.
        assert!(
            !session.event_ids.iter().any(|id| id == "evt-sbi-outsider"),
            "SBI avec TEID ≠ et pseudo différent ne doit PAS être rattaché"
        );
        assert!(
            !discovery.unmatched_event_ids.contains(&"evt-sbi-outsider".to_string()),
            "2.67.67 : SBI outsider dans sa session SBI_ONLY"
        );
        // Prouve la règle : aucun critère temporel. Le SBI
        // outsider a le TS le plus élevé, pourtant il n'est PAS
        // rattaché — l'attache n'est jamais faite par ts.
    }

    #[test]
    fn reconstructs_ue_and_pdu_context() {
        let mut events = vec![event(
            "n",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "4"),
                ("pdu_session_id", "1"),
            ],
            1,
        )];
        let r = reconstruct(
            events,
            ReconstructionHints {
                ue_pseudonym: Some("UE-A".into()),
                ..Default::default()
            },
        );
        assert_eq!(r.ue.ran_ue_ngap_id.as_deref(), Some("4"));
        assert_eq!(r.ue.pdu_session_id.as_deref(), Some("1"));
    }

    #[test]
    fn reconstructs_pfcp_session() {
        let mut events = vec![event(
            "p",
            "PFCP",
            "PFCP Session Establishment Response",
            &[("pfcp_sequence", "2"), ("f_seid", "0x2"), ("pdr_id", "1")],
            1,
        )];
        let r = reconstruct(events, Default::default());
        assert_eq!(r.pfcp.state, "ESTABLISHED");
        assert_eq!(r.pfcp.pdr_ids, vec!["1"]);
    }

    /// 2.15.0 (ANR1 #10 6883006379) — test de régression fidèle
    /// aux payloads ANR1 sur la session `5g-session-c330d205adafa233` :
    /// le shard JSONL contient la `PFCP Session Establishment
    /// Request` (type 50, `pfcp_sequence=2209`) mais la découverte
    /// 5G de session n'a pas inclus son `event_id` dans la
    /// sélection initiale (seuls la Response et la Modification y
    /// étaient). `expand_pfcp_session_members` doit re-rattacher
    /// la Request par match `pfcp_sequence`, puis `reconstruct`
    /// doit la classifier `Association::Session`.
    #[test]
    fn expand_pfcp_session_members_pulls_request_absent_from_initial_selection() {
        // IDs et pfcp_sequence (2209/2210) repris tels quels du
        // commentaire #10 6883006379.
        let request = event(
            "evt-349c72dc0f5510c3",
            "PFCP",
            "PFCP Session Establishment Request",
            &[("pfcp_sequence", "2209")],
            1,
        );
        let response = event(
            "evt-104645ebe2174b02",
            "PFCP",
            "PFCP Session Establishment Response",
            &[("pfcp_sequence", "2209"), ("f_seid", "0x314")],
            2,
        );
        let modif = event(
            "evt-aa1b0ac453b62fd9",
            "PFCP",
            "PFCP Session Modification Request",
            &[("pfcp_sequence", "2210"), ("f_seid", "0x314")],
            3,
        );
        let events = vec![request, response, modif];
        // Sélection initiale : seuls Response et Modification
        // (comme observé en prod, la Request manque).
        let selection: BTreeSet<String> = [
            "evt-104645ebe2174b02".to_string(),
            "evt-aa1b0ac453b62fd9".to_string(),
        ]
        .into_iter()
        .collect();
        let expanded = expand_pfcp_session_members(&events, &selection);
        assert!(
            expanded.contains("evt-349c72dc0f5510c3"),
            "the PFCP Session Establishment Request must be re-included \
             via pfcp_sequence=2209 match, got {expanded:?}"
        );
        assert_eq!(expanded.len(), 3, "selection must contain 3 events");

        // Après expand, reconstruct doit classifier les 3 PFCP
        // events comme Association::Session.
        let selected = events
            .iter()
            .filter(|event| expanded.contains(&event.event_id))
            .cloned()
            .collect::<Vec<_>>();
        let r = reconstruct(selected, Default::default());
        assert_eq!(r.events.len(), 3, "all 3 events must enter reconstruct");
        for event in &r.events {
            assert_eq!(
                r.association.get(&event.event_id),
                Some(&Association::Session),
                "PFCP event {} must be Association::Session",
                event.event_id
            );
        }
    }

    /// 2.15.0 — garde : si la sélection initiale ne contient aucun
    /// event PFCP, l'expansion est un no-op. On ne tire pas des
    /// events PFCP non liés dans la session.
    #[test]
    fn expand_pfcp_session_members_is_noop_without_pfcp_seed() {
        let ngap = event(
            "ngap-01",
            "NGAP",
            "InitialUEMessage",
            &[("ran_ue_ngap_id", "1")],
            1,
        );
        let pfcp = event(
            "pfcp-99",
            "PFCP",
            "PFCP Session Establishment Request",
            &[("pfcp_sequence", "999")],
            2,
        );
        let events = vec![ngap, pfcp];
        let selection: BTreeSet<String> = ["ngap-01".to_string()].into_iter().collect();
        let expanded = expand_pfcp_session_members(&events, &selection);
        assert_eq!(expanded.len(), 1, "no PFCP seed → no PFCP sibling pulled in");
        assert!(expanded.contains("ngap-01"));
        assert!(!expanded.contains("pfcp-99"));
    }

    /// 2.15.0 — garde : un `f_seid` nul (`0x0000000000000000`) ne
    /// doit jamais faire match (plusieurs sessions partagent le
    /// placeholder nul à la création).
    #[test]
    fn expand_pfcp_session_members_ignores_null_seid() {
        let seed = event(
            "pfcp-seed",
            "PFCP",
            "PFCP Session Establishment Response",
            &[("f_seid", "0x0000000000000000"), ("pfcp_sequence", "1")],
            1,
        );
        let other = event(
            "pfcp-other",
            "PFCP",
            "PFCP Session Establishment Request",
            &[("f_seid", "0x0000000000000000"), ("pfcp_sequence", "2")],
            2,
        );
        let events = vec![seed, other];
        let selection: BTreeSet<String> = ["pfcp-seed".to_string()].into_iter().collect();
        let expanded = expand_pfcp_session_members(&events, &selection);
        assert!(!expanded.contains("pfcp-other"), "null f_seid must not create a match");
    }

    #[test]
    fn missing_messages_remain_incomplete() {
        let r = reconstruct(Vec::new(), Default::default());
        assert_eq!(r.ue.state, "INCOMPLETE");
        assert_eq!(r.pfcp.state, "INCOMPLETE");
    }

    #[test]
    fn duplicate_event_ids_are_reported_not_dropped() {
        let e = event("same", "NGAP", "x", &[], 1);
        let r = reconstruct(vec![e.clone(), e], Default::default());
        assert_eq!(r.events.len(), 2);
        assert_eq!(r.duplicate_event_ids, vec!["same"]);
    }

    #[test]
    fn ordering_is_deterministic() {
        let mut events = vec![
            event("b", "NGAP", "x", &[], 2),
            event("a", "NGAP", "x", &[], 1),
        ];
        deterministic_sort(&mut events);
        assert_eq!(events[0].event_id, "a");
    }

    #[test]
    fn provenance_is_required_and_preserved() {
        let e = event("a", "NGAP", "x", &[], 1);
        assert!(e.has_provenance());
        let r = reconstruct(vec![e], Default::default());
        assert!(r.events[0].has_provenance());
    }

    /// 0.5.48 (Analyzer 2.67.1, option (b) du cœur 7616015300) — un contexte
    /// 5G sans PDU AVEC son `InitialUEMessage` devient une session de
    /// signalisation (clé stable) ; un contexte sans PDU NI ouverture (fin
    /// d'un contexte ouvert avant la capture) ne devient pas une session :
    /// ses events sont non rattachés, raison `CONTEXT_OPENED_BEFORE_CAPTURE`.
    /// 2.67.67 (cœur #16 7738527956) — garde complétée, règle (b) renversée
    /// sous seuil : ce contexte-ci n'a que des libérations, il reste non
    /// rattaché ; un contexte sans ouverture avec un autre message devient
    /// une session observée (`contexts_opened_before_the_capture_…_2_67_67`).
    #[test]
    fn only_contexts_opened_in_the_capture_become_signalling_sessions_0_5_48() {
        let build = || {
            vec![
                event("open-a", "NGAP", "InitialUEMessage", &[("ran_ue_ngap_id", "21")], 1),
                event("open-b", "NGAP", "DownlinkNASTransport", &[("ran_ue_ngap_id", "21"), ("amf_ue_ngap_id", "121")], 2),
                event("tail-a", "NGAP", "UEContextReleaseCommand", &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")], 3),
                event("tail-b", "NGAP", "UEContextReleaseComplete", &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")], 4),
            ]
        };
        let result = discover_sessions(&mut build());
        let signalling: Vec<_> = result.pdu_sessions.iter().filter(|session| session.pdu_session_id.is_empty()).collect();
        assert_eq!(signalling.len(), 1, "{:?}", result.pdu_sessions);
        assert!(signalling[0].session_id.starts_with("5g-signalling-"));
        assert_eq!(signalling[0].event_ids, vec!["open-a".to_owned(), "open-b".to_owned()]);
        assert_eq!(result.context_opened_before_capture_event_ids, vec!["tail-a".to_owned(), "tail-b".to_owned()]);
        assert!(result.unmatched_event_ids.contains(&"tail-a".to_owned()));
        assert_eq!(result.event_accounting["unmatched_context_opened_before_capture"], 2);
        // Clé stable : même découverte, même identifiant.
        assert_eq!(discover_sessions(&mut build()).pdu_sessions[0].session_id, signalling[0].session_id);
    }

    /// Jeux d'events tels qu'un anneau tourné les verrait (2.67.67) : le jeu
    /// de référence et les 13 jeux S5_2 sans leurs `InitialUEMessage` ni leurs
    /// `PDUSessionResource*` (UE attachés avant la capture), plus trois SBI
    /// fabriqués (pseudonyme factice, adresses RFC 5737) d'un abonné sans
    /// session PDU.
    fn ring_cut_datasets_2_67_67() -> Vec<(String, Vec<String>)> {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
        let mut paths = vec![workspace.join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl")];
        let mut raw: Vec<std::path::PathBuf> = std::fs::read_dir(workspace.join("benchmarks/S5_2_NATIVE_NAS/raw"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().ends_with(".events.jsonl"))
            .collect();
        raw.sort();
        paths.extend(raw);
        let sbi = |id: &str, name: &str, pdu: Option<&str>, packet: u64| {
            let pdu = pdu.map_or(String::new(), |pdu| format!(r#",{{"name":"pdu_session_id","value":"{pdu}","pseudonymized":false}}"#));
            format!(r#"{{"event_id":"{id}","parent_event_id":null,"capture_id":"sha256:ringcut","capture_point_id":"SBI","timestamp":{{"seconds":9,"nanoseconds":{packet},"raw_ticks":{packet},"resolution_base":10,"resolution_exponent":9,"display":"9.000000{packet:03}Z"}},"interface":"SBI","protocol":"SBI-HTTP2","message_name":"{name}","source_endpoint":{{"address":"192.0.2.1","network_function":"AMF"}},"destination_endpoint":{{"address":"192.0.2.2","network_function":"SMF"}},"direction":"CORE_TO_CORE","session_identifiers":[{{"name":"subscriber_pseudonym","value":"psn-00000000000000000000000000ring","pseudonymized":true}}{pdu}],"information_elements":[],"decoding_status":"DECODED","decoder_name":"decoder-sbi","decoder_version":"0","raw_payload_reference":"sha256:x","packet_references":[{{"source_file":"ringcut","packet_number":{packet},"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}}],"errors":[]}}"#)
        };
        paths
            .iter()
            .map(|path| {
                let mut lines: Vec<String> = std::fs::read_to_string(path)
                    .unwrap()
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .filter(|line| {
                        let value: serde_json::Value = serde_json::from_str(line).unwrap();
                        let name = value["message_name"].as_str().unwrap_or("");
                        !(value["protocol"] == "NGAP" && (name.contains("InitialUEMessage") || name.contains("PDUSessionResource")))
                    })
                    .map(str::to_owned)
                    .collect();
                lines.push(sbi("evt-ringcut-sbi-1", "GetSmData", None, 1));
                lines.push(sbi("evt-ringcut-sbi-2", "CreateSMContext", Some("5"), 2));
                lines.push(sbi("evt-ringcut-sbi-3", "SubscribeDataChange", None, 3));
                (path.file_name().unwrap().to_string_lossy().into_owned(), lines)
            })
            .collect()
    }

    /// Empreintes de la découverte de ces jeux par 2.67.66 (`020a2f29`).
    const RING_CUT_DIGESTS_2_67_66: &[(&str, &str)] = &[
        ("oiran_events.jsonl", "be16f4266a0f3bd79ae677d98a58850fad6e4f7e6468756683683614e5dab1d1"),
        ("LAB_TESTBED__5gc-e2e.events.jsonl", "b68fe68442223db5373b2fd45771272aeb78fbef7f93a289fe68ab48a007adbd"),
        ("LAB_TESTBED__5gc-registration.events.jsonl", "726c672602912ccce10689bf88ec87eb7bc2e19d0ab558156c9e6bf4d1fb486f"),
        ("LAB_TESTBED__ki-mismatch.events.jsonl", "596051fc6d01f84048da9e6397d3296bf4f385ff9786a1e1930648d887ebc564"),
        ("LAB_TESTBED__multi-imsi.events.jsonl", "75f7101ef546582be279705aefe46eb1399b01ad37ca82c06bc9507382e44de5"),
        ("LAB_TESTBED__supi-not-provisioned.events.jsonl", "acbb95281c75b0de9b725a75fb8de1f7b7592c6a695eb49c60d9d094a71b71c8"),
        ("LAB_TESTBED__unknown-dnn.events.jsonl", "dce19e6d00d5de817d66b03ee04870f3832be8d05dafde0d45347b4845191a1c"),
        ("LAB_TESTBED__userplane.events.jsonl", "585b55a10db56bf67815cb677f947fff6fc3a5e997d11b0a17e519fc2ec2a610"),
        ("OIRAN_A__N2.events.jsonl", "196b0826eb001c8be12323ef47108fc030c7cf2cc54b01b843aaa49e38e0bc22"),
        ("OIRAN_A__N3.events.jsonl", "f26627e356fe456cb50eb4b1f0367236a9b3a726f990302d3f00fe9f782476cb"),
        ("OIRAN_A__N4.events.jsonl", "6a2499d34d09392170bfe2ae0af3c0c78386242af06f9c8a4aa6a44d24a47fc1"),
        ("OIRAN_B__N2.events.jsonl", "181ea880728472a6d9ba761f7b965e640d03bba32d847b9ab04638b567b4b2a4"),
        ("OIRAN_B__N3.events.jsonl", "181ea880728472a6d9ba761f7b965e640d03bba32d847b9ab04638b567b4b2a4"),
        ("OIRAN_B__N4.events.jsonl", "418fe0ad544e260a5ff7ea8857d6b9e654a225dd79db727f6399af6b1e7d1a9a"),
    ];

    /// 2.67.67 (cœur OIRAN-POLARIS #16 7738527956) — sur 14 jeux coupés comme
    /// par un anneau tourné (`ring_cut_datasets_2_67_67`), la découverte de
    /// 2.67.67 rendue à sa forme de 2.67.66 (`discovery_as_of_2_67_66` : sessions
    /// observées et `SBI_ONLY` retirées, events et compteurs rendus) est
    /// identique à l'octet à celle de 2.67.66 : rien d'autre ne change. Les
    /// jeux produisent bien des sessions A et B.
    #[test]
    fn ring_cut_discovery_differs_only_by_observed_and_sbi_only_sessions_2_67_67() {
        let (mut observed, mut sbi_only) = (0usize, 0usize);
        let mut actual = Vec::new();
        for (name, lines) in ring_cut_datasets_2_67_67() {
            let mut records = load_jsonl(std::io::Cursor::new(lines.join("\n"))).unwrap();
            let discovery = discover_sessions(&mut records);
            assert!(discovery.unmatched_event_ids.iter().all(|id| !discovery.pdu_sessions.iter().any(|session| session.event_ids.contains(id))));
            let (before, a, b) = discovery_as_of_2_67_66(discovery, &records);
            observed += a;
            sbi_only += b;
            actual.push((name, event_schema::sha256_hex(&serde_json::to_vec(&before).unwrap())));
        }
        let expected: Vec<(String, String)> = RING_CUT_DIGESTS_2_67_66.iter().map(|(name, sha)| ((*name).to_owned(), (*sha).to_owned())).collect();
        assert_eq!(actual, expected);
        eprintln!("RING_CUT_2_67_67 observed={observed} sbi_only={sbi_only}");
        assert_eq!(observed, 13, "observed sessions");
        assert_eq!(sbi_only, 14, "one SBI_ONLY session per data set");
    }

    /// 2.67.67 (cœur OIRAN-POLARIS #16 7738527956, A) — un UE attaché avant
    /// la capture : son contexte n'a pas d'`InitialUEMessage` dans l'anneau,
    /// seulement des transports NAS (et leurs NAS enfants, chiffrés ici). Il
    /// devient une session `OBSERVED`, `opened_before_capture`, avec tous ses
    /// events ; plus aucun n'est non rattaché. Seuil : un contexte sans
    /// ouverture qui n'a que des libérations ou des messages d'arrière-plan
    /// reste sous la règle (b). Une session ordinaire ne porte pas le champ.
    #[test]
    fn contexts_opened_before_the_capture_become_observed_sessions_2_67_67() {
        let mut nas = event("tail-nas", "NAS-5GMM", "Security protected NAS message", &[], 3);
        nas.parent_event_id = Some("tail-dl".into());
        let build = || {
            vec![
                event("open-a", "NGAP", "InitialUEMessage", &[("ran_ue_ngap_id", "21")], 1),
                event("tail-dl", "NGAP", "DownlinkNASTransport", &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")], 2),
                nas.clone(),
                event("tail-ul", "NGAP", "UplinkNASTransport", &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")], 4),
                event("tail-rel", "NGAP", "UEContextReleaseCommand", &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")], 5),
                event("end-a", "NGAP", "UEContextReleaseCommand", &[("ran_ue_ngap_id", "9"), ("amf_ue_ngap_id", "109")], 6),
                event("end-b", "NGAP", "UEContextReleaseComplete", &[("ran_ue_ngap_id", "9"), ("amf_ue_ngap_id", "109")], 7),
                // Seuil : un contexte sans ouverture fait du seul message
                // d'arrière-plan (NG Reset d'une connexion UE) reste hors session.
                event("bg-reset", "NGAP", "NGReset", &[("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "107")], 8),
            ]
        };
        let result = discover_sessions(&mut build());
        let observed: Vec<_> = result.pdu_sessions.iter().filter(|session| session.opened_before_capture).collect();
        assert_eq!(observed.len(), 1, "{:?}", result.pdu_sessions);
        let session = observed[0];
        assert!(session.session_id.starts_with("5g-observed-"));
        assert_eq!(session.state, "RELEASED", "released by its UEContextReleaseCommand");
        assert_eq!(session.correlation_status, "SIGNALLING_ONLY");
        assert!(session.pdu_session_id.is_empty());
        assert_eq!(session.event_ids, vec!["tail-dl", "tail-nas", "tail-ul", "tail-rel"]);
        for id in ["tail-dl", "tail-nas", "tail-ul", "tail-rel"] {
            assert!(!result.unmatched_event_ids.iter().any(|unmatched| unmatched == id), "{id} attached");
        }
        // Seuil : la fin de contexte seule (libérations) reste règle (b).
        assert_eq!(result.context_opened_before_capture_event_ids, vec!["end-a".to_owned(), "end-b".to_owned()]);
        assert_eq!(result.event_accounting["unmatched_context_opened_before_capture"], 2);
        assert!(result.background_event_ids.contains(&"bg-reset".to_owned()));
        // Sans libération : état `OBSERVED`.
        let mut without_release = build();
        without_release.retain(|event| event.event_id != "tail-rel");
        let again = discover_sessions(&mut without_release);
        let session = again.pdu_sessions.iter().find(|session| session.opened_before_capture).unwrap();
        assert_eq!(session.state, "OBSERVED");
        // La session ordinaire ne porte pas le champ ; l'observée le porte.
        let signalling = result.pdu_sessions.iter().find(|session| session.session_id.starts_with("5g-signalling-")).unwrap();
        assert!(!serde_json::to_string(signalling).unwrap().contains("opened_before_capture"));
        assert!(serde_json::to_string(observed[0]).unwrap().contains("\"opened_before_capture\":true"));
    }

    /// 2.67.67 (A, préalable du cœur) — l'identifiant d'une session observée
    /// ne dépend pas du rang dans l'anneau : un contexte plus ancien de la
    /// même identité NGAP sort de l'anneau (son `context_id` de rang change),
    /// puis les plus anciens messages de la session elle-même sortent : même
    /// identifiant à chaque fois. Une seconde session observée de la même
    /// identité, dans la même découverte, a un autre identifiant.
    #[test]
    fn the_observed_session_id_survives_ring_rotation_2_67_67() {
        let ids = &[("ran_ue_ngap_id", "3"), ("amf_ue_ngap_id", "103")];
        let ring = vec![
            // Mêmes identifiants des deux côtés : même identité de rang.
            event("old-open", "NGAP", "InitialUEMessage", ids, 1),
            event("old-dl", "NGAP", "DownlinkNASTransport", ids, 2),
            event("old-rel", "NGAP", "UEContextReleaseComplete", ids, 3),
            event("t-ul-1", "NGAP", "UplinkNASTransport", ids, 4),
            event("t-dl-1", "NGAP", "DownlinkNASTransport", ids, 5),
            event("t-ul-2", "NGAP", "UplinkNASTransport", ids, 6),
            event("t-dl-2", "NGAP", "DownlinkNASTransport", ids, 7),
        ];
        let observed = |events: &[EventRecord]| {
            let result = discover_sessions(&mut events.to_vec());
            let sessions: Vec<_> = result.pdu_sessions.iter().filter(|session| session.opened_before_capture).cloned().collect();
            assert_eq!(sessions.len(), 1, "{:?}", result.pdu_sessions);
            sessions[0].clone()
        };
        let full = observed(&ring);
        assert_eq!(full.event_ids.len(), 4);
        // L'ancien contexte sort de l'anneau : le rang du contexte change…
        let rotated = observed(&ring[3..]);
        assert_ne!(rotated.ue_context_id, full.ue_context_id, "the rank-based context id moves");
        // …pas l'identifiant de la session.
        assert_eq!(rotated.session_id, full.session_id);
        // Les deux plus anciens messages de la session sortent à leur tour.
        let shorter = observed(&ring[5..]);
        assert_eq!(shorter.session_id, full.session_id);
        assert_eq!(shorter.event_ids, vec!["t-ul-2", "t-dl-2"]);
        // Seconde session observée de la même identité : autre identifiant.
        let mut twice = ring[3..].to_vec();
        twice.push(event("t-rel", "NGAP", "UEContextReleaseComplete", ids, 8));
        twice.push(event("u-ul", "NGAP", "UplinkNASTransport", ids, 9));
        let result = discover_sessions(&mut twice);
        let mut keys: Vec<_> = result.pdu_sessions.iter().filter(|session| session.opened_before_capture).map(|session| session.session_id.clone()).collect();
        assert_eq!(keys.len(), 2, "{:?}", result.pdu_sessions);
        assert!(keys.contains(&full.session_id), "the first keeps the identity key");
        keys.dedup();
        assert_eq!(keys.len(), 2);
    }

    /// 2.67.67 (cœur OIRAN-POLARIS #16 7738527956, B) — SBI sans aucune
    /// session PDU : une session `SBI_ONLY` par (pseudonyme, pduSessionId),
    /// identifiant stable ; `GetSmData` et `SubscribeDataChange` du même
    /// pseudonyme (sans PDU) rejoignent ses sessions ; un pseudonyme sans
    /// session `SBI_ONLY` reste non rattaché. Jamais de lien par le temps ni
    /// vers une session observée (A) ou PDU d'un autre abonné. Les compteurs
    /// SBI somment au nombre de SBI.
    #[test]
    fn sbi_without_any_session_forms_sbi_only_sessions_2_67_67() {
        let p = "psn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let build = || {
            vec![
                // Session PDU d'un autre abonné (le rattachement tourne).
                event("n2-req", "NGAP", "PDUSessionResourceSetupRequest", &[("ran_ue_ngap_id", "4"), ("amf_ue_ngap_id", "73"), ("pdu_session_id", "1"), ("subscriber_pseudonym", "psn-rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr")], 1),
                // Contexte observé (A), sans pseudonyme.
                event("a-ul", "NGAP", "UplinkNASTransport", &[("ran_ue_ngap_id", "5"), ("amf_ue_ngap_id", "75")], 2),
                event("sbi-get", "SBI-HTTP2", "GetSmData", &[("subscriber_pseudonym", p)], 3),
                event("sbi-create-1", "SBI-HTTP2", "CreateSMContext", &[("subscriber_pseudonym", p), ("pdu_session_id", "1")], 4),
                event("sbi-sub", "SBI-HTTP2", "SubscribeDataChange", &[("subscriber_pseudonym", p)], 5),
                event("sbi-create-2", "SBI-HTTP2", "CreateSMContext", &[("subscriber_pseudonym", p), ("pdu_session_id", "2")], 6),
                event("sbi-release-2", "SBI-HTTP2", "ReleaseSMContext", &[("subscriber_pseudonym", p), ("pdu_session_id", "2")], 7),
                event("sbi-lonely", "SBI-HTTP2", "GetSmData", &[("subscriber_pseudonym", "psn-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")], 8),
            ]
        };
        let result = discover_sessions(&mut build());
        let only: Vec<_> = result.pdu_sessions.iter().filter(|session| session.correlation_status == "SBI_ONLY").collect();
        assert_eq!(only.len(), 2, "{:?}", result.pdu_sessions);
        let by_pdu = |pdu: &str| only.iter().find(|session| session.pdu_session_id == pdu).unwrap();
        assert_eq!(by_pdu("1").event_ids, vec!["sbi-get", "sbi-create-1", "sbi-sub"]);
        assert_eq!(by_pdu("2").event_ids, vec!["sbi-get", "sbi-sub", "sbi-create-2", "sbi-release-2"]);
        assert_eq!(by_pdu("1").state, "OBSERVED");
        assert_eq!(by_pdu("2").state, "RELEASED");
        assert_eq!(by_pdu("1").session_id, stable_id("sbi-only", &format!("{p}|1")), "stable key");
        assert!(only.iter().all(|session| session.ue_context_id.is_empty() && !session.opened_before_capture));
        // Aucun lien par le temps : ni vers la session observée, ni vers la
        // session PDU de l'autre abonné.
        let observed = result.pdu_sessions.iter().find(|session| session.opened_before_capture).unwrap();
        assert_eq!(observed.event_ids, vec!["a-ul"]);
        let n2 = result.pdu_sessions.iter().find(|session| session.pdu_session_id == "1" && session.correlation_status != "SBI_ONLY").unwrap();
        assert!(!n2.event_ids.iter().any(|id| id.starts_with("sbi-")));
        // Pseudonyme sans session SBI_ONLY : non rattaché.
        assert!(result.unmatched_event_ids.contains(&"sbi-lonely".to_owned()));
        let accounting = &result.event_accounting;
        assert_eq!(accounting["sbi_attached_sbi_only"], 5);
        let counted: usize = ["sbi_attached_exact_key", "sbi_attached_same_context", "sbi_unattached_ambiguous", "sbi_unattached_no_key", "sbi_attached_sbi_only"]
            .iter()
            .map(|key| accounting[*key])
            .sum();
        assert_eq!(counted, 6, "the SBI counters sum to the SBI count");
        // Même découverte, mêmes identifiants.
        let again = discover_sessions(&mut build());
        assert_eq!(again.pdu_sessions.iter().map(|session| &session.session_id).collect::<Vec<_>>(), result.pdu_sessions.iter().map(|session| &session.session_id).collect::<Vec<_>>());
    }


    /// 0.5.71 (Analyzer 2.67.67a, cœur OIRAN-POLARIS #16 7756631733) — la
    /// gestion des fonctions réseau (Nnrf_NFManagement, Diameter
    /// `Device-Watchdog`), sous son nom décodé ou agrégé, est de
    /// l'arrière-plan ; rien d'autre ne l'est devenu.
    #[test]
    fn network_function_management_is_background_2_67_67a() {
        for name in [
            "UpdateNFInstance",
            "RegisterNFInstance",
            "DeregisterNFInstance",
            "GetNFInstance",
            "NFStatusSubscribe",
            "NFStatusUnsubscribe",
            "NFStatusNotify",
            "NFStatusUpdate",
        ] {
            for name in [name.to_owned(), format!("{name} (aggregated)")] {
                let event = event("e", "SBI-HTTP2", &name, &[], 1);
                assert!(is_background(&event) && !is_background_as_of_2_67_67(&event), "{name}");
            }
        }
        for name in ["Device-Watchdog-Request", "Device-Watchdog-Answer", "Device-Watchdog (aggregated)"] {
            let event = event("e", "DIAMETER", name, &[], 1);
            assert!(is_background(&event) && !is_background_as_of_2_67_67(&event), "{name}");
        }
        for (protocol, name) in [
            ("SBI-HTTP2", "CreateSMContext"),
            ("SBI-HTTP2", "SMContextOperation"),
            ("SBI-HTTP2", "GenerateAuthData"),
            ("SBI-HTTP2", "UpdateNFInstances"),
            ("SBI-HTTP2", "NFStatusNotifyX"),
            ("SBI-HTTP2", "UnsupportedSbiOperation [conn=1/stream=3]"),
            ("SBI-HTTP2", "Device-Watchdog-Request"),
            ("NGAP", "UpdateNFInstance"),
            ("DIAMETER", "Capabilities-Exchange-Request"),
            ("DIAMETER", "Update-Location-Request"),
        ] {
            assert!(!is_background(&event("e", protocol, name, &[], 1)), "{protocol} {name}");
        }
    }

    /// 0.5.71 — sur une découverte avec sessions (PDU, observée, SBI_ONLY),
    /// le reclassement ne fait que déplacer les events NRF et Device-Watchdog
    /// des non rattachés à l'arrière-plan : `discovery_as_of_2_67_67` rend
    /// EXACTEMENT la découverte des mêmes events quand ces noms ne sont pas
    /// reconnus (forme 2.67.67).
    #[test]
    fn only_the_classification_of_nf_management_moves_2_67_67a() {
        let p = "psn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let build = |rename: bool| {
            let name = |name: &str| if rename { format!("AsOf2_67_67 {name}") } else { name.to_owned() };
            vec![
                event("n2-req", "NGAP", "PDUSessionResourceSetupRequest", &[("ran_ue_ngap_id", "4"), ("amf_ue_ngap_id", "73"), ("pdu_session_id", "1"), ("subscriber_pseudonym", "psn-rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr")], 1),
                event("nrf-register", "SBI-HTTP2", &name("RegisterNFInstance"), &[], 2),
                event("a-ul", "NGAP", "UplinkNASTransport", &[("ran_ue_ngap_id", "5"), ("amf_ue_ngap_id", "75")], 3),
                event("nrf-beat", "SBI-HTTP2", &name("UpdateNFInstance (aggregated)"), &[], 4),
                event("sbi-create-1", "SBI-HTTP2", "CreateSMContext", &[("subscriber_pseudonym", p), ("pdu_session_id", "1")], 5),
                event("nrf-beat-raw", "SBI-HTTP2", &name("UpdateNFInstance"), &[], 6),
                event("dwr", "DIAMETER", &name("Device-Watchdog (aggregated)"), &[], 7),
                event("sbi-lonely", "SBI-HTTP2", "GetSmData", &[("subscriber_pseudonym", "psn-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")], 8),
                event("nrf-notify", "SBI-HTTP2", &name("NFStatusNotify"), &[], 9),
                event("pfcp-hb", "PFCP", "PFCP Heartbeat Request", &[], 10),
            ]
        };
        let now = discover_sessions(&mut build(false));
        let before = discover_sessions(&mut build(true));
        let moved = ["nrf-register", "nrf-beat", "nrf-beat-raw", "dwr", "nrf-notify"];
        for id in moved {
            assert!(now.background_event_ids.iter().any(|value| value == id), "{id}");
            assert!(before.unmatched_event_ids.iter().any(|value| value == id), "{id}");
        }
        assert_eq!(now.event_accounting["background_events"], before.event_accounting["background_events"] + moved.len());
        assert_eq!(now.event_accounting["unmatched_events"] + moved.len(), before.event_accounting["unmatched_events"]);
        assert!(now.pdu_sessions.iter().any(|session| session.opened_before_capture));
        assert!(now.pdu_sessions.iter().any(|session| session.correlation_status == "SBI_ONLY"));
        let (restored, reclassified) = discovery_as_of_2_67_67(now, &build(false));
        assert_eq!(reclassified, moved.len());
        assert_eq!(serde_json::to_string(&restored).unwrap(), serde_json::to_string(&before).unwrap());
    }

    #[test]
    fn nas_child_inherits_exact_parent_context_without_time_correlation() {
        let parent = event(
            "parent-a",
            "NGAP",
            "InitialUEMessage",
            &[("ran_ue_ngap_id", "10"), ("amf_ue_ngap_id", "100")],
            1,
        );
        let mut child = event(
            "nas-a",
            "NAS-5GSM",
            "PDU Session Establishment Request",
            &[("pdu_session_id", "1"), ("pti", "7")],
            99,
        );
        child.parent_event_id = Some(parent.event_id.clone());
        child.source_json.modify(|source| source["procedure"] = Value::String("PDU_SESSION_ESTABLISHMENT".into()));
        let unrelated = event(
            "parent-b",
            "NGAP",
            "InitialUEMessage",
            &[("ran_ue_ngap_id", "11"), ("amf_ue_ngap_id", "101")],
            98,
        );
        let result = discover_sessions(&mut vec![parent, unrelated, child]);
        assert_eq!(result.ue_contexts.len(), 2);
        // 0.5.48 (Analyzer 2.67.1, B1 option (b), cœur 7616015300) — avant :
        // `assert_eq!(result.pdu_sessions.len(), 1)`. Le contexte `parent-b`
        // (un `InitialUEMessage`, aucune PDU) a son ouverture : il devient
        // une session de signalisation (`pdu_session_id` vide). Une seule
        // session PDU, comme avant.
        let pdu: Vec<_> = result.pdu_sessions.iter().filter(|session| !session.pdu_session_id.is_empty()).collect();
        assert_eq!(pdu.len(), 1);
        let signalling: Vec<_> = result.pdu_sessions.iter().filter(|session| session.pdu_session_id.is_empty()).collect();
        assert_eq!(signalling.len(), 1);
        assert_eq!(signalling[0].event_ids, vec!["parent-b".to_owned()]);
        let session = pdu[0];
        let context = result
            .ue_contexts
            .iter()
            .find(|c| c.context_id == session.ue_context_id)
            .unwrap();
        assert_eq!(context.ran_ue_ngap_id.as_deref(), Some("10"));
        assert!(session.event_ids.iter().any(|id| id == "nas-a"));
    }

    #[test]
    fn discovers_multiple_ues_and_multiple_pdu_sessions() {
        let mut events = vec![
            event(
                "ue-a-1",
                "NGAP",
                "InitialUEMessage",
                &[("ran_ue_ngap_id", "10"), ("amf_ue_ngap_id", "100")],
                1,
            ),
            event(
                "ue-a-pdu-1",
                "NGAP",
                "PDUSessionResourceSetupResponse",
                &[
                    ("ran_ue_ngap_id", "10"),
                    ("amf_ue_ngap_id", "100"),
                    ("pdu_session_id", "1"),
                ],
                2,
            ),
            event(
                "ue-a-pdu-2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                &[
                    ("ran_ue_ngap_id", "10"),
                    ("amf_ue_ngap_id", "100"),
                    ("pdu_session_id", "2"),
                ],
                3,
            ),
            event(
                "ue-b-pdu-1",
                "NGAP",
                "PDUSessionResourceSetupResponse",
                &[
                    ("ran_ue_ngap_id", "11"),
                    ("amf_ue_ngap_id", "101"),
                    ("pdu_session_id", "1"),
                ],
                4,
            ),
        ];
        let result = discover_sessions(&mut events);
        assert_eq!(result.ue_contexts.len(), 2);
        assert_eq!(result.pdu_sessions.len(), 3);
        assert_eq!(
            result
                .pdu_sessions
                .iter()
                .filter(|session| session.pdu_session_id == "1")
                .count(),
            2
        );
        assert_ne!(
            result.pdu_sessions[0].session_id,
            result.pdu_sessions[1].session_id
        );
        assert!(result
            .pdu_sessions
            .iter()
            .any(|session| session.state == "INCOMPLETE"));
    }

    #[test]
    fn identifier_reuse_after_release_creates_new_lifecycle() {
        let mut events = vec![
            event(
                "first",
                "NGAP",
                "InitialUEMessage",
                &[("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "9")],
                1,
            ),
            event(
                "released",
                "NGAP",
                "UEContextReleaseComplete",
                &[("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "9")],
                2,
            ),
            event(
                "reused",
                "NGAP",
                "InitialUEMessage",
                &[("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "9")],
                3,
            ),
        ];
        let result = discover_sessions(&mut events);
        assert_eq!(result.ue_contexts.len(), 2);
        assert_eq!(
            result
                .ue_contexts
                .iter()
                .map(|context| context.lifecycle_generation)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([1, 2])
        );
    }

    /// 0.5.62 (Analyzer 2.67.30, lot B5-id, cœur OIRAN-POLARIS #14 7646333844) —
    /// jeu continu MIXTE : le même event observé sous sa forme d'avant 2.67.30
    /// (ID sans sonde, clé `fichier|…`) et sous sa forme d'après (ID porté par
    /// la sonde, clé `{sonde}:fichier|…`) n'est compté qu'une fois : une
    /// observation en double, une seule session, un seul event source. Deux
    /// events distincts du même paquet (ordinaux différents) restent deux.
    #[test]
    fn a_mixed_dataset_counts_old_and_new_id_forms_once_0_5_62() {
        let probe = "continuous-probe";
        let mut old = event("old-form", "NGAP", "PDUSessionResourceSetupResponse", &[("ran_ue_ngap_id", "4"), ("amf_ue_ngap_id", "4"), ("pdu_session_id", "1")], 7);
        old.probe_id = Some(probe.into());
        old.stable_event_key = "n2_seg.pcapng|0|7|0|NGAP|0".into();
        let mut new = old.clone();
        new.event_id = event_schema::probe_scoped_event_id(&old.event_id, probe);
        new.stable_event_key = format!("{probe}:{}", old.stable_event_key);
        let discovery = discover_sessions(&mut vec![old.clone(), new.clone()]);
        assert_eq!(discovery.duplicate_observations.len(), 1, "the two forms are one observation");
        assert_eq!(discovery.pdu_sessions.len(), 1);
        assert_eq!(discovery.event_accounting["source_events"], 1);
        let mut sibling = new.clone();
        sibling.event_id = "evt-sibling".into();
        sibling.stable_event_key = format!("{probe}:n2_seg.pcapng|0|7|0|NGAP|1");
        let discovery = discover_sessions(&mut vec![new, sibling]);
        assert_eq!(discovery.event_accounting["source_events"], 2, "two distinct events of one packet stay two");
        assert_eq!(probe_agnostic_event_key(Some(probe), "other:n2|0|1|0|NGAP|0", "evt-x"), "other:n2|0|1|0|NGAP|0", "another probe's prefix is kept");
        assert_eq!(probe_agnostic_event_key(Some(probe), "", "evt-x"), "evt-x");
    }

    #[test]
    fn repeated_import_is_deduplicated_and_deterministic() {
        let original = event(
            "same",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "4"),
                ("pdu_session_id", "1"),
            ],
            1,
        );
        let first = discover_sessions(&mut vec![original.clone(), original.clone()]);
        let second = discover_sessions(&mut vec![original]);
        assert_eq!(first.duplicate_observations.len(), 1);
        assert_eq!(first.pdu_sessions.len(), 1);
        assert_eq!(
            first.pdu_sessions[0].session_id,
            second.pdu_sessions[0].session_id
        );
        assert_eq!(first.event_accounting["source_events"], 1);
    }

    #[test]
    fn out_of_order_input_produces_stable_sessions() {
        let first = event(
            "first",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("ran_ue_ngap_id", "8"),
                ("amf_ue_ngap_id", "18"),
                ("pdu_session_id", "3"),
            ],
            1,
        );
        let second = event(
            "second",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "8"),
                ("amf_ue_ngap_id", "18"),
                ("pdu_session_id", "3"),
            ],
            2,
        );
        let a = discover_sessions(&mut vec![second.clone(), first.clone()]);
        let b = discover_sessions(&mut vec![first, second]);
        assert_eq!(a.pdu_sessions[0].session_id, b.pdu_sessions[0].session_id);
        assert_eq!(a.pdu_sessions[0].event_ids, b.pdu_sessions[0].event_ids);
    }

    #[test]
    fn five_ue_fixture_supports_concurrency_multiple_pdus_and_incomplete_state() {
        let mut events = Vec::new();
        for ue in 1..=5u64 {
            events.push(event(
                &format!("ue-{ue}-initial"),
                "NGAP",
                "InitialUEMessage",
                &[
                    ("ran_ue_ngap_id", &ue.to_string()),
                    ("amf_ue_ngap_id", &(100 + ue).to_string()),
                ],
                ue,
            ));
            events.push(event(
                &format!("ue-{ue}-pdu-1"),
                "NGAP",
                if ue == 5 {
                    "PDUSessionResourceSetupRequest"
                } else {
                    "PDUSessionResourceSetupResponse"
                },
                &[
                    ("ran_ue_ngap_id", &ue.to_string()),
                    ("amf_ue_ngap_id", &(100 + ue).to_string()),
                    ("pdu_session_id", "1"),
                ],
                10 + ue,
            ));
        }
        events.push(event(
            "ue-1-pdu-2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("ran_ue_ngap_id", "1"),
                ("amf_ue_ngap_id", "101"),
                ("pdu_session_id", "2"),
            ],
            20,
        ));
        let result = discover_sessions(&mut events);
        assert_eq!(result.ue_contexts.len(), 5);
        assert_eq!(result.pdu_sessions.len(), 6);
        assert_eq!(
            result
                .pdu_sessions
                .iter()
                .filter(|session| session.state == "INCOMPLETE")
                .count(),
            1
        );
        let ue_with_two = result
            .pdu_sessions
            .iter()
            .filter(|session| session.pdu_session_id == "2")
            .map(|session| session.ue_context_id.clone())
            .next()
            .unwrap();
        assert_eq!(
            result
                .pdu_sessions
                .iter()
                .filter(|session| session.ue_context_id == ue_with_two)
                .count(),
            2
        );
    }

    #[test]
    fn v2_3_corpus_discovers_three_isolated_end_to_end_sessions() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/oiran-v2.3-multi-session/corpus.json"
        ))
        .unwrap();
        assert_eq!(
            fixture["fixture_label"],
            "TEST DATA — NOT CAPTURED NETWORK EVIDENCE"
        );
        let mut events = Vec::new();
        for (offset, ue) in fixture["ues"].as_array().unwrap().iter().enumerate() {
            let ordinal = u64::try_from(offset + 1).unwrap();
            let ran = ue["ran_ue_ngap_id"].as_str().unwrap();
            let amf = ue["amf_ue_ngap_id"].as_str().unwrap();
            let pdu = ue["pdu_session_id"].as_str().unwrap();
            let sequence = ue["pfcp_sequence"].as_str().unwrap();
            let seid = ue["seid"].as_str().unwrap();
            let teid = ue["teid"].as_str().unwrap();
            let gnb_n3 = ue["gnb_n3"].as_str().unwrap();

            events.push(event(
                &format!("test-ue-{ordinal}-initial"),
                "NGAP",
                "InitialUEMessage",
                &[("ran_ue_ngap_id", ran), ("amf_ue_ngap_id", amf)],
                ordinal * 10,
            ));
            events.push(event(
                &format!("test-ue-{ordinal}-pdu"),
                "NGAP",
                "PDUSessionResourceSetupResponse",
                &[
                    ("ran_ue_ngap_id", ran),
                    ("amf_ue_ngap_id", amf),
                    ("pdu_session_id", pdu),
                    ("dnn", "internet"),
                    ("snssai", "sst=1,sd=010203"),
                ],
                ordinal * 10 + 1,
            ));
            let mut pfcp = event(
                &format!("test-ue-{ordinal}-pfcp"),
                "PFCP",
                "Session Establishment Response",
                &[
                    ("pfcp_sequence", sequence),
                    ("seid", seid),
                    ("f_seid", seid),
                    ("pdr_id", &ordinal.to_string()),
                    ("far_id", &ordinal.to_string()),
                ],
                ordinal * 10 + 2,
            );
            pfcp.source_address = "10.10.0.3".into();
            pfcp.destination_address = "10.10.0.4".into();
            pfcp.source_participant = "SMF".into();
            pfcp.destination_participant = "UPF".into();
            pfcp.information_elements = serde_json::json!([
                {"name":"F-TEID","value":format!("teid={teid},ipv4={gnb_n3}")}
            ]).into();
            events.push(pfcp);

            let mut gtpu = event(
                &format!("test-ue-{ordinal}-gtpu"),
                "GTP-U",
                "G-PDU",
                &[("teid", teid)],
                ordinal * 10 + 3,
            );
            gtpu.source_address = gnb_n3.into();
            gtpu.destination_address = "10.30.0.1".into();
            gtpu.source_participant = "gNB".into();
            gtpu.destination_participant = "UPF".into();
            gtpu.direction = "UPLINK".into();
            events.push(gtpu);
        }

        let result = discover_sessions(&mut events);
        assert_eq!(result.ue_contexts.len(), 3);
        assert_eq!(result.pdu_sessions.len(), 3);
        assert_eq!(result.pfcp_sessions.len(), 3);
        assert_eq!(result.gtpu_tunnels.len(), 3);
        assert_eq!(
            result
                .pdu_sessions
                .iter()
                .map(|session| session.session_id.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        assert!(result.ue_contexts.iter().all(|context| result
            .pdu_sessions
            .iter()
            .filter(|session| session.ue_context_id == context.context_id)
            .count()
            == 1));
        assert!(result
            .gtpu_tunnels
            .iter()
            .all(|tunnel| tunnel.related_pfcp_session.is_some()));
        assert_eq!(result.unmatched_event_ids.len(), 0);
    }

    #[test]
    fn certified_dataset_accounting_remains_stable() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let result = discover_sessions(&mut load_path(&path).unwrap());
        // 2.7.18: dataset regenerated with oiran-decode 0.6.0 (24 N2 +
        // 30 N4 + 10 N3 = 64 events; the 2.7.15-and-earlier decoder emitted
        // only 14 N2 events for the same pcapng, so the shipped
        // oiran_events.jsonl was 54 lines). pcapng captures are unchanged.
        assert_eq!(result.event_accounting["source_events"], 64);
        assert_eq!(result.ue_contexts.len(), 2);
        assert_eq!(result.pdu_sessions.len(), 1);
        assert_eq!(result.pfcp_sessions.len(), 2);
        assert_eq!(result.gtpu_tunnels.len(), 2);
        assert!(result
            .gtpu_tunnels
            .iter()
            .all(|tunnel| tunnel.related_pfcp_session.is_some()));
    }

    #[test]
    fn prepares_lte_session_and_s1u_counters_without_timing_identity_join() {
        let mut s1ap = event(
            "s1ap",
            "S1AP",
            "InitialContextSetupResponse",
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("erab_teid", "0x01020304"),
            ],
            1,
        );
        s1ap.interface = "S1-MME".into();
        let mut nas = event(
            "nas",
            "NAS-EPS-MM",
            "Attach Complete",
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("subscriber_pseudonym", "subscriber-opaque-a"),
            ],
            2,
        );
        nas.interface = "S1-MME".into();
        let mut s11 = event(
            "s11",
            "GTPv2-C",
            "CreateSessionResponse",
            &[
                ("subscriber_pseudonym", "subscriber-opaque-a"),
                ("bearer_ebi", "5"),
                ("bearer_f_teid", "0x01020304"),
            ],
            3,
        );
        s11.interface = "S11".into();
        s11.capture_id = "capture-s11".into();
        let mut uplink = event("s1u-ul", "GTP-U", "G-PDU", &[("teid", "0x01020304")], 4);
        uplink.interface = "S1-U".into();
        uplink.capture_id = "capture-s1u".into();
        uplink.direction = "UPLINK".into();
        uplink.packet_references[0].captured_length = 128;
        let mut downlink = uplink.clone();
        downlink.event_id = "s1u-dl".into();
        downlink.direction = "DOWNLINK".into();
        downlink.timestamp_ns = uplink.timestamp_ns + 1;
        downlink.packet_references[0].packet_number = 5;
        downlink.packet_references[0].captured_length = 256;

        let sessions = discover_lte_sessions(&[s1ap, nas, s11, uplink, downlink]);
        assert_eq!(sessions.len(), 1);
        let session = &sessions[0];
        assert_eq!(session.technology, "LTE");
        assert_eq!(session.ue_pseudonym, "subscriber-opaque-a");
        assert_eq!(session.state, "ACTIVE_WITH_USER_PLANE");
        assert_eq!(session.eps_bearer_ids, vec!["5"]);
        assert_eq!(session.s11_f_teids, vec!["0x01020304"]);
        assert_eq!(session.tunnels[0].uplink_packets, 1);
        assert_eq!(session.tunnels[0].downlink_packets, 1);
        assert_eq!(session.tunnels[0].bytes, 384);
        assert_eq!(session.start_timestamp_ns, 1_000_000_001);
        assert_eq!(session.end_timestamp_ns, 1_000_000_005);
        assert_eq!(session.duration_ns, 4);
    }

    /// 0.5.43 (Analyzer 2.66.3, cœur OIRAN-POLARIS #14 7585466302 §2) — le
    /// représentant de publication garde les IE lues par le registre (causes,
    /// listes NGAP 55/58/71/72/74/75/79, listes S1AP 16/24/28/29/48, type
    /// d'enregistrement, corps du Service Request court, tout `N6-FLOW`) et
    /// retire toujours les autres.
    #[test]
    fn compaction_keeps_the_ies_read_by_the_ledger_0_5_43() {
        let with = |protocol: &str, ies: Value| {
            let mut record = event("e", protocol, "m", &[], 1);
            record.information_elements = ies.into();
            compact_publication_event(&mut record);
            record
                .information_elements
                .value()
                .as_array()
                .unwrap()
                .iter()
                .map(|ie| ie["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let ie = |id: u64, name: &str, value: &str| serde_json::json!({"id": id, "name": name, "value": value});
        assert_eq!(
            with("S1AP", serde_json::json!([
                ie(2, "Cause", "cause_category=nas"), ie(28, "E-RABSetupListBearerSURes", "erab_id=5"),
                ie(29, "E-RABFailedToSetupListBearerSURes", "erab_id=6"), ie(48, "E-RABFailedToSetupListCtxtSURes", "erab_id=7"),
                ie(16, "E-RABToBeSetupListBearerSUReq", "erab_id=5"), ie(24, "E-RABToBeSetupListCtxtSUReq", "erab_id=5"),
                ie(100, "EUTRAN-CGI", "eutran_cgi_sha256=00"), ie(134, "RRC-Establishment-Cause", "rrc_establishment_cause=3")
            ])),
            ["Cause", "E-RABSetupListBearerSURes", "E-RABFailedToSetupListBearerSURes", "E-RABFailedToSetupListCtxtSURes",
             "E-RABToBeSetupListBearerSUReq", "E-RABToBeSetupListCtxtSUReq"]
        );
        assert_eq!(
            with("NGAP", serde_json::json!([
                ie(79, "PDUSessionResourceToReleaseListRelCmd", "item_0_pdu_session_id=2"), ie(15, "Cause", "cause_value=36"),
                ie(55, "list", "pdu_session_id=1"), ie(121, "UserLocationInformation", "nr_cgi_sha256=00")
            ])),
            ["PDUSessionResourceToReleaseListRelCmd", "Cause", "list"]
        );
        assert_eq!(
            with("NAS-5GMM", serde_json::json!([
                {"name": "5GS registration type / ngKSI", "value": "registration_type=1,ngksi=0"},
                {"name": "5GMM cause", "value": "62"}, {"name": "UE security capability", "value": "x"}
            ])),
            ["5GS registration type / ngKSI", "5GMM cause"]
        );
        assert_eq!(
            with("NAS-EPS-MM", serde_json::json!([
                {"name": "EPS Service Request body", "value": "ksi=0"}, {"name": "EMM cause", "value": "7"},
                {"name": "EPS mobile identity", "value": "x"}
            ])),
            ["EPS Service Request body", "EMM cause"]
        );
        assert_eq!(
            with("GTPv2-C", serde_json::json!([{"name": "Cause", "value": "cause_value=78"}, {"name": "APN", "value": "x"}])),
            ["Cause"]
        );
        assert_eq!(
            with("N6-FLOW", serde_json::json!([{"name": "ul_bytes", "value": "1"}, {"name": "tcp_rst", "value": "0"}])),
            ["ul_bytes", "tcp_rst"]
        );
        assert!(with("DIAMETER", serde_json::json!([{"name": "Result-Code", "value": "2001"}])).is_empty());
    }

    /// 0.5.43 — deux occurrences S1AP, NAS EPS ou N6-FLOW identiques (mêmes
    /// identifiants, mêmes adresses) gardent chacune leur représentant.
    #[test]
    fn s1ap_eps_nas_and_n6_flow_occurrences_are_kept_apart_0_5_43() {
        for (protocol, name) in [
            ("S1AP", "UEContextReleaseRequest"),
            ("NAS-EPS-MM", "Attach Reject"),
            ("NAS-EPS-SM", "PDN Connectivity Reject"),
            ("N6-FLOW", "Traffic flow"),
        ] {
            let mut first = event("a", protocol, name, &[("enb_ue_s1ap_id", "1")], 1);
            let mut second = event("b", protocol, name, &[("enb_ue_s1ap_id", "1")], 2);
            compact_publication_event(&mut first);
            compact_publication_event(&mut second);
            assert_ne!(publication_semantic_key(&first), publication_semantic_key(&second), "{protocol}");
        }
    }

    /// 0.5.43 — la Create Session Request entre dans la session LTE par sa
    /// transaction (la réponse acceptée porte le TEID de l'E-RAB) ; une Create
    /// Session refusée, sans aucun TEID de bearer, entre par la F-TEID de
    /// contrôle S11 déjà détenue, puis sa réponse par la transaction.
    #[test]
    fn create_session_requests_and_rejections_join_the_lte_session_0_5_43() {
        let mut s1ap = event(
            "s1ap",
            "S1AP",
            "InitialContextSetupRequest",
            &[("enb_ue_s1ap_id", "41"), ("mme_ue_s1ap_id", "7"), ("erab_teid", "0x01020304")],
            1,
        );
        s1ap.interface = "S1-MME".into();
        let s11 = |id: &str, name: &str, ids: &[(&str, &str)], packet: u64, from_mme: bool| {
            let mut e = event(id, "GTPv2-C", name, ids, packet);
            e.interface = "S11".into();
            e.capture_id = "capture-s11".into();
            let (source, destination) = if from_mme { ("192.0.2.10", "192.0.2.20") } else { ("192.0.2.20", "192.0.2.10") };
            e.source_address = source.into();
            e.destination_address = destination.into();
            e
        };
        let events = vec![
            s1ap,
            s11("req-1", "CreateSessionRequest", &[("gtpv2c_sequence", "1"), ("f_teid", "0x0000aaaa")], 2, true),
            s11("resp-1", "CreateSessionResponse", &[("gtpv2c_sequence", "1"), ("f_teid", "0x0000bbbb"), ("bearer_f_teid", "0x01020304")], 3, false),
            s11("req-2", "CreateSessionRequest", &[("gtpv2c_sequence", "2"), ("f_teid", "0x0000aaaa")], 4, true),
            s11("resp-2", "CreateSessionResponse", &[("gtpv2c_sequence", "2")], 5, false),
        ];
        let sessions = discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 1);
        let ids: BTreeSet<&str> = sessions[0].event_ids.iter().map(String::as_str).collect();
        for id in ["req-1", "resp-1", "req-2", "resp-2"] {
            assert!(ids.contains(id), "{id} in {ids:?}");
        }
    }

    #[test]
    fn s1_s11_s1u_correlate_by_teid_without_any_subscriber_identifier() {
        // 2.7.6: imports can run with no IMSI anywhere in the trace (the
        // decoders may legitimately see sessions that never carried an
        // identity IE). The LTE session discovery must still stitch the
        // planes using the structural keys: MME/eNB-UE-S1AP-ID on S1-MME,
        // the F-TEID on S11, and the matching TEID on S1-U. No
        // `subscriber_pseudonym`, `imsi_pseudonym`, `msisdn_pseudonym` or
        // `mei_pseudonym` is present on ANY event.
        let mut s1ap = event(
            "s1ap",
            "S1AP",
            "InitialContextSetupResponse",
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("erab_teid", "0x01020304"),
            ],
            1,
        );
        s1ap.interface = "S1-MME".into();
        let mut s11 = event(
            "s11",
            "GTPv2-C",
            "CreateSessionResponse",
            &[("bearer_ebi", "5"), ("bearer_f_teid", "0x01020304")],
            2,
        );
        s11.interface = "S11".into();
        s11.capture_id = "capture-s11".into();
        let mut uplink = event("s1u-ul", "GTP-U", "G-PDU", &[("teid", "0x01020304")], 3);
        uplink.interface = "S1-U".into();
        uplink.capture_id = "capture-s1u".into();
        uplink.direction = "UPLINK".into();
        uplink.packet_references[0].captured_length = 128;
        let mut downlink = uplink.clone();
        downlink.event_id = "s1u-dl".into();
        downlink.direction = "DOWNLINK".into();
        downlink.timestamp_ns = uplink.timestamp_ns + 1;
        downlink.packet_references[0].packet_number = 4;
        downlink.packet_references[0].captured_length = 256;

        // Precondition: no event carries any subscriber-identity label.
        let all_events = [&s1ap, &s11, &uplink, &downlink];
        for e in &all_events {
            for (name, _) in &e.identifiers {
                assert!(
                    ![
                        "subscriber_pseudonym",
                        "imsi_pseudonym",
                        "msisdn_pseudonym",
                        "mei_pseudonym",
                        "ue_identity_pseudonym",
                        "supi",
                        "imsi",
                        "msisdn",
                        "pei",
                    ]
                    .contains(&name.as_str()),
                    "test precondition broken: subscriber identifier {name} leaked into fixture"
                );
            }
        }

        let sessions = discover_lte_sessions(&[s1ap, s11, uplink, downlink]);
        assert_eq!(sessions.len(), 1);
        let session = &sessions[0];
        assert_eq!(session.technology, "LTE");
        // The S1-MME context carried neither NAS pseudonym nor subscriber id,
        // so the session falls back to a stable synthetic UE identifier
        // derived from (capture_id, enb_ue_s1ap_id, mme_ue_s1ap_id).
        assert!(
            session.ue_pseudonym.starts_with("LTE-UE-"),
            "expected stable LTE-UE identifier, got {}",
            session.ue_pseudonym
        );
        // The three planes must all be tied to the single session.
        assert_eq!(session.state, "ACTIVE_WITH_USER_PLANE");
        assert_eq!(session.eps_bearer_ids, vec!["5"]);
        assert_eq!(session.s11_f_teids, vec!["0x01020304"]);
        assert_eq!(session.tunnels.len(), 1);
        assert_eq!(session.tunnels[0].teid, "0x01020304");
        assert_eq!(session.tunnels[0].uplink_packets, 1);
        assert_eq!(session.tunnels[0].downlink_packets, 1);
        assert_eq!(session.tunnels[0].bytes, 384);
    }

    #[test]
    fn partitions_two_lte_ues_by_explicit_context_pseudonym_and_teid() {
        let mut events = Vec::new();
        for (ordinal, pseudonym, enb, mme, teid) in [
            (1u64, "subscriber-opaque-a", "41", "7", "0x01020304"),
            (2u64, "subscriber-opaque-b", "42", "8", "0x05060708"),
        ] {
            let mut s1ap = event(
                &format!("s1ap-{ordinal}"),
                "S1AP",
                "InitialContextSetupResponse",
                &[
                    ("enb_ue_s1ap_id", enb),
                    ("mme_ue_s1ap_id", mme),
                    ("erab_teid", teid),
                ],
                ordinal * 10,
            );
            s1ap.interface = "S1-MME".into();
            let mut nas = event(
                &format!("nas-{ordinal}"),
                "NAS-EPS-MM",
                "Attach Complete",
                &[
                    ("enb_ue_s1ap_id", enb),
                    ("mme_ue_s1ap_id", mme),
                    ("imsi_pseudonym", pseudonym),
                ],
                ordinal * 10 + 1,
            );
            nas.interface = "S1-MME".into();
            let mut s11 = event(
                &format!("s11-{ordinal}"),
                "GTPv2-C",
                "CreateSessionResponse",
                &[
                    ("imsi_pseudonym", pseudonym),
                    ("bearer_ebi", "5"),
                    ("bearer_f_teid", teid),
                ],
                ordinal * 10 + 2,
            );
            s11.interface = "S11".into();
            s11.capture_id = format!("capture-s11-{ordinal}");
            let mut s1u = event(
                &format!("s1u-{ordinal}"),
                "GTP-U",
                "G-PDU",
                &[("teid", teid)],
                ordinal * 10 + 3,
            );
            s1u.interface = "S1-U".into();
            s1u.capture_id = format!("capture-s1u-{ordinal}");
            s1u.direction = if ordinal == 1 { "UPLINK" } else { "DOWNLINK" }.into();
            events.extend([s1ap, nas, s11, s1u]);
        }
        let sessions = discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 2);
        assert_eq!(
            sessions
                .iter()
                .map(|session| session.ue_pseudonym.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["subscriber-opaque-a", "subscriber-opaque-b"])
        );
        assert!(sessions.iter().all(|session| session.tunnels.len() == 1));
        assert!(sessions.iter().all(|session| session.event_ids.len() == 4));
        assert_ne!(sessions[0].tunnels[0].teid, sessions[1].tunnels[0].teid);
        let manifest: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/lte-offline-certification-synthetic-manifest.json"
        ))
        .unwrap();
        let expected = &manifest["expected"];
        assert_eq!(
            sessions.len() as u64,
            expected["ue_sessions"].as_u64().unwrap()
        );
        assert_eq!(
            sessions
                .iter()
                .map(|session| session.eps_bearer_ids.len())
                .sum::<usize>() as u64,
            expected["eps_bearers"].as_u64().unwrap()
        );
        assert_eq!(
            sessions
                .iter()
                .map(|session| session.tunnels.len())
                .sum::<usize>() as u64,
            expected["distinct_s1u_teids"].as_u64().unwrap()
        );
        assert_eq!(
            sessions
                .iter()
                .flat_map(|session| &session.tunnels)
                .map(|tunnel| tunnel.uplink_packets)
                .sum::<usize>() as u64,
            expected["uplink_packets"].as_u64().unwrap()
        );
        assert_eq!(
            sessions
                .iter()
                .flat_map(|session| &session.tunnels)
                .map(|tunnel| tunnel.downlink_packets)
                .sum::<usize>() as u64,
            expected["downlink_packets"].as_u64().unwrap()
        );
    }

    #[test]
    fn reused_teid_across_two_contexts_keeps_user_plane_unmatched() {
        let mut events = Vec::new();
        for (ordinal, pseudonym, enb, mme) in [
            (1u64, "subscriber-opaque-a", "41", "7"),
            (2u64, "subscriber-opaque-b", "42", "8"),
        ] {
            let mut radio = event(
                &format!("radio-{ordinal}"),
                "S1AP",
                "InitialContextSetupResponse",
                &[
                    ("enb_ue_s1ap_id", enb),
                    ("mme_ue_s1ap_id", mme),
                    ("imsi_pseudonym", pseudonym),
                    ("erab_teid", "0x101"),
                ],
                ordinal * 10,
            );
            radio.interface = "S1-MME".into();
            radio.capture_id = format!("capture-s1-{ordinal}");
            let mut control = event(
                &format!("control-{ordinal}"),
                "GTPv2-C",
                "CreateSessionResponse",
                &[("imsi_pseudonym", pseudonym), ("bearer_f_teid", "0x101")],
                ordinal * 10 + 1,
            );
            control.interface = "S11".into();
            control.capture_id = format!("capture-s11-{ordinal}");
            events.extend([control, radio]);
        }
        let mut user = event("user", "GTP-U", "G-PDU", &[("teid", "0x101")], 15);
        user.interface = "S1-U".into();
        user.capture_id = "capture-s1u".into();
        events.insert(0, user);

        let sessions = discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 2);
        assert!(sessions.iter().all(|session| session.tunnels.is_empty()));
        assert!(sessions
            .iter()
            .all(|session| !session.event_ids.iter().any(|id| id == "user")));
    }

    #[test]
    fn partial_and_out_of_order_cross_plane_events_are_deterministic() {
        let mut radio = event(
            "radio",
            "S1AP",
            "InitialContextSetupResponse",
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("imsi_pseudonym", "subscriber-opaque-a"),
                ("erab_teid", "0x101"),
            ],
            30,
        );
        radio.interface = "S1-MME".into();
        radio.capture_id = "capture-s1".into();
        let mut control = event(
            "control",
            "GTPv2-C",
            "CreateSessionResponse",
            &[
                ("imsi_pseudonym", "subscriber-opaque-a"),
                ("bearer_f_teid", "0x101"),
            ],
            20,
        );
        control.interface = "S11".into();
        control.capture_id = "capture-s11".into();
        let first = discover_lte_sessions(&[control.clone(), radio.clone()]);
        let second = discover_lte_sessions(&[radio, control]);
        assert_eq!(first, second);
        assert_eq!(first[0].state, "INCOMPLETE");
        assert_eq!(first[0].interfaces, vec!["S1-MME", "S11"]);
    }

    #[test]
    fn crossed_timestamps_across_captures_do_not_alter_sessions_or_attachments() {
        // 2.7.13 regression: the canonical processing order is
        // (capture_id, seq, event_id). Two separate captures whose
        // event timestamps interleave arbitrarily must produce the
        // same `discover_lte_sessions` result as the (capture_id, seq)
        // order. This proves no session-reconstruction decision
        // depends on `timestamp_ns`.
        fn session_shape(sessions: &[LteSession]) -> Vec<(String, String, Vec<String>, Vec<String>, usize, usize)> {
            sessions
                .iter()
                .map(|s| {
                    let mut teids = s
                        .tunnels
                        .iter()
                        .map(|t| t.teid.clone())
                        .collect::<Vec<_>>();
                    teids.sort();
                    (
                        s.technology.clone(),
                        s.state.clone(),
                        s.eps_bearer_ids.clone(),
                        teids,
                        s.tunnels.iter().map(|t| t.uplink_packets).sum::<usize>(),
                        s.tunnels.iter().map(|t| t.downlink_packets).sum::<usize>(),
                    )
                })
                .collect()
        }
        // S1-MME capture
        let mut s1ap = event(
            "s1ap-ics",
            "S1AP",
            "InitialContextSetupResponse",
            &[
                ("enb_ue_s1ap_id", "77"),
                ("mme_ue_s1ap_id", "11"),
                ("erab_teid", "0x00ab00cd"),
            ],
            1,
        );
        s1ap.interface = "S1-MME".into();
        s1ap.capture_id = "cap-s1mme".into();
        s1ap.timestamp_ns = 1_000_000_900; // intentionally late
        let mut nas = event(
            "nas-attach",
            "NAS-EPS-MM",
            "Attach Complete",
            &[
                ("subscriber_pseudonym", "subscriber-opaque-7"),
                ("enb_ue_s1ap_id", "77"),
                ("mme_ue_s1ap_id", "11"),
            ],
            2,
        );
        nas.interface = "S1-MME".into();
        nas.capture_id = "cap-s1mme".into();
        nas.timestamp_ns = 1_000_000_950;
        // S11 capture — ts BEFORE the S1AP event even though it is
        // logically a response to the latter.
        let mut s11 = event(
            "s11-create-rsp",
            "GTPv2-C",
            "CreateSessionResponse",
            &[
                ("subscriber_pseudonym", "subscriber-opaque-7"),
                ("bearer_ebi", "7"),
                ("bearer_f_teid", "0x00ab00cd"),
            ],
            1,
        );
        s11.interface = "S11".into();
        s11.capture_id = "cap-s11".into();
        s11.timestamp_ns = 500_000_100; // way before S1AP
        // S1-U capture — ts interleaved with S1-MME.
        let mut ul = event("s1u-ul", "GTP-U", "G-PDU", &[("teid", "0x00ab00cd")], 1);
        ul.interface = "S1-U".into();
        ul.capture_id = "cap-s1u".into();
        ul.timestamp_ns = 800_000_200;
        ul.direction = "UPLINK".into();
        ul.packet_references[0].captured_length = 128;
        let mut dl = ul.clone();
        dl.event_id = "s1u-dl".into();
        dl.timestamp_ns = 1_500_000_300; // after everything
        dl.direction = "DOWNLINK".into();
        dl.packet_references[0].packet_number = 2;
        dl.packet_references[0].captured_length = 256;

        // Canonical (capture_id, seq, event_id) order.
        let mut canonical = vec![s1ap.clone(), nas.clone(), s11.clone(), ul.clone(), dl.clone()];
        canonical.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
        let sessions_canonical = discover_lte_sessions(&canonical);

        // Crossed-ts order (what a naive ts sort would have produced).
        let mut ts_sorted =
            vec![s1ap.clone(), nas.clone(), s11.clone(), ul.clone(), dl.clone()];
        ts_sorted.sort_by_key(|event| event.timestamp_ns);
        let sessions_ts = discover_lte_sessions(&ts_sorted);

        assert_eq!(session_shape(&sessions_canonical), session_shape(&sessions_ts));
        assert_eq!(sessions_canonical.len(), 1);
        assert_eq!(sessions_canonical[0].state, "ACTIVE_WITH_USER_PLANE");
        assert_eq!(sessions_canonical[0].eps_bearer_ids, vec!["7"]);
        assert_eq!(sessions_canonical[0].tunnels.len(), 1);
        assert_eq!(sessions_canonical[0].tunnels[0].teid, "0x00ab00cd");
    }

    #[test]
    fn anr3_attach_to_detach_flow_consolidates_into_a_single_session() {
        // 2.7.15: ANR3 field evidence (issue #10 comment 6636015016)
        // showed a single Attach→Detach exchange producing two sessions,
        // one of which was `RELEASED` with 22 events missing both
        // `InitialUEMessage` and the NAS `Attach Request` child. Root
        // cause (file:line): session-engine/src/lib.rs:313-319 inserted
        // `(capture_id, enb, None)` for the InitialUEMessage AND
        // `(capture_id, enb, Some(mme))` for the rest of the exchange,
        // producing two contexts for the same UE. 2.7.15 consolidates
        // contexts on the structural `(capture_id, enb_ue_s1ap_id)`
        // key.
        let capture = "cap-s1mme";
        let enb_id = "77";
        let mme_id = "11";
        let make = |suffix: &str, name: &str, seq: u64, ids: &[(&str, &str)]| {
            let mut e = event(suffix, "S1AP", name, ids, seq);
            e.interface = "S1-MME".into();
            e.capture_id = capture.into();
            e
        };
        // Seven S1AP envelopes: InitialUEMessage (enb only), then six
        // messages that all carry `mme_ue_s1ap_id`.
        let initial = make(
            "ue-init",
            "InitialUEMessage",
            1,
            &[("enb_ue_s1ap_id", enb_id)],
        );
        let auth = make(
            "dl-auth",
            "DownlinkNASTransport",
            2,
            &[("enb_ue_s1ap_id", enb_id), ("mme_ue_s1ap_id", mme_id)],
        );
        let smc = make(
            "dl-smc",
            "DownlinkNASTransport",
            3,
            &[("enb_ue_s1ap_id", enb_id), ("mme_ue_s1ap_id", mme_id)],
        );
        let ics_req = make(
            "ics-req",
            "InitialContextSetupRequest",
            4,
            &[
                ("enb_ue_s1ap_id", enb_id),
                ("mme_ue_s1ap_id", mme_id),
                ("erab_teid", "0x01020304"),
            ],
        );
        let ics_rsp = make(
            "ics-rsp",
            "InitialContextSetupResponse",
            5,
            &[
                ("enb_ue_s1ap_id", enb_id),
                ("mme_ue_s1ap_id", mme_id),
                ("erab_teid", "0x01020304"),
            ],
        );
        let detach = make(
            "detach",
            "DownlinkNASTransport",
            6,
            &[("enb_ue_s1ap_id", enb_id), ("mme_ue_s1ap_id", mme_id)],
        );
        let release = make(
            "release",
            "UEContextReleaseComplete",
            7,
            &[("enb_ue_s1ap_id", enb_id), ("mme_ue_s1ap_id", mme_id)],
        );
        // One NAS child inherits the InitialUEMessage identifiers (enb
        // only, no mme). Pre-2.7.15 this event fell into the
        // `(enb, None)` context only.
        let mut nas_attach = event(
            "nas-attach",
            "NAS-EPS-MM",
            "Attach Request",
            &[("enb_ue_s1ap_id", enb_id)],
            1,
        );
        nas_attach.interface = "S1-MME".into();
        nas_attach.capture_id = capture.into();
        nas_attach.parent_event_id = Some("ue-init".into());

        let mut s11 = event(
            "s11-create-rsp",
            "GTPv2-C",
            "CreateSessionResponse",
            &[("bearer_ebi", "5"), ("bearer_f_teid", "0x01020304")],
            1,
        );
        s11.interface = "S11".into();
        s11.capture_id = "cap-s11".into();

        let mut s1u = event("s1u-ul", "GTP-U", "G-PDU", &[("teid", "0x01020304")], 1);
        s1u.interface = "S1-U".into();
        s1u.capture_id = "cap-s1u".into();
        s1u.direction = "UPLINK".into();
        s1u.packet_references[0].captured_length = 128;

        let events = vec![
            initial, nas_attach, auth, smc, ics_req, ics_rsp, detach, release, s11, s1u,
        ];
        let sessions = discover_lte_sessions(&events);
        assert_eq!(
            sessions.len(),
            1,
            "a single Attach→Detach flow must produce ONE session (got {})",
            sessions.len()
        );
        let session = &sessions[0];
        assert_eq!(session.technology, "LTE");
        // The single consolidated session must include BOTH the
        // InitialUEMessage and its NAS Attach Request child, which were
        // dropped from the `(enb, Some(mme))` context before 2.7.15.
        assert!(session.event_ids.contains(&"ue-init".to_string()));
        assert!(session.event_ids.contains(&"nas-attach".to_string()));
        assert!(session.event_ids.contains(&"release".to_string()));
    }

    #[test]
    fn two_distinct_ues_each_get_their_own_session_after_consolidation() {
        // Mirror guard for 2.7.15: the consolidation must not merge
        // two UEs. Distinct `enb_ue_s1ap_id` values keep distinct
        // contexts even when their `mme_ue_s1ap_id` or TEID values
        // coincide.
        let capture = "cap-s1mme";
        let make = |suffix: &str, enb: &str, mme: &str, teid: &str, seq: u64, name: &str| {
            let mut e = event(
                suffix,
                "S1AP",
                name,
                &[
                    ("enb_ue_s1ap_id", enb),
                    ("mme_ue_s1ap_id", mme),
                    ("erab_teid", teid),
                ],
                seq,
            );
            e.interface = "S1-MME".into();
            e.capture_id = capture.into();
            e
        };
        let ue1_a = make("a1", "77", "11", "0x1111", 1, "InitialContextSetupResponse");
        let ue1_b = make("b1", "77", "11", "0x1111", 2, "UEContextReleaseComplete");
        let ue2_a = make("a2", "88", "22", "0x2222", 3, "InitialContextSetupResponse");
        let ue2_b = make("b2", "88", "22", "0x2222", 4, "UEContextReleaseComplete");
        let mut s11_1 = event(
            "s11-1",
            "GTPv2-C",
            "CreateSessionResponse",
            &[("bearer_ebi", "5"), ("bearer_f_teid", "0x1111")],
            1,
        );
        s11_1.interface = "S11".into();
        s11_1.capture_id = "cap-s11".into();
        let mut s11_2 = event(
            "s11-2",
            "GTPv2-C",
            "CreateSessionResponse",
            &[("bearer_ebi", "6"), ("bearer_f_teid", "0x2222")],
            2,
        );
        s11_2.interface = "S11".into();
        s11_2.capture_id = "cap-s11".into();
        let sessions = discover_lte_sessions(&[ue1_a, ue1_b, ue2_a, ue2_b, s11_1, s11_2]);
        assert_eq!(
            sessions.len(),
            2,
            "two distinct UEs must still yield two sessions after consolidation"
        );
        let teids: std::collections::BTreeSet<String> = sessions
            .iter()
            .flat_map(|s| s.s11_f_teids.iter().cloned())
            .collect();
        assert!(
            teids.contains("0x1111"),
            "session TEIDs should contain the UE1 bearer, got {teids:?}"
        );
        assert!(
            teids.contains("0x2222"),
            "session TEIDs should contain the UE2 bearer, got {teids:?}"
        );
    }

    /// 2.18.11 (ANR2 #10) — la PDU session ne porte pas le SUPI ; le
    /// pseudonyme abonné est sur le NAS Registration du MÊME UE
    /// context. Un SBI am-data (pseudonyme seul) doit s'y rattacher ;
    /// un SBI d'un autre abonné non.
    #[test]
    fn sbi_attaches_via_the_pseudonym_of_the_session_ue_context() {
        let registration = event(
            "evt-nas-reg",
            "NAS-5GMM",
            "Registration Request",
            &[("subscriber_pseudonym", "psn-ue201")],
            1,
        );
        let n2_setup = event(
            "evt-n2-pdu",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[("pdu_session_id", "1"), ("ran_ue_ngap_id", "5")],
            2,
        );
        let sbi_same = event(
            "evt-sbi-am-data",
            "SBI-HTTP2",
            "GET am-data",
            &[("subscriber_pseudonym", "psn-ue201")],
            3,
        );
        let sbi_other = event(
            "evt-sbi-other",
            "SBI-HTTP2",
            "GET am-data",
            &[("subscriber_pseudonym", "psn-ue05")],
            4,
        );
        let events = vec![registration, n2_setup, sbi_same, sbi_other];
        let mut pdu_sessions = vec![DiscoveredPduSession {
            session_id: "5g-session-ue201".into(),
            ue_context_id: "ue-ctx-201".into(),
            pdu_session_id: "1".into(),
            dnn: None,
            snssai: None,
            state: "ACTIVE".into(),
            establishment_timestamp_ns: 0,
            release_timestamp_ns: None,
            interfaces: vec!["N2".into()],
            correlation_status: "OPEN".into(),
            event_ids: vec!["evt-n2-pdu".into()],
            sbi_time_window_event_ids: Vec::new(),
            opened_before_capture: false,
        }];
        let mut event_context: BTreeMap<String, String> = BTreeMap::new();
        event_context.insert("evt-nas-reg".into(), "ue-ctx-201".into());
        event_context.insert("evt-n2-pdu".into(), "ue-ctx-201".into());
        attach_sbi_to_sessions(&events, &mut pdu_sessions, &mut event_context);
        let ids = &pdu_sessions[0].event_ids;
        assert!(ids.contains(&"evt-sbi-am-data".to_string()), "got {ids:?}");
        assert!(!ids.contains(&"evt-sbi-other".to_string()), "contamination : {ids:?}");
    }

    /// 2.17.1 (ANR1 #10 E2E-5G, fix a — SBI continuous perdu).
    /// Reproduit le cas `5g-session-99e8a9a6f5a0d5af` : une session
    /// 5G découverte uniquement depuis GTP-U N3 (sans N2 associé
    /// dans le callflow). Le SBI publie `(tunnel_endpoint_ip,
    /// gtp_teid)` qui MATCHE exactement les events N3 GTP-U, mais
    /// avant 2.17.1 `attach_sbi_to_sessions` n'indexait les tunnels
    /// qu'à partir des events N2 → tunnel_idx vide → SBI jamais
    /// rattaché → `/sessions/.../events?protocol=HTTP2` = 0.
    /// Le fix 2.17.1 indexe aussi les events N3 GTP-U (ils émettent
    /// `teid` + `tunnel_endpoint_ip` depuis decoder-gtpu, voir
    /// `decoder-gtpu/src/lib.rs:158-171`) sous l'alias `gtp_teid`
    /// attendu par les SBI.
    #[test]
    fn sbi_attach_rescues_orphan_session_via_n3_gtpu_tunnel_anr1_e2e_5g() {
        // Pas d'event N2 : la session « orpheline » est découverte
        // par l'autre voie (GTP-U N3 + UE context release). On
        // simule en construisant un `DiscoveredPduSession` à la
        // main ET en passant un event N3 GTP-U qui porte la clé.
        //
        // Les tests existants passent par `discover_sessions` pour
        // construire les PDU sessions. Ici on teste la sous-fn
        // `attach_sbi_to_sessions` directement pour prouver
        // l'indexation GTP-U.
        let mut n3 = event(
            "evt-n3-gtpu-ul",
            "GTP-U",
            "GTP-U",
            &[
                ("teid", "0x7a1c"),
                ("tunnel_endpoint_ip", "10.77.23.13"),
                ("tunnel_direction", "UPLINK"),
            ],
            1,
        );
        n3.interface = "N3".into();
        let sbi = event(
            "evt-sbi-orphan",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.23.13"),
                ("gtp_teid", "0x7a1c"),
            ],
            2,
        );
        let events = vec![n3.clone(), sbi.clone()];
        // Session orpheline : event_ids = [n3] (découverte GTP-U).
        let mut pdu_sessions = vec![DiscoveredPduSession {
            session_id: "5g-session-orphan".into(),
            ue_context_id: "ue-ctx-orphan".into(),
            pdu_session_id: "1".into(),
            dnn: None,
            snssai: None,
            state: "ACTIVE".into(),
            establishment_timestamp_ns: 0,
            release_timestamp_ns: None,
            interfaces: vec!["N3".into()],
            correlation_status: "OPEN".into(),
            event_ids: vec!["evt-n3-gtpu-ul".into()],
            sbi_time_window_event_ids: Vec::new(),
            opened_before_capture: false,
        }];
        let mut event_context: BTreeMap<String, String> = BTreeMap::new();
        event_context.insert("evt-n3-gtpu-ul".into(), "ue-ctx-orphan".into());

        attach_sbi_to_sessions(&events, &mut pdu_sessions, &mut event_context);

        assert_eq!(
            pdu_sessions[0].event_ids.len(),
            2,
            "SBI doit être rattaché à la session orpheline découverte via GTP-U ; got {:?}",
            pdu_sessions[0].event_ids
        );
        assert!(
            pdu_sessions[0].event_ids.contains(&"evt-sbi-orphan".into()),
            "event_ids doit contenir evt-sbi-orphan ; got {:?}",
            pdu_sessions[0].event_ids
        );
        assert!(
            pdu_sessions[0].interfaces.iter().any(|i| i == "SBI-HTTP2"),
            "SBI-HTTP2 doit apparaître dans session.interfaces ; got {:?}",
            pdu_sessions[0].interfaces
        );
        assert_eq!(
            event_context.get("evt-sbi-orphan").map(String::as_str),
            Some("ue-ctx-orphan"),
            "event_context doit cartographier le SBI à la session orpheline"
        );
    }

    /// 2.18.0 (ANR1 #10 E2E-5G — SBI identities) —
    /// `collect_sbi_identities_for_session` remonte les 3 kinds
    /// (`msisdn`, `imei`, `imeisv`) depuis les events SBI de la
    /// session, et laisse `None` quand aucun event SBI ne porte
    /// l'identifiant correspondant (invariant anti-hypothèse).
    /// Les events d'autres sessions (SUPI différent, donc pas dans
    /// `session.event_ids`) ne doivent JAMAIS fuiter leurs
    /// identités dans la summary de la session courante.
    #[test]
    fn collect_sbi_identities_for_session_reads_only_attached_events() {
        let sbi_full = event(
            "evt-sbi-a-sm-ctx",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            &[
                ("pdu_session_id", "1"),
                ("subscriber_pseudonym", "psn-supi-a"),
                ("msisdn_pseudonym", "hash-msisdn-a"),
                ("imei_pseudonym", "hash-imei-a"),
                ("sbi_service", "nsmf-pdusession"),
                ("sbi_operation", "CreateSMContext"),
            ],
            1,
        );
        // Un event SBI d'une AUTRE session (SUPI différent) — il
        // ne doit JAMAIS fuiter ses identités dans la summary de
        // la session A.
        let sbi_other = event(
            "evt-sbi-b-sm-ctx",
            "SBI-HTTP2",
            "CreateSMContext",
            &[
                ("pdu_session_id", "2"),
                ("subscriber_pseudonym", "psn-supi-b"),
                ("msisdn_pseudonym", "hash-msisdn-b"),
                ("imeisv_pseudonym", "hash-imeisv-b"),
            ],
            2,
        );
        let session = DiscoveredPduSession {
            session_id: "5g-session-a".into(),
            ue_context_id: "ue-ctx-a".into(),
            pdu_session_id: "1".into(),
            dnn: None,
            snssai: None,
            state: "ACTIVE".into(),
            establishment_timestamp_ns: 0,
            release_timestamp_ns: None,
            interfaces: vec!["SBI-HTTP2".into()],
            correlation_status: "OPEN".into(),
            // SEULE la session A pointe sur evt-sbi-a-sm-ctx ;
            // sbi_other n'est PAS dans event_ids.
            event_ids: vec!["evt-sbi-a-sm-ctx".into()],
            sbi_time_window_event_ids: Vec::new(),
            opened_before_capture: false,
        };
        let events = vec![sbi_full.clone(), sbi_other.clone()];
        let summary = collect_sbi_identities_for_session(&session, &events);

        // MSISDN + IMEI pour la session A.
        let msisdn = summary.msisdn_pseudonym.as_ref().expect("msisdn attendu");
        assert_eq!(msisdn.value, "hash-msisdn-a");
        assert_eq!(msisdn.source_event_id, "evt-sbi-a-sm-ctx");
        assert_eq!(msisdn.source, "SBI:nsmf-pdusession:CreateSMContext");
        let imei = summary.imei_pseudonym.as_ref().expect("imei attendu");
        assert_eq!(imei.value, "hash-imei-a");

        // IMEISV absent → None (invariant anti-hypothèse).
        assert!(summary.imeisv_pseudonym.is_none());
    }

    /// 2.18.0 — Une session qui n'a AUCUN event SBI rattaché
    /// retourne une summary entièrement None (pas de fuite depuis
    /// des events d'autres sessions).
    #[test]
    fn collect_sbi_identities_for_session_returns_empty_when_no_sbi_event() {
        let n2 = event(
            "evt-n2-only",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[("pdu_session_id", "1")],
            1,
        );
        let session = DiscoveredPduSession {
            session_id: "5g-session-only-n2".into(),
            ue_context_id: "ue-ctx-only".into(),
            pdu_session_id: "1".into(),
            dnn: None,
            snssai: None,
            state: "ACTIVE".into(),
            establishment_timestamp_ns: 0,
            release_timestamp_ns: None,
            interfaces: vec!["N2".into()],
            correlation_status: "OPEN".into(),
            event_ids: vec!["evt-n2-only".into()],
            sbi_time_window_event_ids: Vec::new(),
            opened_before_capture: false,
        };
        let summary = collect_sbi_identities_for_session(&session, &[n2]);
        assert!(summary.msisdn_pseudonym.is_none());
        assert!(summary.imei_pseudonym.is_none());
        assert!(summary.imeisv_pseudonym.is_none());
    }

    /// 2.18.3 (ANR1 #10 6898944250) — reproduit le FAIL prod sur
    /// `5g-session-99e8a9a6f5a0d5af` : plusieurs events SBI du même
    /// pseudonyme + PDU session + message_name collisionnaient sur
    /// une `publication_semantic_key` identique → `load_paths_
    /// streaming_representatives` ne retenait qu'un seul event SBI
    /// (le dernier) → `attach_sbi_to_sessions` avait 0 SBI à
    /// rattacher. Le fix 2.18.3 ajoute SBI-HTTP2 à
    /// `preserve_occurrence`, chaque event SBI est distingué par
    /// `(capture_id, packet_number)` et tous sont retenus.
    #[test]
    fn publication_semantic_key_preserves_each_sbi_operation_occurrence_anr1_6898944250() {
        let make = |event_id: &str, packet: u64, name: &str| {
            let mut e = event(
                event_id,
                "SBI-HTTP2",
                name,
                &[
                    ("subscriber_pseudonym", "psn-supi-abc"),
                    ("pdu_session_id", "1"),
                ],
                packet,
            );
            // Toutes les opérations SBI sur le même capture + même
            // couple source/dest/direction → clé 100 % identique
            // en-dehors du packet_number.
            e.capture_id = "sha256:continuous".into();
            e.packet_references[0].packet_number = packet;
            e
        };
        let sbi1 = make("evt-sbi-1", 10, "CreateSMContext");
        let sbi2 = make("evt-sbi-2", 20, "CreateSMContext");
        let sbi3 = make("evt-sbi-3", 30, "N1N2MessageTransfer");
        let key1 = publication_semantic_key(&sbi1);
        let key2 = publication_semantic_key(&sbi2);
        let key3 = publication_semantic_key(&sbi3);
        assert_ne!(
            key1, key2,
            "deux CreateSMContext consécutifs doivent avoir des clés distinctes (packet_number)"
        );
        assert_ne!(key1, key3, "message_name différent → clé différente");
        assert_ne!(key2, key3);
    }

    /// 2.18.3 — l'event GTP-U data-plane reste compacté : deux
    /// paquets GTP-U successifs avec le même tunnel partagent la
    /// clé (pour éviter l'explosion mémoire 4 GiB déjà rencontrée
    /// en 2.11.12).
    #[test]
    fn publication_semantic_key_still_compacts_gtpu_data_plane() {
        let make = |event_id: &str, packet: u64| {
            let mut e = event(
                event_id,
                "GTP-U",
                "G-PDU",
                &[
                    ("teid", "0x1234"),
                    ("tunnel_endpoint_ip", "10.77.23.13"),
                ],
                packet,
            );
            e.capture_id = "sha256:continuous".into();
            e.packet_references[0].packet_number = packet;
            e
        };
        let g1 = make("evt-gtpu-1", 100);
        let g2 = make("evt-gtpu-2", 101);
        let key1 = publication_semantic_key(&g1);
        let key2 = publication_semantic_key(&g2);
        assert_eq!(
            key1, key2,
            "deux GTP-U data-plane doivent partager la clé (compactage vital)"
        );
    }

    /// 2.18.3 — vérifie la chaîne `publication_semantic_key →
    /// representatives dedup` : 3 events SBI du même pseudonyme +
    /// même PDU session + même message_name survivent tous au
    /// dédoublonnage (avant 2.18.3 : collision → 2 perdus). C'est
    /// l'étape où la cause prod a été observée (FAIL #10 6898944250).
    /// Le rattachement final par `attach_sbi_to_sessions` dépend
    /// aussi du pipeline PDU complet (Response + context release) ;
    /// ici on isole UNIQUEMENT la correction du dedup — la suite
    /// est couverte par `sbi_attach_rules_match_anr2_production_shapes_2_9_9`
    /// et consorts.
    #[test]
    fn sbi_events_survive_representatives_dedup_anr1_6898944250() {
        use std::io::Write;
        let tmp = std::env::temp_dir().join(format!(
            "oiran-sbi-dedup-{}-{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let mut file = std::fs::File::create(&tmp).unwrap();
            for (ev, packet) in [("evt-sbi-1", 10u64), ("evt-sbi-2", 20), ("evt-sbi-3", 30)] {
                writeln!(file, r#"{{"event_id":"{ev}","parent_event_id":null,"capture_id":"sha256:continuous","capture_point_id":"SBI","timestamp":{{"seconds":1,"nanoseconds":{packet},"raw_ticks":{packet},"resolution_base":10,"resolution_exponent":9,"display":"1.000000{packet:03}Z"}},"interface":"SBI","protocol":"SBI-HTTP2","message_name":"CreateSMContext","source_endpoint":{{"address":"10.77.3.1","network_function":"AMF"}},"destination_endpoint":{{"address":"10.77.3.2","network_function":"SMF"}},"direction":"CORE_TO_CORE","session_identifiers":[{{"name":"subscriber_pseudonym","value":"psn-supi-abc","pseudonymized":true}},{{"name":"pdu_session_id","value":"1","pseudonymized":false}}],"information_elements":[],"decoding_status":"DECODED","decoder_name":"decoder-sbi","decoder_version":"0","raw_payload_reference":"sha256:x","packet_references":[{{"source_file":"x","packet_number":{packet},"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}}],"errors":[]}}"#).unwrap();
            }
        }
        let index = load_paths_streaming_representatives_with_progress(
            std::slice::from_ref(&tmp),
            |_, _| {},
        )
        .unwrap();
        let sbi_events: Vec<_> = index
            .events
            .iter()
            .filter(|e| protocol_is(e, "SBI-HTTP2"))
            .collect();
        assert_eq!(
            sbi_events.len(),
            3,
            "les 3 events SBI (même pseudo+pdu, même message_name) doivent survivre au dedup avec 2.18.3 ; got {}",
            sbi_events.len()
        );
        std::fs::remove_file(&tmp).ok();
    }

    /// 2.18.7 (ANR1 #10 6901968948) — reproduit le FAIL prod.
    /// Sessions `5g-session-92e82900a18969c3` + `5g-session-
    /// eab5cc6d8c2b9131` (même abonné) : Live UE-201 reçoit 59 SBI
    /// alors que `/sessions/:id/callflow` montre 0 SBI rattaché.
    ///
    /// Cause : les events SBI N8/N10/N12 (`Nudm_SDM am-data`,
    /// `Nudm_UECM registrations`, `Npcf am-policy-data`) portent
    /// `subscriber_pseudonym` mais PAS de `pdu_session_id` ni de
    /// tunnel `(ip, teid)` (pas de n2SmInfo). Les 2 clés dual de
    /// `attach_sbi_to_sessions` pré-2.18.7 échouaient toutes les
    /// deux → 0 rattachement malgré le match abonné prouvé par la
    /// trace Live.
    ///
    /// Fix 2.18.7 : fallback pseudo-seul après échec des 2 dual.
    /// L'event SBI est rattaché à TOUTES les sessions du même
    /// pseudonyme (l'abonné est le seul lien légitime disponible,
    /// et plusieurs PDU sessions concurrentes du même UE partagent
    /// toutes la même opération AM data / registration).
    #[test]
    fn sbi_without_pdu_or_tunnel_attaches_by_subscriber_pseudonym_alone_anr1_6901968948() {
        // Session 5G avec son N2 setup (seule clé disponible côté
        // session : subscriber_pseudonym via N2).
        let n2 = event(
            "evt-n2-setup",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "1"),
                ("ran_ue_ngap_id", "5"),
                ("amf_ue_ngap_id", "11"),
                ("item_0_tunnel_ip_ul", "10.77.22.13"),
                ("item_0_gtp_teid_ul", "0x1234"),
            ],
            1,
        );
        let n2_resp = event(
            "evt-n2-resp",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "1"),
            ],
            2,
        );
        // Event SBI Nudm_SDM am-data : porte le pseudo (hashé
        // depuis le SUPI de l'URI/body) mais PAS de PDU session
        // ID (opération par abonné, pas par PDU). Shape prod.
        let sbi_am_data = event(
            "evt-sbi-am-data",
            "SBI-HTTP2",
            "GET am-data",
            &[("subscriber_pseudonym", "psn-supi-xyz")],
            3,
        );
        // Event SBI Nudm_UECM registration : idem.
        let sbi_reg = event(
            "evt-sbi-registration",
            "SBI-HTTP2",
            "PUT registrations/amf-3gpp-access",
            &[("subscriber_pseudonym", "psn-supi-xyz")],
            4,
        );
        let events = vec![n2, n2_resp, sbi_am_data, sbi_reg];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 1);
        let session = &discovery.pdu_sessions[0];
        assert!(
            session
                .event_ids
                .iter()
                .any(|id| id == "evt-sbi-am-data"),
            "SBI am-data (sans pdu_session_id, sans tunnel) doit être rattaché par pseudo-seul ; got {:?}",
            session.event_ids
        );
        assert!(
            session
                .event_ids
                .iter()
                .any(|id| id == "evt-sbi-registration"),
            "SBI registration doit aussi être rattaché par pseudo-seul ; got {:?}",
            session.event_ids
        );
        assert!(
            session.interfaces.iter().any(|i| i == "SBI-HTTP2"),
            "SBI-HTTP2 doit apparaître dans session.interfaces ; got {:?}",
            session.interfaces
        );
    }

    /// 2.21.49 — règle des sondes pro. Deux essais du même abonné, avec
    /// les MÊMES `(pseudonyme, PDU 1)` et le MÊME tunnel (cas du lab :
    /// identifiants réutilisés), séparés dans le temps. Le SBI de l'essai 2
    /// va à l'essai 2 par fenêtre de temps, marqué comme tel ; un SBI hors
    /// de toute fenêtre reste non rattaché ; une clé unique prime sur le
    /// temps.
    fn timed(mut e: EventRecord, seconds: i128) -> EventRecord {
        e.timestamp_ns = seconds * 1_000_000_000;
        e
    }

    fn two_runs_same_ids() -> Vec<EventRecord> {
        let run = |n: &str, ran: &str, at: i128, packet: u64| {
            vec![
                timed(
                    event(
                        &format!("evt-n2-setup-{n}"),
                        "NGAP",
                        "PDUSessionResourceSetupRequest",
                        &[
                            ("subscriber_pseudonym", "psn-repeat"),
                            ("pdu_session_id", "1"),
                            ("ran_ue_ngap_id", ran),
                            ("amf_ue_ngap_id", ran),
                            ("item_0_tunnel_ip_ul", "10.77.22.13"),
                            ("item_0_gtp_teid_ul", "0xf124"),
                        ],
                        packet,
                    ),
                    at,
                ),
                timed(
                    event(
                        &format!("evt-n2-resp-{n}"),
                        "NGAP",
                        "PDUSessionResourceSetupResponse",
                        &[("pdu_session_id", "1"), ("ran_ue_ngap_id", ran), ("amf_ue_ngap_id", ran)],
                        packet + 1,
                    ),
                    at + 30,
                ),
            ]
        };
        let mut events = run("a", "1", 1_000, 1);
        events.extend(run("b", "2", 2_000, 10));
        events
    }

    /// 0.5.59 (Analyzer 2.67.21, lot B2, cœur #14 7640117078) — MIGRÉ (déclaré)
    /// depuis `sbi_ambiguous_keys_attach_by_time_window_to_the_right_run_and_are_marked`
    /// (2.21.49) : la fenêtre de temps est retirée. Deux essais du même UE
    /// réutilisent leurs clés ; les SBI dont la clé désigne les deux contextes
    /// restent NON rattachés, même si leur heure tombe dans la vie de l'essai 2
    /// (2 001 à 2 010 s pour un essai de 2 000 à 2 030 s) : l'heure d'un event
    /// SBI n'est plus comparée à celle des events N2. La mutation qui rétablit
    /// la fenêtre les rattache à l'essai 2 et rend ce test rouge.
    #[test]
    fn sbi_ambiguous_keys_stay_unattached_without_a_time_window_0_5_59() {
        let mut events = two_runs_same_ids();
        let sbi = |id: &str, op: &str, ids: &[(&str, &str)], at: i128, packet: u64| {
            let mut e = timed(event(id, "SBI-HTTP2", op, ids, packet), at);
            e.capture_id = "capture-vtap".into();
            e
        };
        events.push(sbi(
            "evt-sbi-create",
            "CreateSMContext",
            &[("subscriber_pseudonym", "psn-repeat"), ("pdu_session_id", "1")],
            2_001,
            20,
        ));
        events.push(sbi(
            "evt-sbi-n1n2",
            "N1N2MessageTransfer",
            &[("tunnel_endpoint_ip", "10.77.22.13"), ("gtp_teid", "0xf124"), ("pdu_session_id", "1")],
            2_002,
            21,
        ));
        events.push(sbi(
            "evt-sbi-am-data",
            "GetAmData",
            &[("subscriber_pseudonym", "psn-repeat")],
            2_010,
            22,
        ));
        events.push(sbi(
            "evt-sbi-orphan",
            "GetAmData",
            &[("subscriber_pseudonym", "psn-repeat")],
            5_000,
            23,
        ));
        events.push(sbi("evt-sbi-nokey", "NFHeartbeat", &[], 2_003, 24));
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 2);
        let session_of = |needle: &str| {
            discovery
                .pdu_sessions
                .iter()
                .filter(|s| s.event_ids.iter().any(|id| id == needle))
                .map(|s| s.session_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(session_of("evt-n2-setup-b").len(), 1);
        for id in ["evt-sbi-create", "evt-sbi-n1n2", "evt-sbi-am-data", "evt-sbi-orphan"] {
            assert!(session_of(id).is_empty(), "{id} : clé ambiguë entre deux contextes, non rattaché sans fenêtre");
        }
        assert!(discovery.pdu_sessions.iter().all(|s| s.sbi_time_window_event_ids.is_empty()));
        assert_eq!(discovery.event_accounting["sbi_attached_time_window"], 0);
        assert_eq!(discovery.event_accounting["sbi_attached_same_context"], 0);
        assert_eq!(discovery.event_accounting["sbi_unattached_ambiguous"], 4);
        assert_eq!(discovery.event_accounting["sbi_unattached_no_key"], 1);
        assert!(session_of("evt-sbi-nokey").is_empty());
        // Somme des compteurs = nombre de SBI.
        let total: usize = [
            "sbi_attached_exact_key",
            "sbi_attached_time_window",
            "sbi_attached_same_context",
            "sbi_unattached_ambiguous",
            "sbi_unattached_no_key",
        ]
        .iter()
        .map(|k| discovery.event_accounting[*k])
        .sum();
        assert_eq!(total, events.iter().filter(|e| protocol_is(e, "SBI-HTTP2")).count());
    }

    /// 2.21.51 — `(pseudonyme, PDU)` doit être une clé exacte même quand
    /// le pseudonyme n'est porté que par le NAS du contexte UE (cas réel :
    /// les N2 PDUSessionResource* ne portent pas le SUPI).
    #[test]
    fn sbi_pseudo_pdu_key_comes_from_the_ue_context_nas() {
        let ids = |extra: &[(&'static str, &'static str)]| {
            let mut v = vec![("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "70")];
            v.extend_from_slice(extra);
            v
        };
        let nas = timed(
            event("evt-nas-reg", "NGAP", "InitialUEMessage",
                &[("subscriber_pseudonym", "psn-ctx"), ("ran_ue_ngap_id", "7")], 1),
            100,
        );
        let ics = timed(event("evt-ics", "NGAP", "InitialContextSetupRequest", &ids(&[]), 2), 101);
        let setup = timed(
            event("evt-pdu-setup", "NGAP", "PDUSessionResourceSetupRequest",
                &ids(&[("pdu_session_id", "5")]), 3),
            102,
        );
        let resp = timed(
            event("evt-pdu-resp", "NGAP", "PDUSessionResourceSetupResponse",
                &ids(&[("pdu_session_id", "5")]), 4),
            103,
        );
        // Hors de toute fenêtre : seule la clé exacte peut le rattacher.
        let mut sbi = timed(
            event("evt-sbi-ctx", "SBI-HTTP2", "UpdateSMContext",
                &[("subscriber_pseudonym", "psn-ctx"), ("pdu_session_id", "5")], 5),
            9_000,
        );
        sbi.capture_id = "capture-vtap".into();
        let events = vec![nas, ics, setup, resp, sbi];
        let discovery = discover_sessions(&mut events.clone());
        let session = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.event_ids.iter().any(|id| id == "evt-pdu-setup"))
            .expect("session PDU 5");
        assert!(
            session.event_ids.iter().any(|id| id == "evt-sbi-ctx"),
            "SBI (pseudonyme du NAS, PDU 5) rattaché par clé exacte ; got {:?}",
            session.event_ids
        );
        assert!(session.sbi_time_window_event_ids.is_empty());
        assert_eq!(discovery.event_accounting["sbi_attached_exact_key"], 1);
    }

    /// 2.21.51 — la compaction de publication doit garder `gtp_teid`, lu
    /// par le lookup SBI par tunnel.
    #[test]
    fn sbi_tunnel_key_survives_publication_compaction() {
        let mut events = two_runs_same_ids();
        events[0].identifiers.retain(|(name, _)| name != "item_0_gtp_teid_ul");
        events[0].identifiers.push(("item_0_gtp_teid_ul".into(), "0x0a01".into()));
        // La clé tunnel du N2 vit aussi dans un IE (cas réel 2.9.17) : la
        // compaction garde les IE NGAP porteurs de tunnel.
        let mut sbi = timed(
            event("evt-sbi-tunnel", "SBI-HTTP2", "N1N2MessageTransfer",
                &[("tunnel_endpoint_ip", "10.77.22.13"), ("gtp_teid", "0x0a01")], 30),
            9_000,
        );
        sbi.capture_id = "capture-vtap".into();
        events.push(sbi);
        for event in events.iter_mut().filter(|e| protocol_is(e, "SBI-HTTP2")) {
            compact_publication_event(event);
        }
        let discovery = discover_sessions(&mut events.clone());
        let a = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.event_ids.iter().any(|id| id == "evt-n2-setup-a"))
            .unwrap();
        assert!(
            a.event_ids.iter().any(|id| id == "evt-sbi-tunnel"),
            "tunnel unique après compaction du SBI ; got {:?}",
            a.event_ids
        );
        assert_eq!(discovery.event_accounting["sbi_attached_exact_key"], 1);
    }

    /// 2.21.55 — SBI historique sans identifiant pseudonyme : le
    /// pseudonyme est relu dans l'URI sanitisée et la clé exacte
    /// `(pseudonyme, PDU)` rattache.
    #[test]
    fn sbi_pseudonym_is_read_from_sanitized_uri_when_identifier_missing() {
        let psn = "psn-0123456789abcdef0123456789abcdef";
        let nas = timed(
            event("evt-nas-reg", "NGAP", "InitialUEMessage",
                &[("subscriber_pseudonym", psn), ("ran_ue_ngap_id", "7")], 1),
            100,
        );
        let ids = |extra: &[(&'static str, &'static str)]| {
            let mut v = vec![("ran_ue_ngap_id", "7"), ("amf_ue_ngap_id", "70")];
            v.extend_from_slice(extra);
            v
        };
        let ics = timed(event("evt-ics", "NGAP", "InitialContextSetupRequest", &ids(&[]), 2), 101);
        let setup = timed(
            event("evt-pdu-setup", "NGAP", "PDUSessionResourceSetupRequest",
                &ids(&[("pdu_session_id", "1")]), 3),
            102,
        );
        let resp = timed(
            event("evt-pdu-resp", "NGAP", "PDUSessionResourceSetupResponse",
                &ids(&[("pdu_session_id", "1")]), 4),
            103,
        );
        let mut sbi = timed(
            event("evt-sbi-uecm", "SBI-HTTP2", "UnsupportedSbiOperation",
                &[("pdu_session_id", "1")], 5),
            9_000,
        );
        sbi.capture_id = "capture-vtap".into();
        sbi.source_json = serde_json::json!({"sbi": {
            "request_uri": format!("/nudm-uecm/v1/subscriber-{psn}/registrations/smf-registrations/1"),
            "http_method": "PUT"
        }}).into();
        let mut bad = sbi.clone();
        bad.event_id = "evt-sbi-bad".into();
        bad.source_json = serde_json::json!({"sbi": {
            "request_uri": "/nudm-uecm/v1/subscriber-psn-XYZ/registrations/smf-registrations/1"
        }}).into();
        let events = vec![nas, ics, setup, resp, sbi, bad];
        let discovery = discover_sessions(&mut events.clone());
        let session = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.event_ids.iter().any(|id| id == "evt-pdu-setup"))
            .expect("session PDU 1");
        assert!(
            session.event_ids.iter().any(|id| id == "evt-sbi-uecm"),
            "pseudonyme lu dans l'URI → clé exacte ; got {:?}",
            session.event_ids
        );
        assert!(!session.event_ids.iter().any(|id| id == "evt-sbi-bad"), "URI non conforme : fail-closed");
        assert_eq!(discovery.event_accounting["sbi_attached_exact_key"], 1);
    }

    #[test]
    fn sbi_overlapping_windows_of_two_contexts_stay_unattached() {
        let mut events = two_runs_same_ids();
        // L'essai 2 démarre pendant l'essai 1 : fenêtres chevauchantes.
        for e in events.iter_mut().skip(2) {
            e.timestamp_ns -= 990 * 1_000_000_000;
        }
        let mut sbi = timed(
            event(
                "evt-sbi-overlap",
                "SBI-HTTP2",
                "CreateSMContext",
                &[("subscriber_pseudonym", "psn-repeat"), ("pdu_session_id", "1")],
                20,
            ),
            1_015,
        );
        sbi.capture_id = "capture-vtap".into();
        events.push(sbi);
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 2);
        assert!(discovery
            .pdu_sessions
            .iter()
            .all(|s| !s.event_ids.iter().any(|id| id == "evt-sbi-overlap")));
        assert_eq!(discovery.event_accounting["sbi_unattached_ambiguous"], 1);
        assert_eq!(discovery.event_accounting["sbi_attached_time_window"], 0);
    }

    #[test]
    fn sbi_unique_exact_key_wins_over_time_and_is_not_marked_time_window() {
        let mut events = two_runs_same_ids();
        // `pdu_session_id=2` n'existe que dans... aucune session : on prend
        // un SM context unique à la place : (pseudonyme, PDU 1) est ambigu,
        // mais un tunnel propre à l'essai 1 tranche, même hors fenêtre.
        events[0]
            .identifiers
            .retain(|(name, _)| name != "item_0_gtp_teid_ul");
        events[0]
            .identifiers
            .push(("item_0_gtp_teid_ul".into(), "0x0a01".into()));
        let mut late = timed(
            event(
                "evt-sbi-late-unique",
                "SBI-HTTP2",
                "N1N2MessageTransfer",
                &[("tunnel_endpoint_ip", "10.77.22.13"), ("gtp_teid", "0x0a01")],
                30,
            ),
            9_000,
        );
        late.capture_id = "capture-vtap".into();
        events.push(late);
        let discovery = discover_sessions(&mut events.clone());
        let a = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.event_ids.iter().any(|id| id == "evt-n2-setup-a"))
            .unwrap();
        assert!(a.event_ids.iter().any(|id| id == "evt-sbi-late-unique"));
        assert!(a.sbi_time_window_event_ids.is_empty());
        assert_eq!(discovery.event_accounting["sbi_attached_exact_key"], 1);
    }

    /// 2.18.7 — un abonné avec DEUX sessions actives : un SBI
    /// AM data (sans pdu_session_id) doit être rattaché aux DEUX
    /// sessions (l'opération est par abonné, pas par PDU — toute
    /// les PDU sessions concurrentes partagent la même operation).
    #[test]
    fn sbi_pseudo_only_attaches_to_all_sessions_of_the_same_subscriber() {
        let make_n2 = |event_id: &str, pdu_id: &str, packet: u64| {
            event(
                event_id,
                "NGAP",
                "PDUSessionResourceSetupRequest",
                &[
                    ("subscriber_pseudonym", "psn-supi-xyz"),
                    ("pdu_session_id", pdu_id),
                    ("ran_ue_ngap_id", "5"),
                    ("amf_ue_ngap_id", "11"),
                    ("item_0_tunnel_ip_ul", "10.77.22.13"),
                    ("item_0_gtp_teid_ul", pdu_id),
                ],
                packet,
            )
        };
        let make_resp = |event_id: &str, pdu_id: &str, packet: u64| {
            event(
                event_id,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                &[
                    ("subscriber_pseudonym", "psn-supi-xyz"),
                    ("pdu_session_id", pdu_id),
                ],
                packet,
            )
        };
        let n2_a = make_n2("evt-n2-setup-a", "1", 1);
        let n2_a_resp = make_resp("evt-n2-resp-a", "1", 2);
        let n2_b = make_n2("evt-n2-setup-b", "2", 3);
        let n2_b_resp = make_resp("evt-n2-resp-b", "2", 4);
        let sbi_am_data = event(
            "evt-sbi-am-data",
            "SBI-HTTP2",
            "GET am-data",
            &[("subscriber_pseudonym", "psn-supi-xyz")],
            5,
        );
        let events = vec![n2_a, n2_a_resp, n2_b, n2_b_resp, sbi_am_data];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(
            discovery.pdu_sessions.len(),
            2,
            "deux PDU sessions distinctes attendues"
        );
        let both_have_sbi = discovery.pdu_sessions.iter().all(|session| {
            session
                .event_ids
                .iter()
                .any(|id| id == "evt-sbi-am-data")
        });
        assert!(
            both_have_sbi,
            "l'event SBI am-data doit être rattaché aux DEUX sessions du même abonné ; got {:?}",
            discovery
                .pdu_sessions
                .iter()
                .map(|s| (s.pdu_session_id.as_str(), s.event_ids.clone()))
                .collect::<Vec<_>>()
        );
    }

    /// 2.18.7 — non-régression : un SBI qui porte (pseudo, pdu_id)
    /// MATCHANT reste rattaché UNIQUEMENT à la session de ce PDU
    /// (match dual prioritaire). Le fallback pseudo-seul ne doit
    /// PAS inonder les autres sessions du même abonné.
    #[test]
    fn sbi_with_pdu_id_stays_bound_to_its_pdu_session_only() {
        let n2_a = event(
            "evt-n2-a",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "1"),
                ("ran_ue_ngap_id", "5"),
                ("amf_ue_ngap_id", "11"),
            ],
            1,
        );
        let n2_a_resp = event(
            "evt-n2-a-resp",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "1"),
            ],
            2,
        );
        let n2_b = event(
            "evt-n2-b",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "2"),
                ("ran_ue_ngap_id", "5"),
                ("amf_ue_ngap_id", "11"),
            ],
            3,
        );
        let n2_b_resp = event(
            "evt-n2-b-resp",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "2"),
            ],
            4,
        );
        let sbi_pdu1 = event(
            "evt-sbi-pdu1",
            "SBI-HTTP2",
            "CreateSMContext",
            &[
                ("subscriber_pseudonym", "psn-supi-xyz"),
                ("pdu_session_id", "1"),
            ],
            5,
        );
        let events = vec![n2_a, n2_a_resp, n2_b, n2_b_resp, sbi_pdu1];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 2);
        let session_1 = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.pdu_session_id == "1")
            .unwrap();
        let session_2 = discovery
            .pdu_sessions
            .iter()
            .find(|s| s.pdu_session_id == "2")
            .unwrap();
        assert!(
            session_1.event_ids.iter().any(|id| id == "evt-sbi-pdu1"),
            "SBI pdu=1 doit être sur session pdu=1"
        );
        assert!(
            !session_2.event_ids.iter().any(|id| id == "evt-sbi-pdu1"),
            "SBI pdu=1 ne doit PAS être sur session pdu=2 (match dual prioritaire)"
        );
    }

    /// 2.20.0 — un JSONL event SANS les 4 champs multi-sonde se
    /// parse avec `Option::None` : iso-comportement 2.19.x prouvé
    /// au niveau parseur. Aucune ligne existante ne change de
    /// forme.
    #[test]
    fn event_record_parses_without_new_multi_probe_fields_as_none() {
        let line = r#"{
            "event_id":"evt-a",
            "capture_id":"cap-a",
            "capture_point_id":"NGAP",
            "timestamp":{"seconds":1,"nanoseconds":2,"raw_ticks":3,"display":"1.000000002Z"},
            "interface":"N2",
            "protocol":"NGAP",
            "message_name":"InitialUEMessage",
            "source_endpoint":{"address":"a","network_function":"gNB"},
            "destination_endpoint":{"address":"b","network_function":"AMF"},
            "direction":"RAN_TO_CORE",
            "session_identifiers":[],
            "information_elements":[],
            "decoding_status":"DECODED",
            "decoder_name":"d",
            "decoder_version":"1",
            "raw_payload_reference":"sha256:x",
            "packet_references":[{"source_file":"x","packet_number":1,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
            "errors":[]
        }"#;
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let event = parse_event(value).expect("event parses");
        assert!(event.probe_id.is_none(), "probe_id defaults to None");
        assert!(event.probe_type.is_none(), "probe_type defaults to None");
        assert!(event.physical_link.is_none(), "physical_link defaults to None");
        assert!(event.timestamp_source.is_none(), "timestamp_source defaults to None");
    }

    /// 2.20.0 — un JSONL event AVEC les 4 champs les propage
    /// intégralement. Forward-compat pour 2.20.1 (publication
    /// réelle par `CaptureSource`).
    #[test]
    fn event_record_parses_with_multi_probe_fields_propagated() {
        let line = r#"{
            "event_id":"evt-b",
            "capture_id":"cap-a",
            "capture_point_id":"NGAP",
            "timestamp":{"seconds":1,"nanoseconds":2,"raw_ticks":3,"display":"1.000000002Z"},
            "interface":"N2",
            "protocol":"NGAP",
            "message_name":"InitialUEMessage",
            "source_endpoint":{"address":"a","network_function":"gNB"},
            "destination_endpoint":{"address":"b","network_function":"AMF"},
            "direction":"RAN_TO_CORE",
            "session_identifiers":[],
            "information_elements":[],
            "decoding_status":"DECODED",
            "decoder_name":"d",
            "decoder_version":"1",
            "raw_payload_reference":"sha256:x",
            "packet_references":[{"source_file":"x","packet_number":1,"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}],
            "errors":[],
            "probe_id":"lab-vprobe",
            "probe_type":"vprobe",
            "physical_link":"enp4s0f1np1",
            "timestamp_source":"hw_ptp"
        }"#;
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        let event = parse_event(value).expect("event parses");
        assert_eq!(event.probe_id.as_deref(), Some("lab-vprobe"));
        assert_eq!(event.probe_type.as_deref(), Some("vprobe"));
        assert_eq!(event.physical_link.as_deref(), Some("enp4s0f1np1"));
        assert_eq!(event.timestamp_source.as_deref(), Some("hw_ptp"));
    }

    #[test]
    fn spilling_representatives_match_legacy_across_multiple_runs() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "oiran-spilling-representatives-{}-{nonce}",
            std::process::id()
        ));
        let staging = root.join("staging");
        fs::create_dir_all(&root).unwrap();
        let first = root.join("events-000001.jsonl");
        let second = root.join("events-000002.jsonl");

        let write_event = |writer: &mut BufWriter<fs::File>, index: usize, generation: usize| {
            let packet = generation * 10_000 + index + 1;
            let value = serde_json::json!({
                "event_id": format!("evt-{generation}-{index:05}"),
                "capture_id": "cap-multi-shard",
                "capture_point_id": "N3",
                "timestamp": {"seconds": 1, "nanoseconds": packet, "raw_ticks": packet, "display": "1Z"},
                "interface": "N3",
                "protocol": "GTP-U",
                "message_name": "G-PDU",
                "source_endpoint": {"address": "10.0.0.1", "network_function": "UPF"},
                "destination_endpoint": {"address": "10.0.0.2", "network_function": "gNB"},
                "direction": "CORE_TO_RAN",
                "session_identifiers": [
                    {"name": "teid", "value": format!("0x{index:08x}"), "pseudonymized": false},
                    {"name": "tunnel_endpoint_ip", "value": "10.0.0.2", "pseudonymized": false}
                ],
                "information_elements": [],
                "decoding_status": "DECODED",
                "decoder_name": "test",
                "decoder_version": "1",
                "raw_payload_reference": "sha256:test",
                "packet_references": [{
                    "source_file": "N3.pcapng", "packet_number": packet,
                    "byte_offset": 0, "interface_id": 0,
                    "captured_length": 64, "original_length": 64
                }],
                "errors": []
            });
            serde_json::to_writer(&mut *writer, &value).unwrap();
            writer.write_all(b"\n").unwrap();
        };
        let write_ngap = |writer: &mut BufWriter<fs::File>, packet: usize| {
            let value = serde_json::json!({
                "event_id": format!("evt-ngap-{packet:05}"),
                "capture_id": "cap-ngap-occurrences",
                "capture_point_id": "N2",
                "timestamp": {"seconds": 2, "nanoseconds": packet, "raw_ticks": packet, "display": "2Z"},
                "interface": "N2",
                "protocol": "NGAP",
                "message_name": "UplinkNASTransport",
                "source_endpoint": {"address": "10.0.0.3", "network_function": "gNB"},
                "destination_endpoint": {"address": "10.0.0.4", "network_function": "AMF"},
                "direction": "RAN_TO_CORE",
                "session_identifiers": [
                    {"name": "ran_ue_ngap_id", "value": "77", "pseudonymized": false},
                    {"name": "amf_ue_ngap_id", "value": "88", "pseudonymized": false}
                ],
                "information_elements": [],
                "decoding_status": "DECODED",
                "decoder_name": "test",
                "decoder_version": "1",
                "raw_payload_reference": "sha256:test",
                "packet_references": [{
                    "source_file": "N2.pcapng", "packet_number": packet,
                    "byte_offset": 0, "interface_id": 0,
                    "captured_length": 64, "original_length": 64
                }],
                "errors": []
            });
            serde_json::to_writer(&mut *writer, &value).unwrap();
            writer.write_all(b"\n").unwrap();
        };
        {
            let mut writer = BufWriter::new(fs::File::create(&first).unwrap());
            for index in 0..2_100 {
                write_event(&mut writer, index, 1);
            }
            write_ngap(&mut writer, 30_001);
            write_ngap(&mut writer, 30_002);
            writer.flush().unwrap();
        }
        {
            let mut writer = BufWriter::new(fs::File::create(&second).unwrap());
            for index in (0..2_100).step_by(7) {
                write_event(&mut writer, index, 2);
            }
            write_ngap(&mut writer, 30_003);
            write_ngap(&mut writer, 30_004);
            writer.flush().unwrap();
        }
        let paths = vec![first.clone(), second.clone()];
        let legacy = load_paths_streaming_representatives_with_progress(&paths, |_, _| {})
            .expect("legacy reference");
        let spilled = load_paths_spilling_representatives_with_progress(
            &paths,
            &staging,
            8 * 1024,
            |_, _| {},
        )
        .expect("disk-backed representatives");

        assert_eq!(spilled.events.len(), 2_104, "at least 2,000 representatives");
        assert_eq!(legacy.source_event_count, spilled.source_event_count);
        assert_eq!(
            serde_json::to_value(&legacy.events).unwrap(),
            serde_json::to_value(&spilled.events).unwrap(),
            "ordered representatives must be byte-for-byte equivalent as JSON",
        );
        let replaced = spilled
            .events
            .iter()
            .find(|event| event.first_identifier("teid") == Some("0x00000000"))
            .unwrap();
        assert_eq!(replaced.event_id, "evt-2-00000", "last observation wins");
        assert_eq!(
            spilled
                .events
                .iter()
                .filter(|event| event.protocol == "NGAP")
                .count(),
            4,
            "73713d0 contract: every NGAP occurrence survives compaction",
        );

        fs::remove_file(first).unwrap();
        fs::remove_file(second).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    /// session-engine 0.5.41 (oiran-api 2.59.24) — traces seulement : la
    /// découverte avec `progress` rend EXACTEMENT le résultat d'avant, et
    /// appelle les étapes dans l'ordre ; la fusion des représentants rend
    /// sa taille avant ET après le tri.
    #[test]
    fn discovery_and_representative_progress_change_nothing_but_report_steps_0_5_41() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let staging = std::env::temp_dir().join(format!("oiran-progress-0-5-41-{}", std::process::id()));
        let mut calls = Vec::new();
        let index = load_paths_spilling_representatives_with_progress(&[source], &staging, 4 * 1024, |scanned, retained| {
            calls.push((scanned, retained))
        })
        .expect("representatives");
        let _ = fs::remove_dir_all(&staging);
        let total = index.events.len();
        assert!(total > 0);
        let finals = calls.iter().filter(|(_, retained)| *retained == total).count();
        assert!(finals >= 2, "merged size reported before and after the sort: {calls:?}");
        let mut plain = index.events.clone();
        let mut traced = index.events;
        let expected = serde_json::to_value(discover_sessions(&mut plain)).unwrap();
        let mut steps = Vec::new();
        let actual = serde_json::to_value(discover_sessions_with_progress(&mut traced, &mut |step| {
            steps.push(step.to_owned())
        }))
        .unwrap();
        assert_eq!(actual, expected, "the progress callback changes nothing");
        assert_eq!(serde_json::to_value(&traced).unwrap(), serde_json::to_value(&plain).unwrap());
        assert_eq!(
            steps,
            [
                "sorted",
                "duplicate-observations",
                "deduplicated",
                "ngap-contexts",
                "nas-resolved",
                "event-index",
                "pdu-sessions",
                "pfcp-sessions",
                "gtpu-tunnels",
                "sbi-attached",
                "accounted",
            ]
        );
    }

    // ---- session-engine 0.5.42 (oiran-api 2.59.26, cœur OIRAN-POLARIS #14 7545444679) ----

    fn certified_events_0_5_42() -> Vec<EventRecord> {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        load_path(&source).expect("certified events")
    }

    /// 2.67.62 (cœur OIRAN-POLARIS #14 7680136886) — l'audit mémoire compte les
    /// nœuds réels : comparé aux octets que l'allocateur a réellement donnés,
    /// il en rend au moins 97 % et jamais plus, pour des IE en arbre (events
    /// complets) comme pour des représentants en JSON compact. L'ancien compte
    /// rendait la moitié du tas.
    /// Garde aussi le gain du lot : un représentant compact tient au plus les
    /// deux tiers du tas du même représentant en arbre (mesuré : 0,61).
    #[test]
    fn the_field_audit_counts_the_real_heap_2_67_62() {
        let held = |events: Vec<EventRecord>| {
            let mut events = events;
            events.shrink_to_fit();
            let audit = publication_projection_field_bytes(&events).values().sum::<usize>();
            let before = test_alloc::live();
            drop(events);
            (audit, (before - test_alloc::live()) as usize)
        };
        let check = |name: &str, (audit, real): (usize, usize)| {
            assert!(audit <= real && audit * 100 >= real * 97, "{name}: audit {audit} real {real}");
            real
        };
        check("full events", held(certified_events_0_5_42()));
        // Une provenance SCTP par event, partagée par ses paquets : comptée une
        // fois par allocation.
        let mut with_sctp = certified_events_0_5_42();
        for (index, event) in with_sctp.iter_mut().enumerate() {
            let association: std::sync::Arc<event_schema::SctpAssociationProvenance> = serde_json::from_value(serde_json::json!({
                "association_id": format!("sctp-fixture-{index}"), "association_generation": 1, "verification_tag": 9,
            }))
            .unwrap();
            // Sans les arbres JSON, la provenance pèse plus que la tolérance.
            event.information_elements = Value::Null.into();
            event.source_json = Value::Null.into();
            let packet = event.packet_references[0].clone();
            event.packet_references.push(packet);
            for packet in &mut event.packet_references {
                packet.sctp_association = Some(association.clone());
            }
        }
        check("events with a SCTP provenance", held(with_sctp));

        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let staging = std::env::temp_dir().join(format!("oiran-audit-2-67-62-{}", std::process::id()));
        let load = || load_paths_spilling_representatives_with_progress(&[source.clone()], &staging, 1 << 20, |_, _| {}).unwrap().events;
        let compact = load();
        // Le tampon de lecture est rendu avant la fusion, capacité comprise.
        let held_at_merge = test_alloc::merge_start();
        assert!(held_at_merge > 0 && held_at_merge < 16 * 1024, "{held_at_merge} bytes held when the merge starts");
        assert!(!compact.is_empty() && compact.iter().all(|event| event.information_elements.is_compact()));
        // 2.67.64 — hors SBI, le JSON source d'un représentant n'alloue rien.
        assert!(compact.iter().filter(|event| !protocol_is(event, "SBI-HTTP2")).all(|event| event.source_json.heap_bytes(|_| 1) == 0));
        let trees: Vec<EventRecord> = load()
            .into_iter()
            .map(|mut event| {
                event.information_elements = event.information_elements.value().into_owned().into();
                event
            })
            .collect();
        let _ = fs::remove_dir_all(&staging);
        let compact = check("compact representatives", held(compact));
        let trees = check("the same representatives as trees", held(trees));
        println!("representatives compact={compact} trees={trees}");
        assert!(compact * 3 <= trees * 2, "compact {compact} trees {trees}");
    }

    /// Le tri par permutation d'indices rend EXACTEMENT l'ordre de l'ancien
    /// `sort_by` stable, égalités de clé comprises (doublons de clé portant un
    /// autre `message_name`), quel que soit l'ordre de départ.
    #[test]
    fn deterministic_sort_by_permutation_keeps_the_stable_order_0_5_42() {
        let mut base = certified_events_0_5_42();
        let twins: Vec<EventRecord> = base
            .iter()
            .take(10)
            .map(|event| {
                let mut twin = event.clone();
                twin.message_name = format!("twin-of-{}", event.message_name);
                twin
            })
            .collect();
        base.extend(twins);
        for seed in 0..12u64 {
            let mut shuffled = base.clone();
            let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            for index in (1..shuffled.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                shuffled.swap(index, (state >> 33) as usize % (index + 1));
            }
            let mut expected = shuffled.clone();
            expected.sort_by(|a, b| canonical_sort_key(a).cmp(&canonical_sort_key(b)));
            deterministic_sort(&mut shuffled);
            let order = |events: &[EventRecord]| {
                events.iter().map(|event| (event.event_id.clone(), event.message_name.clone())).collect::<Vec<_>>()
            };
            assert_eq!(order(&shuffled), order(&expected), "seed {seed}");
        }
    }

    /// La passe des représentants avec `slim_above` : au-delà du seuil, les
    /// représentants sont allégés dès leur création (mêmes clés, mêmes events,
    /// même ordre, IE réduits à `id`/`name`/`value`) ; en deçà, la passe rend
    /// exactement la même liste que sans l'option.
    #[test]
    fn the_representative_pass_slims_only_above_the_threshold_0_5_42() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let staging = std::env::temp_dir().join(format!("oiran-slim-above-0-5-42-{}", std::process::id()));
        let pass = |slim_above: Option<usize>| {
            load_paths_spilling_representatives_slim_above(&[source.clone()], &staging, 4 * 1024, slim_above, |_, _| {}).unwrap()
        };
        let plain = pass(None);
        let total = plain.events.len();
        let below = pass(Some(total));
        assert!(!below.slimmed);
        assert_eq!(serde_json::to_value(&below.events).unwrap(), serde_json::to_value(&plain.events).unwrap());
        let above = pass(Some(total - 1));
        assert!(above.slimmed);
        let _ = fs::remove_dir_all(&staging);
        assert_eq!(above.events.len(), total);
        // 2.59.26-r1 : resserrés, ils restent identiques en contenu.
        assert_eq!(serde_json::to_value(&above.events).unwrap(), serde_json::to_value(&plain.events).unwrap());
    }

    fn vm_hwm_0_5_42() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024
    }

    /// Garde M du tri (relecture CLAUDE1 7545620132 §1) : 200 000 events dans
    /// le désordre, triés par `deterministic_sort` dans un PROCESSUS SÉPARÉ ;
    /// l'incrément de `VmHWM` reste sous 32 Mo (clés empruntées, indices,
    /// permutation appliquée en place). Le tri par fusion de `sort_by` y
    /// ajoutait un tampon de n/2 × 688 o ≈ 69 Mo.
    #[test]
    fn deterministic_sort_needs_no_event_buffer_0_5_42() {
        const LIMIT: u64 = 32 * 1024 * 1024;
        if std::env::var_os("OIRAN_SORT_MEMORY_CHILD").is_some() {
            let base = certified_events_0_5_42();
            let mut events = Vec::with_capacity(200_000);
            for index in 0..200_000usize {
                let mut event = base[(index * 7919) % base.len()].clone();
                event.event_id = format!("evt-{index:016x}");
                event.information_elements = Value::Array(Vec::new()).into();
                event.source_json = Value::Null.into();
                events.push(event);
            }
            let before = vm_hwm_0_5_42();
            deterministic_sort(&mut events);
            let after = vm_hwm_0_5_42();
            println!("sort_child events={} vmhwm_increment_bytes={}", events.len(), after - before);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::deterministic_sort_needs_no_event_buffer_0_5_42", "--nocapture", "--test-threads=1"])
            .env("OIRAN_SORT_MEMORY_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout.lines().find(|line| line.contains("sort_child ")).unwrap_or_else(|| panic!("child did not report: {stdout}"));
        println!("{line}");
        let increment: u64 = line.split("vmhwm_increment_bytes=").nth(1).unwrap().trim().parse().unwrap();
        assert!(increment <= LIMIT, "sort peak increment {increment} bytes > 32 MB ({line})");
    }

    #[test]
    fn spilling_representatives_match_legacy_on_certified_fixture() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let staging = std::env::temp_dir().join(format!(
            "oiran-spilling-fixture-{}",
            std::process::id()
        ));
        let paths = vec![source];
        let legacy = load_paths_streaming_representatives_with_progress(&paths, |_, _| {})
            .expect("legacy fixture representatives");
        let spilled = load_paths_spilling_representatives_with_progress(
            &paths,
            &staging,
            4 * 1024,
            |_, _| {},
        )
        .expect("disk-backed fixture representatives");
        assert_eq!(
            serde_json::to_value(&legacy.events).unwrap(),
            serde_json::to_value(&spilled.events).unwrap(),
            "certified fixture representatives differ",
        );

        let mut legacy_events = legacy.events;
        let mut spilled_events = spilled.events;
        let legacy_discovery = discover_sessions(&mut legacy_events);
        let spilled_discovery = discover_sessions(&mut spilled_events);
        assert_eq!(
            serde_json::to_value(legacy_discovery).unwrap(),
            serde_json::to_value(spilled_discovery).unwrap(),
            "certified fixture discovery differs",
        );
    }

    /// 2.59.26-r1 (FAIL CLAUDE1 7545999799) — le resserrement ne change RIEN au
    /// contenu : chaque représentant se sérialise à l'identique, sur le jeu
    /// certifié (5G) ET sur des events LTE (S1AP, GTPv2-C, Diameter, PFCP Sx) et
    /// G-PDU portant des IE à six clés, ceux que recopient les callflows LTE et
    /// runtime des phases 07-08 dans le JSON publié.
    #[test]
    fn slimming_keeps_every_representative_byte_identical_0_5_42() {
        let mut events = certified_events_0_5_42();
        let template = events[0].clone();
        let item = |id: u64, name: &str, value: &str| {
            serde_json::json!({"id": id, "name": name, "length": 8, "value": value,
                "raw_sha256": "4b654e42000000000000000000000000000000000000000000000000000000ff", "status": "DECODED"})
        };
        for (index, (protocol, interface, message)) in [
            ("S1AP", "S1-MME", "InitialContextSetupRequest"),
            ("GTPv2-C", "S11", "Create Session Request"),
            ("Diameter", "S6a", "Update-Location-Request"),
            ("PFCP", "Sxb", "PFCP Session Establishment Request"),
            ("GTP-U", "N3", "G-PDU"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut event = template.clone();
            event.event_id = format!("evt-lte-{index}");
            event.protocol = protocol.into();
            event.interface = interface.into();
            event.message_name = message.into();
            event.information_elements = serde_json::json!([
                item(1, "F-TEID", "teid=0x1,ipv4=192.0.2.1"),
                item(2, "aggregate_packet_count", "7"),
                {"id": 3, "name": "nested", "value": {"inner": [1, 2, 3]}, "length": 3, "status": "DECODED"},
            ]).into();
            events.push(event);
        }
        let mut items = 0;
        for event in &mut events {
            compact_publication_event(event);
            items += event.information_elements.value().as_array().map_or(0, Vec::len);
        }
        let before: Vec<Value> = events.iter().map(|event| serde_json::to_value(event).unwrap()).collect();
        slim_representatives_for_disk_path(&mut events);
        let after: Vec<Value> = events.iter().map(|event| serde_json::to_value(event).unwrap()).collect();
        assert!(items > 0, "items of six keys are kept by the compaction");
        assert_eq!(after, before, "the slimmed representatives must serialise exactly as before");
    }
}

#[cfg(test)]
mod in_packet_order_tests {
    use super::*;

    /// Event stocké complet (forme des fixtures de ce module), dans le
    /// paquet `packet` du fichier `/ring/n2/n2_00001.pcapng`.
    fn stored(id: &str, parent: Option<&str>, packet: u64, stable_event_key: &str) -> Value {
        let mut value = serde_json::json!({
            "event_id": id,
            "capture_id": "sha256:test",
            "capture_point_id": "N2",
            "timestamp": {"seconds": 1, "nanoseconds": packet, "raw_ticks": packet, "display": "1Z"},
            "interface": "N2",
            "protocol": if parent.is_some() { "NAS-5GMM" } else { "NGAP" },
            "message_name": id,
            "source_endpoint": {"address": "a", "network_function": "gNB"},
            "destination_endpoint": {"address": "b", "network_function": "AMF"},
            "direction": "RAN_TO_CORE",
            "session_identifiers": [],
            "information_elements": [],
            "decoding_status": "DECODED",
            "decoder_name": "test",
            "decoder_version": "1",
            "raw_payload_reference": "sha256:test",
            "packet_references": [{
                "source_file": "/ring/n2/n2_00001.pcapng",
                "packet_number": packet,
                "byte_offset": 0,
                "interface_id": 0,
                "captured_length": 1,
                "original_length": 1
            }],
            "errors": []
        });
        let object = value.as_object_mut().unwrap();
        if let Some(parent) = parent {
            object.insert("parent_event_id".into(), Value::String(parent.into()));
        }
        if !stable_event_key.is_empty() {
            object.insert("stable_event_key".into(), Value::String(stable_event_key.into()));
        }
        value
    }

    fn load(values: &[Value]) -> Vec<EventRecord> {
        let jsonl = values.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
        load_jsonl(std::io::Cursor::new(jsonl.into_bytes())).unwrap()
    }

    /// 0.5.27 (POLARIS 2.21.133) — dans un même paquet, l'ordre canonique
    /// met le parent avant son enfant même quand l'`event_id` de l'enfant
    /// est le plus petit, puis l'ordinal d'émission, puis l'`event_id`.
    /// D'un paquet à l'autre, rien ne change.
    #[test]
    fn canonical_order_puts_the_parent_first_within_a_packet_2_21_133() {
        let mut events = load(&[
            stored("evt-0001", Some("evt-ffff"), 7, "n2_00001.pcapng|0|7|0|NAS-5GMM|1"),
            stored("evt-ffff", None, 7, "n2_00001.pcapng|0|7|0|NGAP|0"),
            stored("evt-9999", None, 6, "n2_00001.pcapng|0|6|0|NGAP|0"),
        ]);
        deterministic_sort(&mut events);
        let ids: Vec<&str> = events.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(ids, vec!["evt-9999", "evt-ffff", "evt-0001"]);
        // Frères sans parenté : l'ordinal d'émission avant l'`event_id`.
        let mut siblings = load(&[
            stored("evt-aaaa", None, 8, "n2_00001.pcapng|0|8|0|NGAP|1"),
            stored("evt-zzzz", None, 8, "n2_00001.pcapng|0|8|0|NGAP|0"),
        ]);
        deterministic_sort(&mut siblings);
        assert_eq!(siblings[0].event_id, "evt-zzzz");
        assert_eq!(emission_ordinal(""), u32::MAX);
        assert_eq!(emission_ordinal("f|0|8|0|NGAP|12"), 12);
        assert_eq!(emission_ordinal("f|0|8|0|NGAP|x"), u32::MAX);
    }

    /// 0.5.27 — un fichier stocké sans clé, enfant avant parent : la clé
    /// dérivée à la lecture numérote le parent 0 et l'enfant 1, comme le
    /// décodeur. Avant : l'enfant prenait 0.
    #[test]
    fn read_time_key_numbers_the_parent_first_2_21_133() {
        let events = load(&[
            stored("evt-0001", Some("evt-ffff"), 7, ""),
            stored("evt-ffff", None, 7, ""),
        ]);
        let key = |id: &str| events.iter().find(|e| e.event_id == id).unwrap().stable_event_key.clone();
        assert_eq!(key("evt-ffff"), "n2_00001.pcapng|0|7|0|NGAP|0");
        assert_eq!(key("evt-0001"), "n2_00001.pcapng|0|7|0|NAS-5GMM|1");
        assert_eq!(events[0].event_id, "evt-ffff", "parent d'abord dans l'ordre canonique");
    }
    /// 2.21.148 / session-engine 0.5.28 — la liste des représentants ne
    /// dépend pas du découpage en passages : avec un plafond mémoire
    /// minuscule (un passage tous les quelques events) ou énorme (un seul
    /// passage), elle est identique event par event.
    #[test]
    fn representatives_do_not_depend_on_the_run_memory_cap_2_21_148() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        // Le même jeu trois fois : des clés qui reviennent d'un passage à l'autre.
        let paths = vec![source.clone(), source.clone(), source];
        let staging = std::env::temp_dir().join(format!("oiran-representatives-cap-{}", std::process::id()));
        let run = |cap: usize| {
            let index = load_paths_spilling_representatives_with_progress(&paths, &staging, cap, |_, _| {})
                .expect("représentants");
            (
                index.source_event_count,
                index
                    .events
                    .iter()
                    .map(|event| serde_json::to_string(event).unwrap())
                    .collect::<Vec<_>>(),
            )
        };
        let (count, single_run) = run(usize::MAX / 4);
        assert_eq!(count, 192, "trois lectures des 64 events du jeu");
        assert!(!single_run.is_empty());
        for cap in [1usize, 4 * 1024, 64 * 1024] {
            let (_, many_runs) = run(cap);
            assert_eq!(many_runs, single_run, "plafond {cap} : liste identique, event par event");
        }
    }
    /// 2.21.151 (relectures ANR1 #10 7086356084 et 7087035661) — le
    /// plafond des passages borne la mémoire RÉELLEMENT retenue. La mesure
    /// vient d'un allocateur qui compte les octets demandés et encore
    /// vivants sur le fil : elle ne doit rien au compteur de production.
    ///
    /// Trois formes d'events, chacune contre une version passée :
    /// * `petits_puis_gros` — petits aux positions que 2.21.148 mesurait
    ///   (une sur seize), gros ailleurs : 2.21.148 dépassait sans borne ;
    /// * `json_court_arbre_lourd` — beaucoup de petits objets JSON : peu
    ///   d'octets sérialisés, beaucoup en mémoire. 2.21.150 comptait la
    ///   longueur sérialisée et dépassait de plusieurs fois le plafond ;
    /// * `jeu_certifie` — les events réels du dépôt.
    #[test]
    fn the_run_memory_cap_bounds_the_bytes_really_allocated_2_21_151() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let source: Vec<Value> = std::fs::read_to_string(&fixture)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        let template = source.iter().find(|event| event["protocol"] == "NGAP").expect("un event NGAP").clone();
        // Un IE que la compaction garde : son nom porte « teid ».
        let padding = |name: String, value: String| {
            let mut item = template["information_elements"][0].clone();
            item["name"] = Value::from(name);
            item["value"] = Value::from(value);
            item
        };
        let shaped = |index: usize, items: Vec<Value>| {
            let mut event = template.clone();
            event["event_id"] = Value::from(format!("evt-cap-{index:05}"));
            event["packet_references"][0]["packet_number"] = Value::from(index as u64 + 1);
            event["information_elements"].as_array_mut().unwrap().extend(items);
            event
        };
        let small_then_big: Vec<Value> = (0..640usize)
            .map(|index| {
                let items = if index % 16 == 0 { Vec::new() } else { vec![padding("teid_padding".into(), "x".repeat(8 * 1024))] };
                shaped(index, items)
            })
            .collect();
        let short_json_heavy_tree: Vec<Value> = (0..640usize)
            .map(|index| shaped(index, (0..48).map(|item| padding(format!("teid{item}"), "1".into())).collect()))
            .collect();
        let certified: Vec<Value> = (0..40usize)
            .flat_map(|round| {
                source.iter().enumerate().map(move |(index, event)| {
                    let mut event = event.clone();
                    event["event_id"] = Value::from(format!("evt-{round:02}-{index:03}"));
                    event["packet_references"][0]["packet_number"] = Value::from((round * 1000 + index) as u64 + 1);
                    event
                })
            })
            .collect();
        const CAP: usize = 512 * 1024;
        // Hors enregistrements : tampon de lecture (8 Kio), ligne en cours,
        // chemins des passages. Borne : plafond + un enregistrement + cela.
        const SLACK: usize = 64 * 1024;
        let directory = std::env::temp_dir().join(format!("oiran-run-cap-real-{}", std::process::id()));
        let mut violations = Vec::new();
        for (shape, events) in [
            ("petits_puis_gros", small_then_big),
            ("json_court_arbre_lourd", short_json_heavy_tree),
            ("jeu_certifie", certified),
        ] {
            let stage = directory.join(shape);
            std::fs::create_dir_all(&stage).unwrap();
            let path = stage.join("events.jsonl");
            let mut lines = String::new();
            for event in &events {
                lines.push_str(&serde_json::to_string(event).unwrap());
                lines.push('\n');
            }
            std::fs::write(&path, &lines).unwrap();
            let serialized = lines.len();
            drop(lines);
            test_alloc::reset_max_run_buffer();
            let index = load_paths_spilling_representatives_with_progress(&[path], &stage.join("staging"), CAP, |_, _| {})
                .unwrap();
            let held = test_alloc::max_run_buffer();
            assert_eq!(index.source_event_count, events.len(), "{shape}");
            let largest = index
                .events
                .iter()
                .map(|event| {
                    retained_heap_bytes(&SpilledRepresentative { key: String::new(), ordinal: 0, event: event.clone() })
                })
                .max()
                .unwrap();
            let bound = CAP + largest + SLACK;
            if held > bound {
                violations.push(format!(
                    "{shape} : {held} octets réellement alloués > borne {bound} (plafond {CAP} + un enregistrement {largest} + {SLACK})"
                ));
            }
            // Le test est significatif : le jeu dépasse le plafond, donc
            // des passages ont été écrits, et le plafond a été approché.
            assert!(serialized > 2 * CAP, "{shape} : jeu trop petit ({serialized})");
            assert!(held >= CAP / 4, "{shape} : le tampon s'est rempli ({held})");
            println!("RUN_CAP {shape} plafond={CAP} alloues_max={held} borne={bound} plus_gros={largest} json={serialized}");
        }
        let _ = std::fs::remove_dir_all(&directory);
        assert!(violations.is_empty(), "{}", violations.join(" ; "));
    }
}

#[cfg(test)]
mod subscriber_alias_pair_tests_0_5_34 {
    use super::*;

    const A: &str = "psn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "psn-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const M: &str = "psn-cccccccccccccccccccccccccccccccc";

    fn ie(id: u64, token: &str) -> Value {
        serde_json::json!({"id": id, "name": "identity_pseudonym", "value": format!("subscriber_pseudonym={token}")})
    }

    /// 2.21.156 — seule la paire AVP 1 + AVP 701 d'un même message
    /// Diameter est une preuve ; deux AVP 1 différentes, un autre protocole
    /// ou d'autres identifiants d'IE ne le sont pas.
    #[test]
    fn only_user_name_with_msisdn_in_one_diameter_message_is_an_alias_pair_2_21_156() {
        let pair = diameter_subscriber_alias_pair("DIAMETER", &serde_json::json!([ie(1, A), ie(701, M)]));
        assert_eq!(pair, Some((A.to_owned(), M.to_owned())));
        assert_eq!(diameter_subscriber_alias_pair("Diameter", &serde_json::json!([ie(701, M), ie(1, A)])), pair);
        assert_eq!(diameter_subscriber_alias_pair("DIAMETER", &serde_json::json!([ie(1, A), ie(1, B)])), None);
        assert_eq!(diameter_subscriber_alias_pair("DIAMETER", &serde_json::json!([ie(1, A), ie(1, B), ie(701, M)])), None);
        assert_eq!(diameter_subscriber_alias_pair("NGAP", &serde_json::json!([ie(1, A), ie(701, M)])), None);
        assert_eq!(diameter_subscriber_alias_pair("DIAMETER", &serde_json::json!([ie(26, A), ie(701, M)])), None);
        assert_eq!(diameter_subscriber_alias_pair("DIAMETER", &serde_json::json!([ie(1, A)])), None);
        let mut out = BTreeSet::new();
        let mut event: EventRecord = serde_json::from_value(serde_json::json!({
            "event_id": "evt-1", "parent_event_id": null, "capture_id": "sha256:x", "capture_point_id": "",
            "timestamp": "", "timestamp_ns": 0, "raw_ticks": 0, "interface": "S6a", "protocol": "DIAMETER",
            "message_name": "Update-Location Answer", "source_address": "", "destination_address": "",
            "source_participant": "", "destination_participant": "", "direction": "", "identifiers": [],
            "information_elements": [ie(1, A), ie(701, M)], "decoding_status": "", "decoder_name": "",
            "decoder_version": "", "raw_payload_reference": "", "packet_references": [], "errors": [],
            "source_json": null
        })).unwrap();
        collect_subscriber_alias_pairs(&event, &mut out);
        event.protocol = "SIP".into();
        collect_subscriber_alias_pairs(&event, &mut out);
        assert_eq!(out.len(), 1);
    }
}
