//! 0.4.4 (Analyzer 2.67.67a, cœur OIRAN-POLARIS #16 7756631733) — agrégation
//! des battements NRF `UpdateNFInstance` (Nnrf_NFManagement, PATCH
//! `…/nf-instances/{nfInstanceId}`), comme `PFCP Heartbeat (aggregated)` et
//! `Device-Watchdog (aggregated)` : 345 318 des 348 210 events non rattachés
//! du jeu principal du lab (7755896245).
//!
//! * **Fenêtre :** le segment décodé (un fichier), comme les keepalives.
//! * **NF :** (interface, adresse émettrice, adresse réceptrice, URI de la
//!   requête, qui porte le `nfInstanceId`).
//! * **Rien n'est perdu :** une suite de PATCH CONSÉCUTIFS de la même NF au
//!   contenu identique (corps de la requête par son SHA-256, que decoder-sbi
//!   porte dans `raw_payload_reference` ; statut HTTP, IE, identifiants, état
//!   de décodage : tout sauf l'ID de flux HTTP/2, les ports et l'horodatage)
//!   forme un représentant `UpdateNFInstance (aggregated)` : toutes les IE de
//!   la suite, plus `aggregate_message_count` (nombre de battements bruts),
//!   premier et dernier paquet. Un PATCH dont le contenu change (statut,
//!   charge, services) ouvre une nouvelle suite : il n'est jamais fusionné
//!   avec ceux d'avant. Une suite d'un seul PATCH sort telle quelle.
//! * Un PATCH partiel ou en erreur de décodage n'est jamais agrégé.
//! * Au-delà de `MAX_NRF_HEARTBEAT_RUNS` NF ouvertes dans un segment, les
//!   suivants sortent tels quels (jamais d'erreur, jamais de perte).
//! * 0.5.1 (Analyzer 2.67.69, 2.67.68 point NRF, cœur #16 7822781963) — un
//!   `UpdateNFInstance` qui sort simple porte sa raison en IE
//!   `aggregation_skipped_reason` : `CHANGED_FROM_PREVIOUS` (son contenu
//!   diffère du PATCH précédent de la NF : PATCH modifié), `CHANGED_BEFORE_NEXT`
//!   (premier de la NF dans le segment, le suivant diffère),
//!   `ONLY_ONE_IN_SEGMENT`, `NOT_AGGREGATABLE` (partiel ou en erreur),
//!   `NF_RUN_CEILING`.

use std::collections::HashMap;
use std::fmt::Write as _;

use event_schema::{
    DecodeStatus, EvidenceReference, EvidenceState, InformationElement, NormalizedEvent, Protocol,
};

/// Nom décodé d'un battement NRF (decoder-sbi, PATCH sur `nf-instances/{id}`).
pub const NRF_HEARTBEAT_OPERATION: &str = "UpdateNFInstance";
/// Nom du représentant d'une suite.
pub const NRF_HEARTBEAT_AGGREGATED: &str = "UpdateNFInstance (aggregated)";
/// NF suivies à la fois dans un segment.
pub const MAX_NRF_HEARTBEAT_RUNS: usize = 4096;

const STREAM_ID_IE: &str = "HTTP/2 stream ID";
const REQUEST_URI_IE: &str = "Request URI (sanitized)";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct NfKey {
    interface: String,
    source: String,
    destination: String,
    uri: String,
}

struct Run {
    /// 0.5.1 — ouverte par un PATCH dont le contenu diffère du précédent.
    after_change: bool,
    content: String,
    first: NormalizedEvent,
    count: u64,
    last_packet: Option<event_schema::PacketReference>,
    last_event_id: String,
}

#[derive(Default)]
pub struct NrfHeartbeatAggregator {
    runs: HashMap<NfKey, Run>,
    /// Ordre d'ouverture des NF : `finish` rend les suites dans cet ordre.
    order: Vec<NfKey>,
}

fn aggregatable(event: &NormalizedEvent) -> bool {
    event.protocol == Protocol::SbiHttp2
        && event.message_name == NRF_HEARTBEAT_OPERATION
        && event.decoding_status == DecodeStatus::Decoded
        && event.errors.is_empty()
}

/// Contenu comparé d'un battement : tout ce que l'event dit, sauf ce qui
/// change d'un battement à l'autre sans rien dire de la NF (ID de flux
/// HTTP/2, ports, horodatage, provenance, ID d'event).
fn content(event: &NormalizedEvent) -> String {
    let mut text = format!(
        "{}|{}|{}|{:?}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}",
        event.raw_payload_reference,
        event.message_name,
        event.message_type,
        event.procedure,
        event.capture_point_id,
        event.direction,
        event.security_state,
        event.decoding_status,
        event.errors,
        event.source_endpoint.network_function,
        event.destination_endpoint.network_function,
        event.procedure_code,
        event.decoder_name,
        event.decoder_version,
    );
    for identifier in &event.session_identifiers {
        let _ = write!(text, "|id:{}={}:{}", identifier.name, identifier.value, identifier.pseudonymized);
    }
    for element in event.information_elements.iter().filter(|element| element.name != STREAM_ID_IE) {
        let _ = write!(text, "|ie:{:?}", element);
    }
    text
}

fn ie(name: &str, value: String) -> InformationElement {
    InformationElement {
        id: None,
        name: name.into(),
        length: value.len() as u32,
        value: Some(value),
        raw_sha256: None,
        status: DecodeStatus::Decoded,
    }
}

/// 0.5.1 — un battement qui sort simple, avec sa raison.
fn skipped(mut event: NormalizedEvent, reason: &str) -> NormalizedEvent {
    event.information_elements.push(ie("aggregation_skipped_reason", reason.into()));
    event
}

impl Run {
    fn open(event: NormalizedEvent, content: String, after_change: bool) -> Self {
        Self {
            after_change,
            content,
            last_packet: event.packet_references.last().cloned(),
            last_event_id: event.event_id.clone(),
            count: 1,
            first: event,
        }
    }

    /// Une suite d'un seul battement sort telle quelle ; sinon son
    /// représentant.
    fn close(self, closed_by_change: bool) -> NormalizedEvent {
        if self.count == 1 {
            let reason = match (self.after_change, closed_by_change) {
                (true, _) => "CHANGED_FROM_PREVIOUS",
                (false, true) => "CHANGED_BEFORE_NEXT",
                (false, false) => "ONLY_ONE_IN_SEGMENT",
            };
            return skipped(self.first, reason);
        }
        let mut event = self.first;
        let first_event_id = event.event_id.clone();
        let first_packet = event.packet_references.first().cloned();
        let first_number = first_packet.as_ref().map_or(0, |packet| packet.packet_number);
        let last_number = self.last_packet.as_ref().map_or(first_number, |packet| packet.packet_number);
        event.packet_references.clear();
        event.packet_references.extend(first_packet);
        if let Some(packet) = self.last_packet {
            if event.packet_references.last().map_or(true, |first| first.packet_number != packet.packet_number) {
                event.packet_references.push(packet);
            }
        }
        event.message_name = NRF_HEARTBEAT_AGGREGATED.into();
        event.information_elements.retain(|element| element.name != STREAM_ID_IE);
        for (name, value) in [
            ("aggregate_kind", "NRF_UPDATE_NF_INSTANCE".to_string()),
            ("aggregate_message_count", self.count.to_string()),
            ("aggregate_first_packet_number", first_number.to_string()),
            ("aggregate_first_event_id", first_event_id),
            ("aggregate_last_packet_number", last_number.to_string()),
            ("aggregate_last_event_id", self.last_event_id),
        ] {
            event.information_elements.push(ie(name, value));
        }
        // Le corps (son SHA-256, `sha256:…` de decoder-sbi) reste lisible.
        event.raw_payload_reference = format!(
            "nrf-heartbeat-aggregate:{}:{}-{}:{}",
            event.raw_payload_reference, first_number, last_number, self.count
        );
        event.evidence_references = event
            .packet_references
            .iter()
            .map(|packet| EvidenceReference {
                state: EvidenceState::Exact,
                kind: "packet-provenance".into(),
                reference: format!("{}#packet-{}", packet.source_file, packet.packet_number),
            })
            .collect();
        event.assign_deterministic_id();
        event
    }
}

impl NrfHeartbeatAggregator {
    /// Rend les events à écrire maintenant, dans l'ordre : la suite fermée
    /// par ce battement (contenu changé), ou l'event lui-même s'il n'est pas
    /// agrégeable.
    pub fn observe(&mut self, event: NormalizedEvent) -> Vec<NormalizedEvent> {
        if !aggregatable(&event) {
            if event.protocol == Protocol::SbiHttp2 && event.message_name == NRF_HEARTBEAT_OPERATION {
                return vec![skipped(event, "NOT_AGGREGATABLE")];
            }
            return vec![event];
        }
        let key = NfKey {
            interface: event.interface.clone(),
            source: event.source_endpoint.address.clone(),
            destination: event.destination_endpoint.address.clone(),
            uri: event
                .information_elements
                .iter()
                .find(|element| element.name == REQUEST_URI_IE)
                .and_then(|element| element.value.clone())
                .unwrap_or_default(),
        };
        let content = content(&event);
        let open = self.runs.len();
        match self.runs.get_mut(&key) {
            Some(run) if run.content == content => {
                run.count += 1;
                run.last_packet = event.packet_references.last().cloned();
                run.last_event_id = event.event_id;
                Vec::new()
            }
            Some(run) => {
                let closed = std::mem::replace(run, Run::open(event, content, true));
                vec![closed.close(true)]
            }
            None if open >= MAX_NRF_HEARTBEAT_RUNS => vec![skipped(event, "NF_RUN_CEILING")],
            None => {
                self.order.push(key.clone());
                self.runs.insert(key, Run::open(event, content, false));
                Vec::new()
            }
        }
    }

    /// Suites encore ouvertes, dans l'ordre d'ouverture de leur NF.
    pub fn finish(mut self) -> Vec<NormalizedEvent> {
        self.order
            .iter()
            .filter_map(|key| self.runs.remove(key))
            .map(|run| run.close(false))
            .collect()
    }
}

/// Nombre de battements bruts que porte `event` : `aggregate_message_count`
/// d'un représentant, 1 pour un battement non agrégé, 0 sinon.
pub fn nrf_heartbeat_occurrences(event: &NormalizedEvent) -> u64 {
    match event.message_name.as_str() {
        NRF_HEARTBEAT_OPERATION => 1,
        NRF_HEARTBEAT_AGGREGATED => event
            .information_elements
            .iter()
            .find(|element| element.name == "aggregate_message_count")
            .and_then(|element| element.value.as_deref()?.parse().ok())
            .unwrap_or(0),
        _ => 0,
    }
}
