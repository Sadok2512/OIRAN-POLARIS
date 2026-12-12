//! X1 (chantier X, ordre #10 7316872544 §3) — agrégation des flux GTP-U
//! (N3, S1-U, S5-U) par `(message_type, teid, direction)`, sortie de
//! `lib.rs` telle quelle pour être réutilisée hors de la boucle d'import
//! (voie en ligne, lots X3 à X5). Aucun changement de comportement : les
//! événements agrégés, leurs `event_id`, compteurs, `qfi` et références sont
//! ceux de la publication continue.

use std::collections::BTreeMap;

use event_schema::{
    DecodeStatus, EvidenceReference, EvidenceState, InformationElement, NamedValue, NormalizedEvent,
};

use crate::segment::AGGREGATE_EVENT_DECODER_VERSION;

/// Nombre maximal de flux agrégés tenus en mémoire par un agrégateur.
pub const MAX_N3_FLOW_AGGREGATES: usize = 4096;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct N3FlowKey {
    message_type: u32,
    teid: String,
    direction: String,
}

#[derive(Clone, Debug)]
struct N3FlowAggregate {
    event: NormalizedEvent,
    packet_count: u64,
    wire_bytes: u64,
    first_seen_ns: i128,
    last_seen_ns: i128,
    last_packet: Option<event_schema::PacketReference>,
    qfi: Option<u8>,
    duplex_consistent: bool,
}

/// Agrégateur de flux GTP-U : un événement par `(message_type, teid,
/// direction)`, avec ses compteurs, rendu par `finish`.
#[derive(Default)]
pub struct N3FlowAggregator {
    flows: BTreeMap<N3FlowKey, N3FlowAggregate>,
}

impl N3FlowAggregator {
    /// Ajoute un événement GTP-U décodé à son flux. Refuse au-delà de
    /// `MAX_N3_FLOW_AGGREGATES` flux (`N3_FLOW_AGGREGATE_CARDINALITY_LIMIT`).
    pub fn observe(&mut self, mut event: NormalizedEvent) -> Result<(), String> {
        let identifier = |name: &str| {
            event
                .session_identifiers
                .iter()
                .find(|item| item.name == name)
                .map(|item| item.value.clone())
                .unwrap_or_default()
        };
        let qfi = event
            .information_elements
            .iter()
            .find(|item| item.name == "PDU Session Container")
            .and_then(|item| item.value.as_deref())
            .and_then(parse_qfi);
        let teid = identifier("teid");
        let duplex_consistent = event.interface == "N3" && !identifier("ue_ip").is_empty();
        let mut direction = event.direction.as_str().to_string();
        if direction == "UNKNOWN" {
            let known = self
                .flows
                .iter()
                .filter(|(key, _)| key.message_type == event.message_type && key.teid == teid)
                .filter(|(key, _)| key.direction != "UNKNOWN")
                .map(|(_, flow)| flow.event.direction.clone())
                .collect::<Vec<_>>();
            if let [resolved] = known.as_slice() {
                event.direction = resolved.clone();
                direction = resolved.as_str().to_string();
                set_tunnel_direction(&mut event, resolved.as_str());
            }
        }
        let key = N3FlowKey {
            message_type: event.message_type,
            teid,
            direction,
        };
        let packet_count = event.packet_references.len() as u64;
        let wire_bytes = event
            .packet_references
            .iter()
            .map(|packet| u64::from(packet.original_length))
            .sum::<u64>();
        let timestamp_ns = event.timestamp.unix_nanoseconds().unwrap_or_default();
        let last_packet = event.packet_references.last().cloned();
        let mut incoming = N3FlowAggregate {
            event,
            packet_count,
            wire_bytes,
            first_seen_ns: timestamp_ns,
            last_seen_ns: timestamp_ns,
            last_packet,
            qfi,
            duplex_consistent,
        };
        if key.direction != "UNKNOWN" {
            let unknown_key = N3FlowKey {
                message_type: key.message_type,
                teid: key.teid.clone(),
                direction: "UNKNOWN".into(),
            };
            if let Some(mut unknown) = self.flows.remove(&unknown_key) {
                unknown.event.direction = incoming.event.direction.clone();
                set_tunnel_direction(&mut unknown.event, &key.direction);
                merge_gtpu_aggregate(&mut incoming, unknown);
            }
        }
        if let Some(flow) = self.flows.get_mut(&key) {
            merge_gtpu_aggregate(flow, incoming);
            return Ok(());
        }
        if self.flows.len() >= MAX_N3_FLOW_AGGREGATES {
            return Err("N3_FLOW_AGGREGATE_CARDINALITY_LIMIT".to_string());
        }
        self.flows.insert(
            key,
            incoming,
        );
        Ok(())
    }

    /// X1b (chantier X) — ajoute un paquet classé à son flux sans construire
    /// son événement. `false` : rien n'est fait, l'appelant doit décoder le
    /// paquet et appeler `observe`. Absorbé seulement si le flux est déjà
    /// ouvert dans la même capture, sans jumeau de direction inconnue, par un
    /// paquet antérieur : l'effet est alors celui de `merge_gtpu_aggregate`.
    /// Les messages que l'appelant n'a jamais passés à `observe` (échos) n'ont
    /// pas de flux : ils ne sont jamais absorbés.
    pub fn observe_classified(&mut self, packet: &oiran_decode::ClassifiedGtpu) -> bool {
        let class = &packet.class;
        let mut key = N3FlowKey {
            message_type: u32::from(class.message_type),
            teid: format!("0x{:08x}", class.teid),
            direction: "UNKNOWN".into(),
        };
        if class.direction.as_str() == "UNKNOWN" || self.flows.contains_key(&key) {
            return false;
        }
        key.direction = class.direction.as_str().into();
        let Some(flow) = self.flows.get_mut(&key) else {
            return false;
        };
        let Some(first) = flow.event.packet_references.first() else {
            return false;
        };
        let reference = &packet.packet;
        if first.source_file != reference.source_file
            || first.source_sha256 != reference.source_sha256
            || first.packet_number >= reference.packet_number
        {
            return false;
        }
        let ue_ip = flow
            .event
            .session_identifiers
            .iter()
            .find(|identifier| identifier.name == "ue_ip")
            .map(|identifier| identifier.value.as_str());
        flow.duplex_consistent = flow.duplex_consistent
            && flow.event.interface == "N3"
            && class.ue_ip.as_deref().is_some_and(|ue| !ue.is_empty())
            && flow.event.source_endpoint.address == packet.source_address
            && flow.event.destination_endpoint.address == packet.destination_address
            && ue_ip == class.ue_ip.as_deref();
        let timestamp_ns = packet.timestamp.unix_nanoseconds().unwrap_or_default();
        flow.packet_count = flow.packet_count.saturating_add(1);
        flow.wire_bytes = flow
            .wire_bytes
            .saturating_add(u64::from(reference.original_length));
        flow.first_seen_ns = flow.first_seen_ns.min(timestamp_ns);
        flow.last_seen_ns = flow.last_seen_ns.max(timestamp_ns);
        if Some(reference.packet_number) > flow.last_packet.as_ref().map(|last| last.packet_number)
        {
            flow.last_packet = Some(reference.clone());
        }
        if flow.qfi.is_none() {
            flow.qfi = class.qfi;
        }
        true
    }

    /// Nombre de flux en cours.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Aucun flux en cours.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Un événement par flux, avec ses compteurs et son identifiant
    /// déterministe.
    pub fn finish(self) -> Vec<NormalizedEvent> {
        self.flows
            .into_values()
            .map(|mut flow| {
                let first_packet = flow.event.packet_references.first().cloned();
                flow.event.packet_references.clear();
                if let Some(packet) = first_packet {
                    flow.event.packet_references.push(packet);
                }
                if let Some(packet) = flow.last_packet {
                    if flow
                        .event
                        .packet_references
                        .last()
                        .map(|first| first.packet_number != packet.packet_number)
                        .unwrap_or(true)
                    {
                        flow.event.packet_references.push(packet);
                    }
                }
                flow.event
                    .session_identifiers
                    .retain(|item| item.name != "sequence_number");
                if let Some(qfi) = flow.qfi {
                    flow.event.session_identifiers.push(NamedValue {
                        name: "qfi".into(),
                        value: qfi.to_string(),
                        pseudonymized: false,
                    });
                }
                for (name, value) in [
                    ("aggregate_packet_count", flow.packet_count.to_string()),
                    ("aggregate_wire_bytes", flow.wire_bytes.to_string()),
                    ("aggregate_first_seen_ns", flow.first_seen_ns.to_string()),
                    ("aggregate_last_seen_ns", flow.last_seen_ns.to_string()),
                ] {
                    flow.event.information_elements.push(InformationElement {
                        id: None,
                        name: name.into(),
                        length: 0,
                        value: Some(value),
                        raw_sha256: None,
                        status: DecodeStatus::Decoded,
                    });
                }
                if flow.duplex_consistent {
                    flow.event.information_elements.push(InformationElement {
                        id: None,
                        name: "aggregate_duplex_consistent".into(),
                        length: 0,
                        value: Some("true".into()),
                        raw_sha256: None,
                        status: DecodeStatus::Decoded,
                    });
                }
                let first_packet = flow
                    .event
                    .packet_references
                    .first()
                    .map(|packet| packet.packet_number)
                    .unwrap_or_default();
                let last_packet = flow
                    .event
                    .packet_references
                    .last()
                    .map(|packet| packet.packet_number)
                    .unwrap_or(first_packet);
                let teid = flow
                    .event
                    .session_identifiers
                    .iter()
                    .find(|item| item.name == "teid")
                    .map(|item| item.value.as_str())
                    .unwrap_or("unknown");
                flow.event.raw_payload_reference = format!(
                    "n3-flow-aggregate:{}:{}:{}-{}",
                    flow.event.capture_id, teid, first_packet, last_packet
                );
                flow.event.evidence_references = flow
                    .event
                    .packet_references
                    .iter()
                    .map(|packet| EvidenceReference {
                        state: EvidenceState::Exact,
                        kind: "packet-provenance".into(),
                        reference: format!(
                            "{}#packet-{}",
                            packet.source_file, packet.packet_number
                        ),
                    })
                    .collect();
                flow.event.decoder_name = "live-probe-n3-flow-aggregator".into();
                flow.event.decoder_version = AGGREGATE_EVENT_DECODER_VERSION.into();
                flow.event.assign_deterministic_id();
                flow.event
            })
            .collect()
    }
}

fn set_tunnel_direction(event: &mut NormalizedEvent, direction: &str) {
    if let Some(identifier) = event
        .session_identifiers
        .iter_mut()
        .find(|identifier| identifier.name == "tunnel_direction")
    {
        identifier.value = direction.into();
    }
}

fn merge_gtpu_aggregate(target: &mut N3FlowAggregate, source: N3FlowAggregate) {
    fn ue_ip(event: &NormalizedEvent) -> Option<&str> {
        event.session_identifiers.iter().find(|identifier| identifier.name == "ue_ip")
            .map(|identifier| identifier.value.as_str())
    }
    target.duplex_consistent = target.duplex_consistent
        && source.duplex_consistent
        && target.event.source_endpoint.address == source.event.source_endpoint.address
        && target.event.destination_endpoint.address == source.event.destination_endpoint.address
        && ue_ip(&target.event) == ue_ip(&source.event);
    target.packet_count = target.packet_count.saturating_add(source.packet_count);
    target.wire_bytes = target.wire_bytes.saturating_add(source.wire_bytes);
    target.first_seen_ns = target.first_seen_ns.min(source.first_seen_ns);
    target.last_seen_ns = target.last_seen_ns.max(source.last_seen_ns);
    if source
        .last_packet
        .as_ref()
        .map(|packet| packet.packet_number)
        > target
            .last_packet
            .as_ref()
            .map(|packet| packet.packet_number)
    {
        target.last_packet = source.last_packet.clone();
    }
    if gtpu_aggregate_order_key(&source.event) < gtpu_aggregate_order_key(&target.event) {
        target.event = source.event;
    }
    if target.qfi.is_none() {
        target.qfi = source.qfi;
    }
}

fn gtpu_aggregate_order_key(event: &NormalizedEvent) -> (String, u64, String) {
    (
        event.capture_id.clone(),
        event
            .packet_references
            .first()
            .map(|packet| packet.packet_number)
            .unwrap_or_default(),
        event.event_id.clone(),
    )
}

fn parse_qfi(value: &str) -> Option<u8> {
    value
        .split(',')
        .find_map(|part| part.strip_prefix("qfi="))
        .and_then(|value| value.parse().ok())
}
