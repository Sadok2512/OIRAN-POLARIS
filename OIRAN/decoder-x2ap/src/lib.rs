//! 0.1.0 (Analyzer 2.67.12, lot X2-1, cœur OIRAN-POLARIS #14 7626289512) —
//! X2AP (TS 36.423 V17.4.0, référence `36423-h40.txt` de pycrate 0.7.8) :
//! enveloppe APER `X2AP-PDU` et conteneur d'IE génériques, comme
//! `decoder-s1ap`. Lot X2-1 : messages du handover X2 nommés (codes 0, 1,
//! 3, 4, 5) ; les autres codes sortent `UnknownX2APProcedure` avec leurs IE.
//!
//! IE lues : Old et New eNB UE X2AP ID (10, 9), Cause (5, catégorie),
//! `UE-ContextInformation` (14) dont SEUL le premier champ,
//! `mME-UE-S1AP-ID`, est lu : l'IE porte `AS-SecurityInformation`
//! (KeNB*, clé dérivée), elle est publiée retenue (`WITHHELD`, sans
//! empreinte, `is_withheld_key_material`). Les autres IE sont gardées par
//! longueur et SHA-256 (`Partial`).

use event_schema::{
    is_withheld_key_material, sha256_hex, DecodeStatus, Direction, EvidenceReference, EvidenceState,
    InformationElement, NamedValue, NormalizedEvent, Protocol,
};
use plugin_runtime::{
    DecoderCapabilities, DecoderInput, DecoderManifest, DecoderOutput, ProtocolDecoder, PLUGIN_API_VERSION,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "3GPP TS 36.423 V17.4.0";

#[derive(Default)]
pub struct X2apDecoder;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PduKind {
    Initiating,
    SuccessfulOutcome,
    UnsuccessfulOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X2apIe {
    pub id: u16,
    pub criticality: u8,
    pub value: Vec<u8>,
    pub known_name: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X2apPdu {
    pub kind: PduKind,
    pub procedure_code: u8,
    pub criticality: u8,
    pub message_name: &'static str,
    pub ies: Vec<X2apIe>,
}

/// Les messages nommés (TS 36.423 V17.4.0 §8.2, §8.3.6 ; codes de
/// `X2AP-Constants`). Lot X2-1 : le handover X2.
pub const MESSAGES: &[(u8, PduKind, &str)] = &[
    (0, PduKind::Initiating, "HandoverRequest"),
    (0, PduKind::SuccessfulOutcome, "HandoverRequestAcknowledge"),
    (0, PduKind::UnsuccessfulOutcome, "HandoverPreparationFailure"),
    (1, PduKind::Initiating, "HandoverCancel"),
    (3, PduKind::Initiating, "ErrorIndication"),
    (4, PduKind::Initiating, "SNStatusTransfer"),
    (5, PduKind::Initiating, "UEContextRelease"),
];

pub const UNKNOWN_PROCEDURE: &str = "UnknownX2APProcedure";

pub fn message_name(code: u8, kind: PduKind) -> &'static str {
    MESSAGES
        .iter()
        .find(|(known, known_kind, _)| *known == code && *known_kind == kind)
        .map_or(UNKNOWN_PROCEDURE, |(_, _, name)| name)
}

/// Les IE nommées (`X2AP-Constants`, TS 36.423 V17.4.0 §9.2).
pub const IES: &[(u16, &str)] = &[
    (1, "E-RABs-Admitted-List"),
    (3, "E-RABs-NotAdmitted-List"),
    (4, "E-RABs-ToBeSetup-Item"),
    (5, "Cause"),
    (9, "New-eNB-UE-X2AP-ID"),
    (10, "Old-eNB-UE-X2AP-ID"),
    (11, "TargetCell-ID"),
    (12, "TargeteNBtoSource-eNBTransparentContainer"),
    (14, "UE-ContextInformation"),
    (15, "UE-HistoryInformation"),
    (17, "CriticalityDiagnostics"),
    (18, "E-RABs-SubjectToStatusTransfer-List"),
    (23, "GUMMEI-ID"),
];

pub fn ie_name(id: u16) -> Option<&'static str> {
    IES.iter().find(|(known, _)| *known == id).map(|(_, name)| *name)
}

fn be16(v: &[u8]) -> u16 {
    (u16::from(v[0]) << 8) | u16::from(v[1])
}

fn aper_length(data: &[u8]) -> Result<(usize, usize), String> {
    let first = *data.first().ok_or_else(|| "APER length determinant missing".to_string())?;
    if first & 0x80 == 0 {
        Ok((first as usize, 1))
    } else if first & 0xc0 == 0x80 {
        let second = *data.get(1).ok_or_else(|| "APER two-octet length truncated".to_string())?;
        Ok(((((first & 0x3f) as usize) << 8) | second as usize, 2))
    } else {
        Err("APER fragmented length determinant unsupported".into())
    }
}

/// `X2AP-PDU ::= CHOICE { initiatingMessage, successfulOutcome,
/// unsuccessfulOutcome, ... }` ; chaque message est `{ procedureCode,
/// criticality, value }` puis `ProtocolIE-Container` (TS 36.423 §9.3).
pub fn parse(payload: &[u8]) -> Result<X2apPdu, String> {
    if payload.len() < 4 {
        return Err("X2AP-PDU APER envelope truncated".into());
    }
    if payload[0] & 0x80 != 0 {
        return Err("X2AP-PDU extension choice is unsupported".into());
    }
    let kind = match (payload[0] >> 5) & 0x03 {
        0 => PduKind::Initiating,
        1 => PduKind::SuccessfulOutcome,
        2 => PduKind::UnsuccessfulOutcome,
        _ => return Err("unsupported X2AP-PDU choice".into()),
    };
    if payload[0] & 0x1f != 0 {
        return Err("X2AP-PDU has unsupported extension/padding bits".into());
    }
    let procedure_code = payload[1];
    let criticality = payload[2] >> 6;
    if criticality > 2 {
        return Err("invalid X2AP procedure criticality".into());
    }
    let (value_len, len_octets) = aper_length(&payload[3..])?;
    let start = 3 + len_octets;
    let end = start
        .checked_add(value_len)
        .filter(|end| *end <= payload.len())
        .ok_or_else(|| "X2AP open type exceeds SCTP message".to_string())?;
    let value = &payload[start..end];
    if value.len() < 3 {
        return Err("X2AP ProtocolIE container truncated".into());
    }
    if value[0] & 0x80 != 0 {
        return Err("X2AP message extension additions are unsupported".into());
    }
    let count = be16(&value[1..3]) as usize;
    let mut pos = 3;
    let mut ies = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > value.len() {
            return Err("X2AP ProtocolIE header truncated".into());
        }
        let id = be16(&value[pos..pos + 2]);
        let ie_criticality = value[pos + 2] >> 6;
        if ie_criticality > 2 {
            return Err(format!("X2AP IE {id} has invalid criticality"));
        }
        let (len, n) = aper_length(&value[pos + 3..])?;
        pos += 3 + n;
        if pos + len > value.len() {
            return Err(format!("X2AP IE {id} open type truncated"));
        }
        ies.push(X2apIe { id, criticality: ie_criticality, value: value[pos..pos + len].to_vec(), known_name: ie_name(id) });
        pos += len;
    }
    if pos != value.len() {
        return Err(format!("X2AP message has {} unconsumed APER byte(s)", value.len() - pos));
    }
    Ok(X2apPdu { kind, procedure_code, criticality, message_name: message_name(procedure_code, kind), ies })
}

/// `UE-X2AP-ID ::= INTEGER (0..4095)` : deux octets alignés.
fn decode_x2ap_id(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus) {
    match v {
        [high, low] => (Some(format!("{name}={}", (u16::from(*high) << 8) | u16::from(*low))), DecodeStatus::Decoded),
        _ => (None, DecodeStatus::Malformed),
    }
}

/// `Cause ::= CHOICE { radioNetwork, transport, protocol, misc, ... }`
/// (TS 36.423 §9.2.6) : le bit d'extension puis l'index sur 2 bits.
fn decode_cause(v: &[u8]) -> (Option<String>, DecodeStatus) {
    let Some(first) = v.first() else { return (None, DecodeStatus::Malformed) };
    let category = if first & 0x80 != 0 {
        "extension"
    } else {
        match (first >> 5) & 0x03 {
            0 => "radio_network",
            1 => "transport",
            2 => "protocol",
            _ => "misc",
        }
    };
    let hex: String = v.iter().map(|byte| format!("{byte:02x}")).collect();
    (Some(format!("cause_category={category},cause_aper=0x{hex}")), DecodeStatus::Partial)
}

/// `UE-ContextInformation ::= SEQUENCE { mME-UE-S1AP-ID UE-S1AP-ID, ...,
/// subscriberProfileIDforRFP OPTIONAL, ..., handoverRestrictionList
/// OPTIONAL, locationReportingInformation OPTIONAL, iE-Extensions OPTIONAL,
/// ... }` : le bit d'extension, 4 bits de présence, puis `UE-S1AP-ID ::=
/// INTEGER (0..4294967295)` — longueur `L − 1` sur 2 bits, alignement, L
/// octets. Rien d'autre n'est lu (le champ suivant porte KeNB*). Rendu sous
/// la forme de l'IE 0 S1AP de `decoder-s1ap` (`decode_s1ap_id` replie
/// l'octet de longueur `(L − 1) << 6` puis les L octets), pour que le
/// `mme_ue_s1ap_id` X2 se compare à celui des events S1AP.
pub fn context_mme_ue_s1ap_id(v: &[u8]) -> Option<u64> {
    let first = *v.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let length = usize::from(first >> 1 & 0x03) + 1;
    let octets = v.get(1..1 + length)?;
    Some(octets.iter().fold(((length - 1) as u64) << 6, |value, byte| (value << 8) | u64::from(*byte)))
}

impl ProtocolDecoder for X2apDecoder {
    fn manifest(&self) -> DecoderManifest {
        DecoderManifest {
            decoder_name: "decoder-x2ap",
            decoder_version: VERSION,
            api_version: PLUGIN_API_VERSION,
            protocol: Protocol::X2ap,
            specification: SCHEMA_VERSION,
            deterministic: true,
        }
    }
    fn capabilities(&self) -> DecoderCapabilities {
        DecoderCapabilities {
            message_families: &["Handover Preparation", "Handover Cancel", "SN Status Transfer", "UE Context Release", "Error Indication"],
            preserves_unknown_fields: true,
            supports_extensions: false,
            limitations: &[
                "lot X2-1 : handover X2 nommé ; autres procédures `UnknownX2APProcedure`",
                "UE-ContextInformation retenue (KeNB*) : seul mME-UE-S1AP-ID est lu",
                "APER fragmented lengths and extension additions unsupported",
            ],
        }
    }
    fn decode(&self, input: &DecoderInput<'_>) -> DecoderOutput {
        let pdu = match parse(input.payload) {
            Ok(pdu) => pdu,
            Err(error) => {
                return DecoderOutput { status: DecodeStatus::Malformed, events: Vec::new(), errors: vec![error] };
            }
        };
        let mut identifiers = Vec::new();
        let mut elements = Vec::new();
        let mut errors = Vec::new();
        let mut status = DecodeStatus::Decoded;
        for ie in &pdu.ies {
            let (value, ie_status) = match ie.id {
                10 => decode_x2ap_id("old_enb_ue_x2ap_id", &ie.value),
                9 => decode_x2ap_id("new_enb_ue_x2ap_id", &ie.value),
                5 => decode_cause(&ie.value),
                14 => match context_mme_ue_s1ap_id(&ie.value) {
                    Some(mme) => (Some(format!("x2_mme_ue_s1ap_id={mme}")), DecodeStatus::Decoded),
                    None => (None, DecodeStatus::Malformed),
                },
                _ => (None, DecodeStatus::Partial),
            };
            if ie_status == DecodeStatus::Malformed {
                status = DecodeStatus::Malformed;
            } else if ie_status == DecodeStatus::Partial && status == DecodeStatus::Decoded {
                status = DecodeStatus::Partial;
            }
            if let Some(value) = &value {
                for pair in value.split(',') {
                    if let Some((key, val)) = pair.split_once('=') {
                        if matches!(key, "old_enb_ue_x2ap_id" | "new_enb_ue_x2ap_id" | "x2_mme_ue_s1ap_id") {
                            identifiers.push(NamedValue { name: key.into(), value: val.into(), pseudonymized: false });
                        }
                    }
                }
            }
            if ie.known_name.is_none() {
                errors.push(format!("unknown X2AP IE {} preserved by length and SHA-256", ie.id));
            }
            if is_withheld_key_material("decoder-x2ap", ie.id) {
                elements.push(InformationElement::withheld(Some(ie.id), ie.value.len() as u32));
            } else {
                elements.push(InformationElement {
                    id: Some(ie.id),
                    name: ie.known_name.unwrap_or("Unknown IE").into(),
                    length: ie.value.len() as u32,
                    value,
                    raw_sha256: Some(sha256_hex(&ie.value)),
                    status: ie_status,
                });
            }
        }
        let mut event = NormalizedEvent {
            event_id: String::new(),
            stable_event_key: String::new(),
            parent_event_id: None,
            probe_id: String::new(),
            capture_point_id: input.interface.into(),
            capture_id: input.capture_id.into(),
            packet_references: input.packet_references.to_vec(),
            timestamp: input.timestamp.clone(),
            interface: input.interface.into(),
            protocol: Protocol::X2ap,
            message_name: pdu.message_name.into(),
            message_type: match pdu.kind {
                PduKind::Initiating => 0,
                PduKind::SuccessfulOutcome => 1,
                PduKind::UnsuccessfulOutcome => 2,
            },
            procedure_code: Some(u32::from(pdu.procedure_code)),
            procedure: None,
            security_state: None,
            source_byte_offset: None,
            source_endpoint: input.source_endpoint.clone(),
            destination_endpoint: input.destination_endpoint.clone(),
            // eNB ↔ eNB : ni montant ni descendant.
            direction: Direction::Unknown,
            session_identifiers: identifiers,
            information_elements: elements,
            decoder_name: "decoder-x2ap".into(),
            decoder_version: VERSION.into(),
            schema_version: NormalizedEvent::SCHEMA_VERSION,
            decoding_status: status.clone(),
            errors: errors.clone(),
            raw_payload_reference: input.raw_payload_reference.into(),
            evidence_references: vec![EvidenceReference {
                state: EvidenceState::Exact,
                kind: "packet-provenance".into(),
                reference: input.raw_payload_reference.into(),
            }],
            sbi: None,
        };
        event.assign_deterministic_id();
        DecoderOutput { status, events: vec![event], errors }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// Vecteurs encodés par pycrate 0.7.8 (`X2AP`, générateur 0.7.16) :
    /// HandoverRequest (Old X2AP ID 7, `mME-UE-S1AP-ID` 5000), Acknowledge
    /// (7, 9), Preparation Failure, SN Status Transfer, UE Context Release.
    #[test]
    fn handover_x2_messages_are_named_and_read_0_1_0() {
        let request = parse(&hex("0000008081000006000a00020007000540020000000b00080000f11000002010001700070000f110800101000e0047021388000000000000000000000000000000000000000000000000000000000000000000000000002305f5e1006002faf080000004400e0500092003e0c0000201000012340100000f400c000000f1100000101080000a")).unwrap();
        assert_eq!(request.message_name, "HandoverRequest");
        let context = request.ies.iter().find(|ie| ie.id == 14).unwrap();
        // S1AP IE 0 pour 5000 : `40 13 88`, replié en 0x401388.
        assert_eq!(context_mme_ue_s1ap_id(&context.value), Some(0x40_1388));
        let names: Vec<_> = [
            "20000029000004000a4002000700094002000900014010000000400b2281f0c000020200000055000c40020100",
            "4000000f000002000a40020007000540020600",
            "00044023000003000a0002000700090002000900124010000013400b0500000500000000070000",
            "0005400f000002000a00020007000900020009",
        ]
        .iter()
        .map(|vector| parse(&hex(vector)).unwrap().message_name)
        .collect();
        assert_eq!(names, ["HandoverRequestAcknowledge", "HandoverPreparationFailure", "SNStatusTransfer", "UEContextRelease"]);
        assert_eq!(decode_x2ap_id("old_enb_ue_x2ap_id", &[0, 7]).0.as_deref(), Some("old_enb_ue_x2ap_id=7"));
        assert_eq!(message_name(36, PduKind::Initiating), UNKNOWN_PROCEDURE);
        assert!(parse(&[0, 0]).is_err());
    }

    /// L'IE 14 porte KeNB* : publiée retenue, sans valeur ni empreinte, par
    /// le vrai `decode` ; son `mME-UE-S1AP-ID` sort en identifiant.
    #[test]
    fn ue_context_information_is_withheld_0_1_0() {
        use event_schema::{Endpoint, ExactTimestamp, PacketReference, PseudonymKey};
        assert!(is_withheld_key_material("decoder-x2ap", 14));
        let payload = hex("0000008081000006000a00020007000540020000000b00080000f11000002010001700070000f110800101000e0047021388000000000000000000000000000000000000000000000000000000000000000000000000002305f5e1006002faf080000004400e0500092003e0c0000201000012340100000f400c000000f1100000101080000a");
        let packets = vec![PacketReference {
            source_file: "synthetic.pcap".into(),
            sctp_association: None,
            source_sha256: None,
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: None,
            sll2_protocol_type: None,
            sll2_reserved: None,
            sll2_interface_index: None,
            sll2_arphrd_type: None,
            sll2_packet_type: None,
            sll2_address_length: None,
            sll2_address: None,
            captured_length: payload.len() as u32,
            original_length: payload.len() as u32,
        }];
        let timestamp = ExactTimestamp { seconds: 1, nanoseconds: 0, raw_ticks: 1_000_000_000, resolution_base: 10, resolution_exponent: 9 };
        let key = PseudonymKey::from_bytes([3; 32]);
        let endpoint = |name: &str| Endpoint { address: name.into(), port: Some(36422), network_function: Some("eNB".into()) };
        let input = DecoderInput {
            capture_id: "cap-syn",
            packet_references: &packets,
            timestamp: &timestamp,
            interface: "X2",
            source_endpoint: endpoint("enb-source"),
            destination_endpoint: endpoint("enb-target"),
            payload: &payload,
            raw_payload_reference: "sha256:synthetic",
            pseudonym_key: &key,
        };
        let output = X2apDecoder.decode(&input);
        let [event] = output.events.as_slice() else { panic!("{:?}", output.errors) };
        let context = event.information_elements.iter().find(|ie| ie.id == Some(14)).unwrap();
        assert_eq!(context.value.as_deref(), Some(event_schema::KEY_MATERIAL_WITHHELD_IE_VALUE));
        assert_eq!(context.raw_sha256, None);
        assert!(event.session_identifiers.iter().any(|id| id.name == "x2_mme_ue_s1ap_id" && id.value == "4199304"));
    }
}
