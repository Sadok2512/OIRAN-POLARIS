//! 0.1.0 (Analyzer 2.67.19, lot Xn-1, cœur OIRAN-POLARIS #14 7637524716 ;
//! audit DEV 7630072984) — XnAP (TS 38.423 V17.4.0, référence `38423-h40.txt`
//! de pycrate 0.7.8) : enveloppe APER `XnAP-PDU` et conteneur d'IE génériques,
//! comme `decoder-x2ap`. Lot Xn-1 : messages du handover Xn nommés (codes 0,
//! 1, 2, 6, et 21 ErrorIndication) ; les autres codes sortent
//! `UnknownXnAPProcedure` avec leurs IE.
//!
//! IE lues : NG-RAN node UE XnAP ID source et cible (73, 79), Cause (7,
//! catégorie), `UEContextInfoHORequest` (83) dont SEUL le premier champ,
//! `ng-c-UE-reference` (AMF-UE-NGAP-ID), est lu : l'IE porte
//! `securityInformation` (KgNB*, clé dérivée), elle est publiée retenue
//! (`WITHHELD`, sans empreinte). Les autres IE sont gardées par longueur et
//! SHA-256 (`Partial`).

use event_schema::{
    is_withheld_key_material, sha256_hex, DecodeStatus, Direction, EvidenceReference, EvidenceState,
    InformationElement, NamedValue, NormalizedEvent, Protocol,
};
use plugin_runtime::{
    DecoderCapabilities, DecoderInput, DecoderManifest, DecoderOutput, ProtocolDecoder, PLUGIN_API_VERSION,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "3GPP TS 38.423 V17.4.0";

#[derive(Default)]
pub struct XnapDecoder;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PduKind {
    Initiating,
    SuccessfulOutcome,
    UnsuccessfulOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XnapIe {
    pub id: u16,
    pub criticality: u8,
    pub value: Vec<u8>,
    pub known_name: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XnapPdu {
    pub kind: PduKind,
    pub procedure_code: u8,
    pub criticality: u8,
    pub message_name: &'static str,
    pub ies: Vec<XnapIe>,
}

/// Les messages nommés (TS 38.423 V17.4.0 §8.2 ; codes de `XnAP-Constants`).
pub const MESSAGES: &[(u8, PduKind, &str)] = &[
    (0, PduKind::Initiating, "HandoverRequest"),
    (0, PduKind::SuccessfulOutcome, "HandoverRequestAcknowledge"),
    (0, PduKind::UnsuccessfulOutcome, "HandoverPreparationFailure"),
    (1, PduKind::Initiating, "SNStatusTransfer"),
    (2, PduKind::Initiating, "HandoverCancel"),
    (6, PduKind::Initiating, "UEContextRelease"),
    (21, PduKind::Initiating, "ErrorIndication"),
];

pub const UNKNOWN_PROCEDURE: &str = "UnknownXnAPProcedure";

pub fn message_name(code: u8, kind: PduKind) -> &'static str {
    MESSAGES
        .iter()
        .find(|(known, known_kind, _)| *known == code && *known_kind == kind)
        .map_or(UNKNOWN_PROCEDURE, |(_, _, name)| name)
}

/// Les IE nommées (`XnAP-Constants`, TS 38.423 V17.4.0 §9.2).
pub const IES: &[(u16, &str)] = &[
    (7, "Cause"),
    (10, "CriticalityDiagnostics"),
    (12, "DRBsSubjectToStatusTransfer-List"),
    (15, "GUAMI"),
    (42, "PDUSessionResourcesAdmitted-List"),
    (43, "PDUSessionResourcesNotAdmitted-List"),
    (73, "SourceNG-RANnodeUEXnAPID"),
    (77, "Target2SourceNG-RANnode-TranspContainer"),
    (78, "Target-CGI"),
    (79, "TargetNG-RANnodeUEXnAPID"),
    (83, "UEContextInfoHORequest"),
    (88, "UEHistoryInformation"),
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

/// `XnAP-PDU ::= CHOICE { initiatingMessage, successfulOutcome,
/// unsuccessfulOutcome, ... }` ; même conteneur que X2AP (TS 38.423 §9.3).
pub fn parse(payload: &[u8]) -> Result<XnapPdu, String> {
    if payload.len() < 4 {
        return Err("XnAP-PDU APER envelope truncated".into());
    }
    if payload[0] & 0x80 != 0 {
        return Err("XnAP-PDU extension choice is unsupported".into());
    }
    let kind = match (payload[0] >> 5) & 0x03 {
        0 => PduKind::Initiating,
        1 => PduKind::SuccessfulOutcome,
        2 => PduKind::UnsuccessfulOutcome,
        _ => return Err("unsupported XnAP-PDU choice".into()),
    };
    if payload[0] & 0x1f != 0 {
        return Err("XnAP-PDU has unsupported extension/padding bits".into());
    }
    let procedure_code = payload[1];
    let criticality = payload[2] >> 6;
    if criticality > 2 {
        return Err("invalid XnAP procedure criticality".into());
    }
    let (value_len, len_octets) = aper_length(&payload[3..])?;
    let start = 3 + len_octets;
    let end = start
        .checked_add(value_len)
        .filter(|end| *end <= payload.len())
        .ok_or_else(|| "XnAP open type exceeds SCTP message".to_string())?;
    let value = &payload[start..end];
    if value.len() < 3 {
        return Err("XnAP ProtocolIE container truncated".into());
    }
    if value[0] & 0x80 != 0 {
        return Err("XnAP message extension additions are unsupported".into());
    }
    let count = be16(&value[1..3]) as usize;
    let mut pos = 3;
    let mut ies = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > value.len() {
            return Err("XnAP ProtocolIE header truncated".into());
        }
        let id = be16(&value[pos..pos + 2]);
        let ie_criticality = value[pos + 2] >> 6;
        if ie_criticality > 2 {
            return Err(format!("XnAP IE {id} has invalid criticality"));
        }
        let (len, n) = aper_length(&value[pos + 3..])?;
        pos += 3 + n;
        if pos + len > value.len() {
            return Err(format!("XnAP IE {id} open type truncated"));
        }
        ies.push(XnapIe { id, criticality: ie_criticality, value: value[pos..pos + len].to_vec(), known_name: ie_name(id) });
        pos += len;
    }
    if pos != value.len() {
        return Err(format!("XnAP message has {} unconsumed APER byte(s)", value.len() - pos));
    }
    Ok(XnapPdu { kind, procedure_code, criticality, message_name: message_name(procedure_code, kind), ies })
}

/// `NG-RANnodeUEXnAPID ::= INTEGER (0..4294967295)` : `L − 1` sur les 2 bits
/// de tête, puis L octets alignés.
fn decode_xnap_id(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus) {
    let Some(first) = v.first() else { return (None, DecodeStatus::Malformed) };
    let length = usize::from(first >> 6) + 1;
    match v.get(1..1 + length) {
        Some(octets) if v.len() == 1 + length => {
            let value = octets.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
            (Some(format!("{name}={value}")), DecodeStatus::Decoded)
        }
        _ => (None, DecodeStatus::Malformed),
    }
}

/// `Cause ::= CHOICE { radioNetwork, transport, protocol, misc,
/// choice-extension }` (TS 38.423 §9.2.3.2) : index sur 3 bits.
fn decode_cause(v: &[u8]) -> (Option<String>, DecodeStatus) {
    let Some(first) = v.first() else { return (None, DecodeStatus::Malformed) };
    let category = match (first >> 5) & 0x07 {
        0 => "radio_network",
        1 => "transport",
        2 => "protocol",
        3 => "misc",
        _ => "extension",
    };
    let hex: String = v.iter().map(|byte| format!("{byte:02x}")).collect();
    (Some(format!("cause_category={category},cause_aper=0x{hex}")), DecodeStatus::Partial)
}

/// `UEContextInfoHORequest ::= SEQUENCE { ng-c-UE-reference AMF-UE-NGAP-ID,
/// …, indexToRatFrequencySelectionPriority OPTIONAL, …,
/// locationReportingInformation OPTIONAL, mrl OPTIONAL, iE-Extensions
/// OPTIONAL, ... }` : le bit d'extension, 4 bits de présence, puis
/// `AMF-UE-NGAP-ID ::= INTEGER (0..1099511627775)` — `L − 1` sur 3 bits,
/// alignement, L octets. Rien d'autre n'est lu (le champ suivant porte KgNB*).
/// Rendu sous la forme de l'IE 10 NGAP de `decoder-ngap` (repli de l'octet de
/// longueur `(L − 1) << 5` puis des L octets), pour qu'il se compare aux
/// `amf_ue_ngap_id` des events NGAP.
pub fn context_amf_ue_ngap_id(v: &[u8]) -> Option<u64> {
    let first = *v.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let length = usize::from(first & 0x07) + 1;
    let octets = v.get(1..1 + length)?;
    Some(octets.iter().fold(((length - 1) as u64) << 5, |value, byte| (value << 8) | u64::from(*byte)))
}

impl ProtocolDecoder for XnapDecoder {
    fn manifest(&self) -> DecoderManifest {
        DecoderManifest {
            decoder_name: "decoder-xnap",
            decoder_version: VERSION,
            api_version: PLUGIN_API_VERSION,
            protocol: Protocol::Xnap,
            specification: SCHEMA_VERSION,
            deterministic: true,
        }
    }
    fn capabilities(&self) -> DecoderCapabilities {
        DecoderCapabilities {
            message_families: &["Handover Preparation", "SN Status Transfer", "Handover Cancel", "UE Context Release", "Error Indication"],
            preserves_unknown_fields: true,
            supports_extensions: false,
            limitations: &[
                "lot Xn-1 : handover Xn nommé ; autres procédures `UnknownXnAPProcedure`",
                "UEContextInfoHORequest retenue (KgNB*) : seul ng-c-UE-reference est lu",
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
                73 => decode_xnap_id("source_ng_ran_ue_xnap_id", &ie.value),
                79 => decode_xnap_id("target_ng_ran_ue_xnap_id", &ie.value),
                7 => decode_cause(&ie.value),
                83 => match context_amf_ue_ngap_id(&ie.value) {
                    Some(amf) => (Some(format!("xn_amf_ue_ngap_id={amf}")), DecodeStatus::Decoded),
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
                        if matches!(key, "source_ng_ran_ue_xnap_id" | "target_ng_ran_ue_xnap_id" | "xn_amf_ue_ngap_id") {
                            identifiers.push(NamedValue { name: key.into(), value: val.into(), pseudonymized: false });
                        }
                    }
                }
            }
            if ie.known_name.is_none() {
                errors.push(format!("unknown XnAP IE {} preserved by length and SHA-256", ie.id));
            }
            if is_withheld_key_material("decoder-xnap", ie.id) {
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
            pseudonym_key_id: None,
            event_id: String::new(),
            stable_event_key: String::new(),
            parent_event_id: None,
            probe_id: String::new(),
            capture_point_id: input.interface.into(),
            capture_id: input.capture_id.into(),
            packet_references: input.packet_references.to_vec(),
            timestamp: input.timestamp.clone(),
            interface: input.interface.into(),
            protocol: Protocol::Xnap,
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
            // gNB ↔ gNB : ni montant ni descendant.
            direction: Direction::Unknown,
            session_identifiers: identifiers,
            information_elements: elements,
            decoder_name: "decoder-xnap".into(),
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

    const HANDOVER_REQUEST: &str = "0000008087000006004900020005000740020040004e00090000f1100000080010000f00070000f110010041005300550103e807c0c00002010000000000000000000000000000000000000000000000000000000000000000000000000000000000218005f5e1003002faf08000000100203ec6336401000000660000100000091000010000584003000100";

    /// Vecteurs encodés par pycrate 0.7.8 (`XnAP`, générateur 0.7.19) :
    /// HandoverRequest (ID source 5, `ng-c-UE-reference` 1000), Acknowledge
    /// (5, 9), Preparation Failure, SN Status Transfer, UE Context Release.
    #[test]
    fn handover_xn_messages_are_named_and_read_0_1_0() {
        let request = parse(&hex(HANDOVER_REQUEST)).unwrap();
        assert_eq!(request.message_name, "HandoverRequest");
        let context = request.ies.iter().find(|ie| ie.id == 83).unwrap();
        // IE 10 NGAP pour 1000 : `20 03 e8`, replié en 0x2003e8.
        assert_eq!(context_amf_ue_ngap_id(&context.value), Some(0x20_03e8));
        let source = request.ies.iter().find(|ie| ie.id == 73).unwrap();
        assert_eq!(decode_xnap_id("source_ng_ran_ue_xnap_id", &source.value).0.as_deref(), Some("source_ng_ran_ue_xnap_id=5"));
        let names: Vec<_> = [
            "2000001f000004004940020005004f40020009002a4006000001000010004d40020100",
            "4000000f000002004940020005000740020100",
            "0001401f000003004900020005004f00020009000c400c000000000500000000070000",
            "0006400f000002004900020005004f00020009",
        ]
        .iter()
        .map(|vector| parse(&hex(vector)).unwrap().message_name)
        .collect();
        assert_eq!(names, ["HandoverRequestAcknowledge", "HandoverPreparationFailure", "SNStatusTransfer", "UEContextRelease"]);
        assert_eq!(decode_cause(&hex("0100")).0.unwrap().split(',').next(), Some("cause_category=radio_network"));
        assert_eq!(message_name(41, PduKind::Initiating), UNKNOWN_PROCEDURE);
        assert!(parse(&[0, 0]).is_err());
    }

    /// L'IE 83 porte KgNB* : publiée retenue, sans valeur ni empreinte, par le
    /// vrai `decode` ; son `ng-c-UE-reference` sort en identifiant.
    #[test]
    fn ue_context_info_ho_request_is_withheld_0_1_0() {
        use event_schema::{Endpoint, ExactTimestamp, PacketReference, PseudonymKey};
        assert!(is_withheld_key_material("decoder-xnap", 83));
        let payload = hex(HANDOVER_REQUEST);
        let packets = vec![PacketReference {
            rotation_index: None,
            original_segment_name: None,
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
        let endpoint = |name: &str| Endpoint { address: name.into(), port: Some(38422), network_function: Some("gNB".into()) };
        let input = DecoderInput {
            capture_id: "cap-syn",
            packet_references: &packets,
            timestamp: &timestamp,
            interface: "Xn",
            source_endpoint: endpoint("gnb-source"),
            destination_endpoint: endpoint("gnb-target"),
            payload: &payload,
            raw_payload_reference: "sha256:synthetic",
            pseudonym_key: &key,
        };
        let output = XnapDecoder.decode(&input);
        let [event] = output.events.as_slice() else { panic!("{:?}", output.errors) };
        let context = event.information_elements.iter().find(|ie| ie.id == Some(83)).unwrap();
        assert_eq!(context.value.as_deref(), Some(event_schema::KEY_MATERIAL_WITHHELD_IE_VALUE));
        assert_eq!(context.raw_sha256, None);
        assert!(event.session_identifiers.iter().any(|id| id.name == "xn_amf_ue_ngap_id" && id.value == "2098152"));
    }
}
