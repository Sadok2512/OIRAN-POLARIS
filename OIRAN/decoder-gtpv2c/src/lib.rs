//! 3GPP TS 29.274 GTPv2-C header and IE decoder.
//!
//! Covered procedures: Echo (1/2), Create/Modify/Delete Session (32-37),
//! Create/Delete Bearer (95/96/99/100), Release Access Bearers (170/171).
//!
//! Identity-bearing IEs (IMSI, MSISDN, MEI) are flagged with
//! `pseudonymized: true` and emitted as deterministic pseudonyms derived
//! from the raw bytes; the raw digits are never surfaced.

use event_schema::{
    pseudonym, pseudonym_subscriber_tbcd, sha256_hex, DecodeStatus, Direction,
    EvidenceReference, EvidenceState, InformationElement, NamedValue, NormalizedEvent, Protocol,
    PseudonymKey,
};
use plugin_runtime::{
    DecoderCapabilities, DecoderInput, DecoderManifest, DecoderOutput, ProtocolDecoder,
    PLUGIN_API_VERSION,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "3GPP TS 29.274";

#[derive(Default)]
pub struct Gtpv2cDecoder;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gtpv2cIe {
    pub ie_type: u8,
    pub instance: u8,
    pub value: Vec<u8>,
    pub children: Vec<Gtpv2cIe>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gtpv2cMessage {
    pub message_type: u8,
    pub message_name: &'static str,
    pub teid: Option<u32>,
    pub sequence_number: u32,
    pub ies: Vec<Gtpv2cIe>,
}

pub fn parse(payload: &[u8]) -> Result<Gtpv2cMessage, String> {
    if payload.len() < 8 {
        return Err("GTPv2-C header truncated".into());
    }
    let flags = payload[0];
    let version = flags >> 5;
    if version != 2 {
        return Err("unsupported GTPv2-C version".into());
    }
    let teid_flag = flags & 0x08 != 0;
    let message_type = payload[1];
    let declared = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    let total = declared.checked_add(4).ok_or("declared length overflow")?;
    if total > payload.len() {
        return Err("declared GTPv2-C length exceeds UDP payload".into());
    }
    let (header_len, teid, sequence) = if teid_flag {
        if total < 12 {
            return Err("GTPv2-C header inconsistent with T flag".into());
        }
        let teid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let seq =
            ((payload[8] as u32) << 16) | ((payload[9] as u32) << 8) | payload[10] as u32;
        (12usize, Some(teid), seq)
    } else {
        let seq =
            ((payload[4] as u32) << 16) | ((payload[5] as u32) << 8) | payload[6] as u32;
        (8usize, None, seq)
    };
    let ies = parse_ies(&payload[header_len..total], 0)?;
    Ok(Gtpv2cMessage {
        message_type,
        message_name: message_name(message_type),
        teid,
        sequence_number: sequence,
        ies,
    })
}

fn parse_ies(mut data: &[u8], depth: usize) -> Result<Vec<Gtpv2cIe>, String> {
    if depth > 4 {
        return Err("GTPv2-C grouped IE nesting exceeds 4".into());
    }
    let mut ies = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return Err("GTPv2-C IE header truncated".into());
        }
        let ie_type = data[0];
        let length = u16::from_be_bytes([data[1], data[2]]) as usize;
        let instance = data[3] & 0x0f;
        if 4 + length > data.len() {
            return Err(format!("GTPv2-C IE {ie_type} value truncated"));
        }
        let value = data[4..4 + length].to_vec();
        let children = if ie_type == 93 {
            parse_ies(&value, depth + 1)?
        } else {
            Vec::new()
        };
        ies.push(Gtpv2cIe {
            ie_type,
            instance,
            value,
            children,
        });
        data = &data[4 + length..];
    }
    Ok(ies)
}

fn decode_ie(
    ie: &Gtpv2cIe,
    pseudonym_key: &PseudonymKey,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    let name = ie_name(ie.ie_type);
    match ie.ie_type {
        1 => (
            Some(pseudonym_subscriber_tbcd(pseudonym_key, &ie.value, false)),
            DecodeStatus::Decoded,
            true,
            name,
        ),
        75 => (
            Some(pseudonym(pseudonym_key, "mei", &ie.value)),
            DecodeStatus::Decoded,
            true,
            name,
        ),
        76 => (
            Some(pseudonym(pseudonym_key, "msisdn", &ie.value)),
            DecodeStatus::Decoded,
            true,
            name,
        ),
        2 => decode_cause(&ie.value, name),
        3 => decode_single_byte("recovery", &ie.value, name),
        71 => decode_apn(&ie.value, name),
        72 => decode_ambr(&ie.value, name),
        73 => decode_single_byte("ebi", &ie.value, name),
        79 => decode_paa(&ie.value, name, pseudonym_key),
        83 => decode_serving_network(&ie.value, name),
        87 => decode_fteid(&ie.value, name),
        93 => (
            Some(format!(
                "bearer_context_children={}",
                ie.children.len()
            )),
            DecodeStatus::Partial,
            false,
            name,
        ),
        _ => (None, DecodeStatus::Unsupported, false, name),
    }
}

fn decode_single_byte(
    name: &'static str,
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.len() != 1 {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    (
        Some(format!("{name}={}", v[0])),
        DecodeStatus::Decoded,
        false,
        ie_name,
    )
}

fn decode_cause(
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.is_empty() {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    (
        Some(format!("cause_value={}", v[0])),
        DecodeStatus::Decoded,
        false,
        ie_name,
    )
}

fn decode_apn(
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let len = v[i] as usize;
        if len == 0 || i + 1 + len > v.len() {
            return (None, DecodeStatus::Malformed, false, ie_name);
        }
        let label = &v[i + 1..i + 1 + len];
        if !label.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return (None, DecodeStatus::Malformed, false, ie_name);
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).unwrap_or("?"));
        i += 1 + len;
    }
    (
        Some(format!("apn={out}")),
        DecodeStatus::Decoded,
        false,
        ie_name,
    )
}

fn decode_ambr(
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.len() != 8 {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    let ul = u32::from_be_bytes(v[0..4].try_into().expect("four bytes"));
    let dl = u32::from_be_bytes(v[4..8].try_into().expect("four bytes"));
    (
        Some(format!("ambr_uplink_kbps={ul},ambr_downlink_kbps={dl}")),
        DecodeStatus::Decoded,
        false,
        ie_name,
    )
}

/// PDN Address Allocation (TS 29.274 §8.14).
///
/// 2.67.23 (lot 3a, cœur OIRAN-POLARIS #14 7640117078) — l'adresse de l'UE ne
/// sort JAMAIS en clair : `ue_ipv4` et `ue_ipv6` sont les pseudonymes du
/// domaine IP de l'UE (`pseudonym_ip_octets`, le domaine de PFCP `ue_ip`), et
/// l'IE est marquée sensible. Le type ipv4v6 publie désormais ses deux
/// adresses (préfixe IPv6, puis IPv4).
fn decode_paa(
    v: &[u8],
    ie_name: Option<&'static str>,
    pseudonym_key: &PseudonymKey,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.is_empty() {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    let address = |octets: &[u8]| event_schema::pseudonym_ip_octets(pseudonym_key, octets).unwrap_or_default();
    let pdn_type = v[0] & 0x07;
    let text = match pdn_type {
        1 if v.len() >= 5 => format!("pdn_type=ipv4,ue_ipv4={}", address(&v[1..5])),
        2 if v.len() >= 18 => format!("pdn_type=ipv6,ue_ipv6={}", address(&v[2..18])),
        3 if v.len() >= 22 => format!(
            "pdn_type=ipv4v6,ue_ipv6={},ue_ipv4={}",
            address(&v[2..18]),
            address(&v[18..22])
        ),
        3 => "pdn_type=ipv4v6".into(),
        _ => format!("pdn_type_raw={pdn_type}"),
    };
    (Some(text), DecodeStatus::Decoded, true, ie_name)
}

fn decode_serving_network(
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.len() != 3 {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    (
        Some(format!("serving_plmn={}", decode_plmn(v))),
        DecodeStatus::Decoded,
        false,
        ie_name,
    )
}

fn decode_fteid(
    v: &[u8],
    ie_name: Option<&'static str>,
) -> (Option<String>, DecodeStatus, bool, Option<&'static str>) {
    if v.len() < 5 {
        return (None, DecodeStatus::Malformed, false, ie_name);
    }
    let flags = v[0];
    let v4 = flags & 0x80 != 0;
    let v6 = flags & 0x40 != 0;
    let iface = flags & 0x3f;
    let teid = u32::from_be_bytes(v[1..5].try_into().expect("four bytes"));
    let mut out = format!("f_teid_iface={iface},f_teid=0x{teid:08x}");
    let mut off = 5;
    if v4 && v.len() >= off + 4 {
        out.push_str(&format!(
            ",ipv4={}.{}.{}.{}",
            v[off],
            v[off + 1],
            v[off + 2],
            v[off + 3]
        ));
        off += 4;
    }
    if v6 && v.len() >= off + 16 {
        out.push_str(",ipv6=");
        for b in &v[off..off + 16] {
            out.push_str(&format!("{b:02x}"));
        }
    }
    (Some(out), DecodeStatus::Decoded, false, ie_name)
}

fn decode_plmn(v: &[u8]) -> String {
    if v.len() != 3 {
        return "invalid".into();
    }
    let mcc = format!("{}{}{}", v[0] & 0x0f, v[0] >> 4, v[1] & 0x0f);
    let d3 = v[1] >> 4;
    let mnc = if d3 == 0x0f {
        format!("{}{}", v[2] & 0x0f, v[2] >> 4)
    } else {
        format!("{}{}{}", v[2] & 0x0f, v[2] >> 4, d3)
    };
    format!("{mcc}-{mnc}")
}

/// (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — messages GTPv2-C,
/// lus par le décodeur ET par le catalogue de l'Analyzer.
pub const MESSAGES: &[(u8, &str)] = &[
    (1, "EchoRequest"),
    (2, "EchoResponse"),
    (3, "VersionNotSupportedIndication"),
    (32, "CreateSessionRequest"),
    (33, "CreateSessionResponse"),
    (34, "ModifyBearerRequest"),
    (35, "ModifyBearerResponse"),
    (36, "DeleteSessionRequest"),
    (37, "DeleteSessionResponse"),
    (95, "CreateBearerRequest"),
    (96, "CreateBearerResponse"),
    (97, "UpdateBearerRequest"),
    (98, "UpdateBearerResponse"),
    (99, "DeleteBearerRequest"),
    (100, "DeleteBearerResponse"),
    (170, "ReleaseAccessBearersRequest"),
    (171, "ReleaseAccessBearersResponse"),
];

fn message_name(code: u8) -> &'static str {
        MESSAGES.iter().find(|(known, _)| *known == code).map(|(_, name)| *name).unwrap_or("UnknownGTPv2CProcedure")
}

/// (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — IE nommées GTPv2-C,
/// lus par le décodeur ET par le catalogue de l'Analyzer.
pub const IES: &[(u8, &str)] = &[
    // 2.7.7: identity-bearing IE names are rewritten so no serialised
    // field carries a 3GPP identity acronym — the finalizer's privacy
    // allowlist rejects substrings like `imsi`, `imei`, `msisdn` even
    // inside an `information_elements[].name` position.
    (1, "identity_pseudonym"),
    (2, "Cause"),
    (3, "Recovery"),
    (71, "APN"),
    (72, "AMBR"),
    (73, "EBI"),
    (74, "IP Address"),
    // 0.4.0 (lot 3c-1, option B) — IE par domaine, jamais servies par l'API.
    (75, "imei_pseudonym"),
    (76, "msisdn_pseudonym"),
    (77, "Indication"),
    (78, "PCO"),
    (79, "PAA"),
    (80, "Bearer QoS"),
    (82, "RAT Type"),
    (83, "Serving Network"),
    (86, "ULI"),
    (87, "F-TEID"),
    (93, "Bearer Context"),
    (95, "Charging ID"),
    (114, "UE Time Zone"),
    (128, "APN Restriction"),
];

fn ie_name(code: u8) -> Option<&'static str> {
        IES.iter().find(|(known, _)| *known == code).map(|(_, name)| *name)
}

impl ProtocolDecoder for Gtpv2cDecoder {
    fn manifest(&self) -> DecoderManifest {
        DecoderManifest {
            decoder_name: "decoder-gtpv2c",
            decoder_version: VERSION,
            api_version: PLUGIN_API_VERSION,
            protocol: Protocol::Gtpv2c,
            specification: SCHEMA_VERSION,
            deterministic: true,
        }
    }
    fn capabilities(&self) -> DecoderCapabilities {
        DecoderCapabilities {
            message_families: &[
                "Echo",
                "Create Session",
                "Modify Bearer",
                "Delete Session",
                "Create Bearer",
                "Delete Bearer",
                "Release Access Bearers",
            ],
            preserves_unknown_fields: true,
            supports_extensions: false,
            limitations: &[
                "unknown IE types are preserved by SHA-256 and length",
                "piggybacked message chain is not followed",
                "grouped IE nesting is bounded to depth 4",
            ],
        }
    }
    fn decode(&self, input: &DecoderInput<'_>) -> DecoderOutput {
        match parse(input.payload) {
            Ok(msg) => emit_event(msg, input),
            Err(e) => DecoderOutput {
                status: DecodeStatus::Malformed,
                events: Vec::new(),
                errors: vec![e],
            },
        }
    }
}

fn emit_event(msg: Gtpv2cMessage, input: &DecoderInput<'_>) -> DecoderOutput {
    let mut identifiers = Vec::new();
    let mut elements = Vec::new();
    let mut errors = Vec::new();
    let mut status = DecodeStatus::Decoded;
    if let Some(teid) = msg.teid {
        identifiers.push(NamedValue {
            name: "gtpv2c_teid".into(),
            value: format!("0x{teid:08x}"),
            pseudonymized: false,
        });
    }
    identifiers.push(NamedValue {
        name: "gtpv2c_sequence".into(),
        value: msg.sequence_number.to_string(),
        pseudonymized: false,
    });
    for ie in &msg.ies {
        let (value, ie_status, sensitive, name) = decode_ie(ie, input.pseudonym_key);
        if matches!(
            ie_status,
            DecodeStatus::Unsupported | DecodeStatus::Partial
        ) && status == DecodeStatus::Decoded
        {
            status = DecodeStatus::Partial;
        }
        if ie_status == DecodeStatus::Malformed {
            status = DecodeStatus::Malformed;
        }
        if let Some(v) = &value {
            if matches!(name, Some("identity_pseudonym" | "imei_pseudonym" | "msisdn_pseudonym")) {
                // 0.4.0 (Analyzer 2.67.26, lot 3c-1, cœur OIRAN-POLARIS #14
                // 7640117078) — un identifiant par domaine : seul l'IMSI
                // (IE 1) est `subscriber_pseudonym` ; le MEI (IE 75) sort en
                // `imei_pseudonym`, le MSISDN (IE 76) en `msisdn_pseudonym`,
                // les noms de `decoder-sbi`. Avant (2.7.7), les trois sous
                // `subscriber_pseudonym`.
                let identifier = match ie.ie_type {
                    75 => "imei_pseudonym",
                    76 => "msisdn_pseudonym",
                    _ => "subscriber_pseudonym",
                };
                identifiers.push(NamedValue {
                    name: identifier.into(),
                    value: v.clone(),
                    pseudonymized: true,
                });
            }
            for pair in v.split(',') {
                if let Some((key, val)) = pair.split_once('=') {
                    if matches!(
                        key,
                        "subscriber_pseudonym"
                            | "identity_pseudonym"
                            | "apn"
                            | "serving_plmn"
                            | "f_teid_iface"
                            | "f_teid"
                            | "ue_ipv4"
                            | "ue_ipv6"
                            | "ebi"
                    ) {
                        identifiers.push(NamedValue {
                            name: key.into(),
                            value: val.into(),
                            pseudonymized: sensitive,
                        });
                    }
                }
            }
        }
        if name.is_none() {
            errors.push(format!(
                "unknown GTPv2-C IE {} preserved by length and SHA-256",
                ie.ie_type
            ));
        }
        elements.push(InformationElement {
            id: Some(ie.ie_type as u16),
            name: name.unwrap_or("Unknown IE").into(),
            length: ie.value.len() as u32,
            value,
            raw_sha256: Some(sha256_hex(&ie.value)),
            status: ie_status,
        });
        for child in &ie.children {
            let (cv, cs, csens, cname) = decode_ie(child, input.pseudonym_key);
            if let Some(v) = &cv {
                for pair in v.split(',') {
                    if let Some((key, val)) = pair.split_once('=') {
                        if matches!(
                            key,
                            "f_teid_iface" | "f_teid" | "ue_ipv4" | "ue_ipv6" | "ebi"
                        ) {
                            identifiers.push(NamedValue {
                                name: format!("bearer_{key}"),
                                value: val.into(),
                                pseudonymized: csens,
                            });
                        }
                    }
                }
            }
            elements.push(InformationElement {
                id: Some(child.ie_type as u16),
                name: cname.unwrap_or("Unknown IE").into(),
                length: child.value.len() as u32,
                value: cv,
                raw_sha256: Some(sha256_hex(&child.value)),
                status: cs,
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
        protocol: Protocol::Gtpv2c,
        message_name: msg.message_name.into(),
        message_type: msg.message_type as u32,
        procedure_code: Some(msg.message_type as u32),
        procedure: None,
        security_state: None,
        source_byte_offset: None,
        source_endpoint: input.source_endpoint.clone(),
        destination_endpoint: input.destination_endpoint.clone(),
        direction: infer_direction(input, msg.message_type),
        session_identifiers: identifiers,
        information_elements: elements,
        decoder_name: "decoder-gtpv2c".into(),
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
    DecoderOutput {
        status,
        events: vec![event],
        errors,
    }
}

fn infer_direction(input: &DecoderInput<'_>, message_type: u8) -> Direction {
    let src = input
        .source_endpoint
        .network_function
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let dst = input
        .destination_endpoint
        .network_function
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    if src.contains("sgw") && dst.contains("pgw") {
        return Direction::Uplink;
    }
    if src.contains("pgw") && dst.contains("sgw") {
        return Direction::Downlink;
    }
    if src.contains("mme") && dst.contains("sgw") {
        return Direction::Uplink;
    }
    if src.contains("sgw") && dst.contains("mme") {
        return Direction::Downlink;
    }
    match message_type {
        32 | 34 | 36 | 170 => Direction::Uplink,
        33 | 35 | 37 | 95 | 99 | 171 => Direction::Downlink,
        _ => Direction::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_psn_32(value: &str) -> bool {
        value.len() == 36
            && value.starts_with("psn-")
            && value[4..].bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }
    use event_schema::{Endpoint, ExactTimestamp, PacketReference};

    fn ie(ie_type: u8, instance: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![ie_type];
        let len = value.len() as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.push(instance & 0x0f);
        out.extend_from_slice(value);
        out
    }

    fn msg(message_type: u8, teid: Option<u32>, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut header = Vec::new();
        let flags = if teid.is_some() { 0x48 } else { 0x40 }; // version 2, T bit optional
        header.push(flags);
        header.push(message_type);
        let total_len = if teid.is_some() { 8 } else { 4 } + body.len();
        header.extend_from_slice(&(total_len as u16).to_be_bytes());
        if let Some(t) = teid {
            header.extend_from_slice(&t.to_be_bytes());
        }
        header.push((seq >> 16) as u8);
        header.push((seq >> 8) as u8);
        header.push(seq as u8);
        header.push(0);
        header.extend_from_slice(body);
        header
    }

    fn fixtures() -> (Vec<PacketReference>, ExactTimestamp) {
        let p = vec![PacketReference {
            rotation_index: None,
            original_segment_name: None,
            source_file: "synthetic.pcap".into(),
            sctp_association: None,
            source_sha256: Some("deadbeef".into()),
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: Some(276),
            sll2_protocol_type: Some(0x0800),
            sll2_reserved: Some(0),
            sll2_interface_index: Some(1),
            sll2_arphrd_type: Some(1),
            sll2_packet_type: Some(0),
            sll2_address_length: Some(6),
            sll2_address: Some("000000000000".into()),
            captured_length: 128,
            original_length: 128,
        }];
        let t = ExactTimestamp {
            seconds: 1,
            nanoseconds: 0,
            raw_ticks: 1_000_000_000,
            resolution_base: 10,
            resolution_exponent: 9,
        };
        (p, t)
    }

    fn input<'a>(
        bytes: &'a [u8],
        p: &'a [PacketReference],
        t: &'a ExactTimestamp,
        key: &'a PseudonymKey,
        src: &'static str,
        dst: &'static str,
    ) -> DecoderInput<'a> {
        DecoderInput {
            capture_id: "cap-syn".into(),
            packet_references: p,
            timestamp: t,
            interface: "S11".into(),
            source_endpoint: Endpoint {
                address: "10.0.0.1".into(),
                port: Some(2123),
                network_function: Some(src.into()),
            },
            destination_endpoint: Endpoint {
                address: "10.0.0.2".into(),
                port: Some(2123),
                network_function: Some(dst.into()),
            },
            payload: bytes,
            raw_payload_reference: "sha256:synthetic".into(),
            pseudonym_key: key,
        }
    }

    #[test]
    fn echo_request_without_teid_and_echo_response_are_recognised() {
        let req = msg(1, None, 1, &ie(3, 0, &[42]));
        let parsed = parse(&req).expect("echo request parses");
        assert_eq!(parsed.message_name, "EchoRequest");
        assert_eq!(parsed.teid, None);
        assert_eq!(parsed.sequence_number, 1);
        assert_eq!(parsed.ies.len(), 1);

        let rsp = msg(2, None, 1, &ie(3, 0, &[42]));
        assert_eq!(parse(&rsp).unwrap().message_name, "EchoResponse");
    }

    #[test]
    fn create_session_request_flags_identities_as_pseudonymised() {
        // Fully synthetic BCD-encoded IMSI/MSISDN/MEI bytes; not real identities.
        let synthetic_imsi = &[0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12];
        let synthetic_msisdn = &[0x00, 0x10, 0x00, 0x00, 0x00, 0x12];
        let synthetic_mei = &[0x30, 0x53, 0x01, 0x80, 0x12, 0x34, 0x56, 0x78];
        let apn_internet = &[8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't'];
        let ambr = &[0x00, 0x00, 0x27, 0x10, 0x00, 0x01, 0x86, 0xa0];
        let serving_plmn = &[0x00, 0xf1, 0x10];
        let ebi = &[5];
        let fteid = &[0x86, 0xaa, 0xbb, 0xcc, 0xdd, 10, 0, 0, 1];
        let mut body = Vec::new();
        body.extend_from_slice(&ie(1, 0, synthetic_imsi));
        body.extend_from_slice(&ie(76, 0, synthetic_msisdn));
        body.extend_from_slice(&ie(75, 0, synthetic_mei));
        body.extend_from_slice(&ie(71, 0, apn_internet));
        body.extend_from_slice(&ie(72, 0, ambr));
        body.extend_from_slice(&ie(83, 0, serving_plmn));
        body.extend_from_slice(&ie(73, 0, ebi));
        body.extend_from_slice(&ie(87, 0, fteid));

        let bytes = msg(32, Some(0), 7, &body);
        let (p, t) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let in_ = input(&bytes, &p, &t, &key, "MME", "SGW");
        let out = Gtpv2cDecoder.decode(&in_);
        assert_eq!(out.events.len(), 1);
        let ev = &out.events[0];
        assert_eq!(ev.message_name, "CreateSessionRequest");
        assert_eq!(ev.direction, Direction::Uplink);
        let imsi = ev
            .session_identifiers
            .iter()
            .find(|v| v.name == "subscriber_pseudonym")
            .expect("imsi identifier");
        assert!(imsi.pseudonymized);
        assert!(imsi.value.starts_with("psn-"));
        // 0.4.0 (lot 3c-1) — MIGRÉ (déclaré) : un identifiant par domaine.
        // Avant (2.7.7), IMSI, MEI et MSISDN convergeaient sous
        // `subscriber_pseudonym` ; désormais seul l'IMSI y est, le MEI sort en
        // `imei_pseudonym` et le MSISDN en `msisdn_pseudonym`.
        let named = |name: &str| ev.session_identifiers.iter().filter(|v| v.name == name && v.pseudonymized).count();
        assert_eq!(
            (named("subscriber_pseudonym"), named("imei_pseudonym"), named("msisdn_pseudonym")),
            (1, 1, 1),
            "IMSI, MEI and MSISDN each under its own identifier"
        );
        let identity_ies: Vec<_> = ev
            .information_elements
            .iter()
            // 0.4.0 (lot 3c-1) — MIGRÉ (déclaré) : MEI et MSISDN sous leur IE de domaine.
            .filter(|ie| matches!(ie.name.as_str(), "subscriber_pseudonym" | "identity_pseudonym" | "imei_pseudonym" | "msisdn_pseudonym"))
            .collect();
        assert_eq!(identity_ies.len(), 3);
        assert!(identity_ies.iter().all(|ie| {
            ie.value.as_deref().map(is_psn_32).unwrap_or(false)
        }));
        let apn = ev
            .session_identifiers
            .iter()
            .find(|v| v.name == "apn")
            .expect("apn identifier");
        assert_eq!(apn.value, "internet");
        assert!(!apn.pseudonymized);
        let plmn = ev
            .session_identifiers
            .iter()
            .find(|v| v.name == "serving_plmn")
            .expect("serving plmn");
        assert_eq!(plmn.value, "001-01");
    }

    /// 0.4.0 (Analyzer 2.67.26, lot 3c-1, cœur OIRAN-POLARIS #14 7643291063,
    /// option B) — liste FERMÉE des noms d'identité par domaine admis dans un
    /// event malgré la liste noire, et seulement sur une valeur pseudonymisée.
    const DOMAIN_PSEUDONYM_NAMES: [&str; 5] =
        ["msisdn_pseudonym", "imei_pseudonym", "imeisv_pseudonym", "s_tmsi_pseudonym", "guti_pseudonym"];

    /// Violations de la liste noire POLARIS dans le JSON d'un event : une
    /// valeur non marquée ou en clair sous un nom de `DOMAIN_PSEUDONYM_NAMES`,
    /// puis toute sous-chaîne interdite une fois retirés ces seuls noms exacts.
    fn blacklist_violations(event: &event_schema::NormalizedEvent) -> Vec<String> {
        let mut violations = Vec::new();
        for id in &event.session_identifiers {
            if DOMAIN_PSEUDONYM_NAMES.contains(&id.name.as_str()) && !(id.pseudonymized && is_psn_32(&id.value)) {
                violations.push(format!("clear value under {}", id.name));
            }
        }
        let mut json = event.to_json().to_ascii_lowercase();
        for name in DOMAIN_PSEUDONYM_NAMES {
            json = json.replace(&format!("\"{name}\""), "\"\"");
        }
        for forbidden in ["imsi", "suci", "guti", "tmsi", "imei", "imeisv", "msisdn", "subscriber_id", "subscriber_identity"] {
            if json.contains(forbidden) {
                violations.push(format!("forbidden substring `{forbidden}`"));
            }
        }
        violations
    }

    #[test]
    fn export_of_a_full_session_contains_no_raw_imsi_imei_or_msisdn() {
        // Build a Create Session Request carrying synthetic BCD-encoded
        // IMSI/IMEI/MSISDN bytes, serialise the normalised event to JSON
        // (the shape the probe writes to oiran_events.jsonl), and assert
        // none of the raw hex digits survive. 2.7.7 pseudonymization must
        // mask the subscriber identity AND emit neither name nor value
        // containing any of the POLARIS blacklist substrings.
        let synthetic_imsi = &[0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12];
        let synthetic_msisdn = &[0x00, 0x10, 0x00, 0x00, 0x00, 0x12];
        let synthetic_mei = &[0x30, 0x53, 0x01, 0x80, 0x12, 0x34, 0x56, 0x78];
        let apn = &[8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't'];
        let serving_plmn = &[0x00, 0xf1, 0x10];
        let ebi = &[5];
        let fteid = &[0x81, 0x00, 0x00, 0x00, 0x05, 10, 10, 10, 10];
        let mut body = Vec::new();
        body.extend_from_slice(&ie(1, 0, synthetic_imsi));
        body.extend_from_slice(&ie(76, 0, synthetic_msisdn));
        body.extend_from_slice(&ie(75, 0, synthetic_mei));
        body.extend_from_slice(&ie(71, 0, apn));
        body.extend_from_slice(&ie(83, 0, serving_plmn));
        body.extend_from_slice(&ie(73, 0, ebi));
        body.extend_from_slice(&ie(87, 0, fteid));
        let bytes = msg(32, Some(0), 7, &body);
        let (p, t) = fixtures();
        let key = PseudonymKey::from_bytes([0xee; 32]);
        let in_ = input(&bytes, &p, &t, &key, "MME", "SGW");
        let out = Gtpv2cDecoder.decode(&in_);
        let event_json = out.events[0].to_json().to_ascii_lowercase();
        // Raw hex representations of the identity bytes must not appear.
        assert!(!event_json.contains("00100000000012"));
        assert!(!event_json.contains("001000000012"));
        assert!(!event_json.contains("30530180"));
        // No POLARIS blacklist substring appears anywhere in the serialised
        // event, not in names, not in values, not in error strings — except,
        // since 0.4.0 (cœur #14 7643291063, option B), the exact names of the
        // closed list `DOMAIN_PSEUDONYM_NAMES` carrying a marked pseudonym.
        assert_eq!(blacklist_violations(&out.events[0]), Vec::<String>::new());
        let named = |name: &str| out.events[0].session_identifiers.iter().filter(|v| v.name == name).count();
        assert_eq!((named("subscriber_pseudonym"), named("imei_pseudonym"), named("msisdn_pseudonym")), (1, 1, 1));
        // The exception is bounded: a CLEAR value under an allowed name is red,
        // and so is any other blacklisted name.
        let mut clear = out.events[0].clone();
        if let Some(id) = clear.session_identifiers.iter_mut().find(|v| v.name == "msisdn_pseudonym") {
            id.value = "0010000012".into();
            id.pseudonymized = false;
        }
        assert!(!blacklist_violations(&clear).is_empty(), "clear value under an allowed name");
        let mut other = out.events[0].clone();
        other.session_identifiers.push(NamedValue { name: "msisdn_raw".into(), value: "psn-x".into(), pseudonymized: true });
        assert!(!blacklist_violations(&other).is_empty(), "name outside the closed list");
        // The pseudonym is present and marked as such.
        assert!(event_json.contains("subscriber_pseudonym"));
        assert!(event_json.contains("identity_pseudonym"));
        assert!(event_json.contains("psn-"));
        assert!(event_json.contains("\"pseudonymized\":true"));
    }

    #[test]
    fn same_imsi_within_one_import_produces_the_same_pseudonym_on_s11_and_s1u() {
        // Correlation within one import: the S11 Create Session Request and
        // a hypothetical second GTPv2-C exchange carrying the same IMSI
        // under the same key must share the exact same pseudonym. This is
        // what allows the Analyzer to stitch the subscriber-level view.
        let synthetic_imsi = &[0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12];
        let apn = &[8, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't'];
        let serving_plmn = &[0x00, 0xf1, 0x10];
        let ebi = &[5];
        let fteid = &[0x81, 0x00, 0x00, 0x00, 0x05, 10, 10, 10, 10];
        let build = |teid: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&ie(1, 0, synthetic_imsi));
            body.extend_from_slice(&ie(71, 0, apn));
            body.extend_from_slice(&ie(83, 0, serving_plmn));
            body.extend_from_slice(&ie(73, 0, ebi));
            body.extend_from_slice(&ie(87, 0, fteid));
            msg(32, Some(teid), 7, &body)
        };
        let (p, t) = fixtures();
        let key = PseudonymKey::from_bytes([0x5c; 32]);
        let first = build(0x1111_1111);
        let second = build(0x2222_2222);
        let first_input = input(&first, &p, &t, &key, "MME", "SGW");
        let second_input = input(&second, &p, &t, &key, "MME", "SGW");
        let subscriber = |out: DecoderOutput| {
            out.events[0]
                .session_identifiers
                .iter()
                .find(|v| v.name == "subscriber_pseudonym")
                .expect("subscriber identifier")
                .value
                .clone()
        };
        assert_eq!(
            subscriber(Gtpv2cDecoder.decode(&first_input)),
            subscriber(Gtpv2cDecoder.decode(&second_input))
        );
    }

    #[test]
    fn create_session_response_decodes_paa_and_fteid() {
        let cause = &[16, 0]; // Request accepted
        let paa = &[0x01, 10, 46, 0, 1];
        let fteid = &[0x81, 0x11, 0x22, 0x33, 0x44, 10, 1, 2, 3];
        let mut body = Vec::new();
        body.extend_from_slice(&ie(2, 0, cause));
        body.extend_from_slice(&ie(79, 0, paa));
        body.extend_from_slice(&ie(87, 0, fteid));
        let bytes = msg(33, Some(0xdeadbeef), 7, &body);
        let (p, t) = fixtures();
        let key = PseudonymKey::from_bytes([0x22; 32]);
        let in_ = input(&bytes, &p, &t, &key, "SGW", "MME");
        let out = Gtpv2cDecoder.decode(&in_);
        let ev = &out.events[0];
        assert_eq!(ev.message_name, "CreateSessionResponse");
        assert_eq!(ev.direction, Direction::Downlink);
        let ue = ev
            .session_identifiers
            .iter()
            .find(|v| v.name == "ue_ipv4")
            .expect("ue_ipv4 identifier");
        // 2.67.23 (lot 3a) — MIGRÉ (déclaré) : pseudonyme du domaine IP de
        // l'UE, jamais l'adresse en clair.
        assert_eq!(Some(ue.value.clone()), event_schema::pseudonym_ip_octets(&key, &[10, 46, 0, 1]));
        assert!(ue.pseudonymized);
        let dotted = [10, 46, 0, 1].map(|octet: u8| octet.to_string()).join(".");
        assert!(ev.information_elements.iter().all(|ie| !ie.value.as_deref().unwrap_or("").contains(&dotted)));
    }

    #[test]
    fn modify_delete_release_bearer_message_names() {
        for (code, name) in [
            (34u8, "ModifyBearerRequest"),
            (35, "ModifyBearerResponse"),
            (36, "DeleteSessionRequest"),
            (37, "DeleteSessionResponse"),
            (95, "CreateBearerRequest"),
            (96, "CreateBearerResponse"),
            (99, "DeleteBearerRequest"),
            (100, "DeleteBearerResponse"),
            (170, "ReleaseAccessBearersRequest"),
            (171, "ReleaseAccessBearersResponse"),
        ] {
            let bytes = msg(code, Some(1), 1, &[]);
            assert_eq!(parse(&bytes).unwrap().message_name, name);
        }
    }

    #[test]
    fn bearer_context_grouped_ie_nested_fteid_is_decoded() {
        let fteid = &[0x81, 0x00, 0x00, 0x00, 0x05, 10, 10, 10, 10];
        let ebi = &[5];
        let mut inner = Vec::new();
        inner.extend_from_slice(&ie(73, 0, ebi));
        inner.extend_from_slice(&ie(87, 0, fteid));
        let body = ie(93, 0, &inner);
        let bytes = msg(32, Some(0), 1, &body);
        let (p, tts) = fixtures();
        let key = PseudonymKey::from_bytes([0x33; 32]);
        let in_ = input(&bytes, &p, &tts, &key, "MME", "SGW");
        let out = Gtpv2cDecoder.decode(&in_);
        let ev = &out.events[0];
        assert!(ev
            .information_elements
            .iter()
            .any(|e| e.name == "Bearer Context"));
        assert!(ev
            .information_elements
            .iter()
            .any(|e| e.name == "F-TEID"));
        assert!(ev.session_identifiers.iter().any(|identifier| {
            identifier.name == "bearer_f_teid" && identifier.value == "0x00000005"
        }));
        assert!(ev.session_identifiers.iter().any(|identifier| {
            identifier.name == "bearer_f_teid_iface" && identifier.value == "1"
        }));
    }

    #[test]
    fn s11_and_s5c_fteids_keep_interface_type_and_normalized_teid() {
        let cases = [
            ("S11", 10u8, 0x0000_7804u32, 1u8, 0x0000_7f6fu32),
            ("S5-C", 7u8, 0x0000_be90u32, 5u8, 0x0000_7f6fu32),
        ];
        for (interface, top_type, top_teid, bearer_type, bearer_teid) in cases {
            let mut top = vec![0x80 | top_type];
            top.extend_from_slice(&top_teid.to_be_bytes());
            top.extend_from_slice(&[192, 0, 2, 1]);
            let mut bearer = vec![0x80 | bearer_type];
            bearer.extend_from_slice(&bearer_teid.to_be_bytes());
            bearer.extend_from_slice(&[192, 0, 2, 2]);
            let mut grouped = Vec::new();
            grouped.extend_from_slice(&ie(73, 0, &[5]));
            grouped.extend_from_slice(&ie(87, 0, &bearer));
            let mut body = ie(87, 0, &top);
            body.extend_from_slice(&ie(93, 0, &grouped));
            let bytes = msg(32, Some(0), 1, &body);
            let (packets, timestamp) = fixtures();
            let key = PseudonymKey::from_bytes([0x44; 32]);
            let mut decoder_input = input(&bytes, &packets, &timestamp, &key, "MME", "SGW");
            decoder_input.interface = interface;
            let output = Gtpv2cDecoder.decode(&decoder_input);
            let identifiers = &output.events[0].session_identifiers;
            for (name, expected) in [
                ("f_teid", format!("0x{top_teid:08x}")),
                ("f_teid_iface", top_type.to_string()),
                ("bearer_f_teid", format!("0x{bearer_teid:08x}")),
                ("bearer_f_teid_iface", bearer_type.to_string()),
            ] {
                assert!(identifiers
                    .iter()
                    .any(|identifier| identifier.name == name && identifier.value == expected));
            }
        }
    }

    #[test]
    fn unknown_ie_is_preserved_by_sha256_and_length() {
        let body = ie(220, 0, &[0xaa, 0xbb]);
        let bytes = msg(32, Some(0), 1, &body);
        let (p, t) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let in_ = input(&bytes, &p, &t, &key, "MME", "SGW");
        let out = Gtpv2cDecoder.decode(&in_);
        let ev = &out.events[0];
        let ie = ev
            .information_elements
            .iter()
            .find(|e| e.id == Some(220))
            .expect("unknown IE preserved");
        assert_eq!(ie.name, "Unknown IE");
        assert_eq!(ie.length, 2);
        assert!(ie.raw_sha256.is_some());
    }

    #[test]
    fn rejects_truncated_header_and_wrong_version() {
        assert!(parse(&[0]).is_err());
        let bad = [0x08, 32, 0, 0, 0, 0, 0, 0];
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn manifest_is_valid_and_declares_gtpv2c() {
        let m = Gtpv2cDecoder.manifest();
        assert_eq!(m.protocol, Protocol::Gtpv2c);
        plugin_runtime::validate_manifest(&m).expect("valid manifest");
    }
}
