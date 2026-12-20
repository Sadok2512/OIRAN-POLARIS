//! Native, bounded 5G and EPS NAS envelope and observed-message decoder.
//! Specification baseline: 3GPP TS 24.501 Release 17 (5G); TS 24.301 (EPS).

use event_schema::{
    pseudonym, pseudonym_subscriber_digits, pseudonym_subscriber_tbcd, sha256_hex,
    subscriber_digits_tbcd, DecodeStatus, InformationElement, NamedValue, PseudonymKey,
    TEMPORARY_IDENTITY_PSEUDO_DOMAIN,
};

pub mod nas_counters;
pub mod nas_crypto;
pub mod nas_keys;

use nas_crypto::{nas_decipher, NasCipher, NasEncKey};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SPECIFICATION: &str = "3GPP TS 24.501 Release 17 + 3GPP TS 24.301";
pub const EPD_5GMM: u8 = 0x7e;
pub const EPD_5GSM: u8 = 0x2e;
pub const EPD_EPS_MM: u8 = 0x07; // low-nibble marker in TS 24.301
pub const EPD_EPS_SM: u8 = 0x02; // low-nibble marker in TS 24.301

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityState {
    Plain,
    IntegrityProtected,
    Ciphered,
    IntegrityProtectedCiphered,
    Unknown,
}

impl SecurityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::IntegrityProtected => "INTEGRITY_PROTECTED",
            Self::Ciphered => "CIPHERED",
            Self::IntegrityProtectedCiphered => "INTEGRITY_PROTECTED_CIPHERED",
            Self::Unknown => "UNKNOWN_SECURITY_STATE",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NasMessage {
    pub epd: u8,
    pub security_header_type: u8,
    pub security_state: SecurityState,
    pub message_type: Option<u8>,
    pub message_name: String,
    pub procedure: String,
    pub pdu_session_id: Option<u8>,
    pub pti: Option<u8>,
    pub cause: Option<u8>,
    pub identifiers: Vec<NamedValue>,
    pub information_elements: Vec<InformationElement>,
    pub status: DecodeStatus,
    pub errors: Vec<String>,
    pub source_offset: usize,
    pub inner: Vec<NasMessage>,
}

pub fn decode(payload: &[u8], pseudonym_key: &PseudonymKey) -> NasMessage {
    decode_at(payload, 0, 0, pseudonym_key)
}

/// 0.5.0 (Analyzer 2.50.0, Sadok OIRAN-POLARIS #13 7438337637 §2) — a NAS
/// security context supplied in memory by the caller: the ciphering
/// algorithm, K_NASenc, the receiver's NAS COUNT overflow estimate
/// (TS 24.501 §4.4.3.1), the NAS bearer (0 for 3GPP access) and the
/// direction (0 uplink, 1 downlink). Holds a borrowed key: no `Debug`.
pub struct NasCipherContext<'a> {
    pub cipher: NasCipher,
    pub key: &'a NasEncKey,
    pub overflow: u16,
    pub bearer: u8,
    pub direction: u8,
}

/// 0.5.0 — decodes a NAS message, deciphering a ciphered payload with the
/// supplied context. The deciphered payload is kept only when it is a
/// valid plain NAS message of the same family (same criterion as the null
/// cipher of 0.4.7); otherwise the message stays « Protected … ». Integrity
/// is not verified (NIA not implemented): the result is PARTIAL.
pub fn decode_deciphered(
    payload: &[u8],
    context: &NasCipherContext<'_>,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    decode_deciphered_with_offset(payload, 0, context, pseudonym_key)
}

/// 0.7.0 (Analyzer 2.52.0) — `decode_deciphered` for a NAS PDU located at
/// `source_offset` in its carrier (NGAP NAS-PDU IE).
pub fn decode_deciphered_with_offset(
    payload: &[u8],
    source_offset: usize,
    context: &NasCipherContext<'_>,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    let mut outer = decode_at(payload, source_offset, 0, pseudonym_key);
    if outer.status != DecodeStatus::EncryptedOrProtected || outer.message_type.is_some() {
        return outer;
    }
    let (offset, fiveg) = match payload.first() {
        Some(&EPD_5GMM) if payload.len() > 7 => (7, true),
        Some(epd) if epd & 0x0f == EPD_EPS_MM && payload.len() > 6 => (6, false),
        _ => return outer,
    };
    let count = (u32::from(context.overflow) << 8) | u32::from(payload[offset - 1]);
    let mut plain = payload[offset..].to_vec();
    nas_decipher(
        context.cipher,
        context.key,
        count,
        context.bearer,
        context.direction,
        &mut plain,
    );
    if null_ciphered_plain(&plain, fiveg) {
        let mut inner = decode_at(&plain, source_offset + offset, 1, pseudonym_key);
        // 0.9.0 (Analyzer 2.58.1, Sadok OIRAN-POLARIS #14 7454846903) — the
        // plain header (EPD, security header 0, known message type) proves
        // the deciphering: a malformed IE behind it is reported on the
        // deciphered message instead of calling the deciphering failed.
        // 0.9.2 — un clair ESM, au contrôle d'en-tête plus faible qu'un EMM,
        // n'est retenu que bien formé.
        if inner.epd & 0x0f == EPD_EPS_SM && inner.status == DecodeStatus::Malformed {
            outer.errors.push(
                "deciphering with the supplied NAS security context did not yield a valid plain NAS message"
                    .into(),
            );
            return outer;
        }
        if inner.status == DecodeStatus::Malformed && inner.message_type.is_some() {
            inner.errors.push(
                "deciphered, but the plain NAS message has a malformed information element".into(),
            );
        }
        if inner.status != DecodeStatus::Malformed || inner.message_type.is_some() {
            let ies = outer
                .information_elements
                .into_iter()
                .filter(|ie| ie.name != "Ciphered NAS payload")
                .collect();
            return ciphered_inner(
                inner,
                outer.security_header_type,
                outer.security_state,
                ies,
                &format!(
                    "deciphered with a supplied NAS security context (NEA{})",
                    context.cipher.identity()
                ),
                "deciphered",
                "NAS integrity was not verified (NIA not implemented); payload deciphered with a supplied NAS security context",
            );
        }
    }
    outer.errors.push(
        "deciphering with the supplied NAS security context did not yield a valid plain NAS message"
            .into(),
    );
    outer
}

pub fn decode_with_offset(
    payload: &[u8],
    source_offset: usize,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    decode_at(payload, source_offset, 0, pseudonym_key)
}

/// 0.10.1 (Analyzer 2.67.52-0, cœur OIRAN-POLARIS #14 7664948242) — toute
/// adresse de terminal portée par un arbre d'IE décodé, NAS en clair ou
/// déchiffré par clé de session, est pseudonymisée au décodage : l'adresse de
/// l'IE « PDU address » (TS 24.501 §9.11.4.10) prend le pseudonyme d'adresse
/// d'UE (`event_schema::pseudonym_ip_octets`, même clé, même domaine que
/// l'UE IP Address PFCP), jamais l'adresse en clair.
fn decode_at(
    payload: &[u8],
    source_offset: usize,
    depth: u8,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    let mut message = decode_at_inner(payload, source_offset, depth, pseudonym_key);
    pseudonymize_pdu_addresses(&mut message, pseudonym_key);
    message
}

fn pseudonymize_pdu_addresses(message: &mut NasMessage, pseudonym_key: &PseudonymKey) {
    for ie in &mut message.information_elements {
        if ie.name != "PDU address" {
            continue;
        }
        if let Some(value) = ie.value.as_mut() {
            *value = value
                .split(',')
                .map(|field| match field.split_once('=') {
                    Some(("address", address)) => match event_schema::pseudonym_ip_text(pseudonym_key, address) {
                        Some(pseudonym) => format!("address={pseudonym}"),
                        None => field.to_owned(),
                    },
                    _ => field.to_owned(),
                })
                .collect::<Vec<_>>()
                .join(",");
        }
    }
    for inner in &mut message.inner {
        pseudonymize_pdu_addresses(inner, pseudonym_key);
    }
}

fn decode_at_inner(
    payload: &[u8],
    source_offset: usize,
    depth: u8,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    if depth > 4 {
        return malformed(
            payload,
            source_offset,
            "NAS container nesting limit exceeded",
        );
    }
    let Some(&epd) = payload.first() else {
        return malformed(payload, source_offset, "NAS payload is empty");
    };
    match epd {
        EPD_5GMM => decode_5gmm(payload, source_offset, depth, pseudonym_key),
        EPD_5GSM => decode_5gsm(payload, source_offset),
        _ if epd & 0x0f == EPD_EPS_MM => decode_eps_mm(payload, source_offset, depth, pseudonym_key),
        _ if epd & 0x0f == EPD_EPS_SM => decode_eps_sm(payload, source_offset),
        _ => NasMessage {
            epd,
            security_header_type: 0,
            security_state: SecurityState::Unknown,
            message_type: None,
            message_name: "Unsupported NAS protocol discriminator".into(),
            procedure: "UNKNOWN".into(),
            pdu_session_id: None,
            pti: None,
            cause: None,
            identifiers: vec![nv(
                "extended_protocol_discriminator",
                format!("0x{epd:02x}"),
            )],
            information_elements: preserved(
                payload,
                "Unsupported NAS payload",
                DecodeStatus::Unsupported,
            ),
            status: DecodeStatus::Unsupported,
            errors: vec![format!(
                "unsupported NAS extended protocol discriminator 0x{epd:02x}"
            )],
            source_offset,
            inner: Vec::new(),
        },
    }
}

fn decode_5gmm(
    payload: &[u8],
    source_offset: usize,
    depth: u8,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    if payload.len() < 2 {
        return malformed(payload, source_offset, "5GMM security header is truncated");
    }
    let security_header_type = payload[1] & 0x0f;
    let security_state = match security_header_type {
        0 => SecurityState::Plain,
        1 | 3 => SecurityState::IntegrityProtected,
        2 | 4 => SecurityState::IntegrityProtectedCiphered,
        _ => SecurityState::Unknown,
    };
    if security_header_type != 0 {
        if payload.len() < 7 {
            return malformed(
                payload,
                source_offset,
                "protected 5GMM envelope is truncated",
            );
        }
        let mut ies = vec![ie(
            "NAS message authentication code",
            &payload[2..6],
            None,
            DecodeStatus::Decoded,
        )];
        ies.push(ie(
            "Sequence number",
            &payload[6..7],
            Some(payload[6].to_string()),
            DecodeStatus::Decoded,
        ));
        // 0.4.7 (Analyzer 2.49.0, Sadok OIRAN-POLARIS #13 7438337637 §1) —
        // chiffrement nul (5G-EA0) : la charge est un 5GMM en clair valide.
        if matches!(security_header_type, 2 | 4) && null_ciphered_plain(&payload[7..], true) {
            let inner = decode_at(&payload[7..], source_offset + 7, depth + 1, pseudonym_key);
            if inner.status != DecodeStatus::Malformed {
                return null_ciphered_inner(inner, security_header_type, security_state, ies);
            }
        }
        if matches!(security_header_type, 2 | 4) {
            ies.push(ie(
                "Ciphered NAS payload",
                &payload[7..],
                None,
                DecodeStatus::EncryptedOrProtected,
            ));
            return NasMessage {
                epd: EPD_5GMM,
                security_header_type,
                security_state,
                message_type: None,
                message_name: "Protected 5GMM message".into(),
                procedure: "PROTECTED_NAS".into(),
                pdu_session_id: None,
                pti: None,
                cause: None,
                identifiers: vec![nv("security_header_type", security_header_type.to_string())],
                information_elements: ies,
                status: DecodeStatus::EncryptedOrProtected,
                errors: vec!["inner NAS payload not decoded: ciphering context and integrity verification are unavailable".into()],
                source_offset,
                inner: Vec::new(),
            };
        }
        let mut inner = decode_at(&payload[7..], source_offset + 7, depth + 1, pseudonym_key);
        inner.security_header_type = security_header_type;
        inner.security_state = security_state;
        inner.information_elements.splice(0..0, ies);
        inner.errors.push(
            "NAS integrity was not verified because no authorized security context was supplied"
                .into(),
        );
        if inner.status == DecodeStatus::Decoded {
            inner.status = DecodeStatus::Partial;
        }
        return inner;
    }
    if payload.len() < 3 {
        return malformed(payload, source_offset, "plain 5GMM header is truncated");
    }
    let mt = payload[2];
    let (name, procedure) = mm_name(mt);
    let mut msg = NasMessage {
        epd: EPD_5GMM,
        security_header_type,
        security_state,
        message_type: Some(mt),
        message_name: name.into(),
        procedure: procedure.into(),
        pdu_session_id: None,
        pti: None,
        cause: None,
        identifiers: vec![nv("extended_protocol_discriminator", "0x7e")],
        information_elements: Vec::new(),
        status: if name.starts_with("Unknown") {
            DecodeStatus::Unsupported
        } else {
            DecodeStatus::Decoded
        },
        errors: Vec::new(),
        source_offset,
        inner: Vec::new(),
    };
    parse_5gmm_body(&mut msg, payload, depth, pseudonym_key);
    msg
}

fn parse_5gmm_body(
    msg: &mut NasMessage,
    payload: &[u8],
    depth: u8,
    pseudonym_key: &PseudonymKey,
) {
    let mt = msg.message_type.unwrap_or_default();
    match mt {
        0x41 => {
            if payload.len() < 6 {
                return mark_truncated(msg, "Registration Request mandatory fields");
            }
            msg.information_elements.push(ie(
                "5GS registration type / ngKSI",
                &payload[3..4],
                Some(format!(
                    "registration_type={},ngksi={}",
                    payload[3] & 0x07,
                    payload[3] >> 4
                )),
                DecodeStatus::Decoded,
            ));
            let len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            if 6 + len > payload.len() {
                return mark_truncated(msg, "5GS Mobile Context");
            }
            let identity = &payload[6..6 + len];
            if identity.first().is_some_and(|byte| byte & 0x07 == 2) {
                attach_temporary_identity(msg, identity, pseudonym_key);
            } else {
                let pseudo = pseudonym_5gs_mobile_identity(pseudonym_key, identity);
                msg.information_elements.push(ie(
                    "identity_pseudonym",
                    identity,
                    Some(pseudo.clone()),
                    DecodeStatus::Decoded,
                ));
                msg.identifiers.push(NamedValue {
                    name: "subscriber_pseudonym".into(),
                    value: pseudo,
                    pseudonymized: true,
                });
            }
            parse_optional_tlvs(msg, &payload[6 + len..], 6 + len);
        }
        // 0.4.6 (Analyzer 2.48.0, CLAUDE1 OIRAN-POLARIS #13 7435817580) — le
        // Service Reject 5GMM est 0x4d (TS 24.501 table 9.7.1 ; `tshark`
        // nas_5gs.mm.message_type 77), pas 0x4e.
        0x44 | 0x4d | 0x59 => {
            if payload.len() < 4 {
                return mark_truncated(msg, "mandatory 5GMM cause");
            }
            msg.cause = Some(payload[3]);
            msg.identifiers
                .push(nv("5gmm_cause", payload[3].to_string()));
            msg.information_elements.push(ie(
                "5GMM cause",
                &payload[3..4],
                Some(payload[3].to_string()),
                DecodeStatus::Decoded,
            ));
            parse_optional_tlvs(msg, &payload[4..], 4);
        }
        0x56 => {
            if payload.len() < 5 {
                return mark_truncated(msg, "Authentication Request mandatory fields");
            }
            msg.information_elements.push(ie(
                "ngKSI",
                &payload[3..4],
                Some((payload[3] & 0x07).to_string()),
                DecodeStatus::Decoded,
            ));
            let len = payload[4] as usize;
            if 5 + len > payload.len() {
                return mark_truncated(msg, "ABBA");
            }
            msg.information_elements.push(ie(
                "ABBA",
                &payload[5..5 + len],
                None,
                DecodeStatus::Decoded,
            ));
            parse_optional_tlvs(msg, &payload[5 + len..], 5 + len);
        }
        0x5d => {
            // TS 24.501 §8.2.25 Security Mode Command: mandatory fields are
            // Selected NAS security algorithms (V, 1), ngKSI + spare half-octet
            // (V, 1) and Replayed UE security capabilities (LV, 3-9).
            if payload.len() < 6 {
                return mark_truncated(msg, "Security Mode Command mandatory fields");
            }
            msg.information_elements.push(ie(
                "Selected NAS security algorithms",
                &payload[3..4],
                Some(format!(
                    "ciphering=0x{:x},integrity=0x{:x}",
                    payload[3] >> 4,
                    payload[3] & 0x0f
                )),
                DecodeStatus::Decoded,
            ));
            msg.information_elements.push(ie(
                "ngKSI",
                &payload[4..5],
                Some((payload[4] & 0x07).to_string()),
                DecodeStatus::Decoded,
            ));
            let replayed_len = payload[5] as usize;
            if 6 + replayed_len > payload.len() {
                return mark_truncated(msg, "Replayed UE security capabilities");
            }
            msg.information_elements.push(ie(
                "Replayed UE security capabilities",
                &payload[6..6 + replayed_len],
                decode_ue_security_capability(&payload[6..6 + replayed_len]),
                DecodeStatus::Decoded,
            ));
            parse_optional_tlvs(msg, &payload[6 + replayed_len..], 6 + replayed_len);
        }
        0x42 => {
            if let Some(identity) = find_tlv_e(&payload[3..], 0x77) {
                attach_temporary_identity(msg, identity, pseudonym_key);
            }
            parse_optional_tlvs(msg, &payload[3..], 3)
        }
        // 2.30.0 (relecture CLAUDE1 7390749737) — 0x58 Authentication Reject
        // n'a que des IE optionnelles (EAP 0x78) : elles sont lues, plus de
        // corps non analysé avec empreinte.
        0x57 | 0x58 | 0x5e | 0x5f | 0x43 | 0x45 | 0x46 | 0x47 | 0x48 | 0x4c | 0x4e | 0x54
        | 0x55 | 0x5b | 0x5c => parse_optional_tlvs(msg, &payload[3..], 3),
        // 0x5a Authentication Result : ngKSI, puis EAP obligatoire en LV-E
        // (TS 24.501 §8.2.5), nommé, sans valeur ni empreinte.
        0x5a => {
            if payload.len() < 6 {
                return mark_truncated(msg, "Authentication Result mandatory fields");
            }
            let len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            if 6 + len > payload.len() {
                return mark_truncated(msg, "Authentication Result EAP message");
            }
            msg.information_elements.push(InformationElement {
                id: None,
                name: "ngKSI".into(),
                length: 1,
                value: Some((payload[3] & 0x0f).to_string()),
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            });
            msg.information_elements.push(InformationElement {
                id: Some(0x78),
                name: "EAP message".into(),
                length: len as u32,
                value: None,
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            });
            parse_optional_tlvs(msg, &payload[6 + len..], 6 + len);
        }
        0x67 | 0x68 => {
            if payload.len() < 6 {
                return mark_truncated(msg, "NAS transport payload container header");
            }
            let container_type = payload[3] & 0x0f;
            let len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            if 6 + len > payload.len() {
                return mark_truncated(msg, "NAS transport payload container");
            }
            msg.information_elements.push(ie(
                "Payload container type",
                &payload[3..4],
                Some(container_type.to_string()),
                DecodeStatus::Decoded,
            ));
            msg.information_elements.push(ie(
                "Payload container",
                &payload[6..6 + len],
                None,
                DecodeStatus::Decoded,
            ));
            if container_type == 1 {
                msg.inner.push(decode_at(
                    &payload[6..6 + len],
                    msg.source_offset + 6,
                    depth + 1,
                    pseudonym_key,
                ));
            }
            parse_optional_tlvs(msg, &payload[6 + len..], 6 + len);
        }
        _ => {
            if payload.len() > 3 {
                msg.information_elements.extend(preserved(
                    &payload[3..],
                    "Unparsed 5GMM body",
                    DecodeStatus::Unsupported,
                ));
                if msg.status == DecodeStatus::Decoded {
                    msg.status = DecodeStatus::Partial;
                }
            }
        }
    }
}

/// 2.15.1 (ANR1 #10, règle Sadok 2026-11-14) — SUPI en clair
/// extrait d'un 5GS mobile identity IE de type SUCI
/// (`type=1`) avec **null protection scheme**
/// (`protectionScheme=0`). Retourne `Some(<15 chars de
/// chiffres décimaux>)` uniquement si :
///   - `value.len() >= 9`,
///   - octet 0 bits 0-2 == 1 (SUCI),
///   - octet 6 bits 0-3 == 0 (null scheme),
///   - les nibbles MCC+MNC sont décimaux ou filler,
///   - le MSIN est un TBCD décodable.
/// Dans tous les autres cas (SUCI chiffré par un
/// protectionScheme ≠ 0, 5G-GUTI, IMEI, etc.) retourne `None` :
/// la règle Sadok n'autorise pas l'exposition clear-text de
/// ces kinds. Helper public destiné à alimenter
/// `IdentityObservation::cleartext` **côté ingestion
/// opérateur** uniquement. Ne doit jamais être logué.
pub fn decode_suci_null_scheme_supi(value: &[u8]) -> Option<String> {
    if value.len() < 9 || value[0] & 0x07 != 1 || value[6] & 0x0f != 0 {
        return None;
    }
    let mut digits: Vec<u8> = Vec::with_capacity(15);
    for nibble in [
        value[1] & 0x0f,
        value[1] >> 4,
        value[2] & 0x0f,
        value[3] & 0x0f,
        value[3] >> 4,
        value[2] >> 4,
    ] {
        if nibble <= 9 {
            digits.push(b'0' + nibble);
        } else if nibble != 0x0f {
            return None;
        }
    }
    let msin = subscriber_digits_tbcd(&value[8..], false)?;
    digits.extend(msin);
    String::from_utf8(digits).ok()
}

/// 2.15.1 (ANR1 #10, règle Sadok 2026-11-14) — IMSI EPS en
/// clair extrait d'un EPS mobile identity IE de type IMSI
/// (`type=1`, TS 24.301 §9.9.3.12). Pour tous les autres
/// types — IMEI (2), IMEISV (3), TMSI (4), GUTI (6), … —
/// retourne `None` : la règle Sadok n'autorise que SUPI
/// null-scheme + IMSI EPS en clair dans l'UI auth. Helper
/// public destiné à alimenter `IdentityObservation::cleartext`
/// côté ingestion opérateur uniquement.
pub fn decode_imsi_eps(value: &[u8]) -> Option<String> {
    let first = *value.first()?;
    if first & 0x07 != 1 {
        return None;
    }
    let digits = subscriber_digits_tbcd(value, true)?;
    String::from_utf8(digits).ok()
}

fn pseudonym_5gs_mobile_identity(key: &PseudonymKey, value: &[u8]) -> String {
    // TS 24.501 5GS mobile identity, SUCI with null protection scheme:
    // canonical IMSI = MCC || MNC || MSIN. Routing indicator, scheme id and
    // public-key id are representation metadata and are never hashed.
    if let Some(supi) = decode_suci_null_scheme_supi(value) {
        return pseudonym_subscriber_digits(key, supi.as_bytes());
    }
    pseudonym(key, "nas-5gs-mobile-identity", value)
}

fn decode_5gsm(payload: &[u8], source_offset: usize) -> NasMessage {
    if payload.len() < 4 {
        return malformed(payload, source_offset, "5GSM header is truncated");
    }
    let pdu = payload[1];
    let pti = payload[2];
    let mt = payload[3];
    let (name, procedure) = sm_name(mt);
    let mut msg = NasMessage {
        epd: EPD_5GSM,
        security_header_type: 0,
        security_state: SecurityState::Plain,
        message_type: Some(mt),
        message_name: name.into(),
        procedure: procedure.into(),
        pdu_session_id: Some(pdu),
        pti: Some(pti),
        cause: None,
        identifiers: vec![
            nv("pdu_session_id", pdu.to_string()),
            nv("pti", pti.to_string()),
        ],
        information_elements: Vec::new(),
        status: if name.starts_with("Unknown") {
            DecodeStatus::Unsupported
        } else {
            DecodeStatus::Decoded
        },
        errors: Vec::new(),
        source_offset,
        inner: Vec::new(),
    };
    match mt {
        0xc1 => {
            if payload.len() < 6 {
                mark_truncated(&mut msg, "PDU Session Establishment Request integrity rate");
                return msg;
            }
            msg.information_elements.push(ie(
                "Integrity protection maximum data rate",
                &payload[4..6],
                None,
                DecodeStatus::Decoded,
            ));
            parse_optional_tlvs(&mut msg, &payload[6..], 6);
        }
        0xc2 => {
            if payload.len() < 7 {
                mark_truncated(
                    &mut msg,
                    "PDU Session Establishment Accept mandatory fields",
                );
                return msg;
            }
            msg.information_elements.push(ie(
                "Selected SSC mode / PDU session type",
                &payload[4..5],
                Some(format!(
                    "ssc_mode={},pdu_session_type={}",
                    (payload[4] >> 4) & 0x07,
                    payload[4] & 0x07
                )),
                DecodeStatus::Decoded,
            ));
            let qos_len = u16::from_be_bytes([payload[5], payload[6]]) as usize;
            if 7 + qos_len > payload.len() {
                mark_truncated(&mut msg, "Authorized QoS rules");
                return msg;
            }
            msg.information_elements.push(ie(
                "Authorized QoS rules",
                &payload[7..7 + qos_len],
                None,
                DecodeStatus::Partial,
            ));
            // 2.30.0 (D1, audit CLAUDE1 7390436282) — TS 24.501 §8.3.2.1 :
            // le Session-AMBR obligatoire (LV) suit les règles de QoS ; les
            // IE optionnelles ne commencent qu'après lui.
            let ambr_at = 7 + qos_len;
            let Some(&ambr_len) = payload.get(ambr_at) else {
                mark_truncated(&mut msg, "Session AMBR");
                return msg;
            };
            let ambr_end = ambr_at + 1 + ambr_len as usize;
            if ambr_end > payload.len() {
                mark_truncated(&mut msg, "Session AMBR");
                return msg;
            }
            let ambr = &payload[ambr_at + 1..ambr_end];
            let decoded = decode_session_ambr(ambr);
            let status = if decoded.is_some() {
                DecodeStatus::Decoded
            } else {
                DecodeStatus::Partial
            };
            msg.information_elements
                .push(ie("Session AMBR", ambr, decoded, status));
            parse_optional_tlvs(&mut msg, &payload[ambr_end..], ambr_end);
        }
        0xc3 | 0xc7 | 0xcb | 0xd2 | 0xd4 | 0xd6 => {
            if payload.len() < 5 {
                mark_truncated(&mut msg, "mandatory 5GSM cause");
                return msg;
            }
            msg.cause = Some(payload[4]);
            msg.identifiers
                .push(nv("5gsm_cause", payload[4].to_string()));
            msg.information_elements.push(ie(
                "5GSM cause",
                &payload[4..5],
                Some(payload[4].to_string()),
                DecodeStatus::Decoded,
            ));
            parse_optional_tlvs(&mut msg, &payload[5..], 5);
        }
        _ => parse_optional_tlvs(&mut msg, &payload[4..], 4),
    }
    msg
}

fn parse_optional_tlvs(msg: &mut NasMessage, bytes: &[u8], base: usize) {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let octet = bytes[pos];
        if octet & 0x80 != 0 {
            msg.information_elements.push(ie(
                &format!("Type 1 IEI 0x{:x}", octet >> 4),
                &bytes[pos..pos + 1],
                Some((octet & 0x0f).to_string()),
                DecodeStatus::Decoded,
            ));
            pos += 1;
            continue;
        }
        // Type 3 RAND has a one-octet IEI and a fixed 16-octet value.
        if octet == 0x21 {
            if pos + 17 > bytes.len() {
                mark_truncated(msg, "RAND");
                return;
            }
            msg.information_elements.push(InformationElement {
                id: Some(0x21),
                name: "RAND".into(),
                length: 16,
                value: None,
                raw_sha256: Some(sha256_hex(&bytes[pos + 1..pos + 17])),
                status: DecodeStatus::Decoded,
            });
            pos += 17;
            continue;
        }
        if pos + 2 > bytes.len() {
            mark_truncated(msg, &format!("optional IE header at offset {}", base + pos));
            return;
        }
        // 2.30.0 (relecture CLAUDE1 7390606842) — UL/DL NAS Transport :
        // PDU session ID (0x12) et Old PDU session ID (0x59) sont des TV de
        // 2 octets (TS 24.501 §8.2.10, §8.2.11), pas des TLV.
        if msg.epd == 0x7e
            && matches!(msg.message_type, Some(0x67 | 0x68))
            && (matches!(octet, 0x12 | 0x59) || (msg.message_type == Some(0x68) && octet == 0x58))
        {
            msg.information_elements.push(InformationElement {
                id: Some(u16::from(octet)),
                name: match octet {
                    0x12 => "PDU session ID".into(),
                    0x58 => "5GMM cause".into(),
                    _ => "Old PDU session ID".into(),
                },
                length: 1,
                value: Some(bytes[pos + 1].to_string()),
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            });
            pos += 2;
            continue;
        }
        let iei = octet;
        let (header, len) = if is_tlv_e(msg.epd, iei) {
            if pos + 3 > bytes.len() {
                mark_truncated(msg, "TLV-E length");
                return;
            }
            (
                3usize,
                u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize,
            )
        } else {
            (2usize, bytes[pos + 1] as usize)
        };
        if pos + header + len > bytes.len() {
            mark_truncated(msg, &format!("optional IE 0x{iei:02x}"));
            return;
        }
        let value = &bytes[pos + header..pos + header + len];
        // 2.30.0 (D3) — un IEI n'a de sens que dans sa famille : 0x25 est le
        // DNN en 5GSM, mais « Allowed PDU session status » en 5GMM.
        let family_ok = match msg.epd {
            0x2e => !matches!(iei, 0x2e | 0x36 | 0x20 | 0x2d | 0x30),
            // L'UL NAS Transport (0x67) porte l'S-NSSAI et le DNN de
            // l'établissement de session (TS 24.501 §8.2.10.1).
            0x7e if msg.message_type == Some(0x67) => !matches!(iei, 0x29 | 0x2a | 0x59),
            0x7e => !matches!(iei, 0x22 | 0x25 | 0x29 | 0x2a | 0x59),
            _ => true,
        };
        let (name, decoded, status) = match iei {
            _ if !family_ok => ("Unknown optional IE", None, DecodeStatus::Unsupported),
            0x25 => ("DNN", decode_dnn(value), DecodeStatus::Decoded),
            0x22 => ("S-NSSAI", decode_snssai(value), DecodeStatus::Decoded),
            0x59 => (
                "5GSM cause",
                value.first().map(u8::to_string),
                DecodeStatus::Decoded,
            ),
            0x29 => (
                "PDU address",
                decode_pdu_address(value),
                DecodeStatus::Partial,
            ),
            0x2a => {
                let decoded = decode_session_ambr(value);
                let status = if decoded.is_some() {
                    DecodeStatus::Decoded
                } else {
                    DecodeStatus::Partial
                };
                ("Session AMBR", decoded, status)
            }
            // 2.30.0 (relecture CLAUDE1, (c)) — l'EAP (EAP-AKA' porte RAND et
            // AUTN) est nommé, sans valeur : la garde d'empreinte de l'API le
            // reconnaît. En EPS, 0x78 est l'ESM message container.
            0x78 if matches!(msg.epd, 0x7e | 0x2e) => ("EAP message", None, DecodeStatus::Decoded),
            0x2e => (
                "UE security capability",
                decode_ue_security_capability(value),
                DecodeStatus::Decoded,
            ),
            0x36 => (
                "Additional 5G security information",
                decode_additional_5g_security_information(value),
                DecodeStatus::Decoded,
            ),
            0x21 => ("RAND", None, DecodeStatus::Decoded),
            0x20 => ("AUTN", None, DecodeStatus::Decoded),
            0x2d => (
                "Authentication response parameter",
                None,
                DecodeStatus::Decoded,
            ),
            0x30 => (
                "Authentication failure parameter",
                None,
                DecodeStatus::Decoded,
            ),
            _ => ("Unknown optional IE", None, DecodeStatus::Unsupported),
        };
        if iei == 0x25 && family_ok {
            if let Some(ref dnn) = decoded {
                msg.identifiers.push(nv("dnn", dnn.clone()));
            }
        }
        if iei == 0x59 && family_ok && msg.cause.is_none() {
            msg.cause = value.first().copied();
            if let Some(cause) = msg.cause {
                msg.identifiers.push(nv("5gsm_cause", cause.to_string()));
            }
        }
        if iei == 0x22 && family_ok {
            if let Some(ref snssai) = decoded {
                msg.identifiers.push(nv("s_nssai", snssai.clone()));
            }
        }
        msg.information_elements.push(InformationElement {
            id: Some(iei as u16),
            name: name.into(),
            length: value.len() as u32,
            value: decoded,
            raw_sha256: Some(sha256_hex(value)),
            status: status.clone(),
        });
        if status == DecodeStatus::Unsupported && msg.status == DecodeStatus::Decoded {
            msg.status = DecodeStatus::Partial;
        }
        pos += header + len;
    }
}

fn find_tlv(bytes: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos + 2 <= bytes.len() {
        let iei = bytes[pos];
        if iei & 0x80 != 0 { pos += 1; continue; }
        let len = bytes[pos + 1] as usize;
        if pos + 2 + len > bytes.len() { return None; }
        if iei == wanted { return Some(&bytes[pos + 2..pos + 2 + len]); }
        pos += 2 + len;
    }
    None
}

/// 2.30.0 (D2) — format TLV-E (longueur sur 2 octets). En 5GS, les IEI
/// 0x70 à 0x7f sont TLV-E (EPS NAS message container 0x70, NAS message
/// container 0x71, LADN indication 0x74, Additional GUTI 0x77, EAP 0x78,
/// QoS flow descriptions 0x79, Payload container 0x7b…). En EPS, la liste
/// connue avant 2.30.0 est gardée.
fn is_tlv_e(epd: u8, iei: u8) -> bool {
    if matches!(epd, 0x7e | 0x2e) {
        (0x70..=0x7f).contains(&iei)
    } else {
        matches!(iei, 0x7b | 0x78 | 0x79)
    }
}

/// 2.30.0 (D1) — Session-AMBR (TS 24.501 §9.11.4.14) : unité, débit DL sur
/// 2 octets, unité, débit UL sur 2 octets. Unité n (1..=25) : 1, 4, 16, 64
/// ou 256 × 1000^((n-1)/5) kbit/s. Hors table ou débordement : `None`.
fn decode_session_ambr(value: &[u8]) -> Option<String> {
    let [dl_unit, dl_hi, dl_lo, ul_unit, ul_hi, ul_lo] = value else {
        return None;
    };
    let rate = |unit: u8, hi: u8, lo: u8| -> Option<u64> {
        if !(1..=25).contains(&unit) {
            return None;
        }
        let step = u64::from(unit - 1);
        let base = [1u64, 4, 16, 64, 256][(step % 5) as usize];
        let kbps = base.checked_mul(1000u64.checked_pow((step / 5) as u32)?)?;
        u64::from(u16::from_be_bytes([hi, lo]))
            .checked_mul(kbps)?
            .checked_mul(1000)
    };
    Some(format!(
        "downlink_bps={},uplink_bps={}",
        rate(*dl_unit, *dl_hi, *dl_lo)?,
        rate(*ul_unit, *ul_hi, *ul_lo)?
    ))
}

fn find_tlv_e(bytes: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos + 3 <= bytes.len() {
        let iei = bytes[pos];
        if iei & 0x80 != 0 { pos += 1; continue; }
        let extended = is_tlv_e(0x7e, iei);
        let (header, len) = if extended {
            (3, u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize)
        } else {
            (2, bytes[pos + 1] as usize)
        };
        if pos + header + len > bytes.len() { return None; }
        if iei == wanted { return Some(&bytes[pos + header..pos + header + len]); }
        pos += header + len;
    }
    None
}

fn temporary_identity_pseudonym(key: &PseudonymKey, value: &[u8]) -> String {
    // EPS GUTI and 5G-GUTI both end in the temporary component. Using its
    // canonical five-byte form makes GUTI assignment and S-TMSI presentation
    // comparable without publishing the identity.
    let canonical = value.get(value.len().saturating_sub(5)..).unwrap_or(value);
    pseudonym(key, TEMPORARY_IDENTITY_PSEUDO_DOMAIN, canonical)
}

fn attach_temporary_identity(msg: &mut NasMessage, value: &[u8], key: &PseudonymKey) {
    let pseudo = temporary_identity_pseudonym(key, value);
    msg.information_elements.push(InformationElement {
        id: None,
        name: "temporary_identity_pseudonym".into(),
        length: value.len() as u32,
        value: Some(pseudo.clone()),
        raw_sha256: Some(sha256_hex(value)),
        status: DecodeStatus::Decoded,
    });
    msg.identifiers.push(NamedValue { name: "tmsi_pseudonym".into(), value: pseudo, pseudonymized: true });
}

fn decode_dnn(value: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut labels = Vec::new();
    while pos < value.len() {
        let len = *value.get(pos)? as usize;
        pos += 1;
        let label = value.get(pos..pos + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
        labels.push(String::from_utf8(label.to_vec()).ok()?);
        pos += len;
    }
    Some(labels.join("."))
}

fn decode_snssai(value: &[u8]) -> Option<String> {
    match value {
        [sst] => Some(format!("sst={sst}")),
        [sst, sd @ ..] if sd.len() == 3 => Some(format!(
            "sst={sst},sd={:02x}{:02x}{:02x}",
            sd[0], sd[1], sd[2]
        )),
        _ => None,
    }
}

fn decode_pdu_address(value: &[u8]) -> Option<String> {
    match value {
        [kind, a, b, c, d] => Some(format!("type={},address={a}.{b}.{c}.{d}", kind & 0x07)),
        _ => None,
    }
}

/// Decode UE security capability (TS 24.501 §9.11.3.54): first two octets are the 5G
/// NR encryption/integrity algorithm bitmaps; additional pairs encode EPS algorithms.
fn decode_ue_security_capability(value: &[u8]) -> Option<String> {
    if value.len() < 2 {
        return None;
    }
    let mut parts = vec![
        format!("nr_encryption=0x{:02x}", value[0]),
        format!("nr_integrity=0x{:02x}", value[1]),
    ];
    if value.len() >= 4 {
        parts.push(format!("eutra_encryption=0x{:02x}", value[2]));
        parts.push(format!("eutra_integrity=0x{:02x}", value[3]));
    }
    Some(parts.join(","))
}

/// Decode Additional 5G security information (TS 24.501 §9.11.3.12). Single octet
/// carrying RINMR (bit 1) and HDP (bit 2); upper bits are spare.
fn decode_additional_5g_security_information(value: &[u8]) -> Option<String> {
    let byte = *value.first()?;
    Some(format!(
        "rinmr={},hdp={}",
        (byte & 0x02) >> 1,
        (byte & 0x04) >> 2
    ))
}

/// Decode EPS UE network capability (TS 24.301 §9.9.3.34). Mandatory bytes 0..=1
/// carry EEA/EIA algorithm bitmaps; additional bytes carry UMTS and GPRS capability
/// bytes which are reported only as length-preserved provenance when present.
fn decode_eps_ue_network_capability(value: &[u8]) -> Option<String> {
    if value.len() < 2 {
        return None;
    }
    let mut parts = vec![
        format!("eea=0x{:02x}", value[0]),
        format!("eia=0x{:02x}", value[1]),
    ];
    if value.len() >= 3 {
        parts.push(format!("uea=0x{:02x}", value[2]));
    }
    if value.len() >= 4 {
        parts.push(format!("uia=0x{:02x}", value[3]));
    }
    if value.len() >= 5 {
        parts.push(format!("gea=0x{:02x}", value[4]));
    }
    Some(parts.join(","))
}

/// 0.10.0 (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — messages
/// 5GMM (TS 24.501 §9.7.1) décodés `(type, nom, procédure)`, lus par la fonction de nom
/// ET par le catalogue de l'Analyzer.
pub const MM_5GS_MESSAGES: &[(u8, &str, &str)] = &[
    (0x41, "Registration Request", "REGISTRATION"),
    (0x42, "Registration Accept", "REGISTRATION"),
    (0x43, "Registration Complete", "REGISTRATION"),
    (0x44, "Registration Reject", "REGISTRATION"),
    (0x45, "Deregistration Request", "DEREGISTRATION"),
    (0x47, "Deregistration Request", "DEREGISTRATION"),
    (0x46, "Deregistration Accept", "DEREGISTRATION"),
    (0x48, "Deregistration Accept", "DEREGISTRATION"),
    (0x4c, "Service Request", "SERVICE"),
    // 0.4.6 (CLAUDE1 OIRAN-POLARIS #13 7435817580) — TS 24.501 table
    // 9.7.1 (`tshark` nas_5gs.mm.message_type 77, 78) : 0x4d Service
    // Reject, 0x4e Service Accept. Jusqu'à 0.4.5, les deux étaient
    // inversés.
    (0x4d, "Service Reject", "SERVICE"),
    (0x4e, "Service Accept", "SERVICE"),
    (0x54, "Configuration Update Command", "CONFIGURATION_UPDATE"),
    (0x55, "Configuration Update Complete", "CONFIGURATION_UPDATE"),
    (0x56, "Authentication Request", "AUTHENTICATION"),
    (0x57, "Authentication Response", "AUTHENTICATION"),
    // 2.30.0 — TS 24.501 table 9.7.1 : 0x58 reject, 0x5a result (inversés avant).
    (0x58, "Authentication Reject", "AUTHENTICATION"),
    (0x59, "Authentication Failure", "AUTHENTICATION"),
    (0x5a, "Authentication Result", "AUTHENTICATION"),
    (0x5b, "Identity Request", "IDENTITY"),
    (0x5c, "Identity Response", "IDENTITY"),
    (0x5d, "Security Mode Command", "SECURITY_MODE"),
    (0x5e, "Security Mode Complete", "SECURITY_MODE"),
    (0x5f, "Security Mode Reject", "SECURITY_MODE"),
    (0x64, "5GMM Status", "STATUS"),
    (0x65, "Notification", "NOTIFICATION"),
    (0x66, "Notification Response", "NOTIFICATION"),
    (0x67, "UL NAS Transport", "NAS_TRANSPORT"),
    (0x68, "DL NAS Transport", "NAS_TRANSPORT"),
];

pub fn mm_name(mt: u8) -> (&'static str, &'static str) {
    // 2.14.9 (ANR1 #10) : table 5GMM auditée contre TS 24.501
    // §9.7.1 Table 9.7.1.1. Entrées ajoutées en 2.14.9 :
    // 0x58 Authentication Result, 0x5A Authentication Reject,
    // 0x64 5GMM Status, 0x65 Notification, 0x66 Notification
    // Response. Les autres entrées sont inchangées (0x41-0x5F déjà
    // couvertes conformément à la spec).
    MM_5GS_MESSAGES
        .iter()
        .find(|(known, _, _)| *known == mt)
        .map(|(_, name, procedure)| (*name, *procedure))
        .unwrap_or(("Unknown 5GMM message", "UNKNOWN"))
}

/// 2.14.9 (ANR1 #10) — nom 5GSM depuis `message_type` TS 24.501 §9.11.
/// Exposé pub pour que le patcher à la lecture ait la même source de
/// vérité que l'ingestion.
pub fn sm_name_5g(mt: u8) -> (&'static str, &'static str) {
    sm_name(mt)
}

/// 0.10.0 (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — messages
/// 5GSM (TS 24.501 §9.7.2) décodés `(type, nom, procédure)`, lus par la fonction de nom
/// ET par le catalogue de l'Analyzer.
pub const SM_5GS_MESSAGES: &[(u8, &str, &str)] = &[
    (0xc1, "PDU Session Establishment Request", "PDU_SESSION_ESTABLISHMENT"),
    (0xc2, "PDU Session Establishment Accept", "PDU_SESSION_ESTABLISHMENT"),
    (0xc3, "PDU Session Establishment Reject", "PDU_SESSION_ESTABLISHMENT"),
    (0xc5, "PDU Session Authentication Command", "PDU_SESSION_AUTHENTICATION"),
    (0xc6, "PDU Session Authentication Complete", "PDU_SESSION_AUTHENTICATION"),
    (0xc7, "PDU Session Authentication Result", "PDU_SESSION_AUTHENTICATION"),
    (0xc9, "PDU Session Modification Request", "PDU_SESSION_MODIFICATION"),
    (0xca, "PDU Session Modification Reject", "PDU_SESSION_MODIFICATION"),
    (0xcb, "PDU Session Modification Command", "PDU_SESSION_MODIFICATION"),
    (0xcc, "PDU Session Modification Complete", "PDU_SESSION_MODIFICATION"),
    (0xcd, "PDU Session Modification Command Reject", "PDU_SESSION_MODIFICATION"),
    (0xd1, "PDU Session Release Request", "PDU_SESSION_RELEASE"),
    (0xd2, "PDU Session Release Reject", "PDU_SESSION_RELEASE"),
    (0xd3, "PDU Session Release Command", "PDU_SESSION_RELEASE"),
    (0xd4, "PDU Session Release Complete", "PDU_SESSION_RELEASE"),
    (0xd6, "5GSM Status", "PDU_SESSION_STATUS"),
];

fn sm_name(mt: u8) -> (&'static str, &'static str) {
    SM_5GS_MESSAGES
        .iter()
        .find(|(known, _, _)| *known == mt)
        .map(|(_, name, procedure)| (*name, *procedure))
        .unwrap_or(("Unknown 5GSM message", "UNKNOWN"))
}

fn nv(name: &str, value: impl Into<String>) -> NamedValue {
    NamedValue {
        name: name.into(),
        value: value.into(),
        pseudonymized: false,
    }
}
/// 0.4.7 (Analyzer 2.49.0, Sadok OIRAN-POLARIS #13 7438337637 §1) — sous
/// un en-tête de sécurité « chiffré » (2 ou 4), la charge est-elle un message
/// NAS en clair valide ? C'est le cas du chiffrement nul (5G-EA0, 128-EEA0) ;
/// même règle que `tshark` `nas-5gs.null_decipher` / `nas-eps.null_decipher`
/// (« try to detect and decode … when the NAS ciphering algorithm is NULL »).
/// 5GMM : EPD 0x7e, en-tête de sécurité 0, type connu ; EMM : octet 0x07
/// (PD EMM, en-tête 0), type connu. Une charge chiffrée par NEA1-3 n'a cette
/// forme que par hasard : en 5G ≈ 1 sur 65 536 pour les deux premiers
/// octets, puis un type connu et un décodage sans erreur de structure ; en
/// EPS un seul octet fixe, ≈ 1 sur 2 000 avec un type connu (CLAUDE1
/// 7438403617, rectification de l'annonce 2.49.0).
///
/// 0.6.0 (Analyzer 2.51.0, CLAUDE1 7438403617) — the messages without any
/// information element must end right after their type: 5GMM
/// Deregistration Accept (0x46, 0x48) and Configuration Update Complete
/// (0x55); EMM Detach Accept (0x46), TAU Complete (0x4a) and GUTI
/// Reallocation Complete (0x51). A real ciphertext longer than the header
/// that happens to start with one of these types is not presumed plain.
fn null_ciphered_plain(inner: &[u8], fiveg: bool) -> bool {
    if fiveg {
        inner.len() >= 3
            && inner[0] == EPD_5GMM
            && inner[1] == 0x00
            && !mm_name(inner[2]).0.starts_with("Unknown")
            && (inner.len() == 3 || !matches!(inner[2], 0x46 | 0x48 | 0x55))
    } else {
        let emm = inner.len() >= 2
            && inner[0] == 0x07
            && !mm_eps_name(inner[1]).0.starts_with("Unknown")
            && (inner.len() == 2 || !matches!(inner[1], 0x46 | 0x4a | 0x51));
        emm || eps_sm_plain(inner)
    }
}

/// 0.9.2 (Analyzer 2.58.3, Sadok OIRAN-POLARIS #14 7464719033 §2 ; lecture
/// CLAUDE2 7457869049) — un ESM sous en-tête de sécurité EMM (ESM
/// Information Request / Response d'un attachement) : PD 2, identité de
/// bearer 0 ou 5 à 15 (TS 24.301 §9.3.2, 1 à 4 réservées), type ESM connu.
/// Jusqu'en 0.9.1, seul un EMM était accepté comme clair, et l'ESM
/// correctement déchiffré était déclaré « did not yield ».
fn eps_sm_plain(inner: &[u8]) -> bool {
    inner.len() >= 3
        && inner[0] & 0x0f == EPD_EPS_SM
        && !matches!(inner[0] >> 4, 1..=4)
        && !sm_eps_name(inner[2]).0.starts_with("Unknown")
}

/// 0.4.7 — le message en clair lu sous un en-tête chiffré, marqué : état de
/// sécurité d'origine, IE « NAS ciphering » = chiffrement nul présumé,
/// intégrité non vérifiée, statut partiel.
fn null_ciphered_inner(
    inner: NasMessage,
    security_header_type: u8,
    security_state: SecurityState,
    ies: Vec<InformationElement>,
) -> NasMessage {
    ciphered_inner(
        inner,
        security_header_type,
        security_state,
        ies,
        "null cipher presumed (5G-EA0 / 128-EEA0): the protected payload is a valid plain NAS message",
        "null-presumed",
        "NAS integrity was not verified because no authorized security context was supplied; null ciphering presumed from a valid plain payload",
    )
}

/// 0.5.0 — the inner message of a ciphered envelope, read either as a null
/// cipher (0.4.7) or deciphered with a supplied context.
fn ciphered_inner(
    mut inner: NasMessage,
    security_header_type: u8,
    security_state: SecurityState,
    mut ies: Vec<InformationElement>,
    how: &str,
    tag: &str,
    error: &str,
) -> NasMessage {
    inner.security_header_type = security_header_type;
    inner.security_state = security_state;
    ies.push(ie(
        "NAS ciphering",
        &[],
        Some(how.into()),
        DecodeStatus::Decoded,
    ));
    inner.information_elements.splice(0..0, ies);
    inner.identifiers.push(nv("nas_ciphering", tag));
    inner.errors.push(error.into());
    if inner.status == DecodeStatus::Decoded {
        inner.status = DecodeStatus::Partial;
    }
    inner
}

fn ie(name: &str, raw: &[u8], value: Option<String>, status: DecodeStatus) -> InformationElement {
    InformationElement {
        id: None,
        name: name.into(),
        length: raw.len() as u32,
        value,
        raw_sha256: Some(sha256_hex(raw)),
        status,
    }
}
fn preserved(raw: &[u8], name: &str, status: DecodeStatus) -> Vec<InformationElement> {
    vec![ie(name, raw, None, status)]
}
fn mark_truncated(msg: &mut NasMessage, what: &str) {
    msg.status = DecodeStatus::Malformed;
    msg.errors.push(format!("truncated {what}"));
}
fn malformed(raw: &[u8], source_offset: usize, error: &str) -> NasMessage {
    NasMessage {
        epd: raw.first().copied().unwrap_or(0),
        security_header_type: 0,
        security_state: SecurityState::Unknown,
        message_type: None,
        message_name: "Malformed NAS message".into(),
        procedure: "UNKNOWN".into(),
        pdu_session_id: None,
        pti: None,
        cause: None,
        identifiers: Vec::new(),
        information_elements: preserved(raw, "Malformed NAS payload", DecodeStatus::Malformed),
        status: DecodeStatus::Malformed,
        errors: vec![error.into()],
        source_offset,
        inner: Vec::new(),
    }
}

fn decode_eps_mm(
    payload: &[u8],
    source_offset: usize,
    depth: u8,
    pseudonym_key: &PseudonymKey,
) -> NasMessage {
    if payload.len() < 2 {
        return malformed(payload, source_offset, "EPS EMM header is truncated");
    }
    let security_header_type = payload[0] >> 4;
    let security_state = match security_header_type {
        0 => SecurityState::Plain,
        1 | 3 => SecurityState::IntegrityProtected,
        2 | 4 => SecurityState::IntegrityProtectedCiphered,
        12 => SecurityState::Plain, // Service Request short form
        _ => SecurityState::Unknown,
    };
    if security_header_type == 12 {
        // Service Request short form (TS 24.301 §9.3.1a): plain-text message.
        return NasMessage {
            epd: EPD_EPS_MM,
            security_header_type,
            security_state,
            message_type: Some(0x4e),
            message_name: "EPS Service Request".into(),
            procedure: "EPS_SERVICE_REQUEST".into(),
            pdu_session_id: None,
            pti: None,
            cause: None,
            identifiers: vec![nv("extended_protocol_discriminator", "0x07")],
            information_elements: preserved(
                payload,
                "EPS Service Request body",
                DecodeStatus::Decoded,
            ),
            status: DecodeStatus::Decoded,
            errors: Vec::new(),
            source_offset,
            inner: Vec::new(),
        };
    }
    if security_header_type != 0 {
        if payload.len() < 7 {
            return malformed(
                payload,
                source_offset,
                "protected EPS EMM envelope is truncated",
            );
        }
        let mut ies = vec![ie(
            "NAS message authentication code",
            &payload[1..5],
            None,
            DecodeStatus::Decoded,
        )];
        ies.push(ie(
            "Sequence number",
            &payload[5..6],
            Some(payload[5].to_string()),
            DecodeStatus::Decoded,
        ));
        // 0.4.7 — chiffrement nul (EEA0) : la charge est un EMM en clair valide.
        if matches!(security_header_type, 2 | 4) && null_ciphered_plain(&payload[6..], false) {
            let inner = decode_at(&payload[6..], source_offset + 6, depth + 1, pseudonym_key);
            if inner.status != DecodeStatus::Malformed {
                return null_ciphered_inner(inner, security_header_type, security_state, ies);
            }
        }
        if matches!(security_header_type, 2 | 4) {
            ies.push(ie(
                "Ciphered NAS payload",
                &payload[6..],
                None,
                DecodeStatus::EncryptedOrProtected,
            ));
            return NasMessage {
                epd: EPD_EPS_MM,
                security_header_type,
                security_state,
                message_type: None,
                message_name: "Protected EPS EMM message".into(),
                procedure: "PROTECTED_NAS".into(),
                pdu_session_id: None,
                pti: None,
                cause: None,
                identifiers: vec![nv("security_header_type", security_header_type.to_string())],
                information_elements: ies,
                status: DecodeStatus::EncryptedOrProtected,
                errors: vec!["inner EPS NAS payload not decoded: ciphering context and integrity verification are unavailable".into()],
                source_offset,
                inner: Vec::new(),
            };
        }
        let mut inner = decode_at(&payload[6..], source_offset + 6, depth + 1, pseudonym_key);
        inner.security_header_type = security_header_type;
        inner.security_state = security_state;
        inner.information_elements.splice(0..0, ies);
        inner.errors.push(
            "NAS integrity was not verified because no authorized security context was supplied"
                .into(),
        );
        if inner.status == DecodeStatus::Decoded {
            inner.status = DecodeStatus::Partial;
        }
        return inner;
    }
    // Plain EPS EMM: byte 0 = PD, byte 1 = message type.
    let mt = payload[1];
    let (name, procedure) = mm_eps_name(mt);
    let mut msg = NasMessage {
        epd: EPD_EPS_MM,
        security_header_type,
        security_state,
        message_type: Some(mt),
        message_name: name.into(),
        procedure: procedure.into(),
        pdu_session_id: None,
        pti: None,
        cause: None,
        identifiers: vec![nv("extended_protocol_discriminator", "0x07")],
        information_elements: Vec::new(),
        status: if name.starts_with("Unknown") {
            DecodeStatus::Unsupported
        } else {
            DecodeStatus::Decoded
        },
        errors: Vec::new(),
        source_offset,
        inner: Vec::new(),
    };
    parse_eps_mm_body(&mut msg, payload, pseudonym_key);
    msg
}

fn parse_eps_mm_body(msg: &mut NasMessage, payload: &[u8], pseudonym_key: &PseudonymKey) {
    // payload[0] = PD byte, payload[1] = message type.
    let body = &payload[2..];
    match msg.message_type.unwrap_or_default() {
        0x44 | 0x4b | 0x4e => {
            // 0.4.5 — Attach Reject, Tracking Area Update Reject, Service
            // Reject : EMM cause (V, 1 octet) en tête du corps (TS 24.301
            // §8.2.3, §8.2.28, §8.2.24 ; valeurs §9.9.3.9).
            let Some(&cause) = body.first() else {
                return mark_truncated(msg, "mandatory EMM cause");
            };
            msg.cause = Some(cause);
            msg.identifiers.push(nv("emm_cause", cause.to_string()));
            msg.information_elements.push(ie(
                "EMM cause",
                &body[0..1],
                Some(cause.to_string()),
                DecodeStatus::Decoded,
            ));
        }
        0x41 => {
            // Attach Request: EPS attach type/NAS-KSI (1 byte), EPS mobile identity LV.
            if body.len() < 2 {
                return mark_truncated(msg, "Attach Request mandatory fields");
            }
            msg.information_elements.push(ie(
                "EPS attach type / NAS key set identifier",
                &body[0..1],
                Some(format!(
                    "attach_type={},nas_ksi={}",
                    body[0] & 0x07,
                    body[0] >> 4
                )),
                DecodeStatus::Decoded,
            ));
            let len = body[1] as usize;
            if 2 + len > body.len() {
                return mark_truncated(msg, "EPS Mobile Context");
            }
            attach_eps_mobile_identity(msg, &body[2..2 + len], pseudonym_key);
        }
        0x42 => {
            // Attach Accept: result, T3412, TAI list LV, ESM container LV-E,
            // then optional TLVs. GUTI (0x50) is an assignment.
            if body.len() < 5 { return mark_truncated(msg, "Attach Accept mandatory fields"); }
            let tai_end = 3usize.saturating_add(body[2] as usize);
            if tai_end + 2 > body.len() { return mark_truncated(msg, "Attach Accept TAI list"); }
            let esm_len = u16::from_be_bytes([body[tai_end], body[tai_end + 1]]) as usize;
            let optional = tai_end + 2 + esm_len;
            if optional > body.len() { return mark_truncated(msg, "Attach Accept ESM container"); }
            if let Some(identity) = find_tlv(&body[optional..], 0x50) {
                attach_temporary_identity(msg, identity, pseudonym_key);
            }
        }
        0x48 => {
            // TAU Request: EPS update type/NAS-KSI (1 byte), old GUTI LV.
            if body.len() < 2 {
                return mark_truncated(msg, "TAU Request mandatory fields");
            }
            msg.information_elements.push(ie(
                "EPS update type / NAS key set identifier",
                &body[0..1],
                Some(format!(
                    "update_type={},nas_ksi={}",
                    body[0] & 0x07,
                    body[0] >> 4
                )),
                DecodeStatus::Decoded,
            ));
            let len = body[1] as usize;
            if 2 + len > body.len() {
                return mark_truncated(msg, "Old EPS Context");
            }
            attach_eps_mobile_identity(msg, &body[2..2 + len], pseudonym_key);
        }
        0x49 => {
            if body.is_empty() { return mark_truncated(msg, "TAU Accept mandatory fields"); }
            if let Some(identity) = find_tlv(&body[1..], 0x50) {
                attach_temporary_identity(msg, identity, pseudonym_key);
            }
        }
        0x50 => {
            let Some(&len) = body.first() else { return mark_truncated(msg, "GUTI Reallocation Command"); };
            let len = len as usize;
            if 1 + len > body.len() { return mark_truncated(msg, "GUTI Reallocation Command identity"); }
            attach_temporary_identity(msg, &body[1..1 + len], pseudonym_key);
        }
        0x45 => {
            // Detach Request: Detach type (1 byte), EPS mobile identity LV.
            if body.len() < 2 {
                return mark_truncated(msg, "Detach Request mandatory fields");
            }
            msg.information_elements.push(ie(
                "Detach type / NAS key set identifier",
                &body[0..1],
                Some(format!(
                    "detach_type={},nas_ksi={}",
                    body[0] & 0x07,
                    body[0] >> 4
                )),
                DecodeStatus::Decoded,
            ));
            let len = body[1] as usize;
            if 2 + len > body.len() {
                return mark_truncated(msg, "EPS Mobile Context");
            }
            attach_eps_mobile_identity(msg, &body[2..2 + len], pseudonym_key);
        }
        0x56 => {
            // Identity Response (0.6.0: 0x56, TS 24.301 Table 9.8.1): Mobile
            // identity LV (variable).
            if body.is_empty() {
                return mark_truncated(msg, "Identity Response body");
            }
            let len = body[0] as usize;
            if 1 + len > body.len() {
                return mark_truncated(msg, "Mobile identity");
            }
            attach_eps_mobile_identity(msg, &body[1..1 + len], pseudonym_key);
        }
        0x52 => {
            // Authentication Request: NAS-KSI (1), RAND (16), AUTN LV.
            if body.len() < 1 + 16 + 1 {
                return mark_truncated(msg, "Authentication Request body");
            }
            msg.information_elements.push(ie(
                "RAND",
                &body[1..17],
                Some(format!("rand_sha256={}", sha256_hex(&body[1..17]))),
                DecodeStatus::Decoded,
            ));
            let autn_len = body[17] as usize;
            if 18 + autn_len > body.len() {
                return mark_truncated(msg, "AUTN");
            }
            msg.information_elements.push(ie(
                "AUTN",
                &body[18..18 + autn_len],
                Some(format!(
                    "autn_sha256={}",
                    sha256_hex(&body[18..18 + autn_len])
                )),
                DecodeStatus::Decoded,
            ));
        }
        0x5d => {
            // TS 24.301 §8.5 Security Mode Command: Selected NAS security algorithms (V, 1),
            // NAS key set identifier + spare half octet (V, 1), Replayed UE security
            // capabilities (LV, 3-6). Optional TLVs follow at variable positions.
            if body.len() < 3 {
                return mark_truncated(msg, "EPS Security Mode Command mandatory fields");
            }
            let selected = body[0];
            msg.information_elements.push(ie(
                "Selected NAS security algorithms",
                &body[0..1],
                Some(format!(
                    "ciphering=EEA{},integrity=EIA{}",
                    (selected >> 4) & 0x07,
                    selected & 0x07
                )),
                DecodeStatus::Decoded,
            ));
            let ksi = body[1];
            msg.information_elements.push(ie(
                "NAS key set identifier",
                &body[1..2],
                Some(format!(
                    "nas_ksi={},tsc={}",
                    ksi & 0x07,
                    (ksi >> 3) & 0x01
                )),
                DecodeStatus::Decoded,
            ));
            let replayed_len = body[2] as usize;
            if 3 + replayed_len > body.len() {
                return mark_truncated(msg, "Replayed UE security capabilities");
            }
            let replayed = &body[3..3 + replayed_len];
            msg.information_elements.push(ie(
                "Replayed UE security capabilities",
                replayed,
                decode_eps_ue_network_capability(replayed),
                DecodeStatus::Decoded,
            ));
            let trailing = &body[3 + replayed_len..];
            if !trailing.is_empty() {
                msg.information_elements.push(ie(
                    "EPS Security Mode Command optional IEs",
                    trailing,
                    Some(format!("body_sha256={}", sha256_hex(trailing))),
                    DecodeStatus::Partial,
                ));
                if msg.status == DecodeStatus::Decoded {
                    msg.status = DecodeStatus::Partial;
                }
            }
        }
        _ => {
            msg.information_elements.push(ie(
                "EPS EMM body",
                body,
                Some(format!("body_sha256={}", sha256_hex(body))),
                if msg.status == DecodeStatus::Decoded {
                    DecodeStatus::Partial
                } else {
                    msg.status.clone()
                },
            ));
            if msg.status == DecodeStatus::Decoded {
                msg.status = DecodeStatus::Partial;
            }
        }
    }
}

fn attach_eps_mobile_identity(
    msg: &mut NasMessage,
    value: &[u8],
    pseudonym_key: &PseudonymKey,
) {
    // The mobile-type code goes out as a numeric tag only. The 3GPP mnemonics
    // ("IMSI"/"IMEI"/"IMEISV"/"GUTI") would both leak the identity nature and
    // trip the POLARIS finalizer's privacy allowlist, so we export the TS
    // 24.301 §9.9.3.12 type code numerically and let the Analyzer resolve
    // the meaning out-of-band.
    let identity_type_code = value.first().map(|b| b & 0x07).unwrap_or(0);
    if identity_type_code == 6 {
        attach_temporary_identity(msg, value, pseudonym_key);
        msg.identifiers.push(NamedValue { name: "eps_mobile_type_code".into(), value: identity_type_code.to_string(), pseudonymized: false });
        return;
    }
    let pseudo = if identity_type_code == 1 {
        pseudonym_subscriber_tbcd(pseudonym_key, value, true)
    } else {
        pseudonym(pseudonym_key, "nas-eps-mobile-identity", value)
    };
    msg.information_elements.push(InformationElement {
        id: None,
        name: "identity_pseudonym".into(),
        length: value.len() as u32,
        value: Some(pseudo.clone()),
        raw_sha256: Some(sha256_hex(value)),
        status: DecodeStatus::Decoded,
    });
    if identity_type_code == 1 {
        msg.identifiers.push(NamedValue {
            name: "subscriber_pseudonym".into(),
            value: pseudo,
            pseudonymized: true,
        });
    }
    msg.identifiers.push(NamedValue {
        name: "eps_mobile_type_code".into(),
        value: identity_type_code.to_string(),
        pseudonymized: false,
    });
}

fn decode_eps_sm(payload: &[u8], source_offset: usize) -> NasMessage {
    if payload.len() < 3 {
        return malformed(payload, source_offset, "EPS ESM header is truncated");
    }
    let ebi = payload[0] >> 4;
    let pti = payload[1];
    let mt = payload[2];
    let (name, procedure) = sm_eps_name(mt);
    let body = &payload[3..];
    let mut msg = NasMessage {
        epd: EPD_EPS_SM,
        security_header_type: 0,
        security_state: SecurityState::Plain,
        message_type: Some(mt),
        message_name: name.into(),
        procedure: procedure.into(),
        pdu_session_id: Some(ebi),
        pti: Some(pti),
        cause: None,
        identifiers: vec![
            nv("extended_protocol_discriminator", "0x02"),
            nv("eps_bearer_identity", ebi.to_string()),
            nv("procedure_transaction_identity", pti.to_string()),
        ],
        information_elements: vec![ie(
            "EPS ESM body",
            body,
            Some(format!("body_sha256={}", sha256_hex(body))),
            DecodeStatus::Decoded,
        )],
        status: if name.starts_with("Unknown") {
            DecodeStatus::Unsupported
        } else {
            DecodeStatus::Decoded
        },
        errors: Vec::new(),
        source_offset,
        inner: Vec::new(),
    };
    // 0.4.5 (Analyzer 2.46.0) — ESM cause (V, 1 octet) en tête du corps des
    // refus, de la désactivation de bearer et de l'ESM Status (TS 24.301
    // §8.3 ; valeurs §9.9.4.4).
    if matches!(mt, 0xc3 | 0xc7 | 0xcb | 0xcd | 0xd1 | 0xd3 | 0xd5 | 0xd7 | 0xe8) {
        if let Some(&cause) = body.first() {
            msg.cause = Some(cause);
            msg.identifiers.push(nv("esm_cause", cause.to_string()));
            msg.information_elements.push(ie(
                "ESM cause",
                &body[0..1],
                Some(cause.to_string()),
                DecodeStatus::Decoded,
            ));
        }
    }
    // For PDN Connectivity Request (0xd0), extract PDN type (half octet in body[0]).
    if mt == 0xd0 && !body.is_empty() {
        let pdn_type = body[0] & 0x0f;
        msg.identifiers.push(nv(
            "pdn_type",
            match pdn_type {
                1 => "ipv4",
                2 => "ipv6",
                3 => "ipv4v6",
                _ => "unknown",
            },
        ));
    }
    msg
}

/// 0.10.0 (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — messages
/// EMM (TS 24.301 §9.8.1) décodés `(type, nom, procédure)`, lus par la fonction de nom
/// ET par le catalogue de l'Analyzer.
pub const EMM_MESSAGES: &[(u8, &str, &str)] = &[
    (0x41, "Attach Request", "EPS_ATTACH"),
    (0x42, "Attach Accept", "EPS_ATTACH"),
    (0x43, "Attach Complete", "EPS_ATTACH"),
    (0x44, "Attach Reject", "EPS_ATTACH"),
    (0x45, "Detach Request", "EPS_DETACH"),
    (0x46, "Detach Accept", "EPS_DETACH"),
    (0x48, "Tracking Area Update Request", "EPS_TAU"),
    (0x49, "Tracking Area Update Accept", "EPS_TAU"),
    (0x4a, "Tracking Area Update Complete", "EPS_TAU"),
    (0x4b, "Tracking Area Update Reject", "EPS_TAU"),
    (0x4c, "Extended Service Request", "EPS_SERVICE_REQUEST"),
    // 0.4.5 (Analyzer 2.46.0, CLAUDE2 OIRAN-POLARIS #13 7429207322) —
    // TS 24.301 Table 9.8.1 (`tshark -G values`, nas_eps.nas_msg_emm_type
    // 77, 78, 79) : 0x4d Control plane service request, 0x4e Service
    // reject, 0x4f Service accept. Jusqu'à 0.4.4, 0x4d était nommé
    // « Service Reject » et 0x4e « EPS Service Request ». Le Service
    // Request court (en-tête de sécurité 12) garde son nom « EPS Service
    // Request ».
    (0x4d, "Control Plane Service Request", "EPS_SERVICE_REQUEST"),
    (0x4e, "Service Reject", "EPS_SERVICE_REQUEST"),
    (0x4f, "Service Accept", "EPS_SERVICE_REQUEST"),
    (0x50, "GUTI Reallocation Command", "EPS_GUTI_REALLOCATION"),
    (0x51, "GUTI Reallocation Complete", "EPS_GUTI_REALLOCATION"),
    (0x52, "Authentication Request", "EPS_AUTHENTICATION"),
    (0x53, "Authentication Response", "EPS_AUTHENTICATION"),
    (0x54, "Authentication Reject", "EPS_AUTHENTICATION"),
    // 0.6.0 (Analyzer 2.51.0) — TS 24.301 Table 9.8.1 (Wireshark
    // `nas_msg_emm_strings`) : 0x55 Identity request, 0x56 Identity
    // response, 0x5c Authentication failure ; 0x57 n'existe pas. Jusqu'à
    // 0.5.0, 0x55 était nommé « Authentication Failure », 0x56 « Identity
    // Request », 0x57 « Identity Response », et 0x5c était inconnu.
    (0x55, "Identity Request", "EPS_IDENTITY"),
    (0x56, "Identity Response", "EPS_IDENTITY"),
    (0x5c, "Authentication Failure", "EPS_AUTHENTICATION"),
    // TS 24.301 §9.8.1 Table 9.8.1.1 : les codes 0x5D / 0x5E / 0x5F
    // sont réservés aux messages Security Mode Command / Complete / Reject
    // dans cet ordre. La table pré-2.14.4 décalait les trois d'un cran
    // (0x5C erronément étiqueté « Security Mode Command »), ce qui faisait
    // apparaître le msg04 de la capture lab (pkt 26, security_header_type
    // = 3, nas_msg_emm_type = 0x5D) en « Security Mode Complete » au lieu
    // de « Security Mode Command ». Cf. ANR2 ladder écart 2.
    (0x5d, "Security Mode Command", "EPS_SECURITY_MODE"),
    (0x5e, "Security Mode Complete", "EPS_SECURITY_MODE"),
    (0x5f, "Security Mode Reject", "EPS_SECURITY_MODE"),
    (0x60, "EMM Status", "EPS_EMM_STATUS"),
    (0x61, "EMM Information", "EPS_EMM_INFORMATION"),
    (0x62, "Downlink NAS Transport", "EPS_NAS_TRANSPORT"),
    (0x63, "Uplink NAS Transport", "EPS_NAS_TRANSPORT"),
    (0x64, "CS Service Notification", "EPS_CS_SERVICE_NOTIFICATION"),
    (0x68, "Downlink Generic NAS Transport", "EPS_GENERIC_NAS_TRANSPORT"),
    (0x69, "Uplink Generic NAS Transport", "EPS_GENERIC_NAS_TRANSPORT"),
];

pub fn mm_eps_name(mt: u8) -> (&'static str, &'static str) {
    EMM_MESSAGES
        .iter()
        .find(|(known, _, _)| *known == mt)
        .map(|(_, name, procedure)| (*name, *procedure))
        .unwrap_or(("Unknown EPS EMM message", "UNKNOWN"))
}

/// 0.10.0 (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — messages
/// ESM (TS 24.301 §9.8.2) décodés `(type, nom, procédure)`, lus par la fonction de nom
/// ET par le catalogue de l'Analyzer.
pub const ESM_MESSAGES: &[(u8, &str, &str)] = &[
    (0xc1, "Activate Default EPS Bearer Context Request", "EPS_DEFAULT_BEARER_ACTIVATE"),
    (0xc2, "Activate Default EPS Bearer Context Accept", "EPS_DEFAULT_BEARER_ACTIVATE"),
    (0xc3, "Activate Default EPS Bearer Context Reject", "EPS_DEFAULT_BEARER_ACTIVATE"),
    (0xc5, "Activate Dedicated EPS Bearer Context Request", "EPS_DEDICATED_BEARER_ACTIVATE"),
    (0xc6, "Activate Dedicated EPS Bearer Context Accept", "EPS_DEDICATED_BEARER_ACTIVATE"),
    (0xc7, "Activate Dedicated EPS Bearer Context Reject", "EPS_DEDICATED_BEARER_ACTIVATE"),
    (0xc9, "Modify EPS Bearer Context Request", "EPS_BEARER_MODIFY"),
    (0xca, "Modify EPS Bearer Context Accept", "EPS_BEARER_MODIFY"),
    (0xcb, "Modify EPS Bearer Context Reject", "EPS_BEARER_MODIFY"),
    (0xcd, "Deactivate EPS Bearer Context Request", "EPS_BEARER_DEACTIVATE"),
    (0xce, "Deactivate EPS Bearer Context Accept", "EPS_BEARER_DEACTIVATE"),
    (0xd0, "PDN Connectivity Request", "EPS_PDN_CONNECTIVITY"),
    (0xd1, "PDN Connectivity Reject", "EPS_PDN_CONNECTIVITY"),
    (0xd2, "PDN Disconnect Request", "EPS_PDN_DISCONNECT"),
    (0xd3, "PDN Disconnect Reject", "EPS_PDN_DISCONNECT"),
    (0xd9, "ESM Information Request", "EPS_ESM_INFO"),
    (0xda, "ESM Information Response", "EPS_ESM_INFO"),
    (0xdb, "Notification", "EPS_ESM_NOTIFICATION"),
    (0xe8, "ESM Status", "EPS_ESM_STATUS"),
];

fn sm_eps_name(mt: u8) -> (&'static str, &'static str) {
    ESM_MESSAGES
        .iter()
        .find(|(known, _, _)| *known == mt)
        .map(|(_, name, procedure)| (*name, *procedure))
        .unwrap_or(("Unknown EPS ESM message", "UNKNOWN"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_psn_32(value: &str) -> bool {
        value.len() == 36
            && value.starts_with("psn-")
            && value[4..].bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }

    fn test_key() -> PseudonymKey {
        PseudonymKey::from_bytes([0xcc; 32])
    }

    fn decode(payload: &[u8]) -> NasMessage {
        super::decode(payload, &test_key())
    }

    #[test]
    fn dispatches_observed_plain_5gmm() {
        let r = decode(&hex("7e00446f"));
        assert_eq!(r.message_name, "Registration Reject");
        assert_eq!(r.cause, Some(111));
        assert_eq!(r.security_state, SecurityState::Plain);
    }

    /// 0.4.7 (Analyzer 2.49.0) — la charge de l'ancien vecteur
    /// (`7e0043`, Registration Complete en clair) est désormais lue comme un
    /// chiffrement nul (`null_ciphered_nas_is_decoded_0_4_7`) ; une vraie
    /// charge chiffrée reste refusée.
    #[test]
    fn classifies_protected_and_refuses_ciphertext() {
        let r = decode(&hex("7e021122334401a35f11"));
        assert_eq!(r.security_state, SecurityState::IntegrityProtectedCiphered);
        assert_eq!(r.status, DecodeStatus::EncryptedOrProtected);
        assert!(r.message_type.is_none());
    }

    #[test]
    fn parses_integrity_only_inner_without_claiming_verification() {
        let r = decode(&hex("7e0111223344017e0043"));
        assert_eq!(r.message_name, "Registration Complete");
        assert_eq!(r.status, DecodeStatus::Partial);
        assert!(r.errors.iter().any(|e| e.contains("not verified")));
    }

    #[test]
    fn decodes_nested_5gsm_and_dnn() {
        let r = decode(&hex(
            "7e00670100162e0101c1ffff91a1280100250908696e7465726e6574",
        ));
        assert_eq!(r.inner.len(), 1);
        let sm = &r.inner[0];
        assert_eq!(sm.pdu_session_id, Some(1));
        assert_eq!(sm.pti, Some(1));
        assert!(sm
            .identifiers
            .iter()
            .any(|v| v.name == "dnn" && v.value == "internet"));
    }

    #[test]
    fn malformed_and_unknown_inputs_never_panic() {
        for bytes in [
            vec![],
            vec![0x7e],
            vec![0x7e, 2],
            vec![0x2e, 1, 1],
            vec![0xff, 1],
        ] {
            let _ = decode(&bytes);
        }
        assert_eq!(decode(&[0x7e]).status, DecodeStatus::Malformed);
        assert_eq!(decode(&[0xff]).status, DecodeStatus::Unsupported);
    }

    #[test]
    fn all_security_header_classes_are_explicit() {
        assert_eq!(
            decode(&hex("7e0111223344017e0043")).security_state,
            SecurityState::IntegrityProtected
        );
        assert_eq!(
            decode(&hex("7e021122334401aabb")).security_state,
            SecurityState::IntegrityProtectedCiphered
        );
        assert_eq!(
            decode(&hex("7e0311223344017e0043")).security_state,
            SecurityState::IntegrityProtected
        );
        assert_eq!(
            decode(&hex("7e041122334401aabb")).security_state,
            SecurityState::IntegrityProtectedCiphered
        );
        assert_eq!(
            decode(&hex("7e0f1122334401")).security_state,
            SecurityState::Unknown
        );
    }

    #[test]
    fn observed_message_identity_tables_are_stable() {
        for (message_type, name) in [
            (0x41, "Registration Request"),
            (0x42, "Registration Accept"),
            (0x43, "Registration Complete"),
            (0x44, "Registration Reject"),
            (0x56, "Authentication Request"),
            (0x57, "Authentication Response"),
            (0x59, "Authentication Failure"),
            (0x5d, "Security Mode Command"),
            (0x5e, "Security Mode Complete"),
            (0x5f, "Security Mode Reject"),
            (0x67, "UL NAS Transport"),
            (0x68, "DL NAS Transport"),
        ] {
            assert_eq!(mm_name(message_type).0, name);
        }
        for (message_type, name) in [
            (0xc1, "PDU Session Establishment Request"),
            (0xc2, "PDU Session Establishment Accept"),
            (0xc3, "PDU Session Establishment Reject"),
            (0xcb, "PDU Session Modification Command"),
            (0xcc, "PDU Session Modification Complete"),
            (0xd1, "PDU Session Release Request"),
            (0xd3, "PDU Session Release Command"),
            (0xd4, "PDU Session Release Complete"),
            (0xd6, "5GSM Status"),
        ] {
            assert_eq!(sm_name(message_type).0, name);
        }
    }

    #[test]
    fn truncated_tlv_and_tlve_are_malformed() {
        assert_eq!(decode(&hex("2e0101d12509")).status, DecodeStatus::Malformed);
        assert_eq!(
            decode(&hex("2e0101d17b0004aabb")).status,
            DecodeStatus::Malformed
        );
    }

    #[test]
    fn duplicate_and_unknown_ies_are_preserved() {
        let r = decode(&hex("2e0101d159012a59022b2c"));
        assert_eq!(r.cause, Some(0x2a));
        assert!(r.information_elements.len() >= 2);
    }

    #[test]
    fn registration_request_decodes_ue_security_capability_iei_2e() {
        // 7e 00 41 → plain 5GMM Registration Request.
        // Mandatory: 09 (reg_type/ngKSI), length 0004, 5GS mobile identity 00112233.
        // Optional TLV: 2e (UE security capability) length 04 value 80 80 e0 f0.
        let bytes = hex("7e004109000400112233 2e048080e0f0".replace(' ', "").as_str());
        let r = decode(&bytes);
        assert_eq!(r.message_name, "Registration Request");
        assert_eq!(r.status, DecodeStatus::Decoded, "status: {:?}", r.status);
        let ie_ue = r
            .information_elements
            .iter()
            .find(|e| e.name == "UE security capability")
            .expect("UE security capability IE");
        let value = ie_ue.value.as_deref().expect("decoded value");
        assert!(value.contains("nr_encryption=0x80"), "{value}");
        assert!(value.contains("nr_integrity=0x80"), "{value}");
        assert!(value.contains("eutra_encryption=0xe0"), "{value}");
        assert!(value.contains("eutra_integrity=0xf0"), "{value}");
    }

    #[test]
    fn security_mode_command_decodes_mandatory_fields_and_additional_info_iei_36() {
        // Plain 5GMM Security Mode Command (0x7e 00 5d):
        //   Selected NAS security algorithms: 0x22 → ciphering=2 (NEA2), integrity=2 (NIA2).
        //   ngKSI + spare: 0x01 → ngKSI=1.
        //   Replayed UE security capability LV: len=4 value 80 80 e0 f0.
        //   Optional: 36 (Additional 5G security info) length 1 value 02 → rinmr=1, hdp=0.
        let bytes = hex(
            "7e005d220104 8080e0f0 3601 02"
                .replace(' ', "")
                .as_str(),
        );
        let r = decode(&bytes);
        assert_eq!(r.message_name, "Security Mode Command");
        assert_eq!(r.status, DecodeStatus::Decoded, "status: {:?}", r.status);
        let sel = r
            .information_elements
            .iter()
            .find(|e| e.name == "Selected NAS security algorithms")
            .expect("Selected NAS algs IE");
        let sel_v = sel.value.as_deref().expect("decoded value");
        assert!(sel_v.contains("ciphering=0x2"), "{sel_v}");
        assert!(sel_v.contains("integrity=0x2"), "{sel_v}");
        let replayed = r
            .information_elements
            .iter()
            .find(|e| e.name == "Replayed UE security capabilities")
            .expect("Replayed UE security capability IE");
        let replayed_v = replayed.value.as_deref().expect("decoded value");
        assert!(replayed_v.contains("nr_encryption=0x80"), "{replayed_v}");
        let addl = r
            .information_elements
            .iter()
            .find(|e| e.name == "Additional 5G security information")
            .expect("Additional 5G security info IE");
        let addl_v = addl.value.as_deref().expect("decoded value");
        assert!(addl_v.contains("rinmr=1"), "{addl_v}");
        assert!(addl_v.contains("hdp=0"), "{addl_v}");
    }

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    // ---------- EPS NAS (TS 24.301) tests ----------

    #[test]
    fn eps_attach_request_flags_mobile_identity_as_pseudonymised() {
        // Synthetic payload: byte 0 = 0x07 (PD EMM, sec header 0),
        // byte 1 = 0x41 (Attach Request), byte 2 = 0x01 (attach type/NAS-KSI),
        // byte 3 = 0x08 length, next 8 bytes = synthetic IMSI (type 1).
        // Length-byte 0x08 then 8-byte identity whose first byte 0x09 encodes
        // identity type = IMSI (low 3 bits = 1).
        let synthetic_imsi_lv = [0x08, 0x09, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x12];
        let mut bytes = vec![0x07, 0x41, 0x01];
        bytes.extend_from_slice(&synthetic_imsi_lv);
        let r = decode(&bytes);
        assert_eq!(r.epd, EPD_EPS_MM);
        assert_eq!(r.message_name, "Attach Request");
        assert_eq!(r.procedure, "EPS_ATTACH");
        let identity = r
            .identifiers
            .iter()
            .find(|v| v.name == "subscriber_pseudonym")
            .expect("subscriber_pseudonym");
        assert!(identity.pseudonymized);
        assert!(is_psn_32(&identity.value));
        let identity_ie = r
            .information_elements
            .iter()
            .find(|ie| ie.name == "identity_pseudonym")
            .expect("identity_pseudonym IE");
        assert!(identity_ie
            .value
            .as_deref()
            .map(is_psn_32)
            .unwrap_or(false));
        let identity_type = r
            .identifiers
            .iter()
            .find(|v| v.name == "eps_mobile_type_code")
            .expect("eps_mobile_type_code");
        // TS 24.301 §9.9.3.12 identity type 1 = subscriber-level identity.
        assert_eq!(identity_type.value, "1");
        assert!(identity_type.value.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn eps_imsi_and_5gs_null_scheme_suci_share_canonical_digits() {
        let key = test_key();
        let eps = [
            0x07, 0x41, 0x01, 0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        let suci = [
            0x01, 0x00, 0xf1, 0x10, 0xff, 0xff, 0x00, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        let mut five_gs = vec![0x7e, 0x00, 0x41, 0x01, 0x00, suci.len() as u8];
        five_gs.extend_from_slice(&suci);

        let eps_message = super::decode(&eps, &key);
        let five_gs_message = super::decode(&five_gs, &key);
        let identifier = |message: &NasMessage| {
            message.identifiers.iter()
                .find(|value| value.name == "subscriber_pseudonym")
                .map(|value| value.value.clone())
                .expect("decoder must emit subscriber_pseudonym")
        };
        assert_eq!(identifier(&eps_message), identifier(&five_gs_message));
    }

    /// 2.15.1 (ANR1 #10, règle Sadok 2026-11-14) — helper
    /// `decode_suci_null_scheme_supi` : étant donné le même
    /// SUCI null-scheme que le test
    /// `eps_imsi_and_5gs_null_scheme_suci_share_canonical_digits`
    /// (PLMN 001-01, MSIN `0123456789`), retourne le SUPI en
    /// clair `001010123456789`. Retourne `None` pour tout autre
    /// type que SUCI, tout autre scheme, ou un value trop court.
    #[test]
    fn decode_suci_null_scheme_supi_returns_cleartext_when_scheme_is_zero() {
        // TS 24.501 : type SUCI = 1 ; routing_indicator octet 1
        // = 0x00 ; MCC-MNC octets = {0xf1, 0x10} (PLMN 001-01) ;
        // scheme id octet 6 nibble bas = 0 (null) ; MSIN TBCD
        // sur octets 8..
        let suci = [
            0x01, 0x00, 0xf1, 0x10, 0xff, 0xff, 0x00, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        assert_eq!(
            super::decode_suci_null_scheme_supi(&suci).as_deref(),
            Some("001010123456789")
        );
    }

    #[test]
    fn decode_suci_null_scheme_supi_rejects_non_null_scheme() {
        // Même bytes que ci-dessus mais octet 6 nibble bas = 1
        // (scheme ECIES profile A). La règle Sadok interdit
        // l'exposition clear-text ici.
        let suci = [
            0x01, 0x00, 0xf1, 0x10, 0xff, 0xff, 0x01, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        assert_eq!(super::decode_suci_null_scheme_supi(&suci), None);
    }

    #[test]
    fn decode_suci_null_scheme_supi_rejects_non_suci_type() {
        // Même bytes mais octet 0 bits 0-2 = 2 (IMEI). Pas SUCI.
        let imei_like = [
            0x02, 0x00, 0xf1, 0x10, 0xff, 0xff, 0x00, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        assert_eq!(super::decode_suci_null_scheme_supi(&imei_like), None);
    }

    #[test]
    fn decode_suci_null_scheme_supi_rejects_truncated_value() {
        // Length < 9 octets.
        assert_eq!(super::decode_suci_null_scheme_supi(&[0x01, 0x00, 0xf1]), None);
    }

    /// 2.15.1 — helper `decode_imsi_eps` : étant donné le même
    /// EPS mobile identity IMSI que le test
    /// `eps_imsi_and_5gs_null_scheme_suci_share_canonical_digits`,
    /// retourne `001010123456789` en clair. Retourne `None` pour
    /// un IMEI (type=2), IMEISV (3), GUTI (6) ou TMSI (4).
    #[test]
    fn decode_imsi_eps_returns_cleartext_for_type_1() {
        // TS 24.301 §9.9.3.12 : type IMSI = 1 ; octet 0 bits
        // 0-2 = 1 (IMSI), bit 3 = 1 (odd = 15 digits), bits
        // 4-7 = MSIN[0] (=0). Mêmes bytes que la mobile identity
        // du test
        // `eps_imsi_and_5gs_null_scheme_suci_share_canonical_digits`
        // après le length-byte, soit octets 4..=11.
        let eps_mi = [
            0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        assert_eq!(super::decode_imsi_eps(&eps_mi).as_deref(), Some("001010123456789"));
    }

    #[test]
    fn decode_imsi_eps_rejects_imei() {
        // Type IMEI = 2 (bits 0-2 == 2). La règle Sadok interdit
        // clear-text IMEI. On flip le dernier bit du mobile
        // identity type pour tomber sur IMEI.
        let imei_bytes = [
            0x0a, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98,
        ];
        assert_eq!(super::decode_imsi_eps(&imei_bytes), None);
    }

    #[test]
    fn decode_imsi_eps_rejects_guti() {
        // Type GUTI = 6.
        let guti_bytes = [0xf6, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9a];
        assert_eq!(super::decode_imsi_eps(&guti_bytes), None);
    }

    #[test]
    fn decode_imsi_eps_rejects_empty() {
        assert_eq!(super::decode_imsi_eps(&[]), None);
    }

    #[test]
    fn eps_tau_request_flags_old_guti_as_pseudonymised() {
        // Identity type = 6 (temporary context), trailing 10 bytes synthetic.
        // Length-byte 0x0b then 11-byte identity whose first byte 0xf6 encodes
        // identity type 6 (low 3 bits).
        let synthetic_guti_lv = [
            0x0b, 0xf6, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78, 0x00,
        ];
        let mut bytes = vec![0x07, 0x48, 0x01];
        bytes.extend_from_slice(&synthetic_guti_lv);
        let r = decode(&bytes);
        assert_eq!(r.message_name, "Tracking Area Update Request");
        let identity_type = r
            .identifiers
            .iter()
            .find(|v| v.name == "eps_mobile_type_code")
            .expect("eps_mobile_type_code");
        assert_eq!(identity_type.value, "6");
    }

    #[test]
    fn eps_assigned_guti_and_later_presentation_share_tmsi_pseudonym() {
        // Synthetic PLMN 001-01; all remaining values are test-only.
        let guti = [0xf6, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9a];
        let mut accept = vec![0x07, 0x42, 0x01, 0x01, 0x00, 0x00, 0x00, 0x50, guti.len() as u8];
        accept.extend_from_slice(&guti);
        let mut request = vec![0x07, 0x41, 0x01, guti.len() as u8];
        request.extend_from_slice(&guti);
        let key = PseudonymKey::from_bytes([0x31; 32]);
        let assigned = super::decode(&accept, &key);
        let presented = super::decode(&request, &key);
        let temporary = |message: &NasMessage| message.identifiers.iter().find(|value| value.name == "tmsi_pseudonym").map(|value| value.value.clone());
        assert_eq!(temporary(&assigned), temporary(&presented));
        assert!(temporary(&assigned).is_some());
        assert!(!presented.identifiers.iter().any(|value| value.name == "subscriber_pseudonym"));
    }

    #[test]
    fn eps_detach_request_and_identity_response_are_recognised() {
        let detach = decode(&[0x07, 0x45, 0x01, 0x05, 0xf5, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(detach.message_name, "Detach Request");
        assert_eq!(detach.procedure, "EPS_DETACH");

        // 0.6.0 — Identity Response est 0x56 (TS 24.301 Table 9.8.1).
        let identity_rsp = decode(&[0x07, 0x56, 0x05, 0xf1, 0x11, 0x22, 0x33, 0x44]);
        assert_eq!(identity_rsp.message_name, "Identity Response");
        assert!(identity_rsp
            .identifiers
            .iter()
            .any(|v| v.name == "subscriber_pseudonym" && v.pseudonymized));
    }

    #[test]
    fn eps_authentication_request_separates_rand_and_autn() {
        let mut bytes = vec![0x07, 0x52, 0x01];
        bytes.extend_from_slice(&[0u8; 16]); // RAND
        bytes.push(16); // AUTN length
        bytes.extend_from_slice(&[0u8; 16]); // AUTN
        let r = decode(&bytes);
        assert_eq!(r.message_name, "Authentication Request");
        assert!(r.information_elements.iter().any(|e| e.name == "RAND"));
        assert!(r.information_elements.iter().any(|e| e.name == "AUTN"));
    }

    #[test]
    fn eps_security_mode_command_decodes_mandatory_fields_per_ts24301() {
        // Byte 0 = 0x07 (PD EMM), byte 1 = 0x5D (Security Mode Command per
        // TS 24.301 §9.8.1 Table 9.8.1.1). Le code pré-2.14.4 encodait à tort
        // 0x5C ; corrigé en lot « analyzer ladder écarts 1-4 ».
        // Body: 0x12 = Selected NAS security algorithms (ciphering=EEA1, integrity=EIA2).
        //       0x05 = NAS KSI (ksi=5, tsc=0).
        //       0x05 = Replayed UE sec cap length.
        //       0xf0 0xe0 0x80 0x40 0x20 = EEA bitmap / EIA / UEA / UIA / GEA bytes.
        let bytes = &[
            0x07, 0x5d, 0x12, 0x05, 0x05, 0xf0, 0xe0, 0x80, 0x40, 0x20,
        ];
        let r = decode(bytes);
        assert_eq!(r.message_name, "Security Mode Command");
        assert_eq!(r.status, DecodeStatus::Decoded, "status: {:?}", r.status);
        let sel = r
            .information_elements
            .iter()
            .find(|e| e.name == "Selected NAS security algorithms")
            .expect("Selected NAS algs IE");
        let sel_v = sel.value.as_deref().expect("decoded value");
        assert!(sel_v.contains("ciphering=EEA1"), "{sel_v}");
        assert!(sel_v.contains("integrity=EIA2"), "{sel_v}");
        let ksi = r
            .information_elements
            .iter()
            .find(|e| e.name == "NAS key set identifier")
            .expect("NAS KSI IE");
        let ksi_v = ksi.value.as_deref().expect("decoded value");
        assert!(ksi_v.contains("nas_ksi=5"), "{ksi_v}");
        assert!(ksi_v.contains("tsc=0"), "{ksi_v}");
        let replayed = r
            .information_elements
            .iter()
            .find(|e| e.name == "Replayed UE security capabilities")
            .expect("Replayed UE sec cap IE");
        let replayed_v = replayed.value.as_deref().expect("decoded value");
        assert!(replayed_v.contains("eea=0xf0"), "{replayed_v}");
        assert!(replayed_v.contains("eia=0xe0"), "{replayed_v}");
        assert!(replayed_v.contains("uea=0x80"), "{replayed_v}");
        assert!(replayed_v.contains("uia=0x40"), "{replayed_v}");
        assert!(replayed_v.contains("gea=0x20"), "{replayed_v}");
    }

    #[test]
    fn eps_security_mode_command_truncated_mandatory_fields_are_malformed() {
        // 0x5D = Security Mode Command (TS 24.301 §9.8.1), cf. correction du
        // lot ladder écarts 1-4.
        let short = &[0x07, 0x5d, 0x12, 0x05];
        let r = decode(short);
        assert_eq!(r.message_name, "Security Mode Command");
        assert_eq!(r.status, DecodeStatus::Malformed);
    }

    #[test]
    fn eps_service_request_short_form_is_decoded_plain() {
        // Service Request short form: byte 0 = 0xc7 (sec header type 12, PD 0x07).
        let bytes = &[0xc7, 0xaa, 0xbb, 0xcc];
        let r = decode(bytes);
        assert_eq!(r.message_name, "EPS Service Request");
        assert_eq!(r.security_header_type, 12);
    }

    #[test]
    fn eps_esm_pdn_connectivity_request_decodes_pdn_type() {
        // byte 0 = 0x52 (EBI=5, PD=0x02); byte 1 = 1 (PTI); byte 2 = 0xd0;
        // body[0] low nibble = 1 (ipv4).
        let r = decode(&[0x52, 0x01, 0xd0, 0x01, 0x00, 0x01]);
        assert_eq!(r.epd, EPD_EPS_SM);
        assert_eq!(r.message_name, "PDN Connectivity Request");
        assert_eq!(r.pdu_session_id, Some(5));
        assert_eq!(r.pti, Some(1));
        let pdn_type = r
            .identifiers
            .iter()
            .find(|v| v.name == "pdn_type")
            .expect("pdn_type");
        assert_eq!(pdn_type.value, "ipv4");
    }

    #[test]
    fn eps_esm_activate_default_bearer_request_name() {
        let r = decode(&[0x52, 0x01, 0xc1, 0x00, 0x00, 0x00]);
        assert_eq!(r.message_name, "Activate Default EPS Bearer Context Request");
        assert_eq!(r.procedure, "EPS_DEFAULT_BEARER_ACTIVATE");
    }

    /// 0.4.5 (Analyzer 2.46.0, CLAUDE2 OIRAN-POLARIS #13 7429207322) — les
    /// types EMM 0x4d, 0x4e, 0x4f (`tshark` : 77 Control plane service
    /// request, 78 Service reject, 79 Service accept) ; les refus EMM et ESM
    /// publient leur cause.
    #[test]
    fn eps_service_reject_and_emm_esm_causes_0_4_5() {
        assert_eq!(mm_eps_name(0x4d).0, "Control Plane Service Request");
        assert_eq!(mm_eps_name(0x4e).0, "Service Reject");
        assert_eq!(mm_eps_name(0x4f).0, "Service Accept");
        for (mt, name) in [
            (0x44u8, "Attach Reject"),
            (0x4b, "Tracking Area Update Reject"),
            (0x4e, "Service Reject"),
        ] {
            let msg = decode(&[0x07, mt, 0x0f]);
            assert_eq!(msg.message_name, name);
            let cause = msg
                .information_elements
                .iter()
                .find(|ie| ie.name == "EMM cause")
                .unwrap_or_else(|| panic!("{name} : EMM cause"));
            assert_eq!(cause.value.as_deref(), Some("15"), "{name}");
        }
        let reject = decode(&[0x02, 0x01, 0xd1, 0x1a]);
        assert_eq!(reject.message_name, "PDN Connectivity Reject");
        let cause = reject
            .information_elements
            .iter()
            .find(|ie| ie.name == "ESM cause")
            .expect("ESM cause");
        assert_eq!(cause.value.as_deref(), Some("26"));
        let request = decode(&[0x02, 0x01, 0xd0, 0x11]);
        assert!(request
            .information_elements
            .iter()
            .all(|ie| ie.name != "ESM cause"));
    }

    /// 0.4.6 (Analyzer 2.48.0, CLAUDE1 OIRAN-POLARIS #13 7435817580) — 5GMM :
    /// 0x4d Service Reject avec sa cause 5GMM, 0x4e Service Accept sans
    /// cause (`tshark` 77, 78).
    #[test]
    fn fivegmm_service_reject_and_accept_0_4_6() {
        assert_eq!(mm_name(0x4c).0, "Service Request");
        assert_eq!(mm_name(0x4d).0, "Service Reject");
        assert_eq!(mm_name(0x4e).0, "Service Accept");
        let reject = decode(&[0x7e, 0x00, 0x4d, 0x16]);
        assert_eq!(reject.message_name, "Service Reject");
        let cause = reject
            .information_elements
            .iter()
            .find(|ie| ie.name == "5GMM cause")
            .expect("5GMM cause");
        assert_eq!(cause.value.as_deref(), Some("22"));
        let accept = decode(&[0x7e, 0x00, 0x4e]);
        assert_eq!(accept.message_name, "Service Accept");
        assert!(accept
            .information_elements
            .iter()
            .all(|ie| ie.name != "5GMM cause"));
    }

    /// 0.4.7 (Analyzer 2.49.0, Sadok OIRAN-POLARIS #13 7438337637 §1) — un
    /// NAS protégé « chiffré » (en-tête 2 ou 4) dont la charge est un NAS en
    /// clair valide (chiffrement nul, NEA0 / EEA0) est décodé et marqué
    /// « null cipher presumed » ; une charge réellement chiffrée, ou en clair
    /// mais mal formée, reste « Protected … » non décodée.
    #[test]
    fn null_ciphered_nas_is_decoded_0_4_7() {
        let mac = [0x11, 0x22, 0x33, 0x44];
        let fiveg = |inner: &[u8]| {
            let mut payload = vec![0x7e, 0x02];
            payload.extend(mac);
            payload.push(0x05);
            payload.extend(inner);
            decode(&payload)
        };
        let plain = fiveg(&[0x7e, 0x00, 0x54]);
        assert_eq!(plain.message_name, "Configuration Update Command");
        assert_eq!(
            plain.security_state,
            SecurityState::IntegrityProtectedCiphered
        );
        assert_eq!(plain.status, DecodeStatus::Partial);
        assert!(plain
            .information_elements
            .iter()
            .any(|ie| ie.name == "NAS ciphering"));
        assert!(plain
            .identifiers
            .iter()
            .any(|value| value.name == "nas_ciphering" && value.value == "null-presumed"));
        for (inner, why) in [
            (&[0xa3u8, 0x5f, 0x11, 0x90, 0x42][..], "charge chiffrée"),
            (
                &[0x7e, 0x00, 0x41, 0x01][..],
                "Registration Request tronquée",
            ),
            (&[0x7e, 0x00, 0xff][..], "type inconnu"),
        ] {
            let protected = fiveg(inner);
            assert_eq!(protected.message_name, "Protected 5GMM message", "{why}");
            assert_eq!(
                protected.status,
                DecodeStatus::EncryptedOrProtected,
                "{why}"
            );
        }
        let mut eps = vec![0x27];
        eps.extend(mac);
        eps.push(0x07);
        eps.extend([0x07, 0x61]);
        let eps = decode(&eps);
        assert_eq!(eps.message_name, "EMM Information");
        assert_eq!(eps.status, DecodeStatus::Partial);
        let mut ciphered = vec![0x27];
        ciphered.extend(mac);
        ciphered.extend([0x07, 0x9c, 0x2d]);
        assert_eq!(decode(&ciphered).message_name, "Protected EPS EMM message");
    }

    /// 0.5.0 (Analyzer 2.50.0, Sadok OIRAN-POLARIS #13 7438337637 §2) —
    /// fabricated capture only: a Configuration Update Command (7e0054)
    /// ciphered under NEA1/2/3 with K_NASenc derived from the srsRAN K_AMF
    /// test vector, NAS COUNT 0x0105, downlink. Deciphered with the right
    /// context; « Protected » without a context, with a wrong overflow or a
    /// wrong direction.
    /// 0.10.1 (Analyzer 2.67.52-0, cœur OIRAN-POLARIS #14 7664948242) —
    /// capture fabriquée : un DL NAS Transport chiffré (NEA2, K_NASenc dérivée
    /// du vecteur K_AMF srsRAN, COUNT 0x0105, descendant) porte un PDU Session
    /// Establishment Accept dont la « PDU address » est une adresse IPv4 de
    /// documentation. Déchiffré par clé de session comme en clair, l'IE porte
    /// le pseudonyme d'adresse d'UE (domaine `pfcp-ue-ip`, même clé), jamais
    /// l'adresse.
    #[test]
    fn deciphered_pdu_address_is_pseudonymized_0_10_1() {
        let address = [192u8, 0, 2, 10];
        let mut accept = vec![0x2e, 0x05, 0x01, 0xc2, 0x11, 0x00, 0x00, 0x06, 0x06, 0x00, 0x01, 0x06, 0x00, 0x01, 0x29, 0x05, 0x01];
        accept.extend(address);
        let mut plain = vec![0x7e, 0x00, 0x68, 0x01];
        plain.extend((accept.len() as u16).to_be_bytes());
        plain.extend(&accept);
        let pseudonym_key = test_key();
        let expected = event_schema::pseudonym_ip_octets(&pseudonym_key, &address).unwrap();
        let clear = "192.0.2.10";
        let check = |message: &NasMessage, path: &str| {
            fn all(message: &NasMessage, out: &mut Vec<String>) {
                for ie in &message.information_elements {
                    out.push(format!("{}={}", ie.name, ie.value.clone().unwrap_or_default()));
                }
                for inner in &message.inner {
                    all(inner, out);
                }
            }
            let mut values = Vec::new();
            all(message, &mut values);
            let pdu = values.iter().find(|value| value.starts_with("PDU address=")).unwrap_or_else(|| panic!("{path}: {values:?}"));
            assert_eq!(pdu, &format!("PDU address=type=1,address={expected}"), "{path}");
            assert!(values.iter().all(|value| !value.contains(clear)), "{path}: {values:?}");
        };
        // NAS en clair (DL NAS Transport non chiffré).
        check(&crate::decode(&plain, &pseudonym_key), "plain");
        // NAS chiffré puis déchiffré par clé de session.
        let mut k_amf = [0u8; 32];
        k_amf.copy_from_slice(&hex("7d861852b42a86b596fe22c8f50b9b895a1e21716b61b8d122785e25bafc0d07"));
        let k_amf = nas_crypto::SessionKey::from_bytes(k_amf);
        let cipher = NasCipher::from_identity(2).unwrap();
        let key = nas_crypto::k_nas_enc_5g(&k_amf, cipher);
        let mut ciphered = plain.clone();
        nas_decipher(cipher, &key, 0x0105, 0, 1, &mut ciphered);
        let mut payload = hex("7e021122334405");
        payload.extend(&ciphered);
        let context = NasCipherContext { cipher, key: &key, overflow: 1, bearer: 0, direction: 1 };
        let deciphered = decode_deciphered(&payload, &context, &pseudonym_key);
        assert_eq!(deciphered.message_name, "DL NAS Transport", "{:?}", deciphered.errors);
        check(&deciphered, "deciphered");
    }

    #[test]
    fn decode_deciphered_reads_a_fabricated_capture_0_5_0() {
        let mut k_amf = [0u8; 32];
        k_amf.copy_from_slice(&hex(
            "7d861852b42a86b596fe22c8f50b9b895a1e21716b61b8d122785e25bafc0d07",
        ));
        let k_amf = nas_crypto::SessionKey::from_bytes(k_amf);
        for (identity, cipher_text) in [(1u8, "debc15"), (2, "4a3ffe"), (3, "73ab64")] {
            let cipher = NasCipher::from_identity(identity).unwrap();
            let key = nas_crypto::k_nas_enc_5g(&k_amf, cipher);
            let mut payload = hex("7e021122334405");
            payload.extend(hex(cipher_text));
            assert_eq!(decode(&payload).message_name, "Protected 5GMM message");
            let pseudonym_key = test_key();
            let context = |overflow: u16, direction: u8| NasCipherContext {
                cipher,
                key: &key,
                overflow,
                bearer: 0,
                direction,
            };
            let plain = decode_deciphered(&payload, &context(1, 1), &pseudonym_key);
            assert_eq!(
                plain.message_name, "Configuration Update Command",
                "NEA{identity}"
            );
            assert_eq!(plain.status, DecodeStatus::Partial);
            assert_eq!(
                plain.security_state,
                SecurityState::IntegrityProtectedCiphered
            );
            assert!(plain
                .identifiers
                .iter()
                .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
            assert!(plain
                .information_elements
                .iter()
                .any(|ie| ie.name == "NAS ciphering"
                    && ie
                        .value
                        .as_deref()
                        .unwrap_or("")
                        .contains(&format!("NEA{identity}"))));
            assert!(!plain
                .information_elements
                .iter()
                .any(|ie| ie.name == "Ciphered NAS payload"));
            for (overflow, direction, why) in [(0, 1, "overflow"), (1, 0, "direction")] {
                let wrong =
                    decode_deciphered(&payload, &context(overflow, direction), &pseudonym_key);
                assert_eq!(
                    wrong.message_name, "Protected 5GMM message",
                    "NEA{identity} {why}"
                );
                assert!(wrong
                    .errors
                    .iter()
                    .any(|error| error.contains("did not yield")));
            }
        }
    }

    /// 0.6.0 (Analyzer 2.51.0) — TS 24.301 Table 9.8.1 (Wireshark
    /// `nas_msg_emm_strings`) : 0x55 Identity Request, 0x56 Identity
    /// Response, 0x5c Authentication Failure, 0x57 inconnu.
    #[test]
    fn eps_identity_and_authentication_failure_types_0_6_0() {
        assert_eq!(mm_eps_name(0x55).0, "Identity Request");
        assert_eq!(mm_eps_name(0x56).0, "Identity Response");
        assert_eq!(mm_eps_name(0x5c).0, "Authentication Failure");
        assert!(mm_eps_name(0x57).0.starts_with("Unknown"));
        assert_eq!(decode(&[0x07, 0x55, 0x01]).message_name, "Identity Request");
        assert_eq!(
            decode(&[0x07, 0x5c, 0x15]).message_name,
            "Authentication Failure"
        );
    }

    /// 0.6.0 (Analyzer 2.51.0, CLAUDE1 7438403617) — sous un en-tête
    /// « chiffré », un type sans IE n'est présumé en clair que s'il se
    /// termine juste après son type : une charge chiffrée qui commence par
    /// `07 4a` (EMM) ou `7e 00 55` (5GMM) reste « Protected ».
    #[test]
    fn null_cipher_requires_an_empty_body_for_ie_less_types_0_6_0() {
        let eps = |inner: &[u8]| {
            let mut payload = vec![0x27, 0x11, 0x22, 0x33, 0x44, 0x05];
            payload.extend(inner);
            decode(&payload)
        };
        assert_eq!(
            eps(&[0x07, 0x4a]).message_name,
            "Tracking Area Update Complete"
        );
        for inner in [
            &[0x07u8, 0x4a, 0x93][..],
            &[0x07, 0x46, 0x00],
            &[0x07, 0x51, 0x2c, 0x01],
        ] {
            assert_eq!(
                eps(inner).message_name,
                "Protected EPS EMM message",
                "{inner:02x?}"
            );
        }
        let fiveg = |inner: &[u8]| {
            let mut payload = vec![0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x05];
            payload.extend(inner);
            decode(&payload)
        };
        assert_eq!(
            fiveg(&[0x7e, 0x00, 0x55]).message_name,
            "Configuration Update Complete"
        );
        for inner in [
            &[0x7eu8, 0x00, 0x55, 0x01][..],
            &[0x7e, 0x00, 0x46, 0x9a],
            &[0x7e, 0x00, 0x48, 0x01, 0x02],
        ] {
            assert_eq!(
                fiveg(inner).message_name,
                "Protected 5GMM message",
                "{inner:02x?}"
            );
        }
    }

    /// 0.6.0 (Analyzer 2.51.0, Sadok 7438337637 §3) — fabricated capture
    /// only: a TAU Complete (07 4a) ciphered under EEA1/2/3 with K_NASenc
    /// derived from the srsRAN K_ASME test vector, NAS COUNT 0x0105, bearer
    /// 0, uplink; « Protected » without a context, with a wrong overflow or
    /// a wrong direction.
    #[test]
    fn decode_deciphered_reads_a_fabricated_eps_capture_0_6_0() {
        let mut k_asme = [0u8; 32];
        k_asme.copy_from_slice(&hex(
            "d5ef4d8f33266902295d42f322a2f2cf11fb2ccc124c09b4d88d361597037990",
        ));
        let k_asme = nas_crypto::SessionKey::from_bytes(k_asme);
        for (identity, cipher_text) in [(1u8, "c4b8"), (2, "ecbd"), (3, "cc5c")] {
            let cipher = NasCipher::from_identity(identity).unwrap();
            let key = nas_crypto::k_nas_enc_eps(&k_asme, cipher);
            let mut payload = hex("2711223344");
            payload.push(0x05);
            payload.extend(hex(cipher_text));
            assert_eq!(decode(&payload).message_name, "Protected EPS EMM message");
            let pseudonym_key = test_key();
            let context = |overflow: u16, direction: u8| NasCipherContext {
                cipher,
                key: &key,
                overflow,
                bearer: 0,
                direction,
            };
            let plain = decode_deciphered(&payload, &context(1, 0), &pseudonym_key);
            assert_eq!(
                plain.message_name, "Tracking Area Update Complete",
                "EEA{identity}"
            );
            assert_eq!(plain.status, DecodeStatus::Partial);
            assert!(plain
                .identifiers
                .iter()
                .any(|value| value.name == "nas_ciphering" && value.value == "deciphered"));
            for (overflow, direction) in [(0, 0), (1, 1)] {
                let wrong =
                    decode_deciphered(&payload, &context(overflow, direction), &pseudonym_key);
                assert_eq!(
                    wrong.message_name, "Protected EPS EMM message",
                    "EEA{identity}"
                );
            }
        }
    }

    #[test]
    fn eps_mm_name_and_sm_name_tables_are_stable() {
        for (mt, name) in [
            (0x41u8, "Attach Request"),
            (0x42, "Attach Accept"),
            (0x45, "Detach Request"),
            (0x48, "Tracking Area Update Request"),
            (0x52, "Authentication Request"),
            (0x5d, "Security Mode Command"),
            (0x5e, "Security Mode Complete"),
            (0x5f, "Security Mode Reject"),
        ] {
            assert_eq!(mm_eps_name(mt).0, name);
        }
        for (mt, name) in [
            (0xd0u8, "PDN Connectivity Request"),
            (0xc1, "Activate Default EPS Bearer Context Request"),
            (0xcd, "Deactivate EPS Bearer Context Request"),
        ] {
            assert_eq!(sm_eps_name(mt).0, name);
        }
    }

    /// 2.30.0 (audit CLAUDE1 OIRAN-POLARIS #13 7390436282, D1) — PDU Session
    /// Establishment Accept (TS 24.501 §8.3.2.1) : le Session-AMBR obligatoire
    /// (LV) est lu, puis les IE optionnelles ne sont plus décalées.
    #[test]
    fn pdu_session_establishment_accept_reads_session_ambr_then_optionals_2_30_0() {
        let mut payload = vec![0x2e, 0x05, 0x01, 0xc2, 0x11, 0x00, 0x09];
        payload.extend_from_slice(&[0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x09]);
        payload.extend_from_slice(&[0x06, 0x06, 0x00, 0x01, 0x06, 0x00, 0x02]);
        payload.extend_from_slice(&[0x22, 0x04, 0x01, 0x01, 0x02, 0x03]);
        payload.extend_from_slice(&[0x25, 0x09, 0x08]);
        payload.extend_from_slice(b"internet");
        let msg = decode(&payload);
        let ambr = msg
            .information_elements
            .iter()
            .find(|ie| ie.name == "Session AMBR")
            .expect("Session AMBR décodé");
        assert_eq!(
            ambr.value.as_deref(),
            Some("downlink_bps=1000000,uplink_bps=2000000")
        );
        assert!(msg
            .identifiers
            .iter()
            .any(|nv| nv.name == "dnn" && nv.value == "internet"));
        assert!(msg
            .identifiers
            .iter()
            .any(|nv| nv.name == "s_nssai" && nv.value == "sst=1,sd=010203"));
        assert!(msg.errors.is_empty(), "{:?}", msg.errors);
    }

    /// 2.30.0 (D2, D3) — Registration Request : les IE 0x70 à 0x7f du 5GS
    /// sont des TLV-E (longueur sur 2 octets), et un IEI de 5GSM (0x25 = DNN)
    /// n'est pas lu comme tel dans un message 5GMM (0x25 = Allowed PDU
    /// session status).
    #[test]
    fn registration_request_reads_tlv_e_and_5gmm_ieis_2_30_0() {
        let mut payload = vec![0x7e, 0x00, 0x41, 0x79, 0x00, 0x0b];
        payload.extend_from_slice(&[
            0x01, 0x00, 0xf1, 0x10, 0xf0, 0xff, 0x00, 0x00, 0x10, 0x32, 0x54,
        ]);
        payload.extend_from_slice(&[0x71, 0x00, 0x03, 0x7e, 0x00, 0x41]);
        payload.extend_from_slice(&[0x25, 0x02, 0x00, 0x00]);
        payload.extend_from_slice(&[0x2e, 0x02, 0xf0, 0xf0]);
        let msg = decode(&payload);
        let container = msg
            .information_elements
            .iter()
            .find(|ie| ie.id == Some(0x71))
            .expect("NAS message container lu");
        assert_eq!(container.length, 3);
        assert!(msg
            .information_elements
            .iter()
            .any(|ie| ie.name == "UE security capability" && ie.status == DecodeStatus::Decoded));
        assert!(!msg.identifiers.iter().any(|nv| nv.name == "dnn"));
        assert!(!msg.information_elements.iter().any(|ie| ie.name == "DNN"));
        assert!(msg.errors.is_empty(), "{:?}", msg.errors);
    }

    /// 2.30.0 (relecture CLAUDE1 7390606842, D3) — l'UL NAS Transport (0x67,
    /// 5GMM) porte l'S-NSSAI (0x22) et le DNN (0x25) de l'établissement de
    /// session ; 0x12 (PDU session ID) et 0x59 (Old PDU session ID) y sont
    /// des TV de 2 octets.
    #[test]
    fn ul_nas_transport_keeps_snssai_and_dnn_2_30_0() {
        let mut payload = vec![
            0x7e, 0x00, 0x67, 0x01, 0x00, 0x06, 0x2e, 0x05, 0x01, 0xc1, 0xff, 0xff,
        ];
        payload.extend_from_slice(&[0x12, 0x05, 0x81]);
        payload.extend_from_slice(&[0x22, 0x04, 0x01, 0x01, 0x02, 0x03]);
        payload.extend_from_slice(&[0x25, 0x09, 0x08]);
        payload.extend_from_slice(b"internet");
        let msg = decode(&payload);
        assert!(msg
            .identifiers
            .iter()
            .any(|nv| nv.name == "dnn" && nv.value == "internet"));
        assert!(msg
            .identifiers
            .iter()
            .any(|nv| nv.name == "s_nssai" && nv.value == "sst=1,sd=010203"));
        assert!(msg
            .information_elements
            .iter()
            .any(|ie| ie.id == Some(0x12) && ie.value.as_deref() == Some("5")));
        assert!(msg.errors.is_empty(), "{:?}", msg.errors);
    }

    /// 2.30.0 (relecture CLAUDE1 7390606842, (c)) — l'EAP (0x78) est nommé
    /// et sort sans valeur : la garde d'empreinte de l'API le reconnaît.
    #[test]
    fn eap_message_is_named_and_carries_no_value_2_30_0() {
        let msg = decode(&[0x7e, 0x00, 0x57, 0x78, 0x00, 0x05, 1, 2, 3, 4, 5]);
        let eap = msg
            .information_elements
            .iter()
            .find(|ie| ie.id == Some(0x78))
            .expect("EAP lu");
        assert_eq!(eap.name, "EAP message");
        assert_eq!(eap.value, None);
    }

    /// 2.30.0 (relecture CLAUDE1 7390749737) — l'Authentication Response
    /// (0x57) lit ses IE : RES* (0x2d) et EAP (0x78) sont nommés.
    #[test]
    fn authentication_response_reads_res_and_eap_2_30_0() {
        let mut payload = vec![0x7e, 0x00, 0x57, 0x2d, 0x10];
        payload.extend_from_slice(&[0xab; 16]);
        payload.extend_from_slice(&[0x78, 0x00, 0x05, 1, 2, 3, 4, 5]);
        let msg = decode(&payload);
        let names = msg
            .information_elements
            .iter()
            .map(|ie| ie.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec!["Authentication response parameter", "EAP message"]
        );
        assert!(msg.information_elements.iter().all(|ie| ie.value.is_none()));
    }

    /// 2.30.0 — TS 24.501 table 9.7.1 : 0x58 Authentication reject, 0x5a
    /// Authentication result (EAP obligatoire en LV-E). Aucune IE d'un
    /// message d'authentification ne porte d'empreinte hors d'un nom que la
    /// garde de l'API reconnaît.
    #[test]
    fn authentication_messages_never_fingerprint_an_unnamed_body_2_30_0() {
        let result = decode(&[0x7e, 0x00, 0x5a, 0x01, 0x00, 0x04, 9, 8, 7, 6]);
        assert_eq!(result.message_name, "Authentication Result");
        let eap = result
            .information_elements
            .iter()
            .find(|ie| ie.name == "EAP message")
            .expect("EAP du résultat");
        assert_eq!(eap.value, None);
        assert_eq!(eap.length, 4);
        let reject = decode(&[0x7e, 0x00, 0x58, 0x78, 0x00, 0x03, 1, 2, 3]);
        assert_eq!(reject.message_name, "Authentication Reject");
        let guarded = [
            "RAND",
            "AUTN",
            "Authentication response parameter",
            "Authentication failure parameter",
            "EAP message",
        ];
        for msg in [&result, &reject] {
            for ie in &msg.information_elements {
                assert!(
                    ie.raw_sha256.is_none() || guarded.contains(&ie.name.as_str()),
                    "{} : {}",
                    msg.message_name,
                    ie.name
                );
            }
        }
    }

    /// 2.30.0 (nit CLAUDE1 7390749737) — DL NAS Transport : la cause 5GMM
    /// (0x58) est un TV de 2 octets.
    #[test]
    fn dl_nas_transport_reads_5gmm_cause_as_tv_2_30_0() {
        let payload = vec![
            0x7e, 0x00, 0x68, 0x01, 0x00, 0x06, 0x2e, 0x05, 0x01, 0xc1, 0xff, 0xff, 0x12, 0x05,
            0x58, 0x16, 0x37, 0x01, 0x05,
        ];
        let msg = decode(&payload);
        assert!(msg
            .information_elements
            .iter()
            .any(|ie| ie.id == Some(0x58) && ie.value.as_deref() == Some("22")));
        assert!(msg
            .information_elements
            .iter()
            .any(|ie| ie.id == Some(0x37)));
        assert!(msg.errors.is_empty(), "{:?}", msg.errors);
    }
}
