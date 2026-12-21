//! 2.28.0-p0 (cœur OIRAN-POLARIS #13 7360754030) — décodage d'un paquet sur
//! liste blanche, pour l'onglet « Décodé » du web.
//!
//! Entrée : la sortie `tshark -T json --no-duplicate-keys` d'UN paquet.
//! Sortie : la liste ordonnée des seuls champs de [`ALLOWED_FIELDS`] (et des
//! clés JSON SBI de [`ALLOWED_JSON_KEYS`]), identités remplacées par leur
//! pseudonyme. Trois barrières, dans cet ordre :
//! 1. refus entier du message (403) s'il porte un vecteur d'authentification
//!    (NAS 5GS 0x56/0x57/0x59/0x5a, NAS EPS 0x52/0x53/0x5c, EAP, SBI
//!    `nudm-ueau`/`nausf-auth` ou clé JSON d'authentification, Diameter
//!    AIR/AIA ou AVP d'authentification S6a) ;
//! 2. liste blanche : un champ absent de la liste ne sort pas ;
//! 3. garde anti-clé, en dernier rempart, sur ce qui sortirait : un nom ou
//!    une valeur qui ressemble à une clé fait échouer toute la réponse (500),
//!    jamais une sortie partielle.

use event_schema::{pseudonym, pseudonym_ip_text, pseudonym_subscriber_text, PseudonymKey};
use serde_json::{json, Map, Value};

/// Traitement d'un champ de la liste blanche.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Valeur protocolaire, sortie telle quelle.
    Plain,
    /// Identité d'abonné (IMSI, SUPI, MSIN, User-Name) : pseudonyme du
    /// domaine abonné.
    Subscriber,
    /// MSISDN / GPSI : domaine `gpsi-msisdn`, comme le décodeur SBI.
    Msisdn,
    /// IMEI / IMEISV / PEI : domaine `pei`, comme le décodeur SBI.
    Equipment,
    /// Adresse IP d'UE : domaine `pfcp-ue-ip`.
    UeIp,
    /// Chemin SBI : chaque segment d'identité est remplacé.
    Path,
}

/// Couches tshark lues. Les autres (frame, eth, ip, sctp, tcp, udp, gtp,
/// eap…) ne sortent jamais.
pub(crate) const ALLOWED_LAYERS: &[&str] = &[
    "ngap", "nas-5gs", "s1ap", "nas-eps", "gtpv2", "pfcp", "http2", "json", "diameter", "sip",
];

/// Champs sortants, noms de tshark (`tshark -G fields`, 3.6.2). Cellule,
/// TAC, GUAMI et identités temporaires (5G-TMSI, M-TMSI, GUTI) n'y sont
/// pas : question au cœur 7359474113 sans réponse, option prudente.
pub(crate) const ALLOWED_FIELDS: &[(&str, Kind)] = &[
    // NGAP
    ("ngap.procedureCode", Kind::Plain),
    ("ngap.id", Kind::Plain),
    ("ngap.criticality", Kind::Plain),
    ("ngap.RAN_UE_NGAP_ID", Kind::Plain),
    ("ngap.AMF_UE_NGAP_ID", Kind::Plain),
    ("ngap.radioNetwork", Kind::Plain),
    ("ngap.transport", Kind::Plain),
    ("ngap.nas", Kind::Plain),
    ("ngap.protocol", Kind::Plain),
    ("ngap.misc", Kind::Plain),
    ("ngap.RRCEstablishmentCause", Kind::Plain),
    ("ngap.UEContextRequest", Kind::Plain),
    ("ngap.pDUSessionID", Kind::Plain),
    ("ngap.sST", Kind::Plain),
    ("ngap.sD", Kind::Plain),
    ("ngap.qosFlowIdentifier", Kind::Plain),
    ("ngap.gTP_TEID", Kind::Plain),
    ("ngap.uEAggregateMaximumBitRateDL", Kind::Plain),
    ("ngap.uEAggregateMaximumBitRateUL", Kind::Plain),
    ("e212.mcc", Kind::Plain),
    ("e212.mnc", Kind::Plain),
    ("e212.imsi", Kind::Subscriber),
    ("e212.assoc.imsi", Kind::Subscriber),
    ("e164.msisdn", Kind::Msisdn),
    // NAS-5GS
    ("nas_5gs.epd", Kind::Plain),
    ("nas_5gs.security_header_type", Kind::Plain),
    ("nas_5gs.mm.message_type", Kind::Plain),
    ("nas_5gs.sm.message_type", Kind::Plain),
    ("nas_5gs.pdu_session_id", Kind::Plain),
    ("nas_5gs.cmn.dnn", Kind::Plain),
    ("nas_5gs.mm.for", Kind::Plain),
    ("nas_5gs.mm.5gs_reg_type", Kind::Plain),
    ("nas_5gs.mm.nas_key_set_id", Kind::Plain),
    ("nas_5gs.mm.5gmm_cause", Kind::Plain),
    ("nas_5gs.sm.5gsm_cause", Kind::Plain),
    ("nas_5gs.mm.sst", Kind::Plain),
    ("nas_5gs.mm.type_id", Kind::Plain),
    ("nas_5gs.sm.sc_mode", Kind::Plain),
    ("nas_5gs.sm.pdu_ses_type", Kind::Plain),
    ("nas_5gs.mm.suci.supi_fmt", Kind::Plain),
    ("nas_5gs.mm.suci.scheme_id", Kind::Plain),
    ("nas_5gs.mm.suci.routing_indicator", Kind::Plain),
    ("nas_5gs.mm.suci.msin", Kind::Subscriber),
    ("nas_5gs.mm.imei", Kind::Equipment),
    ("nas_5gs.mm.imeisv", Kind::Equipment),
    // S1AP
    ("s1ap.procedureCode", Kind::Plain),
    ("s1ap.id", Kind::Plain),
    ("s1ap.criticality", Kind::Plain),
    ("s1ap.ENB_UE_S1AP_ID", Kind::Plain),
    ("s1ap.MME_UE_S1AP_ID", Kind::Plain),
    ("s1ap.radioNetwork", Kind::Plain),
    ("s1ap.transport", Kind::Plain),
    ("s1ap.nas", Kind::Plain),
    ("s1ap.protocol", Kind::Plain),
    ("s1ap.misc", Kind::Plain),
    ("s1ap.RRC_Establishment_Cause", Kind::Plain),
    ("s1ap.e_RAB_ID", Kind::Plain),
    // NAS-EPS
    ("nas_eps.nas_msg_emm_type", Kind::Plain),
    ("nas_eps.security_header_type", Kind::Plain),
    ("nas_eps.bearer_id", Kind::Plain),
    ("nas_eps.emm.eps_att_type", Kind::Plain),
    ("nas_eps.emm.type_of_id", Kind::Plain),
    ("nas_eps.emm.EPS_attach_result", Kind::Plain),
    ("nas_eps.emm.cause", Kind::Plain),
    ("nas_eps.esm.cause", Kind::Plain),
    ("nas_eps.esm.linked_bearer_id", Kind::Plain),
    // GTPv2-C
    ("gtpv2.message_type", Kind::Plain),
    ("gtpv2.cause", Kind::Plain),
    ("gtpv2.teid", Kind::Plain),
    ("gtpv2.seq", Kind::Plain),
    ("gtpv2.ie_type", Kind::Plain),
    ("gtpv2.ebi", Kind::Plain),
    ("gtpv2.apn", Kind::Plain),
    ("gtpv2.pdn_type", Kind::Plain),
    ("gtpv2.bearer_qos_label_qci", Kind::Plain),
    ("gtpv2.rat_type", Kind::Plain),
    ("gtpv2.f_teid_interface_type", Kind::Plain),
    ("gtpv2.f_teid_gre_key", Kind::Plain),
    ("gtpv2.f_teid_ipv4", Kind::Plain),
    ("gtpv2.charging_id", Kind::Plain),
    ("gtpv2.selec_mode", Kind::Plain),
    ("gtpv2.mei", Kind::Equipment),
    ("gtpv2.pdn_addr_and_prefix.ipv4", Kind::UeIp),
    // PFCP
    ("pfcp.msg_type", Kind::Plain),
    ("pfcp.cause", Kind::Plain),
    ("pfcp.seid", Kind::Plain),
    ("pfcp.seqno", Kind::Plain),
    ("pfcp.ie_type", Kind::Plain),
    ("pfcp.recovery_time_stamp", Kind::Plain),
    ("pfcp.node_id_type", Kind::Plain),
    ("pfcp.node_id_ipv4", Kind::Plain),
    ("pfcp.f_seid.ipv4", Kind::Plain),
    ("pfcp.pdr_id", Kind::Plain),
    ("pfcp.far_id", Kind::Plain),
    ("pfcp.urr_id", Kind::Plain),
    ("pfcp.qer_id", Kind::Plain),
    ("pfcp.precedence", Kind::Plain),
    ("pfcp.source_interface", Kind::Plain),
    ("pfcp.dst_interface", Kind::Plain),
    ("pfcp.network_instance", Kind::Plain),
    ("pfcp.f_teid.teid", Kind::Plain),
    ("pfcp.f_teid.ipv4_addr", Kind::Plain),
    ("pfcp.apply_action.forw", Kind::Plain),
    ("pfcp.apply_action.drop", Kind::Plain),
    ("pfcp.apply_action.buff", Kind::Plain),
    ("pfcp.outer_hdr_desc", Kind::Plain),
    ("pfcp.outer_hdr_creation.teid", Kind::Plain),
    ("pfcp.ue_ip_addr_ipv4", Kind::UeIp),
    // HTTP/2 (SBI)
    ("http2.type", Kind::Plain),
    ("http2.streamid", Kind::Plain),
    ("http2.flags.end_stream", Kind::Plain),
    ("http2.headers.method", Kind::Plain),
    ("http2.headers.status", Kind::Plain),
    ("http2.headers.content_type", Kind::Plain),
    ("http2.headers.path", Kind::Path),
    // Diameter
    ("diameter.cmd.code", Kind::Plain),
    ("diameter.flags.request", Kind::Plain),
    ("diameter.applicationId", Kind::Plain),
    ("diameter.hopbyhopid", Kind::Plain),
    ("diameter.endtoendid", Kind::Plain),
    ("diameter.Result-Code", Kind::Plain),
    ("diameter.Experimental-Result-Code", Kind::Plain),
    ("diameter.Origin-Host", Kind::Plain),
    ("diameter.Origin-Realm", Kind::Plain),
    ("diameter.Destination-Host", Kind::Plain),
    ("diameter.Destination-Realm", Kind::Plain),
    ("diameter.Auth-Session-State", Kind::Plain),
    ("diameter.RAT-Type", Kind::Plain),
    ("diameter.ULR-Flags", Kind::Plain),
    ("diameter.ULA-Flags", Kind::Plain),
    ("diameter.Cancellation-Type", Kind::Plain),
    ("diameter.Service-Selection", Kind::Plain),
    ("diameter.Called-Station-Id", Kind::Plain),
    ("diameter.CC-Request-Type", Kind::Plain),
    ("diameter.CC-Request-Number", Kind::Plain),
    ("diameter.Visited-PLMN-Id", Kind::Plain),
    ("diameter.User-Name", Kind::Subscriber),
    ("diameter.Subscription-Id-Data", Kind::Subscriber),
    ("diameter.Framed-IP-Address.IPv4", Kind::UeIp),
    // SIP
    ("sip.Method", Kind::Plain),
    ("sip.Status-Code", Kind::Plain),
    ("sip.CSeq.method", Kind::Plain),
    ("sip.CSeq.seq", Kind::Plain),
    ("sip.Content-Type", Kind::Plain),
    ("sip.Expires", Kind::Plain),
    ("sip.Event", Kind::Plain),
    ("sip.Reason", Kind::Plain),
    ("sip.Via.transport", Kind::Plain),
    ("sip.r-uri.user", Kind::Subscriber),
    ("sip.from.user", Kind::Subscriber),
    ("sip.to.user", Kind::Subscriber),
];

/// Clés JSON des corps SBI (couche `json`), sortantes sous `json:<clé>`.
pub(crate) const ALLOWED_JSON_KEYS: &[(&str, Kind)] = &[
    ("cause", Kind::Plain),
    ("status", Kind::Plain),
    ("title", Kind::Plain),
    ("pduSessionId", Kind::Plain),
    ("dnn", Kind::Plain),
    ("sst", Kind::Plain),
    ("sd", Kind::Plain),
    ("anType", Kind::Plain),
    ("ratType", Kind::Plain),
    ("requestType", Kind::Plain),
    ("nfType", Kind::Plain),
    ("nfStatus", Kind::Plain),
    ("servingNetworkName", Kind::Plain),
    ("supi", Kind::Subscriber),
    ("gpsi", Kind::Msisdn),
    ("pei", Kind::Equipment),
    ("ueIpv4Address", Kind::UeIp),
];

/// Messages NAS 5GS refusés : Authentication Request (0x56), Response
/// (0x57), Failure (0x59, AUTS) et Result (0x5a, EAP).
const REFUSED_NAS_5GS: &[u64] = &[0x56, 0x57, 0x59, 0x5a];
/// Messages EMM refusés : Authentication Request (0x52), Response (0x53),
/// Failure (0x5c, AUTS).
const REFUSED_NAS_EPS: &[u64] = &[0x52, 0x53, 0x5c];
/// Diameter Authentication-Information (AIR/AIA, S6a).
const REFUSED_DIAMETER_COMMANDS: &[u64] = &[318];
/// AVP d'authentification S6a : Authentication-Info (1413),
/// E-UTRAN-Vector (1414), Requested-EUTRAN-Authentication-Info (1408),
/// RAND (1447), XRES (1448), AUTN (1449), KASME (1450).
const REFUSED_DIAMETER_AVPS: &[u64] = &[1408, 1413, 1414, 1447, 1448, 1449, 1450];
/// Champs tshark d'authentification : leur seule présence refuse.
const REFUSED_FIELDS: &[&str] = &[
    "gsm_a.dtap.rand",
    "gsm_a.dtap.autn",
    "gsm_a.dtap.xres",
    "gsm_a.dtap.auts",
    "nas_eps.emm.res",
    "diameter.RAND",
    "diameter.XRES",
    "diameter.AUTN",
    "diameter.KASME",
    "diameter.Authentication-Info",
    "diameter.E-UTRAN-Vector",
];
/// Services SBI d'authentification.
const REFUSED_SBI_SERVICES: &[&str] = &["nudm-ueau", "nausf-auth"];
/// Clés JSON d'authentification (TS 29.503, 29.509) : leur présence refuse.
const REFUSED_JSON_KEYS: &[&str] = &[
    "authenticationvector",
    "5gauthdata",
    "rand",
    "autn",
    "xres",
    "xresstar",
    "hxresstar",
    "kausf",
    "kseaf",
    "ck",
    "ik",
    "ckprime",
    "ikprime",
    // P-0, reprise (CLAUDE1 7360795683 point 1) — Namf_Communication
    // UEContextTransfer / CreateUEContext.
    "keyamf",
    "seafdata",
];

/// Garde anti-clé : jetons de NOM (découpés sur la ponctuation et la casse
/// chameau) qui font échouer la réponse.
const GUARD_NAME_TOKENS: &[&str] = &[
    "rand",
    "autn",
    "res",
    "xres",
    "hxres",
    "auts",
    "resstar",
    "xresstar",
    "hxresstar",
    "kausf",
    "kseaf",
    "kamf",
    "k",
    "opc",
    "kasme",
    "ck",
    "ik",
    "ckprime",
    "ikprime",
    "securitykey",
    "nexthopnh",
    "nh",
    "kgnb",
    "kenb",
    "keyamf",
    "seafdata",
];
/// Garde anti-clé : jetons de VALEUR. Plus courte que la liste des noms :
/// `k`, `ck`, `ik`, `res`, `nh` sont trop fréquents dans un texte ordinaire.
const GUARD_VALUE_TOKENS: &[&str] = &[
    "rand",
    "autn",
    "xres",
    "hxres",
    "auts",
    "resstar",
    "xresstar",
    "hxresstar",
    "kausf",
    "kseaf",
    "kamf",
    "opc",
    "kasme",
    "ckprime",
    "ikprime",
    "securitykey",
    "nexthopnh",
    "kgnb",
    "kenb",
    "keyamf",
    "seafdata",
];

#[derive(Debug, PartialEq)]
pub(crate) enum DecodeOutcome {
    /// `{"protocols":[…],"fields":[{"protocol","field","value"}…]}`.
    Decoded(Value),
    /// Message d'authentification : la raison, sans aucune valeur.
    Refused(&'static str),
    /// La garde a vu une clé : le nom du champ fautif seulement, jamais sa
    /// valeur.
    GuardTripped(String),
}

/// Point d'entrée : la sortie tshark d'un paquet, la clé du vault.
pub(crate) fn decoded_view(tshark_json: &Value, key: &PseudonymKey) -> DecodeOutcome {
    let Some(layers) = packet_layers(tshark_json) else {
        return DecodeOutcome::Decoded(json!({"protocols":[],"fields":[]}));
    };
    if let Some(reason) = refusal(layers) {
        return DecodeOutcome::Refused(reason);
    }
    let mut protocols = Vec::new();
    let mut fields = Vec::new();
    for (layer, tree) in layers {
        if !ALLOWED_LAYERS.contains(&layer.as_str()) {
            continue;
        }
        let before = fields.len();
        collect(layer, tree, key, &mut fields);
        if fields.len() > before {
            protocols.push(Value::String(layer.clone()));
        }
    }
    for field in &fields {
        let name = field["field"].as_str().unwrap_or_default();
        let value = field["value"].as_str().unwrap_or_default();
        if guard_trips(name, value) {
            return DecodeOutcome::GuardTripped(name.to_owned());
        }
    }
    DecodeOutcome::Decoded(json!({"protocols": protocols, "fields": fields}))
}

/// `[ { "_source": { "layers": {…} } } ]`, ou l'objet seul.
fn packet_layers(tshark_json: &Value) -> Option<&Map<String, Value>> {
    let packet = match tshark_json {
        Value::Array(packets) => packets.first()?,
        other => other,
    };
    packet.get("_source")?.get("layers")?.as_object()
}

/// Chaque feuille `(nom, valeur texte)` d'un arbre tshark, dans l'ordre.
fn leaves<'a>(node: &'a Value, out: &mut Vec<(&'a str, &'a str)>) {
    if let Value::Object(map) = node {
        for (name, value) in map {
            match value {
                Value::String(text) => out.push((name.as_str(), text.as_str())),
                Value::Array(items) => {
                    for item in items {
                        match item {
                            Value::String(text) => out.push((name.as_str(), text.as_str())),
                            other => leaves(other, out),
                        }
                    }
                }
                other => leaves(other, out),
            }
        }
    }
}

/// `0x56`, `0x00000056` ou `86`.
fn numeric(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn refusal(layers: &Map<String, Value>) -> Option<&'static str> {
    if layers.contains_key("eap") {
        return Some("EAP");
    }
    let mut all = Vec::new();
    for tree in layers.values() {
        leaves(tree, &mut all);
    }
    for (name, value) in all {
        let number = || numeric(value);
        match name {
            "nas_5gs.mm.message_type" if number().is_some_and(|n| REFUSED_NAS_5GS.contains(&n)) => {
                return Some("NAS_5GS_AUTHENTICATION");
            }
            "nas_eps.nas_msg_emm_type"
                if number().is_some_and(|n| REFUSED_NAS_EPS.contains(&n)) =>
            {
                return Some("NAS_EPS_AUTHENTICATION");
            }
            "diameter.cmd.code"
                if number().is_some_and(|n| REFUSED_DIAMETER_COMMANDS.contains(&n)) =>
            {
                return Some("DIAMETER_AUTHENTICATION_INFORMATION");
            }
            "diameter.avp.code" if number().is_some_and(|n| REFUSED_DIAMETER_AVPS.contains(&n)) => {
                return Some("DIAMETER_AUTHENTICATION_AVP");
            }
            "json.key" if REFUSED_JSON_KEYS.contains(&value.to_ascii_lowercase().as_str()) => {
                return Some("SBI_AUTHENTICATION_BODY");
            }
            _ => {}
        }
        if REFUSED_FIELDS.contains(&name) {
            return Some("AUTHENTICATION_FIELD");
        }
        if name.starts_with("http2.") {
            let lower = value.to_ascii_lowercase();
            if REFUSED_SBI_SERVICES
                .iter()
                .any(|service| lower.contains(service))
            {
                return Some("SBI_AUTHENTICATION_SERVICE");
            }
        }
    }
    None
}

fn kind_of(name: &str) -> Option<Kind> {
    ALLOWED_FIELDS
        .iter()
        .find(|(allowed, _)| *allowed == name)
        .map(|(_, kind)| *kind)
}

fn json_kind_of(name: &str) -> Option<(&'static str, Kind)> {
    ALLOWED_JSON_KEYS
        .iter()
        .find(|(allowed, _)| *allowed == name)
        .copied()
}

fn collect(layer: &str, node: &Value, key: &PseudonymKey, out: &mut Vec<Value>) {
    let Value::Object(map) = node else {
        return;
    };
    // Membre JSON d'un corps SBI : `json.key` et sa valeur sont frères.
    if let Some(Value::String(member)) = map.get("json.key") {
        if let Some((allowed, kind)) = json_kind_of(member) {
            let value = [
                "json.value.string",
                "json.value.number",
                "json.value.true",
                "json.value.false",
            ]
            .iter()
            .find_map(|name| map.get(*name).and_then(Value::as_str));
            if let Some(value) = value {
                push(
                    out,
                    layer,
                    &format!("json:{allowed}"),
                    transform(kind, value, key),
                );
            }
        }
    }
    for (name, value) in map {
        match value {
            Value::String(text) => {
                if let Some(kind) = kind_of(name) {
                    push(out, layer, name, transform(kind, text, key));
                }
            }
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(text) => {
                            if let Some(kind) = kind_of(name) {
                                push(out, layer, name, transform(kind, text, key));
                            }
                        }
                        other => collect(layer, other, key, out),
                    }
                }
            }
            other => collect(layer, other, key, out),
        }
    }
}

fn push(out: &mut Vec<Value>, layer: &str, name: &str, value: String) {
    out.push(json!({"protocol": layer, "field": name, "value": value}));
}

fn digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

fn transform(kind: Kind, value: &str, key: &PseudonymKey) -> String {
    match kind {
        Kind::Plain => value.to_owned(),
        Kind::Subscriber => subscriber(value, key),
        Kind::Msisdn => {
            let number = digits(value);
            pseudonym(key, "gpsi-msisdn", format!("msisdn-{number}").as_bytes())
        }
        Kind::Equipment => {
            let lower = value.trim().to_ascii_lowercase();
            let text = if lower.starts_with("imei-") || lower.starts_with("imeisv-") {
                lower
            } else {
                let number = digits(value);
                let prefix = if number.len() == 16 { "imeisv" } else { "imei" };
                format!("{prefix}-{number}")
            };
            pseudonym(key, "pei", text.as_bytes())
        }
        Kind::UeIp => pseudonym_ip_text(key, value.trim())
            .unwrap_or_else(|| pseudonym(key, "pfcp-ue-ip", value.trim().as_bytes())),
        Kind::Path => pseudonymize_path(value, key),
    }
}

/// IMSI / SUPI / MSIN / User-Name : chiffres canoniques au domaine abonné ;
/// une SUCI ou un NAI reste opaque (pseudonyme de son texte).
fn subscriber(value: &str, key: &PseudonymKey) -> String {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("suci-") || lower.starts_with("nai-") || lower.contains('@') {
        return pseudonym(
            key,
            event_schema::SUBSCRIBER_PSEUDO_DOMAIN,
            lower.as_bytes(),
        );
    }
    if lower.starts_with("msisdn-") || lower.starts_with("gpsi-") || lower.starts_with("tel:") {
        let number = digits(trimmed);
        return pseudonym(key, "gpsi-msisdn", format!("msisdn-{number}").as_bytes());
    }
    pseudonym_subscriber_text(key, trimmed.as_bytes())
}

/// Segments d'identité d'un chemin SBI (`imsi-…`, `supi-…`, `suci-…`,
/// `nai-…`, `msisdn-…`, `gpsi-…`, `imei-…`, `imeisv-…`, ou 10 chiffres et
/// plus : IMSI, MSISDN) remplacés par leur pseudonyme ; le reste du chemin est gardé.
fn pseudonymize_path(path: &str, key: &PseudonymKey) -> String {
    let mut out = String::with_capacity(path.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if !token.is_empty() {
            out.push_str(&path_token(token, key));
            token.clear();
        }
    };
    for ch in path.chars() {
        if matches!(ch, '/' | '?' | '&' | '=' | ',') {
            flush(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn path_token(token: &str, key: &PseudonymKey) -> String {
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("imei-") || lower.starts_with("imeisv-") {
        return transform(Kind::Equipment, token, key);
    }
    if ["imsi-", "supi-", "suci-", "nai-", "msisdn-", "gpsi-"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
        || (token.len() >= 10 && token.bytes().all(|b| b.is_ascii_digit()))
    {
        return subscriber(token, key);
    }
    token.to_owned()
}

/// Jetons d'un nom : découpe sur tout caractère non alphanumérique puis sur
/// la casse chameau, en minuscules ; plus chaque segment entier.
fn name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if segment.is_empty() {
            continue;
        }
        tokens.push(segment.to_ascii_lowercase());
        let mut current = String::new();
        let chars: Vec<char> = segment.chars().collect();
        for (index, ch) in chars.iter().enumerate() {
            let boundary = index > 0
                && ch.is_ascii_uppercase()
                && (chars[index - 1].is_ascii_lowercase()
                    || chars.get(index + 1).is_some_and(char::is_ascii_lowercase));
            if boundary && !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            current.push(*ch);
        }
        if !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
        }
    }
    tokens
}

/// Dernier rempart : vrai si le nom ou la valeur ressemble à une clé ou à
/// un vecteur d'authentification.
pub(crate) fn guard_trips(name: &str, value: &str) -> bool {
    let name_hit = name_tokens(name)
        .iter()
        .any(|token| GUARD_NAME_TOKENS.contains(&token.as_str()));
    let value_hit = name_tokens(value)
        .iter()
        .any(|token| GUARD_VALUE_TOKENS.contains(&token.as_str()));
    name_hit || value_hit || is_key_sized_hex(value)
}

/// P-0, reprise (CLAUDE1 7360795683 point 3) — règle de valeur : une chaîne
/// hexadécimale de 32 ou 64 octets exactement (`aa:bb:…`, `aabb…` ou
/// `0xaabb…`), la taille d'une clé (KgNB, KAMF, KAUSF, KSEAF…). Un
/// pseudonyme (`psn-` et 16 octets) n'a ni cette forme ni cette taille.
fn is_key_sized_hex(value: &str) -> bool {
    let trimmed = value.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let compact: String = body.chars().filter(|c| *c != ':').collect();
    (compact.len() == 64 || compact.len() == 128) && compact.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 2.28.1 (ANR2 OIRAN-POLARIS #13 7387431798, FAIL du gate 2.28.0 ; cœur
/// 7387482440 §1) — le refus ne repose plus sur la seule dissection tshark
/// du paquet. `events` : chaque event de l'Analyzer qui référence ce paquet
/// (`packet_value_for`). `stream_paths` : les `(http2.streamid, :path)` des
/// trames HEADERS des flux de ce paquet, lus par un second passage tshark
/// sur la même capture.
pub(crate) fn decoded_view_for(
    tshark_json: &Value,
    key: &PseudonymKey,
    events: &[Value],
    stream_paths: &[(u64, String)],
) -> DecodeOutcome {
    // 1. Un seul event d'authentification parmi ceux du paquet suffit.
    if let Some(reason) = events.iter().find_map(event_refusal) {
        return DecodeOutcome::Refused(reason);
    }
    // 2. Fail-closed : un SBI que tshark n'a pas disséqué en HTTP/2 (port
    //    non déclaré, préface ou table HPACK absentes en milieu de flux)
    //    ne sort jamais, même vide.
    let sbi = events.iter().any(|event| {
        event["protocol"].as_str() == Some("SBI-HTTP2")
            || event["interface"].as_str() == Some("SBI")
    });
    let (_, streams) = sbi_streams(tshark_json);
    if sbi && streams.is_empty() && !has_http2_layer(tshark_json) {
        return DecodeOutcome::Refused("SBI_NOT_DISSECTED");
    }
    // 3. Refus par le flux entier : chaque flux du paquet doit avoir un
    //    `:path` résoluble, et aucun ne doit viser un service refusé.
    for stream in &streams {
        let mut paths = stream_paths
            .iter()
            .filter(|(id, _)| id == stream)
            .map(|(_, path)| path.to_ascii_lowercase())
            .peekable();
        if paths.peek().is_none() {
            return DecodeOutcome::Refused("SBI_PATH_UNRESOLVED");
        }
        if paths.any(|path| {
            REFUSED_SBI_SERVICES
                .iter()
                .chain(REFUSED_SBI_PATH_TOKENS)
                .any(|service| path.contains(service))
        }) {
            return DecodeOutcome::Refused("SBI_AUTHENTICATION_SERVICE");
        }
    }
    // 4. Le refus et la garde par les champs tshark, inchangés.
    decoded_view(tshark_json, key)
}

/// Segments de chemin d'authentification, en plus des services refusés.
const REFUSED_SBI_PATH_TOKENS: &[&str] = &["ue-authentications", "generate-auth-data"];

/// 2.28.2 — le code HTTP d'un motif de refus : un SBI non résolu n'est pas
/// un vecteur d'authentification.
pub(crate) fn refusal_code(reason: &str) -> &'static str {
    match reason {
        "SBI_NOT_DISSECTED" | "SBI_PATH_UNRESOLVED" => "DECODE_UNAVAILABLE_SBI_UNRESOLVED",
        _ => "DECODE_REFUSED_AUTH_VECTOR",
    }
}

/// Refus d'après l'event de l'Analyzer (son propre décodage, état HPACK
/// compris), sans aucune valeur.
pub(crate) fn event_refusal(event: &Value) -> Option<&'static str> {
    let name = event["message_name"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let tree = &event["information_elements"];
    let tree_text = tree.to_string().to_ascii_lowercase();
    if REFUSED_SBI_SERVICES
        .iter()
        .chain(REFUSED_SBI_PATH_TOKENS)
        .any(|service| name.contains(service) || tree_text.contains(service))
    {
        return Some("SBI_AUTHENTICATION_SERVICE");
    }
    if name.contains("authentication") || name.contains("auth-data") {
        return Some("EVENT_AUTHENTICATION");
    }
    if has_refused_json_key(tree) {
        return Some("SBI_AUTHENTICATION_BODY");
    }
    None
}

fn has_refused_json_key(node: &Value) -> bool {
    match node {
        Value::Object(map) => map.iter().any(|(name, value)| {
            REFUSED_JSON_KEYS.contains(&name.to_ascii_lowercase().as_str())
                || has_refused_json_key(value)
        }),
        Value::Array(items) => items.iter().any(has_refused_json_key),
        _ => false,
    }
}

fn has_http2_layer(tshark_json: &Value) -> bool {
    packet_layers(tshark_json).is_some_and(|layers| layers.contains_key("http2"))
}

/// `(tcp.stream, flux HTTP/2 non nuls)` du paquet, pour le second passage.
/// Le flux 0 (SETTINGS, PING, WINDOW_UPDATE de connexion) n'a jamais de
/// `:path`.
pub(crate) fn sbi_streams(tshark_json: &Value) -> (Option<u64>, Vec<u64>) {
    let Some(layers) = packet_layers(tshark_json) else {
        return (None, Vec::new());
    };
    let mut tcp = Vec::new();
    if let Some(tree) = layers.get("tcp") {
        leaves(tree, &mut tcp);
    }
    let tcp_stream = tcp
        .iter()
        .find(|(name, _)| *name == "tcp.stream")
        .and_then(|(_, value)| numeric(value));
    let mut http2 = Vec::new();
    if let Some(tree) = layers.get("http2") {
        leaves(tree, &mut http2);
    }
    let mut streams = http2
        .iter()
        .filter(|(name, _)| *name == "http2.streamid")
        .filter_map(|(_, value)| numeric(value))
        .filter(|id| *id != 0)
        .collect::<Vec<_>>();
    streams.sort_unstable();
    streams.dedup();
    (tcp_stream, streams)
}

/// Les couples `(http2.streamid, http2.headers.path)` d'une sortie tshark
/// JSON, appariés trame par trame : chaque objet qui porte directement un
/// `http2.streamid` donne ses `:path`, et seulement les siens.
pub(crate) fn stream_paths_from(tshark_json: &Value) -> Vec<(u64, String)> {
    fn frames(node: &Value, out: &mut Vec<(u64, String)>) {
        match node {
            Value::Object(map) => {
                if let Some(id) = map
                    .get("http2.streamid")
                    .and_then(Value::as_str)
                    .and_then(numeric)
                {
                    let mut all = Vec::new();
                    leaves(node, &mut all);
                    out.extend(
                        all.into_iter()
                            .filter(|(name, _)| *name == "http2.headers.path")
                            .map(|(_, path)| (id, path.to_owned())),
                    );
                    return;
                }
                map.values().for_each(|value| frames(value, out));
            }
            Value::Array(items) => items.iter().for_each(|item| frames(item, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    frames(tshark_json, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PseudonymKey {
        PseudonymKey::from_bytes([7; 32])
    }

    /// Sortie tshark synthétique d'un paquet : `layers` donné.
    fn packet(layers: Value) -> Value {
        json!([{"_index": "packets-synthetic", "_source": {"layers": layers}}])
    }

    // Valeurs synthétiques, aucune issue d'une capture : IMSI de test
    // 001-01, IMEI de test, IP de documentation (RFC 5737).
    const IMSI: &str = "001010123456789";
    const MSIN: &str = "0123456789";
    const IMEISV: &str = "3534900698733190";

    fn registration_request() -> Value {
        packet(json!({
            "frame": {"frame.number": "1", "frame.protocols": "eth:ip:sctp:ngap:nas-5gs"},
            "ip": {"ip.src": "192.0.2.10", "ip.dst": "192.0.2.20"},
            "ngap": {
                "ngap.NGAP_PDU": "0",
                "ngap.NGAP_PDU_tree": {"ngap.initiatingMessage_element": {
                    "ngap.procedureCode": "15",
                    "ngap.criticality": "1",
                    "ngap.value_element": {"ngap.protocolIEs": "4", "ngap.protocolIEs_tree": [
                        {"ngap.ProtocolIE_Field_element": {"ngap.id": "85", "ngap.RAN_UE_NGAP_ID": "1"}},
                        {"ngap.ProtocolIE_Field_element": {"ngap.id": "90", "ngap.RRCEstablishmentCause": "3"}},
                        {"ngap.ProtocolIE_Field_element": {"ngap.id": "121", "ngap.tAC": "1",
                            "ngap.nRCellIdentity": "0x000000010", "e212.mcc": "1", "e212.mnc": "1"}},
                        {"ngap.ProtocolIE_Field_element": {"ngap.id": "38", "ngap.NAS_PDU": "7e:00:41:79",
                            "nas-5gs": {
                                "nas_5gs.epd": "126",
                                "nas_5gs.security_header_type": "0",
                                "nas_5gs.mm.message_type": "0x41",
                                "nas_5gs.mm.5gs_reg_type": "1",
                                "nas_5gs.mm.nas_key_set_id": "7",
                                "5GS mobile identity": {
                                    "nas_5gs.mm.type_id": "1",
                                    "nas_5gs.mm.suci.supi_fmt": "0",
                                    "e212.mcc": "1",
                                    "e212.mnc": "1",
                                    "nas_5gs.mm.suci.scheme_id": "0",
                                    "nas_5gs.mm.suci.msin": MSIN,
                                    "e212.assoc.imsi": IMSI
                                },
                                "nas_5gs.mm.imeisv": IMEISV
                            }
                        }}
                    ]}
                }}
            }
        }))
    }

    fn field<'a>(view: &'a Value, name: &str) -> Vec<&'a str> {
        view["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["field"] == name)
            .map(|row| row["value"].as_str().unwrap())
            .collect()
    }

    /// Garde 1 — un Registration Request NGAP sort décodé et pseudonymisé.
    #[test]
    fn a_registration_request_is_decoded_and_pseudonymized_p0() {
        let DecodeOutcome::Decoded(view) = decoded_view(&registration_request(), &key()) else {
            panic!("registration request must be decoded");
        };
        assert_eq!(field(&view, "ngap.procedureCode"), ["15"]);
        assert_eq!(field(&view, "ngap.RAN_UE_NGAP_ID"), ["1"]);
        assert_eq!(field(&view, "ngap.RRCEstablishmentCause"), ["3"]);
        assert_eq!(field(&view, "nas_5gs.mm.message_type"), ["0x41"]);
        assert_eq!(field(&view, "nas_5gs.mm.5gs_reg_type"), ["1"]);
        let imsi = field(&view, "e212.assoc.imsi");
        assert_eq!(
            imsi,
            [pseudonym_subscriber_text(&key(), IMSI.as_bytes()).as_str()]
        );
        assert!(imsi[0].starts_with("psn-"));
        let msin = field(&view, "nas_5gs.mm.suci.msin");
        assert_eq!(msin.len(), 1);
        assert!(msin[0].starts_with("psn-"));
        let imeisv = field(&view, "nas_5gs.mm.imeisv");
        assert_eq!(
            imeisv,
            [pseudonym(&key(), "pei", format!("imeisv-{IMEISV}").as_bytes()).as_str()]
        );
        assert_eq!(view["protocols"], json!(["ngap"]));
        let text = view.to_string();
        for clear in [IMSI, MSIN, IMEISV, "192.0.2.10", "7e:00:41:79"] {
            assert!(!text.contains(clear), "{clear} left in clear: {text}");
        }
        // Cellule et TAC : hors liste (question au cœur sans réponse).
        assert!(field(&view, "ngap.tAC").is_empty());
        assert!(field(&view, "ngap.nRCellIdentity").is_empty());
    }

    /// Garde 2 — une Authentication Response NAS sort refusée (403).
    #[test]
    fn a_nas_authentication_response_is_refused_p0() {
        let response = packet(json!({
            "ngap": {"ngap.procedureCode": "46", "ngap.NAS_PDU": "7e:00:57",
                "nas-5gs": {"nas_5gs.epd": "126", "nas_5gs.mm.message_type": "0x57",
                    "Authentication response parameter": {"gsm_a.dtap.res": "00:11:22:33"}}}
        }));
        assert_eq!(
            decoded_view(&response, &key()),
            DecodeOutcome::Refused("NAS_5GS_AUTHENTICATION")
        );
        let request = packet(json!({"ngap": {"nas-5gs": {"nas_5gs.mm.message_type": "86"}}}));
        assert_eq!(
            decoded_view(&request, &key()),
            DecodeOutcome::Refused("NAS_5GS_AUTHENTICATION")
        );
        let eps = packet(json!({"s1ap": {"nas-eps": {"nas_eps.nas_msg_emm_type": "0x53"}}}));
        assert_eq!(
            decoded_view(&eps, &key()),
            DecodeOutcome::Refused("NAS_EPS_AUTHENTICATION")
        );
    }

    /// Garde 3 — une AIA Diameter sort refusée (403), de même qu'un corps
    /// ou un service SBI d'authentification.
    #[test]
    fn a_diameter_aia_and_sbi_authentication_are_refused_p0() {
        let aia = packet(json!({"diameter": {
            "diameter.flags.request": "0", "diameter.cmd.code": "318",
            "diameter.Result-Code": "2001"
        }}));
        assert_eq!(
            decoded_view(&aia, &key()),
            DecodeOutcome::Refused("DIAMETER_AUTHENTICATION_INFORMATION")
        );
        let vector = packet(json!({"diameter": {"diameter.cmd.code": "316",
            "diameter.avp_tree": [{"diameter.avp.code": "1413"}]}}));
        assert_eq!(
            decoded_view(&vector, &key()),
            DecodeOutcome::Refused("DIAMETER_AUTHENTICATION_AVP")
        );
        let ueau = packet(json!({"http2": {"http2.headers.method": "POST",
            "http2.headers.path": "/nudm-ueau/v1/suci-0-001-01-0-0-0-0123456789/security-information/generate-auth-data"}}));
        assert_eq!(
            decoded_view(&ueau, &key()),
            DecodeOutcome::Refused("SBI_AUTHENTICATION_SERVICE")
        );
        let body = packet(json!({"http2": {"http2.headers.status": "201"},
        "json": {"json.object_tree": {"json.member_tree": [
            {"json.key": "authType", "json.value.string": "5G_AKA"},
            {"json.key": "5gAuthData", "json.value.string": "{}"}
        ]}}}));
        assert_eq!(
            decoded_view(&body, &key()),
            DecodeOutcome::Refused("SBI_AUTHENTICATION_BODY")
        );
        let eap = packet(json!({"ngap": {}, "eap": {"eap.code": "1"}}));
        assert_eq!(decoded_view(&eap, &key()), DecodeOutcome::Refused("EAP"));
    }

    /// Garde 4 — un champ injecté `kausf` dans un champ sortant fait
    /// échouer toute la réponse (500), sans sortie partielle.
    #[test]
    fn an_injected_kausf_trips_the_guard_p0() {
        let injected = packet(json!({"ngap": {
            "ngap.procedureCode": "15",
            "ngap.RRCEstablishmentCause": "kausf=00112233445566778899aabbccddeeff"
        }}));
        assert_eq!(
            decoded_view(&injected, &key()),
            DecodeOutcome::GuardTripped("ngap.RRCEstablishmentCause".into())
        );
        assert!(guard_trips("json:kausf", "x"));
        assert!(guard_trips("ngap.SecurityKey", "00"));
        assert!(guard_trips("json:xresStar", "00"));
        assert!(guard_trips("gsm_a.dtap.rand", "00"));
        assert!(!guard_trips("ngap.RRCEstablishmentCause", "3"));
    }

    /// P-0, reprise (cœur #13 7381796968 §2 ; CLAUDE1 7360795683 point 1) —
    /// `keyAmf` et `seafData` (Namf_Communication UEContextTransfer,
    /// CreateUEContext) portent des clés : un corps qui les contient est
    /// refusé, et la garde les nomme.
    #[test]
    fn key_amf_and_seaf_data_are_refused_and_named_in_the_guard_p0() {
        for member in ["keyAmf", "seafData"] {
            let body = packet(json!({"http2": {"http2.headers.status": "201"},
            "json": {"json.object_tree": {"json.member_tree": [
                {"json.key": "supi", "json.value.string": format!("imsi-{IMSI}")},
                {"json.key": member, "json.value.string": "{}"}
            ]}}}));
            assert_eq!(
                decoded_view(&body, &key()),
                DecodeOutcome::Refused("SBI_AUTHENTICATION_BODY"),
                "{member}"
            );
            assert!(guard_trips(&format!("json:{member}"), "x"), "{member}");
        }
    }

    /// 2.67.70-e (C2, mutation « clé servie par l'API », cœur #16 7894377314)
    /// — une K_SEAF (`kseaf`, `kSeaf`) dans un corps SBI qui n'est pas celui
    /// d'un service d'authentification : le corps est refusé, et la garde la
    /// nomme. Avant, retirer `kseaf` des trois listes ne faisait échouer
    /// aucun test (les autres couches la refusaient sous un autre nom).
    #[test]
    fn a_k_seaf_is_refused_and_named_in_the_guard_c2() {
        for member in ["kseaf", "kSeaf"] {
            let body = packet(json!({"http2": {"http2.headers.status": "200"},
            "json": {"json.object_tree": {"json.member_tree": [
                {"json.key": "supi", "json.value.string": format!("imsi-{IMSI}")},
                {"json.key": member, "json.value.string": "{}"}
            ]}}}));
            assert_eq!(
                decoded_view(&body, &key()),
                DecodeOutcome::Refused("SBI_AUTHENTICATION_BODY"),
                "{member}"
            );
            assert!(guard_trips(&format!("json:{member}"), "x"), "{member}");
        }
        assert!(!guard_trips("json:seafinfo", "x"), "an ordinary name is not a key");
    }

    /// P-0, reprise (CLAUDE1 7360795683 point 3) — règle de valeur : une
    /// chaîne hexadécimale de 32 ou 64 octets (avec ou sans `:`) dans un
    /// champ sortant fait échouer toute la réponse. Un pseudonyme
    /// (`psn-` et 16 octets) ou une valeur courte ne la font pas échouer.
    #[test]
    fn a_key_sized_hex_value_trips_the_guard_p0() {
        let bytes32 = (0..32)
            .map(|i| format!("{:02x}", i * 7 % 256))
            .collect::<Vec<_>>();
        let bytes64 = (0..64)
            .map(|i| format!("{:02x}", i * 5 % 256))
            .collect::<Vec<_>>();
        assert!(guard_trips(
            "ngap.RRCEstablishmentCause",
            &bytes32.join(":")
        ));
        assert!(guard_trips("ngap.RRCEstablishmentCause", &bytes32.concat()));
        assert!(guard_trips("ngap.RRCEstablishmentCause", &bytes64.concat()));
        assert!(guard_trips(
            "ngap.RRCEstablishmentCause",
            &format!("0x{}", bytes32.concat())
        ));
        assert!(!guard_trips(
            "ngap.RRCEstablishmentCause",
            &bytes32[..16].concat()
        ));
        assert!(!guard_trips(
            "json:supi",
            &pseudonym(&key(), "subscriber", b"imsi-1")
        ));
        assert!(!guard_trips("ngap.RRCEstablishmentCause", "3"));
        let injected = packet(json!({"ngap": {
            "ngap.procedureCode": "15",
            "ngap.RRCEstablishmentCause": bytes32.join(":")
        }}));
        assert_eq!(
            decoded_view(&injected, &key()),
            DecodeOutcome::GuardTripped("ngap.RRCEstablishmentCause".into())
        );
    }

    /// P-0, reprise (CLAUDE1 7360795683 point 1) — un
    /// `InitialContextSetupRequest` synthétique : sa `SecurityKey` (KgNB,
    /// IE 94) et son `NextHopChainingCount` ne sortent jamais, et la
    /// réponse reste servie.
    #[test]
    fn an_initial_context_setup_request_never_outputs_its_security_key_p0() {
        let kgnb = (0..32)
            .map(|i| format!("{:02x}", 255 - i))
            .collect::<Vec<_>>();
        let ics = packet(json!({
            "frame": {"frame.number": "3", "frame.protocols": "eth:ip:sctp:ngap"},
            "ngap": {"ngap.NGAP_PDU_tree": {"ngap.initiatingMessage_element": {
                "ngap.procedureCode": "14",
                "ngap.value_element": {"ngap.protocolIEs_tree": [
                    {"ngap.ProtocolIE_Field_element": {"ngap.id": "10", "ngap.AMF_UE_NGAP_ID": "1"}},
                    {"ngap.ProtocolIE_Field_element": {"ngap.id": "85", "ngap.RAN_UE_NGAP_ID": "1"}},
                    {"ngap.ProtocolIE_Field_element": {"ngap.id": "94", "ngap.SecurityKey": kgnb.join(":")}},
                    {"ngap.ProtocolIE_Field_element": {"ngap.id": "31", "ngap.NextHopChainingCount": "2"}}
                ]}
            }}}
        }));
        let DecodeOutcome::Decoded(view) = decoded_view(&ics, &key()) else {
            panic!("InitialContextSetupRequest must be decoded");
        };
        let text = view.to_string();
        assert!(!text.contains(&kgnb.join(":")), "{text}");
        assert!(!text.contains(&kgnb.concat()), "{text}");
        assert!(
            !text.contains("SecurityKey") && !text.contains("NextHopChainingCount"),
            "{text}"
        );
    }

    /// P-0, reprise (CLAUDE1 7360795683 point 3) — la garde compare des
    /// jetons EXACTS. Des noms qui contiennent `k`, `res`, `ik` ou `nh` en
    /// sous-chaîne ne bloquent pas une réponse ordinaire. Mutation : une
    /// correspondance par sous-chaîne rend ce test rouge.
    #[test]
    fn exact_tokens_never_block_an_ordinary_response_p0() {
        for (name, value) in [
            ("ngap.transportLayerAddress", "192.0.2.1"),
            ("nas_5gs.mm.nas_key_set_id", "7"),
            ("pfcp.resource_id", "1"),
            ("ngap.RAN_UE_NGAP_ID", "1"),
            ("http2.headers.content_type", "application/json"),
            ("ngap.linkType", "unknown"),
        ] {
            assert!(!guard_trips(name, value), "{name}={value}");
        }
    }

    /// La liste blanche et la garde sont cohérentes : aucun champ autorisé
    /// ne ferait déclencher la garde par son nom.
    #[test]
    fn no_allowed_name_trips_the_guard_p0() {
        for (name, _) in ALLOWED_FIELDS {
            assert!(!guard_trips(name, ""), "{name}");
        }
        for (name, _) in ALLOWED_JSON_KEYS {
            assert!(!guard_trips(&format!("json:{name}"), ""), "{name}");
        }
    }

    /// SBI : chemin et corps sortent pseudonymisés.
    #[test]
    fn an_sbi_request_keeps_its_path_with_pseudonyms_p0() {
        let sdm = packet(json!({
            "http2": {"http2.headers.method": "GET",
                "http2.headers.path": format!("/nudm-sdm/v2/imsi-{IMSI}/am-data?plmn-id=00101")},
            "json": {"json.object_tree": {"json.member_tree": [
                {"json.key": "supi", "json.value.string": format!("imsi-{IMSI}")},
                {"json.key": "ueIpv4Address", "json.value.string": "198.51.100.7"},
                {"json.key": "unlisted", "json.value.string": "secret-ish"}
            ]}}
        }));
        let DecodeOutcome::Decoded(view) = decoded_view(&sdm, &key()) else {
            panic!("SDM request must be decoded");
        };
        let path = field(&view, "http2.headers.path");
        assert_eq!(path.len(), 1);
        assert!(path[0].starts_with("/nudm-sdm/v2/psn-"), "{}", path[0]);
        assert!(path[0].ends_with("/am-data?plmn-id=00101"), "{}", path[0]);
        let text = view.to_string();
        for clear in [IMSI, "198.51.100.7", "secret-ish"] {
            assert!(!text.contains(clear), "{clear} left in clear: {text}");
        }
        assert_eq!(
            field(&view, "json:supi"),
            [pseudonym_subscriber_text(&key(), format!("imsi-{IMSI}").as_bytes()).as_str()]
        );
    }

    /// 2.28.1 — le SBI du lab est sur TCP 7777 : tshark n'y voit que `tcp`
    /// et `data`. Un `generate-auth-data` doit pourtant être refusé, d'après
    /// l'event de l'Analyzer, et un SBI non disséqué ne sort jamais.
    #[test]
    fn sbi_authentication_is_refused_even_when_tshark_sees_only_data_2_28_1() {
        let undissected = packet(json!({
            "frame": {"frame.number": "7"},
            "tcp": {"tcp.dstport": "7777"},
            "data": {"data.len": "212"}
        }));
        let ueau = json!({"protocol": "SBI-HTTP2", "interface": "SBI",
            "message_name": "POST /nudm-ueau/v1/suci-0-001-01-0-0-0-0123456789/security-information/generate-auth-data",
            "information_elements": {}});
        assert_eq!(
            decoded_view_for(&undissected, &key(), &[ueau.clone()], &[]),
            DecodeOutcome::Refused("SBI_AUTHENTICATION_SERVICE")
        );
        let ordinary = json!({"protocol": "SBI-HTTP2", "interface": "SBI",
            "message_name": "GET /nudm-sdm/v2/imsi-001010000000001/am-data",
            "information_elements": {}});
        assert_eq!(
            decoded_view_for(&undissected, &key(), &[ordinary], &[]),
            DecodeOutcome::Refused("SBI_NOT_DISSECTED")
        );
        // Réponse : le chemin n'est pas dans l'event, la clé JSON si.
        let answer = json!({"protocol": "SBI-HTTP2", "interface": "SBI",
            "message_name": "201 Created",
            "information_elements": {"authenticationVector": {"avType": "5G_HE_AKA"}}});
        assert_eq!(
            decoded_view_for(&undissected, &key(), &[answer], &[]),
            DecodeOutcome::Refused("SBI_AUTHENTICATION_BODY")
        );
    }

    /// 2.28.1 — un paquet peut porter plusieurs events (plusieurs flux
    /// HTTP/2 dans un segment TCP, plusieurs NAS) : un seul event
    /// d'authentification suffit à refuser.
    #[test]
    fn one_authentication_event_among_several_refuses_the_packet_2_28_1() {
        let ngap = registration_request();
        let first = json!({"protocol": "NGAP", "interface": "N2",
            "message_name": "UplinkNASTransport", "information_elements": {}});
        let second = json!({"protocol": "NAS-5GS", "interface": "N2",
            "message_name": "Authentication Response", "information_elements": {}});
        assert_eq!(
            decoded_view_for(&ngap, &key(), &[first.clone(), second], &[]),
            DecodeOutcome::Refused("EVENT_AUTHENTICATION")
        );
        assert!(matches!(
            decoded_view_for(&ngap, &key(), &[first], &[]),
            DecodeOutcome::Decoded(_)
        ));
        let aia = json!({"protocol": "DIAMETER", "interface": "S6a",
            "message_name": "Authentication-Information-Answer", "information_elements": {}});
        assert_eq!(event_refusal(&aia), Some("EVENT_AUTHENTICATION"));
        assert_eq!(
            event_refusal(&json!({"message_name": "PDUSessionResourceSetupRequest"})),
            None
        );
    }

    /// 2.28.1 (cœur 7387482440 §1) — refus par le flux HTTP/2 entier : la
    /// trame DATA seule et la trame HEADERS de réponse d'un flux
    /// `generate-auth-data` n'ont pas de `:path`, elles sont refusées par
    /// celui de leur requête ; un flux sans `:path` résoluble est refusé.
    #[test]
    fn every_frame_of_an_authentication_stream_is_refused_2_28_1() {
        let data_frame = packet(json!({
            "tcp": {"tcp.stream": "5"},
            "http2": {"Stream: DATA, Stream ID: 3, Length 120": {
                "http2.type": "0", "http2.streamid": "3", "http2.flags.end_stream": "1"}}
        }));
        let response = packet(json!({
            "tcp": {"tcp.stream": "5"},
            "http2": {"Stream: HEADERS, Stream ID: 3, Length 40": {
                "http2.type": "1", "http2.streamid": "3", "http2.headers.status": "201"}}
        }));
        let sbi = json!({"protocol": "SBI-HTTP2", "interface": "SBI",
            "message_name": "201 Created", "information_elements": {}});
        assert_eq!(sbi_streams(&data_frame), (Some(5), vec![3]));
        let auth = vec![(
            3,
            "/nudm-ueau/v1/suci-0-001-01-0-0-0-0123456789/security-information/generate-auth-data"
                .to_string(),
        )];
        for frame in [&data_frame, &response] {
            assert_eq!(
                decoded_view_for(frame, &key(), &[sbi.clone()], &auth),
                DecodeOutcome::Refused("SBI_AUTHENTICATION_SERVICE")
            );
            assert_eq!(
                decoded_view_for(frame, &key(), &[sbi.clone()], &[]),
                DecodeOutcome::Refused("SBI_PATH_UNRESOLVED")
            );
        }
        let sdm = vec![(3, "/nudm-sdm/v2/imsi-001010000000001/am-data".to_string())];
        assert!(matches!(
            decoded_view_for(&response, &key(), &[sbi], &sdm),
            DecodeOutcome::Decoded(_)
        ));
    }

    /// 2.28.1 — appariement trame par trame des `:path` d'un second passage
    /// tshark : un paquet qui porte deux flux ne prête pas le chemin de l'un
    /// à l'autre.
    #[test]
    fn stream_paths_are_paired_frame_by_frame_2_28_1() {
        let second_pass = json!([
            {"_source": {"layers": {"http2": [
                {"Stream: HEADERS, Stream ID: 3": {"http2.streamid": "3",
                    "http2.header": [{"http2.headers.path": "/nausf-auth/v1/ue-authentications"}]}},
                {"Stream: HEADERS, Stream ID: 5": {"http2.streamid": "5",
                    "http2.headers.path": "/nudm-sdm/v2/x/am-data"}}
            ]}}}
        ]);
        let mut pairs = stream_paths_from(&second_pass);
        pairs.sort();
        assert_eq!(
            pairs,
            vec![
                (3, "/nausf-auth/v1/ue-authentications".to_string()),
                (5, "/nudm-sdm/v2/x/am-data".to_string()),
            ]
        );
    }
}
