//! 0.14.0 (cœur OIRAN-POLARIS #13 7414599129 §2 ; audit CLAUDE1 7413866080,
//! contrat CLAUDE2 7414640873) — trafic utilisateur du plan N6, agrégé par
//! flux.
//!
//! Sur N6 (côté DN, sans GTP), l'IP de l'UE est en clair dans l'en-tête IP.
//! Chaque paquet TCP ou UDP hors SIP/RTP est rattaché à un flux (5-tuple
//! orienté côté UE) ; **un event par flux** est émis à la clôture, jamais un
//! event par paquet.
//!
//! Confidentialité (règle de Sadok) : le nom de domaine lu dans un SNI TLS ou
//! une requête DNS est **converti sur place en catégorie** par une table de
//! suffixes versionnée ; la chaîne du domaine ne quitte jamais la fonction
//! qui la lit (ni event, ni IE, ni journal). L'IP de l'UE ne sort qu'en
//! pseudonyme (`UE_IP_PSEUDO_DOMAIN`, le domaine de PFCP, pour la
//! corrélation) ; l'IP du serveur ne sort pas.

use std::collections::BTreeMap;

use event_schema::{
    pseudonym_ip_text, DecodeStatus, Direction, Endpoint, EvidenceReference, EvidenceState,
    ExactTimestamp, InformationElement, NamedValue, NormalizedEvent, PacketReference, Protocol,
    PseudonymKey,
};

/// Version de la table des catégories d'application. À incrémenter à
/// chaque modification de `APP_CATEGORY_SUFFIXES`.
pub const APP_CATEGORY_TABLE_VERSION: &str = "1";

/// Borne mémoire : au-delà, un nouveau flux n'est plus suivi (compté dans
/// `dropped_flows`), les flux déjà suivis continuent d'être comptés.
pub const MAX_FLOWS_PER_CAPTURE: usize = 20_000;

/// Nom de décodeur publié par les events de flux.
pub const DECODER_NAME: &str = "oiran-decode-n6-traffic";

/// Catégorie d'application par suffixe de domaine (égalité ou `.suffixe`).
/// Une table courte et explicite : un domaine absent donne « Other ».
const APP_CATEGORY_SUFFIXES: &[(&str, &str)] = &[
    ("youtube.com", "Video"),
    ("googlevideo.com", "Video"),
    ("ytimg.com", "Video"),
    ("netflix.com", "Video"),
    ("nflxvideo.net", "Video"),
    ("twitch.tv", "Video"),
    ("dailymotion.com", "Video"),
    ("vimeo.com", "Video"),
    ("facebook.com", "Social"),
    ("fbcdn.net", "Social"),
    ("instagram.com", "Social"),
    ("cdninstagram.com", "Social"),
    ("tiktok.com", "Social"),
    ("tiktokcdn.com", "Social"),
    ("twitter.com", "Social"),
    ("x.com", "Social"),
    ("twimg.com", "Social"),
    ("snapchat.com", "Social"),
    ("linkedin.com", "Social"),
    ("whatsapp.net", "Messaging"),
    ("whatsapp.com", "Messaging"),
    ("telegram.org", "Messaging"),
    ("signal.org", "Messaging"),
    ("messenger.com", "Messaging"),
    ("google.com", "Web"),
    ("bing.com", "Web"),
    ("wikipedia.org", "Web"),
    ("duckduckgo.com", "Web"),
    ("apple.com", "System"),
    ("icloud.com", "System"),
    ("mzstatic.com", "System"),
    ("microsoft.com", "System"),
    ("windowsupdate.com", "System"),
    ("android.com", "System"),
    ("gstatic.com", "System"),
    ("googleapis.com", "System"),
    ("steampowered.com", "Gaming"),
    ("epicgames.com", "Gaming"),
    ("xboxlive.com", "Gaming"),
    ("playstation.net", "Gaming"),
];

/// Catégorie d'un nom de domaine (comparaison sans casse). Ne rend jamais le
/// nom lui-même.
pub(crate) fn app_category_of(name: &str) -> &'static str {
    let name = name.trim_end_matches('.');
    for (suffix, category) in APP_CATEGORY_SUFFIXES {
        if name.eq_ignore_ascii_case(suffix) {
            return category;
        }
        if name.len() > suffix.len() {
            let start = name.len() - suffix.len();
            if name.as_bytes()[start - 1] == b'.'
                && name
                    .get(start..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            {
                return category;
            }
        }
    }
    "Other"
}

/// Type de trafic par port du serveur : une heuristique, publiée comme telle.
pub(crate) fn traffic_category_of(l4: L4, server_port: u16) -> &'static str {
    match (l4, server_port) {
        (_, 53) => "DNS",
        (L4::Tcp, 80) | (L4::Tcp, 8080) => "Web",
        (L4::Tcp, 443) => "Web (TLS)",
        (L4::Udp, 443) => "Web (QUIC)",
        (_, 554) => "Streaming (RTSP)",
        (L4::Tcp, 1935) => "Streaming (RTMP)",
        (L4::Tcp, 20) | (L4::Tcp, 21) => "File transfer",
        (_, 123) => "System (NTP)",
        _ => "Other",
    }
}

/// Catégorie d'application lue dans le SNI d'un ClientHello TLS porté par ce
/// segment TCP (sans réassemblage). `None` si le segment n'en porte pas.
pub(crate) fn sni_app_category(payload: &[u8]) -> Option<&'static str> {
    let mut reader = Reader::new(payload);
    // Enregistrement TLS : handshake (22), version, longueur.
    if reader.u8()? != 22 {
        return None;
    }
    reader.skip(4)?;
    // Handshake : ClientHello (1), longueur sur 3 octets.
    if reader.u8()? != 1 {
        return None;
    }
    reader.skip(3)?;
    // Version (2) et aléa (32).
    reader.skip(34)?;
    let session_id = usize::from(reader.u8()?);
    reader.skip(session_id)?;
    let suites = usize::from(reader.u16()?);
    reader.skip(suites)?;
    let compression = usize::from(reader.u8()?);
    reader.skip(compression)?;
    let extensions_len = usize::from(reader.u16()?);
    let mut extensions = Reader::new(reader.take(extensions_len)?);
    while extensions.remaining() >= 4 {
        let kind = extensions.u16()?;
        let len = usize::from(extensions.u16()?);
        let data = extensions.take(len)?;
        if kind != 0 {
            continue;
        }
        // server_name : liste (2), type (1, host_name = 0), longueur (2), nom.
        let mut names = Reader::new(data);
        let list_len = usize::from(names.u16()?);
        let mut list = Reader::new(names.take(list_len)?);
        while list.remaining() >= 3 {
            let name_type = list.u8()?;
            let name_len = usize::from(list.u16()?);
            let raw = list.take(name_len)?;
            if name_type == 0 {
                let name = std::str::from_utf8(raw).ok()?;
                return Some(app_category_of(name));
            }
        }
        return None;
    }
    None
}

/// Catégorie d'application lue dans la question d'une requête DNS (UDP). Le
/// QNAME est reconstruit dans une variable locale, converti, puis abandonné.
pub(crate) fn dns_query_app_category(payload: &[u8]) -> Option<&'static str> {
    let mut reader = Reader::new(payload);
    reader.skip(2)?;
    let flags = reader.u16()?;
    // QR = 0 : une requête.
    if flags & 0x8000 != 0 {
        return None;
    }
    let questions = reader.u16()?;
    if questions == 0 {
        return None;
    }
    reader.skip(6)?;
    let mut name = String::new();
    loop {
        let len = usize::from(reader.u8()?);
        if len == 0 {
            break;
        }
        // Un pointeur de compression n'a pas sa place dans une question.
        if len & 0xc0 != 0 {
            return None;
        }
        let label = std::str::from_utf8(reader.take(len)?).ok()?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        if name.len() > 253 {
            return None;
        }
    }
    if name.is_empty() {
        return None;
    }
    Some(app_category_of(&name))
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }
    fn skip(&mut self, len: usize) -> Option<()> {
        self.take(len).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }
}

/// Un port de serveur : bien connu (< 1024) ou présent dans la table des
/// types de trafic.
fn is_server_port(l4: L4, port: u16) -> bool {
    port != 0 && (port < 1024 || traffic_category_of(l4, port) != "Other")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum L4 {
    Tcp,
    Udp,
}

impl L4 {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct FlowKey {
    ue_ip: String,
    ue_port: u16,
    server_ip: String,
    server_port: u16,
    l4: L4,
}

#[derive(Clone, Debug)]
struct FlowState {
    /// Pseudonyme de l'IP de l'UE (`UE_IP_PSEUDO_DOMAIN`), calculé à la
    /// création du flux.
    ue_pseudonym: String,
    ul_bytes: u64,
    dl_bytes: u64,
    ul_packets: u64,
    dl_packets: u64,
    first: ExactTimestamp,
    last: ExactTimestamp,
    first_packet_reference: PacketReference,
    /// (catégorie, source : `sni` ou `dns`).
    app_category: Option<(&'static str, &'static str)>,
}

/// Agrégateur des flux N6 d'une capture.
#[derive(Clone, Debug, Default)]
pub struct TrafficFlowAggregator {
    flows: BTreeMap<FlowKey, FlowState>,
    dropped_flows: u64,
    unknown_direction_packets: u64,
}

impl TrafficFlowAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Flux non suivis faute de place (`MAX_FLOWS_PER_CAPTURE`).
    pub fn dropped_flows(&self) -> u64 {
        self.dropped_flows
    }

    /// Un paquet N6. Rend `true` si le paquet ouvre un nouveau flux (le
    /// décodage incrémental garde alors les ordinaux de ce paquet, comme pour
    /// un flux RTP).
    ///
    /// Orientation (0.14.1, revue CLAUDE1 7414701323 §3) : l'UE est
    /// l'extrémité qui appartient aux pools d'IP UE (`is_ue`) ; à défaut, si
    /// une seule extrémité porte un port de serveur (< 1024 ou un port de la
    /// table des catégories), l'autre est l'UE ; sinon le paquet est ignoré,
    /// sans deviner (compté dans `unknown_direction_packets`).
    ///
    /// Le pseudonyme de l'IP de l'UE est calculé à la création du flux ;
    /// l'adresse en clair ne sort jamais de l'agrégateur.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        l4: L4,
        source_ip: &str,
        source_port: u16,
        destination_ip: &str,
        destination_port: u16,
        ip_bytes: u64,
        payload: &[u8],
        timestamp: &ExactTimestamp,
        packet_reference: &PacketReference,
        pseudonym_key: &PseudonymKey,
        is_ue: impl Fn(&str) -> bool,
    ) -> bool {
        let source_is_ue = if is_ue(source_ip) {
            Some(true)
        } else if is_ue(destination_ip) {
            Some(false)
        } else {
            match (
                is_server_port(l4, source_port),
                is_server_port(l4, destination_port),
            ) {
                (false, true) => Some(true),
                (true, false) => Some(false),
                _ => None,
            }
        };
        let Some(uplink) = source_is_ue else {
            self.unknown_direction_packets = self.unknown_direction_packets.saturating_add(1);
            return false;
        };
        let key = if uplink {
            FlowKey {
                ue_ip: source_ip.to_owned(),
                ue_port: source_port,
                server_ip: destination_ip.to_owned(),
                server_port: destination_port,
                l4,
            }
        } else {
            FlowKey {
                ue_ip: destination_ip.to_owned(),
                ue_port: destination_port,
                server_ip: source_ip.to_owned(),
                server_port: source_port,
                l4,
            }
        };
        let server_port = key.server_port;
        let mut opened = false;
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS_PER_CAPTURE {
                self.dropped_flows = self.dropped_flows.saturating_add(1);
                return false;
            }
            let Some(ue_pseudonym) = pseudonym_ip_text(pseudonym_key, &key.ue_ip) else {
                return false;
            };
            self.flows.insert(
                key.clone(),
                FlowState {
                    ue_pseudonym,
                    ul_bytes: 0,
                    dl_bytes: 0,
                    ul_packets: 0,
                    dl_packets: 0,
                    first: timestamp.clone(),
                    last: timestamp.clone(),
                    first_packet_reference: packet_reference.clone(),
                    app_category: None,
                },
            );
            opened = true;
        }
        let Some(state) = self.flows.get_mut(&key) else {
            return opened;
        };
        if uplink {
            state.ul_bytes = state.ul_bytes.saturating_add(ip_bytes);
            state.ul_packets = state.ul_packets.saturating_add(1);
        } else {
            state.dl_bytes = state.dl_bytes.saturating_add(ip_bytes);
            state.dl_packets = state.dl_packets.saturating_add(1);
        }
        state.last = timestamp.clone();
        if uplink && state.app_category.is_none() && !payload.is_empty() {
            state.app_category = match (l4, server_port) {
                (L4::Tcp, 443) => sni_app_category(payload).map(|category| (category, "sni")),
                (L4::Udp, 53) => dns_query_app_category(payload).map(|category| (category, "dns")),
                _ => None,
            };
        }
        opened
    }

    /// Paquets ignorés faute d'orientation sûre (ni pool UE, ni port serveur
    /// unique).
    pub fn unknown_direction_packets(&self) -> u64 {
        self.unknown_direction_packets
    }

    /// Un event par flux, dans l'ordre des clés (déterministe).
    pub fn finish(
        self,
        capture_id: &str,
        interface: &str,
        decoder_version: &str,
    ) -> Vec<NormalizedEvent> {
        let mut out = Vec::with_capacity(self.flows.len());
        for (key, state) in self.flows {
            let ue_pseudonym = state.ue_pseudonym;
            let first_ns = state.first.unix_nanoseconds().unwrap_or(0);
            let last_ns = state.last.unix_nanoseconds().unwrap_or(0);
            let traffic_category = traffic_category_of(key.l4, key.server_port);
            let ie = |name: &str, value: String| InformationElement {
                id: None,
                name: name.into(),
                length: 0,
                value: Some(value),
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            };
            let mut ies = vec![
                ie("l4", key.l4.as_str().into()),
                ie("server_port", key.server_port.to_string()),
                ie("ul_bytes", state.ul_bytes.to_string()),
                ie("dl_bytes", state.dl_bytes.to_string()),
                ie("ul_packets", state.ul_packets.to_string()),
                ie("dl_packets", state.dl_packets.to_string()),
                ie("first_ns", first_ns.to_string()),
                ie("last_ns", last_ns.to_string()),
                ie("traffic_category", traffic_category.into()),
                ie("traffic_category_source", "port-heuristic".into()),
            ];
            if let Some((category, source)) = state.app_category {
                ies.push(ie("app_category", category.into()));
                ies.push(ie("app_category_source", source.into()));
                ies.push(ie(
                    "app_category_table_version",
                    APP_CATEGORY_TABLE_VERSION.into(),
                ));
            }
            let reference = format!(
                "n6-flow-aggregate:l4={},server_port={},ue={},packets={}",
                key.l4.as_str(),
                key.server_port,
                ue_pseudonym,
                state.ul_packets.saturating_add(state.dl_packets)
            );
            out.push(NormalizedEvent {
                event_id: String::new(),
                stable_event_key: String::new(),
                parent_event_id: None,
                probe_id: String::new(),
                capture_point_id: interface.into(),
                capture_id: capture_id.into(),
                packet_references: vec![state.first_packet_reference],
                timestamp: state.first,
                interface: interface.into(),
                protocol: Protocol::TrafficFlow,
                message_name: "Traffic flow".into(),
                message_type: 0,
                procedure_code: None,
                procedure: Some("User plane traffic".into()),
                security_state: None,
                source_byte_offset: None,
                source_endpoint: Endpoint {
                    address: ue_pseudonym.clone(),
                    port: None,
                    network_function: Some("UE".into()),
                },
                destination_endpoint: Endpoint {
                    address: String::new(),
                    port: Some(key.server_port),
                    network_function: Some("DN".into()),
                },
                direction: Direction::Unknown,
                session_identifiers: vec![NamedValue {
                    name: "ue_ip".into(),
                    value: ue_pseudonym,
                    pseudonymized: true,
                }],
                information_elements: ies,
                decoder_name: DECODER_NAME.into(),
                decoder_version: decoder_version.into(),
                schema_version: NormalizedEvent::SCHEMA_VERSION,
                decoding_status: DecodeStatus::Decoded,
                errors: Vec::new(),
                raw_payload_reference: reference.clone(),
                evidence_references: vec![EvidenceReference {
                    state: EvidenceState::Exact,
                    kind: "n6-flow-aggregate".into(),
                    reference,
                }],
                sbi: None,
            });
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn packet_reference(packet_number: u64) -> PacketReference {
        PacketReference {
            source_file: "n6-fixture.pcapng".into(),
            sctp_association: None,
            source_sha256: None,
            packet_number,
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
            captured_length: 200,
            original_length: 200,
        }
    }

    fn timestamp(seconds: i64) -> ExactTimestamp {
        ExactTimestamp {
            seconds,
            nanoseconds: 0,
            raw_ticks: 0,
            resolution_base: 10,
            resolution_exponent: 9,
        }
    }

    /// Un ClientHello TLS minimal qui porte `sni` dans l'extension
    /// `server_name` (RFC 6066).
    pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut server_name = Vec::new();
        server_name.extend(((3 + name.len()) as u16).to_be_bytes());
        server_name.push(0);
        server_name.extend((name.len() as u16).to_be_bytes());
        server_name.extend(name);
        let mut extensions = Vec::new();
        extensions.extend(0u16.to_be_bytes());
        extensions.extend((server_name.len() as u16).to_be_bytes());
        extensions.extend(&server_name);
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend(2u16.to_be_bytes());
        body.extend([0x13, 0x01]);
        body.extend([1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(&extensions);
        let mut handshake = vec![1];
        let len = body.len();
        handshake.extend([(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend(&body);
        let mut record = vec![22, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(&handshake);
        record
    }

    /// Une requête DNS minimale pour `qname`.
    fn dns_query(qname: &str) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in qname.split('.') {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        message.extend([0, 0, 1, 0, 1]);
        message
    }

    /// 0.14.0 — le SNI et le QNAME donnent une catégorie, jamais le nom ; un
    /// suffixe se compare par libellé entier (`notyoutube.com` n'est pas
    /// YouTube) ; un nom absent de la table est « Other ».
    #[test]
    fn sni_and_dns_names_become_categories_2_39_0() {
        assert_eq!(
            sni_app_category(&client_hello("rr3.googlevideo.com")),
            Some("Video")
        );
        assert_eq!(
            sni_app_category(&client_hello("web.whatsapp.com")),
            Some("Messaging")
        );
        assert_eq!(
            sni_app_category(&client_hello("notyoutube.com")),
            Some("Other")
        );
        assert_eq!(sni_app_category(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(
            dns_query_app_category(&dns_query("www.instagram.com")),
            Some("Social")
        );
        assert_eq!(
            dns_query_app_category(&dns_query("updates.example.net")),
            Some("Other")
        );
        let mut response = dns_query("www.instagram.com");
        response[2] |= 0x80;
        assert_eq!(
            dns_query_app_category(&response),
            None,
            "a DNS response is not read"
        );
        assert_eq!(traffic_category_of(L4::Tcp, 443), "Web (TLS)");
        assert_eq!(traffic_category_of(L4::Udp, 443), "Web (QUIC)");
        assert_eq!(traffic_category_of(L4::Udp, 53), "DNS");
    }

    /// 0.14.0 — un flux est orienté côté UE (UL/DL), agrégé (un event par
    /// flux), rattaché par le pseudonyme de l'IP de l'UE (domaine PFCP), et
    /// aucun nom de domaine ni adresse en clair ne sort dans l'event.
    #[test]
    fn n6_flow_is_one_event_with_categories_and_no_domain_2_39_0() {
        let key = PseudonymKey::from_bytes([0x5a; 32]);
        let is_ue = |address: &str| address.starts_with("10.45.");
        let mut aggregator = TrafficFlowAggregator::new();
        let hello = client_hello("video.youtube.com");
        aggregator.observe(
            L4::Tcp,
            "10.45.0.2",
            40000,
            "198.51.100.7",
            443,
            300,
            &hello,
            &timestamp(10),
            &packet_reference(1),
            &key,
            is_ue,
        );
        aggregator.observe(
            L4::Tcp,
            "198.51.100.7",
            443,
            "10.45.0.2",
            40000,
            1500,
            &[0x16, 3, 3],
            &timestamp(11),
            &packet_reference(2),
            &key,
            is_ue,
        );
        aggregator.observe(
            L4::Tcp,
            "10.45.0.2",
            40000,
            "198.51.100.7",
            443,
            100,
            &[],
            &timestamp(12),
            &packet_reference(3),
            &key,
            is_ue,
        );
        // Aucune extrémité en pool UE et deux ports éphémères : orientation
        // inconnue, ignoré sans deviner (0.14.1).
        aggregator.observe(
            L4::Udp,
            "192.0.2.1",
            50000,
            "192.0.2.2",
            50001,
            80,
            &dns_query("x.youtube.com"),
            &timestamp(13),
            &packet_reference(4),
            &key,
            is_ue,
        );
        assert_eq!(aggregator.unknown_direction_packets(), 1);
        let events = aggregator.finish("cap-n6", "N6", "0.14.0");
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.protocol, Protocol::TrafficFlow);
        assert_eq!(event.protocol.as_str(), "N6-FLOW");
        let value = |name: &str| {
            event
                .information_elements
                .iter()
                .find(|ie| ie.name == name)
                .and_then(|ie| ie.value.clone())
        };
        assert_eq!(value("ul_bytes").as_deref(), Some("400"));
        assert_eq!(value("dl_bytes").as_deref(), Some("1500"));
        assert_eq!(value("ul_packets").as_deref(), Some("2"));
        assert_eq!(value("dl_packets").as_deref(), Some("1"));
        assert_eq!(value("traffic_category").as_deref(), Some("Web (TLS)"));
        assert_eq!(value("app_category").as_deref(), Some("Video"));
        assert_eq!(value("app_category_source").as_deref(), Some("sni"));
        let ue = pseudonym_ip_text(&key, "10.45.0.2").unwrap();
        assert_eq!(event.session_identifiers[0].name, "ue_ip");
        assert_eq!(event.session_identifiers[0].value, ue);
        // Confidentialité : ni le domaine, ni une adresse en clair, dans
        // aucun champ publié de l'event.
        let mut published = vec![
            event.source_endpoint.address.clone(),
            event.destination_endpoint.address.clone(),
            event.raw_payload_reference.clone(),
            event.message_name.clone(),
        ];
        published.extend(
            event
                .information_elements
                .iter()
                .flat_map(|ie| [ie.name.clone(), ie.value.clone().unwrap_or_default()]),
        );
        published.extend(
            event
                .session_identifiers
                .iter()
                .map(|named| named.value.clone()),
        );
        published.extend(
            event
                .evidence_references
                .iter()
                .map(|reference| reference.reference.clone()),
        );
        for text in &published {
            assert!(!text.contains("youtube"), "domain leaked: {text}");
            assert!(
                !text.contains("10.45.0.2") && !text.contains("198.51.100.7"),
                "address leaked: {text}"
            );
        }
    }

    /// 0.14.1 (revue CLAUDE1 #13 7414701323 §3) — hors pools d'IP UE,
    /// l'extrémité au port de serveur unique (< 1024 ou table) est le
    /// serveur, l'autre l'UE ; deux ports de serveur, ou aucun : ignoré.
    #[test]
    fn orientation_falls_back_on_the_single_server_port_2_39_1() {
        let key = PseudonymKey::from_bytes([0x5a; 32]);
        let no_pool = |_: &str| false;
        let mut aggregator = TrafficFlowAggregator::new();
        let opened = aggregator.observe(
            L4::Udp,
            "172.16.0.9",
            41000,
            "192.0.2.53",
            53,
            70,
            &dns_query("www.instagram.com"),
            &timestamp(1),
            &packet_reference(1),
            &key,
            no_pool,
        );
        assert!(opened, "a new flow is opened");
        let reply = aggregator.observe(
            L4::Udp,
            "192.0.2.53",
            53,
            "172.16.0.9",
            41000,
            120,
            &[],
            &timestamp(2),
            &packet_reference(2),
            &key,
            no_pool,
        );
        assert!(!reply, "the reply continues the same flow");
        // Deux ports de serveur : pas d'orientation sûre.
        aggregator.observe(
            L4::Tcp,
            "192.0.2.1",
            80,
            "192.0.2.2",
            443,
            60,
            &[],
            &timestamp(3),
            &packet_reference(3),
            &key,
            no_pool,
        );
        assert_eq!(aggregator.unknown_direction_packets(), 1);
        let events = aggregator.finish("cap-n6", "N6", "0.14.1");
        assert_eq!(events.len(), 1);
        let value = |name: &str| {
            events[0]
                .information_elements
                .iter()
                .find(|ie| ie.name == name)
                .and_then(|ie| ie.value.clone())
        };
        assert_eq!(value("ul_bytes").as_deref(), Some("70"));
        assert_eq!(value("dl_bytes").as_deref(), Some("120"));
        assert_eq!(value("app_category").as_deref(), Some("Social"));
        assert_eq!(
            events[0].session_identifiers[0].value,
            pseudonym_ip_text(&key, "172.16.0.9").unwrap()
        );
    }
}
