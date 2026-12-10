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

/// 0.15.0 (Analyzer 2.47.0, cœur OIRAN-POLARIS #13 7428953841 §5) — les
/// champs d'un segment TCP lus par l'appelant dans l'en-tête (TS : RFC 9293
/// §3.1) ; la charge reste celle passée à `observe`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpSegment {
    pub flags: u8,
    pub seq: u32,
    pub window: u16,
    pub payload_len: u32,
}

impl TcpSegment {
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;

    /// L'en-tête TCP au début de `segment` (20 octets au moins).
    pub fn parse(segment: &[u8]) -> Option<Self> {
        let header = segment.get(..20)?;
        let header_len = usize::from(header[12] >> 4) * 4;
        Some(Self {
            flags: header[13],
            seq: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            window: u16::from_be_bytes([header[14], header[15]]),
            payload_len: u32::try_from(segment.len().saturating_sub(header_len)).ok()?,
        })
    }

    fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Requêtes DNS en attente de réponse suivies par flux, au plus.
pub const MAX_PENDING_DNS: usize = 64;

/// 0.15.0 — la qualité de transport d'un flux (comptes et instants ; ni
/// domaine ni charge).
#[derive(Clone, Debug, Default)]
struct TransportQuality {
    syn_ns: Option<i128>,
    synack_ns: Option<i128>,
    ack_ns: Option<i128>,
    /// Prochain octet attendu (fin la plus haute), par sens (UL, DL).
    highest_end: [Option<u32>; 2],
    data_segments: u64,
    retransmissions: u64,
    out_of_order: u64,
    zero_window: u64,
    rst: bool,
    tls_hello_ns: Option<i128>,
    tls_done_ns: Option<i128>,
    dns_pending: BTreeMap<u16, i128>,
    dns_queries: u64,
    dns_ok: u64,
    dns_errors: u64,
    dns_answered: u64,
    dns_response_time_ns: i128,
}

impl TransportQuality {
    fn observe_tcp(&mut self, uplink: bool, segment: TcpSegment, payload: &[u8], at: i128) {
        let direction = usize::from(!uplink);
        if segment.has(TcpSegment::RST) {
            self.rst = true;
        }
        // Ouverture : SYN (UE), SYN/ACK (réseau), ACK (UE).
        if uplink && segment.has(TcpSegment::SYN) && !segment.has(TcpSegment::ACK) {
            self.syn_ns.get_or_insert(at);
        } else if !uplink
            && segment.has(TcpSegment::SYN)
            && segment.has(TcpSegment::ACK)
            && self.syn_ns.is_some()
        {
            self.synack_ns.get_or_insert(at);
        } else if uplink
            && segment.has(TcpSegment::ACK)
            && !segment.has(TcpSegment::SYN)
            && self.synack_ns.is_some()
        {
            self.ack_ns.get_or_insert(at);
        }
        if segment.window == 0 && !segment.has(TcpSegment::RST) && !segment.has(TcpSegment::SYN) {
            self.zero_window += 1;
        }
        if segment.payload_len > 0 {
            self.data_segments += 1;
            let end = segment.seq.wrapping_add(segment.payload_len);
            match self.highest_end[direction] {
                None => self.highest_end[direction] = Some(end),
                Some(highest) => {
                    // Comparaisons modulo 2^32 (RFC 9293 §3.4).
                    if (segment.seq.wrapping_sub(highest) as i32) > 0 {
                        // Le segment saute au-delà du prochain octet attendu.
                        self.out_of_order += 1;
                        self.highest_end[direction] = Some(end);
                    } else if (end.wrapping_sub(highest) as i32) <= 0 {
                        // Entièrement déjà vu : retransmission.
                        self.retransmissions += 1;
                    } else {
                        self.highest_end[direction] = Some(end);
                    }
                }
            }
            // TLS : ClientHello (enregistrement 22, message 1), puis le
            // premier enregistrement 23 (données applicatives) de l'UE.
            if uplink {
                if self.tls_hello_ns.is_none()
                    && payload.first() == Some(&0x16)
                    && payload.get(5) == Some(&0x01)
                {
                    self.tls_hello_ns = Some(at);
                } else if self.tls_hello_ns.is_some()
                    && self.tls_done_ns.is_none()
                    && payload.first() == Some(&0x17)
                {
                    self.tls_done_ns = Some(at);
                }
            }
        }
    }

    /// DNS sur UDP 53 : une requête (QR = 0) de l'UE, une réponse (QR = 1)
    /// du réseau, appariées par identifiant.
    fn observe_dns(&mut self, uplink: bool, payload: &[u8], at: i128) {
        let (Some(id_high), Some(id_low), Some(flags), Some(rcode)) = (
            payload.first(),
            payload.get(1),
            payload.get(2),
            payload.get(3),
        ) else {
            return;
        };
        let id = u16::from_be_bytes([*id_high, *id_low]);
        let response = flags & 0x80 != 0;
        if uplink && !response {
            self.dns_queries += 1;
            if self.dns_pending.len() < MAX_PENDING_DNS {
                self.dns_pending.entry(id).or_insert(at);
            }
        } else if !uplink && response {
            // 0.15.1 (CLAUDE1 OIRAN-POLARIS #13 7435834473) — seule une
            // réponse appariée à une requête vue compte : sinon le ratio
            // réponses sans erreur / requêtes peut dépasser 1.
            if let Some(asked) = self.dns_pending.remove(&id) {
                self.dns_answered += 1;
                self.dns_response_time_ns += at - asked;
                if rcode & 0x0f == 0 {
                    self.dns_ok += 1;
                } else {
                    self.dns_errors += 1;
                }
            }
        }
    }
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
    /// 0.15.0 — qualité de transport (TCP, TLS, DNS).
    transport: TransportQuality,
    /// 0.15.0 — un segment TCP a été lu avec son en-tête.
    tcp_seen: bool,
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
        self.observe_with(
            l4,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
            ip_bytes,
            payload,
            None,
            timestamp,
            packet_reference,
            pseudonym_key,
            is_ue,
        )
    }

    /// 0.15.0 — `observe`, avec l'en-tête TCP du segment quand il est lu.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_with(
        &mut self,
        l4: L4,
        source_ip: &str,
        source_port: u16,
        destination_ip: &str,
        destination_port: u16,
        ip_bytes: u64,
        payload: &[u8],
        tcp: Option<TcpSegment>,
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
                    transport: TransportQuality::default(),
                    tcp_seen: false,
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
        // 0.15.0 — qualité de transport.
        let at = timestamp.unix_nanoseconds().unwrap_or(0);
        if let Some(segment) = tcp {
            state.tcp_seen = true;
            state.transport.observe_tcp(uplink, segment, payload, at);
        } else if l4 == L4::Udp && server_port == 53 {
            state.transport.observe_dns(uplink, payload, at);
        }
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
            // 0.15.0 — qualité de transport : comptes et durées seulement.
            let quality = &state.transport;
            if state.tcp_seen {
                let delta = |from: Option<i128>, to: Option<i128>| match (from, to) {
                    (Some(from), Some(to)) if to >= from => Some(to - from),
                    _ => None,
                };
                if quality.syn_ns.is_some() {
                    let established = quality.ack_ns.is_some();
                    ies.push(ie("tcp_syn", "1".into()));
                    ies.push(ie("tcp_established", u8::from(established).to_string()));
                }
                if let Some(rtt) = delta(quality.syn_ns, quality.synack_ns) {
                    ies.push(ie("tcp_rtt_network_ns", rtt.to_string()));
                }
                if let Some(rtt) = delta(quality.synack_ns, quality.ack_ns) {
                    ies.push(ie("tcp_rtt_ue_ns", rtt.to_string()));
                }
                ies.push(ie("tcp_data_segments", quality.data_segments.to_string()));
                ies.push(ie(
                    "tcp_retransmissions",
                    quality.retransmissions.to_string(),
                ));
                ies.push(ie("tcp_out_of_order", quality.out_of_order.to_string()));
                ies.push(ie("tcp_zero_window", quality.zero_window.to_string()));
                ies.push(ie("tcp_rst", u8::from(quality.rst).to_string()));
                if let Some(handshake) = delta(quality.tls_hello_ns, quality.tls_done_ns) {
                    ies.push(ie("tls_handshake_ns", handshake.to_string()));
                }
            }
            if quality.dns_queries > 0 || quality.dns_ok + quality.dns_errors > 0 {
                ies.push(ie("dns_queries", quality.dns_queries.to_string()));
                ies.push(ie("dns_ok", quality.dns_ok.to_string()));
                ies.push(ie("dns_errors", quality.dns_errors.to_string()));
                ies.push(ie("dns_answered", quality.dns_answered.to_string()));
                ies.push(ie(
                    "dns_response_time_ns",
                    quality.dns_response_time_ns.to_string(),
                ));
            }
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
            let mut event = NormalizedEvent {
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
            };
            // 0.16.1 (Analyzer 2.66.4, cœur OIRAN-POLARIS #14 7588991701 §2)
            // — l'identifiant déterministe de l'event, comme tout autre
            // décodeur. Sans lui (0.14.0 à 0.16.0), chaque flux N6 sortait
            // avec `event_id` vide : les arêtes `n6-flow-pfcp-ue-ip-pseudonym-
            // match` visaient toutes `""` et aucun flux n'entrait dans sa
            // session.
            event.assign_deterministic_id();
            out.push(event);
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

    /// 0.16.1 (Analyzer 2.66.4) — chaque flux N6 porte un identifiant
    /// d'event déterministe (`evt-<16 hex>`), distinct d'un flux à l'autre et
    /// stable d'une exécution à l'autre.
    #[test]
    fn every_n6_flow_has_its_own_deterministic_event_id_0_16_1() {
        let run = || {
            let key = PseudonymKey::from_bytes([0x5d; 32]);
            let is_ue = |address: &str| address.starts_with("203.0.113.");
            let mut aggregator = TrafficFlowAggregator::new();
            for (index, port) in [443u16, 80, 53].into_iter().enumerate() {
                aggregator.observe(
                    if port == 53 { L4::Udp } else { L4::Tcp },
                    "203.0.113.7",
                    40000 + index as u16,
                    "198.51.100.9",
                    port,
                    100,
                    &[],
                    &timestamp(10 + index as i64),
                    &packet_reference(index as u64 + 1),
                    &key,
                    is_ue,
                );
            }
            aggregator.finish("cap-n6", "N6", "0.16.1")
        };
        let events = run();
        assert_eq!(events.len(), 3);
        let ids: std::collections::BTreeSet<&str> = events.iter().map(|event| event.event_id.as_str()).collect();
        assert_eq!(ids.len(), 3, "distinct ids: {ids:?}");
        for id in &ids {
            assert!(id.starts_with("evt-") && id.len() == 20, "{id}");
        }
        let again: Vec<String> = run().into_iter().map(|event| event.event_id).collect();
        assert_eq!(again, events.iter().map(|event| event.event_id.clone()).collect::<Vec<_>>());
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

    /// 0.15.0 (Analyzer 2.47.0, cœur OIRAN-POLARIS #13 7428953841 §5) — par
    /// flux : ouverture TCP (SYN, SYN/ACK, ACK), retransmission, segment hors
    /// ordre, fenêtre nulle, RST, négociation TLS, DNS (requêtes, réponses
    /// sans erreur et en erreur, temps de réponse) ; jamais de domaine.
    #[test]
    fn transport_quality_is_counted_per_flow_0_15_0() {
        let key = PseudonymKey::from_bytes([0x5b; 32]);
        let pool = |ip: &str| ip.starts_with("10.45.");
        let mut aggregator = TrafficFlowAggregator::new();
        let mut tcp =
            |second: i64, uplink: bool, flags: u8, seq: u32, window: u16, payload: &[u8]| {
                let (source, source_port, destination, destination_port) = if uplink {
                    ("10.45.0.2", 50000, "192.0.2.10", 443)
                } else {
                    ("192.0.2.10", 443, "10.45.0.2", 50000)
                };
                aggregator.observe_with(
                    L4::Tcp,
                    source,
                    source_port,
                    destination,
                    destination_port,
                    40 + payload.len() as u64,
                    payload,
                    Some(TcpSegment {
                        flags,
                        seq,
                        window,
                        payload_len: payload.len() as u32,
                    }),
                    &timestamp(second),
                    &packet_reference(second as u64),
                    &key,
                    &pool,
                );
            };
        let (syn, ack, rst) = (0x02, 0x10, 0x04);
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x60, 0x01];
        hello.resize(100, 0);
        let mut data = vec![0x17, 0x03, 0x03];
        data.resize(50, 0);
        tcp(1, true, syn, 1000, 65535, &[]);
        tcp(3, false, syn | ack, 5000, 65535, &[]);
        tcp(4, true, ack, 1001, 65535, &[]);
        tcp(5, true, ack, 1001, 65535, &hello);
        tcp(6, false, ack, 5001, 65535, &[0x16; 200]);
        tcp(7, true, ack, 1101, 65535, &data);
        tcp(8, true, ack, 1101, 65535, &data);
        tcp(9, true, ack, 1300, 65535, &[0x00; 10]);
        tcp(10, false, ack, 5201, 0, &[]);
        tcp(11, true, rst, 1310, 0, &[]);
        let dns = |id: u16, response: bool, rcode: u8| {
            let mut message = id.to_be_bytes().to_vec();
            message.push(if response { 0x81 } else { 0x01 });
            message.push(if response { 0x80 | rcode } else { 0x00 });
            message.extend([0, 1, 0, 0, 0, 0, 0, 0]);
            message
        };
        for (second, uplink, message) in [
            (1, true, dns(0x1234, false, 0)),
            (2, true, dns(0x5678, false, 0)),
            (4, false, dns(0x1234, true, 0)),
            (5, false, dns(0x5678, true, 3)),
        ] {
            let (source, source_port, destination, destination_port) = if uplink {
                ("10.45.0.2", 40000, "192.0.2.53", 53)
            } else {
                ("192.0.2.53", 53, "10.45.0.2", 40000)
            };
            aggregator.observe(
                L4::Udp,
                source,
                source_port,
                destination,
                destination_port,
                40,
                &message,
                &timestamp(second),
                &packet_reference(100 + second as u64),
                &key,
                &pool,
            );
        }
        let events = aggregator.finish("cap-n6", "N6", "0.15.0");
        assert_eq!(events.len(), 2);
        let value = |port: &str, name: &str| {
            events
                .iter()
                .find(|event| {
                    event
                        .information_elements
                        .iter()
                        .any(|ie| ie.name == "server_port" && ie.value.as_deref() == Some(port))
                })
                .and_then(|event| {
                    event
                        .information_elements
                        .iter()
                        .find(|ie| ie.name == name)
                        .and_then(|ie| ie.value.clone())
                })
        };
        let second = 1_000_000_000i64;
        for (name, expected) in [
            ("tcp_syn", "1".to_owned()),
            ("tcp_established", "1".to_owned()),
            ("tcp_rtt_network_ns", (2 * second).to_string()),
            ("tcp_rtt_ue_ns", second.to_string()),
            ("tcp_data_segments", "5".to_owned()),
            ("tcp_retransmissions", "1".to_owned()),
            ("tcp_out_of_order", "1".to_owned()),
            ("tcp_zero_window", "1".to_owned()),
            ("tcp_rst", "1".to_owned()),
            ("tls_handshake_ns", (2 * second).to_string()),
        ] {
            assert_eq!(
                value("443", name).as_deref(),
                Some(expected.as_str()),
                "{name}"
            );
        }
        for (name, expected) in [
            ("dns_queries", "2".to_owned()),
            ("dns_ok", "1".to_owned()),
            ("dns_errors", "1".to_owned()),
            ("dns_answered", "2".to_owned()),
            ("dns_response_time_ns", (6 * second).to_string()),
        ] {
            assert_eq!(
                value("53", name).as_deref(),
                Some(expected.as_str()),
                "{name}"
            );
        }
        assert_eq!(value("53", "tcp_syn"), None, "pas de TCP sur un flux DNS");
        let header = [
            0xc3, 0x50, 0x01, 0xbb, 0x00, 0x00, 0x03, 0xe8, 0, 0, 0, 0, 0x50, 0x12, 0xff, 0xff, 0,
            0, 0, 0,
        ];
        let mut segment = header.to_vec();
        segment.extend([1, 2, 3]);
        assert_eq!(
            TcpSegment::parse(&segment),
            Some(TcpSegment {
                flags: 0x12,
                seq: 1000,
                window: 0xffff,
                payload_len: 3
            })
        );
        assert_eq!(TcpSegment::parse(&header[..19]), None);
        let text = format!("{:?}", events);
        assert!(
            !text.contains("example") && !text.contains("10.45.0.2"),
            "ni domaine ni IP en clair"
        );
    }

    /// 0.15.1 (CLAUDE1 OIRAN-POLARIS #13 7435834473) — une réponse DNS sans
    /// requête vue (capture commencée entre les deux, doublon) ne compte ni
    /// en succès ni en erreur : réponses sans erreur ≤ requêtes.
    #[test]
    fn unpaired_dns_answers_do_not_count_0_15_1() {
        let key = PseudonymKey::from_bytes([0x5c; 32]);
        let pool = |ip: &str| ip.starts_with("10.45.");
        let mut aggregator = TrafficFlowAggregator::new();
        let dns = |id: u16, response: bool| {
            let mut message = id.to_be_bytes().to_vec();
            message.extend(if response { [0x81, 0x80] } else { [0x01, 0x00] });
            message.extend([0, 1, 0, 0, 0, 0, 0, 0]);
            message
        };
        for (second, uplink, message) in [
            (1, false, dns(0x0001, true)),
            (2, true, dns(0x0002, false)),
            (3, false, dns(0x0002, true)),
            (4, false, dns(0x0002, true)),
        ] {
            let (source, source_port, destination, destination_port) = if uplink {
                ("10.45.0.3", 40001, "192.0.2.53", 53)
            } else {
                ("192.0.2.53", 53, "10.45.0.3", 40001)
            };
            aggregator.observe(
                L4::Udp,
                source,
                source_port,
                destination,
                destination_port,
                40,
                &message,
                &timestamp(second),
                &packet_reference(second as u64),
                &key,
                &pool,
            );
        }
        let events = aggregator.finish("cap-n6", "N6", "0.15.1");
        let value = |name: &str| {
            events[0]
                .information_elements
                .iter()
                .find(|ie| ie.name == name)
                .and_then(|ie| ie.value.clone())
        };
        assert_eq!(value("dns_queries").as_deref(), Some("1"));
        assert_eq!(
            value("dns_ok").as_deref(),
            Some("1"),
            "la réponse appariée seule"
        );
        assert_eq!(value("dns_errors").as_deref(), Some("0"));
        assert_eq!(value("dns_answered").as_deref(), Some("1"));
    }
}
