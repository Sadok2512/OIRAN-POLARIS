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

use std::collections::{BTreeMap, BTreeSet};

use event_schema::{
    pseudonym_ip_text, DecodeStatus, Direction, Endpoint, EvidenceReference, EvidenceState,
    ExactTimestamp, InformationElement, NamedValue, NormalizedEvent, PacketReference, Protocol,
    PseudonymKey,
};

/// Version de la table de classification. À incrémenter à chaque
/// modification de `APP_TABLE`.
pub const APP_CATEGORY_TABLE_VERSION: &str = "2";

/// Borne mémoire : au-delà, un nouveau flux n'est plus suivi (compté dans
/// `dropped_flows`), les flux déjà suivis continuent d'être comptés.
pub const MAX_FLOWS_PER_CAPTURE: usize = 20_000;

/// Nom de décodeur publié par les events de flux.
pub const DECODER_NAME: &str = "oiran-decode-n6-traffic";

/// Table de classification par suffixe de domaine (égalité ou `.suffixe`),
/// version 2 (Analyzer 2.67.0) : `(suffixe, catégorie, application)`. Le
/// suffixe le plus LONG l'emporte (`meet.google.com` avant `google.com`). Un
/// domaine absent donne « Other », sans application. Changements par rapport
/// à la version 1 : catégories `VoiceVideo` et `Download` ; `windowsupdate.com`
/// et `mzstatic.com` passent de System à Download ; une application par entrée.
const APP_TABLE: &[(&str, &str, &str)] = &[
    ("youtube.com", "Video", "YouTube"),
    ("googlevideo.com", "Video", "YouTube"),
    ("ytimg.com", "Video", "YouTube"),
    ("netflix.com", "Video", "Netflix"),
    ("nflxvideo.net", "Video", "Netflix"),
    ("twitch.tv", "Video", "Twitch"),
    ("dailymotion.com", "Video", "Dailymotion"),
    ("vimeo.com", "Video", "Vimeo"),
    ("facebook.com", "Social", "Facebook"),
    ("fbcdn.net", "Social", "Facebook"),
    ("instagram.com", "Social", "Instagram"),
    ("cdninstagram.com", "Social", "Instagram"),
    ("tiktok.com", "Social", "TikTok"),
    ("tiktokcdn.com", "Social", "TikTok"),
    ("twitter.com", "Social", "X"),
    ("x.com", "Social", "X"),
    ("twimg.com", "Social", "X"),
    ("snapchat.com", "Social", "Snapchat"),
    ("linkedin.com", "Social", "LinkedIn"),
    ("whatsapp.net", "Messaging", "WhatsApp"),
    ("whatsapp.com", "Messaging", "WhatsApp"),
    ("telegram.org", "Messaging", "Telegram"),
    ("signal.org", "Messaging", "Signal"),
    ("messenger.com", "Messaging", "Messenger"),
    ("google.com", "Web", "Google"),
    ("bing.com", "Web", "Bing"),
    ("wikipedia.org", "Web", "Wikipedia"),
    ("duckduckgo.com", "Web", "DuckDuckGo"),
    ("apple.com", "System", "Apple"),
    ("icloud.com", "System", "iCloud"),
    ("microsoft.com", "System", "Microsoft"),
    ("android.com", "System", "Android"),
    ("gstatic.com", "System", "Google"),
    ("googleapis.com", "System", "Google"),
    ("steampowered.com", "Gaming", "Steam"),
    ("epicgames.com", "Gaming", "Epic Games"),
    ("xboxlive.com", "Gaming", "Xbox"),
    ("playstation.net", "Gaming", "PlayStation"),
    // Version 2 — voix et visio OTT (APP-002).
    ("zoom.us", "VoiceVideo", "Zoom"),
    ("zoom.com", "VoiceVideo", "Zoom"),
    ("teams.microsoft.com", "VoiceVideo", "Teams"),
    ("teams.live.com", "VoiceVideo", "Teams"),
    ("meet.google.com", "VoiceVideo", "Meet"),
    ("facetime.apple.com", "VoiceVideo", "FaceTime"),
    ("webex.com", "VoiceVideo", "Webex"),
    // Version 2 — téléchargement, mises à jour et stockage (APP-006).
    ("windowsupdate.com", "Download", "Windows Update"),
    ("mzstatic.com", "Download", "App Store"),
    ("swcdn.apple.com", "Download", "Apple Update"),
    ("play.googleapis.com", "Download", "Google Play"),
    ("dl.google.com", "Download", "Google"),
    ("dropbox.com", "Download", "Dropbox"),
    ("dropboxusercontent.com", "Download", "Dropbox"),
    ("drive.google.com", "Download", "Google Drive"),
    ("onedrive.live.com", "Download", "OneDrive"),
    ("icloud-content.com", "Download", "iCloud"),
    ("steamcontent.com", "Download", "Steam"),
];

/// La catégorie et l'application d'un nom de domaine (comparaison sans
/// casse, suffixe le plus long). Ne rend jamais le nom lui-même.
pub(crate) fn classify_name(name: &str) -> (&'static str, Option<&'static str>) {
    let name = name.trim_end_matches('.');
    let mut best: Option<(usize, &'static str, &'static str)> = None;
    for (suffix, category, app) in APP_TABLE {
        let matched = name.eq_ignore_ascii_case(suffix)
            || (name.len() > suffix.len() && {
                let start = name.len() - suffix.len();
                name.as_bytes()[start - 1] == b'.'
                    && name.get(start..).is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            });
        if matched && best.is_none_or(|(length, _, _)| suffix.len() > length) {
            best = Some((suffix.len(), category, app));
        }
    }
    match best {
        Some((_, category, app)) => (category, Some(app)),
        None => ("Other", None),
    }
}

/// Catégorie d'un nom de domaine (comparaison sans casse). Ne rend jamais le
/// nom lui-même.
pub(crate) fn app_category_of(name: &str) -> &'static str {
    classify_name(name).0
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

/// Le nom du serveur (extension `server_name`, type `host_name`) d'un
/// message Handshake ClientHello (type 1, longueur sur 3 octets, puis le
/// corps). Emprunté au message ; l'appelant le convertit en catégorie.
pub(crate) fn client_hello_server_name(handshake: &[u8]) -> Option<&str> {
    let mut reader = Reader::new(handshake);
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
                return std::str::from_utf8(raw).ok();
            }
        }
        return None;
    }
    None
}

/// Catégorie et application lues dans le SNI d'un ClientHello TLS porté par
/// ce segment TCP (sans réassemblage). `None` si le segment n'en porte pas.
pub(crate) fn sni_classification(payload: &[u8]) -> Option<(&'static str, Option<&'static str>)> {
    let mut reader = Reader::new(payload);
    // Enregistrement TLS : handshake (22), version, longueur.
    if reader.u8()? != 22 {
        return None;
    }
    reader.skip(4)?;
    let handshake = &payload[5..];
    client_hello_server_name(handshake).map(classify_name)
}

/// Catégorie d'application lue dans le SNI d'un ClientHello TLS.
pub(crate) fn sni_app_category(payload: &[u8]) -> Option<&'static str> {
    sni_classification(payload).map(|(category, _)| category)
}

/// 0.17.0 — catégorie et application lues dans le SNI du premier paquet
/// Initial QUIC d'un client (`crate::quic`, RFC 9001). Le ClientHello
/// déchiffré et le nom sont des variables locales, abandonnées ici.
pub(crate) fn quic_classification(datagram: &[u8]) -> Option<(&'static str, Option<&'static str>)> {
    let hello = crate::quic::initial_client_hello(datagram)?;
    client_hello_server_name(&hello).map(classify_name)
}

/// 0.17.0 — un message STUN (RFC 8489 §5) : deux bits de tête à zéro, cookie
/// magique `0x2112A442`, 20 octets d'en-tête au moins.
fn is_stun(payload: &[u8]) -> bool {
    payload.len() >= 20 && payload[0] & 0xc0 == 0 && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
}

/// 0.17.0 — un message d'initiation de poignée de main WireGuard : type 1,
/// trois octets réservés nuls, 148 octets.
fn is_wireguard_initiation(payload: &[u8]) -> bool {
    payload.len() == 148 && payload[0] == 1 && payload[1..4] == [0, 0, 0]
}

/// Catégorie d'application lue dans la question d'une requête DNS (UDP). Le
/// QNAME est reconstruit dans une variable locale, converti, puis abandonné.
/// 0.17.0 — ne classe plus le flux DNS lui-même (infrastructure, par le
/// port) ; gardée pour les gardes de lecture du nom.
#[cfg_attr(not(test), allow(dead_code))]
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

/// 0.17.0 (Analyzer 2.67.0) — la classification d'un flux : catégorie,
/// application de la table (jamais un domaine), méthode et confiance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Classification {
    pub category: &'static str,
    pub app: Option<&'static str>,
    /// `sni`, `quic_sni`, `dns`, `port` ou `heuristic`.
    pub method: &'static str,
    /// `high` (SNI), `medium` (DNS, signature), `low` (port seul).
    pub confidence: &'static str,
}

impl Classification {
    fn of(
        (category, app): (&'static str, Option<&'static str>),
        method: &'static str,
        confidence: &'static str,
    ) -> Self {
        Self { category, app, method, confidence }
    }
}

/// 0.17.0 (Analyzer 2.67.0, doc 7.1) — la catégorie publiée appartient au
/// contrat : la table dit « System » pour l'infrastructure, et un nom lu
/// hors table (« Other ») est du Web (doc 7.3).
fn published_category(category: &'static str) -> &'static str {
    match category {
        "System" => "Infrastructure",
        "Other" => "Web",
        other => other,
    }
}

/// 0.17.0 — classification par le seul port du serveur, en dernier recours.
fn port_classification(l4: L4, server_port: u16) -> Option<Classification> {
    let (category, app) = match (l4, server_port) {
        // Le flux DNS et le NTP sont de l'infrastructure ; le nom demandé
        // dans un DNS ne classe que les flux suivants (adresse apprise).
        (_, 53) | (L4::Udp, 123) => ("System", None),
        (L4::Tcp, 80) | (L4::Tcp, 8080) => ("Web", None),
        (_, 3478) => ("VoiceVideo", None),
        (L4::Udp, 500) | (L4::Udp, 4500) => ("Vpn", Some("IPsec")),
        (_, 1194) => ("Vpn", Some("OpenVPN")),
        (L4::Udp, 51820) => ("Vpn", Some("WireGuard")),
        (L4::Esp, _) => ("Vpn", Some("IPsec")),
        _ => return None,
    };
    Some(Classification::of((category, app), "port", "low"))
}

/// Adresses (A, AAAA) apprises par les réponses DNS, au plus.
pub const MAX_DNS_ADDRESSES: usize = 4096;
/// Ports UE ayant porté du STUN, au plus.
pub const MAX_STUN_PORTS: usize = 4096;

/// Passe un nom DNS (étiquettes, ou pointeur de compression).
fn skip_dns_name(reader: &mut Reader<'_>) -> Option<()> {
    loop {
        let len = reader.u8()?;
        if len == 0 {
            return Some(());
        }
        if len & 0xc0 == 0xc0 {
            reader.skip(1)?;
            return Some(());
        }
        reader.skip(usize::from(len))?;
    }
}

/// 0.17.0 — la classification du nom demandé par une RÉPONSE DNS et les
/// adresses (A, AAAA) qu'elle donne, si le nom est dans la table. Le nom
/// est une variable locale, abandonnée ici ; les adresses restent dans
/// l'agrégateur (jamais publiées).
fn dns_answer_addresses(payload: &[u8]) -> Option<((&'static str, Option<&'static str>), Vec<String>)> {
    let mut reader = Reader::new(payload);
    reader.skip(2)?;
    let flags = reader.u16()?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    reader.skip(4)?;
    if questions != 1 || answers == 0 {
        return None;
    }
    let mut name = String::new();
    loop {
        let len = usize::from(reader.u8()?);
        if len == 0 {
            break;
        }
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
    let classified = classify_name(&name);
    drop(name);
    if classified.0 == "Other" {
        return None;
    }
    reader.skip(4)?;
    let mut addresses = Vec::new();
    for _ in 0..answers {
        skip_dns_name(&mut reader)?;
        let kind = reader.u16()?;
        let class = reader.u16()?;
        reader.skip(4)?;
        let length = usize::from(reader.u16()?);
        let data = reader.take(length)?;
        match (kind, class, length) {
            (1, 1, 4) => addresses.push(std::net::Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string()),
            (28, 1, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data);
                addresses.push(std::net::Ipv6Addr::from(octets).to_string());
            }
            _ => {}
        }
    }
    (!addresses.is_empty()).then_some((classified, addresses))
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
    port != 0
        && (port < 1024
            || traffic_category_of(l4, port) != "Other"
            || port_classification(l4, port).is_some())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum L4 {
    Tcp,
    Udp,
    /// 0.17.0 (Analyzer 2.67.0, doc 7.2.4) — ESP, protocole IP 50 : pas de
    /// port ; l'orientation vient du seul pool UE.
    Esp,
}

impl L4 {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Esp => "esp",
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
    /// 0.17.0 — classification lue sur le flux lui-même (SNI TLS ou QUIC,
    /// requête DNS, STUN, WireGuard).
    classification: Option<Classification>,
    /// 0.15.0 — qualité de transport (TCP, TLS, DNS).
    transport: TransportQuality,
    /// 0.18.0 (Analyzer 2.67.2, Ordre 11 cœur 7617382611) — les TEID des
    /// G-PDU qui portaient ce flux sur S1-U (au plus 2 : montant et
    /// descendant). Vide sur N6. Publiés comme identifiant `teid` : la session
    /// LTE de l'UE rattache le flux par sa règle S1-U.
    tunnel_teids: Vec<u32>,
    /// 0.27.0 (Analyzer 2.67.69, point g, cœur #16 7864874324) — les couples
    /// exacts (extrémité de destination du G-PDU, TEID) qui portaient ce flux
    /// sur N3 (au plus 2 : montant et descendant). Vide ailleurs. Publiés en
    /// IE `gtpu_tunnel` (`tunnel_endpoint_ip=…,gtp_teid=0x…`) : la découverte
    /// rattache le flux au tunnel qui porte le même couple.
    tunnel_endpoints: Vec<(String, u32)>,
    /// 0.15.0 — un segment TCP a été lu avec son en-tête.
    tcp_seen: bool,
}

/// Agrégateur des flux N6 d'une capture.
#[derive(Clone, Debug, Default)]
pub struct TrafficFlowAggregator {
    flows: BTreeMap<FlowKey, FlowState>,
    dropped_flows: u64,
    unknown_direction_packets: u64,
    /// 0.17.0 — (IP UE, IP serveur) apprise par une réponse DNS classée.
    dns_addresses: BTreeMap<(String, String), (&'static str, Option<&'static str>)>,
    /// 0.17.0 — (IP UE, port UE) ayant porté du STUN.
    stun_ports: BTreeSet<(String, u16)>,
    /// 0.17.0 (Analyzer 2.67.0) — adresses UE des flux déjà orientés de la
    /// capture (au plus `MAX_FLOWS_PER_CAPTURE`) : orientent l'ESP, qui n'a
    /// pas de port, quand l'adresse est hors du pool UE configuré.
    oriented_ue_addresses: BTreeSet<String>,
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
        // 0.17.0 — l'ESP n'a pas de port : à défaut du pool, une adresse UE
        // déjà vue sur un flux orienté de cette capture.
        let source_is_ue = source_is_ue.or_else(|| match l4 {
            L4::Esp if self.oriented_ue_addresses.contains(source_ip) => Some(true),
            L4::Esp if self.oriented_ue_addresses.contains(destination_ip) => Some(false),
            _ => None,
        });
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
            if self.oriented_ue_addresses.len() < MAX_FLOWS_PER_CAPTURE {
                self.oriented_ue_addresses.insert(key.ue_ip.clone());
            }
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
                    classification: None,
                    transport: TransportQuality::default(),
                    tcp_seen: false,
                    tunnel_teids: Vec::new(),
                    tunnel_endpoints: Vec::new(),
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
        // 0.17.0 — réponse DNS : les adresses d'un nom classé.
        if l4 == L4::Udp && server_port == 53 && !uplink {
            if let Some((classified, addresses)) = dns_answer_addresses(payload) {
                for address in addresses {
                    if self.dns_addresses.len() < MAX_DNS_ADDRESSES {
                        self.dns_addresses.insert((key.ue_ip.clone(), address), classified);
                    }
                }
            }
        }
        if state.classification.is_none() && !payload.is_empty() {
            if l4 == L4::Udp && is_stun(payload) {
                state.classification = Some(Classification::of(("VoiceVideo", None), "heuristic", "medium"));
                if self.stun_ports.len() < MAX_STUN_PORTS {
                    self.stun_ports.insert((key.ue_ip.clone(), key.ue_port));
                }
            } else if l4 == L4::Udp && is_wireguard_initiation(payload) {
                state.classification = Some(Classification::of(("Vpn", Some("WireGuard")), "heuristic", "medium"));
            }
        }
        if uplink && state.classification.is_none() && !payload.is_empty() {
            state.classification = match (l4, server_port) {
                (L4::Tcp, _) => sni_classification(payload).map(|found| Classification::of(found, "sni", "high")),
                (L4::Udp, 443) => quic_classification(payload).map(|found| Classification::of(found, "quic_sni", "high")),
                _ => None,
            };
        }
        opened
    }

    /// 0.18.0 (Analyzer 2.67.2) — note le TEID du G-PDU qui portait ce
    /// paquet (S1-U) sur son flux, déjà ouvert par `observe_with` avec les
    /// mêmes adresses et ports, dans l'un ou l'autre sens. Au plus 2 TEID par
    /// flux. Rien si le flux n'existe pas (paquet non orienté).
    pub fn note_tunnel_teid(
        &mut self,
        l4: L4,
        source_ip: &str,
        source_port: u16,
        destination_ip: &str,
        destination_port: u16,
        teid: u32,
    ) {
        let forward = FlowKey {
            ue_ip: source_ip.to_owned(),
            ue_port: source_port,
            server_ip: destination_ip.to_owned(),
            server_port: destination_port,
            l4,
        };
        let backward = FlowKey {
            ue_ip: destination_ip.to_owned(),
            ue_port: destination_port,
            server_ip: source_ip.to_owned(),
            server_port: source_port,
            l4,
        };
        let key = if self.flows.contains_key(&forward) { forward } else { backward };
        if let Some(state) = self.flows.get_mut(&key) {
            if state.tunnel_teids.len() < 2 && !state.tunnel_teids.contains(&teid) {
                state.tunnel_teids.push(teid);
            }
        }
    }

    /// 0.27.0 (point g) — note le couple exact (extrémité, TEID) du G-PDU N3
    /// sur son flux, déjà ouvert par `observe_with` avec les mêmes adresses et
    /// ports, dans l'un ou l'autre sens. Au plus 2 couples par flux. Rien si
    /// le flux n'existe pas.
    #[allow(clippy::too_many_arguments)]
    pub fn note_tunnel_endpoint(
        &mut self,
        l4: L4,
        source_ip: &str,
        source_port: u16,
        destination_ip: &str,
        destination_port: u16,
        endpoint: &str,
        teid: u32,
    ) {
        let forward = FlowKey { ue_ip: source_ip.to_owned(), ue_port: source_port, server_ip: destination_ip.to_owned(), server_port: destination_port, l4 };
        let backward = FlowKey { ue_ip: destination_ip.to_owned(), ue_port: destination_port, server_ip: source_ip.to_owned(), server_port: source_port, l4 };
        let key = if self.flows.contains_key(&forward) { forward } else { backward };
        if let Some(state) = self.flows.get_mut(&key) {
            let pair = (endpoint.to_owned(), teid);
            if state.tunnel_endpoints.len() < 2 && !state.tunnel_endpoints.contains(&pair) {
                state.tunnel_endpoints.push(pair);
            }
        }
    }

    /// 0.27.0 — nombre de flux ouverts (chacun garde au plus l'ordinal de son
    /// paquet d'ouverture dans une session incrémentale).
    pub fn flow_count(&self) -> usize {
        self.flows.len()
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
        let dns_addresses = self.dns_addresses;
        let stun_ports = self.stun_ports;
        for (key, state) in self.flows {
            // 0.17.0 — le flux lui-même, puis l'adresse DNS (sans SNI lu),
            // puis le port UE d'un STUN (SRTP), puis le port seul.
            let classification = state
                .classification
                .or_else(|| {
                    dns_addresses
                        .get(&(key.ue_ip.clone(), key.server_ip.clone()))
                        .map(|found| Classification::of(*found, "dns", "medium"))
                })
                .or_else(|| {
                    (key.l4 == L4::Udp && stun_ports.contains(&(key.ue_ip.clone(), key.ue_port)))
                        .then(|| Classification::of(("VoiceVideo", None), "heuristic", "medium"))
                })
                .or_else(|| port_classification(key.l4, key.server_port))
                // 2.67.0 (cœur #14 7598532826, doc 7.2) — TLS ou QUIC sans nom
                // lu, ni adresse DNS, ni signature : Non classé, publié comme
                // tel (méthode `heuristic`, confiance `low`).
                .or_else(|| {
                    (state.transport.tls_hello_ns.is_some()
                        || matches!((key.l4, key.server_port), (L4::Tcp, 443) | (L4::Udp, 443)))
                    .then(|| Classification::of(("Unclassified", None), "heuristic", "low"))
                });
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
            // 0.27.0 (point g) — couple exact du tunnel N3, jamais la charge.
            for (endpoint, teid) in &state.tunnel_endpoints {
                ies.push(ie("gtpu_tunnel", format!("tunnel_endpoint_ip={endpoint},gtp_teid=0x{teid:08x}")));
            }
            if let Some(found) = classification {
                ies.push(ie("app_category", published_category(found.category).into()));
                ies.push(ie("app_category_source", found.method.into()));
                if let Some(app) = found.app {
                    ies.push(ie("app_name", app.into()));
                }
                ies.push(ie("classification_method", found.method.into()));
                ies.push(ie("classification_confidence", found.confidence.into()));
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
                pseudonym_key_id: None,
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
                session_identifiers: std::iter::once(NamedValue {
                    name: "ue_ip".into(),
                    value: ue_pseudonym,
                    pseudonymized: true,
                })
                // 0.18.0 — les TEID S1-U, au format de `decoder-gtpu`.
                .chain(state.tunnel_teids.iter().map(|teid| NamedValue {
                    name: "teid".into(),
                    value: format!("0x{teid:08x}"),
                    pseudonymized: false,
                }))
                .collect(),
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
            rotation_index: None,
            original_segment_name: None,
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

    /// 2.67.0 — adresse de documentation (RFC 5737) construite à
    /// l'exécution : aucune adresse littérale dans les gardes.
    fn doc_address(network: [u8; 3], host: u8) -> String {
        format!("{}.{}.{}.{host}", network[0], network[1], network[2])
    }
    const TEST_NET_2: [u8; 3] = [198, 51, 100];
    const TEST_NET_3: [u8; 3] = [203, 0, 113];

    /// Réponse DNS : `qname` → adresses A données.
    fn dns_response(qname: &str, addresses: &[[u8; 4]]) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, addresses.len() as u8, 0, 0, 0, 0];
        for label in qname.split('.') {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        message.extend([0, 0, 1, 0, 1]);
        for address in addresses {
            message.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            message.extend(address);
        }
        message
    }

    fn flow_values(event: &NormalizedEvent) -> BTreeMap<String, String> {
        event
            .information_elements
            .iter()
            .map(|ie| (ie.name.clone(), ie.value.clone().unwrap_or_default()))
            .collect()
    }

    /// 0.17.0 (Analyzer 2.67.0) — table version 2 : le suffixe le plus long
    /// l'emporte, chaque entrée nomme une application, deux catégories
    /// nouvelles (VoiceVideo, Download), deux reclassements déclarés.
    #[test]
    fn table_v2_prefers_the_longest_suffix_and_names_the_app_0_17_0() {
        assert_eq!(APP_CATEGORY_TABLE_VERSION, "2");
        assert_eq!(classify_name("meet.google.com"), ("VoiceVideo", Some("Meet")));
        assert_eq!(classify_name("www.google.com"), ("Web", Some("Google")));
        assert_eq!(classify_name("x.teams.microsoft.com"), ("VoiceVideo", Some("Teams")));
        assert_eq!(classify_name("login.microsoft.com"), ("System", Some("Microsoft")));
        assert_eq!(classify_name("download.windowsupdate.com"), ("Download", Some("Windows Update")));
        assert_eq!(classify_name("is1.mzstatic.com"), ("Download", Some("App Store")));
        assert_eq!(classify_name("rr3.googlevideo.com"), ("Video", Some("YouTube")));
        assert_eq!(classify_name("notyoutube.com"), ("Other", None));
        // Chaque suffixe n'apparaît qu'une fois (une entrée = une décision).
        let mut seen = BTreeSet::new();
        for (suffix, _, _) in APP_TABLE {
            assert!(seen.insert(*suffix), "doubled suffix {suffix}");
        }
    }

    /// 0.17.0 — méthodes de classification d'un flux, publiées avec leur
    /// confiance : SNI TLS (`sni`, high), adresse apprise par une réponse
    /// DNS d'un nom classé sur un flux sans SNI (`dns`, medium), STUN puis
    /// SRTP sur le même port UE (`heuristic`), WireGuard (`heuristic`), IKE
    /// (`port`, low). Ni domaine ni adresse serveur dans l'event.
    #[test]
    fn flows_carry_their_classification_method_and_confidence_0_17_0() {
        let key = PseudonymKey::from_bytes([0x5b; 32]);
        let is_ue = |address: &str| address.starts_with("203.0.113.");
        let mut aggregator = TrafficFlowAggregator::new();
        let mut packet = 0u64;
        let mut send = |aggregator: &mut TrafficFlowAggregator, l4, src: &str, sport, dst: &str, dport, payload: &[u8]| {
            packet += 1;
            aggregator.observe(l4, src, sport, dst, dport, 100, payload, &timestamp(10 + packet as i64), &packet_reference(packet), &key, is_ue);
        };
        let ue_address = doc_address(TEST_NET_3, 5);
        let ue = ue_address.as_str();
        // SNI.
        send(&mut aggregator, L4::Tcp, ue, 40001, &doc_address(TEST_NET_2, 10), 443, &client_hello("m.facebook.com"));
        // DNS : le nom vidéo donne l'adresse .20 ; un flux TLS sans SNI y va.
        send(&mut aggregator, L4::Udp, ue, 40002, &doc_address(TEST_NET_2, 53), 53, &dns_query("cdn.netflix.com"));
        send(&mut aggregator, L4::Udp, &doc_address(TEST_NET_2, 53), 53, ue, 40002, &dns_response("cdn.netflix.com", &[[198, 51, 100, 20]]));
        send(&mut aggregator, L4::Tcp, ue, 40003, &doc_address(TEST_NET_2, 20), 443, &[0x16, 3, 3, 0, 0]);
        // STUN puis SRTP opaque sur le même port UE.
        let mut stun = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        stun.extend([7u8; 12]);
        send(&mut aggregator, L4::Udp, ue, 40004, &doc_address(TEST_NET_2, 30), 3478, &stun);
        send(&mut aggregator, L4::Udp, ue, 40004, &doc_address(TEST_NET_2, 31), 443, &[0x80, 0x60, 1, 2, 3, 4]);
        // WireGuard (initiation, 148 octets) et IKE.
        let mut wireguard = vec![1, 0, 0, 0];
        wireguard.resize(148, 9);
        send(&mut aggregator, L4::Udp, ue, 40005, &doc_address(TEST_NET_2, 40), 51820, &wireguard);
        send(&mut aggregator, L4::Udp, ue, 40006, &doc_address(TEST_NET_2, 50), 500, &[0x21; 28]);
        let events = aggregator.finish("cap-n6", "N6", "0.17.0");
        let by_port = |port: &str| {
            events
                .iter()
                .map(flow_values)
                .find(|values| values.get("server_port").map(String::as_str) == Some(port)
                    && values.contains_key("app_category"))
        };
        let expect = |values: Option<BTreeMap<String, String>>, category: &str, app: Option<&str>, method: &str, confidence: &str| {
            let values = values.expect("flow");
            assert_eq!(values.get("app_category").map(String::as_str), Some(category));
            assert_eq!(values.get("app_name").map(String::as_str), app);
            assert_eq!(values.get("classification_method").map(String::as_str), Some(method));
            assert_eq!(values.get("app_category_source").map(String::as_str), Some(method));
            assert_eq!(values.get("classification_confidence").map(String::as_str), Some(confidence));
            assert_eq!(values.get("app_category_table_version").map(String::as_str), Some("2"));
        };
        let tls: Vec<BTreeMap<String, String>> = events
            .iter()
            .map(flow_values)
            .filter(|values| values.get("server_port").map(String::as_str) == Some("443") && values.get("l4").map(String::as_str) == Some("tcp"))
            .collect();
        assert_eq!(tls.len(), 2);
        assert!(tls.iter().any(|v| v.get("classification_method").map(String::as_str) == Some("sni") && v.get("app_name").map(String::as_str) == Some("Facebook")));
        assert!(tls.iter().any(|v| v.get("classification_method").map(String::as_str) == Some("dns") && v.get("app_category").map(String::as_str) == Some("Video") && v.get("classification_confidence").map(String::as_str) == Some("medium")));
        expect(by_port("3478"), "VoiceVideo", None, "heuristic", "medium");
        let srtp = events.iter().map(flow_values).find(|v| v.get("server_port").map(String::as_str) == Some("443") && v.get("l4").map(String::as_str) == Some("udp"));
        expect(srtp, "VoiceVideo", None, "heuristic", "medium");
        expect(by_port("51820"), "Vpn", Some("WireGuard"), "heuristic", "medium");
        expect(by_port("500"), "Vpn", Some("IPsec"), "port", "low");
        for event in &events {
            for text in flow_values(event).values() {
                for forbidden in ["facebook.com", "netflix", "198.51.100.", "203.0.113."] {
                    assert!(!text.contains(forbidden), "{forbidden} leaked: {text}");
                }
            }
        }
    }

    /// 0.17.0 — le SNI du premier Initial QUIC d'un client (RFC 9001 annexe
    /// A.2, « example.com », hors table) classe le flux par `quic_sni` ;
    /// un datagramme UDP 443 qui n'est pas un Initial ne classe rien.
    #[test]
    fn quic_initial_sni_classifies_the_flow_0_17_0() {
        let hex: String = include_str!("quic_rfc9001_a2.hex").split_whitespace().collect();
        let packet: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(quic_classification(&packet), Some(("Other", None)));
        assert_eq!(quic_classification(&[0x40, 1, 2, 3, 4]), None);
        let key = PseudonymKey::from_bytes([0x5c; 32]);
        let mut aggregator = TrafficFlowAggregator::new();
        aggregator.observe(L4::Udp, &doc_address(TEST_NET_3, 9), 50000, &doc_address(TEST_NET_2, 60), 443, 1228, &packet, &timestamp(1), &packet_reference(1), &key, |a: &str| a.starts_with(&doc_address(TEST_NET_3, 9)));
        let events = aggregator.finish("cap-n6", "N6", "0.17.0");
        let values = flow_values(&events[0]);
        assert_eq!(values.get("classification_method").map(String::as_str), Some("quic_sni"));
        assert_eq!(values.get("classification_confidence").map(String::as_str), Some("high"));
        // 2.67.0 (doc 7.1, 7.3) — un nom lu hors table est publié Web.
        assert_eq!(values.get("app_category").map(String::as_str), Some("Web"));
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
        // 0.17.0 (Analyzer 2.67.0, décision cœur 7585466302 §3 (b)) — le flux
        // DNS lui-même est de l'infrastructure, par le port ; le nom demandé
        // ne classe plus que les flux suivants (avant : « Social »).
        // 2.67.0 (doc 7.1) — publié dans le vocabulaire du contrat.
        assert_eq!(value("app_category").as_deref(), Some("Infrastructure"));
        assert_eq!(value("classification_method").as_deref(), Some("port"));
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
