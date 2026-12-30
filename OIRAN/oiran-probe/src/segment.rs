//! Briques communes « segment → events tamponnés », déplacées de live-probe
//! (0.9.16) pour que la sonde ne dépende pas du central.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use event_schema::{
    DecodeStatus, EvidenceReference, EvidenceState, InformationElement, NormalizedEvent,
    ProbeStamp, Protocol, Sha256Hasher,
};

fn display_error(error: std::io::Error) -> String {
    error.to_string()
}

/// Lecture d'un fichier par tranches de 1 MiB.
const STREAM_CHUNK_BYTES: usize = 1 << 20;

// The serialized aggregate decoder version tracks the event format, not the
// live-probe release. M2 does not change either aggregate decoder.
pub const AGGREGATE_EVENT_DECODER_VERSION: &str = "0.7.12";

// 2.9.5 (devmat #9 T1) : agrégation des messages keepalive par
// (interface, paire de nœuds, type). ANR2 preuve 6714896530 : sur le
// dataset de 1.23 M événements, Sxab 868 123 PFCP Heartbeats + S6a
// 76 890 Diameter Device-Watchdog = 944 013 événements ≈ 76,6 % du
// volume. Agréger comme GTP-U : compte, first/last packet_number en
// ordre canonique (capture_id, packet_number), compteur d'échecs
// (requête sans réponse), jamais ts. Pair de nœuds canonicalisée
// (min, max) pour fusionner les deux directions req/resp.

pub const MAX_KEEPALIVE_AGGREGATES: usize = 4096;

/// Type de keepalive détecté sur un événement. `None` = message de
/// session, conservé tel quel.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum KeepaliveKind {
    PfcpHeartbeat,
    DiameterWatchdog,
    Gtpv2Echo,
    GtpuEcho,
}

impl KeepaliveKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::PfcpHeartbeat => "PFCP_HEARTBEAT",
            Self::DiameterWatchdog => "DIAMETER_DEVICE_WATCHDOG",
            Self::Gtpv2Echo => "GTPV2_ECHO",
            Self::GtpuEcho => "GTPU_ECHO",
        }
    }

    fn aggregated_message_name(&self) -> &'static str {
        match self {
            Self::PfcpHeartbeat => "PFCP Heartbeat (aggregated)",
            Self::DiameterWatchdog => "Device-Watchdog (aggregated)",
            Self::Gtpv2Echo => "GTPv2 Echo (aggregated)",
            Self::GtpuEcho => "GTP-U Echo (aggregated)",
        }
    }
}

/// Classification keepalive d'un événement. `is_request` est toujours
/// `Some(true)` pour une requête et `Some(false)` pour une réponse.
/// Un décodeur pourrait un jour émettre un message de type
/// « Notification » mono-directionnel : alors `is_request = None` et
/// il est compté comme requête (comportement par défaut).
pub fn classify_keepalive(event: &NormalizedEvent) -> Option<(KeepaliveKind, bool)> {
    let name = event.message_name.as_str();
    match event.protocol {
        Protocol::Pfcp => match name {
            "PFCP Heartbeat Request" => Some((KeepaliveKind::PfcpHeartbeat, true)),
            "PFCP Heartbeat Response" => Some((KeepaliveKind::PfcpHeartbeat, false)),
            _ => None,
        },
        Protocol::Diameter => match name {
            "Device-Watchdog-Request" => Some((KeepaliveKind::DiameterWatchdog, true)),
            "Device-Watchdog-Answer" => Some((KeepaliveKind::DiameterWatchdog, false)),
            _ => None,
        },
        Protocol::Gtpv2c => match name {
            "Echo Request" => Some((KeepaliveKind::Gtpv2Echo, true)),
            "Echo Response" => Some((KeepaliveKind::Gtpv2Echo, false)),
            _ => None,
        },
        Protocol::Gtpu => match name {
            "Echo Request" => Some((KeepaliveKind::GtpuEcho, true)),
            "Echo Response" => Some((KeepaliveKind::GtpuEcho, false)),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct KeepaliveKey {
    interface: String,
    kind: KeepaliveKind,
    // Paire de nœuds canonicalisée (min, max) pour fusionner les deux
    // directions requête/réponse sur un même échange.
    pair_low: String,
    pair_high: String,
}

#[derive(Clone, Debug)]
pub struct KeepaliveAggregate {
    event: NormalizedEvent,
    request_count: u64,
    response_count: u64,
    first_capture_id: String,
    first_packet_number: u64,
    first_event_id: String,
    last_capture_id: String,
    last_packet_number: u64,
    last_event_id: String,
    first_packet: Option<event_schema::PacketReference>,
    last_packet: Option<event_schema::PacketReference>,
}

#[derive(Default)]
pub struct KeepaliveAggregator {
    flows: BTreeMap<KeepaliveKey, KeepaliveAggregate>,
}

impl KeepaliveAggregator {
    pub fn observe(&mut self, event: NormalizedEvent) -> Result<Option<NormalizedEvent>, String> {
        let Some((kind, is_request)) = classify_keepalive(&event) else {
            return Ok(Some(event));
        };
        let src = event.source_endpoint.address.clone();
        let dst = event.destination_endpoint.address.clone();
        let (pair_low, pair_high) = if src <= dst {
            (src, dst)
        } else {
            (dst, src)
        };
        let key = KeepaliveKey {
            interface: event.interface.clone(),
            kind,
            pair_low,
            pair_high,
        };
        let packet_number = event
            .packet_references
            .first()
            .map(|p| p.packet_number)
            .unwrap_or_default();
        let first_packet = event.packet_references.first().cloned();
        let last_packet = event.packet_references.last().cloned();
        if let Some(flow) = self.flows.get_mut(&key) {
            if is_request {
                flow.request_count = flow.request_count.saturating_add(1);
            } else {
                flow.response_count = flow.response_count.saturating_add(1);
            }
            // Ordre canonique (capture_id, packet_number, event_id) —
            // jamais ts. On met à jour first/last si la clé ordonnée
            // courante dépasse / précède celle enregistrée.
            let cur_key = (
                event.capture_id.as_str(),
                packet_number,
                event.event_id.as_str(),
            );
            if cur_key
                < (
                    flow.first_capture_id.as_str(),
                    flow.first_packet_number,
                    flow.first_event_id.as_str(),
                )
            {
                flow.first_capture_id = event.capture_id.clone();
                flow.first_packet_number = packet_number;
                flow.first_event_id = event.event_id.clone();
                flow.first_packet = first_packet;
            }
            if cur_key
                > (
                    flow.last_capture_id.as_str(),
                    flow.last_packet_number,
                    flow.last_event_id.as_str(),
                )
            {
                flow.last_capture_id = event.capture_id.clone();
                flow.last_packet_number = packet_number;
                flow.last_event_id = event.event_id.clone();
                flow.last_packet = last_packet;
            }
            return Ok(None);
        }
        if self.flows.len() >= MAX_KEEPALIVE_AGGREGATES {
            return Err("KEEPALIVE_AGGREGATE_CARDINALITY_LIMIT".to_string());
        }
        let first_cap = event.capture_id.clone();
        let first_pn = packet_number;
        let first_evt = event.event_id.clone();
        let request_count = if is_request { 1 } else { 0 };
        let response_count = if is_request { 0 } else { 1 };
        self.flows.insert(
            key,
            KeepaliveAggregate {
                event,
                request_count,
                response_count,
                first_capture_id: first_cap.clone(),
                first_packet_number: first_pn,
                first_event_id: first_evt.clone(),
                last_capture_id: first_cap,
                last_packet_number: first_pn,
                last_event_id: first_evt,
                first_packet: first_packet.clone(),
                last_packet: last_packet.or(first_packet),
            },
        );
        Ok(None)
    }

    pub fn finish(self) -> Vec<NormalizedEvent> {
        self.flows
            .into_iter()
            .map(|(key, mut flow)| {
                let message_count = flow.request_count.saturating_add(flow.response_count);
                let failure_count = flow.request_count.saturating_sub(flow.response_count);
                let first_packet = flow.first_packet.clone();
                let last_packet = flow.last_packet.clone();
                flow.event.packet_references.clear();
                if let Some(packet) = first_packet {
                    flow.event.packet_references.push(packet);
                }
                if let Some(packet) = last_packet {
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
                flow.event.message_name = key.kind.aggregated_message_name().into();
                // Retire les identifiers volatils pour un aggregate.
                flow.event
                    .session_identifiers
                    .retain(|item| item.name != "sequence_number" && item.name != "fseid_seid");
                // Libère les IEs individuelles — on expose l'évidence
                // statistique à la place.
                flow.event.information_elements.clear();
                for (name, value) in [
                    ("aggregate_keepalive_kind", key.kind.as_str().to_string()),
                    ("aggregate_node_pair_low", key.pair_low.clone()),
                    ("aggregate_node_pair_high", key.pair_high.clone()),
                    ("aggregate_request_count", flow.request_count.to_string()),
                    ("aggregate_response_count", flow.response_count.to_string()),
                    ("aggregate_message_count", message_count.to_string()),
                    ("aggregate_failure_count", failure_count.to_string()),
                    (
                        "aggregate_first_capture_id",
                        flow.first_capture_id.clone(),
                    ),
                    (
                        "aggregate_first_packet_number",
                        flow.first_packet_number.to_string(),
                    ),
                    ("aggregate_first_event_id", flow.first_event_id.clone()),
                    ("aggregate_last_capture_id", flow.last_capture_id.clone()),
                    (
                        "aggregate_last_packet_number",
                        flow.last_packet_number.to_string(),
                    ),
                    ("aggregate_last_event_id", flow.last_event_id.clone()),
                ] {
                    flow.event.information_elements.push(InformationElement {
                        id: None,
                        name: name.into(),
                        length: value.len() as u32,
                        value: Some(value),
                        raw_sha256: None,
                        status: DecodeStatus::Decoded,
                    });
                }
                flow.event.raw_payload_reference = format!(
                    "keepalive-aggregate:{}:{}:{}-{}:{}-{}",
                    key.interface,
                    key.kind.as_str(),
                    key.pair_low,
                    key.pair_high,
                    flow.first_packet_number,
                    flow.last_packet_number,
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
                flow.event.decoder_name =
                    "live-probe-keepalive-aggregator".into();
                flow.event.decoder_version = AGGREGATE_EVENT_DECODER_VERSION.into();
                flow.event.assign_deterministic_id();
                flow.event
            })
            .collect()
    }
}

/// 0.7.18 (lot 30a) — ligne JSONL d'un événement ingéré, avec le tampon de
/// sonde. Un `probe_id` final vide (ni tampon, ni valeur portée) est refusé :
/// `EVENT_PROBE_ID_MISSING`, jamais écrit.
pub fn stamped_event_line(
    event: &event_schema::NormalizedEvent,
    stamp: &event_schema::ProbeStamp,
) -> Result<String, String> {
    let probe = stamp.probe_id.as_deref().unwrap_or(&event.probe_id);
    if probe.trim().is_empty() {
        return Err(format!("EVENT_PROBE_ID_MISSING: {}", event.event_id));
    }
    Ok(event.to_json_with_probe(stamp))
}

/// 2.21.53 (ordre #9 6985951083) — parse un chemin source dumpcap
/// pour en extraire `(run_id, seq)`. Format cible :
/// `{iface_lc}_{YYYYMMDDTHHMMSSZ}_{NNNNN}_{YYYYMMDDHHMMSS}.pcapng`
/// (confirmé en prod : `n2_20261026T121214Z_00001_20261026121214.pcapng`,
/// `n4_20261104T142333Z_00056_20261106212341.pcapng`, etc.).
/// `run_id` = segment `YYYYMMDDTHHMMSSZ` (horodatage de démarrage
/// du ring dumpcap, stable pour tous les segments d'un même
/// process) ; `seq` = `NNNNN` parsé en u64. **Renvoie `None`** si
/// le nom ne correspond pas : le worker continu doit alors
/// traiter le segment comme **fail-closed** (jamais appliquer la
/// table dynamique d'un autre segment à un segment sans identité
/// prouvée).
pub fn parse_ring_filename(source_path: &str) -> Option<(String, u64)> {
    let file_name = Path::new(source_path)
        .file_name()
        .and_then(|value| value.to_str())?;
    let stem = file_name.rsplit_once('.').map(|(s, _)| s).unwrap_or(file_name);
    let parts: Vec<&str> = stem.split('_').collect();
    // On exige au moins 4 parts : iface, run_id, seq, timestamp.
    if parts.len() < 4 {
        return None;
    }
    // Trouver la part qui ressemble à `YYYYMMDDTHHMMSSZ` : 16 chars,
    // 'T' en 9e position, 'Z' en dernière. La 1ère part est
    // l'interface, la 2e est donc normalement le run_id.
    let run_id = parts[1];
    if run_id.len() != 16
        || !run_id.as_bytes()[8..9].eq_ignore_ascii_case(b"T")
        || !run_id.as_bytes()[15..16].eq_ignore_ascii_case(b"Z")
    {
        return None;
    }
    // Vérifier que les 8 premiers et les 6 suivants sont des chiffres.
    if !run_id[0..8].bytes().all(|b| b.is_ascii_digit())
        || !run_id[9..15].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let seq: u64 = parts[2].parse().ok()?;
    Some((run_id.to_string(), seq))
}

/// 0.6.0 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297 point 1) — rang
/// d'ordre d'un segment : la forme anneau (`parse_ring_filename`), ou la forme
/// dumpcap `{préfixe}_{NNNNN}_{AAAAMMJJHHMMSS}` (trois parts, préfixe sans
/// `_`), avec un `run` vide. Sert à l'ordre des events (`rotation_index`),
/// jamais au report HPACK, qui garde `parse_ring_filename`.
pub fn parse_segment_order(source_path: &str) -> Option<(String, u64)> {
    if let Some(ring) = parse_ring_filename(source_path) {
        return Some(ring);
    }
    let file_name = Path::new(source_path).file_name().and_then(|value| value.to_str())?;
    let stem = file_name.strip_suffix(".pcapng").or_else(|| file_name.strip_suffix(".pcap"))?;
    let parts: Vec<&str> = stem.split('_').collect();
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match parts.as_slice() {
        [prefix, seq, started] if !prefix.is_empty() && digits(seq) && started.len() == 14 && digits(started) => {
            Some((String::new(), seq.parse().ok()?))
        }
        _ => None,
    }
}

/// 2.21.53 (ordre #9 6985951083) — un segment n'est admis dans le
/// carry HPACK que si (i) le dernier segment traité pour cette
/// interface portait **le même `run_id`** (sinon le process dumpcap
/// a redémarré, aucune corrélation possible) ET (ii) sa `seq` est
/// **exactement** `last_seq + 1`. Cas qui échouent (fail-closed) :
///   * `last = None` : première rencontre (aucun historique).
///   * `last.run_id != current.run_id` : redémarrage dumpcap.
///   * `last.seq + 1 != current.seq` : trou ou réordonnancement.
pub fn hpack_carry_is_contiguous(
    last: Option<&(String, u64)>,
    current: &(String, u64),
) -> bool {
    match last {
        Some((last_run, last_seq)) => last_run == &current.0 && current.1 == last_seq + 1,
        None => false,
    }
}

pub fn canonical_interface_for_plane(plane: &str) -> Option<&'static str> {
    match plane.to_ascii_lowercase().as_str() {
        "n2" => Some("N2"),
        "n3" => Some("N3"),
        "n4" => Some("N4"),
        "n6" => Some("N6"),
        "s11" => Some("S11"),
        "s1mme" | "s1-mme" | "s1m" => Some("S1-MME"),
        "s1u" | "s1-u" => Some("S1-U"),
        "s5c" | "s5-c" => Some("S5-C"),
        "s5u" | "s5-u" => Some("S5-U"),
        "s6a" => Some("S6a"),
        "sbi" => Some("SBI"),
        "sxab" => Some("Sxab"),
        // 2.11.0 (devmat) : plane IMS — dumpcap écrit sous `.../ims/` ;
        // mode fantôme peut écrire sous `.../ims_vonr/` → accepté.
        "ims" | "ims_vonr" | "ims-vonr" => Some("IMS"),
        // 0.9.4 (lot X2-1).
        "x2" => Some("X2"),
        // 0.9.6 (lot Xn-1).
        "xn" => Some("Xn"),
        _ => None,
    }
}

/// Compute the SHA-256 of `path` in streaming mode. Memory is bounded to one
/// `STREAM_CHUNK_BYTES` chunk; the entire file is never materialised in RAM.
pub fn sha256_hex_file(path: &Path) -> Result<String, String> {
    let file = fs::File::open(path).map_err(display_error)?;
    let mut reader = BufReader::with_capacity(STREAM_CHUNK_BYTES, file);
    let mut hasher = Sha256Hasher::new();
    loop {
        let buf = reader.fill_buf().map_err(display_error)?;
        if buf.is_empty() {
            break;
        }
        hasher.update(buf);
        let consumed = buf.len();
        reader.consume(consumed);
    }
    Ok(hasher.finish_hex())
}

/// 2.21.166 (ordre cœur #9 7135745591) — table adresse → fonction réseau,
/// partagée par l'import continu, la trace live (amorçage et lecteur) et le
/// patch à la lecture. Valeurs par défaut : celles du lab, dont les neuf
/// adresses SBI relevées par ANR2 (#10 7135362409). Surcharge sans
/// recompilation : `OIRAN_ENDPOINT_MAP_FILE` désigne un fichier « adresse
/// fonction » (une paire par ligne, `#` pour un commentaire) dont les
/// entrées s'ajoutent aux valeurs par défaut ou les remplacent. Lue une
/// fois par processus ; un fichier illisible ou une ligne invalide est
/// journalisé et ignoré, jamais silencieux.
pub fn endpoint_map() -> HashMap<String, String> {
    static MAP: std::sync::OnceLock<HashMap<String, String>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = default_endpoint_map();
        if let Some(path) = std::env::var_os("OIRAN_ENDPOINT_MAP_FILE") {
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let (entries, rejected_lines) = parse_endpoint_map(&text);
                    let loaded = entries.len();
                    map.extend(entries);
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "event": "ENDPOINT_MAP_LOADED",
                            "path": std::path::Path::new(&path).display().to_string(),
                            "entries_loaded": loaded,
                            "rejected_lines": rejected_lines,
                            "entries_total": map.len(),
                        })
                    );
                }
                Err(error) => eprintln!(
                    "{}",
                    serde_json::json!({
                        "event": "ENDPOINT_MAP_FILE_UNREADABLE",
                        "path": std::path::Path::new(&path).display().to_string(),
                        "error": error.to_string(),
                        "fallback": "default_endpoint_map",
                    })
                ),
            }
        }
        map
    })
    .clone()
}

/// 2.21.166 — valeurs par défaut de la table : plan 10.77.x du lab.
pub fn default_endpoint_map() -> HashMap<String, String> {
    [
        ("10.77.21.20", "gNB"),
        ("10.77.21.11", "AMF"),
        ("10.77.22.20", "gNB"),
        ("10.77.22.13", "UPF"),
        ("10.77.23.12", "SMF"),
        ("10.77.23.13", "UPF"),
        ("10.77.10.10", "MME"),
        ("10.77.10.20", "eNB"),
        ("10.77.11.13", "SGW-U"),
        ("10.77.11.20", "eNB"),
        ("10.77.12.10", "MME"),
        ("10.77.12.12", "SGW-C"),
        ("10.77.12.14", "PGW-C"),
        // 2.21.166 — SBI, relevé ANR2 #10 7135362409 (config Open5GS montée
        // et segment SBI du 24/11). Pas de SCP sur ce lab.
        ("10.77.20.10", "NRF"),
        ("10.77.20.11", "AMF"),
        ("10.77.20.12", "SMF"),
        ("10.77.20.14", "AUSF"),
        ("10.77.20.15", "UDM"),
        ("10.77.20.16", "UDR"),
        ("10.77.20.17", "PCF"),
        ("10.77.20.18", "NSSF"),
        ("10.77.20.19", "BSF"),
    ]
    .into_iter()
    .map(|(address, function)| (address.into(), function.into()))
    .collect()
}

/// 2.21.166 — analyse d'un fichier de table : `adresse fonction` par ligne
/// (séparateur blanc ou `=`), `#` commente la fin de ligne. Une adresse
/// doit être une IPv4 ou IPv6 valide, une fonction 1 à 32 caractères
/// `[A-Za-z0-9-]`. Rend les paires valides et le nombre de lignes rejetées.
pub fn parse_endpoint_map(text: &str) -> (Vec<(String, String)>, usize) {
    let mut entries = Vec::new();
    let mut rejected = 0usize;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|part| !part.is_empty());
        let (Some(address), Some(function), None) = (parts.next(), parts.next(), parts.next()) else {
            rejected += 1;
            continue;
        };
        let address_ok = address.parse::<std::net::IpAddr>().is_ok();
        let function_ok = (1..=32).contains(&function.len())
            && function.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if address_ok && function_ok {
            entries.push((address.to_string(), function.to_string()));
        } else {
            rejected += 1;
        }
    }
    (entries, rejected)
}
/// Tampon d'une sonde vProbe (anneau dumpcap) ; `live_probe::capture_source`
/// le réexporte.
pub fn vprobe_stamp_for(probe_id: Option<&str>) -> ProbeStamp {
    ProbeStamp {
        probe_id: probe_id.map(str::to_owned),
        probe_type: Some("vprobe".into()),
        physical_link: None,
        timestamp_source: Some("kernel".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.6.0 (Analyzer 2.68.1, cœur OIRAN-POLARIS #17 r297 point 1) — rang
    /// d'ordre : forme anneau, puis forme dumpcap à trois parts ; rien d'autre.
    #[test]
    fn segment_order_reads_the_ring_and_the_dumpcap_forms_2_68_1() {
        assert_eq!(parse_segment_order("/vol/n2/n2_20261026T121214Z_00001_20261026121214.pcapng"), Some(("20261026T121214Z".into(), 1)));
        assert_eq!(parse_segment_order("/vol/n2/n2_00042_20261229100000.pcapng"), Some((String::new(), 42)));
        assert_eq!(parse_segment_order("sbi_00007_20261229100000.pcap"), Some((String::new(), 7)));
        for name in ["segment-0001.pcap", "n2_x_00001_20261211230000.pcap", "n2_00001_2026121123000.pcap", "n2_0000a_20261211230000.pcapng", "n2_00001_20261211230000.txt"] {
            assert_eq!(parse_segment_order(name), None, "{name}");
        }
        // Le report HPACK garde la forme anneau seule.
        assert_eq!(parse_ring_filename("/vol/n2/n2_00042_20261229100000.pcapng"), None);
    }
}
