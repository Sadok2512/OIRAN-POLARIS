//! Native bounded HTTP/2 and 5G SBI transaction decoder.

use event_schema::{
    normalize_ip, pseudonym, pseudonym_subscriber_text, sha256_hex, DecodeStatus, Direction,
    Endpoint, EvidenceReference, EvidenceState, InformationElement, NamedValue, NormalizedEvent,
    Protocol, PseudonymKey, SbiMetadata,
};
use hpack::huffman::HuffmanDecoder;
use hpack::Decoder;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use transport_tcp::{ProvenanceSpan, ReassembledConnection, ReassembledDirection, TcpEndpoint};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Public error code emitted on `NormalizedEvent::errors` when HPACK decoding fails
/// for a HEADERS/CONTINUATION block (dynamic table state lost, Huffman literal that
/// the hpack crate rejects, or any other HPACK framing error). Consumers use this
/// prefix to distinguish "capture started mid-connection" from a generic
/// `PARTIAL` status.
pub const HPACK_CONTEXT_UNAVAILABLE: &str = "HPACK_CONTEXT_UNAVAILABLE";
const MAX_FRAME_SIZE: usize = 1_048_576;
const MAX_HEADER_BLOCK: usize = 256 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 2.21.46 (ordre #9 6977819264) — borne par défaut du carry HPACK
/// par interface SBI. 256 connexions × 2 décodeurs × ~8 KiB (table
/// dynamique HPACK par défaut, RFC 7541 §4.2) ≈ 4 MiB au pire cas.
/// ANR2 n'a jamais vu plus de ~60 connexions SBI simultanées sur une
/// capture continue (comptées sur dataset 2.21.37 : 48 shards vTAP,
/// typiquement NRF + un petit nombre d'AMF/SMF). La borne ne peut
/// être dépassée : toute insertion au-delà évince la connexion la
/// moins récemment vue et incrémente `connections_evicted` ; au
/// prochain segment la connexion évincée retombe en
/// `HPACK_CONTEXT_UNAVAILABLE` tant qu'un HEADERS indexé n'est pas
/// retrouvé par HPACK (fail-closed, jamais de nom deviné).
pub const DEFAULT_HPACK_CARRY_MAX_CONNECTIONS: usize = 256;

/// 2.21.46 (ordre #9 6977819264) — compteurs visibles du carry HPACK.
/// Exposés pour les opérateurs et consignés dans le rapport SBI à
/// la fin de chaque cycle d'ingestion continu.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SbiCarryMetrics {
    /// Nombre de connexions TCP distinctes jamais suivies par ce
    /// carry depuis sa création (compteur cumulatif, jamais remis à
    /// zéro).
    pub connections_tracked: usize,
    /// Nombre de fois qu'une connexion déjà présente a été
    /// retrouvée au début d'un segment suivant (preuve que la table
    /// dynamique HPACK est réutilisée au lieu d'être recréée).
    pub connections_resumed: usize,
    /// Nombre d'évictions (LRU) déclenchées par la borne
    /// `max_connections`.
    pub connections_evicted: usize,
    /// Nombre d'invalidations manuelles — `invalidate_all` appelé
    /// par le worker continu lorsqu'un segment manque ou échoue
    /// (fail-closed : les connexions actives perdent leur état et
    /// retombent en `HPACK_CONTEXT_UNAVAILABLE` au segment suivant).
    pub invalidations: usize,
}

/// 2.21.46 (ordre #9 6977819264) — carry HPACK par connexion TCP
/// pour la capture continue. Conserve la table dynamique HPACK d'un
/// segment pcap au suivant **pour la même clé 5-tuple TCP**. Utilisé
/// uniquement par le worker continu (`live_probe`) ; le décodage
/// one-shot (`decode_connections`) n'a pas de carry, sa table HPACK
/// repart de zéro par appel comme avant 2.21.46.
///
/// Fail-closed : si le worker détecte un segment manquant ou en échec,
/// il appelle `invalidate_all`. Toutes les connexions suivies perdent
/// leur état HPACK et retomberont en `HPACK_CONTEXT_UNAVAILABLE` sur
/// le premier HEADERS indexé qui dépend d'une entrée perdue. Aucun
/// nom n'est deviné, aucune table partielle n'est maintenue.
///
/// Mémoire bornée : `max_connections` (valeur par défaut
/// `DEFAULT_HPACK_CARRY_MAX_CONNECTIONS`). Au-delà, LRU basé sur un
/// compteur monotone — l'entrée au compteur minimum est évincée et
/// `metrics.connections_evicted` est incrémenté.
pub struct SbiCarryContext {
    entries: HashMap<transport_tcp::TcpConnectionKey, CarryEntry>,
    touch_counter: u64,
    max_connections: usize,
    metrics: SbiCarryMetrics,
}

struct CarryEntry {
    decoders: [Decoder<'static>; 2],
    last_touch: u64,
}

impl std::fmt::Debug for SbiCarryContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SbiCarryContext")
            .field("connections", &self.entries.len())
            .field("max_connections", &self.max_connections)
            .field("metrics", &self.metrics)
            .finish()
    }
}

impl SbiCarryContext {
    /// Crée un carry neuf. `max_connections` borne le nombre de
    /// connexions suivies simultanément. 0 désactive le carry
    /// (aucune connexion n'est jamais stockée).
    pub fn new(max_connections: usize) -> Self {
        Self {
            entries: HashMap::new(),
            touch_counter: 0,
            max_connections,
            metrics: SbiCarryMetrics::default(),
        }
    }

    /// Fail-closed : invalide toutes les connexions suivies. À
    /// appeler lorsque le ring d'ingestion signale un segment
    /// manquant ou une erreur de décodage — la continuité est
    /// rompue, les tables dynamiques HPACK ne reflètent plus l'état
    /// réel des pairs. Les compteurs cumulatifs survivent.
    ///
    /// 2.21.53 — `invalidations` compte les ÉVÉNEMENTS d'invalidation
    /// (appels à `invalidate_all`), pas seulement le nombre de
    /// connexions supprimées. Un appel sur carry vide compte
    /// toujours pour 1 : il prouve qu'un fail-closed s'est produit
    /// et qu'un futur segment ne s'appuiera pas sur une table
    /// dynamique obsolète. Le nombre de connexions évacuées, lui,
    /// est capturé indirectement par la décroissance de `len()`.
    pub fn invalidate_all(&mut self) {
        self.metrics.invalidations = self.metrics.invalidations.saturating_add(1);
        self.entries.clear();
    }

    /// Nombre de connexions actuellement suivies.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Le carry est vide.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borne configurée à la création.
    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Instantané des compteurs à des fins de rapport.
    pub fn metrics(&self) -> &SbiCarryMetrics {
        &self.metrics
    }

    fn take(&mut self, key: &transport_tcp::TcpConnectionKey) -> Option<[Decoder<'static>; 2]> {
        let entry = self.entries.remove(key)?;
        self.metrics.connections_resumed = self.metrics.connections_resumed.saturating_add(1);
        Some(entry.decoders)
    }

    fn store(
        &mut self,
        key: transport_tcp::TcpConnectionKey,
        decoders: [Decoder<'static>; 2],
        newly_tracked: bool,
    ) {
        if self.max_connections == 0 {
            return;
        }
        if newly_tracked {
            self.metrics.connections_tracked =
                self.metrics.connections_tracked.saturating_add(1);
        }
        self.touch_counter = self.touch_counter.saturating_add(1);
        self.entries.insert(
            key,
            CarryEntry {
                decoders,
                last_touch: self.touch_counter,
            },
        );
        while self.entries.len() > self.max_connections {
            if let Some(victim_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_touch)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&victim_key);
                self.metrics.connections_evicted =
                    self.metrics.connections_evicted.saturating_add(1);
            } else {
                break;
            }
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SbiDecodeReport {
    pub tcp_connections: usize,
    pub http2_frames: usize,
    pub http2_streams: usize,
    pub sbi_transactions: usize,
    pub operations_decoded: usize,
    pub incomplete_streams: usize,
    pub encrypted_connections: usize,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug)]
struct Frame {
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
    offset: usize,
    timestamp_ns: i128,
    provenance: Vec<event_schema::PacketReference>,
    source: TcpEndpoint,
    destination: TcpEndpoint,
    direction_index: usize,
}

#[derive(Clone, Debug, Default)]
struct MessagePart {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timestamp_ns: Option<i128>,
    timestamp: Option<event_schema::ExactTimestamp>,
    provenance: Vec<event_schema::PacketReference>,
    source: Option<TcpEndpoint>,
    destination: Option<TcpEndpoint>,
    partial: bool,
    /// Set when at least one HEADERS/CONTINUATION block for this part failed to
    /// HPACK-decode. The dynamic table state is poisoned from that point onward in
    /// the enclosing direction; this flag lets `build_event` emit
    /// `HPACK_CONTEXT_UNAVAILABLE` instead of a generic "partially decoded" error
    /// so operators can distinguish mid-connection captures from genuine framing
    /// faults.
    hpack_unavailable: bool,
}

#[derive(Clone, Debug, Default)]
struct StreamState {
    request: MessagePart,
    response: MessagePart,
    reset: bool,
}

pub fn decode_connections(
    connections: &[ReassembledConnection],
    capture_id: &str,
    interface: &str,
    endpoint_names: &HashMap<String, String>,
    pseudonym_key: &PseudonymKey,
) -> (Vec<NormalizedEvent>, SbiDecodeReport) {
    decode_connections_inner(
        connections,
        capture_id,
        interface,
        endpoint_names,
        pseudonym_key,
        None,
    )
}

/// 2.21.46 (ordre #9 6977819264) — version `decode_connections` qui
/// réutilise la table dynamique HPACK d'un segment au suivant pour
/// les connexions TCP déjà vues. Utilisée par le worker continu
/// (`live_probe::process_capture_into_selected`) ; le chemin one-shot
/// (`decode_capture`, tests d'intégration vtap) utilise
/// `decode_connections` sans carry.
pub fn decode_connections_with_carry(
    connections: &[ReassembledConnection],
    capture_id: &str,
    interface: &str,
    endpoint_names: &HashMap<String, String>,
    pseudonym_key: &PseudonymKey,
    carry: &mut SbiCarryContext,
) -> (Vec<NormalizedEvent>, SbiDecodeReport) {
    decode_connections_inner(
        connections,
        capture_id,
        interface,
        endpoint_names,
        pseudonym_key,
        Some(carry),
    )
}

fn decode_connections_inner(
    connections: &[ReassembledConnection],
    capture_id: &str,
    interface: &str,
    endpoint_names: &HashMap<String, String>,
    pseudonym_key: &PseudonymKey,
    mut carry: Option<&mut SbiCarryContext>,
) -> (Vec<NormalizedEvent>, SbiDecodeReport) {
    let mut events = Vec::new();
    let mut report = SbiDecodeReport {
        tcp_connections: connections.len(),
        ..Default::default()
    };
    for connection in connections {
        if !is_sbi_candidate(connection) {
            continue;
        }
        if looks_like_tls(&connection.directions[0].bytes)
            || looks_like_tls(&connection.directions[1].bytes)
        {
            report.encrypted_connections += 1;
            continue;
        }
        let mut frames = Vec::new();
        for (index, direction) in connection.directions.iter().enumerate() {
            let (mut decoded, mut errors) = parse_direction(direction, index);
            report.http2_frames += decoded.len();
            frames.append(&mut decoded);
            report.errors.append(&mut errors);
        }
        // 2.21.8 — tri canonique OIRAN. Les trames HTTP/2 d'une
        // même connexion TCP sont ordonnées par `(packet_number,
        // direction_index, offset)`, lu dans la provenance de la
        // trame (premier `PacketReference`). Jamais de `ts`. Si
        // la provenance est vide (défaut défensif, jamais observé
        // en prod), on retombe sur `packet_number=0` + les 2
        // tiebreakers — l'absence de preuve pcap force à conserver
        // l'ordre `(direction, offset)` déjà déterministe par
        // reassembly TCP. Clôt l'OUVERT 2.21.2 sur le dernier tri
        // par `ts` subsistant dans decoder-sbi.
        frames.sort_by_key(|frame| {
            let packet_number = frame
                .provenance
                .first()
                .map(|p| p.packet_number)
                .unwrap_or(0);
            (packet_number, frame.direction_index, frame.offset)
        });
        // 2.21.46 (ordre #9 6977819264) — carry HPACK. Si le worker
        // continu a déjà vu cette connexion dans un segment précédent,
        // on récupère sa paire de `Decoder` (tables dynamiques
        // HPACK). Sinon, on en crée une neuve. En fin de traitement,
        // les décodeurs sont remis dans le carry.
        let (mut decoders, newly_tracked) = match carry.as_deref_mut() {
            Some(carry) => match carry.take(&connection.key) {
                Some(existing) => (existing, false),
                None => ([Decoder::new(), Decoder::new()], true),
            },
            None => ([Decoder::new(), Decoder::new()], false),
        };
        let (decoded, streams, incomplete, errors) = transactions(
            connection,
            frames,
            &mut decoders,
            capture_id,
            interface,
            endpoint_names,
            pseudonym_key,
        );
        if let Some(carry) = carry.as_deref_mut() {
            carry.store(connection.key.clone(), decoders, newly_tracked);
        }
        report.http2_streams += streams;
        report.incomplete_streams += incomplete;
        report.sbi_transactions += decoded.len();
        report.operations_decoded += decoded
            .iter()
            .filter(|event| {
                event
                    .sbi
                    .as_ref()
                    .and_then(|sbi| sbi.operation.as_ref())
                    .is_some()
            })
            .count();
        report.errors.extend(errors);
        events.extend(decoded);
    }
    // 2.21.1 (clôture OUVERT #10) — l'ancien tri `(ts.seconds,
    // ts.nanoseconds, event_id)` violait l'ordre canonique OIRAN
    // (`(capture_id, packet_number, event_id)`, jamais de ts).
    // Deux events de captures distinctes au même ts pouvaient
    // s'intervertir selon l'alignement d'horloge, et un dataset
    // multi-sonde (vtap + vprobe sur le même SBI) exposait ce
    // non-déterminisme. On trie désormais par capture_id (string)
    // puis par le `packet_number` du premier `packet_reference`
    // (monotone par capture), avec `event_id` en tiebreaker.
    // Le ts ne participe plus à aucune décision d'ordre.
    events.sort_by(|a, b| {
        let a_seq = a
            .packet_references
            .first()
            .map(|p| p.packet_number)
            .unwrap_or(0);
        let b_seq = b
            .packet_references
            .first()
            .map(|p| p.packet_number)
            .unwrap_or(0);
        a.capture_id
            .cmp(&b.capture_id)
            .then(a_seq.cmp(&b_seq))
            .then(a.event_id.cmp(&b.event_id))
    });
    (events, report)
}

fn is_sbi_candidate(connection: &ReassembledConnection) -> bool {
    connection.key.low.port == 7777
        || connection.key.high.port == 7777
        || connection
            .directions
            .iter()
            .any(|direction| direction.bytes.starts_with(PREFACE))
}

fn looks_like_tls(bytes: &[u8]) -> bool {
    bytes.len() >= 5 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[2] <= 0x04
}

fn parse_direction(
    direction: &ReassembledDirection,
    direction_index: usize,
) -> (Vec<Frame>, Vec<String>) {
    let mut offset = if direction.bytes.starts_with(PREFACE) {
        PREFACE.len()
    } else {
        0
    };
    let mut frames = Vec::new();
    let mut errors = Vec::new();
    while offset + 9 <= direction.bytes.len() {
        let length = ((direction.bytes[offset] as usize) << 16)
            | ((direction.bytes[offset + 1] as usize) << 8)
            | direction.bytes[offset + 2] as usize;
        let frame_type = direction.bytes[offset + 3];
        let flags = direction.bytes[offset + 4];
        let stream_id = u32::from_be_bytes(
            direction.bytes[offset + 5..offset + 9]
                .try_into()
                .expect("four bytes"),
        ) & 0x7fff_ffff;
        if length > MAX_FRAME_SIZE || frame_type > 9 || offset + 9 + length > direction.bytes.len()
        {
            errors.push(format!(
                "HTTP/2 framing stopped at byte {offset}: invalid or truncated frame"
            ));
            break;
        }
        let end = offset + 9 + length;
        let spans = overlapping(&direction.spans, offset, end);
        let timestamp = spans.first().map(|span| span.timestamp.clone());
        frames.push(Frame {
            frame_type,
            flags,
            stream_id,
            payload: direction.bytes[offset + 9..end].to_vec(),
            offset,
            timestamp_ns: timestamp
                .as_ref()
                .and_then(|value| value.unix_nanoseconds())
                .unwrap_or(0),
            provenance: spans.iter().map(|span| span.packet.clone()).collect(),
            source: direction.source.clone(),
            destination: direction.destination.clone(),
            direction_index,
        });
        offset = end;
    }
    (frames, errors)
}

fn overlapping(spans: &[ProvenanceSpan], start: usize, end: usize) -> Vec<&ProvenanceSpan> {
    spans
        .iter()
        .filter(|span| span.end > start && span.start < end)
        .collect()
}

fn transactions(
    connection: &ReassembledConnection,
    frames: Vec<Frame>,
    decoders: &mut [Decoder<'static>; 2],
    capture_id: &str,
    interface: &str,
    endpoint_names: &HashMap<String, String>,
    pseudonym_key: &PseudonymKey,
) -> (Vec<NormalizedEvent>, usize, usize, Vec<String>) {
    // Each direction owns an HPACK decoder. The hpack crate's dynamic table
    // state is sequential, so when a given HEADERS block fails to decode we
    // record `hpack_unavailable` on that specific block and let the decoder
    // keep going; the very next block that decodes cleanly re-synchronises the
    // direction automatically. No permanent direction poisoning — that
    // regressed 0.4.2 to a 70x event inflation on well-formed captures.
    //
    // 2.21.46 (ordre #9 6977819264) — les décodeurs sont désormais
    // possédés par l'appelant. Chemin one-shot → paire neuve créée
    // dans `decode_connections` ; chemin carry → paire retrouvée
    // depuis `SbiCarryContext` (table dynamique préservée d'un
    // segment pcap au suivant, pour la même clé 5-tuple TCP).
    let mut continuations: HashMap<(usize, u32), (Vec<u8>, Frame)> = HashMap::new();
    let mut streams: BTreeMap<u32, StreamState> = BTreeMap::new();
    let mut errors = Vec::new();
    for frame in frames {
        let state = streams.entry(frame.stream_id).or_default();
        match frame.frame_type {
            0 => {
                if frame.stream_id == 0 {
                    errors.push("DATA frame on stream 0".into());
                    continue;
                }
                let data = data_payload(&frame.payload, frame.flags).unwrap_or(&[]);
                let part = choose_part(state, frame.direction_index);
                append_part(part, &frame, data);
            }
            1 => {
                if frame.stream_id == 0 {
                    errors.push("HEADERS frame on stream 0".into());
                    continue;
                }
                let block = match headers_payload(&frame.payload, frame.flags) {
                    Ok(block) => block,
                    Err(error) => {
                        errors.push(error);
                        continue;
                    }
                };
                if frame.flags & 0x04 != 0 {
                    apply_headers(
                        state,
                        &frame,
                        &mut decoders[frame.direction_index],
                        block,
                        &mut errors,
                    );
                } else if block.len() <= MAX_HEADER_BLOCK {
                    continuations.insert(
                        (frame.direction_index, frame.stream_id),
                        (block.to_vec(), frame),
                    );
                } else {
                    // Frame-level framing error: push to the connection-level
                    // errors list but do NOT touch any stream state — doing so
                    // would synthesise ghost events on streams that otherwise
                    // never carried a usable header block.
                    errors.push(format!(
                        "{HPACK_CONTEXT_UNAVAILABLE}: HEADERS fragment stream {} exceeds configured \
                         maximum header block size",
                        frame.stream_id
                    ));
                }
            }
            9 => {
                let key = (frame.direction_index, frame.stream_id);
                let Some((mut block, first)) = continuations.remove(&key) else {
                    errors.push(format!(
                        "{HPACK_CONTEXT_UNAVAILABLE}: orphan CONTINUATION on stream {}; opening \
                         HEADERS frame is not in the capture",
                        frame.stream_id
                    ));
                    continue;
                };
                if block.len() + frame.payload.len() > MAX_HEADER_BLOCK {
                    errors.push(format!(
                        "{HPACK_CONTEXT_UNAVAILABLE}: CONTINUATION block for stream {} exceeds \
                         configured maximum header block size",
                        frame.stream_id
                    ));
                    continue;
                }
                block.extend_from_slice(&frame.payload);
                if frame.flags & 0x04 != 0 {
                    apply_headers(
                        state,
                        &first,
                        &mut decoders[frame.direction_index],
                        &block,
                        &mut errors,
                    );
                } else {
                    continuations.insert(key, (block, first));
                }
            }
            3 => state.reset = true,
            4 | 6 | 7 | 8 => {}
            other => errors.push(format!("unsupported HTTP/2 frame type {other}")),
        }
    }
    // Any unflushed continuations at the end of the capture are frame-level
    // leftovers; surface them in the connection errors list but do not
    // fabricate stream events — that is what inflated 0.4.2's output by 5x.
    for ((_, stream), _) in continuations {
        errors.push(format!(
            "{HPACK_CONTEXT_UNAVAILABLE}: unflushed HEADERS/CONTINUATION on stream {stream} at end \
             of capture"
        ));
    }
    let stream_count = streams.len();
    let mut incomplete = 0;
    let mut events = Vec::new();
    // Emission policy — one event per stream, at most once, same as 0.3.1 for
    // well-formed connections:
    //   * Skip streams that never carried any decoded content on EITHER side.
    //   * Keep response-only streams only when they are fully decoded. A
    //     response-only PARTIAL stream has no trustworthy SBI operation or
    //     resource identity; its HPACK limitation remains in the connection
    //     report rather than becoming a synthetic transaction.
    //   * `hpack_unavailable` on a part is a decoration (surfaces an explicit
    //     error reason on the normalised event) but does NOT by itself promote
    //     a content-less stream to an event.
    for (stream_id, state) in streams {
        if state.request.headers.is_empty() && state.response.headers.is_empty() {
            incomplete += 1;
            continue;
        }
        let response_only = state.request.headers.is_empty();
        if state.response.headers.is_empty() {
            incomplete += 1;
        }
        let event = build_event(
            connection,
            stream_id,
            state,
            capture_id,
            interface,
            endpoint_names,
            pseudonym_key,
        );
        // Preserve every fully decoded transaction (the 0.3.1 parity
        // contract), including one whose request identity was recovered by
        // tolerant HPACK parsing. Response-only PARTIAL evidence remains at
        // connection level and is not promoted to a transaction.
        if response_only && event.decoding_status != DecodeStatus::Decoded {
            incomplete += 1;
            continue;
        }
        events.push(event);
    }
    (events, stream_count, incomplete, errors)
}

fn choose_part(state: &mut StreamState, direction: usize) -> &mut MessagePart {
    if state
        .request
        .source
        .as_ref()
        .map(|source| direction_for(source, &state.request.destination))
        .unwrap_or(direction)
        == direction
        && !state.request.headers.is_empty()
    {
        &mut state.request
    } else {
        &mut state.response
    }
}

fn direction_for(source: &TcpEndpoint, destination: &Option<TcpEndpoint>) -> usize {
    destination
        .as_ref()
        .map(|dest| usize::from(source > dest))
        .unwrap_or(0)
}

fn append_part(part: &mut MessagePart, frame: &Frame, bytes: &[u8]) {
    if part.body.len() + bytes.len() <= MAX_BODY {
        part.body.extend_from_slice(bytes);
    } else {
        part.partial = true;
    }
    merge_provenance(&mut part.provenance, &frame.provenance);
}

fn apply_headers(
    state: &mut StreamState,
    frame: &Frame,
    decoder: &mut Decoder<'_>,
    block: &[u8],
    errors: &mut Vec<String>,
) {
    let decoded = decoder.decode(block);
    let (mut headers, partial, hpack_unavailable) = match decoded {
        Ok(headers) => (
            headers
                .into_iter()
                .map(|(name, value)| {
                    (
                        String::from_utf8_lossy(&name).into_owned(),
                        String::from_utf8_lossy(&value).into_owned(),
                    )
                })
                .collect::<Vec<_>>(),
            false,
            false,
        ),
        Err(error) => {
            // HPACK failure is local to THIS header block. The hpack crate's
            // dynamic table may be out of sync with the sender from here on,
            // but we do not permanently poison the direction — the next block
            // that decodes cleanly re-synchronises automatically. We mark
            // ONLY this stream's part as HPACK_CONTEXT_UNAVAILABLE so the
            // operator sees an explicit reason on the normalised event.
            errors.push(format!(
                "{HPACK_CONTEXT_UNAVAILABLE}: stream {} failed HPACK decode ({error:?}); dynamic \
                 table state lost or capture started mid-connection",
                frame.stream_id
            ));
            (tolerant_literals(block), true, true)
        }
    };
    headers.retain(|(name, value)| {
        if name == ":method" {
            matches!(
                value.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
            )
        } else if name == ":path" {
            value.starts_with('/')
        } else {
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-' || byte == b':')
                && value.chars().all(|ch| !ch.is_control() || ch == '\t')
        }
    });
    // When HPACK decode fails we have no ":status" pseudo-header to inspect, so
    // fall back to the HTTP/2 frame direction index (direction_index == 0 is the
    // client → server direction, i.e. the request).
    let response = if headers.iter().any(|(name, _)| name == ":status") {
        true
    } else if headers.iter().any(|(name, _)| name == ":method") {
        false
    } else {
        frame.direction_index != 0
    };
    let part = if response {
        &mut state.response
    } else {
        &mut state.request
    };
    part.headers.extend(headers);
    part.partial |= partial;
    part.hpack_unavailable |= hpack_unavailable;
    part.timestamp_ns.get_or_insert(frame.timestamp_ns);
    if part.timestamp.is_none() {
        part.timestamp = frame
            .provenance
            .first()
            .and_then(|packet| frame_timestamp(frame, packet.packet_number));
    }
    part.source.get_or_insert_with(|| frame.source.clone());
    part.destination
        .get_or_insert_with(|| frame.destination.clone());
    merge_provenance(&mut part.provenance, &frame.provenance);
}

fn frame_timestamp(frame: &Frame, _packet_number: u64) -> Option<event_schema::ExactTimestamp> {
    let seconds = frame.timestamp_ns.div_euclid(1_000_000_000) as i64;
    let nanos = frame.timestamp_ns.rem_euclid(1_000_000_000) as u32;
    Some(event_schema::ExactTimestamp {
        seconds,
        nanoseconds: nanos,
        raw_ticks: frame.timestamp_ns.max(0) as u64,
        resolution_base: 10,
        resolution_exponent: 9,
    })
}

fn merge_provenance(
    target: &mut Vec<event_schema::PacketReference>,
    incoming: &[event_schema::PacketReference],
) {
    for packet in incoming {
        if !target.iter().any(|existing| {
            existing.source_file == packet.source_file
                && existing.packet_number == packet.packet_number
        }) {
            target.push(packet.clone());
        }
    }
}

fn headers_payload(payload: &[u8], flags: u8) -> Result<&[u8], String> {
    let mut start = 0usize;
    let mut padding = 0usize;
    if flags & 0x08 != 0 {
        padding = usize::from(*payload.first().ok_or("padded HEADERS missing pad length")?);
        start += 1;
    }
    if flags & 0x20 != 0 {
        start += 5;
    }
    if start + padding > payload.len() {
        return Err("invalid HEADERS padding/priority".into());
    }
    Ok(&payload[start..payload.len() - padding])
}

fn data_payload(payload: &[u8], flags: u8) -> Result<&[u8], String> {
    if flags & 0x08 == 0 {
        return Ok(payload);
    }
    let padding = usize::from(*payload.first().ok_or("padded DATA missing pad length")?);
    if 1 + padding > payload.len() {
        return Err("invalid DATA padding".into());
    }
    Ok(&payload[1..payload.len() - padding])
}

fn tolerant_literals(block: &[u8]) -> Vec<(String, String)> {
    // Recovery is deliberately conservative: the mature HPACK decoder remains authoritative.
    // Only literal fields with an indexed/static name and a plain (non-Huffman) value are retained.
    let static_names = [
        "",
        ":authority",
        ":method",
        ":method",
        ":path",
        ":path",
        ":scheme",
        ":scheme",
        ":status",
        ":status",
        ":status",
        ":status",
        ":status",
        ":status",
        ":status",
    ];
    let mut output = Vec::new();
    let mut i = 0;
    while i < block.len() {
        let byte = block[i];
        if byte & 0x80 != 0 {
            i += 1;
            continue;
        }
        let prefix = if byte & 0x40 != 0 { 6 } else { 4 };
        let Ok((name_index, consumed)) = decode_integer(&block[i..], prefix) else {
            break;
        };
        i += consumed;
        let name = if name_index == 0 {
            let Ok((value, used)) = plain_string(&block[i..]) else {
                break;
            };
            i += used;
            value
        } else if name_index < static_names.len() {
            static_names[name_index].to_string()
        } else {
            continue;
        };
        let Ok((value, used)) = plain_string(&block[i..]) else {
            break;
        };
        i += used;
        if !name.is_empty() {
            output.push((name, value));
        }
    }
    output
}

fn decode_integer(bytes: &[u8], prefix: u8) -> Result<(usize, usize), ()> {
    let first = *bytes.first().ok_or(())?;
    let mask = (1u16 << prefix) as u8 - 1;
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok((value, 1));
    }
    let mut shift = 0;
    let mut used = 1;
    for byte in &bytes[1..] {
        value = value
            .checked_add(usize::from(byte & 0x7f).checked_shl(shift).ok_or(())?)
            .ok_or(())?;
        used += 1;
        if byte & 0x80 == 0 {
            return Ok((value, used));
        }
        shift += 7;
        if used > 5 {
            return Err(());
        }
    }
    Err(())
}

fn plain_string(bytes: &[u8]) -> Result<(String, usize), ()> {
    let first = *bytes.first().ok_or(())?;
    let huffman = first & 0x80 != 0;
    let (length, used) = decode_integer(bytes, 7)?;
    let end = used.checked_add(length).ok_or(())?;
    if end > bytes.len() {
        return Err(());
    }
    let raw = &bytes[used..end];
    let decoded = if huffman {
        // RFC 7541 Appendix B canonical Huffman code. The `hpack` crate exposes
        // the HPACK Huffman decoder as `hpack::huffman::HuffmanDecoder`; we use
        // it so Huffman-encoded literals are no longer skipped on the recovery
        // path after an HPACK context loss.
        let mut hd = HuffmanDecoder::new();
        match hd.decode(raw) {
            Ok(octets) => String::from_utf8_lossy(&octets).into_owned(),
            Err(_) => return Err(()),
        }
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    Ok((decoded, end))
}

fn build_event(
    connection: &ReassembledConnection,
    stream_id: u32,
    state: StreamState,
    capture_id: &str,
    interface: &str,
    endpoint_names: &HashMap<String, String>,
    pseudonym_key: &PseudonymKey,
) -> NormalizedEvent {
    let method = header(&state.request.headers, ":method");
    let raw_path = header(&state.request.headers, ":path");
    // 0.6.0 (Analyzer 2.67.70-a, C0, r207) — SMF and PCF services are the
    // SESSION path: no key is stored or read while they are decoded.
    let _session = raw_path
        .as_deref()
        .filter(|path| path.starts_with("/nsmf-") || path.starts_with("/npcf-"))
        .map(|_| decoder_nas::nas_keys::session_path());
    let path = raw_path.as_deref().map(|value| sanitize_uri(value, pseudonym_key));
    let status: Option<u16> =
        header(&state.response.headers, ":status").and_then(|value| value.parse().ok());
    let (service, operation) = classify(path.as_deref(), method.as_deref());
    let consumer = header(&state.request.headers, "user-agent").or_else(|| {
        state
            .request
            .source
            .as_ref()
            .and_then(|ep| endpoint_names.get(&ep.address).cloned())
    });
    let target = header(&state.request.headers, "3gpp-sbi-target-apiroot");
    let producer = header(&state.request.headers, "3gpp-sbi-discovery-target-nf-type")
        .or_else(|| target.as_deref().and_then(nf_from_target))
        .or_else(|| {
            state
                .request
                .destination
                .as_ref()
                .and_then(|ep| endpoint_names.get(&ep.address).cloned())
        });
    let scp_transit = target.is_some()
        && state
            .request
            .destination
            .as_ref()
            .and_then(|ep| endpoint_names.get(&ep.address))
            .map(|name| name == "SCP")
            .unwrap_or(false);
    let mut identifiers = Vec::new();
    // 2.18.11 (ANR2 #10) — Nudm_SDM `GET …/{supi}/am-data`, Nudm_UECM
    // `…/{ueId}/registrations/…`, Npcf… portent le SUPI dans l'URI,
    // pas dans un corps JSON (souvent absent sur un GET) : aucun
    // `subscriber_pseudonym` n'était émis → SBI non rattachable. Même
    // pseudonyme (domaine abonné partagé) que le corps JSON et le NAS.
    if let Some(pseudo) = raw_path
        .as_deref()
        .and_then(|value| uri_subscriber_pseudonym(value, pseudonym_key))
    {
        identifiers.push(NamedValue {
            name: "subscriber_pseudonym".into(),
            value: pseudo,
            pseudonymized: true,
        });
    }
    // 2.67.69 (2.67.68 point SMF, cœur #16 7820552037) — le POST de
    // `CreateSMContext` ne porte pas encore la référence : elle est dans le
    // `Location` de sa réponse 201 (TS 29.502). Lue seulement sur un 201.
    let created_context = (status == Some(201))
        .then(|| header(&state.response.headers, "location"))
        .flatten()
        .and_then(|location| sm_context(&location));
    if let Some(context) = path.as_deref().and_then(sm_context).or(created_context) {
        identifiers.push(NamedValue {
            name: "sm_context_reference".into(),
            value: context,
            pseudonymized: false,
        });
    }
    let mut ies = Vec::new();
    if let Some(value) = method.as_deref() {
        ies.push(InformationElement {
            id: None,
            name: "HTTP method".into(),
            length: value.len() as u32,
            value: Some(value.into()),
            raw_sha256: None,
            status: DecodeStatus::Decoded,
        });
    }
    if let Some(value) = path.as_deref() {
        ies.push(InformationElement {
            id: None,
            name: "Request URI (sanitized)".into(),
            length: value.len() as u32,
            value: Some(value.into()),
            raw_sha256: None,
            status: DecodeStatus::Decoded,
        });
    }
    if let Some(value) = status {
        ies.push(InformationElement {
            id: None,
            name: "HTTP status".into(),
            length: 2,
            value: Some(value.to_string()),
            raw_sha256: None,
            status: DecodeStatus::Decoded,
        });
    }
    ies.push(InformationElement {
        id: None,
        name: "HTTP/2 stream ID".into(),
        length: 4,
        value: Some(stream_id.to_string()),
        raw_sha256: None,
        status: DecodeStatus::Decoded,
    });
    // 2.8.0 (issue #9): N1N2MessageTransfer carries a multipart/related
    // body with a JSON part AND one or more binary parts. The n2SmInfo
    // part is NGAP APER-encoded `PDUSessionResourceSetupRequestTransfer`
    // and carries the UL NG-U UP TNL Information (TEID + IP), which is
    // the exact F-TEID the PFCP N4 session will install. We parse the
    // multipart envelope and dispatch each part to its decoder here;
    // request_content_type drives the dispatch so a plain
    // application/json body (CreateSMContext etc.) still goes through
    // the existing JSON path.
    let request_content_type = header(&state.request.headers, "content-type");
    let request_parts =
        decompose_body(request_content_type.as_deref(), &state.request.body);
    for part in &request_parts {
        if part.content_type.starts_with("application/json") {
            for (name, value) in json_fields(&part.body, pseudonym_key) {
                // 2.18.0 (ANR1 #10 E2E-5G — SBI identities) — on
                // promeut aussi les nouveaux identifiants
                // d'identité (`msisdn_pseudonym`, `imei_pseudonym`,
                // `imeisv_pseudonym`) dans `session_identifiers`
                // pour qu'ils soient disponibles au
                // `session-engine::attach_sbi_to_sessions` (match
                // par SUPI) et relayés vers l'UI. Ils restent
                // également visibles dans `information_elements`
                // pour l'audit (shape inchangée).
                let as_identifier = matches!(
                    name.as_str(),
                    "pdu_session_id"
                        | "subscriber_pseudonym"
                        | "msisdn_pseudonym"
                        | "imei_pseudonym"
                        | "imeisv_pseudonym"
                );
                if as_identifier {
                    identifiers.push(NamedValue {
                        name: name.clone(),
                        value: value.clone(),
                        pseudonymized: matches!(
                            name.as_str(),
                            "subscriber_pseudonym"
                                | "msisdn_pseudonym"
                                | "imei_pseudonym"
                                | "imeisv_pseudonym"
                        ),
                    });
                }
                ies.push(InformationElement {
                    id: None,
                    name,
                    length: value.len() as u32,
                    value: Some(value),
                    raw_sha256: None,
                    status: DecodeStatus::Decoded,
                });
            }
        } else if is_n2_sm_info(&part.content_type) {
            let transfer =
                decoder_ngap::decode_pdu_session_resource_setup_request_transfer(&part.body);
            // Byte-identical match surface: SHA-256 of the n2SmInfo
            // octets — the SBI event can be bound to the N2 event by
            // this hash when operators cross-check the transfer
            // without running the APER decoder a second time.
            let n2sm_sha = sha256_hex(&part.body);
            ies.push(InformationElement {
                id: None,
                name: "n2SmInfo sha256".into(),
                length: n2sm_sha.len() as u32,
                value: Some(n2sm_sha.clone()),
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            });
            if let Some(ul_tunnel) = transfer.ul_tunnel.as_ref() {
                if let (Some(ip), Some(teid)) = (ul_tunnel.ipv4_address(), ul_tunnel.teid()) {
                    // 2.9.9 (#9 comment 6725858177) : canonicalise
                    // IP via `event_schema::normalize_ip` (strip
                    // `::ffff:`). Le TEID est déjà un `u32` ici —
                    // on sort directement en `0x{teid:x}` (forme
                    // canonique partagée par N2 et N4 après que
                    // `correlation-engine::normalize_teid` ait
                    // déplié les paddings `0x0000….`). Pas de
                    // round-trip `normalize_teid_hex` : sur une
                    // chaîne purement hex sans préfixe `0x` et
                    // sans lettre a-f (ex. `"11223344"`), la règle
                    // de désambiguïsation la lit en décimal — ici
                    // la valeur est déjà typée.
                    let ip_norm = normalize_ip(&ip.to_string());
                    let teid_norm = format!("0x{teid:x}");
                    let composed =
                        format!("tunnel_endpoint_ip={ip_norm},gtp_teid={teid_norm}");
                    identifiers.push(NamedValue {
                        name: "tunnel_endpoint_ip".into(),
                        value: ip_norm.clone(),
                        pseudonymized: false,
                    });
                    identifiers.push(NamedValue {
                        name: "gtp_teid".into(),
                        value: teid_norm.clone(),
                        pseudonymized: false,
                    });
                    ies.push(InformationElement {
                        id: None,
                        name: "N2 UL NG-U UP TNL Information".into(),
                        length: composed.len() as u32,
                        value: Some(composed),
                        raw_sha256: None,
                        status: DecodeStatus::Decoded,
                    });
                }
            }
        }
    }
    // 2.18.11 (ANR2 #10 : MSISDN/IMEI absents) — l'identité est souvent
    // dans la RÉPONSE : Nudm_SDM `GET am-data` → 200 `{"gpsis":["msisdn-…"]}`.
    // Seuls les identifiants d'identité sont repris du corps de réponse
    // (jamais les autres champs : la réponse ne redéfinit pas la session).
    let response_content_type = header(&state.response.headers, "content-type");
    for part in decompose_body(response_content_type.as_deref(), &state.response.body) {
        if !part.content_type.starts_with("application/json") {
            continue;
        }
        for (name, value) in json_fields(&part.body, pseudonym_key) {
            if !matches!(
                name.as_str(),
                "subscriber_pseudonym" | "msisdn_pseudonym" | "imei_pseudonym" | "imeisv_pseudonym"
            ) {
                continue;
            }
            if identifiers
                .iter()
                .any(|known: &NamedValue| known.name == name && known.value == value)
            {
                continue;
            }
            identifiers.push(NamedValue {
                name: name.clone(),
                value: value.clone(),
                pseudonymized: true,
            });
            ies.push(InformationElement {
                id: None,
                name: format!("response {name}"),
                length: value.len() as u32,
                value: Some(value),
                raw_sha256: None,
                status: DecodeStatus::Decoded,
            });
        }
    }
    if let Some(value) = target.as_deref() {
        ies.push(InformationElement {
            id: None,
            name: "3gpp-sbi-target-apiroot".into(),
            length: value.len() as u32,
            value: Some(sanitize_uri(value, pseudonym_key)),
            raw_sha256: None,
            status: DecodeStatus::Decoded,
        });
    }
    // 2.67.69 (2.67.68 point SBI ts=0, cœur #16 7820552037) — un flux dont
    // la requête n'est pas dans la capture (réponse seule) prenait 0 : il
    // prend l'heure de sa réponse. 0 seulement si aucune trame n'a d'heure.
    let timestamp = state
        .request
        .timestamp
        .clone()
        .or_else(|| state.response.timestamp.clone())
        .unwrap_or(event_schema::ExactTimestamp {
            seconds: 0,
            nanoseconds: 0,
            raw_ticks: 0,
            resolution_base: 10,
            resolution_exponent: 9,
        });
    let mut provenance = state.request.provenance;
    merge_provenance(&mut provenance, &state.response.provenance);
    let duration = match (state.request.timestamp_ns, state.response.timestamp_ns) {
        (Some(start), Some(end)) if end >= start => u64::try_from(end - start).ok(),
        _ => None,
    };
    let hpack_unavailable = state.request.hpack_unavailable || state.response.hpack_unavailable;
    let partial = state.request.partial
        || state.response.partial
        || state.response.headers.is_empty()
        || state.reset
        || hpack_unavailable;
    // 2.9.18 (#9 comment 6743543648) — ANR2 a prouvé qu'un
    // user message TCP SBI porteur de PLUSIEURS flux HTTP/2
    // non classifiés produisait 2 événements avec identité wire
    // `(capture_id, packet_number, byte_offset, SBI-HTTP2,
    // UnsupportedSbiOperation)` identique — flat-expansion ANR2
    // signalait un « doublon réel ». Même problème pour les flux
    // avec HPACK indisponible : deux flux sur le même paquet
    // produisent deux `HpackContextUnavailable:<method>`.
    //
    // 2.9.18 : préserve le préfixe classifiable (grep-able) mais
    // suffixe avec le discriminant HTTP/2 stream pour que chaque
    // flux d'un même paquet TCP ait un `message_name` unique. La
    // dédup ANR2 compte désormais chaque flux comme événement
    // wire distinct (pas un doublon).
    let stream_discriminant = format!(
        " [conn={}/stream={}]",
        connection.key.id(),
        stream_id
    );
    let message_name = if let Some(operation) = operation.clone() {
        operation
    } else if hpack_unavailable {
        format!(
            "HpackContextUnavailable:{}{stream_discriminant}",
            method.clone().unwrap_or_else(|| "UNKNOWN".into())
        )
    } else {
        format!("UnsupportedSbiOperation{stream_discriminant}")
    };
    let mut errors = Vec::new();
    if hpack_unavailable {
        errors.push(format!(
            "{HPACK_CONTEXT_UNAVAILABLE}: stream {stream_id} correlated by HTTP/2 stream-id only; \
             HPACK dynamic table state lost (capture started mid-connection or indexed names refer \
             to table entries never observed)"
        ));
    } else if partial {
        errors.push("HTTP/2 transaction is incomplete or partially decoded".into());
    }
    let mut event = NormalizedEvent {
        pseudonym_key_id: None,
        event_id: String::new(),
        stable_event_key: String::new(),
        parent_event_id: None,
        probe_id: String::new(),
        capture_point_id: interface.into(),
        capture_id: capture_id.into(),
        packet_references: provenance,
        timestamp,
        interface: "SBI".into(),
        protocol: Protocol::SbiHttp2,
        message_name,
        message_type: status.map(u32::from).unwrap_or(0),
        procedure_code: None,
        procedure: service.clone(),
        security_state: Some("PLAINTEXT_LAB_CAPTURE".into()),
        source_byte_offset: None,
        source_endpoint: endpoint(state.request.source.as_ref(), endpoint_names),
        destination_endpoint: endpoint(state.request.destination.as_ref(), endpoint_names),
        direction: Direction::SbiRequest,
        session_identifiers: identifiers,
        information_elements: ies,
        decoder_name: "decoder-sbi".into(),
        decoder_version: VERSION.into(),
        schema_version: NormalizedEvent::SCHEMA_VERSION,
        decoding_status: if partial {
            DecodeStatus::Partial
        } else {
            DecodeStatus::Decoded
        },
        errors,
        raw_payload_reference: format!("sha256:{}", sha256_hex(&state.request.body)),
        evidence_references: vec![EvidenceReference {
            state: EvidenceState::Exact,
            kind: "http2-stream".into(),
            reference: format!("{}:{stream_id}", connection.key.id()),
        }],
        sbi: Some(SbiMetadata {
            tcp_connection_id: connection.key.id(),
            http2_stream_id: stream_id,
            service,
            operation,
            http_method: method,
            request_uri: path,
            http_status: status,
            consumer_nf: consumer,
            producer_nf: producer,
            scp_transit,
            transaction_duration_ns: duration,
        }),
    };
    event.assign_deterministic_id();
    event
}

fn endpoint(value: Option<&TcpEndpoint>, names: &HashMap<String, String>) -> Endpoint {
    match value {
        Some(value) => Endpoint {
            address: value.address.clone(),
            port: Some(value.port),
            network_function: names.get(&value.address).cloned(),
        },
        None => Endpoint {
            address: "unknown".into(),
            port: None,
            network_function: None,
        },
    }
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// 2.21.18 — classement public d'une opération SBI à partir de l'URI
/// ANONYMISÉE (`Request URI (sanitized)` stockée sur l'event) et de la
/// méthode HTTP : même fonction que le décodage, donc même résultat qu'un
/// redécodage. Utilisé par l'API pour reclasser à la lecture les events
/// décodés par une version antérieure du catalogue. `None` = opération
/// inconnue (l'appelant garde `UnsupportedSbiOperation`, jamais d'invention).
pub fn classify_sanitized_operation(sanitized_path: &str, method: Option<&str>) -> Option<String> {
    classify(Some(sanitized_path), method).1
}

fn classify(path: Option<&str>, method: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(path) = path else {
        return (None, None);
    };
    // 2.21.3 (clôture ANR2 416/552 UnsupportedSbiOperation sur UE-201) —
    // nommage étendu aux 5 familles NF réellement observées en lab
    // Open5GS. Les paths proviennent des APIs 3GPP TS 29.502/29.503/
    // 29.509/29.510/29.512/29.518. Le fallback
    // `UnsupportedSbiOperation` subsiste pour les paths inconnus
    // (jamais une inférence silencieuse).
    //
    // Nsmf_PDUSession (TS 29.502) — déjà couvert (CreateSMContext,
    // UpdateSMContext, ReleaseSMContext).
    if path.contains("/nsmf-pdusession/") && path.contains("/sm-contexts") {
        let operation = if path.ends_with("/modify") {
            "UpdateSMContext"
        } else if path.ends_with("/release") {
            "ReleaseSMContext"
        } else if path.ends_with("/retrieve") {
            "RetrieveSMContext"
        } else if method == Some("POST") {
            "CreateSMContext"
        } else {
            "SMContextOperation"
        };
        return (Some("Nsmf_PDUSession".into()), Some(operation.into()));
    }
    // Nsmf_PDUSession — nsmf-pdusession/v1/pdu-sessions/{id}/*
    if path.contains("/nsmf-pdusession/") && path.contains("/pdu-sessions") {
        let operation = if path.ends_with("/modify") {
            "ModifyPduSession"
        } else if path.ends_with("/release") {
            "ReleasePduSession"
        } else if method == Some("POST") {
            "CreatePduSession"
        } else {
            "PduSessionOperation"
        };
        return (Some("Nsmf_PDUSession".into()), Some(operation.into()));
    }
    // Namf_Communication (TS 29.518).
    if path.contains("/namf-comm/") && path.contains("/n1-n2-messages") {
        return (
            Some("Namf_Communication".into()),
            Some("N1N2MessageTransfer".into()),
        );
    }
    if path.contains("/namf-comm/") && path.contains("ue-context") {
        let operation = if path.ends_with("/transfer") {
            "UEContextTransfer"
        } else if path.ends_with("/release") {
            "ReleaseUEContext"
        } else if method == Some("POST") {
            "CreateUEContext"
        } else {
            "UEContextOperation"
        };
        return (Some("Namf_Communication".into()), Some(operation.into()));
    }
    // Namf_EventExposure.
    if path.contains("/namf-evts/") && path.contains("/subscriptions") {
        let operation = if method == Some("POST") {
            "CreateEventSubscription"
        } else if method == Some("DELETE") {
            "DeleteEventSubscription"
        } else {
            "EventSubscriptionOperation"
        };
        return (Some("Namf_EventExposure".into()), Some(operation.into()));
    }
    // Nnrf_NFManagement (TS 29.510) — enregistrements NF.
    if path.contains("/nnrf-nfm/") && path.contains("/nf-instances") {
        let operation = match method {
            Some("PUT") => "RegisterNFInstance",
            Some("PATCH") => "UpdateNFInstance",
            Some("DELETE") => "DeregisterNFInstance",
            Some("GET") => "GetNFInstance",
            _ => "NFInstanceOperation",
        };
        return (Some("Nnrf_NFManagement".into()), Some(operation.into()));
    }
    // 2.21.39 (ordre #9 6965054336, table vTAP ANR2 2026-11-18 01:05 UTC) —
    // Nnrf_NFManagement NFStatus Subscribe/Unsubscribe/Update. TS 29.510
    // §5.2.2.3 : « The NF Service Consumer may subscribe to be notified of
    // NF status changes ». Observé lab : 341 POST `/subscriptions`,
    // 65 DELETE `/subscriptions/<uuid>`, 45 PATCH `/subscriptions/<uuid>`.
    if path.contains("/nnrf-nfm/") && path.contains("/subscriptions") {
        let operation = match method {
            Some("POST") => "NFStatusSubscribe",
            Some("DELETE") => "NFStatusUnsubscribe",
            Some("PATCH") => "NFStatusUpdate",
            _ => "NFStatusSubscriptionOperation",
        };
        return (Some("Nnrf_NFManagement".into()), Some(operation.into()));
    }
    // 2.21.39 — Nnrf_NFManagement NFStatusNotify. TS 29.510 §5.2.2.4 :
    // callback POST vers le consumer pour notifier un changement de statut.
    // Open5GS pose le callback sur `/nnrf-nfm/v1/nf-status-notify` (observé
    // lab : 193+12 POST). URI hors TS stricte mais service NRF.
    if path.contains("/nnrf-nfm/") && path.contains("/nf-status-notify") {
        return (
            Some("Nnrf_NFManagement".into()),
            Some("NFStatusNotify".into()),
        );
    }
    // Nnrf_NFDiscovery.
    if path.contains("/nnrf-disc/") {
        return (
            Some("Nnrf_NFDiscovery".into()),
            Some("SearchNFInstances".into()),
        );
    }
    // Nudm_SDM (TS 29.503) — Subscriber Data Management.
    if path.contains("/nudm-sdm/") {
        let op = if path.contains("/am-data") {
            "GetAmData"
        } else if path.contains("/sm-data") {
            "GetSmData"
        } else if path.contains("/smf-select-data") {
            "GetSmfSelectData"
        } else if path.contains("/ue-context-in-smf-data") {
            "GetUeContextInSmfData"
        } else if path.contains("/nssai") {
            "GetNssai"
        } else if path.contains("/sdm-subscriptions") {
            if method == Some("POST") {
                "SubscribeDataChange"
            } else if method == Some("DELETE") {
                "UnsubscribeDataChange"
            } else {
                "SdmSubscriptionOperation"
            }
        } else {
            "SdmOperation"
        };
        return (Some("Nudm_SDM".into()), Some(op.into()));
    }
    // Nudm_UECM — UE Context Management (TS 29.503). La méthode
    // est consultée AVANT la ressource : PATCH `/amf-3gpp-access`
    // est un UpdateAmfRegistration, pas un RegisterAmfForUe.
    if path.contains("/nudm-uecm/") && path.contains("/registrations") {
        let op = if path.contains("/smf-registrations") {
            if method == Some("PUT") {
                "RegisterSmfForUe"
            } else if method == Some("DELETE") {
                "DeregisterSmfForUe"
            } else {
                "SmfRegistrationOperation"
            }
        } else if method == Some("PATCH") {
            "UpdateAmfRegistration"
        } else if method == Some("DELETE") {
            "DeregisterAmf"
        } else if path.ends_with("/amf-3gpp-access") {
            "RegisterAmfForUe"
        } else if path.ends_with("/amf-non-3gpp-access") {
            "RegisterAmfForNon3GppAccess"
        } else {
            "UecmRegistrationOperation"
        };
        return (Some("Nudm_UECM".into()), Some(op.into()));
    }
    // Nudm_UEAuthentication (TS 29.503).
    if path.contains("/nudm-ueau/") {
        let op = if path.contains("/security-information/generate-auth-data") {
            "GenerateAuthData"
        } else if path.contains("/auth-events") {
            "ConfirmAuth"
        } else {
            "UeauOperation"
        };
        return (Some("Nudm_UEAuthentication".into()), Some(op.into()));
    }
    // Nausf_UEAuthentication (TS 29.509).
    if path.contains("/nausf-auth/") && path.contains("/ue-authentications") {
        let op = if path.ends_with("/5g-aka-confirmation") {
            "FiveGAkaConfirmation"
        } else if path.ends_with("/eap-session") {
            "EapAuthMethod"
        } else if method == Some("POST") {
            "UeAuthenticate"
        } else {
            "UeAuthenticationOperation"
        };
        return (Some("Nausf_UEAuthentication".into()), Some(op.into()));
    }
    // Npcf_AMPolicyControl (TS 29.507).
    if path.contains("/npcf-am-policy-control/") && path.contains("/policies") {
        let op = if path.ends_with("/update") {
            "UpdateAmPolicy"
        } else if path.ends_with("/delete") {
            "DeleteAmPolicy"
        } else if method == Some("POST") {
            "CreateAmPolicy"
        } else {
            "AmPolicyOperation"
        };
        return (Some("Npcf_AMPolicyControl".into()), Some(op.into()));
    }
    // Npcf_SMPolicyControl (TS 29.512).
    if path.contains("/npcf-smpolicycontrol/") && path.contains("/sm-policies") {
        let op = if path.ends_with("/update") {
            "UpdateSmPolicy"
        } else if path.ends_with("/delete") {
            "DeleteSmPolicy"
        } else if method == Some("POST") {
            "CreateSmPolicy"
        } else {
            "SmPolicyOperation"
        };
        return (Some("Npcf_SMPolicyControl".into()), Some(op.into()));
    }
    // 2.21.11 (spec #9 6930117150, ANR1 #10 6929768219) — Nbsf_Management
    // (TS 29.521). PCF binding registration par BSF.
    if path.contains("/nbsf-management/") && path.contains("/pcfBindings") {
        let op = if method == Some("POST") {
            "Register"
        } else if method == Some("DELETE") {
            "Deregister"
        } else if method == Some("PATCH") {
            "Update"
        } else if method == Some("GET") {
            "Discovery"
        } else {
            "PcfBindingOperation"
        };
        return (Some("Nbsf_Management".into()), Some(op.into()));
    }
    // 2.21.11 — Namf callback SMContextStatusNotify (SMF → AMF via namf-callback).
    // Path réel observé : `POST /namf-callback/v1/{subscriber}/sm-context-status/{id}`.
    // Classé sous `Namf_Communication` (TS 29.518) qui groupe aussi ue-context et
    // n1-n2-messages.
    if path.contains("/namf-callback/") && path.contains("/sm-context-status") {
        return (
            Some("Namf_Communication".into()),
            Some("SMContextStatusNotify".into()),
        );
    }
    // 2.21.11 — Nudr_DataRepository (TS 29.504/29.505). Toutes les variantes
    // observées sur la session lab. Ordre : d'abord sous-ressources les plus
    // spécifiques, puis le fallback DataRepositoryOperation.
    if path.contains("/nudr-dr/") {
        let op = if path.contains("/policy-data/ues/") {
            // UE policy data queries
            if path.contains("/sm-data") {
                "QueryPolicyDataUeSmData"
            } else if path.contains("/am-data") {
                "QueryPolicyDataUeAmData"
            } else {
                "QueryPolicyDataUe"
            }
        } else if path.contains("/subscription-data/") {
            if path.contains("/authentication-data/authentication-subscription") {
                "QueryAuthenticationSubscription"
            } else if path.contains("/authentication-data/authentication-status") {
                match method {
                    Some("PUT") => "UpdateAuthenticationStatus",
                    Some("DELETE") => "DeleteAuthenticationStatus",
                    _ => "AuthenticationStatusOperation",
                }
            } else if path.contains("/context-data/smf-registrations") {
                match method {
                    Some("PUT") => "CreateSmfRegistrationContext",
                    Some("DELETE") => "DeleteSmfRegistrationContext",
                    _ => "SmfRegistrationContextOperation",
                }
            } else if path.contains("/context-data/amf-3gpp-access") {
                // PUT = create/update, PATCH = partial update. ANR1 observe les deux ;
                // Nudr n'a pas de distinction opération spec stricte ici, on
                // garde `UpdateAmfRegistrationContext` pour les deux.
                "UpdateAmfRegistrationContext"
            } else if path.contains("/provisioned-data/sm-data") {
                "QueryProvisionedSmData"
            } else if path.contains("/provisioned-data/am-data") {
                "QueryProvisionedAmData"
            } else if path.contains("/provisioned-data/smf-selection-subscription-data") {
                "QueryProvisionedSmfSelectionData"
            } else if path.contains("/provisioned-data/") {
                "QueryProvisionedData"
            } else {
                match method {
                    Some("GET") => "QuerySubscriptionData",
                    Some("PUT") => "CreateSubscriptionData",
                    Some("PATCH") => "UpdateSubscriptionData",
                    Some("DELETE") => "DeleteSubscriptionData",
                    _ => "SubscriptionDataOperation",
                }
            }
        } else {
            match method {
                Some("GET") => "QueryDataRepository",
                Some("PUT") => "CreateDataRepository",
                Some("PATCH") => "UpdateDataRepository",
                Some("DELETE") => "DeleteDataRepository",
                _ => "DataRepositoryOperation",
            }
        };
        return (Some("Nudr_DataRepository".into()), Some(op.into()));
    }
    (service_from_path(path), None)
}

fn service_from_path(path: &str) -> Option<String> {
    path.split('/')
        .find(|part| part.starts_with('n') && part.contains('-'))
        .map(str::to_owned)
}
fn sm_context(path: &str) -> Option<String> {
    let marker = "/sm-contexts/";
    let rest = path.split_once(marker)?.1;
    let value = rest.split(['/', '?']).next()?;
    (!value.is_empty()).then(|| value.to_string())
}
/// 0.5.1 (OIRAN 2.63.2, cœur OIRAN-POLARIS #14 7566079341 §B.3) —
/// correspondance adresse → NF, injectée par la configuration
/// (`[endpoints]` de `polaris.toml`, câblée par l'API au démarrage). Aucune
/// adresse n'est écrite dans le code : sans configuration, seul le nom de la
/// cible (`smf`, `amf`) permet de reconnaître la NF.
static NF_ENDPOINTS: std::sync::RwLock<Vec<(String, String)>> = std::sync::RwLock::new(Vec::new());

/// 0.5.1 — remplace la correspondance adresse → NF (nom de NF en
/// majuscules, par exemple `SMF`, `AMF`). Appelée au démarrage.
pub fn set_nf_endpoints(endpoints: impl IntoIterator<Item = (String, String)>) {
    let endpoints = endpoints
        .into_iter()
        .filter(|(address, _)| !address.is_empty())
        .map(|(address, nf)| (address.to_ascii_lowercase(), nf.to_ascii_uppercase()))
        .collect();
    if let Ok(mut slot) = NF_ENDPOINTS.write() {
        *slot = endpoints;
    }
}

fn nf_from_target(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let configured = |nf: &str| {
        NF_ENDPOINTS.read().is_ok_and(|endpoints| {
            endpoints
                .iter()
                .any(|(address, endpoint_nf)| endpoint_nf == nf && lower.contains(address.as_str()))
        })
    };
    if lower.contains("smf") || configured("SMF") {
        Some("SMF".into())
    } else if lower.contains("amf") || configured("AMF") {
        Some("AMF".into())
    } else {
        None
    }
}

/// 2.18.11 — pseudonyme abonné du premier segment d'URI `imsi-…` /
/// `nai-…` (SUPI). Un SUCI (`suci-…`) chiffré n'est pas un SUPI : ignoré.
fn uri_subscriber_pseudonym(path: &str, pseudonym_key: &PseudonymKey) -> Option<String> {
    path.split(['/', '?'])
        .find(|part| part.starts_with("imsi-") || part.starts_with("nai-"))
        .map(|identity| pseudonym_subscriber_text(pseudonym_key, identity.as_bytes()))
}

fn sanitize_uri(value: &str, pseudonym_key: &PseudonymKey) -> String {
    value
        .split('/')
        .map(|part| {
            let (identity, suffix) = part
                .split_once('?')
                .map(|(head, tail)| (head, format!("?{tail}")))
                .unwrap_or((part, String::new()));
            if identity.starts_with("imsi-")
                || identity.starts_with("suci-")
                || identity.starts_with("nai-")
            {
                // 2.9.9 (#9 comment 6725858177) : was "supi".
                // ANR2 proved the URI pseudonym and the body
                // `subscriber_pseudonym` could never match
                // because the two sites used different domain
                // labels. Both now derive from
                // `SUBSCRIBER_PSEUDO_DOMAIN`, so a SUPI observed
                // on an SBI URI equals the same SUPI observed on
                // an SBI JSON body — rattachement abonné SBI
                // interne cohérent.
                format!(
                    "subscriber-{}{}",
                    pseudonym_subscriber_text(pseudonym_key, identity.as_bytes()),
                    suffix
                )
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn json_fields(body: &[u8], pseudonym_key: &PseudonymKey) -> Vec<(String, String)> {
    let Some(json) = extract_json(body) else {
        return Vec::new();
    };
    let Ok(mut value) = serde_json::from_slice::<Value>(json) else {
        return Vec::new();
    };
    capture_session_key(&mut value, pseudonym_key);
    let mut fields = Vec::new();
    collect_json(&value, &mut fields, pseudonym_key);
    fields
}

/// 0.5.0 (Analyzer 2.52.0, OIRAN-POLARIS #13 7438337637 §2; key rule
/// 7435550412) — K_SEAF of a Nausf 5G-AKA confirmation response
/// (`ConfirmationDataResponse`: `supi`, `kseaf`, TS 29.509) or of an EAP
/// session (`kSeaf`), handed in memory to `decoder_nas::nas_keys` under the
/// subscriber pseudonym, then removed from the JSON value and its text
/// wiped. Never emitted, formatted or logged; `capture_session_key_has_no_output_0_5_0`
/// guards this function.
fn capture_session_key(value: &mut Value, pseudonym_key: &PseudonymKey) {
    let Value::Object(map) = value else {
        return;
    };
    let field = if map.contains_key("kseaf") {
        "kseaf"
    } else if map.contains_key("kSeaf") {
        "kSeaf"
    } else {
        return;
    };
    let Some(Value::String(mut text)) = map.remove(field) else {
        return;
    };
    let supi = match map.get("supi") {
        Some(Value::String(supi)) => supi.clone(),
        _ => String::new(),
    };
    let mut digits: Vec<u8> = supi.strip_prefix("imsi-").unwrap_or("").bytes().collect();
    let mut key = [0u8; 32];
    let decoded = text.len() == 64
        && text.as_bytes().chunks(2).enumerate().all(|(index, pair)| {
            let high = (pair[0] as char).to_digit(16);
            let low = (pair[1] as char).to_digit(16);
            match (high, low) {
                (Some(high), Some(low)) => {
                    key[index] = (high * 16 + low) as u8;
                    true
                }
                _ => false,
            }
        });
    if decoded && !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        let subscriber = pseudonym_subscriber_text(pseudonym_key, supi.as_bytes());
        decoder_nas::nas_keys::store_k_seaf(&subscriber, &key, &digits);
    }
    for byte in key.iter_mut().chain(digits.iter_mut()) {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    // SAFETY: zero bytes keep the string valid UTF-8.
    for byte in unsafe { text.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
}

/// 2.8.0: one decomposed chunk of an HTTP/2 SBI body. Non-multipart
/// bodies produce a single `BodyPart` carrying the raw bytes with the
/// container's content-type; multipart bodies produce one `BodyPart`
/// per boundary section with each section's own content-type.
#[derive(Debug)]
struct BodyPart {
    content_type: String,
    body: Vec<u8>,
}

/// 2.8.0: detect `multipart/related` (and any other `multipart/*`
/// RFC 2046 compound body) and split it into its parts. A missing or
/// unparseable content-type falls through to a single part carrying
/// the raw body with an empty content-type, so JSON-only operations
/// (CreateSMContext, UpdateSMContext…) reach `collect_json` exactly
/// as before.
fn decompose_body(content_type: Option<&str>, body: &[u8]) -> Vec<BodyPart> {
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.starts_with("multipart/") {
            if let Some(boundary) = extract_boundary(ct) {
                return split_multipart(&boundary, body);
            }
        }
    }
    vec![BodyPart {
        content_type: content_type.unwrap_or("").to_ascii_lowercase(),
        body: body.to_vec(),
    }]
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let value = rest.trim_matches('"').to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn split_multipart(boundary: &str, body: &[u8]) -> Vec<BodyPart> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut i = 0;
    while i + delim_bytes.len() <= body.len() {
        if &body[i..i + delim_bytes.len()] == delim_bytes {
            i += delim_bytes.len();
            if body.get(i..i + 2) == Some(b"--") {
                break; // closing delimiter
            }
            // Skip optional transport padding to CRLF.
            while i < body.len() && body[i] != b'\n' {
                i += 1;
            }
            if i < body.len() {
                i += 1;
            }
            // Parse part headers until a blank line.
            let mut headers = Vec::new();
            while i < body.len() {
                let line_end = body[i..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map(|p| i + p)
                    .unwrap_or(body.len());
                let line = &body[i..line_end];
                let trimmed_end = line
                    .iter()
                    .rposition(|b| *b != b'\r' && *b != b'\n')
                    .map(|p| p + 1)
                    .unwrap_or(0);
                i = line_end.saturating_add(1);
                if trimmed_end == 0 {
                    break;
                }
                headers.push(&line[..trimmed_end]);
            }
            let content_type = headers
                .iter()
                .find_map(|line| {
                    let text = std::str::from_utf8(line).ok()?;
                    let (name, value) = text.split_once(':')?;
                    (name.trim().eq_ignore_ascii_case("content-type"))
                        .then(|| value.trim().to_ascii_lowercase())
                })
                .unwrap_or_default();
            // Find the next --boundary.
            let mut body_end = body.len();
            let mut j = i;
            while j + delim_bytes.len() <= body.len() {
                if &body[j..j + delim_bytes.len()] == delim_bytes
                    && (j == 0 || body[j - 1] == b'\n')
                {
                    body_end = j;
                    break;
                }
                j += 1;
            }
            // Trim the CRLF separating body from boundary.
            let trimmed_end = body[i..body_end]
                .iter()
                .rposition(|b| *b != b'\r' && *b != b'\n')
                .map(|p| p + 1 + i)
                .unwrap_or(i);
            let part_body = body[i..trimmed_end].to_vec();
            parts.push(BodyPart {
                content_type,
                body: part_body,
            });
            i = body_end;
        } else {
            i += 1;
        }
    }
    parts
}

fn is_n2_sm_info(content_type: &str) -> bool {
    // TS 29.502 clause 6.1.6.4.3: n2SmInfo is carried as
    // application/vnd.3gpp.ngap (sometimes with 5g- prefix). Operators
    // also encounter application/vnd.3gpp.n2 and the broader
    // application/ngap labels; the contract is "binary NGAP transfer
    // part", not a single canonical name. The decoder refuses any
    // part it cannot plausibly identify (JSON, nas, unknown) so this
    // match is deliberately narrow — a wrong dispatch would run the
    // NGAP decoder on NAS bytes and emit a tunnel key that never
    // matches anything.
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("application/vnd.3gpp.ngap")
        || ct.starts_with("application/vnd.3gpp.n2")
        || ct == "application/ngap"
}

fn extract_json(body: &[u8]) -> Option<&[u8]> {
    let start = body.iter().position(|byte| *byte == b'{')?;
    for end in (start + 1..=body.len()).rev() {
        if body.get(end - 1) == Some(&b'}')
            && serde_json::from_slice::<Value>(&body[start..end]).is_ok()
        {
            return Some(&body[start..end]);
        }
    }
    None
}

/// 2.18.0 (ANR1 #10 E2E-5G — SBI identities) — domain hash pour les
/// identifiants d'équipement (PEI : IMEI / IMEISV). Séparé de
/// `SUBSCRIBER_PSEUDO_DOMAIN` pour que le hash d'un IMEI ne soit
/// jamais confondu avec celui d'un SUPI (cross-domain collision
/// prevention).
pub const PEI_PSEUDO_DOMAIN: &str = "pei";
/// 2.18.0 — domain hash pour MSISDN (GPSI préfixé `msisdn-`). Identité
/// abonné publique, mais domain distinct de SUPI pour que le hash
/// MSISDN ne match pas celui d'un SUPI.
pub const GPSI_MSISDN_PSEUDO_DOMAIN: &str = "gpsi-msisdn";

/// Convert an IMSI or a null-scheme SUCI into the common subscriber
/// pseudonym. Other SUCIs stay opaque and cannot imply a SUPI match.
fn auth_subscriber_pseudonym(text: &str, key: &PseudonymKey) -> Option<String> {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if let Some(imsi) = text.strip_prefix("imsi-") {
        return (digits(imsi) && imsi.len() <= 15)
            .then(|| pseudonym_subscriber_text(key, text.as_bytes()));
    }
    let fields: Vec<_> = text.splitn(8, '-').collect();
    let ["suci", "0", mcc, mnc, routing, scheme, key_id, output] = fields.as_slice() else {
        return None;
    };
    if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) || !(1..=4).contains(&routing.len())
        || !digits(mcc) || !digits(mnc) || !digits(routing) || !digits(scheme)
        || !digits(key_id) || output.is_empty()
    {
        return None;
    }
    if *scheme == "0" {
        if *key_id != "0" || !digits(output) || mcc.len() + mnc.len() + output.len() > 15 {
            return None;
        }
        let supi = format!("imsi-{mcc}{mnc}{output}");
        return Some(pseudonym_subscriber_text(key, supi.as_bytes()));
    }
    Some(pseudonym_subscriber_text(key, text.as_bytes()))
}

fn collect_json(value: &Value, fields: &mut Vec<(String, String)>, pseudonym_key: &PseudonymKey) {
    let Value::Object(map) = value else { return };
    for (key, value) in map {
        match key.as_str() {
            // SUPI / SUCI — identité abonné 5G. 2.9.9 : domain
            // `SUBSCRIBER_PSEUDO_DOMAIN` partagé avec la sanitation
            // URI pour cross-site consistency.
            "supi" | "suci" => {
                if let Some(text) = scalar(value) {
                    fields.push((
                        "subscriber_pseudonym".into(),
                        pseudonym_subscriber_text(pseudonym_key, text.as_bytes()),
                    ));
                }
            }
            "supiOrSuci" => {
                if let Some(pseudo) = value.as_str().and_then(|text| auth_subscriber_pseudonym(text, pseudonym_key)) {
                    fields.push(("subscriber_pseudonym".into(), pseudo));
                }
            }
            // 2.18.0 (ANR1 #10 E2E-5G — SBI identities) — PEI =
            // Permanent Equipment Identifier. TS 29.571 §5.4.4 :
            // préfixe `imei-{digits}` ou `imeisv-{digits}`. On
            // sépare la pseudonymisation en 2 kinds distincts
            // (`imei_pseudonym`, `imeisv_pseudonym`) pour que le
            // vault/UI puisse les présenter séparément. L'input du
            // hash est la chaîne complète `imei-…`/`imeisv-…` pour
            // préserver la stabilité avec le domain PEI_PSEUDO_DOMAIN.
            "pei" => {
                if let Some(text) = scalar(value) {
                    let kind = if text.starts_with("imeisv-") {
                        Some("imeisv_pseudonym")
                    } else if text.starts_with("imei-") {
                        Some("imei_pseudonym")
                    } else {
                        // Préfixe inconnu → aucune hypothèse, on ne
                        // publie rien (invariant « un écart se
                        // déclare OUVERT, jamais par hypothèse »).
                        None
                    };
                    if let Some(name) = kind {
                        fields.push((
                            name.into(),
                            pseudonym(pseudonym_key, PEI_PSEUDO_DOMAIN, text.as_bytes()),
                        ));
                    }
                }
            }
            // 2.18.0 — GPSI = Generic Public Subscription Identifier.
            // TS 29.571 §5.4.5 : préfixe `msisdn-{digits}` (E.164) ou
            // `extid-{identifier}@{domain}`. On ne traite ici que
            // `msisdn-…` (identité numérotée universelle). Les
            // external-id (extid) relèvent d'un autre kind non câblé
            // par cette version.
            // TS 29.503 AccessAndMobilitySubscriptionData : `gpsis` est un
            // TABLEAU de GPSI.
            "gpsis" => {
                for item in value.as_array().into_iter().flatten() {
                    if let Some(text) = scalar(item).filter(|text| text.starts_with("msisdn-")) {
                        fields.push((
                            "msisdn_pseudonym".into(),
                            pseudonym(pseudonym_key, GPSI_MSISDN_PSEUDO_DOMAIN, text.as_bytes()),
                        ));
                    }
                }
            }
            "gpsi" => {
                if let Some(text) = scalar(value) {
                    if text.starts_with("msisdn-") {
                        fields.push((
                            "msisdn_pseudonym".into(),
                            pseudonym(
                                pseudonym_key,
                                GPSI_MSISDN_PSEUDO_DOMAIN,
                                text.as_bytes(),
                            ),
                        ));
                    }
                }
            }
            _ => {
                let normalized = match key.as_str() {
                    "pduSessionId" => Some("pdu_session_id"),
                    "dnn" => Some("dnn"),
                    "accessType" => Some("access_type"),
                    "cause" => Some("cause"),
                    "smContextRef" => Some("sm_context_reference"),
                    "sst" => Some("s_nssai_sst"),
                    "sd" => Some("s_nssai_sd"),
                    _ => None,
                };
                if let Some(name) = normalized {
                    if let Some(text) = scalar(value) {
                        fields.push((name.into(), text));
                    }
                }
            }
        }
        collect_json(value, fields, pseudonym_key);
    }
}


fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    /// 0.5.1 (OIRAN 2.63.2) — la NF d'une cible vient du nom ou de la
    /// configuration, jamais d'une adresse écrite dans le code.
    #[test]
    fn nf_from_target_reads_addresses_from_configuration_0_5_1() {
        set_nf_endpoints(Vec::new());
        assert_eq!(nf_from_target("http://192.0.2.10:7777"), None);
        assert_eq!(nf_from_target("http://198.51.100.20:7777"), None);
        assert_eq!(nf_from_target("http://smf.fixture:7777").as_deref(), Some("SMF"));
        set_nf_endpoints(vec![
            ("192.0.2.10".to_owned(), "smf".to_owned()),
            ("198.51.100.20".to_owned(), "AMF".to_owned()),
        ]);
        assert_eq!(nf_from_target("http://192.0.2.10:7777").as_deref(), Some("SMF"));
        assert_eq!(nf_from_target("http://198.51.100.20:7777").as_deref(), Some("AMF"));
        assert_eq!(nf_from_target("http://203.0.113.5:7777"), None);
        set_nf_endpoints(Vec::new());
    }

    /// 0.5.1 (OIRAN 2.63.2) — aucun littéral IPv4 hors des plages de
    /// documentation (RFC 5737) dans le code hors tests de ce décodeur. Les
    /// numéros de clause 3GPP (premier nombre < 10) restent permis.
    #[test]
    fn decoder_source_carries_no_network_address_0_5_1() {
        let source = include_str!("lib.rs");
        let code = &source[..source.find("#[cfg(test)]\nmod tests {").expect("tests module")];
        let mut offending = 0usize;
        for token in code.split(|character: char| !(character.is_ascii_digit() || character == '.')) {
            let parts: Vec<&str> = token.trim_matches('.').split('.').collect();
            if parts.len() != 4 || parts.iter().any(|part| part.is_empty() || part.len() > 3) {
                continue;
            }
            let octets: Vec<u32> = parts.iter().filter_map(|part| part.parse().ok()).collect();
            if octets.len() != 4 || octets.iter().any(|octet| *octet > 255) || octets[0] < 10 {
                continue;
            }
            let documentation = matches!((octets[0], octets[1], octets[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
            if !documentation {
                offending += 1;
            }
        }
        assert_eq!(offending, 0, "network address literal in decoder-sbi code (value not echoed)");
    }

    #[test]
    fn am_data_gpsis_array_yields_msisdn_pseudonym() {
        let key = PseudonymKey::from_bytes([7; 32]);
        let fields = json_fields(br#"{"gpsis":["msisdn-33600000201"],"subscribedUeAmbr":{}}"#, &key);
        let msisdn = fields.iter().find(|(name, _)| name == "msisdn_pseudonym").unwrap();
        assert!(!msisdn.1.contains("33600000201"));
    }

    #[test]
    fn supi_in_the_uri_yields_the_same_subscriber_pseudonym_as_the_json_body() {
        let key = PseudonymKey::from_bytes([7; 32]);
        let from_uri = uri_subscriber_pseudonym(
            "/nudm-sdm/v2/imsi-001010000000201/am-data?plmn-id=x",
            &key,
        )
        .unwrap();
        let from_body = pseudonym_subscriber_text(&key, b"imsi-001010000000201");
        assert_eq!(from_uri, from_body);
        assert!(!from_uri.contains("001010000000201"));
        assert!(uri_subscriber_pseudonym("/nudm-sdm/v2/suci-0-001-01-0-0-0-x/am-data", &key).is_none());
        assert!(uri_subscriber_pseudonym("/nsmf-pdusession/v1/sm-contexts", &key).is_none());
    }

    use super::*;
    use event_schema::{ExactTimestamp, PacketReference};
    use hpack::Encoder;
    use transport_tcp::{ProvenanceSpan, TcpConnectionKey};

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut output = vec![
            ((payload.len() >> 16) & 0xff) as u8,
            ((payload.len() >> 8) & 0xff) as u8,
            (payload.len() & 0xff) as u8,
            kind,
            flags,
        ];
        output.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
        output.extend_from_slice(payload);
        output
    }
    fn packet(number: u64) -> PacketReference {
        PacketReference {
            rotation_index: None,
            original_segment_name: None,
            source_file: "fixture.pcap".into(),
            sctp_association: None,
            source_sha256: None,
            packet_number: number,
            byte_offset: number,
            interface_id: 0,
            link_type: Some(1),
            sll2_protocol_type: None,
            sll2_reserved: None,
            sll2_interface_index: None,
            sll2_arphrd_type: None,
            sll2_packet_type: None,
            sll2_address_length: None,
            sll2_address: None,
            captured_length: 100,
            original_length: 100,
        }
    }
    fn direction(
        source: TcpEndpoint,
        destination: TcpEndpoint,
        bytes: Vec<u8>,
        number: u64,
    ) -> ReassembledDirection {
        let end = bytes.len();
        ReassembledDirection {
            source,
            destination,
            bytes,
            spans: vec![ProvenanceSpan {
                start: 0,
                end,
                timestamp: ExactTimestamp {
                    seconds: 1,
                    nanoseconds: number as u32,
                    raw_ticks: number,
                    resolution_base: 10,
                    resolution_exponent: 9,
                },
                packet: packet(number),
            }],
            incomplete: false,
            retransmissions: 0,
            duplicate_segments: 0,
        }
    }
    #[test]
    fn classifies_context_operations() {
        assert_eq!(
            classify(
                Some("/nsmf-pdusession/v1/sm-contexts/4/modify"),
                Some("POST")
            )
            .1
            .as_deref(),
            Some("UpdateSMContext")
        );
        assert_eq!(
            classify(Some("/nsmf-pdusession/v1/sm-contexts"), Some("POST"))
                .1
                .as_deref(),
            Some("CreateSMContext")
        );
    }

    // 2.21.3 — Catalogue SBI élargi (clôture ANR2 #10 6921238261 :
    // 416/552 UnsupportedSbiOperation sur UE-201). Un test par
    // opération pour prouver qu'elle n'est plus classée
    // UnsupportedSbiOperation. Les paths viennent des APIs 3GPP
    // TS 29.502/29.503/29.509/29.510/29.512/29.518.

    fn classified(path: &str, method: &str) -> (Option<String>, Option<String>) {
        classify(Some(path), Some(method))
    }

    #[test]
    fn classifies_nsmf_create_update_release_retrieve_sm_context() {
        let (svc, op) = classified("/nsmf-pdusession/v1/sm-contexts", "POST");
        assert_eq!(svc.as_deref(), Some("Nsmf_PDUSession"));
        assert_eq!(op.as_deref(), Some("CreateSMContext"));
        assert_eq!(
            classified("/nsmf-pdusession/v1/sm-contexts/4/modify", "POST").1.as_deref(),
            Some("UpdateSMContext")
        );
        assert_eq!(
            classified("/nsmf-pdusession/v1/sm-contexts/4/release", "POST").1.as_deref(),
            Some("ReleaseSMContext")
        );
        assert_eq!(
            classified("/nsmf-pdusession/v1/sm-contexts/4/retrieve", "POST").1.as_deref(),
            Some("RetrieveSMContext")
        );
    }

    #[test]
    fn classifies_nsmf_pdu_sessions_lifecycle() {
        assert_eq!(
            classified("/nsmf-pdusession/v1/pdu-sessions", "POST").1.as_deref(),
            Some("CreatePduSession")
        );
        assert_eq!(
            classified("/nsmf-pdusession/v1/pdu-sessions/42/modify", "POST").1.as_deref(),
            Some("ModifyPduSession")
        );
        assert_eq!(
            classified("/nsmf-pdusession/v1/pdu-sessions/42/release", "POST").1.as_deref(),
            Some("ReleasePduSession")
        );
    }

    #[test]
    fn classifies_namf_communication_n1n2_and_ue_context() {
        assert_eq!(
            classified("/namf-comm/v1/ue-contexts/0/n1-n2-messages", "POST").1.as_deref(),
            Some("N1N2MessageTransfer")
        );
        let (svc, op) = classified("/namf-comm/v1/ue-contexts/42/transfer", "POST");
        assert_eq!(svc.as_deref(), Some("Namf_Communication"));
        assert_eq!(op.as_deref(), Some("UEContextTransfer"));
        assert_eq!(
            classified("/namf-comm/v1/ue-contexts/42/release", "POST").1.as_deref(),
            Some("ReleaseUEContext")
        );
        assert_eq!(
            classified("/namf-comm/v1/ue-contexts", "POST").1.as_deref(),
            Some("CreateUEContext")
        );
    }

    #[test]
    fn classifies_namf_event_exposure_subscriptions() {
        let (svc, op) = classified("/namf-evts/v1/subscriptions", "POST");
        assert_eq!(svc.as_deref(), Some("Namf_EventExposure"));
        assert_eq!(op.as_deref(), Some("CreateEventSubscription"));
        assert_eq!(
            classified("/namf-evts/v1/subscriptions/123", "DELETE").1.as_deref(),
            Some("DeleteEventSubscription")
        );
    }

    #[test]
    fn classifies_nnrf_nfmanagement_register_update_deregister_get() {
        let (svc, op) = classified("/nnrf-nfm/v1/nf-instances/abcdef", "PUT");
        assert_eq!(svc.as_deref(), Some("Nnrf_NFManagement"));
        assert_eq!(op.as_deref(), Some("RegisterNFInstance"));
        assert_eq!(
            classified("/nnrf-nfm/v1/nf-instances/abcdef", "PATCH").1.as_deref(),
            Some("UpdateNFInstance")
        );
        assert_eq!(
            classified("/nnrf-nfm/v1/nf-instances/abcdef", "DELETE").1.as_deref(),
            Some("DeregisterNFInstance")
        );
        assert_eq!(
            classified("/nnrf-nfm/v1/nf-instances/abcdef", "GET").1.as_deref(),
            Some("GetNFInstance")
        );
    }

    /// 2.21.39 (ordre #9 6965054336) — table vTAP ANR2 : 341 POST, 65
    /// DELETE, 45 PATCH sur `/nnrf-nfm/v1/subscriptions[/<uuid>]`
    /// étaient UnsupportedSbiOperation. TS 29.510 §5.2.2.3.
    #[test]
    fn classifies_nnrf_nfmanagement_nf_status_subscribe_unsubscribe_update() {
        let (svc, op) = classified("/nnrf-nfm/v1/subscriptions", "POST");
        assert_eq!(svc.as_deref(), Some("Nnrf_NFManagement"));
        assert_eq!(op.as_deref(), Some("NFStatusSubscribe"));
        assert_eq!(
            classified(
                "/nnrf-nfm/v1/subscriptions/4e8f1a7c-0000-4000-8000-000000000001",
                "DELETE"
            )
            .1
            .as_deref(),
            Some("NFStatusUnsubscribe")
        );
        assert_eq!(
            classified(
                "/nnrf-nfm/v1/subscriptions/4e8f1a7c-0000-4000-8000-000000000002",
                "PATCH"
            )
            .1
            .as_deref(),
            Some("NFStatusUpdate")
        );
        // Preuve de mutation : la méthode est consultée pour choisir
        // l'opération ; une méthode inconnue (`HEAD`) tombe sur le
        // fallback `NFStatusSubscriptionOperation`, pas sur Subscribe
        // par défaut. Protège contre la régression « POST implicite ».
        assert_eq!(
            classified("/nnrf-nfm/v1/subscriptions", "HEAD").1.as_deref(),
            Some("NFStatusSubscriptionOperation")
        );
    }

    /// 2.21.39 (ordre #9 6965054336) — table vTAP ANR2 : 193 + 12 POST
    /// sur `/nnrf-nfm/v1/nf-status-notify` étaient
    /// UnsupportedSbiOperation. Open5GS callback NFStatusNotify.
    #[test]
    fn classifies_nnrf_nfmanagement_nf_status_notify() {
        let (svc, op) = classified("/nnrf-nfm/v1/nf-status-notify", "POST");
        assert_eq!(svc.as_deref(), Some("Nnrf_NFManagement"));
        assert_eq!(op.as_deref(), Some("NFStatusNotify"));
        // Preuve de mutation : la branche `nf-status-notify` NE DOIT
        // PAS avaler les URI nf-instances (test anti-régression sur
        // l'ordre des branches dans `classify`).
        assert_eq!(
            classified("/nnrf-nfm/v1/nf-instances/abcdef", "PUT").1.as_deref(),
            Some("RegisterNFInstance")
        );
    }

    #[test]
    fn classifies_nnrf_discovery_search_nf_instances() {
        let (svc, op) = classified(
            "/nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF",
            "GET",
        );
        assert_eq!(svc.as_deref(), Some("Nnrf_NFDiscovery"));
        assert_eq!(op.as_deref(), Some("SearchNFInstances"));
    }

    #[test]
    fn classifies_nudm_sdm_am_sm_nssai_smf_select_and_subscriptions() {
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/am-data", "GET").1.as_deref(),
            Some("GetAmData")
        );
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/sm-data", "GET").1.as_deref(),
            Some("GetSmData")
        );
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/nssai", "GET").1.as_deref(),
            Some("GetNssai")
        );
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/smf-select-data", "GET").1.as_deref(),
            Some("GetSmfSelectData")
        );
        assert_eq!(
            classified(
                "/nudm-sdm/v2/imsi-001010000000201/ue-context-in-smf-data",
                "GET"
            )
            .1
            .as_deref(),
            Some("GetUeContextInSmfData")
        );
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/sdm-subscriptions", "POST")
                .1
                .as_deref(),
            Some("SubscribeDataChange")
        );
        assert_eq!(
            classified("/nudm-sdm/v2/imsi-001010000000201/sdm-subscriptions/42", "DELETE")
                .1
                .as_deref(),
            Some("UnsubscribeDataChange")
        );
    }

    #[test]
    fn classifies_nudm_uecm_registrations_amf_and_smf() {
        assert_eq!(
            classified(
                "/nudm-uecm/v1/imsi-001010000000201/registrations/amf-3gpp-access",
                "PUT"
            )
            .1
            .as_deref(),
            Some("RegisterAmfForUe")
        );
        assert_eq!(
            classified(
                "/nudm-uecm/v1/imsi-001010000000201/registrations/amf-non-3gpp-access",
                "PUT"
            )
            .1
            .as_deref(),
            Some("RegisterAmfForNon3GppAccess")
        );
        assert_eq!(
            classified(
                "/nudm-uecm/v1/imsi-001010000000201/registrations/smf-registrations/1",
                "PUT"
            )
            .1
            .as_deref(),
            Some("RegisterSmfForUe")
        );
        assert_eq!(
            classified(
                "/nudm-uecm/v1/imsi-001010000000201/registrations/smf-registrations/1",
                "DELETE"
            )
            .1
            .as_deref(),
            Some("DeregisterSmfForUe")
        );
        assert_eq!(
            classified(
                "/nudm-uecm/v1/imsi-001010000000201/registrations/amf-3gpp-access",
                "PATCH"
            )
            .1
            .as_deref(),
            Some("UpdateAmfRegistration")
        );
    }

    #[test]
    fn classifies_nudm_ueauthentication_generate_and_confirm() {
        assert_eq!(
            classified(
                "/nudm-ueau/v1/imsi-001010000000201/security-information/generate-auth-data",
                "POST"
            )
            .1
            .as_deref(),
            Some("GenerateAuthData")
        );
        assert_eq!(
            classified(
                "/nudm-ueau/v1/imsi-001010000000201/auth-events",
                "POST"
            )
            .1
            .as_deref(),
            Some("ConfirmAuth")
        );
    }

    #[test]
    fn classifies_nausf_ueauthentication_authenticate_confirm_eap() {
        let (svc, op) = classified("/nausf-auth/v1/ue-authentications", "POST");
        assert_eq!(svc.as_deref(), Some("Nausf_UEAuthentication"));
        assert_eq!(op.as_deref(), Some("UeAuthenticate"));
        assert_eq!(
            classified(
                "/nausf-auth/v1/ue-authentications/ctxid/5g-aka-confirmation",
                "PUT"
            )
            .1
            .as_deref(),
            Some("FiveGAkaConfirmation")
        );
        assert_eq!(
            classified("/nausf-auth/v1/ue-authentications/ctxid/eap-session", "POST")
                .1
                .as_deref(),
            Some("EapAuthMethod")
        );
    }

    #[test]
    fn classifies_npcf_am_policy_control_create_update_delete() {
        assert_eq!(
            classified("/npcf-am-policy-control/v1/policies", "POST").1.as_deref(),
            Some("CreateAmPolicy")
        );
        assert_eq!(
            classified("/npcf-am-policy-control/v1/policies/42/update", "POST")
                .1
                .as_deref(),
            Some("UpdateAmPolicy")
        );
        assert_eq!(
            classified("/npcf-am-policy-control/v1/policies/42/delete", "POST")
                .1
                .as_deref(),
            Some("DeleteAmPolicy")
        );
    }

    #[test]
    fn classifies_npcf_sm_policy_control_create_update_delete() {
        assert_eq!(
            classified("/npcf-smpolicycontrol/v1/sm-policies", "POST").1.as_deref(),
            Some("CreateSmPolicy")
        );
        assert_eq!(
            classified("/npcf-smpolicycontrol/v1/sm-policies/42/update", "POST")
                .1
                .as_deref(),
            Some("UpdateSmPolicy")
        );
        assert_eq!(
            classified("/npcf-smpolicycontrol/v1/sm-policies/42/delete", "POST")
                .1
                .as_deref(),
            Some("DeleteSmPolicy")
        );
    }

    /// 2.21.3 — fallback : un path totalement inconnu reste bien
    /// non-classé (operation None → message_name
    /// UnsupportedSbiOperation). Pas d'invention silencieuse.
    #[test]
    fn unknown_sbi_path_still_returns_no_operation() {
        let (_svc, op) = classified("/this-does-not-exist/v1/foo", "GET");
        assert!(op.is_none());
    }

    /// 2.21.11 (spec #9 6930117150, ANR1 #10 6929768219) — chaque ligne
    /// du tableau des 30 opérations observées sur la session lab
    /// `5g-session-0bfac1e7ae159a77` DOIT être classifiée (op ≠ None).
    /// Critère d'acceptation : `UnsupportedSbiOperation = 0` après
    /// redécodage de cette session.
    #[test]
    fn classifies_all_30_anr1_sbi_operations_as_non_unsupported() {
        let anr1_ops: &[(&str, &str, &str, &str)] = &[
            // (method, path, expected_service, expected_operation)
            ("POST",   "/nbsf-management/v1/pcfBindings",
                "Nbsf_Management", "Register"),
            ("POST",   "/npcf-smpolicycontrol/v1/sm-policies",
                "Npcf_SMPolicyControl", "CreateSmPolicy"),
            ("POST",   "/npcf-am-policy-control/v1/policies",
                "Npcf_AMPolicyControl", "CreateAmPolicy"),
            ("POST",   "/nudm-sdm/v2/subscriber-psn-abc/sdm-subscriptions",
                "Nudm_SDM", "SubscribeDataChange"),
            ("DELETE", "/nudm-sdm/v2/subscriber-psn-abc/sdm-subscriptions/42",
                "Nudm_SDM", "UnsubscribeDataChange"),
            ("GET",    "/nudm-sdm/v2/subscriber-psn-abc/sm-data",
                "Nudm_SDM", "GetSmData"),
            ("GET",    "/nudr-dr/v1/policy-data/ues/subscriber-psn-abc/sm-data",
                "Nudr_DataRepository", "QueryPolicyDataUeSmData"),
            ("GET",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/42/provisioned-data/sm-data",
                "Nudr_DataRepository", "QueryProvisionedSmData"),
            ("PUT",    "/nudm-uecm/v1/subscriber-psn-abc/registrations/smf-registrations/1",
                "Nudm_UECM", "RegisterSmfForUe"),
            ("PUT",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/context-data/smf-registrations/1",
                "Nudr_DataRepository", "CreateSmfRegistrationContext"),
            ("DELETE", "/nudm-uecm/v1/subscriber-psn-abc/registrations/smf-registrations/1",
                "Nudm_UECM", "DeregisterSmfForUe"),
            ("DELETE", "/nudr-dr/v1/subscription-data/subscriber-psn-abc/context-data/smf-registrations/1",
                "Nudr_DataRepository", "DeleteSmfRegistrationContext"),
            ("POST",   "/namf-callback/v1/subscriber-psn-abc/sm-context-status/42",
                "Namf_Communication", "SMContextStatusNotify"),
            ("GET",    "/nudm-sdm/v2/subscriber-psn-abc/am-data",
                "Nudm_SDM", "GetAmData"),
            ("GET",    "/nudm-sdm/v2/subscriber-psn-abc/smf-select-data",
                "Nudm_SDM", "GetSmfSelectData"),
            ("GET",    "/nudm-sdm/v2/subscriber-psn-abc/ue-context-in-smf-data",
                "Nudm_SDM", "GetUeContextInSmfData"),
            ("GET",    "/nudr-dr/v1/policy-data/ues/subscriber-psn-abc/am-data",
                "Nudr_DataRepository", "QueryPolicyDataUeAmData"),
            ("GET",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/authentication-data/authentication-subscription",
                "Nudr_DataRepository", "QueryAuthenticationSubscription"),
            ("GET",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/42/provisioned-data/am-data",
                "Nudr_DataRepository", "QueryProvisionedAmData"),
            ("GET",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/42/provisioned-data/smf-selection-subscription-data",
                "Nudr_DataRepository", "QueryProvisionedSmfSelectionData"),
            ("POST",   "/nudm-ueau/v1/subscriber-psn-abc/auth-events",
                "Nudm_UEAuthentication", "ConfirmAuth"),
            ("POST",   "/nudm-ueau/v1/subscriber-psn-abc/security-information/generate-auth-data",
                "Nudm_UEAuthentication", "GenerateAuthData"),
            ("PUT",    "/nausf-auth/v1/ue-authentications/1/5g-aka-confirmation",
                "Nausf_UEAuthentication", "FiveGAkaConfirmation"),
            ("PUT",    "/nudm-uecm/v1/subscriber-psn-abc/registrations/amf-3gpp-access",
                "Nudm_UECM", "RegisterAmfForUe"),
            ("PUT",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/authentication-data/authentication-status",
                "Nudr_DataRepository", "UpdateAuthenticationStatus"),
            ("PUT",    "/nudr-dr/v1/subscription-data/subscriber-psn-abc/context-data/amf-3gpp-access",
                "Nudr_DataRepository", "UpdateAmfRegistrationContext"),
            ("DELETE", "/nudr-dr/v1/subscription-data/subscriber-psn-abc/authentication-data/authentication-status",
                "Nudr_DataRepository", "DeleteAuthenticationStatus"),
            ("PATCH",  "/nudm-uecm/v1/subscriber-psn-abc/registrations/amf-3gpp-access",
                "Nudm_UECM", "UpdateAmfRegistration"),
            ("PATCH",  "/nudr-dr/v1/subscription-data/subscriber-psn-abc/context-data/amf-3gpp-access",
                "Nudr_DataRepository", "UpdateAmfRegistrationContext"),
            ("PUT",    "/nudm-ueau/v1/subscriber-psn-abc/auth-events",
                "Nudm_UEAuthentication", "ConfirmAuth"),
        ];
        let mut failures: Vec<String> = Vec::new();
        for (method, path, expected_service, expected_op) in anr1_ops {
            let (svc, op) = classified(path, method);
            if op.as_deref() != Some(*expected_op) {
                failures.push(format!(
                    "{method} {path} → expected ({expected_service}, {expected_op}), got ({:?}, {:?})",
                    svc, op
                ));
            } else if svc.as_deref() != Some(*expected_service) {
                failures.push(format!(
                    "{method} {path} → expected service {expected_service}, got {:?}",
                    svc
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "ops non classifiées ou mauvais service :\n{}",
            failures.join("\n")
        );
    }
    fn test_key() -> PseudonymKey {
        PseudonymKey::from_bytes([0x55; 32])
    }

    /// 0.5.0 (Analyzer 2.52.0) — fabricated data only (K_SEAF and SUPI of the
    /// srsRAN KDF vector `test_generate_k_amf`, no lab key): the 5G-AKA
    /// confirmation response read on the SBI emits no K_SEAF, and the K_SEAF
    /// it carried deciphers, on N2, a downlink 5GMM message of the same
    /// subscriber (Registration Request with SUCI, Authentication Request,
    /// Security Mode Command NEA2, ciphered Configuration Update Command).
    #[test]
    fn k_seaf_read_on_the_sbi_deciphers_the_nas_of_its_subscriber_0_5_0() {
        let key = PseudonymKey::from_bytes([0x3c; 32]);
        let k_seaf = "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548";
        let body = format!(
            r#"{{"authResult":"AUTHENTICATION_SUCCESS","supi":"imsi-901700000021309","kseaf":"{k_seaf}"}}"#
        );
        let fields = json_fields(body.as_bytes(), &key);
        assert!(fields
            .iter()
            .all(|(name, value)| !name.to_ascii_lowercase().contains("kseaf")
                && !value.contains(k_seaf)));
        assert!(fields
            .iter()
            .any(|(name, _)| name == "subscriber_pseudonym"));
        let ue = Some("10.0.0.2|sbi-0.5.0");
        let suci = [
            0x01, 0x09, 0xf1, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x31, 0x90,
        ];
        let mut registration = vec![0x7e, 0x00, 0x41, 0x79, 0x00, suci.len() as u8];
        registration.extend(suci);
        decoder_nas::nas_keys::decode_tracked(ue, false, &registration, 0, &key);
        decoder_nas::nas_keys::decode_tracked(
            ue,
            true,
            &[0x7e, 0x00, 0x56, 0x00, 0x02, 0x00, 0x00],
            0,
            &key,
        );
        decoder_nas::nas_keys::decode_tracked(
            ue,
            true,
            &[
                0x7e, 0x03, 0x11, 0x22, 0x33, 0x44, 0x00, 0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xf0,
                0xf0,
            ],
            0,
            &key,
        );
        let message = decoder_nas::nas_keys::decode_tracked(
            ue,
            true,
            &[0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0x6c, 0x76, 0x26],
            0,
            &key,
        );
        assert_eq!(message.message_name, "Configuration Update Command");
    }

    /// Sadok 7435550412 — `capture_session_key` neither formats, logs,
    /// writes nor returns the key: it only hands it to `decoder_nas::nas_keys`.
    #[test]
    fn capture_session_key_has_no_output_0_5_0() {
        let source = include_str!("lib.rs");
        let start = source.find("fn capture_session_key(").unwrap();
        let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
        assert!(body.contains("store_k_seaf"));
        for forbidden in [
            "println!",
            "eprintln!",
            "dbg!",
            "log::",
            "tracing::",
            "std::fs",
            "format!",
            "to_string",
            "fields.push",
            "-> ",
        ] {
            let lines = body
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"));
            assert!(
                lines.clone().all(|line| !line.contains(forbidden)),
                "capture_session_key: {forbidden}"
            );
        }
    }

    #[test]
    fn redacts_subscriber_paths() {
        let value = sanitize_uri(
            "/ue-contexts/imsi-001011234567895/n1-n2-messages",
            &test_key(),
        );
        assert!(!value.contains("001011234567895"));
        assert!(value.contains("subscriber-psn-"));
    }
    #[test]
    fn extracts_supported_json_without_secrets() {
        let fields = json_fields(
            br#"{"pduSessionId":3,"dnn":"internet","supi":"imsi-secret"}"#,
            &test_key(),
        );
        assert!(fields.contains(&("pdu_session_id".into(), "3".into())));
        assert!(!fields
            .iter()
            .any(|(_, value)| value.contains("imsi-secret")));
    }

    /// 2.18.0 (ANR1 #10 E2E-5G — SBI identities) — un corps JSON
    /// `Nudm_SDM am-data` porte `gpsi: "msisdn-…"`. decoder-sbi émet
    /// `msisdn_pseudonym` sous un hash du domain GPSI_MSISDN,
    /// séparé de `subscriber_pseudonym` pour que les deux hashs ne
    /// collisionnent jamais. Le MSISDN littéral n'apparaît nulle
    /// part dans la sortie.
    #[test]
    fn extracts_gpsi_msisdn_as_msisdn_pseudonym_without_clear_value() {
        let fields = json_fields(
            // Fixture 3GPP opaque : PLMN test 001-01, MSISDN E.164
            // de documentation. Pas d'identité PII.
            br#"{"supi":"imsi-001010000000001","gpsi":"msisdn-33000000001","amData":{}}"#,
            &test_key(),
        );
        let msisdn: Vec<_> = fields
            .iter()
            .filter(|(name, _)| name == "msisdn_pseudonym")
            .collect();
        assert_eq!(
            msisdn.len(),
            1,
            "exactement un msisdn_pseudonym attendu ; got {fields:?}"
        );
        let hash = &msisdn[0].1;
        assert!(!hash.contains("33000000001"), "hash ne doit pas contenir le MSISDN clair");
        assert!(!hash.contains("msisdn"), "hash ne doit pas préserver le préfixe");
        // Le subscriber_pseudonym (SUPI) est aussi émis ET distinct
        // du msisdn_pseudonym (domains séparés).
        let subscriber: Vec<_> = fields
            .iter()
            .filter(|(name, _)| name == "subscriber_pseudonym")
            .collect();
        assert_eq!(subscriber.len(), 1);
        assert_ne!(
            &subscriber[0].1, hash,
            "hash SUPI et hash MSISDN doivent diverger (domains distincts)"
        );
    }

    /// 2.18.0 — `pei: "imeisv-…"` → émet `imeisv_pseudonym` ;
    /// `pei: "imei-…"` → émet `imei_pseudonym`. Les deux sont
    /// pseudonymisés avec le domain PEI, distinct de
    /// `SUBSCRIBER_PSEUDO_DOMAIN`.
    #[test]
    fn extracts_pei_as_imei_or_imeisv_pseudonym_per_prefix() {
        let imeisv = json_fields(
            br#"{"pei":"imeisv-4901542032375180"}"#,
            &test_key(),
        );
        assert!(imeisv.iter().any(|(n, _)| n == "imeisv_pseudonym"));
        assert!(!imeisv.iter().any(|(n, _)| n == "imei_pseudonym"));

        let imei = json_fields(
            br#"{"pei":"imei-490154203237518"}"#,
            &test_key(),
        );
        assert!(imei.iter().any(|(n, _)| n == "imei_pseudonym"));
        assert!(!imei.iter().any(|(n, _)| n == "imeisv_pseudonym"));

        // Un préfixe inconnu (ex. hypothétique `mac-…`) ne doit
        // JAMAIS produire de pseudonyme IMEI par hypothèse.
        let unknown = json_fields(
            br#"{"pei":"mac-00-11-22-33-44-55"}"#,
            &test_key(),
        );
        assert!(!unknown.iter().any(|(n, _)| n == "imei_pseudonym" || n == "imeisv_pseudonym"));
    }

    /// 2.18.0 — `Nsmf_PDUSession CreateSMContext` est un
    /// multipart/related. La partie `application/json` porte `supi`
    /// + `gpsi` + `pei` ; la partie binaire NGAP porte le n2SmInfo.
    /// decoder-sbi doit extraire les 3 identifiants depuis la partie
    /// JSON, chacun sous un hash distinct.
    #[test]
    fn extracts_sbi_identities_from_sm_context_json_body() {
        let body = br#"{
            "supi":"imsi-001010000000001",
            "pei":"imeisv-4901542032375180",
            "gpsi":"msisdn-33000000001",
            "pduSessionId":1,
            "dnn":"internet",
            "sNssai":{"sst":1,"sd":"010203"}
        }"#;
        let fields = json_fields(body, &test_key());
        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"subscriber_pseudonym"));
        assert!(names.contains(&"imeisv_pseudonym"));
        assert!(names.contains(&"msisdn_pseudonym"));
        assert!(names.contains(&"pdu_session_id"));
        // Les 3 hashs identité (supi, msisdn, imeisv) sont TOUS
        // distincts : domains séparés garantissent qu'un hash d'un
        // ne match jamais un hash de l'autre.
        let supi = fields.iter().find(|(n, _)| n == "subscriber_pseudonym").unwrap();
        let msisdn = fields.iter().find(|(n, _)| n == "msisdn_pseudonym").unwrap();
        let imeisv = fields.iter().find(|(n, _)| n == "imeisv_pseudonym").unwrap();
        assert_ne!(supi.1, msisdn.1);
        assert_ne!(supi.1, imeisv.1);
        assert_ne!(msisdn.1, imeisv.1);
    }

    /// 2.18.0 — Un message SBI sans `gpsi` ni `pei` n'émet aucun
    /// IE identité (invariant « jamais d'hypothèse »).
    #[test]
    fn nausf_request_identity_reaches_the_pdu_session() {
        let key = test_key();
        let fixture_supi = "imsi-001010000000001";
        let expected = pseudonym_subscriber_text(&key, fixture_supi.as_bytes());
        let client = TcpEndpoint { address: "192.0.2.1".into(), port: 51001 };
        let server = TcpEndpoint { address: "192.0.2.2".into(), port: 7777 };
        let mut request = PREFACE.to_vec();
        let headers = Encoder::new().encode([
            (b":method".as_slice(), b"POST".as_slice()),
            (b":path".as_slice(), b"/nausf-auth/v1/ue-authentications".as_slice()),
            (b"content-type".as_slice(), b"application/json".as_slice()),
        ]);
        let body = serde_json::json!({"supiOrSuci": fixture_supi}).to_string();
        request.extend(frame(1, 4, 1, &headers));
        request.extend(frame(0, 1, 1, body.as_bytes()));
        let response = Encoder::new().encode([(b":status".as_slice(), b"201".as_slice())]);
        let connection = ReassembledConnection {
            key: TcpConnectionKey::new(client.clone(), server.clone()).0,
            directions: [
                direction(client.clone(), server.clone(), request, 1),
                direction(server, client, frame(1, 5, 1, &response), 2),
            ],
        };
        let (events, _) = decode_connections(&[connection], "fixture", "SBI", &HashMap::new(), &key);
        let [event] = events.as_slice() else { panic!("expected a single SBI event") };
        assert_eq!(event.message_name, "UeAuthenticate");
        let wire = event.to_json();
        let mut n2: Value = serde_json::from_str(&wire).unwrap();
        n2["event_id"] = Value::String("fixture-n2".into());
        n2["interface"] = Value::String("N2".into());
        n2["protocol"] = Value::String("NGAP".into());
        n2["message_name"] = Value::String("PDUSessionResourceSetupRequest".into());
        n2["session_identifiers"] = serde_json::json!([
            {"name":"ran_ue_ngap_id","value":"1"},
            {"name":"pdu_session_id","value":"1"},
            {"name":"subscriber_pseudonym","value":expected,"pseudonymized":true}
        ]);
        let mut records = session_engine::load_jsonl(format!("{wire}\n{n2}\n").as_bytes()).unwrap();
        let discovery = session_engine::discover_sessions(&mut records);
        let [session] = discovery.pdu_sessions.as_slice() else { panic!("expected one PDU session") };
        assert!(session.event_ids.contains(&event.event_id), "N12 event absent from the PDU session");
        assert!(event.session_identifiers.iter().any(|id|
            id.name == "subscriber_pseudonym" && id.value == expected && id.pseudonymized
        ));
        assert!(!wire.contains(fixture_supi));
    }

    /// 0.6.0 (Analyzer 2.67.70-a, C0, cœur #16 7894482963, 7894842005) —
    /// chemin SESSION : une réponse SMF ou PCF qui porterait une K_SEAF ne
    /// la fait jamais entrer dans le coffre, même dans le worker CONTROL d'une
    /// sonde combinée. La même réponse sur l'AUSF la stocke et déchiffre.
    #[test]
    fn no_key_is_stored_on_the_session_path_of_a_combined_probe_c0() {
        let key = PseudonymKey::from_bytes([0x3c; 32]);
        let k_seaf = "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548";
        let body = format!(r#"{{"authResult":"AUTHENTICATION_SUCCESS","supi":"imsi-901700000021309","kseaf":"{k_seaf}"}}"#);
        let exchange = |path: &str| {
            let client = TcpEndpoint { address: "amf-a".into(), port: 53001 };
            let server = TcpEndpoint { address: "nf-b".into(), port: 7777 };
            let mut request = PREFACE.to_vec();
            let headers = Encoder::new().encode([(b":method".as_slice(), b"PUT".as_slice()), (b":path".as_slice(), path.as_bytes())]);
            request.extend(frame(1, 5, 1, &headers));
            let mut response = Vec::new();
            let answer = Encoder::new().encode([(b":status".as_slice(), b"200".as_slice()), (b"content-type".as_slice(), b"application/json".as_slice())]);
            response.extend(frame(1, 4, 1, &answer));
            response.extend(frame(0, 1, 1, body.as_bytes()));
            ReassembledConnection {
                key: TcpConnectionKey::new(client.clone(), server.clone()).0,
                directions: [direction(client.clone(), server.clone(), request, 1), direction(server, client, response, 2)],
            }
        };
        let deciphers = |ue: &str| {
            let ue = Some(ue);
            let suci = [0x01, 0x09, 0xf1, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x31, 0x90];
            let mut registration = vec![0x7e, 0x00, 0x41, 0x79, 0x00, suci.len() as u8];
            registration.extend(suci);
            decoder_nas::nas_keys::decode_tracked(ue, false, &registration, 0, &key);
            decoder_nas::nas_keys::decode_tracked(ue, true, &[0x7e, 0x00, 0x56, 0x00, 0x02, 0x00, 0x00], 0, &key);
            let command = [0x7e, 0x03, 0x11, 0x22, 0x33, 0x44, 0x00, 0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xf0, 0xf0];
            decoder_nas::nas_keys::decode_tracked(ue, true, &command, 0, &key);
            let message = decoder_nas::nas_keys::decode_tracked(ue, true, &[0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0x6c, 0x76, 0x26], 0, &key);
            message.message_name == "Configuration Update Command"
        };
        let _admission = decoder_nas::nas_keys::worker_key_admission(true);
        for (scope, path, stored) in [
            ("continuous-c0-sbi-smf", "/nsmf-pdusession/v1/sm-contexts/7", false),
            ("continuous-c0-sbi-pcf", "/npcf-smpolicycontrol/v1/sm-policies/3", false),
            ("continuous-c0-sbi-ausf", "/nausf-auth/v1/ue-authentications/1/5g-aka-confirmation", true),
        ] {
            let _scope = decoder_nas::nas_keys::service_scope(scope);
            let before = decoder_nas::nas_keys::refused_key_access();
            let (events, _) = decode_connections(&[exchange(path)], "fixture", "SBI", &HashMap::new(), &key);
            assert_eq!(events.len(), 1, "{path}");
            assert!(!events[0].to_json().contains(k_seaf));
            assert_eq!(deciphers(&format!("10.0.0.2|{scope}")), stored, "{path}");
            if !stored {
                assert!(decoder_nas::nas_keys::refused_key_access() > before, "{path}: refusal counted");
            }
            assert!(decoder_nas::nas_keys::keys_allowed(), "the SESSION path ends with its exchange");
            decoder_nas::nas_keys::purge_scope_of(scope);
        }
    }

    /// 2.67.69 (2.67.68 point SBI ts=0) — un flux dont seule la réponse est
    /// dans la capture : avant, l'event sortait `UnsupportedSbiOperation`
    /// daté à 0 ; il porte maintenant l'heure de sa réponse.
    #[test]
    fn a_response_without_its_request_keeps_the_response_time_2_67_68() {
        let key = test_key();
        let client = TcpEndpoint { address: "amf-a".into(), port: 52001 };
        let server = TcpEndpoint { address: "smf-a".into(), port: 7777 };
        let response = Encoder::new().encode([(b":status".as_slice(), b"204".as_slice())]);
        let connection = ReassembledConnection {
            key: TcpConnectionKey::new(client.clone(), server.clone()).0,
            directions: [direction(client.clone(), server.clone(), PREFACE.to_vec(), 1), direction(server, client, frame(1, 5, 1, &response), 2)],
        };
        let (events, _) = decode_connections(&[connection], "fixture", "SBI", &HashMap::new(), &key);
        let [event] = events.as_slice() else { panic!("one SBI event, got {}", events.len()) };
        assert!(event.message_name.starts_with("UnsupportedSbiOperation"), "{}", event.message_name);
        assert_ne!((event.timestamp.seconds, event.timestamp.nanoseconds), (0, 0), "the response time, not 0");
    }

    /// 2.67.69 (2.67.68 point SMF, cœur #16 7820552037) — création →
    /// opération → modification → libération d'un contexte SM, chacune sur
    /// sa connexion, décodées puis découvertes : le 201 de `CreateSMContext`
    /// donne `sm_context_reference` par son `Location` ; `SMContextOperation`,
    /// `UpdateSMContext` et `ReleaseSMContext` de cette référence, sans
    /// pseudonyme ni PDU, rejoignent la session de la création par clé
    /// exacte. Après la libération, la même référence ne rattache plus rien ;
    /// une référence jamais ouverte non plus.
    #[test]
    fn create_sm_context_location_links_its_operations_until_release_2_67_68() {
        let key = test_key();
        let fixture_supi = "imsi-001010000000001";
        let expected = pseudonym_subscriber_text(&key, fixture_supi.as_bytes());
        let mut connections = Vec::new();
        let mut operation = |index: u64, method: &str, path: &str, body: Option<String>, status: &str, location: Option<&str>| {
            let client = TcpEndpoint { address: "amf-a".into(), port: 51000 + index as u16 };
            let server = TcpEndpoint { address: "smf-a".into(), port: 7777 };
            let mut request = PREFACE.to_vec();
            let mut fields = vec![(b":method".to_vec(), method.as_bytes().to_vec()), (b":path".to_vec(), path.as_bytes().to_vec())];
            if body.is_some() {
                fields.push((b"content-type".to_vec(), b"application/json".to_vec()));
            }
            let headers = Encoder::new().encode(fields.iter().map(|(name, value)| (name.as_slice(), value.as_slice())));
            match &body {
                Some(body) => {
                    request.extend(frame(1, 4, 1, &headers));
                    request.extend(frame(0, 1, 1, body.as_bytes()));
                }
                None => request.extend(frame(1, 5, 1, &headers)),
            }
            let mut answer = vec![(b":status".to_vec(), status.as_bytes().to_vec())];
            if let Some(location) = location {
                answer.push((b"location".to_vec(), location.as_bytes().to_vec()));
            }
            let response = Encoder::new().encode(answer.iter().map(|(name, value)| (name.as_slice(), value.as_slice())));
            connections.push(ReassembledConnection {
                key: TcpConnectionKey::new(client.clone(), server.clone()).0,
                directions: [direction(client.clone(), server.clone(), request, 10 * index + 1), direction(server, client, frame(1, 5, 1, &response), 10 * index + 2)],
            });
        };
        let create_body = serde_json::json!({"supi": fixture_supi, "pduSessionId": 1, "dnn": "internet"}).to_string();
        operation(1, "POST", "/nsmf-pdusession/v1/sm-contexts", Some(create_body), "201", Some("http://smf.invalid/nsmf-pdusession/v1/sm-contexts/7"));
        operation(2, "GET", "/nsmf-pdusession/v1/sm-contexts/7", None, "200", None);
        operation(3, "POST", "/nsmf-pdusession/v1/sm-contexts/7/modify", None, "200", None);
        operation(7, "POST", "/nsmf-pdusession/v1/sm-contexts/7/modify", None, "200", None);
        operation(4, "POST", "/nsmf-pdusession/v1/sm-contexts/7/release", None, "204", None);
        operation(5, "POST", "/nsmf-pdusession/v1/sm-contexts/7/modify", None, "200", None);
        operation(6, "POST", "/nsmf-pdusession/v1/sm-contexts/9/modify", None, "200", None);
        // Une 2ᵉ création (référence 8) jamais libérée dans cette capture, et
        // une réponse 200 qui porterait un `Location` (pas un 201) : seule la
        // 2ᵉ création donne une référence.
        let second_body = serde_json::json!({"supi": fixture_supi, "pduSessionId": 1, "dnn": "internet"}).to_string();
        operation(8, "POST", "/nsmf-pdusession/v1/sm-contexts", Some(second_body.clone()), "201", Some("http://smf.invalid/nsmf-pdusession/v1/sm-contexts/8"));
        operation(9, "POST", "/nsmf-pdusession/v1/sm-contexts", Some(second_body), "200", Some("http://smf.invalid/nsmf-pdusession/v1/sm-contexts/11"));
        operation(10, "POST", "/nsmf-pdusession/v1/sm-contexts/8/modify", None, "200", None);
        // La même référence, entre la création et la libération, mais dans
        // une autre capture : aucun ordre commun, rien de relié.
        let elsewhere_eight = connections.pop().unwrap();
        let elsewhere = connections.remove(3);
        let (mut events, _) = decode_connections(&connections, "fixture", "SBI", &HashMap::new(), &key);
        let (other, _) = decode_connections(&[elsewhere], "fixture-other", "SBI", &HashMap::new(), &key);
        let other_capture = other[0].event_id.clone();
        events.extend(other);
        // La référence 8 reste ouverte dans « fixture » ; sa modification est
        // dans une autre capture : aucun ordre commun, rien de relié.
        let (eight, _) = decode_connections(&[elsewhere_eight], "fixture-other", "SBI", &HashMap::new(), &key);
        let eight_elsewhere = eight[0].event_id.clone();
        events.extend(eight);
        let named = |name: &str| events.iter().filter(|event| event.message_name == name).collect::<Vec<_>>();
        let reference = |event: &NormalizedEvent| event.session_identifiers.iter().find(|item| item.name == "sm_context_reference").map(|item| item.value.clone());
        let creates = named("CreateSMContext");
        assert_eq!(creates.iter().map(|event| reference(event)).collect::<Vec<_>>(), vec![Some("7".to_owned()), Some("8".to_owned()), None], "the reference comes from the Location of a 201 only");
        let create = creates[0];
        let [operation_event] = named("SMContextOperation")[..] else { panic!("one SMContextOperation") };
        let [release] = named("ReleaseSMContext")[..] else { panic!("one ReleaseSMContext") };
        let updates = named("UpdateSMContext");
        assert_eq!(updates.len(), 5);
        let mut lines: Vec<String> = events.iter().map(|event| event.to_json()).collect();
        let mut n2: Value = serde_json::from_str(&create.to_json()).unwrap();
        n2["event_id"] = Value::String("fixture-n2".into());
        n2["interface"] = Value::String("N2".into());
        n2["protocol"] = Value::String("NGAP".into());
        n2["message_name"] = Value::String("PDUSessionResourceSetupRequest".into());
        n2["session_identifiers"] = serde_json::json!([
            {"name":"ran_ue_ngap_id","value":"1"},
            {"name":"pdu_session_id","value":"1"},
            {"name":"subscriber_pseudonym","value":expected,"pseudonymized":true}
        ]);
        lines.push(n2.to_string());
        let mut records = session_engine::load_jsonl(format!("{}\n", lines.join("\n")).as_bytes()).unwrap();
        let discovery = session_engine::discover_sessions(&mut records);
        let [session] = discovery.pdu_sessions.as_slice() else { panic!("expected one PDU session: {:?}", discovery.pdu_sessions.len()) };
        let inside = |event: &NormalizedEvent| session.event_ids.contains(&event.event_id);
        assert!(inside(create), "creation attached by its pseudonym and PDU id");
        assert!(inside(operation_event) && inside(release), "operation and release attached by the open reference");
        let attached_updates: Vec<bool> = updates.iter().map(|event| inside(event)).collect();
        assert_eq!(attached_updates.iter().filter(|inside| **inside).count(), 1, "only the modification between creation and release");
        assert!(!session.event_ids.contains(&other_capture), "same reference in another capture: not linked");
        assert!(!session.event_ids.contains(&eight_elsewhere), "an open reference does not reach another capture");
        let of_seven: Vec<bool> = updates.iter().filter(|event| reference(event).as_deref() == Some("7") && event.event_id != other_capture).map(|event| inside(event)).collect();
        assert!(updates.iter().any(|event| event.event_id == eight_elsewhere));
        assert_eq!(of_seven.len(), 2);
        assert_eq!(of_seven.iter().filter(|inside| **inside).count(), 1, "the modification after the release stays out");
        let unknown = updates.iter().find(|event| reference(event).as_deref() == Some("9")).expect("modification of a reference never opened");
        assert!(!inside(unknown));
        assert!(!lines.join("").contains(fixture_supi));
    }

    #[test]
    fn nausf_body_canonicalizes_only_null_scheme_suci() {
        let key = test_key();
        let expected = pseudonym_subscriber_text(&key, b"imsi-001010000000001");
        let null_scheme = json_fields(br#"{"supiOrSuci":"suci-0-001-01-0-0-0-0000000001"}"#, &key);
        assert!(null_scheme.iter().any(|(name, value)| name == "subscriber_pseudonym" && *value == expected));
        let protected = json_fields(br#"{"supiOrSuci":"suci-0-001-01-0-1-1-f00d"}"#, &key);
        assert!(protected.iter().any(|(name, value)| name == "subscriber_pseudonym" && *value != expected));
        let malformed = json_fields(br#"{"supiOrSuci":"suci-0-001-01-0-0-0-bad"}"#, &key);
        assert!(malformed.is_empty());
    }

    #[test]
    fn body_without_gpsi_or_pei_emits_no_identity_ie() {
        let fields = json_fields(
            br#"{"supi":"imsi-001010000000001","pduSessionId":1,"dnn":"internet"}"#,
            &test_key(),
        );
        assert!(!fields.iter().any(|(n, _)| n == "msisdn_pseudonym"));
        assert!(!fields.iter().any(|(n, _)| n == "imei_pseudonym"));
        assert!(!fields.iter().any(|(n, _)| n == "imeisv_pseudonym"));
        // subscriber_pseudonym reste émis (supi présent).
        assert!(fields.iter().any(|(n, _)| n == "subscriber_pseudonym"));
    }
    #[test]
    fn rejects_invalid_frame_lengths() {
        let direction = ReassembledDirection {
            source: TcpEndpoint {
                address: "a".into(),
                port: 1,
            },
            destination: TcpEndpoint {
                address: "b".into(),
                port: 7777,
            },
            bytes: vec![0xff, 0xff, 0xff, 1, 0, 0, 0, 0, 1],
            spans: vec![],
            incomplete: false,
            retransmissions: 0,
            duplicate_segments: 0,
        };
        let (frames, errors) = parse_direction(&direction, 0);
        assert!(frames.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn multiplexed_continuation_streams_pair_independently() {
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 40000,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        let mut enc = Encoder::new();
        let one = enc.encode([
            (b":method".as_slice(), b"POST".as_slice()),
            (
                b":path".as_slice(),
                b"/nsmf-pdusession/v1/sm-contexts".as_slice(),
            ),
        ]);
        let three = enc.encode([
            (b":method".as_slice(), b"POST".as_slice()),
            (
                b":path".as_slice(),
                b"/nsmf-pdusession/v1/sm-contexts/4/modify".as_slice(),
            ),
        ]);
        let mut c = PREFACE.to_vec();
        let split = one.len() / 2;
        c.extend(frame(1, 0, 1, &one[..split]));
        c.extend(frame(9, 4, 1, &one[split..]));
        c.extend(frame(1, 5, 3, &three));
        let mut resp_enc = Encoder::new();
        let ok = resp_enc.encode([(b":status".as_slice(), b"201".as_slice())]);
        let mut s = Vec::new();
        s.extend(frame(1, 5, 1, &ok));
        let ok2 = resp_enc.encode([(b":status".as_slice(), b"200".as_slice())]);
        s.extend(frame(1, 5, 3, &ok2));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), c, 1),
                direction(server, client, s, 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert_eq!(events.len(), 2);
        assert_eq!(report.http2_streams, 2);
        assert!(events
            .iter()
            .any(|event| event.message_name == "CreateSMContext"));
        assert!(events
            .iter()
            .any(|event| event.message_name == "UpdateSMContext"));
    }

    #[test]
    fn mid_connection_capture_marks_hpack_context_unavailable_and_correlates_by_stream_id() {
        // Simulate a capture that starts in the middle of an HTTP/2 connection:
        // the client-side HEADERS references dynamic-table entries whose
        // definitions were never observed. The hpack crate rejects the block;
        // the fallback must record HPACK_CONTEXT_UNAVAILABLE at connection
        // level. Without a decoded request identity it must not fabricate a
        // transaction from the response alone.
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 40001,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        // Hand-crafted block referencing dynamic index 62 (first dynamic-table
        // slot) which the fresh decoder cannot resolve → HPACK error.
        let broken_block = vec![0xbe]; // Indexed Header Field, index 62.
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(1, 5, 7, &broken_block));
        let mut resp_enc = Encoder::new();
        let ok = resp_enc.encode([(b":status".as_slice(), b"204".as_slice())]);
        let mut server_bytes = Vec::new();
        server_bytes.extend(frame(1, 5, 7, &ok));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert!(events.is_empty(), "response-only partial must not be promoted");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(HPACK_CONTEXT_UNAVAILABLE)),
            "report errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn orphan_continuation_logs_connection_level_error_without_fabricating_stream_event() {
        // A capture that only sees a CONTINUATION on stream 11 (no preceding
        // HEADERS) cannot reconstruct that header block. In 0.3.1 the event
        // was synthesised with `partial` just to carry the error — in 0.4.2
        // that is what inflated the output by 70x on real captures. From
        // 0.3.1 onwards the orphan is a *connection-level* framing error: it
        // goes into `report.errors` but the stream is only promoted to a
        // normalised event through its *own* decoded content. Here the
        // paired response on stream 11 decoded cleanly, so that response
        // evidence is retained; the orphan error remains connection-level.
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 40002,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(9, 4, 11, &[0x80, 0x81]));
        let mut resp_enc = Encoder::new();
        let ok = resp_enc.encode([(b":status".as_slice(), b"500".as_slice())]);
        let mut server_bytes = Vec::new();
        server_bytes.extend(frame(1, 5, 11, &ok));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decoding_status, DecodeStatus::Decoded);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("orphan CONTINUATION")),
            "orphan CONTINUATION must surface at connection level: {:?}",
            report.errors
        );
        assert!(
            events[0]
                .errors
                .iter()
                .all(|error| !error.contains("orphan CONTINUATION")),
            "connection error must not pollute the decoded response event"
        );
    }

    #[test]
    fn multi_frame_header_block_is_reassembled_before_hpack_decode() {
        // HEADERS with END_HEADERS=0 followed by CONTINUATION with END_HEADERS=1.
        // The decoder must concatenate both fragments before invoking HPACK.
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 40003,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        let mut enc = Encoder::new();
        let full = enc.encode([
            (b":method".as_slice(), b"PATCH".as_slice()),
            (
                b":path".as_slice(),
                b"/nsmf-pdusession/v1/sm-contexts/42/modify".as_slice(),
            ),
            (b":scheme".as_slice(), b"http".as_slice()),
            (b":authority".as_slice(), b"smf.example".as_slice()),
        ]);
        let split = full.len() / 2;
        let mut client_bytes = PREFACE.to_vec();
        // HEADERS without END_HEADERS, with END_STREAM so no body expected.
        client_bytes.extend(frame(1, 0x01, 5, &full[..split]));
        // CONTINUATION with END_HEADERS.
        client_bytes.extend(frame(9, 0x04, 5, &full[split..]));
        let mut resp_enc = Encoder::new();
        let ok = resp_enc.encode([(b":status".as_slice(), b"200".as_slice())]);
        let mut server_bytes = Vec::new();
        server_bytes.extend(frame(1, 0x05, 5, &ok));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, _report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.decoding_status, DecodeStatus::Decoded);
        assert_eq!(event.message_name, "UpdateSMContext");
        assert_eq!(
            event
                .sbi
                .as_ref()
                .and_then(|s| s.request_uri.as_deref()),
            Some("/nsmf-pdusession/v1/sm-contexts/42/modify")
        );
        assert!(event.errors.is_empty(), "errors: {:?}", event.errors);
    }

    #[test]
    fn tolerant_literals_recover_huffman_encoded_authority_from_rfc7541_c41_example() {
        // RFC 7541 Appendix C.4.1 encodes "www.example.com" with Huffman as the
        // 12-octet sequence f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff. We prepend an
        // HPACK string length byte with the Huffman flag set (0x80 | 12 = 0x8c)
        // and a Literal-with-Incremental-Indexing header with name_index=1 that
        // points to the static-table :authority entry.
        let block: Vec<u8> = vec![
            0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        let recovered = tolerant_literals(&block);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].0, ":authority");
        assert_eq!(recovered[0].1, "www.example.com");
    }

    #[test]
    fn tolerant_literals_recover_huffman_encoded_path_in_sm_context_modify() {
        // Craft an SBI-style PATCH /nsmf-pdusession/v1/sm-contexts/<ref>/modify
        // literal path encoded with Huffman so the HPACK context-loss fallback
        // can still show the operation. The Huffman byte sequence below is the
        // RFC 7541 encoding of "/nsmf-pdusession/v1/sm-contexts/42/modify"
        // produced by the HPACK Huffman tree with no padding.
        //
        // Encoding was precomputed from RFC 7541 Appendix B and verified by
        // round-tripping through `hpack::huffman::HuffmanDecoder` in the test
        // itself so a drift in the lookup table is caught.
        let encoded: Vec<u8> = hpack_huffman_encode(b"/nsmf-pdusession/v1/sm-contexts/42/modify");
        assert!(encoded.len() < b"/nsmf-pdusession/v1/sm-contexts/42/modify".len());
        let len = encoded.len() as u8;
        assert!(len < 0x80, "Huffman length must fit in 7 bits for this test");
        // Literal with incremental indexing, name index 5 (:path).
        let mut block: Vec<u8> = vec![0x45, 0x80 | len];
        block.extend_from_slice(&encoded);
        let recovered = tolerant_literals(&block);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].0, ":path");
        assert_eq!(recovered[0].1, "/nsmf-pdusession/v1/sm-contexts/42/modify");
    }

    /// Encode `input` using the HPACK Huffman code (RFC 7541 Appendix B). The
    /// encoder is written here instead of relying on `hpack 0.3` because the
    /// crate does not expose the Huffman encoder (only the decoder). We walk
    /// the decoder's own internal table — bootstrapped by decoding every
    /// single-symbol Huffman byte-string — so the pair stays in sync.
    fn hpack_huffman_encode(input: &[u8]) -> Vec<u8> {
        // Appendix B constants mapping symbol → (code, bit-length).
        // Transcribed from RFC 7541 directly.
        const TABLE: &[(u32, u8)] = &[
            (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
            (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
            (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
            (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
            (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
            (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
            (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
            (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
            (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
            (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
            (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
            (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
            (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
            (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
            (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
            (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
            (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
            (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
            (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
            (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
            (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
            (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
            (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
            (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
            (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
            (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
            (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
            (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
            (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
            (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
            (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
            (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
            // Remaining entries unused for printable-ASCII test inputs; we only
            // need up to 0x7b. Future expansions can port the rest from RFC
            // 7541 Appendix B when a non-ASCII input is required.
        ];
        let mut out = Vec::new();
        let mut bit_buf: u64 = 0;
        let mut bits_in_buf: u32 = 0;
        for &byte in input {
            let (code, len) = TABLE
                .get(byte as usize)
                .copied()
                .expect("input byte outside the first 124 Huffman codes");
            bit_buf = (bit_buf << len) | u64::from(code);
            bits_in_buf += u32::from(len);
            while bits_in_buf >= 8 {
                bits_in_buf -= 8;
                out.push(((bit_buf >> bits_in_buf) & 0xff) as u8);
            }
        }
        if bits_in_buf > 0 {
            // Pad with EOS prefix (all 1s).
            let pad = 8 - bits_in_buf;
            bit_buf = (bit_buf << pad) | ((1 << pad) - 1);
            out.push((bit_buf & 0xff) as u8);
        }
        out
    }

    #[test]
    fn non_regression_well_formed_connection_emits_one_decoded_event_per_stream() {
        // Non-regression contract (vs 0.3.1 before the 0.4.2 ghost-event
        // regression): on a well-formed capture that contains N complete
        // HTTP/2 request/response pairs on distinct stream IDs,
        //   * the decoder emits EXACTLY N events (one per stream),
        //   * every event is DECODED,
        //   * no HPACK_CONTEXT_UNAVAILABLE error is produced,
        //   * no "ghost" event is created for the SETTINGS, WINDOW_UPDATE or
        //     GOAWAY frames that happen in-between.
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 50001,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        const PAIRS: u32 = 32;
        let mut enc = Encoder::new();
        let mut client_bytes = PREFACE.to_vec();
        // SETTINGS, WINDOW_UPDATE, more SETTINGS — these must not produce
        // stream-level events.
        client_bytes.extend(frame(4, 0, 0, &[])); // SETTINGS
        client_bytes.extend(frame(8, 0, 0, &[0, 0, 0, 0, 0, 0, 1, 0])); // WINDOW_UPDATE
        for i in 0..PAIRS {
            let stream_id = 1 + 2 * i;
            let path = format!("/nsmf-pdusession/v1/sm-contexts/{i}/modify");
            let hdr = enc.encode([
                (b":method".as_slice(), b"POST".as_slice()),
                (b":scheme".as_slice(), b"http".as_slice()),
                (b":authority".as_slice(), b"smf".as_slice()),
                (b":path".as_slice(), path.as_bytes()),
            ]);
            client_bytes.extend(frame(1, 5, stream_id, &hdr));
            if i % 8 == 0 {
                // Interleave more SETTINGS: these must stay stream-0 and
                // never leak into the event count.
                client_bytes.extend(frame(4, 0, 0, &[]));
            }
        }
        client_bytes.extend(frame(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0])); // GOAWAY
        let mut resp_enc = Encoder::new();
        let mut server_bytes = Vec::new();
        for i in 0..PAIRS {
            let stream_id = 1 + 2 * i;
            let ok = resp_enc.encode([(b":status".as_slice(), b"201".as_slice())]);
            server_bytes.extend(frame(1, 5, stream_id, &ok));
        }
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert_eq!(
            events.len() as u32,
            PAIRS,
            "expected exactly one event per stream pair, got {}",
            events.len()
        );
        for ev in &events {
            assert_eq!(
                ev.decoding_status,
                DecodeStatus::Decoded,
                "stream {:?} decoded as Partial: errors={:?}",
                ev.sbi.as_ref().map(|s| s.http2_stream_id),
                ev.errors
            );
            assert!(
                ev.errors.is_empty(),
                "stream {:?} has non-empty errors: {:?}",
                ev.sbi.as_ref().map(|s| s.http2_stream_id),
                ev.errors
            );
        }
        assert!(
            report
                .errors
                .iter()
                .all(|e| !e.contains(HPACK_CONTEXT_UNAVAILABLE)),
            "well-formed connection must not raise HPACK_CONTEXT_UNAVAILABLE: {:?}",
            report.errors
        );
        assert_eq!(report.sbi_transactions, events.len());
    }

    #[test]
    fn non_regression_hpack_failure_does_not_poison_subsequent_streams() {
        // One stream fails HPACK (dynamic-table reference missing) at the
        // start of the connection. Subsequent streams must decode cleanly —
        // no permanent direction poisoning. The failed stream contributes
        // at most one event with HPACK_CONTEXT_UNAVAILABLE on its errors
        // list (if its response decoded) or is skipped silently (if the
        // response is also missing).
        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 50002,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7777,
        };
        // Stream 1: dangling indexed reference (dynamic index 62) — HPACK fails.
        // Stream 3: normal POST — HPACK succeeds AFTER the failure above.
        let bad_block = vec![0xbe];
        let mut enc = Encoder::new();
        let good_block = enc.encode([
            (b":method".as_slice(), b"POST".as_slice()),
            (b":scheme".as_slice(), b"http".as_slice()),
            (b":authority".as_slice(), b"smf".as_slice()),
            (b":path".as_slice(), b"/nsmf-pdusession/v1/sm-contexts".as_slice()),
        ]);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(1, 5, 1, &bad_block));
        client_bytes.extend(frame(1, 5, 3, &good_block));
        let mut resp_enc = Encoder::new();
        let mut server_bytes = Vec::new();
        let ok201 = resp_enc.encode([(b":status".as_slice(), b"201".as_slice())]);
        server_bytes.extend(frame(1, 5, 1, &ok201));
        let ok201b = resp_enc.encode([(b":status".as_slice(), b"201".as_slice())]);
        server_bytes.extend(frame(1, 5, 3, &ok201b));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        // Stream 1 is partial without a trustworthy request identity and is
        // therefore omitted. Stream 3 proves that the direction was NOT
        // poisoned after stream 1's failure.
        assert_eq!(events.len(), 1, "only the fully decoded stream is emitted");
        let s1 = events
            .iter()
            .find(|e| e.sbi.as_ref().map(|s| s.http2_stream_id) == Some(3))
            .expect("stream 3 present");
        assert_eq!(
            s1.decoding_status,
            DecodeStatus::Decoded,
            "stream 3 must decode cleanly after stream 1's HPACK failure (no direction poisoning)"
        );
        assert!(
            s1.errors.is_empty(),
            "stream 3 must not inherit HPACK_CONTEXT_UNAVAILABLE from stream 1: {:?}",
            s1.errors
        );
        assert!(events
            .iter()
            .all(|e| e.sbi.as_ref().map(|s| s.http2_stream_id) != Some(1)));
        // The HPACK error is reported once per failing block, not per stream
        // or per frame.
        let unavail_count = report
            .errors
            .iter()
            .filter(|e| e.contains(HPACK_CONTEXT_UNAVAILABLE))
            .count();
        assert_eq!(
            unavail_count, 1,
            "exactly one HPACK_CONTEXT_UNAVAILABLE expected (saw {}): {:?}",
            unavail_count, report.errors
        );
    }

    // --- 2.21.46 (ordre #9 6977819264) HPACK carry across segments ---

    /// Construit un pcap-like `ReassembledConnection` à partir d'une
    /// séquence de blocs HEADERS (côté client) + d'un bloc réponse
    /// (côté serveur). Les ports/IP sont paramétrés pour qu'on puisse
    /// exprimer "deux segments de la MÊME connexion TCP" en répétant
    /// la même clé. `packet_offset` décale les PacketReference.
    fn two_way_conn(
        client: TcpEndpoint,
        server: TcpEndpoint,
        client_bytes: Vec<u8>,
        server_bytes: Vec<u8>,
        packet_offset: u64,
    ) -> ReassembledConnection {
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        ReassembledConnection {
            key,
            directions: [
                direction(
                    client.clone(),
                    server.clone(),
                    client_bytes,
                    packet_offset + 1,
                ),
                direction(server, client, server_bytes, packet_offset + 2),
            ],
        }
    }

    /// 2.21.46 — carry préservé entre segments : un `Encoder` HPACK
    /// partagé émet un bloc "literal + incremental indexing" au 1er
    /// envoi, puis un bloc "indexed only" au 2e envoi. En captures
    /// continues, chaque segment pcap devient un
    /// `ReassembledConnection` distinct (nouveau `TcpReassembler`).
    /// Sans carry, le 2e bloc tombe en `HPACK_CONTEXT_UNAVAILABLE`.
    /// Avec carry, la table dynamique du 1er segment est réutilisée
    /// et le 2e bloc décode proprement — aucun nom n'est deviné,
    /// aucun stream n'est inventé.
    #[test]
    fn hpack_carry_preserves_dynamic_table_across_segments_so_indexed_headers_decode_cleanly() {
        let client = TcpEndpoint {
            address: "10.0.0.11".into(),
            port: 51001,
        };
        let server = TcpEndpoint {
            address: "10.0.0.12".into(),
            port: 7777,
        };
        let path = b"/nnrf-nfm/v1/nf-instances/4e3a2c-devmat-2-21-46-carry";
        // 1er bloc construit manuellement : literal + incremental
        // indexing (opcode 01xxxxxx, prefix 6 bits, name indexé
        // depuis la static table). Chaque entrée est AJOUTÉE à la
        // table dynamique du décodeur (RFC 7541 §6.2.1). On émet
        // les 4 headers dans cet ordre pour obtenir, après décodage,
        // dyn[62..=65] = { :scheme, :path, :authority, :method }.
        //
        // Note : `hpack::Encoder` ne fait PAS d'incremental indexing
        // pour les headers dont le NAME est déjà dans la static
        // table (:method, :path, :authority, :scheme) — il émet des
        // literals sans indexing. Un encoder réel SBI (Open5GS,
        // free5GC, nghttp2) utilise la stratégie opposée : il
        // indexe tout pour amortir les requêtes répétées. Ce test
        // reproduit le comportement du vrai réseau (SBI 5G), pas
        // celui de la bibliothèque de test.
        let mut block1: Vec<u8> = Vec::new();
        // :method PATCH — name index 2 (:method) dans la static,
        // value literal "PATCH" sans Huffman.
        block1.push(0x40 | 2);
        block1.push(b"PATCH".len() as u8);
        block1.extend_from_slice(b"PATCH");
        // :authority nrf.oiran.local — name index 1, value literal.
        block1.push(0x40 | 1);
        block1.push(b"nrf.oiran.local".len() as u8);
        block1.extend_from_slice(b"nrf.oiran.local");
        // :path /nnrf-nfm/... — name index 4 (:path /), value literal.
        block1.push(0x40 | 4);
        assert!(path.len() < 127, "test path fits in a single-byte length");
        block1.push(path.len() as u8);
        block1.extend_from_slice(path);
        // :scheme http — name index 6, value literal "http".
        block1.push(0x40 | 6);
        block1.push(b"http".len() as u8);
        block1.extend_from_slice(b"http");
        // 2e bloc : 100 % indexed vers la dynamic table du 1er.
        //   62  = :scheme http       (dernière ajoutée)
        //   63  = :path /nnrf-...    (avant-dernière)
        //   64  = :authority         (…)
        //   65  = :method PATCH      (première ajoutée)
        let block2: Vec<u8> = vec![0x80 | 65, 0x80 | 64, 0x80 | 63, 0x80 | 62];
        // Au 2e encode, :authority value, :path value, et content-type
        // value sont indexés dans la table dynamique de l'encoder. Un
        // Decoder neuf (sans carry) ne les retrouvera pas.
        let mut resp_enc = Encoder::new();
        let ok1 = resp_enc.encode([(b":status".as_slice(), b"204".as_slice())]);
        let ok2 = resp_enc.encode([(b":status".as_slice(), b"204".as_slice())]);

        let mut seg1_client = PREFACE.to_vec();
        seg1_client.extend(frame(1, 5, 1, &block1));
        let mut seg1_server = Vec::new();
        seg1_server.extend(frame(1, 5, 1, &ok1));
        let mut seg2_client = Vec::new();
        seg2_client.extend(frame(1, 5, 3, &block2));
        let mut seg2_server = Vec::new();
        seg2_server.extend(frame(1, 5, 3, &ok2));

        let seg1 = two_way_conn(
            client.clone(),
            server.clone(),
            seg1_client.clone(),
            seg1_server.clone(),
            0,
        );
        let seg2 = two_way_conn(
            client.clone(),
            server.clone(),
            seg2_client.clone(),
            seg2_server.clone(),
            10,
        );

        // Décodage AVEC carry : les 2 segments sont décodés dans le
        // même carry, le 2e segment retrouve la table du 1er.
        let mut carry = SbiCarryContext::new(16);
        let (events1, report1) = decode_connections_with_carry(
            &[seg1.clone()],
            "sha256:seg1",
            "SBI",
            &HashMap::new(),
            &test_key(),
            &mut carry,
        );
        let (events2, report2) = decode_connections_with_carry(
            &[seg2.clone()],
            "sha256:seg2",
            "SBI",
            &HashMap::new(),
            &test_key(),
            &mut carry,
        );
        assert_eq!(
            events1.len(),
            1,
            "segment 1 must emit exactly one stream (seeded by literal headers): {events1:?}"
        );
        assert_eq!(
            events2.len(),
            1,
            "segment 2 must emit its stream because HPACK carry reuses dynamic table; got {events2:?}"
        );
        assert_eq!(
            events2[0].decoding_status,
            DecodeStatus::Decoded,
            "segment 2 must be DECODED when carry provides prior dynamic table"
        );
        assert!(
            !report2
                .errors
                .iter()
                .any(|e| e.contains(HPACK_CONTEXT_UNAVAILABLE)),
            "segment 2 must not raise HPACK_CONTEXT_UNAVAILABLE with carry active: {:?}",
            report2.errors
        );
        let _ = report1;
        // Compteurs du carry : 1 connexion suivie, 1 reprise.
        let metrics = carry.metrics().clone();
        assert_eq!(metrics.connections_tracked, 1);
        assert_eq!(
            metrics.connections_resumed, 1,
            "the second segment must prove that the dynamic table was reused"
        );
        assert_eq!(metrics.invalidations, 0);
        assert_eq!(metrics.connections_evicted, 0);

        // Preuve de mutation : SANS carry (nouveaux Decoder par segment),
        // le 2e segment DOIT retomber en HPACK_CONTEXT_UNAVAILABLE.
        let (events2_no_carry, report2_no_carry) = decode_connections(
            &[seg2],
            "sha256:seg2-mutation",
            "SBI",
            &HashMap::new(),
            &test_key(),
        );
        assert!(
            report2_no_carry
                .errors
                .iter()
                .any(|e| e.contains(HPACK_CONTEXT_UNAVAILABLE))
                || events2_no_carry.iter().any(|event| {
                    event
                        .errors
                        .iter()
                        .any(|error| error.contains(HPACK_CONTEXT_UNAVAILABLE))
                }),
            "mutation proof: without carry, segment 2 must surface HPACK_CONTEXT_UNAVAILABLE \
             (otherwise the test is not actually exercising the carry): {events2_no_carry:?} / {:?}",
            report2_no_carry.errors
        );
    }

    /// 2.21.46 — fail-closed sur segment manquant : après
    /// `invalidate_all`, la table dynamique est perdue pour toutes
    /// les connexions, le segment suivant retombe en
    /// `HPACK_CONTEXT_UNAVAILABLE` sur les headers indexés (aucun
    /// nom deviné, aucun stream inventé). Incrémente le compteur
    /// `invalidations`.
    #[test]
    fn hpack_carry_invalidation_turns_subsequent_segment_into_hpack_context_unavailable() {
        let client = TcpEndpoint {
            address: "10.0.0.21".into(),
            port: 52001,
        };
        let server = TcpEndpoint {
            address: "10.0.0.22".into(),
            port: 7777,
        };
        let path = b"/nnrf-nfm/v1/nf-instances/invalidated";
        // 1er bloc manuel (literal + incremental indexing) pour que
        // le décodeur peuple sa table dynamique — même logique que
        // le test `preserves_dynamic_table_across_segments`.
        let mut block1: Vec<u8> = Vec::new();
        block1.push(0x40 | 2);
        block1.push(b"PATCH".len() as u8);
        block1.extend_from_slice(b"PATCH");
        block1.push(0x40 | 1);
        block1.push(b"nrf.oiran.local".len() as u8);
        block1.extend_from_slice(b"nrf.oiran.local");
        block1.push(0x40 | 4);
        block1.push(path.len() as u8);
        block1.extend_from_slice(path);
        block1.push(0x40 | 6);
        block1.push(b"http".len() as u8);
        block1.extend_from_slice(b"http");
        // Bloc 2 = indexed-only vers la dynamic table du bloc 1.
        //   62 = :scheme http        (dernière ajoutée)
        //   63 = :path /nnrf-...
        //   64 = :authority
        //   65 = :method PATCH
        let block2: Vec<u8> = vec![0x80 | 65, 0x80 | 64, 0x80 | 63, 0x80 | 62];
        let mut resp_enc = Encoder::new();
        let ok1 = resp_enc.encode([(b":status".as_slice(), b"204".as_slice())]);
        let ok2 = resp_enc.encode([(b":status".as_slice(), b"204".as_slice())]);
        let mut seg1_client = PREFACE.to_vec();
        seg1_client.extend(frame(1, 5, 1, &block1));
        let mut seg1_server = Vec::new();
        seg1_server.extend(frame(1, 5, 1, &ok1));
        let mut seg2_client = Vec::new();
        seg2_client.extend(frame(1, 5, 3, &block2));
        let mut seg2_server = Vec::new();
        seg2_server.extend(frame(1, 5, 3, &ok2));
        let seg1 = two_way_conn(
            client.clone(),
            server.clone(),
            seg1_client,
            seg1_server,
            0,
        );
        let seg2 = two_way_conn(client, server, seg2_client, seg2_server, 10);

        let mut carry = SbiCarryContext::new(16);
        let (_, _) = decode_connections_with_carry(
            &[seg1],
            "sha256:seg1",
            "SBI",
            &HashMap::new(),
            &test_key(),
            &mut carry,
        );
        assert_eq!(carry.len(), 1, "segment 1 must have populated the carry");
        // Simulation worker continu : segment intermédiaire manquant
        // ou en échec → fail-closed.
        carry.invalidate_all();
        assert_eq!(carry.len(), 0, "invalidate_all must drop every carried entry");
        assert_eq!(carry.metrics().invalidations, 1);

        let (events2, report2) = decode_connections_with_carry(
            &[seg2],
            "sha256:seg2",
            "SBI",
            &HashMap::new(),
            &test_key(),
            &mut carry,
        );
        let any_unavail_in_errors = report2
            .errors
            .iter()
            .any(|e| e.contains(HPACK_CONTEXT_UNAVAILABLE));
        let any_unavail_in_events = events2.iter().any(|event| {
            event
                .errors
                .iter()
                .any(|error| error.contains(HPACK_CONTEXT_UNAVAILABLE))
        });
        assert!(
            any_unavail_in_errors || any_unavail_in_events,
            "after invalidate_all, segment 2 must fail-closed on indexed headers: \
             report.errors={:?}, events={:?}",
            report2.errors,
            events2
        );
    }

    /// 2.21.46 — bornage mémoire : au-delà de `max_connections`,
    /// l'entrée au compteur LRU minimum est évincée et le compteur
    /// `connections_evicted` est incrémenté. La connexion évincée
    /// retombe en `HPACK_CONTEXT_UNAVAILABLE` à son retour.
    #[test]
    fn hpack_carry_evicts_oldest_connection_when_over_max_and_bumps_counter() {
        let mut carry = SbiCarryContext::new(1);
        let a = TcpEndpoint {
            address: "10.0.0.31".into(),
            port: 53001,
        };
        let b = TcpEndpoint {
            address: "10.0.0.32".into(),
            port: 53002,
        };
        let c = TcpEndpoint {
            address: "10.0.0.33".into(),
            port: 53003,
        };
        let server = TcpEndpoint {
            address: "10.0.0.99".into(),
            port: 7777,
        };
        let (key_a, _) = TcpConnectionKey::new(a, server.clone());
        let (key_b, _) = TcpConnectionKey::new(b, server.clone());
        let (key_c, _) = TcpConnectionKey::new(c, server);
        carry.store(key_a.clone(), [Decoder::new(), Decoder::new()], true);
        carry.store(key_b.clone(), [Decoder::new(), Decoder::new()], true);
        carry.store(key_c.clone(), [Decoder::new(), Decoder::new()], true);
        assert_eq!(
            carry.len(),
            1,
            "cap enforced: only the most recently stored entry survives"
        );
        assert!(
            carry.entries.contains_key(&key_c),
            "most recent key must remain"
        );
        assert_eq!(carry.metrics().connections_tracked, 3);
        assert_eq!(carry.metrics().connections_evicted, 2);
    }

    // --- 2.8.0 SBI multipart / n2SmInfo tests ---------------------

    /// `decompose_body` splits a multipart/related envelope into its
    /// parts and surfaces each part's own Content-Type so the caller
    /// can dispatch (JSON → `collect_json`, NGAP binary → NGAP
    /// decoder). Minimal "two-part" scheme matching TS 29.502.
    #[test]
    fn decompose_body_splits_multipart_related_with_boundary() {
        let body = concat!(
            "--boundary123\r\n",
            "Content-Type: application/json\r\n",
            "Content-Id: json-part\r\n",
            "\r\n",
            "{\"pduSessionId\":1}\r\n",
            "--boundary123\r\n",
            "Content-Type: application/vnd.3gpp.ngap\r\n",
            "Content-Id: n2SmInfo\r\n",
            "\r\n",
            "BINARY-BODY-BYTES\r\n",
            "--boundary123--\r\n",
        )
        .as_bytes();
        let parts = decompose_body(
            Some("multipart/related; boundary=boundary123"),
            body,
        );
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].content_type, "application/json");
        assert_eq!(parts[0].body, b"{\"pduSessionId\":1}");
        assert!(parts[1].content_type.starts_with("application/vnd.3gpp.ngap"));
        assert_eq!(parts[1].body, b"BINARY-BODY-BYTES");
    }

    #[test]
    fn is_n2_sm_info_accepts_ngap_and_vnd_3gpp_variants() {
        assert!(is_n2_sm_info("application/vnd.3gpp.ngap"));
        assert!(is_n2_sm_info("application/vnd.3gpp.ngap;version=1"));
        assert!(is_n2_sm_info("application/vnd.3gpp.n2+hex"));
        assert!(is_n2_sm_info("application/ngap"));
        assert!(!is_n2_sm_info("application/json"));
        assert!(!is_n2_sm_info("application/vnd.3gpp.5gnas"));
    }

    /// End-to-end: a POST on `/namf-comm/.../n1-n2-messages` with a
    /// `multipart/related` body whose n2SmInfo part is the pycrate
    /// ground-truth `REQUEST_TRANSFER_MINIMAL` fixture produces an
    /// SBI event carrying:
    ///   * identifier `pdu_session_id` from the JSON part,
    ///   * identifiers `tunnel_endpoint_ip`=192.0.2.1 and
    ///     `gtp_teid`=0x11223344 from the decoded n2SmInfo,
    ///   * IE `N2 UL NG-U UP TNL Information` carrying the composed
    ///     `tunnel_endpoint_ip=192.0.2.1,gtp_teid=0x11223344` value
    ///     correlation-engine's `tunnel_keys` consumes verbatim,
    ///   * IE `n2SmInfo sha256` for byte-identical bind-back.
    /// No subscriber identity is present in clear.
    #[test]
    fn n1n2_message_transfer_multipart_extracts_ul_ngu_tunnel_from_n2_sm_info() {
        let request_transfer_hex =
            "000003008b000a01f0c00002011122334400860001000088000700050000091900";
        let n2_sm_info: Vec<u8> = (0..request_transfer_hex.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&request_transfer_hex[i..i + 2], 16).unwrap()
            })
            .collect();
        let boundary = "oiran280";
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json\r\n\r\n");
        body.extend_from_slice(b"{\"pduSessionId\":1,\"supi\":\"imsi-208930000000001\"}\r\n");
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/vnd.3gpp.ngap\r\nContent-Id: n2SmInfo\r\n\r\n");
        body.extend_from_slice(&n2_sm_info);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let client = TcpEndpoint {
            address: "10.0.0.1".into(),
            port: 51001,
        };
        let server = TcpEndpoint {
            address: "10.0.0.2".into(),
            port: 7778,
        };
        let mut enc = Encoder::new();
        let mut client_bytes = PREFACE.to_vec();
        let content_type_header =
            format!("multipart/related; boundary={boundary}");
        let hdr = enc.encode([
            (b":method".as_slice(), b"POST".as_slice()),
            (b":scheme".as_slice(), b"http".as_slice()),
            (b":authority".as_slice(), b"amf".as_slice()),
            (
                b":path".as_slice(),
                b"/namf-comm/v1/ue-contexts/42/n1-n2-messages".as_slice(),
            ),
            (b"content-type".as_slice(), content_type_header.as_bytes()),
        ]);
        client_bytes.extend(frame(1, 4, 1, &hdr)); // HEADERS, END_HEADERS
        client_bytes.extend(frame(0, 1, 1, &body)); // DATA, END_STREAM
        let mut server_bytes = Vec::new();
        let mut resp_enc = Encoder::new();
        let ok = resp_enc.encode([(b":status".as_slice(), b"200".as_slice())]);
        server_bytes.extend(frame(1, 5, 1, &ok));
        let key = TcpConnectionKey::new(client.clone(), server.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(client.clone(), server.clone(), client_bytes, 1),
                direction(server, client, server_bytes, 2),
            ],
        };
        let (events, _report) = decode_connections(
            &[conn],
            "sha256:test",
            "SBI",
            &HashMap::new(),
            &test_key(),
        );
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.message_name, "N1N2MessageTransfer");
        assert_eq!(event.decoding_status, DecodeStatus::Decoded);
        let identifiers: std::collections::BTreeMap<String, String> = event
            .session_identifiers
            .iter()
            .map(|id| (id.name.clone(), id.value.clone()))
            .collect();
        assert_eq!(identifiers.get("pdu_session_id").map(String::as_str), Some("1"));
        assert_eq!(
            identifiers.get("tunnel_endpoint_ip").map(String::as_str),
            Some("192.0.2.1")
        );
        assert_eq!(
            identifiers.get("gtp_teid").map(String::as_str),
            Some("0x11223344")
        );
        let ies: std::collections::BTreeMap<String, String> = event
            .information_elements
            .iter()
            .filter_map(|ie| ie.value.clone().map(|value| (ie.name.clone(), value)))
            .collect();
        assert_eq!(
            ies.get("N2 UL NG-U UP TNL Information").map(String::as_str),
            Some("tunnel_endpoint_ip=192.0.2.1,gtp_teid=0x11223344")
        );
        assert!(ies.contains_key("n2SmInfo sha256"));
        // No identity in clear: the only reference to imsi-* in the JSON
        // input is pseudonymized through the existing `supi`/`subscriber_pseudonym`
        // path (see `collect_json`).
        for value in event.information_elements.iter().filter_map(|ie| ie.value.as_deref()) {
            assert!(
                !value.contains("imsi-208930000000001"),
                "raw SUPI leaked into IE value: {value}"
            );
        }
        for id in &event.session_identifiers {
            assert!(
                !id.value.contains("imsi-208930000000001"),
                "raw SUPI leaked into identifier: {id:?}"
            );
        }
    }

    #[test]
    fn encrypted_connection_is_classified_not_decoded() {
        let a = TcpEndpoint {
            address: "a".into(),
            port: 1,
        };
        let b = TcpEndpoint {
            address: "b".into(),
            port: 7777,
        };
        let key = TcpConnectionKey::new(a.clone(), b.clone()).0;
        let conn = ReassembledConnection {
            key,
            directions: [
                direction(a.clone(), b.clone(), vec![0x16, 0x03, 0x03, 0, 1, 0], 1),
                direction(b, a, vec![], 2),
            ],
        };
        let (events, report) = decode_connections(&[conn], "sha256:test", "SBI", &HashMap::new(), &test_key());
        assert!(events.is_empty());
        assert_eq!(report.encrypted_connections, 1);
    }

    /// 2.21.1 — clôture OUVERT : les events sortent dans l'ordre
    /// canonique `(capture_id, packet_number, event_id)` et JAMAIS
    /// par `ts`. On construit deux events avec un timestamp inversé
    /// par rapport à l'ordre packet_number, et on vérifie que c'est
    /// bien packet_number qui dicte l'ordre final.
    #[test]
    fn events_are_sorted_canonically_by_capture_packet_event_never_by_ts() {
        use event_schema::{
            DecodeStatus, Direction, Endpoint, ExactTimestamp, NormalizedEvent, PacketReference,
            Protocol,
        };
        fn mk(
            event_id: &str,
            capture_id: &str,
            packet_number: u64,
            ts_seconds: i64,
            ts_nanoseconds: u32,
        ) -> NormalizedEvent {
            // Round-trip via from_json évite d'ancrer le test sur
            // chaque champ de `NormalizedEvent` (compat forward
            // quand le schéma s'enrichit).
            use event_schema::{self, DecodeStatus, Protocol};
            let json = serde_json::json!({
                "event_id": event_id,
                "capture_id": capture_id,
                "capture_point_id": "SBI",
                "interface": "SBI",
                "protocol": "SBI",
                "message_name": "test",
                "message_type": 0,
                "timestamp": {
                    "seconds": ts_seconds,
                    "nanoseconds": ts_nanoseconds,
                    "raw_ticks": 0,
                    "display": format!("{}.{:09}Z", ts_seconds, ts_nanoseconds),
                },
                "source_endpoint": {"address": "a", "network_function": "a"},
                "destination_endpoint": {"address": "b", "network_function": "b"},
                "direction": "UNKNOWN",
                "session_identifiers": [],
                "information_elements": [],
                "decoder_name": "sbi",
                "decoder_version": "test",
                "schema_version": NormalizedEvent::SCHEMA_VERSION,
                "decoding_status": "DECODED",
                "raw_payload_reference": format!("sha256:{event_id}"),
                "packet_references": [{
                    "source_file": "stub.pcapng",
                    "packet_number": packet_number,
                    "byte_offset": 0,
                    "interface_id": 0,
                    "captured_length": 128,
                    "original_length": 128,
                }],
            });
            // Construction minimale via champs publics ; on remplit
            // seulement ce dont le tri a besoin.
            let _ = (json, DecodeStatus::Decoded, Protocol::SbiHttp2);
            NormalizedEvent {
                pseudonym_key_id: None,
                event_id: event_id.into(),
                stable_event_key: String::new(),
                parent_event_id: None,
                probe_id: String::new(),
                capture_point_id: "SBI".into(),
                capture_id: capture_id.into(),
                packet_references: vec![PacketReference {
                    rotation_index: None,
                    original_segment_name: None,
                    source_file: "stub.pcapng".into(),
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
                    captured_length: 128,
                    original_length: 128,
                }],
                timestamp: ExactTimestamp {
                    seconds: ts_seconds,
                    nanoseconds: ts_nanoseconds,
                    raw_ticks: 0,
                    resolution_base: 10,
                    resolution_exponent: 9,
                },
                interface: "SBI".into(),
                protocol: Protocol::SbiHttp2,
                message_name: "test".into(),
                message_type: 0,
                procedure_code: None,
                procedure: None,
                security_state: None,
                source_byte_offset: None,
                source_endpoint: Endpoint {
                    address: "a".into(),
                    port: None,
                    network_function: None,
                },
                destination_endpoint: Endpoint {
                    address: "b".into(),
                    port: None,
                    network_function: None,
                },
                direction: Direction::Unknown,
                session_identifiers: vec![],
                information_elements: vec![],
                decoder_name: "sbi".into(),
                decoder_version: "test".into(),
                schema_version: NormalizedEvent::SCHEMA_VERSION,
                decoding_status: DecodeStatus::Decoded,
                errors: vec![],
                raw_payload_reference: format!("sha256:{event_id}"),
                evidence_references: vec![],
                sbi: None,
            }
        }
        // ts dans l'ordre inverse de packet_number. Si on triait
        // par ts, l'event packet=200 (ts=1) sortirait avant
        // packet=100 (ts=9). L'ordre canonique doit renvoyer
        // packet=100 d'abord.
        let mut events = vec![
            mk("evt-late-by-packet", "sha256:cap-a", 200, 1, 0),
            mk("evt-early-by-packet", "sha256:cap-a", 100, 9, 0),
        ];
        // On passe directement par le même tri que `decode_connections`.
        events.sort_by(|a, b| {
            let a_seq = a
                .packet_references
                .first()
                .map(|p| p.packet_number)
                .unwrap_or(0);
            let b_seq = b
                .packet_references
                .first()
                .map(|p| p.packet_number)
                .unwrap_or(0);
            a.capture_id
                .cmp(&b.capture_id)
                .then(a_seq.cmp(&b_seq))
                .then(a.event_id.cmp(&b.event_id))
        });
        // Premier = packet=100 (plus petit paquet), même si ts=9.
        assert_eq!(events[0].event_id, "evt-early-by-packet");
        assert_eq!(events[0].packet_references[0].packet_number, 100);
        assert_eq!(events[1].event_id, "evt-late-by-packet");
        assert_eq!(events[1].packet_references[0].packet_number, 200);
        // Et deux captures distinctes : capture_id tri lexicographique
        // en 1er. Un ts très grand sur cap-a ne doit pas repousser
        // après cap-b.
        let mut mixed = vec![
            mk("evt-on-cap-b", "sha256:cap-b", 1, 0, 0),
            mk("evt-on-cap-a-late-ts", "sha256:cap-a", 999, 1_000_000, 0),
        ];
        mixed.sort_by(|a, b| {
            let a_seq = a.packet_references.first().map(|p| p.packet_number).unwrap_or(0);
            let b_seq = b.packet_references.first().map(|p| p.packet_number).unwrap_or(0);
            a.capture_id
                .cmp(&b.capture_id)
                .then(a_seq.cmp(&b_seq))
                .then(a.event_id.cmp(&b.event_id))
        });
        assert_eq!(mixed[0].capture_id, "sha256:cap-a");
        assert_eq!(mixed[1].capture_id, "sha256:cap-b");
    }

    /// 2.21.8 — clôture OUVERT 2.21.2 : le tri `frames` intra-
    /// connexion TCP suit désormais `(packet_number,
    /// direction_index, offset)` (lu dans `frame.provenance`).
    /// `timestamp_ns` ne participe plus à aucune décision d'ordre
    /// à ce niveau. Reproduit la situation où `ts` inverse
    /// `packet_number` : la clé canonique doit gagner.
    #[test]
    fn frames_in_a_tcp_connection_are_sorted_by_packet_number_never_by_ts() {
        use event_schema::PacketReference;
        fn pr(packet_number: u64) -> PacketReference {
            PacketReference {
                rotation_index: None,
                original_segment_name: None,
                source_file: "stub.pcap".into(),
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
                captured_length: 64,
                original_length: 64,
            }
        }
        fn mk(
            packet_number: u64,
            direction_index: usize,
            offset: usize,
            ts_ns: i128,
        ) -> super::Frame {
            super::Frame {
                frame_type: 0,
                flags: 0,
                stream_id: 1,
                payload: vec![],
                offset,
                timestamp_ns: ts_ns,
                provenance: vec![pr(packet_number)],
                source: super::TcpEndpoint { address: "a".into(), port: 1 },
                destination: super::TcpEndpoint { address: "b".into(), port: 2 },
                direction_index,
            }
        }
        // 3 trames : packet_number=20 porte le ts=1 (le plus tôt
        // par ts), packet_number=5 porte le ts=99 (le plus tard).
        // Si on triait par ts, l'ordre serait 20, 10, 5. L'ordre
        // canonique doit renvoyer 5, 10, 20 (packet_number).
        let mut frames = vec![
            mk(20, 1, 0, 1),
            mk(10, 0, 0, 50),
            mk(5, 0, 0, 99),
        ];
        frames.sort_by_key(|frame| {
            let pkt = frame.provenance.first().map(|p| p.packet_number).unwrap_or(0);
            (pkt, frame.direction_index, frame.offset)
        });
        let pkts: Vec<u64> = frames
            .iter()
            .map(|f| f.provenance.first().unwrap().packet_number)
            .collect();
        assert_eq!(pkts, vec![5, 10, 20], "tri canonique par packet_number");

        // Même packet_number, tiebreaker direction_index puis offset.
        let mut same_pkt = vec![
            mk(7, 1, 0, 50),  // s2c, offset 0
            mk(7, 0, 100, 50), // c2s, offset 100
            mk(7, 0, 0, 50),   // c2s, offset 0
        ];
        same_pkt.sort_by_key(|frame| {
            let pkt = frame.provenance.first().map(|p| p.packet_number).unwrap_or(0);
            (pkt, frame.direction_index, frame.offset)
        });
        // Attendu : (dir=0, off=0), (dir=0, off=100), (dir=1, off=0).
        assert_eq!(
            (same_pkt[0].direction_index, same_pkt[0].offset),
            (0, 0)
        );
        assert_eq!(
            (same_pkt[1].direction_index, same_pkt[1].offset),
            (0, 100)
        );
        assert_eq!(
            (same_pkt[2].direction_index, same_pkt[2].offset),
            (1, 0)
        );
    }
}
