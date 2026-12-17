//! 0.9.14 (Analyzer 2.67.31, lot 6a, cœur OIRAN-POLARIS #14 7646818032 ;
//! audit DEV 7646955672) — décodage d'un segment pcap par la SONDE autonome
//! `oiran-probe`, sans publication ni moteur de sessions : décodage
//! `oiran-decode`, agrégation keepalive puis GTP-U (les MÊMES agrégateurs que
//! la publication continue de l'Analyzer), tampon de sonde. Rend des lignes
//! JSONL, dans l'ordre de la publication continue : events individuels au fil
//! du décodage, puis agrégats GTP-U, puis agrégats keepalive.
//!
//! 0.9.16 (Analyzer 2.67.33, lot 6a.2, cœur #14 7647296075) — UNE SEULE
//! fonction, `decode_segment_stamped`, appelée par la publication continue de
//! l'Analyzer ET par la sonde : l'égalité des events tient par construction
//! (le doublon de 6a est supprimé), la garde reste.

use std::collections::HashMap;
use std::path::Path;

use event_schema::{NormalizedEvent, ProbeStamp, Protocol, PseudonymKey};
use oiran_decode::{decode_capture_streaming_with_sbi_carry, DecodeConfig, DecodeReport, SbiCarryContext};

use crate::n3_aggregate::N3FlowAggregator;
use crate::nrf_heartbeat::{NrfHeartbeatAggregator, NRF_HEARTBEAT_AGGREGATED};
use crate::{sha256_hex_file, stamped_event_line, KeepaliveAggregator};

/// Un segment à décoder par la sonde.
pub struct ProbeSegment<'a> {
    pub path: &'a Path,
    /// Plan de capture (`N2`, `N3`, `N4`, `SBI`…).
    pub interface: &'a str,
    pub endpoints: &'a HashMap<String, String>,
    /// Sonde d'ingestion : tampon de sérialisation ET portée des ID
    /// (`DecodeConfig.probe_id`, 2.67.30).
    pub probe_id: &'a str,
    /// Nom du segment dumpcap d'origine, pour `stable_event_key`.
    pub stable_source_file: &'a str,
    /// `(nom, rotation)` du segment dumpcap, posés sur la provenance SCTP
    /// (ordre d'anneau, 2.67.22).
    pub original_segment: Option<(&'a str, u64)>,
}

/// Bilan du décodage d'un segment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProbeSegmentReport {
    pub lines: usize,
    pub individual_events: usize,
    pub aggregates: usize,
}

/// Les plans GTP-U agrégés par flux, comme la publication continue (2.11.5).
pub fn aggregates_gtpu(interface: &str) -> bool {
    matches!(interface, "N3" | "S1-U" | "S5-U")
}

/// 0.9.16 (lot 6a.2) — décodage d'un segment, commun à la publication
/// continue et à la sonde.
pub struct SegmentDecode<'a> {
    pub config: &'a DecodeConfig,
    pub stamp: &'a ProbeStamp,
    /// Agrégation par flux des plans GTP-U (`aggregates_gtpu`).
    pub aggregate_gtpu: bool,
    /// `(nom, rotation)` du segment dumpcap d'origine, posés sur la
    /// provenance SCTP des events.
    pub original_segment: Option<(&'a str, u64)>,
}

/// Comptes d'un segment décodé.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SegmentCounts {
    pub individual_events: usize,
    pub aggregates: usize,
}

/// 0.9.16 (lot 6a.2) — LA fonction « segment → lignes tamponnées » : décodage
/// (avec le report HPACK SBI fourni par l'appelant, ou une table neuve),
/// agrégation keepalive puis GTP-U, tampon de sonde. Les events individuels
/// sortent au fil du décodage ; les agrégats GTP-U puis keepalive seulement si
/// le décodage a réussi (en cas d'erreur, l'appelant écarte ce qu'il a reçu).
/// Le rapport rendu compte `events` = individuels + agrégats.
pub fn decode_segment_stamped(
    segment: &SegmentDecode<'_>,
    key: &PseudonymKey,
    sbi_carry: Option<&mut SbiCarryContext>,
    mut sink: impl FnMut(String) -> Result<(), String>,
) -> Result<(DecodeReport, SegmentCounts), String> {
    let mut keepalive = KeepaliveAggregator::default();
    let mut gtpu = N3FlowAggregator::default();
    let mut nrf = NrfHeartbeatAggregator::default();
    let mut counts = SegmentCounts::default();
    let mut report = decode_capture_streaming_with_sbi_carry(segment.config, key, sbi_carry, |mut event: NormalizedEvent| {
        if let Some((name, rotation)) = segment.original_segment {
            for packet in &mut event.packet_references {
                if let Some(provenance) = &mut packet.sctp_association {
                    let provenance = std::sync::Arc::make_mut(provenance);
                    provenance.original_segment_name = Some(event_schema::intern(name));
                    provenance.rotation_index = Some(rotation);
                } else {
                    // 0.9.16 (lot 6a.2) — et pour TOUS les events : le central
                    // applique l'ordre d'anneau aux events reçus de la sonde.
                    // 0.4.1 (Analyzer 2.67.47, cœur 7656910215) — seulement
                    // quand la provenance SCTP ne la porte pas déjà :
                    // `ring_position` lit la SCTP d'abord ; la porter deux fois
                    // coûtait +7,2 % au pic de publication (bissection 7656726592).
                    packet.original_segment_name = Some(name.to_owned());
                    packet.rotation_index = Some(rotation);
                }
            }
        }
        let event = match keepalive.observe(event)? {
            None => return Ok(()),
            Some(event) => event,
        };
        if segment.aggregate_gtpu && event.protocol == Protocol::Gtpu {
            return gtpu.observe(event);
        }
        // 0.4.4 (Analyzer 2.67.67a) — battements NRF, par suite de contenu
        // identique (`nrf_heartbeat`).
        for event in nrf.observe(event) {
            count_nrf_output(&event, &mut counts);
            sink(stamped_event_line(&event, segment.stamp)?)?;
        }
        Ok(())
    })?;
    let gtpu_aggregates = if segment.aggregate_gtpu { gtpu.finish() } else { Vec::new() };
    for event in gtpu_aggregates.into_iter().chain(keepalive.finish()) {
        counts.aggregates += 1;
        sink(stamped_event_line(&event, segment.stamp)?)?;
    }
    for event in nrf.finish() {
        count_nrf_output(&event, &mut counts);
        sink(stamped_event_line(&event, segment.stamp)?)?;
    }
    report.events = counts.individual_events + counts.aggregates;
    Ok((report, counts))
}

/// Un représentant de battements NRF compte comme agrégat ; un event rendu
/// tel quel par l'agrégateur, comme individuel.
fn count_nrf_output(event: &NormalizedEvent, counts: &mut SegmentCounts) {
    if event.message_name == NRF_HEARTBEAT_AGGREGATED {
        counts.aggregates += 1;
    } else {
        counts.individual_events += 1;
    }
}

/// Décode `segment` et remet chaque ligne JSONL tamponnée à `sink`.
pub fn decode_segment_lines(
    segment: &ProbeSegment<'_>,
    key: &PseudonymKey,
    sink: impl FnMut(String) -> Result<(), String>,
) -> Result<ProbeSegmentReport, String> {
    decode_segment_lines_with_carry(segment, key, None, sink)
}

/// 0.9.16 (lot 6a.2) — idem, avec le report HPACK SBI de la sonde.
pub fn decode_segment_lines_with_carry(
    segment: &ProbeSegment<'_>,
    key: &PseudonymKey,
    sbi_carry: Option<&mut SbiCarryContext>,
    sink: impl FnMut(String) -> Result<(), String>,
) -> Result<ProbeSegmentReport, String> {
    if segment.probe_id.trim().is_empty() {
        return Err("PROBE_ID_MISSING".into());
    }
    let capture_id = format!("sha256:{}", sha256_hex_file(segment.path)?);
    let stamp = crate::segment::vprobe_stamp_for(Some(segment.probe_id));
    let config = DecodeConfig {
        probe_id: segment.probe_id.to_owned(),
        input: segment.path.to_path_buf(),
        capture_id,
        interface: segment.interface.to_owned(),
        endpoints: segment.endpoints.clone(),
        stable_source_file: segment.stable_source_file.to_owned(),
    };
    let decode = SegmentDecode {
        config: &config,
        stamp: &stamp,
        aggregate_gtpu: aggregates_gtpu(segment.interface),
        original_segment: segment.original_segment,
    };
    let (_, counts) = decode_segment_stamped(&decode, key, sbi_carry, sink)?;
    Ok(ProbeSegmentReport {
        lines: counts.individual_events + counts.aggregates,
        individual_events: counts.individual_events,
        aggregates: counts.aggregates,
    })
}

/// Un segment de l'anneau dumpcap local, reconnu par son nom
/// (`{plan}_{run}_{seq}_{horodatage}.pcapng`, `parse_ring_filename`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RingFile {
    pub path: std::path::PathBuf,
    pub interface: &'static str,
    pub run: String,
    pub seq: u64,
}

/// 0.4.3 (Analyzer 2.67.63, cœur OIRAN-POLARIS #14 7699655790) — les plans où
/// se lisent les clés de session du NAS (K_SEAF sur le SBI, K_ASME sur le S6a),
/// décodés avant les autres comme par la publication continue du central.
fn carries_nas_keys(interface: &str) -> bool {
    matches!(interface, "SBI" | "S6a")
}

/// Les segments de l'anneau sous `dir`, rangés par `(run, seq)`, puis les plans
/// qui portent les clés NAS d'abord (`carries_nas_keys`) ; un nom non
/// reconnu ou un plan inconnu est ignoré (jamais décodé à l'aveugle).
pub fn ring_files(dir: &Path) -> Result<Vec<RingFile>, String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| error.to_string())? {
        let path = entry.map_err(|error| error.to_string())?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()).map(str::to_owned) else { continue };
        let Some((run, seq)) = crate::segment::parse_ring_filename(&name) else { continue };
        let Some(plane) = name.split('_').next() else { continue };
        let Some(interface) = crate::segment::canonical_interface_for_plane(plane) else { continue };
        files.push(RingFile { path, interface, run, seq });
    }
    files.sort_by(|left, right| {
        (&left.run, left.seq, !carries_nas_keys(left.interface), left.interface)
            .cmp(&(&right.run, right.seq, !carries_nas_keys(right.interface), right.interface))
    });
    Ok(files)
}

/// 0.9.16 (lot 6a.2, cœur OIRAN-POLARIS #14 7647296075) — décodeur de la sonde
/// avec le report HPACK SBI d'un segment de l'anneau au suivant, même règle que
/// la publication continue (2.21.53 / 2.21.58) : la table dynamique d'une
/// interface SBI passe au segment suivant seulement s'il est CONTIGU dans
/// l'anneau (même run, `seq` + 1) ; sinon, ou après un échec de décodage, elle
/// est remise à zéro. Les autres plans décodent sans report.
///
/// 0.4.3 (Analyzer 2.67.63, cœur OIRAN-POLARIS #14 7699655790) — une portée NAS
/// par décodeur (`oiran_decode::nas_service_scope`), commune à ses plans et à
/// ses segments, comme celle d'un worker continu du central : la K_SEAF lue
/// dans un segment SBI sert au NAS d'un segment N2, et le contexte d'un UE
/// survit à une rotation. Jusque-là chaque segment avait sa portée, purgée à la
/// fin de son décodage. Les clés restent en mémoire de ce processus : un
/// redémarrage de la sonde les perd.
pub struct ProbeDecoder {
    carries: HashMap<String, SbiCarryContext>,
    last_positions: HashMap<String, (String, u64)>,
    nas_scope: String,
}

impl Default for ProbeDecoder {
    fn default() -> Self {
        // Deux décodeurs d'un même processus ne partagent jamais de contexte.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self { carries: HashMap::new(), last_positions: HashMap::new(), nas_scope: format!("probe-ring-{number}") }
    }
}

impl ProbeDecoder {
    pub fn decode_ring_file(
        &mut self,
        file: &RingFile,
        endpoints: &HashMap<String, String>,
        probe_id: &str,
        key: &PseudonymKey,
        sink: impl FnMut(String) -> Result<(), String>,
    ) -> Result<ProbeSegmentReport, String> {
        let _nas_scope = oiran_decode::nas_service_scope(&self.nas_scope);
        let name = file.path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        let segment = ProbeSegment {
            path: &file.path,
            interface: file.interface,
            endpoints,
            probe_id,
            stable_source_file: &name,
            original_segment: Some((&name, file.seq)),
        };
        if file.interface != "SBI" {
            return decode_segment_lines_with_carry(&segment, key, None, sink);
        }
        let position = (file.run.clone(), file.seq);
        let contiguous = crate::segment::hpack_carry_is_contiguous(self.last_positions.get(file.interface), &position);
        let carry = self
            .carries
            .entry(file.interface.to_owned())
            .or_insert_with(|| SbiCarryContext::new(oiran_decode::DEFAULT_HPACK_CARRY_MAX_CONNECTIONS));
        if !contiguous {
            carry.invalidate_all();
        }
        match decode_segment_lines_with_carry(&segment, key, Some(carry), sink) {
            Ok(report) => {
                self.last_positions.insert(file.interface.to_owned(), position);
                Ok(report)
            }
            Err(error) => {
                carry.invalidate_all();
                self.last_positions.remove(file.interface);
                Err(error)
            }
        }
    }
}
