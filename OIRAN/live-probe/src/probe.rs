//! 0.9.14 (Analyzer 2.67.31, lot 6a, cœur OIRAN-POLARIS #14 7646818032 ;
//! audit DEV 7646955672) — décodage d'un segment pcap par la SONDE autonome
//! `oiran-probe`, sans publication ni moteur de sessions : décodage
//! `oiran-decode`, agrégation keepalive puis GTP-U (les MÊMES agrégateurs que
//! la publication continue de l'Analyzer), tampon de sonde. Rend des lignes
//! JSONL, dans l'ordre de la publication continue : events individuels au fil
//! du décodage, puis agrégats GTP-U, puis agrégats keepalive.
//!
//! Ce chemin reprend les étapes de la publication continue
//! (`CaptureManager`, décodage d'un segment) sans la refactorer : l'égalité des
//! events est tenue par la garde `the_probe_emits_the_analyzer_events_6a`, pas
//! par construction (écart déclaré). Différences connues : pas de report HPACK
//! d'un segment SBI au suivant (table neuve par segment), pas de provenance
//! « segment d'origine » hors SCTP.

use std::collections::HashMap;
use std::path::Path;

use event_schema::{NormalizedEvent, Protocol, PseudonymKey};
use oiran_decode::{decode_capture_streaming, DecodeConfig};

use crate::n3_aggregate::N3FlowAggregator;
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

/// Décode `segment` et remet chaque ligne JSONL tamponnée à `sink`.
pub fn decode_segment_lines(
    segment: &ProbeSegment<'_>,
    key: &PseudonymKey,
    mut sink: impl FnMut(String) -> Result<(), String>,
) -> Result<ProbeSegmentReport, String> {
    if segment.probe_id.trim().is_empty() {
        return Err("PROBE_ID_MISSING".into());
    }
    let capture_id = format!("sha256:{}", sha256_hex_file(segment.path)?);
    let stamp = crate::capture_source::vprobe_stamp_for(Some(segment.probe_id));
    let config = DecodeConfig {
        probe_id: segment.probe_id.to_owned(),
        input: segment.path.to_path_buf(),
        capture_id,
        interface: segment.interface.to_owned(),
        endpoints: segment.endpoints.clone(),
        stable_source_file: segment.stable_source_file.to_owned(),
    };
    let aggregate_gtpu = aggregates_gtpu(segment.interface);
    let mut keepalive = KeepaliveAggregator::default();
    let mut gtpu = N3FlowAggregator::default();
    let mut report = ProbeSegmentReport::default();
    decode_capture_streaming(&config, key, |mut event: NormalizedEvent| {
        if let Some((name, rotation)) = segment.original_segment {
            for packet in &mut event.packet_references {
                if let Some(provenance) = &mut packet.sctp_association {
                    let provenance = std::sync::Arc::make_mut(provenance);
                    provenance.original_segment_name = Some(name.to_owned());
                    provenance.rotation_index = Some(rotation);
                }
            }
        }
        let event = match keepalive.observe(event)? {
            None => return Ok(()),
            Some(event) => event,
        };
        if aggregate_gtpu && event.protocol == Protocol::Gtpu {
            return gtpu.observe(event);
        }
        report.individual_events += 1;
        report.lines += 1;
        sink(stamped_event_line(&event, &stamp)?)
    })?;
    let gtpu_aggregates = if aggregate_gtpu { gtpu.finish() } else { Vec::new() };
    for event in gtpu_aggregates.into_iter().chain(keepalive.finish()) {
        report.aggregates += 1;
        report.lines += 1;
        sink(stamped_event_line(&event, &stamp)?)?;
    }
    Ok(report)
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

/// Les segments de l'anneau sous `dir`, rangés par `(run, seq)` ; un nom non
/// reconnu ou un plan inconnu est ignoré (jamais décodé à l'aveugle).
pub fn ring_files(dir: &Path) -> Result<Vec<RingFile>, String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| error.to_string())? {
        let path = entry.map_err(|error| error.to_string())?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()).map(str::to_owned) else { continue };
        let Some((run, seq)) = crate::parse_ring_filename(&name) else { continue };
        let Some(plane) = name.split('_').next() else { continue };
        let Some(interface) = crate::canonical_interface_for_plane(plane) else { continue };
        files.push(RingFile { path, interface, run, seq });
    }
    files.sort_by(|left, right| (&left.run, left.seq, left.interface).cmp(&(&right.run, right.seq, right.interface)));
    Ok(files)
}
