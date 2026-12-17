//! 0.4.4 (Analyzer 2.67.67a, cœur OIRAN-POLARIS #16 7756631733) — battements
//! NRF `UpdateNFInstance` agrégés par la fonction commune « segment → lignes »
//! (`decode_segment_lines`, celle de la sonde et de la publication continue),
//! sur un vrai pcap HTTP/2 (`fixtures/nrf_heartbeat/SBI.pcap`, écrit par
//! `generate.py` de ce répertoire, adresses RFC 5737).
//!
//! Fixture : trois NF, chacune un `RegisterNFInstance` puis 20 battements ;
//! NF 1 : le 5e reçoit 500 ; NF 2 : le 9e passe `nfStatus` à SUSPENDED ;
//! NF 3 : 20 battements identiques sur deux connexions TCP.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use event_schema::PseudonymKey;
use oiran_decode::{decode_capture_streaming, DecodeConfig};
use oiran_probe::nrf_heartbeat::{nrf_heartbeat_occurrences, NRF_HEARTBEAT_AGGREGATED, NRF_HEARTBEAT_OPERATION};
use oiran_probe::probe::{decode_segment_lines, ProbeSegment};
use oiran_probe::{sha256_hex_file, stamped_event_line};

const PROBE: &str = "oiran-vprobe-test";

fn fixture() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nrf_heartbeat/SBI.pcap"))
}

fn key() -> PseudonymKey {
    PseudonymKey::from_bytes([0x5a; 32])
}

/// Lignes de la sonde (agrégation comprise).
fn probe_lines(endpoints: &HashMap<String, String>) -> Vec<String> {
    let mut lines = Vec::new();
    let segment = ProbeSegment {
        path: fixture(),
        interface: "SBI",
        endpoints,
        probe_id: PROBE,
        stable_source_file: "SBI.pcap",
        original_segment: None,
    };
    decode_segment_lines(&segment, &key(), |line| {
        lines.push(line);
        Ok(())
    })
    .unwrap();
    lines
}

/// Lignes du décodeur seul, sans aucune agrégation, même tampon.
fn raw_lines(endpoints: &HashMap<String, String>) -> Vec<String> {
    raw_decode(endpoints).1
}

fn raw_decode(endpoints: &HashMap<String, String>) -> (Vec<event_schema::NormalizedEvent>, Vec<String>) {
    let config = DecodeConfig {
        probe_id: PROBE.into(),
        input: fixture().to_path_buf(),
        capture_id: format!("sha256:{}", sha256_hex_file(fixture()).unwrap()),
        interface: "SBI".into(),
        endpoints: endpoints.clone(),
        stable_source_file: "SBI.pcap".into(),
    };
    let stamp = oiran_probe::vprobe_stamp_for(Some(PROBE));
    let (mut events, mut lines) = (Vec::new(), Vec::new());
    decode_capture_streaming(&config, &key(), |event| {
        lines.push(stamped_event_line(&event, &stamp)?);
        events.push(event);
        Ok(())
    })
    .unwrap();
    (events, lines)
}

/// Vue d'une ligne publiée.
struct Line {
    json: serde_json::Value,
}

impl Line {
    fn str(&self, field: &str) -> &str {
        self.json[field].as_str().unwrap_or_default()
    }
    fn message_name(&self) -> &str {
        self.str("message_name")
    }
    fn event_id(&self) -> &str {
        self.str("event_id")
    }
    fn source(&self) -> &str {
        self.json["source_endpoint"]["address"].as_str().unwrap()
    }
    fn raw_payload_reference(&self) -> &str {
        self.str("raw_payload_reference")
    }
    fn ies(&self) -> &Vec<serde_json::Value> {
        self.json["information_elements"].as_array().unwrap()
    }
    fn ie(&self, name: &str) -> Option<&str> {
        self.ies().iter().find(|element| element["name"] == name).and_then(|element| element["value"].as_str())
    }
    fn packets(&self) -> &Vec<serde_json::Value> {
        self.json["packet_references"].as_array().unwrap()
    }
    /// `nrf_heartbeat_occurrences`, lu sur la ligne publiée.
    fn occurrences(&self) -> u64 {
        match self.message_name() {
            NRF_HEARTBEAT_OPERATION => 1,
            NRF_HEARTBEAT_AGGREGATED => self.ie("aggregate_message_count").unwrap().parse().unwrap(),
            _ => 0,
        }
    }
}

fn event(line: &str) -> Line {
    Line { json: serde_json::from_str(line).unwrap() }
}

/// Le représentant ramené à un `NormalizedEvent` (nom et IE) pour
/// `nrf_heartbeat_occurrences`, la fonction publique de comptage.
fn raw_typed_event(line: &Line) -> event_schema::NormalizedEvent {
    let (mut events, _) = raw_decode(&HashMap::new());
    let mut event = events.remove(0);
    event.message_name = line.message_name().to_owned();
    event.information_elements = line
        .ies()
        .iter()
        .map(|element| event_schema::InformationElement {
            id: None,
            name: element["name"].as_str().unwrap().to_owned(),
            length: 0,
            value: element["value"].as_str().map(str::to_owned),
            raw_sha256: None,
            status: event_schema::DecodeStatus::Decoded,
        })
        .collect();
    event
}

#[test]
fn nrf_heartbeats_are_aggregated_without_losing_a_changed_patch_2_67_67a() {
    let endpoints = HashMap::new();
    let raw = raw_lines(&endpoints);
    let probe = probe_lines(&endpoints);
    let raw_events: Vec<_> = raw.iter().map(|line| event(line)).collect();
    let probe_events: Vec<_> = probe.iter().map(|line| event(line)).collect();
    let raw_beats = raw_events.iter().filter(|event| event.message_name() == NRF_HEARTBEAT_OPERATION).count();
    assert_eq!(raw_beats, 60, "la fixture porte 60 battements");
    assert_eq!(raw_events.len(), 63);

    // 1. Le nombre d'occurrences agrégées égale le nombre de battements bruts.
    let occurrences: u64 = probe_events.iter().map(Line::occurrences).sum();
    assert_eq!(occurrences, raw_beats as u64);

    // 2. Suites par NF, dans l'ordre : un PATCH au contenu changé (statut 500,
    // corps SUSPENDED) n'est fusionné avec aucun autre et sort tel quel.
    let mut runs: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
    for event in &probe_events {
        if event.message_name() != NRF_HEARTBEAT_OPERATION && event.message_name() != NRF_HEARTBEAT_AGGREGATED {
            continue;
        }
        let status = event.ie("HTTP status").unwrap().to_owned();
        runs.entry(event.source().to_owned()).or_default().push((status, event.occurrences()));
    }
    let run = |status: &str, count: u64| (status.to_owned(), count);
    assert_eq!(runs["192.0.2.11"], vec![run("204", 4), run("500", 1), run("204", 15)]);
    assert_eq!(runs["192.0.2.12"], vec![run("204", 8), run("204", 1), run("204", 11)]);
    assert_eq!(runs["192.0.2.13"], vec![run("204", 20)], "deux connexions, une seule suite");
    assert_eq!(probe_events.len(), 3 + 7);

    // 3. Les PATCH changés et tout ce qui n'est pas un battement sortent à
    // l'octet comme sans agrégation.
    let raw_set: std::collections::HashSet<&String> = raw.iter().collect();
    let untouched: Vec<&String> =
        probe.iter().filter(|line| event(line).message_name() != NRF_HEARTBEAT_AGGREGATED).collect();
    assert_eq!(untouched.len(), 5, "3 RegisterNFInstance + 2 PATCH changés");
    assert!(untouched.iter().all(|line| raw_set.contains(line)));
    let suspended = probe_events
        .iter()
        .find(|event| event.source() == "192.0.2.12" && event.message_name() == NRF_HEARTBEAT_OPERATION)
        .unwrap();
    let registered_body = probe_events
        .iter()
        .find(|event| event.source() == "192.0.2.12" && event.message_name() == NRF_HEARTBEAT_AGGREGATED)
        .unwrap();
    assert!(!registered_body.raw_payload_reference().contains(suspended.raw_payload_reference()));

    // 4. Un représentant garde le contenu de sa suite (IE, corps par son
    // SHA-256), son premier et son dernier paquet, et un ID déterministe
    // unique.
    for aggregate in probe_events.iter().filter(|event| event.message_name() == NRF_HEARTBEAT_AGGREGATED) {
        let first = raw_events.iter().find(|event| Some(event.event_id()) == aggregate.ie("aggregate_first_event_id")).unwrap();
        let last = raw_events.iter().find(|event| Some(event.event_id()) == aggregate.ie("aggregate_last_event_id")).unwrap();
        assert!(aggregate.raw_payload_reference().contains(first.raw_payload_reference()));
        assert_eq!(first.raw_payload_reference(), last.raw_payload_reference());
        let kept: Vec<_> = first.ies().iter().filter(|element| element["name"] != "HTTP/2 stream ID").collect();
        assert!(kept.iter().all(|element| aggregate.ies().contains(element)));
        assert_eq!(aggregate.packets().first(), first.packets().first());
        assert_eq!(aggregate.packets().last(), last.packets().last());
        assert_eq!(aggregate.json["timestamp"], first.json["timestamp"]);
        assert!(raw_events.iter().all(|event| event.event_id() != aggregate.event_id()));
        assert_eq!(aggregate.occurrences(), nrf_heartbeat_occurrences(&raw_typed_event(aggregate)));
    }
    let ids: std::collections::HashSet<_> = probe_events.iter().map(Line::event_id).collect();
    assert_eq!(ids.len(), probe_events.len());

    // 5. Déterministe : deux décodages, mêmes lignes.
    assert_eq!(probe, probe_lines(&endpoints));
}

/// Un PATCH partiel ou en erreur n'est jamais agrégé ; au-delà du plafond de
/// NF suivies, les battements sortent tels quels.
#[test]
fn partial_patches_and_the_run_ceiling_pass_through_2_67_67a() {
    use oiran_probe::nrf_heartbeat::{NrfHeartbeatAggregator, MAX_NRF_HEARTBEAT_RUNS};
    let endpoints = HashMap::new();
    let (raw, _) = raw_decode(&endpoints);
    let beat = raw.iter().find(|event| event.message_name == NRF_HEARTBEAT_OPERATION).unwrap().clone();

    let mut aggregator = NrfHeartbeatAggregator::default();
    let mut out = Vec::new();
    for index in 0..3 {
        let mut partial = beat.clone();
        partial.event_id = format!("partial-{index}");
        partial.decoding_status = event_schema::DecodeStatus::Partial;
        out.extend(aggregator.observe(partial));
        let mut failed = beat.clone();
        failed.event_id = format!("failed-{index}");
        failed.errors.push("HTTP/2 transaction is incomplete or partially decoded".into());
        out.extend(aggregator.observe(failed));
    }
    assert_eq!(out.len(), 6, "rendus aussitôt, tels quels");
    assert!(aggregator.finish().is_empty());

    let mut aggregator = NrfHeartbeatAggregator::default();
    let mut passed = 0;
    for index in 0..=MAX_NRF_HEARTBEAT_RUNS {
        let mut beat = beat.clone();
        beat.event_id = format!("nf-{index}");
        beat.source_endpoint.address = format!("nf-{index}");
        passed += aggregator.observe(beat).len();
    }
    assert_eq!(passed, 1, "la NF de trop sort telle quelle");
    assert_eq!(aggregator.finish().len(), MAX_NRF_HEARTBEAT_RUNS);
}
