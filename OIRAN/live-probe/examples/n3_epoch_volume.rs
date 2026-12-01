//! M3-A (ordre #13 7328131233) — volume d'une époque N3 en ligne : octets du
//! pcapng et des événements, par la voie réelle (`InlineN3`, `write_epoch`).
//!
//! Hors service : trafic fabriqué, adresses de test, clé fixe, aucune socket.
//! Un facteur varie à la fois ; le dernier cas est borné par les plafonds.
//! Donne des coefficients, pas le volume du lab.
//!
//! Usage : `n3_epoch_volume <répertoire vide, privé>`. Une ligne JSON par cas.
//! Chaque cas écrit dans son sous-répertoire et l'efface. Refuse un disque à
//! moins de 22 Go libres.

use event_schema::{ProbeStamp, PseudonymKey};
use live_probe::n3_epoch::EpochConfig;
use live_probe::n3_epoch_store::{events_path, write_epoch, EpochOutcome};
use live_probe::n3_inline::{InlineN3, InlineN3Config, InlineN3Limits};
use live_probe::packet_source::SourcePacket;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::path::Path;

const MIN_FREE_BYTES: u64 = 22_000_000_000;
/// 2026-12-01T16:35:00Z, minute pleine.
const START_SECONDS: i128 = 1_796_142_900;

#[derive(Clone, Copy)]
struct Case {
    factor: &'static str,
    /// Tunnels montants, un TEID chacun.
    tunnels: u32,
    /// Destinations internes, réparties sur les tunnels.
    destinations: u32,
    packets_per_tunnel: u32,
    /// Messages SIP, un dialogue chacun.
    sip: u32,
    /// Flux RTP ; chacun est annoncé par un INVITE de plus.
    rtp: u32,
    packets_per_rtp: u32,
}

const BASE: Case = Case {
    factor: "base",
    tunnels: 10,
    destinations: 1,
    packets_per_tunnel: 10,
    sip: 0,
    rtp: 0,
    packets_per_rtp: 10,
};

fn cases() -> Vec<Case> {
    let mut cases = vec![BASE];
    for tunnels in [1, 100, 1_000, 4_096] {
        cases.push(Case {
            factor: "tunnels",
            tunnels,
            ..BASE
        });
    }
    for destinations in [10, 100] {
        cases.push(Case {
            factor: "destinations",
            destinations,
            ..BASE
        });
    }
    for packets_per_tunnel in [1, 100, 1_000] {
        cases.push(Case {
            factor: "packets_per_tunnel",
            packets_per_tunnel,
            ..BASE
        });
    }
    for sip in [1, 10, 100, 1_000] {
        cases.push(Case {
            factor: "sip",
            sip,
            ..BASE
        });
    }
    for rtp in [1, 10, 100, 1_000] {
        cases.push(Case {
            factor: "rtp",
            rtp,
            ..BASE
        });
    }
    for packets_per_rtp in [100, 1_000] {
        cases.push(Case {
            factor: "packets_per_rtp",
            rtp: 10,
            packets_per_rtp,
            ..BASE
        });
    }
    // Un cas maximal : plafonds de flux, de flux RTP et d'événements.
    cases.push(Case {
        factor: "maximum",
        tunnels: 4_096,
        packets_per_tunnel: 2,
        sip: 12_288,
        rtp: 4_096,
        packets_per_rtp: 2,
        ..BASE
    });
    cases
}

/// G-PDU portant un datagramme UDP.
fn frame(teid: u32, from: ([u8; 4], u16), to: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let udp = |source: u16, target: u16, payload: &[u8]| {
        let mut bytes = Vec::with_capacity(payload.len() + 8);
        bytes.extend_from_slice(&source.to_be_bytes());
        bytes.extend_from_slice(&target.to_be_bytes());
        bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(payload);
        bytes
    };
    let ipv4 = |source: [u8; 4], target: [u8; 4], payload: &[u8]| {
        let mut bytes = vec![0x45, 0];
        bytes.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        bytes.extend_from_slice(&source);
        bytes.extend_from_slice(&target);
        bytes.extend_from_slice(payload);
        bytes
    };
    let inner = ipv4(from.0, to.0, &udp(from.1, to.1, payload));
    let mut gtpu = vec![0x30, 255];
    gtpu.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    gtpu.extend_from_slice(&teid.to_be_bytes());
    gtpu.extend_from_slice(&inner);
    let outer = ipv4([198, 18, 0, 1], [198, 18, 0, 2], &udp(2_152, 2_152, &gtpu));
    let mut bytes = vec![0; 12];
    bytes.extend_from_slice(&[0x08, 0x00]);
    bytes.extend_from_slice(&outer);
    bytes
}

/// Point de média et port SDP d'un flux RTP.
fn rtp_point(flow: u32) -> ([u8; 4], u16) {
    let [_, _, high, low] = flow.to_be_bytes();
    ([198, 19, high, low], 40_000)
}

fn invite(dialogue: u32, media: ([u8; 4], u16)) -> Vec<u8> {
    let [a, b, c, d] = media.0;
    let port = media.1;
    let sdp = format!(
        "v=0\r\no=- {dialogue} 1 IN IP4 {a}.{b}.{c}.{d}\r\ns=-\r\nc=IN IP4 {a}.{b}.{c}.{d}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    );
    let text = format!(
        "INVITE sip:callee@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {a}.{b}.{c}.{d}:5060;branch=z9hG4bK{dialogue}\r\nMax-Forwards: 70\r\nFrom: <sip:caller@example.invalid>;tag=t{dialogue}\r\nTo: <sip:callee@example.invalid>\r\nCall-ID: m3a-{dialogue}@example.invalid\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    );
    let proxy = ([198, 18, 1, 1], 5_060);
    frame(1, (media.0, 5_060), proxy, text.as_bytes())
}

fn frames(case: &Case) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    // Annonces d'abord : un flux RTP se lit après son SDP.
    for flow in 0..case.rtp {
        frames.push(invite(1_000_000 + flow, rtp_point(flow)));
    }
    for dialogue in 0..case.sip {
        frames.push(invite(dialogue, ([198, 19, 250, 1], 30_000)));
    }
    for packet in 0..case.packets_per_tunnel {
        for tunnel in 0..case.tunnels {
            let [_, _, high, low] = tunnel.to_be_bytes();
            let target = (packet * case.tunnels + tunnel) % case.destinations;
            let target = [198, 18, 2, target as u8];
            let ue = ([198, 19, 100 + high, low], 10_000);
            frames.push(frame(0x1000 + tunnel, ue, (target, 20_000), &[0x55; 100]));
        }
    }
    for packet in 0..case.packets_per_rtp {
        for flow in 0..case.rtp {
            let mut payload = vec![0x80, 0x00];
            payload.extend_from_slice(&(packet as u16).to_be_bytes());
            payload.extend_from_slice(&(packet * 160).to_be_bytes());
            payload.extend_from_slice(&(0x1111_0000 + flow).to_be_bytes());
            payload.extend_from_slice(&[0x55; 160]);
            let peer = ([198, 18, 1, 2], 50_000);
            frames.push(frame(1, rtp_point(flow), peer, &payload));
        }
    }
    frames
}

fn run(case: &Case, directory: &Path) -> Result<serde_json::Value, String> {
    let config = InlineN3Config {
        probe_id: "m3a-bench-01".into(),
        interface: "N3".into(),
        link_types: vec![1],
        endpoints: HashMap::new(),
        pcap_dir: directory.to_path_buf(),
        epoch: EpochConfig::default(),
        limits: InlineN3Limits::default(),
    };
    let mut inline = InlineN3::new(config)?;
    let key = PseudonymKey::from_bytes([7; 32]);
    let frames = frames(case);
    let offered = frames.len() as u64;
    // Toutes dans la minute : 50 s au plus.
    let step = 50_000_000_000 / i128::from(offered);
    let mut at = START_SECONDS * 1_000_000_000;
    for bytes in &frames {
        let length = bytes.len() as u32;
        let packet = SourcePacket {
            timestamp_ns: at,
            captured_length: length,
            original_length: length,
            bytes,
        };
        inline.on_packet(&packet, 0, at, &key)?;
        at += step;
    }
    let mut closed = inline.close_all();
    if closed.len() != 1 {
        return Err(format!("{} époques, une attendue", closed.len()));
    }
    let epoch = closed.remove(0)?;
    let stamp = ProbeStamp {
        probe_id: Some("m3a-bench-01".into()),
        probe_type: Some("pcap-rotating".into()),
        physical_link: None,
        timestamp_source: Some("kernel".into()),
    };
    let outcome = write_epoch(&epoch, directory, &stamp, u64::MAX)?;
    let EpochOutcome::Written {
        pcap_bytes: Some(pcap_bytes),
        event_bytes,
    } = outcome
    else {
        return Err(format!("époque non écrite : {outcome:?}"));
    };
    let size = |path: &Path| fs::metadata(path).map_or(0, |metadata| metadata.len());
    let events = events_path(directory, &epoch.capture_id);
    if size(&epoch.path) != pcap_bytes || size(&events) != event_bytes {
        return Err("tailles écrites différentes des tailles rendues".into());
    }
    let report = epoch.report;
    if report.arrivals != offered {
        return Err(format!("{} paquets arrivés sur {offered}", report.arrivals));
    }
    Ok(serde_json::json!({
        "factor": case.factor,
        "tunnels": case.tunnels,
        "destinations": case.destinations,
        "packets_per_tunnel": case.packets_per_tunnel,
        "sip": case.sip,
        "rtp": case.rtp,
        "packets_per_rtp": case.packets_per_rtp,
        "offered_packets": offered,
        "events": epoch.events.len(),
        "kept_packets": epoch.packets.len(),
        "pcap_bytes": pcap_bytes,
        "event_bytes": event_bytes,
        "refused_kept": report.refused_kept,
        "refused_flow_packets": report.refused_flow_packets,
        "refused_rtp_packets": report.refused_rtp_packets,
        "dropped_events": report.dropped_events,
        "transport_errors": report.transport_errors,
    }))
}

fn free_bytes(directory: &Path) -> Result<u64, String> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(directory.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY : chemin terminé par un zéro, tampon de la taille attendue, lu
    // seulement si l'appel réussit.
    let stats = unsafe {
        if libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        stats.assume_init()
    };
    Ok(stats.f_bavail * stats.f_frsize)
}

fn main() -> Result<(), String> {
    let directory = std::env::args_os().nth(1).ok_or("répertoire attendu")?;
    let directory = Path::new(&directory);
    let mut entries = fs::read_dir(directory).map_err(|error| error.to_string())?;
    if entries.next().is_some() {
        return Err("répertoire non vide".into());
    }
    if free_bytes(directory)? < MIN_FREE_BYTES {
        return Err("moins de 22 Go libres".into());
    }
    for (index, case) in cases().iter().enumerate() {
        let case_dir = directory.join(format!("case-{index:02}"));
        fs::create_dir(&case_dir).map_err(|error| error.to_string())?;
        let result = run(case, &case_dir);
        fs::remove_dir_all(&case_dir).map_err(|error| error.to_string())?;
        println!("{}", result?);
    }
    Ok(())
}
