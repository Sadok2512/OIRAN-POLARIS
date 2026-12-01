//! Trafic de test N3 (ordre #13 7329044476 §5, plan 7328677166) — récepteur.
//!
//! Lit `r0` par l'anneau TPACKET_V3 (X3) et assemble les époques (`InlineN3`),
//! **refuse** tout espace réseau qui contient autre chose que `lo`, `g0` et
//! `r0`. Clé de pseudonyme fixe, propre au banc. N'écrit rien, sauf les époques
//! closes dans un répertoire **tmpfs** donné en argument.
//!
//! Usage : `n3_load_bench <secondes> [répertoire tmpfs vide]`, ou `--self-test`
//! (sans root ni socket). Une ligne JSON. Erreur si les comptes ne s'accordent
//! pas.

mod n3_load_common;

use event_schema::{ProbeStamp, PseudonymKey};
use live_probe::capture_source::{
    LiveInterfaceSource, PacketFanoutMode, PacketFanoutParams, Tpacketv3Params,
};
use live_probe::n3_epoch::EpochConfig;
use live_probe::n3_epoch_store::{write_epoch, EpochOutcome};
use live_probe::n3_inline::{ClosedEpoch, EpochReport, InlineN3, InlineN3Config, InlineN3Limits};
use live_probe::packet_source::{PacketSource, PollOutcome, SourcePacket};
use live_probe::CaptureInterface;
use n3_load_common as common;
use std::collections::HashMap;
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROBE: &str = "n3-load-bench-01";
const MAX_SECONDS: u64 = 4_600;

fn key() -> PseudonymKey {
    PseudonymKey::from_bytes([7; 32])
}

fn now_ns() -> i128 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |elapsed| elapsed.as_nanos() as i128)
}

fn inline(pcap_dir: &Path) -> Result<InlineN3, String> {
    InlineN3::new(InlineN3Config {
        probe_id: PROBE.into(),
        interface: "N3".into(),
        link_types: vec![1],
        endpoints: HashMap::new(),
        pcap_dir: pcap_dir.to_path_buf(),
        epoch: EpochConfig::default(),
        limits: InlineN3Limits::default(),
    })
}

/// Sommes des époques closes, et leurs écritures.
#[derive(Default)]
struct Totals {
    report: EpochReport,
    epochs: u64,
    events: u64,
    kept: u64,
    written: Vec<serde_json::Value>,
}

impl Totals {
    fn add(&mut self, epoch: &ClosedEpoch, directory: Option<&Path>) -> Result<(), String> {
        let (total, report) = (&mut self.report, epoch.report);
        total.arrivals += report.arrivals;
        total.refused_kept += report.refused_kept;
        total.unavailable += report.unavailable;
        total.refused_keepalives += report.refused_keepalives;
        total.refused_flow_packets += report.refused_flow_packets;
        total.refused_rtp_packets += report.refused_rtp_packets;
        total.dropped_events += report.dropped_events;
        total.transport_errors += report.transport_errors;
        self.epochs += 1;
        self.events += epoch.events.len() as u64;
        self.kept += epoch.packets.len() as u64;
        let Some(directory) = directory else {
            return Ok(());
        };
        let stamp = ProbeStamp {
            probe_id: Some(PROBE.into()),
            probe_type: Some("pcap-rotating".into()),
            physical_link: None,
            timestamp_source: Some("kernel".into()),
        };
        let outcome = write_epoch(epoch, directory, &stamp, u64::MAX)?;
        let EpochOutcome::Written {
            pcap_bytes,
            event_bytes,
        } = outcome
        else {
            return Err(format!("époque non écrite : {outcome:?}"));
        };
        self.written.push(serde_json::json!({
            "start": epoch.start,
            "arrivals": report.arrivals,
            "events": epoch.events.len(),
            "kept_packets": epoch.packets.len(),
            "pcap_bytes": pcap_bytes,
            "event_bytes": event_bytes,
        }));
        Ok(())
    }
}

fn require_empty_tmpfs(directory: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(directory.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY : chemin terminé par un zéro, tampon de la taille attendue, lu
    // seulement si l'appel réussit.
    let stats = unsafe {
        if libc::statfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        stats.assume_init()
    };
    if stats.f_type != libc::TMPFS_MAGIC {
        return Err("le répertoire n'est pas un tmpfs".into());
    }
    let mut entries = std::fs::read_dir(directory).map_err(|error| error.to_string())?;
    match entries.next() {
        Some(_) => Err("répertoire non vide".into()),
        None => Ok(()),
    }
}

fn self_test() -> Result<(), String> {
    let mut frames = common::sip_frames(0);
    for (index, mut frame) in common::rtp_frames().into_iter().enumerate() {
        common::renumber_rtp(&mut frame, index as u32);
        frames.push(frame);
    }
    frames.extend(common::tunnel_frames(200));
    frames.extend(common::tunnel_frames(200));
    let mut inline = inline(Path::new("self-test"))?;
    // Minute pleine ; une trame par microseconde.
    let mut at = 1_796_142_900_000_000_000;
    for bytes in &frames {
        let packet = SourcePacket {
            timestamp_ns: at,
            captured_length: bytes.len() as u32,
            original_length: bytes.len() as u32,
            bytes,
        };
        inline.on_packet(&packet, 0, at, &key())?;
        at += 1_000;
    }
    let mut totals = Totals::default();
    for epoch in inline.close_all() {
        totals.add(&epoch?, None)?;
    }
    let flows = u64::from(common::TUNNELS + common::DIALOGUES);
    let (report, offered) = (totals.report, frames.len() as u64);
    if totals.epochs != 1 || report.arrivals != offered || report.transport_errors != 0 {
        return Err(format!(
            "{} époques, {report:?}, {offered} trames",
            totals.epochs
        ));
    }
    if totals.events < flows {
        return Err(format!("{} événements, au moins {flows}", totals.events));
    }
    println!("self-test : {offered} trames, {} événements", totals.events);
    Ok(())
}

fn main() -> Result<(), String> {
    let mut arguments = std::env::args_os().skip(1);
    let first = arguments.next().ok_or("secondes ou --self-test")?;
    if first == "--self-test" {
        return self_test();
    }
    let seconds = first.to_str().and_then(|text| text.parse::<u64>().ok());
    let seconds = seconds
        .filter(|seconds| (1..=MAX_SECONDS).contains(seconds))
        .ok_or_else(|| format!("secondes : 1 à {MAX_SECONDS}"))?;
    let directory = arguments.next().map(PathBuf::from);
    common::require_private_namespace()?;
    if let Some(directory) = &directory {
        require_empty_tmpfs(directory)?;
    }
    let spec = CaptureInterface {
        interface: "N3".into(),
        role: None,
        device: common::RECEIVER_LINK.into(),
        protocol: "GTP-U".into(),
        capture_point: "bench".into(),
        bpf_filter: String::new(),
        available: true,
        operstate: "up".into(),
        reason: None,
    };
    let fanout = PacketFanoutParams {
        fanout_id: 1,
        mode: PacketFanoutMode::Hash,
    };
    let params = Tpacketv3Params::default();
    let mut source = LiveInterfaceSource::new(PROBE, spec, params, fanout, false, None);
    source.try_open().map_err(|error| error.to_string())?;
    let unwritten = Path::new("not-written");
    let mut inline = inline(directory.as_deref().unwrap_or(unwritten))?;
    let mut totals = Totals::default();
    let pseudonym_key = key();
    let mut foreign = 0_u64;
    let start = Instant::now();
    let length = Duration::from_secs(seconds);
    // Après la durée, l'anneau est vidé, deux secondes au plus.
    loop {
        let over = start.elapsed() >= length;
        let outcome = source.poll(Duration::from_millis(100), &mut |packet: SourcePacket<
            '_,
        >| {
            if packet.bytes.get(..6) != Some(&common::TEST_MAC[..]) {
                foreign += 1;
                return Ok(());
            }
            inline.on_packet(&packet, 0, now_ns(), &pseudonym_key)
        })?;
        if outcome == PollOutcome::Idle {
            inline.source_idle(now_ns());
        }
        for epoch in inline.close_due() {
            totals.add(&epoch?, directory.as_deref())?;
        }
        let drained = outcome == PollOutcome::Idle;
        if over && (drained || start.elapsed() >= length + Duration::from_secs(2)) {
            break;
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let (user, system) = common::cpu_seconds();
    for epoch in inline.close_all() {
        totals.add(&epoch?, directory.as_deref())?;
    }
    let counters = source.counters();
    let (placed, rejected, report) = (inline.epochs(), inline.rejected(), totals.report);
    let accounted = report.arrivals + placed.late + placed.future + rejected + foreign;
    println!(
        "{}",
        serde_json::json!({
            "tool": "n3_load_bench",
            "seconds": elapsed,
            "packets": counters.packets,
            "bytes": counters.bytes,
            "kernel_drops": counters.kernel_drops,
            "kernel_freezes": counters.kernel_freezes,
            "malformed_blocks": counters.malformed_blocks,
            "sink_aborted_packets": counters.sink_aborted_packets,
            "foreign": foreign,
            "late": placed.late,
            "future": placed.future,
            "rejected": rejected,
            "epochs": totals.epochs,
            "events": totals.events,
            "arrivals": report.arrivals,
            "kept_packets": totals.kept,
            "refused_kept": report.refused_kept,
            "unavailable": report.unavailable,
            "refused_flow_packets": report.refused_flow_packets,
            "refused_rtp_packets": report.refused_rtp_packets,
            "refused_keepalives": report.refused_keepalives,
            "dropped_events": report.dropped_events,
            "transport_errors": report.transport_errors,
            "cpu_user_s": user,
            "cpu_system_s": system,
            "ns_per_packet": (user + system) * 1e9 / counters.packets.max(1) as f64,
            "peak_rss_kib": common::peak_rss_kib(),
            "written": totals.written,
        })
    );
    if accounted != counters.packets {
        return Err(format!(
            "{accounted} paquets comptés sur {}",
            counters.packets
        ));
    }
    Ok(())
}
