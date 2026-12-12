//! 0.9.14 (Analyzer 2.67.31, lot 6a, cœur OIRAN-POLARIS #14 7646818032) —
//! sonde autonome : lit l'anneau dumpcap local, décode chaque segment neuf
//! (décodage, agrégation, tampon de sonde), écrit les events dans le spool
//! local. Aucune publication, aucun moteur de sessions, aucun pcap qui sort.
//!
//! `oiran-probe --source DIR --spool DIR --probe-id ID --key FICHIER
//!  [--max-segment-bytes N] [--once]`

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use event_schema::PseudonymKey;
use live_probe::probe::{decode_segment_lines, ring_files, ProbeSegment};
use live_probe::probe_spool::{disk_safety_gate, ProbeSpool};

struct Arguments {
    source: PathBuf,
    spool: PathBuf,
    probe_id: String,
    key: PathBuf,
    max_segment_bytes: u64,
    once: bool,
}

fn parse() -> Result<Arguments, String> {
    let mut args = std::env::args().skip(1);
    let (mut source, mut spool, mut probe_id, mut key) = (None, None, None, None);
    let (mut max_segment_bytes, mut once) = (64 * 1024 * 1024u64, false);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag}: value expected"));
        match flag.as_str() {
            "--source" => source = Some(PathBuf::from(value()?)),
            "--spool" => spool = Some(PathBuf::from(value()?)),
            "--probe-id" => probe_id = Some(value()?),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--max-segment-bytes" => max_segment_bytes = value()?.parse().map_err(|_| "--max-segment-bytes: integer")?,
            "--once" => once = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Arguments {
        source: source.ok_or("--source required")?,
        spool: spool.ok_or("--spool required")?,
        probe_id: probe_id.ok_or("--probe-id required")?,
        key: key.ok_or("--key required")?,
        max_segment_bytes,
        once,
    })
}

/// Segments déjà versés au spool (noms de fichiers), persistés.
fn done_path(spool: &Path, probe_id: &str) -> PathBuf {
    spool.join(probe_id).join("ingested.json")
}

fn run_once(arguments: &Arguments, key: &PseudonymKey, spool: &mut ProbeSpool, done: &mut BTreeSet<String>) -> Result<usize, String> {
    let endpoints = live_probe::endpoint_map();
    let mut ingested = 0;
    for file in ring_files(&arguments.source)? {
        let name = file.path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        if done.contains(&name) {
            continue;
        }
        let segment = ProbeSegment {
            path: &file.path,
            interface: file.interface,
            endpoints: &endpoints,
            probe_id: &arguments.probe_id,
            stable_source_file: &name,
            original_segment: Some((&name, file.seq)),
        };
        let report = decode_segment_lines(&segment, key, |line| spool.append(&line))?;
        spool.close()?;
        done.insert(name.clone());
        let bytes = serde_json::to_vec(&done).map_err(|error| error.to_string())?;
        std::fs::write(done_path(&arguments.spool, &arguments.probe_id), bytes).map_err(|error| error.to_string())?;
        eprintln!("{}", serde_json::json!({"event": "PROBE_SEGMENT_SPOOLED", "segment": name, "lines": report.lines}));
        ingested += 1;
    }
    Ok(ingested)
}

fn main() -> ExitCode {
    let arguments = match parse() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("oiran-probe: {error}");
            return ExitCode::from(2);
        }
    };
    // La clé du déploiement (0600, refusée sinon) ; jamais journalisée.
    let key = match PseudonymKey::load_or_generate(&arguments.key) {
        Ok(key) => key,
        Err(code) => {
            eprintln!("oiran-probe: key: {code}");
            return ExitCode::FAILURE;
        }
    };
    let run = format!("r{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0));
    let mut spool = match ProbeSpool::open(&arguments.spool, &arguments.probe_id, &run, arguments.max_segment_bytes, disk_safety_gate()) {
        Ok(spool) => spool,
        Err(error) => {
            eprintln!("oiran-probe: spool: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut done: BTreeSet<String> = std::fs::read(done_path(&arguments.spool, &arguments.probe_id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    loop {
        if let Err(error) = run_once(&arguments, &key, &mut spool, &mut done) {
            let _ = spool.close();
            eprintln!("{}", serde_json::json!({"event": "PROBE_STOPPED", "reason": error}));
            return ExitCode::FAILURE;
        }
        if arguments.once {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}
