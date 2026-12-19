//! 0.9.14 (Analyzer 2.67.31, lot 6a, cœur OIRAN-POLARIS #14 7646818032) —
//! sonde autonome : lit l'anneau dumpcap local, décode chaque segment neuf
//! (décodage, agrégation, tampon de sonde), écrit les events dans le spool
//! local. Aucune publication, aucun moteur de sessions, aucun pcap qui sort.
//!
//! `oiran-probe --source DIR --spool DIR --probe-id ID --key FICHIER
//!  [--max-segment-bytes N] [--once] [--check]`
//! `oiran-probe redate FICHIER...` (0.4.5) : redatation d'un anneau de test.
//! 0.5.0 (Analyzer 2.67.69) — `--heartbeat-seconds N` /
//! `OIRAN_PROBE_HEARTBEAT_SECONDS` (5 à 3 600, 30 par défaut) : battement vers
//! le central quand `OIRAN_PROBE_CENTRAL` est posé.
//!
//! 0.9.15 (Analyzer 2.67.32, lot 6b) — chaque option a sa variable
//! d'environnement (`OIRAN_PROBE_SOURCE`, `OIRAN_PROBE_SPOOL`,
//! `OIRAN_PROBE_ID`, `OIRAN_PROBE_KEY_FILE`, `OIRAN_PROBE_MAX_SEGMENT_BYTES`),
//! que l'unité systemd lit dans son `EnvironmentFile` ; l'option l'emporte.
//! `--check` valide la configuration, l'espace disque du spool (seuil
//! `OIRAN_PROBE_DISK_STOP_PERCENT` ou politique `disk-safety`) et la clé
//! (présente, 0600, 32 octets)
//! SANS démarrer ni rien écrire, rend un rapport JSON et le code 0 ou 1. La
//! clé du déploiement n'est JAMAIS générée par la sonde : absente, la sonde
//! refuse de démarrer (lot 4 : une clé par déploiement, remise par le central).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use event_schema::PseudonymKey;
use oiran_probe::probe::{ring_files, ProbeDecoder};
use oiran_probe::probe_send::{client_tls_config, drain_once, send_heartbeat, Backoff, Central, SendOutcome};
use oiran_probe::probe_spool::{disk_safety_gate, retention_gate, ProbeSpool, DEFAULT_SPOOL_MAX_BYTES};

struct Arguments {
    source: PathBuf,
    spool: PathBuf,
    probe_id: String,
    key: PathBuf,
    max_segment_bytes: u64,
    /// 2.67.38 (lot 7b.1) — plafond du spool (`OIRAN_PROBE_SPOOL_MAX_BYTES`).
    spool_max_bytes: Option<u64>,
    once: bool,
    check: bool,
    /// 0.5.0 (Analyzer 2.67.69, point i) — période du battement vers le central.
    heartbeat: std::time::Duration,
    /// 2.67.35 (lot 7b) — envoi au central, optionnel : sans
    /// `OIRAN_PROBE_CENTRAL`, la sonde garde son spool local (6a/6b).
    central: Option<CentralSettings>,
}

struct CentralSettings {
    address: String,
    server_name: String,
    ca: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
}

fn parse() -> Result<Arguments, String> {
    let env = |name: &str| std::env::var(name).ok().filter(|value| !value.trim().is_empty());
    let mut source = env("OIRAN_PROBE_SOURCE").map(PathBuf::from);
    let mut spool = env("OIRAN_PROBE_SPOOL").map(PathBuf::from);
    let mut probe_id = env("OIRAN_PROBE_ID");
    let mut key = env("OIRAN_PROBE_KEY_FILE").map(PathBuf::from);
    let mut max_segment_bytes = match env("OIRAN_PROBE_MAX_SEGMENT_BYTES") {
        Some(text) => text.parse().map_err(|_| "OIRAN_PROBE_MAX_SEGMENT_BYTES: integer")?,
        None => 64 * 1024 * 1024u64,
    };
    // Valeur illisible gardée à `None` : `--check` la signale, le démarrage la refuse.
    let spool_max_bytes = match env("OIRAN_PROBE_SPOOL_MAX_BYTES") {
        Some(text) => text.trim().parse::<u64>().ok(),
        None => Some(DEFAULT_SPOOL_MAX_BYTES),
    };
    let central = match env("OIRAN_PROBE_CENTRAL") {
        Some(address) => Some(CentralSettings {
            address,
            server_name: env("OIRAN_PROBE_CENTRAL_NAME").ok_or("OIRAN_PROBE_CENTRAL_NAME required with OIRAN_PROBE_CENTRAL")?,
            ca: env("OIRAN_PROBE_CA").map(PathBuf::from).ok_or("OIRAN_PROBE_CA required with OIRAN_PROBE_CENTRAL")?,
            certificate: env("OIRAN_PROBE_CERT").map(PathBuf::from).ok_or("OIRAN_PROBE_CERT required with OIRAN_PROBE_CENTRAL")?,
            key: env("OIRAN_PROBE_TLS_KEY").map(PathBuf::from).ok_or("OIRAN_PROBE_TLS_KEY required with OIRAN_PROBE_CENTRAL")?,
        }),
        None => None,
    };
    let mut heartbeat_text = env("OIRAN_PROBE_HEARTBEAT_SECONDS");
    let (mut once, mut check) = (false, false);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag}: value expected"));
        match flag.as_str() {
            "--source" => source = Some(PathBuf::from(value()?)),
            "--spool" => spool = Some(PathBuf::from(value()?)),
            "--probe-id" => probe_id = Some(value()?),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--max-segment-bytes" => max_segment_bytes = value()?.parse().map_err(|_| "--max-segment-bytes: integer")?,
            "--heartbeat-seconds" => heartbeat_text = Some(value()?),
            "--once" => once = true,
            "--check" => check = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Arguments {
        source: source.ok_or("--source / OIRAN_PROBE_SOURCE required")?,
        spool: spool.ok_or("--spool / OIRAN_PROBE_SPOOL required")?,
        probe_id: probe_id.ok_or("--probe-id / OIRAN_PROBE_ID required")?,
        key: key.ok_or("--key / OIRAN_PROBE_KEY_FILE required")?,
        max_segment_bytes,
        spool_max_bytes,
        once,
        check,
        central,
        heartbeat: oiran_probe::probe_send::heartbeat_period(heartbeat_text.as_deref())?,
    })
}

/// 2.67.35 (lot 7b) — le central : une adresse `adresse:port` (jamais un nom
/// à résoudre), un nom TLS, l'AC du déploiement, le certificat de la sonde.
fn central(settings: &CentralSettings) -> Result<Central, String> {
    let address = settings.address.parse().map_err(|_| "CENTRAL_ADDRESS_INVALID".to_owned())?;
    let server_name = rustls::pki_types::ServerName::try_from(settings.server_name.clone()).map_err(|_| "CENTRAL_NAME_INVALID".to_owned())?;
    let tls = client_tls_config(&settings.ca, &settings.certificate, &settings.key).map_err(|error| format!("CENTRAL_TLS_INVALID: {error}"))?;
    Ok(Central { address, server_name, tls: std::sync::Arc::new(tls) })
}

/// Nom de sonde admis : `[a-z0-9-]`, 3 à 48 caractères (règle du registre de
/// sondes de l'Analyzer), sans espace ni chemin.
fn probe_id_is_valid(probe_id: &str) -> bool {
    (3..=48).contains(&probe_id.len()) && probe_id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// La clé du déploiement : présente, fichier régulier, 0600 (aucun droit de
/// groupe ni d'autres), 32 octets. Ne lit pas son contenu au-delà de sa
/// taille ; ne le journalise jamais.
fn key_problem(path: &Path) -> Option<&'static str> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::symlink_metadata(path) else { return Some("KEY_MISSING") };
    if !metadata.is_file() {
        return Some("KEY_NOT_A_FILE");
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Some("KEY_PERMISSIONS_NOT_0600");
    }
    if metadata.len() != 32 {
        return Some("KEY_LENGTH_NOT_32");
    }
    None
}

/// `--check` : rien n'est créé ni écrit. Rend la liste des problèmes.
fn check(arguments: &Arguments) -> Vec<String> {
    let mut problems = Vec::new();
    if !probe_id_is_valid(&arguments.probe_id) {
        problems.push("PROBE_ID_INVALID".to_owned());
    }
    match std::fs::read_dir(&arguments.source) {
        Ok(_) => {
            if ring_files(&arguments.source).is_err() {
                problems.push("SOURCE_UNREADABLE".to_owned());
            }
        }
        Err(_) => problems.push("SOURCE_MISSING".to_owned()),
    }
    let spool_parent = if arguments.spool.exists() { Some(arguments.spool.as_path()) } else { arguments.spool.parent() };
    match spool_parent.map(|parent| (parent, std::fs::metadata(parent))) {
        Some((parent, Ok(metadata))) if metadata.is_dir() && !metadata.permissions().readonly() => {
            // Même seuil que l'écriture du spool (`disk_policy`).
            if oiran_probe::probe_spool::disk_allows_writing(parent).is_err() {
                problems.push("SPOOL_DISK_FULL".to_owned());
            }
        }
        _ => problems.push("SPOOL_NOT_WRITABLE".to_owned()),
    }
    if arguments.max_segment_bytes == 0 {
        problems.push("MAX_SEGMENT_BYTES_ZERO".to_owned());
    }
    // 2.67.38 (lot 7b.1) — le plafond tient au moins deux segments.
    if !arguments.spool_max_bytes.is_some_and(|max| max >= arguments.max_segment_bytes.saturating_mul(2)) {
        problems.push("SPOOL_MAX_BYTES_INVALID".to_owned());
    }
    if let Some(problem) = key_problem(&arguments.key) {
        problems.push(problem.to_owned());
    }
    if let Some(settings) = &arguments.central {
        if let Some(problem) = key_problem_tls(&settings.key) {
            problems.push(problem.to_owned());
        }
        if let Err(error) = central(settings) {
            problems.push(error.split(':').next().unwrap_or("CENTRAL_TLS_INVALID").to_owned());
        }
    }
    problems
}

/// Clé TLS de la sonde : fichier régulier, 0600.
fn key_problem_tls(path: &Path) -> Option<&'static str> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::symlink_metadata(path) else { return Some("TLS_KEY_MISSING") };
    if !metadata.is_file() {
        return Some("TLS_KEY_NOT_A_FILE");
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Some("TLS_KEY_PERMISSIONS_NOT_0600");
    }
    None
}

/// 2.67.35 (lot 7b) — fil d'envoi : vide le spool vers le central, curseur
/// avancé après chaque accusé, délai croissant après un échec. Un refus
/// durable (403, 409…) arrête l'envoi ET la sonde.
fn spawn_sender(central: Central, spool: PathBuf, probe_id: String, stop: std::sync::Arc<std::sync::atomic::AtomicBool>, capture_done: std::sync::Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<Result<(), String>> {
    use std::sync::atomic::Ordering;
    std::thread::spawn(move || {
        let mut backoff = Backoff::new(std::time::Duration::from_secs(1), std::time::Duration::from_secs(300));
        loop {
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let report = match drain_once(&central, &spool, &probe_id) {
                Ok(report) => report,
                Err(error) => DrainFailure::local(error),
            };
            if let Some(reason) = report.fatal {
                stop.store(true, Ordering::SeqCst);
                eprintln!("{}", serde_json::json!({"event": "PROBE_SEND_STOPPED", "reason": reason}));
                return Err(reason);
            }
            if report.acknowledged > 0 {
                backoff.success();
            }
            let delay = match report.retry {
                Some(reason) => {
                    let delay = backoff.failure();
                    eprintln!("{}", serde_json::json!({"event": "PROBE_SEND_RETRY", "reason": reason, "delay_seconds": delay.as_secs()}));
                    delay
                }
                None if report.pending == 0 && capture_done.load(Ordering::SeqCst) => return Ok(()),
                None => std::time::Duration::from_secs(2),
            };
            sleep_unless(&stop, delay);
        }
    })
}

/// 0.5.0 (Analyzer 2.67.69, point i, cœur #16 7874168274) — fil de battement :
/// un `PUT …/heartbeat` par période, sans charge de capture, tant que la sonde
/// tourne. Journal au changement d'état seulement (premier accusé, échec,
/// refus), jamais d'adresse.
fn spawn_heartbeat(central: Central, probe_id: String, period: std::time::Duration, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut last: Option<&'static str> = None;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let (state, reason) = match send_heartbeat(&central, &probe_id) {
                SendOutcome::Acknowledged(_) => ("PROBE_HEARTBEAT_ACKNOWLEDGED", None),
                SendOutcome::Retry(reason) => ("PROBE_HEARTBEAT_RETRY", Some(reason)),
                SendOutcome::Fatal(reason) => ("PROBE_HEARTBEAT_REFUSED", Some(reason)),
            };
            if last != Some(state) {
                eprintln!("{}", serde_json::json!({"event": state, "reason": reason, "period_seconds": period.as_secs()}));
                last = Some(state);
            }
            sleep_unless(&stop, period);
        }
    })
}

struct DrainFailure;

impl DrainFailure {
    /// Échec local de lecture du spool : réessayé comme une erreur réseau.
    fn local(error: String) -> oiran_probe::probe_send::DrainReport {
        oiran_probe::probe_send::DrainReport { retry: Some(format!("SPOOL_READ_FAILED: {error}")), ..Default::default() }
    }
}

fn sleep_unless(stop: &std::sync::atomic::AtomicBool, delay: std::time::Duration) {
    let deadline = std::time::Instant::now() + delay;
    while std::time::Instant::now() < deadline && !stop.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(100).min(deadline.saturating_duration_since(std::time::Instant::now())));
    }
}

/// Segments déjà versés au spool (noms de fichiers), persistés.
fn done_path(spool: &Path, probe_id: &str) -> PathBuf {
    spool.join(probe_id).join("ingested.json")
}

fn run_once(arguments: &Arguments, key: &PseudonymKey, decoder: &mut ProbeDecoder, spool: &mut ProbeSpool, done: &mut BTreeSet<String>) -> Result<usize, String> {
    let endpoints = oiran_probe::endpoint_map();
    let mut ingested = 0;
    for file in ring_files(&arguments.source)? {
        let name = file.path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        if done.contains(&name) {
            continue;
        }
        // 2.67.33 (lot 6a.2) — report HPACK SBI d'un segment contigu au suivant.
        let report = decoder.decode_ring_file(&file, &endpoints, &arguments.probe_id, key, |line| spool.append(&line))?;
        spool.close()?;
        done.insert(name.clone());
        let bytes = serde_json::to_vec(&done).map_err(|error| error.to_string())?;
        std::fs::write(done_path(&arguments.spool, &arguments.probe_id), bytes).map_err(|error| error.to_string())?;
        eprintln!("{}", serde_json::json!({"event": "PROBE_SEGMENT_SPOOLED", "segment": name, "lines": report.lines}));
        ingested += 1;
    }
    Ok(ingested)
}

/// 0.4.5 (Analyzer 2.67.67-a, cœur OIRAN-POLARIS #16 7754164385) —
/// `oiran-probe redate FICHIER...` : redate ensemble les captures d'un anneau
/// de test, le dernier paquet de l'ensemble à maintenant (`oiran_probe::redate`).
/// Une ligne JSON sans chemin ; 0 ou 1.
fn redate(paths: Vec<String>) -> ExitCode {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);
    let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    match oiran_probe::redate::redate_files(&paths, now) {
        Ok(report) => {
            println!("{}", serde_json::json!({"event": "PROBE_REDATE", "files": report.files, "packets": report.packets, "latest_before_s": report.latest_before_s, "shift_s": report.shift_s, "now_s": now}));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("oiran-probe: redate: {error}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("redate") {
        return redate(std::env::args().skip(2).collect());
    }
    let arguments = match parse() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("oiran-probe: {error}");
            return ExitCode::from(2);
        }
    };
    if arguments.check {
        let problems = check(&arguments);
        println!("{}", serde_json::json!({"check": if problems.is_empty() { "ok" } else { "failed" }, "probe_id": arguments.probe_id, "problems": problems}));
        return if problems.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    // La clé du déploiement : jamais générée par la sonde ; absente, ouverte
    // ou de mauvaise taille, la sonde refuse de démarrer. Jamais journalisée.
    if let Some(problem) = key_problem(&arguments.key) {
        eprintln!("oiran-probe: key: {problem}");
        return ExitCode::FAILURE;
    }
    let key = match PseudonymKey::load_or_generate(&arguments.key) {
        Ok(key) => key,
        Err(code) => {
            eprintln!("oiran-probe: key: {code}");
            return ExitCode::FAILURE;
        }
    };
    let run = format!("r{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0));
    let Some(spool_max_bytes) = arguments.spool_max_bytes.filter(|max| *max >= arguments.max_segment_bytes.saturating_mul(2)) else {
        eprintln!("oiran-probe: SPOOL_MAX_BYTES_INVALID");
        return ExitCode::FAILURE;
    };
    // 2.67.38 (lot 7b.1) — rétention : les accusés les plus anciens sont
    // retirés au-delà du plafond ou si le disque refuse ; arrêt seulement sur
    // un spool plein de non accusés.
    let gate = retention_gate(arguments.probe_id.clone(), spool_max_bytes, disk_safety_gate());
    let mut spool = match ProbeSpool::open(&arguments.spool, &arguments.probe_id, &run, arguments.max_segment_bytes, gate) {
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
    let mut decoder = ProbeDecoder::default();
    // 2.67.35 (lot 7b) — envoi au central dans son propre fil.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let capture_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sender = match arguments.central.as_ref().map(central) {
        Some(Ok(central)) => {
            // 0.5.0 (point i) — battement, même liaison mTLS, fil à part.
            let _heartbeat = spawn_heartbeat(central.clone(), arguments.probe_id.clone(), arguments.heartbeat, stop.clone());
            Some(spawn_sender(central, arguments.spool.clone(), arguments.probe_id.clone(), stop.clone(), capture_done.clone()))
        }
        Some(Err(error)) => {
            eprintln!("oiran-probe: central: {error}");
            return ExitCode::FAILURE;
        }
        None => None,
    };
    let mut captured = ExitCode::SUCCESS;
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            // L'envoi s'est arrêté sur un refus durable : la sonde s'arrête.
            let _ = spool.close();
            captured = ExitCode::FAILURE;
            break;
        }
        if let Err(error) = run_once(&arguments, &key, &mut decoder, &mut spool, &mut done) {
            // Spool plein ou erreur de décodage : la capture s'arrête
            // proprement (segment en cours fermé) ; l'envoi vide ce qui est
            // déjà au spool avant la sortie.
            let _ = spool.close();
            eprintln!("{}", serde_json::json!({"event": "PROBE_STOPPED", "reason": error}));
            captured = ExitCode::FAILURE;
            break;
        }
        if arguments.once {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    capture_done.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(sender) = sender {
        match sender.join() {
            Ok(Ok(())) => {}
            _ => return ExitCode::FAILURE,
        }
    }
    captured
}
