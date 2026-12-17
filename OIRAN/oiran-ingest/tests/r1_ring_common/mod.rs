//! 2.67.67-a — briques communes des gardes de l'anneau du runbook R1
//! (déplacées de `r1_runbook_ring_2_67_67.rs`, inchangées sauf `pub` et
//! l'anneau redatable).
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use live_probe::{CaptureManager, ContinuousImportConfig};
use oiran_probe::probe::{ring_files, ProbeDecoder};
use oiran_probe::probe_send::{client_tls_config, drain_once, Central};
use oiran_probe::probe_spool::ProbeSpool;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

pub const CENTRAL_NAME: &str = "central.oiran.test";

pub fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-7d-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

pub fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(condition(), "condition did not become true before deadline");
}

pub fn import_config(source_root: PathBuf) -> ContinuousImportConfig {
    ContinuousImportConfig {
        source_root,
        scan_interval: Duration::from_millis(200),
        stable_age: Duration::from_millis(200),
        max_owned_bytes: 512 * 1024 * 1024,
        max_segment_bytes: 128 * 1024 * 1024,
        max_segments: 8,
        native_segment_seconds: None,
        historical_n2_bootstrap: None,
        runtime_pdu_evidence: None,
        vtap_out_dirs: Vec::new(),
    }
}

pub struct Authority {
    pub certificate: rcgen::Certificate,
    pub key: KeyPair,
}

pub fn authority() -> Authority {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "OIRAN deployment CA (test)");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    Authority { certificate: params.self_signed(&key).unwrap(), key }
}

pub fn leaf(authority: &Authority, name: &str, usage: ExtendedKeyUsagePurpose, directory: &Path) -> (PathBuf, PathBuf) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![usage];
    let certificate = params.signed_by(&key, &authority.certificate, &authority.key).unwrap();
    let (certificate_path, key_path) = (directory.join(format!("{name}.pem")), directory.join(format!("{name}.key")));
    std::fs::write(&certificate_path, certificate.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (certificate_path, key_path)
}


/// 2.67.67 (cœur OIRAN-POLARIS #16 7739594979, 7751775284) — l'anneau du
/// runbook R1 (2.67.64+), par la vraie chaîne sonde → `oiran-ingest` (mTLS)
/// → import distant : une sonde,
/// cinq fichiers dans un même anneau (N2, N3, N4 de référence en seq 1, puis
/// SBI et N2 `nas_scope` en seq 2), un ou plusieurs runs du même anneau.
pub fn r1_ring(root: &Path) -> PathBuf {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let ring = root.join("r1-ring");
    std::fs::create_dir_all(&ring).unwrap();
    for plane in ["N2", "N3", "N4"] {
        let low = plane.to_ascii_lowercase();
        std::fs::copy(workspace.join(format!("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/{plane}.pcapng")), ring.join(format!("{low}_20261213T000000Z_00001_20261213000001.pcapng"))).unwrap();
    }
    for plane in ["SBI", "N2"] {
        let low = plane.to_ascii_lowercase();
        std::fs::copy(workspace.join(format!("oiran-probe/tests/fixtures/nas_scope/{plane}.pcap")), ring.join(format!("{low}_20261213T000000Z_00002_20261213000002.pcapng"))).unwrap();
    }
    ring
}

pub fn r1_import(runs: usize, files: Option<usize>) -> (usize, String) {
    let root = temporary("r1repro");
    let ring = r1_ring(&root);
    let key_path = root.join(".oiran-pseudonym.key");
    let manager = CaptureManager::with_pseudonym_key_path(root.join("mgr"), false, key_path.clone()).unwrap();
    let key = event_schema::PseudonymKey::load_or_generate(&key_path).unwrap();
    let pki = root.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    let ca = authority();
    std::fs::write(pki.join("ca.pem"), ca.certificate.pem()).unwrap();
    let (central_certificate, central_key) = leaf(&ca, CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth, &pki);
    let received = root.join("received");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let address: SocketAddr = runtime.block_on(async {
        let tls = oiran_ingest::server_tls_config(&pki.join("ca.pem"), &central_certificate, &central_key).unwrap();
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() }));
        address
    });
    let endpoints = oiran_probe::endpoint_map();
    let probe = "lab-r1-test";
    let (certificate, certificate_key) = leaf(&ca, probe, ExtendedKeyUsagePurpose::ClientAuth, &pki);
    let central = Central {
        address,
        server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
        tls: Arc::new(client_tls_config(&pki.join("ca.pem"), &certificate, &certificate_key).unwrap()),
    };
    let mut total = 0;
    for run in 0..runs {
        let spool = root.join(format!("spool-{run}"));
        let mut writer = ProbeSpool::open(&spool, probe, &format!("r17655{run:05}"), 64 * 1024 * 1024, Box::new(|_| Ok(()))).unwrap();
        let mut decoder = ProbeDecoder::default();
        let all = ring_files(&ring).unwrap();
        for file in all.iter().take(files.unwrap_or(all.len())) {
            decoder.decode_ring_file(file, &endpoints, probe, &key, |line| writer.append(&line)).unwrap();
            writer.close().unwrap();
        }
        total += writer.closed_segments().len();
        let report = drain_once(&central, &spool, probe).unwrap();
        assert_eq!(report.pending, 0, "{report:?}");
    }
    let job = manager.start_remote_import_for_probe(probe, &received, import_config(PathBuf::new())).unwrap();
    let remote_dataset = || manager.datasets().into_iter().find(|dataset| dataset.capture_id == job.capture_id);
    wait_for(|| remote_dataset().is_some_and(|dataset| dataset.checksums.keys().filter(|key| key.starts_with("remote:")).count() == total));
    manager.stop(&job.capture_id, "operator").unwrap();
    let dataset = remote_dataset().unwrap();
    let discovery = dataset.discovery.as_ref().unwrap();
    let summary = format!(
        "segments={total} events={} sessions={} contexts={} accounting={:?}",
        dataset.event_count,
        dataset.session_ids.len(),
        discovery.ue_contexts.len(),
        discovery.event_accounting
    );
    drop(runtime);
    let _ = std::fs::remove_dir_all(root);
    (dataset.session_ids.len(), summary)
}


/// 2.67.67-a (cœur OIRAN-POLARIS #16 7754164385, point 1) — la config de
/// l'import distant du lab, celle de `scan_remote_probe_imports`
/// (`apps/api/src/lib.rs:4524-4526`), sans retouche.
pub fn lab_import_config() -> ContinuousImportConfig {
    let mut config = ContinuousImportConfig::bounded(PathBuf::new());
    config.max_segment_bytes = oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES;
    config.max_owned_bytes = config.max_owned_bytes.max(oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES.saturating_add(64 * 1024 * 1024));
    config
}

/// Ce que le jeu distant publie après un run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPublication {
    pub segments: usize,
    pub events: usize,
    pub sessions: usize,
    /// (protocole, `timestamp.seconds`) de chaque event du jeu publié.
    pub kept: Vec<(String, u64)>,
}

/// 2.67.67-a — l'ordre du lab : l'import distant est DÉJÀ en marche (config
/// du lab) quand les runs de l'anneau arrivent l'un après l'autre ; chaque run
/// est publié avant le suivant. `redate` : l'anneau est redaté comme le fait
/// le runbook 2.67.67-a (`oiran-probe redate`, un appel par ensemble).
pub fn r1_successive_runs(runs: usize, redate: bool) -> Vec<RunPublication> {
    let root = temporary("r1succ");
    let ring = r1_ring(&root);
    if redate {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let set = |seq: &str| {
            let mut paths: Vec<PathBuf> = std::fs::read_dir(&ring)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.file_name().unwrap().to_str().unwrap().contains(seq))
                .collect();
            paths.sort();
            paths
        };
        for seq in ["_00001_", "_00002_"] {
            let report = oiran_probe::redate::redate_files(&set(seq), now).unwrap();
            assert!(report.shift_s > 0, "{report:?}");
        }
    }
    let key_path = root.join(".oiran-pseudonym.key");
    let manager = CaptureManager::with_pseudonym_key_path(root.join("mgr"), false, key_path.clone()).unwrap();
    let key = event_schema::PseudonymKey::load_or_generate(&key_path).unwrap();
    let pki = root.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    let ca = authority();
    std::fs::write(pki.join("ca.pem"), ca.certificate.pem()).unwrap();
    let (central_certificate, central_key) = leaf(&ca, CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth, &pki);
    let received = root.join("received");
    std::fs::create_dir_all(&received).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let address: SocketAddr = runtime.block_on(async {
        let tls = oiran_ingest::server_tls_config(&pki.join("ca.pem"), &central_certificate, &central_key).unwrap();
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() }));
        address
    });
    let endpoints = oiran_probe::endpoint_map();
    let probe = "lab-r1-test";
    let (certificate, certificate_key) = leaf(&ca, probe, ExtendedKeyUsagePurpose::ClientAuth, &pki);
    let central = Central {
        address,
        server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
        tls: Arc::new(client_tls_config(&pki.join("ca.pem"), &certificate, &certificate_key).unwrap()),
    };
    std::fs::create_dir_all(received.join(probe)).unwrap();
    let job = manager.start_remote_import_for_probe(probe, &received, lab_import_config()).unwrap();
    let remote_dataset = || manager.datasets().into_iter().find(|dataset| dataset.capture_id == job.capture_id);
    let mut outcomes = Vec::new();
    let mut total = 0;
    for run in 0..runs {
        let spool = root.join(format!("spool-{run}"));
        let mut writer = ProbeSpool::open(&spool, probe, &format!("r17656{run:05}"), 64 * 1024 * 1024, Box::new(|_| Ok(()))).unwrap();
        let mut decoder = ProbeDecoder::default();
        for file in ring_files(&ring).unwrap() {
            decoder.decode_ring_file(&file, &endpoints, probe, &key, |line| writer.append(&line)).unwrap();
            writer.close().unwrap();
        }
        total += writer.closed_segments().len();
        let report = drain_once(&central, &spool, probe).unwrap();
        assert_eq!(report.pending, 0, "{report:?}");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !remote_dataset().is_some_and(|dataset| dataset.checksums.keys().filter(|key| key.starts_with("remote:")).count() == total) {
            assert!(Instant::now() < deadline, "run {run} non publié : {:?}", manager.get(&job.capture_id).and_then(|job| job.error));
            std::thread::sleep(Duration::from_millis(100));
        }
        let dataset = remote_dataset().unwrap();
        let mut kept = Vec::new();
        let (directory, shards) = manager.dataset_events_source(&dataset.dataset_id).unwrap();
        for shard in shards {
            for line in std::fs::read_to_string(directory.join(&shard.path)).unwrap().lines().filter(|line| !line.trim().is_empty()) {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                kept.push((value["protocol"].as_str().unwrap().to_owned(), value["timestamp"]["seconds"].as_u64().unwrap()));
            }
        }
        outcomes.push(RunPublication { segments: total, events: dataset.event_count, sessions: dataset.session_ids.len(), kept });
    }
    manager.stop(&job.capture_id, "operator").unwrap();
    drop(runtime);
    let _ = std::fs::remove_dir_all(root);
    outcomes
}
