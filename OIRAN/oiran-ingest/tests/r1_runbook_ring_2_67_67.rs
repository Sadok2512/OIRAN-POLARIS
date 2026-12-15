//! 2.67.67 — anneau du runbook R1 par la vraie chaîne sonde → ingest → import distant.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use live_probe::{CaptureManager, ContinuousImportConfig};
use oiran_probe::probe::{ring_files, ProbeDecoder};
use oiran_probe::probe_send::{client_tls_config, drain_once, Central};
use oiran_probe::probe_spool::ProbeSpool;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

const CENTRAL_NAME: &str = "central.oiran.test";

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-7d-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(condition(), "condition did not become true before deadline");
}

fn import_config(source_root: PathBuf) -> ContinuousImportConfig {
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

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

fn authority() -> Authority {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "OIRAN deployment CA (test)");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    Authority { certificate: params.self_signed(&key).unwrap(), key }
}

fn leaf(authority: &Authority, name: &str, usage: ExtendedKeyUsagePurpose, directory: &Path) -> (PathBuf, PathBuf) {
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
fn r1_ring(root: &Path) -> PathBuf {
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

fn r1_import(runs: usize, files: Option<usize>) -> (usize, String) {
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

/// Au lab, le jeu `continuous-lab-r1-test` publié après trois runs a 0
/// session (`matching=0`, 7751923602). Ici, le même anneau (mêmes 126 events
/// reçus après trois runs) publie ses sessions : la session PDU de référence
/// et la signalisation du N2 `nas_scope`, après 1 comme après 3 runs.
#[test]
fn the_r1_runbook_ring_publishes_its_sessions_2_67_67() {
    let (three_files, summary) = r1_import(1, Some(3));
    assert_eq!(three_files, 1, "{summary}");
    let (one_run, summary) = r1_import(1, None);
    assert_eq!(one_run, 2, "{summary}");
    assert!(summary.contains("events=42"), "{summary}");
    let (three_runs, summary) = r1_import(3, None);
    assert_eq!(three_runs, 2, "{summary}");
    assert!(summary.contains("segments=15 events=126"), "{summary}");
}
