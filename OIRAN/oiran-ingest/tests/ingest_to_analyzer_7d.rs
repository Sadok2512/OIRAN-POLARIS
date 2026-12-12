//! 2.67.37 (lot 7d, cœur OIRAN-POLARIS #14 7649249752) — garde de bout en
//! bout : un anneau dumpcap (N2, N3, N4 du jeu de référence) importé
//! localement par l'Analyzer, et le MÊME anneau décodé par la vraie sonde,
//! envoyé en mTLS au vrai `oiran-ingest`, puis publié par le worker de la
//! sonde distante : mêmes sessions, au `probe_id` près.

use std::collections::BTreeMap;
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
const REMOTE: &str = "probe-remote";
const PLANES: [&str; 3] = ["N2", "N3", "N4"];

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

/// Anneau dumpcap : un segment fermé par plan, et les fermetures de rotation.
fn ring(root: &Path) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1");
    let source = root.join("ring");
    let mut closures = String::new();
    for plane in PLANES {
        let low = plane.to_ascii_lowercase();
        let directory = source.join(plane);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::copy(fixture.join(format!("{plane}.pcapng")), directory.join(format!("{low}_20261212T000000Z_00001_20261212000001.pcapng"))).unwrap();
        closures.push_str(&format!("{{\"timestamp\":\"2026-11-06T00:00:00Z\",\"interface\":\"br-oiran-{low}\",\"plane\":\"{low}\",\"exit_code\":0,\"packets_captured\":0,\"packets_dropped\":0}}\n"));
    }
    std::fs::write(source.join("capture-rotation.jsonl"), closures).unwrap();
    source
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

/// Sessions d'un jeu, au `probe_id` près : chaque `event_id` (portée de sonde)
/// remplacé par l'interface et la partie paquet de sa `stable_event_key` (sans
/// la sonde ni le nom du fichier : copie possédée contre segment d'anneau),
/// chaque id de sonde par `<probe>`.
fn sessions(manager: &CaptureManager, dataset_id: &str, probe: &str) -> (Vec<String>, serde_json::Value) {
    let dataset = manager.dataset(dataset_id).expect("dataset");
    let directory = manager.dataset_root(dataset_id).expect("dataset root");
    let events = live_probe::load_dataset_events(&directory).unwrap();
    let mut names = BTreeMap::new();
    for event in &events {
        let packet = event.stable_event_key.split_once('|').map(|(_, rest)| rest).unwrap_or_default();
        assert!(names.insert(event.event_id.clone(), format!("{}|{packet}", event.interface)).is_none());
    }
    fn rename(value: &mut serde_json::Value, names: &BTreeMap<String, String>, probe: &str) {
        match value {
            serde_json::Value::String(text) => {
                if let Some(name) = names.get(text.as_str()) {
                    *text = name.clone();
                } else if text.contains(probe) {
                    *text = text.replace(probe, "<probe>");
                }
            }
            serde_json::Value::Array(values) => values.iter_mut().for_each(|value| rename(value, names, probe)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|value| rename(value, names, probe)),
            _ => {}
        }
    }
    let mut discovery = serde_json::to_value(dataset.discovery.as_deref().expect("discovery")).unwrap();
    rename(&mut discovery, &names, probe);
    let mut ids = serde_json::to_value(&dataset.session_ids).unwrap();
    rename(&mut ids, &names, probe);
    let mut ids: Vec<String> = serde_json::from_value(ids).unwrap();
    ids.sort();
    (ids, discovery)
}

#[test]
fn a_segment_received_through_oiran_ingest_gives_the_sessions_of_the_local_import_7d() {
    let root = temporary("parity");
    let source = ring(&root);
    let key_path = root.join(".oiran-pseudonym.key");
    let manager = CaptureManager::with_pseudonym_key_path(root.join("mgr"), false, key_path.clone()).unwrap();
    // (1) Import local de l'anneau par l'Analyzer.
    manager.start_continuous_import(import_config(source.clone())).unwrap();
    wait_for(|| manager.dataset(live_probe::CONTINUOUS_DATASET_ID).is_some_and(|dataset| dataset.checksums.len() >= PLANES.len()));
    manager.stop(live_probe::CONTINUOUS_CAPTURE_ID, "operator").unwrap();
    let local_probe = live_probe::LEGACY_LOCAL_PROBE_ID.to_owned();
    // (2) La sonde distante décode le même anneau, avec la clé du déploiement.
    let key = event_schema::PseudonymKey::load_or_generate(&key_path).unwrap();
    let spool = root.join("spool");
    let mut writer = ProbeSpool::open(&spool, REMOTE, "r1765500000", 64 * 1024 * 1024, Box::new(|_| Ok(()))).unwrap();
    let mut decoder = ProbeDecoder::default();
    let endpoints = oiran_probe::endpoint_map();
    for plane in PLANES {
        for file in ring_files(&source.join(plane)).unwrap() {
            decoder.decode_ring_file(&file, &endpoints, REMOTE, &key, |line| writer.append(&line)).unwrap();
            writer.close().unwrap();
        }
    }
    let segments = writer.closed_segments().len();
    assert!(segments >= PLANES.len());
    // (3) Envoi mTLS au vrai central.
    let pki = root.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    let ca = authority();
    std::fs::write(pki.join("ca.pem"), ca.certificate.pem()).unwrap();
    let (central_certificate, central_key) = leaf(&ca, CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth, &pki);
    let (probe_certificate, probe_key) = leaf(&ca, REMOTE, ExtendedKeyUsagePurpose::ClientAuth, &pki);
    let received = root.join("received");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let address: SocketAddr = runtime.block_on(async {
        let tls = oiran_ingest::server_tls_config(&pki.join("ca.pem"), &central_certificate, &central_key).unwrap();
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() }));
        address
    });
    let central = Central {
        address,
        server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
        tls: Arc::new(client_tls_config(&pki.join("ca.pem"), &probe_certificate, &probe_key).unwrap()),
    };
    let report = drain_once(&central, &spool, REMOTE).unwrap();
    assert_eq!((report.acknowledged, report.pending), (segments, 0), "{report:?}");
    // (4) Le worker de la sonde distante publie son jeu.
    let job = manager.start_remote_import_for_probe(REMOTE, &received, import_config(PathBuf::new())).unwrap();
    let remote_dataset = || manager.datasets().into_iter().find(|dataset| dataset.capture_id == job.capture_id);
    wait_for(|| remote_dataset().is_some_and(|dataset| dataset.checksums.keys().filter(|key| key.starts_with("remote:")).count() == segments));
    manager.stop(&job.capture_id, "operator").unwrap();
    let remote = remote_dataset().unwrap();
    assert_ne!(remote.dataset_id, live_probe::CONTINUOUS_DATASET_ID, "one dataset per probe");
    let (local_ids, local_discovery) = sessions(&manager, live_probe::CONTINUOUS_DATASET_ID, &local_probe);
    let (remote_ids, remote_discovery) = sessions(&manager, &remote.dataset_id, REMOTE);
    assert!(!local_ids.is_empty());
    assert_eq!(remote.event_count, manager.dataset(live_probe::CONTINUOUS_DATASET_ID).unwrap().event_count, "same events");
    assert_eq!(remote_ids, local_ids, "same sessions, up to the probe id");
    assert_eq!(remote_discovery, local_discovery, "same discovery, up to the probe id");
    drop(runtime);
    let _ = std::fs::remove_dir_all(root);
}
