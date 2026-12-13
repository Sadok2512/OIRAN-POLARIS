//! 2.67.41 (lot 9, cœur OIRAN-POLARIS #14 7650904307) — call flow de bout en
//! bout en blocs par sonde : le jeu de référence N2+N3+N4 coupé en trois
//! sondes (une interface chacune), chacune passée par la vraie chaîne sonde →
//! `oiran-ingest` (mTLS) → worker distant. Trois blocs, ordonnés par plan
//! (accès, cœur, plan usager), jamais entrelacés ; les events de chaque bloc
//! sont ceux du call flow de sa session partielle.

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

#[test]
fn the_end_to_end_callflow_has_one_block_per_probe_ordered_by_plane_never_interleaved_9() {
    let root = temporary("e2e");
    let source = ring(&root);
    let key_path = root.join(".oiran-pseudonym.key");
    let manager = CaptureManager::with_pseudonym_key_path(root.join("mgr"), false, key_path.clone()).unwrap();
    // (1) Une sonde : import local de l'anneau entier.
    manager.start_continuous_import(import_config(source.clone())).unwrap();
    wait_for(|| manager.dataset(live_probe::CONTINUOUS_DATASET_ID).is_some_and(|dataset| dataset.checksums.len() >= PLANES.len()));
    manager.stop(live_probe::CONTINUOUS_CAPTURE_ID, "operator").unwrap();
    // (2) Trois sondes, une interface chacune, par la vraie chaîne.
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
    let mut remote_datasets = Vec::new();
    for plane in PLANES {
        let probe = format!("probe-{}", plane.to_ascii_lowercase());
        let spool = root.join(format!("spool-{probe}"));
        let mut writer = ProbeSpool::open(&spool, &probe, "r1765500000", 64 * 1024 * 1024, Box::new(|_| Ok(()))).unwrap();
        let mut decoder = ProbeDecoder::default();
        for file in ring_files(&source.join(plane)).unwrap() {
            decoder.decode_ring_file(&file, &endpoints, &probe, &key, |line| writer.append(&line)).unwrap();
            writer.close().unwrap();
        }
        let segments = writer.closed_segments().len();
        let (certificate, certificate_key) = leaf(&ca, &probe, ExtendedKeyUsagePurpose::ClientAuth, &pki);
        let central = Central {
            address,
            server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
            tls: Arc::new(client_tls_config(&pki.join("ca.pem"), &certificate, &certificate_key).unwrap()),
        };
        let report = drain_once(&central, &spool, &probe).unwrap();
        assert_eq!((report.acknowledged, report.pending), (segments, 0), "{probe}: {report:?}");
        let job = manager.start_remote_import_for_probe(&probe, &received, import_config(PathBuf::new())).unwrap();
        let remote_dataset = || manager.datasets().into_iter().find(|dataset| dataset.capture_id == job.capture_id);
        wait_for(|| remote_dataset().is_some_and(|dataset| dataset.checksums.keys().filter(|key| key.starts_with("remote:")).count() == segments));
        manager.stop(&job.capture_id, "operator").unwrap();
        remote_datasets.push(remote_dataset().unwrap().dataset_id);
    }
    // (3) Call flow de bout en bout de la session qui couvre les trois sondes.
    let split = manager.e2e_sessions(Some(&remote_datasets)).unwrap();
    let session = split.sessions.iter().find(|session| session.probes.len() == 3).expect("a session over the three probes");
    // 2.67.52 (lot 2.67.52a) — contrat paginé : la liste des blocs, puis les
    // events de chaque bloc page par page ; égal au rendu entier de 2.67.51.
    let flow = manager.e2e_callflow_page(&session.e2e_session_id, Some(&remote_datasets), None, 0, 256).unwrap().expect("its call flow");
    let reference = manager.e2e_callflow_reference_2_67_51(&session.e2e_session_id, Some(&remote_datasets)).unwrap().unwrap();
    let block_events = |probe: &str| {
        let mut events = Vec::new();
        let mut cursor = 0usize;
        loop {
            let page = manager.e2e_callflow_page(&session.e2e_session_id, Some(&remote_datasets), Some(probe), cursor, 3).unwrap().expect("a page");
            events.extend(page["events"].as_array().unwrap().iter().cloned());
            match page["pagination"]["next_cursor"].as_str() {
                Some(next) => cursor = next.parse().unwrap(),
                None => break,
            }
        }
        events
    };
    assert_eq!(flow["interleaving"], serde_json::json!("unavailable_without_common_clock"));
    assert_eq!(flow["clock"]["common_clock"], serde_json::json!(false));
    let blocks = flow["blocks"].as_array().unwrap();
    let order: Vec<(&str, &str)> = blocks.iter().map(|block| (block["probe_id"].as_str().unwrap(), block["plane"].as_str().unwrap())).collect();
    assert_eq!(order, vec![("probe-n2", "access"), ("probe-n4", "core"), ("probe-n3", "user_plane")], "3 blocks, by plane, never by time");
    let reference_blocks = reference["blocks"].as_array().unwrap();
    assert_eq!(reference_blocks.len(), blocks.len());
    for (block, expected) in blocks.iter().zip(reference_blocks) {
        let events = block_events(block["probe_id"].as_str().unwrap());
        let mut header = expected["callflow"].clone();
        let expected_events = header.as_object_mut().unwrap().remove("events").unwrap();
        assert_eq!(block["callflow"], header, "block header = 2.67.51 render without its events");
        assert_eq!(serde_json::Value::Array(events.clone()), expected_events, "pages = 2.67.51 events");
        assert_eq!(block["total_events"], serde_json::json!(events.len()));
        let ids: Vec<String> = events.iter().map(|event| event["event_id"].as_str().unwrap().to_owned()).collect();
        // Un bloc ne porte que les events de sa sonde.
        let interfaces: std::collections::BTreeSet<&str> = events.iter().map(|event| event["interface"].as_str().unwrap()).collect();
        let expected = block["probe_id"].as_str().unwrap().trim_start_matches("probe-").to_ascii_uppercase();
        assert_eq!(interfaces, [expected.as_str()].into_iter().collect(), "no interleaving across blocks");
        // Les events du bloc sont ceux du call flow de sa session partielle.
        let members = block["members"].as_array().unwrap();
        let mut expected_ids: Vec<String> = Vec::new();
        for member in members {
            let (dataset, kind, id) = (member["dataset_id"].as_str().unwrap(), member["kind"].as_str().unwrap(), member["session_id"].as_str().unwrap());
            if kind == "pdu_session" {
                let published = manager.callflow(dataset, id).expect("published call flow of the PDU session");
                expected_ids.extend(published.events.iter().map(|event| event.event_id.clone()));
            } else {
                let discovery = manager.dataset(dataset).unwrap().discovery.unwrap();
                let found: Vec<String> = match kind {
                    "pfcp_session" => discovery.pfcp_sessions.iter().find(|session| session.pfcp_session_id == id).unwrap().event_ids.clone(),
                    "gtpu_tunnel" => discovery.gtpu_tunnels.iter().find(|tunnel| tunnel.tunnel_id == id).unwrap().event_ids.clone(),
                    other => panic!("unexpected member kind {other}"),
                };
                expected_ids.extend(found);
            }
        }
        let (mut sorted_ids, mut sorted_expected) = (ids.clone(), expected_ids.clone());
        sorted_ids.sort();
        sorted_expected.sort();
        sorted_expected.dedup();
        assert_eq!(sorted_ids, sorted_expected, "block {}: the events of its partial sessions", block["probe_id"]);
        if members.len() == 1 && members[0]["kind"] == "pdu_session" {
            let published = manager.callflow(members[0]["dataset_id"].as_str().unwrap(), members[0]["session_id"].as_str().unwrap()).unwrap();
            assert_eq!(ids, published.events.iter().map(|event| event.event_id.clone()).collect::<Vec<_>>(), "same order as the published call flow");
        }
    }
    // Liens du lot 8 entre les blocs concernés.
    let links = flow["links"].as_array().unwrap();
    assert!(!links.is_empty());
    assert!(links.iter().all(|link| link["blocks"].as_array().unwrap().len() >= 2 && link["key_digest"].as_str().unwrap().starts_with("sha256:")));
    drop(runtime);
    let _ = std::fs::remove_dir_all(root);
}
