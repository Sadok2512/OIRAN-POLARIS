//! 2.67.39 (lot 8a, cœur OIRAN-POLARIS #14 7650072381) — sessions de bout en
//! bout entre sondes : le jeu de référence N2+N3+N4 importé par l'Analyzer en
//! une sonde, et le même anneau COUPÉ EN TROIS SONDES (une interface par
//! sonde), chacune passée par la vraie chaîne sonde → `oiran-ingest` (mTLS)
//! → worker distant : mêmes regroupements de bout en bout.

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

/// Regroupements comparables entre jeux : par session de bout en bout, les
/// genres de ses membres, ses liens (type, empreinte de la clé, genres réunis,
/// niveau), le nombre de contextes UE rattachés et ses pseudonymes d'abonné.
fn groupings(report: &correlation_engine::e2e::E2eReport) -> Vec<String> {
    let mut out: Vec<String> = report
        .sessions
        .iter()
        .map(|session| {
            let mut kinds: Vec<&str> = session.members.iter().map(|member| member.kind.as_str()).collect();
            kinds.sort();
            let mut links: Vec<String> = session
                .links
                .iter()
                .map(|link| {
                    let mut kinds: Vec<&str> = link.members.iter().map(|member| member.kind.as_str()).collect();
                    kinds.sort();
                    format!("{}:{}:{kinds:?}:{:?}", link.key_type, link.key_digest, link.level)
                })
                .collect();
            links.sort();
            links.dedup();
            format!("{kinds:?} {links:?} contexts={} subscribers={:?}", session.subscriber_contexts.len(), session.subscriber_pseudonyms)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn the_reference_dataset_cut_in_three_probes_gives_the_end_to_end_groupings_of_one_probe_8a() {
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
    // (3) Mêmes regroupements de bout en bout.
    let single = manager.e2e_sessions(Some(&[live_probe::CONTINUOUS_DATASET_ID.to_owned()])).unwrap();
    let split = manager.e2e_sessions(Some(&remote_datasets)).unwrap();
    assert!(single.sessions.iter().any(|session| session.members.len() > 1), "the single probe links its sessions: {single:?}");
    assert!(split.sessions.iter().any(|session| session.probes.len() == 3), "an end-to-end session spans the three probes: {split:?}");
    assert_eq!(split.ambiguous_keys, single.ambiguous_keys);
    assert_eq!(split.redundant_keys, single.redundant_keys);
    // 2.67.40 (cœur 7650481864, mesure) — le pseudonyme d'IP de l'UE est porté
    // par les deux tunnels GTP-U (montant et descendant) de la même sonde, que
    // leurs `f_teid` réunissent déjà dans la même session de bout en bout :
    // redondant, pas ambigu. Il ne lie rien de lui-même.
    for report in [&single, &split] {
        let tunnels = report.sessions.iter().find(|session| session.members.iter().filter(|member| member.kind == "gtpu_tunnel").count() == 2);
        assert!(tunnels.is_some(), "the two tunnels end up in the same end-to-end session");
        assert!(report.ambiguous_keys.is_empty(), "{:?}", report.ambiguous_keys);
        assert_eq!(report.redundant_keys, std::collections::BTreeMap::from([("ue_ip".to_owned(), 1)]));
        assert!(report.sessions.iter().flat_map(|session| &session.links).all(|link| link.key_type != "ue_ip"), "a key with several candidates links nothing");
    }
    assert_eq!(groupings(&split), groupings(&single), "same end-to-end groupings");
    drop(runtime);
    let _ = std::fs::remove_dir_all(root);
}
