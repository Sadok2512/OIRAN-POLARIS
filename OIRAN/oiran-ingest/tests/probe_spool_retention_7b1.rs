//! 2.67.38 (lot 7b.1, cœur OIRAN-POLARIS #14 7649656960) — rétention du spool
//! de la sonde, de bout en bout : la vraie barrière de rétention du spool, le
//! vrai envoi et le vrai central mTLS. Central coupé → la capture continue tant
//! qu'il reste des segments accusés à retirer, puis s'arrête proprement ;
//! aucun non accusé retiré ; reprise sans perte quand le central revient.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oiran_probe::probe_send::{client_tls_config, drain_once, Central};
use oiran_probe::probe_spool::{read_ack, retention_gate, ProbeSpool};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};

const CENTRAL_NAME: &str = "central.oiran.test";
const PROBE: &str = "probe-a";
const RUN: &str = "r1765500000";
const SEGMENT_BYTES: u64 = 16 * 1024;

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-7b1-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn pki(directory: &Path) -> (PathBuf, (PathBuf, PathBuf), (PathBuf, PathBuf)) {
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "OIRAN deployment CA (test)");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let ca = params.self_signed(&ca_key).unwrap();
    std::fs::write(directory.join("ca.pem"), ca.pem()).unwrap();
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![usage];
        let certificate = params.signed_by(&key, &ca, &ca_key).unwrap();
        let paths = (directory.join(format!("{name}.pem")), directory.join(format!("{name}.key")));
        std::fs::write(&paths.0, certificate.pem()).unwrap();
        std::fs::write(&paths.1, key.serialize_pem()).unwrap();
        paths
    };
    (directory.join("ca.pem"), leaf(CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth), leaf(PROBE, ExtendedKeyUsagePurpose::ClientAuth))
}

fn spooled(spool: &Path) -> BTreeMap<u64, Vec<u8>> {
    let directory = spool.join(PROBE).join(RUN);
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(directory).unwrap().filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(seq) = name.strip_prefix("seg-").and_then(|rest| rest.strip_suffix(".jsonl")) {
            found.insert(seq.parse().unwrap(), std::fs::read(entry.path()).unwrap());
        }
    }
    found
}

fn line(n: u64) -> String {
    format!("{{\"event_id\":\"evt-{n:08}\",\"pad\":\"{}\"}}", "y".repeat(80))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_central_lets_capture_run_on_acknowledged_room_then_stop_and_resume_without_loss_7b1() {
    let root = temporary("retention");
    let (ca, (central_certificate, central_key), (probe_certificate, probe_key)) = pki(&root);
    let received = root.join("received");
    let tls = oiran_ingest::server_tls_config(&ca, &central_certificate, &central_key).unwrap();
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() }));
    // Central coupé : un port fermé.
    let down = {
        let closed = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        closed.local_addr().unwrap()
    };
    let central = |address| Central {
        address,
        server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
        tls: Arc::new(client_tls_config(&ca, &probe_certificate, &probe_key).unwrap()),
    };
    let drain = |address: SocketAddr, spool: PathBuf| {
        let central = central(address);
        tokio::task::spawn_blocking(move || drain_once(&central, &spool, PROBE).unwrap())
    };
    let spool = root.join("spool");
    // Plafond : cinq segments.
    let cap = 5 * (SEGMENT_BYTES + 200);
    let mut writer = ProbeSpool::open(&spool, PROBE, RUN, SEGMENT_BYTES, retention_gate(PROBE.into(), cap, Box::new(|_| Ok(())))).unwrap();
    let mut n = 0u64;
    let mut append_until_closed = |writer: &mut ProbeSpool, count: usize| -> Result<(), String> {
        let target = writer.closed_segments().len() + count;
        while writer.closed_segments().len() < target {
            n += 1;
            writer.append(&line(n))?;
        }
        Ok(())
    };
    // (1) Central joignable : quatre segments écrits, envoyés, accusés.
    append_until_closed(&mut writer, 4).unwrap();
    let acknowledged_copies = spooled(&spool);
    let report = drain(up, spool.clone()).await.unwrap();
    assert_eq!((report.acknowledged, report.pending), (4, 0), "{report:?}");
    assert_eq!(read_ack(&spool.join(PROBE)).unwrap().unwrap().seq, 4);
    // (2) Central coupé : la capture continue en retirant les accusés, puis s'arrête.
    let mut stopped = None;
    let mut removed_acknowledged_before_stop = false;
    for _ in 0..64 {
        if let Err(error) = append_until_closed(&mut writer, 1) {
            stopped = Some(error);
            break;
        }
        let report = drain(down, spool.clone()).await.unwrap();
        assert!(report.retry.is_some() && report.acknowledged == 0, "{report:?}");
        removed_acknowledged_before_stop |= !spooled(&spool).contains_key(&1);
    }
    let stopped = stopped.expect("the capture stops once the spool is full of unacknowledged segments");
    assert!(stopped.starts_with("SPOOL_FULL_UNACKNOWLEDGED"), "{stopped}");
    assert!(removed_acknowledged_before_stop, "the capture went on by removing acknowledged segments");
    let left = spooled(&spool);
    let last = *left.keys().max().unwrap();
    assert!(last > 5, "more segments written than the cap holds: {last}");
    assert!((1..=4).all(|seq| !left.contains_key(&seq)), "all acknowledged segments were removed first");
    assert_eq!(left.keys().copied().collect::<Vec<_>>(), (5..=last).collect::<Vec<_>>(), "no unacknowledged segment removed");
    assert_eq!(read_ack(&spool.join(PROBE)).unwrap().unwrap().seq, 4, "cursor unchanged while the central is cut");
    // (3) Le central revient : reprise sans perte.
    let report = drain(up, spool.clone()).await.unwrap();
    assert_eq!((report.acknowledged as u64, report.pending, report.retry.clone()), (last - 4, 0, None), "{report:?}");
    for seq in 1..=last {
        let stored = std::fs::read(oiran_ingest::segment_path(&received, PROBE, RUN, seq)).unwrap();
        let expected = if seq <= 4 { &acknowledged_copies[&seq] } else { &left[&seq] };
        assert_eq!(&stored, expected, "segment {seq} received whole, once");
    }
    let stored = std::fs::read_dir(received.join(PROBE).join(RUN)).unwrap().filter_map(Result::ok).filter(|entry| entry.file_name().to_string_lossy().ends_with(".jsonl")).count();
    assert_eq!(stored as u64, last, "0 loss, 0 duplicate");
    let _ = std::fs::remove_dir_all(root);
}
