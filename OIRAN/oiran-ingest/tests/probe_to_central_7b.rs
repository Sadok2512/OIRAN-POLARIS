//! 2.67.35 (lot 7b, cœur OIRAN-POLARIS #14 7648825633) — gardes de bout en
//! bout : le vrai envoi de la sonde (`oiran_probe::probe_send`, synchrone) vers
//! le vrai central (`oiran_ingest::serve`, mTLS), sur la boucle locale, avec un
//! relais TCP qui coupe une connexion au milieu d'un segment.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use oiran_probe::probe_send::{drain_once, Central};
use oiran_probe::probe_spool::{read_ack, ProbeSpool, SpoolCursor};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CENTRAL_NAME: &str = "central.oiran.test";
const PROBE: &str = "probe-a";

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

fn authority(name: &str) -> Authority {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    Authority { certificate: params.self_signed(&key).unwrap(), key }
}

fn leaf(authority: &Authority, name: &str, usage: ExtendedKeyUsagePurpose) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![usage];
    (params.signed_by(&key, &authority.certificate, &authority.key).unwrap(), key)
}

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-7b-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

struct Bench {
    directory: PathBuf,
    ca: Authority,
    central: SocketAddr,
    received: PathBuf,
    spool: PathBuf,
}

/// Central mTLS réel et spool de sonde de `segments` segments fermés.
async fn bench(name: &str, segments: usize) -> Bench {
    let directory = temporary(name);
    let ca = authority("OIRAN deployment CA (test)");
    let (server, server_key) = leaf(&ca, CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth);
    std::fs::write(directory.join("ca.pem"), ca.certificate.pem()).unwrap();
    std::fs::write(directory.join("central.pem"), server.pem()).unwrap();
    std::fs::write(directory.join("central.key"), server_key.serialize_pem()).unwrap();
    let tls = oiran_ingest::server_tls_config(&directory.join("ca.pem"), &directory.join("central.pem"), &directory.join("central.key")).unwrap();
    let received = directory.join("received");
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let central = listener.local_addr().unwrap();
    let config = oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() };
    tokio::spawn(oiran_ingest::serve(listener, tls, config));
    let spool = directory.join("spool");
    let mut writer = ProbeSpool::open(&spool, PROBE, "r1765500000", 256 * 1024, Box::new(|_| Ok(()))).unwrap();
    for segment in 0..segments {
        for line in 0..6_000 {
            writer.append(&format!("{{\"event_id\":\"evt-{segment:02}-{line:06}\",\"pad\":\"{}\"}}", "x".repeat(24))).unwrap();
            if writer.closed_segments().len() > segment {
                break;
            }
        }
        writer.close().unwrap();
    }
    assert_eq!(writer.closed_segments().len(), segments);
    Bench { directory, ca, central, received, spool }
}

fn probe_identity(bench: &Bench, authority: &Authority, name: &str) -> (PathBuf, PathBuf) {
    let (certificate, key) = leaf(authority, name, ExtendedKeyUsagePurpose::ClientAuth);
    let certificate_path = bench.directory.join(format!("{name}-{}.pem", std::ptr::addr_of!(*authority) as usize));
    let key_path = certificate_path.with_extension("key");
    std::fs::write(&certificate_path, certificate.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (certificate_path, key_path)
}

fn central_for(bench: &Bench, address: SocketAddr, identity: &(PathBuf, PathBuf)) -> Central {
    let tls = oiran_probe::probe_send::client_tls_config(&bench.directory.join("ca.pem"), &identity.0, &identity.1).unwrap();
    Central { address, server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(), tls: Arc::new(tls) }
}

/// Relais TCP : la connexion numéro `cut_connection` (à partir de 1) est
/// coupée dans les deux sens après `cut_after` octets sonde → central.
async fn cutting_relay(upstream: SocketAddr, cut_connection: usize, cut_after: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else { return };
            let index = counter.fetch_add(1, Ordering::SeqCst) + 1;
            let Ok(server) = tokio::net::TcpStream::connect(upstream).await else { continue };
            let limit = (index == cut_connection).then_some(cut_after);
            tokio::spawn(async move {
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let upward = async {
                    let mut forwarded = 0usize;
                    let mut buffer = vec![0u8; 16 * 1024];
                    loop {
                        let read = match client_read.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        let take = match limit {
                            Some(limit) if forwarded + read >= limit => {
                                let _ = server_write.write_all(&buffer[..limit - forwarded]).await;
                                return;
                            }
                            _ => read,
                        };
                        if server_write.write_all(&buffer[..take]).await.is_err() {
                            return;
                        }
                        forwarded += take;
                    }
                };
                let downward = async {
                    let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                };
                // La coupure ferme les deux sens d'un coup.
                tokio::select! { _ = upward => {}, _ = downward => {} }
            });
        }
    });
    (address, connections)
}

fn files_under(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let relative = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                // 0.3.0 — l'état de réception de la sonde (`<probe>/status.json`)
                // n'est pas un fichier de segment ; il est gardé à part
                // (`ingest_status_follows_every_answer_r1_2`).
                if relative.split('/').count() == 2 && relative.ends_with("/status.json") {
                    continue;
                }
                found.push(relative);
            }
        }
    }
    found.sort();
    found
}

fn spooled_segment(bench: &Bench, seq: u64) -> Vec<u8> {
    std::fs::read(bench.spool.join(PROBE).join("r1765500000").join(format!("seg-{seq:08}.jsonl"))).unwrap()
}

async fn drain(central: Central, spool: PathBuf) -> oiran_probe::probe_send::DrainReport {
    tokio::task::spawn_blocking(move || drain_once(&central, &spool, PROBE).unwrap()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_cut_mid_segment_resumes_without_loss_nor_duplicate_7b() {
    let bench = bench("cut", 3).await;
    let identity = probe_identity(&bench, &bench.ca, PROBE);
    // Connexion 2 = segment 2, coupée à la moitié de son corps.
    let (relay, connections) = cutting_relay(bench.central, 2, spooled_segment(&bench, 2).len() / 2).await;
    let central = central_for(&bench, relay, &identity);
    let first = drain(central.clone(), bench.spool.clone()).await;
    assert_eq!(first.acknowledged, 1, "{first:?}");
    assert!(first.retry.is_some(), "the cut is retried: {first:?}");
    assert_eq!(read_ack(&bench.spool.join(PROBE)).unwrap(), Some(SpoolCursor { run: "r1765500000".into(), seq: 1, offset: spooled_segment(&bench, 1).len() as u64 }), "the cursor waits for the acknowledgement");
    let second = drain(central, bench.spool.clone()).await;
    assert_eq!((second.acknowledged, second.pending, second.retry.clone(), second.fatal.clone()), (2, 0, None, None), "{second:?}");
    assert_eq!(connections.load(Ordering::SeqCst), 4, "one connection per segment plus the one resend");
    assert_eq!(read_ack(&bench.spool.join(PROBE)).unwrap().unwrap().seq, 3);
    let mut expected = Vec::new();
    for seq in 1..=3u64 {
        expected.push(format!("probe-a/r1765500000/seg-{seq:08}.jsonl"));
        expected.push(format!("probe-a/r1765500000/seg-{seq:08}.sha256"));
        assert_eq!(std::fs::read(oiran_ingest::segment_path(&bench.received, PROBE, "r1765500000", seq)).unwrap(), spooled_segment(&bench, seq), "segment {seq} received whole");
    }
    expected.sort();
    assert_eq!(files_under(&bench.received), expected, "0 loss, 0 duplicate, no temporary file");
    // Un nouveau passage n'envoie rien.
    let again = drain(central_for(&bench, bench.central, &identity), bench.spool.clone()).await;
    assert_eq!((again.acknowledged, again.pending), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_checksum_is_refused_and_the_cursor_does_not_move_7b() {
    let bench = bench("sha", 2).await;
    let identity = probe_identity(&bench, &bench.ca, PROBE);
    let sidecar = bench.spool.join(PROBE).join("r1765500000").join("seg-00000002.sha256");
    std::fs::write(&sidecar, format!("{}\n", event_schema::sha256_hex(b"not this segment"))).unwrap();
    for _ in 0..2 {
        let report = drain(central_for(&bench, bench.central, &identity), bench.spool.clone()).await;
        assert!(report.retry.as_deref().is_some_and(|reason| reason.contains("CENTRAL_HTTP_422")), "{report:?}");
        assert_eq!(read_ack(&bench.spool.join(PROBE)).unwrap().map(|cursor| cursor.seq), Some(1), "cursor unchanged on segment 2");
    }
    assert_eq!(files_under(&bench.received), vec!["probe-a/r1765500000/seg-00000001.jsonl", "probe-a/r1765500000/seg-00000001.sha256"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_certificate_of_another_authority_sends_nothing_and_keeps_its_cursor_7b() {
    let bench = bench("ca", 1).await;
    let foreign = authority("foreign CA");
    let identity = probe_identity(&bench, &foreign, PROBE);
    let report = drain(central_for(&bench, bench.central, &identity), bench.spool.clone()).await;
    assert_eq!(report.acknowledged, 0, "{report:?}");
    assert!(report.retry.is_some() && report.fatal.is_none(), "{report:?}");
    assert_eq!(read_ack(&bench.spool.join(PROBE)).unwrap(), None);
    assert_eq!(files_under(&bench.received), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_naming_another_probe_stops_the_sending_7b() {
    let bench = bench("id", 1).await;
    let identity = probe_identity(&bench, &bench.ca, "probe-b");
    let report = drain(central_for(&bench, bench.central, &identity), bench.spool.clone()).await;
    assert!(report.fatal.as_deref().is_some_and(|reason| reason.contains("CENTRAL_HTTP_403")), "{report:?}");
    assert_eq!(read_ack(&bench.spool.join(PROBE)).unwrap(), None);
    assert_eq!(files_under(&bench.received), Vec::<String>::new());
}

/// 0.5.0 / 0.4.0 (Analyzer 2.67.69, point i, cœur #16 7874168274) — le
/// battement de la vraie sonde (`send_heartbeat`) vers le vrai central mTLS :
/// accusé et `last_heartbeat_ms` posé sans segment ; certificat qui nomme une
/// autre sonde → refus durable et `last_refusal` (`kind` = `heartbeat`) ;
/// certificat d'une autre AC → réessai, rien d'écrit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_probe_heartbeat_reaches_the_central_and_a_refusal_is_recorded_2_67_69() {
    use oiran_probe::probe_send::{send_heartbeat, SendOutcome};
    let bench = bench("heartbeat", 0).await;
    let status = |probe: &str| -> Option<serde_json::Value> {
        std::fs::read(oiran_ingest::status_path(&bench.received, probe)).ok().map(|bytes| serde_json::from_slice(&bytes).unwrap())
    };
    let beat = |central: Central, probe: &'static str| tokio::task::spawn_blocking(move || send_heartbeat(&central, probe));
    let own = probe_identity(&bench, &bench.ca, PROBE);
    assert_eq!(beat(central_for(&bench, bench.central, &own), PROBE).await.unwrap(), SendOutcome::Acknowledged(200));
    let recorded = status(PROBE).expect("status written");
    assert!(recorded["last_heartbeat_ms"].as_u64().is_some_and(|at| at > 0), "{recorded}");
    assert_eq!(recorded["segments_received"], 0);
    assert_eq!(files_under(&bench.received), Vec::<String>::new(), "no segment file");
    // Certificat de probe-b présenté sous probe-c : refus durable, noté.
    let other = probe_identity(&bench, &bench.ca, "probe-b");
    let refused = beat(central_for(&bench, bench.central, &other), "probe-c").await.unwrap();
    assert!(matches!(&refused, SendOutcome::Fatal(reason) if reason.contains("CENTRAL_HTTP_403")), "{refused:?}");
    let noted = status("probe-c").expect("refusal recorded");
    assert_eq!((noted["last_refusal"]["status"].as_u64(), noted["last_refusal"]["kind"].as_str()), (Some(403), Some("heartbeat")));
    assert!(noted["last_heartbeat_ms"].is_null());
    // Autre AC : la poignée échoue, réessai au prochain battement, rien d'écrit.
    let foreign = authority("foreign CA");
    let stranger = probe_identity(&bench, &foreign, "probe-d");
    assert!(matches!(beat(central_for(&bench, bench.central, &stranger), "probe-d").await.unwrap(), SendOutcome::Retry(_)));
    assert!(status("probe-d").is_none());
}
