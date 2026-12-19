//! 2.67.34 (lot 7a, cœur OIRAN-POLARIS #14 7648825633) — gardes de la
//! réception mTLS au central, sur un vrai serveur TLS en boucle locale et un
//! vrai client rustls : AC du déploiement générée pour le test, certificats
//! de sonde signés, et une AC étrangère.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CENTRAL_NAME: &str = "central.oiran.test";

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

struct Central {
    address: SocketAddr,
    root: PathBuf,
    ca: Authority,
    _directory: PathBuf,
}

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-ingest-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

async fn start_central(name: &str) -> Central {
    let directory = temporary(name);
    let ca = authority("OIRAN deployment CA (test)");
    let (server, server_key) = leaf(&ca, CENTRAL_NAME, ExtendedKeyUsagePurpose::ServerAuth);
    std::fs::write(directory.join("ca.pem"), ca.certificate.pem()).unwrap();
    std::fs::write(directory.join("central.pem"), server.pem()).unwrap();
    std::fs::write(directory.join("central.key"), server_key.serialize_pem()).unwrap();
    let tls = oiran_ingest::server_tls_config(&directory.join("ca.pem"), &directory.join("central.pem"), &directory.join("central.key")).unwrap();
    let root = directory.join("received");
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = oiran_ingest::IngestConfig { root: root.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety_policy() };
    tokio::spawn(oiran_ingest::serve(listener, tls, config));
    Central { address, root, ca, _directory: directory }
}

fn disk_safety_policy() -> disk_safety::Policy {
    disk_safety::Policy::default()
}

fn client_config(central_ca: &Authority, identity: Option<(&rcgen::Certificate, &KeyPair)>) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(central_ca.certificate.der().clone()).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    match identity {
        Some((certificate, key)) => builder
            .with_client_auth_cert(vec![CertificateDer::from(certificate.der().to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

/// Lit une réponse HTTP/1.1 jusqu'à la fin de ses en-têtes ; renvoie le code
/// et les octets lus après les en-têtes.
async fn read_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<(u16, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            let code = head.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()?;
            return Some((code, buffer[end + 4..].to_vec()));
        }
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await.ok()?.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Envoie `body` avec `Expect: 100-continue` (le corps ne part qu'après le
/// 100 ; une réponse finale anticipée — déjà reçu, refus — arrive sans corps
/// envoyé), ou seulement ses `cut` premiers octets puis coupe ; renvoie
/// `(code HTTP, corps)` ou `None` si aucune réponse HTTP.
async fn put_segment(central: &Central, config: rustls::ClientConfig, probe_id: &str, run: &str, seq: u64, sha: &str, body: &[u8], cut: Option<usize>) -> Option<(u16, String)> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(central.address).await.ok()?;
    let mut tls = connector.connect(ServerName::try_from(CENTRAL_NAME).unwrap(), tcp).await.ok()?;
    let head = format!(
        "PUT /v1/probes/{probe_id}/segments/{run}/{seq} HTTP/1.1\r\nhost: {CENTRAL_NAME}\r\nx-oiran-segment-sha256: {sha}\r\ncontent-length: {}\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes()).await.ok()?;
    tls.flush().await.ok()?;
    let (code, mut rest) = read_head(&mut tls).await?;
    let code = if code == 100 {
        match cut {
            Some(cut) => {
                tls.write_all(&body[..cut]).await.ok()?;
                tls.flush().await.ok()?;
                // Connexion coupée au milieu du segment : la socket est
                // fermée sans fin TLS propre.
                drop(tls);
                return None;
            }
            None => {
                tls.write_all(body).await.ok()?;
                tls.flush().await.ok()?;
            }
        }
        let (code, after) = read_head(&mut tls).await?;
        rest = after;
        code
    } else {
        code
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut rest)).await;
    Some((code, String::from_utf8_lossy(&rest).into_owned()))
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

fn segment() -> (Vec<u8>, String) {
    let body: Vec<u8> = (0..20_000).flat_map(|n| format!("{{\"event_id\":\"evt-{n:08}\"}}\n").into_bytes()).collect();
    let sha = event_schema::sha256_hex(&body);
    (body, sha)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_probe_segment_is_received_once_and_acknowledged_7a() {
    let central = start_central("ok").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let (body, sha) = segment();
    let config = || client_config(&central.ca, Some((&certificate, &key)));
    let (code, ack) = put_segment(&central, config(), "probe-a", "20261212T000000Z", 1, &sha, &body, None).await.expect("a response");
    assert_eq!(code, 201, "{ack}");
    let ack: serde_json::Value = serde_json::from_str(&ack).unwrap();
    assert_eq!(ack["status"], "received");
    assert_eq!(ack["sha256"], serde_json::json!(sha));
    let stored = oiran_ingest::segment_path(&central.root, "probe-a", "20261212T000000Z", 1);
    assert_eq!(std::fs::read(&stored).unwrap(), body);
    // Idempotent : le même segment renvoyé n'est pas doublé.
    let (code, ack) = put_segment(&central, config(), "probe-a", "20261212T000000Z", 1, &sha, &body, None).await.unwrap();
    assert_eq!(code, 200, "{ack}");
    assert!(ack.contains("already_received"));
    assert_eq!(files_under(&central.root), vec!["probe-a/20261212T000000Z/seg-00000001.jsonl", "probe-a/20261212T000000Z/seg-00000001.sha256"]);
    // Même clé, autre contenu : refusé, l'original reste.
    let mut other = body.clone();
    other[0] = b' ';
    let (code, _) = put_segment(&central, config(), "probe-a", "20261212T000000Z", 1, &event_schema::sha256_hex(&other), &other, None).await.unwrap();
    assert_eq!(code, 409);
    assert_eq!(std::fs::read(&stored).unwrap(), body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_checksum_is_refused_and_nothing_is_written_7a() {
    let central = start_central("sha").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let (body, _) = segment();
    let wrong = event_schema::sha256_hex(b"another segment");
    let (code, reply) = put_segment(&central, client_config(&central.ca, Some((&certificate, &key))), "probe-a", "run1", 1, &wrong, &body, None).await.unwrap();
    assert_eq!(code, 422, "{reply}");
    assert!(reply.contains("SEGMENT_SHA256_OR_SIZE_MISMATCH"));
    assert_eq!(files_under(&central.root), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_probe_id_other_than_the_certificate_is_refused_7a() {
    let central = start_central("id").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let (body, sha) = segment();
    let (code, reply) = put_segment(&central, client_config(&central.ca, Some((&certificate, &key))), "probe-b", "run1", 1, &sha, &body, None).await.unwrap();
    assert_eq!(code, 403, "{reply}");
    assert!(reply.contains("PROBE_ID_NOT_CERTIFICATE"));
    assert_eq!(files_under(&central.root), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_of_another_authority_or_none_is_refused_7a() {
    let central = start_central("ca").await;
    let foreign = authority("foreign CA");
    let (certificate, key) = leaf(&foreign, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let (body, sha) = segment();
    let foreign_reply = put_segment(&central, client_config(&central.ca, Some((&certificate, &key))), "probe-a", "run1", 1, &sha, &body, None).await;
    assert_eq!(foreign_reply, None, "a certificate of another CA gets no HTTP answer");
    let anonymous = put_segment(&central, client_config(&central.ca, None), "probe-a", "run1", 1, &sha, &body, None).await;
    assert_eq!(anonymous, None, "a probe without certificate gets no HTTP answer");
    assert_eq!(files_under(&central.root), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_cut_mid_segment_leaves_nothing_and_the_resend_is_received_once_7a() {
    let central = start_central("cut").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let (body, sha) = segment();
    let config = || client_config(&central.ca, Some((&certificate, &key)));
    let cut = put_segment(&central, config(), "probe-a", "run1", 7, &sha, &body, Some(body.len() / 2)).await;
    assert_eq!(cut, None);
    // Le serveur voit la coupure et retire son fichier temporaire.
    let mut remaining = files_under(&central.root);
    for _ in 0..50 {
        if remaining.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        remaining = files_under(&central.root);
    }
    assert_eq!(remaining, Vec::<String>::new(), "nothing visible nor temporary after a cut");
    let (code, _) = put_segment(&central, config(), "probe-a", "run1", 7, &sha, &body, None).await.unwrap();
    assert_eq!(code, 201);
    let (code, _) = put_segment(&central, config(), "probe-a", "run1", 7, &sha, &body, None).await.unwrap();
    assert_eq!(code, 200);
    assert_eq!(files_under(&central.root), vec!["probe-a/run1/seg-00000007.jsonl", "probe-a/run1/seg-00000007.sha256"]);
    assert_eq!(std::fs::read(oiran_ingest::segment_path(&central.root, "probe-a", "run1", 7)).unwrap(), body);
}

/// L'unité du central est générique et sans capacité ; le modèle d'env laisse
/// adresse, AC et certificat à remplir.
#[test]
fn the_ingest_unit_is_generic_7a() {
    let deployment = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("deployment");
    let unit = std::fs::read_to_string(deployment.join("oiran-ingest.service")).unwrap();
    let settings: Vec<&str> = unit.lines().filter(|line| !line.trim_start().starts_with('#')).collect();
    let value = |key: &str| settings.iter().find_map(|line| line.strip_prefix(&format!("{key}="))).map(str::trim);
    assert_eq!(value("EnvironmentFile"), Some("/etc/oiran/ingest.env"));
    assert_eq!(value("User"), Some("oiran-ingest"));
    assert_eq!(value("CapabilityBoundingSet"), Some(""));
    assert_eq!(value("AmbientCapabilities"), Some(""));
    let digits_only = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    for setting in &settings {
        assert!(!setting.split(|c: char| !c.is_ascii_digit() && c != '.').any(|token| token.split('.').count() == 4 && token.split('.').all(digits_only)), "no IP address");
    }
    let example = std::fs::read_to_string(deployment.join("oiran-ingest.env.example")).unwrap();
    for name in ["OIRAN_INGEST_BIND", "OIRAN_INGEST_CA", "OIRAN_INGEST_CERT", "OIRAN_INGEST_KEY"] {
        assert!(example.lines().any(|line| line.starts_with(&format!("{name}=REPLACE_WITH_"))), "{name} left to fill");
    }
}

/// 0.3.0 (R1 point 2, cœur OIRAN-POLARIS #14 7661201386) — l'état de
/// réception de la sonde (`<racine>/<probe>/status.json`) suit chaque réponse
/// du vrai serveur mTLS : 201 compte le segment et le note comme dernier
/// segment ; 200 (déjà reçu) ne recompte pas ; 409, 422 et 403 deviennent le
/// dernier refus (code HTTP et code d'erreur) sans toucher au compte ; une
/// clé invalide n'écrit rien ; aucun fichier temporaire ne reste.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_status_follows_every_answer_r1_2() {
    let central = start_central("status").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let config = || client_config(&central.ca, Some((&certificate, &key)));
    let status = |probe: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(oiran_ingest::status_path(&central.root, probe)).unwrap()).unwrap()
    };
    let (body, sha) = segment();
    assert_eq!(put_segment(&central, config(), "probe-a", "run1", 1, &sha, &body, None).await.unwrap().0, 201);
    let first = status("probe-a");
    assert_eq!(first["segments_received"], 1);
    assert_eq!(first["last_segment"]["run"], "run1");
    assert_eq!(first["last_segment"]["seq"], 1);
    assert!(first["last_segment"]["received_at_ms"].as_u64().unwrap() > 0);
    assert!(first["last_refusal"].is_null());
    // Déjà reçu : pas recompté.
    assert_eq!(put_segment(&central, config(), "probe-a", "run1", 1, &sha, &body, None).await.unwrap().0, 200);
    assert_eq!(status("probe-a")["segments_received"], 1);
    // 409 : même clé, autre contenu.
    let mut other = body.clone();
    other[0] = b' ';
    assert_eq!(put_segment(&central, config(), "probe-a", "run1", 1, &event_schema::sha256_hex(&other), &other, None).await.unwrap().0, 409);
    let refused = status("probe-a");
    assert_eq!(refused["last_refusal"]["status"], 409);
    assert_eq!(refused["last_refusal"]["code"], "SEGMENT_ALREADY_RECEIVED_WITH_ANOTHER_SHA256");
    assert_eq!(refused["segments_received"], 1);
    assert_eq!(refused["last_segment"]["seq"], 1, "the last segment stays");
    // 422 : somme fausse.
    let wrong = event_schema::sha256_hex(b"another segment");
    assert_eq!(put_segment(&central, config(), "probe-a", "run1", 2, &wrong, &body, None).await.unwrap().0, 422);
    assert_eq!(status("probe-a")["last_refusal"]["code"], "SEGMENT_SHA256_OR_SIZE_MISMATCH");
    assert_eq!(status("probe-a")["last_refusal"]["seq"], 2);
    // Un deuxième segment accepté.
    assert_eq!(put_segment(&central, config(), "probe-a", "run1", 2, &sha, &body, None).await.unwrap().0, 201);
    assert_eq!(status("probe-a")["segments_received"], 2);
    assert_eq!(status("probe-a")["last_segment"]["seq"], 2);
    // 403 : la sonde se présente sous un autre identifiant ; noté sous celui-ci.
    assert_eq!(put_segment(&central, config(), "probe-b", "run1", 1, &sha, &body, None).await.unwrap().0, 403);
    let other_probe = status("probe-b");
    assert_eq!(other_probe["last_refusal"]["status"], 403);
    assert_eq!(other_probe["last_refusal"]["code"], "PROBE_ID_NOT_CERTIFICATE");
    assert_eq!(other_probe["segments_received"], 0);
    // Clé invalide : aucun état écrit.
    let _ = put_segment(&central, config(), "Probe_A", "run1", 1, &sha, &body, None).await;
    assert!(!central.root.join("Probe_A").exists());
    // Aucun fichier temporaire d'état.
    let leftovers: Vec<String> = std::fs::read_dir(central.root.join("probe-a")).unwrap().flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.ends_with(".part")).collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// 0.4.0 (Analyzer 2.67.69, point i, cœur #16 7874168274) — battement par la
/// liaison mTLS : `PUT /v1/probes/{id}/heartbeat` sans corps.
async fn put_heartbeat(central: &Central, config: rustls::ClientConfig, probe_id: &str) -> Option<u16> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(central.address).await.ok()?;
    let mut tls = connector.connect(ServerName::try_from(CENTRAL_NAME).unwrap(), tcp).await.ok()?;
    let head = format!("PUT /v1/probes/{probe_id}/heartbeat HTTP/1.1\r\nhost: {CENTRAL_NAME}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    tls.write_all(head.as_bytes()).await.ok()?;
    tls.flush().await.ok()?;
    Some(read_head(&mut tls).await?.0)
}

/// 0.4.0 — un battement accepté pose `last_heartbeat_ms` sans compter de
/// segment ; une sonde qui se présente sous un autre identifiant est refusée
/// (403) et le refus est noté (`kind` = `heartbeat`) sans battement ; un
/// certificat d'une autre AC n'atteint pas la route (rien d'écrit).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heartbeat_updates_the_probe_status_without_a_segment_2_67_69() {
    let central = start_central("heartbeat").await;
    let (certificate, key) = leaf(&central.ca, "probe-a", ExtendedKeyUsagePurpose::ClientAuth);
    let config = || client_config(&central.ca, Some((&certificate, &key)));
    let status = |probe: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(oiran_ingest::status_path(&central.root, probe)).unwrap()).unwrap()
    };
    assert_eq!(put_heartbeat(&central, config(), "probe-a").await, Some(200));
    let first = status("probe-a");
    let at = first["last_heartbeat_ms"].as_u64().expect("heartbeat recorded");
    assert!(at > 0);
    assert_eq!(first["segments_received"], 0);
    assert!(first["last_segment"].is_null() && first["last_refusal"].is_null());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(put_heartbeat(&central, config(), "probe-a").await, Some(200));
    assert!(status("probe-a")["last_heartbeat_ms"].as_u64().unwrap() > at, "each heartbeat moves the mark");
    // Sous un autre identifiant : refusé, noté, sans battement.
    assert_eq!(put_heartbeat(&central, config(), "probe-b").await, Some(403));
    let other = status("probe-b");
    assert_eq!(other["last_refusal"]["status"], 403);
    assert_eq!(other["last_refusal"]["code"], "PROBE_ID_NOT_CERTIFICATE");
    assert_eq!(other["last_refusal"]["kind"], "heartbeat");
    assert!(other["last_heartbeat_ms"].is_null());
    // Certificat d'une autre AC : poignée refusée, rien d'écrit.
    let stranger = authority("another CA");
    let (foreign, foreign_key) = leaf(&stranger, "probe-c", ExtendedKeyUsagePurpose::ClientAuth);
    assert_ne!(put_heartbeat(&central, client_config(&central.ca, Some((&foreign, &foreign_key))), "probe-c").await, Some(200));
    assert!(!oiran_ingest::status_path(&central.root, "probe-c").exists());
}
