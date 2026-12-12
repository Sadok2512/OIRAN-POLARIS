//! 2.67.36 (lot 7c, cœur OIRAN-POLARIS #14 7648825633) — gardes de
//! `oiran-enroll`, sur le vrai binaire : AC du déploiement, certificat du
//! central, paquet de sonde 0600 ; le paquet sert tel quel à la vraie sonde
//! contre le vrai central mTLS.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use oiran_probe::probe_send::{client_tls_config, drain_once, Central};
use oiran_probe::probe_spool::{read_ack, ProbeSpool};

const CENTRAL_NAME: &str = "central.oiran.test";

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-7c-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn enroll(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_oiran-enroll")).args(args).output().unwrap();
    (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned(), String::from_utf8_lossy(&output.stderr).into_owned())
}

/// Entrées d'un tar ustar : (nom, mode, contenu).
fn untar(bytes: &[u8]) -> Vec<(String, String, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset + 512 <= bytes.len() && bytes[offset] != 0 {
        let header = &bytes[offset..offset + 512];
        let text = |from: usize, to: usize| String::from_utf8_lossy(&header[from..to]).trim_end_matches('\0').to_owned();
        let size = usize::from_str_radix(text(124, 135).trim(), 8).unwrap();
        let stored: u32 = u32::from_str_radix(text(148, 154).trim(), 8).unwrap();
        let mut copy = header.to_vec();
        copy[148..156].copy_from_slice(b"        ");
        assert_eq!(copy.iter().map(|&byte| u32::from(byte)).sum::<u32>(), stored, "tar checksum");
        entries.push((text(0, 100), text(100, 107), bytes[offset + 512..offset + 512 + size].to_vec()));
        offset += 512 + size.div_ceil(512) * 512;
    }
    entries
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrolled_probe_sends_to_the_enrolled_central_with_the_deployment_key_7c() {
    let root = temporary("ok");
    let ca_dir = root.join("ca");
    let (ok, init_out, init_err) = enroll(&["init", "--dir", ca_dir.to_str().unwrap(), "--central-name", CENTRAL_NAME]);
    assert!(ok, "{init_out}");
    assert_eq!(mode(&ca_dir), 0o700);
    assert_eq!(mode(&ca_dir.join("ca.key")), 0o600);
    assert_eq!(mode(&ca_dir.join("central.key")), 0o600);
    let key = root.join("deployment.key");
    let key_bytes: Vec<u8> = (0..32u8).map(|n| n.wrapping_mul(37).wrapping_add(11)).collect();
    std::fs::write(&key, &key_bytes).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bundle = root.join("probe-a.tar");
    let (ok, probe_out, probe_err) = enroll(&["probe", "--dir", ca_dir.to_str().unwrap(), "--probe-id", "probe-a", "--pseudonym-key", key.to_str().unwrap(), "--out", bundle.to_str().unwrap()]);
    assert!(ok, "{probe_out}");
    assert_eq!(mode(&bundle), 0o600, "one bundle, 0600");
    let entries = untar(&std::fs::read(&bundle).unwrap());
    let names: Vec<&str> = entries.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(names, vec!["ca.pem", "probe.pem", "probe.key", "deployment.key"]);
    assert!(entries.iter().all(|(_, mode, _)| mode == "0000600"), "entries 0600");
    assert_eq!(entries[3].2, key_bytes, "the deployment pseudonym key of lot 4");
    assert_eq!(entries[0].2, std::fs::read(ca_dir.join("ca.pem")).unwrap());
    // Aucune clé sur la sortie : ni la clé de pseudonyme (brute ou hex), ni une clé PEM.
    let hex: String = key_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    for output in [&init_out, &init_err, &probe_out, &probe_err] {
        assert!(!output.contains("PRIVATE KEY") && !output.contains(&hex), "no key on the output: {output}");
        assert!(!output.as_bytes().windows(32).any(|window| window == key_bytes.as_slice()));
    }
    // Extraction par l'opérateur (ici en Rust), puis vrai central + vraie sonde.
    let enrolled = root.join("enroll");
    std::fs::create_dir_all(&enrolled).unwrap();
    for (name, _, data) in &entries {
        std::fs::write(enrolled.join(name), data).unwrap();
    }
    let tls = oiran_ingest::server_tls_config(&ca_dir.join("ca.pem"), &ca_dir.join("central.pem"), &ca_dir.join("central.key")).unwrap();
    let received = root.join("received");
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root: received.clone(), max_segment_bytes: oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES, disk_policy: disk_safety::Policy::default() }));
    let spool = root.join("spool");
    let mut writer = ProbeSpool::open(&spool, "probe-a", "r1765500000", 1 << 20, Box::new(|_| Ok(()))).unwrap();
    writer.append("{\"event_id\":\"evt-1\"}").unwrap();
    writer.close().unwrap();
    let central = Central {
        address,
        server_name: rustls::pki_types::ServerName::try_from(CENTRAL_NAME).unwrap(),
        tls: Arc::new(client_tls_config(&enrolled.join("ca.pem"), &enrolled.join("probe.pem"), &enrolled.join("probe.key")).unwrap()),
    };
    let report = tokio::task::spawn_blocking({
        let spool = spool.clone();
        move || drain_once(&central, &spool, "probe-a").unwrap()
    })
    .await
    .unwrap();
    assert_eq!((report.acknowledged, report.fatal.clone()), (1, None), "{report:?}");
    assert_eq!(read_ack(&spool.join("probe-a")).unwrap().map(|cursor| cursor.seq), Some(1));
    assert!(oiran_ingest::segment_path(&received, "probe-a", "r1765500000", 1).is_file());
    // Le certificat porte le probe_id : il ne vaut pas pour une autre sonde.
    let certificate = rustls_pemfile::certs(&mut std::io::BufReader::new(&entries[1].2[..])).next().unwrap().unwrap();
    assert!(oiran_ingest::certificate_names_probe(&certificate, "probe-a"));
    assert!(!oiran_ingest::certificate_names_probe(&certificate, "probe-b"));
}

#[test]
fn enrolment_refuses_to_generate_keys_or_overwrite_7c() {
    let root = temporary("refuse");
    let ca_dir = root.join("ca");
    assert!(enroll(&["init", "--dir", ca_dir.to_str().unwrap(), "--central-name", CENTRAL_NAME]).0);
    let ca_before = std::fs::read(ca_dir.join("ca.key")).unwrap();
    let (ok, out, _) = enroll(&["init", "--dir", ca_dir.to_str().unwrap(), "--central-name", CENTRAL_NAME]);
    assert!(!ok && out.contains("CA_ALREADY_EXISTS"));
    assert_eq!(std::fs::read(ca_dir.join("ca.key")).unwrap(), ca_before, "the CA is never overwritten");
    let key = root.join("deployment.key");
    let bundle = root.join("probe-a.tar");
    let probe = |bundle: &Path| enroll(&["probe", "--dir", ca_dir.to_str().unwrap(), "--probe-id", "probe-a", "--pseudonym-key", key.to_str().unwrap(), "--out", bundle.to_str().unwrap()]);
    let (ok, out, _) = probe(&bundle);
    assert!(!ok && out.contains("PSEUDONYM_KEY_MISSING"), "{out}");
    assert!(!key.exists(), "the pseudonym key is never generated");
    assert!(!bundle.exists());
    std::fs::write(&key, [7u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ok, out, _) = probe(&bundle);
    assert!(!ok && out.contains("PSEUDONYM_KEY_PERMISSIONS_NOT_0600"), "{out}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(probe(&bundle).0);
    let (ok, out, _) = probe(&root.join("again.tar"));
    assert!(!ok && out.contains("PROBE_ALREADY_ENROLLED"), "{out}");
    let (ok, out, _) = enroll(&["probe", "--dir", ca_dir.to_str().unwrap(), "--probe-id", "probe-b", "--pseudonym-key", key.to_str().unwrap(), "--out", bundle.to_str().unwrap()]);
    assert!(!ok && out.contains("BUNDLE_ALREADY_EXISTS"), "{out}");
    let (ok, out, _) = enroll(&["probe", "--dir", ca_dir.to_str().unwrap(), "--probe-id", "Probe_B", "--pseudonym-key", key.to_str().unwrap(), "--out", root.join("b.tar").to_str().unwrap()]);
    assert!(!ok && out.contains("PROBE_ID_INVALID"), "{out}");
}

/// La copie du paquet est un geste opérateur : l'outil n'ouvre aucune
/// connexion et ne lance aucune commande.
#[test]
fn enrolment_automates_nothing_over_the_network_7c() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["enroll.rs", "bin/oiran-enroll.rs"] {
        let text = std::fs::read_to_string(source.join(file)).unwrap();
        for forbidden in ["std::process::Command", "TcpStream", "UdpSocket", "\"ssh", "\"scp"] {
            assert!(!text.contains(forbidden), "{file} contains {forbidden}");
        }
    }
}
