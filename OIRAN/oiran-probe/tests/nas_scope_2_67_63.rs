//! 2.67.63 (cœur OIRAN-POLARIS #14 7698459158, 7699655790) — le vrai binaire
//! `oiran-probe` sur un anneau où la K_SEAF (SBI) et le NAS chiffré (N2) sont
//! dans des fichiers différents : le NAS est déchiffré, y compris au segment
//! suivant, et aucune clé ne sort de la mémoire de la sonde.
//!
//! Données fabriquées : K_SEAF et identité du vecteur KDF public de srsRAN
//! (`test_generate_k_amf`), déjà utilisé par les tests de `decoder-nas`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const K_SEAF: &str = "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548";
const SUPI_DIGITS: &str = "901700000021309";
const RUN: &str = "20261212T000000Z";

const REGISTRATION_REQUEST: [u8; 19] = [
    0x7e, 0x00, 0x41, 0x79, 0x00, 13, 0x01, 0x09, 0xf1, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x31, 0x90,
];
const AUTHENTICATION_REQUEST: [u8; 7] = [0x7e, 0x00, 0x56, 0x00, 0x02, 0x00, 0x00];
const SECURITY_MODE_COMMAND: [u8; 15] =
    [0x7e, 0x03, 0x11, 0x22, 0x33, 0x44, 0x00, 0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xf0, 0xf0];
/// Configuration Update Command chiffré (128-NEA2, NAS COUNT descendant 1).
const CIPHERED: [u8; 10] = [0x7e, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0x6c, 0x76, 0x26];

fn temporary(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-probe-nas-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// Un pcap classique (Ethernet / IPv4) des charges `(protocole IP, montant, transport)`.
fn pcap(path: &Path, packets: &[(u8, bool, Vec<u8>)]) {
    let mut file = Vec::new();
    file.extend(0xa1b2_c3d4u32.to_le_bytes());
    file.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    file.extend(65_535u32.to_le_bytes());
    file.extend(1u32.to_le_bytes());
    for (index, (protocol, uplink, transport)) in packets.iter().enumerate() {
        let mut frame = vec![0u8; 12];
        frame.extend([0x08, 0x00, 0x45, 0x00]);
        frame.extend(((20 + transport.len()) as u16).to_be_bytes());
        frame.extend([0, 0, 0, 0, 64, *protocol, 0, 0]);
        // Adresses de documentation (RFC 5737).
        let (gnb, core) = ([192, 0, 2, 1], [192, 0, 2, 2]);
        let (source, destination) = if *uplink { (gnb, core) } else { (core, gnb) };
        frame.extend(source);
        frame.extend(destination);
        frame.extend(transport);
        file.extend((1_795_200_000u32 + index as u32).to_le_bytes());
        file.extend(0u32.to_le_bytes());
        file.extend((frame.len() as u32).to_le_bytes());
        file.extend((frame.len() as u32).to_le_bytes());
        file.extend(frame);
    }
    fs::write(path, file).unwrap();
}

fn ngap(procedure: u8, downlink: bool, nas: &[u8]) -> Vec<u8> {
    let mut ies: Vec<(u16, Vec<u8>)> = Vec::new();
    if downlink {
        ies.push((10, vec![0x00, 0x01]));
    }
    ies.push((85, vec![0x00, 0x07]));
    let mut pdu = vec![nas.len() as u8];
    pdu.extend(nas);
    ies.push((38, pdu));
    let mut value = vec![0x00];
    value.extend((ies.len() as u16).to_be_bytes());
    for (id, body) in ies {
        value.extend(id.to_be_bytes());
        value.push(0x00);
        value.push(body.len() as u8);
        value.extend(body);
    }
    let mut message = vec![0x00, procedure, 0x40, value.len() as u8];
    message.extend(value);
    message
}

fn n2_packet(downlink: bool, tsn: u32, nas: &[u8]) -> (u8, bool, Vec<u8>) {
    let payload = ngap(if downlink { 4 } else { 15 }, downlink, nas);
    let (source, destination) = if downlink { (38_412u16, 33_492u16) } else { (33_492, 38_412) };
    let mut sctp = Vec::new();
    sctp.extend(source.to_be_bytes());
    sctp.extend(destination.to_be_bytes());
    sctp.extend([0, 0, 0, 1, 0, 0, 0, 0]);
    sctp.extend([0, 3]);
    sctp.extend(((16 + payload.len()) as u16).to_be_bytes());
    sctp.extend(tsn.to_be_bytes());
    sctp.extend([0, 0]);
    sctp.extend((tsn as u16).to_be_bytes());
    sctp.extend(60u32.to_be_bytes());
    sctp.extend(&payload);
    while sctp.len() % 4 != 0 {
        sctp.push(0);
    }
    (132, !downlink, sctp)
}

/// La réponse 200 de confirmation 5G-AKA de l'AUSF, en HTTP/2 clair.
fn sbi_confirmation() -> (u8, bool, Vec<u8>) {
    let body = format!(r#"{{"authResult":"AUTHENTICATION_SUCCESS","supi":"imsi-{SUPI_DIGITS}","kseaf":"{K_SEAF}"}}"#);
    let mut http = Vec::new();
    // HEADERS : `:status 200`, puis `content-type: application/json`.
    let mut block = vec![0x88, 0x0f, 0x10, 16];
    block.extend(b"application/json");
    for (kind, flags, payload) in [(1u8, 0x04u8, block.as_slice()), (0, 0x01, body.as_bytes())] {
        http.extend(&(payload.len() as u32).to_be_bytes()[1..]);
        http.extend([kind, flags, 0, 0, 0, 1]);
        http.extend(payload);
    }
    let mut tcp = Vec::new();
    tcp.extend(7777u16.to_be_bytes());
    tcp.extend(51_001u16.to_be_bytes());
    tcp.extend([0, 0, 3, 232, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend(http);
    (6, false, tcp)
}

fn ring_name(plane: &str, seq: u64) -> String {
    format!("{plane}_{RUN}_{seq:05}_20261212000000.pcapng")
}

/// Tous les fichiers sous `root`.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn a_k_seaf_read_on_sbi_deciphers_the_n2_of_other_segments_2_67_63() {
    let root = temporary("ring");
    let (source, spool) = (root.join("ring"), root.join("spool"));
    fs::create_dir_all(&source).unwrap();
    // seq 1 : la K_SEAF (SBI) et l'attachement avec un premier message chiffré
    // (N2) ; seq 2 : le même UE, après la rotation.
    pcap(&source.join(ring_name("sbi", 1)), &[sbi_confirmation()]);
    pcap(
        &source.join(ring_name("n2", 1)),
        &[
            n2_packet(false, 1, &REGISTRATION_REQUEST),
            n2_packet(true, 1, &AUTHENTICATION_REQUEST),
            n2_packet(true, 2, &SECURITY_MODE_COMMAND),
            n2_packet(true, 3, &CIPHERED),
        ],
    );
    pcap(&source.join(ring_name("n2", 2)), &[n2_packet(true, 4, &CIPHERED)]);
    // 2.67.64 (cœur #14 7702503281) — les fichiers que le runbook R1 dépose
    // dans l'anneau de la sonde de test sont ceux de cette garde.
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let runbook = fs::read_to_string(repository.join("deployment/r1-lab-remote-probe.md")).unwrap();
    for plane in ["SBI", "N2"] {
        let fixture = format!("oiran-probe/tests/fixtures/nas_scope/{plane}.pcap");
        let committed = fs::read(repository.join(&fixture)).unwrap_or_default();
        assert!(committed == fs::read(source.join(ring_name(&plane.to_ascii_lowercase(), 1))).unwrap(), "{fixture}");
    }
    assert!(runbook.contains("oiran-probe/tests/fixtures/nas_scope"), "the R1 runbook feeds these files");
    let key = root.join("deployment.key");
    fs::write(&key, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_oiran-probe"))
        .args(["--source", source.to_str().unwrap(), "--spool", spool.to_str().unwrap(), "--probe-id", "probe-nas", "--key", key.to_str().unwrap(), "--once"])
        .output()
        .unwrap();
    let journal = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "{journal}");

    // Le SBI d'un `seq` passe avant son N2, et l'ordre des `seq` est gardé.
    let spooled: Vec<String> = journal
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["event"] == "PROBE_SEGMENT_SPOOLED")
        .map(|line| line["segment"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(spooled, [ring_name("sbi", 1), ring_name("n2", 1), ring_name("n2", 2)]);

    let events: Vec<serde_json::Value> = files(&spool)
        .iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "jsonl"))
        .flat_map(|path| fs::read_to_string(path).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect::<Vec<serde_json::Value>>())
        .collect();
    let named = |name: &str| events.iter().filter(|event| event["message_name"].as_str().is_some_and(|message| message.contains(name))).count();
    let names: Vec<&str> = events.iter().filter_map(|event| event["message_name"].as_str()).collect();
    assert!(named("Security Mode Command") > 0, "the N2 capture is decoded: {names:?}");
    assert!(events.iter().any(|event| event["interface"] == "SBI"), "the SBI capture is decoded: {names:?}");
    assert_eq!(named("Configuration Update Command"), 2, "ciphered NAS read in both N2 segments: {names:?}");
    assert_eq!(named("NAS chiffré"), 0, "{names:?}");

    // Aucune clé ni identité en clair dans ce que la sonde écrit : journal,
    // spool (ce qui part au central) et états.
    let raw_key: Vec<u8> = (0..K_SEAF.len()).step_by(2).map(|at| u8::from_str_radix(&K_SEAF[at..at + 2], 16).unwrap()).collect();
    let mut written: Vec<(String, Vec<u8>)> = files(&spool).into_iter().map(|path| (path.display().to_string(), fs::read(path).unwrap())).collect();
    assert!(written.len() >= 3);
    written.push(("journal".into(), journal.into_bytes()));
    for (name, bytes) in written {
        let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        // 16 caractères consécutifs suffisent : aucun fragment de la clé.
        for at in 0..=K_SEAF.len() - 16 {
            assert!(!text.contains(&K_SEAF[at..at + 16]), "{name}: key fragment");
        }
        assert!(!bytes.windows(16).any(|window| window == &raw_key[..16] || window == &raw_key[16..]), "{name}: raw key");
        assert!(!text.contains(SUPI_DIGITS), "{name}: subscriber identity");
    }
    let _ = fs::remove_dir_all(root);
}
