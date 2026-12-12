//! 2.67.31 (lot 6a, cœur OIRAN-POLARIS #14 7646818032) — le binaire
//! `oiran-probe` sur un anneau dumpcap local : `--once` verse chaque segment
//! dans le spool (segments fermés, sommes SHA-256 exactes, events tamponnés de
//! la sonde, aucun pcap) ; un second `--once` ne reverse rien ; une clé de
//! permissions trop larges est refusée.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temporary(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-probe-bin-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn spooled(spool: &Path) -> (usize, usize) {
    let (mut segments, mut lines) = (0, 0);
    for run in fs::read_dir(spool.join("probe-bin")).unwrap() {
        let run = run.unwrap().path();
        if !run.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&run).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("jsonl") {
                let bytes = fs::read(&path).unwrap();
                let digest = fs::read_to_string(path.with_extension("sha256")).unwrap();
                assert_eq!(digest.trim(), event_schema::sha256_hex(&bytes));
                for line in String::from_utf8(bytes).unwrap().lines() {
                    assert!(line.contains("\"probe_id\":\"probe-bin\""), "stamped by the probe");
                    lines += 1;
                }
                segments += 1;
            }
            assert!(!path.to_string_lossy().contains(".pcap"), "no pcap in the spool");
        }
    }
    (segments, lines)
}

#[test]
fn oiran_probe_spools_a_dumpcap_ring_once_6a() {
    let root = temporary("ring");
    let (source, spool) = (root.join("ring"), root.join("spool"));
    fs::create_dir_all(&source).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1");
    for (seq, plane) in [(1, "n2"), (1, "n3"), (1, "n4")] {
        let name = format!("{plane}_20261212T000000Z_{seq:05}_20261212000000.pcapng");
        fs::copy(fixture.join(format!("{}.pcapng", plane.to_uppercase())), source.join(name)).unwrap();
    }
    fs::write(source.join("not-a-ring-segment.pcapng"), b"ignored").unwrap();
    let key = root.join("deployment.key");
    fs::write(&key, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_oiran-probe"))
            .args(["--source", source.to_str().unwrap(), "--spool", spool.to_str().unwrap(), "--probe-id", "probe-bin", "--key", key.to_str().unwrap(), "--once"])
            .output()
            .unwrap()
    };
    let first = run();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let (segments, lines) = spooled(&spool);
    assert_eq!(segments, 3, "one closed segment per ring file");
    assert!(lines > 0);
    let second = run();
    assert!(second.status.success());
    assert_eq!(spooled(&spool), (segments, lines), "nothing spooled twice");
    // Clé trop ouverte : refusée, rien n'est écrit.
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let refused = run();
    assert!(!refused.status.success(), "a 0644 key is refused");
    let _ = fs::remove_dir_all(root);
}
