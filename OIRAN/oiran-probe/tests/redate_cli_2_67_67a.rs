//! 2.67.67-a (cœur OIRAN-POLARIS #16 7754164385, point 1) — `oiran-probe
//! redate`, la commande du runbook R1 (4.4), par le vrai binaire.

use std::path::Path;
use std::process::Command;

#[test]
fn the_redate_command_redates_a_set_and_reports_without_paths_2_67_67a() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let root = std::env::temp_dir().join(format!("oiran-redate-cli-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let (sbi, n2) = (root.join(".sbi.tmp"), root.join(".n2.tmp"));
    for (target, file) in [(&sbi, "SBI.pcap"), (&n2, "N2.pcap")] {
        std::fs::copy(workspace.join("oiran-probe/tests/fixtures/nas_scope").join(file), target).unwrap();
    }
    let before: Vec<Vec<u8>> = [&sbi, &n2].iter().map(|path| std::fs::read(path).unwrap()).collect();
    let output = Command::new(env!("CARGO_BIN_EXE_oiran-probe")).arg("redate").arg(&sbi).arg(&n2).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains(root.to_str().unwrap()), "aucun chemin dans la ligne");
    let line: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(line["event"], "PROBE_REDATE");
    assert_eq!(line["files"], 2);
    let latest = before.iter().filter_map(|bytes| oiran_probe::redate::latest_packet_s(bytes).unwrap()).max().unwrap();
    assert_eq!(line["latest_before_s"], latest);
    let (shift, now) = (line["shift_s"].as_u64().unwrap(), line["now_s"].as_u64().unwrap());
    assert_eq!(shift, now - latest);
    let after_latest = [&sbi, &n2].iter().filter_map(|path| oiran_probe::redate::latest_packet_s(&std::fs::read(path).unwrap()).unwrap()).max().unwrap();
    assert_eq!(after_latest, now, "le dernier paquet de l'ensemble est à maintenant");
    let garbage = root.join("garbage.pcap");
    std::fs::write(&garbage, [7u8; 40]).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_oiran-probe")).arg("redate").arg(&garbage).output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}
