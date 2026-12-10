//! Banc mémoire « import fictif » — Analyzer 2.66.3 (cœur OIRAN-POLARIS #14
//! 7585466302 §2, garde M). Outil hors chaîne de pose.
//!
//! Importe un scénario du générateur `tools/synthetic-pcap` par la vraie
//! chaîne (`import_synthetic_dataset` : décodage, publication, callflows) et
//! écrit sur stdout, en JSON : le pic `VmHWM` du processus, le nombre de
//! sessions et la taille du dataset publié (octets, tous fichiers). Aucun
//! identifiant, aucune adresse dans la sortie.
//!
//! Usage : `cargo run --release -p live-probe --example rss_synthetic_import -- <dossier-généré> <scénario>`

use live_probe::CaptureManager;
use std::{env, fs, path::Path};

fn read_status(key: &str) -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}:")))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn tree_bytes(path: &Path) -> u64 {
    let mut total = 0;
    for entry in fs::read_dir(path).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += tree_bytes(&path);
        } else if let Ok(meta) = entry.metadata() {
            total += meta.len();
        }
    }
    total
}

fn main() {
    let generated = env::args().nth(1).expect("usage: rss_synthetic_import <generated-dir> <scenario>");
    let scenario = env::args().nth(2).expect("usage: rss_synthetic_import <generated-dir> <scenario>");
    let root = env::temp_dir().join(format!("oiran-rss-synthetic-{scenario}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let inbox = root.join("synthetic/inbox").join(&scenario);
    fs::create_dir_all(&inbox).unwrap();
    for entry in fs::read_dir(Path::new(&generated).join(&scenario)).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, inbox.join(path.file_name().unwrap())).unwrap();
    }
    let manager = CaptureManager::with_pseudonym_key_path(root.clone(), false, root.join(".oiran-pseudonym.key")).unwrap();
    manager.set_synthetic_root(root.join("synthetic")).unwrap();
    let before = read_status("VmHWM");
    let dataset = manager.import_synthetic_dataset(&scenario).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "scenario": scenario,
            "sessions": dataset.session_ids.len(),
            "vmhwm_kb_before": before,
            "vmhwm_kb": read_status("VmHWM"),
            "published_bytes": tree_bytes(&root.join("synthetic/datasets")),
        })
    );
    let _ = fs::remove_dir_all(&root);
}
