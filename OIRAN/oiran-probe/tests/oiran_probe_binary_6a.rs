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

/// 2.67.32 (lot 6b) — `--check` valide sans rien écrire ni démarrer : rapport
/// `ok` sur une configuration complète (lue dans l'environnement), et les
/// problèmes nommés sinon ; une clé absente n'est JAMAIS générée (ni par
/// `--check`, ni au démarrage).
#[test]
fn oiran_probe_check_validates_configuration_and_key_6b() {
    let root = temporary("check");
    let (source, spool) = (root.join("ring"), root.join("spool"));
    fs::create_dir_all(&source).unwrap();
    let key = root.join("deployment.key");
    let check = |envs: &[(&str, &str)], args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oiran-probe"));
        command.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
        for (name, value) in envs {
            command.env(name, value);
        }
        command.args(args).output().unwrap()
    };
    let base = [
        ("OIRAN_PROBE_SOURCE", source.to_str().unwrap()),
        ("OIRAN_PROBE_SPOOL", spool.to_str().unwrap()),
        ("OIRAN_PROBE_ID", "probe-env"),
        ("OIRAN_PROBE_KEY_FILE", key.to_str().unwrap()),
    ];
    // Clé absente : refusée, et jamais créée.
    let missing = check(&base, &["--check"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stdout).contains("KEY_MISSING"));
    let started = check(&base, &["--once"]);
    assert!(!started.status.success(), "no key: the probe does not start");
    assert!(!key.exists(), "the probe never generates the deployment key");
    assert!(!spool.exists(), "nothing written");
    fs::write(&key, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let ok = check(&base, &["--check"]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stdout));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"check\":\"ok\""));
    assert!(!spool.exists(), "--check writes nothing");
    for (problem, envs) in [
        ("PROBE_ID_INVALID", vec![("OIRAN_PROBE_ID", "Probe_1")]),
        ("SOURCE_MISSING", vec![("OIRAN_PROBE_SOURCE", "/nonexistent-oiran-ring")]),
    ] {
        let mut all: Vec<(&str, &str)> = base.iter().filter(|(name, _)| envs.iter().all(|(other, _)| other != name)).copied().collect();
        all.extend(envs);
        let output = check(&all, &["--check"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(problem), "{problem}");
    }
    // Espace disque : un seuil d'arrêt de 1 % est forcément dépassé.
    let mut full: Vec<(&str, &str)> = base.to_vec();
    full.push(("OIRAN_PROBE_DISK_STOP_PERCENT", "1"));
    let output = check(&full, &["--check"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("SPOOL_DISK_FULL"));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(String::from_utf8_lossy(&check(&base, &["--check"]).stdout).contains("KEY_PERMISSIONS_NOT_0600"));
    let _ = fs::remove_dir_all(root);
}

/// 2.67.32 (lot 6b) — l'unité systemd est générique : aucun UID numérique,
/// aucun nom de sonde, aucune adresse IP ; configuration par
/// `EnvironmentFile`, `--check` avant le démarrage, aucune capacité. Le modèle
/// de configuration ne porte aucune valeur réelle.
#[test]
fn the_probe_unit_is_generic_6b() {
    let deployment = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("deployment");
    let unit = fs::read_to_string(deployment.join("oiran-probe.service")).unwrap();
    let settings: Vec<&str> = unit.lines().filter(|line| !line.trim_start().starts_with('#')).collect();
    let value = |key: &str| settings.iter().find_map(|line| line.strip_prefix(&format!("{key}="))).map(str::trim);
    assert_eq!(value("EnvironmentFile"), Some("/etc/oiran/probe.env"));
    // 2.67.42 (lot P) — binaire de la release courante.
    assert_eq!(value("ExecStartPre"), Some("/opt/oiran-probe/current/bin/oiran-probe --check"));
    assert_eq!(value("ExecStart"), Some("/opt/oiran-probe/current/bin/oiran-probe"));
    assert_eq!(value("CapabilityBoundingSet"), Some(""));
    assert_eq!(value("AmbientCapabilities"), Some(""));
    for setting in &settings {
        let digits_only = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        if let Some(user) = setting.strip_prefix("User=").or_else(|| setting.strip_prefix("Group=")) {
            assert!(!digits_only(user.trim()), "no numeric UID/GID");
        }
        assert!(!setting.contains("--probe-id"), "no probe id in the unit");
        assert!(!setting.split(|c: char| !c.is_ascii_digit() && c != '.').any(|token| token.split('.').count() == 4 && token.split('.').all(digits_only)), "no IP address");
    }
    let example = fs::read_to_string(deployment.join("oiran-probe.env.example")).unwrap();
    for name in ["OIRAN_PROBE_ID", "OIRAN_PROBE_SOURCE"] {
        assert!(example.lines().any(|line| line.starts_with(&format!("{name}=REPLACE_WITH_"))), "{name} left to fill");
    }
}

/// 2.67.35 (lot 7b, cœur #14 7648825633) — l'unité n'ouvre que le flux vers
/// l'adresse configurée : plus de PrivateNetwork, toute adresse refusée, et le
/// complément de l'opérateur n'autorise que le central.
#[test]
fn the_probe_unit_only_opens_the_configured_central_7b() {
    let deployment = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("deployment");
    let unit = fs::read_to_string(deployment.join("oiran-probe.service")).unwrap();
    let settings: Vec<&str> = unit.lines().filter(|line| !line.trim_start().starts_with('#')).collect();
    let value = |key: &str| settings.iter().find_map(|line| line.strip_prefix(&format!("{key}="))).map(str::trim);
    assert_eq!(value("PrivateNetwork"), None);
    assert_eq!(value("IPAddressDeny"), Some("any"));
    assert_eq!(value("IPAddressAllow"), None, "no address in the generic unit");
    assert_eq!(value("RestrictAddressFamilies"), Some("AF_UNIX AF_INET AF_INET6"));
    let dropin = fs::read_to_string(deployment.join("oiran-probe.central.conf.example")).unwrap();
    let allowed: Vec<&str> = dropin.lines().filter_map(|line| line.strip_prefix("IPAddressAllow=")).collect();
    assert_eq!(allowed, vec!["REPLACE_WITH_CENTRAL_ADDRESS"]);
    let example = fs::read_to_string(deployment.join("oiran-probe.env.example")).unwrap();
    assert!(example.lines().any(|line| line == "OIRAN_PROBE_CENTRAL="), "the central is left empty: local spool by default");
}

/// 2.67.35 (lot 7b) — avec un central configuré, `--check` refuse une clé TLS
/// absente ou lisible par d'autres, et une adresse qui n'est pas adresse:port.
#[test]
fn oiran_probe_check_validates_the_central_settings_7b() {
    let root = temporary("check-central");
    let (source, spool) = (root.join("ring"), root.join("spool"));
    fs::create_dir_all(&source).unwrap();
    let key = root.join("deployment.key");
    fs::write(&key, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let tls_key = root.join("probe.key");
    let check = |address: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oiran-probe"));
        command.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
        for (name, value) in [
            ("OIRAN_PROBE_SOURCE", source.to_str().unwrap()),
            ("OIRAN_PROBE_SPOOL", spool.to_str().unwrap()),
            ("OIRAN_PROBE_ID", "probe-env"),
            ("OIRAN_PROBE_KEY_FILE", key.to_str().unwrap()),
            ("OIRAN_PROBE_CENTRAL", address),
            ("OIRAN_PROBE_CENTRAL_NAME", "central.oiran.test"),
            ("OIRAN_PROBE_CA", root.join("ca.pem").to_str().unwrap()),
            ("OIRAN_PROBE_CERT", root.join("probe.pem").to_str().unwrap()),
            ("OIRAN_PROBE_TLS_KEY", tls_key.to_str().unwrap()),
        ] {
            command.env(name, value);
        }
        String::from_utf8_lossy(&command.arg("--check").output().unwrap().stdout).into_owned()
    };
    assert!(check("central.oiran.test:8443").contains("TLS_KEY_MISSING"));
    fs::write(&tls_key, "not a key").unwrap();
    fs::set_permissions(&tls_key, fs::Permissions::from_mode(0o644)).unwrap();
    let report = check("central.oiran.test:8443");
    assert!(report.contains("TLS_KEY_PERMISSIONS_NOT_0600"), "{report}");
    assert!(report.contains("CENTRAL_ADDRESS_INVALID"), "a name is refused, only address:port: {report}");
}

/// 2.67.38 (lot 7b.1) — `--check` refuse un plafond de spool illisible ou
/// inférieur à deux segments.
#[test]
fn oiran_probe_check_validates_the_spool_cap_7b1() {
    let root = temporary("check-cap");
    let (source, spool) = (root.join("ring"), root.join("spool"));
    fs::create_dir_all(&source).unwrap();
    let key = root.join("deployment.key");
    fs::write(&key, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let check = |cap: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oiran-probe"));
        command.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
        for (name, value) in [
            ("OIRAN_PROBE_SOURCE", source.to_str().unwrap()),
            ("OIRAN_PROBE_SPOOL", spool.to_str().unwrap()),
            ("OIRAN_PROBE_ID", "probe-env"),
            ("OIRAN_PROBE_KEY_FILE", key.to_str().unwrap()),
            ("OIRAN_PROBE_MAX_SEGMENT_BYTES", "1048576"),
        ] {
            command.env(name, value);
        }
        if let Some(cap) = cap {
            command.env("OIRAN_PROBE_SPOOL_MAX_BYTES", cap);
        }
        String::from_utf8_lossy(&command.arg("--check").output().unwrap().stdout).into_owned()
    };
    assert!(check(None).contains("\"check\":\"ok\""), "default cap: {}", check(None));
    assert!(check(Some("2097152")).contains("\"check\":\"ok\""));
    assert!(check(Some("2097151")).contains("SPOOL_MAX_BYTES_INVALID"));
    assert!(check(Some("lots")).contains("SPOOL_MAX_BYTES_INVALID"));
}
