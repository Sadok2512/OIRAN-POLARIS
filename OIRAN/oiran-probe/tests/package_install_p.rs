//! 2.67.42 (lot P, cœur OIRAN-POLARIS #14 7651348778) — paquet signé et
//! installation idempotente de la sonde, sur les vrais binaires
//! (`oiran-package`, `oiran-probe`) et le vrai script
//! (`deployment/oiran-probe-install.sh`), dans une racine de test (jamais le
//! vrai `/opt`).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temporary(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oiran-lot-p-{label}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn deployment() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("deployment")
}

fn package_tool(args: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_oiran-package")).args(args).output().unwrap();
    (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned())
}

fn build(version: &str, binary: &Path, key: &Path, out: &Path) -> PathBuf {
    let (ok, report) = package_tool(&["build", "--version", version, "--binary", binary.to_str().unwrap(), "--deployment", deployment().to_str().unwrap(), "--key", key.to_str().unwrap(), "--out", out.to_str().unwrap()]);
    assert!(ok, "{report}");
    out.join(format!("oiran-probe-{version}.tar"))
}

struct Bench {
    root: PathBuf,
    work: PathBuf,
    key: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Self {
        let work = temporary(label);
        let root = work.join("root");
        let keys = work.join("keys");
        let (ok, report) = package_tool(&["keygen", "--dir", keys.to_str().unwrap()]);
        assert!(ok, "{report}");
        assert!(!report.contains("PRIVATE KEY"), "no key on the output");
        assert_eq!(std::fs::metadata(keys.join("signing.key")).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::create_dir_all(root.join("etc/oiran")).unwrap();
        std::fs::copy(keys.join("signing.pub.pem"), root.join("etc/oiran/oiran-probe-signing.pub.pem")).unwrap();
        // Configuration de l'opérateur, valide pour `--check`.
        std::fs::create_dir_all(work.join("ring")).unwrap();
        std::fs::write(work.join("deployment.key"), [0x42u8; 32]).unwrap();
        std::fs::set_permissions(work.join("deployment.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let bench = Bench { root, key: keys.join("signing.key"), work };
        bench.write_env("probe-env");
        bench
    }

    fn write_env(&self, probe_id: &str) {
        std::fs::write(
            self.root.join("etc/oiran/probe.env"),
            format!(
                "OIRAN_PROBE_ID={probe_id}\nOIRAN_PROBE_SOURCE={}\nOIRAN_PROBE_SPOOL={}\nOIRAN_PROBE_KEY_FILE={}\n",
                self.work.join("ring").display(),
                self.work.join("spool").display(),
                self.work.join("deployment.key").display()
            ),
        )
        .unwrap();
    }

    fn script(&self, args: &[&str]) -> (i32, String) {
        let output = Command::new("sh").arg(deployment().join("oiran-probe-install.sh")).args(args).args(["--root", self.root.to_str().unwrap()]).output().unwrap();
        (output.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)))
    }

    fn link(&self, name: &str) -> Option<String> {
        std::fs::read_link(self.root.join("opt/oiran-probe").join(name)).ok().map(|target| target.file_name().unwrap().to_string_lossy().into_owned())
    }

    fn releases(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root.join("opt/oiran-probe/releases")).map(|entries| entries.filter_map(Result::ok).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        names.sort();
        names
    }
}

#[test]
fn install_update_rollback_and_idempotence_p() {
    let bench = Bench::new("cycle");
    let binary = Path::new(env!("CARGO_BIN_EXE_oiran-probe"));
    let packages = bench.work.join("packages");
    let v1 = build("1.0.0", binary, &bench.key, &packages);
    let v2 = build("2.0.0", binary, &bench.key, &packages);
    // Installation.
    let (code, output) = bench.script(&["install", v1.to_str().unwrap()]);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("systemd skipped"), "never systemd in a test root: {output}");
    assert_eq!((bench.link("current"), bench.link("previous")), (Some("1.0.0".into()), None));
    let unit = bench.root.join("etc/systemd/system/oiran-probe.service");
    assert_eq!(std::fs::read(&unit).unwrap(), std::fs::read(deployment().join("oiran-probe.service")).unwrap());
    assert!(bench.root.join("etc/systemd/system/oiran-probe.service.d/central.conf.example").is_file());
    let installed = bench.root.join("opt/oiran-probe/current/bin/oiran-probe");
    assert_eq!(std::fs::metadata(&installed).unwrap().permissions().mode() & 0o111, 0o111, "the binary is executable");
    // Idempotent : la même installation ne change rien.
    let env_before = std::fs::read(bench.root.join("etc/oiran/probe.env")).unwrap();
    let (code, output) = bench.script(&["install", v1.to_str().unwrap()]);
    assert_eq!(code, 0, "{output}");
    assert_eq!((bench.link("current"), bench.link("previous")), (Some("1.0.0".into()), None));
    assert_eq!(bench.releases(), vec!["1.0.0"]);
    assert_eq!(std::fs::read(bench.root.join("etc/oiran/probe.env")).unwrap(), env_before, "the operator's configuration is never overwritten");
    // Mise à jour.
    let (code, output) = bench.script(&["install", v2.to_str().unwrap()]);
    assert_eq!(code, 0, "{output}");
    assert_eq!((bench.link("current"), bench.link("previous")), (Some("2.0.0".into()), Some("1.0.0".into())));
    // Retour arrière.
    let (code, output) = bench.script(&["rollback"]);
    assert_eq!(code, 0, "{output}");
    assert_eq!((bench.link("current"), bench.link("previous")), (Some("1.0.0".into()), Some("2.0.0".into())));
    assert_eq!(bench.releases(), vec!["1.0.0", "2.0.0"], "no release removed");
    // Même version, autre contenu : refusée.
    let other = build("2.0.0", Path::new(env!("CARGO_BIN_EXE_oiran-package")), &bench.key, &bench.work.join("other"));
    let (code, output) = bench.script(&["install", other.to_str().unwrap()]);
    assert_eq!(code, 3, "{output}");
    assert!(output.contains("RELEASE_EXISTS_WITH_ANOTHER_PACKAGE"));
    assert_eq!(bench.link("current"), Some("1.0.0".into()));
}

#[test]
fn a_forged_or_foreign_signature_and_a_failing_check_switch_nothing_p() {
    let bench = Bench::new("refusals");
    let binary = Path::new(env!("CARGO_BIN_EXE_oiran-probe"));
    let v1 = build("1.0.0", binary, &bench.key, &bench.work.join("packages"));
    assert_eq!(bench.script(&["install", v1.to_str().unwrap()]).0, 0);
    // Paquet modifié (somme recalculée) : la signature le refuse.
    let forged_dir = bench.work.join("forged");
    let forged = build("3.0.0", binary, &bench.key, &forged_dir);
    let mut bytes = std::fs::read(&forged).unwrap();
    let last = bytes.len() - 2048;
    bytes[last] ^= 0x01;
    std::fs::write(&forged, &bytes).unwrap();
    std::fs::write(forged.with_extension("tar.sha256"), format!("{}\n", event_schema::sha256_hex(&bytes))).unwrap();
    let (code, output) = bench.script(&["install", forged.to_str().unwrap()]);
    assert_eq!(code, 3, "{output}");
    assert!(output.contains("PACKAGE_SIGNATURE_INVALID"));
    // Somme fausse : refusée avant la signature.
    std::fs::write(forged.with_extension("tar.sha256"), "00\n").unwrap();
    let (code, output) = bench.script(&["install", forged.to_str().unwrap()]);
    assert_eq!(code, 3, "{output}");
    assert!(output.contains("PACKAGE_SHA256_MISMATCH"));
    // Signé par une autre clé : refusé.
    let foreign_keys = bench.work.join("foreign-keys");
    assert!(package_tool(&["keygen", "--dir", foreign_keys.to_str().unwrap()]).0);
    let foreign = build("3.0.0", binary, &foreign_keys.join("signing.key"), &bench.work.join("foreign"));
    let (code, output) = bench.script(&["install", foreign.to_str().unwrap()]);
    assert_eq!(code, 3, "{output}");
    assert!(output.contains("PACKAGE_SIGNATURE_INVALID"));
    // `--check` en échec : aucune bascule, et la release créée est retirée.
    let v3 = build("3.0.0", binary, &bench.key, &bench.work.join("v3"));
    bench.write_env("Not_A_Probe_Id");
    let (code, output) = bench.script(&["install", v3.to_str().unwrap()]);
    assert_eq!(code, 4, "{output}");
    assert!(output.contains("PROBE_ID_INVALID") && output.contains("CHECK_FAILED"), "{output}");
    assert_eq!(bench.link("current"), Some("1.0.0".into()), "current unchanged");
    assert_eq!(bench.releases(), vec!["1.0.0"], "nothing left of the refused releases");
    // Retour arrière sans release précédente : refusé.
    bench.write_env("probe-env");
    let (code, output) = bench.script(&["rollback"]);
    assert_eq!(code, 5, "{output}");
}

/// La copie reste un geste opérateur : ni le script ni l'outil n'ouvrent de
/// session distante.
#[test]
fn no_remote_session_in_the_installation_tools_p() {
    let script = std::fs::read_to_string(deployment().join("oiran-probe-install.sh")).unwrap();
    let tool = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/package.rs")).unwrap();
    for text in [&script, &tool] {
        for forbidden in ["ssh ", "scp ", "rsync ", "curl ", "wget "] {
            assert!(!text.lines().filter(|line| !line.trim_start().starts_with('#') && !line.trim_start().starts_with("//")).any(|line| line.contains(forbidden)), "{forbidden}");
        }
    }
}

/// 2.67.57 (R1, cœur OIRAN-POLARIS #14 7670286011) — `enroll --bundle` :
/// le paquet d'enrôlement téléchargé est installé dans
/// R/var/lib/oiran-probe/enroll (0700, fichiers 0600), puis le fichier
/// téléchargé est effacé ; un paquet avec un autre nom n'installe rien et
/// reste en place ; aucune clé sur la sortie.
#[test]
fn enrollment_bundle_is_installed_then_erased_2_67_57() {
    let bench = Bench::new("enroll");
    let content = bench.work.join("bundle-content");
    std::fs::create_dir_all(&content).unwrap();
    let names = ["ca.pem", "probe.pem", "probe.key", "deployment.key"];
    for name in names {
        std::fs::write(content.join(name), format!("content of {name}")).unwrap();
    }
    let tar = |out: &Path, entries: &[&str]| {
        let status = Command::new("tar").arg("-cf").arg(out).arg("-C").arg(&content).args(entries).status().unwrap();
        assert!(status.success());
    };
    // Un nom de trop : refusé, rien d'installé, le fichier reste.
    std::fs::write(content.join("extra"), "x").unwrap();
    let foreign = bench.work.join("foreign-enroll.tar");
    tar(&foreign, &["ca.pem", "probe.pem", "probe.key", "deployment.key", "extra"]);
    let (code, output) = bench.script(&["enroll", "--bundle", foreign.to_str().unwrap()]);
    assert_eq!(code, 3, "{output}");
    assert!(output.contains("BUNDLE_INVALID"), "{output}");
    assert!(foreign.is_file(), "a refused bundle is kept");
    let enroll = bench.root.join("var/lib/oiran-probe/enroll");
    assert!(!enroll.join("probe.key").exists());

    let bundle = bench.work.join("oiran-probe-probe-a-enroll.tar");
    tar(&bundle, &names);
    let (code, output) = bench.script(&["enroll", "--bundle", bundle.to_str().unwrap()]);
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains("content of"), "no bundle content on the output: {output}");
    assert!(!bundle.exists(), "the downloaded bundle is erased after installation");
    assert_eq!(std::fs::metadata(&enroll).unwrap().permissions().mode() & 0o777, 0o700);
    for name in names {
        let path = enroll.join(name);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("content of {name}"));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{name}");
    }
    assert_eq!(std::fs::read_dir(&enroll).unwrap().count(), 4, "no staging left");
}
