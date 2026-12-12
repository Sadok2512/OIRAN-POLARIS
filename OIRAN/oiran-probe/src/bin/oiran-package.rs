//! `oiran-package` (Analyzer 2.67.42, lot P) — paquet signé de la sonde.
//! `keygen --dir D` (hors dépôt) ; `build --version V --binary B
//! --deployment DIR --key D/signing.key --out OUT`. Aucune clé sur la sortie.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let mut options = std::collections::BTreeMap::new();
    while let Some(flag) = args.next() {
        let (Some(name), Some(value)) = (flag.strip_prefix("--"), args.next()) else {
            eprintln!("oiran-package: bad arguments");
            return ExitCode::from(2);
        };
        options.insert(name.to_owned(), value);
    }
    let option = |name: &str| options.get(name).map(PathBuf::from).ok_or_else(|| format!("--{name} required"));
    let outcome = match command.as_str() {
        "keygen" => option("dir").and_then(|dir| oiran_probe::package::keygen(&dir)).map(|(private, public)| serde_json::json!({"private_key": private, "public_key": public})),
        "build" => (|| {
            let version = options.get("version").cloned().ok_or("--version required")?;
            let tar = oiran_probe::package::build(&oiran_probe::package::BuildInputs {
                version: &version,
                binary: &option("binary")?,
                deployment: &option("deployment")?,
                signing_key: &option("key")?,
                out: &option("out")?,
            })?;
            Ok::<_, String>(serde_json::json!({"package": tar, "version": version}))
        })(),
        _ => Err("usage: oiran-package keygen|build ...".to_owned()),
    };
    match outcome {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", serde_json::json!({"status": "refused", "code": error}));
            ExitCode::FAILURE
        }
    }
}
