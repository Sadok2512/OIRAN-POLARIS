//! `oiran-enroll` (Analyzer 2.67.36, lot 7c) — enrôlement hors ligne au
//! central. `init --dir D --central-name NOM` puis
//! `probe --dir D --probe-id ID --pseudonym-key CLÉ --out PAQUET.tar`.
//! Le paquet (0600) est copié sur la sonde par l'opérateur et extrait par
//! `tar -xpf PAQUET.tar -C /var/lib/oiran-probe/enroll`.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let mut options = std::collections::BTreeMap::new();
    while let Some(flag) = args.next() {
        let Some(name) = flag.strip_prefix("--") else {
            eprintln!("oiran-enroll: unexpected argument {flag}");
            return ExitCode::from(2);
        };
        let Some(value) = args.next() else {
            eprintln!("oiran-enroll: --{name}: value expected");
            return ExitCode::from(2);
        };
        options.insert(name.to_owned(), value);
    }
    let option = |name: &str| options.get(name).cloned().ok_or_else(|| format!("--{name} required"));
    let outcome = match command.as_str() {
        "init" => option("dir").and_then(|dir| option("central-name").and_then(|name| oiran_ingest::enroll::init(&PathBuf::from(dir), &name))),
        "probe" => (|| {
            oiran_ingest::enroll::enroll_probe(&PathBuf::from(option("dir")?), &option("probe-id")?, &PathBuf::from(option("pseudonym-key")?), &PathBuf::from(option("out")?))
        })(),
        _ => Err("usage: oiran-enroll init|probe ...".to_owned()),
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
