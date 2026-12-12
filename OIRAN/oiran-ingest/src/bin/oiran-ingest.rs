//! `oiran-ingest` (Analyzer 2.67.34, lot 7a) — réception des segments des
//! sondes au central, en HTTPS mTLS. Configuration par l'environnement :
//! `OIRAN_INGEST_BIND`, `OIRAN_INGEST_ROOT`, `OIRAN_INGEST_CA` (AC du
//! déploiement), `OIRAN_INGEST_CERT` / `OIRAN_INGEST_KEY` (certificat du
//! central), `OIRAN_INGEST_MAX_SEGMENT_BYTES`, `OIRAN_INGEST_DISK_STOP_PERCENT`.

use std::path::PathBuf;
use std::process::ExitCode;

fn required(name: &str) -> Result<String, String> {
    std::env::var(name).ok().filter(|value| !value.is_empty()).ok_or_else(|| format!("{name} is required"))
}

async fn run() -> Result<(), String> {
    let bind: std::net::SocketAddr = required("OIRAN_INGEST_BIND")?.parse().map_err(|_| "OIRAN_INGEST_BIND is not an address:port".to_string())?;
    let root = PathBuf::from(required("OIRAN_INGEST_ROOT")?);
    let max_segment_bytes = match std::env::var("OIRAN_INGEST_MAX_SEGMENT_BYTES").ok().filter(|value| !value.trim().is_empty()) {
        Some(value) => value.trim().parse().map_err(|_| "OIRAN_INGEST_MAX_SEGMENT_BYTES is not a number".to_string())?,
        None => oiran_ingest::DEFAULT_MAX_SEGMENT_BYTES,
    };
    let mut disk_policy = disk_safety::Policy::default();
    if let Some(value) = std::env::var("OIRAN_INGEST_DISK_STOP_PERCENT").ok().filter(|value| !value.trim().is_empty()) {
        // Même règle que le spool de la sonde (`probe_spool::disk_policy`).
        let percent: u8 = value.trim().parse().ok().filter(|percent| (1..=99).contains(percent)).ok_or_else(|| "OIRAN_INGEST_DISK_STOP_PERCENT is not a percentage in 1..=99".to_string())?;
        disk_policy.stop_percent = percent;
        disk_policy.hard_limit_percent = percent;
        disk_policy.warning_percent = disk_policy.warning_percent.min(percent);
        disk_policy.information_percent = disk_policy.information_percent.min(percent);
    }
    let tls = oiran_ingest::server_tls_config(
        &PathBuf::from(required("OIRAN_INGEST_CA")?),
        &PathBuf::from(required("OIRAN_INGEST_CERT")?),
        &PathBuf::from(required("OIRAN_INGEST_KEY")?),
    )?;
    std::fs::create_dir_all(&root).map_err(|error| format!("{}: {error}", root.display()))?;
    let listener = tokio::net::TcpListener::bind(bind).await.map_err(|error| error.to_string())?;
    eprintln!("{}", serde_json::json!({"event": "ingest_listening", "port": bind.port(), "mtls": true}));
    oiran_ingest::serve(listener, tls, oiran_ingest::IngestConfig { root, max_segment_bytes, disk_policy })
        .await
        .map_err(|error| error.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", serde_json::json!({"event": "ingest_failed", "error": error}));
            ExitCode::FAILURE
        }
    }
}
