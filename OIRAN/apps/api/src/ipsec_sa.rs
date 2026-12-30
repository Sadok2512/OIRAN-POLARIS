//! oiran-api 2.68.0 (cœur OIRAN-POLARIS #17 r294 §2, lot B) — les SA IPsec
//! remises par l'opérateur au démarrage, dans un memfd scellé que systemd
//! passe sous le nom `oiran-ipsec-sa` (`LISTEN_FDS` / `LISTEN_FDNAMES` : le
//! numéro et le nom du descripteur, jamais son contenu).
//!
//! - Aucun chemin de fichier, aucune variable d'environnement ne porte une
//!   SA ; un descripteur qui n'est pas un memfd scellé est refusé sans être lu.
//! - Le memfd est lu une fois, remis à zéro, puis retiré du dépôt de systemd.
//! - Le journal ne porte que des nombres et une raison : ni SPI, ni adresse,
//!   ni clé.
//! - Les SA ne sont lues que par le worker CONTROL (`oiran_decode::ipsec_worker`).

use std::os::fd::{FromRawFd, OwnedFd};

/// Au démarrage, avant tout décodage : prend le memfd des SA s'il a été remis.
pub fn take_at_startup() {
    let variable = |name: &str| std::env::var(name).ok();
    let Some(fd) = crate::nas_handoff::inherited_named(
        ipsec_esp::FD_NAME,
        std::process::id(),
        variable("LISTEN_PID").as_deref(),
        variable("LISTEN_FDS").as_deref(),
        variable("LISTEN_FDNAMES").as_deref(),
    ) else {
        return;
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        ipsec_esp::store::record_refusal("unreadable");
        eprintln!("{}", serde_json::json!({"event": "IPSEC_SA_REFUSED", "reason": "unreadable"}));
        return;
    }
    let outcome = ipsec_esp::intake::take_and_install(unsafe { OwnedFd::from_raw_fd(fd) });
    let removed = variable("NOTIFY_SOCKET").is_some_and(|socket| {
        crate::nas_handoff::notify(&socket, &format!("FDSTOREREMOVE=1\nFDNAME={}", ipsec_esp::FD_NAME), &[]).is_ok()
    });
    eprintln!("{}", startup_log_line(outcome, removed));
}

/// La ligne de journal de la prise : nombres et raison seulement.
pub(crate) fn startup_log_line(outcome: Result<ipsec_esp::LoadReport, &'static str>, removed: bool) -> String {
    match outcome {
        Ok(report) => serde_json::json!({
            "event": "IPSEC_SA_LOADED", "loaded": report.loaded, "invalid": report.invalid,
            "ambiguous": report.ambiguous, "removed_from_store": removed,
        }),
        Err(reason) => serde_json::json!({"event": "IPSEC_SA_REFUSED", "reason": reason, "removed_from_store": removed}),
    }
    .to_string()
}

/// Les compteurs IPsec servis (`/health`, `GET /probes/{id}`, métriques d'une
/// capture) : nombres et raison, jamais un SPI, une adresse ni une clé.
pub fn counters_value(counters: &oiran_decode::IpsecCounters) -> serde_json::Value {
    serde_json::json!({
        "esp_seen": counters.esp_seen,
        "esp_decrypted": counters.esp_decrypted,
        "esp_no_sa": counters.esp_no_sa,
        "esp_auth_failed": counters.esp_auth_failed,
        "esp_replay_dropped": counters.esp_replay_dropped,
        "esp_malformed": counters.esp_malformed,
        "esp_in_udp": counters.esp_in_udp,
        "ike_seen": counters.ike_seen,
        "sa_refused_not_control": counters.sa_refused_not_control,
        "reason": counters.reason(),
        "since": "process_start",
    })
}

/// La prise des SA au démarrage, servie par `/health` : nombres seulement.
pub fn load_value() -> serde_json::Value {
    let state = oiran_decode::ipsec_load_state();
    serde_json::json!({
        "installed": state.installed,
        "loaded": state.report.loaded,
        "invalid": state.report.invalid,
        "ambiguous": state.report.ambiguous,
        "refused_reason": state.refused,
    })
}
