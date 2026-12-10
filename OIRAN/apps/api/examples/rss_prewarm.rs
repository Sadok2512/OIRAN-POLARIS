//! 2.66.4-r1 (cœur OIRAN-POLARIS #14 7592245413 §2 ; garde M en deux étapes,
//! CLAUDE1 7591927857) — banc mémoire du PRÉCHAUFFAGE complet, hors service.
//!
//! Charge l'état de l'API sur un espace de travail (comme `oiran-api`, sans
//! écouter de port), import continu coupé : `install_session_filter_cache_prewarm`
//! exécute alors le préchauffage de démarrage, qui émet
//! `SESSIONS_FILTER_PREWARM_RSS` après chaque phase. Le banc imprime ensuite
//! le pic du processus.
//!
//! ```text
//! OIRAN_WORKSPACE=<espace avec le jeu publié> \
//! OIRAN_CONTINUOUS_IMPORT_ENABLED=0 \
//! systemd-run --user --scope -p MemoryMax=8G \
//!   target/release/examples/rss_prewarm 2>&1 | grep -E 'PREWARM_(RSS|READY)|stage='
//! ```
//!
//! Avec les jeux fictifs : même commande, la racine fictive configurée
//! contenant les 18 `SYNTH-*` déjà importés (`registry.json`). Aucune
//! identité ni valeur n'est imprimée : des tailles et des durées.

use oiran_api::{install_session_filter_cache_prewarm, ApiConfig, AppState};
use std::path::PathBuf;

fn status_kb(name: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn stage(name: &str) {
    println!(
        "stage={name} vmrss_kb={} vmhwm_kb={}",
        status_kb("VmRSS:"),
        status_kb("VmHWM:")
    );
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    stage("baseline");
    let workspace = PathBuf::from(
        std::env::var("OIRAN_WORKSPACE").map_err(|_| "OIRAN_WORKSPACE is required")?,
    );
    let mut config = ApiConfig::from_workspace(&workspace).with_default_polaris_config();
    config.continuous_import_enabled = false;
    let started = std::time::Instant::now();
    let state = tokio::task::spawn_blocking(move || AppState::load(config))
        .await
        .map_err(|error| error.to_string())??;
    stage("after-load");
    // Le préchauffage attend ses index compacts (tâches tokio) : il bloque ce
    // fil, pas le runtime.
    tokio::task::block_in_place(|| install_session_filter_cache_prewarm(&state));
    stage("after-prewarm");
    // Même relâchement sur la base et sur le candidat : `vmrss_kb` de
    // `after-prewarm-trim` est la mémoire que la génération RETIENT.
    live_probe::release_publication_heap_pages();
    stage("after-prewarm-trim");
    println!("prewarm_total_ms={}", started.elapsed().as_millis());
    Ok(())
}
