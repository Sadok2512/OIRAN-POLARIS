//! 0.1.0 (Analyzer 2.67.33, lot 6a.2, cœur OIRAN-POLARIS #14 7647296075) — la
//! sonde OIRAN autonome, sans le central. `segment` regroupe les briques
//! communes à la sonde et à la publication continue du central (live-probe les
//! réexporte) : agrégation keepalive, tampon de sérialisation, noms de segments
//! d'anneau, carte des endpoints, empreinte d'un fichier.

pub mod n3_aggregate;
pub mod nrf_heartbeat;
// 0.4.0 (lot P) — paquet versionné et signé.
pub mod package;
pub mod probe;
pub mod probe_send;
pub mod probe_spool;
// 0.4.5 (Analyzer 2.67.67-a) — redatation d'un anneau de test.
pub mod redate;
pub mod segment;

pub use segment::*;

#[cfg(test)]
mod tests {
    /// 0.1.0 (lot 6a.2, cœur OIRAN-POLARIS #14 7647296075) — le crate de la
    /// sonde ne dépend d'aucune partie centrale, ni directement ni par ses
    /// dépendances de chemin (parcours transitif des `Cargo.toml` du dépôt).
    #[test]
    fn the_probe_crate_has_no_central_dependency_6a2() {
        const CENTRAL: [&str; 8] = ["session-engine", "correlation-engine", "callflow-schema", "callflow-renderer", "live-probe", "oiran-api", "capture-helper", "oiran-ingest"];
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
        let mut pending = vec!["oiran-probe".to_string()];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            let manifest = std::fs::read_to_string(workspace.join(&name).join("Cargo.toml")).unwrap_or_else(|error| panic!("{name}: {error}"));
            // Dépendances normales seulement (jusqu'à la section suivante).
            let dependencies = manifest.split("\n[dependencies]\n").nth(1).unwrap_or_default().split("\n[").next().unwrap_or_default();
            for line in dependencies.lines() {
                let Some((dependency, rest)) = line.split_once('=') else { continue };
                let Some(path) = rest.split("path").nth(1).and_then(|tail| tail.split('"').nth(1)) else { continue };
                let directory = path.trim_start_matches("../").to_string();
                let dependency = dependency.trim();
                assert!(!CENTRAL.contains(&dependency) && !CENTRAL.contains(&directory.as_str()), "{name} depends on the central crate {dependency}");
                pending.push(directory);
            }
        }
        assert!(seen.contains("oiran-decode") && seen.contains("event-schema"), "walked: {seen:?}");
    }
}
