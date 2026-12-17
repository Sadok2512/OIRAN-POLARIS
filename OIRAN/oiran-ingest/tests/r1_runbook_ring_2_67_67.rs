//! 2.67.67 — anneau du runbook R1 par la vraie chaîne sonde → ingest → import distant.
//! 2.67.67-a — les briques sont dans `r1_ring_common` (partagées avec la
//! garde de rétention `r1_runbook_ring_retention_2_67_67a.rs`).

mod r1_ring_common;
use r1_ring_common::r1_import;

/// Au lab, le jeu `continuous-lab-r1-test` publié après trois runs a 0
/// session (`matching=0`, 7751923602). Ici, le même anneau (mêmes 126 events
/// reçus après trois runs) publie ses sessions : la session PDU de référence
/// et la signalisation du N2 `nas_scope`, après 1 comme après 3 runs.
#[test]
fn the_r1_runbook_ring_publishes_its_sessions_2_67_67() {
    let (three_files, summary) = r1_import(1, Some(3));
    assert_eq!(three_files, 1, "{summary}");
    let (one_run, summary) = r1_import(1, None);
    assert_eq!(one_run, 2, "{summary}");
    assert!(summary.contains("events=42"), "{summary}");
    let (three_runs, summary) = r1_import(3, None);
    assert_eq!(three_runs, 2, "{summary}");
    assert!(summary.contains("segments=15 events=126"), "{summary}");
}
