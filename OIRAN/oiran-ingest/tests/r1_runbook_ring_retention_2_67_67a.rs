//! 2.67.67-a (cœur OIRAN-POLARIS #16 7754164385, point 1 ; relevés LAB1
//! 7814493672) — l'anneau du runbook R1 sous la rétention du lab.
//!
//! Binaire de test à part : la rétention se lit dans l'environnement
//! (`OIRAN_DATASET_RETENTION_DAYS`) ; ce binaire n'a qu'un test, qui la pose
//! avant toute publication, sans course avec la garde sans rétention.

mod r1_ring_common;
use r1_ring_common::{r1_successive_runs, RunPublication};

/// Au lab, le jeu `continuous-lab-r1-test` gardait 1 event par run (4 runs, 4
/// events SBI-HTTP2) : chaque run publiait ses 42 events, puis la rétention
/// archivait dans la même publication les captures de l'anneau, datées du
/// 24/10 et du 20/11 ; restait le SBI horodaté 0 (une fin nulle n'est jamais
/// périmée). Même ordre qu'au lab : import distant en marche avec la config
/// du lab, trois runs successifs, chacun publié avant le suivant.
/// - anneau tel quel : le relevé du lab (1, 2, 3 events, tous SBI à 0) ;
/// - anneau redaté (runbook 2.67.67-a, `oiran-probe redate`) : 42, 84, 126
///   events, les 2 sessions, rien d'archivé.
#[test]
fn the_redated_r1_ring_survives_the_lab_retention_over_successive_runs_2_67_67a() {
    std::env::set_var("OIRAN_DATASET_RETENTION_DAYS", "7");
    // 2.67.69 (2.67.68 point SBI ts=0) — le SBI sans requête porte l'heure
    // de sa réponse (decoder-sbi 0.5.2) : il est archivé avec le reste de
    // l'anneau daté ; plus rien ne reste (avant : 1, 2, 3 events, tous SBI à 0).
    let dated = r1_successive_runs(3, false);
    for (index, run) in dated.iter().enumerate() {
        assert_eq!(run.segments, 5 * (index + 1), "{run:?}");
        assert_eq!(run.events, 0, "{run:?}");
        assert_eq!(run.sessions, 0, "{run:?}");
        assert!(run.kept.is_empty(), "{run:?}");
    }
    let redated = r1_successive_runs(3, true);
    let summary = |runs: &[RunPublication]| runs.iter().map(|run| (run.segments, run.events, run.sessions)).collect::<Vec<_>>();
    // 2.67.69 (point g) — + 5 events par run : les flux du tunnel N3.
    assert_eq!(summary(&redated), vec![(5, 47, 2), (10, 94, 2), (15, 141, 2)], "{redated:?}");
    for run in &redated {
        assert_eq!(run.kept.len(), run.events);
        assert_eq!(run.kept.iter().filter(|(_, seconds)| *seconds == 0).count(), 0, "2.67.69 — aucun event à 0");
    }
}
