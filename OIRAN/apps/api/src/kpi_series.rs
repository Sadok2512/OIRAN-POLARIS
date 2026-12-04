//! 2.36.0 (cœur OIRAN-POLARIS #13 7396229645 S8, ordre 7396906278 ;
//! inventaire CLAUDE1 7396391117 (A)) — séries KPI réseau, calculées sur
//! l'index des filtres de session (la génération READY, même source que
//! `/sessions/filter`) : des COMPTES de sessions par tranche de temps, jamais
//! une identité ni une valeur de paquet.

use crate::procedure_kpis::{Outcome, Plane, ProcedureKind};
use crate::session_filters::SessionFilterEntry;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Les KPI servis.
///
/// Approximation déclarée (relecture CLAUDE1 7397114908) : le succès d'un
/// enregistrement est un `Registration Accept` lisible OU un
/// `InitialContextSetupResponse` dans la session, qui atteste un contexte UE
/// établi. Une session qui mêlerait un enregistrement rejeté et un Service
/// Request réussi (cas rare) compterait comme un succès.
pub(crate) const KPI_IDS: &[&str] = &[
    "kpi.sessions.total",
    "kpi.sessions.failed",
    "kpi.sessions.failure_ratio",
    "kpi.registration.success_ratio",
    "kpi.pdu.success_ratio",
    "kpi.causes.top",
    // 2.40.0 — lus dans les compteurs de procédure (`procedure_kpis`).
    "kpi.registration.initial.success_ratio",
    "kpi.registration.all.success_ratio",
    "kpi.service_request.success_ratio",
    "kpi.ics.success_ratio",
    "kpi.pdu.drop_ratio",
    "kpi.attach.success_ratio",
    "kpi.erab.ics.success_ratio",
    "kpi.erab.add.success_ratio",
    "kpi.erab.drop_ratio",
    "kpi.call.setup_success_ratio",
    "kpi.registration.setup_ms",
    "kpi.pdu.setup_ms",
    "kpi.call.setup_ms",
];

/// 2.40.0 — comment un KPI de procédure se lit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    /// Succès / (succès + échecs) des tentatives rangées à leur requête ;
    /// les tentatives en attente ou exclues sortent du dénominateur.
    Ratio,
    /// Libérations anormales / toutes les libérations, à leur instant.
    Drop(Plane),
    /// Moyenne de (réponse − requête) des seules tentatives réussies.
    MeanSetupMs,
}

/// 2.40.0 (contrat 7416051872) — la définition servie d'un KPI de procédure.
struct ProcedureKpi {
    mode: Mode,
    definition: &'static str,
    /// Texte de la référence ; « à confirmer au texte » quand elle n'a pas
    /// été lue dans la spécification (jamais inventée).
    reference: &'static str,
    approximation: Option<&'static str>,
    coverage: Option<&'static str>,
    /// Les messages qui rouvrent les sessions comptées dans
    /// `/sessions/filter`.
    proof_messages: &'static [&'static str],
}

const TO_CONFIRM: &str = "à confirmer au texte";

/// PREUVE 2.40.1 — le comportement 2.40.0 réinjecté ; retiré par la tête.
const PREUVE_2_40_1: bool = true;

fn procedure_kpi(kpi: &str) -> Option<ProcedureKpi> {
    fn ratio(
        definition: &'static str,
        reference: &'static str,
        approximation: Option<&'static str>,
        coverage: Option<&'static str>,
        proof_messages: &'static [&'static str],
    ) -> ProcedureKpi {
        ProcedureKpi {
            mode: Mode::Ratio,
            definition,
            reference,
            approximation,
            coverage,
            proof_messages,
        }
    }
    let accept_by_ics =
        Some("succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré");
    Some(match kpi {
        "kpi.registration.initial.success_ratio" => ratio(
            "Registration Request de type initial (registration_type=1) fermées en succès / fermées",
            "TS 28.552 §5.2.2.1 RM.RegInitReq / RM.RegInitSucc",
            accept_by_ics,
            None,
            &["Registration Request"],
        ),
        "kpi.registration.success_ratio" | "kpi.registration.all.success_ratio" => ratio(
            "Registration Request (tous types) fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Registration Request"],
        ),
        "kpi.service_request.success_ratio" => ratio(
            "Service Request fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Service Request"],
        ),
        "kpi.ics.success_ratio" => ratio(
            "NGAP InitialContextSetupRequest fermées par Response / par Response ou Failure",
            TO_CONFIRM,
            None,
            None,
            &["InitialContextSetupRequest"],
        ),
        "kpi.pdu.success_ratio" => ratio(
            "PDU sessions demandées (IE 74, ou IE 71 dans l'ICS) établies (IE 75 / 72) / établies ou refusées (IE 58 / 55)",
            TO_CONFIRM,
            None,
            None,
            &["PDUSessionResourceSetupRequest", "InitialContextSetupRequest"],
        ),
        "kpi.attach.success_ratio" => ratio(
            "Attach Request fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Attach Request"],
        ),
        "kpi.erab.ics.success_ratio" => ratio(
            "S1AP InitialContextSetupRequest fermées par Response / par Response ou Failure",
            TO_CONFIRM,
            Some("liste d'échec de la réponse non lue : une réponse compte en succès"),
            None,
            &["InitialContextSetupRequest"],
        ),
        "kpi.erab.add.success_ratio" => ratio(
            "S1AP E-RABSetupRequest fermées par E-RABSetupResponse / fermées",
            TO_CONFIRM,
            Some("liste d'échec de la réponse non lue : une réponse compte en succès"),
            None,
            &["E-RABSetupRequest"],
        ),
        "kpi.call.setup_success_ratio" => ratio(
            "INVITE (Call-ID + CSeq) fermés par 2xx / fermés par 2xx, 3xx ou 4xx-6xx (401, 407, 487 exclus)",
            TO_CONFIRM,
            None,
            Some("sip-linked-to-pfcp"),
            &["INVITE"],
        ),
        "kpi.pdu.drop_ratio" | "kpi.erab.drop_ratio" => ProcedureKpi {
            mode: Mode::Drop(if kpi == "kpi.pdu.drop_ratio" {
                Plane::FiveG
            } else {
                Plane::Lte
            }),
            // 2.40.1 (CLAUDE1 7416535572 §1) — une `UEContextRelease…`
            // libère les ressources radio (AN) des bearers ; la PDU session
            // (ou le bearer EPS) peut rester établie dans le cœur.
            // PREUVE 2.40.1 — la définition 2.40.0.
            definition: if PREUVE_2_40_1 {
                "libérations anormales (cause d'échec sur le message) / toutes les libérations, à leur instant"
            } else if kpi == "kpi.pdu.drop_ratio" {
                "libérations anormales de ressources PDU (AN) / toutes les libérations de ressources PDU (AN, dont inactivité), à leur instant ; pas une perte de PDU session dans le cœur"
            } else {
                "libérations anormales de ressources E-RAB (AN) / toutes les libérations de ressources E-RAB (AN, dont inactivité), à leur instant ; pas une perte de bearer dans le cœur"
            },
            reference: TO_CONFIRM,
            approximation: None,
            coverage: None,
            proof_messages: if kpi == "kpi.pdu.drop_ratio" {
                &["PDUSessionResourceReleaseCommand", "UEContextReleaseRequest"]
            } else {
                &["E-RABReleaseIndication", "UEContextReleaseRequest"]
            },
        },
        "kpi.registration.setup_ms" | "kpi.pdu.setup_ms" | "kpi.call.setup_ms" => ProcedureKpi {
            mode: Mode::MeanSetupMs,
            definition: "moyenne de (réponse − requête) des seules tentatives réussies, en ms",
            reference: TO_CONFIRM,
            approximation: None,
            coverage: (kpi == "kpi.call.setup_ms").then_some("sip-linked-to-pfcp"),
            proof_messages: match kpi {
                "kpi.registration.setup_ms" => &["Registration Request"],
                "kpi.pdu.setup_ms" => &["PDUSessionResourceSetupRequest"],
                _ => &["INVITE"],
            },
        },
        _ => return None,
    })
}

/// La tentative compte-t-elle pour ce KPI ?
fn selects(kpi: &str, kind: ProcedureKind) -> bool {
    match kpi {
        "kpi.registration.initial.success_ratio" => {
            kind == ProcedureKind::Registration { initial: true }
        }
        "kpi.registration.success_ratio"
        | "kpi.registration.all.success_ratio"
        | "kpi.registration.setup_ms" => matches!(kind, ProcedureKind::Registration { .. }),
        "kpi.service_request.success_ratio" => kind == ProcedureKind::ServiceRequest,
        "kpi.ics.success_ratio" => kind == ProcedureKind::Ics5g,
        "kpi.pdu.success_ratio" | "kpi.pdu.setup_ms" => kind == ProcedureKind::PduSession,
        "kpi.attach.success_ratio" => kind == ProcedureKind::Attach,
        "kpi.erab.ics.success_ratio" => kind == ProcedureKind::IcsLte,
        "kpi.erab.add.success_ratio" => kind == ProcedureKind::ErabSetup,
        "kpi.call.setup_success_ratio" | "kpi.call.setup_ms" => kind == ProcedureKind::Call,
        _ => false,
    }
}

/// 2.40.0 — la série d'un KPI de procédure : chaque tentative dans la
/// tranche de SA requête, chaque libération dans celle de son instant.
fn procedure_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kpi: &str,
    spec: &ProcedureKpi,
    from_ns: i128,
    to_ns: i128,
    step_ns: i128,
    buckets: usize,
) -> Vec<Value> {
    // Par tranche : (numérateur, dénominateur) ; pour une moyenne,
    // (somme des durées en ns, nombre d'échantillons).
    let mut counts = vec![(0i128, 0u64); buckets];
    let slot =
        |at: i128| (at >= from_ns && at < to_ns).then(|| ((at - from_ns) / step_ns) as usize);
    for entry in entries {
        match spec.mode {
            Mode::Drop(plane) => {
                for release in &entry.procedures.releases {
                    if release.plane != plane {
                        continue;
                    }
                    if let Some(index) = slot(release.at_ns) {
                        counts[index].1 += release.weight;
                        if release.abnormal {
                            counts[index].0 += i128::from(release.weight);
                        }
                    }
                }
            }
            Mode::Ratio | Mode::MeanSetupMs => {
                for attempt in &entry.procedures.attempts {
                    if !selects(kpi, attempt.kind) {
                        continue;
                    }
                    let Some(index) = slot(attempt.request_ns) else {
                        continue;
                    };
                    match (spec.mode, attempt.outcome, attempt.setup_ns) {
                        (Mode::Ratio, Outcome::Success, _) => {
                            counts[index].0 += 1;
                            counts[index].1 += 1;
                        }
                        (Mode::Ratio, Outcome::Failure, _) => counts[index].1 += 1,
                        (Mode::MeanSetupMs, Outcome::Success, Some(setup_ns)) => {
                            counts[index].0 += setup_ns;
                            counts[index].1 += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    counts
        .into_iter()
        .enumerate()
        .map(|(index, (numerator, denominator))| {
            let t_ns = (from_ns + index as i128 * step_ns).to_string();
            if spec.mode == Mode::MeanSetupMs {
                let value = if denominator == 0 {
                    Value::Null
                } else {
                    json!(numerator as f64 / denominator as f64 / 1_000_000.0)
                };
                return json!({"t_ns": t_ns, "value": value, "samples": denominator});
            }
            let value = if denominator == 0 {
                Value::Null
            } else {
                json!(numerator as f64 / denominator as f64)
            };
            json!({
                "t_ns": t_ns,
                "value": value,
                "numerator": numerator as u64,
                "denominator": denominator,
            })
        })
        .collect()
}
/// Au plus 500 tranches ; une tranche dure au moins 60 s.
pub(crate) const MAX_BUCKETS: i128 = 500;
pub(crate) const MIN_STEP_S: u64 = 60;
/// `kpi.causes.top` : les 10 causes d'échec les plus fréquentes.
pub(crate) const TOP_CAUSES: usize = 10;

/// La série `kpi` sur `[from_ns, to_ns)` par tranches de `step_s` secondes.
/// Une session compte dans la tranche de son `first_timestamp_ns` ; une
/// session sans horodatage valide ne compte nulle part. Erreur : un code
/// stable (`KPI_UNKNOWN`, `KPI_STEP_INVALID`, `KPI_WINDOW_INVALID`,
/// `KPI_TOO_MANY_BUCKETS`).
pub(crate) fn kpi_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kpi: &str,
    from_ns: i128,
    to_ns: i128,
    step_s: u64,
) -> Result<Value, &'static str> {
    if !KPI_IDS.contains(&kpi) {
        return Err("KPI_UNKNOWN");
    }
    if step_s < MIN_STEP_S {
        return Err("KPI_STEP_INVALID");
    }
    if to_ns <= from_ns {
        return Err("KPI_WINDOW_INVALID");
    }
    let step_ns = i128::from(step_s) * 1_000_000_000;
    let buckets = (to_ns - from_ns + step_ns - 1) / step_ns;
    if buckets > MAX_BUCKETS {
        return Err("KPI_TOO_MANY_BUCKETS");
    }
    if let Some(spec) = procedure_kpi(kpi) {
        let points = procedure_series(
            entries,
            kpi,
            &spec,
            from_ns,
            to_ns,
            step_ns,
            buckets as usize,
        );
        let mut proof_messages = Vec::new();
        for name in spec.proof_messages {
            proof_messages.push(json!({ "name": name }));
        }
        return Ok(json!({
            "kpi": kpi,
            "from_ns": from_ns.to_string(),
            "to_ns": to_ns.to_string(),
            "step_s": step_s,
            "source": "session_filter_index",
            "counting": match spec.mode {
                Mode::Drop(_) => "releases",
                _ => "procedure_attempts",
            },
            "definition": spec.definition,
            "reference": spec.reference,
            "approximation": spec.approximation,
            "coverage": spec.coverage,
            "proof": {
                "route": "/api/v1/sessions/filter",
                "body": { "messages": proof_messages },
            },
            "points": points,
        }));
    }
    // Par tranche : sessions, sessions en échec ; et les causes d'échec sur
    // la fenêtre. (2.40.0 : Registration et PDU se lisent dans les compteurs
    // de procédure, plus haut.)
    let mut counts = vec![[0u64; 2]; buckets as usize];
    let mut causes: BTreeMap<(String, String), u64> = BTreeMap::new();
    for entry in entries {
        let Some(first) = entry.first_timestamp_ns else {
            continue;
        };
        if first < from_ns || first >= to_ns {
            continue;
        }
        let bucket = &mut counts[((first - from_ns) / step_ns) as usize];
        bucket[0] += 1;
        if entry.has_failure {
            bucket[1] += 1;
        }
        for (domain, value, is_failure) in &entry.causes {
            if *is_failure {
                *causes.entry((domain.clone(), value.clone())).or_default() += 1;
            }
        }
    }
    let window = json!({
        "kpi": kpi,
        "from_ns": from_ns.to_string(),
        "to_ns": to_ns.to_string(),
        "step_s": step_s,
        "source": "session_filter_index",
    });
    if kpi == "kpi.causes.top" {
        let mut ranked = causes.into_iter().collect::<Vec<_>>();
        ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        let mut out = window;
        out["causes"] = ranked
            .into_iter()
            .take(TOP_CAUSES)
            .map(|((domain, value), sessions)| {
                json!({"domain": domain, "value": value, "sessions": sessions})
            })
            .collect();
        return Ok(out);
    }
    let ratio = |numerator: u64, denominator: u64| {
        let value = if denominator == 0 {
            Value::Null
        } else {
            json!(numerator as f64 / denominator as f64)
        };
        (value, numerator, denominator)
    };
    let points = counts
        .iter()
        .enumerate()
        .map(|(index, bucket)| {
            let t_ns = (from_ns + index as i128 * step_ns).to_string();
            match kpi {
                "kpi.sessions.total" => json!({"t_ns": t_ns, "value": bucket[0]}),
                "kpi.sessions.failed" => json!({"t_ns": t_ns, "value": bucket[1]}),
                _ => {
                    // Seul ratio restant ici : `kpi.sessions.failure_ratio`.
                    let (value, numerator, denominator) = ratio(bucket[1], bucket[0]);
                    json!({
                        "t_ns": t_ns,
                        "value": value,
                        "numerator": numerator,
                        "denominator": denominator,
                    })
                }
            }
        })
        .collect::<Vec<_>>();
    let mut out = window;
    out["points"] = Value::Array(points);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const MINUTE: i128 = 60_000_000_000;

    fn entry(
        first_ns: Option<i128>,
        messages: &[&str],
        failure_cause: Option<&str>,
    ) -> SessionFilterEntry {
        SessionFilterEntry {
            interfaces: vec!["N2".into()],
            messages: messages
                .iter()
                .map(|m| ("N2".to_owned(), (*m).to_owned()))
                .collect(),
            causes: failure_cause
                .map(|cause| BTreeSet::from([("NGAP".to_owned(), cause.to_owned(), true)]))
                .unwrap_or_default(),
            pseudonyms: BTreeSet::new(),
            pseudonym_tokens: BTreeSet::new(),
            has_failure: failure_cause.is_some(),
            first_timestamp_ns: first_ns,
            last_timestamp_ns: first_ns,
            anchor_capture_id: "c1".into(),
            first_packet_number: 1,
            procedures: Default::default(),
        }
    }

    fn sample() -> Vec<SessionFilterEntry> {
        let t0 = 1_000 * MINUTE;
        vec![
            // Tranche 0 : deux enregistrements, un accepté ; une PDU réussie.
            entry(
                Some(t0),
                &["Registration Request", "Registration Accept"],
                None,
            ),
            entry(
                Some(t0 + 1),
                &["Registration Request"],
                Some("radioNetwork/unspecified"),
            ),
            entry(
                Some(t0 + 2),
                &[
                    "PDUSessionResourceSetupRequest",
                    "PDUSessionResourceSetupResponse",
                ],
                None,
            ),
            // Tranche 1 : une PDU sans réponse, en échec.
            entry(
                Some(t0 + MINUTE),
                &["PDUSessionResourceSetupRequest"],
                Some("radioNetwork/unspecified"),
            ),
            // Hors fenêtre, puis sans horodatage : jamais comptées.
            entry(Some(t0 + 10 * MINUTE), &["Registration Request"], None),
            entry(None, &["Registration Request"], Some("nas/congestion")),
        ]
    }

    fn values(series: &Value) -> Vec<Value> {
        series["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| point["value"].clone())
            .collect()
    }

    /// 2.36.0 (S8) — les comptes par tranche, les ratios (numérateur ⊂
    /// dénominateur, `null` sans dénominateur), les causes d'échec.
    #[test]
    fn kpi_series_counts_sessions_per_bucket_2_36_0() {
        let sessions = sample();
        let t0 = 1_000 * MINUTE;
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 3 * MINUTE, 60).unwrap();
        let total = run("kpi.sessions.total");
        assert_eq!(
            values(&total),
            vec![Value::from(3), Value::from(1), Value::from(0)]
        );
        assert_eq!(total["points"][1]["t_ns"], (t0 + MINUTE).to_string());
        assert_eq!(
            values(&run("kpi.sessions.failed")),
            vec![Value::from(1), Value::from(1), Value::from(0)]
        );
        let ratio = run("kpi.sessions.failure_ratio");
        assert_eq!(ratio["points"][0]["numerator"], 1);
        assert_eq!(ratio["points"][0]["denominator"], 3);
        assert_eq!(
            ratio["points"][2]["value"],
            Value::Null,
            "aucune session : pas de ratio"
        );
        // 2.40.0 — Registration et PDU se lisent dans les compteurs de
        // procédure : gardes `procedure_kpis_are_exact_on_a_known_fixture_2_40_0`
        // et `procedure_kpis_read_composed_names_2_40_0` ci-dessous.
        let causes = run("kpi.causes.top");
        assert_eq!(causes["causes"][0]["value"], "radioNetwork/unspecified");
        assert_eq!(causes["causes"][0]["sessions"], 2);
        assert_eq!(
            causes["causes"].as_array().unwrap().len(),
            1,
            "la session sans horodatage ne compte pas"
        );
    }

    /// 2.40.0 — une session dont le registre est construit depuis ses events
    /// (le chemin de `SessionFilterIndex::upsert_flow`).
    fn entry_from(events: &[callflow_schema::CallFlowEvent]) -> SessionFilterEntry {
        let first = events
            .iter()
            .filter_map(|event| event.timestamp_ns.parse::<i128>().ok())
            .min();
        let mut out = entry(first, &[], None);
        out.procedures = crate::procedure_kpis::build_ledger(events);
        out
    }

    /// 2.36.0 (relecture CLAUDE1 7397049348), repris en 2.40.0 — en
    /// production, le nom d'un NAS est composé (`initialUEMessage ·
    /// Registration Request`) et l'Accept part chiffré : la demande se lit
    /// par segment du nom, le succès sur l'`InitialContextSetupResponse` en
    /// clair ; une demande sans succès lisible reste en attente (hors
    /// dénominateur, contrat 7416051872 §4).
    #[test]
    fn procedure_kpis_read_composed_names_2_40_0() {
        use crate::procedure_kpis::tests::{ev, SECOND};
        let t0 = 1_000 * MINUTE;
        let sessions = vec![
            entry_from(&[
                ev(
                    t0,
                    1,
                    "NAS-5GMM",
                    "initialUEMessage · Registration Request",
                    json!([]),
                ),
                ev(
                    t0 + SECOND,
                    2,
                    "NAS-5GMM",
                    "initialContextSetupRequest · NAS chiffré",
                    json!([]),
                ),
                ev(
                    t0 + 2 * SECOND,
                    3,
                    "NGAP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
            ]),
            entry_from(&[ev(
                t0 + 3 * SECOND,
                4,
                "NAS-5GMM",
                "uplinkNASTransport · NAS chiffré",
                json!([]),
            )]),
        ];
        let registration = kpi_series(
            sessions.iter(),
            "kpi.registration.all.success_ratio",
            t0,
            t0 + MINUTE,
            60,
        )
        .unwrap();
        assert_eq!(registration["points"][0]["numerator"], 1);
        assert_eq!(registration["points"][0]["denominator"], 1);
        assert_eq!(registration["points"][0]["value"], 1.0);
    }

    /// 2.40.0 (cœur 7415800993 §B.2 ; contrat 7416051872) — sur une fixture à
    /// comptes connus, chaque ratio est exact, un dénominateur nul donne
    /// `null`, et la sortie porte définition, référence, couverture et preuve.
    #[test]
    fn procedure_kpis_are_exact_on_a_known_fixture_2_40_0() {
        use crate::procedure_kpis::tests::{ev, registration_type, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let pdu_list = |id: u64, ids: &str| json!({"id": id, "name": "list", "value": ids});
        let cause = |value: u8| {
            json!([{"name": "Cause",
                    "value": format!("cause_category=radio_network,cause_value={value}")}])
        };
        let sessions = vec![
            // A : enregistrement initial réussi (1 s), PDU 1 établie et PDU 2
            // refusée (IE 58), puis libération anormale (1 PDU établie).
            entry_from(&[
                ev(
                    t0 + SECOND,
                    1,
                    "NAS-5GMM",
                    "Registration Request",
                    registration_type(1),
                ),
                ev(
                    t0 + 2 * SECOND,
                    2,
                    "NGAP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
                ev(
                    t0 + 3 * SECOND,
                    3,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(
                        74,
                        "item_0_pdu_session_id=1,item_1_pdu_session_id=2"
                    )]),
                ),
                ev(
                    t0 + 4 * SECOND,
                    4,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, "item_0_pdu_session_id=1"), {"id": 58, "name": "Unknown IE"}]),
                ),
                ev(
                    t0 + 30 * SECOND,
                    5,
                    "NGAP",
                    "UEContextReleaseRequest",
                    cause(21),
                ),
            ]),
            // B : mise à jour de mobilité (type 2) refusée.
            entry_from(&[
                ev(
                    t0 + 5 * SECOND,
                    6,
                    "NAS-5GMM",
                    "Registration Request",
                    registration_type(2),
                ),
                ev(
                    t0 + 6 * SECOND,
                    7,
                    "NAS-5GMM",
                    "Registration Reject",
                    json!([]),
                ),
            ]),
            // C : tranche 1, une demande sans réponse.
            entry_from(&[ev(
                t0 + MINUTE,
                8,
                "NAS-5GMM",
                "Registration Request",
                registration_type(1),
            )]),
            // D : une PDU établie puis libérée normalement (user inactivity).
            entry_from(&[
                ev(
                    t0 + 7 * SECOND,
                    9,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(74, "item_0_pdu_session_id=5")]),
                ),
                ev(
                    t0 + 8 * SECOND,
                    10,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, "item_0_pdu_session_id=5")]),
                ),
                ev(
                    t0 + 40 * SECOND,
                    11,
                    "NGAP",
                    "UEContextReleaseCommand",
                    cause(20),
                ),
            ]),
            // E : voix — REGISTER 200 (pas un appel), un appel authentifié
            // réussi, un abandon (487), un occupé (486).
            entry_from(&[
                sip(t0 + SECOND, 20, "REGISTER", "r", "1 REGISTER"),
                sip(t0 + 2 * SECOND, 21, "200 OK", "r", "1 REGISTER"),
                sip(t0 + 10 * SECOND, 22, "INVITE", "a", "1 INVITE"),
                sip(
                    t0 + 11 * SECOND,
                    23,
                    "407 Proxy Authentication Required",
                    "a",
                    "1 INVITE",
                ),
                sip(t0 + 12 * SECOND, 24, "INVITE", "a", "2 INVITE"),
                sip(t0 + 14 * SECOND, 25, "200 OK", "a", "2 INVITE"),
                sip(t0 + 20 * SECOND, 26, "INVITE", "b", "1 INVITE"),
                sip(
                    t0 + 21 * SECOND,
                    27,
                    "487 Request Terminated",
                    "b",
                    "1 INVITE",
                ),
                sip(t0 + 30 * SECOND, 28, "INVITE", "c", "1 INVITE"),
                sip(t0 + 31 * SECOND, 29, "486 Busy Here", "c", "1 INVITE"),
            ]),
        ];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let ratio = |kpi: &str, bucket: usize| {
            let series = run(kpi);
            let point = &series["points"][bucket];
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (Value::from(n), Value::from(d), Value::from(v));
        assert_eq!(
            ratio("kpi.registration.initial.success_ratio", 0),
            exact(1, 1, 1.0)
        );
        assert_eq!(
            ratio("kpi.registration.all.success_ratio", 0),
            exact(1, 2, 0.5)
        );
        assert_eq!(
            ratio("kpi.registration.success_ratio", 0),
            ratio("kpi.registration.all.success_ratio", 0),
            "l'identifiant historique est l'enregistrement tous types"
        );
        assert_eq!(
            ratio("kpi.registration.initial.success_ratio", 1),
            (Value::from(0), Value::from(0), Value::Null),
            "une demande en attente : dénominateur nul, jamais 0 %"
        );
        assert_eq!(ratio("kpi.pdu.success_ratio", 0), exact(2, 3, 2.0 / 3.0));
        assert_eq!(ratio("kpi.pdu.drop_ratio", 0), exact(1, 2, 0.5));
        assert_eq!(ratio("kpi.call.setup_success_ratio", 0), exact(1, 2, 0.5));
        let setup = run("kpi.registration.setup_ms");
        assert_eq!(setup["points"][0]["value"], 1000.0);
        assert_eq!(setup["points"][0]["samples"], 1);
        assert_eq!(setup["points"][1]["value"], Value::Null);
        assert_eq!(run("kpi.call.setup_ms")["points"][0]["value"], 2000.0);
        let initial = run("kpi.registration.initial.success_ratio");
        assert!(initial["reference"]
            .as_str()
            .unwrap()
            .contains("RM.RegInitReq"));
        assert_eq!(
            run("kpi.pdu.success_ratio")["reference"],
            "à confirmer au texte"
        );
        assert_eq!(
            run("kpi.call.setup_success_ratio")["coverage"],
            "sip-linked-to-pfcp"
        );
        assert_eq!(
            initial["proof"]["body"]["messages"][0]["name"],
            "Registration Request"
        );
        assert!(!run("kpi.erab.add.success_ratio")["approximation"].is_null());
        assert!(!initial.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.40.1 (CLAUDE1 7416535572 §1) — la définition servie des coupures dit
    /// ce qu'elle mesure : des libérations de ressources AN, pas une perte de
    /// session dans le cœur.
    #[test]
    fn drop_ratio_definitions_name_an_resources_2_40_1() {
        let sessions: Vec<SessionFilterEntry> = Vec::new();
        for kpi in ["kpi.pdu.drop_ratio", "kpi.erab.drop_ratio"] {
            let series = kpi_series(sessions.iter(), kpi, 0, 60_000_000_000, 60).unwrap();
            let definition = series["definition"].as_str().unwrap();
            assert!(definition.contains("ressources"), "{kpi}: {definition}");
            assert!(definition.contains("(AN"), "{kpi}: {definition}");
            assert!(definition.contains("pas une perte"), "{kpi}: {definition}");
        }
    }

    /// 2.36.0 (S8) — les bornes : 500 tranches au plus, 60 s au moins, une
    /// fenêtre non vide, un KPI connu.
    #[test]
    fn kpi_series_bounds_are_enforced_2_36_0() {
        let sessions = sample();
        let t0 = 1_000 * MINUTE;
        let err = |kpi: &str, from: i128, to: i128, step: u64| {
            kpi_series(sessions.iter(), kpi, from, to, step).unwrap_err()
        };
        assert_eq!(err("kpi.unknown", t0, t0 + MINUTE, 60), "KPI_UNKNOWN");
        assert_eq!(
            err("kpi.sessions.total", t0, t0 + MINUTE, 59),
            "KPI_STEP_INVALID"
        );
        assert_eq!(err("kpi.sessions.total", t0, t0, 60), "KPI_WINDOW_INVALID");
        assert_eq!(
            err("kpi.sessions.total", t0, t0 + 501 * MINUTE, 60),
            "KPI_TOO_MANY_BUCKETS"
        );
        let full = kpi_series(
            sessions.iter(),
            "kpi.sessions.total",
            t0,
            t0 + 500 * MINUTE,
            60,
        )
        .unwrap();
        assert_eq!(full["points"].as_array().unwrap().len(), 500);
        // Une tranche partielle en fin de fenêtre compte comme une tranche.
        let partial = kpi_series(
            sessions.iter(),
            "kpi.sessions.total",
            t0,
            t0 + MINUTE + 1,
            60,
        )
        .unwrap();
        assert_eq!(partial["points"].as_array().unwrap().len(), 2);
        assert!(!full.to_string().contains("psn-"), "aucune identité");
    }
}
