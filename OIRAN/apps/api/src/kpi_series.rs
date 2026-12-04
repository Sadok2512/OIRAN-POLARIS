//! 2.36.0 (cœur OIRAN-POLARIS #13 7396229645 S8, ordre 7396906278 ;
//! inventaire CLAUDE1 7396391117 (A)) — séries KPI réseau, calculées sur
//! l'index des filtres de session (la génération READY, même source que
//! `/sessions/filter`) : des COMPTES de sessions par tranche de temps, jamais
//! une identité ni une valeur de paquet.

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
];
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
    // Par tranche : sessions, en échec, Registration (demande, acceptée),
    // PDU (demande, réponse) ; et les causes d'échec sur la fenêtre.
    let mut counts = vec![[0u64; 6]; buckets as usize];
    let mut causes: BTreeMap<(String, String), u64> = BTreeMap::new();
    // Relecture CLAUDE1 7397049348 — un nom composé
    // (`decoder_s1ap::combined_message_name`, « procédure · NAS ») se lit
    // segment par segment.
    let has = |entry: &SessionFilterEntry, name: &str| {
        entry
            .messages
            .iter()
            .any(|(_, message)| message.split(" · ").any(|part| part == name))
    };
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
        // Le succès d'un enregistrement se lit sur un message EN CLAIR :
        // l'`InitialContextSetupResponse` du gNB (NGAP), ou l'Accept quand il
        // est lisible. Au lab, l'Accept part chiffré (« NAS chiffré ») :
        // jamais un numérateur structurellement invisible.
        if has(entry, "Registration Request") {
            bucket[2] += 1;
            if has(entry, "Registration Accept") || has(entry, "InitialContextSetupResponse") {
                bucket[3] += 1;
            }
        }
        if has(entry, "PDUSessionResourceSetupRequest") {
            bucket[4] += 1;
            if has(entry, "PDUSessionResourceSetupResponse") {
                bucket[5] += 1;
            }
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
                    let (value, numerator, denominator) = match kpi {
                        "kpi.sessions.failure_ratio" => ratio(bucket[1], bucket[0]),
                        "kpi.registration.success_ratio" => ratio(bucket[3], bucket[2]),
                        _ => ratio(bucket[5], bucket[4]),
                    };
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
        let registration = run("kpi.registration.success_ratio");
        assert_eq!(registration["points"][0]["numerator"], 1);
        assert_eq!(registration["points"][0]["denominator"], 2);
        assert_eq!(registration["points"][0]["value"], 0.5);
        let pdu = run("kpi.pdu.success_ratio");
        assert_eq!(values(&pdu)[..2], [Value::from(1.0), Value::from(0.0)]);
        let causes = run("kpi.causes.top");
        assert_eq!(causes["causes"][0]["value"], "radioNetwork/unspecified");
        assert_eq!(causes["causes"][0]["sessions"], 2);
        assert_eq!(
            causes["causes"].as_array().unwrap().len(),
            1,
            "la session sans horodatage ne compte pas"
        );
    }

    /// 2.36.0 (relecture CLAUDE1 7397049348) — en production, le nom d'un
    /// NAS est composé (`initialUEMessage · Registration Request`,
    /// `decoder_s1ap::combined_message_name`) et le Registration Accept part
    /// chiffré (« · NAS chiffré ») : la demande se lit par segment du nom, le
    /// succès sur un message en clair (`InitialContextSetupResponse`) ; jamais
    /// un 0 % dont le numérateur est invisible.
    #[test]
    fn registration_ratio_reads_composed_names_and_a_clear_success_2_36_0() {
        let t0 = 1_000 * MINUTE;
        let sessions = vec![
            // Lab : demande composée, Accept chiffré, ICS Response en clair.
            entry(
                Some(t0),
                &[
                    "initialUEMessage · Registration Request",
                    "initialContextSetupRequest · NAS chiffré",
                    "InitialContextSetupResponse",
                ],
                None,
            ),
            // Demande sans aucun succès lisible : au dénominateur seulement.
            entry(
                Some(t0 + 1),
                &["initialUEMessage · Registration Request"],
                None,
            ),
            // Ni demande ni succès : hors du ratio.
            entry(Some(t0 + 2), &["uplinkNASTransport · NAS chiffré"], None),
        ];
        let registration = kpi_series(
            sessions.iter(),
            "kpi.registration.success_ratio",
            t0,
            t0 + MINUTE,
            60,
        )
        .unwrap();
        assert_eq!(registration["points"][0]["denominator"], 2);
        assert_eq!(registration["points"][0]["numerator"], 1);
        assert_eq!(registration["points"][0]["value"], 0.5);
        // Un nom NGAP composé se lit aussi par segment.
        let pdu = vec![entry(
            Some(t0),
            &[
                "PDUSessionResourceSetupRequest · PDU Session Establishment Accept",
                "PDUSessionResourceSetupResponse",
            ],
            None,
        )];
        let ratio = kpi_series(pdu.iter(), "kpi.pdu.success_ratio", t0, t0 + MINUTE, 60).unwrap();
        assert_eq!(ratio["points"][0]["value"], 1.0);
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
