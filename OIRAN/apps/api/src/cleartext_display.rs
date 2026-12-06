//! 2.59.2 (Sadok OIRAN-POLARIS #14 7465558493 ; mise en œuvre CLAUDE1
//! 7464787602, acceptée CLAUDE2 7464845549) — identités d'abonné en clair à
//! l'AFFICHAGE.
//!
//! - Le clair est **ajouté à côté** du pseudonyme, jamais à sa place : les
//!   pseudonymes restent la clé de la recherche, des filtres et de la
//!   corrélation.
//! - Il est lu dans le coffre root-only (`identity_vault`), **en mémoire**, au
//!   moment de servir une réponse d'écran : jamais écrit, jamais mis en cache
//!   (le cache des lignes de `/sessions` est relu AVANT cet ajout), jamais
//!   journalisé.
//! - Il n'est servi que par les routes d'écran : `/sessions`,
//!   `/sessions/filter`, `/sessions/:id`, `/sessions/:id/identities`,
//!   `/sessions/:id/events`, `/sessions/:id/callflow`, et le flux Live Trace
//!   de l'abonné tracé. Exports, snapshots, journaux, `route_metrics` et
//!   erreurs : inchangés (garde `cleartext_is_added_only_by_screen_routes_2_59_2`).
//! - Interrupteur : `OIRAN_DISPLAY_CLEARTEXT_IDENTITIES=0` coupe l'ajout,
//!   sans redéploiement de données. Par défaut : actif (mot de Sadok).
//! - Formes servies : chiffres (IMSI, IMEI / IMEISV, MSISDN) ou hexadécimal
//!   (TMSI), sans préfixe `imsi-` / `msisdn-` (que `sanitize_value` masque).

use crate::identity_vault::IdentityObservation;
use crate::session_filters::IdentityKind;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

/// L'interrupteur d'affichage (lu à chaque réponse).
pub(crate) fn enabled() -> bool {
    // MUTATION 2.59.2 : l'affichage en clair est coupé.
    if true {
        return false;
    }
    std::env::var("OIRAN_DISPLAY_CLEARTEXT_IDENTITIES").map_or(true, |value| value.trim() != "0")
}

/// Les identités en clair d'une session (ou d'un abonné tracé), et la table
/// « pseudonyme servi → clair ». En mémoire seulement ; aucun `Debug`, aucun
/// `Serialize`.
#[derive(Default)]
pub(crate) struct ClearIdentities {
    by_pseudonym: HashMap<String, String>,
    imsi: Option<String>,
    imei: Option<String>,
    msisdn: Option<String>,
    temporary: BTreeMap<&'static str, Vec<String>>,
}

impl ClearIdentities {
    pub(crate) fn is_empty(&self) -> bool {
        self.by_pseudonym.is_empty()
            && self.imsi.is_none()
            && self.imei.is_none()
            && self.msisdn.is_none()
            && self.temporary.is_empty()
    }
}

/// Construit la table depuis les observations BRUTES du coffre (avant
/// `served_identity_observations`) : chaque clair lisible, et tous les
/// pseudonymes sous lesquels il est servi ou cherché.
pub(crate) fn from_observations(
    key: &event_schema::PseudonymKey,
    observations: &[IdentityObservation],
) -> ClearIdentities {
    let mut out = ClearIdentities::default();
    for item in observations {
        let (clear, kinds): (Option<String>, &[IdentityKind]) = match item.kind.as_str() {
            "imsi" => (
                item.cleartext
                    .clone()
                    .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())),
                &[IdentityKind::SupiOrImsi],
            ),
            "imei" => (
                crate::is_cleartext_equipment_identity(&item.value)
                    .then(|| item.value.chars().filter(char::is_ascii_digit).collect()),
                &[IdentityKind::ImeiOrPei],
            ),
            "msisdn" => (
                crate::cleartext_msisdn_digits(&item.value),
                &[IdentityKind::MsisdnOrGpsi],
            ),
            // tshark joint plusieurs occurrences par `,` : chacune est
            // servie à part (`temporary_parts`).
            "tmsi" | "s_tmsi" | "m_tmsi" => (
                crate::cleartext_temporary_identity_hex(&item.value),
                &[IdentityKind::GutiOrFiveGsTmsi, IdentityKind::STmsi],
            ),
            _ => (None, &[]),
        };
        let Some(clear) = clear else {
            continue;
        };
        let mut pseudonyms = Vec::new();
        if item.value.starts_with("psn-") {
            pseudonyms.push(item.value.clone());
        }
        if let Some(served) = crate::served_identity_value(key, &item.kind, &item.value) {
            pseudonyms.push(served);
        }
        if item.kind == "imsi" {
            pseudonyms.extend(item.subscriber_pseudonym.clone());
        }
        for kind in kinds {
            pseudonyms.extend(kind.candidate_pseudonyms(key, &clear).unwrap_or_default());
        }
        for pseudonym in pseudonyms {
            out.by_pseudonym.insert(pseudonym, clear.clone());
        }
        match item.kind.as_str() {
            "imsi" => out.imsi = Some(clear),
            "imei" => out.imei = Some(clear),
            "msisdn" => out.msisdn = Some(clear),
            kind @ ("tmsi" | "s_tmsi" | "m_tmsi") => {
                let slot = match kind {
                    "tmsi" => "tmsi",
                    "s_tmsi" => "s_tmsi",
                    _ => "m_tmsi",
                };
                for part in temporary_parts(&item.value) {
                    push_unique(out.temporary.entry(slot).or_default(), part);
                }
            }
            _ => {}
        }
    }
    out
}

/// Les occurrences d'une identité temporaire jointe par tshark (`,` ou `;`),
/// chacune en hexadécimal normalisé.
fn temporary_parts(value: &str) -> Vec<String> {
    value
        .split([',', ';'])
        .filter_map(crate::cleartext_temporary_identity_hex)
        .collect()
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Les identités d'une session, lues dans le coffre, si l'affichage est actif.
pub(crate) fn for_session(
    state: &crate::AppState,
    dataset_id: &str,
    session_id: &str,
) -> Option<ClearIdentities> {
    if !enabled() {
        return None;
    }
    let observations = state
        .inner
        .identity_vault
        .for_session(dataset_id, session_id)
        .ok()?;
    let key = state.inner.capture_manager.pseudonym_key();
    let clear = from_observations(key.as_ref(), &observations);
    (!clear.is_empty()).then_some(clear)
}

/// 2.59.2 — les identités de l'abonné tracé en Live (ses pseudonymes
/// d'abonné), si l'affichage est actif. Les autres abonnés restent masqués
/// (2.21.144) : leur pseudonyme est remplacé avant, il n'est dans aucune
/// table.
pub(crate) fn for_subscribers(
    state: &crate::AppState,
    pseudonyms: &[String],
) -> Option<ClearIdentities> {
    if !enabled() || pseudonyms.is_empty() {
        return None;
    }
    let wanted = pseudonyms.iter().cloned().collect();
    let observations = state.inner.identity_vault.for_subscribers(&wanted).ok()?;
    let key = state.inner.capture_manager.pseudonym_key();
    let clear = from_observations(key.as_ref(), &observations);
    (!clear.is_empty()).then_some(clear)
}

/// Ajoute à un objet `identities` (forme de `identity_summary_for_session`
/// ou de `/sessions/:id/identities`) `imei_cleartext`, `msisdn_cleartext`,
/// `tmsi_cleartext`, `s_tmsi_cleartext`, `m_tmsi_cleartext`, et
/// `imsi_cleartext` s'il est vide. Les pseudonymes ne changent pas.
pub(crate) fn add_to_identities(identities: &mut Value, clear: &ClearIdentities) {
    let Some(object) = identities.as_object_mut() else {
        return;
    };
    if object.get("imsi_cleartext").map_or(true, Value::is_null) {
        object.insert("imsi_cleartext".into(), json!(clear.imsi));
    }
    object.insert("imei_cleartext".into(), json!(clear.imei));
    object.insert("msisdn_cleartext".into(), json!(clear.msisdn));
    for kind in ["tmsi", "s_tmsi", "m_tmsi"] {
        object.insert(
            format!("{kind}_cleartext"),
            json!(clear.temporary.get(kind).cloned().unwrap_or_default()),
        );
    }
}

/// Le résumé `identities` d'une ligne de session, décoré du clair.
pub(crate) fn decorate_identities(
    state: &crate::AppState,
    dataset_id: &str,
    session_id: &str,
    identities: &mut Value,
) {
    if let Some(clear) = for_session(state, dataset_id, session_id) {
        add_to_identities(identities, &clear);
    }
}

/// Annote, dans une réponse déjà nettoyée (`sanitize_value`), chaque objet
/// dont `value` est un pseudonyme connu : `cleartext` à côté de `value`.
pub(crate) fn annotate(value: &mut Value, clear: &ClearIdentities) {
    match value {
        Value::Object(map) => annotate_object(map, clear),
        Value::Array(items) => items.iter_mut().for_each(|item| annotate(item, clear)),
        _ => {}
    }
}

fn annotate_object(map: &mut Map<String, Value>, clear: &ClearIdentities) {
    let hit = map
        .get("value")
        .and_then(Value::as_str)
        .and_then(|value| clear.by_pseudonym.get(value))
        .cloned();
    if let Some(text) = hit {
        map.insert("cleartext".into(), Value::String(text));
    }
    for (key, item) in map.iter_mut() {
        if key != "cleartext" {
            annotate(item, clear);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(kind: &str, value: &str, cleartext: Option<&str>) -> IdentityObservation {
        serde_json::from_value(json!({
            "dataset_id": "d1", "session_id": "s1",
            "subscriber_pseudonym": "psn-00000000000000000000000000000001",
            "kind": kind, "value": value, "value_type": null, "role": "test",
            "event_id": "e1", "capture_id": "c1", "packet_number": 1,
            "cleartext": cleartext,
        }))
        .unwrap()
    }

    /// 2.59.2 (Sadok OIRAN-POLARIS #14 7465558493) — chaque identité lisible
    /// du coffre est servie en clair à côté de son pseudonyme : résumé
    /// (`*_cleartext`) et arbre (`cleartext` à côté de `value`) ; le
    /// pseudonyme ne change pas ; aucune forme préfixée (`imsi-`, `msisdn-`).
    /// Fabriqué : aucune valeur d'abonné réelle.
    #[test]
    fn cleartext_is_added_next_to_the_pseudonym_2_59_2() {
        let key = event_schema::PseudonymKey::from_bytes([0x3c; 32]);
        let imsi = "001010000000001";
        let imsi_pseudonym = IdentityKind::SupiOrImsi
            .candidate_pseudonyms(&key, imsi)
            .unwrap()
            .remove(0);
        let observations = vec![
            observation("imsi", &imsi_pseudonym, Some(imsi)),
            observation("imei", "490154203237518", None),
            observation("msisdn", "tel:+33600000001", None),
            observation("tmsi", "0xc0ffee01", None),
            // Déjà un pseudonyme, sans clair : rien à servir.
            observation("imei", "psn-0123456789abcdef0123456789abcdef", None),
        ];
        let clear = from_observations(&key, &observations);
        let mut identities = json!({"imsi": imsi_pseudonym, "imsi_cleartext": null,
                                    "imei": "psn-x", "msisdn": "psn-y"});
        add_to_identities(&mut identities, &clear);
        assert_eq!(
            identities["imsi"],
            imsi_pseudonym.as_str(),
            "pseudonym kept"
        );
        assert_eq!(identities["imsi_cleartext"], imsi);
        assert_eq!(identities["imei_cleartext"], "490154203237518");
        assert_eq!(identities["msisdn_cleartext"], "33600000001");
        assert_eq!(identities["tmsi_cleartext"], json!(["c0ffee01"]));
        assert_eq!(identities["s_tmsi_cleartext"], json!([]));
        let mut tree = json!([{"name": "subscriber_pseudonym", "value": imsi_pseudonym},
                              {"name": "other", "fields": [
                                  {"name": "identity_pseudonym", "value": imsi_pseudonym}]},
                              {"name": "unrelated", "value": "psn-ffffffffffffffffffffffffffffffff"}]);
        annotate(&mut tree, &clear);
        assert_eq!(tree[0]["value"], imsi_pseudonym.as_str());
        assert_eq!(tree[0]["cleartext"], imsi);
        assert_eq!(tree[1]["fields"][0]["cleartext"], imsi);
        assert!(tree[2].get("cleartext").is_none());
        let served = serde_json::to_string(&(identities, tree)).unwrap();
        for prefix in ["imsi-", "msisdn-", "imei-"] {
            assert!(!served.contains(prefix), "{prefix}");
        }
    }

    /// 2.59.2 — garde symétrique : le clair n'est ajouté que par les routes
    /// d'écran. Dans le code de production, `cleartext_display::` n'est appelé
    /// que depuis les fonctions listées ; aucun export, snapshot, journal,
    /// métrique ni erreur ne l'appelle, et aucune écriture de fichier ni
    /// journalisation n'existe dans ce module.
    #[test]
    fn cleartext_is_added_only_by_screen_routes_2_59_2() {
        let module = include_str!("cleartext_display.rs");
        let production = &module[..module.find("#[cfg(test)]").unwrap()];
        for forbidden in [
            "eprintln!",
            "println!",
            "tracing::",
            "fs::",
            "File::",
            "write(",
        ] {
            assert!(!production.contains(forbidden), "{forbidden}");
        }
        let allowed: &[(&str, &[&str])] = &[
            (
                include_str!("lib.rs"),
                &[
                    "decorate_live_list_row",
                    "decorate_reference_row",
                    "decorate_lte_row",
                    "insert_list_identities",
                    "sessions_filter_blocking",
                    "session_identities",
                    "session_events_blocking",
                    "session_callflow_blocking",
                ],
            ),
            (include_str!("live_trace.rs"), &["stream"]),
        ];
        for (source, functions) in allowed {
            let production = &source[..source.find("#[cfg(test)]").unwrap_or(source.len())];
            let mut current = String::new();
            for line in production.lines() {
                // Une fonction de premier niveau : son nom, jusqu'à `(` ou `<`.
                for prefix in [
                    "fn ",
                    "async fn ",
                    "pub fn ",
                    "pub(crate) fn ",
                    "pub(crate) async fn ",
                ] {
                    if let Some(rest) = line.strip_prefix(prefix) {
                        current = rest
                            .split(|c: char| c == '(' || c == '<')
                            .next()
                            .unwrap_or_default()
                            .to_owned();
                    }
                }
                if line.contains("cleartext_display::") && !line.trim_start().starts_with("//") {
                    assert!(
                        functions.contains(&current.as_str()),
                        "cleartext_display called outside a screen route, in `{current}`"
                    );
                }
            }
        }
    }
}
