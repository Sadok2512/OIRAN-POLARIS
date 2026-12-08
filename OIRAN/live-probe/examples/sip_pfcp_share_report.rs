//! Relevé SIP (c) — cœur OIRAN-POLARIS #14 7519218944 §1, accord 7520971688 §1.
//!
//! Outil de relevé, hors chaîne de pose : lit un dataset PUBLIÉ (le
//! `dataset_manifest.json` et les `callflows/*.json`) et compte, pour les
//! events PFCP présents dans au moins deux sessions publiées :
//! - combien sont des membres côté CP (Session Establishment / Modification /
//!   Deletion Response, Session Report Request) ;
//! - si les sessions qui les partagent ont le même contexte d'UE
//!   (`ue_context_id`), le même pseudonyme d'UE, le même `pdu_session_id` ;
//! - par où l'event entre dans chaque session : identifiant de base de la
//!   découverte (session ou contexte d'UE), ou `rule_id` / `matched_rules`
//!   des arêtes du callflow qui le touchent, ou aucune arête.
//!
//! Lecture seule : aucun fichier n'est ouvert en écriture. La sortie (JSON
//! sur stdout) ne contient QUE des comptes, des noms de message PFCP et des
//! noms de règle : aucun identifiant d'event ou de session, aucun pseudonyme,
//! aucun SEID, aucune adresse.
//!
//! Usage : `cargo run --release -p live-probe --example sip_pfcp_share_report -- <dataset_dir>`

use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env, fs,
    path::Path,
};

const PFCP_CP_MEMBER_MESSAGES: [&str; 4] = [
    "PFCP Session Establishment Response",
    "PFCP Session Modification Response",
    "PFCP Session Deletion Response",
    "PFCP Session Report Request",
];

fn read_json(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn is_cp_member(message_name: &str) -> bool {
    PFCP_CP_MEMBER_MESSAGES
        .iter()
        .any(|name| name.eq_ignore_ascii_case(message_name) || name[5..].eq_ignore_ascii_case(message_name))
}

fn bump(map: &mut BTreeMap<String, usize>, key: impl Into<String>) {
    *map.entry(key.into()).or_default() += 1;
}

struct SessionMeta {
    ue_context_id: String,
    pdu_session_id: String,
    base_ids: BTreeSet<String>,
}

struct Membership {
    session: String,
    provenance: Vec<String>,
}

fn main() {
    let dataset_dir = env::args().nth(1).expect("usage: sip_pfcp_share_report <dataset_dir>");
    let dataset_dir = Path::new(&dataset_dir);
    let manifest = read_json(&dataset_dir.join("dataset_manifest.json"));
    let discovery = &manifest["discovery"];

    let mut pseudonym_by_context: HashMap<String, String> = HashMap::new();
    let mut context_event_ids: HashMap<String, BTreeSet<String>> = HashMap::new();
    for context in discovery["ue_contexts"].as_array().into_iter().flatten() {
        let id = context["context_id"].as_str().unwrap_or_default().to_owned();
        pseudonym_by_context.insert(id.clone(), context["pseudonym"].as_str().unwrap_or_default().to_owned());
        context_event_ids.insert(id, strings(&context["event_ids"]).map(str::to_owned).collect());
    }
    let mut sessions: HashMap<String, SessionMeta> = HashMap::new();
    for session in discovery["pdu_sessions"].as_array().into_iter().flatten() {
        let ue_context_id = session["ue_context_id"].as_str().unwrap_or_default().to_owned();
        let mut base_ids: BTreeSet<String> = strings(&session["event_ids"]).map(str::to_owned).collect();
        if let Some(context_ids) = context_event_ids.get(&ue_context_id) {
            base_ids.extend(context_ids.iter().cloned());
        }
        sessions.insert(
            session["session_id"].as_str().unwrap_or_default().to_owned(),
            SessionMeta {
                ue_context_id,
                pdu_session_id: session["pdu_session_id"].as_str().unwrap_or_default().to_owned(),
                base_ids,
            },
        );
    }

    let mut callflow_paths = fs::read_dir(dataset_dir.join("callflows"))
        .expect("read callflows directory")
        .map(|entry| entry.expect("read callflow entry").path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    callflow_paths.sort();

    // event PFCP → (nom du message, appartenances).
    let mut pfcp: HashMap<String, (String, Vec<Membership>)> = HashMap::new();
    let mut callflows_without_discovered_session = 0usize;
    for path in &callflow_paths {
        let callflow = read_json(path);
        let session_id = callflow["session_id"].as_str().unwrap_or_default().to_owned();
        if !sessions.contains_key(&session_id) {
            callflows_without_discovered_session += 1;
        }
        let mut rules_by_event: HashMap<&str, BTreeSet<String>> = HashMap::new();
        for edge in callflow["correlation_edges"].as_array().into_iter().flatten() {
            let mut rules: BTreeSet<String> = strings(&edge["matched_rules"]).map(str::to_owned).collect();
            if let Some(rule) = edge["rule_id"].as_str() {
                rules.insert(rule.to_owned());
            }
            for end in ["source_event_id", "target_event_id"] {
                if let Some(event_id) = edge[end].as_str() {
                    rules_by_event.entry(event_id).or_default().extend(rules.iter().cloned());
                }
            }
        }
        for event in callflow["events"].as_array().into_iter().flatten() {
            if !event["protocol"].as_str().unwrap_or_default().eq_ignore_ascii_case("PFCP") {
                continue;
            }
            let event_id = event["event_id"].as_str().unwrap_or_default();
            let mut provenance = Vec::new();
            if sessions
                .get(&session_id)
                .is_some_and(|meta| meta.base_ids.contains(event_id))
            {
                provenance.push("base-discovery-id".to_owned());
            }
            match rules_by_event.get(event_id) {
                Some(rules) => provenance.extend(rules.iter().map(|rule| format!("edge:{rule}"))),
                None => provenance.push("no-edge-in-callflow".to_owned()),
            }
            let entry = pfcp
                .entry(event_id.to_owned())
                .or_insert_with(|| (event["message_name"].as_str().unwrap_or_default().to_owned(), Vec::new()));
            entry.1.push(Membership {
                session: session_id.clone(),
                provenance,
            });
        }
    }

    let mut shared = 0usize;
    let mut shared_cp = 0usize;
    let mut sessions_per_shared_event = BTreeMap::new();
    let mut shared_by_message = BTreeMap::new();
    let mut same = BTreeMap::new();
    let mut provenance_counts = BTreeMap::new();
    let mut provenance_patterns_cp = BTreeMap::new();
    for (message_name, memberships) in pfcp.values() {
        let distinct: BTreeSet<&str> = memberships.iter().map(|membership| membership.session.as_str()).collect();
        if distinct.len() < 2 {
            continue;
        }
        shared += 1;
        let cp = is_cp_member(message_name);
        if cp {
            shared_cp += 1;
        }
        let scope = if cp { "cp" } else { "other" };
        bump(&mut sessions_per_shared_event, format!("{}", distinct.len()));
        bump(&mut shared_by_message, message_name.clone());
        let metas: Vec<Option<&SessionMeta>> = distinct.iter().map(|session| sessions.get(*session)).collect();
        let all_known = metas.iter().all(Option::is_some);
        let all_equal = |field: &dyn Fn(&SessionMeta) -> String| -> &'static str {
            if !all_known {
                return "session-not-in-discovery";
            }
            let values: BTreeSet<String> = metas.iter().map(|meta| field(meta.unwrap())).collect();
            if values.len() == 1 { "same" } else { "different" }
        };
        bump(&mut same, format!("{scope}:ue_context_id:{}", all_equal(&|meta| meta.ue_context_id.clone())));
        bump(
            &mut same,
            format!(
                "{scope}:ue_pseudonym:{}",
                all_equal(&|meta| pseudonym_by_context.get(&meta.ue_context_id).cloned().unwrap_or_default())
            ),
        );
        bump(&mut same, format!("{scope}:pdu_session_id:{}", all_equal(&|meta| meta.pdu_session_id.clone())));
        let mut pattern = Vec::new();
        for membership in memberships {
            for label in &membership.provenance {
                bump(&mut provenance_counts, format!("{scope}:{label}"));
            }
            pattern.push(membership.provenance.join("+"));
        }
        if cp {
            pattern.sort();
            bump(&mut provenance_patterns_cp, pattern.join(" | "));
        }
    }

    let report = json!({
        "tool": "sip_pfcp_share_report",
        "discovered_sessions": sessions.len(),
        "callflows": callflow_paths.len(),
        "callflows_without_discovered_session": callflows_without_discovered_session,
        "pfcp_events_in_callflows": pfcp.len(),
        "pfcp_events_in_two_or_more_sessions": shared,
        "pfcp_cp_members_in_two_or_more_sessions": shared_cp,
        "sessions_per_shared_event": sessions_per_shared_event,
        "shared_by_message_name": shared_by_message,
        "shared_sessions_equality": same,
        "membership_provenance": provenance_counts,
        "cp_provenance_patterns": provenance_patterns_cp,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
