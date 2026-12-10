//! Relevé « contextes 5G sans PDU » — cœur OIRAN-POLARIS #14 7569649162 §2
//! (décision B1), plan CLAUDE2 7569170566 §B.
//!
//! Outil de relevé, HORS chaîne de pose : lit un dataset PUBLIÉ
//! (`dataset_manifest.json`, `oiran_events.jsonl`, `event-shards/*.jsonl`) et
//! compte ce que deviendraient des « sessions de signalisation » : les
//! contextes UE 5G de la découverte qui n'ont AUCUNE PDU session.
//!
//! Lecture seule : aucun fichier n'est ouvert en écriture. Les events sont lus
//! EN FLUX, une ligne à la fois ; seuls `event_id` et `message_name` sont
//! désérialisés. La sortie (JSON sur stdout) ne contient QUE des comptes et des
//! noms de message : aucun identifiant d'event, de contexte ou de session,
//! aucun pseudonyme, aucune adresse.
//!
//! Usage : `cargo run --release -p live-probe --example signalling_context_report -- <dataset_dir>`

use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    env, fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct EventHead {
    #[serde(default)]
    event_id: String,
    #[serde(default)]
    message_name: String,
}

fn read_json(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

fn event_files(dataset_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let root = dataset_dir.join("oiran_events.jsonl");
    if root.is_file() {
        files.push(root);
    }
    if let Ok(entries) = fs::read_dir(dataset_dir.join("event-shards")) {
        let mut shards: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("jsonl"))
            .collect();
        shards.sort();
        files.extend(shards);
    }
    files
}

fn main() {
    let dataset_dir = env::args().nth(1).expect("usage: signalling_context_report <dataset_dir>");
    let dataset_dir = Path::new(&dataset_dir);
    let manifest = read_json(&dataset_dir.join("dataset_manifest.json"));
    let discovery = &manifest["discovery"];

    let with_pdu: HashSet<&str> = discovery["pdu_sessions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|session| session["ue_context_id"].as_str())
        .collect();
    let contexts = discovery["ue_contexts"].as_array().cloned().unwrap_or_default();
    // event_id → index du contexte sans PDU qui le porte.
    let mut owner: HashMap<String, usize> = HashMap::new();
    let mut without_pdu = 0usize;
    let mut events_without_pdu = 0usize;
    for context in &contexts {
        let id = context["context_id"].as_str().unwrap_or_default();
        if with_pdu.contains(id) {
            continue;
        }
        let slot = without_pdu;
        without_pdu += 1;
        for event_id in context["event_ids"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            events_without_pdu += 1;
            owner.insert(event_id.to_owned(), slot);
        }
    }

    // Events en flux : noms de message des contextes sans PDU.
    let mut seen_events: HashSet<String> = HashSet::new();
    let mut message_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut contexts_with_registration_reject: HashSet<usize> = HashSet::new();
    let mut contexts_with_registration_request: HashSet<usize> = HashSet::new();
    let mut lines_read = 0usize;
    let mut unreadable_lines = 0usize;
    for path in event_files(dataset_dir) {
        let file = fs::File::open(&path).unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
        for line in BufReader::new(file).lines() {
            let Ok(line) = line else {
                unreadable_lines += 1;
                continue;
            };
            lines_read += 1;
            let Ok(head) = serde_json::from_str::<EventHead>(&line) else {
                unreadable_lines += 1;
                continue;
            };
            let Some(slot) = owner.get(&head.event_id).copied() else {
                continue;
            };
            if !seen_events.insert(head.event_id) {
                continue;
            }
            for part in head.message_name.split(" · ") {
                if part == "Registration Reject" {
                    contexts_with_registration_reject.insert(slot);
                }
                if part == "Registration Request" {
                    contexts_with_registration_request.insert(slot);
                }
            }
            *message_counts.entry(head.message_name).or_default() += 1;
        }
    }

    let current_sessions = manifest["session_ids"].as_array().map_or(0, Vec::len);
    let ratio = if current_sessions == 0 {
        Value::Null
    } else {
        json!((without_pdu as f64) / (current_sessions as f64))
    };
    let mut top_messages: Vec<(String, usize)> = message_counts.into_iter().collect();
    top_messages.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    top_messages.truncate(25);
    let report = json!({
        "tool": "signalling_context_report",
        "current_sessions": current_sessions,
        "ue_contexts": contexts.len(),
        "ue_contexts_with_pdu": contexts.len() - without_pdu,
        "ue_contexts_without_pdu": without_pdu,
        "ratio_without_pdu_to_current_sessions": ratio,
        "threshold_2x_exceeded": current_sessions > 0 && without_pdu > 2 * current_sessions,
        "events_in_contexts_without_pdu": events_without_pdu,
        "events_found_in_event_files": seen_events.len(),
        "contexts_without_pdu_with_registration_request": contexts_with_registration_request.len(),
        "contexts_without_pdu_with_registration_reject": contexts_with_registration_reject.len(),
        "top_messages_in_contexts_without_pdu": top_messages
            .into_iter()
            .map(|(name, count)| json!({"message_name": name, "events": count}))
            .collect::<Vec<_>>(),
        "event_lines_read": lines_read,
        "unreadable_event_lines": unreadable_lines,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
