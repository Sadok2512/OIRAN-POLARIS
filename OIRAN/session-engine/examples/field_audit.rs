//! 2.59.26 (cœur OIRAN-POLARIS #14 7545444679 §2) — audit des champs des
//! représentants de publication, hors service : même passe que la phase 00c
//! (`load_paths_spilling_representatives_with_progress`, plafond 64 Mio),
//! puis `publication_projection_field_bytes` (octets par champ, capacités) et
//! le pic de mémoire résidente du processus. Sortie : comptes seulement.
//!
//! `cargo run --release -p session-engine --example field_audit -- <travail> <fichier.jsonl>…`
use std::{fs, path::PathBuf};
use serde_json::Value;

extern "C" {
    fn malloc_trim(pad: usize) -> i32;
}

fn trimmed_rss_kb() -> u64 {
    unsafe { malloc_trim(0) };
    status_kb("VmRSS:")
}

/// Copie « au plus juste » : chaque `Vec` et chaque chaîne à sa longueur.
fn tight(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(text.as_str().to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(tight).collect()),
        Value::Object(map) => Value::Object(map.iter().map(|(key, value)| (key.as_str().to_owned(), tight(value))).collect()),
        other => other.clone(),
    }
}

fn tight_event(event: &session_engine::EventRecord, keep_ie: bool) -> session_engine::EventRecord {
    let mut copy = event.clone();
    copy.identifiers = event.identifiers.iter().map(|(a, b)| (a.as_str().to_owned(), b.as_str().to_owned())).collect();
    copy.packet_references = event.packet_references.iter().cloned().collect();
    copy.errors = event.errors.iter().cloned().collect();
    copy.information_elements = if keep_ie { tight(&event.information_elements.value()) } else { Value::Null }.into();
    copy.source_json = tight(&event.source_json);
    copy
}

fn status_kb(name: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with(name))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let work = PathBuf::from(args.next().expect("work dir"));
    let mode = args.next().expect("full | slim");
    let paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
    let before = status_kb("VmRSS:");
    let slim_above = (mode == "slim").then_some(0);
    let index = session_engine::load_paths_spilling_representatives_slim_above(&paths, &work, 64 * 1024 * 1024, slim_above, |_, _| {})
        .expect("representatives");
    println!("mode={mode} slimmed={}", index.slimmed);
    let after = status_kb("VmRSS:");
    let fields = session_engine::publication_projection_field_bytes(&index.events);
    let total: usize = fields.values().sum();
    let mut ranked: Vec<_> = fields.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1));
    let n = index.events.len().max(1);
    println!("events={} source_events={} rss_before_kb={before} rss_after_kb={after} hwm_kb={} audited_bytes={total} audited_per_event={} rss_per_event={}",
        index.events.len(), index.source_event_count, status_kb("VmHWM:"), total / n, (after.saturating_sub(before) as usize * 1024) / n);
    for (field, bytes) in ranked.iter().take(15) {
        println!("{field:<28} {bytes:>14} {:>8} B/event {:>5.1} %", bytes / n, *bytes as f64 * 100.0 / total.max(1) as f64);
    }
    {
        let mut events = index.events.clone();
        drop(index);
        let full = trimmed_rss_kb();
        session_engine::slim_representatives_for_disk_path(&mut events);
        let slimmed = trimmed_rss_kb();
        println!("variant=in_place_slim full_rss_kb={full} slim_rss_kb={slimmed} full_per_event={} slim_per_event={}",
            (full.saturating_sub(before) as usize * 1024) / n, (slimmed.saturating_sub(before) as usize * 1024) / n);
        return;
    }
    #[allow(unreachable_code)]
    let base = status_kb("VmRSS:");
    let objects: usize = index.events.iter().map(|event| count_objects(&event.information_elements.value())).sum();
    let events = index.events;
    let baseline = trimmed_rss_kb();
    println!("variant=baseline_trimmed rss_kb={baseline} per_event={} (before trim {base}) ie_objects_per_event={:.1}", (baseline.saturating_sub(before) as usize * 1024) / n, objects as f64 / n as f64);
    let tight_all: Vec<_> = events.iter().map(|event| tight_event(event, true)).collect();
    drop(events);
    let tight_rss = trimmed_rss_kb();
    println!("variant=tight rss_kb={tight_rss} per_event={}", (tight_rss.saturating_sub(before) as usize * 1024) / n);
    let slim: Vec<_> = tight_all.iter().map(|event| {
        let mut copy = tight_event(event, true);
        copy.information_elements.modify(|tree| if let Some(items) = tree.as_array_mut() {
            for item in items.iter_mut() {
                if let Some(map) = item.as_object_mut() {
                    map.retain(|key, _| key == "id" || key == "name" || key == "value");
                }
            }
        });
        tight_event(&copy, true)
    }).collect();
    drop(tight_all);
    let slim_rss = trimmed_rss_kb();
    println!("variant=tight_items_id_name_value rss_kb={slim_rss} per_event={}", (slim_rss.saturating_sub(before) as usize * 1024) / n);
    let tight_all = slim;
    let no_ie: Vec<_> = tight_all.iter().map(|event| tight_event(event, false)).collect();
    drop(tight_all);
    let no_ie_rss = trimmed_rss_kb();
    println!("variant=tight_without_ie rss_kb={no_ie_rss} per_event={}", (no_ie_rss.saturating_sub(before) as usize * 1024) / n);
    drop(no_ie);
}

fn count_objects(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(count_objects).sum(),
        Value::Object(map) => 1 + map.values().map(count_objects).sum::<usize>(),
        _ => 0,
    }
}
