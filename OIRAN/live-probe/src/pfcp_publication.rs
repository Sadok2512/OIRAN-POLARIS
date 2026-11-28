use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::PathBuf;

use serde_json::Value;
use session_engine::EventRecord;

use crate::event_id_set::SpillingEventIdSet;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Key {
    interface: String,
    peers: (String, String),
    seid: bool,
    value: String,
}

struct Observation {
    file: usize,
    offset: u64,
    keys: Vec<Key>,
}

#[derive(Default)]
pub(crate) struct Index {
    by_id: BTreeMap<String, Observation>,
    by_key: BTreeMap<Key, Vec<String>>,
}

impl Index {
    pub(crate) fn observe(&mut self, file: usize, offset: u64, event: &Value) {
        if event["protocol"] != "PFCP" {
            return;
        }
        let Some(id) = event["event_id"].as_str() else {
            return;
        };
        let Some(interface) = event["interface"].as_str() else {
            return;
        };
        let message = event["message_name"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if [
            "heartbeat",
            "association",
            "node report",
            "pfd management",
            "version not supported",
        ]
        .iter()
        .any(|name| message.contains(name))
        {
            return;
        }
        let interface = interface.trim().to_ascii_uppercase();
        let (Some(source), Some(destination)) = (
            event["source_endpoint"]["address"].as_str(),
            event["destination_endpoint"]["address"].as_str(),
        ) else {
            return;
        };
        let peers = (source.min(destination), source.max(destination));
        let key = |seid: bool, value: &str| {
            (!value.is_empty() && (!seid || value != "0x0000000000000000")).then(|| Key {
                interface: interface.clone(),
                peers: (peers.0.to_owned(), peers.1.to_owned()),
                seid,
                value: value.to_owned(),
            })
        };
        let identifiers = event["session_identifiers"]
            .as_array()
            .into_iter()
            .flatten();
        let mut raw_keys = BTreeSet::new();
        if let Some(sequence) = event["pfcp_sequence"]
            .as_str()
            .and_then(|value| key(false, value))
        {
            raw_keys.insert(sequence);
        }
        for identifier in identifiers {
            let Some(value) = identifier["value"].as_str() else {
                continue;
            };
            let matching_key = match identifier["name"].as_str() {
                Some("pfcp_sequence") => key(false, value),
                Some("seid" | "f_seid") => key(true, value),
                _ => None,
            };
            raw_keys.extend(matching_key);
        }
        for key in &raw_keys {
            self.by_key
                .entry(key.clone())
                .or_default()
                .push(id.to_owned());
        }
        for ie in event["information_elements"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(value) = ie["value"].as_str() else {
                continue;
            };
            if matches!(ie["name"].as_str(), Some("F-SEID" | "f_seid" | "seid")) {
                let value = value
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("f_seid=")
                    .trim_start_matches("seid=");
                raw_keys.extend(key(true, value));
            }
        }
        if !raw_keys.is_empty() {
            self.by_id.insert(
                id.to_owned(),
                Observation {
                    file,
                    offset,
                    keys: raw_keys.into_iter().collect(),
                },
            );
        }
    }

    pub(crate) fn collect_keys(&self, id: &str, keys: &mut BTreeSet<Key>) {
        if let Some(observation) = self.by_id.get(id) {
            keys.extend(observation.keys.iter().cloned());
        }
    }

    pub(crate) fn expand(
        &self,
        ids: &mut SpillingEventIdSet,
        keys: BTreeSet<Key>,
    ) -> io::Result<Vec<String>> {
        let mut added = Vec::new();
        for key in keys {
            if let Some(candidates) = self.by_key.get(&key) {
                for id in candidates {
                    if ids.insert(id)? {
                        added.push(id.clone());
                    }
                }
            }
        }
        Ok(added)
    }

    pub(crate) fn read_missing(
        &self,
        paths: &[PathBuf],
        added: &[String],
        selected: &mut Vec<EventRecord>,
    ) -> Result<(), String> {
        use std::io::BufRead;

        let known: BTreeSet<_> = selected
            .iter()
            .map(|event| event.event_id.as_str())
            .collect();
        let mut missing = Vec::new();
        for id in added.iter().filter(|id| !known.contains(id.as_str())) {
            let entry = &self.by_id[id];
            let mut file = File::open(&paths[entry.file]).map_err(|error| error.to_string())?;
            file.seek(SeekFrom::Start(entry.offset))
                .map_err(|error| error.to_string())?;
            let mut reader = BufReader::new(file);
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|error| error.to_string())?;
            let mut events = session_engine::load_jsonl(io::Cursor::new(line))?;
            match events.pop() {
                Some(event) if event.event_id == *id => missing.push(event),
                _ => return Err("PFCP_PUBLICATION_SOURCE_CHANGED".into()),
            }
        }
        selected.extend(missing);
        Ok(())
    }
}
