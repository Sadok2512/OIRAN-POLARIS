//! 0.9.17 (Analyzer 2.67.37, lot 7d, cœur OIRAN-POLARIS #14 7649249752) —
//! segments reçus d'une sonde distante par `oiran-ingest` (lot 7a), lus pour
//! le jeu de cette sonde.
//!
//! * Source : `<racine de réception>/<probe_id>`, disposition du spool de la
//!   sonde (`<run>/seg-XXXXXXXX.jsonl` + `.sha256`), lue par
//!   `oiran_probe::probe_spool::segments_after` : ordre `(run, seq)` ; un
//!   segment sans somme arrête la liste.
//! * Clé de publication : `remote:<run>/seg-XXXXXXXX` → SHA-256 du segment,
//!   dans les `checksums` du jeu : un segment publié n'est jamais recopié.
//! * Chaque segment est vérifié en entier avant d'être retenu : somme du
//!   fichier égale à sa `.sha256`, chaque ligne un event lisible, du
//!   `probe_id` de la sonde, avec la clé de pseudonyme du central
//!   (`pseudonym_key_id`, lot 4), sans `event_id` en double.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use event_schema::Sha256Hasher;
use oiran_probe::probe_spool::{segments_after, ClosedSegment};
use serde_json::Value;

/// Préfixe des clés de publication d'un segment reçu.
pub const REMOTE_SEGMENT_PREFIX: &str = "remote:";

#[derive(Clone, Debug)]
pub struct RemoteSource {
    /// `<racine de réception>/<probe_id>`.
    pub probe_dir: PathBuf,
    pub probe_id: String,
    /// `PseudonymKey::key_id()` du central : la sonde doit avoir la même clé.
    pub pseudonym_key_id: String,
}

pub fn publication_key(segment: &ClosedSegment) -> String {
    format!("{REMOTE_SEGMENT_PREFIX}{}/seg-{:08}", segment.run, segment.seq)
}

/// Segments reçus, dans l'ordre `(run, seq)`.
pub fn received_segments(source: &RemoteSource) -> Result<Vec<ClosedSegment>, String> {
    segments_after(&source.probe_dir, None)
}

/// Recopie un segment reçu dans `sink`, ligne à ligne, après l'avoir vérifié
/// EN ENTIER (une première lecture vérifie, la seconde recopie : rien n'est
/// écrit d'un segment refusé, et la mémoire reste bornée à une ligne).
pub fn copy_segment(source: &RemoteSource, segment: &ClosedSegment, sink: &mut dyn FnMut(&[u8]) -> Result<(), String>) -> Result<usize, RemoteRefusal> {
    let lines = verify(source, &segment.path, &segment.sha256)?;
    let file = std::fs::File::open(&segment.path).map_err(|_| RemoteRefusal::Refused("REMOTE_SEGMENT_FILE"))?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line).map_err(|_| RemoteRefusal::Refused("REMOTE_SEGMENT_FILE"))? == 0 {
            return Ok(lines);
        }
        sink(&line).map_err(RemoteRefusal::Sink)?;
    }
}

#[derive(Debug)]
pub enum RemoteRefusal {
    Refused(&'static str),
    Sink(String),
}

fn verify(source: &RemoteSource, path: &Path, expected_sha: &str) -> Result<usize, RemoteRefusal> {
    let refused = RemoteRefusal::Refused;
    let file = std::fs::File::open(path).map_err(|_| refused("REMOTE_SEGMENT_FILE"))?;
    let length = file.metadata().map_err(|_| refused("REMOTE_SEGMENT_FILE"))?.len();
    let mut reader = BufReader::new(file.take(length));
    let mut hasher = Sha256Hasher::new();
    let mut identifiers = BTreeSet::new();
    let mut line = Vec::new();
    let mut lines = 0usize;
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line).map_err(|_| refused("REMOTE_SEGMENT_FILE"))? == 0 {
            break;
        }
        hasher.update(&line);
        if line.last() != Some(&b'\n') {
            return Err(refused("REMOTE_SEGMENT_LINE"));
        }
        let event: Value = serde_json::from_slice(&line).map_err(|_| refused("REMOTE_SEGMENT_LINE"))?;
        let records = session_engine::load_jsonl(&line[..]).map_err(|_| refused("REMOTE_SEGMENT_LINE"))?;
        if records.len() != 1 {
            return Err(refused("REMOTE_SEGMENT_LINE"));
        }
        if event["probe_id"] != source.probe_id.as_str() {
            return Err(refused("REMOTE_SEGMENT_PROBE"));
        }
        if event["pseudonym_key_id"] != source.pseudonym_key_id.as_str() {
            return Err(refused("REMOTE_SEGMENT_PSEUDONYM_KEY"));
        }
        let identifier = event["event_id"].as_str().unwrap_or_default();
        if identifier.is_empty() || !identifiers.insert(identifier.to_owned()) {
            return Err(refused("REMOTE_SEGMENT_DUPLICATE"));
        }
        lines += 1;
    }
    if hasher.finish_hex() != expected_sha {
        return Err(refused("REMOTE_SEGMENT_SHA256"));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Segment reçu fait de vrais events du jeu de référence, réécrits pour
    /// la sonde et la clé données ; `edit` modifie les lignes avant la somme.
    fn received(root: &Path, probe: &str, key_id: &str, edit: impl Fn(&mut Vec<String>)) -> (RemoteSource, ClosedSegment) {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let mut lines: Vec<String> = std::fs::read_to_string(fixture)
            .unwrap()
            .lines()
            .take(5)
            .map(|line| {
                let mut event: Value = serde_json::from_str(line).unwrap();
                event["probe_id"] = Value::from(probe);
                event["pseudonym_key_id"] = Value::from(key_id);
                event.to_string()
            })
            .collect();
        edit(&mut lines);
        let directory = root.join("probe-remote").join("r1765500000");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("seg-00000001.jsonl");
        let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
        std::fs::write(&path, &body).unwrap();
        let sha = event_schema::sha256_hex(body.as_bytes());
        std::fs::write(path.with_extension("sha256"), format!("{sha}\n")).unwrap();
        let source = RemoteSource { probe_dir: root.join("probe-remote"), probe_id: "probe-remote".into(), pseudonym_key_id: "pkid-central".into() };
        let segment = received_segments(&source).unwrap().remove(0);
        (source, segment)
    }

    fn copy(source: &RemoteSource, segment: &ClosedSegment) -> (Result<usize, &'static str>, Vec<u8>) {
        let mut copied = Vec::new();
        let outcome = copy_segment(source, segment, &mut |line| {
            copied.extend_from_slice(line);
            Ok(())
        });
        (outcome.map_err(|refusal| match refusal {
            RemoteRefusal::Refused(code) => code,
            RemoteRefusal::Sink(_) => "SINK",
        }), copied)
    }

    #[test]
    fn a_received_segment_is_copied_whole_or_refused_with_nothing_written_7d() {
        let root = std::env::temp_dir().join(format!("oiran-7d-remote-{}", std::process::id()));
        let fresh = || {
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
        };
        fresh();
        let (source, segment) = received(&root, "probe-remote", "pkid-central", |_| {});
        assert_eq!(publication_key(&segment), "remote:r1765500000/seg-00000001");
        let (outcome, copied) = copy(&source, &segment);
        assert_eq!(outcome, Ok(5));
        assert_eq!(copied, std::fs::read(&segment.path).unwrap(), "copied byte for byte");
        for (code, probe, key, edit) in [
            ("REMOTE_SEGMENT_PROBE", "probe-other", "pkid-central", None),
            ("REMOTE_SEGMENT_PSEUDONYM_KEY", "probe-remote", "pkid-other", None),
            ("REMOTE_SEGMENT_DUPLICATE", "probe-remote", "pkid-central", Some(1usize)),
            ("REMOTE_SEGMENT_LINE", "probe-remote", "pkid-central", Some(2)),
        ] {
            fresh();
            let (source, segment) = received(&root, probe, key, |lines| match edit {
                Some(1) => {
                    let first = lines[0].clone();
                    lines.push(first);
                }
                Some(2) => lines.push("{\"not\":\"an event\"}".into()),
                _ => {}
            });
            let (outcome, copied) = copy(&source, &segment);
            assert_eq!(outcome, Err(code));
            assert!(copied.is_empty(), "{code}: nothing written of a refused segment");
        }
        // Somme fausse.
        fresh();
        let (source, segment) = received(&root, "probe-remote", "pkid-central", |_| {});
        // Contenu changé après la somme, JSON toujours valide.
        let body = std::fs::read_to_string(&segment.path).unwrap();
        assert!(body.contains("\"byte_offset\":572"));
        std::fs::write(&segment.path, body.replacen("\"byte_offset\":572", "\"byte_offset\":573", 1)).unwrap();
        let (outcome, copied) = copy(&source, &segment);
        assert_eq!(outcome, Err("REMOTE_SEGMENT_SHA256"));
        assert!(copied.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
