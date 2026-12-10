//! 2.66.5 (cœur OIRAN-POLARIS #14 7598261662 point 2 ; note CLAUDE2
//! 7596315779 §1) — parcours EN FLUX d'un call flow publié pour
//! `/sessions/filter` (critères protocolaires, recherche texte, pseudonyme,
//! `run_id`, éléments réseau).
//!
//! Avant (jusqu'à 2.66.4-r3) : `capture_manager.callflow` chargeait le call
//! flow ENTIER de chaque session (tous ses events en mémoire, un gros call
//! flow pesant de l'ordre du Go), d'où le garde-fou 2.66.4-r3 (503 pendant
//! une publication). Ici, le fichier est lu par `serde_json` en flux : les
//! events sont désérialisés UN À UN, évalués, puis libérés ; seuls
//! `participants` et `capture_references` (petits) sont gardés. La mémoire
//! d'un parcours est donc bornée par la taille d'UN event, et le filtre est
//! servi pendant une publication, sans verrou ni 503.
//!
//! Même sémantique que `capture_manager.callflow` + l'évaluation existante :
//! une première passe relève les jetons d'IMEISV masqué et de 5G-S-TMSI de
//! tout le call flow (plus ceux du jeu), la seconde renomme chaque event avec
//! ces jetons, exactement comme la lecture complète, avant de l'évaluer.

use crate::session_catalog::{self, CriterionHit, FilterCriterion};
use callflow_schema::{CallFlowEvent, Participant};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

/// Ce qu'un parcours retient d'une session.
#[derive(Default)]
pub(crate) struct FlowScan {
    pub participants: Vec<Participant>,
    pub capture_references: Vec<String>,
    pub hits: Vec<CriterionHit>,
    pub covered: BTreeSet<usize>,
    pub text_hit: bool,
    pub pseudonym_hit: bool,
}

impl FlowScan {
    /// Un event : recherche texte (`needle`, déjà en minuscules), recherche
    /// de pseudonyme, puis chaque critère (même règle que
    /// `session_catalog::aggregate_session_hits`).
    pub(crate) fn observe(
        &mut self,
        event: &CallFlowEvent,
        criteria: &[FilterCriterion],
        needle: Option<&str>,
        pseudonym: Option<&str>,
    ) {
        if needle.is_some() || pseudonym.is_some() {
            let tree = event.decoded_ie_tree.to_string();
            if let Some(needle) = needle {
                if !self.text_hit
                    && (event.message_name.to_ascii_lowercase().contains(needle)
                        || tree.to_ascii_lowercase().contains(needle))
                {
                    self.text_hit = true;
                }
            }
            if let Some(pseudonym) = pseudonym {
                if !self.pseudonym_hit && tree.contains(pseudonym) {
                    self.pseudonym_hit = true;
                }
            }
        }
        for (criterion_index, seq) in session_catalog::evaluate_event_against_criteria(event, criteria) {
            self.covered.insert(criterion_index);
            self.hits.push(CriterionHit {
                criterion_index,
                event_id: event.event_id.clone(),
                capture_id: event.capture_id.clone(),
                seq,
            });
        }
    }
}

/// Lit un fichier de call flow EN FLUX : chaque event de `events` est passé
/// à `on_event` puis libéré ; rend `participants` et `capture_references`.
/// `None` si le fichier manque ou n'est pas un call flow lisible.
pub(crate) fn stream_flow(
    path: &Path,
    on_event: &mut dyn FnMut(CallFlowEvent),
) -> Option<(Vec<Participant>, Vec<String>)> {
    let file = std::fs::File::open(path).ok()?;
    let mut deserializer =
        serde_json::Deserializer::from_reader(std::io::BufReader::with_capacity(1 << 16, file));
    FlowSeed { on_event }.deserialize(&mut deserializer).ok()
}

struct FlowSeed<'a> {
    on_event: &'a mut dyn FnMut(CallFlowEvent),
}

impl<'de> DeserializeSeed<'de> for FlowSeed<'_> {
    type Value = (Vec<Participant>, Vec<String>);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FlowSeed<'_> {
    type Value = (Vec<Participant>, Vec<String>);
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a call flow object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let on_event = self.on_event;
        let mut participants = Vec::new();
        let mut capture_references = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "participants" => participants = map.next_value()?,
                "capture_references" => capture_references = map.next_value()?,
                "events" => map.next_value_seed(EventsSeed { on_event: &mut *on_event })?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok((participants, capture_references))
    }
}

struct EventsSeed<'a> {
    on_event: &'a mut dyn FnMut(CallFlowEvent),
}

impl<'de> DeserializeSeed<'de> for EventsSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EventsSeed<'_> {
    type Value = ();
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a sequence of call flow events")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(event) = seq.next_element::<CallFlowEvent>()? {
            (self.on_event)(event);
        }
        Ok(())
    }
}

/// Parcourt en flux le call flow publié d'une session d'un jeu live, avec
/// le même renommage des jetons que `CaptureManager::callflow`. `None` si le
/// jeu n'a pas de fichier pour cette session (l'appelant garde alors son
/// repli, p. ex. l'export LTE).
pub(crate) fn scan_live_flow(
    manager: &live_probe::CaptureManager,
    dataset_id: &str,
    session_id: &str,
    criteria: &[FilterCriterion],
    needle: Option<&str>,
    pseudonym: Option<&str>,
) -> Option<FlowScan> {
    let path = manager.callflow_file_path(dataset_id, session_id)?;
    // Passe 1 : les jetons de tout le call flow (et du jeu).
    let (mut equipment, mut temporary) = manager.equipment_and_temporary_tokens(dataset_id);
    stream_flow(&path, &mut |event| {
        equipment.extend(callflow_schema::masked_imeisv_tokens(std::iter::once(&event.decoded_ie_tree)));
        temporary.extend(callflow_schema::s_tmsi_tokens(std::iter::once(&event.decoded_ie_tree)));
    })?;
    // Passe 2 : renommage puis évaluation, un event à la fois.
    let mut scan = FlowScan::default();
    let (participants, capture_references) = stream_flow(&path, &mut |mut event| {
        callflow_schema::relabel_masked_imeisv(&mut event.decoded_ie_tree, &equipment);
        callflow_schema::relabel_subscriber_tokens(
            &mut event.decoded_ie_tree,
            &temporary,
            callflow_schema::S_TMSI_PSEUDONYM,
        );
        scan.observe(&event, criteria, needle, pseudonym);
    })?;
    scan.participants = participants;
    scan.capture_references = capture_references;
    Some(scan)
}

/// Le même parcours sur un call flow déjà en mémoire (jeu de référence,
/// export LTE).
pub(crate) fn scan_events<'a>(
    events: impl IntoIterator<Item = &'a CallFlowEvent>,
    participants: &[Participant],
    capture_references: &[String],
    criteria: &[FilterCriterion],
    needle: Option<&str>,
    pseudonym: Option<&str>,
) -> FlowScan {
    let mut scan = FlowScan::default();
    for event in events {
        scan.observe(event, criteria, needle, pseudonym);
    }
    scan.participants = participants.to_vec();
    scan.capture_references = capture_references.to_vec();
    scan
}
