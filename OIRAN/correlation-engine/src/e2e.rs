//! 0.9.0 (Analyzer 2.67.39, lot 8a, cœur OIRAN-POLARIS #14 7650072381) —
//! sessions de bout en bout entre sondes.
//!
//! Une session de bout en bout est un ensemble de sessions partielles
//! `(probe_id, dataset_id, session_id)` — sessions PDU, sessions PFCP,
//! tunnels GTP-U et sessions LTE de la découverte de chaque jeu — réunies par
//! union-find **sur des clés seules, jamais sur `ts`** :
//!
//! | clé | niveau | source |
//! |---|---|---|
//! | `f_teid` (extrémité, TEID) | session | NGAP/S1AP (IE de tunnel), PFCP (F-TEID, création d'en-tête), GTP-U (destination, TEID) |
//! | `teid` (TEID seul) | session | S11 `bearer_f_teid` / `f_teid`, GTP-U S1-U (sessions LTE) |
//! | `seid` | session | PFCP |
//! | `ue_ip` (pseudonyme) | session | PFCP, GTP-U, NAS |
//! | `diameter_session_id` | session | Diameter |
//! | `subscriber` (pseudonyme IMSI/SUPI) | abonné | NAS, LTE |
//!
//! * Une clé qui désigne **deux sessions partielles distinctes du même genre
//!   dans une même sonde** ne lie rien. Si tous ses candidats sont déjà réunis
//!   par d'autres clés, elle est redondante (`redundant_keys`, 0.9.1) ; sinon
//!   ambiguë (`ambiguous_keys`). Les deux sont comptées par type et publiées.
//! * Les clés de niveau `session` seules forment les sessions de bout en
//!   bout. Le pseudonyme IMSI/SUPI ne lie qu'au niveau de l'abonné : il
//!   rattache les contextes UE aux sessions de bout en bout (liens de niveau
//!   `subscriber`) sans jamais fusionner deux sessions de bout en bout. Le
//!   rattachement d'une session PDU à son contexte UE dans le même jeu
//!   (`ue_context_id` de la découverte) est aussi de niveau `subscriber`.
//! * Chaque lien porte la clé qui le justifie : son type et l'empreinte de
//!   sa valeur (jamais la valeur : une extrémité ou un pseudonyme ne sort pas).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use session_engine::{DiscoveryResult, EventRecord, LteSession};

pub const E2E_RULE_VERSION: &str = "e2e-keys-1";

/// Un jeu publié, vu par le raccord.
pub struct DatasetInput<'a> {
    pub probe_id: &'a str,
    pub dataset_id: &'a str,
    /// Clés des events des sessions partielles (au moins) ; les autres sont
    /// ignorés. 2.67.51 (cœur OIRAN-POLARIS #14 7663457239) — seules les clés
    /// sont gardées, plus les `EventRecord` complets.
    pub keys: &'a EventKeyIndex,
    pub discovery: &'a DiscoveryResult,
    pub lte_sessions: &'a [LteSession],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkLevel {
    Session,
    Subscriber,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct PartialSessionRef {
    pub probe_id: String,
    pub dataset_id: String,
    pub session_id: String,
    /// `pdu_session`, `pfcp_session`, `gtpu_tunnel`, `lte_session`, `ue_context`.
    pub kind: String,
}

/// Un lien : une clé non ambiguë et toutes les sessions partielles qu'elle
/// réunit dans la session de bout en bout (un hyperlien, indépendant de
/// l'ordre des jeux).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct E2eLink {
    pub members: Vec<PartialSessionRef>,
    pub level: LinkLevel,
    pub key_type: String,
    /// `sha256:<16 hex>` de la valeur de la clé.
    pub key_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct E2eSession {
    pub e2e_session_id: String,
    pub members: Vec<PartialSessionRef>,
    /// Contextes UE rattachés au niveau de l'abonné.
    pub subscriber_contexts: Vec<PartialSessionRef>,
    pub links: Vec<E2eLink>,
    /// Pseudonymes IMSI/SUPI des membres et contextes (seule identité servie).
    pub subscriber_pseudonyms: Vec<String>,
    pub probes: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct E2eReport {
    pub rule_version: String,
    pub sessions: Vec<E2eSession>,
    /// Clés ambiguës (désignant deux sessions partielles du même genre dans une
    /// même sonde), par type : elles n'ont rien lié.
    pub ambiguous_keys: BTreeMap<String, usize>,
    /// 0.9.1 (Analyzer 2.67.40, cœur 7650481864) — clés portées par plusieurs
    /// sessions partielles du même genre dans une même sonde, mais dont tous
    /// les candidats sont DÉJÀ réunis par d'autres clés (ex. le pseudonyme d'IP
    /// de l'UE des tunnels montant et descendant d'une même session PDU) : une
    /// redondance, pas une ambiguïté. Elles ne lient rien d'elles-mêmes.
    #[serde(default)]
    pub redundant_keys: BTreeMap<String, usize>,
    pub partial_sessions: usize,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Key {
    key_type: &'static str,
    value: String,
}

impl Key {
    fn level(&self) -> LinkLevel {
        // Le pseudonyme IMSI/SUPI et le rattachement au contexte UE du même jeu
        // ne lient qu'au niveau de l'abonné.
        if matches!(self.key_type, "subscriber" | "ue_context_id") { LinkLevel::Subscriber } else { LinkLevel::Session }
    }
    fn digest(&self) -> String {
        let hex = event_schema::sha256_hex(format!("{}\u{1f}{}", self.key_type, self.value).as_bytes());
        format!("sha256:{}", &hex[..16])
    }
}

/// Extrémité sans port : `a.b.c.d:p` → `a.b.c.d`, `[v6]:p` → `v6`.
fn host(endpoint: &str) -> String {
    let endpoint = endpoint.trim();
    let bare = if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if endpoint.matches(':').count() == 1 {
        endpoint.split(':').next().unwrap_or(endpoint)
    } else {
        endpoint
    };
    event_schema::normalize_ip(bare)
}

fn event_keys(event: &EventRecord, keys: &mut BTreeSet<Key>) {
    for key in super::tunnel_keys(event, &super::CaptureScopes::default()) {
        keys.insert(Key { key_type: "f_teid", value: format!("{}|{}", host(&key.endpoint_ip), key.teid) });
    }
    for name in ["ue_ip", "ue_ipv6"] {
        for value in event.identifier_values(name) {
            keys.insert(Key { key_type: "ue_ip", value: value.to_owned() });
        }
    }
    if super::protocol_is(event, "PFCP") {
        for value in super::pfcp_ue_ip_pseudonyms(event) {
            keys.insert(Key { key_type: "ue_ip", value });
        }
        for name in ["seid", "f_seid"] {
            for value in event.identifier_values(name) {
                if let Some(seid) = value.split(',').next().map(str::trim).filter(|seid| !seid.is_empty()) {
                    keys.insert(Key { key_type: "seid", value: seid.to_ascii_lowercase() });
                }
            }
        }
    }
    for value in event.identifier_values("subscriber_pseudonym") {
        keys.insert(Key { key_type: "subscriber", value: value.to_owned() });
    }
    if super::protocol_is(event, "Diameter") {
        for value in event.identifier_values("session_id") {
            keys.insert(Key { key_type: "diameter_session_id", value: value.to_owned() });
        }
    }
}

fn lte_event_keys(event: &EventRecord, keys: &mut BTreeSet<Key>) {
    event_keys(event, keys);
    for name in ["bearer_f_teid", "f_teid", "teid"] {
        for value in event.identifier_values(name) {
            if let Some(teid) = event_schema::normalize_teid_hex(value) {
                keys.insert(Key { key_type: "teid", value: teid });
            }
        }
    }
}

/// 2.67.51 (cœur OIRAN-POLARIS #14 7663457239) — les clés de chaque event
/// (`event_keys` et `lte_event_keys`), par identifiant d'event, internées :
/// tout ce que `correlate_e2e` lit des events. Un identifiant inséré deux fois
/// garde ses dernières clés, comme la table `event_id → event` d'avant.
#[derive(Default)]
pub struct EventKeyIndex {
    table: Vec<Key>,
    lookup: std::collections::HashMap<Key, u32>,
    by_event: std::collections::HashMap<String, (Box<[u32]>, Box<[u32]>)>,
}

impl EventKeyIndex {
    pub fn from_events(events: &[EventRecord]) -> Self {
        let mut index = Self::default();
        for event in events {
            index.insert(event);
        }
        index
    }

    pub fn insert(&mut self, event: &EventRecord) {
        let mut plain = BTreeSet::new();
        event_keys(event, &mut plain);
        let mut lte = BTreeSet::new();
        lte_event_keys(event, &mut lte);
        let plain = self.intern(plain);
        let lte = self.intern(lte);
        self.by_event.insert(event.event_id.clone(), (plain, lte));
    }

    pub fn len(&self) -> usize {
        self.by_event.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_event.is_empty()
    }

    fn intern(&mut self, keys: BTreeSet<Key>) -> Box<[u32]> {
        keys.into_iter()
            .map(|key| match self.lookup.get(&key) {
                Some(index) => *index,
                None => {
                    let index = self.table.len() as u32;
                    self.table.push(key.clone());
                    self.lookup.insert(key, index);
                    index
                }
            })
            .collect()
    }

    fn keys_into(&self, event_id: &str, lte: bool, keys: &mut BTreeSet<Key>) -> bool {
        let Some((plain, lte_keys)) = self.by_event.get(event_id) else {
            return false;
        };
        for index in if lte { lte_keys } else { plain }.iter() {
            keys.insert(self.table[*index as usize].clone());
        }
        true
    }
}

struct Partial {
    reference: PartialSessionRef,
    keys: BTreeSet<Key>,
    /// Contexte UE de la découverte du même jeu (sessions PDU).
    ue_context: Option<String>,
}

fn partials(input: &DatasetInput<'_>) -> Vec<Partial> {
    let reference = |kind: &str, id: &str| PartialSessionRef {
        probe_id: input.probe_id.to_owned(),
        dataset_id: input.dataset_id.to_owned(),
        session_id: id.to_owned(),
        kind: kind.to_owned(),
    };
    let keys_of = |ids: &[String], lte: bool| {
        let mut keys = BTreeSet::new();
        for id in ids {
            input.keys.keys_into(id, lte, &mut keys);
        }
        keys
    };
    let mut out = Vec::new();
    for context in &input.discovery.ue_contexts {
        let keys = keys_of(&context.event_ids, false).into_iter().filter(|key| key.key_type == "subscriber").collect();
        out.push(Partial { reference: reference("ue_context", &context.context_id), keys, ue_context: None });
    }
    for session in &input.discovery.pdu_sessions {
        out.push(Partial { reference: reference("pdu_session", &session.session_id), keys: keys_of(&session.event_ids, false), ue_context: Some(session.ue_context_id.clone()) });
    }
    for session in &input.discovery.pfcp_sessions {
        out.push(Partial { reference: reference("pfcp_session", &session.pfcp_session_id), keys: keys_of(&session.event_ids, false), ue_context: None });
    }
    for tunnel in &input.discovery.gtpu_tunnels {
        let mut keys = keys_of(&tunnel.event_ids, false);
        // Le tunnel lui-même : terminus (destination) et TEID.
        keys.retain(|key| key.key_type != "f_teid");
        if let Some(teid) = event_schema::normalize_teid_hex(&tunnel.teid) {
            keys.insert(Key { key_type: "f_teid", value: format!("{}|{teid}", host(&tunnel.destination_endpoint)) });
        }
        out.push(Partial { reference: reference("gtpu_tunnel", &tunnel.tunnel_id), keys, ue_context: None });
    }
    for session in input.lte_sessions {
        out.push(Partial { reference: reference("lte_session", &session.session_id), keys: keys_of(&session.event_ids, true), ue_context: None });
    }
    out
}

fn find(parent: &mut [usize], mut node: usize) -> usize {
    while parent[node] != node {
        parent[node] = parent[parent[node]];
        node = parent[node];
    }
    node
}

/// Raccorde les sessions partielles de tous les jeux donnés.
pub fn correlate_e2e(inputs: &[DatasetInput<'_>]) -> E2eReport {
    link(inputs.iter().flat_map(partials).collect())
}

fn link(partials: Vec<Partial>) -> E2eReport {
    // Clé → sessions partielles qui la portent.
    let mut holders: BTreeMap<&Key, Vec<usize>> = BTreeMap::new();
    for (index, partial) in partials.iter().enumerate() {
        for key in &partial.keys {
            holders.entry(key).or_default().push(index);
        }
    }
    // Ambiguïté : deux sessions partielles distinctes du même genre dans une
    // même sonde.
    let mut multiple: Vec<(&Key, Vec<usize>)> = Vec::new();
    let mut usable: Vec<(&Key, Vec<usize>)> = Vec::new();
    for (key, indices) in holders {
        let mut per_probe_kind = BTreeMap::<(&str, &str), BTreeSet<&str>>::new();
        for &index in &indices {
            let reference = &partials[index].reference;
            per_probe_kind.entry((reference.probe_id.as_str(), reference.kind.as_str())).or_default().insert(reference.session_id.as_str());
        }
        if per_probe_kind.values().any(|sessions| sessions.len() > 1) {
            multiple.push((key, indices));
            continue;
        }
        usable.push((key, indices));
    }
    // Union-find sur les clés de niveau session, entre sessions (pas les contextes UE).
    let is_session = |index: usize| partials[index].reference.kind != "ue_context";
    let mut parent: Vec<usize> = (0..partials.len()).collect();
    let mut links: Vec<(Vec<usize>, Key)> = Vec::new();
    for (key, indices) in &usable {
        if key.level() != LinkLevel::Session {
            continue;
        }
        let members: Vec<usize> = indices.iter().copied().filter(|&index| is_session(index)).collect();
        if members.len() < 2 {
            continue;
        }
        for pair in members.windows(2) {
            let (a, b) = (find(&mut parent, pair[0]), find(&mut parent, pair[1]));
            if a != b {
                parent[a] = b;
            }
        }
        links.push((members, (*key).clone()));
    }
    // Une clé à candidats multiples dont tous les candidats (sessions) sont
    // déjà dans une même composante est redondante ; sinon ambiguë.
    let mut ambiguous_keys = BTreeMap::<String, usize>::new();
    let mut redundant_keys = BTreeMap::<String, usize>::new();
    for (key, indices) in &multiple {
        let roots: BTreeSet<usize> = indices.iter().copied().filter(|&index| is_session(index)).map(|index| find(&mut parent, index)).collect();
        let only_sessions = indices.iter().all(|&index| is_session(index));
        let counter = if key.level() == LinkLevel::Session && only_sessions && roots.len() == 1 { &mut redundant_keys } else { &mut ambiguous_keys };
        *counter.entry(key.key_type.to_owned()).or_insert(0) += 1;
    }
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for index in (0..partials.len()).filter(|&index| is_session(index)) {
        let root = find(&mut parent, index);
        components.entry(root).or_default().push(index);
    }
    let component_of: BTreeMap<usize, usize> = components.iter().flat_map(|(root, members)| members.iter().map(move |member| (*member, *root))).collect();
    // Rattachements de niveau abonné : contexte UE ↔ composante.
    let mut attached: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut subscriber_links: Vec<(Vec<usize>, Key)> = Vec::new();
    for (key, indices) in &usable {
        if key.level() != LinkLevel::Subscriber {
            continue;
        }
        let contexts: Vec<usize> = indices.iter().copied().filter(|&index| !is_session(index)).collect();
        for &member in indices.iter().filter(|&&index| is_session(index)) {
            for &context in &contexts {
                attached.entry(component_of[&member]).or_default().insert(context);
                subscriber_links.push((vec![context, member], (*key).clone()));
            }
        }
    }
    let context_index: BTreeMap<(&str, &str), usize> = partials
        .iter()
        .enumerate()
        .filter(|(_, partial)| partial.reference.kind == "ue_context")
        .map(|(index, partial)| ((partial.reference.dataset_id.as_str(), partial.reference.session_id.as_str()), index))
        .collect();
    for (index, partial) in partials.iter().enumerate() {
        let Some(context) = partial.ue_context.as_deref().and_then(|id| context_index.get(&(partial.reference.dataset_id.as_str(), id))) else { continue };
        attached.entry(component_of[&index]).or_default().insert(*context);
        subscriber_links.push((vec![*context, index], Key { key_type: "ue_context_id", value: partial.ue_context.clone().unwrap_or_default() }));
    }
    let mut sessions = Vec::new();
    for (root, members) in &components {
        let mut refs: Vec<PartialSessionRef> = members.iter().map(|&index| partials[index].reference.clone()).collect();
        refs.sort();
        let contexts: Vec<usize> = attached.get(root).map(|set| set.iter().copied().collect()).unwrap_or_default();
        let mut subscriber_contexts: Vec<PartialSessionRef> = contexts.iter().map(|&index| partials[index].reference.clone()).collect();
        subscriber_contexts.sort();
        let link = |indices: &[usize], key: &Key| {
            let mut members: Vec<PartialSessionRef> = indices.iter().map(|&index| partials[index].reference.clone()).collect();
            members.sort();
            E2eLink { members, level: key.level(), key_type: key.key_type.to_owned(), key_digest: key.digest() }
        };
        let in_component = |indices: &Vec<usize>| indices.iter().any(|index| component_of.get(index) == Some(root));
        let mut component_links: Vec<E2eLink> = links.iter().filter(|(indices, _)| in_component(indices)).map(|(indices, key)| link(indices, key)).collect();
        component_links.extend(subscriber_links.iter().filter(|(indices, _)| in_component(indices)).map(|(indices, key)| link(indices, key)));
        component_links.sort();
        component_links.dedup();
        let mut subscriber_pseudonyms: BTreeSet<String> = BTreeSet::new();
        for &index in members.iter().chain(contexts.iter()) {
            subscriber_pseudonyms.extend(partials[index].keys.iter().filter(|key| key.key_type == "subscriber").map(|key| key.value.clone()));
        }
        let probes: BTreeSet<String> = refs.iter().map(|reference| reference.probe_id.clone()).collect();
        let identity = refs.iter().map(|reference| format!("{}|{}|{}", reference.probe_id, reference.dataset_id, reference.session_id)).collect::<Vec<_>>().join("\n");
        sessions.push(E2eSession {
            e2e_session_id: format!("e2e-{}", &event_schema::sha256_hex(identity.as_bytes())[..16]),
            members: refs,
            subscriber_contexts,
            links: component_links,
            subscriber_pseudonyms: subscriber_pseudonyms.into_iter().collect(),
            probes: probes.into_iter().collect(),
        });
    }
    sessions.sort_by(|a, b| a.e2e_session_id.cmp(&b.e2e_session_id));
    E2eReport { rule_version: E2E_RULE_VERSION.into(), sessions, ambiguous_keys, redundant_keys, partial_sessions: partials.len() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.10.1 (Analyzer 2.67.55, cœur OIRAN-POLARIS #14 7668404875) — la
    /// lecture allégée d'une ligne (`session_engine::parse_event_for_keys`) donne
    /// les mêmes clés (`event_keys` et `lte_event_keys`) que la lecture entière
    /// (`load_jsonl`), sur chaque ligne du jeu de référence (PFCP, tunnels,
    /// NGAP, NAS) ; une ligne sans champ obligatoire est refusée par les deux.
    #[test]
    fn light_key_parse_gives_the_same_keys_as_the_full_parse_2_67_55() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let text = std::fs::read_to_string(&fixture).unwrap();
        let mut with_keys = 0usize;
        let mut lines = 0usize;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            lines += 1;
            let full = session_engine::load_jsonl(line.as_bytes()).unwrap().remove(0);
            let light = session_engine::parse_event_for_keys(line).unwrap();
            assert_eq!(light.event_id, full.event_id);
            assert_eq!(light.interface, full.interface);
            assert_eq!(light.probe_id, full.probe_id);
            for lte in [false, true] {
                let keys = |event: &EventRecord| {
                    let mut keys = BTreeSet::new();
                    if lte { lte_event_keys(event, &mut keys) } else { event_keys(event, &mut keys) }
                    keys
                };
                let (expected, served) = (keys(&full), keys(&light));
                assert_eq!(served, expected, "{} lte={lte}", full.event_id);
                with_keys += usize::from(!expected.is_empty());
            }
        }
        assert!(lines > 50 && with_keys > 20, "{lines} lines, {with_keys} with keys");
        let mut broken: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        broken.as_object_mut().unwrap().remove("capture_point_id");
        let broken = broken.to_string();
        assert!(session_engine::parse_event_for_keys(&broken).is_err());
        assert!(session_engine::load_jsonl(broken.as_bytes()).is_err());
    }

    /// 0.10.0 (Analyzer 2.67.51) — l'index rend, pour chaque event, exactement
    /// `event_keys` et `lte_event_keys` (toutes les clés, internées) ; un
    /// identifiant réinséré garde ses dernières clés ; un identifiant absent
    /// n'ajoute rien.
    #[test]
    fn key_index_returns_every_key_of_each_event_2_67_51() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/oiran_events.jsonl");
        let events = session_engine::load_path(&fixture).unwrap();
        let index = EventKeyIndex::from_events(&events);
        let mut with_several = 0usize;
        for event in &events {
            for lte in [false, true] {
                let mut expected = BTreeSet::new();
                if lte { lte_event_keys(event, &mut expected) } else { event_keys(event, &mut expected) }
                let mut served = BTreeSet::new();
                assert!(index.keys_into(&event.event_id, lte, &mut served));
                assert_eq!(served, expected, "{} lte={lte}", event.event_id);
                with_several += usize::from(expected.len() >= 2);
            }
        }
        assert!(with_several > 0, "events with several keys");
        assert_eq!(index.len(), events.len());
        // Réinsertion : les dernières clés gagnent.
        let mut index = EventKeyIndex::default();
        let mut first = events.iter().find(|event| { let mut keys = BTreeSet::new(); event_keys(event, &mut keys); !keys.is_empty() }).unwrap().clone();
        index.insert(&first);
        first.identifiers.clear();
        first.information_elements = serde_json::Value::Null.into();
        let mut emptied = BTreeSet::new();
        event_keys(&first, &mut emptied);
        index.insert(&first);
        let mut served = BTreeSet::new();
        index.keys_into(&first.event_id, false, &mut served);
        assert_eq!(served, emptied);
        assert!(!index.keys_into("evt-absent", false, &mut served));
    }

    fn partial(probe: &str, kind: &str, id: &str, keys: &[(&'static str, &str)]) -> Partial {
        Partial {
            reference: PartialSessionRef { probe_id: probe.into(), dataset_id: format!("dataset-{probe}"), session_id: id.into(), kind: kind.into() },
            keys: keys.iter().map(|(key_type, value)| Key { key_type, value: (*value).into() }).collect(),
            ue_context: None,
        }
    }

    fn groups(report: &E2eReport) -> Vec<Vec<String>> {
        let mut groups: Vec<Vec<String>> = report.sessions.iter().map(|session| session.members.iter().map(|member| format!("{}/{}", member.probe_id, member.session_id)).collect()).collect();
        groups.sort();
        groups
    }

    #[test]
    fn keys_link_sessions_across_probes_and_never_by_time_8a() {
        let report = link(vec![
            partial("probe-n2", "pdu_session", "pdu-1", &[("f_teid", "upf|0x1"), ("f_teid", "gnb|0x2")]),
            partial("probe-n4", "pfcp_session", "pfcp-1", &[("f_teid", "upf|0x1"), ("f_teid", "gnb|0x2"), ("seid", "0x10")]),
            partial("probe-n3", "gtpu_tunnel", "ul-1", &[("f_teid", "upf|0x1"), ("ue_ip", "psn-ue")]),
            partial("probe-n3", "gtpu_tunnel", "dl-1", &[("f_teid", "gnb|0x2"), ("ue_ip", "psn-ue")]),
            partial("probe-n3", "gtpu_tunnel", "other", &[("f_teid", "upf|0x9")]),
        ]);
        // ue_ip désigne deux tunnels de la même sonde, déjà réunis par leurs
        // f_teid : redondante (pas ambiguë), elle ne lie rien d'elle-même.
        assert!(report.ambiguous_keys.is_empty());
        assert_eq!(report.redundant_keys, BTreeMap::from([("ue_ip".to_owned(), 1)]));
        assert_eq!(groups(&report), vec![vec!["probe-n2/pdu-1", "probe-n3/dl-1", "probe-n3/ul-1", "probe-n4/pfcp-1"], vec!["probe-n3/other"]]);
        let session = report.sessions.iter().find(|session| session.members.len() == 4).unwrap();
        assert_eq!(session.probes, vec!["probe-n2", "probe-n3", "probe-n4"]);
        assert!(session.links.iter().all(|link| link.level == LinkLevel::Session && link.key_type == "f_teid" && link.key_digest.starts_with("sha256:")));
        assert!(session.links.iter().all(|link| !link.key_digest.contains("upf") && !link.key_digest.contains("gnb")), "no key value served");
    }

    #[test]
    fn an_ambiguous_key_links_nothing_and_is_counted_8a() {
        let report = link(vec![
            partial("probe-n4", "pfcp_session", "pfcp-1", &[("f_teid", "upf|0x1")]),
            partial("probe-n4", "pfcp_session", "pfcp-2", &[("f_teid", "upf|0x1")]),
            partial("probe-n3", "gtpu_tunnel", "ul-1", &[("f_teid", "upf|0x1")]),
        ]);
        assert_eq!(report.ambiguous_keys, BTreeMap::from([("f_teid".to_owned(), 1)]));
        assert!(report.redundant_keys.is_empty(), "candidates not joined otherwise: ambiguous, not redundant");
        assert_eq!(groups(&report), vec![vec!["probe-n3/ul-1"], vec!["probe-n4/pfcp-1"], vec!["probe-n4/pfcp-2"]], "nothing linked by the ambiguous key");
        // Deux sondes différentes portant la même clé : pas ambiguë.
        let report = link(vec![
            partial("probe-a", "pfcp_session", "pfcp-1", &[("f_teid", "upf|0x1")]),
            partial("probe-b", "pfcp_session", "pfcp-1", &[("f_teid", "upf|0x1")]),
        ]);
        assert!(report.ambiguous_keys.is_empty());
        assert_eq!(report.sessions.len(), 1);
    }

    #[test]
    fn the_subscriber_links_at_the_subscriber_level_only_8a() {
        let report = link(vec![
            partial("probe-n2", "ue_context", "ctx-1", &[("subscriber", "psn-imsi")]),
            partial("probe-n4", "pfcp_session", "pfcp-1", &[("f_teid", "upf|0x1"), ("subscriber", "psn-imsi")]),
            partial("probe-n4b", "pfcp_session", "pfcp-2", &[("f_teid", "upf|0x2"), ("subscriber", "psn-imsi")]),
        ]);
        // Le même abonné ne fusionne pas deux sessions de bout en bout.
        assert_eq!(groups(&report), vec![vec!["probe-n4/pfcp-1"], vec!["probe-n4b/pfcp-2"]]);
        for session in &report.sessions {
            assert_eq!(session.subscriber_contexts.len(), 1, "the UE context is attached at the subscriber level");
            assert!(session.links.iter().all(|link| link.level == LinkLevel::Subscriber && link.key_type == "subscriber"));
            assert_eq!(session.subscriber_pseudonyms, vec!["psn-imsi"]);
        }
    }

    #[test]
    fn endpoints_lose_their_port_8a() {
        assert_eq!(host("203.0.113.7:2152"), "203.0.113.7");
        assert_eq!(host("[2001:db8::1]:2152"), "2001:db8::1");
        assert_eq!(host("2001:db8::1"), "2001:db8::1");
    }
}
