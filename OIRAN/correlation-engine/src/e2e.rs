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

pub const E2E_RULE_VERSION: &str = "e2e-keys-2";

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
    /// 0.11.0 (Analyzer 2.67.69, point h, cœur #16 7873096852) — clés de
    /// session réutilisées (`f_teid`, `seid`, `teid`) par des sessions
    /// successives d'une même sonde, séparées par leur cycle de vie
    /// (ouverture … fermeture dans l'ordre `(probe_id, capture_id, seq)` d'une
    /// même capture), par type.
    #[serde(default)]
    pub lifecycle_split_keys: BTreeMap<String, usize>,
    /// 0.11.0 — exclusions d'une clé réutilisée, par type puis par raison :
    /// `open_without_close`, `overlapping_lifecycle`, `different_capture`,
    /// `unplaced`, `spans_occupations` (la sonde ne la rend pas unique) et
    /// `not_unique_across_captures` (la sonde la sépare, mais l'appariement
    /// avec une autre capture n'est pas unique des deux côtés).
    #[serde(default)]
    pub exclusion_reasons: BTreeMap<String, BTreeMap<String, usize>>,
    pub partial_sessions: usize,
}

/// 0.11.0 — types de clé désambiguïsés par le cycle de vie. `sm_context_reference`
/// n'est pas encore une clé du raccord (point SMF de 2.67.68, déclaré).
const LIFECYCLE_KEY_TYPES: [&str; 3] = ["f_teid", "seid", "teid"];

/// 0.11.0 — rôle d'un event dans le cycle de vie d'une clé de session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Life {
    #[default]
    Other,
    Open,
    Close,
}

/// 0.11.0 — ouverture : PFCP Session Establishment, NGAP PDUSessionResourceSetup
/// et InitialContextSetup, S1AP E-RABSetup, GTPv2 Create Session, SBI
/// CreateSMContext ; fermeture : PFCP Session Deletion, NGAP
/// PDUSessionResourceRelease et UEContextRelease, S1AP E-RABRelease, GTPv2
/// Delete Session, SBI ReleaseSMContext. Lu sur le nom du message (avant
/// « · » ou « [ »), sans la casse ; jamais sur `ts`.
fn life_of(message_name: &str) -> Life {
    let head = message_name.split(['·', '[']).next().unwrap_or_default().trim().to_ascii_lowercase().replace(['-', '_'], "");
    const OPEN: [&str; 6] = ["session establishment", "pdusessionresourcesetup", "initialcontextsetup", "erabsetup", "create session", "createsmcontext"];
    const CLOSE: [&str; 6] = ["session deletion", "pdusessionresourcerelease", "uecontextrelease", "erabrelease", "delete session", "releasesmcontext"];
    if CLOSE.iter().any(|needle| head.contains(needle)) {
        Life::Close
    } else if OPEN.iter().any(|needle| head.contains(needle)) {
        Life::Open
    } else {
        Life::Other
    }
}

/// 0.11.0 — position d'un event dans sa portée d'ordre
/// (`session_engine::canonical_sort_key`) : run de l'anneau (chiffres), seq
/// du segment, paquet, enfant, ordinal d'émission. Comparable SEULEMENT dans
/// la même portée.
type Pos = (u64, u64, u64, bool, u32);

#[derive(Clone, Copy, Debug)]
struct Place {
    scope: u32,
    pos: Pos,
    life: Life,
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
    /// 0.11.0 — portée d'ordre et position de chaque event (internées).
    scopes: Vec<String>,
    scope_lookup: std::collections::HashMap<String, u32>,
    places: std::collections::HashMap<String, Place>,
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
        let key = session_engine::canonical_sort_key(event);
        let scope_name = format!("{}\u{1f}{}\u{1f}{}", key.0, key.1, key.2);
        let scope = match self.scope_lookup.get(&scope_name) {
            Some(scope) => *scope,
            None => {
                let scope = self.scopes.len() as u32;
                self.scopes.push(scope_name.clone());
                self.scope_lookup.insert(scope_name, scope);
                scope
            }
        };
        let run = key.3.bytes().filter(u8::is_ascii_digit).fold(0u64, |run, digit| run.saturating_mul(10).saturating_add(u64::from(digit - b'0')));
        let place = Place { scope, pos: (run, key.4, key.5, (key.6).0, (key.6).1), life: life_of(&event.message_name) };
        self.places.insert(event.event_id.clone(), place);
    }

    fn place(&self, event_id: &str) -> Option<(&str, Pos, Life)> {
        let place = self.places.get(event_id)?;
        Some((self.scopes[place.scope as usize].as_str(), place.pos, place.life))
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
    /// 0.11.0 — occupation de chaque clé réutilisable (`LIFECYCLE_KEY_TYPES`)
    /// par cette session partielle.
    occupations: BTreeMap<Key, Occupation>,
}

/// 0.11.0 — intervalle pendant lequel une session partielle tient une clé :
/// du premier event qui la porte jusqu'à la première fermeture de la session
/// qui suit le dernier event qui la porte, dans UNE portée d'ordre.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Occupation {
    Placed { scope: String, start: Pos, end: Option<Pos> },
    /// Events de la clé dans plusieurs portées (captures) de la sonde.
    Scattered,
    /// Aucune position connue.
    Unplaced,
}

fn occupations_of(index: &EventKeyIndex, ids: &[String], keys: &BTreeSet<Key>, lte: bool) -> BTreeMap<Key, Occupation> {
    let wanted: Vec<&Key> = keys.iter().filter(|key| LIFECYCLE_KEY_TYPES.contains(&key.key_type)).collect();
    if wanted.is_empty() {
        return BTreeMap::new();
    }
    let mut carriers: BTreeMap<&Key, Vec<(&str, Pos)>> = BTreeMap::new();
    let mut closes: Vec<(&str, Pos)> = Vec::new();
    for id in ids {
        let Some((scope, pos, life)) = index.place(id) else { continue };
        if life == Life::Close {
            closes.push((scope, pos));
        }
        let mut event_keys = BTreeSet::new();
        index.keys_into(id, lte, &mut event_keys);
        for key in wanted.iter().copied().filter(|key| event_keys.contains(*key)) {
            carriers.entry(key).or_default().push((scope, pos));
        }
    }
    wanted
        .into_iter()
        .map(|key| {
            let occupation = match carriers.get(key) {
                None => Occupation::Unplaced,
                Some(places) => {
                    let scope = places[0].0;
                    if places.iter().any(|(other, _)| *other != scope) {
                        Occupation::Scattered
                    } else {
                        let start = places.iter().map(|(_, pos)| *pos).min().expect("non-empty");
                        let last = places.iter().map(|(_, pos)| *pos).max().expect("non-empty");
                        let end = closes.iter().filter(|(other, pos)| *other == scope && *pos >= last).map(|(_, pos)| *pos).min();
                        Occupation::Placed { scope: scope.to_owned(), start, end }
                    }
                }
            };
            (key.clone(), occupation)
        })
        .collect()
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
    let occupations = |ids: &[String], keys: &BTreeSet<Key>, lte: bool| occupations_of(input.keys, ids, keys, lte);
    let mut out = Vec::new();
    for context in &input.discovery.ue_contexts {
        let keys = keys_of(&context.event_ids, false).into_iter().filter(|key| key.key_type == "subscriber").collect();
        out.push(Partial { reference: reference("ue_context", &context.context_id), keys, ue_context: None, occupations: BTreeMap::new() });
    }
    for session in &input.discovery.pdu_sessions {
        let keys = keys_of(&session.event_ids, false);
        let occupations = occupations(&session.event_ids, &keys, false);
        out.push(Partial { reference: reference("pdu_session", &session.session_id), keys, ue_context: Some(session.ue_context_id.clone()), occupations });
    }
    for session in &input.discovery.pfcp_sessions {
        let keys = keys_of(&session.event_ids, false);
        let occupations = occupations(&session.event_ids, &keys, false);
        out.push(Partial { reference: reference("pfcp_session", &session.pfcp_session_id), keys, ue_context: None, occupations });
    }
    for tunnel in &input.discovery.gtpu_tunnels {
        let mut keys = keys_of(&tunnel.event_ids, false);
        // Le tunnel lui-même : terminus (destination) et TEID.
        keys.retain(|key| key.key_type != "f_teid");
        let mut occupations = occupations(&tunnel.event_ids, &keys, false);
        if let Some(teid) = event_schema::normalize_teid_hex(&tunnel.teid) {
            let key = Key { key_type: "f_teid", value: format!("{}|{teid}", host(&tunnel.destination_endpoint)) };
            // 0.11.0 — un tunnel porte sa clé sur chacun de ses paquets.
            let mut places: Vec<(&str, Pos)> = tunnel.event_ids.iter().filter_map(|id| input.keys.place(id)).map(|(scope, pos, _)| (scope, pos)).collect();
            places.sort();
            let occupation = match places.first() {
                None => Occupation::Unplaced,
                Some((scope, _)) if places.iter().any(|(other, _)| other != scope) => Occupation::Scattered,
                Some((scope, start)) => Occupation::Placed { scope: (*scope).to_owned(), start: *start, end: None },
            };
            occupations.insert(key.clone(), occupation);
            keys.insert(key);
        }
        out.push(Partial { reference: reference("gtpu_tunnel", &tunnel.tunnel_id), keys, ue_context: None, occupations });
    }
    for session in input.lte_sessions {
        let keys = keys_of(&session.event_ids, true);
        let occupations = occupations(&session.event_ids, &keys, true);
        out.push(Partial { reference: reference("lte_session", &session.session_id), keys, ue_context: None, occupations });
    }
    out
}

/// 0.11.0 — ce qu'une sonde fait d'une clé réutilisable.
enum ProbeHold {
    /// Une seule occupation : au plus une session partielle par genre.
    Unique(Vec<usize>),
    /// Sessions successives d'une même capture, séparées par ouverture …
    /// fermeture : un groupe (même sonde, même capture) par occupation.
    Successive(Vec<Vec<usize>>),
    /// La sonde ne rend pas la clé unique : raison de l'exclusion.
    Excluded(&'static str),
}

fn probe_hold(partials: &[Partial], key: &Key, indices: &[usize]) -> ProbeHold {
    let mut per_kind = BTreeMap::<&str, BTreeSet<&str>>::new();
    for &index in indices {
        per_kind.entry(partials[index].reference.kind.as_str()).or_default().insert(partials[index].reference.session_id.as_str());
    }
    if per_kind.values().all(|sessions| sessions.len() <= 1) {
        return ProbeHold::Unique(indices.to_vec());
    }
    // Intervalles de chaque session partielle, dans une même portée.
    let mut intervals: Vec<(Pos, Option<Pos>, usize)> = Vec::new();
    let mut scope: Option<&str> = None;
    for &index in indices {
        match partials[index].occupations.get(key) {
            Some(Occupation::Placed { scope: own, start, end }) => {
                if scope.is_some_and(|scope| scope != own.as_str()) {
                    return ProbeHold::Excluded("different_capture");
                }
                scope = Some(own.as_str());
                intervals.push((*start, *end, index));
            }
            Some(Occupation::Scattered) => return ProbeHold::Excluded("different_capture"),
            Some(Occupation::Unplaced) | None => return ProbeHold::Excluded("unplaced"),
        }
    }
    // Dans chaque genre, les sessions se succèdent : la précédente est
    // fermée strictement avant l'ouverture de la suivante.
    for kind in per_kind.keys() {
        let mut own: Vec<&(Pos, Option<Pos>, usize)> = intervals.iter().filter(|(_, _, index)| partials[*index].reference.kind == *kind).collect();
        own.sort();
        for pair in own.windows(2) {
            match pair[0].1 {
                None => return ProbeHold::Excluded("open_without_close"),
                Some(end) if end >= pair[1].0 => return ProbeHold::Excluded("overlapping_lifecycle"),
                Some(_) => {}
            }
        }
    }
    // Groupes : sessions partielles dont les intervalles se recouvrent.
    intervals.sort();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut reach: Option<Option<Pos>> = None;
    for (start, end, index) in intervals {
        let joins = match reach {
            Some(None) => true,
            Some(Some(limit)) => start <= limit,
            None => false,
        };
        if joins {
            groups.last_mut().expect("group").push(index);
            reach = Some(match (reach.flatten(), end) {
                (Some(a), Some(b)) => Some(a.max(b)),
                _ => None,
            });
        } else {
            groups.push(vec![index]);
            reach = Some(end);
        }
    }
    for group in &groups {
        let mut seen = BTreeSet::new();
        if group.iter().any(|&index| !seen.insert(partials[index].reference.kind.as_str())) {
            return ProbeHold::Excluded("spans_occupations");
        }
    }
    ProbeHold::Successive(groups)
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
    // 0.11.0 (point h) — groupes liés par une clé réutilisable désambiguïsée.
    let mut lifecycle_groups: Vec<(&Key, Vec<usize>)> = Vec::new();
    let mut lifecycle_split_keys = BTreeMap::<String, usize>::new();
    let mut exclusion_reasons = BTreeMap::<String, BTreeMap<String, usize>>::new();
    for (key, indices) in holders {
        let mut per_probe_kind = BTreeMap::<(&str, &str), BTreeSet<&str>>::new();
        for &index in &indices {
            let reference = &partials[index].reference;
            per_probe_kind.entry((reference.probe_id.as_str(), reference.kind.as_str())).or_default().insert(reference.session_id.as_str());
        }
        if per_probe_kind.values().any(|sessions| sessions.len() > 1) {
            if LIFECYCLE_KEY_TYPES.contains(&key.key_type) {
                // Par sonde : une occupation unique, des occupations
                // successives d'une même capture, ou une exclusion.
                let mut per_probe = BTreeMap::<&str, Vec<usize>>::new();
                for &index in &indices {
                    per_probe.entry(partials[index].reference.probe_id.as_str()).or_default().push(index);
                }
                let probes = per_probe.len();
                let mut unique: Vec<usize> = Vec::new();
                let mut reasons: BTreeSet<&'static str> = BTreeSet::new();
                let mut split = false;
                for (_, own) in per_probe {
                    match probe_hold(&partials, key, &own) {
                        ProbeHold::Unique(own) => unique.extend(own),
                        ProbeHold::Successive(groups) => {
                            split = true;
                            if probes > 1 {
                                reasons.insert("not_unique_across_captures");
                            }
                            lifecycle_groups.extend(groups.into_iter().map(|group| (key, group)));
                        }
                        ProbeHold::Excluded(reason) => {
                            reasons.insert(reason);
                        }
                    }
                }
                // Entre captures : seulement les sondes dont l'occupation est
                // unique (appariement unique des deux côtés).
                if unique.len() >= 2 {
                    lifecycle_groups.push((key, unique));
                }
                if split {
                    *lifecycle_split_keys.entry(key.key_type.to_owned()).or_insert(0) += 1;
                }
                for reason in &reasons {
                    *exclusion_reasons.entry(key.key_type.to_owned()).or_default().entry((*reason).to_owned()).or_insert(0) += 1;
                }
                if !reasons.is_empty() {
                    multiple.push((key, indices));
                }
                continue;
            }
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
    for (key, group) in &lifecycle_groups {
        let members: Vec<usize> = group.iter().copied().filter(|&index| is_session(index)).collect();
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
    E2eReport { rule_version: E2E_RULE_VERSION.into(), sessions, ambiguous_keys, redundant_keys, lifecycle_split_keys, exclusion_reasons, partial_sessions: partials.len() }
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
            occupations: BTreeMap::new(),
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

    // ---- 0.11.0 (Analyzer 2.67.69, point h, cœur #16 7873096852) ----

    /// Session partielle avec son occupation de chaque clé, dans `scope`, du
    /// paquet `start` à la fermeture `end`.
    fn partial_at(probe: &str, kind: &str, id: &str, keys: &[(&'static str, &str)], scope: &str, start: u64, end: Option<u64>) -> Partial {
        let mut partial = partial(probe, kind, id, keys);
        let pos = |packet: u64| (0u64, 0u64, packet, false, 0u32);
        for key in partial.keys.clone() {
            partial.occupations.insert(key, Occupation::Placed { scope: scope.into(), start: pos(start), end: end.map(pos) });
        }
        partial
    }

    /// Une ligne d'event PFCP minimale, lue par la vraie lecture allégée.
    /// `ts` vaut 0 partout : aucune décision ne peut venir du temps.
    fn pfcp_line(probe: &str, capture: &str, id: &str, packet: u64, message: &str, seid: &str, ue: &str) -> String {
        format!(
            r#"{{"event_id":"{id}","parent_event_id":null,"capture_id":"{capture}","capture_point_id":"N4","timestamp":{{"seconds":0,"nanoseconds":0,"raw_ticks":0}},"interface":"N4","protocol":"PFCP","message_name":"{message}","source_endpoint":{{}},"destination_endpoint":{{}},"direction":"CORE_TO_CORE","session_identifiers":[{{"name":"seid","value":"{seid}"}},{{"name":"ue_ip","value":"{ue}"}}],"information_elements":[],"decoding_status":"DECODED","decoder_name":"decoder-pfcp","decoder_version":"0","raw_payload_reference":"sha256:x","packet_references":[{{"source_file":"f","packet_number":{packet},"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}}],"probe_id":"{probe}","errors":[]}}"#
        )
    }

    /// Un jeu : (identifiant de session PFCP, events `(paquet, message, seid, ue)`).
    fn pfcp_dataset(probe: &str, capture: &str, sessions: &[(&str, &[(u64, &str, &str, &str)])]) -> (EventKeyIndex, DiscoveryResult) {
        let mut index = EventKeyIndex::default();
        let mut discovered = Vec::new();
        for (session, events) in sessions {
            let mut ids = Vec::new();
            for (packet, message, seid, ue) in events.iter() {
                let id = format!("{probe}-{session}-{packet}");
                index.insert(&session_engine::parse_event_for_keys(&pfcp_line(probe, capture, &id, *packet, message, seid, ue)).unwrap());
                ids.push(id);
            }
            discovered.push(serde_json::json!({"pfcp_session_id": session, "smf_endpoint": "smf", "upf_endpoint": "upf", "seids": [], "pdr_ids": [], "far_ids": [], "tunnel_ids": [], "state": "x", "first_timestamp_ns": 0, "last_timestamp_ns": 0, "event_ids": ids}));
        }
        let discovery = serde_json::from_value(serde_json::json!({"ue_contexts": [], "pdu_sessions": [], "pfcp_sessions": discovered, "gtpu_tunnels": [], "procedures": [], "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}})).unwrap();
        (index, discovery)
    }

    const EST: &str = "PFCP Session Establishment Request";
    const EST_R: &str = "PFCP Session Establishment Response";
    const DEL: &str = "PFCP Session Deletion Request";
    const DEL_R: &str = "PFCP Session Deletion Response";

    fn correlate(datasets: &[(&str, &(EventKeyIndex, DiscoveryResult))]) -> E2eReport {
        let inputs: Vec<DatasetInput<'_>> = datasets
            .iter()
            .map(|(probe, (keys, discovery))| DatasetInput { probe_id: probe, dataset_id: probe, keys, discovery, lte_sessions: &[] })
            .collect();
        correlate_e2e(&inputs)
    }

    /// Fixture r184 : la même clé `seid` réutilisée par deux sessions
    /// successives sur une sonde, et une 2ᵉ sonde qui voit les deux. Chaque
    /// session de la 2ᵉ sonde est reliée à la bonne (par l'IP de l'UE), aucune
    /// union fautive par la clé réutilisée, qui est séparée par cycle de vie et
    /// comptée `not_unique_across_captures`.
    #[test]
    fn a_reused_key_splits_by_lifecycle_and_never_merges_two_sessions_2_67_69() {
        let a = pfcp_dataset("probe-a", "sha256:ca", &[
            ("s1", &[(1, EST, "0x10", "psn-u1"), (2, EST_R, "0x10", "psn-u1"), (3, DEL, "0x10", "psn-u1"), (4, DEL_R, "0x10", "psn-u1")]),
            ("s2", &[(5, EST, "0x10", "psn-u2"), (6, EST_R, "0x10", "psn-u2"), (7, DEL, "0x10", "psn-u2"), (8, DEL_R, "0x10", "psn-u2")]),
        ]);
        let b = pfcp_dataset("probe-b", "sha256:cb", &[
            ("t1", &[(11, EST, "0x10", "psn-u1"), (12, DEL_R, "0x10", "psn-u1")]),
            ("t2", &[(13, EST, "0x10", "psn-u2"), (14, DEL_R, "0x10", "psn-u2")]),
        ]);
        let report = correlate(&[("probe-a", &a), ("probe-b", &b)]);
        assert_eq!(groups(&report), vec![vec!["probe-a/s1", "probe-b/t1"], vec!["probe-a/s2", "probe-b/t2"]]);
        assert_eq!(report.lifecycle_split_keys, BTreeMap::from([("seid".to_owned(), 1)]));
        assert_eq!(report.exclusion_reasons, BTreeMap::from([("seid".to_owned(), BTreeMap::from([("not_unique_across_captures".to_owned(), 1)]))]));
        for session in &report.sessions {
            assert!(session.links.iter().all(|link| link.key_type == "ue_ip"), "no link by the reused seid: {:?}", session.links);
        }
    }

    /// Forme du rejeu r183 : la sonde A porte la clé dans deux sessions
    /// ouvertes sans fermeture (rejeu du même pcap) ; RAN (vierge) et B la
    /// portent une fois chacune. RAN et B sont reliées (appariement unique des
    /// deux côtés), A reste exclue, avec sa raison.
    #[test]
    fn unique_holders_link_across_captures_while_an_ambiguous_probe_stays_out_2_67_69() {
        let a = pfcp_dataset("probe-a", "sha256:ca", &[
            ("old", &[(1, EST, "0x10", "psn-a1"), (2, EST_R, "0x10", "psn-a1")]),
            ("new", &[(5, EST, "0x10", "psn-a2"), (6, EST_R, "0x10", "psn-a2")]),
        ]);
        let ran = pfcp_dataset("probe-ran", "sha256:cr", &[("r1", &[(1, EST, "0x10", "psn-r1"), (2, EST_R, "0x10", "psn-r1")])]);
        let b = pfcp_dataset("probe-b", "sha256:cb", &[("b1", &[(1, EST, "0x10", "psn-b1"), (2, DEL_R, "0x10", "psn-b1")])]);
        let report = correlate(&[("probe-a", &a), ("probe-ran", &ran), ("probe-b", &b)]);
        assert_eq!(groups(&report), vec![vec!["probe-a/new"], vec!["probe-a/old"], vec!["probe-b/b1", "probe-ran/r1"]]);
        let linked = report.sessions.iter().find(|session| session.members.len() == 2).unwrap();
        assert_eq!(linked.links.iter().map(|link| link.key_type.as_str()).collect::<Vec<_>>(), vec!["seid"]);
        assert_eq!(report.exclusion_reasons, BTreeMap::from([("seid".to_owned(), BTreeMap::from([("open_without_close".to_owned(), 1)]))]));
        assert_eq!(report.ambiguous_keys, BTreeMap::from([("seid".to_owned(), 1)]));
    }

    /// Jamais de lien par l'ordre ou le temps entre captures : la 2ᵉ sonde ne
    /// voit qu'une session pour une clé que la 1ʳᵉ a portée deux fois de suite ;
    /// rien ne dit laquelle, rien n'est relié.
    #[test]
    fn a_single_holder_is_not_paired_with_one_of_several_successive_sessions_2_67_69() {
        let a = pfcp_dataset("probe-a", "sha256:ca", &[
            ("s1", &[(1, EST, "0x10", "psn-u1"), (2, DEL_R, "0x10", "psn-u1")]),
            ("s2", &[(3, EST, "0x10", "psn-u2"), (4, DEL_R, "0x10", "psn-u2")]),
        ]);
        let b = pfcp_dataset("probe-b", "sha256:cb", &[("t", &[(1, EST, "0x10", "psn-x"), (2, DEL_R, "0x10", "psn-x")])]);
        let report = correlate(&[("probe-a", &a), ("probe-b", &b)]);
        assert_eq!(groups(&report), vec![vec!["probe-a/s1"], vec!["probe-a/s2"], vec!["probe-b/t"]]);
        assert_eq!(report.exclusion_reasons["seid"]["not_unique_across_captures"], 1);
    }

    /// Dans une même capture, une clé réutilisée appartient à la session dont
    /// l'intervalle ouverture … fermeture contient ses events ; dans une autre
    /// capture de la même sonde, ou sur des intervalles qui se recouvrent,
    /// elle est exclue avec sa raison.
    #[test]
    fn within_one_capture_the_key_belongs_to_the_open_interval_2_67_69() {
        let k = [("seid", "0x10")];
        let report = link(vec![
            partial_at("probe-x", "pdu_session", "s1", &k, "c", 1, Some(4)),
            partial_at("probe-x", "pdu_session", "s2", &k, "c", 5, Some(8)),
            partial_at("probe-x", "pfcp_session", "p1", &k, "c", 2, Some(3)),
            partial_at("probe-x", "pfcp_session", "p2", &k, "c", 6, Some(7)),
        ]);
        assert_eq!(groups(&report), vec![vec!["probe-x/p1", "probe-x/s1"], vec!["probe-x/p2", "probe-x/s2"]]);
        assert!(report.exclusion_reasons.is_empty() && report.ambiguous_keys.is_empty(), "{:?}", report.exclusion_reasons);
        // p2 dans une autre capture : rien n'est comparable, rien n'est relié.
        let report = link(vec![
            partial_at("probe-x", "pdu_session", "s1", &k, "c", 1, Some(4)),
            partial_at("probe-x", "pdu_session", "s2", &k, "c", 5, Some(8)),
            partial_at("probe-x", "pfcp_session", "p1", &k, "c", 2, Some(3)),
            partial_at("probe-x", "pfcp_session", "p2", &k, "other", 6, Some(7)),
        ]);
        assert_eq!(report.sessions.len(), 4);
        assert_eq!(report.exclusion_reasons["seid"], BTreeMap::from([("different_capture".to_owned(), 1)]));
        // Intervalles qui se recouvrent : exclusion.
        let report = link(vec![
            partial_at("probe-x", "pdu_session", "s1", &k, "c", 1, Some(6)),
            partial_at("probe-x", "pdu_session", "s2", &k, "c", 5, Some(8)),
        ]);
        assert_eq!(report.sessions.len(), 2);
        assert_eq!(report.exclusion_reasons["seid"], BTreeMap::from([("overlapping_lifecycle".to_owned(), 1)]));
    }

    /// Une ligne d'event NGAP avec deux F-TEID (identifiants de tunnel) ;
    /// extrémités en chaînes neutres, `ts` à 0.
    fn ngap_line(probe: &str, capture: &str, id: &str, packet: u64, message: &str, tunnels: &[(&str, &str)]) -> String {
        let identifiers: Vec<String> = tunnels.iter().map(|(endpoint, teid)| format!(r#"{{"name":"tunnel_endpoint_ip","value":"{endpoint}"}},{{"name":"gtp_teid","value":"{teid}"}}"#)).collect();
        format!(
            r#"{{"event_id":"{id}","parent_event_id":null,"capture_id":"{capture}","capture_point_id":"N2","timestamp":{{"seconds":0,"nanoseconds":0,"raw_ticks":0}},"interface":"N2","protocol":"NGAP","message_name":"{message}","source_endpoint":{{}},"destination_endpoint":{{}},"direction":"RAN_TO_CORE","session_identifiers":[{}],"information_elements":[],"decoding_status":"DECODED","decoder_name":"decoder-ngap","decoder_version":"0","raw_payload_reference":"sha256:x","packet_references":[{{"source_file":"f","packet_number":{packet},"byte_offset":0,"interface_id":0,"captured_length":1,"original_length":1}}],"probe_id":"{probe}","errors":[]}}"#,
            identifiers.join(",")
        )
    }

    /// Fixture r187 (synthétique : les anneaux du lab ne sont pas sur le
    /// banc) — les mêmes TEID dans deux sessions pdu_session successives d'une
    /// sonde N2 (une seule capture : Setup … Release, puis Setup … Release),
    /// et une 2ᵉ sonde qui porte le N4 (deux sessions PFCP successives, mêmes
    /// TEID, SEID distincts). La sonde N2 sépare les deux sessions par cycle
    /// de vie ; entre les deux sondes, chaque TEID a deux occupations de chaque
    /// côté : aucun appariement n'est unique, rien n'est relié par le TEID,
    /// aucune union fautive, exclusion comptée.
    #[test]
    fn reused_teids_in_successive_pdu_sessions_never_merge_across_probes_2_67_69() {
        let (up, down) = (("upf-n3", "0x1"), ("gnb-n3", "0x2"));
        let mut n2 = EventKeyIndex::default();
        let mut pdu = Vec::new();
        for (session, base) in [("s1", 0u64), ("s2", 4)] {
            let mut ids = Vec::new();
            for (offset, message, tunnels) in [
                (1, "PDUSessionResourceSetupRequest", vec![up]),
                (2, "PDUSessionResourceSetupResponse", vec![down]),
                (3, "PDUSessionResourceReleaseCommand", vec![]),
                (4, "PDUSessionResourceReleaseResponse", vec![]),
            ] {
                let id = format!("n2-{session}-{offset}");
                n2.insert(&session_engine::parse_event_for_keys(&ngap_line("probe-n2", "sha256:c2", &id, base + offset, message, &tunnels)).unwrap());
                ids.push(id);
            }
            pdu.push(serde_json::json!({"session_id": session, "ue_context_id": format!("ctx-{session}"), "pdu_session_id": "1", "dnn": null, "snssai": null, "state": "RELEASED", "establishment_timestamp_ns": 0, "release_timestamp_ns": null, "interfaces": ["N2"], "correlation_status": "x", "event_ids": ids}));
        }
        let n2_discovery: DiscoveryResult = serde_json::from_value(serde_json::json!({"ue_contexts": [], "pdu_sessions": pdu, "pfcp_sessions": [], "gtpu_tunnels": [], "procedures": [], "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}})).unwrap();
        // N4 : F-TEID par identifiants de tunnel, SEID propre à chaque session.
        let mut n4 = EventKeyIndex::default();
        let mut pfcp = Vec::new();
        for (session, base, seid) in [("p1", 0u64, "0x10"), ("p2", 4, "0x20")] {
            let mut ids = Vec::new();
            for (offset, message, tunnel) in [(1, EST, up), (2, "PFCP Session Modification Request", down), (3, DEL, up), (4, DEL_R, up)] {
                let id = format!("n4-{session}-{offset}");
                let line = pfcp_line("probe-n4", "sha256:c4", &id, base + offset, message, seid, "psn-none")
                    .replace(r#"{"name":"ue_ip","value":"psn-none"}"#, &format!(r#"{{"name":"tunnel_endpoint_ip","value":"{}"}},{{"name":"gtp_teid","value":"{}"}}"#, tunnel.0, tunnel.1));
                n4.insert(&session_engine::parse_event_for_keys(&line).unwrap());
                ids.push(id);
            }
            pfcp.push(serde_json::json!({"pfcp_session_id": session, "smf_endpoint": "smf", "upf_endpoint": "upf", "seids": [], "pdr_ids": [], "far_ids": [], "tunnel_ids": [], "state": "x", "first_timestamp_ns": 0, "last_timestamp_ns": 0, "event_ids": ids}));
        }
        let n4_discovery: DiscoveryResult = serde_json::from_value(serde_json::json!({"ue_contexts": [], "pdu_sessions": [], "pfcp_sessions": pfcp, "gtpu_tunnels": [], "procedures": [], "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}})).unwrap();
        let n2_set = (n2, n2_discovery);
        let n4_set = (n4, n4_discovery);
        let report = correlate(&[("probe-n2", &n2_set), ("probe-n4", &n4_set)]);
        assert_eq!(groups(&report), vec![vec!["probe-n2/s1"], vec!["probe-n2/s2"], vec!["probe-n4/p1"], vec!["probe-n4/p2"]], "no union by a reused TEID");
        assert_eq!(report.lifecycle_split_keys, BTreeMap::from([("f_teid".to_owned(), 2)]), "both TEIDs split by lifecycle on each probe");
        assert_eq!(report.exclusion_reasons, BTreeMap::from([("f_teid".to_owned(), BTreeMap::from([("not_unique_across_captures".to_owned(), 2)]))]));
        // La 2ᵉ sonde ne voit que la 2ᵉ session : toujours rien de relié (la
        // sonde N2 en porte deux, l'appariement n'est pas unique).
        let mut n4_second = EventKeyIndex::default();
        let mut ids = Vec::new();
        for (offset, message, tunnel) in [(1, EST, up), (2, "PFCP Session Modification Request", down)] {
            let id = format!("n4b-{offset}");
            let line = pfcp_line("probe-n4", "sha256:c4", &id, offset, message, "0x20", "psn-none")
                .replace(r#"{"name":"ue_ip","value":"psn-none"}"#, &format!(r#"{{"name":"tunnel_endpoint_ip","value":"{}"}},{{"name":"gtp_teid","value":"{}"}}"#, tunnel.0, tunnel.1));
            n4_second.insert(&session_engine::parse_event_for_keys(&line).unwrap());
            ids.push(id);
        }
        let single: DiscoveryResult = serde_json::from_value(serde_json::json!({"ue_contexts": [], "pdu_sessions": [], "pfcp_sessions": [{"pfcp_session_id": "p2", "smf_endpoint": "smf", "upf_endpoint": "upf", "seids": [], "pdr_ids": [], "far_ids": [], "tunnel_ids": [], "state": "x", "first_timestamp_ns": 0, "last_timestamp_ns": 0, "event_ids": ids}], "gtpu_tunnels": [], "procedures": [], "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}})).unwrap();
        let n4_single = (n4_second, single);
        let report = correlate(&[("probe-n2", &n2_set), ("probe-n4", &n4_single)]);
        assert_eq!(groups(&report), vec![vec!["probe-n2/s1"], vec!["probe-n2/s2"], vec!["probe-n4/p2"]]);
        // Une sonde RAN vierge (une session) et le même N4 seul : reliées
        // par le TEID (unique des deux côtés), la sonde N2 à deux sessions
        // reste à part.
        let mut ran = EventKeyIndex::default();
        let mut ids = Vec::new();
        for (offset, message, tunnels) in [(1, "PDUSessionResourceSetupRequest", vec![up]), (2, "PDUSessionResourceSetupResponse", vec![down])] {
            let id = format!("ran-{offset}");
            ran.insert(&session_engine::parse_event_for_keys(&ngap_line("probe-ran", "sha256:cr", &id, offset, message, &tunnels)).unwrap());
            ids.push(id);
        }
        let ran_discovery: DiscoveryResult = serde_json::from_value(serde_json::json!({"ue_contexts": [], "pdu_sessions": [{"session_id": "r1", "ue_context_id": "ctx-r1", "pdu_session_id": "1", "dnn": null, "snssai": null, "state": "ACTIVE", "establishment_timestamp_ns": 0, "release_timestamp_ns": null, "interfaces": ["N2"], "correlation_status": "x", "event_ids": ids}], "pfcp_sessions": [], "gtpu_tunnels": [], "procedures": [], "background_event_ids": [], "unmatched_event_ids": [], "duplicate_observations": [], "event_accounting": {}})).unwrap();
        let ran_set = (ran, ran_discovery);
        let report = correlate(&[("probe-n2", &n2_set), ("probe-n4", &n4_single), ("probe-ran", &ran_set)]);
        assert_eq!(groups(&report), vec![vec!["probe-n2/s1"], vec!["probe-n2/s2"], vec!["probe-n4/p2", "probe-ran/r1"]]);
        let linked = report.sessions.iter().find(|session| session.members.len() == 2).unwrap();
        assert!(linked.links.iter().any(|link| link.key_type == "f_teid"), "RAN and N4 linked by the TEID");
    }

    #[test]
    fn lifecycle_roles_come_from_the_message_name_2_67_69() {
        assert_eq!(life_of("PFCP Session Establishment Request"), Life::Open);
        assert_eq!(life_of("pDUSessionResourceSetupRequest · NAS chiffré"), Life::Open);
        assert_eq!(life_of("CreateSMContext"), Life::Open);
        assert_eq!(life_of("PFCP Session Deletion Response"), Life::Close);
        assert_eq!(life_of("PDUSessionResourceReleaseCommand"), Life::Close);
        assert_eq!(life_of("UEContextReleaseComplete"), Life::Close);
        assert_eq!(life_of("ReleaseSMContext"), Life::Close);
        assert_eq!(life_of("PFCP Session Modification Request"), Life::Other);
        assert_eq!(life_of("PFCP Heartbeat Request [aggregated]"), Life::Other);
    }

    #[test]
    fn endpoints_lose_their_port_8a() {
        assert_eq!(host("203.0.113.7:2152"), "203.0.113.7");
        assert_eq!(host("[2001:db8::1]:2152"), "2001:db8::1");
        assert_eq!(host("2001:db8::1"), "2001:db8::1");
    }
}
