//! 2.40.0 (cœur OIRAN-POLARIS #13 7415800993 §B.2 ; audit CLAUDE1 7415858920 ;
//! contrat CLAUDE2 7415912937 amendé 7416051872 après la relecture CLAUDE1
//! 7415986198) — compteurs de procédure d'une session, construits **une fois
//! par génération** dans l'index des filtres (`SessionFilterEntry`), en une
//! seule passe sur les events. Les KPI de `/kpis/series` les lisent ; rien
//! n'est recalculé par ligne.
//!
//! Une **tentative** s'ouvre sur une requête et se ferme sur sa réponse
//! (succès ou échec) ; une tentative sans réponse reste `Pending` et sort du
//! dénominateur (jamais un échec). Chaque tentative est rangée à l'instant de
//! **sa** requête. Deux procédures d'une session font deux tentatives.

use callflow_schema::CallFlowEvent;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ProcedureKind {
    /// NAS 5GMM Registration Request ; `initial` = type d'enregistrement 1
    /// (TS 24.501, « initial registration »).
    Registration {
        initial: bool,
    },
    ServiceRequest,
    /// NGAP Initial Context Setup.
    Ics5g,
    /// Une PDU session demandée dans une `PDUSessionResourceSetupRequest`
    /// (un élément de l'IE 74).
    PduSession,
    /// NAS EMM Attach Request.
    Attach,
    /// S1AP Initial Context Setup (E-RAB de l'ICS).
    IcsLte,
    /// S1AP E-RAB Setup (ajout).
    ErabSetup,
    /// SIP INVITE (une transaction Call-ID + CSeq).
    Call,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    Failure,
    /// Sans réponse observée : hors dénominateur.
    Pending,
    /// Hors dénominateur par règle (défi 401/407, abandon 487 après CANCEL).
    Excluded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcedureAttempt {
    pub kind: ProcedureKind,
    pub request_ns: i128,
    pub outcome: Outcome,
    /// Réponse − requête, pour une tentative fermée en succès.
    pub setup_ns: Option<i128>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plane {
    FiveG,
    Lte,
}

/// Une libération de bearer (PDU session ou E-RAB), rangée à son instant ;
/// `weight` = nombre de bearers libérés.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseRecord {
    pub plane: Plane,
    pub at_ns: i128,
    pub abnormal: bool,
    pub weight: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProcedureLedger {
    pub attempts: Vec<ProcedureAttempt>,
    pub releases: Vec<ReleaseRecord>,
}

impl ProcedureLedger {
    /// Octets des vecteurs (borne basse, `estimated_bytes` de l'index).
    pub(crate) fn estimated_bytes(&self) -> u64 {
        (self.attempts.capacity() * std::mem::size_of::<ProcedureAttempt>()
            + self.releases.capacity() * std::mem::size_of::<ReleaseRecord>()) as u64
    }
}

/// PREUVE 2.40.0 — le comportement d'avant (présence par session, sans
/// appariement) réinjecté aux points gardés ; retiré par la tête 2.40.0.
const PREUVE_2_40_0: bool = true;

/// Un paquet : `(capture_id, numéro du premier paquet)`.
fn packet_key(event: &CallFlowEvent) -> (String, u64) {
    let packet = event
        .packet_references
        .first()
        .map(|reference| reference.packet_number)
        .unwrap_or(0);
    (event.capture_id.clone(), packet)
}

fn has_part(event: &CallFlowEvent, name: &str) -> bool {
    event.message_name.split(" · ").any(|part| part == name)
}

fn tree_items(event: &CallFlowEvent) -> impl Iterator<Item = &Value> {
    event.decoded_ie_tree.as_array().into_iter().flatten()
}

fn ie_value<'a>(event: &'a CallFlowEvent, name: &str) -> Option<&'a str> {
    tree_items(event)
        .find(|ie| ie["name"] == name)
        .and_then(|ie| ie["value"].as_str())
}

fn has_ie_id(event: &CallFlowEvent, id: u64) -> bool {
    tree_items(event).any(|ie| ie["id"].as_u64() == Some(id))
}

/// Les PDU Session ID d'une liste NGAP (`decoder-ngap`
/// `decode_pdu_session_list`) : `item_<i>_pdu_session_id=<n>` pour les IE 74 et
/// 75, modélisés élément par élément ; `pdu_session_id=<n>` (le premier
/// élément seulement) pour les IE 55, 71 et 72, non modélisés (déclaré).
fn pdu_session_ids(event: &CallFlowEvent, ie_id: u64) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for ie in tree_items(event).filter(|ie| ie["id"].as_u64() == Some(ie_id)) {
        let Some(value) = ie["value"].as_str() else {
            continue;
        };
        for part in value.split(',') {
            if let Some((key, id)) = part.split_once('=') {
                let key = key.trim();
                if key == "pdu_session_id"
                    || (key.starts_with("item_") && key.ends_with("_pdu_session_id"))
                {
                    out.insert(id.trim().to_owned());
                }
            }
        }
    }
    out
}

/// Type d'enregistrement 5GS (`registration_type=<n>`, IE « 5GS registration
/// type / ngKSI » de `decoder-nas`), 1 = initial ; cherché aussi dans les
/// `children` (NAS porté par un message NGAP).
fn registration_is_initial(event: &CallFlowEvent) -> bool {
    fn walk(value: &Value) -> bool {
        match value {
            Value::Array(items) => items.iter().any(walk),
            Value::Object(map) => {
                map.get("value")
                    .and_then(Value::as_str)
                    .is_some_and(|text| {
                        text.split(',')
                            .any(|part| part.trim() == "registration_type=1")
                    })
                    || map.get("children").is_some_and(walk)
            }
            _ => false,
        }
    }
    walk(&event.decoded_ie_tree)
}

/// Une cause d'échec portée par CE message (domaine NGAP, S1AP ou NAS ; les
/// fins normales de 2.38.4 n'en sont pas).
fn message_is_abnormal(event: &CallFlowEvent) -> bool {
    crate::session_filters::extract_event_causes(event)
        .iter()
        .any(|(_, _, is_failure)| *is_failure)
}

/// SIP : `(Call-ID, numéro CSeq, méthode CSeq)`.
fn sip_transaction(event: &CallFlowEvent) -> Option<(String, String, String)> {
    let cseq = ie_value(event, "CSeq")?;
    let (number, method) = cseq.trim().split_once(' ')?;
    let call_id = ie_value(event, "sip_call_id").unwrap_or("").to_owned();
    Some((call_id, number.to_owned(), method.trim().to_owned()))
}

/// Code de statut d'une réponse SIP (`message_name` = « code raison »).
fn sip_status(event: &CallFlowEvent) -> Option<u16> {
    event
        .message_name
        .split(' ')
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..700).contains(code))
}

/// Construit le registre d'une session. Les events sont lus dans l'ordre de
/// leur horodatage (`timestamp_ns`), les égalités dans l'ordre d'origine.
pub(crate) fn build_ledger(events: &[CallFlowEvent]) -> ProcedureLedger {
    let mut order: Vec<(i128, usize)> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            event
                .timestamp_ns
                .parse::<i128>()
                .ok()
                .map(|ns| (ns, index))
        })
        .collect();
    order.sort();
    let mut ledger = ProcedureLedger::default();
    // Tentatives NAS ouvertes (Registration, Service Request) : la NGAP ICS
    // Response ferme la plus récente (relecture CLAUDE1 7415986198 §1).
    let mut nas5g_open: Vec<usize> = Vec::new();
    let mut nas_lte_open: Vec<usize> = Vec::new();
    let mut ics5g_open: Vec<usize> = Vec::new();
    let mut ics_lte_open: Vec<usize> = Vec::new();
    let mut erab_open: Vec<usize> = Vec::new();
    let mut pdu_open: BTreeMap<String, usize> = BTreeMap::new();
    let mut pdu_established: BTreeSet<String> = BTreeSet::new();
    // Les ID demandés par l'ICS en cours (IE 71) et par la dernière PDU
    // Session Resource Setup (IE 74), et l'instant de la demande ICS.
    let mut ics5g_pdu_requested_at: Option<i128> = None;
    let mut ics5g_pdu_ids: BTreeSet<String> = BTreeSet::new();
    let mut setup_pdu_ids: BTreeSet<String> = BTreeSet::new();
    let mut lte_established: u64 = 0;
    let mut release_requested = [false, false];
    let mut calls_open: BTreeMap<(String, String), usize> = BTreeMap::new();
    // Une même procédure NAS peut apparaître deux fois pour un paquet (nom
    // composé S1AP « procédure · NAS » et event NAS enfant) : une seule
    // tentative.
    let mut seen: HashSet<((String, u64), &'static str)> = HashSet::new();
    let mut first_time =
        |event: &CallFlowEvent, label: &'static str| seen.insert((packet_key(event), label));
    let mut registrations_by_packet: BTreeMap<(String, u64), usize> = BTreeMap::new();
    let open = |ledger: &mut ProcedureLedger, kind: ProcedureKind, at: i128| {
        ledger.attempts.push(ProcedureAttempt {
            kind,
            request_ns: at,
            outcome: Outcome::Pending,
            setup_ns: None,
        });
        ledger.attempts.len() - 1
    };
    let close = close_attempt;
    for (at, index) in order {
        let event = &events[index];
        let protocol = event.protocol.as_str();
        // --- NAS 5GMM ---------------------------------------------------
        if has_part(event, "Registration Request") {
            // PREUVE 2.40.0 — type d'enregistrement non lu.
            let initial = PREUVE_2_40_0 || registration_is_initial(event);
            let key = packet_key(event);
            match registrations_by_packet.get(&key).copied() {
                // Le même paquet lu deux fois (NGAP composé + NAS enfant) :
                // une seule tentative ; le type initial lu sur l'un ou l'autre.
                Some(attempt) => {
                    if initial {
                        ledger.attempts[attempt].kind = ProcedureKind::Registration { initial };
                    }
                }
                None => {
                    let attempt = open(&mut ledger, ProcedureKind::Registration { initial }, at);
                    registrations_by_packet.insert(key, attempt);
                    nas5g_open.push(attempt);
                }
            }
        }
        if has_part(event, "Service Request") && first_time(event, "service") {
            let attempt = open(&mut ledger, ProcedureKind::ServiceRequest, at);
            nas5g_open.push(attempt);
        }
        if has_part(event, "Registration Accept") && first_time(event, "registration-accept") {
            if let Some(position) = nas5g_open.iter().rposition(|&i| {
                matches!(ledger.attempts[i].kind, ProcedureKind::Registration { .. })
            }) {
                let attempt = nas5g_open.remove(position);
                close(&mut ledger, attempt, Outcome::Success, at);
            }
        }
        for (name, kind_is) in [("Registration Reject", true), ("Service Reject", false)] {
            if has_part(event, name)
                && first_time(
                    event,
                    if kind_is {
                        "registration-reject"
                    } else {
                        "service-reject"
                    },
                )
            {
                if let Some(position) = nas5g_open.iter().rposition(|&i| {
                    matches!(ledger.attempts[i].kind, ProcedureKind::Registration { .. }) == kind_is
                }) {
                    let attempt = nas5g_open.remove(position);
                    close(&mut ledger, attempt, Outcome::Failure, at);
                }
            }
        }
        // --- NAS EMM ----------------------------------------------------
        if has_part(event, "Attach Request") && first_time(event, "attach") {
            let attempt = open(&mut ledger, ProcedureKind::Attach, at);
            nas_lte_open.push(attempt);
        }
        if has_part(event, "Attach Reject") && first_time(event, "attach-reject") {
            if let Some(attempt) = nas_lte_open.pop() {
                close(&mut ledger, attempt, Outcome::Failure, at);
            }
        }
        // --- NGAP -------------------------------------------------------
        if protocol == "NGAP" {
            if has_part(event, "InitialContextSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::Ics5g, at);
                ics5g_open.push(attempt);
                // CLAUDE1 7416075379 — les PDU rétablies dans l'ICS (IE 71).
                ics5g_pdu_requested_at = Some(at);
                // PREUVE 2.40.0 — les PDU de l'ICS ne sont pas lues.
                ics5g_pdu_ids = if PREUVE_2_40_0 {
                    BTreeSet::new()
                } else {
                    pdu_session_ids(event, 71)
                };
                for id in &ics5g_pdu_ids {
                    let attempt = open(&mut ledger, ProcedureKind::PduSession, at);
                    pdu_open.insert(id.clone(), attempt);
                }
            }
            if has_part(event, "InitialContextSetupResponse") {
                if !ics5g_open.is_empty() {
                    let attempt = ics5g_open.remove(0);
                    close(&mut ledger, attempt, Outcome::Success, at);
                }
                // Le fermant partagé ferme la tentative NAS la plus récente.
                if PREUVE_2_40_0 {
                    // PREUVE 2.40.0 — l'ICS Response vaut succès pour toute
                    // demande NAS de la session.
                    for attempt in nas5g_open.drain(..) {
                        close(&mut ledger, attempt, Outcome::Success, at);
                    }
                } else if let Some(attempt) = nas5g_open.pop() {
                    close(&mut ledger, attempt, Outcome::Success, at);
                }
                // PDU de l'ICS : succès = IE 72, échecs = IE 55 (nommée) ;
                // un ID vu dans la réponse sans l'être dans l'IE 71 (premier
                // élément seulement) ouvre sa tentative à l'instant de la
                // demande.
                let (succeeded, failed) = if PREUVE_2_40_0 {
                    (BTreeSet::new(), BTreeSet::new())
                } else {
                    (pdu_session_ids(event, 72), pdu_session_ids(event, 55))
                };
                let requested_at = ics5g_pdu_requested_at.take().unwrap_or(at);
                for id in succeeded.iter().chain(failed.iter()) {
                    if ics5g_pdu_ids.insert(id.clone()) {
                        let attempt = open(&mut ledger, ProcedureKind::PduSession, requested_at);
                        pdu_open.insert(id.clone(), attempt);
                    }
                }
                let scope = std::mem::take(&mut ics5g_pdu_ids);
                settle_pdu(
                    &mut ledger,
                    &mut pdu_open,
                    &mut pdu_established,
                    &scope,
                    &succeeded,
                    &failed,
                    has_ie_id(event, 55),
                    at,
                );
            }
            if has_part(event, "InitialContextSetupFailure") && !ics5g_open.is_empty() {
                let attempt = ics5g_open.remove(0);
                close(&mut ledger, attempt, Outcome::Failure, at);
                // Les PDU demandées dans l'ICS échouent avec lui.
                ics5g_pdu_requested_at = None;
                let scope = std::mem::take(&mut ics5g_pdu_ids);
                let none = BTreeSet::new();
                settle_pdu(
                    &mut ledger,
                    &mut pdu_open,
                    &mut pdu_established,
                    &scope,
                    &none,
                    &none,
                    true,
                    at,
                );
            }
            if has_part(event, "PDUSessionResourceSetupRequest") {
                setup_pdu_ids = pdu_session_ids(event, 74);
                for id in &setup_pdu_ids {
                    let attempt = open(&mut ledger, ProcedureKind::PduSession, at);
                    pdu_open.insert(id.clone(), attempt);
                }
            }
            if has_part(event, "PDUSessionResourceSetupResponse") {
                // IE 58 `PDUSessionResourceFailedToSetupListSURes` (non
                // nommée, sans éléments) : les ID demandés absents de la
                // liste des succès (IE 75) ont échoué.
                let scope = std::mem::take(&mut setup_pdu_ids);
                settle_pdu(
                    &mut ledger,
                    &mut pdu_open,
                    &mut pdu_established,
                    &scope,
                    &pdu_session_ids(event, 75),
                    &BTreeSet::new(),
                    has_ie_id(event, 58),
                    at,
                );
            }
            if has_part(event, "PDUSessionResourceReleaseCommand") {
                ledger.releases.push(ReleaseRecord {
                    plane: Plane::FiveG,
                    at_ns: at,
                    abnormal: message_is_abnormal(event),
                    weight: 1,
                });
                if let Some(first) = pdu_established.iter().next().cloned() {
                    pdu_established.remove(&first);
                }
            }
            if release_context(
                event,
                at,
                Plane::FiveG,
                &mut release_requested[0],
                pdu_established.len() as u64,
                &mut ledger,
            ) {
                pdu_established.clear();
            }
        }
        // --- S1AP -------------------------------------------------------
        if protocol == "S1AP" {
            if has_part(event, "InitialContextSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::IcsLte, at);
                ics_lte_open.push(attempt);
            }
            if has_part(event, "InitialContextSetupResponse") {
                if !ics_lte_open.is_empty() {
                    let attempt = ics_lte_open.remove(0);
                    close(&mut ledger, attempt, Outcome::Success, at);
                    lte_established += 1;
                }
                if let Some(attempt) = nas_lte_open.pop() {
                    close(&mut ledger, attempt, Outcome::Success, at);
                }
            }
            if has_part(event, "InitialContextSetupFailure") && !ics_lte_open.is_empty() {
                let attempt = ics_lte_open.remove(0);
                close(&mut ledger, attempt, Outcome::Failure, at);
            }
            if has_part(event, "E-RABSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::ErabSetup, at);
                erab_open.push(attempt);
            }
            if has_part(event, "E-RABSetupResponse") && !erab_open.is_empty() {
                let attempt = erab_open.remove(0);
                close(&mut ledger, attempt, Outcome::Success, at);
                lte_established += 1;
            }
            if has_part(event, "E-RABReleaseIndication") {
                ledger.releases.push(ReleaseRecord {
                    plane: Plane::Lte,
                    at_ns: at,
                    abnormal: message_is_abnormal(event),
                    weight: 1,
                });
                lte_established = lte_established.saturating_sub(1);
            }
            if release_context(
                event,
                at,
                Plane::Lte,
                &mut release_requested[1],
                lte_established,
                &mut ledger,
            ) {
                lte_established = 0;
            }
        }
        // --- SIP --------------------------------------------------------
        if protocol == "SIP" {
            if let Some((call_id, number, method)) = sip_transaction(event) {
                if method == "INVITE" {
                    if event.message_name == "INVITE" {
                        // Une retransmission (même Call-ID et CSeq) ne rouvre
                        // pas de tentative.
                        let key = (call_id, number);
                        if !calls_open.contains_key(&key) {
                            let attempt = open(&mut ledger, ProcedureKind::Call, at);
                            calls_open.insert(key, attempt);
                        }
                    } else if let Some(status) = sip_status(event) {
                        if status >= 200 {
                            if let Some(attempt) = calls_open.remove(&(call_id, number)) {
                                let outcome = match status {
                                    200..=299 => Outcome::Success,
                                    // Défi d'authentification : l'INVITE ré-émis
                                    // (autre CSeq) porte la tentative.
                                    // PREUVE 2.40.0 — défi compté en échec.
                                    401 | 407 if PREUVE_2_40_0 => Outcome::Failure,
                                    401 | 407 => Outcome::Excluded,
                                    // Abandon de l'appelant (CANCEL).
                                    487 if PREUVE_2_40_0 => Outcome::Failure,
                                    487 => Outcome::Excluded,
                                    // 3xx et 4xx à 6xx : échec (3xx déclaré).
                                    _ => Outcome::Failure,
                                };
                                close(&mut ledger, attempt, outcome, at);
                            }
                        }
                    }
                }
            }
        }
    }
    if PREUVE_2_40_0 {
        // PREUVE 2.40.0 — une demande sans réponse compte en échec.
        for attempt in &mut ledger.attempts {
            if attempt.outcome == Outcome::Pending {
                attempt.outcome = Outcome::Failure;
            }
        }
    }
    ledger
}

/// Ferme une tentative en attente ; la durée d'un succès = réponse − requête.
fn close_attempt(ledger: &mut ProcedureLedger, index: usize, outcome: Outcome, at: i128) {
    let attempt = &mut ledger.attempts[index];
    if attempt.outcome == Outcome::Pending {
        attempt.outcome = outcome;
        if outcome == Outcome::Success {
            attempt.setup_ns = Some(at - attempt.request_ns);
        }
    }
}

/// Règle par élément d'une réponse PDU : un ID ouvert de `scope` présent dans
/// `succeeded` réussit (et devient établi), présent dans `failed` échoue ;
/// absent des deux, il échoue si la réponse porte une liste d'échec
/// (`failed_list`), sinon il reste en attente.
fn settle_pdu(
    ledger: &mut ProcedureLedger,
    pdu_open: &mut BTreeMap<String, usize>,
    established: &mut BTreeSet<String>,
    scope: &BTreeSet<String>,
    succeeded: &BTreeSet<String>,
    failed: &BTreeSet<String>,
    failed_list: bool,
    at: i128,
) {
    // Seuls les ID demandés par la procédure qui répond (ICS ou PDU Session
    // Resource Setup) sont réglés.
    let open_ids: Vec<String> = pdu_open
        .keys()
        .filter(|id| scope.contains(*id))
        .cloned()
        .collect();
    for id in open_ids {
        // PREUVE 2.40.0 — une réponse = succès de toute la demande.
        let outcome = if PREUVE_2_40_0 || succeeded.contains(&id) {
            Outcome::Success
        } else if failed.contains(&id) || failed_list {
            Outcome::Failure
        } else {
            continue;
        };
        if let Some(attempt) = pdu_open.remove(&id) {
            close_attempt(ledger, attempt, outcome, at);
        }
        if outcome == Outcome::Success {
            established.insert(id);
        }
    }
}

/// `UEContextReleaseRequest` (venue du nœud radio) puis
/// `UEContextReleaseCommand` : une seule libération de contexte, qui libère
/// tous les bearers établis (`weight`). Rend `true` quand les bearers sont
/// libérés (le compte de l'appelant est remis à zéro).
fn release_context(
    event: &CallFlowEvent,
    at: i128,
    plane: Plane,
    requested: &mut bool,
    established: u64,
    ledger: &mut ProcedureLedger,
) -> bool {
    if PREUVE_2_40_0
        && (has_part(event, "UEContextReleaseRequest")
            || has_part(event, "UEContextReleaseCommand"))
    {
        // PREUVE 2.40.0 — chaque message de libération compte pour 1.
        ledger.releases.push(ReleaseRecord {
            plane,
            at_ns: at,
            abnormal: message_is_abnormal(event),
            weight: 1,
        });
        *requested = false;
        return established > 0;
    }
    if has_part(event, "UEContextReleaseRequest") {
        if established > 0 {
            ledger.releases.push(ReleaseRecord {
                plane,
                at_ns: at,
                abnormal: message_is_abnormal(event),
                weight: established,
            });
        }
        *requested = true;
        return true;
    }
    if has_part(event, "UEContextReleaseCommand") {
        if !*requested && established > 0 {
            ledger.releases.push(ReleaseRecord {
                plane,
                at_ns: at,
                abnormal: message_is_abnormal(event),
                weight: established,
            });
        }
        *requested = false;
        return true;
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) const SECOND: i128 = 1_000_000_000;

    /// Un event servi, horodaté `at_ns`, porté par le paquet `packet`.
    pub(crate) fn ev(
        at_ns: i128,
        packet: u64,
        protocol: &str,
        name: &str,
        ies: Value,
    ) -> CallFlowEvent {
        let interface = match protocol {
            "S1AP" | "NAS-EPS-MM" => "S1-MME",
            "SIP" => "IMS",
            _ => "N2",
        };
        serde_json::from_value(json!({
            "event_id": format!("ev-{packet}-{protocol}"), "timestamp": "",
            "timestamp_ns": at_ns.to_string(), "interface": interface,
            "protocol": protocol, "message_name": name,
            "source_participant": "A", "destination_participant": "B",
            "direction": "UPLINK", "decoded_ie_tree": ies,
            "decoding_status": "DECODED", "semantic_status": "OK",
            "association": "SESSION", "procedure_group": "",
            "packet_references": [{"source_file": "x", "packet_number": packet,
                "byte_offset": 0, "interface_id": 0, "captured_length": 64,
                "original_length": 64}],
            "capture_id": "cap-kpi", "decoder_name": "test", "decoder_version": "test",
            "raw_payload_reference": "", "errors": []
        }))
        .unwrap()
    }

    pub(crate) fn registration_type(kind: u8) -> Value {
        json!([{"name": "5GS registration type / ngKSI",
                "value": format!("registration_type={kind},ngksi=0")}])
    }

    fn pdu_list(id: u64, ids: &[u8]) -> Value {
        let items: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(index, pdu)| format!("item_{index}_pdu_session_id={pdu}"))
            .collect();
        json!({"id": id, "name": "list", "value": format!("nested_list_sha256=00,{}", items.join(","))})
    }

    pub(crate) fn sip(
        at_ns: i128,
        packet: u64,
        name: &str,
        call_id: &str,
        cseq: &str,
    ) -> CallFlowEvent {
        ev(
            at_ns,
            packet,
            "SIP",
            name,
            json!([
                {"name": "CSeq", "value": cseq},
                {"name": "sip_call_id", "value": call_id, "source": "session_identifiers"}
            ]),
        )
    }

    fn ngap_cause(value: u8) -> Value {
        json!([{"id": 15, "name": "Cause",
                "value": format!("cause_category=radio_network,cause_value={value}")}])
    }

    fn outcomes_of(ledger: &ProcedureLedger, kind: ProcedureKind) -> Vec<Outcome> {
        outcomes(ledger, kind)
    }

    fn outcomes(ledger: &ProcedureLedger, kind: ProcedureKind) -> Vec<Outcome> {
        ledger
            .attempts
            .iter()
            .filter(|attempt| attempt.kind == kind)
            .map(|attempt| attempt.outcome)
            .collect()
    }

    /// 2.40.0 (CLAUDE1 7415986198 §1) — la NGAP ICS Response ferme UNE
    /// tentative NAS, la plus récente : Registration puis Service Request puis
    /// une seule Response = 1 succès (Service Request) + 1 en attente, jamais
    /// 2 succès. L'ICS de son genre est fermée aussi.
    #[test]
    fn shared_ics_response_closes_only_the_latest_nas_attempt_2_40_0() {
        let ledger = build_ledger(&[
            ev(
                10 * SECOND,
                1,
                "NAS-5GMM",
                "Registration Request",
                registration_type(1),
            ),
            ev(11 * SECOND, 2, "NAS-5GMM", "Service Request", json!([])),
            ev(
                12 * SECOND,
                3,
                "NGAP",
                "InitialContextSetupRequest",
                json!([]),
            ),
            ev(
                13 * SECOND,
                4,
                "NGAP",
                "InitialContextSetupResponse",
                json!([]),
            ),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Registration { initial: true }),
            vec![Outcome::Pending]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::ServiceRequest),
            vec![Outcome::Success]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Ics5g),
            vec![Outcome::Success]
        );
        let service = ledger
            .attempts
            .iter()
            .find(|attempt| attempt.kind == ProcedureKind::ServiceRequest)
            .unwrap();
        assert_eq!(service.setup_ns, Some(2 * SECOND));
    }

    /// 2.40.0 (CLAUDE1 7415858920 (a)) — deux procédures d'une session font
    /// deux tentatives ; le type initial est lu dans la requête, y compris
    /// quand le paquet est servi deux fois (nom composé NGAP + NAS enfant).
    #[test]
    fn two_registrations_count_two_attempts_and_read_the_type_2_40_0() {
        let ledger = build_ledger(&[
            // Même paquet 1 : nom composé NGAP sans l'IE, puis le NAS enfant.
            ev(
                10 * SECOND,
                1,
                "NGAP",
                "InitialUEMessage · Registration Request",
                json!([]),
            ),
            ev(
                10 * SECOND,
                1,
                "NAS-5GMM",
                "Registration Request",
                registration_type(1),
            ),
            ev(
                11 * SECOND,
                2,
                "NGAP",
                "InitialContextSetupResponse",
                json!([]),
            ),
            // Mise à jour de mobilité (type 2), refusée.
            ev(
                20 * SECOND,
                3,
                "NAS-5GMM",
                "Registration Request",
                registration_type(2),
            ),
            ev(21 * SECOND, 4, "NAS-5GMM", "Registration Reject", json!([])),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Registration { initial: true }),
            vec![Outcome::Success]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Registration { initial: false }),
            vec![Outcome::Failure]
        );
        assert_eq!(
            ledger.attempts.len(),
            2,
            "le paquet servi deux fois : une tentative"
        );
    }

    /// 2.40.0 (CLAUDE1 7415986198 §2 ; audit (c)) — la PDU se compte par
    /// élément : une réponse 1 réussie (IE 75) + IE 58 donne 1 succès et
    /// 1 échec ; sans IE 58, l'ID absent reste en attente.
    #[test]
    fn pdu_sessions_count_per_item_with_the_failed_list_2_40_0() {
        let ledger = build_ledger(&[
            ev(
                10 * SECOND,
                1,
                "NGAP",
                "PDUSessionResourceSetupRequest",
                json!([pdu_list(74, &[1, 2])]),
            ),
            ev(
                12 * SECOND,
                2,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([pdu_list(75, &[1]), {"id": 58, "name": "Unknown IE", "value": null}]),
            ),
        ]);
        let mut pdu = outcomes(&ledger, ProcedureKind::PduSession);
        pdu.sort_by_key(|outcome| format!("{outcome:?}"));
        assert_eq!(pdu, vec![Outcome::Failure, Outcome::Success]);
        let without_failed_list = build_ledger(&[
            ev(
                10 * SECOND,
                1,
                "NGAP",
                "PDUSessionResourceSetupRequest",
                json!([pdu_list(74, &[1, 2])]),
            ),
            ev(
                12 * SECOND,
                2,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([pdu_list(75, &[1])]),
            ),
        ]);
        let mut pdu = outcomes(&without_failed_list, ProcedureKind::PduSession);
        pdu.sort_by_key(|outcome| format!("{outcome:?}"));
        assert_eq!(pdu, vec![Outcome::Pending, Outcome::Success]);
    }

    /// 2.40.0 (CLAUDE1 7416075379) — les PDU rétablies dans
    /// l'`InitialContextSetupRequest` (IE 71) comptent au même KPI : un ICS
    /// avec 2 PDU, 1 dans l'IE 72 et 1 dans l'IE 55, donne 1 succès et 1 échec.
    /// Le décodeur ne publie que le premier élément de ces listes
    /// (`pdu_session_id=`) : l'ID vu seulement dans la réponse ouvre sa
    /// tentative à l'instant de la demande ICS.
    #[test]
    fn pdu_sessions_restored_by_initial_context_setup_count_2_40_0() {
        let single = |id: u64, pdu: u8| json!({"id": id, "name": "list", "value": format!("nested_list_sha256=00,pdu_session_id={pdu}")});
        let ledger = build_ledger(&[
            ev(
                10 * SECOND,
                1,
                "NGAP",
                "InitialContextSetupRequest",
                json!([single(71, 1)]),
            ),
            ev(
                12 * SECOND,
                2,
                "NGAP",
                "InitialContextSetupResponse",
                json!([single(72, 1), single(55, 2)]),
            ),
        ]);
        let pdu: Vec<&ProcedureAttempt> = ledger
            .attempts
            .iter()
            .filter(|attempt| attempt.kind == ProcedureKind::PduSession)
            .collect();
        assert_eq!(pdu.len(), 2);
        let mut outcomes: Vec<Outcome> = pdu.iter().map(|attempt| attempt.outcome).collect();
        outcomes.sort_by_key(|outcome| format!("{outcome:?}"));
        assert_eq!(outcomes, vec![Outcome::Failure, Outcome::Success]);
        assert!(
            pdu.iter().all(|attempt| attempt.request_ns == 10 * SECOND),
            "chaque PDU est rangée à la demande ICS"
        );
        assert_eq!(
            outcomes_of(&ledger, ProcedureKind::Ics5g),
            vec![Outcome::Success]
        );
    }

    /// 2.40.0 (CLAUDE1 7415858920 §3.5, 7415986198 §6) — un 200 OK de REGISTER
    /// n'est pas un appel ; INVITE, 407, INVITE ré-émis, 200 = 1 tentative
    /// comptée, réussie ; CANCEL + 487 hors dénominateur ; 486 = échec.
    #[test]
    fn sip_calls_pair_by_call_id_and_cseq_2_40_0() {
        let ledger = build_ledger(&[
            sip(1 * SECOND, 1, "REGISTER", "reg", "1 REGISTER"),
            sip(2 * SECOND, 2, "200 OK", "reg", "1 REGISTER"),
            sip(10 * SECOND, 3, "INVITE", "a", "1 INVITE"),
            sip(
                11 * SECOND,
                4,
                "407 Proxy Authentication Required",
                "a",
                "1 INVITE",
            ),
            sip(12 * SECOND, 5, "INVITE", "a", "2 INVITE"),
            sip(13 * SECOND, 6, "200 OK", "a", "2 INVITE"),
            sip(20 * SECOND, 7, "INVITE", "b", "1 INVITE"),
            sip(21 * SECOND, 8, "CANCEL", "b", "1 CANCEL"),
            sip(22 * SECOND, 9, "487 Request Terminated", "b", "1 INVITE"),
            sip(30 * SECOND, 10, "INVITE", "c", "1 INVITE"),
            sip(31 * SECOND, 11, "486 Busy Here", "c", "1 INVITE"),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Call),
            vec![
                Outcome::Excluded,
                Outcome::Success,
                Outcome::Excluded,
                Outcome::Failure
            ]
        );
    }

    /// 2.40.0 (CLAUDE1 7415986198 §4) — une requête sans réponse (dernier
    /// event de la capture) reste en attente : jamais un échec.
    #[test]
    fn a_trailing_request_stays_pending_2_40_0() {
        let ledger = build_ledger(&[ev(
            10 * SECOND,
            1,
            "NAS-5GMM",
            "Registration Request",
            registration_type(1),
        )]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Registration { initial: true }),
            vec![Outcome::Pending]
        );
    }

    /// 2.40.0 (CLAUDE1 7415986198 §3) — une `UEContextReleaseRequest` anormale
    /// libère toutes les PDU établies (poids 2) ; une fin normale (user
    /// inactivity, (0, 20)) compte au dénominateur seulement.
    #[test]
    fn context_release_weighs_every_established_pdu_2_40_0() {
        let setup = |base: i128| {
            vec![
                ev(
                    base,
                    1,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(74, &[1, 2])]),
                ),
                ev(
                    base + SECOND,
                    2,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, &[1, 2])]),
                ),
            ]
        };
        let mut abnormal = setup(10 * SECOND);
        abnormal.push(ev(
            20 * SECOND,
            3,
            "NGAP",
            "UEContextReleaseRequest",
            ngap_cause(21),
        ));
        abnormal.push(ev(
            21 * SECOND,
            4,
            "NGAP",
            "UEContextReleaseCommand",
            ngap_cause(21),
        ));
        let ledger = build_ledger(&abnormal);
        assert_eq!(
            ledger.releases,
            vec![ReleaseRecord {
                plane: Plane::FiveG,
                at_ns: 20 * SECOND,
                abnormal: true,
                weight: 2
            }],
            "Request puis Command : une seule libération"
        );
        let mut normal = setup(10 * SECOND);
        normal.push(ev(
            20 * SECOND,
            3,
            "NGAP",
            "UEContextReleaseCommand",
            ngap_cause(20),
        ));
        let ledger = build_ledger(&normal);
        assert_eq!(ledger.releases.len(), 1);
        assert!(!ledger.releases[0].abnormal);
        assert_eq!(ledger.releases[0].weight, 2);
    }
}
