//! Evidence-based N2/N4/N3 correlation without timestamp-only joins.

// 0.9.0 (Analyzer 2.67.39, lot 8a) — sessions de bout en bout entre sondes.
pub mod e2e;

use callflow_schema::CorrelationEdge;
use serde::Deserialize;
use std::borrow::Cow;
use session_engine::{
    component, discover_lte_sessions, Association, DiscoveryResult, EventRecord, Reconstruction,
};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RULE_VERSION: &str = "1.0.0";
pub const DISCOVERY_RULE_VERSION: &str = "1.1.0";
pub const SBI_RULE_VERSION: &str = "1.0.0";
pub const E2E_EVIDENCE_RULE_VERSION: &str = "2.0.0";
/// 2.7.16 — N4↔N3 edge rule publishes the PFCP F-TEID / outer-header-creation
/// evidence that was previously hidden inside session-engine's gtpu_tunnels
/// discovery. See DSN-ENGINE-002 in AUDIT_E2E_CERT_001.
pub const N4_N3_RULE_VERSION: &str = "1.0.0";
pub const LTE_RULE_VERSION: &str = "1.1.1-offline.1";

fn protocol_is(event: &EventRecord, expected: &str) -> bool {
    event.protocol.eq_ignore_ascii_case(expected)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TunnelCorrelationKey {
    endpoint_ip: String,
    teid: String,
    capture_id: String,
}

/// X4c-3a — portée déclarée d'une époque N3 en ligne, sinon celle de
/// l'événement.
fn capture_scope(event: &EventRecord, scopes: &CaptureScopes) -> String {
    scopes
        .declared(&event.capture_id)
        .map(str::to_owned)
        .unwrap_or_else(|| event_scope(event))
}

fn event_scope(event: &EventRecord) -> String {
    // 2.7.16 (DSN-SCOPE-001): when `source_file` carries the live-probe
    // convention `/captures/<scope>/<pcapng>`, extract <scope>. Fall back
    // to the parent-directory segment of the source file (works for
    // dataset fixtures rooted under `datasets/<scope>/<pcapng>`), and
    // finally to the per-file capture_id — which only unifies within a
    // single plane and is therefore a last resort. Prior to this fix a
    // continuous or fixture dataset whose planes each carried their own
    // pcapng SHA-256 would never match across N2/N4/N3 because the
    // fallback keyed on the sha. See AUDIT_E2E_CERT_001.
    event
        .packet_references
        .first()
        .and_then(|packet| {
            if let Some(start) = packet.source_file.find("/captures/") {
                let rest = &packet.source_file[start + "/captures/".len()..];
                return rest.split('/').next().map(str::to_owned);
            }
            let path = std::path::Path::new(&packet.source_file);
            path.parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| event.capture_id.clone())
}

/// X4c-3a (ordre #10 7327213866, T1) — portées déclarées : sonde N3 en ligne →
/// portée du jeu de contrôle apparié. Vide : chaque portée vient de
/// l'événement, comme avant. Jamais déduite, rien n'est écrit au disque.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaptureScopes {
    by_probe: BTreeMap<String, String>,
}

impl CaptureScopes {
    pub fn new(by_probe: BTreeMap<String, String>) -> Self {
        Self { by_probe }
    }

    pub fn is_empty(&self) -> bool {
        self.by_probe.is_empty()
    }

    /// Portée déclarée de `capture_id`, si c'est une époque bien formée d'une
    /// sonde de la table (un identifiant de sonde ne contient pas `:`).
    fn declared(&self, capture_id: &str) -> Option<&str> {
        if self.by_probe.is_empty() || !event_schema::valid_inline_n3_capture_id(capture_id) {
            return None;
        }
        let epoch = capture_id.strip_prefix(event_schema::INLINE_N3_CAPTURE_PREFIX)?;
        let (probe, _) = epoch.split_once(':')?;
        self.by_probe.get(probe).map(String::as_str)
    }
}

/// Correlates independently decoded N2, SBI and N4 observations without
/// turning a tunnel match into an identity assertion. The capture scope and
/// uniqueness checks are mandatory; timestamps are retained as provenance but
/// are never the matching key.
pub fn correlate_cross_interface_evidence(events: &[EventRecord]) -> Vec<CorrelationEdge> {
    correlate_cross_interface_evidence_scoped(events, &CaptureScopes::default())
}

/// X4c-3a — même corrélation, une époque N3 dont la sonde est dans `scopes`
/// prenant la portée déclarée.
pub fn correlate_cross_interface_evidence_scoped(
    events: &[EventRecord],
    scopes: &CaptureScopes,
) -> Vec<CorrelationEdge> {
    let mut edges = Vec::new();
    let ngap = events
        .iter()
        .filter_map(|event| {
            if event.interface != "N2" || !protocol_is(event, "NGAP") {
                return None;
            }
            tunnel_key(event, scopes).map(|key| (event, key))
        })
        .collect::<Vec<_>>();
    let pfcp = events
        .iter()
        .flat_map(|event| {
            if event.interface != "N4" || !protocol_is(event, "PFCP") {
                return Vec::new();
            }
            tunnel_keys(event, scopes)
                .into_iter()
                .map(|key| (event, key))
                .collect()
        })
        .collect::<Vec<_>>();
    for (n2, key) in &ngap {
        let matches = pfcp
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .collect::<Vec<_>>();
        let n2_duplicates = ngap
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .count();
        if matches.len() == 1 && n2_duplicates == 1 {
            let mut found = edge(n2, matches[0].0,
                vec![format!("endpoint_ip={}", key.endpoint_ip), format!("teid={}", key.teid), format!("capture_scope={}", key.capture_id)],
                "ngap-pfcp-exact-tunnel", "EXACT",
                "A unique NGAP UP transport endpoint/TEID equals a unique PFCP Created-PDR F-TEID in the same capture scope");
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_TUNNEL_MATCH".into();
            found.scope = "tunnel-only".into();
            found.limitations = vec![
                "The tunnel match does not by itself prove UE or full session identity".into(),
            ];
            edges.push(found);
        }
    }

    let n2_contexts = events
        .iter()
        .filter(|e| {
            e.interface == "N2"
                && protocol_is(e, "NGAP")
                && e.message_name == "PDUSessionResourceSetupRequest"
                && e.first_identifier("pdu_session_id").is_some()
        })
        .collect::<Vec<_>>();
    let sbi_contexts = events
        .iter()
        .filter(|e| {
            e.interface == "SBI"
                && protocol_is(e, "SBI-HTTP2")
                && matches!(
                    e.message_name.as_str(),
                    "CreateSMContext" | "N1N2MessageTransfer" | "UpdateSMContext"
                )
        })
        .collect::<Vec<_>>();
    if let [n2] = n2_contexts.as_slice() {
        let pdu = n2.first_identifier("pdu_session_id");
        let candidates = sbi_contexts
            .iter()
            .filter(|sbi| {
                sbi.message_name == "CreateSMContext"
                    && pdu.is_some()
                    && sbi.first_identifier("pdu_session_id") == pdu
                    && capture_scope(sbi, scopes) == capture_scope(n2, scopes)
            })
            .collect::<Vec<_>>();
        if let [sbi] = candidates.as_slice() {
            let mut found = edge(n2, sbi, vec![format!("pdu_session_id={}", pdu.unwrap_or("unknown"))], "ngap-sbi-context-association", "STRONG", "The uniquely scoped NGAP context and SBI operation share the observed PDU Session ID");
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "STRONG_CONTEXT_ASSOCIATION".into();
            found.scope = "capture+pdu-session".into();
            found.limitations = vec!["No explicit verified NGAP UE identifier to SBI subscriber identity bridge is present".into()];
            edges.push(found);
        }
    }

    // Multiple independent properties may justify STRONG association, but no
    // direct SM Context-to-SEID mapping is asserted.
    let creates = sbi_contexts
        .iter()
        .filter(|event| event.message_name == "CreateSMContext")
        .copied()
        .collect::<Vec<_>>();
    let establishments = events
        .iter()
        .filter(|event| {
            event.interface == "N4"
                && protocol_is(event, "PFCP")
                && event.message_name == "PFCP Session Establishment Request"
        })
        .collect::<Vec<_>>();
    if let ([sbi], [pfcp]) = (creates.as_slice(), establishments.as_slice()) {
        let sbi_dnn = ie_value(sbi, "dnn");
        let pfcp_dnn =
            ie_component(pfcp, "network_instance").or_else(|| ie_component(pfcp, "apn_dnn"));
        if sbi_dnn.is_some()
            && sbi_dnn.as_deref() == pfcp_dnn.as_deref()
            && capture_scope(sbi, scopes) == capture_scope(pfcp, scopes)
        {
            let sm_context = sbi_contexts
                .iter()
                .find_map(|event| event.first_identifier("sm_context_reference"));
            let seids = [
                pfcp.first_identifier("seid"),
                pfcp.first_identifier("f_seid"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
            let mut identifiers = vec![format!("dnn={}", sbi_dnn.as_deref().unwrap_or("unknown"))];
            if let Some(reference) = sm_context {
                identifiers.push(format!("sm_context_reference={reference}"));
            }
            identifiers.extend(
                seids
                    .into_iter()
                    .map(|seid| format!("pfcp_session_identifier={seid}")),
            );
            let mut found = edge(sbi, pfcp, identifiers, "sbi-pfcp-context-association", "STRONG", "A unique CreateSMContext and PFCP Session Establishment in the same capture scope share DNN and observed SMF procedure context");
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "STRONG_CONTEXT_ASSOCIATION".into();
            found.scope = "capture+smf-procedure+dnn".into();
            found.limitations = vec!["SM Context reference and PFCP SEIDs are preserved but no direct mapping between them is claimed".into()];
            edges.push(found);
        }
    }

    // 2.7.16 (DSN-ENGINE-002): publish the N4↔N3 edge that session-engine
    // already knew about via gtpu_tunnels but never emitted as a
    // CorrelationEdge. For every N4 PFCP event that exposes a (ipv4, teid)
    // F-TEID pair, find the N3 GTP-U events whose destination endpoint IP
    // and teid session identifier match byte-perfectly within the same
    // capture scope. The N3 side is anchored on `destination_address`
    // (where the tunnel terminates — the owner of the F-TEID), not on any
    // timestamp. Multi-match → fail-closed, no edge.
    let n4_tunnels = events
        .iter()
        .filter(|event| event.interface == "N4" && protocol_is(event, "PFCP"))
        .flat_map(|event| {
            tunnel_keys(event, scopes)
                .into_iter()
                .map(move |key| (event, key))
        })
        .collect::<Vec<_>>();
    let n3_tunnels = events
        .iter()
        .filter(|event| event.interface == "N3" && protocol_is(event, "GTP-U"))
        .filter_map(|event| {
            let teid = event.first_identifier("teid").and_then(normalize_teid)?;
            Some((
                event,
                TunnelCorrelationKey {
                    endpoint_ip: event.destination_address.clone(),
                    teid,
                    capture_id: capture_scope(event, scopes),
                },
            ))
        })
        .collect::<Vec<_>>();
    // Deduplicate N3 keys so a 10-packet uplink flow does not look like
    // 10 ambiguous candidates against the single N4 F-TEID.
    let mut n3_by_key = BTreeMap::<TunnelCorrelationKey, Vec<&EventRecord>>::new();
    for (event, key) in &n3_tunnels {
        n3_by_key.entry(key.clone()).or_default().push(*event);
    }
    for (n4, key) in &n4_tunnels {
        let Some(n3_group) = n3_by_key.get(key) else {
            continue;
        };
        let n4_duplicates = n4_tunnels
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .count();
        if n4_duplicates != 1 {
            continue;
        }
        // The deterministic representative is the first N3 event ordered
        // by (capture_id, packet_number, event_id) — canonical sort key.
        let mut representative = n3_group.clone();
        representative.sort_by(|a, b| {
            (
                a.capture_id.as_str(),
                a.packet_number(),
                a.event_id.as_str(),
            )
                .cmp(&(
                    b.capture_id.as_str(),
                    b.packet_number(),
                    b.event_id.as_str(),
                ))
        });
        let n3 = representative[0];
        let mut found = edge(
            n4,
            n3,
            vec![
                format!("endpoint_ip={}", key.endpoint_ip),
                format!("teid={}", key.teid),
                format!("capture_scope={}", key.capture_id),
                format!("gtpu_frame_count={}", n3_group.len()),
            ],
            "pfcp-outer-header-matches-gtpu-tunnel",
            "EXACT",
            "A unique PFCP F-TEID or Update-FAR outer-header-creation (endpoint_ip, teid) equals the N3 GTP-U tunnel terminus in the same capture scope",
        );
        found.rule_version = N4_N3_RULE_VERSION.into();
        found.evidence_type = "EXACT_TUNNEL_MATCH".into();
        found.scope = "tunnel-only".into();
        found.limitations = vec![
            "The tunnel match confirms the user-plane carrier but does not by itself prove UE identity".into(),
        ];
        edges.push(found);
    }

    // 2.8.0 (issue #9): SBI N1N2MessageTransfer (SMF→AMF) carries the
    // n2SmInfo multipart part = NGAP PDUSessionResourceSetupRequest-
    // Transfer, whose UL NG-U UP TNL Information is the SAME F-TEID
    // the matching N2 PDUSessionResourceSetupRequest and the matching
    // N4 PFCP Session Establishment see. The decoder-sbi 0.4.0
    // multipart dispatcher surfaces that (ipv4, teid) as a tunnel_key
    // IE on the SBI event; here we match it byte-perfectly against
    // the N2 and N4 sides. No key → no edge (open link, never
    // inferred by ts); multi-match → fail-closed; one match on each
    // side → EXACT. The 2.7.26 fold handles overlap with
    // `ngap-sbi-context-association` on the same pair.
    // 2.9.9 (#9 comment 6725858177) : élargi à tout événement SBI qui
    // publie un `tunnel_endpoint_ip` + `gtp_teid`. ANR2 a confirmé sur
    // le run réel que seul `N1N2MessageTransfer` porte le tuple ;
    // mais `CreateSMContext` et `UpdateSMContext` peuvent contenir un
    // `n2SmInfo` dans les variantes `pdu-session-modify`, extrait par
    // `decoder-sbi::is_n2_sm_info` (`:1157-1161`) dans les mêmes
    // champs `tunnel_endpoint_ip` + `gtp_teid`. Le filtre
    // `message_name == "N1N2MessageTransfer"` pré-2.9.9 aurait raté
    // ces cas. La règle reste exacte : pas de match par timestamp —
    // seule la paire (IP normalisée, TEID normalisée) compte.
    let sbi_tunnels = events
        .iter()
        .filter(|event| event.interface == "SBI" && protocol_is(event, "SBI-HTTP2"))
        .flat_map(|event| {
            tunnel_keys(event, scopes)
                .into_iter()
                .map(move |key| (event, key))
        })
        .collect::<Vec<_>>();
    for (sbi, key) in &sbi_tunnels {
        let sbi_duplicates = sbi_tunnels
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .count();
        if sbi_duplicates != 1 {
            continue;
        }
        let n2_matches = ngap
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .collect::<Vec<_>>();
        if n2_matches.len() == 1 {
            let mut found = edge(
                sbi,
                n2_matches[0].0,
                vec![
                    format!("endpoint_ip={}", key.endpoint_ip),
                    format!("teid={}", key.teid),
                    format!("capture_scope={}", key.capture_id),
                ],
                "sbi-n2-tunnel-match",
                "EXACT",
                "The SBI N1N2MessageTransfer carries an n2SmInfo PDUSessionResourceSetupRequestTransfer whose UL NG-U UP TNL Information equals the N2 PDUSessionResourceSetupRequest tunnel in the same capture scope",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_TUNNEL_MATCH".into();
            found.scope = "tunnel-only".into();
            found.limitations = vec![
                "The tunnel match binds the SBI operation to the N2 setup it triggered; it does not by itself prove UE identity".into(),
            ];
            edges.push(found);
        }
        let n4_matches = pfcp
            .iter()
            .filter(|(_, candidate)| candidate == key)
            .collect::<Vec<_>>();
        if n4_matches.len() == 1 {
            let mut found = edge(
                sbi,
                n4_matches[0].0,
                vec![
                    format!("endpoint_ip={}", key.endpoint_ip),
                    format!("teid={}", key.teid),
                    format!("capture_scope={}", key.capture_id),
                ],
                "sbi-n4-tunnel-match",
                "EXACT",
                "The SBI N1N2MessageTransfer carries an n2SmInfo PDUSessionResourceSetupRequestTransfer whose UL NG-U UP TNL Information equals the PFCP Created-PDR F-TEID in the same capture scope",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_TUNNEL_MATCH".into();
            found.scope = "tunnel-only".into();
            found.limitations = vec![
                "The tunnel match binds the SBI operation to the PFCP session the SMF created; it does not by itself prove UE identity".into(),
            ];
            edges.push(found);
        }
    }

    // 2.17.0 (ANR1 #10 E2E 5G) — règles IMS :
    //   * `sip-pfcp-ue-ipv4-pseudonym-match` : SIP SDP `c=` hash
    //     (`sdp.c_ue_ip_pseudonym`, decoder-sip 2.17.0) ⇔ PFCP
    //     `ue_ip` (decoder-pfcp, déjà pseudonymisé avec le même
    //     domain `"pfcp-ue-ip"`). Produit une arête `IMS`↔`N4`
    //     scope `ue-ip-only`, confiance EXACT quand (a) le hash est
    //     unique côté SIP ET côté PFCP, (b) le capture_scope est
    //     identique.
    //   * `rtp-sip-call-id-match` : event RTP agrégé (decoder-rtp)
    //     porte `sip_call_id` propagé via l'enregistrement SDP ⇔
    //     event SIP avec même `sip_call_id`. Produit une arête
    //     `IMS`↔`IMS` (RTP↔SIP interne) confiance EXACT.
    // Les events IMS ne sont pas inclus dans les filtres N2/N4/SBI
    // précédents ; on les traite dans une sous-passe dédiée.
    edges.extend(ims_edges_from_events(events, scopes));
    edges.extend(n6_flow_edges_from_events(events, scopes));

    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    edges
}

/// 0.8.0 (oiran-api 2.39.0, cœur OIRAN-POLARIS #13 7414599129 §2 ; contrat
/// CLAUDE2 7414640873) — règle `n6-flow-pfcp-ue-ip-pseudonym-match` : un flux
/// de trafic N6 (`oiran-decode` `n6_traffic`, protocole `N6-FLOW`) porte
/// l'identifiant de session `ue_ip` (pseudonyme `UE_IP_PSEUDO_DOMAIN`, le
/// domaine de PFCP). Calquée sur la règle 1 SIP ↔ PFCP : égalité stricte du
/// pseudonyme, même `capture_scope`, un seul PFCP retenu (à défaut, le seul
/// `Session Establishment Request`), aucune arête en cas d'ambiguïté. Sans
/// NAT sur l'UPF, c'est elle qui rattache le flux à la session.
fn n6_flow_edges_from_events(
    events: &[EventRecord],
    scopes: &CaptureScopes,
) -> Vec<CorrelationEdge> {
    let flows: Vec<(&EventRecord, String)> = events
        .iter()
        .filter(|e| e.interface == "N6" && protocol_is(e, "N6-FLOW"))
        .filter_map(|e| {
            e.identifier_values("ue_ip")
                .into_iter()
                .find(|value| !value.is_empty())
                .map(|value| (e, value.to_owned()))
        })
        .collect();
    if flows.is_empty() {
        return Vec::new();
    }
    let pfcp_ue_ip: Vec<(&EventRecord, BTreeSet<String>)> = events
        .iter()
        .filter(|e| e.interface == "N4" && protocol_is(e, "PFCP"))
        .map(|e| (e, pfcp_ue_ip_pseudonyms(e)))
        .filter(|(_, values)| !values.is_empty())
        .collect();
    let mut edges = Vec::new();
    let mut anchors: BTreeMap<String, &EventRecord> = BTreeMap::new();
    for (flow, ue_ip) in &flows {
        // 0.8.1 (revue CLAUDE1 #13 7414701323 §1) — borne temporelle : une IP
        // d'UE est réattribuée après la fin d'une session. Seuls les PFCP
        // ANTÉRIEURS (ou simultanés) au début du flux comptent ; parmi eux,
        // l'établissement le plus récent porte l'allocation en cours. Deux
        // établissements au même instant : ambigu, aucune arête. Sans
        // établissement antérieur, un PFCP unique (capture commencée en cours
        // de session) suffit ; plusieurs : aucune arête.
        let candidates: Vec<&EventRecord> = pfcp_ue_ip
            .iter()
            .filter(|(pfcp, values)| {
                values.contains(ue_ip)
                    && pfcp.timestamp_ns <= flow.timestamp_ns
                    && capture_scope(pfcp, scopes) == capture_scope(flow, scopes)
            })
            .map(|(pfcp, _)| *pfcp)
            .collect();
        let establishments: Vec<&EventRecord> = candidates
            .iter()
            .copied()
            .filter(|pfcp| pfcp.message_name.contains("Session Establishment Request"))
            .collect();
        let chosen = if establishments.is_empty() {
            match candidates.as_slice() {
                [only] => *only,
                _ => continue,
            }
        } else {
            let latest = establishments
                .iter()
                .map(|pfcp| pfcp.timestamp_ns)
                .max()
                .unwrap_or_default();
            let at_latest: Vec<&EventRecord> = establishments
                .into_iter()
                .filter(|pfcp| pfcp.timestamp_ns == latest)
                .collect();
            match at_latest.as_slice() {
                [only] => *only,
                _ => continue,
            }
        };
        let mut found = edge(
            flow,
            chosen,
            vec![
                format!("ue_ip_pseudonym={ue_ip}"),
                format!("capture_scope={}", capture_scope(flow, scopes)),
            ],
            "n6-flow-pfcp-ue-ip-pseudonym-match",
            "EXACT",
            "An N6 traffic flow UE address pseudonym equals the PFCP UE IP pseudonym in the same capture scope",
        );
        found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
        found.evidence_type = "EXACT_UE_IP_MATCH".into();
        found.scope = "ue-ip-only".into();
        found.limitations = vec![
            "The UE IP pseudonym match binds the N6 flow to the N4 PFCP session on the same UE allocation; it assumes no NAT on the UPF".into(),
        ];
        edges.push(found);
        anchors.insert(chosen.event_id.clone(), chosen);
    }
    // 0.8.2 (Analyzer 2.66.4, cœur OIRAN-POLARIS #14 7588991701 §2) — le flux
    // est rattaché à la Session Establishment REQUEST (seule porteuse de
    // l'adresse UE), alors que la session N2 n'atteint le PFCP que par la
    // RESPONSE (`ngap-pfcp-exact-tunnel`, F-TEID du Created PDR) ; la Request
    // n'y entrait qu'après l'extension par les arêtes
    // (`expand_pfcp_session_members`), trop tard pour suivre les arêtes N6.
    // Une arête relie donc la Request ancre à SA Response : même capture,
    // même `pfcp_sequence`, extrémités inversées, Response unique ; aucune
    // arête sinon.
    for request in anchors.values() {
        let Some(sequence) = request.first_identifier("pfcp_sequence") else {
            continue;
        };
        let responses: Vec<&EventRecord> = events
            .iter()
            .filter(|e| {
                e.interface == "N4"
                    && protocol_is(e, "PFCP")
                    && e.capture_id == request.capture_id
                    && e.message_name.contains("Session Establishment Response")
                    && e.first_identifier("pfcp_sequence") == Some(sequence)
                    && e.source_address == request.destination_address
                    && e.destination_address == request.source_address
            })
            .collect();
        if let [response] = responses.as_slice() {
            let mut found = edge(
                request,
                response,
                vec![format!("pfcp_sequence={sequence}")],
                "n6-flow-pfcp-establishment-transaction",
                "EXACT",
                "The PFCP Session Establishment Request anchoring an N6 flow and its unique Response of the same transaction",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_TRANSACTION_MATCH".into();
            found.scope = "pfcp-transaction".into();
            edges.push(found);
        }
    }
    edges
}

/// 2.17.0 (ANR1 #10 E2E 5G) — passe IMS. Factorisée hors de
/// `correlate_cross_interface_evidence` pour la lisibilité et la
/// testabilité unitaire. Produit exclusivement des arêtes impliquant
/// le plan IMS (SIP ou RTP). Préserve l'invariant « jamais d'IMSI /
/// SUPI / IP UE en clair » : seul `ue_ip_pseudonym` et `sip_call_id`
/// opaque transitent, et `evidence_description` ne cite jamais la
/// valeur en clair.
fn ims_edges_from_events(events: &[EventRecord], scopes: &CaptureScopes) -> Vec<CorrelationEdge> {
    let mut edges: Vec<CorrelationEdge> = Vec::new();

    // --- Règle 1 : sip-pfcp-ue-ipv4-pseudonym-match --------------------
    // 0.6.13 (POLARIS 2.21.127, ordre #9 7053229737) — la règle lisait
    // côté PFCP une IE NOMMÉE `ue_ip`. Le décodeur PFCP réel ne produit
    // pas cette IE : il nomme l'IE par son chemin
    // (`Create PDR/PDI/UE IP Address`) et porte `ue_ip=<pseudonyme>` dans
    // sa VALEUR, ainsi qu'un identifiant de session `ue_ip`. La règle ne
    // pouvait donc pas se déclencher sur données réelles. Elle lit
    // désormais les trois formes (`pfcp_ue_ip_pseudonyms`).
    //
    // Côté SIP, trois porteurs possibles du pseudonyme d'adresse de l'UE,
    // dans cet ordre : l'adresse de connexion du SDP
    // (`sdp.c_ue_ip_pseudonym`), puis l'adresse source et l'adresse
    // destination du paquet (`packet_*_ip_pseudonym`, decoder-sip 0.3.0).
    // Les deux dernières relient aussi un message sans SDP (REGISTER,
    // réponses, BYE). L'adresse de l'autre extrémité (P-CSCF, pair) n'est
    // l'adresse d'UE d'aucune session PFCP : elle ne relie rien.
    //
    // Égalité stricte du pseudonyme, même `capture_scope`. Une arête au
    // plus par event SIP. Si plusieurs events PFCP portent la même
    // adresse, seul l'établissement de session (`Session Establishment
    // Request`, qui alloue l'adresse) est retenu ; s'il en reste plus
    // d'un — adresse réattribuée dans la capture — aucune arête :
    // l'ambiguïté n'est pas tranchée par proximité de temps.
    let sip_events: Vec<(&EventRecord, Vec<(&'static str, String)>)> = events
        .iter()
        .filter(|e| e.interface == "IMS" && protocol_is(e, "SIP"))
        .map(|e| (e, sip_ue_ip_candidates(e)))
        .filter(|(_, candidates)| !candidates.is_empty())
        .collect();
    let pfcp_ue_ip: Vec<(&EventRecord, BTreeSet<String>)> = events
        .iter()
        .filter(|e| e.interface == "N4" && protocol_is(e, "PFCP"))
        .map(|e| (e, pfcp_ue_ip_pseudonyms(e)))
        .filter(|(_, values)| !values.is_empty())
        .collect();
    for (sip, candidates) in &sip_events {
        for (field, sip_hash) in candidates {
            let mut matches: Vec<&EventRecord> = pfcp_ue_ip
                .iter()
                .filter(|(pfcp, values)| {
                    values.contains(sip_hash)
                        && capture_scope(pfcp, scopes) == capture_scope(sip, scopes)
                })
                .map(|(pfcp, _)| *pfcp)
                .collect();
            if matches.len() > 1 {
                matches.retain(|pfcp| pfcp.message_name.contains("Session Establishment Request"));
            }
            if matches.len() != 1 {
                continue;
            }
            let pfcp_event = matches[0];
            let mut found = edge(
                sip,
                pfcp_event,
                vec![
                    format!("ue_ip_pseudonym={}", sip_hash),
                    format!("sip_field={field}"),
                    format!("capture_scope={}", capture_scope(sip, scopes)),
                ],
                "sip-pfcp-ue-ipv4-pseudonym-match",
                "EXACT",
                "A SIP UE address pseudonym (SDP connection address or packet address) equals the PFCP UE IP pseudonym in the same capture scope",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_UE_IP_MATCH".into();
            found.scope = "ue-ip-only".into();
            found.limitations = vec![
                "The UE IP pseudonym match binds the IMS SIP message to the N4 PFCP session on the same UE allocation; it does not by itself prove end-user identity".into(),
            ];
            edges.push(found);
            break;
        }
    }

    // --- Règle 2 : rtp-sip-call-id-match ---------------------------------
    // Les events SIP exposent `sip_call_id` dans
    // `session_identifiers` (decoder-sip). Les events RTP agrégés par
    // flux exposent le même `sip_call_id` quand l'enregistrement SDP
    // a propagé la clé (decoder-rtp, `src/lib.rs:348-363`). Match
    // direct, scope IMS. Produit une arête IMS↔IMS.
    let sip_calls: Vec<(&EventRecord, String)> = events
        .iter()
        .filter(|e| e.interface == "IMS" && protocol_is(e, "SIP"))
        .filter_map(|e| {
            e.first_identifier("sip_call_id")
                .map(|v| (e, v.to_owned()))
        })
        .collect();
    let rtp_flows: Vec<(&EventRecord, String)> = events
        .iter()
        .filter(|e| e.interface == "IMS" && protocol_is(e, "RTP"))
        .filter_map(|e| {
            e.first_identifier("sip_call_id")
                .map(|v| (e, v.to_owned()))
        })
        .collect();
    for (sip, call_id) in &sip_calls {
        for (rtp, rtp_call_id) in &rtp_flows {
            if rtp_call_id != call_id {
                continue;
            }
            if capture_scope(sip, scopes) != capture_scope(rtp, scopes) {
                continue;
            }
            let mut found = edge(
                sip,
                rtp,
                vec![
                    format!("sip_call_id={}", call_id),
                    format!("capture_scope={}", capture_scope(sip, scopes)),
                ],
                "rtp-sip-call-id-match",
                "EXACT",
                "The RTP flow aggregator propagated the SDP-negotiated Call-ID that equals the SIP session Call-ID in the same capture scope",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_CALL_ID_MATCH".into();
            found.scope = "ims-call-id".into();
            found.limitations = vec![
                "The Call-ID match binds the RTP flow to the SIP signalling dialog; it does not prove end-user identity".into(),
            ];
            edges.push(found);
        }
    }

    // --- Règle 3 : sip-pdu-ims-5qi1-vonr-exact ------------------------
    // 2.21.79 (CLAUDE1, ordre #9 7012275179 §3). Une liaison VoNR EXACT
    // n'est émise QUE si les DEUX preuves concordent dans le même
    // capture_scope :
    //   (a) un PDU session NAS avec `dnn="ims"` (decoder-nas), ET
    //   (b) un dedicated QoS flow NGAP portant 5QI=1 (decoder-ngap
    //       transfer, `item_X_fiveqi_Y=1` ou `item_X_qfi_Y=<qfi>`
    //       associé à un `five_qi=1`), ET
    //   (c) l'event SIP du même `capture_scope` (sinon aucune arête).
    //
    // L'arête relie le SIP (preuve d'application VoNR) au PDU NAS
    // (preuve d'identité et de DNN=ims) avec `evidence_type =
    // EXACT_VONR_DEDICATED_FLOW`. Sans (a) ni (b), aucune liaison —
    // conforme à « EXACT seulement si les deux preuves concordent.
    // Sinon, pas de liaison. »
    let nas_ims_pdus: Vec<&EventRecord> = events
        .iter()
        .filter(|e| {
            e.protocol.eq_ignore_ascii_case("NAS-5GSM")
                || e.protocol.eq_ignore_ascii_case("NAS")
                    && e.first_identifier("dnn").is_some()
        })
        .filter(|e| {
            e.first_identifier("dnn")
                .map(|v| v.eq_ignore_ascii_case("ims"))
                .unwrap_or(false)
        })
        .collect();
    let ngap_5qi1_flows: Vec<&EventRecord> = events
        .iter()
        .filter(|e| e.interface == "N2" && protocol_is(e, "NGAP"))
        .filter(|e| ngap_event_has_5qi_1(e))
        .collect();
    if !nas_ims_pdus.is_empty() && !ngap_5qi1_flows.is_empty() {
        for sip in events
            .iter()
            .filter(|e| e.interface == "IMS" && protocol_is(e, "SIP"))
        {
            let scope = capture_scope(sip, scopes);
            let in_scope = |e: &&EventRecord| capture_scope(e, scopes) == scope;
            let has_ims_dnn = nas_ims_pdus.iter().any(|e| in_scope(e));
            let has_5qi1 = ngap_5qi1_flows.iter().any(|e| in_scope(e));
            if !(has_ims_dnn && has_5qi1) {
                continue;
            }
            // Edge SIP ↔ (NAS DNN=ims) : on choisit le premier NAS
            // match dans le scope (déterministe, par ordre de events).
            let Some(nas_match) = nas_ims_pdus.iter().find(|e| in_scope(e)) else {
                continue;
            };
            let ngap_match_id = ngap_5qi1_flows
                .iter()
                .find(|e| in_scope(e))
                .map(|e| e.event_id.clone())
                .unwrap_or_default();
            let mut found = edge(
                sip,
                nas_match,
                vec![
                    "dnn=ims".into(),
                    "five_qi=1".into(),
                    format!("ngap_five_qi_1_event_id={ngap_match_id}"),
                    format!("capture_scope={scope}"),
                ],
                "sip-pdu-ims-5qi1-vonr-exact",
                "EXACT",
                "SIP IMS signalling is bound to a NAS PDU session with DNN=ims and an NGAP dedicated QoS flow carrying 5QI=1 in the same capture scope (both proofs required)",
            );
            found.rule_version = E2E_EVIDENCE_RULE_VERSION.into();
            found.evidence_type = "EXACT_VONR_DEDICATED_FLOW".into();
            found.scope = "vonr-dnn-5qi1".into();
            found.limitations = vec![
                "This rule requires BOTH proofs (DNN=ims in NAS AND 5QI=1 dedicated QoS flow in NGAP) within the same capture_scope ; missing either proof suppresses the edge entirely".into(),
            ];
            edges.push(found);
        }
    }

    edges
}

/// 2.21.79 (CLAUDE1, ordre #9 7012275179 §3) — détecte un flux NGAP
/// avec 5QI=1 dans les IE sérialisées par `decoder-ngap`. Les IE sont
/// un `serde_json::Value::Array` ; chaque élément a `name`/`value` en
/// strings. `decoder-ngap` sérialise 5QI comme sous-clé d'une chaîne
/// composite (ex. `item_X_fiveqi_Y=1,item_X_qfi_Z=5`), donc on
/// recherche la sous-chaîne dans `value` et `name`. On accepte les
/// deux orthographes (`five_qi=1`, `fiveqi=1`) pour robustesse
/// cross-version decoder-ngap.
fn ngap_event_has_5qi_1(event: &EventRecord) -> bool {
    event.information_elements.items().iter().any(|ie| {
        let name = ie.name.as_deref().unwrap_or("");
        let value = ie.value.as_deref().unwrap_or("");
        let hit = |s: &str| {
            s.contains("five_qi=1")
                || s.contains("fiveqi=1")
                || s.contains("fiveqi_0=1")
                || s.contains("fiveqi_1=1")
                || s.contains("5qi=1")
        };
        hit(name) || hit(value)
    })
}

/// Prepares explicit LTE bearer edges from the uniquely partitioned LTE
/// sessions. Per-file capture IDs remain provenance and are never an identity
/// key. Production evidence is validated by the external ANR2 recipe gate.
pub fn correlate_lte_evidence(events: &[EventRecord]) -> Vec<CorrelationEdge> {
    let mut edges = Vec::new();
    let by_id = events
        .iter()
        .map(|event| (event.event_id.as_str(), event))
        .collect::<BTreeMap<_, _>>();
    for session in discover_lte_sessions(events) {
        let session_events = session
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()).copied())
            .collect::<Vec<_>>();
        let radios = session_events
            .iter()
            .copied()
            .filter(|event| event.interface == "S1-MME" && protocol_is(event, "S1AP"))
            .collect::<Vec<_>>();
        let radio_identity_events = session_events
            .iter()
            .copied()
            .filter(|event| {
                event.interface == "S1-MME"
                    && (protocol_is(event, "S1AP")
                        || protocol_is(event, "NAS-EPS-MM")
                        || protocol_is(event, "NAS-EPS-SM"))
            })
            .collect::<Vec<_>>();
        let controls = session_events
            .iter()
            .copied()
            .filter(|event| event.interface == "S11" && protocol_is(event, "GTPv2-C"))
            .collect::<Vec<_>>();
        let users = session_events
            .iter()
            .copied()
            .filter(|event| event.interface == "S1-U" && protocol_is(event, "GTP-U"))
            .collect::<Vec<_>>();

        for control in &controls {
            let control_teids = ["bearer_f_teid", "f_teid"]
                .into_iter()
                .flat_map(|name| control.identifier_values(name))
                .filter_map(normalize_teid)
                .collect::<std::collections::BTreeSet<_>>();
            let mut candidates = users
                .iter()
                .copied()
                .filter_map(|user| {
                    let teid = user.first_identifier("teid").and_then(normalize_teid)?;
                    control_teids.contains(&teid).then_some((user, teid))
                })
                .collect::<Vec<_>>();
            candidates.sort_by(|left, right| {
                (
                    std::cmp::Reverse(left.0.packet_references.len()),
                    left.0.event_id.as_str(),
                    left.1.as_str(),
                )
                    .cmp(&(
                        std::cmp::Reverse(right.0.packet_references.len()),
                        right.0.event_id.as_str(),
                        right.1.as_str(),
                    ))
            });
            if let Some((user, teid)) = candidates.first() {
                let mut found = edge(
                    control,
                    user,
                    vec![
                        format!("teid={teid}"),
                        format!("session_id={}", session.session_id),
                    ],
                    "gtpv2c-s1u-session-owned-teid",
                    "EXACT",
                    "A uniquely partitioned S1/S11 session owns the F-TEID observed on S1-U",
                );
                found.rule_version = LTE_RULE_VERSION.into();
                found.evidence_type = "EXACT_TUNNEL_MATCH".into();
                found.scope = "lte-bearer-tunnel-only".into();
                found.limitations = vec![
                    "The tunnel edge depends on the explicit S1 context, opaque pseudonym and bearer chain".into(),
                ];
                edges.push(found);
            }
        }
        for radio in &radios {
            let radio_teids = radio
                .identifier_values("erab_teid")
                .into_iter()
                .filter_map(normalize_teid)
                .collect::<std::collections::BTreeSet<_>>();
            for control in &controls {
                let common = ["bearer_f_teid", "f_teid"]
                    .into_iter()
                    .flat_map(|name| control.identifier_values(name))
                    .filter_map(normalize_teid)
                    .find(|teid| radio_teids.contains(teid));
                let Some(teid) = common else { continue };
                let mut found = edge(
                radio,
                    control,
                    vec![format!("erab_teid={teid}"), format!("session_id={}", session.session_id)],
                "s1ap-gtpv2c-context-pseudonym-bearer",
                    "EXACT",
                    "A unique S1 context and opaque pseudonym bridge the matching E-RAB/F-TEID across capture files",
            );
                found.rule_version = LTE_RULE_VERSION.into();
                found.evidence_type = "EXACT_BEARER_ASSOCIATION".into();
                found.scope = "lte-bearer-control-plane".into();
                found.limitations = Vec::new();
                edges.push(found);
            }
        }

        append_lte_bridge(&mut edges, &radios, &controls, "S1-MME", "S11", &["subscriber_pseudonym"], "s1mme-s11-exact-or-open");
        let s5c = session_events.iter().copied().filter(|e| e.interface == "S5-C").collect::<Vec<_>>();
        let s5u = session_events.iter().copied().filter(|e| e.interface == "S5-U").collect::<Vec<_>>();
        let sxab = session_events.iter().copied().filter(|e| e.interface == "Sxab").collect::<Vec<_>>();
        let s6a = session_events.iter().copied().filter(|e| e.interface == "S6a").collect::<Vec<_>>();
        append_lte_bridge(&mut edges, &controls, &users, "S11", "S1-U", &["f_teid", "bearer_f_teid", "teid"], "s11-s1u-teid");
        append_lte_bridge(&mut edges, &s5c, &s5u, "S5-C", "S5-U", &["f_teid", "bearer_f_teid", "teid"], "s5c-s5u-teid");
        append_lte_bridge(&mut edges, &sxab, &s5u, "Sxab", "S5-U", &["f_teid", "bearer_f_teid", "teid"], "sxab-s5u-teid");
        append_lte_bridge(
            &mut edges,
            &controls,
            &s6a,
            "S11",
            "S6a",
            &["subscriber_pseudonym"],
            "s11-s6a-subscriber-pseudonym",
        );
        append_lte_bridge(&mut edges, &radio_identity_events, &s6a, "S1-MME", "S6a", &["subscriber_pseudonym"], "s1mme-s6a-pseudonym");
    }
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    edges
}

fn append_lte_bridge(
    edges: &mut Vec<CorrelationEdge>,
    left: &[&EventRecord],
    right: &[&EventRecord],
    left_interface: &str,
    right_interface: &str,
    identifiers: &[&str],
    rule_id: &str,
) {
    if left.is_empty() || right.is_empty() {
        return;
    }
    let subscriber_key = identifiers == ["subscriber_pseudonym"];
    if subscriber_key {
        let right_pseudonyms = right
            .iter()
            .flat_map(|event| event.identifier_values("subscriber_pseudonym"))
            .collect::<std::collections::BTreeSet<_>>();
        if right_pseudonyms.len() > 1 {
            let canonical = |a: &&EventRecord, b: &&EventRecord| {
                (a.capture_id.as_str(), a.packet_number(), a.event_id.as_str()).cmp(&(
                    b.capture_id.as_str(),
                    b.packet_number(),
                    b.event_id.as_str(),
                ))
            };
            let source = left
                .iter()
                .copied()
                .filter(|event| {
                    !event
                        .identifier_values("subscriber_pseudonym")
                        .is_empty()
                })
                .min_by(canonical)
                .unwrap_or(left[0]);
            let target = right
                .iter()
                .copied()
                .filter(|event| {
                    !event
                        .identifier_values("subscriber_pseudonym")
                        .is_empty()
                })
                .min_by(canonical)
                .unwrap_or(right[0]);
            let mut found = edge(
                source,
                target,
                Vec::new(),
                rule_id,
                "OPEN",
                "Multiple distinct subscriber pseudonyms are present on the target interface",
            );
            found.rule_version = LTE_RULE_VERSION.into();
            found.evidence_type = "OPEN_AMBIGUOUS_SUBSCRIBER_PSEUDONYM".into();
            found.scope = format!("{left_interface}-{right_interface}");
            found.limitations = vec![
                "No subscriber edge is asserted while the session contains distinct target pseudonyms"
                    .into(),
            ];
            edges.push(found);
            return;
        }
    }
    let teid_names = identifiers
        .iter()
        .copied()
        .filter(|name| name.contains("teid"))
        .collect::<Vec<_>>();
    let mut exact = Vec::new();
    for source in left {
        for target in right {
            let left_teids = teid_names
                .iter()
                .flat_map(|name| source.identifier_values(name))
                .filter_map(normalize_teid)
                .collect::<std::collections::BTreeSet<_>>();
            let right_teids = teid_names
                .iter()
                .flat_map(|name| target.identifier_values(name))
                .filter_map(normalize_teid)
                .collect::<std::collections::BTreeSet<_>>();
            for teid in left_teids.intersection(&right_teids) {
                exact.push((*source, *target, format!("teid={teid}")));
            }
            for name in identifiers.iter().filter(|name| !name.contains("teid")) {
                let left_values = source.identifier_values(name);
                let right_values = target.identifier_values(name);
                for value in left_values
                    .iter()
                    .filter(|value| right_values.contains(value))
                {
                    let evidence = if *name == "subscriber_pseudonym" {
                        (*name).to_owned()
                    } else {
                        format!("{name}={value}")
                    };
                    exact.push((*source, *target, evidence));
                }
            }
        }
    }
    exact.sort_by(|left, right| {
        (
            left.0.event_id.as_str(),
            left.2.as_str(),
            std::cmp::Reverse(left.1.packet_references.len()),
            left.1.event_id.as_str(),
        )
            .cmp(&(
                right.0.event_id.as_str(),
                right.2.as_str(),
                std::cmp::Reverse(right.1.packet_references.len()),
                right.1.event_id.as_str(),
            ))
    });
    if !subscriber_key {
        // A compacted aggregate and the one-packet precursor produced by an
        // old batch boundary can carry the same TEID. Prefer the aggregate
        // only in that mechanically identifiable case. Any other repeated
        // tunnel key remains ambiguous and must fail closed.
        let mut unambiguous = Vec::new();
        let mut start = 0;
        while start < exact.len() {
            let mut end = start + 1;
            while end < exact.len()
                && exact[end].0.event_id == exact[start].0.event_id
                && exact[end].2 == exact[start].2
            {
                end += 1;
            }
            let group = &exact[start..end];
            if group.len() == 1 {
                unambiguous.push(group[0].clone());
            } else {
                let aggregates = group
                    .iter()
                    .filter(|(_, target, _)| target.packet_references.len() > 1)
                    .collect::<Vec<_>>();
                if aggregates.len() == 1
                    && group
                        .iter()
                        .filter(|(_, target, _)| target.packet_references.len() <= 1)
                        .count()
                        == group.len() - 1
                {
                    unambiguous.push((*aggregates[0]).clone());
                }
            }
            start = end;
        }
        exact = unambiguous;
    }

    if exact.is_empty() {
        let pair_exists = edges.iter().any(|edge| {
            (edge.source_interface == left_interface && edge.target_interface == right_interface)
                || (edge.source_interface == right_interface
                    && edge.target_interface == left_interface)
        });
        if !pair_exists {
            let mut found = edge(
                left[0],
                right[0],
                Vec::new(),
                rule_id,
                "OPEN",
                "Both LTE interfaces are session-owned but no shared structural key was decoded",
            );
            found.rule_version = LTE_RULE_VERSION.into();
            found.evidence_type = "OPEN_MISSING_DECODED_KEY".into();
            found.scope = format!("{left_interface}-{right_interface}");
            found.limitations =
                vec!["No probabilistic or timestamp-based association is asserted".into()];
            edges.push(found);
        }
        return;
    }

    for (source, target, evidence) in exact {
        let already_covered = edges.iter().any(|edge| {
            ((edge.source_event_id == source.event_id && edge.target_event_id == target.event_id)
                || (edge.source_event_id == target.event_id
                    && edge.target_event_id == source.event_id))
                && edge.confidence != "OPEN"
        });
        if already_covered {
            continue;
        }
        let mut found = edge(
            source,
            target,
            vec![evidence],
            rule_id,
            "EXACT",
            "Byte-equal normalized LTE structural key observed on both interfaces",
        );
        found.rule_version = LTE_RULE_VERSION.into();
        found.evidence_type = "EXACT_STRUCTURAL_MATCH".into();
        found.scope = format!("{left_interface}-{right_interface}");
        edges.push(found);
    }
}

/// 2.9.9 (#9 comment 6725858177) : délégation vers la normalisation
/// partagée `event_schema::normalize_teid_hex`. ANR2 a prouvé des
/// formats divergents (SBI/N2 `0xd4a6` vs N4 `0x0000d4a6`) sur la
/// même valeur numérique ; une seule implémentation évite toute
/// divergence de parse entre les sites qui construisent la clé et
/// ceux qui la comparent.
fn normalize_teid(value: &str) -> Option<String> {
    event_schema::normalize_teid_hex(value)
}

fn tunnel_key(event: &EventRecord, scopes: &CaptureScopes) -> Option<TunnelCorrelationKey> {
    tunnel_keys(event, scopes).into_iter().next()
}

fn directional_tunnel_components(value: &str) -> Vec<(String, String)> {
    let components = value
        .split(',')
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut pairs = Vec::new();
    for direction in ["ul", "dl"] {
        let endpoint_suffix = format!("tunnel_ip_{direction}");
        let teid_suffix = format!("gtp_teid_{direction}");
        for (endpoint_key, endpoint) in components.iter().filter(|(key, _)| {
            key.as_str() == endpoint_suffix || key.ends_with(&format!("_{endpoint_suffix}"))
        }) {
            let prefix = endpoint_key
                .strip_suffix(&endpoint_suffix)
                .unwrap_or_default();
            let teid_key = format!("{prefix}{teid_suffix}");
            if let Some(teid) = components
                .get(&teid_key)
                .and_then(|value| normalize_teid(value))
            {
                pairs.push((endpoint.clone(), teid));
            }
        }
    }
    pairs
}

fn tunnel_keys(event: &EventRecord, scopes: &CaptureScopes) -> Vec<TunnelCorrelationKey> {
    let mut keys: Vec<TunnelCorrelationKey> = event
        .information_elements
        .items()
        .iter()
        .flat_map(|ie| {
            let Some(value) = ie.value.as_deref() else {
                return Vec::new();
            };
            let mut components = [("tunnel_endpoint_ip", "gtp_teid"), ("ipv4", "teid")]
                .into_iter()
                .filter_map(|(endpoint_name, teid_name)| {
                    // 2.9.9 : IP canonicalisée (strip `::ffff:`)
                    // pour qu'une SBI qui aurait publié un
                    // endpoint IPv4-mapped IPv6 se compare à
                    // l'IPv4 pure émise par N2/N4.
                    let endpoint_ip =
                        event_schema::normalize_ip(&component(value, endpoint_name)?);
                    let teid =
                        component(value, teid_name).and_then(|value| normalize_teid(&value))?;
                    Some((endpoint_ip, teid))
                })
                .collect::<Vec<_>>();
            components.extend(directional_tunnel_components(value));
            components
                .into_iter()
                .map(|(endpoint_ip, teid)| TunnelCorrelationKey {
                    endpoint_ip,
                    teid,
                    capture_id: capture_scope(event, scopes),
                })
                .collect::<Vec<_>>()
        })
        .collect();

    // 2.9.12 (#9 comment 6727624063) : ANR2 a prouvé sur le run
    // `tpl-small-traffic-d64ae14da40f` que le SBI publie
    // `tunnel_endpoint_ip` et `gtp_teid` comme
    // **session_identifiers** (pas comme IE composée). L'extraction
    // IE-only manquait donc la clé pour SBI même avec normalisation
    // TEID/IP 2.9.9 appliquée. Fallback : si `session_identifiers`
    // porte le tuple (`tunnel_endpoint_ip`, `gtp_teid`), on en
    // dérive directement une clé — même règle de normalisation IP
    // + TEID.
    let session_ip = event
        .first_identifier("tunnel_endpoint_ip")
        .map(event_schema::normalize_ip);
    let session_teid = event
        .first_identifier("gtp_teid")
        .and_then(normalize_teid);
    if let (Some(ip), Some(teid)) = (session_ip, session_teid) {
        keys.push(TunnelCorrelationKey {
            endpoint_ip: ip,
            teid,
            capture_id: capture_scope(event, scopes),
        });
    }

    keys.sort();
    keys.dedup();
    keys
}

fn ie_value<'a>(event: &'a EventRecord, name: &str) -> Option<Cow<'a, str>> {
    event
        .information_elements
        .items()
        .into_iter()
        .find_map(|ie| (ie.name.as_deref() == Some(name)).then_some(ie.value).flatten())
}

/// 0.6.13 — pseudonymes d'adresse IP d'UE portés par un event PFCP, sous
/// les trois formes existantes : identifiant de session `ue_ip` /
/// `ue_ipv6` ; champ `ue_ip=` / `ue_ipv6=` dans la valeur d'une IE (forme
/// réelle de `decoder-pfcp`, IE nommée par son chemin) ; IE nommée
/// `ue_ip` dont la valeur est le pseudonyme (ancienne forme des tests).
fn pfcp_ue_ip_pseudonyms(event: &EventRecord) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for name in ["ue_ip", "ue_ipv6"] {
        for value in event.identifier_values(name) {
            out.insert(value.to_owned());
        }
        if let Some(value) = ie_value(event, name) {
            out.insert(value.into_owned());
        }
    }
    for ie in event.information_elements.items() {
        let Some(value) = ie.value.as_deref() else {
            continue;
        };
        for name in ["ue_ip", "ue_ipv6"] {
            if let Some(found) = component(value, name) {
                out.insert(found);
            }
        }
    }
    out.retain(|value| !value.is_empty());
    out
}

/// 0.6.13 — pseudonymes d'adresse portés par un event SIP qui peuvent
/// être celui de l'UE, avec le nom du champ : SDP d'abord, puis adresse
/// source et destination du paquet. Sans doublon de valeur.
fn sip_ue_ip_candidates(event: &EventRecord) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for field in [
        "sdp.c_ue_ip_pseudonym",
        "packet_source_ip_pseudonym",
        "packet_destination_ip_pseudonym",
    ] {
        if let Some(value) = ie_value(event, field) {
            if !value.is_empty() && !out.iter().any(|(_, known)| *known == value) {
                out.push((field, value.into_owned()));
            }
        }
    }
    out
}

fn ie_component(event: &EventRecord, name: &str) -> Option<String> {
    event
        .information_elements
        .items()
        .iter()
        .find_map(|ie| component(ie.value.as_deref()?, name))
}

/// Correlates two independently observed HTTP/2 hops through an SCP.  This
/// intentionally does not bridge N2 to N4: a shared PDU Session ID or close
/// timestamp is not a globally scoped identity and therefore produces no edge.
pub fn correlate_sbi_routing(events: &[EventRecord]) -> Vec<CorrelationEdge> {
    let mut edges = Vec::new();
    let sbi = events
        .iter()
        .filter(|event| protocol_is(event, "SBI-HTTP2"))
        .collect::<Vec<_>>();
    for first in &sbi {
        let Some(first_meta) = first.source_json.sbi() else {
            continue;
        };
        let Some(uri) = first_meta.request_uri else {
            continue;
        };
        let method = first_meta.http_method;
        if first.destination_participant != "SCP" {
            continue;
        }
        let candidates = sbi
            .iter()
            .copied()
            .filter(|second| {
                // Même URI, même méthode, même opération.
                second.source_participant == "SCP" && second.source_json.sbi() == Some(first_meta)
            })
            .collect::<Vec<_>>();
        if candidates.len() != 1 {
            continue;
        }
        let mut correlation = edge(first, candidates[0], vec![format!("http_method={}", method.unwrap_or("unknown")), format!("sanitized_uri={uri}")], "sbi-scp-forwarded-request", "EXACT", "The same sanitized method/URI operation is independently observed on the consumer-to-SCP and SCP-to-producer HTTP/2 hops");
        correlation.rule_version = SBI_RULE_VERSION.into();
        edges.push(correlation);
    }
    edges.sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    edges
}

#[derive(Clone, Debug, Deserialize)]
pub struct CertifiedIdentifiers {
    pub pdu_session_id: u64,
    pub uplink_teid: String,
    pub downlink_teid: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ScenarioManifest {
    pub scenario_id: String,
    pub test_ue: String,
    pub identifiers: CertifiedIdentifiers,
    pub network_functions: NetworkFunctions,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NetworkFunctions {
    pub gnb_n3: String,
    pub upf_n3: String,
}

pub fn correlate(r: &Reconstruction, manifest: &ScenarioManifest) -> Vec<CorrelationEdge> {
    let mut edges = Vec::new();
    let n2_request = find(r, "N2", "PDUSessionResourceSetupRequest");
    let n2_response = find(r, "N2", "PDUSessionResourceSetupResponse");
    let n4_uplink = unique_pfcp_teid(
        r,
        &manifest.identifiers.uplink_teid,
        &manifest.network_functions.upf_n3,
    );
    let n4_downlink = unique_pfcp_teid(
        r,
        &manifest.identifiers.downlink_teid,
        &manifest.network_functions.gnb_n3,
    );
    if let (Some(n2), Match::Unique(n4)) = (n2_request, n4_uplink) {
        edges.push(edge(
            n2,
            n4,
            vec![
                format!("pdu_session_id={}", manifest.identifiers.pdu_session_id),
                format!("certified_uplink_teid={}", manifest.identifiers.uplink_teid),
            ],
            "n2-n4-certified-tunnel-bridge",
            "STRONG",
            "N2 nested transfer is partial in OIRAN; certified TShark/manifest TEID equals the PFCP F-TEID",
        ));
    }
    if let (Some(n2), Match::Unique(n4)) = (n2_response, n4_downlink) {
        edges.push(edge(
            n2,
            n4,
            vec![
                format!("pdu_session_id={}", manifest.identifiers.pdu_session_id),
                format!(
                    "certified_downlink_teid={}",
                    manifest.identifiers.downlink_teid
                ),
            ],
            "n2-n4-certified-tunnel-bridge",
            "STRONG",
            "Certified N2 response tunnel equals PFCP Outer Header Creation TEID and gNB endpoint",
        ));
    }
    for (teid, candidate) in [
        (
            &manifest.identifiers.uplink_teid,
            unique_pfcp_teid(
                r,
                &manifest.identifiers.uplink_teid,
                &manifest.network_functions.upf_n3,
            ),
        ),
        (
            &manifest.identifiers.downlink_teid,
            unique_pfcp_teid(
                r,
                &manifest.identifiers.downlink_teid,
                &manifest.network_functions.gnb_n3,
            ),
        ),
    ] {
        let Match::Unique(n4) = candidate else {
            continue;
        };
        let endpoint = pfcp_teid_endpoint(n4, teid);
        let matching: Vec<_> = r
            .events
            .iter()
            .filter(|e| {
                r.association.get(&e.event_id) == Some(&Association::Session)
                    && protocol_is(e, "GTP-U")
                    && e.first_identifier("teid") == Some(teid)
                    && endpoint
                        .as_ref()
                        .map(|x| x == &e.source_address || x == &e.destination_address)
                        .unwrap_or(false)
            })
            .collect();
        for n3 in matching {
            edges.push(edge(
                n4,
                n3,
                vec![
                    format!("teid={teid}"),
                    format!(
                        "tunnel_endpoint={}",
                        endpoint.as_deref().unwrap_or("unknown")
                    ),
                ],
                "n4-n3-teid-endpoint",
                "EXACT",
                "PFCP tunnel TEID and endpoint equal the observed directional GTP-U header",
            ));
        }
    }
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    edges
}

/// Builds only correlation edges that are demonstrable from discovered state.
/// Ambiguous TEID reuse deliberately produces no edge; callers can retain the
/// affected observations as unmatched instead of forcing a visually complete flow.
pub fn correlate_discovered_tunnels(
    events: &[EventRecord],
    discovery: &DiscoveryResult,
) -> Vec<CorrelationEdge> {
    let by_id = events
        .iter()
        .map(|event| (event.event_id.as_str(), event))
        .collect::<BTreeMap<_, _>>();
    let mut edges = Vec::new();
    for tunnel in discovery
        .gtpu_tunnels
        .iter()
        .filter(|tunnel| tunnel.related_pfcp_session.is_some())
    {
        let Some(pfcp) = discovery.pfcp_sessions.iter().find(|session| {
            Some(session.pfcp_session_id.as_str()) == tunnel.related_pfcp_session.as_deref()
        }) else {
            continue;
        };
        let candidates = pfcp
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()).copied())
            .filter(|event| {
                pfcp_teid_endpoint(event, &tunnel.teid)
                    .map(|endpoint| {
                        endpoint == tunnel.source_endpoint
                            || endpoint == tunnel.destination_endpoint
                    })
                    .unwrap_or(false)
            })
            .collect::<Vec<_>>();
        if candidates.len() != 1 {
            continue;
        }
        // 2.7.26: emit ONE edge per tunnel (not one per G-PDU). The
        // rule's claim is "this PFCP TEID matches this tunnel", which
        // is a tunnel-level statement — not a per-packet one. A
        // tunnel with N G-PDUs previously produced N identical edges
        // and made `fold_overlapping_edges` unable to collapse them
        // with `pfcp-outer-header-matches-gtpu-tunnel` (which already
        // picked a canonical representative). We pick the same
        // deterministic representative here: the G-PDU with the
        // smallest canonical key `(capture_id, packet_number,
        // event_id)` — never a timestamp.
        // 0.11.1 (Analyzer 2.67.69, point g) — un tunnel porte aussi ses flux
        // de trafic N3 (`N6-FLOW`, session-engine 0.5.73) : le représentant et
        // `gtpu_frame_count` ne comptent que les G-PDU.
        let mut tunnel_gtpu_events: Vec<&EventRecord> = tunnel
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()).copied())
            .filter(|event| protocol_is(event, "GTP-U"))
            .collect();
        tunnel_gtpu_events.sort_by(|a, b| {
            (
                a.capture_id.as_str(),
                a.packet_number(),
                a.event_id.as_str(),
            )
                .cmp(&(
                    b.capture_id.as_str(),
                    b.packet_number(),
                    b.event_id.as_str(),
                ))
        });
        let Some(&representative) = tunnel_gtpu_events.first() else {
            continue;
        };
        let mut correlation = edge(
            candidates[0],
            representative,
            vec![
                format!("teid={}", tunnel.teid),
                format!(
                    "endpoints={}<->{}",
                    tunnel.source_endpoint, tunnel.destination_endpoint
                ),
                format!("gtpu_frame_count={}", tunnel_gtpu_events.len()),
            ],
            "n4-n3-discovered-teid-endpoint",
            "EXACT",
            "A unique PFCP F-TEID endpoint matches the directional GTP-U tunnel",
        );
        correlation.rule_version = DISCOVERY_RULE_VERSION.into();
        edges.push(correlation);
    }
    edges.extend(correlate_n3_flows_to_their_tunnel(&by_id, discovery));
    edges.extend(correlate_n3_downlink_companions(&by_id, discovery));
    edges.sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    edges
}

/// An ambiguous receiving TEID can be reused by historical PFCP sessions.
/// 0.11.1 (Analyzer 2.67.69, point g, cœur #16 7877725350) — un flux de
/// trafic N3 (`N6-FLOW` de l'interface N3) rattaché à un tunnel par la
/// découverte (`attach_n3_flows_to_tunnels`, couple exact extrémité + TEID)
/// rejoint la session du tunnel par une arête vers le G-PDU représentant du
/// tunnel (le plus petit `(capture_id, paquet, event_id)`), justifiée par ce
/// couple. Aucun critère de temps.
fn correlate_n3_flows_to_their_tunnel(by_id: &BTreeMap<&str, &EventRecord>, discovery: &DiscoveryResult) -> Vec<CorrelationEdge> {
    let mut edges = Vec::new();
    for tunnel in &discovery.gtpu_tunnels {
        let events: Vec<&EventRecord> = tunnel.event_ids.iter().filter_map(|id| by_id.get(id.as_str()).copied()).collect();
        let Some(representative) = events
            .iter()
            .copied()
            .filter(|event| protocol_is(event, "GTP-U"))
            .min_by(|a, b| (a.capture_id.as_str(), a.packet_number(), a.event_id.as_str()).cmp(&(b.capture_id.as_str(), b.packet_number(), b.event_id.as_str())))
        else {
            continue;
        };
        for flow in events.iter().copied().filter(|event| event.interface == "N3" && protocol_is(event, "N6-FLOW")) {
            let mut correlation = edge(
                representative,
                flow,
                vec![format!("teid={}", tunnel.teid), format!("endpoint_ip={}", event_schema::normalize_ip(&tunnel.destination_endpoint))],
                "n3-flow-gtpu-tunnel-exact-pair",
                "EXACT",
                "The N3 traffic flow was carried by this GTP-U tunnel: same destination endpoint and TEID",
            );
            correlation.rule_version = DISCOVERY_RULE_VERSION.into();
            edges.push(correlation);
        }
    }
    edges
}

/// Use a unique opposite-direction observation in the same segment only
/// when the UL's uniquely identified PFCP session also owns the DL key.
fn correlate_n3_downlink_companions(
    by_id: &BTreeMap<&str, &EventRecord>,
    discovery: &DiscoveryResult,
) -> Vec<CorrelationEdge> {
    type DuplexKey<'a> = (&'a str, &'a str, &'a str, &'a str);
    let mut uplinks = BTreeMap::<DuplexKey<'_>, Vec<_>>::new();
    let mut downlinks = BTreeMap::<DuplexKey<'_>, Vec<_>>::new();
    for tunnel in &discovery.gtpu_tunnels {
        for event in tunnel.event_ids.iter().filter_map(|id| by_id.get(id.as_str()).copied()) {
            if event.interface != "N3" || event.message_name != "G-PDU"
                || ie_value(event, "aggregate_duplex_consistent").as_deref() != Some("true")
            {
                continue;
            }
            let Some(ue_ip) = event.first_identifier("ue_ip").filter(|ip| !ip.is_empty()) else {
                continue;
            };
            let capture = event.capture_id.as_str();
            let source = event.source_address.as_str();
            let destination = event.destination_address.as_str();
            match event.direction.as_str() {
                "UPLINK" => uplinks.entry((capture, ue_ip, source, destination))
                    .or_default().push((event, tunnel)),
                "DOWNLINK" => downlinks.entry((capture, ue_ip, destination, source))
                    .or_default().push((event, tunnel)),
                _ => (),
            }
        }
    }

    let mut edges = Vec::new();
    for (key, downlinks) in downlinks {
        let [(downlink, downlink_tunnel)] = downlinks.as_slice() else { continue };
        let Some([(uplink, uplink_tunnel)]) = uplinks.get(&key).map(Vec::as_slice) else {
            continue;
        };
        if downlink_tunnel.related_pfcp_session.is_some() {
            continue;
        }
        let Some(pfcp_id) = uplink_tunnel.related_pfcp_session.as_deref() else { continue };
        if !discovery.pfcp_sessions.iter().any(|session| {
            session.pfcp_session_id == pfcp_id
                && session.has_tunnel_endpoint(&uplink_tunnel.teid, &uplink.destination_address)
                && session.has_tunnel_endpoint(&downlink_tunnel.teid, &downlink.destination_address)
        }) {
            continue;
        }
        let mut association = edge(
            uplink, downlink, vec![format!("pfcp_session_id={pfcp_id}")],
            "n3-duplex-pfcp-tunnel-association", "STRONG",
            "One reverse-direction N3 pair in the same segment shares the UE address and both tunnel keys belong to the same PFCP session",
        );
        association.scope = "same-capture-pfcp-session".into();
        edges.push(association);
    }
    edges
}

enum Match<'a> {
    None,
    Unique(&'a EventRecord),
    Ambiguous,
}

fn unique_pfcp_teid<'a>(r: &'a Reconstruction, teid: &str, endpoint: &str) -> Match<'a> {
    let found: Vec<_> = r
        .events
        .iter()
        .filter(|e| {
            r.association.get(&e.event_id) == Some(&Association::Session)
                && protocol_is(e, "PFCP")
                && pfcp_teid_endpoint(e, teid).as_deref() == Some(endpoint)
        })
        .collect();
    match found.as_slice() {
        [] => Match::None,
        [one] => Match::Unique(one),
        _ => Match::Ambiguous,
    }
}

fn pfcp_teid_endpoint(event: &EventRecord, teid: &str) -> Option<String> {
    event
        .information_elements
        .items()
        .iter()
        .find_map(|ie| {
            let value = ie.value.as_deref()?;
            (component(value, "teid").as_deref() == Some(teid))
                .then(|| component(value, "ipv4"))
                .flatten()
        })
}

fn find<'a>(r: &'a Reconstruction, interface: &str, name: &str) -> Option<&'a EventRecord> {
    r.events.iter().find(|e| {
        r.association.get(&e.event_id) == Some(&Association::Session)
            && e.interface == interface
            && e.message_name == name
    })
}

fn edge(
    source: &EventRecord,
    target: &EventRecord,
    identifiers: Vec<String>,
    rule: &str,
    confidence: &str,
    description: &str,
) -> CorrelationEdge {
    let mut packets = source.packet_references.clone();
    packets.extend(target.packet_references.clone());
    CorrelationEdge {
        edge_id: format!("edge-{}-{}-{}", rule, source.event_id, target.event_id),
        source_event_id: source.event_id.clone(),
        target_event_id: target.event_id.clone(),
        source_interface: source.interface.clone(),
        target_interface: target.interface.clone(),
        matching_identifiers: identifiers,
        rule_id: rule.into(),
        rule_version: RULE_VERSION.into(),
        evidence_description: description.into(),
        packet_references: packets,
        confidence: confidence.into(),
        evidence_type: match confidence {
            "EXACT" => "EXACT_CONTEXT_MATCH",
            "STRONG" => "STRONG_CONTEXT_ASSOCIATION",
            "POSSIBLE" => "POSSIBLE_ASSOCIATION",
            _ => "UNKNOWN",
        }
        .into(),
        matched_rules: vec![rule.into()],
        scope: String::new(),
        limitations: Vec::new(),
    }
}

pub fn edge_counts(edges: &[CorrelationEdge]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for e in edges {
        *counts
            .entry(format!(
                "{}_{}_{}",
                e.source_interface, e.target_interface, e.confidence
            ))
            .or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use session_engine::{discover_sessions, reconstruct, EventRecord, ReconstructionHints};

    fn e(
        id: &str,
        iface: &str,
        protocol: &str,
        name: &str,
        packet: u64,
        ids: &[(&str, &str)],
        ie: serde_json::Value,
    ) -> EventRecord {
        EventRecord {
            event_id: id.into(),
            stable_event_key: String::new(),
            parent_event_id: None,
            capture_id: "c".into(),
            capture_point_id: iface.into(),
            timestamp: format!("1.{packet:09}Z"),
            timestamp_ns: packet as i128,
            raw_ticks: packet,
            interface: iface.into(),
            protocol: protocol.into(),
            message_name: name.into(),
            source_address: "10.0.0.1".into(),
            destination_address: "10.0.0.2".into(),
            source_participant: "a".into(),
            destination_participant: "b".into(),
            direction: "UNKNOWN".into(),
            identifiers: ids
                .iter()
                .map(|(a, b)| ((*a).into(), (*b).into()))
                .collect(),
            information_elements: ie.into(),
            decoding_status: "DECODED".into(),
            decoder_name: "d".into(),
            decoder_version: "1".into(),
            raw_payload_reference: "sha256:x".into(),
            packet_references: vec![session_engine::PacketRef {
                rotation_index: None,
                original_segment_name: None,
                sctp_association: None,
                source_file: "x".into(),
                packet_number: packet,
                byte_offset: 0,
                interface_id: 0,
                captured_length: 1,
                original_length: 1,
            }],
            errors: vec![],
            source_json: json!({}).into(),
            probe_id: None,
            probe_type: None,
            physical_link: None,
            timestamp_source: None,
        }
    }
    fn manifest() -> ScenarioManifest {
        ScenarioManifest {
            scenario_id: "x".into(),
            test_ue: "UE-A".into(),
            identifiers: CertifiedIdentifiers {
                pdu_session_id: 1,
                uplink_teid: "0x1".into(),
                downlink_teid: "0x2".into(),
            },
            network_functions: NetworkFunctions {
                gnb_n3: "10.0.0.2".into(),
                upf_n3: "10.0.0.2".into(),
            },
        }
    }

    #[test]
    fn n2_n4_bridge_is_strong() {
        let events = vec![
            e(
                "n",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                1,
                &[("ran_ue_ngap_id", "4"), ("pdu_session_id", "1")],
                json!([]),
            ),
            e(
                "p",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                2,
                &[("pfcp_sequence", "1")],
                json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]),
            ),
        ];
        let r = reconstruct(
            events,
            ReconstructionHints {
                ue_pseudonym: Some("UE-A".into()),
                ..Default::default()
            },
        );
        assert!(correlate(&r, &manifest())
            .iter()
            .any(|x| x.confidence == "STRONG"));
    }
    #[test]
    fn n4_n3_requires_teid_and_endpoint() {
        let events = vec![
            e(
                "n",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                1,
                &[("ran_ue_ngap_id", "4"), ("pdu_session_id", "1")],
                json!([]),
            ),
            e(
                "p",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                2,
                &[("pfcp_sequence", "1")],
                json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]),
            ),
            e(
                "g",
                "N3",
                "GTP-U",
                "G-PDU",
                3,
                &[("teid", "0x1")],
                json!([]),
            ),
        ];
        let r = reconstruct(
            events,
            ReconstructionHints {
                ue_pseudonym: Some("UE-A".into()),
                ..Default::default()
            },
        );
        assert!(correlate(&r, &manifest())
            .iter()
            .any(|x| x.target_event_id == "g" && x.confidence == "EXACT"));
    }
    #[test]
    fn ambiguous_pfcp_match_does_not_force_edge() {
        let ie = json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]);
        let events = vec![
            e(
                "n",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                1,
                &[("ran_ue_ngap_id", "4"), ("pdu_session_id", "1")],
                json!([]),
            ),
            e(
                "p1",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                2,
                &[("pfcp_sequence", "1")],
                ie.clone(),
            ),
            e(
                "p2",
                "N4",
                "PFCP",
                "PFCP Session Modification Request",
                3,
                &[("pfcp_sequence", "2")],
                ie,
            ),
        ];
        let r = reconstruct(events, Default::default());
        assert!(!correlate(&r, &manifest())
            .iter()
            .any(|x| x.matching_identifiers.iter().any(|i| i == "teid=0x1")));
    }
    #[test]
    fn missing_messages_produce_no_fabricated_edges() {
        let r = reconstruct(vec![], Default::default());
        assert!(correlate(&r, &manifest()).is_empty());
    }
    #[test]
    fn every_edge_preserves_both_packet_references() {
        let events = vec![
            e(
                "n",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                1,
                &[("ran_ue_ngap_id", "4"), ("pdu_session_id", "1")],
                json!([]),
            ),
            e(
                "p",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                2,
                &[("pfcp_sequence", "1")],
                json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]),
            ),
        ];
        let r = reconstruct(events, Default::default());
        let edges = correlate(&r, &manifest());
        assert!(edges.iter().all(|x| x.packet_references.len() >= 2));
    }

    #[test]
    fn discovered_tunnel_uses_unique_composite_evidence() {
        let events = vec![
            e(
                "p",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                1,
                &[("pfcp_sequence", "7"), ("f_seid", "0x7")],
                json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]),
            ),
            e(
                "g",
                "N3",
                "GTP-U",
                "G-PDU",
                2,
                &[("teid", "0x1")],
                json!([]),
            ),
        ];
        let discovery = discover_sessions(&mut events.clone());
        let edges = correlate_discovered_tunnels(&events, &discovery);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].confidence, "EXACT");
        assert_eq!(edges[0].rule_version, DISCOVERY_RULE_VERSION);
        assert_eq!(edges[0].packet_references.len(), 2);
    }

    #[test]
    fn discovered_tunnel_does_not_link_reused_ambiguous_teid() {
        let ie = json!([{"value":"teid=0x1,ipv4=10.0.0.2"}]);
        let events = vec![
            e(
                "p1",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                1,
                &[("pfcp_sequence", "7"), ("f_seid", "0x7")],
                ie.clone(),
            ),
            e(
                "p2",
                "N4",
                "PFCP",
                "PFCP Session Establishment Response",
                2,
                &[("pfcp_sequence", "8"), ("f_seid", "0x8")],
                ie,
            ),
            e(
                "g",
                "N3",
                "GTP-U",
                "G-PDU",
                3,
                &[("teid", "0x1")],
                json!([]),
            ),
        ];
        let discovery = discover_sessions(&mut events.clone());
        assert!(discovery.gtpu_tunnels[0].related_pfcp_session.is_none());
        assert!(correlate_discovered_tunnels(&events, &discovery).is_empty());
    }

    #[test]
    fn sbi_scp_hops_require_unique_method_uri_evidence() {
        let mut incoming = e(
            "s1",
            "SBI",
            "SBI-HTTP2",
            "UpdateSMContext",
            1,
            &[],
            json!([]),
        );
        incoming.destination_participant = "SCP".into();
        incoming.source_json = json!({"sbi":{"request_uri":"/nsmf-pdusession/v1/sm-contexts/4/modify","http_method":"POST","operation":"UpdateSMContext"}}).into();
        let mut forwarded = e(
            "s2",
            "SBI",
            "SBI-HTTP2",
            "UpdateSMContext",
            2,
            &[],
            json!([]),
        );
        forwarded.source_participant = "SCP".into();
        forwarded.destination_participant = "SMF".into();
        forwarded.source_json = incoming.source_json.clone();
        // 2.67.64 — la même URI avec une autre méthode ou une autre opération
        // n'est pas le message relayé.
        for (field, value) in [("http_method", "GET"), ("operation", "ReleaseSMContext")] {
            let mut other = forwarded.clone();
            other.source_json.modify(|source| source["sbi"][field] = json!(value));
            assert!(correlate_sbi_routing(&[incoming.clone(), other]).is_empty(), "{field}");
        }
        let edges = correlate_sbi_routing(&[incoming, forwarded]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].confidence, "EXACT");
        assert_eq!(edges[0].rule_version, SBI_RULE_VERSION);
    }

    #[test]
    fn reused_pdu_session_id_does_not_create_cross_interface_edge() {
        let n2 = e(
            "n",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[("pdu_session_id", "1")],
            json!([]),
        );
        let sbi = e(
            "s",
            "SBI",
            "SBI-HTTP2",
            "CreateSMContext",
            2,
            &[("pdu_session_id", "1")],
            json!([]),
        );
        assert!(correlate_sbi_routing(&[n2, sbi]).is_empty());
    }

    #[test]
    fn exact_tunnel_match_does_not_claim_exact_identity() {
        let mut n2 = e(
            "n2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            39,
            &[
                ("amf_ue_ngap_id", "8"),
                ("ran_ue_ngap_id", "8"),
                ("pdu_session_id", "1"),
            ],
            json!([{"value":"pdu_session_id=1,tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        n2.capture_id = "n2-hash".into();
        n2.packet_references[0].source_file = "/var/lib/oiran/captures/job-1/pcap/N2.pcap0".into();
        let mut n4 = e(
            "n4",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            30,
            &[],
            json!([{"value":"teid=0x0000b3b5,v4=true,ipv4=10.77.22.13"}]),
        );
        n4.capture_id = "n4-hash".into();
        n4.packet_references[0].source_file = "/var/lib/oiran/captures/job-1/pcap/N4.pcap0".into();
        let edges = correlate_cross_interface_evidence(&[n2, n4]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].evidence_type, "EXACT_TUNNEL_MATCH");
        assert_eq!(edges[0].scope, "tunnel-only");
        assert!(!edges[0].limitations.is_empty());
    }

    #[test]
    fn exact_tunnel_match_normalizes_directional_ngap_transfer_fields() {
        let mut n2 = e(
            "n2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            801,
            &[("pdu_session_id", "1")],
            json!([{"value":"item_0_tunnel_ip_ul=10.77.22.13,item_0_gtp_teid_ul=0xf68d"}]),
        );
        n2.packet_references[0].source_file =
            "/var/lib/oiran/captures/continuous-lab-import/pcap/N2.pcap0".into();
        let mut n4 = e(
            "n4",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            803,
            &[],
            json!([{"value":"teid=0x0000f68d,v4=true,ipv4=10.77.22.13"}]),
        );
        n4.packet_references[0].source_file =
            "/var/lib/oiran/captures/continuous-lab-import/pcap/N4.pcap0".into();

        let edges = correlate_cross_interface_evidence(&[n2, n4]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].evidence_type, "EXACT_TUNNEL_MATCH");
        assert!(edges[0]
            .matching_identifiers
            .iter()
            .any(|identifier| identifier == "teid=0xf68d"));
    }

    #[test]
    fn reused_tunnel_tuple_is_rejected_as_ambiguous() {
        let mut events = Vec::new();
        for (id, packet) in [("n2-a", 1), ("n2-b", 2)] {
            let mut event = e(
                id,
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                packet,
                &[],
                json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
            );
            event.packet_references[0].source_file =
                "/var/lib/oiran/captures/job-1/pcap/N2.pcap0".into();
            events.push(event);
        }
        let mut pfcp = e(
            "n4",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            3,
            &[],
            json!([{"value":"teid=0xb3b5,ipv4=10.77.22.13"}]),
        );
        pfcp.packet_references[0].source_file =
            "/var/lib/oiran/captures/job-1/pcap/N4.pcap0".into();
        events.push(pfcp);
        assert!(correlate_cross_interface_evidence(&events).is_empty());
    }

    #[test]
    fn lte_unique_s11_s1u_teid_builds_exact_edge() {
        let mut radio = e(
            "radio",
            "S1-MME",
            "S1AP",
            "E-RABSetupResponse",
            1,
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("imsi_pseudonym", "subscriber-opaque-a"),
                ("erab_teid", "0x01020304"),
            ],
            json!([]),
        );
        radio.capture_id = "capture-s1".into();
        let mut s11 = e(
            "s11",
            "S11",
            "GTPv2-C",
            "CreateSessionResponse",
            2,
            &[
                ("imsi_pseudonym", "subscriber-opaque-a"),
                ("bearer_f_teid", "0x01020304"),
            ],
            json!([]),
        );
        s11.capture_id = "capture-s11".into();
        let mut s1u = e(
            "s1u",
            "S1-U",
            "GTP-U",
            "G-PDU",
            3,
            &[("teid", "0x01020304")],
            json!([]),
        );
        s1u.capture_id = "capture-s1u".into();
        let mut s1u_second_packet = s1u.clone();
        s1u_second_packet.event_id = "s1u-second-packet".into();
        s1u_second_packet.packet_references[0].packet_number = 3;
        let edges = correlate_lte_evidence(&[radio, s11, s1u, s1u_second_packet]);
        assert_eq!(edges.len(), 2);
        let tunnel = edges
            .iter()
            .find(|edge| edge.target_interface == "S1-U")
            .unwrap();
        assert_eq!(tunnel.confidence, "EXACT");
        assert_eq!(tunnel.rule_version, LTE_RULE_VERSION);
        assert_eq!(tunnel.source_interface, "S11");
    }

    #[test]
    fn continuous_lte_chain_has_only_exact_or_open_edges_2_11_4() {
        let pseudo = "psn-00000000000000000000000000000000";
        let mut radio = e("radio", "S1-MME", "S1AP", "InitialContextSetupResponse", 1,
            &[("enb_ue_s1ap_id", "41"), ("mme_ue_s1ap_id", "7"), ("subscriber_pseudonym", pseudo)], json!([]));
        radio.capture_id = "cap-s1".into();
        let mut s11 = e("s11", "S11", "GTPv2-C", "CreateSessionResponse", 2,
            &[("subscriber_pseudonym", pseudo), ("bearer_f_teid", "0x7804"), ("bearer_f_teid", "0x7f6f")], json!([]));
        s11.capture_id = "cap-s11".into();
        let mut s1u = e("s1u", "S1-U", "GTP-U", "G-PDU", 3, &[("teid", "0x7804")], json!([]));
        s1u.capture_id = "cap-s1u".into();
        let mut s5c = e("s5c", "S5-C", "GTPv2-C", "CreateSessionResponse", 4,
            &[("f_teid", "0x7f6f"), ("f_teid", "0xbe90")], json!([]));
        s5c.capture_id = "cap-s5c".into();
        let mut s5u = e("s5u", "S5-U", "GTP-U", "G-PDU", 5, &[("teid", "0xbe90")], json!([]));
        s5u.capture_id = "cap-s5u".into();
        let mut sxab = e("sxab", "Sxab", "PFCP", "PFCP Session Establishment Response", 6,
            &[("f_teid", "0xbe90")], json!([]));
        sxab.capture_id = "cap-sxab".into();
        let mut s6a = e("s6a", "S6a", "Diameter", "Update-Location-Request", 7,
            &[("subscriber_pseudonym", pseudo)], json!([]));
        s6a.capture_id = "cap-s6a".into();

        let events = vec![radio, s11, s1u, s5c, s5u, sxab, s6a];
        let sessions = discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].interfaces.len(), 7);
        let edges = correlate_lte_evidence(&events);
        for (left, right) in [("S1-MME", "S11"), ("S11", "S1-U"), ("S5-C", "S5-U"), ("Sxab", "S5-U"), ("S1-MME", "S6a")] {
            let edge = edges.iter().find(|edge| {
                (edge.source_interface == left && edge.target_interface == right)
                    || (edge.source_interface == right && edge.target_interface == left)
            }).unwrap_or_else(|| panic!("missing {left}<->{right}"));
            assert!(matches!(edge.confidence.as_str(), "EXACT" | "OPEN"));
        }
        assert!(edges.iter().all(|edge| edge.confidence != "POSSIBLE"));
        assert!(edges.iter().all(|edge| edge.matched_rules.contains(&edge.rule_id)));
    }

    #[test]
    fn uppercase_diameter_s6a_attaches_to_lte_session_2_11_8() {
        let pseudo = "psn-opaque-shared";
        let radio = e("radio", "S1-MME", "S1AP", "InitialUEMessage", 1,
            &[("enb_ue_s1ap_id", "41"), ("mme_ue_s1ap_id", "7"),
              ("subscriber_pseudonym", pseudo)], json!([]));
        let s6a = e("s6a", "S6a", "DIAMETER", "Authentication-Information-Request", 2,
            &[("subscriber_pseudonym", pseudo)], json!([]));
        let events = vec![radio, s6a];

        let sessions = discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].interfaces.contains(&"S6a".to_string()));
        assert!(sessions[0].event_ids.contains(&"s6a".to_string()));
        let edge = correlate_lte_evidence(&events).into_iter()
            .find(|edge| edge.rule_id == "s1mme-s6a-pseudonym")
            .expect("uppercase DIAMETER S6a must correlate with S1-MME");
        assert_eq!(edge.confidence, "EXACT");
    }

    #[test]
    fn real_decoders_publish_one_exact_subscriber_edge_per_s6a_message_2_11_11() {
        use decoder_diameter::DiameterDecoder;
        use decoder_gtpv2c::Gtpv2cDecoder;
        use decoder_s1ap::S1apDecoder;
        use event_schema::{Endpoint, ExactTimestamp, PacketReference, PseudonymKey};
        use plugin_runtime::{DecoderInput, ProtocolDecoder};

        fn s1ap_pdu(kind: u8, procedure: u8, ies: &[(u16, u8, &[u8])]) -> Vec<u8> {
            let mut value = vec![0, (ies.len() >> 8) as u8, ies.len() as u8];
            for (id, criticality, body) in ies {
                value.extend_from_slice(&id.to_be_bytes());
                value.push(*criticality << 6);
                value.push(body.len() as u8);
                value.extend_from_slice(body);
            }
            let mut output = vec![kind << 5, procedure, 0, value.len() as u8];
            output.extend_from_slice(&value);
            output
        }

        fn gtpv2_ie(kind: u8, instance: u8, value: &[u8]) -> Vec<u8> {
            let mut output = vec![kind];
            output.extend_from_slice(&(value.len() as u16).to_be_bytes());
            output.push(instance & 0x0f);
            output.extend_from_slice(value);
            output
        }

        fn gtpv2_message(message_type: u8, sequence: u32, body: &[u8]) -> Vec<u8> {
            let mut output = vec![0x40, message_type];
            output.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
            output.extend_from_slice(&[
                (sequence >> 16) as u8,
                (sequence >> 8) as u8,
                sequence as u8,
                0,
            ]);
            output.extend_from_slice(body);
            output
        }

        fn diameter_avp(code: u32, value: &[u8]) -> Vec<u8> {
            let total = 8 + value.len();
            let mut output = Vec::new();
            output.extend_from_slice(&code.to_be_bytes());
            output.extend_from_slice(&[0x40, (total >> 16) as u8, (total >> 8) as u8, total as u8]);
            output.extend_from_slice(value);
            output.resize(output.len() + (4 - total % 4) % 4, 0);
            output
        }

        fn diameter_message(
            command: u32,
            request: bool,
            transaction: u32,
            body: &[u8],
        ) -> Vec<u8> {
            let total = 20 + body.len();
            let mut output = vec![
                1,
                (total >> 16) as u8,
                (total >> 8) as u8,
                total as u8,
                if request { 0x80 } else { 0 },
                (command >> 16) as u8,
                (command >> 8) as u8,
                command as u8,
            ];
            output.extend_from_slice(&16_777_251u32.to_be_bytes());
            output.extend_from_slice(&transaction.to_be_bytes());
            output.extend_from_slice(&transaction.rotate_left(13).to_be_bytes());
            output.extend_from_slice(body);
            output
        }

        fn packet(number: u64) -> Vec<PacketReference> {
            vec![PacketReference {
                rotation_index: None,
                original_segment_name: None,
                source_file: "synthetic.pcap".into(),
                sctp_association: None,
                source_sha256: None,
                packet_number: number,
                byte_offset: 0,
                interface_id: 0,
                link_type: Some(1),
                sll2_protocol_type: None,
                sll2_reserved: None,
                sll2_interface_index: None,
                sll2_arphrd_type: None,
                sll2_packet_type: None,
                sll2_address_length: None,
                sll2_address: None,
                captured_length: 128,
                original_length: 128,
            }]
        }

        fn timestamp(number: u64) -> ExactTimestamp {
            ExactTimestamp {
                seconds: 1,
                nanoseconds: number as u32,
                raw_ticks: number,
                resolution_base: 10,
                resolution_exponent: 9,
            }
        }

        let key = PseudonymKey::from_bytes([0x5a; 32]);
        let eps_identity = [0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98];
        let mut nas = vec![0x07, 0x41, 0x01, eps_identity.len() as u8];
        nas.extend_from_slice(&eps_identity);
        let mut nas_open_type = vec![nas.len() as u8];
        nas_open_type.extend_from_slice(&nas);
        let enb_ue = [0x00, 0x2a];
        let s1ap = s1ap_pdu(0, 12, &[(8, 0, &enb_ue), (26, 0, &nas_open_type)]);
        let s1_packets = packet(1);
        let s1_timestamp = timestamp(1);
        let s1_input = DecoderInput {
            capture_id: "cap-s1",
            packet_references: &s1_packets,
            timestamp: &s1_timestamp,
            interface: "S1-MME",
            source_endpoint: Endpoint { address: "10.0.0.1".into(), port: Some(36412), network_function: Some("eNB".into()) },
            destination_endpoint: Endpoint { address: "10.0.0.2".into(), port: Some(36412), network_function: Some("MME".into()) },
            payload: &s1ap,
            raw_payload_reference: "sha256:s1",
            pseudonym_key: &key,
        };
        let mut decoded = S1apDecoder.decode(&s1_input).events;

        let gtpv2_identity = [0x00, 0x01, 0x01, 0x21, 0x43, 0x65, 0x87, 0xf9];
        let gtpv2 = gtpv2_message(32, 7, &gtpv2_ie(1, 0, &gtpv2_identity));
        let gtp_packets = packet(2);
        let gtp_timestamp = timestamp(2);
        let gtp_input = DecoderInput {
            capture_id: "cap-s11",
            packet_references: &gtp_packets,
            timestamp: &gtp_timestamp,
            interface: "S11",
            source_endpoint: Endpoint { address: "10.0.0.2".into(), port: Some(2123), network_function: Some("MME".into()) },
            destination_endpoint: Endpoint { address: "10.0.0.3".into(), port: Some(2123), network_function: Some("SGW".into()) },
            payload: &gtpv2,
            raw_payload_reference: "sha256:s11",
            pseudonym_key: &key,
        };
        decoded.extend(Gtpv2cDecoder.decode(&gtp_input).events);

        let diameter_identity = [48, 48, 49, 48, 49, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57];
        for (number, command, request) in [
            (3, 318, true),
            (4, 318, false),
            (5, 316, true),
            (6, 316, false),
        ] {
            let diameter = diameter_message(
                command,
                request,
                number as u32,
                &diameter_avp(1, &diameter_identity),
            );
            let diameter_packets = packet(number);
            let diameter_timestamp = timestamp(number);
            let (source_endpoint, destination_endpoint) = if request {
                (
                    Endpoint { address: "10.0.0.2".into(), port: Some(3868), network_function: Some("MME".into()) },
                    Endpoint { address: "10.0.0.4".into(), port: Some(3868), network_function: Some("HSS".into()) },
                )
            } else {
                (
                    Endpoint { address: "10.0.0.4".into(), port: Some(3868), network_function: Some("HSS".into()) },
                    Endpoint { address: "10.0.0.2".into(), port: Some(3868), network_function: Some("MME".into()) },
                )
            };
            let diameter_input = DecoderInput {
                capture_id: "cap-s6a",
                packet_references: &diameter_packets,
                timestamp: &diameter_timestamp,
                interface: "S6a",
                source_endpoint,
                destination_endpoint,
                payload: &diameter,
                raw_payload_reference: "sha256:s6a",
                pseudonym_key: &key,
            };
            decoded.extend(DiameterDecoder.decode(&diameter_input).events);
        }

        let path = std::env::temp_dir().join(format!(
            "oiran-2-11-10-subscriber-{}.jsonl",
            std::process::id()
        ));
        let jsonl = decoded.iter().map(|event| event.to_json()).collect::<Vec<_>>().join("\n");
        std::fs::write(&path, format!("{jsonl}\n")).expect("write publication input");
        let publication = session_engine::load_path_streaming_index(&path)
            .expect("compact publication");
        let _ = std::fs::remove_file(&path);

        let pseudo = |interface: &str, message: &str| {
            publication.events.iter()
                .find(|event| event.interface == interface && event.message_name == message)
                .and_then(|event| event.first_identifier("subscriber_pseudonym"))
                .map(str::to_owned)
                .unwrap_or_else(|| panic!("missing compacted subscriber pseudonym for {interface}/{message}"))
        };
        // 2.14.4 (ANR2 ladder écart 2b) : le nom combiné `initialUEMessage · <NAS>`
        // porte désormais la procédure S1AP porteuse pour tout événement NAS
        // enfant produit par decoder-s1ap.
        let nas_pseudo = pseudo("S1-MME", "initialUEMessage · Attach Request");
        assert_eq!(nas_pseudo, pseudo("S11", "CreateSessionRequest"));
        assert_eq!(nas_pseudo, pseudo("S6a", "Authentication-Information-Request"));

        let edges = correlate_lte_evidence(&publication.events)
            .into_iter()
            .filter(|edge| edge.rule_id == "s1mme-s6a-pseudonym")
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 4, "every S6a transaction message is evidence");
        assert!(edges.iter().all(|edge| edge.confidence == "EXACT"));
        assert!(edges.iter().all(|edge| {
            edge.matching_identifiers == ["subscriber_pseudonym"]
        }));
        let sessions = discover_lte_sessions(&publication.events);
        assert_eq!(sessions.len(), 1);
        let flow = callflow_schema::build_lte_callflow(
            &sessions[0],
            &publication.events,
            edges.clone(),
        );
        assert_eq!(flow.correlation_status["S1_MME_S6A"], "EXACT");

        let second_identity = [48, 48, 49, 48, 49, 48, 49, 50, 51, 52, 53, 54, 55, 56, 48];
        let second_diameter = diameter_message(
            316,
            true,
            7,
            &diameter_avp(1, &second_identity),
        );
        let second_packets = packet(7);
        let second_timestamp = timestamp(7);
        let second_input = DecoderInput {
            capture_id: "cap-s6a",
            packet_references: &second_packets,
            timestamp: &second_timestamp,
            interface: "S6a",
            source_endpoint: Endpoint { address: "10.0.0.2".into(), port: Some(3868), network_function: Some("MME".into()) },
            destination_endpoint: Endpoint { address: "10.0.0.4".into(), port: Some(3868), network_function: Some("HSS".into()) },
            payload: &second_diameter,
            raw_payload_reference: "sha256:s6a-second",
            pseudonym_key: &key,
        };
        decoded.extend(DiameterDecoder.decode(&second_input).events);
        let negative_path = std::env::temp_dir().join(format!(
            "oiran-2-11-11-subscriber-ambiguity-{}.jsonl",
            std::process::id()
        ));
        let negative_jsonl = decoded
            .iter()
            .map(|event| event.to_json())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&negative_path, format!("{negative_jsonl}\n"))
            .expect("write ambiguous publication input");
        let negative_publication = session_engine::load_path_streaming_index(&negative_path)
            .expect("compact ambiguous publication");
        let _ = std::fs::remove_file(&negative_path);
        let negative_left = negative_publication
            .events
            .iter()
            .filter(|event| {
                event.interface == "S1-MME"
                    // 2.14.4 (ANR2 ladder écart 2b) : nom combiné depuis
                    // decoder-s1ap 0.3.0.
                    && event.message_name == "initialUEMessage · Attach Request"
            })
            .collect::<Vec<_>>();
        let negative_right = negative_publication
            .events
            .iter()
            .filter(|event| event.interface == "S6a")
            .collect::<Vec<_>>();
        let mut negative_edges = Vec::new();
        append_lte_bridge(
            &mut negative_edges,
            &negative_left,
            &negative_right,
            "S1-MME",
            "S6a",
            &["subscriber_pseudonym"],
            "s1mme-s6a-pseudonym",
        );
        assert_eq!(negative_edges.len(), 1);
        assert_eq!(negative_edges[0].confidence, "OPEN");
        assert_eq!(
            negative_edges[0].evidence_type,
            "OPEN_AMBIGUOUS_SUBSCRIBER_PSEUDONYM"
        );
        assert!(negative_edges[0].matching_identifiers.is_empty());
    }

    #[test]
    fn lte_bridges_cover_split_s5c_transaction_and_s11_s6a_pseudonym_2_11_7() {
        let radio_pseudo = "psn-radio-context";
        let eps_pseudo = "psn-eps-common";
        let radio = e(
            "radio",
            "S1-MME",
            "S1AP",
            "InitialContextSetupResponse",
            1,
            &[
                ("enb_ue_s1ap_id", "41"),
                ("mme_ue_s1ap_id", "7"),
                ("subscriber_pseudonym", radio_pseudo),
                ("erab_teid", "0x7804"),
                ("erab_teid", "0x1"),
            ],
            json!([]),
        );
        let s11 = e(
            "s11",
            "S11",
            "GTPv2-C",
            "CreateSessionResponse",
            2,
            &[
                ("subscriber_pseudonym", eps_pseudo),
                ("f_teid", "0x7804"),
                ("f_teid", "0x1"),
                ("bearer_f_teid", "0x7f6f"),
            ],
            json!([]),
        );
        let s1u_ul = e("s1u-ul", "S1-U", "GTP-U", "G-PDU", 3, &[("teid", "0x7804")], json!([]));
        let s1u_dl = e("s1u-dl", "S1-U", "GTP-U", "G-PDU", 4, &[("teid", "0x1")], json!([]));
        let s5c_request = e(
            "s5c-request",
            "S5-C",
            "GTPv2-C",
            "CreateSessionRequest",
            5,
            &[("gtpv2c_sequence", "23"), ("f_teid", "0xbe90")],
            json!([]),
        );
        let s5c_response = e(
            "s5c-response",
            "S5-C",
            "GTPv2-C",
            "CreateSessionResponse",
            6,
            &[("gtpv2c_sequence", "23"), ("f_teid", "0x7f6f")],
            json!([]),
        );
        let s5u_ul = e("s5u-ul", "S5-U", "GTP-U", "G-PDU", 7, &[("teid", "0x7f6f")], json!([]));
        let s5u_dl = e("s5u-dl", "S5-U", "GTP-U", "G-PDU", 8, &[("teid", "0xbe90")], json!([]));
        let sxab_ul = e("sxab-ul", "Sxab", "PFCP", "SessionEstablishment", 9, &[("f_teid", "0x7f6f")], json!([]));
        let sxab_dl = e("sxab-dl", "Sxab", "PFCP", "SessionEstablishment", 10, &[("f_teid", "0xbe90")], json!([]));
        let s6a = e(
            "s6a",
            "S6a",
            "Diameter",
            "Update-Location-Request",
            11,
            &[("subscriber_pseudonym", eps_pseudo)],
            json!([]),
        );
        let events = vec![
            radio,
            s11,
            s1u_ul,
            s1u_dl,
            s5c_request,
            s5c_response,
            s5u_ul,
            s5u_dl,
            sxab_ul,
            sxab_dl,
            s6a,
        ];
        let sessions = session_engine::discover_lte_sessions(&events);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].interfaces.len(), 7);
        assert!(sessions[0].event_ids.contains(&"s5c-request".to_string()));
        assert!(sessions[0].event_ids.contains(&"s6a".to_string()));
        let edges = correlate_lte_evidence(&events);
        for (left, right, expected) in [
            ("S11", "S1-U", ["teid=0x1", "teid=0x7804"]),
            ("S5-C", "S5-U", ["teid=0x7f6f", "teid=0xbe90"]),
            ("Sxab", "S5-U", ["teid=0x7f6f", "teid=0xbe90"]),
        ] {
            let evidence = edges
                .iter()
                .filter(|edge| {
                    (edge.source_interface == left && edge.target_interface == right)
                        || (edge.source_interface == right && edge.target_interface == left)
                })
                .flat_map(|edge| edge.matching_identifiers.iter().map(String::as_str))
                .collect::<std::collections::BTreeSet<_>>();
            for value in expected {
                assert!(
                    evidence.contains(value),
                    "{left}<->{right} missing {value}: {evidence:?}"
                );
            }
        }
        let s6a_edge = edges
            .iter()
            .find(|edge| edge.rule_id == "s11-s6a-subscriber-pseudonym")
            .expect("S11 and S6a must share the common-domain EPS pseudonym");
        assert_eq!(s6a_edge.confidence, "EXACT");
        assert!(edges.iter().all(|edge| {
            edge.limitations.iter().all(|limitation| {
                limitation
                    != "Synthetic preparation rule; real LTE evidence is not ANR1-certified"
            })
        }));
    }

    #[test]
    fn lte_reused_teid_does_not_force_edge() {
        let s11a = e(
            "s11-a",
            "S11",
            "GTPv2-C",
            "CreateSessionResponse",
            1,
            &[("bearer_f_teid", "0x01020304")],
            json!([]),
        );
        let mut s11b = s11a.clone();
        s11b.event_id = "s11-b".into();
        s11b.packet_references[0].packet_number = 2;
        let s1u = e(
            "s1u",
            "S1-U",
            "GTP-U",
            "G-PDU",
            3,
            &[("teid", "0x01020304")],
            json!([]),
        );
        assert!(correlate_lte_evidence(&[s11a, s11b, s1u]).is_empty());
    }

    #[test]
    fn lte_two_ue_bearers_do_not_cross_correlate() {
        let mut events = Vec::new();
        for (ordinal, teid) in [(1u64, "0x01020304"), (2u64, "0x05060708")] {
            let pseudonym = format!("subscriber-opaque-{ordinal}");
            let enb = format!("enb-{ordinal}");
            let mme = format!("mme-{ordinal}");
            events.push(e(
                &format!("s1ap-{ordinal}"),
                "S1-MME",
                "S1AP",
                "E-RABSetupResponse",
                ordinal * 10,
                &[
                    ("enb_ue_s1ap_id", &enb),
                    ("mme_ue_s1ap_id", &mme),
                    ("imsi_pseudonym", &pseudonym),
                    ("erab_teid", teid),
                ],
                json!([]),
            ));
            events.push(e(
                &format!("s11-{ordinal}"),
                "S11",
                "GTPv2-C",
                "CreateSessionResponse",
                ordinal * 10 + 1,
                &[("imsi_pseudonym", &pseudonym), ("bearer_f_teid", teid)],
                json!([]),
            ));
            events.push(e(
                &format!("s1u-{ordinal}"),
                "S1-U",
                "GTP-U",
                "G-PDU",
                ordinal * 10 + 2,
                &[("teid", teid)],
                json!([]),
            ));
        }
        let edges = correlate_lte_evidence(&events);
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/lte-offline-certification-synthetic-manifest.json"
        ))
        .unwrap();
        assert_eq!(
            edges.len() as u64,
            manifest["expected"]["correlation_edges"].as_u64().unwrap()
        );
        for teid in ["0x1020304", "0x5060708"] {
            assert_eq!(
                edges
                    .iter()
                    .filter(|edge| edge.matching_identifiers.iter().any(|id| id.contains(teid)))
                    .count(),
                2
            );
        }
    }

    // --- 2.7.16: DSN-ENGINE-002 and DSN-SCOPE-001 regression coverage ---

    /// Builds an EventRecord whose packet_references[0].source_file is rooted
    /// under `datasets/<scope>/` so capture_scope() falls back to the
    /// parent-directory segment and unifies N2, N3 and N4 under one scope.
    fn scoped(
        id: &str,
        iface: &str,
        protocol: &str,
        name: &str,
        packet: u64,
        ids: &[(&str, &str)],
        ie: serde_json::Value,
        destination: &str,
        scope: &str,
    ) -> EventRecord {
        let mut event = e(id, iface, protocol, name, packet, ids, ie);
        event.destination_address = destination.into();
        event.packet_references[0].source_file = format!("datasets/{scope}/{iface}.pcapng");
        event.capture_id = format!("sha256:{iface}-per-plane-{scope}");
        event
    }

    /// X4c-3a (T1) — une époque N3 en ligne rejoint le contrôle apparié, et lui
    /// seul ; sans table, ou hors époque, rien ne change.
    #[test]
    fn a_declared_scope_joins_an_inline_n3_epoch_x4c3a() {
        let endpoint = "ipv4=10.77.22.13";
        let n4 = scoped(
            "n4-up",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            10,
            &[("pfcp_sequence", "93"), ("f_seid", "0x1a8")],
            json!([
                {"value":"f_seid=0x35e,v4=true,v6=false,ipv4=10.77.23.13"},
                {"value":format!("teid=0x000096a8,v4=true,v6=false,{endpoint}")}
            ]),
            "10.77.23.12",
            "continuous-lab-import",
        );
        let n3 = |capture: &str| {
            let teid = [("teid", "0x000096a8")];
            let mut event = e("n3-1", "N3", "GTP-U", "G-PDU", 1, &teid, json!([]));
            event.destination_address = "10.77.22.13".into();
            event.packet_references[0].source_file =
                "/x/captures/continuous-n3-a/epochs/e.pcapng".into();
            event.capture_id = capture.into();
            event
        };
        let rules = |capture: &str, table: &[(&str, &str)]| {
            let table = table
                .iter()
                .map(|(probe, scope)| (probe.to_string(), scope.to_string()));
            let scopes = CaptureScopes::new(table.collect());
            let events = [n4.clone(), n3(capture)];
            let edges = correlate_cross_interface_evidence_scoped(&events, &scopes);
            edges
                .into_iter()
                .filter(|edge| edge.rule_id == "pfcp-outer-header-matches-gtpu-tunnel")
                .map(|edge| edge.matching_identifiers.join(" "))
                .collect::<Vec<_>>()
        };
        let epoch = "n3:n3-a:20261201T163500Z";
        let paired = [("n3-a", "continuous-lab-import")];
        let joined = rules(epoch, &paired);
        assert_eq!(joined.len(), 1);
        assert!(joined[0].contains("capture_scope=continuous-lab-import"));
        // Aucune table, autre sonde, autre portée, capture de fichier, identité
        // d'époque mal formée : aucune arête.
        for (capture, table) in [
            (epoch, vec![]),
            (epoch, vec![("n3-b", "continuous-lab-import")]),
            (epoch, vec![("n3-a", "continuous-probe-b")]),
            ("sha256:n3-a", paired.to_vec()),
            ("n3:n3-a:x:20261201T163500Z", paired.to_vec()),
            ("n3:n3-a", paired.to_vec()),
        ] {
            assert_eq!(rules(capture, &table), Vec::<String>::new(), "{capture}");
        }
    }

    #[test]
    fn n4_n3_rule_publishes_one_exact_edge_per_matching_tunnel() {
        // One UPF F-TEID on N4 → 3 G-PDUs on N3 at the same (endpoint, TEID).
        let n4 = scoped(
            "n4-up",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            10,
            &[("pfcp_sequence", "93"), ("f_seid", "0x1a8")],
            json!([
                {"value":"f_seid=0x35e,v4=true,v6=false,ipv4=10.77.23.13"},
                {"value":"teid=0x000096a8,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
            "10.77.23.12",
            "AUDIT",
        );
        let n3a = scoped(
            "n3-1", "N3", "GTP-U", "G-PDU", 1, &[("teid", "0x000096a8")],
            json!([]), "10.77.22.13", "AUDIT",
        );
        let n3b = scoped(
            "n3-2", "N3", "GTP-U", "G-PDU", 2, &[("teid", "0x000096a8")],
            json!([]), "10.77.22.13", "AUDIT",
        );
        let n3c = scoped(
            "n3-3", "N3", "GTP-U", "G-PDU", 3, &[("teid", "0x000096a8")],
            json!([]), "10.77.22.13", "AUDIT",
        );
        let edges = correlate_cross_interface_evidence(&[n4, n3a, n3b, n3c]);
        let n4_n3 = edges
            .iter()
            .filter(|e| e.rule_id == "pfcp-outer-header-matches-gtpu-tunnel")
            .collect::<Vec<_>>();
        assert_eq!(n4_n3.len(), 1, "exactly one N4↔N3 edge");
        assert_eq!(n4_n3[0].confidence, "EXACT");
        assert_eq!(n4_n3[0].rule_version, N4_N3_RULE_VERSION);
        assert!(n4_n3[0]
            .matching_identifiers
            .iter()
            .any(|id| id == "capture_scope=AUDIT"));
        assert!(n4_n3[0]
            .matching_identifiers
            .iter()
            .any(|id| id == "gtpu_frame_count=3"));
        assert_eq!(n4_n3[0].source_event_id, "n4-up");
        // First representative by canonical (capture_id, packet_number, event_id).
        assert_eq!(n4_n3[0].target_event_id, "n3-1");
    }

    #[test]
    fn n4_n3_rule_is_fail_closed_when_the_pfcp_teid_is_reused() {
        let n4_a = scoped(
            "n4-a",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            1,
            &[("pfcp_sequence", "1")],
            json!([{"value":"teid=0x000096a8,v4=true,v6=false,ipv4=10.77.22.13"}]),
            "10.77.23.12",
            "DUP",
        );
        let n4_b = scoped(
            "n4-b",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[("pfcp_sequence", "2")],
            json!([{"value":"teid=0x000096a8,v4=true,v6=false,ipv4=10.77.22.13"}]),
            "10.77.23.12",
            "DUP",
        );
        let n3 = scoped(
            "n3-1", "N3", "GTP-U", "G-PDU", 3, &[("teid", "0x000096a8")],
            json!([]), "10.77.22.13", "DUP",
        );
        let edges = correlate_cross_interface_evidence(&[n4_a, n4_b, n3]);
        assert!(
            edges
                .iter()
                .all(|e| e.rule_id != "pfcp-outer-header-matches-gtpu-tunnel"),
            "ambiguous N4 F-TEID must not produce an edge",
        );
    }

    // --- 2.8.0 SBI↔N2 / SBI↔N4 tunnel-match rules -----------------

    /// Positive fixture: SBI N1N2MessageTransfer with the SAME tunnel
    /// (ipv4, teid) as the N2 PDUSessionResourceSetupRequest and the
    /// N4 PFCP Session Establishment. Expect EXACT edges on both
    /// pairs. The pre-existing N2↔N4 EXACT is preserved.
    #[test]
    fn sbi_n2_and_sbi_n4_tunnel_matches_are_exact() {
        let tunnel_ie = json!([
            {
                "name": "N2 UL NG-U UP TNL Information",
                "value": "tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5",
            }
        ]);
        let ngap = e(
            "ngap",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[("ran_ue_ngap_id", "4"), ("pdu_session_id", "1")],
            json!([{"value":"pdu_session_id=1,tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let pfcp = e(
            "pfcp",
            "N4",
            "PFCP",
            "PFCP Session Establishment Request",
            2,
            &[("f_seid", "1")],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let sbi = e(
            "sbi",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[("pdu_session_id", "1")],
            tunnel_ie,
        );
        let edges = correlate_cross_interface_evidence(&[ngap, pfcp, sbi]);
        let rules: Vec<_> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 tunnel match must emit an edge; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 tunnel match must emit an edge; rules={rules:?}"
        );
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "pre-existing N2↔N4 EXACT must be preserved; rules={rules:?}"
        );
        let sbi_n2 = edges
            .iter()
            .find(|e| e.rule_id == "sbi-n2-tunnel-match")
            .unwrap();
        assert_eq!(sbi_n2.confidence, "EXACT");
        assert_eq!(sbi_n2.evidence_type, "EXACT_TUNNEL_MATCH");
        let sbi_n4 = edges
            .iter()
            .find(|e| e.rule_id == "sbi-n4-tunnel-match")
            .unwrap();
        assert_eq!(sbi_n4.confidence, "EXACT");
        assert_eq!(sbi_n4.evidence_type, "EXACT_TUNNEL_MATCH");
    }

    /// Negative fixture: SBI carries a DIFFERENT TEID than the N2 /
    /// N4 pair. No tunnel match → no SBI edge is emitted. The link
    /// stays "open" as the user asked — never inferred by timestamps
    /// or by partial fields.
    #[test]
    fn sbi_tunnel_match_stays_open_when_teid_differs() {
        let ngap = e(
            "ngap",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let pfcp = e(
            "pfcp",
            "N4",
            "PFCP",
            "PFCP Session Establishment Request",
            2,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let sbi = e(
            "sbi",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[],
            json!([{"name":"N2 UL NG-U UP TNL Information","value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xdeadbeef"}]),
        );
        let edges = correlate_cross_interface_evidence(&[ngap, pfcp, sbi]);
        assert!(
            edges
                .iter()
                .all(|e| e.rule_id != "sbi-n2-tunnel-match"
                    && e.rule_id != "sbi-n4-tunnel-match"),
            "SBI with a non-matching TEID must not produce any tunnel-match edge"
        );
    }

    /// If two SBI N1N2MessageTransfer events share the same (ipv4,
    /// teid), neither is uniquely bound to the N2/N4 pair and no edge
    /// is emitted. Fail-closed mirrors the ngap-pfcp-exact-tunnel
    /// policy.
    #[test]
    fn sbi_tunnel_match_fails_closed_on_duplicate_sbi_tunnel_keys() {
        let ngap = e(
            "ngap",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let pfcp = e(
            "pfcp",
            "N4",
            "PFCP",
            "PFCP Session Establishment Request",
            2,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let sbi_a = e(
            "sbi-a",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[],
            json!([{"name":"N2 UL NG-U UP TNL Information","value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let sbi_b = e(
            "sbi-b",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            4,
            &[],
            json!([{"name":"N2 UL NG-U UP TNL Information","value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xb3b5"}]),
        );
        let edges = correlate_cross_interface_evidence(&[ngap, pfcp, sbi_a, sbi_b]);
        assert!(
            edges
                .iter()
                .all(|e| e.rule_id != "sbi-n2-tunnel-match"
                    && e.rule_id != "sbi-n4-tunnel-match"),
            "duplicate SBI tunnel keys must fail-closed"
        );
    }

    /// 2.9.2 — ANR2 #9 comment 6712678520. Real production shape:
    ///   * N2 NGAP emits `tunnel_endpoint_ip=10.77.22.13,gtp_teid=0x12a6`.
    ///   * N4 PFCP emits `teid=0x000012a6,v4=true,v6=false,ipv4=10.77.22.13`
    ///     — PADDING 8 hex digits + `ipv4=`/`teid=` naming (decoder-pfcp).
    ///   * SBI N1N2MessageTransfer emits
    ///     `tunnel_endpoint_ip=10.77.22.13,gtp_teid=0x12a6` as the
    ///     composed `N2 UL NG-U UP TNL Information` IE (decoder-sbi).
    ///   * Same `(ip, teid)` as a u32: 0x12a6. The shared
    ///     `normalize_teid` MUST collapse them.
    /// ANR2 observed EXACT on N2↔N4 but UNKNOWN on SBI↔N2 and SBI↔N4;
    /// this test fails BEFORE the 2.9.2 fix and passes AFTER.
    #[test]
    fn sbi_tunnel_match_links_production_event_shapes_from_anr2_6712678520() {
        let n2 = e(
            "evt-a608157cbcd0940b",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[],
            json!([
                {"name":"UL NG-U UP TNL Information",
                 "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0x12a6"}
            ]),
        );
        let n4 = e(
            "evt-ee7c9b46059e58e6",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[],
            json!([
                {"name":"F-TEID",
                 "value":"teid=0x000012a6,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
        );
        let sbi = e(
            "evt-0555068f3e89d755",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x12a6"),
            ],
            json!([
                {"name":"N2 UL NG-U UP TNL Information",
                 "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0x12a6"},
                {"name":"n2SmInfo sha256",
                 "value":"2aebc25884ad9dd4e43995cc7f1075dc1be24459c5f0a2c04d23624f45d5f389"}
            ]),
        );
        let edges = correlate_cross_interface_evidence(&[n2, n4, sbi]);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT must hold with real N4 padding format; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 must emit EXACT on real ANR2 shapes; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 must emit EXACT on real ANR2 shapes; rules={rules:?}"
        );
    }

    /// 2.9.13 (#9 comment 6727624063) — Replay exact ANR2 des
    /// événements publiés sur le run POLARIS
    /// `tpl-small-traffic-d64ae14da40f`, session
    /// `5g-session-5c8583f0ec45a402`. Avant 2.9.12, le chemin
    /// rejeté était `correlation-engine/src/lib.rs:526-530` :
    /// `tunnel_keys` itérait uniquement sur
    /// `event.information_elements`. L'événement SBI publie son
    /// tuple sous `session_identifiers` (`:68-69` session-engine
    /// parse-event) ; `information_elements[*].value` ne portait
    /// pas la forme composée `tunnel_endpoint_ip=…,gtp_teid=…`.
    /// → `sbi_tunnels` vide → `sbi-n2-tunnel-match` jamais produit
    /// (loop `:316` entre dans le `for` avec `sbi_tunnels.is_empty()`).
    ///
    /// Le fallback 2.9.12 (tunnel_keys :570-586) lit les
    /// `session_identifiers` ; le test ci-dessous rejoue les IDs
    /// RÉELS publiés par ANR2 (`evt-e3ba85330bd40ee8`,
    /// `evt-e7a10f2d4f63afc1`, `evt-4f185dfa624f2b78`) et prouve
    /// SBI↔N2 + SBI↔N4 EXACT.
    #[test]
    fn replay_anr2_run_5c8583f0_sbi_n2_n4_exact_2_9_13() {
        // N2 PDUSessionResourceSetupRequest — fields recopiés de
        // ANR2 #9 6727624063. L'IE N2 porte tunnel_ip_ul +
        // gtp_teid_ul (pattern directional handled by
        // directional_tunnel_components :490-519).
        let n2 = e(
            "evt-e7a10f2d4f63afc1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[("pdu_session_id", "1")],
            json!([
                {"name":"UL NG-U UP TNL Information",
                 "value":"tunnel_ip_ul=10.77.22.13,gtp_teid_ul=0x855a"}
            ]),
        );
        // N4 PFCP Session Establishment Response — F-TEID padding
        // 8 hex digits (`0x0000855a`). normalize_teid déplie via
        // event_schema::normalize_teid_hex.
        let n4 = e(
            "evt-4f185dfa624f2b78",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[("pfcp_sequence", "1")],
            json!([
                {"name":"F-TEID",
                 "value":"teid=0x0000855a,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
        );
        // SBI N1N2MessageTransfer — IE vide. Tuple TEID/IP
        // UNIQUEMENT dans session_identifiers. Ce shape est
        // exactement ce qu'ANR2 a mesuré en production.
        let sbi = e(
            "evt-e3ba85330bd40ee8",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x855a"),
            ],
            // Aucune IE composée. Prouve que le fallback 2.9.12
            // via session_identifiers est le seul chemin viable.
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[n2, n4, sbi]);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT sur fields réels ANR2 ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 EXACT sur `evt-e3ba85330bd40ee8` via fallback session_identifiers ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 EXACT sur `evt-e3ba85330bd40ee8` via fallback session_identifiers ; rules={rules:?}"
        );
    }

    /// 2.9.16 (#9 comment 6728928219) — Replay bout-en-bout sur le
    /// run ANR2 `tpl-small-traffic-276467540950` / session
    /// `5g-session-5f3245de7580dee3`. Prouve que les deux étapes
    /// du chemin continu de publication fonctionnent :
    ///   1. `session-engine::discover_sessions` (appelée par
    ///      `live-probe::publish_events_to_dataset_dir` au
    ///      `:4793`) invoque `attach_sbi_to_sessions`
    ///      (`session-engine:1343`) qui lit les `item_0_*`
    ///      directional et rattache le SBI à la bonne PDU
    ///      session.
    ///   2. `correlate_cross_interface_evidence` (invoquée
    ///      également dans `publish_events_to_dataset_dir`
    ///      au `:4802`) extrait la clé TEID/IP depuis les
    ///      session_identifiers SBI via le fallback 2.9.12
    ///      (`tunnel_keys :570-594`), et émet SBI↔N2 +
    ///      SBI↔N4 EXACT.
    ///
    /// Test construit avec les event_ids RÉELS d'ANR2 :
    /// `evt-45eedbe889db2938` (SBI), `evt-1e27eff0f6589f86` (N2),
    /// `evt-71bd799caee0bc1` (N4). Le N2 publie son tuple sous
    /// `item_0_tunnel_ip_ul` + `item_0_gtp_teid_ul` (préfixe
    /// item_0_ + suffixe directional) — shape wire-réel.
    #[test]
    fn end_to_end_anr2_run_5f3245de7580_sbi_in_session_and_edges_exact_2_9_16() {
        // N2 avec les noms RÉELS ANR2.
        let n2 = e(
            "evt-1e27eff0f6589f86",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
                ("item_0_tunnel_ip_ul", "10.77.22.13"),
                ("item_0_gtp_teid_ul", "0x25fb"),
            ],
            json!([
                {"name":"UL NG-U UP TNL Information",
                 "value":"item_0_tunnel_ip_ul=10.77.22.13,item_0_gtp_teid_ul=0x25fb"}
            ]),
        );
        let n2_resp = e(
            "evt-n2-resp",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupResponse",
            2,
            &[
                ("ran_ue_ngap_id", "4"),
                ("amf_ue_ngap_id", "73"),
                ("pdu_session_id", "1"),
            ],
            json!([]),
        );
        let n4 = e(
            "evt-71bd799caee0bc1",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            3,
            &[("pfcp_sequence", "1")],
            json!([
                {"name":"F-TEID",
                 "value":"teid=0x000025fb,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
        );
        let sbi = e(
            "evt-45eedbe889db2938",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            4,
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x25fb"),
            ],
            json!([]),
        );

        // ÉTAPE 1 : discover_sessions attache le SBI à la PDU session.
        let events = vec![n2.clone(), n2_resp.clone(), n4.clone(), sbi.clone()];
        let discovery = discover_sessions(&mut events.clone());
        assert_eq!(discovery.pdu_sessions.len(), 1, "une PDU session");
        let session = &discovery.pdu_sessions[0];
        assert!(
            session.event_ids.iter().any(|id| id == "evt-45eedbe889db2938"),
            "SBI evt-45eedbe889db2938 doit être attaché via item_0_* ; event_ids={:?}",
            session.event_ids
        );
        assert!(
            session.interfaces.iter().any(|i| i == "SBI"),
            "SBI doit apparaître dans session.interfaces ; got={:?}",
            session.interfaces
        );

        // ÉTAPE 2 : correlate_cross_interface_evidence émet les bords.
        let edges = correlate_cross_interface_evidence(&events);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 EXACT ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 EXACT ; rules={rules:?}"
        );
    }

    /// 2.9.12 (#9 comment 6727624063) — ANR2 a prouvé sur le run
    /// POLARIS `tpl-small-traffic-d64ae14da40f` que le SBI
    /// `N1N2MessageTransfer` publie son tuple `(tunnel_endpoint_ip,
    /// gtp_teid)` uniquement comme **session_identifiers**
    /// (`pdu_session_id=1, tunnel_endpoint_ip=10.77.22.13,
    /// gtp_teid=0x855a`). `tunnel_keys` 2.9.9 ne lisait que les IEs
    /// composées ⇒ l'extraction échouait sur ce shape réel.
    ///
    /// Fallback 2.9.12 : si les `session_identifiers` portent
    /// `tunnel_endpoint_ip` + `gtp_teid`, ils dérivent une clé avec
    /// la même normalisation IP/TEID. Test prouve SBI↔N2 +
    /// SBI↔N4 EXACT sur ce shape, et le fail-closed sur TEID ≠.
    #[test]
    fn sbi_tunnel_match_reads_session_identifiers_shape_anr2_6727624063() {
        let n2 = e(
            "evt-e7a10f2d4f63afc1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x855a"),
            ],
            json!([
                {"name":"UL NG-U UP TNL Information",
                 "value":"tunnel_ip_ul=10.77.22.13,gtp_teid_ul=0x855a"}
            ]),
        );
        let n4 = e(
            "evt-4f185dfa624f2b78",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[("pfcp_sequence", "1")],
            // ANR2 réel : F-TEID padding 8 hex, pattern 2.9.9
            // handled by shared `normalize_teid`.
            json!([
                {"name":"F-TEID",
                 "value":"teid=0x0000855a,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
        );
        let sbi = e(
            "evt-e3ba85330bd40ee8",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            // 2.9.12 — tuple carried ONLY as session_identifiers.
            // Pas d'IE composée `N2 UL NG-U UP TNL Information`
            // dans ce shape : prouve que le fallback 2.9.12 trouve
            // la clé via `session_identifiers`.
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x855a"),
            ],
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[n2, n4, sbi]);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT (shape 2.9.12) ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 EXACT via session_identifiers fallback ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 EXACT via session_identifiers fallback ; rules={rules:?}"
        );
    }

    /// 2.9.12 — négatif : SBI session_identifiers avec TEID ≠
    /// doit rester fail-closed (0 arête SBI↔N*).
    #[test]
    fn sbi_tunnel_match_fail_closed_when_session_identifiers_teid_differs_2_9_12() {
        let n2 = e(
            "evt-n2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0x855a"}]),
        );
        let n4 = e(
            "evt-n4",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[],
            json!([{"name":"F-TEID",
                    "value":"teid=0x0000855a,v4=true,v6=false,ipv4=10.77.22.13"}]),
        );
        let sbi = e(
            "evt-sbi",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0x855b"),  // TEID + 1
            ],
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[n2, n4, sbi]);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(rules.contains(&"ngap-pfcp-exact-tunnel"));
        assert!(!rules.contains(&"sbi-n2-tunnel-match"));
        assert!(!rules.contains(&"sbi-n4-tunnel-match"));
    }

    /// 2.9.9 (#9 comment 6725858177) — scénario ANR2 réel sur
    /// `5g-session-5e3fc8ce83936ea0` :
    ///   * SBI/N2 publient `0xd4a6` sans padding.
    ///   * N4 publie `0x0000d4a6` avec padding 8-hex.
    ///   * Pseudonymisation SBI : URI et body doivent produire le
    ///     MÊME `subscriber_pseudonym` sous le domaine partagé
    ///     `SUBSCRIBER_PSEUDO_DOMAIN`.
    ///
    /// Test positif : SBI↔N2 et SBI↔N4 doivent sortir EXACT sur
    /// `N1N2MessageTransfer`, `CreateSMContext`, `UpdateSMContext`
    /// quand le `n2SmInfo` est présent.
    #[test]
    fn sbi_cross_interface_edges_match_anr2_production_shapes_2_9_9() {
        let n2 = e(
            "evt-n2-setup",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[("pdu_session_id", "1")],
            json!([
                {"name":"UL NG-U UP TNL Information",
                 "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xd4a6"}
            ]),
        );
        let n4 = e(
            "evt-n4-estab",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[("pfcp_sequence", "1")],
            // ANR2: F-TEID carries padded hex `0x0000d4a6`.
            // After 2.9.9 shared normalization, this collapses to
            // the same key as the SBI/N2 `0xd4a6`.
            json!([
                {"name":"F-TEID",
                 "value":"teid=0x0000d4a6,v4=true,v6=false,ipv4=10.77.22.13"}
            ]),
        );
        let sbi_n1n2 = e(
            "evt-sbi-n1n2",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[
                ("pdu_session_id", "1"),
                ("tunnel_endpoint_ip", "10.77.22.13"),
                ("gtp_teid", "0xd4a6"),
            ],
            json!([
                {"name":"N2 UL NG-U UP TNL Information",
                 "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xd4a6"}
            ]),
        );
        // 2.9.9 : élargi — un `UpdateSMContext` qui porte un
        // `n2SmInfo` (variante `pdu-session-modify`) doit aussi
        // matcher. Même tuple (IP, TEID), autre message_name.
        let sbi_update = e(
            "evt-sbi-update",
            "SBI",
            "SBI-HTTP2",
            "UpdateSMContext",
            4,
            &[("sm_context_reference", "1")],
            json!([
                {"name":"N2 UL NG-U UP TNL Information",
                 "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xd4a6"}
            ]),
        );
        let edges = correlate_cross_interface_evidence(&[
            n2.clone(),
            n4.clone(),
            sbi_n1n2.clone(),
            sbi_update.clone(),
        ]);
        let rule_counts: BTreeMap<&str, usize> =
            edges.iter().fold(BTreeMap::new(), |mut acc, edge| {
                *acc.entry(edge.rule_id.as_str()).or_default() += 1;
                acc
            });
        // Fail-closed: deux SBI partagent le même (IP, TEID) →
        // aucun bord sbi-n2/sbi-n4 ne sort. C'est la règle
        // fail-closed `sbi_tunnel_match_fails_closed_on_duplicate_sbi_tunnel_keys`
        // (2.8.0). Retirons le doublon pour prouver le match.
        let edges_single = correlate_cross_interface_evidence(&[n2, n4, sbi_n1n2]);
        let rules_single: Vec<&str> =
            edges_single.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            rules_single.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT sur ANR2 shapes 2.9.9 ; rules={rules_single:?}"
        );
        assert!(
            rules_single.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 EXACT sur N1N2MessageTransfer ; rules={rules_single:?}"
        );
        assert!(
            rules_single.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 EXACT sur N1N2MessageTransfer ; rules={rules_single:?}"
        );
        // Avec les deux SBI identiques, le fail-closed s'applique.
        assert_eq!(
            rule_counts.get("sbi-n2-tunnel-match").copied().unwrap_or(0),
            0,
            "doublon SBI (IP, TEID) → fail-closed sbi-n2"
        );
        assert_eq!(
            rule_counts.get("sbi-n4-tunnel-match").copied().unwrap_or(0),
            0,
            "doublon SBI (IP, TEID) → fail-closed sbi-n4"
        );
    }

    /// 2.9.9 (#9 comment 6725858177) — négatif : si le TEID SBI
    /// diffère d'un chiffre du TEID N2/N4, `sbi-n2-tunnel-match` et
    /// `sbi-n4-tunnel-match` restent silencieux. Prouve que la
    /// règle reste fail-closed après la normalisation 2.9.9.
    #[test]
    fn sbi_cross_interface_edges_are_fail_closed_on_mismatched_teid_2_9_9() {
        let n2 = e(
            "evt-n2",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            1,
            &[],
            json!([{"value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xd4a6"}]),
        );
        let n4 = e(
            "evt-n4",
            "N4",
            "PFCP",
            "PFCP Session Establishment Response",
            2,
            &[],
            json!([{"name":"F-TEID",
                    "value":"teid=0x0000d4a6,v4=true,v6=false,ipv4=10.77.22.13"}]),
        );
        let sbi = e(
            "evt-sbi",
            "SBI",
            "SBI-HTTP2",
            "N1N2MessageTransfer",
            3,
            &[],
            // ANR2 TEID + 1 → ne doit matcher NI N2 NI N4.
            json!([{"name":"N2 UL NG-U UP TNL Information",
                    "value":"tunnel_endpoint_ip=10.77.22.13,gtp_teid=0xd4a7"}]),
        );
        let edges = correlate_cross_interface_evidence(&[n2, n4, sbi]);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();
        // N2↔N4 reste EXACT (ils partagent la même clé entre eux).
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT doit rester quand seul SBI diverge ; rules={rules:?}"
        );
        // SBI n'a AUCUN lien — TEID différent.
        assert!(
            !rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 doit rester OUVERT sur TEID ≠ ; rules={rules:?}"
        );
        assert!(
            !rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 doit rester OUVERT sur TEID ≠ ; rules={rules:?}"
        );
    }

    #[test]
    fn capture_scope_fallback_unifies_planes_under_dataset_directory() {
        // Each plane has its own per-file capture_id; only the parent dir is
        // shared. Prior to 2.7.16 this disjoint SHA fallback prevented any
        // cross-interface match. The fix: fall back to the parent-dir name.
        let event = scoped(
            "p", "N3", "GTP-U", "G-PDU", 1, &[("teid", "0x1")],
            json!([]), "10.0.0.1", "OIRAN_5G_PDU_SESSION_DATA_V1",
        );
        let none = CaptureScopes::default();
        assert_eq!(capture_scope(&event, &none), "OIRAN_5G_PDU_SESSION_DATA_V1");
        // Backwards-compat: the `/captures/<scope>/` convention still wins.
        let mut live = event.clone();
        live.packet_references[0].source_file =
            "/var/lib/oiran/captures/continuous-lab-import/N3.pcapng".into();
        assert_eq!(capture_scope(&live, &none), "continuous-lab-import");
    }

    /// 2.9.7 (devmat #9 — régression 2.9.1 → 2.9.5) : round-trip de
    /// non-régression — events N2+N4+N3+SBI construits via
    /// `event-schema::NormalizedEvent::to_json()` (format JSONL
    /// COMPACTÉ de production 2.9.4+), désérialisés via
    /// `session-engine::load_jsonl`, puis passés à
    /// `correlate_cross_interface_evidence`. On attend **4 edges** :
    ///
    /// 1. `ngap-pfcp-exact-tunnel` (N2↔N4) EXACT ;
    /// 2. `pfcp-outer-header-matches-gtpu-tunnel` (N4↔N3) EXACT ;
    /// 3. `sbi-n2-tunnel-match` (SBI↔N2) EXACT ;
    /// 4. `sbi-n4-tunnel-match` (SBI↔N4) EXACT.
    ///
    /// Toutes les chaînes IE / identifiers / adresses reflètent les
    /// formats réels produits par decoder-ngap / decoder-pfcp /
    /// decoder-gtpu / decoder-sbi — pas la forme synthétique des tests
    /// SBI précédents qui bypassait `parse_event`.
    #[test]
    fn compact_jsonl_round_trip_yields_four_cross_interface_edges() {
        use event_schema::{
            Direction, Endpoint, EvidenceReference, EvidenceState, ExactTimestamp,
            InformationElement, NamedValue, NormalizedEvent, PacketReference,
            Protocol,
        };
        use session_engine::load_jsonl;
        use std::io::Cursor;

        fn make_event(
            event_id: &str,
            interface: &str,
            protocol: Protocol,
            message_name: &str,
            source_addr: &str,
            destination_addr: &str,
            packet_number: u64,
            identifiers: Vec<NamedValue>,
            ies: Vec<InformationElement>,
        ) -> NormalizedEvent {
            NormalizedEvent {
                pseudonym_key_id: None,
                event_id: event_id.into(),
                stable_event_key: String::new(),
                parent_event_id: None,
                probe_id: "oiran-vprobe-local-01".into(),
                capture_point_id: interface.into(),
                capture_id: format!("sha256:cap-{interface}"),
                packet_references: vec![PacketReference {
                    rotation_index: None,
                    original_segment_name: None,
                    source_file: format!(
                        "/var/lib/oiran/captures/continuous-lab-import/pcap/{interface}.pcap-abc.pcapng"
                    ),
                    sctp_association: None,
                    source_sha256: None,
                    packet_number,
                    byte_offset: packet_number * 64,
                    interface_id: 0,
                    link_type: None,
                    sll2_protocol_type: None,
                    sll2_reserved: None,
                    sll2_interface_index: None,
                    sll2_arphrd_type: None,
                    sll2_packet_type: None,
                    sll2_address_length: None,
                    sll2_address: None,
                    captured_length: 1500,
                    original_length: 1500,
                }],
                timestamp: ExactTimestamp {
                    seconds: 1_794_158_352,
                    nanoseconds: packet_number as u32 * 1_000_000,
                    raw_ticks: 1_794_158_352_000_000_000 + packet_number * 1_000_000,
                    resolution_base: 10,
                    resolution_exponent: 9,
                },
                interface: interface.into(),
                protocol,
                message_name: message_name.into(),
                message_type: 0,
                procedure_code: None,
                procedure: None,
                security_state: None,
                source_byte_offset: None,
                source_endpoint: Endpoint {
                    address: source_addr.into(),
                    port: None,
                    network_function: None,
                },
                destination_endpoint: Endpoint {
                    address: destination_addr.into(),
                    port: None,
                    network_function: None,
                },
                direction: Direction::RanToCore,
                session_identifiers: identifiers,
                information_elements: ies.into(),
                decoder_name: "test".into(),
                decoder_version: "0".into(),
                schema_version: NormalizedEvent::SCHEMA_VERSION,
                decoding_status: event_schema::DecodeStatus::Decoded,
                errors: vec![],
                raw_payload_reference: format!("sha256:{event_id}"),
                evidence_references: vec![EvidenceReference {
                    state: EvidenceState::Exact,
                    kind: "packet-provenance".into(),
                    reference: format!("sha256:{event_id}"),
                }],
                sbi: None,
            }
        }

        let upf_n3_ip = "10.77.33.22";
        let teid_hex_padded = "0x0000d4a6"; // decoder-pfcp emits 8-char padding
        let teid_hex_plain = "0xd4a6"; // decoder-sbi + decoder-ngap emit unpadded

        // N2 NGAP — decoder-ngap composed IE value for UL tunnel.
        let n2 = make_event(
            "evt-n2",
            "N2",
            Protocol::Ngap,
            "PDUSessionResourceSetupRequest",
            "10.77.21.10",
            "10.77.21.11",
            1,
            vec![NamedValue {
                name: "pdu_session_id".into(),
                value: "1".into(),
                pseudonymized: false,
            }],
            vec![InformationElement {
                id: Some(74),
                name: "UL NG-U UP TNL Information".into(),
                length: 50,
                value: Some(format!(
                    "tunnel_endpoint_ip={upf_n3_ip},gtp_teid={teid_hex_plain}"
                )),
                raw_sha256: None,
                status: event_schema::DecodeStatus::Decoded,
            }],
        );

        // N4 PFCP — decoder-pfcp F-TEID IE : `teid=0x..,v4=..,ipv4=X`.
        let n4 = make_event(
            "evt-n4",
            "N4",
            Protocol::Pfcp,
            "PFCP Session Establishment Request",
            "10.77.22.1",
            "10.77.22.13",
            2,
            vec![NamedValue {
                name: "f_seid".into(),
                value: "0x0000000000000f8c".into(),
                pseudonymized: false,
            }],
            vec![InformationElement {
                id: Some(21),
                name: "F-TEID".into(),
                length: 50,
                value: Some(format!(
                    "teid={teid_hex_padded},v4=true,v6=false,ipv4={upf_n3_ip}"
                )),
                raw_sha256: None,
                status: event_schema::DecodeStatus::Decoded,
            }],
        );

        // N3 GTP-U — decoder-gtpu : `teid` identifier + destination =
        // UPF N3 IP (uplink G-PDU).
        let n3 = make_event(
            "evt-n3",
            "N3",
            Protocol::Gtpu,
            "G-PDU",
            "10.77.33.10",
            upf_n3_ip,
            3,
            vec![NamedValue {
                name: "teid".into(),
                value: format!("{teid_hex_padded}"), // decoder-gtpu emits 8-char padding
                pseudonymized: false,
            }],
            vec![],
        );

        // SBI N1N2MessageTransfer — decoder-sbi composed IE for n2SmInfo.
        let sbi = make_event(
            "evt-sbi",
            "SBI",
            Protocol::SbiHttp2,
            "N1N2MessageTransfer",
            "10.77.44.10",
            "10.77.44.20",
            4,
            vec![NamedValue {
                name: "pdu_session_id".into(),
                value: "1".into(),
                pseudonymized: false,
            }],
            vec![InformationElement {
                id: None,
                name: "N2 UL NG-U UP TNL Information".into(),
                length: 50,
                value: Some(format!(
                    "tunnel_endpoint_ip={upf_n3_ip},gtp_teid={teid_hex_plain}"
                )),
                raw_sha256: None,
                status: event_schema::DecodeStatus::Decoded,
            }],
        );

        // Compact JSONL round-trip exactly like production :
        //   decoder → NormalizedEvent::to_json() → write line → read line
        //   → session_engine::parse_event → EventRecord → correlate.
        let mut jsonl = Vec::new();
        for event in [&n2, &n4, &n3, &sbi] {
            jsonl.extend_from_slice(event.to_json().as_bytes());
            jsonl.push(b'\n');
        }
        let events = load_jsonl(Cursor::new(&jsonl)).expect("JSONL compact doit parser");
        assert_eq!(events.len(), 4, "les 4 events compacts doivent se re-lire");

        let edges = correlate_cross_interface_evidence(&events);
        let rules: Vec<&str> = edges.iter().map(|e| e.rule_id.as_str()).collect();

        // Les 4 edges attendues sur un échantillon de session complet.
        assert!(
            rules.contains(&"ngap-pfcp-exact-tunnel"),
            "N2↔N4 EXACT attendu ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"pfcp-outer-header-matches-gtpu-tunnel"),
            "N4↔N3 EXACT attendu ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n2-tunnel-match"),
            "SBI↔N2 EXACT attendu ; rules={rules:?}"
        );
        assert!(
            rules.contains(&"sbi-n4-tunnel-match"),
            "SBI↔N4 EXACT attendu ; rules={rules:?}"
        );
        assert!(
            edges.iter().all(|e| e.confidence == "EXACT" || e.confidence == "STRONG"),
            "toutes les arêtes doivent être EXACT ou STRONG ; got {:?}",
            edges
                .iter()
                .map(|e| (e.rule_id.clone(), e.confidence.clone()))
                .collect::<Vec<_>>()
        );
    }

    /// 0.8.1 (revue CLAUDE1 #13 7414701323 §2) — un flux N6 sans PFCP ne
    /// crée aucune session : la découverte ne l'ancre à rien (ni contexte UE,
    /// ni session PDU ou PFCP, ni tunnel), et aucune arête ne le relie.
    #[test]
    fn unattributed_n6_flows_create_no_session_2_39_1() {
        let mut events = vec![
            e("flow-a", "N6", "N6-FLOW", "Traffic flow", 1, &[("ue_ip", "psn-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")], json!([])),
            e("flow-b", "N6", "N6-FLOW", "Traffic flow", 2, &[("ue_ip", "psn-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")], json!([])),
        ];
        let edges = correlate_cross_interface_evidence(&events);
        assert!(edges.is_empty(), "{edges:?}");
        let discovery = discover_sessions(&mut events);
        assert!(discovery.ue_contexts.is_empty());
        assert!(discovery.pdu_sessions.is_empty());
        assert!(discovery.pfcp_sessions.is_empty());
        assert!(discovery.gtpu_tunnels.is_empty());
    }

    /// 0.8.2 (Analyzer 2.66.4) — la Session Establishment Request qui ancre
    /// un flux N6 est reliée à SA Response (même capture, même séquence,
    /// extrémités inversées) ; aucune arête si la Response manque ou si deux
    /// candidates existent, ni pour une Request qui n'ancre aucun flux.
    #[test]
    fn an_anchoring_pfcp_request_reaches_its_response_0_8_2() {
        let ue = "psn-0123456789abcdef0123456789abcdef";
        let flow = e("flow", "N6", "N6-FLOW", "Traffic flow", 9, &[("ue_ip", ue)], json!([]));
        let request = e("req", "N4", "PFCP", "PFCP Session Establishment Request", 1, &[("ue_ip", ue), ("pfcp_sequence", "7")], json!([]));
        let response = |id: &str, sequence: &str| {
            let mut event = e(id, "N4", "PFCP", "PFCP Session Establishment Response", 2, &[("pfcp_sequence", sequence)], json!([]));
            std::mem::swap(&mut event.source_address, &mut event.destination_address);
            event
        };
        let transaction = |events: &[EventRecord]| {
            correlate_cross_interface_evidence(events)
                .into_iter()
                .filter(|edge| edge.rule_id == "n6-flow-pfcp-establishment-transaction")
                .map(|edge| (edge.source_event_id, edge.target_event_id))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            transaction(&[flow.clone(), request.clone(), response("resp", "7")]),
            vec![("req".to_owned(), "resp".to_owned())]
        );
        assert!(transaction(&[flow.clone(), request.clone(), response("resp", "8")]).is_empty(), "other sequence");
        assert!(
            transaction(&[flow.clone(), request.clone(), response("a", "7"), response("b", "7")]).is_empty(),
            "two candidate responses"
        );
        assert!(transaction(&[request, response("resp", "7")]).is_empty(), "no N6 flow anchored");
    }

    /// 0.8.1 (revue CLAUDE1 #13 7414701323 §1) — une IP d'UE réattribuée :
    /// deux sessions PFCP successives de même `ue_ip`. Un flux entre les deux
    /// se rattache à la première, un flux après la seconde à la seconde seule ;
    /// un flux antérieur à tout PFCP ne se rattache à rien.
    #[test]
    fn n6_flow_links_to_the_session_alive_at_its_start_2_39_1() {
        let ue = "psn-0123456789abcdef0123456789abcdef";
        let flow = |id: &str, at: u64| {
            e(id, "N6", "N6-FLOW", "Traffic flow", at, &[("ue_ip", ue)], json!([]))
        };
        let establish = |id: &str, at: u64| {
            e(id, "N4", "PFCP", "Session Establishment Request", at, &[("ue_ip", ue)], json!([]))
        };
        let edges = correlate_cross_interface_evidence(&[
            flow("before", 1),
            establish("first", 2),
            flow("during-first", 5),
            establish("second", 10),
            flow("during-second", 12),
        ]);
        let linked: std::collections::BTreeMap<String, String> = edges
            .iter()
            .filter(|edge| edge.rule_id == "n6-flow-pfcp-ue-ip-pseudonym-match")
            .map(|edge| {
                let (flow, pfcp) = if edge.source_interface == "N6" {
                    (&edge.source_event_id, &edge.target_event_id)
                } else {
                    (&edge.target_event_id, &edge.source_event_id)
                };
                (flow.clone(), pfcp.clone())
            })
            .collect();
        assert_eq!(linked.get("during-first").map(String::as_str), Some("first"), "{edges:?}");
        assert_eq!(linked.get("during-second").map(String::as_str), Some("second"), "{edges:?}");
        assert!(!linked.contains_key("before"), "{edges:?}");
        assert_eq!(linked.len(), 2);
    }

    /// 0.8.0 (oiran-api 2.39.0, cœur #13 7414599129 §2) — un flux N6
    /// (`N6-FLOW`) dont le pseudonyme `ue_ip` égale celui d'un PFCP du même
    /// scope est relié à ce PFCP (une arête EXACT par flux) ; un autre
    /// pseudonyme, ou deux PFCP ambigus, ne relient rien.
    #[test]
    fn n6_flow_links_to_the_pfcp_session_of_the_same_ue_ip_2_39_0() {
        let ue = "psn-0123456789abcdef0123456789abcdef";
        let flow = |id: &str, ue_ip: &str| {
            e(id, "N6", "N6-FLOW", "Traffic flow", 5, &[("ue_ip", ue_ip)], json!([{"name":"traffic_category","value":"Web (TLS)"}]))
        };
        let pfcp = e(
            "pfcp-1",
            "N4",
            "PFCP",
            "Session Establishment Request",
            2,
            &[("ue_ip", ue)],
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[
            flow("flow-1", ue),
            flow("flow-2", ue),
            flow("flow-other", "psn-ffffffffffffffffffffffffffffffff"),
            pfcp,
        ]);
        let n6: Vec<_> = edges
            .iter()
            .filter(|edge| edge.rule_id == "n6-flow-pfcp-ue-ip-pseudonym-match")
            .collect();
        assert_eq!(n6.len(), 2, "{edges:?}");
        for edge in &n6 {
            assert_eq!(edge.confidence, "EXACT");
            assert_eq!(edge.evidence_type, "EXACT_UE_IP_MATCH");
            let ids: std::collections::BTreeSet<&str> =
                [edge.source_event_id.as_str(), edge.target_event_id.as_str()].into_iter().collect();
            assert!(ids.contains("pfcp-1"), "{edge:?}");
            assert!(!ids.contains("flow-other"), "{edge:?}");
        }
        // Deux PFCP qui ne sont pas des établissements : ambigu, aucune arête.
        let modify = |id: &str| e(id, "N4", "PFCP", "Session Modification Request", 3, &[("ue_ip", ue)], json!([]));
        let ambiguous = correlate_cross_interface_evidence(&[flow("flow-1", ue), modify("m-1"), modify("m-2")]);
        assert!(!ambiguous.iter().any(|edge| edge.rule_id == "n6-flow-pfcp-ue-ip-pseudonym-match"), "{ambiguous:?}");
    }

    /// 2.17.0 (ANR1 #10 E2E 5G) — la règle `sip-pfcp-ue-ipv4-pseudonym-match`
    /// doit produire une arête EXACT quand un event SIP IMS porte
    /// `sdp.c_ue_ip_pseudonym=X` dans ses IE et qu'un event PFCP N4
    /// porte `ue_ip=X` dans les siens, pour le même capture_scope.
    /// Aucune autre arête ne doit être produite si aucun autre couple
    /// n'est présent.
    #[test]
    fn sip_pfcp_ue_ipv4_pseudonym_match_emits_ims_n4_edge_on_exact_pseudonym() {
        let sip_hash = "sha256:ue-ip-pseudo-aabbcc";
        let sip = e(
            "sip-1",
            "IMS",
            "SIP",
            "INVITE",
            1,
            &[("sip_call_id", "call-xyz-001")],
            json!([{"name":"sdp.c_ue_ip_pseudonym","value":sip_hash}]),
        );
        let pfcp = e(
            "pfcp-1",
            "N4",
            "PFCP",
            "Session Establishment Request",
            2,
            &[("pfcp_sequence", "2209")],
            json!([{"name":"ue_ip","value":sip_hash}]),
        );
        let edges = correlate_cross_interface_evidence(&[sip, pfcp]);
        let ims_n4: Vec<_> = edges
            .iter()
            .filter(|e| e.rule_id == "sip-pfcp-ue-ipv4-pseudonym-match")
            .collect();
        assert_eq!(ims_n4.len(), 1, "une seule arête SIP↔N4 attendue ; got {edges:?}");
        let edge = ims_n4[0];
        assert_eq!(edge.confidence, "EXACT");
        assert_eq!(edge.evidence_type, "EXACT_UE_IP_MATCH");
        // L'arête lie IMS (SIP) et N4 (PFCP) — l'ordre dépend de l'id
        // généré, on vérifie l'ensemble.
        let interfaces: std::collections::BTreeSet<&str> =
            [edge.source_interface.as_str(), edge.target_interface.as_str()].into_iter().collect();
        assert!(interfaces.contains("IMS"));
        assert!(interfaces.contains("N4"));
    }

    /// 2.21.107 (ordre #9 7049222982) — pas de double comptage N3 ↔ N6.
    /// Le même INVITE vu deux fois, sur N6 (`interface="IMS"`) et dans
    /// le tunnel GTP-U (`interface="N3-IMS"`, 2.21.100), ne produit
    /// qu'UNE arête SIP↔N4 et UNE arête RTP↔SIP : seule l'interface
    /// `IMS` est comptée, `N3-IMS` reste une preuve tunnel.
    #[test]
    fn n3_ims_twin_of_an_n6_sip_event_is_not_counted_twice_2_21_107() {
        let hash = "sha256:ue-ip-pseudo-n6";
        let call_id = "call-n6-001";
        let sip = |id: &str, interface: &str, packet: u64| {
            e(
                id,
                interface,
                "SIP",
                "INVITE",
                packet,
                &[("sip_call_id", call_id)],
                json!([{"name":"sdp.c_ue_ip_pseudonym","value":hash}]),
            )
        };
        let pfcp = e(
            "pfcp-1",
            "N4",
            "PFCP",
            "Session Establishment Request",
            3,
            &[("pfcp_sequence", "2210")],
            json!([{"name":"ue_ip","value":hash}]),
        );
        let rtp = |id: &str, interface: &str, packet: u64| {
            e(id, interface, "RTP", "RTP flow", packet, &[("sip_call_id", call_id)], json!([]))
        };
        let edges = correlate_cross_interface_evidence(&[
            sip("sip-n6", "IMS", 1),
            sip("sip-n3", "N3-IMS", 2),
            pfcp,
            rtp("rtp-n6", "IMS", 4),
            rtp("rtp-n3", "N3", 5),
        ]);
        let count = |rule: &str| edges.iter().filter(|e| e.rule_id == rule).count();
        assert_eq!(count("sip-pfcp-ue-ipv4-pseudonym-match"), 1, "{edges:?}");
        assert_eq!(count("rtp-sip-call-id-match"), 1, "{edges:?}");
        assert!(
            edges.iter().all(|e| e.source_interface != "N3-IMS" && e.target_interface != "N3-IMS"),
            "aucune arête ne compte le jumeau N3-IMS : {edges:?}"
        );
    }

    /// 2.17.0 (ANR1 #10 E2E 5G) — la règle `rtp-sip-call-id-match`
    /// doit produire une arête EXACT quand un event SIP et un event
    /// RTP partagent `sip_call_id` + capture_scope.
    #[test]
    fn rtp_sip_call_id_match_emits_ims_internal_edge_on_shared_call_id() {
        let call_id = "call-xyz-007";
        let sip = e(
            "sip-1",
            "IMS",
            "SIP",
            "INVITE",
            1,
            &[("sip_call_id", call_id)],
            json!([]),
        );
        let rtp = e(
            "rtp-1",
            "IMS",
            "RTP",
            "RTP flow",
            2,
            &[("sip_call_id", call_id)],
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[sip, rtp]);
        let matched: Vec<_> = edges
            .iter()
            .filter(|e| e.rule_id == "rtp-sip-call-id-match")
            .collect();
        assert_eq!(matched.len(), 1, "une seule arête RTP↔SIP attendue ; got {edges:?}");
        assert_eq!(matched[0].confidence, "EXACT");
        assert_eq!(matched[0].evidence_type, "EXACT_CALL_ID_MATCH");
    }

    /// 2.17.0 — si aucun hash IMS n'est présent, la passe IMS ne
    /// produit AUCUNE arête (invariant « un écart se déclare OUVERT,
    /// jamais par hypothèse »).
    #[test]
    fn ims_rules_do_not_fabricate_edges_when_payload_is_absent() {
        let pfcp = e(
            "pfcp-1",
            "N4",
            "PFCP",
            "Session Establishment Request",
            1,
            &[("pfcp_sequence", "2209")],
            json!([]),
        );
        let edges = correlate_cross_interface_evidence(&[pfcp]);
        assert!(
            !edges.iter().any(|e| e.rule_id.starts_with("sip-")
                || e.rule_id.starts_with("rtp-")),
            "aucune règle IMS ne doit matcher sans events SIP/RTP ; got {edges:?}"
        );
    }

    /// 2.21.79 (CLAUDE1, ordre #9 7012275179 §3) — règle
    /// `sip-pdu-ims-5qi1-vonr-exact` : elle émet UNIQUEMENT quand les
    /// DEUX preuves concordent (DNN=ims en NAS + 5QI=1 en NGAP +
    /// événement SIP, tous dans le même capture_scope).
    #[test]
    fn sip_pdu_ims_5qi1_emits_exact_vonr_edge_when_both_proofs_concur() {
        let sip = e(
            "sip-1",
            "IMS",
            "SIP",
            "INVITE",
            1,
            &[("sip_call_id", "call-vonr")],
            json!([]),
        );
        let nas_ims = e(
            "nas-ims",
            "N1",
            "NAS-5GSM",
            "PDUSessionEstablishmentRequest",
            2,
            &[("dnn", "ims")],
            json!([]),
        );
        let ngap_5qi1 = e(
            "ngap-5qi1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            3,
            &[],
            json!([
                {"name":"PduSessionResourceSetupRequestTransfer","value":"item_0_qfi_0=1,item_0_fiveqi_0=1"}
            ]),
        );
        let edges = correlate_cross_interface_evidence(&[sip, nas_ims, ngap_5qi1]);
        let matched: Vec<_> = edges
            .iter()
            .filter(|e| e.rule_id == "sip-pdu-ims-5qi1-vonr-exact")
            .collect();
        assert_eq!(
            matched.len(),
            1,
            "une seule arête VoNR EXACT attendue ; got {edges:?}"
        );
        let edge = matched[0];
        assert_eq!(edge.confidence, "EXACT");
        assert_eq!(edge.evidence_type, "EXACT_VONR_DEDICATED_FLOW");
        assert_eq!(edge.scope, "vonr-dnn-5qi1");
        assert!(edge
            .matching_identifiers
            .iter()
            .any(|m| m == "dnn=ims"));
        assert!(edge
            .matching_identifiers
            .iter()
            .any(|m| m == "five_qi=1"));
    }

    /// 2.21.79 — sans NGAP 5QI=1, aucune arête VoNR EXACT, même si
    /// DNN=ims et SIP sont présents. « EXACT seulement si les DEUX
    /// preuves concordent. Sinon, pas de liaison. »
    #[test]
    fn sip_pdu_ims_without_5qi1_yields_no_vonr_exact_edge() {
        let sip = e(
            "sip-1",
            "IMS",
            "SIP",
            "INVITE",
            1,
            &[("sip_call_id", "call-vonr")],
            json!([]),
        );
        let nas_ims = e(
            "nas-ims",
            "N1",
            "NAS-5GSM",
            "PDUSessionEstablishmentRequest",
            2,
            &[("dnn", "ims")],
            json!([]),
        );
        let ngap_other = e(
            "ngap-5qi9",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            3,
            &[],
            json!([
                {"name":"PduSessionResourceSetupRequestTransfer","value":"item_0_qfi_0=5,item_0_fiveqi_0=9"}
            ]),
        );
        let edges = correlate_cross_interface_evidence(&[sip, nas_ims, ngap_other]);
        assert!(
            !edges.iter().any(|e| e.rule_id == "sip-pdu-ims-5qi1-vonr-exact"),
            "aucune arête VoNR EXACT sans 5QI=1 ; got {edges:?}"
        );
    }

    /// 2.21.79 — sans DNN=ims en NAS, aucune arête VoNR EXACT, même
    /// avec 5QI=1 (un dedicated flow sur un PDU internet n'est pas
    /// VoNR).
    #[test]
    fn sip_with_5qi1_but_non_ims_dnn_yields_no_vonr_exact_edge() {
        let sip = e(
            "sip-1",
            "IMS",
            "SIP",
            "INVITE",
            1,
            &[("sip_call_id", "call-vonr")],
            json!([]),
        );
        let nas_internet = e(
            "nas-internet",
            "N1",
            "NAS-5GSM",
            "PDUSessionEstablishmentRequest",
            2,
            &[("dnn", "internet")],
            json!([]),
        );
        let ngap_5qi1 = e(
            "ngap-5qi1",
            "N2",
            "NGAP",
            "PDUSessionResourceSetupRequest",
            3,
            &[],
            json!([
                {"name":"PduSessionResourceSetupRequestTransfer","value":"item_0_qfi_0=1,item_0_fiveqi_0=1"}
            ]),
        );
        let edges = correlate_cross_interface_evidence(&[sip, nas_internet, ngap_5qi1]);
        assert!(
            !edges.iter().any(|e| e.rule_id == "sip-pdu-ims-5qi1-vonr-exact"),
            "aucune arête VoNR EXACT sans DNN=ims ; got {edges:?}"
        );
    }
    /// 0.6.13 (POLARIS 2.21.127, ordre #9 7053229737) — la règle
    /// `sip-pfcp-ue-ipv4-pseudonym-match` sur des trames PFCP RÉELLES du
    /// dépôt (`datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N4.pcapng`, décodées
    /// par `oiran-decode`) et des messages SIP passés par le vrai
    /// `decoder-sip`.
    ///
    /// Le PFCP réel porte l'adresse de l'UE dans une IE nommée par son
    /// chemin (`Create PDR/PDI/UE IP Address`, valeur `ue_ip=…`), pas dans
    /// une IE nommée `ue_ip` : avant 0.6.13 la règle ne produisait aucune
    /// arête sur ces events.
    ///
    /// Attendu : un REGISTER sans SDP émis par l'UE et un INVITE avec SDP
    /// sont chacun reliés à l'établissement de la session PFCP ; un SIP
    /// d'une autre adresse ne l'est pas.
    #[test]
    fn sip_is_linked_to_the_real_pfcp_session_by_ue_address_2_21_127() {
        use plugin_runtime::ProtocolDecoder;
        let key = event_schema::PseudonymKey::from_bytes([7; 32]);
        let dataset = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N4.pcapng");
        let config = oiran_decode::DecodeConfig {
            probe_id: String::new(),
            input: dataset,
            capture_id: format!("sha256:{}", "a".repeat(64)),
            interface: "N4".into(),
            endpoints: Default::default(),
            stable_source_file: String::new(),
        };
        let mut normalized = Vec::new();
        oiran_decode::decode_capture_streaming(&config, &key, |event| {
            normalized.push(event);
            Ok(())
        })
        .unwrap();
        // Le pseudonyme d'adresse d'UE de la session, tel que le PFCP réel
        // le porte.
        let ue_ip_pseudonym = normalized
            .iter()
            .flat_map(|e| e.session_identifiers.iter())
            .find(|id| id.name == "ue_ip")
            .map(|id| id.value.clone())
            .expect("le jeu réel porte une IE UE IP Address");
        let carrier = normalized
            .iter()
            .find(|e| e.session_identifiers.iter().any(|id| id.name == "ue_ip"))
            .unwrap();
        assert!(carrier.message_name.contains("Session Establishment Request"));
        assert!(
            carrier
                .information_elements
                .iter()
                .all(|ie| ie.name != "ue_ip"),
            "le PFCP réel n'a pas d'IE nommée `ue_ip` : c'est ce que la règle supposait"
        );
        // L'adresse en clair n'est pas dans les events : on la retrouve en
        // essayant le pool d'adresses d'UE du lab (10.45 à 10.47 /16).
        let ue_address = (45u8..=47)
            .flat_map(|b| (0u8..=255).flat_map(move |c| (0u8..=255).map(move |d| [10, b, c, d])))
            .find(|octets| {
                event_schema::pseudonym_ip_octets(&key, octets).as_deref()
                    == Some(ue_ip_pseudonym.as_str())
            })
            .map(|o| format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]))
            .expect("adresse d'UE du jeu dans le pool du lab");
        let pcscf = "10.77.24.20";
        let packet_refs = [event_schema::PacketReference {
            rotation_index: None,
            original_segment_name: None,
            // Même répertoire de capture que le PFCP : même `capture_scope`.
            source_file: carrier.packet_references[0]
                .source_file
                .replace("N4.pcapng", "IMS.pcapng"),
            sctp_association: None,
            source_sha256: None,
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: None,
            sll2_protocol_type: None,
            sll2_reserved: None,
            sll2_interface_index: None,
            sll2_arphrd_type: None,
            sll2_packet_type: None,
            sll2_address_length: None,
            sll2_address: None,
            captured_length: 1,
            original_length: 1,
        }];
        let timestamp = carrier.timestamp.clone();
        let sip = |payload: &[u8], source: &str, destination: &str| {
            let reference = format!("sha256:{}", event_schema::sha256_hex(payload));
            let out = decoder_sip::SipDecoder.decode(&plugin_runtime::DecoderInput {
                capture_id: &config.capture_id,
                packet_references: &packet_refs,
                timestamp: &timestamp,
                interface: "IMS",
                source_endpoint: event_schema::Endpoint {
                    address: source.into(),
                    port: Some(5060),
                    network_function: None,
                },
                destination_endpoint: event_schema::Endpoint {
                    address: destination.into(),
                    port: Some(5060),
                    network_function: None,
                },
                payload,
                raw_payload_reference: &reference,
                pseudonym_key: &key,
            });
            out.events.into_iter().next().expect("un event SIP")
        };
        let register = sip(
            b"REGISTER sip:ims.example.invalid SIP/2.0\r\n\
Via: SIP/2.0/UDP ue.example.invalid:5060;branch=z9hG4bK-r\r\n\
From: <sip:alias-a@ims.example.invalid>;tag=r\r\n\
To: <sip:alias-a@ims.example.invalid>\r\n\
Call-ID: reg-2-21-127\r\n\
CSeq: 1 REGISTER\r\n\
Content-Length: 0\r\n\
\r\n",
            &ue_address,
            pcscf,
        );
        let invite_payload = format!(
            "INVITE sip:alias-b@ims.example.invalid SIP/2.0\r\n\
Via: SIP/2.0/UDP ue.example.invalid:5060;branch=z9hG4bK-i\r\n\
From: <sip:alias-a@ims.example.invalid>;tag=i\r\n\
To: <sip:alias-b@ims.example.invalid>\r\n\
Call-ID: inv-2-21-127\r\n\
CSeq: 1 INVITE\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 0\r\n\
\r\n\
v=0\r\n\
o=- 1 1 IN IP4 {ue_address}\r\n\
s=-\r\n\
c=IN IP4 {ue_address}\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n"
        );
        // INVITE vu depuis le P-CSCF vers l'UE d'un tiers : ni l'adresse du
        // paquet ni le SDP ne sont ceux de l'UE de la session.
        let foreign = sip(
            b"OPTIONS sip:alias-c@ims.example.invalid SIP/2.0\r\n\
Via: SIP/2.0/UDP other.example.invalid:5060;branch=z9hG4bK-o\r\n\
From: <sip:alias-c@ims.example.invalid>;tag=o\r\n\
To: <sip:alias-c@ims.example.invalid>\r\n\
Call-ID: opt-2-21-127\r\n\
CSeq: 1 OPTIONS\r\n\
Content-Length: 0\r\n\
\r\n",
            "10.47.255.254",
            pcscf,
        );
        let invite = sip(invite_payload.as_bytes(), &ue_address, pcscf);
        let sip_ids = [register.event_id.clone(), invite.event_id.clone(), foreign.event_id.clone()];
        let jsonl: String = normalized
            .iter()
            .chain([&register, &invite, &foreign])
            .map(|e| e.to_json())
            .collect::<Vec<_>>()
            .join("\n");
        let records = session_engine::load_jsonl(std::io::Cursor::new(jsonl.into_bytes())).unwrap();
        let edges = correlate_cross_interface_evidence(&records);
        let linked: Vec<&CorrelationEdge> = edges
            .iter()
            .filter(|e| e.rule_id == "sip-pfcp-ue-ipv4-pseudonym-match")
            .collect();
        let touches = |edge: &CorrelationEdge, id: &str| {
            edge.source_event_id == id || edge.target_event_id == id
        };
        assert_eq!(linked.len(), 2, "REGISTER et INVITE reliés, rien d'autre : {linked:?}");
        for edge in &linked {
            assert_eq!(edge.confidence, "EXACT");
            assert!(touches(edge, &carrier.event_id), "relié à l'établissement PFCP");
            assert!(!touches(edge, &sip_ids[2]), "le SIP d'une autre adresse n'est pas relié");
        }
        assert!(linked.iter().any(|e| touches(e, &sip_ids[0])), "REGISTER sans SDP relié");
        assert!(linked.iter().any(|e| touches(e, &sip_ids[1])), "INVITE avec SDP relié");
        // Le REGISTER est relié par l'adresse du paquet, l'INVITE par le SDP.
        let field = |id: &str| {
            linked
                .iter()
                .find(|e| touches(e, id))
                .and_then(|e| e.matching_identifiers.iter().find(|k| k.starts_with("sip_field=")).cloned())
        };
        assert_eq!(field(&sip_ids[0]).as_deref(), Some("sip_field=packet_source_ip_pseudonym"));
        assert_eq!(field(&sip_ids[1]).as_deref(), Some("sip_field=sdp.c_ue_ip_pseudonym"));
    }

    /// 0.6.13 — adresse d'UE réattribuée dans la capture : deux
    /// établissements PFCP portent le même pseudonyme → aucune arête
    /// (l'ambiguïté n'est pas tranchée). Une modification de la même
    /// session qui répète l'adresse ne crée pas d'ambiguïté.
    #[test]
    fn reused_ue_address_links_nothing_but_a_repeat_in_the_same_session_does_2_21_127() {
        let hash = "psn-ue-ip-reused";
        let sip = e("sip-1", "IMS", "SIP", "REGISTER", 1, &[],
            json!([{"name":"packet_source_ip_pseudonym","value":hash}]));
        let pfcp = |id: &str, name: &str, packet: u64| {
            e(id, "N4", "PFCP", name, packet, &[],
                json!([{"name":"Create PDR/PDI/UE IP Address","value":format!("ue_ip={hash},ue_ip_flags=0x06")}]))
        };
        let count = |events: &[EventRecord]| {
            correlate_cross_interface_evidence(events)
                .iter()
                .filter(|e| e.rule_id == "sip-pfcp-ue-ipv4-pseudonym-match")
                .count()
        };
        assert_eq!(
            count(&[sip.clone(), pfcp("p1", "PFCP Session Establishment Request", 2), pfcp("p2", "PFCP Session Modification Request", 3)]),
            1,
            "établissement + modification de la même adresse : une arête, vers l'établissement"
        );
        assert_eq!(
            count(&[sip.clone(), pfcp("p1", "PFCP Session Establishment Request", 2), pfcp("p3", "PFCP Session Establishment Request", 4)]),
            0,
            "deux établissements : ambigu, aucune arête"
        );
        assert_eq!(count(&[sip, pfcp("p4", "PFCP Session Modification Request", 5)]), 1);
    }
}
