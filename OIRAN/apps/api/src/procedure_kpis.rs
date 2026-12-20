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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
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
    /// 2.44.0 — PFCP Session Establishment (N4) : réponse acceptée (cause 1
    /// à 63, TS 29.244 §8.2.1) ou refusée ; appariement dans l'ordre.
    PfcpEstablishment,
    /// 2.44.0 — PFCP Session Modification (N4), même règle.
    PfcpModification,
    /// 2.44.0 — SIP REGISTER (une transaction Call-ID + CSeq) ; défi 401 /
    /// 407 hors dénominateur.
    ImsRegistration,
    /// 2.45.0 — Service Request EPS (`decoder-nas` sur le plan EPS) : la
    /// S1AP InitialContextSetupResponse le ferme en succès, le Service Reject
    /// EPS en échec.
    ServiceRequestLte,
    /// 2.46.0 — EMM Tracking Area Update : Accept en succès, Reject en échec.
    Tau,
    /// 2.46.0 — EMM Authentication : Response en succès, Failure ou Reject
    /// en échec.
    AuthenticationLte,
    /// 2.46.0 — GTPv2-C Create Session (S11) : réponse acceptée (cause 16 à
    /// 63, TS 29.274 Table 8.4-1) ou refusée (64 et plus).
    CreateSession,
    /// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5, LTE-008) — handover
    /// S1 : HandoverRequired ouvre, HandoverNotify réussit,
    /// HandoverPreparationFailure ou HandoverCancel échoue.
    /// 2.66.6 — et X2 : PathSwitchRequest ouvre, son Acknowledge réussit, sa
    /// Failure échoue.
    HandoverLte,
    /// 2.67.12 (lot X2-1, cœur OIRAN-POLARIS #14 7626289512) — préparation
    /// du handover X2 (TS 36.423 V17.4.0 §8.2.1) : le `HandoverRequest` X2AP
    /// ouvre, son `HandoverRequestAcknowledge` réussit, la
    /// `HandoverPreparationFailure` échoue.
    HandoverX2Preparation,
    /// 2.67.13 (lot X2-2 EN-DC, cœur OIRAN-POLARIS #14 7628065279) — ajout du
    /// SgNB (TS 36.423 V17.4.0 §8.7.4) : le `SgNBAdditionRequest` ouvre, son
    /// `Acknowledge` réussit, son `Reject` échoue. Un ajout sans clé S1 (PDCP
    /// au MeNB) n'est dans aucune session : il vient du registre hors session
    /// (`sgnb_addition_outside_session_attempt`).
    EndcSgnbAddition,
    /// 2.67.19 (lot Xn-1, cœur OIRAN-POLARIS #14 7637524716) — préparation
    /// du handover Xn (TS 38.423 V17.4.0 §8.2.1) : le `HandoverRequest` XnAP
    /// ouvre, son `HandoverRequestAcknowledge` réussit, la
    /// `HandoverPreparationFailure` échoue.
    HandoverXnPreparation,
    /// 2.59.0 (NR-010) — handover N2 (comme S1) et Xn (PathSwitchRequest,
    /// fermé par son Acknowledge ou sa Failure).
    HandoverNr,
    /// 2.64.0 (cœur OIRAN-POLARIS #14 7566121377) — NAS 5GMM Deregistration
    /// Request (UE ou réseau) ouvre, Deregistration Accept réussit ; pas de
    /// cas d'échec dans TS 24.501 (sans Accept : en attente).
    Deregistration,
    /// 2.64.0 — NAS EMM Detach Request ouvre, Detach Accept réussit (même
    /// règle).
    Detach,
    /// 2.67.4 (lot NGAP-2, cœur OIRAN-POLARIS #14 7619243151) — PDU Session
    /// Resource Modify, initiée par l'AMF (TS 38.413 V17.4.0 §8.2.3) : chaque
    /// PDU de l'IE 64 de la Request ouvre ; la Response la règle — en succès
    /// si elle est dans l'IE 65 (`…ModifyListModRes`), en échec si elle est
    /// dans l'IE 54 (`…FailedToModifyListModRes`) ou absente des deux.
    PduSessionModify,
    /// 2.67.4 — PDU Session Resource Modify Indication, demandée par le
    /// NG-RAN (§8.2.5) : chaque PDU de l'IE 63 ouvre ; le Confirm la règle —
    /// succès dans l'IE 62, échec dans l'IE 131 ou absente des deux.
    PduSessionModifyIndication,
    /// 2.67.5 (lot Paging, cœur OIRAN-POLARIS #14 7621435460, option (d1)) —
    /// Paging NGAP (TS 38.413 V17.4.0 §8.5.1) : le Paging rattaché à la
    /// session de l'UE (session-engine 0.5.52, par le jeton canonique de
    /// 5G-S-TMSI) ouvre ; l'`InitialUEMessage` qui suit dans la session le
    /// règle en succès. Un Paging sans réponse n'est dans aucune session : il
    /// entre en échec par le registre hors session de l'index
    /// (`paging_without_response_attempt`).
    Paging,
    /// 2.67.6 (lot NGAP-3) — `UEContextModificationRequest` ouvre ; `UEContextModificationResponse` réussit ; `UEContextModificationFailure` échoue
    /// (TS 38.413 V17.4.0 §8.3.4).
    UeContextModification,
    /// 2.67.6 (lot NGAP-3) — `UEContextSuspendRequest` ouvre ; `UEContextSuspendResponse` réussit ; `UEContextSuspendFailure` échoue
    /// (TS 38.413 V17.4.0 §8.3.7).
    UeContextSuspend,
    /// 2.67.6 (lot NGAP-3) — `UEContextResumeRequest` ouvre ; `UEContextResumeResponse` réussit ; `UEContextResumeFailure` échoue
    /// (TS 38.413 V17.4.0 §8.3.6).
    UeContextResume,
}

impl ProcedureKind {
    /// 2.64.0 — toutes les procédures du registre, dans l'ordre de
    /// `GET /sessions/available_procedures`.
    pub(crate) const ALL: [ProcedureKind; 29] = [
        ProcedureKind::Registration { initial: true },
        ProcedureKind::Registration { initial: false },
        ProcedureKind::ServiceRequest,
        ProcedureKind::Ics5g,
        ProcedureKind::PduSession,
        ProcedureKind::PduSessionModify,
        ProcedureKind::PduSessionModifyIndication,
        ProcedureKind::Paging,
        ProcedureKind::UeContextModification,
        ProcedureKind::UeContextSuspend,
        ProcedureKind::UeContextResume,
        ProcedureKind::HandoverNr,
        ProcedureKind::HandoverXnPreparation,
        ProcedureKind::Deregistration,
        ProcedureKind::Attach,
        ProcedureKind::ServiceRequestLte,
        ProcedureKind::IcsLte,
        ProcedureKind::ErabSetup,
        ProcedureKind::Tau,
        ProcedureKind::AuthenticationLte,
        ProcedureKind::CreateSession,
        ProcedureKind::HandoverLte,
        ProcedureKind::HandoverX2Preparation,
        ProcedureKind::EndcSgnbAddition,
        ProcedureKind::Detach,
        ProcedureKind::PfcpEstablishment,
        ProcedureKind::PfcpModification,
        ProcedureKind::ImsRegistration,
        ProcedureKind::Call,
    ];

    /// 2.64.0 (contrat cœur 7566091985) — libellé stable, en minuscules,
    /// celui que `/sessions/filter` attend dans `procedures[].name`.
    pub(crate) fn label(self) -> &'static str {
        match self {
            ProcedureKind::Registration { initial: true } => "registration-initial",
            ProcedureKind::Registration { initial: false } => "registration-other",
            ProcedureKind::ServiceRequest => "service-request",
            ProcedureKind::Ics5g => "ics-5g",
            ProcedureKind::PduSession => "pdu-session",
            ProcedureKind::Attach => "attach",
            ProcedureKind::IcsLte => "ics-lte",
            ProcedureKind::ErabSetup => "erab-setup",
            ProcedureKind::Call => "call",
            ProcedureKind::PfcpEstablishment => "pfcp-establishment",
            ProcedureKind::PfcpModification => "pfcp-modification",
            ProcedureKind::ImsRegistration => "ims-registration",
            ProcedureKind::ServiceRequestLte => "service-request-lte",
            ProcedureKind::Tau => "tau",
            ProcedureKind::AuthenticationLte => "authentication-lte",
            ProcedureKind::CreateSession => "create-session",
            ProcedureKind::HandoverLte => "handover-lte",
            ProcedureKind::HandoverX2Preparation => "handover-x2-preparation",
            ProcedureKind::EndcSgnbAddition => "endc-sgnb-addition",
            ProcedureKind::HandoverXnPreparation => "handover-xn-preparation",
            ProcedureKind::HandoverNr => "handover-nr",
            ProcedureKind::Deregistration => "deregistration",
            ProcedureKind::Detach => "detach",
            ProcedureKind::PduSessionModify => "pdu-session-modify",
            ProcedureKind::PduSessionModifyIndication => "pdu-session-modify-indication",
            ProcedureKind::Paging => "paging",
            ProcedureKind::UeContextModification => "ue-context-modification",
            ProcedureKind::UeContextSuspend => "ue-context-suspend",
            ProcedureKind::UeContextResume => "ue-context-resume",
        }
    }

    /// 2.64.0 — ancre de sa fiche dans `docs/polaris/procedures.md`.
    pub(crate) fn doc_anchor(self) -> &'static str {
        match self {
            ProcedureKind::Registration { .. } => "registration",
            other => other.label(),
        }
    }

    /// 2.64.0 — la procédure d'un libellé exact (minuscules).
    pub(crate) fn from_label(label: &str) -> Option<ProcedureKind> {
        ProcedureKind::ALL.into_iter().find(|kind| kind.label() == label)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Outcome {
    Success,
    Failure,
    /// Sans réponse observée : hors dénominateur.
    Pending,
    /// Hors dénominateur par règle (défi 401/407, abandon 487 après CANCEL).
    Excluded,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ProcedureAttempt {
    pub kind: ProcedureKind,
    pub request_ns: i128,
    pub outcome: Outcome,
    /// Réponse − requête, pour une tentative fermée en succès.
    pub setup_ns: Option<i128>,
    /// 2.45.0 — appel : statut SIP de la réponse finale.
    pub status: Option<u16>,
    /// 2.45.0 — appel : premier 180 Ringing (PDD).
    pub ringing_ns: Option<i128>,
    /// 2.45.0 — appel établi : instant du BYE (même Call-ID).
    pub ended_ns: Option<i128>,
    /// 2.46.0 — appel établi terminé : classe de la fin (`Reason` Q.850 du
    /// BYE ; normale sans `Reason`, aucune pour une cause hors table).
    pub end_class: Option<crate::release_class::ReleaseClass>,
    /// 2.66.2 (cœur OIRAN-POLARIS #14 7583673756 §2, écart 3) — le message
    /// qui a fermé la tentative (`registration-accept`, `ics-response`…) ;
    /// `None` tant qu'elle est en attente.
    pub closed_by: Option<&'static str>,
}

/// 2.67.5 (lot Paging, option (d1)) — un Paging sans réponse (session-engine
/// `PagingWithoutResponse`), hors de toute session : une tentative `Paging`
/// en échec, à l'instant du Paging, pour le registre hors session de l'index.
pub(crate) fn paging_without_response_attempt(at: i128) -> ProcedureAttempt {
    ProcedureAttempt {
        kind: ProcedureKind::Paging,
        request_ns: at,
        outcome: Outcome::Failure,
        setup_ns: None,
        status: None,
        ringing_ns: None,
        ended_ns: None,
        end_class: None,
        closed_by: Some("paging-without-response"),
    }
}

/// 2.67.13 (lot X2-2) — un ajout de SgNB hors session (session-engine
/// `SgnbAdditionOutsideSession`, PDCP au MeNB) : une tentative
/// `EndcSgnbAddition` réglée, à l'instant de la requête, pour le registre
/// hors session de l'index.
pub(crate) fn sgnb_addition_outside_session_attempt(at: i128, success: bool) -> ProcedureAttempt {
    ProcedureAttempt {
        kind: ProcedureKind::EndcSgnbAddition,
        request_ns: at,
        outcome: if success { Outcome::Success } else { Outcome::Failure },
        setup_ns: None,
        status: None,
        ringing_ns: None,
        ended_ns: None,
        end_class: None,
        closed_by: Some(if success { "sgnb-addition-ack" } else { "sgnb-addition-reject" }),
    }
}

/// 2.66.5 — forme relue d'un `ProcedureAttempt` (instantané de génération) :
/// `closed_by` arrive en `String` et redevient un libellé `&'static str`
/// (`generation_snapshot::static_label_of`).
#[derive(serde::Deserialize)]
struct ProcedureAttemptWire {
    kind: ProcedureKind,
    request_ns: i128,
    outcome: Outcome,
    setup_ns: Option<i128>,
    status: Option<u16>,
    ringing_ns: Option<i128>,
    ended_ns: Option<i128>,
    end_class: Option<crate::release_class::ReleaseClass>,
    closed_by: Option<String>,
}

impl<'de> serde::Deserialize<'de> for ProcedureAttempt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <ProcedureAttemptWire as serde::Deserialize>::deserialize(deserializer).map(Self::from)
    }
}

impl From<ProcedureAttemptWire> for ProcedureAttempt {
    fn from(wire: ProcedureAttemptWire) -> Self {
        Self {
            kind: wire.kind,
            request_ns: wire.request_ns,
            outcome: wire.outcome,
            setup_ns: wire.setup_ns,
            status: wire.status,
            ringing_ns: wire.ringing_ns,
            ended_ns: wire.ended_ns,
            end_class: wire.end_class,
            closed_by: wire.closed_by.map(crate::generation_snapshot::static_label_of),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Plane {
    FiveG,
    Lte,
    /// 2.45.0 — fins d'appel SIP (`release_class`, statut final ou BYE).
    Voice,
}

/// Une libération de bearer (PDU session ou E-RAB), rangée à son instant ;
/// `weight` = nombre de bearers libérés.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ReleaseRecord {
    pub plane: Plane,
    pub at_ns: i128,
    pub abnormal: bool,
    pub weight: u64,
    /// 2.45.0 — parmi `weight`, les PDU sessions IMS (un flux 5QI 1, 2 ou 5
    /// demandé, IE 74 ou 71) ; 0 en LTE (QCI non publié par `decoder-s1ap`).
    pub ims_weight: u64,
    /// 2.44.0 — la classe de libération (`release_class`) de la première
    /// cause classée du message qui libère ; `None` : aucune cause de la
    /// table (hors de tout taux de coupure).
    pub class: Option<crate::release_class::ReleaseClass>,
    /// 2.44.0 — (domaine, valeur publiée) de cette cause, sinon de la
    /// première cause du message : libérations par classe et cause.
    pub cause: Option<(String, String)>,
}

/// 2.44.0 — une libération lue dans `event` (classe et cause comprises).
fn release_record(
    event: &CallFlowEvent,
    plane: Plane,
    at: i128,
    weight: u64,
    ims_weight: u64,
) -> ReleaseRecord {
    let causes = crate::session_filters::extract_event_causes(event);
    let classified = causes.iter().find_map(|(domain, value, _)| {
        crate::release_class::classify(domain, value)
            .map(|class| (class, (domain.clone(), value.clone())))
    });
    let (class, cause) = match classified {
        Some((class, cause)) => (Some(class), Some(cause)),
        None => (
            None,
            causes
                .first()
                .map(|(domain, value, _)| (domain.clone(), value.clone())),
        ),
    };
    ReleaseRecord {
        plane,
        at_ns: at,
        // Une cause d'échec portée par CE message (domaine NGAP, S1AP ou
        // NAS ; les fins normales de 2.38.4 n'en sont pas) : 2.40.1 inchangé.
        abnormal: causes.iter().any(|(_, _, is_failure)| *is_failure),
        weight,
        ims_weight,
        class,
        cause,
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProcedureLedger {
    pub attempts: Vec<ProcedureAttempt>,
    pub releases: Vec<ReleaseRecord>,
    /// 2.47.0 — un enregistrement par flux N6 de la session.
    pub transport: Vec<TransportRecord>,
    /// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5, NR-011) — instants des
    /// messages NGAP dont la `Cause` de premier niveau est radioNetwork 36
    /// (`ims-voice-eps-fallback-or-rat-fallback-triggered`).
    pub eps_fallbacks: Vec<i128>,
    /// 2.59.0 (PLT-008) — events par (minute, protocole) : (décodés, total).
    /// Décodé = `decoding_status` « DECODED ».
    pub decoding: Vec<DecodeTally>,
    /// 2.59.0 (GLB-002) — pseudonymes d'abonné (IMSI, SUPI) de la session :
    /// IE `subscriber_pseudonym` et `imsi_pseudonym` (`psn-…`), jamais une
    /// identité en clair.
    pub subscribers: Vec<String>,
    /// 2.67.11 (KPI du lot 6, cœur OIRAN-POLARIS #14 7625408879 ordre 13) —
    /// messages NGAP d'erreur et de qualité, à leur instant : Error
    /// Indication (avec le côté émetteur), NAS Non Delivery Indication, NAS
    /// descendants (`DownlinkNASTransport`) et volumes du RAT secondaire
    /// (IE 142, un enregistrement par élément de la liste).
    #[serde(default)]
    pub ngap_quality: Vec<NgapQualityRecord>,
}

/// 2.67.11 — la nature d'un enregistrement `ngap_quality`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum NgapQualityKind {
    /// Error Indication émise par le NG-RAN (`RAN_TO_CORE`, `UPLINK`).
    ErrorIndicationRan,
    /// Error Indication émise par l'AMF (`CORE_TO_RAN`, `DOWNLINK`).
    ErrorIndicationAmf,
    /// Error Indication dont le sens publié est inconnu.
    ErrorIndicationUnknownSide,
    NasNonDelivery,
    DownlinkNas,
    /// Un élément de l'IE 142 : `rat`, `ul_octets`, `dl_octets`.
    SecondaryRat,
}

/// 2.67.11 — un message NGAP d'erreur ou de qualité.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NgapQualityRecord {
    pub at_ns: i128,
    pub kind: NgapQualityKind,
    pub rat: Option<String>,
    pub ul_octets: u64,
    pub dl_octets: u64,
}

/// 2.67.11 — les éléments de l'IE 142 publiés par `decoder-ngap` 0.15.0
/// (`item_<i>_rat_type`, `item_<i>_usage_ul_octets`,
/// `item_<i>_usage_dl_octets`) : (RAT, UL, DL) par élément qui porte un
/// rapport de session PDU.
pub(crate) fn secondary_rat_items(value: &str) -> Vec<(String, u64, u64)> {
    let mut items: BTreeMap<u64, (Option<String>, Option<u64>, Option<u64>)> = BTreeMap::new();
    for field in value.split(',') {
        let Some((key, value)) = field.split_once('=') else { continue };
        let Some(rest) = key.strip_prefix("item_") else { continue };
        let Some((index, name)) = rest.split_once('_') else { continue };
        let Ok(index) = index.parse::<u64>() else { continue };
        let item = items.entry(index).or_default();
        match name {
            "rat_type" => item.0 = Some(value.to_owned()),
            "usage_ul_octets" => item.1 = value.parse().ok(),
            "usage_dl_octets" => item.2 = value.parse().ok(),
            _ => {}
        }
    }
    items
        .into_values()
        .filter_map(|(rat, ul, dl)| Some((rat?, ul?, dl?)))
        .collect()
}

/// 2.59.0 (PLT-008) — les events d'un protocole dans une minute.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DecodeTally {
    pub minute_ns: i128,
    pub protocol: String,
    pub decoded: u32,
    pub total: u32,
}

/// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5, TRP-001) — le protocole
/// d'un flux N6 : QUIC = UDP vers le port 443 du serveur (heuristique de
/// port, comme `traffic_category`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum FlowProtocol {
    Tcp,
    Udp,
    Quic,
    /// 2.67.0 (doc 7.2.4) — ESP, protocole IP 50 (flux Vpn).
    Esp,
}

/// 2.59.0 (APP-001 à APP-010) — la catégorie d'usage d'un flux N6, lue sur
/// `app_category` (SNI TLS ou requête DNS, table versionnée de
/// `oiran-decode`) et `traffic_category` (port).
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum AppClass {
    Video,
    Messaging,
    Social,
    Web,
    Gaming,
    Infrastructure,
    Unclassified,
    /// 2.67.0 (cœur OIRAN-POLARIS #14 7583757263 §1) — APP-002 : voix et visio
    /// OTT (catégorie `VoiceVideo` d'`oiran-decode` 0.17.0 : SNI, STUN puis
    /// SRTP du même port UE, port 3478).
    VoiceVideo,
    /// 2.67.0 — APP-006 : téléchargement, mises à jour et stockage.
    Download,
    /// 2.67.0 — APP-008 : VPN (IKE 500 / 4500, OpenVPN 1194, WireGuard).
    Vpn,
}

impl AppClass {
    /// DNS et NTP (port) ou catégorie « System » : infrastructure. Une
    /// catégorie lue (Video, Messaging, Social, Web, Gaming ; 2.67.0 :
    /// VoiceVideo, Download, Vpn) l'emporte ; un SNI lu hors table (« Other »
    /// de source `sni` ; 2.67.0 : ou `quic_sni`) et HTTP en clair (TCP 80,
    /// 8080) sont du web ; le reste (TLS ou QUIC sans SNI lisible, autres
    /// ports) est non classé. Le flux DNS lui-même reste en infrastructure
    /// (port 53 d'abord), même quand son nom est classé.
    pub(crate) fn of(
        app_category: Option<&str>,
        source: Option<&str>,
        traffic_category: Option<&str>,
    ) -> Self {
        if matches!(traffic_category, Some("DNS" | "System (NTP)")) {
            return AppClass::Infrastructure;
        }
        match (app_category, source) {
            (Some("Video"), _) => AppClass::Video,
            (Some("Messaging"), _) => AppClass::Messaging,
            (Some("Social"), _) => AppClass::Social,
            (Some("Gaming"), _) => AppClass::Gaming,
            (Some("VoiceVideo"), _) => AppClass::VoiceVideo,
            (Some("Download"), _) => AppClass::Download,
            (Some("Vpn"), _) => AppClass::Vpn,
            (Some("System" | "Infrastructure"), _) => AppClass::Infrastructure,
            (Some("Web"), _) | (Some("Other"), Some("sni" | "quic_sni")) => AppClass::Web,
            _ if traffic_category == Some("Web") => AppClass::Web,
            _ => AppClass::Unclassified,
        }
    }
}

/// 2.59.0 (NR-011) — la Cause NGAP d'un repli EPS, telle qu'elle est publiée.
pub(crate) const EPS_FALLBACK_CAUSE: &str = "cause_category=radio_network,cause_value=36";
const MINUTE_NS: i128 = 60_000_000_000;

impl ProcedureLedger {
    /// Octets des vecteurs (borne basse, `estimated_bytes` de l'index).
    pub(crate) fn estimated_bytes(&self) -> u64 {
        (self.attempts.capacity() * std::mem::size_of::<ProcedureAttempt>()
            + self.releases.capacity() * std::mem::size_of::<ReleaseRecord>()
            + self.transport.capacity() * std::mem::size_of::<TransportRecord>()
            + self.eps_fallbacks.capacity() * std::mem::size_of::<i128>()
            + self
                .ngap_quality
                .iter()
                .map(|record| {
                    std::mem::size_of::<NgapQualityRecord>()
                        + record.rat.as_ref().map_or(0, String::capacity)
                })
                .sum::<usize>()
            + self
                .decoding
                .iter()
                .map(|tally| std::mem::size_of::<DecodeTally>() + tally.protocol.capacity())
                .sum::<usize>()
            + self
                .subscribers
                .iter()
                .map(|subscriber| std::mem::size_of::<String>() + subscriber.capacity())
                .sum::<usize>()) as u64
    }
}

/// 2.47.0 (cœur OIRAN-POLARIS #13 7428953841 §5) — la qualité de transport
/// d'un flux N6 (`oiran-decode` 0.15.0, event `N6-FLOW`), rangée au début
/// du flux. Des comptes et des durées seulement, jamais de domaine.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TransportRecord {
    pub at_ns: i128,
    /// Un flux TCP lu avec ses en-têtes.
    pub tcp: bool,
    /// Le SYN de l'UE a été vu ; `established` : SYN/ACK puis ACK aussi.
    pub syn: bool,
    pub established: bool,
    pub rtt_network_ns: Option<i128>,
    pub rtt_ue_ns: Option<i128>,
    pub data_segments: u64,
    pub retransmissions: u64,
    pub out_of_order: u64,
    pub zero_window: u64,
    pub rst: bool,
    pub tls_handshake_ns: Option<i128>,
    pub dns_queries: u64,
    pub dns_ok: u64,
    pub dns_answered: u64,
    pub dns_response_time_ns: i128,
    /// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — volume du flux :
    /// protocole, octets montants et descendants, durée active
    /// (`last_ns` − `first_ns`), catégorie d'usage.
    pub protocol: Option<FlowProtocol>,
    pub ul_bytes: u64,
    pub dl_bytes: u64,
    pub active_ns: i128,
    pub app: Option<AppClass>,
    /// 2.67.0-b (cœur OIRAN-POLARIS #14 7613887163 ; audit DEV 7614131924) —
    /// la méthode et la confiance publiées par `oiran-decode` 0.17.0
    /// (`classification_method`, `classification_confidence`) et la
    /// technologie de la session (`CallFlow::technology`). Un registre
    /// d'avant 2.67.0-b se relit sans elles (`None`), jamais inventées.
    /// Cœur 7614538135 : un octet chacun (enum `u8`, `Option` par niche),
    /// jamais une `String` — un `TransportRecord` par flux au lab.
    #[serde(default)]
    pub method: Option<FlowMethod>,
    #[serde(default)]
    pub confidence: Option<FlowConfidence>,
    #[serde(default)]
    pub technology: Option<FlowTechnology>,
}

/// 2.67.0-b — `classification_method` d'un flux (`oiran-decode` 0.17.0,
/// doc 7.2). Une valeur inconnue se lit `None`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum FlowMethod {
    Sni,
    QuicSni,
    Dns,
    Port,
    Heuristic,
}

impl FlowMethod {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "sni" => FlowMethod::Sni,
            "quic_sni" => FlowMethod::QuicSni,
            "dns" => FlowMethod::Dns,
            "port" => FlowMethod::Port,
            "heuristic" => FlowMethod::Heuristic,
            _ => return None,
        })
    }
}

/// 2.67.0-b — `classification_confidence` d'un flux (doc 7.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
#[serde(rename_all = "lowercase")]
pub enum FlowConfidence {
    High,
    Medium,
    Low,
}

impl FlowConfidence {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "high" => FlowConfidence::High,
            "medium" => FlowConfidence::Medium,
            "low" => FlowConfidence::Low,
            _ => return None,
        })
    }
}

/// 2.67.0-b — la technologie de la session (`CallFlow::technology`), telle
/// qu'elle est publiée (« 5G SA », « LTE », « 5G »). Une autre valeur se lit
/// `None`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum FlowTechnology {
    #[serde(rename = "5G SA")]
    FiveGSa,
    #[serde(rename = "LTE")]
    Lte,
    #[serde(rename = "5G")]
    FiveG,
}

impl FlowTechnology {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "5G SA" => FlowTechnology::FiveGSa,
            "LTE" => FlowTechnology::Lte,
            "5G" => FlowTechnology::FiveG,
            _ => return None,
        })
    }
}

impl ProcedureLedger {
    /// 2.67.0-b — la technologie de la session sur chaque flux du registre.
    pub(crate) fn with_technology(mut self, technology: &str) -> Self {
        let technology = FlowTechnology::parse(technology);
        for record in &mut self.transport {
            record.technology = technology;
        }
        self
    }
}

/// 2.47.0 — l'enregistrement d'un event `N6-FLOW`, ou `None` s'il ne porte
/// aucune mesure de transport (flux d'avant `oiran-decode` 0.15.0).
/// 2.59.0 — ni aucun volume : un flux qui porte `l4` (depuis 0.14.0) est
/// enregistré même sans mesure TCP ni DNS ; ses comptes de transport valent
/// 0 et sortent de tous les dénominateurs de TRP-002 à TRP-011.
fn transport_record(event: &CallFlowEvent, at: i128) -> Option<TransportRecord> {
    let number =
        |name: &str| ie_value(event, name).as_deref().and_then(|value| value.trim().parse::<i128>().ok());
    let count = |name: &str| {
        number(name)
            .and_then(|value| u64::try_from(value).ok())
            .unwrap_or(0)
    };
    let tcp = ie_value(event, "tcp_rst").as_deref().is_some();
    let dns = ie_value(event, "dns_queries").as_deref().is_some();
    let protocol = match (ie_value(event, "l4").as_deref(), ie_value(event, "server_port").as_deref()) {
        (Some("tcp"), _) => Some(FlowProtocol::Tcp),
        (Some("udp"), Some("443")) => Some(FlowProtocol::Quic),
        (Some("udp"), _) => Some(FlowProtocol::Udp),
        (Some("esp"), _) => Some(FlowProtocol::Esp),
        _ => None,
    };
    if !tcp && !dns && protocol.is_none() {
        return None;
    }
    let active_ns = match (number("first_ns"), number("last_ns")) {
        (Some(first), Some(last)) if last > first => last - first,
        _ => 0,
    };
    Some(TransportRecord {
        protocol,
        ul_bytes: count("ul_bytes"),
        dl_bytes: count("dl_bytes"),
        active_ns,
        app: protocol.map(|_| {
            AppClass::of(
                ie_value(event, "app_category").as_deref(),
                ie_value(event, "app_category_source").as_deref(),
                ie_value(event, "traffic_category").as_deref(),
            )
        }),
        at_ns: at,
        tcp,
        syn: count("tcp_syn") == 1,
        established: count("tcp_established") == 1,
        rtt_network_ns: number("tcp_rtt_network_ns"),
        rtt_ue_ns: number("tcp_rtt_ue_ns"),
        data_segments: count("tcp_data_segments"),
        retransmissions: count("tcp_retransmissions"),
        out_of_order: count("tcp_out_of_order"),
        zero_window: count("tcp_zero_window"),
        rst: count("tcp_rst") == 1,
        tls_handshake_ns: number("tls_handshake_ns"),
        dns_queries: count("dns_queries"),
        dns_ok: count("dns_ok"),
        dns_answered: count("dns_answered"),
        dns_response_time_ns: number("dns_response_time_ns").unwrap_or(0),
        method: ie_value(event, "classification_method").as_deref().and_then(FlowMethod::parse),
        confidence: ie_value(event, "classification_confidence").as_deref().and_then(FlowConfidence::parse),
        technology: None,
    })
}

/// Un paquet : `(capture_id, numéro du premier paquet)`.
fn packet_key(event: &CallFlowEvent) -> (String, u64) {
    let packet = event
        .packet_references
        .first()
        .map(|reference| reference.packet_number)
        .unwrap_or(0);
    (event.capture_id.clone(), packet)
}

/// 2.40.1 — un event du plan 5G : NAS 5GS, NGAP, ou porté par N2 ; jamais un
/// NAS EPS (`NAS-EPS-MM`, `NAS-EPS-SM`), quelle que soit l'interface.
fn is_5g_plane(event: &CallFlowEvent) -> bool {
    if event.protocol.starts_with("NAS-EPS") {
        return false;
    }
    event.protocol.starts_with("NAS-5G") || event.protocol == "NGAP" || event.interface == "N2"
}

fn has_part(event: &CallFlowEvent, name: &str) -> bool {
    event.message_name.split(" · ").any(|part| part == name)
}

/// 2.67.54 — les IE de premier niveau de l'arbre (relu par l'accesseur de
/// l'arbre compact) ; vide si l'arbre n'est pas une liste.
fn tree_items(event: &CallFlowEvent) -> std::vec::IntoIter<Value> {
    match event.decoded_ie_tree.value() {
        Value::Array(items) => items.into_iter(),
        _ => Vec::new().into_iter(),
    }
}

fn ie_value(event: &CallFlowEvent, name: &str) -> Option<String> {
    tree_items(event)
        .find(|ie| ie["name"] == name)
        .and_then(|ie| ie["value"].as_str().map(str::to_owned))
}

fn has_ie_id(event: &CallFlowEvent, id: u64) -> bool {
    tree_items(event).any(|ie| ie["id"].as_u64() == Some(id))
}

/// Les PDU Session ID d'une liste NGAP (`decoder-ngap`
/// `decode_pdu_session_list`) : `item_<i>_pdu_session_id=<n>` pour les IE 74 et
/// 75, modélisés élément par élément ; `pdu_session_id=<n>` (le premier
/// élément seulement) pour les IE 55, 71 et 72, non modélisés (déclaré).
/// 2.48.0 (CLAUDE1 OIRAN-POLARIS #13 7435817580) — l'issue d'un Service
/// Request 5G portée par un event NAS 5GMM : Service Accept en succès,
/// Service Reject en échec. `decoder-nas` avant 0.4.6 nommait 0x4d (Reject)
/// « Service Accept » et 0x4e (Accept) « Service Reject » : ses noms sont lus
/// inversés. Le parent NGAP au nom composé ne compte pas.
fn fiveg_service_outcome(event: &CallFlowEvent) -> Option<Outcome> {
    if !matches!(event.protocol.as_str(), "NAS-5GMM" | "NAS-5GS-MM") {
        return None;
    }
    let swapped = event.decoder_name == "decoder-nas"
        && crate::ie_tree::version_below(&event.decoder_version, (0, 4, 6));
    let (accept, reject) = if swapped {
        (Outcome::Failure, Outcome::Success)
    } else {
        (Outcome::Success, Outcome::Failure)
    };
    if has_part(event, "Service Accept") {
        Some(accept)
    } else if has_part(event, "Service Reject") {
        Some(reject)
    } else {
        None
    }
}

/// 2.51.0 — un échec d'authentification EMM (UE → réseau). `decoder-nas`
/// avant 0.6.0 nommait « Authentication Failure » le type 0x55, qui est
/// l'Identity Request (réseau → UE), et publiait le vrai Authentication
/// Failure (0x5c) en « Unknown EPS EMM message » (TS 24.301 Table 9.8.1).
/// L'index n'est pas patché à la lecture : un event NAS de `decoder-nas`
/// avant 0.6.0 ne compte pas, ni un porteur `downlinkNASTransport`.
fn is_eps_authentication_failure(event: &CallFlowEvent) -> bool {
    has_part(event, "Authentication Failure")
        && !has_part(event, "downlinkNASTransport")
        && !(event.decoder_name == "decoder-nas"
            && crate::ie_tree::version_below(&event.decoder_version, (0, 6, 0)))
}

/// 2.46.0 — le Service Request EPS court (en-tête de sécurité 12) : nommé
/// « EPS Service Request » et porteur de l'IE « EPS Service Request body »
/// (`decoder-nas`). Avant 0.4.5, le Service Reject (0x4e) était publié sous
/// le même nom, sans cette IE.
fn is_eps_service_request(event: &CallFlowEvent) -> bool {
    (has_short_service_request_body(event) && has_part(event, "EPS Service Request"))
        || (has_part(event, "Extended Service Request") && !is_5g_plane(event))
}

/// L'event NAS EMM lui-même (pas son parent S1AP au nom composé, qui ne
/// porte pas les IE NAS) porte-t-il le corps du Service Request court ?
fn has_short_service_request_body(event: &CallFlowEvent) -> bool {
    event.protocol == "NAS-EPS-MM"
        && tree_items(event).any(|ie| ie["name"] == "EPS Service Request body")
}

/// 2.46.0 — un Service Reject EPS : nommé ainsi (`decoder-nas` 0.4.5), ou
/// publié « EPS Service Request » sans le corps du Service Request court
/// (0x4e, `decoder-nas` 0.4.4 et avant).
fn is_eps_service_reject(event: &CallFlowEvent) -> bool {
    !is_5g_plane(event)
        && (has_part(event, "Service Reject")
            || (event.protocol == "NAS-EPS-MM"
                && has_part(event, "EPS Service Request")
                && !has_short_service_request_body(event)))
}

/// 2.46.0 — les E-RAB IMS demandés dans une liste S1AP (IE 24 ou 16) :
/// QCI 1, 2 ou 5 (`,qci=<n>`, `decoder-s1ap` 0.3.4).
fn ims_erab_count(event: &CallFlowEvent, ie_id: u64) -> u64 {
    tree_items(event)
        .filter(|ie| ie["id"].as_u64() == Some(ie_id))
        .filter_map(|ie| ie["value"].as_str().map(str::to_owned))
        .collect::<Vec<_>>()
        .iter()
        .flat_map(|value| value.split(';'))
        .filter(|item| {
            item.split(',')
                .any(|part| matches!(part.trim(), "qci=1" | "qci=2" | "qci=5"))
        })
        .count() as u64
}

/// 2.46.0 — l'issue d'une réponse GTPv2-C (`cause_value=<n>`).
fn gtpv2_outcome(event: &CallFlowEvent) -> Outcome {
    let cause = ie_value(event, "Cause").as_deref()
        .and_then(|value| value.trim().strip_prefix("cause_value="))
        .and_then(|value| value.parse::<u16>().ok());
    match cause {
        Some(16..=63) => Outcome::Success,
        Some(_) => Outcome::Failure,
        None => Outcome::Pending,
    }
}

/// 2.46.0 — la classe de la fin d'un appel établi par un BYE : la cause
/// Q.850 de l'IE `Reason` (`decoder-sip` 0.3.2) dans la table, sinon aucune ;
/// sans `Reason`, normale.
fn bye_class(event: &CallFlowEvent) -> Option<crate::release_class::ReleaseClass> {
    match ie_value(event, "Reason").as_deref() {
        None => Some(crate::release_class::ReleaseClass::Normal),
        Some(value) => value
            .split(',')
            .find_map(|part| part.trim().strip_prefix("cause="))
            .and_then(|cause| cause.parse::<u16>().ok())
            .and_then(|cause| crate::release_class::lookup("SIP", "q850", cause)),
    }
}

/// 2.45.0 — les PDU Session ID d'une liste NGAP (IE 74 ou 71) dont un flux
/// QoS demandé porte un 5QI IMS : 1 (voix), 2 (vidéo) ou 5 (signalisation
/// IMS), TS 23.501 Table 5.7.4-1 (`item_<i>_five_qi_<j>=<5QI>`).
fn ims_pdu_session_ids(event: &CallFlowEvent, ie_id: u64) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for ie in tree_items(event).filter(|ie| ie["id"].as_u64() == Some(ie_id)) {
        let Some(value) = ie["value"].as_str() else {
            continue;
        };
        let mut ids: BTreeMap<&str, &str> = BTreeMap::new();
        let mut ims: BTreeSet<&str> = BTreeSet::new();
        for part in value.split(',') {
            let Some((key, field)) = part.split_once('=') else {
                continue;
            };
            let Some(rest) = key.trim().strip_prefix("item_") else {
                continue;
            };
            let Some((item, name)) = rest.split_once('_') else {
                continue;
            };
            if name == "pdu_session_id" {
                ids.insert(item, field.trim());
            } else if name.starts_with("five_qi_") && matches!(field.trim(), "1" | "2" | "5") {
                ims.insert(item);
            }
        }
        for item in ims {
            if let Some(id) = ids.get(item) {
                out.insert((*id).to_owned());
            }
        }
    }
    out
}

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
    walk(&event.decoded_ie_tree.value())
}

/// 2.44.0 — l'issue d'une réponse PFCP : cause 1 à 63 acceptée (TS 29.244
/// §8.2.1, Table 8.2.1-1), 64 et plus refusée ; sans cause lisible, la
/// tentative reste en attente (hors dénominateur).
fn pfcp_outcome(event: &CallFlowEvent) -> Outcome {
    let cause = ie_value(event, "Cause").as_deref()
        .map(str::trim)
        .map(|value| value.strip_prefix("cause=").unwrap_or(value))
        .and_then(|value| value.parse::<u16>().ok());
    match cause {
        Some(1..=63) => Outcome::Success,
        Some(_) => Outcome::Failure,
        None => Outcome::Pending,
    }
}

/// SIP : `(Call-ID, numéro CSeq, méthode CSeq)`.
fn sip_transaction(event: &CallFlowEvent) -> Option<(String, String, String)> {
    let cseq = ie_value(event, "CSeq")?;
    let (number, method) = cseq.trim().split_once(' ')?;
    let call_id = ie_value(event, "sip_call_id").as_deref().unwrap_or("").to_owned();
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

/// 2.66.2 (écart 2) — un identifiant publié par le décodeur : l'identifiant
/// de session `name` (`source` = `session_identifiers`), sinon `name=<v>`
/// dans la valeur d'une IE de premier niveau.
fn identifier(event: &CallFlowEvent, name: &str) -> Option<String> {
    tree_items(event).find_map(|ie| {
        let value = ie["value"].as_str()?;
        if ie["name"] == name {
            return Some(value.trim().to_owned());
        }
        value
            .split(',')
            .find_map(|part| part.trim().strip_prefix(name)?.strip_prefix('='))
            .map(|found| found.trim().to_owned())
    })
}

/// 2.66.2 — la clé UE d'un message NGAP (`ran_ue_ngap_id`) ou S1AP
/// (`enb_ue_s1ap_id`), et celle d'un NAS qu'ils portent.
fn ue_key(event: &CallFlowEvent) -> Option<String> {
    identifier(event, "ran_ue_ngap_id")
        .map(|id| format!("ngap:{id}"))
        .or_else(|| identifier(event, "enb_ue_s1ap_id").map(|id| format!("s1ap:{id}")))
}

/// 2.66.2 — une tentative ouverte et sa clé d'appariement.
type Open = Vec<(usize, Option<String>)>;

/// 2.66.2 (écart 2) — retire de `list` la tentative qui répond à `key` et
/// satisfait `wanted` : la plus récente (`newest`) ou la plus ancienne. Deux
/// clés connues doivent être égales ; une clé absente d'un côté apparie comme
/// avant 2.66.2.
fn take_open(
    list: &mut Open,
    key: &Option<String>,
    newest: bool,
    wanted: impl Fn(usize) -> bool,
) -> Option<usize> {
    let matches = |(attempt, open_key): &(usize, Option<String>)| {
        wanted(*attempt)
            && match (open_key, key) {
                (Some(left), Some(right)) => left == right,
                _ => true,
            }
    };
    let position = if newest {
        list.iter().rposition(matches)
    } else {
        list.iter().position(matches)
    }?;
    Some(list.remove(position).0)
}

/// 2.66.2 (écart 3) — un verdict NAS explicite remplace la fermeture
/// provisoire par l'ICS Response d'une tentative de même nature et de même UE.
fn override_provisional(
    ledger: &mut ProcedureLedger,
    provisional: &mut Open,
    key: &Option<String>,
    wanted: impl Fn(&ProcedureKind) -> bool,
    outcome: Outcome,
    by: &'static str,
    at: i128,
) {
    let kinds: Vec<ProcedureKind> = ledger.attempts.iter().map(|attempt| attempt.kind).collect();
    if let Some(index) = take_open(provisional, key, true, |i| wanted(&kinds[i])) {
        let attempt = &mut ledger.attempts[index];
        attempt.outcome = Outcome::Pending;
        attempt.setup_ns = None;
        attempt.closed_by = None;
        close_attempt(ledger, index, outcome, at, by);
    }
}

/// Construit le registre d'une session. 2.66.2 (cœur OIRAN-POLARIS #14
/// 7583673756 §2, écart 1) — les events sont lus dans l'ordre canonique
/// `(capture_id, numéro du premier paquet)`, les égalités dans l'ordre du
/// callflow (parent avant enfant) ; `timestamp_ns` ne fait que dater. Un event
/// sans `timestamp_ns` lisible reste écarté (inchangé, déclaré).
pub(crate) fn build_ledger(events: &[CallFlowEvent]) -> ProcedureLedger {
    let mut order: Vec<((String, u64), usize, i128)> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            event
                .timestamp_ns
                .parse::<i128>()
                .ok()
                .map(|ns| (packet_key(event), index, ns))
        })
        .collect();
    order.sort();
    let mut ledger = ProcedureLedger::default();
    // 2.67.69 (point g) — préséance N6 : une session qui a des flux N6 ne
    // compte pas ses flux du tunnel N3 (mêmes flux vus deux fois) ; sans flux
    // N6 (sonde N3 seule), les flux N3 comptent. Ils restent dans le call flow.
    let session_has_n6_flows = events.iter().any(|event| event.protocol == "N6-FLOW" && event.interface != "N3");
    // Tentatives NAS ouvertes (Registration, Service Request) : la NGAP ICS
    // Response ferme la plus récente (relecture CLAUDE1 7415986198 §1).
    // 2.66.2 (écart 2) — chaque tentative ouverte garde sa clé UE ; (écart 3)
    // celles fermées par l'ICS Response restent remplaçables par un verdict
    // NAS explicite.
    let mut nas5g_open: Open = Vec::new();
    let mut nas_lte_open: Open = Vec::new();
    let mut nas5g_provisional: Open = Vec::new();
    let mut nas_lte_provisional: Open = Vec::new();
    // 2.64.0 — Deregistration (5GMM) et Detach (EMM), listes à part : l'ICS
    // Response ne ferme jamais ces tentatives.
    let mut deregistration_open: Vec<usize> = Vec::new();
    let mut detach_open: Vec<usize> = Vec::new();
    let mut ics5g_open: Open = Vec::new();
    let mut ics_lte_open: Open = Vec::new();
    let mut erab_open: Open = Vec::new();
    let mut pdu_open: BTreeMap<String, usize> = BTreeMap::new();
    let mut pdu_established: BTreeSet<String> = BTreeSet::new();
    // 2.45.0 — les PDU Session ID demandés avec un 5QI IMS.
    let mut pdu_ims: BTreeSet<String> = BTreeSet::new();
    // 2.46.0 — E-RAB IMS (QCI 1, 2, 5) : demandés par la procédure en cours,
    // établis.
    let mut lte_ims_requested: u64 = 0;
    let mut lte_ims_established: u64 = 0;
    let mut tau_open: Vec<usize> = Vec::new();
    let mut auth_lte_open: Vec<usize> = Vec::new();
    let mut create_session_open: Open = Vec::new();
    // 2.45.0 — appels établis (Call-ID → tentative), pour le BYE.
    let mut calls_answered: BTreeMap<String, usize> = BTreeMap::new();
    // Les ID demandés par l'ICS en cours (IE 71) et par la dernière PDU
    // Session Resource Setup (IE 74), et l'instant de la demande ICS.
    let mut ics5g_pdu_requested_at: Option<i128> = None;
    let mut ics5g_pdu_ids: BTreeSet<String> = BTreeSet::new();
    let mut setup_pdu_ids: BTreeSet<String> = BTreeSet::new();
    // 2.67.4 (lot NGAP-2) — modifications ouvertes, par ID de PDU.
    let mut modify_open: BTreeMap<String, usize> = BTreeMap::new();
    let mut modify_indication_open: BTreeMap<String, usize> = BTreeMap::new();
    // 2.67.5 (lot Paging) — Paging ouvert, réglé par l'InitialUEMessage suivant.
    let mut paging_open: Option<usize> = None;
    // 2.67.12 (lot X2-1) — préparation X2 ouverte.
    let mut x2_preparation_open: Option<usize> = None;
    // 2.67.13 (lot X2-2) — ajout de SgNB ouvert.
    let mut sgnb_addition_open: Option<usize> = None;
    // 2.67.19 (lot Xn-1) — préparation Xn ouverte.
    let mut xn_preparation_open: Option<usize> = None;
    // 2.67.6 (lot NGAP-3) — procédures du contexte UE ouvertes, par type.
    let mut ue_context_open: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut lte_established: u64 = 0;
    let mut release_requested = [false, false];
    let mut calls_open: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut registers_open: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut pfcp_open: [Open; 2] = [Vec::new(), Vec::new()];
    // Une même procédure NAS peut apparaître deux fois pour un paquet (nom
    // composé S1AP « procédure · NAS » et event NAS enfant) : une seule
    // tentative.
    let mut seen: HashSet<((String, u64), &'static str)> = HashSet::new();
    // 2.59.0 — handovers ouverts : [S1, N2/Xn] ; events par (minute,
    // protocole) ; pseudonymes d'abonné.
    let mut handover_open: [Vec<usize>; 2] = [Vec::new(), Vec::new()];
    let mut decoding: BTreeMap<(i128, String), (u32, u32)> = BTreeMap::new();
    let mut subscribers: BTreeSet<String> = BTreeSet::new();
    let mut first_time =
        |event: &CallFlowEvent, label: &'static str| seen.insert((packet_key(event), label));
    let mut registrations_by_packet: BTreeMap<(String, u64), usize> = BTreeMap::new();
    let open = |ledger: &mut ProcedureLedger, kind: ProcedureKind, at: i128| {
        ledger.attempts.push(ProcedureAttempt {
            kind,
            request_ns: at,
            outcome: Outcome::Pending,
            setup_ns: None,
            status: None,
            ringing_ns: None,
            ended_ns: None,
            end_class: None,
            closed_by: None,
        });
        ledger.attempts.len() - 1
    };
    let close = close_attempt;
    for (_, index, at) in order {
        let event = &events[index];
        let protocol = event.protocol.as_str();
        let key = ue_key(event);
        // --- NAS 5GMM ---------------------------------------------------
        if has_part(event, "Registration Request") {
            let initial = registration_is_initial(event);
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
                    nas5g_open.push((attempt, ue_key(event)));
                }
            }
        }
        // 2.40.1 (CLAUDE1 7416535572 §2) — `decoder-nas` nomme aussi le
        // Service Request / Reject EMM : seul le plan 5G ouvre ou ferme ici.
        if has_part(event, "Service Request") && is_5g_plane(event) && first_time(event, "service")
        {
            let attempt = open(&mut ledger, ProcedureKind::ServiceRequest, at);
            nas5g_open.push((attempt, key.clone()));
        }
        for (name, outcome, label) in [
            ("Registration Accept", Outcome::Success, "registration-accept"),
            ("Registration Reject", Outcome::Failure, "registration-reject"),
        ] {
            if has_part(event, name) && first_time(event, label) {
                let is_registration =
                    |kind: &ProcedureKind| matches!(kind, ProcedureKind::Registration { .. });
                let kinds: Vec<ProcedureKind> =
                    ledger.attempts.iter().map(|attempt| attempt.kind).collect();
                match take_open(&mut nas5g_open, &key, true, |i| is_registration(&kinds[i])) {
                    Some(attempt) => close(&mut ledger, attempt, outcome, at, label),
                    None => override_provisional(
                        &mut ledger,
                        &mut nas5g_provisional,
                        &key,
                        is_registration,
                        outcome,
                        label,
                        at,
                    ),
                }
            }
        }
        // 2.48.0 (CLAUDE1 OIRAN-POLARIS #13 7435817580) — l'issue d'un Service
        // Request 5G, lue sur l'event NAS-5GMM seul (avant `decoder-nas`
        // 0.4.6, Accept et Reject étaient inversés).
        if let Some(outcome) = fiveg_service_outcome(event) {
            if first_time(event, "service-outcome") {
                let label = if outcome == Outcome::Success {
                    "service-accept"
                } else {
                    "service-reject"
                };
                let is_service = |kind: &ProcedureKind| *kind == ProcedureKind::ServiceRequest;
                let kinds: Vec<ProcedureKind> =
                    ledger.attempts.iter().map(|attempt| attempt.kind).collect();
                match take_open(&mut nas5g_open, &key, true, |i| is_service(&kinds[i])) {
                    Some(attempt) => close(&mut ledger, attempt, outcome, at, label),
                    None => override_provisional(
                        &mut ledger,
                        &mut nas5g_provisional,
                        &key,
                        is_service,
                        outcome,
                        label,
                        at,
                    ),
                }
            }
        }
        // 2.64.0 (cœur 7566121377) — Deregistration 5GMM, UE ou réseau.
        if has_part(event, "Deregistration Request") && is_5g_plane(event) && first_time(event, "deregistration") {
            let attempt = open(&mut ledger, ProcedureKind::Deregistration, at);
            deregistration_open.push(attempt);
        }
        if has_part(event, "Deregistration Accept") && is_5g_plane(event) && first_time(event, "deregistration-accept") {
            if let Some(attempt) = deregistration_open.pop() {
                close(&mut ledger, attempt, Outcome::Success, at, "deregistration-accept");
            }
        }
        // --- NAS EMM ----------------------------------------------------
        // 2.64.0 — Detach EMM.
        if has_part(event, "Detach Request") && !is_5g_plane(event) && first_time(event, "detach") {
            let attempt = open(&mut ledger, ProcedureKind::Detach, at);
            detach_open.push(attempt);
        }
        if has_part(event, "Detach Accept") && !is_5g_plane(event) && first_time(event, "detach-accept") {
            if let Some(attempt) = detach_open.pop() {
                close(&mut ledger, attempt, Outcome::Success, at, "detach-accept");
            }
        }
        if has_part(event, "Attach Request") && first_time(event, "attach") {
            let attempt = open(&mut ledger, ProcedureKind::Attach, at);
            nas_lte_open.push((attempt, key.clone()));
        }
        // 2.45.0 — Service Request EPS (le plan 5G a sa propre tentative).
        // 2.46.0 (CLAUDE2 7429207322) — le Service Request EPS publié par
        // `decoder-nas` (« EPS Service Request » court, ou Extended).
        if is_eps_service_request(event) && first_time(event, "service-lte") {
            let attempt = open(&mut ledger, ProcedureKind::ServiceRequestLte, at);
            nas_lte_open.push((attempt, key.clone()));
        }
        // 2.66.2 (écart 4) — l'Attach Reject ne ferme qu'un Attach ; le
        // Service Reject EPS, qu'un Service Request EPS (même UE).
        for (rejected, wanted, label) in [
            (
                is_eps_service_reject(event),
                ProcedureKind::ServiceRequestLte,
                "service-reject-lte",
            ),
            (
                has_part(event, "Attach Reject"),
                ProcedureKind::Attach,
                "attach-reject",
            ),
        ] {
            if rejected && first_time(event, label) {
                let kinds: Vec<ProcedureKind> =
                    ledger.attempts.iter().map(|attempt| attempt.kind).collect();
                match take_open(&mut nas_lte_open, &key, true, |i| kinds[i] == wanted) {
                    Some(attempt) => close(&mut ledger, attempt, Outcome::Failure, at, label),
                    None => override_provisional(
                        &mut ledger,
                        &mut nas_lte_provisional,
                        &key,
                        |kind| *kind == wanted,
                        Outcome::Failure,
                        label,
                        at,
                    ),
                }
            }
        }
        // 2.46.0 — TAU et authentification EMM (en clair : un Accept chiffré
        // laisse la tentative en attente, hors dénominateur).
        if !is_5g_plane(event) {
            if has_part(event, "Tracking Area Update Request") && first_time(event, "tau") {
                let attempt = open(&mut ledger, ProcedureKind::Tau, at);
                tau_open.push(attempt);
            }
            for (name, outcome, label) in [
                (
                    "Tracking Area Update Accept",
                    Outcome::Success,
                    "tau-accept",
                ),
                (
                    "Tracking Area Update Reject",
                    Outcome::Failure,
                    "tau-reject",
                ),
            ] {
                if has_part(event, name) && first_time(event, label) {
                    if let Some(attempt) = tau_open.pop() {
                        close(&mut ledger, attempt, outcome, at, label);
                    }
                }
            }
            if has_part(event, "Authentication Request") && first_time(event, "auth-lte") {
                let attempt = open(&mut ledger, ProcedureKind::AuthenticationLte, at);
                auth_lte_open.push(attempt);
            }
            // 2.51.0 — l'Authentication Failure lu par
            // `is_eps_authentication_failure` (décodeurs avant 0.6.0).
            for (closing, outcome, label) in [
                (
                    has_part(event, "Authentication Response"),
                    Outcome::Success,
                    "auth-lte-response",
                ),
                (
                    is_eps_authentication_failure(event),
                    Outcome::Failure,
                    "auth-lte-failure",
                ),
                (
                    has_part(event, "Authentication Reject"),
                    Outcome::Failure,
                    "auth-lte-reject",
                ),
            ] {
                if closing && first_time(event, label) {
                    if let Some(attempt) = auth_lte_open.pop() {
                        close(&mut ledger, attempt, outcome, at, label);
                    }
                }
            }
        }
        // --- GTPv2-C (2.46.0) ----------------------------------------------
        if protocol == "GTPv2-C" {
            // 2.66.2 (écart 2) — appariement sur la séquence GTPv2-C.
            let sequence = identifier(event, "gtpv2c_sequence");
            if has_part(event, "CreateSessionRequest") {
                let attempt = open(&mut ledger, ProcedureKind::CreateSession, at);
                create_session_open.push((attempt, sequence.clone()));
            }
            if has_part(event, "CreateSessionResponse") {
                if let Some(attempt) = take_open(&mut create_session_open, &sequence, false, |_| true) {
                    close(&mut ledger, attempt, gtpv2_outcome(event), at, "create-session-response");
                }
            }
        }
        // --- X2AP (2.67.12, lot X2-1) ----------------------------------
        // Préparation du handover X2 : la requête
        // X2AP ouvre, l'Acknowledge réussit, la Preparation Failure échoue.
        if protocol == "X2AP" {
            match event.message_name.as_str() {
                "HandoverRequest" => {
                    x2_preparation_open = Some(open(&mut ledger, ProcedureKind::HandoverX2Preparation, at));
                }
                // 2.67.13 (lot X2-2) — ajout du SgNB.
                "SgNBAdditionRequest" => {
                    sgnb_addition_open = Some(open(&mut ledger, ProcedureKind::EndcSgnbAddition, at));
                }
                "SgNBAdditionRequestAcknowledge" | "SgNBAdditionRequestReject" => {
                    if let Some(attempt) = sgnb_addition_open.take() {
                        let (outcome, label) = if event.message_name == "SgNBAdditionRequestAcknowledge" {
                            (Outcome::Success, "sgnb-addition-ack")
                        } else {
                            (Outcome::Failure, "sgnb-addition-reject")
                        };
                        close_attempt(&mut ledger, attempt, outcome, at, label);
                    }
                }
                "HandoverRequestAcknowledge" | "HandoverPreparationFailure" => {
                    if let Some(attempt) = x2_preparation_open.take() {
                        let (outcome, label) = if event.message_name == "HandoverRequestAcknowledge" {
                            (Outcome::Success, "x2-handover-ack")
                        } else {
                            (Outcome::Failure, "x2-handover-preparation-failure")
                        };
                        close_attempt(&mut ledger, attempt, outcome, at, label);
                    }
                }
                _ => {}
            }
        }
        // --- XnAP (2.67.19, lot Xn-1) ----------------------------------
        if protocol == "XnAP" {
            match event.message_name.as_str() {
                "HandoverRequest" => {
                    xn_preparation_open = Some(open(&mut ledger, ProcedureKind::HandoverXnPreparation, at));
                }
                "HandoverRequestAcknowledge" | "HandoverPreparationFailure" => {
                    if let Some(attempt) = xn_preparation_open.take() {
                        let (outcome, label) = if event.message_name == "HandoverRequestAcknowledge" {
                            (Outcome::Success, "xn-handover-ack")
                        } else {
                            (Outcome::Failure, "xn-handover-preparation-failure")
                        };
                        close_attempt(&mut ledger, attempt, outcome, at, label);
                    }
                }
                _ => {}
            }
        }
        // --- NGAP -------------------------------------------------------
        if protocol == "NGAP" {
            if has_part(event, "InitialContextSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::Ics5g, at);
                ics5g_open.push((attempt, key.clone()));
                // CLAUDE1 7416075379 — les PDU rétablies dans l'ICS (IE 71).
                ics5g_pdu_requested_at = Some(at);
                ics5g_pdu_ids = pdu_session_ids(event, 71);
                pdu_ims.extend(ims_pdu_session_ids(event, 71));
                for id in &ics5g_pdu_ids {
                    let attempt = open(&mut ledger, ProcedureKind::PduSession, at);
                    pdu_open.insert(id.clone(), attempt);
                }
            }
            if has_part(event, "InitialContextSetupResponse") {
                if let Some(attempt) = take_open(&mut ics5g_open, &key, false, |_| true) {
                    close(&mut ledger, attempt, Outcome::Success, at, "ics-response");
                }
                // Le fermant partagé ferme la tentative NAS la plus récente du
                // même UE ; 2.66.2 (écart 3) — fermeture provisoire.
                if let Some(attempt) = take_open(&mut nas5g_open, &key, true, |_| true) {
                    close(&mut ledger, attempt, Outcome::Success, at, "ics-response");
                    nas5g_provisional.push((attempt, key.clone()));
                }
                // PDU de l'ICS : succès = IE 72, échecs = IE 55 (nommée) ;
                // un ID vu dans la réponse sans l'être dans l'IE 71 (premier
                // élément seulement) ouvre sa tentative à l'instant de la
                // demande.
                let succeeded = pdu_session_ids(event, 72);
                let failed = pdu_session_ids(event, 55);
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
                    "ics-response",
                );
            }
            if has_part(event, "InitialContextSetupFailure") && !ics5g_open.is_empty() {
                let attempt = take_open(&mut ics5g_open, &key, false, |_| true);
                if let Some(attempt) = attempt {
                    close(&mut ledger, attempt, Outcome::Failure, at, "ics-failure");
                }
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
                    "ics-failure",
                );
            }
            // 2.67.6 (lot NGAP-3) — contexte UE : la requête ouvre, la réponse
            // réussit, l'échec échoue (une procédure ouverte par type).
            if protocol == "NGAP" {
                for (request, success, failure, kind, label) in [
                ("UEContextModificationRequest", "UEContextModificationResponse", "UEContextModificationFailure", ProcedureKind::UeContextModification, "ue-context-modification"),
                ("UEContextSuspendRequest", "UEContextSuspendResponse", "UEContextSuspendFailure", ProcedureKind::UeContextSuspend, "ue-context-suspend"),
                ("UEContextResumeRequest", "UEContextResumeResponse", "UEContextResumeFailure", ProcedureKind::UeContextResume, "ue-context-resume"),
                ] {
                    if event.message_name == request {
                        ue_context_open.insert(label, open(&mut ledger, kind, at));
                    } else if event.message_name == success || event.message_name == failure {
                        if let Some(attempt) = ue_context_open.remove(label) {
                            let outcome = if event.message_name == success { Outcome::Success } else { Outcome::Failure };
                            close_attempt(&mut ledger, attempt, outcome, at, label);
                        }
                    }
                }
            }
            // 2.67.5 (lot Paging) — le Paging de la session ouvre ; le premier
            // InitialUEMessage qui le suit (ordre canonique) le règle.
            if protocol == "NGAP" && event.message_name == "Paging" {
                paging_open = Some(open(&mut ledger, ProcedureKind::Paging, at));
            }
            if has_part(event, "InitialUEMessage") {
                if let Some(attempt) = paging_open.take() {
                    close_attempt(&mut ledger, attempt, Outcome::Success, at, "initial-ue-message");
                }
            }
            // 2.67.4 (lot NGAP-2) — modification de session PDU (26 : AMF,
            // 27 : NG-RAN). Une réponse règle les ID ouverts : succès dans sa
            // liste de succès, échec dans sa liste d'échecs ou absent.
            for (request, response, requested_ie, ok_ie, ko_ie, kind, open_map, by) in [
                (
                    "PDUSessionResourceModifyRequest",
                    "PDUSessionResourceModifyResponse",
                    64,
                    65,
                    54,
                    ProcedureKind::PduSessionModify,
                    &mut modify_open,
                    "pdu-session-resource-modify-response",
                ),
                (
                    "PDUSessionResourceModifyIndication",
                    "PDUSessionResourceModifyConfirm",
                    63,
                    62,
                    131,
                    ProcedureKind::PduSessionModifyIndication,
                    &mut modify_indication_open,
                    "pdu-session-resource-modify-confirm",
                ),
            ] {
                if has_part(event, request) {
                    for id in pdu_session_ids(event, requested_ie) {
                        let attempt = open(&mut ledger, kind, at);
                        open_map.insert(id, attempt);
                    }
                }
                if has_part(event, response) {
                    let succeeded = pdu_session_ids(event, ok_ie);
                    let _failed = pdu_session_ids(event, ko_ie);
                    for (id, attempt) in std::mem::take(open_map) {
                        let outcome = if succeeded.contains(&id) { Outcome::Success } else { Outcome::Failure };
                        close_attempt(&mut ledger, attempt, outcome, at, by);
                    }
                }
            }
            if has_part(event, "PDUSessionResourceSetupRequest") {
                setup_pdu_ids = pdu_session_ids(event, 74);
                pdu_ims.extend(ims_pdu_session_ids(event, 74));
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
                    "pdu-session-resource-setup-response",
                );
            }
            // 2.66.2 (cœur OIRAN-POLARIS #14 7583673756 §2, écart 8) — la
            // Release Command retire les ID de son IE 79
            // (`PDUSessionResourceToReleaseListRelCmd`, `decoder-ngap`
            // `item_<i>_pdu_session_id`) ; poids = ID établis retirés, au
            // moins 1. Sans IE 79 lisible : un ID établi quelconque, poids 1
            // (règle d'avant, déclarée par CLAUDE1 7416535572 §3).
            if has_part(event, "PDUSessionResourceReleaseCommand") {
                let listed = pdu_session_ids(event, 79);
                let released: Vec<String> = if listed.is_empty() {
                    pdu_established.iter().next().cloned().into_iter().collect()
                } else {
                    listed
                        .iter()
                        .filter(|id| pdu_established.contains(*id))
                        .cloned()
                        .collect()
                };
                let ims = released.iter().filter(|id| pdu_ims.contains(*id)).count() as u64;
                let weight = (released.len() as u64).max(1);
                ledger
                    .releases
                    .push(release_record(event, Plane::FiveG, at, weight, ims));
                for id in &released {
                    pdu_established.remove(id);
                }
            }
            if release_context(
                event,
                at,
                Plane::FiveG,
                &mut release_requested[0],
                pdu_established.len() as u64,
                pdu_established.intersection(&pdu_ims).count() as u64,
                &mut ledger,
            ) {
                pdu_established.clear();
            }
        }
        // --- S1AP -------------------------------------------------------
        if protocol == "S1AP" {
            if has_part(event, "InitialContextSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::IcsLte, at);
                ics_lte_open.push((attempt, key.clone()));
                lte_ims_requested = ims_erab_count(event, 24);
            }
            if has_part(event, "InitialContextSetupResponse") {
                if let Some(attempt) = take_open(&mut ics_lte_open, &key, false, |_| true) {
                    close(&mut ledger, attempt, Outcome::Success, at, "ics-response");
                    lte_established += 1;
                    lte_ims_established += std::mem::take(&mut lte_ims_requested);
                }
                // 2.66.2 (écarts 2 et 3) — même UE, fermeture provisoire.
                if let Some(attempt) = take_open(&mut nas_lte_open, &key, true, |_| true) {
                    close(&mut ledger, attempt, Outcome::Success, at, "ics-response");
                    nas_lte_provisional.push((attempt, key.clone()));
                }
            }
            if has_part(event, "InitialContextSetupFailure") {
                if let Some(attempt) = take_open(&mut ics_lte_open, &key, false, |_| true) {
                    close(&mut ledger, attempt, Outcome::Failure, at, "ics-failure");
                }
            }
            if has_part(event, "E-RABSetupRequest") {
                let attempt = open(&mut ledger, ProcedureKind::ErabSetup, at);
                erab_open.push((attempt, key.clone()));
                lte_ims_requested = ims_erab_count(event, 16);
            }
            // 2.66.2 (écart 5) — échec si la réponse porte l'IE 29
            // (`E-RABFailedToSetupListBearerSURes`, `decoder-s1ap` 0.7.0) sans
            // aucun E-RAB établi (IE 28) ; un établissement partiel réussit.
            if has_part(event, "E-RABSetupResponse") {
                if let Some(attempt) = take_open(&mut erab_open, &key, false, |_| true) {
                    let failed = has_ie_id(event, 29) && !has_ie_id(event, 28);
                    if failed {
                        close(&mut ledger, attempt, Outcome::Failure, at, "erab-setup-response");
                        lte_ims_requested = 0;
                    } else {
                        close(&mut ledger, attempt, Outcome::Success, at, "erab-setup-response");
                        lte_established += 1;
                        lte_ims_established += std::mem::take(&mut lte_ims_requested);
                    }
                }
            }
            if has_part(event, "E-RABReleaseIndication") {
                ledger
                    .releases
                    .push(release_record(event, Plane::Lte, at, 1, 0));
                lte_established = lte_established.saturating_sub(1);
            }
            if release_context(
                event,
                at,
                Plane::Lte,
                &mut release_requested[1],
                lte_established,
                lte_ims_established.min(lte_established),
                &mut ledger,
            ) {
                lte_established = 0;
                lte_ims_established = 0;
            }
        }
        // --- 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) ---------------
        // PLT-008 : chaque event compte dans sa minute et son protocole.
        let tally = decoding
            .entry((at - at.rem_euclid(MINUTE_NS), event.protocol.clone()))
            .or_default();
        tally.1 = tally.1.saturating_add(1);
        if event.decoding_status == "DECODED" {
            tally.0 = tally.0.saturating_add(1);
        }
        // GLB-002 : pseudonymes d'abonné de premier niveau.
        for ie in tree_items(event) {
            if matches!(
                ie["name"].as_str(),
                Some("subscriber_pseudonym" | "imsi_pseudonym")
            ) {
                if let Some(value) = ie["value"]
                    .as_str()
                    .filter(|value| value.starts_with("psn-"))
                {
                    subscribers.insert(value.to_owned());
                }
            }
        }
        // LTE-008 (S1) et NR-010 (N2, Xn) : handovers vus côté source.
        if matches!(protocol, "S1AP" | "NGAP") {
            let nr = protocol == "NGAP";
            let kind = if nr {
                ProcedureKind::HandoverNr
            } else {
                ProcedureKind::HandoverLte
            };
            // 2.66.6 (cœur OIRAN-POLARIS #14 7609646386 ordre 9) — le HO X2
            // LTE (PathSwitchRequest, fermé par son Acknowledge ou sa
            // Failure) est compté comme Xn en NR : depuis session-engine
            // 0.5.45, source et cible sont une seule session.
            let opens =
                has_part(event, "HandoverRequired") || has_part(event, "PathSwitchRequest");
            if opens && first_time(event, "handover") {
                let attempt = open(&mut ledger, kind, at);
                handover_open[usize::from(nr)].push(attempt);
            }
            for (name, outcome, _xn, label) in [
                ("HandoverNotify", Outcome::Success, false, "handover-notify"),
                (
                    "HandoverPreparationFailure",
                    Outcome::Failure,
                    false,
                    "handover-preparation-failure",
                ),
                ("HandoverCancel", Outcome::Failure, false, "handover-cancel"),
                (
                    "PathSwitchRequestAcknowledge",
                    Outcome::Success,
                    true,
                    "path-switch-ack",
                ),
                (
                    "PathSwitchRequestFailure",
                    Outcome::Failure,
                    true,
                    "path-switch-failure",
                ),
            ] {
                if has_part(event, name) && first_time(event, label) {
                    if let Some(attempt) = handover_open[usize::from(nr)].pop() {
                        close(&mut ledger, attempt, outcome, at, label);
                    }
                }
            }
            // 2.67.11 (KPI du lot 6, NR-024 à NR-027) — erreurs et qualité.
            if nr {
                let side = match event.direction.as_str() {
                    "RAN_TO_CORE" | "UPLINK" => NgapQualityKind::ErrorIndicationRan,
                    "CORE_TO_RAN" | "DOWNLINK" => NgapQualityKind::ErrorIndicationAmf,
                    _ => NgapQualityKind::ErrorIndicationUnknownSide,
                };
                let record = |kind| NgapQualityRecord { at_ns: at, kind, rat: None, ul_octets: 0, dl_octets: 0 };
                if has_part(event, "ErrorIndication") && first_time(event, "error-indication") {
                    ledger.ngap_quality.push(record(side));
                }
                if has_part(event, "NASNonDeliveryIndication") && first_time(event, "nas-non-delivery") {
                    ledger.ngap_quality.push(record(NgapQualityKind::NasNonDelivery));
                }
                if has_part(event, "DownlinkNASTransport") && first_time(event, "downlink-nas") {
                    ledger.ngap_quality.push(record(NgapQualityKind::DownlinkNas));
                }
                if has_part(event, "SecondaryRATDataUsageReport") && first_time(event, "secondary-rat") {
                    let value = tree_items(event)
                        .find(|ie| ie["id"].as_u64() == Some(142))
                        .and_then(|ie| ie["value"].as_str().map(str::to_owned))
                        .unwrap_or_default();
                    for (rat, ul_octets, dl_octets) in secondary_rat_items(&value) {
                        ledger.ngap_quality.push(NgapQualityRecord {
                            at_ns: at,
                            kind: NgapQualityKind::SecondaryRat,
                            rat: Some(rat),
                            ul_octets,
                            dl_octets,
                        });
                    }
                }
            }
            // NR-011 : repli EPS demandé par le gNB (Cause de premier niveau).
            if nr
                && ie_value(event, "Cause").as_deref() == Some(EPS_FALLBACK_CAUSE)
                && first_time(event, "eps-fallback")
            {
                ledger.eps_fallbacks.push(at);
            }
        }
        // --- N6 (2.47.0) ------------------------------------------------------
        if protocol == "N6-FLOW" && !(session_has_n6_flows && event.interface == "N3") {
            if let Some(record) = transport_record(event, at) {
                ledger.transport.push(record);
            }
        }
        // --- PFCP (2.44.0) -------------------------------------------------
        if protocol == "PFCP" {
            // 2.66.2 (écart 2) — appariement sur la séquence PFCP.
            let sequence = identifier(event, "pfcp_sequence");
            for (slot, kind, request, response, label) in [
                (
                    0,
                    ProcedureKind::PfcpEstablishment,
                    "PFCP Session Establishment Request",
                    "PFCP Session Establishment Response",
                    "pfcp-establishment-response",
                ),
                (
                    1,
                    ProcedureKind::PfcpModification,
                    "PFCP Session Modification Request",
                    "PFCP Session Modification Response",
                    "pfcp-modification-response",
                ),
            ] {
                if has_part(event, request) {
                    let attempt = open(&mut ledger, kind, at);
                    pfcp_open[slot].push((attempt, sequence.clone()));
                }
                if has_part(event, response) {
                    if let Some(attempt) = take_open(&mut pfcp_open[slot], &sequence, false, |_| true) {
                        close(&mut ledger, attempt, pfcp_outcome(event), at, label);
                    }
                }
            }
        }
        // --- SIP --------------------------------------------------------
        if protocol == "SIP" {
            // 2.44.0 — REGISTER : 2xx succès, 401 / 407 défi (hors
            // dénominateur), toute autre réponse finale échec.
            if let Some((call_id, number, method)) = sip_transaction(event) {
                if method == "REGISTER" {
                    let key = (call_id.clone(), number.clone());
                    if event.message_name == "REGISTER" {
                        if !registers_open.contains_key(&key) {
                            let attempt = open(&mut ledger, ProcedureKind::ImsRegistration, at);
                            registers_open.insert(key, attempt);
                        }
                    } else if let Some(status) = sip_status(event).filter(|status| *status >= 200) {
                        if let Some(attempt) = registers_open.remove(&key) {
                            let outcome = match status {
                                200..=299 => Outcome::Success,
                                401 | 407 => Outcome::Excluded,
                                _ => Outcome::Failure,
                            };
                            close(&mut ledger, attempt, outcome, at, "sip-register-response");
                        }
                    }
                }
            }
            // 2.45.0 — BYE d'un appel établi : fin normale (l'en-tête Reason,
            // Q.850, n'est pas publié par `decoder-sip`).
            if event.message_name == "BYE" {
                if let Some((call_id, _, _)) = sip_transaction(event) {
                    if let Some(attempt) = calls_answered.remove(&call_id) {
                        // 2.46.0 — la classe lue dans `Reason` (Q.850).
                        let class = bye_class(event);
                        ledger.attempts[attempt].ended_ns = Some(at);
                        ledger.attempts[attempt].end_class = class;
                        if let Some(class) = class {
                            let cause = ie_value(event, "Reason").as_deref().unwrap_or("BYE").to_owned();
                            ledger.releases.push(voice_end(at, class, cause));
                        }
                    }
                }
            }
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
                        // 2.45.0 — le premier 180 Ringing (PDD).
                        if status == 180 {
                            if let Some(&attempt) =
                                calls_open.get(&(call_id.clone(), number.clone()))
                            {
                                let attempt = &mut ledger.attempts[attempt];
                                if attempt.ringing_ns.is_none() {
                                    attempt.ringing_ns = Some(at);
                                }
                            }
                        }
                        if status >= 200 {
                            if let Some(attempt) = calls_open.remove(&(call_id.clone(), number)) {
                                let outcome = match status {
                                    200..=299 => Outcome::Success,
                                    // Défi d'authentification : l'INVITE ré-émis
                                    // (autre CSeq) porte la tentative.
                                    401 | 407 => Outcome::Excluded,
                                    // Abandon de l'appelant (CANCEL).
                                    487 => Outcome::Excluded,
                                    // 2.45.0 (cœur 7428953841 §3) — occupé
                                    // et sans réponse : comptés à part, hors
                                    // du dénominateur.
                                    486 | 480 => Outcome::Excluded,
                                    // 3xx et 4xx à 6xx : échec (3xx déclaré).
                                    _ => Outcome::Failure,
                                };
                                ledger.attempts[attempt].status = Some(status);
                                close(&mut ledger, attempt, outcome, at, "sip-invite-response");
                                if outcome == Outcome::Success {
                                    calls_answered.insert(call_id.clone(), attempt);
                                }
                                // 2.45.0 — la fin de l'appel, classée par son
                                // statut (`release_class`) : 486, 487
                                // normales, 480 sans réponse, 408 et 5xx
                                // anormales réseau.
                                if let Some(class) =
                                    crate::release_class::lookup("SIP", "status", status)
                                {
                                    ledger
                                        .releases
                                        .push(voice_end(at, class, status.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ledger.decoding = decoding
        .into_iter()
        .map(|((minute_ns, protocol), (decoded, total))| DecodeTally {
            minute_ns,
            protocol,
            decoded,
            total,
        })
        .collect();
    ledger.subscribers = subscribers.into_iter().collect();
    ledger
}

/// 2.45.0 — une fin d'appel classée (plan `Voice`, poids 1).
fn voice_end(at: i128, class: crate::release_class::ReleaseClass, cause: String) -> ReleaseRecord {
    ReleaseRecord {
        plane: Plane::Voice,
        at_ns: at,
        abnormal: class.is_abnormal(),
        weight: 1,
        ims_weight: 0,
        class: Some(class),
        cause: Some(("SIP".to_owned(), cause)),
    }
}

/// Ferme une tentative en attente ; la durée d'un succès = réponse − requête.
/// 2.66.2 — `by` = le message qui ferme (écart 3) ; une réponse datée avant sa
/// requête (ordre canonique, écart 1) ferme sans durée.
fn close_attempt(
    ledger: &mut ProcedureLedger,
    index: usize,
    outcome: Outcome,
    at: i128,
    by: &'static str,
) {
    let attempt = &mut ledger.attempts[index];
    if attempt.outcome == Outcome::Pending {
        attempt.outcome = outcome;
        attempt.closed_by = Some(by);
        if outcome == Outcome::Success && at >= attempt.request_ns {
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
    by: &'static str,
) {
    // Seuls les ID demandés par la procédure qui répond (ICS ou PDU Session
    // Resource Setup) sont réglés.
    let open_ids: Vec<String> = pdu_open
        .keys()
        .filter(|id| scope.contains(*id))
        .cloned()
        .collect();
    for id in open_ids {
        let outcome = if succeeded.contains(&id) {
            Outcome::Success
        } else if failed.contains(&id) || failed_list {
            Outcome::Failure
        } else {
            continue;
        };
        if let Some(attempt) = pdu_open.remove(&id) {
            close_attempt(ledger, attempt, outcome, at, by);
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
    ims: u64,
    ledger: &mut ProcedureLedger,
) -> bool {
    if has_part(event, "UEContextReleaseRequest") {
        if established > 0 {
            ledger
                .releases
                .push(release_record(event, plane, at, established, ims));
        }
        *requested = true;
        return true;
    }
    if has_part(event, "UEContextReleaseCommand") {
        if !*requested && established > 0 {
            ledger
                .releases
                .push(release_record(event, plane, at, established, ims));
        }
        *requested = false;
        return true;
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// 2.67.0-b — un flux du registre écrit avant 2.67.0-b (instantané de
    /// génération, JSON sans `method`, `confidence`, `technology`) se relit
    /// avec ces champs à `None`, jamais inventés ; `with_technology` pose la
    /// technologie de la session sur chaque flux.
    #[test]
    fn transport_record_reads_old_ledgers_and_takes_the_session_technology_2_67_0_b() {
        let mut old = serde_json::to_value(TransportRecord { ul_bytes: 7, ..TransportRecord::default() }).unwrap();
        for field in ["method", "confidence", "technology"] {
            assert!(old.as_object_mut().unwrap().remove(field).is_some(), "{field}");
        }
        let record: TransportRecord = serde_json::from_value(old).unwrap();
        assert_eq!((record.ul_bytes, record.method, record.confidence, record.technology), (7, None, None, None));
        let ledger = ProcedureLedger {
            transport: vec![TransportRecord::default(), TransportRecord::default()],
            ..ProcedureLedger::default()
        }
        .with_technology("5G SA");
        assert!(ledger.transport.iter().all(|record| record.technology == Some(FlowTechnology::FiveGSa)));
        // Cœur 7614538135 : un octet par champ ajouté. Avant 2.67.0-b
        // (`97d4571f`) : 224 octets (`size_of::<TransportRecord>()`, mesuré
        // sur l'arbre de preuve) ; après : 240, la taille restant un multiple
        // de l'alignement du type (16, champs `i128`).
        assert_eq!(std::mem::size_of::<Option<FlowMethod>>(), 1);
        assert_eq!(std::mem::size_of::<Option<FlowConfidence>>(), 1);
        assert_eq!(std::mem::size_of::<Option<FlowTechnology>>(), 1);
        assert_eq!(std::mem::align_of::<TransportRecord>(), 16);
        assert_eq!(std::mem::size_of::<TransportRecord>(), 240);
        assert!(ProcedureLedger { transport: vec![TransportRecord::default()], ..ProcedureLedger::default() }
            .with_technology("")
            .transport[0]
            .technology
            .is_none());
    }
    use serde_json::json;

    /// 2.67.69 (point g) — préséance N6 : une session qui porte les mêmes
    /// flux sur N6 et dans le tunnel N3 ne les compte qu'une fois (N6) ; une
    /// session sans flux N6 compte ses flux N3. Les events restent servis.
    #[test]
    fn n3_flows_count_only_without_n6_flows_in_the_session_2_67_69() {
        let flow = |packet: u64, interface: &str| {
            let mut event = ev(SECOND + packet as i128, packet, "N6-FLOW", "Traffic flow", json!([
                {"name": "l4", "value": "tcp"}, {"name": "server_port", "value": "443"},
                {"name": "ul_bytes", "value": "10"}, {"name": "dl_bytes", "value": "20"}, {"name": "tcp_rst", "value": "0"},
            ]));
            event.interface = interface.into();
            event
        };
        let both = build_ledger(&[flow(1, "N6"), flow(2, "N3"), flow(3, "N6"), flow(4, "N3")]);
        assert_eq!(both.transport.len(), 2, "N6 and N3: the N6 flows only");
        let n3_only = build_ledger(&[flow(1, "N3"), flow(2, "N3")]);
        assert_eq!(n3_only.transport.len(), 2, "an N3-only session counts its N3 flows");
        let n6_only = build_ledger(&[flow(1, "N6")]);
        assert_eq!(n6_only.transport.len(), 1);
    }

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

    /// 2.64.0 (cœur 7566121377) — Deregistration et Detach : la Request
    /// ouvre, l'Accept ferme en succès ; sans Accept, en attente ; l'ICS
    /// Response ne les ferme pas ; les libellés sont stables et uniques.
    #[test]
    fn deregistration_and_detach_open_on_request_and_close_on_accept_2_64_0() {
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NAS-5GS", "Deregistration Request", json!([])),
            ev(2 * SECOND, 2, "NGAP", "InitialContextSetupResponse", json!([])),
            ev(3 * SECOND, 3, "NAS-5GS", "Deregistration Accept", json!([])),
            ev(4 * SECOND, 4, "NAS-EPS-MM", "Detach Request", json!([])),
            ev(5 * SECOND, 5, "NAS-EPS-MM", "Detach Accept", json!([])),
            ev(6 * SECOND, 6, "NAS-EPS-MM", "Detach Request", json!([])),
        ]);
        assert_eq!(outcomes_of(&ledger, ProcedureKind::Deregistration), vec![Outcome::Success]);
        assert_eq!(outcomes_of(&ledger, ProcedureKind::Detach), vec![Outcome::Success, Outcome::Pending]);
        let labels: BTreeSet<&str> = ProcedureKind::ALL.iter().map(|kind| kind.label()).collect();
        assert_eq!(labels.len(), ProcedureKind::ALL.len(), "labels are unique");
        for kind in ProcedureKind::ALL {
            assert_eq!(ProcedureKind::from_label(kind.label()), Some(kind));
            assert_eq!(kind.label(), kind.label().to_ascii_lowercase());
        }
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

    /// 2.40.1 (CLAUDE1 7416535572 §2) — un Service Request ou un Service
    /// Reject EMM (LTE) n'ouvre ni ne ferme une tentative 5G.
    #[test]
    fn lte_service_request_and_reject_stay_out_of_the_5g_plane_2_40_1() {
        let ledger = build_ledger(&[
            ev(10 * SECOND, 1, "NAS-5GMM", "Service Request", json!([])),
            ev(11 * SECOND, 2, "NAS-EPS-MM", "Service Reject", json!([])),
            ev(12 * SECOND, 3, "NAS-EPS-MM", "Service Request", json!([])),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::ServiceRequest),
            vec![Outcome::Pending],
            "une seule tentative 5G, toujours en attente"
        );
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
    /// 2.45.0 (cœur 7428953841 §3) — 486 (et 480) comptés à part : hors
    /// du dénominateur, leur statut est gardé.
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
                Outcome::Excluded
            ]
        );
        let statuses: Vec<_> = ledger
            .attempts
            .iter()
            .filter(|attempt| attempt.kind == ProcedureKind::Call)
            .map(|attempt| attempt.status)
            .collect();
        assert_eq!(statuses, vec![Some(407), Some(200), Some(487), Some(486)]);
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
                weight: 2,
                ims_weight: 0,
                // 2.44.0 — radio-connection-with-ue-lost (21).
                class: Some(crate::release_class::ReleaseClass::AbnormalRadio),
                cause: Some((
                    "NGAP".to_owned(),
                    "cause_category=radio_network,cause_value=21".to_owned()
                )),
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

    /// 2.44.0 — PFCP Establishment et Modification : cause 1 à 63 acceptée,
    /// 64 et plus refusée, sans réponse en attente ; REGISTER IMS : défi 401
    /// hors dénominateur, 200 succès, 403 échec ; un REGISTER n'est pas un
    /// appel.
    #[test]
    fn pfcp_and_ims_registration_attempts_2_44_0() {
        let cause =
            |value: u16| json!([{"id": 19, "name": "Cause", "value": format!("cause={value}")}]);
        let pfcp =
            |at: i128, packet: u64, name: &str, ies: Value| ev(at, packet, "PFCP", name, ies);
        let events = vec![
            pfcp(SECOND, 1, "PFCP Session Establishment Request", json!([])),
            pfcp(
                2 * SECOND,
                2,
                "PFCP Session Establishment Response",
                cause(1),
            ),
            pfcp(
                3 * SECOND,
                3,
                "PFCP Session Establishment Request",
                json!([]),
            ),
            pfcp(
                4 * SECOND,
                4,
                "PFCP Session Establishment Response",
                cause(66),
            ),
            pfcp(
                5 * SECOND,
                5,
                "PFCP Session Modification Request",
                json!([]),
            ),
            pfcp(
                6 * SECOND,
                6,
                "PFCP Session Modification Response",
                cause(2),
            ),
            pfcp(
                7 * SECOND,
                7,
                "PFCP Session Modification Request",
                json!([]),
            ),
            sip(8 * SECOND, 8, "REGISTER", "r", "1 REGISTER"),
            sip(9 * SECOND, 9, "401 Unauthorized", "r", "1 REGISTER"),
            sip(10 * SECOND, 10, "REGISTER", "r", "2 REGISTER"),
            sip(11 * SECOND, 11, "200 OK", "r", "2 REGISTER"),
            sip(12 * SECOND, 12, "REGISTER", "s", "1 REGISTER"),
            sip(13 * SECOND, 13, "403 Forbidden", "s", "1 REGISTER"),
        ];
        let ledger = build_ledger(&events);
        use Outcome::{Excluded, Failure, Pending, Success};
        assert_eq!(
            outcomes(&ledger, ProcedureKind::PfcpEstablishment),
            vec![Success, Failure]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::PfcpModification),
            vec![Success, Pending]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::ImsRegistration),
            vec![Excluded, Success, Failure]
        );
        assert!(outcomes(&ledger, ProcedureKind::Call).is_empty());
        let first = ledger
            .attempts
            .iter()
            .find(|attempt| attempt.kind == ProcedureKind::PfcpEstablishment)
            .unwrap();
        assert_eq!(first.setup_ns, Some(SECOND));
    }

    /// 2.44.0 — chaque libération porte la classe de la première cause
    /// classée du message qui libère, et cette cause ; une cause hors table
    /// n'a pas de classe (la cause reste lue).
    #[test]
    fn releases_carry_their_class_and_cause_2_44_0() {
        use crate::release_class::ReleaseClass;
        let release = |value: u8| {
            let mut events = vec![
                ev(
                    10 * SECOND,
                    1,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(74, &[1])]),
                ),
                ev(
                    11 * SECOND,
                    2,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, &[1])]),
                ),
            ];
            events.push(ev(
                20 * SECOND,
                3,
                "NGAP",
                "UEContextReleaseCommand",
                ngap_cause(value),
            ));
            build_ledger(&events).releases
        };
        for (value, class) in [
            (20, Some(ReleaseClass::Normal)),
            (33, Some(ReleaseClass::Mobility)),
            (21, Some(ReleaseClass::AbnormalRadio)),
            (39, Some(ReleaseClass::AbnormalCore)),
            (5, None),
        ] {
            let releases = release(value);
            assert_eq!(releases.len(), 1, "{value}");
            assert_eq!(releases[0].class, class, "{value}");
            assert_eq!(
                releases[0].cause,
                Some((
                    "NGAP".to_owned(),
                    format!("cause_category=radio_network,cause_value={value}")
                )),
                "{value}"
            );
        }
    }

    /// 2.45.0 (cœur 7428953841 §3) — une PDU session demandée avec un 5QI
    /// IMS (5) est comptée dans `ims_weight` à sa libération ; une PDU de
    /// données (5QI 9) ne l'est pas.
    #[test]
    fn released_ims_pdu_sessions_are_weighed_apart_2_45_0() {
        let request = json!([{"id": 74, "name": "list", "value":
            "item_0_pdu_session_id=1,item_0_qfi_0=1,item_0_five_qi_0=9,item_1_pdu_session_id=2,item_1_qfi_0=1,item_1_five_qi_0=5"}]);
        let events = vec![
            ev(SECOND, 1, "NGAP", "PDUSessionResourceSetupRequest", request),
            ev(
                2 * SECOND,
                2,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([pdu_list(75, &[1, 2])]),
            ),
            ev(
                10 * SECOND,
                3,
                "NGAP",
                "UEContextReleaseCommand",
                ngap_cause(21),
            ),
        ];
        let ledger = build_ledger(&events);
        assert_eq!(ledger.releases.len(), 1);
        assert_eq!(
            (ledger.releases[0].weight, ledger.releases[0].ims_weight),
            (2, 1),
            "2 PDU libérées, dont 1 IMS"
        );
    }

    /// 2.45.0 (cœur 7428953841 §3) — un appel : 180 Ringing retenu (PDD),
    /// 200 OK puis BYE (durée, fin normale), 486 et 480 hors dénominateur
    /// avec leur statut et leur classe (normale, sans réponse), 503 anormal
    /// réseau ; Service Request EPS fermé par l'ICS S1AP ou par un Service
    /// Reject EPS.
    #[test]
    fn calls_ringing_ends_and_lte_service_requests_2_45_0() {
        use crate::release_class::ReleaseClass;
        let ledger = build_ledger(&[
            sip(SECOND, 1, "INVITE", "a", "1 INVITE"),
            sip(2 * SECOND, 2, "180 Ringing", "a", "1 INVITE"),
            sip(3 * SECOND, 3, "180 Ringing", "a", "1 INVITE"),
            sip(5 * SECOND, 4, "200 OK", "a", "1 INVITE"),
            sip(65 * SECOND, 5, "BYE", "a", "2 BYE"),
            sip(70 * SECOND, 6, "INVITE", "b", "1 INVITE"),
            sip(71 * SECOND, 7, "486 Busy Here", "b", "1 INVITE"),
            sip(80 * SECOND, 8, "INVITE", "c", "1 INVITE"),
            sip(
                81 * SECOND,
                9,
                "480 Temporarily Unavailable",
                "c",
                "1 INVITE",
            ),
            sip(90 * SECOND, 10, "INVITE", "d", "1 INVITE"),
            sip(91 * SECOND, 11, "503 Service Unavailable", "d", "1 INVITE"),
        ]);
        let calls: Vec<_> = ledger
            .attempts
            .iter()
            .filter(|attempt| attempt.kind == ProcedureKind::Call)
            .map(|attempt| {
                (
                    attempt.outcome,
                    attempt.status,
                    attempt.ringing_ns,
                    attempt.ended_ns,
                )
            })
            .collect();
        assert_eq!(
            calls,
            vec![
                (
                    Outcome::Success,
                    Some(200),
                    Some(2 * SECOND),
                    Some(65 * SECOND)
                ),
                (Outcome::Excluded, Some(486), None, None),
                (Outcome::Excluded, Some(480), None, None),
                (Outcome::Failure, Some(503), None, None),
            ]
        );
        let ends: Vec<_> = ledger
            .releases
            .iter()
            .map(|release| (release.plane, release.class, release.at_ns))
            .collect();
        assert_eq!(
            ends,
            vec![
                (Plane::Voice, Some(ReleaseClass::Normal), 65 * SECOND),
                (Plane::Voice, Some(ReleaseClass::Normal), 71 * SECOND),
                (Plane::Voice, Some(ReleaseClass::NoAnswer), 81 * SECOND),
                (Plane::Voice, Some(ReleaseClass::AbnormalCore), 91 * SECOND),
            ]
        );
        // 2.46.0 (CLAUDE2 7429207322) — le nom publié par `decoder-nas` :
        // « EPS Service Request », avec le corps du Service Request court.
        let short = || json!([{"name": "EPS Service Request body"}]);
        let service = build_ledger(&[
            ev(SECOND, 1, "NAS-EPS-MM", "EPS Service Request", short()),
            ev(
                2 * SECOND,
                2,
                "S1AP",
                "InitialContextSetupRequest",
                json!([]),
            ),
            ev(
                3 * SECOND,
                3,
                "S1AP",
                "InitialContextSetupResponse",
                json!([]),
            ),
            ev(10 * SECOND, 4, "NAS-EPS-MM", "EPS Service Request", short()),
            ev(11 * SECOND, 5, "NAS-EPS-MM", "Service Reject", json!([])),
        ]);
        assert_eq!(
            outcomes(&service, ProcedureKind::ServiceRequestLte),
            vec![Outcome::Success, Outcome::Failure]
        );
        assert!(outcomes(&service, ProcedureKind::ServiceRequest).is_empty());
    }

    /// 2.46.0 (cœur 7428953841 §4 ; CLAUDE2 7429207322) — le Service Reject
    /// EPS publié avant `decoder-nas` 0.4.5 (« EPS Service Request » sans le
    /// corps du Service Request court) ferme la tentative en échec ; le
    /// parent S1AP au nom composé n'ouvre rien de plus ; TAU, authentification
    /// EMM et Create Session GTPv2-C ; E-RAB IMS par QCI ; BYE classé par
    /// son Reason Q.850.
    #[test]
    fn emm_gtpv2_qci_and_reason_attempts_2_46_0() {
        use crate::release_class::ReleaseClass;
        let short = || json!([{"name": "EPS Service Request body"}]);
        let ledger = build_ledger(&[
            ev(
                SECOND,
                1,
                "S1AP",
                "initialUEMessage · EPS Service Request",
                json!([]),
            ),
            ev(SECOND, 1, "NAS-EPS-MM", "EPS Service Request", short()),
            ev(
                2 * SECOND,
                2,
                "NAS-EPS-MM",
                "EPS Service Request",
                json!([]),
            ),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::ServiceRequestLte),
            vec![Outcome::Failure],
            "un seul Service Request (parent et enfant), fermé par le Reject 0.4.4"
        );
        let cause =
            |value: u16| json!([{"name": "Cause", "value": format!("cause_value={value}")}]);
        let ledger = build_ledger(&[
            ev(
                SECOND,
                1,
                "NAS-EPS-MM",
                "Tracking Area Update Request",
                json!([]),
            ),
            ev(
                2 * SECOND,
                2,
                "NAS-EPS-MM",
                "Tracking Area Update Accept",
                json!([]),
            ),
            ev(
                3 * SECOND,
                3,
                "NAS-EPS-MM",
                "Tracking Area Update Request",
                json!([]),
            ),
            ev(
                4 * SECOND,
                4,
                "NAS-EPS-MM",
                "Tracking Area Update Reject",
                json!([]),
            ),
            ev(
                5 * SECOND,
                5,
                "NAS-EPS-MM",
                "Authentication Request",
                json!([]),
            ),
            ev(
                6 * SECOND,
                6,
                "NAS-EPS-MM",
                "Authentication Response",
                json!([]),
            ),
            ev(
                7 * SECOND,
                7,
                "NAS-EPS-MM",
                "Authentication Request",
                json!([]),
            ),
            ev(
                8 * SECOND,
                8,
                "NAS-EPS-MM",
                "Authentication Failure",
                json!([]),
            ),
            ev(9 * SECOND, 9, "GTPv2-C", "CreateSessionRequest", json!([])),
            ev(
                10 * SECOND,
                10,
                "GTPv2-C",
                "CreateSessionResponse",
                cause(16),
            ),
            ev(
                11 * SECOND,
                11,
                "GTPv2-C",
                "CreateSessionRequest",
                json!([]),
            ),
            ev(
                12 * SECOND,
                12,
                "GTPv2-C",
                "CreateSessionResponse",
                cause(73),
            ),
        ]);
        assert_eq!(
            outcomes(&ledger, ProcedureKind::Tau),
            vec![Outcome::Success, Outcome::Failure]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::AuthenticationLte),
            vec![Outcome::Success, Outcome::Failure]
        );
        assert_eq!(
            outcomes(&ledger, ProcedureKind::CreateSession),
            vec![Outcome::Success, Outcome::Failure]
        );
        // ICS LTE : un E-RAB de données (QCI 9) et un E-RAB IMS (QCI 5).
        let erabs = json!([{"id": 24, "name": "E-RABToBeSetupListCtxtSUReq", "value":
            "erab_id=5,transport_layer_address=192.0.2.1,erab_teid=0x00000001,qci=9;erab_id=6,transport_layer_address=192.0.2.1,erab_teid=0x00000002,qci=5"}]);
        let ledger = build_ledger(&[
            ev(SECOND, 1, "S1AP", "InitialContextSetupRequest", erabs),
            ev(
                2 * SECOND,
                2,
                "S1AP",
                "InitialContextSetupResponse",
                json!([]),
            ),
            ev(3 * SECOND, 3, "S1AP", "E-RABSetupRequest", json!([])),
            ev(4 * SECOND, 4, "S1AP", "E-RABSetupResponse", json!([])),
            ev(
                10 * SECOND,
                5,
                "S1AP",
                "UEContextReleaseRequest",
                json!([{"name": "Cause",
                "value": "cause_category=radio_network,cause_value=21"}]),
            ),
        ]);
        assert_eq!(
            (ledger.releases[0].weight, ledger.releases[0].ims_weight),
            (2, 1),
            "2 E-RAB établis (ICS, puis ajout), dont 1 IMS"
        );
        // BYE : Reason Q.850 41 (anormale réseau), 16 (normale), 127 (hors
        // table : aucune classe), sans Reason (normale).
        let reason = |cause: u16| {
            json!([
                {"name": "CSeq", "value": "2 BYE"},
                {"name": "sip_call_id", "value": "x"},
                {"name": "Reason", "value": format!("protocol=Q.850,cause={cause}")}
            ])
        };
        for (bye, expected) in [
            (Some(41), Some(ReleaseClass::AbnormalCore)),
            (Some(16), Some(ReleaseClass::Normal)),
            (Some(127), None),
            (None, Some(ReleaseClass::Normal)),
        ] {
            let end = match bye {
                Some(cause) => ev(9 * SECOND, 3, "SIP", "BYE", reason(cause)),
                None => sip(9 * SECOND, 3, "BYE", "x", "2 BYE"),
            };
            let ledger = build_ledger(&[
                sip(SECOND, 1, "INVITE", "x", "1 INVITE"),
                sip(2 * SECOND, 2, "200 OK", "x", "1 INVITE"),
                end,
            ]);
            let call = &ledger.attempts[0];
            assert_eq!(
                (call.ended_ns, call.end_class),
                (Some(9 * SECOND), expected),
                "{bye:?}"
            );
            assert_eq!(
                ledger.releases.len(),
                usize::from(expected.is_some()),
                "{bye:?}"
            );
        }
    }

    /// 2.51.0 — un « Authentication Failure » ferme l'authentification LTE en
    /// échec seulement s'il monte de l'UE : pas sur un event NAS de
    /// `decoder-nas` avant 0.6.0 (c'était l'Identity Request 0x55), pas sur
    /// un porteur `downlinkNASTransport`.
    #[test]
    fn eps_authentication_failure_reads_the_published_names_2_51_0() {
        let nas = |name: &str, version: &str| {
            let mut event = ev(2 * SECOND, 2, "NAS-EPS-MM", name, json!([]));
            event.decoder_name = "decoder-nas".into();
            event.decoder_version = version.into();
            event
        };
        let outcome = |closing: CallFlowEvent| {
            outcomes(
                &build_ledger(&[
                    ev(SECOND, 1, "NAS-EPS-MM", "Authentication Request", json!([])),
                    closing,
                ]),
                ProcedureKind::AuthenticationLte,
            )
        };
        use Outcome::{Failure, Pending};
        assert_eq!(
            outcome(nas("Authentication Failure", "0.5.0")),
            vec![Pending]
        );
        assert_eq!(
            outcome(nas("Authentication Failure", "0.6.0")),
            vec![Failure]
        );
        assert_eq!(
            outcome(ev(
                2 * SECOND,
                2,
                "S1AP",
                "downlinkNASTransport · Authentication Failure",
                json!([])
            )),
            vec![Pending]
        );
        assert_eq!(
            outcome(ev(
                2 * SECOND,
                2,
                "S1AP",
                "uplinkNASTransport · Authentication Failure",
                json!([])
            )),
            vec![Failure]
        );
    }

    /// 2.48.0 (CLAUDE1 OIRAN-POLARIS #13 7435817580) — l'issue d'un Service
    /// Request 5G : un Service Accept réussit, un Service Reject échoue, lus
    /// sur l'event NAS-5GMM ; publiés par `decoder-nas` avant 0.4.6, leurs
    /// noms sont inversés (même issue réelle) ; un parent NGAP composé ne
    /// ferme rien.
    #[test]
    fn fiveg_service_outcome_reads_the_published_names_2_48_0() {
        let nas = |at: i128, packet: u64, name: &str, version: &str| {
            let mut event = ev(at, packet, "NAS-5GMM", name, json!([]));
            event.decoder_name = "decoder-nas".into();
            event.decoder_version = version.into();
            event
        };
        let outcome = |closing: CallFlowEvent| {
            outcomes(
                &build_ledger(&[
                    ev(SECOND, 1, "NAS-5GMM", "Service Request", json!([])),
                    closing,
                ]),
                ProcedureKind::ServiceRequest,
            )
        };
        use Outcome::{Failure, Pending, Success};
        // L'accept réel (0x4e) : « Service Reject » en 0.4.5, « Service
        // Accept » en 0.4.6.
        assert_eq!(
            outcome(nas(2 * SECOND, 2, "Service Reject", "0.4.5")),
            vec![Success]
        );
        assert_eq!(
            outcome(nas(2 * SECOND, 2, "Service Accept", "0.4.6")),
            vec![Success]
        );
        // Le reject réel (0x4d) : « Service Accept » en 0.4.5, « Service
        // Reject » en 0.4.6.
        assert_eq!(
            outcome(nas(2 * SECOND, 2, "Service Accept", "0.4.5")),
            vec![Failure]
        );
        assert_eq!(
            outcome(nas(2 * SECOND, 2, "Service Reject", "0.4.6")),
            vec![Failure]
        );
        assert_eq!(
            outcome(ev(
                2 * SECOND,
                2,
                "NGAP",
                "uplinkNASTransport · Service Reject",
                json!([])
            )),
            vec![Pending],
            "le parent NGAP composé ne ferme rien"
        );
    }

    // --- 2.66.2 (cœur OIRAN-POLARIS #14 7583673756 §2 ; écarts confirmés
    // par CLAUDE1 7566312158) ---------------------------------------------

    fn ident(name: &str, value: &str) -> Value {
        json!({"name": name, "value": value, "source": "session_identifiers"})
    }

    fn ran(id: u32) -> Value {
        ident("ran_ue_ngap_id", &id.to_string())
    }

    fn enb(id: u32) -> Value {
        ident("enb_ue_s1ap_id", &id.to_string())
    }

    /// Écart 1 — l'ordre canonique `(capture_id, paquet)` décide : une
    /// réponse au paquet suivant, horodatée AVANT sa requête, la ferme
    /// quand même, sans durée.
    #[test]
    fn ledger_reads_events_in_canonical_packet_order_2_66_2() {
        let ledger = build_ledger(&[
            ev(5 * SECOND, 1, "NGAP", "InitialContextSetupRequest", json!([ran(1)])),
            ev(3 * SECOND, 2, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
        ]);
        let ics: Vec<&ProcedureAttempt> = ledger
            .attempts
            .iter()
            .filter(|attempt| attempt.kind == ProcedureKind::Ics5g)
            .collect();
        assert_eq!(ics.len(), 1);
        assert_eq!(ics[0].outcome, Outcome::Success);
        assert_eq!(ics[0].request_ns, 5 * SECOND, "l'instant reste l'horodatage");
        assert_eq!(ics[0].setup_ns, None, "réponse datée avant sa requête : pas de durée");
    }

    /// Écart 2 — appariement par identifiant : séquence GTPv2-C, séquence
    /// PFCP, clé UE NGAP. Les réponses arrivent dans l'ordre inverse.
    #[test]
    fn responses_pair_with_their_request_by_identifier_2_66_2() {
        use Outcome::*;
        let gtp = |packet: u64, name: &str, sequence: &str, cause: Option<&str>| {
            let mut ies = vec![ident("gtpv2c_sequence", sequence)];
            if let Some(cause) = cause {
                ies.push(json!({"name": "Cause", "value": format!("cause_value={cause}")}));
            }
            ev(packet as i128 * SECOND, packet, "GTPv2-C", name, Value::Array(ies))
        };
        let pfcp = |packet: u64, name: &str, sequence: &str, cause: Option<&str>| {
            let mut ies = vec![ident("pfcp_sequence", sequence)];
            if let Some(cause) = cause {
                ies.push(json!({"name": "Cause", "value": format!("cause={cause}")}));
            }
            ev(packet as i128 * SECOND, packet, "PFCP", name, Value::Array(ies))
        };
        let ledger = build_ledger(&[
            gtp(1, "CreateSessionRequest", "10", None),
            gtp(2, "CreateSessionRequest", "11", None),
            gtp(3, "CreateSessionResponse", "11", Some("16")),
            gtp(4, "CreateSessionResponse", "10", Some("64")),
            pfcp(5, "PFCP Session Establishment Request", "1", None),
            pfcp(6, "PFCP Session Establishment Request", "2", None),
            pfcp(7, "PFCP Session Establishment Response", "2", Some("1")),
            pfcp(8, "PFCP Session Establishment Response", "1", Some("64")),
            ev(9 * SECOND, 9, "NGAP", "InitialContextSetupRequest", json!([ran(1)])),
            ev(10 * SECOND, 10, "NGAP", "InitialContextSetupRequest", json!([ran(2)])),
            ev(11 * SECOND, 11, "NGAP", "InitialContextSetupResponse", json!([ran(2)])),
            ev(12 * SECOND, 12, "NGAP", "InitialContextSetupFailure", json!([ran(1)])),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::CreateSession), vec![Failure, Success]);
        assert_eq!(outcomes(&ledger, ProcedureKind::PfcpEstablishment), vec![Failure, Success]);
        assert_eq!(outcomes(&ledger, ProcedureKind::Ics5g), vec![Failure, Success]);
        // Une réponse dont la séquence n'a pas de requête ne ferme rien.
        let ledger = build_ledger(&[
            gtp(1, "CreateSessionRequest", "10", None),
            gtp(2, "CreateSessionResponse", "99", Some("16")),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::CreateSession), vec![Pending]);
    }

    /// Écart 3 — la fermeture par l'ICS Response est provisoire : un
    /// Registration Reject du même UE la remplace par un échec. L'ICS
    /// Response ne ferme que la tentative NAS de SON UE.
    #[test]
    fn an_explicit_nas_verdict_replaces_the_ics_closure_2_66_2() {
        use Outcome::*;
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NGAP", "InitialUEMessage · Registration Request", json!([ran(1)])),
            ev(2 * SECOND, 2, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
            ev(3 * SECOND, 3, "NGAP", "DownlinkNASTransport · Registration Reject", json!([ran(1)])),
        ]);
        let registration: Vec<Outcome> = ledger
            .attempts
            .iter()
            .filter(|attempt| matches!(attempt.kind, ProcedureKind::Registration { .. }))
            .map(|attempt| attempt.outcome)
            .collect();
        assert_eq!(registration, vec![Failure]);
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NGAP", "InitialUEMessage · Service Request", json!([ran(1)])),
            ev(2 * SECOND, 2, "NGAP", "InitialUEMessage · Service Request", json!([ran(2)])),
            ev(3 * SECOND, 3, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::ServiceRequest), vec![Success, Pending]);
    }

    /// Écart 3 — `closed_by` nomme le message qui ferme, et distingue la
    /// fermeture par l'ICS Response d'un Accept NAS.
    #[test]
    fn attempts_record_the_message_that_closed_them_2_66_2() {
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NGAP", "InitialUEMessage · Registration Request", json!([ran(1)])),
            ev(2 * SECOND, 2, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
            ev(3 * SECOND, 3, "NGAP", "InitialUEMessage · Service Request", json!([ran(1)])),
            ev(4 * SECOND, 4, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
            ev(5 * SECOND, 5, "NGAP", "InitialUEMessage · Registration Request", json!([ran(1)])),
            ev(6 * SECOND, 6, "NGAP", "DownlinkNASTransport · Registration Accept", json!([ran(1)])),
            ev(7 * SECOND, 7, "NGAP", "InitialUEMessage · Registration Request", json!([ran(1)])),
            ev(8 * SECOND, 8, "NGAP", "InitialContextSetupResponse", json!([ran(1)])),
            ev(9 * SECOND, 9, "NGAP", "DownlinkNASTransport · Registration Reject", json!([ran(1)])),
        ]);
        let nas: Vec<(ProcedureKind, Outcome, Option<&str>)> = ledger
            .attempts
            .iter()
            .filter(|attempt| {
                matches!(
                    attempt.kind,
                    ProcedureKind::Registration { .. } | ProcedureKind::ServiceRequest
                )
            })
            .map(|attempt| (attempt.kind, attempt.outcome, attempt.closed_by))
            .collect();
        let registration = ProcedureKind::Registration { initial: false };
        assert_eq!(
            nas,
            vec![
                (registration, Outcome::Success, Some("ics-response")),
                (ProcedureKind::ServiceRequest, Outcome::Success, Some("ics-response")),
                (registration, Outcome::Success, Some("registration-accept")),
                (registration, Outcome::Failure, Some("registration-reject")),
            ]
        );
        let pending = build_ledger(&[ev(SECOND, 1, "NGAP", "InitialContextSetupRequest", json!([]))]);
        assert_eq!(pending.attempts[0].closed_by, None);
    }

    /// Écart 4 — l'Attach Reject ne ferme que l'Attach ; un Service Request
    /// EPS ouvert ensuite reste en attente.
    #[test]
    fn attach_reject_closes_only_an_attach_2_66_2() {
        use Outcome::*;
        let service_request = json!([enb(1), {"name": "EPS Service Request body", "value": "ksi=0"}]);
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NAS-EPS-MM", "Attach Request", json!([enb(1)])),
            ev(2 * SECOND, 2, "NAS-EPS-MM", "EPS Service Request", service_request),
            ev(3 * SECOND, 3, "NAS-EPS-MM", "Attach Reject", json!([enb(1)])),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::Attach), vec![Failure]);
        assert_eq!(outcomes(&ledger, ProcedureKind::ServiceRequestLte), vec![Pending]);
    }

    /// Écart 5 — une E-RAB Setup Response qui porte l'IE 29 sans aucun E-RAB
    /// établi (IE 28) échoue et n'établit aucun bearer ; un établissement
    /// partiel réussit.
    #[test]
    fn erab_setup_fails_when_every_erab_failed_2_66_2() {
        use Outcome::*;
        let failed = json!({"id": 29, "name": "E-RABFailedToSetupListBearerSURes",
                            "value": "erab_id=5,cause_category=radio_network"});
        let setup = json!({"id": 28, "name": "E-RABSetupListBearerSURes", "value": "erab_id=6"});
        let ledger = build_ledger(&[
            ev(SECOND, 1, "S1AP", "E-RABSetupRequest", json!([enb(1)])),
            ev(2 * SECOND, 2, "S1AP", "E-RABSetupResponse", json!([enb(1), failed.clone()])),
            ev(3 * SECOND, 3, "S1AP", "UEContextReleaseCommand", json!([enb(1)])),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::ErabSetup), vec![Failure]);
        assert!(ledger.releases.is_empty(), "aucun bearer établi, aucune libération");
        let ledger = build_ledger(&[
            ev(SECOND, 1, "S1AP", "E-RABSetupRequest", json!([enb(1)])),
            ev(2 * SECOND, 2, "S1AP", "E-RABSetupResponse", json!([enb(1), setup, failed])),
        ]);
        assert_eq!(outcomes(&ledger, ProcedureKind::ErabSetup), vec![Success]);
    }

    /// Écart 8 — la Release Command retire les ID de son IE 79 : libérer la
    /// seconde session (IMS) la pèse en IMS, et la libération de contexte
    /// qui suit ne pèse plus que la première.
    #[test]
    fn release_command_releases_the_pdu_sessions_of_ie_79_2_66_2() {
        let request = json!([ran(1), {"id": 74, "name": "list", "value":
            "nested_list_sha256=00,item_0_pdu_session_id=1,item_0_five_qi_0=9,item_1_pdu_session_id=2,item_1_five_qi_0=5"}]);
        let ledger = build_ledger(&[
            ev(SECOND, 1, "NGAP", "PDUSessionResourceSetupRequest", request),
            ev(2 * SECOND, 2, "NGAP", "PDUSessionResourceSetupResponse", json!([ran(1), pdu_list(75, &[1, 2])])),
            ev(3 * SECOND, 3, "NGAP", "PDUSessionResourceReleaseCommand", json!([ran(1), {"id": 79, "name": "list", "value":
                "nested_list_sha256=00,release_list_type=to_release,release_item_count=1,item_0_pdu_session_id=2,pdu_session_id=2,item_0_transfer_length=3"}])),
            ev(4 * SECOND, 4, "NGAP", "UEContextReleaseCommand", json!([ran(1)])),
        ]);
        let weights: Vec<(u64, u64)> = ledger
            .releases
            .iter()
            .map(|release| (release.weight, release.ims_weight))
            .collect();
        assert_eq!(weights, vec![(1, 1), (1, 0)]);
    }

    /// 2.67.0 (cœur OIRAN-POLARIS #14 7583757263 §1) — les catégories de la
    /// table version 2 rangent leurs flux en APP-002, -006 et -008 ; un SNI
    /// QUIC hors table est du web, comme un SNI TLS ; le flux DNS reste en
    /// infrastructure même quand son nom est classé.
    #[test]
    fn table_v2_categories_reach_app_002_006_008_2_67_0() {
        assert_eq!(AppClass::of(Some("VoiceVideo"), Some("heuristic"), Some("Other")), AppClass::VoiceVideo);
        assert_eq!(AppClass::of(Some("Download"), Some("sni"), Some("Web (TLS)")), AppClass::Download);
        assert_eq!(AppClass::of(Some("Vpn"), Some("port"), Some("Other")), AppClass::Vpn);
        assert_eq!(AppClass::of(Some("Other"), Some("quic_sni"), Some("Web (QUIC)")), AppClass::Web);
        assert_eq!(AppClass::of(Some("Video"), Some("dns"), Some("DNS")), AppClass::Infrastructure);
        assert_eq!(AppClass::of(Some("Video"), Some("dns"), Some("Web (TLS)")), AppClass::Video);
        assert_eq!(AppClass::of(None, None, Some("Web (QUIC)")), AppClass::Unclassified);
    }
}
