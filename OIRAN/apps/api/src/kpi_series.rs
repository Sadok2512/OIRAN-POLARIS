//! 2.36.0 (cœur OIRAN-POLARIS #13 7396229645 S8, ordre 7396906278 ;
//! inventaire CLAUDE1 7396391117 (A)) — séries KPI réseau, calculées sur
//! l'index des filtres de session (la génération READY, même source que
//! `/sessions/filter`) : des COMPTES de sessions par tranche de temps, jamais
//! une identité ni une valeur de paquet.

use crate::procedure_kpis::{AppClass, FlowProtocol, Outcome, Plane, ProcedureKind};
use crate::release_class::ReleaseClass;
use crate::session_filters::SessionFilterEntry;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Les KPI servis.
///
/// Approximation déclarée (relecture CLAUDE1 7397114908) : le succès d'un
/// enregistrement est un `Registration Accept` lisible OU un
/// `InitialContextSetupResponse` dans la session, qui atteste un contexte UE
/// établi. Une session qui mêlerait un enregistrement rejeté et un Service
/// Request réussi (cas rare) compterait comme un succès.
pub(crate) const KPI_IDS: &[&str] = &[
    "kpi.sessions.total",
    "kpi.sessions.failed",
    "kpi.sessions.failure_ratio",
    "kpi.registration.success_ratio",
    "kpi.pdu.success_ratio",
    "kpi.causes.top",
    // 2.40.0 — lus dans les compteurs de procédure (`procedure_kpis`).
    "kpi.registration.initial.success_ratio",
    "kpi.registration.all.success_ratio",
    "kpi.service_request.success_ratio",
    "kpi.ics.success_ratio",
    "kpi.pdu.drop_ratio",
    // 2.67.4 (lot NGAP-2) — modification de session PDU (NR-017, NR-018).
    "kpi.pdu.modify.success_ratio",
    "kpi.pdu.modify_indication.success_ratio",
    // 2.67.5 (lot Paging) — taux de réponse au paging (NR-019).
    "kpi.paging.response_ratio",
    // 2.67.6 (lot NGAP-3) — contexte UE (NR-020 à NR-022).
    "kpi.ue_context.modification.success_ratio",
    "kpi.ue_context.suspend.success_ratio",
    "kpi.ue_context.resume.success_ratio",
    "kpi.attach.success_ratio",
    "kpi.erab.ics.success_ratio",
    "kpi.erab.add.success_ratio",
    "kpi.erab.drop_ratio",
    "kpi.call.setup_success_ratio",
    "kpi.registration.setup_ms",
    "kpi.pdu.setup_ms",
    // 2.67.8 (continuité HO N2) — temps de handover NR (NR-023).
    "kpi.handover.nr.setup_ms",
    // 2.67.11 (KPI du lot 6, cœur OIRAN-POLARIS #14 7625408879).
    "kpi.ngap.error_indication.count",
    "kpi.nas.non_delivery_ratio",
    "kpi.secondary_rat.volume_ul_octets",
    "kpi.secondary_rat.volume_dl_octets",
    "kpi.call.setup_ms",
    // 2.44.0 (catalogue KPI POLARIS) — servis par leur code (`kpi_catalog`).
    "kpi.sessions.success_ratio",
    "kpi.sessions.nr.total",
    "kpi.sessions.lte.total",
    "kpi.sessions.duration_s",
    "kpi.call.total",
    "kpi.pfcp.establishment.success_ratio",
    "kpi.pfcp.modification.success_ratio",
    "kpi.ims.registration.success_ratio",
    "kpi.release.drop_ratio",
    "kpi.release.nr.drop_ratio",
    "kpi.release.lte.drop_ratio",
    "kpi.release.nr.by_cause",
    "kpi.release.lte.by_cause",
    "kpi.release.lte.normal",
    "kpi.release.lte.mobility",
    "kpi.release.lte.abnormal_radio",
    "kpi.release.lte.abnormal_core",
    "kpi.release.lte.administrative",
    "kpi.release.nr.normal",
    "kpi.release.nr.mobility",
    "kpi.release.nr.abnormal_radio",
    "kpi.release.nr.abnormal_core",
    "kpi.release.nr.reject",
    "kpi.release.nr.administrative",
    // 2.45.0 (cœur 7428953841 §3) — KPI restants du catalogue.
    "kpi.release.global.drop_ratio",
    "kpi.release.data.drop_ratio",
    "kpi.release.nr.data.drop_ratio",
    "kpi.release.vox.normal",
    "kpi.release.vox.no_answer",
    "kpi.release.vox.abnormal_core",
    "kpi.service_request.lte.success_ratio",
    "kpi.call.pdd_ms",
    "kpi.call.duration_s",
    "kpi.call.volte.setup_success_ratio",
    "kpi.call.vonr.setup_success_ratio",
    // 2.46.0 (cœur 7428953841 §4) — décodage EMM, GTPv2-C S11, SIP Reason.
    "kpi.attach.setup_ms",
    "kpi.tau.success_ratio",
    "kpi.authentication.lte.success_ratio",
    "kpi.create_session.success_ratio",
    "kpi.call.drop_ratio",
    "kpi.call.volte.drop_ratio",
    "kpi.call.vonr.drop_ratio",
    // 2.47.0 (cœur 7428953841 §5) — qualité de transport N6, par flux.
    "kpi.transport.tcp.rtt_network_ms",
    "kpi.transport.tcp.rtt_ue_ms",
    "kpi.transport.tcp.retransmission_ratio",
    "kpi.transport.tcp.out_of_order_ratio",
    "kpi.transport.tcp.zero_window_per_flow",
    "kpi.transport.tcp.rst_ratio",
    "kpi.transport.tcp.setup_success_ratio",
    "kpi.transport.tls.handshake_ms",
    "kpi.transport.dns.success_ratio",
    "kpi.transport.dns.response_ms",
    // 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — 16 KPI du catalogue
    // passés de `not_computed` à `computed`.
    "kpi.transport.volume.by_protocol",
    "kpi.transport.throughput.dl_mbps",
    "kpi.transport.throughput.ul_mbps",
    "kpi.app.video",
    "kpi.app.messaging",
    "kpi.app.social",
    "kpi.app.web",
    "kpi.app.gaming",
    "kpi.app.infrastructure",
    "kpi.app.unclassified",
    // 2.67.0 (cœur OIRAN-POLARIS #14 7583757263 §1) — APP-002, -006, -008.
    "kpi.app.ott_voice_video",
    "kpi.app.download",
    "kpi.app.vpn",
    "kpi.sessions.distinct_ue",
    "kpi.sessions.rat_share",
    "kpi.handover.lte.success_ratio",
    // 2.67.12 (lot X2-1, cœur OIRAN-POLARIS #14 7626289512).
    "kpi.handover.x2.preparation_ratio",
    // 2.67.13 (lot X2-2 EN-DC, cœur OIRAN-POLARIS #14 7628065279).
    "kpi.endc.sgnb_addition.success_ratio",
    // 2.67.19 (lot Xn-1, cœur OIRAN-POLARIS #14 7637524716).
    "kpi.handover.xn.preparation_ratio",
    "kpi.handover.nr.success_ratio",
    "kpi.call.eps_fallback_ratio",
    "kpi.decode.success_ratio",
];

/// 2.59.0 — fenêtre d'appariement d'un repli EPS à son INVITE (NR-011).
const EPS_FALLBACK_WINDOW_NS: i128 = 30_000_000_000;

/// 2.40.0 — comment un KPI de procédure se lit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    /// Succès / (succès + échecs) des tentatives rangées à leur requête ;
    /// les tentatives en attente ou exclues sortent du dénominateur.
    Ratio,
    /// Libérations anormales / toutes les libérations, à leur instant.
    Drop(Plane),
    /// Moyenne de (réponse − requête) des seules tentatives réussies.
    MeanSetupMs,
    /// 2.44.0 — taux de coupure standard (`release_class`) : bearers libérés
    /// en classe anormale (radio + réseau) / (normale + anormale) ; mobilité,
    /// refus, administratif et non classé exclus. `None` : les deux plans.
    ClassDrop(DropScope),
    /// 2.44.0 — bearers libérés dans une classe, pour un plan.
    ClassCount(Plane, ReleaseClass),
    /// 2.44.0 — libérations d'un plan par classe et cause, sur la fenêtre.
    ClassByCause(Plane),
    /// 2.44.0 — tentatives (hors exclues par règle), à leur requête.
    Count,
    /// 2.45.0 — moyenne de (180 Ringing − INVITE), en ms (PDD).
    MeanRingingMs,
    /// 2.45.0 — moyenne de (BYE − réponse 2xx) des appels établis, en s.
    MeanCallDurationS,
    /// 2.46.0 — appels établis terminés en classe anormale / appels établis,
    /// rangés à leur INVITE.
    CallDrop,
    /// 2.47.0 — qualité de transport des flux N6, rangée au début du flux.
    Transport(TransportKpi),
    /// 2.59.0 — volume des flux N6 (TRP-001, TRP-012, TRP-013, APP-0xx),
    /// rangé au début du flux.
    Volume(VolumeKpi),
    /// 2.59.0 — INVITE initiaux d'une session N2 suivis d'un repli EPS
    /// (NR-011) / INVITE initiaux d'une session N2.
    EpsFallback,
    /// 2.59.0 — events décodés / events, par minute et protocole (PLT-008).
    DecodeRate,
    /// 2.67.11 — messages NGAP d'erreur et de qualité (NR-024 à NR-027),
    /// rangés à leur instant.
    NgapQuality(QualityKpi),
}

/// 2.67.11 (cœur OIRAN-POLARIS #14 7625408879) — les KPI du lot 6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QualityKpi {
    ErrorIndications,
    NasNonDelivery,
    SecondaryRatVolume { downlink: bool },
}

/// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — les KPI de volume N6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VolumeKpi {
    ByProtocol,
    Throughput { downlink: bool },
    App(AppClass),
}

/// 2.47.0 — les KPI de transport (TRP-002 à TRP-011).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransportKpi {
    RttNetwork,
    RttUe,
    Retransmission,
    OutOfOrder,
    ZeroWindow,
    Rst,
    TcpSetup,
    TlsHandshake,
    DnsSuccess,
    DnsResponse,
}

impl TransportKpi {
    /// (numérateur, dénominateur) d'un flux.
    fn counts(self, record: &crate::procedure_kpis::TransportRecord) -> (i128, u64) {
        let duration = |value: Option<i128>| value.map_or((0, 0), |ns| (ns, 1));
        match self {
            TransportKpi::RttNetwork => duration(record.rtt_network_ns),
            TransportKpi::RttUe => duration(record.rtt_ue_ns),
            TransportKpi::TlsHandshake => duration(record.tls_handshake_ns),
            TransportKpi::Retransmission => {
                (i128::from(record.retransmissions), record.data_segments)
            }
            TransportKpi::OutOfOrder => (i128::from(record.out_of_order), record.data_segments),
            TransportKpi::ZeroWindow if record.tcp => (i128::from(record.zero_window), 1),
            TransportKpi::Rst if record.tcp => (i128::from(record.rst), 1),
            TransportKpi::TcpSetup if record.syn => (i128::from(record.established), 1),
            TransportKpi::DnsSuccess => (i128::from(record.dns_ok), record.dns_queries),
            TransportKpi::DnsResponse => (record.dns_response_time_ns, record.dns_answered),
            _ => (0, 0),
        }
    }

    /// Une moyenne (et son échelle : ns → ms, ou un compte) plutôt qu'un
    /// ratio.
    fn mean_scale(self) -> Option<f64> {
        match self {
            TransportKpi::RttNetwork
            | TransportKpi::RttUe
            | TransportKpi::TlsHandshake
            | TransportKpi::DnsResponse => Some(1_000_000.0),
            TransportKpi::ZeroWindow => Some(1.0),
            _ => None,
        }
    }
}

/// 2.45.0 — les libérations d'un taux de coupure standard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DropScope {
    /// Bearers des deux plans (2.44.0).
    Bearers,
    /// Bearers d'un plan (2.44.0).
    Plane(Plane),
    /// Bearers de données des deux plans : PDU sessions IMS exclues (5G).
    Data,
    /// Bearers de données d'un plan.
    DataPlane(Plane),
    /// Bearers des deux plans et fins d'appel SIP.
    Global,
}

impl DropScope {
    /// Le poids compté d'une libération (0 : hors du taux).
    fn weight(self, release: &crate::procedure_kpis::ReleaseRecord) -> u64 {
        let bearer = release.plane != Plane::Voice;
        match self {
            DropScope::Bearers if bearer => release.weight,
            DropScope::Plane(plane) if release.plane == plane => release.weight,
            DropScope::Data if bearer => release.weight.saturating_sub(release.ims_weight),
            DropScope::DataPlane(plane) if release.plane == plane => {
                release.weight.saturating_sub(release.ims_weight)
            }
            DropScope::Global => release.weight,
            _ => 0,
        }
    }
}

/// 2.45.0 — l'accès porteur d'une session pour la voix : LTE si elle porte
/// S1-MME et pas N2, NR si elle porte N2 et pas S1-MME ; sinon aucun.
fn session_access(entry: &SessionFilterEntry) -> Option<Plane> {
    let lte = entry
        .interfaces
        .iter()
        .any(|interface| interface == "S1-MME");
    let nr = entry.interfaces.iter().any(|interface| interface == "N2");
    match (lte, nr) {
        (true, false) => Some(Plane::Lte),
        (false, true) => Some(Plane::FiveG),
        _ => None,
    }
}

/// 2.40.0 (contrat 7416051872) — la définition servie d'un KPI de procédure.
struct ProcedureKpi {
    mode: Mode,
    definition: &'static str,
    /// Texte de la référence ; « à confirmer au texte » quand elle n'a pas
    /// été lue dans la spécification (jamais inventée).
    reference: &'static str,
    approximation: Option<&'static str>,
    coverage: Option<&'static str>,
    /// Les messages qui rouvrent les sessions comptées dans
    /// `/sessions/filter`.
    proof_messages: &'static [&'static str],
}

const TO_CONFIRM: &str = "à confirmer au texte";

fn procedure_kpi(kpi: &str) -> Option<ProcedureKpi> {
    fn ratio(
        definition: &'static str,
        reference: &'static str,
        approximation: Option<&'static str>,
        coverage: Option<&'static str>,
        proof_messages: &'static [&'static str],
    ) -> ProcedureKpi {
        ProcedureKpi {
            mode: Mode::Ratio,
            definition,
            reference,
            approximation,
            coverage,
            proof_messages,
        }
    }
    // 2.67.46 (cœur OIRAN-POLARIS #14 7653138575) — « sans clé de session » :
    // avec la clé (règle 7435550412), l'Accept déchiffré est lu.
    let accept_by_ics = Some(
        "succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré sans clé de session",
    );
    Some(match kpi {
        "kpi.registration.initial.success_ratio" => ratio(
            "Registration Request de type initial (registration_type=1) fermées en succès / fermées",
            "TS 28.552 §5.2.2.1 RM.RegInitReq / RM.RegInitSucc",
            accept_by_ics,
            None,
            &["Registration Request"],
        ),
        "kpi.registration.success_ratio" | "kpi.registration.all.success_ratio" => ratio(
            "Registration Request (tous types) fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Registration Request"],
        ),
        "kpi.service_request.success_ratio" => ratio(
            "Service Request fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Service Request"],
        ),
        "kpi.ics.success_ratio" => ratio(
            "NGAP InitialContextSetupRequest fermées par Response / par Response ou Failure",
            TO_CONFIRM,
            None,
            None,
            &["InitialContextSetupRequest"],
        ),
        "kpi.pdu.success_ratio" => ratio(
            "PDU sessions demandées (IE 74, ou IE 71 dans l'ICS) établies (IE 75 / 72) / établies ou refusées (IE 58 / 55)",
            TO_CONFIRM,
            None,
            None,
            &["PDUSessionResourceSetupRequest", "InitialContextSetupRequest"],
        ),
        // 2.67.4 (lot NGAP-2, cœur OIRAN-POLARIS #14 7619243151).
        "kpi.pdu.modify.success_ratio" => ratio(
            "PDU sessions demandées en modification (IE 64 de la PDUSessionResourceModifyRequest) modifiées (IE 65 de la Response) / réglées (IE 65, IE 54 ou absentes de la Response)",
            "TS 38.413 V17.4.0 §8.2.3",
            None,
            None,
            &["PDUSessionResourceModifyRequest"],
        ),
        // 2.67.6 (lot NGAP-3).
        "kpi.ue_context.modification.success_ratio" => ratio(
            "UEContextModificationRequest fermées en succès (UEContextModificationResponse) / fermées (UEContextModificationResponse ou UEContextModificationFailure)",
            "TS 38.413 V17.4.0 §8.3.4",
            None,
            None,
            &["UEContextModificationRequest"],
        ),
        "kpi.ue_context.suspend.success_ratio" => ratio(
            "UEContextSuspendRequest fermées en succès (UEContextSuspendResponse) / fermées (UEContextSuspendResponse ou UEContextSuspendFailure)",
            "TS 38.413 V17.4.0 §8.3.7",
            None,
            None,
            &["UEContextSuspendRequest"],
        ),
        "kpi.ue_context.resume.success_ratio" => ratio(
            "UEContextResumeRequest fermées en succès (UEContextResumeResponse) / fermées (UEContextResumeResponse ou UEContextResumeFailure)",
            "TS 38.413 V17.4.0 §8.3.6",
            None,
            None,
            &["UEContextResumeRequest"],
        ),
        // 2.67.5 (lot Paging, option (d1)).
        "kpi.paging.response_ratio" => ratio(
            "Paging NGAP suivis d'une réponse de l'UE (InitialUEMessage du même 5G-S-TMSI, avant le Paging suivant de ce 5G-S-TMSI) / Paging",
            "TS 38.413 V17.4.0 §8.5.1",
            Some("réponse cherchée en ordre de capture, sans horloge (pas de T3513) ; les Paging sans réponse viennent du registre hors session de la génération"),
            None,
            &["Paging"],
        ),
        "kpi.pdu.modify_indication.success_ratio" => ratio(
            "PDU sessions dont le NG-RAN demande la modification (IE 63 de la PDUSessionResourceModifyIndication) confirmées (IE 62 du Confirm) / réglées (IE 62, IE 131 ou absentes du Confirm)",
            "TS 38.413 V17.4.0 §8.2.5",
            None,
            None,
            &["PDUSessionResourceModifyIndication"],
        ),
        "kpi.attach.success_ratio" => ratio(
            "Attach Request fermées en succès / fermées",
            TO_CONFIRM,
            accept_by_ics,
            None,
            &["Attach Request"],
        ),
        "kpi.erab.ics.success_ratio" => ratio(
            "S1AP InitialContextSetupRequest fermées par Response / par Response ou Failure",
            TO_CONFIRM,
            Some("liste d'échec de la réponse non lue : une réponse compte en succès"),
            None,
            &["InitialContextSetupRequest"],
        ),
        "kpi.erab.add.success_ratio" => ratio(
            "S1AP E-RABSetupRequest fermées par E-RABSetupResponse / fermées",
            TO_CONFIRM,
            Some("liste d'échec de la réponse non lue : une réponse compte en succès"),
            None,
            &["E-RABSetupRequest"],
        ),
        "kpi.call.setup_success_ratio" => ratio(
            "INVITE (Call-ID + CSeq) fermés par 2xx / fermés par 2xx, 3xx ou 4xx-6xx (401, 407, 487 exclus ; 2.45.0 : 486 occupé et 480 sans réponse comptés à part, points `busy` et `no_answer`)",
            TO_CONFIRM,
            None,
            Some("sip-linked-to-pfcp"),
            &["INVITE"],
        ),
        "kpi.pdu.drop_ratio" | "kpi.erab.drop_ratio" => ProcedureKpi {
            mode: Mode::Drop(if kpi == "kpi.pdu.drop_ratio" {
                Plane::FiveG
            } else {
                Plane::Lte
            }),
            // 2.40.1 (CLAUDE1 7416535572 §1) — une `UEContextRelease…`
            // libère les ressources radio (AN) des bearers ; la PDU session
            // (ou le bearer EPS) peut rester établie dans le cœur.
            definition: if kpi == "kpi.pdu.drop_ratio" {
                "libérations anormales de ressources PDU (AN) / toutes les libérations de ressources PDU (AN, dont inactivité), à leur instant ; pas une perte de PDU session dans le cœur"
            } else {
                "libérations anormales de ressources E-RAB (AN) / toutes les libérations de ressources E-RAB (AN, dont inactivité), à leur instant ; pas une perte de bearer dans le cœur"
            },
            reference: TO_CONFIRM,
            approximation: None,
            coverage: None,
            proof_messages: if kpi == "kpi.pdu.drop_ratio" {
                &["PDUSessionResourceReleaseCommand", "UEContextReleaseRequest"]
            } else {
                &["E-RABReleaseIndication", "UEContextReleaseRequest"]
            },
        },
        // 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — volume N6.
        "kpi.transport.volume.by_protocol" => ProcedureKpi {
            mode: Mode::Volume(VolumeKpi::ByProtocol),
            definition: "octets des flux N6 (montants + descendants) par protocole : TCP, UDP, QUIC (UDP vers le port 443), ESP (protocole IP 50, 2.67.0) ; `value` = total",
            reference: "RFC 9293 ; RFC 768 ; RFC 9000 ; RFC 4303",
            approximation: Some("QUIC reconnu au port 443 seulement ; tout le volume d'un flux est rangé à son début ; seuls les flux N6 rattachés à une session sont lus"),
            coverage: Some("n6-flows-linked-to-session"),
            proof_messages: &["Traffic flow"],
        },
        "kpi.transport.throughput.dl_mbps" | "kpi.transport.throughput.ul_mbps" => {
            let downlink = kpi == "kpi.transport.throughput.dl_mbps";
            ProcedureKpi {
                mode: Mode::Volume(VolumeKpi::Throughput { downlink }),
                definition: if downlink {
                    "Σ octets descendants × 8 / Σ durée active (dernier − premier paquet) des flux N6, en Mbit/s"
                } else {
                    "Σ octets montants × 8 / Σ durée active (dernier − premier paquet) des flux N6, en Mbit/s"
                },
                reference: TO_CONFIRM,
                approximation: Some("mesuré sur N6 (côté DN), pas sur N3 ; la durée active inclut les silences du flux ; un flux d'un seul instant est exclu ; rangé au début du flux"),
                coverage: Some("n6-flows-linked-to-session"),
                proof_messages: &["Traffic flow"],
            }
        }
        _ if kpi.starts_with("kpi.app.") => {
            let class = match kpi {
                "kpi.app.video" => AppClass::Video,
                "kpi.app.messaging" => AppClass::Messaging,
                "kpi.app.social" => AppClass::Social,
                "kpi.app.web" => AppClass::Web,
                "kpi.app.gaming" => AppClass::Gaming,
                "kpi.app.infrastructure" => AppClass::Infrastructure,
                "kpi.app.unclassified" => AppClass::Unclassified,
                "kpi.app.ott_voice_video" => AppClass::VoiceVideo,
                "kpi.app.download" => AppClass::Download,
                "kpi.app.vpn" => AppClass::Vpn,
                _ => return None,
            };
            ProcedureKpi {
                mode: Mode::Volume(VolumeKpi::App(class)),
                definition: "octets des flux N6 de la catégorie (`value` = montants + descendants), flux, sessions et débit moyen (Σ octets × 8 / Σ durée active, Mbit/s)",
                reference: TO_CONFIRM,
                approximation: Some(match class {
                    AppClass::Infrastructure => "DNS (port 53), NTP (port 123) et domaines « System » de la table de catégories ; rangé au début du flux",
                    AppClass::Web => "SNI de la table « Web », SNI lu hors table (HTTPS générique) et HTTP en clair (TCP 80, 8080) ; rangé au début du flux",
                    AppClass::Unclassified => "TLS ou QUIC sans SNI lisible et ports hors heuristique ; rangé au début du flux",
                    AppClass::VoiceVideo => "SNI des domaines voix et visio OTT de la table version 2, STUN (cookie magique) puis SRTP du même port UE, ou port 3478 ; rangé au début du flux",
                    AppClass::Vpn => "IKE (UDP 500, 4500), OpenVPN (1194), WireGuard (signature d'initiation ou UDP 51820), ESP (protocole IP 50, rangé par le protocole, sans port) ; rangé au début du flux",
                    _ => "catégorie lue dans le SNI TLS ou la requête DNS du flux par la table versionnée d'`oiran-decode` (`app_category_table_version`) ; rangé au début du flux",
                }),
                coverage: Some("n6-flows-linked-to-session"),
                proof_messages: &["Traffic flow"],
            }
        }
        "kpi.handover.lte.success_ratio" => ratio(
            "handovers S1 : HandoverRequired fermés par un HandoverNotify / fermés (Notify, HandoverPreparationFailure ou HandoverCancel)",
            "TS 36.413 §8.4 ; TS 32.425 (§ à confirmer au texte)",
            Some("vu côté source dans la session ; un handover sans fermeture reste en attente, hors dénominateur ; lab mono-cellule : `null` sans tentative"),
            None,
            &["HandoverRequired"],
        ),
        "kpi.handover.x2.preparation_ratio" => ratio(
            "HandoverRequest X2AP fermés par un HandoverRequestAcknowledge / fermés (Acknowledge ou HandoverPreparationFailure)",
            "TS 36.423 V17.4.0 §8.2.1",
            Some("vu sur X2-C, dans la session LTE de l'UE (rattachement 2.67.12) ; une requête sans réponse reste en attente, hors dénominateur"),
            None,
            &["HandoverRequest"],
        ),
        "kpi.endc.sgnb_addition.success_ratio" => ratio(
            "SgNBAdditionRequest X2AP fermés par un Acknowledge / fermés (Acknowledge ou Reject)",
            "TS 36.423 V17.4.0 §8.7.4",
            Some("ajout en PDCP au SgNB : dans la session LTE de l'UE (TEID S1-U) ; en PDCP au MeNB (aucune clé S1) ou avec un TEID sans contexte LTE unique (2.67.14) : registre hors session"),
            None,
            &["SgNBAdditionRequest"],
        ),
        "kpi.handover.xn.preparation_ratio" => ratio(
            "HandoverRequest XnAP fermés par un HandoverRequestAcknowledge / fermés (Acknowledge ou HandoverPreparationFailure)",
            "TS 38.423 V17.4.0 §8.2.1",
            Some("vu sur Xn-C, dans la session 5G de l'UE (rattachement 2.67.19) ; une requête sans réponse reste en attente, hors dénominateur"),
            None,
            &["HandoverRequest"],
        ),
        "kpi.handover.nr.success_ratio" => ratio(
            "handovers N2 (HandoverRequired fermés par HandoverNotify / par Notify, HandoverPreparationFailure ou HandoverCancel) et Xn (PathSwitchRequest fermés par leur Acknowledge / par Acknowledge ou Failure)",
            "TS 38.413 §8.4 ; TS 28.552 (§ à confirmer au texte)",
            Some("`decoder-ngap` 0.8.3 nomme ces procédures : les events antérieurs (`UnknownNGAPProcedure`) ne comptent pas ; un handover sans fermeture reste en attente ; lab mono-cellule : `null` sans tentative"),
            None,
            &["HandoverRequired", "PathSwitchRequest"],
        ),
        "kpi.call.eps_fallback_ratio" => ProcedureKpi {
            mode: Mode::EpsFallback,
            definition: "INVITE initiaux d'une session portant N2 suivis, dans les 30 s, d'un message NGAP de Cause radioNetwork 36 (ims-voice-eps-fallback-or-rat-fallback-triggered) / INVITE initiaux d'une session portant N2",
            reference: "TS 23.502 §4.13.6.1 ; TS 38.413 §9.3.1.2",
            approximation: Some("Cause de premier niveau seulement ; appariement dans la session et la fenêtre de 30 s ; seuls les INVITE rattachés à une session (sip-linked-to-pfcp) sont vus"),
            coverage: Some("sip-linked-to-pfcp"),
            proof_messages: &["INVITE"],
        },
        "kpi.ngap.error_indication.count" => ProcedureKpi {
            mode: Mode::NgapQuality(QualityKpi::ErrorIndications),
            definition: "Error Indication NGAP de la tranche ; par côté émetteur (`from_ran`, `from_amf`, `unknown_side`) et nombre de sessions qui en portent (`sessions`)",
            reference: "TS 38.413 V17.4.0 §8.7.5",
            approximation: Some("côté lu sur le sens publié de l'event (l'Error Indication est émise des deux côtés : sens de la règle par port) ; une Error Indication sans identifiant d'UE n'est dans aucune session et n'est pas comptée"),
            coverage: None,
            proof_messages: &["ErrorIndication"],
        },
        "kpi.nas.non_delivery_ratio" => ProcedureKpi {
            mode: Mode::NgapQuality(QualityKpi::NasNonDelivery),
            definition: "NASNonDeliveryIndication / DownlinkNASTransport, rangés à leur instant",
            reference: "TS 38.413 V17.4.0 §8.6.2, §8.6.3",
            approximation: Some("dénominateur : les seuls DownlinkNASTransport ; les NAS descendants portés par d'autres messages NGAP (Initial Context Setup, PDU Session Resource Setup…) n'y sont pas"),
            coverage: None,
            proof_messages: &["NASNonDeliveryIndication", "DownlinkNASTransport"],
        },
        "kpi.secondary_rat.volume_ul_octets" | "kpi.secondary_rat.volume_dl_octets" => ProcedureKpi {
            mode: Mode::NgapQuality(QualityKpi::SecondaryRatVolume {
                downlink: kpi == "kpi.secondary_rat.volume_dl_octets",
            }),
            definition: "octets portés par le RAT secondaire (EN-DC, NR-DC) déclarés par les Secondary RAT Data Usage Report, somme des périodes du rapport de session PDU ; par RAT (`by_rat`)",
            reference: "TS 38.413 V17.4.0 §8.2.5, §9.3.1.115",
            approximation: Some("rangé à l'instant du rapport, pas aux périodes qu'il couvre ; les rapports par flux QoS ne sont pas additionnés (ils redisent le volume de la session)"),
            coverage: None,
            proof_messages: &["SecondaryRATDataUsageReport"],
        },
        "kpi.decode.success_ratio" => ProcedureKpi {
            mode: Mode::DecodeRate,
            definition: "events publiés en `DECODED` / events publiés, par protocole (`by_protocol`) et au total",
            reference: TO_CONFIRM,
            approximation: Some("compte des events des sessions de l'index, pas des trames vues par la sonde : une trame non décodée qui ne produit aucun event n'est pas au dénominateur"),
            coverage: None,
            proof_messages: &[],
        },
        _ if kpi.starts_with("kpi.transport.") => {
            let (kind, definition, reference) = match kpi {
                "kpi.transport.tcp.rtt_network_ms" => (TransportKpi::RttNetwork, "moyenne de (SYN/ACK − SYN) des flux TCP N6 ouverts par l'UE, en ms (côté réseau, vu de la sonde)", "RFC 9293 §3.5"),
                "kpi.transport.tcp.rtt_ue_ms" => (TransportKpi::RttUe, "moyenne de (ACK − SYN/ACK) des flux TCP N6 ouverts par l'UE, en ms (côté UE, vu de la sonde)", "RFC 9293 §3.5"),
                "kpi.transport.tcp.retransmission_ratio" => (TransportKpi::Retransmission, "segments TCP de données entièrement déjà vus dans leur sens / segments TCP de données", "RFC 9293 §3.10"),
                "kpi.transport.tcp.out_of_order_ratio" => (TransportKpi::OutOfOrder, "segments TCP de données qui commencent au-delà du prochain octet attendu dans leur sens / segments TCP de données", "RFC 9293 §3.10"),
                "kpi.transport.tcp.zero_window_per_flow" => (TransportKpi::ZeroWindow, "segments TCP à fenêtre nulle (hors SYN et RST), en moyenne par flux TCP", "RFC 9293 §3.8.6"),
                "kpi.transport.tcp.rst_ratio" => (TransportKpi::Rst, "flux TCP N6 qui portent un RST / flux TCP N6", "RFC 9293 §3.5.2"),
                "kpi.transport.tcp.setup_success_ratio" => (TransportKpi::TcpSetup, "flux TCP N6 ouverts (SYN, SYN/ACK puis ACK) / flux dont le SYN de l'UE est vu", "RFC 9293 §3.5"),
                "kpi.transport.tls.handshake_ms" => (TransportKpi::TlsHandshake, "moyenne de (premier enregistrement 23 de l'UE − ClientHello) des flux TCP N6, en ms", "RFC 8446 §2"),
                "kpi.transport.dns.success_ratio" => (TransportKpi::DnsSuccess, "réponses DNS sans erreur (RCODE 0) / requêtes DNS de l'UE, sur UDP 53", "RFC 1035 §4.1.1"),
                "kpi.transport.dns.response_ms" => (TransportKpi::DnsResponse, "moyenne de (réponse − requête) des requêtes DNS appariées par identifiant, en ms", "RFC 1035 §4.1.1"),
                _ => return None,
            };
            ProcedureKpi {
                mode: Mode::Transport(kind),
                definition,
                reference,
                approximation: Some(match kind {
                    TransportKpi::Retransmission | TransportKpi::OutOfOrder => "vu de la sonde N6, sans réassemblage : un segment qui comble un trou après un saut compte comme retransmission ; seuls les flux N6 rattachés à une session sont lus",
                    TransportKpi::TlsHandshake => "début d'un segment seulement (un enregistrement à cheval n'est pas lu) ; TLS 1.3 : le Finished chiffré de l'UE clôt la négociation ; seuls les flux N6 rattachés à une session sont lus",
                    TransportKpi::DnsSuccess | TransportKpi::DnsResponse => "UDP 53 seulement (ni DoT, ni DoH) ; au plus 64 requêtes en attente par flux ; seuls les flux N6 rattachés à une session sont lus",
                    _ => "vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus",
                }),
                coverage: Some("n6-flows-linked-to-session"),
                proof_messages: &["Traffic flow"],
            }
        }
        "kpi.tau.success_ratio" => ratio(
            "Tracking Area Update Request fermées par un Accept / fermées (Accept ou Reject)",
            "TS 24.301 §5.5.3 ; TS 32.425 (§ à confirmer au texte)",
            Some("un Accept chiffré n'est pas lu : la tentative reste en attente, hors dénominateur"),
            None,
            &["Tracking Area Update Request"],
        ),
        "kpi.authentication.lte.success_ratio" => ratio(
            "Authentication Request EMM fermées par une Response / fermées (Response, Failure ou Reject)",
            "TS 24.301 §5.4.2",
            None,
            None,
            &["Authentication Request"],
        ),
        "kpi.create_session.success_ratio" => ratio(
            "GTPv2-C Create Session Request fermées par une Response acceptée (cause 16 à 63) / fermées (acceptées ou refusées, cause 64 et plus)",
            "TS 29.274 §7.2.1, Table 8.4-1",
            Some("réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence ; seules les sessions qui portent S11 sont vues"),
            None,
            &["CreateSessionRequest"],
        ),
        "kpi.call.drop_ratio" | "kpi.call.volte.drop_ratio" | "kpi.call.vonr.drop_ratio" => ProcedureKpi {
            mode: Mode::CallDrop,
            definition: "appels établis (2xx) terminés par un BYE en classe anormale (Reason Q.850 38, 41, 102) / appels établis, rangés à leur INVITE",
            reference: "RFC 3261, RFC 3326 ; Q.850",
            approximation: Some(match kpi {
                "kpi.call.drop_ratio" => "BYE sans Reason = fin normale ; coupure RTP, 408 / 5xx en cours d'appel et libération anormale du bearer voix (QCI / 5QI 1) non lus ; un appel encore en cours compte au dénominateur",
                "kpi.call.volte.drop_ratio" => "accès LTE = la session porte S1-MME sans N2 ; mêmes limites que kpi.call.drop_ratio",
                _ => "accès NR = la session porte N2 sans S1-MME ; mêmes limites que kpi.call.drop_ratio",
            }),
            coverage: Some("sip-linked-to-pfcp"),
            proof_messages: &["INVITE", "BYE"],
        },
        "kpi.pfcp.establishment.success_ratio" => ratio(
            "PFCP Session Establishment Request fermées par une Response acceptée (cause 1 à 63) / fermées (acceptées ou refusées, cause 64 et plus)",
            "TS 29.244 §7.5.2, §8.2.1",
            Some("réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence"),
            None,
            &["PFCP Session Establishment Request"],
        ),
        "kpi.pfcp.modification.success_ratio" => ratio(
            "PFCP Session Modification Request fermées par une Response acceptée (cause 1 à 63) / fermées (acceptées ou refusées, cause 64 et plus)",
            "TS 29.244 §7.5.4, §8.2.1",
            Some("réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence"),
            None,
            &["PFCP Session Modification Request"],
        ),
        "kpi.ims.registration.success_ratio" => ratio(
            "REGISTER (Call-ID + CSeq) fermés par 2xx / fermés par une réponse finale ; défi 401 / 407 hors dénominateur",
            "RFC 3261 §10",
            Some("le défi 401 / 407 sort du dénominateur : le REGISTER ré-émis porte la tentative"),
            None,
            &["REGISTER"],
        ),
        "kpi.call.total" => ProcedureKpi {
            mode: Mode::Count,
            definition: "INVITE initiaux (Call-ID + CSeq), à leur instant ; un INVITE refusé par défi 401 / 407 ou abandonné (487) ne compte pas, son INVITE ré-émis compte",
            reference: "RFC 3261 §13",
            approximation: None,
            coverage: Some("sip-linked-to-pfcp"),
            proof_messages: &["INVITE"],
        },
        "kpi.release.data.drop_ratio" | "kpi.release.nr.data.drop_ratio" => ProcedureKpi {
            mode: Mode::ClassDrop(if kpi == "kpi.release.data.drop_ratio" {
                DropScope::Data
            } else {
                DropScope::DataPlane(Plane::FiveG)
            }),
            definition: "bearers de données libérés en classe anormale (radio + réseau) / libérés en classe normale ou anormale, à leur instant ; PDU sessions IMS (un flux 5QI 1, 2 ou 5 demandé) exclues ; mobilité, refus, administratif et cause hors table exclus",
            reference: "TS 28.552, TS 32.425 ; 5QI TS 23.501 Table 5.7.4-1",
            approximation: Some(if kpi == "kpi.release.data.drop_ratio" {
                "LTE : tous les E-RAB (QCI non publié par decoder-s1ap) ; 5G : PDU sessions IMS exclues par leur 5QI"
            } else {
                "PDU session IMS = un flux QoS demandé en 5QI 1, 2 ou 5 (IE 74 ou 71) ; une Release Command retire un ID établi arbitraire"
            }),
            coverage: None,
            proof_messages: &["UEContextReleaseRequest", "PDUSessionResourceReleaseCommand"],
        },
        "kpi.release.global.drop_ratio" => ProcedureKpi {
            mode: Mode::ClassDrop(DropScope::Global),
            definition: "bearers libérés et appels terminés en classe anormale (radio + réseau) / en classe normale ou anormale, à leur instant ; mobilité, refus, administratif, sans réponse et cause hors table exclus",
            reference: "TS 28.554 (§ à confirmer au texte)",
            approximation: Some("fins d'appel classées par leur statut SIP final (486, 487 normales ; 408, 5xx anormales réseau) ; un BYE est une fin normale, l'en-tête Reason Q.850 n'étant pas publié"),
            coverage: None,
            proof_messages: &["UEContextReleaseRequest", "INVITE"],
        },
        "kpi.service_request.lte.success_ratio" => ratio(
            "Service Request EPS fermées en succès (S1AP InitialContextSetupResponse) / fermées (succès ou Service Reject EPS)",
            "TS 24.301 §5.6.1 (§ à confirmer au texte)",
            Some("le Service Request EPS en clair (decoder-nas) ; une ICS Response ferme la dernière procédure NAS EPS ouverte"),
            None,
            &["Service Request"],
        ),
        "kpi.call.pdd_ms" => ProcedureKpi {
            mode: Mode::MeanRingingMs,
            definition: "moyenne de (premier 180 Ringing − INVITE) des INVITE qui ont sonné, en ms",
            reference: "RFC 6076 §4.1 (PDD)",
            approximation: Some("180 seul ; un 183 Session Progress n'est pas compté"),
            coverage: Some("sip-linked-to-pfcp"),
            proof_messages: &["INVITE"],
        },
        "kpi.call.duration_s" => ProcedureKpi {
            mode: Mode::MeanCallDurationS,
            definition: "moyenne de (BYE − réponse 2xx) des appels établis terminés par un BYE (même Call-ID), rangés à leur INVITE, en s",
            reference: "RFC 3261 §15",
            approximation: None,
            coverage: Some("sip-linked-to-pfcp"),
            proof_messages: &["INVITE", "BYE"],
        },
        "kpi.call.volte.setup_success_ratio" | "kpi.call.vonr.setup_success_ratio" => ratio(
            "INVITE (Call-ID + CSeq) fermés par 2xx / fermés par 2xx, 3xx ou 4xx-6xx (401, 407, 487 exclus ; 486 et 480 comptés à part), sur les sessions de cet accès",
            "RFC 3261",
            Some("accès porteur = la session porte S1-MME sans N2 (VoLTE) ou N2 sans S1-MME (VoNR) ; les autres sessions ne comptent dans aucun des deux"),
            Some("sip-linked-to-pfcp"),
            &["INVITE"],
        ),
        "kpi.release.drop_ratio" | "kpi.release.nr.drop_ratio" | "kpi.release.lte.drop_ratio" => {
            ProcedureKpi {
                mode: Mode::ClassDrop(match kpi {
                    "kpi.release.nr.drop_ratio" => DropScope::Plane(Plane::FiveG),
                    "kpi.release.lte.drop_ratio" => DropScope::Plane(Plane::Lte),
                    _ => DropScope::Bearers,
                }),
                definition: "bearers (PDU session 5G, E-RAB LTE) libérés en classe anormale (radio + réseau) / libérés en classe normale ou anormale, à leur instant ; mobilité, refus, administratif et cause hors table exclus",
                reference: "TS 32.425, TS 28.552 ; causes TS 36.413 §9.2.1.3, TS 38.413 §9.3.1.2",
                approximation: Some("tous les bearers de données libérés (E-RAB par défaut et dédiés, PDU sessions IMS comprises) : le type de bearer n'est pas lu"),
                coverage: None,
                proof_messages: match kpi {
                    "kpi.release.nr.drop_ratio" => {
                        &["PDUSessionResourceReleaseCommand", "UEContextReleaseRequest"]
                    }
                    "kpi.release.lte.drop_ratio" => {
                        &["E-RABReleaseIndication", "UEContextReleaseRequest"]
                    }
                    _ => &["UEContextReleaseRequest"],
                },
            }
        }
        "kpi.release.nr.by_cause" | "kpi.release.lte.by_cause" => ProcedureKpi {
            mode: Mode::ClassByCause(if kpi == "kpi.release.nr.by_cause" {
                Plane::FiveG
            } else {
                Plane::Lte
            }),
            definition: "bearers libérés par classe de libération et cause, sur la fenêtre",
            reference: if kpi == "kpi.release.nr.by_cause" {
                "TS 38.413 §9.3.1.2"
            } else {
                "TS 36.413 §9.2.1.3"
            },
            approximation: None,
            coverage: None,
            proof_messages: &["UEContextReleaseRequest", "UEContextReleaseCommand"],
        },
        _ if kpi.starts_with("kpi.release.") => {
            let (plane, class) = release_count(kpi)?;
            ProcedureKpi {
                mode: Mode::ClassCount(plane, class),
                definition: "bearers libérés dans cette classe de libération, à leur instant (seules les libérations d'au moins un bearer établi sont vues)",
                reference: match plane {
                    Plane::FiveG => "TS 38.413 §9.3.1.2 ; TS 24.501",
                    Plane::Lte => "TS 36.413 §9.2.1.3 ; TS 24.301",
                    Plane::Voice => "RFC 3261 ; Q.850",
                },
                approximation: None,
                coverage: None,
                proof_messages: &["UEContextReleaseRequest", "UEContextReleaseCommand"],
            }
        }
        "kpi.registration.setup_ms"
        | "kpi.pdu.setup_ms"
        | "kpi.handover.nr.setup_ms"
        | "kpi.call.setup_ms"
        | "kpi.attach.setup_ms" => ProcedureKpi {
            mode: Mode::MeanSetupMs,
            definition: "moyenne de (réponse − requête) des seules tentatives réussies, en ms",
            reference: TO_CONFIRM,
            // 2.46.0 — l'Attach Complete part chiffré : la fin est la S1AP
            // InitialContextSetupResponse (règle du registre 2.40.0).
            approximation: match kpi {
                "kpi.attach.setup_ms" => Some(
                    "Attach Request → S1AP InitialContextSetupResponse (l'Attach Accept et l'Attach Complete partent chiffrés)",
                ),
                // 2.67.46 (cœur 7653138575) — mesuré : sur un Accept chiffré sans
                // clé, la fin est l'ICS Response NGAP (fermeture provisoire de
                // `procedure_kpis`) ; la valeur servie n'était pas déclarée.
                "kpi.registration.setup_ms" => Some(
                    "Registration Request → Registration Accept ; → InitialContextSetupResponse NGAP en clair quand l'Accept NAS est chiffré sans clé de session",
                ),
                _ => None,
            },
            coverage: (kpi == "kpi.call.setup_ms").then_some("sip-linked-to-pfcp"),
            proof_messages: match kpi {
                "kpi.registration.setup_ms" => &["Registration Request"],
                "kpi.pdu.setup_ms" => &["PDUSessionResourceSetupRequest"],
                // 2.67.8 — Required (ou PathSwitchRequest) → Notify (ou Acknowledge).
                "kpi.handover.nr.setup_ms" => &["HandoverRequired", "PathSwitchRequest"],
                "kpi.attach.setup_ms" => &["Attach Request"],
                _ => &["INVITE"],
            },
        },
        _ => return None,
    })
}

/// 2.44.0 — au plus 100 lignes (classe, cause) servies par fenêtre.
pub(crate) const TOP_RELEASE_CAUSES: usize = 100;

/// 2.44.0 — bearers libérés d'un plan par (classe, domaine, cause) sur la
/// fenêtre, du plus fréquent au moins fréquent ; `unclassified` : cause hors
/// table ou absente.
fn release_causes<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    plane: Plane,
    buckets: &Buckets,
) -> Value {
    let mut counts: BTreeMap<(&'static str, String, String), u64> = BTreeMap::new();
    for entry in entries {
        for release in &entry.procedures.releases {
            if release.plane != plane || buckets.slot(release.at_ns).is_none() {
                continue;
            }
            let class = release.class.map_or("unclassified", ReleaseClass::label);
            let (domain, value) = release
                .cause
                .clone()
                .unwrap_or_else(|| (String::new(), String::new()));
            *counts.entry((class, domain, value)).or_default() += release.weight;
        }
    }
    let mut ranked = counts.into_iter().collect::<Vec<_>>();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    ranked
        .into_iter()
        .take(TOP_RELEASE_CAUSES)
        .map(|((class, domain, value), releases)| {
            json!({"class": class, "domain": domain, "value": value, "releases": releases})
        })
        .collect()
}

/// 2.44.0 — `kpi.release.<plan>.<classe>` : plan et classe comptés.
fn release_count(kpi: &str) -> Option<(Plane, ReleaseClass)> {
    let rest = kpi.strip_prefix("kpi.release.")?;
    let (plane, class) = rest.split_once('.')?;
    let plane = match plane {
        "nr" => Plane::FiveG,
        "lte" => Plane::Lte,
        "vox" => Plane::Voice,
        _ => return None,
    };
    let class = ReleaseClass::ALL
        .into_iter()
        .find(|candidate| candidate.label() == class)?;
    Some((plane, class))
}

/// La tentative compte-t-elle pour ce KPI ?
fn selects(kpi: &str, kind: ProcedureKind) -> bool {
    match kpi {
        "kpi.registration.initial.success_ratio" => {
            kind == ProcedureKind::Registration { initial: true }
        }
        "kpi.registration.success_ratio"
        | "kpi.registration.all.success_ratio"
        | "kpi.registration.setup_ms" => matches!(kind, ProcedureKind::Registration { .. }),
        "kpi.service_request.success_ratio" => kind == ProcedureKind::ServiceRequest,
        "kpi.ics.success_ratio" => kind == ProcedureKind::Ics5g,
        "kpi.pdu.success_ratio" | "kpi.pdu.setup_ms" => kind == ProcedureKind::PduSession,
        "kpi.pdu.modify.success_ratio" => kind == ProcedureKind::PduSessionModify,
        "kpi.pdu.modify_indication.success_ratio" => kind == ProcedureKind::PduSessionModifyIndication,
        "kpi.paging.response_ratio" => kind == ProcedureKind::Paging,
        "kpi.ue_context.modification.success_ratio" => kind == ProcedureKind::UeContextModification,
        "kpi.ue_context.suspend.success_ratio" => kind == ProcedureKind::UeContextSuspend,
        "kpi.ue_context.resume.success_ratio" => kind == ProcedureKind::UeContextResume,
        "kpi.attach.success_ratio" => kind == ProcedureKind::Attach,
        "kpi.erab.ics.success_ratio" => kind == ProcedureKind::IcsLte,
        "kpi.erab.add.success_ratio" => kind == ProcedureKind::ErabSetup,
        "kpi.call.setup_success_ratio"
        | "kpi.call.setup_ms"
        | "kpi.call.total"
        | "kpi.call.pdd_ms"
        | "kpi.call.duration_s"
        | "kpi.call.volte.setup_success_ratio"
        | "kpi.call.vonr.setup_success_ratio"
        | "kpi.call.drop_ratio"
        | "kpi.call.volte.drop_ratio"
        | "kpi.call.vonr.drop_ratio" => kind == ProcedureKind::Call,
        "kpi.attach.setup_ms" => kind == ProcedureKind::Attach,
        "kpi.tau.success_ratio" => kind == ProcedureKind::Tau,
        "kpi.authentication.lte.success_ratio" => kind == ProcedureKind::AuthenticationLte,
        "kpi.create_session.success_ratio" => kind == ProcedureKind::CreateSession,
        "kpi.service_request.lte.success_ratio" => kind == ProcedureKind::ServiceRequestLte,
        "kpi.pfcp.establishment.success_ratio" => kind == ProcedureKind::PfcpEstablishment,
        "kpi.pfcp.modification.success_ratio" => kind == ProcedureKind::PfcpModification,
        "kpi.ims.registration.success_ratio" => kind == ProcedureKind::ImsRegistration,
        "kpi.handover.lte.success_ratio" => kind == ProcedureKind::HandoverLte,
        "kpi.handover.x2.preparation_ratio" => kind == ProcedureKind::HandoverX2Preparation,
        "kpi.endc.sgnb_addition.success_ratio" => kind == ProcedureKind::EndcSgnbAddition,
        "kpi.handover.xn.preparation_ratio" => kind == ProcedureKind::HandoverXnPreparation,
        "kpi.handover.nr.success_ratio" | "kpi.handover.nr.setup_ms" => kind == ProcedureKind::HandoverNr,
        _ => false,
    }
}

/// 2.40.0 — la série d'un KPI de procédure : chaque tentative dans la
/// tranche de SA requête, chaque libération dans celle de son instant.
fn procedure_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    orphans: &[crate::procedure_kpis::ProcedureAttempt],
    kpi: &str,
    spec: &ProcedureKpi,
    buckets: &Buckets,
) -> Vec<Value> {
    // Par tranche : (numérateur, dénominateur) ; pour une moyenne,
    // (somme des durées en ns, nombre d'échantillons). 2.43.0 : une tranche
    // calendaire somme ses numérateurs et ses dénominateurs, jamais une
    // moyenne de ratios ; une moyenne de durées se recalcule sur les
    // échantillons de la tranche.
    let mut counts = vec![(0i128, 0u64); buckets.len()];
    // 2.45.0 — par tranche : appels occupés (486), sans réponse (480).
    let mut apart = vec![(0u64, 0u64); buckets.len()];
    let slot = |at: i128| buckets.slot(at);
    for entry in entries {
        match spec.mode {
            Mode::Drop(plane) => {
                for release in &entry.procedures.releases {
                    if release.plane != plane {
                        continue;
                    }
                    if let Some(index) = slot(release.at_ns) {
                        counts[index].1 += release.weight;
                        if release.abnormal {
                            counts[index].0 += i128::from(release.weight);
                        }
                    }
                }
            }
            // 2.44.0 — classes de libération (`release_class`).
            Mode::ClassDrop(_) | Mode::ClassCount(_, _) => {
                for release in &entry.procedures.releases {
                    let weight = match spec.mode {
                        Mode::ClassDrop(scope) => scope.weight(release),
                        Mode::ClassCount(plane, _) if release.plane == plane => release.weight,
                        _ => 0,
                    };
                    let (Some(class), true) = (release.class, weight > 0) else {
                        continue;
                    };
                    let Some(index) = slot(release.at_ns) else {
                        continue;
                    };
                    match spec.mode {
                        Mode::ClassCount(_, counted) if class == counted => {
                            counts[index].0 += i128::from(weight);
                        }
                        Mode::ClassDrop(_) if class.counts_in_drop_rate() => {
                            counts[index].1 += weight;
                            if class.is_abnormal() {
                                counts[index].0 += i128::from(weight);
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Agrégé sur la fenêtre par `release_causes`, pas par tranche.
            // 2.59.0 — volume, repli EPS et décodage : leurs propres séries.
            Mode::ClassByCause(_) | Mode::Volume(_) | Mode::EpsFallback | Mode::DecodeRate | Mode::NgapQuality(_) => {}
            // 2.47.0 — un enregistrement par flux N6.
            Mode::Transport(kind) => {
                for record in &entry.procedures.transport {
                    let Some(index) = slot(record.at_ns) else {
                        continue;
                    };
                    let (numerator, denominator) = kind.counts(record);
                    counts[index].0 += numerator;
                    counts[index].1 += denominator;
                }
            }
            Mode::Ratio
            | Mode::MeanSetupMs
            | Mode::Count
            | Mode::MeanRingingMs
            | Mode::MeanCallDurationS
            | Mode::CallDrop => {
                // 2.45.0 — VoLTE / VoNR : les seules sessions de cet accès.
                let access = match kpi {
                    "kpi.call.volte.setup_success_ratio" | "kpi.call.volte.drop_ratio" => {
                        Some(Plane::Lte)
                    }
                    "kpi.call.vonr.setup_success_ratio" | "kpi.call.vonr.drop_ratio" => {
                        Some(Plane::FiveG)
                    }
                    _ => None,
                };
                if access.is_some() && session_access(entry) != access {
                    continue;
                }
                for attempt in &entry.procedures.attempts {
                    if !selects(kpi, attempt.kind) {
                        continue;
                    }
                    let Some(index) = slot(attempt.request_ns) else {
                        continue;
                    };
                    // 2.45.0 — occupé (486) et sans réponse (480), comptés à
                    // part dans les points d'un taux d'établissement d'appel.
                    if attempt.kind == ProcedureKind::Call {
                        match attempt.status {
                            Some(486) => apart[index].0 += 1,
                            Some(480) => apart[index].1 += 1,
                            _ => {}
                        }
                    }
                    match (spec.mode, attempt.outcome, attempt.setup_ns) {
                        // Un appel occupé ou sans réponse est un INVITE initial.
                        (Mode::Count, Outcome::Excluded, _)
                            if !matches!(attempt.status, Some(486 | 480)) => {}
                        (Mode::Count, _, _) => counts[index].0 += 1,
                        (Mode::MeanRingingMs, _, _) => {
                            if let Some(ringing) = attempt.ringing_ns {
                                counts[index].0 += ringing - attempt.request_ns;
                                counts[index].1 += 1;
                            }
                        }
                        (Mode::MeanCallDurationS, Outcome::Success, Some(setup_ns)) => {
                            if let Some(ended) = attempt.ended_ns {
                                counts[index].0 += ended - (attempt.request_ns + setup_ns);
                                counts[index].1 += 1;
                            }
                        }
                        (Mode::CallDrop, Outcome::Success, _) => {
                            counts[index].1 += 1;
                            if attempt.end_class.is_some_and(|class| class.is_abnormal()) {
                                counts[index].0 += 1;
                            }
                        }
                        (Mode::Ratio, Outcome::Success, _) => {
                            counts[index].0 += 1;
                            counts[index].1 += 1;
                        }
                        (Mode::Ratio, Outcome::Failure, _) => counts[index].1 += 1,
                        (Mode::MeanSetupMs, Outcome::Success, Some(setup_ns)) => {
                            counts[index].0 += setup_ns;
                            counts[index].1 += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    // 2.67.5 (lot Paging, option (d1)) — le registre hors session (Paging sans
    // réponse) : ses tentatives comptent dans un taux comme celles des
    // sessions, à l'instant de leur requête.
    if spec.mode == Mode::Ratio {
        for attempt in orphans.iter().filter(|attempt| selects(kpi, attempt.kind)) {
            let Some(index) = slot(attempt.request_ns) else {
                continue;
            };
            match attempt.outcome {
                Outcome::Success => {
                    counts[index].0 += 1;
                    counts[index].1 += 1;
                }
                Outcome::Failure => counts[index].1 += 1,
                _ => {}
            }
        }
    }
    counts
        .into_iter()
        .enumerate()
        .map(|(index, (numerator, denominator))| {
            // 2.44.0 — un compte : `null` en calendaire quand il est nul.
            if matches!(spec.mode, Mode::Count | Mode::ClassCount(_, _)) {
                let value = if buckets.is_calendar() && numerator == 0 {
                    Value::Null
                } else {
                    json!(numerator as u64)
                };
                return buckets.stamp(index, json!({ "value": value }));
            }
            // 2.45.0 — PDD en ms, durée d'appel en s.
            let scale = match spec.mode {
                Mode::MeanSetupMs | Mode::MeanRingingMs => Some(1_000_000.0),
                Mode::MeanCallDurationS => Some(1_000_000_000.0),
                Mode::Transport(kind) => kind.mean_scale(),
                _ => None,
            };
            if let Some(scale) = scale {
                let value = if denominator == 0 {
                    Value::Null
                } else {
                    json!(numerator as f64 / denominator as f64 / scale)
                };
                return buckets.stamp(index, json!({"value": value, "samples": denominator}));
            }
            let value = if denominator == 0 {
                Value::Null
            } else {
                json!(numerator as f64 / denominator as f64)
            };
            let mut point = json!({
                "value": value,
                "numerator": numerator as u64,
                "denominator": denominator,
            });
            // 2.45.0 — taux d'établissement d'appel : 486 et 480 à part.
            if kpi.starts_with("kpi.call.") && kpi.ends_with("setup_success_ratio") {
                point["busy"] = json!(apart[index].0);
                point["no_answer"] = json!(apart[index].1);
            }
            buckets.stamp(index, point)
        })
        .collect()
}
/// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — la série d'un KPI de
/// volume N6 : chaque flux dans la tranche de son début.
fn volume_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kind: VolumeKpi,
    buckets: &Buckets,
    keep: &dyn Fn(&crate::procedure_kpis::TransportRecord) -> bool,
) -> Vec<Value> {
    #[derive(Clone, Default)]
    struct Tally {
        flows: u64,
        sessions: u64,
        ul_bytes: u64,
        dl_bytes: u64,
        active_ns: i128,
        active_ul: u64,
        active_dl: u64,
        by_protocol: [u64; 4],
    }
    let mut tallies = vec![Tally::default(); buckets.len()];
    for entry in entries {
        let mut touched = vec![false; buckets.len()];
        for record in &entry.procedures.transport {
            let Some(protocol) = record.protocol else {
                continue;
            };
            if let VolumeKpi::App(class) = kind {
                if record.app != Some(class) {
                    continue;
                }
            }
            if !keep(record) {
                continue;
            }
            let Some(index) = buckets.slot(record.at_ns) else {
                continue;
            };
            let tally = &mut tallies[index];
            tally.flows += 1;
            touched[index] = true;
            tally.ul_bytes = tally.ul_bytes.saturating_add(record.ul_bytes);
            tally.dl_bytes = tally.dl_bytes.saturating_add(record.dl_bytes);
            if record.active_ns > 0 {
                tally.active_ns += record.active_ns;
                tally.active_ul = tally.active_ul.saturating_add(record.ul_bytes);
                tally.active_dl = tally.active_dl.saturating_add(record.dl_bytes);
            }
            let slot = match protocol {
                FlowProtocol::Tcp => 0,
                FlowProtocol::Udp => 1,
                FlowProtocol::Quic => 2,
                FlowProtocol::Esp => 3,
            };
            tally.by_protocol[slot] = tally.by_protocol[slot]
                .saturating_add(record.ul_bytes.saturating_add(record.dl_bytes));
        }
        for (index, touched) in touched.into_iter().enumerate() {
            if touched {
                tallies[index].sessions += 1;
            }
        }
    }
    let mbps = |bytes: u64, active_ns: i128| {
        if active_ns <= 0 {
            Value::Null
        } else {
            json!(bytes as f64 * 8.0 * 1_000.0 / active_ns as f64)
        }
    };
    tallies
        .into_iter()
        .enumerate()
        .map(|(index, tally)| {
            let total = tally.ul_bytes.saturating_add(tally.dl_bytes);
            let volume = if tally.flows == 0 && buckets.is_calendar() {
                Value::Null
            } else {
                json!(total)
            };
            let point = match kind {
                VolumeKpi::ByProtocol => json!({
                    "value": volume,
                    "tcp_bytes": tally.by_protocol[0],
                    "udp_bytes": tally.by_protocol[1],
                    "quic_bytes": tally.by_protocol[2],
                    "esp_bytes": tally.by_protocol[3],
                    "flows": tally.flows,
                }),
                VolumeKpi::Throughput { downlink } => json!({
                    "value": mbps(
                        if downlink { tally.active_dl } else { tally.active_ul },
                        tally.active_ns,
                    ),
                    "bytes": if downlink { tally.active_dl } else { tally.active_ul },
                    "active_s": tally.active_ns as f64 / 1_000_000_000.0,
                    "flows": tally.flows,
                }),
                VolumeKpi::App(_) => json!({
                    "value": volume,
                    "dl_bytes": tally.dl_bytes,
                    "ul_bytes": tally.ul_bytes,
                    "flows": tally.flows,
                    "sessions": tally.sessions,
                    "throughput_mbps": mbps(
                        tally.active_ul.saturating_add(tally.active_dl),
                        tally.active_ns,
                    ),
                }),
            };
            buckets.stamp(index, point)
        })
        .collect()
}

/// 2.59.0 (NR-011) — INVITE initiaux d'une session portant N2, et ceux que
/// suit un repli EPS dans la fenêtre, rangés à leur INVITE.
fn eps_fallback_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    buckets: &Buckets,
) -> Vec<Value> {
    let mut counts = vec![(0u64, 0u64); buckets.len()];
    for entry in entries {
        if !entry.interfaces.iter().any(|interface| interface == "N2") {
            continue;
        }
        for attempt in &entry.procedures.attempts {
            // Comme `kpi.call.total` : un INVITE exclu (défi, abandon) ne
            // compte pas, sauf occupé (486) ou sans réponse (480).
            if attempt.kind != ProcedureKind::Call
                || (attempt.outcome == Outcome::Excluded
                    && !matches!(attempt.status, Some(486 | 480)))
            {
                continue;
            }
            let Some(index) = buckets.slot(attempt.request_ns) else {
                continue;
            };
            counts[index].1 += 1;
            let request = attempt.request_ns;
            if entry
                .procedures
                .eps_fallbacks
                .iter()
                .any(|&at| at >= request && at <= request + EPS_FALLBACK_WINDOW_NS)
            {
                counts[index].0 += 1;
            }
        }
    }
    counts
        .into_iter()
        .enumerate()
        .map(|(index, (numerator, denominator))| {
            let value = if denominator == 0 {
                Value::Null
            } else {
                json!(numerator as f64 / denominator as f64)
            };
            buckets.stamp(
                index,
                json!({"value": value, "numerator": numerator, "denominator": denominator}),
            )
        })
        .collect()
}

/// 2.67.11 (KPI du lot 6) — la série d'un KPI d'erreur ou de qualité NGAP,
/// chaque message rangé à son instant.
fn ngap_quality_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kind: QualityKpi,
    buckets: &Buckets,
) -> Vec<Value> {
    use crate::procedure_kpis::NgapQualityKind as Q;
    #[derive(Clone, Default)]
    struct Slot {
        from_ran: u64,
        from_amf: u64,
        unknown_side: u64,
        sessions: u64,
        non_delivered: u64,
        downlink_nas: u64,
        reports: u64,
        octets: u64,
        by_rat: BTreeMap<String, u64>,
    }
    let mut slots = vec![Slot::default(); buckets.len()];
    for entry in entries {
        let mut touched = vec![false; buckets.len()];
        for record in &entry.procedures.ngap_quality {
            let Some(index) = buckets.slot(record.at_ns) else { continue };
            let slot = &mut slots[index];
            match (kind, record.kind) {
                (QualityKpi::ErrorIndications, Q::ErrorIndicationRan) => slot.from_ran += 1,
                (QualityKpi::ErrorIndications, Q::ErrorIndicationAmf) => slot.from_amf += 1,
                (QualityKpi::ErrorIndications, Q::ErrorIndicationUnknownSide) => slot.unknown_side += 1,
                (QualityKpi::NasNonDelivery, Q::NasNonDelivery) => slot.non_delivered += 1,
                (QualityKpi::NasNonDelivery, Q::DownlinkNas) => slot.downlink_nas += 1,
                (QualityKpi::SecondaryRatVolume { downlink }, Q::SecondaryRat) => {
                    let octets = if downlink { record.dl_octets } else { record.ul_octets };
                    slot.reports += 1;
                    slot.octets = slot.octets.saturating_add(octets);
                    let rat = record.rat.clone().unwrap_or_default();
                    let by_rat = slot.by_rat.entry(rat).or_default();
                    *by_rat = by_rat.saturating_add(octets);
                }
                _ => continue,
            }
            if matches!(record.kind, Q::ErrorIndicationRan | Q::ErrorIndicationAmf | Q::ErrorIndicationUnknownSide) {
                touched[index] = true;
            }
        }
        for (index, touched) in touched.into_iter().enumerate() {
            slots[index].sessions += u64::from(touched);
        }
    }
    slots
        .into_iter()
        .enumerate()
        .map(|(index, slot)| {
            let point = match kind {
                QualityKpi::ErrorIndications => json!({
                    "value": slot.from_ran + slot.from_amf + slot.unknown_side,
                    "from_ran": slot.from_ran,
                    "from_amf": slot.from_amf,
                    "unknown_side": slot.unknown_side,
                    "sessions": slot.sessions,
                }),
                QualityKpi::NasNonDelivery => json!({
                    "value": if slot.downlink_nas == 0 {
                        Value::Null
                    } else {
                        json!(slot.non_delivered as f64 / slot.downlink_nas as f64)
                    },
                    "numerator": slot.non_delivered,
                    "denominator": slot.downlink_nas,
                }),
                QualityKpi::SecondaryRatVolume { .. } => json!({
                    "value": slot.octets,
                    "reports": slot.reports,
                    "by_rat": slot.by_rat,
                }),
            };
            buckets.stamp(index, point)
        })
        .collect()
}

/// 2.59.0 (PLT-008) — events décodés / events, par tranche et protocole.
fn decode_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    buckets: &Buckets,
) -> Vec<Value> {
    let mut counts: Vec<BTreeMap<&str, (u64, u64)>> = vec![BTreeMap::new(); buckets.len()];
    for entry in entries {
        for tally in &entry.procedures.decoding {
            let Some(index) = buckets.slot(tally.minute_ns) else {
                continue;
            };
            let slot = counts[index].entry(tally.protocol.as_str()).or_default();
            slot.0 += u64::from(tally.decoded);
            slot.1 += u64::from(tally.total);
        }
    }
    counts
        .into_iter()
        .enumerate()
        .map(|(index, by_protocol)| {
            let (numerator, denominator) = by_protocol.values().fold((0u64, 0u64), |sum, value| {
                (sum.0 + value.0, sum.1 + value.1)
            });
            let value = if denominator == 0 {
                Value::Null
            } else {
                json!(numerator as f64 / denominator as f64)
            };
            let protocols: serde_json::Map<String, Value> = by_protocol
                .into_iter()
                .map(|(protocol, (decoded, total))| {
                    (
                        protocol.to_owned(),
                        json!({"decoded": decoded, "total": total}),
                    )
                })
                .collect();
            buckets.stamp(
                index,
                json!({
                    "value": value,
                    "numerator": numerator,
                    "denominator": denominator,
                    "by_protocol": protocols,
                }),
            )
        })
        .collect()
}

/// Au plus 500 tranches ; une tranche dure au moins 60 s.
pub(crate) const MAX_BUCKETS: i128 = 500;
pub(crate) const MIN_STEP_S: u64 = 60;
/// `kpi.causes.top` : les 10 causes d'échec les plus fréquentes.
pub(crate) const TOP_CAUSES: usize = 10;

/// 2.43.0 (cœur OIRAN-POLARIS #13 7428427384 §2) — granularité calendaire
/// UTC de `/kpi/series` : `15m`, `1h`, `1d`, `1w` (semaine du lundi), `1M`
/// (mois calendaire réel, jamais 30 jours).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Granularity {
    Min15,
    Hour,
    Day,
    Week,
    Month,
}

const NS_PER_S: i128 = 1_000_000_000;
pub(crate) const DAY_NS: i128 = 86_400 * NS_PER_S;

impl Granularity {
    /// `1M` (mois) et `1m` sont distincts : `1m` est refusé.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Some(match text.trim() {
            "15m" => Self::Min15,
            "1h" => Self::Hour,
            "1d" => Self::Day,
            "1w" => Self::Week,
            "1M" => Self::Month,
            _ => return None,
        })
    }

    fn label(self) -> &'static str {
        match self {
            Self::Min15 => "15m",
            Self::Hour => "1h",
            Self::Day => "1d",
            Self::Week => "1w",
            Self::Month => "1M",
        }
    }

    /// Durée d'une tranche pleine en secondes ; `None` pour le mois.
    fn fixed_s(self) -> Option<u64> {
        match self {
            Self::Min15 => Some(900),
            Self::Hour => Some(3_600),
            Self::Day => Some(86_400),
            Self::Week => Some(604_800),
            Self::Month => None,
        }
    }

    /// La première frontière calendaire UTC strictement après `at`.
    fn next_boundary(self, at: i128) -> i128 {
        match self {
            Self::Month => {
                let (year, month, _) = civil_from_days(at.div_euclid(DAY_NS) as i64);
                let (year, month) = if month == 12 {
                    (year + 1, 1)
                } else {
                    (year, month + 1)
                };
                i128::from(days_from_civil(year, month, 1)) * DAY_NS
            }
            Self::Week => {
                // Le jour 4 de l'époque (1970-01-05) est un lundi.
                let monday = 4 * DAY_NS;
                let week = 7 * DAY_NS;
                (at - monday).div_euclid(week) * week + week + monday
            }
            fixed => {
                let step = i128::from(fixed.fixed_s().unwrap_or(900)) * NS_PER_S;
                at.div_euclid(step) * step + step
            }
        }
    }

    fn is_boundary(self, at: i128) -> bool {
        self.next_boundary(at - 1) == at
    }
}

/// Date civile (année, mois, jour) d'un nombre de jours depuis 1970-01-01
/// (H. Hinnant, comme `ie_tree::ntp_seconds_to_utc`).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// Nombre de jours depuis 1970-01-01 d'une date civile (H. Hinnant).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` d'un jour UTC.
pub(crate) fn utc_date(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Le découpage demandé : un pas fixe en secondes (`step`, contrat 2.36.0
/// inchangé) ou une granularité calendaire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Bucketing {
    Step(u64),
    Calendar(Granularity),
}

/// Les tranches de `[from_ns, to_ns)`. En calendaire, la première commence à
/// `from_ns` et la dernière finit à `to_ns` : une tranche coupée par la
/// fenêtre est servie `partial: true`, jamais étendue hors de la fenêtre.
pub(crate) struct Buckets {
    starts: Vec<i128>,
    to_ns: i128,
    bucketing: Bucketing,
}

impl Buckets {
    fn new(from_ns: i128, to_ns: i128, bucketing: Bucketing) -> Result<Self, &'static str> {
        let starts = match bucketing {
            Bucketing::Step(step_s) => {
                let step_ns = i128::from(step_s) * NS_PER_S;
                let count = (to_ns - from_ns + step_ns - 1) / step_ns;
                if count > MAX_BUCKETS {
                    return Err("KPI_TOO_MANY_BUCKETS");
                }
                (0..count).map(|index| from_ns + index * step_ns).collect()
            }
            Bucketing::Calendar(granularity) => {
                let mut starts = vec![from_ns];
                let mut at = from_ns;
                loop {
                    let next = granularity.next_boundary(at);
                    if next >= to_ns {
                        break;
                    }
                    if starts.len() as i128 >= MAX_BUCKETS {
                        return Err("KPI_TOO_MANY_BUCKETS");
                    }
                    starts.push(next);
                    at = next;
                }
                starts
            }
        };
        Ok(Self {
            starts,
            to_ns,
            bucketing,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.starts.len()
    }

    fn is_calendar(&self) -> bool {
        matches!(self.bucketing, Bucketing::Calendar(_))
    }

    /// La tranche qui contient `at`, hors fenêtre `None`.
    pub(crate) fn slot(&self, at: i128) -> Option<usize> {
        let from_ns = *self.starts.first()?;
        if at < from_ns || at >= self.to_ns {
            return None;
        }
        Some(self.starts.partition_point(|start| *start <= at) - 1)
    }

    /// Un point : `t_ns` (début de tranche) ; en calendaire, aussi
    /// `t_end_ns` (fin exclue) et `partial`.
    pub(crate) fn stamp(&self, index: usize, mut point: Value) -> Value {
        let start = self.starts[index];
        point["t_ns"] = json!(start.to_string());
        if let Bucketing::Calendar(granularity) = self.bucketing {
            let end = self.starts.get(index + 1).copied().unwrap_or(self.to_ns);
            point["t_end_ns"] = json!(end.to_string());
            point["partial"] =
                json!(!(granularity.is_boundary(start) && granularity.is_boundary(end)));
        }
        point
    }

    /// Les champs de fenêtre : `step_s` (contrat 2.36.0) ; en calendaire,
    /// `granularity`, `calendar: "UTC"` et `step_s` = durée d'une tranche
    /// pleine (`null` pour `1M`).
    pub(crate) fn window(&self, kpi: &str, from_ns: i128) -> Value {
        let mut window = json!({
            "kpi": kpi,
            "from_ns": from_ns.to_string(),
            "to_ns": self.to_ns.to_string(),
            "source": "session_filter_index",
        });
        match self.bucketing {
            Bucketing::Step(step_s) => window["step_s"] = json!(step_s),
            Bucketing::Calendar(granularity) => {
                window["step_s"] = json!(granularity.fixed_s());
                window["granularity"] = json!(granularity.label());
                window["calendar"] = json!("UTC");
            }
        }
        window
    }
}

/// La série `kpi` sur `[from_ns, to_ns)` par tranches de `step_s` secondes.
/// Une session compte dans la tranche de son `first_timestamp_ns` ; une
/// session sans horodatage valide ne compte nulle part. Erreur : un code
/// stable (`KPI_UNKNOWN`, `KPI_STEP_INVALID`, `KPI_WINDOW_INVALID`,
/// `KPI_TOO_MANY_BUCKETS`). 2.43.0 : la route passe par `kpi_series_with` ;
/// cette forme reste celle des gardes 2.36.0 à 2.40.1.
#[cfg(test)]
pub(crate) fn kpi_series<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kpi: &str,
    from_ns: i128,
    to_ns: i128,
    step_s: u64,
) -> Result<Value, &'static str> {
    kpi_series_with(entries, kpi, from_ns, to_ns, Bucketing::Step(step_s))
}

/// Les bornes communes : pas d'au moins 60 s, fenêtre non vide, au plus
/// `MAX_BUCKETS` tranches.
pub(crate) fn validated_buckets(
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Buckets, &'static str> {
    if matches!(bucketing, Bucketing::Step(step_s) if step_s < MIN_STEP_S) {
        return Err("KPI_STEP_INVALID");
    }
    if to_ns <= from_ns {
        return Err("KPI_WINDOW_INVALID");
    }
    Buckets::new(from_ns, to_ns, bucketing)
}

/// 2.44.0 — la série d'un KPI du catalogue qui n'est pas calculé ici
/// (`not_computed`, `not_decoded`, `served_elsewhere`) : les mêmes tranches,
/// chaque valeur `null`, jamais 0.
pub(crate) fn null_series(
    code: &str,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Value, &'static str> {
    let buckets = validated_buckets(from_ns, to_ns, bucketing)?;
    let mut out = buckets.window(code, from_ns);
    out["source"] = Value::Null;
    out["points"] = (0..buckets.len())
        .map(|index| buckets.stamp(index, json!({ "value": Value::Null })))
        .collect();
    Ok(out)
}

/// 2.67.0-b (cœur OIRAN-POLARIS #14 7613887163 ; audit DEV 7614131924) —
/// une dimension de ventilation des KPI de volume N6 (APP-001 à APP-010,
/// TRP-001), lue sur le registre de la session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FlowDimension {
    Technology,
    Method,
    Category,
}

impl FlowDimension {
    fn name(self) -> &'static str {
        match self {
            FlowDimension::Technology => "technology",
            FlowDimension::Method => "method",
            FlowDimension::Category => "category",
        }
    }

    /// La valeur d'un flux : `null` quand le registre ne la porte pas.
    fn value(self, record: &crate::procedure_kpis::TransportRecord) -> Value {
        match self {
            FlowDimension::Technology => json!(record.technology),
            FlowDimension::Method => json!(record.method),
            FlowDimension::Category => record.app.map_or(Value::Null, |class| json!(class)),
        }
    }
}

/// `technology`, `method`, `category`, une ou deux, distinctes.
pub(crate) fn flow_dimensions(text: &str) -> Result<Vec<FlowDimension>, &'static str> {
    let mut out = Vec::new();
    for field in text.split(',') {
        let dimension = match field {
            "technology" => FlowDimension::Technology,
            "method" => FlowDimension::Method,
            "category" => FlowDimension::Category,
            _ => return Err("KPI_DIMENSIONS_UNSUPPORTED"),
        };
        if out.contains(&dimension) {
            return Err("KPI_DIMENSIONS_UNSUPPORTED");
        }
        out.push(dimension);
    }
    if out.is_empty() || out.len() > 2 {
        return Err("KPI_DIMENSIONS_UNSUPPORTED");
    }
    Ok(out)
}

/// 2.67.0-b — la série totale d'un KPI de volume N6, plus une sous-série par
/// valeur des dimensions demandées (mêmes tranches). Chaque flux tombe dans
/// une seule sous-série : la somme des sous-séries égale la série totale en
/// flux et en octets (pas en sessions : une session peut porter plusieurs
/// valeurs). Un KPI qui n'est pas de volume N6 : `KPI_DIMENSIONS_UNSUPPORTED`.
pub(crate) fn kpi_series_with_dimensions<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kpi: &str,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
    dimensions: &[FlowDimension],
) -> Result<Value, &'static str> {
    let Some(ProcedureKpi { mode: Mode::Volume(kind), .. }) = procedure_kpi(kpi) else {
        return Err("KPI_DIMENSIONS_UNSUPPORTED");
    };
    let entries: Vec<&SessionFilterEntry> = entries.collect();
    let mut out = kpi_series_with(entries.iter().copied(), kpi, from_ns, to_ns, bucketing)?;
    let buckets = validated_buckets(from_ns, to_ns, bucketing)?;
    let key_of = |record: &crate::procedure_kpis::TransportRecord| {
        dimensions.iter().map(|dimension| dimension.value(record)).collect::<Vec<Value>>()
    };
    // Les valeurs présentes dans la fenêtre, dans un ordre stable.
    let mut keys: Vec<Vec<Value>> = Vec::new();
    for entry in &entries {
        for record in &entry.procedures.transport {
            if record.protocol.is_none() || buckets.slot(record.at_ns).is_none() {
                continue;
            }
            if let VolumeKpi::App(class) = kind {
                if record.app != Some(class) {
                    continue;
                }
            }
            let key = key_of(record);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys.sort_by_key(|key| serde_json::to_string(key).unwrap_or_default());
    let series: Vec<Value> = keys
        .into_iter()
        .map(|key| {
            let points = volume_series(entries.iter().copied(), kind, &buckets, &|record| key_of(record) == key);
            let labels: serde_json::Map<String, Value> = dimensions
                .iter()
                .zip(key)
                .map(|(dimension, value)| (dimension.name().to_owned(), value))
                .collect();
            json!({"key": labels, "points": points})
        })
        .collect();
    out["dimensions"] = json!(dimensions.iter().map(|dimension| dimension.name()).collect::<Vec<_>>());
    out["series"] = Value::Array(series);
    Ok(out)
}

/// 2.43.0 — la même série, par pas fixe ou par granularité calendaire UTC.
pub(crate) fn kpi_series_with<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    kpi: &str,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Value, &'static str> {
    kpi_series_with_orphans(entries, &[], kpi, from_ns, to_ns, bucketing)
}

/// 2.67.5 (lot Paging, option (d1)) — la même série, avec le registre hors
/// session de l'index (Paging sans réponse) pour les taux qui le lisent.
pub(crate) fn kpi_series_with_orphans<'a>(
    entries: impl Iterator<Item = &'a SessionFilterEntry>,
    orphans: &[crate::procedure_kpis::ProcedureAttempt],
    kpi: &str,
    from_ns: i128,
    to_ns: i128,
    bucketing: Bucketing,
) -> Result<Value, &'static str> {
    if !KPI_IDS.contains(&kpi) {
        return Err("KPI_UNKNOWN");
    }
    let buckets = validated_buckets(from_ns, to_ns, bucketing)?;
    if let Some(spec) = procedure_kpi(kpi) {
        let mut out = buckets.window(kpi, from_ns);
        // 2.44.0 — par classe et cause : agrégé sur la fenêtre.
        match spec.mode {
            Mode::ClassByCause(plane) => {
                out["releases_by_cause"] = release_causes(entries, plane, &buckets);
            }
            Mode::Volume(kind) => {
                out["points"] = Value::Array(volume_series(entries, kind, &buckets, &|_| true));
            }
            Mode::EpsFallback => {
                out["points"] = Value::Array(eps_fallback_series(entries, &buckets));
            }
            Mode::DecodeRate => {
                out["points"] = Value::Array(decode_series(entries, &buckets));
            }
            Mode::NgapQuality(kind) => {
                out["points"] = Value::Array(ngap_quality_series(entries, kind, &buckets));
            }
            _ => {
                out["points"] = Value::Array(procedure_series(entries, orphans, kpi, &spec, &buckets));
            }
        }
        let mut proof_messages = Vec::new();
        for name in spec.proof_messages {
            proof_messages.push(json!({ "name": name }));
        }
        out["counting"] = json!(match spec.mode {
            Mode::Drop(_) | Mode::ClassDrop(_) | Mode::ClassCount(_, _) | Mode::ClassByCause(_) => {
                "releases"
            }
            Mode::Transport(_) | Mode::Volume(_) => "n6_flows",
            Mode::DecodeRate => "events",
            Mode::NgapQuality(_) => "ngap_messages",
            _ => "procedure_attempts",
        });
        out["definition"] = json!(spec.definition);
        out["reference"] = json!(spec.reference);
        out["approximation"] = json!(spec.approximation);
        out["coverage"] = json!(spec.coverage);
        out["proof"] = json!({
            "route": "/api/v1/sessions/filter",
            "body": { "messages": proof_messages },
        });
        return Ok(out);
    }
    // Par tranche : sessions, sessions en échec ; et les causes d'échec sur
    // la fenêtre. (2.40.0 : Registration et PDU se lisent dans les compteurs
    // de procédure, plus haut.)
    // 2.44.0 — et les sessions portant N2 (NR), S1-MME (LTE) ; la somme des
    // durées (fin − début) et leur nombre.
    // 2.59.0 — et les sessions portant N2 et S1-MME ; les pseudonymes
    // d'abonné distincts (GLB-002).
    let mut counts = vec![[0u64; 5]; buckets.len()];
    let mut subscribers: Vec<std::collections::BTreeSet<&str>> =
        vec![std::collections::BTreeSet::new(); buckets.len()];
    let mut durations = vec![(0i128, 0u64); buckets.len()];
    let mut causes: BTreeMap<(String, String), u64> = BTreeMap::new();
    for entry in entries {
        let Some(first) = entry.first_timestamp_ns else {
            continue;
        };
        let Some(index) = buckets.slot(first) else {
            continue;
        };
        let bucket = &mut counts[index];
        bucket[0] += 1;
        if entry.has_failure {
            bucket[1] += 1;
        }
        if entry.interfaces.iter().any(|interface| interface == "N2") {
            bucket[2] += 1;
        }
        if entry
            .interfaces
            .iter()
            .any(|interface| interface == "S1-MME")
        {
            bucket[3] += 1;
            if entry.interfaces.iter().any(|interface| interface == "N2") {
                bucket[4] += 1;
            }
        }
        subscribers[index].extend(entry.procedures.subscribers.iter().map(String::as_str));
        if let Some(last) = entry.last_timestamp_ns {
            durations[index].0 += last - first;
            durations[index].1 += 1;
        }
        for (domain, value, is_failure) in &entry.causes {
            if *is_failure {
                *causes.entry((domain.clone(), value.clone())).or_default() += 1;
            }
        }
    }
    let window = buckets.window(kpi, from_ns);
    if kpi == "kpi.causes.top" {
        let mut ranked = causes.into_iter().collect::<Vec<_>>();
        ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        let mut out = window;
        out["causes"] = ranked
            .into_iter()
            .take(TOP_CAUSES)
            .map(|((domain, value), sessions)| {
                json!({"domain": domain, "value": value, "sessions": sessions})
            })
            .collect();
        return Ok(out);
    }
    let ratio = |numerator: u64, denominator: u64| {
        let value = if denominator == 0 {
            Value::Null
        } else {
            json!(numerator as f64 / denominator as f64)
        };
        (value, numerator, denominator)
    };
    let points = counts
        .iter()
        .enumerate()
        .map(|(index, bucket)| {
            // 2.43.0 (7428427384 §2) — en calendaire, une tranche sans
            // session vaut `null`, jamais 0 ; le pas fixe (2.36.0) est
            // inchangé.
            let count = |value: u64| {
                if buckets.is_calendar() && bucket[0] == 0 {
                    Value::Null
                } else {
                    json!(value)
                }
            };
            let point = match kpi {
                "kpi.sessions.total" => json!({"value": count(bucket[0])}),
                "kpi.sessions.failed" => json!({"value": count(bucket[1])}),
                // 2.44.0 (GLB-003) — sessions sans échec / sessions.
                "kpi.sessions.success_ratio" => {
                    let (value, numerator, denominator) = ratio(bucket[0] - bucket[1], bucket[0]);
                    json!({
                        "value": value,
                        "numerator": numerator,
                        "denominator": denominator,
                    })
                }
                // 2.44.0 (NR-001, LTE-001) — par interface portée.
                "kpi.sessions.nr.total" => json!({"value": count(bucket[2])}),
                "kpi.sessions.lte.total" => json!({"value": count(bucket[3])}),
                // 2.59.0 (GLB-002) — pseudonymes d'abonné distincts des
                // sessions qui commencent dans la tranche.
                "kpi.sessions.distinct_ue" => {
                    json!({"value": count(subscribers[index].len() as u64)})
                }
                // 2.59.0 (GLB-005) — sessions par technologie d'accès portée.
                "kpi.sessions.rat_share" => json!({
                    "value": count(bucket[0]),
                    "lte": bucket[3] - bucket[4],
                    "nr_sa": bucket[2] - bucket[4],
                    "lte_and_nr": bucket[4],
                    "other": bucket[0] - (bucket[2] + bucket[3] - bucket[4]),
                }),
                // 2.44.0 (GLB-006) — moyenne de (fin − début), en secondes.
                "kpi.sessions.duration_s" => {
                    let (sum, samples) = durations[index];
                    let value = if samples == 0 {
                        Value::Null
                    } else {
                        json!(sum as f64 / samples as f64 / 1_000_000_000.0)
                    };
                    json!({"value": value, "samples": samples})
                }
                _ => {
                    // Seul ratio restant ici : `kpi.sessions.failure_ratio`.
                    let (value, numerator, denominator) = ratio(bucket[1], bucket[0]);
                    json!({
                        "value": value,
                        "numerator": numerator,
                        "denominator": denominator,
                    })
                }
            };
            buckets.stamp(index, point)
        })
        .collect::<Vec<_>>();
    let mut out = window;
    out["points"] = Value::Array(points);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const MINUTE: i128 = 60_000_000_000;

    fn entry(
        first_ns: Option<i128>,
        messages: &[&str],
        failure_cause: Option<&str>,
    ) -> SessionFilterEntry {
        SessionFilterEntry {
            interfaces: vec!["N2".into()],
            messages: messages
                .iter()
                .map(|m| ("N2".to_owned(), (*m).to_owned()))
                .collect(),
            causes: failure_cause
                .map(|cause| BTreeSet::from([("NGAP".to_owned(), cause.to_owned(), true)]))
                .unwrap_or_default(),
            pseudonyms: BTreeSet::new(),
            pseudonym_tokens: BTreeSet::new(),
            has_failure: failure_cause.is_some(),
            first_timestamp_ns: first_ns,
            last_timestamp_ns: first_ns,
            anchor_capture_id: "c1".into(),
            first_packet_number: 1,
            procedures: Default::default(),
            user_kpi_occurrences: crate::user_kpis::no_occurrences(),
            user_kpi_dimension_occurrences: crate::user_kpis::no_occurrences(),
        }
    }

    fn sample() -> Vec<SessionFilterEntry> {
        let t0 = 1_000 * MINUTE;
        vec![
            // Tranche 0 : deux enregistrements, un accepté ; une PDU réussie.
            entry(
                Some(t0),
                &["Registration Request", "Registration Accept"],
                None,
            ),
            entry(
                Some(t0 + 1),
                &["Registration Request"],
                Some("radioNetwork/unspecified"),
            ),
            entry(
                Some(t0 + 2),
                &[
                    "PDUSessionResourceSetupRequest",
                    "PDUSessionResourceSetupResponse",
                ],
                None,
            ),
            // Tranche 1 : une PDU sans réponse, en échec.
            entry(
                Some(t0 + MINUTE),
                &["PDUSessionResourceSetupRequest"],
                Some("radioNetwork/unspecified"),
            ),
            // Hors fenêtre, puis sans horodatage : jamais comptées.
            entry(Some(t0 + 10 * MINUTE), &["Registration Request"], None),
            entry(None, &["Registration Request"], Some("nas/congestion")),
        ]
    }

    fn values(series: &Value) -> Vec<Value> {
        series["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| point["value"].clone())
            .collect()
    }

    /// 2.36.0 (S8) — les comptes par tranche, les ratios (numérateur ⊂
    /// dénominateur, `null` sans dénominateur), les causes d'échec.
    #[test]
    fn kpi_series_counts_sessions_per_bucket_2_36_0() {
        let sessions = sample();
        let t0 = 1_000 * MINUTE;
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 3 * MINUTE, 60).unwrap();
        let total = run("kpi.sessions.total");
        assert_eq!(
            values(&total),
            vec![Value::from(3), Value::from(1), Value::from(0)]
        );
        assert_eq!(total["points"][1]["t_ns"], (t0 + MINUTE).to_string());
        assert_eq!(
            values(&run("kpi.sessions.failed")),
            vec![Value::from(1), Value::from(1), Value::from(0)]
        );
        let ratio = run("kpi.sessions.failure_ratio");
        assert_eq!(ratio["points"][0]["numerator"], 1);
        assert_eq!(ratio["points"][0]["denominator"], 3);
        assert_eq!(
            ratio["points"][2]["value"],
            Value::Null,
            "aucune session : pas de ratio"
        );
        // 2.40.0 — Registration et PDU se lisent dans les compteurs de
        // procédure : gardes `procedure_kpis_are_exact_on_a_known_fixture_2_40_0`
        // et `procedure_kpis_read_composed_names_2_40_0` ci-dessous.
        let causes = run("kpi.causes.top");
        assert_eq!(causes["causes"][0]["value"], "radioNetwork/unspecified");
        assert_eq!(causes["causes"][0]["sessions"], 2);
        assert_eq!(
            causes["causes"].as_array().unwrap().len(),
            1,
            "la session sans horodatage ne compte pas"
        );
    }

    /// 2.40.0 — une session dont le registre est construit depuis ses events
    /// (le chemin de `SessionFilterIndex::upsert_flow`).
    fn entry_from(events: &[callflow_schema::CallFlowEvent]) -> SessionFilterEntry {
        let first = events
            .iter()
            .filter_map(|event| event.timestamp_ns.parse::<i128>().ok())
            .min();
        let mut out = entry(first, &[], None);
        out.procedures = crate::procedure_kpis::build_ledger(events);
        out
    }

    /// 2.36.0 (relecture CLAUDE1 7397049348), repris en 2.40.0 — en
    /// production, le nom d'un NAS est composé (`initialUEMessage ·
    /// Registration Request`) et l'Accept part chiffré : la demande se lit
    /// par segment du nom, le succès sur l'`InitialContextSetupResponse` en
    /// clair ; une demande sans succès lisible reste en attente (hors
    /// dénominateur, contrat 7416051872 §4).
    /// 2.67.70-k (cœur #16 r264, lot A) — APP-008 ne dit plus « ESP non
    /// suivi » : depuis 2.67.0 l'ESP du plan N6 est un flux Vpn rangé par
    /// le protocole, sans port. Le catalogue et la série disent la même chose.
    #[test]
    fn app_008_counts_esp_as_a_vpn_flow_k() {
        let Some(ProcedureKpi { approximation: Some(series), .. }) = procedure_kpi("kpi.app.vpn") else {
            panic!("kpi.app.vpn has an approximation");
        };
        let catalog = crate::kpi_catalog::catalog_json().to_string();
        for text in [series, catalog.as_str()] {
            assert!(!text.contains("non suivi"), "{text}");
        }
        let esp = "ESP (protocole IP 50, rangé par le protocole, sans port)";
        assert!(series.contains(esp), "{series}");
        assert!(catalog.contains(esp));
    }

    #[test]
    fn procedure_kpis_read_composed_names_2_40_0() {
        use crate::procedure_kpis::tests::{ev, SECOND};
        let t0 = 1_000 * MINUTE;
        let sessions = vec![
            entry_from(&[
                ev(
                    t0,
                    1,
                    "NAS-5GMM",
                    "initialUEMessage · Registration Request",
                    json!([]),
                ),
                ev(
                    t0 + SECOND,
                    2,
                    "NAS-5GMM",
                    "initialContextSetupRequest · NAS chiffré",
                    json!([]),
                ),
                ev(
                    t0 + 2 * SECOND,
                    3,
                    "NGAP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
            ]),
            entry_from(&[ev(
                t0 + 3 * SECOND,
                4,
                "NAS-5GMM",
                "uplinkNASTransport · NAS chiffré",
                json!([]),
            )]),
        ];
        let registration = kpi_series(
            sessions.iter(),
            "kpi.registration.all.success_ratio",
            t0,
            t0 + MINUTE,
            60,
        )
        .unwrap();
        assert_eq!(registration["points"][0]["numerator"], 1);
        assert_eq!(registration["points"][0]["denominator"], 1);
        assert_eq!(registration["points"][0]["value"], 1.0);
    }

    /// 2.40.0 (cœur 7415800993 §B.2 ; contrat 7416051872) — sur une fixture à
    /// comptes connus, chaque ratio est exact, un dénominateur nul donne
    /// `null`, et la sortie porte définition, référence, couverture et preuve.
    #[test]
    fn procedure_kpis_are_exact_on_a_known_fixture_2_40_0() {
        use crate::procedure_kpis::tests::{ev, registration_type, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let pdu_list = |id: u64, ids: &str| json!({"id": id, "name": "list", "value": ids});
        let cause = |value: u8| {
            json!([{"name": "Cause",
                    "value": format!("cause_category=radio_network,cause_value={value}")}])
        };
        let sessions = vec![
            // A : enregistrement initial réussi (1 s), PDU 1 établie et PDU 2
            // refusée (IE 58), puis libération anormale (1 PDU établie).
            entry_from(&[
                ev(
                    t0 + SECOND,
                    1,
                    "NAS-5GMM",
                    "Registration Request",
                    registration_type(1),
                ),
                ev(
                    t0 + 2 * SECOND,
                    2,
                    "NGAP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
                ev(
                    t0 + 3 * SECOND,
                    3,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(
                        74,
                        "item_0_pdu_session_id=1,item_1_pdu_session_id=2"
                    )]),
                ),
                ev(
                    t0 + 4 * SECOND,
                    4,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, "item_0_pdu_session_id=1"), {"id": 58, "name": "Unknown IE"}]),
                ),
                ev(
                    t0 + 30 * SECOND,
                    5,
                    "NGAP",
                    "UEContextReleaseRequest",
                    cause(21),
                ),
            ]),
            // B : mise à jour de mobilité (type 2) refusée.
            entry_from(&[
                ev(
                    t0 + 5 * SECOND,
                    6,
                    "NAS-5GMM",
                    "Registration Request",
                    registration_type(2),
                ),
                ev(
                    t0 + 6 * SECOND,
                    7,
                    "NAS-5GMM",
                    "Registration Reject",
                    json!([]),
                ),
            ]),
            // C : tranche 1, une demande sans réponse.
            entry_from(&[ev(
                t0 + MINUTE,
                8,
                "NAS-5GMM",
                "Registration Request",
                registration_type(1),
            )]),
            // D : une PDU établie puis libérée normalement (user inactivity).
            entry_from(&[
                ev(
                    t0 + 7 * SECOND,
                    9,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    json!([pdu_list(74, "item_0_pdu_session_id=5")]),
                ),
                ev(
                    t0 + 8 * SECOND,
                    10,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    json!([pdu_list(75, "item_0_pdu_session_id=5")]),
                ),
                ev(
                    t0 + 40 * SECOND,
                    11,
                    "NGAP",
                    "UEContextReleaseCommand",
                    cause(20),
                ),
            ]),
            // E : voix — REGISTER 200 (pas un appel), un appel authentifié
            // réussi, un abandon (487), un occupé (486).
            entry_from(&[
                sip(t0 + SECOND, 20, "REGISTER", "r", "1 REGISTER"),
                sip(t0 + 2 * SECOND, 21, "200 OK", "r", "1 REGISTER"),
                sip(t0 + 10 * SECOND, 22, "INVITE", "a", "1 INVITE"),
                sip(
                    t0 + 11 * SECOND,
                    23,
                    "407 Proxy Authentication Required",
                    "a",
                    "1 INVITE",
                ),
                sip(t0 + 12 * SECOND, 24, "INVITE", "a", "2 INVITE"),
                sip(t0 + 14 * SECOND, 25, "200 OK", "a", "2 INVITE"),
                sip(t0 + 20 * SECOND, 26, "INVITE", "b", "1 INVITE"),
                sip(
                    t0 + 21 * SECOND,
                    27,
                    "487 Request Terminated",
                    "b",
                    "1 INVITE",
                ),
                sip(t0 + 30 * SECOND, 28, "INVITE", "c", "1 INVITE"),
                sip(t0 + 31 * SECOND, 29, "486 Busy Here", "c", "1 INVITE"),
            ]),
        ];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let ratio = |kpi: &str, bucket: usize| {
            let series = run(kpi);
            let point = &series["points"][bucket];
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (Value::from(n), Value::from(d), Value::from(v));
        assert_eq!(
            ratio("kpi.registration.initial.success_ratio", 0),
            exact(1, 1, 1.0)
        );
        assert_eq!(
            ratio("kpi.registration.all.success_ratio", 0),
            exact(1, 2, 0.5)
        );
        assert_eq!(
            ratio("kpi.registration.success_ratio", 0),
            ratio("kpi.registration.all.success_ratio", 0),
            "l'identifiant historique est l'enregistrement tous types"
        );
        assert_eq!(
            ratio("kpi.registration.initial.success_ratio", 1),
            (Value::from(0), Value::from(0), Value::Null),
            "une demande en attente : dénominateur nul, jamais 0 %"
        );
        assert_eq!(ratio("kpi.pdu.success_ratio", 0), exact(2, 3, 2.0 / 3.0));
        assert_eq!(ratio("kpi.pdu.drop_ratio", 0), exact(1, 2, 0.5));
        // 2.45.0 (cœur 7428953841 §3) — l'occupé (486) est compté à part,
        // hors du dénominateur (2.40.0 : 1/2, l'occupé en échec).
        assert_eq!(ratio("kpi.call.setup_success_ratio", 0), exact(1, 1, 1.0));
        let setup = run("kpi.registration.setup_ms");
        assert_eq!(setup["points"][0]["value"], 1000.0);
        assert_eq!(setup["points"][0]["samples"], 1);
        assert_eq!(setup["points"][1]["value"], Value::Null);
        assert_eq!(run("kpi.call.setup_ms")["points"][0]["value"], 2000.0);
        let initial = run("kpi.registration.initial.success_ratio");
        assert!(initial["reference"]
            .as_str()
            .unwrap()
            .contains("RM.RegInitReq"));
        assert_eq!(
            run("kpi.pdu.success_ratio")["reference"],
            "à confirmer au texte"
        );
        assert_eq!(
            run("kpi.call.setup_success_ratio")["coverage"],
            "sip-linked-to-pfcp"
        );
        assert_eq!(
            initial["proof"]["body"]["messages"][0]["name"],
            "Registration Request"
        );
        assert!(!run("kpi.erab.add.success_ratio")["approximation"].is_null());
        assert!(!initial.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.40.1 (CLAUDE1 7416535572 §1) — la définition servie des coupures dit
    /// ce qu'elle mesure : des libérations de ressources AN, pas une perte de
    /// session dans le cœur.
    #[test]
    fn drop_ratio_definitions_name_an_resources_2_40_1() {
        let sessions: Vec<SessionFilterEntry> = Vec::new();
        for kpi in ["kpi.pdu.drop_ratio", "kpi.erab.drop_ratio"] {
            let series = kpi_series(sessions.iter(), kpi, 0, 60_000_000_000, 60).unwrap();
            let definition = series["definition"].as_str().unwrap();
            assert!(definition.contains("ressources"), "{kpi}: {definition}");
            assert!(definition.contains("(AN"), "{kpi}: {definition}");
            assert!(definition.contains("pas une perte"), "{kpi}: {definition}");
        }
    }

    /// 2.36.0 (S8) — les bornes : 500 tranches au plus, 60 s au moins, une
    /// fenêtre non vide, un KPI connu.
    #[test]
    fn kpi_series_bounds_are_enforced_2_36_0() {
        let sessions = sample();
        let t0 = 1_000 * MINUTE;
        let err = |kpi: &str, from: i128, to: i128, step: u64| {
            kpi_series(sessions.iter(), kpi, from, to, step).unwrap_err()
        };
        assert_eq!(err("kpi.unknown", t0, t0 + MINUTE, 60), "KPI_UNKNOWN");
        assert_eq!(
            err("kpi.sessions.total", t0, t0 + MINUTE, 59),
            "KPI_STEP_INVALID"
        );
        assert_eq!(err("kpi.sessions.total", t0, t0, 60), "KPI_WINDOW_INVALID");
        assert_eq!(
            err("kpi.sessions.total", t0, t0 + 501 * MINUTE, 60),
            "KPI_TOO_MANY_BUCKETS"
        );
        let full = kpi_series(
            sessions.iter(),
            "kpi.sessions.total",
            t0,
            t0 + 500 * MINUTE,
            60,
        )
        .unwrap();
        assert_eq!(full["points"].as_array().unwrap().len(), 500);
        // Une tranche partielle en fin de fenêtre compte comme une tranche.
        let partial = kpi_series(
            sessions.iter(),
            "kpi.sessions.total",
            t0,
            t0 + MINUTE + 1,
            60,
        )
        .unwrap();
        assert_eq!(partial["points"].as_array().unwrap().len(), 2);
        assert!(!full.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.43.0 — l'instant UTC (ns) d'une date civile à `hour` heures.
    fn utc(year: i64, month: u32, day: u32, hour: i128) -> i128 {
        i128::from(days_from_civil(year, month, day)) * DAY_NS + hour * 3_600 * NS_PER_S
    }

    fn calendar(
        kpi: &str,
        sessions: &[SessionFilterEntry],
        from: i128,
        to: i128,
        granularity: &str,
    ) -> Value {
        let granularity = Granularity::parse(granularity).unwrap();
        kpi_series_with(
            sessions.iter(),
            kpi,
            from,
            to,
            Bucketing::Calendar(granularity),
        )
        .unwrap()
    }

    fn partials(series: &Value) -> Vec<bool> {
        series["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| point["partial"].as_bool().unwrap())
            .collect()
    }

    fn width_days(point: &Value) -> i128 {
        let start = point["t_ns"].as_str().unwrap().parse::<i128>().unwrap();
        let end = point["t_end_ns"].as_str().unwrap().parse::<i128>().unwrap();
        assert_eq!((end - start) % DAY_NS, 0, "{point}");
        (end - start) / DAY_NS
    }

    /// 2.43.0 (cœur #13 7428427384 §2) — le découpage suit le calendrier
    /// UTC : 24 h en 15 min = 96 tranches, en 1 h = 24 ; la semaine commence
    /// le lundi ; le mois est calendaire réel (février 28 ou 29 jours, jamais
    /// 30) ; une tranche coupée par la fenêtre est `partial` ; `MAX_BUCKETS`
    /// reste la borne ; le pas fixe (`step`) est inchangé.
    #[test]
    fn calendar_buckets_follow_the_utc_calendar_2_43_0() {
        let none: Vec<SessionFilterEntry> = Vec::new();
        let kpi = "kpi.sessions.total";
        let day = utc(2026, 12, 3, 0);
        let quarter = calendar(kpi, &none, day, day + DAY_NS, "15m");
        assert_eq!(quarter["points"].as_array().unwrap().len(), 96);
        assert!(partials(&quarter).iter().all(|partial| !partial));
        assert_eq!(
            quarter["points"][1]["t_ns"],
            (day + 900 * NS_PER_S).to_string()
        );
        assert_eq!(
            (
                &quarter["granularity"],
                &quarter["step_s"],
                &quarter["calendar"]
            ),
            (&json!("15m"), &json!(900), &json!("UTC"))
        );
        assert_eq!(
            values(&quarter),
            vec![Value::Null; 96],
            "tranche vide : null, jamais 0"
        );
        let hourly = calendar(kpi, &none, day, day + DAY_NS, "1h");
        assert_eq!(hourly["points"].as_array().unwrap().len(), 24);
        // Fenêtre non alignée : la première et la dernière tranche sont
        // coupées par la fenêtre, jamais étendues au-delà.
        let shifted = calendar(
            kpi,
            &none,
            day + 300 * NS_PER_S,
            day + DAY_NS + 300 * NS_PER_S,
            "15m",
        );
        let flags = partials(&shifted);
        assert_eq!(flags.len(), 97);
        assert!(flags[0] && flags[96] && flags[1..96].iter().all(|partial| !partial));
        assert_eq!(
            shifted["points"][0]["t_ns"],
            (day + 300 * NS_PER_S).to_string()
        );

        // Semaine : du mercredi 2026-12-02 12 h au mercredi 16 à 12 h.
        let weekly = calendar(
            kpi,
            &none,
            utc(2026, 12, 2, 12),
            utc(2026, 12, 16, 12),
            "1w",
        );
        assert_eq!(partials(&weekly), vec![true, false, true]);
        for (index, monday) in [(1, utc(2026, 12, 7, 0)), (2, utc(2026, 12, 14, 0))] {
            assert_eq!(weekly["points"][index]["t_ns"], monday.to_string());
            // 1970-01-01 est un jeudi : (jours + 3) mod 7 = 0 un lundi.
            assert_eq!((monday.div_euclid(DAY_NS) + 3).rem_euclid(7), 0, "lundi");
        }
        assert_eq!(width_days(&weekly["points"][1]), 7);
        assert_eq!(weekly["step_s"], 604_800);

        // Mois : février 2026 = 28 jours, mars = 31, février 2028 = 29.
        let monthly = calendar(kpi, &none, utc(2026, 1, 15, 0), utc(2026, 4, 1, 0), "1M");
        assert_eq!(partials(&monthly), vec![true, false, false]);
        assert_eq!(monthly["points"][1]["t_ns"], utc(2026, 2, 1, 0).to_string());
        assert_eq!(width_days(&monthly["points"][1]), 28);
        assert_eq!(width_days(&monthly["points"][2]), 31);
        assert_eq!(
            monthly["step_s"],
            Value::Null,
            "un mois n'a pas de durée fixe"
        );
        let leap = calendar(kpi, &none, utc(2028, 2, 1, 0), utc(2028, 3, 1, 0), "1M");
        assert_eq!(partials(&leap), vec![false]);
        assert_eq!(width_days(&leap["points"][0]), 29);
        let year_end = calendar(kpi, &none, utc(2026, 12, 1, 0), utc(2027, 2, 1, 0), "1M");
        assert_eq!(
            year_end["points"][1]["t_ns"],
            utc(2027, 1, 1, 0).to_string()
        );
        assert_eq!(width_days(&year_end["points"][0]), 31);

        // Dates civiles.
        for days in [-1, 0, 20_794, 21_215] {
            let (year, month, date) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, date), days);
        }
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(20_794), "2026-12-07");
        assert_eq!(Granularity::parse("1m"), None, "1m n'est pas 1M");

        // Bornes : 6 jours en 15 min = 576 tranches > 500.
        let bucketing = Bucketing::Calendar(Granularity::Min15);
        assert_eq!(
            kpi_series_with(none.iter(), kpi, day, day + 6 * DAY_NS, bucketing).unwrap_err(),
            "KPI_TOO_MANY_BUCKETS"
        );
        let daily = Bucketing::Calendar(Granularity::Day);
        assert!(kpi_series_with(none.iter(), kpi, day, day + 500 * DAY_NS, daily).is_ok());
        assert_eq!(
            kpi_series_with(none.iter(), kpi, day, day + 501 * DAY_NS, daily).unwrap_err(),
            "KPI_TOO_MANY_BUCKETS"
        );

        // Pas fixe : sortie 2.36.0 inchangée.
        let step = kpi_series(none.iter(), kpi, day, day + 3 * MINUTE, 60).unwrap();
        assert!(step.get("granularity").is_none());
        assert!(step["points"][0].get("t_end_ns").is_none());
        assert_eq!(step["points"][0]["value"], 0);
    }

    /// 2.43.0 (cœur #13 7428427384 §2) — une tranche calendaire somme
    /// numérateurs et dénominateurs (jamais une moyenne des %), somme les
    /// volumes et recalcule la moyenne des durées sur ses échantillons.
    /// Fixture : 00 h, 1 enregistrement réussi en 1 s (1/1) ; 05 h, 2 réussis
    /// en 3 s et 5 s, 2 rejetés (2/4). Jour : 3/5 = 0,6 (la moyenne des % des
    /// heures donnerait 0,75) ; durée 3 000 ms (la moyenne des moyennes
    /// horaires donnerait 2 500).
    #[test]
    fn calendar_buckets_sum_numerators_and_recompute_means_2_43_0() {
        use crate::procedure_kpis::tests::{ev, registration_type, SECOND};
        let day = utc(2026, 12, 3, 0);
        let hour = 3_600 * SECOND;
        let request = |at: i128, packet: u64| {
            ev(
                at,
                packet,
                "NAS-5GMM",
                "Registration Request",
                registration_type(1),
            )
        };
        let success = |at: i128, packet: u64, setup: i128| {
            entry_from(&[
                request(at, packet),
                ev(
                    at + setup,
                    packet + 1,
                    "NGAP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
            ])
        };
        let reject = |at: i128, packet: u64| {
            entry_from(&[
                request(at, packet),
                ev(
                    at + SECOND,
                    packet + 1,
                    "NAS-5GMM",
                    "Registration Reject",
                    json!([]),
                ),
            ])
        };
        let sessions = vec![
            success(day + SECOND, 1, SECOND),
            success(day + 5 * hour, 3, 3 * SECOND),
            success(day + 5 * hour + 10 * SECOND, 5, 5 * SECOND),
            reject(day + 5 * hour + 20 * SECOND, 7),
            reject(day + 5 * hour + 30 * SECOND, 9),
        ];
        let kpi = "kpi.registration.initial.success_ratio";
        let fraction = |point: &Value| {
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let hourly = calendar(kpi, &sessions, day, day + DAY_NS, "1h");
        assert_eq!(
            fraction(&hourly["points"][0]),
            (json!(1), json!(1), json!(1.0))
        );
        assert_eq!(
            fraction(&hourly["points"][5]),
            (json!(2), json!(4), json!(0.5))
        );
        assert_eq!(
            fraction(&hourly["points"][1]),
            (json!(0), json!(0), Value::Null)
        );
        let daily = calendar(kpi, &sessions, day, day + DAY_NS, "1d");
        assert_eq!(daily["points"].as_array().unwrap().len(), 1);
        assert_eq!(
            fraction(&daily["points"][0]),
            (json!(3), json!(5), json!(0.6))
        );
        assert_ne!(
            daily["points"][0]["value"],
            json!(0.75),
            "moyenne des % interdite"
        );
        for granularity in ["1w", "1M"] {
            let coarse = calendar(kpi, &sessions, day, day + DAY_NS, granularity);
            assert_eq!(
                fraction(&coarse["points"][0]),
                (json!(3), json!(5), json!(0.6))
            );
        }

        let setup = "kpi.registration.setup_ms";
        let hourly = calendar(setup, &sessions, day, day + DAY_NS, "1h");
        assert_eq!(hourly["points"][0]["value"], 1000.0);
        assert_eq!(hourly["points"][5]["value"], 4000.0);
        let daily = calendar(setup, &sessions, day, day + DAY_NS, "1d");
        assert_eq!(daily["points"][0]["value"], 3000.0);
        assert_eq!(daily["points"][0]["samples"], 3);

        let total = calendar("kpi.sessions.total", &sessions, day, day + DAY_NS, "1d");
        assert_eq!(total["points"][0]["value"], 5);
        let total = calendar("kpi.sessions.total", &sessions, day, day + DAY_NS, "1h");
        assert_eq!(total["points"][5]["value"], 4);
        assert_eq!(total["points"][1]["value"], Value::Null);
        assert!(!daily.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.44.0 (catalogue KPI POLARIS) — sur une fixture à comptes connus :
    /// taux de coupure standard par classe (mobilité exclue), comptes par
    /// classe, libérations par classe et cause, PFCP Establishment, REGISTER
    /// IMS, appels, sessions NR / LTE, succès et durée des sessions ; un
    /// dénominateur nul donne `null`.
    #[test]
    fn catalogue_kpis_are_exact_on_a_known_fixture_2_44_0() {
        use crate::procedure_kpis::tests::{ev, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let cause = |category: &str, value: u8| {
            json!([{"id": 15, "name": "Cause",
                    "value": format!("cause_category={category},cause_value={value}")}])
        };
        let pdu = |id: u64, ids: &str| json!([{"id": id, "name": "list", "value": ids}]);
        // Une session 5G : `ids` PDU sessions établies, puis libérées.
        let nr = |packet: u64, ids: &str, release: &str, category: &str, value: u8| {
            entry_from(&[
                ev(
                    t0,
                    packet,
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    pdu(74, ids),
                ),
                ev(
                    t0 + SECOND,
                    packet + 1,
                    "NGAP",
                    "PDUSessionResourceSetupResponse",
                    pdu(75, ids),
                ),
                ev(
                    t0 + 10 * SECOND,
                    packet + 2,
                    "NGAP",
                    release,
                    cause(category, value),
                ),
            ])
        };
        let lte = |events: Vec<callflow_schema::CallFlowEvent>| {
            let mut entry = entry_from(&events);
            entry.interfaces = vec!["S1-MME".into()];
            entry
        };
        let pfcp = |at: i128, packet: u64, name: &str, value: Option<u8>| {
            let ies = value.map_or(
                json!([]),
                |value| json!([{"id": 19, "name": "Cause", "value": format!("cause={value}")}]),
            );
            ev(at, packet, "PFCP", name, ies)
        };
        let mut timed = entry_from(&[
            pfcp(t0, 60, "PFCP Session Establishment Request", None),
            pfcp(
                t0 + SECOND,
                61,
                "PFCP Session Establishment Response",
                Some(1),
            ),
            pfcp(
                t0 + 2 * SECOND,
                62,
                "PFCP Session Establishment Request",
                None,
            ),
            pfcp(
                t0 + 3 * SECOND,
                63,
                "PFCP Session Establishment Response",
                Some(66),
            ),
            sip(t0 + 4 * SECOND, 70, "REGISTER", "r", "1 REGISTER"),
            sip(t0 + 5 * SECOND, 71, "401 Unauthorized", "r", "1 REGISTER"),
            sip(t0 + 6 * SECOND, 72, "REGISTER", "r", "2 REGISTER"),
            sip(t0 + 7 * SECOND, 73, "200 OK", "r", "2 REGISTER"),
            sip(t0 + 8 * SECOND, 74, "INVITE", "a", "1 INVITE"),
            sip(
                t0 + 9 * SECOND,
                75,
                "407 Proxy Authentication Required",
                "a",
                "1 INVITE",
            ),
            sip(t0 + 10 * SECOND, 76, "INVITE", "a", "2 INVITE"),
            sip(t0 + 11 * SECOND, 77, "200 OK", "a", "2 INVITE"),
        ]);
        timed.last_timestamp_ns = Some(t0 + 40 * SECOND);
        timed.has_failure = true;
        let ids = |list: &[u8]| {
            list.iter()
                .enumerate()
                .map(|(index, id)| format!("item_{index}_pdu_session_id={id}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let sessions = vec![
            // 5G : 2 PDU perdues (radio 21), 1 libérée normalement (nas 0),
            // 1 libérée par handover Xn (radio 33, mobilité, exclue).
            nr(
                1,
                &ids(&[1, 2]),
                "UEContextReleaseRequest",
                "radio_network",
                21,
            ),
            nr(10, &ids(&[5]), "UEContextReleaseCommand", "nas", 0),
            nr(
                20,
                &ids(&[7]),
                "UEContextReleaseCommand",
                "radio_network",
                33,
            ),
            // LTE : 1 E-RAB libéré par inactivité (20), 1 perdu sur panne
            // matérielle (misc 2).
            lte(vec![
                ev(t0, 30, "S1AP", "InitialContextSetupRequest", json!([])),
                ev(
                    t0 + SECOND,
                    31,
                    "S1AP",
                    "InitialContextSetupResponse",
                    json!([]),
                ),
                ev(
                    t0 + 9 * SECOND,
                    32,
                    "S1AP",
                    "UEContextReleaseRequest",
                    cause("radio_network", 20),
                ),
            ]),
            lte(vec![
                ev(t0, 40, "S1AP", "E-RABSetupRequest", json!([])),
                ev(t0 + SECOND, 41, "S1AP", "E-RABSetupResponse", json!([])),
                ev(
                    t0 + 9 * SECOND,
                    42,
                    "S1AP",
                    "E-RABReleaseIndication",
                    cause("misc", 2),
                ),
            ]),
            timed,
        ];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let fraction = |kpi: &str| {
            let series = run(kpi);
            let point = &series["points"][0];
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (json!(n), json!(d), json!(v));
        assert_eq!(
            fraction("kpi.release.nr.drop_ratio"),
            exact(2, 3, 2.0 / 3.0)
        );
        assert_eq!(fraction("kpi.release.lte.drop_ratio"), exact(1, 2, 0.5));
        assert_eq!(fraction("kpi.release.drop_ratio"), exact(3, 5, 0.6));
        assert_eq!(
            run("kpi.release.nr.drop_ratio")["points"][1]["value"],
            Value::Null,
            "dénominateur nul : null"
        );
        for (kpi, expected) in [
            ("kpi.release.nr.normal", 1),
            ("kpi.release.nr.mobility", 1),
            ("kpi.release.nr.abnormal_radio", 2),
            ("kpi.release.nr.abnormal_core", 0),
            ("kpi.release.nr.reject", 0),
            ("kpi.release.lte.normal", 1),
            ("kpi.release.lte.abnormal_core", 1),
            ("kpi.release.lte.mobility", 0),
        ] {
            assert_eq!(run(kpi)["points"][0]["value"], expected, "{kpi}");
        }
        let by_cause = run("kpi.release.nr.by_cause");
        assert_eq!(
            by_cause["releases_by_cause"],
            json!([
                {"class": "abnormal_radio", "domain": "NGAP",
                 "value": "cause_category=radio_network,cause_value=21", "releases": 2},
                {"class": "mobility", "domain": "NGAP",
                 "value": "cause_category=radio_network,cause_value=33", "releases": 1},
                {"class": "normal", "domain": "NGAP",
                 "value": "cause_category=nas,cause_value=0", "releases": 1},
            ])
        );
        assert_eq!(by_cause["counting"], "releases");
        assert_eq!(
            fraction("kpi.pfcp.establishment.success_ratio"),
            exact(1, 2, 0.5)
        );
        assert_eq!(
            fraction("kpi.ims.registration.success_ratio"),
            exact(1, 1, 1.0)
        );
        assert_eq!(
            run("kpi.call.total")["points"][0]["value"],
            1,
            "INVITE défié exclu"
        );
        assert_eq!(run("kpi.sessions.nr.total")["points"][0]["value"], 4);
        assert_eq!(run("kpi.sessions.lte.total")["points"][0]["value"], 2);
        assert_eq!(
            fraction("kpi.sessions.success_ratio"),
            exact(5, 6, 5.0 / 6.0)
        );
        let duration = run("kpi.sessions.duration_s");
        assert_eq!(duration["points"][0]["samples"], 6);
        let mean = duration["points"][0]["value"].as_f64().unwrap();
        assert!((mean - 40.0 / 6.0).abs() < 1e-9, "{mean}");
        assert!(run("kpi.release.drop_ratio")["definition"]
            .as_str()
            .unwrap()
            .contains("mobilité"));
        assert!(!by_cause.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.45.0 (cœur 7428953841 §3) — sur une fixture à comptes connus :
    /// coupure de données (PDU IMS exclue) et globale (fins d'appel
    /// comprises), fins d'appel par classe, PDD, durée d'appel, taux
    /// d'établissement VoLTE / VoNR avec 486 et 480 à part, Service Request
    /// EPS.
    #[test]
    fn remaining_catalogue_kpis_are_exact_2_45_0() {
        use crate::procedure_kpis::tests::{ev, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let cause = |category: &str, value: u8| {
            json!([{"id": 15, "name": "Cause",
                    "value": format!("cause_category={category},cause_value={value}")}])
        };
        // 5G : PDU 1 (5QI 9, données) et PDU 2 (5QI 5, IMS), perdues
        // ensemble (radio 21) ; puis une PDU de données libérée normalement.
        let lost = entry_from(&[
            ev(
                t0,
                1,
                "NGAP",
                "PDUSessionResourceSetupRequest",
                json!([{"id": 74, "name": "list",
                "value": "item_0_pdu_session_id=1,item_0_five_qi_0=9,item_1_pdu_session_id=2,item_1_five_qi_0=5"}]),
            ),
            ev(
                t0 + SECOND,
                2,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([{"id": 75, "name": "list",
                "value": "item_0_pdu_session_id=1,item_1_pdu_session_id=2"}]),
            ),
            ev(
                t0 + 9 * SECOND,
                3,
                "NGAP",
                "UEContextReleaseRequest",
                cause("radio_network", 21),
            ),
        ]);
        let normal = entry_from(&[
            ev(
                t0,
                10,
                "NGAP",
                "PDUSessionResourceSetupRequest",
                json!([{"id": 74, "name": "list",
                "value": "item_0_pdu_session_id=5,item_0_five_qi_0=9"}]),
            ),
            ev(
                t0 + SECOND,
                11,
                "NGAP",
                "PDUSessionResourceSetupResponse",
                json!([{"id": 75, "name": "list",
                "value": "item_0_pdu_session_id=5"}]),
            ),
            ev(
                t0 + 9 * SECOND,
                12,
                "NGAP",
                "UEContextReleaseCommand",
                cause("nas", 0),
            ),
        ]);
        // Voix sur NR (la session porte N2) : établi, sonné à 2 s, BYE 50 s
        // après le 200 OK ; occupé ; 503.
        let vonr = entry_from(&[
            sip(t0, 20, "INVITE", "a", "1 INVITE"),
            sip(t0 + 2 * SECOND, 21, "180 Ringing", "a", "1 INVITE"),
            sip(t0 + 4 * SECOND, 22, "200 OK", "a", "1 INVITE"),
            sip(t0 + 54 * SECOND, 23, "BYE", "a", "2 BYE"),
            sip(t0 + 5 * SECOND, 24, "INVITE", "b", "1 INVITE"),
            sip(t0 + 6 * SECOND, 25, "486 Busy Here", "b", "1 INVITE"),
            sip(t0 + 7 * SECOND, 26, "INVITE", "c", "1 INVITE"),
            sip(
                t0 + 8 * SECOND,
                27,
                "503 Service Unavailable",
                "c",
                "1 INVITE",
            ),
        ]);
        // Voix sur LTE (S1-MME seul) : sans réponse (480), sonné à 4 s ; et
        // un Service Request EPS réussi.
        let mut volte = entry_from(&[
            sip(t0, 30, "INVITE", "d", "1 INVITE"),
            sip(t0 + 4 * SECOND, 31, "180 Ringing", "d", "1 INVITE"),
            sip(
                t0 + 30 * SECOND,
                32,
                "480 Temporarily Unavailable",
                "d",
                "1 INVITE",
            ),
            ev(
                t0 + SECOND,
                33,
                "NAS-EPS-MM",
                "EPS Service Request",
                json!([{"name": "EPS Service Request body"}]),
            ),
            ev(
                t0 + 2 * SECOND,
                34,
                "S1AP",
                "InitialContextSetupRequest",
                json!([]),
            ),
            ev(
                t0 + 3 * SECOND,
                35,
                "S1AP",
                "InitialContextSetupResponse",
                json!([]),
            ),
        ]);
        volte.interfaces = vec!["S1-MME".into(), "IMS".into()];
        let sessions = vec![lost, normal, vonr, volte];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let fraction = |kpi: &str| {
            let series = run(kpi);
            let point = series["points"][0].clone();
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (json!(n), json!(d), json!(v));
        // Bearers : 2 perdus (dont 1 IMS) + 1 normal → 2/3 ; données : 1/2.
        assert_eq!(
            fraction("kpi.release.nr.drop_ratio"),
            exact(2, 3, 2.0 / 3.0)
        );
        assert_eq!(fraction("kpi.release.nr.data.drop_ratio"), exact(1, 2, 0.5));
        assert_eq!(fraction("kpi.release.data.drop_ratio"), exact(1, 2, 0.5));
        assert_eq!(fraction("kpi.release.drop_ratio"), exact(2, 3, 2.0 / 3.0));
        // Global : + BYE et 486 normaux, 503 anormal, 480 hors taux → 3/6.
        assert_eq!(fraction("kpi.release.global.drop_ratio"), exact(3, 6, 0.5));
        for (kpi, expected) in [
            ("kpi.release.vox.normal", 2),
            ("kpi.release.vox.no_answer", 1),
            ("kpi.release.vox.abnormal_core", 1),
        ] {
            assert_eq!(run(kpi)["points"][0]["value"], expected, "{kpi}");
        }
        // PDD : (2 s + 4 s) / 2 ; durée : 50 s.
        assert_eq!(run("kpi.call.pdd_ms")["points"][0]["value"], 3000.0);
        assert_eq!(run("kpi.call.pdd_ms")["points"][0]["samples"], 2);
        assert_eq!(run("kpi.call.duration_s")["points"][0]["value"], 50.0);
        // Établissement : 1 / (1 + 503) ; 486 et 480 à part.
        let setup = run("kpi.call.setup_success_ratio");
        let point = &setup["points"][0];
        assert_eq!(
            (point["numerator"].clone(), point["denominator"].clone()),
            (json!(1), json!(2))
        );
        assert_eq!(
            (point["busy"].clone(), point["no_answer"].clone()),
            (json!(1), json!(1))
        );
        assert_eq!(
            fraction("kpi.call.vonr.setup_success_ratio"),
            exact(1, 2, 0.5)
        );
        let volte_series = run("kpi.call.volte.setup_success_ratio");
        assert_eq!(
            volte_series["points"][0]["value"],
            Value::Null,
            "VoLTE : 480 seul, hors dénominateur"
        );
        assert_eq!(volte_series["points"][0]["no_answer"], 1);
        assert_eq!(volte_series["points"][0]["busy"], 0);
        assert_eq!(
            run("kpi.call.total")["points"][0]["value"],
            4,
            "486 et 480 sont des INVITE initiaux"
        );
        assert_eq!(
            fraction("kpi.service_request.lte.success_ratio"),
            exact(1, 1, 1.0)
        );
        assert!(!setup.to_string().contains("psn-"), "aucune identité");
    }

    /// 2.46.0 (cœur 7428953841 §4) — coupure d'appel (Reason Q.850),
    /// globale et par accès ; temps d'Attach ; TAU, authentification EMM,
    /// Create Session.
    #[test]
    fn decoded_lte_and_call_drop_kpis_are_exact_2_46_0() {
        use crate::procedure_kpis::tests::{ev, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let bye = |at: i128, packet: u64, call: &str, cause: Option<u16>| {
            let mut ies = vec![
                json!({"name": "CSeq", "value": "2 BYE"}),
                json!({"name": "sip_call_id", "value": call}),
            ];
            if let Some(cause) = cause {
                ies.push(
                    json!({"name": "Reason", "value": format!("protocol=Q.850,cause={cause}")}),
                );
            }
            ev(at, packet, "SIP", "BYE", Value::Array(ies))
        };
        let call = |packet: u64, id: &str, cause: Option<u16>| {
            vec![
                sip(t0, packet, "INVITE", id, "1 INVITE"),
                sip(t0 + SECOND, packet + 1, "200 OK", id, "1 INVITE"),
                bye(t0 + 30 * SECOND, packet + 2, id, cause),
            ]
        };
        // NR : un appel coupé (41), un normal (16). LTE : un appel coupé (38),
        // un établi encore en cours, et une procédure EMM / S11 complète.
        let mut nr_events = call(1, "a", Some(41));
        nr_events.extend(call(10, "b", Some(16)));
        let nr = entry_from(&nr_events);
        let mut lte_events = call(20, "c", Some(38));
        lte_events.push(sip(t0, 30, "INVITE", "d", "1 INVITE"));
        lte_events.push(sip(t0 + SECOND, 31, "200 OK", "d", "1 INVITE"));
        lte_events.extend([
            ev(t0, 40, "NAS-EPS-MM", "Attach Request", json!([])),
            ev(
                t0 + SECOND,
                41,
                "S1AP",
                "InitialContextSetupRequest",
                json!([]),
            ),
            ev(
                t0 + 3 * SECOND,
                42,
                "S1AP",
                "InitialContextSetupResponse",
                json!([]),
            ),
            ev(
                t0 + 4 * SECOND,
                43,
                "NAS-EPS-MM",
                "Tracking Area Update Request",
                json!([]),
            ),
            ev(
                t0 + 5 * SECOND,
                44,
                "NAS-EPS-MM",
                "Tracking Area Update Reject",
                json!([]),
            ),
            ev(
                t0 + 6 * SECOND,
                45,
                "NAS-EPS-MM",
                "Authentication Request",
                json!([]),
            ),
            ev(
                t0 + 7 * SECOND,
                46,
                "NAS-EPS-MM",
                "Authentication Response",
                json!([]),
            ),
            ev(
                t0 + 8 * SECOND,
                47,
                "GTPv2-C",
                "CreateSessionRequest",
                json!([]),
            ),
            ev(
                t0 + 9 * SECOND,
                48,
                "GTPv2-C",
                "CreateSessionResponse",
                json!([{"name": "Cause", "value": "cause_value=16"}]),
            ),
        ]);
        let mut lte = entry_from(&lte_events);
        lte.interfaces = vec!["S1-MME".into(), "S11".into(), "IMS".into()];
        let sessions = vec![nr, lte];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let fraction = |kpi: &str| {
            let series = run(kpi);
            let point = series["points"][0].clone();
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (json!(n), json!(d), json!(v));
        assert_eq!(fraction("kpi.call.drop_ratio"), exact(2, 4, 0.5));
        assert_eq!(fraction("kpi.call.vonr.drop_ratio"), exact(1, 2, 0.5));
        assert_eq!(fraction("kpi.call.volte.drop_ratio"), exact(1, 2, 0.5));
        assert_eq!(run("kpi.attach.setup_ms")["points"][0]["value"], 3000.0);
        assert_eq!(fraction("kpi.attach.success_ratio"), exact(1, 1, 1.0));
        assert_eq!(fraction("kpi.tau.success_ratio"), exact(0, 1, 0.0));
        assert_eq!(
            fraction("kpi.authentication.lte.success_ratio"),
            exact(1, 1, 1.0)
        );
        assert_eq!(
            fraction("kpi.create_session.success_ratio"),
            exact(1, 1, 1.0)
        );
        assert_eq!(
            run("kpi.release.vox.abnormal_core")["points"][0]["value"],
            2
        );
        assert_eq!(run("kpi.release.vox.normal")["points"][0]["value"], 1);
    }

    /// 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — les 16 KPI passés à
    /// `computed` sont exacts sur des comptes connus : volume par protocole,
    /// débit utile, catégories d'usage, UE distincts, technologie, handovers
    /// S1 et N2/Xn, repli EPS, taux de décodage.
    #[test]
    fn lot_2_kpis_are_exact_2_59_0() {
        use crate::procedure_kpis::tests::{ev, sip, SECOND};
        let t0 = 1_000 * MINUTE;
        let psn_a = "psn-0123456789abcdef0123456789abcdef";
        let psn_b = "psn-fedcba9876543210fedcba9876543210";
        let flow = |packet: u64, ies: &[(&str, &str)]| {
            let ies: Vec<Value> = ies
                .iter()
                .map(|(name, value)| json!({"name": name, "value": value}))
                .collect();
            ev(
                t0 + SECOND,
                packet,
                "N6-FLOW",
                "Traffic flow",
                Value::Array(ies),
            )
        };
        let (s1, s2, s3) = (
            (t0 + SECOND).to_string(),
            (t0 + 2 * SECOND).to_string(),
            (t0 + 3 * SECOND).to_string(),
        );
        let mut cause = ev(
            t0 + 20 * SECOND,
            30,
            "NGAP",
            "PDUSessionResourceModifyResponse",
            json!([{"id": 15, "name": "Cause",
                    "value": "cause_category=radio_network,cause_value=36"}]),
        );
        cause.decoding_status = "PARTIAL".into();
        let mut a = entry_from(&[
            // Vidéo (SNI) en TCP/443 : 1000 montants, 9000 descendants, 2 s.
            flow(
                1,
                &[
                    ("l4", "tcp"),
                    ("server_port", "443"),
                    ("ul_bytes", "1000"),
                    ("dl_bytes", "9000"),
                    ("first_ns", &s1),
                    ("last_ns", &s3),
                    ("traffic_category", "Web (TLS)"),
                    ("app_category", "Video"),
                    ("app_category_source", "sni"),
                ],
            ),
            // QUIC sans SNI : non classé ; 500 / 1500, 1 s.
            flow(
                2,
                &[
                    ("l4", "udp"),
                    ("server_port", "443"),
                    ("ul_bytes", "500"),
                    ("dl_bytes", "1500"),
                    ("first_ns", &s1),
                    ("last_ns", &s2),
                    ("traffic_category", "Web (QUIC)"),
                ],
            ),
            // DNS d'un domaine vidéo : infrastructure ; un seul instant.
            flow(
                3,
                &[
                    ("l4", "udp"),
                    ("server_port", "53"),
                    ("ul_bytes", "100"),
                    ("dl_bytes", "200"),
                    ("first_ns", &s1),
                    ("last_ns", &s1),
                    ("traffic_category", "DNS"),
                    ("app_category", "Video"),
                    ("app_category_source", "dns"),
                ],
            ),
            // SNI lu hors table : web ; 0 / 4000, 2 s.
            flow(
                4,
                &[
                    ("l4", "tcp"),
                    ("server_port", "443"),
                    ("ul_bytes", "0"),
                    ("dl_bytes", "4000"),
                    ("first_ns", &s1),
                    ("last_ns", &s3),
                    ("traffic_category", "Web (TLS)"),
                    ("app_category", "Other"),
                    ("app_category_source", "sni"),
                ],
            ),
            // Handovers S1 : un réussi, un en échec de préparation.
            ev(
                t0 + 5 * SECOND,
                10,
                "S1AP",
                "HandoverRequired",
                json!([{"name": "subscriber_pseudonym", "value": psn_a}]),
            ),
            ev(t0 + 6 * SECOND, 11, "S1AP", "HandoverNotify", json!([])),
            ev(
                t0 + 7 * SECOND,
                12,
                "S1AP",
                "HandoverRequired",
                json!([{"name": "imsi_pseudonym", "value": psn_b},
                      {"name": "subscriber_pseudonym", "value": "not-a-pseudonym"}]),
            ),
            ev(
                t0 + 8 * SECOND,
                13,
                "S1AP",
                "HandoverPreparationFailure",
                json!([]),
            ),
            // Xn : un PathSwitchRequest acquitté.
            ev(t0 + 9 * SECOND, 20, "NGAP", "PathSwitchRequest", json!([])),
            ev(
                t0 + 9 * SECOND,
                21,
                "NGAP",
                "PathSwitchRequestAcknowledge",
                json!([]),
            ),
            // Deux INVITE ; le premier suivi d'un repli EPS 10 s après.
            sip(t0 + 10 * SECOND, 40, "INVITE", "call-1", "1 INVITE"),
            cause,
            sip(t0 + 50 * SECOND, 41, "INVITE", "call-2", "1 INVITE"),
        ]);
        a.interfaces = vec!["N2".into(), "S1-MME".into()];
        let mut b = entry_from(&[ev(
            t0 + 30 * SECOND,
            50,
            "S1AP",
            "InitialUEMessage",
            json!([{"name": "subscriber_pseudonym", "value": psn_a}]),
        )]);
        b.interfaces = vec!["S1-MME".into()];
        let mut c = entry(Some(t0 + 40 * SECOND), &[], None);
        c.interfaces = vec!["IMS".into()];
        let sessions = vec![a, b, c];
        let point = |kpi: &str| {
            kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap()["points"][0].clone()
        };
        let close =
            |value: &Value, expected: f64| (value.as_f64().unwrap() - expected).abs() < 1e-12;
        // TRP-001.
        let protocols = point("kpi.transport.volume.by_protocol");
        assert_eq!(protocols["value"], 16_300);
        assert_eq!(protocols["tcp_bytes"], 14_000);
        assert_eq!(protocols["udp_bytes"], 300);
        assert_eq!(protocols["quic_bytes"], 2_000);
        assert_eq!(protocols["flows"], 4);
        // TRP-012, TRP-013 : 14 500 et 1 500 octets en 5 s actives.
        assert!(close(
            &point("kpi.transport.throughput.dl_mbps")["value"],
            0.0232
        ));
        assert!(close(
            &point("kpi.transport.throughput.ul_mbps")["value"],
            0.0024
        ));
        // APP-0xx.
        let video = point("kpi.app.video");
        assert_eq!(
            (
                &video["value"],
                &video["dl_bytes"],
                &video["ul_bytes"],
                &video["flows"],
                &video["sessions"]
            ),
            (
                &json!(10_000),
                &json!(9_000),
                &json!(1_000),
                &json!(1),
                &json!(1)
            )
        );
        assert!(close(&video["throughput_mbps"], 0.04));
        assert_eq!(point("kpi.app.web")["value"], 4_000);
        assert_eq!(point("kpi.app.unclassified")["value"], 2_000);
        let infrastructure = point("kpi.app.infrastructure");
        assert_eq!(infrastructure["value"], 300);
        assert!(infrastructure["throughput_mbps"].is_null());
        assert_eq!(point("kpi.app.messaging")["flows"], 0);
        // GLB-002 : psn_a (deux sessions) et psn_b ; une valeur hors `psn-` ignorée.
        assert_eq!(point("kpi.sessions.distinct_ue")["value"], 2);
        // GLB-005.
        let rat = point("kpi.sessions.rat_share");
        assert_eq!(
            (
                &rat["value"],
                &rat["lte"],
                &rat["nr_sa"],
                &rat["lte_and_nr"],
                &rat["other"]
            ),
            (&json!(3), &json!(1), &json!(0), &json!(1), &json!(1))
        );
        // LTE-008, NR-010.
        let lte = point("kpi.handover.lte.success_ratio");
        assert_eq!(
            (&lte["numerator"], &lte["denominator"]),
            (&json!(1), &json!(2))
        );
        let nr = point("kpi.handover.nr.success_ratio");
        assert_eq!(
            (&nr["numerator"], &nr["denominator"]),
            (&json!(1), &json!(1))
        );
        // NR-011 : un INVITE sur deux suivi d'un repli EPS.
        let fallback = point("kpi.call.eps_fallback_ratio");
        assert_eq!(
            (
                &fallback["numerator"],
                &fallback["denominator"],
                &fallback["value"]
            ),
            (&json!(1), &json!(2), &json!(0.5))
        );
        // PLT-008 : 14 events, un seul PARTIAL (NGAP).
        let decode = point("kpi.decode.success_ratio");
        assert_eq!(
            (&decode["numerator"], &decode["denominator"]),
            (&json!(13), &json!(14))
        );
        assert_eq!(
            decode["by_protocol"]["NGAP"],
            json!({"decoded": 2, "total": 3})
        );
        assert_eq!(
            decode["by_protocol"]["N6-FLOW"],
            json!({"decoded": 4, "total": 4})
        );
    }

    /// 2.47.0 (cœur 7428953841 §5) — la qualité de transport des flux N6 de
    /// la session (`oiran-decode` 0.15.0) : chaque KPI TRP-002 à TRP-011 est
    /// exact sur des comptes connus ; un flux d'avant 0.15.0 (sans mesure)
    /// ne compte pas ; un dénominateur nul donne `null`.
    #[test]
    fn n6_transport_kpis_are_exact_2_47_0() {
        use crate::procedure_kpis::tests::{ev, SECOND};
        let t0 = 1_000 * MINUTE;
        let flow = |packet: u64, ies: &[(&str, i128)]| {
            let ies: Vec<Value> = ies
                .iter()
                .map(|(name, value)| json!({"name": name, "value": value.to_string()}))
                .collect();
            ev(
                t0 + SECOND,
                packet,
                "N6-FLOW",
                "Traffic flow",
                Value::Array(ies),
            )
        };
        let ms = 1_000_000i128;
        let session = entry_from(&[
            // Un flux TCP ouvert : 20 ms réseau, 4 ms UE, TLS 100 ms ; 10
            // segments, 1 retransmis, 2 hors ordre ; 3 fenêtres nulles.
            flow(
                1,
                &[
                    ("tcp_syn", 1),
                    ("tcp_established", 1),
                    ("tcp_rtt_network_ns", 20 * ms),
                    ("tcp_rtt_ue_ns", 4 * ms),
                    ("tcp_data_segments", 10),
                    ("tcp_retransmissions", 1),
                    ("tcp_out_of_order", 2),
                    ("tcp_zero_window", 3),
                    ("tcp_rst", 0),
                    ("tls_handshake_ns", 100 * ms),
                ],
            ),
            // Un flux TCP refusé (RST, jamais établi) ; 30 ms réseau.
            flow(
                2,
                &[
                    ("tcp_syn", 1),
                    ("tcp_established", 0),
                    ("tcp_rtt_network_ns", 30 * ms),
                    ("tcp_data_segments", 0),
                    ("tcp_retransmissions", 0),
                    ("tcp_out_of_order", 0),
                    ("tcp_zero_window", 1),
                    ("tcp_rst", 1),
                ],
            ),
            // DNS : 4 requêtes, 3 sans erreur, 1 en erreur, 4 répondues en
            // 80 ms au total.
            flow(
                3,
                &[
                    ("dns_queries", 4),
                    ("dns_ok", 3),
                    ("dns_errors", 1),
                    ("dns_answered", 4),
                    ("dns_response_time_ns", 80 * ms),
                ],
            ),
            // Un flux d'avant 0.15.0 : aucune mesure.
            flow(4, &[("ul_bytes", 100)]),
        ]);
        assert_eq!(session.procedures.transport.len(), 3);
        let sessions = vec![session];
        let run = |kpi: &str| kpi_series(sessions.iter(), kpi, t0, t0 + 2 * MINUTE, 60).unwrap();
        let fraction = |kpi: &str| {
            let series = run(kpi);
            let point = series["points"][0].clone();
            (
                point["numerator"].clone(),
                point["denominator"].clone(),
                point["value"].clone(),
            )
        };
        let exact = |n: u64, d: u64, v: f64| (json!(n), json!(d), json!(v));
        let mean = |kpi: &str| {
            let series = run(kpi);
            (
                series["points"][0]["value"].clone(),
                series["points"][0]["samples"].clone(),
            )
        };
        assert_eq!(
            mean("kpi.transport.tcp.rtt_network_ms"),
            (json!(25.0), json!(2))
        );
        assert_eq!(mean("kpi.transport.tcp.rtt_ue_ms"), (json!(4.0), json!(1)));
        assert_eq!(
            mean("kpi.transport.tls.handshake_ms"),
            (json!(100.0), json!(1))
        );
        assert_eq!(
            mean("kpi.transport.dns.response_ms"),
            (json!(20.0), json!(4))
        );
        assert_eq!(
            mean("kpi.transport.tcp.zero_window_per_flow"),
            (json!(2.0), json!(2))
        );
        assert_eq!(
            fraction("kpi.transport.tcp.retransmission_ratio"),
            exact(1, 10, 0.1)
        );
        assert_eq!(
            fraction("kpi.transport.tcp.out_of_order_ratio"),
            exact(2, 10, 0.2)
        );
        assert_eq!(fraction("kpi.transport.tcp.rst_ratio"), exact(1, 2, 0.5));
        assert_eq!(
            fraction("kpi.transport.tcp.setup_success_ratio"),
            exact(1, 2, 0.5)
        );
        assert_eq!(
            fraction("kpi.transport.dns.success_ratio"),
            exact(3, 4, 0.75)
        );
        assert_eq!(
            run("kpi.transport.dns.success_ratio")["counting"],
            "n6_flows"
        );
        assert_eq!(
            run("kpi.transport.tcp.rst_ratio")["points"][1]["value"],
            Value::Null,
            "aucun flux : null"
        );
    }
}
