//! 2.44.0 (prompt Sadok « Analyzer 2.44.0 — Catalogue KPI POLARIS » ; cœur
//! OIRAN-POLARIS #13 7428427384 §2 ; périmètre CLAUDE2 7428671211) — le
//! catalogue KPI servi par `GET /api/v1/kpi/catalog` : chaque KPI avec son
//! ID, son code, son nom, sa description, sa formule, sa référence et son
//! état de calcul. Une série se demande par code :
//! `GET /api/v1/kpi/series?kpi=<code>`.
//!
//! États : `computed` (servi par `/kpi/series`, depuis l'index de la
//! génération) ; `served_elsewhere` (servi par `/health` ou `/metrics`, la
//! route est nommée) ; `not_computed` (calculable avec le décodé actuel, pas
//! calculé dans cette version : OUVERT) ; `not_decoded` (décodage à
//! ajouter). Hors `computed`, la valeur est `null`, jamais 0.

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    /// L'identifiant interne de `kpi_series`.
    Computed(&'static str),
    /// La route et le champ qui servent la valeur.
    Elsewhere(&'static str),
    /// Pourquoi ce n'est pas calculé dans cette version.
    NotComputed(&'static str),
    /// Le décodage qui manque.
    NotDecoded(&'static str),
}

impl State {
    pub(crate) fn label(self) -> &'static str {
        match self {
            State::Computed(_) => "computed",
            State::Elsewhere(_) => "served_elsewhere",
            State::NotComputed(_) => "not_computed",
            State::NotDecoded(_) => "not_decoded",
        }
    }
}

pub(crate) struct CatalogKpi {
    pub id: &'static str,
    pub code: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub numerator: &'static str,
    /// `None` : un compte, une durée ou une répartition.
    pub denominator: Option<&'static str>,
    pub reference: &'static str,
    pub state: State,
    /// Écart déclaré entre la description et le calcul servi.
    pub approximation: Option<&'static str>,
}

#[allow(clippy::too_many_arguments)]
const fn kpi(
    id: &'static str,
    code: &'static str,
    name: &'static str,
    description: &'static str,
    numerator: &'static str,
    denominator: Option<&'static str>,
    reference: &'static str,
    state: State,
    approximation: Option<&'static str>,
) -> CatalogKpi {
    CatalogKpi {
        id,
        code,
        name,
        description,
        numerator,
        denominator,
        reference,
        state,
        approximation,
    }
}

use State::{Computed, Elsewhere, NotComputed, NotDecoded};

const NO_REF: &str = "—";
const KPI_LTE: &str = "TS 32.425 (§ à confirmer au texte)";
const KPI_NR: &str = "TS 28.552 (§ à confirmer au texte)";
const KPI_GLOBAL: &str = "TS 28.554 (§ à confirmer au texte)";
const SIP_REF: &str = "RFC 3261";
const REL_LTE: &str = "TS 36.413 §9.2.1.3 ; TS 24.301";
const REL_NR: &str = "TS 38.413 §9.3.1.2 ; TS 24.501";
const REL_VOX: &str = "RFC 3261 ; Q.850";
const NO_RTP: &str = "perte et gigue RTP non décodées";

/// Une section du catalogue : clé, nom, KPI.
pub(crate) struct Section {
    pub key: &'static str,
    pub name: &'static str,
    pub kpis: &'static [CatalogKpi],
}

pub(crate) const SECTIONS: &[Section] = &[
    Section {
        key: "PLT",
        name: "Santé sonde",
        kpis: &[
            kpi("PLT-001", "PLT_PROBES_ONLINE", "Sondes en ligne", "Sondes actives / sondes déclarées", "sondes actives", Some("sondes déclarées"), NO_REF, Elsewhere("/api/v1/metrics probes_online, probes_total"), None),
            kpi("PLT-002", "PLT_CAPTURE_THROUGHPUT", "Débit capturé", "bit/s capturés par interface", "bit/s capturés", None, NO_REF, NotComputed("octets par interface non publiés par la sonde ; débit global sur /api/v1/metrics bitrate_bps"), None),
            kpi("PLT-003", "PLT_CAPTURE_PPS", "Paquets capturés", "Paquets/s par interface", "paquets/s capturés", None, NO_REF, NotComputed("paquets par interface non publiés par la sonde ; global sur /api/v1/metrics packet_rate_pps"), None),
            kpi("PLT-004", "PLT_CAPTURE_DROP_RATE", "Taux de pertes de capture", "Paquets perdus / reçus", "paquets perdus", Some("paquets reçus"), NO_REF, NotDecoded("pertes de capture par interface non mesurées"), None),
            kpi("PLT-005", "PLT_IMPORT_LAG", "Retard d'import", "Maintenant − dernier segment publié (s)", "maintenant − dernier segment publié", None, NO_REF, Elsewhere("/api/v1/metrics last_ingested_epoch_ms"), None),
            kpi("PLT-006", "PLT_SEGMENTS_QUARANTINED", "Segments en quarantaine", "Segments exclus de l'ingestion", "segments en quarantaine", None, NO_REF, Elsewhere("/api/v1/metrics quarantined_segments"), None),
            kpi("PLT-007", "PLT_INGEST_FAIL_RATE", "Taux d'échec d'ingestion", "Segments en échec / segments clos", "segments en échec", Some("segments clos"), NO_REF, Elsewhere("/api/v1/metrics ingestion_failures, segments_ingested"), Some("servis en comptes ; le ratio se lit ingestion_failures / segments_ingested")),
            kpi("PLT-008", "PLT_DECODE_RATE", "Taux de décodage", "Messages décodés / vus, par protocole", "messages décodés", Some("messages vus"), NO_REF, Computed("kpi.decode.success_ratio"), Some("events publiés DECODED / events publiés, pas les trames vues par la sonde")),
            kpi("PLT-009", "PLT_UNKNOWN_TRAFFIC_SHARE", "Part de trafic inconnu", "Trames non classées / total", "trames non classées", Some("trames"), NO_REF, NotComputed("trames non classées non comptées par la sonde (decode_reports ne les porte pas)"), None),
            kpi("PLT-010", "PLT_IMPORT_STOCK", "Stock d'import", "capture_owned_bytes (Gio)", "octets possédés par l'import", None, NO_REF, Elsewhere("/api/v1/metrics capture_owned_bytes"), None),
            kpi("PLT-011", "PLT_DISK_HEADROOM", "Marge disque", "Espace libre partition de capture (%)", "espace libre", Some("taille de la partition"), NO_REF, Elsewhere("/api/v1/metrics disk.usage_percent"), Some("partition du stockage de l'Analyzer (marge = 100 − usage_percent), à confirmer comme partition de capture")),
            kpi("PLT-012", "PLT_LAST_UE_EVENT", "Dernier événement UE", "last_ue_event_at", "horodatage du dernier event UE", None, NO_REF, Elsewhere("/api/v1/health last_ue_event_ns, last_ue_event_at"), None),
            kpi("PLT-013", "PLT_API_LATENCY_P95", "Latence API p95", "p95 /sessions et /sessions/filter (ms)", "p95 de la durée de requête", None, NO_REF, Elsewhere("/api/v1/metrics session_routes.sessions.p95_ms, session_routes.sessions_filter.p95_ms (Operator)"), Some("p95 au rang le plus proche sur les 1 000 dernières requêtes mesurées de chaque route, depuis le démarrage du service")),
        ],
    },
    Section {
        key: "GLB",
        name: "Global",
        kpis: &[
            kpi("GLB-001", "GLB_TOTAL_SESSIONS", "Sessions totales", "Nombre de sessions, toutes technologies", "sessions, à leur premier event", None, KPI_GLOBAL, Computed("kpi.sessions.total"), None),
            kpi("GLB-002", "GLB_DISTINCT_UE", "UE distincts", "IMSI pseudonymisés distincts", "pseudonymes IMSI distincts", None, KPI_GLOBAL, Computed("kpi.sessions.distinct_ue"), Some("pseudonymes d'abonné (IE subscriber_pseudonym, imsi_pseudonym) distincts des sessions qui commencent dans la tranche ; un UE vu en 4G et en 5G sous deux pseudonymes compte deux fois")),
            kpi("GLB-003", "GLB_SESSION_SR", "Taux de succès des sessions", "Sessions réussies / sessions fermées", "sessions sans échec", Some("sessions"), KPI_GLOBAL, Computed("kpi.sessions.success_ratio"), Some("dénominateur = toutes les sessions de la tranche (une session ouverte n'est pas distinguée d'une session fermée)")),
            kpi("GLB-004", "GLB_SESSION_DR", "Taux de coupure global", "Anormales / (normales + anormales)", "fins anormales", Some("fins normales + anormales"), KPI_GLOBAL, Computed("kpi.release.global.drop_ratio"), Some("fins d'appel classées par leur statut SIP final (486, 487 normales ; 408, 5xx anormales réseau) ; un BYE est une fin normale (en-tête Reason Q.850 non publié) ; bearers de données : tous")),
            kpi("GLB-005", "GLB_RAT_SHARE", "Répartition technologie", "Part 4G / 5G SA / 5G NSA", "sessions par technologie", Some("sessions"), KPI_GLOBAL, Computed("kpi.sessions.rat_share"), Some("technologie = interfaces portées (S1-MME → LTE, N2 → NR SA, les deux → lte_and_nr) ; 5G NSA non séparable de LTE")),
            kpi("GLB-006", "GLB_SESSION_DURATION_AVG", "Durée moyenne de session", "Moyenne fin − début (s)", "Σ (dernier event − premier event)", Some("sessions"), KPI_GLOBAL, Computed("kpi.sessions.duration_s"), Some("bornes = premier et dernier event publié de la session")),
            kpi("GLB-007", "GLB_TOP_FAILURE_CAUSES", "Top causes d'échec", "10 causes d'échec les plus fréquentes", "sessions par cause d'échec", None, KPI_GLOBAL, Computed("kpi.causes.top"), None),
            kpi("GLB-008", "GLB_DATA_DROP_RATE", "Data Drop Rate", "Sessions data (PDU 5G + E-RAB LTE par défaut) libérées en classe anormale / (normales + anormales). Mobilité, refus, administratif exclus", "bearers libérés en classe anormale (radio + réseau)", Some("bearers libérés en classe normale ou anormale"), KPI_GLOBAL, Computed("kpi.release.data.drop_ratio"), Some("5G : PDU sessions IMS (5QI 1, 2 ou 5) exclues ; LTE : E-RAB IMS (QCI 1, 2 ou 5, decoder-s1ap 0.3.4) exclus, sauf un E-RAB GBR (QCI 1, 2) dont la liste n'est pas décodée ; une E-RAB Release Indication compte comme un E-RAB de données")),
        ],
    },
    Section {
        key: "LTE",
        name: "LTE",
        kpis: &[
            kpi("LTE-001", "LTE_TOTAL_SESSIONS", "Sessions LTE totales", "Nombre de sessions LTE", "sessions portant l'interface S1-MME", None, KPI_LTE, Computed("kpi.sessions.lte.total"), Some("session LTE = session portant l'interface S1-MME")),
            kpi("LTE-002", "LTE_ATTACH_SR", "Taux de succès Attach", "Attach Accept / Attach Request", "Attach Accept", Some("Attach Request"), KPI_LTE, Computed("kpi.attach.success_ratio"), Some("succès lu sur la S1AP InitialContextSetupResponse : l'Attach Accept part chiffré (NAS EPS sans clé de session) ; échec = Attach Reject")),
            kpi("LTE-003", "LTE_TAU_SR", "Taux de succès TAU", "TAU Accept / TAU Request", "TAU Accept", Some("TAU Request"), KPI_LTE, Computed("kpi.tau.success_ratio"), Some("un TAU Accept chiffré sans clé de session n'est pas lu : la tentative reste en attente, hors dénominateur")),
            kpi("LTE-004", "LTE_SERVICE_REQ_SR", "Taux de succès Service Request", "Contexte établi / Service Request", "contextes établis", Some("Service Request"), KPI_LTE, Computed("kpi.service_request.lte.success_ratio"), Some("2.46.0 : « EPS Service Request » court (corps publié par decoder-nas) ou Extended Service Request ; succès = S1AP InitialContextSetupResponse, échec = Service Reject EPS (avant decoder-nas 0.4.5 : « EPS Service Request » sans corps)")),
            kpi("LTE-005", "LTE_ICS_SR", "Taux de succès Initial Context Setup", "ICS Response / ICS Request", "S1AP InitialContextSetupResponse", Some("S1AP InitialContextSetupRequest fermées"), KPI_LTE, Computed("kpi.erab.ics.success_ratio"), Some("liste d'échec de la réponse non lue : une réponse compte en succès")),
            kpi("LTE-006", "LTE_ERAB_SETUP_SR", "Taux de succès établissement E-RAB", "E-RAB établis / demandés", "E-RABSetupResponse", Some("E-RABSetupRequest fermées"), KPI_LTE, Computed("kpi.erab.add.success_ratio"), Some("liste d'échec de la réponse non lue : une réponse compte en succès")),
            kpi("LTE-007", "LTE_ERAB_DR", "Taux de coupure E-RAB", "Libérations E-RAB anormales / (normales + anormales)", "E-RAB libérés en classe anormale (radio + réseau)", Some("E-RAB libérés en classe normale ou anormale"), KPI_LTE, Computed("kpi.release.lte.drop_ratio"), None),
            kpi("LTE-008", "LTE_S1_HO_SR", "Taux de succès handover S1", "Handover Notify / Handover Required", "Handover Notify", Some("Handover Required"), KPI_LTE, Computed("kpi.handover.lte.success_ratio"), Some("vu côté source dans la session ; lab mono-cellule : null sans tentative")),
            kpi("LTE-009", "LTE_CREATE_SESSION_SR", "Taux de succès Create Session", "Response acceptée / Request (S11)", "Create Session Response acceptées", Some("Create Session Request"), KPI_LTE, Computed("kpi.create_session.success_ratio"), Some("cause 16 à 63 acceptée ; réponses appariées dans l'ordre ; seules les sessions qui portent S11 sont vues")),
            kpi("LTE-010", "LTE_AUTH_SR", "Taux de succès authentification", "Authentication Response / Request", "Authentication Response", Some("Authentication Request"), KPI_LTE, Computed("kpi.authentication.lte.success_ratio"), None),
            kpi("LTE-011", "LTE_ATTACH_T", "Temps d'Attach", "Attach Request → Attach Complete (ms)", "Σ (Attach Complete − Attach Request)", Some("Attach réussis"), KPI_LTE, Computed("kpi.attach.setup_ms"), Some("Attach Request → S1AP InitialContextSetupResponse (l'Attach Complete part chiffré)")),
            kpi("LTE-012", "LTE_UE_CTX_RELEASE_BY_CAUSE", "Libérations par cause", "Libérations contexte UE S1AP par classe et cause", "E-RAB libérés par (classe, cause)", None, REL_LTE, Computed("kpi.release.lte.by_cause"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues")),
            kpi("LTE-013", "LTE_DATA_DROP_RATE", "Data Drop Rate LTE", "E-RAB par défaut (data) libérés en classe anormale / (normales + anormales)", "E-RAB libérés en classe anormale (radio + réseau)", Some("E-RAB libérés en classe normale ou anormale"), KPI_LTE, Computed("kpi.release.lte.drop_ratio"), Some("tous les E-RAB : le QCI publié (decoder-s1ap 0.3.4) sert l'exclusion IMS de GLB_DATA_DROP_RATE ; E-RAB par défaut non distingué ; même calcul que LTE_ERAB_DR")),
            // 2.67.12 (lot X2-1, cœur OIRAN-POLARIS #14 7626289512).
            kpi("LTE-014", "LTE_X2_HO_PREP_SR", "Taux de préparation handover X2", "HandoverRequestAcknowledge / HandoverRequest X2AP fermés", "HandoverRequest X2AP fermés par un HandoverRequestAcknowledge", Some("HandoverRequest X2AP fermés (Acknowledge ou HandoverPreparationFailure)"), "TS 36.423 V17.4.0 §8.2.1", Computed("kpi.handover.x2.preparation_ratio"), Some("vu sur X2-C dans la session LTE de l'UE ; une requête sans réponse reste en attente, hors du taux")),
            // 2.67.13 (lot X2-2 EN-DC, cœur OIRAN-POLARIS #14 7628065279).
            kpi("LTE-015", "LTE_ENDC_SGNB_ADD_SR", "Taux de succès d'ajout du SgNB (EN-DC)", "SgNBAdditionRequestAcknowledge / SgNBAdditionRequest fermés", "SgNBAdditionRequest fermés par un Acknowledge", Some("SgNBAdditionRequest fermés (Acknowledge ou Reject)"), "TS 36.423 V17.4.0 §8.7.4", Computed("kpi.endc.sgnb_addition.success_ratio"), Some("PDCP au SgNB : dans la session LTE (TEID S1-U) ; PDCP au MeNB, ou TEID sans contexte LTE unique (2.67.14) : registre hors session")),
        ],
    },
    Section {
        key: "NR",
        name: "NR",
        kpis: &[
            kpi("NR-001", "NR_TOTAL_SESSIONS", "Sessions NR totales", "Nombre de sessions 5G SA", "sessions portant l'interface N2", None, KPI_NR, Computed("kpi.sessions.nr.total"), Some("session NR = session portant l'interface N2")),
            kpi("NR-002", "NR_REG_INITIAL_SR", "Taux de succès Registration initiale", "Registration Accept / Request (initial)", "Registration Request initiales fermées en succès", Some("Registration Request initiales fermées"), "TS 28.552 §5.2.2.1 RM.RegInitReq / RM.RegInitSucc", Computed("kpi.registration.initial.success_ratio"), Some("succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré sans clé de session")),
            kpi("NR-003", "NR_REG_ALL_SR", "Taux de succès Registration (tous types)", "Registration Accept / Request", "Registration Request fermées en succès", Some("Registration Request fermées"), KPI_NR, Computed("kpi.registration.all.success_ratio"), Some("succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré sans clé de session")),
            kpi("NR-004", "NR_PDU_SETUP_SR", "Taux de succès établissement PDU", "PDU Session Establishment Accept / Request, y compris via ICS", "PDU sessions établies (IE 75 / 72)", Some("PDU sessions établies ou refusées (IE 58 / 55)"), KPI_NR, Computed("kpi.pdu.success_ratio"), Some("lu sur NGAP (IE 74 / 75 établies, 58 / 55 refusées), indépendant du contenu NAS")),
            kpi("NR-005", "NR_SERVICE_REQ_SR", "Taux de succès Service Request", "Service Accept / Service Request", "Service Request fermées en succès", Some("Service Request fermées"), KPI_NR, Computed("kpi.service_request.success_ratio"), Some("succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré sans clé de session")),
            kpi("NR-006", "NR_ICS_SR", "Taux de succès Initial Context Setup", "ICS Response / ICS Request", "NGAP InitialContextSetupResponse", Some("NGAP InitialContextSetupRequest fermées"), KPI_NR, Computed("kpi.ics.success_ratio"), None),
            kpi("NR-007", "NR_PDU_DR", "Taux de coupure session PDU", "Libérations AN anormales / toutes libérations AN", "libérations anormales de ressources PDU (AN)", Some("toutes les libérations de ressources PDU (AN, dont inactivité)"), KPI_NR, Computed("kpi.release.nr.drop_ratio"), Some("2.45.0 : définition par classe de libération (anormales / normales + anormales, mobilité exclue), qui remplace celle de 2.40.1 (kpi.pdu.drop_ratio, toujours servi par son identifiant interne) ; PDU sessions IMS comprises")),
            kpi("NR-008", "NR_PFCP_EST_SR", "Taux de succès PFCP Establishment", "Response acceptée / Request (N4)", "PFCP Session Establishment Response acceptées (cause 1 à 63)", Some("PFCP Session Establishment Request fermées"), "TS 29.244 §8.2.1", Computed("kpi.pfcp.establishment.success_ratio"), Some("réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence")),
            kpi("NR-009", "NR_PFCP_MOD_SR", "Taux de succès PFCP Modification", "Response acceptée / Request (N4)", "PFCP Session Modification Response acceptées (cause 1 à 63)", Some("PFCP Session Modification Request fermées"), "TS 29.244 §8.2.1", Computed("kpi.pfcp.modification.success_ratio"), Some("réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence")),
            kpi("NR-010", "NR_HO_SR", "Taux de succès handover", "Notify / Required (N2 + Xn)", "Handover Notify", Some("Handover Required"), KPI_NR, Computed("kpi.handover.nr.success_ratio"), Some("N2 et Xn ; decoder-ngap 0.8.3 : events antérieurs non comptés ; lab mono-cellule : null sans tentative")),
            kpi("NR-011", "NR_EPS_FALLBACK_RATE", "Taux de repli EPS", "Repli EPS voix / appels initiés sur NR", "replis EPS voix", Some("appels initiés sur NR"), KPI_NR, Computed("kpi.call.eps_fallback_ratio"), Some("Cause NGAP de premier niveau radioNetwork 36 dans les 30 s d'un INVITE de la session N2")),
            kpi("NR-012", "NR_REG_T", "Temps de Registration", "Registration Request → Accept (ms)", "Σ (succès − Registration Request)", Some("Registration réussies"), KPI_NR, Computed("kpi.registration.setup_ms"), Some("succès = Registration Accept, ou InitialContextSetupResponse quand l'Accept NAS est chiffré sans clé de session")),
            kpi("NR-013", "NR_PDU_SETUP_T", "Temps d'établissement PDU", "PDU Request → Accept (ms)", "Σ (établissement − demande)", Some("PDU sessions établies"), KPI_NR, Computed("kpi.pdu.setup_ms"), None),
            kpi("NR-014", "NR_SBI_SR", "Taux de succès SBI", "Réponses 2xx / requêtes, par NF", "réponses 2xx", Some("requêtes"), KPI_NR, NotDecoded("HTTP/2 SBI non apparié requête / réponse dans les sessions"), None),
            kpi("NR-015", "NR_UE_CTX_RELEASE_BY_CAUSE", "Libérations par cause", "Libérations contexte UE NGAP par classe et cause", "bearers libérés par (classe, cause)", None, REL_NR, Computed("kpi.release.nr.by_cause"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues")),
            // 2.67.4 (lot NGAP-2, cœur OIRAN-POLARIS #14 7619243151).
            kpi("NR-017", "NR_PDU_MOD_SR", "Taux de succès modification PDU", "PDU Session Resource Modify Response : sessions modifiées / demandées (initiée par l'AMF)", "PDU sessions modifiées (IE 65)", Some("PDU sessions demandées en modification et réglées (IE 64)"), "TS 38.413 V17.4.0 §8.2.3", Computed("kpi.pdu.modify.success_ratio"), Some("une PDU absente de la Response (ni IE 65 ni IE 54) compte en échec")),
            kpi("NR-018", "NR_PDU_MOD_IND_SR", "Taux de succès modification PDU demandée par le NG-RAN", "PDU Session Resource Modify Confirm : sessions confirmées / demandées par la Modify Indication", "PDU sessions confirmées (IE 62)", Some("PDU sessions demandées par le NG-RAN et réglées (IE 63)"), "TS 38.413 V17.4.0 §8.2.5", Computed("kpi.pdu.modify_indication.success_ratio"), Some("une PDU absente du Confirm (ni IE 62 ni IE 131) compte en échec")),
            // 2.67.5 (lot Paging, cœur OIRAN-POLARIS #14 7621435460, option (d1)).
            kpi("NR-019", "NR_PAGING_RESPONSE_RATE", "Taux de réponse au paging", "Paging suivis d'une réponse de l'UE / Paging", "Paging suivis d'un InitialUEMessage du même 5G-S-TMSI", Some("Paging NGAP (sessions et registre hors session)"), "TS 38.413 V17.4.0 §8.5.1", Computed("kpi.paging.response_ratio"), Some("réponse cherchée en ordre de capture, sans horloge (pas de T3513) ; un Paging sans réponse n'est dans aucune session et vient du registre hors session")),
            // 2.67.6 (lot NGAP-3, cœur OIRAN-POLARIS #14 7619243151).
            kpi("NR-020", "NR_UE_CTX_MOD_SR", "Taux de succès UE Context Modification", "UEContextModificationResponse / UEContextModificationRequest fermées", "UEContextModificationRequest fermées en succès (UEContextModificationResponse)", Some("UEContextModificationRequest fermées (UEContextModificationResponse ou UEContextModificationFailure)"), "TS 38.413 V17.4.0 §8.3.4", Computed("kpi.ue_context.modification.success_ratio"), Some("une requête sans réponse dans la session reste en attente, hors du taux")),
            kpi("NR-021", "NR_UE_CTX_SUSPEND_SR", "Taux de succès UE Context Suspend", "UEContextSuspendResponse / UEContextSuspendRequest fermées", "UEContextSuspendRequest fermées en succès (UEContextSuspendResponse)", Some("UEContextSuspendRequest fermées (UEContextSuspendResponse ou UEContextSuspendFailure)"), "TS 38.413 V17.4.0 §8.3.7", Computed("kpi.ue_context.suspend.success_ratio"), Some("une requête sans réponse dans la session reste en attente, hors du taux")),
            kpi("NR-022", "NR_UE_CTX_RESUME_SR", "Taux de succès UE Context Resume", "UEContextResumeResponse / UEContextResumeRequest fermées", "UEContextResumeRequest fermées en succès (UEContextResumeResponse)", Some("UEContextResumeRequest fermées (UEContextResumeResponse ou UEContextResumeFailure)"), "TS 38.413 V17.4.0 §8.3.6", Computed("kpi.ue_context.resume.success_ratio"), Some("une requête sans réponse dans la session reste en attente, hors du taux")),
            // 2.67.8 (continuité HO N2, cœur OIRAN-POLARIS #14 7623258915).
            kpi("NR-023", "NR_HO_T", "Temps de handover NR", "HandoverRequired (ou PathSwitchRequest) → HandoverNotify (ou Acknowledge), ms", "Σ (fin − début) des handovers réussis", Some("handovers NR réussis"), "TS 38.413 V17.4.0 §8.4", Computed("kpi.handover.nr.setup_ms"), Some("handovers réussis seulement ; N2 : Required → Notify ; Xn : PathSwitchRequest → Acknowledge")),
            // 2.67.11 (KPI du lot 6, cœur OIRAN-POLARIS #14 7625408879 ordre 13).
            kpi("NR-024", "NR_ERR_IND", "Error Indication NGAP", "Error Indication par tranche, par côté émetteur et par session", "Error Indication (gNB, AMF, côté inconnu)", None, "TS 38.413 V17.4.0 §8.7.5", Computed("kpi.ngap.error_indication.count"), Some("côté lu sur le sens publié de l'event ; une Error Indication sans identifiant d'UE n'est dans aucune session")),
            kpi("NR-025", "NR_NAS_NDLV_RATE", "Taux de non-remise NAS", "NASNonDeliveryIndication / DownlinkNASTransport", "NASNonDeliveryIndication", Some("DownlinkNASTransport"), "TS 38.413 V17.4.0 §8.6.2, §8.6.3", Computed("kpi.nas.non_delivery_ratio"), Some("dénominateur : les seuls DownlinkNASTransport, pas les NAS portés par d'autres messages NGAP")),
            kpi("NR-026", "NR_SRAT_VOL_UL", "Volume montant du RAT secondaire", "Octets montants déclarés par les Secondary RAT Data Usage Report, par RAT (EN-DC, NR-DC)", "Σ usageCountUL des périodes du rapport de session PDU", None, "TS 38.413 V17.4.0 §8.2.5, §9.3.1.115", Computed("kpi.secondary_rat.volume_ul_octets"), Some("rangé à l'instant du rapport ; rapports par flux QoS non additionnés")),
            kpi("NR-027", "NR_SRAT_VOL_DL", "Volume descendant du RAT secondaire", "Octets descendants déclarés par les Secondary RAT Data Usage Report, par RAT (EN-DC, NR-DC)", "Σ usageCountDL des périodes du rapport de session PDU", None, "TS 38.413 V17.4.0 §8.2.5, §9.3.1.115", Computed("kpi.secondary_rat.volume_dl_octets"), Some("rangé à l'instant du rapport ; rapports par flux QoS non additionnés")),
            // 2.67.19 (lot Xn-1, cœur OIRAN-POLARIS #14 7637524716).
            kpi("NR-028", "NR_XN_HO_PREP_SR", "Taux de préparation handover Xn", "HandoverRequestAcknowledge / HandoverRequest XnAP fermés", "HandoverRequest XnAP fermés par un HandoverRequestAcknowledge", Some("HandoverRequest XnAP fermés (Acknowledge ou HandoverPreparationFailure)"), "TS 38.423 V17.4.0 §8.2.1", Computed("kpi.handover.xn.preparation_ratio"), Some("vu sur Xn-C dans la session 5G de l'UE ; une requête sans réponse reste en attente, hors du taux")),
            kpi("NR-016", "NR_DATA_DROP_RATE", "Data Drop Rate NR", "Sessions PDU (data, hors IMS) libérées en classe anormale / (normales + anormales)", "PDU sessions libérées en classe anormale (radio + réseau)", Some("PDU sessions libérées en classe normale ou anormale"), KPI_NR, Computed("kpi.release.nr.data.drop_ratio"), Some("PDU session IMS = un flux QoS demandé en 5QI 1, 2 ou 5 (IE 74 ou 71), exclue ; une Release Command retire un ID établi arbitraire")),
        ],
    },
    Section {
        key: "VOX",
        name: "Voix & IMS",
        kpis: &[
            kpi("VOX-001", "VOX_TOTAL_CALLS", "Appels totaux", "Nombre d'INVITE initiaux", "INVITE (Call-ID + CSeq) hors défi 401 / 407 et abandon 487", None, SIP_REF, Computed("kpi.call.total"), Some("un INVITE défié (401 / 407) ne compte pas, son INVITE ré-émis compte ; un INVITE abandonné (487) ne compte pas")),
            kpi("VOX-002", "VOX_CALL_SETUP_SR", "Call Setup SR (global)", "INVITE suivis d'un 200 OK / INVITE initiaux (hors CANCEL appelant, 486 occupé, 480/487 non-réponse comptés à part)", "INVITE fermés par 2xx", Some("INVITE fermés par 2xx, 3xx ou 4xx-6xx"), SIP_REF, Computed("kpi.call.setup_success_ratio"), Some("401, 407 et 487 exclus ; 486 (occupé) et 480 (sans réponse) hors du dénominateur, servis à part dans busy et no_answer")),
            kpi("VOX-003", "VOX_CALL_DR", "Taux de coupure d'appel (global)", "Fins anormales / appels établis", "fins anormales", Some("appels établis"), SIP_REF, Computed("kpi.call.drop_ratio"), Some("fin anormale = BYE avec Reason Q.850 38, 41 ou 102 ; BYE sans Reason = normale ; coupure RTP et libération anormale du bearer voix non lues")),
            kpi("VOX-004", "VOX_PDD_T", "Délai de sonnerie", "INVITE → 180 Ringing (ms)", "Σ (180 − INVITE)", Some("appels avec 180"), SIP_REF, Computed("kpi.call.pdd_ms"), Some("180 Ringing seul ; un 183 Session Progress n'est pas compté")),
            kpi("VOX-005", "VOX_CALL_SETUP_T", "Temps d'établissement d'appel", "INVITE → 200 OK (ms)", "Σ (2xx − INVITE)", Some("appels établis"), SIP_REF, Computed("kpi.call.setup_ms"), None),
            kpi("VOX-006", "VOX_IMS_REG_SR", "Taux d'enregistrement IMS", "REGISTER 200 / REGISTER", "REGISTER fermés par 2xx", Some("REGISTER fermés par une réponse finale (défi 401 / 407 exclu)"), "RFC 3261 §10", Computed("kpi.ims.registration.success_ratio"), Some("le défi 401 / 407 sort du dénominateur : le REGISTER ré-émis porte la tentative")),
            kpi("VOX-007", "VOX_RTP_LOSS", "Perte RTP", "Paquets perdus / attendus (%)", "paquets RTP perdus", Some("paquets RTP attendus"), "RFC 3550", NotDecoded(NO_RTP), None),
            kpi("VOX-008", "VOX_RTP_JITTER", "Gigue RTP", "Gigue moyenne (ms)", "gigue", None, "RFC 3550", NotDecoded(NO_RTP), None),
            kpi("VOX-009", "VOX_MOS_EST", "MOS estimé", "MOS à partir de perte et gigue", "MOS estimé", None, "ITU-T G.107", NotDecoded(NO_RTP), None),
            kpi("VOX-010", "VOX_CALL_DURATION_AVG", "Durée moyenne d'appel", "200 OK → BYE (s)", "Σ (BYE − 200 OK)", Some("appels établis terminés"), SIP_REF, Computed("kpi.call.duration_s"), Some("appels établis terminés par un BYE de même Call-ID, rangés à leur INVITE")),
            kpi("VOX-011", "VOLTE_CALL_SETUP_SR", "VoLTE Call Setup SR", "Même formule que VOX-002, appels dont le côté accès est LTE (S1/EPS)", "INVITE VoLTE fermés par 2xx", Some("INVITE VoLTE fermés"), SIP_REF, Computed("kpi.call.volte.setup_success_ratio"), Some("accès LTE = la session porte S1-MME sans N2 ; 486 et 480 à part")),
            kpi("VOX-012", "VONR_CALL_SETUP_SR", "VoNR Call Setup SR", "Même formule que VOX-002, appels dont le côté accès est NR (N2/5GS)", "INVITE VoNR fermés par 2xx", Some("INVITE VoNR fermés"), SIP_REF, Computed("kpi.call.vonr.setup_success_ratio"), Some("accès NR = la session porte N2 sans S1-MME ; 486 et 480 à part")),
            kpi("VOX-013", "VOLTE_DROP_RATE", "VoLTE Drop Rate", "Appels VoLTE établis terminés en classe anormale (BYE après coupure RTP, 408, 5xx, Q.850 38/41/102, ou libération E-RAB QCI 1 anormale) / appels VoLTE établis", "appels VoLTE terminés en classe anormale", Some("appels VoLTE établis"), REL_VOX, Computed("kpi.call.volte.drop_ratio"), Some("accès LTE = la session porte S1-MME sans N2 ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et E-RAB QCI 1 non lus")),
            kpi("VOX-014", "VONR_DROP_RATE", "VoNR Drop Rate", "Appels VoNR établis terminés en classe anormale (mêmes critères SIP, ou libération QoS flow 5QI 1 anormale) / appels VoNR établis", "appels VoNR terminés en classe anormale", Some("appels VoNR établis"), REL_VOX, Computed("kpi.call.vonr.drop_ratio"), Some("accès NR = la session porte N2 sans S1-MME ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et QoS flow 5QI 1 non lus")),
        ],
    },
    Section {
        key: "APP",
        name: "Services & Usages",
        kpis: &[
            kpi("APP-001", "APP_VIDEO_STREAMING", "Streaming vidéo", "CDN vidéo, DASH/HLS", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.video"), Some("catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)")),
            kpi("APP-002", "APP_OTT_VOICE_VIDEO", "Voix/visio OTT", "WebRTC, SRTP", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.ott_voice_video"), Some("SNI ou QUIC des domaines voix/visio de la table version 2, STUN puis SRTP du même port UE, port 3478")),
            kpi("APP-003", "APP_MESSAGING", "Messagerie", "Messagerie, push", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.messaging"), Some("catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)")),
            kpi("APP-004", "APP_SOCIAL", "Réseaux sociaux", "Domaines sociaux (catégorie)", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.social"), Some("catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)")),
            kpi("APP-005", "APP_WEB", "Web / navigation", "HTTPS générique", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.web"), Some("SNI « Web », SNI hors table (HTTPS générique) et HTTP en clair (TCP 80, 8080)")),
            kpi("APP-006", "APP_DOWNLOAD_CLOUD", "Téléchargement / cloud", "Stockage, mises à jour", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.download"), Some("SNI ou QUIC des domaines de magasins, mises à jour et stockage de la table version 2, ou adresse apprise par DNS")),
            kpi("APP-007", "APP_GAMING", "Jeux", "UDP petits paquets réguliers", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.gaming"), Some("catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode) ; pas d'heuristique « petits paquets UDP »")),
            kpi("APP-008", "APP_VPN", "VPN / tunnel", "IPsec, WireGuard, OpenVPN", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.vpn"), Some("IKE (UDP 500, 4500), OpenVPN (1194), WireGuard (signature ou 51820), ESP (protocole IP 50, rangé par le protocole, sans port)")),
            kpi("APP-009", "APP_INFRA", "Infrastructure", "DNS, NTP", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.infrastructure"), Some("DNS (53), NTP (123) et domaines « System »")),
            kpi("APP-010", "APP_UNCLASSIFIED", "Non classé", "Chiffré sans SNI lisible", "_VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG", None, NO_REF, Computed("kpi.app.unclassified"), Some("TLS ou QUIC sans SNI lisible, ports hors heuristique")),
        ],
    },
    Section {
        key: "TRP",
        name: "Qualité de transport",
        kpis: &[
            kpi("TRP-001", "TRP_PROTOCOL_SHARE", "Répartition TCP/UDP/QUIC", "Volume par protocole", "octets par protocole", Some("octets"), NO_REF, Computed("kpi.transport.volume.by_protocol"), Some("QUIC = UDP vers le port 443 ; volume rangé au début du flux N6 ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-002", "TRP_TCP_RTT_NET", "Établissement TCP côté réseau", "SYN → SYN/ACK (ms)", "Σ (SYN/ACK − SYN)", Some("ouvertures"), NO_REF, Computed("kpi.transport.tcp.rtt_network_ms"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-003", "TRP_TCP_RTT_UE", "Établissement TCP côté UE", "SYN/ACK → ACK (ms)", "Σ (ACK − SYN/ACK)", Some("ouvertures"), NO_REF, Computed("kpi.transport.tcp.rtt_ue_ms"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-004", "TRP_TCP_RETRANS_RATE", "Taux de retransmission TCP", "Retransmis / segments", "segments retransmis", Some("segments"), NO_REF, Computed("kpi.transport.tcp.retransmission_ratio"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-005", "TRP_TCP_OOO_RATE", "Taux hors ordre", "Hors ordre / segments", "segments hors ordre", Some("segments"), NO_REF, Computed("kpi.transport.tcp.out_of_order_ratio"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-006", "TRP_TCP_ZERO_WIN", "Fenêtres nulles", "Zero window par flux", "fenêtres nulles", Some("flux"), NO_REF, Computed("kpi.transport.tcp.zero_window_per_flow"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-007", "TRP_TCP_RST_RATE", "Taux de fermeture par RST", "Flux fermés par RST / flux", "flux fermés par RST", Some("flux"), NO_REF, Computed("kpi.transport.tcp.rst_ratio"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-008", "TRP_TCP_SETUP_SR", "Taux de succès d'ouverture TCP", "Flux établis / SYN", "flux établis", Some("SYN"), NO_REF, Computed("kpi.transport.tcp.setup_success_ratio"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-009", "TRP_TLS_HANDSHAKE_T", "Temps de négociation TLS", "ClientHello → fin de négociation (ms)", "Σ (fin de négociation − ClientHello)", Some("négociations"), NO_REF, Computed("kpi.transport.tls.handshake_ms"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-010", "TRP_DNS_SR", "Taux de succès DNS", "Réponses sans erreur / requêtes", "réponses sans erreur", Some("requêtes"), NO_REF, Computed("kpi.transport.dns.success_ratio"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-011", "TRP_DNS_T", "Temps de réponse DNS", "Requête → réponse (ms)", "Σ (réponse − requête)", Some("réponses"), NO_REF, Computed("kpi.transport.dns.response_ms"), Some("vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus")),
            kpi("TRP-012", "TRP_USER_TPUT_DL", "Débit utile DL", "Octets DL / temps actif, N3 (Mbit/s)", "octets DL", Some("temps actif"), NO_REF, Computed("kpi.transport.throughput.dl_mbps"), Some("mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux")),
            kpi("TRP-013", "TRP_USER_TPUT_UL", "Débit utile UL", "Octets UL / temps actif, N3 (Mbit/s)", "octets UL", Some("temps actif"), NO_REF, Computed("kpi.transport.throughput.ul_mbps"), Some("mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux")),
            kpi("TRP-014", "TRP_VOLUME_BY_QOS", "Volume par QoS", "Octets par QFI / 5QI (QCI en LTE)", "octets par QFI", None, NO_REF, NotComputed("N6 ne porte pas de QFI ; le QFI du GTP-U N3 n'est pas rattaché aux flux"), None),
        ],
    },
    Section {
        key: "REL",
        name: "Causes de libération",
        kpis: &[
            kpi("REL-001", "REL_LTE_NORMAL", "Libérations LTE normales", "user-inactivity (20), nas normal-release (0), detach (2), ESM #36", "E-RAB libérés en classe normale", None, REL_LTE, Computed("kpi.release.lte.normal"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-002", "REL_LTE_MOBILITY", "Libérations LTE mobilité", "successful-handover (2), x2-ho (35), s1-ho (33/34), interrat-redirection (28), cs-fallback (23)", "E-RAB libérés en classe mobilité", None, REL_LTE, Computed("kpi.release.lte.mobility"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-003", "REL_LTE_ABN_RADIO", "Libérations LTE anormales radio", "radio-connection-with-ue-lost (21), failure-in-radio-interface (26), radio-resources-not-available (25), eutran-generated (3), unspecified (0)", "E-RAB libérés en classe anormale radio", None, REL_LTE, Computed("kpi.release.lte.abnormal_radio"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-004", "REL_LTE_ABN_CORE", "Libérations LTE anormales réseau", "transport-resource-unavailable, authentication-failure (1), overload, UP resources, hardware-failure, ESM #26 / #38", "E-RAB libérés en classe anormale réseau", None, REL_LTE, Computed("kpi.release.lte.abnormal_core"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-005", "REL_LTE_ADMIN", "Libérations LTE administratives", "om-intervention (3)", "E-RAB libérés en classe administrative", None, REL_LTE, Computed("kpi.release.lte.administrative"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-006", "REL_NR_NORMAL", "Libérations NR normales", "user-inactivity (20), nas normal-release (0), deregister (2), 5GSM #36 / #39", "PDU sessions libérées en classe normale", None, REL_NR, Computed("kpi.release.nr.normal"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-007", "REL_NR_MOBILITY", "Libérations NR mobilité", "successful-handover (2), xn-ho (33), ng-ho (31/32), redirection (41), ue-context-transfer (35), ims-voice-eps-fallback (36)", "PDU sessions libérées en classe mobilité", None, REL_NR, Computed("kpi.release.nr.mobility"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-008", "REL_NR_ABN_RADIO", "Libérations NR anormales radio", "radio-connection-with-ue-lost (21), failure-in-radio-interface (24), radio-resources-not-available (22), ngran-generated (3), rrc-inactive-not-reachable (40)", "PDU sessions libérées en classe anormale radio", None, REL_NR, Computed("kpi.release.nr.abnormal_radio"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-009", "REL_NR_ABN_CORE", "Libérations NR anormales réseau", "5gc-generated (4), slice-not-supported (39), resources-for-slice (42), auth-failure, overload, hardware, 5GSM #26/#67/#69, 5GMM #22", "PDU sessions libérées en classe anormale réseau", None, REL_NR, Computed("kpi.release.nr.abnormal_core"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues ; cause NAS (5GSM / ESM / 5GMM) d'un NAS chiffré sans clé de session : non lue, la classe vient de la cause NGAP / S1AP du message, sinon hors table")),
            kpi("REL-010", "REL_NR_REJECT_SUB", "Refus abonnement NR", "5GSM #27/#29/#33, 5GMM #7/#11/#12/#62", "PDU sessions libérées en classe refus", None, REL_NR, Computed("kpi.release.nr.reject"), Some("seules les causes NAS portées par le message qui libère sont lues ; un refus sans bearer établi n'est pas une libération vue ; un NAS chiffré sans clé de session n'a pas de cause lisible : le refus n'est alors pas vu")),
            kpi("REL-011", "REL_NR_ADMIN", "Libérations NR administratives", "om-intervention", "PDU sessions libérées en classe administrative", None, REL_NR, Computed("kpi.release.nr.administrative"), Some("bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues")),
            kpi("REL-012", "REL_VOX_NORMAL", "Fins d'appel normales", "BYE Q.850 16/31, CANCEL / 487, 486 / Q.850 17", "fins d'appel en classe normale", None, REL_VOX, Computed("kpi.release.vox.normal"), Some("statut final 487 ou 486, ou BYE d'un appel établi : Reason Q.850 16, 31 ou 17, ou sans Reason (decoder-sip 0.3.2)")),
            kpi("REL-013", "REL_VOX_NO_ANSWER", "Appels sans réponse", "480, Q.850 18/19", "appels en classe sans réponse", None, REL_VOX, Computed("kpi.release.vox.no_answer"), Some("statut final 480, ou BYE avec Reason Q.850 18 ou 19")),
            kpi("REL-014", "REL_VOX_ABN_RADIO", "Fins d'appel anormales radio", "BYE après coupure RTP", "fins d'appel en classe anormale radio", None, REL_VOX, NotDecoded(NO_RTP), None),
            kpi("REL-015", "REL_VOX_ABN_CORE", "Fins d'appel anormales réseau", "408, 5xx, Q.850 38/41/102", "fins d'appel en classe anormale réseau", None, REL_VOX, Computed("kpi.release.vox.abnormal_core"), Some("statut final 408 ou 5xx, ou BYE avec Reason Q.850 38, 41 ou 102")),
        ],
    },
];

/// Tous les KPI du catalogue, dans l'ordre des sections.
pub(crate) fn all() -> impl Iterator<Item = &'static CatalogKpi> {
    SECTIONS.iter().flat_map(|section| section.kpis.iter())
}

/// Le KPI d'un code (`/kpi/series?kpi=<code>`).
pub(crate) fn by_code(code: &str) -> Option<&'static CatalogKpi> {
    all().find(|kpi| kpi.code == code)
}

/// 2.44.0 — `/kpi/series` sert-il des valeurs pour `kpi` ? Un identifiant
/// interne (`kpi_series::KPI_IDS`) ou un code `computed` du catalogue
/// (lecteurs : la route, la validation des widgets de tableau de bord et
/// leur `kpi_available`).
pub(crate) fn serves_series(kpi: &str) -> bool {
    crate::kpi_series::KPI_IDS.contains(&kpi)
        || matches!(by_code(kpi).map(|row| row.state), Some(State::Computed(_)))
}

/// Les mesures d'une catégorie d'usage (`APP_…`).
const APP_MEASURES: [&str; 4] = ["_VOL_DL", "_VOL_UL", "_SESSIONS", "_TPUT_AVG"];

pub(crate) fn kpi_json(kpi: &CatalogKpi) -> Value {
    let mut out = json!({
        "id": kpi.id,
        "code": kpi.code,
        "name": kpi.name,
        "description": kpi.description,
        "formula": {"numerator": kpi.numerator, "denominator": kpi.denominator},
        "reference": kpi.reference,
        "status": kpi.state.label(),
        "approximation": kpi.approximation,
    });
    match kpi.state {
        State::Computed(internal) => {
            out["series"] = json!(format!("/api/v1/kpi/series?kpi={}", kpi.code));
            out["internal_kpi"] = json!(internal);
        }
        State::Elsewhere(source) => out["source"] = json!(source),
        State::NotComputed(reason) | State::NotDecoded(reason) => {
            out["reason"] = json!(reason);
            out["value"] = Value::Null;
        }
    }
    if kpi.code.starts_with("APP_") {
        out["measures"] = APP_MEASURES
            .iter()
            .map(|suffix| json!(format!("{}{suffix}", kpi.code)))
            .collect();
    }
    out
}

/// `GET /api/v1/kpi/catalog`.
pub(crate) fn catalog_json() -> Value {
    let mut counts = serde_json::Map::new();
    for state in [
        "computed",
        "served_elsewhere",
        "not_computed",
        "not_decoded",
    ] {
        counts.insert(
            state.into(),
            json!(all().filter(|kpi| kpi.state.label() == state).count()),
        );
    }
    json!({
        "legend": {
            "computed": "servi par /api/v1/kpi/series?kpi=<code>, depuis l'index de la génération READY",
            "served_elsewhere": "servi par /api/v1/health ou /api/v1/metrics (champ nommé dans source)",
            "not_computed": "calculable avec le décodé actuel, non calculé dans cette version : valeur null, jamais 0",
            "not_decoded": "décodage à ajouter : valeur null, jamais 0",
        },
        "drop_rate": "anormales (radio + réseau) / (normales + anormales) ; mobilité, refus, administratif exclus",
        "counts": counts,
        "sections": SECTIONS.iter().map(|section| json!({
            "key": section.key,
            "name": section.name,
            "kpis": section.kpis.iter().map(kpi_json).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "release_classes": crate::release_class::table_json(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// 2.44.0 — le catalogue : codes et ID uniques, préfixe de section ;
    /// chaque KPI `computed` désigne un identifiant interne servi par
    /// `kpi_series` ; les comptes par état ; aucune valeur hors `computed`
    /// (`null`) ; aucune identité.
    #[test]
    fn catalog_rows_are_unique_and_computed_rows_are_served_2_44_0() {
        let mut ids = BTreeSet::new();
        let mut codes = BTreeSet::new();
        for section in SECTIONS {
            for kpi in section.kpis {
                assert!(ids.insert(kpi.id), "ID unique : {}", kpi.id);
                assert!(codes.insert(kpi.code), "code unique : {}", kpi.code);
                assert!(kpi.id.starts_with(section.key), "{}", kpi.id);
                if let State::Computed(internal) = kpi.state {
                    assert!(
                        crate::kpi_series::KPI_IDS.contains(&internal),
                        "{} → {internal}",
                        kpi.code
                    );
                }
            }
        }
        assert_eq!(
            [
                ("PLT", 13),
                ("GLB", 8),
                // 2.67.12 (lot X2-1) — 13 → 14 : LTE-014.
                // 2.67.13 (lot X2-2) — 14 → 15 : LTE-015.
                ("LTE", 15),
                // 2.67.4 (lot NGAP-2) — 16 → 18 : NR-017, NR-018.
                // 2.67.5 (lot Paging) — 18 → 19 : NR-019.
                // 2.67.6 (lot NGAP-3) — 19 → 22 : NR-020 à NR-022.
                // 2.67.8 — 22 → 23 : NR-023.
                // 2.67.11 (KPI du lot 6) — 23 → 27 : NR-024 à NR-027.
                // 2.67.19 (lot Xn-1) — 27 → 28 : NR-028.
                ("NR", 28),
                ("VOX", 14),
                ("APP", 10),
                ("TRP", 14),
                ("REL", 15)
            ]
            .iter()
            .map(|(_, n)| n)
            .sum::<usize>(),
            ids.len(),
            "les 103 lignes du prompt, plus NR-017 et NR-018 (2.67.4)"
        );
        let catalog = catalog_json();
        let counts = &catalog["counts"];
        let total: u64 = [
            "computed",
            "served_elsewhere",
            "not_computed",
            "not_decoded",
        ]
        .iter()
        .map(|state| counts[*state].as_u64().unwrap())
        .sum();
        assert_eq!(total as usize, ids.len());
        // 2.46.0 (cœur 7428953841 §4) — 2.44.0 : 39, 6, 20, 38 ; 2.45.0 :
        // 48, 8, 20, 27.
        // 2.47.0 (cœur 7428953841 §5) — 2.46.0 : 56, 8, 16, 23.
        // 2.59.0 (Sadok OIRAN-POLARIS #14 7464719033 §5) — 2.47.0 à 2.58.3 :
        // 66, 8, 6, 23 ; 16 KPI passent de `not_computed` à `computed`.
        // 2.67.0 (cœur 7583757263 §1) — APP-002, APP-006, APP-008 passent de
        // `not_computed` (7) à `computed` (82).
        // 2.67.4 (lot NGAP-2) — 85 → 87 : NR-017 et NR-018 (modification PDU).
        // 2.67.5 (lot Paging) — 87 → 88 : NR-019.
        // 2.67.6 (lot NGAP-3) — 88 → 91 : NR-020 à NR-022.
        // 2.67.8 — 91 → 92 : NR-023.
        // 2.67.11 (KPI du lot 6) — 92 → 96 : NR-024 à NR-027.
        // 2.67.12 (lot X2-1) — 96 → 97 : LTE-014.
        // 2.67.13 (lot X2-2) — 97 → 98 : LTE-015.
        // 2.67.19 (lot Xn-1) — 98 → 99 : NR-028.
        assert_eq!(counts["computed"], 99);
        assert_eq!(counts["served_elsewhere"], 8);
        assert_eq!(counts["not_decoded"], 6);
        assert_eq!(counts["not_computed"], 4);
        for section in catalog["sections"].as_array().unwrap() {
            for kpi in section["kpis"].as_array().unwrap() {
                match kpi["status"].as_str().unwrap() {
                    "computed" => assert!(kpi["series"].is_string(), "{kpi}"),
                    "served_elsewhere" => assert!(kpi["source"].is_string(), "{kpi}"),
                    _ => {
                        assert_eq!(kpi["value"], Value::Null, "{kpi}");
                        assert!(kpi["reason"].is_string(), "{kpi}");
                    }
                }
            }
        }
        assert_eq!(by_code("NR_DATA_DROP_RATE").unwrap().id, "NR-016");
        assert_eq!(
            kpi_json(by_code("APP_WEB").unwrap())["measures"][0],
            "APP_WEB_VOL_DL"
        );
        let text = catalog.to_string();
        assert!(
            !text.contains("psn-") && !text.contains("imsi-"),
            "aucune identité"
        );
    }
}
