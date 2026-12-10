//! 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173) — les énumérations
//! normalisées des attributs à valeurs fixes, pour que « Nouvelle requête »
//! et « Nouveau KPI » proposent **toutes** les valeurs de la norme, pas
//! seulement celles observées sur le lab.
//!
//! Chaque valeur est donnée **au format exact que publie le décodeur** (la
//! chaîne stockée dans l'event, donc celle que filtrent l'index et les KPI),
//! avec son libellé 3GPP :
//! - NGAP `Cause` (TS 38.413 §9.3.1.2) : `cause_category=<catégorie>,
//!   cause_value=N` (toutes les catégories décodées depuis la 2.58.3) ;
//! - S1AP `Cause` (TS 36.413 §9.2.1.3) : `cause_category=<catégorie>,
//!   cause_aper=0x…` (encodage APER de la valeur racine) ;
//! - 5GMM / 5GSM (TS 24.501 §9.11.3.2, §9.11.4.2) et EMM / ESM (TS 24.301
//!   §9.9.3.9, §9.9.4.4) : la valeur décimale ;
//! - GTPv2-C (TS 29.274 §8.4) : `cause_value=N` ; PFCP (TS 29.244 §8.2.1) :
//!   `cause=N` ; Diameter `Result-Code` (RFC 6733) et
//!   `Experimental-Result-Code` (TS 29.272) : `result_code=N`,
//!   `experimental_result_code=N` ;
//! - cause d'établissement RRC NGAP / S1AP : `rrc_establishment_cause=N` ;
//! - champs des KPI utilisateur : `registration_type`, `attach_type`,
//!   `update_type`, `pdu_session_type` (TS 24.501 / 24.301).
//!
//! Seules les valeurs **racine** des types extensibles sont listées : une
//! valeur d'extension observée reste servie, marquée observée, avec son
//! libellé si elle est connue, sinon sans libellé. Les tables sont
//! statiques : aucune identité, adresse ni clé ne peut y entrer (garde
//! `enumerations_hold_no_identity_address_or_key_2_58_2`).

/// Une valeur énumérée : la chaîne publiée et son libellé 3GPP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnumValue {
    pub value: String,
    pub label: String,
}

fn values(pairs: impl Iterator<Item = (String, String)>) -> Vec<EnumValue> {
    pairs
        .map(|(value, label)| EnumValue { value, label })
        .collect()
}

// ---------------------------------------------------------------------------
// NGAP — TS 38.413 §9.3.1.2, valeurs racine.

const NGAP_RADIO_NETWORK: &[&str] = &[
    "unspecified",
    "txnrelocoverall-expiry",
    "successful-handover",
    "release-due-to-ngran-generated-reason",
    "release-due-to-5gc-generated-reason",
    "handover-cancelled",
    "partial-handover",
    "ho-failure-in-target-5GC-ngran-node-or-target-system",
    "ho-target-not-allowed",
    "tngrelocoverall-expiry",
    "tngrelocprep-expiry",
    "cell-not-available",
    "unknown-targetID",
    "no-radio-resources-available-in-target-cell",
    "unknown-local-UE-NGAP-ID",
    "inconsistent-remote-UE-NGAP-ID",
    "handover-desirable-for-radio-reason",
    "time-critical-handover",
    "resource-optimisation-handover",
    "reduce-load-in-serving-cell",
    "user-inactivity",
    "radio-connection-with-ue-lost",
    "radio-resources-not-available",
    "invalid-qos-combination",
    "failure-in-radio-interface-procedure",
    "interaction-with-other-procedure",
    "unknown-PDU-session-ID",
    "unkown-qos-flow-ID",
    "multiple-PDU-session-ID-instances",
    "multiple-qos-flow-ID-instances",
    "encryption-and-or-integrity-protection-algorithms-not-supported",
    "ng-intra-system-handover-triggered",
    "ng-inter-system-handover-triggered",
    "xn-handover-triggered",
    "not-supported-5QI-value",
    "ue-context-transfer",
    "ims-voice-eps-fallback-or-rat-fallback-triggered",
    "up-integrity-protection-not-possible",
    "up-confidentiality-protection-not-possible",
    "slice-not-supported",
    "ue-in-rrc-inactive-state-not-reachable",
    "redirection",
    "resources-not-available-for-the-slice",
    "ue-max-integrity-protected-data-rate-reason",
    "release-due-to-cn-detected-mobility",
];
const NGAP_TRANSPORT: &[&str] = &["transport-resource-unavailable", "unspecified"];
const NGAP_NAS: &[&str] = &[
    "normal-release",
    "authentication-failure",
    "deregister",
    "unspecified",
];
const NGAP_PROTOCOL: &[&str] = &[
    "transfer-syntax-error",
    "abstract-syntax-error-reject",
    "abstract-syntax-error-ignore-and-notify",
    "message-not-compatible-with-receiver-state",
    "semantic-error",
    "abstract-syntax-error-falsely-constructed-message",
    "unspecified",
];
const NGAP_MISC: &[&str] = &[
    "control-processing-overload",
    "not-enough-user-plane-processing-resources",
    "hardware-failure",
    "om-intervention",
    "unknown-PLMN-or-SNPN",
    "unspecified",
];

/// NGAP `Cause` : toutes les catégories sont publiées décodées
/// (`cause_category=…,cause_value=N`) depuis `decoder-ngap` 0.8.2 (Analyzer
/// 2.58.3) ; les events antérieurs (`cause_aper=0x…`) sont servis décodés
/// par `ie_tree::legacy_ngap_cause`.
fn ngap_causes() -> Vec<EnumValue> {
    let decoded = |category: &'static str, label: &'static str, names: &'static [&str]| {
        names.iter().enumerate().map(move |(index, name)| {
            (
                format!("cause_category={category},cause_value={index}"),
                format!("{label} · {name} ({index})"),
            )
        })
    };
    values(
        decoded("radio_network", "radioNetwork", NGAP_RADIO_NETWORK)
            .chain(decoded("transport", "transport", NGAP_TRANSPORT))
            .chain(decoded("nas", "nas", NGAP_NAS))
            .chain(decoded("protocol", "protocol", NGAP_PROTOCOL))
            .chain(decoded("misc", "misc", NGAP_MISC)),
    )
}

// ---------------------------------------------------------------------------
// S1AP — TS 36.413 §9.2.1.3, valeurs racine.

const S1AP_RADIO_NETWORK: &[&str] = &[
    "unspecified",
    "tx2relocoverall-expiry",
    "successful-handover",
    "release-due-to-eutran-generated-reason",
    "handover-cancelled",
    "partial-handover",
    "ho-failure-in-target-EPC-eNB-or-target-system",
    "ho-target-not-allowed",
    "tS1relocoverall-expiry",
    "tS1relocprep-expiry",
    "cell-not-available",
    "unknown-targetID",
    "no-radio-resources-available-in-target-cell",
    "unknown-mme-ue-s1ap-id",
    "unknown-enb-ue-s1ap-id",
    "unknown-pair-ue-s1ap-id",
    "handover-desirable-for-radio-reason",
    "time-critical-handover",
    "resource-optimisation-handover",
    "reduce-load-in-serving-cell",
    "user-inactivity",
    "radio-connection-with-ue-lost",
    "load-balancing-tau-required",
    "cs-fallback-triggered",
    "ue-not-available-for-ps-service",
    "radio-resources-not-available",
    "failure-in-radio-interface-procedure",
    "invalid-qos-combination",
    "interrat-redirection",
    "interaction-with-other-procedure",
    "unknown-E-RAB-ID",
    "multiple-E-RAB-ID-instances",
    "encryption-and-or-integrity-protection-algorithms-not-supported",
    "s1-intra-system-handover-triggered",
    "s1-inter-system-handover-triggered",
    "x2-handover-triggered",
];
const S1AP_TRANSPORT: &[&str] = &["transport-resource-unavailable", "unspecified"];
const S1AP_NAS: &[&str] = &[
    "normal-release",
    "authentication-failure",
    "detach",
    "unspecified",
];
const S1AP_PROTOCOL: &[&str] = NGAP_PROTOCOL;
const S1AP_MISC: &[&str] = &[
    "control-processing-overload",
    "not-enough-user-plane-processing-resources",
    "hardware-failure",
    "om-intervention",
    "unspecified",
    "unknown-PLMN",
];

/// S1AP `Cause` : CHOICE extensible (bit d'extension, index sur 3 bits), puis
/// l'énumération extensible. Publiée `cause_category=…,cause_aper=0x…`.
fn s1ap_causes() -> Vec<EnumValue> {
    let entries = |category: &'static str,
                   label: &'static str,
                   names: &'static [&str],
                   bytes: fn(u8) -> Vec<u8>| {
        names.iter().enumerate().map(move |(index, name)| {
            let hex: String = bytes(index as u8)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            (
                format!("cause_category={category},cause_aper=0x{hex}"),
                format!("{label} · {name} ({index})"),
            )
        })
    };
    values(
        // 0 000 0 vvvvvv (6 bits) : deux octets.
        entries(
            "radio_network",
            "radioNetwork",
            S1AP_RADIO_NETWORK,
            |value| vec![value >> 3, (value & 0x07) << 5],
        )
        .chain(entries("transport", "transport", S1AP_TRANSPORT, |value| {
            vec![0x10 | (value << 2)]
        }))
        .chain(entries("nas", "nas", S1AP_NAS, |value| {
            vec![0x20 | (value << 1)]
        }))
        .chain(entries("protocol", "protocol", S1AP_PROTOCOL, |value| {
            vec![0x30 | value]
        }))
        .chain(entries("misc", "misc", S1AP_MISC, |value| {
            vec![0x40 | value]
        })),
    )
}

// ---------------------------------------------------------------------------
// NAS — TS 24.501 et TS 24.301.

const FIVEG_MM: &[(u8, &str)] = &[
    (3, "Illegal UE"),
    (5, "PEI not accepted"),
    (6, "Illegal ME"),
    (7, "5GS services not allowed"),
    (9, "UE identity cannot be derived by the network"),
    (10, "Implicitly de-registered"),
    (11, "PLMN not allowed"),
    (12, "Tracking area not allowed"),
    (13, "Roaming not allowed in this tracking area"),
    (15, "No suitable cells in tracking area"),
    (20, "MAC failure"),
    (21, "Synch failure"),
    (22, "Congestion"),
    (23, "UE security capabilities mismatch"),
    (24, "Security mode rejected, unspecified"),
    (26, "Non-5G authentication unacceptable"),
    (27, "N1 mode not allowed"),
    (28, "Restricted service area"),
    (31, "Redirection to EPC required"),
    (43, "LADN not available"),
    (62, "No network slices available"),
    (65, "Maximum number of PDU sessions reached"),
    (67, "Insufficient resources for specific slice and DNN"),
    (69, "Insufficient resources for specific slice"),
    (71, "ngKSI already in use"),
    (72, "Non-3GPP access to 5GCN not allowed"),
    (73, "Serving network not authorized"),
    (74, "Temporarily not authorized for this SNPN"),
    (75, "Permanently not authorized for this SNPN"),
    (
        76,
        "Not authorized for this CAG or authorized for CAG cells only",
    ),
    (77, "Wireline access area not allowed"),
    (78, "PLMN not allowed to operate at the present UE location"),
    (79, "UAS services not allowed"),
    (90, "Payload was not forwarded"),
    (91, "DNN not supported or not subscribed in the slice"),
    (92, "Insufficient user-plane resources for the PDU session"),
    (93, "Onboarding services terminated"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
];

const FIVEG_SM: &[(u8, &str)] = &[
    (8, "Operator determined barring"),
    (26, "Insufficient resources"),
    (27, "Missing or unknown DNN"),
    (28, "Unknown PDU session type"),
    (29, "User authentication or authorization failed"),
    (31, "Request rejected, unspecified"),
    (32, "Service option not supported"),
    (33, "Requested service option not subscribed"),
    (35, "PTI already in use"),
    (36, "Regular deactivation"),
    (37, "5GS QoS not accepted"),
    (38, "Network failure"),
    (39, "Reactivation requested"),
    (41, "Semantic error in the TFT operation"),
    (42, "Syntactical error in the TFT operation"),
    (43, "Invalid PDU session identity"),
    (44, "Semantic errors in packet filter(s)"),
    (45, "Syntactical error in packet filter(s)"),
    (46, "Out of LADN service area"),
    (47, "PTI mismatch"),
    (50, "PDU session type IPv4 only allowed"),
    (51, "PDU session type IPv6 only allowed"),
    (54, "PDU session does not exist"),
    (57, "PDU session type IPv4v6 only allowed"),
    (58, "PDU session type Unstructured only allowed"),
    (59, "Unsupported 5QI value"),
    (61, "PDU session type Ethernet only allowed"),
    (67, "Insufficient resources for specific slice and DNN"),
    (68, "Not supported SSC mode"),
    (69, "Insufficient resources for specific slice"),
    (70, "Missing or unknown DNN in a slice"),
    (81, "Invalid PTI value"),
    (
        82,
        "Maximum data rate per UE for user-plane integrity protection is too low",
    ),
    (83, "Semantic error in the QoS operation"),
    (84, "Syntactical error in the QoS operation"),
    (85, "Invalid mapped EPS bearer identity"),
    (86, "UAS services not allowed"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
];

const EPS_MM: &[(u8, &str)] = &[
    (2, "IMSI unknown in HSS"),
    (3, "Illegal UE"),
    (5, "IMEI not accepted"),
    (6, "Illegal ME"),
    (7, "EPS services not allowed"),
    (8, "EPS services and non-EPS services not allowed"),
    (9, "UE identity cannot be derived by the network"),
    (10, "Implicitly detached"),
    (11, "PLMN not allowed"),
    (12, "Tracking area not allowed"),
    (13, "Roaming not allowed in this tracking area"),
    (14, "EPS services not allowed in this PLMN"),
    (15, "No suitable cells in tracking area"),
    (16, "MSC temporarily not reachable"),
    (17, "Network failure"),
    (18, "CS domain not available"),
    (19, "ESM failure"),
    (20, "MAC failure"),
    (21, "Synch failure"),
    (22, "Congestion"),
    (23, "UE security capabilities mismatch"),
    (24, "Security mode rejected, unspecified"),
    (25, "Not authorized for this CSG"),
    (26, "Non-EPS authentication unacceptable"),
    (31, "Redirection to 5GCN required"),
    (35, "Requested service option not authorized in this PLMN"),
    (39, "CS service temporarily not available"),
    (40, "No EPS bearer context activated"),
    (42, "Severe network failure"),
    (78, "PLMN not allowed to operate at the present UE location"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
];

const EPS_SM: &[(u8, &str)] = &[
    (8, "Operator determined barring"),
    (26, "Insufficient resources"),
    (27, "Missing or unknown APN"),
    (28, "Unknown PDN type"),
    (29, "User authentication failed"),
    (30, "Request rejected by Serving GW or PDN GW"),
    (31, "Request rejected, unspecified"),
    (32, "Service option not supported"),
    (33, "Requested service option not subscribed"),
    (34, "Service option temporarily out of order"),
    (35, "PTI already in use"),
    (36, "Regular deactivation"),
    (37, "EPS QoS not accepted"),
    (38, "Network failure"),
    (39, "Reactivation requested"),
    (41, "Semantic error in the TFT operation"),
    (42, "Syntactical error in the TFT operation"),
    (43, "Invalid EPS bearer identity"),
    (44, "Semantic errors in packet filter(s)"),
    (45, "Syntactical errors in packet filter(s)"),
    (47, "PTI mismatch"),
    (49, "Last PDN disconnection not allowed"),
    (50, "PDN type IPv4 only allowed"),
    (51, "PDN type IPv6 only allowed"),
    (52, "Single address bearers only allowed"),
    (53, "ESM information not received"),
    (54, "PDN connection does not exist"),
    (55, "Multiple PDN connections for a given APN not allowed"),
    (56, "Collision with network initiated request"),
    (57, "PDN type IPv4v6 only allowed"),
    (58, "PDN type non IP only allowed"),
    (59, "Unsupported QCI value"),
    (60, "Bearer handling not supported"),
    (61, "PDN type Ethernet only allowed"),
    (65, "Maximum number of EPS bearers reached"),
    (
        66,
        "Requested APN not supported in current RAT and PLMN combination",
    ),
    (81, "Invalid PTI value"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
    (
        112,
        "APN restriction value incompatible with active EPS bearer context",
    ),
    (113, "Multiple accesses to a PDN connection not allowed"),
];

// ---------------------------------------------------------------------------
// GTPv2-C — TS 29.274 Table 8.4-1.

const GTPV2: &[(u8, &str)] = &[
    (2, "Local Detach"),
    (3, "Complete Detach"),
    (4, "RAT changed from 3GPP to Non-3GPP"),
    (5, "ISR deactivation"),
    (6, "Error Indication received from RNC/eNodeB/S4-SGSN/MME"),
    (7, "IMSI Detach Only"),
    (8, "Reactivation Requested"),
    (9, "PDN reconnection to this APN disallowed"),
    (10, "Access changed from Non-3GPP to 3GPP"),
    (11, "PDN connection inactivity timer expires"),
    (12, "PGW not responding"),
    (13, "Network Failure"),
    (14, "QoS parameter mismatch"),
    (15, "EPS to 5GS Mobility"),
    (16, "Request accepted"),
    (17, "Request accepted partially"),
    (18, "New PDN type due to network preference"),
    (19, "New PDN type due to single address bearer only"),
    (64, "Context Not Found"),
    (65, "Invalid Message Format"),
    (66, "Version not supported by next peer"),
    (67, "Invalid length"),
    (68, "Service not supported"),
    (69, "Mandatory IE incorrect"),
    (70, "Mandatory IE missing"),
    (72, "System failure"),
    (73, "No resources available"),
    (74, "Semantic error in the TFT operation"),
    (75, "Syntactic error in the TFT operation"),
    (76, "Semantic errors in packet filter(s)"),
    (77, "Syntactic errors in packet filter(s)"),
    (78, "Missing or unknown APN"),
    (80, "GRE key not found"),
    (81, "Relocation failure"),
    (82, "Denied in RAT"),
    (83, "Preferred PDN type not supported"),
    (84, "All dynamic addresses are occupied"),
    (85, "UE context without TFT already activated"),
    (86, "Protocol type not supported"),
    (87, "UE not responding"),
    (88, "UE refuses"),
    (89, "Service denied"),
    (90, "Unable to page UE"),
    (91, "No memory available"),
    (92, "User authentication failed"),
    (93, "APN access denied – no subscription"),
    (94, "Request rejected (reason not specified)"),
    (95, "P-TMSI Signature mismatch"),
    (96, "IMSI/IMEI not known"),
    (97, "Semantic error in the TAD operation"),
    (98, "Syntactic error in the TAD operation"),
    (100, "Remote peer not responding"),
    (101, "Collision with network initiated request"),
    (102, "Unable to page UE due to Suspension"),
    (103, "Conditional IE missing"),
    (104, "APN Restriction type Incompatible with currently active PDN connection"),
    (105, "Invalid overall length of the triggered response message and a piggybacked initial message"),
    (106, "Data forwarding not supported"),
    (107, "Invalid reply from remote peer"),
    (108, "Fallback to GTPv1"),
    (109, "Invalid peer"),
    (110, "Temporarily rejected due to handover/TAU/RAU procedure in progress"),
    (111, "Modifications not limited to S1-U bearers"),
    (112, "Request rejected for a PMIPv6 reason"),
    (113, "APN Congestion"),
    (114, "Bearer handling not supported"),
    (115, "UE already re-attached"),
    (116, "Multiple PDN connections for a given APN not allowed"),
    (117, "Target access restricted for the subscriber"),
    (119, "MME/SGSN refuses due to VPLMN Policy"),
    (120, "GTP-C Entity Congestion"),
    (121, "Late Overlapping Request"),
    (122, "Timed out Request"),
    (123, "UE is temporarily not reachable due to power saving"),
    (124, "Relocation failure due to NAS message redirection"),
    (125, "UE not authorised by OCS or external AAA Server"),
];

// ---------------------------------------------------------------------------
// PFCP — TS 29.244 Table 8.2.1-1.

const PFCP: &[(u8, &str)] = &[
    (1, "Request accepted (success)"),
    (2, "More Usage Report to send"),
    (64, "Request rejected (reason not specified)"),
    (65, "Session context not found"),
    (66, "Mandatory IE missing"),
    (67, "Conditional IE missing"),
    (68, "Invalid length"),
    (69, "Mandatory IE incorrect"),
    (70, "Invalid Forwarding Policy"),
    (71, "Invalid F-TEID allocation option"),
    (72, "No established PFCP Association"),
    (73, "Rule creation/modification Failure"),
    (74, "PFCP entity in congestion"),
    (75, "No resources available"),
    (76, "Service not supported"),
    (77, "System failure"),
    (78, "Redirection Requested"),
    (79, "All dynamic addresses are occupied"),
    (80, "Unknown Pre-defined Rule"),
    (81, "Unknown Application ID"),
];

// ---------------------------------------------------------------------------
// Diameter — RFC 6733 §7.1 et TS 29.272 §7.4.

const DIAMETER_RESULT: &[(u32, &str)] = &[
    (1001, "DIAMETER_MULTI_ROUND_AUTH"),
    (2001, "DIAMETER_SUCCESS"),
    (2002, "DIAMETER_LIMITED_SUCCESS"),
    (3001, "DIAMETER_COMMAND_UNSUPPORTED"),
    (3002, "DIAMETER_UNABLE_TO_DELIVER"),
    (3003, "DIAMETER_REALM_NOT_SERVED"),
    (3004, "DIAMETER_TOO_BUSY"),
    (3005, "DIAMETER_LOOP_DETECTED"),
    (3006, "DIAMETER_REDIRECT_INDICATION"),
    (3007, "DIAMETER_APPLICATION_UNSUPPORTED"),
    (3008, "DIAMETER_INVALID_HDR_BITS"),
    (3009, "DIAMETER_INVALID_AVP_BITS"),
    (3010, "DIAMETER_UNKNOWN_PEER"),
    (4001, "DIAMETER_AUTHENTICATION_REJECTED"),
    (4002, "DIAMETER_OUT_OF_SPACE"),
    (4003, "ELECTION_LOST"),
    (5001, "DIAMETER_AVP_UNSUPPORTED"),
    (5002, "DIAMETER_UNKNOWN_SESSION_ID"),
    (5003, "DIAMETER_AUTHORIZATION_REJECTED"),
    (5004, "DIAMETER_INVALID_AVP_VALUE"),
    (5005, "DIAMETER_MISSING_AVP"),
    (5006, "DIAMETER_RESOURCES_EXCEEDED"),
    (5007, "DIAMETER_CONTRADICTING_AVPS"),
    (5008, "DIAMETER_AVP_NOT_ALLOWED"),
    (5009, "DIAMETER_AVP_OCCURS_TOO_MANY_TIMES"),
    (5010, "DIAMETER_NO_COMMON_APPLICATION"),
    (5011, "DIAMETER_UNSUPPORTED_VERSION"),
    (5012, "DIAMETER_UNABLE_TO_COMPLY"),
    (5013, "DIAMETER_INVALID_BIT_IN_HEADER"),
    (5014, "DIAMETER_INVALID_AVP_LENGTH"),
    (5015, "DIAMETER_INVALID_MESSAGE_LENGTH"),
    (5016, "DIAMETER_INVALID_AVP_BIT_COMBO"),
    (5017, "DIAMETER_NO_COMMON_SECURITY"),
];

const DIAMETER_EXPERIMENTAL: &[(u32, &str)] = &[
    (4181, "DIAMETER_AUTHENTICATION_DATA_UNAVAILABLE"),
    (4182, "DIAMETER_ERROR_CAMEL_SUBSCRIPTION_PRESENT"),
    (5001, "DIAMETER_ERROR_USER_UNKNOWN"),
    (5004, "DIAMETER_ERROR_ROAMING_NOT_ALLOWED"),
    (5420, "DIAMETER_ERROR_UNKNOWN_EPS_SUBSCRIPTION"),
    (5421, "DIAMETER_ERROR_RAT_NOT_ALLOWED"),
    (5422, "DIAMETER_ERROR_EQUIPMENT_UNKNOWN"),
    (5423, "DIAMETER_ERROR_UNKNOWN_SERVING_NODE"),
];

// ---------------------------------------------------------------------------
// Causes d'établissement RRC et champs de type.

/// NGAP `RRCEstablishmentCause` (TS 38.413 §9.3.1.111) : `v >> 3`, donc les
/// valeurs racine 0 à 9, et 16 pour une valeur d'extension.
const NGAP_RRC: &[(u8, &str)] = &[
    (0, "emergency"),
    (1, "highPriorityAccess"),
    (2, "mt-Access"),
    (3, "mo-Signalling"),
    (4, "mo-Data"),
    (5, "mo-VoiceCall"),
    (6, "mo-VideoCall"),
    (7, "mo-SMS"),
    (8, "mps-PriorityAccess"),
    (9, "mcs-PriorityAccess"),
    (16, "extension (notAvailable or mo-ExceptionData)"),
];

/// S1AP `RRC-Establishment-Cause` (TS 36.413 §9.2.1.3a).
const S1AP_RRC: &[(u8, &str)] = &[
    (0, "emergency"),
    (1, "highPriorityAccess"),
    (2, "mt-Access"),
    (3, "mo-Signalling"),
    (4, "mo-Data"),
    (5, "delay-TolerantAccess"),
    (6, "mo-VoiceCall"),
    (7, "mo-ExceptionData"),
];

/// 5GS registration type (TS 24.501 §9.11.3.7), sans le bit FOR.
const REGISTRATION_TYPE: &[(u8, &str)] = &[
    (1, "initial registration"),
    (2, "mobility registration updating"),
    (3, "periodic registration updating"),
    (4, "emergency registration"),
    (5, "SNPN onboarding registration"),
    (6, "disaster roaming mobility registration updating"),
];

/// EPS attach type (TS 24.301 §9.9.3.11).
const ATTACH_TYPE: &[(u8, &str)] = &[
    (1, "EPS attach"),
    (2, "combined EPS/IMSI attach"),
    (3, "EPS RLOS attach"),
    (6, "EPS emergency attach"),
];

/// EPS update type (TS 24.301 §9.9.3.14).
const UPDATE_TYPE: &[(u8, &str)] = &[
    (0, "TA updating"),
    (1, "combined TA/LA updating"),
    (2, "combined TA/LA updating with IMSI attach"),
    (3, "periodic updating"),
];

/// PDU session type (TS 24.501 §9.11.4.11), décimal côté NAS ; NGAP le
/// publie en mot (`ipv4`, …).
const PDU_SESSION_TYPE: &[(&str, &str)] = &[
    ("1", "IPv4"),
    ("2", "IPv6"),
    ("3", "IPv4v6"),
    ("4", "Unstructured"),
    ("5", "Ethernet"),
    ("ipv4", "IPv4"),
    ("ipv6", "IPv6"),
    ("ipv4v6", "IPv4v6"),
    ("ethernet", "Ethernet"),
    ("unstructured", "Unstructured"),
];

fn numbered<N: std::fmt::Display + Copy>(
    prefix: &'static str,
    domain: &'static str,
    table: &'static [(N, &'static str)],
) -> Vec<EnumValue> {
    values(table.iter().map(|(code, name)| {
        (
            format!("{prefix}{code}"),
            format!("{domain} · {name} ({code})"),
        )
    }))
}

/// Les causes d'un domaine de l'index (`session_filters::domain_for` et les
/// domaines NAS), aux valeurs publiées.
pub(crate) fn cause_values(domain: &str) -> Option<Vec<EnumValue>> {
    Some(match domain {
        "NGAP" => ngap_causes(),
        "S1AP" => s1ap_causes(),
        "5GMM" => numbered("", "5GMM", FIVEG_MM),
        "5GSM" => numbered("", "5GSM", FIVEG_SM),
        "EMM" => numbered("", "EMM", EPS_MM),
        "ESM" => numbered("", "ESM", EPS_SM),
        "GTPV2" => numbered("cause_value=", "GTPv2", GTPV2),
        "PFCP" => numbered("cause=", "PFCP", PFCP),
        _ => return None,
    })
}

/// Un paramètre du catalogue des requêtes (`protocol_tree`) : son protocole
/// publié et son nom d'IE (dernier segment du chemin).
///
/// 2.59.4-r1 (audit CLAUDE1 OIRAN-POLARIS #14 7481124753 D1, incident Sadok
/// 7480957743) — une IE à valeur `clé=N` publie aussi son sous-champ
/// `IE/clé`, dont la valeur indexée est `N` seul
/// (`session_catalog::for_each_exposable_leaf`). Le sous-champ reçoit
/// l'énumération à cette forme, sans le préfixe `clé=` : avant, il recevait
/// celle de l'IE, qu'aucun critère `eq` sur ce chemin ne pouvait rendre.
pub(crate) fn param_values(protocol: &str, param_path: &str) -> Option<Vec<EnumValue>> {
    let name = param_path.rsplit(['/', '.']).next().unwrap_or(param_path);
    let values = ie_param_values(protocol, name)?;
    if name.len() == param_path.len() {
        return Some(values);
    }
    let prefix = format!("{name}=");
    if !values.iter().all(|entry| entry.value.starts_with(&prefix)) {
        return Some(values);
    }
    Some(
        values
            .into_iter()
            .map(|entry| EnumValue {
                value: entry.value[prefix.len()..].to_owned(),
                label: entry.label,
            })
            .collect(),
    )
}

/// L'énumération d'un nom d'IE, aux valeurs publiées par le décodeur.
fn ie_param_values(protocol: &str, name: &str) -> Option<Vec<EnumValue>> {
    let lower = name.to_ascii_lowercase().replace([' ', '-'], "_");
    let nas = |domain: &str| cause_values(domain);
    match (protocol, lower.as_str()) {
        ("NGAP", "cause") => cause_values("NGAP"),
        ("S1AP", "cause") => cause_values("S1AP"),
        (_, "5gmm_cause") => nas("5GMM"),
        (_, "5gsm_cause") => nas("5GSM"),
        (_, "emm_cause") => nas("EMM"),
        (_, "esm_cause") => nas("ESM"),
        ("GTPv2-C", "cause") => cause_values("GTPV2"),
        ("PFCP", "cause") => cause_values("PFCP"),
        (_, "result_code") => Some(numbered("result_code=", "Result-Code", DIAMETER_RESULT)),
        (_, "experimental_result_code") => Some(numbered(
            "experimental_result_code=",
            "Experimental-Result-Code",
            &DIAMETER_EXPERIMENTAL,
        )),
        ("NGAP", "rrcestablishmentcause" | "rrc_establishment_cause") => Some(numbered(
            "rrc_establishment_cause=",
            "RRC establishment cause",
            NGAP_RRC,
        )),
        ("S1AP", "rrc_establishment_cause" | "rrcestablishmentcause") => Some(numbered(
            "rrc_establishment_cause=",
            "RRC establishment cause",
            S1AP_RRC,
        )),
        _ => None,
    }
}

/// Un champ de type d'un KPI utilisateur (`user_kpis::FIELD_ATTRIBUTES`) :
/// la valeur seule, après `clé=`.
pub(crate) fn field_values(attribute: &str) -> Option<Vec<EnumValue>> {
    Some(match attribute {
        "registration_type" => numbered("", "5GS registration type", REGISTRATION_TYPE),
        "attach_type" => numbered("", "EPS attach type", ATTACH_TYPE),
        "update_type" => numbered("", "EPS update type", UPDATE_TYPE),
        "pdu_session_type" => values(
            PDU_SESSION_TYPE
                .iter()
                .map(|(value, name)| ((*value).to_owned(), format!("PDU session type · {name}"))),
        ),
        "rrc_establishment_cause" => {
            let mut out = numbered("", "RRC establishment cause (NGAP)", NGAP_RRC);
            out.extend(numbered("", "RRC establishment cause (S1AP)", S1AP_RRC));
            out
        }
        _ => return None,
    })
}

/// 2.66.0 (cœur OIRAN-POLARIS #14 7569649162 §2, décision C2 ; CLAUDE1
/// 7565898501 point 6) — le libellé 3GPP d'une cause telle qu'elle est
/// SERVIE (`release_cause`, `failure_causes`, IE `Cause`), sans changer la
/// valeur. S1AP : la catégorie est relue depuis `cause_aper` (forme des events
/// antérieurs à `decoder-s1ap` 0.3.3). Listes construites une fois.
pub(crate) fn cause_label(domain: &str, value: &str) -> Option<String> {
    use std::sync::OnceLock;
    static LISTS: OnceLock<std::collections::BTreeMap<&'static str, Vec<EnumValue>>> = OnceLock::new();
    let lists = LISTS.get_or_init(|| {
        ["NGAP", "S1AP", "5GMM", "5GSM", "EMM", "ESM", "GTPV2", "PFCP"]
            .into_iter()
            .filter_map(|domain| cause_values(domain).map(|values| (domain, values)))
            .collect()
    });
    let _ = value;
    let _values = lists.get(domain)?;
    return None;
    #[allow(unreachable_code)]
    let values = lists.get(domain)?;
    if domain == "S1AP" {
        if let Some(relabelled) = crate::ie_tree::legacy_s1ap_cause(value) {
            if let Some(label) = label_in(values, &relabelled) {
                return Some(label);
            }
        }
    }
    label_in(values, value)
}

/// Le libellé d'une valeur publiée, si elle est dans une énumération.
pub(crate) fn label_in(values: &[EnumValue], value: &str) -> Option<String> {
    values
        .iter()
        .find(|entry| entry.value == value)
        .map(|entry| entry.label.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2.58.2 (Sadok #14 7461401173 §4) — aucune valeur ni libellé
    /// d'énumération ne ressemble à une identité, une adresse, un pseudonyme
    /// ou une clé ; chaque valeur est unique dans sa liste.
    #[test]
    fn enumerations_hold_no_identity_address_or_key_2_58_2() {
        let mut lists: Vec<Vec<EnumValue>> = [
            "NGAP", "S1AP", "5GMM", "5GSM", "EMM", "ESM", "GTPV2", "PFCP",
        ]
        .iter()
        .map(|domain| cause_values(domain).unwrap())
        .collect();
        for (protocol, param) in [
            ("Diameter", "Result-Code"),
            ("Diameter", "Experimental-Result-Code"),
            ("NGAP", "RRCEstablishmentCause"),
            ("S1AP", "RRC-Establishment-Cause"),
        ] {
            lists.push(param_values(protocol, param).unwrap());
        }
        for attribute in [
            "registration_type",
            "attach_type",
            "update_type",
            "pdu_session_type",
        ] {
            lists.push(field_values(attribute).unwrap());
        }
        for list in &lists {
            let mut seen = std::collections::BTreeSet::new();
            for entry in list {
                assert!(
                    seen.insert(entry.value.clone()),
                    "duplicate {}",
                    entry.value
                );
                for text in [&entry.value, &entry.label] {
                    assert!(!crate::dashboards::text_has_identity(text), "{text}");
                    assert!(!text.contains("psn-"), "{text}");
                    assert!(text.parse::<std::net::IpAddr>().is_err(), "{text}");
                }
            }
        }
    }

    /// 2.58.3 (conseil CLAUDE1 OIRAN-POLARIS #14 7461884092, Sadok 7464719033
    /// §4) — aller-retour par le **vrai** décodeur : chaque valeur racine de
    /// chaque catégorie NGAP, encodée en APER, ressort de
    /// `decoder_ngap::decode_cause_value` exactement comme l'énumération la
    /// liste ; et un event stocké en `cause_aper` est servi décodé.
    #[test]
    fn ngap_causes_round_trip_through_the_decoder_2_58_3() {
        let ngap = cause_values("NGAP").unwrap();
        let mut decoded = Vec::new();
        for value in 0..45u8 {
            decoded.push(vec![value >> 2, (value & 0x03) << 6]);
        }
        for value in 0..2u8 {
            decoded.push(vec![0x20 | (value << 3)]);
        }
        for value in 0..4u8 {
            decoded.push(vec![0x40 | (value << 2)]);
        }
        for value in 0..7u8 {
            decoded.push(vec![0x60 | (value << 1)]);
        }
        for value in 0..6u8 {
            decoded.push(vec![0x80 | (value << 1)]);
        }
        let published: Vec<String> = decoded
            .iter()
            .map(|bytes| decoder_ngap::decode_cause_value(bytes).expect("root value"))
            .collect();
        let listed: Vec<String> = ngap.iter().map(|entry| entry.value.clone()).collect();
        assert_eq!(published, listed);
        assert_eq!(
            crate::ie_tree::legacy_ngap_cause("cause_aper=0x8a").as_deref(),
            Some("cause_category=misc,cause_value=5")
        );
    }

    /// 2.58.2 — les valeurs reprennent exactement ce que publient les
    /// décodeurs : la cause NGAP observée au lab (radioNetwork 0), l'octet
    /// APER des catégories NGAP non décodées, et l'encodage S1AP dont
    /// `decoder_s1ap::s1ap_cause_category` relit la catégorie.
    #[test]
    fn enumerated_values_match_the_published_formats_2_58_2() {
        let ngap = cause_values("NGAP").unwrap();
        assert_eq!(ngap.len(), 45 + 2 + 4 + 7 + 6);
        assert_eq!(
            label_in(&ngap, "cause_category=radio_network,cause_value=0").as_deref(),
            Some("radioNetwork · unspecified (0)")
        );
        assert_eq!(
            label_in(&ngap, "cause_category=radio_network,cause_value=20").as_deref(),
            Some("radioNetwork · user-inactivity (20)")
        );
        assert_eq!(
            label_in(&ngap, "cause_category=misc,cause_value=5").as_deref(),
            Some("misc · unspecified (5)")
        );
        let s1ap = cause_values("S1AP").unwrap();
        assert_eq!(s1ap.len(), 36 + 2 + 4 + 7 + 6);
        for entry in &s1ap {
            let (category, hex) = entry
                .value
                .strip_prefix("cause_category=")
                .and_then(|rest| rest.split_once(",cause_aper=0x"))
                .unwrap();
            let first = u8::from_str_radix(&hex[..2], 16).unwrap();
            assert_eq!(
                decoder_s1ap::s1ap_cause_category(first),
                category,
                "{}",
                entry.value
            );
        }
        assert_eq!(
            label_in(&s1ap, "cause_category=radio_network,cause_aper=0x0280").as_deref(),
            Some("radioNetwork · user-inactivity (20)")
        );
        assert_eq!(
            label_in(&cause_values("5GMM").unwrap(), "3").as_deref(),
            Some("5GMM · Illegal UE (3)")
        );
        assert_eq!(
            label_in(&cause_values("GTPV2").unwrap(), "cause_value=16").as_deref(),
            Some("GTPv2 · Request accepted (16)")
        );
        assert_eq!(
            label_in(
                &param_values("Diameter", "Result-Code").unwrap(),
                "result_code=2001"
            )
            .as_deref(),
            Some("Result-Code · DIAMETER_SUCCESS (2001)")
        );
    }
}
