//! 2.44.0 (prompt Sadok « Analyzer 2.44.0 — Catalogue KPI POLARIS », §8 et
//! « Taux de coupure standard » ; cœur OIRAN-POLARIS #13 7428427384 §2) —
//! classes de libération : Normale, Mobilité, Anormale radio, Anormale
//! réseau, Refus, Administrative (et, pour la voix, Sans réponse).
//!
//! Une cause absente de la table n'a **pas de classe** : elle sort de tout
//! taux de coupure (jamais rangée en anormale par défaut).
//!
//! Index d'énumération ASN.1 (alternative du CHOICE `Cause`, index) :
//! TS 36.413 §9.2.1.3 (S1AP) et TS 38.413 §9.3.1.2 (NGAP), radioNetwork (0),
//! transport (1), nas (2), protocol (3), misc (4). Causes NAS : TS 24.301
//! (ESM §9.9.4.4) et TS 24.501 (5GMM §9.11.3.2, 5GSM §9.11.4.2). SIP :
//! RFC 3261 (statut), Q.850 (en-tête `Reason`).

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReleaseClass {
    Normal,
    Mobility,
    AbnormalRadio,
    AbnormalCore,
    Reject,
    Administrative,
    /// Voix seulement : appel sans réponse (480, Q.850 18/19).
    NoAnswer,
}

impl ReleaseClass {
    pub const ALL: [ReleaseClass; 7] = [
        ReleaseClass::Normal,
        ReleaseClass::Mobility,
        ReleaseClass::AbnormalRadio,
        ReleaseClass::AbnormalCore,
        ReleaseClass::Reject,
        ReleaseClass::Administrative,
        ReleaseClass::NoAnswer,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ReleaseClass::Normal => "normal",
            ReleaseClass::Mobility => "mobility",
            ReleaseClass::AbnormalRadio => "abnormal_radio",
            ReleaseClass::AbnormalCore => "abnormal_core",
            ReleaseClass::Reject => "reject",
            ReleaseClass::Administrative => "administrative",
            ReleaseClass::NoAnswer => "no_answer",
        }
    }

    /// Anormale radio ou réseau : le numérateur d'un taux de coupure.
    pub fn is_abnormal(self) -> bool {
        matches!(
            self,
            ReleaseClass::AbnormalRadio | ReleaseClass::AbnormalCore
        )
    }

    /// Normale ou anormale : le dénominateur d'un taux de coupure standard
    /// (mobilité, refus, administratif et sans réponse exclus).
    pub fn counts_in_drop_rate(self) -> bool {
        self == ReleaseClass::Normal || self.is_abnormal()
    }
}

/// Une ligne de la table servie : domaine, catégorie (`radio_network`,
/// `transport`, `nas`, `misc` ; `cause` pour NAS ; `status` ou `q850` pour
/// SIP), valeur, nom normatif, classe.
pub struct ReleaseCauseRow {
    pub domain: &'static str,
    pub category: &'static str,
    pub value: u16,
    pub name: &'static str,
    pub class: ReleaseClass,
}

const fn row(
    domain: &'static str,
    category: &'static str,
    value: u16,
    name: &'static str,
    class: ReleaseClass,
) -> ReleaseCauseRow {
    ReleaseCauseRow {
        domain,
        category,
        value,
        name,
        class,
    }
}

use ReleaseClass::{
    AbnormalCore, AbnormalRadio, Administrative, Mobility, NoAnswer, Normal, Reject,
};

/// La table du prompt (REL-001 à REL-015), une ligne par cause.
pub const RELEASE_CAUSE_TABLE: &[ReleaseCauseRow] = &[
    // --- S1AP (TS 36.413 §9.2.1.3) — REL-001 à REL-005 -------------------
    row("S1AP", "radio_network", 20, "user-inactivity", Normal),
    row("S1AP", "nas", 0, "normal-release", Normal),
    row("S1AP", "nas", 2, "detach", Normal),
    row("S1AP", "radio_network", 2, "successful-handover", Mobility),
    row(
        "S1AP",
        "radio_network",
        35,
        "x2-handover-triggered",
        Mobility,
    ),
    row(
        "S1AP",
        "radio_network",
        33,
        "s1-intra-system-handover-triggered",
        Mobility,
    ),
    row(
        "S1AP",
        "radio_network",
        34,
        "s1-inter-system-handover-triggered",
        Mobility,
    ),
    row(
        "S1AP",
        "radio_network",
        28,
        "interrat-redirection",
        Mobility,
    ),
    row(
        "S1AP",
        "radio_network",
        23,
        "cs-fallback-triggered",
        Mobility,
    ),
    row(
        "S1AP",
        "radio_network",
        21,
        "radio-connection-with-ue-lost",
        AbnormalRadio,
    ),
    row(
        "S1AP",
        "radio_network",
        26,
        "failure-in-radio-interface-procedure",
        AbnormalRadio,
    ),
    row(
        "S1AP",
        "radio_network",
        25,
        "radio-resources-not-available",
        AbnormalRadio,
    ),
    row(
        "S1AP",
        "radio_network",
        3,
        "release-due-to-eutran-generated-reason",
        AbnormalRadio,
    ),
    row("S1AP", "radio_network", 0, "unspecified", AbnormalRadio),
    row(
        "S1AP",
        "transport",
        0,
        "transport-resource-unavailable",
        AbnormalCore,
    ),
    row("S1AP", "nas", 1, "authentication-failure", AbnormalCore),
    row(
        "S1AP",
        "misc",
        0,
        "control-processing-overload",
        AbnormalCore,
    ),
    row(
        "S1AP",
        "misc",
        1,
        "not-enough-user-plane-processing-resources",
        AbnormalCore,
    ),
    row("S1AP", "misc", 2, "hardware-failure", AbnormalCore),
    row("S1AP", "misc", 3, "om-intervention", Administrative),
    // --- ESM (TS 24.301 §9.9.4.4) ----------------------------------------
    row("ESM", "cause", 36, "regular deactivation", Normal),
    row("ESM", "cause", 26, "insufficient resources", AbnormalCore),
    row("ESM", "cause", 38, "network failure", AbnormalCore),
    // --- NGAP (TS 38.413 §9.3.1.2) — REL-006 à REL-011 -------------------
    row("NGAP", "radio_network", 20, "user-inactivity", Normal),
    row("NGAP", "nas", 0, "normal-release", Normal),
    row("NGAP", "nas", 2, "deregister", Normal),
    row("NGAP", "radio_network", 2, "successful-handover", Mobility),
    row(
        "NGAP",
        "radio_network",
        33,
        "xn-handover-triggered",
        Mobility,
    ),
    row(
        "NGAP",
        "radio_network",
        31,
        "ng-intra-system-handover-triggered",
        Mobility,
    ),
    row(
        "NGAP",
        "radio_network",
        32,
        "ng-inter-system-handover-triggered",
        Mobility,
    ),
    row("NGAP", "radio_network", 41, "redirection", Mobility),
    row("NGAP", "radio_network", 35, "ue-context-transfer", Mobility),
    row(
        "NGAP",
        "radio_network",
        36,
        "ims-voice-eps-fallback-or-rat-fallback-triggered",
        Mobility,
    ),
    row(
        "NGAP",
        "radio_network",
        21,
        "radio-connection-with-ue-lost",
        AbnormalRadio,
    ),
    row(
        "NGAP",
        "radio_network",
        24,
        "failure-in-radio-interface-procedure",
        AbnormalRadio,
    ),
    row(
        "NGAP",
        "radio_network",
        22,
        "radio-resources-not-available",
        AbnormalRadio,
    ),
    row(
        "NGAP",
        "radio_network",
        3,
        "release-due-to-ngran-generated-reason",
        AbnormalRadio,
    ),
    row(
        "NGAP",
        "radio_network",
        40,
        "ue-in-rrc-inactive-state-not-reachable",
        AbnormalRadio,
    ),
    // 2.46.0 (cœur OIRAN-POLARIS #13 7429202817 §2) — symétrie avec S1AP
    // (REL-003) : une cause radio non spécifiée compte comme une coupure.
    row("NGAP", "radio_network", 0, "unspecified", AbnormalRadio),
    row(
        "NGAP",
        "radio_network",
        4,
        "release-due-to-5gc-generated-reason",
        AbnormalCore,
    ),
    row(
        "NGAP",
        "radio_network",
        39,
        "slice-not-supported",
        AbnormalCore,
    ),
    row(
        "NGAP",
        "radio_network",
        42,
        "resources-not-available-for-the-slice",
        AbnormalCore,
    ),
    row("NGAP", "nas", 1, "authentication-failure", AbnormalCore),
    row(
        "NGAP",
        "misc",
        0,
        "control-processing-overload",
        AbnormalCore,
    ),
    row("NGAP", "misc", 2, "hardware-failure", AbnormalCore),
    row("NGAP", "misc", 3, "om-intervention", Administrative),
    // --- 5GSM (TS 24.501 §9.11.4.2) --------------------------------------
    row("5GSM", "cause", 36, "regular deactivation", Normal),
    row("5GSM", "cause", 39, "reactivation requested", Normal),
    row("5GSM", "cause", 26, "insufficient resources", AbnormalCore),
    row(
        "5GSM",
        "cause",
        67,
        "insufficient resources for specific slice and DNN",
        AbnormalCore,
    ),
    row(
        "5GSM",
        "cause",
        69,
        "insufficient resources for specific slice",
        AbnormalCore,
    ),
    row("5GSM", "cause", 27, "missing or unknown DNN", Reject),
    row(
        "5GSM",
        "cause",
        29,
        "user authentication or authorization failed",
        Reject,
    ),
    row(
        "5GSM",
        "cause",
        33,
        "requested service option not subscribed",
        Reject,
    ),
    // --- 5GMM (TS 24.501 §9.11.3.2) --------------------------------------
    row("5GMM", "cause", 22, "congestion", AbnormalCore),
    row("5GMM", "cause", 7, "5GS services not allowed", Reject),
    row("5GMM", "cause", 11, "PLMN not allowed", Reject),
    row("5GMM", "cause", 12, "tracking area not allowed", Reject),
    row("5GMM", "cause", 62, "no network slices available", Reject),
    // --- SIP (RFC 3261) et Q.850 — REL-012, REL-013, REL-015 -------------
    row("SIP", "status", 487, "Request Terminated (CANCEL)", Normal),
    row("SIP", "status", 486, "Busy Here", Normal),
    row("SIP", "status", 480, "Temporarily Unavailable", NoAnswer),
    row("SIP", "status", 408, "Request Timeout", AbnormalCore),
    row("SIP", "q850", 16, "normal call clearing", Normal),
    row("SIP", "q850", 31, "normal, unspecified", Normal),
    row("SIP", "q850", 17, "user busy", Normal),
    row("SIP", "q850", 18, "no user responding", NoAnswer),
    row(
        "SIP",
        "q850",
        19,
        "no answer from user (user alerted)",
        NoAnswer,
    ),
    row("SIP", "q850", 38, "network out of order", AbnormalCore),
    row("SIP", "q850", 41, "temporary failure", Normal), // MUTATION 2.46.0 — Q.850 41 classée normale
    row("SIP", "q850", 102, "recovery on timer expiry", AbnormalCore),
];

/// La ligne de la table pour (domaine, catégorie, valeur). SIP 5xx : classe
/// anormale réseau (REL-015), même hors table nominative.
pub fn lookup(domain: &str, category: &str, value: u16) -> Option<ReleaseClass> {
    if domain == "SIP" && category == "status" && (500..600).contains(&value) {
        return Some(AbnormalCore);
    }
    RELEASE_CAUSE_TABLE
        .iter()
        .find(|row| row.domain == domain && row.category == category && row.value == value)
        .map(|row| row.class)
}

fn choice_category(choice: u8) -> Option<&'static str> {
    Some(match choice {
        0 => "radio_network",
        1 => "transport",
        2 => "nas",
        3 => "protocol",
        4 => "misc",
        _ => return None,
    })
}

/// La classe d'une cause publiée (`extract_event_causes` : domaine, valeur
/// servie). S1AP et NGAP : `cause_category=…,cause_value=n`, sinon APER ;
/// NAS : le numéro, éventuellement préfixé `cause=`.
pub fn classify(domain: &str, value: &str) -> Option<ReleaseClass> {
    match domain {
        "NGAP" | "S1AP" => {
            let (choice, index) = crate::session_filters::ran_cause(domain, value)?;
            lookup(domain, choice_category(choice)?, u16::from(index))
        }
        "5GSM" | "5GMM" | "ESM" => {
            let number = value.trim();
            let number = number.strip_prefix("cause=").unwrap_or(number);
            lookup(domain, "cause", number.trim().parse().ok()?)
        }
        _ => None,
    }
}

/// La table servie par `/kpi/catalog` (`release_classes`).
pub fn table_json() -> Value {
    let rows: Vec<Value> = RELEASE_CAUSE_TABLE
        .iter()
        .map(|row| {
            json!({
                "domain": row.domain,
                "category": row.category,
                "value": row.value,
                "name": row.name,
                "class": row.class.label(),
            })
        })
        .collect();
    json!({
        "classes": ReleaseClass::ALL.iter().map(|class| class.label()).collect::<Vec<_>>(),
        "drop_rate": "abnormal_radio + abnormal_core / (normal + abnormal_radio + abnormal_core) ; mobility, reject, administrative, no_answer and unclassified causes excluded",
        "unclassified": "a cause absent from this table has no class and is excluded from every drop rate",
        "extra": [{"domain": "SIP", "category": "status", "range": "500-599", "class": "abnormal_core"}],
        "not_decoded": [{"code": "REL_VOX_ABN_RADIO", "rule": "BYE after RTP loss", "reason": "RTP loss not decoded"}],
        "rows": rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2.44.0 — chaque cause de la table (REL-001 à REL-015) donne sa classe
    /// exacte, par la valeur publiée par les décodeurs (`cause_category` /
    /// `cause_value` NGAP et S1AP, numéro NAS) ; une cause hors table n'a
    /// pas de classe.
    #[test]
    fn every_release_cause_of_the_table_has_its_exact_class_2_44_0() {
        let expected: &[(&str, &str, u16, ReleaseClass)] = &[
            ("S1AP", "radio_network", 20, Normal),
            ("S1AP", "nas", 0, Normal),
            ("S1AP", "nas", 2, Normal),
            ("S1AP", "radio_network", 2, Mobility),
            ("S1AP", "radio_network", 35, Mobility),
            ("S1AP", "radio_network", 33, Mobility),
            ("S1AP", "radio_network", 34, Mobility),
            ("S1AP", "radio_network", 28, Mobility),
            ("S1AP", "radio_network", 23, Mobility),
            ("S1AP", "radio_network", 21, AbnormalRadio),
            ("S1AP", "radio_network", 26, AbnormalRadio),
            ("S1AP", "radio_network", 25, AbnormalRadio),
            ("S1AP", "radio_network", 3, AbnormalRadio),
            ("S1AP", "radio_network", 0, AbnormalRadio),
            ("S1AP", "transport", 0, AbnormalCore),
            ("S1AP", "nas", 1, AbnormalCore),
            ("S1AP", "misc", 0, AbnormalCore),
            ("S1AP", "misc", 1, AbnormalCore),
            ("S1AP", "misc", 2, AbnormalCore),
            ("S1AP", "misc", 3, Administrative),
            ("ESM", "cause", 36, Normal),
            ("ESM", "cause", 26, AbnormalCore),
            ("ESM", "cause", 38, AbnormalCore),
            ("NGAP", "radio_network", 20, Normal),
            ("NGAP", "nas", 0, Normal),
            ("NGAP", "nas", 2, Normal),
            ("NGAP", "radio_network", 2, Mobility),
            ("NGAP", "radio_network", 33, Mobility),
            ("NGAP", "radio_network", 31, Mobility),
            ("NGAP", "radio_network", 32, Mobility),
            ("NGAP", "radio_network", 41, Mobility),
            ("NGAP", "radio_network", 35, Mobility),
            ("NGAP", "radio_network", 36, Mobility),
            ("NGAP", "radio_network", 21, AbnormalRadio),
            ("NGAP", "radio_network", 24, AbnormalRadio),
            ("NGAP", "radio_network", 22, AbnormalRadio),
            ("NGAP", "radio_network", 3, AbnormalRadio),
            ("NGAP", "radio_network", 40, AbnormalRadio),
            ("NGAP", "radio_network", 0, AbnormalRadio),
            ("NGAP", "radio_network", 4, AbnormalCore),
            ("NGAP", "radio_network", 39, AbnormalCore),
            ("NGAP", "radio_network", 42, AbnormalCore),
            ("NGAP", "nas", 1, AbnormalCore),
            ("NGAP", "misc", 0, AbnormalCore),
            ("NGAP", "misc", 2, AbnormalCore),
            ("NGAP", "misc", 3, Administrative),
            ("5GSM", "cause", 36, Normal),
            ("5GSM", "cause", 39, Normal),
            ("5GSM", "cause", 26, AbnormalCore),
            ("5GSM", "cause", 67, AbnormalCore),
            ("5GSM", "cause", 69, AbnormalCore),
            ("5GSM", "cause", 27, Reject),
            ("5GSM", "cause", 29, Reject),
            ("5GSM", "cause", 33, Reject),
            ("5GMM", "cause", 22, AbnormalCore),
            ("5GMM", "cause", 7, Reject),
            ("5GMM", "cause", 11, Reject),
            ("5GMM", "cause", 12, Reject),
            ("5GMM", "cause", 62, Reject),
            ("SIP", "status", 487, Normal),
            ("SIP", "status", 486, Normal),
            ("SIP", "status", 480, NoAnswer),
            ("SIP", "status", 408, AbnormalCore),
            ("SIP", "q850", 16, Normal),
            ("SIP", "q850", 31, Normal),
            ("SIP", "q850", 17, Normal),
            ("SIP", "q850", 18, NoAnswer),
            ("SIP", "q850", 19, NoAnswer),
            ("SIP", "q850", 38, AbnormalCore),
            ("SIP", "q850", 41, AbnormalCore),
            ("SIP", "q850", 102, AbnormalCore),
        ];
        assert_eq!(
            expected.len(),
            RELEASE_CAUSE_TABLE.len(),
            "une attente par ligne"
        );
        for (domain, category, value, class) in expected {
            assert_eq!(
                lookup(domain, category, *value),
                Some(*class),
                "{domain} {category} {value}"
            );
            // Par la valeur publiée, comme dans le registre.
            let published = match *category {
                "cause" => value.to_string(),
                "status" | "q850" => continue,
                _ => format!("cause_category={category},cause_value={value}"),
            };
            assert_eq!(
                classify(domain, &published),
                Some(*class),
                "{domain} {published}"
            );
        }
        assert_eq!(classify("5GSM", "cause=26"), Some(AbnormalCore));
        for status in [500, 503, 599] {
            assert_eq!(
                lookup("SIP", "status", status),
                Some(AbnormalCore),
                "{status}"
            );
        }
        // Hors table : pas de classe, jamais « anormale » par défaut.
        for (domain, value) in [
            ("NGAP", "cause_category=radio_network,cause_value=5"),
            ("NGAP", "cause_category=misc,cause_value=1"),
            ("NGAP", "cause_category=protocol,cause_value=0"),
            ("S1AP", "cause_category=radio_network,cause_value=4"),
            ("5GSM", "28"),
            ("5GMM", "3"),
            ("PFCP", "cause=1"),
            ("NGAP", "illisible"),
        ] {
            assert_eq!(classify(domain, value), None, "{domain} {value}");
        }
        assert_eq!(lookup("SIP", "status", 600), None);
        // Taux de coupure : anormales / (normales + anormales).
        let in_rate: Vec<_> = ReleaseClass::ALL
            .iter()
            .filter(|class| class.counts_in_drop_rate())
            .map(|class| class.label())
            .collect();
        assert_eq!(in_rate, vec!["normal", "abnormal_radio", "abnormal_core"]);
        let table = table_json();
        assert_eq!(
            table["rows"].as_array().unwrap().len(),
            RELEASE_CAUSE_TABLE.len()
        );
    }
}
