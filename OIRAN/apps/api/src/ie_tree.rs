//! 2.29.0 (cœur OIRAN-POLARIS #13 7389177513 ; audit CLAUDE1 7389254075) —
//! arbre d'IE lisible, construit **au moment de servir** : les call flows
//! déjà publiés en profitent aussi, sans changer `event-schema` ni
//! `callflow-schema`. La logique interne (pseudonymes, jetons, corrélation)
//! continue de lire l'arbre d'origine.

use serde_json::{json, Value};

/// L'arbre servi d'un event : (A1) `fields` par IE `clé=valeur,…`, (A2)
/// énumérés étiquetés, (A3) horodatage NTP en UTC, (A4) identifiants de
/// session sous un seul nœud.
pub(crate) fn structured_tree(tree: &Value) -> Value {
    let Some(items) = tree.as_array() else {
        return tree.clone();
    };
    // Déjà structuré (un nœud `session_identifiers` regroupé) : inchangé.
    if items
        .iter()
        .any(|item| item["name"] == "session_identifiers" && item["fields"].is_array())
    {
        return tree.clone();
    }
    let mut out = Vec::with_capacity(items.len());
    let mut identifiers = Vec::new();
    for item in items {
        if item.get("source").and_then(Value::as_str) == Some("session_identifiers") {
            identifiers.push(json!({"name": item["name"], "value": item["value"]}));
            continue;
        }
        let mut item = item.clone();
        if item.get("fields").is_none() {
            if let Some(fields) = item
                .get("value")
                .and_then(Value::as_str)
                .and_then(parse_fields)
            {
                item["fields"] = Value::Array(fields);
            }
        }
        out.push(item);
    }
    if !identifiers.is_empty() {
        out.push(json!({
            "name": "session_identifiers",
            "source": "session_identifiers",
            "fields": identifiers,
        }));
    }
    Value::Array(out)
}

/// `clé=valeur,clé=valeur` en champs. Un segment sans `=` est la suite de la
/// valeur précédente (une virgule dans une valeur). Sans aucun `=` : `None`.
fn parse_fields(text: &str) -> Option<Vec<Value>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in text.split(',') {
        match part.split_once('=') {
            Some((name, value)) if !name.trim().is_empty() => {
                pairs.push((name.trim().to_owned(), value.trim().to_owned()));
            }
            _ => match pairs.last_mut() {
                Some((_, value)) => {
                    value.push(',');
                    value.push_str(part);
                }
                None => return None,
            },
        }
    }
    if pairs.is_empty() {
        return None;
    }
    Some(
        pairs
            .into_iter()
            .map(|(name, value)| {
                let mut field = json!({"name": name, "value": value});
                if let Some(label) = label_for(&name, &value) {
                    field["label"] = Value::String(label);
                }
                field
            })
            .collect(),
    )
}

/// TS 38.413 §9.3.1.111 `RRCEstablishmentCause` (valeurs de la racine).
const RRC_ESTABLISHMENT_CAUSE: [&str; 10] = [
    "emergency",
    "highPriorityAccess",
    "mt-Access",
    "mo-Signalling",
    "mo-Data",
    "mo-VoiceCall",
    "mo-VideoCall",
    "mo-SMS",
    "mps-PriorityAccess",
    "mcs-PriorityAccess",
];

/// (A2) énumérés étiquetés, (A3) horodatage NTP. Hors table : `None`.
fn label_for(name: &str, value: &str) -> Option<String> {
    match name {
        "rrc_establishment_cause" => {
            let index = value.parse::<usize>().ok()?;
            RRC_ESTABLISHMENT_CAUSE
                .get(index)
                .map(|label| format!("{value} ({label})"))
        }
        // TS 38.413 §9.3.1.76 `UEContextRequest` ::= ENUMERATED { requested, ... }.
        "ue_context_request" => (value == "0").then(|| "requested".to_owned()),
        "location_timestamp" => ntp_seconds_to_utc(value),
        _ => None,
    }
}

/// TS 38.413 `TimeStamp` : 4 octets, secondes NTP (époque 1900, RFC 5905).
fn ntp_seconds_to_utc(value: &str) -> Option<String> {
    let seconds = value.parse::<u64>().ok()?;
    let unix = seconds.checked_sub(2_208_988_800)?;
    let (days, rest) = (unix / 86_400, unix % 86_400);
    // Date civile depuis un nombre de jours (H. Hinnant, « days_from_civil » inverse).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    ))
}

/// Preuve 2.30.0 sur 2.29.2 (cœur #13 7395857817 §4, CLAUDE1 7395953741) —
/// bouchon : aucun rattachement du NAS enfant.
#[allow(dead_code)]
pub(crate) fn attach_nas_children(events: &mut [Value]) {
    let _ = events;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sadok_initial_ue_message() -> Value {
        json!([
            {"id": 85, "name": "RAN-UE-NGAP-ID", "length": 2, "value": "ran_ue_ngap_id=1", "status": "Decoded"},
            {"id": 121, "name": "UserLocationInformation", "length": 21,
             "value": "plmn=00101,nr_cell_id=0x000000010,tac=0x000001,location_timestamp=4005292121",
             "status": "Decoded"},
            {"id": 90, "name": "RRCEstablishmentCause", "length": 1, "value": "rrc_establishment_cause=3", "status": "Decoded"},
            {"id": 112, "name": "UEContextRequest", "length": 1, "value": "ue_context_request=0", "status": "Decoded"},
            {"id": 38, "name": "NAS-PDU", "length": 74, "value": "nas_protected=false", "status": "Decoded"},
            {"name": "ran_ue_ngap_id", "value": "1", "source": "session_identifiers"},
            {"name": "plmn", "value": "00101", "source": "session_identifiers"},
            {"name": "nr_cell_id", "value": "0x000000010", "source": "session_identifiers"}
        ])
    }

    fn ie<'a>(tree: &'a Value, name: &str) -> &'a Value {
        tree.as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("IE {name} absent"))
    }

    fn field<'a>(item: &'a Value, name: &str) -> &'a Value {
        item["fields"]
            .as_array()
            .unwrap_or_else(|| panic!("pas de fields sur {}", item["name"]))
            .iter()
            .find(|field| field["name"] == name)
            .unwrap_or_else(|| panic!("champ {name} absent"))
    }

    /// A1 — chaque IE `clé=valeur,…` porte ses champs ; la chaîne reste.
    #[test]
    fn every_key_value_ie_gets_structured_fields_2_29_0() {
        let tree = structured_tree(&sadok_initial_ue_message());
        let uli = ie(&tree, "UserLocationInformation");
        assert_eq!(
            uli["value"],
            "plmn=00101,nr_cell_id=0x000000010,tac=0x000001,location_timestamp=4005292121"
        );
        assert_eq!(uli["fields"].as_array().unwrap().len(), 4);
        assert_eq!(field(uli, "nr_cell_id")["value"], "0x000000010");
        assert_eq!(field(uli, "tac")["value"], "0x000001");
        // Une virgule dans une valeur reste dans cette valeur.
        let odd = structured_tree(&json!([{"name": "X", "value": "path=/a?b=1,c,d=2"}]));
        let odd = ie(&odd, "X");
        assert_eq!(field(odd, "path")["value"], "/a?b=1,c");
        assert_eq!(field(odd, "d")["value"], "2");
        // Une valeur sans `=` n'a pas de champs inventés.
        let plain = structured_tree(&json!([{"name": "Y", "value": "opaque"}]));
        assert!(ie(&plain, "Y").get("fields").is_none());
    }

    /// A2 et A3 — énumérés étiquetés, horodatage NTP en UTC ; la brute reste.
    #[test]
    fn enums_and_ntp_timestamp_are_labelled_with_the_raw_kept_2_29_0() {
        let tree = structured_tree(&sadok_initial_ue_message());
        let cause = field(
            ie(&tree, "RRCEstablishmentCause"),
            "rrc_establishment_cause",
        );
        assert_eq!(cause["value"], "3");
        assert_eq!(cause["label"], "3 (mo-Signalling)");
        let request = field(ie(&tree, "UEContextRequest"), "ue_context_request");
        assert_eq!(request["value"], "0");
        assert_eq!(request["label"], "requested");
        let stamp = field(ie(&tree, "UserLocationInformation"), "location_timestamp");
        assert_eq!(stamp["value"], "4005292121");
        assert_eq!(stamp["label"], "2026-12-03T13:08:41Z");
        // Hors table : pas d'étiquette inventée.
        let unknown =
            structured_tree(&json!([{"name": "R", "value": "rrc_establishment_cause=42"}]));
        assert!(field(ie(&unknown, "R"), "rrc_establishment_cause")
            .get("label")
            .is_none());
    }

    /// A4 — les identifiants de session ne sont plus à plat sous les IE :
    /// un seul nœud `session_identifiers` les regroupe.
    #[test]
    fn session_identifiers_are_grouped_under_one_node_2_29_0() {
        let tree = structured_tree(&sadok_initial_ue_message());
        let items = tree.as_array().unwrap();
        let grouped = items
            .iter()
            .filter(|item| item["source"] == "session_identifiers")
            .collect::<Vec<_>>();
        assert_eq!(grouped.len(), 1, "un seul nœud");
        assert_eq!(grouped[0]["name"], "session_identifiers");
        assert_eq!(
            grouped[0]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| field["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["ran_ue_ngap_id", "plmn", "nr_cell_id"]
        );
        assert!(items
            .iter()
            .all(|item| item["name"] != "ran_ue_ngap_id" && item["name"] != "plmn"));
        assert_eq!(items.len(), 6);
    }

    /// 2.30.0 (§4) — ni valeur ni empreinte d'un IE d'authentification, dans
    /// toute sortie qui passe par l'arbre lisible (réponses et Live Trace).
    #[test]
    fn authentication_ies_lose_value_and_fingerprint_2_30_0() {
        let tree = structured_tree(&json!([
            {"id": 33, "name": "RAND", "length": 16, "value": null, "raw_sha256": "aa", "status": "Decoded"},
            {"id": 32, "name": "AUTN", "length": 16, "raw_sha256": "bb", "status": "Decoded"},
            {"id": 45, "name": "Authentication response parameter", "length": 16, "raw_sha256": "cc"},
            {"id": 48, "name": "Authentication failure parameter", "length": 14, "raw_sha256": "dd"},
            {"id": 120, "name": "EAP message", "length": 40, "value": "x", "raw_sha256": "ee"},
            {"id": 37, "name": "DNN", "length": 9, "value": "internet", "raw_sha256": "ff"}
        ]));
        let items = tree.as_array().unwrap();
        for item in &items[..5] {
            assert!(item.get("raw_sha256").is_none(), "{}", item["name"]);
            assert!(item.get("value").is_none(), "{}", item["name"]);
            assert_eq!(item["length"].as_u64().is_some(), true);
        }
        assert_eq!(items[5]["raw_sha256"], "ff");
        assert_eq!(items[5]["value"], "internet");
    }

    /// 2.30.0 (A7) — le NAS enfant se lit sous l'IE NAS-PDU de son NGAP, et
    /// la garde d'empreinte vaut aussi pour lui.
    #[test]
    fn nas_child_is_attached_under_the_ngap_nas_pdu_2_30_0() {
        let mut events = vec![
            json!({"event_id": "p", "protocol": "NGAP", "message_name": "DownlinkNASTransport",
                   "capture_id": "c1", "packet_references": [{"packet_number": 4}],
                   "decoded_ie_tree": [
                       {"id": 38, "name": "NAS-PDU", "value": "nas_protected=false"}]}),
            json!({"event_id": "n", "protocol": "NAS-5GMM", "message_name": "Authentication Request",
                   "capture_id": "c1", "packet_references": [{"packet_number": 4}],
                   "decoded_ie_tree": [
                       {"id": 33, "name": "RAND", "length": 16, "raw_sha256": "aa"},
                       {"name": "ABBA", "value": "0000"},
                       {"name": "Payload container", "length": 12, "raw_sha256": "ee"},
                       {"name": "ran_ue_ngap_id", "value": "1", "source": "session_identifiers"}]}),
            json!({"event_id": "o", "protocol": "NGAP", "message_name": "Other",
                   "capture_id": "c1", "packet_references": [{"packet_number": 5}],
                   "decoded_ie_tree": [{"id": 38, "name": "NAS-PDU", "value": "nas_protected=true"}]}),
        ];
        attach_nas_children(&mut events);
        let tree = structured_tree(&events[0]["decoded_ie_tree"]);
        let nas = &tree.as_array().unwrap()[0];
        let fields = nas["fields"].as_array().expect("champs du NAS-PDU");
        let names = fields
            .iter()
            .map(|field| field["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "nas_protected",
                "NAS message",
                "RAND",
                "ABBA",
                "Payload container"
            ]
        );
        assert_eq!(fields[1]["value"], "Authentication Request");
        // Relecture CLAUDE1 7390693585 : « masqué » pour un secret seulement,
        // « non décodé » pour une IE sans valeur ordinaire.
        assert_eq!(fields[2]["value"], "masqué");
        assert_eq!(fields[4]["value"], "non décodé");
        assert!(!tree.to_string().contains("raw_sha256"));
        assert!(nas.get("nas").is_none());
        // L'enfant rattaché est marqué : le web peut masquer sa ligne
        // (cœur 7391000174, « NAS rattaché »).
        assert_eq!(events[1]["nested_in"], "p");
        assert!(events[0].get("nested_in").is_none());
        assert!(events[2].get("nested_in").is_none());
        // Un autre paquet n'est pas touché.
        let other = structured_tree(&events[2]["decoded_ie_tree"]);
        assert_eq!(other[0]["fields"].as_array().unwrap().len(), 1);
    }

    /// 2.30.0 (relecture CLAUDE1 7390749737) — events déjà publiés : un
    /// « Unparsed … body » (par exemple d'une Authentication Response, avec
    /// RES* ou l'EAP) ne sort jamais avec son empreinte.
    #[test]
    fn unparsed_bodies_never_carry_their_fingerprint_2_30_0() {
        let tree = structured_tree(&json!([
            {"name": "Unparsed 5GMM body", "length": 22, "raw_sha256": "aa", "status": "Unsupported"},
            {"name": "DNN", "length": 9, "value": "internet", "raw_sha256": "ff"}
        ]));
        assert!(tree[0].get("raw_sha256").is_none());
        assert_eq!(tree[0]["length"], 22);
        assert_eq!(tree[1]["raw_sha256"], "ff");
    }

    /// 2.30.0 (relecture CLAUDE1 7391136192 / 7391184404) — événements déjà
    /// stockés avec `nas_protected=false` (quartet de réserve lu avant
    /// decoder-ngap 0.6.7) : si le NAS rattaché porte le MAC, émis par
    /// decoder-nas pour tout security header type non nul, le NAS-PDU sert
    /// `nas_protected=true`. Sans MAC, la valeur reste telle quelle.
    #[test]
    fn stored_nas_protected_is_read_from_the_attached_child_2_30_0() {
        let parent = |id: &str, packet: u64| {
            json!({"event_id": id, "protocol": "NGAP", "message_name": "UplinkNASTransport",
                   "capture_id": "c1", "packet_references": [{"packet_number": packet}],
                   "decoded_ie_tree": [
                       {"id": 38, "name": "NAS-PDU", "value": "nas_protected=false,pseudonym=psn-1"}]})
        };
        let child = |id: &str, packet: u64, mac: bool| {
            let mut tree = vec![json!({"name": "Security header type", "value": "2"})];
            if mac {
                tree.push(json!({"name": "NAS message authentication code", "length": 4}));
            }
            json!({"event_id": id, "protocol": "NAS-5GMM", "message_name": "NAS chiffré",
                   "capture_id": "c1", "packet_references": [{"packet_number": packet}],
                   "decoded_ie_tree": tree})
        };
        let mut events = vec![
            parent("p1", 7),
            child("n1", 7, true),
            parent("p2", 8),
            child("n2", 8, false),
        ];
        attach_nas_children(&mut events);
        assert_eq!(
            events[0]["decoded_ie_tree"][0]["value"],
            "nas_protected=true,pseudonym=psn-1"
        );
        assert_eq!(
            events[2]["decoded_ie_tree"][0]["value"],
            "nas_protected=false,pseudonym=psn-1"
        );
    }
}
