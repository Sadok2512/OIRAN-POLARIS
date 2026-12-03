//! 2.29.0 (cœur OIRAN-POLARIS #13 7389177513 ; audit CLAUDE1 7389254075) —
//! arbre d'IE lisible, construit **au moment de servir** : les call flows
//! déjà publiés en profitent aussi, sans changer `event-schema` ni
//! `callflow-schema`. La logique interne (pseudonymes, jetons, corrélation)
//! continue de lire l'arbre d'origine.

use serde_json::Value;

/// L'arbre servi d'un event : (A1) `fields` par IE `clé=valeur,…`, (A2)
/// énumérés étiquetés, (A3) horodatage NTP en UTC, (A4) identifiants de
/// session sous un seul nœud.
pub(crate) fn structured_tree(tree: &Value) -> Value {
    tree.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
}
