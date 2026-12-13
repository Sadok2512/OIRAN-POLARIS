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
        // 2.57.0 — même déjà structuré, un IE S6a de clé ne sort pas avec sa
        // valeur ni son empreinte.
        let mut tree = tree.clone();
        for item in tree.as_array_mut().into_iter().flatten() {
            if is_s6a_key_ie(item) {
                if let Some(map) = item.as_object_mut() {
                    map.remove("value");
                    map.remove("raw_sha256");
                    map.remove("fields");
                }
            }
        }
        return tree;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut identifiers = Vec::new();
    for item in items {
        if item.get("source").and_then(Value::as_str) == Some("session_identifiers") {
            identifiers.push(json!({"name": item["name"], "value": item["value"]}));
            continue;
        }
        let mut item = item.clone();
        // 2.57.0 (CLAUDE1 OIRAN-POLARIS #14 7445887787) — S6a déjà publié par
        // `decoder-diameter` avant 0.3.1 : ni valeur ni empreinte pour les
        // AVP de clé et pour les groupes qui les contiennent.
        if is_s6a_key_ie(&item) {
            if let Some(map) = item.as_object_mut() {
                map.remove("value");
                map.remove("raw_sha256");
                map.remove("fields");
            }
            out.push(item);
            continue;
        }
        // 2.30.0 (relecture CLAUDE1 7390749737) — un corps non analysé (par
        // exemple d'une Authentication Reject ou Result déjà publiée, avec
        // l'EAP) ne sort jamais avec son empreinte.
        if item
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name.starts_with("Unparsed "))
        {
            if let Some(map) = item.as_object_mut() {
                map.remove("raw_sha256");
            }
        }
        // 2.30.0 (§4) — un IE d'authentification ne sort qu'avec son nom et
        // sa longueur : ni valeur, ni empreinte, ni champs.
        if item
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(withholds_fingerprint)
        {
            if let Some(map) = item.as_object_mut() {
                map.remove("value");
                map.remove("raw_sha256");
                map.remove("fields");
            }
            out.push(item);
            continue;
        }
        // 2.30.0 (A7) — NAS enfant rattaché : ses IE deviennent des champs du
        // NAS-PDU, après la garde d'empreinte ; la copie brute ne sort pas.
        let ie_name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(children) = item.as_object_mut().and_then(|map| map.remove("nas")) {
            let mut fields = item
                .get("value")
                .and_then(Value::as_str)
                .and_then(|text| parse_fields_for(&ie_name, text))
                .unwrap_or_default();
            for child in children.as_array().into_iter().flatten() {
                fields.push(json!({"name": "NAS message", "value": child["message_name"]}));
                let tree = structured_tree(&child["decoded_ie_tree"]);
                for ie in tree.as_array().into_iter().flatten() {
                    if ie["source"] == "session_identifiers" {
                        continue;
                    }
                    // « masqué » pour un secret retenu par la garde seulement ;
                    // sinon une IE sans valeur est « non décodé ».
                    let withheld = ie["name"].as_str().is_some_and(withholds_fingerprint);
                    let value = match ie.get("value") {
                        Some(Value::String(text)) => text.clone(),
                        _ if withheld => "masqué".to_owned(),
                        Some(Value::Null) | None => "non décodé".to_owned(),
                        Some(other) => other.to_string(),
                    };
                    fields.push(json!({"name": ie["name"], "value": value}));
                }
            }
            item["fields"] = Value::Array(fields);
        }
        if item.get("fields").is_none() {
            if let Some(fields) = item
                .get("value")
                .and_then(Value::as_str)
                .and_then(|text| parse_fields_for(&ie_name, text))
            {
                item["fields"] = Value::Array(fields);
            }
        }
        // 2.66.0 (décision C2, cœur 7569649162 §2) — une IE `Cause` NGAP ou
        // S1AP sort aussi avec son libellé 3GPP ; la valeur ne change pas.
        if ie_name == "Cause" {
            if let Some(value) = item.get("value").and_then(Value::as_str) {
                let domain = if value.contains("cause_aper=") { "S1AP" } else { "NGAP" };
                if let Some(label) = crate::enumerations::cause_label(domain, value) {
                    item["label"] = Value::String(label);
                }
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

/// 2.35.0 (cœur OIRAN-POLARIS #13 7396229645 S4 ; audit CLAUDE1 7396281383)
/// — AMBR NGAP (IE 110 et 130) d'un event décodé par `decoder-ngap` AVANT
/// 0.6.6 (`b8c714d`) : la valeur stockée est l'ancienne lecture brute,
/// réinterprétée exactement à la lecture
/// (`decoder_ngap::reinterpret_legacy_aggregate_bitrate`). Une IE déjà
/// structurée (`fields`) n'est jamais retouchée : un second passage ne
/// réinterprète pas une valeur déjà corrigée. Une IE de forme inattendue reste
/// telle quelle.
pub(crate) fn patch_legacy_ngap_ambr(
    decoder_name: Option<&str>,
    decoder_version: Option<&str>,
    tree: &mut Value,
) {
    if decoder_name != Some("decoder-ngap")
        || !decoder_version.is_some_and(|version| version_below(version, (0, 6, 6)))
    {
        return;
    }
    for ie in tree.as_array_mut().into_iter().flatten() {
        if !matches!(ie["id"].as_u64(), Some(110 | 130)) || ie.get("fields").is_some() {
            continue;
        }
        let Some(length) = ie["length"].as_u64().and_then(|length| u32::try_from(length).ok())
        else {
            continue;
        };
        let corrected = ie["value"]
            .as_str()
            .and_then(|value| decoder_ngap::reinterpret_legacy_aggregate_bitrate(length, value));
        if let Some(corrected) = corrected {
            ie["value"] = Value::String(corrected);
        }
    }
}

/// 2.38.3 (cœur OIRAN-POLARIS #13 7408162187 §2) — cause RRC S1AP d'un event
/// décodé par `decoder-s1ap` avant 0.3.3, réinterprétée à la lecture.
///
/// La valeur stockée vaut `octet >> 3`. Pour une valeur racine (bit
/// d'extension à 0, 4 bits de remplissage à 0), c'est l'index doublé : la
/// lecture rend `n / 2`. Une valeur d'extension a perdu ses bits d'index
/// (`n` = 16 pour toutes), et une valeur impaire n'est pas un encodage
/// valide : elles sortent sous `rrc_establishment_cause_legacy=n`, jamais
/// étiquetées. L'IE réinterprétée porte ses `fields` : un second passage
/// (ou `structured_tree`) ne la retouche pas.
pub(crate) fn patch_legacy_s1ap_rrc_cause(
    decoder_name: Option<&str>,
    decoder_version: Option<&str>,
    tree: &mut Value,
) {
    if decoder_name != Some("decoder-s1ap")
        || !decoder_version.is_some_and(|version| version_below(version, (0, 3, 3)))
    {
        return;
    }
    for ie in tree.as_array_mut().into_iter().flatten() {
        if ie["name"] != "RRC-Establishment-Cause" || ie.get("fields").is_some() {
            continue;
        }
        let Some(stored) = ie["value"]
            .as_str()
            .and_then(|value| value.strip_prefix("rrc_establishment_cause="))
            .and_then(|number| number.parse::<u8>().ok())
        else {
            continue;
        };
        let value = if stored < 16 && stored % 2 == 0 && stored / 2 <= 4 {
            format!("rrc_establishment_cause={}", stored / 2)
        } else {
            format!("rrc_establishment_cause_legacy={stored}")
        };
        let fields = parse_fields_for("RRC-Establishment-Cause", &value).unwrap_or_default();
        ie["value"] = Value::String(value);
        ie["fields"] = Value::Array(fields);
    }
}

/// 2.38.3 — toutes les relectures d'events publiés par un décodeur antérieur
/// à sa correction : AMBR NGAP (2.35.0) et cause RRC S1AP (2.38.3).
pub(crate) fn patch_legacy_trees(
    decoder_name: Option<&str>,
    decoder_version: Option<&str>,
    tree: &mut Value,
) {
    patch_legacy_ngap_ambr(decoder_name, decoder_version, tree);
    patch_legacy_s1ap_rrc_cause(decoder_name, decoder_version, tree);
    patch_legacy_s1ap_one_octet_ies(decoder_name, decoder_version, tree);
    patch_legacy_ngap_cause(decoder_name, decoder_version, tree);
}

/// 2.58.3 (Sadok OIRAN-POLARIS #14 7464719033 §4) — une `Cause` NGAP d'un
/// event `decoder-ngap` < 0.8.2 publiée `cause_aper=0x…` (transport,
/// protocol, misc) est servie décodée, comme le décodeur la publie depuis
/// 0.8.2 (`decoder_ngap::decode_cause_value`). Rien n'est réécrit sur
/// disque.
fn patch_legacy_ngap_cause(
    decoder_name: Option<&str>,
    decoder_version: Option<&str>,
    tree: &mut Value,
) {
    if decoder_name != Some("decoder-ngap")
        || !decoder_version.is_some_and(|version| version_below(version, (0, 8, 2)))
    {
        return;
    }
    for ie in tree.as_array_mut().into_iter().flatten() {
        if ie["name"] != "Cause" {
            continue;
        }
        let Some(corrected) = ie["value"].as_str().and_then(legacy_ngap_cause) else {
            continue;
        };
        ie["value"] = Value::String(corrected);
        if let Some(map) = ie.as_object_mut() {
            map.remove("fields");
        }
    }
}

/// `cause_aper=0xHH` → `cause_category=…,cause_value=N`.
pub(crate) fn legacy_ngap_cause(value: &str) -> Option<String> {
    let hex = value.strip_prefix("cause_aper=0x")?;
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
        .collect();
    decoder_ngap::decode_cause_value(&bytes?)
}

/// 2.38.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — autres valeurs S1AP d'un
/// event `decoder-s1ap` < 0.3.3 :
/// - `Cause` : la catégorie, lue `>> 5`, est recalculée depuis l'octet brut
///   `cause_aper` (`decoder_s1ap::s1ap_cause_category`), qui est stocké ;
/// - `RelativeMMECapacity` : `>> 5` d'un INTEGER (0..255), 5 bits perdus, sort
///   sous `relative_mme_capacity_legacy=n`, déclaré non récupérable.
fn patch_legacy_s1ap_one_octet_ies(
    decoder_name: Option<&str>,
    decoder_version: Option<&str>,
    tree: &mut Value,
) {
    if decoder_name != Some("decoder-s1ap")
        || !decoder_version.is_some_and(|version| version_below(version, (0, 3, 3)))
    {
        return;
    }
    for ie in tree.as_array_mut().into_iter().flatten() {
        let Some(value) = ie["value"].as_str() else {
            continue;
        };
        let corrected = if ie["name"] == "Cause" {
            legacy_s1ap_cause(value)
        } else if ie["name"] == "RelativeMMECapacity" {
            value
                .strip_prefix("relative_mme_capacity=")
                .map(|stored| format!("relative_mme_capacity_legacy={stored}"))
        } else {
            None
        };
        if let Some(corrected) = corrected {
            ie["value"] = Value::String(corrected);
            if let Some(map) = ie.as_object_mut() {
                map.remove("fields");
            }
        }
    }
}

/// `cause_category=…,cause_aper=0xHH…` → la catégorie de l'octet `HH`.
pub(crate) fn legacy_s1ap_cause(value: &str) -> Option<String> {
    let (_, rest) = value.split_once("cause_aper=0x")?;
    let first = u8::from_str_radix(rest.get(..2)?, 16).ok()?;
    let category = decoder_s1ap::s1ap_cause_category(first);
    Some(format!("cause_category={category},cause_aper=0x{rest}"))
}

/// 2.38.3 — l'arbre d'un event tel qu'il est servi : relu par
/// `patch_legacy_trees` si son décodeur est antérieur à une correction ;
/// sinon l'arbre stocké, sans copie. Catalogue, critères, colonnes et causes.
pub(crate) fn served_event_tree(
    event: &callflow_schema::CallFlowEvent,
) -> std::borrow::Cow<'_, Value> {
    // 2.38.8 (audit CLAUDE1 OIRAN-POLARIS #13 7413853596) — la copie n'a lieu
    // que si l'arbre porte au moins une IE qu'un correctif relit.
    // 2.67.54 (cœur OIRAN-POLARIS #14 7666147065, option A) — l'arbre est
    // tenu compact : il est relu (copie possédée) à chaque lecture, corrigé
    // seulement si son décodeur et ses IE l'exigent (même règle qu'avant).
    let mut tree = event.decoded_ie_tree.value();
    if !needs_legacy_patch(&event.decoder_name, &event.decoder_version)
        || !tree_has_reread_target(&event.decoder_name, &tree)
    {
        return std::borrow::Cow::Owned(tree);
    }
    patch_legacy_trees(
        Some(event.decoder_name.as_str()),
        Some(event.decoder_version.as_str()),
        &mut tree,
    );
    std::borrow::Cow::Owned(tree)
}

/// 2.38.8 (audit CLAUDE1 #13 7413853596) — l'arbre porte-t-il une IE de premier
/// niveau que `patch_legacy_trees` relit ? Balayage sans allocation, avec les
/// mêmes critères que les correctifs : AMBR NGAP (id 110 ou 130, sans
/// `fields`) ; S1AP `Cause`, `RRC-Establishment-Cause`, `RelativeMMECapacity`.
pub(crate) fn tree_has_reread_target(decoder_name: &str, tree: &Value) -> bool {
    let Some(items) = tree.as_array() else {
        return false;
    };
    match decoder_name {
        "decoder-ngap" => items.iter().any(|ie| {
            (matches!(ie["id"].as_u64(), Some(110 | 130)) && ie.get("fields").is_none())
                || (ie["name"] == "Cause"
                    && ie["value"]
                        .as_str()
                        .is_some_and(|value| value.starts_with("cause_aper=0x")))
        }),
        "decoder-s1ap" => items.iter().any(|ie| {
            matches!(
                ie["name"].as_str(),
                Some("Cause" | "RRC-Establishment-Cause" | "RelativeMMECapacity")
            )
        }),
        _ => false,
    }
}

/// 2.38.8 (audit CLAUDE1 #13 7413853596) — la valeur d'une IE telle qu'elle est
/// servie, pour l'index des causes : seule une `Cause` d'un event
/// `decoder-s1ap` < 0.3.3 est relue (catégorie recalculée depuis `cause_aper`,
/// comme `patch_legacy_s1ap_one_octet_ies`) ; sinon la valeur empruntée.
pub(crate) fn served_cause_value<'a>(
    reread: Option<(&str, &str)>,
    name: &str,
    value: &'a str,
) -> std::borrow::Cow<'a, str> {
    if let Some((decoder_name, decoder_version)) = reread {
        // 2.58.3 — la Cause NGAP d'un `decoder-ngap` < 0.8.2.
        if decoder_name == "decoder-ngap"
            && name == "Cause"
            && version_below(decoder_version, (0, 8, 2))
        {
            if let Some(corrected) = legacy_ngap_cause(value) {
                return std::borrow::Cow::Owned(corrected);
            }
        }
        if decoder_name == "decoder-s1ap"
            && name == "Cause"
            && version_below(decoder_version, (0, 3, 3))
        {
            if let Some(corrected) = legacy_s1ap_cause(value) {
                return std::borrow::Cow::Owned(corrected);
            }
        }
    }
    std::borrow::Cow::Borrowed(value)
}

/// 2.38.3 — l'event a-t-il besoin d'une relecture (`patch_legacy_trees`) ?
pub(crate) fn needs_legacy_patch(decoder_name: &str, decoder_version: &str) -> bool {
    match decoder_name {
        "decoder-ngap" => version_below(decoder_version, (0, 8, 2)),
        "decoder-s1ap" => version_below(decoder_version, (0, 3, 3)),
        _ => false,
    }
}

/// 2.35.0 (S4) — `version` < `floor`, en comparaison NUMÉRIQUE
/// `major.minor.patch` (`"0.6.10"` n'est pas avant `"0.6.6"`). Une version
/// illisible n'est jamais « avant » : rien n'est corrigé.
pub(crate) fn version_below(version: &str, floor: (u64, u64, u64)) -> bool {
    let mut parts = version.trim().split('.').map(|part| {
        part.split(|character: char| !character.is_ascii_digit())
            .next()
            .unwrap_or_default()
            .parse::<u64>()
    });
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch))) => (major, minor, patch) < floor,
        _ => false,
    }
}

/// `clé=valeur,clé=valeur` en champs. Un segment sans `=` est la suite de la
/// valeur précédente (une virgule dans une valeur). Sans aucun `=` : `None`.
pub(crate) fn parse_fields(text: &str) -> Option<Vec<Value>> {
    parse_fields_for("", text)
}

/// 2.38.2 — `parse_fields` avec le nom de l'IE qui porte la valeur : un
/// libellé dépend de la norme de l'IE (voir `label_for`).
pub(crate) fn parse_fields_for(ie_name: &str, text: &str) -> Option<Vec<Value>> {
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
                if let Some(label) = label_for(ie_name, &name, &value) {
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

/// TS 36.413 §9.2.1.3a `RRC-Establishment-Cause` : 5 valeurs racines, puis
/// les valeurs d'extension (index publié par `decoder-s1ap` 0.3.3).
const RRC_ESTABLISHMENT_CAUSE_S1AP: [&str; 8] = [
    "emergency",
    "highPriorityAccess",
    "mt-Access",
    "mo-Signalling",
    "mo-Data",
    "delay-TolerantAccess",
    "mo-VoiceCall",
    "mo-ExceptionData",
];

/// (A2) énumérés étiquetés, (A3) horodatage NTP. Hors table : `None`.
///
/// 2.38.3 (cœur OIRAN-POLARIS #13 7408162187 §2) — l'IE S1AP
/// `RRC-Establishment-Cause` prend la table TS 36.413 : son index est celui de
/// `decoder-s1ap` 0.3.3, ou celui que rend `patch_legacy_s1ap_rrc_cause` pour
/// un event plus ancien. Les autres (NGAP) prennent TS 38.413.
fn label_for(ie_name: &str, name: &str, value: &str) -> Option<String> {
    match name {
        "rrc_establishment_cause" if ie_name == "RRC-Establishment-Cause" => {
            let index = value.parse::<usize>().ok()?;
            RRC_ESTABLISHMENT_CAUSE_S1AP
                .get(index)
                .map(|label| format!("{value} ({label})"))
        }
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

/// 2.30.0 (A7, audit CLAUDE1 7390436282) — dans une liste d'events servie,
/// chaque NAS enfant (même capture, même paquet) est rattaché sous l'IE
/// `NAS-PDU` de son unique parent NGAP ou S1AP.
pub(crate) fn attach_nas_children(events: &mut [Value]) {
    let key = |event: &Value| {
        (
            event["capture_id"].as_str().map(str::to_owned),
            event["packet_references"][0]["packet_number"].as_u64(),
        )
    };
    let mut groups: std::collections::BTreeMap<_, Vec<usize>> = std::collections::BTreeMap::new();
    for (index, event) in events.iter().enumerate() {
        let (capture, packet) = key(event);
        if let (Some(capture), Some(packet)) = (capture, packet) {
            groups.entry((capture, packet)).or_default().push(index);
        }
    }
    for indexes in groups.values() {
        let protocol = |index: &usize| events[*index]["protocol"].as_str().unwrap_or_default();
        let parents = indexes
            .iter()
            .filter(|index| matches!(protocol(index), "NGAP" | "S1AP"))
            .copied()
            .collect::<Vec<_>>();
        // Un seul parent dans le paquet, sinon l'attache serait ambiguë.
        let [parent] = parents[..] else {
            continue;
        };
        // 2.30.0 (ANR1 7396615132, CLAUDE1 7396637551) — rattachement
        // idempotent : un enfant déjà rattaché (`nested_in`) ne l'est pas une
        // seconde fois, sinon réassainir une réponse reconstruirait le NAS-PDU
        // à partir de l'enfant déjà assaini.
        if indexes
            .iter()
            .any(|index| events[*index].get("nested_in").is_some())
        {
            continue;
        }
        let child_indexes = indexes
            .iter()
            .filter(|index| protocol(index).starts_with("NAS"))
            .copied()
            .collect::<Vec<_>>();
        // 2.30.0 (relecture CLAUDE1 7391136192) — decoder-nas émet le MAC pour
        // tout security header type non nul : c'est la preuve de protection
        // pour les NAS-PDU stockés avant decoder-ngap 0.6.7.
        let child_protected = child_indexes.iter().any(|index| {
            events[*index]["decoded_ie_tree"]
                .as_array()
                .is_some_and(|tree| {
                    tree.iter()
                        .any(|ie| ie["name"] == "NAS message authentication code")
                })
        });
        let children = child_indexes
            .iter()
            .map(|index| {
                json!({
                    "message_name": events[*index]["message_name"],
                    "decoded_ie_tree": events[*index]["decoded_ie_tree"],
                })
            })
            .collect::<Vec<_>>();
        if children.is_empty() {
            continue;
        }
        let parent_id = events[parent]["event_id"].clone();
        let attached = if let Some(nas) = events[parent]["decoded_ie_tree"]
            .as_array_mut()
            .and_then(|tree| tree.iter_mut().find(|ie| ie["name"] == "NAS-PDU"))
        {
            nas["nas"] = Value::Array(children);
            if child_protected {
                if let Some(value) = nas["value"].as_str() {
                    if let Some(rest) = value.strip_prefix("nas_protected=false") {
                        nas["value"] = Value::String(format!("nas_protected=true{rest}"));
                    }
                }
            }
            true
        } else {
            false
        };
        // 2.30.0 (cœur 7391000174, « NAS rattaché ») — l'enfant rattaché est
        // marqué : le web masque sa ligne par défaut. Rien n'est retiré de la
        // liste, ce qui garde la pagination et les totaux du call flow.
        if attached {
            for index in child_indexes {
                events[index]["nested_in"] = parent_id.clone();
            }
        }
    }
}

/// 2.57.0 (CLAUDE1 OIRAN-POLARIS #14 7445887787) — un IE S6a publié par
/// `decoder-diameter` (TS 29.272, vendeur 10415) qui porte une clé, ou un
/// groupe qui en contient une. Jusqu'à 0.3.0, chaque AVP sortait avec le
/// SHA-256 de sa valeur : RAND (1447), XRES (1448), AUTN (1449), KASME (1450),
/// Kc (1453), SRES (1454), CK (625), IK (626), sous le nom « Unknown AVP », et
/// les groupes Authentication-Info (1413) et E-UTRAN / UTRAN / GERAN-Vector
/// (1414 à 1416), dont les octets contiennent ces clés. Le nom borne la règle
/// au Diameter.
fn is_s6a_key_ie(item: &Value) -> bool {
    let Some(id) = item.get("id").and_then(Value::as_u64) else {
        return false;
    };
    match item.get("name").and_then(Value::as_str).unwrap_or("") {
        "Unknown AVP" | "key_material_withheld" => {
            matches!(id, 625 | 626 | 1447 | 1448 | 1449 | 1450 | 1453 | 1454)
        }
        "Authentication-Info" => id == 1413,
        "E-UTRAN-Vector" => id == 1414,
        "UTRAN-Vector" => id == 1415,
        "GERAN-Vector" => id == 1416,
        _ => false,
    }
}

/// 2.30.0 (audit CLAUDE1 7390436282 §4) — IE dont ni la valeur ni
/// l'empreinte (`raw_sha256`) ne sortent : vecteurs et réponses
/// d'authentification, EAP.
pub(crate) fn withholds_fingerprint(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rand"
            | "autn"
            | "authentication response parameter"
            | "authentication failure parameter"
            | "eap message"
            | "eap"
    ) || crate::decoded_view::guard_trips(name, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2.57.0 (CLAUDE1 OIRAN-POLARIS #14 7445887787) — une AIA S6a stockée
    /// sous l'ancienne forme (`decoder-diameter` 0.2.9 : chaque AVP avec son
    /// SHA-256) ne sert ni valeur ni empreinte de clé ou de groupe porteur ;
    /// les autres IE, ou un « Unknown AVP » hors liste, gardent leur
    /// empreinte. Empreintes fabriquées.
    #[test]
    fn stored_s6a_aia_serves_no_key_fingerprint_2_57_0() {
        let tree = json!([
            {"id": 263, "name": "Session-Id", "length": 12, "value": "session_id=x", "raw_sha256": "s0"},
            {"id": 1413, "name": "Authentication-Info", "length": 100, "value": "authentication_info_children=1", "raw_sha256": "a1"},
            {"id": 1414, "name": "E-UTRAN-Vector", "length": 92, "raw_sha256": "a2"},
            {"id": 1447, "name": "Unknown AVP", "length": 16, "raw_sha256": "a3"},
            {"id": 1448, "name": "Unknown AVP", "length": 8, "raw_sha256": "a4"},
            {"id": 1449, "name": "Unknown AVP", "length": 16, "raw_sha256": "a5"},
            {"id": 1450, "name": "Unknown AVP", "length": 32, "raw_sha256": "a6"},
            {"id": 1416, "name": "GERAN-Vector", "length": 40, "raw_sha256": "a7"},
            {"id": 1454, "name": "Unknown AVP", "length": 4, "raw_sha256": "a8"},
            {"id": 1453, "name": "Unknown AVP", "length": 8, "raw_sha256": "a9"},
            {"id": 1500, "name": "Unknown AVP", "length": 4, "raw_sha256": "b0"}
        ]);
        let served = structured_tree(&tree);
        let text = served.to_string();
        for fingerprint in ["a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"] {
            assert!(
                !text.contains(&format!("\"{fingerprint}\"")),
                "{fingerprint}"
            );
        }
        assert!(!text.contains("authentication_info_children"));
        assert!(text.contains("\"s0\"") && text.contains("\"b0\""));
        assert_eq!(
            served.as_array().unwrap().len(),
            11,
            "chaque IE reste listé"
        );
    }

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

    /// 2.35.0 (S4, audit CLAUDE1 7396281383) — l'AMBR d'un event NGAP
    /// décodé avant 0.6.6 est corrigé ; en 0.6.6 et après (0.6.10 compris),
    /// inchangé ; une IE malformée, un autre décodeur ou une IE déjà
    /// structurée : inchangés.
    #[test]
    fn legacy_ngap_ambr_is_reinterpreted_before_0_6_6_only_2_35_0() {
        let legacy = || {
            json!([
                {"id": 110, "name": "UEAggregateMaximumBitRate", "length": 8,
                 "value": "downlink_bps=135265728,uplink_bps=537918912", "status": "DECODED"},
                {"id": 130, "name": "PDUSessionAggregateMaximumBitRate", "length": 9,
                 "value": "downlink_bps=1,uplink_bps=1", "status": "DECODED"},
                {"id": 38, "name": "NAS-PDU", "length": 8,
                 "value": "downlink_bps=135265728,uplink_bps=537918912"}
            ])
        };
        let mut tree = legacy();
        patch_legacy_ngap_ambr(Some("decoder-ngap"), Some("0.6.5"), &mut tree);
        assert_eq!(tree[0]["value"], "downlink_bps=1048000,uplink_bps=1048000");
        // Longueur 9 : le helper rend None, la valeur reste.
        assert_eq!(tree[1]["value"], "downlink_bps=1,uplink_bps=1");
        // Une autre IE n'est jamais touchée.
        assert_eq!(tree[2]["value"], legacy()[2]["value"]);
        for (name, version) in [
            (Some("decoder-ngap"), Some("0.6.6")),
            (Some("decoder-ngap"), Some("0.6.10")),
            (Some("decoder-ngap"), Some("1.0.0")),
            (Some("decoder-ngap"), Some("illisible")),
            (Some("decoder-ngap"), None),
            (Some("decoder-s1ap"), Some("0.6.5")),
            (None, Some("0.6.5")),
        ] {
            let mut tree = legacy();
            patch_legacy_ngap_ambr(name, version, &mut tree);
            assert_eq!(tree, legacy(), "{name:?} {version:?}");
        }
        // Déjà structurée : jamais réinterprétée une seconde fois.
        let mut once = legacy();
        patch_legacy_ngap_ambr(Some("decoder-ngap"), Some("0.6.5"), &mut once);
        let mut served = structured_tree(&once);
        let before = served.clone();
        patch_legacy_ngap_ambr(Some("decoder-ngap"), Some("0.6.5"), &mut served);
        assert_eq!(served, before);
        assert!(version_below("0.6.5", (0, 6, 6)));
        assert!(version_below("0.5.99", (0, 6, 6)));
        assert!(!version_below("0.6.10", (0, 6, 6)));
        assert!(!version_below("0.6.6", (0, 6, 6)));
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

    /// 2.38.3 (cœur #13 7408162187 §2) — `decoder-s1ap` < 0.3.3 publiait
    /// `octet >> 3` : l'index racine doublé. La lecture rend l'index et le
    /// libellé TS 36.413 ; une valeur d'extension, dont les bits d'index sont
    /// perdus, n'est jamais étiquetée (clé `rrc_establishment_cause_legacy`).
    #[test]
    fn legacy_s1ap_rrc_cause_is_reinterpreted_at_read_time_2_38_3() {
        let s1ap_ie = |value: &str| json!([{"id": 134, "name": "RRC-Establishment-Cause", "length": 1, "value": value, "status": "Decoded"}]);
        for (stored, served) in [
            ("rrc_establishment_cause=0", "rrc_establishment_cause=0"),
            ("rrc_establishment_cause=6", "rrc_establishment_cause=3"),
            ("rrc_establishment_cause=8", "rrc_establishment_cause=4"),
            (
                "rrc_establishment_cause=16",
                "rrc_establishment_cause_legacy=16",
            ),
            (
                "rrc_establishment_cause=7",
                "rrc_establishment_cause_legacy=7",
            ),
        ] {
            let mut tree = s1ap_ie(stored);
            patch_legacy_s1ap_rrc_cause(Some("decoder-s1ap"), Some("0.3.2"), &mut tree);
            assert_eq!(tree[0]["value"], served, "{stored}");
            assert!(
                tree[0]["fields"].is_array(),
                "the reinterpreted IE is structured: {stored}"
            );
            let mut again = tree.clone();
            patch_legacy_s1ap_rrc_cause(Some("decoder-s1ap"), Some("0.3.2"), &mut again);
            assert_eq!(
                again, tree,
                "a structured IE is never reinterpreted twice: {stored}"
            );
        }
        for (name, version) in [
            ("decoder-s1ap", "0.3.3"),
            ("decoder-s1ap", "0.10.0"),
            ("decoder-ngap", "0.3.2"),
        ] {
            let mut tree = s1ap_ie("rrc_establishment_cause=6");
            patch_legacy_s1ap_rrc_cause(Some(name), Some(version), &mut tree);
            assert_eq!(
                tree[0]["value"], "rrc_establishment_cause=6",
                "{name} {version}"
            );
        }
        let mut tree = s1ap_ie("rrc_establishment_cause=6");
        patch_legacy_s1ap_rrc_cause(Some("decoder-s1ap"), Some("0.3.2"), &mut tree);
        let served = structured_tree(&tree);
        assert_eq!(
            field(
                ie(&served, "RRC-Establishment-Cause"),
                "rrc_establishment_cause"
            )["label"],
            "3 (mo-Signalling)"
        );
        // Table S1AP, et non NGAP, au-delà de l'index 4.
        let extension = structured_tree(&s1ap_ie("rrc_establishment_cause=5"));
        assert_eq!(
            field(
                ie(&extension, "RRC-Establishment-Cause"),
                "rrc_establishment_cause"
            )["label"],
            "5 (delay-TolerantAccess)"
        );
        let legacy = structured_tree(&s1ap_ie("rrc_establishment_cause_legacy=16"));
        assert!(field(
            ie(&legacy, "RRC-Establishment-Cause"),
            "rrc_establishment_cause_legacy"
        )
        .get("label")
        .is_none());
    }

    /// 2.38.3 (CLAUDE1 #13 7408224226) — la catégorie de la Cause S1AP d'un
    /// event `decoder-s1ap` < 0.3.3 (lue `>> 5`) est recalculée à la lecture
    /// depuis l'octet brut `cause_aper` ; la Cause NGAP n'est jamais touchée.
    /// `RelativeMMECapacity` stockée sur 3 bits n'est pas récupérable.
    #[test]
    fn legacy_s1ap_cause_category_is_recomputed_from_the_raw_octet_2_38_3() {
        let tree = |name: &str, value: &str| json!([{"id": 2, "name": name, "value": value, "status": "Partial"}]);
        for (stored, served) in [
            (
                "cause_category=radio_network,cause_aper=0x1004",
                "cause_category=transport,cause_aper=0x1004",
            ),
            (
                "cause_category=transport,cause_aper=0x2002",
                "cause_category=nas,cause_aper=0x2002",
            ),
            (
                "cause_category=nas,cause_aper=0x4000",
                "cause_category=misc,cause_aper=0x4000",
            ),
            (
                "cause_category=radio_network,cause_aper=0x0a00",
                "cause_category=radio_network,cause_aper=0x0a00",
            ),
            (
                "cause_category=nas,cause_aper=0x8000",
                "cause_category=extension,cause_aper=0x8000",
            ),
        ] {
            let mut legacy = tree("Cause", stored);
            patch_legacy_trees(Some("decoder-s1ap"), Some("0.3.2"), &mut legacy);
            assert_eq!(legacy[0]["value"], served, "{stored}");
        }
        let mut ngap = tree("Cause", "cause_category=radio_network,cause_aper=0x1004");
        patch_legacy_trees(Some("decoder-ngap"), Some("0.6.0"), &mut ngap);
        assert_eq!(
            ngap[0]["value"],
            "cause_category=radio_network,cause_aper=0x1004"
        );
        let mut fixed = tree("Cause", "cause_category=transport,cause_aper=0x1004");
        patch_legacy_trees(Some("decoder-s1ap"), Some("0.3.3"), &mut fixed);
        assert_eq!(
            fixed[0]["value"],
            "cause_category=transport,cause_aper=0x1004"
        );
        let mut capacity = json!([{"id": 87, "name": "RelativeMMECapacity", "value": "relative_mme_capacity=7", "status": "Decoded"}]);
        patch_legacy_trees(Some("decoder-s1ap"), Some("0.3.2"), &mut capacity);
        assert_eq!(capacity[0]["value"], "relative_mme_capacity_legacy=7");
    }
}
