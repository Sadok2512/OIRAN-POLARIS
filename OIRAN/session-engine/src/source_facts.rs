//! session-engine 0.5.69 (Analyzer 2.67.64, cœur OIRAN-POLARIS #14 7699655790)
//! — ce qu'un `EventRecord` garde du JSON source après normalisation :
//! `procedure`, `sctp_ports`, trois champs de `sbi` et `schema_version`.
//!
//! Tenu en arbre `serde_json::Value`, il coûtait un nœud entier (632 octets)
//! par event, presque toujours pour `{"procedure": null}` : 82 Mo des 105 328
//! représentants du banc de la session géante (7698907902). Les champs typés
//! tiennent dans la place de l'ancien `Value` (32 octets), sans allocation pour
//! un event hors SBI. Un JSON d'une autre forme est gardé tel quel (`Other`) :
//! la conversion est exacte dans les deux sens, donc la sérialisation aussi.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct SourceFacts {
    /// Interné : quelques noms de procédure, partagés par tous les events.
    procedure: Option<Arc<str>>,
    more: Option<Box<More>>,
    sctp_ports: [u16; 2],
    has_sctp_ports: bool,
    /// `"procedure": null`, présent dans le JSON source.
    null_procedure: bool,
}

#[derive(Clone, Debug)]
enum More {
    Facts { schema_version: Option<String>, sbi: Option<SbiFacts> },
    /// Forme inattendue : l'arbre entier ; les champs typés sont alors vides.
    Other(Value),
}

#[derive(Clone, Debug)]
enum Text {
    Absent,
    Null,
    Text(String),
}

#[derive(Clone, Debug)]
struct SbiFacts {
    request_uri: Text,
    http_method: Text,
    operation: Text,
}

/// Les champs SBI lus par la découverte et la corrélation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiSource<'a> {
    pub request_uri: Option<&'a str>,
    pub http_method: Option<&'a str>,
    pub operation: Option<&'a str>,
}

impl Text {
    fn of(value: Option<Value>) -> Result<Self, ()> {
        match value {
            None => Ok(Text::Absent),
            Some(Value::Null) => Ok(Text::Null),
            Some(Value::String(text)) => Ok(Text::Text(text)),
            Some(_) => Err(()),
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Text::Text(text) => Some(text),
            _ => None,
        }
    }
    fn write(&self, key: &str, map: &mut Map<String, Value>) {
        match self {
            Text::Absent => {}
            Text::Null => {
                map.insert(key.to_owned(), Value::Null);
            }
            Text::Text(text) => {
                map.insert(key.to_owned(), Value::String(text.clone()));
            }
        }
    }
    fn heap_bytes(&self) -> usize {
        match self {
            Text::Text(text) => text.capacity(),
            _ => 0,
        }
    }
}

impl SbiFacts {
    fn of(value: Value) -> Result<Self, ()> {
        let Value::Object(mut map) = value else { return Err(()) };
        let facts = SbiFacts {
            request_uri: Text::of(map.remove("request_uri"))?,
            http_method: Text::of(map.remove("http_method"))?,
            operation: Text::of(map.remove("operation"))?,
        };
        if map.is_empty() { Ok(facts) } else { Err(()) }
    }
}

impl SourceFacts {
    fn empty() -> Self {
        SourceFacts { procedure: None, more: None, sctp_ports: [0; 2], has_sctp_ports: false, null_procedure: false }
    }

    /// Les champs typés ; `Err` si `map` ne s'y réduit pas exactement.
    fn typed(mut map: Map<String, Value>) -> Result<Self, ()> {
        let mut facts = Self::empty();
        match Text::of(map.remove("procedure"))? {
            Text::Absent => {}
            Text::Null => facts.null_procedure = true,
            Text::Text(text) => facts.procedure = Some(event_schema::intern(&text)),
        }
        if let Some(ports) = map.remove("sctp_ports") {
            let ports = ports.as_array().ok_or(())?;
            let port = |value: &Value| value.as_u64().and_then(|port| u16::try_from(port).ok()).ok_or(());
            let [source, destination] = ports.as_slice() else { return Err(()) };
            facts.sctp_ports = [port(source)?, port(destination)?];
            facts.has_sctp_ports = true;
        }
        let schema_version = match map.remove("schema_version") {
            None => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => return Err(()),
        };
        let sbi = map.remove("sbi").map(SbiFacts::of).transpose()?;
        if !map.is_empty() {
            return Err(());
        }
        if schema_version.is_some() || sbi.is_some() {
            facts.more = Some(Box::new(More::Facts { schema_version, sbi }));
        }
        Ok(facts)
    }

    fn other(&self) -> Option<&Value> {
        match self.more.as_deref() {
            Some(More::Other(value)) => Some(value),
            _ => None,
        }
    }

    /// Le JSON d'origine, reconstruit.
    pub fn to_value(&self) -> Value {
        if let Some(value) = self.other() {
            return value.clone();
        }
        let mut map = Map::new();
        if self.null_procedure {
            map.insert("procedure".into(), Value::Null);
        } else if let Some(procedure) = &self.procedure {
            map.insert("procedure".into(), Value::String(procedure.to_string()));
        }
        if self.has_sctp_ports {
            map.insert("sctp_ports".into(), serde_json::json!(self.sctp_ports));
        }
        if let Some(More::Facts { schema_version, sbi }) = self.more.as_deref() {
            if let Some(version) = schema_version {
                map.insert("schema_version".into(), Value::String(version.clone()));
            }
            if let Some(sbi) = sbi {
                let mut fields = Map::new();
                sbi.request_uri.write("request_uri", &mut fields);
                sbi.http_method.write("http_method", &mut fields);
                sbi.operation.write("operation", &mut fields);
                map.insert("sbi".into(), Value::Object(fields));
            }
        }
        Value::Object(map)
    }

    pub fn procedure(&self) -> Option<&str> {
        match self.other() {
            Some(value) => value.get("procedure")?.as_str(),
            None => self.procedure.as_deref(),
        }
    }

    /// Port SCTP `index` (0 : source, 1 : destination).
    pub fn sctp_port(&self, index: usize) -> Option<u16> {
        match self.other() {
            Some(value) => u16::try_from(value.get("sctp_ports")?.get(index)?.as_u64()?).ok(),
            None => self.has_sctp_ports.then(|| self.sctp_ports.get(index).copied()).flatten(),
        }
    }

    pub fn schema_version(&self) -> Option<&str> {
        match self.more.as_deref()? {
            More::Facts { schema_version, .. } => schema_version.as_deref(),
            More::Other(value) => value.get("schema_version")?.as_str(),
        }
    }

    pub fn sbi(&self) -> Option<SbiSource<'_>> {
        match self.more.as_deref()? {
            More::Facts { sbi, .. } => sbi.as_ref().map(|sbi| SbiSource {
                request_uri: sbi.request_uri.as_str(),
                http_method: sbi.http_method.as_str(),
                operation: sbi.operation.as_str(),
            }),
            More::Other(value) => value.get("sbi").map(|sbi| {
                let text = |name: &str| sbi.get(name).and_then(Value::as_str);
                SbiSource { request_uri: text("request_uri"), http_method: text("http_method"), operation: text("operation") }
            }),
        }
    }

    pub fn is_null(&self) -> bool {
        self.other().is_some_and(Value::is_null)
    }

    pub(crate) fn remove_schema_version(&mut self) {
        let emptied = match self.more.as_deref_mut() {
            Some(More::Facts { schema_version, sbi }) => {
                *schema_version = None;
                sbi.is_none()
            }
            Some(More::Other(value)) => {
                if let Some(map) = value.as_object_mut() {
                    map.remove("schema_version");
                }
                false
            }
            None => false,
        };
        if emptied {
            self.more = None;
        }
    }

    /// Modifie le JSON et le reconvertit.
    pub fn modify(&mut self, edit: impl FnOnce(&mut Value)) {
        let mut value = self.to_value();
        edit(&mut value);
        *self = value.into();
    }

    /// Octets demandés sur le tas (la procédure internée, partagée, est à part).
    pub(crate) fn heap_bytes(&self, tree: impl FnOnce(&Value) -> usize) -> usize {
        let Some(more) = self.more.as_deref() else { return 0 };
        std::mem::size_of::<More>()
            + match more {
                More::Facts { schema_version, sbi } => {
                    schema_version.as_ref().map_or(0, String::capacity) + self.sbi_heap_bytes_of(sbi.as_ref())
                }
                More::Other(value) => tree(value),
            }
    }

    fn sbi_heap_bytes_of(&self, sbi: Option<&SbiFacts>) -> usize {
        sbi.map_or(0, |sbi| sbi.request_uri.heap_bytes() + sbi.http_method.heap_bytes() + sbi.operation.heap_bytes())
    }

    /// La part des textes SBI dans `heap_bytes`.
    pub(crate) fn sbi_heap_bytes(&self) -> usize {
        match self.more.as_deref() {
            Some(More::Facts { sbi, .. }) => self.sbi_heap_bytes_of(sbi.as_ref()),
            _ => 0,
        }
    }
}

impl From<Value> for SourceFacts {
    fn from(value: Value) -> Self {
        if let Value::Object(map) = &value {
            if let Ok(facts) = Self::typed(map.clone()) {
                return facts;
            }
        }
        SourceFacts { more: Some(Box::new(More::Other(value))), ..Self::empty() }
    }
}

impl PartialEq for SourceFacts {
    fn eq(&self, other: &Self) -> bool {
        self.to_value() == other.to_value()
    }
}

impl Serialize for SourceFacts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SourceFacts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Value::deserialize(deserializer)?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 2.67.64 — la conversion est exacte dans les deux sens et chaque
    /// accesseur rend ce que rendait la lecture de l'arbre, pour les formes
    /// attendues (champs typés) comme pour les autres (arbre gardé).
    #[test]
    fn the_facts_read_like_the_source_json_2_67_64() {
        let typed = [
            json!({}),
            json!({"procedure": null}),
            json!({"procedure": "REGISTRATION"}),
            json!({"procedure": ""}),
            json!({"procedure": null, "sctp_ports": [38412, 34829]}),
            json!({"sctp_ports": [0, 65535], "schema_version": "1.5.0"}),
            json!({"procedure": "AUTHENTICATION", "schema_version": "1.28.0", "sbi": {"request_uri": "/a?b", "http_method": null}}),
            json!({"sbi": {"request_uri": "/a", "http_method": "POST", "operation": "CreateSMContext"}}),
            json!({"sbi": {}}),
        ];
        let other = [
            json!(null),
            json!([1]),
            json!("text"),
            json!({"procedure": 3}),
            json!({"procedure": "X", "unknown": 1}),
            json!({"sctp_ports": [1, 2, 3]}),
            json!({"sctp_ports": [1, 65536]}),
            json!({"sctp_ports": null}),
            json!({"schema_version": null, "procedure": "Y"}),
            json!({"sbi": null}),
            json!({"sbi": {"request_uri": "/a", "http_status": 200}}),
            json!({"sbi": {"request_uri": 5, "operation": "O"}}),
        ];
        for (tree, is_typed) in typed.iter().map(|tree| (tree, true)).chain(other.iter().map(|tree| (tree, false))) {
            let facts = SourceFacts::from(tree.clone());
            assert_eq!(facts.other().is_none(), is_typed, "{tree}");
            assert_eq!(&facts.to_value(), tree);
            assert_eq!(serde_json::to_string(&facts).unwrap(), tree.to_string());
            assert_eq!(serde_json::from_str::<SourceFacts>(&tree.to_string()).unwrap(), facts);
            assert_eq!(facts.is_null(), tree.is_null());
            assert_eq!(facts.procedure(), tree.get("procedure").and_then(Value::as_str), "{tree}");
            assert_eq!(facts.schema_version(), tree.get("schema_version").and_then(Value::as_str), "{tree}");
            for index in 0..3 {
                let port = tree.get("sctp_ports").and_then(|ports| ports.get(index)).and_then(Value::as_u64);
                assert_eq!(facts.sctp_port(index), port.and_then(|port| u16::try_from(port).ok()), "{tree}");
            }
            let text = |name: &str| tree.get("sbi").and_then(|sbi| sbi.get(name)).and_then(Value::as_str);
            let sbi = facts.sbi();
            assert_eq!(sbi.is_some(), tree.get("sbi").is_some(), "{tree}");
            assert_eq!(sbi.and_then(|sbi| sbi.request_uri), text("request_uri"), "{tree}");
            assert_eq!(sbi.and_then(|sbi| sbi.http_method), text("http_method"), "{tree}");
            assert_eq!(sbi.and_then(|sbi| sbi.operation), text("operation"), "{tree}");
            let mut without = facts.clone();
            without.remove_schema_version();
            let mut expected = tree.clone();
            if let Some(map) = expected.as_object_mut() {
                map.remove("schema_version");
            }
            assert_eq!(without.to_value(), expected);
        }
        // La place d'un event : pas plus que l'ancien `Value`, et aucune
        // allocation hors SBI une fois la version de schéma retirée.
        assert!(std::mem::size_of::<SourceFacts>() <= std::mem::size_of::<Value>());
        let mut common = SourceFacts::from(json!({"procedure": null, "schema_version": "1.28.0", "sctp_ports": [38412, 1]}));
        common.remove_schema_version();
        assert!(common.more.is_none());
    }
}
