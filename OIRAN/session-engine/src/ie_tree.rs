//! session-engine 0.5.68 (Analyzer 2.67.62, cœur OIRAN-POLARIS #14 7680136886)
//! — les éléments d'information d'un `EventRecord`.
//!
//! Un représentant de publication vit de la phase `00c` à la phase `10` ; ses
//! IE tenus en arbre `serde_json::Value` prenaient 57 à 60 % de sa mémoire
//! (un nœud de 11 cases par objet, même pour 5 clés ; mesure 7679817908).
//! `IeTree` tient soit l'arbre (event en cours de lecture ou d'édition), soit
//! son JSON compact (représentant). Le contenu n'est accessible que par les
//! accesseurs, qui rendent la même chose pour les deux formes.

use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;

#[derive(Clone, Debug)]
enum Form {
    Tree(Value),
    Compact(Box<RawValue>),
}

#[derive(Clone, Debug)]
pub struct IeTree(Form);

/// Un élément de premier niveau, réduit aux quatre champs que lit le moteur.
/// Un champ absent, ou qui n'a pas le type attendu, vaut `None` : la même
/// chose que `item.get(nom).and_then(Value::as_str)` (ou `as_u64` pour `id`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IeItem<'a> {
    pub id: Option<u64>,
    pub name: Option<Cow<'a, str>>,
    pub value: Option<Cow<'a, str>>,
    pub status: Option<Cow<'a, str>>,
}

impl IeTree {
    /// L'arbre. Forme compacte : relu à chaque appel.
    pub fn value(&self) -> Cow<'_, Value> {
        match &self.0 {
            Form::Tree(value) => Cow::Borrowed(value),
            Form::Compact(raw) => {
                Cow::Owned(serde_json::from_str(raw.get()).expect("a compact IE tree parses"))
            }
        }
    }

    /// Les éléments de premier niveau, dans l'ordre ; vide si l'arbre n'est
    /// pas un tableau. Aucun arbre n'est construit pour la forme compacte, et
    /// les textes sans échappement sont empruntés au JSON.
    pub fn items(&self) -> Vec<IeItem<'_>> {
        match &self.0 {
            Form::Tree(value) => value.as_array().into_iter().flatten().map(IeItem::of).collect(),
            Form::Compact(raw) => {
                let mut items = Vec::new();
                let mut reader = serde_json::Deserializer::from_str(raw.get());
                ItemsSeed(&mut items)
                    .deserialize(&mut reader)
                    .expect("a compact IE tree parses");
                items
            }
        }
    }

    /// Modifie l'arbre. La forme est gardée : un arbre compact est relu,
    /// modifié, puis recompacté.
    pub fn modify<R>(&mut self, edit: impl FnOnce(&mut Value) -> R) -> R {
        if let Form::Tree(value) = &mut self.0 {
            return edit(value);
        }
        let mut value = self.value().into_owned();
        let result = edit(&mut value);
        self.0 = Form::Tree(value);
        self.compact();
        result
    }

    /// Passe en JSON compact ; sans effet si c'est déjà fait. Un arbre sans
    /// contenu (`null`, `[]`) n'a pas de nœud : il reste tel quel, alors que
    /// son texte coûterait une allocation par event.
    pub fn compact(&mut self) {
        if let Form::Tree(value) = &mut self.0 {
            if let Value::Array(items) = value {
                if items.is_empty() {
                    *items = Vec::new();
                    return;
                }
            }
            if value.is_null() {
                return;
            }
            self.0 = Form::Compact(
                serde_json::value::to_raw_value(value).expect("an IE tree serializes"),
            );
        }
    }

    /// Aucun arbre alloué : JSON compact, ou arbre sans contenu.
    pub fn is_compact(&self) -> bool {
        match &self.0 {
            Form::Tree(Value::Array(items)) => items.capacity() == 0,
            Form::Tree(value) => value.is_null(),
            Form::Compact(_) => true,
        }
    }

    pub fn is_null(&self) -> bool {
        match &self.0 {
            Form::Tree(value) => value.is_null(),
            Form::Compact(raw) => raw.get() == "null",
        }
    }

    /// La mémoire tenue : `tree` pour un arbre, `text` (capacité) pour un JSON.
    pub(crate) fn heap_bytes(&self, tree: impl FnOnce(&Value) -> usize, text: impl FnOnce(usize) -> usize) -> usize {
        match &self.0 {
            Form::Tree(value) => tree(value),
            Form::Compact(raw) => text(raw.get().len()),
        }
    }
}

impl From<Value> for IeTree {
    fn from(value: Value) -> Self {
        IeTree(Form::Tree(value))
    }
}

impl PartialEq<Value> for IeTree {
    fn eq(&self, other: &Value) -> bool {
        self.value().as_ref() == other
    }
}

/// Forme compacte : le texte, tel quel. Il a été écrit par `compact` (ou relu
/// d'un passage écrit par `compact`), donc il est à l'octet ce qu'aurait écrit
/// l'arbre avec `to_string`.
impl Serialize for IeTree {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Form::Tree(value) => value.serialize(serializer),
            Form::Compact(raw) => raw.serialize(serializer),
        }
    }
}

/// Relu d'un passage de représentants : la forme compacte, sans arbre.
impl<'de> Deserialize<'de> for IeTree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        Ok(IeTree(match raw.get() {
            "[]" => Form::Tree(Value::Array(Vec::new())),
            "null" => Form::Tree(Value::Null),
            _ => Form::Compact(raw),
        }))
    }
}

impl<'a> IeItem<'a> {
    fn of(item: &'a Value) -> Self {
        let text = |name: &str| item.get(name).and_then(Value::as_str).map(Cow::Borrowed);
        IeItem {
            id: item.get("id").and_then(Value::as_u64),
            name: text("name"),
            value: text("value"),
            status: text("status"),
        }
    }
}

/// Un visiteur qui accepte toute valeur JSON et ne retient que ce qu'il
/// surcharge : le reste est lu et jeté.
macro_rules! ignore_scalars {
    ($value:ty, [$($method:ident: $type:ty),*]) => {
        $(fn $method<E>(self, _: $type) -> Result<$value, E> { Ok(Default::default()) })*
        fn visit_unit<E>(self) -> Result<$value, E> { Ok(Default::default()) }
    };
}

macro_rules! ignore_seq {
    ($value:ty) => {
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<$value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(Default::default())
        }
    };
}

macro_rules! ignore_map {
    ($value:ty) => {
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(Default::default())
        }
    };
}

struct Text<'a>(Option<Cow<'a, str>>);
impl<'de> Deserialize<'de> for Text<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl<'de> Visitor<'de> for TextVisitor {
            type Value = Option<Cow<'de, str>>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Borrowed(text)))
            }
            fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Owned(text.to_owned())))
            }
            ignore_scalars!(Self::Value, [visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64]);
            ignore_seq!(Self::Value);
            ignore_map!(Self::Value);
        }
        deserializer.deserialize_any(TextVisitor).map(Text)
    }
}

struct Number(Option<u64>);
impl<'de> Deserialize<'de> for Number {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NumberVisitor;
        impl<'de> Visitor<'de> for NumberVisitor {
            type Value = Option<u64>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_u64<E>(self, number: u64) -> Result<Self::Value, E> {
                Ok(Some(number))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(None)
            }
            ignore_scalars!(Self::Value, [visit_bool: bool, visit_i64: i64, visit_f64: f64]);
            ignore_seq!(Self::Value);
            ignore_map!(Self::Value);
        }
        deserializer.deserialize_any(NumberVisitor).map(Number)
    }
}

struct Item<'a>(IeItem<'a>);
impl<'de> Deserialize<'de> for Item<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ItemVisitor;
        impl<'de> Visitor<'de> for ItemVisitor {
            type Value = IeItem<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut item = IeItem::default();
                while let Some(Text(key)) = map.next_key::<Text<'de>>()? {
                    match key.as_deref() {
                        Some("id") => item.id = map.next_value::<Number>()?.0,
                        Some("name") => item.name = map.next_value::<Text<'de>>()?.0,
                        Some("value") => item.value = map.next_value::<Text<'de>>()?.0,
                        Some("status") => item.status = map.next_value::<Text<'de>>()?.0,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(item)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(IeItem::default())
            }
            ignore_scalars!(Self::Value, [visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64]);
            ignore_seq!(Self::Value);
        }
        deserializer.deserialize_any(ItemVisitor).map(Item)
    }
}

struct ItemsSeed<'v, 'a>(&'v mut Vec<IeItem<'a>>);
impl<'de> DeserializeSeed<'de> for ItemsSeed<'_, 'de> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for ItemsSeed<'_, 'de> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(Item(item)) = seq.next_element::<Item<'de>>()? {
            self.0.push(item);
        }
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    ignore_scalars!((), [visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64]);
    ignore_map!(());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 2.67.62 — les deux formes rendent la même chose par chaque accesseur,
    /// y compris pour les types inattendus, les échappements et un JSON qui
    /// n'est pas un tableau d'objets.
    #[test]
    fn both_forms_read_the_same_2_67_62() {
        let trees = [
            json!([
                {"id": 85, "name": "RAN-UE-NGAP-ID", "value": "ran_ue_ngap_id=7", "status": "DECODED", "length": 4, "raw_sha256": "ab"},
                {"id": -1, "name": null, "value": 3, "status": false},
                {"id": 1.5, "name": ["x"], "value": {"name": "nested", "value": "v"}},
                {"id": "85", "name": "caf\u{e9} \"quoted\"\n", "value": "a\\b\u{1}", "children": [{"name": "inner"}]},
                "text", 7, -7, 0.5, true, null, [], [{"name": "in a list"}], {},
            ]),
            json!([]),
            json!(null),
            json!({"name": "object", "value": "v"}),
            json!("text"),
            json!(3),
        ];
        for tree in trees {
            let plain = IeTree::from(tree.clone());
            let mut compact = plain.clone();
            compact.compact();
            let empty = tree.is_null() || tree == json!([]);
            assert!(compact.is_compact() && plain.is_compact() == empty);
            assert_eq!(compact.items(), plain.items(), "{tree}");
            assert_eq!(compact.value().as_ref(), &tree);
            assert_eq!(compact.is_null(), tree.is_null());
            let written = serde_json::to_string(&plain).unwrap();
            assert_eq!(serde_json::to_string(&compact).unwrap(), written);
            let read: IeTree = serde_json::from_str(&written).unwrap();
            assert!(read.is_compact());
            if empty {
                // Une liste vide n'alloue rien, éditée ou relue.
                for form in [&compact, &read] {
                    assert_eq!(form.heap_bytes(|_| 0, |text| text), 0, "{tree}");
                }
            }
            assert_eq!(read.value().as_ref(), &tree);
            for form in [&plain, &compact] {
                let mut edited = form.clone();
                edited.modify(|value| *value = json!([{"name": "edited"}]));
                assert!(empty || edited.is_compact() == form.is_compact());
                assert_eq!(edited, json!([{"name": "edited"}]));
            }
        }
        let first = IeTree::from(json!([{"id": 85, "name": "n", "value": "v", "status": "s"}]));
        assert_eq!(
            first.items(),
            [IeItem { id: Some(85), name: Some("n".into()), value: Some("v".into()), status: Some("s".into()) }]
        );
    }
}
