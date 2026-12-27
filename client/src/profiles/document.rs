//! Deserialize with budgets and duplicate detection before projecting any server fields.
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{collections::HashSet, fmt};

const BAD_JSON: &str = "Не удалось прочитать JSON. Проверьте формат, вложенность и повторяющиеся поля. Метаданные типов не допускаются.";

pub(super) fn read(text: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    let root = Seed {
        depth: 0,
        remaining: &mut 150_000,
    }
    .deserialize(&mut de)
    .map_err(|_| BAD_JSON)?;
    de.end().map_err(|_| BAD_JSON)?;
    Ok(root)
}

struct Seed<'a> {
    depth: usize,
    remaining: &'a mut usize,
}

impl Seed<'_> {
    fn child(&mut self) -> Seed<'_> {
        Seed {
            depth: self.depth + 1,
            remaining: self.remaining,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if *self.remaining == 0 {
            return Err(D::Error::custom(BAD_JSON));
        }
        *self.remaining -= 1;
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("valid JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth >= 32 {
            return Err(A::Error::custom(BAD_JSON));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        if self.depth >= 32 {
            return Err(A::Error::custom(BAD_JSON));
        }
        let mut object = Map::new();
        let mut names = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.is_empty()
                || key.encode_utf16().count() > 1024
                || key.starts_with('$')
                || key.eq_ignore_ascii_case("__type")
                || !names.insert(key.to_uppercase())
            {
                return Err(A::Error::custom(BAD_JSON));
            }
            object.insert(key, map.next_value_seed(self.child())?);
        }
        Ok(Value::Object(object))
    }
}
