//! serde_json adapter for the AGIOS wire protocol.
//!
//! Vendored verbatim, next to `agios_wire.rs`, into layers whose wire types
//! hold serde_json values. Do not edit a vendored copy; change the canonical
//! file and re-vendor it.
//!
//! JSON values travel as themselves, and a `serde_json::Map` travels as a JSON
//! object. Numbers keep serde_json's split: integer text becomes u64 or i64,
//! anything with a fraction or exponent becomes f64, parsed exactly.
#![allow(dead_code)]

use crate::agios_wire::{ctx, expect_object, FromWire, ToWire, Value};

/// How this adapter's types travel, for the `describe` op.
pub(crate) fn json_schemas() -> Vec<String> {
    vec![
        "type serde_json::Value = any JSON value".to_string(),
        "type serde_json::Map<String, serde_json::Value> = JSON object".to_string(),
    ]
}

fn number_to_wire(n: &serde_json::Number) -> Value {
    match (n.as_u64(), n.as_i64(), n.as_f64()) {
        (Some(u), _, _) => u.to_wire(),
        (None, Some(i), _) => i.to_wire(),
        (None, None, Some(f)) if f.is_finite() => f.to_wire(),
        // Only reachable with serde_json's arbitrary_precision feature.
        _ => Value::Number(n.to_string()),
    }
}

fn number_from_text(text: &str) -> Result<serde_json::Number, String> {
    if !text.contains(|c| c == '.' || c == 'e' || c == 'E') {
        if let Ok(u) = text.parse::<u64>() {
            return Ok(u.into());
        }
        if let Ok(i) = text.parse::<i64>() {
            return Ok(i.into());
        }
    }
    text.parse::<f64>()
        .ok()
        .and_then(serde_json::Number::from_f64)
        .ok_or_else(|| format!("number {} is out of range", text))
}

impl ToWire for serde_json::Value {
    fn to_wire(&self) -> Value {
        match self {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(*b),
            serde_json::Value::Number(n) => number_to_wire(n),
            serde_json::Value::String(s) => Value::Str(s.clone()),
            serde_json::Value::Array(items) => Value::Array(items.iter().map(ToWire::to_wire).collect()),
            serde_json::Value::Object(map) => map.to_wire(),
        }
    }
}

impl FromWire for serde_json::Value {
    fn from_wire(v: &Value) -> Result<Self, String> {
        Ok(match v {
            Value::Null => serde_json::Value::Null,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Number(text) => serde_json::Value::Number(number_from_text(text)?),
            Value::Str(s) => serde_json::Value::String(s.clone()),
            Value::Array(items) => serde_json::Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| Self::from_wire(item).map_err(|e| ctx(&format!("[{}]", i), e)))
                    .collect::<Result<_, _>>()?,
            ),
            Value::Object(_) => serde_json::Value::Object(serde_json::Map::from_wire(v)?),
        })
    }
}

impl ToWire for serde_json::Map<String, serde_json::Value> {
    fn to_wire(&self) -> Value {
        Value::Object(self.iter().map(|(k, v)| (k.clone(), v.to_wire())).collect())
    }
}

impl FromWire for serde_json::Map<String, serde_json::Value> {
    fn from_wire(v: &Value) -> Result<Self, String> {
        let members = expect_object(v, "JSON object")?;
        let mut map = serde_json::Map::new();
        for (key, item) in members {
            // The wire parser has already refused duplicate keys.
            map.insert(key.clone(), serde_json::Value::from_wire(item).map_err(|e| ctx(key, e))?);
        }
        Ok(map)
    }
}

#[cfg(test)]
mod wire_json_tests {
    use super::*;
    use crate::agios_wire::{parse, to_json};

    fn round_trip(text: &str) -> String {
        let wire = parse(text).expect("wire parse");
        let json = serde_json::Value::from_wire(&wire).expect("from_wire");
        to_json(&json.to_wire())
    }

    #[test]
    fn json_values_round_trip_and_keep_integer_and_float_apart() {
        assert_eq!(round_trip(r#"{"a":[1,-2,1.5,1.0,true,null,"x"],"b":{}}"#), r#"{"a":[1,-2,1.5,1.0,true,null,"x"],"b":{}}"#);
        let json = serde_json::Value::from_wire(&parse("[7,7.0,18446744073709551615,-9223372036854775808]").unwrap()).unwrap();
        assert_eq!(json[0].as_u64(), Some(7));
        assert!(json[1].is_f64() && json[1].as_u64().is_none());
        assert_eq!(json[2].as_u64(), Some(u64::MAX));
        assert_eq!(json[3].as_i64(), Some(i64::MIN));
        // Floats are parsed exactly (Rust's correctly rounded parser).
        let f = serde_json::Value::from_wire(&parse("0.1").unwrap()).unwrap();
        assert_eq!(f.as_f64(), Some(0.1));
        assert!(serde_json::Value::from_wire(&parse("1e999").unwrap()).is_err());
    }

    #[test]
    fn maps_travel_as_objects() {
        let mut map = serde_json::Map::new();
        map.insert("k".to_string(), serde_json::json!({"n": 2}));
        assert_eq!(to_json(&map.to_wire()), r#"{"k":{"n":2}}"#);
        assert_eq!(serde_json::Map::from_wire(&map.to_wire()), Ok(map));
        assert!(serde_json::Map::<String, serde_json::Value>::from_wire(&parse("[]").unwrap()).is_err());
    }
}
