use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use crate::error::{codes, LicenseError, LicenseResult};

/// Serializes any value into deterministic compact JSON with lexicographically
/// sorted object keys and no HTML escaping, matching Go `CanonicalizeJSON`
/// and C# `CanonicalJson` byte-for-byte.
pub fn canonicalize<T: Serialize>(value: &T) -> LicenseResult<Vec<u8>> {
    let val = serde_json::to_value(value)
        .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("serialize canonical JSON: {e}")))?;
    canonicalize_value(&val)
}

pub fn canonicalize_value(value: &Value) -> LicenseResult<Vec<u8>> {
    let sorted = sort_value(value);
    serde_json::to_vec(&sorted)
        .map_err(|e| LicenseError::new(codes::INTERNAL_ERROR, format!("encode canonical JSON: {e}")))
}

fn sort_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut btree: BTreeMap<&String, Value> = BTreeMap::new();
            for (k, v) in map {
                btree.insert(k, sort_value(v));
            }
            let mut ordered = Map::new();
            for (k, v) in btree {
                ordered.insert(k.clone(), v);
            }
            Value::Object(ordered)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}
