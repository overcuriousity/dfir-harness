//! Helpers for tests, here and in the crates above this one.
#![allow(clippy::expect_used)] // test helpers: a failure here is a failed test

use serde::Serialize;
use serde_json::Value;

fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// The compact JSON of `value` with object keys sorted at every depth.
pub fn canonical<T: Serialize>(value: &T) -> String {
    let value = serde_json::to_value(value).expect("serialisable");
    serde_json::to_string(&sorted(value)).expect("a JSON value prints")
}
