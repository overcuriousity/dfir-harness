//! The exact serialisations every hash and signature is computed over. They must stay byte-identical to
//! Python's `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

use serde_json::Value;

/// Canonical JSON: keys sorted by code point, no whitespace, non-ASCII characters unescaped.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_string(out: &mut String, text: &str) {
    // serde_json escapes exactly like Python with ensure_ascii=False: \" \\ \b \f \n \r \t, other controls as \u00xx
    out.push_str(&serde_json::to_string(text).unwrap_or_default());
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // sorted explicitly: serde_json's map keeps insertion order when a dependency enables preserve_order
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, &map[key]);
            }
            out.push('}');
        }
    }
}

/// ISO 8601 with milliseconds, e.g. 2026-11-12T10:40:00.417Z
pub fn utc_now() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// File-name friendly form of a utc_now() timestamp: 20261112T104000417Z
pub fn compact_utc(timestamp: &str) -> String {
    timestamp.replace(['-', ':', '.'], "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_and_has_no_whitespace() {
        assert_eq!(canonical_json(&json!({"b": 1, "a": [1, null], "c": "x"})), r#"{"a":[1,null],"b":1,"c":"x"}"#);
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let value = serde_json::json!({"b": {"z": 1, "a": [{"y": 2, "x": 1}]}, "a": "ä\n"});
        assert_eq!(canonical_json(&value), "{\"a\":\"ä\\n\",\"b\":{\"a\":[{\"x\":1,\"y\":2}],\"z\":1}}");
    }

    #[test]
    fn canonical_json_keeps_non_ascii_characters() {
        assert_eq!(canonical_json(&json!({"t": "Müller ✓"})), r#"{"t":"Müller ✓"}"#);
    }

    #[test]
    fn canonical_json_escapes_like_python() {
        assert_eq!(
            canonical_json(&json!("a\"\\\n\r\t\u{8}\u{c}\u{1}\u{7f}\u{2028}")),
            "\"a\\\"\\\\\\n\\r\\t\\b\\f\\u0001\u{7f}\u{2028}\""
        );
    }

    #[test]
    fn utc_now_has_millisecond_precision_and_a_z_suffix() {
        let now = utc_now();
        let shape = "dddd-dd-ddTdd:dd:dd.dddZ";
        assert_eq!(now.len(), shape.len(), "{now}");
        for (got, want) in now.chars().zip(shape.chars()) {
            match want {
                'd' => assert!(got.is_ascii_digit(), "{now}"),
                _ => assert_eq!(got, want, "{now}"),
            }
        }
    }

    #[test]
    fn compact_utc_strips_separators() {
        assert_eq!(compact_utc("2026-10-05T14:03:22.417Z"), "20261005T140322417Z");
    }
}
