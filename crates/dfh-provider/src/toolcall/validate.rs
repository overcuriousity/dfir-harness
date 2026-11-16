//! Validation of tool-call arguments against the tool's schema, with coercion.
use serde_json::Value;

/// Checks `arguments` against `schema` and returns them coerced, or one sentence naming the problem.
pub fn validate(schema: &Value, arguments: Value) -> Result<Value, String> {
    let arguments = match arguments {
        Value::Object(_) => arguments,
        Value::String(raw) => return Err(format!("The arguments were not valid JSON: {}", clipped(&raw))),
        _ => return Err("The arguments must be a JSON object.".to_string()),
    };
    check(schema, arguments, "")
}

/// The raw argument text an error repeats: the model reads the error, and its own text can be megabytes.
const RAW_SHOWN_MAX: usize = 200;

fn clipped(raw: &str) -> String {
    match raw.char_indices().nth(RAW_SHOWN_MAX) {
        Some((end, _)) => format!("{} […]", &raw[..end]),
        None => raw.to_string(),
    }
}

fn check(schema: &Value, value: Value, loc: &str) -> Result<Value, String> {
    let value = match schema.get("type").and_then(Value::as_str) {
        Some("object") => check_object(schema, coerce_container(value, Value::is_object, loc, "an object")?, loc)?,
        Some("array") => check_array(schema, coerce_container(value, Value::is_array, loc, "an array")?, loc)?,
        Some("string") => match value {
            Value::String(_) => value,
            Value::Number(number) => Value::String(number.to_string()),
            _ => return Err(wrong_type(loc, "a string")),
        },
        Some("integer") => coerce_integer(value).ok_or_else(|| wrong_type(loc, "an integer"))?,
        Some("number") => match value {
            Value::Number(_) => value,
            _ => return Err(wrong_type(loc, "a number")),
        },
        Some("boolean") => match value {
            Value::Bool(_) => value,
            Value::String(ref text) if text == "true" => Value::Bool(true),
            Value::String(ref text) if text == "false" => Value::Bool(false),
            _ => return Err(wrong_type(loc, "a boolean")),
        },
        _ => value,
    };
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.contains(&value)
    {
        let names: Vec<String> = allowed
            .iter()
            .map(|item| match item {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect();
        return Err(format!("Argument `{loc}` must be one of: {}.", names.join(", ")));
    }
    Ok(value)
}

/// An array or object that arrived as a JSON-encoded string is parsed.
fn coerce_container(value: Value, is_kind: fn(&Value) -> bool, loc: &str, kind: &str) -> Result<Value, String> {
    let value = match value {
        Value::String(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
        other => other,
    };
    if is_kind(&value) { Ok(value) } else { Err(wrong_type(loc, kind)) }
}

fn coerce_integer(value: Value) -> Option<Value> {
    match value {
        Value::Number(ref number) if number.is_i64() || number.is_u64() => Some(value),
        Value::Number(number) => {
            let float = number.as_f64()?;
            // 2^63 is the first f64 beyond i64.
            (float.fract() == 0.0 && float.abs() < 9.223_372_036_854_776e18).then(|| Value::from(float as i64))
        }
        Value::String(text) => {
            let text = text.trim();
            text.parse::<i64>().map(Value::from).or_else(|_| text.parse::<u64>().map(Value::from)).ok()
        }
        _ => None,
    }
}

fn check_object(schema: &Value, value: Value, loc: &str) -> Result<Value, String> {
    let Value::Object(mut object) = value else {
        return Err(wrong_type(loc, "an object"));
    };
    let properties = schema.get("properties").and_then(Value::as_object);
    let required: Vec<&str> = match schema.get("required") {
        Some(Value::Array(required)) => required.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    // Models often send an argument they leave unset as null: a named argument that is null is absent.
    object.retain(|name, value| {
        !value.is_null()
            || !(properties.is_some_and(|known| known.contains_key(name)) || required.contains(&name.as_str()))
    });
    if let Some(name) = required.iter().find(|name| !object.contains_key(**name)) {
        return Err(format!("Missing required argument `{}`.", join(loc, name)));
    }
    if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
        for name in object.keys() {
            if !properties.is_some_and(|known| known.contains_key(name)) {
                let known: Vec<&str> =
                    properties.map(|known| known.keys().map(String::as_str).collect()).unwrap_or_default();
                return Err(format!("Unknown argument `{}`. Known arguments: {}.", join(loc, name), known.join(", ")));
            }
        }
    }
    if let Some(properties) = properties {
        for (name, property_schema) in properties {
            if let Some(slot) = object.get_mut(name) {
                *slot = check(property_schema, slot.take(), &join(loc, name))?;
            }
        }
    }
    Ok(Value::Object(object))
}

fn check_array(schema: &Value, value: Value, loc: &str) -> Result<Value, String> {
    let Value::Array(items) = value else {
        return Err(wrong_type(loc, "an array"));
    };
    let Some(item_schema) = schema.get("items") else {
        return Ok(Value::Array(items));
    };
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| check(item_schema, item, &format!("{loc}[{index}]")))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

fn join(loc: &str, name: &str) -> String {
    if loc.is_empty() { name.to_string() } else { format!("{loc}.{name}") }
}

fn wrong_type(loc: &str, kind: &str) -> String {
    format!("Argument `{loc}` must be {kind}.")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({"type":"object","additionalProperties":false,"required":["path"],"properties":{
            "path":{"type":"string"},"offset":{"type":"integer"},"network":{"type":"boolean"},
            "mode":{"type":"string","enum":["a","b"]},
            "argv":{"type":"array","items":{"type":"string"}},
            "edits":{"type":"array","items":{"type":"object","required":["oldText","newText"],"properties":{
                "oldText":{"type":"string"},"newText":{"type":"string"}}}}}})
    }

    fn err(arguments: Value) -> String {
        validate(&schema(), arguments).unwrap_err()
    }

    #[test]
    fn conforming_arguments_pass_unchanged() {
        let arguments = json!({"path":"a","offset":3,"network":false,"argv":["ls","-l"],
            "edits":[{"oldText":"x","newText":"y"}]});
        assert_eq!(validate(&schema(), arguments.clone()).unwrap(), arguments);
    }

    #[test]
    fn a_numeric_string_becomes_an_integer() {
        assert_eq!(validate(&schema(), json!({"path":"a","offset":"10"})).unwrap(), json!({"path":"a","offset":10}));
        assert_eq!(validate(&schema(), json!({"path":"a","offset":10.0})).unwrap(), json!({"path":"a","offset":10}));
    }

    #[test]
    fn a_string_is_not_coerced_where_the_schema_does_not_ask_for_a_number() {
        assert_eq!(err(json!({"path":"a","offset":"ten"})), "Argument `offset` must be an integer.");
        assert_eq!(err(json!({"path":"a","offset":1.5})), "Argument `offset` must be an integer.");
        assert_eq!(err(json!({"path":"a","offset":"1.5"})), "Argument `offset` must be an integer.");
    }

    #[test]
    fn true_and_false_as_strings_become_booleans() {
        assert_eq!(
            validate(&schema(), json!({"path":"a","network":"true"})).unwrap(),
            json!({"path":"a","network":true})
        );
        assert_eq!(
            validate(&schema(), json!({"path":"a","network":"false"})).unwrap(),
            json!({"path":"a","network":false})
        );
        assert_eq!(err(json!({"path":"a","network":"yes"})), "Argument `network` must be a boolean.");
    }

    #[test]
    fn a_number_where_a_string_is_expected_becomes_a_string() {
        assert_eq!(validate(&schema(), json!({"path":12})).unwrap(), json!({"path":"12"}));
        assert_eq!(validate(&schema(), json!({"path":1.5})).unwrap(), json!({"path":"1.5"}));
    }

    #[test]
    fn an_array_or_object_sent_as_a_json_string_is_parsed() {
        assert_eq!(
            validate(&schema(), json!({"path":"a","argv":"[\"ls\",\"-l\"]"})).unwrap(),
            json!({"path":"a","argv":["ls","-l"]})
        );
        assert_eq!(
            validate(&schema(), json!({"path":"a","edits":"[{\"oldText\":\"x\",\"newText\":\"y\"}]"})).unwrap(),
            json!({"path":"a","edits":[{"oldText":"x","newText":"y"}]})
        );
        assert_eq!(err(json!({"path":"a","argv":"not json"})), "Argument `argv` must be an array.");
    }

    #[test]
    fn an_object_sent_as_a_json_string_is_parsed() {
        let schema =
            json!({"type":"object","properties":{"o":{"type":"object","properties":{"n":{"type":"integer"}}}}});
        assert_eq!(validate(&schema, json!({"o":"{\"n\":\"3\"}"})).unwrap(), json!({"o":{"n":3}}));
    }

    #[test]
    fn a_missing_required_argument_is_named() {
        assert_eq!(err(json!({})), "Missing required argument `path`.");
    }

    #[test]
    fn an_unknown_argument_is_named_with_the_known_ones() {
        // serde_json has no `preserve_order` in this workspace, so the properties come out sorted.
        assert_eq!(
            err(json!({"path":"a","pth":1})),
            "Unknown argument `pth`. Known arguments: argv, edits, mode, network, offset, path."
        );
    }

    #[test]
    fn a_wrong_type_is_named_with_its_location() {
        assert_eq!(
            err(json!({"path":"a","edits":[{"oldText":"x","newText":"y"},{"oldText":{"a":1},"newText":"y"}]})),
            "Argument `edits[1].oldText` must be a string."
        );
        assert_eq!(
            err(json!({"path":"a","edits":[{"oldText":[1],"newText":"y"}]})),
            "Argument `edits[0].oldText` must be a string."
        );
        assert_eq!(err(json!({"path":"a","edits":{"a":1}})), "Argument `edits` must be an array.");
        assert_eq!(err(json!({"path":"a","argv":["ls", {}]})), "Argument `argv[1]` must be a string.");
        assert_eq!(err(json!({"path":true})), "Argument `path` must be a string.");
    }

    #[test]
    fn a_missing_nested_required_argument_is_named_with_its_location() {
        assert_eq!(err(json!({"path":"a","edits":[{"oldText":"x"}]})), "Missing required argument `edits[0].newText`.");
    }

    #[test]
    fn a_value_outside_an_enum_is_refused() {
        assert_eq!(err(json!({"path":"a","mode":"c"})), "Argument `mode` must be one of: a, b.");
        assert_eq!(validate(&schema(), json!({"path":"a","mode":"b"})).unwrap(), json!({"path":"a","mode":"b"}));
    }

    #[test]
    fn arguments_that_are_not_an_object_are_refused() {
        assert_eq!(err(Value::String("garbage".into())), "The arguments were not valid JSON: garbage");
        assert_eq!(err(json!([1])), "The arguments must be a JSON object.");
    }

    #[test]
    fn raw_argument_text_repeated_in_an_error_is_clipped_to_200_characters() {
        let exact = "ä".repeat(200);
        assert_eq!(err(Value::String(exact.clone())), format!("The arguments were not valid JSON: {exact}"));
        let long = format!("{exact}tail");
        assert_eq!(err(Value::String(long)), format!("The arguments were not valid JSON: {exact} […]"));
    }

    #[test]
    fn null_for_an_optional_argument_counts_as_absent() {
        assert_eq!(validate(&schema(), json!({"path":"a","offset":null,"network":null})).unwrap(), json!({"path":"a"}));
        // A key the schema does not name is still unknown, null or not.
        assert_eq!(
            err(json!({"path":"a","pth":null})),
            "Unknown argument `pth`. Known arguments: argv, edits, mode, network, offset, path."
        );
        let nested = json!({"type":"object","required":["o"],"properties":{"o":{"type":"object","properties":{
            "n":{"type":"integer"}}}}});
        assert_eq!(validate(&nested, json!({"o":{"n":null}})).unwrap(), json!({"o":{}}));
    }

    #[test]
    fn null_for_a_required_argument_is_missing() {
        assert_eq!(err(json!({"path":null})), "Missing required argument `path`.");
        assert_eq!(
            err(json!({"path":"a","edits":[{"oldText":"x","newText":null}]})),
            "Missing required argument `edits[0].newText`."
        );
    }
}
