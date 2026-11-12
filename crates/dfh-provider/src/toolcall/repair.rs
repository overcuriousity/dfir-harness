//! Repair of nearly valid argument JSON.
use serde_json::Value;

/// Parses a tool call's argument text. Valid JSON is returned as it is; an empty text is an empty
/// object; otherwise raw control characters inside strings are escaped and a backslash that does not
/// start a valid escape is doubled, and the text is parsed again. The error names the position as
/// serde_json does, counted in the repaired text.
pub fn repair_json(text: &str) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    if let Ok(value) = serde_json::from_str(text) {
        return Ok(value);
    }
    serde_json::from_str(&escape_strings(text)).map_err(|error| format!("The arguments are not valid JSON: {error}"))
}

/// One pass over the text: inside a string, raw control characters become escapes and a backslash
/// that does not start a valid escape is doubled.
fn escape_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut in_string = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if !in_string {
            in_string = c == '"';
            out.push(c);
            continue;
        }
        match c {
            '"' => {
                in_string = false;
                out.push(c);
            }
            '\\' => match chars.peek().copied() {
                Some('u') if !four_hex_follow(&chars) => out.push_str("\\\\"),
                Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' | 'u') => {
                    out.push(c);
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                _ => out.push_str("\\\\"),
            },
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Whether the iterator, positioned on the `u` of a `\u` escape, has `u` and four hex digits next.
fn four_hex_follow(chars: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut ahead = chars.clone();
    ahead.next() == Some('u') && (0..4).all(|_| ahead.next().is_some_and(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valid_json_is_returned_unchanged() {
        let text = r#"{"a": [1, 2.5, null, true], "b": {"c": "d"}}"#;
        assert_eq!(repair_json(text).unwrap(), serde_json::from_str::<Value>(text).unwrap());
    }

    #[test]
    fn an_empty_argument_text_is_an_empty_object() {
        assert_eq!(repair_json("").unwrap(), json!({}));
        assert_eq!(repair_json("  \n").unwrap(), json!({}));
    }

    #[test]
    fn a_raw_newline_or_tab_inside_a_string_is_escaped() {
        assert_eq!(repair_json("{\"content\": \"a\nb\tc\"}").unwrap(), json!({"content": "a\nb\tc"}));
        assert_eq!(repair_json("{\"content\": \"a\r\u{1}\"}").unwrap(), json!({"content": "a\r\u{1}"}));
    }

    #[test]
    fn an_invalid_backslash_escape_keeps_its_backslash() {
        assert_eq!(repair_json(r#"{"path": "C:\Users\x"}"#).unwrap(), json!({"path": "C:\\Users\\x"}));
    }

    #[test]
    fn a_u_escape_needs_four_hex_digits_else_the_backslash_is_doubled() {
        assert_eq!(repair_json(r#"{"path": "C:\users\dir"}"#).unwrap(), json!({"path": "C:\\users\\dir"}));
        assert_eq!(repair_json(r#"{"a": "\u12"}"#).unwrap(), json!({"a": "\\u12"}));
        assert_eq!(repair_json(r#"{"a": "\u12zz"}"#).unwrap(), json!({"a": "\\u12zz"}));
        assert_eq!(repair_json(r#"{"a": "\u00e4 C:\users"}"#).unwrap(), json!({"a": "ä C:\\users"}));
    }

    #[test]
    fn valid_escapes_are_left_alone() {
        let text = r#"{"a": "l1\nl2 \"q\" back\\slash \u00e4 \/ \t"}"#;
        assert_eq!(repair_json(text).unwrap(), json!({"a": "l1\nl2 \"q\" back\\slash ä / \t"}));
        // A bad escape next to good ones: only the bad one changes.
        assert_eq!(repair_json("{\"a\": \"x\\\\ \\q \\n\n\"}").unwrap(), json!({"a": "x\\ \\q \n\n"}));
    }

    #[test]
    fn text_that_cannot_be_repaired_is_an_error_naming_the_position() {
        let error = repair_json(r#"{"a": "#).unwrap_err();
        assert!(error.contains("line 1"), "{error}");
        assert!(error.contains("column"), "{error}");
    }
}
