//! Tool calls written as `<tool_call>` text.
use super::repair_json;
use serde_json::Value;

/// Finds `<tool_call>{"name": …, "arguments": {…}}</tool_call>` tags in `text`. Returns the text with
/// the tags removed and the calls in order, or `None` when there is no tag or any tag cannot be read
/// (then the text stays as it is and nothing runs).
#[allow(dead_code)] // used by the streaming clients (tasks 5 and 6)
pub(crate) fn text_tool_calls(text: &str) -> Option<(String, Vec<(String, Value)>)> {
    const OPEN: &str = "<tool_call>";
    const CLOSE: &str = "</tool_call>";
    if !text.contains(OPEN) {
        return None;
    }
    let mut rest = String::new();
    let mut calls = Vec::new();
    let mut tail = text;
    while let Some(start) = tail.find(OPEN) {
        rest.push_str(&tail[..start]);
        let after = &tail[start + OPEN.len()..];
        let end = after.find(CLOSE)?;
        calls.push(read_call(&after[..end])?);
        tail = &after[end + CLOSE.len()..];
    }
    rest.push_str(tail);
    Some((rest.trim().to_string(), calls))
}

/// `{"name": …, "arguments": {…}}`; the arguments may also be a string holding JSON.
fn read_call(content: &str) -> Option<(String, Value)> {
    let Value::Object(mut object) = repair_json(content).ok()? else {
        return None;
    };
    let Some(Value::String(name)) = object.remove("name") else {
        return None;
    };
    let arguments = match object.remove("arguments") {
        None => Value::Object(serde_json::Map::new()),
        Some(Value::String(raw)) => repair_json(&raw).ok()?,
        Some(other) => other,
    };
    Some((name, arguments))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_tool_call_tag_in_the_text_is_recovered() {
        let (rest, calls) = text_tool_calls(
            "I'll look.\n<tool_call>{\"name\": \"read\", \"arguments\": {\"path\": \"a\"}}</tool_call>",
        )
        .unwrap();
        assert_eq!(rest, "I'll look.");
        assert_eq!(calls, vec![("read".to_string(), json!({"path": "a"}))]);
    }

    #[test]
    fn several_tags_give_several_calls_in_order() {
        let text = "one <tool_call>{\"name\":\"read\",\"arguments\":{\"path\":\"a\"}}</tool_call>\n\
                    <tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"ls\"}}\n</tool_call> done";
        let (rest, calls) = text_tool_calls(text).unwrap();
        assert_eq!(rest, "one \n done");
        assert_eq!(
            calls,
            vec![("read".to_string(), json!({"path": "a"})), ("bash".to_string(), json!({"command": "ls"}))]
        );
    }

    #[test]
    fn a_tag_without_arguments_is_a_call_with_an_empty_object() {
        let (rest, calls) = text_tool_calls("<tool_call>{\"name\":\"ls\"}</tool_call>").unwrap();
        assert_eq!(rest, "");
        assert_eq!(calls, vec![("ls".to_string(), json!({}))]);
    }

    #[test]
    fn a_tag_whose_content_cannot_be_repaired_is_left_in_the_text() {
        assert_eq!(text_tool_calls("<tool_call>{\"name\": \"read\", </tool_call>"), None);
        assert_eq!(text_tool_calls("<tool_call>{\"arguments\": {}}</tool_call>"), None);
        assert_eq!(text_tool_calls("<tool_call>{\"name\":\"read\"}"), None);
        // One bad tag among good ones: nothing is recovered, so no partial set of calls runs.
        let mixed = "<tool_call>{\"name\":\"a\"}</tool_call><tool_call>nope</tool_call>";
        assert_eq!(text_tool_calls(mixed), None);
    }

    #[test]
    fn text_without_a_tag_is_none() {
        assert_eq!(text_tool_calls("Just an answer."), None);
        assert_eq!(text_tool_calls(""), None);
    }

    #[test]
    fn other_text_formats_are_not_recognised() {
        assert_eq!(text_tool_calls("```json\n{\"name\":\"read\",\"arguments\":{}}\n```"), None);
        assert_eq!(text_tool_calls("<function=read><parameter=path>a</parameter></function>"), None);
        assert_eq!(text_tool_calls("[TOOL_CALLS][{\"name\":\"read\",\"arguments\":{}}]"), None);
    }
}
