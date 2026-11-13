//! The four tools as the model is told about them (spec 7), and a model's call turned into a [`ToolCall`].

use dfh_provider::{ToolDef, validate};
use dfh_sandbox::TextEdit;
use serde_json::{Value, json};

use crate::policy::Profile;
use crate::runner::ToolCall;

/// Each tool's name and description: the lines of the system prompt's `<tools>` block (spec 10).
const TOOLS: [(&str, &str); 4] = [
    ("read", "read a text file, an image, or a hexdump of a binary file"),
    ("write", "create or overwrite a file in the working directory"),
    ("edit", "replace exact text in a file"),
    ("exec", "run a program given as an argument list; set network=true only to download or look something up"),
];

/// The names and descriptions of the tools a profile offers, in the order of the system prompt; `triage` has
/// `read` and `exec` only (spec 6).
pub(crate) fn offered(profile: Profile) -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    TOOLS.iter().filter(move |(name, _)| profile == Profile::Analysis || matches!(*name, "read" | "exec"))
}

/// The tools a profile offers, in the order of the system prompt.
pub fn tool_defs(profile: Profile) -> Vec<ToolDef> {
    offered(profile)
        .map(|(name, description)| ToolDef {
            name: (*name).to_owned(),
            description: (*description).to_owned(),
            parameters: parameters(name),
        })
        .collect()
}

fn parameters(tool: &str) -> Value {
    let path = json!({"type": "string", "description": "Path, relative to the working directory or absolute"});
    match tool {
        "read" => object(
            &["path"],
            json!({
                "path": path,
                "offset": {"type": "integer", "description": "First line to show, from 1; for a binary file, the first byte, from 0"},
                "limit": {"type": "integer", "description": "Number of lines to show; for a binary file, number of bytes"},
            }),
        ),
        "write" => object(
            &["path", "content"],
            json!({"path": path, "content": {"type": "string", "description": "The complete new content of the file"}}),
        ),
        "edit" => {
            let edit = object(
                &["oldText", "newText"],
                json!({
                    "oldText": {"type": "string", "description": "Text that occurs exactly once in the file"},
                    "newText": {"type": "string", "description": "Its replacement"},
                }),
            );
            object(&["path", "edits"], json!({"path": path, "edits": {"type": "array", "items": edit}}))
        }
        _ => object(
            &["argv"],
            json!({
                "argv": {"type": "array", "items": {"type": "string"}, "description": "The program, then its arguments; no shell"},
                "network": {"type": "boolean", "description": "Whether the call needs the network"},
                "timeout": {"type": "integer", "description": "Seconds before the program is killed"},
            }),
        ),
    }
}

fn object(required: &[&str], properties: Value) -> Value {
    json!({"type": "object", "additionalProperties": false, "required": required, "properties": properties})
}

/// The sentence naming the tools a profile offers, for error results that send the model back to them.
pub(crate) fn tool_list(profile: Profile) -> String {
    let names: Vec<&str> = offered(profile).map(|(name, _)| *name).collect();
    format!("The tools are: {}.", names.join(", "))
}

/// A model's tool call, validated and coerced, or the `policy.by` value and the message of its rejection.
pub fn parse_tool_call(name: &str, arguments: Value, profile: Profile) -> Result<ToolCall, (&'static str, String)> {
    let defs = tool_defs(profile);
    let Some(def) = defs.iter().find(|def| def.name == name) else {
        return Err(("unknown_tool", format!("No tool named `{name}`. {}", tool_list(profile))));
    };
    let arguments = validate(&def.parameters, arguments).map_err(|message| ("invalid", message))?;
    let call = match name {
        "read" => ToolCall::Read {
            path: text(&arguments, "path")?,
            offset: count(&arguments, "offset")?,
            limit: count(&arguments, "limit")?,
        },
        "write" => ToolCall::Write { path: text(&arguments, "path")?, content: text(&arguments, "content")? },
        "edit" => {
            let edits = arguments.get("edits").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
            let edits = edits
                .iter()
                .map(|edit| Ok(TextEdit { old_text: text(edit, "oldText")?, new_text: text(edit, "newText")? }))
                .collect::<Result<Vec<_>, _>>()?;
            ToolCall::Edit { path: text(&arguments, "path")?, edits }
        }
        _ => {
            let argv = arguments.get("argv").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
            let argv = argv.iter().map(|item| item.as_str().map(str::to_owned)).collect::<Option<Vec<_>>>();
            let argv = argv.filter(|argv| !argv.is_empty());
            let Some(argv) = argv else {
                return Err(("invalid", "`argv` must name a program.".to_owned()));
            };
            ToolCall::Exec {
                argv,
                network: arguments.get("network").and_then(Value::as_bool).unwrap_or(false),
                timeout: count(&arguments, "timeout")?,
            }
        }
    };
    Ok(call)
}

/// A string argument; after validation only a missing one can fail.
fn text(arguments: &Value, key: &str) -> Result<String, (&'static str, String)> {
    match arguments.get(key).and_then(Value::as_str) {
        Some(text) => Ok(text.to_owned()),
        None => Err(("invalid", format!("Missing required argument `{key}`."))),
    }
}

/// An optional integer argument that must not be negative.
fn count(arguments: &Value, key: &str) -> Result<Option<u64>, (&'static str, String)> {
    match arguments.get(key) {
        None => Ok(None),
        Some(value) => {
            value.as_u64().map(Some).ok_or_else(|| ("invalid", format!("Argument `{key}` must not be negative.")))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn required(def: &ToolDef) -> Vec<&str> {
        def.parameters["required"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect()
    }

    /// The property names, sorted: `serde_json` keeps object keys in sorted order in this workspace.
    fn properties(def: &ToolDef) -> Vec<&str> {
        def.parameters["properties"].as_object().unwrap().keys().map(String::as_str).collect()
    }

    fn sorted(mut names: Vec<&str>) -> Vec<&str> {
        names.sort_unstable();
        names
    }

    #[test]
    fn the_four_tools_have_the_parameters_of_the_spec() {
        let defs = tool_defs(Profile::Analysis);
        assert_eq!(defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["read", "write", "edit", "exec"]);
        assert_eq!(required(&defs[0]), ["path"]);
        assert_eq!(properties(&defs[0]), sorted(vec!["path", "offset", "limit"]));
        assert_eq!(required(&defs[1]), ["path", "content"]);
        assert_eq!(properties(&defs[1]), sorted(vec!["path", "content"]));
        assert_eq!(required(&defs[2]), ["path", "edits"]);
        assert_eq!(properties(&defs[2]), sorted(vec!["path", "edits"]));
        let edit = &defs[2].parameters["properties"]["edits"]["items"];
        assert_eq!(edit["required"], json!(["oldText", "newText"]));
        assert_eq!(edit["additionalProperties"], json!(false));
        assert_eq!(required(&defs[3]), ["argv"]);
        assert_eq!(properties(&defs[3]), sorted(vec!["argv", "network", "timeout"]));
        assert_eq!(defs[3].parameters["properties"]["timeout"]["type"], "integer");
        for def in &defs {
            assert_eq!(def.parameters["additionalProperties"], json!(false), "{}", def.name);
        }
        let descriptions: Vec<&str> = defs.iter().map(|d| d.description.as_str()).collect();
        assert_eq!(
            descriptions,
            [
                "read a text file, an image, or a hexdump of a binary file",
                "create or overwrite a file in the working directory",
                "replace exact text in a file",
                "run a program given as an argument list; set network=true only to download or look something up",
            ]
        );
    }

    #[test]
    fn triage_offers_only_read_and_exec() {
        let defs = tool_defs(Profile::Triage);
        assert_eq!(defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["read", "exec"]);
        assert_eq!(defs, [tool_defs(Profile::Analysis)[0].clone(), tool_defs(Profile::Analysis)[3].clone()]);
    }

    #[test]
    fn arguments_are_validated_and_coerced_into_a_tool_call() {
        let analysis = Profile::Analysis;
        assert_eq!(
            parse_tool_call("exec", json!({"argv": "[\"ls\"]", "network": "true"}), analysis),
            Ok(ToolCall::Exec { argv: vec!["ls".into()], network: true, timeout: None })
        );
        assert_eq!(
            parse_tool_call("exec", json!({"argv": ["sleep", "1"], "timeout": "30"}), analysis),
            Ok(ToolCall::Exec { argv: vec!["sleep".into(), "1".into()], network: false, timeout: Some(30) })
        );
        assert_eq!(
            parse_tool_call("exec", json!({"argv": []}), analysis),
            Err(("invalid", "`argv` must name a program.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("exec", json!({"argv": ["ls"], "timeout": -1}), analysis),
            Err(("invalid", "Argument `timeout` must not be negative.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("read", json!({"path": "a", "offset": "10"}), analysis),
            Ok(ToolCall::Read { path: "a".into(), offset: Some(10), limit: None })
        );
        assert_eq!(
            parse_tool_call("read", json!({}), analysis),
            Err(("invalid", "Missing required argument `path`.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("read", json!({"path": "a", "lines": 3}), analysis),
            Err(("invalid", "Unknown argument `lines`. Known arguments: limit, offset, path.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("write", json!({"path": "out.txt", "content": "x"}), analysis),
            Ok(ToolCall::Write { path: "out.txt".into(), content: "x".into() })
        );
        assert_eq!(
            parse_tool_call("edit", json!({"path": "a", "edits": [{"oldText": "x", "newText": "y"}]}), analysis),
            Ok(ToolCall::Edit {
                path: "a".into(),
                edits: vec![TextEdit { old_text: "x".into(), new_text: "y".into() }]
            })
        );
        assert_eq!(
            parse_tool_call("edit", json!({"path": "a", "edits": [{"oldText": "x"}]}), analysis),
            Err(("invalid", "Missing required argument `edits[0].newText`.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("bash", json!({"command": "ls"}), analysis),
            Err(("unknown_tool", "No tool named `bash`. The tools are: read, write, edit, exec.".to_owned()))
        );
        assert_eq!(
            parse_tool_call("write", json!({"path": "a", "content": "x"}), Profile::Triage),
            Err(("unknown_tool", "No tool named `write`. The tools are: read, exec.".to_owned()))
        );
    }
}
