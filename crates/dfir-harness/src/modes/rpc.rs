//! RPC mode (I9): one JSON command per line on stdin, one JSON response or event per line on stdout. Nothing else
//! is written to stdout.

use std::collections::HashSet;

use dfh_agent::{AgentHandle, Answer, Event};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinSet;

use super::{Ending, Output, Signals};
use crate::commands::print;
use crate::error::{CliError, Result};

const ANSWERS: &str = "`answer` must be one of: once, directory, always, deny.";

/// Serves commands and forwards events until stdin closes, a signal arrives or the reader of stdout has gone.
pub(super) async fn serve(
    handle: &AgentHandle,
    events: &mut UnboundedReceiver<Event>,
    output: &mut Output,
    signals: &mut Signals,
) -> Result<Ending> {
    // Lines as bytes: one that is not UTF-8 is answered like any other malformed line.
    let mut lines = BufReader::new(tokio::io::stdin()).split(b'\n');
    // The questions the client has been shown and not yet seen resolved.
    let mut open: HashSet<String> = HashSet::new();
    let mut pending = JoinSet::new();
    loop {
        tokio::select! {
            () = signals.any() => return Ok(Ending::Signalled),
            event = events.recv() => {
                let Some(event) = event else {
                    return Err(CliError::Message("The agent stopped while it was serving commands.".into()));
                };
                match &event {
                    Event::ApprovalRequest { question } => {
                        open.insert(question.id.clone());
                    }
                    Event::ApprovalResolved { id, .. } => {
                        open.remove(id);
                    }
                    _ => {}
                }
                output.show(&event)?;
                if !output.stdout_open {
                    return Ok(Ending::Closed);
                }
            }
            line = lines.next_segment() => match line.map(|line| line.map(String::from_utf8)) {
                Ok(Some(Ok(line))) if line.trim().is_empty() => {}
                Ok(Some(Ok(line))) => {
                    if !command(handle, &line, &open, &mut pending)? {
                        return Ok(Ending::Closed);
                    }
                }
                Ok(Some(Err(_))) => {
                    if !Asked::nobody().respond(Err(not_an_object(Some("it is not UTF-8"))))? {
                        return Ok(Ending::Closed);
                    }
                }
                // The client has gone: what runs is aborted, and the caller closes and seals the session.
                // Commands read before the end are still answered: the agent stops only after them.
                Ok(None) => {
                    let _ = handle.abort();
                    while pending.join_next().await.is_some() {}
                    return Ok(Ending::Eof);
                }
                Err(error) => {
                    return Err(CliError::Message(format!("The commands could not be read from stdin: {error}.")));
                }
            },
        }
    }
}

/// Who a response is for.
#[derive(Clone)]
struct Asked {
    id: Value,
    name: Value,
}

impl Asked {
    /// For a line that names neither an id nor a command.
    fn nobody() -> Asked {
        Asked { id: Value::Null, name: Value::Null }
    }

    /// Writes the response line; `false` when the reader of stdout has gone.
    fn respond(&self, result: std::result::Result<Value, String>) -> Result<bool> {
        let mut response = Map::new();
        response.insert("type".into(), json!("response"));
        response.insert("id".into(), self.id.clone());
        response.insert("command".into(), self.name.clone());
        match result {
            Ok(data) => {
                response.insert("success".into(), json!(true));
                response.insert("data".into(), data);
            }
            Err(error) => {
                response.insert("success".into(), json!(false));
                response.insert("error".into(), json!(error));
            }
        }
        print(&format!("{}\n", Value::Object(response)))
    }
}

/// Answers one command line. What only tells the agent something is answered at once, so that the response comes
/// before any event it causes; what waits for the agent is answered from a task of its own, so that an abort or an
/// approval is still read meanwhile.
fn command(handle: &AgentHandle, line: &str, open: &HashSet<String>, pending: &mut JoinSet<()>) -> Result<bool> {
    let fields = match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(fields)) => fields,
        Ok(_) => return Asked::nobody().respond(Err(not_an_object(None))),
        Err(error) => return Asked::nobody().respond(Err(not_an_object(Some(&error.to_string())))),
    };
    let id = fields.get("id").cloned().unwrap_or(Value::Null);
    let Some(name) = fields.get("type").and_then(Value::as_str) else {
        return Asked { id, name: Value::Null }.respond(Err("A command needs `type`.".into()));
    };
    let asked = Asked { id, name: json!(name) };
    let text = |key: &str| {
        fields.get(key).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| format!("`{name}` needs `{key}`."))
    };
    let message = || {
        text("message").and_then(|message| {
            if message.trim().is_empty() {
                return Err(format!("`{name}` needs a non-empty `message`."));
            }
            Ok(message)
        })
    };
    let told = |sent: dfh_agent::Result<()>| sent.map(|()| Value::Null).map_err(|error| error.to_string());
    let handle = handle.clone();
    let result = match name {
        "prompt" => message().and_then(|message| {
            let images = images(fields.get("images"))?;
            handle.prompt(message, images);
            Ok(Value::Null)
        }),
        "steer" => message().and_then(|message| told(handle.steer(message))),
        "follow_up" => message().and_then(|message| told(handle.follow_up(message))),
        "abort" => told(handle.abort()),
        "approval_response" => text("approval").and_then(|approval| {
            let answer = answer(fields.get("answer").and_then(Value::as_str), fields.get("note"))?;
            if !open.contains(&approval) {
                return Err(format!("No question with the id `{approval}` is open."));
            }
            handle.answer(approval, answer);
            Ok(Value::Null)
        }),
        "get_state" => return Ok(later(pending, asked, async move { encode(handle.state().await) })),
        "get_messages" => {
            return Ok(later(pending, asked, async move {
                let messages = handle.messages().await.map_err(|error| error.to_string())?;
                Ok(messages.into_iter().map(|(entry, message)| json!({"entry": entry, "message": message})).collect())
            }));
        }
        "get_tree" => return Ok(later(pending, asked, async move { encode(handle.tree().await) })),
        "compact" => return Ok(later(pending, asked, async move { encode(handle.compact().await) })),
        "seal" => {
            return Ok(later(pending, asked, async move {
                let sealed = handle.seal().await.map_err(|error| error.to_string())?;
                Ok(sealed.map_or(Value::Null, |seal| {
                    json!({"file": seal.file, "tree_size": seal.tree_size, "root_hash": seal.root_hash,
                           "signed": seal.signed, "copy": seal.copy, "warning": seal.warning})
                }))
            }));
        }
        "set_model" => match text("model") {
            Ok(model) => return Ok(later(pending, asked, async move { encode(handle.set_model(model).await) })),
            Err(missing) => Err(missing),
        },
        "branch" => match text("entry") {
            Ok(entry) => return Ok(later(pending, asked, async move { encode(handle.branch(entry).await) })),
            Err(missing) => Err(missing),
        },
        "label" => match (text("entry"), fields.get("label")) {
            (Ok(entry), Some(Value::String(label))) => {
                let label = Some(label.clone());
                return Ok(later(pending, asked, async move { encode(handle.label(entry, label).await) }));
            }
            (Ok(entry), Some(Value::Null)) => {
                return Ok(later(pending, asked, async move { encode(handle.label(entry, None).await) }));
            }
            (Ok(_), _) => Err("`label` needs `label`, a text or null.".to_owned()),
            (Err(missing), _) => Err(missing),
        },
        other => Err(format!("Unknown command `{other}`.")),
    };
    asked.respond(result)
}

/// Answers `asked` when `work` is done; always `true`: whether stdout is still read shows at the next event.
fn later(
    pending: &mut JoinSet<()>,
    asked: Asked,
    work: impl Future<Output = std::result::Result<Value, String>> + Send + 'static,
) -> bool {
    pending.spawn(async move {
        if let Err(error) = asked.respond(work.await) {
            tracing::warn!(%error, "a response could not be written");
        }
    });
    true
}

fn encode<T: serde::Serialize>(result: dfh_agent::Result<T>) -> std::result::Result<Value, String> {
    let value = result.map_err(|error| error.to_string())?;
    serde_json::to_value(value).map_err(|error| format!("The answer could not be encoded as JSON: {error}."))
}

fn not_an_object(why: Option<&str>) -> String {
    match why {
        Some(why) => format!("The line is not a JSON object: {}.", why.trim_end_matches('.')),
        None => "The line is not a JSON object.".into(),
    }
}

fn images(value: Option<&Value>) -> std::result::Result<Vec<(String, String)>, String> {
    let malformed = || "`prompt` needs `images` as a list of {mime, data}.".to_owned();
    let Some(value) = value.filter(|value| !value.is_null()) else { return Ok(Vec::new()) };
    value
        .as_array()
        .ok_or_else(malformed)?
        .iter()
        .map(|image| match (image["mime"].as_str(), image["data"].as_str()) {
            (Some(mime), Some(data)) => Ok((mime.to_owned(), data.to_owned())),
            _ => Err(malformed()),
        })
        .collect()
}

fn answer(word: Option<&str>, note: Option<&Value>) -> std::result::Result<Answer, String> {
    let note = match note {
        None | Some(Value::Null) => None,
        Some(Value::String(note)) => Some(note.clone()),
        Some(_) => return Err("`note` must be a text.".into()),
    };
    let answer = match word {
        Some("once") => Answer::Once,
        Some("directory") => Answer::Directory,
        Some("always") => Answer::Always,
        Some("deny") => return Ok(Answer::Deny { note }),
        _ => return Err(ANSWERS.into()),
    };
    if note.is_some() {
        return Err("`note` goes with the answer `deny` only.".into());
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_one_of_four_words_and_only_deny_takes_a_note() {
        assert_eq!(answer(Some("once"), None), Ok(Answer::Once));
        assert_eq!(answer(Some("directory"), Some(&Value::Null)), Ok(Answer::Directory));
        assert_eq!(answer(Some("always"), None), Ok(Answer::Always));
        assert_eq!(answer(Some("deny"), Some(&json!("no"))), Ok(Answer::Deny { note: Some("no".into()) }));
        assert_eq!(answer(Some("deny"), None), Ok(Answer::Deny { note: None }));
        assert_eq!(answer(Some("yes"), None), Err(ANSWERS.into()));
        assert_eq!(answer(None, None), Err(ANSWERS.into()));
        assert_eq!(answer(Some("once"), Some(&json!("x"))), Err("`note` goes with the answer `deny` only.".into()));
    }
}
