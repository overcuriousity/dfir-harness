#![allow(clippy::unwrap_used, clippy::expect_used)]

//! RPC mode (I9): commands as JSON lines on stdin, responses and events as JSON lines on stdout.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use common::*;
use dfh_provider::testkit::Reply;
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(60);

/// The binary in RPC mode: lines written to its stdin, lines read from its stdout by a thread.
struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// Every line read so far, as it came.
    raw: Vec<String>,
    /// Events read while waiting for a response.
    events: Vec<Value>,
}

impl Client {
    fn start(env: &Env, extra: &[&str]) -> Client {
        let mut args = vec!["--mode", "rpc"];
        args.extend_from_slice(extra);
        let mut command = env.command(&args);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Client { stdin: child.stdin.take(), child, lines, raw: Vec::new(), events: Vec::new() }
    }

    fn send(&mut self, command: Value) {
        self.send_raw(&command.to_string());
    }

    fn send_raw(&mut self, line: &str) {
        self.send_bytes(line.as_bytes());
    }

    fn send_bytes(&mut self, line: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn line(&mut self) -> Value {
        let line = self.lines.recv_timeout(WAIT).expect("a line within a minute");
        let value = serde_json::from_str(&line).unwrap_or_else(|error| panic!("not JSON ({error}): {line}"));
        self.raw.push(line);
        value
    }

    /// The response to the command `id`; events before it are kept in `events`.
    fn response(&mut self, id: &str) -> Value {
        loop {
            let value = self.line();
            if value["type"] == "response" {
                assert_eq!(value["id"], id, "{value}");
                return value;
            }
            self.events.push(value);
        }
    }

    /// Sends `command` with the id `id` and returns its response.
    fn call(&mut self, id: &str, mut command: Value) -> Value {
        command["id"] = json!(id);
        self.send(command);
        self.response(id)
    }

    /// The data of a successful `call`.
    fn ok(&mut self, id: &str, command: Value) -> Value {
        let response = self.call(id, command);
        assert_eq!(response["success"], true, "{response}");
        response["data"].clone()
    }

    /// The next event of `kind`, from those kept or from the stream.
    fn event(&mut self, kind: &str) -> Value {
        if let Some(at) = self.events.iter().position(|event| event["type"] == kind) {
            return self.events.drain(..=at).next_back().unwrap();
        }
        loop {
            let value = self.line();
            assert_ne!(value["type"], "response", "an unexpected response while waiting for {kind}: {value}");
            if value["type"] == kind {
                return value;
            }
        }
    }

    /// Closes stdin and waits for the exit: the code and stderr.
    fn close(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let code = self.child.wait().unwrap().code().unwrap_or(-1);
        let mut stderr = String::new();
        self.child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
        (code, stderr)
    }
}

fn slow(t: &str) -> Reply {
    Reply::Slow(vec![t.into(), "!".into()], Duration::from_millis(500))
}

fn stalling() -> Reply {
    Reply::Slow(vec!["Hel".into(), "lo".into()], Duration::from_secs(20))
}

fn session_dir(stderr: &str) -> PathBuf {
    stderr.lines().find_map(|line| line.strip_prefix("session: ")).map(PathBuf::from).unwrap()
}

#[test]
fn every_response_carries_the_id_and_name_of_its_command() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    let response = client.call("7", json!({"type": "get_state"}));
    assert_eq!(response["type"], "response");
    assert_eq!((response["id"].as_str(), response["command"].as_str()), (Some("7"), Some("get_state")));
    assert_eq!(response["success"], true);
    let state = &response["data"];
    assert_eq!(state["model"], "local");
    assert_eq!(
        (state["busy"].as_bool(), state["steering"].as_u64(), state["follow_ups"].as_u64()),
        (Some(false), Some(0), Some(0))
    );
    assert_eq!((state["network"].as_str(), state["profile"].as_str()), (Some("public"), Some("analysis")));
    assert!(state["session_id"].is_string() && state["layers"]["level"].is_string(), "{state}");
    assert_eq!(state["context_window"], 65536);
    let (code, stderr) = client.close();
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(state["session_dir"].as_str().unwrap(), session_dir(&stderr).to_str().unwrap());
}

#[test]
fn prompt_answers_at_once_and_the_events_of_the_run_follow() {
    let env = Env::new(vec![text("hello")]);
    let mut client = Client::start(&env, &[]);
    assert_eq!(client.ok("1", json!({"type": "prompt", "message": "hi"})), Value::Null);
    assert!(client.events.is_empty(), "the response comes before the run's events: {:?}", client.events);
    assert_eq!(client.event("run_start"), json!({"type": "run_start"}));
    let said = client.event("message_end");
    assert_eq!((&said["message"]["role"], &said["message"]["content"][0]["text"]), (&json!("user"), &json!("hi")));
    let end = client.event("message_end");
    assert_eq!(end["message"]["content"], json!([{"type": "text", "text": "hello"}]));
    assert_eq!(client.event("run_end")["outcome"], "done");
    let (code, stderr) = client.close();
    assert_eq!(code, 0, "{stderr}");
    verified(&env, &session_dir(&stderr));
}

#[test]
fn get_messages_returns_the_branch_with_entry_ids() {
    let env = Env::new(vec![text("hello")]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "hi"}));
    client.event("run_end");
    let messages = client.ok("2", json!({"type": "get_messages"}));
    let list = messages.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["message"], json!({"role": "user", "content": [{"type": "text", "text": "hi"}]}));
    assert_eq!(list[1]["message"]["role"], "assistant");
    let (_, stderr) = client.close();
    let logged: Vec<String> = entries(&session_dir(&stderr))
        .iter()
        .filter(|entry| entry["type"] == "message")
        .map(|entry| entry["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(logged, [list[0]["entry"].as_str().unwrap(), list[1]["entry"].as_str().unwrap()]);
}

#[test]
fn steer_and_follow_up_reach_the_running_agent() {
    let env = Env::new(vec![slow("first"), text("second"), text("third")]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "go"}));
    client.event("message_delta");
    client.ok("2", json!({"type": "follow_up", "message": "afterwards"}));
    client.ok("3", json!({"type": "steer", "message": "first this"}));
    assert_eq!(client.event("queue"), json!({"type": "queue", "steering": 0, "follow_ups": 1}));
    assert_eq!(client.event("queue"), json!({"type": "queue", "steering": 1, "follow_ups": 1}));
    client.event("run_end");
    let received = env.received();
    assert_eq!(received.len(), 3);
    assert!(received[1].contains("first this") && !received[1].contains("afterwards"), "{}", received[1]);
    assert!(received[2].contains("afterwards"));
    client.close();
}

#[test]
fn abort_ends_the_run_with_outcome_aborted() {
    let env = Env::new(vec![stalling()]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "go"}));
    client.event("message_delta");
    assert_eq!(client.ok("2", json!({"type": "abort"})), Value::Null);
    assert_eq!(client.event("run_end")["outcome"], "aborted");
    // While idle it succeeds as well.
    assert_eq!(client.ok("3", json!({"type": "abort"})), Value::Null);
    assert_eq!(client.close().0, 0);
}

fn sh_call() -> Reply {
    Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["sh","-c","echo from-the-shell"]}"#.into())])
}

#[test]
fn an_approval_is_forwarded_and_answered_by_the_client() {
    let env = Env::new(vec![sh_call(), text("done")]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "go"}));
    let question = client.event("approval_request")["question"].clone();
    assert_eq!((question["id"].as_str(), question["kind"].as_str()), (Some("a1"), Some("exec")));
    assert_eq!(question["detail"]["argv"], json!(["sh", "-c", "echo from-the-shell"]));
    assert!(question["subject"].as_str().unwrap().ends_with("sh"), "{question}");
    assert_eq!(client.ok("2", json!({"type": "approval_response", "approval": "a1", "answer": "once"})), Value::Null);
    assert_eq!(client.event("approval_resolved"), json!({"type": "approval_resolved", "id": "a1", "answer": "once"}));
    let end = client.event("tool_end");
    assert!(end["text"].as_str().unwrap().contains("from-the-shell"), "{end}");
    assert_eq!(client.event("run_end")["outcome"], "done");
    client.close();
}

#[test]
fn an_approval_answer_with_a_note_denies_with_that_note() {
    let env = Env::new(vec![sh_call(), text("understood")]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "go"}));
    client.event("approval_request");
    let refused =
        client.call("2", json!({"type": "approval_response", "approval": "a1", "answer": "once", "note": "x"}));
    assert_eq!(refused["error"], "`note` goes with the answer `deny` only.");
    let unknown = client.call("3", json!({"type": "approval_response", "approval": "a1", "answer": "maybe"}));
    assert_eq!(unknown["error"], "`answer` must be one of: once, directory, always, deny.");
    client.ok("4", json!({"type": "approval_response", "approval": "a1", "answer": "deny", "note": "use cat instead"}));
    let end = client.event("tool_end");
    assert!(end["text"].as_str().unwrap().contains("use cat instead"), "{end}");
    client.event("run_end");
    let (_, stderr) = client.close();
    let approval = entries(&session_dir(&stderr)).into_iter().find(|entry| entry["type"] == "approval").unwrap();
    assert_eq!(
        (approval["data"]["answer"].as_str(), approval["data"]["note"].as_str()),
        (Some("deny"), Some("use cat instead"))
    );
}

#[test]
fn set_model_compact_get_tree_branch_and_seal_work() {
    let env = Env::new(vec![text("one"), text("two")]);
    env.write_config(&format!(
        "default_model = \"local\"\n\n{}\n{}",
        env.model("local", "fake-model"),
        env.model("second", "other-model")
    ));
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "alpha-question"}));
    client.event("run_end");
    assert_eq!(client.ok("2", json!({"type": "set_model", "model": "second"})), Value::Null);
    assert_eq!(client.event("model_changed"), json!({"type": "model_changed", "model": "second"}));
    let unknown = client.call("3", json!({"type": "set_model", "model": "third"}));
    assert_eq!(unknown["error"], "No model named `third`. The models are: local, second.");
    let nothing = client.call("4", json!({"type": "compact"}));
    assert_eq!(
        (nothing["success"].as_bool(), nothing["error"].as_str()),
        (Some(false), Some("Nothing to compact yet."))
    );
    let tree = client.ok("5", json!({"type": "get_tree"}));
    let nodes = tree.as_array().unwrap();
    let kinds: Vec<&str> = nodes.iter().map(|node| node["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["session", "message", "model_request", "message", "model_change"]);
    assert_eq!(nodes[1]["summary"], "alpha-question");
    assert!(nodes.iter().all(|node| node["on_branch"] == true));
    let session = nodes[0]["id"].as_str().unwrap().to_string();
    assert_eq!(client.ok("6", json!({"type": "label", "entry": nodes[3]["id"], "label": "the answer"})), Value::Null);
    assert_eq!(client.ok("7", json!({"type": "branch", "entry": session})), Value::Null);
    let tree = client.ok("8", json!({"type": "get_tree"}));
    let nodes = tree.as_array().unwrap();
    assert_eq!(nodes[3]["label"], "the answer");
    // The session entry, and the record of the model in use, which the branch left behind did not carry along.
    let on_branch: Vec<&str> =
        nodes.iter().filter(|node| node["on_branch"] == true).map(|node| node["type"].as_str().unwrap()).collect();
    assert_eq!(on_branch, ["session", "model_change"]);
    let missing = client.call("9", json!({"type": "branch", "entry": "deadbeef"}));
    assert_eq!(missing["error"], "No entry of this session has the id `deadbeef`.");
    let sealed = client.ok("10", json!({"type": "seal"}));
    assert_eq!((sealed["tree_size"].as_u64(), sealed["signed"].as_bool()), (Some(7), Some(false)));
    assert!(sealed["file"].as_str().unwrap().ends_with(".json") && sealed["root_hash"].as_str().unwrap().len() == 64);
    assert_eq!(client.ok("11", json!({"type": "seal"}))["tree_size"], 7);
    // The branch from the session entry has no model change on it, and its request still goes to the model in use.
    client.ok("12", json!({"type": "prompt", "message": "again"}));
    client.event("run_end");
    assert!(env.received()[1].contains("other-model") && !env.received()[1].contains("alpha-question"));
    let (code, stderr) = client.close();
    assert_eq!(code, 0, "{stderr}");
    // The model in use is recorded on the new branch too, so its request rebuilds.
    verified(&env, &session_dir(&stderr));
}

#[test]
fn an_unknown_command_gets_an_error_response_and_the_process_keeps_serving() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    let response = client.call("1", json!({"type": "nope"}));
    assert_eq!(
        response,
        json!({"type": "response", "id": "1", "command": "nope", "success": false, "error": "Unknown command `nope`."})
    );
    client.ok("2", json!({"type": "get_state"}));
    assert_eq!(client.close().0, 0);
}

#[test]
fn a_line_that_is_not_json_gets_an_error_response_with_a_null_id() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    for line in ["this is not json", "[1, 2]", "{\"id\": \"5\"}"] {
        client.send_raw(line);
        let response = client.line();
        assert_eq!(
            (response["type"].as_str(), response["success"].as_bool()),
            (Some("response"), Some(false)),
            "{line}"
        );
        assert_eq!(response["command"], Value::Null, "{line}");
        let error = response["error"].as_str().unwrap();
        if line.starts_with('{') {
            assert_eq!((response["id"].as_str(), error), (Some("5"), "A command needs `type`."));
        } else {
            assert_eq!(response["id"], Value::Null, "{line}");
            assert!(error.starts_with("The line is not a JSON object"), "{error}");
        }
    }
    client.send_raw("");
    client.ok("2", json!({"type": "get_state"}));
    assert_eq!(client.close().0, 0);
}

#[test]
fn a_line_that_is_not_utf8_gets_an_error_response_and_the_process_keeps_serving() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    client.send_bytes(b"{\"id\":\"1\",\"type\":\"get_state\",\"x\":\"\xff\xfe\"}");
    assert_eq!(
        client.line(),
        json!({"type": "response", "id": null, "command": null, "success": false,
               "error": "The line is not a JSON object: it is not UTF-8."})
    );
    client.ok("2", json!({"type": "get_state"}));
    assert_eq!(client.close().0, 0);
}

#[test]
fn a_missing_field_is_named() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    for (command, error) in [
        (json!({"type": "prompt"}), "`prompt` needs `message`."),
        (json!({"type": "steer", "message": 7}), "`steer` needs `message`."),
        (json!({"type": "set_model"}), "`set_model` needs `model`."),
        (json!({"type": "branch"}), "`branch` needs `entry`."),
        (json!({"type": "approval_response", "answer": "once"}), "`approval_response` needs `approval`."),
        (
            json!({"type": "prompt", "message": "x", "images": [{"mime": "image/png"}]}),
            "`prompt` needs `images` as a list of {mime, data}.",
        ),
    ] {
        let response = client.call("1", command.clone());
        assert_eq!(
            (response["success"].as_bool(), response["error"].as_str()),
            (Some(false), Some(error)),
            "{command}"
        );
    }
    let (code, stderr) = client.close();
    assert_eq!(code, 0);
    assert_eq!(entries(&session_dir(&stderr)).len(), 2, "session and close: no command reached the agent");
}

#[test]
fn a_message_that_is_empty_or_blank_is_refused_and_starts_no_run() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    for (name, message) in [("prompt", ""), ("prompt", " \n\t"), ("steer", ""), ("follow_up", "  ")] {
        let response = client.call("1", json!({"type": name, "message": message}));
        assert_eq!(
            (response["success"].as_bool(), response["error"].as_str()),
            (Some(false), Some(format!("`{name}` needs a non-empty `message`.").as_str())),
            "{name} {message:?}"
        );
    }
    let state = client.ok("2", json!({"type": "get_state"}));
    assert_eq!(state["busy"], false);
    let (code, stderr) = client.close();
    assert_eq!(code, 0);
    assert_eq!(entries(&session_dir(&stderr)).len(), 2, "session and close: no message reached the agent");
    assert!(env.server.requests().is_empty());
}

#[test]
fn an_approval_response_for_an_unknown_id_is_an_error() {
    let env = Env::new(vec![]);
    let mut client = Client::start(&env, &[]);
    let response = client.call("1", json!({"type": "approval_response", "approval": "a9", "answer": "once"}));
    assert_eq!(response["error"], "No question with the id `a9` is open.");
    client.close();
}

#[test]
fn events_and_responses_are_whole_lines_and_never_interleave() {
    let env = Env::new(vec![Reply::Slow((0..200).map(|n| format!("piece {n} ")).collect(), Duration::from_millis(2))]);
    let mut client = Client::start(&env, &[]);
    client.ok("p", json!({"type": "prompt", "message": "go"}));
    // Responses of commands that are answered on other tasks, while the stream prints deltas.
    for n in 0..100 {
        client.send(json!({"id": format!("s{n}"), "type": if n % 2 == 0 { "get_state" } else { "get_tree" }}));
    }
    let mut responses = 0;
    let mut ended = false;
    while responses < 100 || !ended {
        // `line` fails on anything that is not one JSON value.
        let value = client.line();
        match value["type"].as_str().unwrap() {
            "response" => responses += 1,
            "run_end" => ended = true,
            _ => {}
        }
    }
    assert!(client.raw.iter().filter(|line| line.contains("message_delta")).count() >= 200);
    client.close();
}

#[test]
fn closing_stdin_aborts_closes_and_seals_and_exits_0() {
    let env = Env::new(vec![stalling()]);
    let mut client = Client::start(&env, &[]);
    client.ok("1", json!({"type": "prompt", "message": "go"}));
    client.event("message_delta");
    let started = std::time::Instant::now();
    let (code, stderr) = client.close();
    assert_eq!(code, 0, "{stderr}");
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    let dir = session_dir(&stderr);
    let logged = entries(&dir);
    assert_eq!(types(&logged), ["session", "message", "model_request", "message", "close"]);
    assert_eq!(logged[3]["data"]["stop"], "aborted");
    assert!(sealed_to_the_end(&dir));
}

#[test]
fn rpc_mode_can_resume_a_session() {
    let env = Env::new(vec![text("ok"), text("42")]);
    let first = env.run(&["-p", "remember 42"], None);
    let dir = first.session_dir();
    let id = dir.file_name().unwrap().to_str().unwrap().split_once('_').unwrap().1.to_string();
    let mut client = Client::start(&env, &["-r", &id]);
    let messages = client.ok("1", json!({"type": "get_messages"}));
    assert_eq!(messages.as_array().unwrap().len(), 2);
    client.ok("2", json!({"type": "prompt", "message": "what was it?"}));
    client.event("run_end");
    assert!(env.received()[1].contains("remember 42"));
    let (code, stderr) = client.close();
    assert_eq!((code, session_dir(&stderr)), (0, dir.clone()));
    verified(&env, &dir);
}

#[test]
fn a_prompt_argument_is_refused_in_rpc_mode() {
    let env = Env::new(vec![]);
    let ran = env.run(&["--mode", "rpc", "hello"], Some(""));
    assert_eq!((ran.code, ran.stdout.as_str()), (2, ""));
    assert_eq!(ran.stderr, "RPC mode takes its prompts as commands on stdin, not as an argument.\n");
    assert!(env.sessions().is_empty());
}

#[test]
fn r_without_an_id_is_a_usage_error_in_rpc_mode_and_stdout_stays_empty() {
    let env = Env::new(vec![text("ok")]);
    let first = env.run(&["-p", "find the key"], None);
    let ran = env.run(&["--mode", "rpc", "-r"], Some(""));
    assert_eq!((ran.code, ran.stdout.as_str()), (2, ""));
    assert_eq!(ran.stderr, "In RPC mode -r needs a session id; `dfir-harness sessions` lists them.\n");
    assert_eq!(first.entries().len(), 5, "nothing was appended");
}

#[test]
fn a_command_followed_at_once_by_the_end_of_stdin_is_still_answered() {
    // printf '%s\n' '{"id":"1","type":"get_state"}' | dfir-harness --mode rpc
    let env = Env::new(vec![]);
    for round in 0..40 {
        let ran = env.run(
            &["--mode", "rpc"],
            Some("{\"id\":\"1\",\"type\":\"get_state\"}\n{\"id\":\"2\",\"type\":\"get_tree\"}\n"),
        );
        assert_eq!(ran.code, 0, "{}", ran.stderr);
        let lines: Vec<Value> = ran.stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let answered = |id: &str| lines.iter().any(|line| line["id"] == id && line["success"] == true);
        assert!(answered("1") && answered("2"), "round {round}: {}", ran.stdout);
    }
}
