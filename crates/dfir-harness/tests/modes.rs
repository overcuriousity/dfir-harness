#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Print and JSON mode: the built binary against the fake model server on loopback, with real workers.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use dfh_provider::testkit::{FakeServer, Reply};
use serde_json::{Value, json};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_dfir-harness");

/// Configuration, data and working directories under the cargo target directory (the runner refuses /tmp), and
/// a fake model server that `config.toml` points at.
struct Env {
    server: FakeServer,
    root: PathBuf,
    work: PathBuf,
    _dir: TempDir,
    // Last: the server's tasks run on it.
    _runtime: tokio::runtime::Runtime,
}

struct Ran {
    stdout: String,
    stderr: String,
    code: i32,
}

impl Ran {
    /// The directory named by the `session: ` line on stderr.
    fn session_dir(&self) -> PathBuf {
        session_line(&self.stderr).unwrap_or_else(|| panic!("no session line in {}", self.stderr))
    }

    fn entries(&self) -> Vec<Value> {
        entries(&self.session_dir())
    }

    fn entry(&self, ty: &str) -> Value {
        self.entries().into_iter().find(|entry| entry["type"] == ty).unwrap()
    }

    fn sandbox(&self) -> &str {
        self.stderr.lines().find_map(|line| line.strip_prefix("sandbox: ")).unwrap()
    }
}

fn session_line(stderr: &str) -> Option<PathBuf> {
    stderr.lines().find_map(|line| line.strip_prefix("session: ")).map(PathBuf::from)
}

fn entries(dir: &Path) -> Vec<Value> {
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

fn model_table(name: &str, url: &str, model: &str) -> String {
    model_table_for("openai", name, url, model)
}

/// A `[models.<name>]` table for the wire format `api` ("openai" or "anthropic").
fn model_table_for(api: &str, name: &str, url: &str, model: &str) -> String {
    format!(
        "[models.{name}]\napi = \"{api}\"\nbase_url = \"{url}\"\nname = \"{model}\"\ncontext_window = 65536\n\
         max_tokens = 1024\n"
    )
}

/// The endpoint path the fake server saw for each scripted request.
fn endpoints(env: &Env) -> Vec<String> {
    env.server.raw_requests().into_iter().filter(|r| r.method == "POST").map(|r| r.path).collect()
}

/// Points the config at the fake server with the wire format `api`.
fn use_api(env: &Env, api: &str) {
    env.write_config(&format!(
        "default_model = \"local\"\n\n{}",
        model_table_for(api, "local", &env.server.url(), "fake-model")
    ));
}

/// The path each wire format posts to.
fn endpoint(api: &str) -> &'static str {
    if api == "anthropic" { "/messages" } else { "/chat/completions" }
}

/// `verify` of the session in `dir`: its exit code and stdout, every request rebuilt.
fn verified(env: &Env, dir: &Path) {
    let verified = env.run(&["verify", dir.to_str().unwrap(), "--verbose"], None);
    assert_eq!(verified.code, 0, "{}\n{}", verified.stdout, verified.stderr);
    assert!(!verified.stdout.contains("request_unchecked"), "{}", verified.stdout);
}

fn read_note() -> Reply {
    Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())])
}

impl Env {
    fn new(script: Vec<Reply>) -> Env {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let server = runtime.block_on(FakeServer::start(script));
        let dir = tempfile::Builder::new().prefix("modes-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("note.txt"), "hello\n").unwrap();
        let env = Env { server, root, work, _dir: dir, _runtime: runtime };
        env.write_config(&format!("default_model = \"local\"\n\n{}", env.model("local", "fake-model")));
        env
    }

    fn model(&self, name: &str, model: &str) -> String {
        model_table(name, &self.server.url(), model)
    }

    fn config_dir(&self) -> PathBuf {
        self.root.join("config").join("dfir-harness")
    }

    fn sessions_root(&self) -> PathBuf {
        self.root.join("data").join("dfir-harness").join("sessions")
    }

    fn write_config(&self, text: &str) {
        std::fs::create_dir_all(self.config_dir()).unwrap();
        std::fs::write(self.config_dir().join("config.toml"), text).unwrap();
    }

    /// The session directories, of every working directory.
    fn sessions(&self) -> Vec<PathBuf> {
        let Ok(keys) = std::fs::read_dir(self.sessions_root()) else { return Vec::new() };
        keys.flat_map(|key| std::fs::read_dir(key.unwrap().path()).unwrap()).map(|dir| dir.unwrap().path()).collect()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .current_dir(&self.work)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.root)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"));
        command
    }

    /// Runs the binary; `stdin` is a pipe holding the text, or the null device.
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Ran {
        self.output(self.command(args), stdin)
    }

    /// Runs `command` as `run` does, its stdout piped unless the command sets it.
    fn output(&self, mut command: Command, stdin: Option<&str>) -> Ran {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = command.spawn().unwrap();
        if let Some(text) = stdin {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        Ran {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
            code: output.status.code().unwrap_or(-1),
        }
    }

    /// The text of every message the server received, as one string per request.
    fn received(&self) -> Vec<String> {
        self.server.requests().iter().map(Value::to_string).collect()
    }

    /// The system message of the `n`th request.
    fn system_prompt(&self, n: usize) -> String {
        let request = &self.server.requests()[n];
        let first = &request["messages"][0];
        assert_eq!(first["role"], "system", "{request}");
        first["content"].as_str().unwrap().to_string()
    }
}

fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

fn chunk(delta: Value, finish: Option<&str>) -> String {
    json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}).to_string()
}

/// The file names in the session's `seals` folder.
fn seals(dir: &Path) -> Vec<String> {
    let Ok(list) = std::fs::read_dir(dir.join("seals")) else { return Vec::new() };
    list.map(|seal| seal.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

/// Whether a seal covers the whole log, its last entry included.
fn sealed_to_the_end(dir: &Path) -> bool {
    let size = entries(dir).len();
    seals(dir).iter().any(|name| name.starts_with(&format!("{size}_")))
}

fn types(entries: &[Value]) -> Vec<String> {
    entries.iter().map(|entry| entry["type"].as_str().unwrap().to_string()).collect()
}

#[test]
fn print_mode_writes_the_final_text_and_exits_0() {
    let env = Env::new(vec![text("hello")]);
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(ran.stdout, "hello\n");
    assert!(ran.stderr.lines().any(|line| line.starts_with("sandbox: ")), "{}", ran.stderr);
    assert!(ran.stderr.lines().any(|line| line.starts_with("session: ")), "{}", ran.stderr);
    assert_eq!(types(&ran.entries()), ["session", "message", "model_request", "message", "close"]);
}

#[test]
fn print_mode_with_a_tool_call_prints_only_the_final_text() {
    let env =
        Env::new(vec![Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())]), text("it says hello")]);
    let ran = env.run(&["-p", "what does note.txt say?"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(ran.stdout, "it says hello\n");
    assert!(types(&ran.entries()).contains(&"tool_result".to_string()));
}

#[test]
fn print_mode_completes_a_run_with_a_tool_call_in_both_wire_formats() {
    for api in ["openai", "anthropic"] {
        let env = Env::new(vec![read_note(), text("it says hello")]);
        use_api(&env, api);
        let ran = env.run(&["-p", "what does note.txt say?"], None);
        assert_eq!(ran.code, 0, "{api}: {}\n{}", ran.stdout, ran.stderr);
        assert_eq!(ran.stdout, "it says hello\n", "{api}");
        assert_eq!(endpoints(&env), [endpoint(api), endpoint(api)], "{api}");
        assert_eq!(ran.entry("session")["data"]["model"]["api"], api);
        let result = ran.entry("tool_result");
        assert!(result["data"]["text"].as_str().unwrap().contains("hello"), "{api}: {result}");
        // The second request carries the call's result back in the format's own shape.
        assert!(env.received()[1].contains("hello"), "{api}: {}", env.received()[1]);
        verified(&env, &ran.session_dir());
    }
}

#[test]
fn print_mode_exits_1_when_the_run_ends_in_an_error() {
    let failure =
        || Reply::Raw { status: 500, headers: vec![("retry-after".into(), "0".into())], body: "broken".into() };
    let env = Env::new(vec![failure(), failure(), failure()]);
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 1, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(ran.stdout, "");
    let last = ran.stderr.lines().last().unwrap();
    let message = ran.entries().into_iter().rfind(|entry| entry["type"] == "message").unwrap();
    assert_eq!(message["data"]["stop"], "error");
    assert_eq!(message["data"]["error"], "the server answered 500: broken");
    assert_eq!(
        last,
        format!("The request to model `local` at {} failed: the server answered 500: broken.", env.server.url())
    );
    assert_eq!(ran.entries().last().unwrap()["type"], "close");
    assert!(sealed_to_the_end(&ran.session_dir()), "{:?}", seals(&ran.session_dir()));
}

#[test]
fn an_unreachable_model_is_one_sentence_naming_the_url_and_a_closed_sealed_session() {
    let env = Env::new(vec![]);
    // A port that was free a moment ago: nothing listens there.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/v1");
    env.write_config(&format!("default_model = \"local\"\n\n{}", model_table("local", &url, "fake-model")));
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert_eq!(ran.stdout, "");
    // The session and sandbox lines, below the full level a warning (R40), and last the one sentence.
    let lines: Vec<&str> = ran.stderr.lines().collect();
    let (sentence, before) = lines.split_last().unwrap();
    assert!(sentence.starts_with("The request to model `local` failed: ") && sentence.ends_with('.'), "{sentence}");
    assert!(
        before.iter().all(|line| ["session: ", "sandbox: ", "warning: "].iter().any(|start| line.starts_with(start))),
        "{}",
        ran.stderr
    );
    assert_eq!(sentence.matches(&url).count(), 1, "{sentence}");
    assert_eq!(ran.entries().last().unwrap()["type"], "close");
    assert!(sealed_to_the_end(&ran.session_dir()), "{:?}", seals(&ran.session_dir()));
}

#[test]
fn a_password_in_the_base_url_reaches_neither_the_session_entry_nor_stderr() {
    let failure =
        || Reply::Raw { status: 500, headers: vec![("retry-after".into(), "0".into())], body: "broken".into() };
    let env = Env::new(vec![failure(), failure(), failure()]);
    let url = env.server.url();
    let with_password = url.replacen("http://", "http://examiner:hunter2@", 1);
    env.write_config(&format!("default_model = \"local\"\n\n{}", model_table("local", &with_password, "fake-model")));
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert!(!ran.stderr.contains("hunter2") && !ran.stderr.contains("examiner@"), "{}", ran.stderr);
    assert_eq!(
        ran.stderr.lines().last().unwrap(),
        format!("The request to model `local` at {url} failed: the server answered 500: broken.")
    );
    assert_eq!(ran.entry("session")["data"]["model"]["base_url"], url.as_str());
    let log = std::fs::read_to_string(ran.session_dir().join("log.jsonl")).unwrap();
    assert!(!log.contains("hunter2"), "{log}");
    // The requests still went to the configured URL, with its user name and password.
    assert_eq!(env.server.requests().len(), 3);
}

#[test]
fn print_mode_exits_1_on_length() {
    let env = Env::new(vec![Reply::Sse(vec![
        chunk(json!({"role": "assistant", "content": "partial"}), None),
        chunk(json!({}), Some("length")),
        "[DONE]".into(),
    ])]);
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 1, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(ran.stdout, "partial\n");
    assert_eq!(
        ran.stderr.lines().last().unwrap(),
        "The reply reached the output limit of model `local`; raise models.local.max_tokens for longer replies."
    );
}

#[test]
fn print_mode_prints_an_empty_line_for_a_reply_with_only_thinking() {
    let env = Env::new(vec![Reply::Sse(vec![
        chunk(json!({"role": "assistant", "reasoning_content": "hm"}), None),
        chunk(json!({}), Some("stop")),
        "[DONE]".into(),
    ])]);
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "\n"), "{}", ran.stderr);
    let reply = ran.entries().into_iter().rfind(|entry| entry["type"] == "message").unwrap();
    assert_eq!(reply["data"]["role"], "assistant");
    assert_eq!(reply["data"]["content"], json!([{"type": "thinking", "text": "hm"}]));
}

#[test]
fn the_outcome_sentence_is_printed_even_when_stdout_cannot_be_written() {
    let env = Env::new(vec![Reply::Sse(vec![
        chunk(json!({"role": "assistant", "content": "partial"}), None),
        chunk(json!({}), Some("length")),
        "[DONE]".into(),
    ])]);
    let mut command = env.command(&["-p", "hi"]);
    command.stdout(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap());
    let mut child = command.stdin(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    assert!(
        lines.contains(
            &"The reply reached the output limit of model `local`; raise models.local.max_tokens for longer replies."
        ),
        "{stderr}"
    );
    assert!(lines.last().unwrap().starts_with("The output could not be written"), "{stderr}");
}

#[test]
fn print_mode_reads_the_prompt_from_stdin_when_no_argument_is_given() {
    let env = Env::new(vec![text("hello")]);
    let ran = env.run(&["-p"], Some("what is in note.txt?\n"));
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(ran.stdout, "hello\n");
    let prompt = ran.entries().into_iter().find(|entry| entry["type"] == "message").unwrap();
    assert_eq!(prompt["data"]["content"], json!([{"type": "text", "text": "what is in note.txt?"}]));
    assert!(env.received()[0].contains("what is in note.txt?"));
}

#[test]
fn an_empty_prompt_is_refused() {
    let env = Env::new(vec![]);
    for (args, stdin) in [(&["-p"][..], Some("")), (&["-p"], Some(" \n")), (&["-p"], None), (&["-p", ""], None)] {
        let ran = env.run(args, stdin);
        assert_eq!((ran.code, ran.stderr.as_str()), (2, "No prompt given.\n"), "{args:?} {stdin:?}");
    }
    let ran = env.run(&["--mode", "json"], Some(""));
    assert_eq!((ran.code, ran.stderr.as_str(), ran.stdout.as_str()), (2, "No prompt given.\n", ""));
    assert!(env.sessions().is_empty());
}

#[test]
fn json_mode_prints_the_session_header_then_one_event_per_line() {
    let env = Env::new(vec![text("hello")]);
    let ran = env.run(&["--mode", "json", "hi"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    let lines: Vec<Value> = ran.stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let dir = ran.session_dir();
    let id = dir.file_name().unwrap().to_str().unwrap().split_once('_').unwrap().1.to_string();
    assert_eq!(
        lines[0],
        json!({"type": "session", "id": id, "dir": dir, "model": "local", "sandbox": ran.sandbox(),
               "network": "public", "profile": "analysis"})
    );
    assert!(lines[1..].iter().all(|line| line["type"].is_string()), "{}", ran.stdout);
    let kinds: Vec<&str> = lines[1..].iter().map(|line| line["type"].as_str().unwrap()).collect();
    assert_eq!(kinds.first(), Some(&"run_start"), "{}", ran.stdout);
    assert!(kinds.contains(&"message_end"), "{}", ran.stdout);
    assert_eq!(lines.last().unwrap(), &json!({"type": "run_end", "outcome": "done"}));
}

#[test]
fn json_mode_completes_a_run_with_a_tool_call_in_both_wire_formats() {
    for api in ["openai", "anthropic"] {
        let env = Env::new(vec![read_note(), text("it says hello")]);
        use_api(&env, api);
        let ran = env.run(&["--mode", "json", "what does note.txt say?"], None);
        assert_eq!(ran.code, 0, "{api}: {}\n{}", ran.stdout, ran.stderr);
        assert_eq!(endpoints(&env), [endpoint(api), endpoint(api)], "{api}");
        let lines: Vec<Value> = ran.stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let start = lines.iter().find(|line| line["type"] == "tool_start").unwrap_or_else(|| panic!("{api}"));
        assert_eq!((&start["tool"], &start["arguments"]["path"]), (&json!("read"), &json!("note.txt")), "{api}");
        let end = lines.iter().find(|line| line["type"] == "tool_end").unwrap();
        assert_eq!((&end["call"], &end["is_error"]), (&start["call"], &json!(false)), "{api}: {end}");
        let ends: Vec<&Value> = lines.iter().filter(|line| line["type"] == "message_end").collect();
        let last = &ends.last().unwrap()["message"];
        assert_eq!(last["content"], json!([{"type": "text", "text": "it says hello"}]), "{api}");
        assert_eq!(lines.last().unwrap(), &json!({"type": "run_end", "outcome": "done"}), "{api}");
        verified(&env, &ran.session_dir());
    }
}

#[test]
fn hash_inputs_writes_an_inputs_entry_at_start_and_close_and_the_session_verifies() {
    let env = Env::new(vec![read_note(), text("done")]);
    let evidence = env.root.join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("a"), "hello").unwrap();
    let ran = env.run(&["-p", "--hash-inputs", "--ro", evidence.to_str().unwrap(), "hi"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stderr.lines().any(|line| line == "inputs: hashing the read-only inputs"), "{}", ran.stderr);
    let logged = ran.entries();
    let inputs: Vec<&Value> = logged.iter().filter(|entry| entry["type"] == "inputs").map(|e| &e["data"]).collect();
    assert_eq!(inputs.len(), 2, "{:?}", types(&logged));
    assert_eq!(
        (&inputs[0]["phase"], &inputs[0]["files"], &inputs[0]["bytes"]),
        (&json!("start"), &json!(1), &json!(5))
    );
    assert_eq!((&inputs[1]["phase"], &inputs[1]["matches"]), (&json!("close"), &json!(true)));
    assert_eq!(inputs[0]["listing"], inputs[1]["listing"]);
    assert_eq!(types(&logged)[..2], ["session", "inputs"]);
    assert_eq!(types(&logged).last().unwrap(), "close");
    verified(&env, &ran.session_dir());
}

#[test]
fn the_flags_override_the_config() {
    let env = Env::new(vec![text("hello")]);
    env.write_config(&format!(
        "default_model = \"local\"\n\n[network]\nmode = \"ask\"\n\n[sandbox]\nlevel = \"auto\"\n\n{}",
        env.model("local", "fake-model")
    ));
    let ran = env.run(&["--mode", "json", "--network", "off", "--profile", "triage", "--sandbox", "off", "hi"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    let header: Value = serde_json::from_str(ran.stdout.lines().next().unwrap()).unwrap();
    assert_eq!(
        (&header["network"], &header["profile"], &header["sandbox"]),
        (&json!("off"), &json!("triage"), &json!("off"))
    );
    let data = &ran.entry("session")["data"];
    assert_eq!((&data["network"], &data["profile"]), (&json!("off"), &json!("triage")));
    assert_eq!(data["sandbox"]["requested"], "off");
    assert_eq!(ran.sandbox(), "off");
}

#[test]
fn model_selects_a_named_model_and_an_unknown_name_lists_the_known_ones() {
    let env = Env::new(vec![text("hello")]);
    env.write_config(&format!(
        "default_model = \"local\"\n\n{}\n{}",
        env.model("local", "fake-model"),
        env.model("other", "other-model")
    ));
    let ran = env.run(&["-p", "--model", "other", "hi"], None);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert_eq!(env.server.requests()[0]["model"], "other-model");
    assert_eq!(ran.entry("session")["data"]["model"]["name"], "other");
    let ran = env.run(&["-p", "--model", "nope", "hi"], None);
    assert_eq!((ran.code, ran.stderr.as_str()), (1, "No model named `nope`. The models are: local, other.\n"));
    assert_eq!(env.sessions().len(), 1);
}

#[test]
fn a_default_model_that_names_no_table_is_refused_naming_the_key() {
    let env = Env::new(vec![]);
    env.write_config(&format!("default_model = \"nope\"\n\n{}", env.model("local", "fake-model")));
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(
        (ran.code, ran.stderr.as_str()),
        (1, "config.toml: default_model names `nope`, which is no [models.*] table. The models are: local.\n")
    );
    assert!(env.sessions().is_empty());
    assert!(env.server.raw_requests().is_empty());
}

#[test]
fn a_missing_default_model_is_refused_before_a_session_is_created() {
    let env = Env::new(vec![]);
    let refusal = "config.toml names no model; add a [models.<name>] table and default_model.\n";
    env.write_config("[network]\nmode = \"off\"\n");
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!((ran.code, ran.stderr.as_str()), (1, refusal));
    // A model table, but no default_model to choose it.
    env.write_config(&env.model("local", "fake-model"));
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!((ran.code, ran.stderr.as_str()), (1, refusal));
    assert!(env.sessions().is_empty());
    assert!(env.server.raw_requests().is_empty());
}

#[test]
fn an_unreadable_api_key_file_is_refused_with_the_key_name() {
    let env = Env::new(vec![]);
    let key = env.root.join("missing-key");
    env.write_config(&format!(
        "default_model = \"local\"\n\n{}api_key_file = \"{}\"\n",
        env.model("local", "fake-model"),
        key.display()
    ));
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert_eq!(ran.stderr.lines().count(), 1, "{}", ran.stderr);
    assert!(ran.stderr.contains("models.local.api_key_file"), "{}", ran.stderr);
    assert!(ran.stderr.contains(&key.display().to_string()), "{}", ran.stderr);
    assert!(env.sessions().is_empty());
}

#[test]
fn the_context_file_and_the_config_agents_md_are_appended_to_the_system_prompt() {
    let env = Env::new(vec![text("one"), text("two")]);
    std::fs::write(env.config_dir().join("AGENTS.md"), "Config context marker.\n").unwrap();
    std::fs::write(env.work.join("AGENTS.md"), "Workdir context marker.\n").unwrap();
    let given = env.root.join("case.md");
    std::fs::write(&given, "Given context marker.\n").unwrap();
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let prompt = env.system_prompt(0);
    assert!(prompt.contains("\n\nConfig context marker."), "{prompt}");
    assert!(!prompt.contains("Workdir context marker"), "{prompt}");
    assert_eq!(ran.entry("session")["data"]["system_prompt"], prompt.as_str());
    let ran = env.run(&["-p", "--context", given.to_str().unwrap(), "hi"], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let prompt = env.system_prompt(1);
    assert!(prompt.contains("\n\nGiven context marker."), "{prompt}");
    assert!(!prompt.contains("Config context marker") && !prompt.contains("Workdir context marker"), "{prompt}");
    let ran = env.run(&["-p", "--context", env.root.join("absent.md").to_str().unwrap(), "hi"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert!(ran.stderr.contains("absent.md") && ran.stderr.lines().count() == 1, "{}", ran.stderr);
    assert_eq!(env.sessions().len(), 2);
}

#[test]
fn ro_paths_are_canonical_in_the_session_entry_and_a_missing_one_is_refused() {
    let env = Env::new(vec![text("hello")]);
    let evidence = env.root.join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    let ran = env.run(&["-p", "--ro", "../work/../evidence/", "hi"], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert_eq!(ran.entry("session")["data"]["ro_paths"], json!([evidence]));
    let missing = env.root.join("no-such-input");
    let ran = env.run(&["-p", "--ro", missing.to_str().unwrap(), "hi"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert_eq!(ran.stderr.lines().count(), 1, "{}", ran.stderr);
    assert!(ran.stderr.contains(&missing.display().to_string()), "{}", ran.stderr);
    assert_eq!(env.sessions().len(), 1);
}

#[test]
fn the_session_of_a_print_run_verifies() {
    let env = Env::new(vec![Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())]), text("done")]);
    let ran = env.run(&["-p", "hi"], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let dir = ran.session_dir();
    let verified = env.run(&["verify", dir.to_str().unwrap(), "--verbose"], None);
    assert_eq!(verified.code, 0, "{}\n{}", verified.stdout, verified.stderr);
    // Every request hash was rebuilt, none left unchecked.
    assert!(!verified.stdout.contains("request_unchecked"), "{}", verified.stdout);
}

#[test]
fn verify_reports_request_mismatch_for_a_log_whose_message_was_edited_and_resealed() {
    let env = Env::new(vec![Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())]), text("done")]);
    let ran = env.run(&["-p", "what does note.txt say?"], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let dir = ran.session_dir();
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let edited = log.replacen(r#""text":"what does note.txt say?""#, r#""text":"what does note.txt not say?""#, 1);
    assert_ne!(edited, log);
    std::fs::write(dir.join("log.jsonl"), edited).unwrap();
    for name in seals(&dir) {
        std::fs::remove_file(dir.join("seals").join(name)).unwrap();
    }
    let sealed = env.run(&["seal", dir.to_str().unwrap()], None);
    assert_eq!(sealed.code, 0, "{}\n{}", sealed.stdout, sealed.stderr);
    let verified = env.run(&["verify", dir.to_str().unwrap()], None);
    assert_eq!(verified.code, 1, "{}\n{}", verified.stdout, verified.stderr);
    let failures: Vec<&str> = verified.stdout.lines().filter(|line| line.starts_with("FAIL ")).collect();
    assert_eq!(failures.len(), 2, "{}", verified.stdout);
    assert!(failures.iter().all(|line| line.starts_with("FAIL request_mismatch: ")), "{}", verified.stdout);
}

#[test]
fn without_p_or_mode_the_binary_says_the_tui_arrives_in_stage_5() {
    let env = Env::new(vec![]);
    for args in [&["hi"][..], &[]] {
        let ran = env.run(args, None);
        assert_eq!(
            (ran.code, ran.stderr.as_str()),
            (2, "The terminal interface arrives in stage 5; use -p or --mode json until then.\n")
        );
    }
    assert!(env.sessions().is_empty());
}

#[test]
fn the_harness_directories_a_call_can_reach_are_warned_about_below_the_full_level() {
    let env = Env::new(vec![text("one"), text("two"), text("three")]);
    let mut runs = vec![env.run(&["-p", "--sandbox", "off", "hi"], None)];
    if cfg!(debug_assertions) {
        let mut command = env.command(&["-p", "hi"]);
        command.env("DFH_TEST_DENY", "userns,landlock");
        runs.push(env.output(command, None));
    } else {
        eprintln!("SKIPPED the degraded half: a debug build, to deny user namespaces and Landlock");
    }
    let config = env.config_dir().canonicalize().unwrap();
    for ran in runs {
        assert_eq!(ran.code, 0, "{}", ran.stderr);
        let warnings: Vec<&str> = ran.stderr.lines().filter(|line| line.contains("cannot hide")).collect();
        assert_eq!(warnings.len(), 1, "{}", ran.stderr);
        assert!(
            warnings[0].starts_with(&format!("warning: at the level {} ", ran.sandbox().split(':').next().unwrap()))
        );
        let session = ran.session_dir().canonicalize().unwrap();
        for dir in [&config, &session] {
            assert!(warnings[0].contains(dir.to_str().unwrap()), "{}: {}", dir.display(), ran.stderr);
        }
    }
    // At the full level nothing is warned about.
    let ran = env.run(&["-p", "hi"], None);
    if ran.sandbox() == "full" {
        assert!(!ran.stderr.contains("cannot hide"), "{}", ran.stderr);
    }
}

/// Reads stderr on a thread until the `session: ` line; the rest is returned when the child ends.
fn wait_for_session(child: &mut Child) -> (PathBuf, std::thread::JoinHandle<String>) {
    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut all = String::new();
        for line in BufReader::new(stderr).lines() {
            let line = line.unwrap();
            if let Some(dir) = line.strip_prefix("session: ") {
                let _ = sender.send(PathBuf::from(dir));
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    let dir = receiver.recv_timeout(Duration::from_secs(60)).expect("a session line");
    (dir, reader)
}

#[test]
fn sigint_closes_and_seals_the_session_before_exiting_130() {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        let env = Env::new(vec![Reply::Stall]);
        let mut child = env
            .command(&["-p", "hi"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (dir, reader) = wait_for_session(&mut child);
        // The run is busy once the model has the request.
        let deadline = Instant::now() + Duration::from_secs(60);
        while env.server.requests().is_empty() {
            assert!(Instant::now() < deadline, "the model request never arrived");
            std::thread::sleep(Duration::from_millis(20));
        }
        kill(Pid::from_raw(i32::try_from(child.id()).unwrap()), signal).unwrap();
        let status = child.wait().unwrap();
        let stderr = reader.join().unwrap();
        assert_eq!(status.code(), Some(130), "{signal}: {stderr}");
        let logged = entries(&dir);
        assert_eq!(logged.last().unwrap()["type"], "close", "{signal}: {stderr}");
        let seals: Vec<String> = std::fs::read_dir(dir.join("seals"))
            .unwrap()
            .map(|seal| seal.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let size = logged.len();
        assert!(seals.iter().any(|name| name.starts_with(&format!("{size}_"))), "{signal}: {seals:?}");
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pid(child: &Child) -> nix::unistd::Pid {
    nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap())
}

/// A `gpg` first on PATH that marks that it was started and then never answers, so that the close seal hangs.
fn hanging_gpg(env: &Env) -> (std::ffi::OsString, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin = env.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let marker = env.root.join("gpg-started");
    let script = format!("#!/bin/sh\n: > '{}'\nexec sleep 60 </dev/null >/dev/null 2>&1\n", marker.display());
    std::fs::write(bin.join("gpg"), script).unwrap();
    std::fs::set_permissions(bin.join("gpg"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path =
        std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())))
            .unwrap();
    env.write_config(&format!(
        "default_model = \"local\"\n\n[log]\ngpg_key = \"0123456789ABCDEF0123456789ABCDEF01234567\"\nseal = \"close\"\n\n{}",
        env.model("local", "fake-model")
    ));
    (path, marker)
}

#[test]
fn a_signal_while_the_session_closes_exits_130_at_once() {
    use nix::sys::signal::{Signal, kill};

    // After a run that ended normally, and after a first signal.
    for first in [None, Some(Signal::SIGTERM)] {
        let env = Env::new(vec![if first.is_some() { Reply::Stall } else { text("hello") }]);
        let (path, marker) = hanging_gpg(&env);
        let mut child = env
            .command(&["-p", "hi"])
            .env("PATH", path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (dir, reader) = wait_for_session(&mut child);
        if let Some(signal) = first {
            wait_until("the model request", || !env.server.requests().is_empty());
            kill(pid(&child), signal).unwrap();
        }
        wait_until("the close seal", || marker.exists());
        let sent = Instant::now();
        kill(pid(&child), Signal::SIGINT).unwrap();
        let status = child.wait().unwrap();
        assert!(sent.elapsed() < Duration::from_secs(20), "{:?}", sent.elapsed());
        let stderr = reader.join().unwrap();
        assert_eq!(status.code(), Some(130), "{first:?}: {stderr}");
        let expected = format!(
            "A signal arrived while the session {} was closing, so it is not closed; the next attach recovers it.",
            dir.display()
        );
        assert_eq!(stderr.lines().last().unwrap(), expected, "{first:?}");
        let mut stdout = String::new();
        std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
        assert_eq!(stdout, if first.is_some() { "" } else { "hello\n" });
        assert!(!sealed_to_the_end(&dir), "{first:?}: {:?}", seals(&dir));
    }
}

#[test]
fn a_signal_during_the_start_closes_the_session_without_sending_the_prompt() {
    use std::io::Read;
    use std::net::TcpListener;

    let env = Env::new(vec![]);
    // A model server that holds the start's `GET /models` until the signal is sent.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    env.write_config(&format!("default_model = \"local\"\n\n{}", model_table("local", &url, "fake-model")));
    let child =
        env.command(&["-p", "hi"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let (mut held, _) = listener.accept().unwrap();
    let mut head = [0u8; 1024];
    let n = held.read(&mut head).unwrap();
    assert!(head[..n].starts_with(b"GET "), "{}", String::from_utf8_lossy(&head[..n]));
    nix::sys::signal::kill(pid(&child), nix::sys::signal::Signal::SIGINT).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    drop(held);
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(130), "{stderr}");
    let dir = session_line(&stderr).unwrap();
    assert_eq!(types(&entries(&dir)), ["session", "close"]);
    assert!(sealed_to_the_end(&dir), "{:?}", seals(&dir));
    // Nothing else reached the server: no prompt was sent.
    listener.set_nonblocking(true).unwrap();
    let mut requests = Vec::new();
    while let Ok((mut stream, _)) = listener.accept() {
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut text = Vec::new();
        let _ = stream.read_to_end(&mut text);
        requests.push(String::from_utf8_lossy(&text).into_owned());
    }
    assert!(requests.iter().all(|request| !request.starts_with("POST")), "{requests:?}");
}

#[test]
fn a_signal_during_the_start_hash_cancels_it_and_closes_and_seals_the_session() {
    use nix::sys::signal::{Signal, kill};

    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        let env = Env::new(vec![text("never sent")]);
        let evidence = env.root.join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        // Sparse, and far too large to be hashed before the signal.
        std::fs::File::create(evidence.join("disk.img")).unwrap().set_len(1 << 36).unwrap();
        let mut child = env
            .command(&["-p", "--hash-inputs", "--ro", evidence.to_str().unwrap(), "hi"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut all = String::new();
            for line in BufReader::new(stderr).lines() {
                let line = line.unwrap();
                if line.starts_with("inputs: ") {
                    let _ = sender.send(());
                }
                all.push_str(&line);
                all.push('\n');
            }
            all
        });
        if receiver.recv_timeout(Duration::from_secs(60)).is_err() {
            let _ = child.kill();
            panic!("{signal}: no line before the start hash: {}", reader.join().unwrap());
        }
        // Best effort, to signal while the worker reads the image: its descriptors may not be readable unprivileged.
        let image = evidence.join("disk.img");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !open_anywhere(&image) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let sent = Instant::now();
        kill(pid(&child), signal).unwrap();
        let status = child.wait().unwrap();
        assert!(sent.elapsed() < Duration::from_secs(20), "{signal}: {:?}", sent.elapsed());
        let stderr = reader.join().unwrap();
        assert_eq!(status.code(), Some(130), "{signal}: {stderr}");
        let dir = session_line(&stderr).unwrap_or_else(|| panic!("{signal}: {stderr}"));
        let logged = entries(&dir);
        assert_eq!(types(&logged), ["session", "inputs", "close"], "{signal}: {stderr}");
        let error = logged[1]["data"]["error"].as_str().unwrap();
        assert!(error.contains("cancelled"), "{error}");
        assert!(sealed_to_the_end(&dir), "{signal}: {:?}", seals(&dir));
        assert!(env.server.requests().is_empty(), "{signal}: the prompt was sent");
    }
}

/// Whether any process this one may inspect has `path` open.
fn open_anywhere(path: &Path) -> bool {
    let Ok(processes) = std::fs::read_dir("/proc") else { return false };
    processes.flatten().any(|process| {
        let Ok(fds) = std::fs::read_dir(process.path().join("fd")) else { return false };
        fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|target| target == path))
    })
}
