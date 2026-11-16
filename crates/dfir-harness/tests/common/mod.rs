//! The built binary against the fake model server on loopback, with real workers.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use dfh_provider::testkit::{FakeServer, Reply};
use serde_json::{Value, json};
use tempfile::TempDir;

pub const BIN: &str = env!("CARGO_BIN_EXE_dfir-harness");

/// Configuration, data and working directories under the cargo target directory (the runner refuses /tmp), and
/// a fake model server that `config.toml` points at.
pub struct Env {
    pub server: FakeServer,
    pub root: PathBuf,
    pub work: PathBuf,
    pub _dir: TempDir,
    // Last: the server's tasks run on it.
    pub _runtime: tokio::runtime::Runtime,
}

pub struct Ran {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

impl Ran {
    /// The directory named by the `session: ` line on stderr.
    pub fn session_dir(&self) -> PathBuf {
        session_line(&self.stderr).unwrap_or_else(|| panic!("no session line in {}", self.stderr))
    }

    pub fn entries(&self) -> Vec<Value> {
        entries(&self.session_dir())
    }

    pub fn entry(&self, ty: &str) -> Value {
        self.entries().into_iter().find(|entry| entry["type"] == ty).unwrap()
    }

    pub fn sandbox(&self) -> &str {
        self.stderr.lines().find_map(|line| line.strip_prefix("sandbox: ")).unwrap()
    }
}

pub fn session_line(stderr: &str) -> Option<PathBuf> {
    stderr.lines().find_map(|line| line.strip_prefix("session: ")).map(PathBuf::from)
}

pub fn entries(dir: &Path) -> Vec<Value> {
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

pub fn model_table(name: &str, url: &str, model: &str) -> String {
    model_table_for("openai", name, url, model)
}

/// A `[models.<name>]` table for the wire format `api` ("openai" or "anthropic").
pub fn model_table_for(api: &str, name: &str, url: &str, model: &str) -> String {
    format!(
        "[models.{name}]\napi = \"{api}\"\nbase_url = \"{url}\"\nname = \"{model}\"\ncontext_window = 65536\n\
         max_tokens = 1024\n"
    )
}

/// The endpoint path the fake server saw for each scripted request.
pub fn endpoints(env: &Env) -> Vec<String> {
    env.server.raw_requests().into_iter().filter(|r| r.method == "POST").map(|r| r.path).collect()
}

/// Points the config at the fake server with the wire format `api`.
pub fn use_api(env: &Env, api: &str) {
    env.write_config(&format!(
        "default_model = \"local\"\n\n{}",
        model_table_for(api, "local", &env.server.url(), "fake-model")
    ));
}

/// The path each wire format posts to.
pub fn endpoint(api: &str) -> &'static str {
    if api == "anthropic" { "/messages" } else { "/chat/completions" }
}

/// `verify` of the session in `dir`: its exit code and stdout, every request rebuilt.
pub fn verified(env: &Env, dir: &Path) {
    let verified = env.run(&["verify", dir.to_str().unwrap(), "--verbose"], None);
    assert_eq!(verified.code, 0, "{}\n{}", verified.stdout, verified.stderr);
    assert!(!verified.stdout.contains("request_unchecked"), "{}", verified.stdout);
}

pub fn read_note() -> Reply {
    Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())])
}

impl Env {
    pub fn new(script: Vec<Reply>) -> Env {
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

    pub fn model(&self, name: &str, model: &str) -> String {
        model_table(name, &self.server.url(), model)
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config").join("dfir-harness")
    }

    pub fn sessions_root(&self) -> PathBuf {
        self.root.join("data").join("dfir-harness").join("sessions")
    }

    pub fn write_config(&self, text: &str) {
        std::fs::create_dir_all(self.config_dir()).unwrap();
        std::fs::write(self.config_dir().join("config.toml"), text).unwrap();
    }

    /// The session directories, of every working directory.
    pub fn sessions(&self) -> Vec<PathBuf> {
        let Ok(keys) = std::fs::read_dir(self.sessions_root()) else { return Vec::new() };
        keys.flat_map(|key| std::fs::read_dir(key.unwrap().path()).unwrap()).map(|dir| dir.unwrap().path()).collect()
    }

    pub fn command(&self, args: &[&str]) -> Command {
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
    pub fn run(&self, args: &[&str], stdin: Option<&str>) -> Ran {
        self.output(self.command(args), stdin)
    }

    /// Runs `command` as `run` does, its stdout piped unless the command sets it.
    pub fn output(&self, mut command: Command, stdin: Option<&str>) -> Ran {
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
    pub fn received(&self) -> Vec<String> {
        self.server.requests().iter().map(Value::to_string).collect()
    }

    /// The system message of the `n`th request.
    pub fn system_prompt(&self, n: usize) -> String {
        let request = &self.server.requests()[n];
        let first = &request["messages"][0];
        assert_eq!(first["role"], "system", "{request}");
        first["content"].as_str().unwrap().to_string()
    }
}

pub fn text(t: &str) -> Reply {
    Reply::Text(t.into())
}

pub fn chunk(delta: Value, finish: Option<&str>) -> String {
    json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}).to_string()
}

/// The file names in the session's `seals` folder.
pub fn seals(dir: &Path) -> Vec<String> {
    let Ok(list) = std::fs::read_dir(dir.join("seals")) else { return Vec::new() };
    list.map(|seal| seal.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

/// Whether a seal covers the whole log, its last entry included.
pub fn sealed_to_the_end(dir: &Path) -> bool {
    let size = entries(dir).len();
    seals(dir).iter().any(|name| name.starts_with(&format!("{size}_")))
}

pub fn types(entries: &[Value]) -> Vec<String> {
    entries.iter().map(|entry| entry["type"].as_str().unwrap().to_string()).collect()
}
