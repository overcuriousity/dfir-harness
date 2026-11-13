//! The agent against the fake model server, with real workers, in directories under the cargo target directory.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use dfh_agent::{AgentConfig, AgentHandle, Event, NetworkMode, Profile, RunnerConfig, SandboxSettings, SessionSource};
use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{Api, ModelConfig};
use dfh_sandbox::LevelRequest;
use dfh_session::Entry;
use tokio::sync::mpsc::UnboundedReceiver;

pub const WORKER: &str = env!("CARGO_BIN_EXE_dfh-agent-test-worker");
const SYSTEM_PATHS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"];

/// Temporary configuration, data and working directories, a fake model server, and an agent on them. The
/// directories are not under /tmp, which the runner refuses (every call gets a fresh one).
pub struct Rig {
    pub server: FakeServer,
    pub handle: AgentHandle,
    pub events: UnboundedReceiver<Event>,
    pub base: PathBuf,
    pub work: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub session_dir: PathBuf,
    _root: tempfile::TempDir,
}

/// The model of the rig: the fake server's base URL in the given wire format.
pub fn model(url: &str, api: Api) -> ModelConfig {
    ModelConfig {
        name: "local".into(),
        api,
        base_url: url.into(),
        model: "fake-model".into(),
        context_window: 65536,
        max_tokens: 1024,
        images: false,
        api_key: None,
        idle_timeout_s: 30,
        proxy: None,
        sampling: serde_json::Map::new(),
    }
}

impl Rig {
    pub async fn new(script: Vec<Reply>) -> Rig {
        Rig::with(script, |_, _| {}).await
    }

    /// `adjust` sees the configuration and the base directory before the agent starts.
    pub async fn with(script: Vec<Reply>, adjust: impl FnOnce(&mut AgentConfig, &std::path::Path)) -> Rig {
        let root = tempfile::Builder::new().prefix("agent-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = root.path().canonicalize().unwrap();
        let work = base.join("work");
        let config_dir = base.join("config");
        let data_dir = base.join("data");
        fs::create_dir(&work).unwrap();
        fs::write(work.join("note.txt"), "hello\n").unwrap();
        let server = FakeServer::start(script).await;
        let sessions = data_dir.join("sessions");
        let runner = RunnerConfig {
            exe: PathBuf::from(WORKER),
            workdir: work.clone(),
            ro_paths: vec![],
            profile: Profile::Analysis,
            network: NetworkMode::Public,
            sandbox: SandboxSettings {
                level: LevelRequest::Auto,
                memory_mb: 4096,
                pids: 256,
                timeout_s: 600,
                max_timeout_s: 3600,
                tmp_exec: false,
                tools_dir: data_dir.join("tools"),
                system_paths: SYSTEM_PATHS.iter().map(PathBuf::from).collect(),
                env: BTreeMap::new(),
            },
            allow_file: config_dir.join("allow.toml"),
            max_stored_output: dfh_agent::MAX_STORED_OUTPUT,
            hidden: vec![config_dir.clone(), sessions.clone()],
            probed: None,
        };
        let mut config = AgentConfig {
            runner,
            models: BTreeMap::from([("local".to_string(), model(&server.url(), Api::Openai))]),
            model: "local".into(),
            model_files: BTreeMap::new(),
            context_file: None,
            seal_on_idle: true,
            gpg_key: None,
            seal_dir: None,
            hash_inputs: false,
            interactive_approvals: false,
            harness_version: "0.0.0-test".into(),
        };
        adjust(&mut config, &base);
        let (handle, events) =
            dfh_agent::Agent::start(config, SessionSource::New { sessions_root: sessions }).await.unwrap();
        let session_dir = handle.state().await.unwrap().session_dir;
        Rig { server, handle, events, base, work, config_dir, data_dir, session_dir, _root: root }
    }

    /// Sends `prompt` and collects the events up to and including `RunEnd`.
    pub async fn run(&mut self, prompt: &str) -> Vec<Event> {
        self.handle.prompt(prompt.into(), vec![]);
        self.until_run_end().await
    }

    pub async fn until_run_end(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            let event = self.next().await;
            let end = matches!(event, Event::RunEnd { .. });
            events.push(event);
            if end {
                return events;
            }
        }
    }

    pub async fn next(&mut self) -> Event {
        tokio::time::timeout(std::time::Duration::from_secs(60), self.events.recv())
            .await
            .expect("an event within a minute")
            .expect("the agent is running")
    }

    /// The entries on disk.
    pub fn entries(&self) -> Vec<Entry> {
        dfh_session::read_entries(&self.session_dir).unwrap()
    }
}

impl Drop for Rig {
    /// Shuts the agent down before the directories go: an agent whose last handle is dropped closes its session,
    /// and that must not write into a directory that is being removed. A rig shut down already gets `Stopped`.
    fn drop(&mut self) {
        let handle = self.handle.clone();
        let _ = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(handle.shutdown()));
    }
}

/// The `type` of each event.
pub fn kinds(events: &[Event]) -> Vec<String> {
    events.iter().map(|event| serde_json::to_value(event).unwrap()["type"].as_str().unwrap().to_string()).collect()
}

/// The `type` of each entry.
pub fn types(entries: &[Entry]) -> Vec<String> {
    entries.iter().map(|entry| serde_json::to_value(entry.ty).unwrap().as_str().unwrap().to_string()).collect()
}
