//! The agent against the fake model server, with real workers, in directories under the cargo target directory.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
    handle: Option<AgentHandle>,
    pub events: UnboundedReceiver<Event>,
    pub base: PathBuf,
    pub work: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub session_dir: PathBuf,
    pub sessions: PathBuf,
    root: Option<tempfile::TempDir>,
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

/// The rig's directories: `work` (with note.txt), `config`, `data` (sessions and tools) under a fresh base.
pub struct Dirs {
    pub root: tempfile::TempDir,
    pub base: PathBuf,
    pub work: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub sessions: PathBuf,
}

pub fn dirs() -> Dirs {
    let root = tempfile::Builder::new().prefix("agent-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = root.path().canonicalize().unwrap();
    let work = base.join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("note.txt"), "hello\n").unwrap();
    let (config_dir, data_dir) = (base.join("config"), base.join("data"));
    let sessions = data_dir.join("sessions");
    Dirs { root, base, work, config_dir, data_dir, sessions }
}

/// The configuration of the rig for a model at `url`.
pub fn agent_config(dirs: &Dirs, url: &str) -> AgentConfig {
    let runner = RunnerConfig {
        exe: PathBuf::from(WORKER),
        workdir: dirs.work.clone(),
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
            tools_dir: dirs.data_dir.join("tools"),
            system_paths: SYSTEM_PATHS.iter().map(PathBuf::from).collect(),
            env: BTreeMap::new(),
        },
        allow_file: dirs.config_dir.join("allow.toml"),
        max_stored_output: dfh_agent::MAX_STORED_OUTPUT,
        hidden: vec![dirs.config_dir.clone(), dirs.sessions.clone()],
        probed: None,
    };
    AgentConfig {
        runner,
        models: BTreeMap::from([("local".to_string(), model(url, Api::Openai))]),
        model: "local".into(),
        model_files: BTreeMap::new(),
        context_file: None,
        seal_on_idle: true,
        gpg_key: None,
        gpg_without_pinentry: false,
        seal_dir: None,
        hash_inputs: false,
        cancel_start: tokio_util::sync::CancellationToken::new(),
        interactive_approvals: false,
        harness_version: "0.0.0-test".into(),
    }
}

impl Rig {
    pub async fn new(script: Vec<Reply>) -> Rig {
        Rig::with(script, |_, _| {}).await
    }

    /// `adjust` sees the configuration and the base directory before the agent starts.
    pub async fn with(script: Vec<Reply>, adjust: impl FnOnce(&mut AgentConfig, &Path)) -> Rig {
        let dirs = dirs();
        let source = SessionSource::New { sessions_root: dirs.sessions.clone() };
        Rig::start(dirs, source, script, adjust).await
    }

    /// An agent attached to the session at `session_dir`, in `dirs`, against a new fake server.
    pub async fn attach(
        dirs: Dirs,
        session_dir: &Path,
        script: Vec<Reply>,
        adjust: impl FnOnce(&mut AgentConfig, &Path),
    ) -> Rig {
        Rig::start(dirs, SessionSource::Attach { dir: session_dir.to_path_buf() }, script, adjust).await
    }

    async fn start(
        dirs: Dirs,
        source: SessionSource,
        script: Vec<Reply>,
        adjust: impl FnOnce(&mut AgentConfig, &Path),
    ) -> Rig {
        let server = FakeServer::start(script).await;
        let mut config = agent_config(&dirs, &server.url());
        adjust(&mut config, &dirs.base);
        let (handle, events) = dfh_agent::Agent::start(config, source).await.unwrap();
        let session_dir = handle.state().await.unwrap().session_dir;
        let sessions = dirs.sessions.clone();
        let Dirs { root, base, work, config_dir, data_dir, .. } = dirs;
        Rig {
            server,
            handle: Some(handle),
            events,
            base,
            work,
            config_dir,
            data_dir,
            sessions,
            session_dir,
            root: Some(root),
        }
    }

    /// Shuts the agent down (close and seal) and hands back the directories and the session's, for an attach.
    pub async fn into_dirs(mut self) -> (Dirs, PathBuf) {
        self.handle.take().expect("the rig still holds its handle").shutdown().await.unwrap();
        let dirs = Dirs {
            root: self.root.take().expect("the rig still holds its directories"),
            base: self.base.clone(),
            work: self.work.clone(),
            config_dir: self.config_dir.clone(),
            data_dir: self.data_dir.clone(),
            sessions: self.sessions.clone(),
        };
        (dirs, self.session_dir.clone())
    }

    pub fn handle(&self) -> &AgentHandle {
        self.handle.as_ref().expect("the rig still holds its handle")
    }

    /// Drops the rig's handle, the last one unless a test cloned it.
    pub fn drop_handle(&mut self) {
        self.handle = None;
    }

    /// Sends `prompt` and collects the events up to and including `RunEnd`.
    pub async fn run(&mut self, prompt: &str) -> Vec<Event> {
        self.handle().prompt(prompt.into(), vec![]).unwrap();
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
        self.next_or_end().await.expect("the agent is running")
    }

    /// The next event, or `None` once the agent has stopped and its events are all read.
    pub async fn next_or_end(&mut self) -> Option<Event> {
        tokio::time::timeout(std::time::Duration::from_secs(60), self.events.recv())
            .await
            .expect("an event within a minute")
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
        if let Some(handle) = self.handle.take() {
            let _ = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(handle.shutdown()));
        }
    }
}

/// The hash `verify`'s rebuilder gives for the request at `index`, from the branch that ends at its parent;
/// `None` also when there is no such entry or its branch is broken.
pub fn rebuilt(entries: &[Entry], index: usize) -> Option<dfh_session::Hash> {
    use dfh_session::RequestRebuilder;
    let request = entries.get(index)?;
    let mut branch = Vec::new();
    let mut next = request.parent.as_deref();
    while let Some(id) = next {
        let entry = entries[..index].iter().find(|entry| entry.id == id)?;
        branch.push(entry);
        next = entry.parent.as_deref();
    }
    branch.reverse();
    dfh_agent::Rebuilder.rebuild(&branch, request)
}

/// The `type` of each event.
pub fn kinds(events: &[Event]) -> Vec<String> {
    events.iter().map(|event| serde_json::to_value(event).unwrap()["type"].as_str().unwrap().to_string()).collect()
}

/// The `type` of each entry.
pub fn types(entries: &[Entry]) -> Vec<String> {
    entries.iter().map(|entry| serde_json::to_value(entry.ty).unwrap().as_str().unwrap().to_string()).collect()
}

/// The names of the files in the session's `seals` directory, sorted.
pub fn seals(session_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(session_dir.join("seals"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The `reason` of an unsigned seal.
pub fn seal_reason(session_dir: &Path, name: &str) -> String {
    let text = fs::read_to_string(session_dir.join("seals").join(name)).unwrap();
    serde_json::from_str::<serde_json::Value>(&text).unwrap()["reason"].as_str().unwrap().to_string()
}
