//! One tool call, start to end: policy, approvals, a sandboxed worker and the session entries (spec 5 to 7).

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use dfh_sandbox::cgroup::{self, CallGroup, Delegation};
use dfh_sandbox::{
    Applied, BuiltinResult, CallKind, FsView, LevelRequest, Limits, NetworkRoute, TextEdit, ToolRequest, WorkerReport,
    WorkerRequest, probe_command, resolve_program, worker_command,
};
use dfh_session::{BlobWriter, EntryType, Session};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::allow::{AllowFile, Rule, Scope};
use crate::approval::{Answer, Approver, Asked, Question, QuestionKind, ask_and_log};
use crate::entries::{
    ApprovalRecord, ImageEntry, LimitsEntry, NetRecord, PolicyEntry, ProgramEntry, ToolCallEntry, ToolResultEntry,
};
use crate::error::{AgentError, Result};
use crate::netclass::is_private;
use crate::policy::{Decision, NetworkMode, PolicyRequest, Profile, Rules, decide};
use crate::proxy::{Proxy, ProxyConfig, system_resolver};
use crate::truncate::Tail;

pub const MAX_STORED_OUTPUT: u64 = 1 << 30;

/// A connection question nobody answers is denied after this (spec 5.5).
const QUESTION_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the worker's pipes may stay open once it has exited: a program that left the call's process group
/// can hold them.
const DRAIN: Duration = Duration::from_secs(2);
/// How long past the call's own timeout, which the worker enforces (D12), the harness waits before it kills.
const BACKSTOP: Duration = Duration::from_secs(30);
const CHUNK: usize = 64 * 1024;
/// Of the worker's stderr only the end is kept: its last line is the report.
const STDERR_KEPT: usize = 64 * 1024;
/// The answer of a built-in is at most an image of 5 MB as base64; anything far beyond is not an answer.
const BUILTIN_MAX: usize = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum ToolCall {
    Read {
        path: String,
        offset: Option<u64>,
        limit: Option<u64>,
    },
    Write {
        path: String,
        content: String,
    },
    Edit {
        path: String,
        edits: Vec<TextEdit>,
    },
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        network: bool,
        timeout: Option<u64>,
    },
}

impl ToolCall {
    fn name(&self) -> &'static str {
        match self {
            ToolCall::Read { .. } => "read",
            ToolCall::Write { .. } => "write",
            ToolCall::Edit { .. } => "edit",
            ToolCall::Exec { .. } => "exec",
        }
    }

    fn arguments(&self) -> Result<Value> {
        let mut value = serde_json::to_value(self)?;
        if let Value::Object(map) = &mut value {
            map.remove("tool");
        }
        Ok(value)
    }
}

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub exe: PathBuf,
    pub workdir: PathBuf,
    pub ro_paths: Vec<PathBuf>,
    pub profile: Profile,
    pub network: NetworkMode,
    pub sandbox: SandboxSettings,
    pub allow_file: PathBuf,
    /// [`MAX_STORED_OUTPUT`] unless a test lowers it.
    pub max_stored_output: u64,
    /// The harness's own files that no call may see: the configuration and data directories. The running session's
    /// directory and `allow_file` are hidden as well without being listed.
    pub hidden: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SandboxSettings {
    pub level: LevelRequest,
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_s: u64,
    pub max_timeout_s: u64,
    pub tmp_exec: bool,
    pub tools_dir: PathBuf,
    pub system_paths: Vec<PathBuf>,
    pub env: BTreeMap<String, String>,
}

pub type SharedSession = Arc<Mutex<Session>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutcome {
    pub call: String,
    pub text: String,
    /// (mime, base64 data)
    pub image: Option<(String, String)>,
    pub is_error: bool,
    pub exit: Option<i32>,
    pub duration_ms: u64,
    pub truncated: bool,
    /// The summaries of the layers expected from the startup probe and of those the worker applied, when the
    /// layers differ (D11); the caller raises the warning.
    pub sandbox_change: Option<(String, String)>,
}

pub struct ToolRunner {
    config: RunnerConfig,
    view: FsView,
    session: SharedSession,
    approver: Arc<dyn Approver>,
    allow: AllowFile,
    available: Applied,
    /// What a call is expected to run under: the probe's layers, or nothing at the level `off`.
    expected: Applied,
    delegation: Option<Delegation>,
    ids: Ids,
    /// Where each network call gets the private directory of its proxy socket; `None` when no candidate lies
    /// outside what a call may write.
    runtime_dir: Option<PathBuf>,
}

impl ToolRunner {
    pub async fn new(config: RunnerConfig, session: SharedSession, approver: Arc<dyn Approver>) -> Result<ToolRunner> {
        // The harness holds API keys in its environment; a call at the degraded level runs as the same user and
        // could read /proc/<pid>/environ of a dumpable process.
        if let Err(error) = nix::sys::prctl::set_dumpable(false) {
            tracing::warn!(%error, "the harness could not make itself non-dumpable");
        }
        let mut config = config;
        config.workdir = real(&config.workdir, "working directory")?;
        config.ro_paths = config.ro_paths.iter().map(|path| real(path, "read-only path")).collect::<Result<_>>()?;
        let tools = &config.sandbox.tools_dir;
        fs::create_dir_all(tools).map_err(|source| AgentError::Path {
            what: "tools directory",
            path: tools.clone(),
            source,
        })?;
        config.sandbox.tools_dir = real(tools, "tools directory")?;
        let (session_dir, blobs) = {
            let session = lock(&session);
            (session.dir().to_path_buf(), session.blobs_dir())
        };
        let mut masked: Vec<PathBuf> =
            [session_dir, config.allow_file.clone()].iter().chain(&config.hidden).map(|path| planned(path)).collect();
        masked.sort();
        masked.dedup();
        let view = FsView {
            workdir: config.workdir.clone(),
            ro_paths: config.ro_paths.clone(),
            tools_dir: config.sandbox.tools_dir.clone(),
            outputs_dir: Some(real(&blobs, "stored outputs directory")?),
            system_paths: config.sandbox.system_paths.clone(),
            tmp_exec: config.sandbox.tmp_exec,
            masked,
        };
        let available = probe(&config.exe, &view).await?;
        let expected = match config.sandbox.level {
            LevelRequest::Off => Applied { level: "off".into(), ..Applied::default() },
            LevelRequest::Auto => available.clone(),
        };
        let delegation = match config.sandbox.level {
            LevelRequest::Off => None,
            LevelRequest::Auto => cgroup::detect(),
        };
        let runtime_dir = runtime_dir(&view);
        let allow = AllowFile::open(&config.allow_file, &config.workdir);
        let ids = Ids { session: session.clone(), issued: Arc::new(Mutex::new(Issued::default())) };
        Ok(ToolRunner { config, view, session, approver, allow, available, expected, delegation, ids, runtime_dir })
    }

    /// The layers the startup probe found.
    pub fn available(&self) -> &Applied {
        &self.available
    }

    pub async fn run(
        &self,
        call: ToolCall,
        provider_id: Option<String>,
        cancel: &CancellationToken,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ToolOutcome> {
        let id = self.ids.next(EntryType::ToolCall, "t");
        let mut entry = ToolCallEntry {
            call: id.clone(),
            tool: call.name().into(),
            arguments: call.arguments()?,
            provider_id,
            program: None,
            network: matches!(call, ToolCall::Exec { network: true, .. }),
            sandbox: None,
            limits: self.limits(&call),
            policy: PolicyEntry { outcome: "allow", by: "default", reason: None },
        };
        let prepared = match self.prepare(call, &mut entry).await {
            Ok(prepared) => prepared,
            Err((by, message)) => return self.not_run(entry, by, message, "error"),
        };
        let decided = match &prepared.policy {
            Some(Decided::Deny { by, reason }) => Err((*by, reason.clone())),
            Some(Decided::Allow { by }) => Ok(*by),
            None => self.ask(&id, &prepared, cancel).await?,
        };
        let by = match decided {
            Ok(by) => by,
            Err((by, reason)) => return self.not_run(entry, by, reason, "denied"),
        };
        let group = self.call_group(&id, &entry.limits);
        let mut expected = self.expected.clone();
        expected.cgroup = group.is_some();
        entry.policy = PolicyEntry { outcome: "allow", by, reason: None };
        entry.sandbox = Some(expected.clone());
        let limits = Limits {
            memory_mb: entry.limits.memory_mb,
            pids: entry.limits.pids,
            timeout_s: entry.limits.timeout_s,
            cgroup: group.as_ref().map(|group| group.path().to_path_buf()),
        };
        self.append(EntryType::ToolCall, &entry)?;
        let run = Run { id, request: prepared.request, limits, network: entry.network, expected, group };
        self.execute(run, cancel, on_output).await
    }

    /// Logs a call that does not run (D25) and returns its error result.
    pub fn reject(
        &self,
        tool: &str,
        arguments: Value,
        provider_id: Option<String>,
        by: &'static str,
        message: String,
    ) -> Result<ToolOutcome> {
        let entry = ToolCallEntry {
            call: self.ids.next(EntryType::ToolCall, "t"),
            tool: tool.into(),
            arguments,
            provider_id,
            program: None,
            network: false,
            sandbox: None,
            limits: self.default_limits(self.config.sandbox.timeout_s),
            policy: PolicyEntry { outcome: "deny", by, reason: None },
        };
        self.not_run(entry, by, message, "error")
    }

    fn default_limits(&self, timeout_s: u64) -> LimitsEntry {
        let settings = &self.config.sandbox;
        LimitsEntry { memory_mb: settings.memory_mb, pids: settings.pids, timeout_s }
    }

    fn limits(&self, call: &ToolCall) -> LimitsEntry {
        let settings = &self.config.sandbox;
        let asked = match call {
            ToolCall::Exec { timeout: Some(timeout), .. } => *timeout,
            _ => settings.timeout_s,
        };
        self.default_limits(asked.clamp(1, settings.max_timeout_s.max(1)))
    }

    /// The worker request and the policy decision, or the `policy.by` and message of a call that cannot run.
    async fn prepare(
        &self,
        call: ToolCall,
        entry: &mut ToolCallEntry,
    ) -> std::result::Result<Prepared, (&'static str, String)> {
        let rules = self.rules();
        let decide_for = |request: &PolicyRequest| {
            Some(Decided::from(decide(self.config.profile, self.config.network, &rules, request)))
        };
        Ok(match call {
            ToolCall::Read { path, offset, limit } => Prepared {
                request: ToolRequest::Read { path: self.absolute(&path), offset, limit },
                policy: decide_for(&PolicyRequest::Read),
                question: None,
            },
            ToolCall::Write { path, content } => {
                let absolute = self.absolute(&path);
                let inside_workdir = absolute.starts_with(&self.view.workdir);
                Prepared {
                    policy: self.protected(&absolute).or_else(|| decide_for(&PolicyRequest::Write { inside_workdir })),
                    request: ToolRequest::Write { path: absolute, content },
                    question: None,
                }
            }
            ToolCall::Edit { path, edits } => {
                let absolute = self.absolute(&path);
                let inside_workdir = absolute.starts_with(&self.view.workdir);
                Prepared {
                    policy: self.protected(&absolute).or_else(|| decide_for(&PolicyRequest::Edit { inside_workdir })),
                    request: ToolRequest::Edit { path: absolute, edits },
                    question: None,
                }
            }
            ToolCall::Exec { argv, network, .. } => {
                let Some(name) = argv.first().cloned() else {
                    return Err(("invalid", "The argv list is empty; give the program as its first element.".into()));
                };
                let Some(program) = resolve_program(&name, &self.view) else {
                    let message = if name.contains('/') {
                        format!("No program `{name}` in the working directory.")
                    } else {
                        format!("No program named `{name}` on the sandbox PATH.")
                    };
                    return Err(("not_found", message));
                };
                let sha256 = hash_file(&program).await.map_err(|error| {
                    ("not_found", format!("The program {} could not be read: {error}.", program.display()))
                })?;
                entry.program = Some(ProgramEntry { path: program.to_string_lossy().into_owned(), sha256 });
                let in_tools_dir = program.starts_with(&self.view.tools_dir);
                let request = PolicyRequest::Exec { name: &name, resolved: &program, in_tools_dir, network };
                let policy = match decide(self.config.profile, self.config.network, &rules, &request) {
                    Decision::Ask => None,
                    decision => Some(Decided::from(decision)),
                };
                let rule = if name.contains('/') || in_tools_dir {
                    program.to_string_lossy().into_owned()
                } else {
                    name.clone()
                };
                let detail = serde_json::json!({ "argv": argv, "program": program, "network": network });
                Prepared {
                    request: ToolRequest::Exec { program, argv },
                    policy,
                    question: Some(ExecQuestion { subject: name, rule, detail }),
                }
            }
        })
    }

    /// A write or edit inside the working directory but in a read-only input or a hidden file of the harness is
    /// refused with its own reason; everything else is the policy's.
    fn protected(&self, path: &Path) -> Option<Decided> {
        if !path.starts_with(&self.view.workdir) || self.config.profile == Profile::Triage {
            return None;
        }
        let protected = self.view.ro_paths.iter().chain(&self.view.masked).find(|inner| path.starts_with(inner))?;
        let reason = format!(
            "{} lies inside {}, which no tool call may change; write elsewhere in the working directory.",
            path.display(),
            protected.display()
        );
        Some(Decided::Deny { by: "default", reason })
    }

    /// A broken allow file costs questions, not safety: without its rules everything that is not built in asks.
    fn rules(&self) -> Rules {
        self.allow.load().unwrap_or_else(|error| {
            tracing::warn!(%error, "the allow file could not be loaded; deciding without its rules");
            Rules::default()
        })
    }

    /// A relative path is taken in the working directory; `.` and `..` are resolved by their names, so that the
    /// policy and the worker see the same path.
    fn absolute(&self, path: &str) -> PathBuf {
        let mut absolute = PathBuf::new();
        for component in self.view.workdir.join(path).components() {
            match component {
                Component::ParentDir => {
                    absolute.pop();
                }
                Component::CurDir => {}
                other => absolute.push(other),
            }
        }
        absolute
    }

    /// Asks about the program of an `exec` (D27) and remembers a rule the answer gives.
    async fn ask(
        &self,
        id: &str,
        prepared: &Prepared,
        cancel: &CancellationToken,
    ) -> Result<std::result::Result<&'static str, (&'static str, String)>> {
        let Some(asked) = &prepared.question else {
            return Ok(Err(("invalid", "Only a program can be asked about.".into())));
        };
        let question = Question {
            id: self.ids.next(EntryType::Approval, "a"),
            kind: QuestionKind::Exec,
            call: id.to_string(),
            subject: asked.subject.clone(),
            detail: asked.detail.clone(),
        };
        let failure = Failure::default();
        let record = self.approval_log(&failure);
        let answer = ask_and_log(self.approver.as_ref(), question, None, cancel, record.as_ref()).await;
        failure.check()?;
        if let Some(by) = answer.allowed_by() {
            let scope = match answer {
                Asked::Answered(Answer::Directory) => Some(Scope::Directory),
                Asked::Answered(Answer::Always) => Some(Scope::Always),
                _ => None,
            };
            if let Some(scope) = scope {
                self.remember(scope, asked.rule.clone()).await;
            }
            return Ok(Ok(by));
        }
        let denied = match &answer {
            Asked::Answered(Answer::Deny { .. }) if !self.approver.can_answer() => (
                "no_approver",
                format!(
                    "Nobody can answer whether to run {}, so it was denied; a rule in allow.toml allows it.",
                    asked.subject
                ),
            ),
            Asked::Answered(Answer::Deny { note: Some(note) }) => ("denied", format!("Denied by the user: {note}")),
            Asked::Withdrawn => ("withdrawn", "The question was withdrawn because the call was aborted.".into()),
            Asked::TimedOut => ("timeout", "Nobody answered the question in time, so it was denied.".into()),
            _ => ("denied", "Denied by the user.".into()),
        };
        Ok(Err(denied))
    }

    /// The user's allow stands even when it cannot be written down; the failure is a warning.
    async fn remember(&self, scope: Scope, program: String) {
        let allow = self.allow.clone();
        match tokio::task::spawn_blocking(move || allow.add(scope, Rule::Program(program))).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "the allowed program could not be written to the allow file"),
            Err(error) => tracing::warn!(%error, "writing the allowed program to the allow file failed"),
        }
    }

    /// Without a group (none delegated, or the kernel refuses one) the call runs under rlimits (R4); the worker's
    /// report then says `cgroup: false`.
    fn call_group(&self, id: &str, limits: &LimitsEntry) -> Option<CallGroup> {
        let delegation = self.delegation.as_ref()?;
        let limits =
            Limits { memory_mb: limits.memory_mb, pids: limits.pids, timeout_s: limits.timeout_s, cgroup: None };
        match delegation.call_group(&format!("{}-{id}", std::process::id()), &limits) {
            Ok(group) => Some(group),
            Err(error) => {
                tracing::warn!(%error, "the call runs without a call group");
                None
            }
        }
    }

    /// Writes both entries of a call that does not run, and returns its result.
    fn not_run(&self, mut entry: ToolCallEntry, by: &'static str, message: String, word: &str) -> Result<ToolOutcome> {
        entry.policy = PolicyEntry { outcome: "deny", by, reason: Some(message.clone()) };
        self.append(EntryType::ToolCall, &entry)?;
        let text = format!("[{} {word}]\n{message}", entry.call);
        let result = Finished { text, is_error: true, ..Finished::default() };
        self.finish(entry.call, result)
    }

    async fn execute(
        &self,
        run: Run,
        cancel: &CancellationToken,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ToolOutcome> {
        let exec = matches!(run.request, ToolRequest::Exec { .. });
        let call_cancel = cancel.child_token();
        let failure = Failure::default();
        let mut network = None;
        let kind = if run.network {
            match self.start_proxy(&run.id, &call_cancel, &failure) {
                Ok((route, proxy, dir)) => {
                    network = Some((proxy, dir));
                    CallKind::Network(route)
                }
                Err(message) => {
                    let text = format!("[{} error]\n{message}", run.id);
                    return self.finish(run.id, Finished { text, is_error: true, ..Finished::default() });
                }
            }
        } else {
            CallKind::Analysis
        };
        let request = WorkerRequest {
            tool: run.request,
            call: kind,
            level: self.config.sandbox.level,
            view: self.view.clone(),
            limits: run.limits,
            env: self.config.sandbox.env.clone(),
        };
        let started = Instant::now();
        let writer = lock(&self.session).blob_writer()?;
        let mut sink = Sink {
            writer,
            stored: 0,
            cap: if exec {
                self.config.max_stored_output
            } else {
                self.config.max_stored_output.min(BUILTIN_MAX as u64)
            },
            tail: Tail::default(),
            answer: (!exec).then(Vec::new),
            on_output: if exec { Some(on_output) } else { None },
            failed: None,
        };
        let waited = self.wait_worker(&request, &mut sink, &call_cancel, run.group.as_ref()).await;
        if let Some((proxy, dir)) = network {
            proxy.stop().await;
            drop(dir);
        }
        drop(run.group);
        failure.check()?;
        let Sink { writer, stored, tail, answer, .. } = sink;
        let output = tokio::task::spawn_blocking(move || writer.finish())
            .await
            .map_err(|error| AgentError::Output(io::Error::other(error)))??;
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let blob_path = lock(&self.session).blob_path(&output.blob);
        let capped = tail.total_bytes() > stored;
        let mut finished = Finished { output: Some(output), capped, duration_ms: elapsed, ..Finished::default() };
        let id = &run.id;
        match waited {
            Waited::Aborted => {
                finished.text = format!("[{id} aborted]");
                finished.is_error = true;
            }
            Waited::Failed(message) => {
                finished.text = format!("[{id} error]\nThe sandbox worker failed: {message}");
                finished.is_error = true;
            }
            Waited::Reported(report) => {
                finished.duration_ms = report.duration_ms;
                // An error without an exit is a sandbox that was not set up; with one it is a message on the end.
                let ran =
                    report.error.is_none() || report.exit.is_some() || report.signal.is_some() || report.timed_out;
                finished.exit = report.exit;
                finished.signal = report.signal;
                finished.timed_out = report.timed_out;
                if !ran {
                    let error = report.error.clone().unwrap_or_else(|| "The program did not run.".into());
                    finished.text = format!("[{id} error]\n{error}");
                    finished.is_error = true;
                } else if exec {
                    exec_text(&mut finished, id, tail, &blob_path, report.error.as_deref());
                } else {
                    builtin_text(&mut finished, id, answer.as_deref().unwrap_or_default(), &request.tool);
                }
                let differs = !same_layers(&run.expected, &report.applied);
                finished.change = differs.then(|| (run.expected.summary(), report.applied.summary()));
                finished.applied = Some(report.applied);
            }
        }
        self.finish(run.id, finished)
    }

    /// Starts the call's proxy on a socket in a private directory; the message of an error result otherwise.
    fn start_proxy(
        &self,
        id: &str,
        cancel: &CancellationToken,
        failure: &Failure,
    ) -> std::result::Result<(NetworkRoute, Proxy, tempfile::TempDir), String> {
        let Some(base) = &self.runtime_dir else {
            return Err("No directory for the proxy socket lies outside the working and tools directories; set \
                        XDG_RUNTIME_DIR to one."
                .into());
        };
        let dir = tempfile::Builder::new()
            .prefix(&format!("dfh-proxy-{}-", std::process::id()))
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(base)
            .map_err(|error| format!("The proxy's directory in {} could not be made: {error}.", base.display()))?;
        // Inside a network namespace any port would do; without one (the degraded level) the relay listens on the
        // host's loopback, so the port must be free there. Another process may take it before the worker binds
        // it, which fails that call.
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .map_err(|error| format!("No loopback port is free for the proxy: {error}."))?;
        let socket = dir.path().join("proxy.sock");
        let net_log = {
            let (session, failure, cancel) = (self.session.clone(), failure.clone(), cancel.clone());
            Arc::new(move |record: NetRecord| {
                if let Err(error) = append_to(&session, EntryType::Net, &record) {
                    failure.set(error);
                    cancel.cancel();
                }
            })
        };
        let ids = self.ids.clone();
        let config = ProxyConfig {
            socket: socket.clone(),
            call: id.to_string(),
            mode: self.config.network,
            profile: self.config.profile,
            allow: self.allow.clone(),
            approver: self.approver.clone(),
            log: net_log,
            approvals: self.approval_log_cancelling(failure, cancel),
            cancel: cancel.clone(),
            resolver: system_resolver(),
            classify: is_private,
            question_timeout: QUESTION_TIMEOUT,
            question_id: Arc::new(move || ids.next(EntryType::Approval, "a")),
        };
        let proxy = Proxy::start(config).map_err(|error| error.to_string())?;
        Ok((NetworkRoute { proxy_socket: socket, port }, proxy, dir))
    }

    fn approval_log(&self, failure: &Failure) -> Arc<dyn Fn(ApprovalRecord) + Send + Sync> {
        let (session, failure) = (self.session.clone(), failure.clone());
        Arc::new(move |record: ApprovalRecord| {
            if let Err(error) = append_to(&session, EntryType::Approval, &record) {
                failure.set(error);
            }
        })
    }

    /// A connection's approval that cannot be logged ends the call: its answer must not be used unlogged.
    fn approval_log_cancelling(
        &self,
        failure: &Failure,
        cancel: &CancellationToken,
    ) -> Arc<dyn Fn(ApprovalRecord) + Send + Sync> {
        let (log, failure, cancel) = (self.approval_log(failure), failure.clone(), cancel.clone());
        Arc::new(move |record: ApprovalRecord| {
            log(record);
            if failure.is_set() {
                cancel.cancel();
            }
        })
    }

    /// Runs the worker to its end, or kills its process group (and call group) on `cancel` (D12).
    async fn wait_worker(
        &self,
        request: &WorkerRequest,
        sink: &mut Sink<'_>,
        cancel: &CancellationToken,
        group: Option<&CallGroup>,
    ) -> Waited {
        let bytes = match serde_json::to_vec(request) {
            Ok(bytes) => bytes,
            Err(error) => return Waited::Failed(format!("the request could not be encoded ({error}).")),
        };
        let mut command = tokio::process::Command::from(worker_command(&self.config.exe));
        command.kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Waited::Failed(format!("{} could not be started ({error}).", self.config.exe.display()));
            }
        };
        let pid = child.id().and_then(|pid| i32::try_from(pid).ok()).map(nix::unistd::Pid::from_raw);
        if let Some(mut stdin) = child.stdin.take() {
            // The worker reads the whole request before it writes anything; a worker that died early only fails
            // this write, and its report or exit says why.
            tokio::spawn(async move {
                let _ = stdin.write_all(&bytes).await;
            });
        }
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Waited::Failed("its output could not be read.".into());
        };
        let kill = || {
            if let Some(pid) = pid {
                let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
            }
            if let Some(group) = group {
                let _ = group.kill();
            }
        };
        let backstop = tokio::time::Instant::now() + Duration::from_secs(request.limits.timeout_s) + BACKSTOP;
        let far = tokio::time::Instant::now() + Duration::from_secs(u32::MAX.into());
        let (mut out_buf, mut err_buf) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
        let mut errors = Vec::new();
        let (mut out_open, mut err_open) = (true, true);
        let mut status: Option<io::Result<ExitStatus>> = None;
        let mut drain = None;
        let (mut aborted, mut overdue) = (false, false);
        while out_open || err_open || status.is_none() {
            tokio::select! {
                () = cancel.cancelled(), if !aborted => {
                    aborted = true;
                    kill();
                }
                () = tokio::time::sleep_until(backstop), if !overdue => {
                    overdue = true;
                    kill();
                }
                read = read_some(&mut stdout, &mut out_buf), if out_open => match read {
                    Some(n) => sink.push(&out_buf[..n]),
                    None => out_open = false,
                },
                read = read_some(&mut stderr, &mut err_buf), if err_open => match read {
                    Some(n) => {
                        errors.extend_from_slice(&err_buf[..n]);
                        let excess = errors.len().saturating_sub(STDERR_KEPT);
                        errors.drain(..excess);
                    }
                    None => err_open = false,
                },
                waited = child.wait(), if status.is_none() => {
                    status = Some(waited);
                    drain = Some(tokio::time::Instant::now() + DRAIN);
                }
                () = tokio::time::sleep_until(drain.unwrap_or(far)), if drain.is_some() => break,
            }
        }
        if sink.failed.is_some() {
            return Waited::Failed("its output could not be stored.".into());
        }
        if aborted {
            return Waited::Aborted;
        }
        let text = String::from_utf8_lossy(&errors);
        let last = text.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("");
        let report = serde_json::from_str::<WorkerReport>(last).ok();
        match (report, status) {
            (_, _) if overdue => Waited::Failed(format!(
                "it did not end within {} seconds of the call's timeout, so it was killed.",
                BACKSTOP.as_secs()
            )),
            (Some(report), Some(Ok(status))) if status.success() => Waited::Reported(report),
            (_, Some(Ok(status))) if last.is_empty() => {
                Waited::Failed(format!("it ended with {status} and no message."))
            }
            (_, Some(Err(error))) => Waited::Failed(format!("it could not be waited for ({error}).")),
            _ => Waited::Failed(last.to_string()),
        }
    }

    fn finish(&self, id: String, finished: Finished) -> Result<ToolOutcome> {
        let entry = ToolResultEntry {
            call: id.clone(),
            exit: finished.exit,
            signal: finished.signal,
            timed_out: finished.timed_out,
            duration_ms: finished.duration_ms,
            output: finished.output,
            output_capped: finished.capped,
            truncated: finished.truncated,
            applied: finished.applied,
            is_error: finished.is_error,
            text: finished.text.clone(),
            image: finished.image.clone().map(|(mime, data)| ImageEntry { mime, data }),
        };
        self.append(EntryType::ToolResult, &entry)?;
        Ok(ToolOutcome {
            call: id,
            text: finished.text,
            image: finished.image,
            is_error: finished.is_error,
            exit: finished.exit,
            duration_ms: finished.duration_ms,
            truncated: finished.truncated,
            sandbox_change: finished.change,
        })
    }

    fn append(&self, ty: EntryType, data: &impl Serialize) -> Result<()> {
        append_to(&self.session, ty, data)
    }
}

/// The header and body of an `exec` result (I6): `[t12 exit=0 2.1s]`, `[t12 signal=9 0.3s]` or `[t12 timeout
/// 600.0s]`, then ` truncated` and ` capped` as they apply.
fn exec_text(finished: &mut Finished, id: &str, tail: Tail, blob_path: &Path, error: Option<&str>) {
    let tail = tail.finish();
    let status = match (finished.timed_out, finished.signal, finished.exit) {
        (true, _, _) => "timeout".to_string(),
        (_, Some(signal), _) => format!("signal={signal}"),
        (_, _, Some(exit)) => format!("exit={exit}"),
        _ => "ended".to_string(),
    };
    let mut header = format!("[{id} {status} {:.1}s", finished.duration_ms as f64 / 1000.0);
    if tail.truncated {
        header.push_str(" truncated");
    }
    if finished.capped {
        header.push_str(" capped");
    }
    header.push(']');
    let mut body = tail.text;
    if tail.truncated {
        let shown = if tail.dropped_lines > 0 {
            format!("{} of {} lines", tail.lines - tail.dropped_lines, tail.lines)
        } else {
            format!("{} of {} bytes", body.len(), tail.total_bytes)
        };
        let stored = if finished.capped { "the first part of the output" } else { "full output" };
        line(&mut body, &format!("[showing the last {shown}; {stored}: {}]", blob_path.display()));
    }
    if finished.capped {
        let size = finished.output.as_ref().map_or(0, |output| output.size);
        line(&mut body, &format!("[the output beyond {size} bytes was not stored]"));
    }
    if let Some(error) = error {
        line(&mut body, error);
    }
    finished.truncated = tail.truncated;
    finished.is_error = finished.exit != Some(0) || error.is_some();
    finished.text = if body.is_empty() { header } else { format!("{header}\n{body}") };
}

fn builtin_text(finished: &mut Finished, id: &str, answer: &[u8], tool: &ToolRequest) {
    let path = match tool {
        ToolRequest::Write { path, .. } | ToolRequest::Edit { path, .. } | ToolRequest::Read { path, .. } => {
            path.display().to_string()
        }
        _ => String::new(),
    };
    let result = serde_json::from_slice::<BuiltinResult>(answer.trim_ascii());
    let (ok, body) = match (result, finished.timed_out) {
        (_, true) => (false, format!("The call timed out after {:.1} seconds.", finished.duration_ms as f64 / 1000.0)),
        (Err(_), _) => (false, "The sandbox worker gave no answer that could be read.".to_string()),
        (Ok(BuiltinResult::Text { content, first_line, lines, next_offset }), _) => {
            let mut body = content;
            if let Some(next) = next_offset {
                if !body.is_empty() && !body.ends_with('\n') {
                    body.push('\n');
                }
                let last = (first_line + lines).saturating_sub(1);
                body.push_str(&format!("[lines {first_line}-{last}; continue with offset={next}]"));
            }
            (true, body)
        }
        (Ok(BuiltinResult::Image { mime, data, bytes }), _) => {
            let body = format!("An image, {mime}, {bytes} bytes.");
            finished.image = Some((mime, data));
            (true, body)
        }
        (Ok(BuiltinResult::Binary { size, detected, offset, hexdump }), _) => {
            (true, format!("A binary file ({detected}), {size} bytes; the bytes from offset {offset}:\n{hexdump}"))
        }
        (Ok(BuiltinResult::Written { bytes, created }), _) => {
            let verb = if created { "Created" } else { "Replaced" };
            (true, format!("{verb} {path} with {bytes} bytes."))
        }
        (Ok(BuiltinResult::Edited { replacements }), _) => {
            let plural = if replacements == 1 { "" } else { "s" };
            (true, format!("Made {replacements} replacement{plural} in {path}."))
        }
        (Ok(BuiltinResult::Hashed { listing, .. }), _) => (true, listing),
        (Ok(BuiltinResult::Error { message }), _) => (false, message),
    };
    finished.is_error = !ok;
    finished.text = format!("[{id} {}]\n{body}", if ok { "ok" } else { "error" });
}

/// The layers of two reports, without what depends on the call (`net`, the phrases of `missing`).
fn same_layers(a: &Applied, b: &Applied) -> bool {
    let layers = |x: &Applied| {
        (
            x.level.clone(),
            [x.userns, x.mountns, x.pidns, x.netns, x.ipcns, x.utsns, x.seccomp, x.cgroup, x.rlimits],
            x.landlock_abi,
            x.uid,
        )
    };
    layers(a) == layers(b)
}

/// A path at its real place, with no link on the way: the worker refuses a view path through one.
fn real(path: &Path, what: &'static str) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|source| AgentError::Path { what, path: path.to_path_buf(), source })
}

/// The real place of a path that may not exist yet: its nearest existing ancestor made real, the rest as given.
fn planned(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for ancestor in absolute.ancestors() {
        if let Ok(real) = fs::canonicalize(ancestor) {
            let rest = absolute.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return real.join(rest);
        }
    }
    absolute
}

/// `$XDG_RUNTIME_DIR`, else the temporary directory, whichever lies outside every directory a call may write.
fn runtime_dir(view: &FsView) -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|dir| dir.is_absolute());
    xdg.into_iter()
        .chain([std::env::temp_dir()])
        .filter_map(|dir| fs::canonicalize(dir).ok())
        .find(|dir| !dir.starts_with(&view.workdir) && !dir.starts_with(&view.tools_dir))
}

async fn probe(exe: &Path, view: &FsView) -> Result<Applied> {
    let bytes = serde_json::to_vec(view)?;
    let mut command = tokio::process::Command::from(probe_command(exe));
    command.kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|error| AgentError::Probe(format!("{} could not be started ({error})", exe.display())))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&bytes)
            .await
            .map_err(|error| AgentError::Probe(format!("its view could not be passed ({error})")))?;
    }
    let output = child.wait_with_output().await.map_err(|error| AgentError::Probe(error.to_string()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    match stdout.lines().next().map(serde_json::from_str::<Applied>) {
        Some(Ok(applied)) if output.status.success() => Ok(applied),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let last = stderr.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("it printed nothing");
            Err(AgentError::Probe(last.to_string()))
        }
    }
}

async fn hash_file(path: &Path) -> io::Result<String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = io::Read::read(&mut file, &mut buf)?;
            if n == 0 {
                return Ok(hex::encode(hasher.finalize()));
            }
            hasher.update(&buf[..n]);
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// `None` at the end of the stream or on an error: either way nothing more comes.
async fn read_some(reader: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> Option<usize> {
    match reader.read(buf).await {
        Ok(0) | Err(_) => None,
        Ok(n) => Some(n),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn append_to(session: &SharedSession, ty: EntryType, data: &impl Serialize) -> Result<()> {
    let value = serde_json::to_value(data)?;
    lock(session).append(ty, value)?;
    Ok(())
}

/// The `t<N>` and `a<N>` counters (D10): the next number after both the session's entries of that type and the
/// ids already handed out, so that ids continue across resumes and a pending question keeps its own.
#[derive(Clone)]
struct Ids {
    session: SharedSession,
    issued: Arc<Mutex<Issued>>,
}

#[derive(Default)]
struct Issued {
    calls: u64,
    approvals: u64,
}

impl Ids {
    fn next(&self, ty: EntryType, prefix: &str) -> String {
        let logged = lock(&self.session).entries().iter().filter(|entry| entry.ty == ty).count() as u64;
        let mut issued = lock(&self.issued);
        let counter = if ty == EntryType::ToolCall { &mut issued.calls } else { &mut issued.approvals };
        *counter = (*counter).max(logged) + 1;
        format!("{prefix}{counter}")
    }
}

/// The first failure to write an entry from a callback that cannot return it.
#[derive(Clone, Default)]
struct Failure(Arc<Mutex<Option<AgentError>>>);

impl Failure {
    fn set(&self, error: AgentError) {
        lock(&self.0).get_or_insert(error);
    }

    fn is_set(&self) -> bool {
        lock(&self.0).is_some()
    }

    fn check(&self) -> Result<()> {
        lock(&self.0).take().map_or(Ok(()), Err)
    }
}

type OnOutput<'a> = &'a mut (dyn FnMut(&[u8]) + Send);

/// Where the worker's stdout goes: the blob up to the cap (D4), the tail, the caller, and for a built-in its answer.
struct Sink<'a> {
    writer: BlobWriter,
    stored: u64,
    cap: u64,
    tail: Tail,
    answer: Option<Vec<u8>>,
    on_output: Option<OnOutput<'a>>,
    failed: Option<io::Error>,
}

impl Sink<'_> {
    fn push(&mut self, bytes: &[u8]) {
        let room = usize::try_from(self.cap.saturating_sub(self.stored)).unwrap_or(usize::MAX);
        let kept = &bytes[..bytes.len().min(room)];
        if !kept.is_empty() {
            match self.writer.write_all(kept) {
                Ok(()) => self.stored += kept.len() as u64,
                Err(error) => self.failed = Some(error),
            }
        }
        self.tail.push(bytes);
        if let Some(answer) = &mut self.answer
            && answer.len() < BUILTIN_MAX
        {
            answer.extend_from_slice(&bytes[..bytes.len().min(BUILTIN_MAX - answer.len())]);
        }
        if let Some(on_output) = &mut self.on_output {
            on_output(bytes);
        }
    }
}

/// What the policy decided without a question.
enum Decided {
    Allow { by: &'static str },
    Deny { by: &'static str, reason: String },
}

impl From<Decision> for Decided {
    fn from(decision: Decision) -> Decided {
        match decision {
            Decision::Allow { by } => Decided::Allow { by },
            Decision::Deny { by, reason } => Decided::Deny { by, reason },
            // Only `exec` asks, and it handles the question itself.
            Decision::Ask => Decided::Deny { by: "default", reason: "This call would need a question.".into() },
        }
    }
}

struct Prepared {
    request: ToolRequest,
    /// `None`: ask.
    policy: Option<Decided>,
    question: Option<ExecQuestion>,
}

struct ExecQuestion {
    subject: String,
    /// What `allow.toml` remembers: the name, or the resolved path of a program named by path or in the tools
    /// directory.
    rule: String,
    detail: Value,
}

struct Run {
    id: String,
    request: ToolRequest,
    limits: Limits,
    network: bool,
    expected: Applied,
    group: Option<CallGroup>,
}

enum Waited {
    Reported(WorkerReport),
    Aborted,
    /// The worker itself failed: no report, or no usable one.
    Failed(String),
}

#[derive(Default)]
struct Finished {
    text: String,
    image: Option<(String, String)>,
    is_error: bool,
    exit: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    output: Option<dfh_session::BlobRef>,
    capped: bool,
    truncated: bool,
    applied: Option<Applied>,
    change: Option<(String, String)>,
}

/// Appends `text` on a line of its own.
fn line(body: &mut String, text: &str) {
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(text);
}
