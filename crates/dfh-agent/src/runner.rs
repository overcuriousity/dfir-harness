//! One tool call, start to end: policy, approvals, a sandboxed worker and the session entries (spec 5 to 7).

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use dfh_sandbox::cgroup::{self, CallGroup, Delegation};
use dfh_sandbox::{
    Applied, BuiltinResult, CallKind, FsView, LevelRequest, Limits, NetworkRoute, TextEdit, ToolRequest, WorkerReport,
    WorkerRequest, probe_command, resolve_program, worker_command,
};
use dfh_session::{BlobWriter, Entry, EntryType, Session};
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
use crate::proxy::{BoxFuture, Proxy, ProxyConfig, system_resolver};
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
    /// The harness's own files that no call may see: the configuration directory, the sessions root, the seal
    /// directory, the model files and key files. One that does not exist is created as a directory. The running
    /// session's directory and `allow_file` are hidden as well without being listed.
    pub hidden: Vec<PathBuf>,
    /// The layers [`ToolRunner::probe`] found for the caller; `None`: `new` runs the probe. The caller probes when
    /// it writes `sandbox.available` into the `session` entry before the runner exists, so that it runs once.
    pub probed: Option<Applied>,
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

/// What [`ToolRunner::hash_inputs`] returns: the counts and the listing as the worker produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputsHashed {
    pub files: u64,
    pub bytes: u64,
    /// One line per entry (I4); empty with no `--ro` paths.
    pub listing: Vec<u8>,
    /// Entries that could not be read (`error` lines of the listing).
    pub errors: u64,
    /// Directories on another device below an input that is not an input itself (`mount` lines): not entered,
    /// so nothing below them is hashed.
    pub mounts: u64,
    /// D11: (expected, applied) summaries when the layers the worker applied differ from the expected ones.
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
    /// The session's blobs directory, as `Session::blob_path` names a blob in it.
    blobs: PathBuf,
    /// The inputs, the masked paths a path of the view shows and the directories above them, checked before
    /// every call.
    guarded: Vec<Guarded>,
    ids: Ids,
    /// Where each network call gets the private directory of its proxy socket; `None` when no candidate lies
    /// outside what a call may write.
    runtime_dir: Option<PathBuf>,
    call_hook: Option<CallHook>,
}

/// A `tool_call` entry that `run` has written, as the call hook sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct CallLogged {
    pub call: String,
    pub tool: String,
    pub arguments: Value,
    pub network: bool,
}

/// See [`ToolRunner::set_call_hook`].
pub type CallHook = Arc<dyn Fn(&CallLogged) + Send + Sync>;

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
        let (session_dir, blobs, ids) = {
            let session = lock(&session);
            (session.dir().to_path_buf(), session.blobs_dir(), Ids::after(session.entries()))
        };
        let outputs = real(&blobs, "stored outputs directory")?;
        let tools = planned(&config.sandbox.tools_dir);
        let hidden = config.hidden.iter().map(|path| planned(path)).chain([session_dir.clone()]);
        refuse(&config.workdir, &config.ro_paths, &tools, Some(&outputs), hidden)?;
        config.sandbox.tools_dir = tools_dir(&config.sandbox.tools_dir, tools)?;
        let (mut masked, allow_file) = harness_files(&config, session_dir)?;
        let allow = AllowFile::open(&allow_file, &config.workdir);
        masked.sort();
        masked.dedup();
        if let Some(path) = masked.iter().find(|path| config.workdir.starts_with(path)) {
            return Err(AgentError::MaskedWorkdir { workdir: config.workdir.clone(), path: path.clone() });
        }
        let view = FsView {
            workdir: config.workdir.clone(),
            ro_paths: config.ro_paths.clone(),
            tools_dir: config.sandbox.tools_dir.clone(),
            outputs_dir: Some(outputs),
            system_paths: config.sandbox.system_paths.clone(),
            tmp_exec: config.sandbox.tmp_exec,
            masked,
        };
        let available = match &config.probed {
            Some(probed) => probed.clone(),
            None => run_probe(&config.exe, &view).await?,
        };
        let expected = ToolRunner::expected_for(config.sandbox.level, &available);
        let delegation = match config.sandbox.level {
            LevelRequest::Off => None,
            LevelRequest::Auto => cgroup::detect(),
        };
        let runtime_dir = runtime_dir(&view);
        let guarded = guarded(&view, &allow_file);
        Ok(ToolRunner {
            config,
            view,
            session,
            approver,
            allow,
            available,
            expected,
            delegation,
            blobs,
            guarded,
            ids,
            runtime_dir,
            call_hook: None,
        })
    }

    /// The startup probe before a session exists, for its `session` entry; the caller passes the result on as
    /// [`RunnerConfig::probed`]. The view is the one `new` builds without the session's own directory and stored
    /// outputs, with the harness's files that exist already masked. It refuses what `new` refuses and creates the
    /// tools directory as `new` would.
    pub async fn probe(config: &RunnerConfig) -> Result<Applied> {
        let workdir = real(&config.workdir, "working directory")?;
        let ro_paths: Vec<PathBuf> =
            config.ro_paths.iter().map(|path| real(path, "read-only path")).collect::<Result<_>>()?;
        let tools = planned(&config.sandbox.tools_dir);
        refuse(&workdir, &ro_paths, &tools, None, config.hidden.iter().map(|path| planned(path)))?;
        let tools_dir = tools_dir(&config.sandbox.tools_dir, tools)?;
        let allow = fs::canonicalize(&config.allow_file).ok();
        let lock = allow.as_ref().map(|allow| {
            let mut lock = allow.clone().into_os_string();
            lock.push(".lock");
            PathBuf::from(lock)
        });
        // Only what exists: the worker refuses a mask whose target is missing.
        let mut masked: Vec<PathBuf> = config.hidden.iter().filter_map(|path| fs::canonicalize(path).ok()).collect();
        masked.extend(allow.into_iter().chain(lock).filter(|path| path.exists()));
        masked.sort();
        masked.dedup();
        let view = FsView {
            workdir,
            ro_paths,
            tools_dir,
            outputs_dir: None,
            system_paths: config.sandbox.system_paths.clone(),
            tmp_exec: config.sandbox.tmp_exec,
            masked,
        };
        run_probe(&config.exe, &view).await
    }

    /// The layers the startup probe found.
    pub fn available(&self) -> &Applied {
        &self.available
    }

    /// What a call is expected to run under: the probe's layers, or the `off` report at the level `off`.
    pub fn expected(&self) -> &Applied {
        &self.expected
    }

    /// The layers a call is expected to run under at `level`, given the startup probe: what `expected` returns.
    pub fn expected_for(level: LevelRequest, available: &Applied) -> Applied {
        match level {
            LevelRequest::Off => Applied { level: "off".into(), ..Applied::default() },
            LevelRequest::Auto => available.clone(),
        }
    }

    /// Called by `run` right after each `tool_call` entry it writes is synced, so that a caller can announce the
    /// call once it is in the log. `reject` does not call it: its caller has the outcome when it returns.
    pub fn set_call_hook(&mut self, hook: CallHook) {
        self.call_hook = Some(hook);
    }

    pub async fn run(
        &self,
        call: ToolCall,
        provider_id: Option<String>,
        cancel: &CancellationToken,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ToolOutcome> {
        let id = self.ids.call();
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
        // Before the policy and any question: the user is not asked about a call that cannot run, and an answer
        // is not remembered for it.
        if let Some(message) = self.guarded.iter().find_map(Guarded::changed) {
            return self.not_run(entry, "view_changed", message, "error", true).await;
        }
        let prepared = match self.prepare(call, &mut entry, cancel).await {
            Ok(prepared) => prepared,
            Err(NotRun::Refused(by, message)) => return self.not_run(entry, by, message, "error", true).await,
            Err(NotRun::Aborted) => {
                entry.policy = PolicyEntry {
                    outcome: "deny",
                    by: "withdrawn",
                    reason: Some("The call was aborted before it ran.".into()),
                };
                self.log_call(&entry, true).await?;
                let text = format!("[{} aborted]", entry.call);
                return self.finish(entry.call, Finished { text, is_error: true, ..Finished::default() }).await;
            }
        };
        let decided = match &prepared.policy {
            Some(Decided::Deny { by, reason }) => Err((*by, reason.clone())),
            Some(Decided::Allow { by }) => Ok(*by),
            None => self.ask(&id, &prepared, cancel).await?,
        };
        let by = match decided {
            Ok(by) => by,
            Err((by, reason)) => return self.not_run(entry, by, reason, "denied", true).await,
        };
        let mut expected = self.expected.clone();
        // A delegated subtree promises a call group; a call that got none differs from what was expected (R4).
        expected.cgroup = self.delegation.is_some();
        entry.policy = PolicyEntry { outcome: "allow", by, reason: None };
        entry.sandbox = Some(expected.clone());
        self.log_call(&entry, true).await?;
        let group = self.call_group(&id, &entry.limits).await;
        let limits = Limits {
            memory_mb: entry.limits.memory_mb,
            pids: entry.limits.pids,
            timeout_s: entry.limits.timeout_s,
            cgroup: group.as_ref().map(|group| group.path().to_path_buf()),
        };
        let run = Run { id, request: prepared.request, limits, network: entry.network, expected, group };
        self.execute(run, cancel, on_output).await
    }

    /// Lists and hashes every `--ro` path in a worker (D18), for the `inputs` entries. It is not a tool call: no
    /// id, no `tool_call` entry. It refuses when an input or a directory above one changed since the start, runs
    /// under the sandbox's limits with `max_timeout_s` as its timeout, and fails with the reason when the worker
    /// does. With no `--ro` paths it starts no worker.
    pub async fn hash_inputs(&self, cancel: &CancellationToken) -> Result<InputsHashed> {
        if self.view.ro_paths.is_empty() {
            let listing = Vec::new();
            return Ok(InputsHashed { files: 0, bytes: 0, listing, errors: 0, mounts: 0, sandbox_change: None });
        }
        let fail = |reason: String| Err(AgentError::HashInputs(reason));
        if let Some(message) = self.guarded.iter().find_map(Guarded::changed) {
            return fail(message);
        }
        let settings = &self.config.sandbox;
        let limits = self.default_limits(settings.max_timeout_s.max(1));
        let group = self.call_group("inputs", &limits).await;
        let grouped = group.is_some();
        let mut expected = self.expected.clone();
        expected.cgroup = self.delegation.is_some();
        let limits = Limits {
            memory_mb: limits.memory_mb,
            pids: limits.pids,
            timeout_s: limits.timeout_s,
            cgroup: group.as_ref().map(|group| group.path().to_path_buf()),
        };
        let request = WorkerRequest {
            tool: ToolRequest::HashTree { roots: self.view.ro_paths.clone() },
            call: CallKind::Analysis,
            level: settings.level,
            view: self.view.clone(),
            limits,
            env: settings.env.clone(),
        };
        let mut sink = Sink {
            writer: None,
            answer_max: usize::try_from(self.config.max_stored_output).unwrap_or(usize::MAX),
            stored: 0,
            cap: 0,
            tail: Tail::default(),
            answer: Some(Vec::new()),
            on_output: None,
            failed: None,
        };
        let waited = self.wait_worker(&request, &mut sink, cancel, group.as_ref()).await;
        release(group).await;
        let report = match waited {
            Waited::Aborted => return fail("it was cancelled".into()),
            Waited::Failed(message) => {
                return fail(format!("the sandbox worker failed: {}", message.trim_end_matches('.')));
            }
            Waited::Reported(report) => report,
        };
        if report.timed_out {
            return fail(format!("it did not end within {} seconds", settings.max_timeout_s));
        }
        if let (None, Some(error)) = (report.exit, &report.error) {
            return fail(error.trim_end_matches('.').to_owned());
        }
        let sandbox_change = layer_change(&expected, report.applied, self.delegation.is_some(), grouped);
        let answer = sink.answer.unwrap_or_default();
        match serde_json::from_slice::<BuiltinResult>(answer.trim_ascii()) {
            Ok(BuiltinResult::Hashed { files, bytes, errors, mounts, listing }) => {
                Ok(InputsHashed { files, bytes, listing: listing.into_bytes(), errors, mounts, sandbox_change })
            }
            Ok(BuiltinResult::Error { message }) => fail(message.trim_end_matches('.').to_owned()),
            _ => fail("the sandbox worker gave no answer that could be read".into()),
        }
    }

    /// Logs a call that does not run (D25) and returns its error result.
    pub async fn reject(
        &self,
        tool: &str,
        arguments: Value,
        provider_id: Option<String>,
        by: &'static str,
        message: String,
    ) -> Result<ToolOutcome> {
        let entry = ToolCallEntry {
            call: self.ids.call(),
            tool: tool.into(),
            arguments,
            provider_id,
            program: None,
            network: false,
            sandbox: None,
            limits: self.default_limits(self.config.sandbox.timeout_s),
            policy: PolicyEntry { outcome: "deny", by, reason: None },
        };
        self.not_run(entry, by, message, "error", false).await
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

    /// The worker request and the policy decision, or why the call cannot run.
    async fn prepare(
        &self,
        call: ToolCall,
        entry: &mut ToolCallEntry,
        cancel: &CancellationToken,
    ) -> std::result::Result<Prepared, NotRun> {
        let rules = self.rules().await;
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
                    let message = "The argv list is empty; give the program as its first element.".into();
                    return Err(NotRun::Refused("invalid", message));
                };
                // One message whether the file is missing or cannot run, so that a call cannot learn which host
                // paths exist.
                let resolved = resolve_program(&name, &self.view).map_err(|_| {
                    let message = format!(
                        "`{name}` is not a program the sandbox can run; run one from the tools directory or a system \
                         path, or a script through its interpreter."
                    );
                    NotRun::Refused("not_found", message)
                })?;
                // The cancel first: the hash stops because of it, so once both are ready the call is aborted (F4).
                let hashed = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(NotRun::Aborted),
                    hashed = hash_file(&resolved.host, cancel) => hashed,
                };
                let sha256 = match hashed {
                    Ok(Some(sha256)) => sha256,
                    // Cancelled after the select looked at the token, before it looked at the hash.
                    Ok(None) => return Err(NotRun::Aborted),
                    Err(error) => {
                        let message = format!("The program {} could not be read: {error}.", resolved.path.display());
                        return Err(NotRun::Refused("not_found", message));
                    }
                };
                let (program, in_tools_dir) = (resolved.path, resolved.in_tools_dir);
                entry.program = Some(ProgramEntry { path: program.to_string_lossy().into_owned(), sha256 });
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
    async fn rules(&self) -> Rules {
        let allow = self.allow.clone();
        match tokio::task::spawn_blocking(move || allow.load()).await {
            Ok(Ok(rules)) => rules,
            Ok(Err(error)) => {
                tracing::warn!(%error, "the allow file could not be loaded; deciding without its rules");
                Rules::default()
            }
            Err(error) => {
                tracing::warn!(%error, "reading the allow file failed; deciding without its rules");
                Rules::default()
            }
        }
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
            id: self.ids.approval(),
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
    async fn call_group(&self, id: &str, limits: &LimitsEntry) -> Option<CallGroup> {
        let delegation = self.delegation.clone()?;
        let limits =
            Limits { memory_mb: limits.memory_mb, pids: limits.pids, timeout_s: limits.timeout_s, cgroup: None };
        let name = format!("{}-{id}", std::process::id());
        match tokio::task::spawn_blocking(move || delegation.call_group(&name, &limits)).await {
            Ok(Ok(group)) => Some(group),
            Ok(Err(error)) => {
                tracing::warn!(%error, "the call runs without a call group");
                None
            }
            Err(error) => {
                tracing::warn!(%error, "making the call group failed; the call runs without one");
                None
            }
        }
    }

    /// Writes both entries of a call that does not run, and returns its result.
    async fn not_run(
        &self,
        mut entry: ToolCallEntry,
        by: &'static str,
        message: String,
        word: &str,
        announce: bool,
    ) -> Result<ToolOutcome> {
        entry.policy = PolicyEntry { outcome: "deny", by, reason: Some(message.clone()) };
        self.log_call(&entry, announce).await?;
        let text = format!("[{} {word}]\n{message}", entry.call);
        let result = Finished { text, is_error: true, ..Finished::default() };
        self.finish(entry.call, result).await
    }

    async fn execute(
        &self,
        run: Run,
        cancel: &CancellationToken,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ToolOutcome> {
        let exec = matches!(run.request, ToolRequest::Exec { .. });
        // Again right before the worker: the question and the hash took time, and a process left from an earlier
        // call at the flat level could have moved a path meanwhile.
        if let Some(message) = self.guarded.iter().find_map(Guarded::changed) {
            release(run.group).await;
            let text = format!("[{} error]\n{message}", run.id);
            return self.finish(run.id, Finished { text, is_error: true, ..Finished::default() }).await;
        }
        // On a blocking thread: an append may hold the session lock while it syncs, and the writer creates a file.
        let session = self.session.clone();
        let writer = tokio::task::spawn_blocking(move || lock(&session).blob_writer()).await;
        let writer = match writer {
            Ok(Ok(writer)) => writer,
            Ok(Err(error)) => {
                release(run.group).await;
                return Err(error.into());
            }
            Err(error) => {
                release(run.group).await;
                return Err(AgentError::Output(io::Error::other(error)));
            }
        };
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
                    release(run.group).await;
                    let text = format!("[{} error]\n{message}", run.id);
                    return self.finish(run.id, Finished { text, is_error: true, ..Finished::default() }).await;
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
        let mut sink = Sink {
            writer: Some(writer),
            answer_max: BUILTIN_MAX,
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
        let grouped = run.group.is_some();
        release(run.group).await;
        failure.check()?;
        let Sink { writer, stored, tail, answer, .. } = sink;
        let Some(writer) = writer else { return Err(AgentError::Output(io::Error::other("the output has no writer"))) };
        let output = tokio::task::spawn_blocking(move || writer.finish())
            .await
            .map_err(|error| AgentError::Output(io::Error::other(error)))??;
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let blob_path = self.blobs.join(&output.blob);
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
                // A program that neither exited, nor was killed, nor timed out did not run, error or not.
                let ended = report.exit.is_some() || report.signal.is_some() || report.timed_out;
                let ran = ended || (!exec && report.error.is_none());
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
                let mut applied = report.applied;
                finished.change = layer_change(&run.expected, applied.clone(), self.delegation.is_some(), grouped);
                note_missing_group(&mut applied, self.delegation.is_some(), grouped);
                finished.applied = Some(applied);
            }
        }
        self.finish(run.id, finished).await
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
            Arc::new(move |record: NetRecord| -> BoxFuture<'static, ()> {
                let (session, failure, cancel) = (session.clone(), failure.clone(), cancel.clone());
                Box::pin(async move {
                    if let Err(error) = append_to(&session, EntryType::Net, &record).await {
                        failure.set(error);
                        cancel.cancel();
                    }
                })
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
            question_id: Arc::new(move || ids.approval()),
        };
        let proxy = Proxy::start(config).map_err(|error| error.to_string())?;
        Ok((NetworkRoute { proxy_socket: socket, port }, proxy, dir))
    }

    fn approval_log(&self, failure: &Failure) -> Log<ApprovalRecord> {
        let (session, failure) = (self.session.clone(), failure.clone());
        Arc::new(move |record: ApprovalRecord| -> BoxFuture<'static, ()> {
            let (session, failure) = (session.clone(), failure.clone());
            Box::pin(async move {
                if let Err(error) = append_to(&session, EntryType::Approval, &record).await {
                    failure.set(error);
                }
            })
        })
    }

    /// A connection's approval that cannot be logged ends the call: its answer must not be used unlogged.
    fn approval_log_cancelling(&self, failure: &Failure, cancel: &CancellationToken) -> Log<ApprovalRecord> {
        let (log, failure, cancel) = (self.approval_log(failure), failure.clone(), cancel.clone());
        Arc::new(move |record: ApprovalRecord| -> BoxFuture<'static, ()> {
            let (log, failure, cancel) = (log.clone(), failure.clone(), cancel.clone());
            Box::pin(async move {
                log(record).await;
                if failure.is_set() {
                    cancel.cancel();
                }
            })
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

    async fn finish(&self, id: String, finished: Finished) -> Result<ToolOutcome> {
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
        self.append(EntryType::ToolResult, &entry).await?;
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

    async fn append(&self, ty: EntryType, data: &impl Serialize) -> Result<()> {
        append_to(&self.session, ty, data).await
    }

    /// Writes the `tool_call` entry and, with `announce`, tells the call hook once it is synced.
    async fn log_call(&self, entry: &ToolCallEntry, announce: bool) -> Result<()> {
        self.append(EntryType::ToolCall, entry).await?;
        if announce && let Some(hook) = &self.call_hook {
            hook(&CallLogged {
                call: entry.call.clone(),
                tool: entry.tool.clone(),
                arguments: entry.arguments.clone(),
                network: entry.network,
            });
        }
        Ok(())
    }
}

/// A delegation without a group for this call: the call ran under rlimits, and the record says so (R4), at the
/// level that now applies.
fn note_missing_group(applied: &mut Applied, delegated: bool, grouped: bool) {
    const CGROUP_MISSING: &str = dfh_sandbox::missing::CGROUP_LIMITS;
    if delegated && !grouped && applied.level != "off" && !applied.missing.iter().any(|m| m == CGROUP_MISSING) {
        applied.missing.push(CGROUP_MISSING.into());
        applied.grade();
    }
}

/// The paths every call must not see: the session's directory, the allow file and its lock, and the hidden
/// directories; and the allow file's real path. Each is created first where it is missing, so that its mask has a
/// real target: the worker refuses a mask whose target does not exist, and a call could otherwise create it (an
/// allow file of its own).
fn harness_files(config: &RunnerConfig, session_dir: PathBuf) -> Result<(Vec<PathBuf>, PathBuf)> {
    let mut masked = vec![real(&session_dir, "session directory")?];
    for path in &config.hidden {
        if fs::symlink_metadata(path).is_err() {
            private_dir(path, "hidden directory")?;
        }
        masked.push(real(path, "hidden path")?);
    }
    let allow = &config.allow_file;
    if let Some(parent) = allow.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        private_dir(parent, "directory of the allow file")?;
    }
    private_file(allow, "allow file")?;
    let allow = real(allow, "allow file")?;
    // `AllowFile::add` locks beside the file a link points to.
    let mut lock = allow.clone().into_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    private_file(&lock, "lock of the allow file")?;
    masked.extend([allow.clone(), lock]);
    Ok((masked, allow))
}

fn private_dir(path: &Path, what: &'static str) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|source| AgentError::Path {
        what,
        path: path.to_path_buf(),
        source,
    })
}

/// Creates an empty file where none is; an existing one is left as it is and not opened, so that one the user may
/// only read (a hardened allow file, a directory the administrator manages) is no reason to refuse to start.
fn private_file(path: &Path, what: &'static str) -> Result<()> {
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(source) => Err(AgentError::Path { what, path: path.to_path_buf(), source }),
    }
}

/// The inputs and the masked paths that lie inside a path the view binds (the others are absent from every call),
/// and every directory above one of them up to the innermost such path. A mount point cannot be renamed inside
/// a call at the full level, but a directory above one could be, and the flat level has no mounts at all: a call
/// could move the directory aside and put a forged input or allow file of its own at the old path for the next
/// call. The allow file itself is replaced by every append, of this harness or another, so only its kind counts.
fn guarded(view: &FsView, allow_file: &Path) -> Vec<Guarded> {
    let roots: Vec<&PathBuf> = std::iter::once(&view.workdir)
        .chain(&view.ro_paths)
        .chain([&view.tools_dir])
        .chain(&view.system_paths)
        .collect();
    let inputs = view.ro_paths.iter().map(|path| (path, Role::Input));
    let masks = view
        .masked
        .iter()
        .filter(|path| roots.iter().any(|root| path.starts_with(root)))
        .map(|path| (path, Role::Masked));
    let mut guarded: Vec<Guarded> = Vec::new();
    for (path, role) in inputs.chain(masks) {
        let innermost = roots
            .iter()
            .filter(|root| path.starts_with(root) && **root != path)
            .max_by_key(|root| root.components().count());
        let above = innermost.into_iter().flat_map(|root| {
            let reached = path.ancestors().skip(1).position(|dir| dir == root.as_path()).unwrap_or(0);
            path.ancestors().skip(1).take(reached + 1)
        });
        let candidates = std::iter::once((path.as_path(), role.clone()))
            .chain(above.map(|dir| (dir, Role::Above { below: path.clone(), masked: role == Role::Masked })));
        for (candidate, role) in candidates {
            if guarded.iter().any(|known| known.path == candidate) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(candidate) else { continue };
            let check_id = candidate != allow_file;
            let id = (meta.dev(), meta.ino());
            guarded.push(Guarded { path: candidate.to_path_buf(), dir: meta.is_dir(), id, check_id, role });
        }
    }
    guarded
}

/// A path whose file must stay the one `new` found there.
struct Guarded {
    path: PathBuf,
    dir: bool,
    /// Device and inode.
    id: (u64, u64),
    check_id: bool,
    role: Role,
}

#[derive(Clone, PartialEq, Eq)]
enum Role {
    Input,
    Masked,
    /// A directory above an input or a masked path.
    Above {
        below: PathBuf,
        masked: bool,
    },
}

impl Guarded {
    /// The message of an error result when the path is gone, a link, behind one, of another kind or another file.
    fn changed(&self) -> Option<String> {
        let now = match fs::symlink_metadata(&self.path) {
            Err(_) => "missing",
            Ok(meta) if meta.file_type().is_symlink() => "a symbolic link",
            Ok(_) if fs::canonicalize(&self.path).ok().as_deref() != Some(self.path.as_path()) => {
                "behind a symbolic link"
            }
            Ok(meta) if meta.is_dir() != self.dir => {
                if meta.is_dir() {
                    "a directory"
                } else {
                    "not a directory"
                }
            }
            Ok(meta) if self.check_id && (meta.dev(), meta.ino()) != self.id => "another file than at the start",
            Ok(_) => return None,
        };
        let path = self.path.display();
        Some(match &self.role {
            Role::Input => {
                format!("{path} is a read-only input, but it is now {now}; restore it before the next call.")
            }
            Role::Masked => format!(
                "{path} holds files of the harness that no call may see, but it is now {now}; restore it before the next \
                 call."
            ),
            Role::Above { below, masked } => {
                let which = if *masked { "holds files of the harness" } else { "is a read-only input" };
                format!(
                    "{path} lies above {}, which {which}, but it is now {now}; restore it before the next call.",
                    below.display()
                )
            }
        })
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
        // Not reached: a call without an end is an error result before it gets here.
        (_, _, None) => "error".to_string(),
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

/// D11: the summaries of the expected layers and of those a call applied (after `note_missing_group`), when they
/// differ.
fn layer_change(expected: &Applied, mut applied: Applied, delegated: bool, grouped: bool) -> Option<(String, String)> {
    note_missing_group(&mut applied, delegated, grouped);
    (!same_layers(expected, &applied)).then(|| (expected.summary(), applied.summary()))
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

/// Where every call gets a mount of the sandbox's own, which would cover a path of the view at or under it.
const FRESH_MOUNTS: [&str; 4] = ["/tmp", "/dev/shm", "/dev", "/proc"];

/// A path of the view must be one a call can see: not under a fresh mount of the sandbox, and not `/`.
fn outside_fresh_mounts(path: &Path, what: &'static str) -> Result<()> {
    if path == Path::new("/") {
        return Err(AgentError::WholeFileSystem { what });
    }
    match FRESH_MOUNTS.into_iter().find(|fresh| path.starts_with(fresh)) {
        Some(fresh) => Err(AgentError::FreshMount { what, path: path.to_path_buf(), fresh }),
        None => Ok(()),
    }
}

/// A path at its real place, with no link on the way: the worker refuses a view path through one.
fn real(path: &Path, what: &'static str) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|source| AgentError::Path { what, path: path.to_path_buf(), source })
}

/// `$XDG_RUNTIME_DIR`, else the temporary directory, whichever lies outside every directory a call may write.
fn runtime_dir(view: &FsView) -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|dir| dir.is_absolute());
    xdg.into_iter()
        .chain([std::env::temp_dir()])
        .filter_map(|dir| fs::canonicalize(dir).ok())
        .find(|dir| !dir.starts_with(&view.workdir) && !dir.starts_with(&view.tools_dir))
}

/// The refusals of `new` (I6), made before anything is created, so that a refused start leaves nothing behind.
/// `tools` and `hidden` are where those paths will be ([`planned`]).
fn refuse(
    workdir: &Path,
    ro_paths: &[PathBuf],
    tools: &Path,
    outputs: Option<&Path>,
    mut hidden: impl Iterator<Item = PathBuf>,
) -> Result<()> {
    let shown = [(workdir, "working directory"), (tools, "tools directory")]
        .into_iter()
        .chain(ro_paths.iter().map(|path| (path.as_path(), "read-only path")))
        .chain(outputs.map(|path| (path, "stored outputs directory")));
    for (path, what) in shown {
        outside_fresh_mounts(path, what)?;
    }
    if let Some(input) = ro_paths.iter().find(|input| workdir.starts_with(input)) {
        return Err(AgentError::WorkdirInInput { workdir: workdir.to_path_buf(), input: input.clone() });
    }
    if let Some(path) = hidden.find(|path| workdir.starts_with(path)) {
        return Err(AgentError::MaskedWorkdir { workdir: workdir.to_path_buf(), path });
    }
    Ok(())
}

/// Creates the tools directory at `planned` and returns its real path, checked again: a link created meanwhile
/// could have moved it.
fn tools_dir(configured: &Path, planned: PathBuf) -> Result<PathBuf> {
    fs::create_dir_all(&planned).map_err(|source| AgentError::Path {
        what: "tools directory",
        path: planned,
        source,
    })?;
    let real = real(configured, "tools directory")?;
    outside_fresh_mounts(&real, "tools directory")?;
    Ok(real)
}

async fn run_probe(exe: &Path, view: &FsView) -> Result<Applied> {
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

/// The SHA-256 of the file, or `None` when `cancel` fired: it stops reading then, so that an aborted call leaves no
/// hashing behind. A stop for the cancel is never an error, so that it cannot read as one.
async fn hash_file(path: &Path, cancel: &CancellationToken) -> io::Result<Option<String>> {
    let (path, cancel) = (path.to_path_buf(), cancel.clone());
    tokio::task::spawn_blocking(move || {
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            if cancel.is_cancelled() {
                return Ok(None);
            }
            let n = match io::Read::read(&mut file, &mut buf) {
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if n == 0 {
                return Ok(Some(hex::encode(hasher.finalize())));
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

/// Appends on a blocking thread, since an append syncs the log; awaited, so that an entry is durable before what
/// it records is used.
async fn append_to(session: &SharedSession, ty: EntryType, data: &impl Serialize) -> Result<()> {
    let value = serde_json::to_value(data)?;
    let session = session.clone();
    tokio::task::spawn_blocking(move || lock(&session).append(ty, value).map(drop))
        .await
        .map_err(AgentError::LogTask)??;
    Ok(())
}

/// A log callback for the proxy and the approvals: it returns once the entry is written.
type Log<T> = Arc<dyn Fn(T) -> BoxFuture<'static, ()> + Send + Sync>;

/// Drops a call group on a blocking thread: the drop kills its processes and waits for the group to empty.
async fn release(group: Option<CallGroup>) {
    if let Some(group) = group
        && let Err(error) = tokio::task::spawn_blocking(move || drop(group)).await
    {
        tracing::warn!(%error, "the call group could not be removed");
    }
}

/// Where `path` will be once it is created: its deepest existing ancestor at its real place, then the rest.
fn planned(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut current = path;
    loop {
        if let Ok(real) = fs::canonicalize(current) {
            return rest.iter().rev().fold(real, |path, name| path.join(name));
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The `t<N>` and `a<N>` counters (D10), read from the session once: the runner is the only writer of the entries
/// that name them, so ids continue across resumes without the session lock. A call id that only an `approval`
/// names counts as used: a harness killed between an answer and its `tool_call` entry had handed it out.
#[derive(Clone)]
struct Ids(Arc<Mutex<Issued>>);

#[derive(Default)]
struct Issued {
    calls: u64,
    approvals: u64,
}

impl Ids {
    fn after(entries: &[Entry]) -> Ids {
        let number = |id: &Value, prefix: char| {
            id.as_str().and_then(|id| id.strip_prefix(prefix)).and_then(|number| number.parse::<u64>().ok())
        };
        let mut issued = Issued::default();
        let (mut calls, mut approvals) = (0, 0);
        for entry in entries {
            match entry.ty {
                EntryType::ToolCall => {
                    calls += 1;
                    issued.calls = issued.calls.max(number(&entry.data["call"], 't').unwrap_or(0));
                }
                EntryType::Approval => {
                    approvals += 1;
                    issued.calls = issued.calls.max(number(&entry.data["call"], 't').unwrap_or(0));
                    issued.approvals = issued.approvals.max(number(&entry.data["id"], 'a').unwrap_or(0));
                }
                _ => {}
            }
        }
        // An entry whose id does not read as a number still counts as one.
        issued.calls = issued.calls.max(calls);
        issued.approvals = issued.approvals.max(approvals);
        Ids(Arc::new(Mutex::new(issued)))
    }

    fn call(&self) -> String {
        let mut issued = lock(&self.0);
        issued.calls += 1;
        format!("t{}", issued.calls)
    }

    fn approval(&self) -> String {
        let mut issued = lock(&self.0);
        issued.approvals += 1;
        format!("a{}", issued.approvals)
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
    /// `None` for the hash of the inputs, whose answer is stored by the caller as the listing.
    writer: Option<BlobWriter>,
    /// The most of a built-in's answer that is kept.
    answer_max: usize,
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
        if let (false, Some(writer)) = (kept.is_empty(), &mut self.writer) {
            match writer.write_all(kept) {
                Ok(()) => self.stored += kept.len() as u64,
                Err(error) => self.failed = Some(error),
            }
        }
        self.tail.push(bytes);
        if let Some(answer) = &mut self.answer
            && answer.len() < self.answer_max
        {
            answer.extend_from_slice(&bytes[..bytes.len().min(self.answer_max - answer.len())]);
        }
        if let Some(on_output) = &mut self.on_output {
            on_output(bytes);
        }
    }
}

/// Why a call does not run: refused with its `policy.by` and message, or aborted before it started.
enum NotRun {
    Refused(&'static str, String),
    Aborted,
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
    /// What `allow.toml` remembers: the name, or the real path of a program named by path or in the tools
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_layer_change_names_both_summaries_only_when_the_layers_differ() {
        let full = Applied { level: "full".into(), userns: true, ..Applied::default() };
        assert_eq!(layer_change(&full, full.clone(), false, false), None);
        let less = Applied { level: "degraded".into(), userns: false, ..full.clone() };
        let (expected, applied) = layer_change(&full, less, false, false).unwrap();
        assert_eq!(expected, "full");
        assert!(applied.starts_with("degraded"), "{applied}");
    }

    #[test]
    fn a_delegated_call_without_a_group_names_the_missing_cgroup_limits_once() {
        let full = Applied { level: "full".into(), ..Applied::default() };
        let mut applied = full.clone();
        note_missing_group(&mut applied, true, false);
        note_missing_group(&mut applied, true, false);
        assert_eq!(applied.missing, ["cgroup limits"]);
        for (delegated, grouped) in [(false, false), (true, true)] {
            let mut applied = full.clone();
            note_missing_group(&mut applied, delegated, grouped);
            assert!(applied.missing.is_empty(), "{delegated} {grouped}");
        }
        let mut off = Applied { level: "off".into(), ..Applied::default() };
        note_missing_group(&mut off, true, false);
        assert!(off.missing.is_empty());
    }

    #[test]
    fn a_full_call_without_its_expected_group_is_graded_degraded_and_says_why() {
        let full = Applied {
            level: "full".into(),
            userns: true,
            mountns: true,
            pidns: true,
            netns: true,
            ipcns: true,
            utsns: true,
            landlock_abi: Some(6),
            seccomp: true,
            rlimits: true,
            ..Applied::default()
        };
        let mut applied = full.clone();
        note_missing_group(&mut applied, true, false);
        assert_eq!((applied.level.as_str(), applied.summary()), ("degraded", "degraded: no cgroup limits".into()));
        let mut grouped = Applied { cgroup: true, ..full };
        note_missing_group(&mut grouped, true, true);
        assert_eq!(grouped.level, "full");
    }

    #[test]
    fn a_call_group_that_was_expected_but_not_made_is_a_difference() {
        let expected = Applied { level: "full".into(), cgroup: true, ..Applied::default() };
        let mut applied = Applied { cgroup: false, ..expected.clone() };
        note_missing_group(&mut applied, true, false);
        assert!(!same_layers(&expected, &applied));
        assert!(same_layers(&expected, &Applied { missing: vec!["x".into()], ..expected.clone() }));
    }
}
