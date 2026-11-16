//! The agent (I7, spec 10): one task that owns the session, the tool runner and the model client, takes commands
//! from its handles and runs pi's loop with the tool calls of a message run one at a time, in order.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dfh_provider::{
    Block, Client, Message, ModelConfig, ProviderError, StopReason, StreamEvent, Usage, body_bytes,
    is_thinking_binding_error, request_body,
};
use dfh_sandbox::{Applied, LevelRequest};
use dfh_session::{Entry, EntryType, Gpg, SealOutcome, SealReason, Session, Signing};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::approval::{Answer, Approver, DenyAll, Question};
use crate::compaction::{self, CompactionEntry, budget, needs_compaction};
use crate::context::{BuildOptions, CONTEXT_BUILDER_VERSION, build_request, context_tokens};
use crate::entries::{
    HarnessEntry, ModelChangeEntry, ModelIdentity, ModelRequestEntry, Purpose, SandboxEntry, SessionEntry,
};
use crate::error::{AgentError, Result};
use crate::events::{DeltaKind, Event, RunOutcome};
use crate::facts;
use crate::inputs;
use crate::policy::{NetworkMode, Profile};
use crate::prompt::{PromptEnv, system_prompt};
use crate::proxy::BoxFuture;
use crate::rebuild::basis;
use crate::runner::{CallLogged, RunnerConfig, SharedSession, ToolCall, ToolOutcome, ToolRunner};
use crate::tools::{parse_tool_call, tool_list};
use crate::tree::{LabelEntry, TreeNode, tree};

const CUT_OFF: &str = "The reply was cut off at the output limit before this call was complete. Issue it again.";

pub struct AgentConfig {
    pub runner: RunnerConfig,
    pub models: BTreeMap<String, ModelConfig>,
    /// The name of the model to use, a key of `models`.
    pub model: String,
    /// `models.<name>.file`, by model name: hashed into the model's identity.
    pub model_files: BTreeMap<String, PathBuf>,
    pub context_file: Option<String>,
    /// Seal each time a run ends (`log.seal = "idle"`); a seal is made on close either way.
    pub seal_on_idle: bool,
    pub gpg_key: Option<String>,
    pub seal_dir: Option<PathBuf>,
    pub hash_inputs: bool,
    /// Cancels the hash of the inputs at the start: its `inputs` entry then records the cancel, and the close is not
    /// hashed. Nothing else of the start looks at it.
    pub cancel_start: CancellationToken,
    /// Ask through `ApprovalRequest` events and `AgentHandle::answer`; otherwise every question is denied.
    pub interactive_approvals: bool,
    pub harness_version: String,
}

pub enum SessionSource {
    New { sessions_root: PathBuf },
    Attach { dir: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct State {
    pub session_id: String,
    pub session_dir: PathBuf,
    pub model: String,
    pub busy: bool,
    pub context_tokens: u64,
    pub context_window: u64,
    /// The summary of `layers`.
    pub sandbox: String,
    /// The layers calls run under (`ToolRunner::expected`): the probe's, or the `off` report at the level `off`.
    pub layers: Applied,
    pub network: NetworkMode,
    pub profile: Profile,
    pub steering: usize,
    pub follow_ups: usize,
    /// The tree size of the newest seal, 0 before the first.
    pub sealed_size: u64,
    pub tree_size: u64,
    /// Whether the newest seal is signed; `None` before the first.
    pub seal_signed: Option<bool>,
}

pub struct Agent;

impl Agent {
    /// Creates or attaches the session, writes `session` or `resume`, starts the actor. Probes once with
    /// `ToolRunner::probe` before the entry exists and passes the result on as `RunnerConfig.probed`.
    pub async fn start(config: AgentConfig, source: SessionSource) -> Result<(AgentHandle, UnboundedReceiver<Event>)> {
        let AgentConfig {
            mut runner,
            models,
            model: name,
            model_files,
            context_file,
            seal_on_idle,
            gpg_key,
            seal_dir,
            hash_inputs,
            cancel_start,
            interactive_approvals,
            harness_version,
        } = config;
        let model = models.get(&name).cloned().ok_or_else(|| AgentError::UnknownModel(name.clone()))?;
        let client = Client::new(&model).map_err(AgentError::Model)?;
        runner.workdir = canonical(&runner.workdir, "working directory")?;
        runner.ro_paths =
            runner.ro_paths.iter().map(|path| canonical(path, "read-only path")).collect::<Result<_>>()?;
        let available = ToolRunner::probe(&runner).await?;
        let host = facts::host_facts().await?;
        let identity = facts::identity(&model, model_files.get(&name).map(PathBuf::as_path), &client).await?;
        // The probe created the tools directory.
        let tools_dir = canonical(&runner.sandbox.tools_dir, "tools directory")?;
        let requested = match runner.sandbox.level {
            LevelRequest::Auto => "auto",
            LevelRequest::Off => "off",
        };
        // What calls run under: at the level `off` no sandbox, whatever the probe found.
        let sandbox = ToolRunner::expected_for(runner.sandbox.level, &available).summary();
        let env = PromptEnv {
            workdir: runner.workdir.clone(),
            ro_paths: runner.ro_paths.clone(),
            tools_dir,
            sandbox,
            network: runner.network,
            profile: runner.profile,
        };
        let prompt = system_prompt(&env, context_file.as_deref());
        let entry = SessionEntry {
            harness: HarnessEntry { version: harness_version, binary_sha256: host.binary_sha256 },
            host: host.host,
            user: host.user,
            workdir: runner.workdir.clone(),
            ro_paths: runner.ro_paths.clone(),
            profile: runner.profile,
            sandbox: SandboxEntry { requested: requested.to_owned(), available: available.clone() },
            network: runner.network,
            model: Some(identity.clone()),
            system_prompt: Some(prompt.clone()),
            builder: Some(CONTEXT_BUILDER_VERSION),
        };
        let data = serde_json::to_value(&entry)?;
        let workdir = runner.workdir.clone();
        let (session, last_seal) = tokio::task::spawn_blocking(move || {
            let session = match source {
                SessionSource::New { sessions_root } => Session::create(&sessions_root, &workdir, data),
                SessionSource::Attach { dir } => Session::attach(&dir, data),
            }?;
            let last_seal = newest_seal(session.dir());
            Ok::<_, AgentError>((session, last_seal))
        })
        .await
        .map_err(AgentError::Task)??;
        let (session_id, dir) = (session.id().to_owned(), session.dir().to_path_buf());
        let session: SharedSession = Arc::new(Mutex::new(session));
        // The one probe: the runner takes its result instead of probing again.
        runner.probed = Some(available);
        let (events, receiver) = unbounded_channel();
        let asking = interactive_approvals.then(|| Arc::new(Asking::new(events.clone())));
        let approver: Arc<dyn Approver> = match &asking {
            Some(asking) => asking.clone(),
            None => Arc::new(DenyAll),
        };
        let (profile, network) = (runner.profile, runner.network);
        let seal = SealSettings { on_idle: seal_on_idle, gpg_key, seal_dir };
        let mut runner = match ToolRunner::new(runner, session.clone(), approver).await {
            Ok(runner) => runner,
            Err(error) => {
                // The session exists already: it is closed and sealed (spec 8.3), so that it does not look like a
                // crash.
                if let Err(close) = close_session(&session, &dir, &seal).await {
                    tracing::warn!(error = %close, "the session could not be closed after a failed start");
                }
                return Err(error);
            }
        };
        // `ToolStart` once the call is in the log; from then on its output carries its id.
        let current_call = Arc::new(Mutex::new(String::new()));
        let (announce, current) = (events.clone(), current_call.clone());
        runner.set_call_hook(Arc::new(move |logged: &CallLogged| {
            logged.call.clone_into(&mut lock(&current));
            let _ = announce.send(Event::ToolStart {
                call: logged.call.clone(),
                tool: logged.tool.clone(),
                arguments: logged.arguments.clone(),
                network: logged.network,
            });
        }));
        // After the `session` entry and before any prompt; a failure warns and the session goes on.
        let inputs_start = if hash_inputs {
            let warn = |message: String| {
                let _ = events.send(Event::Warning { message });
            };
            match inputs::at_start(&runner, &session, &cancel_start, &warn).await {
                Ok(listing) => listing,
                Err(error) => {
                    // A log that cannot be written ends the start, with the session closed and sealed.
                    if let Err(close) = close_session(&session, &dir, &seal).await {
                        tracing::warn!(error = %close, "the session could not be closed after a failed start");
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        let core = Arc::new(Core {
            session,
            session_id,
            dir,
            runner,
            active: Mutex::new(Arc::new(Active { config: model, client, identity })),
            models,
            model_files,
            queues: Mutex::new(Queues::default()),
            system_prompt: prompt,
            profile,
            network,
            events,
            current_call,
            seal,
            last_seal: Mutex::new(last_seal),
            // A cancelled start asks for the session to end, not for a second hash of the same size.
            hash_inputs: hash_inputs && !(inputs_start.is_none() && cancel_start.is_cancelled()),
            inputs_start,
        });
        let (commands, inbox) = unbounded_channel();
        tokio::spawn(actor(core, inbox, asking));
        Ok((AgentHandle { commands }, receiver))
    }
}

enum Command {
    Message { lane: Lane, prompt: Prompt },
    Abort,
    SetModel { name: String, reply: oneshot::Sender<Result<()>> },
    Answer { id: String, answer: Answer },
    State(oneshot::Sender<State>),
    Messages(oneshot::Sender<Vec<(String, Message)>>),
    Seal(oneshot::Sender<Result<Option<SealOutcome>>>),
    Tree(oneshot::Sender<Vec<TreeNode>>),
    Compact(oneshot::Sender<Result<()>>),
    Branch { entry: String, reply: oneshot::Sender<Result<()>> },
    Label { entry: String, label: Option<String>, reply: oneshot::Sender<Result<()>> },
    Shutdown(oneshot::Sender<Result<()>>),
}

#[derive(Clone)]
pub struct AgentHandle {
    commands: UnboundedSender<Command>,
}

impl AgentHandle {
    /// Starts a run; while one is running, the prompt is a follow-up.
    pub fn prompt(&self, text: String, images: Vec<(String, String)>) {
        self.send(Command::Message { lane: Lane::FollowUp, prompt: Prompt { text, images } });
    }

    /// A message for the running agent: it goes in after the tool calls of the current message, none of which is
    /// skipped. While idle it starts a run.
    pub fn steer(&self, text: String) -> Result<()> {
        self.tell(Command::Message { lane: Lane::Steering, prompt: Prompt { text, images: Vec::new() } })
    }

    /// A message for when the current run would end: it continues the run instead. While idle it starts one.
    pub fn follow_up(&self, text: String) -> Result<()> {
        self.tell(Command::Message { lane: Lane::FollowUp, prompt: Prompt { text, images: Vec::new() } })
    }

    /// Ends what is running: the model stream is dropped, the worker's process tree killed, an open question
    /// withdrawn, both queues emptied. While idle it does nothing.
    pub fn abort(&self) -> Result<()> {
        self.tell(Command::Abort)
    }

    /// Answers the question of an `ApprovalRequest`; an id that is not open is ignored.
    pub fn answer(&self, approval_id: String, answer: Answer) {
        self.send(Command::Answer { id: approval_id, answer });
    }

    pub async fn state(&self) -> Result<State> {
        self.request(Command::State).await
    }

    /// The `message` entries on the branch, root first: (entry id, message).
    pub async fn messages(&self) -> Result<Vec<(String, Message)>> {
        self.request(Command::Messages).await
    }

    /// Summarises the older part of the conversation now. Refused while a run is in progress, and when there is
    /// nothing to cut.
    pub async fn compact(&self) -> Result<()> {
        self.request(Command::Compact).await?
    }

    /// Uses the model `name` from the next request on and records it in a `model_change` entry. Refused while a
    /// run is in progress.
    pub async fn set_model(&self, name: String) -> Result<()> {
        self.request(|reply| Command::SetModel { name, reply }).await?
    }

    /// Every entry of the session, in log order.
    pub async fn tree(&self) -> Result<Vec<TreeNode>> {
        self.request(Command::Tree).await
    }

    /// Moves the leaf to `entry_id`: the next prompt continues from there. The entries of the branch left behind
    /// stay in the log; a `model_change` entry is written where the new branch does not record the model, prompt
    /// and profile in use. Refused while a run is in progress.
    pub async fn branch(&self, entry_id: String) -> Result<()> {
        self.request(|reply| Command::Branch { entry: entry_id, reply }).await?
    }

    /// Appends a `label` entry for `entry_id`; `None` removes its label.
    pub async fn label(&self, entry_id: String, label: Option<String>) -> Result<()> {
        self.request(|reply| Command::Label { entry: entry_id, label, reply }).await?
    }

    /// Seals the session now (reason `manual`); `None` when there was nothing to seal.
    pub async fn seal(&self) -> Result<Option<SealOutcome>> {
        self.request(Command::Seal).await?
    }

    /// Ends a running run, appends `close`, seals (reason `close`) and stops the agent; the session is released
    /// when this returns.
    pub async fn shutdown(self) -> Result<()> {
        self.request(Command::Shutdown).await?
    }

    fn tell(&self, command: Command) -> Result<()> {
        self.commands.send(command).map_err(|_| AgentError::Stopped)
    }

    fn send(&self, command: Command) {
        if self.commands.send(command).is_err() {
            tracing::debug!("a command reached an agent that has stopped");
        }
    }

    async fn request<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| AgentError::Stopped)?;
        answer.await.map_err(|_| AgentError::Stopped)
    }
}

struct Prompt {
    text: String,
    images: Vec<(String, String)>,
}

/// A model and the client that talks to it.
struct Active {
    config: ModelConfig,
    client: Client,
    /// As the newest `session`, `resume` or `model_change` entry of this process records it.
    identity: ModelIdentity,
}

/// What waits for the running agent: steering messages go in after the tool calls of the current message,
/// follow-ups one at a time when the run would end.
#[derive(Default)]
struct Queues {
    steering: VecDeque<Prompt>,
    follow_ups: VecDeque<Prompt>,
}

#[derive(Clone, Copy)]
enum Lane {
    Steering,
    FollowUp,
}

struct SealSettings {
    on_idle: bool,
    gpg_key: Option<String>,
    seal_dir: Option<PathBuf>,
}

/// What a run needs, shared between the actor and the run it drives.
struct Core {
    session: SharedSession,
    session_id: String,
    dir: PathBuf,
    runner: ToolRunner,
    /// The model in use; `set_model` replaces it between runs.
    active: Mutex<Arc<Active>>,
    models: BTreeMap<String, ModelConfig>,
    model_files: BTreeMap<String, PathBuf>,
    queues: Mutex<Queues>,
    system_prompt: String,
    profile: Profile,
    network: NetworkMode,
    events: UnboundedSender<Event>,
    /// The id of the call `run` is running, set by the call hook: what its `ToolOutput` events name.
    current_call: Arc<Mutex<String>>,
    seal: SealSettings,
    /// Tree size and signature of the newest seal.
    last_seal: Mutex<Option<(u64, bool)>>,
    /// Hash the inputs at close as well.
    hash_inputs: bool,
    /// The listing of the `start` entry, for the comparison at close; `None` when it could not be made.
    inputs_start: Option<Vec<u8>>,
}

/// Takes commands while a run goes on, so that questions are answered, messages queued and state reported during
/// it. One thing runs at a time: a run, or a compaction or model change asked for outside one.
async fn actor(core: Arc<Core>, mut inbox: UnboundedReceiver<Command>, asking: Option<Arc<Asking>>) {
    let mut running: Option<BoxFuture<'static, ()>> = None;
    let mut cancel = CancellationToken::new();
    let reply = loop {
        // What arrived between a run's last look at the queues and its end starts the next run.
        if running.is_none() {
            let waiting = core.take_next();
            if !waiting.is_empty() {
                cancel = CancellationToken::new();
                running = Some(Box::pin(core.clone().run(waiting, cancel.clone())));
            }
        }
        tokio::select! {
            () = until_done(&mut running) => running = None,
            command = inbox.recv() => match command {
                None => break None,
                Some(Command::Shutdown(reply)) => break Some(reply),
                Some(Command::Message { lane, prompt }) => {
                    if running.is_some() {
                        core.enqueue(lane, prompt);
                    } else {
                        cancel = CancellationToken::new();
                        running = Some(Box::pin(core.clone().run(vec![prompt], cancel.clone())));
                    }
                }
                Some(Command::Abort) => {
                    cancel.cancel();
                    core.clear_queues();
                }
                Some(Command::SetModel { name, reply }) => {
                    if running.is_some() {
                        let _ = reply.send(Err(AgentError::Busy));
                    } else {
                        cancel = CancellationToken::new();
                        let core = core.clone();
                        running = Some(Box::pin(async move {
                            let _ = reply.send(core.set_model(name).await);
                        }));
                    }
                }
                Some(Command::Answer { id, answer }) => match &asking {
                    Some(asking) => asking.answer(&id, answer),
                    None => tracing::debug!(%id, "an answer arrived, but no question is asked"),
                },
                Some(Command::State(reply)) => {
                    let (core, busy) = (core.clone(), running.is_some());
                    match tokio::task::spawn_blocking(move || core.state(busy)).await {
                        Ok(state) => {
                            let _ = reply.send(state);
                        }
                        Err(error) => tracing::warn!(%error, "the state could not be read"),
                    }
                }
                Some(Command::Messages(reply)) => {
                    let core = core.clone();
                    match tokio::task::spawn_blocking(move || core.messages()).await {
                        Ok(messages) => {
                            let _ = reply.send(messages);
                        }
                        Err(error) => tracing::warn!(%error, "the messages could not be read"),
                    }
                }
                Some(Command::Seal(reply)) => {
                    let _ = reply.send(core.seal(SealReason::Manual).await);
                }
                Some(Command::Tree(reply)) => {
                    let core = core.clone();
                    match tokio::task::spawn_blocking(move || core.tree()).await {
                        Ok(nodes) => {
                            let _ = reply.send(nodes);
                        }
                        Err(error) => tracing::warn!(%error, "the tree could not be read"),
                    }
                }
                Some(Command::Compact(reply)) => {
                    if running.is_some() {
                        let _ = reply.send(Err(AgentError::Busy));
                    } else {
                        cancel = CancellationToken::new();
                        let (core, cancel) = (core.clone(), cancel.clone());
                        running = Some(Box::pin(async move {
                            let _ = reply.send(core.compact_on_request(&cancel).await);
                        }));
                    }
                }
                Some(Command::Branch { entry, reply }) => {
                    let moved = if running.is_some() { Err(AgentError::Busy) } else { core.branch(entry).await };
                    let _ = reply.send(moved);
                }
                Some(Command::Label { entry, label, reply }) => {
                    let _ = reply.send(core.label(entry, label).await);
                }
            },
        }
    };
    cancel.cancel();
    if let Some(run) = running.take() {
        run.await;
    }
    let closed = core.close().await;
    if let Err(error) = &closed {
        tracing::warn!(%error, "the session could not be closed");
    }
    // Releases the session (and its lock) before the caller hears that it is closed.
    drop(core);
    if let Some(reply) = reply {
        let _ = reply.send(closed);
    }
}

async fn until_done(running: &mut Option<BoxFuture<'static, ()>>) {
    match running {
        Some(run) => run.await,
        None => std::future::pending().await,
    }
}

/// How a compaction ended.
enum Compacted {
    Done,
    /// The whole context is recent.
    Nothing,
    /// The summary did not arrive; why, as the end of a sentence.
    Failed(String),
}

/// A tool call of the newest assistant message.
struct Call<'a> {
    id: &'a str,
    name: &'a str,
    arguments: &'a Value,
}

impl Core {
    fn emit(&self, event: Event) {
        // A receiver that is gone wants no more events; the log still has everything.
        let _ = self.events.send(event);
    }

    fn active(&self) -> Arc<Active> {
        lock(&self.active).clone()
    }

    fn queued(&self) -> (usize, usize) {
        let queues = lock(&self.queues);
        (queues.steering.len(), queues.follow_ups.len())
    }

    /// The `Queue` event goes out under the lock, so that the events tell the changes in their order.
    fn changed(&self, queues: &Queues) {
        self.emit(Event::Queue { steering: queues.steering.len(), follow_ups: queues.follow_ups.len() });
    }

    fn enqueue(&self, lane: Lane, prompt: Prompt) {
        let mut queues = lock(&self.queues);
        match lane {
            Lane::Steering => queues.steering.push_back(prompt),
            Lane::FollowUp => queues.follow_ups.push_back(prompt),
        }
        self.changed(&queues);
    }

    fn take_steering(&self) -> Vec<Prompt> {
        let mut queues = lock(&self.queues);
        let taken: Vec<Prompt> = queues.steering.drain(..).collect();
        if !taken.is_empty() {
            self.changed(&queues);
        }
        taken
    }

    fn take_follow_up(&self) -> Option<Prompt> {
        let mut queues = lock(&self.queues);
        let taken = queues.follow_ups.pop_front();
        if taken.is_some() {
            self.changed(&queues);
        }
        taken
    }

    /// What starts the next run: every steering message, else one follow-up.
    fn take_next(&self) -> Vec<Prompt> {
        let steering = self.take_steering();
        if steering.is_empty() { self.take_follow_up().into_iter().collect() } else { steering }
    }

    fn clear_queues(&self) {
        let mut queues = lock(&self.queues);
        if !queues.steering.is_empty() || !queues.follow_ups.is_empty() {
            *queues = Queues::default();
            self.changed(&queues);
        }
    }

    /// Appends each of `prompts` as a user message; whether there was any.
    async fn say(&self, prompts: Vec<Prompt>) -> Result<bool> {
        let any = !prompts.is_empty();
        for prompt in prompts {
            let mut content = vec![Block::Text { text: prompt.text }];
            content.extend(prompt.images.into_iter().map(|(mime, data)| Block::Image { mime, data }));
            append(&self.session, EntryType::Message, &Message::User { content }).await?;
        }
        Ok(any)
    }

    async fn run(self: Arc<Core>, first: Vec<Prompt>, cancel: CancellationToken) {
        // `RunStart` reports the prompt's entry: a prompt that could not be logged has no run to start.
        let outcome = match self.say(first).await {
            Ok(_) => {
                self.emit(Event::RunStart);
                self.turns(&cancel).await
            }
            Err(error) => Err(error),
        };
        let outcome = outcome.unwrap_or_else(|error| {
            self.emit(Event::Warning { message: error.to_string() });
            RunOutcome::Error
        });
        if self.seal.on_idle
            && let Err(error) = self.seal(SealReason::Idle).await
        {
            self.emit(Event::Warning { message: error.to_string() });
        }
        self.emit(Event::RunEnd { outcome });
    }

    /// Turns until the model answers without a tool call, or the run ends otherwise.
    async fn turns(&self, cancel: &CancellationToken) -> Result<RunOutcome> {
        // D24: once the server has refused a replayed thinking block, the run replays none.
        let mut replay = true;
        loop {
            if cancel.is_cancelled() {
                return Ok(RunOutcome::Aborted);
            }
            self.emit(Event::TurnStart);
            let message = self.reply(cancel, &mut replay).await?;
            let entry = append(&self.session, EntryType::Message, &message).await?;
            self.emit(Event::MessageEnd { entry: entry.id, message: message.clone() });
            let (content, stop) = match &message {
                Message::Assistant { content, stop, .. } => (content.as_slice(), *stop),
                _ => (&[][..], StopReason::Stop),
            };
            let calls: Vec<Call> = content
                .iter()
                .filter_map(|block| match block {
                    Block::ToolCall { id, name, arguments, .. } => Some(Call { id, name, arguments }),
                    _ => None,
                })
                .collect();
            // A call in a reply that failed or was aborted does not run; the context builder answers it.
            let ended = match stop {
                StopReason::Aborted => Some(RunOutcome::Aborted),
                StopReason::Error => Some(RunOutcome::Error),
                StopReason::Length => {
                    for call in &calls {
                        self.reject(call, "length", CUT_OFF.to_owned()).await?;
                    }
                    calls.is_empty().then_some(RunOutcome::Length)
                }
                StopReason::Stop | StopReason::ToolUse => {
                    self.run_calls(&calls, cancel).await?;
                    if cancel.is_cancelled() {
                        Some(RunOutcome::Aborted)
                    } else if self.say(self.take_steering()).await? || !calls.is_empty() {
                        None
                    } else {
                        // The run would end here: a follow-up continues it.
                        match self.take_follow_up() {
                            Some(next) => {
                                self.say(vec![next]).await?;
                                None
                            }
                            None => Some(RunOutcome::Done),
                        }
                    }
                }
            };
            self.emit(Event::TurnEnd);
            if let Some(outcome) = ended {
                return Ok(outcome);
            }
        }
    }

    /// Builds the request from the branch, logs its hash, sends it and returns the reply: the assistant message,
    /// or one with `stop: error` for a failure. A context that has outgrown the budget is compacted first; an
    /// overflow answer compacts once and sends again.
    async fn reply(&self, cancel: &CancellationToken, replay: &mut bool) -> Result<Message> {
        let active = self.active();
        let mut started = false;
        // At most one compaction per reply; `summarised`: it produced a summary.
        let mut compacted = false;
        let mut summarised = false;
        loop {
            let tokens = context_tokens(&lock(&self.session).branch());
            if !compacted && needs_compaction(tokens, &budget(active.config.context_window)) {
                compacted = true;
                match self.compact(cancel).await? {
                    Compacted::Done => summarised = true,
                    Compacted::Nothing => {}
                    Compacted::Failed(why) => {
                        self.emit(Event::Warning { message: AgentError::Compaction(why).to_string() });
                    }
                }
            }
            let body = {
                let session = lock(&self.session);
                let options = BuildOptions {
                    system_prompt: &self.system_prompt,
                    profile: self.profile,
                    model: &active.config,
                    replay_thinking: *replay,
                };
                request_body(&active.config, &build_request(&session.branch(), &options))
            };
            self.log_request(&body, Purpose::Turn, *replay).await?;
            if !started {
                self.emit(Event::MessageStart { role: "assistant".into() });
                started = true;
            }
            let mut received = Received::default();
            let events = &self.events;
            let sent = active.client.send(&body, cancel, &mut |event| received.forward(event, events)).await;
            let failed = match sent {
                Ok(message) => return Ok(message),
                Err(ProviderError::Overflow(_)) if summarised => {
                    "The conversation does not fit the context window even after compaction.".to_owned()
                }
                Err(ProviderError::Overflow(text)) => {
                    let name = &active.config.name;
                    // A compaction tried before this request found nothing or failed; it would again.
                    let again = if compacted { Compacted::Nothing } else { self.compact(cancel).await? };
                    compacted = true;
                    match again {
                        Compacted::Done => {
                            summarised = true;
                            continue;
                        }
                        Compacted::Nothing => format!(
                            "The conversation does not fit the context window of model `{name}`, and there is \
                             nothing older to summarise; branch to an earlier entry or use a model with a larger \
                             window: {}",
                            text.trim()
                        ),
                        Compacted::Failed(why) => format!(
                            "The conversation does not fit the context window of model `{name}`, and it could not \
                             be compacted: {why}"
                        ),
                    }
                }
                Err(ProviderError::Status { code, body }) if *replay && is_thinking_binding_error(code, &body) => {
                    let message = "The server refused a replayed thinking block; the request is sent again \
                                   without thinking blocks."
                        .to_owned();
                    self.emit(Event::Warning { message });
                    *replay = false;
                    continue;
                }
                Err(error) => error.to_string(),
            };
            return Ok(received.into_error(&active.config.model, failed));
        }
    }

    async fn log_request(&self, body: &Value, purpose: Purpose, thinking_replayed: bool) -> Result<()> {
        let active = self.active();
        let request = ModelRequestEntry {
            body_sha256: hex::encode(Sha256::digest(body_bytes(body))),
            model: active.config.name.clone(),
            sampling: active.config.sampling.clone(),
            builder: CONTEXT_BUILDER_VERSION,
            purpose,
            thinking_replayed,
        };
        append(&self.session, EntryType::ModelRequest, &request).await.map(drop)
    }

    /// Asks the model for a summary of the older part of the branch and appends the `compaction` entry. The log
    /// gets the request's hash before it is sent, and no `compaction` entry unless a summary came back.
    async fn compact(&self, cancel: &CancellationToken) -> Result<Compacted> {
        let active = self.active();
        let (planned, tokens_before) = {
            let session = lock(&self.session);
            let branch = session.branch();
            let planned = compaction::plan(&branch, active.config.context_window)
                .map(|(request, cut)| (request, branch[cut].id.clone()));
            (planned, context_tokens(&branch))
        };
        let Some((request, first_kept)) = planned else { return Ok(Compacted::Nothing) };
        self.emit(Event::CompactionStart);
        let body = request_body(&active.config, &request);
        self.log_request(&body, Purpose::Compaction, false).await?;
        let events = &self.events;
        let mut forward = |event: StreamEvent| {
            if let StreamEvent::Retry { attempt, delay_ms, reason } = event {
                let _ = events.send(Event::Retry { attempt, delay_ms, reason });
            }
        };
        let summary = match active.client.send(&body, cancel, &mut forward).await {
            Err(error) => return Ok(Compacted::Failed(error.to_string())),
            Ok(Message::Assistant { stop: StopReason::Aborted, .. }) => {
                return Ok(Compacted::Failed("it was aborted".to_owned()));
            }
            Ok(Message::Assistant { content, .. }) => content
                .into_iter()
                .filter_map(|block| match block {
                    Block::Text { text } => Some(text),
                    _ => None,
                })
                .collect::<String>(),
            Ok(_) => String::new(),
        };
        let summary = summary.trim().to_owned();
        if summary.is_empty() {
            return Ok(Compacted::Failed("the model returned no summary".to_owned()));
        }
        let entry =
            append(&self.session, EntryType::Compaction, &CompactionEntry { summary, first_kept, tokens_before })
                .await?;
        let tokens_after = context_tokens(&lock(&self.session).branch());
        self.emit(Event::CompactionEnd { entry: entry.id, tokens_before, tokens_after });
        Ok(Compacted::Done)
    }

    /// The client and identity are made first, so that a model that cannot be used leaves no entry.
    async fn set_model(&self, name: String) -> Result<()> {
        let Some(config) = self.models.get(&name).cloned() else {
            let known = self.models.keys().map(String::as_str).collect::<Vec<_>>().join(", ");
            return Err(AgentError::NoSuchModel { name, known });
        };
        let client = Client::new(&config).map_err(AgentError::Model)?;
        let identity = facts::identity(&config, self.model_files.get(&name).map(PathBuf::as_path), &client).await?;
        let change = ModelChangeEntry {
            model: identity.clone(),
            system_prompt: self.system_prompt.clone(),
            profile: self.profile,
        };
        append(&self.session, EntryType::ModelChange, &change).await?;
        *lock(&self.active) = Arc::new(Active { config, client, identity });
        self.emit(Event::ModelChanged { model: name });
        Ok(())
    }

    /// `AgentHandle::compact`: a compaction outside a run, sealed like one when the session seals on idle.
    async fn compact_on_request(&self, cancel: &CancellationToken) -> Result<()> {
        let compacted = match self.compact(cancel).await? {
            Compacted::Done => Ok(()),
            Compacted::Nothing => return Err(AgentError::NothingToCompact),
            Compacted::Failed(why) => Err(AgentError::Compaction(why)),
        };
        if self.seal.on_idle
            && let Err(error) = self.seal(SealReason::Idle).await
        {
            self.emit(Event::Warning { message: error.to_string() });
        }
        compacted
    }

    /// The tool calls of a message, one at a time, in order.
    async fn run_calls(&self, calls: &[Call<'_>], cancel: &CancellationToken) -> Result<()> {
        let mut answered: HashSet<&str> = HashSet::new();
        for call in calls {
            if cancel.is_cancelled() {
                break;
            }
            if !answered.insert(call.id) {
                let message = format!(
                    "Another call in this message already has the id `{}`, so this one did not run. Issue it again. \
                     {}",
                    call.id,
                    tool_list(self.profile)
                );
                self.reject(call, "invalid", message).await?;
                continue;
            }
            match parse_tool_call(call.name, call.arguments.clone(), self.profile) {
                Err((by, message)) => self.reject(call, by, message).await?,
                Ok(parsed) => self.execute(call, parsed, cancel).await?,
            }
        }
        Ok(())
    }

    /// Logs a call that does not run (D25); both of its events follow its entries.
    async fn reject(&self, call: &Call<'_>, by: &'static str, message: String) -> Result<()> {
        let outcome =
            self.runner.reject(call.name, call.arguments.clone(), Some(call.id.to_owned()), by, message).await?;
        self.emit(Event::ToolStart {
            call: outcome.call.clone(),
            tool: call.name.to_owned(),
            arguments: call.arguments.clone(),
            network: false,
        });
        self.tool_end(&outcome);
        Ok(())
    }

    /// Runs a call; its `ToolStart` comes from the runner's call hook once the `tool_call` entry is written, which
    /// is also when the call has its id (output only flows after that).
    async fn execute(&self, call: &Call<'_>, parsed: ToolCall, cancel: &CancellationToken) -> Result<()> {
        let mut decoder = Utf8Stream::default();
        let outcome = {
            let mut on_output = |bytes: &[u8]| {
                let text = decoder.push(bytes);
                if !text.is_empty() {
                    self.emit(Event::ToolOutput { call: lock(&self.current_call).clone(), text });
                }
            };
            self.runner.run(parsed, Some(call.id.to_owned()), cancel, &mut on_output).await?
        };
        let rest = decoder.finish();
        if !rest.is_empty() {
            self.emit(Event::ToolOutput { call: outcome.call.clone(), text: rest });
        }
        self.tool_end(&outcome);
        if let Some((expected, applied)) = &outcome.sandbox_change {
            let message = format!(
                "The call {} ran with the sandbox {applied}, not {expected} as the startup probe found.",
                outcome.call
            );
            self.emit(Event::Warning { message });
        }
        Ok(())
    }

    fn tool_end(&self, outcome: &ToolOutcome) {
        self.emit(Event::ToolEnd {
            call: outcome.call.clone(),
            is_error: outcome.is_error,
            exit: outcome.exit,
            duration_ms: outcome.duration_ms,
            truncated: outcome.truncated,
            text: outcome.text.clone(),
        });
    }

    /// Seals and reports it.
    async fn seal(&self, reason: SealReason) -> Result<Option<SealOutcome>> {
        let outcome = seal(&self.dir, reason, &self.seal).await?;
        if let Some(outcome) = &outcome {
            *lock(&self.last_seal) = Some((outcome.tree_size, outcome.signed));
            self.emit(Event::Sealed {
                tree_size: outcome.tree_size,
                signed: outcome.signed,
                file: outcome.file.display().to_string(),
            });
            if let Some(warning) = &outcome.warning {
                self.emit(Event::Warning { message: warning.clone() });
            }
        }
        Ok(outcome)
    }

    /// Appends `close` and seals over it (spec 8.3: on close in either seal mode). A failed append still gets a
    /// seal over what is there; the first error is returned.
    async fn close(&self) -> Result<()> {
        // A failed `inputs` entry does not keep `close` from being written; its error is reported with the rest.
        let hashed = if self.hash_inputs {
            let warn = |message: String| self.emit(Event::Warning { message });
            inputs::at_close(&self.runner, &self.session, self.inputs_start.as_deref(), &warn).await
        } else {
            Ok(())
        };
        let closed = append(&self.session, EntryType::Close, &serde_json::json!({})).await;
        let sealed = self.seal(SealReason::Close).await;
        hashed.and(closed).and(sealed).map(drop)
    }

    /// Reads the session; called on a blocking thread, since an append may hold the lock while it syncs.
    fn state(&self, busy: bool) -> State {
        let active = self.active();
        let (steering, follow_ups) = self.queued();
        let session = lock(&self.session);
        let (sealed_size, seal_signed) = match *lock(&self.last_seal) {
            Some((size, signed)) => (size, Some(signed)),
            None => (0, None),
        };
        State {
            session_id: self.session_id.clone(),
            session_dir: self.dir.clone(),
            model: active.config.name.clone(),
            busy,
            context_tokens: context_tokens(&session.branch()),
            context_window: active.config.context_window,
            sandbox: self.runner.expected().summary(),
            layers: self.runner.expected().clone(),
            network: self.network,
            profile: self.profile,
            steering,
            follow_ups,
            sealed_size,
            tree_size: session.head().size,
            seal_signed,
        }
    }

    fn tree(&self) -> Vec<TreeNode> {
        let session = lock(&self.session);
        tree(session.entries(), &session.branch())
    }

    /// Moves the leaf. The requests that follow are built with this process's model, prompt and profile; where
    /// the new branch's own record says otherwise (it lies before a model change or a resume), a `model_change`
    /// entry records them there, so that `verify` rebuilds those requests.
    async fn branch(&self, entry: String) -> Result<()> {
        let session = self.session.clone();
        let active = self.active();
        let in_use = (active.identity.clone(), self.system_prompt.clone(), self.profile);
        tokio::task::spawn_blocking(move || {
            let mut session = lock(&session);
            match session.set_leaf(&entry) {
                Ok(()) => {}
                Err(dfh_session::SessionError::NotFound(_)) => return Err(AgentError::UnknownEntry(entry)),
                Err(other) => return Err(other.into()),
            }
            if basis(&session.branch()).as_ref() != Some(&in_use) {
                let (model, system_prompt, profile) = in_use;
                let change = serde_json::to_value(ModelChangeEntry { model, system_prompt, profile })?;
                session.append(EntryType::ModelChange, change)?;
            }
            Ok(())
        })
        .await
        .map_err(AgentError::LogTask)?
    }

    async fn label(&self, target: String, label: Option<String>) -> Result<()> {
        let session = self.session.clone();
        let data = serde_json::to_value(LabelEntry { target: target.clone(), label })?;
        tokio::task::spawn_blocking(move || {
            let mut session = lock(&session);
            if !session.entries().iter().any(|entry| entry.id == target) {
                return Err(AgentError::UnknownEntry(target));
            }
            session.append(EntryType::Label, data)?;
            Ok(())
        })
        .await
        .map_err(AgentError::LogTask)?
    }

    fn messages(&self) -> Vec<(String, Message)> {
        let session = lock(&self.session);
        session
            .branch()
            .into_iter()
            .filter(|entry| entry.ty == EntryType::Message)
            .filter_map(|entry| match serde_json::from_value(entry.data.clone()) {
                Ok(message) => Some((entry.id.clone(), message)),
                Err(error) => {
                    tracing::warn!(entry = %entry.id, %error, "a message entry does not parse and is left out");
                    None
                }
            })
            .collect()
    }
}

/// What a reply streamed so far, so that a reply that fails keeps it in the log.
#[derive(Default)]
struct Received {
    text: String,
    thinking: String,
}

impl Received {
    fn forward(&mut self, event: StreamEvent, events: &UnboundedSender<Event>) {
        let event = match event {
            StreamEvent::Text(text) => {
                self.text.push_str(&text);
                Event::MessageDelta { kind: DeltaKind::Text, text }
            }
            StreamEvent::Thinking(text) => {
                self.thinking.push_str(&text);
                Event::MessageDelta { kind: DeltaKind::Thinking, text }
            }
            StreamEvent::Retry { attempt, delay_ms, reason } => Event::Retry { attempt, delay_ms, reason },
            StreamEvent::ToolCallStarted { .. } => return,
        };
        let _ = events.send(event);
    }

    /// The assistant message of a reply that failed with `error`.
    fn into_error(self, model: &str, error: String) -> Message {
        let mut content = Vec::new();
        if !self.thinking.is_empty() {
            content.push(Block::Thinking { text: self.thinking, signature: None, redacted: None });
        }
        if !self.text.is_empty() {
            content.push(Block::Text { text: self.text });
        }
        Message::Assistant {
            content,
            model: model.to_owned(),
            served: None,
            usage: Usage::default(),
            stop: StopReason::Error,
            error: Some(error),
        }
    }
}

/// Turns output chunks into text without splitting a character that straddles two chunks.
#[derive(Default)]
struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    fn push(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let complete = self.pending.len() - incomplete_tail(&self.pending);
        let text = String::from_utf8_lossy(&self.pending[..complete]).into_owned();
        self.pending.drain(..complete);
        text
    }

    fn finish(&mut self) -> String {
        let text = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        text
    }
}

/// The length of a UTF-8 sequence at the end of `bytes` that has started but is not complete.
fn incomplete_tail(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let byte = bytes[bytes.len() - back];
        if byte & 0xC0 != 0x80 {
            let needed = match byte {
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF7 => 4,
                _ => 1,
            };
            return if needed > back { back } else { 0 };
        }
    }
    0
}

/// The approver of interactive modes: a question goes out as an `ApprovalRequest` event and waits for
/// `AgentHandle::answer`; `ApprovalResolved` follows once its `approval` entry is written.
struct Asking {
    events: UnboundedSender<Event>,
    open: Mutex<HashMap<String, oneshot::Sender<Answer>>>,
}

impl Asking {
    fn new(events: UnboundedSender<Event>) -> Asking {
        Asking { events, open: Mutex::new(HashMap::new()) }
    }

    fn answer(&self, id: &str, answer: Answer) {
        match lock(&self.open).remove(id) {
            Some(sender) => {
                let _ = sender.send(answer);
            }
            None => tracing::debug!(%id, "an answer arrived for a question that is not open"),
        }
    }
}

impl Approver for Asking {
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
        let (sender, receiver) = oneshot::channel();
        lock(&self.open).insert(question.id.clone(), sender);
        let _ = self.events.send(Event::ApprovalRequest { question });
        receiver
    }

    fn resolved(&self, id: &str, answer: &'static str) {
        lock(&self.open).remove(id);
        let _ = self.events.send(Event::ApprovalResolved { id: id.to_owned(), answer: answer.to_owned() });
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Appends on a blocking thread, since an append syncs the log; awaited, so that an entry is durable before it is
/// reported or used.
async fn append(session: &SharedSession, ty: EntryType, data: &impl Serialize) -> Result<Entry> {
    let value = serde_json::to_value(data)?;
    let session = session.clone();
    let entry =
        tokio::task::spawn_blocking(move || lock(&session).append(ty, value)).await.map_err(AgentError::LogTask)??;
    Ok(entry)
}

/// Seals on a blocking thread through `dfh_session::seal` (D26: gpg without a terminal).
async fn seal(dir: &Path, reason: SealReason, settings: &SealSettings) -> Result<Option<SealOutcome>> {
    let dir = dir.to_path_buf();
    let key = settings.gpg_key.clone();
    let seal_dir = settings.seal_dir.clone();
    tokio::task::spawn_blocking(move || {
        let gpg = key.as_ref().and_then(|_| Gpg::find(None));
        let signing = Signing { gpg: gpg.as_ref(), key: key.as_deref(), seal_dir: seal_dir.as_deref() };
        dfh_session::seal(&dir, reason, &signing)
    })
    .await
    .map_err(AgentError::Task)?
    .map_err(AgentError::from)
}

/// `close` and a seal over it, for a session the agent never started on; the first error is returned.
async fn close_session(session: &SharedSession, dir: &Path, settings: &SealSettings) -> Result<()> {
    let closed = append(session, EntryType::Close, &serde_json::json!({})).await;
    let sealed = seal(dir, SealReason::Close, settings).await;
    closed.and(sealed).map(drop)
}

fn canonical(path: &Path, what: &'static str) -> Result<PathBuf> {
    std::fs::canonicalize(path).map_err(|source| AgentError::Path { what, path: path.to_path_buf(), source })
}

/// The tree size and signature of the newest seal in the session's `seals` directory, from the file names
/// (`<size>_<utc>.json` or `.asc`).
fn newest_seal(dir: &Path) -> Option<(u64, bool)> {
    let entries = std::fs::read_dir(dir.join("seals")).ok()?;
    entries
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let (size, _) = name.split_once('_')?;
            let signed = name.ends_with(".asc");
            (signed || name.ends_with(".json")).then_some((size.parse::<u64>().ok()?, signed))
        })
        .max()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_character_split_across_chunks_is_shown_whole() {
        let mut stream = Utf8Stream::default();
        let bytes = "aé€😀".as_bytes();
        let mut shown = String::new();
        for byte in bytes {
            shown.push_str(&stream.push(std::slice::from_ref(byte)));
        }
        shown.push_str(&stream.finish());
        assert_eq!(shown, "aé€😀");
        assert_eq!(stream.push(b"\xff ok"), "\u{fffd} ok");
    }

    #[test]
    fn a_failed_reply_keeps_what_arrived() {
        let received = Received { text: "par".into(), thinking: "hm".into() };
        let message = received.into_error("m", "broken".into());
        let Message::Assistant { content, stop, error, .. } = message else { panic!() };
        assert_eq!(
            content,
            [
                Block::Thinking { text: "hm".into(), signature: None, redacted: None },
                Block::Text { text: "par".into() }
            ]
        );
        assert_eq!((stop, error.as_deref()), (StopReason::Error, Some("broken")));
    }
}
