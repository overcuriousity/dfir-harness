//! The agent (I7, spec 10): one task that owns the session, the tool runner and the model client, takes commands
//! from its handles and runs pi's loop with the tool calls of a message run one at a time, in order.

mod actor;
mod compact;
mod model;
mod run;
mod session;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dfh_provider::{Block, Client, Message, ModelConfig};
use dfh_sandbox::{Applied, LevelRequest};
use dfh_session::{Entry, EntryType, Gpg, SealOutcome, SealReason, Session, Signing};
use serde::Serialize;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

pub use self::actor::AgentHandle;
use self::actor::actor;
use crate::approval::{Answer, Approver, DenyAll, Question};
use crate::context::{CONTEXT_BUILDER_VERSION, context_tokens};
use crate::entries::{HarnessEntry, ModelIdentity, SandboxEntry, SessionEntry};
use crate::error::{AgentError, Result};
use crate::events::Event;
use crate::facts;
use crate::inputs;
use crate::policy::{NetworkMode, Profile};
use crate::prompt::{PromptEnv, system_prompt};
use crate::runner::{CallLogged, RunnerConfig, SharedSession, ToolRunner};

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
    /// gpg may not start a pinentry ([`Gpg::without_pinentry`]): for the terminal interface without a graphical
    /// display, where a terminal pinentry would draw over the screen. A seal then needs a cached passphrase or PIN,
    /// or is written unsigned with a warning.
    pub gpg_without_pinentry: bool,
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
            gpg_without_pinentry,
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
        let seal = SealSettings { on_idle: seal_on_idle, gpg_key, without_pinentry: gpg_without_pinentry, seal_dir };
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
            sealing: tokio::sync::Mutex::new(()),
            // A cancelled start asks for the session to end, not for a second hash of the same size.
            hash_inputs: hash_inputs && !(inputs_start.is_none() && cancel_start.is_cancelled()),
            inputs_start,
            context_size: ContextSize::default(),
        });
        let (commands, inbox) = unbounded_channel();
        tokio::spawn(actor(core, inbox, asking));
        Ok((AgentHandle::new(commands), receiver))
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
    without_pinentry: bool,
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
    /// One seal at a time: a manual seal may be asked for while a run seals.
    sealing: tokio::sync::Mutex<()>,
    /// Hash the inputs at close as well.
    hash_inputs: bool,
    /// The listing of the `start` entry, for the comparison at close; `None` when it could not be made.
    inputs_start: Option<Vec<u8>>,
    context_size: ContextSize,
}

/// The newest `context_tokens`, with the leaf it was counted at: a branch never changes once its leaf exists, and
/// the state is asked for far more often than the leaf moves.
#[derive(Clone, Default)]
struct ContextSize(Arc<Mutex<Option<(String, u64)>>>);

impl ContextSize {
    fn note(&self, session: &Session, tokens: u64) -> u64 {
        *lock(&self.0) = session.leaf().map(|leaf| (leaf.to_owned(), tokens));
        tokens
    }

    /// Parses the branch unless its size is known. For a blocking thread, as every reading of the session is: an
    /// append may hold the lock while it syncs.
    fn of(&self, session: &Session) -> u64 {
        let known = lock(&self.0).as_ref().filter(|(leaf, _)| session.leaf() == Some(leaf)).map(|(_, tokens)| *tokens);
        known.unwrap_or_else(|| self.note(session, context_tokens(&session.branch())))
    }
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

    /// Appends each of `prompts` as a user message and returns the `MessageEnd` of each, for the caller to emit
    /// where it belongs in the order of events.
    async fn say(&self, prompts: Vec<Prompt>) -> Result<Vec<Event>> {
        let mut logged = Vec::new();
        for prompt in prompts {
            let mut content = vec![Block::Text { text: prompt.text }];
            content.extend(prompt.images.into_iter().map(|(mime, data)| Block::Image { mime, data }));
            let message = Message::User { content };
            let entry = append(&self.session, EntryType::Message, &message).await?;
            logged.push(Event::MessageEnd { entry: entry.id, message });
        }
        Ok(logged)
    }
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
    let without_pinentry = settings.without_pinentry;
    tokio::task::spawn_blocking(move || {
        let gpg = key.as_ref().and_then(|_| Gpg::find(None)).map(|gpg| gpg.without_pinentry(without_pinentry));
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
