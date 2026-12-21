//! The terminal interface (no flag), in `tui`.
//! Print mode (`-p`) and JSON mode (`--mode json`): one prompt, one run, then the session is closed and sealed.
//! RPC mode (`--mode rpc`): commands on stdin until it closes.

mod json;
mod print;
mod rpc;
mod tui;

use std::fs::{File, TryLockError};
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dfh_agent::{Agent, AgentConfig, AgentError, AgentHandle, Event, RunOutcome, SessionSource};
use dfh_session::SessionError;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::cli::{AgentArgs, Mode};
use crate::commands::{Context, exposure_warning, print, resolve, sessions};
use crate::error::{CliError, Result};
use crate::{setup, term};

/// The exit code after SIGINT or SIGTERM.
const SIGNALLED: i32 = 130;

pub fn run(context: &Context, args: &AgentArgs) -> Result<i32> {
    let shown = match (args.mode, args.print) {
        (Some(Mode::Json), _) => Shown::Json,
        (Some(Mode::Rpc), _) => Shown::Rpc,
        (None, true) => Shown::Print,
        (None, false) => return tui::run(context, args),
    };
    let prompt = match shown {
        Shown::Rpc if args.prompt.is_some() => {
            return Err(CliError::Usage("RPC mode takes its prompts as commands on stdin, not as an argument.".into()));
        }
        // The session table is no protocol line, and nothing else may reach stdout in RPC mode.
        Shown::Rpc if matches!(args.resume, Some(None)) => {
            return Err(CliError::Usage(
                "In RPC mode -r needs a session id; `dfir-harness sessions` lists them.".into(),
            ));
        }
        Shown::Rpc => None,
        Shown::Print | Shown::Json => Some(prompt(args.prompt.as_deref())?),
    };
    let exe = std::env::current_exe().map_err(|source| CliError::Io { path: "/proc/self/exe".into(), source })?;
    let workdir = std::env::current_dir().map_err(|source| CliError::Io { path: ".".into(), source })?;
    let source = source(context, args, &workdir)?;
    let mut config = setup::agent_config(&context.config, args, exe, workdir)?;
    // The client answers `approval_request` events; print and JSON mode have nobody to ask.
    config.interactive_approvals = shown == Shown::Rpc;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
    let launch = Launch { source, config_dir: context.config.config_dir.clone(), prompt, shown };
    let code = runtime.block_on(drive(config, launch));
    // A signal during the close ends the process at once: no waiting for a seal that gpg still holds.
    runtime.shutdown_background();
    code
}

/// The session to work in: a new one, the newest of this directory (`-c`) or the one named (`-r ID`). Every
/// refusal comes before anything is appended to a session.
fn source(context: &Context, args: &AgentArgs, workdir: &Path) -> Result<SessionSource> {
    let sessions_root = context.config.sessions_root.clone();
    let canonical = workdir.canonicalize().map_err(|source| CliError::Io { path: workdir.to_path_buf(), source })?;
    if args.continue_last {
        let sessions = dfh_session::list_sessions(&sessions_root, Some(&canonical))?;
        return Ok(match sessions.into_iter().find(|session| session.unreadable.is_none()) {
            Some(newest) => {
                not_held(&newest.dir)?;
                SessionSource::Attach { dir: newest.dir }
            }
            None => {
                eprintln!("No earlier session here; starting a new one.");
                SessionSource::New { sessions_root }
            }
        });
    }
    match &args.resume {
        None => Ok(SessionSource::New { sessions_root }),
        // Print and JSON mode; the terminal interface opens a picker instead.
        Some(None) => {
            print(&sessions::listing(&sessions_root, &canonical)?)?;
            Err(CliError::Message("Pass a session id to -r.".into()))
        }
        Some(Some(id)) => {
            let dir = resolve(context, id)?;
            belongs_here(&dir, &canonical)?;
            not_held(&dir)?;
            Ok(SessionSource::Attach { dir })
        }
    }
}

/// A session continues only in the directory it was started in: its tool calls, rules and paths refer to it.
fn belongs_here(session_dir: &Path, workdir: &Path) -> Result<()> {
    let entries = dfh_session::read_entries(session_dir)?;
    let recorded = entries.first().and_then(|entry| entry.data["workdir"].as_str());
    match recorded {
        Some(recorded) if Path::new(recorded) != workdir => Err(CliError::Message(format!(
            "The session belongs to {}; start dfir-harness there.",
            term::line(recorded)
        ))),
        _ => Ok(()),
    }
}

/// As long as the session crate waits: a lock can outlive the process that held it for a moment.
const LOCK_WAIT: Duration = Duration::from_secs(1);

/// Refuses a session that another process holds before the sandbox is probed and the model server asked. The
/// lock is released at once; the attach takes it for good and refuses in the same sentence if it is lost meanwhile.
fn not_held(session_dir: &Path) -> Result<()> {
    let path = session_dir.join("log.jsonl");
    let log = File::open(&path).map_err(|source| CliError::Io { path: path.clone(), source })?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match log.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(TryLockError::WouldBlock) => return Err(SessionError::Locked(session_dir.to_path_buf()).into()),
            Err(TryLockError::Error(source)) => return Err(CliError::Io { path, source }),
        }
    }
}

/// A session that another process holds is refused in the session crate's own sentence.
fn start_error(error: AgentError) -> CliError {
    match error {
        AgentError::Session(locked @ SessionError::Locked(_)) => CliError::Session(locked),
        other => other.into(),
    }
}

/// The argument, else stdin when it is not a terminal; empty is a usage error.
fn prompt(argument: Option<&str>) -> Result<String> {
    let text = match argument {
        Some(text) => text.to_string(),
        None if io::stdin().is_terminal() => String::new(),
        None => {
            let mut text = String::new();
            io::stdin()
                .read_to_string(&mut text)
                .map_err(|error| CliError::Message(format!("The prompt could not be read from stdin: {error}.")))?;
            text.trim_end_matches(['\n', '\r']).to_string()
        }
    };
    if text.trim().is_empty() {
        return Err(CliError::Usage("No prompt given.".into()));
    }
    Ok(text)
}

/// What a mode writes to stdout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// The final text.
    Print,
    /// A header line, then the events of the one run.
    Json,
    /// Responses and every event.
    Rpc,
}

/// How the conversation with the agent ended, before the session is closed.
enum Ending {
    Run(RunOutcome),
    /// RPC mode: the client closed stdin.
    Eof,
    Signalled,
    /// The reader of stdout has gone (`… | head -1`).
    Closed,
}

/// What the modes show of the events.
struct Output {
    shown: Shown,
    stdout_open: bool,
    /// The run has ended; JSON mode prints no event after its `RunEnd`.
    ended: bool,
    print: print::Print,
    /// Known once the agent has reported its state.
    session_dir: Option<PathBuf>,
}

/// What `run` passes on to the agent's task.
struct Launch {
    source: SessionSource,
    config_dir: PathBuf,
    /// `None` in RPC mode.
    prompt: Option<String>,
    shown: Shown,
}

impl Output {
    /// Shows `event`; returns the outcome when it ends the run.
    fn show(&mut self, event: &Event) -> Result<Option<RunOutcome>> {
        match self.shown {
            // In RPC mode a warning is an event like the others.
            Shown::Rpc => {}
            Shown::Print | Shown::Json => {
                if let Event::Warning { message } = event {
                    eprintln!("warning: {}", term::line(message));
                }
            }
        }
        let wanted = match self.shown {
            Shown::Print => false,
            Shown::Json => !self.ended,
            Shown::Rpc => true,
        };
        if wanted && self.stdout_open {
            self.stdout_open = json::event(event)?;
        }
        self.print.observe(event);
        match event {
            Event::RunEnd { outcome } => {
                self.ended = true;
                Ok(Some(*outcome))
            }
            _ => Ok(None),
        }
    }
}

async fn drive(config: AgentConfig, launch: Launch) -> Result<i32> {
    // Installed before the session exists, so that a signal during the start still closes it.
    let mut signals = Signals::install()?;
    let base_url = config.models.get(&config.model).map(|model| model.base_url.clone()).unwrap_or_default();
    let print = print::Print::new(&config.model, &base_url);
    let reach = Reach {
        dirs: vec![launch.config_dir],
        workdir: config.runner.workdir.clone(),
        ro_paths: config.runner.ro_paths.clone(),
    };
    let shown = launch.shown;
    let source = launch.source;
    if config.hash_inputs && !config.runner.ro_paths.is_empty() {
        // The start hash can take as long as `max_timeout_s`: without this line the tool would look hung.
        eprintln!("inputs: hashing the read-only inputs");
    }
    let cancel = config.cancel_start.clone();
    let start = Agent::start(config, source);
    tokio::pin!(start);
    // A signal during the start cancels its hash; the start then ends soon, and the session is closed below.
    let (started, signalled) = tokio::select! {
        biased;
        started = &mut start => (started, false),
        () = signals.any() => {
            cancel.cancel();
            (start.await, true)
        }
    };
    let (handle, mut events) = started.map_err(start_error)?;
    let mut output = Output { shown, stdout_open: true, ended: false, print, session_dir: None };
    let ended = converse(&handle, &mut events, launch.prompt, &mut output, &mut signals, reach, signalled).await;
    let mut code = match &ended {
        Ok(Ending::Run(RunOutcome::Done) | Ending::Eof) => 0,
        Ok(Ending::Signalled) => SIGNALLED,
        Ok(Ending::Run(_) | Ending::Closed) | Err(_) => 1,
    };
    // The run's result is shown before the session closes: a failure to close must not hide it.
    let shown = match &ended {
        Ok(Ending::Run(outcome)) if shown == Shown::Print => output.print.finish(*outcome),
        _ => Ok(()),
    };
    let closed = tokio::select! {
        biased;
        () = signals.any() => {
            eprintln!("{}", not_closed(output.session_dir.as_deref()));
            return Ok(SIGNALLED);
        }
        closed = handle.shutdown() => closed,
    };
    // What the agent reported while it closed: the rest of an ended run, and warnings.
    while let Ok(event) = events.try_recv() {
        if output.show(&event).is_err() {
            output.stdout_open = false;
        }
    }
    if let Err(error) = closed {
        eprintln!("{}", CliError::from(error));
        if code == 0 {
            code = 1;
        }
    }
    ended?;
    shown?;
    Ok(code)
}

/// The sentence for a signal that arrives while the session closes.
pub(crate) fn not_closed(dir: Option<&Path>) -> String {
    let session = dir.map_or_else(|| "the session".to_string(), |dir| format!("the session {}", dir.display()));
    format!("A signal arrived while {session} was closing, so it is not closed; the next attach recovers it.")
}

/// What a tool call could see, for the warning about harness directories it can reach.
struct Reach {
    /// Harness directories besides the session's own.
    dirs: Vec<PathBuf>,
    workdir: PathBuf,
    ro_paths: Vec<PathBuf>,
}

/// Shows the session, sends the prompt and shows the events until the run ends. `signalled`: a signal arrived
/// during the start.
async fn converse(
    handle: &AgentHandle,
    events: &mut UnboundedReceiver<Event>,
    prompt: Option<String>,
    output: &mut Output,
    signals: &mut Signals,
    reach: Reach,
    signalled: bool,
) -> Result<Ending> {
    let state = handle.state().await?;
    eprintln!("session: {}", state.session_dir.display());
    eprintln!("sandbox: {}", state.sandbox);
    let dirs: Vec<Option<PathBuf>> = std::iter::once(state.session_dir.clone()).chain(reach.dirs).map(Some).collect();
    if let Some(warning) = exposure_warning(&state.layers, &dirs, &reach.workdir, &reach.ro_paths) {
        eprintln!("warning: {warning}");
    }
    output.session_dir = Some(state.session_dir.clone());
    // A signal during the start: the session exists, but it gets no prompt.
    if signalled || signals.arrived().await {
        return Ok(Ending::Signalled);
    }
    let Some(prompt) = prompt else {
        return rpc::serve(handle, events, output, signals).await;
    };
    if output.shown == Shown::Json && !json::header(&state)? {
        return Ok(Ending::Closed);
    }
    handle.prompt(prompt, Vec::new())?;
    loop {
        tokio::select! {
            biased;
            () = signals.any() => return Ok(Ending::Signalled),
            event = events.recv() => {
                let Some(event) = event else {
                    return Err(CliError::Message("The agent stopped before the run ended.".into()));
                };
                if let Some(outcome) = output.show(&event)? {
                    return Ok(Ending::Run(outcome));
                }
                if !output.stdout_open {
                    return Ok(Ending::Closed);
                }
            }
        }
    }
}

struct Signals {
    interrupt: Signal,
    terminate: Signal,
}

impl Signals {
    fn install() -> Result<Signals> {
        let install = |kind: SignalKind| {
            signal(kind).map_err(|error| CliError::Message(format!("The signal handlers could not be set: {error}.")))
        };
        Ok(Signals { interrupt: install(SignalKind::interrupt())?, terminate: install(SignalKind::terminate())? })
    }

    /// The next SIGINT or SIGTERM, including one that arrived since the last.
    async fn any(&mut self) {
        tokio::select! {
            Some(()) = self.interrupt.recv() => {}
            Some(()) = self.terminate.recv() => {}
            else => std::future::pending().await,
        }
    }

    /// Whether a signal has arrived and not been seen yet.
    async fn arrived(&mut self) -> bool {
        tokio::select! {
            biased;
            () = self.any() => true,
            () = std::future::ready(()) => false,
        }
    }
}
