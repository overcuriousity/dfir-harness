//! Print mode (`-p`) and JSON mode (`--mode json`): one prompt, one run, then the session is closed and sealed.

mod json;
mod print;

use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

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
    let json = match (args.mode, args.print) {
        (Some(Mode::Json), _) => true,
        (Some(Mode::Rpc), _) => return Err(CliError::Usage("RPC mode arrives in stage 4.".into())),
        (None, true) => false,
        (None, false) => {
            return Err(CliError::Usage(
                "The terminal interface arrives in stage 5; use -p or --mode json until then.".into(),
            ));
        }
    };
    let prompt = prompt(args.prompt.as_deref())?;
    let exe = std::env::current_exe().map_err(|source| CliError::Io { path: "/proc/self/exe".into(), source })?;
    let workdir = std::env::current_dir().map_err(|source| CliError::Io { path: ".".into(), source })?;
    let source = source(context, args, &workdir)?;
    let config = setup::agent_config(&context.config, args, exe, workdir)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
    let launch = Launch { source, config_dir: context.config.config_dir.clone(), prompt, json };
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
        return Ok(match dfh_session::list_sessions(&sessions_root, Some(&canonical))?.into_iter().next() {
            Some(newest) => SessionSource::Attach { dir: newest.dir },
            None => {
                eprintln!("No earlier session here; starting a new one.");
                SessionSource::New { sessions_root }
            }
        });
    }
    match &args.resume {
        None => Ok(SessionSource::New { sessions_root }),
        // Stage 5 replaces the list with a picker.
        Some(None) => {
            print(&sessions::listing(&sessions_root, &canonical)?)?;
            Err(CliError::Message("Pass a session id to -r.".into()))
        }
        Some(Some(id)) => {
            let dir = resolve(context, id)?;
            belongs_here(&dir, &canonical)?;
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

/// How the conversation with the agent ended, before the session is closed.
enum Ending {
    Run(RunOutcome),
    Signalled,
    /// The reader of stdout has gone (`… | head -1`).
    Closed,
}

/// What the modes show of the events.
struct Output {
    json: bool,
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
    prompt: String,
    json: bool,
}

impl Output {
    /// Shows `event`; returns the outcome when it ends the run.
    fn show(&mut self, event: &Event) -> Result<Option<RunOutcome>> {
        if let Event::Warning { message } = event {
            eprintln!("warning: {}", term::line(message));
        }
        if self.json && self.stdout_open && !self.ended {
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
    let json = launch.json;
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
    let mut output = Output { json, stdout_open: true, ended: false, print, session_dir: None };
    let ended = converse(&handle, &mut events, launch.prompt, &mut output, &mut signals, reach, signalled).await;
    let mut code = match &ended {
        Ok(Ending::Run(RunOutcome::Done)) => 0,
        Ok(Ending::Signalled) => SIGNALLED,
        Ok(Ending::Run(_) | Ending::Closed) | Err(_) => 1,
    };
    // The run's result is shown before the session closes: a failure to close must not hide it.
    let shown = match &ended {
        Ok(Ending::Run(outcome)) if !json => output.print.finish(*outcome),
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
fn not_closed(dir: Option<&Path>) -> String {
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
    prompt: String,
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
    if output.json && !json::header(&state)? {
        return Ok(Ending::Closed);
    }
    handle.prompt(prompt, Vec::new());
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
