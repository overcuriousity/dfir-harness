//! Print mode (`-p`) and JSON mode (`--mode json`): one prompt, one run, then the session is closed and sealed.

mod json;
mod print;

use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;

use dfh_agent::{Agent, AgentConfig, AgentHandle, Event, RunOutcome, SessionSource};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::cli::{AgentArgs, Mode};
use crate::commands::Context;
use crate::error::{CliError, Result};
use crate::setup;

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
    if args.continue_last || args.resume.is_some() {
        return Err(CliError::Usage("Resuming a session arrives in stage 4.".into()));
    }
    let prompt = prompt(args.prompt.as_deref())?;
    let exe = std::env::current_exe().map_err(|source| CliError::Io { path: "/proc/self/exe".into(), source })?;
    let workdir = std::env::current_dir().map_err(|source| CliError::Io { path: ".".into(), source })?;
    let config = setup::agent_config(&context.config, args, exe, workdir)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
    runtime.block_on(drive(config, context.config.sessions_root.clone(), prompt, json))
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
}

impl Output {
    /// Shows `event`; returns the outcome when it ends the run.
    fn show(&mut self, event: &Event) -> Result<Option<RunOutcome>> {
        if let Event::Warning { message } = event {
            eprintln!("warning: {message}");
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

async fn drive(config: AgentConfig, sessions_root: PathBuf, prompt: String, json: bool) -> Result<i32> {
    // Installed before the session exists, so that a signal during the start still closes it.
    let mut signals = Signals::install()?;
    let base_url = config.models.get(&config.model).map(|model| model.base_url.clone()).unwrap_or_default();
    let print = print::Print::new(&config.model, &base_url);
    let (handle, mut events) = Agent::start(config, SessionSource::New { sessions_root }).await?;
    let mut output = Output { json, stdout_open: true, ended: false, print };
    let ended = converse(&handle, &mut events, prompt, &mut output, &mut signals).await;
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
    let closed = handle.shutdown().await;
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

/// Shows the session, sends the prompt and shows the events until the run ends.
async fn converse(
    handle: &AgentHandle,
    events: &mut UnboundedReceiver<Event>,
    prompt: String,
    output: &mut Output,
    signals: &mut Signals,
) -> Result<Ending> {
    let state = handle.state().await?;
    eprintln!("session: {}", state.session_dir.display());
    eprintln!("sandbox: {}", state.sandbox);
    if output.json && !json::header(&state)? {
        return Ok(Ending::Closed);
    }
    handle.prompt(prompt, Vec::new());
    loop {
        tokio::select! {
            biased;
            _ = signals.interrupt.recv() => return Ok(Ending::Signalled),
            _ = signals.terminate.recv() => return Ok(Ending::Signalled),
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
}
