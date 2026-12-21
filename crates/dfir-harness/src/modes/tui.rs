//! The terminal interface, the mode without `-p` or `--mode`.

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dfh_agent::{Agent, SessionSource, State};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc::unbounded_channel;

use super::{SIGNALLED, Signals, source, start_error};
use crate::cli::AgentArgs;
use crate::commands::{Context, exposure_warning};
use crate::error::{CliError, Result};
use crate::setup;
use crate::tui::{
    App, First, Item, Places, Started, Status, Theme, Tty, inputs, run as run_loop, sanitise, startup_items,
};

pub fn run(context: &Context, args: &AgentArgs) -> Result<i32> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::Message("No terminal: use -p or --mode json|rpc.".into()));
    }
    let exe = std::env::current_exe().map_err(|source| CliError::Io { path: "/proc/self/exe".into(), source })?;
    let workdir = std::env::current_dir().map_err(|source| CliError::Io { path: ".".into(), source })?;
    // `-r` alone: the sessions of this directory to choose from before any session is made.
    let pick = matches!(args.resume, Some(None));
    let first = if pick {
        SessionSource::New { sessions_root: context.config.sessions_root.clone() }
    } else {
        source(context, args, &workdir)?
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
    let code = runtime.block_on(drive(context, args, exe, workdir, first, pick));
    runtime.shutdown_background();
    code
}

/// A pinentry can open a window of its own. Without one, gpg-agent's pinentry would take this terminal, which the
/// interface draws on and reads keys from, so seals then sign only with a cached passphrase or PIN.
fn graphical_display(env: &std::collections::BTreeMap<String, String>) -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|name| env.get(*name).is_some_and(|value| !value.is_empty()))
}

async fn drive(
    context: &Context,
    args: &AgentArgs,
    exe: PathBuf,
    workdir: PathBuf,
    first: SessionSource,
    pick: bool,
) -> Result<i32> {
    let mut signals = Signals::install()?;
    let install = |kind: SignalKind| {
        signal(kind).map_err(|error| CliError::Message(format!("The signal handlers could not be set: {error}.")))
    };
    let mut hangup = install(SignalKind::hangup())?;
    // In raw mode Ctrl+\ is a key, so SIGQUIT comes only from kill(1); left to its default it would end the
    // process with the terminal still raw and reporting the mouse to the shell.
    let mut quit = install(SignalKind::quit())?;
    let config = |cancel: Option<&tokio_util::sync::CancellationToken>| {
        let mut config = setup::agent_config(&context.config, args, exe.clone(), workdir.clone())?;
        config.interactive_approvals = true;
        config.gpg_without_pinentry = !graphical_display(&context.env);
        if let Some(cancel) = cancel {
            config.cancel_start = cancel.clone();
        }
        Ok::<_, CliError>(config)
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    // Every refusal of the configuration comes here, while the terminal is still the shell's.
    let initial = config(Some(&cancel))?;
    let (workdir, ro_paths) = (initial.runner.workdir.clone(), initial.runner.ro_paths.clone());
    let models: Vec<String> = initial.models.keys().cloned().collect();
    let hash_inputs = initial.hash_inputs;
    let sessions_root = context.config.sessions_root.clone();
    let mut notice = None;
    let earlier = if pick {
        match dfh_session::list_sessions(&sessions_root, Some(&workdir)) {
            Ok(sessions) if !sessions.is_empty() => Some(sessions),
            Ok(_) => {
                notice = Some((Status::Neutral, "No earlier session for this directory.".to_owned()));
                None
            }
            Err(error) => {
                notice = Some((Status::Attention, error.to_string()));
                None
            }
        }
    } else {
        None
    };
    let mut running = None;
    if earlier.is_none() {
        if hash_inputs && !ro_paths.is_empty() {
            eprintln!("inputs: hashing the read-only inputs");
        }
        let start = Agent::start(initial, first);
        tokio::pin!(start);
        let (started, signalled) = tokio::select! {
            biased;
            started = &mut start => (started, false),
            () = signals.any() => {
                cancel.cancel();
                (start.await, true)
            }
        };
        let (handle, events) = started.map_err(start_error)?;
        if signalled {
            handle.shutdown().await?;
            return Ok(SIGNALLED);
        }
        let state = match handle.state().await {
            Ok(state) => state,
            Err(error) => {
                // The session exists: it is closed before the error is reported.
                let _ = handle.shutdown().await;
                return Err(error.into());
            }
        };
        running = Some((Started { handle, events }, state));
    }
    let config_dir = context.config.config_dir.clone();
    let startup = {
        let workdir = workdir.clone();
        move |state: &State| {
            let mut items = startup_items(state, hash_inputs);
            let dirs = [Some(state.session_dir.clone()), Some(config_dir.clone())];
            if let Some(warning) = exposure_warning(&state.layers, &dirs, &workdir, &ro_paths) {
                items.push(Item::Notice { status: Status::Attention, text: sanitise(&warning) });
            }
            items
        }
    };
    let no_color = context.env.get("NO_COLOR").is_some_and(|value| !value.is_empty());
    let theme = Theme::from_env(no_color);
    let (app, first) = match (running, earlier) {
        (Some((started, state)), _) => {
            let mut app = App::new(state.clone(), theme, startup(&state));
            if let Some((status, text)) = &notice {
                app.notice(*status, text);
            }
            if let Some(prompt) = &args.prompt {
                app.show_sent(prompt, None);
                if let Err(error) = started.handle.prompt(prompt.clone(), Vec::new()) {
                    app.notice(Status::Failure, &error.to_string());
                }
            }
            (app, First::Running(started))
        }
        (None, sessions) => {
            let sessions = sessions.unwrap_or_default();
            (App::without_session(theme), First::Pick { sessions, prompt: args.prompt.clone() })
        }
    };
    let app = app
        .with_workdir(&workdir.to_string_lossy())
        .with_place(&workdir.to_string_lossy(), context.env.get("HOME").map(String::as_str))
        .with_models(models);
    let places = Places { sessions_root, workdir, startup: Box::new(startup) };
    let restart = |source: SessionSource, cancel: tokio_util::sync::CancellationToken| {
        let config = config(Some(&cancel));
        async move {
            let (handle, events) = Agent::start(config?, source).await.map_err(start_error)?;
            Ok(Started { handle, events })
        }
    };
    // Every signal goes to the loop: the first closes the session, one more gives the closing up.
    let stopped = Arc::new(AtomicBool::new(false));
    let (signal_sender, mut stops) = unbounded_channel();
    let seen = stopped.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = signals.any() => {}
                _ = hangup.recv() => {}
                _ = quit.recv() => {}
            }
            seen.store(true, Ordering::Relaxed);
            if signal_sender.send(()).is_err() {
                break;
            }
        }
    });
    let mut tty = match Tty::enter() {
        Ok(tty) => tty,
        Err(error) => {
            if let First::Running(started) = first {
                started.handle.shutdown().await?;
            }
            return Err(CliError::Message(format!("The terminal could not be set up: {error}.")));
        }
    };
    let mut keys = inputs();
    let ended = run_loop(app, &mut tty, &mut keys, first, restart, &places, &mut stops).await;
    drop(tty);
    let signalled = stopped.load(Ordering::Relaxed);
    match ended {
        Ok(dir) => {
            if let Some(dir) = dir {
                eprintln!("session: {}", dir.display());
            }
            Ok(if signalled { SIGNALLED } else { 0 })
        }
        Err(error) if signalled => {
            eprintln!("{error}");
            Ok(SIGNALLED)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::graphical_display;
    use std::collections::BTreeMap;

    #[test]
    fn a_pinentry_may_run_only_with_a_graphical_display() {
        let env = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let none: BTreeMap<String, String> = env(&[("GPG_TTY", "/dev/pts/3"), ("TERM", "xterm")]);
        assert!(!graphical_display(&none));
        assert!(!graphical_display(&env(&[("DISPLAY", "")])));
        assert!(graphical_display(&env(&[("DISPLAY", ":0")])));
        assert!(graphical_display(&env(&[("WAYLAND_DISPLAY", "wayland-0")])));
    }
}
