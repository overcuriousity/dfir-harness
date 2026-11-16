mod cli;
mod commands;
mod config;
mod error;
mod modes;
mod paths;
mod setup;
mod term;
mod tui;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::process::ExitCode;
use std::str::FromStr;

use tracing::level_filters::LevelFilter;

fn main() -> ExitCode {
    // Before anything else: creating a user namespace needs a single-threaded process, and the worker closes
    // every descriptor above 2 it did not open itself (spec section 3).
    if std::env::args_os().nth(1).as_deref() == Some(OsStr::new(dfh_sandbox::WORKER_ARG)) {
        return worker(std::env::args_os().skip(2));
    }
    let cli = cli::Cli::parse_settled();
    let env: BTreeMap<String, String> = std::env::vars().collect();
    // The interface owns the terminal: diagnostics go to the log file or nowhere.
    let interface = cli.command.is_none() && !cli.agent.print && cli.agent.mode.is_none();
    init_tracing(&env, interface);
    match run(cli, env) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(if matches!(error, error::CliError::Usage(_)) { 2 } else { 1 })
        }
    }
}

/// The worker's arguments are the harness's own, but one that is not UTF-8 still ends in an error, not a panic.
fn worker(args: impl Iterator<Item = OsString>) -> ExitCode {
    match args.map(OsString::into_string).collect::<Result<Vec<String>, OsString>>() {
        Ok(args) => dfh_sandbox::worker_main(&args),
        Err(arg) => {
            eprintln!("The worker argument {} is not UTF-8; it is started by the harness only.", arg.to_string_lossy());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: cli::Cli, env: BTreeMap<String, String>) -> error::Result<i32> {
    let config = config::load(&paths::config_dir(&env), &env)?;
    commands::run(cli, &commands::Context { config, env })
}

/// `DFIR_HARNESS_LOG` is the level (default `warn`); `DFIR_HARNESS_LOG_FILE` redirects diagnostics from stderr.
fn init_tracing(env: &BTreeMap<String, String>, interface: bool) {
    let level = env.get("DFIR_HARNESS_LOG").and_then(|v| LevelFilter::from_str(v).ok()).unwrap_or(LevelFilter::WARN);
    let builder = tracing_subscriber::fmt().with_max_level(level).with_ansi(false);
    let file = env
        .get("DFIR_HARNESS_LOG_FILE")
        .and_then(|path| std::fs::OpenOptions::new().create(true).append(true).open(path).ok());
    match file {
        Some(file) => builder.with_writer(std::sync::Mutex::new(file)).init(),
        None if interface => {}
        None => builder.with_writer(std::io::stderr).init(),
    }
}
