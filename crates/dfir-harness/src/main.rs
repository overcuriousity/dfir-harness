mod cli;
mod commands;
// Config sections beyond `log` are read by later stages.
#[cfg_attr(not(test), allow(dead_code))]
mod config;
mod error;
mod paths;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::str::FromStr;

use clap::Parser;
use tracing::level_filters::LevelFilter;

fn main() -> ExitCode {
    // Stage 2 inserts the `__worker` branch here: it must run before anything creates a thread.
    let cli = cli::Cli::parse();
    let env: BTreeMap<String, String> = std::env::vars().collect();
    init_tracing(&env);
    match run(cli, env) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: cli::Cli, env: BTreeMap<String, String>) -> error::Result<i32> {
    let config = config::load(&paths::config_dir(&env), &env)?;
    commands::run(cli, &commands::Context { config, env })
}

/// `DFIR_HARNESS_LOG` is the level (default `warn`); `DFIR_HARNESS_LOG_FILE` redirects diagnostics from stderr.
fn init_tracing(env: &BTreeMap<String, String>) {
    let level = env.get("DFIR_HARNESS_LOG").and_then(|v| LevelFilter::from_str(v).ok()).unwrap_or(LevelFilter::WARN);
    let builder = tracing_subscriber::fmt().with_max_level(level).with_ansi(false);
    let file = env
        .get("DFIR_HARNESS_LOG_FILE")
        .and_then(|path| std::fs::OpenOptions::new().create(true).append(true).open(path).ok());
    match file {
        Some(file) => builder.with_writer(std::sync::Mutex::new(file)).init(),
        None => builder.with_writer(std::io::stderr).init(),
    }
}
