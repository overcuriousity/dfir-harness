//! The agent's settings from `config.toml` and the command line. Every refusal here comes before a session exists.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use dfh_agent::AgentConfig;

use crate::cli::AgentArgs;
use crate::config::{Config, SealWhen};
use crate::error::{CliError, Result};

const CONTEXT_FILE: &str = "AGENTS.md";

/// `exe` is the harness binary (the worker); `workdir` the directory the agent works in.
pub fn agent_config(config: &Config, args: &AgentArgs, exe: PathBuf, workdir: PathBuf) -> Result<AgentConfig> {
    let model = model_name(config, args.model.as_deref())?;
    let mut runner = config.runner_config(&args.run, exe, workdir);
    runner.workdir = canonical(&runner.workdir, "working directory")?;
    runner.ro_paths = runner.ro_paths.iter().map(|path| canonical(path, "read-only path")).collect::<Result<_>>()?;
    let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
    Ok(AgentConfig {
        runner,
        models: config.models.iter().map(|(name, section)| (name.clone(), section.model_config(name))).collect(),
        model,
        model_files: config
            .models
            .iter()
            .filter(|(_, section)| !section.file.is_empty())
            .map(|(name, section)| (name.clone(), PathBuf::from(&section.file)))
            .collect::<BTreeMap<_, _>>(),
        context_file: context_file(config, args.context.as_deref())?,
        seal_on_idle: config.log.seal == SealWhen::Idle,
        gpg_key: some(&config.log.gpg_key),
        gpg_without_pinentry: false,
        seal_dir: some(&config.log.seal_dir).map(PathBuf::from),
        hash_inputs: args.hash_inputs || config.log.hash_inputs,
        cancel_start: tokio_util::sync::CancellationToken::new(),
        interactive_approvals: false,
        harness_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

/// `--model`, else `default_model`; either must name a `[models.*]` table.
fn model_name(config: &Config, flag: Option<&str>) -> Result<String> {
    let name = flag.unwrap_or(&config.default_model);
    if config.models.is_empty() || name.is_empty() {
        return Err(CliError::Message(
            "config.toml names no model; add a [models.<name>] table and default_model.".into(),
        ));
    }
    if !config.models.contains_key(name) {
        let known = config.models.keys().map(String::as_str).collect::<Vec<_>>().join(", ");
        return Err(CliError::Message(match flag {
            Some(_) => format!("No model named `{name}`. The models are: {known}."),
            None => format!(
                "config.toml: default_model names `{name}`, which is no [models.*] table. The models are: {known}."
            ),
        }));
    }
    Ok(name.to_string())
}

/// `--context FILE`, else `<config dir>/AGENTS.md` when it exists. An AGENTS.md in the working directory is
/// never read: the files there are under investigation (spec section 4).
fn context_file(config: &Config, flag: Option<&Path>) -> Result<Option<String>> {
    let (path, required) = match flag {
        Some(path) => (path.to_path_buf(), true),
        None => (config.config_dir.join(CONTEXT_FILE), false),
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if !required && error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CliError::Message(format!("The context file {} cannot be read: {error}.", path.display()))),
    }
}

fn canonical(path: &Path, what: &str) -> Result<PathBuf> {
    path.canonicalize()
        .map_err(|error| CliError::Message(format!("The {what} {} cannot be used: {error}.", path.display())))
}
