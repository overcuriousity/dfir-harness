use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

/// `--version`: the Cargo version, the target triple and the commit (`source` without a git checkout).
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("DFH_TARGET"), ", ", env!("DFH_COMMIT"), ")");

#[derive(Debug, Parser)]
#[command(name = "dfir-harness", version = VERSION, about = "Sandboxed agent harness for forensic examiners.")]
#[command(subcommand_precedence_over_arg = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check a session's log, seals and signatures.
    Verify {
        /// A session folder, id or unique id prefix.
        session: String,
        /// Also list notes and good seals.
        #[arg(long)]
        verbose: bool,
        /// Check the seal copies in DIR instead of `log.seal_dir`.
        #[arg(long, value_name = "DIR", conflicts_with = "no_seal_dir")]
        seal_dir: Option<PathBuf>,
        /// Do not check seal copies, such as for a colleague's session.
        #[arg(long)]
        no_seal_dir: bool,
    },
    /// Copy a session with its keys and a standalone verify.py into a new folder.
    Export {
        /// A session folder, id or unique id prefix.
        session: String,
        /// The folder to write; it must be empty or not exist.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Seal the log as it is now.
    Seal {
        /// A session folder, id or unique id prefix.
        session: String,
        /// Sign the seals that were written unsigned.
        #[arg(long)]
        sign_unsigned: bool,
    },
    /// List sessions.
    Sessions,
    /// Debug: run one tool call from JSON on stdin, with no model.
    RunTool(RunFlags),
}

impl Cli {
    /// The command line, with the run flags given before `run-tool` applied to it. Any other option of the agent
    /// before a subcommand is a usage error rather than ignored.
    pub fn parse_settled() -> Cli {
        let mut cli = Cli::parse();
        if let Err(message) = cli.settle() {
            Cli::command().error(ErrorKind::ArgumentConflict, message).exit();
        }
        cli
    }

    fn settle(&mut self) -> Result<(), String> {
        let Some(command) = &mut self.command else { return Ok(()) };
        let agent = &self.agent;
        let agent_only = agent.prompt.is_some()
            || agent.model.is_some()
            || agent.hash_inputs
            || agent.context.is_some()
            || agent.continue_last
            || agent.resume.is_some()
            || agent.print
            || agent.mode.is_some();
        match command {
            Command::RunTool(flags) if !agent_only => {
                *flags = agent.run.clone().then(flags.clone());
                Ok(())
            }
            _ if agent_only || agent.run != RunFlags::default() => {
                Err(format!("the agent's arguments cannot come before `{}`", command.name()))
            }
            _ => Ok(()),
        }
    }
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Command::Verify { .. } => "verify",
            Command::Export { .. } => "export",
            Command::Seal { .. } => "seal",
            Command::Sessions => "sessions",
            Command::RunTool(_) => "run-tool",
        }
    }
}

/// The flags that shape the sandbox and the policy, shared by the agent and `run-tool`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RunFlags {
    /// Show PATH to tool calls, read-only; repeatable.
    #[arg(long, value_name = "PATH")]
    pub ro: Vec<PathBuf>,
    /// `analysis` (default) or `triage`: read and the built-in programs only, nothing asks.
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,
    /// Network for tool calls that ask for it [default: `network.mode`].
    #[arg(long, value_enum)]
    pub network: Option<Network>,
    /// `off` runs tool calls without a sandbox.
    #[arg(long, value_enum)]
    pub sandbox: Option<Sandbox>,
}

impl RunFlags {
    /// These flags, then `later`'s: a later value wins, and the `--ro` paths of both count.
    fn then(self, later: RunFlags) -> RunFlags {
        RunFlags {
            ro: self.ro.into_iter().chain(later.ro).collect(),
            profile: later.profile.or(self.profile),
            network: later.network.or(self.network),
            sandbox: later.sandbox.or(self.sandbox),
        }
    }
}

#[derive(Debug, Args)]
pub struct AgentArgs {
    /// The first message; with -p, the prompt (read from stdin when left out).
    pub prompt: Option<String>,
    #[command(flatten)]
    pub run: RunFlags,
    /// A model of `[models]` in the configuration [default: `default_model`].
    #[arg(long, value_name = "NAME")]
    pub model: Option<String>,
    /// List and hash every file under the --ro paths into the log, at start and again at close.
    #[arg(long)]
    pub hash_inputs: bool,
    /// Instructions for the model from FILE, instead of `AGENTS.md` in the configuration directory.
    #[arg(long, value_name = "FILE")]
    pub context: Option<PathBuf>,
    /// Continue the latest session of this directory.
    #[arg(short = 'c', conflicts_with = "resume")]
    pub continue_last: bool,
    /// Resume a session, choosing from a list when no id is given.
    #[arg(short = 'r', value_name = "ID", num_args = 0..=1)]
    pub resume: Option<Option<String>>,
    /// Print mode: run one prompt and print the final answer.
    #[arg(short = 'p')]
    pub print: bool,
    /// `json`: events as JSON lines; `rpc`: commands on stdin as JSON lines.
    #[arg(long, value_enum)]
    pub mode: Option<Mode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Profile {
    Analysis,
    Triage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Network {
    Off,
    Public,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Sandbox {
    Auto,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Mode {
    Json,
    Rpc,
}
