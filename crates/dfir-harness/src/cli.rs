use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "dfir-harness", version, about = "Sandboxed agent harness for forensic examiners.")]
#[command(args_conflicts_with_subcommands = true)]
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
        session: String,
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
    /// Seal the log as it is now.
    Seal {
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

/// The flags that shape the sandbox and the policy, shared by the agent and `run-tool`.
#[derive(Debug, Clone, Args)]
pub struct RunFlags {
    #[arg(long, value_name = "PATH")]
    pub ro: Vec<PathBuf>,
    #[arg(long, value_enum)]
    pub profile: Option<Profile>,
    #[arg(long, value_enum)]
    pub network: Option<Network>,
    #[arg(long, value_enum)]
    pub sandbox: Option<Sandbox>,
}

// Parsed now so the grammar is fixed; the agent that reads them arrives in stage 3.
#[derive(Debug, Args)]
#[allow(dead_code)]
pub struct AgentArgs {
    pub prompt: Option<String>,
    #[command(flatten)]
    pub run: RunFlags,
    #[arg(long, value_name = "NAME")]
    pub model: Option<String>,
    #[arg(long)]
    pub hash_inputs: bool,
    #[arg(long, value_name = "FILE")]
    pub context: Option<PathBuf>,
    /// Continue the latest session of this directory.
    #[arg(short = 'c', conflicts_with = "resume")]
    pub continue_last: bool,
    /// Resume a session, choosing from a list when no id is given.
    #[arg(short = 'r', value_name = "ID", num_args = 0..=1)]
    pub resume: Option<Option<String>>,
    #[arg(short = 'p')]
    pub print: bool,
    #[arg(long, value_enum)]
    pub mode: Option<Mode>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Profile {
    Analysis,
    Triage,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Network {
    Off,
    Public,
    Ask,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Sandbox {
    Auto,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Mode {
    Json,
    Rpc,
}
