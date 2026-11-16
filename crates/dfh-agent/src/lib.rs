//! Agent loop and tools.

mod agent;
mod allow;
mod approval;
mod compaction;
mod context;
mod entries;
mod error;
mod events;
mod facts;
mod inputs;
mod netclass;
mod policy;
mod prompt;
mod proxy;
mod rebuild;
mod runner;
mod tools;
mod tree;
mod truncate;

pub use agent::{Agent, AgentConfig, AgentHandle, SessionSource, State};
pub use allow::{AllowFile, Rule, Scope};
pub use approval::{Answer, Approver, DenyAll, Question, QuestionKind};
pub use compaction::{
    Budget, SUMMARY_INSTRUCTION, SUMMARY_SYSTEM, budget, cut_point, needs_compaction, summary_request,
};
pub use context::{BuildOptions, CONTEXT_BUILDER_VERSION, build_request, context_tokens};
pub use error::{AgentError, Result};
pub use events::{DeltaKind, Event, RunOutcome};
pub use netclass::is_private;
pub use policy::{
    BUILTIN_PROGRAMS, Decision, NetworkMode, PolicyRequest, Profile, RuleSet, Rules, decide, host_matches,
};
pub use prompt::{PromptEnv, system_prompt};
pub use rebuild::Rebuilder;
pub use runner::{
    CallHook, CallLogged, InputsHashed, MAX_STORED_OUTPUT, RunnerConfig, SandboxSettings, SharedSession, ToolCall,
    ToolOutcome, ToolRunner,
};
pub use tools::{parse_tool_call, tool_defs};
pub use tree::TreeNode;

/// Crate-private proxy and approval items, for this crate's own integration tests.
#[cfg(feature = "testkit")]
pub mod testkit {
    pub use crate::approval::{ApprovalRecord, Asked, ask_and_log};
    pub use crate::proxy::{BoxFuture, NetRecord, Proxy, ProxyConfig, Resolver, system_resolver};
}
