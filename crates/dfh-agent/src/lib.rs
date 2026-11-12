//! Agent loop and tools.

mod allow;
mod approval;
mod entries;
mod error;
mod netclass;
mod policy;
mod proxy;
mod runner;
mod truncate;

pub use allow::{AllowFile, Rule, Scope};
pub use approval::{Answer, Approver, DenyAll, Question, QuestionKind};
pub use error::{AgentError, Result};
pub use netclass::is_private;
pub use policy::{
    BUILTIN_PROGRAMS, Decision, NetworkMode, PolicyRequest, Profile, RuleSet, Rules, decide, host_matches,
};
pub use runner::{MAX_STORED_OUTPUT, RunnerConfig, SandboxSettings, SharedSession, ToolCall, ToolOutcome, ToolRunner};

/// Crate-private proxy and approval items, for this crate's own integration tests.
#[cfg(feature = "testkit")]
pub mod testkit {
    pub use crate::approval::{ApprovalRecord, Asked, ask_and_log};
    pub use crate::proxy::{BoxFuture, NetRecord, Proxy, ProxyConfig, Resolver, system_resolver};
}
