//! Agent loop and tools.

mod allow;
// The tool runner is the user of these; until it exists only the testkit reaches them.
#[cfg_attr(not(feature = "testkit"), allow(dead_code))]
mod approval;
mod error;
mod netclass;
mod policy;
#[cfg_attr(not(feature = "testkit"), allow(dead_code))]
mod proxy;

pub use allow::{AllowFile, Rule, Scope};
pub use approval::{Answer, Approver, DenyAll, Question, QuestionKind};
pub use error::{AgentError, Result};
pub use netclass::is_private;
pub use policy::{
    BUILTIN_PROGRAMS, Decision, NetworkMode, PolicyRequest, Profile, RuleSet, Rules, decide, host_matches,
};

/// Crate-private proxy and approval items, for this crate's own integration tests.
#[cfg(feature = "testkit")]
pub mod testkit {
    pub use crate::approval::{ApprovalRecord, Asked, ask_and_log};
    pub use crate::proxy::{BoxFuture, NetRecord, Proxy, ProxyConfig, Resolver, system_resolver};
}
