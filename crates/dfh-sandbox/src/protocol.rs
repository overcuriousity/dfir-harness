//! The request protocol between the harness and one worker process.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The one request a worker reads from stdin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub tool: ToolRequest,
    pub call: CallKind,
    pub level: LevelRequest,
    pub view: FsView,
    pub limits: Limits,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum ToolRequest {
    Read {
        path: PathBuf,
        offset: Option<u64>,
        limit: Option<u64>,
    },
    Write {
        path: PathBuf,
        content: String,
    },
    Edit {
        path: PathBuf,
        edits: Vec<TextEdit>,
    },
    /// `program` is the absolute path the harness resolved (D13); `argv[0]` is passed as given.
    Exec {
        program: PathBuf,
        argv: Vec<String>,
    },
    HashTree {
        roots: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Analysis,
    Network(NetworkRoute),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRoute {
    /// The harness's Unix socket on the host.
    pub proxy_socket: PathBuf,
    /// The loopback port inside the sandbox that is relayed to the socket.
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LevelRequest {
    Auto,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsView {
    pub workdir: PathBuf,
    pub ro_paths: Vec<PathBuf>,
    pub tools_dir: PathBuf,
    pub outputs_dir: Option<PathBuf>,
    pub system_paths: Vec<PathBuf>,
    pub tmp_exec: bool,
    /// The harness's own files (configuration, sessions, `allow.toml`): covered by an empty mount where a path of
    /// the view would show one, absent everywhere else.
    pub masked: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_s: u64,
    /// A call group the worker joins before anything else.
    pub cgroup: Option<PathBuf>,
}

/// The fixed phrases of [`Applied::missing`], one per layer or part of the view that a call ran without.
pub mod missing {
    /// The kernel refuses to create a user namespace.
    pub const USER_NAMESPACE: &str = "user namespace";
    /// It creates one but gives it no capabilities: Ubuntu's AppArmor restriction.
    pub const USER_NAMESPACE_APPARMOR: &str =
        "user namespace (AppArmor: sysctl kernel.apparmor_restrict_unprivileged_userns)";
    pub const NETWORK_NAMESPACE: &str = "network namespace";
    pub const FRESH_TMP: &str = "fresh /tmp";
    pub const FRESH_PROC: &str = "fresh /proc";
    pub const CREDENTIAL_MASKING: &str = "credential masking";
    pub const HIDDEN_HARNESS_FILES: &str = "hiding the harness's files inside the view";
    pub const RO_INSIDE: &str = "read-only inputs inside the working directory";
    pub const INPUTS_HIDDEN: &str = "inputs hidden from network calls";
    pub const PROCESS_ISOLATION: &str = "process isolation";
    pub const DESTINATION_ADDRESS: &str = "destination address (Landlock limits the port only)";
    pub const INVOKING_UID: &str = "invoking user id (uid 0 without capabilities instead)";
    pub const RESOURCE_LIMITS: &str = "resource limits";
    /// `RLIMIT_NPROC` is set only inside a user namespace, and a call group counts processes instead.
    pub const PROCESS_COUNT_LIMIT: &str = "process count limit";
    pub const LANDLOCK: &str = "landlock";
    pub const SECCOMP: &str = "seccomp";
    pub const CGROUP_LIMITS: &str = "cgroup limits";
}

/// The sandbox layers one call ran under.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    /// "full", "degraded" or "off".
    pub level: String,
    pub userns: bool,
    pub mountns: bool,
    pub pidns: bool,
    pub netns: bool,
    pub ipcns: bool,
    pub utsns: bool,
    pub landlock_abi: Option<u8>,
    pub seccomp: bool,
    pub cgroup: bool,
    pub rlimits: bool,
    pub uid: UidMode,
    pub net: NetEnforcement,
    /// One phrase per layer not applied, for the user.
    pub missing: Vec<String>,
}

impl Applied {
    /// "full" only with every layer applied and nothing missing; anything else that is not "off" is "degraded".
    /// The worker grades its report, and whoever adds a phrase to `missing` afterwards grades it again.
    pub fn grade(&mut self) {
        if self.level == "off" {
            return;
        }
        let namespaces = self.userns && self.mountns && self.pidns && self.netns && self.ipcns && self.utsns;
        let layers = namespaces && self.landlock_abi.is_some() && self.seccomp && self.rlimits;
        self.level = if layers && self.missing.is_empty() { "full" } else { "degraded" }.into();
    }

    /// The level in a few words for the user: "full", "off", or "degraded: no " and what is missing. A degraded
    /// report that names nothing missing comes from a call that ended before its sandbox said what it applied.
    pub fn summary(&self) -> String {
        match (self.level.as_str(), self.missing.as_slice()) {
            ("degraded", []) => "degraded: the call ended before the sandbox was set up".to_owned(),
            ("degraded", missing) => format!("degraded: no {}", missing.join(", ")),
            (level, _) => level.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UidMode {
    /// The program runs as the invoking user's uid.
    Invoking,
    /// uid 0 of the sandbox's user namespace, with every capability dropped.
    RootNoCaps,
    #[default]
    Unchanged,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetEnforcement {
    #[default]
    #[serde(rename = "none")]
    None_,
    /// A network namespace with loopback only.
    Namespace,
    /// Landlock allows TCP connections to the proxy port only, at any address: whatever else listens at that port
    /// on the host is reachable too.
    LandlockPort,
    /// Only the proxy variables.
    ProxyEnvOnly,
}

/// The last line of the worker's stderr.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerReport {
    pub applied: Applied,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    /// Set when the sandbox could not be set up, and the program did not run then; when the system-call filter
    /// killed the program, as a message on the end of its output; and when a stage ended without a report, from
    /// the last report it passed on.
    pub error: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reads_as_the_tagged_json_of_the_interface() {
        let text = r#"{
            "tool": {"tool": "exec", "program": "/usr/bin/true", "argv": ["true"]},
            "call": {"network": {"proxy_socket": "/run/p.sock", "port": 3128}},
            "level": "auto",
            "view": {"workdir": "/w", "ro_paths": ["/e"], "tools_dir": "/t", "outputs_dir": null,
                     "system_paths": ["/usr"], "tmp_exec": false, "masked": ["/w/.cfg"]},
            "limits": {"memory_mb": 64, "pids": 8, "timeout_s": 5, "cgroup": null},
            "env": {"A": "1"}
        }"#;
        let request: WorkerRequest = serde_json::from_str(text).unwrap();
        assert_eq!(request.tool, ToolRequest::Exec { program: "/usr/bin/true".into(), argv: vec!["true".into()] });
        assert_eq!(request.call, CallKind::Network(NetworkRoute { proxy_socket: "/run/p.sock".into(), port: 3128 }));
        let analysis: CallKind = serde_json::from_str(r#""analysis""#).unwrap();
        assert_eq!(analysis, CallKind::Analysis);
    }

    #[test]
    fn the_enforcement_none_is_written_without_its_underscore() {
        assert_eq!(serde_json::to_string(&NetEnforcement::None_).unwrap(), r#""none""#);
        assert_eq!(serde_json::to_string(&UidMode::RootNoCaps).unwrap(), r#""root_no_caps""#);
    }
}
