use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Analysis,
    Triage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Off,
    Public,
    Ask,
}

pub const BUILTIN_PROGRAMS: [&str; 28] = [
    "ls",
    "cat",
    "head",
    "tail",
    "wc",
    "stat",
    "file",
    "strings",
    "xxd",
    "hexdump",
    "od",
    "grep",
    "rg",
    "find",
    "sort",
    "uniq",
    "cut",
    "tr",
    "diff",
    "cmp",
    "du",
    "jq",
    "basename",
    "dirname",
    "realpath",
    "sha256sum",
    "sha1sum",
    "md5sum",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub programs: Vec<String>,
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    pub always: RuleSet,
    pub dir: RuleSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRequest<'a> {
    Read,
    Write { inside_workdir: bool },
    Edit { inside_workdir: bool },
    Exec { name: &'a str, resolved: &'a Path, in_tools_dir: bool, network: bool },
    Connect { host: &'a str, private: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { by: &'static str },
    Ask,
    Deny { by: &'static str, reason: String },
}

/// A rule is an exact host or, with a leading dot, any proper subdomain. Case and one trailing dot are ignored.
pub fn host_matches(rule: &str, host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let rule = rule.to_ascii_lowercase();
    if rule.starts_with('.') { host.len() > rule.len() && host.ends_with(&rule) } else { host == rule }
}

fn program_matches(rule: &str, name: &str, resolved: &Path, in_tools_dir: bool) -> bool {
    if rule.contains('/') { Path::new(rule) == resolved } else { !name.contains('/') && !in_tools_dir && rule == name }
}

fn deny(by: &'static str, reason: &str) -> Decision {
    Decision::Deny { by, reason: reason.to_string() }
}

pub fn decide(profile: Profile, mode: NetworkMode, rules: &Rules, request: &PolicyRequest) -> Decision {
    match *request {
        PolicyRequest::Read => Decision::Allow { by: "default" },
        PolicyRequest::Write { inside_workdir } | PolicyRequest::Edit { inside_workdir } => {
            if profile == Profile::Triage {
                deny("profile", "The triage profile runs only read and the built-in read-only programs.")
            } else if inside_workdir {
                Decision::Allow { by: "default" }
            } else {
                deny("default", "Writes and edits are allowed only inside the working directory.")
            }
        }
        PolicyRequest::Exec { name, resolved, in_tools_dir, network } => {
            let builtin = !name.contains('/') && !in_tools_dir && BUILTIN_PROGRAMS.contains(&name);
            if profile == Profile::Triage {
                return if builtin && !network {
                    Decision::Allow { by: "builtin" }
                } else {
                    deny("profile", "The triage profile runs only read and the built-in read-only programs.")
                };
            }
            if network && mode == NetworkMode::Off {
                return deny("mode_off", "Network access is switched off in the configuration.");
            }
            // A built-in can start other programs (`find -exec`), so with the network it is no longer read-only (R28).
            if builtin && !network {
                return Decision::Allow { by: "builtin" };
            }
            let listed =
                |set: &RuleSet| set.programs.iter().any(|rule| program_matches(rule, name, resolved, in_tools_dir));
            if listed(&rules.always) {
                Decision::Allow { by: "rule_always" }
            } else if listed(&rules.dir) {
                Decision::Allow { by: "rule_dir" }
            } else {
                Decision::Ask
            }
        }
        PolicyRequest::Connect { host, private } => {
            if profile == Profile::Triage {
                return deny("profile", "The triage profile allows no network connections.");
            }
            if mode == NetworkMode::Off {
                return deny("mode_off", "Network access is switched off in the configuration.");
            }
            let listed = |set: &RuleSet| set.hosts.iter().any(|rule| host_matches(rule, host));
            if listed(&rules.always) {
                Decision::Allow { by: "rule_always" }
            } else if listed(&rules.dir) {
                Decision::Allow { by: "rule_dir" }
            } else if !private && mode == NetworkMode::Public {
                Decision::Allow { by: "default" }
            } else {
                Decision::Ask
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn set(programs: &[&str], hosts: &[&str]) -> RuleSet {
        RuleSet {
            programs: programs.iter().map(|s| s.to_string()).collect(),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn exec(name: &'static str, resolved: &'static str, in_tools_dir: bool, network: bool) -> PolicyRequest<'static> {
        PolicyRequest::Exec { name, resolved: Path::new(resolved), in_tools_dir, network }
    }

    fn connect(host: &'static str, private: bool) -> PolicyRequest<'static> {
        PolicyRequest::Connect { host, private }
    }

    fn render(decision: &Decision) -> String {
        match decision {
            Decision::Allow { by } => format!("allow:{by}"),
            Decision::Ask => "ask".to_string(),
            Decision::Deny { by, reason } => {
                assert!(reason.ends_with('.') && !reason.contains('\n'), "{reason}");
                format!("deny:{by}")
            }
        }
    }

    #[test]
    fn the_decision_table_of_the_spec() {
        use NetworkMode::*;
        use Profile::*;
        let rules = Rules {
            always: set(&["yara", "find"], &["gitlab.lab.internal"]),
            dir: set(&["dotnet", "/t/vol"], &[".corp.example"]),
        };
        let rows: Vec<(Profile, NetworkMode, PolicyRequest, &str)> = vec![
            (Analysis, Public, PolicyRequest::Read, "allow:default"),
            (Analysis, Public, PolicyRequest::Write { inside_workdir: true }, "allow:default"),
            (Analysis, Public, PolicyRequest::Write { inside_workdir: false }, "deny:default"),
            (Analysis, Public, PolicyRequest::Edit { inside_workdir: true }, "allow:default"),
            (Analysis, Public, exec("strings", "/usr/bin/strings", false, false), "allow:builtin"),
            (Analysis, Public, exec("yara", "/usr/bin/yara", false, false), "allow:rule_always"),
            (Analysis, Public, exec("dotnet", "/usr/bin/dotnet", false, false), "allow:rule_dir"),
            (Analysis, Public, exec("vol", "/t/vol", true, false), "allow:rule_dir"),
            (Analysis, Public, exec("strings", "/t/strings", true, false), "ask"), // a tool named like a built-in
            (Analysis, Public, exec("python3", "/usr/bin/python3", false, false), "ask"),
            (Analysis, Public, exec("curl", "/usr/bin/curl", false, true), "ask"),
            (Analysis, Public, exec("grep", "/usr/bin/grep", false, true), "ask"), // a built-in asking for the network
            (Analysis, Public, exec("find", "/usr/bin/find", false, true), "allow:rule_always"),
            (Analysis, Off, exec("yara", "/usr/bin/yara", false, true), "deny:mode_off"),
            (Analysis, Public, connect("gitlab.lab.internal", true), "allow:rule_always"),
            (Analysis, Public, connect("a.corp.example", true), "allow:rule_dir"),
            (Analysis, Public, connect("corp.example", false), "allow:default"), // public, suffix rule not needed
            (Analysis, Public, connect("example.org", false), "allow:default"),
            (Analysis, Ask, connect("example.org", false), "ask"),
            (Analysis, Public, connect("10.0.0.5", true), "ask"),
            (Triage, Public, PolicyRequest::Read, "allow:default"),
            (Triage, Public, PolicyRequest::Write { inside_workdir: true }, "deny:profile"),
            (Triage, Public, exec("strings", "/usr/bin/strings", false, false), "allow:builtin"),
            (Triage, Public, exec("yara", "/usr/bin/yara", false, false), "deny:profile"), // a rule does not widen triage
            (Triage, Public, exec("grep", "/usr/bin/grep", false, true), "deny:profile"),
            (Triage, Public, connect("example.org", false), "deny:profile"),
        ];
        for (profile, mode, request, expected) in rows {
            assert_eq!(render(&decide(profile, mode, &rules, &request)), expected, "{request:?}");
        }
    }

    #[test]
    fn the_built_in_list_is_the_one_in_the_spec() {
        assert_eq!(
            BUILTIN_PROGRAMS,
            [
                "ls",
                "cat",
                "head",
                "tail",
                "wc",
                "stat",
                "file",
                "strings",
                "xxd",
                "hexdump",
                "od",
                "grep",
                "rg",
                "find",
                "sort",
                "uniq",
                "cut",
                "tr",
                "diff",
                "cmp",
                "du",
                "jq",
                "basename",
                "dirname",
                "realpath",
                "sha256sum",
                "sha1sum",
                "md5sum"
            ]
        );
    }

    #[test]
    fn a_host_rule_is_exact_or_a_dot_suffix_and_ignores_case() {
        assert!(host_matches("gitlab.lab.internal", "GitLab.lab.internal."));
        assert!(host_matches(".lab.internal", "a.b.lab.internal"));
        assert!(!host_matches(".lab.internal", "lab.internal"));
        assert!(!host_matches(".lab.internal", "evillab.internal"));
    }
}
