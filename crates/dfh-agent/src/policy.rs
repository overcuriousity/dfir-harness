use std::net::IpAddr;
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

/// In `Connect`, `tunnel` is a CONNECT (else a forwarded http:// request) and `private` says the address literal, or
/// any address the name resolved to, is private (netclass).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRequest<'a> {
    Read,
    Write { inside_workdir: bool },
    Edit { inside_workdir: bool },
    Exec { name: &'a str, resolved: &'a Path, in_tools_dir: bool, network: bool },
    Connect { host: &'a str, port: u16, tunnel: bool, private: bool },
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

/// The port CONNECT may reach under a host rule that names none.
pub const TUNNEL_PORT: u16 = 443;

/// A host rule with an optional port: `host`, `.suffix`, `host:port`, `[v6]:port`, or a bare IPv6 address. A rule
/// without a port covers CONNECT to 443 and forwarded http:// requests to any port. A port that is not a number from
/// 1 to 65535 makes the rule match nothing.
pub fn rule_matches(rule: &str, host: &str, port: u16, tunnel: bool) -> bool {
    let Some((pattern, rule_port)) = split_port(rule) else { return false };
    let port_ok = match rule_port {
        Some(rule_port) => rule_port == port,
        None => !tunnel || port == TUNNEL_PORT,
    };
    port_ok && host_matches(pattern, host)
}

fn split_port(rule: &str) -> Option<(&str, Option<u16>)> {
    let port = |text: &str| text.parse::<u16>().ok().filter(|&port| port != 0);
    if let Some(rest) = rule.strip_prefix('[') {
        let (address, after) = rest.split_once(']')?;
        return match after {
            "" => Some((address, None)),
            _ => Some((address, Some(port(after.strip_prefix(':')?)?))),
        };
    }
    match rule.split_once(':') {
        None => Some((rule, None)),
        Some((host, text)) if !text.contains(':') => Some((host, Some(port(text)?))),
        Some(_) => Some((rule, None)), // a bare IPv6 address
    }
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
        PolicyRequest::Connect { host, port, tunnel, private } => {
            if profile == Profile::Triage {
                return deny("profile", "The triage profile allows no network connections.");
            }
            if mode == NetworkMode::Off {
                return deny("mode_off", "Network access is switched off in the configuration.");
            }
            // A listed name can later resolve to a private address (DNS rebinding), so it passes only while every
            // address is public. A listed address literal is never resolved and names exactly what was allowed.
            let rule_applies = !private || host.parse::<IpAddr>().is_ok();
            let listed = |set: &RuleSet| set.hosts.iter().any(|rule| rule_matches(rule, host, port, tunnel));
            if rule_applies && listed(&rules.always) {
                Decision::Allow { by: "rule_always" }
            } else if rule_applies && listed(&rules.dir) {
                Decision::Allow { by: "rule_dir" }
            } else if !private && mode == NetworkMode::Public && (!tunnel || port == TUNNEL_PORT) {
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

    fn tunnel(host: &'static str, port: u16, private: bool) -> PolicyRequest<'static> {
        PolicyRequest::Connect { host, port, tunnel: true, private }
    }

    fn forward(host: &'static str, port: u16, private: bool) -> PolicyRequest<'static> {
        PolicyRequest::Connect { host, port, tunnel: false, private }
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
            always: set(&["yara", "find"], &["gitlab.lab.internal", "10.0.0.7", "[fd00::5]:22", "fd00::6"]),
            dir: set(&["dotnet", "/t/vol"], &[".corp.example", "git.corp.example:2222"]),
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
            (Analysis, Ask, tunnel("gitlab.lab.internal", 443, false), "allow:rule_always"),
            (Analysis, Ask, tunnel("a.corp.example", 443, false), "allow:rule_dir"),
            (Analysis, Public, tunnel("gitlab.lab.internal", 443, true), "ask"), // a listed name with a private address
            (Analysis, Public, tunnel("a.corp.example", 443, true), "ask"),
            (Analysis, Public, tunnel("10.0.0.7", 443, true), "allow:rule_always"), // a listed address is not resolved
            (Analysis, Public, tunnel("fd00::6", 443, true), "allow:rule_always"),
            (Analysis, Public, tunnel("corp.example", 443, false), "allow:default"), // public, suffix rule not needed
            (Analysis, Public, tunnel("example.org", 443, false), "allow:default"),
            (Analysis, Public, forward("example.org", 8080, false), "allow:default"),
            (Analysis, Ask, tunnel("example.org", 443, false), "ask"),
            (Analysis, Public, tunnel("10.0.0.5", 443, true), "ask"),
            (Analysis, Public, tunnel("example.org", 22, false), "ask"), // CONNECT goes to 443 unless a rule names the port
            (Analysis, Ask, tunnel("gitlab.lab.internal", 8443, false), "ask"),
            (Analysis, Ask, forward("gitlab.lab.internal", 8080, false), "allow:rule_always"),
            (Analysis, Ask, tunnel("git.corp.example", 2222, false), "allow:rule_dir"),
            (Analysis, Ask, tunnel("other.corp.example", 2222, false), "ask"),
            (Analysis, Ask, tunnel("git.corp.example", 2223, false), "ask"),
            (Analysis, Public, tunnel("fd00::5", 22, true), "allow:rule_always"),
            (Analysis, Public, tunnel("fd00::5", 443, true), "ask"),
            (Triage, Public, PolicyRequest::Read, "allow:default"),
            (Triage, Public, PolicyRequest::Write { inside_workdir: true }, "deny:profile"),
            (Triage, Public, exec("strings", "/usr/bin/strings", false, false), "allow:builtin"),
            (Triage, Public, exec("yara", "/usr/bin/yara", false, false), "deny:profile"), // a rule does not widen triage
            (Triage, Public, exec("grep", "/usr/bin/grep", false, true), "deny:profile"),
            (Triage, Public, tunnel("example.org", 443, false), "deny:profile"),
            (Analysis, Off, tunnel("gitlab.lab.internal", 443, false), "deny:mode_off"),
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

    #[test]
    fn a_host_rule_may_name_a_port_and_without_one_covers_connect_to_443_only() {
        assert!(rule_matches("gitlab.lab.internal", "gitlab.lab.internal", 443, true));
        assert!(!rule_matches("gitlab.lab.internal", "gitlab.lab.internal", 22, true));
        assert!(rule_matches("gitlab.lab.internal", "gitlab.lab.internal", 8080, false));
        assert!(rule_matches("gitlab.lab.internal:22", "gitlab.lab.internal", 22, true));
        assert!(!rule_matches("gitlab.lab.internal:22", "gitlab.lab.internal", 443, true));
        assert!(!rule_matches("gitlab.lab.internal:22", "gitlab.lab.internal", 80, false));
        assert!(rule_matches(".lab.internal:8443", "a.lab.internal", 8443, true));
        assert!(rule_matches("[::1]:8443", "::1", 8443, true));
        assert!(rule_matches("::1", "::1", 443, true));
        assert!(rule_matches("[::1]", "::1", 443, true));
        assert!(!rule_matches("::1", "::1", 8443, true));
        for broken in ["gitlab.lab.internal:", "gitlab.lab.internal:ssh", "gitlab.lab.internal:0", "[::1]x", "[::1"] {
            assert!(!rule_matches(broken, "gitlab.lab.internal", 443, true), "{broken}");
            assert!(!rule_matches(broken, "::1", 443, true), "{broken}");
        }
    }
}
