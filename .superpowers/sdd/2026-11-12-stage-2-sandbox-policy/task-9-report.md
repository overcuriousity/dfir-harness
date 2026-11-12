# Task 9 report: the policy function

Built `crates/dfh-agent/src/policy.rs` (Profile, NetworkMode, BUILTIN_PROGRAMS, Rules, RuleSet, PolicyRequest, Decision,
`decide`, `host_matches`) and `src/error.rs` (`AgentError` with one variant `AllowFile(String)`, `Result<T>`); lib.rs re-exports.

## RED / GREEN
- RED: `decide` stubbed to return `Ask`; `cargo test -p dfh-agent policy` -> `2 passed; 1 failed`
  (`the_decision_table_of_the_spec` failed on the first allow row).
- GREEN: full `decide`; `cargo test -p dfh-agent policy` -> `test result: ok. 3 passed; 0 failed`.
- `cargo clippy -p dfh-agent --all-targets --all-features -- -D warnings` clean; `cargo fmt --all --check` clean.

## Decisions
- Triage: Read allowed; write/edit/connect deny `profile`; exec allows only a built-in without network, else deny `profile`
  (rules never widen it).
- Analysis exec order: network with mode off -> `mode_off`; built-in -> `builtin`; `always` rule; `dir` rule; else ask.
- Connect order (analysis): mode off -> `mode_off`; always host; dir host; public host in `public` mode -> `default`; else ask.
- A built-in needs a slash-free name and `in_tools_dir == false`. Bare-name rules need the same; absolute rules compare to `resolved`.
- Write/edit outside workdir in analysis: deny `default`.
- `host_matches` strips one trailing dot, lowercases; leading-dot rule requires a strictly longer host ending in the rule.
- Test helper `render` also asserts every deny reason is one sentence ending in a period.

## Files
crates/dfh-agent/src/{error.rs,policy.rs,lib.rs}

## Concerns
- `AgentError::AllowFile` is a placeholder for Task 10; later tasks may reshape it.
- A built-in with `network: true` in analysis is allowed as `builtin` (the sandbox, not policy, enforces the network flag).
