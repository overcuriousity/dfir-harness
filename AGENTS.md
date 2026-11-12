# AGENTS.md

dfir-harness is a sandboxed agent harness for forensic examiners, written in Rust.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.1**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.1/manifest

- Read the manifest files in number order before changing UI, security or ops.
- Before declaring work done, run `manifest/99-review-checklist.md`.

## Layout

- `crates/dfh-session/` session log and evidence records.
- `crates/dfh-sandbox/` namespace, Landlock and seccomp sandbox.
- `crates/dfh-provider/` model provider clients.
- `crates/dfh-agent/` the agent loop and tools.
- `crates/dfir-harness/` the binary: CLI and terminal UI.

## Commands

- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo deny check`
