# AGENTS.md

dfir-harness is a sandboxed agent harness for forensic examiners, written in Rust.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.1**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.1/manifest

- Read the manifest files in number order before changing UI, security or ops.
- Before declaring work done, run `manifest/99-review-checklist.md`.
- No `unsafe` (the workspace forbids it); use the safe calls of `nix`, `landlock` and `seccompiler`.
- No `unwrap` or `expect` outside tests; tests opt in with `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
- Tool calls stay sequential, and the harness makes no network connection of its own.

## Layout

- `crates/dfh-session/` session log and evidence records.
- `crates/dfh-sandbox/` namespace, Landlock and seccomp sandbox.
- `crates/dfh-provider/` model provider clients.
- `crates/dfh-agent/` the agent loop and tools.
- `crates/dfir-harness/` the binary: CLI, modes and terminal UI.
- `scripts/` release scripts and their tests; `install.sh` the offline installer.

## Commands

- `cargo fmt --all --check`
- `cargo test --workspace --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo deny check`
- `shellcheck install.sh scripts/*.sh`
- `sh scripts/smoke.sh BINARY`, `sh scripts/test-bundle.sh`, `sh scripts/test-install.sh`, `sh scripts/test-docs.sh`
- `sh scripts/check-release.sh VERSION` before tagging
- Keep `CARGO_TARGET_DIR` outside `/tmp`: tests put session roots under the target directory, and the sandbox refuses them under its fresh `/tmp`.
