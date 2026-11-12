# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

### Added

- Cargo workspace of five crates, following manifest v2026.11.1: lints, `cargo-deny`, CI, and static musl builds for x86_64 and aarch64.
- `dfh-session`: an append-only session log with an RFC 9162 Merkle tree, crash recovery and a lock against a second writer; content-addressed blobs; seals that are GPG-signed or unsigned and signed later, copied to an external seal folder.
- `dfh-session`: verification with failure and warning findings, an export folder with a signed `MANIFEST.sha256`, and a standalone `verify.py` (Python 3 standard library) that reaches the same verdict as `verify`.
- `config.toml` loading with `DFIR_HARNESS__SECTION__KEY` overrides and `config.example.toml`.
- Commands `verify SESSION [--verbose] [--seal-dir DIR | --no-seal-dir]`, `export SESSION --out DIR` and `seal SESSION [--sign-unsigned]`.
- `dfh-sandbox`: one worker process per tool call, started from the harness binary, with the levels `full`, `degraded` and `off` chosen by a startup probe; the level applied is recorded for every call.
- `dfh-sandbox`: user, mount, PID, network, IPC and UTS namespaces with a fresh root at the real paths, read-only inputs, masked credential files and hidden harness files.
- `dfh-sandbox`: Landlock, a seccomp deny list, `no_new_privs`, no capabilities, rlimits, cgroup v2 limits in a delegated subtree, and a wall-clock timeout that kills the whole process tree.
- `dfh-sandbox`: network calls in a namespace with only loopback, relayed to the harness's proxy; analysis calls have no network.
- `dfh-sandbox`: the built-in tools `read`, `write` and `edit`, and input hashing in the worker.
- `dfh-agent`: the policy decision, the profiles `analysis` and `triage`, and `allow.toml` rules appended with formatting and comments kept.
- `dfh-agent`: an HTTP proxy for network calls (`CONNECT` and plain HTTP) that asks for private addresses and, in `ask` mode, public ones, and logs every connection.
- `dfh-agent`: the tool runner: policy, approvals, the worker, stored outputs and the `tool_call`, `tool_result`, `approval` and `net` entries.
- Command `run-tool [--ro PATH]... [--profile …] [--network …] [--sandbox …]`: one tool call from JSON on stdin in a new session, asking on the terminal where one is open.
