# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

## [2026.12.0] - 2026-12-21

First release.

### Added

- Session log: an append-only, Merkle-tree log with content-addressed blobs, crash recovery and GPG-signed seals copied to an external folder; `verify`, `export` with a signed manifest, and a standalone `verify.py`. `verify` checks each entry's format version, unique ids and the `session` entry first, and fails a signed export whose manifest signature is gone; `export` refuses a session open in another process; `sessions` lists an unreadable session with the reason.
- Sandbox: one worker process per tool call with user, mount, PID, network, IPC and UTS namespaces, Landlock, seccomp, cgroup v2 or rlimit limits and a timeout; the levels `full`, `degraded` and `off`, recorded for every call; `run-tool`.
- Policy and network: approvals with `allow.toml`, the `analysis` and `triage` profiles, and an HTTP proxy that asks before private addresses and logs every connection. A listed name is resolved once and asks when it resolves to a private address; CONNECT goes to port 443 unless a rule names `host:port`; a built-in that asks for the network asks unless a rule lists it.
- Agent: Chat Completions and Anthropic Messages clients with tool-call repair and retries, the four tools, print and JSON modes, input hashing, and `verify` rebuilding every model request from the log.
- Sessions: resume, branches and labels, compaction, steering and follow-ups, abort, model changes, and RPC mode.
- Terminal interface: a streaming transcript with model text drawn as Markdown, multi-line input, a framed approval box, a status line with what is going on, a footer, mouse-wheel scrolling (select text with Shift held) and slash commands; `-r` without an id offers the directory's sessions before any session is made; `/new` and `/resume` open the other session while the screen goes on, and Esc gives that up or aborts a waiting model change; without a graphical display its seals use only a cached gpg passphrase or PIN, since a terminal pinentry would draw over it.
- Release: static musl binaries for x86_64 and aarch64 with a smoke test, offline bundles, a vendored source archive, an offline installer, and `--version` naming the target and commit.
