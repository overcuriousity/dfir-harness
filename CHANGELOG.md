# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

### Fixed

- Terminal interface: the mouse wheel scrolls the transcript. The interface asks for mouse button reports only (no motion), so text is selected with Shift held in most terminals.

### Changed

- Terminal interface: model text is drawn as Markdown (headings, lists, quotes, code, tables, inline emphasis, links); the status row names what is going on, with a turning mark after 400 ms and the seconds it has taken; a footer shows the working directory, the session and its entries; approval questions are a framed box with labelled fields and the answer keys set apart; tool rows set their id, tool and outcome apart.

## [2026.11.0] - 2026-11-16

First release.

### Added

- Session log: an append-only, Merkle-tree log with content-addressed blobs, crash recovery and GPG-signed seals copied to an external folder; `verify`, `export` with a signed manifest, and a standalone `verify.py`.
- Sandbox: one worker process per tool call with user, mount, PID, network, IPC and UTS namespaces, Landlock, seccomp, cgroup v2 or rlimit limits and a timeout; the levels `full`, `degraded` and `off`, recorded for every call; `run-tool`.
- Policy and network: approvals with `allow.toml`, the `analysis` and `triage` profiles, and an HTTP proxy that asks before private addresses and logs every connection.
- Agent: Chat Completions and Anthropic Messages clients with tool-call repair and retries, the four tools, print and JSON modes, input hashing, and `verify` rebuilding every model request from the log.
- Sessions: resume, branches and labels, compaction, steering and follow-ups, abort, model changes, and RPC mode.
- Terminal interface: a streaming transcript, multi-line input, approval dialog, status line and slash commands; `/new` and `/resume` open the other session while the screen goes on, and Esc gives that up or aborts a waiting model change; without a graphical display its seals use only a cached gpg passphrase or PIN, since a terminal pinentry would draw over it.
- Release: static musl binaries for x86_64 and aarch64 with a smoke test, offline bundles, a vendored source archive, an offline installer, and `--version` naming the target and commit.
