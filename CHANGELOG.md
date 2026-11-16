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
- `dfh-provider`: message types and streaming clients for Chat Completions and Anthropic Messages (`reasoning_content`/`reasoning`, estimated usage when none is reported). The client ignores proxy environment variables and uses only `models.<name>.proxy`, follows no redirect, and never shows the API key, or a user name and password of a URL, in diagnostics.
- `dfh-provider`: tool-call tolerance: JSON repair, schema validation with coercion, and `<tool_call>` text recovered on Chat Completions and logged as recovered.
- `dfh-provider`: three attempts with 2 s and 4 s waits or `Retry-After` (at most 60 s), context-overflow detection, an idle timeout, and an abort that keeps what arrived.
- `dfh-agent`: the four tool definitions, the system prompt, and context builder version 1 (aborted results for unanswered calls, image placeholders, repeated call ids renamed, thinking replay rules).
- `dfh-agent`: the agent and its turn loop with events; `session` and `resume` entries with the model's identity (its URL without user name or password), the system prompt and the builder version; `model_request` entries with the hash of the exact body.
- `--hash-inputs` / `log.hash_inputs`: an `inputs` entry at start and close, written with an `error` when the hash did not complete, and warnings for changed and unreadable entries and for mount points below an input that are not hashed.
- Print mode (`-p`, prompt from the argument or stdin) and JSON mode (`--mode json`), with the flags `--ro`, `--profile`, `--model`, `--network`, `--sandbox`, `--context` and `--hash-inputs`; exit codes 0, 1, 2 and 130; SIGINT and SIGTERM close and seal the session, and during the start also cancel the input hash, which is announced on stderr; instructions load only from `<config dir>/AGENTS.md` or `--context`.
- `verify` rebuilds every model request from the log: `request_mismatch` fails, `request_unchecked` is a note.
- Resuming: `-c` continues the newest session of the working directory, `-r ID` resumes one, `-r` alone lists them; `sessions` lists the sessions of the directory. A session of another directory, or one open in another process, is refused before anything is appended.
- Branching, a session tree and labels: the leaf can be moved to any entry and the conversation continued from there; nothing is rewritten.
- Compaction: the older part of the context is summarised by the model when the estimate exceeds the window minus the reserve, once after a context-overflow answer, and on request. `verify` rebuilds compaction requests too.
- Steering and follow-up messages for a running agent, abort (model stream dropped, the worker's process tree killed, open questions withdrawn, queues emptied), and changing the model inside a session (`model_change` entry).
- RPC mode (`--mode rpc`): JSON commands on stdin, responses and events as JSON lines on stdout, approvals answered by the client.
- The terminal interface, the mode without `-p` or `--mode`: a streaming transcript, a multi-line input with history, an approval dialog, a status line, and the commands `/model`, `/compact`, `/seal`, `/tree`, `/resume`, `/new` and `/quit`. Enter sends or steers, Alt+Enter queues a follow-up, Esc aborts; Ctrl+O and Ctrl+T expand tool output and thinking.
- The interface never sends a control character of model or tool text to the terminal, marks a cited result id that does not exist, and uses only the terminal's own sixteen colours (none with `NO_COLOR`); every state is a symbol as well.
- `AgentHandle::replay`: a branch as the events that reported it; a user message is reported as a `MessageEnd` event.
- `session` and `resume` entries record the session id; both verifiers fail `entry_session` when it is another session's.
- Assistant messages record the model name the server reports (`served`) beside the configured one.

### Changed

- Every `CompactionStart` event is followed by a `CompactionEnd`; a failed one has no entry and carries the error.
- An abort ends a model change that is hashing the model file or waiting for the server, and a compaction ends the run as aborted.
- The agent answers state, messages, tree, seal and label requests while a run goes on.
- Tool output reaches the modes in events of at most 8 KiB, at most every 50 ms for slow output.
- `RequestRebuilder::rebuild` takes the request's branch; `verify` walks each branch once.
- `-r` without an id opens the resume picker of the interface; in RPC mode it is a usage error.
- `AgentHandle::prompt` reports an agent that has stopped.

- The input listing escapes paths, lists `error`, `mount`, `link` and `special` lines, walks each file once and walks a root that is a mount point.
- Run flags before `run-tool` apply to it; other agent arguments before a subcommand are a usage error.
- `run-tool` prints its result before reporting a failed close; commands end quietly on a closed pipe, and `verify` still exits with its verdict there.
- A missing `log.seal_dir` is no longer created; creating or attaching a session waits up to a second for a lock; one startup probe per start; the `api_key_file` error names its key.
- `verify` reports a request of its own context builder version that cannot be rebuilt as the warning `request_unrebuilt`, no longer as a hidden note.
- A context overflow that cannot be resolved is logged as the assistant's error message; before, the run ended with a warning only.
- The identity of a model in `session`, `resume` and `model_change` keeps only that model's own element of the server's model list.
- A reply stream that ends before any event is retried like a failed connection; after a refused thinking block the rest of the run replays none.

### Fixed

- An API key repeated in a server's error text is replaced before the text is kept, logged or shown.
- Text from a log or a server is written to the terminal with control characters escaped (`sessions`, warnings, print mode's error sentence).
- The raw argument text repeated in a tool-call validation error is clipped to 200 characters.
- A cancel while a program is hashed always ends as an aborted call.
- An input equal to a bound path is named as reachable in a network call.
- A call id that a model repeats is renamed without colliding with an id the model chose itself.
- A tool-call id that an approval already names is not given to another call after a crash.
- In the input listing a name that holds ` -> ` can no longer read as a link.
- An unknown finish reason of a server is shown without the API key and clipped.
- One session with an unreadable log no longer makes `sessions`, `-c` and `-r` fail.
- RPC mode answers a line that is not UTF-8 and refuses an empty message; a resume refused because the session is open elsewhere asks neither the sandbox nor the model server first.
- A sampling value that is not a finite number is refused when the configuration is loaded.
- `run-tool` on a terminal discards what was typed before a question appeared and frees the terminal when a question is withdrawn.
