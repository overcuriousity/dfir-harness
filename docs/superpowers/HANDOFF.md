# Handoff: dfir-harness, design to plan

Written 2026-11-12 at the end of the design session. The next session writes the implementation plan; a later one
implements it.

## State

- The design spec is `docs/superpowers/specs/2026-11-12-dfir-harness-design.md`. Read it in full before anything else.
- The repository holds only `.gitignore`, the spec and this file. Nothing is scaffolded and no code exists.
- The user read the design section by section and approved each part, then asked for the spec to be written and
  moved on to planning without requesting changes. Treat the spec as approved, with one caveat below.
- `docs/superpowers/` is in `.gitignore` (the manifest forbids committing generated specs and plans). The spec and
  this file were force-added on the user's explicit request. The plan must be committed the same way
  (`git add -f`), because the implementation session can only get it from the branch.

## Next step

Write the implementation plans for **all six stages** (spec section 14), using the `writing-plans` skill. The user
decided this after the design session first proposed planning stage 1 alone. Do not re-run brainstorming.

- One plan file per stage, `docs/superpowers/plans/2026-11-12-stage-N-<topic>.md`, so each can be executed and
  checked on its own.
- Later stages depend on interfaces that earlier stages produce. To keep six plans written in advance consistent,
  fix the cross-crate interfaces first (the public types and function signatures of `dfh-session`, `dfh-sandbox`,
  `dfh-provider` and `dfh-agent`) and have every plan name the ones it relies on.
- Each plan from stage 2 on starts with a task that checks those interfaces against what the previous stage really
  built and corrects the plan before continuing. The implementation session will be a different model with no
  memory of the planning.
- Stage 2 starts with the proof tasks for the risks in spec section 15, each with its fallback written out as an
  alternative branch of the plan.
- Each stage ends with its tests green and something runnable. Stage 1 ends with: the workspace building under the
  manifest's lints, `dfh-session` complete, and `verify`, `export` and `seal` working from the command line against a
  session written by a test.

## Caveat: decisions the user did not explicitly confirm

These were decided while writing the spec and listed to the user, who did not comment on them individually:

- Models are named entries in `config.toml` with `default_model`.
- Tool processes get a clean environment; `TZ` defaults to UTC.
- A 10-minute default timeout per tool call, up to an hour on request.
- `/tmp` forbids execution unless `sandbox.tmp_exec` is set.
- Credential files under `/etc` are masked.
- "Allow in this directory" matches the exact working directory, not subdirectories.
- `export` writes a folder, not an archive.
- `find` is on the built-in never-asks list despite `find -exec`.
- The seccomp filter is a deny list.

The binary name `dfir-harness` and the BSD-3-Clause licence were stated as assumed defaults and not objected to.

## Decisions the user made against the first proposal

Do not reopen these; they were argued and settled.

| Topic | Decided | Why |
|---|---|---|
| I/O model | `tokio` and `reqwest`, not blocking threads with `ureq` | Battle-tested, and already the stack of the user's manifest kit |
| Sandbox implementation | Native, on `landlock`, `seccompiler` and `nix`; not bubblewrap, not `hakoniwa` (LGPL) | Single static binary; licence rule |
| Missing kernel features | Degrade and record the level applied; never refuse to run | Users know their environment |
| Network for tool calls | On by default for public hosts, through a filtering proxy; private addresses ask | The investigator decides, yet the local network stays protected |
| Evidence and network | Never in the same process | Closes the direct exfiltration path |
| "Case" concept | None anywhere in the harness | It stays general-purpose; factum already owns cases |
| Approval scopes | Once, this directory, always, deny | Like Claude Code, with directory instead of session |
| Permissions storage | `allow.toml`, separate from `config.toml` | The harness never rewrites the user's config |
| Integrity model | factum's: RFC 9162 Merkle tree, GPG-signed seals, external seal folder | Reuse of the user's own prior work |
| What gets signed | Seals only, not every entry | Thousands of entries per session; hardware tokens |
| Image input | In the first build, passed through without decoding | Small, and wanted |
| Extensions, WASM, model catalog | Dropped | Not needed |

## What the code check of pi showed

The original research notes described pi partly from memory. Against the code (commit `ad335fe`):

- Pi repairs malformed tool-call JSON but does not parse plain-text tool calls and has no corrective retry; a
  validation failure becomes an error tool result.
- `read` keeps the head of long output and `bash` the tail; limits are 2000 lines and 50 KB.
- RPC is custom JSON lines, not JSON-RPC 2.0.
- Tool calls run in parallel by default. Steering never skips remaining tool calls.
- The session file is rewritten on version migration, and `context_edit` entries hide earlier ones.
- Context files (`AGENTS.md`, `CLAUDE.md`) load from the working directory and its parents regardless of the
  project-trust gate.
- Non-model network traffic exists: version check, install telemetry (on by default), model catalog, `rg`/`fd`
  downloads.

## Reference sources

Clone these read-only; none is a dependency.

| Source | Where | Use |
|---|---|---|
| pi | `github.com/badlogic/pi-mono` (now `earendil-works/pi`), commit `ad335fe` | Loop, tools, sessions, modes |
| factum-rs | `github.com/overcuriousity/factum-rs`, commit `c7a9d31`, BSD-3-Clause | Integrity code to copy |
| Codex | `github.com/openai/codex`, commit `c0cc9fc`, `codex-rs/linux-sandbox` | seccomp rules, proxy routing |
| Manifest | `github.com/overcuriousity/overcuriousity-dev-manifest`, v2026.11.1 | Rules and templates |

Where to look in pi (`packages/`):

| Topic | Files |
|---|---|
| Loop, steering, abort, tool interface | `agent/src/agent-loop.ts`, `agent/src/agent.ts`, `agent/src/types.ts` |
| Session format and tree | `coding-agent/src/core/session-manager.ts` |
| Compaction | `coding-agent/src/core/compaction/` |
| Tools and truncation | `coding-agent/src/core/tools/` (`read.ts`, `edit.ts`, `write.ts`, `bash.ts`, `truncate.ts`, `output-accumulator.ts`) |
| System prompt | `coding-agent/src/core/system-prompt.ts` |
| Chat Completions, Anthropic | `ai/src/api/openai-completions.ts`, `ai/src/api/anthropic-messages.ts` |
| Tool-call JSON repair, validation | `ai/src/utils/streaming-json.ts`, `ai/src/utils/json-parse.ts`, `ai/src/utils/validation.ts` |
| Overflow detection, retry | `ai/src/utils/overflow.ts`, `ai/src/utils/retry.ts` |
| Print, JSON, RPC | `coding-agent/src/modes/` |

Where to look in factum-rs (`src/`), for stage 1:

| File | Take |
|---|---|
| `merkle.rs` | Whole file, including the RFC 9162 test vectors |
| `canonical.rs` | `canonical_json` and its tests; it uses `expect`, which this workspace denies |
| `signer.rs` | `run_gpg`, the status-line parsing and `verify_result`, clearsign and detached-sign calls; drop everything tied to its database |
| `seals.rs`, `log_service.rs` | The seal payload and the pinned-format tests, as a pattern |
| `verifier.rs` and its `verify.py` | The failure and warning categories; the standalone script pattern |

## Manifest: what applies to the scaffold

- Copy from `templates/`: `.github/` (CI, release, Dependabot), `deny.toml`, `rust-toolchain.toml`, `rustfmt.toml`,
  the lint table from `lints.toml`, `install.sh`, `scripts/bundle.sh`, `about.toml`, `about.hbs`, `AGENTS.md`,
  `SECURITY.md`, `CHANGELOG.md`, `AIRGAP.md`.
- Adapt: remove the `oc-check` CI job, `SQLX_OFFLINE` and `OC_KIT_TAG`; remove the nginx and systemd parts of
  `bundle.sh` and `install.sh`; drop the kit-specific advisory ignores and the `allow-git` entry from `deny.toml`.
- Rules that bind every line of code: `unsafe_code = "forbid"`; no `unwrap` or `expect` outside tests; one
  `thiserror` type per crate; comments only where needed, saying why; test names read as sentences; real files, not
  mocks; `tracing` for diagnostics; CalVer.
- Read `manifest/00-principles.md`, `60-security.md` (the code and supply-chain part), `70-ops.md` and `80-code.md`.

## Facts about the development container

- Runs as root. User, mount, PID and network namespaces work; Landlock ABI 7 and seccomp are available; cgroups are
  v1 only. The unprivileged path and cgroup v2 cannot be tested here (relevant from stage 2).
- Rust 1.97 is the default toolchain and 1.99 (the manifest's pin) is installed. The musl targets are present for
  1.99.
- `gpg` 2.4.4 and `python3` are installed. `cargo-deny`, `cargo-zigbuild`, `zig` and `shellcheck` are not.
- crates.io is reachable.

## Open risks

Spec section 15. Stage 1 carries one: confirming early that the chosen crates pass `cargo-deny` under the manifest's
licence list. The rest belong to stage 2, and two of them (the unprivileged path, cgroup v2) cannot be tested in
this container, so those plans need a check that runs in CI or on the user's machine.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically; several defaults above were overridden.
- No extra guides or documents unless asked.
