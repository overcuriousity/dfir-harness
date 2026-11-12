# Handoff: dfir-harness, plan to implementation

Written 2026-11-12 at the end of the planning session. The next session implements stage 1. No code exists yet.

## State

- Design spec: `docs/superpowers/specs/2026-11-12-dfir-harness-design.md`. Approved by the user section by section.
- Plans, one per stage of spec section 14, in `docs/superpowers/plans/`:

| File | Stage | Tasks |
|---|---|---|
| `2026-11-12-interfaces.md` | the contract all six plans share | sections I0 to I9 |
| `2026-11-12-stage-1-scaffold-session-log.md` | workspace, `dfh-session`, `verify`/`export`/`seal` | 10 |
| `2026-11-12-stage-2-sandbox-policy.md` | `dfh-sandbox`, policy, `allow.toml`, proxy, `run-tool` | 14 |
| `2026-11-12-stage-3-first-agent.md` | `dfh-provider`, the loop, print and JSON modes | 12 |
| `2026-11-12-stage-4-sessions-control.md` | resume, branching, compaction, steering, abort, RPC | 8 |
| `2026-11-12-stage-5-tui.md` | the terminal interface | 9 |
| `2026-11-12-stage-6-release.md` | musl builds, bundle, installer, documents | 7 |

- The user has not yet read the plans or the decisions in I0 of the interface file. Ask before starting whether
  they want to change any; then treat them as settled.
- `docs/superpowers/` is in `.gitignore` (the manifest forbids committing generated specs and plans). Everything
  under it was force-added on the user's explicit request. Changes to plans and the interface file are committed
  the same way (`git add -f`).

## Next step

Implement stage 1 from its plan, with `superpowers:subagent-driven-development` or `superpowers:executing-plans`
(ask the user which). One stage per session is a sensible size; stage 2 may need two.

- Read the spec in full, then `2026-11-12-interfaces.md`, then the stage plan.
- Every plan from stage 2 on begins with a task that checks the interface file against the code the previous stage
  produced. The code wins; correct the file and the plan, then continue.
- Stage 2 begins with three proof tasks for the risks of spec section 15. Each has its fallback written out. Their
  results go into the *Proof results* table of that plan.
- Stage 6 stops before tagging: publishing a release needs the user's explicit go-ahead.

## Decisions taken while planning, not yet confirmed by the user

The full list with reasons is I0 of the interface file (D1 to D27). The ones most likely to draw an objection:

| # | Decision |
|---|---|
| D3 | The stored output of `read` is the answer handed back, not a copy of the file read. |
| D4 | `exec` output beyond 1 GiB is discarded and the result says so. |
| D6 | "Signed later" is detected from the signature time being more than 300 s after the seal's creation time. |
| D14, D15 | Hand-written argument validation and a hand-written HTTP proxy, instead of `jsonschema` and `hyper`. |
| D20 | `verify.py` trusts the caller's keyring; keys shipped in an export are used only with `--bundled-keys`, as a warning. |
| D23 | Anthropic requests send API version `2026-10-21`; on it, `temperature`, `top_p` and `top_k` are rejected by the server. |
| D24 | Thinking blocks are replayed only from after the newest compaction, resume or model change. The spec says "replayed to Anthropic endpoints for the same model"; current Claude models reject a replayed block once earlier history was edited, which keep-tail compaction does. |
| D26 | A running agent never lets gpg take the terminal; a key that needs a terminal pinentry gives an unsigned seal, signed later from a shell. |
| Stage 5 | The approval dialog ignores keys for its first 500 ms; a prompt that must start with `/` is typed with `//`. |
| Stage 2 | A 32-bit program on x86_64 is killed by the system-call filter (a property of `seccompiler`'s architecture check). |

From the design session, also unconfirmed individually: models as named entries with `default_model`; clean
environment with `TZ=UTC`; 10-minute default timeout; `/tmp` without execution unless `sandbox.tmp_exec`; credential
files under `/etc` masked; "this directory" means the exact directory; `export` writes a folder; `find` on the
never-asks list; the seccomp filter is a deny list; binary name `dfir-harness`; licence BSD-3-Clause.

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
| Planning | All six stages planned in advance, one plan file each | The user's decision at the end of the design session |

## Reference sources

Clone read-only, outside the repository; none is a dependency. All four cloned without credentials on 2026-11-12.

| Source | Where | Use |
|---|---|---|
| factum-rs | `github.com/overcuriousity/factum-rs`, commit `c7a9d31`, BSD-3-Clause | Integrity code to copy (stage 1) |
| Manifest | `github.com/overcuriousity/overcuriousity-dev-manifest`, tag `v2026.11.1` | Rules and templates (stages 1, 6) |
| Codex | `github.com/openai/codex`, `codex-rs/linux-sandbox` | seccomp rule pattern, loopback relay (stage 2) |
| pi | `github.com/earendil-works/pi`, commit `ad335fe` (the default branch has moved on) | Loop, providers, compaction (stages 3, 4) |

The plans name the files to read in each. What the code check of pi showed, against the earlier research notes:
pi repairs malformed tool-call JSON but parses no plain-text tool calls; `read` keeps the head and `bash` the tail
(2000 lines, 50 KB); RPC is custom JSON lines; tool calls run in parallel; steering never skips remaining tool
calls; the session file is rewritten on migration; context files load from the working directory regardless of
trust; and it has non-model network traffic. The spec's section 17 lists where this harness differs.

## Facts about the development container

Checked on 2026-11-12. Two of them correct the previous handoff.

- Runs as root. User, mount, PID and network namespaces work; Landlock and seccomp are available; kernel 6.18
  without the x32 ABI; cgroups are v1 only. The unprivileged path and cgroup v2 cannot be tested here; stage 2
  tests them in CI and through a manual check list.
- **Only Rust 1.97 is installed, with the host target only.** Rust 1.99 (the manifest's pin) and the musl targets
  are not present; stage 1, task 1 installs them or records that it could not.
- `gpg` 2.4.4 and `python3` 3.13 are installed. `cargo-deny`, `cargo-zigbuild`, `zig`, `cargo-about`, `cargo-insta`
  and `shellcheck` are not; the plans install them where needed or fall back to CI.
- crates.io and GitHub are reachable. Versions seen: `nix` 0.31.3, `landlock` 0.4.7, `seccompiler` 0.5.0,
  `reqwest` 0.13.5, `ratatui` 0.30.2, `tokio` 1.54.
- `reqwest` 0.13's `rustls` feature selects aws-lc-rs; the plans use `rustls-no-provider` with `ring` (D22).
- In `nix` 0.31, `unshare`, `pivot_root`, `mount`, `sethostname`, `set_no_new_privs`, `set_pdeathsig`, `setrlimit`
  and the netlink socket calls are safe functions; `fork` and `clone` are not, which is why the worker starts
  itself again with `std::process::Command`.

## Working with this user

- Short answers, one question at a time, recommendations stated with reasons.
- They want disagreement when it is warranted and decide pragmatically; several defaults above were overridden.
- No extra guides or documents unless asked.
