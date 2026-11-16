# Stage 6: Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A tagged release produces static binaries for x86_64 and aarch64, an offline bundle per target and a
vendored source archive; `install.sh` installs a bundle on a machine without network; the repository carries the
documents the manifest requires.

**Architecture:** Nothing new in the crates except a `--version` that names the build. The work is in
`scripts/bundle.sh`, `install.sh`, the two workflows and four documents, each proven by a script that CI runs.

**Tech Stack:** `cargo-zigbuild`, `cargo-about`, `cargo vendor`, POSIX `sh`, `shellcheck`, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-12-dfir-harness-design.md` (sections 1, 12).
**Interfaces:** `docs/superpowers/plans/2026-11-12-interfaces.md`, section I1.

## Global Constraints

- Static musl binaries for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
- Offline bundle: binary, `install.sh`, example config, licences, `SHA256SUMS`; plus a vendored source archive.
- `install.sh --archive <bundle>` installs without network, to `~/.local/bin` by default, verifies checksums and
  never calls `sudo`. No systemd unit, no nginx template: this is not a service.
- CalVer `YYYY.M.N`, tags `vYYYY.M.N`, Keep a Changelog; the tag, the Cargo version and the CHANGELOG heading agree.
- GitHub Actions pinned to full commit SHAs with minimal `permissions:`.
- Runtime requirements on the target: a Linux kernel, and `gpg` 2.1+ for signing. Nothing else.
- The harness makes no network connection of its own: no update check, no telemetry.
- Shell scripts are POSIX `sh` and pass `shellcheck`.
- **Pushing a tag or publishing a release needs the user's explicit go-ahead.** This plan stops before it.

## Reference sources

`/tmp/ref/manifest` at `v2026.11.1` (see stage 1): `templates/`, `manifest/70-ops.md`, `docs/AIRGAP.md`.

## Review Focus

- A bundle for the wrong architecture is installed (aarch64 on x86_64): `install.sh` refuses before copying, with
  both architectures named. (Task 4)
- The bundle was altered after download: the checksum failure names the file; nothing is installed. (Task 4)
- `~/.local/bin` is not on `PATH`: the installer says so and prints the line to add. It does not edit shell
  profiles. (Task 4)
- The musl binary runs on a kernel without user namespaces, or as PID 1 of a minimal container with no `/etc`
  files: it starts, reports the degraded level, and `-p` works. (Task 2)
- A second install over an existing one keeps the user's `config.toml` and `allow.toml`: the installer writes
  neither. (Task 4)

---

### Task 1: Check the state against stages 1 to 5

**Files:**
- Modify: `docs/superpowers/plans/2026-11-12-interfaces.md`, this plan

- [ ] **Step 1: Read what stage 1 left.** `install.sh`, `scripts/bundle.sh`, `AIRGAP.md`, `.github/workflows/*.yml`,
  `about.toml`, `about.hbs`, `deny.toml`. Note for each whether it differs from what tasks 3 to 6 below assume, and
  correct those tasks.

- [ ] **Step 2: Confirm the whole suite**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace && cargo deny check`
Expected: green. Read the latest CI run with the GitHub tools: every job green, including `sandbox` and both
`build-musl` jobs.

- [ ] **Step 3: Commit** any corrections with `git add -f docs/superpowers/plans`.

---

### Task 2: The static binaries

**Files:**
- Create: `scripts/smoke.sh`
- Modify: `crates/dfir-harness/src/cli.rs` (`--version`), `crates/dfir-harness/build.rs` (new),
  `.github/workflows/ci.yml`

**Interfaces:**
- Produces: `dfir-harness --version` printing `dfir-harness 2026.11.0 (<target triple>, <git short hash or "source">)`;
  `scripts/smoke.sh BINARY [RUNNER]`, exit 0 when the binary passes.

- [ ] **Step 1: Write `scripts/smoke.sh`** (the failing test)

It runs, with `RUNNER` (empty, or `qemu-aarch64-static`) in front of the binary, in a temporary `HOME` with empty
`XDG_CONFIG_HOME` and `XDG_DATA_HOME`:

| Check | Pass when |
|---|---|
| `file BINARY` | contains `statically linked` or `static-pie linked` |
| `BINARY --version` | prints the Cargo version and the target triple |
| `BINARY verify nosuch` | exit 1, `No session matches` |
| `echo '{"tool":"exec","argv":["cat","note.txt"]}' \| BINARY run-tool` in a directory with `note.txt` | prints the file under a `[t1 exit=0` header; stderr has `sandbox:` |
| `BINARY verify <that session>` | exit 0 |
| the run-tool check again inside `unshare -n` when `unshare` works | still passes (no network needed) |

Each check prints `ok <name>` or `FAIL <name>: <what was seen>`. Under a `RUNNER` the two run-tool checks are
skipped by name: user-mode emulation cannot start the worker's namespaces.

- [ ] **Step 2: Run it against a debug build** — `sh scripts/smoke.sh target/debug/dfir-harness`
Expected: `FAIL file` (not static) and `FAIL --version` (no triple yet); the rest `ok`.

- [ ] **Step 3: Implement `--version`.** `build.rs` passes `TARGET` and, when `git` and `.git` exist, the short
  hash, through `cargo:rustc-env`. No build dependency. A build from the vendored source archive has no `.git` and
  prints `source`.

- [ ] **Step 4: Build both targets and run the smoke test**

```bash
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --bin dfir-harness
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl --bin dfir-harness
sh scripts/smoke.sh target/x86_64-unknown-linux-musl/release/dfir-harness
```
Expected: every line `ok`. If `cargo-zigbuild` or `zig` cannot be installed here (stage 1, task 1 recorded
whether), CI is the check.

- [ ] **Step 5: Add the smoke test to CI.** In `build-musl`, after the build:

```yaml
      - if: matrix.target == 'x86_64-unknown-linux-musl'
        run: |
          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
          sh scripts/smoke.sh "target/${{ matrix.target }}/release/$BIN"
      - if: matrix.target == 'aarch64-unknown-linux-musl'
        run: |
          sudo apt-get update && sudo apt-get install -y qemu-user-static
          sh scripts/smoke.sh "target/${{ matrix.target }}/release/$BIN" qemu-aarch64-static
```

Add `scripts/smoke.sh` to the `shellcheck` job.

- [ ] **Step 6: The minimal-container check.** With `docker` or `podman` available:
  `docker run --rm -v "$PWD/target/x86_64-unknown-linux-musl/release/dfir-harness:/dfh:ro" busybox /dfh --version`
  and the same with `sh -c 'echo "{\"tool\":\"exec\",\"argv\":[\"ls\",\"/\"]}" | /dfh run-tool'`.
  Expected: the version line; a result under a header, with `sandbox: degraded…` or `full` on stderr, not a crash.
  Without a container runtime, add this row to the hand checks of task 7.

- [ ] **Step 7: Commit and push; read CI** — `git commit -m "build: static musl binaries with a smoke test"`

---

### Task 3: The bundle

**Files:**
- Modify: `scripts/bundle.sh`, `about.toml`, `about.hbs`, `.github/workflows/release.yml`
- Create: `scripts/test-bundle.sh`, `THIRD-PARTY-LICENSES`

**Interfaces:**
- Produces: `sh scripts/bundle.sh dfir-harness VERSION DIST` reading `DIST/bin/bin-<target>/dfir-harness` and
  writing into `DIST/out/`:

```
dfir-harness-VERSION-x86_64-unknown-linux-musl-offline.tar.gz
dfir-harness-VERSION-aarch64-unknown-linux-musl-offline.tar.gz
dfir-harness-VERSION-src-vendored.tar.gz
install.sh
SHA256SUMS
```

  Each offline archive holds one directory `dfir-harness-VERSION-<target>/` with: `dfir-harness`, `name`, `target`
  (the triple, one line), `install.sh`, `config.example.toml`, `AIRGAP.md`, `LICENSE`, `THIRD-PARTY-LICENSES`,
  `SHA256SUMS`.

- [ ] **Step 1: Write `scripts/test-bundle.sh`** (the failing test)

It builds a `DIST/bin` from two copies of the host's debug binary, runs `bundle.sh` with version `0.0.0-test`, and
checks: the five outputs exist; each offline archive lists exactly the nine files above; `sha256sum -c SHA256SUMS`
passes inside each directory and in `out/`; `target` holds the right triple; the vendored archive contains
`dfir-harness-0.0.0-test/vendor/` and `.cargo/config.toml` whose `directory` is `vendor`; `THIRD-PARTY-LICENSES`
is longer than 100 lines and names `tokio` and `ratatui`.

- [ ] **Step 2: Run it** — `sh scripts/test-bundle.sh` — Expected: FAIL (the `target` and `LICENSE` files are missing).

- [ ] **Step 3: Finish `bundle.sh`.** Starting from what stage 1 left: add the `target` and `LICENSE` files; keep
  `cargo vendor --locked --versioned-dirs` and the `cargo about generate --locked about.hbs` call. `about.toml`
  keeps the manifest's `accepted` list and `workarounds = ["ring", "rustls"]`.

- [ ] **Step 4: Generate and commit `THIRD-PARTY-LICENSES`**

Run: `cargo install --locked cargo-about && cargo about generate --locked about.hbs > THIRD-PARTY-LICENSES`
Expected: no "failed to satisfy license requirements". A crate it cannot clear is the same finding as a
`cargo deny` licence failure: remove the feature that brings it, do not add a licence.

- [ ] **Step 5: Prove the offline build from the vendored archive**

```bash
tmp=$(mktemp -d) && tar -C "$tmp" -xzf dist/out/dfir-harness-0.0.0-test-src-vendored.tar.gz
(cd "$tmp"/dfir-harness-0.0.0-test && cargo build --release --offline --frozen --bin dfir-harness)
```
Expected: builds with no network access (`--offline` makes cargo fail instead of fetching). Add this as the last
check of `scripts/test-bundle.sh`, behind `BUNDLE_TEST_BUILD=1` because it takes minutes; CI sets it.

- [ ] **Step 6: Add a `bundle` job to `ci.yml`** that runs `BUNDLE_TEST_BUILD=1 sh scripts/test-bundle.sh` with
  `cargo-about` installed through the pinned `taiki-e/install-action`, and add both scripts to `shellcheck`.

- [ ] **Step 7: Commit and push; read CI** — `git commit -m "build: offline bundles and vendored source archive"`

---

### Task 4: The installer

**Files:**
- Modify: `install.sh`
- Create: `scripts/test-install.sh`

**Interfaces:**
- Produces: `install.sh --archive FILE [--prefix DIR]`. Installs `PREFIX/bin/dfir-harness` and
  `PREFIX/share/dfir-harness/{AIRGAP.md,THIRD-PARTY-LICENSES,LICENSE,config.example.toml}`. Default prefix
  `~/.local`. `--system` is removed: a system-wide install is `--prefix /usr/local` run by root.

- [ ] **Step 1: Write `scripts/test-install.sh`** (the failing test). It uses a bundle made by `test-bundle.sh` and
  a temporary `HOME`. Cases:

| Case | Expect |
|---|---|
| install into the default prefix | `$HOME/.local/bin/dfir-harness --version` works; the four documents are in `share/dfir-harness` |
| `--prefix "$tmp/p"` | installed there and nowhere else |
| install twice | exit 0 both times; the binary is replaced |
| a `config.toml` and an `allow.toml` exist in `$HOME/.config/dfir-harness` | both unchanged after the install |
| one byte of the binary inside the archive changed | exit 1, `Checksum mismatch: dfir-harness`, nothing installed |
| the archive's `target` says `aarch64-unknown-linux-musl` on an x86_64 host | exit 1, `This bundle is for aarch64; this machine is x86_64.`, nothing installed |
| `PATH` without `$HOME/.local/bin` | the output ends with the line to add to the shell profile; no profile file is created or changed |
| no `--archive` | exit 2 and the usage line |
| the script run inside `unshare -n` when `unshare` works | still succeeds |
| `grep -nE 'sudo|curl|wget' install.sh` | no match outside comments |

- [ ] **Step 2: Run it** — Expected: FAIL on the architecture, the `PATH` and the `--system` cases.

- [ ] **Step 3: Finish `install.sh`.** Compare the first part of `target` with `uname -m` (`x86_64`; `aarch64` or
  `arm64`). Keep the checksum check before anything is copied. Remove what is left of the service and proxy parts.

- [ ] **Step 4: Run** `sh scripts/test-install.sh && shellcheck install.sh scripts/*.sh` — Expected: every case `ok`.

- [ ] **Step 5: Add `scripts/test-install.sh` to the `bundle` job; commit and push**
  — `git commit -m "build: offline installer with architecture and checksum checks"`

---

### Task 5: The documents

**Files:**
- Create: `README.md`
- Modify: `AIRGAP.md`, `SECURITY.md`, `AGENTS.md`, `CHANGELOG.md`, `config.example.toml`
- Create: `scripts/test-docs.sh`

**Interfaces:**
- Produces: the documents the manifest requires of every repository. These are reference documents: short, no
  marketing, each fact written once.

- [ ] **Step 1: Write `scripts/test-docs.sh`** (the failing test)

| Check | Pass when |
|---|---|
| every `dfir-harness …` command line inside a fenced block of `README.md` and `AIRGAP.md` | its subcommand and every `--flag` appear in `dfir-harness --help` or `dfir-harness <sub> --help` |
| every key in a `toml` fenced block | `config.example.toml` has it, and the binary loads the block (`XDG_CONFIG_HOME` pointed at a temporary directory holding it, `dfir-harness sessions` exits 0) |
| `AGENTS.md` | names manifest `v2026.11.1` |
| `CHANGELOG.md` | has `## [<Cargo version>]` |
| `SECURITY.md` | contains "private" and a link to the repository's security advisories; does not ask for public issues |
| no file | contains `TODO`, `TBD` or "Written in stage 6" |

- [ ] **Step 2: Run it** — Expected: FAIL (no README; AIRGAP placeholder).

- [ ] **Step 3: Write the documents.** Contents, each a section of a few lines:

`README.md`
1. What it is, in two sentences, and what it is not: the three first "not goals" of the spec, in the user's terms.
2. Install: from a bundle (`install.sh --archive`), from source.
3. First run: the five-line `config.toml` of the spec, then `dfir-harness --ro ./evidence`.
4. What the sandbox does and does not do: the threat-model table of spec section 2, shortened to the rows a user
   acts on, and the line that a listed program can start others.
5. Approvals and `allow.toml`.
6. The session record: where it is, `seal`, `verify`, `export`, `verify.py`.
7. Modes: interactive, `-p`, `--mode json`, `--mode rpc`.
8. Requirements: Linux, `gpg` 2.1+ for signing. Licence.

`AIRGAP.md`
1. Verify and install a bundle (`sha256sum -c`, `install.sh`, the provenance attestation and how to check it on a
   connected machine before transfer).
2. Build from the vendored source archive (`cargo build --release --offline --frozen`), and what toolchain that
   needs.
3. Point it at a local model: loopback `http`, or `https` with a private CA added to the system trust store.
4. Sandbox prerequisites: unprivileged user namespaces, the AppArmor sysctl on Ubuntu 24.04, what "degraded"
   means, `systemd-run --user --scope -p Delegate=yes dfir-harness` for cgroup limits.
5. Signing without network: creating or importing a key, a hardware token, `log.gpg_key`, `log.seal_dir` on a
   separate medium.
6. Handing over a session: `export`, then `python3 verify.py` on the receiving machine, and what the reader must
   compare (the signer's fingerprint).
7. What the tool never does on the network, and the one thing that does (the model client, and the proxy for
   network tool calls).

`SECURITY.md`: private advisories only; what counts as a vulnerability here (a sandbox escape from a tool call, a
way to alter a sealed log undetected, a network connection the policy should have asked about) and what does not
(prompt injection steering the model; a kernel exploit).

`CHANGELOG.md`: `## [2026.11.0] - <date>` with `### Added`, one line per stage.

`AGENTS.md`: layout and commands brought up to date; the two rules an agent most often breaks here (no `unsafe`,
no `unwrap` outside tests).

- [ ] **Step 4: Run** `sh scripts/test-docs.sh` — Expected: PASS. Add it to the `bundle` job and to `shellcheck`.

- [ ] **Step 5: Commit** — `git commit -m "docs: README, AIRGAP, SECURITY, CHANGELOG"`

---

### Task 6: The release workflow

**Files:**
- Modify: `.github/workflows/release.yml`, `Cargo.toml` (version, if the release month has changed)
- Create: `scripts/check-release.sh`

**Interfaces:**
- Produces: on a pushed tag `v*`: the `verify` job (tag, Cargo version and CHANGELOG agree), `build` for both
  targets with `scripts/smoke.sh`, `bundle` with `scripts/bundle.sh`, build provenance attestation over
  `dist/out/*`, and a GitHub release with the five files and the CHANGELOG section as notes.

- [ ] **Step 1: Write `scripts/check-release.sh VERSION`** (the test): the `verify` job's three comparisons as a
  script, so they can be run before tagging; plus: every `uses:` in both workflows is pinned to a 40-character
  SHA with a version comment; every job has `permissions:` or inherits `contents: read`; only the `bundle` job has
  `contents: write`, `id-token: write` and `attestations: write`.

- [ ] **Step 2: Run** `sh scripts/check-release.sh 2026.11.0` — Expected: FAIL until the CHANGELOG heading and the
  workflow are right; then PASS.

- [ ] **Step 3: Finish `release.yml`.** The `verify` job calls `scripts/check-release.sh "${GITHUB_REF_NAME#v}"`.
  The `build` job runs `scripts/smoke.sh` as in CI. The `bundle` job is the template's, with `BIN: dfir-harness`.

- [ ] **Step 4: Rehearse without tagging.** Download the two `build-musl` artefacts of the latest CI run (or use
  local builds) into `dist/bin/bin-<target>/`, then:

```bash
sh scripts/check-release.sh 2026.11.0 && sh scripts/bundle.sh dfir-harness 2026.11.0 dist && sh scripts/test-install.sh
```
Expected: the five files in `dist/out`, and an install from them that passes `scripts/smoke.sh`.

- [ ] **Step 5: Commit and push** — `git commit -m "ci: release workflow with smoke-tested bundles"`

- [ ] **Step 6: Stop and ask.** Tell the user the rehearsal result and that `git tag v2026.11.0 && git push origin
  v2026.11.0` would publish the release. Do not tag without their answer.

---

### Task 7: The whole thing, once, end to end

**Files:**
- Modify: this plan (the results table below)

- [ ] **Step 1: Walk the spec.** For each numbered section of the spec, name the test or the hand check that shows
  it. Write gaps into the table below and fix them or report them; do not leave a gap unmentioned.

- [ ] **Step 2: The manifest's checklist.** Read `/tmp/ref/manifest/manifest/99-review-checklist.md` and answer
  each item that applies to a command-line tool (the web items do not).

- [ ] **Step 3: Hand checks that no test can make**, on the user's machine, from an installed bundle:

| Check | Expected |
|---|---|
| The manual check list of the stage 2 plan | as written there |
| The hand checks of stage 5, task 9 | as written there |
| A real local model, a real directory of sample files, `--ro`, a ten-turn session, `/seal`, `export`, then `python3 verify.py` on a second machine | `RESULT OK` or only expected warnings; the signer's fingerprint is the user's |
| The same with a hardware token as the signing key | a pinentry appears at the first seal; idle seals do not block the interface |
| `ss -tlnp` and `ss -tnp` while the harness idles | no listening socket; one connection, to the model endpoint |
| Unplug the network; run an analysis session against a local model | nothing fails |

- [ ] **Step 4: Report.** Results table filled in, committed with `git add -f`; a summary for the user: what is
  proven by tests, what by hand, what is open.

Results of 2026-11-16 (stage-6 session, branch `ccr-edf03a5a-5ec262`). Locally: 1017 tests passed, clippy `-D
warnings` on x86_64 and aarch64 (`--all-targets`), fmt, `cargo deny check`, shellcheck; the five scripts green.

| Spec section | Shown by | Gap |
|---|---|---|
| 1 Purpose, goals | the sections below; `scripts/smoke.sh` on both musl binaries; install from a bundle in `test-install.sh` | none |
| 2 Threat model | `dfh-sandbox/tests/{view,restrictions,network}.rs`, `dfh-agent/tests/{runner,proxy}.rs`, `dfh-session/tests/verify.rs` | the "operator alters before sealing" row is out of scope by design |
| 3 Architecture | crate layout; worker per call in `dfh-sandbox/tests/proof.rs` | none |
| 4 Configuration | `dfir-harness/src/config.rs` unit tests, `tests/cli.rs`; `test-docs.sh` loads every documented TOML block | none |
| 5 Sandbox | `dfh-sandbox/tests/*` (levels, view, restrictions, network, cgroup); CI `sandbox` job with and without user namespaces and with a delegated cgroup; busybox container by hand (degraded, call result printed) | Landlock TCP port rule (6.7+) and a kernel without Landlock not run here |
| 6 Policy | `dfh-agent` policy table tests, `allow.toml` round trips, `tests/runner.rs` | open question (e): R28 built-ins with `network=true` run unasked |
| 7 Tools | `dfh-sandbox/tests/builtin.rs`, `dfh-agent/tests/loop.rs` | none |
| 8 Session log | `dfh-session/tests/{log,verify,seal,export,gpg}.rs`, `verify.py` against the same tamper cases; `smoke.sh` verifies a fresh session | open questions (o) and `MANIFEST.sha256.asc` removal only WARN |
| 9 Provider | `dfh-provider/tests/{openai,anthropic,resilience,logging}.rs` against the fake server; TLS with a private CA in the system store checked by hand with the musl binary | **no real model server met** (none reachable here) |
| 10 Loop and context | `dfh-agent/tests/{loop,queues,abort,compaction,rebuild,golden,tree,resume}.rs` | none |
| 11 Modes | `dfir-harness/tests/{modes,rpc,resume,tui}.rs`, `tui/run.rs` loop tests (switch beside the loop, give-up, quit while opening), snapshots | **hand checks of stage 5 task 9 in a real terminal not done** |
| 12 Release | `smoke.sh`, `test-bundle.sh` (with the offline build), `test-install.sh`, `test-docs.sh`, `check-release.sh`; CI `build-musl` and `bundle`; rehearsal below | tag not pushed (needs the user) |
| 13 Testing | the files above; TUI snapshots with `insta` | none |
| 14 Stages | stages 1–6 done | none |
| 15 Open risks | stage-2 proofs; musl aarch64 builds and runs under qemu (`--version`, `verify`) | run-tool under qemu not possible (user-mode emulation has no namespaces) |
| 16 Deferred | not built | as planned |
| 17 Differences from pi | `exec` argv only, approvals, context file only from the config dir (`tests/modes.rs`), sequential calls, clean env (`restrictions.rs`), no own network connection (by hand: one TCP connection, to the model endpoint; no listening socket) | none |

Rehearsal (task 6, step 4): `check-release.sh 2026.11.0` green; `bundle.sh dfir-harness 2026.11.0 dist` from the local
musl builds wrote the five files; `test-install.sh` against them green; `smoke.sh` on the installed binary green.

Manifest checklist (99), the items that apply to a command-line tool: 4 status is symbol + colour (stage 5 tests);
5 and 6 by reading; 8 no new outbound connection (checked by hand above); 11 green; 12 CHANGELOG has 2026.11.0 and
the bundle builds. Items 1–3, 7, 9 and 10 are web items. `oc-check`, the nginx template and the systemd unit do not
apply (spec 12).

Hand checks still open, for a person on their own machine: stage 2's manual list; stage 5 task 9; a real local model
through a ten-turn session, `/seal`, `export` and `verify.py` on a second machine; a hardware token; the network
unplugged. The pinentry rule (no terminal pinentry in the interface without a display) is tested with a scripted
pinentry, not with a real token.

---

## Done when

- CI is green including `sandbox`, `build-musl` with smoke tests and `bundle`.
- The release rehearsal of task 6 passes.
- The results table of task 7 has no unexplained gap.
- The user has decided about the tag.
