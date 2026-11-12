# Stage 1: Scaffold and Session Log Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Cargo workspace that builds under the manifest's lints, a complete `dfh-session` crate, and `verify`,
`export` and `seal` working from the command line against a session written by a test.

**Architecture:** `dfh-session` is a synchronous library with no internal dependencies. It owns the append-only
log, the RFC 9162 Merkle tree, blobs, GPG seals, verification and export. The integrity code is copied from
`factum-rs` and adapted to this workspace's lints. The binary gets its config loader and three subcommands.

**Tech Stack:** Rust 1.99 (edition 2024), `serde_json`, `sha2`, `chrono`, `uuid`, `thiserror`, `clap`, `toml`;
`gpg` 2.1+ and `python3` at test time.

**Spec:** `docs/superpowers/specs/2026-11-12-dfir-harness-design.md` (sections 3, 4, 8, 12, 13).
**Interfaces:** `docs/superpowers/plans/2026-11-12-interfaces.md`, sections I0, I1, I2, I3 (`recovered`, `close`), I8.

## Global Constraints

- `unsafe_code = "forbid"`; `clippy::unwrap_used` and `clippy::expect_used` denied outside tests; `clippy -D warnings`.
- One `thiserror` type per crate; user-facing errors are one actionable sentence.
- Comments only where the code is not self-explanatory, saying why. No banner comments.
- Test names read as sentences. Tests use real files, a real `gpg` and a real `python3`, never mocks.
- A test whose tool is missing (`gpg`, `python3`) calls `testkit::skip` and returns; it never passes silently.
- No GPL, AGPL or LGPL dependency. Allowed licences: the list in `deny.toml` from the manifest template.
- `docs/superpowers/` is ignored by git; this plan's files are committed with `git add -f` only when a task says so.
- Nothing in this workspace opens a network socket in stage 1.
- Commit after every task, with a conventional-commit subject (`feat:`, `test:`, `chore:`, `docs:`).

## Reference sources

Clone read-only into a directory outside the repository; none is a dependency.

```bash
git clone https://github.com/overcuriousity/factum-rs /tmp/ref/factum-rs && git -C /tmp/ref/factum-rs checkout c7a9d31
git clone https://github.com/overcuriousity/overcuriousity-dev-manifest /tmp/ref/manifest && git -C /tmp/ref/manifest checkout v2026.11.1
```

## Review Focus

- A second process attaches to a session that is open: it gets "The session is open in another process." and the
  log is untouched. (Task 3)
- `seal_dir` points at an unmounted medium: the seal is written locally, the folder is not created, the warning
  names the folder. (Task 6)
- `gpg` is missing, or the configured key cannot sign (token unplugged, wrong fingerprint): the seal is written
  unsigned with a warning; a seal is never lost. (Task 6)
- The log contains a line that is not UTF-8 or is megabytes long: `verify` reports `entry_malformed` with the line
  number and finishes. (Task 7)
- `export --out` names a directory that already holds files: refused with a message, nothing written. (Task 8)
- `verify <prefix>` matches two sessions: refused, both ids listed. (Task 10)

---

### Task 1: Workspace, manifest files and the dependency check

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml`, `about.toml`, `about.hbs`, `LICENSE`,
  `AGENTS.md`, `SECURITY.md`, `CHANGELOG.md`, `AIRGAP.md`, `install.sh`, `scripts/bundle.sh`,
  `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/dependabot.yml`
- Create: `crates/dfh-session/{Cargo.toml,src/lib.rs}`, `crates/dfh-sandbox/{Cargo.toml,src/lib.rs}`,
  `crates/dfh-provider/{Cargo.toml,src/lib.rs}`, `crates/dfh-agent/{Cargo.toml,src/lib.rs}`,
  `crates/dfir-harness/{Cargo.toml,src/main.rs}`

**Interfaces:**
- Produces: the workspace of I1. Later tasks add modules to these crates.

All five crates are created now, with the dependencies their stages will use, so that the licence and musl risk of
spec section 15 is settled in this task and not in stage 3 or 5.

- [ ] **Step 1: Install the toolchain the manifest pins**

Run: `rustup toolchain install 1.99 --profile minimal -c rustfmt -c clippy -t x86_64-unknown-linux-musl -t aarch64-unknown-linux-musl`
Expected: installed. If the download is blocked, keep `rust-toolchain.toml` as the manifest has it, run every
command of this plan with `RUSTUP_TOOLCHAIN=stable` (1.97), and write that in the commit body of this task.

- [ ] **Step 2: Copy the manifest templates and adapt them**

From `/tmp/ref/manifest/templates/`, copy `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml`, `about.toml`,
`about.hbs`, `AGENTS.md`, `SECURITY.md`, `CHANGELOG.md`, `AIRGAP.md`, `install.sh`, `scripts/bundle.sh` and
`.github/`. Then:

| File | Change |
|---|---|
| `deny.toml` | `ignore = []`; remove the `allow-git` line |
| `ci.yml` | remove the `oc-check` job, `SQLX_OFFLINE` and `OC_KIT_TAG`; `BIN: dfir-harness`; `shellcheck install.sh scripts/bundle.sh` |
| `release.yml` | remove `SQLX_OFFLINE`; `BIN: dfir-harness` |
| `install.sh` | remove the `--system` systemd block and the nginx lines; keep `--archive`, `--prefix`, the checksum check and the doc files (`AIRGAP.md`, `THIRD-PARTY-LICENSES`, `config.example.toml`) |
| `scripts/bundle.sh` | remove `SERVICE`, `NGINX` and the two lines that copy them; remove the font and htmx licence `find` |
| `AGENTS.md` | one line on what the tool is; manifest v2026.11.1; no profile line, no `oc-check`; layout lists the five crates; the three commands |
| `AIRGAP.md` | keep the headings, replace the body with "Written in stage 6." under each |
| `CHANGELOG.md` | `## [Unreleased]` only |
| `LICENSE` | BSD-3-Clause, copyright `2026 overcuriousity` |

Stage 6 finishes `install.sh`, `bundle.sh` and `AIRGAP.md`; here they only need to pass `shellcheck` in CI.

- [ ] **Step 3: Write the workspace `Cargo.toml`**

```toml
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
version = "2026.11.0"
edition = "2024"
rust-version = "1.97"
license = "BSD-3-Clause"
repository = "https://github.com/overcuriousity/dfir-harness"
authors = ["overcuriousity"]

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"

[profile.release]
lto = "thin"
codegen-units = 1
strip = true
```

Add `[workspace.dependencies]` with these, at the newest compatible version `cargo add` resolves:

| Crate | Features | Used by |
|---|---|---|
| `serde` (`derive`), `serde_json`, `thiserror` 2, `tracing` | | all |
| `sha2`, `hex`, `uuid` (`v4`), `chrono` (no default features; `clock`, `std`) | | session |
| `nix` 0.31 (`sched`, `mount`, `user`, `process`, `signal`, `socket`, `resource`, `fs`, `hostname`, `net`), `landlock`, `seccompiler`, `libc` 0.2, `base64` | | sandbox |
| `tokio` (`rt-multi-thread`, `macros`, `net`, `io-util`, `process`, `sync`, `time`, `signal`, `fs`), `tokio-util` | | provider, agent, bin |
| `reqwest` 0.13 (no default features; `rustls-no-provider`), `rustls` (no default features; `ring`, `std`, `tls12`; the version `reqwest` resolves) | | provider |
| `httparse`, `toml_edit` | | agent |
| `clap` (`derive`), `toml`, `tracing-subscriber` (no default features; `fmt`, `std`), `ratatui`, `crossterm` | | bin |
| `tempfile`, `insta` | | dev |

Each member `Cargo.toml` sets `version.workspace = true` and the other package keys likewise, `[lints] workspace =
true`, and lists its dependencies as `name.workspace = true`. `dfh-agent` depends on the three libraries by path;
`dfir-harness` on `dfh-agent`, `dfh-session`, `dfh-sandbox` and `dfh-provider` by path. `dfh-session` and
`dfh-provider` declare `[features] testkit = []`.

Every `lib.rs` is empty except for a `//!` line saying what the crate does. `main.rs` is `fn main() {}`.

- [ ] **Step 4: Verify the workspace builds under the lints**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace`
Expected: all three succeed; zero tests.

- [ ] **Step 5: Prove the dependency tree passes the licence list (spec section 15, risk 4)**

Run: `cargo install --locked cargo-deny && cargo deny check`
Expected: `advisories ok, bans ok, licenses ok, sources ok`.

Run: `cargo tree -i aws-lc-sys; cargo tree -i openssl-sys; cargo tree -i native-tls`
Expected: each prints `error: package ID specification ... did not match any packages`.

If `licenses` fails: read which crate brings the licence, remove the feature that pulls it in (the usual cause is a
default feature of `reqwest`, `rustls` or `crossterm`), and run again. Do not add a licence to `deny.toml`. If an
advisory fails and the code is not reachable, add an `ignore` entry with the reachability argument beside it.
If `cargo-deny` cannot be installed, say so in the commit body; the CI `deny` job is then the check (step 7).

- [ ] **Step 6: Prove the static musl build for both targets**

Run: `cargo build --release --locked --target x86_64-unknown-linux-musl --bin dfir-harness`
Expected: builds; `file target/x86_64-unknown-linux-musl/release/dfir-harness` says `static-pie linked` or
`statically linked`.

`ring` needs a C compiler for the musl targets. If the build fails for lack of one:
`pip install ziglang && cargo install --locked cargo-zigbuild`, then
`cargo zigbuild --release --locked --target <target> --bin dfir-harness` for both targets. If neither route is
available in the container, the CI `build-musl` job is the check (step 7).

- [ ] **Step 7: Commit, push, read CI**

```bash
git add -A && git commit -m "chore: workspace scaffold per manifest v2026.11.1"
git push -u origin HEAD
```

Read the workflow run with the GitHub tools. Expected: `fmt`, `clippy`, `test`, `deny`, `msrv`, `shellcheck` and
both `build-musl` jobs green. A red `deny` or `build-musl` job is this task's failure: fix it before task 2.

---

### Task 2: Merkle tree and canonical JSON

**Files:**
- Create: `crates/dfh-session/src/merkle.rs`, `crates/dfh-session/src/canonical.rs`, `crates/dfh-session/src/error.rs`
- Modify: `crates/dfh-session/src/lib.rs`

**Interfaces:**
- Produces: `merkle` and `canonical` of I2; `pub type Hash`; `SessionError`, `Result`.

- [ ] **Step 1: Copy the tests first**

Copy the `tests` module of `/tmp/ref/factum-rs/src/merkle.rs` whole (the eight RFC 9162 roots, `empty_tree`,
`accumulator_matches_reference_after_every_append`) and rename them as sentences:
`the_rfc_9162_test_vectors_give_the_published_roots`, `an_empty_tree_hashes_the_empty_string`,
`the_accumulator_matches_the_recursive_definition_after_every_append`.

From `canonical.rs` copy the tests for `canonical_json`, `utc_now` and `compact_utc`, and add:

```rust
#[test]
fn canonical_json_sorts_keys_at_every_depth() {
    let value = serde_json::json!({"b": {"z": 1, "a": [{"y": 2, "x": 1}]}, "a": "ä\n"});
    assert_eq!(canonical_json(&value), "{\"a\":\"ä\\n\",\"b\":{\"a\":[{\"x\":1,\"y\":2}],\"z\":1}}");
}
```

- [ ] **Step 2: Run them**

Run: `cargo test -p dfh-session`
Expected: FAIL, the functions do not exist.

- [ ] **Step 3: Copy the code**

`merkle.rs`: the whole file. Drop `from_hex`; add `pub fn to_hex(hash: &Hash) -> String` and
`pub fn parse_hex(text: &str) -> Option<Hash>`.

`canonical.rs`: `canonical_json`, `utc_now`, `compact_utc` and the private writer. Drop `pretty_json`, the indent
parameter and `extract_clearsigned_text`. Replace `serde_json::to_string(text).expect(...)` in `write_string`:
serialising a `&str` cannot fail, but the lint forbids `expect`, so write it as
`serde_json::to_string(text).unwrap_or_default()` with the factum comment kept.

`error.rs`: `SessionError` with variants `Io { path: PathBuf, source: std::io::Error }`, `Malformed(String)`,
`Locked(PathBuf)`, `NotFound(String)`, `Ambiguous(String)`, `Gpg(String)`, `Refused(String)`. Each `#[error]`
string is one sentence a user can act on.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p dfh-session && cargo clippy -p dfh-session --all-targets -- -D warnings`
Expected: PASS, no warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/dfh-session && git commit -m "feat(session): RFC 9162 merkle tree and canonical JSON from factum-rs"
```

---

### Task 3: Entries and the append-only log

**Files:**
- Create: `crates/dfh-session/src/entry.rs`, `crates/dfh-session/src/log.rs`, `crates/dfh-session/src/paths.rs`
- Test: `crates/dfh-session/tests/log.rs`

**Interfaces:**
- Consumes: `canonical_json`, `utc_now`, `compact_utc`, `merkle::{leaf_hash, MerkleAccumulator}`.
- Produces: `FORMAT`, `EntryType`, `Entry`, `TreeHead`, `Session::{create, attach, id, dir, entries, leaf,
  set_leaf, append, branch, head}`, `workdir_key`, `read_entries`, `list_sessions`, `resolve_session`,
  `SessionInfo` (I2). `Session::close` here appends `close` and ignores `signing`; task 6 adds the seal.

- [ ] **Step 1: Write the failing tests** (`tests/log.rs`)

```rust
#[test]
fn an_entry_serialises_to_its_pinned_canonical_line() {
    let entry = Entry { v: 1, seq: 3, id: "0a1b2c3d".into(), parent: Some("ffee0011".into()),
        t: "2026-11-12T10:40:00.417Z".into(), mono_ms: 1520, ty: EntryType::Recovered,
        data: json!({"size": 17, "sha256": "ab"}) };
    assert_eq!(entry.to_line(),
        r#"{"data":{"sha256":"ab","size":17},"id":"0a1b2c3d","mono_ms":1520,"parent":"ffee0011","seq":3,"t":"2026-11-12T10:40:00.417Z","type":"recovered","v":1}"#);
    assert_eq!(Entry::from_line(&entry.to_line()).unwrap(), entry);
}

#[test]
fn every_entry_type_has_its_pinned_name() {
    let names: Vec<String> = ALL_TYPES.iter().map(|ty| serde_json::to_value(ty).unwrap().as_str().unwrap().into()).collect();
    assert_eq!(names, ["session", "resume", "message", "model_request", "tool_call", "tool_result", "approval",
        "net", "inputs", "compaction", "model_change", "label", "recovered", "close"]);
}

#[test]
fn a_new_session_starts_with_a_session_entry_whose_parent_is_null() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({"k": 1})).unwrap();
    let first = &session.entries()[0];
    assert_eq!((first.seq, first.ty, first.parent.clone()), (0, EntryType::Session, None));
    assert_eq!(session.leaf(), Some(first.id.as_str()));
    assert!(session.dir().starts_with(root.path().join(workdir_key(work.path()))));
    assert!(session.dir().file_name().unwrap().to_str().unwrap().ends_with(session.id()));
}

#[test]
fn each_append_is_on_disk_before_append_returns() {
    // after append, a fresh read_entries(session.dir()) already returns the entry
}

#[test]
fn the_tree_head_equals_the_merkle_root_of_the_stored_lines() {
    // head().root == merkle::root over leaf_hash(line) of every line in log.jsonl; head().size == line count
}

#[test]
fn appending_after_set_leaf_branches_from_that_entry() {
    // append a, b, c; set_leaf(a.id); append d  =>  d.parent == a.id, d.seq == 4,
    // branch() ids == [session, a, d]; file order stays session, a, b, c, d
}

#[test]
fn set_leaf_rejects_an_id_that_is_not_in_the_session() { /* Err(SessionError::NotFound) */ }

#[test]
fn attaching_appends_a_resume_entry_and_continues_the_sequence() {
    // create, append x and y, close; attach => entries: session, x, y, close, resume;
    // resume.parent == close.id; resume.seq == 4; a resume.mono_ms below close.mono_ms is allowed
}

#[test]
fn a_session_that_is_open_cannot_be_attached_a_second_time() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let before = std::fs::read(session.dir().join("log.jsonl")).unwrap();
    let error = Session::attach(session.dir(), json!({})).unwrap_err();
    assert_eq!(error.to_string(), "The session is open in another process.");
    assert_eq!(std::fs::read(session.dir().join("log.jsonl")).unwrap(), before);
}

#[test]
fn a_trailing_fragment_is_set_aside_and_recorded_on_attach() {
    // create, close; append the bytes b"{\"seq\":9,\"da" to log.jsonl without a newline; attach
    // => fragments/<sha256 of those 12 bytes> holds them; log.jsonl has no partial line;
    //    entries end with: resume, then recovered {"size":12,"sha256":"<same>"} (resume starts the clock that
    //    recovered is timed by, so recovered must come after it)
}

#[test]
fn a_complete_line_that_does_not_parse_refuses_the_attach() { /* Err(SessionError::Malformed), message names line 2 */ }

#[test]
fn the_working_directory_key_is_readable_and_unique() {
    assert_eq!(workdir_key(Path::new("/home/alice/inv 42")).len(), "inv_42-".len() + 12);
    assert!(workdir_key(Path::new("/home/alice/inv 42")).starts_with("inv_42-"));
    assert_ne!(workdir_key(Path::new("/a/x")), workdir_key(Path::new("/b/x")));
}

#[test]
fn a_session_is_found_by_path_by_id_and_by_unique_prefix() { /* resolve_session; two matches => Ambiguous listing both ids */ }

#[test]
fn sessions_are_listed_newest_first_with_their_first_prompt() {
    // first_prompt: the text of the first `message` entry whose data.role == "user" (data.content[0].text), else None
}
```

- [ ] **Step 2: Run them**

Run: `cargo test -p dfh-session --test log`
Expected: FAIL to compile.

- [ ] **Step 3: Implement `entry.rs`**

`Entry` derives `Serialize`/`Deserialize` with `#[serde(rename = "type")]` on `ty` and `deny_unknown_fields`.
`to_line` is `canonical_json(&serde_json::to_value(self))`. `from_line` maps any error to `Malformed`.
`pub const ALL_TYPES: [EntryType; 14]`.

- [ ] **Step 4: Implement `log.rs` and `paths.rs`**

- `Session` holds: the directory, the open `File` (append mode, locked with `try_lock`; `WouldBlock` becomes
  `SessionError::Locked`), `Vec<Entry>`, a `MerkleAccumulator`, the leaf id, the next `seq`, and the `Instant`
  of this attachment for `mono_ms`.
- `append`: build the entry, write `line + "\n"` with one `write_all`, `sync_data`, then update memory. An id is
  the first 8 hex characters of a fresh uuid v4; draw again while it collides.
- `create`: `create_dir_all` the session directory with mode `0o700`, create `blobs/` and `seals/`, fsync the
  directory, append `session`.
- `attach`: refuse a directory not named `<compact utc>_<uuid>` (or an export folder) before changing anything;
  lock; read the file; split at the last `\n`; if bytes remain, write them to `fragments/<sha256>`,
  `set_len` to the last newline and remember them (D7); parse every line (`Malformed` names the 1-based line
  number; a line is the bytes between two `\n`, an empty one included); restore `seq`, the accumulator and the leaf
  (the last entry); append `resume`; append `recovered` if a fragment was set aside.
- `read_entries`: same parsing, no lock, no write; a trailing fragment is ignored.
- `workdir_key`: D9, over `std::fs::canonicalize` when the path exists, else the path as given.
- `resolve_session`: an existing directory containing `log.jsonl` (or `session/log.jsonl`, an export folder,
  returned as given) wins; otherwise match `arg` as a prefix of the uuid across `<sessions_root>/*/*`.

- [ ] **Step 5: Run the tests**

Run: `cargo test -p dfh-session && cargo clippy -p dfh-session --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/dfh-session && git commit -m "feat(session): append-only log with branching, locking and crash recovery"
```

---

### Task 4: Blobs

**Files:**
- Create: `crates/dfh-session/src/blob.rs`
- Test: `crates/dfh-session/tests/blob.rs`

**Interfaces:**
- Produces: `BlobRef`, `BlobWriter`, `Session::{put_blob, blob_writer, blob_path, blobs_dir}`;
  `pub(crate) fn blob_refs(data: &serde_json::Value) -> Vec<BlobRef>` for task 7.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn a_blob_is_stored_under_its_sha256() {
    let r = session.put_blob(b"hello").unwrap();
    assert_eq!(r.blob, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    assert_eq!(r.size, 5);
    assert_eq!(std::fs::read(session.blob_path(&r.blob)).unwrap(), b"hello");
    assert_eq!(serde_json::to_string(&r).unwrap(), format!(r#"{{"blob":"{}","size":5}}"#, r.blob));
}
#[test] fn storing_the_same_bytes_twice_keeps_one_file() {}
#[test] fn a_streamed_blob_equals_the_same_bytes_stored_at_once() {}      // blob_writer, 3 MiB in 64 KiB writes
#[test] fn an_unfinished_blob_writer_leaves_no_file_in_blobs() {}         // drop without finish
#[test]
fn blob_references_are_found_at_any_depth() {
    let data = json!({"output": {"blob": "a".repeat(64), "size": 1}, "x": [{"listing": {"blob": "b".repeat(64), "size": 2}}],
                      "blob": "not a reference"});
    assert_eq!(blob_refs(&data).len(), 2);
}
```

- [ ] **Step 2: Run** `cargo test -p dfh-session --test blob` — Expected: FAIL to compile.

- [ ] **Step 3: Implement `blob.rs`**

`BlobWriter` writes to `blobs/.tmp-<uuid>` while hashing, and `finish` fsyncs and renames to `blobs/<sha256>`
(an existing target is left as it is and the temporary file removed). `Drop` removes the temporary file.
`blob_refs` (D2): an object counts when it has exactly the keys `blob` (64 lowercase hex) and `size` (unsigned).

- [ ] **Step 4: Run** `cargo test -p dfh-session` — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -am "feat(session): content-addressed blobs"` after `git add crates/dfh-session`.

---

### Task 5: GPG runner and the test kit

**Files:**
- Create: `crates/dfh-session/src/gpg.rs`, `crates/dfh-session/src/testkit.rs`
- Test: `crates/dfh-session/tests/gpg.rs`
- Modify: `crates/dfh-session/Cargo.toml` (`[dev-dependencies] dfh-session = { path = ".", features = ["testkit"] }`, `tempfile`)

**Interfaces:**
- Produces: `Gpg`, `SignatureCheck` (I2); `testkit::{GpgHome, skip}`.

- [ ] **Step 1: Write the test kit**

`GpgHome::new(uid)`: `None` when `Gpg::find` finds nothing. Otherwise a `tempfile::TempDir` under `/tmp` (the
agent's socket path must stay under 108 bytes), mode `0o700`, and
`gpg --homedir <dir> --batch --passphrase "" --quick-gen-key "<uid>" ed25519 sign never`. `fingerprint()` reads the
first `fpr` line of `--list-keys --with-colons`. `import_public_from(other)` pipes `--armor --export` of the other
home into `--import`. `Drop` runs `gpgconf --homedir <dir> --kill gpg-agent`.

- [ ] **Step 2: Write the failing tests**

Unit tests in `gpg.rs`: copy from `/tmp/ref/factum-rs/src/signer.rs` the status-line tests
(`expired_key_counts_for_signatures_made_before_its_expiry` through
`a_good_signature_counts_only_if_gpg_exits_cleanly`, and `invalid_signature_without_status_reports_gpg_error`)
with their helpers `output` and `validsig`.

Integration tests in `tests/gpg.rs`, each beginning
`let Some(home) = GpgHome::new("Test <test@dfir-harness.invalid>") else { return skip("…", "gpg") };`:

```rust
#[test] fn a_clearsigned_text_verifies_and_names_its_signer() {
    let block = home.gpg().clearsign(&home.fingerprint(), "payload\n").unwrap();
    let check = home.gpg().verify_clearsigned(&block);
    assert!(check.valid);
    assert_eq!(check.signed_text.as_deref(), Some("payload"));
    assert_eq!(check.fingerprint.as_deref(), Some(home.fingerprint().as_str()));
    assert_eq!(check.trust.as_deref(), Some("TRUST_ULTIMATE"));
}
#[test] fn a_changed_clearsigned_text_does_not_verify() {}        // replace "payload" by "pay1oad": valid false, status "signature bad"
#[test] fn a_signature_by_a_key_missing_from_the_keyring_says_no_public_key() {}   // verify in a second GpgHome
#[test] fn an_imported_key_without_owner_trust_is_reported_as_untrusted() {}       // valid true, trust != TRUST_FULLY/ULTIMATE
#[test] fn a_detached_signature_verifies_only_over_the_same_bytes() {}
#[test] fn signing_with_a_key_that_does_not_exist_is_an_error_not_a_panic() {}     // Err(SessionError::Gpg(_))
#[test] fn the_public_key_of_a_signer_can_be_exported() {}        // starts with "-----BEGIN PGP PUBLIC KEY BLOCK-----"
```

- [ ] **Step 3: Run** `cargo test -p dfh-session --test gpg` — Expected: FAIL to compile.

- [ ] **Step 4: Implement `gpg.rs`**

Copy `GpgOutput`, `run_gpg`, `run_program`, `gpg_error` and `verify_result` from factum's `signer.rs`. Changes:

- No `Signer` trait, no database, no cache, no `FakeSigner`, no Windows branch.
- `child.stdin.take().expect(...)` becomes an `ok_or_else` returning `std::io::Error::other`.
- `crate::pystr::strip` becomes `str::trim`; `splitlines` becomes `str::lines`.
- Every call adds `--batch` and no `--pinentry-mode`, so gpg-agent's pinentry can still ask for the PIN of a
  hardware token. `--no-tty` is added unless `allow_tty(true)` was set (D26); a unit test asserts both argument
  lists.
- `Gpg::find(home)`: the first `gpg` on `PATH` that is a file, never one in the current directory.
- `clearsign`: `--clearsign --local-user <key>`; success needs `SIG_CREATED` and non-empty stdout, else
  `SessionError::Gpg(gpg_error(stderr))`. `detach_sign`: `--armor --detach-sign --local-user <key>`.
- `verify_clearsigned`: `--decrypt` with the block on stdin. `verify_detached`: signature in a
  `tempfile::NamedTempFile`, `--verify <file> -` with the data on stdin; `signed_text` is `None`.
- `signature_timestamp` is parsed to `i64`.

`tempfile` moves from dev-dependency to dependency of `dfh-session`.

- [ ] **Step 5: Run** `cargo test -p dfh-session` — Expected: PASS (or the gpg tests print `SKIPPED`).

- [ ] **Step 6: Commit** — `git add crates/dfh-session && git commit -m "feat(session): gpg runner and status parsing from factum-rs"`

---

### Task 6: Seals

**Files:**
- Create: `crates/dfh-session/src/seal.rs`
- Test: `crates/dfh-session/tests/seal.rs`
- Modify: `crates/dfh-session/src/log.rs` (`Session::seal`, `Session::close` with signing), `testkit.rs`

**Interfaces:**
- Consumes: `Gpg`, `read_entries`, `merkle`, `canonical`.
- Produces: `SealReason`, `Signing`, `SealOutcome`, `seal`, `sign_unsigned`, `Session::seal`, `Session::close`;
  `pub(crate) struct SealFile { name, tree_size, root_hash, created_utc, reason, session_id, signed, raw }` and
  `pub(crate) fn read_seals(dir: &Path) -> Vec<Result<SealFile, (String, String)>>` for task 7;
  `testkit::{sample_session, write_unsigned_seal}`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn the_seal_payload_has_its_pinned_form() {
    assert_eq!(seal_payload("6f1c…uuid", 42, &"ab".repeat(32), "2026-11-12T10:40:00.417Z", SealReason::Idle),
        format!(r#"{{"created_utc":"2026-11-12T10:40:00.417Z","format":1,"reason":"idle","root_hash":"{}","session_id":"6f1c…uuid","tree_size":42}}"#, "ab".repeat(32)));
}
#[test] fn a_signed_seal_is_a_clearsigned_file_named_by_tree_size_and_time() {
    // seals/<n>_<compact utc>.asc; verify_clearsigned(file).signed_text == payload; outcome.signed
}
#[test] fn without_a_key_the_seal_is_written_unsigned_as_json() { /* .json == payload + "\n"; signed false; warning None */ }
#[test] fn a_key_that_cannot_sign_still_leaves_an_unsigned_seal_and_a_warning() {
    // Signing { gpg: Some(..), key: Some("0000000000000000000000000000000000000000"), .. }
    // => Ok(Some(outcome)), !outcome.signed, outcome.warning contains "unsigned"
}
#[test] fn every_seal_is_copied_to_the_seal_folder_under_the_session_id() {}
#[test] fn a_seal_folder_that_does_not_exist_is_not_created() {
    // seal_dir = <tmp>/unmounted  => local seal exists, !Path::new(seal_dir).exists(), warning names the folder
}
#[test] fn an_idle_seal_is_skipped_when_the_tree_has_not_grown() { /* second Idle => Ok(None); Manual => Ok(Some) */ }
#[test] fn sealing_appends_nothing_to_the_log() {}
#[test] fn a_closed_session_can_be_sealed_without_attaching() { /* free fn seal(dir, Manual, ..) ; log bytes unchanged */ }
#[test] fn unsigned_seals_are_signed_later_and_the_json_is_removed() {
    // write_unsigned_seal; sign_unsigned => returns [..asc]; .json gone; clearsigned text == old .json content trimmed
}
#[test] fn closing_appends_close_and_seals_over_it() { /* head().size at the seal == entries including close */ }
```

- [ ] **Step 2: Run** `cargo test -p dfh-session --test seal` — Expected: FAIL to compile.

- [ ] **Step 3: Implement `seal.rs`**

- `seal_payload(session_id, tree_size, root_hex, created_utc, reason) -> String` (I2, "On disk").
- `seal(dir, reason, signing)`: read the complete lines of `log.jsonl`, compute size and root; apply the idle skip;
  sign when `gpg` and `key` are both present; on a signing error fall back to the unsigned form and set `warning`
  to `"The seal was written unsigned: <gpg error>. Sign it later with: dfir-harness seal <id> --sign-unsigned"`.
  Write through a temporary file and rename, then fsync `seals/`.
- Copy: when `seal_dir` is set and is a directory, `create_dir_all(<seal_dir>/<session id>)` and copy; when it is
  not a directory, `warning` is `"The seal was not copied: the seal folder <path> does not exist."`.
- `sign_unsigned`: for each `.json`, clearsign its content, write the `.asc`, copy it to `seal_dir`, remove the
  `.json` there and locally. Needs `gpg` and `key`; otherwise `SessionError::Gpg`.
- `read_seals`: parse both forms. For `.asc` the payload is taken from the text between the armour header's blank
  line and `-----BEGIN PGP SIGNATURE-----`, with dash-escaping undone; the signature is checked in task 7.
- `Session::seal` calls the same code with the size and root it already holds.

- [ ] **Step 4: Run** `cargo test -p dfh-session` — Expected: PASS.

- [ ] **Step 5: Commit** — `git add crates/dfh-session && git commit -m "feat(session): signed, unsigned and externally copied seals"`

---

### Task 7: Verification

**Files:**
- Create: `crates/dfh-session/src/verify.rs`
- Test: `crates/dfh-session/tests/verify.rs`, `crates/dfh-session/tests/common/mod.rs`

**Interfaces:**
- Consumes: `read_seals`, `blob_refs`, `Gpg::verify_clearsigned`, `merkle`.
- Produces: `Level`, `Finding`, `Report`, `RequestRebuilder`, `VerifyOptions`, `verify` (I2);
  `tests/common/mod.rs` with `pub struct Case { name, mutate: fn(&Fixture), fails: &[&str], warns: &[&str] }` and
  `pub fn cases() -> Vec<Case>`, reused by task 8.

The fixture: a session of 6 hand-written canonical lines (fixed `t`, `mono_ms` and ids, proper parents; line 5 is a
`resume` whose `mono_ms` starts again, line 6 references a blob), written to `log.jsonl` in a session directory with
`blobs/` and `seals/`; sealed with the free `seal` (reason Manual, signed, with a seal folder) at 4 lines, then
lines 5 and 6 appended and sealed again; the signer's key ultimately trusted in the fixture's GPG home. "Before
sealing" in the table means the hand-written lines are changed before they are written. The FAIL and WARN sets
follow from the check rules of step 3 (ruling R4); `Case` and `Fixture` in `tests/common/mod.rs` also carry the
GPG home each case verifies with, for task 8.

- [ ] **Step 1: Write the cases and the failing test**

| Case | Mutation | FAIL | WARN |
|---|---|---|---|
| `untouched` | none | | |
| `a_changed_entry` | change one digit inside the `data` of line 3 | `seal_mismatch` | |
| `a_removed_entry` | delete line 3 | `entry_seq`, `entry_parent`, `seal_mismatch`, `seal_beyond_log` | |
| `reordered_entries` | swap lines 3 and 4 | `entry_seq`, `entry_parent`, `entry_time`, `seal_mismatch` | |
| `a_truncated_log` | delete lines 5 and 6 | `seal_beyond_log` | |
| `an_altered_blob` | append a byte to the blob | `blob_altered` | |
| `a_removed_blob` | delete the blob | `blob_missing` | |
| `an_altered_seal` | change the tree size 6 to 5 inside the newest `.asc` | `signature_invalid`, `seal_mismatch`, `seal_copy_mismatch` | `unsealed_entries` |
| `a_forged_seal` | replace the newest seal by one signed with the same key over a different `root_hash` | `seal_mismatch`, `seal_copy_mismatch` | |
| `an_unknown_key` | verify with a GPG home that lacks the key | `key_unknown` | |
| `an_untrusted_key` | verify with a GPG home that imported the key | `key_untrusted` | |
| `a_removed_seal` | delete the newest local seal, keep its copy | `seal_removed` | `unsealed_entries` |
| `a_changed_seal_copy` | overwrite the copy with the other seal | `seal_copy_mismatch` | |
| `a_missing_seal_copy` | delete one copy | | `seal_copy_missing` |
| `entries_after_the_seal` | append a line 7 with a valid entry | | `unsealed_entries` |
| `an_unsigned_seal` | fixture sealed without a key | | `seal_unsigned` |
| `a_seal_signed_later` | `write_unsigned_seal` with `created_utc` ten minutes ago, then `sign_unsigned` | | `seal_signed_later` |
| `no_seals` | delete `seals/` and the copies | | `no_seals` |
| `a_trailing_fragment` | append `{"seq"` without newline | | `trailing_fragment` |
| `a_dangling_parent` | before sealing, line 3 gets parent `deadbeef` | `entry_parent` | |
| `time_running_backwards` | before sealing, lines 3 and 4 get `mono_ms` 500 and 400 (one attachment) | `entry_time` | |
| `a_line_that_is_not_utf8` | replace line 3 by `\xff\xfe` plus 2 MiB of `a` | `entry_malformed`, `entry_parent`, `seal_mismatch` | |
| `signed_seals_without_gpg` | `VerifyOptions { gpg: None, .. }` | `gpg_missing` | |
| `a_renamed_session_directory` | rename the session directory to `evidence_copy` (no session id in the name) | | |
| `a_directory_renamed_to_another_uuid_without_its_time` | rename to `case_<another uuid>`: no compact UTC time before the `_`, so no id in the name | | |
| `an_absent_seal_folder` | delete the seal folder (an unmounted drive) | | `seal_copy_missing` (once) |
| `seals_removed_from_a_renamed_directory` | delete every file in `seals/`, then rename as above | `session_unknown` | `no_seals` |
| `unsigned_seals_naming_another_session` | change line 3's `data`, replace both seals by unsigned `.json` seals over the changed log with `session_id` `x`, then rename as above | `session_unknown` | `seal_unsigned` |

```rust
#[test]
fn verify_reports_exactly_the_expected_findings_for_every_case() {
    let Some(home) = GpgHome::new("Seal <seal@dfir-harness.invalid>") else { return skip("verify cases", "gpg") };
    for case in common::cases() {
        let fixture = common::Fixture::build(&home, &case);
        let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
        let codes = |level| report.findings.iter().filter(|f| f.level == level).map(|f| f.code).collect::<BTreeSet<_>>();
        assert_eq!(codes(Level::Fail), case.fails.iter().copied().collect(), "{}: failures", case.name);
        assert_eq!(codes(Level::Warn), case.warns.iter().copied().collect(), "{}: warnings", case.name);
        assert_eq!(report.exit_code(), if case.fails.is_empty() { 0 } else { 1 }, "{}", case.name);
    }
}
#[test] fn the_report_ends_with_a_result_line() {
    // render(false).lines().last() == "RESULT OK entries=6 seals=2"; each finding line is "<LEVEL> <code>: <message>"
}
#[test] fn a_request_hash_that_does_not_rebuild_is_a_failure() {
    // a model_request entry with builder 1 and a rebuilder returning another hash => request_mismatch;
    // builder 2 => NOTE request_unchecked; rebuilder None => NOTE request_unchecked
}
```

- [ ] **Step 2: Run** `cargo test -p dfh-session --test verify` — Expected: FAIL to compile.

- [ ] **Step 3: Implement `verify.rs`**

Order of checks, on the raw bytes of `log.jsonl` (the fragment after the last newline is `trailing_fragment`):

1. Per line (the bytes between two `\n`, an empty line included): UTF-8 and `Entry::from_line`, else
   `entry_malformed` (message: the line number). The leaf hash is always over the raw bytes, so one bad line does not
   stop the tree. Every message, and every `OK seal` name, has its control characters escaped (I2, Findings).
2. `seq` equals the line index, else `entry_seq`. `parent` is `null` only at `seq` 0 and otherwise the `id` of an
   earlier line, else `entry_parent`. Within one attachment (from a `session` or `resume` entry to the next
   `resume`) `mono_ms` never decreases, else `entry_time`.
3. Every blob reference, once per (digest, size): the file exists (`blob_missing`), its size and SHA-256 match
   (`blob_altered`).
4. Seals, by tree size: unreadable is `seal_malformed`; `session_id` or `format` wrong is `seal_malformed`;
   `tree_size` above the line count is `seal_beyond_log`; the root at that size differs is `seal_mismatch`.
5. Signatures: `.json` is `seal_unsigned`. `.asc` without `options.gpg` is `gpg_missing` (once). Otherwise
   `verify_clearsigned`: not valid and status `no public key` is `key_unknown`; otherwise not valid is
   `signature_invalid`; signed text different from the payload read in step 4 is `signature_invalid`; valid but
   trust outside `TRUST_FULLY`, `TRUST_ULTIMATE` is `key_untrusted`; `key_expired` is the warning `key_expired`;
   signature time more than 300 s after `created_utc` is `seal_signed_later` (D6). Each distinct signer adds a
   `signer` note with fingerprint and user id.
6. `options.seal_dir`: a local seal without its copy is `seal_copy_missing`; a copy that differs is
   `seal_copy_mismatch`; a copy with no local seal is `seal_removed`. The copies are in `<seal_dir>/<session id>/`.
   A seal folder that does not exist is one `seal_copy_missing`, naming the folder, and nothing else of this step.
   The session id is the UUID after the first `_` of a directory named `<compact utc>_<uuid>`. When the name holds none (an export's
   `session/`, a renamed copy), it is the `session_id` of the first seal, by tree size, whose signature is valid,
   covers its payload and was made by a `TRUST_FULLY`/`TRUST_ULTIMATE` key. That id also drives the `session_id`
   check of step 4; with no id, step 4 skips that check. With `seal_dir` given and no id, the result is
   `session_unknown` instead of the copy checks.
7. No seal at all is `no_seals`; lines beyond the newest seal's size are `unsealed_entries` (message: how many).
8. `model_request` entries: as the last test states.
9. When `target` holds `MANIFEST.sha256` and `session/`, check the manifest first (task 8 adds this) and verify
   `session/`.

`render(verbose)`: findings in the order found; with `verbose` also one `OK seal <name>` line per good seal and
the `signer` notes; always the `RESULT` line. Without `verbose`, notes are not printed. A good seal is a signed
seal whose signature was checked and that no FAIL finding names, copy findings included. An unsigned seal is never
one, and neither is any seal when gpg is missing.

- [ ] **Step 4: Run** `cargo test -p dfh-session` — Expected: PASS.

- [ ] **Step 5: Commit** — `git add crates/dfh-session && git commit -m "feat(session): verification with failure and warning categories"`

---

### Task 8: `verify.py` and export

**Files:**
- Create: `crates/dfh-session/src/verify.py`, `crates/dfh-session/src/export.rs`
- Test: `crates/dfh-session/tests/export.rs`
- Modify: `crates/dfh-session/src/verify.rs` (manifest check)

**Interfaces:**
- Consumes: `tests/common::{cases, Fixture}`, `seal`, `Gpg::{detach_sign, export_public_keys}`.
- Produces: `VERIFY_PY`, `ExportOutcome`, `export` (I2, "Export folder").

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn verify_py_reaches_the_same_verdict_as_verify_on_every_case() {
    // skip when gpg or python3 is missing. For each case: write VERIFY_PY to a temp file and run
    //   python3 verify.py <session_dir> [--seal-dir <dir>]      with GNUPGHOME = the case's GPG home
    // Parse stdout lines "<LEVEL> <code>: …". Assert the FAIL code set, the WARN code set and the exit code
    // equal those of verify(). `signed_seals_without_gpg` runs with PATH pointing at an empty directory.
}
#[test] fn an_export_is_a_folder_that_verifies_on_its_own() {
    // export(session, out, signing) => out/session/log.jsonl, out/keys/<fpr>.asc, out/MANIFEST.sha256,
    // out/MANIFEST.sha256.asc, out/verify.py (bytes == VERIFY_PY); `sha256sum -c MANIFEST.sha256` in out exits 0;
    // verify(out) and `python3 out/verify.py` both end with "RESULT OK"; verify.py is run from another cwd
}
#[test] fn export_seals_first_with_the_reason_export() {}
#[test] fn a_file_changed_after_export_fails_the_manifest() { /* both: manifest_mismatch */ }
#[test] fn an_export_without_a_key_warns_that_the_manifest_is_unsigned() { /* both: manifest_unsigned, seal_unsigned */ }
#[test] fn exporting_into_a_directory_that_holds_files_is_refused() {
    // Err(SessionError::Refused("The export folder <path> is not empty.")); the directory is unchanged
}
#[test] fn verify_py_prints_its_own_sha256_for_version() {
    // `python3 verify.py --version` stdout == sha256 hex of the script file + "\n"
}
#[test] fn verify_py_with_bundled_keys_warns_and_names_the_fingerprints() {
    // empty GNUPGHOME, `verify.py <out> --bundled-keys` => WARN key_bundled containing the fingerprint; exit 0
}
```

- [ ] **Step 2: Run** `cargo test -p dfh-session --test export` — Expected: FAIL.

- [ ] **Step 3: Write `verify.py`**

Python 3 standard library only (`hashlib`, `json`, `os`, `subprocess`, `sys`, `tempfile`, `shutil`, `argparse`).
Use `/tmp/ref/factum-rs/src/export/verify.py` as the pattern for: `canonical_json`, `leaf_hash`, `node_hash`,
`MerkleAccumulator`, `signature_problem`, `find_gpg` (never run a `gpg` beside the export or in the current
directory), the `Gpg` class with `--batch --pinentry-mode error --status-fd 2`.

- Usage: `verify.py [TARGET] [--seal-dir DIR] [--bundled-keys] [--verbose] [--version]`. `TARGET` defaults to the
  script's own directory; it is an export folder or a session directory.
- The same nine checks in the same order as task 7 step 3, the same codes, the same line format, the same
  `RESULT` line, exit code 1 exactly when a `FAIL` was printed. Check 8 always prints nothing (`request_unchecked`
  is a note).
- `--bundled-keys`: import `keys/*.asc` into a temporary `--homedir`, skip the trust check, print
  `WARN key_bundled: …` with every signer fingerprint (D20).
- A comment block at the top states the format in ten lines, so a reader can check the script against the log
  by eye.

- [ ] **Step 4: Implement `export.rs` and the manifest check**

`export`: refuse a non-empty `out_dir`; `seal(session_dir, Export, signing)`; copy the session directory to
`out/session` (regular files only, `fragments/` included); collect signer fingerprints by verifying each `.asc`
and write `keys/<fingerprint>.asc`; write `verify.py`; write `MANIFEST.sha256` (lines `<hex>  <relative path>`,
sorted by path, `/` separators); detach-sign it when a key is usable.

Manifest check in `verify`: every listed file exists and matches, and no file exists that is not listed, else
`manifest_mismatch`; no `MANIFEST.sha256.asc` is `manifest_unsigned`; a bad signature is `manifest_signature`.

- [ ] **Step 5: Run** `cargo test -p dfh-session` — Expected: PASS.

- [ ] **Step 6: Commit** — `git add crates/dfh-session && git commit -m "feat(session): export folder and standalone verify.py"`

---

### Task 9: Configuration

**Files:**
- Create: `crates/dfir-harness/src/config.rs`, `crates/dfir-harness/src/paths.rs`, `crates/dfir-harness/src/error.rs`,
  `config.example.toml`
- Test: unit tests in `config.rs`

**Interfaces:**
- Produces: `Config`, `ModelSection`, `SandboxSection`, `NetworkSection`, `LogSection`, `load` (I8);
  `paths::{config_dir, data_dir, sessions_root}(env) -> PathBuf`; `CliError`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn an_absent_file_gives_the_documented_defaults() {
    let c = load(empty_dir.path(), &BTreeMap::new()).unwrap();
    assert!(c.models.is_empty());
    assert_eq!((c.sandbox.level.as_str(), c.sandbox.memory_mb, c.sandbox.pids), ("auto", 4096, 256));
    assert_eq!((c.sandbox.timeout_s, c.sandbox.max_timeout_s, c.sandbox.tmp_exec), (600, 3600, false));
    assert_eq!(c.sandbox.system_paths, ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"].map(PathBuf::from));
    assert_eq!(c.network.mode, "public");
    assert_eq!((c.log.gpg_key.as_str(), c.log.seal.as_str(), c.log.seal_dir.as_str(), c.log.hash_inputs), ("", "idle", "", false));
}
#[test] fn the_working_minimum_of_the_spec_loads() {
    // the five-line example of spec section 4 => models["local"]: max_tokens 8192, images false, idle_timeout_s 300
}
#[test] fn the_example_file_in_the_repository_loads() { /* include_str!("../../../config.example.toml") */ }
#[test] fn an_environment_variable_overrides_a_key() {
    // DFIR_HARNESS__SANDBOX__MEMORY_MB=1024, DFIR_HARNESS__MODELS__LOCAL__NAME=x, DFIR_HARNESS__LOG__SEAL_DIR=/mnt/seals
}
#[test] fn an_api_key_is_read_from_its_file_without_the_trailing_newline() {}
#[test] fn an_unknown_key_is_refused_by_name() { /* "config.toml: unknown key `sandbox.memroy_mb`." */ }
#[test] fn a_value_outside_its_set_is_refused_with_the_allowed_values() { /* network.mode = "open" */ }
#[test] fn a_tilde_in_a_path_is_expanded_to_the_home_directory() { /* sandbox.tools_dir, log.seal_dir, models.*.file */ }
#[test] fn nothing_is_read_from_the_working_directory() { /* a config.toml in cwd changes nothing */ }
```

- [ ] **Step 2: Run** `cargo test -p dfir-harness` — Expected: FAIL to compile.

- [ ] **Step 3: Implement**

Parse into `toml::Table`; apply each `DFIR_HARNESS__A__B` variable by walking the lower-cased parts and parsing the
value as a TOML value when it parses, else as a string; then deserialise with `deny_unknown_fields` and
`#[serde(default)]`. Enumerated keys are Rust enums internally; the tests above compare their `as_str()`.
`paths` take the environment as a map so tests never touch the real one. `config.example.toml` is the full file
of spec section 4 with every default spelled out and commented.

- [ ] **Step 4: Run** `cargo test -p dfir-harness` — Expected: PASS.

- [ ] **Step 5: Commit** — `git add crates/dfir-harness config.example.toml && git commit -m "feat: configuration file with environment overrides"`

---

### Task 10: `verify`, `export` and `seal` on the command line

**Files:**
- Create: `crates/dfir-harness/src/cli.rs`, `crates/dfir-harness/src/commands/{mod,verify,export,seal}.rs`
- Modify: `crates/dfir-harness/src/main.rs`, `crates/dfir-harness/Cargo.toml`
  (`[dev-dependencies] dfh-session = { path = "../dfh-session", features = ["testkit"] }`, `tempfile`)
- Test: `crates/dfir-harness/tests/cli.rs`

**Interfaces:**
- Consumes: `dfh_session::{verify, export, seal, sign_unsigned, resolve_session, Gpg, Signing}`, `config::load`, `paths`.
- Produces: the binary's `verify SESSION [--verbose]`, `export SESSION --out DIR`, `seal SESSION [--sign-unsigned]`;
  `fn main` in the order of I8 (the worker branch is a comment marking where stage 2 inserts it).

- [ ] **Step 1: Write the failing tests** (`tests/cli.rs`)

Each test builds a session with `testkit::sample_session` under a temporary `XDG_DATA_HOME`, writes a
`config.toml` under a temporary `XDG_CONFIG_HOME`, and runs `env!("CARGO_BIN_EXE_dfir-harness")` with those two
variables, `GNUPGHOME` and nothing else inherited (`env_clear`, then `PATH`).

```rust
#[test] fn seal_then_verify_succeeds_for_a_session_written_by_a_test() {
    // `seal <id>` prints "Sealed 6 entries, signed by <fpr>: <file>"; `verify <id>` exits 0, last line "RESULT OK entries=6 seals=1"
}
#[test] fn verify_exits_1_and_names_the_failure_after_a_line_was_changed() { /* stdout has "FAIL seal_mismatch:" */ }
#[test] fn verify_exits_0_with_warnings_only() { /* unsealed entries */ }
#[test] fn verify_accepts_a_path_an_id_and_a_unique_prefix() {}
#[test] fn an_ambiguous_prefix_is_refused_and_lists_both_sessions() { /* exit 1, stderr has both ids */ }
#[test] fn export_writes_a_folder_that_its_own_verify_py_accepts() { /* python3 <out>/verify.py => exit 0 */ }
#[test] fn seal_without_a_configured_key_writes_an_unsigned_seal_and_says_so() {}
#[test] fn seal_sign_unsigned_signs_what_was_left_unsigned() {}
#[test] fn the_seal_folder_from_the_config_receives_a_copy() {}
#[test] fn an_error_is_one_sentence_on_stderr_and_exit_code_1() { /* verify nosuchid: "No session matches `nosuchid`." */ }
#[test] fn a_usage_error_exits_2() { /* `export <id>` without --out */ }
```

- [ ] **Step 2: Run** `cargo test -p dfir-harness --test cli` — Expected: FAIL.

- [ ] **Step 3: Implement**

`cli.rs`: clap derive, the full grammar of spec section 4. The subcommands of later stages (`sessions`,
`run-tool`) and the agent flags are declared and answer `"<name> arrives in stage <n>."` with exit code 1, so the
grammar is fixed now.

Commands build `Signing` from the config (`log.gpg_key` empty means `None`; `log.seal_dir` empty means `None`),
`Gpg::find(None)` with `allow_tty(true)` for `seal` and `export`, and print warnings from `SealOutcome.warning` on stderr. `verify` passes
`VerifyOptions { gpg, seal_dir, rebuilder: None }` and exits with `report.exit_code()`.

`main`: `tracing_subscriber` to stderr at the level of `DFIR_HARNESS_LOG` (default `warn`), to
`DFIR_HARNESS_LOG_FILE` when set (D19). Errors print `CliError`'s single sentence.

- [ ] **Step 4: Run everything**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace && cargo deny check`
Expected: all green. No test prints `SKIPPED` in this container (gpg 2.4.4 and python3 are installed).

- [ ] **Step 5: Try it by hand**

```bash
cargo run -q -- verify nosuchid; echo "exit=$?"
```
Expected: `No session matches \`nosuchid\`.` and `exit=1`.

- [ ] **Step 6: Commit and push**

```bash
git add -A && git commit -m "feat: verify, export and seal subcommands"
git push
```
Expected: CI green on the pushed commit.

---

## Done when

- `cargo test --workspace`, clippy with `-D warnings`, `cargo fmt --check` and `cargo deny check` pass.
- Both musl targets build, locally or in CI.
- `dfir-harness seal`, `verify` and `export` work against a session written by a test, and `verify.py` agrees with
  `verify` on every case of task 7.
- `docs/superpowers/plans/2026-11-12-interfaces.md` matches the code: where a signature changed during this stage,
  the file was corrected and committed with `git add -f`.
