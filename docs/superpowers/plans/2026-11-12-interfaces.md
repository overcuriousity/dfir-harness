# dfir-harness: interface contract for the six stage plans

Written 2026-11-12 with the plans. It fixes the names, types and wire shapes that cross a crate or a stage, so that
six plans written in advance agree. Every plan names the sections it relies on (`I1` … `I9`).

**This file is a contract, and the code wins.** Each plan from stage 2 on starts with a task that compares the
sections it consumes with what the previous stage built. Where they differ, correct this file and the plan in the
same commit, then continue. Do not bend working code to match a signature written before it existed, unless a later
stage needs the difference.

Spec: `docs/superpowers/specs/2026-11-12-dfir-harness-design.md`. Signatures are Rust; `Result<T>` is the crate's
own alias over its one `thiserror` type. Anything not listed here is private to its crate and free to choose.

## I0. Decisions taken while planning

The spec leaves these open. They are decided here so the plans agree; each is the user's to overturn.

| # | Decision | Why |
|---|---|---|
| D1 | Entry `data` is `serde_json::Value` in `dfh-session`. Typed payloads live in the crate that writes them. | `dfh-session` and `dfh-provider` have no internal dependencies, so neither can own the other's types. |
| D2 | A blob reference is the JSON object `{"blob":"<64 hex>","size":<n>}` wherever it appears in `data`. `verify` finds them by walking `data`. | Verification stays independent of entry types. |
| D3 | The blob of a tool call is exactly the bytes the worker wrote to stdout: the full combined output for `exec`, the JSON answer for `read`, `write`, `edit`. A `read` continues by `offset`, not from a blob. | "Full output is always stored" cannot mean a copy of every file read. |
| D4 | `exec` output beyond 1 GiB is discarded, not stored, and the result says so (`output_capped`). | Otherwise `cat` of a disk image fills the session disk. Constant `MAX_STORED_OUTPUT`. |
| D5 | Sealing reads the log and writes a seal file; it appends no entry. `seal`, `export` and `verify` therefore work on a session without attaching to it. | Sealing a closed session must not change it. |
| D6 | "Signed later" is detected from gpg's signature time being more than 300 s after the seal's `created_utc`. The unsigned `.json` is removed once its `.asc` is written. | No second file that can be deleted to hide the fact. |
| D7 | A trailing fragment is the bytes after the last newline of `log.jsonl`. It is moved to `fragments/<sha256>`. A complete line that does not parse is a verification failure, not a recovery. | A crash can only leave an unterminated line. |
| D8 | A session directory is locked with `File::try_lock` on `log.jsonl` while attached. A lock held elsewhere is retried every 10 ms for up to 1 s (`create` and `attach`); then a second attach fails with an actionable message (`Locked`). | Two writers would corrupt `seq`. The lock belongs to the open file description, which a process that spawns children shares with each child until its exec: a session dropped a moment ago can still read as locked. |
| D9 | Working-directory key: last path component (non `[A-Za-z0-9._-]` replaced by `_`, at most 40 bytes), `-`, first 12 hex of SHA-256 of the canonical path. | Readable and collision-free. |
| D10 | Tool-call ids are `t<N>`: N is one more than the highest number that a `tool_call` entry or the `call` of an `approval` entry of the session names (and at least the count of `tool_call` entries plus one), across resumes and branches; a number is skipped when a harness was killed between an approval and its `tool_call`. Approval ids `a<N>` likewise over `approval` entries. | Unique within a session; short enough to cite. |
| D11 | The `tool_call` entry records the sandbox layers expected from the startup probe; the `tool_result` entry records the layers the worker reports as applied. A difference raises a warning event. | The call is logged before the worker runs. |
| D12 | The worker enforces the wall-clock timeout. The harness kills the worker's process group on abort; the inner init sets `PR_SET_PDEATHSIG`. | One place for the timeout, testable in `dfh-sandbox` alone. |
| D13 | The harness resolves `argv[0]` against the fixed `PATH` and passes the absolute path to the worker, which executes exactly that file. | Policy, the logged hash and the execution refer to the same file. |
| D14 | Argument validation is a hand-written subset of JSON Schema (`type`, `properties`, `required`, `items`, `enum`, `additionalProperties`), with coercion. No `jsonschema` crate. | Four flat schemas; the crate pulls in a large tree. |
| D15 | The proxy is hand-written on `tokio` with `httparse`. Plain HTTP requests are forwarded with `Connection: close`, one request per connection. | No `hyper` server; keep-alive to a second host cannot skip the check. |
| D16 | The fake model server is `dfh_provider::testkit`, behind the cargo feature `testkit`. | Three crates test against it; the spec fixes five crates. |
| D17 | The system prompt text is stored in every `session` and `resume` entry. | `verify` must rebuild request bodies from the log alone. |
| D18 | Hashing the `--ro` inputs runs in a worker (`ToolRequest::HashTree`), not in the harness. | The harness never opens input files. |
| D19 | Diagnostics: `DFIR_HARNESS_LOG` (level, default `warn`) and `DFIR_HARNESS_LOG_FILE`. In the TUI, diagnostics go to the file or nowhere. | The spec names no config key; stderr would corrupt the TUI. |
| D20 | `verify.py` uses the caller's keyring by default. `--bundled-keys` imports `keys/` into a temporary home and reports `key_bundled` as a warning with the fingerprints. | Keys shipped with the export cannot vouch for themselves. |
| D21 | `time` handling uses `chrono` (clock, std), `uuid` v4 for ids. | Same as factum, whose code is copied. |
| D22 | `reqwest` 0.13 with `default-features = false, features = ["rustls-no-provider"]`, and `rustls` with `ring` installed as the process default provider. No HTTP/2, no system proxy. | `reqwest`'s `rustls` feature selects aws-lc-rs, which the manifest's licence list and the musl cross build do not want. |
| D23 | Anthropic requests send `anthropic-version: 2026-10-21` and `x-api-key`. The `[models.x.sampling]` table is merged into the body as given, so `thinking`, `output_config` and the like are set there; a key the server rejects is the server's 400, shown as it is. No beta header is sent. | The current API version. On it, and on current Claude models on any version, `temperature`, `top_p` and `top_k` are rejected; the harness does not second-guess the table. |
| D24 | Thinking blocks are replayed only to an Anthropic endpoint, only for the model that wrote them, only when they carry a signature, and only from assistant messages logged after the newest `compaction`, `resume` or `model_change` entry on the branch. If the server still answers 400 with "`signature` in `thinking` block", the request is sent once more with no thinking blocks. | Current Claude models bind a thinking block to the unedited history before it; keep-tail compaction and a changed system prompt break that binding (see "preserved thinking" in Anthropic's migration guide). Dropping a leading run of blocks is allowed. |
| D25 | A tool call that never runs (unknown tool, invalid arguments, cut off by `length`) is still logged as a `tool_call` and a `tool_result` entry, with `policy.by` saying why. Tool results are not `message` entries; the context builder turns `tool_result` entries into tool-result messages. | One record per call, whatever happened to it. |
| D26 | Seals made by a running agent call gpg with `--no-tty`, on a blocking thread, through the free function `seal` (D5). A key that needs a terminal pinentry therefore yields an unsigned seal and a warning; `dfir-harness seal --sign-unsigned`, run from a shell, allows the terminal. | A curses pinentry would fight the TUI and block the loop. |
| D27 | Every approval question, for a program or a connection, is asked through one helper that also writes the `approval` entry. A question withdrawn by an abort is logged with the answer `withdrawn`. | "Every question and answer is a log entry." |

## I1. Workspace

```
Cargo.toml                     workspace: resolver "3", members crates/*, version 2026.11.0, edition 2024,
                               rust-version 1.97, license BSD-3-Clause, the manifest's lint table
rust-toolchain.toml            channel 1.99, rustfmt, clippy, both musl targets
crates/dfh-session/            lib, sync
crates/dfh-sandbox/            lib, sync, plus src/bin/dfh-worker.rs (test worker, not shipped)
crates/dfh-provider/           lib, tokio + reqwest, feature `testkit`
crates/dfh-agent/              lib, tokio; depends on the three above
crates/dfir-harness/           bin `dfir-harness`; depends on dfh-agent (and through it the others)
```

- Every crate: `[lints] workspace = true`; one error type (`SessionError`, `SandboxError`, `ProviderError`,
  `AgentError`, `CliError`); `pub type Result<T> = std::result::Result<T, XError>`.
- Tests: integration test files start with `#![allow(clippy::unwrap_used, clippy::expect_used)]`; unit test modules
  carry `#[allow(clippy::unwrap_used, clippy::expect_used)]`. Test names read as sentences.
- Paths (binary, `paths.rs`): config dir `$XDG_CONFIG_HOME/dfir-harness` (default `~/.config/dfir-harness`); data
  dir `$XDG_DATA_HOME/dfir-harness` (default `~/.local/share/dfir-harness`); sessions root `<data>/sessions`.
- Exit codes: 0 success; 1 failure (one sentence on stderr); 2 usage (clap).

## I2. `dfh-session`

Checked against 2475264, no changes.

```rust
pub const FORMAT: u32 = 1;
pub type Hash = [u8; 32];

pub mod merkle {    // copied from factum-rs src/merkle.rs
    pub fn empty_root() -> Hash;
    pub fn leaf_hash(data: &[u8]) -> Hash;
    pub fn node_hash(left: &Hash, right: &Hash) -> Hash;
    pub struct MerkleAccumulator { pub size: usize, /* private */ }   // new(), add(Hash), root() -> Hash
    pub fn root<'a>(leaf_hashes: impl IntoIterator<Item = &'a Hash>) -> Hash;
    pub fn to_hex(hash: &Hash) -> String;
    pub fn parse_hex(text: &str) -> Option<Hash>;    // None unless exactly 32 bytes of hex
}
pub mod canonical {
    pub fn canonical_json(value: &serde_json::Value) -> String;
    pub fn utc_now() -> String;                      // 2026-11-12T10:40:00.417Z
    pub fn compact_utc(timestamp: &str) -> String;   // 20261112T104000417Z
}

#[serde(rename_all = "snake_case")]
pub enum EntryType { Session, Resume, Message, ModelRequest, ToolCall, ToolResult, Approval, Net, Inputs,
                     Compaction, ModelChange, Label, Recovered, Close }
pub const ALL_TYPES: [EntryType; 14];                // every variant, in the order above

pub enum SessionError {                              // Display is one sentence
    Io { path: PathBuf, source: std::io::Error },    // "Could not read or write <path>: <source>."
    Malformed(String),                               // "A session record is malformed: <what>."
    Locked(PathBuf),                                 // "The session is open in another process."
    NotFound(String),                                // "No session or record matches <arg>."
    Ambiguous(String),                               // "<arg> matches more than one session; use a longer prefix."
    Gpg(String),                                     // "gpg failed: <why>."
    Refused(String),                                 // a complete sentence, shown as it is
}

pub struct Entry {
    pub v: u32, pub seq: u64, pub id: String, pub parent: Option<String>,
    pub t: String, pub mono_ms: u64,
    pub ty: EntryType,            // serialised as "type"
    pub data: serde_json::Value,
}
impl Entry {
    pub fn to_line(&self) -> String;                 // canonical JSON, no newline
    pub fn from_line(line: &str) -> Result<Entry>;
}

pub struct BlobRef { pub blob: String, pub size: u64 }     // serde: {"blob":"…","size":n}
pub struct TreeHead { pub size: u64, pub root: Hash }

pub enum SealReason { Idle, Close, Manual, Export }        // as_str(): "idle" | "close" | "manual" | "export"
pub struct Signing<'a> { pub gpg: Option<&'a Gpg>, pub key: Option<&'a str>, pub seal_dir: Option<&'a Path> }
pub struct SealOutcome { pub file: PathBuf, pub tree_size: u64, pub root_hash: String, pub signed: bool,
                         pub copy: Option<PathBuf>, pub warning: Option<String> }
pub fn seal_payload(session_id: &str, tree_size: u64, root_hex: &str, created_utc: &str, reason: SealReason)
    -> String;                                       // the canonical JSON that is signed

pub struct Session { /* private */ }
impl Session {
    pub fn create(sessions_root: &Path, workdir: &Path, data: serde_json::Value) -> Result<Session>;
    pub fn attach(session_dir: &Path, data: serde_json::Value) -> Result<Session>;
    pub fn id(&self) -> &str;
    pub fn dir(&self) -> &Path;
    pub fn blobs_dir(&self) -> PathBuf;
    pub fn entries(&self) -> &[Entry];
    pub fn leaf(&self) -> Option<&str>;
    pub fn set_leaf(&mut self, id: &str) -> Result<()>;
    pub fn append(&mut self, ty: EntryType, data: serde_json::Value) -> Result<Entry>;
    pub fn branch(&self) -> Vec<&Entry>;             // root first, ending at the leaf
    pub fn put_blob(&self, bytes: &[u8]) -> Result<BlobRef>;
    pub fn blob_writer(&self) -> Result<BlobWriter>; // impl io::Write; finish(self) -> Result<BlobRef>
    pub fn blob_path(&self, blob: &str) -> PathBuf;
    pub fn head(&self) -> TreeHead;
    pub fn seal(&self, reason: SealReason, signing: &Signing) -> Result<Option<SealOutcome>>;
    pub fn close(self, signing: Option<&Signing>) -> Result<Option<SealOutcome>>;
}

pub fn workdir_key(workdir: &Path) -> String;
pub struct SessionInfo { pub id: String, pub dir: PathBuf, pub created_utc: String, pub workdir: String,
                         pub entries: u64, pub first_prompt: Option<String> }
pub fn list_sessions(sessions_root: &Path, workdir: Option<&Path>) -> Result<Vec<SessionInfo>>;  // newest first
pub fn resolve_session(sessions_root: &Path, arg: &str) -> Result<PathBuf>;  // a session dir or export folder as given
pub fn read_entries(session_dir: &Path) -> Result<Vec<Entry>>;       // no lock, no append

pub fn seal(session_dir: &Path, reason: SealReason, signing: &Signing) -> Result<Option<SealOutcome>>;
pub fn sign_unsigned(session_dir: &Path, signing: &Signing) -> Result<Vec<PathBuf>>;

pub struct Gpg { /* binary, home */ }
impl Gpg {
    pub fn find(home: Option<&Path>) -> Option<Gpg>;
    pub fn allow_tty(self, allow: bool) -> Gpg;    // default false: gpg gets --no-tty and never takes the terminal
    pub fn without_pinentry(self, without: bool) -> Gpg; // --pinentry-mode error: only a cached passphrase or PIN
    pub fn clearsign(&self, key: &str, text: &str) -> Result<String>;
    pub fn detach_sign(&self, key: &str, data: &[u8]) -> Result<String>;
    pub fn verify_clearsigned(&self, block: &str) -> SignatureCheck;
    pub fn verify_detached(&self, signature: &str, data: &[u8]) -> SignatureCheck;
    pub fn export_public_keys(&self, fingerprints: &[String]) -> Result<String>;
}
pub struct SignatureCheck { pub valid: bool, pub status: String, pub signed_text: Option<String>,
    pub fingerprint: Option<String>, pub username: Option<String>, pub signature_timestamp: Option<i64>,
    pub trust: Option<String>, pub key_expired: bool, pub signing_subkey: Option<String>,
    pub key_id: Option<String> }                     // the key id gpg names, also when its public key is missing

pub enum Level { Note, Warn, Fail }                  // Ord: Note < Warn < Fail; as_str(): "NOTE" | "WARN" | "FAIL"
pub struct Finding { pub level: Level, pub code: &'static str,
                     pub message: String,            // control characters escaped, see "Findings" below
                     pub seq: Option<u64>, pub seal: Option<String> }
#[derive(Default)]
pub struct Report { pub findings: Vec<Finding>, pub entries: u64, pub seals: u64, pub signers: Vec<String>,
                    /* private: the seals listed as OK */ }
impl Report { pub fn worst(&self) -> Level; pub fn exit_code(&self) -> i32;
              pub fn render(&self, verbose: bool) -> String; }   // verbose: notes, then `OK seal <name>` lines,
                                                                  // before the RESULT line
pub trait RequestRebuilder {
    fn builder_version(&self) -> u32;
    /// SHA-256 of the body the `model_request` entry `request` must have had; `branch` is the entries from the
    /// first one to the request's parent, root first. `verify` walks the branch; a request whose parent chain is
    /// broken is `request_unrebuilt` without the rebuilder being asked. `parent: null` gives an empty branch.
    fn rebuild(&self, branch: &[&Entry], request: &Entry) -> Option<Hash>;
}
#[derive(Default)]
pub struct VerifyOptions<'a> { pub gpg: Option<&'a Gpg>, pub seal_dir: Option<&'a Path>,
                               pub rebuilder: Option<&'a dyn RequestRebuilder> }
pub fn verify(target: &Path, options: &VerifyOptions) -> Result<Report>;   // session dir or export folder

pub struct ExportOutcome { pub out_dir: PathBuf, pub files: u64, pub manifest_signed: bool, pub signers: Vec<String>,
                           pub warnings: Vec<String> }   // export seal unsigned or not copied, manifest unsigned
pub fn export(session_dir: &Path, out_dir: &Path, signing: &Signing) -> Result<ExportOutcome>;
pub const VERIFY_PY: &str = include_str!("verify.py");

#[cfg(feature = "testkit")]
pub mod testkit {
    pub struct GpgHome;      // new(uid: &str) -> Option<GpgHome> (None when gpg is absent); path();
                             // fingerprint() -> String; gpg() -> Gpg;
                             // import_public_from(&GpgHome) -> std::io::Result<()>; stops its agent on drop
    pub fn sample_session(sessions_root: &Path, workdir: &Path, entries: usize) -> Session;
    pub fn write_unsigned_seal(session_dir: &Path, created_utc: &str) -> PathBuf;
    pub fn skip(test: &str, missing: &str);                // prints "SKIPPED <test>: <missing>" to stderr
}
```

### On disk

```
<sessions_root>/<workdir_key>/<compact utc>_<uuid>/
  log.jsonl                   one Entry::to_line() per line, "\n" terminated, fsynced per entry
  blobs/<sha256>              written to a temporary name, fsynced, renamed
  seals/<tree_size>_<compact utc>.asc     gpg clearsigned payload, byte for byte
  seals/<tree_size>_<compact utc>.json    unsigned: payload + "\n"
  fragments/<sha256>          D7
<seal_dir>/<session id>/<same file name>  external copy
```

- Seal payload: `canonical_json({"created_utc","format":1,"reason","root_hash","session_id","tree_size"})`.
- Leaf hash of an entry: `merkle::leaf_hash(line bytes without the newline)`, over the stored bytes.
- `id`: 8 lowercase hex characters, unique within the session.
- Session id. The writer (`attach`, `seal`, `sign_unsigned`, `export`) takes it from a directory named
  `<compact utc>_<uuid>`, the part after the first `_`, and requires the part before it to be a compact UTC time
  (`20261112T104000417Z`) and the part after it a UUID; any other name, and an export folder, is refused before
  anything changes ("`<dir>` is not named `<utc>_<uuid>`; restore its name." / "`<dir>` is an export folder; seal or
  export the original session."). The verifiers take it from the name by the same rule, else from the first seal
  that a trusted key signed over exactly its payload; with neither, a seal folder to check gives `session_unknown`.
- A line of `log.jsonl` is the bytes between two `\n`, `\r` included and an empty line counted; the bytes after the
  last `\n` are the fragment. Attach, seal and both verifiers count and hash the same lines.
- `parent` of the first entry is `null`; of every other entry, the leaf at the time of the append.
- An idle seal for a tree size that already has a seal is not written (`Ok(None)`).
- `seal_dir` set but absent: the local seal is written, no folder is created, `warning` says so. In `verify`, an
  absent seal folder is one `seal_copy_missing` warning naming the folder, not one per seal.

### Export folder

```
<out>/session/…               copy of the session directory
<out>/keys/<fingerprint>.asc  public key of every signer seen
<out>/MANIFEST.sha256         `sha256sum` format, paths relative to <out>, sorted, without itself and its signature
<out>/MANIFEST.sha256.asc     detached signature, when a key is usable
<out>/verify.py
```

### Findings (codes are shared with `verify.py`)

Output line: `<LEVEL> <code>: <message>`. Last line: `RESULT <OK|WARN|FAIL> entries=<n> seals=<n>`. In messages and
in `OK seal` names, both verifiers write a backslash as `\\`, newline, carriage return and tab as `\n`, `\r`, `\t`, and
every other control character (C0, DEL, C1) as `\x<2 lowercase hex>`, so that a file name or gpg user id cannot forge
a line. `key_unknown`, `key_untrusted`, `key_expired` and `signer` apply to the manifest signature as to a seal's.
`verify.py` exits 0 without a FAIL line, 1 with one, 2 when the check could not run.

| Level | Codes |
|---|---|
| FAIL | `log_missing`, `entry_malformed`, `entry_seq`, `entry_parent`, `entry_time`, `blob_missing`, `blob_altered`, `entry_session`, `seal_malformed`, `seal_mismatch`, `seal_beyond_log`, `seal_removed`, `seal_copy_mismatch`, `signature_invalid`, `key_unknown`, `key_untrusted`, `gpg_missing`, `session_unknown`, `request_mismatch`, `manifest_mismatch`, `manifest_signature` |
| WARN | `no_seals`, `unsealed_entries`, `seal_unsigned`, `seal_signed_later`, `seal_copy_missing`, `trailing_fragment`, `key_expired`, `key_bundled`, `manifest_unsigned`, `request_unrebuilt` (a request of the rebuilder's own builder version for which `rebuild` returns `None`; `verify` only) |
| NOTE | `request_unchecked`, `signer` |

- Stage 5. `list_sessions` leaves out a session whose log cannot be read or parsed (no notice; `resolve_session`
  still finds it by id).

## I3. Entry payloads

Keys shown are all keys; `null` where not applicable. Owner is the crate with the typed struct and the pinned test.

| Type | Owner, stage | `data` |
|---|---|---|
| `session`, `resume` | agent, 3 | `{"session_id","harness":{"version","binary_sha256"},"host","user","workdir","ro_paths":[…],"profile","sandbox":{"requested","available":Applied},"network","model":ModelIdentity,"system_prompt","builder":1}` |
| `message` | provider, 3 | `Message` (I5) |
| `model_request` | agent, 3 | `{"body_sha256","model","sampling":{…},"builder":1,"purpose":"turn"\|"compaction","thinking_replayed":bool}` |
| `tool_call` | agent, 2 | `{"call":"t12","tool","arguments":{…},"provider_id","program":{"path","sha256"}\|null,"network":bool,"sandbox":Applied\|null,"limits":{"memory_mb","pids","timeout_s"},"policy":{"outcome":"allow"\|"deny","by","reason"}}` |
| `tool_result` | agent, 2 | `{"call","exit","signal","timed_out","duration_ms","output":BlobRef\|null,"output_capped":bool,"truncated":bool,"applied":Applied\|null,"is_error":bool,"text","image":{"mime","data"}\|null}` |
| `approval` | agent, 2 | `{"id":"a3","kind":"exec"\|"connect","call","subject","detail":{…},"answer":"once"\|"directory"\|"always"\|"deny"\|"timeout"\|"withdrawn","note"}` |
| `net` | agent, 2 | `{"call","host","port","address","decision":"allow"\|"deny","by","bytes_up","bytes_down","duration_ms"}` |
| `inputs` | agent, 3 | `{"phase":"start"\|"close","listing":BlobRef\|null,"files"\|null,"bytes"\|null,"matches":bool\|null,"changed":[…],"error":string\|null}`; `start`: matches null, changed []; `close`: null too when the start hash failed; changed: at most 20 escaped paths; a hash that did not complete (worker error, timeout, refusal, view changed, cancelled) still writes its entry: listing, files, bytes and matches null, changed [], `error` one sentence (null on success) |
| `compaction` | agent, 4 | `{"summary","first_kept":"<entry id>","tokens_before"}` |
| `model_change` | agent, 4 | `{"model":ModelIdentity,"system_prompt","profile"}`: what the requests after it are built with. Written by `set_model`, and by `branch` when the newest `session`, `resume` or `model_change` entries of the new branch record another model, prompt or profile than the process uses (a branch to before a model change or a resume) |
| `label` | agent, 4 | `{"target":"<entry id>","label":string\|null}` |
| `recovered` | session, 1 | `{"size","sha256"}`; written by `attach` right after its `resume`, whose clock it uses |
| `close` | session, 1 | `{}` |

- `session_id` is put into the `session` and `resume` payload by `Session::create` and `Session::attach` themselves
  (whatever object the caller passes; a key of that name is overwritten). Both verifiers fail `entry_session` when
  such an entry names another session than the directory name (or the trusted seal) does; an entry without the key
  is not judged.
- `policy.by`: `builtin`, `rule_always`, `rule_dir`, `approval_once`, `approval_directory`, `approval_always`,
  `default`, `profile`, `mode_off`, `denied`, `timeout`, `withdrawn`, `no_approver`, `unknown_tool`, `invalid`, `length`,
  `not_found`, `view_changed` (an input, masked path or a directory above one changed since the start; I6).
  The tool runner itself writes `invalid` (arguments that fail the call's own checks) and `not_found`; `unknown_tool`,
  `length` and `invalid` (a call id answered twice in one message) come from the agent's `reject` calls (stage 3).
- `net.by`: the `policy.by` value that decided the connection, or one of three the proxy writes itself: `invalid`
  (a request it cannot read), `not_found` (the host name does not resolve) and `withdrawn` (the call ended before
  the connection was decided).
- `session`: `model`, `system_prompt` and `builder` are `null` exactly when the session has no model (`run-tool`):
  there are no requests to rebuild. `verify` reads `builder` only from `model_request` entries.
- `tool_result.image.data` is inline base64 on purpose, though the blob holds the same bytes: `build_request` and
  `verify`'s rebuilder rebuild request bodies from the entries alone (D17, I7), and a `BlobRef` would make them read
  blobs. Cost: a log line of up to ~6.7 MB per image.
- `ModelIdentity`: `{"name","api","base_url","model","context_window","max_tokens","images":bool,"sampling":{…},"file_sha256","verified":bool,"server":{…}|null}`.
  `base_url` is recorded without user name and password (`dfh_provider::without_userinfo`): the log is signed and
  exported, so a secret in it could not be taken out again. The client still sends to the configured URL.
- `model_request.model` is the configured name of the model (`ModelConfig.name`); its identity is in the newest
  `session`, `resume` or `model_change` entry on the branch.

- Stage 5. `compaction`: `tokens_before` is always written; a reader takes an entry without it as 0 (no request
  depends on it). One struct reads the entry for turns and for the next compaction.

## I4. `dfh-sandbox`

```rust
pub const WORKER_ARG: &str = "__worker";
pub fn worker_main(args: &[String]) -> std::process::ExitCode;       // args after WORKER_ARG
pub fn worker_command(exe: &Path) -> std::process::Command;          // exe WORKER_ARG, stdio piped, process_group(0)
pub fn probe_command(exe: &Path) -> std::process::Command;           // prints one Applied as JSON on stdout
                                                                     // (exe __worker probe; stdin: the FsView as JSON, or nothing)

pub const READ_MAX_LINES: usize = 2000;
pub const READ_MAX_BYTES: usize = 50 * 1024;
pub const IMAGE_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const HEXDUMP_DEFAULT: u64 = 512;

pub struct WorkerRequest {
    pub tool: ToolRequest, pub call: CallKind, pub level: LevelRequest,
    pub view: FsView, pub limits: Limits, pub env: BTreeMap<String, String>,
}
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum ToolRequest {
    Read { path: PathBuf, offset: Option<u64>, limit: Option<u64> },
    Write { path: PathBuf, content: String },
    Edit { path: PathBuf, edits: Vec<TextEdit> },                    // TextEdit { old_text, new_text }
    Exec { program: PathBuf, argv: Vec<String> },                    // program absolute (D13); argv[0] as given
    HashTree { roots: Vec<PathBuf> },                                // D18
}
pub enum CallKind { Analysis, Network(NetworkRoute) }
pub struct NetworkRoute { pub proxy_socket: PathBuf, pub port: u16 } // host Unix socket; loopback port inside
pub enum LevelRequest { Auto, Off }
pub struct FsView { pub workdir: PathBuf, pub ro_paths: Vec<PathBuf>, pub tools_dir: PathBuf,
                    pub outputs_dir: Option<PathBuf>, pub system_paths: Vec<PathBuf>, pub tmp_exec: bool,
                    pub masked: Vec<PathBuf> }                   // the harness's own files: config, sessions,
                                                                 // allow.toml; planned `Empty` where a bind shows
                                                                 // them, absent elsewhere
pub struct Limits { pub memory_mb: u64, pub pids: u64, pub timeout_s: u64,
                    pub cgroup: Option<PathBuf> }                 // a call group the worker joins before anything else

pub struct Applied {
    pub level: String,                 // "full" | "degraded" | "off"
    pub userns: bool, pub mountns: bool, pub pidns: bool, pub netns: bool, pub ipcns: bool, pub utsns: bool,
    pub landlock_abi: Option<u8>, pub seccomp: bool, pub cgroup: bool, pub rlimits: bool,
    pub uid: UidMode,                  // Invoking | RootNoCaps | Unchanged
    pub net: NetEnforcement,           // None_ | Namespace | LandlockPort | ProxyEnvOnly
    pub missing: Vec<String>,          // one phrase per layer not applied, for the user: the constants of
}                                      // `dfh_sandbox::missing`, listed below
impl Applied {
    pub fn summary(&self) -> String;                                 // e.g. "full", "degraded: no user namespace"
    pub fn grade(&mut self);                                         // "full" only with every layer and nothing
}                                                                    // missing; "off" stays; called again by whoever
                                                                     // adds a phrase after the worker graded

pub struct WorkerReport {              // the last line of the worker's stderr
    pub applied: Applied, pub exit: Option<i32>, pub signal: Option<i32>, pub timed_out: bool,
    pub duration_ms: u64, pub error: Option<String>,                 // error: the sandbox could not be set up (no
}                                                                    // exit then); also the message of a filter kill
                                                                     // (with the signal) and of a stage that ended
                                                                     // without a report (on its last report)

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BuiltinResult {               // stdout of read / write / edit / hash_tree
    Text { content: String, first_line: u64, lines: u64, next_offset: Option<u64> },   // None at end of file
    Image { mime: String, data: String, bytes: u64 },                // data: base64
    Binary { size: u64, detected: String, offset: u64, hexdump: String },
    Written { bytes: u64, created: bool },
    Edited { replacements: u32 },
    Hashed { files: u64, bytes: u64, errors: u64, mounts: u64, listing: String }, // see the line kinds below
    Error { message: String },
}

// Hashed: one line per entry, sorted by path, the path last (a link: then " -> <target>"):
//   "<sha256>  <size>  <path>"     a regular file; counted in `files` and `bytes`
//   "link  0  <path> -> <target>"  a symbolic link, not followed
//   "special  0  <path>"           any other non-regular file (fifo, socket, device)
//   "mount  0  <path>"             a directory on another st_dev than its root, not entered (a root that is
//                                  a mount point itself is walked); counted in `mounts` (serde default 0)
//                                  unless that directory is walked as a root of its own
//   "error  <errno name>  <path>"  an entry that could not be read (e.g. "error  EACCES  /e/x"), counted in
//                                  `errors` only (serde default 0); the walk goes on
// A path (and a link target) is escaped: `\` as `\\`, each control byte (0x00-0x1f, 0x7f) and each byte that is
// not part of valid UTF-8 as `\xHH` (lowercase hex); other UTF-8 is kept. Roots are taken at their real paths, and
// one that the walk of another reaches (equal to it, or under it with no other device on the way) is dropped, so
// each file is listed once; a root that is a mount point inside another root is walked as a root of its own.

pub fn fixed_path(view: &FsView) -> Vec<PathBuf>;                    // tools dir, then system bin dirs
pub fn resolve_program(argv0: &str, view: &FsView) -> Result<Program, Unresolved>;
pub struct Program { pub path: PathBuf,                              // canonical, as the view shows it: what runs,
                     pub host: PathBuf,                              // is asked about, ruled on and logged (D13);
                     pub in_tools_dir: bool }                        // host: the same file, hashed by the harness
pub enum Unresolved { Missing,                                       // no such name on fixed_path / no file there
                      NotRunnable }                                  // its real path lies in no executable bind of
                                                                     // the view (tools dir, system paths)
pub struct Mount { pub source: MountSource, pub target: PathBuf, pub read_only: bool, pub exec: bool }
pub fn plan_mounts(view: &FsView, call: &CallKind) -> Vec<Mount>;    // the table of spec 5.2, pure; every directory
                                                                     // between a writable bind and a mount inside
                                                                     // it is bound onto itself (a pin: no rename or
                                                                     // rmdir of it inside the call); a mask inside
                                                                     // another mask is not planned

pub mod cgroup {                                                     // cgroup v2 only
    pub struct Delegation;                                           // a writable subtree with memory and pids
    pub fn detect() -> Option<Delegation>;                           // moves the calling process into a leaf group
    impl Delegation { pub fn call_group(&self, name: &str, limits: &Limits) -> Result<CallGroup>; }
    pub struct CallGroup;                                            // path() -> &Path; kill(); removed on drop
}
```

The fixed phrases of `Applied::missing` (`pub mod missing` in `dfh-sandbox`; stage 5 shows them):

| Constant | Phrase |
|---|---|
| `USER_NAMESPACE` | `user namespace` |
| `USER_NAMESPACE_APPARMOR` | `user namespace (AppArmor: sysctl kernel.apparmor_restrict_unprivileged_userns)` |
| `NETWORK_NAMESPACE` | `network namespace` |
| `FRESH_TMP` | `fresh /tmp` |
| `FRESH_PROC` | `fresh /proc` |
| `CREDENTIAL_MASKING` | `credential masking` |
| `HIDDEN_HARNESS_FILES` | `hiding the harness's files inside the view` |
| `RO_INSIDE` | `read-only inputs inside the working directory` |
| `INPUTS_HIDDEN` | `inputs hidden from network calls` |
| `PROCESS_ISOLATION` | `process isolation` |
| `DESTINATION_ADDRESS` | `destination address (Landlock limits the port only)` |
| `INVOKING_UID` | `invoking user id (uid 0 without capabilities instead)` |
| `RESOURCE_LIMITS` | `resource limits` |
| `PROCESS_COUNT_LIMIT` | `process count limit` (no user namespace and no call group: no `RLIMIT_NPROC`) |
| `LANDLOCK` | `landlock` |
| `SECCOMP` | `seccomp` |
| `CGROUP_LIMITS` | `cgroup limits` |

Protocol of one worker process:

- stdin: one `WorkerRequest` as JSON, then end of file.
- stdout: `exec`: the program's stdout and stderr, combined, raw. Others: one `BuiltinResult` as JSON.
- stderr: its last line is one `WorkerReport` as JSON. Earlier lines are diagnostics and may be ignored.
- Processes: a launcher that stays in the host's namespaces (timeout, report, fallback to the degraded level), a
  namespace stage, and an init stage that is PID 1 of the sandbox. Only the launcher is visible to the harness.
- `LevelRequest::Auto` tries the full level on every call and falls back by itself; the harness passes no hint.
- Exit status of the worker: 0 when a report was written; anything else means the worker itself failed.
- A planned mask whose target is missing fails the call at the full level (`SandboxError::MaskTargetMissing`);
  the harness creates its files before the first call, so an earlier call removed it.
- Timeout: at `limits.timeout_s` the worker kills the program's whole tree and reports `timed_out: true`.
- Abort: the harness sends `SIGKILL` to the worker's process group; no report follows.
- Environment of the program: `PATH` from `fixed_path`, `HOME` (a directory on the tmpfs), `LANG=C.UTF-8`,
  `TZ=UTC`, `TERM=dumb`; at the flat and off levels also `TMPDIR`, both `HOME` and `TMPDIR` in the launcher's
  private directory; then `env`; in a network call also `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and their
  lowercase forms, `http://127.0.0.1:<port>`.

- Stage 5. `hash_tree` listing: in every path and link target a `>` that follows ` -` is written `\x3e`, so no path
  or target holds ` ->` and the first ` -> ` of a `link` line separates path and target. A listing without ` ->`
  in a name is byte-identical to before.

## I5. `dfh-provider`

```rust
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text { text: String },
    Thinking { text: String, signature: Option<String>, redacted: Option<String> },   // redacted: a `redacted_thinking` payload
    Image { mime: String, data: String },                            // base64
    ToolCall { id: String, name: String, arguments: serde_json::Value, recovered: bool },
}
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Message {
    User { content: Vec<Block> },
    Assistant { content: Vec<Block>, model: String,               // model: the configured id (`ModelConfig.model`)
                #[serde(default)] served: Option<String>,         // the name the server reported in its reply
                usage: Usage, stop: StopReason, error: Option<String> },
    ToolResult { call_id: String, tool: String, content: Vec<Block>, is_error: bool },
}
pub struct Usage { pub input: u64, pub output: u64, pub cache_read: u64, pub cache_write: u64, pub reported: bool }
pub enum StopReason { Stop, Length, ToolUse, Error, Aborted }       // serde: "stop","length","toolUse","error","aborted"

pub enum Api { Openai, Anthropic }                                   // serde: "openai" | "anthropic"
pub struct ModelConfig { pub name: String, pub api: Api, pub base_url: String, pub model: String,
    pub context_window: u64, pub max_tokens: u64, pub images: bool, pub api_key: Option<String>,
    pub idle_timeout_s: u64, pub proxy: Option<String>, pub sampling: serde_json::Map<String, serde_json::Value> }
pub struct ToolDef { pub name: String, pub description: String, pub parameters: serde_json::Value }
pub struct Request { pub system: String, pub messages: Vec<Message>, pub tools: Vec<ToolDef> }

pub enum StreamEvent { Text(String), Thinking(String), ToolCallStarted { name: String },
                       Retry { attempt: u32, delay_ms: u64, reason: String } }

pub struct Client { /* private */ }
impl Client {
    pub fn new(model: &ModelConfig) -> Result<Client>;
    pub fn body(&self, request: &Request) -> serde_json::Value;      // = request_body(model, request)
    pub async fn send(&self, body: &serde_json::Value, cancel: &CancellationToken,
                      on_event: &mut (dyn FnMut(StreamEvent) + Send)) -> Result<Message>;   // Message::Assistant
    pub async fn server_info(&self) -> Option<serde_json::Value>;   // the model's own element of `GET /models`
}
pub enum ProviderError { Overflow(String), Status { code: u16, body: String }, Connect(String),
                         Protocol(String), Config(String) }

pub fn is_overflow(status: u16, body: &str) -> bool;                // 413, or a 4xx (not 429) with a known overflow message
pub fn is_thinking_binding_error(status: u16, body: &str) -> bool;  // 400 and "`signature` in `thinking` block" (D24)

pub fn request_body(model: &ModelConfig, request: &Request) -> serde_json::Value;   // deterministic, no client needed
pub fn body_bytes(body: &serde_json::Value) -> Vec<u8>;             // the bytes sent and hashed

pub fn repair_json(text: &str) -> std::result::Result<serde_json::Value, String>;
pub fn validate(schema: &serde_json::Value, arguments: serde_json::Value)
    -> std::result::Result<serde_json::Value, String>;               // coerced arguments, or one sentence;
                                                                     // a named argument that is null is absent
pub fn estimate_tokens(text_chars: usize, images: usize) -> u64;     // chars / 3.5 rounded up + 1200 per image
pub fn without_userinfo(url: &str) -> String;                        // user name and password removed, the rest as
                                                                     // given; `ModelConfig`'s Debug shows `base_url`
                                                                     // and `proxy` so, and never the API key

#[cfg(feature = "testkit")]
pub mod testkit { pub struct FakeServer; /* I5 testkit below */ }
```

- `send` returns `Ok` with `stop: Aborted` and the partial content when cancelled. It returns `Err` after the retries
  are used up; the agent turns that into an assistant message with `stop: Error`.
- Retry: three attempts; connection errors, the idle timeout, 408, 429 and 5xx (also as an in-stream error) are
  retried after 2 s, then 4 s, or after `Retry-After` whole seconds (at most 60 s; an HTTP date is ignored). Each
  retry first emits `Retry { attempt, delay_ms, reason }`, `reason` one phrase: "HTTP 503", "connection failed",
  "no data for 30 s", "no answer within 37 s". A stream that ends cleanly (HTTP 200, end of file) before any event
  arrived is a connection failure too: `Connect`, retried, reason "connection failed". Nothing is retried once a
  content event was emitted. An overflow answer (`is_overflow`) is `Overflow`, not retried; a Chat Completions
  in-stream error without a numeric code counts as 400 when its text is an overflow, 429 for a rate limit, else 500.
  The response headers may take
  `idle_timeout_s + ceil(body_len / 32 KiB)` seconds (the body upload happens inside that wait); body reads get
  `idle_timeout_s`. Once the stop reason has arrived, a stream that goes quiet or breaks is complete. A `Connect`
  message names the endpoint URL (no user name or password) and the error's source chain.
- The client follows no redirect, in `send` and in `server_info` (`reqwest::redirect::Policy::none()`): a hop would
  carry the key and the conversation to a host that was not configured. A 3xx answer is `Status`, not retried.
- `Assistant.model` is the configured id, never what the server says: thinking replay (D24) compares it with
  `ModelConfig.model`. `served` is the name the server reports in the reply (the first non-empty `model` of
  a Chat Completions chunk; `message_start.message.model` for Anthropic), `None` when it reports none. It is written
  in the message's canonical JSON (`"served": null` when absent) and read with a default of `None`, since logs
  written before it existed lack the key. No request carries it: `request_body` ignores it.
- Server text kept in an error has every occurrence of the configured API key replaced by `[api key]`, before it is
  cut to its longest length (2000 characters; 200 for a stream event that is not JSON): the body of a non-2xx answer
  (`Status.body`, and `Overflow` made from it), an in-stream error and an event that is not JSON (`Protocol`). So the
  key reaches neither the log nor stderr nor the session through them. An empty or absent key replaces nothing.
- `server_info` returns, of a `GET /models` answer with a `data` array, only the element whose `id` equals
  `ModelConfig.model`, and `None` when the array has none; an answer without a `data` array is returned as it is.
  A failure or a non-2xx answer is `None`.
- A tool call whose arguments cannot be repaired carries `arguments: Value::String(<raw text>)`. `validate` repeats
  at most 200 characters of that text in its error, followed by ` […]` when it cut.
- The `<tool_call>` text-tag fallback (calls recovered from the text of a reply without a structured call,
  `recovered: true`, ids `recovered_1`, …) is Chat Completions only; an Anthropic reply is never searched for tags.
- `testkit::FakeServer::start(script: Vec<Reply>) -> FakeServer` (async); `url() -> String` (base URL);
  `requests() -> Vec<serde_json::Value>` (bodies received, in order, `GET /models` excluded);
  `raw_requests() -> Vec<RecordedRequest { method, path, headers: Vec<(String, String)>, body: Vec<u8> }>` (all requests,
  exact body bytes; `header(name)` is case-insensitive). `start` is `async`. `Reply` variants: `Text(String)`,
  `ToolCalls(Vec<(String, String)>)` (name, raw argument text), `Raw { status: u16, headers, body: String }`,
  `Sse(Vec<String>)` (data payloads verbatim), `Stall` (accept and send nothing), `Slow(Vec<String>, Duration)`. It
  routes strictly: a POST to a path ending `/chat/completions` or `/messages` is served from the script, in the wire
  format the path implies (the first Chat Completions chunk carries `"role":"assistant"`); a GET to a path ending
  `/models` gets `{"data":[{"id":"fake"},{"id":"fake-model"}]}` ("fake" is the model its replies report, "fake-model"
  the one the tests of the crates above configure); anything else is a 404 that consumes nothing from the script.

- Stage 5. Also key-replaced and then cut to 200 characters: an unknown finish reason (Chat Completions: "the
  server ended the reply with `…`"), an unknown `stop_reason` and a refusal's `stop_details.category` (Anthropic).

## I6. `dfh-agent`: policy, permissions, proxy, tool runner (stage 2)

```rust
pub enum Profile { Analysis, Triage }
pub enum NetworkMode { Off, Public, Ask }
pub const BUILTIN_PROGRAMS: [&str; 28];                              // spec section 6, in that order

pub struct Rules { pub always: RuleSet, pub dir: RuleSet }
pub struct RuleSet { pub programs: Vec<String>, pub hosts: Vec<String> }
pub struct AllowFile { /* path, canonical workdir */ }
impl AllowFile {
    pub fn open(path: &Path, workdir: &Path) -> AllowFile;
    pub fn load(&self) -> Result<Rules>;                             // a missing file is empty rules
    pub fn add(&self, scope: Scope, rule: Rule) -> Result<()>;       // atomic, comments and formatting kept
}
pub enum Scope { Directory, Always }
pub enum Rule { Program(String), Host(String) }

pub enum PolicyRequest<'a> {
    Read, Write { inside_workdir: bool }, Edit { inside_workdir: bool },
    Exec { name: &'a str, resolved: &'a Path, in_tools_dir: bool, network: bool },
    Connect { host: &'a str, port: u16, tunnel: bool, private: bool }, // tunnel: CONNECT, which needs 443 or a host:port rule
}
pub enum Decision { Allow { by: &'static str }, Ask, Deny { by: &'static str, reason: String } }
pub fn decide(profile: Profile, mode: NetworkMode, rules: &Rules, request: &PolicyRequest) -> Decision;

pub struct Question { pub id: String, pub kind: QuestionKind, pub call: String, pub subject: String,
                      pub detail: serde_json::Value }
pub enum QuestionKind { Exec, Connect }
pub enum Answer { Once, Directory, Always, Deny { note: Option<String> } }
pub trait Approver: Send + Sync {
    fn ask(&self, question: Question) -> tokio::sync::oneshot::Receiver<Answer>;
    fn can_answer(&self) -> bool { true }                            // false: a denial is `no_approver`
    fn resolved(&self, _id: &str, _answer: &'static str) {}          // after the `approval` entry is written
}
pub struct DenyAll;                                                  // an Approver that answers Deny at once

pub fn is_private(address: std::net::IpAddr) -> bool;

#[serde(tag = "tool", rename_all = "snake_case")]                   // `network` defaults to false
pub enum ToolCall {
    Read { path: String, offset: Option<u64>, limit: Option<u64> },
    Write { path: String, content: String },
    Edit { path: String, edits: Vec<dfh_sandbox::TextEdit> },
    Exec { argv: Vec<String>, network: bool, timeout: Option<u64> },
}
pub struct RunnerConfig { pub exe: PathBuf, pub workdir: PathBuf, pub ro_paths: Vec<PathBuf>,
    pub profile: Profile, pub network: NetworkMode, pub sandbox: SandboxSettings, pub allow_file: PathBuf,
    pub max_stored_output: u64,                                      // MAX_STORED_OUTPUT unless a test lowers it
    pub hidden: Vec<PathBuf>,                                        // config dir, sessions root, seal dir, model and
                                                                     // key files; a missing one is created as a
                                                                     // directory; the session's own dir and
                                                                     // allow_file are hidden without being listed
    pub probed: Option<dfh_sandbox::Applied> }                       // a startup probe the caller already ran (it
                                                                     // wrote `sandbox.available` into the `session`
                                                                     // entry before the runner existed): `new` takes
                                                                     // it as `available` and probes no more (from
                                                                     // `ToolRunner::probe`); `None`: `new` probes
                                                                     // with the session's view
pub struct SandboxSettings { pub level: dfh_sandbox::LevelRequest, pub memory_mb: u64, pub pids: u64,
    pub timeout_s: u64, pub max_timeout_s: u64, pub tmp_exec: bool, pub tools_dir: PathBuf,
    pub system_paths: Vec<PathBuf>, pub env: BTreeMap<String, String> }
pub type SharedSession = std::sync::Arc<std::sync::Mutex<dfh_session::Session>>;

pub struct ToolRunner { /* private */ }
impl ToolRunner {
    pub async fn new(config: RunnerConfig, session: SharedSession, approver: Arc<dyn Approver>) -> Result<ToolRunner>;
    /// The startup probe before a session exists (run-tool, `Agent::start`): the view `new` builds, without the
    /// session's own directory and stored outputs, the harness's files that exist masked; refuses what `new`
    /// refuses and creates the tools directory. Its result goes into the `session` entry and `probed`.
    pub async fn probe(config: &RunnerConfig) -> Result<dfh_sandbox::Applied>;
    pub fn available(&self) -> &dfh_sandbox::Applied;                // from the startup probe
    pub fn expected(&self) -> &dfh_sandbox::Applied;                 // what a call runs under: the probe, or the
                                                                     // `off` report at the level `off`
    pub fn expected_for(level: dfh_sandbox::LevelRequest, available: &dfh_sandbox::Applied) -> dfh_sandbox::Applied;
    /// Called by `run` right after each `tool_call` entry it writes is synced (allowed, denied or not run);
    /// `reject` does not call it. The agent emits `ToolStart` from it.
    pub fn set_call_hook(&mut self, hook: CallHook);
    pub async fn run(&self, call: ToolCall, provider_id: Option<String>, cancel: &CancellationToken,
                     on_output: &mut (dyn FnMut(&[u8]) + Send)) -> Result<ToolOutcome>;
    /// Lists and hashes the `--ro` paths in a worker (`ToolRequest::HashTree`, D18) for the `inputs` entries; not a
    /// tool call (no id, no `tool_call`/`tool_result`, no hook). Refuses (`AgentError::HashInputs`) when the view
    /// check fails; the timeout is `max_timeout_s`; with no `--ro` paths no worker runs and the listing is empty.
    pub async fn hash_inputs(&self, cancel: &CancellationToken) -> Result<InputsHashed>;
    /// Logs a call that does not run (D25) and returns its error result: a `tool_call` entry with `policy` deny,
    /// `by` and `reason` = `message`, `sandbox` null, `network` false and the default limits, then the `tool_result`;
    /// the text is `[t12 error]` and `message`. It does not check the view (nothing is going to run).
    pub async fn reject(&self, tool: &str, arguments: serde_json::Value, provider_id: Option<String>,
                        by: &'static str, message: String) -> Result<ToolOutcome>;
}
pub struct InputsHashed { pub files: u64, pub bytes: u64,
    pub listing: Vec<u8>,                                            // the worker's listing bytes (I4)
    pub errors: u64, pub mounts: u64,                                // `error` lines; `mount` lines not walked (I4)
    pub sandbox_change: Option<(String, String)> }
pub struct CallLogged { pub call: String, pub tool: String, pub arguments: serde_json::Value, pub network: bool }
pub type CallHook = Arc<dyn Fn(&CallLogged) + Send + Sync>;
pub struct ToolOutcome { pub call: String, pub text: String, pub image: Option<(String, String)>,
    pub is_error: bool, pub exit: Option<i32>, pub duration_ms: u64, pub truncated: bool,
    pub sandbox_change: Option<(String, String)> }                   // D11: (expected, applied) summaries when the
                                                                     // layers differ; the caller raises the warning
pub const MAX_STORED_OUTPUT: u64 = 1 << 30;
```

- `ToolOutcome.text` starts with the header line. `exec`: `[t12 exit=0 2.1s]`; a program killed by a signal
  `[t12 signal=9 0.3s]`, a timed-out one `[t12 timeout 600.0s]`; then ` truncated` and ` capped` as they apply. A
  truncated result ends with `[showing the last 2000 of 5000 lines; full output: <blobs>/<sha256>]`. Built-ins:
  `[t12 ok]` or `[t12 error]`; a `read` that stops early ends with `[lines 1-2000; continue with offset=2001]`. A
  denied call: `[t12 denied]`; a call that cannot run (no such program, `reject`, a sandbox that was not set up,
  an `exec` whose worker reports neither exit, signal nor timeout): `[t12 error]`; an aborted one: `[t12 aborted]`.
- `new` canonicalises the working directory, the `--ro` paths and the tools directory (created if absent); a missing
  one is an error naming it. It refuses, in one sentence naming the path, a working directory, `--ro` path, tools
  directory or stored outputs directory that is `/` or lies at or under `/tmp`, `/dev/shm`, `/dev` or `/proc` (the
  sandbox's own mounts would cover it), a working directory at or inside a `--ro` path, and one at or inside a hidden
  path; every refusal comes before `new` creates anything (the tools directory, hidden directories, allow file), so a
  refused start leaves nothing behind. It makes the harness process non-dumpable, runs the probe once with the
  session's view (unless `probed` carries one) and calls `cgroup::detect()` once. A call group that cannot be made
  leaves that call under rlimits, and its `applied.missing` names `cgroup limits` and the report is graded again
  (`Applied::grade`); with a delegation the expected `cgroup` is true, so the difference shows. A kernel without
  `memory.swap.max` (no swap accounting) gets no swap limit and nothing more is recorded.
- `new` creates every hidden directory (0700), the allow file's directory, the allow file and its `.lock` (0600)
  where they are missing (`create_new`; an existing one is never opened for writing), so that each mask has a real
  target, and refuses a hidden path that is or holds the
  working directory. It records device and inode of every `--ro` path, every masked path a path of the view shows,
  and every directory above one of them up to the innermost path of the view that holds it. A call does not run
  (`[t12 error]` naming the path) when one of them has become a link, gone, changed kind or become another file
  (the allow file itself, which every append replaces, only by kind): the full level pins those directories, the
  flat level cannot. The check runs first in `run`, before the policy and any question, so nothing is asked or
  remembered for such a call; its `tool_call` has `policy` deny with `by` `view_changed`. It runs again right
  before the worker starts (after the hash, the question and the `tool_call` entry): a change found then is a
  `[t12 error]` result whose `tool_call` was already written as allowed. `AllowFile::open` keeps
  the allow file's directory open, so a directory swapped in later is never read or written as the user's rules.
- An approver whose `can_answer()` is false makes a denial `no_approver`, for programs and connections alike.
- `exec` resolves its program with `resolve_program`; either `Unresolved` is an `[t12 error]` result (`policy.by`
  `not_found`) with the same sentence, "`<argv0>` is not a program the sandbox can run; …", so that a call cannot
  learn whether a host path exists; nothing is read. The question, the rule remembered for a path or tools-directory
  program, `program.path` and the worker's `program` are the canonical `Program::path`. The hash races the call's
  cancellation: an abort while hashing is `[t12 aborted]` (`policy` deny, `by` `withdrawn`) and stops the hashing.
- The `tool_call` entry's `sandbox` is the probe's `Applied` (`cgroup` set when a subtree is delegated; at the level
  `off`, the `off` report); `null` for a call that does not run. The comparison behind `sandbox_change` ignores
  `net` and `missing`, which depend on the call.
- `run` writes the `tool_call` entry before the worker starts and the `tool_result` entry before it returns.
  A denial still writes both. `Err` is reserved for failures of the harness itself (the log cannot be written).
  Every append (which syncs the log), including the proxy's `net` and the `approval` entries, runs on a blocking
  thread (`spawn_blocking`) and is awaited before what it records is used; the call group is dropped (killed,
  waited for, removed) on a blocking thread as well.
- The proxy is private to `dfh-agent`: one listener per network call on a Unix socket in a private runtime
  directory, removed after the call: a `0700` directory under `$XDG_RUNTIME_DIR`, else the temporary directory,
  whichever lies outside the working and tools directories. The loopback port is one free on the host's loopback.

## I7. `dfh-agent`: the agent (stages 3 and 4)

```rust
pub const CONTEXT_BUILDER_VERSION: u32 = 1;
pub fn tool_defs(profile: Profile) -> Vec<dfh_provider::ToolDef>;
pub fn system_prompt(env: &PromptEnv, context_file: Option<&str>) -> String;   // context file after a blank line;
                                                                     // `<tools>` lists only the profile's tools
pub struct PromptEnv { pub workdir: PathBuf, pub ro_paths: Vec<PathBuf>, pub tools_dir: PathBuf,
                       pub sandbox: String,                                // Applied::summary() of the probe
                       pub network: NetworkMode, pub profile: Profile }
pub fn parse_tool_call(name: &str, arguments: serde_json::Value, profile: Profile)
    -> std::result::Result<ToolCall, (&'static str, String)>;       // validated and coerced, or (policy.by, message):
                                                                     // "unknown_tool" or "invalid"
pub struct BuildOptions<'a> { pub system_prompt: &'a str, pub profile: Profile, pub model: &'a ModelConfig,
                              pub replay_thinking: bool }
pub fn build_request(branch: &[&Entry], options: &BuildOptions) -> dfh_provider::Request;   // branch: root first
pub fn context_tokens(branch: &[&Entry]) -> u64;                     // last reported usage + estimate of the rest
pub struct Rebuilder;                                                // impl dfh_session::RequestRebuilder; turn and
                                                                     // compaction requests

// compaction.rs (stage 4)
pub struct Budget { pub window: u64, pub reserve: u64, pub keep_recent: u64 }
pub fn budget(context_window: u64) -> Budget;                        // reserve min(16384, window/4); keep min(20000, 30 %)
pub fn needs_compaction(tokens: u64, budget: &Budget) -> bool;       // tokens > window - reserve
pub fn cut_point(branch: &[&Entry], budget: &Budget) -> Option<usize>;   // index of the first entry kept: a `message`
pub fn summary_request(to_summarise: &[&Entry], previous_summary: Option<&str>) -> dfh_provider::Request;
pub const SUMMARY_SYSTEM: &str; pub const SUMMARY_INSTRUCTION: &str; // part of builder version 1

pub struct AgentConfig { pub runner: RunnerConfig, pub models: BTreeMap<String, ModelConfig>, pub model: String,
    pub model_files: BTreeMap<String, PathBuf>, pub context_file: Option<String>, pub seal_on_idle: bool,
    pub gpg_key: Option<String>, pub gpg_without_pinentry: bool, // the interface without DISPLAY/WAYLAND_DISPLAY
    pub seal_dir: Option<PathBuf>, pub hash_inputs: bool,
    pub cancel_start: CancellationToken,                             // cancels the start hash only
    pub interactive_approvals: bool, pub harness_version: String }

pub struct Agent;
impl Agent {
    /// Creates or attaches the session, writes `session` or `resume`, starts the actor. Probes once with
    /// `ToolRunner::probe` before the entry exists (as `run-tool` does) and passes the result on as
    /// `RunnerConfig.probed`.
    pub async fn start(config: AgentConfig, session: SessionSource)
        -> Result<(AgentHandle, tokio::sync::mpsc::UnboundedReceiver<Event>)>;
}
pub enum SessionSource { New { sessions_root: PathBuf }, Attach { dir: PathBuf } }

#[derive(Clone)] pub struct AgentHandle { /* command sender */ }
impl AgentHandle {
    pub fn prompt(&self, text: String, images: Vec<(String, String)>) -> Result<()>;   // starts a run; a follow-up if busy
    pub fn steer(&self, text: String) -> Result<()>;                         // Err only once the agent has stopped
    pub fn follow_up(&self, text: String) -> Result<()>;
    pub fn abort(&self) -> Result<()>;
    pub fn answer(&self, approval_id: String, answer: Answer);
    pub async fn state(&self) -> Result<State>;                              // Err(Stopped) once the agent stopped
    pub async fn messages(&self) -> Result<Vec<(String, dfh_provider::Message)>>;   // `message` entries on the branch
    pub async fn replay(&self) -> Result<Vec<Event>>;                        // the branch as events, see below
    pub async fn compact(&self) -> Result<()>;                               // Busy | NothingToCompact | Compaction(why)
    pub async fn set_model(&self, name: String) -> Result<()>;               // Busy | NoSuchModel | ModelChangeAborted
    pub async fn tree(&self) -> Result<Vec<TreeNode>>;
    pub async fn branch(&self, entry_id: String) -> Result<()>;              // Busy | UnknownEntry
    pub async fn label(&self, entry_id: String, label: Option<String>) -> Result<()>;   // UnknownEntry
    pub async fn seal(&self) -> Result<Option<dfh_session::SealOutcome>>;
    pub async fn shutdown(self) -> Result<()>;                               // close entry, close seal
}
pub struct State { pub session_id: String, pub session_dir: PathBuf, pub model: String, pub busy: bool,
    pub context_tokens: u64, pub context_window: u64, pub sandbox: String,
    pub layers: dfh_sandbox::Applied,                       // ToolRunner::expected(); `sandbox` is its summary
    pub network: NetworkMode,
    pub profile: Profile, pub steering: usize, pub follow_ups: usize, pub sealed_size: u64, pub tree_size: u64,
    pub seal_signed: Option<bool> }
pub struct TreeNode { pub id: String, pub parent: Option<String>, pub ty: EntryType, pub summary: String,
    pub label: Option<String>, pub on_branch: bool }

#[derive(Serialize)] #[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    RunStart, RunEnd { outcome: RunOutcome },                // RunOutcome: Done | Error | Aborted | Length
    TurnStart, TurnEnd,
    MessageStart { role: String },
    MessageDelta { kind: DeltaKind, text: String },          // DeltaKind: Text | Thinking
    MessageEnd { entry: String, message: dfh_provider::Message },
    ToolStart { call: String, tool: String, arguments: serde_json::Value, network: bool },
    ToolOutput { call: String, text: String },
    ToolEnd { call: String, is_error: bool, exit: Option<i32>, duration_ms: u64, truncated: bool, text: String },
    Queue { steering: usize, follow_ups: usize },
    ApprovalRequest { question: Question }, ApprovalResolved { id: String, answer: String },
    CompactionStart,
    CompactionEnd { entry: Option<String>, tokens_before: u64, tokens_after: u64, error: Option<String> },
    Retry { attempt: u32, delay_ms: u64, reason: String },
    Sealed { tree_size: u64, signed: bool, file: String },
    ModelChanged { model: String },
    Warning { message: String },
}
```

- `build_request` (builder version 1): a tool call without a `tool_result` on the branch gets the result
  "Aborted before this call ran." (`is_error`); a call id repeated within one assistant message is sent as `<id>~<n>` for its n-th use, or with the next higher
  number whose name no call of the message has (a model may itself name a call `c1~2`): `<id>~2`,
  `<id>~3` … in the call and its result (the log keeps the model's id); for a model without image input an image
  becomes `[<mime>, <n> bytes: this model does not accept images]`, a line of the tool result's text or a Text
  block of a user message; after a compaction the context starts with "Summary of the earlier conversation:\n" and
  the summary.
- Every event is emitted after the log entry it reports is durable.
- `MessageStart` comes once per turn, after
  its first `model_request`. `ToolStart` comes from the runner's call hook (I6) once the `tool_call` entry is
  synced, so after any `ApprovalRequest`/`ApprovalResolved` of the call; a rejected call gets `ToolStart` and
  `ToolEnd` after `reject` returns. `ApprovalResolved` comes from `Approver::resolved`, after the `approval` entry.
  The prompt's and `State`'s `sandbox` is the summary of what calls run under (`ToolRunner::expected_for`/`expected`:
  `off` at the level `off`). Shutdown, or the last handle dropped, ends a running run (cancelled), then appends
  `close` and seals.
- Stage 4. `State` and `TreeNode` are `Serialize` (`TreeNode.ty` as `"type"`). One thing runs at a time: a run, or a
  `compact` or `set_model` asked for outside one (`State.busy`); `branch`, `compact` and `set_model` are refused
  meanwhile with `AgentError::Busy` ("Wait for the run to finish or abort it first."). Errors: `UnknownEntry` ("No
  entry of this session has the id `x`."), `NoSuchModel` ("No model named `x`. The models are: a, b."),
  `NothingToCompact` ("Nothing to compact yet."), `Compaction` ("The conversation could not be compacted: why."),
  `ModelChangeAborted` ("The model change was aborted."): `abort` ends a `set_model` that hashes
  `models.<name>.file` or waits for `/models`, and no `model_change` entry is written.
- Stage 5. The actor never waits for the log or for gpg: `state`, `messages`, `tree`, `seal` and `label` are
  answered beside whatever runs (also during a run; seals one at a time), and `branch` is, like `compact` and
  `set_model`, the one thing that runs (`State.busy` meanwhile). Answers can therefore arrive in another order
  than the commands were sent. `shutdown` waits for all of them before `close`.
- A user message is reported too: `MessageEnd` with the `message` entry's id once it is written (no
  `MessageStart`). The prompt that starts a run follows that run's `RunStart`; a steering message or follow-up
  comes where it enters the conversation.
- `replay`: the current branch, root first, as the events that reported it: `MessageEnd` per `message`,
  `ToolStart` per `tool_call`, `ToolEnd` per `tool_result`, and a successful `CompactionEnd` per `compaction`
  (`tokens_after` is the context right after it). An interface rebuilds its transcript from it after a resume or
  a branch.
- `branch` writes no entry of its own (only the `model_change` of stage 4 where the basis differs): the new leaf
  is durable with the next append. After a kill before that, a resume continues on the old leaf; nothing but the
  position is lost.
- Queues: a message that arrives while nothing runs starts a run at once and emits no `Queue` event; otherwise it
  is queued (`Queue` after every change, emitted in the order of the changes). After the tool calls of a message
  every queued steering message is appended as a user `message`; when the run would end `Done`, one follow-up is.
  A run that ends otherwise leaves the queues, and what is queued starts the next run. `abort` cancels the run's
  token and empties both queues; while idle it does nothing. A question open at an abort ends as `[t1 denied]` with
  `policy.by` `withdrawn` (I6), a running call as `[t1 aborted]`.
- Compaction: before each request of a turn, when `context_tokens` exceeds the budget, and once after an
  `Overflow` answer. Every `CompactionStart` is followed by one `CompactionEnd`: on success with the `compaction`
  entry's id and `error` null; on failure with `entry` null, `tokens_after` equal to `tokens_before` and `error`
  the reason as the end of a sentence ("the model returned no summary", "it was aborted", the client's error). A
  compaction that fails also gives a `Warning` (inside a run, unless the run was aborted) or the error of `compact`.
  An abort during a compaction ends the run `Aborted`: before a request was sent, no assistant message and no turn
  `model_request` are logged; after an overflow answer, the assistant message has `stop: aborted`. The log gets `model_request{purpose "compaction"}` before the summary
  is asked for and `compaction` only when one came back. An overflow that stays is logged as an assistant
  `message` with `stop: error`: "The conversation does not fit the context window even after compaction.", or
  "… of model `x`, and there is nothing older to summarise; branch to an earlier entry or use a model with a larger window: <server text>", or "…, and it could not be compacted:
  <why>". `compact` outside a run seals afterwards when the session seals on idle.
- `tree`: one node per entry in log order; `summary` is at most 80 characters on one line: a message's first text
  block, else `→ <tool> <argv joined or path>`; a `tool_result`'s header line; `compaction: <summary>`; else the
  type's name. The newest `label` entry of a target wins; `label: null` removes it.
- D24 addition: after one thinking-binding 400 the rest of the run replays no thinking.
- A run ends with exactly one `RunEnd`. `RunOutcome` maps to print mode's exit code: `Done` 0, the others 1.
- With `interactive_approvals: false` the agent uses `DenyAll` and emits no `ApprovalRequest`.
- With `hash_inputs` the start (after `session`, before any prompt) and the close each write an `inputs` entry
  (I3), also when the hash did not complete. `Warning` events, after the entry: a hash that did not complete (its
  `error`), entries that could not be read, mount points below an input that were not entered ("N mount points
  under the read-only inputs were not entered at the <phase>, so nothing below them is hashed; pass each as its own
  --ro path."), a listing that changed since the start, and a sandbox other than the probe's. `cancel_start`
  cancels the start hash (the worker is killed): its entry's `error` is "The read-only inputs could not be hashed:
  it was cancelled.", `start` still returns the agent, and the close is not hashed.

- Stage 5. The output of a call reaches the modes in `ToolOutput` events of at most 8192 bytes of text each, cut
  between characters; a rest smaller than that is sent every 50 ms and before `ToolEnd`. The texts of a call's
  `ToolOutput` events concatenate to exactly its output (lossy UTF-8). The branch is parsed once per turn, on a
  blocking thread, and its token count is kept per leaf.

## I8. Binary

```rust
// config.rs (stage 1): the whole file of spec section 4, with its defaults
pub struct Config { pub default_model: String, pub models: BTreeMap<String, ModelSection>,
    pub sandbox: SandboxSection, pub network: NetworkSection, pub log: LogSection }
pub fn load(config_dir: &Path, env: &BTreeMap<String, String>) -> Result<Config>;
```

- `load` reads `<config_dir>/config.toml` (absent: defaults, with no models), applies `DFIR_HARNESS__SECTION__KEY`
  overrides (`__` separates path parts, case-insensitive), then resolves every `*_file` key that holds a secret
  (`api_key_file`). Later stages convert sections into `RunnerConfig`, `ModelConfig` and `AgentConfig`.
- `Config::runner_config(&self, flags: &RunFlags, exe: PathBuf, workdir: PathBuf) -> RunnerConfig` (stage 2):
  `RunFlags` is `--ro`, `--profile`, `--network`, `--sandbox`, shared by the agent and `run-tool`, and overrides the
  file; `hidden` is the config directory, the sessions root (not the data directory, which holds the default tools
  directory), and the `log.seal_dir`, each `models.*.file` and each `models.*.api_key_file` that exists (a missing
  one is left out: the runner would create it as a directory, and a missing seal folder is usually an unmounted drive,
  which stage 1 never creates either); `allow_file` is `<config dir>/allow.toml`. `load` records both directories on the `Config`.
- `run-tool`: one `ToolCall` as JSON on stdin; stderr `session: <dir>`, then `sandbox: <summary>` (`sandbox: off`
  and a sentence at the level `off`); below the full level a warning names the session and config directories a call
  can reach: those inside the working directory or an input, or all of them when neither Landlock nor a mount
  namespace confines the call (the level `off` included) (R40); the result text on stdout; exit 1 when the result
  is an error. The result is printed before a failure to close or seal the session is reported, as one sentence on
  stderr with exit 1. Questions go to `/dev/tty` when it opens, else `DenyAll`. The `session` entry has `model`,
  `system_prompt` and `builder` null (I3). run-tool probes once, with `ToolRunner::probe`, and passes the result as `RunnerConfig.probed`.
- `RunFlags` given before a subcommand name still select it: `dfir-harness --sandbox off run-tool` runs run-tool
  with them (a flag after `run-tool` wins, `--ro` paths add up). Any other argument of the agent before a
  subcommand, or run flags before one other than `run-tool`, is a usage error (exit 2); a word that is not a
  subcommand stays the prompt.
- Every command writes stdout through one helper (`commands::print`): a closed pipe (`verify … | head -1`) ends
  the command quietly, with exit 0 for `export` and `seal`, the verification's own code for `verify` (1 on a
  failure: the exit code is the verdict, whoever reads the report) and run-tool's own code; any other write error is
  one sentence on stderr, exit 1.
- `verify SESSION [--verbose] [--seal-dir DIR | --no-seal-dir]`: the seal copies are checked in `DIR`, else in
  `log.seal_dir`; `--no-seal-dir` skips the copy check (a colleague's session). `export` prints
  `ExportOutcome.warnings` on stderr. `seal --sign-unsigned` with nothing to sign prints `No unsigned seals.`.
- `load` refuses a relative `log.seal_dir`, `sandbox.tools_dir`, `models.*.file` or `models.*.api_key_file` after
  `~` expansion, naming the key; empty means unset.
- `main` order (hard constraint, spec section 3): if `argv[1] == dfh_sandbox::WORKER_ARG`, call
  `dfh_sandbox::worker_main` and exit, before anything creates a thread. Otherwise parse the CLI, load the config,
  build a `tokio` runtime, run the mode.
- JSON mode prints `{"type":"session","id","dir","model","sandbox","network","profile"}` first, then one `Event` per
  line, up to and including the run's `RunEnd`.
- Print and JSON mode (stage 3, `modes/`): `setup::agent_config(&Config, &AgentArgs, exe, workdir) -> Result<AgentConfig>`
  makes every refusal before a session exists, each one sentence with exit 1: no model ("config.toml names no model;
  add a [models.<name>] table and default_model."), an unknown `--model` ("No model named `X`. The models are: a,
  b."), a `default_model` naming no table ("config.toml: default_model names `X`, which is no [models.*] table. The
  models are: a, b."), a context file or `--ro` path that cannot be read; an unreadable `models.<name>.api_key_file`
  is refused by `load`, naming that key. The prompt is the argument, else stdin when it is not a terminal; an empty one
  is "No prompt given." (exit 2, `CliError::Usage`). The context file is `--context FILE`, else `<config dir>/AGENTS.md`
  when it exists. stderr: `session: <dir>`, `sandbox: <summary>`, then run-tool's R40 warning from the same helper
  (`commands::exposure_warning(State.layers, …)`, the session and config directories), and `warning: <message>` per
  `Warning` event. Print mode writes the text blocks of the last assistant `MessageEnd`, joined by newlines, plus a
  newline, for `Done` and `Length` (stdout stays empty for `Error` and `Aborted`); for any outcome but `Done` one
  sentence on stderr, whatever became of the stdout write, and exit 1 (`Error`: "The request to model `<name>` at
  <base_url> failed: <error>.", without " at <base_url>" when the error text names the URL already; the URL without
  user name and password). SIGINT or SIGTERM:
  `shutdown` (close and seal), exit 130; a signal that arrives during `Agent::start` cancels its input hash
  (`AgentConfig.cancel_start`) and is seen before the prompt is sent, so the session gets none. With `--hash-inputs`
  (or `log.hash_inputs`) and `--ro` paths, `inputs: hashing the read-only inputs` is printed on stderr before the
  start. Any signal while `shutdown` is closing exits 130 at once with "A signal arrived while the
  session <dir> was closing, so it is not closed; the next attach recovers it." A closed stdout in JSON mode shuts the
  agent down quietly, exit 1. Without `-p` or `--mode`: "The terminal interface arrives in stage 5; use -p or --mode
  json or --mode rpc until then." (exit 2).
- Stage 4. `-c` continues the newest session of the working directory (none: "No earlier session here; starting a
  new one." on stderr and a new session); `-r ID` resumes the session `resolve_session` finds; `-r` alone prints the
  `sessions` listing and exits 1 with "Pass a session id to -r.". A session whose first entry records another
  `workdir` is refused ("The session belongs to <dir>; start dfir-harness there."), one held by another process
  with "The session is open in another process."; both before anything is appended. `--ro`, `--profile`,
  `--network`, `--sandbox` and `--model` on a resume are the new process's and go into the `resume` entry.
- `sessions`: a header row, then per session of this directory, newest first: the first 8 characters of the id,
  created (local time, `YYYY-MM-DD HH:MM`), entries, the first prompt (one line, at most 60 characters); "No
  sessions for this directory." when there is none.
- `term::line` / `term::block`: text from a log, a model or a server is written to the terminal with every control
  character (C0, DEL, C1) as `\xHH` (`line` also `\n`, `\t`, `\r`): the `sessions` listing, `warning:` lines and
  print mode's sentence on stderr. Stage 5 uses `block` for model text.
- `--mode rpc` (I9): `interactive_approvals` on; no prompt argument ("RPC mode takes its prompts as commands on
  stdin, not as an argument.", exit 2); stderr as in the other modes except that `Warning` events are not repeated
  there. End of stdin: `abort`, then close and seal, exit 0. A signal: 130. A closed stdout: 1.

- Stage 5, the terminal interface (`tui/`, `modes/tui.rs`): the mode without `-p` or `--mode`. Without a terminal
  on stdin and stdout: "No terminal: use -p or --mode json|rpc." (exit 1). A prompt argument is sent as the first
  message. `-r` without an id shows the resume picker of the directory's sessions before any session is made and
  opens the one chosen; Esc opens a new session, Ctrl+C quits; without earlier sessions a new one starts with a
  notice. Every refusal of the configuration and of the start comes while the terminal is still the shell's; after
  the interface, stderr gets `session: <dir>` when a session was open; a signal (INT, TERM, HUP, QUIT) closes and
  seals, exit 130. While the interface is up, diagnostics go
  to `DFIR_HARNESS_LOG_FILE` or nowhere. `NO_COLOR` (not empty) removes every colour.
  - `App` is a state machine: `on_event(Event, Instant)`, `on_key(KeyEvent, Instant) -> Vec<Action>`,
    `on_paste`, `on_tick`, `render(&mut Frame)`; `load(Vec<Event>)` takes `AgentHandle::replay`. `Action`:
    `Prompt | Steer | FollowUp | Abort | Answer | Compact | Seal | SetModel | Branch | Resume | NewSession |
    OpenTree | OpenResume | Quit`. The loop (`tui::run`) draws at most once per 16 ms through `trait Screen`.
  - Text from a model, a tool or a log is drawn with C0 controls as control pictures, DEL as `␡`, C1 and the
    bidi and zero-width format characters as U+FFFD; a tab is four spaces; on one-line rows a newline is `␊`.
  - The output shown under a finished call is the result text the model was given (bounded, the same after a
    resume); while it runs, what has streamed so far.
  - A question takes no key in its first 500 ms; `o d a n e`, Esc denies, Ctrl+C aborts the run.
  - `/resume` and `/new` start the other session beside the loop (`start: Fn(SessionSource, CancellationToken)`),
    which goes on drawing; meanwhile only `/quit`, answers and Esc/Ctrl+C are taken, and Esc cancels the token (an
    input hash ends) and closes the other session once it has started. Once it runs, the one left is closed and
    sealed beside the loop; the loop does not end before every such close has. Esc and Ctrl+C also abort a
    `/model` change that waits.
- Stage 5, other modes. `--mode rpc -r` without an id: "In RPC mode -r needs a session id; `dfir-harness sessions`
  lists them." (exit 2, stdout empty). A resume that is refused because the session is open elsewhere is refused
  before the probe and before the model server is asked (the lock is tried and released in `source`); stderr then
  holds that one sentence only. `load` refuses a sampling value that is not finite: "config.toml:
  models.<name>.sampling.<key> is nan, which no request can carry; set a finite number.". run-tool on a terminal:
  lines typed before a question is shown are discarded; a question whose asker stopped waiting prints "This
  question is no longer open." and frees the terminal; exec questions have no timeout (only connections do).

## I9. RPC (stage 4)

One JSON object per line. Commands on stdin: `{"id":"…","type":"<command>", …}`. Responses on stdout:
`{"type":"response","id":"…","command":"<command>","success":true,"data":…}` or `"success":false,"error":"…"`.
Events as in I7, on the same stream, in the order they occur.

| Command | Fields | `data` |
|---|---|---|
| `prompt` | `message`, `images?: [{mime,data}]` | `null`; the run's events follow |
| `steer`, `follow_up` | `message` | `null` |
| `abort` | | `null` |
| `get_state` | | `State` |
| `get_messages` | | `[{"entry","message"}]` |
| `set_model` | `model` | `null` |
| `compact` | | `null` |
| `get_tree` | | `[TreeNode]` |
| `branch` | `entry` | `null` |
| `label` | `entry`, `label`: text or `null` | `null` |
| `seal` | | `SealOutcome` or `null` |
| `approval_response` | `approval`, `answer`: `once`\|`directory`\|`always`\|`deny`, `note?` | `null` |

In RPC mode approvals are interactive: `approval_request` events are answered with `approval_response`.

- `id` is echoed as given (`null` when absent). A line that is not a JSON object, or has no `type`, gets a response
  with `command: null` ("The line is not a JSON object: …." / "A command needs `type`."); an empty line is skipped.
  Other errors: "Unknown command `x`.", "`<command>` needs `<field>`.", "`answer` must be one of: once, directory,
  always, deny.", "`note` goes with the answer `deny` only.", "No question with the id `a9` is open." (only ids
  shown in an `approval_request` and not yet resolved are accepted), and the agent's own sentences.
- `prompt`, `steer`, `follow_up`, `abort` and `approval_response` are answered at once, before any event they
  cause. The others are answered when the agent has answered, possibly after later commands' responses; match by
  `id`. Every line on stdout is one JSON object, written whole.
- At the end of stdin the commands already read are answered before the agent is shut down.
- The request for a summary clips each tool result's body to its first 2000 characters and names the result id.
- Print mode escapes the answer with `term::block` when stdout is a terminal; a pipe gets it as it is.
- `seal` data: `{"file","tree_size","root_hash","signed","copy","warning"}`.
- Stage 5. A line that is not UTF-8: "The line is not a JSON object: it is not UTF-8." (`command: null`), and the
  server goes on. `prompt`, `steer` and `follow_up` refuse a `message` that is empty or only whitespace: "`<command>`
  needs a non-empty `message`.". `prompt` answers with the agent's sentence when the agent has stopped. A user
  message is an event too (`message_end` with `role: user`, I7), and `compaction_end` has `entry` and `error`.
