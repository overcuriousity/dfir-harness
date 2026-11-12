# Stage 2: Sandbox and Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every tool call runs in a worker process under the strongest sandbox the kernel offers, decided by a pure
policy function, with network calls routed through a filtering proxy; `dfir-harness run-tool` runs one call
end to end without a model.

**Architecture:** `dfh-sandbox` is the worker: a launcher, a namespace stage and an init stage, all the same
binary started again from `/proc/self/exe`. It builds the filesystem view, applies Landlock, seccomp and limits,
and runs a built-in tool or a program. `dfh-agent` gains the policy function, `allow.toml`, the proxy and the
`ToolRunner` that logs each call to the session.

**Tech Stack:** `nix` 0.31, `landlock` 0.4, `seccompiler` 0.5, `libc` (constants only), `tokio`, `httparse`,
`toml_edit`; `python3` at test time for the system-call tests.

**Spec:** `docs/superpowers/specs/2026-11-12-dfir-harness-design.md` (sections 2, 3, 5, 6, 7, 13, 15).
**Interfaces:** `docs/superpowers/plans/2026-11-12-interfaces.md`, sections I0, I2, I3 (`tool_call`, `tool_result`,
`approval`, `net`), I4, I6, I8.

## Global Constraints

- No `unsafe` anywhere, including tests. A system call the safe crates do not offer is a reason to stop and take
  the fallback written in the task, not to add `unsafe`.
- `clippy::unwrap_used` and `expect_used` denied outside tests; one `thiserror` type per crate.
- `auto` never refuses to run: a layer that cannot be applied is recorded in `Applied.missing` and the call goes on.
- Tests start real workers and assert each boundary from inside. A test whose kernel feature is missing prints
  `SKIPPED <test name>: <feature>` on stderr and returns.
- The worker opens no network socket except the loopback relay of a network call. The proxy is the only code in
  `dfh-agent` that connects out.
- Tool processes get a clean environment: `PATH`, `HOME`, `LANG=C.UTF-8`, `TZ=UTC`, `TERM=dumb`, then `[sandbox.env]`.
- Defaults from the spec: memory 4096 MB, 256 processes, timeout 600 s, at most 3600 s; `read` 2000 lines or 50 KB;
  images up to 5 MB; hexdump 512 bytes; a proxy question times out after 60 s as a denial.
- Commit after every task.

## Reference sources

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/openai/codex /tmp/ref/codex
git -C /tmp/ref/codex sparse-checkout set codex-rs/linux-sandbox
```

`codex-rs/linux-sandbox/src/seccomp.rs` for the rule-building pattern with `seccompiler`; `proxy_routing.rs` for
the loopback-to-Unix-socket relay. Read, do not copy: Codex wraps bubblewrap and uses `unsafe`.

## Proof results

Tasks 2 to 4 fill this table in and commit the plan with `git add -f`. Later tasks read it.

| Risk | Route taken (intended or fallback) | Evidence |
|---|---|---|
| Namespace sequence without `unsafe` | intended: launcher, `unshare(USER\|NS\|PID\|NET\|IPC\|UTS)` + id maps, init as PID 1, private `/`, tmpfs on `/tmp` and `pivot_root` into it at once (old root at `/.old`), then the planned tree: each bind source opened on the host before the pivot and bound from `/.old/<canonical source>` through `/proc/self/fd`, symlinked system paths (`/bin`, `/lib`, `/lib64`) bound as directories of their target, a link anywhere in a source or target path refused; `/.old` detached, root read-only, nested `unshare(USER)`; all through `nix` and `caps`, no `unsafe` (built in task 5; task 2 built the tree before the pivot) | kernel 6.18.44, run as root here; also passed by hand as uid 65534 (`setpriv --reuid 65534`); `tests/proof.rs`: `a_program_runs_as_the_invoking_user_inside_a_fresh_root`, `the_program_is_pid_2_under_an_init_that_is_pid_1` |
| Invoking uid inside the sandbox | intended: nested user namespace maps `<uid> 0 1`; init then clears the bounding, ambient, inheritable, effective and permitted sets (`caps`) in every case, since uid 0 keeps its capabilities across exec | kernel 6.18.44, root here (uid=0 printed), uid=65534 by hand; `the_program_runs_with_no_capabilities_and_an_empty_bounding_set` (`CapEff` and `CapBnd` all zero; without the drop both read `000001ffffffffff`) |
| Fresh `/proc` | intended: `mount("proc")` in the new PID namespace, `nosuid,nodev,noexec`; no `EPERM` | kernel 6.18.44, root here; `the_program_is_pid_2_under_an_init_that_is_pid_1` (`Pid: 2`, `PPid: 1` read from the fresh `/proc`) |
| Loopback up | intended: init, still uid 0 in the first namespaces, sends one hand-built 32-byte `RTM_NEWLINK` (`IFF_UP` on index 1) over a `NETLINK_ROUTE` socket (`nix` `socket`/`send`/`recv`) and checks the `NLMSG_ERROR` reply is 0; no `ip`, no `unsafe` | kernel 6.18.44, root here; `tests/proof.rs`: `loopback_is_up_inside_the_network_namespace` (python3 binds 127.0.0.1, connects to itself, receives `x`; fails with `loopback_up` disabled), `the_network_namespace_has_no_other_interface` (only `lo`); unit tests in `worker/netlink.rs` |
| cgroup v2 delegation | intended: `detect` reads the single `0::<path>` line, requires a writable directory listing `memory` and `pids`, moves the own process into `<dir>/harness`, enables `+memory +pids`; call groups `call-<name>` with `memory.max`, `memory.swap.max` 0, `pids.max`; `cgroup.kill`, then `rmdir` with retries on drop. In CI the cgroup test binary runs alone under `systemd-run --user --scope -p Delegate=yes` (not via `cargo test`: cargo would stay in the scope as a member process, and a cgroup with members cannot enable controllers for children); limits are enforced, no rlimit fallback needed | CI run 43241236844 (https://github.com/overcuriousity/dfir-harness/actions/runs/43241236844), job `sandbox`, step "With a delegated cgroup": `Running as unit: run-p3028-i1576.scope`, all four cgroup tests ran (no `SKIPPED ...: delegated cgroup v2`), `a_process_in_the_group_that_allocates_past_the_limit_is_killed` (256 MiB under a 64 MiB limit, signal 9), `killing_the_group_kills_every_process_in_it`, `the_group_directory_is_removed_when_the_call_ends`; `without_a_delegated_subtree_detection_returns_none` skipped by name there and ran elsewhere (cgroup v1 here, the runner's root-owned service cgroup in the other steps) |
| Unprivileged path on a stock runner | intended, once AppArmor allows it: as the runner starts, `kernel.apparmor_restrict_unprivileged_userns` stops the probe and every proof test skips (the degraded level of task 7 is the route there); with the sysctl at 0 the namespace sequence runs as uid `runner` unchanged | CI run 43241236844, job `sandbox`: step "As the runner starts" printed `SKIPPED <test>: user namespaces` for all five `tests/proof.rs` tests; step "Unprivileged, user namespaces allowed" printed `kernel.apparmor_restrict_unprivileged_userns = 0`, then all five proof tests passed with no SKIPPED line (`test result: ok. 5 passed`) |

## Review Focus

- A `--ro` path with file systems mounted below it (an evidence image mounted under the path): every one of them is
  read-only inside the sandbox, not only the top. (Task 5)
- A 32-bit program on x86_64 is killed by the system-call filter: the result says "killed by the system-call filter;
  32-bit programs are not supported", not a bare signal number. (Task 6)
- Degraded level with a `--ro` path inside the working directory: Landlock cannot protect it. The startup probe
  lists it in `missing` and the harness prints it. (Task 7)
- A program writes binary or endless output: the stored output stops at 1 GiB, the program is not killed for it,
  the result says `capped`, and the text handed back is valid UTF-8. (Task 14)
- Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor: the worker falls back to the degraded level
  on its own and names the sysctl in `missing`. (Tasks 4 and 7)
- An approval is pending when the run is cancelled: the question is withdrawn, the call is logged as denied with
  `by: "withdrawn"`, nothing hangs. (Task 14)

---

### Task 1: Check the interfaces against stage 1

**Files:**
- Modify: `docs/superpowers/plans/2026-11-12-interfaces.md`, this plan

- [ ] **Step 1: Compare**

For each item of I2 that this plan uses (`Session::{create, append, put_blob, blob_writer, blobs_dir, entries}`,
`EntryType`, `BlobRef`, `testkit::skip`) and I8 (`Config`, the order of `main`), open the code and compare the
name, parameters and return type.

Run: `cargo doc -p dfh-session --no-deps 2>&1 | tail -1 && cargo test --workspace 2>&1 | tail -3`
Expected: docs build; tests green.

- [ ] **Step 2: Correct**

Where the code differs, edit the interface file to match the code, then search this plan for the old name and
correct every use. If nothing differs, write "checked against <commit>, no changes" under I2's heading.

- [ ] **Step 3: Commit**

```bash
git add -f docs/superpowers/plans && git commit -m "docs: interfaces checked against stage 1"
```

---

### Task 2: Proof: the namespace sequence without `unsafe`

**Files:**
- Create: `crates/dfh-sandbox/src/error.rs`, `crates/dfh-sandbox/src/worker/{mod,launcher,namespaces,init}.rs`,
  `crates/dfh-sandbox/src/bin/dfh-worker.rs`
- Test: `crates/dfh-sandbox/tests/proof.rs`, `crates/dfh-sandbox/tests/common/mod.rs`

**Interfaces:**
- Produces: `WORKER_ARG`, `worker_main`, `worker_command`; the three stages as private modules. In this task the
  request is fixed in code; task 5 adds the protocol.

The intended route, in order. Each line is one safe call.

| Stage | Step | Call |
|---|---|---|
| launcher | start the namespace stage | `Command::new("/proc/self/exe").args([WORKER_ARG, "ns"])` |
| namespace | new namespaces | `nix::sched::unshare(CLONE_NEWUSER \| NEWNS \| NEWPID \| NEWNET \| NEWIPC \| NEWUTS)` |
| namespace | become uid 0 in the namespace | write `deny` to `/proc/self/setgroups`, `0 <uid> 1` to `uid_map`, `0 <gid> 1` to `gid_map` |
| namespace | start PID 1 | `Command::new("/proc/self/exe").args([WORKER_ARG, "init"])`; wait for it |
| init | die with the parent | `nix::sys::prctl::set_pdeathsig(SIGKILL)` |
| init | private mounts | `mount(None, "/", None, MS_REC \| MS_PRIVATE, None)` |
| init | new root | tmpfs on a scratch directory; bind `/usr` read-only and `/proc` fresh below it (enough for the proof) |
| init | switch root | `nix::unistd::pivot_root(new, new/.old)`, `chdir("/")`, `umount2("/.old", MNT_DETACH)` |
| init | back to the invoking uid | `unshare(CLONE_NEWUSER)`, then `<uid> 0 1` to `uid_map` and `<gid> 0 1` to `gid_map` |
| init | run | `Command::new("/usr/bin/id")` and `Command::new("/usr/bin/ls").arg("/")`, output inherited |

The process must have one thread at both `unshare(CLONE_NEWUSER)` calls: nothing before them may spawn a thread.

- [ ] **Step 1: Write the test helper and the failing test**

`tests/common/mod.rs`: `pub fn worker() -> Command` (`env!("CARGO_BIN_EXE_dfh-worker")` with `WORKER_ARG`),
`pub fn skip(test: &str, missing: &str)`, `pub fn userns_available() -> bool` (runs `dfh-worker __worker probe-userns`,
which only tries the first `unshare` and exits 0 or 1).

```rust
#[test]
fn a_program_runs_as_the_invoking_user_inside_a_fresh_root() {
    if !userns_available() { return skip("a_program_runs_as_the_invoking_user_inside_a_fresh_root", "user namespaces") }
    let out = worker().arg("proof").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains(&format!("uid={}", nix::unistd::getuid())));   // not uid=0 unless the test runs as root
    assert_eq!(text.lines().filter(|l| ["usr", "proc"].contains(l)).count(), 2);
    assert!(!text.lines().any(|l| l == "home" || l == "root" || l == "etc"));
}
#[test]
fn the_program_is_pid_2_under_an_init_that_is_pid_1() { /* `proof-pid` runs `cat /proc/self/status`: "Pid:\t2", "PPid:\t1" */ }
```

- [ ] **Step 2: Run** `cargo test -p dfh-sandbox --test proof` — Expected: FAIL (no worker).

- [ ] **Step 3: Implement the three stages for the fixed proof request**

- [ ] **Step 4: Run** `cargo test -p dfh-sandbox --test proof -- --nocapture`

Expected: PASS. If it passes, write "intended" in the first three rows of *Proof results* and go to step 6.

- [ ] **Step 5: Fallbacks, only for the step that failed**

| Failure | Fallback | Record |
|---|---|---|
| The second `unshare(CLONE_NEWUSER)` or its map writes fail | Stay uid 0 in the namespace. Add the `caps` crate and, in init before running the program, drop every capability from the bounding set and clear the effective, permitted and inheritable sets. The first test then asserts `uid=0` and that `cat /proc/self/status` shows `CapEff:\t0000000000000000` and `CapBnd:\t0000000000000000`. | `Applied.uid = RootNoCaps` |
| Mounting a fresh `/proc` fails with `EPERM` (the host's `/proc` is partly masked, as in Docker) | Bind the existing `/proc` recursively, read-only. | `missing: "fresh /proc"` |
| `pivot_root` fails | `mount(new, "/", MS_MOVE)` then `chroot(".")`. | note in the table |
| The first `unshare` fails with `EPERM`/`EACCES`, or the map writes or the first `mount` fail | Not a fallback of this task: it is the degraded level of task 7. The test skips. | |

Write the route taken and the error seen into *Proof results*.

- [ ] **Step 6: Commit**

```bash
git add crates/dfh-sandbox && git add -f docs/superpowers/plans && git commit -m "feat(sandbox): prove the namespace sequence without unsafe"
```

---

### Task 3: Proof: loopback without `ip`

**Files:**
- Create: `crates/dfh-sandbox/src/worker/netlink.rs`
- Test: `crates/dfh-sandbox/tests/proof.rs`

**Interfaces:**
- Produces: `pub(crate) fn loopback_up() -> Result<()>`, called by init while it is still uid 0 in the namespace
  (before the second `unshare`).

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn loopback_is_up_inside_the_network_namespace() {
    // `proof-lo`: init calls loopback_up(), then runs python3 -c that binds 127.0.0.1:0, connects to itself,
    // sends b"x" and prints what it received. stdout == "x\n".
    // skip when user namespaces or python3 are missing
}
#[test]
fn the_network_namespace_has_no_other_interface() { /* `cat /proc/net/dev` lists only lo */ }
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement `loopback_up`**

`nix::sys::socket::socket(AddressFamily::Netlink, SockType::Raw, SockFlag::SOCK_CLOEXEC, SockProtocol::NetlinkRoute)`,
then `send` one `RTM_NEWLINK` message and `recv` the acknowledgement. The message, native endian, 32 bytes:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | `nlmsg_len` | 32 |
| 4 | 2 | `nlmsg_type` | 16 (`RTM_NEWLINK`) |
| 6 | 2 | `nlmsg_flags` | 5 (`NLM_F_REQUEST \| NLM_F_ACK`) |
| 8 | 4 | `nlmsg_seq` | 1 |
| 12 | 4 | `nlmsg_pid` | 0 |
| 16 | 1 | `ifi_family` | 0 |
| 17 | 1 | padding | 0 |
| 18 | 2 | `ifi_type` | 0 |
| 20 | 4 | `ifi_index` | 1 (`lo` is always index 1 in a new namespace) |
| 24 | 4 | `ifi_flags` | 1 (`IFF_UP`) |
| 28 | 4 | `ifi_change` | 1 |

The reply is an `NLMSG_ERROR` (type 2) whose 4-byte error field at offset 16 is 0 on success; a negative value is
`-errno`.

- [ ] **Step 4: Run** — Expected: PASS; write "intended" in the table.

- [ ] **Step 5: Fallback**

If the socket or the send is refused: before `pivot_root`, run the host's `ip` (`/usr/sbin/ip`, `/sbin/ip`,
`/usr/bin/ip`, first that exists) with `link set lo up`. If there is no `ip` either, a network call at the full
level cannot work: record `missing: "loopback"` and let network calls use the degraded network route of task 13
(no network namespace). Write the route into *Proof results*.

- [ ] **Step 6: Commit** — `git commit -m "feat(sandbox): bring loopback up with a hand-built netlink message"`

---

### Task 4: Proof: cgroup v2, and the unprivileged path in CI

**Files:**
- Create: `crates/dfh-sandbox/src/cgroup.rs`
- Modify: `.github/workflows/ci.yml`
- Test: `crates/dfh-sandbox/tests/cgroup.rs`

**Interfaces:**
- Produces: `cgroup::{detect, Delegation, CallGroup}` (I4).

Neither risk can be tested in the development container (root, cgroup v1). This task pushes early so that CI
answers before the build-out depends on the answer.

- [ ] **Step 1: Write the tests**

```rust
#[test]
fn a_call_group_limits_memory_and_processes() {
    let Some(delegation) = cgroup::detect() else { return skip("a_call_group_limits_memory_and_processes", "delegated cgroup v2") };
    let group = delegation.call_group("t1", &Limits { memory_mb: 64, pids: 8, timeout_s: 5, cgroup: None }).unwrap();
    assert_eq!(read(group.path().join("memory.max")).trim(), (64u64 << 20).to_string());
    assert_eq!(read(group.path().join("pids.max")).trim(), "8");
    assert_eq!(read(group.path().join("memory.swap.max")).trim(), "0");
}
#[test] fn a_process_in_the_group_that_allocates_past_the_limit_is_killed() {}   // python3 bytearray(256 MiB) => signal 9
#[test] fn killing_the_group_kills_every_process_in_it() {}                      // sh -c 'sleep 60 & sleep 60 & wait'; kill()
#[test] fn the_group_directory_is_removed_when_the_call_ends() {}
#[test] fn without_a_delegated_subtree_detection_returns_none() {}               // runs everywhere: cgroup v1 or not writable
```

- [ ] **Step 2: Implement `cgroup.rs`**

- `detect`: read `/proc/self/cgroup`; require the single line `0::<path>`; the directory `/sys/fs/cgroup<path>`
  must be writable and its `cgroup.controllers` must list `memory` and `pids`. Create `<dir>/harness`, write the
  own pid to `<dir>/harness/cgroup.procs` (a group with member processes cannot enable controllers for children),
  then write `+memory +pids` to `<dir>/cgroup.subtree_control`. Any failure returns `None` and undoes nothing.
- `call_group`: `mkdir <dir>/call-<name>`, write `memory.max`, `memory.swap.max`, `pids.max`.
- `CallGroup::kill`: write `1` to `cgroup.kill`. `Drop`: `kill`, then `rmdir` with a few retries.

- [ ] **Step 3: Add the CI job**

```yaml
  sandbox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<the SHA the other jobs use>
      - uses: Swatinem/rust-cache@<the SHA the other jobs use>
      - name: As the runner starts (AppArmor may restrict user namespaces)
        run: cargo test -p dfh-sandbox -- --nocapture 2>&1 | tee restricted.log
      - name: Unprivileged, user namespaces allowed
        run: |
          sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
          cargo test -p dfh-sandbox -- --nocapture 2>&1 | tee full.log
          ! grep -E '^SKIPPED .*: user namespaces' full.log
      - name: With a delegated cgroup
        run: |
          sudo loginctl enable-linger "$USER"
          export XDG_RUNTIME_DIR="/run/user/$(id -u)"
          systemd-run --user --scope -p Delegate=yes -- cargo test -p dfh-sandbox --test cgroup -- --nocapture 2>&1 | tee cgroup.log
          ! grep -E '^SKIPPED .*: delegated cgroup v2' cgroup.log
```

- [ ] **Step 4: Push and read the three logs**

Run: `git add -A && git commit -m "feat(sandbox): cgroup v2 call groups; CI job for the unprivileged path" && git push`
Expected: the job is green. From `restricted.log`, note whether the proof tests ran or were skipped.

- [ ] **Step 5: Fallbacks**

| Finding | Action |
|---|---|
| `systemd-run --user` does not work on the runner | Try `sudo systemd-run --scope -p Delegate=yes --uid="$(id -u)" -- …`. If that fails too, remove the third step, and add the cgroup tests to the manual check list at the end of this plan as the only check. |
| The proof tests fail unprivileged though they pass as root | This is the real result for task 2. Go back to task 2 step 5 with the CI error and take the fallback. |
| `detect` works but limits are not enforced | Keep `rlimit`s as the only limit (task 6) and record it. |

Fill in the last two rows of *Proof results*, commit with `git add -f`.

---

### Task 5: The protocol and the full filesystem view

**Files:**
- Create: `crates/dfh-sandbox/src/protocol.rs`, `crates/dfh-sandbox/src/view.rs`, `crates/dfh-sandbox/src/worker/mounts.rs`
- Modify: the three worker stages (read the request, write the report)
- Test: unit tests in `view.rs`; `crates/dfh-sandbox/tests/view.rs`

**Interfaces:**
- Produces: `WorkerRequest`, `ToolRequest`, `CallKind`, `NetworkRoute`, `LevelRequest`, `FsView`, `Limits`,
  `Applied`, `WorkerReport`, `Mount`, `MountSource`, `plan_mounts`, `fixed_path`, `resolve_program` (I4), and the
  stdin/stdout/stderr protocol of I4. `tests/common` gains
  `pub fn run(request: &WorkerRequest) -> (Vec<u8>, WorkerReport)` and `pub fn sandbox_dirs() -> Dirs`
  (temporary work, ro, tools and outputs directories under `env!("CARGO_TARGET_TMPDIR")`, not under `/tmp`, which
  is replaced inside the sandbox).

- [ ] **Step 1: Write the failing unit tests for the planner**

```rust
fn view() -> FsView { /* workdir /w, ro [/e, /w/in], tools /t, outputs Some(/o), system [/usr, /etc], tmp_exec false */ }

#[test] fn an_analysis_call_sees_the_table_of_the_spec() {
    let m = plan_mounts(&view(), &CallKind::Analysis);
    assert_eq!(find(&m, "/w"), (false /*ro*/, false /*exec*/));
    assert_eq!(find(&m, "/e"), (true, false));
    assert_eq!(find(&m, "/w/in"), (true, false));
    assert_eq!(find(&m, "/t"), (true, true));
    assert_eq!(find(&m, "/o"), (true, false));
    assert_eq!(find(&m, "/usr"), (true, true));
    assert_eq!(find(&m, "/tmp"), (false, false));
}
#[test] fn a_network_call_hides_inputs_and_outputs_and_may_write_tools() {
    let m = plan_mounts(&view(), &CallKind::Network(route()));
    assert!(absent(&m, "/e") && absent(&m, "/o"));
    assert_eq!(source(&m, "/w/in"), MountSource::Empty);       // hidden inside the working directory
    assert_eq!(find(&m, "/t"), (false, true));
}
#[test] fn a_parent_is_mounted_before_what_lies_inside_it() {}        // index("/w") < index("/w/in")
#[test] fn tmp_allows_execution_only_with_tmp_exec() {}
#[test] fn credential_files_under_etc_are_masked() {
    // targets with MountSource::Empty: /etc/shadow, /etc/gshadow, /etc/ssh, /etc/ssl/private, and every
    // existing /etc/sudoers* entry
}
#[test] fn a_system_path_that_does_not_exist_is_left_out() {}         // /lib32 on most machines
#[test] fn a_bare_name_resolves_through_the_fixed_path_tools_first() {}
#[test] fn a_name_with_a_slash_resolves_relative_to_the_working_directory() {}
#[test] fn a_name_that_resolves_nowhere_is_none() {}
```

- [ ] **Step 2: Run** `cargo test -p dfh-sandbox view` — Expected: FAIL.

- [ ] **Step 3: Implement `protocol.rs` and `view.rs`**

`MountSource`: `Bind(PathBuf)`, `Tmpfs`, `Proc`, `Dev`, `Empty` (an empty read-only directory, or `/dev/null`
over a file). `fixed_path`: the tools directory, then `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`,
`/sbin`, `/bin`, each kept only when it lies under a system path. `plan_mounts` always adds `/proc`, `/dev`,
`/tmp`, `/dev/shm` and, in a network call, the proxy socket at `/run/dfh/proxy.sock`.

- [ ] **Step 4: Write the failing worker tests** (`tests/view.rs`, each skipped without user namespaces)

Each test runs `Exec` of a small program through `common::run` and asserts on its output.

```rust
#[test] fn the_working_directory_is_writable() {}                        // sh -c 'echo x > f && cat f'
#[test] fn a_read_only_input_cannot_be_written() {}                      // sh -c 'echo x > /e/f' => exit != 0, "Read-only file system"
#[test] fn a_read_only_input_cannot_be_written_through_a_nested_mount() {
    // setup (root or skip): mount a tmpfs at <ro>/sub before the call; inside: touch <ro>/sub/f => fails
}
#[test] fn a_program_in_the_working_directory_cannot_be_executed() {}    // copy /usr/bin/true to workdir; run ./true => "Permission denied"
#[test] fn a_script_in_the_working_directory_runs_through_its_interpreter() {}   // sh ./s.sh
#[test] fn the_home_directory_the_config_and_the_session_log_are_absent() {
    // ls of the real $HOME, of the config dir and of the session dir each fail with "No such file or directory"
}
#[test] fn stored_outputs_are_readable_and_not_writable() {}
#[test] fn tmp_is_fresh_and_forbids_execution() {}
#[test] fn etc_shadow_is_empty_and_etc_ssh_is_empty() {}
#[test] fn the_environment_is_exactly_the_documented_one() {
    // `env` prints PATH, HOME, LANG=C.UTF-8, TZ=UTC, TERM=dumb and the request's env; nothing else; no variable
    // of the test process (set DFH_CANARY=1 on the worker command and assert it is absent)
}
#[test] fn the_report_names_every_layer_applied() {
    // report.applied: userns, mountns, pidns, netns, ipcns, utsns all true; level "full" once task 6 is done
}
```

- [ ] **Step 5: Implement `mounts.rs` and wire the request through the stages**

- The launcher reads the request from stdin, passes it to the namespace stage on stdin, which passes it on. Each
  stage's stderr is a pipe to its parent; the launcher writes the final `WorkerReport`.
- For each `Mount`: create the target (directory or empty file) under the new root; `MS_BIND | MS_REC` from the
  source; then one remount per mount point at or below the target, found in `/proc/self/mountinfo`, with
  `MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV` plus `MS_RDONLY` and `MS_NOEXEC` as planned.
- A remount in a user namespace must keep the flags the original mount is locked with, or the kernel answers
  `EPERM`: read them with `nix::sys::statvfs::statvfs` (`ST_RDONLY`, `ST_NOSUID`, `ST_NODEV`, `ST_NOEXEC`,
  `ST_NOATIME`, `ST_NODIRATIME`, `ST_RELATIME`) and add them.
- `/dev`: a tmpfs with `null`, `zero`, `full`, `random`, `urandom`, `tty` bound from the host and the symlinks
  `fd`, `stdin`, `stdout`, `stderr` into `/proc/self/fd`.
- `HOME` is `/tmp/home`, created empty. The host name is set to `dfh`.
- The working directory of the program is the request's `workdir`.

- [ ] **Step 6: Run** `cargo test -p dfh-sandbox` — Expected: PASS.

- [ ] **Step 7: Commit** — `git commit -m "feat(sandbox): worker protocol and the filesystem view"`

---

### Task 6: Process restrictions

**Files:**
- Create: `crates/dfh-sandbox/src/worker/{seccomp,landlock,limits}.rs`
- Test: `crates/dfh-sandbox/tests/restrictions.rs`

**Interfaces:**
- Consumes: `plan_mounts` (Landlock mirrors it), `Limits`.
- Produces: `pub(crate) fn apply_seccomp(call: &CallKind) -> Result<()>`,
  `pub(crate) fn apply_landlock(mounts: &[Mount], route: Option<&NetworkRoute>, namespaced: bool) -> Result<Option<u8>>`
  (the ABI applied), `pub(crate) fn apply_rlimits(limits: &Limits) -> Result<()>`.

- [ ] **Step 1: Write the failing tests**

The system-call tests run `python3 -c` inside the sandbox with `ctypes.CDLL(None, use_errno=True).syscall(...)`
and print `ctypes.get_errno()`. Skip without `python3`.

```rust
const EPERM: i32 = 1; const ENOSYS: i32 = 38;

#[test] fn the_denied_system_calls_fail_with_eperm() {
    // on x86_64: ptrace 101, process_vm_readv 310, bpf 321, perf_event_open 298, mount 165, umount2 166,
    // pivot_root 155, chroot 161, setns 308, unshare 272, keyctl 250, add_key 248, request_key 249,
    // init_module 175, finit_module 313, delete_module 176, kexec_load 246, reboot 169, swapon 167,
    // settimeofday 164, clock_settime 227, userfaultfd 323, io_uring_setup 425, open_by_handle_at 304,
    // personality 135, fsopen 430, open_tree 428, move_mount 429   => errno EPERM for each
    // on aarch64 the test takes the numbers from a second table
}
#[test] fn clone3_answers_enosys_so_that_libc_falls_back_to_clone() {}            // 435 => ENOSYS
#[test] fn clone_with_a_namespace_flag_fails_and_plain_fork_works() {
    // os.fork() succeeds; syscall(56, CLONE_NEWUSER|SIGCHLD, 0,0,0,0) => EPERM
}
#[test] #[cfg(target_arch = "x86_64")]
fn the_x32_variants_are_denied_as_well() {
    // 0x40000000 | 165 (mount), | 272 (unshare), | 521 (ptrace, x32 number), | 539 (process_vm_readv, x32) => EPERM
}
#[test] fn an_analysis_call_cannot_open_an_internet_socket() {
    // socket.socket(AF_INET) => PermissionError; socket.socket(AF_UNIX) works
}
#[test] fn a_program_cannot_gain_privileges() {}          // /proc/self/status: "NoNewPrivs:\t1", "CapEff:\t0000000000000000"
#[test] fn core_dumps_are_disabled() {}                   // ulimit -c prints 0
#[test] fn a_program_killed_by_sigsys_whose_file_is_a_32_bit_elf_gets_the_plain_message() {
    // unit test of `filter_kill_message(signal: i32, program_head: &[u8]) -> Option<String>`:
    // (31, b"\x7fELF\x01…") => Some("killed by the system-call filter; 32-bit programs are not supported")
    // (31, b"\x7fELF\x02…") => Some("killed by the system-call filter"); (9, _) => None
}
#[test] fn landlock_is_applied_at_the_full_level_too() {} // report.applied.landlock_abi.is_some(), or skip "landlock"
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement `seccomp.rs`**

Two filters, each `SeccompFilter::new(rules, SeccompAction::Allow, <action>, arch)` compiled to a `BpfProgram`
and installed with `seccompiler::apply_filter`:

1. Action `Errno(ENOSYS)`: `clone3`.
2. Action `Errno(EPERM)`: `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `perf_event_open`, `mount`,
   `umount2`, `move_mount`, `open_tree`, `fsopen`, `fsmount`, `fsconfig`, `fspick`, `mount_setattr`, `pivot_root`,
   `chroot`, `setns`, `unshare`, `keyctl`, `add_key`, `request_key`, `init_module`, `finit_module`,
   `delete_module`, `kexec_load`, `kexec_file_load`, `reboot`, `swapon`, `swapoff`, `settimeofday`,
   `clock_settime`, `clock_adjtime`, `adjtimex`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`,
   `io_uring_register`, `open_by_handle_at`, `personality`, each with an empty rule list (always matches).
   `clone`: one rule per namespace flag (`CLONE_NEWNS`, `NEWUTS`, `NEWIPC`, `NEWUSER`, `NEWPID`, `NEWNET`,
   `NEWCGROUP`, `NEWTIME`), condition on argument 0, `SeccompCmpOp::MaskedEq(flag)` equal to `flag`.
   In an analysis call, `socket` and `socketpair`: one rule, argument 0 `Ne` `AF_UNIX`.
   In a network call without a network namespace (task 13), `socket`: deny unless the family is `AF_UNIX`,
   `AF_INET` or `AF_INET6`, and deny `AF_INET`/`AF_INET6` unless `type & 0xf == SOCK_STREAM`.

Numbers come from `libc::SYS_*`. On x86_64 every number in filter 2 is entered a second time with
`0x4000_0000` added, and the four x32-only numbers 521 (`ptrace`), 528 (`kexec_load`), 539 and 540
(`process_vm_readv`, `process_vm_writev`) with the bit added as well. `seccompiler` kills a process whose
architecture is not the filter's, which is what stops 32-bit system calls.

- [ ] **Step 4: Implement `landlock.rs` and `limits.rs`**

- Landlock: `Ruleset::default().handle_access(AccessFs::from_all(abi))`, a `PathBeneath` rule per mount: read
  access for all, write access where the mount is not read-only, `Execute` only where `exec` is set. With ABI 4 or
  newer and a route, `handle_access(AccessNet::ConnectTcp | AccessNet::BindTcp)` with `NetPort` rules for the
  route's port only. Use the crate's best-effort mode (`set_compatibility(CompatLevel::BestEffort)`) and return the
  ABI from the `RestrictionStatus`; `NotEnforced` returns `None`.
- `apply_rlimits`: `RLIMIT_CORE` 0 always. `RLIMIT_AS` (`memory_mb`) and `RLIMIT_NPROC` (`pids`) only when the
  request carries no cgroup: `RLIMIT_NPROC` counts per uid, and outside a user namespace it would count the
  user's other processes, so set it only when a user namespace is applied.
- Order in init: `set_no_new_privs`, rlimits, Landlock, seccomp, then the program. With a cgroup in the request,
  the launcher writes its own pid to `<cgroup>/cgroup.procs` before it starts the namespace stage.
- Timeout (D12): after starting the namespace stage, the launcher starts one thread that sleeps `timeout_s` and
  then sends `SIGKILL` to the namespace stage; init dies through `PR_SET_PDEATHSIG` and the PID namespace with it.
- `filter_kill_message` reads the first five bytes of the program file; the ELF class byte at offset 4 is 1 for a
  32-bit file. Its result goes into the report's `error`.

- [ ] **Step 5: Add the timeout tests and run**

```rust
#[test] fn a_call_that_exceeds_its_timeout_is_killed_with_its_whole_tree() {
    // sh -c 'sleep 300 & sleep 300 & wait' with timeout_s 1 => report.timed_out, duration_ms < 5000;
    // afterwards no process on the host has `sleep 300` as its command line with this test's marker argument
}
#[test] fn killing_the_worker_kills_the_program() { /* killpg the worker's group after 300 ms; same check */ }
```

Run: `cargo test -p dfh-sandbox` — Expected: PASS.

- [ ] **Step 6: Commit** — `git commit -m "feat(sandbox): seccomp deny list, landlock, limits and timeout"`

---

### Task 7: Degraded levels, `off` and the probe

**Files:**
- Create: `crates/dfh-sandbox/src/worker/flat.rs`
- Modify: `crates/dfh-sandbox/src/worker/launcher.rs`
- Test: `crates/dfh-sandbox/tests/levels.rs`

**Interfaces:**
- Produces: `probe_command`, `Applied::summary`; the launcher's fallback: if the namespace stage reports that a
  namespace step failed before any program ran, the launcher runs the flat stage instead.

The worker accepts the hidden environment variable `DFH_TEST_DENY` (comma separated: `userns`, `landlock`,
`seccomp`) that makes the named layer behave as unavailable. It exists so the degraded paths can be tested on a
kernel that has everything; it is read only when the binary is built with `debug_assertions`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn without_user_namespaces_landlock_and_seccomp_still_restrict_the_call() {
    // DFH_TEST_DENY=userns: report.applied.level == "degraded", userns false, landlock_abi Some, seccomp true;
    // writing to the ro path fails; reading the real home fails; socket(AF_INET) fails in an analysis call
}
#[test] fn the_degraded_level_says_what_is_missing() {
    // missing contains "user namespace" and "fresh /tmp"; with a ro path inside the working directory it also
    // contains "read-only inputs inside the working directory"
}
#[test] fn without_landlock_the_mount_namespace_alone_restricts() { /* DFH_TEST_DENY=landlock: level "degraded", view tests still hold */ }
#[test] fn with_nothing_available_the_call_still_runs_and_says_so() {
    // DFH_TEST_DENY=userns,landlock,seccomp: exit 0, level "degraded", missing lists all three
}
#[test] fn off_runs_a_plain_child_with_the_clean_environment_and_the_timeout() {
    // LevelRequest::Off: level "off", every layer false; env is still the documented one; timeout still kills
}
#[test] fn the_probe_prints_the_layers_this_machine_offers() {
    // probe_command(exe).output(): stdout parses as Applied; summary() is "full" or starts with "degraded: "
}
#[test] fn the_summary_is_one_short_phrase() {
    assert_eq!(full().summary(), "full");
    assert_eq!(no_userns().summary(), "degraded: no user namespace");
    assert_eq!(off().summary(), "off");
}
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement**

- Flat stage: no namespaces. `setsid` is not called; the worker was started as a process-group leader
  (`worker_command` sets `process_group(0)`), and the timeout thread kills the group after writing the report.
- Landlock rules from the same `plan_mounts` output; mounts whose source is `Tmpfs`, `Proc`, `Dev` become rules for
  the real `/tmp`, `/proc`, `/dev`; `Empty` entries cannot be expressed and go to `missing`.
- `missing` phrases, fixed: `"user namespace"`, `"user namespace (AppArmor: sysctl
  kernel.apparmor_restrict_unprivileged_userns)"` when `unshare` succeeded and the map write or first mount was
  refused, `"fresh /tmp"`, `"fresh /proc"`, `"landlock"`, `"seccomp"`, `"credential masking"`,
  `"read-only inputs inside the working directory"`, `"network namespace"`, `"cgroup limits"`.
- `probe_command` runs the worker with a request for `Exec` of `/proc/self/exe __worker noop` and prints the
  `Applied` of the report.

- [ ] **Step 4: Run** `cargo test -p dfh-sandbox` — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(sandbox): degraded levels, off and the startup probe"`

---

### Task 8: Built-in tools in the worker

**Files:**
- Create: `crates/dfh-sandbox/src/builtin/{mod,read,write,edit,hash_tree,detect}.rs`
- Test: unit tests per file; `crates/dfh-sandbox/tests/builtin.rs`

**Interfaces:**
- Produces: `BuiltinResult`, `TextEdit`, the four constants (I4). The built-ins run in init after the same
  restrictions as a program, and print one `BuiltinResult` as JSON.

- [ ] **Step 1: Write the failing unit tests**

```rust
// read
#[test] fn a_text_file_is_returned_from_the_first_line() {}                 // first_line 1, next_offset None
#[test] fn a_long_file_stops_at_2000_lines_and_names_the_next_offset() {    // 2500 lines => lines 2000, next_offset Some(2001)
}
#[test] fn a_file_of_long_lines_stops_at_50_kb_on_a_line_boundary() {}      // 100 lines of 1000 bytes => lines 51, 51*1001 <= 51200
#[test] fn a_single_line_longer_than_50_kb_is_cut_and_says_so() {}          // content ends with "[line cut at 51200 bytes]"
#[test] fn offset_and_limit_select_lines() {}                               // offset 10, limit 5 => lines 10..=14, next_offset Some(15)
#[test] fn an_offset_past_the_end_is_an_error_naming_the_line_count() {}
#[test] fn invalid_utf8_inside_a_text_file_is_replaced_not_refused() {}
#[test] fn a_png_is_returned_as_an_image() {}                               // 8-byte signature + body => Image { mime: "image/png", bytes }
#[test] fn jpeg_gif_and_webp_are_recognised_by_their_leading_bytes() {}
#[test] fn an_image_larger_than_5_mb_is_refused_with_a_hint() {
    // Error { message: "The image is 6.0 MB; the limit is 5 MB. Shrink it first." }
}
#[test] fn a_binary_file_gives_size_type_and_a_hexdump_of_512_bytes() {
    // ELF header => detected "ELF executable"; hexdump has 32 lines; first line starts
    // "00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............"
}
#[test] fn for_a_binary_file_offset_and_limit_count_bytes() {}
#[test] fn a_directory_is_an_error_that_suggests_ls() {}
#[test] fn a_missing_file_is_an_error_with_the_path() {}
// write
#[test] fn write_creates_the_file_and_its_parent_directories() {}           // Written { bytes, created: true }
#[test] fn write_replaces_an_existing_file_in_one_step() {}                 // created false; no temporary file left
// edit
#[test] fn one_edit_replaces_its_exact_text() {}
#[test] fn several_edits_apply_to_the_original_text() {}                    // Edited { replacements: 2 }
#[test] fn an_old_text_that_does_not_occur_is_refused_and_nothing_is_written() {}
#[test] fn an_old_text_that_occurs_twice_is_refused_with_the_count() {}     // "…occurs 2 times; add context to make it unique."
#[test] fn overlapping_edits_are_refused() {}
#[test] fn an_empty_old_text_is_refused() {}
// hash_tree
#[test] fn every_regular_file_is_listed_with_size_and_sha256_sorted_by_path() {}
#[test] fn symlinks_are_listed_as_links_and_not_followed() {}               // line "link  0  <path> -> <target>"
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement**

- Classification of `read`, on the first 8192 bytes: an image signature (PNG `89 50 4E 47 0D 0A 1A 0A`; JPEG
  `FF D8 FF`; GIF `GIF87a` or `GIF89a`; WebP `RIFF` + 4 bytes + `WEBP`); else text when there is no NUL byte; else
  binary.
- Text is read line by line and never loaded whole. `offset` is a 1-based line number.
- `detect.rs`: a table of leading bytes to names: ELF, PE (`MZ`), PDF, ZIP, gzip, bzip2, xz, 7z, SQLite, Windows
  event log (`ElfFile`), registry hive (`regf`), EWF (`EVF`), pcap, pcapng, else `data`.
- Hexdump: `xxd` layout, 16 bytes per line; at most 16384 bytes per call.
- `write` writes a temporary file in the same directory and renames it. Paths are relative to the working
  directory unless absolute.
- `edit` works on bytes; the file must be valid UTF-8.

- [ ] **Step 4: Worker tests** (`tests/builtin.rs`)

```rust
#[test] fn read_runs_inside_the_sandbox_and_cannot_see_the_home_directory() {}   // Error, "No such file"
#[test] fn write_to_a_read_only_input_is_refused_by_the_kernel() {}              // Error containing "Read-only file system"
#[test] fn edit_changes_a_file_in_the_working_directory() {}
```

- [ ] **Step 5: Run** `cargo test -p dfh-sandbox` — Expected: PASS.

- [ ] **Step 6: Commit** — `git commit -m "feat(sandbox): read, write, edit and hash_tree in the worker"`

---

### Task 9: The policy function

**Files:**
- Create: `crates/dfh-agent/src/error.rs`, `crates/dfh-agent/src/policy.rs`

**Interfaces:**
- Produces: `Profile`, `NetworkMode`, `BUILTIN_PROGRAMS`, `Rules`, `RuleSet`, `PolicyRequest`, `Decision`, `decide`,
  `pub fn host_matches(rule: &str, host: &str) -> bool` (I6); `AgentError`.

- [ ] **Step 1: Write the failing table test**

```rust
#[test]
fn the_decision_table_of_the_spec() {
    use Decision::*; use NetworkMode::*; use Profile::*;
    let rules = Rules { always: set(&["yara"], &["gitlab.lab.internal"]), dir: set(&["dotnet", "/t/vol"], &[".corp.example"]) };
    let rows: Vec<(Profile, NetworkMode, PolicyRequest, &str)> = vec![
        (Analysis, Public, PolicyRequest::Read, "allow:default"),
        (Analysis, Public, PolicyRequest::Write { inside_workdir: true }, "allow:default"),
        (Analysis, Public, PolicyRequest::Write { inside_workdir: false }, "deny:default"),
        (Analysis, Public, PolicyRequest::Edit { inside_workdir: true }, "allow:default"),
        (Analysis, Public, exec("strings", "/usr/bin/strings", false, false), "allow:builtin"),
        (Analysis, Public, exec("yara", "/usr/bin/yara", false, false), "allow:rule_always"),
        (Analysis, Public, exec("dotnet", "/usr/bin/dotnet", false, false), "allow:rule_dir"),
        (Analysis, Public, exec("vol", "/t/vol", true, false), "allow:rule_dir"),
        (Analysis, Public, exec("strings", "/t/strings", true, false), "ask"),        // a tool named like a built-in
        (Analysis, Public, exec("python3", "/usr/bin/python3", false, false), "ask"),
        (Analysis, Public, exec("curl", "/usr/bin/curl", false, true), "ask"),
        (Analysis, Off, exec("yara", "/usr/bin/yara", false, true), "deny:mode_off"),
        (Analysis, Public, connect("gitlab.lab.internal", true), "allow:rule_always"),
        (Analysis, Public, connect("a.corp.example", true), "allow:rule_dir"),
        (Analysis, Public, connect("corp.example", false), "allow:default"),          // public, suffix rule not needed
        (Analysis, Public, connect("example.org", false), "allow:default"),
        (Analysis, Ask, connect("example.org", false), "ask"),
        (Analysis, Public, connect("10.0.0.5", true), "ask"),
        (Triage, Public, PolicyRequest::Read, "allow:default"),
        (Triage, Public, PolicyRequest::Write { inside_workdir: true }, "deny:profile"),
        (Triage, Public, exec("strings", "/usr/bin/strings", false, false), "allow:builtin"),
        (Triage, Public, exec("yara", "/usr/bin/yara", false, false), "deny:profile"),   // a rule does not widen triage
        (Triage, Public, exec("grep", "/usr/bin/grep", false, true), "deny:profile"),
        (Triage, Public, connect("example.org", false), "deny:profile"),
    ];
    for (profile, mode, request, expected) in rows { assert_eq!(render(&decide(profile, mode, &rules, &request)), expected, "{request:?}"); }
}
#[test] fn the_built_in_list_is_the_one_in_the_spec() {
    assert_eq!(BUILTIN_PROGRAMS, ["ls","cat","head","tail","wc","stat","file","strings","xxd","hexdump","od","grep","rg",
        "find","sort","uniq","cut","tr","diff","cmp","du","jq","basename","dirname","realpath","sha256sum","sha1sum","md5sum"]);
}
#[test] fn a_host_rule_is_exact_or_a_dot_suffix_and_ignores_case() {
    assert!(host_matches("gitlab.lab.internal", "GitLab.lab.internal."));
    assert!(host_matches(".lab.internal", "a.b.lab.internal"));
    assert!(!host_matches(".lab.internal", "lab.internal"));
    assert!(!host_matches(".lab.internal", "evillab.internal"));
}
```

- [ ] **Step 2: Run** `cargo test -p dfh-agent policy` — Expected: FAIL.

- [ ] **Step 3: Implement `decide`**

A bare-name rule matches when `name` has no slash, equals the rule and `in_tools_dir` is false. An absolute rule
matches when it equals `resolved`. A built-in matches only when `in_tools_dir` is false. Deny reasons are one
sentence each, for example `"The triage profile runs only read and the built-in read-only programs."`.

- [ ] **Step 4: Run** — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(agent): policy decision function"`

---

### Task 10: `allow.toml`

**Files:**
- Create: `crates/dfh-agent/src/allow.rs`

**Interfaces:**
- Produces: `AllowFile`, `Scope`, `Rule` (I6).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn a_missing_file_means_no_rules() {}
#[test] fn the_example_of_the_spec_loads_for_its_directory() {
    // the allow.toml of spec section 4, workdir /home/alice/inv-42 => always.programs [yara, vol], dir.programs [dotnet]
}
#[test] fn a_subdirectory_does_not_inherit_the_rules_of_its_parent() {}     // workdir /home/alice/inv-42/sub => dir empty
#[test] fn the_directory_is_compared_in_canonical_form() {}                 // workdir reached through a symlink still matches
#[test] fn adding_a_rule_keeps_comments_and_order() {
    let before = "# my tools\n[always]\nprograms = [\"yara\"] # scanner\nhosts = []\n";
    // add(Always, Program("vol")) => "# my tools\n[always]\nprograms = [\"yara\", \"vol\"] # scanner\nhosts = []\n"
}
#[test] fn adding_a_directory_rule_creates_its_table() {}                   // [dir."/home/alice/inv-42"] programs = ["dotnet"]
#[test] fn adding_a_rule_twice_stores_it_once() {}
#[test] fn the_file_is_replaced_in_one_step_with_mode_0600() {}             // no partial file after a write; no temp file left
#[test] fn a_file_that_does_not_parse_is_an_error_naming_the_line_and_is_not_overwritten() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement** with `toml_edit::DocumentMut`; write to a temporary file in the same directory, fsync,
rename. `add` reads the file again each time, so hand edits made while the harness runs are kept.

- [ ] **Step 4: Run** — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(agent): allow.toml with format-preserving appends"`

---

### Task 11: Address classes and the proxy

**Files:**
- Create: `crates/dfh-agent/src/netclass.rs`, `crates/dfh-agent/src/proxy.rs`, `crates/dfh-agent/src/approval.rs`
- Test: `crates/dfh-agent/tests/proxy.rs`

**Interfaces:**
- Consumes: `decide`, `AllowFile`, `host_matches`.
- Produces: `is_private`, `Question`, `QuestionKind`, `Answer`, `Approver`, `DenyAll` (I6); private to the crate:

```rust
pub(crate) struct ProxyConfig { pub socket: PathBuf, pub call: String, pub mode: NetworkMode, pub profile: Profile,
    pub allow: AllowFile, pub approver: Arc<dyn Approver>, pub log: Arc<dyn Fn(NetRecord) + Send + Sync>,
    pub approvals: Arc<dyn Fn(ApprovalRecord) + Send + Sync>, pub cancel: CancellationToken,
    pub resolver: Resolver, pub classify: fn(IpAddr) -> bool, pub question_timeout: Duration }
pub(crate) type Resolver = Arc<dyn Fn(String, u16) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>> + Send + Sync>;
pub(crate) struct NetRecord { /* the fields of the `net` entry, I3 */ }
pub(crate) struct Proxy;            // start(config) -> Result<Proxy>; stop(self).await ends every connection

/// Asks, waits (up to `timeout`, or until `cancel`), writes the `approval` entry through `record`, returns the outcome (D27).
pub(crate) async fn ask_and_log(approver: &dyn Approver, question: Question, timeout: Option<Duration>,
    cancel: &CancellationToken, record: &(dyn Fn(ApprovalRecord) + Send + Sync)) -> Asked;
pub(crate) enum Asked { Answered(Answer), TimedOut, Withdrawn }
```

`resolver` and `classify` default to `tokio::net::lookup_host` and `is_private`. They are parameters because a
test cannot reach a public address; only the proxy tests pass other values.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn the_private_address_classes_of_the_spec() {
    for a in ["127.0.0.1","10.1.2.3","172.16.0.1","172.31.255.255","192.168.1.1","169.254.169.254","100.64.0.1",
              "0.0.0.0","::1","fe80::1","fc00::1","fd00:ec2::254","::ffff:10.0.0.1","::"] { assert!(is_private(a.parse().unwrap()), "{a}"); }
    for a in ["8.8.8.8","172.32.0.1","100.128.0.1","2606:4700::1111","::ffff:8.8.8.8"] { assert!(!is_private(a.parse().unwrap()), "{a}"); }
}
```

`tests/proxy.rs`: each test starts a TCP origin on `127.0.0.1:0` that answers `HTTP/1.1 200 OK` with a known
body, starts a `Proxy` on a Unix socket in a temporary directory, and speaks to the socket.

```rust
#[tokio::test] async fn connect_to_a_listed_host_is_tunnelled_without_a_question() {}
#[tokio::test] async fn connect_to_a_private_address_asks_and_proceeds_on_allow_once() {}
#[tokio::test] async fn a_denied_connection_answers_403_and_never_reaches_the_origin() {}
#[tokio::test] async fn allow_always_writes_the_host_to_allow_toml_and_does_not_ask_again() {}
#[tokio::test] async fn a_public_host_passes_in_public_mode_and_asks_in_ask_mode() {}      // classify treats the origin as public
#[tokio::test] async fn a_name_with_one_private_address_among_public_ones_asks() {}        // resolver returns [public, private]
#[tokio::test] async fn the_proxy_connects_to_the_address_it_checked_and_resolves_once() {
    // resolver counts its calls and returns the origin; the origin sees the connection; the count is 1
}
#[tokio::test] async fn a_question_nobody_answers_is_denied_after_the_timeout() {}        // question_timeout 200 ms; by "timeout"
#[tokio::test] async fn every_question_is_recorded_with_its_answer() {}                    // ApprovalRecord{kind connect, subject "host:port", answer}
#[tokio::test] async fn a_plain_http_request_is_forwarded_with_connection_close() {
    // "GET http://host:port/p HTTP/1.1" => origin receives "GET /p HTTP/1.1" and "Connection: close"
}
#[tokio::test] async fn a_second_request_on_the_same_connection_is_not_forwarded() {}
#[tokio::test] async fn every_connection_is_logged_with_bytes_and_duration() {            // NetRecord fields; decision "allow"
}
#[tokio::test] async fn a_request_that_is_not_http_is_answered_400_and_logged() {}
#[tokio::test] async fn stopping_the_proxy_closes_open_tunnels() {}
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement**

- Read the request head (at most 16 KiB) and parse it with `httparse`. `CONNECT host:port`: decide, connect,
  answer `200 Connection established`, then `tokio::io::copy_bidirectional`. Absolute-form request: decide,
  connect, send the head rewritten to origin form with hop-by-hop headers removed and `Connection: close` set,
  then copy both ways until either side closes.
- Decision per connection: `decide(…, Connect { host, private })`. A listed host is allowed before resolving.
  Otherwise resolve, `private = addresses.iter().any(classify)`, decide, and on `Ask` send a `Question`
  (`kind: Connect`, `subject: "host:port"`, `detail: {"addresses": […]}`) and wait up to `question_timeout`.
  `Directory` and `Always` call `AllowFile::add(scope, Rule::Host(host))`.
- Connect to the first resolved address, the one that was checked; never resolve again.
- Refusals: `403 Forbidden` with a one-line body naming the reason; malformed input `400`.

- [ ] **Step 4: Run** — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(agent): filtering proxy with approvals"`

---

### Task 12: Network calls in the worker

**Files:**
- Create: `crates/dfh-sandbox/src/worker/relay.rs`
- Test: `crates/dfh-sandbox/tests/network.rs`

**Interfaces:**
- Consumes: `NetworkRoute`, `loopback_up`, `plan_mounts` (the socket mount), `apply_landlock` (the port rule).
- Produces: a network call whose program reaches only `127.0.0.1:<port>`, relayed to the route's Unix socket.

- [ ] **Step 1: Write the failing tests**

The test's "proxy" is a thread listening on a Unix socket that answers every connection with `pong\n`.

```rust
#[test] fn a_program_reaches_the_proxy_socket_through_the_loopback_port() {
    // python3: connect 127.0.0.1:<port>, read => "pong"
}
#[test] fn the_proxy_variables_point_at_the_loopback_port() {
    // env: HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, http_proxy, https_proxy, all_proxy == "http://127.0.0.1:<port>"
}
#[test] fn a_program_that_ignores_the_proxy_cannot_connect_anywhere() {
    // python3: connect to the test's own TCP listener on the host's 127.0.0.1:<other port> => ConnectionRefused
    // (full level: a different loopback; degraded with Landlock ABI >= 4: PermissionError)
}
#[test] fn a_network_call_sees_neither_inputs_nor_stored_outputs() {}     // ls of the ro path and of the outputs dir fail
#[test] fn a_network_call_may_write_to_the_tools_directory() {}
#[test] fn an_analysis_call_cannot_write_to_the_tools_directory() {}
#[test] fn without_a_network_namespace_landlock_limits_tcp_to_the_proxy_port() {
    // DFH_TEST_DENY=userns; skip unless landlock ABI >= 4; applied.net == LandlockPort
}
#[test] fn without_either_the_report_says_proxy_variables_only() {       // applied.net == ProxyEnvOnly, missing has "network namespace"
}
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement `relay.rs`**

In init, after the second `unshare` (threads are allowed from here) and before Landlock and seccomp: bind
`127.0.0.1:<port>`, then one thread accepts and, per connection, two threads copy bytes between the TCP stream and
a new `UnixStream` to `/run/dfh/proxy.sock` (flat stage: the socket's real path). The listener is bound before the
Landlock rule set is applied, so the rule set needs only `ConnectTcp` for the port.

- [ ] **Step 4: Run** `cargo test -p dfh-sandbox` — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(sandbox): network calls through a loopback relay"`

---

### Task 13: The tool runner

**Files:**
- Create: `crates/dfh-agent/src/runner.rs`, `crates/dfh-agent/src/entries.rs`, `crates/dfh-agent/src/truncate.rs`
- Modify: `crates/dfh-agent/src/lib.rs`, `crates/dfh-agent/Cargo.toml` (dev: `dfh-session` with `testkit`)
- Test: `crates/dfh-agent/tests/runner.rs`

**Interfaces:**
- Consumes: everything above; `dfh_session::{Session, EntryType, BlobRef}`.
- Produces: `ToolCall` (serde `tag = "tool"`), `RunnerConfig`, `SandboxSettings`, `SharedSession`, `ToolRunner`,
  `ToolOutcome`, `MAX_STORED_OUTPUT` (I6); typed structs for `tool_call`, `tool_result`, `approval`, `net` (I3)
  in `entries.rs`; `pub(crate) struct Tail` in `truncate.rs` (keeps the last 2000 lines or 50 KB of a stream).

The runner's tests need a worker binary of their own package. `dfh-agent` declares one, used only by tests:
`[[bin]] name = "dfh-agent-test-worker"`, `path = "tests/bin/worker.rs"`, `test = false`. It is three lines that
call `dfh_sandbox::worker_main`, and tests find it with `env!("CARGO_BIN_EXE_dfh-agent-test-worker")`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn every_entry_payload_has_its_pinned_canonical_form() {
    // one literal per struct of entries.rs, keys exactly as in I3, compared through canonical_json
}
#[test] fn the_tail_keeps_the_last_2000_lines() {}          // 2500 lines in => 2000 out, dropped_lines 500
#[test] fn the_tail_keeps_at_most_50_kb() {}
#[test] fn the_tail_never_splits_a_utf8_character() {}

#[tokio::test] async fn a_built_in_program_runs_without_a_question_and_is_logged() {
    let outcome = runner.run(exec(&["cat", "note.txt"]), None, &cancel, &mut sink).await.unwrap();
    assert!(outcome.text.starts_with("[t1 exit=0 "));
    assert!(outcome.text.ends_with("hello\n"));
    // session entries gained: tool_call {call "t1", tool "exec", program.path "/usr/bin/cat", program.sha256 = sha256 of that file,
    //   policy {outcome "allow", by "builtin"}, network false, limits {4096, 256, 600}}, tool_result {call "t1", exit 0,
    //   output: a BlobRef whose blob holds b"hello\n", truncated false, is_error false}
}
#[tokio::test] async fn the_second_call_is_t2() {}
#[tokio::test] async fn an_unlisted_program_asks_and_allow_once_runs_it() {}       // approval entry: kind exec, subject "python3", answer once, detail.argv
#[tokio::test] async fn allow_in_this_directory_writes_the_rule_and_does_not_ask_again() {}
#[tokio::test] async fn a_denial_with_a_note_is_returned_to_the_model() {
    // text == "[t1 denied]\nDenied by the user: use strings instead"; tool_call.policy {outcome deny, by denied}; a tool_result is written
}
#[tokio::test] async fn deny_all_denies_what_would_ask() {}                        // by "no_approver"
#[tokio::test] async fn a_program_that_does_not_exist_is_an_error_result_not_a_question() {
    // "[t1 error]\nNo program named `nosuch` on the sandbox PATH."
}
#[tokio::test] async fn long_output_is_truncated_to_its_tail_and_names_the_stored_file() {
    // seq 1 5000 => header has " truncated"; text contains "[showing the last 2000 of 5000 lines; full output: <blobs>/<sha256>]";
    // the blob holds all 5000 lines
}
#[tokio::test] async fn output_that_is_not_utf8_is_handed_back_as_valid_text() {}
#[tokio::test] async fn stored_output_stops_at_the_cap_and_the_program_runs_on() {
    // RunnerConfig.max_stored_output = 1 MiB: head -c 3M /dev/zero => exit 0, " capped", blob size 1 MiB
}
#[tokio::test] async fn a_timeout_requested_by_the_model_is_clamped_to_the_maximum() {}   // timeout 99999 => limits.timeout_s 3600
#[tokio::test] async fn a_timed_out_call_says_so_in_its_header() {}                 // "[t1 timeout 1.0s]"
#[tokio::test] async fn cancelling_kills_the_worker_and_still_logs_a_result() {}    // is_error, text "[t1 aborted]"
#[tokio::test] async fn cancelling_while_a_question_is_pending_withdraws_it() {}    // approval answer "withdrawn"; by "withdrawn"; returns within 1 s
#[tokio::test] async fn read_of_a_text_file_gives_the_content_with_a_continuation_hint() {
    // 2500-line file => text ends with "[lines 1-2000; continue with offset=2001]"
}
#[tokio::test] async fn read_of_an_image_returns_the_image() {}                     // outcome.image == Some(("image/png", base64))
#[tokio::test] async fn write_outside_the_working_directory_is_denied_by_policy() {}
#[tokio::test] async fn a_network_call_is_denied_when_the_mode_is_off() {}
#[tokio::test] async fn a_network_call_logs_each_connection() {
    // python3 urllib through the proxy to a local origin, approver allows once => one `net` entry: call "t1", decision "allow",
    // by "approval_once", bytes_down > 0; and two `approval` entries: kind exec (python3), kind connect (the origin)
}
#[tokio::test] async fn the_result_records_layers_that_differ_from_the_probe() {}   // DFH_TEST_DENY set after the probe => applied differs
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement `runner.rs`**

`new`: canonicalise the working directory and the `--ro` paths (a missing one is an error naming it); create the
tools directory if absent; run `probe_command` once; `cgroup::detect()` once.

`run`, in this order:

1. Take the next `t<N>`. For `Exec`: `resolve_program`; no program is an error result. Compute its SHA-256 on a
   blocking thread.
2. `decide`. On `Ask`: send the `Question` to the approver and wait, racing `cancel`; write the `approval` entry;
   for `Directory` or `Always` call `AllowFile::add`.
3. Append `tool_call`.
4. Denied: append `tool_result` and return.
5. Network call: pick a free port, start a `Proxy` on a socket in a `0700` directory under `$XDG_RUNTIME_DIR` (or
   the system temporary directory), with a `log` that appends `net` entries.
6. Start the worker (`tokio::process::Command::from(worker_command(exe))`), write the request, close stdin. Read
   stdout in chunks: into the `BlobWriter` until `MAX_STORED_OUTPUT`, into the `Tail`, and to `on_output`. Read
   stderr to the end; its last line is the report.
7. On `cancel`: `killpg(SIGKILL)` on the worker's group, `CallGroup::kill` if there is one.
8. Build the text (header of I6, then the body), stop the proxy, append `tool_result`, return.

A worker that exits without a report is an error result: `"[t1 error]\nThe sandbox worker failed: <last stderr line>"`.

- [ ] **Step 4: Run** `cargo test -p dfh-agent` — Expected: PASS.

- [ ] **Step 5: Commit** — `git commit -m "feat(agent): tool runner with policy, approvals and session entries"`

---

### Task 14: `run-tool`, the worker branch of `main`, and the checks that need other machines

**Files:**
- Create: `crates/dfir-harness/src/commands/run_tool.rs`
- Modify: `crates/dfir-harness/src/main.rs`, `crates/dfir-harness/src/cli.rs`, `crates/dfir-harness/src/config.rs`
  (`impl Config { pub fn runner_config(&self, cli: &RunFlags, exe: PathBuf, workdir: PathBuf) -> RunnerConfig }`),
  `.github/workflows/ci.yml`
- Test: `crates/dfir-harness/tests/run_tool.rs`

**Interfaces:**
- Consumes: `ToolRunner`, `ToolCall`, `DenyAll`, `Session::create`, `dfh_sandbox::{WORKER_ARG, worker_main}`.
- Produces: `dfir-harness run-tool [--ro PATH]... [--profile …] [--network …] [--sandbox …]`: one `ToolCall` as
  JSON on stdin; the result text on stdout; the session directory and the sandbox summary on stderr; exit code 1
  when the result is an error.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn run_tool_executes_a_built_in_program_in_the_sandbox() {
    // stdin {"tool":"exec","argv":["id","-u"]} => stdout "[t1 exit=0 …]\n<uid>\n"; stderr has "sandbox: " and "session: "
}
#[test] fn run_tool_reads_a_file() {}                       // {"tool":"read","path":"note.txt"}
#[test] fn run_tool_denies_what_would_ask_when_there_is_no_terminal() {}     // python3 => exit 1, "[t1 denied]"
#[test] fn run_tool_with_ro_cannot_write_the_input() {}     // --ro <dir>; {"tool":"write","path":"<dir>/f","content":"x"} => exit 1, "[t1 denied]"
#[test] fn the_session_written_by_run_tool_verifies() {}    // `dfir-harness verify <dir>` exits 0
#[test] fn sandbox_off_is_announced() {}                    // --sandbox off => stderr "sandbox: off"
#[test] fn the_binary_started_as_a_worker_never_parses_the_command_line() {
    // `dfir-harness __worker probe` prints an Applied as JSON
}
```

- [ ] **Step 2: Run** — Expected: FAIL.

- [ ] **Step 3: Implement**

`main`: the first statement compares `std::env::args().nth(1)` with `WORKER_ARG` and, when equal, returns
`dfh_sandbox::worker_main(&rest)`. Nothing runs before it: no logger, no runtime, no thread.

`run-tool`: creates a session with a `session` entry of the shape in I3 (model `null`); the approver asks on
`/dev/tty` when it can be opened (`"Run python3 -c …? [o]nce / [d]irectory / [a]lways / [n]o: "`), else `DenyAll`;
closes the session at the end.

- [ ] **Step 4: Run everything**

Run: `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace && cargo deny check`
Expected: green. List the `SKIPPED` lines; in the development container only the cgroup tests may skip.

- [ ] **Step 5: Try it by hand**

```bash
# Not under /tmp, where the sandbox mounts its own and run-tool refuses a working directory, nor under $HOME or /root.
mkdir -p /var/tmp/dfh-w && cd /var/tmp/dfh-w && echo hello > note.txt
echo '{"tool":"exec","argv":["cat","note.txt"]}' | dfir-harness run-tool
echo '{"tool":"exec","argv":["ls","/root","/home"]}' | dfir-harness run-tool
```
Expected: the first prints `hello` under a `[t1 exit=0 …]` header; the second fails with "No such file or directory".

- [ ] **Step 6: Extend the CI job of task 4** so its first two steps run `cargo test --workspace`, then push.

Expected: green; in the "user namespaces allowed" step no test is skipped for user namespaces.

- [ ] **Step 7: Commit and push** — `git commit -m "feat: run-tool and the worker entry point"`

---

## Manual check list (the user's machine)

The development container runs as root with cgroup v1. Run these once on a normal Linux desktop as a normal user
and report anything that differs.

| Check | Command | Expected |
|---|---|---|
| Full level unprivileged | `echo '{"tool":"exec","argv":["stat","-c","%u","/proc/self"]}' \| dfir-harness run-tool` | stderr `sandbox: full`; stdout shows your own uid, with no question (`stat` is built in) |
| Home is absent | `echo '{"tool":"exec","argv":["ls","'"$HOME"'"]}' \| dfir-harness run-tool` | "No such file or directory" |
| Inputs are read-only | `… run-tool --ro ~/evidence` with `{"tool":"write","path":"<that path>/x","content":"x"}` | denied |
| Ubuntu 24.04 default | the first command, without changing sysctls | `sandbox: degraded: no user namespace (AppArmor: …)` and the call still runs |
| cgroup limits | `systemd-run --user --scope -p Delegate=yes dfir-harness run-tool` with `{"tool":"exec","argv":["cat","/proc/self/cgroup"]}` | a path ending in `call-t1`; the session's `tool_result` has `applied.cgroup` true |
| Private address asks | `{"tool":"exec","argv":["curl","http://192.168.1.1/"],"network":true}` from a terminal | a question for `curl`, then one for `192.168.1.1:80` |

## Done when

- All tests are green locally and in CI, including the unprivileged steps.
- *Proof results* is filled in and committed.
- `run-tool` runs the three hand checks of task 14.
- The interface file matches the code.
