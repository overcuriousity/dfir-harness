#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use dfh_sandbox::{CallKind, FsView, LevelRequest, Limits, ToolRequest, WorkerReport, WorkerRequest, resolve_program};
use tempfile::TempDir;

/// The default `system_paths` of the configuration.
pub const SYSTEM_PATHS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"];

pub fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dfh-worker"));
    command.arg(dfh_sandbox::WORKER_ARG);
    command
}

/// One write of the whole line, so that it is not interleaved with the output of tests running beside it.
pub fn skip(test: &str, missing: &str) {
    let line = format!("SKIPPED {test}: {missing}\n");
    eprint!("{line}");
}

/// True when this process may create a user namespace, write its id maps and make its mounts private there;
/// the probe tries exactly these first steps of the namespace stage in a throwaway process.
pub fn userns_available() -> bool {
    worker()
        .arg("probe-userns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub fn host_python3() -> Option<PathBuf> {
    ["/usr/bin/python3", "/usr/local/bin/python3"].iter().map(PathBuf::from).find(|p| p.exists())
}

/// The working, read-only, tools and outputs directories of one test, side by side in `root`.
pub struct Dirs {
    pub root: TempDir,
    pub work: PathBuf,
    pub ro: PathBuf,
    pub tools: PathBuf,
    pub outputs: PathBuf,
}

/// Fresh directories under the cargo target directory: `/tmp` is replaced inside the sandbox.
pub fn sandbox_dirs() -> Dirs {
    sandbox_dirs_in(Path::new(env!("CARGO_TARGET_TMPDIR")))
}

pub fn sandbox_dirs_in(parent: &Path) -> Dirs {
    let root = tempfile::Builder::new().prefix("sandbox-").tempdir_in(parent).unwrap();
    let base = root.path().canonicalize().unwrap();
    let [work, ro, tools, outputs] = ["work", "ro", "tools", "outputs"].map(|name| base.join(name));
    for dir in [&work, &ro, &tools, &outputs] {
        fs::create_dir(dir).unwrap();
    }
    Dirs { root, work, ro, tools, outputs }
}

impl Dirs {
    pub fn view(&self) -> FsView {
        FsView {
            workdir: self.work.clone(),
            ro_paths: vec![self.ro.clone()],
            tools_dir: self.tools.clone(),
            outputs_dir: Some(self.outputs.clone()),
            system_paths: SYSTEM_PATHS.iter().map(PathBuf::from).collect(),
            tmp_exec: false,
            masked: vec![],
        }
    }

    /// An analysis call of `argv`, resolved as the harness resolves it.
    pub fn exec(&self, argv: &[&str]) -> WorkerRequest {
        request(self.view(), argv)
    }
}

pub fn request(view: FsView, argv: &[&str]) -> WorkerRequest {
    let program =
        resolve_program(argv[0], &view).unwrap_or_else(|e| panic!("{} resolves to no program: {e:?}", argv[0])).path;
    WorkerRequest {
        tool: ToolRequest::Exec { program, argv: argv.iter().map(|arg| arg.to_string()).collect() },
        call: CallKind::Analysis,
        level: LevelRequest::Auto,
        view,
        limits: Limits { memory_mb: 1024, pids: 256, timeout_s: 30, cgroup: None },
        env: BTreeMap::new(),
    }
}

/// Runs one request through the worker binary; returns its stdout and the report on the last line of stderr.
/// `DFH_CANARY=1` is set on the worker so that tests can check nothing of the caller's environment passes.
pub fn run(request: &WorkerRequest) -> (Vec<u8>, WorkerReport) {
    run_command(dfh_sandbox::worker_command(Path::new(env!("CARGO_BIN_EXE_dfh-worker"))), request)
}

/// [`run`] with a command of the caller's, which must start the worker with piped stdio.
pub fn run_command(mut command: Command, request: &WorkerRequest) -> (Vec<u8>, WorkerReport) {
    let mut child = command.env("DFH_CANARY", "1").spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&serde_json::to_vec(request).unwrap()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "worker failed: {:?}\n{stderr}", out.status);
    let last = stderr.lines().last().unwrap_or_else(|| panic!("no report on stderr"));
    let report = serde_json::from_str(last).unwrap_or_else(|e| panic!("no report ({e}) in:\n{stderr}"));
    (out.stdout, report)
}

/// `/bin/sh -c script` as an analysis call; returns the combined output and the report.
pub fn sh(dirs: &Dirs, script: &str) -> (String, WorkerReport) {
    let (out, report) = run(&dirs.exec(&["sh", "-c", script]));
    (String::from_utf8_lossy(&out).into_owned(), report)
}

/// True when this kernel enforces Landlock: a throwaway thread restricts itself, which leaves the others alone.
pub fn landlock_enforced() -> bool {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetStatus};
    std::thread::spawn(|| {
        let status = Ruleset::default().handle_access(AccessFs::from_all(ABI::V1))?.create()?.restrict_self()?;
        Ok::<_, landlock::RulesetError>(status.ruleset != RulesetStatus::NotEnforced)
    })
    .join()
    .is_ok_and(|enforced| enforced.unwrap_or(false))
}

/// A `sleep 300` whose duration carries this test's marker, so that the check below finds only its own.
pub fn marked_sleep(marker: &str) -> String {
    format!("sleep 300.{}{marker}", std::process::id())
}

/// Processes on the host whose command line is exactly `command`.
pub fn processes_running(command: &str) -> Vec<u32> {
    let wanted: Vec<u8> = command.split(' ').flat_map(|arg| arg.bytes().chain([0])).collect();
    let Ok(entries) = fs::read_dir("/proc") else { return vec![] };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| cmdline == wanted))
        .collect()
}

pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "timed out waiting until {what}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A stand-in for the harness's proxy: a Unix socket in `dir` that answers every connection with `pong\n`. Its
/// thread ends with the test process.
pub fn pong_proxy(dir: &Path) -> PathBuf {
    let path = dir.canonicalize().unwrap().join("proxy.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"pong\n");
        }
    });
    path
}

/// A port of the host's loopback that nothing listened on a moment ago: a call without a network namespace
/// listens on the host's loopback, where calls of tests that run at the same time must not collide.
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
