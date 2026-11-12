//! The startup probe: one call at the level `auto`, whose report says what this machine offers.
//!
//! The call reads `/proc/self/status` with the built-in `read`: a program of the harness's own would need to be
//! visible and executable inside the view, a built-in needs nothing. Its result is not looked at, only the report.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{read_stdin, worker_command};
use crate::error::{Result, SandboxError, io};
use crate::protocol::{Applied, CallKind, FsView, LevelRequest, Limits, ToolRequest, WorkerReport, WorkerRequest};

/// The default `system_paths` of the configuration, for a probe that is given no view.
const SYSTEM_PATHS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"];
const LIMITS: Limits = Limits { memory_mb: 1024, pids: 64, timeout_s: 30, cgroup: None };

/// Prints the [`Applied`] of the probe's call as one line of JSON on stdout.
pub(super) fn run() -> ExitCode {
    let printed = probe().and_then(|applied| {
        let line = serde_json::to_string(&applied)?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{line}").and_then(|()| stdout.flush()).map_err(io("print the probe's result"))
    });
    match printed {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn probe() -> Result<Applied> {
    let given = read_stdin()?;
    let scratch = Scratch::create()?;
    let view = if given.iter().all(u8::is_ascii_whitespace) { scratch.view() } else { serde_json::from_slice(&given)? };
    let request = WorkerRequest {
        tool: ToolRequest::Read { path: "/proc/self/status".into(), offset: None, limit: None },
        call: CallKind::Analysis,
        level: LevelRequest::Auto,
        view,
        limits: LIMITS,
        env: BTreeMap::new(),
    };
    let mut child = worker_command(Path::new("/proc/self/exe"))
        .stdout(Stdio::null())
        .spawn()
        .map_err(io("start the probe's worker"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(&request)?).map_err(io("pass the request to the probe's worker"))?;
    }
    let output = child.wait_with_output().map_err(io("wait for the probe's worker"))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut lines: Vec<&str> = stderr.lines().collect();
    let report = lines.pop().and_then(|last| serde_json::from_str::<WorkerReport>(last).ok());
    // The worker's diagnostics, for whoever reads the probe's stderr.
    for line in lines {
        eprintln!("{line}");
    }
    report.map(|report| report.applied).ok_or(SandboxError::NoReport { stage: "probe's worker", status: output.status })
}

/// A working and a tools directory of the probe's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn create() -> Result<Self> {
        // Canonical: the sandbox refuses a link on the way to a path of its view.
        let base = std::env::temp_dir().canonicalize().map_err(io("find the temporary directory"))?;
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.subsec_nanos());
        let root = base.join(format!("dfh-probe-{}-{nanos:x}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).map_err(io(format!("create {}", root.display())))?;
        let scratch = Self(root);
        for dir in ["work", "tools"] {
            fs::create_dir(scratch.0.join(dir)).map_err(io(format!("create {}", scratch.0.join(dir).display())))?;
        }
        Ok(scratch)
    }

    fn view(&self) -> FsView {
        FsView {
            workdir: self.0.join("work"),
            ro_paths: vec![],
            tools_dir: self.0.join("tools"),
            outputs_dir: None,
            system_paths: SYSTEM_PATHS.iter().map(PathBuf::from).collect(),
            tmp_exec: false,
            masked: vec![],
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
