#![allow(dead_code)]

use std::process::{Command, Stdio};

pub fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dfh-worker"));
    command.arg(dfh_sandbox::WORKER_ARG);
    command
}

pub fn skip(test: &str, missing: &str) {
    eprintln!("SKIPPED {test}: {missing}");
}

/// True when this process may create a user namespace; the probe only tries the first `unshare`.
pub fn userns_available() -> bool {
    worker()
        .arg("probe-userns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
