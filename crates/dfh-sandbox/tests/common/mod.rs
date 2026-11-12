#![allow(dead_code)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dfh-worker"));
    command.arg(dfh_sandbox::WORKER_ARG);
    command
}

pub fn skip(test: &str, missing: &str) {
    eprintln!("SKIPPED {test}: {missing}");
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
