//! Helpers for tests that need a real `gpg` with a throwaway keyring.
#![allow(clippy::expect_used)] // test helpers: a failure here is a failed test

use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{EntryType, Gpg, SealReason, Session, Signing};

/// One write of the whole line, so that it is not interleaved with the output of tests running beside it.
pub fn skip(test: &str, missing: &str) {
    let line = format!("SKIPPED {test}: {missing}\n");
    eprint!("{line}");
}

/// A gpg home folder with one fresh signing key, removed on drop.
pub struct GpgHome {
    dir: tempfile::TempDir,
    gpg: Gpg,
    fingerprint: String,
}

impl GpgHome {
    /// `None` when gpg is not installed. The folder is under `/tmp` because gpg-agent's socket path must stay under
    /// 108 bytes.
    pub fn new(uid: &str) -> Option<GpgHome> {
        Gpg::find(None)?;
        let dir = tempfile::Builder::new().prefix("dfh-gpg-").tempdir_in("/tmp").ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).ok()?;
        }
        let made = Command::new("gpg")
            .arg("--homedir")
            .arg(dir.path())
            .args(["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key"])
            .args([uid, "ed25519", "sign", "never"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !made.success() {
            return None;
        }
        let listing = Command::new("gpg")
            .arg("--homedir")
            .arg(dir.path())
            .args(["--batch", "--list-keys", "--with-colons"])
            .output()
            .ok()?;
        let fingerprint = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("fpr:"))
            .and_then(|line| line.split(':').nth(8))?
            .to_string();
        let gpg = Gpg::find(Some(dir.path()))?;
        Some(GpgHome { dir, gpg, fingerprint })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    pub fn gpg(&self) -> Gpg {
        self.gpg.clone()
    }

    /// Imports the public key of `other`, without owner trust.
    pub fn import_public_from(&self, other: &GpgHome) -> std::io::Result<()> {
        let exported = other.gpg().export_public_keys(&[other.fingerprint()]).map_err(std::io::Error::other)?;
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(self.path())
            .args(["--batch", "--import"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("gpg stdin was not piped"))?;
        stdin.write_all(exported.as_bytes())?;
        drop(stdin);
        if child.wait()?.success() { Ok(()) } else { Err(std::io::Error::other("gpg could not import the key")) }
    }
}

impl Drop for GpgHome {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.dir.path())
            .args(["--kill", "gpg-agent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// An open session with exactly `entries` log lines: `session`, then alternating user and assistant messages.
/// Drop it before using the folder from another process.
pub fn sample_session(sessions_root: &Path, workdir: &Path, entries: usize) -> Session {
    let mut session = Session::create(sessions_root, workdir, json!({"sample": true})).expect("a new sample session");
    for n in 1..entries {
        let (role, text) = if n % 2 == 1 { ("user", "question") } else { ("assistant", "answer") };
        session
            .append(
                EntryType::Message,
                json!({"role": role, "content": [{"type": "text", "text": format!("{text} {n}")}]}),
            )
            .expect("a sample message");
    }
    session
}

/// Writes an unsigned seal over the log as it is now, dated `created_utc`, and returns its path.
pub fn write_unsigned_seal(session_dir: &Path, created_utc: &str) -> PathBuf {
    let (size, root) = crate::seal::log_state(session_dir).expect("a readable log");
    let none = Signing { gpg: None, key: None, seal_dir: None };
    crate::seal::write_seal_at(session_dir, size, &root, SealReason::Manual, created_utc, &none)
        .expect("an unsigned seal")
        .file
}
