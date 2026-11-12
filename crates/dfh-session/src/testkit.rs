//! Helpers for tests that need a real `gpg` with a throwaway keyring.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::Gpg;

pub fn skip(test: &str, missing: &str) {
    eprintln!("SKIPPED {test}: {missing}");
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
