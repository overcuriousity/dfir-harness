//! The system's `gpg`, driven through its status lines, so keyrings, trust and pinentry work as the user set them up.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{Result, SessionError};

/// The outcome of checking one signature.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignatureCheck {
    pub valid: bool,
    pub status: String,
    pub signed_text: Option<String>,
    pub fingerprint: Option<String>,
    pub username: Option<String>,
    pub signature_timestamp: Option<i64>,
    pub trust: Option<String>,
    /// gpg found the signing key expired; with `valid`, the signature was made before that
    pub key_expired: bool,
    /// the subkey that signed, when it is not the primary key in `fingerprint`
    pub signing_subkey: Option<String>,
    pub key_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Gpg {
    binary: PathBuf,
    home: Option<PathBuf>,
    allow_tty: bool,
    no_pinentry: bool,
}

impl Gpg {
    /// The first `gpg` on `PATH` that is a file; a `PATH` entry that is empty or relative is skipped, so a `gpg` in
    /// the current directory is never run.
    pub fn find(home: Option<&Path>) -> Option<Gpg> {
        let path = std::env::var_os("PATH")?;
        let binary = std::env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("gpg"))
            .find(|candidate| candidate.is_file())?;
        Some(Gpg { binary, home: home.map(Path::to_path_buf), allow_tty: false, no_pinentry: false })
    }

    /// By default gpg gets `--no-tty` and never takes the terminal.
    pub fn allow_tty(mut self, allow: bool) -> Gpg {
        self.allow_tty = allow;
        self
    }

    /// `--pinentry-mode error`: signing then works only with a passphrase or PIN that gpg-agent has cached. For a
    /// caller that owns the terminal, where a terminal pinentry would draw over its screen and compete for keys.
    pub fn without_pinentry(mut self, without: bool) -> Gpg {
        self.no_pinentry = without;
        self
    }

    /// No `--pinentry-mode` unless [`Gpg::without_pinentry`]: gpg-agent's pinentry can still ask for the PIN of a
    /// hardware token.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.binary);
        command.args(["--batch", "--status-fd", "2"]);
        if !self.allow_tty {
            command.arg("--no-tty");
        }
        if self.no_pinentry {
            command.args(["--pinentry-mode", "error"]);
        }
        // gpg writes user IDs in its messages in the locale's charset unless told otherwise
        command.args(["--no-verbose", "--display-charset", "utf-8"]);
        if let Some(home) = &self.home {
            command.arg("--homedir").arg(home);
        }
        command.args(args);
        command
    }

    fn run(&self, args: &[&str], input: &[u8]) -> std::io::Result<GpgOutput> {
        run_program(self.command(args), input)
    }

    fn sign(&self, args: &[&str], key: &str, input: &[u8]) -> Result<String> {
        let mut all = args.to_vec();
        all.extend(["--local-user", key]);
        let output = self.run(&all, input).map_err(|e| SessionError::Gpg(e.to_string()))?;
        if !output.success || !output.has("SIG_CREATED") || output.stdout.is_empty() {
            return Err(SessionError::Gpg(failure_text(&output)));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    pub fn clearsign(&self, key: &str, text: &str) -> Result<String> {
        self.sign(&["--clearsign"], key, text.as_bytes())
    }

    pub fn detach_sign(&self, key: &str, data: &[u8]) -> Result<String> {
        self.sign(&["--armor", "--detach-sign"], key, data)
    }

    pub fn verify_clearsigned(&self, block: &str) -> SignatureCheck {
        // decrypting a clearsigned message returns the signed text and verifies the signature in one step
        match self.run(&["--decrypt"], block.as_bytes()) {
            Ok(output) => verify_result(&output),
            Err(e) => error_check(&e),
        }
    }

    /// The signature goes through a file, the data through stdin; `signed_text` stays `None`.
    pub fn verify_detached(&self, signature: &str, data: &[u8]) -> SignatureCheck {
        let file = match tempfile::NamedTempFile::new().and_then(|mut f| f.write_all(signature.as_bytes()).map(|()| f))
        {
            Ok(file) => file,
            Err(e) => return error_check(&e),
        };
        let path = file.path().display().to_string();
        match self.run(&["--verify", &path, "-"], data) {
            Ok(output) => SignatureCheck { signed_text: None, ..verify_result(&output) },
            Err(e) => error_check(&e),
        }
    }

    pub fn export_public_keys(&self, fingerprints: &[String]) -> Result<String> {
        if fingerprints.is_empty() {
            return Ok(String::new());
        }
        let mut args = vec!["--armor", "--export"];
        args.extend(fingerprints.iter().map(String::as_str));
        let output = self.run(&args, b"").map_err(|e| SessionError::Gpg(e.to_string()))?;
        if !output.success {
            return Err(SessionError::Gpg(failure_text(&output)));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn error_check(error: &std::io::Error) -> SignatureCheck {
    SignatureCheck { status: format!("error: {error}"), ..Default::default() }
}

fn failure_text(output: &GpgOutput) -> String {
    Some(gpg_error(&output.stderr)).filter(|text| !text.is_empty()).unwrap_or_else(|| "gpg gave no result".into())
}

/// gpg's own messages, without the machine-readable [GNUPG:] status lines
fn gpg_error(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("[GNUPG:]"))
        .collect::<Vec<_>>()
        .join("; ")
}

struct GpgOutput {
    stdout: Vec<u8>,
    stderr: String,
    status: Vec<(String, Vec<String>)>,
    /// the exit code was 0
    success: bool,
}

impl GpgOutput {
    fn has(&self, keyword: &str) -> bool {
        self.status.iter().any(|(key, _)| key == keyword)
    }
}

/// Runs a GnuPG program with `input` on stdin; its status lines are read from stderr (`--status-fd 2`).
fn run_program(mut command: Command, input: &[u8]) -> std::io::Result<GpgOutput> {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("gpg stdin was not piped"))?;
    let data = input.to_vec();
    // written from a thread, so a large input cannot deadlock against gpg's full output pipes
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let output = child.wait_with_output()?;
    let _ = writer.join();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let status = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] "))
        .map(|line| {
            let mut parts = line.trim_end_matches('\r').split(' ').map(str::to_string);
            let key = parts.next().unwrap_or_default();
            (key, parts.collect())
        })
        .collect();
    Ok(GpgOutput { stdout: output.stdout, stderr, status, success: output.status.success() })
}

/// Reads gpg's status lines into a verification result: valid means exactly one good signature, no bad one, and an
/// exit code that agrees.
fn verify_result(output: &GpgOutput) -> SignatureCheck {
    let mut result = SignatureCheck::default();
    let mut timestamp: Option<String> = None;
    // why the signature does not count
    let mut rejected: Option<&str> = None;
    let (mut good, mut validsig) = (0, 0);
    let (mut last_expiry, mut key_expiry) = (None, None);
    for (key, values) in &output.status {
        let first = values.first().cloned();
        let rest = || values.get(1..).map(|v| v.join(" ")).filter(|s| !s.is_empty());
        match key.as_str() {
            "GOODSIG" | "EXPKEYSIG" => {
                good += 1;
                if key == "EXPKEYSIG" {
                    result.key_expired = true;
                    key_expiry = last_expiry;
                }
                result.key_id = first;
                result.username = rest();
            }
            "BADSIG" | "EXPSIG" | "REVKEYSIG" => {
                rejected = Some(match key.as_str() {
                    "BADSIG" => "signature bad",
                    "EXPSIG" => "signature expired",
                    _ => "signing key was revoked",
                });
                result.key_id = first;
                result.username = rest();
            }
            "ERRSIG" => {
                result.key_id = first;
                rejected = Some(if values.get(5).map(String::as_str) == Some("9") {
                    "no public key"
                } else {
                    "signature error"
                });
            }
            "NO_PUBKEY" => {
                result.key_id = first;
                rejected = Some("no public key");
            }
            // gpg also says this of other expired subkeys; the last one before EXPKEYSIG is the signing key's
            "KEYEXPIRED" => last_expiry = first.and_then(|time| time.parse::<i64>().ok()),
            "VALIDSIG" => {
                validsig += 1;
                let primary = values.get(9).filter(|f| !f.is_empty()).or(values.first()).cloned();
                result.signing_subkey = first.filter(|signing| Some(signing) != primary.as_ref());
                result.fingerprint = primary;
                timestamp = values.get(2).cloned();
            }
            key if key.starts_with("TRUST_") => result.trust = Some(key.to_string()),
            _ => {}
        }
    }
    let made = timestamp.as_deref().and_then(|t| t.parse::<i64>().ok());
    result.signature_timestamp = made;
    if result.key_expired && made.zip(key_expiry).is_some_and(|(made, expiry)| made > expiry) {
        rejected = Some("signature made after the signing key expired");
    }
    result.valid = rejected.is_none() && good == 1 && validsig == 1 && output.success && !output.has("FAILURE");
    result.signed_text =
        if output.stdout.is_empty() { None } else { Some(String::from_utf8_lossy(&output.stdout).trim().to_string()) };
    result.status = if result.valid {
        "signature valid".to_string()
    } else if let Some(rejected) = rejected {
        rejected.to_string()
    } else if good > 1 || validsig > 1 {
        "more than one signature".to_string()
    } else if good > 0 || validsig > 0 {
        // gpg's own words would be a "Good signature" in a failure, in the user's locale
        "bad signature".to_string()
    } else {
        // gpg did not get as far as checking the signature: its error says why
        Some(gpg_error(&output.stderr)).filter(|e| !e.is_empty()).unwrap_or_else(|| "gpg gave no result".into())
    };
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args_of(gpg: &Gpg) -> Vec<String> {
        gpg.command(&["--clearsign"]).get_args().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    fn gpg(allow_tty: bool) -> Gpg {
        Gpg { binary: "gpg".into(), home: Some("/tmp/h".into()), allow_tty, no_pinentry: false }
    }

    #[test]
    fn without_pinentry_sets_the_error_mode() {
        let args = args_of(&gpg(false).without_pinentry(true));
        let at = args.iter().position(|a| a == "--pinentry-mode").unwrap();
        assert_eq!(args[at + 1], "error");
    }

    /// A key with a passphrase, and a pinentry that answers it and notes that it ran: by default the pinentry is
    /// asked and the signature made; without a pinentry it is never started and signing fails at once.
    #[test]
    fn without_pinentry_a_passphrase_that_is_not_cached_fails_without_starting_one() {
        use std::os::unix::fs::PermissionsExt;
        if Gpg::find(None).is_none() {
            eprintln!("SKIPPED without_pinentry_a_passphrase_that_is_not_cached_fails_without_starting_one: gpg");
            return;
        }
        // under /tmp: gpg-agent's socket path must stay short
        let home = tempfile::Builder::new().prefix("dfh-pin-").tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = home.path().join("pinentry-ran");
        let pinentry = home.path().join("pinentry");
        std::fs::write(
            &pinentry,
            format!(
                "#!/bin/sh\ntouch '{}'\necho OK\nwhile read -r line; do case \"$line\" in GETPIN*) echo 'D secret'; echo OK ;; \
                 BYE*) echo OK; exit 0 ;; *) echo OK ;; esac; done\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&pinentry, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(home.path().join("gpg-agent.conf"), format!("pinentry-program {}\n", pinentry.display()))
            .unwrap();
        let made = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args(["--batch", "--pinentry-mode", "loopback", "--passphrase", "secret", "--quick-gen-key"])
            .args(["Pin <pin@dfir-harness.invalid>", "ed25519", "sign", "never"])
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let kill_agent = || {
            let _ = Command::new("gpgconf").arg("--homedir").arg(home.path()).args(["--kill", "gpg-agent"]).status();
        };
        kill_agent(); // forget the passphrase the key was made with
        let gpg = Gpg::find(Some(home.path())).unwrap();
        let key = "pin@dfir-harness.invalid";

        let refused = gpg.clone().without_pinentry(true).clearsign(key, "payload");
        assert!(refused.is_err(), "{refused:?}");
        assert!(!marker.exists(), "a pinentry was started");

        let signed = gpg.clearsign(key, "payload");
        kill_agent();
        assert!(signed.is_ok_and(|block| block.contains("payload")));
        assert!(marker.exists(), "the default should ask the pinentry");
    }

    #[test]
    fn calls_are_batch_and_no_tty_with_the_home_and_never_set_a_pinentry_mode() {
        let args = args_of(&gpg(false));
        assert!(args.contains(&"--batch".into()) && args.contains(&"--no-tty".into()));
        assert!(!args.iter().any(|a| a.contains("pinentry")));
        assert_eq!(args[args.len() - 3..], ["--homedir", "/tmp/h", "--clearsign"]);
    }

    #[test]
    fn allowing_the_terminal_drops_no_tty_and_keeps_batch() {
        let args = args_of(&gpg(true));
        assert!(args.contains(&"--batch".into()) && !args.contains(&"--no-tty".into()));
        assert!(!args.iter().any(|a| a.contains("pinentry")));
    }

    #[test]
    fn gpg_error_drops_status_lines() {
        assert_eq!(
            gpg_error("[GNUPG:] NEWSIG\ngpg: can't connect to the keyboxd: IPC connect call failed\n"),
            "gpg: can't connect to the keyboxd: IPC connect call failed"
        );
    }

    #[test]
    fn invalid_signature_without_status_reports_gpg_error() {
        let output = GpgOutput {
            stdout: Vec::new(),
            stderr: "[GNUPG:] NEWSIG\ngpg: can't connect to the keyboxd: IPC connect call failed\n".into(),
            status: vec![("NEWSIG".into(), vec![])],
            success: false,
        };
        let result = verify_result(&output);
        assert!(!result.valid);
        assert_eq!(result.status, "gpg: can't connect to the keyboxd: IPC connect call failed");
    }

    /// gpg's output from status lines, without the `[GNUPG:] ` prefix.
    fn output(lines: &[&str], success: bool) -> GpgOutput {
        let status = lines
            .iter()
            .map(|line| {
                let mut parts = line.split(' ').map(str::to_string);
                (parts.next().unwrap(), parts.collect())
            })
            .collect();
        GpgOutput { stdout: b"text\n".to_vec(), stderr: String::new(), status, success }
    }

    const PRIMARY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SUBKEY: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn validsig(signing: &str, made: i64, primary: &str) -> String {
        format!("VALIDSIG {signing} 2020-01-15 {made} 0 4 0 22 10 01 {primary}")
    }

    #[test]
    fn expired_key_counts_for_signatures_made_before_its_expiry() {
        let valid = validsig(PRIMARY, 1000, PRIMARY);
        let result = verify_result(&output(&["KEYEXPIRED 2000", "EXPKEYSIG 1234 Name", &valid], true));
        assert!(result.valid && result.key_expired);
        assert_eq!(result.status, "signature valid");
        assert_eq!(result.username.as_deref(), Some("Name"));
    }

    #[test]
    fn expired_key_does_not_count_for_signatures_made_after_its_expiry() {
        let valid = validsig(PRIMARY, 3000, PRIMARY);
        let result = verify_result(&output(&["KEYEXPIRED 2000", "EXPKEYSIG 1234 Name", &valid], true));
        assert!(!result.valid);
        assert_eq!(result.status, "signature made after the signing key expired");
    }

    #[test]
    fn expired_key_without_a_known_expiry_counts() {
        let valid = validsig(PRIMARY, 3000, PRIMARY);
        assert!(verify_result(&output(&["EXPKEYSIG 1234 Name", &valid], true)).valid);
    }

    #[test]
    fn expiry_of_the_signing_key_is_the_line_before_expkeysig() {
        // lines about other subkeys come before and after
        let valid = validsig(SUBKEY, 1500, PRIMARY);
        let lines = ["KEYEXPIRED 1000", "KEYEXPIRED 2000", "EXPKEYSIG 1234 Name", &valid, "KEYEXPIRED 1000"];
        assert!(verify_result(&output(&lines, true)).valid);
        let lines = ["KEYEXPIRED 2000", "KEYEXPIRED 1000", "EXPKEYSIG 1234 Name", &valid];
        assert!(!verify_result(&output(&lines, true)).valid);
    }

    #[test]
    fn an_expired_subkey_next_to_a_good_signature_is_no_expired_key() {
        let valid = validsig(PRIMARY, 3000, PRIMARY);
        let result = verify_result(&output(&["KEYEXPIRED 2000", "GOODSIG 1234 Name", &valid], true));
        assert!(result.valid && !result.key_expired);
    }

    #[test]
    fn revoked_key_and_expired_signature_stay_invalid_and_say_why() {
        let valid = validsig(PRIMARY, 1000, PRIMARY);
        for (line, status) in
            [("REVKEYSIG 1234 Name", "signing key was revoked"), ("EXPSIG 1234 Name", "signature expired")]
        {
            let result = verify_result(&output(&[line, &valid, "TRUST_ULTIMATE 0 pgp"], true));
            assert!(!result.valid);
            assert_eq!(result.status, status);
        }
    }

    #[test]
    fn fingerprint_is_the_primary_key_with_the_subkey_beside_it() {
        let valid = validsig(SUBKEY, 1000, PRIMARY);
        let result = verify_result(&output(&["GOODSIG 1234 Name", &valid], true));
        assert_eq!(result.fingerprint.as_deref(), Some(PRIMARY));
        assert_eq!(result.signing_subkey.as_deref(), Some(SUBKEY));
    }

    #[test]
    fn fingerprint_of_a_primary_key_signature_is_unchanged() {
        let valid = validsig(PRIMARY, 1000, PRIMARY);
        let result = verify_result(&output(&["GOODSIG 1234 Name", &valid], true));
        assert_eq!(result.fingerprint.as_deref(), Some(PRIMARY));
        assert_eq!(result.signing_subkey, None);
    }

    #[test]
    fn fingerprint_falls_back_to_the_signing_key() {
        let result =
            verify_result(&output(&["GOODSIG 1234 Name", &format!("VALIDSIG {PRIMARY} 2020-01-15 1000")], true));
        assert_eq!(result.fingerprint.as_deref(), Some(PRIMARY));
        assert_eq!(result.signing_subkey, None);
    }

    #[test]
    fn only_exactly_one_good_signature_counts() {
        let valid = validsig(PRIMARY, 1000, PRIMARY);
        let other = validsig(SUBKEY, 1000, SUBKEY);
        let two = ["GOODSIG 1 A", &valid, "GOODSIG 2 B", &other];
        let result = verify_result(&output(&two, true));
        assert!(!result.valid);
        assert_eq!(result.status, "more than one signature");
        assert!(!verify_result(&output(&["GOODSIG 1 A", "BADSIG 2 B", &valid], false)).valid);
        assert!(!verify_result(&output(&["GOODSIG 1 A", "ERRSIG 2 22 10 01 1000 9", &valid], true)).valid);
        assert!(!verify_result(&output(&["GOODSIG 1 A"], true)).valid);
        assert!(!verify_result(&output(&[&valid], true)).valid);
    }

    #[test]
    fn a_good_signature_counts_only_if_gpg_exits_cleanly() {
        let valid = validsig(PRIMARY, 1000, PRIMARY);
        assert!(!verify_result(&output(&["GOODSIG 1 A", &valid], false)).valid);
        let failure = ["GOODSIG 1 A", &valid, "FAILURE gpg-exit 33554433"];
        assert!(!verify_result(&output(&failure, true)).valid);
        let mut failed = output(&["GOODSIG 1 A", &valid], false);
        failed.stderr = "[GNUPG:] GOODSIG 1 A\ngpg: Korrekte Signatur von \"A\"\n".into();
        assert_eq!(verify_result(&failed).status, "bad signature");
    }
}
