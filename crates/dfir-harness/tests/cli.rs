#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::testkit::{GpgHome, sample_session, skip};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

struct Env {
    data: TempDir,
    config: TempDir,
    work: TempDir,
    gnupg: Option<GpgHome>,
}

struct Ran {
    stdout: String,
    stderr: String,
    code: i32,
}

impl Ran {
    fn last_line(&self) -> &str {
        self.stdout.lines().last().unwrap_or("")
    }
}

impl Env {
    fn new(with_key: bool) -> Option<Env> {
        let gnupg = if with_key { Some(GpgHome::new("Examiner <e@dfir-harness.invalid>")?) } else { None };
        // Not under /tmp, where `run-tool` refuses a working, tools or sessions directory.
        let tempdir = || tempfile::Builder::new().prefix("cli-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        Some(Env { data: tempdir(), config: tempdir(), work: tempdir(), gnupg })
    }

    fn sessions_root(&self) -> PathBuf {
        self.data.path().join("dfir-harness").join("sessions")
    }

    fn write_config(&self, text: &str) {
        let dir = self.config.path().join("dfir-harness");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), text).unwrap();
    }

    fn configure_key(&self, seal_dir: Option<&Path>) {
        let key = self.gnupg.as_ref().unwrap().fingerprint();
        let mut text = format!("[log]\ngpg_key = \"{key}\"\n");
        if let Some(dir) = seal_dir {
            text.push_str(&format!("seal_dir = \"{}\"\n", dir.display()));
        }
        self.write_config(&text);
    }

    /// Creates a session of `entries` lines and returns its id and directory.
    fn session(&self, entries: usize) -> (String, PathBuf) {
        let session = sample_session(&self.sessions_root(), self.work.path(), entries);
        (session.id().to_string(), session.dir().to_path_buf())
    }

    fn run(&self, args: &[&str]) -> Ran {
        let Output { stdout, stderr, status } = self.command(args).output().unwrap();
        Ran {
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
            code: status.code().unwrap(),
        }
    }

    /// `args` in the working directory with `input` on stdin.
    fn run_with_stdin(&self, args: &[&str], input: &str) -> Ran {
        let mut child = self
            .command(args)
            .current_dir(self.work.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let Output { stdout, stderr, status } = child.wait_with_output().unwrap();
        Ran {
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
            code: status.code().unwrap(),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dfir-harness"));
        command
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("XDG_DATA_HOME", self.data.path())
            .env("XDG_CONFIG_HOME", self.config.path());
        if let Some(home) = &self.gnupg {
            command.env("GNUPGHOME", home.path());
        }
        command
    }
}

fn keyed() -> Option<Env> {
    let env = Env::new(true);
    if env.is_none() {
        skip("cli", "gpg");
    }
    env
}

fn rewrite_log(dir: &Path, from: &str, to: &str) {
    let log = dir.join("log.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains(from));
    std::fs::write(&log, text.replacen(from, to, 1)).unwrap();
}

#[test]
fn seal_then_verify_succeeds_for_a_session_written_by_a_test() {
    let Some(env) = keyed() else { return };
    env.configure_key(None);
    let (id, dir) = env.session(6);
    let sealed = env.run(&["seal", &id]);
    assert_eq!(sealed.code, 0, "{}", sealed.stderr);
    let fingerprint = env.gnupg.as_ref().unwrap().fingerprint();
    let prefix = format!("Sealed 6 entries, signed by {fingerprint}: ");
    assert!(sealed.stdout.starts_with(&prefix), "{}", sealed.stdout);
    let file = sealed.stdout.trim_end().strip_prefix(&prefix).unwrap();
    assert!(Path::new(file).starts_with(dir.join("seals")) && Path::new(file).is_file(), "{file}");
    let verified = env.run(&["verify", &id]);
    assert_eq!((verified.code, verified.last_line()), (0, "RESULT OK entries=6 seals=1"), "{}", verified.stdout);
}

#[test]
fn verify_exits_1_and_names_the_failure_after_a_line_was_changed() {
    let Some(env) = keyed() else { return };
    env.configure_key(None);
    let (id, dir) = env.session(6);
    assert_eq!(env.run(&["seal", &id]).code, 0);
    rewrite_log(&dir, "question 1", "question X");
    let verified = env.run(&["verify", &id]);
    assert_eq!(verified.code, 1, "{}", verified.stdout);
    assert!(verified.stdout.contains("FAIL seal_mismatch:"), "{}", verified.stdout);
}

#[test]
fn verify_exits_0_with_warnings_only() {
    let Some(env) = keyed() else { return };
    env.configure_key(None);
    let (id, _) = env.session(6);
    let verified = env.run(&["verify", &id]);
    assert_eq!(verified.code, 0, "{}", verified.stdout);
    assert!(verified.stdout.contains("WARN"), "{}", verified.stdout);
    assert_eq!(verified.last_line(), "RESULT WARN entries=6 seals=0");
}

#[test]
fn verify_accepts_a_path_an_id_and_a_unique_prefix() {
    let Some(env) = keyed() else { return };
    let (id, dir) = env.session(3);
    for arg in [dir.to_str().unwrap(), id.as_str(), &id[..8]] {
        let verified = env.run(&["verify", arg]);
        assert_eq!((verified.code, verified.last_line()), (0, "RESULT WARN entries=3 seals=0"), "{arg}");
    }
}

#[test]
fn an_ambiguous_prefix_is_refused_and_lists_both_sessions() {
    let Some(env) = keyed() else { return };
    let (a, dir) = env.session(2);
    // another session id with the same first eight characters
    let b = format!("{}{}", &a[..35], if a.ends_with('0') { '1' } else { '0' });
    let twin = dir.with_file_name(dir.file_name().unwrap().to_string_lossy().replace(&a, &b));
    let copied = Command::new("cp").arg("-r").arg(&dir).arg(&twin).status().unwrap();
    assert!(copied.success());
    let verified = env.run(&["verify", &a[..8]]);
    assert_eq!(verified.code, 1);
    assert!(verified.stderr.contains(&a) && verified.stderr.contains(&b), "{}", verified.stderr);
    assert_eq!(verified.stderr.trim_end().lines().count(), 1);
}

#[test]
fn export_writes_a_folder_that_its_own_verify_py_accepts() {
    let Some(env) = keyed() else { return };
    env.configure_key(None);
    let (id, _) = env.session(6);
    let out = env.work.path().join("evidence-out");
    let exported = env.run(&["export", &id, "--out", out.to_str().unwrap()]);
    assert_eq!(exported.code, 0, "{}", exported.stderr);
    assert!(out.join("verify.py").is_file() && out.join("session/log.jsonl").is_file());
    let checked = Command::new("python3")
        .arg("-I")
        .arg(out.join("verify.py"))
        .env("GNUPGHOME", env.gnupg.as_ref().unwrap().path())
        .current_dir(env.work.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&checked.stdout);
    assert_eq!(checked.status.code(), Some(0), "{stdout}{}", String::from_utf8_lossy(&checked.stderr));
}

#[test]
fn seal_without_a_configured_key_writes_an_unsigned_seal_and_says_so() {
    let Some(env) = Env::new(false) else { return };
    let (id, dir) = env.session(6);
    let sealed = env.run(&["seal", &id]);
    assert_eq!(sealed.code, 0, "{}", sealed.stderr);
    assert!(sealed.stdout.starts_with("Sealed 6 entries, unsigned: "), "{}", sealed.stdout);
    let file = sealed.stdout.trim_end().strip_prefix("Sealed 6 entries, unsigned: ").unwrap();
    assert!(file.ends_with(".json") && Path::new(file).starts_with(dir.join("seals")), "{file}");
}

#[test]
fn seal_sign_unsigned_signs_what_was_left_unsigned() {
    let Some(env) = keyed() else { return };
    let (id, dir) = env.session(6);
    assert_eq!(env.run(&["seal", &id]).code, 0);
    let refused = env.run(&["seal", &id, "--sign-unsigned"]);
    assert_eq!(refused.code, 1);
    assert!(refused.stderr.contains("log.gpg_key"), "{}", refused.stderr);
    assert_eq!(refused.stderr.trim_end().lines().count(), 1);

    env.configure_key(None);
    let signed = env.run(&["seal", &id, "--sign-unsigned"]);
    assert_eq!(signed.code, 0, "{}", signed.stderr);
    assert_eq!(signed.stdout.lines().count(), 1, "{}", signed.stdout);
    assert!(signed.stdout.trim_end().ends_with(".asc"), "{}", signed.stdout);
    let names: Vec<String> = std::fs::read_dir(dir.join("seals"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| n.ends_with(".asc")), "{names:?}");
    let verified = env.run(&["verify", &id]);
    assert_eq!((verified.code, verified.last_line()), (0, "RESULT OK entries=6 seals=1"), "{}", verified.stdout);
}

#[test]
fn the_seal_folder_from_the_config_receives_a_copy() {
    let Some(env) = keyed() else { return };
    let seal_dir = TempDir::new().unwrap();
    env.configure_key(Some(seal_dir.path()));
    let (id, _) = env.session(6);
    let sealed = env.run(&["seal", &id]);
    assert_eq!(sealed.code, 0, "{}", sealed.stderr);
    let file = sealed.stdout.trim_end().rsplit(": ").next().unwrap();
    let name = Path::new(file).file_name().unwrap();
    assert!(seal_dir.path().join(&id).join(name).is_file());
}

#[test]
fn an_error_is_one_sentence_on_stderr_and_exit_code_1() {
    let Some(env) = Env::new(false) else { return };
    let ran = env.run(&["verify", "nosuchid"]);
    assert_eq!(ran.code, 1);
    assert_eq!(ran.stderr, "No session matches `nosuchid`.\n");
    assert_eq!(ran.stdout, "");
}

#[test]
fn a_usage_error_exits_2() {
    let Some(env) = Env::new(false) else { return };
    let (id, _) = env.session(2);
    assert_eq!(env.run(&["export", &id]).code, 2);
}

#[test]
fn the_interface_is_the_mode_when_no_other_is_named() {
    let Some(env) = Env::new(false) else { return };
    let ran = env.run(&["hello"]);
    assert_eq!((ran.code, ran.stderr.trim_end()), (1, "No terminal: use -p or --mode json|rpc."));
}

#[test]
fn run_flags_before_a_subcommand_select_it_and_apply_to_it() {
    let Some(env) = Env::new(false) else { return };
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_with_stdin(&["--sandbox", "off", "run-tool"], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 ok]\nhello"), "{}", ran.stdout);
    assert!(ran.stderr.lines().any(|line| line == "sandbox: off"), "{}", ran.stderr);
    let ran = env.run(&["--sandbox", "off", "hello"]);
    assert_eq!((ran.code, ran.stderr.trim_end()), (1, "No terminal: use -p or --mode json|rpc."));
}

#[test]
fn an_option_of_the_agent_before_a_subcommand_it_does_not_apply_to_is_a_usage_error() {
    let Some(env) = Env::new(false) else { return };
    let (id, _) = env.session(2);
    for args in [&["--model", "m", "verify", &id][..], &["--sandbox", "off", "verify", &id], &["-p", "run-tool"]] {
        let ran = env.run(args);
        assert_eq!(ran.code, 2, "{args:?}: {}\n{}", ran.stdout, ran.stderr);
    }
}

#[test]
fn verify_into_a_closed_pipe_exits_quietly_with_its_verdict() {
    let Some(env) = Env::new(false) else { return };
    let (id, dir) = env.session(6);
    // A pipe whose reader is gone before the first write, as with `| head -c1` that has its byte.
    let closed = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = env.command(args).stdout(writer).stderr(Stdio::piped()).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        (output.status.code(), stderr)
    };
    for args in [&["verify", &id][..], &["seal", &id]] {
        let (code, stderr) = closed(args);
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
    }
    // The exit code of `verify` is its verdict, whoever reads its report.
    rewrite_log(&dir, "question 1", "question X");
    assert_eq!(env.run(&["verify", &id]).code, 1);
    let (code, stderr) = closed(&["verify", &id]);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stderr, "");
}

/// A signed export of a sealed six-entry session, in `<work>/evidence-out`.
fn exported(env: &Env) -> (String, PathBuf, PathBuf) {
    env.configure_key(None);
    let (id, dir) = env.session(6);
    let out = env.work.path().join("evidence-out");
    let ran = env.run(&["export", &id, "--out", out.to_str().unwrap()]);
    assert_eq!((ran.code, ran.stderr.as_str()), (0, ""), "{}", ran.stdout);
    (id, dir, out)
}

#[test]
fn verify_of_an_export_folder_checks_its_manifest() {
    let Some(env) = keyed() else { return };
    let (_, _, out) = exported(&env);
    let verified = env.run(&["verify", out.to_str().unwrap()]);
    assert_eq!((verified.code, verified.last_line()), (0, "RESULT OK entries=6 seals=1"), "{}", verified.stdout);
    common_append(&out.join("verify.py"), b"# changed\n");
    let verified = env.run(&["verify", out.to_str().unwrap()]);
    assert_eq!(verified.code, 1, "{}", verified.stdout);
    assert!(
        verified.stdout.contains("FAIL manifest_mismatch: verify.py has changed since the export"),
        "{}",
        verified.stdout
    );
}

#[test]
fn seal_and_export_refuse_an_export_folder() {
    let Some(env) = keyed() else { return };
    let (_, _, out) = exported(&env);
    let expected = format!("{} is an export folder; seal or export the original session.\n", out.display());
    let again = env.work.path().join("again");
    for args in [
        vec!["seal", out.to_str().unwrap()],
        vec!["seal", out.to_str().unwrap(), "--sign-unsigned"],
        vec!["export", out.to_str().unwrap(), "--out", again.to_str().unwrap()],
    ] {
        let ran = env.run(&args);
        assert_eq!((ran.code, ran.stderr.as_str(), ran.stdout.as_str()), (1, expected.as_str(), ""), "{args:?}");
    }
    assert!(!again.exists() && !out.join("seals").exists());
}

#[test]
fn verify_takes_the_seal_folder_from_the_command_line_over_the_config() {
    let Some(env) = keyed() else { return };
    let seal_dir = TempDir::new().unwrap();
    env.configure_key(Some(seal_dir.path()));
    let (id, _) = env.session(6);
    assert_eq!(env.run(&["seal", &id]).code, 0);
    assert_eq!(env.run(&["verify", &id]).last_line(), "RESULT OK entries=6 seals=1");

    let unmounted = seal_dir.path().join("unmounted");
    env.configure_key(Some(&unmounted));
    let verified = env.run(&["verify", &id]);
    assert_eq!((verified.code, verified.last_line()), (0, "RESULT WARN entries=6 seals=1"), "{}", verified.stdout);
    let warnings: Vec<&str> = verified.stdout.lines().filter(|line| line.starts_with("WARN ")).collect();
    assert_eq!(
        warnings,
        [format!(
            "WARN seal_copy_missing: the seal folder {} does not exist, so no seal copy was checked",
            unmounted.display()
        )]
    );

    for args in
        [vec!["verify", &id, "--seal-dir", seal_dir.path().to_str().unwrap()], vec!["verify", &id, "--no-seal-dir"]]
    {
        let verified = env.run(&args);
        assert_eq!(
            (verified.code, verified.last_line()),
            (0, "RESULT OK entries=6 seals=1"),
            "{args:?}\n{}",
            verified.stdout
        );
    }
    let both = env.run(&["verify", &id, "--no-seal-dir", "--seal-dir", seal_dir.path().to_str().unwrap()]);
    assert_eq!(both.code, 2, "{}", both.stderr);
}

#[test]
fn no_seal_dir_lets_a_colleagues_unsigned_session_verify_without_session_unknown() {
    let Some(env) = Env::new(false) else { return };
    let seal_dir = TempDir::new().unwrap();
    env.write_config(&format!("[log]\nseal_dir = \"{}\"\n", seal_dir.path().display()));
    let (id, dir) = env.session(6);
    assert_eq!(env.run(&["seal", &id]).code, 0);
    // renamed, the folder no longer names its session, and an unsigned seal is no one's word for it
    let theirs = env.work.path().join("from-a-colleague");
    std::fs::rename(&dir, &theirs).unwrap();
    let checked = env.run(&["verify", theirs.to_str().unwrap()]);
    assert!(checked.stdout.contains("FAIL session_unknown:"), "{}", checked.stdout);
    let checked = env.run(&["verify", theirs.to_str().unwrap(), "--no-seal-dir"]);
    assert_eq!((checked.code, checked.last_line()), (0, "RESULT WARN entries=6 seals=1"), "{}", checked.stdout);
    assert!(checked.stdout.starts_with("WARN seal_unsigned: "), "{}", checked.stdout);
}

#[test]
fn sign_unsigned_with_nothing_to_sign_says_so() {
    let Some(env) = keyed() else { return };
    env.configure_key(None);
    let (id, _) = env.session(3);
    assert_eq!(env.run(&["seal", &id]).code, 0);
    let ran = env.run(&["seal", &id, "--sign-unsigned"]);
    assert_eq!((ran.code, ran.stdout.as_str(), ran.stderr.as_str()), (0, "No unsigned seals.\n", ""));
}

#[test]
fn export_prints_the_warnings_of_a_key_that_cannot_sign() {
    let Some(env) = keyed() else { return };
    env.write_config("[log]\ngpg_key = \"0000000000000000000000000000000000000000\"\n");
    let (id, _) = env.session(3);
    let out = env.work.path().join("out");
    let ran = env.run(&["export", &id, "--out", out.to_str().unwrap()]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let lines: Vec<&str> = ran.stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{}", ran.stderr);
    assert!(lines[0].starts_with("The seal was written unsigned ("), "{}", lines[0]);
    assert!(lines[1].starts_with("The manifest was written unsigned ("), "{}", lines[1]);
    assert!(ran.stdout.contains("manifest unsigned"), "{}", ran.stdout);
}

fn common_append(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(bytes).unwrap();
}

#[test]
fn version_names_the_cargo_version_the_target_and_the_commit() {
    let env = Env::new(false).unwrap();
    let ran = env.run(&["--version"]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let line = ran.stdout.trim_end();
    let rest = line.strip_prefix(&format!("dfir-harness {} (", env!("CARGO_PKG_VERSION"))).expect(line);
    let (target, commit) = rest.strip_suffix(')').and_then(|r| r.split_once(", ")).expect(line);
    assert!(target.contains("-linux-"), "{line}");
    assert!(commit == "source" || (commit.len() >= 7 && commit.bytes().all(|b| b.is_ascii_hexdigit())), "{line}");
}
