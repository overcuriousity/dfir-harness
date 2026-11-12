#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::testkit::{GpgHome, sample_session, skip};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
        Some(Env {
            data: TempDir::new().unwrap(),
            config: TempDir::new().unwrap(),
            work: TempDir::new().unwrap(),
            gnupg,
        })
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
        let Output { stdout, stderr, status } = command.output().unwrap();
        Ran {
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
            code: status.code().unwrap(),
        }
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
fn later_stage_commands_say_when_they_arrive() {
    let Some(env) = Env::new(false) else { return };
    for (args, text) in [
        (&["run-tool"][..], "run-tool arrives in stage 2."),
        (&["sessions"][..], "sessions arrives in stage 4."),
        (&["hello"][..], "The agent arrives in stage 3."),
    ] {
        let ran = env.run(args);
        assert_eq!((ran.code, ran.stderr.trim_end()), (1, text));
    }
}
