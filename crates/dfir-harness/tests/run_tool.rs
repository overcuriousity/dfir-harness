#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_dfir-harness");

struct Env {
    config: PathBuf,
    data: TempDir,
    work: TempDir,
    _config_root: Option<TempDir>,
}

struct Ran {
    stdout: String,
    stderr: String,
    code: i32,
}

impl Ran {
    /// The directory named by the `session: ` line on stderr.
    fn session_dir(&self) -> PathBuf {
        let line = self.stderr.lines().find_map(|line| line.strip_prefix("session: "));
        PathBuf::from(line.unwrap_or_else(|| panic!("no session line in {}", self.stderr)))
    }

    fn entries(&self) -> Vec<Value> {
        let log = std::fs::read_to_string(self.session_dir().join("log.jsonl")).unwrap();
        log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    fn entry(&self, ty: &str) -> Value {
        self.entries().into_iter().find(|entry| entry["type"] == ty).unwrap()
    }
}

fn tempdir() -> TempDir {
    tempfile::Builder::new().prefix("run-tool-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

impl Env {
    fn new() -> Env {
        let root = tempdir();
        Env { config: root.path().to_path_buf(), data: tempdir(), work: tempdir(), _config_root: Some(root) }
    }

    /// The configuration directory inside the working directory.
    fn with_config_in_workdir() -> Env {
        let work = tempdir();
        let config = work.path().join("cfg");
        std::fs::create_dir(&config).unwrap();
        Env { config, data: tempdir(), work, _config_root: None }
    }

    fn harness_config_dir(&self) -> PathBuf {
        self.config.join("dfir-harness")
    }

    fn allow(&self, programs: &[&str]) {
        std::fs::create_dir_all(self.harness_config_dir()).unwrap();
        let list: Vec<String> = programs.iter().map(|p| format!("\"{p}\"")).collect();
        std::fs::write(
            self.harness_config_dir().join("allow.toml"),
            format!("[always]\nprograms = [{}]\n", list.join(", ")),
        )
        .unwrap();
    }

    fn command(&self, args: &[&OsStr]) -> Command {
        // A session of its own has no controlling terminal, so the approver cannot open /dev/tty even when the
        // tests run from one.
        let setsid = ["/usr/bin/setsid", "/bin/setsid"].into_iter().find(|path| Path::new(path).exists());
        let mut command = match setsid {
            Some(setsid) => {
                let mut command = Command::new(setsid);
                command.arg("--wait").arg(BIN);
                command
            }
            None => Command::new(BIN),
        };
        command
            .args(args)
            .current_dir(self.work.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("XDG_DATA_HOME", self.data.path())
            .env("XDG_CONFIG_HOME", &self.config);
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Ran {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let mut child =
            self.command(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        Ran {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
            code: output.status.code().unwrap(),
        }
    }

    fn run_tool(&self, extra: &[&str], call: &str) -> Ran {
        let mut args = vec!["run-tool"];
        args.extend_from_slice(extra);
        self.run(&args, call)
    }
}

fn host_uid() -> String {
    let output = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

#[test]
fn run_tool_executes_a_built_in_program_in_the_sandbox() {
    let env = Env::new();
    env.allow(&["id"]);
    let ran = env.run_tool(&[], r#"{"tool":"exec","argv":["id","-u"]}"#);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    let lines: Vec<&str> = ran.stdout.lines().collect();
    assert!(lines[0].starts_with("[t1 exit=0 "), "{}", ran.stdout);
    assert_eq!(lines[1..], [host_uid().as_str()], "{}", ran.stdout);
    assert!(ran.stdout.ends_with('\n'));
    assert!(ran.stderr.lines().any(|line| line.starts_with("sandbox: ")), "{}", ran.stderr);
    assert!(ran.session_dir().join("log.jsonl").is_file(), "{}", ran.stderr);
}

#[test]
fn run_tool_reads_a_file() {
    let env = Env::new();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&[], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 ok]\n"), "{}", ran.stdout);
    assert!(ran.stdout.contains("hello"), "{}", ran.stdout);
}

#[test]
fn run_tool_denies_what_would_ask_when_there_is_no_terminal() {
    let env = Env::new();
    let ran = env.run_tool(&[], r#"{"tool":"exec","argv":["python3","-c","print(1)"]}"#);
    assert_eq!(ran.code, 1, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 denied]"), "{}", ran.stdout);
    assert_eq!(ran.entry("tool_call")["data"]["policy"]["by"], "no_approver");
}

#[test]
fn on_a_terminal_a_line_typed_before_the_question_appeared_does_not_answer_it() {
    // script(1) gives the harness a real controlling terminal and types what arrives on its own stdin.
    let Some(script) = ["/usr/bin/script", "/bin/script"].into_iter().find(|path| Path::new(path).exists()) else {
        eprintln!("SKIPPED: script(1), to run the harness on a terminal");
        return;
    };
    let env = Env::new();
    let call = env.data.path().join("call.json");
    std::fs::write(&call, r#"{"tool":"exec","argv":["sh","-c","echo ran"]}"#).unwrap();
    let mut command = Command::new(script);
    command
        .args(["-qec", &format!("'{BIN}' run-tool < '{}'", call.display()), "/dev/null"])
        .current_dir(env.work.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("XDG_DATA_HOME", env.data.path())
        .env("XDG_CONFIG_HOME", &env.config);
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut typed = child.stdin.take().unwrap();
    typed.write_all(b"o\n").unwrap();
    let mut screen = child.stdout.take().unwrap();
    let mut shown = Vec::new();
    let mut byte = [0u8; 1];
    while !shown.ends_with(b"[n]o: ") {
        assert_eq!(screen.read(&mut byte).unwrap(), 1, "no question: {}", String::from_utf8_lossy(&shown));
        shown.push(byte[0]);
    }
    typed.write_all(b"n later\n").unwrap();
    screen.read_to_end(&mut shown).unwrap();
    let shown = String::from_utf8_lossy(&shown);
    assert_eq!(child.wait().unwrap().code(), Some(1), "{shown}");
    assert!(shown.contains("Run sh -c 'echo ran'? ") && shown.contains("[t1 denied]"), "{shown}");
    assert!(shown.contains("Denied by the user: later") && !shown.contains("exit=0"), "{shown}");
}

#[test]
fn run_tool_with_ro_cannot_write_the_input() {
    let env = Env::new();
    let input = env.work.path().join("evidence");
    std::fs::create_dir(&input).unwrap();
    let target = input.join("f");
    let call = serde_json::json!({"tool": "write", "path": target, "content": "x"}).to_string();
    let ran = env.run_tool(&["--ro", input.to_str().unwrap()], &call);
    assert_eq!(ran.code, 1, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 denied]"), "{}", ran.stdout);
    assert!(!target.exists());
}

#[test]
fn the_session_written_by_run_tool_verifies() {
    let env = Env::new();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&[], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let types: Vec<String> = ran.entries().iter().map(|entry| entry["type"].as_str().unwrap().to_string()).collect();
    assert_eq!(types, ["session", "tool_call", "tool_result", "close"]);
    let dir = ran.session_dir();
    let verified = env.run(&["verify", dir.to_str().unwrap()], "");
    assert_eq!(verified.code, 0, "{}\n{}", verified.stdout, verified.stderr);
}

#[test]
fn the_session_entry_has_every_key_of_its_interface() {
    let env = Env::new();
    let input = env.work.path().join("evidence");
    std::fs::create_dir(&input).unwrap();
    let ran = env.run_tool(
        &["--ro", input.to_str().unwrap(), "--profile", "triage", "--network", "off", "--sandbox", "auto"],
        r#"{"tool":"read","path":"evidence"}"#,
    );
    let data = &ran.entry("session")["data"];
    let keys: BTreeSet<&str> = data.as_object().unwrap().keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "harness",
        "host",
        "user",
        "workdir",
        "ro_paths",
        "profile",
        "sandbox",
        "network",
        "model",
        "system_prompt",
        "builder",
        "session_id",
    ]
    .into();
    assert_eq!(keys, expected);
    assert_eq!(data["harness"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["harness"]["binary_sha256"].as_str().unwrap().len(), 64);
    let workdir = env.work.path().canonicalize().unwrap();
    assert_eq!(data["workdir"], workdir.to_str().unwrap());
    assert_eq!(data["ro_paths"], serde_json::json!([input.canonicalize().unwrap()]));
    assert_eq!((data["profile"].as_str(), data["network"].as_str()), (Some("triage"), Some("off")));
    assert_eq!(data["sandbox"]["requested"], "auto");
    assert!(data["sandbox"]["available"]["level"].is_string(), "{data}");
    assert!(data["model"].is_null() && data["system_prompt"].is_null(), "{data}");
}

#[test]
fn a_seal_directory_that_does_not_exist_is_not_created_by_run_tool() {
    let env = Env::new();
    // As on an unplugged drive: the folder above it exists, the seal folder does not.
    let seals = env.data.path().join("usb/seals");
    std::fs::create_dir(env.data.path().join("usb")).unwrap();
    std::fs::create_dir_all(env.harness_config_dir()).unwrap();
    std::fs::write(
        env.harness_config_dir().join("config.toml"),
        format!("[log]\nseal_dir = \"{}\"\n", seals.display()),
    )
    .unwrap();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&[], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 ok]\n"), "{}", ran.stdout);
    assert!(!seals.exists(), "{}", ran.stderr);
}

#[test]
fn a_result_is_printed_before_a_failed_close_is_reported() {
    let env = Env::new();
    env.allow(&["sh"]);
    // At the level `off` the call can reach its own session: it puts a file where the seals go.
    let sessions = env.data.path().join("dfir-harness/sessions");
    let script = format!("for d in {}/*/*/seals; do rmdir \"$d\" && : > \"$d\"; done; echo done", sessions.display());
    let call = serde_json::json!({"tool": "exec", "argv": ["sh", "-c", script]}).to_string();
    let ran = env.run_tool(&["--sandbox", "off"], &call);
    assert_eq!(ran.code, 1, "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.starts_with("[t1 exit=0 ") && ran.stdout.ends_with("\ndone\n"), "{}", ran.stdout);
    let last = ran.stderr.lines().last().unwrap();
    assert!(last.contains("seals") && last.ends_with('.') && !ran.stderr.contains("panicked"), "{}", ran.stderr);
    assert_eq!(ran.entries().last().unwrap()["type"], "close");
}

#[test]
fn sandbox_off_is_announced() {
    let env = Env::new();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&["--sandbox", "off"], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert!(ran.stderr.lines().any(|line| line == "sandbox: off"), "{}", ran.stderr);
    assert_eq!(ran.entry("session")["data"]["sandbox"]["requested"], "off");
}

#[test]
fn a_harness_directory_the_sandbox_cannot_hide_is_warned_about() {
    let env = Env::with_config_in_workdir();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&["--sandbox", "off"], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let warnings: Vec<&str> = ran.stderr.lines().filter(|line| line.contains("cannot hide")).collect();
    assert_eq!(warnings.len(), 1, "{}", ran.stderr);
    let config = env.harness_config_dir().canonicalize().unwrap();
    assert!(warnings[0].contains(config.to_str().unwrap()), "{}", ran.stderr);
}

#[test]
fn a_harness_directory_outside_the_workdir_is_not_warned_about_while_landlock_holds() {
    let env = Env::new();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let ran = env.run_tool(&[], r#"{"tool":"read","path":"note.txt"}"#);
    let sandbox = ran.stderr.lines().find(|line| line.starts_with("sandbox: ")).unwrap_or_default();
    if sandbox.contains("landlock") {
        let line =
            "SKIPPED a_harness_directory_outside_the_workdir_is_not_warned_about_while_landlock_holds: landlock\n";
        return eprint!("{line}");
    }
    assert!(!ran.stderr.contains("cannot hide"), "{}", ran.stderr);
}

#[test]
fn without_landlock_or_namespaces_every_harness_directory_is_warned_about() {
    let env = Env::new();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let mut runs = vec![env.run_tool(&["--sandbox", "off"], r#"{"tool":"read","path":"note.txt"}"#)];
    if cfg!(debug_assertions) {
        let args = [OsStr::new("run-tool")];
        let mut command = env.command(&args);
        command
            .env("DFH_TEST_DENY", "userns,landlock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(br#"{"tool":"read","path":"note.txt"}"#).unwrap();
        let output = child.wait_with_output().unwrap();
        let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
        runs.push(Ran { stdout, stderr, code: output.status.code().unwrap() });
    }
    let config = env.harness_config_dir().canonicalize().unwrap();
    for ran in runs {
        assert_eq!(ran.code, 0, "{}", ran.stderr);
        let warnings: Vec<&str> = ran.stderr.lines().filter(|line| line.contains("cannot hide")).collect();
        assert_eq!(warnings.len(), 1, "{}", ran.stderr);
        let session = ran.session_dir().canonicalize().unwrap();
        for dir in [&config, &session] {
            assert!(warnings[0].contains(dir.to_str().unwrap()), "{}: {}", dir.display(), ran.stderr);
        }
    }
}

#[test]
fn at_the_degraded_level_the_startup_probe_names_an_input_inside_the_working_directory() {
    const NAME: &str = "at_the_degraded_level_the_startup_probe_names_an_input_inside_the_working_directory";
    if !cfg!(debug_assertions) {
        let line = format!("SKIPPED {NAME}: a debug build, to deny user namespaces\n");
        return eprint!("{line}");
    }
    let env = Env::new();
    let input = env.work.path().join("evidence");
    std::fs::create_dir(&input).unwrap();
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    let args = [OsStr::new("run-tool"), OsStr::new("--ro"), input.as_os_str()];
    let mut child = env
        .command(&args)
        .env("DFH_TEST_DENY", "userns")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(br#"{"tool":"read","path":"note.txt"}"#).unwrap();
    let output = child.wait_with_output().unwrap();
    let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
    let ran = Ran { stdout, stderr, code: output.status.code().unwrap() };
    assert_eq!(ran.code, 0, "{}\n{}", ran.stdout, ran.stderr);
    const RO_INSIDE: &str = "read-only inputs inside the working directory";
    let sandbox = ran.stderr.lines().find(|line| line.starts_with("sandbox: ")).unwrap_or_default();
    assert!(sandbox.starts_with("sandbox: degraded") && sandbox.contains(RO_INSIDE), "{}", ran.stderr);
    let available = &ran.entry("session")["data"]["sandbox"]["available"];
    assert!(available["missing"].as_array().unwrap().iter().any(|m| m == RO_INSIDE), "{available}");
}

#[test]
fn a_tool_call_that_is_not_json_is_refused_in_one_sentence() {
    let env = Env::new();
    let ran = env.run_tool(&[], "{\"tool\":\"bash\"}");
    assert_eq!(ran.code, 1);
    let last = ran.stderr.lines().last().unwrap();
    assert!(last.starts_with("stdin does not hold a tool call") && last.ends_with('.'), "{}", ran.stderr);
}

#[test]
fn a_start_that_the_probe_refuses_leaves_no_session_and_no_tools_directory() {
    let env = Env::new();
    let ran = env.run_tool(&["--ro", "."], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!((ran.code, ran.stdout.as_str()), (1, ""), "{}", ran.stderr);
    assert!(ran.stderr.starts_with("The working directory ") && ran.stderr.lines().count() == 1, "{}", ran.stderr);
    assert!(ran.stderr.contains(" lies inside the read-only input "), "{}", ran.stderr);
    assert_eq!(std::fs::read_dir(env.data.path()).unwrap().count(), 0, "nothing was created");
}

#[test]
fn a_start_that_is_refused_once_the_session_exists_leaves_it_closed_and_sealed() {
    // The session's stored outputs would lie in /tmp, which is known only when the session has its directory.
    let mut env = Env::new();
    let tools = tempdir();
    env.data = tempfile::Builder::new().prefix("run-tool-").tempdir_in("/tmp").unwrap();
    std::fs::create_dir_all(env.harness_config_dir()).unwrap();
    std::fs::write(
        env.harness_config_dir().join("config.toml"),
        format!("[sandbox]\ntools_dir = \"{}\"\n", tools.path().display()),
    )
    .unwrap();
    let ran = env.run_tool(&[], r#"{"tool":"read","path":"note.txt"}"#);
    assert_eq!((ran.code, ran.stdout.as_str()), (1, ""), "{}", ran.stderr);
    let last = ran.stderr.lines().last().unwrap();
    assert!(last.starts_with("The stored outputs directory ") && last.contains(" lies in /tmp, "), "{}", ran.stderr);
    let types: Vec<Value> = ran.entries().into_iter().map(|entry| entry["type"].clone()).collect();
    assert_eq!(types, ["session", "close"]);
    let seals: Vec<String> = std::fs::read_dir(ran.session_dir().join("seals"))
        .unwrap()
        .map(|seal| seal.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(seals.len() == 1 && seals[0].starts_with("2_"), "{seals:?}");
}

#[test]
fn the_binary_started_as_a_worker_never_parses_the_command_line() {
    let env = Env::new();
    let output = env.command(&[OsStr::new("__worker"), OsStr::new("probe")]).stdin(Stdio::null()).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let applied: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(applied["level"].is_string(), "{applied}");
    assert!(applied["missing"].is_array(), "{applied}");
}

#[test]
fn a_worker_argument_that_is_not_utf8_fails_without_a_panic() {
    let env = Env::new();
    let output =
        env.command(&[OsStr::new("__worker"), OsStr::from_bytes(b"probe\xff")]).stdin(Stdio::null()).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn an_allow_file_and_lock_the_user_cannot_write_do_not_stop_the_harness() {
    const NAME: &str = "an_allow_file_and_lock_the_user_cannot_write_do_not_stop_the_harness";
    let setpriv = Path::new("/usr/bin/setpriv");
    if host_uid() != "0" || !setpriv.exists() {
        let line = format!("SKIPPED {NAME}: root and setpriv, to run the harness as another user\n");
        return eprint!("{line}");
    }
    use std::os::unix::fs::{PermissionsExt, chown};
    let env = Env::new();
    let nobody = Some(65534);
    std::fs::write(env.work.path().join("note.txt"), "hello\n").unwrap();
    for dir in [env.config.as_path(), env.work.path()] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    chown(env.data.path(), nobody, nobody).unwrap();
    // A configuration directory the administrator manages, with an allow file the user hardened to 0400.
    env.allow(&["id"]);
    let allow = env.harness_config_dir().join("allow.toml");
    let lock = env.harness_config_dir().join("allow.toml.lock");
    std::fs::write(&lock, "").unwrap();
    chown(&allow, nobody, nobody).unwrap();
    std::fs::set_permissions(&allow, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::set_permissions(env.harness_config_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new(setpriv);
    command
        .args(["--reuid", "65534", "--regid", "65534", "--clear-groups", BIN, "run-tool"])
        .current_dir(env.work.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("XDG_DATA_HOME", env.data.path())
        .env("XDG_CONFIG_HOME", &env.config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(br#"{"tool":"read","path":"note.txt"}"#).unwrap();
    let output = child.wait_with_output().unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stdout.starts_with("[t1 ok]\nhello"), "{stdout}\n{stderr}");
    assert_eq!(std::fs::metadata(&allow).unwrap().permissions().mode() & 0o777, 0o400);
}
