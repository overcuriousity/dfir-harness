#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The terminal interface on a real terminal, which script(1) provides.

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use Step::{Signal, Type};
use common::{BIN, Env};
use dfh_provider::testkit::Reply;

/// What is done to the interface once the screen shows a text.
enum Step<'a> {
    Type(&'a [u8]),
    /// A signal sent to the interface, by its name for kill(1).
    Signal(&'a str),
}

/// Runs the binary with `args` on a terminal of script(1), does each of `steps` once the screen has shown the
/// text before it, and returns everything the terminal was sent and the exit code. `None`: no script(1) here.
fn on_a_terminal(env: &Env, args: &str, steps: &[(&str, Step)]) -> Option<(String, Option<i32>)> {
    let Some(script) = ["/usr/bin/script", "/bin/script"].into_iter().find(|path| Path::new(path).exists()) else {
        eprintln!("SKIPPED: script(1), to run the interface on a terminal");
        return None;
    };
    let mut command = env.command(&[]);
    let mut wrapped = Command::new(script);
    // The terminal script(1) makes has no size until it is given one.
    wrapped.args(["-qec", &format!("stty cols 100 rows 30; exec '{BIN}' {args}"), "/dev/null"]);
    wrapped.current_dir(command.get_current_dir().unwrap()).env_clear();
    wrapped.envs(command.get_envs().filter_map(|(name, value)| Some((name, value?))));
    wrapped.env("TERM", "xterm-256color");
    command = wrapped;
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut keys = child.stdin.take().unwrap();
    // Read on a thread, so that a text that never comes fails the test instead of hanging it.
    let mut screen = child.stdout.take().unwrap();
    let (sender, bytes) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        while screen.read(&mut byte).is_ok_and(|read| read == 1) && sender.send(byte[0]).is_ok() {}
    });
    let mut shown = Vec::new();
    let next = |shown: &mut Vec<u8>, awaited: &str| match bytes.recv_timeout(Duration::from_secs(30)) {
        Ok(byte) => {
            shown.push(byte);
            true
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => false,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("never shown: {awaited}\n{:?}", String::from_utf8_lossy(shown))
        }
    };
    // Each text is awaited in what the terminal was sent after the one before it.
    let mut from = 0;
    for (awaited, step) in steps {
        while !String::from_utf8_lossy(&shown[from..]).contains(awaited) {
            assert!(next(&mut shown, awaited), "ended before: {awaited}\n{:?}", String::from_utf8_lossy(&shown));
        }
        from = shown.len();
        // Past the dialog's guard against keys that were already on their way.
        std::thread::sleep(Duration::from_millis(700));
        match step {
            Type(input) => {
                keys.write_all(input).unwrap();
                keys.flush().unwrap();
            }
            Signal(name) => {
                // script(1) execs a shell that execs the interface: its one child.
                let script = child.id();
                let children = std::fs::read_to_string(format!("/proc/{script}/task/{script}/children")).unwrap();
                let pid = children.split_whitespace().next().unwrap();
                assert!(Command::new("kill").args(["-s", name, pid]).status().unwrap().success());
            }
        }
    }
    while next(&mut shown, "the end") {}
    let code = child.wait().unwrap().code();
    Some((String::from_utf8_lossy(&shown).into_owned(), code))
}

const LEAVE_ALTERNATE_SCREEN: &str = "\x1b[?1049l";
const SHOW_CURSOR: &str = "\x1b[?25h";

#[test]
fn the_terminal_is_restored_after_quit() {
    let env = Env::new(vec![]);
    let Some((shown, code)) = on_a_terminal(&env, "", &[("ready", Type(b"/quit\r"))]) else { return };
    assert_eq!(code, Some(0), "{shown:?}");
    assert!(shown.starts_with("\x1b[?1049h") || shown.contains("\x1b[?1049h"), "{shown:?}");
    let left = shown.rfind(LEAVE_ALTERNATE_SCREEN).unwrap_or_else(|| panic!("{shown:?}"));
    assert!(shown[left..].contains(SHOW_CURSOR), "{shown:?}");
    // After the interface: the session, for `verify`.
    assert!(shown[left..].contains("session: "), "{shown:?}");
    let sessions = env.sessions();
    assert_eq!(sessions.len(), 1);
    let log = common::entries(&sessions[0]);
    assert_eq!(log.last().unwrap()["type"], "close");
}

#[test]
fn a_prompt_is_answered_and_a_program_is_asked_about_on_a_real_terminal() {
    let call = Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["sh","-c","printf 'a\\033[2Jb\\n'"]}"#.into())]);
    let env = Env::new(vec![call, Reply::Text("It printed two letters [t1].".into())]);
    // A streamed word can be drawn in pieces; the status row changes in one.
    let steps = [("ready", Type(b"what does it print?\r")), ("Run a program?", Type(b"o")), ("ready", Type(b"\x04"))];
    let Some((shown, code)) = on_a_terminal(&env, "", &steps) else { return };
    assert_eq!(code, Some(0), "{shown:?}");
    // The program's escape sequence reached the terminal only as its picture.
    assert!(shown.contains("a␛[2Jb"), "{shown:?}");
    assert!(!shown.contains("a\x1b[2Jb"), "{shown:?}");
    let log = common::entries(&env.sessions()[0]);
    let kinds: Vec<&str> = log.iter().map(|entry| entry["type"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"approval") && kinds.contains(&"tool_result"), "{kinds:?}");
}

#[test]
fn a_start_that_is_refused_leaves_the_terminal_alone() {
    let env = Env::new(vec![]);
    let Some((shown, code)) = on_a_terminal(&env, "--model nope", &[]) else { return };
    assert_eq!(code, Some(1), "{shown:?}");
    assert!(shown.contains("No model named `nope`."), "{shown:?}");
    assert!(!shown.contains("\x1b[?1049h"), "{shown:?}");
}

#[test]
fn sigquit_closes_the_session_and_gives_the_terminal_back() {
    let env = Env::new(vec![]);
    let Some((shown, code)) = on_a_terminal(&env, "", &[("ready", Signal("QUIT"))]) else { return };
    assert_eq!(code, Some(130), "{shown:?}");
    let left = shown.rfind(LEAVE_ALTERNATE_SCREEN).unwrap_or_else(|| panic!("{shown:?}"));
    // The wheel's reports are given up too, or the shell would be sent the mouse's clicks.
    assert!(shown[..left].rfind("\x1b[?1000l").is_some_and(|off| off > shown.rfind("\x1b[?1000h").unwrap()));
    assert!(shown[left..].contains(SHOW_CURSOR), "{shown:?}");
    let log = common::entries(&env.sessions()[0]);
    assert_eq!(log.last().unwrap()["type"], "close");
}

#[test]
fn resume_without_an_id_on_a_real_terminal_opens_the_chosen_session_and_makes_none() {
    let env = Env::new(vec![]);
    let Some((shown, code)) = on_a_terminal(&env, "", &[("ready", Type(b"/quit\r"))]) else { return };
    assert_eq!(code, Some(0), "{shown:?}");
    let earlier = env.sessions();
    assert_eq!(earlier.len(), 1);
    let steps = [("Resume a session", Type(b"\r")), ("ready", Type(b"/quit\r"))];
    let Some((shown, code)) = on_a_terminal(&env, "-r", &steps) else { return };
    assert_eq!(code, Some(0), "{shown:?}");
    assert_eq!(env.sessions(), earlier, "no session was made for the choice");
    let kinds = common::types(&common::entries(&earlier[0]));
    assert!(kinds.contains(&"resume".to_owned()), "{kinds:?}");
}
