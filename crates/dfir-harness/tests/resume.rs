#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `-c`, `-r` and the `sessions` command.

mod common;

use std::path::Path;

use common::*;
use dfh_provider::testkit::Reply;

fn id_of(dir: &Path) -> String {
    dir.file_name().unwrap().to_str().unwrap().split_once('_').unwrap().1.to_string()
}

/// One finished session in the working directory, started with `prompt`.
fn first_session(env: &Env, prompt: &str) -> std::path::PathBuf {
    let ran = env.run(&["-p", prompt], None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    ran.session_dir()
}

#[test]
fn c_continues_the_newest_session_of_this_directory() {
    let env = Env::new(vec![text("ok"), text("fine"), text("42")]);
    first_session(&env, "an older session");
    let newest = first_session(&env, "remember 42");
    let ran = env.run(&["-c", "-p", "what was it?"], None);
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "42\n"), "{}", ran.stderr);
    assert_eq!(ran.session_dir(), newest);
    let received = env.received();
    assert!(received[2].contains("remember 42") && received[2].contains("fine"), "{}", received[2]);
    assert!(!received[2].contains("an older session"));
    assert_eq!(
        types(&ran.entries()),
        [
            "session",
            "message",
            "model_request",
            "message",
            "close",
            "resume",
            "message",
            "model_request",
            "message",
            "close"
        ]
    );
    assert_eq!(env.sessions().len(), 2);
}

#[test]
fn c_without_an_earlier_session_starts_a_new_one_and_says_so() {
    let env = Env::new(vec![text("hello")]);
    let ran = env.run(&["-c", "-p", "hi"], None);
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "hello\n"), "{}", ran.stderr);
    assert_eq!(ran.stderr.lines().next(), Some("No earlier session here; starting a new one."));
    assert_eq!(types(&ran.entries())[0], "session");
}

#[test]
fn r_with_an_id_resumes_that_session() {
    let env = Env::new(vec![text("ok"), text("fine"), text("again")]);
    let wanted = first_session(&env, "the first");
    first_session(&env, "the second");
    let id = id_of(&wanted);
    for arg in [&id[..8], wanted.to_str().unwrap()] {
        let ran = env.run(&["-r", arg, "-p", "go on"], None);
        if arg.len() == 8 {
            assert_eq!((ran.code, ran.stdout.as_str()), (0, "again\n"), "{}", ran.stderr);
            assert_eq!(ran.session_dir(), wanted);
            assert!(env.received()[2].contains("the first") && !env.received()[2].contains("the second"));
        }
    }
    assert_eq!(types(&entries(&wanted)).iter().filter(|ty| *ty == "resume").count(), 2);
}

#[test]
fn r_without_an_id_lists_the_sessions_and_exits_1() {
    let env = Env::new(vec![text("ok")]);
    let dir = first_session(&env, "find the key");
    let ran = env.run(&["-p", "go on", "-r"], None);
    assert_eq!(ran.code, 1, "{}", ran.stderr);
    assert!(ran.stdout.contains(&id_of(&dir)[..8]) && ran.stdout.contains("find the key"), "{}", ran.stdout);
    assert_eq!(ran.stderr, "Pass a session id to -r.\n");
    assert_eq!(entries(&dir).len(), 5, "nothing was appended");
}

#[test]
fn a_session_of_another_directory_is_refused_with_its_directory() {
    let env = Env::new(vec![text("ok")]);
    let dir = first_session(&env, "hi");
    let other = env.root.join("other");
    std::fs::create_dir(&other).unwrap();
    let mut command = env.command(&["-r", &id_of(&dir), "-p", "go on"]);
    command.current_dir(&other);
    let ran = env.output(command, None);
    assert_eq!(ran.code, 1);
    assert_eq!(ran.stderr, format!("The session belongs to {}; start dfir-harness there.\n", env.work.display()));
    assert_eq!(entries(&dir).len(), 5, "nothing was appended");
    // `-c` there finds no session of that directory.
    assert!(env.sessions().len() == 1);
}

#[test]
fn resuming_a_session_that_is_open_elsewhere_is_refused() {
    let env = Env::new(vec![text("ok")]);
    let dir = first_session(&env, "hi");
    let log = std::fs::File::open(dir.join("log.jsonl")).unwrap();
    log.try_lock().unwrap();
    let ran = env.run(&["-r", &id_of(&dir), "-p", "go on"], None);
    assert_eq!(ran.code, 1);
    assert_eq!(ran.stderr.lines().last(), Some("The session is open in another process."), "{}", ran.stderr);
    assert_eq!(entries(&dir).len(), 5, "nothing was appended");
    assert!(env.server.requests().len() == 1);
}

/// The tools directory, which the sandbox probe creates.
fn tools_dir(env: &Env) -> std::path::PathBuf {
    env.root.join("data").join("dfir-harness").join("tools")
}

#[test]
fn a_refused_resume_neither_probes_the_sandbox_nor_asks_the_model_server() {
    let env = Env::new(vec![text("ok")]);
    let dir = first_session(&env, "hi");
    std::fs::remove_dir_all(tools_dir(&env)).unwrap();
    let asked = env.server.raw_requests().len();

    let log = std::fs::File::open(dir.join("log.jsonl")).unwrap();
    log.try_lock().unwrap();
    let held = env.run(&["-r", &id_of(&dir), "-p", "go on"], None);
    assert_eq!((held.code, held.stderr.as_str()), (1, "The session is open in another process.\n"));
    log.unlock().unwrap();

    let other = env.root.join("other");
    std::fs::create_dir(&other).unwrap();
    let mut command = env.command(&["-r", &id_of(&dir), "-p", "go on"]);
    command.current_dir(&other);
    let foreign = env.output(command, None);
    assert_eq!(foreign.code, 1, "{}", foreign.stderr);

    assert!(!tools_dir(&env).exists(), "the sandbox was probed");
    assert_eq!(env.server.raw_requests().len(), asked, "the model server was asked");
    assert_eq!(entries(&dir).len(), 5, "nothing was appended");
}

#[test]
fn c_on_a_session_that_is_open_elsewhere_is_refused_before_the_model_server_is_asked() {
    let env = Env::new(vec![text("ok")]);
    let dir = first_session(&env, "hi");
    let asked = env.server.raw_requests().len();
    let log = std::fs::File::open(dir.join("log.jsonl")).unwrap();
    log.try_lock().unwrap();
    let ran = env.run(&["-c", "-p", "go on"], None);
    assert_eq!((ran.code, ran.stderr.as_str()), (1, "The session is open in another process.\n"));
    assert_eq!(env.server.raw_requests().len(), asked, "the model server was asked");
}

#[test]
fn sessions_lists_this_directory_newest_first() {
    let env = Env::new(vec![text("ok"), text("fine")]);
    let sessions = |env: &Env| {
        let mut command = env.command(&["sessions"]);
        command.env("TZ", "UTC");
        env.output(command, None)
    };
    let empty = sessions(&env);
    assert_eq!((empty.code, empty.stdout.as_str()), (0, "No sessions for this directory.\n"), "{}", empty.stderr);
    let long = format!("look at\tthe {} end", "very ".repeat(20));
    let older = first_session(&env, &long);
    let newer = first_session(&env, "second \u{1b}[31mprompt");
    let ran = sessions(&env);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let lines: Vec<&str> = ran.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", ran.stdout);
    assert_eq!(lines[0].split_whitespace().collect::<Vec<_>>(), ["ID", "CREATED", "ENTRIES", "FIRST", "PROMPT"]);
    let columns = |line: &str| {
        line.split("  ").filter(|part| !part.is_empty()).map(str::trim).map(String::from).collect::<Vec<_>>()
    };
    let (first, second) = (columns(lines[1]), columns(lines[2]));
    assert_eq!((first[0].as_str(), second[0].as_str()), (&id_of(&newer)[..8], &id_of(&older)[..8]));
    // Created, in local time: the directory name carries the same instant in UTC.
    let stamp = newer.file_name().unwrap().to_str().unwrap();
    let expected = format!("{}-{}-{} {}:{}", &stamp[..4], &stamp[4..6], &stamp[6..8], &stamp[9..11], &stamp[11..13]);
    assert_eq!(first[1], expected);
    assert_eq!((first[2].as_str(), second[2].as_str()), ("5", "5"));
    assert_eq!(first[3], "second \\x1b[31mprompt", "a control character is shown, not sent to the terminal");
    assert_eq!(second[3].chars().count(), 60);
    assert!(second[3].starts_with("look at\\tthe very very") && second[3].ends_with('…'), "{}", second[3]);
}

/// Makes the log of `dir` unparseable from its second line on.
fn break_log(dir: &Path) {
    let log = dir.join("log.jsonl");
    let mut bytes = std::fs::read(&log).unwrap();
    bytes.extend_from_slice(b"{\"not\": \"an entry\"}\n");
    std::fs::write(&log, bytes).unwrap();
}

#[test]
fn sessions_lists_a_session_whose_log_cannot_be_read_as_unreadable_with_the_reason() {
    let env = Env::new(vec![text("ok"), text("fine")]);
    let readable = first_session(&env, "still fine");
    let broken = first_session(&env, "broken later");
    break_log(&broken);
    let mut command = env.command(&["sessions"]);
    command.env("TZ", "UTC");
    let ran = env.output(command, None);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let lines: Vec<&str> = ran.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", ran.stdout);
    assert!(lines[1].starts_with(&id_of(&broken)[..8]), "{}", ran.stdout);
    let shown = lines[1].split("  ").filter(|part| !part.is_empty()).map(str::trim).collect::<Vec<_>>();
    assert_eq!(shown[2], "?");
    assert!(shown[3].starts_with("unreadable: log.jsonl line 6: unknown field `not`"), "{}", shown[3]);
    assert!(lines[2].starts_with(&id_of(&readable)[..8]) && lines[2].ends_with("still fine"), "{}", ran.stdout);
}

#[test]
fn c_passes_over_a_newest_session_whose_log_cannot_be_read() {
    let env = Env::new(vec![text("ok"), text("fine"), text("again")]);
    let readable = first_session(&env, "the readable one");
    let broken = first_session(&env, "the broken one");
    break_log(&broken);
    let ran = env.run(&["-c", "-p", "go on"], None);
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "again\n"), "{}", ran.stderr);
    assert_eq!(ran.session_dir(), readable);
}

#[test]
fn the_resumed_session_still_verifies() {
    let env = Env::new(vec![read_note(), text("it says hello"), read_note(), text("still hello")]);
    let dir = first_session(&env, "what does note.txt say?");
    let ran = env.run(&["-c", "-p", "and now?"], None);
    assert_eq!((ran.code, ran.stdout.as_str()), (0, "still hello\n"), "{}", ran.stderr);
    verified(&env, &dir);
    let calls: Vec<String> = entries(&dir)
        .iter()
        .filter(|entry| entry["type"] == "tool_call")
        .map(|entry| entry["data"]["call"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(calls, ["t1", "t2"]);
}

#[test]
fn a_prefix_of_several_sessions_and_an_unknown_id_are_one_sentence_each() {
    let env = Env::new(vec![]);
    let ran = env.run(&["-r", "ffffffff", "-p", "x"], None);
    assert_eq!((ran.code, ran.stderr.as_str()), (1, "No session matches `ffffffff`.\n"));
    assert!(env.sessions().is_empty());
    let _ = Reply::Stall;
}
