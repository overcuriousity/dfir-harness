//! `run-tool`: one tool call from JSON on stdin, with no model, in a session of its own.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use dfh_agent::{
    Answer, Approver, DenyAll, Question, QuestionKind, RunnerConfig, SharedSession, ToolCall, ToolOutcome, ToolRunner,
};
use dfh_sandbox::{Applied, LevelRequest};
use dfh_session::Session;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{Context, SigningParts, exposure_warning, print};
use crate::cli::RunFlags;
use crate::error::{CliError, Result};

pub fn run(context: &Context, flags: &RunFlags) -> Result<i32> {
    let call: ToolCall = serde_json::from_reader(io::stdin().lock()).map_err(|error| {
        CliError::Message(format!("stdin does not hold a tool call: {}.", error.to_string().trim_end_matches('.')))
    })?;
    let exe = std::env::current_exe().map_err(|source| CliError::Io { path: "/proc/self/exe".into(), source })?;
    let workdir = std::env::current_dir().map_err(|source| CliError::Io { path: ".".into(), source })?;
    let mut config = context.config.runner_config(flags, exe, workdir);
    // Canonical before the session exists, so that a missing input leaves no session behind.
    config.workdir = canonical(&config.workdir, "working directory")?;
    config.ro_paths = config.ro_paths.iter().map(|path| canonical(path, "read-only path")).collect::<Result<_>>()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
    // With the view of this run, so that the `session` entry names what the view needs (an input inside the
    // working directory at the degraded level).
    let available = runtime.block_on(ToolRunner::probe(&config))?;
    let session =
        Session::create(&context.config.sessions_root, &config.workdir, session_entry(&config, available.clone())?)?;
    // The one probe: the runner takes its result instead of probing again.
    config.probed = Some(available);
    eprintln!("session: {}", session.dir().display());
    let shared: SharedSession = Arc::new(Mutex::new(session));
    let outcome = execute(&runtime, config, call, shared.clone());
    let closed = close(context, shared);
    let outcome = match (outcome, &closed) {
        (Ok(outcome), _) => outcome,
        (Err(error), Err(close_error)) => {
            eprintln!("{close_error}");
            return Err(error);
        }
        (Err(error), Ok(())) => return Err(error),
    };
    // The result first: the call has run, and a failure to close the session must not lose what it returned.
    let mut text = outcome.text;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let printed = print(&text);
    if let (Err(error), Err(_)) = (&printed, &closed) {
        eprintln!("{error}");
    }
    closed?;
    printed?;
    Ok(i32::from(outcome.is_error))
}

fn execute(
    runtime: &tokio::runtime::Runtime,
    config: RunnerConfig,
    call: ToolCall,
    session: SharedSession,
) -> Result<ToolOutcome> {
    let approver: Arc<dyn Approver> = match TtyApprover::open() {
        Some(tty) => Arc::new(tty),
        None => Arc::new(DenyAll),
    };
    let off = matches!(config.sandbox.level, LevelRequest::Off);
    let workdir = config.workdir.clone();
    let ro_paths = config.ro_paths.clone();
    let config_dir = config.allow_file.parent().map(Path::to_path_buf);
    let session_dir = session.lock().unwrap_or_else(PoisonError::into_inner).dir().to_path_buf();
    runtime.block_on(async move {
        let runner = ToolRunner::new(config, session, approver).await?;
        let available = runner.available();
        if off {
            eprintln!("sandbox: off");
            eprintln!("Tool calls run as plain child processes, with no sandbox.");
        } else {
            eprintln!("sandbox: {}", available.summary());
        }
        if let Some(warning) =
            exposure_warning(runner.expected(), &[Some(session_dir), config_dir], &workdir, &ro_paths)
        {
            eprintln!("warning: {warning}");
        }
        let cancel = CancellationToken::new();
        let on_interrupt = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                on_interrupt.cancel();
            }
        });
        let outcome = runner.run(call, None, &cancel, &mut |_| {}).await?;
        if let Some((expected, applied)) = &outcome.sandbox_change {
            eprintln!("warning: the call ran with the sandbox {applied}, not {expected} as the probe found.");
        }
        Ok(outcome)
    })
}

/// Closes the session, sealing over its `close` entry (spec 8.3: a seal is made on close in either seal mode).
fn close(context: &Context, session: SharedSession) -> Result<()> {
    let session = Arc::try_unwrap(session)
        .map_err(|_| CliError::Message("The session is still in use and could not be closed.".into()))?
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let parts = SigningParts::from_config(&context.config, false);
    parts.warn_if_unable_to_sign();
    if let Some(warning) = session.close(Some(&parts.signing()))?.and_then(|outcome| outcome.warning) {
        eprintln!("{warning}");
    }
    Ok(())
}

fn canonical(path: &Path, what: &str) -> Result<PathBuf> {
    path.canonicalize()
        .map_err(|error| CliError::Message(format!("The {what} {} cannot be used: {error}.", path.display())))
}

/// The `session` entry of interface I3. There is no model, so `model`, `system_prompt` and `builder` are null.
fn session_entry(config: &RunnerConfig, available: Applied) -> Result<Value> {
    let requested = match config.sandbox.level {
        LevelRequest::Auto => "auto",
        LevelRequest::Off => "off",
    };
    Ok(json!({
        "harness": {"version": env!("CARGO_PKG_VERSION"), "binary_sha256": sha256_of(&config.exe)?},
        "host": nix::unistd::gethostname().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
        "user": user_name(),
        "workdir": config.workdir,
        "ro_paths": config.ro_paths,
        "profile": config.profile,
        "sandbox": {"requested": requested, "available": available},
        "network": config.network,
        "model": null,
        "system_prompt": null,
        "builder": null,
    }))
}

fn user_name() -> String {
    let uid = nix::unistd::getuid();
    match nix::unistd::User::from_uid(uid) {
        Ok(Some(user)) => user.name,
        _ => uid.to_string(),
    }
}

fn sha256_of(path: &Path) -> Result<String> {
    let io_error = |source| CliError::Io { path: path.to_path_buf(), source };
    let mut file = File::open(path).map_err(io_error)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Asks on the controlling terminal, one question at a time.
struct TtyApprover {
    tty: Arc<Mutex<File>>,
}

impl TtyApprover {
    fn open() -> Option<TtyApprover> {
        let tty = OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
        Some(TtyApprover { tty: Arc::new(Mutex::new(tty)) })
    }
}

impl Approver for TtyApprover {
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
        let (sender, receiver) = oneshot::channel();
        let tty = self.tty.clone();
        // A plain thread: a question nobody answers must not keep the runtime from shutting down.
        std::thread::spawn(move || {
            let mut tty = tty.lock().unwrap_or_else(PoisonError::into_inner);
            // The asker stops waiting after a timeout; a question that is gone is not shown.
            if sender.is_closed() {
                return;
            }
            if let Some(answer) = ask_on(&mut tty, &question, &|| sender.is_closed()) {
                let _ = sender.send(answer);
            }
        });
        receiver
    }
}

/// How often a waiting question looks whether it is still asked, in milliseconds.
const LOOK_MS: u8 = 200;

/// Asks until one of the choices is typed. `None` when `gone` says that the asker stopped waiting (a timeout, an
/// abort): the question is taken back, so that the terminal is free for the next one.
fn ask_on(tty: &mut File, question: &Question, gone: &dyn Fn() -> bool) -> Option<Answer> {
    let denied = Some(Answer::Deny { note: None });
    loop {
        // What was typed before the question appeared answers nothing: it was not written with the question in view.
        if discard_typed(tty).is_err() || say(tty, &prompt(question)).is_err() {
            return denied;
        }
        match read_line(tty, gone) {
            Ok(Typed::Line(line)) => {
                if let Some(answer) = parse_answer(&line) {
                    return Some(answer);
                }
            }
            Ok(Typed::Gone) => {
                let _ = say(tty, "\nThis question is no longer open.\n");
                return None;
            }
            Ok(Typed::Closed) | Err(_) => return denied,
        }
    }
}

fn say(mut tty: &File, text: &str) -> io::Result<()> {
    tty.write_all(text.as_bytes())?;
    tty.flush()
}

enum Typed {
    Line(String),
    /// The asker stopped waiting before a line was complete.
    Gone,
    /// The terminal has gone.
    Closed,
}

/// Whether `tty` has something to read (or has gone) within `wait`.
fn readable(tty: &File, wait: PollTimeout) -> io::Result<bool> {
    let mut fds = [PollFd::new(tty.as_fd(), PollFlags::POLLIN)];
    loop {
        match poll(&mut fds, wait) {
            Ok(ready) => return Ok(ready > 0),
            Err(Errno::EINTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// One line, read byte by byte so that nothing after it is taken, and never blocking for longer than `LOOK_MS`.
fn read_line(mut tty: &File, gone: &dyn Fn() -> bool) -> io::Result<Typed> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if gone() {
            return Ok(Typed::Gone);
        }
        if !readable(tty, PollTimeout::from(LOOK_MS))? {
            continue;
        }
        match tty.read(&mut byte) {
            Ok(0) => return Ok(Typed::Closed),
            Ok(_) if byte[0] == b'\n' => return Ok(Typed::Line(String::from_utf8_lossy(&line).into_owned())),
            Ok(_) => line.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Reads away the lines that wait in the terminal. A line that is still being typed stays with the terminal:
/// only `tcflush` could drop it.
fn discard_typed(mut tty: &File) -> io::Result<()> {
    let mut typed = [0u8; 1024];
    while readable(tty, PollTimeout::ZERO)? {
        match tty.read(&mut typed) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

const CHOICES: &str = "[o]nce / [d]irectory / [a]lways / [n]o: ";

fn prompt(question: &Question) -> String {
    match question.kind {
        QuestionKind::Exec => {
            let argv: Vec<String> = question.detail["argv"]
                .as_array()
                .map(|argv| argv.iter().map(|arg| quote(arg.as_str().unwrap_or_default())).collect())
                .unwrap_or_else(|| vec![quote(&question.subject)]);
            let network = if question.detail["network"] == true { " with network access" } else { "" };
            format!("Run {}{network}? {CHOICES}", argv.join(" "))
        }
        QuestionKind::Connect => {
            let addresses: Vec<String> = question.detail["addresses"]
                .as_array()
                .map(|list| {
                    list.iter().map(|a| visible(&a.as_str().map_or_else(|| a.to_string(), str::to_string))).collect()
                })
                .unwrap_or_default();
            let at = if addresses.is_empty() { String::new() } else { format!(" ({})", addresses.join(", ")) };
            format!("Connect to {}{at}? {CHOICES}", visible(&question.subject))
        }
    }
}

/// `o`, `d`, `a` or `n`, as a word or its first letter; text after `n` is the note returned to the model. Anything
/// else asks again.
fn parse_answer(line: &str) -> Option<Answer> {
    let line = line.trim();
    let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let note = rest.trim();
    match word.to_lowercase().as_str() {
        "o" | "once" => Some(Answer::Once),
        "d" | "directory" => Some(Answer::Directory),
        "a" | "always" => Some(Answer::Always),
        "n" | "no" => Some(Answer::Deny { note: (!note.is_empty()).then(|| note.to_string()) }),
        _ => None,
    }
}

/// An argument as a shell would need it, so that the question shows the argument list exactly.
fn quote(arg: &str) -> String {
    let plain = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain { arg.to_string() } else { format!("'{}'", visible(&arg.replace('\'', r"'\''"))) }
}

/// Control characters escaped, so that text the model chose cannot drive the terminal.
fn visible(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;

    fn question(kind: QuestionKind, subject: &str, detail: Value) -> Question {
        Question { id: "a1".into(), kind, call: "t1".into(), subject: subject.into(), detail }
    }

    #[test]
    fn an_exec_question_shows_the_whole_argument_list() {
        let q = question(
            QuestionKind::Exec,
            "python3",
            json!({"argv": ["python3", "-c", "print('hi')"], "network": false}),
        );
        assert_eq!(prompt(&q), r#"Run python3 -c 'print('\''hi'\'')'? [o]nce / [d]irectory / [a]lways / [n]o: "#);
    }

    #[test]
    fn a_network_call_says_so_in_its_question() {
        let q = question(QuestionKind::Exec, "curl", json!({"argv": ["curl", "http://h/"], "network": true}));
        assert_eq!(prompt(&q), "Run curl http://h/ with network access? [o]nce / [d]irectory / [a]lways / [n]o: ");
    }

    #[test]
    fn a_connect_question_names_the_host_and_its_addresses() {
        let q = question(QuestionKind::Connect, "192.168.1.1:80", json!({"addresses": ["192.168.1.1"]}));
        assert_eq!(prompt(&q), "Connect to 192.168.1.1:80 (192.168.1.1)? [o]nce / [d]irectory / [a]lways / [n]o: ");
    }

    #[test]
    fn control_characters_in_a_question_are_escaped() {
        let q = question(QuestionKind::Exec, "x", json!({"argv": ["x", "\u{1b}[2Jgone\n"]}));
        let text = prompt(&q);
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.contains(r"\u{1b}[2Jgone\n"), "{text}");
    }

    /// A socket pair in place of the terminal: the approver's end as a file, and the end the user types at.
    fn terminal() -> (File, UnixStream) {
        let (ours, user) = UnixStream::pair().unwrap();
        user.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        (File::from(OwnedFd::from(ours)), user)
    }

    /// Reads what the approver wrote up to and including the next `marker`.
    fn shown(user: &mut UnixStream, marker: &str) -> String {
        let mut text = Vec::new();
        let mut byte = [0u8; 1];
        while !text.ends_with(marker.as_bytes()) {
            assert_eq!(
                user.read(&mut byte).unwrap(),
                1,
                "the terminal closed after {:?}",
                String::from_utf8_lossy(&text)
            );
            text.push(byte[0]);
        }
        String::from_utf8(text).unwrap()
    }

    fn run(program: &str) -> Question {
        question(QuestionKind::Exec, program, json!({"argv": [program]}))
    }

    #[test]
    fn what_was_typed_before_a_question_appeared_does_not_answer_it() {
        let (mut tty, mut user) = terminal();
        user.write_all(b"o\nalways\n").unwrap();
        let asking = std::thread::spawn(move || ask_on(&mut tty, &run("yara"), &|| false));
        assert_eq!(shown(&mut user, CHOICES), format!("Run yara? {CHOICES}"));
        user.write_all(b"n not now\n").unwrap();
        assert_eq!(asking.join().unwrap(), Some(Answer::Deny { note: Some("not now".into()) }));
    }

    #[test]
    fn a_question_whose_asker_stopped_waiting_is_taken_back_and_gives_no_answer() {
        let (mut tty, mut user) = terminal();
        let gone = Arc::new(AtomicBool::new(false));
        let asker = gone.clone();
        let asking = std::thread::spawn(move || ask_on(&mut tty, &run("yara"), &|| asker.load(Ordering::SeqCst)));
        shown(&mut user, CHOICES);
        gone.store(true, Ordering::SeqCst);
        assert_eq!(shown(&mut user, ".\n"), "\nThis question is no longer open.\n");
        assert_eq!(asking.join().unwrap(), None);
    }

    #[test]
    fn questions_in_a_row_are_each_asked_and_answered_on_their_own() {
        let (tty, mut user) = terminal();
        let approver = TtyApprover { tty: Arc::new(Mutex::new(tty)) };
        let programs = ["one", "two", "three"];
        let mut waiting: Vec<(&str, oneshot::Receiver<Answer>)> =
            programs.iter().map(|program| (*program, approver.ask(run(program)))).collect();
        for _ in programs {
            let prompt = shown(&mut user, CHOICES);
            let program = programs.into_iter().find(|program| prompt == format!("Run {program}? {CHOICES}"));
            let program = program.unwrap_or_else(|| panic!("one question at a time: {prompt:?}"));
            // The second line is typed before the next question appears and must not answer it.
            user.write_all(format!("n {program}\nalways\n").as_bytes()).unwrap();
            let at = waiting.iter().position(|(asked, _)| *asked == program).unwrap();
            let (_, receiver) = waiting.swap_remove(at);
            assert_eq!(receiver.blocking_recv(), Ok(Answer::Deny { note: Some(program.to_string()) }));
        }
    }

    #[test]
    fn an_answer_that_is_none_of_the_choices_asks_again_and_a_closed_terminal_denies() {
        let (mut tty, mut user) = terminal();
        let asking = std::thread::spawn(move || ask_on(&mut tty, &run("yara"), &|| false));
        shown(&mut user, CHOICES);
        user.write_all(b"yes\n").unwrap();
        assert_eq!(shown(&mut user, CHOICES), format!("Run yara? {CHOICES}"));
        drop(user);
        assert_eq!(asking.join().unwrap(), Some(Answer::Deny { note: None }));
    }

    #[test]
    fn answers_are_read_by_word_or_letter_and_a_note_follows_no() {
        assert_eq!(parse_answer("o\n"), Some(Answer::Once));
        assert_eq!(parse_answer(" Directory \n"), Some(Answer::Directory));
        assert_eq!(parse_answer("a"), Some(Answer::Always));
        assert_eq!(parse_answer("n\n"), Some(Answer::Deny { note: None }));
        assert_eq!(parse_answer("no use yara instead\n"), Some(Answer::Deny { note: Some("use yara instead".into()) }));
        assert_eq!(parse_answer("\n"), None);
        assert_eq!(parse_answer("yes\n"), None);
    }
}
