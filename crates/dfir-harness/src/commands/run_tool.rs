//! `run-tool`: one tool call from JSON on stdin, with no model, in a session of its own.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use dfh_agent::{
    Answer, Approver, DenyAll, Question, QuestionKind, RunnerConfig, SharedSession, ToolCall, ToolOutcome, ToolRunner,
};
use dfh_sandbox::{Applied, LevelRequest, probe_command};
use dfh_session::Session;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::{Context, SigningParts, print};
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
    let available = probe(&config.exe)?;
    let session =
        Session::create(&context.config.sessions_root, &config.workdir, session_entry(&config, available.clone())?)?;
    // The one probe: the runner takes its result instead of probing again.
    config.probed = Some(available);
    eprintln!("session: {}", session.dir().display());
    let shared: SharedSession = Arc::new(Mutex::new(session));
    let outcome = execute(config, call, shared.clone());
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

fn execute(config: RunnerConfig, call: ToolCall, session: SharedSession) -> Result<ToolOutcome> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Message(format!("The async runtime could not start: {error}.")))?;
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
        let level = if off {
            eprintln!("sandbox: off");
            eprintln!("Tool calls run as plain child processes, with no sandbox.");
            "off".to_string()
        } else {
            eprintln!("sandbox: {}", available.summary());
            available.level.clone()
        };
        // With neither Landlock nor a mount namespace a call reaches every file the user can, wherever it lies.
        let unconfined = off || (available.landlock_abi.is_none() && !available.mountns);
        let exposed = exposed(&[Some(session_dir), config_dir], &workdir, &ro_paths, unconfined);
        if level != "full" && !exposed.is_empty() {
            let list: Vec<String> = exposed.iter().map(|path| path.display().to_string()).collect();
            eprintln!(
                "warning: at the level {level} the sandbox cannot hide {}, so tool calls could read or change them.",
                list.join(" and ")
            );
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

/// The harness directories that lie inside what a call can see, the working directory or an input; all of them
/// when nothing confines the call to its view.
fn exposed(dirs: &[Option<PathBuf>], workdir: &Path, ro_paths: &[PathBuf], unconfined: bool) -> Vec<PathBuf> {
    dirs.iter()
        .flatten()
        .filter_map(|dir| dir.canonicalize().ok())
        .filter(|dir| {
            unconfined
                || std::iter::once(workdir)
                    .chain(ro_paths.iter().map(PathBuf::as_path))
                    .any(|seen| dir.starts_with(seen))
        })
        .collect()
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

/// The layers this machine offers, for the `session` entry, which is written before the runner exists.
fn probe(exe: &Path) -> Result<Applied> {
    let failed = |why: String| CliError::Message(format!("The startup probe of the sandbox failed: {why}."));
    let output = probe_command(exe).stdin(std::process::Stdio::null()).output().map_err(|e| failed(e.to_string()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    match stdout.lines().next().map(serde_json::from_str::<Applied>) {
        Some(Ok(applied)) if output.status.success() => Ok(applied),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(failed(stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("it printed nothing").into()))
        }
    }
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
            let _ = sender.send(ask_on(&mut tty, &question));
        });
        receiver
    }
}

fn ask_on(tty: &mut File, question: &Question) -> Answer {
    loop {
        if tty.write_all(prompt(question).as_bytes()).and_then(|()| tty.flush()).is_err() {
            return Answer::Deny { note: None };
        }
        let mut line = String::new();
        match BufReader::new(&*tty).read_line(&mut line) {
            Ok(0) | Err(_) => return Answer::Deny { note: None },
            Ok(_) => {}
        }
        if let Some(answer) = parse_answer(&line) {
            return answer;
        }
    }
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
