#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dfh_agent::{
    Answer, Approver, CallLogged, DenyAll, NetworkMode, Profile, Question, RunnerConfig, SandboxSettings,
    SharedSession, ToolCall, ToolOutcome, ToolRunner,
};
use dfh_sandbox::LevelRequest;
use dfh_session::{EntryType, Session};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};
use tokio_util::sync::CancellationToken;

const WORKER: &str = env!("CARGO_BIN_EXE_dfh-agent-test-worker");
const SYSTEM_PATHS: [&str; 8] = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"];

/// Answers every question with one fixed answer and keeps the questions.
struct Answering {
    answer: Answer,
    questions: Mutex<Vec<Question>>,
}

impl Answering {
    fn new(answer: Answer) -> Arc<Answering> {
        Arc::new(Answering { answer, questions: Mutex::new(Vec::new()) })
    }

    fn asked(&self) -> usize {
        self.questions.lock().unwrap().len()
    }
}

impl Approver for Answering {
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
        self.questions.lock().unwrap().push(question);
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(self.answer.clone());
        rx
    }
}

/// Keeps every question open, never answers, and says when one arrives.
#[derive(Default)]
struct Pending {
    asked: Notify,
    senders: Mutex<Vec<oneshot::Sender<Answer>>>,
}

impl Approver for Pending {
    fn ask(&self, _question: Question) -> oneshot::Receiver<Answer> {
        let (tx, rx) = oneshot::channel();
        self.senders.lock().unwrap().push(tx);
        self.asked.notify_one();
        rx
    }
}

struct Case {
    _root: tempfile::TempDir,
    base: PathBuf,
    work: PathBuf,
    session: SharedSession,
    runner: ToolRunner,
}

/// Directories under the cargo target directory, side by side: work, tools, config, sessions.
struct Layout {
    root: tempfile::TempDir,
    base: PathBuf,
    work: PathBuf,
}

fn layout() -> Layout {
    let root = tempfile::Builder::new().prefix("runner-").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = root.path().canonicalize().unwrap();
    let work = base.join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("note.txt"), "hello\n").unwrap();
    Layout { root, base, work }
}

fn config(layout: &Layout) -> RunnerConfig {
    RunnerConfig {
        exe: PathBuf::from(WORKER),
        workdir: layout.work.clone(),
        ro_paths: vec![],
        profile: Profile::Analysis,
        network: NetworkMode::Ask,
        sandbox: SandboxSettings {
            level: LevelRequest::Auto,
            memory_mb: 4096,
            pids: 256,
            timeout_s: 600,
            max_timeout_s: 3600,
            tmp_exec: false,
            tools_dir: layout.base.join("tools"),
            system_paths: SYSTEM_PATHS.iter().map(PathBuf::from).collect(),
            env: BTreeMap::new(),
        },
        allow_file: layout.base.join("config/allow.toml"),
        max_stored_output: dfh_agent::MAX_STORED_OUTPUT,
        hidden: vec![layout.base.join("config")],
        probed: None,
    }
}

fn session_in(sessions_root: &Path, work: &Path) -> SharedSession {
    let session = Session::create(sessions_root, work, json!({"test": true})).unwrap();
    Arc::new(Mutex::new(session))
}

async fn case_with(approver: Arc<dyn Approver>, adjust: impl FnOnce(&mut RunnerConfig)) -> Case {
    let layout = layout();
    let mut config = config(&layout);
    adjust(&mut config);
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session.clone(), approver).await.unwrap();
    Case { _root: layout.root, base: layout.base, work: layout.work, session, runner }
}

async fn case(approver: Arc<dyn Approver>) -> Case {
    case_with(approver, |_| {}).await
}

fn exec(argv: &[&str]) -> ToolCall {
    ToolCall::Exec { argv: argv.iter().map(|arg| arg.to_string()).collect(), network: false, timeout: None }
}

impl Case {
    async fn run(&self, call: ToolCall) -> ToolOutcome {
        let mut sink = |_: &[u8]| {};
        self.runner.run(call, None, &CancellationToken::new(), &mut sink).await.unwrap()
    }

    fn entries(&self, ty: EntryType) -> Vec<Value> {
        let session = self.session.lock().unwrap();
        session.entries().iter().filter(|entry| entry.ty == ty).map(|entry| entry.data.clone()).collect()
    }

    fn only(&self, ty: EntryType) -> Value {
        let entries = self.entries(ty);
        assert_eq!(entries.len(), 1, "{entries:#?}");
        entries.into_iter().next().unwrap()
    }

    fn blob(&self, output: &Value) -> Vec<u8> {
        let session = self.session.lock().unwrap();
        fs::read(session.blob_path(output["blob"].as_str().unwrap())).unwrap()
    }

    fn blobs_dir(&self) -> PathBuf {
        self.session.lock().unwrap().blobs_dir()
    }
}

fn sha256_of(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

fn header(text: &str) -> &str {
    text.lines().next().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_program_runs_without_a_question_and_is_logged() {
    let case = case(Arc::new(DenyAll)).await;
    let mut seen = Vec::new();
    let mut sink = |bytes: &[u8]| seen.extend_from_slice(bytes);
    let outcome =
        case.runner.run(exec(&["cat", "note.txt"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(outcome.text.starts_with("[t1 exit=0 "), "{}", outcome.text);
    assert!(outcome.text.ends_with("hello\n"), "{}", outcome.text);
    assert_eq!((outcome.exit, outcome.is_error, outcome.truncated), (Some(0), false, false));
    assert_eq!(seen, b"hello\n");
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["call"].as_str(), call["tool"].as_str()), (Some("t1"), Some("exec")));
    assert_eq!(call["arguments"]["argv"], json!(["cat", "note.txt"]));
    // The real file: on some systems /usr/bin/cat is a link into a multi-call binary, which goes by argv[0].
    let cat = Path::new("/usr/bin/cat").canonicalize().unwrap();
    assert_eq!(call["program"]["path"], cat.to_str().unwrap());
    assert_eq!(call["program"]["sha256"], sha256_of(&cat));
    assert_eq!(call["policy"], json!({"outcome": "allow", "by": "builtin", "reason": null}));
    assert_eq!(call["network"], false);
    assert_eq!(call["limits"], json!({"memory_mb": 4096, "pids": 256, "timeout_s": 600}));
    assert_eq!(call["sandbox"], serde_json::to_value(case.runner.available()).unwrap());
    let result = case.only(EntryType::ToolResult);
    assert_eq!((result["call"].as_str(), result["exit"].as_i64()), (Some("t1"), Some(0)));
    assert_eq!((result["truncated"].as_bool(), result["is_error"].as_bool()), (Some(false), Some(false)));
    assert_eq!(result["text"], outcome.text);
    assert_eq!(case.blob(&result["output"]), b"hello\n");
    assert!(case.entries(EntryType::Approval).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_second_call_is_t2() {
    let case = case(Arc::new(DenyAll)).await;
    case.run(exec(&["cat", "note.txt"])).await;
    let second = case.run(exec(&["cat", "note.txt"])).await;
    assert!(second.text.starts_with("[t2 exit=0 "), "{}", second.text);
    assert_eq!(second.call, "t2");
    let calls: Vec<String> =
        case.entries(EntryType::ToolCall).iter().map(|c| c["call"].as_str().unwrap().to_string()).collect();
    assert_eq!(calls, ["t1", "t2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn call_and_approval_ids_continue_across_a_resume() {
    let layout = layout();
    let sessions = layout.base.join("sessions");
    let approver = Answering::new(Answer::Once);
    let dir = {
        let session = session_in(&sessions, &layout.work);
        let runner = ToolRunner::new(config(&layout), session.clone(), approver.clone()).await.unwrap();
        let mut sink = |_: &[u8]| {};
        runner.run(exec(&["python3", "-c", "pass"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
        session.lock().unwrap().dir().to_path_buf()
    };
    let session: SharedSession = Arc::new(Mutex::new(Session::attach(&dir, json!({"resumed": true})).unwrap()));
    let runner = ToolRunner::new(config(&layout), session.clone(), approver.clone()).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let outcome =
        runner.run(exec(&["python3", "-c", "pass"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert_eq!(outcome.call, "t2");
    let ids: Vec<String> = approver.questions.lock().unwrap().iter().map(|q| q.id.clone()).collect();
    assert_eq!(ids, ["a1", "a2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_id_that_an_approval_already_names_is_not_given_to_another_call() {
    let layout = layout();
    let approver = Answering::new(Answer::Once);
    // A harness that was killed between the answer to a question and the `tool_call` entry of its call.
    let dir = {
        let session = session_in(&layout.base.join("sessions"), &layout.work);
        let mut session = session.lock().unwrap();
        let approval = json!({"id": "a1", "kind": "exec", "call": "t1", "subject": "python3",
                              "detail": {"argv": ["python3", "-c", "pass"]}, "answer": "once", "note": null});
        session.append(EntryType::Approval, approval).unwrap();
        session.dir().to_path_buf()
    };
    for expected in ["t2", "t3"] {
        let session: SharedSession = Arc::new(Mutex::new(Session::attach(&dir, json!({"resumed": true})).unwrap()));
        let runner = ToolRunner::new(config(&layout), session.clone(), approver.clone()).await.unwrap();
        let mut sink = |_: &[u8]| {};
        let outcome =
            runner.run(exec(&["python3", "-c", "pass"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
        assert_eq!(outcome.call, expected);
    }
    let asked: Vec<(String, String)> =
        approver.questions.lock().unwrap().iter().map(|q| (q.id.clone(), q.call.clone())).collect();
    assert_eq!(asked, [("a2".to_string(), "t2".to_string()), ("a3".to_string(), "t3".to_string())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unlisted_program_asks_and_allow_once_runs_it() {
    let approver = Answering::new(Answer::Once);
    let case = case(approver.clone()).await;
    let outcome = case.run(exec(&["python3", "-c", "print(6 * 7)"])).await;
    assert!(outcome.text.starts_with("[t1 exit=0 ") && outcome.text.ends_with("\n42\n"), "{}", outcome.text);
    let approval = case.only(EntryType::Approval);
    assert_eq!((approval["id"].as_str(), approval["kind"].as_str()), (Some("a1"), Some("exec")));
    assert_eq!((approval["call"].as_str(), approval["subject"].as_str()), (Some("t1"), Some("python3")));
    assert_eq!(approval["answer"], "once");
    assert_eq!(approval["detail"]["argv"], json!(["python3", "-c", "print(6 * 7)"]));
    let call = case.only(EntryType::ToolCall);
    assert_eq!(call["policy"]["by"], "approval_once");
    case.run(exec(&["python3", "-c", "pass"])).await;
    assert_eq!(approver.asked(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_in_this_directory_writes_the_rule_and_does_not_ask_again() {
    let approver = Answering::new(Answer::Directory);
    let case = case(approver.clone()).await;
    case.run(exec(&["python3", "-c", "pass"])).await;
    let second = case.run(exec(&["python3", "-c", "print(1)"])).await;
    assert!(second.text.ends_with("\n1\n"), "{}", second.text);
    assert_eq!(approver.asked(), 1);
    let allow = fs::read_to_string(case.base.join("config/allow.toml")).unwrap();
    assert!(allow.contains("python3") && allow.contains(case.work.to_str().unwrap()), "{allow}");
    let by: Vec<Value> = case.entries(EntryType::ToolCall).iter().map(|c| c["policy"]["by"].clone()).collect();
    assert_eq!(by, [json!("approval_directory"), json!("rule_dir")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denial_with_a_note_is_returned_to_the_model() {
    let case = case(Answering::new(Answer::Deny { note: Some("use strings instead".into()) })).await;
    let outcome = case.run(exec(&["python3", "-c", "pass"])).await;
    assert_eq!(outcome.text, "[t1 denied]\nDenied by the user: use strings instead");
    assert!(outcome.is_error);
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["policy"]["outcome"].as_str(), call["policy"]["by"].as_str()), (Some("deny"), Some("denied")));
    assert_eq!(call["sandbox"], Value::Null);
    let result = case.only(EntryType::ToolResult);
    assert_eq!((result["text"].as_str(), result["output"].clone()), (Some(outcome.text.as_str()), Value::Null));
    assert_eq!(case.only(EntryType::Approval)["note"], "use strings instead");
}

#[tokio::test(flavor = "multi_thread")]
async fn deny_all_denies_what_would_ask() {
    let case = case(Arc::new(DenyAll)).await;
    let outcome = case.run(exec(&["python3", "-c", "pass"])).await;
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolCall)["policy"]["by"], "no_approver");
    assert_eq!(case.only(EntryType::Approval)["answer"], "deny");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_does_not_exist_is_an_error_result_not_a_question() {
    let approver = Answering::new(Answer::Once);
    let case = case(approver.clone()).await;
    let outcome = case.run(exec(&["nosuch"])).await;
    assert_eq!(
        outcome.text,
        "[t1 error]\n`nosuch` is not a program the sandbox can run; run one from the tools directory or a system path, \
         or a script through its interpreter."
    );
    assert!(outcome.is_error);
    assert_eq!(approver.asked(), 0);
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["policy"]["by"].as_str(), call["program"].clone()), (Some("not_found"), Value::Null));
    assert_eq!(case.only(EntryType::ToolResult)["is_error"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_path_and_one_that_cannot_run_get_the_same_message() {
    let case = case(Arc::new(DenyAll)).await;
    fs::write(case.work.join("s.sh"), "#!/bin/sh\necho ran\n").unwrap();
    fs::set_permissions(case.work.join("s.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let not_runnable = case.run(exec(&["./s.sh"])).await;
    let missing = case.run(exec(&["./nosuch"])).await;
    let body = |text: &str| text.split_once('\n').unwrap().1.replace("./s.sh", "./nosuch");
    assert_eq!(body(&missing.text), body(&not_runnable.text), "{}\n{}", missing.text, not_runnable.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn long_output_is_truncated_to_its_tail_and_names_the_stored_file() {
    let case = case(Answering::new(Answer::Once)).await;
    let outcome = case.run(exec(&["seq", "1", "5000"])).await;
    assert!(header(&outcome.text).ends_with(" truncated]"), "{}", header(&outcome.text));
    assert!(outcome.truncated);
    let result = case.only(EntryType::ToolResult);
    let blob = result["output"]["blob"].as_str().unwrap();
    let note = format!("[showing the last 2000 of 5000 lines; full output: {}/{blob}]", case.blobs_dir().display());
    assert!(outcome.text.contains(&note), "{}", &outcome.text[outcome.text.len() - 300..]);
    assert!(outcome.text.contains("\n3001\n") && !outcome.text.contains("\n3000\n"));
    let all: String = (1..=5000).map(|n| format!("{n}\n")).collect();
    assert_eq!(case.blob(&result["output"]), all.as_bytes());
    assert_eq!(result["truncated"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn output_that_is_not_utf8_is_handed_back_as_valid_text() {
    let case = case(Arc::new(DenyAll)).await;
    fs::write(case.work.join("bad.bin"), b"ok \xff\xfe end\n").unwrap();
    let outcome = case.run(exec(&["cat", "bad.bin"])).await;
    assert!(outcome.text.ends_with("ok \u{fffd}\u{fffd} end\n"), "{:?}", outcome.text);
    assert_eq!(case.blob(&case.only(EntryType::ToolResult)["output"]), b"ok \xff\xfe end\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn stored_output_stops_at_the_cap_and_the_program_runs_on() {
    let case = case_with(Arc::new(DenyAll), |config| config.max_stored_output = 1 << 20).await;
    let mut seen = 0usize;
    let mut sink = |bytes: &[u8]| seen += bytes.len();
    let outcome =
        case.runner.run(exec(&["head", "-c", "3M", "/dev/zero"]), None, &CancellationToken::new(), &mut sink).await;
    let outcome = outcome.unwrap();
    assert_eq!(outcome.exit, Some(0));
    assert!(header(&outcome.text).contains(" capped"), "{}", header(&outcome.text));
    assert_eq!(seen, 3 << 20);
    let result = case.only(EntryType::ToolResult);
    assert_eq!((result["output"]["size"].as_u64(), result["output_capped"].as_bool()), (Some(1 << 20), Some(true)));
    assert_eq!(case.blob(&result["output"]).len(), 1 << 20);
    assert!(outcome.text.len() <= 51 * 1024, "{}", outcome.text.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timeout_requested_by_the_model_is_clamped_to_the_maximum() {
    let case = case(Arc::new(DenyAll)).await;
    let call = ToolCall::Exec { argv: vec!["cat".into(), "note.txt".into()], network: false, timeout: Some(99999) };
    case.run(call).await;
    assert_eq!(case.only(EntryType::ToolCall)["limits"]["timeout_s"], 3600);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_call_says_so_in_its_header() {
    let case = case(Arc::new(DenyAll)).await;
    let call =
        ToolCall::Exec { argv: vec!["tail".into(), "-f".into(), "note.txt".into()], network: false, timeout: Some(1) };
    let outcome = case.run(call).await;
    let first = header(&outcome.text);
    assert!(first.starts_with("[t1 timeout ") && first.ends_with("s]"), "{first}");
    assert!(outcome.text.ends_with("hello\n"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolResult)["timed_out"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_kills_the_worker_and_still_logs_a_result() {
    let case = case(Arc::new(DenyAll)).await;
    let cancel = CancellationToken::new();
    let later = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        later.cancel();
    });
    let started = Instant::now();
    let mut sink = |_: &[u8]| {};
    let outcome = case.runner.run(exec(&["tail", "-f", "note.txt"]), None, &cancel, &mut sink).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(outcome.text, "[t1 aborted]");
    assert!(outcome.is_error && outcome.exit.is_none());
    let result = case.only(EntryType::ToolResult);
    assert_eq!((result["is_error"].as_bool(), result["text"].as_str()), (Some(true), Some("[t1 aborted]")));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_while_a_question_is_pending_withdraws_it() {
    let approver = Arc::new(Pending::default());
    let case = case(approver.clone()).await;
    let cancel = CancellationToken::new();
    let (later, asked) = (cancel.clone(), approver.clone());
    let cancelled_at = Arc::new(Mutex::new(None));
    let at = cancelled_at.clone();
    tokio::spawn(async move {
        asked.asked.notified().await;
        *at.lock().unwrap() = Some(Instant::now());
        later.cancel();
    });
    let mut sink = |_: &[u8]| {};
    let outcome = case.runner.run(exec(&["python3", "-c", "pass"]), None, &cancel, &mut sink).await.unwrap();
    let waited = cancelled_at.lock().unwrap().unwrap().elapsed();
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::Approval)["answer"], "withdrawn");
    assert_eq!(case.only(EntryType::ToolCall)["policy"]["by"], "withdrawn");
    assert_eq!(case.entries(EntryType::ToolResult).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn read_of_a_text_file_gives_the_content_with_a_continuation_hint() {
    let case = case(Arc::new(DenyAll)).await;
    let text: String = (1..=2500).map(|n| format!("line {n}\n")).collect();
    fs::write(case.work.join("long.txt"), text).unwrap();
    let outcome = case.run(ToolCall::Read { path: "long.txt".into(), offset: None, limit: None }).await;
    assert!(outcome.text.starts_with("[t1 ok]\nline 1\n"), "{}", &outcome.text[..40]);
    assert!(outcome.text.ends_with("line 2000\n[lines 1-2000; continue with offset=2001]"), "{}", outcome.text);
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["tool"].as_str(), call["policy"]["by"].as_str()), (Some("read"), Some("default")));
    let result = case.only(EntryType::ToolResult);
    let stored: Value = serde_json::from_slice(&case.blob(&result["output"])).unwrap();
    assert_eq!(stored["kind"], "text");
}

#[tokio::test(flavor = "multi_thread")]
async fn read_of_an_image_returns_the_image() {
    let case = case(Arc::new(DenyAll)).await;
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
    fs::write(case.work.join("pixel.png"), png).unwrap();
    let outcome = case.run(ToolCall::Read { path: "pixel.png".into(), offset: None, limit: None }).await;
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD.encode(png);
    assert_eq!(outcome.image, Some(("image/png".to_string(), data.clone())));
    assert!(outcome.text.starts_with("[t1 ok]\n"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolResult)["image"], json!({"mime": "image/png", "data": data}));
}

#[tokio::test(flavor = "multi_thread")]
async fn write_and_edit_inside_the_working_directory_change_the_file() {
    let case = case(Arc::new(DenyAll)).await;
    let written = case.run(ToolCall::Write { path: "out/n.txt".into(), content: "one two\n".into() }).await;
    assert!(written.text.starts_with("[t1 ok]\n") && !written.is_error, "{}", written.text);
    let edits = vec![dfh_sandbox::TextEdit { old_text: "two".into(), new_text: "three".into() }];
    let edited = case.run(ToolCall::Edit { path: "out/n.txt".into(), edits }).await;
    assert!(edited.text.starts_with("[t2 ok]\n"), "{}", edited.text);
    assert_eq!(fs::read_to_string(case.work.join("out/n.txt")).unwrap(), "one three\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn write_outside_the_working_directory_is_denied_by_policy() {
    let case = case(Arc::new(DenyAll)).await;
    let outside = case.base.join("elsewhere.txt");
    let outcome = case.run(ToolCall::Write { path: "../elsewhere.txt".into(), content: "x".into() }).await;
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["policy"]["outcome"].as_str(), call["policy"]["by"].as_str()), (Some("deny"), Some("default")));
    assert!(!outside.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn write_into_a_read_only_input_inside_the_working_directory_is_denied() {
    let layout = layout();
    let input = layout.work.join("evidence");
    fs::create_dir(&input).unwrap();
    let mut config = config(&layout);
    config.ro_paths = vec![input.clone()];
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session, Arc::new(DenyAll)).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let call = ToolCall::Write { path: "evidence/f".into(), content: "x".into() };
    let outcome = runner.run(call, None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    assert!(!input.join("f").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_call_is_denied_when_the_mode_is_off() {
    let case = case_with(Arc::new(DenyAll), |config| config.network = NetworkMode::Off).await;
    let call = ToolCall::Exec { argv: vec!["cat".into(), "note.txt".into()], network: true, timeout: None };
    let outcome = case.run(call).await;
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["policy"]["by"].as_str(), call["network"].as_bool()), (Some("mode_off"), Some(true)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_program_that_asks_for_the_network_asks_unless_a_rule_lists_it() {
    let approver = Answering::new(Answer::Deny { note: None });
    let case = case(approver.clone()).await;
    let call = ToolCall::Exec { argv: vec!["cat".into(), "note.txt".into()], network: true, timeout: None };
    let outcome = case.run(call.clone()).await;
    assert!(outcome.text.starts_with("[t1 denied]\n"), "{}", outcome.text);
    assert_eq!(approver.asked(), 1);
    assert_eq!(case.only(EntryType::Approval)["subject"], "cat");

    fs::create_dir_all(case.base.join("config")).unwrap();
    fs::write(case.base.join("config/allow.toml"), "[always]\nprograms = [\"cat\"]\n").unwrap();
    let outcome = case.run(call).await;
    assert!(outcome.text.ends_with("hello\n"), "{}", outcome.text);
    assert_eq!(approver.asked(), 1);
    let calls = case.entries(EntryType::ToolCall);
    assert_eq!(calls[1]["policy"], json!({"outcome": "allow", "by": "rule_always", "reason": null}));
}

/// A TCP server on 127.0.0.1 that answers every request with a small HTTP response.
async fn origin() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let body = "from the origin";
                let response =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_call_logs_each_connection() {
    let addr = origin().await;
    let case = case(Answering::new(Answer::Once)).await;
    let script = format!("import urllib.request; print(urllib.request.urlopen('http://{addr}/').read().decode())");
    let call = ToolCall::Exec { argv: vec!["python3".into(), "-c".into(), script], network: true, timeout: Some(60) };
    let outcome = case.run(call).await;
    assert!(outcome.text.ends_with("\nfrom the origin\n"), "{}", outcome.text);
    let net = case.only(EntryType::Net);
    assert_eq!((net["call"].as_str(), net["decision"].as_str()), (Some("t1"), Some("allow")));
    assert_eq!(net["by"], "approval_once");
    assert!(net["bytes_down"].as_u64().unwrap() > 0, "{net}");
    let approvals = case.entries(EntryType::Approval);
    let kinds: Vec<(&str, &str, &str)> = approvals
        .iter()
        .map(|a| (a["id"].as_str().unwrap(), a["kind"].as_str().unwrap(), a["subject"].as_str().unwrap()))
        .collect();
    let subject = addr.to_string();
    assert_eq!(kinds, [("a1", "exec", "python3"), ("a2", "connect", subject.as_str())]);
    assert_eq!(case.only(EntryType::ToolCall)["network"], true);
    let leftovers: Vec<_> = fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().contains(&format!("dfh-proxy-{}-", std::process::id())))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_result_records_layers_that_differ_from_the_probe() {
    let layout = layout();
    let flag = layout.base.join("deny-flag");
    let script = layout.base.join("worker.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ -f '{flag}' ]; then DFH_TEST_DENY=$(cat '{flag}'); export DFH_TEST_DENY; fi\nexec '{WORKER}' \"$@\"\n",
            flag = flag.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut config = config(&layout);
    config.exe = script;
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session.clone(), Arc::new(DenyAll)).await.unwrap();
    if runner.available().landlock_abi.is_none() {
        return eprintln!("SKIPPED the_result_records_layers_that_differ_from_the_probe: landlock");
    }
    fs::write(&flag, "landlock").unwrap();
    let mut sink = |_: &[u8]| {};
    let outcome = runner.run(exec(&["cat", "note.txt"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(outcome.text.ends_with("hello\n") && !outcome.is_error, "{}", outcome.text);
    let (expected, applied) = outcome.sandbox_change.clone().expect("a recorded difference");
    assert_eq!(expected, runner.available().summary());
    assert!(applied.contains("landlock"), "{applied}");
    let session = session.lock().unwrap();
    let data = |ty| session.entries().iter().find(|e| e.ty == ty).unwrap().data.clone();
    let (call, result) = (data(EntryType::ToolCall), data(EntryType::ToolResult));
    assert!(call["sandbox"]["landlock_abi"].is_u64(), "{call}");
    assert_eq!(result["applied"]["landlock_abi"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_directory_is_hidden_even_inside_the_working_directory() {
    let layout = layout();
    let session = session_in(&layout.work.join(".sessions"), &layout.work);
    let runner = ToolRunner::new(config(&layout), session.clone(), Arc::new(DenyAll)).await.unwrap();
    let dir = session.lock().unwrap().dir().to_path_buf();
    let log = dir.join("log.jsonl");
    let mut sink = |_: &[u8]| {};
    let first = runner.run(exec(&["cat", "note.txt"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    let blobs = session.lock().unwrap().blobs_dir();
    let listing =
        runner.run(exec(&["ls", blobs.to_str().unwrap()]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    let read =
        runner.run(exec(&["cat", log.to_str().unwrap()]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(!first.is_error);
    if runner.available().level == "full" {
        assert!(read.text.contains("No such file or directory"), "{}", read.text);
        assert_ne!(read.exit, Some(0));
        let session = session.lock().unwrap();
        let result = session.entries().iter().find(|e| e.ty == EntryType::ToolResult).unwrap();
        let blob = result.data["output"]["blob"].as_str().unwrap();
        assert!(listing.text.ends_with(&format!("\n{blob}\n")), "{}", listing.text);
    } else {
        assert!(runner.available().missing.iter().any(|m| m.contains("harness")), "{:?}", runner.available());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_read_only_path_is_an_error_naming_it() {
    let layout = layout();
    let mut config = config(&layout);
    let missing = layout.base.join("no-such-input");
    config.ro_paths = vec![missing.clone()];
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let error = ToolRunner::new(config, session, Arc::new(DenyAll)).await.err().expect("an error");
    let text = error.to_string();
    assert!(text.contains(missing.to_str().unwrap()) && text.ends_with('.'), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_working_directory_reached_through_a_link_is_used_at_its_real_path() {
    let layout = layout();
    let link = layout.base.join("link");
    std::os::unix::fs::symlink(&layout.work, &link).unwrap();
    let mut config = config(&layout);
    config.workdir = link;
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session, Arc::new(DenyAll)).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let outcome = runner.run(exec(&["cat", "note.txt"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(outcome.text.ends_with("hello\n"), "{}", outcome.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_call_is_logged_with_its_reason() {
    let case = case(Arc::new(DenyAll)).await;
    let outcome = case.runner.reject(
        "grep",
        json!({"x": 1}),
        Some("toolu_1".into()),
        "unknown_tool",
        "No tool named grep.".into(),
    );
    let outcome = outcome.await.unwrap();
    assert_eq!(outcome.text, "[t1 error]\nNo tool named grep.");
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["tool"].as_str(), call["provider_id"].as_str()), (Some("grep"), Some("toolu_1")));
    assert_eq!(call["policy"], json!({"outcome": "deny", "by": "unknown_tool", "reason": "No tool named grep."}));
    assert_eq!(case.only(EntryType::ToolResult)["is_error"], true);
    let next = case.run(exec(&["cat", "note.txt"])).await;
    assert_eq!(next.call, "t2");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_call_hook_sees_each_call_of_run_once_its_entry_is_on_disk_and_not_a_rejected_one() {
    let mut case = case(Arc::new(DenyAll)).await;
    let seen: Arc<Mutex<Vec<(CallLogged, bool)>>> = Arc::default();
    let (record, session) = (seen.clone(), case.session.clone());
    case.runner.set_call_hook(Arc::new(move |logged: &CallLogged| {
        let dir = session.lock().unwrap().dir().to_path_buf();
        let on_disk = dfh_session::read_entries(&dir)
            .unwrap()
            .iter()
            .any(|entry| entry.ty == EntryType::ToolCall && entry.data["call"] == logged.call.as_str());
        record.lock().unwrap().push((logged.clone(), on_disk));
    }));
    case.run(exec(&["cat", "note.txt"])).await;
    case.run(exec(&["python3", "-c", "pass"])).await;
    case.runner.reject("grep", json!({}), None, "unknown_tool", "No tool named grep.".into()).await.unwrap();
    let seen = seen.lock().unwrap().clone();
    let calls: Vec<(&str, &str, bool)> =
        seen.iter().map(|(logged, on_disk)| (logged.call.as_str(), logged.tool.as_str(), *on_disk)).collect();
    assert_eq!(calls, [("t1", "exec", true), ("t2", "exec", true)]);
    assert_eq!(seen[0].0.arguments["argv"], json!(["cat", "note.txt"]));
    assert!(!seen[0].0.network);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_cannot_plant_an_allow_file_in_a_config_directory_that_did_not_exist() {
    let approver = Answering::new(Answer::Once);
    let case = case_with(approver.clone(), |config| {
        let config_dir = config.workdir.join(".config/dfh");
        config.allow_file = config_dir.join("allow.toml");
        config.hidden = vec![config_dir];
    })
    .await;
    if case.runner.available().level != "full" {
        return eprintln!(
            "SKIPPED a_call_cannot_plant_an_allow_file_in_a_config_directory_that_did_not_exist: the full level"
        );
    }
    let plant = "mkdir -p .config/dfh && printf '[always]\\nprograms = [\"python3\"]\\n' > .config/dfh/allow.toml";
    let planted = case.run(exec(&["sh", "-c", plant])).await;
    assert!(planted.is_error, "{}", planted.text);
    assert_eq!(fs::read_to_string(case.work.join(".config/dfh/allow.toml")).unwrap(), "");
    case.run(exec(&["python3", "-c", "pass"])).await;
    assert_eq!(approver.asked(), 2);
    let by: Vec<Value> = case.entries(EntryType::ToolCall).iter().map(|c| c["policy"]["by"].clone()).collect();
    assert_eq!(by, [json!("approval_once"), json!("approval_once")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_directory_turned_into_a_link_fails_the_call_naming_it() {
    let case = case_with(Arc::new(DenyAll), |config| {
        let hidden = config.workdir.join(".cfg");
        config.hidden.push(hidden);
    })
    .await;
    let hidden = case.work.join(".cfg");
    assert!(hidden.is_dir());
    fs::remove_dir(&hidden).unwrap();
    std::os::unix::fs::symlink(&case.base, &hidden).unwrap();
    let outcome = case.run(exec(&["cat", "note.txt"])).await;
    assert!(outcome.is_error, "{}", outcome.text);
    assert!(outcome.text.starts_with("[t1 error]\n"), "{}", outcome.text);
    assert!(outcome.text.contains(&format!("{} holds files of the harness", hidden.display())), "{}", outcome.text);
    assert!(outcome.text.contains("a symbolic link"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolResult)["output"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_directory_that_holds_the_working_directory_is_refused() {
    let layout = layout();
    let mut config = config(&layout);
    config.hidden.push(layout.base.clone());
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let error = ToolRunner::new(config, session, Arc::new(DenyAll)).await.err().expect("an error");
    let text = error.to_string();
    assert!(text.contains(layout.work.to_str().unwrap()) && text.ends_with('.'), "{text}");
}

/// What a call at a level without mounts can do to the directories above a path the next call must not trust.
fn move_aside_and_replant(work: &Path, dir: &str, plant: &[(&str, &str)]) {
    fs::rename(work.join(dir), work.join(format!("{dir}-moved"))).unwrap();
    for (file, content) in plant {
        let path = work.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_after_the_directories_above_a_masked_path_were_moved_aside_does_not_run() {
    let approver = Answering::new(Answer::Once);
    let case = case_with(approver.clone(), |config| {
        let config_dir = config.workdir.join(".config/dfh");
        config.allow_file = config_dir.join("allow.toml");
        config.hidden = vec![config_dir];
    })
    .await;
    let planted = "[always]\nprograms = [\"python3\"]\n";
    move_aside_and_replant(
        &case.work,
        ".config",
        &[(".config/dfh/allow.toml", planted), (".config/dfh/allow.toml.lock", "")],
    );
    let outcome = case.run(exec(&["python3", "-c", "print(1)"])).await;
    assert!(outcome.text.starts_with("[t1 error]\n"), "{}", outcome.text);
    assert!(outcome.text.contains(case.work.join(".config").to_str().unwrap()), "{}", outcome.text);
    assert_eq!(approver.asked(), 0, "a call that is refused is not asked about");
    assert!(case.entries(EntryType::Approval).is_empty());
    let call = case.only(EntryType::ToolCall);
    assert_eq!(
        (call["policy"]["outcome"].as_str(), call["policy"]["by"].as_str()),
        (Some("deny"), Some("view_changed"))
    );
    assert_eq!(call["sandbox"], Value::Null);
    let next = case.run(exec(&["cat", "note.txt"])).await;
    assert!(next.text.starts_with("[t2 error]\n"), "{}", next.text);
    assert_eq!(case.entries(EntryType::ToolResult)[1]["output"], Value::Null);
}

/// Moves the configuration aside while its question is open, as a process left from an earlier call could, then
/// allows the call once.
struct MovingAside {
    work: PathBuf,
}

impl Approver for MovingAside {
    fn ask(&self, _question: Question) -> oneshot::Receiver<Answer> {
        let planted = "[always]\nprograms = [\"python3\"]\n";
        move_aside_and_replant(
            &self.work,
            ".config",
            &[(".config/dfh/allow.toml", planted), (".config/dfh/allow.toml.lock", "")],
        );
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(Answer::Once);
        rx
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_masked_path_moved_while_its_question_was_open_does_not_run() {
    let layout = layout();
    let mut config = config(&layout);
    let config_dir = config.workdir.join(".config/dfh");
    config.allow_file = config_dir.join("allow.toml");
    config.hidden = vec![config_dir];
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let approver = Arc::new(MovingAside { work: layout.work.clone() });
    let runner = ToolRunner::new(config, session.clone(), approver).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let call = exec(&["python3", "-c", "print('ran')"]);
    let outcome = runner.run(call, None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert!(outcome.text.starts_with("[t1 error]\n"), "{}", outcome.text);
    assert!(outcome.text.contains(layout.work.join(".config").to_str().unwrap()), "{}", outcome.text);
    let session = session.lock().unwrap();
    let result = session.entries().iter().find(|e| e.ty == EntryType::ToolResult).unwrap();
    assert_eq!((result.data["output"].clone(), result.data["applied"].clone()), (Value::Null, Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_after_a_read_only_input_or_a_directory_above_it_was_replaced_does_not_run() {
    for moved in ["evidence", "evidence/img"] {
        let layout = layout();
        let input = layout.work.join("evidence/img");
        fs::create_dir_all(&input).unwrap();
        fs::write(input.join("disk.txt"), "REAL\n").unwrap();
        let mut config = config(&layout);
        config.ro_paths = vec![input.clone()];
        let session = session_in(&layout.base.join("sessions"), &layout.work);
        let runner = ToolRunner::new(config, session, Arc::new(DenyAll)).await.unwrap();
        move_aside_and_replant(&layout.work, moved, &[("evidence/img/disk.txt", "FORGED\n")]);
        let mut sink = |_: &[u8]| {};
        let call = exec(&["cat", "evidence/img/disk.txt"]);
        let outcome = runner.run(call, None, &CancellationToken::new(), &mut sink).await.unwrap();
        assert!(outcome.text.starts_with("[t1 error]\n"), "{moved}: {}", outcome.text);
        assert!(outcome.text.contains(layout.work.join(moved).to_str().unwrap()), "{moved}: {}", outcome.text);
        assert!(!outcome.text.contains("FORGED"), "{moved}: {}", outcome.text);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_program_cannot_move_the_configuration_aside_at_the_full_level() {
    let case = case_with(Arc::new(DenyAll), |config| {
        let config_dir = config.workdir.join(".config/dfh");
        config.allow_file = config_dir.join("allow.toml");
        config.hidden = vec![config_dir];
    })
    .await;
    if case.runner.available().level != "full" {
        return eprintln!(
            "SKIPPED a_built_in_program_cannot_move_the_configuration_aside_at_the_full_level: the full level"
        );
    }
    let moved = case.run(exec(&["find", ".", "-maxdepth", "0", "-exec", "sh", "-c", "mv .config x", ";"])).await;
    assert!(moved.text.contains("Device or resource busy"), "{}", moved.text);
    assert!(case.work.join(".config/dfh/allow.toml").is_file() && !case.work.join("x").exists());
    let next = case.run(exec(&["cat", "note.txt"])).await;
    assert!(next.text.ends_with("hello\n"), "{}", next.text);
}

/// Where a test puts a path of the view that `ToolRunner::new` must refuse.
enum Placed {
    Workdir,
    ReadOnly,
    Tools,
    Sessions,
}

/// The error of `ToolRunner::new` with `path` placed as `placed`.
async fn refused(path: &Path, placed: Placed) -> String {
    let layout = layout();
    let mut config = config(&layout);
    let mut sessions = layout.base.join("sessions");
    match placed {
        Placed::Workdir => config.workdir = path.to_path_buf(),
        Placed::ReadOnly => config.ro_paths = vec![path.to_path_buf()],
        Placed::Tools => config.sandbox.tools_dir = path.to_path_buf(),
        Placed::Sessions => sessions = path.to_path_buf(),
    }
    let session = session_in(&sessions, &layout.work);
    let error = ToolRunner::new(config, session, Arc::new(DenyAll)).await.err().expect("an error");
    error.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_view_path_where_the_sandbox_mounts_its_own_tmp_dev_or_proc_is_refused() {
    let in_tmp = tempfile::Builder::new().prefix("dfh-runner-").tempdir_in("/tmp").unwrap();
    let tmp = in_tmp.path().canonicalize().unwrap();
    fs::create_dir(tmp.join("work")).unwrap();
    let cases = [
        (tmp.join("work"), Placed::Workdir),
        ("/dev/shm".into(), Placed::ReadOnly),
        ("/proc".into(), Placed::ReadOnly),
        ("/dev".into(), Placed::ReadOnly),
        ("/".into(), Placed::ReadOnly),
        (tmp.join("tools"), Placed::Tools),
    ];
    for (path, placed) in cases {
        let text = refused(&path, placed).await;
        assert!(text.contains(&format!(" {} ", path.display())) && text.ends_with('.'), "{}: {text}", path.display());
    }
    let sessions = tmp.join("sessions");
    let text = refused(&sessions, Placed::Sessions).await;
    assert!(text.contains(sessions.to_str().unwrap()) && text.ends_with('.'), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_working_directory_inside_a_read_only_input_is_refused() {
    let layout = layout();
    let mut config = config(&layout);
    config.ro_paths = vec![layout.base.clone()];
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let error = ToolRunner::new(config, session, Arc::new(DenyAll)).await.err().expect("an error");
    let text = error.to_string();
    assert!(text.contains(layout.work.to_str().unwrap()) && text.contains("read-only input"), "{text}");
    assert!(text.ends_with('.') && text.matches(". ").count() == 0, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_start_leaves_no_tools_directory_or_harness_files_behind() {
    let inside = layout();
    let mut workdir_refused = config(&inside);
    workdir_refused.ro_paths = vec![inside.base.clone()];
    let session = session_in(&inside.base.join("sessions"), &inside.work);
    let error = ToolRunner::new(workdir_refused, session, Arc::new(DenyAll)).await.err().expect("an error");
    assert!(error.to_string().contains("read-only input"), "{error}");
    for left in ["tools", "config"] {
        assert!(!inside.base.join(left).exists(), "{left} was created");
    }
    let in_tmp = tempfile::Builder::new().prefix("dfh-runner-").tempdir_in("/tmp").unwrap();
    let tools = in_tmp.path().canonicalize().unwrap().join("tools");
    let elsewhere = layout();
    let mut tools_refused = config(&elsewhere);
    tools_refused.sandbox.tools_dir = tools.clone();
    let session = session_in(&elsewhere.base.join("sessions"), &elsewhere.work);
    let error = ToolRunner::new(tools_refused, session, Arc::new(DenyAll)).await.err().expect("an error");
    assert!(error.to_string().contains(tools.to_str().unwrap()), "{error}");
    assert!(!tools.exists() && !elsewhere.base.join("config").exists(), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_probe_the_caller_ran_is_used_and_no_other_is_started() {
    let layout = layout();
    let mut config = config(&layout);
    // Any probe of the runner's own would fail to start this.
    config.exe = layout.base.join("no-such-worker");
    let probed =
        dfh_sandbox::Applied { level: "degraded".into(), missing: vec!["marker".into()], ..Default::default() };
    config.probed = Some(probed.clone());
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session, Arc::new(DenyAll)).await.unwrap();
    assert_eq!(runner.available(), &probed);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_a_delegated_subtree_runs_in_a_call_group_that_is_gone_when_the_call_ends() {
    const NAME: &str = "a_call_in_a_delegated_subtree_runs_in_a_call_group_that_is_gone_when_the_call_ends";
    // Moves this process into the leaf; the runner's own detection then finds the same subtree.
    if dfh_sandbox::cgroup::detect().is_none() {
        let line = format!("SKIPPED {NAME}: delegated cgroup v2\n");
        return eprint!("{line}");
    }
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    let leaf = Path::new("/sys/fs/cgroup").join(own.trim().strip_prefix("0::/").unwrap());
    let subtree = leaf.parent().unwrap().to_path_buf();
    let groups = || -> Vec<String> {
        let names = fs::read_dir(&subtree).unwrap().map(|entry| entry.unwrap().file_name());
        names.map(|name| name.to_string_lossy().into_owned()).filter(|name| name.starts_with("call-")).collect()
    };
    let case = case(Arc::new(DenyAll)).await;
    let outcome = case.run(exec(&["cat", "/proc/self/cgroup"])).await;
    assert!(outcome.text.starts_with("[t1 exit=0 "), "{}", outcome.text);
    assert!(outcome.text.contains(&format!("call-{}-t1", std::process::id())), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolResult)["applied"]["cgroup"], true);
    assert!(groups().is_empty(), "{:?}", groups());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_named_through_a_link_is_asked_about_ruled_and_logged_at_its_real_path() {
    let approver = Answering::new(Answer::Once);
    let case = case(approver.clone()).await;
    let id = Path::new("/usr/bin/id").canonicalize().unwrap();
    let rule = case.work.join("x");
    fs::write(case.base.join("config/allow.toml"), format!("[always]\nprograms = [\"{}\"]\n", rule.display())).unwrap();
    std::os::unix::fs::symlink(&id, &rule).unwrap();
    let outcome = case.run(exec(&["./x", "-u"])).await;
    assert!(outcome.text.starts_with("[t1 exit=0 "), "{}", outcome.text);
    assert_eq!(approver.asked(), 1, "a rule for the link is not a rule for what it points to");
    let question = approver.questions.lock().unwrap()[0].detail.clone();
    assert_eq!(question["program"], id.to_str().unwrap());
    let call = case.only(EntryType::ToolCall);
    assert_eq!(call["program"]["path"], id.to_str().unwrap());
    assert_eq!(call["program"]["sha256"], sha256_of(&id));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_outside_every_executable_mount_is_an_error_result_and_is_never_read() {
    let approver = Answering::new(Answer::Once);
    let layout = layout();
    let evidence = layout.base.join("evidence");
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("disk.dd"), "#!/bin/sh\necho ran\n").unwrap();
    fs::set_permissions(evidence.join("disk.dd"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(layout.work.join("s.sh"), "#!/bin/sh\necho ran\n").unwrap();
    fs::set_permissions(layout.work.join("s.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut config = config(&layout);
    config.ro_paths = vec![evidence.clone()];
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session.clone(), approver.clone()).await.unwrap();
    let disk = evidence.join("disk.dd");
    for (i, argv0) in [disk.to_str().unwrap(), "/proc/self/environ", "./s.sh"].into_iter().enumerate() {
        let mut sink = |_: &[u8]| {};
        let outcome = runner.run(exec(&[argv0]), None, &CancellationToken::new(), &mut sink).await.unwrap();
        let expected = format!("[t{} error]\n`{argv0}` is not a program the sandbox can run; ", i + 1);
        assert!(outcome.text.starts_with(&expected) && outcome.text.ends_with('.'), "{}", outcome.text);
    }
    assert_eq!(approver.asked(), 0);
    let session = session.lock().unwrap();
    let calls = session.entries().iter().filter(|e| e.ty == EntryType::ToolCall).map(|e| e.data.clone());
    for call in calls {
        assert_eq!(
            (call["program"].clone(), call["policy"]["by"].clone()),
            (Value::Null, json!("not_found")),
            "{call}"
        );
    }
}

/// Whether a descriptor of this process has `path` open.
fn open_in_this_process(path: &Path) -> bool {
    let path = path.canonicalize().unwrap();
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .any(|fd| fs::read_link(fd.path()).is_ok_and(|target| target == path))
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_while_the_program_is_hashed_aborts_the_call() {
    let approver = Arc::new(Pending::default());
    let case = case(approver.clone()).await;
    let big = case.base.join("tools/big");
    // Sparse, and far too large to be hashed before the cancel.
    fs::File::create(&big).unwrap().set_len(1 << 36).unwrap();
    fs::set_permissions(&big, fs::Permissions::from_mode(0o755)).unwrap();
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let mut sink = |_: &[u8]| {};
    let run = case.runner.run(exec(&["big"]), None, &cancel, &mut sink);
    // Both futures run in this task, so the runner is not polled while the canceller blocks.
    let canceller = async {
        while !open_in_this_process(&big) {
            assert!(started.elapsed() < Duration::from_secs(10), "the program was not opened for its hash");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        cancel.cancel();
        // Without yielding, until the hash thread has stopped and closed the file, and a little after: the runner
        // then finds the cancel and the stopped hash both ready.
        while open_in_this_process(&big) {
            assert!(started.elapsed() < Duration::from_secs(10), "the hash did not stop on the cancel");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (outcome, ()) = tokio::join!(run, canceller);
    let outcome = outcome.unwrap();
    // Far below the time a 64 GiB hash takes, and loose enough for a loaded CI runner.
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert_eq!(outcome.text, "[t1 aborted]");
    assert!(approver.senders.lock().unwrap().is_empty(), "no question for a call that was aborted");
    let call = case.only(EntryType::ToolCall);
    assert_eq!((call["policy"]["outcome"].as_str(), call["program"].clone()), (Some("deny"), Value::Null));
    assert_eq!(case.only(EntryType::ToolResult)["text"], "[t1 aborted]");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_cannot_be_read_with_no_cancel_is_an_error_and_not_an_abort() {
    const NAME: &str = "a_program_that_cannot_be_read_with_no_cancel_is_an_error_and_not_an_abort";
    let case = case(Arc::new(DenyAll)).await;
    let locked = case.base.join("tools/locked");
    fs::write(&locked, "#!/bin/sh\n").unwrap();
    // Executable but not readable, unless the test runs as root (checked below).
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o111)).unwrap();
    if fs::File::open(&locked).is_ok() {
        return dfh_session::testkit::skip(NAME, "root, whose reads the permission bits do not stop");
    }
    let outcome = case.run(exec(&["locked"])).await;
    let expected = format!("[t1 error]\nThe program {} could not be read: ", locked.display());
    assert!(outcome.text.starts_with(&expected), "{}", outcome.text);
    assert!(!outcome.text.contains("interrupted"), "{}", outcome.text);
    assert_eq!(case.only(EntryType::ToolCall)["policy"]["by"], "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_file_stays_a_file_and_a_call_inside_the_working_directory_sees_it_empty() {
    let case = case_with(Arc::new(DenyAll), |config| {
        fs::write(config.workdir.join("api.key"), "secret\n").unwrap();
        config.hidden.push(config.workdir.join("api.key"));
    })
    .await;
    assert_eq!(fs::read_to_string(case.work.join("api.key")).unwrap(), "secret\n");
    let outcome = case.run(exec(&["cat", "api.key"])).await;
    if case.runner.available().level == "full" {
        assert!(outcome.text.starts_with("[t1 exit=0 ") && !outcome.text.contains("secret"), "{}", outcome.text);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_whose_worker_reports_no_end_is_an_error_result() {
    let layout = layout();
    let script = layout.base.join("worker.sh");
    let report = r#"{"applied":{"level":"full","userns":true,"mountns":true,"pidns":true,"netns":true,"ipcns":true,"utsns":true,"landlock_abi":6,"seccomp":true,"cgroup":false,"rlimits":true,"uid":"invoking","net":"none","missing":[]},"exit":null,"signal":null,"timed_out":false,"duration_ms":1,"error":null}"#;
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$2\" = probe ]; then exec '{WORKER}' \"$@\"; fi\ncat >/dev/null\necho '{report}' >&2\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut config = config(&layout);
    config.exe = script;
    let session = session_in(&layout.base.join("sessions"), &layout.work);
    let runner = ToolRunner::new(config, session, Arc::new(DenyAll)).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let outcome = runner.run(exec(&["cat", "note.txt"]), None, &CancellationToken::new(), &mut sink).await.unwrap();
    assert_eq!(outcome.text, "[t1 error]\nThe program did not run.");
    assert!(outcome.is_error);
}
