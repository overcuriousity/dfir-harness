//! The run loop: it owns the agent and the screen, feeds `App` with events and keys and carries out what it asks.

use std::future::Future;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use dfh_agent::{AgentHandle, Event, SessionSource, State};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::keys::Action;
use super::picker::PickerKind;
use super::state::{App, Item};
use super::theme::Status;
use crate::error::{CliError, Result};

/// At most one draw per frame, however fast a reply streams.
const FRAME: Duration = Duration::from_millis(16);
/// What counts down is drawn once a second.
const TICK: Duration = Duration::from_secs(1);
/// The events taken between two looks at the keys.
const BATCH: usize = 512;

pub enum UiInput {
    Key(KeyEvent),
    Paste(String),
    Resize,
}

/// Where the loop draws: the terminal, or a recorder in tests.
pub trait Screen {
    fn draw(&mut self, app: &App) -> std::io::Result<()>;
}

/// A running agent.
pub struct Started {
    pub handle: AgentHandle,
    pub events: UnboundedReceiver<Event>,
}

/// The first items of a session's transcript.
pub type Startup = Box<dyn Fn(&State) -> Vec<Item> + Send + Sync>;

/// What the loop needs to know of its surroundings.
pub struct Places {
    pub sessions_root: PathBuf,
    /// Canonical: the sessions listed for `/resume` are this directory's.
    pub workdir: PathBuf,
    /// What a new session's transcript starts with.
    pub startup: Startup,
}

/// What a task the loop started reports back.
enum Back {
    State(State),
    Notice(Status, String),
    /// A branch as `AgentHandle::replay` gives it.
    Loaded(Vec<Event>),
    Picker(PickerKind),
}

struct Driver<'a, S> {
    app: App,
    session: Started,
    start: S,
    places: &'a Places,
    /// Tagged with the session they belong to, so that an answer for a session left behind is dropped.
    back: UnboundedSender<(u64, Back)>,
    generation: u64,
}

/// Runs the interface until the user quits, a signal arrives on `stops` or the input ends; the session is then
/// closed and sealed, unless a second signal or Ctrl+C gives that up. Returns the directory of the session that
/// was open last.
pub async fn run<S, F>(
    app: App,
    screen: &mut (dyn Screen + Send),
    inputs: &mut UnboundedReceiver<UiInput>,
    session: Started,
    start: S,
    places: &Places,
    stops: &mut UnboundedReceiver<()>,
) -> Result<PathBuf>
where
    S: Fn(SessionSource) -> F,
    F: Future<Output = Result<Started>>,
{
    let (back, mut answers) = unbounded_channel();
    let mut driver = Driver { app, session, start, places, back, generation: 0 };
    let mut dirty = true;
    let mut drawn: Option<Instant> = None;
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let ended = loop {
        let wait = drawn.map_or(Duration::ZERO, |drawn| FRAME.saturating_sub(drawn.elapsed()));
        if dirty && wait.is_zero() {
            if let Err(error) = screen.draw(&driver.app) {
                break Err(CliError::Message(format!("The terminal could not be drawn: {error}.")));
            }
            (dirty, drawn) = (false, Some(Instant::now()));
        }
        tokio::select! {
            biased;
            () = signalled(stops) => break Ok(()),
            input = inputs.recv() => {
                let actions = match input {
                    None => break Ok(()),
                    Some(UiInput::Key(key)) => driver.app.on_key(key, Instant::now()),
                    Some(UiInput::Paste(text)) => {
                        driver.app.on_paste(text);
                        Vec::new()
                    }
                    Some(UiInput::Resize) => Vec::new(),
                };
                dirty = true;
                let mut quit = false;
                for action in actions {
                    quit |= driver.perform(action).await.is_break();
                }
                if quit {
                    break Ok(());
                }
            }
            event = driver.session.events.recv() => {
                let Some(event) = event else {
                    break Err(CliError::Message("The agent stopped while the interface was open.".into()));
                };
                driver.on_event(event);
                // What has piled up is taken before the next draw, or a fast producer would outrun the screen.
                for _ in 0..BATCH {
                    match driver.session.events.try_recv() {
                        Ok(event) => driver.on_event(event),
                        Err(_) => break,
                    }
                }
                dirty = true;
            }
            Some((generation, answer)) = answers.recv() => {
                if generation == driver.generation {
                    driver.answered(answer);
                    dirty = true;
                }
            }
            () = tokio::time::sleep(wait), if dirty => {}
            _ = ticker.tick(), if driver.app.counts_down() => {
                driver.app.on_tick(Instant::now());
                dirty = true;
            }
        }
    };
    let dir = driver.app.state().session_dir.clone();
    // Closing can take as long as hashing the inputs does: it is announced, and it can be given up.
    driver.app.notice(Status::Neutral, "Closing the session.");
    let _ = screen.draw(&driver.app);
    let closing = driver.session.handle.shutdown();
    tokio::pin!(closing);
    let closed = loop {
        tokio::select! {
            biased;
            closed = &mut closing => break closed.map_err(CliError::from),
            () = signalled(stops) => break Err(CliError::Message(crate::modes::not_closed(Some(&dir)))),
            input = inputs.recv() => {
                let interrupt = |key: &KeyEvent| {
                    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
                };
                if !matches!(&input, Some(UiInput::Key(key)) if !interrupt(key)) && !matches!(input, Some(UiInput::Paste(_) | UiInput::Resize)) {
                    break Err(CliError::Message(crate::modes::not_closed(Some(&dir))));
                }
            }
        }
    };
    ended?;
    closed?;
    Ok(dir)
}

/// The next signal; a channel nobody sends on any more never signals.
async fn signalled(stops: &mut UnboundedReceiver<()>) {
    if stops.recv().await.is_none() {
        std::future::pending::<()>().await;
    }
}

impl<S, F> Driver<'_, S>
where
    S: Fn(SessionSource) -> F,
    F: Future<Output = Result<Started>>,
{
    fn on_event(&mut self, event: Event) {
        // What moves the numbers of the status row.
        let moved = matches!(
            event,
            Event::MessageEnd { .. }
                | Event::ToolEnd { .. }
                | Event::RunEnd { .. }
                | Event::Sealed { .. }
                | Event::ModelChanged { .. }
                | Event::CompactionEnd { .. }
        );
        self.app.on_event(event, Instant::now());
        if moved {
            self.later(|handle| async move { handle.state().await.ok().map(Back::State) });
        }
    }

    fn answered(&mut self, answer: Back) {
        match answer {
            Back::State(state) => self.app.absorb(state),
            Back::Notice(status, text) => self.app.notice(status, &text),
            Back::Loaded(branch) => self.app.load(branch, Instant::now()),
            Back::Picker(kind) => self.app.open_picker(kind),
        }
    }

    /// Asks the agent beside the loop, which goes on drawing and taking keys meanwhile.
    fn later<T, A>(&self, ask: T)
    where
        T: FnOnce(AgentHandle) -> A,
        A: Future<Output = Option<Back>> + Send + 'static,
    {
        let (back, generation) = (self.back.clone(), self.generation);
        let asked = ask(self.session.handle.clone());
        tokio::spawn(async move {
            if let Some(answer) = asked.await {
                let _ = back.send((generation, answer));
            }
        });
    }

    fn refused(&mut self, sent: dfh_agent::Result<()>) {
        if let Err(error) = sent {
            self.app.notice(Status::Failure, &error.to_string());
        }
    }

    async fn perform(&mut self, action: Action) -> ControlFlow<()> {
        let failed = |error: dfh_agent::AgentError| Some(Back::Notice(Status::Attention, error.to_string()));
        match action {
            Action::Quit => return ControlFlow::Break(()),
            Action::Prompt(text) => {
                let sent = self.session.handle.prompt(text, Vec::new());
                self.refused(sent);
            }
            Action::Steer(text) => {
                let sent = self.session.handle.steer(text);
                self.refused(sent);
            }
            Action::FollowUp(text) => {
                let sent = self.session.handle.follow_up(text);
                self.refused(sent);
            }
            Action::Abort => {
                let sent = self.session.handle.abort();
                self.refused(sent);
            }
            Action::Answer { id, answer } => self.session.handle.answer(id, answer),
            Action::Compact => self.later(move |handle| async move { handle.compact().await.err().and_then(failed) }),
            Action::Seal => self.later(move |handle| async move {
                match handle.seal().await {
                    // The status row shows a seal that was made.
                    Ok(Some(_)) => None,
                    Ok(None) => Some(Back::Notice(Status::Neutral, "Nothing new to seal.".into())),
                    Err(error) => failed(error),
                }
            }),
            Action::SetModel(name) => {
                self.later(move |handle| async move { handle.set_model(name).await.err().and_then(failed) });
            }
            Action::Branch(entry) => self.later(move |handle| async move {
                match handle.branch(entry).await {
                    Ok(()) => handle.replay().await.ok().map(Back::Loaded),
                    Err(error) => failed(error),
                }
            }),
            Action::OpenTree => {
                self.later(|handle| async move {
                    handle.tree().await.ok().map(|nodes| Back::Picker(PickerKind::Tree(nodes)))
                });
            }
            Action::OpenResume => {
                let (root, workdir) = (self.places.sessions_root.clone(), self.places.workdir.clone());
                let current = self.app.state().session_dir.clone();
                self.later(move |_| async move {
                    let listed = tokio::task::spawn_blocking(move || dfh_session::list_sessions(&root, Some(&workdir)));
                    Some(match listed.await {
                        Ok(Ok(mut sessions)) => {
                            sessions.retain(|session| session.dir != current);
                            if sessions.is_empty() {
                                Back::Notice(Status::Neutral, "No other session for this directory.".into())
                            } else {
                                Back::Picker(PickerKind::Resume(sessions))
                            }
                        }
                        Ok(Err(error)) => Back::Notice(Status::Attention, error.to_string()),
                        Err(error) => {
                            Back::Notice(Status::Attention, format!("The sessions could not be listed: {error}."))
                        }
                    })
                });
            }
            Action::Resume(dir) => self.switch(SessionSource::Attach { dir }).await,
            Action::NewSession => {
                let sessions_root = self.places.sessions_root.clone();
                self.switch(SessionSource::New { sessions_root }).await;
            }
        }
        ControlFlow::Continue(())
    }

    /// Starts the agent of another session and, once it runs, closes this one. A start that fails leaves this
    /// session as it is.
    async fn switch(&mut self, source: SessionSource) {
        if self.app.is_busy() {
            self.app.notice(Status::Attention, "Wait for the run to finish or abort it first.");
            return;
        }
        let next = match (self.start)(source).await {
            Ok(next) => next,
            Err(error) => {
                self.app.notice(Status::Failure, &error.to_string());
                return;
            }
        };
        let (state, branch) = match (next.handle.state().await, next.handle.replay().await) {
            (Ok(state), Ok(branch)) => (state, branch),
            (Err(error), _) | (_, Err(error)) => {
                self.app.notice(Status::Failure, &error.to_string());
                return;
            }
        };
        let left = std::mem::replace(&mut self.session, next);
        self.generation += 1;
        let closed = left.handle.shutdown().await;
        let startup = (self.places.startup)(&state);
        self.app.restart(state, startup);
        self.app.load_onto(branch, Instant::now());
        if let Err(error) = closed {
            self.app.notice(Status::Failure, &error.to_string());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use dfh_agent::{Agent, AgentConfig, NetworkMode, Profile, RunnerConfig, SandboxSettings};
    use dfh_provider::testkit::{FakeServer, Reply};
    use dfh_provider::{Api, ModelConfig};
    use dfh_sandbox::LevelRequest;
    use serde_json::Value;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::tui::theme::Theme;
    use crate::tui::transcript::screen;

    /// The directory cargo builds into: the harness binary that serves as the worker lies beside `deps`.
    fn build_dir() -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        exe.parent().unwrap().parent().unwrap().to_path_buf()
    }

    fn config(base: &Path, url: &str) -> AgentConfig {
        let worker = build_dir().join("dfir-harness");
        assert!(worker.is_file(), "{} is not built; run `cargo test -p dfir-harness`", worker.display());
        let model = ModelConfig {
            name: "local".into(),
            api: Api::Openai,
            base_url: url.into(),
            model: "fake-model".into(),
            context_window: 65536,
            max_tokens: 1024,
            images: false,
            api_key: None,
            idle_timeout_s: 30,
            proxy: None,
            sampling: serde_json::Map::new(),
        };
        let runner = RunnerConfig {
            exe: worker,
            workdir: base.join("work"),
            ro_paths: vec![],
            profile: Profile::Analysis,
            network: NetworkMode::Public,
            sandbox: SandboxSettings {
                level: LevelRequest::Auto,
                memory_mb: 4096,
                pids: 256,
                timeout_s: 600,
                max_timeout_s: 3600,
                tmp_exec: false,
                tools_dir: base.join("data/tools"),
                system_paths: ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"]
                    .iter()
                    .map(PathBuf::from)
                    .collect(),
                env: BTreeMap::new(),
            },
            allow_file: base.join("config/allow.toml"),
            max_stored_output: dfh_agent::MAX_STORED_OUTPUT,
            hidden: vec![base.join("config"), base.join("data/sessions")],
            probed: None,
        };
        AgentConfig {
            runner,
            models: BTreeMap::from([("local".to_string(), model)]),
            model: "local".into(),
            model_files: BTreeMap::new(),
            context_file: None,
            seal_on_idle: true,
            gpg_key: None,
            gpg_without_pinentry: false,
            seal_dir: None,
            hash_inputs: false,
            cancel_start: tokio_util::sync::CancellationToken::new(),
            interactive_approvals: true,
            harness_version: "0.0.0-test".into(),
        }
    }

    struct Recorder {
        frames: Arc<Mutex<Vec<String>>>,
    }

    impl Screen for Recorder {
        fn draw(&mut self, app: &App) -> std::io::Result<()> {
            self.frames.lock().unwrap().push(screen(app, 80, 24));
            Ok(())
        }
    }

    /// The interface on a real agent and the fake model server, drawn into a recorder.
    struct Ui {
        keys: UnboundedSender<UiInput>,
        frames: Arc<Mutex<Vec<String>>>,
        task: Option<JoinHandle<Result<PathBuf>>>,
        stop: UnboundedSender<()>,
        sessions: PathBuf,
        _server: FakeServer,
        _root: tempfile::TempDir,
    }

    impl Ui {
        async fn start(script: Vec<Reply>) -> Ui {
            let tmp = build_dir().parent().unwrap().join("tmp");
            std::fs::create_dir_all(&tmp).unwrap();
            let root = tempfile::Builder::new().prefix("tui-").tempdir_in(tmp).unwrap();
            let base = root.path().canonicalize().unwrap();
            std::fs::create_dir(base.join("work")).unwrap();
            std::fs::write(base.join("work/note.txt"), "hello\n").unwrap();
            let server = FakeServer::start(script).await;
            let sessions = base.join("data/sessions");
            let (url, home) = (server.url(), base.clone());
            let start = move |source: SessionSource| {
                let config = config(&home, &url);
                async move {
                    let (handle, events) = Agent::start(config, source).await?;
                    Ok(Started { handle, events })
                }
            };
            let first = start(SessionSource::New { sessions_root: sessions.clone() }).await.unwrap();
            let state = first.handle.state().await.unwrap();
            let app = App::new(state, Theme::from_env(false), Vec::new())
                .with_workdir(&base.join("work").to_string_lossy())
                .with_models(vec!["local".into()]);
            let frames = Arc::new(Mutex::new(Vec::new()));
            let (keys, mut inputs) = unbounded_channel();
            let (stop, mut stopped) = unbounded_channel::<()>();
            let places = Places {
                sessions_root: sessions.clone(),
                workdir: base.join("work"),
                startup: Box::new(|_| Vec::new()),
            };
            let mut recorder = Recorder { frames: frames.clone() };
            let task =
                tokio::spawn(
                    async move { run(app, &mut recorder, &mut inputs, first, start, &places, &mut stopped).await },
                );
            Ui { keys, frames, task: Some(task), stop, sessions, _server: server, _root: root }
        }

        fn key(&self, code: KeyCode) {
            self.keys.send(UiInput::Key(KeyEvent::new(code, KeyModifiers::NONE))).unwrap();
        }

        fn line(&self, text: &str) {
            text.chars().for_each(|character| self.key(KeyCode::Char(character)));
            self.key(KeyCode::Enter);
        }

        fn draws(&self) -> usize {
            self.frames.lock().unwrap().len()
        }

        /// Waits for a frame that `wanted` accepts and returns it.
        async fn until(&self, wanted: impl Fn(&str) -> bool) -> String {
            for _ in 0..3000 {
                if let Some(frame) = self.frames.lock().unwrap().last().filter(|frame| wanted(frame)) {
                    return frame.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("no such frame; the last is:\n{}", self.frames.lock().unwrap().last().cloned().unwrap_or_default());
        }

        async fn shows(&self, text: &str) -> String {
            self.until(|frame| frame.contains(text)).await
        }

        /// The session directories, oldest first.
        fn session_dirs(&self) -> Vec<PathBuf> {
            let mut dirs: Vec<PathBuf> = std::fs::read_dir(&self.sessions)
                .unwrap()
                .flat_map(|workdir| std::fs::read_dir(workdir.unwrap().path()).unwrap())
                .map(|dir| dir.unwrap().path())
                .collect();
            dirs.sort();
            dirs
        }

        /// The loop's result once it has ended; the directories stay until the `Ui` goes.
        async fn ended(&mut self) -> PathBuf {
            self.task.take().unwrap().await.unwrap().unwrap()
        }

        async fn quit(&mut self) -> PathBuf {
            self.line("/quit");
            self.ended().await
        }
    }

    fn types(dir: &Path) -> Vec<String> {
        let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
        log.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["type"].as_str().unwrap().to_owned())
            .collect()
    }

    fn closed_and_sealed(dir: &Path) -> bool {
        let seals = std::fs::read_dir(dir.join("seals")).map_or(0, Iterator::count);
        types(dir).last().is_some_and(|last| last == "close") && seals > 0
    }

    fn text(reply: &str) -> Reply {
        Reply::Text(reply.into())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_typed_prompt_runs_and_its_answer_reaches_the_screen() {
        let mut ui = Ui::start(vec![text("hello there")]).await;
        ui.line("hi");
        let frame = ui.until(|frame| frame.contains("hello there") && frame.contains("○ ready")).await;
        assert!(frame.contains("› hi"), "{frame}");
        ui.quit().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_approval_is_answered_from_the_keyboard() {
        let call = Reply::ToolCalls(vec![("exec".into(), r#"{"argv":["sh","-c","echo approved"]}"#.into())]);
        let mut ui = Ui::start(vec![call, text("it ran")]).await;
        ui.line("run it");
        // The working directory can be long enough to wrap the row that ends in "no network".
        let asked = ui.shows("Run a program?").await.replace("\n  ", " ");
        assert!(asked.contains("sh -c 'echo approved'") && asked.contains("no network"), "{asked}");
        // Keys are taken once the dialog has been up for a moment.
        tokio::time::sleep(Duration::from_millis(600)).await;
        ui.key(KeyCode::Char('o'));
        let frame = ui.until(|frame| frame.contains("it ran") && frame.contains("○ ready")).await;
        assert!(frame.contains("● t1 exec sh -c 'echo approved' · exit=0"), "{frame}");
        assert!(frame.contains("  approved"), "{frame}");
        let dir = ui.quit().await;
        assert!(types(&dir).contains(&"approval".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_closes_the_session_and_starts_another() {
        let mut ui = Ui::start(vec![text("first answer")]).await;
        ui.line("first question");
        ui.until(|frame| frame.contains("first answer") && frame.contains("○ ready")).await;
        ui.line("/new");
        ui.until(|frame| !frame.contains("first question") && !frame.contains("/new")).await;
        let dirs = ui.session_dirs();
        assert_eq!(dirs.len(), 2);
        assert!(closed_and_sealed(&dirs[0]), "{:?}", types(&dirs[0]));
        assert_eq!(types(&dirs[1]), ["session"]);
        assert_eq!(ui.quit().await, dirs[1]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn resume_swaps_the_agent_and_reloads_the_transcript() {
        let call = Reply::ToolCalls(vec![("read".into(), r#"{"path":"note.txt"}"#.into())]);
        let mut ui = Ui::start(vec![call, text("first answer [t1]"), text("second answer")]).await;
        ui.line("first question");
        ui.until(|frame| frame.contains("first answer") && frame.contains("○ ready")).await;
        ui.line("/new");
        ui.until(|frame| !frame.contains("first question") && !frame.contains("/new")).await;
        ui.line("/resume");
        let picker = ui.shows("Resume a session").await;
        assert!(picker.contains("first question"), "{picker}");
        ui.key(KeyCode::Enter);
        let frame = ui.until(|frame| frame.contains("first answer [t1]") && !frame.contains("Resume a")).await;
        assert!(frame.contains("› first question") && frame.contains("● t1 read note.txt"), "{frame}");
        let dirs = ui.session_dirs();
        assert!(closed_and_sealed(&dirs[1]), "the session left behind: {:?}", types(&dirs[1]));
        // The resumed session goes on.
        ui.line("second question");
        ui.until(|frame| frame.contains("second answer") && frame.contains("○ ready")).await;
        assert_eq!(ui.quit().await, dirs[0]);
        assert!(types(&dirs[0]).contains(&"resume".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn choosing_a_tree_entry_continues_from_there() {
        let mut ui = Ui::start(vec![text("answer one"), text("answer two"), text("answer three")]).await;
        ui.line("question one");
        ui.until(|frame| frame.contains("answer one") && frame.contains("○ ready")).await;
        ui.line("question two");
        ui.until(|frame| frame.contains("answer two") && frame.contains("○ ready")).await;
        ui.line("/tree");
        ui.shows("Continue from").await;
        // From the newest answer up to the first.
        ui.key(KeyCode::Up);
        ui.key(KeyCode::Up);
        ui.key(KeyCode::Enter);
        ui.until(|frame| !frame.contains("question two") && !frame.contains("Continue from")).await;
        ui.line("question three");
        let frame = ui.until(|frame| frame.contains("answer three") && frame.contains("○ ready")).await;
        assert!(frame.contains("› question one") && frame.contains("answer one"), "{frame}");
        assert!(!frame.contains("answer two"), "{frame}");
        ui.quit().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quit_closes_and_seals_the_session() {
        let mut ui = Ui::start(vec![]).await;
        ui.shows("○ ready").await;
        let dir = ui.quit().await;
        assert!(closed_and_sealed(&dir), "{:?}", types(&dir));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_signal_closes_and_seals_the_session() {
        let mut ui = Ui::start(vec![Reply::Stall]).await;
        ui.line("hang");
        ui.shows("● working").await;
        ui.stop.send(()).unwrap();
        let dir = ui.ended().await;
        assert!(closed_and_sealed(&dir), "{:?}", types(&dir));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redraws_are_coalesced_while_a_reply_streams() {
        let pieces: Vec<String> = (0..500).map(|n| format!("w{n} ")).collect();
        let mut ui = Ui::start(vec![Reply::Slow(pieces, Duration::ZERO)]).await;
        ui.shows("○ ready").await;
        let (before, started) = (ui.draws(), Instant::now());
        ui.keys.send(UiInput::Paste("go".into())).unwrap();
        ui.key(KeyCode::Enter);
        ui.until(|frame| frame.contains("w499") && frame.contains("○ ready")).await;
        let (draws, frames) = (ui.draws() - before, started.elapsed().as_millis() / FRAME.as_millis() + 2);
        assert!(draws < 500 && (draws as u128) <= frames, "{draws} draws in the time of {frames} frames");
        ui.quit().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_error_from_an_action_becomes_a_notice() {
        let mut ui = Ui::start(vec![]).await;
        ui.line("/model nope");
        ui.shows("▲ No model named `nope`. The models are: local.").await;
        ui.line("/compact");
        ui.shows("▲ Nothing to compact yet.").await;
        ui.line("/resume");
        ui.shows("○ No other session for this directory.").await;
        ui.quit().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closing_is_shown_before_the_session_is_closed() {
        let mut ui = Ui::start(vec![]).await;
        ui.shows("○ ready").await;
        ui.quit().await;
        let last = ui.frames.lock().unwrap().last().cloned().unwrap();
        assert!(last.contains("○ Closing the session."), "{last}");
    }
}
