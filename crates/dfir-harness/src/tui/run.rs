//! The run loop: it owns the agent and the screen, feeds `App` with events and keys and carries out what it asks.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use dfh_agent::{AgentHandle, Event, SessionSource, State};
use dfh_session::SessionInfo;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::keys::{Action, OPENING};
use super::picker::PickerKind;
use super::state::{App, Item};
use super::status::FRAME_TIME;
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
    /// The mouse wheel: rows to move the transcript, down when positive.
    Scroll(i32),
    Resize,
}

/// Where the loop draws: the terminal, or a recorder in tests.
pub trait Screen {
    fn draw(&mut self, app: &App) -> std::io::Result<()>;
}

/// What the loop begins with.
pub enum First {
    Running(Started),
    /// No session yet: the resume picker of these sessions comes first, so that choosing one leaves no empty
    /// session behind. Esc in it opens a new session instead, Ctrl+C quits. The prompt goes to the session opened.
    Pick {
        sessions: Vec<SessionInfo>,
        prompt: Option<String>,
    },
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
    /// A model change has ended, with the error when it failed.
    ModelSet(Option<String>),
}

/// What a start for `/new` or `/resume` came to.
enum Opened {
    Ready {
        next: Started,
        state: Box<State>,
        branch: Vec<Event>,
    },
    /// `next` is there when the agent started but could not be read; it is closed.
    Failed {
        next: Option<Started>,
        error: String,
    },
}

/// What the loop does after an action.
enum Step {
    Continue,
    Quit,
    /// Start another session beside the loop; this one is closed once the other runs.
    Open(SessionSource),
}

struct Driver<'a, S> {
    app: App,
    /// `None` until the first session opens, when the loop began with a choice of sessions.
    session: Option<Started>,
    /// A prompt for the first session opened.
    prompt: Option<String>,
    start: S,
    places: &'a Places,
    /// Tagged with the session they belong to, so that an answer for a session left behind is dropped.
    back: UnboundedSender<(u64, Back)>,
    generation: u64,
    /// The start of another session under way: cancelling gives it up, which also ends an input hash.
    opening: Option<CancellationToken>,
    /// Sessions being closed beside the loop; the loop does not end before they are.
    closing: Vec<JoinHandle<()>>,
}

/// Runs the interface until the user quits, a signal arrives on `stops` or the input ends; the session is then
/// closed and sealed, unless a second signal or Ctrl+C gives that up. Returns the directory of the session that
/// was open last, `None` when none was ever opened.
/// `start` gets the token that gives a start up; a start given up still returns its agent, which is then closed.
pub async fn run<S, F>(
    mut app: App,
    screen: &mut (dyn Screen + Send),
    inputs: &mut UnboundedReceiver<UiInput>,
    first: First,
    start: S,
    places: &Places,
    stops: &mut UnboundedReceiver<()>,
) -> Result<Option<PathBuf>>
where
    S: Fn(SessionSource, CancellationToken) -> F,
    F: Future<Output = Result<Started>> + Send,
{
    let (back, mut answers) = unbounded_channel();
    let (session, prompt) = match first {
        First::Running(session) => (Some(session), None),
        First::Pick { sessions, prompt } => {
            app.open_picker(PickerKind::Resume(sessions));
            (None, prompt)
        }
    };
    let mut driver =
        Driver { app, session, prompt, start, places, back, generation: 0, opening: None, closing: Vec::new() };
    let mut opening: Option<Pin<Box<dyn Future<Output = Opened> + Send + '_>>> = None;
    let mut dirty = true;
    let mut drawn: Option<Instant> = None;
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Ten times a second, but only while the spinner shows: an idle interface wakes once a second.
    let mut turn = tokio::time::interval(FRAME_TIME);
    turn.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                    Some(UiInput::Scroll(rows)) => {
                        driver.app.wheel(rows);
                        Vec::new()
                    }
                    Some(UiInput::Resize) => Vec::new(),
                };
                dirty = true;
                let mut quit = false;
                let mut source = None;
                for action in actions {
                    match driver.perform(action) {
                        Step::Continue => {}
                        Step::Quit => quit = true,
                        Step::Open(chosen) => source = Some(chosen),
                    }
                }
                if quit {
                    break Ok(());
                }
                // The first choice was closed without one: a new session, as `-r` gave before it asked first.
                if driver.session.is_none() && opening.is_none() && source.is_none() && driver.app.picker.is_none() {
                    source = Some(SessionSource::New { sessions_root: places.sessions_root.clone() });
                }
                if let Some(source) = source {
                    let cancel = CancellationToken::new();
                    opening = Some(Box::pin(open((driver.start)(source, cancel.clone()))));
                    driver.opening = Some(cancel);
                    driver.app.set_opening(true);
                    driver.app.notice(Status::Neutral, "Opening the session; Esc gives it up.");
                }
            }
            opened = async {
                match opening.as_mut() {
                    Some(starting) => starting.as_mut().await,
                    None => std::future::pending().await,
                }
            }, if opening.is_some() => {
                opening = None;
                dirty = true;
                if let Some(ended) = driver.opened(opened) {
                    break ended;
                }
            }
            event = next_event(driver.session.as_mut()) => {
                let Some(event) = event else {
                    break Err(CliError::Message("The agent stopped while the interface was open.".into()));
                };
                driver.on_event(event);
                // What has piled up is taken before the next draw, or a fast producer would outrun the screen.
                for _ in 0..BATCH {
                    match driver.session.as_mut().map(|session| session.events.try_recv()) {
                        Some(Ok(event)) => driver.on_event(event),
                        _ => break,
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
            _ = turn.tick(), if driver.app.animates() => {
                driver.app.on_tick(Instant::now());
                dirty = true;
            }
        }
    };
    let dir = driver.session.as_ref().map(|_| driver.app.state().session_dir.clone());
    // Closing can take as long as hashing the inputs does: it is announced, and it can be given up.
    if dir.is_some() {
        driver.app.notice(Status::Neutral, "Closing the session.");
        let _ = screen.draw(&driver.app);
    }
    if let Some(cancel) = &driver.opening {
        cancel.cancel();
    }
    let current = driver.session.as_ref().map(|session| session.handle.clone());
    let left = std::mem::take(&mut driver.closing);
    let closing = async move {
        let closed = match current {
            Some(current) => current.shutdown().await,
            None => Ok(()),
        };
        // A session that was being opened is closed too, and so is every one left behind.
        if let Some(starting) = opening
            && let Opened::Ready { next, .. } | Opened::Failed { next: Some(next), .. } = starting.await
        {
            let _ = next.handle.shutdown().await;
        }
        for task in left {
            let _ = task.await;
        }
        closed
    };
    tokio::pin!(closing);
    let closed = loop {
        tokio::select! {
            biased;
            closed = &mut closing => break closed.map_err(CliError::from),
            () = signalled(stops) => break Err(CliError::Message(crate::modes::not_closed(dir.as_deref()))),
            input = inputs.recv() => {
                let interrupt = |key: &KeyEvent| {
                    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
                };
                if !matches!(&input, Some(UiInput::Key(key)) if !interrupt(key)) && !matches!(input, Some(UiInput::Paste(_) | UiInput::Resize)) {
                    break Err(CliError::Message(crate::modes::not_closed(dir.as_deref())));
                }
            }
        }
    };
    ended?;
    closed?;
    Ok(dir)
}

/// The next event of the session; without one, none ever comes.
async fn next_event(session: Option<&mut Started>) -> Option<Event> {
    match session {
        Some(session) => session.events.recv().await,
        None => std::future::pending().await,
    }
}

/// The next signal; a channel nobody sends on any more never signals.
async fn signalled(stops: &mut UnboundedReceiver<()>) {
    if stops.recv().await.is_none() {
        std::future::pending::<()>().await;
    }
}

/// Starts the agent of another session and reads it.
async fn open<F: Future<Output = Result<Started>> + Send>(starting: F) -> Opened {
    let next = match starting.await {
        Ok(next) => next,
        Err(error) => return Opened::Failed { next: None, error: error.to_string() },
    };
    match (next.handle.state().await, next.handle.replay().await) {
        (Ok(state), Ok(branch)) => Opened::Ready { next, state: Box::new(state), branch },
        (Err(error), _) | (_, Err(error)) => Opened::Failed { next: Some(next), error: error.to_string() },
    }
}

impl<S, F> Driver<'_, S>
where
    S: Fn(SessionSource, CancellationToken) -> F,
    F: Future<Output = Result<Started>> + Send,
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
            Back::ModelSet(error) => {
                self.app.set_changing_model(false);
                if let Some(error) = error {
                    self.app.notice(Status::Attention, &error);
                }
            }
        }
    }

    /// Asks the agent beside the loop, which goes on drawing and taking keys meanwhile.
    fn later<T, A>(&self, ask: T)
    where
        T: FnOnce(AgentHandle) -> A,
        A: Future<Output = Option<Back>> + Send + 'static,
    {
        let Some(session) = &self.session else { return };
        let (back, generation) = (self.back.clone(), self.generation);
        let asked = ask(session.handle.clone());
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

    fn perform(&mut self, action: Action) -> Step {
        let failed = |error: dfh_agent::AgentError| Some(Back::Notice(Status::Attention, error.to_string()));
        if let Some(cancel) = &self.opening {
            match action {
                Action::Quit => return Step::Quit,
                Action::Abort => {
                    cancel.cancel();
                    self.app.notice(Status::Neutral, "Giving up the other session; it is closed once it has started.");
                }
                // A question of this session is still answered.
                Action::Answer { id, answer } => {
                    if let Some(session) = &self.session {
                        session.handle.answer(id, answer);
                    }
                }
                _ => self.app.notice(Status::Attention, OPENING),
            }
            return Step::Continue;
        }
        let Some(handle) = self.session.as_ref().map(|session| session.handle.clone()) else {
            // Before the first session only the choice of one counts.
            return match action {
                Action::Quit => Step::Quit,
                Action::Resume(dir) => Step::Open(SessionSource::Attach { dir }),
                _ => Step::Continue,
            };
        };
        match action {
            Action::Quit => return Step::Quit,
            Action::Prompt(text) => {
                let sent = handle.prompt(text, Vec::new());
                self.refused(sent);
            }
            Action::Steer(text) => {
                let sent = handle.steer(text);
                self.refused(sent);
            }
            Action::FollowUp(text) => {
                let sent = handle.follow_up(text);
                self.refused(sent);
            }
            Action::Abort => {
                let sent = handle.abort();
                self.refused(sent);
            }
            Action::Answer { id, answer } => handle.answer(id, answer),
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
                self.app.set_changing_model(true);
                self.later(move |handle| async move {
                    Some(Back::ModelSet(handle.set_model(name).await.err().map(|error| error.to_string())))
                });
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
            Action::Resume(dir) => return self.switch(SessionSource::Attach { dir }),
            Action::NewSession => {
                let sessions_root = self.places.sessions_root.clone();
                return self.switch(SessionSource::New { sessions_root });
            }
        }
        Step::Continue
    }

    /// Another session is started beside the loop and, once it runs, this one is closed ([`Driver::opened`]).
    fn switch(&mut self, source: SessionSource) -> Step {
        if self.app.is_busy() {
            self.app.notice(Status::Attention, "Wait for the run to finish or abort it first.");
            return Step::Continue;
        }
        Step::Open(source)
    }

    /// The other session runs: it takes this one's place, which is closed beside the loop. A start that failed or
    /// was given up leaves this session as it is; without one the loop ends, with what it returns.
    fn opened(&mut self, opened: Opened) -> Option<Result<()>> {
        let given_up = self.opening.take().is_some_and(|cancel| cancel.is_cancelled());
        self.app.set_opening(false);
        match opened {
            Opened::Ready { next, state, branch } if !given_up => {
                let handle = next.handle.clone();
                if let Some(left) = self.session.replace(next) {
                    self.close_beside(left);
                }
                self.generation += 1;
                let startup = (self.places.startup)(&state);
                self.app.restart(*state, startup);
                self.app.load_onto(branch, Instant::now());
                if let Some(prompt) = self.prompt.take() {
                    self.app.show_sent(&prompt, None);
                    self.refused(handle.prompt(prompt, Vec::new()));
                }
                None
            }
            Opened::Ready { next, .. } => {
                self.close_beside(next);
                if self.session.is_none() {
                    return Some(Ok(()));
                }
                self.app.notice(Status::Neutral, "The other session was given up; this one goes on.");
                None
            }
            Opened::Failed { next, error } => {
                if let Some(next) = next {
                    self.close_beside(next);
                }
                if self.session.is_none() {
                    return Some(Err(CliError::Message(error)));
                }
                self.app.notice(Status::Failure, &error);
                None
            }
        }
    }

    /// Closes `session` in a task; a failure is reported to the session shown then.
    fn close_beside(&mut self, session: Started) {
        let (back, generation) = (self.back.clone(), self.generation);
        self.closing.retain(|task| !task.is_finished());
        self.closing.push(tokio::spawn(async move {
            // Its events are taken in until it has closed, so that the agent never writes to a channel that is gone.
            let Started { handle, events } = session;
            let closed = handle.shutdown().await;
            drop(events);
            if let Err(error) = closed {
                let _ = back.send((generation, Back::Notice(Status::Failure, error.to_string())));
            }
        }));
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
        /// While set, a start waits for its cancel, as one that hashes large inputs would.
        hold: Arc<std::sync::atomic::AtomicBool>,
        frames: Arc<Mutex<Vec<String>>>,
        task: Option<JoinHandle<Result<Option<PathBuf>>>>,
        stop: UnboundedSender<()>,
        sessions: PathBuf,
        _server: FakeServer,
        _root: tempfile::TempDir,
    }

    impl Ui {
        async fn start(script: Vec<Reply>) -> Ui {
            Ui::begin(script, None).await
        }

        /// The interface as `-r` alone starts it: `earlier` sessions of the directory, made and closed first, to
        /// choose from before any other session is made.
        async fn picking(script: Vec<Reply>, earlier: usize) -> Ui {
            Ui::begin(script, Some(earlier)).await
        }

        async fn begin(script: Vec<Reply>, earlier: Option<usize>) -> Ui {
            let tmp = build_dir().parent().unwrap().join("tmp");
            std::fs::create_dir_all(&tmp).unwrap();
            let root = tempfile::Builder::new().prefix("tui-").tempdir_in(tmp).unwrap();
            let base = root.path().canonicalize().unwrap();
            std::fs::create_dir(base.join("work")).unwrap();
            std::fs::write(base.join("work/note.txt"), "hello\n").unwrap();
            let server = FakeServer::start(script).await;
            let sessions = base.join("data/sessions");
            let (url, home) = (server.url(), base.clone());
            let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let held = hold.clone();
            let start = move |source: SessionSource, cancel: CancellationToken| {
                let config = config(&home, &url);
                let held = held.load(std::sync::atomic::Ordering::SeqCst);
                async move {
                    if held {
                        cancel.cancelled().await;
                    }
                    let (handle, events) = Agent::start(config, source).await?;
                    Ok(Started { handle, events })
                }
            };
            let new = || SessionSource::New { sessions_root: sessions.clone() };
            let (app, first) = match earlier {
                None => {
                    let first = start(new(), CancellationToken::new()).await.unwrap();
                    let state = first.handle.state().await.unwrap();
                    (App::new(state, Theme::from_env(false), Vec::new()), First::Running(first))
                }
                Some(count) => {
                    for _ in 0..count {
                        let made = start(new(), CancellationToken::new()).await.unwrap();
                        made.handle.shutdown().await.unwrap();
                    }
                    let sessions = dfh_session::list_sessions(&sessions, Some(&base.join("work"))).unwrap();
                    assert_eq!(sessions.len(), count);
                    (App::without_session(Theme::from_env(false)), First::Pick { sessions, prompt: None })
                }
            };
            let app = app.with_workdir(&base.join("work").to_string_lossy()).with_models(vec!["local".into()]);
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
            Ui { keys, hold, frames, task: Some(task), stop, sessions, _server: server, _root: root }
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
            self.task.take().unwrap().await.unwrap().unwrap().expect("a session was open")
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

    /// Whether `dir` is closed and sealed within a few seconds: a session left by `/new` or `/resume` is closed
    /// beside the loop.
    async fn closes(dir: &Path) -> bool {
        for _ in 0..500 {
            if closed_and_sealed(dir) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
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
        let asked = ui.shows("Run a program?").await;
        assert!(asked.contains("sh -c 'echo approved'") && asked.contains("network  none"), "{asked}");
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
        assert!(closes(&dirs[0]).await, "{:?}", types(&dirs[0]));
        assert_eq!(types(&dirs[1]), ["session"]);
        assert_eq!(ui.quit().await, dirs[1]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn while_another_session_opens_the_screen_goes_on_and_esc_gives_it_up() {
        let mut ui = Ui::start(vec![text("sent after all")]).await;
        ui.shows("○ ready").await;
        ui.hold.store(true, std::sync::atomic::Ordering::SeqCst);
        ui.line("/new");
        ui.shows("Opening the session; Esc gives it up.").await;
        // Keys are still taken: typing shows, and a prompt waits in the input.
        ui.line("held back");
        let frame = ui.shows("Another session is being opened").await;
        // Only in the input row, above the status row and the footer; it did not go to the transcript.
        let rows: Vec<&str> = frame.lines().collect();
        assert_eq!(frame.matches("held back").count(), 1, "{frame}");
        assert!(rows[rows.len() - 3].contains("held back"), "{frame}");
        ui.key(KeyCode::Esc);
        ui.shows("The other session was given up; this one goes on.").await;
        let dirs = ui.session_dirs();
        assert_eq!(dirs.len(), 2);
        // The session given up was started, so it is closed; the first goes on and takes the prompt.
        assert!(closes(&dirs[1]).await, "{:?}", types(&dirs[1]));
        // The prompt kept in the input goes to the first session now.
        ui.key(KeyCode::Enter);
        let frame = ui.until(|frame| frame.contains("sent after all") && frame.contains("○ ready")).await;
        assert!(frame.contains("› held back"), "{frame}");
        assert_eq!(ui.quit().await, dirs[0]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quitting_while_another_session_opens_closes_both() {
        let mut ui = Ui::start(vec![]).await;
        ui.shows("○ ready").await;
        ui.hold.store(true, std::sync::atomic::Ordering::SeqCst);
        ui.line("/new");
        ui.shows("Opening the session").await;
        let first = ui.quit().await;
        let dirs = ui.session_dirs();
        assert_eq!(dirs.len(), 2);
        assert_eq!(first, dirs[0]);
        for dir in &dirs {
            assert!(closed_and_sealed(dir), "{}: {:?}", dir.display(), types(dir));
        }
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
        assert!(closes(&dirs[1]).await, "the session left behind: {:?}", types(&dirs[1]));
        // The resumed session goes on.
        ui.line("second question");
        ui.until(|frame| frame.contains("second answer") && frame.contains("○ ready")).await;
        assert_eq!(ui.quit().await, dirs[0]);
        assert!(types(&dirs[0]).contains(&"resume".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn resume_without_an_id_asks_first_and_choosing_makes_no_new_session() {
        let mut ui = Ui::picking(vec![text("an answer")], 2).await;
        let picker = ui.shows("Resume a session").await;
        assert!(picker.contains("○ no session open"), "{picker}");
        assert_eq!(ui.session_dirs().len(), 2, "nothing is made while the examiner chooses");
        let chosen = ui.session_dirs()[0].clone();
        ui.key(KeyCode::Down);
        ui.key(KeyCode::Enter);
        ui.until(|frame| frame.contains("○ ready") && !frame.contains("Resume a")).await;
        ui.line("a question");
        ui.shows("an answer").await;
        assert_eq!(ui.quit().await, chosen);
        assert_eq!(ui.session_dirs().len(), 2, "no empty session was left behind");
        assert!(types(&chosen).contains(&"resume".to_owned()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn esc_in_the_first_choice_opens_a_new_session_and_ctrl_c_leaves_without_one() {
        let mut ui = Ui::picking(vec![], 1).await;
        ui.shows("Resume a session").await;
        ui.key(KeyCode::Esc);
        ui.until(|frame| frame.contains("○ ready") && !frame.contains("Resume a")).await;
        let dirs = ui.session_dirs();
        assert_eq!(dirs.len(), 2, "{dirs:?}");
        assert_eq!(ui.quit().await, dirs[1]);

        let mut ui = Ui::picking(vec![], 1).await;
        ui.shows("Resume a session").await;
        ui.keys.send(UiInput::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL))).unwrap();
        assert_eq!(ui.task.take().unwrap().await.unwrap().unwrap(), None);
        assert_eq!(ui.session_dirs().len(), 1);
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
        ui.shows("waiting for model").await;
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
