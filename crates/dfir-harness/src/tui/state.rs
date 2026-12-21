//! The transcript model: what the agent's events have said so far.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use dfh_agent::{DeltaKind, Event, RunOutcome, State};
use dfh_provider::{Block, Message, StopReason};
use serde_json::Value;

use super::approval::Dialog;
use super::input::Input;
use super::keys::Action;
use super::picker::Picker;
use super::text::{one_line, sanitise};
use super::theme::{Status, Theme};

/// What is kept of the output of a call while it runs: its end. The row shows a few lines of it, and the whole
/// output is in the session's store.
pub const LIVE_OUTPUT: usize = 64 * 1024;
/// The attempts the model client makes (spec 9).
const ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    User { text: String, queued: Option<Queued> },
    Assistant { text: String, thinking: String, streaming: bool, error: Option<String> },
    Tool { call: String, tool: String, summary: String, network: bool, output: String, outcome: Option<ToolEnd> },
    Notice { status: Status, text: String },
}

/// How a message that the agent has not logged yet waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queued {
    Steering,
    FollowUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolEnd {
    pub is_error: bool,
    pub exit: Option<i32>,
    pub duration_ms: u64,
    pub truncated: bool,
}

pub struct App {
    pub(super) theme: Theme,
    pub(super) state: State,
    items: Vec<Item>,
    /// The drawn rows of each item, by index; emptied where the item changes.
    pub(super) drawn: RefCell<Vec<Option<super::transcript::Drawn>>>,
    /// The last items are messages sent but not logged yet: this many.
    unlogged: usize,
    known: HashSet<String>,
    pub(super) compacting: bool,
    /// Another session is being started for `/new` or `/resume`; this one takes no prompts meanwhile.
    pub(super) opening: bool,
    /// A `/model` change waits for the model file's hash or the server; Esc aborts it.
    pub(super) changing_model: bool,
    /// The first transcript row shown; `None` follows the end.
    pub(super) scroll_top: Option<usize>,
    pub(super) expand_tools: bool,
    pub(super) expand_thinking: bool,
    /// Rows of the transcript and of its area at the last draw, which scrolling goes by.
    pub(super) view: Cell<(usize, usize)>,
    pub(super) input: Input,
    /// The prompts sent in this session, oldest first, and where Up has got to among them.
    pub(super) history: Vec<String>,
    pub(super) history_at: Option<usize>,
    /// What was being typed when Up left it.
    pub(super) draft: String,
    /// When the first Ctrl+C of a quit came.
    pub(super) quit_armed: Option<Instant>,
    /// The questions that wait for an answer; the first is shown.
    pub(super) dialogs: VecDeque<Dialog>,
    /// A page of a dialog's details and the last row they scroll to, as of the last draw.
    pub(super) dialog_page: Cell<(usize, usize)>,
    /// Whether the last draw showed the first question with details.
    pub(super) dialog_shown: Cell<bool>,
    /// The time of the newest event, key or tick, for what counts down.
    pub(super) clock: Instant,
    pub(super) workdir: String,
    pub(super) picker: Option<Picker<Action>>,
    /// The names of the configured models, for `/model`.
    pub(super) models: Vec<String>,
    /// When what is going on now began: a run, a compaction, a model change, another session opening.
    pub(super) since: Option<Instant>,
    /// When each call of the run began: its row turns once the call itself, not the run, has taken a while.
    pub(super) calls_started: HashMap<String, Instant>,
    /// The working directory as the footer shows it, the home directory as `~`.
    pub(super) place: String,
    /// `false` only before the first session opens: the status row and the footer then show no session's state.
    pub(super) session_open: bool,
}

/// What the interface is busy with, for the status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doing {
    pub words: &'static str,
    /// Some tool's name while it runs.
    pub tool: Option<String>,
    pub elapsed: std::time::Duration,
}

impl App {
    pub fn new(state: State, theme: Theme, startup: Vec<Item>) -> App {
        let mut app = App {
            theme,
            state,
            items: Vec::new(),
            drawn: RefCell::new(Vec::new()),
            unlogged: 0,
            known: HashSet::new(),
            compacting: false,
            opening: false,
            changing_model: false,
            scroll_top: None,
            expand_tools: false,
            expand_thinking: false,
            view: Cell::new((0, 0)),
            input: Input::default(),
            history: Vec::new(),
            history_at: None,
            draft: String::new(),
            quit_armed: None,
            dialogs: VecDeque::new(),
            dialog_page: Cell::new((1, 0)),
            dialog_shown: Cell::new(true),
            clock: Instant::now(),
            workdir: String::new(),
            picker: None,
            models: Vec::new(),
            since: None,
            calls_started: HashMap::new(),
            place: String::new(),
            session_open: true,
        };
        startup.into_iter().for_each(|item| app.push(item));
        app
    }

    /// The interface before any session is open, while one is chosen: its state is blank and not shown.
    pub fn without_session(theme: Theme) -> App {
        let state = State {
            session_id: String::new(),
            session_dir: std::path::PathBuf::new(),
            model: String::new(),
            busy: false,
            context_tokens: 0,
            context_window: 0,
            sandbox: String::new(),
            layers: dfh_sandbox::Applied::default(),
            network: dfh_agent::NetworkMode::Off,
            profile: dfh_agent::Profile::Analysis,
            steering: 0,
            follow_ups: 0,
            sealed_size: 0,
            tree_size: 0,
            seal_signed: None,
        };
        App { session_open: false, ..App::new(state, theme, Vec::new()) }
    }

    /// The working directory, for the questions that name it.
    pub fn with_workdir(mut self, workdir: &str) -> App {
        workdir.clone_into(&mut self.workdir);
        self
    }

    /// The working directory for the footer, shortened by `home`.
    pub fn with_place(mut self, workdir: &str, home: Option<&str>) -> App {
        let home = home.map(|home| home.trim_end_matches('/')).filter(|home| !home.is_empty());
        self.place = match home.and_then(|home| workdir.strip_prefix(home)) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
            _ => workdir.to_owned(),
        };
        self.place = one_line(&self.place);
        self
    }

    pub fn with_models(mut self, models: Vec<String>) -> App {
        self.models = models;
        self
    }

    /// Time has passed: what counts down or turns is drawn anew.
    pub fn on_tick(&mut self, now: Instant) {
        self.clock = now;
        self.track();
    }

    /// Something is going on, so the activity mark turns.
    pub fn animates(&self) -> bool {
        self.can_abort()
    }

    /// Starts or ends the time of what is going on.
    fn track(&mut self) {
        if !self.can_abort() {
            self.since = None;
        } else if self.since.is_none() {
            self.since = Some(self.clock);
        }
    }

    /// What is going on, if anything. No word shares a column with `ready`: a terminal is sent only the cells
    /// that changed, and whatever reads its output for `ready` then finds the word whole.
    pub fn doing(&self) -> Option<Doing> {
        let since = self.since?;
        let elapsed = self.clock.saturating_duration_since(since);
        let doing = |words| Some(Doing { words, tool: None, elapsed });
        if self.opening {
            return doing("opening");
        }
        if self.changing_model {
            return doing("switching model");
        }
        if self.compacting {
            return doing("compacting");
        }
        if !self.state.busy {
            return None;
        }
        let running = self.items.iter().rev().find_map(|item| match item {
            Item::Tool { tool, outcome: None, .. } => Some(tool.clone()),
            _ => None,
        });
        if let Some(tool) = running {
            return Some(Doing { words: "calling", tool: Some(tool), elapsed });
        }
        match self.streaming().map(|at| &self.items[at]) {
            Some(Item::Assistant { text, .. }) if !text.is_empty() => doing("writing"),
            Some(Item::Assistant { thinking, .. }) if !thinking.is_empty() => doing("thinking"),
            _ => doing("waiting for model"),
        }
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// A run, a compaction or a model change is going on.
    pub fn is_busy(&self) -> bool {
        self.state.busy || self.compacting
    }

    pub(super) fn known(&self) -> &HashSet<String> {
        &self.known
    }

    #[cfg(test)]
    pub fn knows(&self, call: &str) -> bool {
        self.known.contains(call)
    }

    /// What `AgentHandle::state` reported. Events are newer than an answer that was on its way, so what they
    /// maintain is kept.
    pub fn absorb(&mut self, fresh: State) {
        let (busy, steering, follow_ups) = (self.state.busy, self.state.steering, self.state.follow_ups);
        let sealed = (self.state.sealed_size, self.state.seal_signed);
        let tree_size = self.state.tree_size.max(fresh.tree_size);
        self.state = State { busy, steering, follow_ups, tree_size, ..fresh };
        if sealed.0 > self.state.sealed_size {
            (self.state.sealed_size, self.state.seal_signed) = sealed;
        }
    }

    /// Replaces the transcript with a branch as `AgentHandle::replay` gives it.
    pub fn load(&mut self, branch: Vec<Event>, now: Instant) {
        self.clear();
        self.load_onto(branch, now);
    }

    /// Adds a branch below what the transcript holds.
    pub fn load_onto(&mut self, branch: Vec<Event>, now: Instant) {
        branch.into_iter().for_each(|event| self.on_event(event, now));
    }

    /// Another session: nothing of the one before stays but the input and its history.
    pub fn restart(&mut self, state: State, startup: Vec<Item>) {
        self.clear();
        self.state = state;
        self.session_open = true;
        startup.into_iter().for_each(|item| self.push(item));
    }

    fn clear(&mut self) {
        self.items.clear();
        self.drawn.borrow_mut().clear();
        self.known.clear();
        self.unlogged = 0;
        self.compacting = false;
        self.changing_model = false;
        self.scroll_top = None;
        self.dialogs.clear();
        self.picker = None;
    }

    /// A question that times out is open: its seconds are drawn as they pass.
    pub fn counts_down(&self) -> bool {
        self.dialogs.front().is_some_and(Dialog::times_out)
    }

    /// Shows a message the user has just sent, before the agent reports its entry.
    pub fn show_sent(&mut self, text: &str, queued: Option<Queued>) {
        self.items.push(Item::User { text: sanitise(text), queued });
        self.drawn.borrow_mut().push(None);
        self.unlogged += 1;
    }

    pub fn set_changing_model(&mut self, changing: bool) {
        self.changing_model = changing;
        self.track();
    }

    /// What Esc and Ctrl+C stop: a run, a compaction, a model change, or the start of another session.
    pub(super) fn can_abort(&self) -> bool {
        self.is_busy() || self.opening || self.changing_model
    }

    /// While another session starts, Esc and Ctrl+C give it up and only `/quit` is taken from the input.
    pub fn set_opening(&mut self, opening: bool) {
        self.opening = opening;
        self.track();
    }

    pub fn notice(&mut self, status: Status, text: &str) {
        self.push(Item::Notice { status, text: sanitise(text) });
    }

    /// Adds an item above the messages that still wait.
    fn push(&mut self, item: Item) {
        let at = self.items.len() - self.unlogged;
        self.items.insert(at, item);
        self.drawn.borrow_mut().insert(at, None);
    }

    fn remove(&mut self, at: usize) -> Item {
        self.drawn.borrow_mut().remove(at);
        self.items.remove(at)
    }

    /// The item at `at`, about to change.
    fn change(&mut self, at: usize) -> &mut Item {
        self.drawn.borrow_mut()[at] = None;
        &mut self.items[at]
    }

    fn streaming(&self) -> Option<usize> {
        self.items.iter().rposition(|item| matches!(item, Item::Assistant { streaming: true, .. }))
    }

    fn tool(&self, id: &str) -> Option<usize> {
        let id = one_line(id);
        self.items.iter().rposition(|item| matches!(item, Item::Tool { call, .. } if *call == id))
    }

    // No `_` arm: a new event has to be placed here before this compiles.
    pub fn on_event(&mut self, event: Event, now: Instant) {
        self.clock = now;
        match event {
            Event::RunStart => self.state.busy = true,
            Event::RunEnd { outcome } => {
                self.calls_started.clear();
                self.state.busy = false;
                // A reply whose end was never reported (the log could not be written) is over too.
                while let Some(at) = self.streaming() {
                    if let Item::Assistant { streaming, .. } = self.change(at) {
                        *streaming = false;
                    }
                }
                match outcome {
                    RunOutcome::Done | RunOutcome::Error => {}
                    RunOutcome::Aborted => {
                        self.drop_queued();
                        self.notice(Status::Neutral, "Stopped.");
                    }
                    RunOutcome::Length => {
                        self.notice(Status::Attention, "The reply was cut off at the output limit.");
                    }
                }
            }
            Event::TurnStart | Event::TurnEnd => {}
            Event::MessageStart { .. } => self.push(Item::Assistant {
                text: String::new(),
                thinking: String::new(),
                streaming: true,
                error: None,
            }),
            Event::MessageDelta { kind, text: delta } => {
                if let Some(at) = self.streaming()
                    && let Item::Assistant { text, thinking, .. } = self.change(at)
                {
                    match kind {
                        DeltaKind::Text => text.push_str(&sanitise(&delta)),
                        DeltaKind::Thinking => thinking.push_str(&sanitise(&delta)),
                    }
                }
            }
            Event::MessageEnd { message, .. } => self.message(message),
            Event::ToolStart { call, tool, arguments, network } => {
                let summary = one_line(&summary(&tool, &arguments));
                let call = one_line(&call);
                self.known.insert(call.clone());
                self.calls_started.insert(call.clone(), now);
                self.push(Item::Tool {
                    call,
                    tool: sanitise(&tool),
                    summary,
                    network,
                    output: String::new(),
                    outcome: None,
                });
            }
            Event::ToolOutput { call, text } => {
                if let Some(at) = self.tool(&call)
                    && let Item::Tool { output, .. } = self.change(at)
                {
                    output.push_str(&sanitise(&text));
                    if output.len() > LIVE_OUTPUT {
                        let mut from = output.len() - LIVE_OUTPUT / 2;
                        while !output.is_char_boundary(from) {
                            from += 1;
                        }
                        output.replace_range(..from, "…");
                    }
                }
            }
            Event::ToolEnd { call, is_error, exit, duration_ms, truncated, text } => {
                if let Some(at) = self.tool(&call)
                    && let Item::Tool { output, outcome, .. } = self.change(at)
                {
                    // The first line is the header, which the row shows in its own words.
                    *output = sanitise(text.split_once('\n').map_or("", |(_, body)| body));
                    *outcome = Some(ToolEnd { is_error, exit, duration_ms, truncated });
                }
            }
            Event::Queue { steering, follow_ups } => {
                (self.state.steering, self.state.follow_ups) = (steering, follow_ups);
            }
            Event::ApprovalRequest { question } => self.asked(question, now),
            Event::ApprovalResolved { id, answer } => self.resolved(&id, &answer, now),
            Event::CompactionStart => self.compacting = true,
            Event::CompactionEnd { tokens_before, tokens_after, error, .. } => {
                self.compacting = false;
                // Outside a run only an abort ends it early, and that emptied the queues.
                if error.is_some() && !self.state.busy {
                    self.drop_queued();
                }
                // A failure is told by the warning or the command's answer that comes with it.
                if error.is_none() {
                    self.state.context_tokens = tokens_after;
                    self.notice(
                        Status::Neutral,
                        &format!("Context compacted: {tokens_before} → {tokens_after} tokens"),
                    );
                }
            }
            Event::Retry { attempt, delay_ms, reason } => {
                let seconds = delay_ms.div_ceil(1000);
                let text = format!("Retrying in {seconds} s (attempt {attempt} of {ATTEMPTS}): {reason}");
                self.notice(Status::Attention, &text);
            }
            Event::Sealed { tree_size, signed, .. } => {
                self.state.sealed_size = tree_size;
                self.state.tree_size = self.state.tree_size.max(tree_size);
                self.state.seal_signed = Some(signed);
            }
            Event::ModelChanged { model } => {
                self.notice(Status::Neutral, &format!("Model changed to {model}."));
                self.state.model = model;
            }
            Event::Warning { message } => self.notice(Status::Attention, &message),
        }
        self.track();
    }

    fn message(&mut self, message: Message) {
        match message {
            Message::User { content } => {
                let text = sanitise(&plain(&content));
                let waiting = self.items.len() - self.unlogged;
                let sent = self.items[waiting..]
                    .iter()
                    .position(|item| matches!(item, Item::User { text: shown, .. } if *shown == text));
                // Its own message moves up to where the conversation has got to; another client's is new.
                if let Some(offset) = sent {
                    self.remove(waiting + offset);
                    self.unlogged -= 1;
                }
                self.push(Item::User { text, queued: None });
            }
            Message::Assistant { content, stop, error, .. } => {
                let said = sanitise(&plain(&content));
                let thought: String = content
                    .iter()
                    .filter_map(|block| match block {
                        Block::Thinking { text, .. } => Some(sanitise(text)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let error = error.filter(|_| stop == StopReason::Error).map(|error| sanitise(&error));
                let at = match self.streaming() {
                    Some(at) => at,
                    None => {
                        self.push(Item::Assistant {
                            text: String::new(),
                            thinking: String::new(),
                            streaming: true,
                            error: None,
                        });
                        self.items.len() - self.unlogged - 1
                    }
                };
                if said.is_empty() && thought.is_empty() && error.is_none() {
                    self.remove(at);
                } else {
                    *self.change(at) = Item::Assistant { text: said, thinking: thought, streaming: false, error };
                }
            }
            Message::ToolResult { .. } => {}
        }
    }

    /// An abort empties the agent's queues: what still waits will not be sent.
    fn drop_queued(&mut self) {
        let mut at = self.items.len() - self.unlogged;
        while at < self.items.len() {
            if matches!(self.items[at], Item::User { queued: Some(_), .. }) {
                self.remove(at);
                self.unlogged -= 1;
            } else {
                at += 1;
            }
        }
    }

    /// The input has the keys: no dialog or picker is open.
    pub(super) fn typing(&self) -> bool {
        self.dialogs.is_empty() && self.picker.is_none()
    }

    /// A key for whatever lies over the input; `None` when nothing does.
    pub(super) fn overlay_key(&mut self, key: crossterm::event::KeyEvent, now: Instant) -> Option<Vec<Action>> {
        self.dialog_key(key, now).or_else(|| self.picker_key(key))
    }

    /// The mouse wheel, `rows` down when positive: it moves what is in front, an open question's details or a
    /// picker's selection, and only otherwise the transcript.
    pub fn wheel(&mut self, rows: i32) {
        if self.dialog_wheel(rows) {
            return;
        }
        if let Some(picker) = &mut self.picker {
            // One row a notch: the selection, not a view, moves.
            picker.step(rows > 0);
            return;
        }
        self.scroll(rows);
    }
}

/// The text blocks of a message, an image as a placeholder.
fn plain(content: &[Block]) -> String {
    content
        .iter()
        .filter_map(|block| match block {
            Block::Text { text } => Some(text.clone()),
            Block::Image { mime, .. } => Some(format!("[image {mime}]")),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A tool call in a few words: the command line, or the file and what happens to it.
fn summary(tool: &str, arguments: &Value) -> String {
    let path = || arguments["path"].as_str().unwrap_or("?").to_owned();
    match tool {
        "exec" => match arguments["argv"].as_array() {
            Some(argv) => command_line(argv.iter().map(|arg| arg.as_str().unwrap_or("?"))),
            None => arguments.to_string(),
        },
        "read" => path(),
        "write" => format!("{} ({} bytes)", path(), arguments["content"].as_str().map_or(0, str::len)),
        "edit" => {
            let edits = arguments["edits"].as_array().map_or(0, Vec::len);
            format!("{} ({edits} edit{})", path(), if edits == 1 { "" } else { "s" })
        }
        _ => arguments.to_string(),
    }
}

/// Arguments as one line that shows where each begins and ends.
pub fn command_line<'a>(argv: impl Iterator<Item = &'a str>) -> String {
    argv.map(quoted).collect::<Vec<_>>().join(" ")
}

fn quoted(arg: &str) -> String {
    let bare = |c: char| c.is_alphanumeric() || "-_./=:,+@%^~".contains(c);
    if !arg.is_empty() && arg.chars().all(bare) { arg.to_owned() } else { format!("'{}'", arg.replace('\'', "'\\''")) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dfh_agent::{Event, RunOutcome};
    use dfh_provider::{Block, StopReason};
    use serde_json::json;

    use super::*;
    use crate::tui::testing::*;

    fn tool(app: &App, at: usize) -> (String, String, Option<ToolEnd>) {
        match &app.items()[at] {
            Item::Tool { summary, output, outcome, .. } => (summary.clone(), output.clone(), *outcome),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn message_deltas_grow_one_streaming_assistant_item() {
        let mut app = app();
        feed(&mut app, [start(), delta("Hel"), delta("lo")]);
        let streaming = Item::Assistant { text: "Hello".into(), thinking: String::new(), streaming: true, error: None };
        assert_eq!(app.items(), [streaming]);
        feed(&mut app, [said("Hello.")]);
        let done = Item::Assistant { text: "Hello.".into(), thinking: String::new(), streaming: false, error: None };
        assert_eq!(app.items(), [done]);
    }

    #[test]
    fn thinking_deltas_are_kept_apart_from_the_text() {
        let mut app = app();
        feed(&mut app, [start(), thinking("hm"), delta("so"), thinking("m")]);
        let item = Item::Assistant { text: "so".into(), thinking: "hmm".into(), streaming: true, error: None };
        assert_eq!(app.items(), [item]);
    }

    #[test]
    fn a_reply_that_only_calls_tools_leaves_no_empty_item() {
        let mut app = app();
        let call = Block::ToolCall { id: "c1".into(), name: "exec".into(), arguments: json!({}), recovered: false };
        feed(&mut app, [start(), assistant(vec![call], StopReason::ToolUse, None)]);
        assert!(app.items().is_empty());
    }

    #[test]
    fn a_tool_start_adds_an_item_and_its_output_and_end_fill_it() {
        let mut app = app();
        feed(&mut app, [exec_start("t1", &["strings", "-n", "8", "a.bin"])]);
        assert_eq!(tool(&app, 0), ("strings -n 8 a.bin".into(), String::new(), None));
        feed(&mut app, [output("t1", "one\n"), output("t1", "two\n")]);
        assert_eq!(tool(&app, 0).1, "one\ntwo\n");
        feed(&mut app, [tool_end("t1", 0, "one\ntwo\n")]);
        let end = ToolEnd { is_error: false, exit: Some(0), duration_ms: 2100, truncated: false };
        assert_eq!(tool(&app, 0), ("strings -n 8 a.bin".into(), "one\ntwo\n".into(), Some(end)));
        feed(
            &mut app,
            [
                tool_start("t2", "read", json!({"path": "note.txt"})),
                tool_start("t3", "write", json!({"path": "note.txt", "content": "x".repeat(120)})),
                tool_start("t4", "edit", json!({"path": "note.txt", "edits": [{}, {}]})),
                exec_start("t5", &["grep", "a b", ""]),
            ],
        );
        let summaries: Vec<String> = (1..5).map(|at| tool(&app, at).0).collect();
        assert_eq!(summaries, ["note.txt", "note.txt (120 bytes)", "note.txt (2 edits)", "grep 'a b' ''"]);
    }

    #[test]
    fn the_output_kept_after_a_call_is_what_the_model_was_given() {
        let mut app = app();
        feed(
            &mut app,
            [exec_start("t1", &["seq", "9"]), output("t1", "1\n2\n3\n"), tool_end("t1", 0, "3\n[showing…]")],
        );
        assert_eq!(tool(&app, 0).1, "3\n[showing…]");
    }

    #[test]
    fn tool_output_is_sanitised_as_it_arrives() {
        let mut app = app();
        feed(&mut app, [exec_start("t1", &["cat", "x"]), output("t1", "\x1b[2J")]);
        assert_eq!(tool(&app, 0).1, "␛[2J");
        feed(&mut app, [tool_end("t1", 0, "\x1b]0;title\x07")]);
        assert_eq!(tool(&app, 0).1, "␛]0;title␇");
        feed(&mut app, [exec_start("t2", &["printf", "\x1b[31m"])]);
        assert_eq!(tool(&app, 1).0, "printf '␛[31m'");
    }

    #[test]
    fn model_text_is_sanitised_as_it_arrives() {
        let mut app = app();
        feed(&mut app, [start(), delta("a\x1b[31m"), thinking("\x07")]);
        let item = Item::Assistant { text: "a␛[31m".into(), thinking: "␇".into(), streaming: true, error: None };
        assert_eq!(app.items(), [item]);
        feed(&mut app, [said("b\x1b[0m")]);
        assert!(matches!(&app.items()[0], Item::Assistant { text, .. } if text == "b␛[0m"));
    }

    #[test]
    fn a_steering_message_shows_as_queued_until_its_entry_arrives() {
        let mut app = app();
        feed(&mut app, [Event::RunStart, start(), delta("wor")]);
        app.show_sent("stop that", Some(Queued::Steering));
        feed(&mut app, [delta("king")]);
        // What waits stays below what the agent is still saying.
        let queued = Item::User { text: "stop that".into(), queued: Some(Queued::Steering) };
        assert_eq!(app.items()[1], queued);
        assert!(matches!(&app.items()[0], Item::Assistant { text, .. } if text == "working"));
        feed(&mut app, [said("working"), exec_start("t1", &["ls"]), tool_end("t1", 0, ""), user("stop that")]);
        assert_eq!(app.items().len(), 3);
        assert_eq!(app.items()[2], Item::User { text: "stop that".into(), queued: None });
    }

    #[test]
    fn a_message_of_another_client_is_shown_when_its_entry_arrives() {
        let mut app = app();
        feed(&mut app, [user("hi")]);
        assert_eq!(app.items(), [Item::User { text: "hi".into(), queued: None }]);
    }

    #[test]
    fn an_abort_drops_what_was_still_queued() {
        let mut app = app();
        feed(&mut app, [Event::RunStart]);
        app.show_sent("later", Some(Queued::FollowUp));
        feed(&mut app, [Event::RunEnd { outcome: RunOutcome::Aborted }]);
        assert_eq!(app.items(), [Item::Notice { status: Status::Neutral, text: "Stopped.".into() }]);
    }

    #[test]
    fn retry_compaction_warning_and_model_change_become_notices() {
        let mut app = app();
        feed(
            &mut app,
            [
                Event::Retry { attempt: 2, delay_ms: 4000, reason: "503".into() },
                Event::CompactionStart,
                Event::CompactionEnd {
                    entry: Some("c".into()),
                    tokens_before: 50000,
                    tokens_after: 21000,
                    error: None,
                },
                Event::Warning { message: "odd\x07".into() },
                Event::ModelChanged { model: "second".into() },
                Event::CompactionStart,
                Event::CompactionEnd { entry: None, tokens_before: 9, tokens_after: 9, error: Some("no".into()) },
            ],
        );
        let notice = |status, text: &str| Item::Notice { status, text: text.into() };
        assert_eq!(
            app.items(),
            [
                notice(Status::Attention, "Retrying in 4 s (attempt 2 of 3): 503"),
                notice(Status::Neutral, "Context compacted: 50000 → 21000 tokens"),
                notice(Status::Attention, "odd␇"),
                notice(Status::Neutral, "Model changed to second."),
            ]
        );
        assert!(!app.is_busy(), "a failed compaction has ended too");
    }

    #[test]
    fn a_run_that_ends_in_an_error_shows_the_error_on_the_last_assistant_item() {
        let mut app = app();
        let failed = assistant(vec![Block::Text { text: "par".into() }], StopReason::Error, Some("503 broken"));
        feed(&mut app, [Event::RunStart, start(), delta("par"), failed, Event::RunEnd { outcome: RunOutcome::Error }]);
        let item = Item::Assistant {
            text: "par".into(),
            thinking: String::new(),
            streaming: false,
            error: Some("503 broken".into()),
        };
        assert_eq!(app.items(), [item]);
        // A failure without any text still has its item.
        feed(&mut app, [start(), assistant(vec![], StopReason::Error, Some("down"))]);
        assert!(matches!(&app.items()[1], Item::Assistant { error: Some(error), .. } if error == "down"));
    }

    #[test]
    fn the_state_follows_queue_seal_and_model_events() {
        let mut app = app();
        feed(
            &mut app,
            [
                Event::RunStart,
                Event::Queue { steering: 1, follow_ups: 2 },
                Event::Sealed { tree_size: 14, signed: true, file: "f".into() },
                Event::ModelChanged { model: "second".into() },
            ],
        );
        let state = app.state();
        assert!(state.busy && app.is_busy());
        assert_eq!((state.steering, state.follow_ups), (1, 2));
        assert_eq!((state.sealed_size, state.tree_size, state.seal_signed), (14, 14, Some(true)));
        assert_eq!(state.model, "second");
        feed(&mut app, [Event::RunEnd { outcome: RunOutcome::Done }]);
        assert!(!app.state().busy);
    }

    #[test]
    fn a_fresh_state_from_the_agent_does_not_undo_what_events_said_since() {
        let mut app = app();
        feed(&mut app, [Event::RunStart, Event::Sealed { tree_size: 30, signed: false, file: "f".into() }]);
        let mut stale = state();
        stale.context_tokens = 999;
        stale.tree_size = 20;
        app.absorb(stale);
        let state = app.state();
        assert!(state.busy);
        assert_eq!((state.context_tokens, state.tree_size, state.sealed_size), (999, 30, 30));
    }

    #[test]
    fn loading_messages_rebuilds_the_same_items_as_the_live_events_did() {
        let call = Block::ToolCall { id: "c1".into(), name: "exec".into(), arguments: json!({}), recovered: false };
        let lasting = [
            user("what is in a.bin?"),
            assistant(
                vec![Block::Thinking { text: "hm".into(), signature: None, redacted: None }, call],
                StopReason::ToolUse,
                None,
            ),
            exec_start("t1", &["strings", "a.bin"]),
            tool_end("t1", 0, "MZ\n"),
            said("An executable [t1]."),
        ];
        let mut live = app();
        live.show_sent("what is in a.bin?", None);
        feed(&mut live, [Event::RunStart, lasting[0].clone(), Event::TurnStart, start(), thinking("hm")]);
        feed(&mut live, [lasting[1].clone(), lasting[2].clone(), output("t1", "MZ\n"), lasting[3].clone()]);
        feed(&mut live, [Event::TurnEnd, start(), delta("An exe"), lasting[4].clone()]);
        feed(&mut live, [Event::RunEnd { outcome: RunOutcome::Done }]);
        let mut loaded = app();
        loaded.show_sent("gone", None);
        loaded.load(lasting.to_vec(), std::time::Instant::now());
        assert_eq!(loaded.items(), live.items());
        assert_eq!(live.items().len(), 4);
    }

    #[test]
    fn known_tool_ids_are_those_on_the_loaded_branch_plus_the_live_ones() {
        let mut app = app();
        feed(&mut app, [exec_start("t9", &["ls"])]);
        app.load(vec![exec_start("t1", &["ls"]), tool_end("t1", 0, "")], std::time::Instant::now());
        assert!(app.knows("t1") && !app.knows("t9"));
        feed(&mut app, [exec_start("t2", &["ls"])]);
        assert!(app.knows("t1") && app.knows("t2"));
    }

    #[test]
    fn the_output_of_a_running_call_is_kept_only_at_its_end() {
        let mut app = app();
        feed(&mut app, [exec_start("t1", &["cat", "disk.img"])]);
        for piece in 0..400 {
            feed(&mut app, [output("t1", &format!("{piece:04}{}", "\x00".repeat(8188)))]);
        }
        let kept = tool(&app, 0).1;
        assert!(kept.len() <= LIVE_OUTPUT, "{} bytes kept", kept.len());
        assert!(kept.contains("0399") && !kept.contains("0100"), "the newest stays");
        assert!(kept.starts_with('…'));
    }

    #[test]
    fn a_reply_that_never_ends_stops_streaming_with_its_run() {
        let mut app = app();
        feed(&mut app, [Event::RunStart, start(), delta("par"), Event::RunEnd { outcome: RunOutcome::Error }]);
        assert!(matches!(&app.items()[0], Item::Assistant { streaming: false, .. }), "{:?}", app.items());
    }

    #[test]
    fn a_compaction_that_ends_without_a_run_drops_what_an_abort_emptied() {
        let mut app = app();
        feed(&mut app, [Event::CompactionStart]);
        app.show_sent("wait", Some(Queued::Steering));
        let failed = Event::CompactionEnd {
            entry: None,
            tokens_before: 9,
            tokens_after: 9,
            error: Some("it was aborted".into()),
        };
        feed(&mut app, [failed]);
        assert!(app.items().is_empty(), "{:?}", app.items());
    }

    #[test]
    fn a_call_id_from_a_log_is_drawn_harmless() {
        let mut app = app();
        feed(&mut app, [exec_start("t1\x1b[2J", &["ls"]), tool_end("t1\x1b[2J", 0, "x")]);
        assert!(matches!(&app.items()[0], Item::Tool { call, outcome: Some(_), .. } if call == "t1␛[2J"));
    }
}
