//! What the interface's tests share.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use dfh_agent::{DeltaKind, Event, NetworkMode, Profile, State};
use dfh_provider::{Block, Message, StopReason, Usage};
use dfh_sandbox::Applied;
use serde_json::{Value, json};

use super::state::App;
use super::theme::Theme;

pub fn state() -> State {
    State {
        session_id: "0000".into(),
        session_dir: "/data/sessions/s1".into(),
        model: "local".into(),
        busy: false,
        context_tokens: 20_480,
        context_window: 65_536,
        sandbox: "full".into(),
        layers: Applied { level: "full".into(), ..Applied::default() },
        network: NetworkMode::Public,
        profile: Profile::Analysis,
        steering: 0,
        follow_ups: 0,
        sealed_size: 0,
        tree_size: 12,
        seal_signed: None,
    }
}

pub fn app() -> App {
    App::new(state(), Theme::from_env(false), Vec::new())
}

pub fn feed(app: &mut App, events: impl IntoIterator<Item = Event>) {
    let now = Instant::now();
    for event in events {
        app.on_event(event, now);
    }
}

pub fn user(text: &str) -> Event {
    Event::MessageEnd { entry: "u".into(), message: Message::User { content: vec![Block::Text { text: text.into() }] } }
}

pub fn assistant(blocks: Vec<Block>, stop: StopReason, error: Option<&str>) -> Event {
    Event::MessageEnd {
        entry: "a".into(),
        message: Message::Assistant {
            content: blocks,
            model: "m".into(),
            served: None,
            usage: Usage::default(),
            stop,
            error: error.map(str::to_owned),
        },
    }
}

pub fn said(text: &str) -> Event {
    assistant(vec![Block::Text { text: text.into() }], StopReason::Stop, None)
}

pub fn start() -> Event {
    Event::MessageStart { role: "assistant".into() }
}

pub fn delta(text: &str) -> Event {
    Event::MessageDelta { kind: DeltaKind::Text, text: text.into() }
}

pub fn thinking(text: &str) -> Event {
    Event::MessageDelta { kind: DeltaKind::Thinking, text: text.into() }
}

pub fn tool_start(call: &str, tool: &str, arguments: Value) -> Event {
    Event::ToolStart { call: call.into(), tool: tool.into(), arguments, network: false }
}

pub fn exec_start(call: &str, argv: &[&str]) -> Event {
    tool_start(call, "exec", json!({ "argv": argv }))
}

pub fn output(call: &str, text: &str) -> Event {
    Event::ToolOutput { call: call.into(), text: text.into() }
}

pub fn tool_end(call: &str, exit: i32, body: &str) -> Event {
    Event::ToolEnd {
        call: call.into(),
        is_error: exit != 0,
        exit: Some(exit),
        duration_ms: 2100,
        truncated: false,
        text: format!("[{call} exit={exit} 2.1s]\n{body}"),
    }
}

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::keys::Action;

pub fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

pub fn ctrl(character: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(character), KeyModifiers::CONTROL)
}

pub fn with(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

/// Presses `keys` one after another at `now` and returns every action.
pub fn press_at(app: &mut App, keys: impl IntoIterator<Item = KeyEvent>, now: Instant) -> Vec<Action> {
    keys.into_iter().flat_map(|key| app.on_key(key, now)).collect()
}

pub fn press(app: &mut App, keys: impl IntoIterator<Item = KeyEvent>) -> Vec<Action> {
    press_at(app, keys, Instant::now())
}

pub fn typed(app: &mut App, text: &str) -> Vec<Action> {
    press(app, text.chars().map(|character| key(KeyCode::Char(character))))
}

/// Types `text` and presses Enter.
pub fn enter(app: &mut App, text: &str) -> Vec<Action> {
    let mut actions = typed(app, text);
    actions.extend(press(app, [key(KeyCode::Enter)]));
    actions
}
