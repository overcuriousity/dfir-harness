//! The status row, and what the interface says once at its start.

use dfh_agent::{NetworkMode, Profile, State};
use ratatui::text::{Line, Span};

use std::time::Duration;

use super::state::{Doing, Item};
use super::text::{cut, width};
use super::theme::{Status, Theme};

const SEPARATOR: &str = " · ";
/// The frames of the activity mark, one every `FRAME_TIME`.
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
pub const FRAME_TIME: Duration = Duration::from_millis(100);
/// The mark turns only once something has taken this long; a quick answer does not flicker.
const STILL: Duration = Duration::from_millis(400);

/// The activity mark after `elapsed`: still at first, then turning.
pub fn spinner(elapsed: Duration) -> &'static str {
    if elapsed < STILL {
        return Status::Good.symbol();
    }
    let frame = elapsed.as_millis() / FRAME_TIME.as_millis();
    SPINNER[usize::try_from(frame % SPINNER.len() as u128).unwrap_or(0)]
}

/// One segment: its status symbol, if it has one, and its words.
struct Segment {
    status: Option<Status>,
    /// Drawn instead of the status's symbol.
    mark: Option<&'static str>,
    /// Drawn in the accent colour instead of the status's own.
    accent: bool,
    words: String,
}

impl Segment {
    fn plain(words: impl Into<String>) -> Segment {
        Segment { status: None, mark: None, accent: false, words: words.into() }
    }

    fn with(status: Status, words: impl Into<String>) -> Segment {
        Segment { status: Some(status), mark: None, accent: false, words: words.into() }
    }

    fn width(&self) -> usize {
        width(&self.words) + if self.status.is_some() { 2 } else { 0 }
    }
}

/// The status row at `columns`: segments that do not fit are left out, from the right. Without a session's
/// state, only what is going on.
pub fn status_line(state: Option<&State>, doing: Option<&Doing>, theme: &Theme, columns: u16) -> Line<'static> {
    let columns = usize::from(columns);
    let mut spans = Vec::new();
    let mut used = 0;
    for (at, segment) in segments(state, doing).into_iter().enumerate() {
        let separator = if at == 0 { 0 } else { width(SEPARATOR) };
        if used + separator + segment.width() > columns {
            if at == 0 {
                let symbol = segment.mark.or(segment.status.map(Status::symbol)).unwrap_or("");
                let whole = format!("{symbol} {}", segment.words);
                spans.push(Span::styled(cut(&whole, columns), theme.plain));
            }
            break;
        }
        if at > 0 {
            spans.push(Span::styled(SEPARATOR, theme.dim));
        }
        if let Some(status) = segment.status {
            let style = if segment.accent { theme.accent } else { status.style(theme) };
            spans.push(Span::styled(format!("{} ", segment.mark.unwrap_or(status.symbol())), style));
        }
        used += separator + segment.width();
        spans.push(Span::styled(segment.words, theme.plain));
    }
    Line::from(spans)
}

fn segments(state: Option<&State>, doing: Option<&Doing>) -> Vec<Segment> {
    let activity = match doing {
        Some(doing) => {
            let mut words = doing.words.to_owned();
            if let Some(tool) = &doing.tool {
                words.push(' ');
                words.push_str(tool);
            }
            let seconds = doing.elapsed.as_secs();
            match seconds {
                0 => {}
                1..60 => words.push_str(&format!(" {seconds}s")),
                _ => words.push_str(&format!(" {}m {:02}s", seconds / 60, seconds % 60)),
            }
            Segment { accent: true, mark: Some(spinner(doing.elapsed)), ..Segment::with(Status::Good, words) }
        }
        None if state.is_none() => Segment::with(Status::Neutral, "no session open"),
        None => Segment::with(Status::Neutral, "ready"),
    };
    let Some(state) = state else { return vec![activity] };
    let mut segments = vec![activity, Segment::plain(state.model.clone())];
    if let Some(percent) = state.context_tokens.saturating_mul(100).checked_div(state.context_window) {
        let words = format!("{percent}% of {}", short(state.context_window));
        segments.push(match percent {
            95.. => Segment::with(Status::Failure, words),
            80..95 => Segment::with(Status::Attention, words),
            _ => Segment::plain(words),
        });
    }
    let level = state.layers.level.as_str();
    let sandbox = match level {
        "full" => Status::Good,
        "off" => Status::Failure,
        _ => Status::Attention,
    };
    segments.push(Segment::with(sandbox, format!("sandbox {level}")));
    segments.push(Segment::plain(match state.network {
        NetworkMode::Public => "net public",
        NetworkMode::Ask => "net ask",
        NetworkMode::Off => "net off",
    }));
    if state.profile == Profile::Triage {
        segments.push(Segment::plain("triage"));
    }
    segments.push(match (state.sealed_size == state.tree_size, state.seal_signed) {
        (true, Some(true)) => Segment::with(Status::Good, "sealed"),
        (true, Some(false)) => Segment::with(Status::Attention, "sealed, unsigned"),
        _ => {
            let unsealed = state.tree_size.saturating_sub(state.sealed_size);
            Segment::with(Status::Neutral, format!("{unsealed} unsealed"))
        }
    });
    let queued = state.steering + state.follow_ups;
    if queued > 0 {
        segments.push(Segment::plain(format!("{queued} queued")));
    }
    segments
}

/// The footer: where the session works and what it holds, dim. The directory is cut at its start, where it
/// says least; the other segments are left out from the right.
pub fn footer_line(place: &str, state: &State, theme: &Theme, columns: u16) -> Line<'static> {
    let columns = usize::from(columns);
    let id: String = state.session_id.chars().take(8).collect();
    let rest = [format!("session {id}"), format!("{} entries", state.tree_size)];
    let mut tail = String::new();
    for segment in rest {
        let separator = if place.is_empty() && tail.is_empty() { "" } else { SEPARATOR };
        let next = format!("{tail}{separator}{segment}");
        if width(place).min(24) + width(&next) > columns {
            break;
        }
        tail = next;
    }
    let room = columns.saturating_sub(width(&tail));
    let place = if width(place) <= room {
        place.to_owned()
    } else {
        let kept: String = place
            .chars()
            .rev()
            .scan(0, |used, c| {
                *used += width(c.encode_utf8(&mut [0; 4]));
                (*used < room).then_some(c)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if room == 0 { String::new() } else { format!("…{kept}") }
    };
    Line::from(vec![Span::styled(place, theme.dim), Span::styled(tail, theme.dim)])
}

/// A token count in a few characters: `65k`, `1.0M`.
fn short(tokens: u64) -> String {
    match tokens {
        1_000_000.. => format!("{}.{}M", tokens / 1_000_000, tokens % 1_000_000 / 100_000),
        1000.. => format!("{}k", tokens / 1000),
        _ => tokens.to_string(),
    }
}

/// What the transcript starts with: nothing when the sandbox is whole.
pub fn startup_items(state: &State, hash_inputs: bool) -> Vec<Item> {
    let layers = &state.layers;
    match layers.level.as_str() {
        "full" => Vec::new(),
        "off" => {
            let mut text = "Sandbox off: tool calls run as plain child processes.".to_owned();
            if hash_inputs {
                text.push_str(" Hashing is the only detection of a change to the read-only inputs.");
            }
            vec![Item::Notice { status: Status::Failure, text }]
        }
        _ => vec![Item::Notice { status: Status::Attention, text: format!("Sandbox {}.", layers.summary()) }],
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use dfh_agent::{NetworkMode, Profile, State};

    use super::*;
    use crate::tui::testing::state;
    use crate::tui::theme::Theme;

    fn row(state: &State, width: u16) -> String {
        let doing = state.busy.then(|| working(Duration::ZERO));
        status_line(Some(state), doing.as_ref(), &Theme::from_env(false), width).to_string()
    }

    fn working(elapsed: Duration) -> Doing {
        Doing { words: "working", tool: None, elapsed }
    }

    fn busy_triage() -> State {
        State {
            busy: true,
            profile: Profile::Triage,
            network: NetworkMode::Ask,
            steering: 1,
            follow_ups: 1,
            sealed_size: 12,
            seal_signed: Some(true),
            ..state()
        }
    }

    #[test]
    fn the_status_line_shows_every_segment_at_120_columns() {
        assert_eq!(
            row(&busy_triage(), 120),
            "● working · local · 31% of 65k · ● sandbox full · net ask · triage · ● sealed · 2 queued"
        );
        assert_eq!(row(&state(), 120), "○ ready · local · 31% of 65k · ● sandbox full · net public · ○ 12 unsealed");
    }

    #[test]
    fn segments_are_dropped_from_the_right_when_the_row_is_narrow() {
        assert_eq!(row(&busy_triage(), 60), "● working · local · 31% of 65k · ● sandbox full · net ask");
        assert_eq!(row(&busy_triage(), 30), "● working · local · 31% of 65k");
        assert_eq!(row(&busy_triage(), 6), "● wor…");
        assert_eq!(row(&busy_triage(), 0), "");
    }

    #[test]
    fn context_use_changes_symbol_at_80_and_95_percent() {
        let at = |tokens: u64| row(&State { context_tokens: tokens, context_window: 1000, ..state() }, 34);
        assert_eq!(at(799), "○ ready · local · 79% of 1k");
        assert_eq!(at(800), "○ ready · local · ▲ 80% of 1k");
        assert_eq!(at(950), "○ ready · local · ✖ 95% of 1k");
        assert_eq!(row(&State { context_window: 0, ..state() }, 20), "○ ready · local");
        assert_eq!(row(&State { context_window: 1_048_576, ..state() }, 34), "○ ready · local · 1% of 1.0M");
    }

    #[test]
    fn the_seal_segment_tells_signed_unsigned_and_unsealed_apart() {
        let seal = |sealed_size: u64, seal_signed: Option<bool>| {
            let state = State { sealed_size, seal_signed, ..state() };
            row(&state, 120).rsplit(" · ").next().unwrap().to_owned()
        };
        assert_eq!(seal(12, Some(true)), "● sealed");
        assert_eq!(seal(12, Some(false)), "▲ sealed, unsigned");
        assert_eq!(seal(9, Some(true)), "○ 3 unsealed");
        assert_eq!(seal(0, None), "○ 12 unsealed");
    }

    #[test]
    fn a_compaction_shows_as_the_activity() {
        let doing = Doing { words: "compacting", tool: None, elapsed: Duration::ZERO };
        let line = status_line(Some(&state()), Some(&doing), &Theme::from_env(false), 22).to_string();
        assert_eq!(line, "● compacting · local");
    }

    #[test]
    fn the_activity_names_the_tool_counts_seconds_and_turns_after_a_moment() {
        let at = |doing: Doing| status_line(Some(&state()), Some(&doing), &Theme::from_env(false), 34).to_string();
        let running = Doing { words: "calling", tool: Some("exec".into()), elapsed: Duration::from_millis(300) };
        assert_eq!(at(running.clone()), "● calling exec · local");
        assert_eq!(at(Doing { elapsed: Duration::from_millis(1250), ..running }), "⠹ calling exec 1s · local");
        assert_eq!(at(working(Duration::from_secs(125))), "⠋ working 2m 05s · local");
        assert_ne!(spinner(Duration::from_millis(400)), spinner(Duration::from_millis(500)));
    }

    #[test]
    fn no_activity_word_shares_a_column_with_ready() {
        let words = [
            "opening",
            "switching model",
            "compacting",
            "calling",
            "writing",
            "thinking",
            "waiting for model",
            "no session open",
        ];
        for word in words {
            assert!(word.chars().zip("ready".chars()).all(|(a, b)| a != b), "{word}");
        }
    }

    #[test]
    fn the_footer_shows_the_directory_and_the_session_and_cuts_the_directory_at_its_start() {
        let at = |place: &str, columns| footer_line(place, &state(), &Theme::from_env(false), columns).to_string();
        assert_eq!(at("~/cases/inv-42", 80), "~/cases/inv-42 · session 0000 · 12 entries");
        assert_eq!(at("/srv/evidence/very/long/path/inv-42", 40), "…ce/very/long/path/inv-42 · session 0000");
        assert_eq!(at("~/x", 3), "~/x");
        assert_eq!(at("~/abc", 3), "…bc");
        assert_eq!(at("", 80), "session 0000 · 12 entries");
    }

    fn notices(level: &str, missing: &[&str], hash_inputs: bool) -> Vec<Item> {
        let mut state = state();
        state.layers.level = level.into();
        state.layers.missing = missing.iter().map(|m| (*m).to_owned()).collect();
        startup_items(&state, hash_inputs)
    }

    #[test]
    fn a_degraded_sandbox_lists_what_is_missing_at_startup() {
        let text = "Sandbox degraded: no user namespace, fresh /tmp.";
        assert_eq!(
            notices("degraded", &["user namespace", "fresh /tmp"], false),
            [Item::Notice { status: Status::Attention, text: text.into() }]
        );
    }

    #[test]
    fn sandbox_off_is_announced_as_a_failure_notice() {
        let text = "Sandbox off: tool calls run as plain child processes.";
        assert_eq!(notices("off", &[], false), [Item::Notice { status: Status::Failure, text: text.into() }]);
    }

    #[test]
    fn sandbox_off_with_hash_inputs_says_hashing_is_the_only_detection() {
        let text = "Sandbox off: tool calls run as plain child processes. Hashing is the only detection of a \
                    change to the read-only inputs.";
        assert_eq!(notices("off", &[], true), [Item::Notice { status: Status::Failure, text: text.into() }]);
    }

    #[test]
    fn a_full_sandbox_starts_without_any_notice() {
        assert!(notices("full", &[], true).is_empty());
    }
}
