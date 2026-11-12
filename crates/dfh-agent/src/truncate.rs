//! The tail of a stream that a tool result shows: its last 2000 lines or 50 KB, whichever is less.

use std::collections::VecDeque;

use dfh_sandbox::{READ_MAX_BYTES, READ_MAX_LINES};

/// One byte more than is shown: the byte before the shown part says whether that part starts a line.
const KEPT: usize = READ_MAX_BYTES + 1;

/// Keeps the end of a stream as it passes; never more than [`KEPT`] bytes of it.
#[derive(Debug, Default)]
pub(crate) struct Tail {
    kept: VecDeque<u8>,
    total_bytes: u64,
    newlines: u64,
    last: Option<u8>,
}

/// What [`Tail::finish`] hands back: always valid UTF-8, whole lines where the stream has any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TailText {
    pub text: String,
    /// Lines of the whole stream; a last line without a newline counts.
    pub lines: u64,
    pub dropped_lines: u64,
    pub total_bytes: u64,
    /// Something of the stream is not in `text`.
    pub truncated: bool,
}

impl Tail {
    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        let Some(&last) = bytes.last() else { return };
        self.total_bytes += bytes.len() as u64;
        self.newlines += bytes.iter().filter(|&&b| b == b'\n').count() as u64;
        self.last = Some(last);
        let keep = &bytes[bytes.len().saturating_sub(KEPT)..];
        self.kept.extend(keep);
        let excess = self.kept.len().saturating_sub(KEPT);
        self.kept.drain(..excess);
    }

    pub(crate) fn finish(self) -> TailText {
        let lines = self.newlines + u64::from(self.last.is_some_and(|b| b != b'\n'));
        let kept: Vec<u8> = self.kept.into();
        let cut = kept.len() > READ_MAX_BYTES;
        let (before, bytes) = if cut { (kept.first().copied(), &kept[1..]) } else { (None, &kept[..]) };
        let mut start = 0;
        if cut && before != Some(b'\n') {
            // The first kept line is only the end of a line: drop it when a whole line follows.
            start = match bytes.iter().position(|&b| b == b'\n') {
                Some(at) if at + 1 < bytes.len() => at + 1,
                _ => char_start(bytes, 0),
            };
        }
        let mut shown = &bytes[start..];
        let excess = count_lines(shown).saturating_sub(READ_MAX_LINES as u64);
        if excess > 0 {
            let after = shown.iter().enumerate().filter(|(_, b)| **b == b'\n').nth(excess as usize - 1);
            shown = &shown[after.map_or(0, |(at, _)| at + 1)..];
        }
        let mut text = String::from_utf8_lossy(shown).into_owned();
        let mut trimmed = false;
        // Invalid bytes become U+FFFD, three bytes each, so the text can outgrow the bytes it came from.
        if text.len() > READ_MAX_BYTES {
            let mut at = text.len() - READ_MAX_BYTES;
            while !text.is_char_boundary(at) {
                at += 1;
            }
            if let Some(newline) = text[at..].find('\n').filter(|&n| at + n + 1 < text.len()) {
                at += newline + 1;
            }
            text.drain(..at);
            trimmed = true;
        }
        let dropped_lines = lines.saturating_sub(count_lines(text.as_bytes()));
        let truncated = cut || excess > 0 || trimmed;
        TailText { text, lines, dropped_lines, total_bytes: self.total_bytes, truncated }
    }
}

fn count_lines(bytes: &[u8]) -> u64 {
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count() as u64;
    newlines + u64::from(bytes.last().is_some_and(|&b| b != b'\n'))
}

/// The first index at or after `at` that does not continue a UTF-8 character.
fn char_start(bytes: &[u8], at: usize) -> usize {
    let continuation = |b: u8| b & 0xC0 == 0x80;
    let mut index = at;
    while index < bytes.len() && index < at + 3 && continuation(bytes[index]) {
        index += 1;
    }
    index
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn tail_of(chunks: &[&[u8]]) -> TailText {
        let mut tail = Tail::default();
        for chunk in chunks {
            tail.push(chunk);
        }
        tail.finish()
    }

    #[test]
    fn the_tail_keeps_the_last_2000_lines() {
        let input: String = (1..=2500).map(|n| format!("{n}\n")).collect();
        let (first, second) = input.as_bytes().split_at(777);
        let tail = tail_of(&[first, second]);
        assert_eq!((tail.lines, tail.dropped_lines, tail.truncated), (2500, 500, true));
        let expected: String = (501..=2500).map(|n| format!("{n}\n")).collect();
        assert_eq!(tail.text, expected);
    }

    #[test]
    fn a_short_stream_is_kept_whole() {
        let tail = tail_of(&[b"a\n", b"b"]);
        assert_eq!((tail.text.as_str(), tail.lines, tail.dropped_lines, tail.truncated), ("a\nb", 2, 0, false));
        assert_eq!(tail_of(&[]).lines, 0);
    }

    #[test]
    fn the_tail_keeps_at_most_50_kb() {
        let line = format!("{}\n", "x".repeat(99));
        let input = line.repeat(1000);
        let tail = tail_of(&[input.as_bytes()]);
        assert!(tail.text.len() <= READ_MAX_BYTES, "{}", tail.text.len());
        assert_eq!(tail.text.len(), 512 * 100);
        assert!(tail.text.starts_with('x') && tail.text.ends_with("x\n"));
        assert_eq!((tail.lines, tail.dropped_lines, tail.total_bytes), (1000, 488, 100_000));
        let bad = vec![0xffu8; 40 * 1024];
        let tail = tail_of(&[&bad]);
        assert!(tail.text.len() <= READ_MAX_BYTES && tail.truncated, "{}", tail.text.len());
    }

    #[test]
    fn the_tail_never_splits_a_utf8_character() {
        for shift in 0..3 {
            let input = format!("{}{}", "a".repeat(shift), "é€".repeat(30_000));
            let tail = tail_of(&[input.as_bytes()]);
            assert!(!tail.text.contains('\u{fffd}'), "shift {shift}");
            assert!(tail.text.len() <= READ_MAX_BYTES && tail.truncated);
            assert!(input.ends_with(&tail.text));
        }
    }
}
