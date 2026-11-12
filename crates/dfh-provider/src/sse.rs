//! Server-sent events, read from raw bytes.

/// One dispatched event: its `event:` name, if any, and its `data:` lines joined by newlines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// An incremental parser: feed it the chunks as they arrive, in any split, and it returns the events
/// completed so far. Lines end in LF, CRLF or CR; an event is dispatched by an empty line and only when
/// it has data; comments and the `id` and `retry` fields are ignored; an event cut off by the end of the
/// stream is never dispatched.
#[derive(Debug, Default)]
pub(crate) struct SseParser {
    buffer: Vec<u8>,
    event: Option<String>,
    data: Option<String>,
}

impl SseParser {
    pub fn new() -> SseParser {
        SseParser::default()
    }

    /// Adds `bytes` and returns the events they completed.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.buffer.extend_from_slice(bytes);
        let mut events = Vec::new();
        let mut start = 0;
        loop {
            let rest = &self.buffer[start..];
            let Some(end) = rest.iter().position(|b| *b == b'\n' || *b == b'\r') else { break };
            let mut next = end + 1;
            if rest[end] == b'\r' {
                match rest.get(end + 1) {
                    // A CR at the very end may be the first half of a CRLF: wait for the next chunk.
                    None => break,
                    Some(b'\n') => next += 1,
                    Some(_) => {}
                }
            }
            let line = String::from_utf8_lossy(&rest[..end]).into_owned();
            start += next;
            if let Some(event) = self.line(&line) {
                events.push(event);
            }
        }
        self.buffer.drain(..start);
        events
    }

    fn line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            let event = self.event.take();
            return self.data.take().map(|data| SseEvent { event, data });
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.event = Some(value.to_string()),
            "data" => match &mut self.data {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.data = Some(value.to_string()),
            },
            _ => {}
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn event(name: Option<&str>, data: &str) -> SseEvent {
        SseEvent { event: name.map(String::from), data: data.to_string() }
    }

    #[test]
    fn events_are_dispatched_by_an_empty_line() {
        let mut parser = SseParser::new();
        assert_eq!(parser.push(b"data: one\n\ndata: two\n\n"), vec![event(None, "one"), event(None, "two")]);
        assert!(parser.push(b"data: three\n").is_empty());
        assert_eq!(parser.push(b"\n"), vec![event(None, "three")]);
    }

    #[test]
    fn a_split_in_the_middle_of_a_line_or_a_character_changes_nothing() {
        let text = "event: message_start\ndata: {\"a\":\"ä€\"}\n\n";
        let whole = SseParser::new().push(text.as_bytes());
        assert_eq!(whole, vec![event(Some("message_start"), "{\"a\":\"ä€\"}")]);
        for size in 1..text.len() {
            let mut parser = SseParser::new();
            let mut got = Vec::new();
            for chunk in text.as_bytes().chunks(size) {
                got.extend(parser.push(chunk));
            }
            assert_eq!(got, whole, "chunks of {size} bytes");
        }
    }

    #[test]
    fn crlf_and_cr_line_ends_work_and_a_trailing_cr_waits_for_its_lf() {
        let mut parser = SseParser::new();
        assert_eq!(parser.push(b"data: a\r\n\r\ndata: b\r\rdata: c"), vec![event(None, "a"), event(None, "b")]);
        let mut parser = SseParser::new();
        assert!(parser.push(b"data: c\r").is_empty());
        assert_eq!(parser.push(b"\n\r\n"), vec![event(None, "c")]);
    }

    #[test]
    fn several_data_lines_are_joined_comments_and_other_fields_are_ignored() {
        let mut parser = SseParser::new();
        let got = parser.push(b": ping\nid: 7\nretry: 5\ndata: a\ndata:b\ndata\n\n");
        assert_eq!(got, vec![event(None, "a\nb\n")]);
    }

    #[test]
    fn an_empty_line_without_data_dispatches_nothing_and_clears_the_event_name() {
        let mut parser = SseParser::new();
        assert!(parser.push(b"event: x\n\n").is_empty());
        assert_eq!(parser.push(b"data: y\n\n"), vec![event(None, "y")]);
    }

    #[test]
    fn an_event_cut_off_by_the_end_of_the_stream_is_not_dispatched() {
        let mut parser = SseParser::new();
        assert!(parser.push(b"data: half").is_empty());
    }
}
