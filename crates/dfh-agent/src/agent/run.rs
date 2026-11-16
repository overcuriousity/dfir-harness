//! The run loop: turns, the reply of each, and the tool calls of a reply.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dfh_provider::{
    Block, Message, ProviderError, StopReason, StreamEvent, Usage, body_bytes, is_thinking_binding_error, request_body,
};
use dfh_session::{EntryType, SealReason};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::compact::Compacted;
use super::{Active, Core, Prompt, append, lock};
use crate::compaction::{budget, needs_compaction};
use crate::context::{BuildOptions, CONTEXT_BUILDER_VERSION, Context};
use crate::entries::{ModelRequestEntry, Purpose};
use crate::error::{AgentError, Result};
use crate::events::{DeltaKind, Event, RunOutcome};
use crate::runner::{ToolCall, ToolOutcome};
use crate::tools::{parse_tool_call, tool_list};

const OUTPUT_EVENT_BYTES: usize = 8 * 1024;
const OUTPUT_EVENT_EVERY: Duration = Duration::from_millis(50);

const CUT_OFF: &str = "The reply was cut off at the output limit before this call was complete. Issue it again.";

/// A tool call of the newest assistant message.
struct Call<'a> {
    id: &'a str,
    name: &'a str,
    arguments: &'a Value,
}

impl Core {
    pub(super) async fn run(self: Arc<Core>, first: Vec<Prompt>, cancel: CancellationToken) {
        // `RunStart` reports the prompt's entry: a prompt that could not be logged has no run to start.
        let outcome = match self.say(first).await {
            Ok(prompts) => {
                self.emit(Event::RunStart);
                prompts.into_iter().for_each(|logged| self.emit(logged));
                self.turns(&cancel).await
            }
            Err(error) => Err(error),
        };
        let outcome = outcome.unwrap_or_else(|error| {
            self.emit(Event::Warning { message: error.to_string() });
            RunOutcome::Error
        });
        if self.seal.on_idle
            && let Err(error) = self.seal(SealReason::Idle).await
        {
            self.emit(Event::Warning { message: error.to_string() });
        }
        self.emit(Event::RunEnd { outcome });
    }

    /// Turns until the model answers without a tool call, or the run ends otherwise.
    async fn turns(&self, cancel: &CancellationToken) -> Result<RunOutcome> {
        // D24: once the server has refused a replayed thinking block, the run replays none.
        let mut replay = true;
        loop {
            if cancel.is_cancelled() {
                return Ok(RunOutcome::Aborted);
            }
            self.emit(Event::TurnStart);
            // An abort while the context was being compacted: no request was sent, so there is no reply to log.
            let Some(message) = self.reply(cancel, &mut replay).await? else {
                self.emit(Event::TurnEnd);
                return Ok(RunOutcome::Aborted);
            };
            let entry = append(&self.session, EntryType::Message, &message).await?;
            self.emit(Event::MessageEnd { entry: entry.id, message: message.clone() });
            let (content, stop) = match &message {
                Message::Assistant { content, stop, .. } => (content.as_slice(), *stop),
                _ => (&[][..], StopReason::Stop),
            };
            let calls: Vec<Call> = content
                .iter()
                .filter_map(|block| match block {
                    Block::ToolCall { id, name, arguments, .. } => Some(Call { id, name, arguments }),
                    _ => None,
                })
                .collect();
            // A call in a reply that failed or was aborted does not run; the context builder answers it.
            let ended = match stop {
                StopReason::Aborted => Some(RunOutcome::Aborted),
                StopReason::Error => Some(RunOutcome::Error),
                StopReason::Length => {
                    for call in &calls {
                        self.reject(call, "length", CUT_OFF.to_owned()).await?;
                    }
                    calls.is_empty().then_some(RunOutcome::Length)
                }
                StopReason::Stop | StopReason::ToolUse => {
                    self.run_calls(&calls, cancel).await?;
                    if cancel.is_cancelled() {
                        Some(RunOutcome::Aborted)
                    } else if self.told(self.take_steering()).await? || !calls.is_empty() {
                        None
                    } else {
                        // The run would end here: a follow-up continues it.
                        match self.take_follow_up() {
                            Some(next) => {
                                self.told(vec![next]).await?;
                                None
                            }
                            None => Some(RunOutcome::Done),
                        }
                    }
                }
            };
            self.emit(Event::TurnEnd);
            if let Some(outcome) = ended {
                return Ok(outcome);
            }
        }
    }

    /// Appends `prompts` and reports each; whether there was any.
    async fn told(&self, prompts: Vec<Prompt>) -> Result<bool> {
        let logged = self.say(prompts).await?;
        let any = !logged.is_empty();
        logged.into_iter().for_each(|logged| self.emit(logged));
        Ok(any)
    }

    /// Builds the request from the branch, logs its hash, sends it and returns the reply: the assistant message,
    /// or one with `stop: error` for a failure. A context that has outgrown the budget is compacted first; an
    /// overflow answer compacts once and sends again.
    /// `None`: aborted before any request of this reply was sent.
    async fn reply(&self, cancel: &CancellationToken, replay: &mut bool) -> Result<Option<Message>> {
        let active = self.active();
        let mut started = false;
        // At most one compaction per reply; `summarised`: it produced a summary.
        let mut compacted = false;
        let mut summarised = false;
        loop {
            let (tokens, mut body) = self.next_request(&active, *replay).await?;
            if !compacted && needs_compaction(tokens, &budget(active.config.context_window)) {
                compacted = true;
                match self.compact(cancel).await? {
                    Compacted::Done => summarised = true,
                    Compacted::Nothing => {}
                    Compacted::Failed(_) if cancel.is_cancelled() => return Ok(None),
                    Compacted::Failed(why) => {
                        self.emit(Event::Warning { message: AgentError::Compaction(why).to_string() });
                    }
                }
                if summarised {
                    body = self.next_request(&active, *replay).await?.1;
                }
            }
            self.log_request(&body, Purpose::Turn, *replay).await?;
            if !started {
                self.emit(Event::MessageStart { role: "assistant".into() });
                started = true;
            }
            let mut received = Received::default();
            let events = &self.events;
            let sent = active.client.send(&body, cancel, &mut |event| received.forward(event, events)).await;
            let failed = match sent {
                Ok(message) => return Ok(Some(message)),
                Err(ProviderError::Overflow(_)) if summarised => {
                    "The conversation does not fit the context window even after compaction.".to_owned()
                }
                Err(ProviderError::Overflow(text)) => {
                    let name = &active.config.name;
                    // A compaction tried before this request found nothing or failed; it would again.
                    let again = if compacted { Compacted::Nothing } else { self.compact(cancel).await? };
                    compacted = true;
                    match again {
                        Compacted::Done => {
                            summarised = true;
                            continue;
                        }
                        Compacted::Nothing => format!(
                            "The conversation does not fit the context window of model `{name}`, and there is \
                             nothing older to summarise; branch to an earlier entry or use a model with a larger \
                             window: {}",
                            text.trim()
                        ),
                        Compacted::Failed(_) if cancel.is_cancelled() => {
                            return Ok(Some(received.into_end(&active.config.model, StopReason::Aborted, None)));
                        }
                        Compacted::Failed(why) => format!(
                            "The conversation does not fit the context window of model `{name}`, and it could not \
                             be compacted: {why}"
                        ),
                    }
                }
                Err(ProviderError::Status { code, body }) if *replay && is_thinking_binding_error(code, &body) => {
                    let message = "The server refused a replayed thinking block; the request is sent again \
                                   without thinking blocks."
                        .to_owned();
                    self.emit(Event::Warning { message });
                    *replay = false;
                    continue;
                }
                Err(error) => error.to_string(),
            };
            return Ok(Some(received.into_error(&active.config.model, failed)));
        }
    }

    /// The tokens the context takes and the body of the request for it, from one reading of the branch on a
    /// blocking thread.
    async fn next_request(&self, active: &Arc<Active>, replay_thinking: bool) -> Result<(u64, Value)> {
        let (session, size, active) = (self.session.clone(), self.context_size.clone(), active.clone());
        let (system_prompt, profile) = (self.system_prompt.clone(), self.profile);
        tokio::task::spawn_blocking(move || {
            let session = lock(&session);
            let context = Context::read(&session.branch());
            let tokens = size.note(&session, context.tokens());
            drop(session);
            let options =
                BuildOptions { system_prompt: &system_prompt, profile, model: &active.config, replay_thinking };
            (tokens, request_body(&active.config, &context.into_request(&options)))
        })
        .await
        .map_err(AgentError::Task)
    }

    pub(super) async fn log_request(&self, body: &Value, purpose: Purpose, thinking_replayed: bool) -> Result<()> {
        let active = self.active();
        let request = ModelRequestEntry {
            body_sha256: hex::encode(Sha256::digest(body_bytes(body))),
            model: active.config.name.clone(),
            sampling: active.config.sampling.clone(),
            builder: CONTEXT_BUILDER_VERSION,
            purpose,
            thinking_replayed,
        };
        append(&self.session, EntryType::ModelRequest, &request).await.map(drop)
    }

    /// The tool calls of a message, one at a time, in order.
    async fn run_calls(&self, calls: &[Call<'_>], cancel: &CancellationToken) -> Result<()> {
        let mut answered: HashSet<&str> = HashSet::new();
        for call in calls {
            if cancel.is_cancelled() {
                break;
            }
            if !answered.insert(call.id) {
                let message = format!(
                    "Another call in this message already has the id `{}`, so this one did not run. Issue it again. \
                     {}",
                    call.id,
                    tool_list(self.profile)
                );
                self.reject(call, "invalid", message).await?;
                continue;
            }
            match parse_tool_call(call.name, call.arguments.clone(), self.profile) {
                Err((by, message)) => self.reject(call, by, message).await?,
                Ok(parsed) => self.execute(call, parsed, cancel).await?,
            }
        }
        Ok(())
    }

    /// Logs a call that does not run (D25); both of its events follow its entries.
    async fn reject(&self, call: &Call<'_>, by: &'static str, message: String) -> Result<()> {
        let outcome =
            self.runner.reject(call.name, call.arguments.clone(), Some(call.id.to_owned()), by, message).await?;
        self.emit(Event::ToolStart {
            call: outcome.call.clone(),
            tool: call.name.to_owned(),
            arguments: call.arguments.clone(),
            network: false,
        });
        self.tool_end(&outcome);
        Ok(())
    }

    /// Runs a call; its `ToolStart` comes from the runner's call hook once the `tool_call` entry is written, which
    /// is also when the call has its id (output only flows after that). Output is shown in events of at most
    /// `OUTPUT_EVENT_BYTES`, a smaller rest every `OUTPUT_EVENT_EVERY`: the event channel has no bound of its own.
    async fn execute(&self, call: &Call<'_>, parsed: ToolCall, cancel: &CancellationToken) -> Result<()> {
        let output = Mutex::new(OutputBuffer::default());
        let show = |text: String| self.emit(Event::ToolOutput { call: lock(&self.current_call).clone(), text });
        let outcome = {
            let mut on_output = |bytes: &[u8]| lock(&output).push(bytes).into_iter().for_each(show);
            let run = self.runner.run(parsed, Some(call.id.to_owned()), cancel, &mut on_output);
            tokio::pin!(run);
            let mut tick = tokio::time::interval(OUTPUT_EVENT_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    outcome = &mut run => break outcome?,
                    _ = tick.tick() => {
                        let waiting = lock(&output).take();
                        waiting.into_iter().for_each(show);
                    }
                }
            }
        };
        let rest = lock(&output).finish();
        if !rest.is_empty() {
            self.emit(Event::ToolOutput { call: outcome.call.clone(), text: rest });
        }
        self.tool_end(&outcome);
        if let Some((expected, applied)) = &outcome.sandbox_change {
            let message = format!(
                "The call {} ran with the sandbox {applied}, not {expected} as the startup probe found.",
                outcome.call
            );
            self.emit(Event::Warning { message });
        }
        Ok(())
    }

    fn tool_end(&self, outcome: &ToolOutcome) {
        self.emit(Event::ToolEnd {
            call: outcome.call.clone(),
            is_error: outcome.is_error,
            exit: outcome.exit,
            duration_ms: outcome.duration_ms,
            truncated: outcome.truncated,
            text: outcome.text.clone(),
        });
    }
}

/// What a reply streamed so far, so that a reply that fails keeps it in the log.
#[derive(Default)]
struct Received {
    text: String,
    thinking: String,
}

impl Received {
    fn forward(&mut self, event: StreamEvent, events: &UnboundedSender<Event>) {
        let event = match event {
            StreamEvent::Text(text) => {
                self.text.push_str(&text);
                Event::MessageDelta { kind: DeltaKind::Text, text }
            }
            StreamEvent::Thinking(text) => {
                self.thinking.push_str(&text);
                Event::MessageDelta { kind: DeltaKind::Thinking, text }
            }
            StreamEvent::Retry { attempt, delay_ms, reason } => Event::Retry { attempt, delay_ms, reason },
            StreamEvent::ToolCallStarted { .. } => return,
        };
        let _ = events.send(event);
    }

    /// The assistant message of a reply that failed with `error`.
    fn into_error(self, model: &str, error: String) -> Message {
        self.into_end(model, StopReason::Error, Some(error))
    }

    /// The assistant message of a reply that ended with `stop` and no answer from the server.
    fn into_end(self, model: &str, stop: StopReason, error: Option<String>) -> Message {
        let mut content = Vec::new();
        if !self.thinking.is_empty() {
            content.push(Block::Thinking { text: self.thinking, signature: None, redacted: None });
        }
        if !self.text.is_empty() {
            content.push(Block::Text { text: self.text });
        }
        Message::Assistant { content, model: model.to_owned(), served: None, usage: Usage::default(), stop, error }
    }
}

/// The output of a call that no event has shown yet.
#[derive(Default)]
struct OutputBuffer {
    decoder: Utf8Stream,
    text: String,
}

impl OutputBuffer {
    /// Adds `bytes` and returns every full piece, each cut between two characters.
    fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.text.push_str(&self.decoder.push(bytes));
        let mut full = Vec::new();
        while self.text.len() >= OUTPUT_EVENT_BYTES {
            let rest = self.text.split_off(self.text.floor_char_boundary(OUTPUT_EVENT_BYTES));
            full.push(std::mem::replace(&mut self.text, rest));
        }
        full
    }

    fn take(&mut self) -> Option<String> {
        (!self.text.is_empty()).then(|| std::mem::take(&mut self.text))
    }

    /// What is left at the end of the output, an incomplete character included.
    fn finish(&mut self) -> String {
        let mut text = std::mem::take(&mut self.text);
        text.push_str(&self.decoder.finish());
        text
    }
}

/// Turns output chunks into text without splitting a character that straddles two chunks.
#[derive(Default)]
struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    fn push(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let complete = self.pending.len() - incomplete_tail(&self.pending);
        let text = String::from_utf8_lossy(&self.pending[..complete]).into_owned();
        self.pending.drain(..complete);
        text
    }

    fn finish(&mut self) -> String {
        let text = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        text
    }
}

/// The length of a UTF-8 sequence at the end of `bytes` that has started but is not complete.
fn incomplete_tail(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let byte = bytes[bytes.len() - back];
        if byte & 0xC0 != 0x80 {
            let needed = match byte {
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF7 => 4,
                _ => 1,
            };
            return if needed > back { back } else { 0 };
        }
    }
    0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_character_split_across_chunks_is_shown_whole() {
        let mut stream = Utf8Stream::default();
        let bytes = "aé€😀".as_bytes();
        let mut shown = String::new();
        for byte in bytes {
            shown.push_str(&stream.push(std::slice::from_ref(byte)));
        }
        shown.push_str(&stream.finish());
        assert_eq!(shown, "aé€😀");
        assert_eq!(stream.push(b"\xff ok"), "\u{fffd} ok");
    }

    #[test]
    fn buffered_output_comes_out_in_full_pieces_and_a_rest_with_nothing_lost() {
        let mut buffer = OutputBuffer::default();
        let text = "€".repeat(OUTPUT_EVENT_BYTES);
        let (head, tail) = text.as_bytes().split_at(OUTPUT_EVENT_BYTES + 1);
        assert_eq!(buffer.push(b"ab"), Vec::<String>::new());
        let mut pieces = buffer.push(head);
        pieces.extend(buffer.push(tail));
        assert!(pieces.iter().all(|piece| piece.len() > OUTPUT_EVENT_BYTES - 4 && piece.len() <= OUTPUT_EVENT_BYTES));
        pieces.extend(buffer.take());
        assert_eq!(buffer.take(), None);
        assert_eq!(buffer.push(b"z\xe2\x82"), Vec::<String>::new());
        pieces.push(buffer.finish());
        assert_eq!(pieces.concat(), format!("ab{text}z\u{fffd}"));
    }

    #[test]
    fn a_failed_reply_keeps_what_arrived() {
        let received = Received { text: "par".into(), thinking: "hm".into() };
        let message = received.into_error("m", "broken".into());
        let Message::Assistant { content, stop, error, .. } = message else { panic!() };
        assert_eq!(
            content,
            [
                Block::Thinking { text: "hm".into(), signature: None, redacted: None },
                Block::Text { text: "par".into() }
            ]
        );
        assert_eq!((stop, error.as_deref()), (StopReason::Error, Some("broken")));
    }
}
