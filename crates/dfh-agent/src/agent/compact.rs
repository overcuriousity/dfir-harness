//! Compaction: within a run when the context outgrows its budget, or on request.

use dfh_provider::{Block, Message, StopReason, StreamEvent, request_body};
use dfh_session::{EntryType, SealReason};
use tokio_util::sync::CancellationToken;

use super::{Active, Core, append, lock};

const ABORTED: &str = "it was aborted";
use crate::compaction::{self, CompactionEntry};
use crate::entries::Purpose;
use crate::error::{AgentError, Result};
use crate::events::Event;

/// How a compaction ended.
pub(super) enum Compacted {
    Done,
    /// The whole context is recent.
    Nothing,
    /// The summary did not arrive; why, as the end of a sentence.
    Failed(String),
}

impl Core {
    /// Asks the model for a summary of the older part of the branch and appends the `compaction` entry. The log
    /// gets the request's hash before it is sent, and no `compaction` entry unless a summary came back.
    pub(super) async fn compact(&self, cancel: &CancellationToken) -> Result<Compacted> {
        let active = self.active();
        let (session, size, window) = (self.session.clone(), self.context_size.clone(), active.config.context_window);
        let (planned, tokens_before) = tokio::task::spawn_blocking(move || {
            let session = lock(&session);
            let branch = session.branch();
            let planned = compaction::plan(&branch, window).map(|(request, cut)| (request, branch[cut].id.clone()));
            (planned, size.of(&session))
        })
        .await
        .map_err(AgentError::Task)?;
        let Some((request, first_kept)) = planned else { return Ok(Compacted::Nothing) };
        self.emit(Event::CompactionStart);
        let body = request_body(&active.config, &request);
        let summarised = self.summarise(&active, &body, cancel).await;
        let written = match summarised {
            Ok(Ok(summary)) => {
                append(&self.session, EntryType::Compaction, &CompactionEntry { summary, first_kept, tokens_before })
                    .await
                    .map(Ok)
            }
            Ok(Err(why)) => Ok(Err(why)),
            Err(error) => Err(error),
        };
        let failed = |error: String| Event::CompactionEnd {
            entry: None,
            tokens_before,
            tokens_after: tokens_before,
            error: Some(error),
        };
        match written {
            Ok(Ok(entry)) => {
                let tokens_after = self.context_tokens().await?;
                self.emit(Event::CompactionEnd { entry: Some(entry.id), tokens_before, tokens_after, error: None });
                Ok(Compacted::Done)
            }
            Ok(Err(why)) => {
                self.emit(failed(why.clone()));
                Ok(Compacted::Failed(why))
            }
            Err(error) => {
                self.emit(failed(error.to_string()));
                Err(error)
            }
        }
    }

    async fn context_tokens(&self) -> Result<u64> {
        let (session, size) = (self.session.clone(), self.context_size.clone());
        tokio::task::spawn_blocking(move || size.of(&lock(&session))).await.map_err(AgentError::Task)
    }

    /// The summary, or why there is none; `Err` when the log could not be written.
    async fn summarise(
        &self,
        active: &Active,
        body: &serde_json::Value,
        cancel: &CancellationToken,
    ) -> Result<std::result::Result<String, String>> {
        self.log_request(body, Purpose::Compaction, false).await?;
        let events = &self.events;
        let mut forward = |event: StreamEvent| {
            if let StreamEvent::Retry { attempt, delay_ms, reason } = event {
                let _ = events.send(Event::Retry { attempt, delay_ms, reason });
            }
        };
        let summary = match active.client.send(body, cancel, &mut forward).await {
            Err(error) => return Ok(Err(error.to_string())),
            Ok(Message::Assistant { stop: StopReason::Aborted, .. }) => return Ok(Err(ABORTED.to_owned())),
            Ok(Message::Assistant { content, .. }) => content
                .into_iter()
                .filter_map(|block| match block {
                    Block::Text { text } => Some(text),
                    _ => None,
                })
                .collect::<String>(),
            Ok(_) => String::new(),
        };
        let summary = summary.trim().to_owned();
        if cancel.is_cancelled() {
            return Ok(Err(ABORTED.to_owned()));
        }
        Ok(if summary.is_empty() { Err("the model returned no summary".to_owned()) } else { Ok(summary) })
    }

    /// `AgentHandle::compact`: a compaction outside a run, sealed like one when the session seals on idle.
    pub(super) async fn compact_on_request(&self, cancel: &CancellationToken) -> Result<()> {
        let compacted = match self.compact(cancel).await? {
            Compacted::Done => Ok(()),
            Compacted::Nothing => return Err(AgentError::NothingToCompact),
            Compacted::Failed(why) => Err(AgentError::Compaction(why)),
        };
        if self.seal.on_idle
            && let Err(error) = self.seal(SealReason::Idle).await
        {
            self.emit(Event::Warning { message: error.to_string() });
        }
        compacted
    }
}
