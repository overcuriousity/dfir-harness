//! What the agent does with its session outside a run: seals, close, state, tree, branch, labels.

use dfh_provider::Message;
use dfh_session::{EntryType, SealOutcome, SealReason};

use super::{Core, State, append, lock, seal};
use crate::context::context_tokens;
use crate::entries::ModelChangeEntry;
use crate::error::{AgentError, Result};
use crate::events::Event;
use crate::inputs;
use crate::rebuild::basis;
use crate::tree::{LabelEntry, TreeNode, tree};

impl Core {
    /// Seals and reports it.
    pub(super) async fn seal(&self, reason: SealReason) -> Result<Option<SealOutcome>> {
        let _one = self.sealing.lock().await;
        let outcome = seal(&self.dir, reason, &self.seal).await?;
        if let Some(outcome) = &outcome {
            *lock(&self.last_seal) = Some((outcome.tree_size, outcome.signed));
            self.emit(Event::Sealed {
                tree_size: outcome.tree_size,
                signed: outcome.signed,
                file: outcome.file.display().to_string(),
            });
            if let Some(warning) = &outcome.warning {
                self.emit(Event::Warning { message: warning.clone() });
            }
        }
        Ok(outcome)
    }

    /// Appends `close` and seals over it (spec 8.3: on close in either seal mode). A failed append still gets a
    /// seal over what is there; the first error is returned.
    pub(super) async fn close(&self) -> Result<()> {
        // A failed `inputs` entry does not keep `close` from being written; its error is reported with the rest.
        let hashed = if self.hash_inputs {
            let warn = |message: String| self.emit(Event::Warning { message });
            inputs::at_close(&self.runner, &self.session, self.inputs_start.as_deref(), &warn).await
        } else {
            Ok(())
        };
        let closed = append(&self.session, EntryType::Close, &serde_json::json!({})).await;
        let sealed = self.seal(SealReason::Close).await;
        hashed.and(closed).and(sealed).map(drop)
    }

    /// Reads the session; called on a blocking thread, since an append may hold the lock while it syncs.
    pub(super) fn state(&self, busy: bool) -> State {
        let active = self.active();
        let (steering, follow_ups) = self.queued();
        let session = lock(&self.session);
        let (sealed_size, seal_signed) = match *lock(&self.last_seal) {
            Some((size, signed)) => (size, Some(signed)),
            None => (0, None),
        };
        State {
            session_id: self.session_id.clone(),
            session_dir: self.dir.clone(),
            model: active.config.name.clone(),
            busy,
            context_tokens: context_tokens(&session.branch()),
            context_window: active.config.context_window,
            sandbox: self.runner.expected().summary(),
            layers: self.runner.expected().clone(),
            network: self.network,
            profile: self.profile,
            steering,
            follow_ups,
            sealed_size,
            tree_size: session.head().size,
            seal_signed,
        }
    }

    pub(super) fn tree(&self) -> Vec<TreeNode> {
        let session = lock(&self.session);
        tree(session.entries(), &session.branch())
    }

    /// Moves the leaf. The requests that follow are built with this process's model, prompt and profile; where
    /// the new branch's own record says otherwise (it lies before a model change or a resume), a `model_change`
    /// entry records them there, so that `verify` rebuilds those requests.
    pub(super) async fn branch(&self, entry: String) -> Result<()> {
        let session = self.session.clone();
        let active = self.active();
        let in_use = (active.identity.clone(), self.system_prompt.clone(), self.profile);
        tokio::task::spawn_blocking(move || {
            let mut session = lock(&session);
            match session.set_leaf(&entry) {
                Ok(()) => {}
                Err(dfh_session::SessionError::NotFound(_)) => return Err(AgentError::UnknownEntry(entry)),
                Err(other) => return Err(other.into()),
            }
            if basis(&session.branch()).as_ref() != Some(&in_use) {
                let (model, system_prompt, profile) = in_use;
                let change = serde_json::to_value(ModelChangeEntry { model, system_prompt, profile })?;
                session.append(EntryType::ModelChange, change)?;
            }
            Ok(())
        })
        .await
        .map_err(AgentError::LogTask)?
    }

    pub(super) async fn label(&self, target: String, label: Option<String>) -> Result<()> {
        let session = self.session.clone();
        let data = serde_json::to_value(LabelEntry { target: target.clone(), label })?;
        tokio::task::spawn_blocking(move || {
            let mut session = lock(&session);
            if !session.entries().iter().any(|entry| entry.id == target) {
                return Err(AgentError::UnknownEntry(target));
            }
            session.append(EntryType::Label, data)?;
            Ok(())
        })
        .await
        .map_err(AgentError::LogTask)?
    }

    pub(super) fn messages(&self) -> Vec<(String, Message)> {
        let session = lock(&self.session);
        session
            .branch()
            .into_iter()
            .filter(|entry| entry.ty == EntryType::Message)
            .filter_map(|entry| match serde_json::from_value(entry.data.clone()) {
                Ok(message) => Some((entry.id.clone(), message)),
                Err(error) => {
                    tracing::warn!(entry = %entry.id, %error, "a message entry does not parse and is left out");
                    None
                }
            })
            .collect()
    }

    pub(super) fn replay(&self) -> Vec<Event> {
        let session = lock(&self.session);
        let branch = session.branch();
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        branch
            .iter()
            .enumerate()
            .filter_map(|(at, entry)| {
                let data = &entry.data;
                match entry.ty {
                    EntryType::Message => serde_json::from_value(data.clone())
                        .ok()
                        .map(|message| Event::MessageEnd { entry: entry.id.clone(), message }),
                    EntryType::ToolCall => Some(Event::ToolStart {
                        call: text(&data["call"])?,
                        tool: text(&data["tool"])?,
                        arguments: data["arguments"].clone(),
                        network: data["network"].as_bool()?,
                    }),
                    EntryType::ToolResult => Some(Event::ToolEnd {
                        call: text(&data["call"])?,
                        is_error: data["is_error"].as_bool()?,
                        exit: data["exit"].as_i64().and_then(|exit| i32::try_from(exit).ok()),
                        duration_ms: data["duration_ms"].as_u64()?,
                        truncated: data["truncated"].as_bool()?,
                        text: text(&data["text"])?,
                    }),
                    EntryType::Compaction => Some(Event::CompactionEnd {
                        entry: Some(entry.id.clone()),
                        tokens_before: data["tokens_before"].as_u64()?,
                        tokens_after: context_tokens(&branch[..=at]),
                        error: None,
                    }),
                    _ => None,
                }
            })
            .collect()
    }
}
