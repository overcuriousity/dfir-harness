//! Changing the model between runs.

use std::path::PathBuf;
use std::sync::Arc;

use dfh_provider::Client;
use dfh_session::EntryType;
use tokio_util::sync::CancellationToken;

use super::{Active, Core, append, lock};
use crate::entries::ModelChangeEntry;
use crate::error::{AgentError, Result};
use crate::events::Event;
use crate::facts;

impl Core {
    /// The client and identity are made first, so that a model that cannot be used leaves no entry.
    pub(super) async fn set_model(&self, name: String, cancel: &CancellationToken) -> Result<()> {
        let Some(config) = self.models.get(&name).cloned() else {
            let known = self.models.keys().map(String::as_str).collect::<Vec<_>>().join(", ");
            return Err(AgentError::NoSuchModel { name, known });
        };
        let client = Client::new(&config).map_err(AgentError::Model)?;
        // Hashing the model file and asking the server can each take long; an abort leaves both behind.
        let identity = tokio::select! {
            identity = facts::identity(&config, self.model_files.get(&name).map(PathBuf::as_path), &client) => identity?,
            () = cancel.cancelled() => return Err(AgentError::ModelChangeAborted),
        };
        let change = ModelChangeEntry {
            model: identity.clone(),
            system_prompt: self.system_prompt.clone(),
            profile: self.profile,
        };
        append(&self.session, EntryType::ModelChange, &change).await?;
        *lock(&self.active) = Arc::new(Active { config, client, identity });
        self.emit(Event::ModelChanged { model: name });
        Ok(())
    }
}
