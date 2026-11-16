//! `verify`'s rebuilder (I7): the hash of the body a `model_request` entry must have had, from the log alone (D17).
//!
//! The request at `index` was built from the branch at the time it was logged: the path from its `parent` to the
//! root. The system prompt, profile and model come from the newest `session`, `resume` or `model_change` entry on
//! that path, whether thinking was replayed from the entry itself (D24). The model's `ModelConfig` is filled from
//! the logged identity alone: `request_body` reads neither the API key, the proxy nor the idle timeout.

use std::collections::HashMap;

use dfh_provider::{ModelConfig, body_bytes, request_body};
use dfh_session::{Entry, EntryType, Hash, RequestRebuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::compaction::plan;
use crate::context::{BuildOptions, CONTEXT_BUILDER_VERSION, build_request};
use crate::entries::{ModelIdentity, ModelRequestEntry, Purpose};
use crate::policy::Profile;

/// Rebuilds the requests of context builder [`CONTEXT_BUILDER_VERSION`].
pub struct Rebuilder;

/// What a `session`, `resume` or `model_change` entry says about the requests after it. `model` is null in the
/// `session` entry of `run-tool`.
#[derive(Deserialize)]
struct Basis {
    #[serde(default)]
    model: Option<ModelIdentity>,
    #[serde(default)]
    system_prompt: Option<String>,
    #[serde(default)]
    profile: Option<Profile>,
}

impl RequestRebuilder for Rebuilder {
    fn builder_version(&self) -> u32 {
        CONTEXT_BUILDER_VERSION
    }

    /// `None` for an entry that is not a request of this builder version, a request with no model before it,
    /// and a broken parent chain (which `verify` reports by itself).
    fn rebuild(&self, entries: &[Entry], index: usize) -> Option<Hash> {
        let entry = entries.get(index).filter(|entry| entry.ty == EntryType::ModelRequest)?;
        let request = ModelRequestEntry::deserialize(&entry.data).ok()?;
        if request.builder != CONTEXT_BUILDER_VERSION {
            return None;
        }
        let branch = branch(&entries[..index], entry.parent.as_deref())?;
        let (identity, system_prompt, profile) = basis(&branch)?;
        let system_prompt = system_prompt.as_str();
        let model = ModelConfig {
            name: identity.name,
            api: identity.api,
            base_url: identity.base_url,
            model: identity.model,
            context_window: identity.context_window,
            max_tokens: identity.max_tokens,
            images: identity.images,
            api_key: None,
            idle_timeout_s: 0,
            proxy: None,
            sampling: identity.sampling,
        };
        let built = match request.purpose {
            Purpose::Turn => {
                let options =
                    BuildOptions { system_prompt, profile, model: &model, replay_thinking: request.thinking_replayed };
                build_request(&branch, &options)
            }
            // What a compaction summarises follows from the branch and the window alone.
            Purpose::Compaction => plan(&branch, model.context_window)?.0,
        };
        let body = request_body(&model, &built);
        Some(Sha256::digest(body_bytes(&body)).into())
    }
}

/// What the requests after `branch` are built with: the model of its newest `session`, `resume` or `model_change`
/// entry, and the newest system prompt and profile such an entry records. `None` when one of them is missing.
pub(crate) fn basis(branch: &[&Entry]) -> Option<(ModelIdentity, String, Profile)> {
    let bases = branch
        .iter()
        .rev()
        .filter(|entry| matches!(entry.ty, EntryType::Session | EntryType::Resume | EntryType::ModelChange))
        .map(|entry| Basis::deserialize(&entry.data))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let identity = bases.first()?.model.clone()?;
    let system_prompt = bases.iter().find_map(|basis| basis.system_prompt.clone())?;
    let profile = bases.iter().find_map(|basis| basis.profile)?;
    Some((identity, system_prompt, profile))
}

/// The entries from the root to `leaf`, root first, following `parent` within `entries`; `None` when a parent is
/// missing or does not come before its child.
fn branch<'a>(entries: &'a [Entry], leaf: Option<&str>) -> Option<Vec<&'a Entry>> {
    let positions: HashMap<&str, usize> =
        entries.iter().enumerate().map(|(position, entry)| (entry.id.as_str(), position)).collect();
    let mut path = Vec::new();
    let mut before = entries.len();
    let mut next = leaf;
    while let Some(id) = next {
        let position = *positions.get(id).filter(|&&position| position < before)?;
        path.push(&entries[position]);
        before = position;
        next = entries[position].parent.as_deref();
    }
    path.reverse();
    Some(path)
}
