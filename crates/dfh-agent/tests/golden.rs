#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The exact bytes of a request of builder version 1, pinned by their hash.
//!
//! `verify` rebuilds every logged request from the log and compares hashes. So anything that changes these
//! bytes (a reworded tool description or schema, the builder's own texts, the layout of a body) turns every
//! older log into `FAIL request_mismatch`, while every other test still passes. If this test fails, do not
//! update the constants: raise `CONTEXT_BUILDER_VERSION` and keep the old builder for the logs that name it.
//! New constants belong to a new version only.

use dfh_agent::{BuildOptions, CONTEXT_BUILDER_VERSION, Profile, build_request};
use dfh_provider::{Api, ModelConfig, body_bytes, request_body};
use dfh_session::{Entry, EntryType};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const OPENAI_V1: &str = "52b6303171b11145fc31d1738447318642269265e128221274b87199ec62816b";
const ANTHROPIC_V1: &str = "69144f23ada9bcbb044de49a2d91b6d094aabfd8ff17efccfeea0b4fba26fd46";

fn entry(seq: u64, ty: EntryType, data: Value) -> Entry {
    Entry {
        v: 1,
        seq,
        id: format!("{seq:08x}"),
        parent: seq.checked_sub(1).map(|parent| format!("{parent:08x}")),
        t: "2026-11-13T10:00:00.000Z".into(),
        mono_ms: seq,
        ty,
        data,
    }
}

/// A session in which the model read one file and the examiner asked again.
fn conversation() -> Vec<Entry> {
    let usage = json!({"input": 10, "output": 5, "cache_read": 0, "cache_write": 0, "reported": true});
    let call = json!({"type": "tool_call", "id": "call_1", "name": "read", "arguments": {"path": "note.txt"}});
    let payloads = [
        (EntryType::Session, json!({"profile": "analysis", "system_prompt": "You are a test.", "builder": 1})),
        (EntryType::Message, json!({"role": "user", "content": [{"type": "text", "text": "What does note.txt say?"}]})),
        (
            EntryType::Message,
            json!({"role": "assistant", "content": [{"type": "text", "text": "I will read it."}, call],
                   "model": "golden-model", "served": "golden-model-q8", "usage": usage, "stop": "toolUse",
                   "error": null}),
        ),
        (
            EntryType::ToolCall,
            json!({"call": "t1", "tool": "read", "arguments": {"path": "note.txt"}, "provider_id": "call_1",
                   "program": null, "network": false, "sandbox": null,
                   "limits": {"memory_mb": 4096, "pids": 256, "timeout_s": 600},
                   "policy": {"outcome": "allow", "by": "default", "reason": null}}),
        ),
        (
            EntryType::ToolResult,
            json!({"call": "t1", "exit": null, "signal": null, "timed_out": false, "duration_ms": 3,
                   "output": null, "output_capped": false, "truncated": false, "applied": null,
                   "is_error": false, "text": "hello\n", "image": null}),
        ),
        (EntryType::Message, json!({"role": "user", "content": [{"type": "text", "text": "And in one word?"}]})),
    ];
    payloads.into_iter().zip(0..).map(|((ty, data), seq)| entry(seq, ty, data)).collect()
}

fn model(api: Api) -> ModelConfig {
    ModelConfig {
        name: "golden".into(),
        api,
        base_url: "http://127.0.0.1:9/v1".into(),
        model: "golden-model".into(),
        context_window: 65536,
        max_tokens: 1024,
        images: false,
        api_key: None,
        idle_timeout_s: 30,
        proxy: None,
        sampling: serde_json::Map::new(),
    }
}

/// The SHA-256, in hex, of the bytes sent for the conversation to a model of `api`.
fn request_hash(api: Api) -> String {
    let entries = conversation();
    let branch: Vec<&Entry> = entries.iter().collect();
    let model = model(api);
    let options = BuildOptions {
        system_prompt: "You are a test.",
        profile: Profile::Analysis,
        model: &model,
        replay_thinking: true,
    };
    let body = request_body(&model, &build_request(&branch, &options));
    // The conversation is in the body: a hash of a request without it would pin the tools alone.
    let text = body.to_string();
    for part in ["What does note.txt say?", "I will read it.", "call_1", "hello\\n", "And in one word?"] {
        assert!(text.contains(part), "{part} is missing from {text}");
    }
    hex::encode(Sha256::digest(body_bytes(&body)))
}

#[test]
fn a_request_of_builder_version_1_has_the_bytes_it_always_had_in_both_formats() {
    assert_eq!(CONTEXT_BUILDER_VERSION, 1, "a new builder version needs its own pinned request beside this one");
    assert_eq!(request_hash(Api::Openai), OPENAI_V1, "Chat Completions");
    assert_eq!(request_hash(Api::Anthropic), ANTHROPIC_V1, "Anthropic Messages");
}
