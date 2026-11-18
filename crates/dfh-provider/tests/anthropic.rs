//! Anthropic Messages: the request body, and the client against the scripted fake server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{
    Api, Block, Client, Message, ModelConfig, ProviderError, Request, StopReason, StreamEvent, ToolDef, Usage,
    body_bytes, request_body,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

fn config(base_url: &str) -> ModelConfig {
    ModelConfig {
        name: "m".into(),
        api: Api::Anthropic,
        base_url: base_url.into(),
        model: "m".into(),
        context_window: 200_000,
        max_tokens: 8192,
        images: true,
        api_key: None,
        idle_timeout_s: 30,
        proxy: None,
        sampling: serde_json::Map::new(),
    }
}

fn oauth_config(base_url: &str) -> ModelConfig {
    let mut model = config(base_url);
    model.api = Api::AnthropicOauth;
    model.api_key = Some("sk-ant-oat01-secret".into());
    model
}

fn oat_config(base_url: &str) -> ModelConfig {
    let mut model = config(base_url);
    model.api_key = Some("sk-ant-oat01-secret".into());
    model
}

fn read_tool() -> ToolDef {
    ToolDef {
        name: "read".into(),
        description: "Read a file.".into(),
        parameters: json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
    }
}

fn text(t: &str) -> Block {
    Block::Text { text: t.into() }
}

fn user(t: &str) -> Message {
    Message::User { content: vec![text(t)] }
}

fn request(messages: Vec<Message>, tools: Vec<ToolDef>) -> Request {
    Request { system: "S".into(), messages, tools }
}

fn assistant_by(model: &str, content: Vec<Block>) -> Message {
    Message::Assistant {
        content,
        model: model.into(),
        served: None,
        usage: Usage::default(),
        stop: StopReason::ToolUse,
        error: None,
    }
}

fn assistant(content: Vec<Block>) -> Message {
    assistant_by("m", content)
}

fn call(id: &str, arguments: Value) -> Block {
    Block::ToolCall { id: id.into(), name: "read".into(), arguments, recovered: false }
}

fn result(id: &str, content: Vec<Block>) -> Message {
    Message::ToolResult { call_id: id.into(), tool: "read".into(), content, is_error: false }
}

fn thinking(t: &str, signature: Option<&str>) -> Block {
    Block::Thinking { text: t.into(), signature: signature.map(Into::into), redacted: None }
}

fn body_of(messages: Vec<Message>) -> Value {
    request_body(&config("http://x"), &request(messages, vec![]))
}

// ---- the request body -------------------------------------------------------------------------

#[test]
fn the_request_body_has_its_pinned_form() {
    let body = request_body(&config("http://x"), &request(vec![user("q")], vec![read_tool()]));
    let expected = r#"{"max_tokens":8192,"messages":[{"content":[{"text":"q","type":"text"}],"role":"user"}],"model":"m","stream":true,"system":"S","tools":[{"description":"Read a file.","input_schema":{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"},"name":"read"}]}"#;
    assert_eq!(String::from_utf8(body_bytes(&body)).unwrap(), expected);
}

#[test]
fn oauth_requests_have_the_claude_identity_and_canonical_tool_names() {
    let model = oauth_config("https://api.anthropic.com/v1");
    let body = request_body(
        &model,
        &request(vec![user("q"), assistant(vec![call("c1", json!({"path":"a"}))])], vec![read_tool()]),
    );
    assert_eq!(
        body["system"],
        json!([
            {"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."},
            {"type":"text","text":"S"},
        ])
    );
    assert_eq!(body["tools"][0]["name"], "Read");
    assert_eq!(body["messages"][1]["content"][0]["name"], "Read");
}

#[test]
fn oauth_tool_casing_covers_write_and_edit_and_leaves_exec_unchanged() {
    let tool =
        |name: &str| ToolDef { name: name.into(), description: "tool".into(), parameters: json!({"type":"object"}) };
    let model = oauth_config("https://api.anthropic.com/v1");
    let body = request_body(&model, &request(vec![user("q")], vec![tool("write"), tool("edit"), tool("exec")]));
    let names: Vec<&str> = body["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Write", "Edit", "exec"]);
}

#[test]
fn oauth_request_shaping_does_not_depend_on_the_credential() {
    let mut without_key = oauth_config("https://api.anthropic.com/v1");
    without_key.api_key = None;
    let request = request(vec![user("q"), assistant(vec![call("c1", json!({"path":"a"}))])], vec![read_tool()]);
    let body = request_body(&without_key, &request);
    assert!(body["system"].is_array());
    assert_eq!(body["tools"][0]["name"], "Read");
    assert_eq!(body, request_body(&oauth_config("https://api.anthropic.com/v1"), &request));
}

#[test]
fn an_oat_credential_at_a_gateway_keeps_the_api_key_body_shape() {
    let model = oat_config("https://gateway.test/v1");
    let body = request_body(&model, &request(vec![user("q")], vec![read_tool()]));
    assert_eq!(body["system"], "S");
    assert_eq!(body["tools"][0]["name"], "read");
}

#[test]
fn sampling_can_override_max_tokens_but_not_messages_model_stream_system_or_tools() {
    let mut model = config("http://x");
    for (key, value) in [
        ("max_tokens", json!(5)),
        ("messages", json!([])),
        ("model", json!("evil")),
        ("stream", json!(false)),
        ("system", json!("evil")),
        ("tools", json!([1])),
    ] {
        model.sampling.insert(key.into(), value);
    }
    let body = request_body(&model, &request(vec![user("q")], vec![]));
    assert_eq!(body["max_tokens"], 5);
    assert_eq!(body["model"], "m");
    assert_eq!(body["stream"], true);
    assert_eq!(body["system"], "S");
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert!(body.get("tools").is_none());
}

#[test]
fn the_sampling_table_can_set_thinking_and_output_config() {
    let mut model = config("http://x");
    model.sampling.insert("thinking".into(), json!({"type":"adaptive"}));
    model.sampling.insert("output_config".into(), json!({"effort":"high"}));
    let body = request_body(&model, &request(vec![user("q")], vec![]));
    assert_eq!(body["thinking"], json!({"type":"adaptive"}));
    assert_eq!(body["output_config"], json!({"effort":"high"}));
}

#[test]
fn consecutive_tool_results_share_one_user_message() {
    let messages = vec![
        user("q"),
        assistant(vec![call("toolu_1", json!({})), call("toolu_2", json!({}))]),
        result("toolu_1", vec![text("one")]),
        Message::ToolResult {
            call_id: "toolu_2".into(),
            tool: "read".into(),
            content: vec![text("two")],
            is_error: true,
        },
    ];
    let body = body_of(messages);
    let sent = body["messages"].as_array().unwrap();
    assert_eq!(sent.len(), 3);
    assert_eq!(
        sent[2],
        json!({"role":"user","content":[
            {"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"one"}],"is_error":false},
            {"type":"tool_result","tool_use_id":"toolu_2","content":[{"type":"text","text":"two"}],"is_error":true}]})
    );
}

#[test]
fn a_user_message_after_tool_results_joins_their_user_message() {
    let messages = vec![
        user("q"),
        assistant(vec![call("toolu_1", json!({}))]),
        result("toolu_1", vec![text("one")]),
        user("next"),
    ];
    let body = body_of(messages);
    let sent = body["messages"].as_array().unwrap();
    assert_eq!(sent.len(), 3, "the roles alternate");
    assert_eq!(
        sent[2],
        json!({"role":"user","content":[
            {"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"one"}],"is_error":false},
            {"type":"text","text":"next"}]})
    );
}

#[test]
fn an_image_in_a_tool_result_stays_inside_the_tool_result() {
    let image = Block::Image { mime: "image/png".into(), data: "AAAA".into() };
    let body = body_of(vec![
        user("q"),
        assistant(vec![call("toolu_1", json!({}))]),
        result("toolu_1", vec![text("shot"), image]),
    ]);
    assert_eq!(
        body["messages"][2]["content"][0]["content"],
        json!([{"type":"text","text":"shot"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}])
    );
}

#[test]
fn a_user_image_is_sent_as_a_base64_source() {
    let message =
        Message::User { content: vec![text("look"), Block::Image { mime: "image/png".into(), data: "AAAA".into() }] };
    let body = body_of(vec![message]);
    assert_eq!(
        body["messages"][0]["content"],
        json!([{"type":"text","text":"look"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}])
    );
}

#[test]
fn a_tool_call_is_sent_as_a_tool_use_block_with_its_input_as_an_object() {
    let body = body_of(vec![
        user("q"),
        assistant(vec![
            text("looking"),
            call("toolu_1", json!({"path":"a"})),
            call("toolu_2", Value::String("{broken".into())),
        ]),
    ]);
    assert_eq!(
        body["messages"][1],
        json!({"role":"assistant","content":[
            {"type":"text","text":"looking"},
            {"type":"tool_use","id":"toolu_1","name":"read","input":{"path":"a"}},
            {"type":"tool_use","id":"toolu_2","name":"read","input":{}}]})
    );
}

#[test]
fn a_signed_thinking_block_of_the_same_model_is_replayed_unchanged() {
    let body = body_of(vec![user("q"), assistant(vec![thinking("hm", Some("sig")), text("answer")])]);
    assert_eq!(
        body["messages"][1]["content"],
        json!([{"type":"thinking","thinking":"hm","signature":"sig"},{"type":"text","text":"answer"}])
    );
}

#[test]
fn an_empty_thinking_text_with_a_signature_is_still_replayed() {
    let body = body_of(vec![user("q"), assistant(vec![thinking("", Some("sig")), text("answer")])]);
    assert_eq!(body["messages"][1]["content"][0], json!({"type":"thinking","thinking":"","signature":"sig"}));
}

#[test]
fn thinking_without_a_signature_or_from_another_model_is_dropped() {
    let body = body_of(vec![
        user("q"),
        assistant(vec![thinking("unsigned", None), text("a")]),
        assistant_by("other", vec![thinking("foreign", Some("sig")), text("b")]),
    ]);
    assert_eq!(body["messages"][1]["content"], json!([{"type":"text","text":"a"}]));
    assert_eq!(body["messages"][2]["content"], json!([{"type":"text","text":"b"}]));
    assert!(!body.to_string().contains("foreign"));
}

#[test]
fn a_redacted_thinking_block_of_another_model_is_dropped() {
    let redacted = |data: &str| Block::Thinking { text: String::new(), signature: None, redacted: Some(data.into()) };
    let signed_too =
        Block::Thinking { text: "t".into(), signature: Some("sig".into()), redacted: Some("opaque-signed".into()) };
    let body = body_of(vec![
        user("q"),
        assistant_by("other", vec![redacted("opaque-foreign"), signed_too, text("a")]),
        user("r"),
        assistant(vec![redacted("opaque-own"), text("b")]),
    ]);
    assert_eq!(body["messages"][1]["content"], json!([{"type":"text","text":"a"}]));
    assert_eq!(body["messages"][3]["content"][0], json!({"type":"redacted_thinking","data":"opaque-own"}));
    let sent = body.to_string();
    assert!(!sent.contains("opaque-foreign") && !sent.contains("opaque-signed") && !sent.contains("sig"), "{sent}");
}

#[test]
fn a_redacted_thinking_block_is_replayed_as_redacted_thinking() {
    let redacted = Block::Thinking { text: String::new(), signature: None, redacted: Some("opaque".into()) };
    let body = body_of(vec![user("q"), assistant(vec![redacted, text("a")])]);
    assert_eq!(body["messages"][1]["content"][0], json!({"type":"redacted_thinking","data":"opaque"}));
}

#[test]
fn an_assistant_message_with_nothing_to_send_is_left_out() {
    let body = body_of(vec![user("q"), assistant(vec![thinking("unsigned", None)]), user("r")]);
    assert_eq!(body["messages"].as_array().unwrap().len(), 2);
}

// ---- the stream, against the fake server ----------------------------------------------------

async fn run_with(
    model: ModelConfig,
    script: Vec<Reply>,
) -> (FakeServer, Result<Message, ProviderError>, Vec<StreamEvent>) {
    let server = FakeServer::start(script).await;
    let mut model = model;
    model.base_url = server.url();
    let client = Client::new(&model).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![read_tool()]));
    let mut events = Vec::new();
    let outcome = client.send(&body, &CancellationToken::new(), &mut |e| events.push(e)).await;
    (server, outcome, events)
}

async fn run_oauth(script: Vec<Reply>) -> (FakeServer, Result<Message, ProviderError>, Vec<StreamEvent>) {
    let server = FakeServer::start(script).await;
    let model = oauth_config(&server.url());
    let client = Client::new(&model).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![read_tool()]));
    let mut events = Vec::new();
    let outcome = client.send(&body, &CancellationToken::new(), &mut |e| events.push(e)).await;
    (server, outcome, events)
}

#[test]
fn client_rejects_cleartext_native_oauth_for_either_api_representation() {
    for api in [Api::Anthropic, Api::AnthropicOauth] {
        let mut model = oat_config("http://api.anthropic.com/v1");
        model.api = api;
        let Err(error) = Client::new(&model) else { panic!("cleartext native OAuth was accepted") };
        assert!(matches!(error, ProviderError::Config(_)), "{error}");
        assert!(error.to_string().contains("HTTPS"), "{error}");
        assert!(!error.to_string().contains("sk-ant-oat01-secret"), "{error}");
    }
}

#[test]
fn client_accepts_native_https_oauth_and_rejects_gateway_oauth() {
    for base_url in ["https://api.anthropic.com/v1", "https://api.anthropic.com:8443/v1"] {
        Client::new(&oauth_config(base_url)).unwrap();
    }
    for base_url in [
        "https://gateway.test/v1",
        "https://api.anthropic.com.evil.test/v1",
        "https://sub.api.anthropic.com/v1",
        "not a URL",
    ] {
        let Err(error) = Client::new(&oauth_config(base_url)) else { panic!("accepted {base_url}") };
        assert!(matches!(error, ProviderError::Config(_)), "{error}");
        assert!(error.to_string().contains("api.anthropic.com"), "{error}");
    }
}

#[tokio::test]
async fn oauth_requests_use_bearer_and_claude_identity_headers() {
    let (server, outcome, _) = run_oauth(vec![Reply::Text("ok".into())]).await;
    outcome.unwrap();
    let raw = server.raw_requests();
    assert_eq!(raw[0].header("authorization"), Some("Bearer sk-ant-oat01-secret"));
    assert!(raw[0].header("x-api-key").is_none());
    assert_eq!(raw[0].header("anthropic-version"), Some("2026-10-21"));
    assert_eq!(raw[0].header("anthropic-beta"), Some("claude-code-20250219,oauth-2025-04-20"));
    assert_eq!(raw[0].header("user-agent"), Some("claude-cli/2.1.322"));
    assert_eq!(raw[0].header("x-app"), Some("cli"));
    assert_eq!(server.requests()[0]["system"][0]["text"], "You are Claude Code, Anthropic's official CLI for Claude.");
}

#[tokio::test]
async fn oauth_streams_normalize_canonical_lowercase_and_exec_tool_names() {
    for (wire, internal) in [
        ("Read", "read"),
        ("read", "read"),
        ("Write", "write"),
        ("write", "write"),
        ("Edit", "edit"),
        ("edit", "edit"),
        ("exec", "exec"),
    ] {
        let mut stream = vec![
            start(json!({"input_tokens":1})),
            block_start(0, json!({"type":"tool_use","id":"toolu_1","name":wire,"input":{}})),
            block_delta(0, json!({"type":"input_json_delta","partial_json":"{\"path\":\"a.txt\"}"})),
            block_stop(0),
        ];
        stream.extend(end("tool_use", 3));
        let (_, outcome, events) = run_oauth(vec![sse(&stream)]).await;
        let message = outcome.unwrap();
        let stored = Block::ToolCall {
            id: "toolu_1".into(),
            name: internal.into(),
            arguments: json!({"path":"a.txt"}),
            recovered: false,
        };
        assert_eq!(parts(&message).0, [stored], "wire name {wire}");
        assert_eq!(events, [StreamEvent::ToolCallStarted { name: internal.into() }], "wire name {wire}");
    }
}

#[tokio::test]
async fn an_oat_credential_at_a_gateway_keeps_x_api_key_and_no_claude_headers() {
    let model = oat_config("http://unused");
    let (server, outcome, _) = run_with(model, vec![Reply::Text("ok".into())]).await;
    outcome.unwrap();
    let raw = server.raw_requests();
    assert_eq!(raw[0].header("x-api-key"), Some("sk-ant-oat01-secret"));
    assert!(raw[0].header("authorization").is_none());
    assert!(raw[0].header("anthropic-beta").is_none());
    assert!(raw[0].header("x-app").is_none());
    assert_eq!(server.requests()[0]["system"], "S");
}

#[tokio::test]
async fn server_info_uses_oauth_bearer_and_claude_identity_headers() {
    let server = FakeServer::start(vec![]).await;
    let mut model = oauth_config(&server.url());
    model.model = "fake".into();
    let client = Client::new(&model).unwrap();
    assert_eq!(client.server_info().await, Some(json!({"id":"fake"})));
    let raw = server.raw_requests();
    assert_eq!(raw[0].method, "GET");
    assert_eq!(raw[0].header("authorization"), Some("Bearer sk-ant-oat01-secret"));
    assert!(raw[0].header("x-api-key").is_none());
    assert_eq!(raw[0].header("anthropic-beta"), Some("claude-code-20250219,oauth-2025-04-20"));
    assert_eq!(raw[0].header("user-agent"), Some("claude-cli/2.1.322"));
    assert_eq!(raw[0].header("x-app"), Some("cli"));
}

async fn run(script: Vec<Reply>) -> (FakeServer, Result<Message, ProviderError>, Vec<StreamEvent>) {
    run_with(config("http://unused"), script).await
}

fn sse(events: &[Value]) -> Reply {
    Reply::Sse(events.iter().map(Value::to_string).collect())
}

fn start(usage: Value) -> Value {
    json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"usage":usage}})
}

fn block_start(index: u64, block: Value) -> Value {
    json!({"type":"content_block_start","index":index,"content_block":block})
}

fn block_delta(index: u64, delta: Value) -> Value {
    json!({"type":"content_block_delta","index":index,"delta":delta})
}

fn block_stop(index: u64) -> Value {
    json!({"type":"content_block_stop","index":index})
}

fn end(stop_reason: &str, output: u64) -> [Value; 2] {
    [
        json!({"type":"message_delta","delta":{"stop_reason":stop_reason,"stop_sequence":null},"usage":{"output_tokens":output}}),
        json!({"type":"message_stop"}),
    ]
}

fn parts(message: &Message) -> (&[Block], &Usage, StopReason, Option<&str>) {
    match message {
        Message::Assistant { content, usage, stop, error, .. } => (content, usage, *stop, error.as_deref()),
        other => panic!("not an assistant message: {other:?}"),
    }
}

#[tokio::test]
async fn a_text_reply_becomes_an_assistant_message() {
    let (server, outcome, events) = run(vec![Reply::Text("Hello world".into())]).await;
    let message = outcome.unwrap();
    let (content, usage, stop, error) = parts(&message);
    assert_eq!(content, [text("Hello world")]);
    assert_eq!((stop, error), (StopReason::Stop, None));
    assert_eq!(*usage, Usage { input: 100, output: 20, cache_read: 0, cache_write: 0, reported: true });
    let streamed: String = events
        .iter()
        .map(|e| match e {
            StreamEvent::Text(t) => t.as_str(),
            other => panic!("unexpected event {other:?}"),
        })
        .collect();
    assert_eq!(streamed, "Hello world");
    let raw = server.raw_requests();
    assert_eq!((raw[0].method.as_str(), raw[0].path.as_str()), ("POST", "/messages"));
    assert_eq!(raw[0].body, body_bytes(&server.requests()[0]), "the bytes sent are body_bytes of the body");
}

#[tokio::test]
async fn a_tool_use_block_is_assembled_from_input_json_deltas() {
    let calls = vec![
        ("read".to_string(), r#"{"path":"a.txt"}"#.to_string()),
        ("read".to_string(), r#"{"path":"b"}"#.to_string()),
    ];
    let (_, outcome, events) = run(vec![Reply::ToolCalls(calls)]).await;
    let message = outcome.unwrap();
    let (content, _, stop, _) = parts(&message);
    assert_eq!(stop, StopReason::ToolUse);
    assert_eq!(content, [call("toolu_1", json!({"path":"a.txt"})), call("toolu_2", json!({"path":"b"}))]);
    assert_eq!(
        events,
        [StreamEvent::ToolCallStarted { name: "read".into() }, StreamEvent::ToolCallStarted { name: "read".into() }]
    );
}

#[tokio::test]
async fn a_tool_use_with_no_input_deltas_has_empty_arguments_and_broken_json_is_repaired() {
    let mut events = vec![start(json!({"input_tokens":1}))];
    events.extend([
        block_start(0, json!({"type":"tool_use","id":"t0","name":"read","input":{}})),
        block_stop(0),
        block_start(1, json!({"type":"tool_use","id":"t1","name":"read","input":{}})),
        block_delta(1, json!({"type":"input_json_delta","partial_json":"{\"path\": \"a\nb\"}"})),
        block_stop(1),
    ]);
    events.extend(end("tool_use", 3));
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [call("t0", json!({})), call("t1", json!({"path":"a\nb"}))]);
}

#[tokio::test]
async fn thinking_and_signature_deltas_fill_a_thinking_block() {
    let mut events = vec![start(json!({"input_tokens":10})), block_start(0, json!({"type":"thinking","thinking":""}))];
    events.extend([
        block_delta(0, json!({"type":"thinking_delta","thinking":"hm"})),
        block_delta(0, json!({"type":"thinking_delta","thinking":"m"})),
        block_delta(0, json!({"type":"signature_delta","signature":"si"})),
        block_delta(0, json!({"type":"signature_delta","signature":"g"})),
        block_stop(0),
        block_start(1, json!({"type":"text","text":""})),
        block_delta(1, json!({"type":"text_delta","text":"done"})),
        block_stop(1),
    ]);
    events.extend(end("end_turn", 4));
    let (_, outcome, events) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [thinking("hmm", Some("sig")), text("done")]);
    assert_eq!(
        events,
        [StreamEvent::Thinking("hm".into()), StreamEvent::Thinking("m".into()), StreamEvent::Text("done".into())]
    );
}

#[tokio::test]
async fn an_omitted_thinking_block_with_only_a_signature_is_stored_as_it_came() {
    let mut events = vec![start(json!({"input_tokens":10})), block_start(0, json!({"type":"thinking","thinking":""}))];
    events.extend([
        block_delta(0, json!({"type":"signature_delta","signature":"sig"})),
        block_stop(0),
        block_start(1, json!({"type":"thinking","thinking":""})),
        block_delta(1, json!({"type":"signature_delta","signature":""})),
        block_stop(1),
        block_start(2, json!({"type":"redacted_thinking","data":"opaque"})),
        block_stop(2),
        block_start(3, json!({"type":"fallback","whatever":1})),
        block_delta(3, json!({"type":"text_delta","text":"ignored"})),
        block_stop(3),
    ]);
    events.extend(end("end_turn", 4));
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!(
        parts(&message).0,
        [
            thinking("", Some("sig")),
            thinking("", Some("")),
            Block::Thinking { text: String::new(), signature: None, redacted: Some("opaque".into()) },
        ]
    );
}

#[tokio::test]
async fn cache_tokens_are_reported() {
    let mut events = vec![
        start(
            json!({"input_tokens":7,"cache_read_input_tokens":50,"cache_creation_input_tokens":30,"output_tokens":1}),
        ),
        json!({"type":"ping"}),
    ];
    events.extend(end("end_turn", 9));
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!(*parts(&message).1, Usage { input: 7, output: 9, cache_read: 50, cache_write: 30, reported: true });
}

#[tokio::test]
async fn max_tokens_is_stop_length_and_refusal_is_an_error_with_its_category() {
    let mut events = vec![
        start(json!({"input_tokens":1})),
        block_start(0, json!({"type":"text","text":""})),
        block_delta(0, json!({"type":"text_delta","text":"cut"})),
    ];
    events.extend(end("max_tokens", 2));
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!(
        (parts(&message).0, parts(&message).2, parts(&message).3),
        ([text("cut")].as_slice(), StopReason::Length, None)
    );

    let refusal = |details: Value| {
        sse(&[
            start(json!({"input_tokens":1})),
            json!({"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":details},"usage":{"output_tokens":0}}),
            json!({"type":"message_stop"}),
        ])
    };
    let cases = [
        (json!({"type":"refusal","category":"cyber"}), "The model declined the request (cyber)."),
        (json!({"type":"refusal","category":null}), "The model declined the request."),
        (Value::Null, "The model declined the request."),
    ];
    for (details, expected) in cases {
        let (_, outcome, _) = run(vec![refusal(details)]).await;
        let message = outcome.unwrap();
        let (content, _, stop, error) = parts(&message);
        assert_eq!((stop, error), (StopReason::Error, Some(expected)));
        assert!(content.is_empty());
    }
}

#[tokio::test]
async fn an_unknown_stop_reason_is_an_error_naming_it() {
    let mut events = vec![start(json!({"input_tokens":1}))];
    events.extend(end("pause_turn", 1));
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    let (_, _, stop, error) = parts(&message);
    assert_eq!(stop, StopReason::Error);
    assert!(error.unwrap().contains("pause_turn"));
}

#[tokio::test(start_paused = true)]
async fn an_error_event_ends_the_stream_as_a_status_error() {
    // A 529 is retried: the script answers all three attempts. No idle timer under paused time.
    let error = json!({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}});
    let mut model = config("http://unused");
    model.idle_timeout_s = 0;
    let (server, outcome, _) = run_with(model, vec![sse(&[start(json!({"input_tokens":1})), error]); 3]).await;
    assert_eq!(server.requests().len(), 3);
    match outcome {
        Err(ProviderError::Status { code, body }) => {
            assert_eq!(code, 529);
            assert!(body.contains("Overloaded"), "{body}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_required_headers_are_sent() {
    const KEY: &str = "sk-ant-secret-0123456789";
    let mut model = config("http://unused");
    model.api_key = Some(KEY.into());
    let (server, outcome, _) = run_with(model.clone(), vec![Reply::Text("a".into())]).await;
    outcome.unwrap();
    let raw = server.raw_requests();
    assert_eq!(raw[0].header("x-api-key"), Some(KEY));
    assert_eq!(raw[0].header("anthropic-version"), Some("2026-10-21"));
    assert_eq!(raw[0].header("content-type"), Some("application/json"));
    assert!(raw[0].header("authorization").is_none());
    assert!(raw[0].header("anthropic-beta").is_none());
}

#[tokio::test]
async fn server_info_asks_models_with_the_key_and_version() {
    const KEY: &str = "sk-ant-secret-0123456789";
    let server = FakeServer::start(vec![]).await;
    let mut model = config(&server.url());
    model.api_key = Some(KEY.into());
    model.model = "fake".into();
    let client = Client::new(&model).unwrap();
    assert_eq!(client.server_info().await, Some(json!({"id":"fake"})));
    let raw = server.raw_requests();
    assert_eq!((raw[0].method.as_str(), raw[0].path.as_str()), ("GET", "/models"));
    assert_eq!(raw[0].header("x-api-key"), Some(KEY));
    assert_eq!(raw[0].header("anthropic-version"), Some("2026-10-21"));
    assert!(raw[0].header("authorization").is_none());
}

#[tokio::test]
async fn a_stream_that_ends_before_message_stop_is_a_protocol_error() {
    let events = [
        start(json!({"input_tokens":1})),
        block_start(0, json!({"type":"tool_use","id":"t","name":"read","input":{}})),
        block_delta(0, json!({"type":"input_json_delta","partial_json":"{\"pa"})),
    ];
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    assert!(matches!(outcome, Err(ProviderError::Protocol(_))), "{outcome:?}");
}

#[tokio::test]
async fn data_that_is_not_json_is_a_protocol_error() {
    let (_, outcome, _) = run(vec![Reply::Sse(vec!["<html>".into()])]).await;
    assert!(matches!(outcome, Err(ProviderError::Protocol(_))), "{outcome:?}");
}

#[tokio::test]
async fn a_cancelled_send_returns_what_it_has_as_aborted_without_the_tool_call() {
    let server = FakeServer::start(vec![Reply::Slow(
        vec!["a".into(), "b".into(), "c".into()],
        std::time::Duration::from_secs(5),
    )])
    .await;
    let client = Client::new(&config(&server.url())).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        trigger.cancel();
    });
    let message = client.send(&body, &cancel, &mut |_| {}).await.unwrap();
    assert_eq!(parts(&message).2, StopReason::Aborted);
}

#[tokio::test]
async fn a_missing_stop_reason_with_a_tool_call_is_tool_use() {
    let events = [
        start(json!({"input_tokens":1})),
        block_start(0, json!({"type":"tool_use","id":"t1","name":"read","input":{}})),
        block_stop(0),
        json!({"type":"message_stop"}),
    ];
    let (_, outcome, _) = run(vec![sse(&events)]).await;
    let message = outcome.unwrap();
    assert_eq!((parts(&message).0, parts(&message).2), ([call("t1", json!({}))].as_slice(), StopReason::ToolUse));
}

#[tokio::test]
async fn on_abort_a_thinking_block_is_kept_only_when_its_block_was_closed() {
    let events = [
        start(json!({"input_tokens":1})),
        block_start(0, json!({"type":"thinking","thinking":""})),
        block_delta(0, json!({"type":"thinking_delta","thinking":"first"})),
        block_delta(0, json!({"type":"signature_delta","signature":"sig"})),
        block_stop(0),
        block_start(1, json!({"type":"thinking","thinking":""})),
        block_delta(1, json!({"type":"thinking_delta","thinking":"second"})),
        block_delta(1, json!({"type":"signature_delta","signature":"half"})),
    ];
    let server = FakeServer::start(vec![sse(&events)]).await;
    let client = Client::new(&config(&server.url())).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let mut on_event = |event: StreamEvent| {
        if event == StreamEvent::Thinking("second".into()) {
            trigger.cancel();
        }
    };
    let message = client.send(&body, &cancel, &mut on_event).await.unwrap();
    assert_eq!(
        (parts(&message).0, parts(&message).2),
        ([thinking("first", Some("sig"))].as_slice(), StopReason::Aborted)
    );
}

#[test]
fn an_empty_signature_is_not_replayed() {
    let body = body_of(vec![user("q"), assistant(vec![thinking("t", Some("")), text("a")]), user("r")]);
    assert_eq!(body["messages"][1]["content"], json!([{"type":"text","text":"a"}]));
}

#[test]
fn tool_call_arguments_that_are_not_an_object_are_replayed_as_an_empty_object() {
    for arguments in [json!([1, 2]), json!("[1]"), json!("broken"), json!(7), Value::Null] {
        let body =
            body_of(vec![user("q"), assistant(vec![call("c1", arguments.clone())]), result("c1", vec![text("ok")])]);
        assert_eq!(body["messages"][1]["content"][0]["input"], json!({}), "{arguments}");
    }
}
