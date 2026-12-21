//! Chat Completions: the request body, and the client against the scripted fake server.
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
        api: Api::Openai,
        base_url: base_url.into(),
        model: "m".into(),
        context_window: 32768,
        max_tokens: 8192,
        images: true,
        api_key: None,
        idle_timeout_s: 30,
        proxy: None,
        sampling: serde_json::Map::new(),
    }
}

fn read_tool() -> ToolDef {
    ToolDef {
        name: "read".into(),
        description: "Read a file.".into(),
        parameters: json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
    }
}

fn user(text: &str) -> Message {
    Message::User { content: vec![Block::Text { text: text.into() }] }
}

fn request(messages: Vec<Message>, tools: Vec<ToolDef>) -> Request {
    Request { system: "S".into(), messages, tools }
}

fn assistant(content: Vec<Block>) -> Message {
    Message::Assistant {
        content,
        model: "m".into(),
        served: None,
        usage: Usage::default(),
        stop: StopReason::ToolUse,
        error: None,
    }
}

fn call(id: &str, arguments: Value) -> Block {
    Block::ToolCall { id: id.into(), name: "read".into(), arguments, recovered: false }
}

fn result(id: &str, content: Vec<Block>) -> Message {
    Message::ToolResult { call_id: id.into(), tool: "read".into(), content, is_error: false }
}

fn text(t: &str) -> Block {
    Block::Text { text: t.into() }
}

// ---- the request body -------------------------------------------------------------------------

#[test]
fn the_request_body_has_its_pinned_form() {
    let mut model = config("http://x");
    model.sampling.insert("temperature".into(), json!(0.2));
    model.sampling.insert("seed".into(), json!(7));
    let body = request_body(&model, &request(vec![user("q")], vec![read_tool()]));
    let expected = r#"{"max_tokens":8192,"messages":[{"content":"S","role":"system"},{"content":"q","role":"user"}],"model":"m","seed":7,"stream":true,"stream_options":{"include_usage":true},"temperature":0.2,"tools":[{"function":{"description":"Read a file.","name":"read","parameters":{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}},"type":"function"}]}"#;
    assert_eq!(String::from_utf8(body_bytes(&body)).unwrap(), expected);
}

#[test]
fn sampling_can_override_max_tokens_but_not_messages_model_stream_or_tools() {
    let mut model = config("http://x");
    for (key, value) in [
        ("max_tokens", json!(5)),
        ("messages", json!([])),
        ("model", json!("evil")),
        ("stream", json!(false)),
        ("tools", json!([1])),
    ] {
        model.sampling.insert(key.into(), value);
    }
    let body = request_body(&model, &request(vec![user("q")], vec![]));
    assert_eq!(body["max_tokens"], 5);
    assert_eq!(body["model"], "m");
    assert_eq!(body["stream"], true);
    assert_eq!(body["messages"].as_array().unwrap().len(), 2);
    assert!(body.get("tools").is_none());
}

#[test]
fn without_tools_the_tools_key_is_absent() {
    let body = request_body(&config("http://x"), &request(vec![user("q")], vec![]));
    assert!(body.get("tools").is_none());
}

#[test]
fn an_assistant_tool_call_is_sent_with_its_arguments_as_a_json_string() {
    let messages = vec![
        user("q"),
        assistant(vec![text("looking"), call("c1", json!({"path": "a"})), call("c2", Value::String("{broken".into()))]),
        result("c1", vec![text("ok")]),
    ];
    let body = request_body(&config("http://x"), &request(messages, vec![]));
    assert_eq!(
        body["messages"][2],
        json!({"role":"assistant","content":"looking","tool_calls":[
            {"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a\"}"}},
            {"id":"c2","type":"function","function":{"name":"read","arguments":"{broken"}}]})
    );
    assert_eq!(body["messages"][3], json!({"role":"tool","tool_call_id":"c1","content":"ok"}));
}

#[test]
fn an_assistant_message_with_only_tool_calls_has_null_content_and_an_empty_one_is_left_out() {
    let messages = vec![user("q"), assistant(vec![call("c1", json!({}))]), assistant(vec![]), user("r")];
    let body = request_body(&config("http://x"), &request(messages, vec![]));
    let sent = body["messages"].as_array().unwrap();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[2]["content"], Value::Null);
    assert_eq!(sent[3]["content"], "r");
}

#[test]
fn thinking_blocks_are_not_sent_back() {
    let thinking = Block::Thinking { text: "secret thoughts".into(), signature: Some("sig".into()), redacted: None };
    let messages = vec![user("q"), assistant(vec![thinking, text("answer")])];
    let body = request_body(&config("http://x"), &request(messages, vec![]));
    assert_eq!(body["messages"][2], json!({"role":"assistant","content":"answer"}));
    assert!(!body.to_string().contains("secret thoughts"));
}

#[test]
fn a_user_image_is_sent_as_a_data_url_part() {
    let message =
        Message::User { content: vec![text("look"), Block::Image { mime: "image/png".into(), data: "AAAA".into() }] };
    let body = request_body(&config("http://x"), &request(vec![message], vec![]));
    assert_eq!(
        body["messages"][1]["content"],
        json!([{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}])
    );
}

#[test]
fn an_image_in_a_tool_result_follows_the_tool_messages_as_a_user_message() {
    let image = Block::Image { mime: "image/png".into(), data: "AAAA".into() };
    let messages = vec![
        user("q"),
        assistant(vec![call("c1", json!({})), call("c2", json!({}))]),
        result("c1", vec![text("shot"), image]),
        result("c2", vec![text("plain")]),
        user("next"),
    ];
    let body = request_body(&config("http://x"), &request(messages, vec![]));
    assert_eq!(
        body["messages"].as_array().unwrap()[3..],
        [
            json!({"role":"tool","tool_call_id":"c1","content":"shot"}),
            json!({"role":"tool","tool_call_id":"c2","content":"plain"}),
            json!({"role":"user","content":[
                {"type":"text","text":"Image returned by call c1:"},
                {"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}),
            json!({"role":"user","content":"next"}),
        ]
    );
}

#[test]
fn a_tool_result_without_text_gets_a_placeholder() {
    let image = Block::Image { mime: "image/png".into(), data: "AAAA".into() };
    let messages = vec![
        user("q"),
        assistant(vec![call("c1", json!({})), call("c2", json!({}))]),
        result("c1", vec![image]),
        result("c2", vec![]),
    ];
    let body = request_body(&config("http://x"), &request(messages, vec![]));
    assert_eq!(body["messages"][3]["content"], "(see attached image)");
    assert_eq!(body["messages"][4]["content"], "(no tool output)");
}

#[test]
fn the_same_request_always_gives_the_same_bytes() {
    let mut model = config("http://x");
    model.sampling.insert("top_p".into(), json!(0.9));
    model.sampling.insert("seed".into(), json!(1));
    let req = request(vec![user("q")], vec![read_tool()]);
    let first = body_bytes(&request_body(&model, &req));
    let second = body_bytes(&request_body(&model, &req));
    assert_eq!(first, second);
    let reparsed: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(body_bytes(&reparsed), first, "a body read back prints to the same bytes");
}

// ---- the stream, against the fake server ----------------------------------------------------

async fn run(script: Vec<Reply>) -> (FakeServer, Result<Message, ProviderError>, Vec<StreamEvent>) {
    let server = FakeServer::start(script).await;
    let client = Client::new(&config(&server.url())).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![read_tool()]));
    let mut events = Vec::new();
    let outcome = client.send(&body, &CancellationToken::new(), &mut |e| events.push(e)).await;
    (server, outcome, events)
}

fn sse(chunks: &[Value]) -> Reply {
    Reply::Sse(chunks.iter().map(Value::to_string).collect())
}

fn delta(d: Value) -> Value {
    json!({"choices":[{"index":0,"delta":d,"finish_reason":null}]})
}

fn finish(reason: &str) -> Value {
    json!({"choices":[{"index":0,"delta":{},"finish_reason":reason}]})
}

fn parts(message: &Message) -> (&[Block], &Usage, StopReason) {
    match message {
        Message::Assistant { content, usage, stop, .. } => (content, usage, *stop),
        other => panic!("not an assistant message: {other:?}"),
    }
}

#[tokio::test]
async fn a_text_reply_becomes_an_assistant_message_and_text_events() {
    let (server, outcome, events) = run(vec![Reply::Text("Hello world".into())]).await;
    let message = outcome.unwrap();
    let (content, usage, stop) = parts(&message);
    assert_eq!(content, [text("Hello world")]);
    assert_eq!(stop, StopReason::Stop);
    assert_eq!(*usage, Usage { input: 100, output: 20, cache_read: 0, cache_write: 0, reported: true });
    let Message::Assistant { model, error, .. } = &message else { unreachable!() };
    assert_eq!((model.as_str(), error.as_ref()), ("m", None));
    let streamed: String = events
        .iter()
        .map(|e| match e {
            StreamEvent::Text(t) => t.as_str(),
            other => panic!("unexpected event {other:?}"),
        })
        .collect();
    assert_eq!(streamed, "Hello world");
    assert!(events.len() > 1, "the text arrives in pieces");
    let raw = server.raw_requests();
    assert_eq!((raw[0].method.as_str(), raw[0].path.as_str()), ("POST", "/chat/completions"));
    assert_eq!(raw[0].header("content-type"), Some("application/json"));
    assert_eq!(raw[0].body, body_bytes(&server.requests()[0]), "the bytes sent are body_bytes of the body");
}

#[tokio::test]
async fn tool_calls_are_assembled_from_their_fragments() {
    let calls = vec![
        ("read".to_string(), r#"{"path":"a.txt"}"#.to_string()),
        ("read".to_string(), r#"{"path":"b"}"#.to_string()),
    ];
    let (_, outcome, events) = run(vec![Reply::ToolCalls(calls)]).await;
    let message = outcome.unwrap();
    let (content, _, stop) = parts(&message);
    assert_eq!(stop, StopReason::ToolUse);
    assert_eq!(content, [call("call_1", json!({"path":"a.txt"})), call("call_2", json!({"path":"b"}))]);
    assert_eq!(
        events,
        [StreamEvent::ToolCallStarted { name: "read".into() }, StreamEvent::ToolCallStarted { name: "read".into() }]
    );
}

#[tokio::test]
async fn reasoning_content_and_reasoning_both_become_thinking() {
    for key in ["reasoning_content", "reasoning"] {
        let chunks = [
            delta(json!({"role":"assistant", key: "hm"})),
            delta(json!({key: "m"})),
            delta(json!({"content":"done"})),
            finish("stop"),
        ];
        let (_, outcome, events) = run(vec![sse(&chunks)]).await;
        let message = outcome.unwrap();
        let (content, _, _) = parts(&message);
        assert_eq!(
            content,
            [Block::Thinking { text: "hmm".into(), signature: None, redacted: None }, text("done")],
            "{key}"
        );
        assert_eq!(events[0], StreamEvent::Thinking("hm".into()));
    }
}

#[tokio::test]
async fn missing_usage_is_estimated_and_marked_unreported() {
    let chunks = [delta(json!({"content":"abcdefg"})), finish("stop")];
    let (_, outcome, _) = run(vec![sse(&chunks)]).await;
    let message = outcome.unwrap();
    let (_, usage, stop) = parts(&message);
    assert_eq!(stop, StopReason::Stop, "no [DONE] is fine once a finish_reason came");
    assert_eq!(*usage, Usage { input: 0, output: 2, cache_read: 0, cache_write: 0, reported: false });
}

#[tokio::test]
async fn cached_tokens_are_split_out_of_the_prompt_tokens() {
    let usage = json!({"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":60}}});
    let (_, outcome, _) = run(vec![sse(&[delta(json!({"content":"x"})), finish("stop"), usage])]).await;
    let message = outcome.unwrap();
    assert_eq!(*parts(&message).1, Usage { input: 40, output: 5, cache_read: 60, cache_write: 0, reported: true });
}

fn call_chunks(arguments: &str) -> Reply {
    let start = delta(
        json!({"tool_calls":[{"index":0,"id":"c9","type":"function","function":{"name":"read","arguments":""}}]}),
    );
    let args = delta(json!({"tool_calls":[{"index":0,"function":{"arguments":arguments}}]}));
    sse(&[start, args, finish("tool_calls")])
}

#[tokio::test]
async fn malformed_arguments_are_repaired() {
    let (_, outcome, _) = run(vec![call_chunks("{\"path\": \"a\nb\"}")]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [call("c9", json!({"path": "a\nb"}))]);
}

#[tokio::test]
async fn arguments_beyond_repair_are_kept_as_raw_text() {
    let (_, outcome, _) = run(vec![call_chunks("{\"path\": ")]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [call("c9", Value::String("{\"path\": ".into()))]);
    assert_eq!(parts(&message).2, StopReason::ToolUse);
}

const TAG: &str = r#"Let me look.<tool_call>{"name":"read","arguments":{"path":"a"}}</tool_call>"#;

#[tokio::test]
async fn a_tool_call_tag_in_plain_text_is_recovered_when_no_structured_call_came() {
    let (_, outcome, _) = run(vec![Reply::Text(TAG.into())]).await;
    let message = outcome.unwrap();
    let (content, _, stop) = parts(&message);
    assert_eq!(stop, StopReason::ToolUse);
    assert_eq!(
        content,
        [
            text("Let me look."),
            Block::ToolCall {
                id: "recovered_1".into(),
                name: "read".into(),
                arguments: json!({"path":"a"}),
                recovered: true
            }
        ]
    );
}

#[tokio::test]
async fn a_tag_is_not_recovered_when_a_structured_call_exists() {
    let start = delta(
        json!({"content": TAG, "tool_calls":[{"index":0,"id":"c1","function":{"name":"read","arguments":"{}"}}]}),
    );
    let (_, outcome, _) = run(vec![sse(&[start, finish("tool_calls")])]).await;
    let message = outcome.unwrap();
    let (content, _, _) = parts(&message);
    assert_eq!(content, [text(TAG), call("c1", json!({}))]);
}

#[tokio::test]
async fn finish_reason_length_is_stop_length_and_a_tag_in_it_is_not_recovered() {
    let (_, outcome, _) = run(vec![sse(&[delta(json!({"content": TAG})), finish("length")])]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).2, StopReason::Length);
    assert_eq!(parts(&message).0, [text(TAG)]);
}

#[tokio::test]
async fn a_stream_that_ends_inside_a_tool_call_is_a_protocol_error() {
    let start = delta(json!({"tool_calls":[{"index":0,"id":"c1","function":{"name":"read","arguments":"{\"pa"}}]}));
    let (_, outcome, _) = run(vec![sse(&[start])]).await;
    assert!(matches!(outcome, Err(ProviderError::Protocol(_))), "{outcome:?}");
}

#[tokio::test(start_paused = true)]
async fn an_error_object_inside_the_stream_is_a_status_error() {
    // A 500 is retried: the script answers all three attempts. No idle timer under paused time.
    let server = FakeServer::start(vec![Reply::Sse(vec![r#"{"error":{"message":"boom"}}"#.into()]); 3]).await;
    let mut model = config(&server.url());
    model.idle_timeout_s = 0;
    let client = Client::for_paused_time(&model).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    let outcome = client.send(&body, &CancellationToken::new(), &mut |_| {}).await;
    assert_eq!(server.requests().len(), 3);
    match outcome {
        Err(ProviderError::Status { code, body }) => {
            assert_eq!(code, 500);
            assert!(body.contains("boom"), "{body}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn data_that_is_not_json_is_a_protocol_error() {
    let (_, outcome, _) = run(vec![Reply::Sse(vec!["<html>".into()])]).await;
    assert!(matches!(outcome, Err(ProviderError::Protocol(_))), "{outcome:?}");
}

#[tokio::test]
async fn a_non_2xx_answer_is_a_status_error_with_at_most_2000_characters_of_body() {
    let body = "é".repeat(5000);
    let (_, outcome, _) = run(vec![Reply::Raw { status: 400, headers: vec![], body }]).await;
    match outcome {
        Err(ProviderError::Status { code, body }) => {
            assert_eq!(code, 400);
            assert_eq!(body.chars().count(), 2000);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_cancelled_send_returns_what_it_has_as_aborted() {
    let server = FakeServer::start(vec![Reply::Stall]).await;
    let client = Client::new(&config(&server.url())).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        trigger.cancel();
    });
    let message = client.send(&body, &cancel, &mut |_| {}).await.unwrap();
    assert_eq!(parts(&message).2, StopReason::Aborted);
    assert!(parts(&message).0.is_empty());
}

// ---- the key and the proxy ---------------------------------------------------------------------

#[tokio::test]
async fn without_a_key_no_authorization_header_is_sent() {
    let server = FakeServer::start(vec![Reply::Text("a".into())]).await;
    let client = Client::new(&config(&server.url())).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    client.send(&body, &CancellationToken::new(), &mut |_| {}).await.unwrap();
    assert!(server.raw_requests()[0].header("authorization").is_none());
}

#[tokio::test]
async fn server_info_is_the_models_own_element_of_the_models_answer_or_none() {
    let server = FakeServer::start(vec![]).await;
    for id in ["fake", "fake-model"] {
        let model = ModelConfig { model: id.into(), ..config(&server.url()) };
        assert_eq!(Client::new(&model).unwrap().server_info().await, Some(json!({"id": id})));
    }
    // A list without the configured model says nothing about it.
    let unlisted = ModelConfig { model: "unlisted".into(), ..config(&server.url()) };
    assert_eq!(Client::new(&unlisted).unwrap().server_info().await, None);
    let dead = Client::new(&config("http://127.0.0.1:1")).unwrap();
    assert_eq!(dead.server_info().await, None);
    // An answer that is not 2xx is no answer.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        stream.write_all(b"HTTP/1.1 500 Oops\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await.unwrap();
    });
    assert_eq!(Client::new(&config(&url)).unwrap().server_info().await, None);
}

/// A server that answers its first request with `body` as JSON; its base URL.
async fn answering(body: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
        stream.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
    });
    url
}

#[tokio::test]
async fn server_info_keeps_a_models_answer_without_a_data_array_as_it_is() {
    for body in [r#"{"object":"list","models":[{"name":"m"}]}"#, r#"{"data":{"id":"m"}}"#, r#"[{"id":"m"}]"#] {
        let url = answering(body).await;
        let expected: Value = serde_json::from_str(body).unwrap();
        assert_eq!(Client::new(&config(&url)).unwrap().server_info().await, Some(expected), "{body}");
    }
}

#[tokio::test]
async fn server_info_keeps_the_whole_element_of_the_configured_model_and_no_other() {
    let body = r#"{"object":"list","data":[{"id":"other","owned_by":"x"},{"id":"m","meta":{"n_ctx":4096}},{"id":7}]}"#;
    let url = answering(body).await;
    let info = Client::new(&config(&url)).unwrap().server_info().await;
    assert_eq!(info, Some(json!({"id": "m", "meta": {"n_ctx": 4096}})));
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_server_is_a_connect_error_naming_the_url() {
    let client = Client::for_paused_time(&config("http://127.0.0.1:1")).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    match client.send(&body, &CancellationToken::new(), &mut |_| {}).await {
        Err(ProviderError::Connect(message)) => {
            assert!(message.contains("http://127.0.0.1:1/chat/completions"), "{message}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_configured_proxy_is_used() {
    let proxy = FakeServer::start(vec![Reply::Text("via proxy".into())]).await;
    let mut model = config("http://model.invalid");
    model.proxy = Some(proxy.url());
    let client = Client::new(&model).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    client.send(&body, &CancellationToken::new(), &mut |_| {}).await.unwrap();
    assert_eq!(proxy.raw_requests()[0].path, "http://model.invalid/chat/completions");
}

const INNER: &str = "proxy_variables_inner_request_reaches_the_fake_server";

#[test]
fn proxy_variables_in_the_environment_are_ignored() {
    // `set_var` is unsafe and unsafe code is forbidden: the child process gets the variables instead.
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", INNER, "--ignored", "--nocapture"]);
    for name in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"] {
        child.env(name, "http://127.0.0.1:1");
    }
    child.env_remove("NO_PROXY").env_remove("no_proxy");
    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("1 passed"), "the inner test ran: {stdout}");
}

#[tokio::test]
#[ignore = "run by proxy_variables_in_the_environment_are_ignored, with proxy variables set"]
async fn proxy_variables_inner_request_reaches_the_fake_server() {
    assert_eq!(std::env::var("HTTP_PROXY").as_deref(), Ok("http://127.0.0.1:1"), "started by the outer test");
    let (server, outcome, _) = run(vec![Reply::Text("direct".into())]).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(server.raw_requests()[0].path, "/chat/completions");
}

#[tokio::test]
async fn the_api_key_is_sent_as_a_bearer_token() {
    const KEY: &str = "sk-very-secret-0123456789";
    let server = FakeServer::start(vec![Reply::Text("a".into())]).await;
    let mut model = config(&server.url());
    model.api_key = Some(KEY.into());
    let client = Client::new(&model).unwrap();
    let body = client.body(&request(vec![user("hi")], vec![]));
    client.send(&body, &CancellationToken::new(), &mut |_| {}).await.unwrap();
    client.server_info().await;
    assert_eq!(server.raw_requests().len(), 2);
    for request in server.raw_requests() {
        assert_eq!(request.header("authorization"), Some(format!("Bearer {KEY}").as_str()), "{}", request.path);
    }
}

#[tokio::test]
async fn a_tool_name_repeated_in_every_fragment_is_set_once() {
    let start =
        delta(json!({"tool_calls":[{"index":0,"id":"c1","function":{"name":"read","arguments":"{\"path\":"}}]}));
    let more = delta(json!({"tool_calls":[{"index":0,"function":{"name":"read","arguments":"\"a\"}"}}]}));
    let (_, outcome, events) = run(vec![sse(&[start, more, finish("tool_calls")])]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [call("c1", json!({"path":"a"}))]);
    assert_eq!(events, [StreamEvent::ToolCallStarted { name: "read".into() }]);
}

#[tokio::test]
async fn finish_reason_tool_calls_without_a_call_and_end_are_stop() {
    for reason in ["tool_calls", "end"] {
        let (_, outcome, _) = run(vec![sse(&[delta(json!({"content":"plain"})), finish(reason)])]).await;
        let message = outcome.unwrap();
        assert_eq!((parts(&message).0, parts(&message).2), ([text("plain")].as_slice(), StopReason::Stop), "{reason}");
    }
}

#[tokio::test]
async fn a_missing_finish_reason_with_a_tool_call_is_tool_use() {
    let start = delta(json!({"tool_calls":[{"index":0,"id":"c1","function":{"name":"read","arguments":"{}"}}]}));
    let (_, outcome, _) = run(vec![Reply::Sse(vec![start.to_string(), "[DONE]".into()])]).await;
    let message = outcome.unwrap();
    assert_eq!((parts(&message).0, parts(&message).2), ([call("c1", json!({}))].as_slice(), StopReason::ToolUse));
}

#[tokio::test]
async fn an_empty_data_keep_alive_is_skipped() {
    let chunks =
        vec![String::new(), delta(json!({"content":"x"})).to_string(), String::new(), finish("stop").to_string()];
    let (_, outcome, _) = run(vec![Reply::Sse(chunks)]).await;
    let message = outcome.unwrap();
    assert_eq!(parts(&message).0, [text("x")]);
}

#[tokio::test]
async fn an_in_stream_error_with_a_text_code_is_an_overflow_when_its_text_says_so() {
    let error = r#"{"error":{"code":"context_length_exceeded","message":"This model's maximum context length is 8192 tokens"}}"#;
    let (server, outcome, _) = run(vec![Reply::Sse(vec![error.into()])]).await;
    assert!(matches!(outcome, Err(ProviderError::Overflow(_))), "{outcome:?}");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_in_stream_error_with_a_text_code_is_a_429_for_a_rate_limit_and_a_500_otherwise() {
    let cases = [
        (r#"{"error":{"code":"rate_limit_exceeded","message":"slow down"}}"#, 429),
        (r#"{"error":{"code":"server_busy","message":"Rate limit reached for requests"}}"#, 429),
        (r#"{"error":{"code":"boom","message":"something broke"}}"#, 500),
    ];
    for (error, expected) in cases {
        // Both are retried: the script answers all three attempts. No idle timer under paused time.
        let server = FakeServer::start(vec![Reply::Sse(vec![error.into()]); 3]).await;
        let mut model = config(&server.url());
        model.idle_timeout_s = 0;
        let client = Client::for_paused_time(&model).unwrap();
        let body = client.body(&request(vec![user("hi")], vec![]));
        let mut events = Vec::new();
        let outcome = client.send(&body, &CancellationToken::new(), &mut |e| events.push(e)).await;
        match outcome {
            Err(ProviderError::Status { code, .. }) => assert_eq!(code, expected, "{error}"),
            other => panic!("{error}: {other:?}"),
        }
        assert!(matches!(&events[0], StreamEvent::Retry { reason, .. } if *reason == format!("HTTP {expected}")));
        assert_eq!(server.requests().len(), 3);
    }
}
