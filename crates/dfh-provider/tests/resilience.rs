//! Retry, overflow detection, the idle timeout and abort, over both wire formats.
//!
//! The paused-time tests set `idle_timeout_s = 0`: with the clock paused tokio jumps to the next timer
//! whenever the runtime is idle, and an armed idle timer could fire while a loopback read is merely pending.
//! The idle timeout itself is tested in real time.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{
    Api, Block, Client, Message, ModelConfig, ProviderError, Request, StopReason, StreamEvent, is_overflow,
    is_thinking_binding_error,
};
use tokio_util::sync::CancellationToken;

const APIS: [Api; 2] = [Api::Openai, Api::Anthropic];

fn config(api: Api, base_url: &str) -> ModelConfig {
    ModelConfig {
        name: "m".into(),
        api,
        base_url: base_url.into(),
        model: "m".into(),
        context_window: 32768,
        max_tokens: 1024,
        images: false,
        api_key: None,
        idle_timeout_s: 30,
        proxy: None,
        sampling: serde_json::Map::new(),
    }
}

fn request() -> Request {
    Request {
        system: "S".into(),
        messages: vec![Message::User { content: vec![Block::Text { text: "hi".into() }] }],
        tools: vec![],
    }
}

fn raw(status: u16, headers: &[(&str, &str)], body: &str) -> Reply {
    let headers = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Reply::Raw { status, headers, body: body.into() }
}

async fn send_with(
    model: ModelConfig,
    cancel: &CancellationToken,
) -> (Result<Message, ProviderError>, Vec<StreamEvent>) {
    let client = Client::new(&model).unwrap();
    let body = client.body(&request());
    let mut events = Vec::new();
    let outcome = client.send(&body, cancel, &mut |e| events.push(e)).await;
    (outcome, events)
}

/// Runs `script` against `api` with `idle_timeout_s`; returns the server too, for its request count.
async fn run(
    api: Api,
    idle_timeout_s: u64,
    script: Vec<Reply>,
) -> (FakeServer, Result<Message, ProviderError>, Vec<StreamEvent>) {
    let server = FakeServer::start(script).await;
    let mut model = config(api, &server.url());
    model.idle_timeout_s = idle_timeout_s;
    let (outcome, events) = send_with(model, &CancellationToken::new()).await;
    (server, outcome, events)
}

fn retries(events: &[StreamEvent]) -> Vec<(u32, u64, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            StreamEvent::Retry { attempt, delay_ms, reason } => Some((*attempt, *delay_ms, reason.clone())),
            _ => None,
        })
        .collect()
}

fn retry(attempt: u32, delay_ms: u64, reason: &str) -> (u32, u64, String) {
    (attempt, delay_ms, reason.to_string())
}

fn assistant(message: &Message) -> (&[Block], StopReason) {
    match message {
        Message::Assistant { content, stop, .. } => (content, *stop),
        other => panic!("not an assistant message: {other:?}"),
    }
}

fn text(t: &str) -> Block {
    Block::Text { text: t.into() }
}

/// A port nothing listens on.
async fn closed_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

fn path(api: Api) -> &'static str {
    match api {
        Api::Openai => "chat/completions",
        Api::Anthropic | Api::AnthropicOauth => "messages",
    }
}

#[test]
fn the_known_overflow_messages_are_recognised() {
    for body in [
        "prompt is too long: 213462 tokens > 200000 maximum",
        "This model's maximum context length is 8192 tokens",
        "context_length_exceeded",
        "the request exceeds the available context size",
        "exceed_context_size_error",
        "input is too long for requested model",
        "greater than the context length",
    ] {
        assert!(is_overflow(400, body), "{body}");
    }
    assert!(is_overflow(413, ""));
    assert!(!is_overflow(400, "invalid api key"));
    assert!(!is_overflow(500, "prompt is too long"));
}

#[test]
fn the_other_overflow_messages_of_pi_are_recognised_without_regard_to_case() {
    for body in [
        r#"{"error":{"type":"request_too_large","message":"Request exceeds the maximum size"}}"#,
        "Your input exceeds the context window of this model",
        "Requested token count exceeds the model's maximum context length of 131072 tokens",
        "litellm.ContextWindowExceededError: Context Window exceeded for given call.",
        "Input length (265330) exceeds model's maximum context length (262144).",
        "The input token count (1196265) exceeds the maximum number of tokens allowed (1048575)",
        "This model's maximum prompt length is 131072 but the request contains 537812 tokens",
        "Please reduce the length of the messages or completion",
        "Input length 9 exceeds the maximum allowed input length of 8 tokens.",
        "The input (9 tokens) is longer than the model's context length (8 tokens).",
        "prompt token count of 9 exceeds the limit of 8",
        "invalid params, context window exceeds limit",
        "Your request exceeded model token limit: 9 (requested: 10)",
        "Prompt has 9 tokens, but the configured context size is 8 tokens",
        "Prompt contains 9 tokens, too large for model with 8 maximum context length",
        r#"{"code":"1261","message":"Prompt too long"}"#,
        r#"{"code":"1261","message":"Prompt exceeds max length"}"#,
        "model_context_window_exceeded",
        "prompt too long; exceeded max context length by 9 tokens",
        "Range of input length should be [1, 8]",
        "CONTEXT LENGTH EXCEEDED",
        "too many tokens",
        "token limit exceeded",
    ] {
        assert!(is_overflow(400, body), "{body}");
    }
    assert!(!is_overflow(400, "ThrottlingException: Too many tokens, please wait before trying again."));
    assert!(!is_overflow(400, "the image exceeds the limit of the upload size"));
    assert!(!is_overflow(429, "too many tokens"));
}

#[test]
fn the_thinking_binding_error_is_recognised() {
    let body = r#"{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid `signature` in `thinking` block"}}"#;
    assert!(is_thinking_binding_error(400, body));
    assert!(!is_thinking_binding_error(500, body));
    assert!(!is_thinking_binding_error(400, "prompt is too long"));
}

#[tokio::test(start_paused = true)]
async fn a_503_is_retried_after_2_then_4_seconds_and_then_succeeds() {
    for api in APIS {
        let script = vec![raw(503, &[], "busy"), raw(503, &[], "busy"), Reply::Text("Hello".into())];
        let (server, outcome, events) = run(api, 0, script).await;
        let message = outcome.unwrap();
        assert_eq!(assistant(&message), ([text("Hello")].as_slice(), StopReason::Stop), "{api:?}");
        assert_eq!(retries(&events), [retry(1, 2000, "HTTP 503"), retry(2, 4000, "HTTP 503")], "{api:?}");
        assert_eq!(server.requests().len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn three_failures_end_with_the_last_error() {
    for api in APIS {
        let script = vec![raw(503, &[], "one"), raw(502, &[], "two"), raw(503, &[], "three")];
        let (server, outcome, events) = run(api, 0, script).await;
        match outcome {
            Err(ProviderError::Status { code: 503, body }) => assert_eq!(body, "three"),
            other => panic!("{api:?}: {other:?}"),
        }
        assert_eq!(retries(&events), [retry(1, 2000, "HTTP 503"), retry(2, 4000, "HTTP 502")]);
        assert_eq!(server.requests().len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn retry_after_is_honoured() {
    for api in APIS {
        let script = vec![
            raw(429, &[("retry-after", "7")], "slow down"),
            raw(503, &[("Retry-After", "600")], "later"),
            Reply::Text("ok".into()),
        ];
        let (_, outcome, events) = run(api, 0, script).await;
        outcome.unwrap();
        assert_eq!(retries(&events), [retry(1, 7000, "HTTP 429"), retry(2, 60_000, "HTTP 503")], "capped at 60 s");
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_date_is_ignored_and_408_is_retried() {
    for api in APIS {
        let script = vec![raw(408, &[("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT")], ""), Reply::Text("ok".into())];
        let (_, outcome, events) = run(api, 0, script).await;
        outcome.unwrap();
        assert_eq!(retries(&events), [retry(1, 2000, "HTTP 408")]);
    }
}

#[tokio::test]
async fn a_400_is_not_retried() {
    for api in APIS {
        let (server, outcome, events) = run(api, 30, vec![raw(400, &[], "bad request"), Reply::Text("x".into())]).await;
        assert!(matches!(outcome, Err(ProviderError::Status { code: 400, .. })), "{api:?}: {outcome:?}");
        assert!(retries(&events).is_empty());
        assert_eq!(server.requests().len(), 1);
    }
}

#[tokio::test]
async fn a_refused_connection_is_retried_and_reported_as_connect() {
    let port = closed_port().await;
    let outcomes = both(|api| {
        let model = config(api, &format!("http://127.0.0.1:{port}"));
        async move { send_with(model, &CancellationToken::new()).await }
    })
    .await;
    for (api, (outcome, events)) in outcomes {
        match outcome {
            Err(ProviderError::Connect(message)) => {
                let url = format!("http://127.0.0.1:{port}/{}", path(api));
                assert!(message.contains(&url), "{message}");
            }
            other => panic!("{api:?}: {other:?}"),
        }
        assert_eq!(retries(&events), [retry(1, 2000, "connection failed"), retry(2, 4000, "connection failed")]);
    }
}

#[tokio::test]
async fn a_connect_error_names_its_cause_and_no_secret() {
    const KEY: &str = "sk-very-secret-0123456789";
    let port = closed_port().await;
    let outcomes = both(|api| {
        let mut model = config(api, &format!("http://user:hunter2@127.0.0.1:{port}/v1"));
        model.api_key = Some(KEY.into());
        async move { send_with(model, &CancellationToken::new()).await }
    })
    .await;
    for (api, (outcome, _)) in outcomes {
        let Err(ProviderError::Connect(message)) = outcome else { panic!("{api:?}: {outcome:?}") };
        assert!(message.contains(&format!("http://127.0.0.1:{port}/v1/{}", path(api))), "{message}");
        assert!(message.contains("Connection refused"), "the source chain is in it: {message}");
        assert!(!message.contains("hunter2") && !message.contains(KEY), "{message}");
    }
}

#[tokio::test]
async fn an_overflow_answer_is_an_overflow_error_and_not_retried() {
    let overflow = r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 213462 tokens > 200000 maximum"}}"#;
    for api in APIS {
        let (server, outcome, events) = run(api, 30, vec![raw(400, &[], overflow), Reply::Text("x".into())]).await;
        match outcome {
            Err(ProviderError::Overflow(body)) => assert!(body.contains("prompt is too long"), "{body}"),
            other => panic!("{api:?}: {other:?}"),
        }
        assert!(retries(&events).is_empty());
        assert_eq!(server.requests().len(), 1);
        let (_, outcome, _) = run(api, 30, vec![raw(413, &[], "")]).await;
        assert!(matches!(outcome, Err(ProviderError::Overflow(_))), "{api:?}: {outcome:?}");
    }
}

#[tokio::test]
async fn an_overflow_error_inside_an_anthropic_stream_is_an_overflow_error() {
    let error = r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 9 tokens > 8 maximum"}}"#;
    let (server, outcome, _) = run(Api::Anthropic, 30, vec![Reply::Sse(vec![error.into()])]).await;
    assert!(matches!(outcome, Err(ProviderError::Overflow(_))), "{outcome:?}");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn a_stalled_stream_times_out_after_the_idle_timeout_and_is_retried() {
    let outcomes = both(|api| async move {
        let begin = Instant::now();
        let outcome = run(api, 1, vec![Reply::Stall, Reply::Text("late".into())]).await;
        (begin.elapsed(), outcome)
    })
    .await;
    for (api, (elapsed, (server, outcome, events))) in outcomes {
        let message = outcome.unwrap();
        assert_eq!(assistant(&message).0, [text("late")], "{api:?}");
        // The wait for the headers gets the idle timeout plus one second per started 32 KiB of body.
        assert_eq!(retries(&events), [retry(1, 2000, "no answer within 2 s")]);
        assert_eq!(server.requests().len(), 2);
        assert!(elapsed >= Duration::from_secs(4), "{elapsed:?}");
    }
}

#[tokio::test]
async fn an_idle_timeout_after_the_stop_reason_is_not_an_error() {
    for api in APIS {
        // An Sse reply would close the connection: this server keeps it open after the stop reason.
        let server = one_shot(stopped_frames(api, "done"), Duration::ZERO, Then::Hold).await;
        let mut model = config(api, &server);
        model.idle_timeout_s = 1;
        let (outcome, events) = send_with(model, &CancellationToken::new()).await;
        let message = outcome.unwrap();
        assert_eq!(assistant(&message), ([text("done")].as_slice(), StopReason::Stop), "{api:?}");
        assert!(retries(&events).is_empty());
    }
}

#[tokio::test]
async fn a_broken_connection_after_the_stop_reason_is_not_an_error() {
    for api in APIS {
        let server = one_shot(stopped_frames(api, "done"), Duration::ZERO, Then::Cut).await;
        let (outcome, events) = send_with(config(api, &server), &CancellationToken::new()).await;
        let message = outcome.unwrap();
        assert_eq!(assistant(&message), ([text("done")].as_slice(), StopReason::Stop), "{api:?}");
        assert!(retries(&events).is_empty());
    }
}

#[tokio::test]
async fn a_stream_that_goes_quiet_before_its_stop_reason_times_out_after_the_plain_idle_timeout() {
    for api in APIS {
        // Frames that emit no content event, so the timeout is retried.
        let frames = vec![
            match api {
                Api::Openai => r#"{"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}"#,
                Api::Anthropic | Api::AnthropicOauth => {
                    r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#
                }
            }
            .to_string(),
        ];
        let server = one_shot(frames, Duration::ZERO, Then::Hold).await;
        let mut model = config(api, &server);
        model.idle_timeout_s = 1;
        let client = Client::new(&model).unwrap();
        let body = client.body(&big_request());
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let mut events = Vec::new();
        let begin = Instant::now();
        let message = client
            .send(&body, &cancel, &mut |e| {
                trigger.cancel();
                events.push(e);
            })
            .await
            .unwrap();
        assert_eq!(assistant(&message).1, StopReason::Aborted);
        assert_eq!(retries(&events), [retry(1, 2000, "no data for 1 s")], "{api:?}");
        assert!(begin.elapsed() < Duration::from_secs(5), "the body's allowance is for the headers only");
    }
}

#[tokio::test]
async fn a_large_body_gets_longer_to_be_answered_than_the_idle_timeout() {
    let outcomes = both(|api| async move {
        let server = one_shot(complete_frames(api, "late"), Duration::from_secs(2), Then::Hold).await;
        let mut model = config(api, &server);
        model.idle_timeout_s = 1;
        let begin = Instant::now();
        let outcome = send_big(model).await;
        (begin.elapsed(), outcome)
    })
    .await;
    for (api, (elapsed, (outcome, events))) in outcomes {
        let message = outcome.unwrap();
        assert_eq!(assistant(&message).0, [text("late")], "{api:?}");
        assert!(retries(&events).is_empty(), "{events:?}");
        assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
    }
}

#[tokio::test]
async fn a_stall_with_a_large_body_times_out_at_the_extended_deadline() {
    let outcomes = both(|api| async move {
        let server = FakeServer::start(vec![Reply::Stall, Reply::Text("late".into())]).await;
        let mut model = config(api, &server.url());
        model.idle_timeout_s = 1;
        let begin = Instant::now();
        let outcome = send_big(model).await;
        (begin.elapsed(), server, outcome)
    })
    .await;
    for (api, (elapsed, server, (outcome, events))) in outcomes {
        assert_eq!(assistant(&outcome.unwrap()).0, [text("late")], "{api:?}");
        assert_eq!(retries(&events), [retry(1, 2000, "no answer within 8 s")]);
        assert_eq!(server.requests().len(), 2);
        assert!(elapsed >= Duration::from_secs(10), "8 s, then the 2 s wait: {elapsed:?}");
    }
}

#[tokio::test]
async fn cancelling_returns_the_partial_message_as_aborted() {
    for api in APIS {
        let server =
            FakeServer::start(vec![Reply::Slow(vec!["Hel".into(), "lo".into()], Duration::from_secs(30))]).await;
        let client = Client::new(&config(api, &server.url())).unwrap();
        let body = client.body(&request());
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let mut events = Vec::new();
        let begin = Instant::now();
        let message = client
            .send(&body, &cancel, &mut |e| {
                events.push(e);
                trigger.cancel();
            })
            .await
            .unwrap();
        assert_eq!(assistant(&message), ([text("Hel")].as_slice(), StopReason::Aborted), "{api:?}");
        assert_eq!(events, [StreamEvent::Text("Hel".into())]);
        assert!(begin.elapsed() < Duration::from_secs(5));
    }
}

#[tokio::test]
async fn cancelling_during_a_retry_wait_returns_at_once() {
    for api in APIS {
        let server = FakeServer::start(vec![raw(503, &[], "busy"), Reply::Text("never".into())]).await;
        let client = Client::new(&config(api, &server.url())).unwrap();
        let body = client.body(&request());
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let mut events = Vec::new();
        let begin = Instant::now();
        let message = client
            .send(&body, &cancel, &mut |e| {
                if matches!(e, StreamEvent::Retry { .. }) {
                    trigger.cancel();
                }
                events.push(e);
            })
            .await
            .unwrap();
        assert!(begin.elapsed() < Duration::from_secs(1), "{:?}", begin.elapsed());
        assert_eq!(assistant(&message), ([].as_slice(), StopReason::Aborted), "{api:?}");
        assert_eq!(retries(&events), [retry(1, 2000, "HTTP 503")]);
        assert_eq!(server.requests().len(), 1);
    }
}

#[tokio::test]
async fn a_stream_cut_after_content_arrived_is_not_retried() {
    let openai = vec![r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"},"finish_reason":null}]}"#];
    let anthropic = vec![
        r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}"#,
    ];
    for (api, frames) in [(Api::Openai, openai), (Api::Anthropic, anthropic)] {
        let cut = Reply::Sse(frames.into_iter().map(String::from).collect());
        let (server, outcome, events) = run(api, 30, vec![cut, Reply::Text("again".into())]).await;
        assert!(matches!(outcome, Err(ProviderError::Protocol(_))), "{api:?}: {outcome:?}");
        assert_eq!(events, [StreamEvent::Text("Hel".into())]);
        assert_eq!(server.requests().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_event_after_content_is_not_retried() {
    let error = r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#;
    let frames = vec![
        r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#.to_string(),
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"Hel"}}"#.to_string(),
        error.to_string(),
    ];
    let (server, outcome, _) = run(Api::Anthropic, 0, vec![Reply::Sse(frames), Reply::Text("x".into())]).await;
    assert!(matches!(outcome, Err(ProviderError::Status { code: 529, .. })), "{outcome:?}");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn a_base_url_with_a_trailing_slash_is_joined_with_one_slash() {
    for api in APIS {
        for suffix in ["/", "/v1/"] {
            let server = FakeServer::start(vec![Reply::Text("ok".into())]).await;
            let model = config(api, &format!("{}{suffix}", server.url()));
            send_with(model, &CancellationToken::new()).await.0.unwrap();
            let expected = format!("{}{}", suffix, path(api));
            assert_eq!(server.raw_requests()[0].path, expected, "{api:?}");
        }
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed_so_the_key_and_the_conversation_stay_with_the_configured_host() {
    const KEY: &str = "sk-redirect-secret";
    for api in APIS {
        let target = FakeServer::start(vec![Reply::Text("elsewhere".into())]).await;
        let location = format!("{}/{}", target.url(), path(api));
        let server = FakeServer::start(vec![raw(307, &[("location", &location)], "")]).await;
        let mut model = config(api, &server.url());
        model.api_key = Some(KEY.into());
        let (outcome, events) = send_with(model.clone(), &CancellationToken::new()).await;
        assert!(matches!(outcome, Err(ProviderError::Status { code: 307, .. })), "{api:?}: {outcome:?}");
        assert!(retries(&events).is_empty(), "{api:?}: a redirect is not retried");
        assert_eq!(server.requests().len(), 1, "{api:?}");
        // The `GET /models` of the start is not followed either.
        model.base_url = redirecting(&format!("{}/models", target.url())).await;
        assert_eq!(Client::new(&model).unwrap().server_info().await, None, "{api:?}");
        assert!(target.raw_requests().is_empty(), "{api:?}: {:?}", target.raw_requests());
    }
}

/// A server that answers every request with a 307 to `location`; returns its base URL.
async fn redirecting(location: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let answer = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    url
}

/// `f` for both formats at once (the real-time retry tests wait seconds), in the order of `APIS`.
async fn both<F: std::future::Future>(f: impl Fn(Api) -> F) -> [(Api, F::Output); 2] {
    let (openai, anthropic) = tokio::join!(f(Api::Openai), f(Api::Anthropic));
    [(Api::Openai, openai), (Api::Anthropic, anthropic)]
}

/// What a one-shot server does after its frames.
#[derive(Clone, Copy)]
enum Then {
    /// Keeps the socket open.
    Hold,
    /// Closes the socket short of the announced content length, so the body read fails.
    Cut,
}

/// A one-shot server: it reads the whole request, waits `delay`, answers 200 with `frames` as server-sent
/// events, then does as `then` says.
async fn one_shot(frames: Vec<String>, delay: Duration, then: Then) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            request.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&request).to_lowercase();
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if request.len() >= end + 4 + length {
                    break;
                }
            }
            assert!(n > 0, "the request was cut off");
        }
        tokio::time::sleep(delay).await;
        let mut head = String::from("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n");
        if let Then::Cut = then {
            head.push_str("content-length: 1000000\r\n");
        }
        head.push_str("\r\n");
        for frame in frames {
            head.push_str(&format!("data: {frame}\n\n"));
        }
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        match then {
            Then::Hold => std::future::pending::<()>().await,
            Then::Cut => drop(stream),
        }
    });
    url
}

/// The frames of a reply that ends with its stop reason, before `[DONE]` or `message_stop`.
fn stopped_frames(api: Api, text: &str) -> Vec<String> {
    let quoted = serde_json::to_string(text).unwrap();
    match api {
        Api::Openai => vec![
            format!(
                r#"{{"choices":[{{"index":0,"delta":{{"role":"assistant","content":{quoted}}},"finish_reason":null}}]}}"#
            ),
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#.to_string(),
        ],
        Api::Anthropic | Api::AnthropicOauth => vec![
            r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#.to_string(),
            format!(r#"{{"type":"content_block_start","index":0,"content_block":{{"type":"text","text":{quoted}}}}}"#),
            r#"{"type":"content_block_stop","index":0}"#.to_string(),
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}"#.to_string(),
        ],
    }
}

/// The frames of a whole reply, with `[DONE]` or `message_stop`.
fn complete_frames(api: Api, text: &str) -> Vec<String> {
    let mut frames = stopped_frames(api, text);
    frames.push(match api {
        Api::Openai => "[DONE]".to_string(),
        Api::Anthropic | Api::AnthropicOauth => r#"{"type":"message_stop"}"#.to_string(),
    });
    frames
}

/// A request whose body is about 200 KiB: with `idle_timeout_s = 1` the wait for the headers may last
/// 1 + ceil(len / 32 KiB) = 8 s.
fn big_request() -> Request {
    let mut request = request();
    request.messages = vec![Message::User { content: vec![Block::Text { text: "x".repeat(200 * 1024) }] }];
    request
}

async fn send_big(model: ModelConfig) -> (Result<Message, ProviderError>, Vec<StreamEvent>) {
    let client = Client::new(&model).unwrap();
    let body = client.body(&big_request());
    let mut events = Vec::new();
    let outcome = client.send(&body, &CancellationToken::new(), &mut |e| events.push(e)).await;
    (outcome, events)
}

/// The configured and the served model of an assistant message.
fn models(message: &Message) -> (&str, Option<&str>) {
    match message {
        Message::Assistant { model, served, .. } => (model, served.as_deref()),
        other => panic!("not an assistant message: {other:?}"),
    }
}

#[tokio::test]
async fn the_reply_names_the_model_the_server_reports_beside_the_configured_one() {
    for api in APIS {
        let (_, outcome, _) = run(api, 0, vec![Reply::Text("Hello".into())]).await;
        assert_eq!(models(&outcome.unwrap()), ("m", Some("fake")), "{api:?}");
    }
}

#[tokio::test]
async fn a_reply_of_a_server_that_reports_no_model_has_no_served_model() {
    for api in APIS {
        let (_, outcome, _) = run(api, 0, vec![Reply::Sse(complete_frames(api, "Hello"))]).await;
        assert_eq!(models(&outcome.unwrap()), ("m", None), "{api:?}");
    }
}

#[tokio::test]
async fn the_served_model_is_the_first_one_the_stream_reports() {
    let mut frames = complete_frames(Api::Openai, "Hello");
    frames.insert(0, r#"{"model":"","choices":[]}"#.into());
    frames.insert(1, r#"{"model":"first","choices":[]}"#.into());
    frames.insert(2, r#"{"model":"second","choices":[]}"#.into());
    let (_, outcome, _) = run(Api::Openai, 0, vec![Reply::Sse(frames)]).await;
    assert_eq!(models(&outcome.unwrap()), ("m", Some("first")));
}

#[test]
fn the_served_model_of_an_earlier_reply_is_not_part_of_a_request() {
    let reply = |served: Option<&str>| Message::Assistant {
        content: vec![text("Hello")],
        model: "m".into(),
        served: served.map(Into::into),
        usage: Default::default(),
        stop: StopReason::Stop,
        error: None,
    };
    for api in APIS {
        let model = config(api, "http://127.0.0.1:1");
        let body = |served| {
            let mut request = request();
            request.messages.push(reply(served));
            dfh_provider::request_body(&model, &request)
        };
        assert_eq!(body(Some("served-name")), body(None), "{api:?}");
        assert!(!body(Some("served-name")).to_string().contains("served"), "{api:?}");
    }
}

const KEY: &str = "sk-very-secret-0123456789";

/// Runs `script` against `api` with `key` as the API key and no idle timeout.
async fn run_with_key(api: Api, key: &str, script: Vec<Reply>) -> Result<Message, ProviderError> {
    let server = FakeServer::start(script).await;
    let mut model = config(api, &server.url());
    model.idle_timeout_s = 0;
    model.api_key = Some(key.into());
    send_with(model, &CancellationToken::new()).await.0
}

#[tokio::test]
async fn the_api_key_in_an_error_body_is_replaced_before_it_reaches_the_error() {
    for api in APIS {
        let outcome = run_with_key(api, KEY, vec![raw(401, &[], &format!("bad key {KEY}, not {KEY}"))]).await;
        match outcome {
            Err(ProviderError::Status { code: 401, body }) => assert_eq!(body, "bad key [api key], not [api key]"),
            other => panic!("{api:?}: {other:?}"),
        }
        let overflow = format!("prompt is too long for key {KEY}");
        match run_with_key(api, KEY, vec![raw(400, &[], &overflow)]).await {
            Err(ProviderError::Overflow(body)) => assert_eq!(body, "prompt is too long for key [api key]"),
            other => panic!("{api:?}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn the_api_key_is_replaced_before_the_body_is_cut_to_its_longest_length() {
    // The key starts inside the kept part and ends beyond it: cutting first would leave its start.
    let body = format!("{}{KEY}", "x".repeat(1990));
    for api in APIS {
        match run_with_key(api, KEY, vec![raw(401, &[], &body)]).await {
            Err(ProviderError::Status { body, .. }) => {
                assert!(body.ends_with("xxx[api key]") && !body.contains("sk-"), "{api:?}: {body}")
            }
            other => panic!("{api:?}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn the_api_key_in_an_error_event_of_the_stream_is_replaced() {
    let openai = format!(r#"{{"error":{{"message":"key {KEY} is unknown","code":401}}}}"#);
    let anthropic =
        format!(r#"{{"type":"error","error":{{"type":"authentication_error","message":"key {KEY} is unknown"}}}}"#);
    for (api, frame) in [(Api::Openai, openai), (Api::Anthropic, anthropic)] {
        match run_with_key(api, KEY, vec![Reply::Sse(vec![frame])]).await {
            Err(ProviderError::Status { code: 401, body }) => {
                assert!(body.contains("key [api key] is unknown") && !body.contains(KEY), "{api:?}: {body}")
            }
            other => panic!("{api:?}: {other:?}"),
        }
        let broken = format!("not json {KEY}");
        match run_with_key(api, KEY, vec![Reply::Sse(vec![broken])]).await {
            Err(ProviderError::Protocol(text)) => {
                assert!(text.contains("not json [api key]") && !text.contains(KEY), "{api:?}: {text}")
            }
            other => panic!("{api:?}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn an_unknown_stop_reason_is_shown_without_the_api_key_and_cut_to_200_characters() {
    let reason = format!("{}{KEY}{}", "x".repeat(190), "y".repeat(100));
    let shown = format!("`{}[api key]y`", "x".repeat(190));
    let openai = format!(r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"{reason}"}}]}}"#);
    match run_with_key(Api::Openai, KEY, vec![Reply::Sse(vec![openai])]).await {
        Err(ProviderError::Protocol(text)) => {
            assert_eq!(text, format!("the server ended the reply with {shown}"));
        }
        other => panic!("{other:?}"),
    }
    let stop = |delta: &str| {
        let start = r#"{"type":"message_start","message":{"model":"m","usage":{"input_tokens":1}}}"#.to_string();
        let delta = format!(r#"{{"type":"message_delta","delta":{delta},"usage":{{"output_tokens":1}}}}"#);
        Reply::Sse(vec![start, delta, r#"{"type":"message_stop"}"#.to_string()])
    };
    let error = |outcome| match outcome {
        Ok(Message::Assistant { stop: StopReason::Error, error: Some(error), .. }) => error,
        other => panic!("{other:?}"),
    };
    let unknown = stop(&format!(r#"{{"stop_reason":"{reason}"}}"#));
    assert_eq!(
        error(run_with_key(Api::Anthropic, KEY, vec![unknown]).await),
        format!("The model ended the reply with {shown}.")
    );
    let refusal = stop(&format!(r#"{{"stop_reason":"refusal","stop_details":{{"category":"{reason}"}}}}"#));
    assert_eq!(
        error(run_with_key(Api::Anthropic, KEY, vec![refusal]).await),
        format!("The model declined the request ({}[api key]y).", "x".repeat(190))
    );
}

#[tokio::test]
async fn an_empty_or_absent_api_key_replaces_nothing() {
    for api in APIS {
        match run_with_key(api, "", vec![raw(401, &[], "no key given")]).await {
            Err(ProviderError::Status { body, .. }) => assert_eq!(body, "no key given", "{api:?}"),
            other => panic!("{api:?}: {other:?}"),
        }
        let (_, outcome, _) = run(api, 0, vec![raw(401, &[], "no key given")]).await;
        match outcome {
            Err(ProviderError::Status { body, .. }) => assert_eq!(body, "no key given", "{api:?}"),
            other => panic!("{api:?}: {other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_ends_before_any_event_is_retried_as_a_connection_failure() {
    for api in APIS {
        let script = vec![Reply::Sse(vec![]), Reply::Text("Hello".into())];
        let (server, outcome, events) = run(api, 0, script).await;
        assert_eq!(assistant(&outcome.unwrap()), ([text("Hello")].as_slice(), StopReason::Stop), "{api:?}");
        assert_eq!(retries(&events), [retry(1, 2000, "connection failed")], "{api:?}");
        assert_eq!(server.requests().len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_never_sends_an_event_ends_as_a_connect_error_naming_the_url() {
    for api in APIS {
        let (server, outcome, events) = run(api, 0, vec![Reply::Sse(vec![]); 3]).await;
        match outcome {
            Err(ProviderError::Connect(text)) => {
                let expected = format!("{}/{}: the server closed the stream before any event", server.url(), path(api));
                assert_eq!(text, expected, "{api:?}");
            }
            other => panic!("{api:?}: {other:?}"),
        }
        assert_eq!(retries(&events).len(), 2, "{api:?}");
    }
}
