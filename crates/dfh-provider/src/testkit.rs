//! Helpers for tests, here and in the crates above this one.
#![allow(clippy::expect_used)] // test helpers: a failure here is a failed test

use serde::Serialize;
use serde_json::Value;

fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// The compact JSON of `value` with object keys sorted at every depth.
pub fn canonical<T: Serialize>(value: &T) -> String {
    let value = serde_json::to_value(value).expect("serialisable");
    serde_json::to_string(&sorted(value)).expect("a JSON value prints")
}

// ---------------------------------------------------------------------------------------------
// The scripted fake model server.
// ---------------------------------------------------------------------------------------------

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

/// What the fake server answers to one request.
#[derive(Debug, Clone)]
pub enum Reply {
    /// A streamed text answer, in the wire format the request path implies.
    Text(String),
    /// Streamed tool calls: (name, raw argument text).
    ToolCalls(Vec<(String, String)>),
    /// A plain HTTP answer.
    Raw { status: u16, headers: Vec<(String, String)>, body: String },
    /// `data: <s>\n\n` frames, verbatim, then the connection closes.
    Sse(Vec<String>),
    /// Accept, read the request, send nothing, keep the socket open until the server is dropped.
    Stall,
    /// One text delta per piece with `pause` slept after each, then a normal finish.
    Slow(Vec<String>, Duration),
}

/// One request as it arrived.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    /// The value of a header, the name compared without regard to case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn is_models(&self) -> bool {
        self.method == "GET" && route(&self.path).ends_with("/models")
    }

    /// A request the script answers: a POST to a path ending `/chat/completions` or `/messages`.
    fn is_scripted(&self) -> bool {
        let path = route(&self.path);
        self.method == "POST" && (path.ends_with("/chat/completions") || path.ends_with("/messages"))
    }
}

#[derive(Default)]
struct State {
    script: VecDeque<Reply>,
    requests: Vec<RecordedRequest>,
}

/// A scripted model server on loopback. It stops when dropped.
pub struct FakeServer {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    accept: JoinHandle<()>,
}

impl FakeServer {
    /// Bind `127.0.0.1:0` and serve `script` in order, one reply per request.
    pub async fn start(script: Vec<Reply>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("local address");
        let state = Arc::new(Mutex::new(State { script: script.into(), requests: Vec::new() }));
        let shared = Arc::clone(&state);
        // The accept task owns the connection tasks: aborting it aborts them (and so closes a stalled socket).
        let accept = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                while connections.try_join_next().is_some() {}
                let shared = Arc::clone(&shared);
                connections.spawn(async move {
                    let _ = serve(stream, shared).await;
                });
            }
        });
        FakeServer { addr, state, accept }
    }

    /// The base URL; the client appends `/chat/completions`, `/messages` or `/models`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The JSON bodies received, in order (only the requests the script answered: `GET /models` and
    /// requests to other paths are excluded).
    #[must_use]
    pub fn requests(&self) -> Vec<Value> {
        self.raw_requests()
            .iter()
            .filter(|r| r.is_scripted())
            .map(|r| serde_json::from_slice(&r.body).unwrap_or(Value::Null))
            .collect()
    }

    /// Every request received, with its headers and exact body bytes (`GET /models` included).
    #[must_use]
    pub fn raw_requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("state lock").requests.clone()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn route(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

async fn read_request(stream: &mut TcpStream) -> std::io::Result<RecordedRequest> {
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        more(stream, &mut buf).await?;
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut rest = buf[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or("").split(' ');
    let method = request_line.next().unwrap_or("").to_string();
    let path = request_line.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    let mut request = RecordedRequest { method, path, headers, body: Vec::new() };
    let chunked = request.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        loop {
            let line_end = loop {
                if let Some(i) = find(&rest, b"\r\n") {
                    break i;
                }
                more(stream, &mut rest).await?;
            };
            let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            rest.drain(..line_end + 2);
            if size == 0 {
                break; // trailers are not read; the connection closes after the answer
            }
            while rest.len() < size + 2 {
                more(stream, &mut rest).await?;
            }
            request.body.extend_from_slice(&rest[..size]);
            rest.drain(..size + 2);
        }
    } else {
        let length: usize = request.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        while rest.len() < length {
            more(stream, &mut rest).await?;
        }
        rest.truncate(length);
        request.body = rest;
    }
    Ok(request)
}

const INPUT_TOKENS: u64 = 100;
const OUTPUT_TOKENS: u64 = 20;

/// One piece of a streamed answer; `pause` is slept after it is flushed.
struct Frame {
    bytes: String,
    pause: Option<Duration>,
}

fn data(value: &Value) -> String {
    format!("data: {value}\n\n")
}

fn event(name: &str, value: &Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

/// `text` in `parts` pieces cut at char boundaries (empty pieces dropped).
fn split(text: &str, parts: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let size = chars.len().div_ceil(parts).max(1);
    chars.chunks(size).map(|c| c.iter().collect()).collect()
}

fn frames(anthropic: bool, reply: &Reply) -> Vec<Frame> {
    let plain = |bytes: String| Frame { bytes, pause: None };
    match reply {
        Reply::Sse(items) => items.iter().map(|s| plain(format!("data: {s}\n\n"))).collect(),
        Reply::Text(text) => text_frames(anthropic, split(text, 3), None),
        Reply::Slow(pieces, pause) => text_frames(anthropic, pieces.clone(), Some(*pause)),
        Reply::ToolCalls(calls) => tool_frames(anthropic, calls),
        Reply::Raw { .. } | Reply::Stall => Vec::new(),
    }
}

fn text_frames(anthropic: bool, pieces: Vec<String>, pause: Option<Duration>) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut push = |bytes: String, pause: Option<Duration>| out.push(Frame { bytes, pause });
    if anthropic {
        push(message_start(), None);
        push(
            event(
                "content_block_start",
                &serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            ),
            None,
        );
        for piece in pieces {
            let delta =
                serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":piece}});
            push(event("content_block_delta", &delta), pause);
        }
        push(event("content_block_stop", &serde_json::json!({"type":"content_block_stop","index":0})), None);
        message_end("end_turn", &mut push);
    } else {
        for (i, piece) in pieces.into_iter().enumerate() {
            let delta = if i == 0 {
                serde_json::json!({"role":"assistant","content":piece})
            } else {
                serde_json::json!({"content":piece})
            };
            let chunk = serde_json::json!({"id":"fake","object":"chat.completion.chunk","model":"fake",
                "choices":[{"index":0,"delta":delta,"finish_reason":null}]});
            push(data(&chunk), pause);
        }
        chat_end("stop", &mut push);
    }
    out
}

fn tool_frames(anthropic: bool, calls: &[(String, String)]) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut push = |bytes: String, pause: Option<Duration>| out.push(Frame { bytes, pause });
    if anthropic {
        push(message_start(), None);
        for (i, (name, args)) in calls.iter().enumerate() {
            let start = serde_json::json!({"type":"content_block_start","index":i,
                "content_block":{"type":"tool_use","id":format!("toolu_{}", i + 1),"name":name,"input":{}}});
            push(event("content_block_start", &start), None);
            for half in split(args, 2) {
                let delta = serde_json::json!({"type":"content_block_delta","index":i,
                    "delta":{"type":"input_json_delta","partial_json":half}});
                push(event("content_block_delta", &delta), None);
            }
            push(event("content_block_stop", &serde_json::json!({"type":"content_block_stop","index":i})), None);
        }
        message_end("tool_use", &mut push);
    } else {
        for (i, (name, args)) in calls.iter().enumerate() {
            let role = if i == 0 { Some("assistant") } else { None };
            let start = serde_json::json!({"id":"fake","object":"chat.completion.chunk","model":"fake","choices":[{"index":0,
                "delta":{"role":role,"tool_calls":[{"index":i,"id":format!("call_{}", i + 1),"type":"function",
                    "function":{"name":name,"arguments":""}}]},"finish_reason":null}]});
            push(data(&start), None);
            for half in split(args, 2) {
                let chunk = serde_json::json!({"id":"fake","object":"chat.completion.chunk","model":"fake","choices":[{"index":0,
                    "delta":{"tool_calls":[{"index":i,"function":{"arguments":half}}]},"finish_reason":null}]});
                push(data(&chunk), None);
            }
        }
        chat_end("tool_calls", &mut push);
    }
    out
}

fn message_start() -> String {
    event(
        "message_start",
        &serde_json::json!({"type":"message_start","message":{"id":"msg_fake","type":"message","role":"assistant",
            "model":"fake","content":[],"stop_reason":null,"stop_sequence":null,
            "usage":{"input_tokens":INPUT_TOKENS,"output_tokens":1}}}),
    )
}

fn message_end(stop_reason: &str, push: &mut impl FnMut(String, Option<Duration>)) {
    let delta = serde_json::json!({"type":"message_delta","delta":{"stop_reason":stop_reason,"stop_sequence":null},
        "usage":{"output_tokens":OUTPUT_TOKENS}});
    push(event("message_delta", &delta), None);
    push(event("message_stop", &serde_json::json!({"type":"message_stop"})), None);
}

fn chat_end(finish_reason: &str, push: &mut impl FnMut(String, Option<Duration>)) {
    let finish = serde_json::json!({"id":"fake","object":"chat.completion.chunk","model":"fake",
        "choices":[{"index":0,"delta":{},"finish_reason":finish_reason}]});
    push(data(&finish), None);
    let usage = serde_json::json!({"id":"fake","object":"chat.completion.chunk","model":"fake","choices":[],
        "usage":{"prompt_tokens":INPUT_TOKENS,"completion_tokens":OUTPUT_TOKENS,"total_tokens":INPUT_TOKENS + OUTPUT_TOKENS}});
    push(data(&usage), None);
    push("data: [DONE]\n\n".to_string(), None);
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        529 => "Overloaded",
        _ => "Status",
    }
}

async fn write_plain(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &str,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
        head.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    head.push_str("connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

/// The answer to `GET /models`: the id the fake reports in its replies and the one the tests above this crate
/// configure, so a client finds its own model in the list whichever of the two it asks for.
const MODELS: &str = r#"{"data":[{"id":"fake"},{"id":"fake-model"}]}"#;

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let request = read_request(&mut stream).await?;
    let models = request.is_models();
    let scripted = request.is_scripted();
    let anthropic = route(&request.path).ends_with("/messages");
    let reply = {
        let mut state = state.lock().expect("state lock");
        state.requests.push(request);
        if scripted { Some(state.script.pop_front()) } else { None }
    };
    let json = [("content-type".to_string(), "application/json".to_string())];
    let reply = match reply {
        None if models => return write_plain(&mut stream, 200, &json, MODELS).await,
        None => {
            let plain = [("content-type".to_string(), "text/plain".to_string())];
            return write_plain(&mut stream, 404, &plain, "fake server: no such route").await;
        }
        Some(None) => {
            let plain = [("content-type".to_string(), "text/plain".to_string())];
            return write_plain(&mut stream, 500, &plain, "fake server: script exhausted").await;
        }
        Some(Some(reply)) => reply,
    };
    match &reply {
        Reply::Raw { status, headers, body } => write_plain(&mut stream, *status, headers, body).await,
        Reply::Stall => std::future::pending().await,
        _ => {
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\nconnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).await?;
            for frame in frames(anthropic, &reply) {
                stream.write_all(frame.bytes.as_bytes()).await?;
                stream.flush().await?;
                if let Some(pause) = frame.pause {
                    tokio::time::sleep(pause).await;
                }
            }
            stream.shutdown().await
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Send one request and read the whole answer; returns (status, head, body).
    async fn http(server: &FakeServer, method: &str, path: &str, body: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nhost: fake\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8(answer).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_string(), body.to_string())
    }

    fn frames_of(body: &str) -> Vec<&str> {
        body.split("\n\n").filter(|f| !f.is_empty()).collect()
    }

    /// The text of a chat-completions stream, the delta pieces joined.
    fn chat_text(body: &str) -> String {
        frames_of(body)
            .iter()
            .filter(|f| !f.ends_with("[DONE]"))
            .filter_map(|f| serde_json::from_str::<Value>(payload(f)).ok())
            .filter_map(|v| v["choices"][0]["delta"]["content"].as_str().map(String::from))
            .collect()
    }

    fn payload(frame: &str) -> &str {
        frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()
    }

    #[tokio::test]
    async fn a_text_reply_is_streamed_in_chat_completions_format() {
        let server = FakeServer::start(vec![Reply::Text("hello there".into())]).await;
        let (status, head, body) = http(&server, "POST", "/chat/completions", "{}").await;
        assert_eq!(status, 200);
        assert!(head.to_lowercase().contains("content-type: text/event-stream"));
        let frames = frames_of(&body);
        assert_eq!(frames.last().copied(), Some("data: [DONE]"));
        let values: Vec<Value> =
            frames[..frames.len() - 1].iter().map(|f| serde_json::from_str(payload(f)).unwrap()).collect();
        let text: String = values.iter().filter_map(|v| v["choices"][0]["delta"]["content"].as_str()).collect();
        assert_eq!(text, "hello there");
        assert_eq!(values.iter().filter(|v| v["choices"][0]["delta"]["content"].is_string()).count(), 3);
        let finish = values.iter().position(|v| v["choices"][0]["finish_reason"] == "stop").unwrap();
        let usage = values.iter().position(|v| v["usage"].is_object()).unwrap();
        assert!(finish < usage);
        assert_eq!(values[usage]["usage"]["prompt_tokens"], 100);
        assert_eq!(values[usage]["usage"]["completion_tokens"], 20);
    }

    #[tokio::test]
    async fn the_same_reply_on_messages_is_in_anthropic_format() {
        let server = FakeServer::start(vec![Reply::Text("hello there".into())]).await;
        let (status, _, body) = http(&server, "POST", "/messages", "{}").await;
        assert_eq!(status, 200);
        let names: Vec<&str> =
            frames_of(&body).iter().map(|f| f.lines().next().unwrap().strip_prefix("event: ").unwrap()).collect();
        assert_eq!(
            names,
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop"
            ]
        );
        let values: Vec<Value> = frames_of(&body).iter().map(|f| serde_json::from_str(payload(f)).unwrap()).collect();
        for (name, value) in names.iter().zip(&values) {
            assert_eq!(value["type"], *name);
        }
        let text: String = values.iter().filter_map(|v| v["delta"]["text"].as_str()).collect();
        assert_eq!(text, "hello there");
        assert_eq!(values[6]["delta"]["stop_reason"], "end_turn");
        assert_eq!(values[6]["usage"]["output_tokens"], 20);
    }

    #[tokio::test]
    async fn tool_calls_are_streamed_with_their_arguments_split_in_two() {
        let calls = vec![("read".to_string(), r#"{"path":"a"}"#.to_string()), ("ls".to_string(), "{}".to_string())];
        let server = FakeServer::start(vec![Reply::ToolCalls(calls.clone()), Reply::ToolCalls(calls)]).await;

        let (_, _, body) = http(&server, "POST", "/chat/completions", "{}").await;
        let values: Vec<Value> = frames_of(&body)
            .iter()
            .filter(|f| !f.ends_with("[DONE]"))
            .map(|f| serde_json::from_str(payload(f)).unwrap())
            .collect();
        let mut ids = Vec::new();
        let mut args = [String::new(), String::new()];
        let mut fragments = 0;
        for call in values.iter().filter_map(|v| v["choices"][0]["delta"]["tool_calls"].get(0)) {
            let index = call["index"].as_u64().unwrap() as usize;
            if let Some(id) = call["id"].as_str() {
                ids.push((id.to_string(), call["function"]["name"].as_str().unwrap().to_string()));
            }
            if let Some(piece) = call["function"]["arguments"].as_str().filter(|p| !p.is_empty()) {
                args[index].push_str(piece);
                fragments += 1;
            }
        }
        assert_eq!(ids, [("call_1".into(), "read".into()), ("call_2".into(), "ls".into())]);
        assert_eq!(args, [r#"{"path":"a"}"#.to_string(), "{}".to_string()]);
        assert_eq!(fragments, 4);
        assert!(values.iter().any(|v| v["choices"][0]["finish_reason"] == "tool_calls"));

        let (_, _, body) = http(&server, "POST", "/messages", "{}").await;
        let values: Vec<Value> = frames_of(&body).iter().map(|f| serde_json::from_str(payload(f)).unwrap()).collect();
        let starts: Vec<&Value> = values.iter().filter(|v| v["type"] == "content_block_start").collect();
        assert_eq!(starts[0]["content_block"]["id"], "toolu_1");
        assert_eq!(starts[1]["content_block"]["id"], "toolu_2");
        let first: String =
            values.iter().filter(|v| v["index"] == 0).filter_map(|v| v["delta"]["partial_json"].as_str()).collect();
        assert_eq!(first, r#"{"path":"a"}"#);
        assert!(values.iter().any(|v| v["delta"]["stop_reason"] == "tool_use"));
    }

    #[tokio::test]
    async fn replies_are_served_in_script_order_and_requests_are_recorded() {
        let server = FakeServer::start(vec![Reply::Text("one".into()), Reply::Text("two".into())]).await;
        let (_, _, first) = http(&server, "POST", "/chat/completions", r#"{"n":1}"#).await;
        let (_, _, second) = http(&server, "POST", "/chat/completions", r#"{"n":2}"#).await;
        assert_eq!(chat_text(&first), "one");
        assert_eq!(chat_text(&second), "two");
        assert_eq!(server.requests(), [serde_json::json!({"n":1}), serde_json::json!({"n":2})]);
        let raw = server.raw_requests();
        assert_eq!(raw[0].path, "/chat/completions");
        assert_eq!(raw[0].body, br#"{"n":1}"#);
        assert_eq!(raw[0].header("Content-Type"), Some("application/json"));
    }

    #[tokio::test]
    async fn a_raw_reply_sends_its_status_headers_and_body() {
        let server = FakeServer::start(vec![Reply::Raw {
            status: 429,
            headers: vec![("retry-after".into(), "7".into())],
            body: r#"{"error":"slow down"}"#.into(),
        }])
        .await;
        let (status, head, body) = http(&server, "POST", "/messages", "{}").await;
        assert_eq!(status, 429);
        assert!(head.contains("retry-after: 7"));
        assert_eq!(body, r#"{"error":"slow down"}"#);
    }

    #[tokio::test]
    async fn an_exhausted_script_answers_500_with_a_clear_body() {
        let server = FakeServer::start(vec![]).await;
        let (status, _, body) = http(&server, "POST", "/chat/completions", "{}").await;
        assert_eq!(status, 500);
        assert_eq!(body, "fake server: script exhausted");
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn only_the_known_routes_are_served_and_others_do_not_consume_the_script() {
        let server = FakeServer::start(vec![Reply::Text("kept".into())]).await;
        for (method, path) in
            [("POST", "/other"), ("GET", "/chat/completions"), ("POST", "/models"), ("GET", "/messages")]
        {
            let (status, _, _) = http(&server, method, path, "{}").await;
            assert_eq!(status, 404, "{method} {path}");
        }
        assert!(server.requests().is_empty());
        assert_eq!(server.raw_requests().len(), 4);
        let (status, _, body) = http(&server, "POST", "/v1/chat/completions", "{}").await;
        assert_eq!(status, 200);
        assert_eq!(chat_text(&body), "kept");
    }

    #[tokio::test]
    async fn the_first_chat_chunk_carries_the_assistant_role() {
        let server =
            FakeServer::start(vec![Reply::Text("abc".into()), Reply::ToolCalls(vec![("ls".into(), "{}".into())])])
                .await;
        for _ in 0..2 {
            let (_, _, body) = http(&server, "POST", "/chat/completions", "{}").await;
            let first: Value = serde_json::from_str(payload(frames_of(&body)[0])).unwrap();
            assert_eq!(first["choices"][0]["delta"]["role"], "assistant");
        }
    }

    #[tokio::test]
    async fn models_lists_the_fake_models() {
        let server = FakeServer::start(vec![Reply::Text("kept".into())]).await;
        for path in ["/models", "/v1/models"] {
            let (status, _, body) = http(&server, "GET", path, "").await;
            assert_eq!(status, 200);
            assert_eq!(body, r#"{"data":[{"id":"fake"},{"id":"fake-model"}]}"#);
        }
        assert!(server.requests().is_empty());
        assert_eq!(server.raw_requests().len(), 2);
        let (_, _, body) = http(&server, "POST", "/chat/completions", "{}").await;
        assert_eq!(chat_text(&body), "kept", "the script was not consumed by /models");
    }

    #[tokio::test]
    async fn an_sse_reply_sends_each_string_as_a_data_frame_verbatim() {
        let pieces = vec![r#"{"type":"ping"}"#.to_string(), "not json".to_string()];
        let server = FakeServer::start(vec![Reply::Sse(pieces.clone()), Reply::Sse(pieces)]).await;
        for path in ["/chat/completions", "/messages"] {
            let (status, _, body) = http(&server, "POST", path, "{}").await;
            assert_eq!(status, 200);
            assert_eq!(body, "data: {\"type\":\"ping\"}\n\ndata: not json\n\n");
        }
    }

    #[tokio::test]
    async fn a_stall_reply_accepts_the_request_and_sends_nothing() {
        let server = FakeServer::start(vec![Reply::Stall]).await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(b"POST /messages HTTP/1.1\r\ncontent-length: 2\r\n\r\n{}").await.unwrap();
        let mut buf = [0u8; 64];
        let outcome = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
        assert!(outcome.is_err(), "the server must neither answer nor close");
        assert_eq!(server.requests().len(), 1, "the request is recorded");
        drop(server);
        assert_eq!(stream.read(&mut buf).await.unwrap_or(0), 0, "dropping the server closes the socket");
    }

    #[tokio::test]
    async fn a_slow_reply_pauses_between_its_pieces_and_then_finishes() {
        let pause = Duration::from_millis(150);
        let server = FakeServer::start(vec![Reply::Slow(vec!["aa".into(), "bb".into(), "cc".into()], pause)]).await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(b"POST /chat/completions HTTP/1.1\r\ncontent-length: 2\r\n\r\n{}").await.unwrap();
        let begin = Instant::now();
        let mut arrivals: Vec<(&str, Duration)> = Vec::new();
        let mut all = String::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            let chunk = String::from_utf8_lossy(&buf[..n]).into_owned();
            for piece in ["aa", "bb", "cc"] {
                if chunk.contains(&format!("\"content\":\"{piece}\"")) {
                    arrivals.push((piece, begin.elapsed()));
                }
            }
            all.push_str(&chunk);
        }
        let names: Vec<&str> = arrivals.iter().map(|a| a.0).collect();
        assert_eq!(names, ["aa", "bb", "cc"]);
        let slack = Duration::from_millis(30);
        assert!(arrivals[1].1 - arrivals[0].1 + slack >= pause);
        assert!(arrivals[2].1 - arrivals[1].1 + slack >= pause);
        assert!(all.contains("\"finish_reason\":\"stop\"") && all.ends_with("data: [DONE]\n\n"));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn the_server_works_on_a_current_thread_runtime_with_paused_time() {
        let server = FakeServer::start(vec![Reply::Text("ok".into())]).await;
        let (status, _, body) = http(&server, "POST", "/chat/completions", "{}").await;
        assert_eq!(status, 200);
        assert!(body.ends_with("data: [DONE]\n\n"));
    }

    #[tokio::test]
    async fn a_chunked_request_body_is_decoded() {
        let server = FakeServer::start(vec![Reply::Text("ok".into())]).await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream
            .write_all(b"POST /messages HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n5;x=y\r\n:123}\r\n0\r\n\r\n")
            .await
            .unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.unwrap();
        assert_eq!(server.requests(), [serde_json::json!({"a":123})]);
    }
}
