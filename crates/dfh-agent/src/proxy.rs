//! The harness end of network calls: an HTTP proxy on a Unix socket that decides every connection (spec 5.5, D15).

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::allow::{AllowFile, Rule, Scope};
use crate::approval::{Answer, ApprovalRecord, Approver, Asked, Question, QuestionKind, ask_and_log};
use crate::error::{AgentError, Result};
use crate::policy::{Decision, NetworkMode, PolicyRequest, Profile, Rules, TUNNEL_PORT, decide};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Resolver = Arc<dyn Fn(String, u16) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> + Send + Sync>;

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_CHUNK_LINE: u64 = 4096;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Headers never forwarded from the client. The proxy writes its own `Host`, framing and `Connection: close`, so a
/// header listed in `Connection` cannot remove the framing of a body that is still forwarded.
const DROPPED: [&str; 11] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "host",
    "content-length",
    "transfer-encoding",
];

#[derive(Clone)]
pub struct ProxyConfig {
    pub socket: PathBuf,
    pub call: String,
    pub mode: NetworkMode,
    pub profile: Profile,
    pub allow: AllowFile,
    pub approver: Arc<dyn Approver>,
    /// Writes a connection's `net` entry; the future ends once it is written.
    pub log: Arc<dyn Fn(NetRecord) -> BoxFuture<'static, ()> + Send + Sync>,
    /// Writes an `approval` entry; the future ends once it is written, before the answer is used.
    pub approvals: Arc<dyn Fn(ApprovalRecord) -> BoxFuture<'static, ()> + Send + Sync>,
    pub cancel: CancellationToken,
    pub resolver: Resolver,
    pub classify: fn(IpAddr) -> bool,
    pub question_timeout: Duration,
    /// The next approval id (`a<N>`, D10); the session owns the counter.
    pub question_id: Arc<dyn Fn() -> String + Send + Sync>,
}

/// `tokio::net::lookup_host`, the resolver outside tests.
pub fn system_resolver() -> Resolver {
    Arc::new(|host: String, port: u16| {
        Box::pin(async move { Ok(tokio::net::lookup_host((host.as_str(), port)).await?.collect()) })
    })
}

/// The `net` entry of I3, field for field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetRecord {
    pub call: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub address: Option<String>,
    pub decision: &'static str,
    pub by: &'static str,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

/// A running proxy. Dropping it stops accepting and ends every connection without waiting; `stop` also waits.
pub struct Proxy {
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
    socket: PathBuf,
}

impl Proxy {
    /// Must be called inside a tokio runtime. The socket's directory decides who can connect.
    pub fn start(config: ProxyConfig) -> Result<Proxy> {
        let socket = config.socket.clone();
        let listener =
            UnixListener::bind(&socket).map_err(|source| AgentError::ProxyListen { path: socket.clone(), source })?;
        let stop = config.cancel.child_token();
        let shared = Arc::new(Shared { config, stop: stop.clone() });
        let task = tokio::spawn(accept_loop(listener, shared));
        Ok(Proxy { stop, task: Some(task), socket })
    }

    /// Ends every open connection, waits until each has written its `net` record, and removes the socket.
    pub async fn stop(mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

struct Shared {
    config: ProxyConfig,
    stop: CancellationToken,
}

async fn accept_loop(listener: UnixListener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = shared.stop.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve(stream, shared.clone()));
                }
                Err(error) => {
                    // Out of descriptors and the like: back off instead of spinning.
                    tracing::warn!(%error, "the network proxy could not accept a connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// What one connection did, for its `net` record.
struct Meter {
    host: Option<String>,
    port: Option<u16>,
    address: Option<String>,
    decision: &'static str,
    by: &'static str,
    up: u64,
    down: u64,
}

async fn serve(mut client: UnixStream, shared: Arc<Shared>) {
    let started = Instant::now();
    let mut meter = Meter { host: None, port: None, address: None, decision: "deny", by: "invalid", up: 0, down: 0 };
    handle(&mut client, &shared, &mut meter).await;
    (shared.config.log)(NetRecord {
        call: shared.config.call.clone(),
        host: meter.host,
        port: meter.port,
        address: meter.address,
        decision: meter.decision,
        by: meter.by,
        bytes_up: meter.up,
        bytes_down: meter.down,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
    .await;
}

/// A refusal: the status line, the `policy.by` and the one-line body.
struct Refusal {
    status: u16,
    by: &'static str,
    reason: String,
}

impl Refusal {
    fn invalid(reason: impl Into<String>) -> Refusal {
        Refusal { status: 400, by: "invalid", reason: reason.into() }
    }

    fn forbidden(by: &'static str, reason: impl Into<String>) -> Refusal {
        Refusal { status: 403, by, reason: reason.into() }
    }
}

async fn handle(client: &mut UnixStream, shared: &Shared, meter: &mut Meter) {
    let stop = &shared.stop;
    let buffer = match stop.run_until_cancelled(tokio::time::timeout(HEAD_TIMEOUT, read_head(client))).await {
        None => {
            meter.by = "withdrawn";
            return;
        }
        Some(Err(_elapsed)) => {
            let reason = format!("No complete request arrived within {} seconds.", HEAD_TIMEOUT.as_secs());
            respond(client, 408, &reason).await;
            return;
        }
        Some(Ok(Err(None))) => return, // closed or failed before a request: nothing to answer
        Some(Ok(Err(Some(refusal)))) => {
            respond(client, refusal.status, &refusal.reason).await;
            return;
        }
        Some(Ok(Ok(buffer))) => buffer,
    };
    let request = match parse_request(&buffer) {
        Ok(request) => request,
        Err(refusal) => {
            respond(client, refusal.status, &refusal.reason).await;
            return;
        }
    };
    meter.host = Some(request.target.host.clone());
    meter.port = Some(request.target.port);

    let is_tunnel = matches!(request.kind, Kind::Connect);
    let origin = match authorize(shared, &request.target, is_tunnel, meter).await {
        Ok(address) => match connect(stop, address, &request.target).await {
            Ok(origin) => origin,
            Err(None) => return,
            // The policy allowed the connection; its record keeps the allow, with no bytes.
            Err(Some(refusal)) => {
                respond(client, refusal.status, &refusal.reason).await;
                return;
            }
        },
        Err(refusal) => {
            meter.decision = "deny";
            meter.by = refusal.by;
            respond(client, refusal.status, &refusal.reason).await;
            return;
        }
    };
    let leftover = &buffer[request.head_len..];
    match request.kind {
        Kind::Connect => tunnel(client, origin, leftover, stop, meter).await,
        Kind::Forward { head, body } => forward(client, origin, &head, body, leftover, stop, meter).await,
    }
}

/// Reads until the end of the request head. `Err(None)`: the client closed or failed before sending a request.
async fn read_head(client: &mut UnixStream) -> std::result::Result<Vec<u8>, Option<Refusal>> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let room = MAX_HEAD - buffer.len();
        let n = match client.read(&mut chunk[..room.min(4096)]).await {
            Ok(0) | Err(_) if buffer.is_empty() => return Err(None),
            Ok(0) => return Err(Some(Refusal::invalid("The request ended before its head was complete."))),
            Err(_) => return Err(None),
            Ok(n) => n,
        };
        buffer.extend_from_slice(&chunk[..n]);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        match httparse::Request::new(&mut headers).parse(&buffer) {
            Ok(httparse::Status::Complete(_)) => return Ok(buffer),
            Ok(httparse::Status::Partial) if buffer.len() >= MAX_HEAD => {
                return Err(Some(Refusal::invalid("The request head is larger than 16 KiB.")));
            }
            Ok(httparse::Status::Partial) => {}
            Err(error) => return Err(Some(Refusal::invalid(format!("The request is not valid HTTP ({error})")))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
}

impl Target {
    /// `host:port`, with brackets around an IPv6 address.
    fn subject(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn host_header(&self) -> String {
        match (self.port, self.host.contains(':')) {
            (80, false) => self.host.clone(),
            (80, true) => format!("[{}]", self.host),
            _ => self.subject(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    Empty,
    Length(u64),
    Chunked,
}

#[derive(Debug)]
enum Kind {
    Connect,
    Forward { head: Vec<u8>, body: Body },
}

#[derive(Debug)]
struct Request {
    target: Target,
    kind: Kind,
    head_len: usize,
}

fn parse_request(buffer: &[u8]) -> std::result::Result<Request, Refusal> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    let head_len = match parsed.parse(buffer) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err(Refusal::invalid("The request is not valid HTTP.")),
    };
    let (Some(method), Some(path), Some(version)) = (parsed.method, parsed.path, parsed.version) else {
        return Err(Refusal::invalid("The request is not valid HTTP."));
    };
    if method == "CONNECT" {
        let target = parse_authority(path, None)
            .ok_or_else(|| Refusal::invalid("CONNECT needs a target of the form host:port."))?;
        return Ok(Request { target, kind: Kind::Connect, head_len });
    }
    let (target, origin_form) = parse_http_url(path)?;
    let body = body_of(parsed.headers)?;
    let named_by_connection: Vec<String> = parsed
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        .flat_map(|h| {
            String::from_utf8_lossy(h.value).split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>()
        })
        .collect();
    let mut head =
        format!("{method} {origin_form} HTTP/1.{version}\r\nHost: {}\r\n", target.host_header()).into_bytes();
    for header in parsed.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        if DROPPED.contains(&name.as_str()) || named_by_connection.contains(&name) {
            continue;
        }
        head.extend_from_slice(header.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(header.value);
        head.extend_from_slice(b"\r\n");
    }
    match body {
        Body::Empty => {}
        Body::Length(n) => head.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        Body::Chunked => head.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(Request { target, kind: Kind::Forward { head, body }, head_len })
}

/// The framing of the request body (RFC 9112 6.3). Only `Transfer-Encoding: chunked` alone or a Content-Length of
/// plain digits (repeated identical values allowed) is accepted; anything else is refused rather than guessed.
fn body_of(headers: &[httparse::Header]) -> std::result::Result<Body, Refusal> {
    let elements = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .flat_map(|h| String::from_utf8_lossy(h.value).split(',').map(|e| e.trim().to_string()).collect::<Vec<_>>())
            .collect()
    };
    let encodings = elements("transfer-encoding");
    let lengths = elements("content-length");
    if !encodings.is_empty() {
        if !lengths.is_empty() {
            return Err(Refusal::invalid("The request has both Transfer-Encoding and Content-Length."));
        }
        return match encodings.as_slice() {
            [only] if only.eq_ignore_ascii_case("chunked") => Ok(Body::Chunked),
            _ => Err(Refusal::invalid("The proxy accepts a request body only with Transfer-Encoding: chunked alone.")),
        };
    }
    let mut length = None;
    for value in &lengths {
        let n = digits(value, 10).ok_or_else(|| Refusal::invalid("The Content-Length is not a plain number."))?;
        if length.is_some_and(|l| l != n) {
            return Err(Refusal::invalid("The request has conflicting Content-Length values."));
        }
        length = Some(n);
    }
    Ok(length.map_or(Body::Empty, Body::Length))
}

/// A number written only in digits of `radix` (no sign, no white space), as Content-Length and chunk sizes must be.
fn digits(text: &str, radix: u32) -> Option<u64> {
    let all_digits = !text.is_empty() && text.chars().all(|c| c.is_digit(radix));
    if all_digits { u64::from_str_radix(text, radix).ok() } else { None }
}

/// `http://authority/path?query` to the target and the origin-form `/path?query`.
fn parse_http_url(url: &str) -> std::result::Result<(Target, String), Refusal> {
    let not_absolute = || Refusal::invalid("The proxy takes CONNECT host:port or an absolute http:// URL.");
    let scheme_end = url.find("://").ok_or_else(not_absolute)?;
    if !url[..scheme_end].eq_ignore_ascii_case("http") {
        return Err(Refusal::invalid("The proxy forwards only http:// URLs; other schemes go through CONNECT."));
    }
    let rest = &url[scheme_end + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let target = parse_authority(authority, Some(80))
        .ok_or_else(|| Refusal::invalid("The URL does not name a valid host and port."))?;
    let tail = tail.split('#').next().unwrap_or_default();
    let origin_form = match tail.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{tail}"),
        Some(_) => tail.to_string(),
    };
    Ok((target, origin_form))
}

/// `host:port`, `[v6]:port`, or without the port when there is a default. Names are lower-cased; user info is refused.
fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<Target> {
    let port_of = |text: Option<&str>| -> Option<u16> {
        match text {
            None => default_port,
            Some(text) => text.parse().ok().filter(|&port| port != 0),
        }
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (address, after) = rest.split_once(']')?;
        address.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => port_of(None)?,
            _ => port_of(Some(after.strip_prefix(':')?))?,
        };
        (address.to_ascii_lowercase(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port_of(Some(port))?),
            None => (authority, port_of(None)?),
        };
        let valid = !host.is_empty()
            && host.len() <= 253
            && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
        if !valid {
            return None;
        }
        (host.to_ascii_lowercase(), port)
    };
    Some(Target { host, port })
}

/// Without rules every connection that is not public asks: a broken file costs questions, not safety.
async fn load_rules(allow: &AllowFile) -> Rules {
    let allow = allow.clone();
    match tokio::task::spawn_blocking(move || allow.load()).await {
        Ok(Ok(rules)) => rules,
        Ok(Err(error)) => {
            tracing::warn!(%error, "the allow file could not be loaded; deciding connections without its rules");
            Rules::default()
        }
        Err(error) => {
            tracing::warn!(%error, "reading the allow file failed; deciding connections without its rules");
            Rules::default()
        }
    }
}

/// Decides the connection; on allow, the one address that was checked and will be connected to. A listed host is
/// resolved and judged by its addresses like any other, so a name pointed at a private address later still asks.
async fn authorize(
    shared: &Shared,
    target: &Target,
    tunnel: bool,
    meter: &mut Meter,
) -> std::result::Result<SocketAddr, Refusal> {
    let config = &shared.config;
    let rules = load_rules(&config.allow).await;
    let decide_for = |private| {
        let request = PolicyRequest::Connect { host: &target.host, port: target.port, tunnel, private };
        decide(config.profile, config.mode, &rules, &request)
    };
    // The profile and the mode deny before the name is resolved.
    if let Decision::Deny { by, reason } = decide_for(true) {
        return Err(Refusal::forbidden(by, reason));
    }
    let addresses = resolve(shared, target).await?;
    let checked = addresses[0];
    meter.address = Some(checked.ip().to_string());
    let by = match decide_for(addresses.iter().any(|a| (config.classify)(a.ip()))) {
        Decision::Allow { by } => by,
        Decision::Deny { by, reason } => return Err(Refusal::forbidden(by, reason)),
        Decision::Ask => ask(shared, target, tunnel, &addresses).await?,
    };
    meter.decision = "allow";
    meter.by = by;
    Ok(checked)
}

/// The resolver is called at most once per connection; an address literal is not resolved at all.
async fn resolve(shared: &Shared, target: &Target) -> std::result::Result<Vec<SocketAddr>, Refusal> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    let lookup = (shared.config.resolver)(target.host.clone(), target.port);
    let not_found =
        || Refusal { status: 502, by: "not_found", reason: format!("The name {} could not be resolved.", target.host) };
    match shared.stop.run_until_cancelled(tokio::time::timeout(RESOLVE_TIMEOUT, lookup)).await {
        None => Err(Refusal::forbidden("withdrawn", "The network call ended before the connection was decided.")),
        Some(Ok(Ok(addresses))) if !addresses.is_empty() => Ok(addresses),
        Some(_) => Err(not_found()),
    }
}

async fn ask(
    shared: &Shared,
    target: &Target,
    tunnel: bool,
    addresses: &[SocketAddr],
) -> std::result::Result<&'static str, Refusal> {
    let config = &shared.config;
    let subject = target.subject();
    let listed: Vec<String> = addresses.iter().map(|a| a.ip().to_string()).collect();
    let question = Question {
        id: (config.question_id)(),
        kind: QuestionKind::Connect,
        call: config.call.clone(),
        subject: subject.clone(),
        detail: serde_json::json!({ "addresses": listed }),
    };
    let asked = ask_and_log(
        config.approver.as_ref(),
        question,
        Some(config.question_timeout),
        &shared.stop,
        config.approvals.as_ref(),
    )
    .await;
    if let Some(by) = asked.allowed_by() {
        // A rule without a port would not cover a tunnel to another port, so that rule keeps the port.
        let rule = if tunnel && target.port != TUNNEL_PORT { subject.clone() } else { target.host.clone() };
        match asked {
            Asked::Answered(Answer::Directory) => remember(&config.allow, Scope::Directory, rule).await,
            Asked::Answered(Answer::Always) => remember(&config.allow, Scope::Always, rule).await,
            _ => {}
        }
        return Ok(by);
    }
    let nobody = matches!(asked, Asked::Answered(Answer::Deny { .. })) && !config.approver.can_answer();
    let reason = match &asked {
        _ if nobody => format!("Nobody can answer the question about the connection to {subject}, so it was denied."),
        Asked::Answered(Answer::Deny { note: Some(note) }) => {
            format!("The investigator denied the connection to {subject}: {}", note.trim().replace(['\r', '\n'], " "))
        }
        Asked::TimedOut => format!(
            "Nobody answered the question about the connection to {subject} within {} seconds, so it was denied.",
            config.question_timeout.as_secs_f64()
        ),
        Asked::Withdrawn => format!("The question about the connection to {subject} was withdrawn."),
        _ => format!("The investigator denied the connection to {subject}."),
    };
    let by = if nobody { "no_approver" } else { asked.denied_by().unwrap_or("denied") };
    Err(Refusal::forbidden(by, reason))
}

/// The user's allow stands even when it cannot be written down; the failure is a warning.
async fn remember(allow: &AllowFile, scope: Scope, host: String) {
    let (allow, rule) = (allow.clone(), Rule::Host(host.clone()));
    match tokio::task::spawn_blocking(move || allow.add(scope, rule)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, host, "the allowed host could not be written to the allow file"),
        Err(error) => tracing::warn!(%error, host, "writing the allowed host to the allow file failed"),
    }
}

/// `Err(None)`: the proxy stopped while connecting.
async fn connect(
    stop: &CancellationToken,
    address: SocketAddr,
    target: &Target,
) -> std::result::Result<TcpStream, Option<Refusal>> {
    let subject = target.subject();
    match stop.run_until_cancelled(tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))).await {
        None => Err(None),
        Some(Err(_elapsed)) => Err(Some(Refusal {
            status: 504,
            by: "default",
            reason: format!("The connection to {subject} at {address} timed out."),
        })),
        Some(Ok(Err(error))) => Err(Some(Refusal {
            status: 502,
            by: "default",
            reason: format!("The connection to {subject} at {address} failed: {error}."),
        })),
        Some(Ok(Ok(stream))) => Ok(stream),
    }
}

async fn respond(client: &mut UnixStream, status: u16, reason: &str) {
    let text = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        502 => "Bad Gateway",
        _ => "Gateway Timeout",
    };
    let mut body = reason.replace(['\r', '\n'], " ");
    if !body.ends_with('.') {
        body.push('.');
    }
    body.push('\n');
    let response = format!(
        "HTTP/1.1 {status} {text}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(response.as_bytes()).await;
    let _ = client.shutdown().await;
}

/// One direction of a tunnel: copies to the end, counting, then passes the close on.
async fn pump<R, W>(mut reader: R, mut writer: W, counter: &mut u64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buffer[..n]).await?;
        *counter += n as u64;
    }
}

async fn tunnel(
    client: &mut UnixStream,
    mut origin: TcpStream,
    leftover: &[u8],
    stop: &CancellationToken,
    meter: &mut Meter,
) {
    if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() {
        return;
    }
    let (client_read, client_write) = client.split();
    let (origin_read, mut origin_write) = origin.split();
    let Meter { up, down, .. } = meter;
    let upload = async {
        origin_write.write_all(leftover).await?;
        *up += leftover.len() as u64;
        pump(client_read, origin_write, up).await
    };
    // Either side closing ends the tunnel; the close has been passed on by then.
    tokio::select! {
        () = stop.cancelled() => {}
        _ = upload => {}
        _ = pump(origin_read, client_write, down) => {}
    }
}

/// Why the upload of a request stopped early.
enum Upload {
    /// The client's body is malformed or ended early: the request was cut off.
    Client(&'static str),
    /// The origin stopped reading; what it answers is still relayed.
    Origin,
}

/// Sends the rewritten head and exactly one request body, then relays the response until the origin closes. Bytes
/// the client sends after the body (a second request) are never read. A body cut off before any of the response was
/// relayed is answered 400; either way the record's `by` becomes `invalid` while its decision stays the policy's.
async fn forward(
    client: &mut UnixStream,
    mut origin: TcpStream,
    head: &[u8],
    body: Body,
    leftover: &[u8],
    stop: &CancellationToken,
    meter: &mut Meter,
) {
    let cut = {
        let (client_read, client_write) = client.split();
        let (origin_read, mut origin_write) = origin.split();
        let Meter { up, down, .. } = &mut *meter;
        let upload = async {
            send(&mut origin_write, head, up).await?;
            let mut reader = BufReader::new(io::Cursor::new(leftover).chain(client_read));
            match body {
                Body::Empty => {}
                Body::Length(n) => relay_exact(&mut reader, &mut origin_write, n, up).await?,
                Body::Chunked => relay_chunked(&mut reader, &mut origin_write, up).await?,
            }
            origin_write.flush().await.map_err(|_| Upload::Origin)
        };
        let download = pump(origin_read, client_write, down);
        tokio::pin!(upload, download);
        let mut uploaded = false;
        loop {
            tokio::select! {
                () = stop.cancelled() => break None,
                _ = &mut download => break None,
                sent = &mut upload, if !uploaded => match sent {
                    Err(Upload::Client(reason)) => break Some(reason),
                    Ok(()) | Err(Upload::Origin) => uploaded = true,
                },
            }
        }
    };
    if let Some(reason) = cut {
        meter.by = "invalid";
        if meter.down == 0 {
            respond(client, 400, reason).await;
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    counter: &mut u64,
) -> std::result::Result<(), Upload> {
    writer.write_all(bytes).await.map_err(|_| Upload::Origin)?;
    *counter += bytes.len() as u64;
    Ok(())
}

const ENDED_EARLY: &str = "The request body ended before its declared end.";
const BAD_CHUNK: &str = "The chunked request body is malformed.";

/// Relays exactly `n` bytes of the body.
async fn relay_exact<R, W>(reader: &mut R, writer: &mut W, n: u64, counter: &mut u64) -> std::result::Result<(), Upload>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = n;
    while remaining > 0 {
        let available = reader.fill_buf().await.map_err(|_| Upload::Client(ENDED_EARLY))?;
        if available.is_empty() {
            return Err(Upload::Client(ENDED_EARLY));
        }
        let take = available.len().min(usize::try_from(remaining).unwrap_or(usize::MAX));
        send(writer, &available[..take], counter).await?;
        reader.consume(take);
        remaining -= take as u64;
    }
    Ok(())
}

/// Relays a chunked body through its last chunk, and not a byte further. Every line is checked and rewritten:
/// sizes are hex digits only, chunk extensions are dropped, data must end in CRLF, and trailers are read but not
/// forwarded.
async fn relay_chunked<R, W>(reader: &mut R, writer: &mut W, counter: &mut u64) -> std::result::Result<(), Upload>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line(reader).await?;
        let size = line.split(|&b| b == b';').next().unwrap_or_default();
        let size = std::str::from_utf8(size).ok().and_then(|s| digits(s, 16)).ok_or(Upload::Client(BAD_CHUNK))?;
        send(writer, format!("{size:x}\r\n").as_bytes(), counter).await?;
        if size == 0 {
            for _ in 0..MAX_TRAILERS {
                if read_line(reader).await?.is_empty() {
                    return send(writer, b"\r\n", counter).await;
                }
            }
            return Err(Upload::Client(BAD_CHUNK));
        }
        relay_exact(reader, writer, size, counter).await?;
        let mut end = [0u8; 2];
        reader.read_exact(&mut end).await.map_err(|_| Upload::Client(ENDED_EARLY))?;
        if &end != b"\r\n" {
            return Err(Upload::Client(BAD_CHUNK));
        }
        send(writer, b"\r\n", counter).await?;
    }
}

const MAX_TRAILERS: usize = 64;

/// One line of at most 4 KiB ended by CRLF, without it; a bare CR or LF is refused.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::result::Result<Vec<u8>, Upload> {
    let mut line = Vec::new();
    (&mut *reader).take(MAX_CHUNK_LINE).read_until(b'\n', &mut line).await.map_err(|_| Upload::Client(ENDED_EARLY))?;
    if !line.ends_with(b"\n") {
        return Err(Upload::Client(if line.len() as u64 >= MAX_CHUNK_LINE { BAD_CHUNK } else { ENDED_EARLY }));
    }
    line.truncate(line.len() - 1);
    if line.pop() != Some(b'\r') || line.contains(&b'\r') {
        return Err(Upload::Client(BAD_CHUNK));
    }
    Ok(line)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16) -> Option<Target> {
        Some(Target { host: host.to_string(), port })
    }

    #[test]
    fn authorities_parse_with_and_without_a_port_and_refuse_user_info() {
        assert_eq!(parse_authority("Example.ORG:443", None), target("example.org", 443));
        assert_eq!(parse_authority("[::1]:8443", None), target("::1", 8443));
        assert_eq!(parse_authority("example.org", Some(80)), target("example.org", 80));
        assert_eq!(parse_authority("[fe80::1]", Some(80)), target("fe80::1", 80));
        for bad in ["example.org", "user@example.org:443", "example.org:0", "example.org:http", ":443", "[::1:443"] {
            assert_eq!(parse_authority(bad, None), None, "{bad}");
        }
    }

    #[test]
    fn an_absolute_url_becomes_origin_form() {
        let (t, path) = parse_http_url("http://example.org:8080/a/b?c=d").ok().unwrap();
        assert_eq!((t, path.as_str()), (target("example.org", 8080).unwrap(), "/a/b?c=d"));
        assert_eq!(parse_http_url("HTTP://example.org").ok().unwrap().1, "/");
        assert_eq!(parse_http_url("http://example.org?x").ok().unwrap().1, "/?x");
        assert!(parse_http_url("https://example.org/").is_err());
        assert!(parse_http_url("/relative").is_err());
    }

    #[test]
    fn ambiguous_body_framing_is_refused() {
        let header = |name: &'static str, value: &'static [u8]| httparse::Header { name, value };
        assert_eq!(body_of(&[]).ok(), Some(Body::Empty));
        assert_eq!(body_of(&[header("Content-Length", b"4")]).ok(), Some(Body::Length(4)));
        assert_eq!(body_of(&[header("Transfer-Encoding", b"Chunked")]).ok(), Some(Body::Chunked));
        assert!(body_of(&[header("Transfer-Encoding", b"gzip, chunked")]).is_err());
        assert_eq!(
            body_of(&[header("Content-Length", b"2, 2"), header("Content-Length", b"2")]).ok(),
            Some(Body::Length(2))
        );
        for bad in [&b"+4"[..], b"0x4", b" ", b"4 4", b"", b"99999999999999999999"] {
            assert!(body_of(&[header("Content-Length", bad)]).is_err(), "{bad:?}");
        }
        assert!(body_of(&[header("Transfer-Encoding", b"chunked"), header("Content-Length", b"4")]).is_err());
        assert!(body_of(&[header("Transfer-Encoding", b"chunked, gzip")]).is_err());
        assert!(body_of(&[header("Content-Length", b"4"), header("Content-Length", b"5")]).is_err());
        assert!(body_of(&[header("Content-Length", b"-1")]).is_err());
    }

    #[test]
    fn the_subject_brackets_an_ipv6_address() {
        assert_eq!(target("::1", 443).unwrap().subject(), "[::1]:443");
        assert_eq!(target("example.org", 80).unwrap().host_header(), "example.org");
        assert_eq!(target("::1", 80).unwrap().host_header(), "[::1]");
    }
}
