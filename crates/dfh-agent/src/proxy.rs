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
use crate::policy::{Decision, NetworkMode, PolicyRequest, Profile, Rules, decide};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Resolver = Arc<dyn Fn(String, u16) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> + Send + Sync>;

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_CHUNK_LINE: u64 = 4096;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "host", // replaced by the authority of the URL that was checked
];

#[derive(Clone)]
pub struct ProxyConfig {
    pub socket: PathBuf,
    pub call: String,
    pub mode: NetworkMode,
    pub profile: Profile,
    pub allow: AllowFile,
    pub approver: Arc<dyn Approver>,
    pub log: Arc<dyn Fn(NetRecord) + Send + Sync>,
    pub approvals: Arc<dyn Fn(ApprovalRecord) + Send + Sync>,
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
    });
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

    let origin = match authorize(shared, &request.target, meter).await {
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
        if HOP_BY_HOP.contains(&name.as_str()) || named_by_connection.contains(&name) {
            continue;
        }
        head.extend_from_slice(header.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(header.value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(Request { target, kind: Kind::Forward { head, body }, head_len })
}

/// The framing of the request body (RFC 9112 6.3); anything ambiguous is refused rather than guessed.
fn body_of(headers: &[httparse::Header]) -> std::result::Result<Body, Refusal> {
    let values = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| String::from_utf8_lossy(h.value).trim().to_string())
            .collect()
    };
    let encodings = values("transfer-encoding");
    let lengths = values("content-length");
    if !encodings.is_empty() {
        if !lengths.is_empty() {
            return Err(Refusal::invalid("The request has both Transfer-Encoding and Content-Length."));
        }
        let last = encodings.join(",").rsplit(',').next().map(|c| c.trim().to_ascii_lowercase());
        return if last.as_deref() == Some("chunked") {
            Ok(Body::Chunked)
        } else {
            Err(Refusal::invalid("A request body whose last transfer coding is not chunked has no known end."))
        };
    }
    let mut length = None;
    for value in lengths.iter().flat_map(|v| v.split(',')) {
        let n: u64 = value.trim().parse().map_err(|_| Refusal::invalid("The Content-Length is not a number."))?;
        if length.is_some_and(|l| l != n) {
            return Err(Refusal::invalid("The request has conflicting Content-Length values."));
        }
        length = Some(n);
    }
    Ok(length.map_or(Body::Empty, Body::Length))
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

fn load_rules(allow: &AllowFile) -> Rules {
    allow.load().unwrap_or_else(|error| {
        // Without rules every connection that is not public asks: the broken file costs questions, not safety.
        tracing::warn!(%error, "the allow file could not be loaded; deciding connections without its rules");
        Rules::default()
    })
}

/// Decides the connection; on allow, the one address that was checked and will be connected to.
async fn authorize(shared: &Shared, target: &Target, meter: &mut Meter) -> std::result::Result<SocketAddr, Refusal> {
    let config = &shared.config;
    let rules = load_rules(&config.allow);
    let decide_for =
        |private| decide(config.profile, config.mode, &rules, &PolicyRequest::Connect { host: &target.host, private });
    // As if private: only a profile, the mode or a listed host decide before the name is resolved.
    let before = decide_for(true);
    if let Decision::Deny { by, reason } = before {
        return Err(Refusal::forbidden(by, reason));
    }
    let addresses = resolve(shared, target).await?;
    let checked = addresses[0];
    meter.address = Some(checked.ip().to_string());
    let by = match before {
        Decision::Allow { by } => by,
        _ => match decide_for(addresses.iter().any(|a| (config.classify)(a.ip()))) {
            Decision::Allow { by } => by,
            Decision::Deny { by, reason } => return Err(Refusal::forbidden(by, reason)),
            Decision::Ask => ask(shared, target, &addresses).await?,
        },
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

async fn ask(shared: &Shared, target: &Target, addresses: &[SocketAddr]) -> std::result::Result<&'static str, Refusal> {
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
        match asked {
            Asked::Answered(Answer::Directory) => remember(&config.allow, Scope::Directory, &target.host).await,
            Asked::Answered(Answer::Always) => remember(&config.allow, Scope::Always, &target.host).await,
            _ => {}
        }
        return Ok(by);
    }
    let reason = match &asked {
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
    Err(Refusal::forbidden(asked.denied_by().unwrap_or("denied"), reason))
}

/// The user's allow stands even when it cannot be written down; the failure is a warning.
async fn remember(allow: &AllowFile, scope: Scope, host: &str) {
    let (allow, rule) = (allow.clone(), Rule::Host(host.to_string()));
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

/// Copies until the reader ends, counting what was written.
async fn copy_counted<R, W>(reader: &mut R, writer: &mut W, counter: &mut u64) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buffer = vec![0u8; 16 * 1024];
    let mut copied = 0;
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            writer.flush().await?;
            return Ok(copied);
        }
        writer.write_all(&buffer[..n]).await?;
        copied += n as u64;
        *counter += n as u64;
    }
}

/// One direction of a tunnel: copies to the end, then passes the close on.
async fn pump<R, W>(mut reader: R, mut writer: W, counter: &mut u64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_counted(&mut reader, &mut writer, counter).await?;
    writer.shutdown().await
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

/// Sends the rewritten head and exactly one request body, then relays the response until the origin closes. Bytes
/// the client sends after the body (a second request) are never read.
async fn forward(
    client: &mut UnixStream,
    mut origin: TcpStream,
    head: &[u8],
    body: Body,
    leftover: &[u8],
    stop: &CancellationToken,
    meter: &mut Meter,
) {
    let (client_read, client_write) = client.split();
    let (origin_read, mut origin_write) = origin.split();
    let Meter { up, down, .. } = meter;
    let upload = async {
        origin_write.write_all(head).await?;
        *up += head.len() as u64;
        let mut reader = BufReader::new(io::Cursor::new(leftover).chain(client_read));
        match body {
            Body::Empty => {}
            Body::Length(n) => {
                if copy_counted(&mut (&mut reader).take(n), &mut origin_write, up).await? < n {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
            }
            Body::Chunked => copy_chunked(&mut reader, &mut origin_write, up).await?,
        }
        origin_write.flush().await
    };
    let download = pump(origin_read, client_write, down);
    tokio::pin!(upload, download);
    let mut uploaded = false;
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            _ = &mut download => break,
            sent = &mut upload, if !uploaded => {
                if sent.is_err() {
                    break;
                }
                uploaded = true;
            }
        }
    }
}

/// Copies a chunked body through its last chunk and trailers, and not a byte further.
async fn copy_chunked<R, W>(reader: &mut R, writer: &mut W, counter: &mut u64) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "malformed chunked body");
    loop {
        let line = copy_line(reader, writer, counter).await?;
        let size = String::from_utf8_lossy(&line);
        let size = size.split(';').next().unwrap_or_default().trim();
        let size = u64::from_str_radix(size, 16).map_err(|_| invalid())?;
        if size == 0 {
            loop {
                if copy_line(reader, writer, counter).await?.trim_ascii().is_empty() {
                    return Ok(());
                }
            }
        }
        let data = size.checked_add(2).ok_or_else(invalid)?; // the data and its CRLF
        if copy_counted(&mut (&mut *reader).take(data), writer, counter).await? < data {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
    }
}

/// Copies one line (at most 4 KiB) and returns it.
async fn copy_line<R, W>(reader: &mut R, writer: &mut W, counter: &mut u64) -> io::Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    (&mut *reader).take(MAX_CHUNK_LINE).read_until(b'\n', &mut line).await?;
    if !line.ends_with(b"\n") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "a chunk line is too long or cut off"));
    }
    writer.write_all(&line).await?;
    *counter += line.len() as u64;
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
        assert_eq!(body_of(&[header("Transfer-Encoding", b"gzip, chunked")]).ok(), Some(Body::Chunked));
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
