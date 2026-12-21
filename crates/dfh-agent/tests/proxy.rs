#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dfh_agent::testkit::{ApprovalRecord, BoxFuture, NetRecord, Proxy, ProxyConfig, Resolver, system_resolver};
use dfh_agent::{AllowFile, Answer, Approver, DenyAll, NetworkMode, Profile, Question, QuestionKind, is_private};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
const ESTABLISHED: &str = "HTTP/1.1 200 Connection established\r\n\r\n";
const WAIT: Duration = Duration::from_secs(5);

/// A TCP server on 127.0.0.1 that answers the first request head of each connection with `RESPONSE`, half-closes, and
/// keeps recording whatever else arrives for a moment.
struct Origin {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Origin {
    async fn start() -> Origin {
        Origin::with(true).await
    }

    /// Records but never answers, so whatever the client gets comes from the proxy.
    async fn silent() -> Origin {
        Origin::with(false).await
    }

    async fn with(answers: bool) -> Origin {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let store = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let index = {
                    let mut all = store.lock().unwrap();
                    all.push(Vec::new());
                    all.len() - 1
                };
                let store = store.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut answered = false;
                    loop {
                        let read = if answered {
                            match tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
                                Ok(read) => read,
                                Err(_) => break,
                            }
                        } else {
                            stream.read(&mut buf).await
                        };
                        let n = match read {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let seen = {
                            let mut all = store.lock().unwrap();
                            all[index].extend_from_slice(&buf[..n]);
                            all[index].clone()
                        };
                        if answers && !answered && seen.windows(4).any(|w| w == b"\r\n\r\n") {
                            let _ = stream.write_all(RESPONSE).await;
                            let _ = stream.shutdown().await;
                            answered = true;
                        }
                    }
                });
            }
        });
        Origin { addr, received }
    }

    fn authority(&self) -> String {
        self.addr.to_string()
    }

    fn connections(&self) -> usize {
        self.received.lock().unwrap().len()
    }

    fn request(&self, index: usize) -> String {
        String::from_utf8_lossy(&self.received.lock().unwrap()[index]).into_owned()
    }

    /// The request head (through its blank line) and what followed it.
    fn head_and_body(&self, index: usize) -> (String, String) {
        let request = self.request(index);
        let (head, body) = request.split_once("\r\n\r\n").expect("a complete head");
        (format!("{head}\r\n"), body.to_string())
    }
}

/// Answers every question with one fixed answer and keeps the questions.
struct Answering {
    answer: Answer,
    questions: Mutex<Vec<Question>>,
}

impl Answering {
    fn new(answer: Answer) -> Arc<Answering> {
        Arc::new(Answering { answer, questions: Mutex::new(Vec::new()) })
    }

    fn questions(&self) -> Vec<Question> {
        self.questions.lock().unwrap().clone()
    }
}

impl Approver for Answering {
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
        self.questions.lock().unwrap().push(question);
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(self.answer.clone());
        rx
    }
}

/// Keeps every question open and never answers.
#[derive(Default)]
struct Silent {
    questions: Mutex<Vec<Question>>,
    pending: Mutex<Vec<oneshot::Sender<Answer>>>,
}

impl Approver for Silent {
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
        self.questions.lock().unwrap().push(question);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().push(tx);
        rx
    }
}

struct Setup {
    mode: NetworkMode,
    profile: Profile,
    approver: Arc<dyn Approver>,
    resolver: Resolver,
    classify: fn(IpAddr) -> bool,
    question_timeout: Duration,
    allow_text: Option<String>,
    cancel: CancellationToken,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            mode: NetworkMode::Ask,
            profile: Profile::Analysis,
            approver: Arc::new(DenyAll),
            resolver: system_resolver(),
            classify: is_private,
            question_timeout: WAIT,
            allow_text: None,
            cancel: CancellationToken::new(),
        }
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    allow_path: PathBuf,
    workdir: PathBuf,
    proxy: Option<Proxy>,
    net: Arc<Mutex<Vec<NetRecord>>>,
    approvals: Arc<Mutex<Vec<ApprovalRecord>>>,
}

impl Harness {
    fn start(setup: Setup) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("proxy.sock");
        let allow_path = dir.path().join("config").join("allow.toml");
        let workdir = dir.path().join("case");
        std::fs::create_dir_all(&workdir).unwrap();
        if let Some(text) = &setup.allow_text {
            std::fs::create_dir_all(allow_path.parent().unwrap()).unwrap();
            std::fs::write(&allow_path, text).unwrap();
        }
        let net = Arc::new(Mutex::new(Vec::new()));
        let approvals = Arc::new(Mutex::new(Vec::new()));
        let ids = Arc::new(AtomicUsize::new(0));
        let config = ProxyConfig {
            socket: socket.clone(),
            call: "t1".to_string(),
            mode: setup.mode,
            profile: setup.profile,
            allow: AllowFile::open(&allow_path, &workdir),
            approver: setup.approver,
            log: {
                let net = net.clone();
                Arc::new(move |record| -> BoxFuture<'static, ()> {
                    net.lock().unwrap().push(record);
                    Box::pin(async {})
                })
            },
            approvals: {
                let approvals = approvals.clone();
                Arc::new(move |record| -> BoxFuture<'static, ()> {
                    approvals.lock().unwrap().push(record);
                    Box::pin(async {})
                })
            },
            cancel: setup.cancel,
            resolver: setup.resolver,
            classify: setup.classify,
            question_timeout: setup.question_timeout,
            question_id: Arc::new(move || format!("a{}", ids.fetch_add(1, Ordering::SeqCst) + 1)),
        };
        let proxy = Proxy::start(config).unwrap();
        Harness { _dir: dir, socket, allow_path, workdir, proxy: Some(proxy), net, approvals }
    }

    async fn net_records(&self, count: usize) -> Vec<NetRecord> {
        let deadline = Instant::now() + WAIT;
        loop {
            let records = self.net.lock().unwrap().clone();
            if records.len() >= count || Instant::now() > deadline {
                return records;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn approvals(&self) -> Vec<ApprovalRecord> {
        self.approvals.lock().unwrap().clone()
    }

    async fn stop(&mut self) {
        if let Some(proxy) = self.proxy.take() {
            tokio::time::timeout(WAIT, proxy.stop()).await.expect("the proxy stops promptly");
        }
    }
}

async fn read_head(stream: &mut UnixStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(WAIT, stream.read(&mut byte)).await.expect("the proxy answers") {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

async fn read_rest(stream: &mut UnixStream) -> String {
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(WAIT, stream.read_to_end(&mut rest)).await.expect("the proxy closes the connection");
    String::from_utf8_lossy(&rest).into_owned()
}

async fn open_tunnel(socket: &Path, authority: &str) -> (UnixStream, String) {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    (stream, head)
}

/// CONNECT, then a GET through the tunnel when it opens; the whole transcript the client saw.
async fn get_through_tunnel(socket: &Path, authority: &str) -> String {
    let (mut stream, head) = open_tunnel(socket, authority).await;
    if head == ESTABLISHED {
        stream.write_all(b"GET / HTTP/1.1\r\nHost: origin\r\n\r\n").await.unwrap();
    }
    head + &read_rest(&mut stream).await
}

/// A plain http:// GET through the proxy; the whole response.
async fn get(socket: &Path, authority: &str) -> String {
    send_raw(socket, format!("GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes()).await
}

async fn send_raw(socket: &Path, bytes: &[u8]) -> String {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    read_rest(&mut stream).await
}

fn listed(host: &str) -> Option<String> {
    Some(format!("[always]\nhosts = [\"{host}\"]\n"))
}

fn resolver_of(addresses: Vec<SocketAddr>, calls: Arc<AtomicUsize>) -> Resolver {
    Arc::new(move |_host: String, _port: u16| {
        calls.fetch_add(1, Ordering::SeqCst);
        let addresses = addresses.clone();
        Box::pin(async move { Ok(addresses) })
    })
}

#[tokio::test]
async fn connect_to_a_listed_host_is_tunnelled_without_a_question() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Deny { note: None });
    let mut harness = Harness::start(Setup {
        approver: approver.clone(),
        allow_text: listed(&origin.authority()),
        ..Setup::default()
    });
    let transcript = get_through_tunnel(&harness.socket, &origin.authority()).await;
    assert!(transcript.starts_with(ESTABLISHED), "{transcript}");
    assert!(transcript.ends_with("hello"), "{transcript}");
    assert!(approver.questions().is_empty());
    assert_eq!(origin.connections(), 1);
    assert_eq!(harness.net_records(1).await[0].by, "rule_always");
    harness.stop().await;
}

#[tokio::test]
async fn connect_to_a_private_address_asks_and_proceeds_on_allow_once() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Once);
    let mut harness =
        Harness::start(Setup { mode: NetworkMode::Public, approver: approver.clone(), ..Setup::default() });
    let transcript = get_through_tunnel(&harness.socket, &origin.authority()).await;
    assert!(transcript.ends_with("hello"), "{transcript}");
    let questions = approver.questions();
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].kind, QuestionKind::Connect);
    assert_eq!(questions[0].subject, origin.authority());
    assert_eq!(questions[0].detail, serde_json::json!({"addresses": ["127.0.0.1"]}));
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by), ("allow", "approval_once"));
    harness.stop().await;
}

#[tokio::test]
async fn a_denied_connection_answers_403_and_never_reaches_the_origin() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { mode: NetworkMode::Public, ..Setup::default() });
    let transcript = get_through_tunnel(&harness.socket, &origin.authority()).await;
    assert!(transcript.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{transcript}");
    let body = transcript.split("\r\n\r\n").nth(1).unwrap();
    assert!(body.contains("denied") && body.ends_with(".\n") && body.lines().count() == 1, "{body}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin.connections(), 0);
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by, record.bytes_up, record.bytes_down), ("deny", "no_approver", 0, 0));
    harness.stop().await;
}

#[tokio::test]
async fn allow_always_writes_the_host_to_allow_toml_and_does_not_ask_again() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Always);
    let mut harness = Harness::start(Setup { approver: approver.clone(), ..Setup::default() });
    assert!(get_through_tunnel(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert!(get_through_tunnel(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert_eq!(approver.questions().len(), 1);
    let rules = AllowFile::open(&harness.allow_path, &harness.workdir).load().unwrap();
    assert_eq!(rules.always.hosts, vec![origin.authority()]); // CONNECT to a port other than 443 keeps its port
    let by: Vec<_> = harness.net_records(2).await.iter().map(|r| r.by).collect();
    assert_eq!(by, ["approval_always", "rule_always"]);
    harness.stop().await;
}

#[tokio::test]
async fn allow_in_this_directory_writes_the_host_for_the_working_directory() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Directory);
    let mut harness = Harness::start(Setup { approver: approver.clone(), ..Setup::default() });
    assert!(get_through_tunnel(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert!(get_through_tunnel(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert_eq!(approver.questions().len(), 1);
    let rules = AllowFile::open(&harness.allow_path, &harness.workdir).load().unwrap();
    assert_eq!(rules.dir.hosts, vec![origin.authority()]);
    assert!(rules.always.hosts.is_empty());
    let by: Vec<_> = harness.net_records(2).await.iter().map(|r| r.by).collect();
    assert_eq!(by, ["approval_directory", "rule_dir"]);
    harness.stop().await;
}

#[tokio::test]
async fn a_public_host_passes_in_public_mode_and_asks_in_ask_mode() {
    let origin = Origin::start().await;
    let public = Answering::new(Answer::Deny { note: None });
    let mut harness = Harness::start(Setup {
        mode: NetworkMode::Public,
        approver: public.clone(),
        classify: |_| false,
        ..Setup::default()
    });
    assert!(get(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert!(public.questions().is_empty());
    assert_eq!(harness.net_records(1).await[0].by, "default");
    harness.stop().await;

    let ask = Answering::new(Answer::Deny { note: Some("not during acquisition".to_string()) });
    let mut harness = Harness::start(Setup {
        mode: NetworkMode::Ask,
        approver: ask.clone(),
        classify: |_| false,
        ..Setup::default()
    });
    let transcript = get(&harness.socket, &origin.authority()).await;
    assert!(transcript.starts_with("HTTP/1.1 403"), "{transcript}");
    assert!(transcript.contains("not during acquisition"), "{transcript}");
    assert_eq!(ask.questions().len(), 1);
    assert_eq!(origin.connections(), 1);
    harness.stop().await;
}

#[tokio::test]
async fn a_name_with_one_private_address_among_public_ones_asks() {
    let approver = Answering::new(Answer::Deny { note: None });
    let addresses = vec!["8.8.8.8:443".parse().unwrap(), "127.0.0.1:443".parse().unwrap()];
    let mut harness = Harness::start(Setup {
        mode: NetworkMode::Public,
        approver: approver.clone(),
        resolver: resolver_of(addresses, Arc::default()),
        ..Setup::default()
    });
    let transcript = get_through_tunnel(&harness.socket, "mixed.example:443").await;
    assert!(transcript.starts_with("HTTP/1.1 403"), "{transcript}");
    let questions = approver.questions();
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].subject, "mixed.example:443");
    assert_eq!(questions[0].detail, serde_json::json!({"addresses": ["8.8.8.8", "127.0.0.1"]}));
    harness.stop().await;
}

#[tokio::test]
async fn the_proxy_connects_to_the_address_it_checked_and_resolves_once() {
    let origin = Origin::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let approver = Answering::new(Answer::Once);
    let mut harness = Harness::start(Setup {
        approver: approver.clone(),
        resolver: resolver_of(vec![origin.addr], calls.clone()),
        ..Setup::default()
    });
    let authority = format!("origin.example:{}", origin.addr.port());
    assert!(get_through_tunnel(&harness.socket, &authority).await.ends_with("hello"));
    assert_eq!(origin.connections(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let record = &harness.net_records(1).await[0];
    assert_eq!(record.host.as_deref(), Some("origin.example"));
    assert_eq!(record.address.as_deref(), Some("127.0.0.1"));
    harness.stop().await;
}

#[tokio::test]
async fn a_listed_name_with_only_public_addresses_passes_in_ask_mode_and_is_resolved_once() {
    let origin = Origin::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let approver = Answering::new(Answer::Deny { note: None });
    let mut harness = Harness::start(Setup {
        approver: approver.clone(),
        resolver: resolver_of(vec![origin.addr], calls.clone()),
        classify: |_| false,
        allow_text: listed(&format!(".lab.example:{}", origin.addr.port())),
        ..Setup::default()
    });
    let authority = format!("git.lab.example:{}", origin.addr.port());
    assert!(get_through_tunnel(&harness.socket, &authority).await.ends_with("hello"));
    assert!(approver.questions().is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by, record.address.as_deref()), ("allow", "rule_always", Some("127.0.0.1")));
    harness.stop().await;
}

#[tokio::test]
async fn a_listed_name_that_resolves_to_a_private_address_asks_and_connects_to_the_address_it_checked() {
    let origin = Origin::start().await;
    let authority = format!("git.lab.example:{}", origin.addr.port());
    let allow_text = listed(&authority);
    for (answer, decision, by, connections) in
        [(Answer::Deny { note: None }, "deny", "denied", 0), (Answer::Once, "allow", "approval_once", 1)]
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let approver = Answering::new(answer);
        let mut harness = Harness::start(Setup {
            mode: NetworkMode::Public,
            approver: approver.clone(),
            resolver: resolver_of(vec![origin.addr], calls.clone()),
            allow_text: allow_text.clone(),
            ..Setup::default()
        });
        get_through_tunnel(&harness.socket, &authority).await;
        let questions = approver.questions();
        assert_eq!(questions.len(), 1);
        assert_eq!(questions[0].subject, authority);
        assert_eq!(questions[0].detail, serde_json::json!({"addresses": ["127.0.0.1"]}));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "resolved once, then connected to the checked address");
        let record = &harness.net_records(1).await[0];
        assert_eq!((record.decision, record.by, record.address.as_deref()), (decision, by, Some("127.0.0.1")));
        assert_eq!(harness.approvals().len(), 1);
        harness.stop().await;
        assert_eq!(origin.connections(), connections);
    }
}

#[tokio::test]
async fn connect_to_a_port_other_than_443_asks_unless_a_rule_names_that_port() {
    let origin = Origin::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = resolver_of(vec![origin.addr], calls.clone());
    let authority = format!("public.example:{}", origin.addr.port());
    let approver = Answering::new(Answer::Deny { note: None });
    let mut harness = Harness::start(Setup {
        mode: NetworkMode::Public,
        approver: approver.clone(),
        resolver: resolver.clone(),
        classify: |_| false,
        allow_text: listed("public.example"),
        ..Setup::default()
    });
    let transcript = get_through_tunnel(&harness.socket, &authority).await;
    assert!(transcript.starts_with("HTTP/1.1 403"), "{transcript}");
    assert_eq!(approver.questions().len(), 1);
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by, record.port), ("deny", "denied", Some(origin.addr.port())));
    harness.stop().await;
    assert_eq!(origin.connections(), 0);

    let approver = Answering::new(Answer::Deny { note: None });
    let mut harness = Harness::start(Setup {
        mode: NetworkMode::Ask,
        approver: approver.clone(),
        resolver,
        classify: |_| false,
        allow_text: listed(&authority),
        ..Setup::default()
    });
    assert!(get_through_tunnel(&harness.socket, &authority).await.ends_with("hello"));
    assert!(approver.questions().is_empty());
    assert_eq!(harness.net_records(1).await[0].by, "rule_always");
    harness.stop().await;
}

#[tokio::test]
async fn an_allow_file_without_ports_still_loads_and_its_hosts_cover_plain_http_to_any_port() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Deny { note: None });
    let allow_text = Some("[always]\nprograms = [\"yara\"]\nhosts = [\"127.0.0.1\", \".lab.internal\"]\n".to_string());
    let mut harness = Harness::start(Setup { approver: approver.clone(), allow_text, ..Setup::default() });
    assert!(get(&harness.socket, &origin.authority()).await.ends_with("hello"));
    assert!(approver.questions().is_empty());
    assert_eq!(harness.net_records(1).await[0].by, "rule_always");
    harness.stop().await;
}

#[tokio::test]
async fn a_question_nobody_answers_is_denied_after_the_timeout() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup {
        approver: Arc::new(Silent::default()),
        question_timeout: Duration::from_millis(200),
        ..Setup::default()
    });
    let started = Instant::now();
    let transcript = get_through_tunnel(&harness.socket, &origin.authority()).await;
    let waited = started.elapsed();
    assert!(transcript.starts_with("HTTP/1.1 403"), "{transcript}");
    assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(3), "{waited:?}");
    assert_eq!(harness.approvals()[0].answer, "timeout");
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by), ("deny", "timeout"));
    assert_eq!(origin.connections(), 0);
    harness.stop().await;
}

#[tokio::test]
async fn a_question_withdrawn_by_cancel_is_logged_as_withdrawn() {
    let origin = Origin::start().await;
    let approver = Arc::new(Silent::default());
    let cancel = CancellationToken::new();
    let mut harness = Harness::start(Setup {
        approver: approver.clone(),
        question_timeout: Duration::from_secs(60),
        cancel: cancel.clone(),
        ..Setup::default()
    });
    let socket = harness.socket.clone();
    let authority = origin.authority();
    let client = tokio::spawn(async move { get_through_tunnel(&socket, &authority).await });
    let deadline = Instant::now() + WAIT;
    while approver.questions.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the question was never asked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let cancelled = Instant::now();
    cancel.cancel();
    let transcript = client.await.unwrap();
    assert!(cancelled.elapsed() < Duration::from_secs(1));
    assert!(!transcript.starts_with(ESTABLISHED), "{transcript}");
    let approvals = harness.approvals();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].answer, "withdrawn");
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by), ("deny", "withdrawn"));
    harness.stop().await;
}

#[tokio::test]
async fn every_question_is_recorded_with_its_answer() {
    let origin = Origin::start().await;
    let approver = Answering::new(Answer::Once);
    let mut harness = Harness::start(Setup { approver, ..Setup::default() });
    get_through_tunnel(&harness.socket, &origin.authority()).await;
    harness.stop().await;
    let approver = Answering::new(Answer::Deny { note: Some("no".to_string()) });
    let mut second = Harness::start(Setup { approver, ..Setup::default() });
    get_through_tunnel(&second.socket, &origin.authority()).await;
    second.stop().await;

    let once = ApprovalRecord {
        id: "a1".to_string(),
        kind: QuestionKind::Connect,
        call: "t1".to_string(),
        subject: origin.authority(),
        detail: serde_json::json!({"addresses": ["127.0.0.1"]}),
        answer: "once",
        note: None,
    };
    assert_eq!(harness.approvals(), vec![once.clone()]);
    let deny = ApprovalRecord { answer: "deny", note: Some("no".to_string()), ..once };
    assert_eq!(second.approvals(), vec![deny]);
}

#[tokio::test]
async fn a_plain_http_request_is_forwarded_with_connection_close() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    let authority = origin.authority();
    let request = format!(
        "GET http://{authority}/p?q=1 HTTP/1.1\r\nHost: elsewhere.example\r\nProxy-Connection: keep-alive\r\n\
         Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\nUser-Agent: test\r\n\r\n"
    );
    let response = send_raw(&harness.socket, request.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n") && response.ends_with("hello"), "{response}");
    let forwarded = origin.request(0);
    assert!(forwarded.starts_with("GET /p?q=1 HTTP/1.1\r\n"), "{forwarded}");
    assert!(forwarded.contains("\r\nConnection: close\r\n"), "{forwarded}");
    assert!(forwarded.contains(&format!("\r\nHost: {authority}\r\n")), "{forwarded}");
    assert!(forwarded.contains("\r\nUser-Agent: test\r\n"), "{forwarded}");
    for gone in ["Proxy-Connection", "keep-alive", "X-Hop", "elsewhere"] {
        assert!(!forwarded.contains(gone), "{gone} in {forwarded}");
    }
    harness.stop().await;
}

#[tokio::test]
async fn a_second_request_on_the_same_connection_is_not_forwarded() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    let authority = origin.authority();
    let second = format!("GET http://{authority}/second HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    let without_body = format!("GET http://{authority}/first HTTP/1.1\r\nHost: {authority}\r\n\r\n{second}");
    let with_body =
        format!("POST http://{authority}/first HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 4\r\n\r\nabcd{second}");
    for (index, requests) in [without_body, with_body].iter().enumerate() {
        let response = send_raw(&harness.socket, requests.as_bytes()).await;
        assert!(response.ends_with("hello"), "{response}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(origin.connections(), index + 1);
        let forwarded = origin.request(index);
        assert!(forwarded.contains(" /first HTTP/1.1\r\n"), "{forwarded}");
        assert!(!forwarded.contains("second"), "{forwarded}");
    }
    assert!(origin.request(0).ends_with("\r\n\r\n"));
    assert!(origin.request(1).ends_with("\r\n\r\nabcd"));
    harness.stop().await;
}

#[tokio::test]
async fn a_chunked_request_body_is_forwarded_to_its_end_and_no_further() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    let authority = origin.authority();
    let body = "4\r\nabcd\r\n3;ext=1\r\nefg\r\n0\r\nX-Trailer: 1\r\n\r\n";
    let requests = format!(
        "POST http://{authority}/up HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{body}\
         GET http://{authority}/second HTTP/1.1\r\n\r\n"
    );
    let response = send_raw(&harness.socket, requests.as_bytes()).await;
    assert!(response.ends_with("hello"), "{response}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (head, forwarded_body) = origin.head_and_body(0);
    assert_eq!(forwarded_body, "4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n", "extensions and trailers are dropped");
    assert!(head.contains("\r\nTransfer-Encoding: chunked\r\n"), "{head}");
    harness.stop().await;
}

/// Plain-HTTP requests to an origin that never answers; the transcripts the client saw.
async fn forward_to_silent(requests: &[String]) -> (Origin, Vec<String>, Vec<NetRecord>) {
    let origin = Origin::silent().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    let mut transcripts = Vec::new();
    for request in requests {
        let mut stream = UnixStream::connect(&harness.socket).await.unwrap();
        stream.write_all(request.replace("{origin}", &origin.authority()).as_bytes()).await.unwrap();
        // A well-formed request to the silent origin stays open, so read for a while rather than to the close.
        let mut transcript = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut transcript)).await;
        transcripts.push(String::from_utf8_lossy(&transcript).into_owned());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    harness.stop().await; // waits for every connection's record
    let records = harness.net.lock().unwrap().clone();
    assert_eq!(records.len(), requests.len());
    (origin, transcripts, records)
}

#[tokio::test]
async fn a_framing_header_named_in_connection_still_frames_the_body() {
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: other.vhost\r\n\r\n";
    let length = smuggled.len();
    let chunked = format!("{length:x}\r\n{smuggled}\r\n0\r\n\r\n");
    let requests = [
        format!(
            "POST http://{{origin}}/a HTTP/1.1\r\nContent-Length: {length}\r\nConnection: content-length\r\n\r\n\
             {smuggled}"
        ),
        format!(
            "POST http://{{origin}}/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: transfer-encoding\r\n\r\n\
             {chunked}"
        ),
    ];
    let origin = Origin::silent().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    for request in &requests {
        let mut stream = UnixStream::connect(&harness.socket).await.unwrap();
        stream.write_all(request.replace("{origin}", &origin.authority()).as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    harness.stop().await;
    let (head, body) = origin.head_and_body(0);
    assert!(head.contains(&format!("\r\nContent-Length: {length}\r\n")) && !head.contains("smuggled"), "{head}");
    assert_eq!(body, smuggled);
    let (head, body) = origin.head_and_body(1);
    assert!(head.contains("\r\nTransfer-Encoding: chunked\r\n") && !head.contains("smuggled"), "{head}");
    assert_eq!(body, chunked);
}

#[tokio::test]
async fn a_content_length_that_is_not_plain_digits_is_refused_and_a_repeated_one_is_sent_once() {
    let requests = [
        "POST http://{origin}/a HTTP/1.1\r\nContent-Length: +44\r\n\r\n".to_string(),
        "POST http://{origin}/a HTTP/1.1\r\nContent-Length: 0x2\r\n\r\nxy".to_string(),
        "POST http://{origin}/a HTTP/1.1\r\nContent-Length: 2, 2\r\nContent-Length: 2\r\n\r\nxy".to_string(),
    ];
    let (origin, transcripts, records) = forward_to_silent(&requests).await;
    for transcript in &transcripts[..2] {
        assert!(transcript.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{transcript}");
    }
    assert_eq!(origin.connections(), 1, "a refused framing never reaches the origin");
    let (head, body) = origin.head_and_body(0);
    assert_eq!(head.matches("Content-Length").count(), 1, "{head}");
    assert!(head.contains("\r\nContent-Length: 2\r\n"), "{head}");
    assert_eq!(body, "xy");
    assert_eq!((records[0].decision, records[0].by), ("deny", "invalid"));
}

#[tokio::test]
async fn a_transfer_encoding_other_than_chunked_alone_is_refused() {
    let requests = [
        "POST http://{origin}/a HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".to_string(),
        "POST http://{origin}/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_string(),
    ];
    let (origin, transcripts, _) = forward_to_silent(&requests).await;
    for transcript in &transcripts {
        assert!(transcript.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{transcript}");
    }
    assert_eq!(origin.connections(), 0);
}

#[tokio::test]
async fn a_malformed_chunked_body_is_answered_400_and_logged_as_invalid() {
    let chunked = "POST http://{origin}/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    let requests = [
        format!("{chunked}+3\r\nabc\r\n0\r\n\r\n"),      // a sign before the size
        format!("{chunked} 3\r\nabc\r\n0\r\n\r\n"),      // white space before the size
        format!("{chunked}3\r\nabcXX0\r\n\r\n"),         // the data is not followed by CRLF
        format!("{chunked}3\nabc\r\n0\r\n\r\n"),         // a bare LF ends the size line
        format!("{chunked}3\r\nabc\r\n0\r\nX: 1\n\r\n"), // a bare LF ends a trailer line
    ];
    let (origin, transcripts, records) = forward_to_silent(&requests).await;
    for (transcript, record) in transcripts.iter().zip(&records) {
        assert!(transcript.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{transcript}");
        assert_eq!((record.decision, record.by), ("allow", "invalid"), "{transcript}");
    }
    for index in 0..requests.len() {
        let (_, body) = origin.head_and_body(index);
        assert!(!body.contains("XX") && !body.contains("X: 1"), "{body}");
    }
}

#[tokio::test]
async fn a_body_that_ends_early_is_answered_400_and_logged_as_invalid() {
    let origin = Origin::silent().await;
    let mut harness = Harness::start(Setup { allow_text: listed("127.0.0.1"), ..Setup::default() });
    let mut stream = UnixStream::connect(&harness.socket).await.unwrap();
    let request = format!("POST http://{}/a HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc", origin.authority());
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let transcript = read_rest(&mut stream).await;
    assert!(transcript.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{transcript}");
    let record = &harness.net_records(1).await[0];
    assert_eq!((record.decision, record.by), ("allow", "invalid"));
    harness.stop().await;
}

#[tokio::test]
async fn every_connection_is_logged_with_bytes_and_duration() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { allow_text: listed(&origin.authority()), ..Setup::default() });
    let (mut stream, head) = open_tunnel(&harness.socket, &origin.authority()).await;
    assert_eq!(head, ESTABLISHED);
    let request = b"GET / HTTP/1.1\r\nHost: origin\r\n\r\n";
    tokio::time::sleep(Duration::from_millis(60)).await;
    stream.write_all(request).await.unwrap();
    assert!(read_rest(&mut stream).await.ends_with("hello"));
    let records = harness.net_records(1).await;
    assert_eq!(records.len(), 1);
    let record = &records[0];
    let expected = NetRecord {
        call: "t1".to_string(),
        host: Some("127.0.0.1".to_string()),
        port: Some(origin.addr.port()),
        address: Some("127.0.0.1".to_string()),
        decision: "allow",
        by: "rule_always",
        bytes_up: request.len() as u64,
        bytes_down: RESPONSE.len() as u64,
        duration_ms: record.duration_ms,
    };
    assert_eq!(record, &expected);
    assert!(record.duration_ms >= 60, "{record:?}");
    harness.stop().await;
}

#[tokio::test]
async fn a_request_that_is_not_http_is_answered_400_and_logged() {
    let mut harness = Harness::start(Setup::default());
    let response = send_raw(&harness.socket, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{response}");
    let origin_form = send_raw(&harness.socket, b"GET /p HTTP/1.1\r\nHost: example.org\r\n\r\n").await;
    assert!(origin_form.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{origin_form}");
    let records = harness.net_records(2).await;
    assert_eq!(records.len(), 2);
    for record in records {
        assert_eq!((record.decision, record.by, record.host), ("deny", "invalid", None));
    }
    harness.stop().await;
}

#[tokio::test]
async fn with_mode_off_or_the_triage_profile_every_connection_is_denied() {
    let origin = Origin::start().await;
    for (mode, profile, by) in
        [(NetworkMode::Off, Profile::Analysis, "mode_off"), (NetworkMode::Public, Profile::Triage, "profile")]
    {
        let approver = Answering::new(Answer::Always);
        let mut harness = Harness::start(Setup {
            mode,
            profile,
            approver: approver.clone(),
            allow_text: listed(&origin.authority()),
            ..Setup::default()
        });
        let transcript = get_through_tunnel(&harness.socket, &origin.authority()).await;
        assert!(transcript.starts_with("HTTP/1.1 403"), "{transcript}");
        assert!(approver.questions().is_empty());
        let record = &harness.net_records(1).await[0];
        assert_eq!((record.decision, record.by), ("deny", by));
        harness.stop().await;
    }
    assert_eq!(origin.connections(), 0);
}

#[tokio::test]
async fn stopping_the_proxy_closes_open_tunnels() {
    let origin = Origin::start().await;
    let mut harness = Harness::start(Setup { allow_text: listed(&origin.authority()), ..Setup::default() });
    let (mut tunnel, head) = open_tunnel(&harness.socket, &origin.authority()).await;
    assert_eq!(head, ESTABLISHED);
    let mut silent = UnixStream::connect(&harness.socket).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.stop().await;
    let mut buf = [0u8; 16];
    for stream in [&mut tunnel, &mut silent] {
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await.expect("closed promptly");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    }
    let records = harness.net_records(2).await;
    assert!(records.iter().any(|r| r.decision == "allow" && r.by == "rule_always"), "{records:?}");
    assert!(!harness.socket.exists());
}
