#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use common::{
    Dirs, free_port, host_python3, landlock_enforced, pong_proxy, request, run, run_command, sandbox_dirs,
    sandbox_dirs_in, skip,
};
use dfh_sandbox::{CallKind, NetEnforcement, NetworkRoute, WorkerReport, WorkerRequest, worker_command};

/// Debug builds only: the layers the worker treats as unavailable.
const DENY: &str = "DFH_TEST_DENY";

/// Connects to 127.0.0.1 at each port given and prints, per port, the first line read or the error's name.
const CONNECT: &str = r"import socket, sys
for port in sys.argv[1:]:
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=10) as s:
            print(s.makefile().readline().strip() or 'closed')
    except OSError as error:
        print(type(error).__name__)
";

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A network call of `argv` in `dirs`, whose proxy is a stand-in that answers `pong`, at a free port.
fn network(dirs: &Dirs, argv: &[&str]) -> WorkerRequest {
    let route = NetworkRoute { proxy_socket: pong_proxy(dirs.root.path()), port: free_port() };
    WorkerRequest { call: CallKind::Network(route), ..dirs.exec(argv) }
}

fn port(request: &WorkerRequest) -> u16 {
    match &request.call {
        CallKind::Network(route) => route.port,
        CallKind::Analysis => panic!("not a network call"),
    }
}

/// Python connecting to the call's own port, then to each of `others`.
fn connecting(dirs: &Dirs, python3: &Path, others: &[u16]) -> WorkerRequest {
    let mut request = network(dirs, &[path(python3), "-c", CONNECT]);
    let ports = std::iter::once(port(&request)).chain(others.iter().copied());
    if let dfh_sandbox::ToolRequest::Exec { argv, .. } = &mut request.tool {
        argv.extend(ports.map(|port| port.to_string()));
    }
    request
}

/// A worker that treats `layers` as unavailable, or `None` after the skip line in a release build.
fn denying(test: &str, layers: &str) -> Option<Command> {
    if !cfg!(debug_assertions) {
        skip(test, "a debug build of the worker");
        return None;
    }
    let mut command = worker_command(Path::new(env!("CARGO_BIN_EXE_dfh-worker")));
    command.env(DENY, layers);
    Some(command)
}

fn text(out: Vec<u8>) -> String {
    String::from_utf8_lossy(&out).into_owned()
}

fn ran(report: &WorkerReport) -> bool {
    report.exit == Some(0) && report.error.is_none()
}

#[test]
fn a_program_reaches_the_proxy_socket_through_the_loopback_port() {
    const NAME: &str = "a_program_reaches_the_proxy_socket_through_the_loopback_port";
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let (out, report) = run(&connecting(&dirs, &python3, &[]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    assert_eq!(out, "pong\n", "{report:?}");
}

#[test]
fn several_connections_reach_the_proxy_one_after_another_and_at_once() {
    const NAME: &str = "several_connections_reach_the_proxy_one_after_another_and_at_once";
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let script = r"import socket, sys
port = int(sys.argv[1])
held = [socket.create_connection(('127.0.0.1', port), timeout=10) for _ in range(8)]
print(sum(s.makefile().readline() == 'pong\n' for s in held))
for _ in range(8):
    with socket.create_connection(('127.0.0.1', port), timeout=10) as s:
        print(s.makefile().readline().strip())
";
    let mut request = network(&dirs, &[path(&python3), "-c", script]);
    let port = port(&request).to_string();
    if let dfh_sandbox::ToolRequest::Exec { argv, .. } = &mut request.tool {
        argv.push(port);
    }
    let (out, report) = run(&request);
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    assert_eq!(out, format!("8\n{}", "pong\n".repeat(8)), "{report:?}");
}

#[test]
fn the_proxy_variables_point_at_the_loopback_port() {
    let dirs = sandbox_dirs();
    let request = network(&dirs, &["env"]);
    let expected = format!("http://127.0.0.1:{}", port(&request));
    let (out, report) = run(&request);
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        let line = format!("{name}={expected}");
        assert!(out.lines().any(|l| l == line), "no {line:?} in\n{out}");
    }
}

#[test]
fn a_program_that_ignores_the_proxy_cannot_connect_anywhere() {
    const NAME: &str = "a_program_that_ignores_the_proxy_cannot_connect_anywhere";
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let host = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = host.local_addr().unwrap().port();
    let (out, report) = run(&connecting(&dirs, &python3, &[other]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    let refusal = match report.applied.net {
        // Another loopback, on which nothing listens at that port.
        NetEnforcement::Namespace => "ConnectionRefusedError",
        NetEnforcement::LandlockPort => "PermissionError",
        _ => return skip(NAME, "a network namespace or landlock 4"),
    };
    assert_eq!(out, format!("pong\n{refusal}\n"), "{report:?}");
}

#[test]
fn a_network_call_sees_neither_inputs_nor_stored_outputs() {
    let dirs = sandbox_dirs();
    fs::write(dirs.ro.join("evidence"), "e").unwrap();
    fs::write(dirs.outputs.join("output"), "o").unwrap();
    let script = r#"ls "$1" || echo inputs hidden; ls "$2" || echo outputs hidden"#;
    let request = network(&dirs, &["sh", "-c", script, "sh", path(&dirs.ro), path(&dirs.outputs)]);
    let (out, report) = run(&request);
    let out = text(out);
    assert_eq!(report.error, None, "{out}");
    assert!(out.contains("inputs hidden") && out.contains("outputs hidden"), "{out} {report:?}");
    assert!(!out.contains("evidence") && !out.contains("output\n"), "{out}");
}

/// The host's `/tmp` and `/dev/shm` are shared: inputs in them must stay out of a degraded network call as well.
#[test]
fn a_degraded_network_call_sees_neither_inputs_nor_stored_outputs_in_tmp_or_dev_shm() {
    const NAME: &str = "a_degraded_network_call_sees_neither_inputs_nor_stored_outputs_in_tmp_or_dev_shm";
    if denying(NAME, "userns").is_none() {
        return;
    }
    if !landlock_enforced() {
        return skip(NAME, "landlock");
    }
    for parent in ["/tmp", "/dev/shm"] {
        if !Path::new(parent).is_dir() {
            continue;
        }
        let dirs = sandbox_dirs_in(Path::new(parent));
        fs::write(dirs.ro.join("evidence"), "e").unwrap();
        fs::write(dirs.outputs.join("output"), "o").unwrap();
        let script = r#"cat "$1/evidence" || echo inputs hidden; ls "$2" || echo outputs hidden"#;
        let request = network(&dirs, &["sh", "-c", script, "sh", path(&dirs.ro), path(&dirs.outputs)]);
        let (out, report) = run_command(denying(NAME, "userns").unwrap(), &request);
        let out = text(out);
        assert_eq!((report.applied.netns, &report.error), (false, &None), "{out}");
        assert!(out.contains("inputs hidden") && out.contains("outputs hidden"), "{parent}: {out} {report:?}");
        assert!(!out.lines().any(|line| line == "e" || line == "output"), "{parent}: {out}");
    }
}

/// Prints whether the input in `$1` reads, whether it and its directory take a write, and whether the host's
/// `/tmp` and the call's `TMPDIR` do.
const TMP_ATTEMPTS: &str = r#"cat "$1/evidence"
(echo x >> "$1/evidence") 2>/dev/null && echo input written || echo input not written
(echo x > "$1/new") 2>/dev/null && echo input dir written || echo input dir not written
(echo x > "/tmp/dfh-test-$$") 2>/dev/null && echo host tmp written || echo host tmp not written
rm -f "/tmp/dfh-test-$$"
(echo x > "$TMPDIR/x") 2>/dev/null && echo tmpdir written || echo tmpdir not written"#;

#[test]
fn a_degraded_network_call_that_can_read_an_input_under_a_system_path_says_so() {
    const NAME: &str = "a_degraded_network_call_that_can_read_an_input_under_a_system_path_says_so";
    let Some(command) = denying(NAME, "userns") else { return };
    if !landlock_enforced() {
        return skip(NAME, "landlock");
    }
    let dirs = sandbox_dirs();
    let system = dirs.root.path().canonicalize().unwrap().join("sys");
    fs::create_dir_all(system.join("evidence")).unwrap();
    fs::write(system.join("evidence/secret"), "secret\n").unwrap();
    let mut view = dirs.view();
    view.system_paths.push(system.clone());
    view.ro_paths = vec![system.join("evidence")];
    let route = NetworkRoute { proxy_socket: pong_proxy(dirs.root.path()), port: free_port() };
    let call = WorkerRequest {
        call: CallKind::Network(route),
        ..request(view, &["cat", path(&system.join("evidence/secret"))])
    };
    let (out, report) = run_command(command, &call);
    assert!(ran(&report), "{report:?}");
    assert_eq!(text(out), "secret\n", "Landlock's rule on a system path covers what lies under it");
    assert!(report.applied.missing.iter().any(|m| m == "inputs hidden from network calls"), "{report:?}");
}

#[test]
fn a_degraded_analysis_call_reads_an_input_in_tmp_but_cannot_write_it() {
    const NAME: &str = "a_degraded_analysis_call_reads_an_input_in_tmp_but_cannot_write_it";
    if denying(NAME, "userns").is_none() {
        return;
    }
    if !landlock_enforced() {
        return skip(NAME, "landlock");
    }
    for parent in ["/tmp", "/dev/shm"] {
        if !Path::new(parent).is_dir() {
            continue;
        }
        let dirs = sandbox_dirs_in(Path::new(parent));
        fs::write(dirs.ro.join("evidence"), "e\n").unwrap();
        let request = dirs.exec(&["sh", "-c", TMP_ATTEMPTS, "sh", path(&dirs.ro)]);
        let (out, report) = run_command(denying(NAME, "userns").unwrap(), &request);
        let out = text(out);
        assert_eq!((report.applied.userns, &report.error), (false, &None), "{out}");
        assert_eq!(
            out, "e\ninput not written\ninput dir not written\nhost tmp not written\ntmpdir written\n",
            "{parent}: {report:?}"
        );
        assert!(report.applied.missing.iter().any(|m| m == "fresh /tmp"), "{report:?}");
        assert_eq!(fs::read_to_string(dirs.ro.join("evidence")).unwrap(), "e\n");
    }
}

#[test]
fn without_a_network_namespace_a_program_listens_for_no_connection() {
    const NAME: &str = "without_a_network_namespace_a_program_listens_for_no_connection";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    // `listen` on an unbound TCP socket would bind a port of every address without `bind`.
    let script = r"import socket
for name, family in (('tcp', socket.AF_INET), ('unix', socket.AF_UNIX)):
    try:
        socket.socket(family).listen(1)
        print(name, 'listening')
    except OSError as error:
        print(name, type(error).__name__)
";
    let (out, report) = run_command(command, &network(&dirs, &[path(&python3), "-c", script]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    if !report.applied.seccomp {
        return skip(NAME, "seccomp");
    }
    assert_eq!(out, "tcp PermissionError\nunix PermissionError\n", "{report:?}");
}

#[test]
fn a_network_call_in_its_own_namespace_opens_no_vsock_socket() {
    const NAME: &str = "a_network_call_in_its_own_namespace_opens_no_vsock_socket";
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    // Families a network namespace does not isolate stay closed; internet, netlink and Unix sockets open.
    let script = r"import socket
for name, family, kind in (('vsock', 40, socket.SOCK_STREAM), ('packet', socket.AF_PACKET, socket.SOCK_RAW),
                           ('udp', socket.AF_INET, socket.SOCK_DGRAM), ('tcp', socket.AF_INET, socket.SOCK_STREAM),
                           ('netlink', socket.AF_NETLINK, socket.SOCK_DGRAM), ('unix', socket.AF_UNIX, socket.SOCK_STREAM)):
    try:
        socket.socket(family, kind).close()
        print(name, 'allowed')
    except OSError as error:
        print(name, 'denied', error.errno)
";
    let (out, report) = run(&network(&dirs, &[path(&python3), "-c", script]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    if report.applied.net != NetEnforcement::Namespace || !report.applied.seccomp {
        return skip(NAME, "user namespaces and seccomp");
    }
    assert_eq!(
        out, "vsock denied 1\npacket denied 1\nudp allowed\ntcp allowed\nnetlink allowed\nunix allowed\n",
        "{report:?}"
    );
}

#[test]
fn a_network_call_may_write_to_the_tools_directory() {
    let dirs = sandbox_dirs();
    let request = network(&dirs, &["sh", "-c", r#"echo installed > "$1/tool""#, "sh", path(&dirs.tools)]);
    let (out, report) = run(&request);
    assert!(ran(&report), "{} {report:?}", text(out));
    assert_eq!(fs::read_to_string(dirs.tools.join("tool")).unwrap(), "installed\n");
}

#[test]
fn an_analysis_call_cannot_write_to_the_tools_directory() {
    let dirs = sandbox_dirs();
    let request = dirs.exec(&["sh", "-c", r#"echo installed > "$1/tool""#, "sh", path(&dirs.tools)]);
    let (out, report) = run(&request);
    assert_eq!(report.error, None, "{}", text(out));
    assert_ne!(report.exit, Some(0), "{report:?}");
    assert!(!dirs.tools.join("tool").exists());
}

#[test]
fn an_analysis_call_reports_no_network_enforcement() {
    let dirs = sandbox_dirs();
    let (out, report) = run(&dirs.exec(&["true"]));
    assert!(ran(&report), "{} {report:?}", text(out));
    assert_eq!(report.applied.net, NetEnforcement::None_, "{report:?}");
}

#[test]
fn without_a_network_namespace_landlock_limits_tcp_to_the_proxy_port() {
    const NAME: &str = "without_a_network_namespace_landlock_limits_tcp_to_the_proxy_port";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let host = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = host.local_addr().unwrap().port();
    let (out, report) = run_command(command, &connecting(&dirs, &python3, &[other]));
    let out = text(out);
    if report.applied.landlock_abi.is_none_or(|abi| abi < 4) {
        return skip(NAME, "landlock 4");
    }
    assert!(ran(&report), "{out} {report:?}");
    let a = &report.applied;
    assert_eq!((a.level.as_str(), a.netns, a.net), ("degraded", false, NetEnforcement::LandlockPort), "{report:?}");
    assert!(a.missing.iter().any(|m| m == "network namespace"), "{report:?}");
    assert!(a.missing.iter().any(|m| m == "destination address (Landlock limits the port only)"), "{report:?}");
    assert_eq!(out, "pong\nPermissionError\n", "{report:?}");
}

#[test]
fn without_a_network_namespace_a_program_can_bind_no_tcp_port() {
    const NAME: &str = "without_a_network_namespace_a_program_can_bind_no_tcp_port";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let script = r"import socket
try:
    socket.socket().bind(('127.0.0.1', 0))
    print('bound')
except OSError as error:
    print(type(error).__name__)
";
    let (out, report) = run_command(command, &network(&dirs, &[path(&python3), "-c", script]));
    let out = text(out);
    if report.applied.landlock_abi.is_none_or(|abi| abi < 4) {
        return skip(NAME, "landlock 4");
    }
    assert!(ran(&report), "{out} {report:?}");
    assert_eq!(out, "PermissionError\n", "{report:?}");
}

#[test]
fn without_a_network_namespace_a_network_call_opens_tcp_and_unix_sockets_only() {
    const NAME: &str = "without_a_network_namespace_a_network_call_opens_tcp_and_unix_sockets_only";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let script = r"import errno, socket
tries = [
    ('tcp', socket.AF_INET, socket.SOCK_STREAM, 0),
    ('tcp explicit', socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_CLOEXEC, socket.IPPROTO_TCP),
    ('tcp6', socket.AF_INET6, socket.SOCK_STREAM, 0),
    ('unix', socket.AF_UNIX, socket.SOCK_DGRAM, 0),
    ('udp', socket.AF_INET, socket.SOCK_DGRAM, 0),
    ('udp6', socket.AF_INET6, socket.SOCK_DGRAM, 0),
    ('raw', socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP),
    ('sctp', socket.AF_INET, socket.SOCK_STREAM, 132),
    ('mptcp', socket.AF_INET, socket.SOCK_STREAM, 262),
    ('packet', socket.AF_PACKET, socket.SOCK_RAW, 0),
    ('netlink', socket.AF_NETLINK, socket.SOCK_DGRAM, 0),
]
for name, family, kind, proto in tries:
    try:
        socket.socket(family, kind, proto).close()
        print(name, 'allowed')
    except OSError as error:
        print(name, 'unsupported' if error.errno == errno.EAFNOSUPPORT else 'denied %d' % error.errno)
";
    let (out, report) = run_command(command, &network(&dirs, &[path(&python3), "-c", script]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    if !report.applied.seccomp {
        return skip(NAME, "seccomp");
    }
    // A host without IPv6 has no AF_INET6 sockets to allow; the filter still denies a UDP one first.
    let tcp6 = if out.contains("tcp6 unsupported") { "unsupported" } else { "allowed" };
    let allowed = ["tcp", "tcp explicit"].map(|name| format!("{name} allowed\n"));
    let denied = ["udp", "udp6", "raw", "sctp", "mptcp", "packet", "netlink"].map(|name| format!("{name} denied 1\n"));
    let expected = format!("{}tcp6 {tcp6}\nunix allowed\n{}", allowed.concat(), denied.concat());
    assert_eq!(out, expected, "{report:?}");
}

#[test]
fn without_either_the_report_says_proxy_variables_only() {
    const NAME: &str = "without_either_the_report_says_proxy_variables_only";
    let Some(command) = denying(NAME, "userns,landlock") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let (out, report) = run_command(command, &connecting(&dirs, &python3, &[]));
    let out = text(out);
    assert!(ran(&report), "{out} {report:?}");
    let a = &report.applied;
    assert_eq!((a.landlock_abi, a.net), (None, NetEnforcement::ProxyEnvOnly), "{report:?}");
    assert!(a.missing.iter().any(|m| m == "network namespace"), "{report:?}");
    assert_eq!(out, "pong\n", "{report:?}");
}

#[test]
fn the_relay_does_not_outlive_the_call() {
    const NAME: &str = "the_relay_does_not_outlive_the_call";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    // The program leaves with a connection still open: its relay threads, blocked on it, hold up nothing.
    let script = "import socket, sys, os\ns = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\nos._exit(0)";
    let mut request = network(&dirs, &[path(&python3), "-c", script]);
    let port = port(&request);
    if let dfh_sandbox::ToolRequest::Exec { argv, .. } = &mut request.tool {
        argv.push(port.to_string());
    }
    let start = std::time::Instant::now();
    let (out, report) = run_command(command, &request);
    assert!(ran(&report), "{} {report:?}", text(out));
    assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
    // The flat stage listened on the host's loopback; the port is free again once the call is over.
    TcpListener::bind(("127.0.0.1", port)).unwrap();
}

#[test]
fn without_a_network_namespace_tcp_fast_open_reaches_no_other_port_either() {
    const NAME: &str = "without_a_network_namespace_tcp_fast_open_reaches_no_other_port_either";
    let Some(command) = denying(NAME, "userns") else { return };
    let Some(python3) = host_python3() else { return skip(NAME, "python3") };
    let dirs = sandbox_dirs();
    let host = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = host.local_addr().unwrap().port().to_string();
    // `sendto` with MSG_FASTOPEN connects without `connect`.
    let script = r"import socket, sys
for flags in (socket.MSG_FASTOPEN, socket.MSG_FASTOPEN | socket.MSG_DONTWAIT):
    try:
        socket.socket().sendto(b'x', flags, ('127.0.0.1', int(sys.argv[1])))
        print('sent')
    except OSError as error:
        print(type(error).__name__)
";
    let (out, report) = run_command(command, &network(&dirs, &[path(&python3), "-c", script, &other]));
    let out = text(out);
    if report.applied.net != NetEnforcement::LandlockPort {
        return skip(NAME, "landlock 4 and seccomp");
    }
    assert!(ran(&report), "{out} {report:?}");
    host.set_nonblocking(true).unwrap();
    assert!(host.accept().is_err(), "the program connected: {out}");
    assert!(!out.contains("sent"), "{out}");
}
