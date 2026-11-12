//! The loopback relay of a network call (spec 5.5): a listener on `127.0.0.1:<port>` whose every connection is
//! carried to the harness's proxy socket over a Unix connection of its own.
//!
//! The listener is bound in one step and served in another, because the stage may start threads only once its
//! last `unshare` is done, while Landlock, applied after both, must find the port already bound: its rule set allows
//! connecting to the port and binding none. The threads are the stage's own trusted code. They start before
//! Landlock and seccomp, which restrict only the thread that applies them and what that thread starts afterwards,
//! so they stay free to reach the socket. They write nothing to stderr, whose last line must be the report, and
//! nothing waits for them: they end when the stage's process exits.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use crate::error::{Result, io};

/// Enough for a copy loop's buffer; the threads count against the call's address-space limit.
const STACK: usize = 128 * 1024;
/// How long the listener waits after a failed `accept` (out of descriptors, say) before it tries again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

pub(super) struct Relay {
    listener: TcpListener,
    socket: PathBuf,
}

impl Relay {
    /// Binds `127.0.0.1:port`, to be relayed to the Unix socket at `socket`. Starts no thread.
    pub(super) fn bind(port: u16, socket: PathBuf) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .map_err(io(format!("listen on 127.0.0.1:{port} for the proxy")))?;
        Ok(Self { listener, socket })
    }

    /// Starts the thread that accepts connections, and returns.
    pub(super) fn start(self) -> Result<()> {
        spawn(move || self.serve()).map_err(io("start the proxy relay"))
    }

    fn serve(self) {
        loop {
            match self.listener.accept() {
                Ok((tcp, _)) => {
                    let socket = self.socket.clone();
                    // A connection the relay cannot carry is closed; the program sees it end.
                    let _ = spawn(move || carry(tcp, &socket));
                }
                Err(_) => thread::sleep(ACCEPT_BACKOFF),
            }
        }
    }
}

/// One connection: a new Unix connection to the proxy, then bytes each way, one direction on this thread and the
/// other on a second. Connecting here, not in the listener, keeps a slow proxy from holding up other connections.
fn carry(tcp: TcpStream, socket: &std::path::Path) {
    let Ok(unix) = UnixStream::connect(socket) else { return };
    let (Ok(tcp_back), Ok(unix_back)) = (tcp.try_clone(), unix.try_clone()) else { return };
    if spawn(move || pump(unix_back, tcp_back)).is_ok() {
        pump(tcp, unix);
    }
}

/// Copies `from` into `to` until the end of `from`, then passes the end on. A failure in either direction ends
/// the connection both ways, so that the thread of the other direction does not wait on it for ever.
fn pump(mut from: impl Stream, mut to: impl Stream) {
    match io::copy(&mut from, &mut to) {
        Ok(_) => {
            let _ = to.shutdown(Shutdown::Write);
        }
        Err(_) => {
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
        }
    }
}

trait Stream: Read + Write {
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
}

impl Stream for UnixStream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        UnixStream::shutdown(self, how)
    }
}

fn spawn(work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new().name("relay".into()).stack_size(STACK).spawn(work).map(drop)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    use super::*;

    /// A proxy that echoes each connection's bytes back, upper-cased, once the relay has passed on their end.
    fn upper_proxy(dir: &std::path::Path) -> PathBuf {
        let path = dir.join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).unwrap();
                stream.write_all(&bytes.to_ascii_uppercase()).unwrap();
            }
        });
        path
    }

    #[test]
    fn bytes_and_the_end_of_each_direction_pass_through_the_relay() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay::bind(0, upper_proxy(dir.path())).unwrap();
        let port = relay.listener.local_addr().unwrap().port();
        relay.start().unwrap();
        for word in ["first", "second"] {
            let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            tcp.write_all(word.as_bytes()).unwrap();
            tcp.shutdown(Shutdown::Write).unwrap();
            let mut answer = String::new();
            io::BufReader::new(tcp).read_line(&mut answer).unwrap();
            assert_eq!(answer, word.to_ascii_uppercase());
        }
    }

    #[test]
    fn a_connection_the_proxy_cannot_take_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay::bind(0, dir.path().join("absent.sock")).unwrap();
        let port = relay.listener.local_addr().unwrap().port();
        relay.start().unwrap();
        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut bytes = Vec::new();
        assert_eq!(tcp.read_to_end(&mut bytes).unwrap(), 0);
    }
}
