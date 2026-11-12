use std::os::fd::AsRawFd;

use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, recv, send, socket};

use crate::error::{Result, SandboxError, sys};

const MESSAGE_LEN: u32 = 32;
const RTM_NEWLINK: u16 = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST_ACK: u16 = 1 | 4;
const IFF_UP: u32 = 1;
/// `lo` is always the first interface of a new network namespace.
const LOOPBACK_INDEX: u32 = 1;

/// Sets `lo` up in the current network namespace; needs CAP_NET_ADMIN there.
pub(crate) fn loopback_up() -> Result<()> {
    let fd = socket(AddressFamily::Netlink, SockType::Raw, SockFlag::SOCK_CLOEXEC, SockProtocol::NetlinkRoute)
        .map_err(sys("open a netlink socket"))?;
    send(fd.as_raw_fd(), &new_link_up(), MsgFlags::empty())
        .map_err(sys("ask the kernel to bring the loopback interface up"))?;
    let mut reply = [0u8; 128];
    let len = recv(fd.as_raw_fd(), &mut reply, MsgFlags::empty())
        .map_err(sys("read the kernel's answer about the loopback interface"))?;
    parse_ack(&reply[..len])
}

/// An `RTM_NEWLINK` request that sets `IFF_UP` on interface 1 and asks for an acknowledgement.
fn new_link_up() -> [u8; 32] {
    let mut message = [0u8; 32];
    message[0..4].copy_from_slice(&MESSAGE_LEN.to_ne_bytes());
    message[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    message[6..8].copy_from_slice(&NLM_F_REQUEST_ACK.to_ne_bytes());
    message[8..12].copy_from_slice(&1u32.to_ne_bytes());
    message[20..24].copy_from_slice(&LOOPBACK_INDEX.to_ne_bytes());
    message[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
    message[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());
    message
}

/// The reply must be an `NLMSG_ERROR` whose error field (offset 16) is 0; a negative value is `-errno`.
fn parse_ack(reply: &[u8]) -> Result<()> {
    let field = |range: std::ops::Range<usize>| reply.get(range);
    let kind = field(4..6).and_then(|b| b.try_into().ok()).map(u16::from_ne_bytes);
    let error = field(16..20).and_then(|b| b.try_into().ok()).map(i32::from_ne_bytes);
    match (kind, error) {
        (Some(NLMSG_ERROR), Some(0)) => Ok(()),
        (Some(NLMSG_ERROR), Some(code)) if code < 0 => {
            Err(sys("bring the loopback interface up")(nix::Error::from_raw(-code)))
        }
        _ => Err(SandboxError::Usage(vec!["unexpected netlink reply to the loopback request".into()])),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ack(error: i32) -> Vec<u8> {
        let mut reply = vec![0u8; 36];
        reply[0..4].copy_from_slice(&36u32.to_ne_bytes());
        reply[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        reply[16..20].copy_from_slice(&error.to_ne_bytes());
        reply
    }

    #[test]
    fn the_request_is_the_32_byte_new_link_message_from_the_brief() {
        let m = new_link_up();
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 32);
        assert_eq!(u16::from_ne_bytes(m[4..6].try_into().unwrap()), 16);
        assert_eq!(u16::from_ne_bytes(m[6..8].try_into().unwrap()), 5);
        assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 1);
        assert_eq!(&m[12..20], &[0u8; 8]);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(m[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(m[28..32].try_into().unwrap()), 1);
    }

    #[test]
    fn an_acknowledgement_with_error_zero_is_success() {
        assert!(parse_ack(&ack(0)).is_ok());
    }

    #[test]
    fn a_negative_error_becomes_a_sentence_naming_the_errno() {
        let text = parse_ack(&ack(-1)).unwrap_err().to_string();
        assert!(text.starts_with("The sandbox could not bring the loopback interface up"), "{text}");
        assert!(text.contains("EPERM"), "{text}");
    }

    #[test]
    fn a_short_or_foreign_reply_is_refused() {
        assert!(parse_ack(&[0u8; 8]).is_err());
        let mut other = ack(0);
        other[4..6].copy_from_slice(&3u16.to_ne_bytes());
        assert!(parse_ack(&other).is_err());
    }
}
