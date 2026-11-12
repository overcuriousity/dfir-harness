//! The system-call deny list (spec 5.4).
//!
//! Two filters, since a seccompiler filter has one action for every match: `clone3` answers `ENOSYS`, so that libc
//! falls back to `clone`, whose flags a filter can read; everything else on the list answers `EPERM`. Each filter
//! first checks the architecture and kills a process of any other one, which is what stops 32-bit system calls.

use std::collections::BTreeMap;

use libc::c_long;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule, TargetArch,
};

use crate::error::Result;
use crate::protocol::CallKind;

/// Always denied, whatever the arguments.
const DENIED: [c_long; 40] = [
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_fsopen,
    libc::SYS_fsmount,
    libc::SYS_fsconfig,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    SYS_OPEN_TREE_ATTR,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_setns,
    libc::SYS_unshare,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    SYS_KEXEC_FILE_LOAD,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_open_by_handle_at,
    libc::SYS_personality,
];

/// Linux 6.15; libc has no constant for it yet. The number is the same on x86_64 and aarch64.
const SYS_OPEN_TREE_ATTR: c_long = 467;
/// libc has no constant for it on aarch64 with musl.
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: c_long = 294;
#[cfg(not(target_arch = "aarch64"))]
const SYS_KEXEC_FILE_LOAD: c_long = libc::SYS_kexec_file_load;

const NAMESPACE_FLAGS: [c_long; 8] = [
    libc::CLONE_NEWNS as c_long,
    libc::CLONE_NEWUTS as c_long,
    libc::CLONE_NEWIPC as c_long,
    libc::CLONE_NEWUSER as c_long,
    libc::CLONE_NEWPID as c_long,
    libc::CLONE_NEWNET as c_long,
    libc::CLONE_NEWCGROUP as c_long,
    libc::CLONE_NEWTIME as c_long,
];

/// `ioctl` requests that put input into a terminal or reach the console. At the degraded level the program stays
/// in the harness's session, so its terminal would be the harness's. The numbers are the same on x86_64 and
/// aarch64; libc's constants differ in type between gnu and musl.
const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541C;

/// On x86_64 the kernel also dispatches x32 system calls, numbered with this bit. A kernel built without the x32
/// ABI answers `ENOSYS` to them, but the filter sees the number before that and denies them all the same.
#[cfg(target_arch = "x86_64")]
const X32_BIT: c_long = 0x4000_0000;
/// The x32 numbers, before the bit, of `ptrace`, `kexec_load`, `process_vm_readv` and `process_vm_writev`, which differ from x86_64's.
#[cfg(target_arch = "x86_64")]
const X32_ONLY: [c_long; 4] = [521, 528, 539, 540];

const SIGSYS: i32 = libc::SIGSYS;
const KILLED: &str = "killed by the system-call filter";
const KILLED_32_BIT: &str = "killed by the system-call filter; 32-bit programs are not supported";

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

/// Installs both filters on the calling thread only (no TSYNC); `no_new_privs` must be set first. Every thread and
/// process started from it afterwards inherits them. `namespaced` says that the call has a network namespace of
/// its own.
pub(crate) fn apply_seccomp(call: &CallKind, namespaced: bool) -> Result<()> {
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(seccompiler::Error::from)?;
    let enosys = with_x32(BTreeMap::from([(libc::SYS_clone3, vec![])]));
    let eperm = with_x32(denied(call, namespaced)?);
    for (rules, errno) in [(enosys, libc::ENOSYS), (eperm, libc::EPERM)] {
        let action = SeccompAction::Errno(errno.unsigned_abs());
        let filter = SeccompFilter::new(rules, SeccompAction::Allow, action, arch).map_err(seccompiler::Error::from)?;
        let program = BpfProgram::try_from(filter).map_err(seccompiler::Error::from)?;
        seccompiler::apply_filter(&program)?;
    }
    Ok(())
}

/// The `EPERM` rules: the deny list, `clone` with a namespace flag, the terminal requests of `ioctl`, and sockets:
/// an analysis call opens Unix sockets only; a network call in its own network namespace Unix, internet and
/// netlink sockets; one without a network namespace Unix sockets and TCP, and it listens for no connection.
fn denied(call: &CallKind, namespaced: bool) -> Result<Rules> {
    let mut rules: Rules = DENIED.iter().map(|&nr| (nr, vec![])).collect();
    let clone = NAMESPACE_FLAGS
        .iter()
        .map(|&flag| rule(0, SeccompCmpOp::MaskedEq(flag.unsigned_abs()), flag.unsigned_abs()))
        .collect::<Result<Vec<_>>>()?;
    rules.insert(libc::SYS_clone, clone);
    // The kernel reads the request as an unsigned int, so the low 32 bits that a Dword compares are all of it.
    rules.insert(libc::SYS_ioctl, vec![rule(1, SeccompCmpOp::Eq, TIOCSTI)?, rule(1, SeccompCmpOp::Eq, TIOCLINUX)?]);
    #[cfg(target_arch = "x86_64")]
    rules.extend(X32_ONLY.iter().map(|nr| (nr | X32_BIT, vec![])));
    let not_unix = || rule(0, SeccompCmpOp::Ne, word(libc::AF_UNIX));
    match call {
        CallKind::Analysis => {
            rules.insert(libc::SYS_socket, vec![not_unix()?]);
            rules.insert(libc::SYS_socketpair, vec![not_unix()?]);
        }
        CallKind::Network(_) if !namespaced => {
            rules.insert(libc::SYS_socket, tcp_or_unix_only()?);
            rules.insert(libc::SYS_socketpair, vec![not_unix()?]);
            let fast_open = word(libc::MSG_FASTOPEN);
            for &(nr, flags) in SENDS {
                rules.insert(nr, vec![rule(flags, SeccompCmpOp::MaskedEq(fast_open), fast_open)?]);
            }
            // `listen` on an unbound socket binds it to a port of every address, past Landlock's bind rule: an
            // inbound channel from the host outside the proxy. The filter cannot tell a TCP socket from a Unix one.
            for nr in [libc::SYS_listen, libc::SYS_accept, libc::SYS_accept4] {
                rules.insert(nr, vec![]);
            }
        }
        CallKind::Network(_) => {
            // A network namespace does not isolate every family: vsock, for one, reaches the hypervisor.
            let families = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK].map(word);
            rules.insert(libc::SYS_socket, vec![conditions(families.map(|f| (0, SeccompCmpOp::Ne, f)))?]);
            rules.insert(libc::SYS_socketpair, vec![not_unix()?]);
        }
    }
    Ok(rules)
}

/// The calls that send with flags, and the argument that holds them. With MSG_FASTOPEN a TCP socket connects
/// without `connect`, where Landlock does not look. The x32 `sendmsg` and `sendmmsg` have numbers of their own.
const SENDS: &[(c_long, u8)] = &[
    (libc::SYS_sendto, 3),
    (libc::SYS_sendmsg, 2),
    (libc::SYS_sendmmsg, 3),
    #[cfg(target_arch = "x86_64")]
    (518 | X32_BIT, 2),
    #[cfg(target_arch = "x86_64")]
    (538 | X32_BIT, 3),
];

/// Without a network namespace Landlock holds a program to the proxy port only for TCP, so nothing else may be
/// opened: no family but Unix, IPv4 and IPv6, and of the internet ones only stream sockets of TCP itself. A stream
/// socket of another protocol (MPTCP, SCTP) is not TCP to Landlock either.
fn tcp_or_unix_only() -> Result<Vec<SeccompRule>> {
    let families = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6].map(word);
    let mut rules = vec![conditions(families.iter().map(|&f| (0, SeccompCmpOp::Ne, f)))?];
    for internet in [libc::AF_INET, libc::AF_INET6].map(word) {
        let is = || (0, SeccompCmpOp::Eq, internet);
        // `type & 0xf != SOCK_STREAM` (1): bit 0 clear, or one of bits 1 to 3 set. The bits above carry
        // SOCK_NONBLOCK and SOCK_CLOEXEC.
        rules.push(conditions([is(), (1, SeccompCmpOp::MaskedEq(0x1), 0)])?);
        for bit in [0x2, 0x4, 0x8] {
            rules.push(conditions([is(), (1, SeccompCmpOp::MaskedEq(bit), bit)])?);
        }
        rules.push(conditions([is(), (2, SeccompCmpOp::Ne, 0), (2, SeccompCmpOp::Ne, word(libc::IPPROTO_TCP))])?);
    }
    Ok(rules)
}

/// An address family, protocol or flag as the filter compares it.
fn word(value: libc::c_int) -> u64 {
    value.unsigned_abs().into()
}

/// A rule of one condition on a 32-bit argument: flags and address families fit in one.
fn rule(arg: u8, op: SeccompCmpOp, value: u64) -> Result<SeccompRule> {
    conditions([(arg, op, value)])
}

/// A rule that matches when every condition holds, each on a 32-bit argument.
fn conditions(conditions: impl IntoIterator<Item = (u8, SeccompCmpOp, u64)>) -> Result<SeccompRule> {
    let conditions = conditions
        .into_iter()
        .map(|(arg, op, value)| SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(seccompiler::Error::from)?;
    Ok(SeccompRule::new(conditions).map_err(seccompiler::Error::from)?)
}

#[cfg(target_arch = "x86_64")]
fn with_x32(mut rules: Rules) -> Rules {
    let x32: Vec<(i64, Vec<SeccompRule>)> = rules.iter().map(|(nr, rules)| (nr | X32_BIT, rules.clone())).collect();
    rules.extend(x32);
    rules
}

#[cfg(not(target_arch = "x86_64"))]
fn with_x32(rules: Rules) -> Rules {
    rules
}

/// The message for a program that `signal` ended, when that was the filter's kill; `program_head` is the start of
/// the program's file, whose ELF class byte says whether it was a 32-bit program.
pub(crate) fn filter_kill_message(signal: i32, program_head: &[u8]) -> Option<String> {
    if signal != SIGSYS {
        return None;
    }
    let elf32 = program_head.len() >= 5 && program_head.starts_with(b"\x7fELF") && program_head[4] == 1;
    Some(if elf32 { KILLED_32_BIT } else { KILLED }.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_program_killed_by_sigsys_whose_file_is_a_32_bit_elf_gets_the_plain_message() {
        assert_eq!(filter_kill_message(31, b"\x7fELF\x01\x01\x01"), Some(KILLED_32_BIT.to_owned()));
        assert_eq!(filter_kill_message(31, b"\x7fELF\x02\x01\x01"), Some(KILLED.to_owned()));
        assert_eq!(filter_kill_message(31, b"#!/bi"), Some(KILLED.to_owned()));
        assert_eq!(filter_kill_message(31, b""), Some(KILLED.to_owned()));
        assert_eq!(filter_kill_message(9, b"\x7fELF\x01"), None);
    }

    #[test]
    fn every_denied_number_is_entered_again_with_the_x32_bit() {
        let rules = with_x32(denied(&CallKind::Analysis, true).unwrap());
        if cfg!(target_arch = "x86_64") {
            for nr in DENIED.iter().chain(&[libc::SYS_clone, libc::SYS_socket, libc::SYS_socketpair]) {
                assert!(rules.contains_key(&(nr | 0x4000_0000)), "{nr}");
            }
            for nr in [521, 528, 539, 540] {
                assert!(rules.contains_key(&(nr | 0x4000_0000)), "{nr}");
            }
        }
    }

    #[test]
    fn only_a_network_call_without_a_network_namespace_may_not_listen() {
        let route = crate::protocol::NetworkRoute { proxy_socket: "/p.sock".into(), port: 3128 };
        let listening = [libc::SYS_listen, libc::SYS_accept, libc::SYS_accept4];
        let rules = with_x32(denied(&CallKind::Network(route.clone()), true).unwrap());
        assert!(rules.contains_key(&libc::SYS_socket) && rules.contains_key(&libc::SYS_clone));
        assert!(!listening.iter().any(|nr| rules.contains_key(nr)));
        let rules = with_x32(denied(&CallKind::Network(route), false).unwrap());
        assert!(rules.contains_key(&libc::SYS_socket) && rules.contains_key(&libc::SYS_socketpair));
        for nr in listening {
            assert_eq!(rules.get(&nr).map(Vec::len), Some(0), "{nr}");
            if cfg!(target_arch = "x86_64") {
                assert!(rules.contains_key(&(nr | 0x4000_0000)), "{nr}");
            }
        }
    }
}
