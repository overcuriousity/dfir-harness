//! Landlock rules that mirror the mount plan, so that the file system stays restricted where a mount alone would
//! not hold (the degraded level) and a second time where it does.

use std::os::fd::OwnedFd;
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::{Mode, SFlag, fstat};

use super::mounts::{DEVICES, existing};
use crate::error::{Result, sys};
use crate::protocol::NetworkRoute;
use crate::view::{Mount, MountSource};

/// The newest ABI this crate knows: "auto applies everything the kernel offers" (spec 5.1); best effort leaves
/// out what the running kernel lacks, and the report names the ABI that was in force.
const ABI_WANTED: ABI = ABI::V9;

/// Restricts the calling thread, and every process it starts, to the planned mounts. `namespaced` says that the
/// call runs in the sandbox's own namespaces: `/` is then its own root, whose listing shows nothing but the planned
/// mount points, and its network namespace holds nothing but loopback. Without them, a network call may make TCP
/// connections to the route's port only and bind none (spec 5.5, degraded level); inside them the namespace
/// already confines it, and programs may still serve one another on loopback. From ABI 6 the call is also scoped:
/// it can signal no process and reach no abstract Unix socket outside its own domain; without namespaces that is
/// what keeps it from the user's other processes and their sockets. Returns the ABI in force, or `None` when the
/// kernel enforces nothing.
pub(crate) fn apply_landlock(mounts: &[Mount], route: Option<&NetworkRoute>, namespaced: bool) -> Result<Option<u8>> {
    let abi = ABI_WANTED;
    let route = route.filter(|_| !namespaced);
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))?
        .scope(Scope::from_all(abi))?;
    if route.is_some() {
        ruleset = ruleset.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?;
    }
    let mut created = ruleset.create()?;
    if namespaced {
        created = created.add_rule(PathBeneath::new(PathFd::new("/")?, AccessFs::ReadDir))?;
    }
    for mount in mounts {
        for fd in rule_files(mount, namespaced)? {
            let Some(mut access) = access(mount, kind(&fd)?, abi) else { continue };
            if !namespaced && mount.source == MountSource::Proc {
                // The host's /proc, not one of the sandbox's own: reading only.
                access &= AccessFs::ReadFile | AccessFs::ReadDir;
            }
            created = created.add_rule(PathBeneath::new(fd, access))?;
        }
    }
    if let Some(route) = route {
        // Connecting only: a program that could bind the port could stand in for the proxy.
        created = created.add_rule(NetPort::new(route.port, AccessNet::ConnectTcp))?;
    }
    let status = created.restrict_self()?;
    Ok(match (status.ruleset, status.landlock) {
        (RulesetStatus::NotEnforced, _) => None,
        (_, LandlockStatus::Available { effective_abi, .. }) => Some(effective_abi as u8),
        (_, _) => None,
    })
}

/// The files the rule of one mount is for. Inside the namespaces, its target. Without them (the flat stage), what
/// the mount would have shown: a bind's source, opened without following a link, since a link planted in the
/// writable working directory would otherwise widen the rule; the host's own `/proc`; and of `/dev` the device
/// files that the full level binds, except `tty`. The host's `/tmp` and `/dev/shm` get none: every other program
/// shares them, and inputs may lie in them. A flat-stage program stays in the harness's
/// session, where `/dev/tty` is the harness's terminal. A file that does not exist needs no rule.
fn rule_files(mount: &Mount, namespaced: bool) -> Result<Vec<OwnedFd>> {
    if namespaced {
        return Ok(open_host(&mount.target)?.into_iter().collect());
    }
    Ok(match &mount.source {
        MountSource::Bind(source) => vec![existing(source)?],
        MountSource::Proc => open_host(&mount.target)?.into_iter().collect(),
        MountSource::Tmpfs => vec![],
        MountSource::Dev => {
            let devices = DEVICES.iter().filter(|&&name| name != "tty");
            devices
                .map(|name| open_host(&mount.target.join(name)))
                .filter_map(Result::transpose)
                .collect::<Result<_>>()?
        }
        MountSource::Empty => vec![],
    })
}

fn open_host(path: &Path) -> Result<Option<OwnedFd>> {
    match open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(sys(format!("open {} for its Landlock rule", path.display()))(error)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kind {
    dir: bool,
    socket: bool,
}

fn kind(fd: &OwnedFd) -> Result<Kind> {
    let stat = fstat(fd).map_err(sys("inspect a file for its Landlock rule"))?;
    let format = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    Ok(Kind { dir: format == SFlag::S_IFDIR, socket: format == SFlag::S_IFSOCK })
}

/// What a mount allows: reading everywhere, writing where it is not read-only, execution where it is executable.
/// `/dev` is a read-only file system of device files that are written to (`/dev/null`), so writing to its files
/// stays allowed there; creating anything in it does not. An `Empty` mask needs no rule: it lies inside another
/// mount, and what it covers is gone.
fn access(mount: &Mount, kind: Kind, abi: ABI) -> Option<BitFlags<AccessFs>> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let mut access = match mount.source {
        MountSource::Empty => return None,
        MountSource::Dev => read | AccessFs::WriteFile | AccessFs::Truncate | AccessFs::IoctlDev,
        _ if mount.read_only => read,
        _ => read | AccessFs::from_write(abi),
    };
    if mount.exec {
        access |= AccessFs::Execute;
    }
    if kind.socket {
        access |= AccessFs::ResolveUnix;
    }
    if !kind.dir {
        access &= AccessFs::from_file(abi);
    }
    Some(access)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::thread;

    fn mount(source: MountSource, target: &str, read_only: bool, exec: bool) -> Mount {
        Mount { source, target: PathBuf::from(target), read_only, exec }
    }

    const DIR: Kind = Kind { dir: true, socket: false };
    const FILE: Kind = Kind { dir: false, socket: false };

    #[test]
    fn a_read_only_mount_allows_reading_only_and_execution_only_where_exec_is_set() {
        let usr = access(&mount(MountSource::Bind("/usr".into()), "/usr", true, true), DIR, ABI::V5).unwrap();
        assert_eq!(usr, AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute);
        let ro = access(&mount(MountSource::Bind("/usr".into()), "/usr", true, false), DIR, ABI::V5).unwrap();
        assert_eq!(ro, AccessFs::ReadFile | AccessFs::ReadDir);
    }

    #[test]
    fn a_writable_mount_allows_writing_but_not_execution() {
        let tmp = access(&mount(MountSource::Tmpfs, "/tmp", false, false), DIR, ABI::V5).unwrap();
        assert!(tmp.contains(AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate));
        assert!(!tmp.contains(AccessFs::Execute));
    }

    #[test]
    fn dev_allows_writing_to_its_devices_but_creating_nothing() {
        let dev = access(&mount(MountSource::Dev, "/dev", true, false), DIR, ABI::V5).unwrap();
        assert!(dev.contains(AccessFs::WriteFile));
        assert!(!dev.contains(AccessFs::MakeReg) && !dev.contains(AccessFs::MakeChar));
    }

    #[test]
    fn a_mask_needs_no_rule() {
        assert_eq!(access(&mount(MountSource::Empty, "/etc/shadow", true, false), FILE, ABI::V5), None);
    }

    #[test]
    fn a_file_target_gets_only_the_rights_that_apply_to_a_file() {
        let file =
            access(&mount(MountSource::Bind("/etc/hostname".into()), "/etc/hostname", false, false), FILE, ABI::V5);
        assert_eq!(file.unwrap() & !AccessFs::from_file(ABI::V5), BitFlags::EMPTY);
    }

    /// Landlock restricts only the thread that applies it, so a throwaway thread tries the connections.
    #[test]
    fn without_namespaces_a_network_call_reaches_the_proxy_port_only() {
        let open = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let (proxy, elsewhere) = (open.local_addr().unwrap(), other.local_addr().unwrap());
        let route = NetworkRoute { proxy_socket: "/p.sock".into(), port: proxy.port() };
        let tried = thread::spawn(move || {
            let abi = apply_landlock(&[], Some(&route), false).unwrap();
            let kind = |result: std::io::Result<TcpStream>| result.map(drop).map_err(|e| e.kind());
            (
                abi,
                kind(TcpStream::connect(proxy)),
                kind(TcpStream::connect(elsewhere)),
                TcpListener::bind("127.0.0.1:0").is_ok(),
            )
        });
        let (abi, to_proxy, to_elsewhere, bound) = tried.join().unwrap();
        if abi.is_none_or(|abi| abi < 4) {
            return eprintln!("SKIPPED without_namespaces_a_network_call_reaches_the_proxy_port_only: landlock 4");
        }
        assert_eq!(to_proxy, Ok(()));
        assert_eq!(to_elsewhere, Err(ErrorKind::PermissionDenied));
        assert!(!bound);
    }
}
