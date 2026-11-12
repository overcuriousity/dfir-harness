//! Landlock rules that mirror the mount plan, so that the file system stays restricted where a mount alone would
//! not hold (task 7's degraded level) and a second time where it does.

use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};

use crate::error::Result;
use crate::protocol::NetworkRoute;
use crate::view::{Mount, MountSource};

/// The newest ABI this crate knows: "auto applies everything the kernel offers" (spec 5.1); best effort leaves
/// out what the running kernel lacks, and the report names the ABI that was in force.
const ABI_WANTED: ABI = ABI::V9;

/// Restricts the calling thread, and every process it starts, to the planned mounts. `namespaced` says that the
/// call runs in the sandbox's own namespaces: `/` is then its own root, whose listing shows nothing but the planned
/// mount points, and its network namespace holds nothing but loopback. Without them, a network call may make TCP
/// connections to the route's port only and bind none (spec 5.5, degraded level); inside them the namespace
/// already confines it, and programs may still serve one another on loopback. Returns the ABI in force, or `None`
/// when the kernel enforces nothing.
pub(crate) fn apply_landlock(mounts: &[Mount], route: Option<&NetworkRoute>, namespaced: bool) -> Result<Option<u8>> {
    let abi = ABI_WANTED;
    let route = route.filter(|_| !namespaced);
    let mut ruleset =
        Ruleset::default().set_compatibility(CompatLevel::BestEffort).handle_access(AccessFs::from_all(abi))?;
    if route.is_some() {
        ruleset = ruleset.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?;
    }
    let mut created = ruleset.create()?;
    if namespaced {
        created = created.add_rule(PathBeneath::new(PathFd::new("/")?, AccessFs::ReadDir))?;
    }
    for mount in mounts {
        let Some(access) = access(mount, abi) else { continue };
        created = created.add_rule(PathBeneath::new(PathFd::new(&mount.target)?, access))?;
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

/// What a mount allows: reading everywhere, writing where it is not read-only, execution where it is executable.
/// `/dev` is a read-only file system of device files that are written to (`/dev/null`), so writing to its files
/// stays allowed there; creating anything in it does not. An `Empty` mask needs no rule: it lies inside another
/// mount, and what it covers is gone.
fn access(mount: &Mount, abi: ABI) -> Option<BitFlags<AccessFs>> {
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
    if is_socket(&mount.target) {
        access |= AccessFs::ResolveUnix;
    }
    if !is_dir(&mount.target) {
        access &= AccessFs::from_file(abi);
    }
    Some(access)
}

fn is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn is_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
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

    #[test]
    fn a_read_only_mount_allows_reading_only_and_execution_only_where_exec_is_set() {
        let usr = access(&mount(MountSource::Bind("/usr".into()), "/usr", true, true), ABI::V5).unwrap();
        assert_eq!(usr, AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute);
        let ro = access(&mount(MountSource::Bind("/usr".into()), "/usr", true, false), ABI::V5).unwrap();
        assert_eq!(ro, AccessFs::ReadFile | AccessFs::ReadDir);
    }

    #[test]
    fn a_writable_mount_allows_writing_but_not_execution() {
        let tmp = access(&mount(MountSource::Tmpfs, "/tmp", false, false), ABI::V5).unwrap();
        assert!(tmp.contains(AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate));
        assert!(!tmp.contains(AccessFs::Execute));
    }

    #[test]
    fn dev_allows_writing_to_its_devices_but_creating_nothing() {
        let dev = access(&mount(MountSource::Dev, "/dev", true, false), ABI::V5).unwrap();
        assert!(dev.contains(AccessFs::WriteFile));
        assert!(!dev.contains(AccessFs::MakeReg) && !dev.contains(AccessFs::MakeChar));
    }

    #[test]
    fn a_mask_needs_no_rule() {
        assert_eq!(access(&mount(MountSource::Empty, "/etc/shadow", true, false), ABI::V5), None);
    }

    #[test]
    fn a_file_target_gets_only_the_rights_that_apply_to_a_file() {
        let file = access(&mount(MountSource::Bind("/etc/hostname".into()), "/etc/hostname", false, false), ABI::V5);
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
