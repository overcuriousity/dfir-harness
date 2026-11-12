use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use caps::CapSet;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl::set_pdeathsig;
use nix::sys::signal::Signal;
use nix::sys::statvfs::{FsFlags, statvfs};
use nix::unistd::{chdir, pivot_root};

use super::namespaces::write_id_maps;
use super::netlink::loopback_up;
use super::{Proof, exit_code};
use crate::error::{Result, io, sys};

/// Mounted over in this mount namespace only; it becomes the new root.
const NEW_ROOT: &str = "/tmp";
const OLD_ROOT: &str = ".old";
/// Linked when the host links them (merged /usr), bound read-only otherwise, so dynamic binaries find their loader.
const TOP_LEVEL_DIRS: [&str; 3] = ["lib", "lib64", "bin"];

/// PID 1 of the sandbox: builds the root, returns to the invoking ids, drops every capability and runs the programs.
pub(super) fn run(proof: Proof, uid: u32, gid: u32) -> Result<ExitCode> {
    set_pdeathsig(Signal::SIGKILL).map_err(sys("ask to die with its parent"))?;
    mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>)
        .map_err(sys("make the mounts private"))?;
    if matches!(proof, Proof::Loopback | Proof::NetDev) {
        loopback_up()?;
    }
    build_root(Path::new(NEW_ROOT))?;
    switch_root(Path::new(NEW_ROOT))?;
    unshare(CloneFlags::CLONE_NEWUSER).map_err(sys("enter the nested user namespace"))?;
    write_id_maps(&format!("{uid} 0 1"), &format!("{gid} 0 1"))?;
    drop_capabilities()?;
    for (program, args) in proof.programs() {
        let program = resolve(program);
        let status = Command::new(&program).args(*args).status().map_err(io(format!("run {}", program.display())))?;
        if !status.success() {
            return Ok(exit_code(status));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn build_root(new: &Path) -> Result<()> {
    mount(Some("tmpfs"), new, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some("mode=0755"))
        .map_err(sys(format!("mount a tmpfs on {}", new.display())))?;
    bind_read_only(Path::new("/usr"), &new.join("usr"))?;
    for name in TOP_LEVEL_DIRS {
        let host = Path::new("/").join(name);
        match fs::symlink_metadata(&host) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&host).map_err(io(format!("read the link {}", host.display())))?;
                symlink(&target, new.join(name)).map_err(io(format!("link /{name} in the new root")))?;
            }
            Ok(_) => bind_read_only(&host, &new.join(name))?,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io(format!("inspect {}", host.display()))(error)),
        }
    }
    let proc = new.join("proc");
    create_dir(&proc)?;
    mount(Some("proc"), &proc, Some("proc"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC, None::<&str>)
        .map_err(sys("mount a fresh /proc"))?;
    Ok(())
}

/// A bind remount may not clear flags the kernel locked on the source mount, so they are carried over.
fn bind_read_only(source: &Path, target: &Path) -> Result<()> {
    create_dir(target)?;
    mount(Some(source), target, None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REC, None::<&str>)
        .map_err(sys(format!("bind {}", source.display())))?;
    let present = statvfs(target).map_err(sys(format!("read the mount flags of {}", source.display())))?.flags();
    let mut flags = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY;
    for (fs_flag, ms_flag) in [
        (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
        (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
        (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
        (FsFlags::ST_NOATIME, MsFlags::MS_NOATIME),
        (FsFlags::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
    ] {
        if present.contains(fs_flag) {
            flags |= ms_flag;
        }
    }
    mount(None::<&str>, target, None::<&str>, flags, None::<&str>)
        .map_err(sys(format!("make {} read-only", source.display())))?;
    Ok(())
}

fn switch_root(new: &Path) -> Result<()> {
    let old: PathBuf = new.join(OLD_ROOT);
    create_dir(&old)?;
    pivot_root(new, &old).map_err(sys("pivot_root into the new root"))?;
    chdir("/").map_err(sys("change to the new root"))?;
    let old = Path::new("/").join(OLD_ROOT);
    umount2(&old, MntFlags::MNT_DETACH).map_err(sys("detach the old root"))?;
    fs::remove_dir(&old).map_err(io("remove the old root's mount point"))?;
    Ok(())
}

/// Bounding set first: dropping from it needs CAP_SETPCAP, which clearing the permitted set gives up.
fn drop_capabilities() -> Result<()> {
    for set in [CapSet::Bounding, CapSet::Ambient, CapSet::Inheritable, CapSet::Effective, CapSet::Permitted] {
        caps::clear(None, set)?;
    }
    Ok(())
}

fn create_dir(path: &Path) -> Result<()> {
    fs::create_dir(path).map_err(io(format!("create {}", path.display())))
}

/// A bare name is looked up in the sandbox's /usr/bin and /usr/local/bin, which the host's python3 may live in.
fn resolve(program: &str) -> PathBuf {
    if program.starts_with('/') {
        return PathBuf::from(program);
    }
    ["/usr/bin", "/usr/local/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(program))
        .find(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from(program))
}
