//! Builds the planned mount tree in a fresh root.
//!
//! The root is a tmpfs that `pivot_root` enters first, with the host's root kept at `/.old` until the tree is
//! built. Every path is opened one component at a time, and a symbolic link anywhere on the way is refused: the
//! working directory is writable by earlier calls, so a link there could otherwise point a read-only mount at the
//! wrong place or bind a host directory of the program's choosing. Sources are opened on the host before anything
//! covers them (the host's `/tmp` included); mounts are made through `/proc/self/fd`, on exactly what was opened.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::stat::{Mode, SFlag, fstat, mkdirat};
use nix::sys::statvfs::{FsFlags, fstatvfs};
use nix::unistd::{chdir, pivot_root};

use crate::error::{Result, SandboxError, io, sys, view_path};
use crate::view::{Mount, MountSource, enclosing};

/// Mounted over in this mount namespace only; it becomes the new root.
const NEW_ROOT: &str = "/tmp";
const OLD_ROOT: &str = "/.old";
/// The host's `/proc` while the old root is attached, then the sandbox's own.
const OLD_PROC: &str = "/.old/proc";
const NEW_PROC: &str = "/proc";
/// Bound over masked files; removed again before the root turns read-only.
const EMPTY_FILE: &str = "/.empty";
pub(super) const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
const DEVICE_LINKS: [(&str, &str); 4] = [
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
];
/// Flags a mount inherited into a user namespace is locked with; a remount that drops one fails with `EPERM`.
/// The access-time flags are locked too, but as one group, and a remount that passes none of them keeps the
/// group as it is; passing any one would set the rest to the default (relatime), so none is carried.
const LOCKED: [(FsFlags, MsFlags); 4] = [
    (FsFlags::ST_RDONLY, MsFlags::MS_RDONLY),
    (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
    (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
    (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
];

/// What [`open_path`] does with a component that does not exist.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    Skip,
    Dir,
    /// Directories on the way, a regular file last.
    File,
}

/// Builds `plan` in a new root and enters it. Must run in a private mount namespace; ends with the root, and
/// every mount planned read-only, read-only. Returns whether `/proc` is a fresh one.
pub(super) fn build(plan: &[Mount]) -> Result<bool> {
    masks_present(plan)?;
    let sources = plan
        .iter()
        .map(|mount| match &mount.source {
            MountSource::Bind(source) => existing(source).map(Some),
            _ => Ok(None),
        })
        .collect::<Result<Vec<_>>>()?;
    enter_new_root()?;
    let mut fresh_proc = true;
    let mut empty_dirs = Vec::new();
    for (mount, source) in plan.iter().zip(&sources) {
        match (&mount.source, source) {
            (MountSource::Bind(_), Some(source)) => bind(source, mount)?,
            (MountSource::Tmpfs, _) => tmpfs(mount)?,
            (MountSource::Proc, _) => fresh_proc &= proc(&mount.target)?,
            (MountSource::Dev, _) => dev(&mount.target)?,
            (MountSource::Empty, _) => {
                if empty(&mount.target)? {
                    empty_dirs.push(&mount.target);
                }
            }
            (MountSource::Bind(_), None) => {}
        }
    }
    drop(sources);
    leave_old_root()?;
    let read_only_dev = plan.iter().filter(|mount| mount.source == MountSource::Dev && mount.read_only);
    for target in read_only_dev.map(|mount| &mount.target).chain(empty_dirs) {
        remount(target, wanted(true, false), NEW_PROC)?;
    }
    remount(Path::new("/"), wanted(true, false), NEW_PROC)?;
    Ok(fresh_proc)
}

/// Each mask's target where the bind that shows it finds it on the host, checked before the pins above it are
/// opened, so that the error names what is missing.
fn masks_present(plan: &[Mount]) -> Result<()> {
    for (i, mount) in plan.iter().enumerate() {
        let shown = match enclosing(plan, i) {
            Some(Mount { source: MountSource::Bind(source), target, .. }) if mount.source == MountSource::Empty => {
                mount.target.strip_prefix(target).map(|rest| source.join(rest)).ok()
            }
            _ => None,
        };
        let gone = |host: PathBuf| fs::symlink_metadata(host).is_err_and(|error| error.kind() == ErrorKind::NotFound);
        if shown.is_some_and(gone) {
            return Err(SandboxError::MaskTargetMissing(mount.target.clone()));
        }
    }
    Ok(())
}

fn enter_new_root() -> Result<()> {
    let new = Path::new(NEW_ROOT);
    mount(Some("tmpfs"), new, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some("mode=0755"))
        .map_err(sys(format!("mount a tmpfs on {NEW_ROOT}")))?;
    let old = new.join(OLD_ROOT.trim_start_matches('/'));
    fs::create_dir(&old).map_err(io(format!("create {}", old.display())))?;
    pivot_root(new, &old).map_err(sys("pivot_root into the new root"))?;
    chdir("/").map_err(sys("change to the new root"))
}

fn leave_old_root() -> Result<()> {
    match fs::remove_file(EMPTY_FILE) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(io("remove the empty mask file")(error)),
        _ => {}
    }
    umount2(OLD_ROOT, MntFlags::MNT_DETACH).map_err(sys("detach the old root"))?;
    fs::remove_dir(OLD_ROOT).map_err(io("remove the old root's mount point"))
}

/// The path through which a mount call reaches exactly the file `fd` was opened on.
fn via(proc: &str, fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("{proc}/self/fd/{}", fd.as_raw_fd()))
}

fn bind(source: &OwnedFd, planned: &Mount) -> Result<()> {
    let target = &planned.target;
    let dir = is_dir(source, target)?;
    let point = create(target, if dir { Missing::Dir } else { Missing::File })?;
    mount(
        Some(&via(OLD_PROC, source)),
        &via(OLD_PROC, &point),
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(sys(format!("bind {}", target.display())))?;
    let mountinfo =
        fs::read_to_string(Path::new(OLD_PROC).join("self/mountinfo")).map_err(io("read the mount table"))?;
    let points = mount_points_at_or_below(&mountinfo, target);
    if !points.iter().any(|point| point == target) {
        return Err(SandboxError::MountMissing(target.clone()));
    }
    // The recursive bind brought the host's mounts below the source along; each needs the planned flags too.
    for point in points {
        remount(&point, wanted(planned.read_only, planned.exec), OLD_PROC)?;
    }
    Ok(())
}

fn tmpfs(planned: &Mount) -> Result<()> {
    let point = create(&planned.target, Missing::Dir)?;
    let flags = wanted(planned.read_only, planned.exec);
    mount(Some("tmpfs"), &via(OLD_PROC, &point), Some("tmpfs"), flags, Some("mode=1777"))
        .map_err(sys(format!("mount a tmpfs on {}", planned.target.display())))
}

/// A fresh `/proc`, or false after binding the host's. A kernel refuses a fresh one in a user namespace when the
/// host's has mounts over parts of it (a container's masks): it would show what they cover. The host's is then
/// bound, masks and all, the masks read-only (the plan's fallback); it shows the host's processes. `/proc` itself
/// stays writable at the mount, since init still writes the nested user namespace's id maps through it, and the
/// caller has Landlock allow reading only.
fn proc(target: &Path) -> Result<bool> {
    let point = create(target, Missing::Dir)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    match mount(Some("proc"), &via(OLD_PROC, &point), Some("proc"), flags, None::<&str>) {
        Ok(()) => return Ok(true),
        Err(Errno::EPERM) => {}
        Err(error) => return Err(sys("mount a fresh /proc")(error)),
    }
    let host = existing(Path::new(OLD_PROC))?;
    let planned =
        Mount { source: MountSource::Bind(OLD_PROC.into()), target: target.into(), read_only: false, exec: false };
    bind(&host, &planned)?;
    let mountinfo =
        fs::read_to_string(Path::new(OLD_PROC).join("self/mountinfo")).map_err(io("read the mount table"))?;
    for mask in mount_points_at_or_below(&mountinfo, target).iter().filter(|mask| mask.as_path() != target) {
        remount(mask, wanted(true, false), OLD_PROC)?;
    }
    Ok(false)
}

/// A tmpfs with a few device nodes bound from the host. The nodes cannot be `nodev`, or they would not open.
fn dev(target: &Path) -> Result<()> {
    let point = create(target, Missing::Dir)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("tmpfs"), &via(OLD_PROC, &point), Some("tmpfs"), flags, Some("mode=0755"))
        .map_err(sys(format!("mount a tmpfs on {}", target.display())))?;
    for name in DEVICES {
        let Some(host) = open_path(&Path::new(OLD_ROOT).join("dev").join(name), Missing::Skip)? else { continue };
        let node = target.join(name);
        let point = create(&node, Missing::File)?;
        mount(Some(&via(OLD_PROC, &host)), &via(OLD_PROC, &point), None::<&str>, MsFlags::MS_BIND, None::<&str>)
            .map_err(sys(format!("bind /dev/{name}")))?;
        remount(&node, MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC, OLD_PROC)?;
    }
    for (name, link) in DEVICE_LINKS {
        symlink(link, target.join(name)).map_err(io(format!("link /dev/{name}")))?;
    }
    Ok(())
}

/// Covers a directory with an empty tmpfs and a file with an empty read-only file. Returns true for a directory:
/// its tmpfs stays writable until the tree is built, since a planned mount inside it (the stored outputs inside a
/// hidden session directory) needs its mount point created there, and turns read-only with the root. A target
/// that is gone fails the call: the plan masks only what a bind shows, and the harness creates its files before
/// the first call, so an earlier call removed it, and could otherwise plant a file there.
fn empty(target: &Path) -> Result<bool> {
    let point = open_path(target, Missing::Skip)?.ok_or_else(|| SandboxError::MaskTargetMissing(target.into()))?;
    if is_dir(&point, target)? {
        mount(Some("tmpfs"), &via(OLD_PROC, &point), Some("tmpfs"), wanted(false, false), Some("mode=0755"))
            .map_err(sys(format!("hide {}", target.display())))?;
        return Ok(true);
    }
    let file = create(Path::new(EMPTY_FILE), Missing::File)?;
    mount(Some(&via(OLD_PROC, &file)), &via(OLD_PROC, &point), None::<&str>, MsFlags::MS_BIND, None::<&str>)
        .map_err(sys(format!("hide {}", target.display())))?;
    remount(target, wanted(true, false), OLD_PROC)?;
    Ok(false)
}

fn wanted(read_only: bool, exec: bool) -> MsFlags {
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    flags.set(MsFlags::MS_RDONLY, read_only);
    flags.set(MsFlags::MS_NOEXEC, !exec);
    flags
}

/// Remounts the mount on `point` with `flags`, keeping the flags it already has.
fn remount(point: &Path, flags: MsFlags, proc: &str) -> Result<()> {
    let fd = existing(point)?;
    let present = fstatvfs(&fd).map_err(sys(format!("read the mount flags of {}", point.display())))?.flags();
    let mut flags = flags | MsFlags::MS_BIND | MsFlags::MS_REMOUNT;
    for (fs_flag, ms_flag) in LOCKED {
        if present.contains(fs_flag) {
            flags |= ms_flag;
        }
    }
    mount(None::<&str>, &via(proc, &fd), None::<&str>, flags, None::<&str>)
        .map_err(sys(format!("set the mount flags of {}", point.display())))
}

/// Opens a path that must exist, refusing a link on the way.
pub(super) fn existing(path: &Path) -> Result<OwnedFd> {
    open_path(path, Missing::Skip)?
        .ok_or_else(|| io(format!("find {}", path.display()))(io::Error::from(ErrorKind::NotFound)))
}

fn create(path: &Path, missing: Missing) -> Result<OwnedFd> {
    open_path(path, missing)?
        .ok_or_else(|| io(format!("create {}", path.display()))(io::Error::from(ErrorKind::NotFound)))
}

fn is_dir(fd: &OwnedFd, path: &Path) -> Result<bool> {
    let stat = fstat(fd).map_err(view_path(format!("inspect {}", path.display())))?;
    Ok(SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFDIR)
}

/// Opens the absolute `path` from `/`, one component at a time and without following links, creating missing
/// components as `missing` says. Refuses a symbolic link anywhere on the way, and `.` or `..` in the path.
fn open_path(path: &Path, missing: Missing) -> Result<Option<OwnedFd>> {
    let flags = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut fd = open("/", flags | OFlag::O_DIRECTORY, Mode::empty()).map_err(view_path("open /"))?;
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name),
            _ => return Err(SandboxError::NotAPlainPath(path.to_path_buf())),
        }
    }
    let last = names.len().saturating_sub(1);
    for (i, name) in names.into_iter().enumerate() {
        let next = match openat(&fd, name, flags, Mode::empty()) {
            Err(Errno::ENOENT) if missing == Missing::Skip => return Ok(None),
            Err(Errno::ENOENT) => {
                make(&fd, name, missing == Missing::File && i == last, path)?;
                openat(&fd, name, flags, Mode::empty())
            }
            other => other,
        }
        .map_err(view_path(format!("open {}", path.display())))?;
        let stat = fstat(&next).map_err(view_path(format!("inspect {}", path.display())))?;
        if SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFLNK {
            return Err(SandboxError::LinkInPath(path.to_path_buf()));
        }
        fd = next;
    }
    Ok(Some(fd))
}

/// Creates one directory or empty file in `dir`; one that appeared meanwhile is fine, since it is opened next.
fn make(dir: &OwnedFd, name: &OsStr, file: bool, path: &Path) -> Result<()> {
    let made = if file {
        let flags = OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        openat(dir, name, flags, Mode::from_bits_truncate(0o644)).map(drop)
    } else {
        mkdirat(dir, name, Mode::from_bits_truncate(0o755))
    };
    match made {
        Ok(()) | Err(Errno::EEXIST) => Ok(()),
        Err(error) => Err(view_path(format!("create {}", path.display()))(error)),
    }
}

/// The mount points of a `/proc/self/mountinfo` text that are `target` or lie below it, in table order.
fn mount_points_at_or_below(mountinfo: &str, target: &Path) -> Vec<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(unescape)
        .filter(|point| point.starts_with(target))
        .collect()
}

/// The kernel writes space, tab, newline and backslash in a path as a backslash and three octal digits.
fn unescape(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|digits| bytes[i] == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d)));
        match octal {
            Some(digits) => {
                out.push(digits.iter().fold(0u8, |value, digit| value.wrapping_mul(8).wrapping_add(digit - b'0')));
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 27 0:21 / /proc rw,relatime - proc proc rw
101 27 254:0 /home/case /w rw,relatime - ext4 /dev/vda rw
102 101 7:0 / /w/image rw,relatime - ext4 /dev/loop0 rw
103 27 0:40 / /wa rw - tmpfs tmpfs rw
104 101 0:41 / /w/with\\040space rw - tmpfs tmpfs rw
105 102 0:42 / /w/image/deeper rw - tmpfs tmpfs rw
";

    #[test]
    fn every_mount_at_or_below_the_target_is_found_and_no_neighbour() {
        let points = mount_points_at_or_below(MOUNTINFO, Path::new("/w"));
        let expected: Vec<PathBuf> =
            ["/w", "/w/image", "/w/with space", "/w/image/deeper"].iter().map(PathBuf::from).collect();
        assert_eq!(points, expected);
    }

    #[test]
    fn an_escaped_backslash_and_a_lone_backslash_are_both_kept() {
        assert_eq!(unescape("/a\\134b"), PathBuf::from("/a\\b"));
        assert_eq!(unescape("/a\\b"), PathBuf::from("/a\\b"));
        assert_eq!(unescape("/tab\\011x"), PathBuf::from("/tab\tx"));
    }

    #[test]
    fn the_wanted_flags_are_always_nosuid_and_nodev() {
        assert_eq!(wanted(false, true), MsFlags::MS_NOSUID | MsFlags::MS_NODEV);
        assert_eq!(
            wanted(true, false),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_RDONLY | MsFlags::MS_NOEXEC
        );
    }
}
