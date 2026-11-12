//! Builds the planned mount tree in a fresh root.
//!
//! The root is a tmpfs that `pivot_root` enters first, with the host's root kept at `/.old` until the tree is
//! built. Sources are therefore read below `/.old`, where no mount of the new tree covers them (the host's `/tmp`
//! included), and targets resolve inside the new root, so a symbolic link cannot carry a mount out of the view.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::statvfs::{FsFlags, statvfs};
use nix::unistd::{chdir, pivot_root};

use crate::error::{Result, io, sys};
use crate::view::{Mount, MountSource};

/// Mounted over in this mount namespace only; it becomes the new root.
const NEW_ROOT: &str = "/tmp";
const OLD_ROOT: &str = "/.old";
/// Bound over masked files; removed again before the root turns read-only.
const EMPTY_FILE: &str = "/.empty";
const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
const DEVICE_LINKS: [(&str, &str); 4] = [
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
];
/// Flags a mount inherited into a user namespace is locked with; a remount that drops one fails with `EPERM`.
const LOCKED: [(FsFlags, MsFlags); 7] = [
    (FsFlags::ST_RDONLY, MsFlags::MS_RDONLY),
    (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
    (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
    (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
    (FsFlags::ST_NOATIME, MsFlags::MS_NOATIME),
    (FsFlags::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
    (FsFlags::ST_RELATIME, MsFlags::MS_RELATIME),
];

/// Builds `plan` in a new root and enters it. Must run in a private mount namespace; ends with the root, and
/// every mount planned read-only, read-only.
pub(super) fn build(plan: &[Mount]) -> Result<()> {
    // Resolved on the host, before the pivot: a link in a source path may point anywhere on the host.
    let sources = plan
        .iter()
        .map(|mount| match &mount.source {
            MountSource::Bind(source) => {
                fs::canonicalize(source).map(Some).map_err(io(format!("find {}", source.display())))
            }
            _ => Ok(None),
        })
        .collect::<Result<Vec<_>>>()?;
    enter_new_root()?;
    for (mount, source) in plan.iter().zip(&sources) {
        match (&mount.source, source) {
            (MountSource::Bind(_), Some(source)) => bind(&below_old_root(source), mount)?,
            (MountSource::Tmpfs, _) => tmpfs(mount)?,
            (MountSource::Proc, _) => proc(&mount.target)?,
            (MountSource::Dev, _) => dev(&mount.target)?,
            (MountSource::Empty, _) => empty(&mount.target)?,
            (MountSource::Bind(_), None) => {}
        }
    }
    leave_old_root()?;
    for mount in plan.iter().filter(|mount| mount.source == MountSource::Dev && mount.read_only) {
        remount(&mount.target, wanted(true, false))?;
    }
    remount(Path::new("/"), wanted(true, false))
}

fn enter_new_root() -> Result<()> {
    let new = Path::new(NEW_ROOT);
    mount(Some("tmpfs"), new, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some("mode=0755"))
        .map_err(sys(format!("mount a tmpfs on {NEW_ROOT}")))?;
    let old = new.join(OLD_ROOT.trim_start_matches('/'));
    create_dir(&old)?;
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

fn below_old_root(source: &Path) -> PathBuf {
    Path::new(OLD_ROOT).join(source.strip_prefix("/").unwrap_or(source))
}

fn bind(source: &Path, planned: &Mount) -> Result<()> {
    let target = &planned.target;
    create_target(target, source.is_dir())?;
    mount(Some(source), target, None::<&str>, MsFlags::MS_BIND | MsFlags::MS_REC, None::<&str>)
        .map_err(sys(format!("bind {}", target.display())))?;
    let mountinfo =
        fs::read_to_string(below_old_root(Path::new("/proc/self/mountinfo"))).map_err(io("read the mount table"))?;
    // The recursive bind brought the host's mounts below the source along; each needs the planned flags too.
    for point in mount_points_at_or_below(&mountinfo, target) {
        remount(&point, wanted(planned.read_only, planned.exec))?;
    }
    Ok(())
}

fn tmpfs(planned: &Mount) -> Result<()> {
    create_dir_all(&planned.target)?;
    let flags = wanted(planned.read_only, planned.exec);
    mount(Some("tmpfs"), &planned.target, Some("tmpfs"), flags, Some("mode=1777"))
        .map_err(sys(format!("mount a tmpfs on {}", planned.target.display())))
}

fn proc(target: &Path) -> Result<()> {
    create_dir_all(target)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("proc"), target, Some("proc"), flags, None::<&str>).map_err(sys("mount a fresh /proc"))
}

/// A tmpfs with a few device nodes bound from the host. The nodes cannot be `nodev`, or they would not open.
fn dev(target: &Path) -> Result<()> {
    create_dir_all(target)?;
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(Some("tmpfs"), target, Some("tmpfs"), flags, Some("mode=0755"))
        .map_err(sys(format!("mount a tmpfs on {}", target.display())))?;
    for name in DEVICES {
        let host = below_old_root(&Path::new("/dev").join(name));
        if !host.exists() {
            continue;
        }
        let node = target.join(name);
        create_target(&node, false)?;
        mount(Some(&host), &node, None::<&str>, MsFlags::MS_BIND, None::<&str>)
            .map_err(sys(format!("bind /dev/{name}")))?;
        remount(&node, MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC)?;
    }
    for (name, link) in DEVICE_LINKS {
        symlink(link, target.join(name)).map_err(io(format!("link /dev/{name}")))?;
    }
    Ok(())
}

/// Covers a directory with an empty read-only tmpfs and a file with an empty read-only file.
fn empty(target: &Path) -> Result<()> {
    let meta = match fs::metadata(target) {
        Ok(meta) => meta,
        // Not visible inside, so there is nothing to cover.
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io(format!("inspect {}", target.display()))(error)),
    };
    let masked = wanted(true, false);
    if meta.is_dir() {
        return mount(Some("tmpfs"), target, Some("tmpfs"), masked, Some("mode=0755"))
            .map_err(sys(format!("hide {}", target.display())));
    }
    if !Path::new(EMPTY_FILE).exists() {
        File::create(EMPTY_FILE).map_err(io("create the empty mask file"))?;
    }
    mount(Some(EMPTY_FILE), target, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        .map_err(sys(format!("hide {}", target.display())))?;
    remount(target, masked)
}

fn wanted(read_only: bool, exec: bool) -> MsFlags {
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    flags.set(MsFlags::MS_RDONLY, read_only);
    flags.set(MsFlags::MS_NOEXEC, !exec);
    flags
}

/// Remounts one mount point with `flags`, keeping the flags it already has.
fn remount(point: &Path, flags: MsFlags) -> Result<()> {
    let present = statvfs(point).map_err(sys(format!("read the mount flags of {}", point.display())))?.flags();
    let mut flags = flags | MsFlags::MS_BIND | MsFlags::MS_REMOUNT;
    for (fs_flag, ms_flag) in LOCKED {
        if present.contains(fs_flag) {
            flags |= ms_flag;
        }
    }
    mount(None::<&str>, point, None::<&str>, flags, None::<&str>)
        .map_err(sys(format!("set the mount flags of {}", point.display())))
}

fn create_target(target: &Path, dir: bool) -> Result<()> {
    if dir {
        return create_dir_all(target);
    }
    if let Some(parent) = target.parent() {
        create_dir_all(parent)?;
    }
    if fs::symlink_metadata(target).is_err() {
        File::create(target).map_err(io(format!("create {}", target.display())))?;
    }
    Ok(())
}

fn create_dir(path: &Path) -> Result<()> {
    fs::create_dir(path).map_err(io(format!("create {}", path.display())))
}

fn create_dir_all(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(io(format!("create {}", path.display())))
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
