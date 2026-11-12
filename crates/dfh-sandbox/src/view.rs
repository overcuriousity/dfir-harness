//! The filesystem view of a call (spec 5.2), planned as a list of mounts.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::protocol::{CallKind, FsView};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountSource {
    Bind(PathBuf),
    Tmpfs,
    Proc,
    Dev,
    /// An empty read-only directory, or an empty read-only file over a file.
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: MountSource,
    pub target: PathBuf,
    pub read_only: bool,
    pub exec: bool,
}

/// Credential files and directories hidden wherever `/etc` is visible; `/etc/sudoers*` is added by listing.
const CREDENTIALS: [&str; 4] = ["/etc/shadow", "/etc/gshadow", "/etc/ssh", "/etc/ssl/private"];
const SYSTEM_BIN_DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// Where a network call finds the harness's proxy socket.
pub(crate) const PROXY_SOCKET: &str = "/run/dfh/proxy.sock";

/// The mounts of one call, each parent before what lies inside it. Only `system_paths` and the credential masks
/// are looked up here: a system path is bound from its real path (`/bin` may be a link to `/usr/bin`), and one that
/// does not exist is left out. The other paths are planned as given; the worker refuses one that is not real.
pub fn plan_mounts(view: &FsView, call: &CallKind) -> Vec<Mount> {
    let network = matches!(call, CallKind::Network(_));
    let mut mounts: Vec<Mount> = view
        .system_paths
        .iter()
        .filter_map(|path| {
            let real = fs::canonicalize(path).ok()?;
            Some(Mount { source: MountSource::Bind(real), target: path.clone(), read_only: true, exec: true })
        })
        .collect();
    mounts.push(bind(&view.workdir, false, false));
    mounts.push(bind(&view.tools_dir, !network, true));
    let evidence = view.ro_paths.iter().chain(view.outputs_dir.iter());
    if network {
        // What a network call may not see is absent, or covered where another mount would show it.
        let covered: Vec<PathBuf> = evidence.filter(|path| visible(&mounts, path)).cloned().collect();
        mounts.extend(covered.iter().map(|path| empty(path)));
    } else {
        mounts.extend(evidence.map(|path| bind(path, true, false)).collect::<Vec<_>>());
    }
    // Planned after the binds that may show them, so that a mask on the same path as one stays on top.
    let masked: Vec<PathBuf> = view.masked.iter().filter(|path| visible(&mounts, path)).cloned().collect();
    mounts.extend(masked.iter().map(|path| empty(path)));
    let masks = credential_masks(&mounts, credential_paths());
    mounts.extend(masks);
    mounts.push(fresh(MountSource::Proc, "/proc", false, false));
    mounts.push(fresh(MountSource::Dev, "/dev", true, false));
    mounts.push(fresh(MountSource::Tmpfs, "/tmp", false, view.tmp_exec));
    mounts.push(fresh(MountSource::Tmpfs, "/dev/shm", false, view.tmp_exec));
    if let CallKind::Network(route) = call {
        mounts.push(Mount {
            source: MountSource::Bind(route.proxy_socket.clone()),
            target: PROXY_SOCKET.into(),
            read_only: true,
            exec: false,
        });
    }
    // Path order compares component by component, so a parent sorts before everything inside it; the sort is
    // stable, so of two mounts on the same path the later, more restrictive one stays on top.
    mounts.sort_by(|a, b| a.target.cmp(&b.target));
    let mut mounts = without_covered_masks(mounts);
    mounts.extend(pins(&mounts));
    mounts.sort_by(|a, b| a.target.cmp(&b.target));
    mounts
}

/// The mount that shows `mounts[i]`'s target before `mounts[i]` itself is made: the last one at or above it.
pub(crate) fn enclosing(mounts: &[Mount], i: usize) -> Option<&Mount> {
    mounts[..i].iter().rev().find(|outer| mounts[i].target.starts_with(&outer.target))
}

/// A mask inside another mask covers nothing that is still there; the worker refuses a mask whose target is
/// missing, so it is not planned.
fn without_covered_masks(mounts: Vec<Mount>) -> Vec<Mount> {
    let mut kept: Vec<Mount> = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let covered = mount.source == MountSource::Empty
            && kept
                .iter()
                .rev()
                .find(|outer| mount.target.starts_with(&outer.target))
                .is_some_and(|outer| outer.source == MountSource::Empty);
        if !covered {
            kept.push(mount);
        }
    }
    kept
}

/// Every directory between a writable bind and a mount inside it, bound onto itself with the bind's flags: a
/// mount point cannot be renamed or removed, so a call cannot move the directories above an input or a mask
/// aside and leave the next call to mount whatever it put at the old path.
fn pins(mounts: &[Mount]) -> Vec<Mount> {
    let mut pinned = std::collections::BTreeSet::new();
    for (i, inner) in mounts.iter().enumerate() {
        let Some(outer) = enclosing(mounts, i) else { continue };
        if outer.read_only || !matches!(outer.source, MountSource::Bind(_)) || outer.target == inner.target {
            continue;
        }
        let between = inner.target.ancestors().skip(1).take_while(|dir| *dir != outer.target);
        pinned.extend(between.map(|dir| (dir.to_path_buf(), outer.exec)));
    }
    pinned.into_iter().map(|(dir, exec)| bind(&dir, false, exec)).collect()
}

/// The tools directory, then the system program directories that lie under a system path.
pub fn fixed_path(view: &FsView) -> Vec<PathBuf> {
    let system = SYSTEM_BIN_DIRS
        .iter()
        .map(PathBuf::from)
        .filter(|dir| view.system_paths.iter().any(|path| dir.starts_with(path)));
    std::iter::once(view.tools_dir.clone()).chain(system).collect()
}

/// A bare name is looked up in [`fixed_path`]; a name with a slash is taken relative to the working directory.
pub fn resolve_program(argv0: &str, view: &FsView) -> Option<PathBuf> {
    if argv0.is_empty() {
        return None;
    }
    if argv0.contains('/') {
        let path: PathBuf = view.workdir.join(argv0).components().collect();
        return path.is_file().then_some(path);
    }
    fixed_path(view).into_iter().map(|dir| dir.join(argv0)).find(|path| is_executable(path))
}

fn bind(path: &Path, read_only: bool, exec: bool) -> Mount {
    Mount { source: MountSource::Bind(path.to_path_buf()), target: path.to_path_buf(), read_only, exec }
}

fn empty(path: &Path) -> Mount {
    Mount { source: MountSource::Empty, target: path.to_path_buf(), read_only: true, exec: false }
}

fn fresh(source: MountSource, target: &str, read_only: bool, exec: bool) -> Mount {
    Mount { source, target: target.into(), read_only, exec }
}

fn visible(mounts: &[Mount], path: &Path) -> bool {
    mounts.iter().any(|mount| matches!(mount.source, MountSource::Bind(_)) && path.starts_with(&mount.target))
}

/// A mask for each credential path at every place a bind shows its real path, so that a link on the way, in
/// `/etc` or in a system path, neither hides it from the mask nor leaves the mask on a link.
fn credential_masks(mounts: &[Mount], candidates: Vec<PathBuf>) -> Vec<Mount> {
    let real: Vec<PathBuf> = candidates.iter().filter_map(|path| fs::canonicalize(path).ok()).collect();
    let mut masks = Vec::new();
    for mount in mounts {
        let MountSource::Bind(source) = &mount.source else { continue };
        for path in &real {
            if let Ok(rest) = path.strip_prefix(source) {
                masks.push(empty(&mount.target.join(rest)));
            }
        }
    }
    masks
}

fn credential_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = CREDENTIALS.iter().map(PathBuf::from).collect();
    if let Ok(entries) = fs::read_dir("/etc") {
        let sudoers = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("sudoers"))
            .map(|entry| entry.path());
        paths.extend(sudoers);
    }
    paths
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::protocol::NetworkRoute;

    fn view() -> FsView {
        FsView {
            workdir: "/w".into(),
            ro_paths: vec!["/e".into(), "/w/in".into()],
            tools_dir: "/t".into(),
            outputs_dir: Some("/o".into()),
            system_paths: vec!["/usr".into(), "/etc".into()],
            tmp_exec: false,
            masked: vec![],
        }
    }

    fn route() -> NetworkRoute {
        NetworkRoute { proxy_socket: "/run/user/1000/dfh/proxy.sock".into(), port: 3128 }
    }

    fn index(m: &[Mount], target: &str) -> usize {
        m.iter().position(|m| m.target == Path::new(target)).unwrap_or_else(|| panic!("no mount at {target}: {m:#?}"))
    }

    fn find(m: &[Mount], target: &str) -> (bool, bool) {
        let mount = &m[index(m, target)];
        (mount.read_only, mount.exec)
    }

    fn source(m: &[Mount], target: &str) -> MountSource {
        m[index(m, target)].source.clone()
    }

    fn absent(m: &[Mount], target: &str) -> bool {
        !m.iter().any(|m| m.target == Path::new(target))
    }

    fn executable(path: &Path) {
        fs::write(path, "#!/bin/sh\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn an_analysis_call_sees_the_table_of_the_spec() {
        let m = plan_mounts(&view(), &CallKind::Analysis);
        assert_eq!(find(&m, "/w"), (false, false));
        assert_eq!(find(&m, "/e"), (true, false));
        assert_eq!(find(&m, "/w/in"), (true, false));
        assert_eq!(find(&m, "/t"), (true, true));
        assert_eq!(find(&m, "/o"), (true, false));
        assert_eq!(find(&m, "/usr"), (true, true));
        assert_eq!(find(&m, "/tmp"), (false, false));
        assert_eq!(find(&m, "/dev/shm"), (false, false));
        assert_eq!(source(&m, "/proc"), MountSource::Proc);
        assert_eq!(source(&m, "/dev"), MountSource::Dev);
        assert_eq!(source(&m, "/w"), MountSource::Bind("/w".into()));
        assert!(absent(&m, "/run/dfh/proxy.sock"));
    }

    #[test]
    fn a_network_call_hides_inputs_and_outputs_and_may_write_tools() {
        let m = plan_mounts(&view(), &CallKind::Network(route()));
        assert!(absent(&m, "/e") && absent(&m, "/o"));
        assert_eq!(source(&m, "/w/in"), MountSource::Empty);
        assert_eq!(find(&m, "/t"), (false, true));
        assert_eq!(find(&m, "/w"), (false, false));
        assert_eq!(source(&m, "/run/dfh/proxy.sock"), MountSource::Bind(route().proxy_socket));
    }

    #[test]
    fn a_masked_path_is_covered_where_a_bind_shows_it_and_absent_elsewhere() {
        let masked =
            FsView { masked: vec!["/w/.cfg".into(), "/e/sessions".into(), "/home/u/.config".into()], ..view() };
        for call in [CallKind::Analysis, CallKind::Network(route())] {
            let m = plan_mounts(&masked, &call);
            assert_eq!(source(&m, "/w/.cfg"), MountSource::Empty);
            assert!(absent(&m, "/home/u/.config"), "{m:#?}");
            assert_eq!(m.iter().any(|m| m.target == Path::new("/e/sessions")), call == CallKind::Analysis);
        }
        let same = FsView { masked: vec!["/e".into()], ..view() };
        let m = plan_mounts(&same, &CallKind::Analysis);
        assert_eq!(m.iter().rfind(|m| m.target == Path::new("/e")).unwrap().source, MountSource::Empty);
    }

    #[test]
    fn a_parent_is_mounted_before_what_lies_inside_it() {
        for call in [CallKind::Analysis, CallKind::Network(route())] {
            let m = plan_mounts(&view(), &call);
            assert!(index(&m, "/w") < index(&m, "/w/in"));
            assert!(index(&m, "/dev") < index(&m, "/dev/shm"));
            for (i, inner) in m.iter().enumerate() {
                for outer in &m[i + 1..] {
                    assert!(!inner.target.starts_with(&outer.target) || inner.target == outer.target, "{m:#?}");
                }
            }
        }
    }

    #[test]
    fn every_directory_between_a_writable_bind_and_a_mount_inside_it_is_pinned_with_the_binds_flags() {
        let deep = FsView {
            ro_paths: vec!["/w/a/b/ev".into()],
            masked: vec!["/w/c/d/cfg".into(), "/t/x/hidden".into()],
            outputs_dir: None,
            ..view()
        };
        let m = plan_mounts(&deep, &CallKind::Analysis);
        for dir in ["/w/a", "/w/a/b", "/w/c", "/w/c/d"] {
            assert_eq!(find(&m, dir), (false, false), "{dir}: {m:#?}");
        }
        assert!(absent(&m, "/t/x"), "the tools directory is read-only in an analysis call: {m:#?}");
        assert_eq!(find(&m, "/w/a/b/ev"), (true, false));
        let m = plan_mounts(&deep, &CallKind::Network(route()));
        assert_eq!(find(&m, "/t/x"), (false, true), "{m:#?}");
        assert_eq!(find(&m, "/w/a/b"), (false, false), "{m:#?}");
        assert_eq!(source(&m, "/w/a/b/ev"), MountSource::Empty);
        assert!(index(&m, "/w/a") < index(&m, "/w/a/b") && index(&m, "/w/a/b") < index(&m, "/w/a/b/ev"));
    }

    #[test]
    fn a_mask_inside_another_mask_is_not_planned_since_the_outer_one_covers_it() {
        let nested = FsView { masked: vec!["/w/data".into(), "/w/data/session".into()], ..view() };
        let m = plan_mounts(&nested, &CallKind::Analysis);
        assert_eq!(source(&m, "/w/data"), MountSource::Empty);
        assert!(absent(&m, "/w/data/session"), "{m:#?}");
        let twice = FsView { masked: vec!["/w/data".into(), "/w/data".into()], ..view() };
        let m = plan_mounts(&twice, &CallKind::Analysis);
        assert_eq!(m.iter().filter(|m| m.target == Path::new("/w/data")).count(), 1, "{m:#?}");
    }

    #[test]
    fn tmp_allows_execution_only_with_tmp_exec() {
        let m = plan_mounts(&view(), &CallKind::Analysis);
        assert_eq!(find(&m, "/tmp"), (false, false));
        assert_eq!(find(&m, "/dev/shm"), (false, false));
        let m = plan_mounts(&FsView { tmp_exec: true, ..view() }, &CallKind::Analysis);
        assert_eq!(find(&m, "/tmp"), (false, true));
        assert_eq!(find(&m, "/dev/shm"), (false, true));
    }

    #[test]
    fn credential_files_under_etc_are_masked() {
        let m = plan_mounts(&view(), &CallKind::Analysis);
        let mut wanted: Vec<PathBuf> =
            ["/etc/shadow", "/etc/gshadow", "/etc/ssh", "/etc/ssl/private"].iter().map(PathBuf::from).collect();
        for entry in fs::read_dir("/etc").unwrap() {
            let name = entry.unwrap().file_name();
            if name.to_string_lossy().starts_with("sudoers") {
                wanted.push(Path::new("/etc").join(name));
            }
        }
        for path in wanted {
            let masked = m.iter().any(|m| m.target == path && m.source == MountSource::Empty && m.read_only);
            assert_eq!(masked, path.exists(), "{}: {m:#?}", path.display());
        }
        let without_etc = FsView { system_paths: vec!["/usr".into()], ..view() };
        let m = plan_mounts(&without_etc, &CallKind::Analysis);
        assert!(!m.iter().any(|m| m.target.starts_with("/etc")), "{m:#?}");
    }

    #[test]
    fn a_linked_system_path_is_bound_from_its_real_path_and_its_credentials_are_masked_there() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("real/ssh")).unwrap();
        fs::write(base.join("real/shadow"), "secret").unwrap();
        symlink("real", base.join("link")).unwrap();
        symlink("../real/ssh", base.join("real/ssh-link")).unwrap();
        let linked = FsView { system_paths: vec![base.join("link")], ..view() };
        let m = plan_mounts(&linked, &CallKind::Analysis);
        assert_eq!(source(&m, base.join("link").to_str().unwrap()), MountSource::Bind(base.join("real")));
        let masks = credential_masks(&m, vec![base.join("real/shadow"), base.join("link/ssh-link"), base.join("none")]);
        let targets: Vec<PathBuf> = masks.iter().map(|mask| mask.target.clone()).collect();
        assert_eq!(targets, [base.join("link/shadow"), base.join("link/ssh")]);
        assert!(masks.iter().all(|mask| mask.source == MountSource::Empty && mask.read_only));
    }

    #[test]
    fn a_system_path_that_does_not_exist_is_left_out() {
        let missing = "/nonexistent-dfh-system-path";
        let with_missing = FsView { system_paths: vec!["/usr".into(), missing.into()], ..view() };
        let m = plan_mounts(&with_missing, &CallKind::Analysis);
        assert!(absent(&m, missing));
        assert_eq!(find(&m, "/usr"), (true, true));
    }

    #[test]
    fn the_fixed_path_is_the_tools_directory_then_the_system_directories_under_a_system_path() {
        let only_usr = FsView { system_paths: vec!["/usr".into()], ..view() };
        let expected: Vec<PathBuf> =
            ["/t", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"].iter().map(PathBuf::from).collect();
        assert_eq!(fixed_path(&only_usr), expected);
        let with_bin = FsView { system_paths: vec!["/usr".into(), "/sbin".into(), "/bin".into()], ..view() };
        assert_eq!(fixed_path(&with_bin).len(), 7);
    }

    #[test]
    fn a_bare_name_resolves_through_the_fixed_path_tools_first() {
        let tools = tempfile::tempdir().unwrap();
        executable(&tools.path().join("sh"));
        let view =
            FsView { tools_dir: tools.path().into(), system_paths: vec!["/usr".into(), "/bin".into()], ..view() };
        assert_eq!(resolve_program("sh", &view), Some(tools.path().join("sh")));
        let ls = resolve_program("ls", &view).unwrap();
        assert!(fixed_path(&view).iter().any(|dir| ls == dir.join("ls")), "{}", ls.display());
    }

    #[test]
    fn a_name_with_a_slash_resolves_relative_to_the_working_directory() {
        let work = tempfile::tempdir().unwrap();
        fs::create_dir(work.path().join("sub")).unwrap();
        executable(&work.path().join("s.sh"));
        executable(&work.path().join("sub/x"));
        let view = FsView { workdir: work.path().into(), ..view() };
        assert_eq!(resolve_program("./s.sh", &view), Some(work.path().join("s.sh")));
        assert_eq!(resolve_program("sub/x", &view), Some(work.path().join("sub/x")));
        assert_eq!(resolve_program("/usr/bin/env", &view), Some("/usr/bin/env".into()));
    }

    #[test]
    fn a_name_that_resolves_nowhere_is_none() {
        let work = tempfile::tempdir().unwrap();
        let view = FsView { workdir: work.path().into(), ..view() };
        assert_eq!(resolve_program("no-such-program-dfh", &view), None);
        assert_eq!(resolve_program("./missing", &view), None);
        assert_eq!(resolve_program("", &view), None);
    }
}
