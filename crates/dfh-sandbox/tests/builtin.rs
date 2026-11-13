#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{Dirs, run, sandbox_dirs, skip, userns_available};
use dfh_sandbox::{BuiltinResult, TextEdit, ToolRequest, WorkerRequest};
use nix::mount::{MntFlags, MsFlags, mount, umount2};

fn request(dirs: &Dirs, tool: ToolRequest) -> WorkerRequest {
    WorkerRequest { tool, ..dirs.exec(&["true"]) }
}

fn answer(dirs: &Dirs, tool: ToolRequest) -> BuiltinResult {
    let (out, report) = run(&request(dirs, tool));
    assert_eq!(report.error, None, "{report:?}");
    let line = String::from_utf8(out).unwrap();
    assert_eq!(line.lines().count(), 1, "stdout holds one result: {line}");
    serde_json::from_str(&line).unwrap_or_else(|error| panic!("not a BuiltinResult ({error}): {line}"))
}

fn error_message(result: BuiltinResult) -> String {
    match result {
        BuiltinResult::Error { message } => message,
        other => panic!("not an error: {other:?}"),
    }
}

#[test]
fn read_runs_inside_the_sandbox_and_cannot_see_the_home_directory() {
    const NAME: &str = "read_runs_inside_the_sandbox_and_cannot_see_the_home_directory";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    // A file outside every path of the view: a sibling of the test's directories under the target directory.
    let outside = dirs.root.path().canonicalize().unwrap().join("secret.txt");
    fs::write(&outside, "secret").unwrap();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let (out, report) =
        run(&request(&dirs, ToolRequest::Read { path: format!("{home}/.profile").into(), offset: None, limit: None }));
    assert_eq!(report.applied.level, "full", "{report:?}");
    let result: BuiltinResult = serde_json::from_slice(&out).unwrap();
    assert!(error_message(result).contains("No such file"));
    let result = answer(&dirs, ToolRequest::Read { path: outside, offset: None, limit: None });
    assert!(error_message(result).contains("No such file"));
}

#[test]
fn write_to_a_read_only_input_is_refused_by_the_kernel() {
    const NAME: &str = "write_to_a_read_only_input_is_refused_by_the_kernel";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    let target = dirs.ro.join("evidence.txt");
    let result = answer(&dirs, ToolRequest::Write { path: target.clone(), content: "tampered".into() });
    assert!(error_message(result).contains("Read-only file system"));
    assert!(!target.exists());
}

#[test]
fn edit_changes_a_file_in_the_working_directory() {
    const NAME: &str = "edit_changes_a_file_in_the_working_directory";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    fs::write(dirs.work.join("notes.txt"), "status: open\n").unwrap();
    let edits = vec![TextEdit { old_text: "open".into(), new_text: "closed".into() }];
    let result = answer(&dirs, ToolRequest::Edit { path: "notes.txt".into(), edits });
    assert_eq!(result, BuiltinResult::Edited { replacements: 1 });
    assert_eq!(fs::read_to_string(dirs.work.join("notes.txt")).unwrap(), "status: closed\n");
}

fn hashed(dirs: &Dirs, roots: Vec<PathBuf>) -> (u64, u64, u64, String) {
    let (files, bytes, errors, _, listing) = hashed_with_mounts(dirs, roots);
    (files, bytes, errors, listing)
}

/// `hashed`, and the count of mount points that are not walked.
fn hashed_with_mounts(dirs: &Dirs, roots: Vec<PathBuf>) -> (u64, u64, u64, u64, String) {
    match answer(dirs, ToolRequest::HashTree { roots }) {
        BuiltinResult::Hashed { files, bytes, errors, mounts, listing } => (files, bytes, errors, mounts, listing),
        other => panic!("not hashed: {other:?}"),
    }
}

#[test]
fn hash_tree_escapes_a_newline_a_backslash_and_bytes_that_are_not_utf8_in_a_path() {
    let dirs = sandbox_dirs();
    for name in [&b"line\nbreak"[..], b"back\\slash", b"bad\xff\xfe", "caf\u{e9}".as_bytes(), b"tab\tdel\x7f"] {
        fs::write(dirs.ro.join(OsStr::from_bytes(name)), "abc").unwrap();
    }
    let (files, _, errors, listing) = hashed(&dirs, vec![dirs.ro.clone()]);
    assert_eq!((files, errors), (5, 0), "{listing}");
    assert_eq!(listing.lines().count(), 5, "one line per file: {listing}");
    let ro = dirs.ro.display();
    for shown in ["line\\x0abreak", "back\\\\slash", "bad\\xff\\xfe", "caf\u{e9}", "tab\\x09del\\x7f"] {
        assert!(listing.contains(&format!("  3  {ro}/{shown}\n")), "{shown}: {listing}");
    }
}

#[test]
fn hash_tree_lists_an_unreadable_entry_as_an_error_and_goes_on() {
    let dirs = sandbox_dirs();
    fs::write(dirs.ro.join("readable"), "abc").unwrap();
    fs::write(dirs.ro.join("locked"), "secret").unwrap();
    fs::create_dir(dirs.ro.join("closed")).unwrap();
    fs::write(dirs.ro.join("closed/inside"), "x").unwrap();
    for path in ["locked", "closed"] {
        fs::set_permissions(dirs.ro.join(path), fs::Permissions::from_mode(0o000)).unwrap();
    }
    let (files, bytes, errors, listing) = hashed(&dirs, vec![dirs.ro.clone()]);
    for path in ["locked", "closed"] {
        fs::set_permissions(dirs.ro.join(path), fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!((files, bytes, errors), (1, 3, 2), "{listing}");
    let ro = dirs.ro.display();
    assert!(listing.contains(&format!("error  EACCES  {ro}/locked\n")), "{listing}");
    assert!(listing.contains(&format!("error  EACCES  {ro}/closed\n")), "{listing}");
    assert!(listing.contains(&format!("  3  {ro}/readable\n")), "{listing}");
}

#[test]
fn hash_tree_lists_each_file_once_when_one_root_lies_inside_another() {
    let dirs = sandbox_dirs();
    fs::create_dir(dirs.ro.join("sub")).unwrap();
    fs::write(dirs.ro.join("sub/f"), "abc").unwrap();
    fs::write(dirs.ro.join("g"), "de").unwrap();
    let (files, bytes, errors, listing) =
        hashed(&dirs, vec![dirs.ro.join("sub"), dirs.ro.clone(), dirs.ro.join("sub/../sub"), dirs.ro.clone()]);
    assert_eq!((files, bytes, errors), (2, 5, 0), "{listing}");
    assert_eq!(listing.lines().count(), 2, "{listing}");
}

#[test]
fn hash_tree_does_not_enter_a_directory_on_another_device_but_walks_a_root_that_is_a_mount_point() {
    const NAME: &str = "hash_tree_does_not_enter_a_directory_on_another_device_but_walks_a_root_that_is_a_mount_point";
    if !nix::unistd::geteuid().is_root() {
        return skip(NAME, "root, to mount a file system below the read-only input");
    }
    let dirs = sandbox_dirs();
    let mounted = dirs.ro.join("mnt");
    fs::create_dir(&mounted).unwrap();
    fs::write(dirs.ro.join("f"), "abc").unwrap();
    mount(Some("tmpfs"), &mounted, Some("tmpfs"), MsFlags::empty(), None::<&str>).unwrap();
    let _mounted = Mounted(&mounted);
    fs::write(mounted.join("inside"), "x").unwrap();
    let (files, _, _, mounts, listing) = hashed_with_mounts(&dirs, vec![dirs.ro.clone()]);
    assert_eq!((files, mounts), (1, 1), "{listing}");
    assert!(listing.contains(&format!("mount  0  {}\n", mounted.display())), "{listing}");
    assert!(!listing.contains("inside"), "{listing}");
    let (files, _, _, mounts, listing) = hashed_with_mounts(&dirs, vec![mounted.clone()]);
    assert_eq!((files, mounts), (1, 0), "{listing}");
    assert!(listing.contains(&format!("  1  {}/inside\n", mounted.display())), "{listing}");
    // An input that is a mount point inside another input is walked as a root of its own: not counted.
    let (files, _, _, mounts, listing) = hashed_with_mounts(&dirs, vec![dirs.ro.clone(), mounted.clone()]);
    assert_eq!((files, mounts), (2, 0), "{listing}");
    assert!(listing.contains(&format!("  1  {}/inside\n", mounted.display())), "{listing}");
}

/// Unmounts on drop, so that a failing test leaves no mount behind.
struct Mounted<'a>(&'a Path);

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        let _ = umount2(self.0, MntFlags::MNT_DETACH);
    }
}
