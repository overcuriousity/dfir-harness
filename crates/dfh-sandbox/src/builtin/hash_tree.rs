//! `hash_tree`: size and SHA-256 of every regular file below the roots.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::BuiltinResult;

pub(super) fn hash_tree(roots: &[PathBuf]) -> BuiltinResult {
    // Keyed by path so that the listing is sorted however the roots are ordered.
    let mut lines: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    let roots = distinct(roots);
    // Each path with the device of the root it was reached from; a root has none yet.
    let mut pending: Vec<(PathBuf, Option<u64>)> = roots.iter().map(|root| (root.clone(), None)).collect();
    let mut mounts = 0u64;
    let mut list = |path: &Path, text: String| lines.insert(path.to_path_buf(), text);
    // Each path is reached once, and one that fails gets no other line.
    let mut errors: Vec<(PathBuf, io::Error)> = Vec::new();
    while let Some((path, device)) = pending.pop() {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                errors.push((path, error));
                continue;
            }
        };
        let kind = meta.file_type();
        let shown = escape(path.as_os_str());
        if kind.is_symlink() {
            match fs::read_link(&path) {
                Ok(target) => {
                    list(&path, format!("link  0  {shown} -> {}", escape(target.as_os_str())));
                }
                Err(error) => errors.push((path, error)),
            }
        } else if kind.is_dir() {
            let device = device.unwrap_or(meta.dev());
            if meta.dev() != device {
                if !roots.contains(&path) {
                    mounts += 1;
                }
                list(&path, format!("mount  0  {shown}"));
                continue;
            }
            match fs::read_dir(&path) {
                Ok(children) => {
                    for child in children {
                        match child {
                            Ok(child) => pending.push((child.path(), Some(device))),
                            Err(error) => {
                                errors.push((path.clone(), error));
                                break;
                            }
                        }
                    }
                }
                Err(error) => errors.push((path, error)),
            }
        } else if kind.is_file() {
            match digest(&path) {
                Ok((digest, size)) => {
                    files += 1;
                    bytes += size;
                    list(&path, format!("{digest}  {size}  {shown}"));
                }
                Err(error) => errors.push((path, error)),
            }
        } else {
            list(&path, format!("special  0  {shown}"));
        }
    }
    let error_lines = errors.len() as u64;
    for (path, error) in errors {
        let text = format!("error  {}  {}", errno_name(&error), escape(path.as_os_str()));
        lines.insert(path, text);
    }
    let mut listing = String::new();
    for line in lines.values() {
        listing.push_str(line);
        listing.push('\n');
    }
    BuiltinResult::Hashed { files, bytes, errors: error_lines, mounts, listing }
}

/// The roots at their real places, without one that the walk of another reaches, so that no file is walked twice.
/// A root that cannot be resolved is kept as given; walking it lists its error.
fn distinct(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut real: Vec<PathBuf> =
        roots.iter().map(|root| fs::canonicalize(root).unwrap_or_else(|_| root.clone())).collect();
    // Component order puts a directory before everything under it.
    real.sort();
    let mut kept: Vec<PathBuf> = Vec::new();
    for root in real {
        if !kept.iter().any(|outer| root.starts_with(outer) && reaches(outer, &root)) {
            kept.push(root);
        }
    }
    kept
}

/// Whether the walk of `outer` reaches `inner`, which lies under it: no directory on the way, `inner` included,
/// is on another device (the walk lists such a one as a mount and does not enter it).
fn reaches(outer: &Path, inner: &Path) -> bool {
    let Ok(device) = fs::symlink_metadata(outer).map(|meta| meta.dev()) else { return true };
    inner
        .ancestors()
        .take_while(|dir| *dir != outer)
        .all(|dir| fs::symlink_metadata(dir).map_or(true, |meta| !meta.is_dir() || meta.dev() == device))
}

/// A path as one field of a line: a backslash doubled, every control byte and every byte that is not part of
/// valid UTF-8 as `\xHH`, so that a name cannot break or forge a line. A `>` after ` -` is written `\x3e`, so
/// that no field holds ` ->` and the first ` -> ` of a link line is the one between its path and its target.
fn escape(path: &OsStr) -> String {
    let mut shown = String::new();
    for chunk in path.as_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => shown.push_str("\\\\"),
                '>' if shown.ends_with(" -") => shown.push_str("\\x3e"),
                c if c.is_ascii_control() => {
                    let _ = write!(shown, "\\x{:02x}", u32::from(c));
                }
                c => shown.push(c),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(shown, "\\x{byte:02x}");
        }
    }
    shown
}

/// The symbolic name of the error's errno, such as `EACCES`.
fn errno_name(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{:?}", nix::errno::Errno::from_raw(code)),
        None => "EIO".to_string(),
    }
}

fn digest(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = match file.read(&mut buffer) {
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        size += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn every_regular_file_is_listed_with_size_and_sha256_sorted_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir(base.join("sub")).unwrap();
        fs::write(base.join("sub/b"), "abc").unwrap();
        fs::write(base.join("a"), "").unwrap();
        let result = hash_tree(&[base.to_path_buf()]);
        let expected = format!("{EMPTY}  0  {0}/a\n{ABC}  3  {0}/sub/b\n", base.display());
        assert_eq!(result, BuiltinResult::Hashed { files: 2, bytes: 3, errors: 0, mounts: 0, listing: expected });
    }

    #[test]
    fn symlinks_are_listed_as_links_and_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir(base.join("real")).unwrap();
        fs::write(base.join("real/x"), "abc").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let BuiltinResult::Hashed { files, listing, .. } = hash_tree(&[base.to_path_buf()]) else {
            panic!("not hashed");
        };
        assert_eq!(files, 1);
        assert!(listing.contains(&format!("link  0  {0}/link -> {0}/real\n", base.display())), "{listing}");
        assert_eq!(listing.matches("  3  ").count(), 1, "{listing}");
    }

    #[test]
    fn a_link_line_reads_one_way_whatever_the_names_hold() {
        let listing_of = |name: &str, target: &str| {
            let dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(target, dir.path().join(name)).unwrap();
            let BuiltinResult::Hashed { listing, .. } = hash_tree(&[dir.path().to_path_buf()]) else {
                panic!("not hashed");
            };
            listing.replace(&format!("{}/", dir.path().display()), "")
        };
        assert_eq!(listing_of("a -> b", "c"), "link  0  a -\\x3e b -> c\n");
        assert_eq!(listing_of("a", "b -> c"), "link  0  a -> b -\\x3e c\n");
        assert_eq!(listing_of("a ->", " -> c"), "link  0  a -\\x3e ->  -\\x3e c\n");
        // What is not ` ->` stays as it is, and a name that spells the escape is told from it by its backslash.
        assert_eq!(listing_of("a->b - > -", "> -\\x3e"), "link  0  a->b - > - -> > -\\\\x3e\n");
    }

    #[test]
    fn a_file_name_with_an_arrow_is_written_as_it_would_be_in_a_link_line() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("x -> y"), "abc").unwrap();
        let BuiltinResult::Hashed { listing, .. } = hash_tree(&[dir.path().to_path_buf()]) else {
            panic!("not hashed");
        };
        assert_eq!(listing, format!("{ABC}  3  {}/x -\\x3e y\n", dir.path().display()));
    }

    #[test]
    fn a_fifo_is_listed_as_special_and_counted_in_neither_total() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        nix::unistd::mkfifo(&base.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        fs::write(base.join("f"), "abc").unwrap();
        let BuiltinResult::Hashed { files, bytes, listing, .. } = hash_tree(&[base.to_path_buf()]) else {
            panic!("not hashed");
        };
        assert_eq!((files, bytes), (1, 3));
        assert!(listing.contains(&format!("special  0  {}/pipe\n", base.display())), "{listing}");
    }

    #[test]
    fn a_missing_root_is_listed_as_an_error_with_its_errno() {
        let result = hash_tree(&["/nonexistent-root".into()]);
        let listing = "error  ENOENT  /nonexistent-root\n".to_string();
        assert_eq!(result, BuiltinResult::Hashed { files: 0, bytes: 0, errors: 1, mounts: 0, listing });
    }
}
