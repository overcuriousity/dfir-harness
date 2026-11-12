//! `hash_tree`: size and SHA-256 of every regular file below the roots.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{BuiltinResult, failed};

pub(super) fn hash_tree(roots: &[PathBuf]) -> Result<BuiltinResult, String> {
    // Keyed by path so that the listing is sorted however the roots overlap or are ordered.
    let mut entries = std::collections::BTreeMap::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut pending: Vec<PathBuf> = roots.to_vec();
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path).map_err(|error| failed(&path, "hashed", &error))?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            let target = fs::read_link(&path).map_err(|error| failed(&path, "hashed", &error))?;
            entries.insert(path.clone(), format!("link  0  {} -> {}", path.display(), target.display()));
        } else if kind.is_dir() {
            let children = fs::read_dir(&path).map_err(|error| failed(&path, "hashed", &error))?;
            for child in children {
                pending.push(child.map_err(|error| failed(&path, "hashed", &error))?.path());
            }
        } else if kind.is_file() {
            let (digest, size) = digest(&path)?;
            files += 1;
            bytes += size;
            entries.insert(path.clone(), format!("{digest}  {size}  {}", path.display()));
        } else {
            entries.insert(path.clone(), format!("special  0  {}", path.display()));
        }
    }
    let mut listing = String::new();
    for line in entries.values() {
        listing.push_str(line);
        listing.push('\n');
    }
    Ok(BuiltinResult::Hashed { files, bytes, listing })
}

fn digest(path: &Path) -> Result<(String, u64), String> {
    let fail = |error: std::io::Error| failed(path, "hashed", &error);
    let mut file = File::open(path).map_err(fail)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(fail)?;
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
        let result = hash_tree(&[base.to_path_buf()]).unwrap();
        let expected = format!("{EMPTY}  0  {0}/a\n{ABC}  3  {0}/sub/b\n", base.display());
        assert_eq!(result, BuiltinResult::Hashed { files: 2, bytes: 3, listing: expected });
    }

    #[test]
    fn symlinks_are_listed_as_links_and_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir(base.join("real")).unwrap();
        fs::write(base.join("real/x"), "abc").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let BuiltinResult::Hashed { files, listing, .. } = hash_tree(&[base.to_path_buf()]).unwrap() else {
            panic!("not hashed");
        };
        assert_eq!(files, 1);
        assert!(listing.contains(&format!("link  0  {0}/link -> {0}/real\n", base.display())), "{listing}");
        assert_eq!(listing.matches("  3  ").count(), 1, "{listing}");
    }

    #[test]
    fn a_fifo_is_listed_as_special_and_counted_in_neither_total() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        nix::unistd::mkfifo(&base.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        fs::write(base.join("f"), "abc").unwrap();
        let BuiltinResult::Hashed { files, bytes, listing } = hash_tree(&[base.to_path_buf()]).unwrap() else {
            panic!("not hashed");
        };
        assert_eq!((files, bytes), (1, 3));
        assert!(listing.contains(&format!("special  0  {}/pipe\n", base.display())), "{listing}");
    }

    #[test]
    fn a_missing_root_is_an_error_with_its_path() {
        let error = hash_tree(&["/nonexistent-root".into()]).unwrap_err();
        assert!(error.contains("/nonexistent-root") && error.contains("No such file"), "{error}");
    }
}
