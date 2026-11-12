//! `write`: the whole file, replaced in one step.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{BuiltinResult, failed};

pub(super) fn write(path: &Path, content: &str) -> Result<BuiltinResult, String> {
    refuse_link(path, "write to")?;
    let created = fs::symlink_metadata(path).is_err();
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|error| failed(path, "written", &error))?;
    }
    replace(path, content.as_bytes())?;
    Ok(BuiltinResult::Written { bytes: content.len() as u64, created })
}

/// Refuses a path whose last component is a symbolic link: replacing it would turn the link into a copy.
pub(super) fn refuse_link(path: &Path, verb: &str) -> Result<(), String> {
    match fs::read_link(path) {
        Ok(target) => {
            Err(format!("{} is a symbolic link to {}; {verb} the target instead.", path.display(), target.display()))
        }
        Err(_) => Ok(()),
    }
}

/// Writes a temporary file beside `path` and renames it over `path`, so that a reader sees the old file or the
/// new one. An existing file keeps its permissions.
pub(super) fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path.file_name().ok_or_else(|| format!("The path {} has no file name to write.", path.display()))?;
    let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fail = |error: std::io::Error| failed(path, "written", &error);
    let permissions = fs::metadata(path).ok().map(|meta| meta.permissions());
    let (mut file, temporary) = create_temporary(directory, name).map_err(fail)?;
    let written = file.write_all(bytes).and_then(|()| {
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.sync_all()
    });
    let renamed = written.and_then(|()| fs::rename(&temporary, path));
    if renamed.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    renamed.map_err(fail)
}

/// A new file beside the target under a name nothing else has: a killed worker may have left one of an earlier
/// name, and a name must not repeat even though the worker is PID 1 of its namespace every time.
fn create_temporary(directory: &Path, name: &std::ffi::OsStr) -> std::io::Result<(fs::File, std::path::PathBuf)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.subsec_nanos());
    for _ in 0..32 {
        let mut temporary_name = std::ffi::OsString::from(".");
        temporary_name.push(name);
        temporary_name.push(format!(".dfh-{nanos:x}-{}.tmp", COUNTER.fetch_add(1, Ordering::Relaxed)));
        let temporary = directory.join(temporary_name);
        match OpenOptions::new().write(true).create_new(true).open(&temporary) {
            Ok(file) => return Ok((file, temporary)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::AlreadyExists.into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn write_creates_the_file_and_its_parent_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/note.txt");
        assert_eq!(write(&path, "hello").unwrap(), BuiltinResult::Written { bytes: 5, created: true });
        assert_eq!(fs::read_to_string(path).unwrap(), "hello");
    }

    #[test]
    fn write_replaces_an_existing_file_in_one_step() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("note.txt");
        fs::write(&path, "old content").unwrap();
        assert_eq!(write(&path, "new").unwrap(), BuiltinResult::Written { bytes: 3, created: false });
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["note.txt"]);
    }

    #[test]
    fn write_refuses_a_symbolic_link_and_names_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        let link = dir.path().join("link.txt");
        fs::write(&real, "keep").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = write(&link, "x").unwrap_err();
        assert_eq!(
            error,
            format!("{} is a symbolic link to {}; write to the target instead.", link.display(), real.display())
        );
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(real).unwrap(), "keep");
    }
}
