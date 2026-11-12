//! `write`: the whole file, replaced in one step.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use super::{BuiltinResult, failed};

pub(super) fn write(path: &Path, content: &str) -> Result<BuiltinResult, String> {
    let created = fs::symlink_metadata(path).is_err();
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|error| failed(path, "written", &error))?;
    }
    replace(path, content.as_bytes())?;
    Ok(BuiltinResult::Written { bytes: content.len() as u64, created })
}

/// Writes a temporary file beside `path` and renames it over `path`, so that a reader sees the old file or the
/// new one. An existing file keeps its permissions.
pub(super) fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path.file_name().ok_or_else(|| format!("The path {} has no file name to write.", path.display()))?;
    let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(format!(".dfh-{}.tmp", std::process::id()));
    let temporary = directory.join(temporary_name);
    let fail = |error: std::io::Error| failed(path, "written", &error);
    let permissions = fs::metadata(path).ok().map(|meta| meta.permissions());
    let written = OpenOptions::new().write(true).create_new(true).open(&temporary).and_then(|mut file| {
        file.write_all(bytes)?;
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
}
