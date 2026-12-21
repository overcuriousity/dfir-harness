//! The export folder: a sealed copy of a session that verifies on its own, with `verify.py` and the signers' keys.

use crate::log::{hold_lock, writable_session_id};
use crate::seal::read_seals;
use crate::verify::{file_digest, is_signed_export_seal};
use crate::{Result, SealReason, SessionError, Signing, seal};
use std::path::{Path, PathBuf};

/// The dependency-free verifier written into every export.
pub const VERIFY_PY: &str = include_str!("verify.py");

pub(crate) const MANIFEST: &str = "MANIFEST.sha256";
pub(crate) const MANIFEST_SIGNATURE: &str = "MANIFEST.sha256.asc";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOutcome {
    pub out_dir: PathBuf,
    /// the files listed in `MANIFEST.sha256`
    pub files: u64,
    pub manifest_signed: bool,
    /// fingerprints of the keys that made a valid seal signature, whose public keys are in `keys/`
    pub signers: Vec<String>,
    /// one sentence each: the export seal left unsigned or not copied, the manifest left unsigned
    pub warnings: Vec<String>,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SessionError + '_ {
    move |source| SessionError::Io { path: path.to_path_buf(), source }
}

/// Seals the session (reason `export`), then writes `out_dir`: `session/`, `keys/<fingerprint>.asc`, `verify.py`,
/// `MANIFEST.sha256` and, when the key can sign, `MANIFEST.sha256.asc`. A session open in another process and a
/// non-empty `out_dir` are refused before anything is written.
pub fn export(session_dir: &Path, out_dir: &Path, signing: &Signing) -> Result<ExportOutcome> {
    let id = writable_session_id(session_dir)?;
    // held until the export is written: entries appended meanwhile would be copied but not sealed, and a log copied
    // while a line is written would end in a fragment
    let _lock = hold_lock(session_dir).map_err(|error| match error {
        SessionError::Locked(_) => SessionError::Refused(format!(
            "The session {id} is open in another process; close it there and export again."
        )),
        other => other,
    })?;
    match std::fs::read_dir(out_dir) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(SessionError::Refused(format!("The export folder {} is not empty.", out_dir.display())));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(SessionError::Io { path: out_dir.to_path_buf(), source }),
    }
    if inside(out_dir, session_dir)? {
        // the copy would copy itself, and the session would hold a folder that is not its own
        return Err(SessionError::Refused(format!(
            "The export folder {} is inside the session directory; choose a folder outside it.",
            out_dir.display()
        )));
    }
    let mut warnings: Vec<String> =
        seal(session_dir, SealReason::Export, signing)?.and_then(|outcome| outcome.warning).into_iter().collect();
    let session_copy = out_dir.join("session");
    std::fs::create_dir_all(&session_copy).map_err(io(&session_copy))?;
    copy_regular_files(session_dir, &session_copy)?;

    let mut signers: Vec<String> = Vec::new();
    if let Some(gpg) = signing.gpg {
        for seal in read_seals(&session_copy.join("seals")).into_iter().flatten().filter(|seal| seal.signed) {
            let check = gpg.verify_clearsigned(&seal.raw);
            if let Some(fingerprint) = check.fingerprint.filter(|_| check.valid)
                && !signers.contains(&fingerprint)
            {
                signers.push(fingerprint);
            }
        }
    }
    let keys = out_dir.join("keys");
    std::fs::create_dir_all(&keys).map_err(io(&keys))?;
    if let Some(gpg) = signing.gpg {
        for fingerprint in &signers {
            let key = gpg.export_public_keys(std::slice::from_ref(fingerprint))?;
            let path = keys.join(format!("{fingerprint}.asc"));
            std::fs::write(&path, key).map_err(io(&path))?;
        }
    }
    let script = out_dir.join("verify.py");
    std::fs::write(&script, VERIFY_PY).map_err(io(&script))?;

    let files = export_files(out_dir).map_err(io(out_dir))?;
    let mut manifest = String::new();
    for (relative, path) in &files {
        let (_, digest) = file_digest(path).map_err(io(path))?;
        manifest.push_str(&format!("{digest}  {relative}\n"));
    }
    let manifest_path = out_dir.join(MANIFEST);
    std::fs::write(&manifest_path, &manifest).map_err(io(&manifest_path))?;
    // a key that cannot sign leaves the manifest unsigned, as it leaves a seal unsigned; verify reports both
    let signature = match (signing.gpg, signing.key) {
        (Some(gpg), Some(key)) => match gpg.detach_sign(key, manifest.as_bytes()) {
            Ok(signature) => Some(signature),
            Err(error) => {
                let why = match error {
                    SessionError::Gpg(message) => message,
                    other => other.to_string(),
                };
                let why = why.trim_end_matches('.');
                warnings
                    .push(format!("The manifest was written unsigned ({why}); export again once the key can sign."));
                None
            }
        },
        _ => None,
    };
    match &signature {
        Some(signature) => {
            let path = out_dir.join(MANIFEST_SIGNATURE);
            std::fs::write(&path, signature).map_err(io(&path))?;
        }
        None => {
            if read_seals(&session_copy.join("seals")).iter().flatten().any(is_signed_export_seal) {
                warnings.push(
                    "The session was exported signed before, so verify fails this export's unsigned manifest; \
                     export again with the key."
                        .into(),
                );
            }
        }
    }
    Ok(ExportOutcome {
        out_dir: out_dir.to_path_buf(),
        files: files.len() as u64,
        manifest_signed: signature.is_some(),
        signers,
        warnings,
    })
}

/// Whether `path`, which need not exist yet, is `dir` or lies below it.
fn inside(path: &Path, dir: &Path) -> Result<bool> {
    let dir = std::fs::canonicalize(dir).map_err(io(dir))?;
    // a relative `out` has no existing parent to resolve until it is made absolute against the working directory
    let path = std::path::absolute(path).map_err(io(path))?;
    // the nearest part of `path` that exists decides; what follows it cannot be a link elsewhere
    let mut existing = path.as_path();
    loop {
        match std::fs::canonicalize(existing) {
            Ok(real) => return Ok(real.starts_with(&dir)),
            Err(_) => match existing.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
                _ => return Ok(false),
            },
        }
    }
}

/// Copies the regular files below `from`, folders included; dot files are the temporary names of blobs and seals
/// being written, and are left out.
fn copy_regular_files(from: &Path, to: &Path) -> Result<()> {
    for entry in std::fs::read_dir(from).map_err(io(from))? {
        let entry = entry.map_err(io(from))?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let kind = entry.file_type().map_err(io(&entry.path()))?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            std::fs::create_dir_all(&target).map_err(io(&target))?;
            copy_regular_files(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target).map_err(io(&target))?;
        }
    }
    Ok(())
}

/// Every file below an export folder by its relative `/` path, sorted, except the manifest and its signature.
/// Folders are entered; anything else, a symbolic link included, counts as a file.
pub(crate) fn export_files(root: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type()?.is_dir() {
                pending.push((entry.path(), format!("{relative}/")));
            } else if relative != MANIFEST && relative != MANIFEST_SIGNATURE {
                files.push((relative, entry.path()));
            }
        }
    }
    files.sort();
    Ok(files)
}
