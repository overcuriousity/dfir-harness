use crate::canonical::{canonical_json, compact_utc, utc_now};
use crate::merkle;
use crate::{FORMAT, Gpg, Hash, Result, SessionError};
use serde_json::{Value, json};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

const SEALS: &str = "seals";

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SessionError + '_ {
    move |source| SessionError::Io { path: path.to_path_buf(), source }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealReason {
    Idle,
    Close,
    Manual,
    Export,
}

impl SealReason {
    pub fn as_str(self) -> &'static str {
        match self {
            SealReason::Idle => "idle",
            SealReason::Close => "close",
            SealReason::Manual => "manual",
            SealReason::Export => "export",
        }
    }
}

/// What sealing needs: a signature needs both `gpg` and `key`; `seal_dir` is the external copy target.
#[derive(Debug, Clone, Copy)]
pub struct Signing<'a> {
    pub gpg: Option<&'a Gpg>,
    pub key: Option<&'a str>,
    pub seal_dir: Option<&'a Path>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealOutcome {
    pub file: PathBuf,
    pub tree_size: u64,
    pub root_hash: String,
    pub signed: bool,
    pub copy: Option<PathBuf>,
    pub warning: Option<String>,
}

pub fn seal_payload(session_id: &str, tree_size: u64, root_hex: &str, created_utc: &str, reason: SealReason) -> String {
    canonical_json(&json!({
        "created_utc": created_utc,
        "format": FORMAT,
        "reason": reason.as_str(),
        "root_hash": root_hex,
        "session_id": session_id,
        "tree_size": tree_size,
    }))
}

/// Size and root over the complete lines of `log.jsonl`.
pub(crate) fn log_state(session_dir: &Path) -> Result<(u64, Hash)> {
    let path = session_dir.join("log.jsonl");
    let bytes = std::fs::read(&path).map_err(io(&path))?;
    let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |pos| pos + 1);
    let leaves: Vec<Hash> =
        bytes[..complete].split(|b| *b == b'\n').filter(|line| !line.is_empty()).map(merkle::leaf_hash).collect();
    Ok((leaves.len() as u64, merkle::root(&leaves)))
}

/// Seals the session directory as it is on disk; appends nothing, so a closed session stays untouched.
pub fn seal(session_dir: &Path, reason: SealReason, signing: &Signing) -> Result<Option<SealOutcome>> {
    let (size, root) = log_state(session_dir)?;
    write_seal(session_dir, size, &root, reason, signing)
}

pub(crate) fn write_seal(
    session_dir: &Path,
    size: u64,
    root: &Hash,
    reason: SealReason,
    signing: &Signing,
) -> Result<Option<SealOutcome>> {
    if reason == SealReason::Idle && has_seal_for(session_dir, size)? {
        return Ok(None);
    }
    write_seal_at(session_dir, size, root, reason, &utc_now(), signing).map(Some)
}

fn has_seal_for(session_dir: &Path, size: u64) -> Result<bool> {
    let dir = session_dir.join(SEALS);
    let prefix = format!("{size}_");
    for entry in std::fs::read_dir(&dir).map_err(io(&dir))? {
        let entry = entry.map_err(io(&dir))?;
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn write_seal_at(
    session_dir: &Path,
    size: u64,
    root: &Hash,
    reason: SealReason,
    created_utc: &str,
    signing: &Signing,
) -> Result<SealOutcome> {
    let id = crate::log::id_of(session_dir)
        .ok_or_else(|| SessionError::Malformed(format!("{} is not a session directory", session_dir.display())))?;
    let root_hash = hex::encode(root);
    let payload = seal_payload(&id, size, &root_hash, created_utc, reason);
    let stem = format!("{size}_{}", compact_utc(created_utc));
    let mut warnings = Vec::new();

    let signed = match (signing.gpg, signing.key) {
        (Some(gpg), Some(key)) => match gpg.clearsign(key, &payload) {
            Ok(block) => Some(block),
            Err(error) => {
                let why = match error {
                    SessionError::Gpg(message) => message,
                    other => other.to_string(),
                };
                warnings.push(format!(
                    "The seal was written unsigned: {why}. Sign it later with: dfir-harness seal <id> --sign-unsigned"
                ));
                None
            }
        },
        _ => None,
    };
    let (name, content) = match &signed {
        Some(block) => (format!("{stem}.asc"), block.clone()),
        None => (format!("{stem}.json"), format!("{payload}\n")),
    };
    let seals = session_dir.join(SEALS);
    let file = seals.join(&name);
    write_durably(&seals, &name, content.as_bytes())?;

    let copy = match signing.seal_dir {
        Some(target) => match copy_seal(target, &id, &name, content.as_bytes()) {
            Ok(path) => Some(path),
            Err(message) => {
                warnings.push(message);
                None
            }
        },
        None => None,
    };
    Ok(SealOutcome {
        file,
        tree_size: size,
        root_hash,
        signed: signed.is_some(),
        copy,
        warning: if warnings.is_empty() { None } else { Some(warnings.join(" ")) },
    })
}

/// Copies into `<seal_dir>/<session id>/`; the seal folder itself is never created, because a missing one usually
/// means an unmounted drive.
fn copy_seal(seal_dir: &Path, id: &str, name: &str, content: &[u8]) -> std::result::Result<PathBuf, String> {
    if !seal_dir.is_dir() {
        return Err(format!("The seal was not copied: the seal folder {} does not exist.", seal_dir.display()));
    }
    let target = seal_dir.join(id);
    let failed = |error: SessionError| format!("The seal was not copied: {error}");
    std::fs::create_dir_all(&target).map_err(io(&target)).map_err(failed)?;
    write_durably(&target, name, content).map_err(failed)?;
    Ok(target.join(name))
}

/// Temporary name, fsync, rename, fsync of the folder: a seal is on disk before anything relies on it.
fn write_durably(dir: &Path, name: &str, content: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = File::create_new(&tmp).and_then(|mut file| file.write_all(content).and_then(|()| file.sync_all()));
    if let Err(source) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(SessionError::Io { path: tmp, source });
    }
    let target = dir.join(name);
    if let Err(source) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(SessionError::Io { path: target, source });
    }
    File::open(dir).and_then(|handle| handle.sync_all()).map_err(io(dir))
}

/// Clearsigns every unsigned seal with its original payload (so its `created_utc` still shows it was signed late),
/// then removes the `.json` locally and in `seal_dir`.
pub fn sign_unsigned(session_dir: &Path, signing: &Signing) -> Result<Vec<PathBuf>> {
    let (Some(gpg), Some(key)) = (signing.gpg, signing.key) else {
        return Err(SessionError::Gpg("signing needs gpg and a key; set log.gpg_key and install gpg".into()));
    };
    let id = crate::log::id_of(session_dir)
        .ok_or_else(|| SessionError::Malformed(format!("{} is not a session directory", session_dir.display())))?;
    let seals = session_dir.join(SEALS);
    let mut done = Vec::new();
    for name in file_names(&seals)? {
        let Some(stem) = name.strip_suffix(".json") else { continue };
        let old = seals.join(&name);
        let payload = std::fs::read_to_string(&old).map_err(io(&old))?;
        let block = gpg.clearsign(key, payload.trim_end())?;
        let signed_name = format!("{stem}.asc");
        write_durably(&seals, &signed_name, block.as_bytes())?;
        std::fs::remove_file(&old).map_err(io(&old))?;
        File::open(&seals).and_then(|handle| handle.sync_all()).map_err(io(&seals))?;
        if let Some(dir) = signing.seal_dir.filter(|dir| dir.is_dir()) {
            // best effort: the signed local seal is already authoritative
            let target = dir.join(&id);
            if std::fs::create_dir_all(&target).is_ok()
                && write_durably(&target, &signed_name, block.as_bytes()).is_ok()
            {
                let _ = std::fs::remove_file(target.join(&name));
            }
        }
        done.push(seals.join(signed_name));
    }
    Ok(done)
}

fn file_names(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(io(dir))? {
        let entry = entry.map_err(io(dir))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealFile {
    pub name: String,
    pub format: u64,
    pub tree_size: u64,
    pub root_hash: String,
    pub created_utc: String,
    pub reason: String,
    pub session_id: String,
    pub signed: bool,
    /// the signed or stored JSON text, without a trailing newline
    pub payload: String,
    pub raw: String,
}

/// The names of the seal files in `dir`, sorted; none when `dir` cannot be read.
pub(crate) fn seal_names(dir: &Path) -> Vec<String> {
    let Ok(names) = file_names(dir) else { return Vec::new() };
    names.into_iter().filter(|name| name.ends_with(".asc") || name.ends_with(".json")).collect()
}

/// Every seal in `dir`, in file-name order; a file that cannot be parsed is `Err((name, why))`.
pub(crate) fn read_seals(dir: &Path) -> Vec<std::result::Result<SealFile, (String, String)>> {
    seal_names(dir).into_iter().map(|name| parse_seal(dir, name)).collect()
}

fn parse_seal(dir: &Path, name: String) -> std::result::Result<SealFile, (String, String)> {
    let raw = std::fs::read_to_string(dir.join(&name)).map_err(|e| (name.clone(), e.to_string()))?;
    let signed = name.ends_with(".asc");
    let payload = if signed { clearsigned_text(&raw) } else { Some(raw.trim_end().to_string()) };
    let payload = payload.ok_or_else(|| (name.clone(), "not a clearsigned message".to_string()))?;
    let value = serde_json::from_str::<Value>(&payload).map_err(|e| (name.clone(), e.to_string()))?;
    let text = |key: &str| value[key].as_str().map(str::to_string).ok_or_else(|| (name.clone(), format!("no {key}")));
    let number = |key: &str| value[key].as_u64().ok_or_else(|| (name.clone(), format!("no {key}")));
    Ok(SealFile {
        format: number("format")?,
        tree_size: number("tree_size")?,
        root_hash: text("root_hash")?,
        created_utc: text("created_utc")?,
        reason: text("reason")?,
        session_id: text("session_id")?,
        signed,
        payload,
        raw,
        name: name.clone(),
    })
}

/// The signed text of a clearsigned block, dash-escaping undone; the signature itself is not checked here.
fn clearsigned_text(block: &str) -> Option<String> {
    let mut lines = block.lines();
    lines.find(|line| line.trim_end() == "-----BEGIN PGP SIGNED MESSAGE-----")?;
    // armour headers (Hash: ...) end at the first blank line
    lines.find(|line| line.trim().is_empty())?;
    let mut text = Vec::new();
    for line in lines {
        if line.trim_end() == "-----BEGIN PGP SIGNATURE-----" {
            return Some(text.join("\n"));
        }
        text.push(line.strip_prefix("- ").unwrap_or(line));
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn seals_of_both_forms_are_read_and_a_broken_one_is_named() {
        let dir = tempfile::TempDir::new().unwrap();
        let payload = seal_payload("sid", 3, &"ab".repeat(32), "2026-11-12T10:40:00.417Z", SealReason::Idle);
        std::fs::write(dir.path().join("3_a.json"), format!("{payload}\n")).unwrap();
        // a payload line starting with "- " would be dash-escaped by gpg; the armour here is hand-made
        let block = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{payload}\n-----BEGIN PGP SIGNATURE-----\n\nxx\n-----END PGP SIGNATURE-----\n"
        );
        std::fs::write(dir.path().join("3_b.asc"), &block).unwrap();
        std::fs::write(dir.path().join("3_c.json"), "not json").unwrap();
        std::fs::write(dir.path().join(".3_d.json.tmp"), "ignored").unwrap();
        let seals = read_seals(dir.path());
        assert_eq!(seals.len(), 3);
        let unsigned = seals[0].as_ref().unwrap();
        assert!(!unsigned.signed);
        assert_eq!((unsigned.tree_size, unsigned.reason.as_str(), unsigned.session_id.as_str()), (3, "idle", "sid"));
        let signed = seals[1].as_ref().unwrap();
        assert!(signed.signed);
        assert_eq!(signed.raw, block);
        assert_eq!(signed.root_hash, unsigned.root_hash);
        assert_eq!(seals[2].as_ref().unwrap_err().0, "3_c.json");
    }

    #[test]
    fn dash_escaping_is_undone_in_clearsigned_text() {
        let block =
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n- -dashed\nplain\n-----BEGIN PGP SIGNATURE-----\n";
        assert_eq!(clearsigned_text(block).as_deref(), Some("-dashed\nplain"));
    }
}
