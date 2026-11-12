use sha2::{Digest, Sha256};
use std::path::Path;

/// `<last component, made safe, at most 40 bytes>-<first 12 hex of SHA-256 of the canonical path>`
pub fn workdir_key(workdir: &Path) -> String {
    let canonical = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let name: String = canonical
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(40)
        .collect();
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    format!("{name}-{}", &hex::encode(digest)[..12])
}
