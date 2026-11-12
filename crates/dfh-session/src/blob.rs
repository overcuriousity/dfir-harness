use crate::{Result, Session, SessionError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub blob: String,
    pub size: u64,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SessionError + '_ {
    move |source| SessionError::Io { path: path.to_path_buf(), source }
}

impl Session {
    pub fn blobs_dir(&self) -> PathBuf {
        self.dir().join("blobs")
    }

    pub fn blob_path(&self, blob: &str) -> PathBuf {
        self.blobs_dir().join(blob)
    }

    pub fn put_blob(&self, bytes: &[u8]) -> Result<BlobRef> {
        let mut writer = self.blob_writer()?;
        let path = writer.tmp.clone();
        writer.write_all(bytes).map_err(io(&path))?;
        writer.finish()
    }

    /// The writer owns its paths, so the session stays usable while a blob is streamed.
    pub fn blob_writer(&self) -> Result<BlobWriter> {
        let dir = self.blobs_dir();
        let tmp = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
        let file = File::create_new(&tmp).map_err(io(&tmp))?;
        Ok(BlobWriter { dir, tmp, file: Some(file), hasher: Sha256::new(), size: 0 })
    }
}

#[derive(Debug)]
pub struct BlobWriter {
    dir: PathBuf,
    tmp: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    size: u64,
}

impl BlobWriter {
    pub fn finish(mut self) -> Result<BlobRef> {
        let file = self.file.take().ok_or_else(|| SessionError::Refused("the blob is already finished".into()))?;
        file.sync_all().map_err(io(&self.tmp))?;
        drop(file);
        let blob = hex::encode(self.hasher.clone().finalize());
        let target = self.dir.join(&blob);
        if target.exists() {
            std::fs::remove_file(&self.tmp).map_err(io(&self.tmp))?;
        } else {
            std::fs::rename(&self.tmp, &target).map_err(io(&target))?;
        }
        // the blob must be durable before any entry that references it is written
        File::open(&self.dir).and_then(|dir| dir.sync_all()).map_err(io(&self.dir))?;
        Ok(BlobRef { blob, size: self.size })
    }
}

impl Write for BlobWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let file = self.file.as_mut().ok_or_else(|| std::io::Error::other("blob writer is finished"))?;
        let written = file.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        // after a successful finish the temporary name is already gone
        let _ = std::fs::remove_file(&self.tmp);
    }
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every `{"blob": <64 hex>, "size": <unsigned>}` object found anywhere in `data` (D2).
#[allow(dead_code)] // used by sealing and verification
pub(crate) fn blob_refs(data: &Value) -> Vec<BlobRef> {
    let mut found = Vec::new();
    collect(data, &mut found);
    found
}

fn collect(value: &Value, found: &mut Vec<BlobRef>) {
    match value {
        Value::Object(map) => {
            if map.len() == 2
                && let (Some(Value::String(blob)), Some(size)) =
                    (map.get("blob"), map.get("size").and_then(Value::as_u64))
                && is_digest(blob)
            {
                found.push(BlobRef { blob: blob.clone(), size });
                return;
            }
            map.values().for_each(|inner| collect(inner, found));
        }
        Value::Array(items) => items.iter().for_each(|inner| collect(inner, found)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn blob_references_are_found_at_any_depth() {
        let data = json!({"output": {"blob": "a".repeat(64), "size": 1}, "x": [{"listing": {"blob": "b".repeat(64), "size": 2}}],
                          "blob": "not a reference"});
        assert_eq!(blob_refs(&data).len(), 2);
    }

    #[test]
    fn objects_with_extra_keys_or_bad_digests_are_not_references() {
        let data = json!([
            {"blob": "a".repeat(64), "size": 1, "extra": true},
            {"blob": "A".repeat(64), "size": 1},
            {"blob": "a".repeat(64), "size": -1},
        ]);
        assert!(blob_refs(&data).is_empty());
    }
}
