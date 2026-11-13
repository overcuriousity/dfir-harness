//! The facts the `session` and `resume` entries record about the harness, the machine and the model (spec 8.2).

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use dfh_provider::{Client, ModelConfig, without_userinfo};
use sha2::{Digest, Sha256};

use crate::entries::ModelIdentity;
use crate::error::{AgentError, Result};

const EXE: &str = "/proc/self/exe";
const HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// The running binary and the machine it runs on.
pub(crate) struct HostFacts {
    pub binary_sha256: String,
    pub host: String,
    pub user: String,
}

/// Hashes the running binary and reads the host and user names, on a blocking thread.
pub(crate) async fn host_facts() -> Result<HostFacts> {
    tokio::task::spawn_blocking(|| {
        let binary_sha256 = sha256_of(Path::new(EXE)).map_err(|source| AgentError::Path {
            what: "harness binary",
            path: EXE.into(),
            source,
        })?;
        Ok(HostFacts { binary_sha256, host: host(), user: user() })
    })
    .await
    .map_err(AgentError::Task)?
}

/// The model's identity: its configuration, the hash of `file` when one is set, and what the server reports. The
/// URL is recorded without user name and password: the log is signed and handed on, so a secret in it stays.
pub(crate) async fn identity(model: &ModelConfig, file: Option<&Path>, client: &Client) -> Result<ModelIdentity> {
    let file_sha256 = match file {
        None => None,
        Some(path) => {
            let path: PathBuf = path.to_path_buf();
            let hashed = tokio::task::spawn_blocking(move || {
                sha256_of(&path).map_err(|source| AgentError::Path { what: "model file", path, source })
            })
            .await
            .map_err(AgentError::Task)??;
            Some(hashed)
        }
    };
    let server = client.server_info().await;
    Ok(ModelIdentity {
        name: model.name.clone(),
        api: model.api,
        base_url: without_userinfo(&model.base_url),
        model: model.model.clone(),
        context_window: model.context_window,
        max_tokens: model.max_tokens,
        images: model.images,
        sampling: model.sampling.clone(),
        verified: file_sha256.is_some(),
        file_sha256,
        server,
    })
}

/// The kernel's host name; empty, with a warning, when it cannot be read.
fn host() -> String {
    match std::fs::read_to_string(HOSTNAME) {
        Ok(name) => name.trim().to_owned(),
        Err(error) => {
            tracing::warn!(%error, "the host name could not be read; the session records none");
            String::new()
        }
    }
}

/// `$USER`, else the numeric uid.
fn user() -> String {
    match std::env::var("USER") {
        Ok(name) if !name.is_empty() => name,
        _ => nix::unistd::getuid().to_string(),
    }
}

fn sha256_of(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}
