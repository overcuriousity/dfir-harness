//! The payloads of the entries this crate writes (I3): `session` and `resume`, `model_request`, and those of the
//! tool runner, `tool_call`, `tool_result`, `approval` and `net`.

use std::path::PathBuf;

use dfh_provider::Api;
use dfh_sandbox::Applied;
use dfh_session::BlobRef;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::policy::{NetworkMode, Profile};

pub(crate) use crate::approval::ApprovalRecord;
pub(crate) use crate::proxy::NetRecord;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct ToolCallEntry {
    pub call: String,
    pub tool: String,
    pub arguments: Value,
    pub provider_id: Option<String>,
    pub program: Option<ProgramEntry>,
    pub network: bool,
    /// The layers expected from the startup probe (D11); `None` for a call that does not run.
    pub sandbox: Option<Applied>,
    pub limits: LimitsEntry,
    pub policy: PolicyEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ProgramEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct LimitsEntry {
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PolicyEntry {
    /// "allow" or "deny".
    pub outcome: &'static str,
    pub by: &'static str,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct ToolResultEntry {
    pub call: String,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub output: Option<BlobRef>,
    pub output_capped: bool,
    pub truncated: bool,
    /// The layers the worker reports as applied (D11).
    pub applied: Option<Applied>,
    pub is_error: bool,
    pub text: String,
    pub image: Option<ImageEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ImageEntry {
    pub mime: String,
    pub data: String,
}

/// The `session` and `resume` payload. `model`, `system_prompt` and `builder` are `None` exactly when the session
/// has no model (`run-tool`): there are no requests to rebuild.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SessionEntry {
    pub harness: HarnessEntry,
    pub host: String,
    pub user: String,
    pub workdir: PathBuf,
    pub ro_paths: Vec<PathBuf>,
    pub profile: Profile,
    pub sandbox: SandboxEntry,
    pub network: NetworkMode,
    pub model: Option<ModelIdentity>,
    /// The exact system prompt of the requests that follow (D17).
    pub system_prompt: Option<String>,
    pub builder: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HarnessEntry {
    pub version: String,
    pub binary_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SandboxEntry {
    /// "auto" or "off".
    pub requested: String,
    /// The startup probe.
    pub available: Applied,
}

/// The model of a `session`, `resume` or `model_change` entry (spec 8.2): enough to rebuild a request body, and
/// what the harness knows about where the model came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ModelIdentity {
    pub name: String,
    pub api: Api,
    pub base_url: String,
    pub model: String,
    pub context_window: u64,
    pub max_tokens: u64,
    pub images: bool,
    pub sampling: Map<String, Value>,
    /// SHA-256 of `models.<name>.file` when one is set.
    pub file_sha256: Option<String>,
    /// Whether `file_sha256` is set.
    pub verified: bool,
    /// What the server reports about the model, when it offers that.
    pub server: Option<Value>,
}

/// The `model_change` payload (I3): what the requests after it are built with. It is written when the model
/// changes, and when the leaf moves to a branch whose newest record of these differs from what is in use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ModelChangeEntry {
    pub model: ModelIdentity,
    pub system_prompt: String,
    pub profile: Profile,
}

/// The `model_request` payload: the hash of the exact body sent and what is needed to rebuild it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ModelRequestEntry {
    pub body_sha256: String,
    /// The configured name of the model (`ModelConfig.name`).
    pub model: String,
    pub sampling: Map<String, Value>,
    /// `CONTEXT_BUILDER_VERSION` of the builder that made the body.
    pub builder: u32,
    pub purpose: Purpose,
    /// Whether thinking blocks could be replayed (D24): false on the retry without them.
    pub thinking_replayed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    Turn,
    Compaction,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::approval::QuestionKind;
    use dfh_session::canonical::canonical_json;
    use serde_json::json;

    fn canonical(value: &impl Serialize) -> String {
        canonical_json(&serde_json::to_value(value).unwrap())
    }

    #[test]
    fn every_entry_payload_has_its_pinned_canonical_form() {
        let applied = Applied { level: "off".into(), ..Applied::default() };
        let call = ToolCallEntry {
            call: "t12".into(),
            tool: "exec".into(),
            arguments: json!({"argv": ["cat", "a"], "network": false, "timeout": null}),
            provider_id: Some("toolu_1".into()),
            program: Some(ProgramEntry { path: "/usr/bin/cat".into(), sha256: "ab".into() }),
            network: false,
            sandbox: Some(applied.clone()),
            limits: LimitsEntry { memory_mb: 4096, pids: 256, timeout_s: 600 },
            policy: PolicyEntry { outcome: "allow", by: "builtin", reason: None },
        };
        let applied_json = r#"{"cgroup":false,"ipcns":false,"landlock_abi":null,"level":"off","missing":[],"mountns":false,"net":"none","netns":false,"pidns":false,"rlimits":false,"seccomp":false,"uid":"unchanged","userns":false,"utsns":false}"#;
        assert_eq!(
            canonical(&call),
            format!(
                r#"{{"arguments":{{"argv":["cat","a"],"network":false,"timeout":null}},"call":"t12","limits":{{"memory_mb":4096,"pids":256,"timeout_s":600}},"network":false,"policy":{{"by":"builtin","outcome":"allow","reason":null}},"program":{{"path":"/usr/bin/cat","sha256":"ab"}},"provider_id":"toolu_1","sandbox":{applied_json},"tool":"exec"}}"#
            )
        );
        let result = ToolResultEntry {
            call: "t12".into(),
            exit: Some(0),
            signal: None,
            timed_out: false,
            duration_ms: 2100,
            output: Some(BlobRef { blob: "c".repeat(64), size: 6 }),
            output_capped: false,
            truncated: false,
            applied: Some(applied),
            is_error: false,
            text: "[t12 exit=0 2.1s]\nhello\n".into(),
            image: Some(ImageEntry { mime: "image/png".into(), data: "iVBO".into() }),
        };
        assert_eq!(
            canonical(&result),
            format!(
                r#"{{"applied":{applied_json},"call":"t12","duration_ms":2100,"exit":0,"image":{{"data":"iVBO","mime":"image/png"}},"is_error":false,"output":{{"blob":"{}","size":6}},"output_capped":false,"signal":null,"text":"[t12 exit=0 2.1s]\nhello\n","timed_out":false,"truncated":false}}"#,
                "c".repeat(64)
            )
        );
        let approval = ApprovalRecord {
            id: "a3".into(),
            kind: QuestionKind::Exec,
            call: "t12".into(),
            subject: "python3".into(),
            detail: json!({"argv": ["python3"]}),
            answer: "deny",
            note: Some("no".into()),
        };
        assert_eq!(
            canonical(&approval),
            r#"{"answer":"deny","call":"t12","detail":{"argv":["python3"]},"id":"a3","kind":"exec","note":"no","subject":"python3"}"#
        );
        let net = NetRecord {
            call: "t12".into(),
            host: Some("example.org".into()),
            port: Some(443),
            address: Some("93.184.215.14".into()),
            decision: "allow",
            by: "default",
            bytes_up: 10,
            bytes_down: 20,
            duration_ms: 30,
        };
        assert_eq!(
            canonical(&net),
            r#"{"address":"93.184.215.14","by":"default","bytes_down":20,"bytes_up":10,"call":"t12","decision":"allow","duration_ms":30,"host":"example.org","port":443}"#
        );
    }

    #[test]
    fn the_session_and_model_request_payloads_have_their_pinned_canonical_forms() {
        let applied = Applied { level: "off".into(), ..Applied::default() };
        let applied_json = canonical(&applied);
        let mut sampling = Map::new();
        sampling.insert("max_tokens".into(), json!(4096));
        let identity = ModelIdentity {
            name: "local".into(),
            api: Api::Openai,
            base_url: "http://127.0.0.1:8080/v1".into(),
            model: "qwen3-coder".into(),
            context_window: 131072,
            max_tokens: 8192,
            images: false,
            sampling: sampling.clone(),
            file_sha256: None,
            verified: false,
            server: Some(json!({"id": "qwen3-coder"})),
        };
        let session = SessionEntry {
            harness: HarnessEntry { version: "0.3.0".into(), binary_sha256: "ab".into() },
            host: "lab".into(),
            user: "examiner".into(),
            workdir: "/w".into(),
            ro_paths: vec!["/e".into()],
            profile: Profile::Analysis,
            sandbox: SandboxEntry { requested: "auto".into(), available: applied },
            network: NetworkMode::Ask,
            model: Some(identity),
            system_prompt: Some("You are".into()),
            builder: Some(1),
        };
        let pinned = format!(
            r#"{{"builder":1,"harness":{{"binary_sha256":"ab","version":"0.3.0"}},"host":"lab","model":{{"api":"openai","base_url":"http://127.0.0.1:8080/v1","context_window":131072,"file_sha256":null,"images":false,"max_tokens":8192,"model":"qwen3-coder","name":"local","sampling":{{"max_tokens":4096}},"server":{{"id":"qwen3-coder"}},"verified":false}},"network":"ask","profile":"analysis","ro_paths":["/e"],"sandbox":{{"available":{applied_json},"requested":"auto"}},"system_prompt":"You are","user":"examiner","workdir":"/w"}}"#
        );
        assert_eq!(canonical(&session), pinned);
        assert_eq!(serde_json::from_str::<SessionEntry>(&pinned).unwrap(), session);
        let run_tool = SessionEntry { model: None, system_prompt: None, builder: None, ..session };
        let back: SessionEntry = serde_json::from_str(&canonical(&run_tool)).unwrap();
        assert_eq!((back.model, back.system_prompt, back.builder), (None, None, None));

        let request = ModelRequestEntry {
            body_sha256: "cd".into(),
            model: "local".into(),
            sampling,
            builder: 1,
            purpose: Purpose::Turn,
            thinking_replayed: true,
        };
        let pinned = r#"{"body_sha256":"cd","builder":1,"model":"local","purpose":"turn","sampling":{"max_tokens":4096},"thinking_replayed":true}"#;
        assert_eq!(canonical(&request), pinned);
        assert_eq!(serde_json::from_str::<ModelRequestEntry>(pinned).unwrap(), request);
        assert_eq!(serde_json::to_value(Purpose::Compaction).unwrap(), "compaction");
    }
}
