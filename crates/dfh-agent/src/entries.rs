//! The payloads of the entries the tool runner writes (I3): `tool_call`, `tool_result`, `approval` and `net`.

use dfh_sandbox::Applied;
use dfh_session::BlobRef;
use serde::Serialize;
use serde_json::Value;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ImageEntry {
    pub mime: String,
    pub data: String,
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
}
