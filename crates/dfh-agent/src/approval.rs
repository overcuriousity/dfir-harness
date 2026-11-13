use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::proxy::BoxFuture;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub kind: QuestionKind,
    pub call: String,
    pub subject: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionKind {
    Exec,
    Connect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Once,
    Directory,
    Always,
    Deny { note: Option<String> },
}

pub trait Approver: Send + Sync {
    /// The asker may stop waiting (timeout, abort); a closed receiver tells the approver the question is gone.
    /// Dropping the sender without answering counts as a denial.
    fn ask(&self, question: Question) -> oneshot::Receiver<Answer>;

    /// False where nobody can answer, so that a denial reads `no_approver` rather than the user's own.
    fn can_answer(&self) -> bool {
        true
    }

    /// Called once the question's `approval` entry is written, with its answer (`once`, `directory`, `always`,
    /// `deny`, `timeout` or `withdrawn`), so that an approver can report it as settled.
    fn resolved(&self, _id: &str, _answer: &'static str) {}
}

/// The approver where nobody can answer (print and JSON modes): every question is denied at once.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

impl Approver for DenyAll {
    fn ask(&self, _question: Question) -> oneshot::Receiver<Answer> {
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(Answer::Deny { note: None });
        rx
    }

    fn can_answer(&self) -> bool {
        false
    }
}

/// The `approval` entry of I3, field for field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub kind: QuestionKind,
    pub call: String,
    pub subject: String,
    pub detail: serde_json::Value,
    pub answer: &'static str,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    Answered(Answer),
    TimedOut,
    Withdrawn,
}

impl Asked {
    /// The `policy.by` of an outcome that allows nothing; `None` for an answer that allows.
    pub fn denied_by(&self) -> Option<&'static str> {
        match self {
            Asked::Answered(Answer::Deny { .. }) => Some("denied"),
            Asked::TimedOut => Some("timeout"),
            Asked::Withdrawn => Some("withdrawn"),
            Asked::Answered(_) => None,
        }
    }

    /// The `policy.by` of an answer that allows.
    pub fn allowed_by(&self) -> Option<&'static str> {
        match self {
            Asked::Answered(Answer::Once) => Some("approval_once"),
            Asked::Answered(Answer::Directory) => Some("approval_directory"),
            Asked::Answered(Answer::Always) => Some("approval_always"),
            _ => None,
        }
    }
}

/// Asks, waits (up to `timeout`, or until `cancel`), writes the `approval` entry through `record` and waits for it,
/// tells the approver it is settled (`Approver::resolved`), returns the outcome (D27). A token that is already
/// cancelled withdraws the question without showing it.
pub async fn ask_and_log(
    approver: &dyn Approver,
    question: Question,
    timeout: Option<Duration>,
    cancel: &CancellationToken,
    record: &(dyn Fn(ApprovalRecord) -> BoxFuture<'static, ()> + Send + Sync),
) -> Asked {
    let asked = if cancel.is_cancelled() {
        Asked::Withdrawn
    } else {
        let receiver = approver.ask(question.clone());
        let wait = async {
            let answer = match timeout {
                Some(limit) => tokio::time::timeout(limit, receiver).await.ok(),
                None => Some(receiver.await),
            };
            match answer {
                Some(Ok(answer)) => Asked::Answered(answer),
                Some(Err(_)) => Asked::Answered(Answer::Deny { note: None }),
                None => Asked::TimedOut,
            }
        };
        cancel.run_until_cancelled(wait).await.unwrap_or(Asked::Withdrawn)
    };
    let (answer, note) = match &asked {
        Asked::Answered(Answer::Once) => ("once", None),
        Asked::Answered(Answer::Directory) => ("directory", None),
        Asked::Answered(Answer::Always) => ("always", None),
        Asked::Answered(Answer::Deny { note }) => ("deny", note.clone()),
        Asked::TimedOut => ("timeout", None),
        Asked::Withdrawn => ("withdrawn", None),
    };
    let Question { id, kind, call, subject, detail } = question;
    record(ApprovalRecord { id: id.clone(), kind, call, subject, detail, answer, note }).await;
    approver.resolved(&id, answer);
    asked
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn question() -> Question {
        Question {
            id: "a1".to_string(),
            kind: QuestionKind::Exec,
            call: "t1".to_string(),
            subject: "python3".to_string(),
            detail: serde_json::json!({"argv": ["python3", "-V"]}),
        }
    }

    struct Dropping;

    impl Approver for Dropping {
        fn ask(&self, _question: Question) -> oneshot::Receiver<Answer> {
            oneshot::channel().1
        }
    }

    async fn ask(approver: &dyn Approver, cancel: &CancellationToken) -> (Asked, Vec<ApprovalRecord>) {
        let records = Mutex::new(Vec::new());
        let record = |r| -> BoxFuture<'static, ()> {
            records.lock().unwrap().push(r);
            Box::pin(async {})
        };
        let asked = ask_and_log(approver, question(), Some(Duration::from_secs(5)), cancel, &record).await;
        (asked, records.into_inner().unwrap())
    }

    #[tokio::test]
    async fn deny_all_denies_and_the_denial_is_recorded() {
        let (asked, records) = ask(&DenyAll, &CancellationToken::new()).await;
        assert_eq!(asked, Asked::Answered(Answer::Deny { note: None }));
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].answer, records[0].kind, records[0].id.as_str()), ("deny", QuestionKind::Exec, "a1"));
        assert_eq!(asked.denied_by(), Some("denied"));
    }

    #[tokio::test]
    async fn an_approver_that_drops_the_question_denies_it() {
        let (asked, records) = ask(&Dropping, &CancellationToken::new()).await;
        assert_eq!(asked, Asked::Answered(Answer::Deny { note: None }));
        assert_eq!(records[0].answer, "deny");
    }

    #[tokio::test]
    async fn a_cancelled_token_withdraws_the_question_and_records_it() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (asked, records) = ask(&DenyAll, &cancel).await;
        assert_eq!(asked, Asked::Withdrawn);
        assert_eq!(records[0].answer, "withdrawn");
        assert_eq!(asked.denied_by(), Some("withdrawn"));
    }

    /// Denies at once and keeps what it is told is settled.
    #[derive(Default)]
    struct Settling(Mutex<Vec<(String, &'static str)>>);

    impl Approver for Settling {
        fn ask(&self, question: Question) -> oneshot::Receiver<Answer> {
            DenyAll.ask(question)
        }

        fn resolved(&self, id: &str, answer: &'static str) {
            self.0.lock().unwrap().push((id.to_string(), answer));
        }
    }

    #[tokio::test]
    async fn the_approver_is_told_once_the_answer_is_recorded() {
        let approver = Settling::default();
        let (_, records) = ask(&approver, &CancellationToken::new()).await;
        assert_eq!(records.len(), 1);
        assert_eq!(*approver.0.lock().unwrap(), [("a1".to_string(), "deny")]);
        let cancel = CancellationToken::new();
        cancel.cancel();
        ask(&approver, &cancel).await;
        assert_eq!(approver.0.lock().unwrap()[1], ("a1".to_string(), "withdrawn"));
    }

    #[test]
    fn a_question_serialises_with_a_snake_case_kind() {
        let value = serde_json::to_value(question()).unwrap();
        assert_eq!(value["kind"], "exec");
        assert_eq!(value["detail"]["argv"][1], "-V");
    }
}
