#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, Keys, cases, entry};
use dfh_session::canonical::canonical_json;
use dfh_session::testkit::skip;
use dfh_session::{Entry, Hash, Level, Report, RequestRebuilder, VerifyOptions, verify};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;

fn codes(report: &Report, level: Level) -> BTreeSet<&'static str> {
    report.findings.iter().filter(|finding| finding.level == level).map(|finding| finding.code).collect()
}

fn case(name: &str) -> common::Case {
    cases().into_iter().find(|case| case.name == name).unwrap()
}

#[test]
fn verify_reports_exactly_the_expected_findings_for_every_case() {
    let Some(keys) = Keys::new() else {
        return skip("verify_reports_exactly_the_expected_findings_for_every_case", "gpg");
    };
    for case in cases() {
        let fixture = Fixture::build(&keys, &case);
        let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
        let shown = report.render(true);
        assert_eq!(codes(&report, Level::Fail), fixture.expected_fails(), "{}: failures\n{shown}", case.name);
        assert_eq!(codes(&report, Level::Warn), fixture.expected_warns(), "{}: warnings\n{shown}", case.name);
        assert_eq!(report.exit_code(), if case.fails.is_empty() { 0 } else { 1 }, "{}", case.name);
    }
}

#[test]
fn the_report_ends_with_a_result_line() {
    let Some(keys) = Keys::new() else { return skip("the_report_ends_with_a_result_line", "gpg") };
    let untouched = Fixture::build(&keys, &case("untouched"));
    let report = verify(&untouched.session_dir, &untouched.options()).unwrap();
    assert_eq!(report.render(false), "RESULT OK entries=6 seals=2\n");
    assert_eq!((report.entries, report.seals), (6, 2));
    assert_eq!(report.signers, vec![keys.signer.fingerprint()]);

    let verbose = report.render(true);
    let lines: Vec<&str> = verbose.lines().collect();
    assert_eq!(lines.iter().filter(|line| line.starts_with("OK seal ")).count(), 2, "{verbose}");
    let signer = lines.iter().find(|line| line.starts_with("NOTE signer: ")).expect("a signer note");
    assert!(signer.contains(&keys.signer.fingerprint()) && signer.contains(common::UID), "{signer}");
    assert_eq!(lines.last(), Some(&"RESULT OK entries=6 seals=2"));

    let removed = Fixture::build(&keys, &case("a_removed_seal"));
    let report = verify(&removed.session_dir, &removed.options()).unwrap();
    let rendered = report.render(false);
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.last(), Some(&"RESULT FAIL entries=6 seals=1"));
    let shown: Vec<_> = report.findings.iter().filter(|finding| finding.level != Level::Note).collect();
    assert!(shown.len() >= 2, "{rendered}");
    for (line, finding) in lines.iter().zip(&shown) {
        let level = if finding.level == Level::Fail { "FAIL" } else { "WARN" };
        assert_eq!(*line, format!("{level} {}: {}", finding.code, finding.message));
    }
    assert_eq!(lines.len(), shown.len() + 1, "{rendered}");
    assert!(!rendered.contains("NOTE ") && !rendered.contains("OK seal"), "{rendered}");

    let unsigned = Fixture::build(&keys, &case("an_unsigned_seal"));
    let report = verify(&unsigned.session_dir, &unsigned.options()).unwrap();
    assert_eq!(report.render(false).lines().last(), Some("RESULT WARN entries=6 seals=2"));
    assert_eq!(report.exit_code(), 0);
}

fn ok_seals(fixture: &Fixture) -> Vec<String> {
    let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
    report.render(true).lines().filter_map(|line| line.strip_prefix("OK seal ")).map(str::to_string).collect()
}

#[test]
fn only_signed_checked_seals_without_a_failure_are_listed_as_ok() {
    let Some(keys) = Keys::new() else {
        return skip("only_signed_checked_seals_without_a_failure_are_listed_as_ok", "gpg");
    };
    let changed_copy = Fixture::build(&keys, &case("a_changed_seal_copy"));
    let oldest = changed_copy.local_seals()[0].file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(ok_seals(&changed_copy), vec![oldest], "a seal whose copy differs is not OK");
    let missing_copy = Fixture::build(&keys, &case("a_missing_seal_copy"));
    assert_eq!(ok_seals(&missing_copy).len(), 2, "a missing copy is only a warning");
    for name in ["an_unsigned_seal", "signed_seals_without_gpg", "an_untrusted_key"] {
        assert_eq!(ok_seals(&Fixture::build(&keys, &case(name))), Vec::<String>::new(), "{name}");
    }
}

#[test]
fn a_second_reference_to_a_blob_with_another_size_is_checked_too() {
    use sha2::Digest;
    let dir = tempfile::TempDir::new().unwrap();
    let session = dir.path().join("20261112T104000000Z_6f1c2a3e-0000-4000-8000-000000000003");
    std::fs::create_dir_all(session.join("blobs")).unwrap();
    let digest = hex::encode(sha2::Sha256::digest(common::BLOB));
    std::fs::write(session.join("blobs").join(&digest), common::BLOB).unwrap();
    let size = common::BLOB.len();
    let lines = [
        entry(0, "session", 0, json!({"listing": {"blob": digest, "size": size}})),
        entry(1, "tool_result", 10, json!({"output": {"blob": digest, "size": size}})),
        entry(2, "tool_result", 20, json!({"output": {"blob": digest, "size": size + 1}})),
    ];
    let log: String = lines.iter().map(|line| format!("{}\n", canonical_json(line))).collect();
    std::fs::write(session.join("log.jsonl"), log).unwrap();
    let report = verify(&session, &VerifyOptions { gpg: None, seal_dir: None, rebuilder: None }).unwrap();
    let altered: Vec<_> = report.findings.iter().filter(|finding| finding.code == "blob_altered").collect();
    assert_eq!(altered.len(), 1, "{}", report.render(true));
    assert_eq!(altered[0].seq, Some(2));
}

#[test]
fn a_malformed_line_is_reported_with_its_line_number_and_verification_finishes() {
    let Some(keys) = Keys::new() else {
        return skip("a_malformed_line_is_reported_with_its_line_number_and_verification_finishes", "gpg");
    };
    let fixture = Fixture::build(&keys, &case("a_line_that_is_not_utf8"));
    let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
    let malformed: Vec<_> = report.findings.iter().filter(|finding| finding.code == "entry_malformed").collect();
    assert_eq!(malformed.len(), 1);
    assert!(malformed[0].message.contains("line 3"), "{}", malformed[0].message);
    assert!(malformed[0].message.len() < 200, "{}", malformed[0].message);
    assert_eq!(report.entries, 6);
    assert_eq!(report.render(false).lines().last(), Some("RESULT FAIL entries=6 seals=2"));
}

#[test]
fn a_directory_without_a_log_fails_with_log_missing() {
    let dir = tempfile::TempDir::new().unwrap();
    let options = VerifyOptions { gpg: None, seal_dir: None, rebuilder: None };
    let report = verify(dir.path(), &options).unwrap();
    assert_eq!(codes(&report, Level::Fail), BTreeSet::from(["log_missing"]));
    assert_eq!(report.exit_code(), 1);
}

struct Rebuilder {
    version: u32,
    hash: Option<Hash>,
}

impl RequestRebuilder for Rebuilder {
    fn builder_version(&self) -> u32 {
        self.version
    }

    fn rebuild(&self, _branch: &[&Entry], request: &Entry) -> Option<Hash> {
        assert_eq!(request.ty, dfh_session::EntryType::ModelRequest);
        self.hash
    }
}

/// Answers with the logged hash and keeps the ids of each branch it was given, with the request's id last.
#[derive(Default)]
struct Recording {
    seen: std::sync::Mutex<Vec<Vec<String>>>,
}

impl RequestRebuilder for Recording {
    fn builder_version(&self) -> u32 {
        1
    }

    fn rebuild(&self, branch: &[&Entry], request: &Entry) -> Option<Hash> {
        let mut ids: Vec<String> = branch.iter().map(|entry| entry.id.clone()).collect();
        ids.push(request.id.clone());
        self.seen.lock().unwrap().push(ids);
        dfh_session::merkle::parse_hex(request.data["body_sha256"].as_str()?)
    }
}

/// A session whose entries are `(type, parent)` in order, with the ids `a0000000`, `a0000001` …; a parent is the
/// number of an entry.
fn session_with_parents(dir: &Path, shape: &[(&str, Option<u64>)]) -> std::path::PathBuf {
    let session = dir.join("20261112T104000000Z_6f1c2a3e-0000-4000-8000-000000000003");
    std::fs::create_dir_all(session.join("blobs")).unwrap();
    std::fs::create_dir_all(session.join("seals")).unwrap();
    let request = json!({"body_sha256": hex::encode([7u8; 32]), "model": "m", "sampling": {}, "builder": 1,
                         "purpose": "turn", "thinking_replayed": false});
    let mut log = String::new();
    for (seq, (ty, parent)) in (0..).zip(shape) {
        let data = if *ty == "model_request" { request.clone() } else { json!({}) };
        let mut line = entry(seq, ty, seq * 10, data);
        line["parent"] = parent.map_or(serde_json::Value::Null, |parent| json!(format!("a{parent:07}")));
        log.push_str(&canonical_json(&line));
        log.push('\n');
    }
    std::fs::write(session.join("log.jsonl"), log).unwrap();
    session
}

#[test]
fn the_rebuilder_is_given_the_branch_of_each_request_root_first() {
    let dir = tempfile::TempDir::new().unwrap();
    // Two branches from entry 1, written in turns, and a third from the root.
    let shape = [
        ("session", None),
        ("message", Some(0)),
        ("model_request", Some(1)),
        ("message", Some(2)),
        ("message", Some(1)),
        ("model_request", Some(4)),
        ("model_request", Some(3)),
        ("label", Some(6)),
        ("model_request", Some(5)),
        ("model_request", Some(0)),
        ("model_request", Some(7)),
    ];
    let session = session_with_parents(dir.path(), &shape);
    let recording = Recording::default();
    let report = verify(&session, &VerifyOptions { gpg: None, seal_dir: None, rebuilder: Some(&recording) }).unwrap();
    assert!(codes(&report, Level::Fail).is_empty(), "{}", report.render(true));
    assert_eq!(codes(&report, Level::Warn), BTreeSet::from(["no_seals"]));
    let seen: Vec<Vec<u64>> = recording
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|ids| ids.iter().map(|id| id[1..].parse().unwrap()).collect())
        .collect();
    assert_eq!(
        seen,
        [
            vec![0, 1, 2],
            vec![0, 1, 4, 5],
            vec![0, 1, 2, 3, 6],
            vec![0, 1, 4, 5, 8],
            vec![0, 9],
            vec![0, 1, 2, 3, 6, 7, 10]
        ]
    );
}

#[test]
fn a_request_whose_branch_is_broken_is_not_given_to_the_rebuilder() {
    let dir = tempfile::TempDir::new().unwrap();
    // The parent of entry 1 comes after it; entry 4 has no parent; the last request is whole.
    let shape = [
        ("session", None),
        ("message", Some(3)),
        ("model_request", Some(1)),
        ("message", Some(0)),
        ("model_request", None),
        ("model_request", Some(3)),
    ];
    let session = session_with_parents(dir.path(), &shape);
    let recording = Recording::default();
    let report = verify(&session, &VerifyOptions { gpg: None, seal_dir: None, rebuilder: Some(&recording) }).unwrap();
    let unrebuilt: Vec<Option<u64>> =
        report.findings.iter().filter(|finding| finding.code == "request_unrebuilt").map(|f| f.seq).collect();
    assert_eq!(unrebuilt, [Some(2)]);
    assert_eq!(*recording.seen.lock().unwrap(), [vec!["a0000004"], vec!["a0000000", "a0000003", "a0000005"]]);
}

fn session_with_a_request(dir: &Path, body_sha256: &Hash) -> std::path::PathBuf {
    let session = dir.join("20261112T104000000Z_6f1c2a3e-0000-4000-8000-000000000002");
    std::fs::create_dir_all(session.join("blobs")).unwrap();
    std::fs::create_dir_all(session.join("seals")).unwrap();
    let lines = [
        entry(0, "session", 0, json!({"system_prompt": "You are a test.", "builder": 1})),
        entry(1, "message", 10, json!({"role": "user", "content": [{"type": "text", "text": "hello"}]})),
        entry(
            2,
            "model_request",
            20,
            json!({"body_sha256": hex::encode(body_sha256), "model": "m", "sampling": {}, "builder": 1,
                   "purpose": "turn", "thinking_replayed": false}),
        ),
    ];
    let log: String = lines.iter().map(|line| format!("{}\n", canonical_json(line))).collect();
    std::fs::write(session.join("log.jsonl"), log).unwrap();
    session
}

#[test]
fn a_request_hash_that_does_not_rebuild_is_a_failure() {
    let dir = tempfile::TempDir::new().unwrap();
    let logged = [7u8; 32];
    let session = session_with_a_request(dir.path(), &logged);
    let run = |rebuilder: Option<&dyn RequestRebuilder>| {
        verify(&session, &VerifyOptions { gpg: None, seal_dir: None, rebuilder }).unwrap()
    };

    let other = Rebuilder { version: 1, hash: Some([8u8; 32]) };
    let report = run(Some(&other));
    assert_eq!(codes(&report, Level::Fail), BTreeSet::from(["request_mismatch"]));
    assert_eq!(report.findings.iter().find(|f| f.code == "request_mismatch").unwrap().seq, Some(2));

    let same = Rebuilder { version: 1, hash: Some(logged) };
    let report = run(Some(&same));
    assert!(codes(&report, Level::Fail).is_empty() && codes(&report, Level::Note).is_empty());

    for rebuilder in [Some(&Rebuilder { version: 2, hash: Some([8u8; 32]) } as &dyn RequestRebuilder), None] {
        let report = run(rebuilder);
        assert!(codes(&report, Level::Fail).is_empty());
        assert_eq!(codes(&report, Level::Note), BTreeSet::from(["request_unchecked"]));
        assert_eq!(codes(&report, Level::Warn), BTreeSet::from(["no_seals"]));
        assert!(!report.render(false).contains("request_unchecked"));
        assert!(report.render(true).contains("NOTE request_unchecked: "));
    }
}

#[test]
fn a_request_of_this_builder_version_that_cannot_be_rebuilt_is_a_warning() {
    let dir = tempfile::TempDir::new().unwrap();
    let session = session_with_a_request(dir.path(), &[7u8; 32]);
    let rebuilder = Rebuilder { version: 1, hash: None };
    let report = verify(&session, &VerifyOptions { gpg: None, seal_dir: None, rebuilder: Some(&rebuilder) }).unwrap();
    assert!(codes(&report, Level::Fail).is_empty());
    assert_eq!(codes(&report, Level::Warn), BTreeSet::from(["no_seals", "request_unrebuilt"]));
    let finding = report.findings.iter().find(|finding| finding.code == "request_unrebuilt").unwrap();
    assert_eq!(finding.seq, Some(2));
    assert_eq!(finding.message, "the request of line 3 is of this context builder, but cannot be rebuilt from the log");
}

#[test]
fn an_absent_seal_folder_is_one_warning_that_names_it() {
    let Some(keys) = Keys::new() else { return skip("an_absent_seal_folder_is_one_warning_that_names_it", "gpg") };
    let fixture = Fixture::build(&keys, &case("an_absent_seal_folder"));
    let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
    let missing: Vec<_> = report.findings.iter().filter(|finding| finding.code == "seal_copy_missing").collect();
    assert_eq!(missing.len(), 1, "{}", report.render(true));
    let folder = fixture.seal_dir.as_ref().unwrap().display().to_string();
    assert_eq!(missing[0].message, format!("the seal folder {folder} does not exist, so no seal copy was checked"));
    assert_eq!((missing[0].level, missing[0].seal.as_deref()), (Level::Warn, None));
    assert_eq!(ok_seals(&fixture).len(), 2, "the seals themselves still verify");
}
