#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::merkle;
use dfh_session::testkit::{GpgHome, sample_session, skip, write_unsigned_seal};
use dfh_session::{SealReason, Session, SessionError, Signing, read_entries, seal, seal_payload, sign_unsigned};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const UID: &str = "Test <test@dfir-harness.invalid>";

fn dirs() -> (TempDir, TempDir) {
    (TempDir::new().unwrap(), TempDir::new().unwrap())
}

fn none() -> Signing<'static> {
    Signing { gpg: None, key: None, seal_dir: None }
}

fn seal_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.join("seals"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn payload_of(session: &Session, outcome: &dfh_session::SealOutcome, created: &str, reason: SealReason) -> String {
    seal_payload(session.id(), outcome.tree_size, &outcome.root_hash, created, reason)
}

#[test]
fn the_seal_payload_has_its_pinned_form() {
    assert_eq!(
        seal_payload("6f1c-uuid", 42, &"ab".repeat(32), "2026-11-12T10:40:00.417Z", SealReason::Idle),
        format!(
            r#"{{"created_utc":"2026-11-12T10:40:00.417Z","format":1,"reason":"idle","root_hash":"{}","session_id":"6f1c-uuid","tree_size":42}}"#,
            "ab".repeat(32)
        )
    );
    assert_eq!(SealReason::Close.as_str(), "close");
    assert_eq!(SealReason::Manual.as_str(), "manual");
    assert_eq!(SealReason::Export.as_str(), "export");
}

#[test]
fn a_signed_seal_is_a_clearsigned_file_named_by_tree_size_and_time() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_signed_seal_is_a_clearsigned_file_named_by_tree_size_and_time", "gpg");
    };
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 4);
    let gpg = home.gpg();
    let key = home.fingerprint();
    let signing = Signing { gpg: Some(&gpg), key: Some(&key), seal_dir: None };
    let outcome = session.seal(SealReason::Manual, &signing).unwrap().unwrap();
    assert!(outcome.signed);
    assert_eq!(outcome.warning, None);
    assert_eq!(outcome.tree_size, 4);
    assert_eq!(outcome.root_hash, hex::encode(session.head().root));
    let name = outcome.file.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("4_") && name.ends_with(".asc"), "{name}");
    assert_eq!(outcome.file.parent().unwrap(), session.dir().join("seals"));
    let block = std::fs::read_to_string(&outcome.file).unwrap();
    let check = gpg.verify_clearsigned(&block);
    assert!(check.valid, "{}", check.status);
    let text = check.signed_text.unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let created = value["created_utc"].as_str().unwrap();
    assert_eq!(text, payload_of(&session, &outcome, created, SealReason::Manual));
    assert_eq!(name, format!("4_{}.asc", created.replace(['-', ':', '.'], "")));
}

#[test]
fn without_a_key_the_seal_is_written_unsigned_as_json() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let outcome = session.seal(SealReason::Manual, &none()).unwrap().unwrap();
    assert!(!outcome.signed);
    assert_eq!(outcome.warning, None);
    assert_eq!(outcome.file.extension().unwrap(), "json");
    let text = std::fs::read_to_string(&outcome.file).unwrap();
    assert!(text.ends_with("}\n"));
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let created = value["created_utc"].as_str().unwrap();
    assert_eq!(text, payload_of(&session, &outcome, created, SealReason::Manual) + "\n");
}

#[test]
fn a_key_that_cannot_sign_still_leaves_an_unsigned_seal_and_a_warning() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_key_that_cannot_sign_still_leaves_an_unsigned_seal_and_a_warning", "gpg");
    };
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let gpg = home.gpg();
    let key = "0000000000000000000000000000000000000000";
    let signing = Signing { gpg: Some(&gpg), key: Some(key), seal_dir: None };
    let outcome = session.seal(SealReason::Manual, &signing).unwrap().unwrap();
    assert!(!outcome.signed);
    assert_eq!(outcome.file.extension().unwrap(), "json");
    let warning = outcome.warning.unwrap();
    assert!(warning.contains("unsigned"), "{warning}");
    let command = format!("`dfir-harness seal {} --sign-unsigned`.", session.id());
    assert!(warning.ends_with(&command), "{warning}");
    assert!(!warning.contains(".;") && !warning.contains(".)"), "{warning}");
}

#[test]
fn every_seal_is_copied_to_the_seal_folder_under_the_session_id() {
    let (root, work) = dirs();
    let copies = TempDir::new().unwrap();
    let session = sample_session(root.path(), work.path(), 3);
    let signing = Signing { gpg: None, key: None, seal_dir: Some(copies.path()) };
    let outcome = session.seal(SealReason::Manual, &signing).unwrap().unwrap();
    let copy = outcome.copy.clone().unwrap();
    assert_eq!(copy, copies.path().join(session.id()).join(outcome.file.file_name().unwrap()));
    assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&outcome.file).unwrap());
    assert_eq!(outcome.warning, None);
}

#[test]
fn a_seal_folder_that_does_not_exist_is_not_created() {
    let (root, work) = dirs();
    let tmp = TempDir::new().unwrap();
    let missing: PathBuf = tmp.path().join("unmounted");
    let session = sample_session(root.path(), work.path(), 3);
    let signing = Signing { gpg: None, key: None, seal_dir: Some(&missing) };
    let outcome = session.seal(SealReason::Manual, &signing).unwrap().unwrap();
    assert!(outcome.file.is_file());
    assert!(!missing.exists());
    assert_eq!(outcome.copy, None);
    let warning = outcome.warning.unwrap();
    assert!(warning.contains("unmounted") && warning.contains("does not exist"), "{warning}");
}

#[test]
fn a_signing_warning_and_a_copy_warning_share_one_string() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_signing_warning_and_a_copy_warning_share_one_string", "gpg");
    };
    let (root, work) = dirs();
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("unmounted");
    let session = sample_session(root.path(), work.path(), 2);
    let gpg = home.gpg();
    let signing =
        Signing { gpg: Some(&gpg), key: Some("0000000000000000000000000000000000000000"), seal_dir: Some(&missing) };
    let warning = session.seal(SealReason::Manual, &signing).unwrap().unwrap().warning.unwrap();
    assert!(warning.contains("unsigned") && warning.contains("not copied"), "{warning}");
}

#[test]
fn an_idle_seal_is_skipped_when_the_tree_has_not_grown() {
    let (root, work) = dirs();
    let mut session = sample_session(root.path(), work.path(), 3);
    assert!(session.seal(SealReason::Idle, &none()).unwrap().is_some());
    assert!(session.seal(SealReason::Idle, &none()).unwrap().is_none());
    assert!(session.seal(SealReason::Manual, &none()).unwrap().is_some());
    session.append(dfh_session::EntryType::Label, serde_json::json!({})).unwrap();
    assert!(session.seal(SealReason::Idle, &none()).unwrap().is_some());
}

#[test]
fn sealing_appends_nothing_to_the_log() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let before = std::fs::read(session.dir().join("log.jsonl")).unwrap();
    session.seal(SealReason::Manual, &none()).unwrap();
    assert_eq!(std::fs::read(session.dir().join("log.jsonl")).unwrap(), before);
    assert_eq!(session.entries().len(), 3);
}

#[test]
fn a_closed_session_can_be_sealed_without_attaching() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 5);
    let dir = session.dir().to_path_buf();
    let id = session.id().to_string();
    session.close(None).unwrap();
    let before = std::fs::read(dir.join("log.jsonl")).unwrap();
    let outcome = seal(&dir, SealReason::Manual, &none()).unwrap().unwrap();
    assert_eq!(outcome.tree_size, 6);
    let leaves: Vec<_> =
        String::from_utf8(before.clone()).unwrap().lines().map(|l| merkle::leaf_hash(l.as_bytes())).collect();
    assert_eq!(outcome.root_hash, hex::encode(merkle::root(&leaves)));
    let text = std::fs::read_to_string(&outcome.file).unwrap();
    assert!(text.contains(&id));
    assert_eq!(std::fs::read(dir.join("log.jsonl")).unwrap(), before);
    assert_eq!(read_entries(&dir).unwrap().len(), 6);
}

#[test]
fn unsigned_seals_are_signed_later_and_the_json_is_removed() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("unsigned_seals_are_signed_later_and_the_json_is_removed", "gpg");
    };
    let (root, work) = dirs();
    let copies = TempDir::new().unwrap();
    let session = sample_session(root.path(), work.path(), 3);
    let dir = session.dir().to_path_buf();
    let id = session.id().to_string();
    drop(session);
    let json = write_unsigned_seal(&dir, "2026-11-12T10:40:00.417Z");
    let old = std::fs::read_to_string(&json).unwrap();
    let signing_none = Signing { gpg: None, key: None, seal_dir: Some(copies.path()) };
    assert!(sign_unsigned(&dir, &signing_none).is_err());
    assert!(json.is_file());

    let gpg = home.gpg();
    let key = home.fingerprint();
    let signing = Signing { gpg: Some(&gpg), key: Some(&key), seal_dir: Some(copies.path()) };
    let done = sign_unsigned(&dir, &signing).unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].extension().unwrap(), "asc");
    assert_eq!(done[0].file_stem(), json.file_stem());
    assert!(!json.exists());
    let check = gpg.verify_clearsigned(&std::fs::read_to_string(&done[0]).unwrap());
    assert!(check.valid, "{}", check.status);
    assert_eq!(check.signed_text.unwrap(), old.trim_end());
    let copy = copies.path().join(&id).join(done[0].file_name().unwrap());
    assert!(copy.is_file());
    assert_eq!(seal_files(&dir).len(), 1);
}

#[test]
fn closing_appends_close_and_seals_over_it() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let dir = session.dir().to_path_buf();
    let outcome = session.close(Some(&none())).unwrap().unwrap();
    assert_eq!(outcome.tree_size, 4);
    assert_eq!(read_entries(&dir).unwrap().len(), 4);
    let text = std::fs::read_to_string(&outcome.file).unwrap();
    assert!(text.contains(r#""reason":"close""#) && text.contains(r#""tree_size":4"#), "{text}");
}

#[test]
fn closing_without_signing_options_seals_nothing() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let dir = session.dir().to_path_buf();
    assert!(session.close(None).unwrap().is_none());
    assert!(seal_files(&dir).is_empty());
}

#[test]
fn a_directory_that_is_not_a_session_cannot_be_sealed() {
    let tmp = TempDir::new().unwrap();
    let error = seal(tmp.path(), SealReason::Manual, &none()).unwrap_err();
    assert!(matches!(error, SessionError::Refused(_)), "{error}");
}

/// A closed session with an unsigned seal, its directory renamed to `name`.
fn renamed_session(name: &str) -> (TempDir, PathBuf) {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let dir = session.dir().to_path_buf();
    session.close(Some(&none())).unwrap();
    let renamed = dir.with_file_name(name);
    std::fs::rename(&dir, &renamed).unwrap();
    (root, renamed)
}

#[test]
fn a_renamed_session_directory_is_neither_sealed_nor_signed() {
    let Some(home) = GpgHome::new(UID) else {
        return skip("a_renamed_session_directory_is_neither_sealed_nor_signed", "gpg");
    };
    let (_root, dir) = renamed_session("case_42");
    let copies = TempDir::new().unwrap();
    let gpg = home.gpg();
    let key = home.fingerprint();
    let signing = Signing { gpg: Some(&gpg), key: Some(&key), seal_dir: Some(copies.path()) };
    let expected = format!("{} is not named `<utc>_<uuid>`; restore its name.", dir.display());
    let before = seal_files(&dir);
    for error in [seal(&dir, SealReason::Manual, &signing).unwrap_err(), sign_unsigned(&dir, &signing).unwrap_err()] {
        assert!(matches!(error, SessionError::Refused(_)), "{error}");
        assert_eq!(error.to_string(), expected);
    }
    assert_eq!(seal_files(&dir), before);
    assert_eq!(std::fs::read_dir(copies.path()).unwrap().count(), 0, "nothing was copied under a wrong id");
}

#[test]
fn an_export_folder_is_neither_sealed_nor_signed() {
    let (_root, dir) = renamed_session("20261112T104000000Z_6f1c2a3e-0000-4000-8000-000000000009");
    let out = TempDir::new().unwrap();
    std::fs::create_dir(out.path().join("session")).unwrap();
    std::fs::copy(dir.join("log.jsonl"), out.path().join("session/log.jsonl")).unwrap();
    let expected = format!("{} is an export folder; seal or export the original session.", out.path().display());
    let errors = [
        seal(out.path(), SealReason::Manual, &none()).unwrap_err(),
        sign_unsigned(out.path(), &none()).unwrap_err(),
        dfh_session::export(out.path(), &out.path().join("again"), &none()).unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.to_string(), expected);
    }
    assert!(!out.path().join("again").exists() && !out.path().join("seals").exists());
}

#[test]
fn an_empty_line_is_sealed_as_a_line_as_verify_counts_it() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 3);
    let dir = session.dir().to_path_buf();
    drop(session);
    let text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let (head, last) = text.trim_end().rsplit_once('\n').unwrap();
    std::fs::write(dir.join("log.jsonl"), format!("{head}\n\n{last}\n")).unwrap();
    let outcome = seal(&dir, SealReason::Manual, &none()).unwrap().unwrap();
    assert_eq!(outcome.tree_size, 4);
    let report = dfh_session::verify(&dir, &dfh_session::VerifyOptions::default()).unwrap();
    let fails: Vec<&str> =
        report.findings.iter().filter(|f| f.level == dfh_session::Level::Fail).map(|f| f.code).collect();
    assert_eq!(fails, ["entry_malformed", "entry_seq"], "{}", report.render(true));
    assert_eq!(report.entries, 4);
}

#[test]
fn signing_without_gpg_or_a_key_is_refused_with_what_to_set() {
    let (root, work) = dirs();
    let session = sample_session(root.path(), work.path(), 2);
    let error = sign_unsigned(session.dir(), &none()).unwrap_err();
    assert_eq!(error.to_string(), "Signing needs gpg and a key; install gpg and set `log.gpg_key`.");
}
