#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::merkle::{self, leaf_hash};
use dfh_session::{
    ALL_TYPES, Entry, EntryType, Level, Session, SessionError, VerifyOptions, list_sessions, read_entries,
    resolve_session, verify, workdir_key,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

fn dirs() -> (TempDir, TempDir) {
    (TempDir::new().unwrap(), TempDir::new().unwrap())
}

#[test]
fn an_entry_serialises_to_its_pinned_canonical_line() {
    let entry = Entry {
        v: 1,
        seq: 3,
        id: "0a1b2c3d".into(),
        parent: Some("ffee0011".into()),
        t: "2026-11-12T10:40:00.417Z".into(),
        mono_ms: 1520,
        ty: EntryType::Recovered,
        data: json!({"size": 17, "sha256": "ab"}),
    };
    assert_eq!(
        entry.to_line(),
        r#"{"data":{"sha256":"ab","size":17},"id":"0a1b2c3d","mono_ms":1520,"parent":"ffee0011","seq":3,"t":"2026-11-12T10:40:00.417Z","type":"recovered","v":1}"#
    );
    assert_eq!(Entry::from_line(&entry.to_line()).unwrap(), entry);
}

#[test]
fn every_entry_type_has_its_pinned_name() {
    let names: Vec<String> =
        ALL_TYPES.iter().map(|ty| serde_json::to_value(ty).unwrap().as_str().unwrap().into()).collect();
    assert_eq!(
        names,
        [
            "session",
            "resume",
            "message",
            "model_request",
            "tool_call",
            "tool_result",
            "approval",
            "net",
            "inputs",
            "compaction",
            "model_change",
            "label",
            "recovered",
            "close"
        ]
    );
}

#[test]
fn a_new_session_starts_with_a_session_entry_whose_parent_is_null() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({"k": 1})).unwrap();
    let first = &session.entries()[0];
    assert_eq!((first.seq, first.ty, first.parent.clone()), (0, EntryType::Session, None));
    assert_eq!(session.leaf(), Some(first.id.as_str()));
    assert!(session.dir().starts_with(root.path().join(workdir_key(work.path()))));
    assert!(session.dir().file_name().unwrap().to_str().unwrap().ends_with(session.id()));
}

#[test]
fn each_append_is_on_disk_before_append_returns() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    for n in 0..3 {
        let entry = session.append(EntryType::Label, json!({"n": n})).unwrap();
        let on_disk = read_entries(session.dir()).unwrap();
        assert_eq!(on_disk.last().unwrap(), &entry);
        assert_eq!(on_disk.len(), n + 2);
    }
}

#[test]
fn the_tree_head_equals_the_merkle_root_of_the_stored_lines() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    for n in 0..6 {
        session.append(EntryType::Label, json!({"n": n, "text": "ü"})).unwrap();
    }
    let text = std::fs::read_to_string(session.dir().join("log.jsonl")).unwrap();
    let leaves: Vec<_> = text.lines().map(|line| leaf_hash(line.as_bytes())).collect();
    let head = session.head();
    assert_eq!(head.size, text.lines().count() as u64);
    assert_eq!(head.root, merkle::root(&leaves));
}

#[test]
fn appending_after_set_leaf_branches_from_that_entry() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let first = session.entries()[0].id.clone();
    let a = session.append(EntryType::Label, json!({"n": "a"})).unwrap();
    session.append(EntryType::Label, json!({"n": "b"})).unwrap();
    session.append(EntryType::Label, json!({"n": "c"})).unwrap();
    session.set_leaf(&a.id).unwrap();
    let d = session.append(EntryType::Label, json!({"n": "d"})).unwrap();
    assert_eq!(d.parent.as_deref(), Some(a.id.as_str()));
    assert_eq!(d.seq, 4);
    let branch: Vec<&str> = session.branch().iter().map(|e| e.id.as_str()).collect();
    assert_eq!(branch, [first.as_str(), a.id.as_str(), d.id.as_str()]);
    let order: Vec<String> = read_entries(session.dir()).unwrap().iter().map(|e| e.data["n"].to_string()).collect();
    assert_eq!(order, ["null", "\"a\"", "\"b\"", "\"c\"", "\"d\""]);
}

#[test]
fn set_leaf_rejects_an_id_that_is_not_in_the_session() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let leaf = session.leaf().map(str::to_string);
    assert!(matches!(session.set_leaf("nope"), Err(SessionError::NotFound(_))));
    assert_eq!(session.leaf().map(str::to_string), leaf);
}

#[test]
fn attaching_appends_a_resume_entry_and_continues_the_sequence() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    session.append(EntryType::Label, json!({"n": "x"})).unwrap();
    session.append(EntryType::Label, json!({"n": "y"})).unwrap();
    let dir = session.dir().to_path_buf();
    session.close(None).unwrap();
    let attached = Session::attach(&dir, json!({"why": "again"})).unwrap();
    let types: Vec<EntryType> = attached.entries().iter().map(|e| e.ty).collect();
    assert_eq!(types, [EntryType::Session, EntryType::Label, EntryType::Label, EntryType::Close, EntryType::Resume]);
    let (close, resume) = (&attached.entries()[3], &attached.entries()[4]);
    assert_eq!(resume.parent.as_deref(), Some(close.id.as_str()));
    assert_eq!(resume.seq, 4);
    assert_eq!(resume.data, json!({"why": "again", "session_id": attached.id()}));
    assert_eq!(attached.head().size, 5);
    assert_eq!(read_entries(&dir).unwrap(), attached.entries());
}

#[test]
fn a_session_that_is_open_cannot_be_attached_a_second_time() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let before = std::fs::read(session.dir().join("log.jsonl")).unwrap();
    let error = Session::attach(session.dir(), json!({})).unwrap_err();
    assert_eq!(error.to_string(), "The session is open in another process.");
    assert_eq!(std::fs::read(session.dir().join("log.jsonl")).unwrap(), before);
}

/// Holds the lock of the session log through an open file description of its own, as a child that shares one
/// until it execs would.
fn hold_lock(dir: &Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new().read(true).open(dir.join("log.jsonl")).unwrap();
    file.try_lock().unwrap();
    file
}

#[test]
fn a_lock_released_within_a_moment_is_waited_for_and_the_attach_succeeds() {
    let (root, work) = dirs();
    let dir = Session::create(root.path(), work.path(), json!({})).unwrap().dir().to_path_buf();
    let held = hold_lock(&dir);
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(held);
    });
    let attached = Session::attach(&dir, json!({}));
    release.join().unwrap();
    assert_eq!(attached.unwrap().entries().last().unwrap().ty, EntryType::Resume);
}

#[test]
fn a_lock_held_past_the_wait_is_still_reported_as_locked() {
    let (root, work) = dirs();
    let dir = Session::create(root.path(), work.path(), json!({})).unwrap().dir().to_path_buf();
    let _held = hold_lock(&dir);
    let started = std::time::Instant::now();
    let error = Session::attach(&dir, json!({})).unwrap_err();
    assert!(matches!(error, SessionError::Locked(_)), "{error:?}");
    assert_eq!(error.to_string(), "The session is open in another process.");
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(900) && waited < std::time::Duration::from_secs(10),
        "{waited:?}"
    );
}

#[test]
fn a_closed_session_releases_its_lock() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    drop(session);
    Session::attach(&dir, json!({})).unwrap();
}

#[test]
fn a_trailing_fragment_is_set_aside_and_recorded_on_attach() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    session.close(None).unwrap();
    let fragment = b"{\"seq\":9,\"da";
    assert_eq!(fragment.len(), 12);
    std::fs::OpenOptions::new().append(true).open(dir.join("log.jsonl")).unwrap().write_all(fragment).unwrap();
    let sha = hex::encode(Sha256::digest(fragment));

    let attached = Session::attach(&dir, json!({})).unwrap();

    assert_eq!(std::fs::read(dir.join("fragments").join(&sha)).unwrap(), fragment);
    let log = std::fs::read(dir.join("log.jsonl")).unwrap();
    assert!(log.ends_with(b"\n"));
    assert!(!String::from_utf8(log).unwrap().contains("\"da\n"));
    // resume first: it starts the clock that recovered is timed by
    let tail: Vec<_> = attached.entries().iter().rev().take(2).collect();
    assert_eq!(tail[1].ty, EntryType::Resume);
    assert_eq!(tail[0].ty, EntryType::Recovered);
    assert_eq!(tail[0].data, json!({"size": 12, "sha256": sha}));
    assert_eq!(tail[0].parent.as_deref(), Some(tail[1].id.as_str()));
    assert_eq!(read_entries(&dir).unwrap().len(), attached.entries().len());
}

#[test]
fn reading_ignores_a_trailing_fragment_and_writes_nothing() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    std::fs::OpenOptions::new().append(true).open(dir.join("log.jsonl")).unwrap().write_all(b"{\"seq\"").unwrap();
    let before = std::fs::read(dir.join("log.jsonl")).unwrap();
    assert_eq!(read_entries(&dir).unwrap().len(), 1);
    assert_eq!(std::fs::read(dir.join("log.jsonl")).unwrap(), before);
}

#[test]
fn a_complete_line_that_does_not_parse_refuses_the_attach() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    session.close(None).unwrap();
    // line 2 is the close entry
    let text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines[1] = "{broken";
    std::fs::write(dir.join("log.jsonl"), lines.join("\n") + "\n").unwrap();
    let error = Session::attach(&dir, json!({})).unwrap_err();
    assert!(matches!(error, SessionError::Malformed(_)));
    let message = error.to_string();
    assert!(message.contains("line 2: "), "{message}");
    assert_eq!(message.matches("malformed").count(), 1, "{message}");
    assert!(message.ends_with('.') && !message.ends_with(".."), "{message}");
    assert!(matches!(read_entries(&dir), Err(SessionError::Malformed(_))));
}

#[test]
fn an_empty_line_is_a_line_that_refuses_the_attach() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    session.close(None).unwrap();
    let text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let (first, rest) = text.split_once('\n').unwrap();
    std::fs::write(dir.join("log.jsonl"), format!("{first}\n\n{rest}")).unwrap();
    let error = Session::attach(&dir, json!({})).unwrap_err();
    assert!(matches!(error, SessionError::Malformed(_)), "{error}");
    assert!(error.to_string().contains("line 2: "), "{error}");
}

#[test]
fn a_line_ending_in_a_carriage_return_is_hashed_as_stored() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    session.close(None).unwrap();
    let text = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    std::fs::write(dir.join("log.jsonl"), text.replacen('\n', "\r\n", 1)).unwrap();
    let attached = Session::attach(&dir, json!({})).unwrap();
    let bytes = std::fs::read(dir.join("log.jsonl")).unwrap();
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    assert_eq!(lines.pop(), Some(&b""[..]));
    assert!(lines[0].ends_with(b"\r"));
    let leaves: Vec<_> = lines.iter().map(|line| leaf_hash(line)).collect();
    assert_eq!(attached.head().root, merkle::root(&leaves));
}

#[test]
fn a_directory_without_the_id_in_its_name_is_refused_before_anything_changes() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    let id = session.id().to_string();
    session.close(None).unwrap();
    std::fs::OpenOptions::new().append(true).open(dir.join("log.jsonl")).unwrap().write_all(b"{\"seq\"").unwrap();
    let time = dir.file_name().unwrap().to_str().unwrap().split_once('_').unwrap().0.to_string();
    let mut current = dir.clone();
    for name in ["case_42".to_string(), format!("case_{id}"), format!("{time}_42"), format!("{time}-{id}")] {
        let renamed = dir.with_file_name(&name);
        std::fs::rename(&current, &renamed).unwrap();
        current = renamed.clone();
        let before = std::fs::read(renamed.join("log.jsonl")).unwrap();
        let error = Session::attach(&renamed, json!({})).unwrap_err();
        assert!(matches!(error, SessionError::Refused(_)), "{name}: {error}");
        assert_eq!(error.to_string(), format!("{} is not named `<utc>_<uuid>`; restore its name.", renamed.display()));
        assert_eq!(std::fs::read(renamed.join("log.jsonl")).unwrap(), before, "{name}");
        assert!(!renamed.join("fragments").exists(), "{name}");
    }
}

#[test]
fn a_session_recovered_after_a_crash_has_no_time_running_backwards() {
    let (root, work) = dirs();
    let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    session.append(EntryType::Label, json!({"n": 1})).unwrap();
    let dir = session.dir().to_path_buf();
    drop(session);
    std::fs::OpenOptions::new().append(true).open(dir.join("log.jsonl")).unwrap().write_all(b"{\"seq\":2").unwrap();
    Session::attach(&dir, json!({})).unwrap().close(None).unwrap();

    let types: Vec<EntryType> = read_entries(&dir).unwrap().iter().map(|entry| entry.ty).collect();
    assert_eq!(
        types,
        [EntryType::Session, EntryType::Label, EntryType::Resume, EntryType::Recovered, EntryType::Close]
    );
    let options = VerifyOptions::default();
    let report = verify(&dir, &options).unwrap();
    let codes: Vec<_> = report.findings.iter().map(|finding| (finding.level, finding.code)).collect();
    assert_eq!(codes, [(Level::Warn, "no_seals")], "{}", report.render(true));
}

#[test]
fn the_working_directory_key_is_readable_and_unique() {
    assert_eq!(workdir_key(Path::new("/home/alice/inv 42")).len(), "inv_42-".len() + 12);
    assert!(workdir_key(Path::new("/home/alice/inv 42")).starts_with("inv_42-"));
    assert_ne!(workdir_key(Path::new("/a/x")), workdir_key(Path::new("/b/x")));
    let long = format!("/w/{}", "n".repeat(100));
    assert_eq!(workdir_key(Path::new(&long)).len(), 40 + 1 + 12);
}

#[test]
fn a_session_is_found_by_path_by_id_and_by_unique_prefix() {
    let (root, work) = dirs();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    let dir = session.dir().to_path_buf();
    let id = session.id().to_string();
    assert_eq!(resolve_session(root.path(), dir.to_str().unwrap()).unwrap(), dir);
    assert_eq!(resolve_session(root.path(), &id).unwrap(), dir);
    assert_eq!(resolve_session(root.path(), &id[..8]).unwrap(), dir);
    assert!(matches!(resolve_session(root.path(), "zzzzzzzz"), Err(SessionError::NotFound(_))));

    // an export folder is returned as given, so that verify checks its manifest
    let export = TempDir::new().unwrap();
    std::fs::create_dir(export.path().join("session")).unwrap();
    std::fs::write(export.path().join("session/log.jsonl"), "").unwrap();
    assert_eq!(resolve_session(root.path(), export.path().to_str().unwrap()).unwrap(), export.path());

    // two sessions whose ids share the first hex digit, found by brute force
    let mut ids = vec![id.clone()];
    let mut others = Vec::new();
    while ids.len() < 2 {
        let other = Session::create(root.path(), work.path(), json!({})).unwrap();
        if other.id().as_bytes()[0] == id.as_bytes()[0] {
            ids.push(other.id().to_string());
        }
        others.push(other);
    }
    let error = resolve_session(root.path(), &id[..1]).unwrap_err();
    assert!(matches!(error, SessionError::Ambiguous(_)));
    for id in &ids {
        assert!(error.to_string().contains(id.as_str()), "{error}");
    }
}

#[test]
fn sessions_are_listed_newest_first_with_their_first_prompt() {
    let (root, work) = dirs();
    let other_work = TempDir::new().unwrap();
    let mut first = Session::create(root.path(), work.path(), json!({})).unwrap();
    first.append(EntryType::Label, json!({"n": 1})).unwrap();
    first
        .append(EntryType::Message, json!({"role": "assistant", "content": [{"type": "text", "text": "hi"}]}))
        .unwrap();
    first
        .append(EntryType::Message, json!({"role": "user", "content": [{"type": "text", "text": "find the malware"}]}))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let second = Session::create(root.path(), work.path(), json!({})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let third = Session::create(root.path(), other_work.path(), json!({})).unwrap();

    let here = list_sessions(root.path(), Some(work.path())).unwrap();
    assert_eq!(here.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [second.id(), first.id()]);
    assert_eq!(here[1].first_prompt.as_deref(), Some("find the malware"));
    assert_eq!(here[1].entries, 4);
    assert_eq!(here[0].first_prompt, None);
    assert_eq!(here[1].workdir, workdir_key(work.path()));
    assert_eq!(here[1].created_utc, first.entries()[0].t);
    assert_eq!(here[1].dir, first.dir());

    let all = list_sessions(root.path(), None).unwrap();
    assert_eq!(all.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [third.id(), second.id(), first.id()]);
}

#[test]
fn a_session_whose_log_cannot_be_read_is_listed_as_unreadable_and_the_others_stay() {
    let (root, work) = dirs();
    let first = Session::create(root.path(), work.path(), json!({})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let broken = Session::create(root.path(), work.path(), json!({})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let third = Session::create(root.path(), work.path(), json!({})).unwrap();
    let log = broken.dir().join("log.jsonl");
    let mut bytes = std::fs::read(&log).unwrap();
    bytes.extend_from_slice(b"{\"not\": \"an entry\"}\n");
    std::fs::write(&log, bytes).unwrap();
    assert!(read_entries(broken.dir()).is_err());

    let listed = list_sessions(root.path(), Some(work.path())).unwrap();
    assert_eq!(listed.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [third.id(), broken.id(), first.id()]);
    assert_eq!((listed[0].unreadable.as_deref(), listed[2].unreadable.as_deref()), (None, None));
    let unreadable = &listed[1];
    assert_eq!(unreadable.dir, broken.dir());
    let why = unreadable.unreadable.as_deref().unwrap();
    assert!(why.starts_with("log.jsonl line 2: unknown field `not`"), "{why}");
    assert_eq!((unreadable.entries, unreadable.first_prompt.as_deref()), (0, None));
    // when the session was made, as its directory name says, to the millisecond
    let name = broken.dir().file_name().unwrap().to_str().unwrap();
    let t = &name[..19];
    let made =
        format!("{}-{}-{}T{}:{}:{}.{}Z", &t[..4], &t[4..6], &t[6..8], &t[9..11], &t[11..13], &t[13..15], &t[15..18]);
    assert_eq!(unreadable.created_utc, made);
    // By its id the session is still found, for `verify` to say what is wrong with it.
    assert_eq!(dfh_session::resolve_session(root.path(), broken.id()).unwrap(), broken.dir());
}

#[test]
fn the_session_and_resume_entries_name_the_session() {
    let root = tempfile::TempDir::new().unwrap();
    let workdir = tempfile::TempDir::new().unwrap();
    let session = Session::create(root.path(), workdir.path(), json!({"why": "first"})).unwrap();
    let (id, dir) = (session.id().to_string(), session.dir().to_path_buf());
    assert_eq!(session.entries()[0].data, json!({"why": "first", "session_id": id}));
    session.close(None).unwrap();
    let attached = Session::attach(&dir, json!({"why": "again", "session_id": null})).unwrap();
    let resume = attached.entries().last().unwrap();
    assert_eq!((resume.ty, &resume.data), (EntryType::Resume, &json!({"why": "again", "session_id": id})));
}
