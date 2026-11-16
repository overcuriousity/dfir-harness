//! Hashing of the read-only inputs at start and at close (spec 8.5).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::PathBuf;

use common::{Rig, types};
use dfh_agent::Event;
use dfh_provider::testkit::Reply;
use dfh_sandbox::LevelRequest;
use dfh_session::EntryType;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A rig with `a` (5 bytes) and `sub/b` (empty) in an input directory, and the flag as given.
async fn rig(hash: bool, level: LevelRequest) -> (Rig, PathBuf) {
    let ro = std::cell::RefCell::new(PathBuf::new());
    let rig = Rig::with(vec![], |config, base| {
        let dir = base.join("evidence");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a"), "hello").unwrap();
        fs::write(dir.join("sub/b"), "").unwrap();
        config.runner.ro_paths = vec![dir.clone()];
        config.runner.sandbox.level = level;
        config.hash_inputs = hash;
        *ro.borrow_mut() = dir;
    })
    .await;
    (rig, ro.into_inner())
}

fn inputs(rig: &Rig) -> Vec<Value> {
    rig.entries().into_iter().filter(|entry| entry.ty == EntryType::Inputs).map(|entry| entry.data).collect()
}

fn listing(rig: &Rig, entry: &Value) -> String {
    let blob = entry["listing"]["blob"].as_str().unwrap();
    fs::read_to_string(rig.session_dir.join("blobs").join(blob)).unwrap()
}

/// Shuts the agent down and returns every event up to its end.
async fn shut_down(rig: &mut Rig) -> Vec<Event> {
    rig.handle().clone().shutdown().await.unwrap();
    let mut events = Vec::new();
    while let Some(event) = rig.next_or_end().await {
        events.push(event);
    }
    events
}

fn warnings(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Warning { message } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_inputs_are_listed_and_hashed_at_start() {
    let (rig, ro) = rig(true, LevelRequest::Auto).await;
    let entries = inputs(&rig);
    assert_eq!(entries.len(), 1);
    let start = &entries[0];
    assert_eq!(start["phase"], "start");
    assert_eq!((&start["files"], &start["bytes"]), (&json!(2), &json!(5)));
    assert_eq!((&start["matches"], &start["changed"]), (&Value::Null, &json!([])));
    let text = listing(&rig, start);
    let ro = ro.display();
    let expected = format!("{}  5  {ro}/a\n{EMPTY}  0  {ro}/sub/b\n", sha256_hex(b"hello"));
    assert_eq!(text, expected);
    assert_eq!(start["listing"]["size"], expected.len());
    // Right after the session entry, before any prompt, and not a tool call.
    assert_eq!(types(&rig.entries()), ["session", "inputs"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn unchanged_inputs_match_at_close() {
    let (mut rig, _) = rig(true, LevelRequest::Auto).await;
    let events = shut_down(&mut rig).await;
    assert_eq!(types(&rig.entries()), ["session", "inputs", "inputs", "close"]);
    let entries = inputs(&rig);
    assert_eq!(entries[1]["phase"], "close");
    assert_eq!((&entries[1]["matches"], &entries[1]["changed"]), (&json!(true), &json!([])));
    assert_eq!(entries[1]["listing"], entries[0]["listing"]);
    assert!(warnings(&events).is_empty(), "{events:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_swapped_for_one_with_the_arrow_elsewhere_is_a_change_at_close() {
    use std::os::unix::fs::symlink;
    let ro = std::cell::RefCell::new(PathBuf::new());
    // Both links would read `x -> y -> z` if their names were written as they are.
    let mut rig = Rig::with(vec![], |config, base| {
        let dir = base.join("evidence");
        fs::create_dir_all(&dir).unwrap();
        symlink("z", dir.join("x -> y")).unwrap();
        config.runner.ro_paths = vec![dir.clone()];
        config.hash_inputs = true;
        *ro.borrow_mut() = dir;
    })
    .await;
    let ro = ro.into_inner();
    fs::remove_file(ro.join("x -> y")).unwrap();
    symlink("y -> z", ro.join("x")).unwrap();
    let events = shut_down(&mut rig).await;
    let (rig, entries) = (&rig, inputs(&rig));
    let ro = ro.display();
    assert_eq!(listing(rig, &entries[0]), format!("link  0  {ro}/x -\\x3e y -> z\n"));
    assert_eq!(listing(rig, &entries[1]), format!("link  0  {ro}/x -> y -\\x3e z\n"));
    assert_eq!(entries[1]["matches"], false);
    assert_eq!(entries[1]["changed"], json!([format!("{ro}/x"), format!("{ro}/x -\\x3e y")]));
    assert_eq!(warnings(&events), ["2 paths under the read-only inputs changed since the session began."]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_input_is_named_at_close() {
    let (mut rig, ro) = rig(true, LevelRequest::Auto).await;
    fs::write(ro.join("a"), "HELLO!").unwrap();
    let events = shut_down(&mut rig).await;
    let close = &inputs(&rig)[1];
    assert_eq!(close["matches"], false);
    assert_eq!(close["changed"], json!([format!("{}/a", ro.display())]));
    assert_eq!((&close["files"], &close["bytes"]), (&json!(2), &json!(6)));
    let warned = warnings(&events);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert_eq!(warned[0], "1 path under the read-only inputs changed since the session began.");
}

#[tokio::test(flavor = "multi_thread")]
async fn added_and_removed_inputs_are_named_in_listing_order_and_at_most_twenty() {
    let (mut rig, ro) = rig(true, LevelRequest::Auto).await;
    fs::remove_file(ro.join("a")).unwrap();
    for n in 0..25 {
        fs::write(ro.join(format!("new{n:02}")), "x").unwrap();
    }
    let events = shut_down(&mut rig).await;
    let close = &inputs(&rig)[1];
    let changed: Vec<&str> = close["changed"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    let ro = ro.display().to_string();
    // `a` sorts before `new00`, and `sub/b` stays.
    let mut expected = vec![format!("{ro}/a")];
    expected.extend((0..19).map(|n| format!("{ro}/new{n:02}")));
    assert_eq!(changed, expected);
    assert_eq!(warnings(&events), ["26 paths under the read-only inputs changed since the session began."]);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_flag_no_inputs_entry_is_written() {
    let (mut rig, _) = rig(false, LevelRequest::Auto).await;
    shut_down(&mut rig).await;
    assert_eq!(types(&rig.entries()), ["session", "close"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_sandbox_off_a_warning_says_hashing_is_the_only_detection() {
    let (mut rig, _) = rig(true, LevelRequest::Off).await;
    let first = rig.next().await;
    let Event::Warning { message } = first else { panic!("{first:?}") };
    assert!(message.contains("only"), "{message}");
    assert_eq!(inputs(&rig).len(), 1);
    shut_down(&mut rig).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_sandbox_on_there_is_no_such_warning_at_start() {
    let (mut rig, _) = rig(true, LevelRequest::Auto).await;
    let events = shut_down(&mut rig).await;
    assert!(warnings(&events).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_read_only_paths_give_an_empty_listing() {
    let mut rig = Rig::with(vec![Reply::Text("ok".into())], |config, _| config.hash_inputs = true).await;
    let start = inputs(&rig).remove(0);
    assert_eq!((&start["files"], &start["bytes"]), (&json!(0), &json!(0)));
    assert_eq!(start["listing"]["size"], 0);
    assert_eq!(listing(&rig, &start), "");
    // A run in between writes neither a tool call nor anything else of the hash.
    rig.run("hi").await;
    shut_down(&mut rig).await;
    assert_eq!(types(&rig.entries()).iter().filter(|t| *t == "tool_call").count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hash_that_fails_writes_an_entry_that_says_why_and_warns() {
    let (mut rig, ro) = rig(true, LevelRequest::Auto).await;
    assert_eq!(inputs(&rig)[0]["error"], Value::Null, "a hash that worked has no error");
    // The input is swapped for another directory: the view check refuses the hash at close.
    let moved = ro.with_file_name("evidence-moved");
    fs::rename(&ro, &moved).unwrap();
    fs::create_dir(&ro).unwrap();
    let events = shut_down(&mut rig).await;
    assert_eq!(types(&rig.entries()), ["session", "inputs", "inputs", "close"]);
    let close = &inputs(&rig)[1];
    assert_eq!(close["phase"], "close");
    for key in ["listing", "files", "bytes", "matches"] {
        assert_eq!(close[key], Value::Null, "{key}: {close}");
    }
    assert_eq!(close["changed"], json!([]));
    let error = close["error"].as_str().unwrap();
    assert!(error.starts_with("The read-only inputs could not be hashed: ") && error.ends_with('.'), "{error}");
    let warned = warnings(&events);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains(error), "{}", warned[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_start_hash_is_recorded_as_cancelled_and_the_close_is_not_hashed() {
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let mut rig = Rig::with(vec![], |config, base| {
        let dir = base.join("evidence");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a"), "hello").unwrap();
        config.runner.ro_paths = vec![dir];
        config.hash_inputs = true;
        config.cancel_start = cancel.clone();
    })
    .await;
    let start = &inputs(&rig)[0];
    assert_eq!((&start["phase"], &start["listing"], &start["files"]), (&json!("start"), &Value::Null, &Value::Null));
    let error = start["error"].as_str().unwrap();
    assert!(error.contains("cancelled"), "{error}");
    let warned = warnings(&shut_down(&mut rig).await);
    assert_eq!(warned, [error]);
    // A cancel asks for the session to end: the close is not hashed for an hour as well.
    assert_eq!(types(&rig.entries()), ["session", "inputs", "close"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_hash_at_close_with_the_sandbox_off_does_not_repeat_the_only_detection_warning() {
    let (mut rig, ro) = rig(true, LevelRequest::Off).await;
    let moved = ro.with_file_name("evidence-moved");
    fs::rename(&ro, &moved).unwrap();
    fs::create_dir(&ro).unwrap();
    let warned = warnings(&shut_down(&mut rig).await);
    assert_eq!(inputs(&rig)[1]["listing"], Value::Null);
    assert_eq!(warned.len(), 2, "{warned:?}");
    assert!(warned[0].contains("only way"), "{}", warned[0]);
    assert!(warned[1].contains("could not be hashed"), "{}", warned[1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn unreadable_entries_are_counted_in_a_warning() {
    const NAME: &str = "unreadable_entries_are_counted_in_a_warning";
    let (mut rig, ro) = rig(true, LevelRequest::Auto).await;
    // A directory with mode 000 is unreadable, unless the test runs as root (checked below).
    let locked = ro.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let events = shut_down(&mut rig).await;
    let readable = fs::read_dir(&locked).is_ok();
    fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    if readable {
        return dfh_session::testkit::skip(NAME, "root, whose reads the permission bits do not stop");
    }
    assert!(warnings(&events).iter().any(|w| w.starts_with("1 entry under the read-only inputs could not be read")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mount_point_below_an_input_is_warned_about_as_not_hashed_unless_it_is_an_input_itself() {
    use nix::mount::{MntFlags, MsFlags, mount, umount2};
    const NAME: &str = "a_mount_point_below_an_input_is_warned_about_as_not_hashed_unless_it_is_an_input_itself";
    if !nix::unistd::geteuid().is_root() {
        return dfh_session::testkit::skip(NAME, "root, to mount a file system below the read-only input");
    }
    /// Unmounts on drop, so that a failing test leaves no mount behind.
    struct Mounted(PathBuf);
    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = umount2(&self.0, MntFlags::MNT_DETACH);
        }
    }
    for own_input in [false, true] {
        let mounted = std::cell::RefCell::new(None);
        let mut rig = Rig::with(vec![], |config, base| {
            let dir = base.join("evidence");
            let mnt = dir.join("mnt");
            fs::create_dir_all(&mnt).unwrap();
            fs::write(dir.join("a"), "hello").unwrap();
            mount(Some("tmpfs"), &mnt, Some("tmpfs"), MsFlags::empty(), None::<&str>).unwrap();
            fs::write(mnt.join("inside"), "x").unwrap();
            config.runner.ro_paths = if own_input { vec![dir, mnt.clone()] } else { vec![dir] };
            config.hash_inputs = true;
            *mounted.borrow_mut() = Some(Mounted(mnt));
        })
        .await;
        // Unmounted before the rig removes its directories.
        let mounted = mounted.into_inner().unwrap();
        let events = shut_down(&mut rig).await;
        let start = &inputs(&rig)[0];
        assert!(listing(&rig, start).contains(&format!("mount  0  {}\n", mounted.0.display())));
        if own_input {
            assert_eq!(start["files"], 2, "{start}");
            assert!(warnings(&events).is_empty(), "{:?}", warnings(&events));
        } else {
            assert_eq!(start["files"], 1, "{start}");
            let expected = |phase: &str| {
                format!(
                    "1 mount point under the read-only inputs was not entered at the {phase}, so nothing below it is \
                     hashed; pass it as its own --ro path."
                )
            };
            assert_eq!(warnings(&events), [expected("start"), expected("close")]);
        }
    }
}
