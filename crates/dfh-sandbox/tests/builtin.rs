#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::{Dirs, run, sandbox_dirs, skip, userns_available};
use dfh_sandbox::{BuiltinResult, TextEdit, ToolRequest, WorkerRequest};

fn request(dirs: &Dirs, tool: ToolRequest) -> WorkerRequest {
    WorkerRequest { tool, ..dirs.exec(&["true"]) }
}

fn answer(dirs: &Dirs, tool: ToolRequest) -> BuiltinResult {
    let (out, report) = run(&request(dirs, tool));
    assert_eq!(report.error, None, "{report:?}");
    let line = String::from_utf8(out).unwrap();
    assert_eq!(line.lines().count(), 1, "stdout holds one result: {line}");
    serde_json::from_str(&line).unwrap_or_else(|error| panic!("not a BuiltinResult ({error}): {line}"))
}

fn error_message(result: BuiltinResult) -> String {
    match result {
        BuiltinResult::Error { message } => message,
        other => panic!("not an error: {other:?}"),
    }
}

#[test]
fn read_runs_inside_the_sandbox_and_cannot_see_the_home_directory() {
    const NAME: &str = "read_runs_inside_the_sandbox_and_cannot_see_the_home_directory";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    // A file outside every path of the view: a sibling of the test's directories under the target directory.
    let outside = dirs.root.path().canonicalize().unwrap().join("secret.txt");
    fs::write(&outside, "secret").unwrap();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let (out, report) =
        run(&request(&dirs, ToolRequest::Read { path: format!("{home}/.profile").into(), offset: None, limit: None }));
    assert_eq!(report.applied.level, "full", "{report:?}");
    let result: BuiltinResult = serde_json::from_slice(&out).unwrap();
    assert!(error_message(result).contains("No such file"));
    let result = answer(&dirs, ToolRequest::Read { path: outside, offset: None, limit: None });
    assert!(error_message(result).contains("No such file"));
}

#[test]
fn write_to_a_read_only_input_is_refused_by_the_kernel() {
    const NAME: &str = "write_to_a_read_only_input_is_refused_by_the_kernel";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    let target = dirs.ro.join("evidence.txt");
    let result = answer(&dirs, ToolRequest::Write { path: target.clone(), content: "tampered".into() });
    assert!(error_message(result).contains("Read-only file system"));
    assert!(!target.exists());
}

#[test]
fn edit_changes_a_file_in_the_working_directory() {
    const NAME: &str = "edit_changes_a_file_in_the_working_directory";
    if !userns_available() {
        return skip(NAME, "user namespaces");
    }
    let dirs = sandbox_dirs();
    fs::write(dirs.work.join("notes.txt"), "status: open\n").unwrap();
    let edits = vec![TextEdit { old_text: "open".into(), new_text: "closed".into() }];
    let result = answer(&dirs, ToolRequest::Edit { path: "notes.txt".into(), edits });
    assert_eq!(result, BuiltinResult::Edited { replacements: 1 });
    assert_eq!(fs::read_to_string(dirs.work.join("notes.txt")).unwrap(), "status: closed\n");
}
