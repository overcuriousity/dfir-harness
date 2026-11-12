#![allow(clippy::unwrap_used, clippy::expect_used)]

use dfh_session::{BlobRef, Session};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use tempfile::TempDir;

fn open() -> (TempDir, TempDir, Session) {
    let root = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let session = Session::create(root.path(), work.path(), json!({})).unwrap();
    (root, work, session)
}

fn blob_files(session: &Session) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(session.blobs_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_blob_is_stored_under_its_sha256() {
    let (_r, _w, session) = open();
    let r = session.put_blob(b"hello").unwrap();
    assert_eq!(r.blob, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    assert_eq!(r.size, 5);
    assert_eq!(std::fs::read(session.blob_path(&r.blob)).unwrap(), b"hello");
    assert_eq!(serde_json::to_string(&r).unwrap(), format!(r#"{{"blob":"{}","size":5}}"#, r.blob));
}

#[test]
fn storing_the_same_bytes_twice_keeps_one_file() {
    let (_r, _w, session) = open();
    let a = session.put_blob(b"same").unwrap();
    let b = session.put_blob(b"same").unwrap();
    assert_eq!(a, b);
    assert_eq!(blob_files(&session), vec![a.blob.clone()]);
}

#[test]
fn a_streamed_blob_equals_the_same_bytes_stored_at_once() {
    let (_r, _w, session) = open();
    let data: Vec<u8> = (0..3 * 1024 * 1024).map(|i: usize| (i % 251) as u8).collect();
    let mut writer = session.blob_writer().unwrap();
    for chunk in data.chunks(64 * 1024) {
        writer.write_all(chunk).unwrap();
    }
    let streamed: BlobRef = writer.finish().unwrap();
    assert_eq!(streamed.size, data.len() as u64);
    assert_eq!(streamed.blob, hex::encode(Sha256::digest(&data)));
    assert_eq!(session.put_blob(&data).unwrap(), streamed);
    assert_eq!(blob_files(&session).len(), 1);
}

#[test]
fn an_unfinished_blob_writer_leaves_no_file_in_blobs() {
    let (_r, _w, session) = open();
    let mut writer = session.blob_writer().unwrap();
    writer.write_all(b"partial").unwrap();
    drop(writer);
    assert!(blob_files(&session).is_empty());
}

#[test]
fn a_blob_writer_does_not_stop_the_session_appending() {
    let (_r, _w, mut session) = open();
    let mut writer = session.blob_writer().unwrap();
    writer.write_all(b"x").unwrap();
    session.append(dfh_session::EntryType::Label, json!({})).unwrap();
    let r = writer.finish().unwrap();
    assert!(session.blob_path(&r.blob).is_file());
}
