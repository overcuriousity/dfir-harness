//! The tamper cases of `verify`, shared with the export tests, which run `verify.py` against the same fixtures.
// each test binary that includes this module uses a different part of it
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use dfh_session::canonical::canonical_json;
use dfh_session::testkit::{GpgHome, write_unsigned_seal};
use dfh_session::{Gpg, SealReason, Signing, VerifyOptions, merkle, seal, seal_payload, sign_unsigned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub const UID: &str = "Seal <seal@dfir-harness.invalid>";
pub const SESSION_ID: &str = "6f1c2a3e-0000-4000-8000-000000000001";
const SESSION_NAME: &str = "20261112T104000000Z_6f1c2a3e-0000-4000-8000-000000000001";
pub const RENAMED: &str = "evidence_copy";
pub const BLOB: &[u8] = b"total 0\ndrwx------ 2 analyst analyst 40 Nov 12 10:40 evidence\n";

/// The GPG home used to verify a fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verifier {
    /// the signer's own home, where its key is ultimately trusted
    Signer,
    /// a home that has never seen the signer's key
    WithoutKey,
    /// a home that imported the signer's public key and gave it no trust
    WithUntrustedKey,
    /// `VerifyOptions { gpg: None, .. }`
    NoGpg,
}

pub struct Case {
    pub name: &'static str,
    /// changes the hand-written entries before the log is written and sealed
    pub prepare: fn(&mut Vec<Value>),
    /// whether the two seals are signed with the fixture's key
    pub signed: bool,
    pub verifier: Verifier,
    /// the tampering, done after both seals are written
    pub mutate: fn(&Fixture),
    /// after `mutate`, the session directory is renamed to this name, which carries no session id
    pub renamed: Option<&'static str>,
    pub fails: &'static [&'static str],
    pub warns: &'static [&'static str],
}

fn keep(_: &mut Vec<Value>) {}
fn nothing(_: &Fixture) {}

const BASE: Case = Case {
    name: "",
    prepare: keep,
    signed: true,
    verifier: Verifier::Signer,
    mutate: nothing,
    renamed: None,
    fails: &[],
    warns: &[],
};

pub fn cases() -> Vec<Case> {
    vec![
        Case { name: "untouched", ..BASE },
        Case {
            name: "a_changed_entry",
            mutate: |f| f.edit_lines(|lines| replace_in(&mut lines[2], b"answer 2", b"answer 7")),
            fails: &["seal_mismatch"],
            ..BASE
        },
        Case {
            name: "a_removed_entry",
            mutate: |f| f.edit_lines(|lines| drop(lines.remove(2))),
            fails: &["entry_seq", "entry_parent", "seal_mismatch", "seal_beyond_log"],
            ..BASE
        },
        Case {
            name: "reordered_entries",
            mutate: |f| f.edit_lines(|lines| lines.swap(2, 3)),
            fails: &["entry_seq", "entry_parent", "entry_time", "seal_mismatch"],
            ..BASE
        },
        Case {
            name: "a_truncated_log",
            mutate: |f| f.edit_lines(|lines| lines.truncate(4)),
            fails: &["seal_beyond_log"],
            ..BASE
        },
        Case { name: "an_altered_blob", mutate: |f| append(&f.blob_path(), b"x"), fails: &["blob_altered"], ..BASE },
        Case {
            name: "a_removed_blob",
            mutate: |f| std::fs::remove_file(f.blob_path()).unwrap(),
            fails: &["blob_missing"],
            ..BASE
        },
        Case {
            name: "an_altered_seal",
            mutate: |f| {
                let newest = f.newest_seal();
                let mut bytes = std::fs::read(&newest).unwrap();
                replace_in(&mut bytes, b"\"tree_size\":6", b"\"tree_size\":5");
                std::fs::write(newest, bytes).unwrap();
            },
            fails: &["signature_invalid", "seal_mismatch", "seal_copy_mismatch"],
            warns: &["unsealed_entries"],
            ..BASE
        },
        Case {
            name: "a_forged_seal",
            mutate: |f| {
                let newest = f.newest_seal();
                let original = payload_in(&std::fs::read_to_string(&newest).unwrap());
                let forged = seal_payload(
                    SESSION_ID,
                    6,
                    &"ab".repeat(32),
                    original["created_utc"].as_str().unwrap(),
                    SealReason::Manual,
                );
                let block = f.signer_gpg.clearsign(&f.key, &forged).unwrap();
                std::fs::write(newest, block).unwrap();
            },
            fails: &["seal_mismatch", "seal_copy_mismatch"],
            ..BASE
        },
        Case { name: "an_unknown_key", verifier: Verifier::WithoutKey, fails: &["key_unknown"], ..BASE },
        Case { name: "an_untrusted_key", verifier: Verifier::WithUntrustedKey, fails: &["key_untrusted"], ..BASE },
        Case {
            name: "a_removed_seal",
            mutate: |f| std::fs::remove_file(f.newest_seal()).unwrap(),
            fails: &["seal_removed"],
            warns: &["unsealed_entries"],
            ..BASE
        },
        Case {
            name: "a_changed_seal_copy",
            mutate: |f| {
                let seals = f.local_seals();
                let oldest = std::fs::read(&seals[0]).unwrap();
                std::fs::write(f.copy_of(&seals[1]), oldest).unwrap();
            },
            fails: &["seal_copy_mismatch"],
            ..BASE
        },
        Case {
            name: "a_missing_seal_copy",
            mutate: |f| std::fs::remove_file(f.copy_of(&f.local_seals()[0])).unwrap(),
            warns: &["seal_copy_missing"],
            ..BASE
        },
        Case {
            name: "entries_after_the_seal",
            mutate: |f| {
                let line = canonical_json(&entry(
                    6,
                    "message",
                    250,
                    json!({"role": "assistant", "content": text("answer 6")}),
                ));
                append(&f.log(), format!("{line}\n").as_bytes());
            },
            warns: &["unsealed_entries"],
            ..BASE
        },
        Case { name: "an_unsigned_seal", signed: false, warns: &["seal_unsigned"], ..BASE },
        Case {
            name: "a_seal_signed_later",
            mutate: |f| {
                let earlier = (chrono::Utc::now() - chrono::Duration::minutes(10)).format("%Y-%m-%dT%H:%M:%S%.3fZ");
                write_unsigned_seal(&f.session_dir, &earlier.to_string());
                assert_eq!(sign_unsigned(&f.session_dir, &f.signing()).unwrap().len(), 1);
            },
            warns: &["seal_signed_later"],
            ..BASE
        },
        Case {
            name: "no_seals",
            mutate: |f| {
                std::fs::remove_dir_all(f.session_dir.join("seals")).unwrap();
                std::fs::remove_dir_all(f.copies_dir()).unwrap();
            },
            warns: &["no_seals"],
            ..BASE
        },
        Case {
            name: "a_trailing_fragment",
            mutate: |f| append(&f.log(), b"{\"seq\""),
            warns: &["trailing_fragment"],
            ..BASE
        },
        Case {
            name: "a_dangling_parent",
            prepare: |entries| entries[2]["parent"] = json!("deadbeef"),
            fails: &["entry_parent"],
            ..BASE
        },
        Case {
            name: "an_entry_of_another_format_version",
            prepare: |entries| entries[2]["v"] = json!(2),
            fails: &["entry_version"],
            ..BASE
        },
        Case {
            name: "an_id_used_twice",
            prepare: |entries| entries[5]["id"] = json!("a0000002"),
            fails: &["entry_id"],
            ..BASE
        },
        Case {
            name: "a_first_entry_that_is_not_the_session_entry",
            prepare: |entries| entries[0]["type"] = json!("message"),
            fails: &["entry_first"],
            ..BASE
        },
        Case {
            name: "a_session_entry_naming_another_session",
            prepare: |entries| entries[0]["data"]["session_id"] = json!("6f1c2a3e-0000-4000-8000-0000000000aa"),
            fails: &["entry_session"],
            ..BASE
        },
        Case {
            name: "time_running_backwards",
            prepare: |entries| {
                entries[2]["mono_ms"] = json!(500);
                entries[3]["mono_ms"] = json!(400);
            },
            fails: &["entry_time"],
            ..BASE
        },
        Case {
            name: "a_line_that_is_not_utf8",
            mutate: |f| {
                f.edit_lines(|lines| {
                    let mut bad = b"\xff\xfe".to_vec();
                    bad.resize(2 + 2 * 1024 * 1024, b'a');
                    lines[2] = bad;
                })
            },
            fails: &["entry_malformed", "entry_parent", "seal_mismatch"],
            ..BASE
        },
        Case { name: "signed_seals_without_gpg", verifier: Verifier::NoGpg, fails: &["gpg_missing"], ..BASE },
        Case { name: "a_renamed_session_directory", renamed: Some(RENAMED), ..BASE },
        // the UUID differs from the seals' session id, but without the time before it the name carries no id
        Case {
            name: "a_directory_renamed_to_another_uuid_without_its_time",
            renamed: Some("case_6f1c2a3e-0000-4000-8000-0000000000ff"),
            ..BASE
        },
        Case {
            name: "an_absent_seal_folder",
            mutate: |f| std::fs::remove_dir_all(f.seal_dir.as_ref().unwrap()).unwrap(),
            warns: &["seal_copy_missing"],
            ..BASE
        },
        Case {
            name: "seals_removed_from_a_renamed_directory",
            mutate: |f| {
                for seal in f.local_seals() {
                    std::fs::remove_file(seal).unwrap();
                }
            },
            renamed: Some(RENAMED),
            fails: &["session_unknown"],
            warns: &["no_seals"],
            ..BASE
        },
        Case {
            name: "unsigned_seals_naming_another_session",
            mutate: |f| {
                f.edit_lines(|lines| replace_in(&mut lines[2], b"answer 2", b"answer 7"));
                for seal in f.local_seals() {
                    std::fs::remove_file(seal).unwrap();
                }
                f.write_json_seal(4, "x");
                f.write_json_seal(6, "x");
            },
            renamed: Some(RENAMED),
            fails: &["session_unknown"],
            warns: &["seal_unsigned"],
            ..BASE
        },
    ]
}

/// The signer's GPG home and, made on first use and shared by all cases, the two homes the key cases verify with.
pub struct Keys {
    pub signer: GpgHome,
    without_key: OnceCell<GpgHome>,
    with_untrusted_key: OnceCell<GpgHome>,
}

impl Keys {
    /// `None` when gpg is not installed.
    pub fn new() -> Option<Keys> {
        Some(Keys { signer: GpgHome::new(UID)?, without_key: OnceCell::new(), with_untrusted_key: OnceCell::new() })
    }

    fn without_key(&self) -> &GpgHome {
        self.without_key.get_or_init(|| GpgHome::new("Other <other@dfir-harness.invalid>").expect("a second gpg home"))
    }

    fn with_untrusted_key(&self) -> &GpgHome {
        self.with_untrusted_key.get_or_init(|| {
            let home = GpgHome::new("Other <other@dfir-harness.invalid>").expect("a third gpg home");
            home.import_public_from(&self.signer).expect("the signer's public key imported");
            home
        })
    }
}

/// A session of six hand-written entries, the sixth referencing a blob, sealed at 4 and at 6 lines with both seals
/// copied to a seal folder, then tampered with as its case says.
pub struct Fixture {
    pub name: &'static str,
    _root: TempDir,
    pub session_dir: PathBuf,
    pub seal_dir: Option<PathBuf>,
    /// the GPG home verification uses; `None` when it runs without gpg
    pub gpg_home: Option<PathBuf>,
    pub fails: &'static [&'static str],
    pub warns: &'static [&'static str],
    verify_gpg: Option<Gpg>,
    signer_gpg: Gpg,
    key: String,
}

impl Fixture {
    pub fn build(keys: &Keys, case: &Case) -> Fixture {
        let root = TempDir::new().unwrap();
        let session_dir = root.path().join(SESSION_NAME);
        for sub in ["blobs", "seals"] {
            std::fs::create_dir_all(session_dir.join(sub)).unwrap();
        }
        let seal_dir = root.path().join("seal-copies");
        std::fs::create_dir(&seal_dir).unwrap();
        let verify_home = match case.verifier {
            Verifier::Signer => Some(&keys.signer),
            Verifier::WithoutKey => Some(keys.without_key()),
            Verifier::WithUntrustedKey => Some(keys.with_untrusted_key()),
            Verifier::NoGpg => None,
        };
        let mut fixture = Fixture {
            name: case.name,
            _root: root,
            session_dir,
            seal_dir: Some(seal_dir),
            gpg_home: verify_home.map(|home| home.path().to_path_buf()),
            fails: case.fails,
            warns: case.warns,
            verify_gpg: verify_home.map(GpgHome::gpg),
            signer_gpg: keys.signer.gpg(),
            key: keys.signer.fingerprint(),
        };

        let blob = hex::encode(Sha256::digest(BLOB));
        std::fs::write(fixture.blob_path(), BLOB).unwrap();
        let mut entries = entries(&blob);
        (case.prepare)(&mut entries);
        let lines: Vec<String> = entries.iter().map(|entry| format!("{}\n", canonical_json(entry))).collect();
        let none = Signing { gpg: None, key: None, seal_dir: fixture.seal_dir.as_deref() };
        let signing = if case.signed { fixture.signing() } else { none };
        std::fs::write(fixture.log(), lines[..4].concat()).unwrap();
        let first = seal(&fixture.session_dir, SealReason::Manual, &signing).unwrap().unwrap();
        append(&fixture.log(), lines[4..].concat().as_bytes());
        let second = seal(&fixture.session_dir, SealReason::Manual, &signing).unwrap().unwrap();
        for outcome in [&first, &second] {
            assert_eq!((outcome.signed, outcome.warning.as_deref()), (case.signed, None), "{}", case.name);
        }
        (case.mutate)(&fixture);
        if let Some(name) = case.renamed {
            let renamed = fixture._root.path().join(name);
            std::fs::rename(&fixture.session_dir, &renamed).unwrap();
            fixture.session_dir = renamed;
        }
        fixture
    }

    pub fn options(&self) -> VerifyOptions<'_> {
        VerifyOptions { gpg: self.verify_gpg.as_ref(), seal_dir: self.seal_dir.as_deref(), rebuilder: None }
    }

    /// Signs with the fixture's key and copies to its seal folder.
    pub fn signing(&self) -> Signing<'_> {
        Signing { gpg: Some(&self.signer_gpg), key: Some(&self.key), seal_dir: self.seal_dir.as_deref() }
    }

    pub fn expected_fails(&self) -> BTreeSet<&'static str> {
        self.fails.iter().copied().collect()
    }

    pub fn expected_warns(&self) -> BTreeSet<&'static str> {
        self.warns.iter().copied().collect()
    }

    pub fn log(&self) -> PathBuf {
        self.session_dir.join("log.jsonl")
    }

    pub fn blob_path(&self) -> PathBuf {
        self.session_dir.join("blobs").join(hex::encode(Sha256::digest(BLOB)))
    }

    pub fn copies_dir(&self) -> PathBuf {
        self.seal_dir.as_ref().unwrap().join(SESSION_ID)
    }

    /// The local seal files, smallest tree size first.
    pub fn local_seals(&self) -> Vec<PathBuf> {
        let mut seals: Vec<PathBuf> =
            std::fs::read_dir(self.session_dir.join("seals")).unwrap().map(|entry| entry.unwrap().path()).collect();
        seals.sort();
        seals
    }

    /// The seal at tree size 6.
    pub fn newest_seal(&self) -> PathBuf {
        self.local_seals().pop().unwrap()
    }

    pub fn copy_of(&self, seal: &Path) -> PathBuf {
        self.copies_dir().join(seal.file_name().unwrap())
    }

    /// Writes an unsigned seal over the first `size` lines of the log as it is now, claiming `session_id`.
    pub fn write_json_seal(&self, size: usize, session_id: &str) {
        let bytes = std::fs::read(self.log()).unwrap();
        let leaves: Vec<_> = bytes.split(|b| *b == b'\n').take(size).map(merkle::leaf_hash).collect();
        let root = merkle::to_hex(&merkle::root(&leaves));
        let payload = seal_payload(session_id, size as u64, &root, "2026-11-12T11:00:00.000Z", SealReason::Manual);
        let name = format!("{size}_20261112T110000000Z.json");
        std::fs::write(self.session_dir.join("seals").join(name), format!("{payload}\n")).unwrap();
    }

    /// Rewrites `log.jsonl` from its complete lines, split on `\n` only and each written back with `\n`.
    pub fn edit_lines(&self, edit: impl FnOnce(&mut Vec<Vec<u8>>)) {
        let bytes = std::fs::read(self.log()).unwrap();
        let mut lines: Vec<Vec<u8>> = bytes.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
        assert_eq!(lines.pop().as_deref(), Some(&b""[..]), "the fixture log ends with a newline");
        edit(&mut lines);
        let mut bytes: Vec<u8> = lines.join(&b'\n');
        bytes.push(b'\n');
        std::fs::write(self.log(), bytes).unwrap();
    }
}

fn text(text: &str) -> Value {
    json!([{"type": "text", "text": text}])
}

/// Entry `seq` with id `a000000<seq>`, the previous entry as parent and `t` one second per seq after 10:40.
pub fn entry(seq: u64, ty: &str, mono_ms: u64, data: Value) -> Value {
    json!({
        "v": 1,
        "seq": seq,
        "id": format!("a{seq:07}"),
        "parent": if seq == 0 { Value::Null } else { json!(format!("a{:07}", seq - 1)) },
        "t": format!("2026-11-12T10:40:{seq:02}.000Z"),
        "mono_ms": mono_ms,
        "type": ty,
        "data": data,
    })
}

/// Six entries: a session of four, then a resume whose clock starts again, then a tool result with a blob.
fn entries(blob: &str) -> Vec<Value> {
    let start = json!({"system_prompt": "You are a test.", "builder": 1});
    vec![
        entry(0, "session", 0, start.clone()),
        entry(1, "message", 100, json!({"role": "user", "content": text("question 1")})),
        entry(2, "message", 200, json!({"role": "assistant", "content": text("answer 2")})),
        entry(3, "message", 300, json!({"role": "user", "content": text("question 3")})),
        entry(4, "resume", 50, start),
        entry(
            5,
            "tool_result",
            150,
            json!({"call": "t1", "exit": 0, "output": {"blob": blob, "size": BLOB.len()}, "is_error": false}),
        ),
    ]
}

pub fn append(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(bytes).unwrap();
}

/// Replaces the one occurrence of `from` in `bytes`.
fn replace_in(bytes: &mut Vec<u8>, from: &[u8], to: &[u8]) {
    let at = bytes.windows(from.len()).position(|window| window == from).expect("the text to replace");
    bytes.splice(at..at + from.len(), to.iter().copied());
}

/// The seal payload inside a clearsigned block.
fn payload_in(block: &str) -> Value {
    serde_json::from_str(block.lines().find(|line| line.starts_with('{')).unwrap()).unwrap()
}
