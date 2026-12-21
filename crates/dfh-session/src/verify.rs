//! Verification of a session directory: every check of spec 8.4, with codes shared with `verify.py`.

use crate::blob::blob_refs;
use crate::export::{MANIFEST, MANIFEST_SIGNATURE, export_files};
use crate::log::{session_id, split_log};
use crate::merkle::{self, MerkleAccumulator};
use crate::seal::{SealFile, read_seals, seal_names};
use crate::{Entry, EntryType, FORMAT, Gpg, Hash, Result, SealReason, SessionError, SignatureCheck};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;

/// A signature made this long after the seal's `created_utc` counts as signed later (D6).
const SIGNED_LATER_S: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Note,
    Warn,
    Fail,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Note => "NOTE",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub code: &'static str,
    /// control characters escaped (see `escape`), since it quotes file names and gpg user ids
    pub message: String,
    /// the line index of the entry concerned, which is its expected `seq`
    pub seq: Option<u64>,
    /// the file name of the seal concerned
    pub seal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// complete lines of `log.jsonl`
    pub entries: u64,
    /// seal files read from `seals/`
    pub seals: u64,
    /// fingerprints of the keys that made a valid seal signature, in the order found
    pub signers: Vec<String>,
    /// the seals the verbose output lists as `OK seal`, escaped
    good_seals: Vec<String>,
}

impl Report {
    pub fn worst(&self) -> Level {
        self.findings.iter().map(|finding| finding.level).max().unwrap_or(Level::Note)
    }

    pub fn exit_code(&self) -> i32 {
        i32::from(self.worst() == Level::Fail)
    }

    /// One `<LEVEL> <code>: <message>` line per finding in the order found, notes and `OK seal` lines only when
    /// `verbose`, then the `RESULT` line.
    pub fn render(&self, verbose: bool) -> String {
        let mut out = String::new();
        for finding in self.findings.iter().filter(|finding| verbose || finding.level != Level::Note) {
            out.push_str(&format!("{} {}: {}\n", finding.level.as_str(), finding.code, finding.message));
        }
        if verbose {
            for name in &self.good_seals {
                out.push_str(&format!("OK seal {name}\n"));
            }
        }
        let result = match self.worst() {
            Level::Note => "OK",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        out.push_str(&format!("RESULT {result} entries={} seals={}\n", self.entries, self.seals));
        out
    }

    fn add(&mut self, level: Level, code: &'static str, message: String) -> &mut Finding {
        self.findings.push(Finding { level, code, message: escape(&message), seq: None, seal: None });
        let last = self.findings.len() - 1;
        &mut self.findings[last]
    }

    fn at_line(&mut self, level: Level, code: &'static str, index: usize, message: String) {
        self.add(level, code, message).seq = Some(index as u64);
    }

    fn at_seal(&mut self, level: Level, code: &'static str, seal: &str, message: String) {
        self.add(level, code, message).seal = Some(seal.to_string());
    }
}

/// Backslash and every control character (C0, DEL, C1) written as an escape, so that a file name or user id cannot
/// start a line of its own, such as a forged `RESULT OK`, or steer the terminal. `verify.py` escapes identically.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

pub trait RequestRebuilder {
    fn builder_version(&self) -> u32;
    /// SHA-256 of the body the `model_request` entry `request` must have had; None when it cannot be rebuilt.
    /// `branch` is what the request was built from: the entries from the first one to the request's parent, root
    /// first, each the parent of the next.
    fn rebuild(&self, branch: &[&Entry], request: &Entry) -> Option<Hash>;
}

#[derive(Clone, Copy, Default)]
pub struct VerifyOptions<'a> {
    pub gpg: Option<&'a Gpg>,
    pub seal_dir: Option<&'a Path>,
    pub rebuilder: Option<&'a dyn RequestRebuilder>,
}

/// Verifies a session directory, or the `session/` of an export folder. Tampering is reported as findings;
/// `Err` only when the log exists but cannot be read.
pub fn verify(target: &Path, options: &VerifyOptions) -> Result<Report> {
    let is_export = target.join(MANIFEST).is_file() && target.join("session").is_dir();
    let session_dir = if is_export { target.join("session") } else { target.to_path_buf() };
    let mut report = Report::default();
    let log_path = session_dir.join("log.jsonl");
    let bytes = match std::fs::read(&log_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.add(Level::Fail, "log_missing", format!("{} does not exist", log_path.display()));
            return Ok(report);
        }
        Err(source) => return Err(SessionError::Io { path: log_path, source }),
    };

    let (raw_lines, fragment) = split_log(&bytes);
    if !fragment.is_empty() {
        report.add(
            Level::Warn,
            "trailing_fragment",
            format!("{} bytes after the last complete line of log.jsonl", fragment.len()),
        );
    }
    report.entries = raw_lines.len() as u64;
    let leaves: Vec<Hash> = raw_lines.iter().map(|line| merkle::leaf_hash(line)).collect();
    let entries = check_entries(&raw_lines, &mut report);
    check_blobs(&session_dir, &entries, &mut report);

    let mut seals = read_seals(&session_dir.join("seals"));
    report.seals = seals.len() as u64;
    seals.sort_by_key(|seal| match seal {
        Ok(seal) => (seal.tree_size, seal.name.clone()),
        Err((name, _)) => (size_in_name(name), name.clone()),
    });
    // each signature is checked once; the session id may depend on it
    let checks: HashMap<String, SignatureCheck> = match options.gpg {
        Some(gpg) => seals
            .iter()
            .filter_map(|seal| seal.as_ref().ok())
            .filter(|seal| seal.signed)
            .map(|seal| (seal.name.clone(), gpg.verify_clearsigned(&seal.raw)))
            .collect(),
        None => HashMap::new(),
    };
    // An export's `session/`, or a renamed copy, has no id in its name. Only a seal that a trusted key signed may
    // then name it: an unsigned seal is anyone's word, and would point the copy check at a folder of its choosing.
    let expected_id = session_id(&session_dir).or_else(|| {
        seals
            .iter()
            .filter_map(|seal| seal.as_ref().ok())
            .find(|seal| checks.get(&seal.name).is_some_and(|check| trusted(check, seal)))
            .map(|seal| seal.session_id.clone())
    });
    check_session_ids(&entries, expected_id.as_deref(), &mut report);
    check_seals(&seals, &leaves, expected_id.as_deref(), &mut report);
    check_signatures(&seals, &checks, &mut report);
    match (options.seal_dir, expected_id.as_deref()) {
        // most likely an unmounted drive: one finding, not one per seal
        (Some(seal_dir), _) if !seal_dir.is_dir() => {
            report.add(
                Level::Warn,
                "seal_copy_missing",
                format!("the seal folder {} does not exist, so no seal copy was checked", seal_dir.display()),
            );
        }
        (Some(seal_dir), Some(id)) => check_copies(&session_dir.join("seals"), &seal_dir.join(id), &mut report),
        (Some(seal_dir), None) => {
            report.add(
                Level::Fail,
                "session_unknown",
                format!(
                    "the session id cannot be established from the directory name or a trusted seal, so the copies \
                     in {} cannot be checked",
                    seal_dir.display()
                ),
            );
        }
        (None, _) => {}
    }

    let newest = seals.iter().filter_map(|seal| seal.as_ref().ok()).map(|seal| seal.tree_size).max();
    if seals.is_empty() {
        report.add(Level::Warn, "no_seals", "the session has no seal".into());
    } else if let Some(unsealed) = report.entries.checked_sub(newest.unwrap_or(0)).filter(|n| *n > 0) {
        let what = if unsealed == 1 { "entry comes" } else { "entries come" };
        report.add(Level::Warn, "unsealed_entries", format!("{unsealed} {what} after the newest seal"));
    }

    check_requests(&entries, options.rebuilder, &mut report);
    if is_export {
        check_manifest(target, &seals, options.gpg, &mut report);
    }
    // `OK seal`: a signed seal whose signature was checked and that no FAIL finding names, copy findings included;
    // so never an unsigned seal, nor any seal when gpg is missing
    let failed: HashSet<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.level == Level::Fail)
        .filter_map(|finding| finding.seal.as_deref())
        .collect();
    let good: Vec<String> = seals
        .iter()
        .filter_map(|seal| seal.as_ref().ok())
        .filter(|seal| checks.contains_key(&seal.name) && !failed.contains(seal.name.as_str()))
        .map(|seal| escape(&seal.name))
        .collect();
    report.good_seals = good;
    Ok(report)
}

/// A valid signature over exactly the seal's payload, by a fully or ultimately trusted key.
fn trusted(check: &SignatureCheck, seal: &SealFile) -> bool {
    check.valid && signed_text_matches(check, seal) && is_trusted(check)
}

fn signed_text_matches(check: &SignatureCheck, seal: &SealFile) -> bool {
    check.signed_text.as_deref().map(str::trim) == Some(seal.payload.trim())
}

fn is_trusted(check: &SignatureCheck) -> bool {
    matches!(check.trust.as_deref(), Some("TRUST_FULLY" | "TRUST_ULTIMATE"))
}

/// The leading tree size of a seal file name, so that unreadable seals still sort by size.
fn size_in_name(name: &str) -> u64 {
    name.split('_').next().and_then(|size| size.parse().ok()).unwrap_or(u64::MAX)
}

/// Checks 1 and 2: each line parses, `v` is the format version, the first entry is the `session` entry, `seq` is
/// its index, ids are unique, `parent` points back, `mono_ms` never decreases within one attachment. Returns the
/// parsed entries with their line indexes.
fn check_entries(lines: &[&[u8]], report: &mut Report) -> Vec<(usize, Entry)> {
    let mut entries = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    let mut clock: Option<u64> = None;
    for (index, raw) in lines.iter().enumerate() {
        let number = index + 1;
        let Ok(text) = std::str::from_utf8(raw) else {
            report.at_line(Level::Fail, "entry_malformed", index, format!("line {number} is not UTF-8"));
            continue;
        };
        let entry = match Entry::from_line(text) {
            Ok(entry) => entry,
            Err(error) => {
                let why = match error {
                    SessionError::Malformed(why) => why,
                    other => other.to_string(),
                };
                report.at_line(Level::Fail, "entry_malformed", index, format!("line {number} is not an entry: {why}"));
                continue;
            }
        };
        if entry.v != FORMAT {
            report.at_line(
                Level::Fail,
                "entry_version",
                index,
                format!("line {number} has format version {}, not {FORMAT}", entry.v),
            );
        }
        if index == 0 && entry.ty != EntryType::Session {
            report.at_line(Level::Fail, "entry_first", index, "line 1 is not the session entry".into());
        }
        if entry.seq != index as u64 {
            report.at_line(Level::Fail, "entry_seq", index, format!("line {number} has seq {}", entry.seq));
        }
        if ids.contains(&entry.id) {
            report.at_line(
                Level::Fail,
                "entry_id",
                index,
                format!("line {number} has id {}, which an earlier entry has", entry.id),
            );
        }
        let parent_ok = match (&entry.parent, index) {
            (None, 0) => true,
            (Some(parent), index) if index > 0 => ids.contains(parent),
            _ => false,
        };
        if !parent_ok {
            let parent = entry.parent.as_deref().unwrap_or("null");
            report.at_line(
                Level::Fail,
                "entry_parent",
                index,
                format!("line {number} has parent {parent}, which is not an earlier entry"),
            );
        }
        if matches!(entry.ty, EntryType::Session | EntryType::Resume) {
            clock = None;
        }
        if let Some(previous) = clock.filter(|previous| entry.mono_ms < *previous) {
            report.at_line(
                Level::Fail,
                "entry_time",
                index,
                format!("line {number} has mono_ms {} after {previous} in the same attachment", entry.mono_ms),
            );
        }
        clock = Some(entry.mono_ms);
        ids.insert(entry.id.clone());
        entries.push((index, entry));
    }
    entries
}

/// A `session` or `resume` entry that names a session names this one. Entries without the key (written before it
/// existed, or by another writer) are not judged.
fn check_session_ids(entries: &[(usize, Entry)], expected_id: Option<&str>, report: &mut Report) {
    let Some(expected) = expected_id else { return };
    for (index, entry) in entries {
        if !matches!(entry.ty, EntryType::Session | EntryType::Resume) {
            continue;
        }
        if let Some(named) = entry.data["session_id"].as_str().filter(|named| *named != expected) {
            report.at_line(
                Level::Fail,
                "entry_session",
                *index,
                format!("line {} belongs to session {named}", index + 1),
            );
        }
    }
}

/// Check 3: every blob an entry references exists with its size and SHA-256.
fn check_blobs(session_dir: &Path, entries: &[(usize, Entry)], report: &mut Report) {
    let mut checked: HashSet<(String, u64)> = HashSet::new();
    for (index, entry) in entries {
        for blob in blob_refs(&entry.data) {
            if !checked.insert((blob.blob.clone(), blob.size)) {
                continue;
            }
            let path = session_dir.join("blobs").join(&blob.blob);
            match file_digest(&path) {
                Ok((size, digest)) if size == blob.size && digest == blob.blob => {}
                Ok((size, _)) => report.at_line(
                    Level::Fail,
                    "blob_altered",
                    *index,
                    format!(
                        "blob {} of line {} has changed ({size} bytes, {} logged)",
                        blob.blob,
                        index + 1,
                        blob.size
                    ),
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => report.at_line(
                    Level::Fail,
                    "blob_missing",
                    *index,
                    format!("blob {} of line {} is missing", blob.blob, index + 1),
                ),
                Err(error) => report.at_line(
                    Level::Fail,
                    "blob_missing",
                    *index,
                    format!("blob {} of line {} cannot be read: {error}", blob.blob, index + 1),
                ),
            }
        }
    }
}

/// Size and SHA-256 of a file, read in pieces because a blob can be a gigabyte.
pub(crate) fn file_digest(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok((size, hex::encode(hasher.finalize())));
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
}

type SealRead = std::result::Result<SealFile, (String, String)>;

/// Check 4: each seal is well formed and its root is the root of the log at its tree size.
fn check_seals(seals: &[SealRead], leaves: &[Hash], expected_id: Option<&str>, report: &mut Report) {
    let mut roots: BTreeMap<u64, Hash> = seals
        .iter()
        .filter_map(|seal| seal.as_ref().ok())
        .filter(|seal| seal.tree_size <= leaves.len() as u64)
        // a seal of size 0 keeps the empty root
        .map(|seal| (seal.tree_size, merkle::empty_root()))
        .collect();
    let mut accumulator = MerkleAccumulator::new();
    for leaf in leaves {
        accumulator.add(*leaf);
        if let Some(root) = roots.get_mut(&(accumulator.size as u64)) {
            *root = accumulator.root();
        }
    }
    for seal in seals {
        let seal = match seal {
            Ok(seal) => seal,
            Err((name, why)) => {
                report.at_seal(Level::Fail, "seal_malformed", name, format!("{name} cannot be read: {why}"));
                continue;
            }
        };
        let name = &seal.name;
        let problem = if seal.format != u64::from(FORMAT) {
            Some(("seal_malformed", format!("{name} has format {}, not {FORMAT}", seal.format)))
        } else if expected_id.is_some_and(|id| id != seal.session_id) {
            Some(("seal_malformed", format!("{name} is for session {}", seal.session_id)))
        } else if seal.tree_size > leaves.len() as u64 {
            Some((
                "seal_beyond_log",
                format!("{name} seals {} entries, but the log has {}", seal.tree_size, leaves.len()),
            ))
        } else if roots.get(&seal.tree_size).map(merkle::to_hex).as_deref() != Some(seal.root_hash.as_str()) {
            Some(("seal_mismatch", format!("{name} does not match the first {} entries of the log", seal.tree_size)))
        } else {
            None
        };
        if let Some((code, message)) = problem {
            report.at_seal(Level::Fail, code, name, message);
        }
    }
}

/// Check 5: signatures, their keys and their time.
/// `checks` holds a result for every signed seal, or none at all when gpg is missing.
fn check_signatures(seals: &[SealRead], checks: &HashMap<String, SignatureCheck>, report: &mut Report) {
    let mut gpg_missing = false;
    for seal in seals.iter().filter_map(|seal| seal.as_ref().ok()) {
        let name = &seal.name;
        if !seal.signed {
            report.at_seal(Level::Warn, "seal_unsigned", name, format!("{name} is not signed"));
            continue;
        }
        let Some(check) = checks.get(name) else {
            if !gpg_missing {
                report.add(
                    Level::Fail,
                    "gpg_missing",
                    "the seals are signed, but gpg is not installed to check them".into(),
                );
                gpg_missing = true;
            }
            continue;
        };
        let mut fail = |code: &'static str, message: String| report.at_seal(Level::Fail, code, name, message);
        if !check.valid {
            if check.status == "no public key" {
                let key = check.key_id.as_deref().unwrap_or("unknown");
                fail("key_unknown", format!("{name} is signed by key {key}, which is not in the keyring"));
            } else {
                fail("signature_invalid", format!("the signature of {name} is invalid: {}", check.status));
            }
            continue;
        }
        if !signed_text_matches(check, seal) {
            fail("signature_invalid", format!("the signature of {name} covers other text than its seal"));
            continue;
        }
        let fingerprint = check.fingerprint.clone().unwrap_or_default();
        if !is_trusted(check) {
            let trust = check.trust.as_deref().unwrap_or("no trust");
            fail("key_untrusted", format!("{name} is signed by key {fingerprint}, which is not trusted ({trust})"));
        }
        if check.key_expired {
            report.at_seal(
                Level::Warn,
                "key_expired",
                name,
                format!("the key {fingerprint} that signed {name} has expired"),
            );
        }
        let created = chrono::DateTime::parse_from_rfc3339(&seal.created_utc).ok().map(|time| time.timestamp());
        if let (Some(created), Some(signed)) = (created, check.signature_timestamp)
            && signed - created > SIGNED_LATER_S
        {
            report.at_seal(
                Level::Warn,
                "seal_signed_later",
                name,
                format!("{name} was signed {} s after it was made", signed - created),
            );
        }
        if !report.signers.contains(&fingerprint) {
            let user = check.username.as_deref().unwrap_or("no user id");
            report.at_seal(Level::Note, "signer", name, format!("{fingerprint} {user}"));
            report.signers.push(fingerprint);
        }
    }
}

/// Check 6: every local seal has an identical copy in the seal folder, and every copy a local seal.
fn check_copies(local: &Path, copies: &Path, report: &mut Report) {
    let local_names = seal_names(local);
    for name in &local_names {
        match (std::fs::read(local.join(name)), std::fs::read(copies.join(name))) {
            (_, Err(error)) if error.kind() == std::io::ErrorKind::NotFound => report.at_seal(
                Level::Warn,
                "seal_copy_missing",
                name,
                format!("{name} has no copy in {}", copies.display()),
            ),
            (Ok(mine), Ok(copy)) if mine == copy => {}
            _ => report.at_seal(
                Level::Fail,
                "seal_copy_mismatch",
                name,
                format!("the copy of {name} in {} differs", copies.display()),
            ),
        }
    }
    for name in seal_names(copies).iter().filter(|name| !local_names.contains(name)) {
        report.at_seal(
            Level::Fail,
            "seal_removed",
            name,
            format!("{name} exists in {} but not in the session", copies.display()),
        );
    }
}

/// Check 8: each `model_request` hash rebuilds from the log when the context builder version matches.
fn check_requests(entries: &[(usize, Entry)], rebuilder: Option<&dyn RequestRebuilder>, report: &mut Report) {
    let parsed: Vec<&Entry> = entries.iter().map(|(_, entry)| entry).collect();
    let mut branches = Branches::new(&parsed);
    for (position, (index, entry)) in entries.iter().enumerate() {
        if entry.ty != EntryType::ModelRequest {
            continue;
        }
        let number = index + 1;
        let builder = entry.data["builder"].as_u64();
        let rebuilt = match rebuilder {
            None => Err("no context builder is available".to_string()),
            Some(rebuilder) if builder != Some(u64::from(rebuilder.builder_version())) => Err(format!(
                "it was built by context builder {}, this is {}",
                builder.map_or("unknown".to_string(), |b| b.to_string()),
                rebuilder.builder_version()
            )),
            Some(rebuilder) => match branches.before(position).and_then(|branch| rebuilder.rebuild(branch, entry)) {
                Some(hash) => Ok(hash),
                // A request this build wrote the builder for should rebuild: say so where it is read.
                None => {
                    report.at_line(
                        Level::Warn,
                        "request_unrebuilt",
                        *index,
                        format!(
                            "the request of line {number} is of this context builder, but cannot be rebuilt from the \
                             log"
                        ),
                    );
                    continue;
                }
            },
        };
        match rebuilt {
            Ok(hash) if entry.data["body_sha256"].as_str() == Some(merkle::to_hex(&hash).as_str()) => {}
            Ok(_) => report.at_line(
                Level::Fail,
                "request_mismatch",
                *index,
                format!("the request of line {number} does not rebuild from the log"),
            ),
            Err(why) => report.at_line(
                Level::Note,
                "request_unchecked",
                *index,
                format!("the request of line {number} was not checked: {why}"),
            ),
        }
    }
}

/// The branch of one request after another. A log is mostly one line of entries, so the branch of a request is
/// the branch of the request before it and a few entries more; walking each from its leaf to the root would
/// make the check quadratic in the length of the log.
struct Branches<'a> {
    log: &'a [&'a Entry],
    /// Where the parent of each entry is; `None` when an id occurs twice, since which entry an id names then
    /// depends on the request, and each branch is walked by itself.
    up: Option<Vec<Link>>,
    /// The newest branch, root first, and the position of each of its entries.
    path: Vec<&'a Entry>,
    positions: Vec<usize>,
}

#[derive(Clone, Copy)]
enum Link {
    Root,
    At(usize),
    /// The parent is not an earlier entry.
    Broken,
}

impl<'a> Branches<'a> {
    fn new(log: &'a [&'a Entry]) -> Branches<'a> {
        let mut at: HashMap<&str, usize> = HashMap::with_capacity(log.len());
        let mut unique = true;
        let mut up = Vec::with_capacity(log.len());
        for (position, entry) in log.iter().enumerate() {
            up.push(match entry.parent.as_deref() {
                None => Link::Root,
                Some(parent) => at.get(parent).map_or(Link::Broken, |&parent| Link::At(parent)),
            });
            unique &= at.insert(entry.id.as_str(), position).is_none();
        }
        // An id that is used again later can also be the parent that an entry before its second use names.
        Branches { log, up: unique.then_some(up), path: Vec::new(), positions: Vec::new() }
    }

    /// The entries from the first one to the parent of the entry at `index`, root first; `None` when a parent on
    /// the way is missing or does not come before its child.
    fn before(&mut self, index: usize) -> Option<&[&'a Entry]> {
        let Some(up) = &self.up else {
            self.path = walk(&self.log[..index], self.log[index].parent.as_deref())?;
            return Some(&self.path);
        };
        // Up from the request until an entry of the newest branch: the two share everything above it.
        let mut fresh = Vec::new();
        let mut link = up[index];
        let shared = loop {
            match link {
                Link::Broken => return None,
                Link::Root => break 0,
                Link::At(position) => match self.positions.binary_search(&position) {
                    Ok(depth) => break depth + 1,
                    Err(_) => {
                        fresh.push(position);
                        link = up[position];
                    }
                },
            }
        };
        self.positions.truncate(shared);
        self.path.truncate(shared);
        for position in fresh.into_iter().rev() {
            self.positions.push(position);
            self.path.push(self.log[position]);
        }
        Some(&self.path)
    }
}

/// The entries from the root to `leaf`, root first, following `parent` within `entries`; `None` when a parent is
/// missing or does not come before its child.
fn walk<'a>(entries: &[&'a Entry], leaf: Option<&str>) -> Option<Vec<&'a Entry>> {
    let positions: HashMap<&str, usize> =
        entries.iter().enumerate().map(|(position, entry)| (entry.id.as_str(), position)).collect();
    let mut path = Vec::new();
    let mut before = entries.len();
    let mut next = leaf;
    while let Some(id) = next {
        let position = *positions.get(id).filter(|&&position| position < before)?;
        path.push(entries[position]);
        before = position;
        next = entries[position].parent.as_deref();
    }
    path.reverse();
    Some(path)
}

/// Check 9, for an export folder: `MANIFEST.sha256` lists exactly the folder's files with their SHA-256, and is signed.
/// A missing signature fails when a seal of the export is a signed export seal: the key that signed it signed the
/// manifest a moment later, so the signature was removed. Only that seal shows it: the manifest and `keys/` can be
/// rewritten along with the signature, but a signed seal cannot be made, and one removed is missed by its copy.
fn check_manifest(target: &Path, seals: &[SealRead], gpg: Option<&Gpg>, report: &mut Report) {
    let manifest = match std::fs::read(target.join(MANIFEST)) {
        Ok(bytes) => {
            check_listing(target, &bytes, report);
            bytes
        }
        Err(error) => {
            report.add(Level::Fail, "manifest_mismatch", format!("{MANIFEST} cannot be read: {error}"));
            Vec::new()
        }
    };

    let signature = match std::fs::read_to_string(target.join(MANIFEST_SIGNATURE)) {
        Ok(signature) => signature,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match seals.iter().filter_map(|seal| seal.as_ref().ok()).find(|seal| is_signed_export_seal(seal)) {
                Some(seal) => report.add(
                    Level::Fail,
                    "manifest_signature_missing",
                    format!(
                        "{MANIFEST} is not signed, but the export seal {} is: the signature was removed, or the \
                         session was exported again without the key",
                        seal.name
                    ),
                ),
                None => report.add(Level::Warn, "manifest_unsigned", format!("{MANIFEST} is not signed")),
            };
            return;
        }
        Err(error) => {
            report.add(Level::Fail, "manifest_signature", format!("{MANIFEST_SIGNATURE} cannot be read: {error}"));
            return;
        }
    };
    let Some(gpg) = gpg else {
        if !report.findings.iter().any(|finding| finding.code == "gpg_missing") {
            report.add(
                Level::Fail,
                "gpg_missing",
                "the manifest is signed, but gpg is not installed to check it".into(),
            );
        }
        return;
    };
    let check = gpg.verify_detached(&signature, &manifest);
    if !check.valid {
        if check.status == "no public key" {
            let key = check.key_id.as_deref().unwrap_or("unknown");
            report.add(
                Level::Fail,
                "key_unknown",
                format!("{MANIFEST} is signed by key {key}, which is not in the keyring"),
            );
        } else {
            report.add(
                Level::Fail,
                "manifest_signature",
                format!("the signature of {MANIFEST} is invalid: {}", check.status),
            );
        }
        return;
    }
    let fingerprint = check.fingerprint.clone().unwrap_or_default();
    if !is_trusted(&check) {
        let trust = check.trust.as_deref().unwrap_or("no trust");
        report.add(
            Level::Fail,
            "key_untrusted",
            format!("{MANIFEST} is signed by key {fingerprint}, which is not trusted ({trust})"),
        );
    }
    if check.key_expired {
        report.add(Level::Warn, "key_expired", format!("the key {fingerprint} that signed {MANIFEST} has expired"));
    }
    if !report.signers.contains(&fingerprint) {
        let user = check.username.as_deref().unwrap_or("no user id");
        report.add(Level::Note, "signer", format!("{fingerprint} {user}"));
        report.signers.push(fingerprint);
    }
}

pub(crate) fn is_signed_export_seal(seal: &SealFile) -> bool {
    seal.signed && seal.reason == SealReason::Export.as_str()
}

/// Every line of the manifest is `<sha256>  <path>` of a file that has that SHA-256, and every file has a line.
fn check_listing(target: &Path, manifest: &[u8], report: &mut Report) {
    let mut mismatch = |message: String| {
        report.add(Level::Fail, "manifest_mismatch", message);
    };
    let Ok(text) = std::str::from_utf8(manifest) else {
        return mismatch(format!("{MANIFEST} is not UTF-8 text"));
    };
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut listed: BTreeMap<&str, &str> = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let well_formed = bytes.len() > 66
            && bytes[..64].iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && &bytes[64..66] == b"  ";
        if !well_formed {
            mismatch(format!("line {} of {MANIFEST} is not \"<sha256>  <path>\"", index + 1));
            continue;
        }
        // the first 66 bytes are ASCII, so these are character boundaries
        let (digest, path) = (&line[..64], &line[66..]);
        if listed.insert(path, digest).is_some() {
            mismatch(format!("{path} is listed twice in {MANIFEST}"));
        }
    }
    let files: BTreeMap<String, std::path::PathBuf> = match export_files(target) {
        Ok(files) => files.into_iter().collect(),
        Err(error) => return mismatch(format!("the export folder cannot be listed: {error}")),
    };
    for (path, digest) in &listed {
        match files.get(*path).map(|file| file_digest(file)) {
            None => mismatch(format!("{path} is listed in {MANIFEST} but missing")),
            Some(Err(error)) => mismatch(format!("{path} cannot be read: {error}")),
            Some(Ok((_, found))) if found != *digest => mismatch(format!("{path} has changed since the export")),
            Some(Ok(_)) => {}
        }
    }
    for path in files.keys().filter(|path| !listed.contains_key(path.as_str())) {
        mismatch(format!("{path} is not listed in {MANIFEST}"));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A log of `len` entries with the ids `0`, `1` …; `parent(i)` names the parent of entry `i`.
    fn log(len: usize, parent: impl Fn(usize) -> Option<String>) -> Vec<Entry> {
        (0..len)
            .map(|at| Entry {
                v: FORMAT,
                seq: at as u64,
                id: at.to_string(),
                parent: parent(at),
                t: "2026-11-12T10:40:00.000Z".into(),
                mono_ms: 0,
                ty: EntryType::Message,
                data: serde_json::Value::Null,
            })
            .collect()
    }

    fn ids(branch: Option<&[&Entry]>) -> Option<Vec<String>> {
        branch.map(|branch| branch.iter().map(|entry| format!("{}@{}", entry.id, entry.seq)).collect())
    }

    /// The branch before every entry, taken in order as `verify` does, is the one a walk from that entry finds.
    fn assert_branches_as_walked(entries: &[Entry]) {
        let log: Vec<&Entry> = entries.iter().collect();
        let mut branches = Branches::new(&log);
        for index in 0..log.len() {
            let walked = walk(&log[..index], log[index].parent.as_deref());
            assert_eq!(ids(branches.before(index)), ids(walked.as_deref()), "before entry {index}");
        }
    }

    /// A parent for each entry that jumps between a few lines of entries; some are missing or come later.
    fn scattered(at: usize) -> Option<String> {
        let roll = at.wrapping_mul(2_654_435_761) >> 7;
        match roll % 23 {
            _ if at == 0 => None,
            0 => None,
            1 => Some((at + 3).to_string()),
            2 => Some("nowhere".to_string()),
            3..=8 => Some((roll % at).to_string()),
            _ => Some((at - 1).to_string()),
        }
    }

    #[test]
    fn the_branch_of_each_request_in_turn_is_the_one_a_walk_from_it_finds() {
        assert_branches_as_walked(&log(400, |at| at.checked_sub(1).map(|parent| parent.to_string())));
        assert_branches_as_walked(&log(400, scattered));
    }

    #[test]
    fn a_log_with_an_id_used_twice_gives_the_branches_a_walk_finds() {
        let mut entries = log(60, scattered);
        entries[40].id = "7".into();
        entries[55].id = "41".into();
        assert_branches_as_walked(&entries);
    }
}
