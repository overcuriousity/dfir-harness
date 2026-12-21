use crate::canonical::{compact_utc, utc_now};
use crate::entry::{Entry, EntryType, TreeHead};
use crate::merkle::{self, MerkleAccumulator};
use crate::paths::workdir_key;
use crate::seal::{self, SealOutcome, SealReason, Signing};
use crate::{FORMAT, Hash, Result, SessionError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOG: &str = "log.jsonl";

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SessionError + '_ {
    move |source| SessionError::Io { path: path.to_path_buf(), source }
}

#[derive(Debug)]
pub struct Session {
    id: String,
    dir: PathBuf,
    file: File,
    entries: Vec<Entry>,
    index: HashMap<String, usize>,
    accumulator: MerkleAccumulator,
    leaf: Option<String>,
    started: Instant,
    /// Length of log.jsonl up to the last entry known to be fully written.
    len: u64,
    poisoned: bool,
}

impl Session {
    pub fn create(sessions_root: &Path, workdir: &Path, data: Value) -> Result<Session> {
        let id = uuid::Uuid::new_v4().to_string();
        let name = format!("{}_{id}", compact_utc(&utc_now()));
        let parent = sessions_root.join(workdir_key(workdir));
        let dir = parent.join(name);
        std::fs::create_dir_all(&parent).map_err(io(&parent))?;
        make_private_dir(&dir)?;
        for sub in ["blobs", "seals"] {
            let path = dir.join(sub);
            std::fs::create_dir(&path).map_err(io(&path))?;
        }
        let log_path = dir.join(LOG);
        let file =
            OpenOptions::new().read(true).append(true).create_new(true).open(&log_path).map_err(io(&log_path))?;
        lock(&file, &dir)?;
        File::open(&dir).and_then(|handle| handle.sync_all()).map_err(io(&dir))?;
        let mut session = Session::new(id, dir, file, Vec::new(), 0);
        let data = naming(data, &session.id);
        session.append(EntryType::Session, data)?;
        Ok(session)
    }

    pub fn attach(session_dir: &Path, data: Value) -> Result<Session> {
        // before anything is moved or truncated: a renamed folder would have its seals written under a wrong id
        let id = writable_session_id(session_dir)?;
        let log_path = session_dir.join(LOG);
        let file = OpenOptions::new().read(true).append(true).open(&log_path).map_err(io(&log_path))?;
        lock(&file, session_dir)?;
        let mut bytes = Vec::new();
        (&file).read_to_end(&mut bytes).map_err(io(&log_path))?;
        let (lines, fragment) = split_log(&bytes);
        let complete = bytes.len() - fragment.len();
        let stored = parse_lines(&lines, &log_path)?;
        let fragment_info = if fragment.is_empty() {
            None
        } else {
            let sha = hex::encode(Sha256::digest(fragment));
            let dir = session_dir.join("fragments");
            std::fs::create_dir_all(&dir).map_err(io(&dir))?;
            let target = dir.join(&sha);
            std::fs::write(&target, fragment).map_err(io(&target))?;
            File::open(&target).and_then(|f| f.sync_all()).map_err(io(&target))?;
            // the fragment is the only copy of those bytes once the log is truncated
            File::open(&dir).and_then(|f| f.sync_all()).map_err(io(&dir))?;
            File::open(session_dir).and_then(|f| f.sync_all()).map_err(io(session_dir))?;
            file.set_len(complete as u64).map_err(io(&log_path))?;
            file.sync_all().map_err(io(&log_path))?;
            Some((fragment.len(), sha))
        };
        let mut session = Session::new(id, session_dir.to_path_buf(), file, stored, complete as u64);
        // `resume` starts the new attachment's clock, so `recovered`, timed by that clock, must come after it
        let data = naming(data, &session.id);
        session.append(EntryType::Resume, data)?;
        if let Some((size, sha256)) = fragment_info {
            session.append(EntryType::Recovered, json!({"size": size, "sha256": sha256}))?;
        }
        Ok(session)
    }

    fn new(id: String, dir: PathBuf, file: File, stored: Vec<(Entry, Hash)>, stored_len: u64) -> Session {
        let mut accumulator = MerkleAccumulator::new();
        let mut index = HashMap::new();
        for (position, (entry, leaf)) in stored.iter().enumerate() {
            accumulator.add(*leaf);
            index.insert(entry.id.clone(), position);
        }
        let entries: Vec<Entry> = stored.into_iter().map(|(entry, _)| entry).collect();
        let len = stored_len;
        let leaf = entries.last().map(|entry| entry.id.clone());
        Session { id, dir, file, entries, index, accumulator, leaf, started: Instant::now(), len, poisoned: false }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn leaf(&self) -> Option<&str> {
        self.leaf.as_deref()
    }

    pub fn set_leaf(&mut self, id: &str) -> Result<()> {
        if !self.index.contains_key(id) {
            return Err(SessionError::NotFound(id.to_string()));
        }
        self.leaf = Some(id.to_string());
        Ok(())
    }

    pub fn append(&mut self, ty: EntryType, data: Value) -> Result<Entry> {
        if self.poisoned {
            return Err(SessionError::Refused(
                "An earlier write to this session failed, so it accepts no more entries; reopen the session.".into(),
            ));
        }
        let mut id = new_id();
        while self.index.contains_key(&id) {
            id = new_id();
        }
        let entry = Entry {
            v: FORMAT,
            seq: self.entries.len() as u64,
            id,
            parent: self.leaf.clone(),
            t: utc_now(),
            mono_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            ty,
            data,
        };
        let line = entry.to_line();
        let mut record = line.clone().into_bytes();
        record.push(b'\n');
        let path = self.dir.join(LOG);
        if let Err(source) = self.file.write_all(&record).and_then(|()| self.file.sync_data()) {
            // a partial line mid-file would make the session unattachable: cut back to the last good entry
            self.poisoned = true;
            let _ = self.file.set_len(self.len).and_then(|()| self.file.sync_data());
            return Err(SessionError::Io { path, source });
        }
        self.len += record.len() as u64;
        self.accumulator.add(merkle::leaf_hash(line.as_bytes()));
        self.index.insert(entry.id.clone(), self.entries.len());
        self.leaf = Some(entry.id.clone());
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// The path from the first entry to the current leaf.
    pub fn branch(&self) -> Vec<&Entry> {
        let mut path = Vec::new();
        let mut next = self.leaf.as_deref();
        while let Some(entry) = next.and_then(|id| self.index.get(id)).map(|&at| &self.entries[at]) {
            path.push(entry);
            next = entry.parent.as_deref();
        }
        path.reverse();
        path
    }

    pub fn head(&self) -> TreeHead {
        TreeHead { size: self.accumulator.size as u64, root: self.accumulator.root() }
    }

    /// Seals the session as it is now; appends nothing.
    pub fn seal(&self, reason: SealReason, signing: &Signing) -> Result<Option<SealOutcome>> {
        let head = self.head();
        seal::write_seal(&self.dir, head.size, &head.root, reason, signing)
    }

    /// Appends `close`, then seals over it when `signing` is given.
    pub fn close(mut self, signing: Option<&Signing>) -> Result<Option<SealOutcome>> {
        self.append(EntryType::Close, json!({}))?;
        match signing {
            Some(signing) => self.seal(SealReason::Close, signing),
            None => Ok(None),
        }
    }
}

/// `data` of a `session` or `resume` entry with the session id in it (I3), so that a log moved into another
/// session's folder does not pass as that session's.
fn naming(mut data: Value, id: &str) -> Value {
    if let Some(object) = data.as_object_mut() {
        object.insert("session_id".into(), Value::String(id.to_string()));
    }
    data
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// How long a lock held elsewhere is waited for before the session counts as open in another process (D8).
const LOCK_WAIT: Duration = Duration::from_secs(1);
const LOCK_RETRY: Duration = Duration::from_millis(10);

/// D8. A held lock can be transient: the lock belongs to the log's open file description, and a process that
/// spawns children shares that description with each child from the fork until its exec closes it. A session
/// dropped a moment ago may therefore still read as locked, so the lock is retried for `LOCK_WAIT` first.
fn lock(file: &File, dir: &Path) -> Result<()> {
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(LOCK_RETRY),
            Err(TryLockError::WouldBlock) => return Err(SessionError::Locked(dir.to_path_buf())),
            Err(TryLockError::Error(source)) => return Err(SessionError::Io { path: dir.join(LOG), source }),
        }
    }
}

/// Takes the lock a `Session` holds on its log, for as long as the returned file is kept.
pub(crate) fn hold_lock(session_dir: &Path) -> Result<File> {
    let path = session_dir.join(LOG);
    let file = File::open(&path).map_err(io(&path))?;
    lock(&file, session_dir)?;
    Ok(file)
}

fn make_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(io(dir))
}

/// The complete lines of a log and the fragment after them. A line is what lies between two `\n`, byte for byte
/// (a `\r` or nothing at all included); the bytes after the last `\n` are no line. Writer, sealer and verifier all
/// count and hash the lines this gives.
pub(crate) fn split_log(bytes: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    // split always yields a last piece: empty when the log ends with "\n", else the fragment
    let fragment = lines.pop().unwrap_or_default();
    (lines, fragment)
}

fn parse_lines(lines: &[&[u8]], path: &Path) -> Result<Vec<(Entry, Hash)>> {
    lines
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let number = index + 1;
            let text = std::str::from_utf8(raw)
                .map_err(|_| SessionError::Malformed(format!("{} line {number} is not UTF-8", path.display())))?;
            let entry = Entry::from_line(text).map_err(|error| {
                let why = match error {
                    SessionError::Malformed(why) => why,
                    other => other.to_string(),
                };
                SessionError::Malformed(format!("{} line {number}: {why}", path.display()))
            })?;
            Ok((entry, merkle::leaf_hash(raw)))
        })
        .collect()
}

/// Reads a session's entries without locking or writing; an unterminated last line is ignored.
pub fn read_entries(session_dir: &Path) -> Result<Vec<Entry>> {
    let path = session_dir.join(LOG);
    let bytes = std::fs::read(&path).map_err(io(&path))?;
    let (lines, _) = split_log(&bytes);
    Ok(parse_lines(&lines, &path)?.into_iter().map(|(entry, _)| entry).collect())
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub id: String,
    pub dir: PathBuf,
    pub created_utc: String,
    pub workdir: String,
    pub entries: u64,
    pub first_prompt: Option<String>,
    /// Why the log cannot be read, for a session that cannot be resumed; `created_utc` then comes from the
    /// directory name, and `entries` is 0.
    pub unreadable: Option<String>,
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = read.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect();
    found.sort();
    found
}

fn session_dirs(sessions_root: &Path, workdir: Option<&Path>) -> Vec<PathBuf> {
    let keys = match workdir {
        Some(workdir) => vec![sessions_root.join(workdir_key(workdir))],
        None => subdirs(sessions_root),
    };
    keys.iter().flat_map(|key| subdirs(key)).filter(|dir| dir.join(LOG).is_file()).collect()
}

/// The session id of a directory named `<compact utc>_<uuid>`, as `create` names it: the part after the first `_`,
/// when the part before it is a compact UTC time and the part after it a UUID. `None` for any other name.
pub(crate) fn session_id(dir: &Path) -> Option<String> {
    let (time, id) = dir.file_name()?.to_str()?.split_once('_')?;
    (is_compact_utc(time) && uuid::Uuid::parse_str(id).is_ok()).then(|| id.to_string())
}

/// `20261112T104000417Z`: what `compact_utc` makes of `utc_now`.
fn is_compact_utc(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 19
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            8 => *byte == b'T',
            18 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

/// An export folder: `session/` holds the log, the folder itself holds none.
pub(crate) fn is_export_folder(dir: &Path) -> bool {
    !dir.join(LOG).is_file() && dir.join("session").join(LOG).is_file()
}

/// The id of a session directory that may be written to (attached, sealed, exported); refuses an export folder and
/// a directory whose name does not carry the id.
pub(crate) fn writable_session_id(dir: &Path) -> Result<String> {
    if is_export_folder(dir) {
        return Err(SessionError::Refused(format!(
            "{} is an export folder; seal or export the original session.",
            dir.display()
        )));
    }
    session_id(dir).ok_or_else(|| {
        SessionError::Refused(format!("{} is not named `<utc>_<uuid>`; restore its name.", dir.display()))
    })
}

/// The entries of a session's log for its listing, or why they cannot be read, naming the log by its file name.
fn listed_entries(session_dir: &Path) -> std::result::Result<Vec<Entry>, String> {
    let bytes = std::fs::read(session_dir.join(LOG)).map_err(|error| format!("{LOG} cannot be read: {error}"))?;
    let (lines, _) = split_log(&bytes);
    match parse_lines(&lines, Path::new(LOG)) {
        Ok(parsed) => Ok(parsed.into_iter().map(|(entry, _)| entry).collect()),
        Err(SessionError::Malformed(why)) => Err(why),
        Err(other) => Err(other.to_string()),
    }
}

/// `2026-11-12T10:40:00.417Z` from `20261112T104000417Z`, the form `is_compact_utc` accepts.
fn utc_of_compact(compact: &str) -> String {
    let part = |range: std::ops::Range<usize>| compact.get(range).unwrap_or_default();
    format!(
        "{}-{}-{}T{}:{}:{}.{}Z",
        part(0..4),
        part(4..6),
        part(6..8),
        part(9..11),
        part(11..13),
        part(13..15),
        part(15..18)
    )
}

/// The sessions of `workdir`, or of every directory, newest first. A session whose log cannot be read or does not
/// parse is listed with the reason in `unreadable`, so that one broken session neither hides the others nor
/// disappears; `verify` says what is wrong with it.
pub fn list_sessions(sessions_root: &Path, workdir: Option<&Path>) -> Result<Vec<SessionInfo>> {
    let mut sessions = Vec::new();
    for dir in session_dirs(sessions_root, workdir) {
        let Some(id) = session_id(&dir) else { continue };
        let workdir =
            dir.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let entries = match listed_entries(&dir) {
            Ok(entries) => entries,
            Err(why) => {
                let made = dir.file_name().and_then(|name| name.to_str()).and_then(|name| name.split_once('_'));
                sessions.push(SessionInfo {
                    id,
                    created_utc: made.map(|(time, _)| utc_of_compact(time)).unwrap_or_default(),
                    workdir,
                    entries: 0,
                    first_prompt: None,
                    unreadable: Some(why),
                    dir,
                });
                continue;
            }
        };
        let first_prompt = entries
            .iter()
            .filter(|entry| entry.ty == EntryType::Message && entry.data["role"] == "user")
            .find_map(|entry| entry.data["content"][0]["text"].as_str().map(str::to_string));
        sessions.push(SessionInfo {
            id,
            created_utc: entries.first().map(|entry| entry.t.clone()).unwrap_or_default(),
            workdir,
            entries: entries.len() as u64,
            first_prompt,
            unreadable: None,
            dir,
        });
    }
    sessions.sort_by(|a, b| b.created_utc.cmp(&a.created_utc).then_with(|| b.dir.cmp(&a.dir)));
    Ok(sessions)
}

/// A session directory or export folder given as a path, returned as given, else a unique id prefix under
/// `sessions_root`. An export folder is not narrowed to its `session/`: `verify` checks its manifest too.
pub fn resolve_session(sessions_root: &Path, arg: &str) -> Result<PathBuf> {
    let as_path = Path::new(arg);
    if as_path.join(LOG).is_file() || is_export_folder(as_path) {
        return Ok(as_path.to_path_buf());
    }
    let matches: Vec<PathBuf> = if arg.is_empty() {
        Vec::new()
    } else {
        session_dirs(sessions_root, None)
            .into_iter()
            .filter(|dir| session_id(dir).is_some_and(|id| id.starts_with(arg)))
            .collect()
    };
    match matches.as_slice() {
        [] => Err(SessionError::NotFound(arg.to_string())),
        [one] => Ok(one.clone()),
        many => {
            let ids: Vec<String> = many.iter().filter_map(|dir| session_id(dir)).collect();
            Err(SessionError::Ambiguous(format!("{arg} ({})", ids.join(", "))))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_write_poisons_the_session_and_leaves_the_log_parseable() {
        let root = tempfile::TempDir::new().unwrap();
        let work = tempfile::TempDir::new().unwrap();
        let mut session = Session::create(root.path(), work.path(), json!({})).unwrap();
        session.append(EntryType::Label, json!({"n": 1})).unwrap();
        let log = session.dir.join(LOG);
        let before = std::fs::read(&log).unwrap();
        // a read-only handle makes the real write_all fail with EBADF
        session.file = File::open(&log).unwrap();

        let error = session.append(EntryType::Label, json!({"n": 2})).unwrap_err();
        assert!(matches!(error, SessionError::Io { .. }), "{error}");
        let again = session.append(EntryType::Label, json!({"n": 3})).unwrap_err();
        assert!(matches!(again, SessionError::Refused(_)), "{again}");
        assert_eq!(std::fs::read(&log).unwrap(), before);
        assert_eq!(session.entries().len(), 2);
        assert_eq!(read_entries(&session.dir).unwrap().len(), 2);
        assert_eq!(session.head().size, 2);
    }
}
