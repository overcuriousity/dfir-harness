use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use toml_edit::{Array, DocumentMut, Item, Table, Value};

use crate::error::{AgentError, Result};
use crate::policy::{RuleSet, Rules};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Directory,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    Program(String),
    Host(String),
}

/// The permissions file of the user. Cheap to clone; every clone reads and writes the same file.
#[derive(Debug, Clone)]
pub struct AllowFile {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    path: PathBuf,
    workdir: PathBuf,
}

impl AllowFile {
    /// A workdir that cannot be made canonical keeps its given form.
    pub fn open(path: &Path, workdir: &Path) -> AllowFile {
        let workdir = fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
        AllowFile { inner: Arc::new(Inner { path: path.to_path_buf(), workdir }) }
    }

    pub fn load(&self) -> Result<Rules> {
        let Some(text) = self.read()? else { return Ok(Rules::default()) };
        let doc = self.parse(&text)?;
        let path = &self.inner.path;
        let always = match doc.get("always") {
            Some(item) => read_set(path, "always", item)?,
            None => RuleSet::default(),
        };
        let dir = match (self.inner.workdir.to_str(), doc.get("dir")) {
            (Some(key), Some(dirs)) => match dirs.as_table_like().and_then(|table| table.get(key)) {
                Some(item) => read_set(path, &format!("dir.\"{key}\""), item)?,
                None => RuleSet::default(),
            },
            _ => RuleSet::default(),
        };
        Ok(Rules { always, dir })
    }

    /// Does nothing when the rule is already present. Two processes may call this at once.
    pub fn add(&self, scope: Scope, rule: Rule) -> Result<()> {
        let path = &self.inner.path;
        let io = |source| AllowError::io(path, source);
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::DirBuilder::new().recursive(true).mode(0o700).create(parent).map_err(io)?;

        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let lock =
            OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(lock_name).map_err(io)?;
        lock.lock().map_err(io)?; // released when `lock` drops

        let text = self.read()?.unwrap_or_default();
        let mut doc = self.parse(&text)?;
        let (key, value) = match &rule {
            Rule::Program(name) => ("programs", name),
            Rule::Host(host) => ("hosts", host),
        };
        let table = self.scope_table(&mut doc, scope)?;
        if !table.contains_key(key) {
            table.insert(key, Item::Value(Value::Array(Array::new())));
        }
        let wrong_type = || AgentError::AllowType { path: path.clone(), key: key.to_string() };
        let array = table.get_mut(key).and_then(Item::as_array_mut).ok_or_else(wrong_type)?;
        if array.iter().any(|v| v.as_str() == Some(value)) {
            return Ok(());
        }
        array.push(value.as_str());
        self.replace(parent, &doc.to_string())
    }

    fn scope_table<'d>(&self, doc: &'d mut DocumentMut, scope: Scope) -> Result<&'d mut Table> {
        let path = &self.inner.path;
        let wrong = |key: &str| AgentError::AllowType { path: path.clone(), key: key.to_string() };
        let table_in = |parent: &'d mut Table, key: &str| -> Result<&'d mut Table> {
            if !parent.contains_key(key) {
                let mut table = Table::new();
                table.set_implicit(true);
                parent.insert(key, Item::Table(table));
            }
            parent.get_mut(key).and_then(Item::as_table_mut).ok_or_else(|| wrong(key))
        };
        match scope {
            Scope::Always => {
                let always = table_in(doc.as_table_mut(), "always")?;
                always.set_implicit(false);
                Ok(always)
            }
            Scope::Directory => {
                let key = self
                    .inner
                    .workdir
                    .to_str()
                    .ok_or_else(|| AgentError::AllowWorkdir { path: self.inner.workdir.clone() })?;
                let dirs = table_in(doc.as_table_mut(), "dir")?;
                let dir = table_in(dirs, key)?;
                dir.set_implicit(false);
                Ok(dir)
            }
        }
    }

    fn read(&self) -> Result<Option<String>> {
        match fs::read_to_string(&self.inner.path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AllowError::io(&self.inner.path, e)),
        }
    }

    fn parse(&self, text: &str) -> Result<DocumentMut> {
        text.parse::<DocumentMut>().map_err(|e| {
            let offset = e.span().map_or(0, |span| span.start).min(text.len());
            let line = text.as_bytes()[..offset].iter().filter(|&&b| b == b'\n').count() + 1;
            AgentError::AllowSyntax { path: self.inner.path.clone(), line, detail: e.message().to_string() }
        })
    }

    /// Temporary file in the same directory, fsync, rename, then fsync of the directory.
    fn replace(&self, parent: &Path, text: &str) -> Result<()> {
        let path = &self.inner.path;
        let mut tmp_name = path.file_name().unwrap_or_default().to_owned();
        tmp_name.push(format!(".{}.tmp", std::process::id()));
        let tmp = parent.join(tmp_name);
        let write = || -> std::io::Result<()> {
            let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            File::open(parent)?.sync_all()
        };
        write().map_err(|source| {
            let _ = fs::remove_file(&tmp);
            AllowError::io(path, source)
        })
    }
}

struct AllowError;

impl AllowError {
    fn io(path: &Path, source: std::io::Error) -> AgentError {
        AgentError::AllowIo { path: path.to_path_buf(), source }
    }
}

fn read_set(path: &Path, table_key: &str, item: &Item) -> Result<RuleSet> {
    let table = item
        .as_table_like()
        .ok_or_else(|| AgentError::AllowType { path: path.to_path_buf(), key: table_key.to_string() })?;
    let list = |name: &str| -> Result<Vec<String>> {
        let Some(item) = table.get(name) else { return Ok(Vec::new()) };
        let wrong = || AgentError::AllowType { path: path.to_path_buf(), key: format!("{table_key}.{name}") };
        let array = item.as_array().ok_or_else(wrong)?;
        array.iter().map(|v| v.as_str().map(str::to_string).ok_or_else(wrong)).collect()
    };
    Ok(RuleSet { programs: list("programs")?, hosts: list("hosts")? })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const SPEC_EXAMPLE: &str = "[always]\nprograms = [\"yara\", \"vol\"]\nhosts = [\"gitlab.lab.internal\"]\n\n[dir.\"/home/alice/inv-42\"]\nprograms = [\"dotnet\"]\nhosts = []\n";

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_missing_file_means_no_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let file = AllowFile::open(&tmp.path().join("allow.toml"), tmp.path());
        assert_eq!(file.load().unwrap(), Rules::default());
    }

    #[test]
    fn the_example_of_the_spec_loads_for_its_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        fs::write(&path, SPEC_EXAMPLE).unwrap();
        let rules = AllowFile::open(&path, Path::new("/home/alice/inv-42")).load().unwrap();
        assert_eq!(rules.always.programs, strings(&["yara", "vol"]));
        assert_eq!(rules.always.hosts, strings(&["gitlab.lab.internal"]));
        assert_eq!(rules.dir.programs, strings(&["dotnet"]));
        assert!(rules.dir.hosts.is_empty());
    }

    #[test]
    fn a_subdirectory_does_not_inherit_the_rules_of_its_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        fs::write(&path, SPEC_EXAMPLE).unwrap();
        let rules = AllowFile::open(&path, Path::new("/home/alice/inv-42/sub")).load().unwrap();
        assert_eq!(rules.dir, RuleSet::default());
        assert_eq!(rules.always.programs, strings(&["yara", "vol"]));
    }

    #[test]
    fn the_directory_is_compared_in_canonical_form() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("inv-42");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("link");
        symlink(&real, &link).unwrap();
        let canonical = fs::canonicalize(&real).unwrap();
        let path = tmp.path().join("allow.toml");
        fs::write(&path, format!("[dir.\"{}\"]\nprograms = [\"dotnet\"]\n", canonical.display())).unwrap();
        let rules = AllowFile::open(&path, &link).load().unwrap();
        assert_eq!(rules.dir.programs, strings(&["dotnet"]));
    }

    #[test]
    fn adding_a_rule_keeps_comments_and_order() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        fs::write(&path, "# my tools\n[always]\nprograms = [\"yara\"] # scanner\nhosts = []\n").unwrap();
        AllowFile::open(&path, tmp.path()).add(Scope::Always, Rule::Program("vol".into())).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# my tools\n[always]\nprograms = [\"yara\", \"vol\"] # scanner\nhosts = []\n"
        );
    }

    #[test]
    fn adding_a_directory_rule_creates_its_table() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        let file = AllowFile::open(&path, tmp.path());
        file.add(Scope::Directory, Rule::Program("dotnet".into())).unwrap();
        let key = fs::canonicalize(tmp.path()).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("[dir.\"{}\"]\nprograms = [\"dotnet\"]\n", key.display())
        );
        assert_eq!(file.load().unwrap().dir.programs, strings(&["dotnet"]));
    }

    #[test]
    fn adding_a_rule_twice_stores_it_once() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nested").join("allow.toml");
        let file = AllowFile::open(&path, tmp.path());
        file.add(Scope::Always, Rule::Host(".lab.internal".into())).unwrap();
        let once = fs::read_to_string(&path).unwrap();
        file.add(Scope::Always, Rule::Host(".lab.internal".into())).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), once);
        assert_eq!(file.load().unwrap().always.hosts, strings(&[".lab.internal"]));
        let mode = fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn the_file_is_replaced_in_one_step_with_mode_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        fs::write(&path, "[always]\nprograms = []\n").unwrap();
        let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).unwrap());
        let before = inode(&path);
        AllowFile::open(&path, tmp.path()).add(Scope::Always, Rule::Program("yara".into())).unwrap();
        assert_ne!(inode(&path), before, "the file was rewritten in place");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let mut names: Vec<_> =
            fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["allow.toml", "allow.toml.lock"]);
    }

    #[test]
    fn appends_made_at_the_same_time_are_all_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        let file = AllowFile::open(&path, tmp.path());
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let file = file.clone();
                std::thread::spawn(move || file.add(Scope::Always, Rule::Program(format!("p{i}"))).unwrap())
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(file.load().unwrap().always.programs.len(), 8);
    }

    #[test]
    fn a_file_that_does_not_parse_is_an_error_naming_the_line_and_is_not_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        let broken = "[always]\nprograms = [\"yara\"\nhosts = \n";
        fs::write(&path, broken).unwrap();
        let file = AllowFile::open(&path, tmp.path());
        let message = file.load().unwrap_err().to_string();
        assert!(message.contains("allow.toml") && message.contains("line "), "{message}");
        assert!(message.ends_with('.') && !message.ends_with(".."), "{message}");
        let message = file.add(Scope::Always, Rule::Program("vol".into())).unwrap_err().to_string();
        assert!(message.contains("line "), "{message}");
        assert_eq!(fs::read_to_string(&path).unwrap(), broken);
    }

    #[test]
    fn a_value_of_the_wrong_type_names_its_key_and_unknown_keys_are_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("allow.toml");
        let file = AllowFile::open(&path, tmp.path());
        fs::write(&path, "[always]\nprograms = \"yara\"\n").unwrap();
        let message = file.load().unwrap_err().to_string();
        assert!(message.contains("always.programs"), "{message}");
        fs::write(&path, "note = 1\n[other]\nx = 2\n[always]\ncolour = \"red\"\nhosts = [\"a\"]\n").unwrap();
        assert_eq!(file.load().unwrap().always.hosts, strings(&["a"]));
    }
}
