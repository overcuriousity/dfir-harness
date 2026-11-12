use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{CliError, Result};

macro_rules! choice {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

choice!(ApiKind { Openai => "openai", Anthropic => "anthropic" });
choice!(SandboxLevel { Auto => "auto", Off => "off" });
choice!(NetworkMode { Off => "off", Public => "public", Ask => "ask" });
choice!(SealWhen { Idle => "idle", Close => "close" });

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSection {
    pub api: ApiKind,
    pub base_url: String,
    pub name: String,
    pub context_window: u64,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u64,
    #[serde(default)]
    pub images: bool,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub api_key_file: String,
    #[serde(default = "default_idle_timeout_s")]
    pub idle_timeout_s: u64,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub sampling: toml::Table,
    /// The key read from `api_key_file` by `load`; never part of the file format.
    #[serde(skip)]
    pub api_key: Option<String>,
}

fn default_max_tokens() -> u64 {
    8192
}

fn default_idle_timeout_s() -> u64 {
    300
}

impl fmt::Debug for ModelSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelSection")
            .field("api", &self.api)
            .field("base_url", &self.base_url)
            .field("name", &self.name)
            .field("context_window", &self.context_window)
            .field("max_tokens", &self.max_tokens)
            .field("images", &self.images)
            .field("file", &self.file)
            .field("api_key_file", &self.api_key_file)
            .field("idle_timeout_s", &self.idle_timeout_s)
            .field("proxy", &self.proxy)
            .field("sampling", &self.sampling)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxSection {
    pub level: SandboxLevel,
    pub memory_mb: u64,
    pub pids: u64,
    pub timeout_s: u64,
    pub max_timeout_s: u64,
    pub tmp_exec: bool,
    pub tools_dir: PathBuf,
    pub system_paths: Vec<PathBuf>,
    pub env: BTreeMap<String, String>,
}

impl Default for SandboxSection {
    fn default() -> Self {
        Self {
            level: SandboxLevel::Auto,
            memory_mb: 4096,
            pids: 256,
            timeout_s: 600,
            max_timeout_s: 3600,
            tmp_exec: false,
            tools_dir: PathBuf::from("~/.local/share/dfir-harness/tools"),
            system_paths: ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"]
                .map(PathBuf::from)
                .into(),
            env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkSection {
    pub mode: NetworkMode,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self { mode: NetworkMode::Public }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogSection {
    pub gpg_key: String,
    pub seal: SealWhen,
    pub seal_dir: String,
    pub hash_inputs: bool,
}

impl Default for LogSection {
    fn default() -> Self {
        Self { gpg_key: String::new(), seal: SealWhen::Idle, seal_dir: String::new(), hash_inputs: false }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub default_model: String,
    pub models: BTreeMap<String, ModelSection>,
    pub sandbox: SandboxSection,
    pub network: NetworkSection,
    pub log: LogSection,
}

const FILE_NAME: &str = "config.toml";
const ENV_PREFIX: &str = "DFIR_HARNESS__";

const TOP_KEYS: &[&str] = &["default_model", "models", "sandbox", "network", "log"];
const MODEL_KEYS: &[&str] = &[
    "api",
    "base_url",
    "name",
    "context_window",
    "max_tokens",
    "images",
    "file",
    "api_key_file",
    "idle_timeout_s",
    "proxy",
    "sampling",
];
const SANDBOX_KEYS: &[&str] =
    &["level", "memory_mb", "pids", "timeout_s", "max_timeout_s", "tmp_exec", "tools_dir", "system_paths", "env"];
const NETWORK_KEYS: &[&str] = &["mode"];
const LOG_KEYS: &[&str] = &["gpg_key", "seal", "seal_dir", "hash_inputs"];

fn bad(msg: impl fmt::Display) -> CliError {
    CliError::Config(format!("{FILE_NAME}: {msg}"))
}

/// Reads `<config_dir>/config.toml` and nothing else on disk besides the files its `*_file` keys name.
pub fn load(config_dir: &Path, env: &BTreeMap<String, String>) -> Result<Config> {
    let path = config_dir.join(FILE_NAME);
    let mut table = match std::fs::read_to_string(&path) {
        Ok(text) => text.parse::<toml::Table>().map_err(|e| bad(format!("{}.", e.message())))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
        Err(source) => return Err(CliError::Io { path, source }),
    };
    for (key, raw) in env {
        if let Some(rest) = key.strip_prefix(ENV_PREFIX) {
            let parts: Vec<String> = rest.split("__").map(str::to_lowercase).collect();
            set_path(&mut table, &parts, parse_value(raw));
        }
    }
    check_keys(&table)?;
    let mut config: Config = table.try_into().map_err(|e: toml::de::Error| bad(format!("{}.", e.message())))?;
    let home = env.get("HOME").map(String::as_str);
    config.sandbox.tools_dir = expand_tilde(&config.sandbox.tools_dir.to_string_lossy(), home).into();
    config.log.seal_dir = expand_tilde(&config.log.seal_dir, home);
    for (name, model) in &mut config.models {
        model.file = expand_tilde(&model.file, home);
        model.api_key_file = expand_tilde(&model.api_key_file, home);
        if !model.api_key_file.is_empty() {
            let text = std::fs::read_to_string(&model.api_key_file).map_err(|e| {
                bad(format!("cannot read api_key_file `{}` of model `{name}`: {}.", model.api_key_file, e.kind()))
            })?;
            model.api_key = Some(text.trim_end_matches(['\n', '\r']).to_string());
        }
    }
    Ok(config)
}

fn parse_value(raw: &str) -> toml::Value {
    match format!("v = {raw}").parse::<toml::Table>() {
        Ok(mut t) => t.remove("v").unwrap_or_else(|| toml::Value::String(raw.into())),
        Err(_) => toml::Value::String(raw.into()),
    }
}

fn set_path(table: &mut toml::Table, parts: &[String], value: toml::Value) {
    match parts {
        [] => {}
        [last] => {
            table.insert(last.clone(), value);
        }
        [first, rest @ ..] => {
            let entry = table.entry(first.clone()).or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if !entry.is_table() {
                *entry = toml::Value::Table(toml::Table::new());
            }
            if let toml::Value::Table(inner) = entry {
                set_path(inner, rest, value);
            }
        }
    }
}

/// serde's own error does not carry the dotted path, which the examiner needs to find the typo.
fn check_keys(top: &toml::Table) -> Result<()> {
    check_table(top, TOP_KEYS, "")?;
    let section = |name: &str| top.get(name).and_then(toml::Value::as_table);
    for (name, known) in [("sandbox", SANDBOX_KEYS), ("network", NETWORK_KEYS), ("log", LOG_KEYS)] {
        if let Some(t) = section(name) {
            check_table(t, known, name)?;
        }
    }
    if let Some(models) = section("models") {
        for (name, model) in models {
            if let Some(t) = model.as_table() {
                check_table(t, MODEL_KEYS, &format!("models.{name}"))?;
            }
        }
    }
    Ok(())
}

fn check_table(table: &toml::Table, known: &[&str], prefix: &str) -> Result<()> {
    match table.keys().find(|k| !known.contains(&k.as_str())) {
        None => Ok(()),
        Some(k) if prefix.is_empty() => Err(bad(format!("unknown key `{k}`."))),
        Some(k) => Err(bad(format!("unknown key `{prefix}.{k}`."))),
    }
}

fn expand_tilde(value: &str, home: Option<&str>) -> String {
    match (value.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => format!("{home}{rest}"),
        _ => value.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn dir_with(toml: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config.toml"), toml).unwrap();
        d
    }

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    const MINIMUM: &str = r#"
default_model = "local"

[models.local]
api = "openai"
base_url = "http://127.0.0.1:8080/v1"
name = "qwen3-coder"
context_window = 65536
"#;

    #[test]
    fn an_absent_file_gives_the_documented_defaults() {
        let empty = tempfile::tempdir().unwrap();
        let c = load(empty.path(), &BTreeMap::new()).unwrap();
        assert!(c.models.is_empty());
        assert_eq!((c.sandbox.level.as_str(), c.sandbox.memory_mb, c.sandbox.pids), ("auto", 4096, 256));
        assert_eq!((c.sandbox.timeout_s, c.sandbox.max_timeout_s, c.sandbox.tmp_exec), (600, 3600, false));
        assert_eq!(
            c.sandbox.system_paths,
            ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"].map(PathBuf::from)
        );
        assert!(c.sandbox.env.is_empty());
        assert_eq!(c.network.mode.as_str(), "public");
        assert_eq!(
            (c.log.gpg_key.as_str(), c.log.seal.as_str(), c.log.seal_dir.as_str(), c.log.hash_inputs),
            ("", "idle", "", false)
        );
    }

    #[test]
    fn the_working_minimum_of_the_spec_loads() {
        let d = dir_with(MINIMUM);
        let c = load(d.path(), &BTreeMap::new()).unwrap();
        assert_eq!(c.default_model, "local");
        let m = &c.models["local"];
        assert_eq!(m.api.as_str(), "openai");
        assert_eq!(m.base_url, "http://127.0.0.1:8080/v1");
        assert_eq!(m.name, "qwen3-coder");
        assert_eq!(m.context_window, 65536);
        assert_eq!((m.max_tokens, m.images, m.idle_timeout_s), (8192, false, 300));
        assert_eq!((m.file.as_str(), m.proxy.as_str()), ("", ""));
        assert!(m.sampling.is_empty());
        assert_eq!(m.api_key, None);
    }

    #[test]
    fn the_example_file_in_the_repository_loads() {
        let d = dir_with(include_str!("../../../config.example.toml"));
        let c = load(d.path(), &env(&[("HOME", "/home/a")])).unwrap();
        assert!(!c.models.is_empty());
        assert!(c.models.contains_key(&c.default_model));
        assert_eq!(c.sandbox.memory_mb, 4096);
        assert_eq!(c.network.mode.as_str(), "public");
    }

    #[test]
    fn an_environment_variable_overrides_a_key() {
        let d = dir_with(MINIMUM);
        let e = env(&[
            ("DFIR_HARNESS__SANDBOX__MEMORY_MB", "1024"),
            ("DFIR_HARNESS__MODELS__LOCAL__NAME", "x"),
            ("DFIR_HARNESS__LOG__SEAL_DIR", "/mnt/seals"),
            ("DFIR_HARNESS__LOG__HASH_INPUTS", "true"),
            ("UNRELATED", "1"),
        ]);
        let c = load(d.path(), &e).unwrap();
        assert_eq!(c.sandbox.memory_mb, 1024);
        assert_eq!(c.models["local"].name, "x");
        assert_eq!(c.log.seal_dir, "/mnt/seals");
        assert!(c.log.hash_inputs);
    }

    #[test]
    fn an_environment_variable_can_define_a_whole_model() {
        let empty = tempfile::tempdir().unwrap();
        let e = env(&[
            ("DFIR_HARNESS__DEFAULT_MODEL", "m"),
            ("DFIR_HARNESS__MODELS__M__API", "anthropic"),
            ("DFIR_HARNESS__MODELS__M__BASE_URL", "http://h/v1"),
            ("DFIR_HARNESS__MODELS__M__NAME", "n"),
            ("DFIR_HARNESS__MODELS__M__CONTEXT_WINDOW", "1000"),
        ]);
        let c = load(empty.path(), &e).unwrap();
        assert_eq!(c.models["m"].api.as_str(), "anthropic");
    }

    #[test]
    fn an_api_key_is_read_from_its_file_without_the_trailing_newline() {
        let d = dir_with(MINIMUM);
        let key = d.path().join("key");
        std::fs::write(&key, "sk-secret\n").unwrap();
        let e = env(&[("DFIR_HARNESS__MODELS__LOCAL__API_KEY_FILE", key.to_str().unwrap())]);
        let c = load(d.path(), &e).unwrap();
        assert_eq!(c.models["local"].api_key.as_deref(), Some("sk-secret"));
        assert!(!format!("{c:?}").contains("sk-secret"));
    }

    #[test]
    fn an_unreadable_key_file_is_refused_by_name() {
        let d = dir_with(MINIMUM);
        let e = env(&[("DFIR_HARNESS__MODELS__LOCAL__API_KEY_FILE", "/nonexistent/key-file")]);
        let err = load(d.path(), &e).unwrap_err().to_string();
        assert!(err.contains("/nonexistent/key-file"), "{err}");
    }

    #[test]
    fn an_unknown_key_is_refused_by_name() {
        let d = dir_with("[sandbox]\nmemroy_mb = 1\n");
        let err = load(d.path(), &BTreeMap::new()).unwrap_err().to_string();
        assert_eq!(err, "config.toml: unknown key `sandbox.memroy_mb`.");
        let d = dir_with(&format!("{MINIMUM}\n[models.local.sampling]\ntemperature = 0.2\n[models.local.bogus]\n"));
        let err = load(d.path(), &BTreeMap::new()).unwrap_err().to_string();
        assert_eq!(err, "config.toml: unknown key `models.local.bogus`.");
    }

    #[test]
    fn a_value_outside_its_set_is_refused_with_the_allowed_values() {
        let d = dir_with("[network]\nmode = \"open\"\n");
        let err = load(d.path(), &BTreeMap::new()).unwrap_err().to_string();
        assert!(err.contains("open"), "{err}");
        for allowed in ["off", "public", "ask"] {
            assert!(err.contains(allowed), "{err}");
        }
    }

    #[test]
    fn sampling_and_sandbox_env_are_free_tables() {
        let d = dir_with(&format!(
            "{MINIMUM}\n[models.local.sampling]\ntemperature = 0.2\nseed = 7\n\n[sandbox.env]\nLANG = \"C\"\n"
        ));
        let c = load(d.path(), &BTreeMap::new()).unwrap();
        let s = &c.models["local"].sampling;
        assert_eq!(s["temperature"].as_float(), Some(0.2));
        assert_eq!(s["seed"].as_integer(), Some(7));
        assert_eq!(c.sandbox.env["LANG"], "C");
    }

    #[test]
    fn a_tilde_in_a_path_is_expanded_to_the_home_directory() {
        let d = dir_with(
            &(MINIMUM.replace("context_window = 65536\n", "context_window = 65536\nfile = \"~/w.gguf\"\n")
                + "\n[sandbox]\ntools_dir = \"~/tools\"\n[log]\nseal_dir = \"~/seals\"\n"),
        );
        let c = load(d.path(), &env(&[("HOME", "/home/a")])).unwrap();
        assert_eq!(c.sandbox.tools_dir, PathBuf::from("/home/a/tools"));
        assert_eq!(c.log.seal_dir, "/home/a/seals");
        assert_eq!(c.models["local"].file, "/home/a/w.gguf");
        let default = load(tempfile::tempdir().unwrap().path(), &env(&[("HOME", "/home/a")])).unwrap();
        assert_eq!(default.sandbox.tools_dir, PathBuf::from("/home/a/.local/share/dfir-harness/tools"));
    }

    #[test]
    fn nothing_is_read_from_the_working_directory() {
        let elsewhere = dir_with("[sandbox]\nmemory_mb = 1\n");
        let config_dir = tempfile::tempdir().unwrap();
        let c = load(config_dir.path(), &BTreeMap::new()).unwrap();
        assert_eq!(c.sandbox.memory_mb, 4096);
        assert!(elsewhere.path().join("config.toml").exists());
    }
}
