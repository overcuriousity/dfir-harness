use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use dfh_agent::{MAX_STORED_OUTPUT, Profile, RunnerConfig, SandboxSettings};
use dfh_provider::{Api, ModelConfig, native_anthropic_https, without_userinfo};
use dfh_sandbox::LevelRequest;
use serde::Deserialize;

use crate::cli::{self, RunFlags};
use crate::error::{CliError, Result};
use crate::paths;

macro_rules! choice {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            #[cfg(test)]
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

impl ModelSection {
    /// The model client's settings for the model this section configures as `name`.
    pub fn model_config(&self, name: &str) -> ModelConfig {
        ModelConfig {
            name: name.to_string(),
            api: match self.api {
                ApiKind::Openai => Api::Openai,
                ApiKind::Anthropic
                    if self.api_key.as_deref().is_some_and(|key| key.starts_with("sk-ant-oat"))
                        && native_anthropic_https(&self.base_url) == Some(true) =>
                {
                    Api::AnthropicOauth
                }
                ApiKind::Anthropic => Api::Anthropic,
            },
            base_url: self.base_url.clone(),
            model: self.name.clone(),
            context_window: self.context_window,
            max_tokens: self.max_tokens,
            images: self.images,
            api_key: self.api_key.clone(),
            idle_timeout_s: self.idle_timeout_s,
            proxy: (!self.proxy.is_empty()).then(|| self.proxy.clone()),
            sampling: self.sampling.iter().map(|(key, value)| (key.clone(), json_of(value))).collect(),
        }
    }
}

/// A TOML value as JSON; a date becomes its text and a float JSON cannot hold (NaN, infinity) becomes null.
fn json_of(value: &toml::Value) -> serde_json::Value {
    use serde_json::Value as Json;
    match value {
        toml::Value::String(text) => Json::String(text.clone()),
        toml::Value::Integer(n) => Json::from(*n),
        toml::Value::Float(x) => serde_json::Number::from_f64(*x).map_or(Json::Null, Json::Number),
        toml::Value::Boolean(b) => Json::Bool(*b),
        toml::Value::Datetime(date) => Json::String(date.to_string()),
        toml::Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        toml::Value::Table(table) => {
            Json::Object(table.iter().map(|(key, value)| (key.clone(), json_of(value))).collect())
        }
    }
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
            .field("base_url", &without_userinfo(&self.base_url))
            .field("name", &self.name)
            .field("context_window", &self.context_window)
            .field("max_tokens", &self.max_tokens)
            .field("images", &self.images)
            .field("file", &self.file)
            .field("api_key_file", &self.api_key_file)
            .field("idle_timeout_s", &self.idle_timeout_s)
            .field("proxy", &without_userinfo(&self.proxy))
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
            tools_dir: PathBuf::from(DEFAULT_TOOLS_DIR),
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
    /// The directory `load` read; never part of the file format.
    #[serde(skip)]
    pub config_dir: PathBuf,
    /// Where sessions are kept, from the environment `load` was given; never part of the file format.
    #[serde(skip)]
    pub sessions_root: PathBuf,
}

const ALLOW_FILE: &str = "allow.toml";

impl Config {
    /// The tool runner's settings: these sections, overridden by the command line flags.
    pub fn runner_config(&self, flags: &RunFlags, exe: PathBuf, workdir: PathBuf) -> RunnerConfig {
        let profile = match flags.profile {
            Some(cli::Profile::Triage) => Profile::Triage,
            Some(cli::Profile::Analysis) | None => Profile::Analysis,
        };
        let network = match flags.network {
            Some(cli::Network::Off) => dfh_agent::NetworkMode::Off,
            Some(cli::Network::Public) => dfh_agent::NetworkMode::Public,
            Some(cli::Network::Ask) => dfh_agent::NetworkMode::Ask,
            None => match self.network.mode {
                NetworkMode::Off => dfh_agent::NetworkMode::Off,
                NetworkMode::Public => dfh_agent::NetworkMode::Public,
                NetworkMode::Ask => dfh_agent::NetworkMode::Ask,
            },
        };
        let level = match (flags.sandbox, self.sandbox.level) {
            (Some(cli::Sandbox::Off), _) | (None, SandboxLevel::Off) => LevelRequest::Off,
            (Some(cli::Sandbox::Auto), _) | (None, SandboxLevel::Auto) => LevelRequest::Auto,
        };
        let s = &self.sandbox;
        RunnerConfig {
            exe,
            workdir,
            ro_paths: flags.ro.clone(),
            profile,
            network,
            sandbox: SandboxSettings {
                level,
                memory_mb: s.memory_mb,
                pids: s.pids,
                timeout_s: s.timeout_s,
                max_timeout_s: s.max_timeout_s,
                tmp_exec: s.tmp_exec,
                tools_dir: s.tools_dir.clone(),
                system_paths: s.system_paths.clone(),
                env: s.env.clone(),
            },
            allow_file: self.config_dir.join(ALLOW_FILE),
            max_stored_output: MAX_STORED_OUTPUT,
            hidden: self.hidden(),
            probed: None,
        }
    }

    /// What no tool call may see: the config directory and the sessions root rather than the whole data directory
    /// (which holds the default tools directory), each created where it is missing; and the seal directory and
    /// every model's weights and key file that exists. A missing seal directory is usually an unmounted drive, which
    /// the runner must not create on the local disk; a missing file must not become a directory.
    fn hidden(&self) -> Vec<PathBuf> {
        let dirs = [self.config_dir.clone(), self.sessions_root.clone()].into_iter();
        let seal_dir =
            Some(PathBuf::from(&self.log.seal_dir)).filter(|dir| !dir.as_os_str().is_empty() && dir.exists());
        let files = self
            .models
            .values()
            .flat_map(|model| [&model.file, &model.api_key_file])
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .filter(|file| file.exists());
        dirs.chain(seal_dir).chain(files).collect()
    }
}

const DEFAULT_TOOLS_DIR: &str = "~/.local/share/dfir-harness/tools";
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
    for (var, raw) in env {
        if let Some(rest) = var.strip_prefix(ENV_PREFIX) {
            apply_override(&mut table, var, rest, raw)?;
        }
    }
    check_keys(&table)?;
    let mut config: Config = table.try_into().map_err(|e: toml::de::Error| bad(format!("{}.", e.message())))?;
    config.config_dir = config_dir.to_path_buf();
    config.sessions_root = paths::sessions_root(env);
    let home = env.get("HOME").map(String::as_str);
    let tools_dir = config.sandbox.tools_dir.to_string_lossy().into_owned();
    config.sandbox.tools_dir = if tools_dir == DEFAULT_TOOLS_DIR {
        paths::data_dir(env).join("tools")
    } else {
        absolute_path(&tools_dir, home, "sandbox.tools_dir")?.into()
    };
    config.log.seal_dir = absolute_path(&config.log.seal_dir, home, "log.seal_dir")?;
    for (name, model) in &mut config.models {
        for (key, value) in &model.sampling {
            finite(value, &format!("models.{name}.sampling.{key}"))?;
        }
        model.file = absolute_path(&model.file, home, &format!("models.{name}.file"))?;
        model.api_key_file = absolute_path(&model.api_key_file, home, &format!("models.{name}.api_key_file"))?;
        if !model.api_key_file.is_empty() {
            let text = std::fs::read_to_string(&model.api_key_file).map_err(|e| {
                bad(format!(
                    "models.{name}.api_key_file names {}, which cannot be read ({}); fix the path or its permissions.",
                    model.api_key_file,
                    e.kind()
                ))
            })?;
            model.api_key = Some(text.trim_end_matches(['\n', '\r']).to_string());
        }
        if model.api == ApiKind::Anthropic
            && model.api_key.as_deref().is_some_and(|key| key.starts_with("sk-ant-oat"))
            && native_anthropic_https(&model.base_url) == Some(false)
        {
            return Err(bad(format!(
                "models.{name}.base_url must use HTTPS for a Claude OAuth credential at api.anthropic.com."
            )));
        }
    }
    Ok(config)
}

/// TOML has `nan` and `inf`, JSON has not: in a request such a value would silently become null.
fn finite(value: &toml::Value, key: &str) -> Result<()> {
    match value {
        toml::Value::Float(x) if !x.is_finite() => {
            let shown = if x.is_nan() {
                "nan"
            } else if *x > 0.0 {
                "inf"
            } else {
                "-inf"
            };
            Err(bad(format!("{key} is {shown}, which no request can carry; set a finite number.")))
        }
        toml::Value::Array(items) => {
            items.iter().enumerate().try_for_each(|(at, item)| finite(item, &format!("{key}[{at}]")))
        }
        toml::Value::Table(table) => table.iter().try_for_each(|(name, item)| finite(item, &format!("{key}.{name}"))),
        _ => Ok(()),
    }
}

#[derive(PartialEq)]
enum Kind {
    Str,
    Int,
    Bool,
    Any,
}

fn kind_of(path: &[String]) -> Kind {
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    match p.as_slice() {
        ["default_model"] => Kind::Str,
        ["models", _, "context_window" | "max_tokens" | "idle_timeout_s"] => Kind::Int,
        ["models", _, "images"] => Kind::Bool,
        ["models", _, "sampling", ..] => Kind::Any,
        ["models", _, _] => Kind::Str,
        ["sandbox", "memory_mb" | "pids" | "timeout_s" | "max_timeout_s"] => Kind::Int,
        ["sandbox", "tmp_exec"] => Kind::Bool,
        ["sandbox", "system_paths"] => Kind::Any,
        ["sandbox", "env", _] => Kind::Str,
        ["sandbox", _] | ["network", _] => Kind::Str,
        ["log", "hash_inputs"] => Kind::Bool,
        ["log", _] => Kind::Str,
        _ => Kind::Any,
    }
}

/// Schema keys are case-insensitive; environment names, sampling parameters and model names keep their spelling.
fn resolve_path(table: &toml::Table, rest: &str) -> Vec<String> {
    let raw: Vec<&str> = rest.split("__").collect();
    let mut out: Vec<String> = Vec::new();
    for (i, part) in raw.iter().enumerate() {
        let lower = part.to_lowercase();
        let preserved = match out.first().map(String::as_str) {
            Some("models") => match i {
                1 => {
                    let existing = table
                        .get("models")
                        .and_then(toml::Value::as_table)
                        .and_then(|m| m.keys().find(|k| k.to_lowercase() == lower));
                    out.push(existing.cloned().unwrap_or_else(|| lower.clone()));
                    continue;
                }
                _ => out.get(2).map(String::as_str) == Some("sampling") && i >= 3,
            },
            Some("sandbox") => out.get(1).map(String::as_str) == Some("env") && i >= 2,
            _ => false,
        };
        out.push(if preserved { (*part).to_string() } else { lower });
    }
    out
}

fn apply_override(table: &mut toml::Table, var: &str, rest: &str, raw: &str) -> Result<()> {
    let path = resolve_path(table, rest);
    let key = path.join(".");
    let refuse = |what: &str| bad(format!("{var} sets `{key}`, which must be {what}."));
    let value = match kind_of(&path) {
        Kind::Str => toml::Value::String(raw.to_string()),
        kind => {
            let parsed = format!("v = {raw}").parse::<toml::Table>().ok().and_then(|mut t| t.remove("v"));
            match (kind, parsed) {
                (Kind::Int, Some(v @ toml::Value::Integer(_))) => v,
                (Kind::Int, _) => return Err(refuse("an integer")),
                (Kind::Bool, Some(v @ toml::Value::Boolean(_))) => v,
                (Kind::Bool, _) => return Err(refuse("true or false")),
                (_, Some(v)) => v,
                (_, None) => toml::Value::String(raw.to_string()),
            }
        }
    };
    set_path(table, &path, value);
    Ok(())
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

/// `~` expanded; empty stays empty (unset). A relative path would be read from the working directory, which spec
/// section 4 rules out, so it is refused.
fn absolute_path(value: &str, home: Option<&str>, key: &str) -> Result<String> {
    let expanded = match value.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => match home {
            Some(home) => format!("{home}{rest}"),
            None => return Err(bad(format!("`{key}` starts with `~` but HOME is not set; write an absolute path."))),
        },
        _ => value.to_string(),
    };
    if !expanded.is_empty() && !Path::new(&expanded).is_absolute() {
        return Err(bad(format!("`{key}` is the relative path `{value}`; write an absolute path.")));
    }
    Ok(expanded)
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

    fn load_claude(base_url: &str, credential: &str) -> Result<Config> {
        let toml = MINIMUM
            .replace("api = \"openai\"", "api = \"anthropic\"")
            .replace("base_url = \"http://127.0.0.1:8080/v1\"", &format!("base_url = \"{base_url}\""));
        let d = dir_with(&toml);
        let key = d.path().join("key");
        std::fs::write(&key, credential).unwrap();
        load(d.path(), &env(&[("DFIR_HARNESS__MODELS__LOCAL__API_KEY_FILE", key.to_str().unwrap())]))
    }

    #[test]
    fn native_https_oat_credentials_select_the_oauth_api_discriminator() {
        for base_url in ["https://api.anthropic.com/v1", "https://api.anthropic.com:8443/v1"] {
            let config = load_claude(base_url, "sk-ant-oat01-secret").unwrap();
            assert_eq!(config.models["local"].api, ApiKind::Anthropic);
            assert_eq!(config.models["local"].model_config("local").api, Api::AnthropicOauth);
        }
    }

    #[test]
    fn native_http_oat_credentials_are_rejected_during_configuration_load() {
        let error = load_claude("http://api.anthropic.com/v1", "sk-ant-oat01-secret").unwrap_err().to_string();
        assert!(error.contains("models.local.base_url"), "{error}");
        assert!(error.contains("HTTPS"), "{error}");
        assert!(!error.contains("sk-ant-oat01-secret"), "{error}");
    }

    #[test]
    fn gateway_oat_and_native_api_key_credentials_remain_ordinary_anthropic_models() {
        for (base_url, credential) in [
            ("https://gateway.test/v1", "sk-ant-oat01-secret"),
            ("http://gateway.test/v1", "sk-ant-oat01-secret"),
            ("https://api.anthropic.com/v1", "sk-ant-api03-secret"),
        ] {
            let config = load_claude(base_url, credential).unwrap();
            assert_eq!(config.models["local"].model_config("local").api, Api::Anthropic, "{base_url}");
        }
    }

    #[test]
    fn the_oauth_api_discriminator_is_not_a_configuration_value() {
        let toml = MINIMUM.replace("api = \"openai\"", "api = \"anthropic_oauth\"");
        let error = load(dir_with(&toml).path(), &BTreeMap::new()).unwrap_err().to_string();
        assert!(error.contains("unknown variant"), "{error}");
        assert!(error.contains("anthropic"), "{error}");
    }

    #[test]
    fn the_debug_output_of_a_model_section_shows_its_urls_without_user_name_or_password() {
        let e = env(&[
            ("DFIR_HARNESS__MODELS__LOCAL__BASE_URL", "http://user:hunter2@127.0.0.1:8080/v1"),
            ("DFIR_HARNESS__MODELS__LOCAL__PROXY", "http://squid:proxypass@10.0.0.1:3128"),
        ]);
        let c = load(dir_with(MINIMUM).path(), &e).unwrap();
        let shown = format!("{c:?}");
        assert!(!shown.contains("hunter2") && !shown.contains("proxypass"), "{shown}");
        assert!(
            shown.contains("\"http://127.0.0.1:8080/v1\"") && shown.contains("\"http://10.0.0.1:3128\""),
            "{shown}"
        );
    }

    #[test]
    fn an_unreadable_key_file_is_refused_by_name() {
        let d = dir_with(MINIMUM);
        let e = env(&[("DFIR_HARNESS__MODELS__LOCAL__API_KEY_FILE", "/nonexistent/key-file")]);
        let err = load(d.path(), &e).unwrap_err().to_string();
        assert_eq!(
            err,
            "config.toml: models.local.api_key_file names /nonexistent/key-file, which cannot be read (entity not \
             found); fix the path or its permissions."
        );
    }

    #[test]
    fn a_model_section_becomes_the_client_settings_with_its_sampling_as_json() {
        let d = dir_with(&format!(
            "{MINIMUM}proxy = \"http://proxy:3128\"\n[models.local.sampling]\ntemperature = 0.5\nseed = 7\nstop = [\"x\"]\n"
        ));
        let config = load(d.path(), &BTreeMap::new()).unwrap();
        let model = config.models["local"].model_config("local");
        assert_eq!((model.name.as_str(), model.model.as_str(), model.api), ("local", "qwen3-coder", Api::Openai));
        assert_eq!(model.proxy.as_deref(), Some("http://proxy:3128"));
        assert_eq!(
            serde_json::Value::Object(model.sampling),
            serde_json::json!({"temperature": 0.5, "seed": 7, "stop": ["x"]})
        );
        let config = load(dir_with(MINIMUM).path(), &BTreeMap::new()).unwrap();
        assert_eq!(config.models["local"].model_config("local").proxy, None);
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

    fn env_error(toml: &str, pairs: &[(&str, &str)]) -> String {
        load(dir_with(toml).path(), &env(pairs)).unwrap_err().to_string()
    }

    #[test]
    fn string_keys_keep_hex_digit_and_boolean_looking_values() {
        for v in ["0xABCDEF12", "1234567890", "1234E567", "true", "70"] {
            let c = load(
                dir_with(MINIMUM).path(),
                &env(&[("DFIR_HARNESS__LOG__GPG_KEY", v), ("DFIR_HARNESS__MODELS__LOCAL__NAME", v)]),
            )
            .unwrap();
            assert_eq!(c.log.gpg_key, v);
            assert_eq!(c.models["local"].name, v);
        }
    }

    #[test]
    fn a_non_numeric_value_for_an_integer_key_is_refused_naming_the_key() {
        let err = env_error(MINIMUM, &[("DFIR_HARNESS__SANDBOX__MEMORY_MB", "lots")]);
        assert!(err.contains("sandbox.memory_mb"), "{err}");
        assert!(err.contains("DFIR_HARNESS__SANDBOX__MEMORY_MB"), "{err}");
    }

    #[test]
    fn a_non_boolean_value_for_a_boolean_key_is_refused_naming_the_key() {
        let err = env_error(MINIMUM, &[("DFIR_HARNESS__LOG__HASH_INPUTS", "yes")]);
        assert!(err.contains("log.hash_inputs"), "{err}");
    }

    #[test]
    fn sandbox_env_names_keep_their_case() {
        let c = load(
            dir_with(MINIMUM).path(),
            &env(&[("DFIR_HARNESS__SANDBOX__ENV__LANG", "C"), ("DFIR_HARNESS__SANDBOX__ENV__Foo", "1")]),
        )
        .unwrap();
        assert_eq!(c.sandbox.env["LANG"], "C");
        assert_eq!(c.sandbox.env["Foo"], "1");
        assert_eq!(c.sandbox.env.len(), 2);
    }

    #[test]
    fn sampling_names_keep_their_case_and_types() {
        let c =
            load(dir_with(MINIMUM).path(), &env(&[("DFIR_HARNESS__MODELS__LOCAL__SAMPLING__Top_P", "0.9")])).unwrap();
        assert_eq!(c.models["local"].sampling["Top_P"].as_float(), Some(0.9));
    }

    #[test]
    fn a_sampling_value_that_is_not_a_finite_number_is_refused_naming_the_key() {
        let cases = [
            ("temperature = nan", "models.local.sampling.temperature", "nan"),
            ("top_p = inf", "models.local.sampling.top_p", "inf"),
            ("min_p = -inf", "models.local.sampling.min_p", "-inf"),
            ("stop = [0.5, nan]", "models.local.sampling.stop[1]", "nan"),
            ("logit_bias = { \"42\" = +inf }", "models.local.sampling.logit_bias.42", "inf"),
        ];
        for (line, key, value) in cases {
            let d = dir_with(&format!("{MINIMUM}\n[models.local.sampling]\nseed = 7\n{line}\n"));
            let err = load(d.path(), &BTreeMap::new()).unwrap_err().to_string();
            assert_eq!(err, format!("config.toml: {key} is {value}, which no request can carry; set a finite number."));
        }
        let err = load(dir_with(MINIMUM).path(), &env(&[("DFIR_HARNESS__MODELS__LOCAL__SAMPLING__Top_P", "nan")]))
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("config.toml: models.local.sampling.Top_P is nan, "), "{err}");
    }

    #[test]
    fn an_override_matches_a_model_defined_with_other_capitals() {
        let d = dir_with(&MINIMUM.replace("models.local", "models.Local"));
        let c = load(d.path(), &env(&[("DFIR_HARNESS__MODELS__LOCAL__NAME", "x")])).unwrap();
        assert_eq!(c.models.len(), 1);
        assert_eq!(c.models["Local"].name, "x");
    }

    #[test]
    fn an_unreadable_config_file_is_one_sentence_that_names_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("config.toml")).unwrap();
        let err = load(d.path(), &BTreeMap::new()).unwrap_err().to_string();
        let prefix = format!("Could not read {}: ", d.path().join("config.toml").display());
        assert!(err.starts_with(&prefix) && err.ends_with('.'), "{err}");
    }

    #[test]
    fn a_relative_path_is_refused_naming_the_key() {
        let cases = [
            ("DFIR_HARNESS__LOG__SEAL_DIR", "seals", "log.seal_dir"),
            ("DFIR_HARNESS__SANDBOX__TOOLS_DIR", "./tools", "sandbox.tools_dir"),
            ("DFIR_HARNESS__MODELS__LOCAL__FILE", "w.gguf", "models.local.file"),
            ("DFIR_HARNESS__MODELS__LOCAL__API_KEY_FILE", "key", "models.local.api_key_file"),
            ("DFIR_HARNESS__LOG__SEAL_DIR", "~seals", "log.seal_dir"),
        ];
        for (var, value, key) in cases {
            let err = env_error(MINIMUM, &[(var, value), ("HOME", "/home/a")]);
            assert_eq!(err, format!("config.toml: `{key}` is the relative path `{value}`; write an absolute path."));
        }
        let c = load(dir_with(MINIMUM).path(), &env(&[("DFIR_HARNESS__LOG__SEAL_DIR", "")])).unwrap();
        assert_eq!(c.log.seal_dir, "");
    }

    #[test]
    fn the_runner_config_takes_the_flags_over_the_file_and_hides_the_harness_directories() {
        let d = dir_with("[sandbox]\nlevel = \"off\"\nmemory_mb = 512\n[network]\nmode = \"ask\"\n");
        let c = load(d.path(), &env(&[("XDG_DATA_HOME", "/data")])).unwrap();
        let none = RunFlags { ro: vec![], profile: None, network: None, sandbox: None };
        let r = c.runner_config(&none, "/bin/h".into(), "/w".into());
        assert_eq!((r.profile, r.network), (Profile::Analysis, dfh_agent::NetworkMode::Ask));
        assert!(matches!(r.sandbox.level, LevelRequest::Off));
        assert_eq!((r.sandbox.memory_mb, r.max_stored_output), (512, MAX_STORED_OUTPUT));
        assert_eq!(r.allow_file, d.path().join("allow.toml"));
        assert_eq!(r.hidden, [d.path().to_path_buf(), PathBuf::from("/data/dfir-harness/sessions")]);
        assert_eq!(r.sandbox.tools_dir, PathBuf::from("/data/dfir-harness/tools"));
        let flags = RunFlags {
            ro: vec!["/e".into()],
            profile: Some(cli::Profile::Triage),
            network: Some(cli::Network::Public),
            sandbox: Some(cli::Sandbox::Auto),
        };
        let r = c.runner_config(&flags, "/bin/h".into(), "/w".into());
        assert_eq!((r.profile, r.network), (Profile::Triage, dfh_agent::NetworkMode::Public));
        assert!(matches!(r.sandbox.level, LevelRequest::Auto));
        assert_eq!((r.ro_paths, r.workdir, r.exe), (vec![PathBuf::from("/e")], "/w".into(), "/bin/h".into()));
    }

    #[test]
    fn the_runner_config_also_hides_the_seal_directory_and_each_model_file_and_key_file() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().canonicalize().unwrap();
        let (seals, key, weights) = (base.join("seals"), base.join("key"), base.join("w.gguf"));
        std::fs::create_dir(&seals).unwrap();
        std::fs::write(&key, "secret\n").unwrap();
        std::fs::write(&weights, "gguf").unwrap();
        let toml = format!(
            "{MINIMUM}file = \"{}\"\napi_key_file = \"{}\"\n[models.other]\napi = \"openai\"\nbase_url = \"x\"\n\
             name = \"o\"\ncontext_window = 1\nfile = \"{}\"\n[log]\nseal_dir = \"{}\"\n",
            weights.display(),
            key.display(),
            base.join("missing.gguf").display(),
            seals.display()
        );
        std::fs::write(base.join(FILE_NAME), toml).unwrap();
        let c = load(&base, &env(&[("XDG_DATA_HOME", "/data")])).unwrap();
        let none = RunFlags { ro: vec![], profile: None, network: None, sandbox: None };
        let r = c.runner_config(&none, "/bin/h".into(), "/w".into());
        for hidden in [&seals, &key, &weights] {
            assert!(r.hidden.contains(hidden), "{} not in {:?}", hidden.display(), r.hidden);
        }
        assert!(!r.hidden.contains(&base.join("missing.gguf")), "{:?}", r.hidden);
        std::fs::remove_dir(&seals).unwrap();
        let r = c.runner_config(&none, "/bin/h".into(), "/w".into());
        assert!(!r.hidden.contains(&seals), "a missing seal directory is not hidden: {:?}", r.hidden);
    }

    #[test]
    fn a_tilde_path_without_home_is_refused_naming_the_key() {
        let err = env_error(MINIMUM, &[("DFIR_HARNESS__LOG__SEAL_DIR", "~/seals")]);
        assert!(err.contains("log.seal_dir"), "{err}");
        let c = load(dir_with(MINIMUM).path(), &BTreeMap::new()).unwrap();
        assert!(c.sandbox.tools_dir.is_absolute());
    }
}
