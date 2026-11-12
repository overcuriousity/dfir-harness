use std::collections::BTreeMap;
use std::path::PathBuf;

fn base(env: &BTreeMap<String, String>, xdg: &str, fallback: &str) -> PathBuf {
    // The XDG spec ignores relative values; a relative path would depend on the working directory.
    if let Some(v) = env.get(xdg).filter(|v| v.starts_with('/')) {
        return PathBuf::from(v);
    }
    let home = env.get("HOME").map(String::as_str).unwrap_or("/");
    PathBuf::from(home).join(fallback)
}

pub fn config_dir(env: &BTreeMap<String, String>) -> PathBuf {
    base(env, "XDG_CONFIG_HOME", ".config").join("dfir-harness")
}

pub fn data_dir(env: &BTreeMap<String, String>) -> PathBuf {
    base(env, "XDG_DATA_HOME", ".local/share").join("dfir-harness")
}

pub fn sessions_root(env: &BTreeMap<String, String>) -> PathBuf {
    data_dir(env).join("sessions")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_defaults_live_under_the_home_directory() {
        let e = env(&[("HOME", "/home/a")]);
        assert_eq!(config_dir(&e), PathBuf::from("/home/a/.config/dfir-harness"));
        assert_eq!(data_dir(&e), PathBuf::from("/home/a/.local/share/dfir-harness"));
        assert_eq!(sessions_root(&e), PathBuf::from("/home/a/.local/share/dfir-harness/sessions"));
    }

    #[test]
    fn the_xdg_variables_take_precedence() {
        let e = env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c"), ("XDG_DATA_HOME", "/d")]);
        assert_eq!(config_dir(&e), PathBuf::from("/c/dfir-harness"));
        assert_eq!(sessions_root(&e), PathBuf::from("/d/dfir-harness/sessions"));
    }

    #[test]
    fn a_relative_xdg_value_is_ignored() {
        let e = env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "rel")]);
        assert_eq!(config_dir(&e), PathBuf::from("/h/.config/dfir-harness"));
    }
}
