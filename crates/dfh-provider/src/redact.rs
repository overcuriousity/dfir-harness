//! Server text made fit to keep: errors go to the log, the terminal and the signed session.

/// What stands where the API key was.
const KEY_MARK: &str = "[api key]";

/// At most `max` characters of `text`, with every occurrence of `key` replaced first: cutting first could
/// leave the start of a key at the end. An empty or absent key replaces nothing.
pub(crate) fn server_text(text: &str, key: Option<&str>, max: usize) -> String {
    match key.filter(|key| !key.is_empty()) {
        Some(key) => text.replace(key, KEY_MARK).chars().take(max).collect(),
        None => text.chars().take(max).collect(),
    }
}
