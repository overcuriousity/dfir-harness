//! Recognising a request that does not fit the model's context window, from the server's answer.

/// Phrases of the overflow errors of known servers (from pi's `overflow.ts`, plus llama.cpp's error type),
/// lower case.
const PHRASES: &[&str] = &[
    "prompt is too long",
    "prompt too long",
    "prompt exceeds max length",
    "request_too_large",
    "input is too long for requested model",
    "exceeds the context window",
    "maximum context length",
    "context window exceeded",
    "maximum prompt length is",
    "reduce the length of the messages",
    "maximum allowed input length",
    "exceeds the available context size",
    "exceed_context_size_error",
    "greater than the context length",
    "context window exceeds limit",
    "exceeded model token limit",
    "but the configured context size is",
    "model_context_window_exceeded",
    "range of input length should be",
    "context_length_exceeded",
    "context length exceeded",
    "too many tokens",
    "token limit exceeded",
];

/// Rate limiting can share words with an overflow ("Too many tokens, please wait").
const NOT_OVERFLOW: &[&str] = &["rate limit", "rate_limit", "too many requests", "throttl"];

/// Whether an answer with `status` and `body` says the request exceeds the context window: a 413, or a
/// client error (not 429) whose body matches a known overflow message, compared without regard to case.
pub fn is_overflow(status: u16, body: &str) -> bool {
    if status == 413 {
        return true;
    }
    if !(400..500).contains(&status) || status == 429 {
        return false;
    }
    let body = body.to_lowercase();
    if NOT_OVERFLOW.iter().any(|p| body.contains(p)) {
        return false;
    }
    PHRASES.iter().any(|p| body.contains(p))
        || ordered(&body, "input token count", "exceeds the maximum")
        || ordered(&body, "is longer than the model", "context length")
        || followed_by_digit(&body, "exceeds the limit of ")
}

/// Whether the server refused a replayed thinking block whose binding to the history broke (D24).
pub fn is_thinking_binding_error(status: u16, body: &str) -> bool {
    status == 400 && body.contains("`signature` in `thinking` block")
}

fn ordered(text: &str, first: &str, then: &str) -> bool {
    text.find(first).is_some_and(|i| text[i + first.len()..].contains(then))
}

fn followed_by_digit(text: &str, phrase: &str) -> bool {
    text.match_indices(phrase).any(|(i, _)| text[i + phrase.len()..].starts_with(|c: char| c.is_ascii_digit()))
}
