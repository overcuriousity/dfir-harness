//! When a failed attempt is repeated, and after how long.

use std::time::Duration;

use reqwest::header::{HeaderMap, RETRY_AFTER};

use crate::error::ProviderError;
use crate::overflow::is_overflow;

/// Attempts in total, the first included.
pub(crate) const ATTEMPTS: u32 = 3;
const BASE_DELAY: Duration = Duration::from_secs(2);
const RETRY_AFTER_MAX: u64 = 60;

/// Why an attempt failed in a way worth repeating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    Status(u16),
    Connect,
    /// No data for this many seconds.
    Idle(u64),
    /// No response headers within this many seconds.
    NoAnswer(u64),
}

impl Cause {
    /// The short phrase of the `Retry` event.
    pub fn reason(self) -> String {
        match self {
            Cause::Status(code) => format!("HTTP {code}"),
            Cause::Connect => "connection failed".to_string(),
            Cause::Idle(seconds) => format!("no data for {seconds} s"),
            Cause::NoAnswer(seconds) => format!("no answer within {seconds} s"),
        }
    }
}

/// A failed attempt: the error, whether it may be repeated, and the server's `Retry-After` in seconds.
#[derive(Debug)]
pub(crate) struct Failure {
    pub error: ProviderError,
    pub cause: Option<Cause>,
    pub retry_after: Option<u64>,
}

impl Failure {
    /// The failure for a timeout; `cause` is `Idle` or `NoAnswer`.
    pub fn timeout(error: ProviderError, cause: Cause) -> Failure {
        Failure { error, cause: Some(cause), retry_after: None }
    }
}

impl From<ProviderError> for Failure {
    /// Connection errors, 408, 429 and 5xx may be repeated; an overflow status becomes `Overflow`.
    fn from(error: ProviderError) -> Failure {
        let cause = match &error {
            ProviderError::Status { code, body } if is_overflow(*code, body) => {
                let text = if body.is_empty() { format!("the server answered {code}") } else { body.clone() };
                let error = ProviderError::Overflow(text);
                return Failure { error, cause: None, retry_after: None };
            }
            ProviderError::Status { code, .. } if matches!(code, 408 | 429 | 500..=599) => Some(Cause::Status(*code)),
            ProviderError::Connect(_) => Some(Cause::Connect),
            _ => None,
        };
        Failure { error, cause, retry_after: None }
    }
}

/// The wait before attempt `attempt + 1`: the server's `Retry-After` (at most 60 s), else 2 s doubled
/// for each attempt after the first.
pub(crate) fn delay(attempt: u32, retry_after: Option<u64>) -> Duration {
    match retry_after {
        Some(seconds) => Duration::from_secs(seconds.min(RETRY_AFTER_MAX)),
        None => BASE_DELAY * 2u32.saturating_pow(attempt.saturating_sub(1)),
    }
}

/// `Retry-After` as whole seconds; an HTTP date is ignored.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers.get(RETRY_AFTER)?.to_str().ok()?.trim().parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn the_delay_doubles_from_2_seconds_and_retry_after_is_capped_at_60() {
        assert_eq!(delay(1, None), Duration::from_secs(2));
        assert_eq!(delay(2, None), Duration::from_secs(4));
        assert_eq!(delay(1, Some(7)), Duration::from_secs(7));
        assert_eq!(delay(1, Some(0)), Duration::ZERO);
        assert_eq!(delay(2, Some(3600)), Duration::from_secs(60));
    }

    #[test]
    fn retry_after_is_read_as_whole_seconds_only() {
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, HeaderValue::from_str(value).unwrap());
            retry_after(&headers)
        };
        assert_eq!(read("7"), Some(7));
        assert_eq!(read(" 12 "), Some(12));
        assert_eq!(read("Wed, 21 Oct 2026 07:28:00 GMT"), None);
        assert_eq!(read("1.5"), None);
        assert_eq!(read("-1"), None);
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }

    #[test]
    fn connection_errors_408_429_and_5xx_may_be_repeated_and_others_not() {
        let status = |code| Failure::from(ProviderError::Status { code, body: String::new() }).cause;
        for code in [408, 429, 500, 503, 529] {
            assert_eq!(status(code), Some(Cause::Status(code)));
        }
        for code in [400, 401, 403, 404] {
            assert_eq!(status(code), None);
        }
        assert_eq!(Failure::from(ProviderError::Connect("x".into())).cause, Some(Cause::Connect));
        assert_eq!(Failure::from(ProviderError::Protocol("x".into())).cause, None);
        let overflow = Failure::from(ProviderError::Status { code: 413, body: String::new() });
        assert!(matches!((overflow.error, overflow.cause), (ProviderError::Overflow(_), None)));
    }
}
