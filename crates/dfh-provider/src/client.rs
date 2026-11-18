//! The model client: one place that makes a request and one that reads its stream.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::{ProviderError, Result};
use crate::redact::server_text;
use crate::retry::{self, Cause, Failure};
use crate::sse::{SseEvent, SseParser};
use crate::types::{
    Api, Message, ModelConfig, Request, StreamEvent, is_claude_oauth, native_anthropic_https, without_userinfo,
};
use crate::{anthropic, openai};

#[cfg(not(feature = "testkit"))]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const INFO_TIMEOUT: Duration = Duration::from_secs(5);
/// The slowest upload the wait for the response headers allows for: reqwest's `send` resolves only at the
/// headers, so the whole request body goes out inside that wait.
const UPLOAD_BYTES_PER_S: usize = 32 * 1024;
/// The API version of every Anthropic request (D23).
const ANTHROPIC_VERSION: &str = "2026-10-21";
const CLAUDE_OAUTH_BETAS: &str = "claude-code-20250219,oauth-2025-04-20";
const CLAUDE_CODE_USER_AGENT: &str = "claude-cli/2.1.322";

fn valid_oauth_endpoint(base_url: &str) -> bool {
    if native_anthropic_https(base_url) == Some(true) {
        return true;
    }
    #[cfg(feature = "testkit")]
    {
        reqwest::Url::parse(base_url).ok().is_some_and(|url| {
            url.scheme() == "http"
                && url.host_str().is_some_and(|host| {
                    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|address| address.is_loopback())
                })
        })
    }
    #[cfg(not(feature = "testkit"))]
    {
        false
    }
}

/// How a stream read ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The handler said the stream is over.
    Done,
    /// The server closed the connection.
    Eof,
    /// The caller cancelled.
    Aborted,
}

/// The reply of one attempt, built by the wire format of the model's api.
enum Wire {
    Openai(openai::Stream),
    Anthropic(anthropic::Stream),
}

impl Wire {
    fn new(model: &ModelConfig) -> Wire {
        match model.api {
            Api::Openai => Wire::Openai(openai::Stream::new(model)),
            Api::Anthropic | Api::AnthropicOauth => Wire::Anthropic(anthropic::Stream::new(model)),
        }
    }

    fn push(&mut self, event: &SseEvent, on_event: &mut (dyn FnMut(StreamEvent) + Send)) -> Result<bool> {
        match self {
            Wire::Openai(stream) => stream.push(event, on_event),
            Wire::Anthropic(stream) => stream.push(event, on_event),
        }
    }

    fn finish(self, ended: Ended) -> Result<Message> {
        match self {
            Wire::Openai(stream) => stream.finish(ended),
            Wire::Anthropic(stream) => stream.finish(ended),
        }
    }

    /// Whether the reply's stop reason has arrived, so a stream that goes quiet now is complete.
    fn stopped(&self) -> bool {
        match self {
            Wire::Openai(stream) => stream.stopped(),
            Wire::Anthropic(stream) => stream.stopped(),
        }
    }
}

/// A client for one configured model.
pub struct Client {
    http: reqwest::Client,
    model: ModelConfig,
    auth: Option<HeaderValue>,
}

impl Client {
    /// Builds the client. It ignores the proxy variables of the environment and uses a proxy only when the
    /// model names one; TLS goes through `rustls` with the `ring` provider (D22). It follows no redirect: a hop
    /// would take the key and the conversation to a host that was not configured, so a 3xx is a `Status` error.
    pub fn new(model: &ModelConfig) -> Result<Client> {
        let insecure_native_oat = model.api_key.as_deref().is_some_and(|key| key.starts_with("sk-ant-oat"))
            && native_anthropic_https(&model.base_url) == Some(false);
        if (is_claude_oauth(model) && !valid_oauth_endpoint(&model.base_url)) || insecure_native_oat {
            return Err(ProviderError::Config(format!(
                "the OAuth endpoint of model `{}` must be an HTTPS URL at api.anthropic.com",
                model.name
            )));
        }
        // An error means a provider is already installed, which is what is wanted.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none());
        #[cfg(not(feature = "testkit"))]
        {
            builder = builder.connect_timeout(CONNECT_TIMEOUT);
        }
        if let Some(proxy) = &model.proxy {
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|e| ProviderError::Config(format!("the proxy of model `{}` is unusable: {e}", model.name)))?;
            builder = builder.proxy(proxy);
        }
        let http =
            builder.build().map_err(|e| ProviderError::Config(format!("the HTTP client cannot be built: {e}")))?;
        let auth = match &model.api_key {
            None => None,
            Some(key) => {
                let text = match model.api {
                    Api::Openai | Api::AnthropicOauth => format!("Bearer {key}"),
                    Api::Anthropic => key.clone(),
                };
                let mut value = HeaderValue::from_str(&text).map_err(|_| {
                    ProviderError::Config(format!("the API key of model `{}` is not valid in a header", model.name))
                })?;
                value.set_sensitive(true);
                Some(value)
            }
        };
        Ok(Client { http, model: model.clone(), auth })
    }

    /// The request body for `request`.
    pub fn body(&self, request: &Request) -> Value {
        request_body(&self.model, request)
    }

    /// Sends `body` and reads the streamed reply into an assistant message. When `cancel` fires it returns
    /// what has arrived with `stop: Aborted`. A connection error (a stream that ends before any event is
    /// one), an idle timeout, 408, 429 or 5xx is retried (three attempts in all, each announced by a `Retry`
    /// event), but never once a content event was emitted: a second attempt would repeat it. An overflow
    /// answer is `Overflow`.
    pub async fn send(
        &self,
        body: &Value,
        cancel: &CancellationToken,
        on_event: &mut (dyn FnMut(StreamEvent) + Send),
    ) -> Result<Message> {
        let bytes = body_bytes(body);
        let mut emitted = false;
        let mut attempt = 1;
        loop {
            let mut forward = |event: StreamEvent| {
                emitted = true;
                on_event(event);
            };
            let failure = match self.attempt(bytes.clone(), cancel, &mut forward).await {
                Ok(message) => return Ok(message),
                Err(failure) => failure,
            };
            let cause = match failure.cause {
                Some(cause) if !emitted && attempt < retry::ATTEMPTS => cause,
                _ => return Err(failure.error),
            };
            let delay = retry::delay(attempt, failure.retry_after);
            let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
            let reason = cause.reason();
            tracing::info!(attempt, delay_ms, %reason, error = %failure.error, "model request retried");
            on_event(StreamEvent::Retry { attempt, delay_ms, reason });
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Wire::new(&self.model).finish(Ended::Aborted),
                () = tokio::time::sleep(delay) => {}
            }
            attempt += 1;
        }
    }

    /// `GET {base_url}/models` with the same authorisation: what the server says about this model, or `None`
    /// on any failure. From an answer with a `data` array only the element whose `id` is the configured
    /// model is kept (`None` without one): the list of a shared server names every model it hosts, and the
    /// session records this one. An answer of another shape is kept whole.
    pub async fn server_info(&self) -> Option<Value> {
        let request = self.http.get(self.url("models")).timeout(INFO_TIMEOUT);
        let response = self.authorize(request).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut answer: Value = serde_json::from_slice(&response.bytes().await.ok()?).ok()?;
        match answer.get_mut("data").and_then(Value::as_array_mut) {
            Some(listed) => listed.iter_mut().find(|listed| listed["id"] == self.model.model.as_str()).map(Value::take),
            None => Some(answer),
        }
    }

    /// The key and, for Anthropic, the API version and any OAuth identity headers.
    fn authorize(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(auth) = &self.auth {
            let name = match self.model.api {
                Api::Openai | Api::AnthropicOauth => AUTHORIZATION,
                Api::Anthropic => HeaderName::from_static("x-api-key"),
            };
            request = request.header(name, auth.clone());
        }
        if matches!(self.model.api, Api::Anthropic | Api::AnthropicOauth) {
            request = request.header("anthropic-version", ANTHROPIC_VERSION);
        }
        if is_claude_oauth(&self.model) {
            request = request
                .header("anthropic-beta", CLAUDE_OAUTH_BETAS)
                .header("user-agent", CLAUDE_CODE_USER_AGENT)
                .header("x-app", "cli");
        }
        request
    }

    /// The path of the streaming endpoint.
    fn endpoint(&self) -> &'static str {
        match self.model.api {
            Api::Openai => "chat/completions",
            Api::Anthropic | Api::AnthropicOauth => "messages",
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.model.base_url.trim_end_matches('/'))
    }

    /// The URL of the streaming endpoint as errors show it: without user name or password.
    fn shown_url(&self) -> String {
        without_userinfo(&self.url(self.endpoint()))
    }

    /// The idle timeout, `None` for no limit.
    fn idle(&self) -> Option<Duration> {
        Some(Duration::from_secs(self.model.idle_timeout_s)).filter(|idle| !idle.is_zero())
    }

    fn timeout_failure(&self, cause: Cause) -> Failure {
        Failure::timeout(ProviderError::Connect(format!("{}: {}", self.shown_url(), cause.reason())), cause)
    }

    /// How long the response headers may take: the idle timeout plus a second per started 32 KiB of body,
    /// `None` for no limit.
    fn answer_deadline(&self, body_len: usize) -> Option<u64> {
        let idle = self.model.idle_timeout_s;
        let upload = u64::try_from(body_len.div_ceil(UPLOAD_BYTES_PER_S)).unwrap_or(u64::MAX);
        (idle > 0).then(|| idle.saturating_add(upload))
    }

    /// One request and one stream read.
    async fn attempt(
        &self,
        bytes: Vec<u8>,
        cancel: &CancellationToken,
        on_event: &mut (dyn FnMut(StreamEvent) + Send),
    ) -> std::result::Result<Message, Failure> {
        let mut wire = Wire::new(&self.model);
        let request = async {
            match self.answer_deadline(bytes.len()) {
                None => self.request(bytes).await,
                Some(seconds) => tokio::time::timeout(Duration::from_secs(seconds), self.request(bytes))
                    .await
                    .unwrap_or_else(|_| Err(self.timeout_failure(Cause::NoAnswer(seconds)))),
            }
        };
        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(wire.finish(Ended::Aborted)?),
            response = request => response?,
        };
        let ended = self.read_stream(response, cancel, &mut wire, on_event).await?;
        Ok(wire.finish(ended)?)
    }

    /// Makes the request; a non-2xx answer is a `Status` error carrying the start of its body.
    async fn request(&self, bytes: Vec<u8>) -> std::result::Result<reqwest::Response, Failure> {
        let url = self.url(self.endpoint());
        let request = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "text/event-stream")
            .body(bytes);
        let response = self.authorize(request).send().await.map_err(|e| self.connect_error(e))?;
        let status = response.status();
        tracing::debug!(url = %self.shown_url(), status = status.as_u16(), "model request answered");
        if status.is_success() {
            return Ok(response);
        }
        let retry_after = retry::retry_after(response.headers());
        let body = match tokio::time::timeout(INFO_TIMEOUT, response.text()).await {
            Ok(Ok(text)) => text,
            _ => String::new(),
        };
        let body = server_text(&body, self.model.api_key.as_deref(), openai::ERROR_TEXT_MAX);
        let error = ProviderError::Status { code: status.as_u16(), body };
        Err(Failure { retry_after, ..Failure::from(error) })
    }

    /// Reads the response body into `wire` until it says stop, the server closes, `cancel` fires, or no
    /// data comes for `idle_timeout_s` seconds (0: no limit).
    async fn read_stream(
        &self,
        mut response: reqwest::Response,
        cancel: &CancellationToken,
        wire: &mut Wire,
        on_event: &mut (dyn FnMut(StreamEvent) + Send),
    ) -> std::result::Result<Ended, Failure> {
        let idle = self.idle();
        let mut parser = SseParser::new();
        let mut answered = false;
        loop {
            let next = async {
                match idle {
                    None => Ok(response.chunk().await),
                    Some(idle) => tokio::time::timeout(idle, response.chunk()).await,
                }
            };
            let chunk = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Ended::Aborted),
                chunk = next => chunk,
            };
            let chunk = match chunk {
                // Once the stop reason is in, the reply is whole: a quiet or broken connection after it is
                // the server's way of ending the stream.
                Err(_) | Ok(Err(_)) if wire.stopped() => return Ok(Ended::Eof),
                Err(_) => return Err(self.timeout_failure(Cause::Idle(self.model.idle_timeout_s))),
                Ok(Err(e)) => return Err(self.connect_error(e)),
                // A proxy or server that accepts and then closes has not answered: the same as no connection.
                Ok(Ok(None)) if !answered => return Err(self.empty_stream()),
                Ok(Ok(None)) => return Ok(Ended::Eof),
                Ok(Ok(Some(chunk))) => chunk,
            };
            for event in parser.push(&chunk) {
                answered = true;
                // A cancel from inside `on_event` takes effect before the next event of the same chunk.
                if cancel.is_cancelled() {
                    return Ok(Ended::Aborted);
                }
                if wire.push(&event, on_event)? {
                    return Ok(Ended::Done);
                }
            }
        }
    }

    /// A stream that ended cleanly before any event.
    fn empty_stream(&self) -> Failure {
        let text = format!("{}: the server closed the stream before any event", self.shown_url());
        Failure::from(ProviderError::Connect(text))
    }

    /// The URL and the whole source chain: reqwest's own text says only "error sending request".
    fn connect_error(&self, error: reqwest::Error) -> Failure {
        let error = error.without_url();
        let mut text = error.to_string();
        let mut source = std::error::Error::source(&error);
        while let Some(inner) = source {
            let part = inner.to_string();
            if !text.ends_with(&part) {
                text = format!("{text}: {part}");
            }
            source = inner.source();
        }
        Failure::from(ProviderError::Connect(format!("{}: {text}", self.shown_url())))
    }
}

/// The request body of `request` for `model`. Deterministic: it depends on nothing but its arguments.
pub fn request_body(model: &ModelConfig, request: &Request) -> Value {
    match model.api {
        Api::Openai => openai::request_body(model, request),
        Api::Anthropic | Api::AnthropicOauth => anthropic::request_body(model, request),
    }
}

/// The bytes sent to the server and hashed into the log: `serde_json::to_vec` of `body`. Without
/// serde_json's `preserve_order` feature (not enabled in this workspace) objects are `BTreeMap`s, so keys
/// come out sorted and the same body always gives the same bytes.
pub fn body_bytes(body: &Value) -> Vec<u8> {
    serde_json::to_vec(body).unwrap_or_default()
}
