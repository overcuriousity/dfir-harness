//! The model client: one place that makes a request and one that reads its stream.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::{ProviderError, Result};
use crate::sse::{SseEvent, SseParser};
use crate::types::{Api, Message, ModelConfig, Request, StreamEvent};
use crate::{anthropic, openai};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const INFO_TIMEOUT: Duration = Duration::from_secs(5);
/// The API version of every Anthropic request (D23).
const ANTHROPIC_VERSION: &str = "2026-10-21";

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
            Api::Anthropic => Wire::Anthropic(anthropic::Stream::new(model)),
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
}

/// A client for one configured model.
pub struct Client {
    http: reqwest::Client,
    model: ModelConfig,
    auth: Option<HeaderValue>,
}

impl Client {
    /// Builds the client. It ignores the proxy variables of the environment and uses a proxy only when the
    /// model names one; TLS goes through `rustls` with the `ring` provider (D22).
    pub fn new(model: &ModelConfig) -> Result<Client> {
        // An error means a provider is already installed, which is what is wanted.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = reqwest::Client::builder().no_proxy().connect_timeout(CONNECT_TIMEOUT);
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
                    Api::Openai => format!("Bearer {key}"),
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
    /// what has arrived with `stop: Aborted`.
    pub async fn send(
        &self,
        body: &Value,
        cancel: &CancellationToken,
        on_event: &mut (dyn FnMut(StreamEvent) + Send),
    ) -> Result<Message> {
        let bytes = body_bytes(body);
        // Retry, overflow detection and their `Retry` events wrap this call.
        self.attempt(bytes, cancel, on_event).await
    }

    /// `GET {base_url}/models` with the same authorisation: the parsed answer, or `None` on any failure.
    pub async fn server_info(&self) -> Option<Value> {
        let request = self.http.get(self.url("models")).timeout(INFO_TIMEOUT);
        let response = self.authorize(request).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        serde_json::from_slice(&response.bytes().await.ok()?).ok()
    }

    /// The key and, for Anthropic, the API version.
    fn authorize(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(auth) = &self.auth {
            let name = match self.model.api {
                Api::Openai => AUTHORIZATION,
                Api::Anthropic => HeaderName::from_static("x-api-key"),
            };
            request = request.header(name, auth.clone());
        }
        if self.model.api == Api::Anthropic {
            request = request.header("anthropic-version", ANTHROPIC_VERSION);
        }
        request
    }

    /// The path of the streaming endpoint.
    fn endpoint(&self) -> &'static str {
        match self.model.api {
            Api::Openai => "chat/completions",
            Api::Anthropic => "messages",
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.model.base_url.trim_end_matches('/'))
    }

    /// One request and one stream read.
    async fn attempt(
        &self,
        bytes: Vec<u8>,
        cancel: &CancellationToken,
        on_event: &mut (dyn FnMut(StreamEvent) + Send),
    ) -> Result<Message> {
        let mut stream = Wire::new(&self.model);
        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return stream.finish(Ended::Aborted),
            response = self.request(bytes) => response?,
        };
        let ended = self.read_stream(response, cancel, |event| stream.push(&event, on_event)).await?;
        stream.finish(ended)
    }

    /// Makes the request; a non-2xx answer is a `Status` error carrying the start of its body.
    async fn request(&self, bytes: Vec<u8>) -> Result<reqwest::Response> {
        let url = self.url(self.endpoint());
        let request = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "text/event-stream")
            .body(bytes);
        let response = self.authorize(request).send().await.map_err(|e| connect_error(&url, e))?;
        let status = response.status();
        tracing::debug!(%url, status = status.as_u16(), "model request answered");
        if status.is_success() {
            return Ok(response);
        }
        let body = match tokio::time::timeout(INFO_TIMEOUT, response.text()).await {
            Ok(Ok(text)) => text,
            _ => String::new(),
        };
        Err(ProviderError::Status { code: status.as_u16(), body: openai::clip(&body, openai::ERROR_TEXT_MAX) })
    }

    /// Reads the response body as events until `handle` says stop, the server closes, `cancel` fires, or no
    /// data comes for `idle_timeout_s` seconds (0: no limit).
    async fn read_stream(
        &self,
        mut response: reqwest::Response,
        cancel: &CancellationToken,
        mut handle: impl FnMut(SseEvent) -> Result<bool>,
    ) -> Result<Ended> {
        let idle = Duration::from_secs(self.model.idle_timeout_s);
        let mut parser = SseParser::new();
        loop {
            let next = async {
                if idle.is_zero() {
                    Ok(response.chunk().await)
                } else {
                    tokio::time::timeout(idle, response.chunk()).await
                }
            };
            let chunk = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Ended::Aborted),
                chunk = next => chunk,
            };
            let chunk = match chunk {
                Err(_) => {
                    return Err(ProviderError::Connect(format!(
                        "{}: no data for {} s",
                        self.url(self.endpoint()),
                        idle.as_secs()
                    )));
                }
                Ok(Err(e)) => return Err(connect_error(&self.url(self.endpoint()), e)),
                Ok(Ok(None)) => return Ok(Ended::Eof),
                Ok(Ok(Some(chunk))) => chunk,
            };
            for event in parser.push(&chunk) {
                if handle(event)? {
                    return Ok(Ended::Done);
                }
            }
        }
    }
}

fn connect_error(url: &str, error: reqwest::Error) -> ProviderError {
    ProviderError::Connect(format!("{url}: {}", error.without_url()))
}

/// The request body of `request` for `model`. Deterministic: it depends on nothing but its arguments.
pub fn request_body(model: &ModelConfig, request: &Request) -> Value {
    match model.api {
        Api::Openai => openai::request_body(model, request),
        Api::Anthropic => anthropic::request_body(model, request),
    }
}

/// The bytes sent to the server and hashed into the log: `serde_json::to_vec` of `body`. Without
/// serde_json's `preserve_order` feature (not enabled in this workspace) objects are `BTreeMap`s, so keys
/// come out sorted and the same body always gives the same bytes.
pub fn body_bytes(body: &Value) -> Vec<u8> {
    serde_json::to_vec(body).unwrap_or_default()
}
