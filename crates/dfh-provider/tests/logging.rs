//! The API key never reaches the diagnostics. This is the only test of its binary: a scoped subscriber
//! and the callsite interest cache do not mix with tests running in parallel threads.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use dfh_provider::testkit::{FakeServer, Reply};
use dfh_provider::{Api, Block, Client, Message, ModelConfig, Request};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

#[tokio::test]
async fn the_api_key_is_never_logged() {
    const KEY: &str = "sk-very-secret-0123456789";
    let capture = Capture::default();
    let subscriber =
        tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_writer(capture.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    for api in [Api::Openai, Api::Anthropic] {
        let server = FakeServer::start(vec![
            Reply::Text("a".into()),
            Reply::Raw { status: 401, headers: vec![], body: "no".into() },
            // Retried at once, which logs the error with its body.
            Reply::Raw { status: 503, headers: vec![("retry-after".into(), "0".into())], body: format!("busy {KEY}") },
            Reply::Text("b".into()),
        ])
        .await;
        let model = ModelConfig {
            name: "m".into(),
            api,
            base_url: server.url(),
            model: "m".into(),
            context_window: 1000,
            max_tokens: 100,
            images: false,
            api_key: Some(KEY.into()),
            idle_timeout_s: 30,
            proxy: None,
            sampling: serde_json::Map::new(),
        };
        let client = Client::new(&model).unwrap();
        let request = Request {
            system: "S".into(),
            messages: vec![Message::User { content: vec![Block::Text { text: "hi".into() }] }],
            tools: vec![],
        };
        let body = client.body(&request);
        client.send(&body, &CancellationToken::new(), &mut |_| {}).await.unwrap();
        assert!(client.send(&body, &CancellationToken::new(), &mut |_| {}).await.is_err());
        client.send(&body, &CancellationToken::new(), &mut |_| {}).await.unwrap();
        client.server_info().await;
        let sent = server.raw_requests();
        assert_eq!(sent.len(), 5, "{api:?}: the model requests and the question for the models");
        assert!(
            sent.iter().all(|r| r.header("authorization").or(r.header("x-api-key")).is_some_and(|v| v.contains(KEY))),
            "{api:?}: the key was sent"
        );
        assert!(!format!("{model:?}").contains(KEY));
    }
    let logged = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logged.matches("model request answered").count(),
        8,
        "something was logged for both formats: {logged:?}"
    );
    assert_eq!(logged.matches("busy [api key]").count(), 2, "the retried error was logged: {logged:?}");
    assert!(!logged.contains(KEY), "the key is in the log");
}
