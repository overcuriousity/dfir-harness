# Task 11 report: address classes, the proxy and the approval helper

## Built
- `crates/dfh-agent/src/netclass.rs`: `is_private`. IPv4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
  192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4 (includes
  broadcast). IPv6 with an embedded IPv4 address (compatible `::a.b.c.d` which covers `::` and `::1`, mapped
  `::ffff:`, translated `::ffff:0:`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is judged by that IPv4 address. Other
  IPv6: 64:ff9b:1::/48, 100::/64, 2001::/23 (Teredo, benchmarking, ORCHID...), 2001:db8::/32, 3fff::/20, fc00::/7,
  fe80::/9 (link-local and old site-local), ff00::/8. Metadata addresses fall under link-local / unique-local.
- `crates/dfh-agent/src/approval.rs`: `Question`, `QuestionKind` (serde, snake_case), `Answer`, `Approver`, `DenyAll`
  (I6); `ApprovalRecord` (keys of the I3 `approval` payload), `Asked`, `ask_and_log` (exact brief signature).
  `ask_and_log` asks, races `timeout` and `cancel`, writes one record, returns. Answer strings: once, directory,
  always, deny (with note), timeout, withdrawn. A dropped sender is a denial. An already-cancelled token records
  `withdrawn` without asking. `Asked::allowed_by` / `denied_by` give the `policy.by` values.
- `crates/dfh-agent/src/proxy.rs`: `ProxyConfig` (brief fields plus `question_id`, see Decisions), `Resolver`,
  `BoxFuture`, `system_resolver()` (`tokio::net::lookup_host`), `NetRecord` (keys of the I3 `net` payload), `Proxy`
  with `start(config) -> Result<Proxy>` and `stop(self).await`.
  - On tokio + httparse, no hyper. Head read is capped at 16 KiB and 30 s; garbage gets 400 as soon as httparse
    rejects it.
  - CONNECT `host:port` is tunnelled. Absolute-form `http://` is rewritten to origin form: client `Host` is replaced
    by the checked authority, hop-by-hop headers and the headers named in `Connection` are dropped, and
    `Connection: close` is set. Exactly one body is forwarded (Content-Length, or chunked through its last chunk and
    trailers). Bytes after it are never read, so a second request never reaches the origin. TE together with CL, a
    non-chunked final coding and conflicting CLs get 400. Origin-form, https:// absolute-form and user info get 400.
  - Decision: rules are loaded fresh per connection (a load error is a warning and means empty rules). First
    `decide(.., private: true)`: Deny (profile, mode_off) answers 403 before any lookup; Allow (a listed host) needs
    no question. A listed host is still resolved once to get an address. Otherwise it resolves once (an IP literal
    skips the resolver), sets `private = any(classify)`, and decides again. On Ask it sends a Question (`kind`
    Connect, `subject` "host:port" with brackets for IPv6, `detail {"addresses": [...]}`) through `ask_and_log` with
    `question_timeout` and the proxy's stop token. Directory/Always call `AllowFile::add(scope, Rule::Host)` on a
    blocking thread; an error is a `tracing::warn!` and the connection goes ahead.
  - It connects with `TcpStream::connect(SocketAddr)` to the first resolved address, the one recorded in
    `NetRecord.address`, and never resolves again. The resolve and connect steps each time out after 30 s.
  - Refusals: 403 with a one-line body that names the reason (a deny note is included); 400 for malformed input
    (by `invalid`); 408 for a head timeout; 502 `not_found` for a name that does not resolve; 502/504 for a connect
    failure (the record keeps the policy's allow).
  - Every connection writes exactly one `NetRecord` when it ends. Its bytes are counted as they are relayed, so a
    stopped tunnel still reports what it moved. `stop()` cancels a child of `config.cancel`, ends the accept loop and
    every tunnel/forward/question/head read, waits for each connection's record, then removes the socket file.
    Cancelling `config.cancel` (abort) does the same. A pending question then records `withdrawn`. `Drop` cancels
    without waiting.
- `error.rs`: `AgentError::ProxyListen { path, source }`.
- `lib.rs`: exports `is_private, Question, QuestionKind, Answer, Approver, DenyAll`. A `testkit` cargo feature
  (`pub mod testkit`) re-exports the crate-private items for `tests/proxy.rs`.
- `Cargo.toml`: `[features] testkit = []`; dev-dependency on itself with `testkit` (same pattern as dfh-session).

## RED / GREEN
RED, with the tests written before any implementation:
```
$ cargo test -p dfh-agent --test proxy
error[E0432]: unresolved import `dfh_agent::testkit`
error[E0432]: unresolved imports `dfh_agent::Answer`, `dfh_agent::Approver`, `dfh_agent::DenyAll`, `dfh_agent::Question`, `dfh_agent::QuestionKind`, `dfh_agent::is_private`
error: could not compile `dfh-agent` (test "proxy") due to 2 previous errors
```
GREEN:
```
$ cargo test -p dfh-agent
test result: ok. 27 passed   (unit: policy, allow, netclass 2, approval 4, proxy parsing 4)
test result: ok. 19 passed   (tests/proxy.rs)
```
Run 3 times in a row with no flakes; the proxy suite takes about 1 s. `cargo test --workspace` all ok;
`cargo clippy --workspace --all-targets --all-features -- -D warnings` clean; `cargo clippy -p dfh-agent -- -D warnings`
(no testkit) clean; `cargo fmt --all --check` clean; `cargo deny check` ok.

Mutation checks (each one reverted afterwards). Each made the named test fail:
- forwarding past an empty body or past Content-Length -> `a_second_request_on_the_same_connection_is_not_forwarded`.
  The first version of this test covered only the POST case and missed the empty-body mutation, so it now covers
  both.
- no `Connection: close`, or keeping the client `Host` -> `a_plain_http_request_is_forwarded_with_connection_close`
- tunnel ignoring stop -> `stopping_the_proxy_closes_open_tunnels`
- deciding before resolving as public -> 3 tests (denied/private/mixed)
- a second resolver call -> both resolve-once tests
- no byte count -> `every_connection_is_logged_with_bytes_and_duration`
- chunked body never ends -> `a_chunked_request_body_is_forwarded_to_its_end_and_no_further`

Tests in `tests/proxy.rs`: the 14 tests of the brief plus `allow_in_this_directory_writes_the_host_for_the_working_directory`,
`a_listed_name_is_allowed_before_it_is_resolved_and_still_resolved_once`, `a_question_withdrawn_by_cancel_is_logged_as_withdrawn`,
`a_chunked_request_body_is_forwarded_to_its_end_and_no_further`, `with_mode_off_or_the_triage_profile_every_connection_is_denied`.
They use real TCP origins on 127.0.0.1:0 and a real Unix socket in a tempdir. Only the resolver tests (mixed, resolve-once,
listed-name) and the public-host test (`classify = |_| false`) override the defaults.

## Decisions
- **`ProxyConfig.question_id: Arc<dyn Fn() -> String + Send + Sync>`, a field the brief does not have.** A
  `Question` carries its `a<N>` id (D10) before it is asked, and the RPC client answers by that id. The session's
  counter lives in the runner, so the proxy has to get ids from it. Task 13 passes a closure over the same counter it
  uses for exec questions.
- **Visibility:** `tests/proxy.rs` is an integration test and cannot reach `pub(crate)`. The items are `pub` inside
  private modules, and only `testkit` re-exports them. Without the feature they are unreachable, so `mod approval`
  and `mod proxy` carry `#[cfg_attr(not(feature = "testkit"), allow(dead_code))]` until the runner uses them. Task 13
  should remove those two attributes.
- `policy.by` choices: malformed or head-timeout -> `invalid`; a name that does not resolve -> `not_found`; stopped
  before a decision (during the head read, resolve or question) -> `withdrawn`; user deny -> `denied`; no answer ->
  `timeout`; approvals -> `approval_once|directory|always`; otherwise the `by` from `decide`.
- A connection closed before it sends any byte still gets a record (deny/invalid, no host).
- A tunnel ends when either direction reaches EOF, after passing that close on (shutdown of the other write half).
  A client that half-closes and then waits for data would lose the rest. TLS clients do not do this.
- The `Host` header is always replaced by the URL's authority (RFC 9112 for proxies). This prevents a vhost other
  than the checked name from being reached through an allowed address.
- `Proxy::start` is synchronous but must run inside a tokio runtime (it binds and spawns).
- `ask_and_log` records `withdrawn` without asking when `cancel` is already cancelled.

## Files changed
- crates/dfh-agent/src/netclass.rs (new)
- crates/dfh-agent/src/approval.rs (new)
- crates/dfh-agent/src/proxy.rs (new)
- crates/dfh-agent/tests/proxy.rs (new)
- crates/dfh-agent/src/lib.rs, crates/dfh-agent/src/error.rs, crates/dfh-agent/Cargo.toml, Cargo.lock

## Manifest checklist (99)
1-5, 7, 9 and 10 are UI items and do not apply. 6: comments say why, and only where needed. 8: the only outbound
connections are the proxy's, on behalf of a network call, gated by mode and policy. 11: green. 12: CHANGELOG is left
for the stage-2 changelog task, as in tasks 2-10.

## Concerns
- The 30 s head, resolve and connect timeouts are constants and are not tested, since a test would take 30 s. A
  silent client is covered only through `stop()`, in `stopping_the_proxy_closes_open_tunnels`.
- Two connections to the same unlisted host at the same moment ask two questions; there is no dedup.
- The response relay of a plain HTTP request has no idle timeout. An origin that never closes holds the connection
  until `stop()`, which ends each call's proxy anyway.
- There is no limit on concurrent connections per proxy; the call's pids/memory limits bound the client side.
- `AllowFile::load` runs on the async thread for each connection. It is a small file read; `add` runs on a blocking
  thread.

## Fix round 1 (review: smuggling through framing headers named in Connection)

### Changes (`crates/dfh-agent/src/proxy.rs`)
- **The client's framing headers are never forwarded.** `content-length` and `transfer-encoding` join the dropped
  list (renamed `DROPPED`), next to `host` and the hop-by-hop headers. After `Host`, the proxy writes its own
  framing from the parsed body: `Content-Length: <n>`, `Transfer-Encoding: chunked`, or nothing for no body. A token
  in `Connection` can now only remove headers that do not frame the body.
- **Content-Length:** each comma element must be ASCII digits only (no sign, `0x`, space or empty). Identical
  repeats are accepted and forwarded once. Conflicting values, or Content-Length together with Transfer-Encoding,
  get 400.
- **Transfer-Encoding:** only exactly `chunked` (one element, any case) is accepted. `gzip, chunked`, a repeated
  `chunked` and the like get 400. Before, I accepted any list ending in chunked; that is now refused.
- **Chunked body:** every line is checked and rewritten.
  - A line must end in CRLF and be at most 4 KiB; a bare CR or LF is refused.
  - The size must be hex digits only (no sign, no white space, at most u64).
  - Chunk extensions after `;` are tolerated but stripped: the proxy writes `<size:x>\r\n`.
  - The two bytes after each chunk's data must be CRLF.
  - Trailers (at most 64 lines) are read and checked but not forwarded; the body ends with `0\r\n\r\n`.
- **A body cut off mid-upload** (malformed, or ended before its declared end) gets 400 when no byte of the response
  has been relayed yet. The `net` record keeps `decision: "allow"` (the policy's decision on the connection) and gets
  `by: "invalid"`, a `policy.by` value from I3. An origin that stops reading mid-body does not count as a cut-off:
  the proxy stops uploading and keeps relaying what the origin answers.
- Body relay is now `relay_exact` / `relay_chunked`, which keep client-side errors (`Upload::Client`) apart from
  origin-side errors (`Upload::Origin`). The no-longer-needed `copy_counted`/`copy_chunked`/`copy_line` are folded
  into `pump` or removed.

### Covering tests (`crates/dfh-agent/tests/proxy.rs`; new `Origin::silent()` never answers, so a 400 cannot race a response)
- `a_framing_header_named_in_connection_still_frames_the_body`: the reviewer's two cases, CL and TE named in
  Connection. The framing header is in the forwarded head, and the smuggled request is only inside the body.
- `a_content_length_that_is_not_plain_digits_is_refused_and_a_repeated_one_is_sent_once`: `+44` and `0x2` get 400
  and never reach the origin; `2, 2` plus a second `2` is forwarded as a single `Content-Length: 2`.
- `a_transfer_encoding_other_than_chunked_alone_is_refused`: `gzip, chunked` and a repeated header.
- `a_malformed_chunked_body_is_answered_400_and_logged_as_invalid`: sign before the size, space before the size,
  data not followed by CRLF (`3\r\nabcXX0`), bare LF on the size line, bare LF on a trailer. Each gets 400 with
  record allow/invalid, and no byte after the fault reaches the origin.
- `a_body_that_ends_early_is_answered_400_and_logged_as_invalid`: Content-Length 10 with 3 bytes, then a half-close.
- `a_chunked_request_body_is_forwarded_to_its_end_and_no_further` now asserts that extensions and trailers are
  stripped (`4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n`).
- Unit test `ambiguous_body_framing_is_refused` extended (`+4`, `0x4`, blank, `4 4`, empty, overflow,
  `gzip, chunked`, `2, 2`).

### RED / GREEN
RED, with the tests written before the fix: `cargo test -p dfh-agent --test proxy` ->
`test result: FAILED. 18 passed; 6 failed` (the five new tests plus the stricter chunked test).
GREEN:
```
$ cargo test -p dfh-agent
test result: ok. 27 passed   (unit)
test result: ok. 24 passed   (tests/proxy.rs, ~1.4 s)
```
Three runs in a row, all green. `cargo clippy --workspace --all-targets --all-features -- -D warnings` clean;
`cargo clippy -p dfh-agent -- -D warnings` (no testkit) clean; `cargo fmt --all --check` clean;
`cargo test --workspace` all ok.

### Re-run of the reviewer's probes (scratchpad/probe, `cargo test -- --nocapture`)
- `Content-Length: +44` -> `400 Bad Request`, origin saw nothing.
- `Content-Length: 2, 2` -> origin saw a single `Content-Length: 2`, body `xy`.
- `+3\r\nabcXX0\r\n\r\n` -> `400`, origin saw only the head; record `decision: "allow", by: "invalid"`.
- probe2, `Connection: content-length`: the origin now sees `Content-Length: 44` in the head, and the would-be
  smuggled request is inside that 44-byte body.
- probe2, `Connection: transfer-encoding`: the origin sees `Transfer-Encoding: chunked`. The probe's chunk is 0x2c
  bytes, but the request is 45 bytes, so the byte after the data is not CRLF. The proxy cuts the body there and
  forwards nothing after it.
- All other probe lines are unchanged. Odd IPv4 spellings resolve to 127.0.0.1 and ask; user info and an oversized
  head get 400; an empty resolver result gets 502 `not_found`.
