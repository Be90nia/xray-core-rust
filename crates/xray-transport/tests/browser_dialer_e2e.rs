#![cfg(feature = "browser-dialer")]
//! End-to-end acceptance for GH #436 / bd iuhx4 browser dialer lifecycle:
//! real HTTP page -> WebSocket -> browser pool -> target WS/TCP dial,
//! empty-pool wait/deadline/cancel, exact path/token rejection, stale browser
//! retry, and close/reload cleanup without residual listeners/sessions/tasks.
#![allow(clippy::disallowed_methods)] // test harness: tokio::spawn/timers/sleep + deadline timing

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};
use xray_transport::browser_dialer::{
    BrowserDialer, BrowserDialerConfig, BrowserDialerError, HANDSHAKE_TIMEOUT,
};

type ClientWs = WebSocketStream<TcpStream>;

fn config() -> BrowserDialerConfig {
    BrowserDialerConfig { listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))) }
}

fn config_addr(addr: SocketAddr) -> BrowserDialerConfig {
    BrowserDialerConfig { listen: Some(addr) }
}

fn ws_url(addr: SocketAddr, token: &str) -> String {
    format!("ws://{addr}/websocket?token={token}")
}

async fn wait_until<F: FnMut() -> bool>(mut predicate: F, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        loop {
            if predicate() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

async fn raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .expect("tcp connect timeout")
        .expect("tcp connect");
    stream.write_all(request.as_bytes()).await.expect("write request");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("http response timeout")
        .expect("read response");
    String::from_utf8_lossy(&response).into_owned()
}

async fn browser_connect_raw(addr: SocketAddr, token: &str) -> ClientWs {
    let tcp = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .expect("tcp connect timeout")
        .expect("tcp connect");
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio_tungstenite::client_async(ws_url(addr, token), tcp),
    )
    .await
    .expect("ws handshake timeout")
    .expect("ws handshake");
    ws
}

async fn expect_browser_closed(ws: &mut ClientWs) {
    let outcome = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await;
    assert_eq!(outcome, Ok(true), "browser websocket must be closed by the service");
}

async fn assert_connection_refused(addr: SocketAddr) {
    // Windows loopback reports refused only after the first SYN retransmit
    // (~2s), so allow enough time to observe the refusal.
    match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await {
        Ok(Err(_)) => {},
        Ok(Ok(_)) => panic!("listener still accepting on {addr}"),
        Err(_) => panic!("connect attempt to {addr} timed out"),
    }
}

fn extract_page_token(page: &str) -> String {
    let marker = "/websocket?token=";
    let start = page.find(marker).expect("page must embed websocket url") + marker.len();
    let token: String =
        page[start..].chars().take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '-').collect();
    assert_eq!(token.len(), 36, "embedded uuid token: {token:?}");
    token
}

async fn spawn_ws_echo() -> SocketAddr {
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.expect("bind echo");
    let addr = listener.local_addr().expect("echo local addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut input) = ws.split();
                while let Some(Ok(message)) = input.next().await {
                    if message.is_text() || message.is_binary() {
                        if sink.send(message).await.is_err() {
                            break;
                        }
                    } else if message.is_close() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn fake_browser_ws(
    addr: SocketAddr,
    token: String,
    target_addr: SocketAddr,
    target_path: &'static str,
    expected_protocol: Option<&'static str>,
) {
    let target_url = format!("ws://{target_addr}{target_path}");
    let mut ws = browser_connect_raw(addr, &token).await;
    let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("task dispatch timeout")
        .expect("task message")
        .expect("task frame");
    let task: serde_json::Value =
        serde_json::from_str(message.to_text().expect("task text")).expect("task json");
    assert_eq!(task["method"], "WS");
    assert_eq!(task["url"], target_url);
    assert_eq!(task["streamResponse"], true);
    match expected_protocol {
        Some(protocol) => assert_eq!(task["extra"]["protocol"], protocol),
        None => assert!(task["extra"].get("protocol").is_none()),
    }
    let upstream_tcp =
        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(target_addr))
            .await
            .expect("upstream connect timeout")
            .expect("upstream connect");
    let (mut upstream, _) = tokio_tungstenite::client_async(target_url.as_str(), upstream_tcp)
        .await
        .expect("upstream ws handshake");
    ws.send(Message::Text("ok".into())).await.expect("send ok");
    loop {
        tokio::select! {
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    if upstream.send(Message::Text(text)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Binary(bytes))) => {
                    if upstream.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
            outgoing = upstream.next() => match outgoing {
                Some(Ok(message)) if message.is_text() || message.is_binary() => {
                    if ws.send(message).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

async fn fake_browser_ack_ws(addr: SocketAddr, token: String, expected_url: &'static str) {
    let mut ws = browser_connect_raw(addr, &token).await;
    let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("task dispatch timeout")
        .expect("task message")
        .expect("task frame");
    let task: serde_json::Value =
        serde_json::from_str(message.to_text().expect("task text")).expect("task json");
    assert_eq!(task["method"], "WS");
    assert_eq!(task["url"], expected_url);
    ws.send(Message::Text("ok".into())).await.expect("send ok");
    expect_browser_closed(&mut ws).await;
}

#[tokio::test]
async fn page_route_serves_embedded_html_and_rejects_path_token_lookalikes() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let token = dialer.csrf_token().expect("csrf token");

    let page =
        raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(page.starts_with("HTTP/1.1 200 OK\r\n"), "{page}");
    assert!(page.contains("Content-Type: text/html"), "{page}");
    assert!(page.contains(&format!("/websocket?token={token}")), "{page}");
    assert!(!page.contains("token=csrfToken"), "token placeholder must be substituted");
    assert_eq!(extract_page_token(&page), token);
    assert_eq!(dialer.html_page().as_deref(), page.split("\r\n\r\n").nth(1));

    for path in ["/websocket/", "/foo/websocket", "/WebSocket", "/index.html"] {
        let response = raw_http(
            addr,
            &format!(
                "GET {path}?token={token} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "path lookalike {path} must be 404, got {response}"
        );
    }

    let upgrade_headers = concat!(
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
        "\r\n",
    );
    let lookalikes = [
        format!("/websocket?token={token}x"),
        format!("/websocket?token=x{token}"),
        format!("/websocket?x=token={token}"),
        format!("/websocket?tok={token}"),
        format!("/websocket?token={token}&token={token}"),
        format!("/websocket?token={token}&%74oken={token}"),
        "/websocket".to_string(),
        format!("/websocket/?token={token}"),
        format!("/WebSocket?token={token}"),
        format!("/foo/websocket?token={token}"),
        format!("/websocket?token={token}%2F"),
        "/websocket?token=%7Btoken}".to_string(),
    ];
    for target in lookalikes {
        let response = raw_http(
            addr,
            &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{upgrade_headers}"),
        )
        .await;
        assert!(
            !response.starts_with("HTTP/1.1 101 "),
            "lookalike target {target} must not upgrade: {response}"
        );
        assert!(
            response.starts_with("HTTP/1.1 403 ")
                || response.starts_with("HTTP/1.1 404 ")
                || response.starts_with("HTTP/1.1 400 "),
            "lookalike target {target} must be rejected explicitly, got {response}"
        );
    }

    // Exact route + exact token parameter upgrades and enters the pool.
    let mut ws = browser_connect_raw(addr, &token).await;
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 1 && dialer.stats().pooled_connections == 1,
            Duration::from_secs(2)
        )
        .await
    );
    // Service close closes pooled browser sessions as well.
    dialer.close().await.expect("close dialer");
    expect_browser_closed(&mut ws).await;
    assert!(dialer.stats().closed);
}

#[tokio::test]
async fn page_to_websocket_to_pool_to_target_websocket_end_to_end() {
    let echo_addr = spawn_ws_echo().await;
    let target_url = format!("ws://{echo_addr}/echo");
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");

    // Token comes from the served page exactly as the embedded browser JS uses it.
    let page =
        raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    let token = extract_page_token(&page);
    let fake = tokio::spawn(fake_browser_ws(
        addr,
        token,
        echo_addr,
        "/echo",
        Some("ZWFybHk"), // base64url(no-pad) of b"early"
    ));

    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        dialer.dial_ws_with_timeout(&target_url, b"early", Duration::from_secs(3)),
    )
    .await
    .expect("dial timeout")
    .expect("dial ws through browser");

    stream.send(Message::Text("ping".into())).await.expect("send through browser tunnel");
    let echoed = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("echo timeout")
        .expect("echo message")
        .expect("echo frame");
    assert_eq!(echoed, Message::Text("ping".into()));
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), fake)
        .await
        .expect("fake browser exit timeout")
        .expect("fake browser task");

    assert!(
        wait_until(
            || dialer.stats().active_sessions == 0 && dialer.stats().pooled_connections == 0,
            Duration::from_secs(2)
        )
        .await
    );
    dialer.close().await.expect("close dialer");
}

#[tokio::test]
async fn empty_pool_waits_for_browser_and_cancels_on_deadline_and_drop() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let token = dialer.csrf_token().expect("token");

    // Deadline: empty pool waits until timeout instead of returning NoConnection immediately.
    let started = Instant::now();
    let err = dialer
        .dial_ws_with_timeout("ws://unused.invalid/x", b"", Duration::from_millis(150))
        .await
        .expect_err("empty pool must time out");
    assert!(matches!(err, BrowserDialerError::Timeout), "got {err:?}");
    assert!(started.elapsed() >= Duration::from_millis(100), "returned before deadline");
    assert_eq!(dialer.stats().waiters, 0, "timed-out waiter removed");

    // External cancellation drops the waiter immediately.
    let canceled_dialer = dialer.clone();
    let canceled = tokio::spawn(async move {
        canceled_dialer
            .dial_ws_with_timeout("ws://unused.invalid/x", b"", Duration::from_secs(5))
            .await
    });
    assert!(wait_until(|| dialer.stats().waiters == 1, Duration::from_secs(2)).await);
    canceled.abort();
    let _ = canceled.await;
    assert!(wait_until(|| dialer.stats().waiters == 0, Duration::from_secs(2)).await);

    // A late browser wakes a blocked dial (no busy poll / immediate NoConnection).
    let late_dialer = dialer.clone();
    let dial = tokio::spawn(async move {
        late_dialer.dial_ws_with_timeout("ws://late.invalid/x", b"", Duration::from_secs(3)).await
    });
    assert!(wait_until(|| dialer.stats().waiters == 1, Duration::from_secs(2)).await);
    let fake = tokio::spawn(fake_browser_ack_ws(addr, token, "ws://late.invalid/x"));
    let stream = tokio::time::timeout(Duration::from_secs(3), dial)
        .await
        .expect("dial join timeout")
        .expect("dial task")
        .expect("late browser dial");
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), fake)
        .await
        .expect("fake browser exit timeout")
        .expect("fake browser");
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 0 && dialer.stats().pooled_connections == 0,
            Duration::from_secs(2)
        )
        .await
    );
    dialer.close().await.expect("close dialer");
}

#[tokio::test]
async fn stale_pooled_browser_is_retired_by_identity_and_next_browser_succeeds() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let token = dialer.csrf_token().expect("token");

    let stale = browser_connect_raw(addr, &token).await;
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 1 && dialer.stats().pooled_connections == 1,
            Duration::from_secs(2)
        )
        .await
    );
    // Force RST on close so the server-side pooled write/read observes a dead peer.
    socket2::SockRef::from(stale.get_ref()).set_linger(Some(Duration::ZERO)).expect("set linger 0");
    drop(stale);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let fake = tokio::spawn(fake_browser_ack_ws(addr, token, "ws://stale-retry.invalid/x"));
    assert!(
        wait_until(|| dialer.stats().pooled_connections == 2, Duration::from_secs(2)).await,
        "stale + live browsers queued"
    );

    let stream = tokio::time::timeout(
        Duration::from_secs(3),
        dialer.dial_ws_with_timeout("ws://stale-retry.invalid/x", b"", Duration::from_secs(3)),
    )
    .await
    .expect("dial timeout")
    .expect("dial must retry stale candidate and use live browser");
    assert_eq!(dialer.stats().active_sessions, 1, "only live leased session remains");
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), fake)
        .await
        .expect("fake browser exit timeout")
        .expect("fake browser");
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 0 && dialer.stats().pooled_connections == 0,
            Duration::from_secs(2)
        )
        .await
    );
    dialer.close().await.expect("close dialer");
}

#[tokio::test]
async fn get_stream_task_and_packet_tasks_close_sessions_explicitly() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let token = dialer.csrf_token().expect("token");

    // GET streaming task: referrer/headers/cookies mapping + stream body.
    let get_uri = "https://example.invalid/get";
    let get_dialer = dialer.clone();
    let get_token = token.clone();
    let get_browser = tokio::spawn(async move {
        let mut ws = browser_connect_raw(addr, &get_token).await;
        let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("get task timeout")
            .expect("get task message")
            .expect("get task frame");
        let task: serde_json::Value =
            serde_json::from_str(message.to_text().expect("task text")).expect("task json");
        assert_eq!(task["method"], "GET");
        assert_eq!(task["url"], get_uri);
        assert_eq!(task["streamResponse"], true);
        assert_eq!(task["extra"]["referrer"], "https://ref.example/path");
        assert_eq!(task["extra"]["headers"]["X-Test"], "v");
        assert!(task["extra"]["headers"].get("Referer").is_none());
        assert_eq!(task["extra"]["cookies"]["sid"], "abc");
        ws.send(Message::Text("ok".into())).await.expect("get ok");
        ws.send(Message::Binary(b"get-body".to_vec().into())).await.expect("get body");
        expect_browser_closed(&mut ws).await;
    });
    let mut headers = HashMap::new();
    headers.insert("Referer".to_string(), "https://ref.example/path".to_string());
    headers.insert("X-Test".to_string(), "v".to_string());
    let mut cookies = HashMap::new();
    cookies.insert("sid".to_string(), "abc".to_string());
    let mut stream = get_dialer
        .dial_get_with_timeout(get_uri, headers, cookies, Duration::from_secs(3))
        .await
        .expect("dial_get");
    let body = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("get body timeout")
        .expect("get body message")
        .expect("get body frame");
    assert_eq!(body, Message::Binary(b"get-body".to_vec().into()));
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), get_browser)
        .await
        .expect("get browser exit timeout")
        .expect("get browser");
    assert!(wait_until(|| dialer.stats().active_sessions == 0, Duration::from_secs(2)).await);

    // POST packet task: initial ok -> payload binary -> final ok -> explicit close.
    let post_uri = "https://example.invalid/post";
    let packet_token = token.clone();
    let packet_browser = tokio::spawn(async move {
        let mut ws = browser_connect_raw(addr, &packet_token).await;
        let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("post task timeout")
            .expect("post task message")
            .expect("post task frame");
        let task: serde_json::Value =
            serde_json::from_str(message.to_text().expect("task text")).expect("task json");
        assert_eq!(task["method"], "POST");
        assert_eq!(task["url"], post_uri);
        assert_eq!(task["streamResponse"], false);
        ws.send(Message::Text("ok".into())).await.expect("post initial ok");
        let payload = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("payload timeout")
            .expect("payload message")
            .expect("payload frame");
        assert_eq!(payload, Message::Binary(b"hello".to_vec().into()));
        ws.send(Message::Text("ok".into())).await.expect("post final ok");
        expect_browser_closed(&mut ws).await;
    });
    dialer
        .dial_packet_with_timeout(
            "POST",
            post_uri,
            HashMap::new(),
            HashMap::new(),
            b"hello",
            Duration::from_secs(3),
        )
        .await
        .expect("dial_packet success");
    tokio::time::timeout(Duration::from_secs(2), packet_browser)
        .await
        .expect("packet browser exit timeout")
        .expect("packet browser");
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 0 && dialer.stats().pooled_connections == 0,
            Duration::from_secs(2)
        )
        .await
    );

    // Rejected packet task: browser replies "fail"; session is retired/closed.
    let fail_uri = "https://example.invalid/fail";
    let reject_token = token.clone();
    let reject_browser = tokio::spawn(async move {
        let mut ws = browser_connect_raw(addr, &reject_token).await;
        let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("fail task timeout")
            .expect("fail task message")
            .expect("fail task frame");
        let task: serde_json::Value =
            serde_json::from_str(message.to_text().expect("task text")).expect("task json");
        assert_eq!(task["url"], fail_uri);
        ws.send(Message::Text("ok".into())).await.expect("fail initial ok");
        let payload = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("fail payload timeout")
            .expect("fail payload message")
            .expect("fail payload frame");
        assert_eq!(payload, Message::Binary(b"x".to_vec().into()));
        ws.send(Message::Text("fail".into())).await.expect("send fail");
        expect_browser_closed(&mut ws).await;
    });
    let err = dialer
        .dial_packet_with_timeout(
            "PUT",
            fail_uri,
            HashMap::new(),
            HashMap::new(),
            b"x",
            Duration::from_secs(3),
        )
        .await
        .expect_err("rejected task must fail");
    assert!(
        matches!(&err, BrowserDialerError::TaskRejected(reason) if reason == "fail"),
        "got {err:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), reject_browser)
        .await
        .expect("reject browser exit timeout")
        .expect("reject browser");
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 0 && dialer.stats().pooled_connections == 0,
            Duration::from_secs(2)
        )
        .await
    );
    dialer.close().await.expect("close dialer");
}

#[tokio::test]
async fn same_addr_reload_rotates_token_closes_old_sessions_and_wakes_waiters() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let old_token = dialer.csrf_token().expect("token");

    // Empty-pool waiter must be woken with Closed on reload.
    let wait_dialer = dialer.clone();
    let waiter = tokio::spawn(async move {
        wait_dialer
            .dial_ws_with_timeout("ws://waiter.invalid/x", b"", Duration::from_secs(10))
            .await
    });
    assert!(wait_until(|| dialer.stats().waiters == 1, Duration::from_secs(2)).await);

    dialer.reload(config_addr(addr)).await.expect("same-addr reload");
    assert_eq!(dialer.local_addr(), Some(addr), "same-address listener stays bound");
    let new_token = dialer.csrf_token().expect("new token");
    assert_ne!(new_token, old_token, "reload rotates CSRF token");
    let waiter_result = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter wake timeout")
        .expect("waiter task");
    assert!(matches!(waiter_result, Err(BrowserDialerError::Closed)), "{waiter_result:?}");
    assert!(wait_until(|| dialer.stats().waiters == 0, Duration::from_secs(2)).await);

    // Old token rejected on the same listener; new page/token works.
    let response = raw_http(
        addr,
        &format!(
            "GET /websocket?token={old_token} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{response}");
    let page =
        raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(page.contains(&format!("/websocket?token={new_token}")), "{page}");
    assert!(!page.contains(&old_token));

    // Old browser session is closed by the reload; new generation starts empty.
    let mut old_browser = browser_connect_raw(addr, &new_token).await;
    assert!(wait_until(|| dialer.stats().active_sessions == 1, Duration::from_secs(2)).await);
    dialer.reload(config_addr(addr)).await.expect("second same-addr reload");
    expect_browser_closed(&mut old_browser).await;
    let stats = dialer.stats();
    assert_eq!(stats.active_sessions, 0, "old pooled session removed");
    assert_eq!(stats.pooled_connections, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.generation_tasks, 0);
    assert_eq!(stats.listener_tasks, 1, "only the surviving listener accept task");
    assert!(!stats.closed);

    dialer.close().await.expect("close dialer");
    let closed = dialer.stats();
    assert!(closed.closed);
    assert_eq!(closed.active_sessions, 0);
    assert_eq!(closed.pooled_connections, 0);
    assert_eq!(closed.waiters, 0);
    assert_eq!(closed.listener_tasks, 0);
    assert_eq!(closed.generation_tasks, 0);
}

#[tokio::test]
async fn addr_reload_moves_listener_and_close_leaves_no_listener_session_or_task() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let old_addr = dialer.local_addr().expect("listener addr");
    let old_token = dialer.csrf_token().expect("token");
    let mut old_browser = browser_connect_raw(old_addr, &old_token).await;
    assert!(
        wait_until(
            || dialer.stats().active_sessions == 1 && dialer.stats().pooled_connections == 1,
            Duration::from_secs(2)
        )
        .await
    );

    dialer.reload(config()).await.expect("addr reload");
    let new_addr = dialer.local_addr().expect("new listener addr");
    assert_ne!(new_addr, old_addr, "reload with :0 must move the listener");
    let new_token = dialer.csrf_token().expect("new token");
    assert_ne!(new_token, old_token);

    // Old listener stopped; old browser session closed; new listener serves new token only.
    assert_connection_refused(old_addr).await;
    expect_browser_closed(&mut old_browser).await;
    let stats = dialer.stats();
    assert_eq!(stats.active_sessions, 0);
    assert_eq!(stats.pooled_connections, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.generation_tasks, 0);
    assert_eq!(stats.listener_tasks, 1, "new listener accept loop");

    let old_token_resp = raw_http(
        new_addr,
        &format!(
            "GET /websocket?token={old_token} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
    )
    .await;
    assert!(old_token_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{old_token_resp}");
    let page =
        raw_http(new_addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(page.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(page.contains(&format!("/websocket?token={new_token}")));

    // Lease a real browser stream, then close: leased stream and browser session must close.
    let fake = tokio::spawn(fake_browser_ack_ws(new_addr, new_token, "ws://close-test.invalid/x"));
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        dialer.dial_ws_with_timeout("ws://close-test.invalid/x", b"", Duration::from_secs(3)),
    )
    .await
    .expect("dial timeout")
    .expect("dial through new browser");
    assert_eq!(dialer.stats().active_sessions, 1);

    dialer.close().await.expect("close dialer");
    let closed_frame = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("leased stream close timeout");
    assert!(
        matches!(closed_frame, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
        "leased stream must be closed by service close: {closed_frame:?}"
    );
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), fake)
        .await
        .expect("fake browser exit timeout")
        .expect("fake browser");

    let closed = dialer.stats();
    assert!(closed.closed);
    assert_eq!(closed.active_sessions, 0);
    assert_eq!(closed.pooled_connections, 0);
    assert_eq!(closed.waiters, 0);
    assert_eq!(closed.listener_tasks, 0);
    assert_eq!(closed.generation_tasks, 0);
    assert_connection_refused(new_addr).await;
    assert!(!dialer.is_active());
    let err = dialer
        .dial_ws_with_timeout("ws://after-close.invalid/x", b"", Duration::from_millis(100))
        .await
        .expect_err("dial after close must fail");
    assert!(matches!(err, BrowserDialerError::Closed), "{err:?}");
    dialer.close().await.expect("close is idempotent");
    assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(4));
}

#[tokio::test]
async fn incomplete_http_client_is_closed_at_handshake_deadline() {
    let dialer = BrowserDialer::start(config()).await.expect("start dialer");
    let addr = dialer.local_addr().expect("listener addr");
    let mut tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n").await.expect("partial head");
    let mut buf = [0u8; 32];
    let read = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut buf))
        .await
        .expect("server must close incomplete client at handshake deadline");
    assert_eq!(read.unwrap_or(0), 0, "incomplete client is closed without response");
    let page =
        raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(page.starts_with("HTTP/1.1 200 OK\r\n"));
    dialer.close().await.expect("close dialer");
}
