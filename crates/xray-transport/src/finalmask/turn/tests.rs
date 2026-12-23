//! TURN 客户端行为测试：本地 fake TURN server（loopback）覆盖
//! Allocate 401 认证、权限、ChannelBind/ChannelData、共享 allocation、
//! 空闲释放、坏密码/死服务器/多服务器 failover 与 JSON 配置校验。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};

use super::{
    Config, Server,
    protocol::{
        ATTR_CHANNEL_NUMBER, ATTR_DATA, ATTR_ERROR_CODE, ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM,
        ATTR_USERNAME, ATTR_XOR_RELAYED_ADDRESS, AttrRef, AuthView, Class, METHOD_ALLOCATE,
        METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH, METHOD_SEND,
        Message, build_packet, check_integrity, encode_channel, is_channel_data, is_stun_message,
        long_term_key, new_txid, parse_channel, parse_peer, xor_address,
    },
};
use crate::finalmask::{Udpmask, build_udpmask_manager_from_json};

const TEST_USER: &str = "user";
const TEST_PASS: &str = "pass";
const TEST_DEST: &str = "127.0.0.1:9999";

#[derive(Debug, Clone, Copy, Default)]
struct Stats {
    allocate: usize,
    allocate_denied: usize,
    refresh: usize,
    permission: usize,
    channel_bind: usize,
    channel_data: usize,
    indications: usize,
}

struct FakeTurn {
    addr: SocketAddr,
    stats: Arc<Mutex<Stats>>,
    task: JoinHandle<()>,
}

impl FakeTurn {
    async fn start(user: &'static str, pass: &'static str) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let server = FakeServer {
            sock,
            user,
            realm: b"xray.test".to_vec(),
            nonce: b"nonce1".to_vec(),
            key: long_term_key(user, b"xray.test", pass),
            peer_chan: HashMap::new(),
            stats: Arc::clone(&stats),
        };
        #[allow(clippy::disallowed_methods, reason = "测试：TURN 假服务器运行任务")]
        let task = tokio::spawn(server.run());
        Self { addr, stats, task }
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }

    fn snapshot(&self) -> Stats {
        *self.stats.lock()
    }
}

impl Drop for FakeTurn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct FakeServer {
    sock: UdpSocket,
    user: &'static str,
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: [u8; 16],
    peer_chan: HashMap<SocketAddr, u16>,
    stats: Arc<Mutex<Stats>>,
}

impl FakeServer {
    async fn run(mut self) {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = self.sock.recv_from(&mut buf).await else {
                return;
            };
            let pkt = &buf[..n];
            if is_stun_message(pkt) {
                let Some(msg) = Message::decode(pkt) else {
                    continue;
                };
                if msg.typ.class == Class::Request {
                    self.handle_request(pkt, &msg, from).await;
                } else if msg.typ.class == Class::Indication && msg.typ.method == METHOD_SEND {
                    self.echo_indication(&msg, from).await;
                }
            } else if is_channel_data(pkt) {
                let Some((ch, data)) = parse_channel(pkt) else {
                    continue;
                };
                self.stats.lock().channel_data += 1;
                let frame = encode_channel(ch, data);
                let _ = self.sock.send_to(&frame, from).await;
            }
        }
    }

    async fn echo_indication(&self, msg: &Message, from: SocketAddr) {
        let Some(peer) = parse_peer(msg) else {
            return;
        };
        let Some(data) = msg.get(ATTR_DATA) else {
            return;
        };
        self.stats.lock().indications += 1;
        match self.peer_chan.get(&peer) {
            Some(&ch) => {
                let frame = encode_channel(ch, data);
                let _ = self.sock.send_to(&frame, from).await;
            },
            None => {
                let attrs = [AttrRef::Raw(ATTR_DATA, data), AttrRef::Peer(peer)];
                if let Ok(raw) =
                    build_packet(METHOD_DATA, Class::Indication, &new_txid(), &attrs, None, true)
                {
                    let _ = self.sock.send_to(&raw, from).await;
                }
            },
        }
    }

    fn auth_ok(&self, raw: &[u8], msg: &Message) -> bool {
        let Some(username) = msg.get(ATTR_USERNAME) else {
            return false;
        };
        let Some(realm) = msg.get(ATTR_REALM) else {
            return false;
        };
        username == self.user.as_bytes() && realm == self.realm && check_integrity(raw, &self.key)
    }

    async fn handle_request(&mut self, raw: &[u8], msg: &Message, from: SocketAddr) {
        let method = msg.typ.method;
        let txid = msg.txid;
        if !self.auth_ok(raw, msg) {
            self.stats.lock().allocate_denied += usize::from(method == METHOD_ALLOCATE);
            self.send_error(method, &txid, 4, 1, b"Unauthorized", from).await;
            return;
        }
        match method {
            METHOD_ALLOCATE => {
                self.stats.lock().allocate += 1;
                let relayed: SocketAddr = "127.0.0.1:5000".parse().unwrap();
                let relayed_value = xor_address(relayed, &txid);
                let lifetime = 600u32.to_be_bytes();
                let attrs = [
                    AttrRef::Raw(ATTR_XOR_RELAYED_ADDRESS, &relayed_value),
                    AttrRef::Raw(ATTR_LIFETIME, &lifetime),
                ];
                self.send_success(METHOD_ALLOCATE, &txid, &attrs, from).await;
            },
            METHOD_REFRESH => {
                self.stats.lock().refresh += 1;
                let lifetime = msg
                    .get(ATTR_LIFETIME)
                    .filter(|v| v.len() == 4)
                    .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
                    .unwrap_or(600);
                let life_bytes = lifetime.to_be_bytes();
                let attrs = [AttrRef::Raw(ATTR_LIFETIME, &life_bytes)];
                self.send_success(METHOD_REFRESH, &txid, &attrs, from).await;
            },
            METHOD_CREATE_PERMISSION => {
                self.stats.lock().permission += 1;
                self.send_success(METHOD_CREATE_PERMISSION, &txid, &[], from).await;
            },
            METHOD_CHANNEL_BIND => {
                let Some(chan_value) = msg.get(ATTR_CHANNEL_NUMBER) else {
                    return;
                };
                let Some(peer) = parse_peer(msg) else {
                    return;
                };
                if chan_value.len() != 4 {
                    return;
                }
                let ch = u16::from_be_bytes([chan_value[0], chan_value[1]]);
                self.stats.lock().channel_bind += 1;
                self.peer_chan.insert(peer, ch);
                self.send_success(METHOD_CHANNEL_BIND, &txid, &[], from).await;
            },
            _ => {},
        }
    }

    async fn send_success(
        &self,
        method: u16,
        txid: &[u8; 12],
        attrs: &[AttrRef<'_>],
        to: SocketAddr,
    ) {
        let auth = AuthView {
            key: &self.key,
            username: self.user,
            realm: &self.realm,
            nonce: &self.nonce,
        };
        if let Ok(raw) = build_packet(method, Class::Success, txid, attrs, Some(&auth), true) {
            let _ = self.sock.send_to(&raw, to).await;
        }
    }

    async fn send_error(
        &self,
        method: u16,
        txid: &[u8; 12],
        class: u8,
        number: u8,
        reason: &[u8],
        to: SocketAddr,
    ) {
        let mut err = vec![0, 0, class, number];
        err.extend_from_slice(reason);
        let attrs = [
            AttrRef::Raw(ATTR_ERROR_CODE, &err),
            AttrRef::Raw(ATTR_REALM, &self.realm),
            AttrRef::Raw(ATTR_NONCE, &self.nonce),
        ];
        if let Ok(raw) = build_packet(method, Class::Error, txid, &attrs, None, true) {
            let _ = self.sock.send_to(&raw, to).await;
        }
    }
}

async fn dummy_raw() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

fn config_for(srv: &FakeTurn, password: &str) -> Config {
    Config::new(
        vec![Server {
            server: srv.addr_string(),
            username: TEST_USER.into(),
            password: password.into(),
        }],
        2000,
        0,
        1,
        false,
    )
}

/// 经 JSON 注册路径（`build_udpmask_manager_from_json`）完成 3 次 echo 往返，
/// 覆盖 401 鉴权 → Allocate → CreatePermission → Send Indication → Data Indication。
#[tokio::test]
async fn echo_roundtrip_through_fake_turn() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let fm = serde_json::json!({
        "udp": [{
            "type": "turn",
            "settings": {
                "servers": [{
                    "server": srv.addr_string(),
                    "username": TEST_USER,
                    "password": TEST_PASS,
                }],
                "timeout": 2000,
                "idle": 1,
            }
        }]
    });
    let manager = build_udpmask_manager_from_json(Some(&fm)).expect("turn manager");
    assert_eq!(manager.udpmasks.len(), 1);
    let conn = manager.wrap_packet_conn_client(Box::new(dummy_raw().await)).expect("turn wrap");
    let dest: SocketAddr = TEST_DEST.parse().unwrap();
    let mut buf = [0u8; 2048];
    for i in 0..3 {
        let payload = format!("hello turn {i}");
        conn.send_to(payload.as_bytes(), dest).await.expect("send_to");
        let (n, from) = timeout(Duration::from_secs(3), conn.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .expect("recv_from");
        assert_eq!(&buf[..n], payload.as_bytes());
        assert_eq!(from, dest);
    }
    let stats = srv.snapshot();
    assert_eq!(stats.allocate, 1);
    assert!(stats.allocate_denied >= 1, "首次无认证 Allocate 必须收到 401");
    assert!(stats.permission >= 1);
    assert_eq!(stats.indications, 3);
    assert_eq!(stats.channel_bind, 0);
    // Go `conn.LocalAddr()`：relayed 地址优先
    assert_eq!(conn.local_addr().unwrap(), "127.0.0.1:5000".parse::<SocketAddr>().unwrap());
}

/// sent >= 4 触发异步 ChannelBind；绑定后写路径走 ChannelData（含 4 字节对齐），
/// 服务端回 ChannelData 经 by_chan 路由回包。
#[tokio::test]
async fn channel_bind_and_channel_data_after_four_sends() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let cfg = config_for(&srv, TEST_PASS);
    let conn = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let dest: SocketAddr = TEST_DEST.parse().unwrap();
    let mut buf = [0u8; 2048];
    for i in 0..5 {
        let payload = format!("pre-bind {i}");
        conn.send_to(payload.as_bytes(), dest).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), conn.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], payload.as_bytes());
    }
    let start = Instant::now();
    while srv.snapshot().channel_bind == 0 {
        assert!(start.elapsed() < Duration::from_secs(3), "channel bind not requested");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut saw_channel = false;
    for i in 0..12 {
        let payload = format!("post-bind {i}");
        conn.send_to(payload.as_bytes(), dest).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), conn.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], payload.as_bytes());
        if srv.snapshot().channel_data > 0 {
            saw_channel = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_channel, "channel bound peer 后续写入必须走 ChannelData");
}

/// noChannelBind：6 次收发不产生 ChannelBind/ChannelData，全部走 Send/Data 指示。
#[tokio::test]
async fn disable_channel_bind_keeps_indications() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let cfg = Config::new(
        vec![Server {
            server: srv.addr_string(),
            username: TEST_USER.into(),
            password: TEST_PASS.into(),
        }],
        2000,
        0,
        1,
        true,
    );
    let conn = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let dest: SocketAddr = TEST_DEST.parse().unwrap();
    let mut buf = [0u8; 256];
    for i in 0..6 {
        let payload = format!("indication {i}");
        conn.send_to(payload.as_bytes(), dest).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), conn.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], payload.as_bytes());
    }
    let stats = srv.snapshot();
    assert_eq!(stats.channel_bind, 0);
    assert_eq!(stats.channel_data, 0);
    assert_eq!(stats.indications, 6);
}

/// 两条 conn 共享单 allocation（refs 2→1→0）；refs 归零后 idle 计时到期由
/// refreshLoop 发 Refresh(0) 并关闭/从 entry 清除。
#[tokio::test]
async fn shared_allocation_and_idle_release() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let cfg = config_for(&srv, TEST_PASS);
    let first = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let second = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let dest: SocketAddr = TEST_DEST.parse().unwrap();
    let mut buf = [0u8; 64];
    first.send_to(b"one", dest).await.unwrap();
    timeout(Duration::from_secs(3), first.recv_from(&mut buf)).await.unwrap().unwrap();
    second.send_to(b"two", dest).await.unwrap();
    timeout(Duration::from_secs(3), second.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(srv.snapshot().allocate, 1, "同一 Config 的两条 conn 共享单一 allocation");
    let entry = {
        let guard = cfg.entry.lock();
        Arc::clone(guard.as_ref().expect("entry"))
    };
    let alloc = entry.current_alloc().expect("allocation");
    assert_eq!(alloc.refs(), 2);
    drop(first);
    assert_eq!(alloc.refs(), 1);
    drop(second);
    assert_eq!(alloc.refs(), 0);
    let start = Instant::now();
    loop {
        if alloc.is_closed() && entry.current_alloc().is_none() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "idle release timeout: closed={} entry={}",
            alloc.is_closed(),
            entry.current_alloc().is_some()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(srv.snapshot().refresh >= 1, "空闲回收必须发送 Refresh(0)");
}

/// 坏密码：401 认证错误 → 3 次尝试耗尽报 `turn: authentication failed`。
#[tokio::test]
async fn bad_password_is_visible_error() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let cfg = config_for(&srv, "bad");
    let conn = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let start = Instant::now();
    let err =
        conn.send_to(b"x", TEST_DEST.parse().unwrap()).await.expect_err("bad password must fail");
    assert!(start.elapsed() < Duration::from_secs(5), "elapsed {:?}", start.elapsed());
    assert!(err.to_string().contains("authentication failed"), "err={err}");
    let stats = srv.snapshot();
    assert_eq!(stats.allocate, 0);
    assert!(stats.allocate_denied >= 3);
}

/// 死服务器：无响应按 dial timeout/clamp 快速失败（不挂死）。
#[tokio::test]
async fn dead_server_errors_fast() {
    let cfg = Config::new(
        vec![Server {
            server: "127.0.0.1:1".into(),
            username: TEST_USER.into(),
            password: TEST_PASS.into(),
        }],
        600,
        0,
        1,
        false,
    );
    let conn = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let start = Instant::now();
    let err =
        conn.send_to(b"x", TEST_DEST.parse().unwrap()).await.expect_err("dead server must fail");
    assert!(start.elapsed() < Duration::from_secs(5), "elapsed {:?}", start.elapsed());
    let msg = err.to_string();
    assert!(msg.contains("turn: 127.0.0.1:1"), "err={msg}");
    assert!(msg.contains("request timeout"), "err={msg}");
}

/// 多服务器 failover：首台超时后切换第二台成功完成 echo。
#[tokio::test]
async fn server_failover_reaches_second_server() {
    let srv = FakeTurn::start(TEST_USER, TEST_PASS).await;
    let cfg = Config::new(
        vec![
            Server {
                server: "127.0.0.1:1".into(),
                username: TEST_USER.into(),
                password: TEST_PASS.into(),
            },
            Server {
                server: srv.addr_string(),
                username: TEST_USER.into(),
                password: TEST_PASS.into(),
            },
        ],
        700,
        0,
        1,
        false,
    );
    let conn = cfg.wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0).unwrap();
    let dest: SocketAddr = TEST_DEST.parse().unwrap();
    let start = Instant::now();
    conn.send_to(b"failover", dest).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = timeout(Duration::from_secs(5), conn.recv_from(&mut buf))
        .await
        .expect("failover recv timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"failover");
    assert_eq!(from, dest);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(srv.snapshot().allocate, 1);
}

/// JSON 配置解析/校验（Go `Turn.Build` 错误面）与 client-only/空 servers 包装面。
#[tokio::test]
async fn json_config_validation_and_wrap_errors() {
    let parse = |settings: serde_json::Value| {
        let fm = serde_json::json!({ "udp": [{ "type": "turn", "settings": settings }] });
        build_udpmask_manager_from_json(Some(&fm))
    };
    let err = parse(serde_json::json!({})).err().expect("missing servers");
    assert!(err.to_string().contains(r#""servers" cannot be empty"#), "got: {err}");
    let err = parse(serde_json::json!(null)).err().expect("null settings");
    assert!(err.to_string().contains(r#""servers" cannot be empty"#), "got: {err}");
    let err = parse(serde_json::json!({ "servers": [] })).err().expect("empty servers");
    assert!(err.to_string().contains(r#""servers" cannot be empty"#), "got: {err}");
    let err = parse(serde_json::json!({ "servers": [null] })).err().expect("null entry");
    assert!(err.to_string().contains(r#"empty entry in "servers""#), "got: {err}");
    let err = parse(serde_json::json!({
        "servers": [{ "server": "turns:example.com:5349", "username": "u", "password": "p" }]
    }))
    .err()
    .expect("turns scheme");
    assert!(err.to_string().contains(r#"invalid "servers" entry"#), "got: {err}");
    assert!(err.to_string().contains("TURN over TLS is not supported"), "got: {err}");
    let err = parse(serde_json::json!({
        "servers": [{ "server": "turn:example.com:3478", "username": "", "password": "p" }]
    }))
    .err()
    .expect("missing username");
    assert!(
        err.to_string().contains(r#""username" and "password" are required for"#),
        "got: {err}"
    );
    let err = parse(serde_json::json!({
        "servers": [{ "server": "example.com:3478", "username": "u", "password": "p" }],
        "timeout": "5"
    }))
    .err()
    .expect("bad timeout type");
    assert!(err.to_string().contains(r#""timeout" must be an integer"#), "got: {err}");
    let err = parse(serde_json::json!({
        "servers": [{ "server": "example.com:3478", "username": "u", "password": "p" }],
        "noChannelBind": 1
    }))
    .err()
    .expect("bad noChannelBind type");
    assert!(err.to_string().contains(r#""noChannelBind" must be a boolean"#), "got: {err}");
    let err = parse(serde_json::json!({ "servers": "host:1" })).err().expect("servers not array");
    assert!(err.to_string().contains(r#""servers" must be an array"#), "got: {err}");

    // 合法配置：忽略未知字段（Go json.Unmarshal 缺省行为），wrap server 侧拒
    let mgr = parse(serde_json::json!({
        "servers": [{ "server": "turn:turn.example.com", "username": "u", "password": "p" }],
        "timeout": 100,
        "lifetime": 60,
        "idle": 10,
        "noChannelBind": true,
        "unknownKey": "ignored"
    }))
    .expect("valid turn config");
    assert_eq!(mgr.udpmasks.len(), 1);
    let raw = dummy_raw().await;
    let err = mgr.wrap_packet_conn_server(Box::new(raw)).err().expect("server side must reject");
    assert_eq!(err.to_string(), "turn: client only");
    let raw = dummy_raw().await;
    assert!(mgr.wrap_packet_conn_client(Box::new(raw)).is_ok());

    // 直接构造：空 servers / 全非法 servers 在 wrap 期显式报错
    let empty = Config::new(Vec::new(), 0, 0, 0, false);
    let err = empty
        .wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0)
        .err()
        .expect("empty servers must reject");
    assert_eq!(err.to_string(), "turn: no server configured");
    let bad = Config::new(
        vec![Server {
            server: "http://example.com:3478".into(),
            username: "u".into(),
            password: "p".into(),
        }],
        0,
        0,
        0,
        false,
    );
    let err = bad
        .wrap_packet_conn_client(Box::new(dummy_raw().await), 0, 0)
        .err()
        .expect("all invalid servers must reject");
    assert!(err.to_string().contains("unsupported scheme"), "got: {err}");
}
