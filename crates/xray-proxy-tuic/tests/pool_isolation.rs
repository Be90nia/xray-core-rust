//! TUIC 连接池复用边界与 QUIC endpoint 生命周期回归测试（GH #24 / GH #23）。
//!
//! 覆盖：
//! - 不同认证身份（UUID/口令）→ 独立连接，绝不共用一条已认证连接；
//! - 同一身份复用 → **不得**二次认证（服务端只认首条 uni stream 的 Authenticate）；
//! - 不同 TLS 信任策略 → 绝不共用连接（信任策略旁路）；
//! - 不同连接级传输参数（拥塞控制等）→ 绝不共用连接；
//! - 池条目持有 QUIC endpoint 所有者：client 释放后连接仍活；`pool.clear()` 显式关闭连接与
//!   endpoint。

#![cfg(test)]
#![cfg_attr(test, allow(clippy::disallowed_macros))] // 测试脚手架：直印进度；spawn 走 xray_common::testing（L3 闸不豁免）
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use uuid::Uuid;
use xray_proxy_tuic::{
    client::{CongestionControl, TuicClient, TuicConnectOptions},
    pool::{ConnectionIdentity, PoolKey, QuinnConnectionPool, TransportIdentity},
    server::TuicMockServer,
};

/// 构造 rustls ClientConfig，信任给定自签 cert。
fn make_client_config(cert_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der.to_vec().into()).expect("add cert");
    Arc::new(
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
    )
}

/// 构造**不信任任何证书**的 ClientConfig（严格信任策略）。
fn make_strict_client_config() -> Arc<rustls::ClientConfig> {
    let root_store = rustls::RootCertStore::empty();
    Arc::new(
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
    )
}

/// 与客户端一致的池 key（复用断言用）。
fn key_for(
    server_addr: SocketAddr,
    uuid: Uuid,
    password: &str,
    tls: &Arc<rustls::ClientConfig>,
    options: &TuicConnectOptions,
) -> PoolKey {
    let identity = ConnectionIdentity::new(
        uuid,
        password,
        tls,
        TransportIdentity {
            congestion_tag: options.congestion_control.tag(),
            brutal_up_bps: options.brutal_up_bps,
            sockopt_tag: xray_proxy_tuic::pool::sockopt_fingerprint(&options.sockopt),
        },
    );
    PoolKey::new(server_addr, "localhost", &[b"h3".to_vec(), b"tuic".to_vec()], identity)
}

/// 起一个 mock TUIC server（多身份），返回 `(server_addr, cert_der, accepted, auth_count)`。
async fn start_mock(
    identities: Vec<(Uuid, String)>,
) -> (SocketAddr, Vec<u8>, Arc<std::sync::atomic::AtomicUsize>, Arc<std::sync::atomic::AtomicUsize>)
{
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (server, cert_der) = TuicMockServer::bind_multi(
        "127.0.0.1:0".parse().expect("parse addr"),
        "localhost",
        identities,
    )
    .await
    .expect("mock server bind");
    let server_addr = server.local_addr();
    let accepted = server.accepted_connections();
    let auth_count = server.auth_count();
    xray_common::testing::spawn("tuic-pool-isolation-server", async move {
        let _ = server.run().await;
    });
    (server_addr, cert_der, accepted, auth_count)
}

/// 等服务端计数达到期望值，再**稳定一小段**后读回最终值。
///
/// 服务端读 `Authenticate` 是异步的（客户端不等服务端回执就返回），故计数
/// 断言必须等到位；稳定窗用于捕捉「迟到的第二次 Authenticate」（复用路径的
/// 协议误用）。
async fn settled_count(counter: &std::sync::atomic::AtomicUsize, expected: usize) -> usize {
    // 等计数到位（超时即放弃等待，随后读回实际值）。
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while counter.load(std::sync::atomic::Ordering::Relaxed) < expected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // 稳定窗：迟到的计数也要被抓到。
    tokio::time::sleep(Duration::from_millis(300)).await;
    counter.load(std::sync::atomic::Ordering::Relaxed)
}

/// GH #24：两个不同身份的客户端共用一个池 → 各自独立连接、各自认证成功。
///
/// 修前：key 只含 (addr, SNI, ALPN) ⇒ 第二个客户端复用第一条**已认证**连接，
/// 并在已认证连接上再发 Authenticate（服务端不二次认证）⇒ 第二个客户端拿不到
/// 自己的认证态（要么认证失败，要么用的是别人的连接）。
#[tokio::test]
async fn distinct_identities_get_independent_authenticated_connections() {
    let uuid_a = Uuid::new_v4();
    let uuid_b = Uuid::new_v4();
    let (server_addr, cert_der, accepted, auth_count) =
        start_mock(vec![(uuid_a, "pw-a".to_string()), (uuid_b, "pw-b".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let pool = QuinnConnectionPool::new();
    let options = TuicConnectOptions::default();

    let client_a = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect_with(
            server_addr,
            "localhost",
            uuid_a,
            "pw-a",
            Arc::clone(&tls),
            options.clone(),
            pool.clone(),
        ),
    )
    .await
    .expect("client a connect timed out")
    .expect("client a connect failed");

    let client_b = tokio::time::timeout(
        Duration::from_secs(10),
        TuicClient::connect_with(
            server_addr,
            "localhost",
            uuid_b,
            "pw-b",
            Arc::clone(&tls),
            options.clone(),
            pool.clone(),
        ),
    )
    .await
    .expect("client b connect timed out")
    .expect("client b connect failed (must not inherit the other identity)");

    assert_eq!(pool.len(), 2, "不同身份必须是两条独立连接");
    assert_eq!(settled_count(&accepted, 2).await, 2, "服务端应见两条连接");
    assert_eq!(
        settled_count(&auth_count, 2).await,
        2,
        "每条连接各认证一次（不得在已认证连接上二次认证）"
    );

    client_a.close(0u32.into(), b"");
    client_b.close(0u32.into(), b"");
}

/// GH #24：同一身份复用连接 → **不得**二次认证（复用即复用已认证会话）。
#[tokio::test]
async fn same_identity_reuses_connection_without_second_authenticate() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, accepted, auth_count) =
        start_mock(vec![(uuid, "pw-same".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let pool = QuinnConnectionPool::new();
    let options = TuicConnectOptions::default();

    for _ in 0..2 {
        // 不 close：复用断言要求连接仍活（close 是「主动关连接」语义，
        // 会让第二次连接走重连路径而非复用路径）。
        let _client = tokio::time::timeout(
            Duration::from_secs(10),
            TuicClient::connect_with(
                server_addr,
                "localhost",
                uuid,
                "pw-same",
                Arc::clone(&tls),
                options.clone(),
                pool.clone(),
            ),
        )
        .await
        .expect("connect timed out")
        .expect("connect failed");
    }

    assert_eq!(pool.len(), 1, "同一身份应复用同一条连接");
    assert_eq!(settled_count(&accepted, 1).await, 1, "服务端只应见一条连接");
    assert_eq!(settled_count(&auth_count, 1).await, 1, "复用已认证连接不得再发 Authenticate");
}

/// GH #24：口令错误 → 该客户端的连接被服务端关闭，且**不得**沿用别人的已认证
/// 连接（修前：错误口令的第二个客户端会复用第一条已认证连接并「认证成功」）。
#[tokio::test]
async fn wrong_password_cannot_reuse_another_identity_connection() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, _accepted, _auth) =
        start_mock(vec![(uuid, "pw-right".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let pool = QuinnConnectionPool::new();

    let ok_client = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-right",
        Arc::clone(&tls),
        TuicConnectOptions::default(),
        pool.clone(),
    )
    .await
    .expect("connect failed");
    assert_eq!(pool.len(), 1);

    // 错误口令：口令指纹不同 ⇒ 另一条连接（不复用已认证连接）。
    let bad = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-wrong",
        Arc::clone(&tls),
        TuicConnectOptions::default(),
        pool.clone(),
    )
    .await;
    match bad {
        Err(_) => {
            // 写 Authenticate 时连接已被服务端关闭 → 直接失败（认证失败可见）。
        },
        Ok(client) => {
            // 建链返回后服务端按 AuthFailed 关闭该连接 ⇒ 连接不得可用。
            let mut closed = false;
            for _ in 0..50 {
                if client.quinn_conn().close_reason().is_some() {
                    closed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(closed, "错误口令的连接必须被服务端关闭（认证失败）");
        },
    }

    // 正确口令的客户端不受影响（连接仍活）。
    assert!(
        ok_client.quinn_conn().close_reason().is_none(),
        "正确口令的连接不得被错误口令的客户端牵连"
    );
    ok_client.close(0u32.into(), b"");
}

/// GH #24：更严格的 TLS 信任策略不得复用宽松策略建好的连接。
///
/// 修前：key 不含 TLS 策略 ⇒ 严格客户端直接拿到宽松客户端验证过的连接
/// （信任策略旁路）。修后：TLS 策略身份进 key ⇒ 严格客户端必须自己建链，
/// 而自签证书不在其信任根内 ⇒ 握手失败。
#[tokio::test]
async fn stricter_tls_policy_never_reuses_permissive_connection() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, _accepted, _auth) =
        start_mock(vec![(uuid, "pw-tls".to_string())]).await;

    let permissive = make_client_config(&cert_der);
    let strict = make_strict_client_config();
    let pool = QuinnConnectionPool::new();

    let client = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-tls",
        Arc::clone(&permissive),
        TuicConnectOptions::default(),
        pool.clone(),
    )
    .await
    .expect("permissive connect failed");
    assert_eq!(pool.len(), 1);

    let strict_result = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-tls",
        Arc::clone(&strict),
        TuicConnectOptions::default(),
        pool.clone(),
    )
    .await;
    assert!(strict_result.is_err(), "严格信任策略不得复用宽松策略验证过的连接（信任策略旁路）");

    client.close(0u32.into(), b"");
}

/// GH #24：不同连接级传输参数（拥塞控制）→ 不共用连接（不静默继承先建链者的设置）。
#[tokio::test]
async fn distinct_transport_options_do_not_share_connection() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, accepted, _auth) =
        start_mock(vec![(uuid, "pw-cc".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let pool = QuinnConnectionPool::new();

    let bbr_opts =
        TuicConnectOptions { congestion_control: CongestionControl::Bbr, ..Default::default() };
    let cubic_opts =
        TuicConnectOptions { congestion_control: CongestionControl::Cubic, ..Default::default() };

    let c1 = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-cc",
        Arc::clone(&tls),
        bbr_opts,
        pool.clone(),
    )
    .await
    .expect("bbr connect failed");
    let c2 = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-cc",
        Arc::clone(&tls),
        cubic_opts,
        pool.clone(),
    )
    .await
    .expect("cubic connect failed");

    assert_eq!(pool.len(), 2, "不同拥塞控制的客户端不得共用连接");
    assert_eq!(settled_count(&accepted, 2).await, 2);

    c1.close(0u32.into(), b"");
    c2.close(0u32.into(), b"");
}

/// GH #23：池条目持有 QUIC endpoint 所有者——client 释放后连接仍活；
/// `pool.clear()` 显式关闭连接与 endpoint。
#[tokio::test]
async fn pooled_connection_keeps_endpoint_owner_alive() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, _accepted, _auth) =
        start_mock(vec![(uuid, "pw-ep".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let pool = QuinnConnectionPool::new();
    let options = TuicConnectOptions::default();

    {
        // client 生命周期结束即释放（不显式 close——close 是「主动关连接」语义）。
        let _client = TuicClient::connect_with(
            server_addr,
            "localhost",
            uuid,
            "pw-ep",
            Arc::clone(&tls),
            options.clone(),
            pool.clone(),
        )
        .await
        .expect("connect failed");
        tokio::task::yield_now().await;
    }

    // client 已释放：池条目仍持有连接 + endpoint ⇒ 连接仍活。
    let key = key_for(server_addr, uuid, "pw-ep", &tls, &options);
    let pooled = pool
        .get_or_connect(key.clone(), || async {
            panic!("must not dial: pooled connection must be reused")
        })
        .await
        .expect("pooled connection lookup failed");
    assert!(pooled.is_alive(), "池条目必须仍持有活连接（endpoint 所有者存活）");
    assert!(pooled.conn.close_reason().is_none(), "连接不得已被关闭");

    // clear 显式关闭连接与 endpoint（drop ≠ close）。
    pool.clear();
    assert!(pool.is_empty(), "clear 后池必须为空");
    assert!(pooled.conn.close_reason().is_some(), "clear 必须显式关闭连接");
}

/// GH #23：连接返回后让出运行时，仍能开流并收发数据（endpoint 未被提前释放）。
#[tokio::test]
async fn connection_survives_runtime_yield_after_dial() {
    let uuid = Uuid::new_v4();
    let (server_addr, cert_der, _accepted, _auth) =
        start_mock(vec![(uuid, "pw-yield".to_string())]).await;

    let tls = make_client_config(&cert_der);
    let client = TuicClient::connect_with(
        server_addr,
        "localhost",
        uuid,
        "pw-yield",
        tls,
        TuicConnectOptions::default(),
        QuinnConnectionPool::new(),
    )
    .await
    .expect("connect failed");

    // 让出运行时若干轮：若 endpoint 所有权在拨号函数返回时被释放，连接会在这里失效。
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 开一条 bi stream 并写 Connect 帧（认证后的命令流仍可用）。
    let mut conn = client
        .dial(xray_proxy_tuic::Address::Ipv4(Ipv4Addr::LOCALHOST, 9))
        .await
        .expect("dial after yield must succeed");
    conn.send.write_all(b"ping").await.expect("write after yield");

    client.close(0u32.into(), b"");
}
