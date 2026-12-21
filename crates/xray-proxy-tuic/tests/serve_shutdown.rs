//! TUIC 入站 serve 停机行为（bd kl09u）。
//!
//! 钉住主任务停机臂的 `Endpoint::close`：quinn 的 `Endpoint` 句柄 drop 不关连接，
//! 只丢 accept 循环的话在途连接与监听都还在。xray-core 的契约用例
//! `tuic_serve_death` 只观察主任务是否结束与死亡台账，观察不到这一行；这里用真实
//! quinn 客户端从外部看两件事：已建连接以 `ApplicationClosed(0)` 结束、停机后新握手
//! 不再被接受。
//!
//! ```text
//! quinn client ──握手──▶ TuicInboundHandler（serve_until_exit，停机令牌 = Notify）
//!       ▲                              │ 令牌触发
//!       └──── CONNECTION_CLOSE(0) ◀────┘
//! ```

#![cfg(test)]
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::sync::Notify;
use uuid::Uuid;
use xray_features::inbound::InboundListener as _;
use xray_proxy_tuic::{TuicInboundConfig, TuicInboundHandler};

/// 停机后已建连接必须在此窗内被关。窗取 3s，小于服务端认证读窗（4s）：端点没关的
/// 话，静默连接要等认证窗到期才以 `ApplicationClosed(1, "auth timeout")` 收场——本用例
/// 在那之前就超时判负，不会把认证窗的超时当成停机关闭。
const SHUTDOWN_CLOSE_WINDOW: Duration = Duration::from_secs(3);

/// 信任入站 handler 自签证书的 rustls 客户端配置；ALPN=tuic。
fn make_client_tls(cert_der: &[u8]) -> rustls::ClientConfig {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der.to_vec().into()).expect("add cert");
    let mut tls =
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth();
    tls.alpn_protocols = vec![b"tuic".to_vec()];
    tls
}

/// bd kl09u 契约：serve 路径停机时端点被关——在途连接收到 CONNECTION_CLOSE(0)、停机后
/// 不再接受新握手。
///
/// 修前（停机臂只丢 accept 循环、不关端点）：主任务照样结束、台账照样干净，但这条
/// 连接会一直挂到认证读窗（4s）才被关 ⇒ 本用例在 3s 观测窗内超时判负。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_established_connection_and_stops_accepting() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let handler = Arc::new(
        TuicInboundHandler::new(
            "serve-shutdown-test",
            TuicInboundConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                server_name: "localhost".to_string(),
                uuid: Uuid::new_v4(),
                password: "serve-shutdown".to_string(),
                cert_der: None,
                key_der: None,
                congestion_control: None,
                brutal_up_bps: 0,
                sockopt: Default::default(),
            },
        )
        .expect("tuic inbound handler"),
    );

    // serve 路径（与生产装配同形）：停机令牌用 Notify，permit 留存 ⇒ 触发先后不影响时序。
    let shutdown = Arc::new(Notify::new());
    let serve = {
        let handler = Arc::clone(&handler);
        let trigger = Arc::clone(&shutdown);
        xray_common::testing::spawn("tuic-serve-until-exit", async move {
            handler.serve_until_exit(async move { trigger.notified().await }).await
        })
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while !handler.main_task_started() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("serve future 必须先启动 tuic 主任务");
    let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), handler.port());
    let cert_der = handler.cert_der().expect("cert after start");

    // 真实 quinn 客户端：握手完成后保持静默（不发 Authenticate）。
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(make_client_tls(&cert_der))
            .expect("quic client config"),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(60_000))));
    client_cfg.transport_config(Arc::new(transport));
    let mut client =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("quinn client endpoint");
    client.set_default_client_config(client_cfg);
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        client.connect(addr, "localhost").expect("connect"),
    )
    .await
    .expect("握手超时")
    .expect("停机前握手必须成功");

    // 客户端 connect 解析 ≠ 服务端握手已完成（quinn 两侧视图有窗口）。服务端握手未完成
    // 时端点关闭只能发传输层 APPLICATION_ERROR(0xC)，对端看到的不是 ApplicationClosed(0)
    // ——等 handle_connection 入口计数 ≥1（= 服务端握手完成）再停机，消除该时序竞争。
    tokio::time::timeout(Duration::from_secs(10), async {
        while handler.accepted_connections() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("停机前服务端必须完成握手（accepted_connections ≥ 1）");

    // 停机。
    shutdown.notify_one();
    let outcome = tokio::time::timeout(Duration::from_secs(10), serve)
        .await
        .expect("停机后 serve 必须收敛")
        .expect("serve 任务不得 panic");
    outcome.expect("停机结局应为 Ok(())");
    assert!(handler.main_task_finished(), "停机后主任务必须已终局");

    // ① 已建连接：端点关闭 ⇒ 对端以 ApplicationClosed(0, "") 收场。
    let closed =
        tokio::time::timeout(SHUTDOWN_CLOSE_WINDOW, conn.closed()).await.unwrap_or_else(|_| {
            panic!(
                "停机后已建连接必须在 {SHUTDOWN_CLOSE_WINDOW:?} 内被关（端点未关时会挂到认证读窗）"
            )
        });
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, 0u32.into(), "停机关闭的错误码应为 0");
            assert!(close.reason.is_empty(), "停机关闭不应带 reason：{:?}", close.reason);
        },
        other => panic!("停机关闭应为 ApplicationClosed(0)，实际 {other:?}"),
    }

    // ② 停机后新握手不再被接受：端点已关 ⇒ 立即被拒，或无人应答而超时。
    let again = client.connect(addr, "localhost").expect("connect after shutdown");
    let accepted = tokio::time::timeout(SHUTDOWN_CLOSE_WINDOW, again).await;
    assert!(matches!(accepted, Err(_) | Ok(Err(_))), "停机后不得再接受新握手，实际 {accepted:?}");
    client.close(0u32.into(), b"test done");
}
