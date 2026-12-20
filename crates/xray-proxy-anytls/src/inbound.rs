//! AnyTLS 入站处理器。
//!
//! 包装 [`AnytlsMockServer`]，实现 [`InboundHandler`] trait。
//!
//! ## 流程
//!
//! 1. `InboundHandler::start` 被调用
//! 2. 启动 TCP listener + TLS acceptor（[`xray_tls::inbound_acceptor::InboundTlsAcceptor`]： rustls
//!    / btls 后端由装配期选路，`echServerKeys` 走 btls——bd ozgh9）
//! 3. 每个新 TLS conn 经 anytls server session 处理：读 SOCKS5 target → `dispatch = Some` 走
//!    [`xray_app_dispatcher::DispatchHandler::dispatch`]， `dispatch = None` 保留 mock
//!    直连（loopback 测试）
//! 4. `close` 时停 listener，取消并排空连接/session 任务（超时 fail-visible）
//!
//! 见 bd Xray-core-rust-dax。

use std::{
    net::SocketAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU16, Ordering},
    },
};

use async_trait::async_trait;
use skeleton_infra::fx::{FxScope, Spawned};
use tokio::sync::Mutex;
use xray_app_dispatcher::DispatchHandler;
use xray_features::inbound::{InboundError, InboundHandler};
use xray_frame::LogFacade;
use xray_tls::inbound_acceptor::InboundTlsAcceptor;

use crate::server::AnytlsMockServer;

/// 入站诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "anytls"，target `xray_frame::anytls` +
/// mask_secrets。只在 listener 启停事件发射（连接级，非逐包热路径）。
static INBOUND_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("anytls", vec![]));

/// AnyTLS 入站 Handler。
///
/// 持有配置 + TLS acceptor，start 时启动 [`AnytlsMockServer`] 监听。
pub struct AnytlsInboundHandler {
    tag: String,
    bind_addr: SocketAddr,
    tls_acceptor: Arc<InboundTlsAcceptor>,
    /// 出站 dispatch（Some 时 session 流量经 router 分发；None 直连目标——mock）。
    dispatch: Option<Arc<dyn DispatchHandler>>,
    /// 认证密码（anytls protocol Authentication：Some 时校验客户端 auth 帧的
    /// sha256(password)，None 时不校验）。
    password: Option<String>,
    /// start 后实际监听端口（bind 0 时由 OS 分配），port() 返回此值。
    local_port: AtomicU16,
    /// server 句柄 + accept 任务，close 时 stop。
    slot: Mutex<Option<InboundSlot>>,
    /// 组件内自持托管 scope（B6，app 家族同款；不接 close，闸关不可达）。
    /// keep-alive 任务经此托管（坑约束 5）；close abort，scope 随 handler drop 兜底。
    fx: Arc<FxScope>,
}

struct InboundSlot {
    /// MockServer 句柄（保持存活；stop 时消费）。
    server: AnytlsMockServer,
    /// accept 循环任务句柄（close 时 abort 兜底）。
    _accept_task: Spawned<()>,
}

impl AnytlsInboundHandler {
    /// 构造入站 Handler（mock 直连模式，loopback 测试用）。
    pub fn new(
        tag: impl Into<String>,
        bind_addr: SocketAddr,
        tls_acceptor: Arc<InboundTlsAcceptor>,
    ) -> Self {
        Self {
            tag: tag.into(),
            bind_addr,
            tls_acceptor,
            dispatch: None,
            password: None,
            local_port: AtomicU16::new(0),
            slot: Mutex::new(None),
            fx: Arc::new(FxScope::new()),
        }
    }

    /// 注入出站 dispatcher（生产路径：session 流量经 router 分发而非直连）。
    #[must_use]
    pub fn with_dispatch(mut self, dispatch: Arc<dyn DispatchHandler>) -> Self {
        self.dispatch = Some(dispatch);
        self
    }

    /// 注入认证密码（settings `password`；Some 时 start 走密码校验）。
    #[must_use]
    pub fn with_password(mut self, password: Option<String>) -> Self {
        self.password = password;
        self
    }

    /// 绑定地址。
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }
}

#[async_trait]
impl InboundHandler for AnytlsInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> std::result::Result<(), InboundError> {
        // bz800：无口令 = 完全不校验认证帧 = 零认证开放代理（anytls 是 Rust 独有
        // 协议，无 Go 可对照；装配期 fail-visible，不接受"缺口令就放行"）。
        match self.password.as_deref() {
            Some(p) if !p.is_empty() => {},
            _ => {
                return Err(InboundError::ListenError(
                    "anytls inbound requires settings.password (empty/absent means no authentication)"
                        .to_string(),
                ));
            },
        }
        let mut slot = self.slot.lock().await;
        if slot.is_some() {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }

        let server = AnytlsMockServer::start_with_password(
            self.bind_addr,
            self.tls_acceptor.clone(),
            self.dispatch.clone(),
            self.password.as_deref(),
        )
        .await
        .map_err(|e| InboundError::ListenError(format!("anytls listen: {e}")))?;

        let local_addr = server.local_addr;
        self.local_port.store(local_addr.port(), Ordering::SeqCst);
        let tag = self.tag.clone();

        // spawn 一个 keep-alive 任务，持有 server 句柄直到 close 被调用
        let Some(accept_task) = xray_frame::compat::spawn_tracked_graceful(
            &self.fx,
            &INBOUND_LOG,
            "anytls inbound keepalive",
            async move {
                // 该任务仅保持存活，实际 serve 逻辑在 MockServer 内部
                // close 时通过 stop_tx 触发退出
                INBOUND_LOG
                    .info(format!("anytls inbound listener started tag={tag} addr={local_addr}"));
                // 永远等待，直到 task 被 abort
                std::future::pending::<()>().await;
            },
        ) else {
            self.local_port.store(0, Ordering::SeqCst);
            let _ = server.stop().await;
            return Err(InboundError::ListenError(
                "anytls keepalive task spawn rejected".to_string(),
            ));
        };

        *slot = Some(InboundSlot { server, _accept_task: accept_task });
        Ok(())
    }

    async fn close(&self) -> std::result::Result<(), InboundError> {
        let slot = self.slot.lock().await.take();
        if let Some(s) = slot {
            s._accept_task.abort();
            // server.stop 关闸 + abort 在途连接/会话任务并等净（票 GH #601）。
            let report = s.server.stop().await;
            self.local_port.store(0, Ordering::SeqCst);
            if report.timed_out > 0 {
                // 超时 ≠ 已终止：不得当作成功关闭（残留任务仍可能持有 fd）。
                return Err(InboundError::Closed(format!(
                    "{}: {} anytls connection/session task(s) unfinished after drain",
                    self.tag, report.timed_out
                )));
            }
            INBOUND_LOG.info(format!("anytls inbound closed tag={}", self.tag));
        }
        Ok(())
    }

    fn port(&self) -> u16 {
        let p = self.local_port.load(Ordering::SeqCst);
        if p != 0 { p } else { self.bind_addr.port() }
    }
}

#[cfg(test)]
mod tests {
    fn test_ctx() -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("anytls"))
    }
    use std::sync::{Arc, Once};

    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::client::{AnytlsClient, ClientConfig};

    static INIT_CRYPTO: Once = Once::new();

    fn init_crypto() {
        INIT_CRYPTO.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    fn make_tls_acceptor() -> std::sync::Arc<InboundTlsAcceptor> {
        make_tls_acceptor_with_cert().0
    }

    /// 自签证书 acceptor + 证书 DER（供 client root store 信任）。
    fn make_tls_acceptor_with_cert() -> (std::sync::Arc<InboundTlsAcceptor>, Vec<u8>) {
        init_crypto();
        let key_pair = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();

        let cert_der = cert.der().to_owned();
        let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();

        (Arc::new(InboundTlsAcceptor::Rustls(Arc::new(config).into())), cert_der.to_vec())
    }

    fn make_handler() -> AnytlsInboundHandler {
        // bz800：handler 无口令即拒启，故测试基准 handler 必须带口令。
        AnytlsInboundHandler::new("test", "127.0.0.1:0".parse().unwrap(), make_tls_acceptor())
            .with_password(Some("test-pw".into()))
    }

    #[test]
    fn handler_tag_and_port() {
        let h = make_handler();
        assert_eq!(h.tag(), "test");
        assert_eq!(h.port(), 0);
    }

    #[tokio::test]
    async fn start_and_close() {
        let h = make_handler();
        assert!(h.start().await.is_ok());
        // start 后 port 应反映 OS 分配的实际端口（非零）
        assert!(h.port() > 0, "port after start must be non-zero");
        // 第二次 start 应返回 AlreadyStarted
        let r = h.start().await;
        assert!(r.is_err());
        match r.unwrap_err() {
            InboundError::AlreadyStarted(tag) => assert_eq!(tag, "test"),
            other => panic!("expected AlreadyStarted, got {other:?}"),
        }
        assert!(h.close().await.is_ok());
        // close 后再 start 应成功
        assert!(h.start().await.is_ok());
    }

    #[tokio::test]
    async fn close_without_start_is_ok() {
        let h = make_handler();
        assert!(h.close().await.is_ok());
    }

    /// echo TCP server（server.rs 测试同款）。
    async fn start_echo_server() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("start-echo-server-accept", async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                xray_common::testing::spawn("start-echo-server", async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tokio::io::AsyncWriteExt::write_all(&mut sock, &buf[..n])
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });
        addr
    }

    fn make_client(server_addr: SocketAddr, password: &str, cert_der: &[u8]) -> AnytlsClient {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.to_vec().into()).unwrap();
        let tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        AnytlsClient::new(
            ClientConfig::new(server_addr.to_string(), "localhost", password, tls),
            test_ctx(),
        )
    }

    /// bd 1zko8：handler 层密码接线——with_password 后 start 走
    /// start_with_password。对密码 e2e echo 通；错密码数据到不了 echo。
    #[tokio::test]
    async fn handler_with_password_accepts_correct_rejects_wrong() {
        use std::time::Duration;

        use crate::socks::SocksAddr;

        let echo = start_echo_server().await;
        let (acceptor, cert_der) = make_tls_acceptor_with_cert();
        let handler =
            AnytlsInboundHandler::new("anytls-pw", "127.0.0.1:0".parse().unwrap(), acceptor)
                .with_password(Some("s3cret".into()));
        handler.start().await.unwrap();
        let server_addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));

        // 对密码：认证通过，echo 完整走通。
        let client = make_client(server_addr, "s3cret", &cert_der);
        let mut conn =
            client.dial(&SocksAddr::from_socket(echo)).await.expect("dial with correct password");
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
            .await
            .expect("read within timeout")
            .expect("echo read");
        assert_eq!(&buf, b"ping");
        client.close().await.ok();

        // 错密码：认证帧比对失败，数据永远到不了 echo。
        let bad = make_client(server_addr, "wrong", &cert_der);
        match bad.dial(&SocksAddr::from_socket(echo)).await {
            Err(_) => {},
            Ok(mut conn) => {
                let _ = conn.write_all(b"ping").await;
                let mut buf = [0u8; 4];
                match tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf)).await
                {
                    Ok(Ok(n)) => {
                        assert_ne!(&buf[..n], b"ping", "wrong-password data must never be echoed")
                    },
                    Ok(Err(_)) => {},
                    Err(_) => panic!("wrong-password connection stayed open (timeout)"),
                }
            },
        }
        bad.close().await.ok();

        handler.close().await.unwrap();
    }

    /// bz800：未配密码（None/空串）→ **拒启**（旧语义"任意连接可用"是零认证
    /// 开放代理，已被本票反转；期望原文改动见票面）。
    #[tokio::test]
    async fn handler_without_password_rejects_start() {
        let (acceptor, _cert_der) = make_tls_acceptor_with_cert();
        let handler =
            AnytlsInboundHandler::new("anytls-nopw", "127.0.0.1:0".parse().unwrap(), acceptor);
        let err =
            handler.start().await.expect_err("no-password anytls inbound must refuse to start");
        assert!(
            err.to_string().contains("settings.password"),
            "error should name the missing credential, got: {err}"
        );
        assert_eq!(handler.port(), 0, "refused start must not bind a port");

        // 空串口令与缺失同义：同样拒启。
        let (acceptor2, _) = make_tls_acceptor_with_cert();
        let empty =
            AnytlsInboundHandler::new("anytls-emptypw", "127.0.0.1:0".parse().unwrap(), acceptor2)
                .with_password(Some(String::new()));
        assert!(empty.start().await.is_err(), "empty password must also refuse to start");
    }

    /// GH #601：close 必须取消并排空活跃 session/连接任务。已建立的会话在
    /// close 后终止（读 EOF/错误），且同一 handler 可重启——新一代监听不被
    /// 上一代残留任务/闸关状态挡住。
    #[tokio::test]
    async fn close_cancels_active_session_and_allows_restart() {
        use std::time::Duration;

        use crate::socks::SocksAddr;

        let echo = start_echo_server().await;
        let (acceptor, cert_der) = make_tls_acceptor_with_cert();
        let handler =
            AnytlsInboundHandler::new("anytls-stop", "127.0.0.1:0".parse().unwrap(), acceptor)
                .with_password(Some("pw".into()));
        handler.start().await.unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        let client = make_client(addr, "pw", &cert_der);
        let mut conn = client.dial(&SocksAddr::from_socket(echo)).await.expect("dial");
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(&buf, b"ping");

        tokio::time::timeout(Duration::from_secs(5), handler.close())
            .await
            .expect("close must not hang")
            .expect("close must drain without timeout");
        assert_eq!(handler.port(), 0, "closed handler must report no port");
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("active session stayed open after close")
            .unwrap_or(0);
        assert_eq!(n, 0, "active session must terminate on close");

        // 重启：上一代账本已关，新代必须能起并服务。
        handler.start().await.unwrap();
        let addr2 = SocketAddr::from(([127, 0, 0, 1], handler.port()));
        let client2 = make_client(addr2, "pw", &cert_der);
        let mut conn2 =
            client2.dial(&SocksAddr::from_socket(echo)).await.expect("dial after restart");
        conn2.write_all(b"pong").await.expect("write after restart");
        let mut buf2 = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn2.read_exact(&mut buf2))
            .await
            .expect("echo timeout after restart")
            .expect("echo read after restart");
        assert_eq!(&buf2, b"pong");

        client.close().await.ok();
        client2.close().await.ok();
        handler.close().await.unwrap();
    }
}
