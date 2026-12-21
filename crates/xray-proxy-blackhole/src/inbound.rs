//! Blackhole 入站处理器：accept 连接后静默关闭。
//!
//! 对应 Go 版本中 blackhole 不注册 inbound（Go 只有 outbound），
//! 但 Rust 侧为满足 InboundListener 注册要求，提供此实现。
//!
//! ## 行为
//!
//! - `ResponseConfig::None`：accept 后直接 drop 连接（静默关闭）。
//! - `ResponseConfig::Http403`：写 HTTP 403 响应后关闭。

use std::{
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{net::TcpListener, sync::Mutex};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::{PluginContext, scope::ComponentScope};

use crate::response::ResponseConfig;

/// close 的排空期限（drain 三段中 abort 在途后的等净上限）。
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Blackhole 入站处理器。accept 连接后按 [`ResponseConfig`] 写响应（或直接关闭）。
pub struct BlackholeInboundHandler {
    /// Handler 唯一标识。
    tag: String,
    /// 响应配置：None=静默关闭，Http403=写 403 后关闭。
    response: ResponseConfig,
    /// 监听地址。
    listen_addr: String,
    /// 缓存的监听端口（start 成功后填；close 排空后才归零——「真正停下」才报 0）。
    cached_port: AtomicU16,
    /// 本组件的任务账本（accept 环 + 每连接响应任务同账，ADR-0004 组件自有
    /// 账本；`Some` = 已启动）。stop 面 = [`InboundListener::close`] 的 drain；
    /// start/close 同锁串行 ⇒ 并发调用不产生第二份 listener/账本。
    scope: Mutex<Option<ComponentScope>>,
    /// L2 能力句柄：日志门面（spawn 不再经 ctx——任务账本归 `scope`）。
    ctx: Arc<PluginContext>,
}

impl BlackholeInboundHandler {
    /// 构造 Blackhole 入站处理器。
    pub fn new(
        ctx: Arc<PluginContext>,
        tag: impl Into<String>,
        response: ResponseConfig,
        listen_addr: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            response,
            listen_addr: listen_addr.into(),
            cached_port: AtomicU16::new(0),
            scope: Mutex::new(None),
            ctx,
        }
    }
}

#[async_trait]
impl InboundListener for BlackholeInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> Result<(), InboundError> {
        let mut slot = self.scope.lock().await;
        if slot.is_some() {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }
        // 绑失败 ⇒ 槽位仍空 ⇒ 可直接重试（不预置「已启动」标志，无回滚面）。
        let listener = TcpListener::bind(&self.listen_addr)
            .await
            .map_err(|e| InboundError::ListenError(e.to_string()))?;
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let response = self.response.clone();
        let tag = self.tag.clone();
        // 任务内日志只持克隆门面（spawn 的 future 不得借用 ctx）。
        let log = self.ctx.log().clone();
        // 账本（ADR-0004 组件自有账本）：accept 环 + 每连接响应任务同账（一本账，
        // ⑧）；循环体只持弱引用句柄（破自引用环，§2.2 Q4）——owner 留在 self.scope。
        let scope = ComponentScope::new(format!("blackhole-inbound:{}", self.tag));
        let conns = scope.downgrade();
        scope
            .spawn(async move {
                loop {
                    let (stream, _peer) = match listener.accept().await {
                        Ok(v) => v,
                        Err(e) => {
                            log.warn(format!(
                                "blackhole inbound accept failed tag={tag} error={e}"
                            ));
                            continue;
                        },
                    };
                    let response = response.clone();
                    let conn_log = log.clone();
                    // 无返回通道：拒发只落 DEBUG（持有件 `RejectCounts` 限频 WARN +
                    // 分账计数承担可见性），连接 future 随拒发 drop 即静默关闭。
                    if let Err(err) = conns.spawn(async move {
                        match &response {
                            ResponseConfig::None => {
                                // 静默关闭：直接 drop 连接
                                drop(stream);
                            },
                            ResponseConfig::Http403 => {
                                // 写 HTTP 403 后关闭
                                use tokio::io::AsyncWriteExt;
                                let mut stream = stream;
                                if let Err(e) = stream
                                    .write_all(crate::response::HTTP_403_RESPONSE.as_bytes())
                                    .await
                                {
                                    conn_log.debug(format!(
                                        "blackhole inbound write 403 failed error={e}"
                                    ));
                                }
                                let _ = stream.shutdown().await;
                            },
                            ResponseConfig::Custom(data) => {
                                // Go 01a034be：custom 原样回写后关闭
                                use tokio::io::AsyncWriteExt;
                                let mut stream = stream;
                                if !data.is_empty() {
                                    if let Err(e) = stream.write_all(data).await {
                                        conn_log.debug(format!(
                                            "blackhole inbound write custom failed error={e}"
                                        ));
                                    }
                                }
                                let _ = stream.shutdown().await;
                            },
                        }
                    }) {
                        log.debug(format!(
                            "blackhole inbound conn task rejected tag={tag} error={err}"
                        ));
                    }
                }
            })
            .map_err(|err| {
                // 拒发 = accept 环缺位（容量触顶 / 闸关）：启动失败，禁止 panic。
                InboundError::AcceptError(format!("blackhole accept loop spawn rejected: {err}"))
            })?;
        self.cached_port.store(port, Ordering::SeqCst);
        *slot = Some(scope);
        self.ctx.log().info(format!("blackhole inbound started tag={} port={port}", self.tag));
        Ok(())
    }

    async fn close(&self) -> Result<(), InboundError> {
        let mut slot = self.scope.lock().await;
        let Some(scope) = slot.take() else {
            return Err(InboundError::Closed(self.tag.clone()));
        };
        // 排空档（三段：关闸 → abort 在途 → 等净）：accept 环随 abort 释放
        // listener，每连接响应任务一并取消；排空报告由持有件落日志，此处只判成败。
        let report = scope.drain(CLOSE_DRAIN_TIMEOUT).await;
        self.cached_port.store(0, Ordering::SeqCst);
        if report.timed_out > 0 {
            // 未净 ≠ 已停：fail-visible（listener 已释放，但残留任务须上报）。
            return Err(InboundError::Closed(format!(
                "{}: {} task(s) unfinished after drain",
                self.tag, report.timed_out
            )));
        }
        self.ctx.log().info(format!("blackhole inbound closed tag={}", self.tag));
        Ok(())
    }

    fn port(&self) -> u16 {
        self.cached_port.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use tokio::{io::AsyncReadExt, net::TcpStream};
    use xray_frame::PluginContext;

    use super::*;

    /// 测试用 L2 句柄：for_plugin 配方（自持 scope + 独享审计环）。
    fn test_ctx() -> Arc<PluginContext> {
        Arc::new(PluginContext::for_plugin("blackhole"))
    }

    /// 账本在途数（start/close 期间才持锁 ⇒ 空闲时 try_lock 必成）。
    fn in_flight(handler: &BlackholeInboundHandler) -> usize {
        handler
            .scope
            .try_lock()
            .expect("lifecycle mutex 空闲")
            .as_ref()
            .map_or(0, |scope| scope.in_flight())
    }

    /// 等账本收敛到期望值（任务收尾/记账号注销是异步的）。
    async fn wait_in_flight(handler: &BlackholeInboundHandler, want: usize) {
        for _ in 0..200 {
            if in_flight(handler) == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("in_flight 未收敛到 {want}（当前 {}）", in_flight(handler));
    }

    /// 停机判别力：close 必须真停 listener（端口拒连 + 端口归零）并结束派生任务。
    /// 旧实现（close 只翻标志位）必红：端口仍可连、in_flight 仍为 1（accept 环活着）。
    #[tokio::test]
    async fn close_stops_listener_and_drains_tasks() {
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-close",
            ResponseConfig::Http403,
            "127.0.0.1:0",
        );
        handler.start().await.unwrap();
        let port = handler.port();
        assert!(port > 0);
        // 真监听 + 每连接响应任务都跑过一遍。
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "http403 必须先回写");
        drop(conn);

        handler.close().await.unwrap();
        assert_eq!(handler.port(), 0, "监听真正停下后才报 0");
        assert_eq!(in_flight(&handler), 0, "close 返回即无残留任务（accept 环已结束）");
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "停机后端口必须拒连（旧 listener 未停会在这里连上）"
        );
    }

    /// 运行期不泄漏：N 个连接处理完后账本回落到只有 accept 环。
    #[tokio::test]
    async fn runtime_connections_do_not_leak_tasks() {
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-churn",
            ResponseConfig::None,
            "127.0.0.1:0",
        );
        handler.start().await.unwrap();
        let port = handler.port();
        for _ in 0..8 {
            let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut buf = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0, "空响应应立刻 EOF");
        }
        wait_in_flight(&handler, 1).await;
        handler.close().await.unwrap();
        assert_eq!(in_flight(&handler), 0);
    }

    /// 重启判别力：close 释放 listener 后，同一端口必须能重新绑定（旧 listener
    /// 未停 ⇒ 这里的 bind 必红）。
    #[tokio::test]
    async fn restart_rebinds_released_port() {
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-restart",
            ResponseConfig::None,
            "127.0.0.1:0",
        );
        handler.start().await.unwrap();
        let port = handler.port();
        handler.close().await.unwrap();

        let again = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-restart-2",
            ResponseConfig::None,
            format!("127.0.0.1:{port}"),
        );
        again.start().await.expect("旧 listener 释放后同端口必须可重绑");
        assert_eq!(again.port(), port);
        again.close().await.unwrap();

        // 同实例再启动一代：close 已清空账本槽位 ⇒ 不会叠出第二个 accept 环。
        handler.start().await.expect("同实例 close 后必须可再启动");
        assert!(handler.port() > 0);
        handler.close().await.unwrap();
        assert_eq!(in_flight(&handler), 0);
    }

    /// 启动失败必须可重试（端口被占 ⇒ Err；释放后同实例必须能起来）。
    #[tokio::test]
    async fn bind_failure_is_retryable() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-retry",
            ResponseConfig::None,
            format!("127.0.0.1:{port}"),
        );
        assert!(handler.start().await.is_err(), "端口被占必须启动失败");
        drop(occupied);
        handler.start().await.expect("释放后同实例必须可重试");
        assert!(handler.port() > 0);
        handler.close().await.unwrap();
    }

    #[tokio::test]
    async fn blackhole_inbound_none_response_drops_immediately() {
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-test",
            ResponseConfig::None,
            "127.0.0.1:0",
        );
        handler.start().await.unwrap();
        let port = handler.port();
        assert!(port > 0);

        let mut conn = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
        // 连接应被立即关闭（读返回 0）
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "blackhole none response should close immediately");

        handler.close().await.unwrap();
    }

    #[tokio::test]
    async fn blackhole_inbound_http403_writes_response() {
        let handler = BlackholeInboundHandler::new(
            test_ctx(),
            "bh-http",
            ResponseConfig::Http403,
            "127.0.0.1:0",
        );
        handler.start().await.unwrap();
        let port = handler.port();

        let mut conn = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "should receive HTTP 403 response");
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 403"), "response should be HTTP 403");

        handler.close().await.unwrap();
    }

    #[test]
    fn port_zero_before_start() {
        let handler =
            BlackholeInboundHandler::new(test_ctx(), "bh", ResponseConfig::None, "127.0.0.1:0");
        assert_eq!(handler.port(), 0);
    }

    #[tokio::test]
    async fn double_start_returns_error() {
        let handler =
            BlackholeInboundHandler::new(test_ctx(), "bh-dbl", ResponseConfig::None, "127.0.0.1:0");
        handler.start().await.unwrap();
        let result = handler.start().await;
        assert!(result.is_err());
        handler.close().await.unwrap();
    }
}
