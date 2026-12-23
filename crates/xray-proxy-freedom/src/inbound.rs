//! Freedom 入站处理器：accept 连接后直接 dial 目标并双向转发。
//!
//! Go 中 Freedom 不注册 inbound（通常用 dokodemo 代替），
//! 但 Rust 侧为满足 InboundListener 注册要求，提供此实现。
//!
//! ## 行为
//!
//! Accept TCP 连接后，用预定义目标地址通过 dispatcher 拨号目标，双向 copy 数据。
//! 语义类似 dokodemo-door + freedom outbound 的组合。

use std::{
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};
use xray_app_dispatcher::{OutboundHandlerManager, default::SimpleOhm};
use xray_common::net::destination::Destination;
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::scope::ComponentScope;

/// close 的排空期限（drain 三段中 abort 在途后的等净上限）。
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Freedom 入站处理器。accept 连接后 dial 预定义目标并双向转发。
pub struct FreedomInboundHandler {
    /// Handler 唯一标识。
    tag: String,
    /// 监听地址。
    listen_addr: String,
    /// 预定义目标地址（类似 dokodemo）。
    dest: Destination,
    /// 出站管理器。
    ohm: Arc<SimpleOhm>,
    /// 缓存的监听端口（start 成功后填；close 排空后归零）。
    cached_port: AtomicU16,
    /// 本组件的任务账本（accept 环 + 每连接任务同账，ADR-0004 组件自有
    /// 账本；`Some` = 已启动）。stop 面 = [`InboundListener::close`] 的 drain。
    scope: Mutex<Option<ComponentScope>>,
    /// start/close 串行闸（1 permit，持有跨 await）：并发 start 不会开第二份
    /// listener/账本；slot 锁只在短临界区持有（不跨 await）。
    lifecycle: Semaphore,
}

impl FreedomInboundHandler {
    /// 构造 Freedom 入站处理器。
    pub fn new(
        tag: impl Into<String>,
        listen_addr: impl Into<String>,
        dest: Destination,
        ohm: Arc<SimpleOhm>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen_addr: listen_addr.into(),
            dest,
            ohm,
            cached_port: AtomicU16::new(0),
            scope: Mutex::new(None),
            lifecycle: Semaphore::new(1),
        }
    }
}

#[async_trait]
impl InboundListener for FreedomInboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> Result<(), InboundError> {
        let _gate = self
            .lifecycle
            .acquire()
            .await
            .expect("freedom inbound lifecycle semaphore is never closed");
        if self.scope.lock().await.is_some() {
            return Err(InboundError::AlreadyStarted(self.tag.clone()));
        }
        // 先检查 default handler 是否存在，失败时槽位仍空（可直接重试）。
        let handler = match self.ohm.get_default_handler() {
            Some(h) => h,
            None => {
                return Err(InboundError::ListenError(
                    "no default outbound handler registered".into(),
                ));
            },
        };
        let listener = TcpListener::bind(&self.listen_addr)
            .await
            .map_err(|e| InboundError::ListenError(e.to_string()))?;
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let dest = self.dest.clone();
        let tag = self.tag.clone();
        // 本代账本（ADR-0004 组件自有账本）：accept 环 + 每连接任务同账；循环体
        // 只持弱引用句柄（破自引用环）——owner 留在 self.scope。
        let scope = ComponentScope::new(format!("freedom-inbound:{}", self.tag));
        let conns = scope.downgrade();
        scope
            .spawn(async move {
                loop {
                    let (stream, _peer) = match listener.accept().await {
                        Ok(v) => v,
                        Err(e) => {
                            crate::FREEDOM_LOG
                                .warn(format!("freedom inbound accept failed tag={tag} error={e}"));
                            continue;
                        },
                    };
                    let handler = Arc::clone(&handler);
                    let dest = dest.clone();
                    if let Err(err) = conns.spawn(async move {
                        use xray_buf::io::{new_reader, new_writer};
                        use xray_transport::link::Link;
                        let (read_half, write_half) = tokio::io::split(stream);
                        let link = Link::new(new_reader(read_half), new_writer(write_half));
                        let _ = handler.dispatch(&dest, link).await;
                    }) {
                        crate::FREEDOM_LOG.debug(format!(
                            "freedom inbound conn task rejected tag={tag} error={err}"
                        ));
                    }
                }
            })
            .map_err(|err| {
                InboundError::AcceptError(format!("freedom accept loop spawn rejected: {err}"))
            })?;
        *self.scope.lock().await = Some(scope);
        self.cached_port.store(port, Ordering::SeqCst);
        crate::FREEDOM_LOG.info(format!("freedom inbound started tag={} port={port}", self.tag));
        Ok(())
    }

    async fn close(&self) -> Result<(), InboundError> {
        let _gate = self
            .lifecycle
            .acquire()
            .await
            .expect("freedom inbound lifecycle semaphore is never closed");
        let scope = self.scope.lock().await.take();
        let Some(scope) = scope else {
            return Err(InboundError::Closed(self.tag.clone()));
        };
        // 排空档（三段：关闸 → abort 在途 → 等净）：accept 环随 abort 释放
        // listener，每连接任务一并取消；排空报告由持有件落日志，此处只判成败。
        let report = scope.drain(CLOSE_DRAIN_TIMEOUT).await;
        self.cached_port.store(0, Ordering::SeqCst);
        if report.timed_out > 0 {
            return Err(InboundError::Closed(format!(
                "{}: {} task(s) unfinished after drain",
                self.tag, report.timed_out
            )));
        }
        crate::FREEDOM_LOG.info(format!("freedom inbound closed tag={}", self.tag));
        Ok(())
    }

    fn port(&self) -> u16 {
        self.cached_port.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize},
        time::Duration,
    };

    use tokio::sync::Notify;
    use xray_app_dispatcher::default::{DispatchHandler, PinFuture};
    use xray_common::net::{address::Address, network::Network, port::Port};
    use xray_transport::link::Link;

    use super::*;

    fn dummy_dest() -> Destination {
        Destination::new(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(0), Network::TCP)
    }

    /// 默认出站替身：记 dispatch 次数；`hang=true` 时 dispatch 永不完成
    /// （用于验证 close 取消在途连接任务，`dropped` 标记 future 是否被 drop）。
    #[derive(Clone)]
    struct TestOutbound {
        calls: Arc<AtomicUsize>,
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
        hang: bool,
    }

    impl TestOutbound {
        fn new(hang: bool) -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                started: Arc::new(Notify::new()),
                dropped: Arc::new(AtomicBool::new(false)),
                hang,
            }
        }
    }

    impl std::fmt::Debug for TestOutbound {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("TestOutbound")
        }
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl DispatchHandler for TestOutbound {
        fn tag(&self) -> &str {
            "test-default"
        }

        fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            let hang = self.hang;
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                let _link = link;
                let _guard = DropFlag(dropped);
                if hang {
                    std::future::pending::<()>().await;
                }
            })
        }
    }

    fn wired_ohm(hang: bool) -> (Arc<SimpleOhm>, TestOutbound) {
        let outbound = TestOutbound::new(hang);
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(outbound.clone()));
        (ohm, outbound)
    }

    async fn wait_calls(outbound: &TestOutbound, want: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while outbound.calls.load(Ordering::SeqCst) < want {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dispatch 未在界时间内发生");
    }

    #[test]
    fn port_zero_before_start() {
        let ohm = Arc::new(SimpleOhm::new());
        let handler = FreedomInboundHandler::new("fr-test", "127.0.0.1:0", dummy_dest(), ohm);
        assert_eq!(handler.port(), 0);
    }

    #[tokio::test]
    async fn start_without_default_handler_fails_and_is_retryable() {
        let ohm = Arc::new(SimpleOhm::new());
        let handler =
            FreedomInboundHandler::new("fr-no-default", "127.0.0.1:0", dummy_dest(), ohm.clone());
        assert!(matches!(handler.start().await, Err(InboundError::ListenError(_))));
        assert_eq!(handler.port(), 0);
        // 失败 start 后未处于已启动态：close 报 Closed；同实例可重试 start。
        assert!(matches!(handler.close().await, Err(InboundError::Closed(_))));
        ohm.set_default(Arc::new(TestOutbound::new(false)));
        handler.start().await.expect("注册 default handler 后同实例必须可重试");
        assert!(handler.port() > 0);
        handler.close().await.unwrap();
    }

    #[tokio::test]
    async fn double_start_and_repeated_close_semantics() {
        let (ohm, _outbound) = wired_ohm(false);
        let handler = FreedomInboundHandler::new("fr-dbl", "127.0.0.1:0", dummy_dest(), ohm);
        assert!(matches!(handler.close().await, Err(InboundError::Closed(_))));
        handler.start().await.unwrap();
        assert!(matches!(handler.start().await, Err(InboundError::AlreadyStarted(_))));
        handler.close().await.unwrap();
        assert!(matches!(handler.close().await, Err(InboundError::Closed(_))));
    }

    #[tokio::test]
    async fn close_releases_listener_port_for_immediate_rebind() {
        let (ohm, _outbound) = wired_ohm(false);
        let handler = FreedomInboundHandler::new("fr-rebind", "127.0.0.1:0", dummy_dest(), ohm);
        handler.start().await.unwrap();
        let port = handler.port();
        assert!(port > 0);
        handler.close().await.unwrap();
        assert_eq!(handler.port(), 0);

        // 旧 listener 必须已释放：同址立刻可绑（旧实现 close 只翻标志位 ⇒ 这里错）。
        let rebound = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
        assert!(rebound.is_ok(), "close 后端口未释放: {:?}", rebound.err());
        drop(rebound);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "close 后旧端口必须拒连"
        );
    }

    #[tokio::test]
    async fn close_stops_accepting_and_dispatching_new_connections() {
        let (ohm, outbound) = wired_ohm(false);
        let handler = FreedomInboundHandler::new("fr-stop", "127.0.0.1:0", dummy_dest(), ohm);
        handler.start().await.unwrap();
        let port = handler.port();

        let conn = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        wait_calls(&outbound, 1).await;
        drop(conn);

        handler.close().await.unwrap();
        assert_eq!(handler.port(), 0);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "close 后旧端口不得再接受连接"
        );
        assert_eq!(outbound.calls.load(Ordering::SeqCst), 1, "close 后不得再 dispatch 新连接");
    }

    #[tokio::test]
    async fn close_cancels_in_flight_connection_task_within_bound() {
        let (ohm, outbound) = wired_ohm(true);
        let handler = FreedomInboundHandler::new("fr-drain", "127.0.0.1:0", dummy_dest(), ohm);
        handler.start().await.unwrap();
        let port = handler.port();
        let conn = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), outbound.started.notified())
            .await
            .expect("连接任务必须已启动");
        assert_eq!(outbound.calls.load(Ordering::SeqCst), 1);
        assert!(!outbound.dropped.load(Ordering::SeqCst));

        let result = tokio::time::timeout(Duration::from_secs(2), handler.close()).await;
        assert!(result.is_ok(), "close 必须在界时间内完成（不得挂死）");
        result.unwrap().unwrap();
        assert_eq!(handler.port(), 0);
        assert!(outbound.dropped.load(Ordering::SeqCst), "在途连接任务必须被 close 取消");
        drop(conn);
        assert!(
            tokio::net::TcpListener::bind(("127.0.0.1", port)).await.is_ok(),
            "close 返回即端口已释放"
        );
    }

    #[tokio::test]
    async fn repeated_start_close_cycles_do_not_leak_tasks_or_ports() {
        let (ohm, outbound) = wired_ohm(false);
        let handler = FreedomInboundHandler::new("fr-cycle", "127.0.0.1:0", dummy_dest(), ohm);
        for cycle in 0..3 {
            handler.start().await.unwrap();
            let port = handler.port();
            assert!(port > 0, "cycle {cycle}: 必须绑定端口");

            // 每代只允许一个 accept 环：新连接 dispatch 次数严格 +1。
            let conn = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            wait_calls(&outbound, cycle + 1).await;
            assert_eq!(outbound.calls.load(Ordering::SeqCst), cycle + 1);
            drop(conn);

            handler.close().await.unwrap();
            assert_eq!(handler.port(), 0);
            assert!(
                tokio::net::TcpListener::bind(("127.0.0.1", port)).await.is_ok(),
                "cycle {cycle}: close 后端口必须释放（无 FD 泄漏）"
            );
        }
    }

    #[tokio::test]
    async fn bind_failure_leaves_handler_restartable() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let (ohm, _outbound) = wired_ohm(false);
        let handler = FreedomInboundHandler::new(
            "fr-bindfail",
            format!("127.0.0.1:{port}"),
            dummy_dest(),
            ohm,
        );
        assert!(handler.start().await.is_err(), "端口被占必须启动失败");
        assert_eq!(handler.port(), 0);
        assert!(matches!(handler.close().await, Err(InboundError::Closed(_))));
        drop(occupied);
        handler.start().await.expect("端口释放后同实例必须可重试");
        handler.close().await.unwrap();
    }
}
