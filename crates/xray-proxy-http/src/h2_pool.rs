//! h2 CONNECT 出站连接池（GH #609 / GH #203）。
//!
//! 对齐 Go `proxy/http/client.go` 的 `cachedH2Conns`：每个出站 handler 至多保留
//! **一条**已协商 h2 的代理连接，后续每个目标隧道在它上面开一条独立 CONNECT 流
//! （HTTP/2 多路复用），连接驱动任务归本池条目所有——不再挂插件级 scope（#609）。
//!
//! 归属（CLAUDE.md §3.5.5）：连接复用策略与 h2 客户端句柄都是协议方向件（同为
//! 一条 h2 连接服务的还有 splithttp `ManagerPool` / xdrive `ConnPool`，各自受
//! 自己的 wire 与配置语义约束），故留协议 crate；机制底座用 xray-frame
//! [`ComponentScope`]（组件任务账本唯一形态，§3.5.6 ①类），不新造 spawn 口。
//!
//! 边界：
//! - **池实例 = 出站 handler**：一个 `HttpOutboundConfig` 只有一个上游端点（配置解析 强制单
//!   server），故「池 key = 端点 + TLS/信任/认证 + socket 策略」由「一 handler
//!   一池」结构性满足，不同安全身份永不串池。
//! - **并发流数**由 h2 自身约束：`SendRequest::ready()` 等到远端 `SETTINGS_MAX_CONCURRENT_STREAMS`
//!   有空位再开流，池层不再叠第二套闸。
//! - **淘汰**只发生在连接级失败（未就绪 / 发请求 / 非 RST 应答错误）与停机；流级 失败（流 RST、非
//!   200 CONNECT 应答）只影响该流，不牵连同连接的其他隧道。
//! - 锁只保护池状态映射，**不跨 await 持有**。

use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use skeleton_infra::fx::Spawned;
use xray_frame::{LogFacade, PluginContext, scope::ComponentScope};

/// 一条可复用的 h2 客户端连接：客户端句柄 + 驱动任务 + 传输地址。
pub(crate) struct Entry {
    /// 世代号：淘汰按世代比对，陈旧驱动不得摘掉替换它的新条目。
    generation: u64,
    send_request: h2::client::SendRequest<Bytes>,
    driver: Spawned<()>,
    remote_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // 条目离开池（淘汰 / 停机 / 池销毁）即中止驱动：`Spawned` 的 drop 只
        // detach 不 abort，不显式收口就会留下无人驱动的连接（#609 的缺陷本体）。
        self.driver.abort();
    }
}

/// 一次 CONNECT 建立的隧道（流级，连接仍归池）。
pub(crate) struct H2Tunnel {
    pub(crate) status: http::StatusCode,
    pub(crate) send: SendStream<Bytes>,
    pub(crate) recv: RecvStream,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) local_addr: Option<SocketAddr>,
}

#[derive(Default)]
struct PoolState {
    entry: Option<Arc<Entry>>,
    closed: bool,
}

/// 出站 h2 连接池（每条出站 handler 一个）。
pub(crate) struct H2Pool {
    scope: ComponentScope,
    log: LogFacade,
    state: Mutex<PoolState>,
    generation: AtomicU64,
}

impl H2Pool {
    pub(crate) fn new(label: &'static str, log: LogFacade) -> Self {
        Self {
            scope: ComponentScope::new(label),
            log,
            state: Mutex::new(PoolState::default()),
            generation: AtomicU64::new(0),
        }
    }

    pub(crate) fn log(&self) -> &LogFacade {
        &self.log
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 登记连接驱动任务（组件账本，§3.5.6 ①类：寿命 = 池条目）。
    pub(crate) fn spawn_driver<F>(&self, fut: F) -> Result<Spawned<()>, String>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.scope.spawn(fut).map_err(|err| format!("h2 connection driver spawn rejected: {err}"))
    }

    /// 取现存可复用连接；驱动已终局（连接关闭 / GOAWAY 收尾 / 硬失败）的条目
    /// 就地淘汰并返回 `None`（下次拨号重建）。
    pub(crate) fn reusable(&self) -> Option<Arc<Entry>> {
        let mut state = self.state();
        let entry = state.entry.as_ref()?;
        let finished = entry.driver.is_finished();
        if finished {
            if let Some(dead) = state.entry.take() {
                dead.driver.abort();
            }
            return None;
        }
        Some(Arc::clone(entry))
    }

    /// 收编刚握手成功的连接。
    ///
    /// 并发首次拨号的竞争：先装入者胜，后到者的新连接随 `fresh` 归零中止（不留下
    /// 第二条无人复用的连接），返回已装入的条目。
    pub(crate) fn install(
        &self,
        send_request: h2::client::SendRequest<Bytes>,
        driver: Spawned<()>,
        remote_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
    ) -> Result<Arc<Entry>, String> {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        let fresh = Arc::new(Entry { generation, send_request, driver, remote_addr, local_addr });
        let mut state = self.state();
        if state.closed {
            return Err("http h2 pool is closed".to_string());
        }
        match &state.entry {
            Some(existing) => Ok(Arc::clone(existing)),
            None => {
                state.entry = Some(Arc::clone(&fresh));
                Ok(fresh)
            },
        }
    }

    /// 按世代淘汰条目：只有当前条目仍是 `generation` 才摘除（陈旧驱动不误杀替换者）。
    fn evict(&self, generation: u64) {
        let mut state = self.state();
        if state.entry.as_ref().is_some_and(|e| e.generation == generation) {
            if let Some(dead) = state.entry.take() {
                dead.driver.abort();
            }
        }
    }

    /// 在给定连接上开一条 CONNECT 流（每目标隧道一条，独立于兄弟流）。
    ///
    /// 连接级错误（未就绪 / 发请求失败 / 非 RST 的应答错误）⇒ 淘汰该连接，由调用
    /// 方的重试环重新拨号；流级 RST 只废本流，请求头构造错误（与连接无关）不淘汰。
    pub(crate) async fn open_connect(
        &self,
        entry: &Entry,
        host_port: &str,
        req_headers: &[(String, String)],
    ) -> Result<H2Tunnel, String> {
        let send_request = entry.send_request.clone();
        let mut send_request = match send_request.ready().await {
            Ok(ready) => ready,
            Err(err) => {
                self.evict(entry.generation);
                return Err(format!("h2 connection not ready: {err}"));
            },
        };
        let mut req_builder = http::Request::builder().method(http::Method::CONNECT).uri(host_port);
        let headers = req_builder
            .headers_mut()
            .ok_or_else(|| format!("h2 CONNECT invalid authority: {host_port}"))?;
        for (k, v) in req_headers {
            let name = http::HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| format!("h2 header name '{k}': {e}"))?;
            let value = http::HeaderValue::from_str(v)
                .map_err(|e| format!("h2 header '{k}' value '{v}': {e}"))?;
            headers.insert(name, value);
        }
        let request = req_builder.body(()).map_err(|e| format!("h2 build CONNECT request: {e}"))?;
        // eos=false：CONNECT 双向隧道，END_STREAM 由 poll_shutdown 发出
        // （Go：req.Body = io.Pipe，Close 时 pipe 写端关闭同语义）。
        let (response, send) = match send_request.send_request(request, false) {
            Ok(pair) => pair,
            Err(err) => {
                self.evict(entry.generation);
                return Err(format!("h2 send CONNECT: {err}"));
            },
        };
        let response = match response.await {
            Ok(response) => response,
            Err(err) => {
                // 流级 RST 只废本流（兄弟隧道照常，重试环会重开一条）；连接级
                // 错误（IO / GOAWAY / 协议违规）才淘汰连接。
                if !err.is_reset() {
                    self.evict(entry.generation);
                }
                return Err(format!("h2 CONNECT response: {err}"));
            },
        };
        Ok(H2Tunnel {
            status: response.status(),
            send,
            recv: response.into_body(),
            remote_addr: entry.remote_addr,
            local_addr: entry.local_addr,
        })
    }

    /// 同步收口：关闸 + 丢弃池内连接（驱动随条目 drop 中止）。停机执行体调用。
    fn close_sync(&self, reason: &str) {
        self.scope.close_gate();
        let entry = {
            let mut state = self.state();
            state.closed = true;
            state.entry.take()
        };
        if let Some(entry) = entry {
            entry.driver.abort();
            self.log.debug(format!("http h2 pool closed ({reason}): 1 pooled connection dropped"));
        }
    }

    /// 显式收口 + 等净（测试断言用；生产停机走 [`Self::watch_shutdown`] /
    /// `Drop` 的同步收口）。
    #[cfg(test)]
    pub(crate) async fn close(&self, timeout: std::time::Duration) {
        self.close_sync("explicit close");
        // drain 的停机报告由 ComponentScope 内部落日志（panic 清单 + 未完成数）。
        let _ = self.scope.drain(timeout).await;
    }

    /// 插件停机观察：ctx 取消即收口池内连接（不等 handler drop）。
    ///
    /// watcher 住本池账本：池先销毁时随 scope 中止，不会滞留成进程级孤儿任务。
    pub(crate) fn watch_shutdown(self: &Arc<Self>, ctx: &PluginContext) {
        let token = ctx.token();
        let weak = Arc::downgrade(self);
        let spawned = self.scope.spawn(async move {
            token.cancelled().await;
            if let Some(pool) = weak.upgrade() {
                pool.close_sync("plugin shutdown");
            }
        });
        if let Err(err) = spawned {
            self.log.debug(format!("http h2 pool shutdown watcher not spawned: {err}"));
        }
    }

    /// 池内驱动任务在途数（诊断/测试断言锚）。
    #[cfg(test)]
    pub(crate) fn active_drivers(&self) -> usize {
        self.scope.in_flight()
    }
}

impl Drop for H2Pool {
    fn drop(&mut self) {
        // handler 先于停机取消被 drop 时同样不留无人驱动的连接。
        self.close_sync("pool dropped");
    }
}
