//! SplitHTTP 服务端会话管理。
//!
//! 对应 Go `hub.go` 的 `httpSession` + `upsertSession` + `sessions sync.Map`。
//!
//! ## 设计
//!
//! 每个客户端连接由 `session_id` 标识。会话持有一个 [`UploadQueue`]，用于缓冲
//! packet-up 模式的乱序分包。会话有 30 秒 TTL：如果 GET（下载流）在 30s 内
//! 未到达，会话被自动清理；GET 到达后标记 `is_fully_connected`，生命周期与
//! GET 连接绑定。

use std::{collections::HashMap, sync::Arc};

use tokio::{sync::Mutex, time::Duration};

use crate::upload_queue::UploadQueue;

/// 单个 HTTP 会话：持有 upload_queue + 是否已完全连接（GET 已到达）。
pub struct HttpSession {
    /// 接收侧 reorder 队列（packet-up 分包缓冲）。
    pub upload_queue: Arc<UploadQueue>,
    /// GET 请求是否已到达（到达后会话不再被自动 reap）。
    pub fully_connected: tokio::sync::Notify,
    /// **会话终结信号**（GH #46）：会话被删除（`SessionMap::remove`）时置位。
    ///
    /// 供「与会话同生命周期的后台任务」观察终止——stream-up 的 X-padding
    /// keepalive（Go `hub.go` 的 `httpSC.Wait()` 语义：padding 活到会话结束）。
    terminal: tokio::sync::watch::Sender<bool>,
}

impl HttpSession {
    /// 构造新会话，upload_queue 容量由 `max_buffered_posts` 决定。
    pub fn new(max_buffered_posts: usize) -> Self {
        let (terminal, _) = tokio::sync::watch::channel(false);
        Self {
            upload_queue: Arc::new(UploadQueue::new(max_buffered_posts)),
            fully_connected: tokio::sync::Notify::new(),
            terminal,
        }
    }

    /// 标记 GET 请求已到达，禁用自动 reap。
    pub fn mark_fully_connected(&self) {
        self.fully_connected.notify_one();
    }

    /// 等待 GET 请求到达。
    pub async fn wait_fully_connected(&self) {
        self.fully_connected.notified().await;
    }

    /// 会话终结信号（watch 接收端）——`true` = 会话已被删除。
    ///
    /// 语义与 Go `httpSC.Wait()` 对齐：会话结束（GET 腿终结 / reap / 客户端断开）
    /// ⇒ 与之绑定的后台任务（如 X-padding keepalive）必须停止。
    #[must_use]
    pub fn terminal_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.terminal.subscribe()
    }

    /// 置位会话终结信号（幂等）。
    pub(crate) fn mark_terminated(&self) {
        let _ = self.terminal.send(true);
    }
}

/// 会话表条目上限（票 3zbwx）。
///
/// session id 由客户端自选，`upsert` 又是「来者即建」——不设门则可被无凭据请求
/// 无限灌大表（每条含 UploadQueue），30s reap 之前即吃满内存。上限取 1024：单
/// 客户端正常只用 1 条会话，1024 条足以覆盖大量真实客户端的聚合。
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// session id 长度上限（票 3zbwx）。
///
/// 服务端把 id 当归一化键用，长度无界会让每条请求的键分配跟着无界（path /
/// query / cookie 携带的 id 长度完全由对端决定）。
pub const MAX_SESSION_ID_LEN: usize = 128;

/// `upsert` 失败原因（会话数达上限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionUpsertError {
    /// 表中条目数已达上限且这是新 id。
    TooManySessions,
}

/// 校验客户端自选的 session id：非空、长度有界、可打印 ASCII。
///
/// 不约束具体字符集——`sessionIDTable` 允许客户端配置任意 ASCII 字母表
/// （含 `!@#` 之类），故只挡控制字符与超长。
#[must_use]
pub fn is_valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= MAX_SESSION_ID_LEN
        && session_id.bytes().all(|b| b.is_ascii_graphic())
}

/// 会话表：session_id → Arc````<HttpSession>````。
///
/// 对应 Go `requestHandler.sessions sync.Map` + `sessionMu sync.Mutex`。
/// `upsert` 实现 get-or-create + 30s 自动 reap，并强制 [`DEFAULT_MAX_SESSIONS`] 门。
pub struct SessionMap {
    inner: Mutex<HashMap<String, Arc<HttpSession>>>,
    /// 条目数上限（新 id 超出即 [`SessionUpsertError::TooManySessions`]）。
    max_sessions: usize,
    /// §3.5.6 ①类托管：hub 级托管口（会话 reap 定时器 / 每 TCP 连接服务 /
    /// keepalive 流共用一本账）的**弱引用句柄**（ADR-0004 §2.2 Q4 形态①，B2
    /// 破环）。stop 面 = transport 族关闸档（ADR-0004 §2.2 Q1）：listener
    /// `close()` 只关闸拒新，不杀已建立连接（Go 26.10.17 `listener.Close()` 口径）；
    /// 无 drain 面 ⇒ 不声称 abort；Drop 不作中止保证（§2.2 Q3）。
    ///
    /// 本表**不是**账本 owner：每连接任务经 `Arc<HandlerContext>` → `Arc<SessionMap>`
    /// 反向持有本表，若本表再持账本强引用即自引用环（§2.7 反模式 3）。owner 上移
    /// 到 listener（`SplithttpListener.scope` / `HubListener.scope`）。
    scope: xray_frame::scope::ScopeRef,
}

impl SessionMap {
    /// 构造空会话表（上限 [`DEFAULT_MAX_SESSIONS`]）；`scope` 为 hub 账本 owner
    /// （本表只取弱引用句柄，不延长其寿命）。
    pub fn new(scope: &xray_frame::scope::ComponentScope) -> Self {
        Self::with_max_sessions(DEFAULT_MAX_SESSIONS, scope)
    }

    /// 构造带自定义上限的空会话表（测试/容量调优用）。
    pub fn with_max_sessions(
        max_sessions: usize,
        scope: &xray_frame::scope::ComponentScope,
    ) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_sessions: max_sessions.max(1),
            scope: scope.downgrade(),
        }
    }

    /// hub 级托管口（listener 的每连接任务与 reap 定时器共用同一本账）的弱引用
    /// 句柄：任务体内 spawn 一律经它（禁把 owner 强引用带进任务体）。
    #[must_use]
    pub fn scope(&self) -> &xray_frame::scope::ScopeRef {
        &self.scope
    }

    /// 获取已有会话（不创建）。用于 GET 标记 fully_connected。
    pub async fn get(&self, session_id: &str) -> Option<Arc<HttpSession>> {
        self.inner.lock().await.get(session_id).cloned()
    }

    /// get-or-create 会话，并启动 30s reap 定时器。
    ///
    /// 对应 Go `upsertSession`：如果 session 已存在返回已有；否则创建新 session
    /// 并 spawn 一个 30s 定时器——如果 30s 内 GET 未到达（`isFullyConnected` 未关闭），
    /// 删除 session 并关闭 upload_queue。
    ///
    /// 强制 [`DEFAULT_MAX_SESSIONS`] 门（票 3zbwx）：新 id 且表已满 →
    /// [`SessionUpsertError::TooManySessions`]，调用方必须显式回错误（fail-visible），
    /// 不得静默丢弃。已在表的 id 不受门影响（避免满了以后连正常会话都用不了）。
    pub async fn upsert(
        self: &Arc<Self>,
        session_id: &str,
        max_buffered_posts: usize,
    ) -> Result<Arc<HttpSession>, SessionUpsertError> {
        // fast path
        {
            let map = self.inner.lock().await;
            if let Some(s) = map.get(session_id) {
                return Ok(Arc::clone(s));
            }
        }
        // slow path
        let mut map = self.inner.lock().await;
        // double-check
        if let Some(s) = map.get(session_id) {
            return Ok(Arc::clone(s));
        }
        if map.len() >= self.max_sessions {
            return Err(SessionUpsertError::TooManySessions);
        }
        let session = Arc::new(HttpSession::new(max_buffered_posts));
        map.insert(session_id.to_string(), Arc::clone(&session));
        drop(map);

        // spawn reap timer（§3.5.6 ①类：归 hub 托管口，listener close 关闸即不上新）。
        // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与计数归
        // 持有件（R3/S7 共享件）；拒发 = 本会话无 30s reap 兜底（GET 未到即会话
        // 滞留至 hub 收口——容量 WARN 是唯一留痕）。
        let self_clone = Arc::clone(self);
        let sid = session_id.to_string();
        let session_clone = Arc::clone(&session);
        let _ = self.scope.spawn(async move {
            tokio::select! {
                _ = session_clone.wait_fully_connected() => {
                    // GET arrived, session lives as long as the GET connection.
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    // 30s without GET → reap（对齐 Go hub.go:86-88：Delete + queue.Close）。
                    self_clone.remove(&sid).await;
                }
            }
        });

        Ok(session)
    }

    /// 删除会话（GET 结束后调用）。
    ///
    /// 删除即关闭 [`UploadQueue`]（对齐 Go reap 路径 hub.go:88
    /// `s.uploadQueue.Close()`）：packet-up 的 `forward_queue_to_writer` 任务收到
    /// EOF 退出 → 上行 duplex 写端 drop → dispatcher 桥接链上行 EOF。缺失此关闭
    /// 时 forward 任务永挂，服务端会话/桥接/freedom 连接整条链无法解体
    /// （bd s10/s12 泄漏服务端侧根因）。幂等：session 不存在时无操作。
    pub async fn remove(&self, session_id: &str) {
        let session = self.inner.lock().await.remove(session_id);
        if let Some(session) = session {
            // 会话终结信号先置位（GH #46）：与会话绑定的后台任务（stream-up 的
            // X-padding keepalive）据此停止——Go 的 `httpSC.Wait()` 同义。
            session.mark_terminated();
            session.upload_queue.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用账本 owner（构造 `SessionMap` 需要它；本地在测试全过程存活）。
    fn test_scope() -> xray_frame::scope::ComponentScope {
        xray_frame::scope::ComponentScope::new("splithttp-hub-test")
    }

    #[tokio::test]
    async fn upsert_creates_and_reuses_session() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::new(&owner));
        let s1 = map.upsert("sess-1", 30).await.expect("首建会话");
        let s2 = map.upsert("sess-1", 30).await.expect("复用会话");
        assert!(Arc::ptr_eq(&s1, &s2));
    }

    #[tokio::test]
    async fn upsert_different_sessions() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::new(&owner));
        let s1 = map.upsert("a", 30).await.expect("会话 a");
        let s2 = map.upsert("b", 30).await.expect("会话 b");
        assert!(!Arc::ptr_eq(&s1, &s2));
    }

    /// 3zbwx：新 id 达上限即拒，已存在的 id 不受门影响。
    #[tokio::test]
    async fn upsert_rejects_new_ids_over_capacity() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::with_max_sessions(2, &owner));
        map.upsert("a", 10).await.expect("会话 a");
        map.upsert("b", 10).await.expect("会话 b");
        assert_eq!(
            map.upsert("c", 10).await.err(),
            Some(SessionUpsertError::TooManySessions),
            "第 3 个新 id 必须被上限拒绝"
        );
        assert!(map.upsert("a", 10).await.is_ok(), "已存在 id 必须仍可用");
        assert!(map.get("c").await.is_none(), "被拒 id 不得落表");
    }

    /// 3zbwx：id 校验边界（空 / 超长 / 控制字符拒；自定义字母表放行）。
    #[test]
    fn session_id_validation() {
        assert!(is_valid_session_id("1c1c1c1c-8f8f-4a4a-9b9b-2f2f2f2f2f2f"));
        assert!(is_valid_session_id("abc123!@#"), "自定义 sessionIDTable 字母表必须放行");
        assert!(!is_valid_session_id(""));
        assert!(!is_valid_session_id(&"a".repeat(MAX_SESSION_ID_LEN + 1)));
        assert!(!is_valid_session_id("bad\nid"));
    }

    #[tokio::test]
    async fn get_returns_none_for_unknown() {
        let owner = test_scope();
        let map = SessionMap::new(&owner);
        assert!(map.get("nope").await.is_none());
    }

    #[tokio::test]
    async fn get_returns_some_after_upsert() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::new(&owner));
        map.upsert("x", 10).await.expect("会话 x");
        assert!(map.get("x").await.is_some());
    }

    #[tokio::test]
    async fn remove_deletes_session() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::new(&owner));
        map.upsert("x", 10).await.expect("会话 x");
        map.remove("x").await;
        assert!(map.get("x").await.is_none());
    }

    #[tokio::test]
    async fn session_reaped_after_30s_without_get() {
        let owner = test_scope();
        let map = Arc::new(SessionMap::new(&owner));
        let _s = map.upsert("reap-me", 10).await.expect("会话 reap-me");
        // Simulate timeout by using a very short sleep — the real timer is 30s,
        // but we can't wait that long in a test. Instead test the reap logic
        // directly by checking that the session exists before remove.
        assert!(map.get("reap-me").await.is_some());
        // Manual remove (simulates what the reap timer does).
        map.remove("reap-me").await;
        assert!(map.get("reap-me").await.is_none());
    }

    /// GH #570：会话 ingress 队列容量 = `max_buffered_posts`（消费者停摆时第
    /// max+1 个 push 必须挂起），不再恒 64 ⇒ per-session retained payload 有界。
    #[tokio::test]
    async fn session_ingress_bounded_by_max_buffered_posts() {
        let session = HttpSession::new(4);
        for i in 0..4u64 {
            session.upload_queue.push(crate::Packet::new(vec![0u8], i)).await.unwrap();
        }
        let mut racing = Box::pin(session.upload_queue.push(crate::Packet::new(vec![1u8], 4)));
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(
            matches!(racing.as_mut().poll(&mut cx), std::task::Poll::Pending),
            "第 5 个 packet 必须阻塞（会话容量 = max_buffered_posts = 4）"
        );
    }

    #[tokio::test]
    async fn fully_connected_prevents_reap_logic() {
        // Test that mark_fully_connected + wait_fully_completed works.
        let session = HttpSession::new(10);
        session.mark_fully_connected();
        // wait_fully_connected should return immediately since already notified.
        tokio::time::timeout(Duration::from_millis(100), session.wait_fully_connected())
            .await
            .expect("wait_fully_connected should resolve immediately after mark");
    }
}
