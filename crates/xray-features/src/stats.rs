//! Statistics interfaces.
//!
//! 对应 Go `features/stats/stats.go`：
//! - [`Counter`] / [`OnlineMap`] / [`Channel`] 三大接口
//! - [`Manager`] 注册表接口（含 `*OnlineMap*` / `*Channel*` 12 个方法）
//! - [`get_or_register_counter`] / [`get_or_register_online_map`] / [`get_or_register_channel`]
//!   工具函数
//! - [`subscribe_runnable_channel`] / [`unsubscribe_closable_channel`] 工具函数
//!
//! ## 与 Go 的语义对齐
//!
//! - `Counter::add` 返回**新值**（Go `Counter.Add` 接口注释写 "returns the previous value"，但
//!   `atomic.AddInt64` 实现返回更新后的值；运行期行为为准，GH #358）
//! - `Counter::set` 返回**旧值**（Go `atomic.SwapInt64`）
//! - `Manager::register_*` 在重名时返回 [`ManagerError::AlreadyRegistered`]， 对齐 Go 的
//!   `errors.New("... already registered.")`
//!
//! ## 异步
//!
//! 全 sync API：`Channel::publish` 只做有界准入入队，由 `Channel` 实现自持的
//! worker 转发消息；`Manager` 用 `RwLock<HashMap>` 互斥。这与 Go 模型对应
//! （Go 的 sync.RWMutex + buffered chan + goroutine broadcast）。

use std::sync::Arc;

use thiserror::Error;

/// Feature type identifier for Stats.
///
/// 对应 Go `stats.ManagerType()` 返回的接口类型指针。
pub const FEATURE_STATS: &str = "stats";

// ---------------------------------------------------------------------------
// Counter
// ---------------------------------------------------------------------------

/// Statistics counter interface.
///
/// 对应 Go `features/stats.Counter`。原子操作，线程安全。
/// - [`value`](Counter::value) → 当前值
/// - [`set`](Counter::set) → 设新值，返回旧值
/// - [`add`](Counter::add) → 加 delta，返回新值
pub trait Counter: Send + Sync {
    /// 当前值。对应 Go `Counter.Value() int64`。
    fn value(&self) -> i64;

    /// 设新值返回旧值。对应 Go `Counter.Set(int64) int64`（用 `atomic.SwapInt64`）。
    fn set(&self, value: i64) -> i64;

    /// 加 delta 返回新值。对应 Go `Counter.Add(int64) int64`（`atomic.AddInt64`
    /// 运行期返回更新后的值；Go 接口注释的 "previous value" 与实现矛盾，GH #358）。
    fn add(&self, delta: i64) -> i64;
}

// ---------------------------------------------------------------------------
// OnlineMap
// ---------------------------------------------------------------------------

/// 在线 IP 引用计数映射接口。
///
/// 对应 Go `features/stats.OnlineMap`：
/// - `add_ip` 增加引用计数，新 IP 时插入并 `count += 1`
/// - `remove_ip` 减少引用计数，归零时删除并 `count -= 1`
/// - `for_each` 在锁内回调，禁止回调内再调用 `add_ip` / `remove_ip`（死锁）
pub trait OnlineMap: Send + Sync {
    /// 唯一 IP 数。对应 Go `OnlineMap.Count() int`。
    fn count(&self) -> usize;

    /// 增加引用计数。对应 Go `OnlineMap.AddIP(string)`。
    fn add_ip(&self, ip: &str);

    /// 减少引用计数。对应 Go `OnlineMap.RemoveIP(string)`。
    fn remove_ip(&self, ip: &str);

    /// 遍历 `(ip, last_seen Unix 秒)`。回调返回 `false` 停止。
    /// 对应 Go `OnlineMap.ForEach(func(string, int64) bool)`。
    ///
    /// **死锁警告**：回调内禁止调用同一 `OnlineMap` 的 `add_ip` / `remove_ip`。
    fn for_each(&self, f: &mut dyn FnMut(&str, i64) -> bool);
}

// ---------------------------------------------------------------------------
// Channel
// ---------------------------------------------------------------------------

/// 通道消息类型（type-erased）。
///
/// Go 用 `interface{}`，Rust 等价为 `Arc<dyn Any + Send + Sync>`。
/// `Arc` 让多订阅者广播时 clone 廉价。
pub type ChannelMessage = Arc<dyn std::any::Any + Send + Sync>;

/// 退订回调：`Channel` 实现提供，[`ChannelSubscriber`] `Drop` 时按 ID 清理自己
/// 那一条登记。
///
/// 以 `Weak` 持有——订阅句柄不延长 Channel 生命周期，也不构成 `Arc` 环。
pub type SubscriberCleanup = std::sync::Weak<dyn Fn(u64) + Send + Sync>;

/// 订阅句柄。对应 Go `chan interface{}` 的拥有端。
///
/// 由 [`Channel::subscribe`] 创建，`Drop` 时**自动**注销自己那一次订阅
/// （Rust 侧更强的 RAII 契约；Go 只有显式 `Unsubscribe`）。
/// 显式 [`retire`](ChannelSubscriber::retire)（由 `Channel::unsubscribe` 调用）与
/// `Drop` 共用同一条幂等路径：恰好一次注销，重复调用无副作用。
pub struct ChannelSubscriber {
    /// 内部 mpsc Receiver。
    pub(crate) receiver: tokio::sync::mpsc::Receiver<ChannelMessage>,
    /// 订阅 ID（由 Channel 分配，用于 unsubscribe 查找）。
    pub(crate) id: u64,
    /// Drop 注销回调；`Channel::subscribe` 注入，直接 [`new`](Self::new) 构造时为 `None`
    /// （此时只有显式退订生效）。
    cleanup: Option<SubscriberCleanup>,
    /// 已注销标记：显式退订与 Drop 的幂等闸。
    retired: std::sync::atomic::AtomicBool,
}

impl ChannelSubscriber {
    /// 构造新订阅句柄（由 Channel 实现内部调用）。
    ///
    /// 调用方通常通过 [`Channel::subscribe`] 获取，而非直接构造。
    #[must_use]
    pub fn new(receiver: tokio::sync::mpsc::Receiver<ChannelMessage>, id: u64) -> Self {
        Self { receiver, id, cleanup: None, retired: std::sync::atomic::AtomicBool::new(false) }
    }

    /// 构造带 Drop 注销回调的订阅句柄（由 `Channel::subscribe` 实现调用）。
    #[must_use]
    pub fn with_cleanup(
        receiver: tokio::sync::mpsc::Receiver<ChannelMessage>,
        id: u64,
        cleanup: SubscriberCleanup,
    ) -> Self {
        Self {
            receiver,
            id,
            cleanup: Some(cleanup),
            retired: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 注销本订阅（恰好一次）：首次调用返回 `true`，重复调用返回 `false`。
    ///
    /// `Channel::unsubscribe` 与 `Drop` 都走这里，因此「显式退订 + Drop」不会重复注销。
    pub fn retire(&self) -> bool {
        !self.retired.swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// 接收下一条消息。对应 Go `<-subscriber`。
    ///
    /// 返回 `None` 表示通道关闭或被 drop。
    pub async fn recv(&mut self) -> Option<ChannelMessage> {
        self.receiver.recv().await
    }

    /// 尝试 downcast 接收并返回 `T: Clone + Send + Sync + 'static`。
    pub async fn recv_as<T>(&mut self) -> Option<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        let msg = self.recv().await?;
        msg.downcast_ref::<T>().cloned()
    }

    /// 订阅 ID（调试 / unsubscribe 用）。
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for ChannelSubscriber {
    fn drop(&mut self) {
        // 已被显式退订（retire 已置位）则 Drop 不再注销；否则由 RAII 注销恰好一次。
        let Some(cleanup) = self.cleanup.take() else {
            return;
        };
        if !self.retire() {
            return;
        }
        // Channel 已析构（weak 失效）时无需清理——登记表随它一起消失。
        if let Some(cleanup) = cleanup.upgrade() {
            cleanup(self.id);
        }
    }
}

/// 统计通道接口。
///
/// 对应 Go `features/stats.Channel`：发布订阅模型。
/// - [`publish`](Channel::publish) 同步入队，内部异步 task 转发到所有订阅者
/// - [`subscribe`](Channel::subscribe) / [`unsubscribe`](Channel::unsubscribe) 管理订阅
/// - [`start`](Channel::start) / [`close`](Channel::close) 控制 broadcast task 生命周期
pub trait Channel: Send + Sync {
    /// 发布消息。对应 Go `Channel.Publish(context.Context, interface{})`。
    ///
    /// **准入语义**（票 #353 / #454）——发布端准入与订阅端 fan-out 是两条独立策略：
    /// - `blocking=true`：准入队列满时**阻塞调用线程**直到有空位或通道关闭 （Go
    ///   `channelMessage.publish` 的 select 等待）。
    /// - `blocking=false`：非阻塞入队；队列超过硬上限时返回 [`ChannelError::Full`]
    ///   （typed、可见，绝不静默丢）。Go 此分支用无界 goroutine 兜底，Rust 用有界 兜底 + typed
    ///   overload 替代，属显式资源硬化差异，不作为 Go 逐字对等。
    ///
    /// 返回 `Err(Closed)` 表示通道已关闭；`Err(Full)` 表示非阻塞硬上限触顶。
    fn publish(&self, msg: ChannelMessage) -> Result<(), ChannelError>;

    /// 当前订阅者数量。对应 Go `len(c.Subscribers())`。
    fn subscribers(&self) -> usize;

    /// 订阅。对应 Go `Channel.Subscribe() (chan interface{}, error)`。
    fn subscribe(&self) -> Result<ChannelSubscriber, ChannelError>;

    /// 取消订阅。对应 Go `Channel.Unsubscribe(chan interface{}) error`。
    fn unsubscribe(&self, sub: &ChannelSubscriber) -> Result<(), ChannelError>;

    /// 是否运行中。对应 Go `Channel.Running() bool`。
    fn running(&self) -> bool;

    /// 启动 broadcast task。对应 Go `Channel.Start() error`。
    fn start(&self) -> Result<(), ChannelError>;

    /// 关闭 broadcast task。对应 Go `Channel.Close() error`。
    fn close(&self) -> Result<(), ChannelError>;
}

/// Channel 操作错误。对应 Go 隐式 `errors.New("...")` 的具体化。
#[derive(Debug, Error)]
pub enum ChannelError {
    /// 订阅者数已达上限。对应 Go `"Number of subscribers has reached limit"`。
    #[error("subscribers reached limit ({limit})")]
    SubscribersLimitReached { limit: usize },

    /// 通道已关闭，操作不允许。
    #[error("channel closed")]
    Closed,

    /// 非阻塞发布触顶（准入队列已达硬上限，`buffer_size + deferred_limit`）。
    ///
    /// Go 非阻塞分支用无界 goroutine 兜底；Rust 用有界兜底，触顶时返回本错误
    /// （typed、可见，绝不静默丢消息）。调用方可重试或降级。
    #[error("channel queue full")]
    Full,

    /// 通道未启动。
    #[error("channel not started")]
    NotStarted,

    /// worker 线程无法创建（OS 资源耗尽等）。
    #[error("channel worker spawn failed: {0}")]
    WorkerSpawn(String),

    /// 给定订阅 ID 不存在。
    #[error("subscriber {0} not found")]
    SubscriberNotFound(u64),
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// 统计管理器接口。
///
/// 对应 Go `features/stats.Manager`：管理 counters / onlineMaps / channels
/// 三类资源。所有 `visit_*` 方法在锁内回调，**禁止回调内调用 `register_*` /
/// `unregister_*`（死锁）**。
pub trait Manager: Send + Sync {
    // Counter
    /// 注册新 counter。重名返回 [`ManagerError::AlreadyRegistered`]。
    fn register_counter(&self, name: &str) -> Result<Arc<dyn Counter>, ManagerError>;

    /// 注销 counter。不存在时静默返回（对齐 Go）。
    fn unregister_counter(&self, name: &str);

    /// 获取 counter。不存在返回 `None`。
    fn get_counter(&self, name: &str) -> Option<Arc<dyn Counter>>;

    /// 遍历所有 counter。回调返回 `false` 停止。
    fn visit_counters(&self, f: &mut dyn FnMut(&str, &dyn Counter) -> bool);

    /// 取或注册 counter。对应 Go `Manager.GetOrRegisterCounter`（gh #359）：
    /// 查与建必须落在同一临界区，并发同键的每个调用方都拿到**同一实例**，
    /// 不存在「输家 AlreadyRegistered」。
    ///
    /// 默认实现是 get → register 两段 + 撞名回读（并发窗口内被抢先注册时
    /// 回读赢家而非报错）；有单锁条件的实现应覆盖为真原子版本。
    fn get_or_register_counter(&self, name: &str) -> Result<Arc<dyn Counter>, ManagerError> {
        if let Some(c) = self.get_counter(name) {
            return Ok(c);
        }
        match self.register_counter(name) {
            Err(e @ ManagerError::AlreadyRegistered { .. }) => self.get_counter(name).ok_or(e),
            other => other,
        }
    }

    // OnlineMap
    /// 注册新 OnlineMap。重名返回 [`ManagerError::AlreadyRegistered`]。
    fn register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>, ManagerError>;

    /// 注销 OnlineMap。不存在时静默返回。
    fn unregister_online_map(&self, name: &str);

    /// 获取 OnlineMap。不存在返回 `None`。
    fn get_online_map(&self, name: &str) -> Option<Arc<dyn OnlineMap>>;

    /// 遍历所有 OnlineMap。回调返回 `false` 停止。
    fn visit_online_maps(&self, f: &mut dyn FnMut(&str, &dyn OnlineMap) -> bool);

    /// 取或注册 OnlineMap。语义同 [`Manager::get_or_register_counter`]。
    fn get_or_register_online_map(&self, name: &str) -> Result<Arc<dyn OnlineMap>, ManagerError> {
        if let Some(om) = self.get_online_map(name) {
            return Ok(om);
        }
        match self.register_online_map(name) {
            Err(e @ ManagerError::AlreadyRegistered { .. }) => self.get_online_map(name).ok_or(e),
            other => other,
        }
    }

    // Channel
    /// 注册新 Channel。重名返回 [`ManagerError::AlreadyRegistered`]。
    fn register_channel(&self, name: &str) -> Result<Arc<dyn Channel>, ManagerError>;

    /// 注销 Channel。不存在时静默返回。
    fn unregister_channel(&self, name: &str);

    /// 获取 Channel。不存在返回 `None`。
    fn get_channel(&self, name: &str) -> Option<Arc<dyn Channel>>;

    /// 取或注册 Channel。语义同 [`Manager::get_or_register_counter`]。
    fn get_or_register_channel(&self, name: &str) -> Result<Arc<dyn Channel>, ManagerError> {
        if let Some(c) = self.get_channel(name) {
            return Ok(c);
        }
        match self.register_channel(name) {
            Err(e @ ManagerError::AlreadyRegistered { .. }) => self.get_channel(name).ok_or(e),
            other => other,
        }
    }

    /// 获取所有 `Count() > 0` 的 OnlineMap 名。
    /// 对应 Go `Manager.GetAllOnlineUsers() []string`。
    fn get_all_online_users(&self) -> Vec<String>;
}

/// Manager 操作错误。
#[derive(Debug, Error)]
pub enum ManagerError {
    /// 资源名已注册。对应 Go `"Counter X already registered."` 等。
    #[error("{kind} `{name}` already registered")]
    AlreadyRegistered { kind: &'static str, name: String },

    /// Channel 启动失败（Go `Channel.Start()` 错误）。
    ///
    /// Go 侧 `Channel.Start()` 返回 error，本仓此前把它误映射成「not implemented」
    /// （Go `NoopManager` 的语义）——启动失败不是「未实现」，错误分类失真会让调用方
    /// 误判为能力缺失。改为独立变体，携带底层原因。
    #[error("channel start failed: {0}")]
    ChannelStart(String),

    /// 注册表触及装配方显式设定的条目上界（bd 441no）。
    ///
    /// 此前超限复用 [`ManagerError::AlreadyRegistered`]（语义错：这里不是重名），
    /// 调用方 `.ok()` 一吞 ⇒ 计数永久静默。独立变体让「触顶」可被分类识别；
    /// Go 无条目上界，本变体只在装配方显式封顶时出现。
    #[error("{kind} registry full (limit {limit}): entry rejected")]
    CapacityExceeded { kind: &'static str, limit: usize },
}

// ---------------------------------------------------------------------------
// Helper free functions
// ---------------------------------------------------------------------------

/// 获取或注册 counter。对应 Go `GetOrRegisterCounter(m, name)`。
///
/// 已存在则返回现有的；否则注册新的。转发到 [`Manager::get_or_register_counter`]
/// ——并发同键在实现侧单临界区内解析（gh #359），这里不再自己做「先读后写」。
pub fn get_or_register_counter(
    m: &dyn Manager,
    name: &str,
) -> Result<Arc<dyn Counter>, ManagerError> {
    m.get_or_register_counter(name)
}

/// 获取或注册 OnlineMap。对应 Go `GetOrRegisterOnlineMap(m, name)`。
pub fn get_or_register_online_map(
    m: &dyn Manager,
    name: &str,
) -> Result<Arc<dyn OnlineMap>, ManagerError> {
    m.get_or_register_online_map(name)
}

/// 获取或注册 Channel。对应 Go `GetOrRegisterChannel(m, name)`。
pub fn get_or_register_channel(
    m: &dyn Manager,
    name: &str,
) -> Result<Arc<dyn Channel>, ManagerError> {
    m.get_or_register_channel(name)
}

/// 订阅 Runnable Channel（首个订阅者触发 `start`）。
/// 对应 Go `SubscribeRunnableChannel(c)`。
pub fn subscribe_runnable_channel(c: &dyn Channel) -> Result<ChannelSubscriber, ChannelError> {
    if c.subscribers() == 0 {
        c.start()?;
    }
    c.subscribe()
}

/// 取消订阅 Closable Channel（无订阅者时触发 `close`）。
/// 对应 Go `UnsubscribeClosableChannel(c, sub)`。
pub fn unsubscribe_closable_channel(
    c: &dyn Channel,
    sub: &ChannelSubscriber,
) -> Result<(), ChannelError> {
    c.unsubscribe(sub)?;
    if c.subscribers() == 0 {
        c.close()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_stats_constant() {
        assert_eq!(FEATURE_STATS, "stats");
    }

    /// 仅测试用的 Manager 替身：`register_*` 一律报错，`get_*` 一律未命中。
    /// 生产实现在 `xray-app-stats`（真实计数）；本仓此前的 `NoopManager` 生产零消费，
    /// 已归零（bd wzya8）。
    struct StubManager;

    impl Manager for StubManager {
        fn register_counter(&self, _name: &str) -> Result<Arc<dyn Counter>, ManagerError> {
            Err(ManagerError::AlreadyRegistered { kind: "Counter", name: "stub".into() })
        }

        fn unregister_counter(&self, _name: &str) {}

        fn get_counter(&self, _name: &str) -> Option<Arc<dyn Counter>> {
            None
        }

        fn visit_counters(&self, _f: &mut dyn FnMut(&str, &dyn Counter) -> bool) {}

        fn register_online_map(&self, _name: &str) -> Result<Arc<dyn OnlineMap>, ManagerError> {
            Err(ManagerError::AlreadyRegistered { kind: "OnlineMap", name: "stub".into() })
        }

        fn unregister_online_map(&self, _name: &str) {}

        fn get_online_map(&self, _name: &str) -> Option<Arc<dyn OnlineMap>> {
            None
        }

        fn visit_online_maps(&self, _f: &mut dyn FnMut(&str, &dyn OnlineMap) -> bool) {}

        fn register_channel(&self, _name: &str) -> Result<Arc<dyn Channel>, ManagerError> {
            Err(ManagerError::AlreadyRegistered { kind: "Channel", name: "stub".into() })
        }

        fn unregister_channel(&self, _name: &str) {}

        fn get_channel(&self, _name: &str) -> Option<Arc<dyn Channel>> {
            None
        }

        fn get_all_online_users(&self) -> Vec<String> {
            Vec::new()
        }
    }

    // ----- Error display -----

    #[test]
    fn channel_error_display() {
        let e = ChannelError::SubscribersLimitReached { limit: 10 };
        assert_eq!(e.to_string(), "subscribers reached limit (10)");
        let e = ChannelError::Closed;
        assert_eq!(e.to_string(), "channel closed");
        let e = ChannelError::Full;
        assert_eq!(e.to_string(), "channel queue full");
        let e = ChannelError::NotStarted;
        assert_eq!(e.to_string(), "channel not started");
        let e = ChannelError::SubscriberNotFound(42);
        assert_eq!(e.to_string(), "subscriber 42 not found");
    }

    #[test]
    fn manager_error_display() {
        let e = ManagerError::AlreadyRegistered { kind: "Counter", name: "x".into() };
        assert_eq!(e.to_string(), "Counter `x` already registered");
        let e = ManagerError::ChannelStart("channel closed".into());
        assert_eq!(e.to_string(), "channel start failed: channel closed");
    }

    // ----- get_or_register_* 走 register 路径（真实实现在 app-stats） -----

    #[test]
    fn get_or_register_counter_propagates_register_error() {
        // get 返回 None → 走 register 路径 → 错误透传
        let res = get_or_register_counter(&StubManager, "c");
        assert!(matches!(res, Err(ManagerError::AlreadyRegistered { kind: "Counter", .. })));
    }

    #[test]
    fn get_or_register_online_map_propagates_register_error() {
        let res = get_or_register_online_map(&StubManager, "u");
        assert!(matches!(res, Err(ManagerError::AlreadyRegistered { kind: "OnlineMap", .. })));
    }

    #[test]
    fn get_or_register_channel_propagates_register_error() {
        let res = get_or_register_channel(&StubManager, "ch");
        assert!(matches!(res, Err(ManagerError::AlreadyRegistered { kind: "Channel", .. })));
    }
}
