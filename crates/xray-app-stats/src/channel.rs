//! Channel 实现。
//!
//! 对应 Go `app/stats/channel.go`：
//! - `Channel struct { channel chan channelMessage; subscribers []chan interface{}; ... }`
//! - `Publish` 写入 publisher mpsc → 内部 goroutine 读 → 广播到 subscribers
//! - `Subscribe` / `Unsubscribe` 管理订阅列表
//! - `Start` 启动 broadcast goroutine；`Close` 关闭信号 + 清空订阅
//!
//! ## Rust 化实现（票 #353 / #454）
//!
//! 发布端与订阅端是**两条独立的背压路径**（源码级分离）：
//! - **发布端准入**：`publish` 入有界准入队列（容量 `buffer_size`）。`blocking=true`
//!   **阻塞调用线程**直到有空位（Go `channelMessage.publish` 的 select 等待）； `blocking=false`
//!   非阻塞入队，队列超软上限后仍接受、直到硬上限 `buffer_size + deferred_limit`，超出返回
//!   [`ChannelError::Full`]（typed、可见， 绝不静默丢——Go 的非阻塞分支会 spawn goroutine 兜底，Rust
//!   用有界兜底 + typed overload 替代，属显式资源硬化，不作为 Go 逐字对等）。
//! - **订阅端 fan-out**：worker 对每个 subscriber 逐条投递；队列满时等待（不丢）， 由 `close`
//!   取消。
//!
//! worker 是**独立 std 线程**（`start` 时 spawn）：不依赖 Tokio runtime ⇒ `start`
//! 在无 runtime 下也能真正建出 worker（不再出现「running=true 但无 worker」，
//! 票 #361）；`close` 关闸、唤唤醒、join worker（票 #354 单一边界）。
//!
//! 消息只经**一条**准入队列（`Mutex<VecDeque> + Condvar`），保持 FIFO。

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use parking_lot::{Condvar, Mutex};
use tokio::sync::mpsc;
use xray_features::stats::{
    Channel as ChannelTrait, ChannelError, ChannelMessage, ChannelSubscriber,
};

/// 通道配置。对应 Go `app/stats/config.proto::ChannelConfig`。
#[derive(Debug, Clone)]
pub struct ChannelConfig {
    /// 阻塞模式：准入队列满载时 `publish` 阻塞调用线程直到有空位。
    /// 对应 Go `ChannelConfig.Blocking`。
    pub blocking: bool,
    /// 订阅者数量上限（0 = 无限制）。对应 Go `ChannelConfig.SubscriberLimit`。
    pub subscriber_limit: usize,
    /// 准入队列软上限 / 每个 subscriber 的缓冲容量（0 = 1）。
    /// 对应 Go `ChannelConfig.BufferSize`。
    pub buffer_size: usize,
    /// 非阻塞模式在软上限之外允许的额外在途量（硬上限 = `buffer_size + deferred_limit`）。
    /// Go 非阻塞分支用无界 goroutine 兜底；Rust 用此有界兜底 + [`ChannelError::Full`]，
    /// 属显式资源硬化差异。
    pub deferred_limit: usize,
}

impl Default for ChannelConfig {
    /// 默认配置：与 Go `Manager.RegisterChannel` 内联值一致
    /// （`BufferSize: 64, Blocking: false`）+ 本仓有界兜底 4096。
    fn default() -> Self {
        Self { blocking: false, subscriber_limit: 0, buffer_size: 64, deferred_limit: 4096 }
    }
}

impl ChannelConfig {
    /// 准入队列软上限，至少 1（mpsc::channel 不接受 0）。
    fn effective_buffer(&self) -> usize {
        self.buffer_size.max(1)
    }

    /// 非阻塞模式的硬上限（软上限 + 有界兜底）。
    fn hard_max(&self) -> usize {
        self.effective_buffer().saturating_add(self.deferred_limit)
    }
}

/// 订阅列表共享句柄（unique ID + sender）。
type Subscribers = Arc<Mutex<Vec<(u64, mpsc::Sender<ChannelMessage>)>>>;

/// 发布准入队列（`Mutex<VecDeque>` + 两个 Condvar）。
///
/// `soft_max` = 阻塞模式的等待线（队列达到即 backpressure）；`hard_max` =
/// 非阻塞模式的拒绝线（超出返回 [`ChannelError::Full`]）。
struct AdmissionQueue {
    items: Mutex<VecDeque<ChannelMessage>>,
    /// 非空唤醒 worker。
    has_item: Condvar,
    /// 出队唤醒阻塞发布者。
    has_space: Condvar,
    soft_max: usize,
    hard_max: usize,
    closed: AtomicBool,
}

impl AdmissionQueue {
    fn new(soft_max: usize, hard_max: usize) -> Self {
        Self {
            items: Mutex::new(VecDeque::new()),
            has_item: Condvar::new(),
            has_space: Condvar::new(),
            soft_max,
            hard_max,
            closed: AtomicBool::new(false),
        }
    }

    /// 非阻塞准入：软上限以上仍接受，到硬上限返回 [`ChannelError::Full`]（不静默丢）。
    fn push_nonblocking(&self, msg: ChannelMessage) -> Result<(), ChannelError> {
        let mut items = self.items.lock();
        if self.closed.load(Ordering::SeqCst) {
            return Err(ChannelError::Closed);
        }
        if items.len() >= self.hard_max {
            return Err(ChannelError::Full);
        }
        items.push_back(msg);
        self.has_item.notify_one();
        Ok(())
    }

    /// 阻塞准入：队列达到软上限即等待出队（Go `publish` select 等待），close 解除。
    fn push_blocking(&self, msg: ChannelMessage) -> Result<(), ChannelError> {
        let mut items = self.items.lock();
        while items.len() >= self.soft_max {
            if self.closed.load(Ordering::SeqCst) {
                return Err(ChannelError::Closed);
            }
            self.has_space.wait(&mut items);
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(ChannelError::Closed);
        }
        items.push_back(msg);
        self.has_item.notify_one();
        Ok(())
    }

    /// 关闸：唤醒 worker 与所有阻塞发布者（`push_blocking` 见 closed 后返回 Closed）。
    ///
    /// 在 `items` 锁内置 closed 再 notify——避免「发布者刚判定未关闭、close 在判定与
    /// wait 之间置位并 notify」的丢失唤醒（Condvar 无记忆）。
    fn shutdown(&self) {
        let _items = self.items.lock();
        self.closed.store(true, Ordering::SeqCst);
        self.has_item.notify_all();
        self.has_space.notify_all();
    }
}

/// worker 线程句柄（`close` 时 join）。
struct Worker {
    join: JoinHandle<()>,
}

/// 生命周期状态（#354：start/close/subscribe/unsubscribe 同一把锁串行化）。
struct Lifecycle {
    worker: Option<Worker>,
    queue: Option<Arc<AdmissionQueue>>,
    running: bool,
    closed: bool,
}

/// 统计通道实现。
///
/// 对应 Go `app/stats.Channel`。线程安全。
pub struct StatsChannel {
    config: ChannelConfig,
    subscribers: Subscribers,
    /// 订阅句柄 Drop 时的注销回调（按 ID 清自己那一条）。
    /// 只捕获 `subscribers` 的弱引用——不延长 Channel 生命周期、不构成 Arc 环。
    cleanup: Arc<dyn Fn(u64) + Send + Sync>,
    lifecycle: Mutex<Lifecycle>,
    next_id: AtomicU64,
}

impl StatsChannel {
    /// 新建通道。对应 Go `NewChannel(config *ChannelConfig) *Channel`。
    #[must_use]
    pub fn new(config: ChannelConfig) -> Self {
        let subscribers: Subscribers = Arc::new(Mutex::new(Vec::new()));
        let subs = Arc::downgrade(&subscribers);
        let cleanup: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |id| {
            if let Some(subscribers) = subs.upgrade() {
                subscribers.lock().retain(|(sid, _)| *sid != id);
            }
        });
        Self {
            config,
            subscribers,
            cleanup,
            lifecycle: Mutex::new(Lifecycle {
                worker: None,
                queue: None,
                running: false,
                closed: true, // 初始未启动等价 closed=true
            }),
            next_id: AtomicU64::new(1),
        }
    }

    /// 默认配置新建。
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(ChannelConfig::default())
    }

    /// 当前是否有活跃 worker（测试 / 调试用）。
    #[cfg(test)]
    fn has_worker(&self) -> bool {
        self.lifecycle.lock().worker.is_some()
    }
}

/// worker 主循环：从准入队列取消息，逐条 fan-out 到当前订阅者。
///
/// 订阅者投递满时等待（`try_send` + 短睡重试，不丢），`closed` 后立即退出。
fn worker_loop(queue: Arc<AdmissionQueue>, subscribers: Subscribers) {
    loop {
        let msg = {
            let mut items = queue.items.lock();
            while items.is_empty() && !queue.closed.load(Ordering::SeqCst) {
                queue.has_item.wait(&mut items);
            }
            let msg = items.pop_front();
            if msg.is_some() {
                queue.has_space.notify_all();
            }
            msg
        };
        let Some(msg) = msg else { break };
        fan_out(&msg, &subscribers, &queue.closed);
    }
}

/// 把一条消息逐个投递给当前订阅者。订阅者队列满时等待，`closed` 后立即放弃。
fn fan_out(msg: &ChannelMessage, subscribers: &Subscribers, closed: &AtomicBool) {
    let senders: Vec<mpsc::Sender<ChannelMessage>> =
        subscribers.lock().iter().map(|(_, tx)| tx.clone()).collect();
    for tx in senders {
        loop {
            if closed.load(Ordering::SeqCst) {
                return;
            }
            match tx.try_send(Arc::clone(msg)) {
                Ok(()) => break,
                // 订阅者消费慢：等待其腾出容量（不丢，Go broadcast 同期等待）。
                Err(mpsc::error::TrySendError::Full(_)) => {
                    std::thread::sleep(Duration::from_millis(1));
                },
                // 接收端已 drop：跳过。
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
    }
}

impl ChannelTrait for StatsChannel {
    fn publish(&self, msg: ChannelMessage) -> Result<(), ChannelError> {
        let (queue, blocking) = {
            let lc = self.lifecycle.lock();
            if lc.closed {
                return Err(ChannelError::Closed);
            }
            let Some(queue) = &lc.queue else {
                return Err(ChannelError::NotStarted);
            };
            (Arc::clone(queue), self.config.blocking)
        };
        if blocking { queue.push_blocking(msg) } else { queue.push_nonblocking(msg) }
    }

    fn subscribers(&self) -> usize {
        self.subscribers.lock().len()
    }

    fn subscribe(&self) -> Result<ChannelSubscriber, ChannelError> {
        // #354：与 close/start 同一把锁串行化，close 后不可能再冒出新订阅者。
        let lc = self.lifecycle.lock();
        if lc.closed {
            return Err(ChannelError::Closed);
        }
        let mut subs = self.subscribers.lock();
        if self.config.subscriber_limit > 0 && subs.len() >= self.config.subscriber_limit {
            return Err(ChannelError::SubscribersLimitReached {
                limit: self.config.subscriber_limit,
            });
        }
        let (tx, rx) = mpsc::channel(self.config.effective_buffer());
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        subs.push((id, tx));
        Ok(ChannelSubscriber::with_cleanup(rx, id, Arc::downgrade(&self.cleanup)))
    }

    fn unsubscribe(&self, sub: &ChannelSubscriber) -> Result<(), ChannelError> {
        let _lc = self.lifecycle.lock();
        // 与 Drop 共用幂等闸：已退订（显式重复调用或 Drop 已清理）→ 直接 Ok。
        if !sub.retire() {
            return Ok(());
        }
        self.subscribers.lock().retain(|(id, _)| *id != sub.id());
        Ok(())
    }

    fn running(&self) -> bool {
        let lc = self.lifecycle.lock();
        lc.running && !lc.closed
    }

    fn start(&self) -> Result<(), ChannelError> {
        let mut lc = self.lifecycle.lock();
        if lc.running && !lc.closed {
            return Ok(()); // 已在跑，幂等
        }
        let queue =
            Arc::new(AdmissionQueue::new(self.config.effective_buffer(), self.config.hard_max()));
        let worker_queue = Arc::clone(&queue);
        let worker_subs = Arc::clone(&self.subscribers);
        // 独立 std 线程：无需 Tokio runtime（#361），blocking publish 也不会
        // 饿死 worker（worker 不占调用方线程）。
        let join = std::thread::Builder::new()
            .name("xray-stats-channel".to_string())
            .spawn(move || worker_loop(worker_queue, worker_subs))
            .map_err(|e| ChannelError::WorkerSpawn(e.to_string()))?;
        lc.worker = Some(Worker { join });
        lc.queue = Some(queue);
        lc.running = true;
        lc.closed = false;
        Ok(())
    }

    fn close(&self) -> Result<(), ChannelError> {
        let mut lc = self.lifecycle.lock();
        if lc.closed {
            return Ok(());
        }
        lc.closed = true;
        lc.running = false;
        if let Some(queue) = &lc.queue {
            queue.shutdown();
        }
        // 先清订阅（worker 投递会因 closed 立即放弃），再 join worker。
        self.subscribers.lock().clear();
        if let Some(worker) = lc.worker.take()
            && worker.join.join().is_err()
        {
            tracing::warn!(target: "xray_app_stats", "stats channel worker panicked");
        }
        lc.queue = None;
        Ok(())
    }
}

impl Drop for StatsChannel {
    fn drop(&mut self) {
        // 避免 worker 线程随 Channel 析构泄漏。
        let _ = self.close();
    }
}

impl std::fmt::Debug for StatsChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lc = self.lifecycle.lock();
        f.debug_struct("StatsChannel")
            .field("config", &self.config)
            .field("subscriber_count", &self.subscribers.lock().len())
            .field("running", &(lc.running && !lc.closed))
            .field("closed", &lc.closed)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use xray_features::stats::ChannelMessage;

    use super::*;

    fn make_msg<T: 'static + Send + Sync>(v: T) -> ChannelMessage {
        Arc::new(v)
    }

    #[test]
    fn config_default_matches_go() {
        let c = ChannelConfig::default();
        assert!(!c.blocking);
        assert_eq!(c.subscriber_limit, 0);
        assert_eq!(c.buffer_size, 64);
    }

    #[test]
    fn config_effective_buffer_min_one() {
        let c = ChannelConfig { buffer_size: 0, ..ChannelConfig::default() };
        assert_eq!(c.effective_buffer(), 1);
    }

    #[test]
    fn new_channel_initial_closed() {
        let c = StatsChannel::with_defaults();
        assert!(!c.running());
        assert!(!c.has_worker());
        // closed=true 时 running() 也返回 false
    }

    #[test]
    fn start_makes_running() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        assert!(c.running());
        assert!(c.has_worker(), "start 必须真正建出 worker（#361）");
    }

    #[test]
    fn start_is_idempotent() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        c.start().unwrap(); // 再次不报错
        assert!(c.running());
    }

    #[test]
    fn close_stops_running() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        c.close().unwrap();
        assert!(!c.running());
        assert!(!c.has_worker(), "close 必须 join 掉 worker");
    }

    #[test]
    fn close_is_idempotent() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        c.close().unwrap();
        c.close().unwrap(); // 再次不报错
    }

    #[test]
    fn subscribe_before_start_errors_closed() {
        let c = StatsChannel::with_defaults();
        match c.subscribe() {
            Err(ChannelError::Closed) => (),
            Err(e) => panic!("expected Closed, got {e:?}"),
            Ok(_) => panic!("expected Err, got Ok"),
        }
    }

    #[test]
    fn subscribe_after_start_ok() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let _sub = c.subscribe().expect("subscribe ok");
        assert_eq!(c.subscribers(), 1);
    }

    #[test]
    fn subscriber_limit_enforced() {
        let c =
            StatsChannel::new(ChannelConfig { subscriber_limit: 2, ..ChannelConfig::default() });
        c.start().unwrap();
        let _a = c.subscribe().unwrap();
        let _b = c.subscribe().unwrap();
        match c.subscribe() {
            Err(ChannelError::SubscribersLimitReached { limit: 2 }) => (),
            Err(e) => panic!("expected SubscribersLimitReached, got {e:?}"),
            Ok(_) => panic!("expected Err, got Ok"),
        }
    }

    #[test]
    fn unsubscribe_reduces_count() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let sub = c.subscribe().unwrap();
        assert_eq!(c.subscribers(), 1);
        c.unsubscribe(&sub).unwrap();
        assert_eq!(c.subscribers(), 0);
    }

    #[test]
    fn unsubscribe_unknown_silent() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let (_, fake_rx) = mpsc::channel(1);
        let fake = ChannelSubscriber::new(fake_rx, 999);
        // 不 panic 即可
        c.unsubscribe(&fake).unwrap();
    }

    /// 票 #360：Drop 即注销（不需要 publish / unsubscribe 触发）。
    #[test]
    fn drop_subscriber_removes_registration() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let sub = c.subscribe().unwrap();
        assert_eq!(c.subscribers(), 1);
        drop(sub);
        assert_eq!(c.subscribers(), 0, "Drop 必须立即注销自己那一条登记");
    }

    /// 票 #360：显式退订 + Drop 幂等（恰好注销一次，不误删后来的订阅）。
    #[test]
    fn explicit_unsubscribe_then_drop_is_idempotent() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let sub = c.subscribe().unwrap();
        c.unsubscribe(&sub).unwrap();
        assert_eq!(c.subscribers(), 0);
        // 再退订一次：幂等 Ok
        c.unsubscribe(&sub).unwrap();
        drop(sub);
        assert_eq!(c.subscribers(), 0);

        // Drop 的陈旧句柄不得删掉后续 ID 的订阅
        let later = c.subscribe().unwrap();
        assert_eq!(later.id(), 2);
        assert_eq!(c.subscribers(), 1);
    }

    /// 票 #360：RAII 注销后 `UnsubscribeClosableChannel` 的「无订阅者即 close」
    /// 策略照常可触发（通道不因僵尸登记而永不关闭）。
    #[test]
    fn drop_then_closable_policy_still_closes() {
        use xray_features::stats::{subscribe_runnable_channel, unsubscribe_closable_channel};

        let c: Arc<dyn ChannelTrait> = Arc::new(StatsChannel::with_defaults());
        let sub = subscribe_runnable_channel(c.as_ref()).unwrap();
        assert_eq!(c.subscribers(), 1);
        drop(sub);
        assert_eq!(c.subscribers(), 0);

        let sub = subscribe_runnable_channel(c.as_ref()).unwrap();
        unsubscribe_closable_channel(c.as_ref(), &sub).unwrap();
        assert!(!c.running(), "最后一个订阅者离开后 closable 通道必须关闭");
        assert_eq!(c.subscribers(), 0);
    }

    #[test]
    fn publish_to_no_subscribers_noop() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        c.publish(make_msg(42_u32)).expect("no-subscriber publish accepted");
    }

    #[test]
    fn publish_before_start_errors_closed() {
        let c = StatsChannel::with_defaults();
        // 未 start（closed=true）
        assert!(matches!(c.publish(make_msg(42_u32)), Err(ChannelError::Closed)));
    }

    #[test]
    fn publish_delivers_to_all_subscribers() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let mut s1 = c.subscribe().unwrap();
        let mut s2 = c.subscribe().unwrap();

        // 用 tokio runtime 测试 async recv
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            c.publish(make_msg(42_u32)).unwrap();
            let m1 = s1.recv().await.expect("s1 got msg");
            let m2 = s2.recv().await.expect("s2 got msg");
            assert_eq!(m1.downcast_ref::<u32>(), Some(&42));
            assert_eq!(m2.downcast_ref::<u32>(), Some(&42));
        });
    }

    #[test]
    fn publish_after_close_subscribers_get_none() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let mut s = c.subscribe().unwrap();
        c.close().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let m = s.recv().await;
            assert!(m.is_none(), "subscriber must get None after close");
        });
    }

    #[test]
    fn unsubscribe_stops_delivery() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let s1 = c.subscribe().unwrap();
        c.unsubscribe(&s1).unwrap();
        // 即使 publish，s1 也收不到（sender 已 remove）
        // 但 s1 仍持有 Receiver，drop 时也 OK
        c.publish(make_msg(1_u32)).unwrap();
        // 验证 subscribers 列表已清空
        assert_eq!(c.subscribers(), 0);
    }

    #[test]
    fn recv_as_downcasts() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let mut s = c.subscribe().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            c.publish(make_msg("hello".to_string())).unwrap();
            let msg: String = s.recv_as::<String>().await.expect("got string");
            assert_eq!(msg, "hello");
        });
    }

    #[test]
    fn debug_format_works() {
        let c = StatsChannel::with_defaults();
        let s = format!("{c:?}");
        assert!(s.contains("StatsChannel"));
    }

    #[test]
    fn implements_features_channel_trait() {
        let c: Arc<dyn ChannelTrait> = Arc::new(StatsChannel::with_defaults());
        c.start().unwrap();
        let _sub = c.subscribe().unwrap();
        assert_eq!(c.subscribers(), 1);
        assert!(c.running());
        c.close().unwrap();
        assert!(!c.running());
    }

    #[test]
    fn subscriber_id_increments() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        let s1 = c.subscribe().unwrap();
        let s2 = c.subscribe().unwrap();
        assert_eq!(s1.id(), 1);
        assert_eq!(s2.id(), 2);
    }

    /// 票 #353（blocking=true）：准入队列达软上限后 `publish` 阻塞调用线程，
    /// 直到消费方腾出容量再解除，且全程 FIFO、恰好一次（Go `publish` select 语义）。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试需在独立 OS 线程验证 blocking publish 阻塞语义"
    )]
    #[test]
    fn blocking_publish_backpressures_until_capacity() {
        let c = Arc::new(StatsChannel::new(ChannelConfig {
            blocking: true,
            buffer_size: 1,
            ..ChannelConfig::default()
        }));
        c.start().unwrap();
        let mut sub = c.subscribe().unwrap();

        // 0 进 sub 缓冲（容量 1），worker 随即阻塞在满的 sub 上。
        c.publish(make_msg(0_u32)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // 1 被 worker 取走后阻塞投递；准入队列再次清空。
        c.publish(make_msg(1_u32)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // 2 停在准入队列（软上限 = 1）——此刻队列已满。
        c.publish(make_msg(2_u32)).unwrap();

        // 3 必须阻塞（队列已满）。
        let c2 = Arc::clone(&c);
        let (tx, rx) = std::sync::mpsc::channel();
        let publisher = std::thread::spawn(move || {
            let _ = tx.send(c2.publish(make_msg(3_u32)));
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(250)).is_err(),
            "blocking publish must stay pending while the admission queue is full"
        );

        // 消费方腾出容量 → 发布者解除，四条消息按 FIFO 恰好投递一次。
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let mut got = Vec::new();
        rt.block_on(async {
            while got.len() < 4 {
                match tokio::time::timeout(Duration::from_secs(2), sub.recv()).await {
                    Ok(Some(m)) => got.push(*m.downcast_ref::<u32>().unwrap()),
                    _ => break,
                }
            }
        });
        publisher.join().unwrap();
        assert_eq!(
            got,
            vec![0, 1, 2, 3],
            "backpressure must preserve FIFO and deliver exactly once"
        );
    }

    /// 票 #353（blocking=false，非阻塞分支）：准入队列达硬上限时返回 typed `Full`，
    /// 绝不静默丢（Go 用无界 goroutine 兜底的 Rust 有界替代）。
    #[test]
    fn nonblocking_queue_reports_full_at_hard_cap() {
        let q = AdmissionQueue::new(1, 1);
        q.push_nonblocking(make_msg(0_u32)).unwrap();
        assert!(matches!(q.push_nonblocking(make_msg(1_u32)), Err(ChannelError::Full)));
    }

    /// 票 #353（blocking=false）：慢订阅者不丢消息——队列兜底全部、FIFO 恰好一次。
    #[test]
    fn nonblocking_slow_subscriber_loses_nothing() {
        let c = Arc::new(StatsChannel::new(ChannelConfig {
            blocking: false,
            buffer_size: 1,
            ..ChannelConfig::default()
        }));
        c.start().unwrap();
        let mut sub = c.subscribe().unwrap();
        // worker 把 0 送进满的 sub 后阻塞在 1；其余停在准入队列（硬上限宽裕）。
        for i in 0..5_u32 {
            c.publish(make_msg(i)).expect("nonblocking admission accepts");
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let mut got = Vec::new();
        rt.block_on(async {
            while got.len() < 5 {
                match tokio::time::timeout(Duration::from_secs(2), sub.recv()).await {
                    Ok(Some(m)) => got.push(*m.downcast_ref::<u32>().unwrap()),
                    _ => break,
                }
            }
        });
        assert_eq!(got, vec![0, 1, 2, 3, 4], "slow subscriber must not lose or reorder messages");
    }

    /// 票 qx37 / #353：close 后 worker 退出（join），重启重建新 generation 并恢复投递。
    #[test]
    fn close_joins_worker_and_restart_recreates_it() {
        let c = StatsChannel::with_defaults();
        c.start().unwrap();
        c.close().unwrap();
        assert!(!c.has_worker(), "close must join the worker");

        // 重启后恢复投递。
        c.start().unwrap();
        assert!(c.has_worker());
        let mut sub = c.subscribe().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            c.publish(make_msg(7_u32)).unwrap();
            let m = tokio::time::timeout(std::time::Duration::from_millis(500), sub.recv())
                .await
                .expect("delivery after restart");
            assert_eq!(m.unwrap().downcast_ref::<u32>(), Some(&7));
        });
    }

    /// 票 #353：close 在 fan-out 被满订阅者阻塞时仍能及时 join worker（不悬挂）。
    #[allow(clippy::disallowed_methods, reason = "测试用挂钟度量 close 及时性，非生产取时")]
    #[test]
    fn close_cancels_blocked_fanout_promptly() {
        let c = Arc::new(StatsChannel::new(ChannelConfig {
            blocking: false,
            buffer_size: 1,
            ..ChannelConfig::default()
        }));
        c.start().unwrap();
        // 订阅者不消费 → 其队列（容量 1）填满后 worker 的 fan-out 会挂起等待。
        let _sub = c.subscribe().unwrap();
        c.publish(make_msg(0_u32)).unwrap();
        c.publish(make_msg(1_u32)).unwrap();
        std::thread::sleep(Duration::from_millis(50)); // 让 worker 进入等待

        let start = std::time::Instant::now();
        c.close().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "close must not hang on a blocked fan-out, took {:?}",
            start.elapsed()
        );
    }
}
