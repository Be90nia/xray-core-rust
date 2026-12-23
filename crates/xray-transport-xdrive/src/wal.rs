//! 分段 WAL：writer（缓冲/切段/并发上传）+ reader（轮询/取段/丢弃）。
//! 对应 Go `wal.go`。
//!
//! 对象布局：`{prefix}/{seq:09}.seg`（数据段）、`.end`（正常结尾）、`.err`
//! （对端存储失败标记）。reader 按 seq 连续取段，水位线 = 本地 seq。
//!
//! Go→Rust 对应：goroutine/ctx → `SessionTasks`（`ComponentScope` 托管 +
//! `CancelToken` 取消，§3.5.6 ①类）；`chan` → `tokio::sync`（mpsc/Notify/watch）。

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use skeleton_infra::fx::CancelToken;

use crate::{
    LOG,
    params::Params,
    storage::{Entry, Storage, is_not_found},
};

/// 写缓冲切段前的合并 tick 数上限（Go `maxCoalescedTicks`）。
const MAX_COALESCED_TICKS: u32 = 8;

pub(crate) const SEG_SUFFIX: &str = ".seg";
pub(crate) const END_SUFFIX: &str = ".end";
pub(crate) const ERR_SUFFIX: &str = ".err";
pub(crate) const COMMIT_SUFFIX: &str = ".commit";
const WAL_COMMIT_MAGIC: &[u8; 8] = b"XDWALC01";
pub(crate) const WAL_COMMIT_BYTES: usize = 8 + 8 + 32;

/// 段对象名（Go `objectName`）：`{prefix}/{seq:09}{suffix}`。
#[must_use]
pub fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

/// 条目名 → 段序号（Go `parseEntry`）：后缀必须是 seg/end/err，序号非负整数。
#[must_use]
pub fn parse_entry(name: &str) -> Option<i64> {
    let dot = name.rfind('.')?;
    let suffix = &name[dot..];
    if suffix != SEG_SUFFIX && suffix != END_SUFFIX && suffix != ERR_SUFFIX {
        return None;
    }
    name[..dot].parse::<i64>().ok().filter(|seq| *seq >= 0)
}

/// `.commit` 条目名 → 段序号（Go `parseEntry(strings.TrimSuffix(name, commitSuffix) +
/// segSuffix)`）。
#[must_use]
pub(crate) fn parse_commit_entry(name: &str) -> Option<i64> {
    parse_entry(&format!("{}{SEG_SUFFIX}", name.strip_suffix(COMMIT_SUFFIX)?))
}

/// `.commit` 旁证（Go `encodeWALCommit`）：magic + BE len + sha256(data)。
#[must_use]
pub(crate) fn encode_wal_commit(data: &[u8]) -> Vec<u8> {
    let mut commit = Vec::with_capacity(WAL_COMMIT_BYTES);
    commit.extend_from_slice(WAL_COMMIT_MAGIC);
    commit.extend_from_slice(&u64::try_from(data.len()).unwrap_or(u64::MAX).to_be_bytes());
    commit.extend_from_slice(&Sha256::digest(data));
    commit
}

/// `.commit` 校验（Go `validWALCommit`）：长度/magic/段长上限/size/sha256 全对。
#[must_use]
pub(crate) fn valid_wal_commit(commit: &[u8], data: &[u8]) -> bool {
    if commit.len() != WAL_COMMIT_BYTES
        || &commit[..8] != WAL_COMMIT_MAGIC
        || data.is_empty()
        || data.len() > crate::params::MAX_SEGMENT_BYTES
    {
        return false;
    }
    let Ok(len) = <[u8; 8]>::try_from(&commit[8..16]) else { return false };
    if u64::from_be_bytes(len) != data.len() as u64 {
        return false;
    }
    let sum = Sha256::digest(data);
    commit[16..] == sum[..]
}

// ── WalWriter ────────────────────────────────────────────────────────────────

#[derive(Default)]
struct WriterState {
    buf: Vec<u8>,
    seq: i64,
    last_size: usize,
    held: u32,
    closed: bool,
    /// 首个失败原因（io::Error 不可克隆，存消息重建）。
    err: Option<String>,
}

/// writer 的跨任务共享核：上传任务/flush 循环与句柄共用同一 Arc。
struct WalWriterShared {
    storage: Arc<dyn Storage>,
    prefix: String,
    /// 每段一份上传许可。**切段前先取**（GH #726 / bd zr22e）——许可同时封顶
    /// 在飞与排队段数，排队字节 ≤ `concurrency × segment_bytes`。
    sem: Arc<tokio::sync::Semaphore>,
    tasks: crate::conn::SessionTasks,
    state: Mutex<WriterState>,
    /// 已交由上传任务、尚未落定的段数（Go `wg`）；`watch` 是 await 侧唤醒源。
    inflight: Arc<(AtomicUsize, tokio::sync::watch::Sender<usize>)>,
    /// 闸满时登记的写者 waker（`poll_write` 单写者，一槽足够）；上传落定即唤醒。
    write_wake: Mutex<Option<Waker>>,
}

impl WalWriterShared {
    fn finish_upload(&self) {
        let remaining = self.inflight.0.fetch_sub(1, Ordering::SeqCst) - 1;
        // `send_replace` 而非 `send`：无订阅者时 tokio `send` 回 Err 且不落值
        // （关闭序订阅之前全程无订阅者），计数停在初值 0 → 提前落 `.end` 丢段。
        self.inflight.1.send_replace(remaining);
        self.wake_write();
    }

    fn wake_write(&self) {
        if let Some(waker) = self.write_wake.lock().take() {
            waker.wake();
        }
    }
}

/// 分段 WAL 写侧（Go `walWriter`）：缓冲、按段切分、并发上传、定时 flush、
/// 关闭时冲净 + 落 `.end`。
pub struct WalWriter {
    shared: Arc<WalWriterShared>,
    segment_bytes: usize,
    flush_interval: Duration,
}

impl WalWriter {
    /// 构造并启动 flush 循环（Go `newWALWriter` + `go w.flushLoop()`）。
    pub(crate) fn new(
        storage: Arc<dyn Storage>,
        prefix: &str,
        params: &Params,
        tasks: crate::conn::SessionTasks,
    ) -> Arc<Self> {
        let shared = Arc::new(WalWriterShared {
            storage,
            prefix: prefix.to_string(),
            sem: Arc::new(tokio::sync::Semaphore::new(params.concurrency)),
            tasks,
            state: Mutex::new(WriterState::default()),
            inflight: Arc::new((AtomicUsize::new(0), tokio::sync::watch::channel(0_usize).0)),
            write_wake: Mutex::new(None),
        });
        let writer = Arc::new(Self {
            shared: Arc::clone(&shared),
            segment_bytes: params.segment_bytes,
            flush_interval: params.flush_interval,
        });
        if let Err(e) = shared.tasks.spawn(wal_writer_flush_loop(Arc::clone(&writer))) {
            LOG.warn(format!("xdrive wal: writer flush loop spawn rejected: {e}"));
        }
        writer
    }

    /// 追加数据（Go `Write`）的 poll 形态：上传闸满时不吞新字节（Pending +
    /// 登记 waker），上传落定即唤醒（GH #726 / bd zr22e）。
    ///
    /// 驻留上界 = 未满 1 段缓冲 + ≤ `concurrency` 个已切段（在飞/排队）。重入
    /// 安全：Pending 返回时 `data` 未入缓冲，调用方按 `Ok(n)` 的 n 续写。
    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut state = self.shared.state.lock();
        if let Some(err) = &state.err {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if state.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io.ErrClosedPipe: wal writer closed",
            )));
        }
        let mut accepted = 0;
        loop {
            // 满段先切走（需许可）；切不动即停在此（不越过一段继续吃字节）。
            if state.buf.len() >= self.segment_bytes {
                if !self.flush_locked(&mut state, Some(cx.waker()))? {
                    break;
                }
                continue;
            }
            let remaining = data.len() - accepted;
            if remaining == 0 {
                break;
            }
            let n = (self.segment_bytes - state.buf.len()).min(remaining);
            state.buf.extend_from_slice(&data[accepted..accepted + n]);
            accepted += n;
        }
        if accepted == 0 && !data.is_empty() { Poll::Pending } else { Poll::Ready(Ok(accepted)) }
    }

    /// 冲净 + 等在飞上传收净 + 落 `.end`（Go `Close`）。幂等（二次关闭恒
    /// `Ok(())`）。
    ///
    /// # Errors
    /// 任一段上传失败、或 `.end` 落盘失败。
    pub async fn close(&self) -> io::Result<()> {
        {
            let mut state = self.shared.state.lock();
            if state.closed {
                return Ok(());
            }
            state.closed = true;
        }
        // 冲净余段：许可全在飞时等一个落定（Go flushLocked 阻塞等 token）。
        loop {
            let blocked = {
                let mut state = self.shared.state.lock();
                if state.err.is_some() || state.buf.is_empty() {
                    false
                } else {
                    !self.flush_locked(&mut state, None)?
                }
            };
            if !blocked {
                break;
            }
            match self.shared.tasks.token.run_until_cancelled(self.shared.sem.acquire()).await {
                None => return Err(io::Error::other("context canceled")),
                Some(Err(e)) => return Err(io::Error::other(e.to_string())),
                Some(Ok(permit)) => drop(permit),
            }
        }
        // 等在飞上传收净（Go wg.Wait；watch 变更唤醒，无轮询）。计数以原子为准。
        let mut inflight_rx = self.shared.inflight.1.subscribe();
        while self.shared.inflight.0.load(Ordering::SeqCst) > 0 {
            if inflight_rx.changed().await.is_err() {
                break; // 发送端已亡——防御性退出（本 writer 存活时不发生）
            }
        }
        {
            let state = self.shared.state.lock();
            if let Some(err) = &state.err {
                return Err(io::Error::other(err.clone()));
            }
        }
        let seq = self.shared.state.lock().seq;
        let name = object_name(&self.shared.prefix, seq, END_SUFFIX);
        self.shared.storage.put(&name, &[]).await
    }

    /// 切段交上传（调用方须已持 `state` 锁；Go `flushLocked`）。返回 `false` =
    /// 上传闸满（waker 已登记，缓冲未动——调用方以 Pending 回压）。
    fn flush_locked(&self, state: &mut WriterState, waker: Option<&Waker>) -> io::Result<bool> {
        if state.buf.is_empty() {
            return Ok(true);
        }
        if let Some(err) = &state.err {
            return Err(io::Error::other(err.clone()));
        }
        // 许可必须在**从缓冲摘走字节之前**拿到（排队段数/字节由此封顶）。
        let permit = match self.shared.sem.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if let Some(waker) = waker {
                    *self.shared.write_wake.lock() = Some(waker.clone());
                }
                // 关窗重查：登记与许可释放的竞态闭环（漏唤醒会把写者钉死在 Pending）。
                match self.shared.sem.clone().try_acquire_owned() {
                    Ok(permit) => {
                        // 重查成功说明许可已回池：登记的 waker 必须取走唤醒。
                        self.shared.wake_write();
                        permit
                    },
                    Err(_) => return Ok(false),
                }
            },
        };
        let n = state.buf.len().min(self.segment_bytes);
        let chunk = state.buf[..n].to_vec();
        let seq = state.seq;
        state.seq += 1;
        state.buf.drain(..n);
        state.last_size = state.buf.len();
        state.held = 0;

        self.shared.inflight.0.fetch_add(1, Ordering::SeqCst);
        self.shared.inflight.1.send_replace(self.shared.inflight.0.load(Ordering::SeqCst));
        let upload = wal_writer_upload(Arc::clone(&self.shared), seq, chunk, permit);
        if let Err(e) = self.shared.tasks.spawn(upload) {
            // 托管口拒绝（scope 已关）：连接已在拆除，段不会落盘——按存储失败记账。
            self.shared.finish_upload();
            if state.err.is_none() {
                state.err = Some(format!("failed to store segment: {e}"));
            }
        }
        Ok(true)
    }

    /// 合并判定（Go `readyToFlush`）：有增长时最多 held 8 拍再切，防碎片段。
    fn ready_to_flush(&self, state: &mut WriterState) -> bool {
        let grew = state.buf.len() > state.last_size;
        state.last_size = state.buf.len();
        if grew && state.held < MAX_COALESCED_TICKS {
            state.held += 1;
            return false;
        }
        state.held = 0;
        true
    }
}

async fn wal_writer_flush_loop(writer: Arc<WalWriter>) {
    let mut ticker = tokio::time::interval(writer.flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // tokio 首拍即时——丢弃，对齐 Go NewTicker 首拍按周期
    loop {
        let Some(_tick) = writer.shared.tasks.token.run_until_cancelled(ticker.tick()).await else {
            return;
        };
        let done = {
            let mut state = writer.shared.state.lock();
            if !state.closed
                && state.err.is_none()
                && !state.buf.is_empty()
                && writer.ready_to_flush(&mut state)
            {
                if let Err(e) = writer.flush_locked(&mut state, None) {
                    // 失败即记账（此后条件短路不再进入，单条告警）。
                    LOG.warn(format!("xdrive wal: flush failed: {e}"));
                }
            }
            state.closed || state.err.is_some()
        };
        if done {
            return;
        }
    }
}

async fn wal_writer_upload(
    shared: Arc<WalWriterShared>,
    seq: i64,
    chunk: Vec<u8>,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let name = object_name(&shared.prefix, seq, SEG_SUFFIX);
    let mut result = shared.storage.put(&name, &chunk).await;
    if result.is_ok() && shared.storage.requires_wal_commit() {
        let commit_name = object_name(&shared.prefix, seq, COMMIT_SUFFIX);
        result = shared.storage.put(&commit_name, &encode_wal_commit(&chunk)).await;
    }
    if let Err(e) = result {
        {
            let mut state = shared.state.lock();
            if state.err.is_none() {
                state.err = Some(format!("failed to store segment: {e}"));
            }
        }
        // 失败标记让对端立刻判错而非等空洞超时（Go 同款；标记自身失败不可恢复）。
        let err_name = object_name(&shared.prefix, seq, ERR_SUFFIX);
        if let Err(e) = shared.storage.put(&err_name, &[]).await {
            LOG.warn(format!("xdrive wal: failed to store error marker {err_name}: {e}"));
        }
    }
    drop(permit);
    shared.finish_upload();
}

// ── WalReader ────────────────────────────────────────────────────────────────

/// 分段 WAL 读侧句柄（Go `walReader`）：轮询 `list` → 连续取段 → 推给消费者。
pub struct WalReader {
    receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    err: Arc<Mutex<Option<io::Error>>>,
    wake: Arc<tokio::sync::Notify>,
}

impl WalReader {
    /// 构造并启动 poll 循环；`discard` 为真时另起 discard 循环（Go c932fd8f
    /// `newWALReader(..., discard bool)`：客户端读下行段不删，留给服务端会话
    /// collector 按 TTL 回收；服务端读上行段即删）。
    pub(crate) fn new(
        storage: Arc<dyn Storage>,
        prefix: &str,
        params: &Params,
        tasks: crate::conn::SessionTasks,
        discard: bool,
    ) -> Self {
        let (tx, receiver) = tokio::sync::mpsc::channel(params.concurrency);
        let (discards_tx, discards_rx) = if discard {
            let (tx, rx) = tokio::sync::mpsc::channel(params.concurrency.saturating_mul(4));
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let err = Arc::new(Mutex::new(None));
        let wake = Arc::new(tokio::sync::Notify::new());
        let requires_commit = storage.requires_wal_commit();
        let runner = WalReaderRun {
            storage: Arc::clone(&storage),
            prefix: prefix.to_string(),
            concurrency: params.concurrency,
            max_segment_bytes: params.segment_bytes,
            requires_commit,
            min_poll_interval: params.min_poll_interval,
            max_poll_interval: params.max_poll_interval,
            eager_window: params.eager_window,
            hole_timeout: params.hole_timeout,
            token: tasks.token.clone(),
            tx,
            discards_tx,
            discards_dropped: AtomicU64::new(0),
            wake: Arc::clone(&wake),
            err: Arc::clone(&err),
        };
        if let Err(e) = tasks.spawn(wal_reader_run(runner)) {
            LOG.warn(format!("xdrive wal: reader poll loop spawn rejected: {e}"));
            *err.lock() = Some(io::Error::other(format!("reader loop spawn rejected: {e}")));
        }
        if let Some(discards_rx) = discards_rx {
            let discard_runner =
                WalReaderDiscard { storage, discards_rx, token: tasks.token.clone() };
            if let Err(e) = tasks.spawn(wal_reader_discard_loop(discard_runner)) {
                LOG.warn(format!("xdrive wal: reader discard loop spawn rejected: {e}"));
            }
        }
        Self { receiver, err, wake }
    }

    /// 取下一段（poll 原语，供 `Conn` 的 `AsyncRead` 集成）。
    pub(crate) fn poll_chunk(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Vec<u8>>> {
        self.receiver.poll_recv(cx)
    }

    /// 消费者侧错误快照（Go `Err()`：存储失败/空洞超时；EOF 不在此）。
    pub(crate) fn take_err(&self) -> Option<io::Error> {
        self.err.lock().take()
    }

    /// 有进展信号（Go `Wake`；本地写后调用以提速轮询节拍外的自身复核）。
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
}

struct WalReaderRun {
    storage: Arc<dyn Storage>,
    prefix: String,
    concurrency: usize,
    /// 模板后端需要 `.commit` 旁证（Go `requiresWALCommit`）。
    requires_commit: bool,
    /// 本端段大小上限（`Params::segment_bytes`）：对端段超此值 ⇒ typed 拒。
    ///
    /// 本端 `segmentBytes` 是**硬上限**：对端更大 ⇒ fail-closed 断连——与 Go 的
    /// 宽松口径**有意偏离**（内存安全优先，见 crate 文档「读侧大小闸」）。
    max_segment_bytes: usize,
    min_poll_interval: Duration,
    max_poll_interval: Duration,
    eager_window: Duration,
    hole_timeout: Duration,
    token: CancelToken,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    discards_tx: Option<tokio::sync::mpsc::Sender<String>>,
    /// discard 队列满被放弃的条数（GH #732 可观测性；残留由会话 collector 按 TTL 回收）。
    discards_dropped: AtomicU64,
    wake: Arc<tokio::sync::Notify>,
    err: Arc<Mutex<Option<io::Error>>>,
}

impl WalReaderRun {
    /// 交删除（尽力而为）：队列满即计不可删数并告警，不阻塞读循环。
    fn enqueue_discard(&self, name: String) {
        let Some(discards_tx) = &self.discards_tx else {
            return;
        };
        if discards_tx.try_send(name).is_ok() {
            return;
        }
        let dropped = self.discards_dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped % 1024 == 0 {
            LOG.warn(format!(
                "xdrive wal: discard queue full ({dropped} segment(s) left to session collector TTL)"
            ));
        }
    }
}

async fn wal_reader_run(runner: WalReaderRun) {
    let clock = xray_frame::compat::clock();
    let mut delay = runner.min_poll_interval;
    let mut active = clock.now_instant();
    let mut seq: i64 = 0;
    let mut hole_since: Option<std::time::Instant> = None;

    loop {
        let polled = clock.now_instant();
        let outcome = wal_reader_poll(&runner, &clock, &mut seq, &mut hole_since).await;
        match outcome {
            Err(msg) => {
                *runner.err.lock() = Some(msg);
                return;
            },
            Ok((_advanced, true)) => return, // EOF（对端 .end 或本侧取消）
            Ok((advanced, false)) => {
                let now = clock.now_instant();
                if advanced {
                    active = now;
                    delay = runner.min_poll_interval;
                } else if now - active < runner.eager_window {
                    delay = runner.min_poll_interval;
                } else {
                    delay = (delay * 2).min(runner.max_poll_interval);
                }
            },
        }

        // 等待：定时 / 唤醒 / 取消（Go timer + wake + ctx.Done）。
        let wait = async {
            tokio::select! {
                _ = tokio::time::sleep(delay) => false,
                _ = runner.wake.notified() => true,
            }
        };
        let Some(woke) = runner.token.run_until_cancelled(wait).await else {
            return;
        };
        if woke {
            let now = clock.now_instant();
            delay = runner.min_poll_interval;
            active = now;
            // 唤醒后仍尊重最小轮询间隔（Go rest 语义）。
            let rest = runner.min_poll_interval.saturating_sub(now - polled);
            if !rest.is_zero()
                && runner.token.run_until_cancelled(tokio::time::sleep(rest)).await.is_none()
            {
                return;
            }
        }
    }
}

/// 单轮轮询（Go `poll`）：列目录 → 连续批量取段 → 投递 → 丢弃已消费段。
/// 返回 `(本轮是否有进展, 是否结束)`。
async fn wal_reader_poll(
    runner: &WalReaderRun,
    clock: &std::sync::Arc<dyn skeleton::clock::Clock>,
    seq: &mut i64,
    hole_since: &mut Option<std::time::Instant>,
) -> Result<(bool, bool), io::Error> {
    // 有序窗口列举（GH #732 / bd 8da8i）：只拉「当前 seq + 本批跨度」内的条目，
    // 不把整段历史（已消费但删除失败/滞后的段）拉回内存。
    let listed = runner
        .storage
        .list_window(&runner.prefix, *seq, runner.concurrency)
        .await
        .map_err(|e| io::Error::other(format!("failed to list {}: {e}", runner.prefix)))?;
    let mut ahead = listed.ahead;
    if listed.entries.is_empty() && !ahead {
        return Ok((false, false));
    }

    let mut pending: HashMap<i64, Entry> = HashMap::with_capacity(listed.entries.len());
    let mut observed_through: Option<i64> = None;
    for entry in listed.entries {
        if let Some(entry_seq) = parse_entry(&entry.name) {
            if entry_seq < *seq {
                continue; // 防御：落后端覆写窗口时也不进 pending
            }
            if entry_seq > *seq {
                ahead = true;
            }
            observed_through = Some(observed_through.map_or(entry_seq, |prev| prev.max(entry_seq)));
            if pending.get(&entry_seq).is_some_and(|prev| prev.name.ends_with(ERR_SUFFIX)) {
                continue;
            }
            pending.insert(entry_seq, entry);
        } else if runner.requires_commit && entry.name.ends_with(COMMIT_SUFFIX) {
            // Go poll：`.commit` 不晋 pending，只推进 observedThrough（空洞判定）。
            if let Some(entry_seq) = parse_commit_entry(&entry.name) {
                if entry_seq >= *seq {
                    if entry_seq > *seq {
                        ahead = true;
                    }
                    observed_through =
                        Some(observed_through.map_or(entry_seq, |prev| prev.max(entry_seq)));
                }
            }
        }
    }

    // 空洞：期望段缺席而后段已到，或 `.commit` 已见而段未齐——超时判对端丢段。
    let observed = ahead || observed_through.is_some_and(|through| through >= *seq);
    if !pending.contains_key(seq) && observed {
        note_hole_pending(clock, hole_since, *seq, runner.hole_timeout)?;
    } else if pending.contains_key(seq) {
        *hole_since = None;
    }

    let mut advanced = false;
    loop {
        // 对端存储失败标记：立刻判错（Go errSuffix 分支）。
        if let Some(entry) = pending.get(seq) {
            if entry.name.ends_with(ERR_SUFFIX) {
                runner.enqueue_discard(format!("{}/{}", runner.prefix, entry.name));
                return Err(io::Error::other(format!("the peer could not store segment {seq}")));
            }
        }

        // 连续段批量（Go nextBatch）：≤ concurrency；期望位是 .end 即正常收尾。
        // 批里只留条目名（小对象）；段体**逐段取、逐段送**（GH #729 / bd 8e4fn）——
        // 整批暂存会让读侧在 `concurrency × segmentBytes` 之上再压一整批，配置放大
        // 时可达数 GiB。逐段投递后读侧峰值 = 通道容量 `concurrency` 段 + 在取 1 段。
        let mut batch: Vec<Entry> = Vec::new();
        let mut done = false;
        for i in 0..runner.concurrency {
            let expected = *seq + i64::try_from(i).unwrap_or(i64::MAX);
            let Some(entry) = pending.get(&expected) else {
                break;
            };
            if !entry.name.ends_with(SEG_SUFFIX) {
                if i == 0 && entry.name.ends_with(END_SUFFIX) {
                    runner.enqueue_discard(format!("{}/{}", runner.prefix, entry.name));
                    done = true;
                }
                break;
            }
            batch.push(entry.clone());
        }
        if done {
            return Ok((advanced, true));
        }
        if batch.is_empty() {
            return Ok((advanced, false));
        }

        for entry in batch {
            // 取段（Go fetch：inline 直用；缺失按「还没出现」回到轮询）。
            let chunk = if let Some(inline) = &entry.inline {
                inline.clone()
            } else {
                match runner.storage.get(&format!("{}/{}", runner.prefix, entry.name)).await {
                    Ok(data) => data,
                    Err(e) if is_not_found(&e) => {
                        note_hole_pending(clock, hole_since, *seq, runner.hole_timeout)?;
                        return Ok((advanced, false));
                    },
                    Err(e) => {
                        return Err(io::Error::other(format!(
                            "failed to fetch segment {}: {e}",
                            entry.name
                        )));
                    },
                }
            };
            // 对端段体超本端上限 ⇒ 读入前拒（typed 错误 + 留痕）：不入通道、不缓存
            // 毒对象（GH #729 评审 B2）。
            if chunk.len() > runner.max_segment_bytes {
                let msg = format!(
                    "the peer segment {} is {}B over the local limit of {}B",
                    entry.name,
                    chunk.len(),
                    runner.max_segment_bytes
                );
                LOG.warn(format!("xdrive wal: {msg}"));
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
            if runner.requires_commit {
                let commit_name = object_name(&runner.prefix, *seq, COMMIT_SUFFIX);
                let commit = runner.storage.get_limited(&commit_name, WAL_COMMIT_BYTES).await;
                let valid = match commit {
                    Ok(commit) => valid_wal_commit(&commit, &chunk),
                    Err(e) if is_not_found(&e) => false,
                    Err(e) => {
                        return Err(io::Error::other(format!(
                            "failed to fetch commit marker {}: {e}",
                            commit_name
                        )));
                    },
                };
                if !valid {
                    note_hole_pending(clock, hole_since, *seq, runner.hole_timeout)?;
                    return Ok((advanced, false));
                }
            }
            let Some(send_result) = runner.token.run_until_cancelled(runner.tx.send(chunk)).await
            else {
                return Ok((advanced, true)); // 消费者取消
            };
            if send_result.is_err() {
                return Ok((advanced, true)); // 消费者已亡
            }
            let consumed_seq = *seq;
            *seq += 1;
            advanced = true;
            *hole_since = None;
            runner.enqueue_discard(format!("{}/{}", runner.prefix, entry.name));
            if runner.requires_commit {
                runner.enqueue_discard(object_name(&runner.prefix, consumed_seq, COMMIT_SUFFIX));
            }
        }
    }
}

/// 空洞计时（Go `pendingError(observed=true)`）：首次观察到缺口记时，超时判错。
fn note_hole_pending(
    clock: &std::sync::Arc<dyn skeleton::clock::Clock>,
    hole_since: &mut Option<std::time::Instant>,
    seq: i64,
    timeout: Duration,
) -> io::Result<()> {
    match hole_since {
        None => {
            *hole_since = Some(clock.now_instant());
            Ok(())
        },
        Some(since) if clock.now_instant().saturating_duration_since(*since) >= timeout => {
            Err(io::Error::other(format!(
                "segment {seq} did not complete before the stream progress timeout"
            )))
        },
        Some(_) => Ok(()),
    }
}

struct WalReaderDiscard {
    storage: Arc<dyn Storage>,
    discards_rx: tokio::sync::mpsc::Receiver<String>,
    token: CancelToken,
}

/// 删除一次失败后的重试次数（GH #732 / bd 8da8i）：失败删除有界重试，仍失败
/// 即交会话 collector 按 TTL 回收——不无限重排队。
const DISCARD_RETRIES: usize = 1;
/// 重试间隔（给瞬时后端错误一个自愈窗口）。
const DISCARD_RETRY_DELAY: Duration = Duration::from_millis(50);

async fn wal_reader_discard_loop(mut runner: WalReaderDiscard) {
    loop {
        // 通道闭（读循环退出）或取消 → 结束。
        let Some(Some(name)) = runner.token.run_until_cancelled(runner.discards_rx.recv()).await
        else {
            return;
        };
        let mut result = runner.storage.delete(&name).await;
        for _ in 0..DISCARD_RETRIES {
            if result.is_ok() {
                break;
            }
            let slept =
                runner.token.run_until_cancelled(tokio::time::sleep(DISCARD_RETRY_DELAY)).await;
            if slept.is_none() {
                return;
            }
            result = runner.storage.delete(&name).await;
        }
        if let Err(e) = result {
            LOG.warn(format!(
                "xdrive wal: failed to discard {name}: {e} (left to session collector TTL)"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;
    use crate::{
        config::Config,
        local::LocalStorage,
        storage::{Entry, SegmentWindow, Storage},
    };

    #[test]
    fn object_name_roundtrip_parse_entry() {
        assert_eq!(object_name("streams/s/c2s", 0, SEG_SUFFIX), "streams/s/c2s/000000000.seg");
        assert_eq!(object_name("sessions", 1_234_567_890, END_SUFFIX), "sessions/1234567890.end");

        assert_eq!(parse_entry("000000000.seg"), Some(0));
        assert_eq!(parse_entry("1234567890.end"), Some(1_234_567_890));
        assert_eq!(parse_entry("000000007.err"), Some(7));
        assert_eq!(parse_entry("000000008.seg"), Some(8));
        // 非法形态：无后缀 / 错后缀 / 负数 / 非数字 / 多点
        assert_eq!(parse_entry("000000008"), None);
        assert_eq!(parse_entry("000000008.txt"), None);
        assert_eq!(parse_entry("-1.seg"), None);
        assert_eq!(parse_entry("abc.seg"), None);
        assert_eq!(parse_entry("1.2.seg"), None);
        assert_eq!(parse_entry(""), None);
    }

    /// 对端段体超本端上限 ⇒ typed 拒（读入前拦；不入通道、不缓存毒对象）。
    #[tokio::test]
    async fn wal_reader_rejects_oversize_peer_segment() {
        /// 恒给 16MiB 段的存储（对端写大段，本端上限 512KiB）。
        struct OverSizeStorage;

        #[async_trait::async_trait]
        impl Storage for OverSizeStorage {
            async fn put(&self, _name: &str, _data: &[u8]) -> std::io::Result<()> {
                Ok(())
            }

            async fn get(&self, name: &str) -> std::io::Result<Vec<u8>> {
                if name.ends_with(SEG_SUFFIX) {
                    Ok(vec![0u8; 16 * 1024 * 1024])
                } else {
                    Ok(Vec::new())
                }
            }

            async fn delete(&self, _name: &str) -> std::io::Result<()> {
                Ok(())
            }

            async fn list(&self, _prefix: &str) -> std::io::Result<Vec<Entry>> {
                Ok(vec![Entry { name: "000000000.seg".to_string(), ..Entry::default() }])
            }

            async fn close(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let p = Params::from_config(&Config {
            service: "local".into(),
            segment_bytes: 512 * 1024,
            concurrency: 4,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-oversize-test");
        // 任务面留在本作用域（scope 析构会关闸，读侧任务随之退场）。
        let mut reader = WalReader::new(
            Arc::new(OverSizeStorage) as Arc<dyn Storage>,
            "streams/s/c2s",
            &p,
            tasks.clone(),
            true,
        );
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut err = None;
        for _ in 0..300 {
            if let std::task::Poll::Ready(Some(_)) = reader.poll_chunk(&mut cx) {
                panic!("an oversize peer segment was delivered to the consumer");
            }
            if let Some(e) = reader.take_err() {
                err = Some(e);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let err = err.expect("the wal reader reported no error");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(err.to_string().contains("over the local limit"), "{err}");
    }

    /// 慢消费者：读侧逐段取、逐段投 ⇒ 已取未读最多「通道容量 + 在取 1 段」。
    ///
    /// 旧实现整批暂存（先取满 `concurrency` 段再发）在这里会取到 `2×concurrency`
    /// 段 —— 本断言即红；GH #729 / bd 8e4fn。
    #[tokio::test]
    async fn slow_consumer_retains_at_most_channel_plus_one_segment() {
        const SEGMENT: usize = 4096;
        const CONCURRENCY: usize = 4;
        const SEGMENTS: i64 = 12;

        struct CountingGet {
            inner: LocalStorage,
            gets: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl Storage for CountingGet {
            async fn put(&self, name: &str, data: &[u8]) -> std::io::Result<()> {
                self.inner.put(name, data).await
            }

            async fn get(&self, name: &str) -> std::io::Result<Vec<u8>> {
                let data = self.inner.get(name).await?;
                self.gets.fetch_add(1, Ordering::SeqCst);
                Ok(data)
            }

            async fn delete(&self, name: &str) -> std::io::Result<()> {
                self.inner.delete(name).await
            }

            async fn list(&self, prefix: &str) -> std::io::Result<Vec<Entry>> {
                self.inner.list(prefix).await
            }

            async fn close(&self) -> std::io::Result<()> {
                self.inner.close().await
            }
        }

        let root = std::env::temp_dir().join(format!("xdrive-wal-slow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gets = Arc::new(AtomicUsize::new(0));
        let storage: Arc<dyn Storage> = Arc::new(CountingGet {
            inner: LocalStorage::new(&root.join("r").to_string_lossy()).unwrap(),
            gets: Arc::clone(&gets),
        });
        let prefix = "streams/slow/c2s";
        for seq in 0..SEGMENTS {
            storage.put(&object_name(prefix, seq, SEG_SUFFIX), &vec![0xAB; SEGMENT]).await.unwrap();
        }
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: SEGMENT as u32,
            concurrency: CONCURRENCY as u32,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-slow-consumer-test");
        let mut reader = WalReader::new(Arc::clone(&storage), prefix, &params, tasks.clone(), true);

        // 不消费：等取段停住（通道满 + 在取 1 段）。
        let mut last = 0;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let now = gets.load(Ordering::SeqCst);
            if now > 0 && now == last {
                break;
            }
            last = now;
        }
        let fetched = gets.load(Ordering::SeqCst);
        assert!(
            fetched <= CONCURRENCY + 1,
            "慢消费者下读侧最多在取通道容量+1 段，实际 {fetched} 段（整批暂存会到 {}）",
            2 * CONCURRENCY
        );
        assert!(
            fetched * SEGMENT <= params.session_wal_buffer_bytes(),
            "已取未读字节必须落在派生账面内"
        );

        // 排空后按序交付全部段（行为不变）。
        let mut total = 0usize;
        while total < SEGMENTS as usize * SEGMENT {
            let chunk = reader.receiver.recv().await.expect("segment channel closed early");
            assert!(chunk.iter().all(|b| *b == 0xAB));
            total += chunk.len();
        }
        assert_eq!(total, SEGMENTS as usize * SEGMENT);

        tasks.close();
        drop(reader);
        let _ = std::fs::remove_dir_all(&root);
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..400 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition not met within 2s");
    }

    /// GH #732 / bd 8da8i：缺省窗口列举丢掉历史段、封住条数、报告窗口后仍有键。
    #[test]
    fn window_listing_drops_stale_and_reports_ahead() {
        let listed: Vec<Entry> = (0..5000)
            .map(|seq| Entry { name: format!("{seq:09}.seg"), ..Entry::default() })
            .collect();
        let window = SegmentWindow::from_listing(listed, 4000, 8);
        assert!(window.ahead);
        let seqs: Vec<i64> = window.entries.iter().filter_map(|e| parse_entry(&e.name)).collect();
        assert_eq!(seqs, (4000..=4008).collect::<Vec<_>>());
    }

    /// GH #726 / bd zr22e：上传闸满时写侧 Pending（不吞字节），落定后唤醒续写。
    /// 同时钉住 GH #729 的运行时口径：驻留 ≤ 1 段缓冲 + `concurrency` 段在飞/排队。
    #[tokio::test]
    async fn writer_backpressures_at_upload_budget() {
        const SEG: usize = 1024;
        const CONC: usize = 2;

        struct GatedStorage {
            gate: Arc<tokio::sync::Semaphore>,
            started: Arc<AtomicUsize>,
            names: Arc<Mutex<Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl Storage for GatedStorage {
            async fn put(&self, name: &str, _data: &[u8]) -> std::io::Result<()> {
                self.started.fetch_add(1, Ordering::SeqCst);
                self.names.lock().push(name.to_string());
                // 测试逐个放许可；放行后不归还（等价「上传一直占着并发」）。
                let permit = self.gate.clone().acquire_owned().await.unwrap();
                std::mem::forget(permit);
                Ok(())
            }

            async fn get(&self, _name: &str) -> std::io::Result<Vec<u8>> {
                Ok(Vec::new())
            }

            async fn delete(&self, _name: &str) -> std::io::Result<()> {
                Ok(())
            }

            async fn list(&self, _prefix: &str) -> std::io::Result<Vec<Entry>> {
                Ok(Vec::new())
            }

            async fn close(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct FlagWaker(AtomicUsize);

        impl std::task::Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let names = Arc::new(Mutex::new(Vec::new()));
        let storage: Arc<dyn Storage> = Arc::new(GatedStorage {
            gate: Arc::clone(&gate),
            started: Arc::clone(&started),
            names: Arc::clone(&names),
        });
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: SEG as u32,
            concurrency: CONC as u32,
            flush_interval_ms: 3_600_000,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-writer-backpressure-test");
        let writer = WalWriter::new(Arc::clone(&storage), "streams/w/c2s", &params, tasks.clone());

        let flag = Arc::new(FlagWaker(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&flag));
        let mut cx = std::task::Context::from_waker(&waker);

        let data = vec![0x5Au8; 3 * SEG + 10];
        // 前两段切走、第三段卡在闸上 ⇒ 只吃 3 段。
        let std::task::Poll::Ready(Ok(accepted)) = writer.poll_write(&mut cx, &data) else {
            panic!("the first write must make progress");
        };
        assert_eq!(accepted, 3 * SEG);
        wait_until(|| started.load(Ordering::SeqCst) == CONC).await;

        // 闸满：再写不吞字节（Pending），缓冲只剩 1 段、在飞/排队 = concurrency。
        assert!(matches!(writer.poll_write(&mut cx, &data[accepted..]), std::task::Poll::Pending));
        let (buf_len, inflight) = {
            let state = writer.shared.state.lock();
            (state.buf.len(), writer.shared.inflight.0.load(Ordering::SeqCst))
        };
        assert_eq!(buf_len, SEG, "未满段缓冲超过一段");
        assert_eq!(inflight, CONC);
        assert!(buf_len + inflight * SEG <= params.session_wal_buffer_bytes());

        // 放行一个上传 ⇒ 唤醒写者。
        gate.add_permits(1);
        wait_until(|| flag.0.load(Ordering::SeqCst) > 0).await;

        // 醒后续写：切走满段、吃下余下 10 字节。
        let std::task::Poll::Ready(Ok(accepted)) = writer.poll_write(&mut cx, &data[3 * SEG..])
        else {
            panic!("the writer must resume after upload completion");
        };
        assert_eq!(accepted, 10);
        assert_eq!(writer.shared.inflight.0.load(Ordering::SeqCst), CONC);

        // 收尾：放够许可让余段 + `.end` 落定。
        gate.add_permits(16);
        writer.close().await.unwrap();
        assert!(names.lock().iter().any(|n| n.ends_with(END_SUFFIX)));
        tasks.close();
    }

    /// GH #732 / bd 8da8i：读侧按窗口列目录（不调全量 list），窗口跨度 ≤ concurrency。
    #[tokio::test]
    async fn reader_lists_bounded_windows_and_delivers_in_order() {
        const SEG: usize = 16;
        const CONC: usize = 2;
        const TOTAL: i64 = 5;

        struct WindowedStorage {
            calls: Arc<Mutex<Vec<(i64, usize)>>>,
            full_lists: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl Storage for WindowedStorage {
            async fn put(&self, _name: &str, _data: &[u8]) -> std::io::Result<()> {
                Ok(())
            }

            async fn get(&self, _name: &str) -> std::io::Result<Vec<u8>> {
                panic!("inline 段不得再 get")
            }

            async fn delete(&self, _name: &str) -> std::io::Result<()> {
                Ok(())
            }

            async fn list(&self, _prefix: &str) -> std::io::Result<Vec<Entry>> {
                self.full_lists.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            }

            async fn list_window(
                &self,
                _prefix: &str,
                from: i64,
                limit: usize,
            ) -> std::io::Result<SegmentWindow> {
                self.calls.lock().push((from, limit));
                let mut entries = Vec::new();
                for seq in from..=from + limit as i64 {
                    if seq < TOTAL {
                        entries.push(Entry {
                            name: format!("{seq:09}.seg"),
                            inline: Some(vec![seq as u8; SEG]),
                            ..Entry::default()
                        });
                    } else if seq == TOTAL {
                        entries.push(Entry { name: format!("{seq:09}.end"), ..Entry::default() });
                    }
                }
                Ok(SegmentWindow { entries, ahead: false })
            }

            async fn close(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let calls = Arc::new(Mutex::new(Vec::new()));
        let full_lists = Arc::new(AtomicUsize::new(0));
        let storage: Arc<dyn Storage> = Arc::new(WindowedStorage {
            calls: Arc::clone(&calls),
            full_lists: Arc::clone(&full_lists),
        });
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: SEG as u32,
            concurrency: CONC as u32,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-window-test");
        let mut reader = WalReader::new(storage, "streams/w2/c2s", &params, tasks.clone(), true);

        let mut seen = Vec::new();
        while let Some(chunk) = reader.receiver.recv().await {
            seen.push(chunk[0]);
        }
        assert_eq!(seen, (0..TOTAL as u8).collect::<Vec<_>>());
        assert_eq!(full_lists.load(Ordering::SeqCst), 0, "读侧必须走窗口列举");
        let calls = calls.lock();
        assert!(!calls.is_empty());
        assert!(calls.iter().all(|(_, limit)| *limit == CONC), "{calls:?}");
        assert!(calls.windows(2).all(|w| w[1].0 > w[0].0), "窗口起点必须随 seq 前移: {calls:?}");
        drop(calls);
        tasks.close();
    }

    /// GH #732 / bd 8da8i：删除瞬时失败有界重试；队列满丢件计数可观测。
    #[tokio::test]
    async fn discard_failures_retry_and_queue_overflow_is_counted() {
        use std::collections::{HashMap, HashSet};

        struct FlakyDelete {
            inner: LocalStorage,
            attempts: Arc<Mutex<HashMap<String, usize>>>,
            deleted: Arc<Mutex<HashSet<String>>>,
        }

        #[async_trait::async_trait]
        impl Storage for FlakyDelete {
            async fn put(&self, name: &str, data: &[u8]) -> std::io::Result<()> {
                self.inner.put(name, data).await
            }

            async fn get(&self, name: &str) -> std::io::Result<Vec<u8>> {
                self.inner.get(name).await
            }

            async fn delete(&self, name: &str) -> std::io::Result<()> {
                let attempt = {
                    let mut attempts = self.attempts.lock();
                    let count = attempts.entry(name.to_string()).or_insert(0);
                    *count += 1;
                    *count
                };
                if attempt == 1 {
                    return Err(std::io::Error::other("transient"));
                }
                self.inner.delete(name).await?;
                self.deleted.lock().insert(name.to_string());
                Ok(())
            }

            async fn list(&self, prefix: &str) -> std::io::Result<Vec<Entry>> {
                self.inner.list(prefix).await
            }

            async fn close(&self) -> std::io::Result<()> {
                self.inner.close().await
            }
        }

        let root = std::env::temp_dir().join(format!("xdrive-wal-discard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let inner = LocalStorage::new(&root.join("r").to_string_lossy()).unwrap();
        let prefix = "streams/d/c2s";
        for seq in 0..3 {
            inner.put(&object_name(prefix, seq, SEG_SUFFIX), b"x").await.unwrap();
        }
        let attempts = Arc::new(Mutex::new(HashMap::new()));
        let deleted = Arc::new(Mutex::new(HashSet::new()));
        let storage: Arc<dyn Storage> = Arc::new(FlakyDelete {
            inner,
            attempts: Arc::clone(&attempts),
            deleted: Arc::clone(&deleted),
        });
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: 1024,
            concurrency: 2,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-discard-retry-test");
        let mut reader = WalReader::new(Arc::clone(&storage), prefix, &params, tasks.clone(), true);
        for _ in 0..3 {
            reader.receiver.recv().await.expect("segment channel closed early");
        }
        wait_until(|| deleted.lock().len() >= 3).await;
        for seq in 0..3 {
            let name = object_name(prefix, seq, SEG_SUFFIX);
            assert_eq!(attempts.lock().get(&name), Some(&2), "{name} 必须重试一次");
        }

        // 队列满：丢弃计数 +1（可观测），不阻塞读循环。
        let (tx, _tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let (discards_tx, _discards_rx) = tokio::sync::mpsc::channel::<String>(1);
        discards_tx.try_send("queued".to_string()).unwrap();
        let runner = WalReaderRun {
            storage,
            prefix: prefix.to_string(),
            concurrency: 1,
            max_segment_bytes: 1,
            requires_commit: false,
            min_poll_interval: Duration::ZERO,
            max_poll_interval: Duration::ZERO,
            eager_window: Duration::ZERO,
            hole_timeout: Duration::ZERO,
            token: tasks.token.clone(),
            tx,
            discards_tx: Some(discards_tx),
            discards_dropped: AtomicU64::new(0),
            wake: Arc::new(tokio::sync::Notify::new()),
            err: Arc::new(Mutex::new(None)),
        };
        runner.enqueue_discard("dropped".to_string());
        assert_eq!(runner.discards_dropped.load(Ordering::Relaxed), 1);

        tasks.close();
        drop(reader);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// c932fd8f：客户端 reader（discard=false）不删下行段/.end，留给服务端
    /// 会话 collector；服务端 reader（discard=true）读后即删。
    #[tokio::test]
    async fn client_reader_leaves_downlink_objects_for_collector() {
        let root =
            std::env::temp_dir().join(format!("xdrive-wal-nodiscard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let storage: Arc<dyn Storage> =
            Arc::new(LocalStorage::new(&root.join("r").to_string_lossy()).unwrap());
        let prefix = "streams/nd/c2s";
        storage.put(&object_name(prefix, 0, SEG_SUFFIX), b"aa").await.unwrap();
        storage.put(&object_name(prefix, 1, END_SUFFIX), b"").await.unwrap();
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: 1024,
            concurrency: 2,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-nodiscard-test");
        let mut reader =
            WalReader::new(Arc::clone(&storage), prefix, &params, tasks.clone(), false);
        let chunk = reader.receiver.recv().await.expect("the segment must arrive");
        assert_eq!(chunk, b"aa");
        assert!(reader.receiver.recv().await.is_none(), "END must terminate the stream");
        tasks.close();

        let left = storage.list(prefix).await.unwrap();
        assert_eq!(
            left.len(),
            2,
            "client reader must leave downlink .seg/.end for the session collector: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// c932fd8f：`.commit` 旁证编码/校验/解析（Go `encodeWALCommit`/`validWALCommit`）。
    #[test]
    fn wal_commit_marker_roundtrip_and_validation() {
        let data = b"segment-payload".to_vec();
        let commit = encode_wal_commit(&data);
        assert_eq!(commit.len(), WAL_COMMIT_BYTES);
        assert_eq!(&commit[..8], b"XDWALC01");
        assert_eq!(u64::from_be_bytes(commit[8..16].try_into().unwrap()), data.len() as u64);
        assert!(valid_wal_commit(&commit, &data));

        assert!(!valid_wal_commit(&commit, b"other-payload"), "sha mismatch must fail");
        assert!(
            !valid_wal_commit(&commit[..WAL_COMMIT_BYTES - 1], &data),
            "short marker must fail"
        );
        let mut bad_magic = commit.clone();
        bad_magic[7] = b'2';
        assert!(!valid_wal_commit(&bad_magic, &data), "magic mismatch must fail");
        let mut bad_sum = commit.clone();
        bad_sum[20] ^= 0xFF;
        assert!(!valid_wal_commit(&bad_sum, &data), "corrupt digest must fail");
        assert!(!valid_wal_commit(&encode_wal_commit(b""), b""), "empty segment must fail");

        assert_eq!(parse_entry("000000001.commit"), None, "parseEntry ignores .commit");
        assert_eq!(parse_commit_entry("000000001.commit"), Some(1));
        assert_eq!(parse_commit_entry("000000001.seg"), None);
        assert_eq!(parse_commit_entry("junk.commit"), None);
    }

    /// c932fd8f：窗口列举保留窗内 `.commit`、窗外记 ahead。
    #[test]
    fn window_listing_keeps_commit_entries_in_window() {
        let listed = vec![
            Entry { name: "000000004.commit".to_string(), ..Entry::default() },
            Entry { name: "000000004.seg".to_string(), ..Entry::default() },
            Entry { name: "000000009.seg".to_string(), ..Entry::default() },
        ];
        let window = SegmentWindow::from_listing(listed, 4, 4);
        assert!(window.ahead, "window must report the later segment");
        let names: Vec<&str> = window.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["000000004.commit", "000000004.seg"]);
    }

    /// requires-commit 存储：writer 先 `.seg` 后 `.commit`，reader 校验后才投递。
    struct CommitStore {
        inner: LocalStorage,
        puts: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl Storage for CommitStore {
        async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
            self.puts.lock().push(name.to_string());
            self.inner.put(name, data).await
        }

        async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
            self.inner.get(name).await
        }

        async fn delete(&self, name: &str) -> io::Result<()> {
            self.inner.delete(name).await
        }

        async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
            self.inner.list(prefix).await
        }

        async fn close(&self) -> io::Result<()> {
            self.inner.close().await
        }

        fn requires_wal_commit(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn commit_backed_writer_writes_marker_then_reader_consumes() {
        let root = std::env::temp_dir().join(format!("xdrive-wal-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let puts = Arc::new(Mutex::new(Vec::new()));
        let storage: Arc<dyn Storage> = Arc::new(CommitStore {
            inner: LocalStorage::new(&root.join("r").to_string_lossy()).unwrap(),
            puts: Arc::clone(&puts),
        });
        let prefix = "streams/cm/c2s";
        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: 1024,
            concurrency: 2,
            flush_interval_ms: 5,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-commit-writer-test");
        let writer = WalWriter::new(Arc::clone(&storage), prefix, &params, tasks.clone());

        let payload = vec![0x5Au8; 3000];
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut written = 0;
        while written < payload.len() {
            match writer.poll_write(&mut cx, &payload[written..]) {
                std::task::Poll::Ready(Ok(n)) => written += n,
                other => panic!("small writes must not pend: {other:?}"),
            }
        }
        writer.close().await.unwrap();

        let (seg_pos, commit_pos, end_pos, order) = {
            let puts = puts.lock();
            let seg = puts.iter().position(|n| n.ends_with(".seg")).expect("seg must be stored");
            let commit =
                puts.iter().position(|n| n.ends_with(".commit")).expect("commit must be stored");
            let end = puts.iter().position(|n| n.ends_with(".end")).expect("end must be stored");
            (seg, commit, end, puts.clone())
        };
        assert!(seg_pos < commit_pos, "commit must follow its segment: {order:?}");
        assert!(commit_pos < end_pos, "end must follow the last segment: {order:?}");
        let stored_seg = storage.get(&object_name(prefix, 0, SEG_SUFFIX)).await.unwrap();
        let stored_commit = storage.get(&object_name(prefix, 0, COMMIT_SUFFIX)).await.unwrap();
        assert!(valid_wal_commit(&stored_commit, &stored_seg));
        assert_eq!(stored_seg, &payload[..1024]);

        let mut reader = WalReader::new(Arc::clone(&storage), prefix, &params, tasks.clone(), true);
        let chunk = reader.receiver.recv().await.expect("the segment must arrive");
        assert_eq!(chunk, &payload[..1024]);
        tasks.close();
        drop(reader);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 缺/坏 `.commit` ⇒ 段不投递、不误报；补上合法旁证 ⇒ 立刻投递。
    #[tokio::test]
    async fn reader_waits_for_a_valid_commit_marker() {
        let root =
            std::env::temp_dir().join(format!("xdrive-wal-commit-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let storage: Arc<dyn Storage> = Arc::new(CommitStore {
            inner: LocalStorage::new(&root.to_string_lossy()).unwrap(),
            puts: Arc::new(Mutex::new(Vec::new())),
        });
        let prefix = "streams/cw/c2s";
        let name = object_name(prefix, 0, SEG_SUFFIX);
        storage.put(&name, b"aa").await.unwrap();

        let params = Params::from_config(&Config {
            service: "local".to_string(),
            segment_bytes: 1024,
            concurrency: 2,
            poll_interval_ms: 1,
            ..Config::default()
        });
        let tasks = crate::conn::SessionTasks::new("wal-commit-wait-test");
        let mut reader = WalReader::new(Arc::clone(&storage), prefix, &params, tasks.clone(), true);

        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(
                matches!(reader.poll_chunk(&mut cx), std::task::Poll::Pending),
                "no chunk may be delivered while the commit marker is missing"
            );
            assert!(reader.take_err().is_none(), "missing marker is a wait, not an error");
        }

        storage.put(&object_name(prefix, 0, COMMIT_SUFFIX), b"garbage").await.unwrap();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(
                matches!(reader.poll_chunk(&mut cx), std::task::Poll::Pending),
                "an invalid commit marker must not unlock the segment"
            );
            assert!(reader.take_err().is_none());
        }

        storage
            .put(&object_name(prefix, 0, COMMIT_SUFFIX), &encode_wal_commit(b"aa"))
            .await
            .unwrap();
        let chunk = reader.receiver.recv().await.expect("the valid marker must unlock the segment");
        assert_eq!(chunk, b"aa");
        tasks.close();
        drop(reader);
        let _ = std::fs::remove_dir_all(&root);
    }
}
