//! Pipe：双向 in-memory 通信管道。
//!
//! 翻译自 Go xray-core transport/pipe（pipe.go + impl.go + reader.go + writer.go）。
//! [`new`] 返回一对 ([`Reader`], [`Writer`])，写入 Writer 的 MultiBuffer 从 Reader 读出。
//! 支持：close 传播（EOF）、Error 注入（ReturnAnError/Recover）、容量限制（limit）、
//! overflow 处理（丢弃/阻塞）、interrupt（中断并丢弃所有 buffered 数据）。
//!
//! 对应 Go `transport/pipe.New()`。Rust 用 `tokio::sync::Notify` 翻译 signal.Notifier，
//! `tokio::sync::watch` 翻译 done.Instance，std `Mutex<Option<Error>>` 翻译 errChan。

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use crate::{
    io::{Error, Reader as BufReader, Result, Writer as BufWriter},
    multi::MultiBuffer,
};

/// 计数信号量：signal 累积 permit，wait 消费 permit。
/// 对应 Go common/signal/notifier.go：多次写产生多个 signal，读端逐次消费
/// （Go `Notifier.Wait` 的 `Swap(0)>0 return nil chan` 语义）。
///
/// **waker 槽（bd 34nk / bd 1iy99）**：poll-based 等待（读/写端直驱
/// `poll_read_multi_buffer` / `poll_write_multi_buffer`）下，等待 future 若
/// 每次 poll 重建，其内部 waiter 注册随 future drop 销毁——后到的 signal 只
/// 剩计数、不再有任何 waker → 读端永久失唤醒（只能等调用方自己的超时轮询）。
/// 注册跨 poll 存活，signal 时取走唤醒。
///
/// 每个等待者持一张 [`WaiterTicket`]（id 唯一）；票据 drop 即注销自己的条目
/// ⇒ 取消的读/写 future、被丢的 Reader/Writer 不再把 waker（及其任务 Arc 图）
/// 留在注册表里（bd 1iy99）。
struct CountingNotify {
    count: AtomicU64,
    /// 等待者表：票据 id → waker。
    /// 用**列表**而非单槽：pipe 允许多写者/多读者（Go pipe 语义），单槽会让
    /// 其余等待者永不被唤醒（close 时全体挂起 = 死锁）。
    waiters: parking_lot::Mutex<Vec<Waiter>>,
    /// 票据 id 分配器。
    next_ticket: AtomicU64,
}

struct Waiter {
    ticket: u64,
    waker: std::task::Waker,
}

impl CountingNotify {
    fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            waiters: parking_lot::Mutex::new(Vec::new()),
            next_ticket: AtomicU64::new(0),
        }
    }

    /// 发一个 signal，计数 +1。多次 signal 会累积；首个 signal 唤醒等待者。
    fn signal(&self) {
        if self.count.fetch_add(1, Ordering::SeqCst) == 0 {
            self.wake_all();
        }
    }

    /// 唤醒全部等待者（signal 与 close 路径共用）。取值后锁外唤醒。
    fn wake_all(&self) {
        let waiters = std::mem::take(&mut *self.waiters.lock());
        for w in waiters {
            w.waker.wake();
        }
    }

    /// 分配一张新票据。
    fn new_ticket(&self) -> u64 {
        self.next_ticket.fetch_add(1, Ordering::SeqCst)
    }

    /// 注册/刷新票据对应 waker（同一票据重复 poll 原地覆盖，不堆积）。
    fn register(&self, ticket: u64, waker: &std::task::Waker) {
        let mut waiters = self.waiters.lock();
        match waiters.iter_mut().find(|w| w.ticket == ticket) {
            Some(slot) => slot.waker = waker.clone(),
            None => waiters.push(Waiter { ticket, waker: waker.clone() }),
        }
    }

    /// 注销票据（幂等：条目可能已被 `wake_all` 取走）。
    fn unregister(&self, ticket: u64) {
        self.waiters.lock().retain(|w| w.ticket != ticket);
    }

    /// 等待 signal：swap 全部 count，如果 >0 立即返回；否则挂起等唤醒。
    /// 对应 Go Notifier.Wait 的 `Swap(0)>0 return nil chan` 语义。
    /// 票据跨 poll 保活（读/写端 poll 直驱的性命攸关语义，见结构注释）。
    /// 返回 true = 有 signal 待消费（已注销票据，不再算等待者）。
    fn poll_wait(&self, cx: &mut Context<'_>, ticket: u64) -> bool {
        if self.count.swap(0, Ordering::SeqCst) > 0 {
            self.unregister(ticket);
            return true;
        }
        self.register(ticket, cx.waker());
        // 双检：注册窗口内到达的 signal 直接消费（防丢唤醒）
        if self.count.swap(0, Ordering::SeqCst) > 0 {
            self.unregister(ticket);
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Closed,
    Errord,
}

/// 等待方向（读端等数据 / 写端等空间，各一套信号）。
#[derive(Clone, Copy)]
enum SignalKind {
    Read,
    Write,
}

/// 等待票据：向 [`CountingNotify`] 注册后，drop 即注销自己的条目。
/// 读/写 future 被取消、Reader/Writer 被丢弃时，waker 不再滞留注册表（bd 1iy99）。
struct WaiterTicket {
    shared: Arc<PipeShared>,
    kind: SignalKind,
    id: u64,
}

impl WaiterTicket {
    fn new(shared: &Arc<PipeShared>, kind: SignalKind) -> Self {
        Self { id: shared.notify(kind).new_ticket(), shared: shared.clone(), kind }
    }
}

impl Drop for WaiterTicket {
    fn drop(&mut self) {
        self.shared.notify(self.kind).unregister(self.id);
    }
}

// ========== 选项 ==========

/// Pipe 选项。对应 Go `pipeOption`。
#[derive(Clone, Copy, Debug)]
pub struct PipeOption {
    /// 缓冲区上限（字节）。`-1` = 无限制。`0` 不算满，`>limit` 才算满。
    pub limit: i64,
    /// 缓冲满时是否丢弃新数据（`true` = 丢弃并返回 Ok，`false` = 阻塞等待读端腾出空间）。
    pub discard_overflow: bool,
    /// 读端空闲超时。如果 reader 超过此时间没读到数据，返回 EOF。
    /// 对应 Go `pipe.Option.Timeout`。
    pub idle_timeout: Option<std::time::Duration>,
}
impl Default for PipeOption {
    fn default() -> Self {
        Self { limit: -1, discard_overflow: false, idle_timeout: None }
    }
}

impl PipeOption {
    #[inline]
    fn is_full(&self, cur_size: usize) -> bool {
        self.limit >= 0 && cur_size as i64 > self.limit
    }
}

// ========== 内部共享状态 ==========

struct PipeInner {
    data: MultiBuffer,
    option: PipeOption,
    state: State,
}

struct PipeShared {
    inner: parking_lot::Mutex<PipeInner>,
    /// 写端通知读端：有新数据可读。
    read_signal: CountingNotify,
    /// 读端通知写端：缓冲有空间可写。
    write_signal: CountingNotify,
    /// close 信号。false = open，true = closed/errord。
    closed: AtomicBool,
    /// 错误注入槽（ReturnAnError/Recover）。
    /// ponytail: Go 用 buffered channel（阻塞 send），这里用 slot 非阻塞覆盖。
    /// 行为差异：重复 return_an_error 会覆盖（Go 阻塞）。实际使用成对调用，覆盖语义不影响。
    err_slot: parking_lot::Mutex<Option<Error>>,
}

impl PipeShared {
    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// 按等待方向取对应通知器。
    fn notify(&self, kind: SignalKind) -> &CountingNotify {
        match kind {
            SignalKind::Read => &self.read_signal,
            SignalKind::Write => &self.write_signal,
        }
    }

    /// 标记 close 并通知所有等待者。幂等。
    fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            // 唤醒 poll-based 等待者：close 不是数据 signal，但等待中的读/写端
            // 必须醒来才能看到状态变化（否则 close 后仍挂到外部超时；多写者
            // 全挂 = 死锁）。
            self.read_signal.wake_all();
            self.write_signal.wake_all();
        }
    }
}

// ========== 构造函数 ==========

/// 创建一对 (Reader, Writer) pipe，使用默认选项（无缓冲限制）。
pub fn new() -> (Reader, Writer) {
    new_with_option(PipeOption::default())
}

/// 创建一对 (Reader, Writer) pipe，使用指定选项。
pub fn new_with_option(option: PipeOption) -> (Reader, Writer) {
    let shared = Arc::new(PipeShared {
        inner: parking_lot::Mutex::new(PipeInner {
            data: MultiBuffer::new(),
            option,
            state: State::Open,
        }),
        read_signal: CountingNotify::new(),
        write_signal: CountingNotify::new(),
        closed: AtomicBool::new(false),
        err_slot: parking_lot::Mutex::new(None),
    });
    (Reader { shared: shared.clone(), idle: None, waiter: None }, Writer { shared, waiter: None })
}

// ========== Reader ==========

/// Pipe 读端。对应 Go `transport/pipe.Reader`。
pub struct Reader {
    shared: Arc<PipeShared>,
    /// idle timeout 定时器（跨 poll 存活；读成功即重置）。
    /// 必须跨 poll 存活：每次 poll 重建的 sleep 永远等不到超时（poll 不再回来）。
    idle: Option<Pin<Box<tokio::time::Sleep>>>,
    /// 直驱 poll 形态的持久等待票据（`poll_read_multi_buffer` 路径）；
    /// Reader drop 时随之注销。async 读的票据住在 future 体内。
    waiter: Option<WaiterTicket>,
}

impl Clone for Reader {
    fn clone(&self) -> Self {
        // 克隆体各自持有独立 idle deadline 与等待票据（读端本就单消费者语义）。
        Self { shared: self.shared.clone(), idle: None, waiter: None }
    }
}

impl Reader {
    /// poll 形态读（直驱路径）：waker 注册持久于 `self.waiter`（跨 poll 存活）——
    /// 数据/close 到达即真实唤醒读端，而不是等调用方自己的超时轮询（bd 34nk）。
    /// 读就绪即注销票据；Reader drop 时票据随之注销（bd 1iy99）。
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<MultiBuffer>> {
        let poll = Self::poll_read_with(&self.shared, &mut self.idle, &mut self.waiter, cx, true);
        if poll.is_ready() {
            self.waiter = None;
        }
        poll
    }

    /// 读实现：等待票据由调用方持有——直驱路径住 `self.waiter`，async 路径住
    /// future 体内（取消即注销）。
    ///
    /// `consume_error`：普通读消费 `err_slot`；超时读不消费——Go
    /// `transport/pipe/impl.go::ReadMultiBufferTimeout` 的 select 只含
    /// readSignal/done/timer，**不含 errChan**（GH #633）。
    fn poll_read_with(
        shared: &Arc<PipeShared>,
        idle: &mut Option<Pin<Box<tokio::time::Sleep>>>,
        waiter: &mut Option<WaiterTicket>,
        cx: &mut Context<'_>,
        consume_error: bool,
    ) -> Poll<Result<MultiBuffer>> {
        loop {
            // 取 buffered 数据
            let (data, idle_timeout) = {
                let mut inner = shared.inner.lock();
                let data = if !inner.data.is_empty() {
                    std::mem::take(&mut inner.data)
                } else {
                    MultiBuffer::new()
                };
                (data, inner.option.idle_timeout)
            };

            if !data.is_empty() {
                // 读端腾出空间 → 唤醒等待中的写端
                shared.write_signal.signal();
                // 读成功 → 重置 idle deadline
                *idle = None;
                return Poll::Ready(Ok(data));
            }

            // 空，检查状态
            {
                let inner = shared.inner.lock();
                match inner.state {
                    State::Open => {},
                    State::Closed => return Poll::Ready(Err(Error::Eof)),
                    State::Errord => {
                        return Poll::Ready(Err(Error::WriteError("pipe interrupted".into())));
                    },
                }
            }

            // 检查错误槽（超时读不消费：注入错误留给后续普通读，GH #633）
            if consume_error {
                let mut slot = shared.err_slot.lock();
                if let Some(err) = slot.take() {
                    return Poll::Ready(Err(err));
                }
            }

            // 等待：注册 waker（票据跨 poll 存活）+ 双检；close 与数据 signal 同源唤醒
            let ticket = waiter.get_or_insert_with(|| WaiterTicket::new(shared, SignalKind::Read));
            let sig_fired = shared.read_signal.poll_wait(cx, ticket.id);
            let closed_now = shared.is_closed();

            // idle timeout：定时器跨 poll 存活（否则永远等不到超时）
            if let Some(timeout) = idle_timeout {
                if idle.is_none() {
                    *idle = Some(Box::pin(tokio::time::sleep(timeout)));
                }
                let fired = match idle.as_mut() {
                    Some(sleep) => sleep.as_mut().poll(cx).is_ready(),
                    None => false,
                };
                if fired {
                    *idle = None;
                    return Poll::Ready(Err(Error::Eof));
                }
            }

            if sig_fired || closed_now {
                continue;
            }
            return Poll::Pending;
        }
    }

    /// 异步读 MultiBuffer。空且未关闭时阻塞；close 后 buffered 读完返回 EOF；
    /// interrupt 后 buffered 已被丢弃，立即返回错误。
    ///
    /// 等待票据住在 future 体内：future 被取消/丢弃（如
    /// [`Reader::read_multi_buffer_timeout`] 超时、`select!` 分支取消）即注销，
    /// waker 不滞留注册表（bd 1iy99）。
    pub async fn read_multi_buffer(&mut self) -> Result<MultiBuffer> {
        let mut waiter = None;
        std::future::poll_fn(|cx| {
            Self::poll_read_with(&self.shared, &mut self.idle, &mut waiter, cx, true)
        })
        .await
    }

    /// 带超时的读。超时返回 [`Error::TimeoutError`]。
    ///
    /// 对齐 Go `transport/pipe/impl.go::ReadMultiBufferTimeout`：它的 select 只含
    /// readSignal/done/timer、**不含 errChan** ⇒ [`Reader::return_an_error`] 注入的
    /// 错误不打断超时读（继续等到数据/close/超时），之后的普通读仍会取到它。
    pub async fn read_multi_buffer_timeout(&mut self, timeout: Duration) -> Result<MultiBuffer> {
        let mut waiter = None;
        let read = std::future::poll_fn(|cx| {
            Self::poll_read_with(&self.shared, &mut self.idle, &mut waiter, cx, false)
        });
        match tokio::time::timeout(timeout, read).await {
            Ok(result) => result,
            Err(_) => Err(Error::TimeoutError),
        }
    }

    /// 中断 pipe，丢弃所有 buffered data。状态转为 `Errord`。
    /// 后续读返回 `WriteError`，写也返回 `WriteError`。
    pub fn interrupt(&self) {
        Self::interrupt_shared(&self.shared);
    }

    fn interrupt_shared(shared: &Arc<PipeShared>) {
        let mut inner = shared.inner.lock();
        if !inner.data.is_empty() {
            inner.data.release();
            inner.data = MultiBuffer::new();
            if inner.state == State::Closed {
                inner.state = State::Errord;
            }
        }
        if inner.state == State::Open {
            inner.state = State::Errord;
        }
        drop(inner);
        shared.mark_closed();
    }

    /// 注入一个错误，使下一次 read 返回该错误。
    ///
    /// 发布后必须唤醒挂起的读端（GH #631）：读端先查槽、再注册 waker，注入若落在
    /// 两步之间则只进槽没人醒。先发布后 signal 保证被唤醒的读端一定看得到错误，
    /// 「signal 落在注册窗口内」由 `CountingNotify::poll_wait` 的双检兜住。
    pub fn return_an_error(&self, err: Error) {
        *self.shared.err_slot.lock() = Some(err);
        self.shared.read_signal.signal();
    }

    /// 取出注入的错误（如果有）。
    pub fn recover(&self) -> Option<Error> {
        self.shared.err_slot.lock().take()
    }

    /// 当前 buffered 字节数。
    pub fn len(&self) -> usize {
        self.shared.inner.lock().data.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 是否已关闭（close 或 interrupt）。
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }
}

impl BufReader for Reader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        Box::pin(async move { Reader::read_multi_buffer(self).await })
    }

    /// poll 覆写：waker 持久注册于共享槽（丢唤醒修复的落点）。
    fn poll_read_multi_buffer(&mut self, cx: &mut Context<'_>) -> Poll<Result<MultiBuffer>> {
        Reader::poll_read(self, cx)
    }

    /// 对应 Go `pipe.Reader.Interrupt`（→ `pipe.Interrupt`）：丢弃 buffered 数据、
    /// 状态转 errord，让经 `BufferedReader` 包装的中断能按 Go 语义下传（GH #643）。
    fn interrupt(&self) {
        Reader::interrupt(self);
    }

    /// Go `*pipe.Reader` 类型断言的对应物（GH #122）。
    fn is_pipe_reader(&self) -> bool {
        true
    }
}

// ========== Writer ==========

/// Pipe 写端。对应 Go `transport/pipe.Writer`。
pub struct Writer {
    shared: Arc<PipeShared>,
    /// 直驱 poll 形态的持久等待票据（`poll_write_multi_buffer` 路径）；
    /// Writer drop 时注销。async 写的票据住在 future 体内。
    waiter: Option<WaiterTicket>,
}

impl Clone for Writer {
    fn clone(&self) -> Self {
        // 票据不随 clone 复制：每个写端实例等自己的 poll。
        Self { shared: self.shared.clone(), waiter: None }
    }
}

/// 写入路径决策（持锁期间计算）。
enum WriteAction {
    /// 已写入，通知读端即可。
    Done,
    /// 缓冲满，等待读端腾空间。
    Wait,
    /// 缓冲满且 discard_overflow：丢弃数据。
    Discard,
    /// pipe 已关闭/中断，丢弃 mb 返回错误。
    Err,
}

impl Writer {
    /// poll 形态写（直驱路径）：管道满时挂起并把 waker 持久注册于 `self.waiter`
    /// ——读端腾出空间即真实唤醒写端（bd 34nk）。数据留在 `mb` 里（Pending 不丢数据）。
    /// 写就绪即注销票据；Writer drop 时票据随之注销（bd 1iy99）。
    fn poll_write(&mut self, cx: &mut Context<'_>, mb: &mut MultiBuffer) -> Poll<Result<()>> {
        let poll = Self::poll_write_with(&self.shared, &mut self.waiter, cx, mb);
        if poll.is_ready() {
            self.waiter = None;
        }
        poll
    }

    /// 写实现：等待票据由调用方持有——直驱路径住 `self.waiter`，async 路径住
    /// future 体内（取消即注销）。
    fn poll_write_with(
        shared: &Arc<PipeShared>,
        waiter: &mut Option<WaiterTicket>,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<Result<()>> {
        if mb.is_empty() {
            return Poll::Ready(Ok(()));
        }
        loop {
            let action = {
                let mut inner = shared.inner.lock();
                match inner.state {
                    State::Open => {
                        if inner.option.is_full(inner.data.len()) {
                            if inner.option.discard_overflow {
                                WriteAction::Discard
                            } else {
                                WriteAction::Wait
                            }
                        } else {
                            let m = std::mem::take(mb);
                            inner.data.merge(m);
                            WriteAction::Done
                        }
                    },
                    State::Closed | State::Errord => WriteAction::Err,
                }
            };

            match action {
                WriteAction::Done => {
                    shared.read_signal.signal();
                    return Poll::Ready(Ok(()));
                },
                WriteAction::Discard => {
                    mb.release();
                    return Poll::Ready(Ok(()));
                },
                WriteAction::Err => {
                    mb.release();
                    return Poll::Ready(Err(Error::WriteError("closed pipe".into())));
                },
                WriteAction::Wait => {
                    // 注册写端 waker（票据跨 poll 存活）+ 双检；读端取走数据即 signal
                    let ticket =
                        waiter.get_or_insert_with(|| WaiterTicket::new(shared, SignalKind::Write));
                    let sig_fired = shared.write_signal.poll_wait(cx, ticket.id);
                    let closed_now = shared.is_closed();
                    if sig_fired || closed_now {
                        continue;
                    }
                    return Poll::Pending;
                },
            }
        }
    }

    /// 写 MultiBuffer 到 pipe。缓冲满时阻塞，除非 `discard_overflow=true`。
    /// 关闭后写返回 `WriteError`。
    ///
    /// 等待票据住在 future 体内：future 被取消/丢弃即注销，waker 不滞留注册表
    /// （bd 1iy99）。
    pub async fn write_multi_buffer(&mut self, mb: MultiBuffer) -> Result<()> {
        let mut mb = mb;
        let mut waiter = None;
        std::future::poll_fn(|cx| Self::poll_write_with(&self.shared, &mut waiter, cx, &mut mb))
            .await
    }

    /// 关闭 pipe。读端读完 buffered 后返回 EOF。多次调用幂等。
    pub fn close(&self) -> Result<()> {
        let was_open = {
            let mut inner = self.shared.inner.lock();
            let was_open = inner.state == State::Open;
            if was_open {
                inner.state = State::Closed;
            }
            was_open
        };
        if was_open {
            self.shared.mark_closed();
        }
        Ok(())
    }

    /// 中断 pipe（同 [`Reader::interrupt`]）。
    pub fn interrupt(&self) {
        Reader::interrupt_shared(&self.shared);
    }

    /// 当前 buffered 字节数。
    pub fn len(&self) -> usize {
        self.shared.inner.lock().data.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }
}

impl BufWriter for Writer {
    fn write_multi_buffer(
        &mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { Writer::write_multi_buffer(self, mb).await })
    }

    /// poll 覆写：管道满时 waker 持久注册于共享槽（丢唤醒修复的落点）。
    fn poll_write_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
        mb: &mut MultiBuffer,
    ) -> Poll<Result<()>> {
        Writer::poll_write(self, cx, mb)
    }

    fn shutdown(&self) {
        // 调用 pipe.Writer 的 inherent close 方法
        let _ = Writer::close(self);
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;
    use crate::buffer::Buffer;

    fn mb(data: &[u8]) -> MultiBuffer {
        MultiBuffer::from_buffer(Buffer::from_bytes(BytesMut::from(data)))
    }

    // ========== 基础读写 ==========

    #[tokio::test]
    async fn test_basic_write_then_read() {
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"hello")).await.unwrap();
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"hello");
    }

    #[tokio::test]
    async fn test_multiple_writes_then_read_concatenated() {
        // Go pipe 语义：多次 write 后 read 一次返回所有 buffered 数据拼接。
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"aaa")).await.unwrap();
        w.write_multi_buffer(mb(b"bbb")).await.unwrap();
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"aaabbb");
    }

    #[tokio::test]
    async fn test_write_empty_is_noop() {
        let (_, mut w) = new();
        w.write_multi_buffer(MultiBuffer::new()).await.unwrap();
        // 验证 len 没增加
        assert_eq!(w.len(), 0);
    }

    // ========== close 传播 ==========

    #[tokio::test]
    async fn test_close_propagates_eof_after_drained() {
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"data")).await.unwrap();
        w.close().unwrap();
        // 先读出 buffered
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"data");
        // 再读 EOF
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(err, Error::Eof));
    }

    #[tokio::test]
    async fn test_close_empty_pipe_returns_eof() {
        let (mut r, w) = new();
        w.close().unwrap();
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(err, Error::Eof));
    }

    #[tokio::test]
    async fn test_close_idempotent() {
        let (_r, w) = new();
        w.close().unwrap();
        w.close().unwrap();
    }

    #[tokio::test]
    async fn test_write_after_close_returns_error() {
        let (_r, mut w) = new();
        w.close().unwrap();
        let result = w.write_multi_buffer(mb(b"x")).await;
        assert!(result.is_err());
    }

    // ========== 并发读写 ==========

    #[tokio::test]
    async fn test_concurrent_writer_reader() {
        let (mut r, mut w) = new();
        let writer = tokio::spawn(async move {
            for i in 0..10u8 {
                w.write_multi_buffer(mb(&[i; 100])).await.unwrap();
            }
            w.close().unwrap();
        });
        let mut all = Vec::new();
        loop {
            match r.read_multi_buffer().await {
                Ok(data) => all.extend_from_slice(&data.to_vec()),
                Err(Error::Eof) => break,
                Err(e) => panic!("unexpected: {e:?}"),
            }
        }
        writer.await.unwrap();
        assert_eq!(all.len(), 10 * 100);
        // 验证顺序与内容
        for (i, chunk) in all.chunks(100).enumerate() {
            assert!(chunk.iter().all(|&b| b == i as u8), "chunk {i}");
        }
    }

    #[tokio::test]
    async fn test_empty_pipe_blocks_until_close() {
        let (mut r, w) = new();
        let reader = tokio::spawn(async move { r.read_multi_buffer().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        w.close().unwrap();
        let result = reader.await.unwrap();
        assert!(matches!(result, Err(Error::Eof)));
    }

    // ========== interrupt ==========

    #[tokio::test]
    async fn test_interrupt_closes_pipe() {
        let (mut r, w) = new();
        let reader = tokio::spawn(async move { r.read_multi_buffer().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        w.interrupt();
        let result = reader.await.unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_interrupt_discards_buffered_data() {
        let (r, mut w) = new();
        w.write_multi_buffer(mb(b"buffered")).await.unwrap();
        assert_eq!(w.len(), 8);
        w.interrupt();
        // buffered 应被丢弃
        assert_eq!(w.len(), 0);
        // 读应立即返回错误（已 interrupt）
        let mut r = r;
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(err, Error::WriteError(_)));
    }

    #[tokio::test]
    async fn test_interrupt_via_reader() {
        let (r, mut w) = new();
        w.write_multi_buffer(mb(b"data")).await.unwrap();
        r.interrupt();
        // 之后 write 应失败
        let result = w.write_multi_buffer(mb(b"more")).await;
        assert!(result.is_err());
    }

    // ========== limit + overflow ==========

    #[tokio::test]
    async fn test_limit_allows_under_capacity() {
        let opt = PipeOption { limit: 100, ..PipeOption::default() };
        let (mut r, mut w) = new_with_option(opt);
        // 50 字节 < 100，可写
        w.write_multi_buffer(mb(&[0u8; 50])).await.unwrap();
        let data = r.read_multi_buffer().await.unwrap();
        assert_eq!(data.len(), 50);
    }

    #[tokio::test]
    async fn test_limit_blocks_when_full() {
        let opt = PipeOption { limit: 10, ..PipeOption::default() };
        let (mut r, mut w) = new_with_option(opt);
        // 首次写 11 字节：初始 size=0，0 > 10 false，merge 后 size=11
        w.write_multi_buffer(mb(&[0u8; 11])).await.unwrap();
        // 第二次写应阻塞：11 > 10 true
        let writer = tokio::spawn(async move { w.write_multi_buffer(mb(&[0u8; 5])).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        // 读取应解除 writer 阻塞
        let data = r.read_multi_buffer().await.unwrap();
        assert_eq!(data.len(), 11);
        writer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_discard_overflow_drops_excess() {
        let opt = PipeOption { limit: 10, discard_overflow: true, ..PipeOption::default() };
        let (_r, mut w) = new_with_option(opt);
        // 首次 11 字节：merge 成功，buffer=11
        w.write_multi_buffer(mb(&[0u8; 11])).await.unwrap();
        assert_eq!(w.len(), 11);
        // 第二次 5 字节：is_full(11)=true + discard_overflow，立即丢弃返回 Ok
        w.write_multi_buffer(mb(&[0u8; 5])).await.unwrap();
        // buffered 仍为 11
        assert_eq!(w.len(), 11);
    }

    // ========== Error 注入 ==========

    #[tokio::test]
    async fn test_return_an_error_propagates_to_reader() {
        let (mut r, _) = new();
        r.return_an_error(Error::ReadError("injected".into()));
        r.return_an_error(Error::ReadError("injected".into()));
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(&err, Error::ReadError(s) if s == "injected"));
    }

    #[tokio::test]
    async fn test_recover_clears_error() {
        let (r, _) = new();
        r.return_an_error(Error::ReadError("injected".into()));
        r.return_an_error(Error::ReadError("injected".into()));
        let recovered = r.recover();
        assert!(matches!(recovered, Some(Error::ReadError(_))));
        // 已清，再 recover 返回 None
        assert!(r.recover().is_none());
    }

    #[tokio::test]
    async fn test_recover_when_empty_returns_none() {
        let (r, _w) = new();
        assert!(r.recover().is_none());
    }

    /// GH #631：读端已挂起（waker 已注册）时注入错误必须唤醒它并交付该错误
    /// （旧实现只写 err_slot，读端会挂到无关的写/close 事件才醒来）。
    #[tokio::test]
    async fn test_return_an_error_wakes_pending_reader() {
        let (mut r, _w) = new();
        let injector = r.clone();

        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);

        let mut read = Box::pin(r.read_multi_buffer());
        assert!(read.as_mut().poll(&mut cx).is_pending(), "空管道读端应挂起");

        injector.return_an_error(Error::ReadError("injected".into()));
        assert!(counter.count.load(Ordering::SeqCst) > 0, "注入错误必须唤醒挂起的读");

        match read.as_mut().poll(&mut cx) {
            Poll::Ready(Err(Error::ReadError(msg))) => assert_eq!(msg, "injected"),
            other => panic!("期望注入错误，实际 {other:?}"),
        }
    }

    // ========== 超时 ==========

    #[tokio::test]
    async fn test_read_timeout() {
        let (mut r, _w) = new();
        let result = r.read_multi_buffer_timeout(Duration::from_millis(50)).await;
        assert!(matches!(result, Err(Error::TimeoutError)));
    }

    /// GH #633：超时读不消费注入错误（Go `ReadMultiBufferTimeout` 的 select 无
    /// errChan）⇒ 等满超时，之后的普通读仍能取到该错误。
    #[tokio::test]
    async fn test_timeout_read_ignores_injected_error() {
        let (mut r, _w) = new();
        r.clone().return_an_error(Error::ReadError("injected".into()));

        let result = r.read_multi_buffer_timeout(Duration::from_millis(50)).await;
        assert!(matches!(result, Err(Error::TimeoutError)), "超时读不得提前返回注入错误");

        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(&err, Error::ReadError(s) if s == "injected"));
    }

    /// GH #633：超时读等待期间注入错误不打断它（继续等到超时）。
    #[tokio::test]
    async fn test_timeout_read_not_interrupted_by_injected_error() {
        let (mut r, _w) = new();
        let injector = r.clone();
        let reader =
            tokio::spawn(
                async move { r.read_multi_buffer_timeout(Duration::from_millis(150)).await },
            );
        tokio::time::sleep(Duration::from_millis(20)).await;
        injector.return_an_error(Error::ReadError("injected".into()));
        assert!(matches!(reader.await.unwrap(), Err(Error::TimeoutError)));
    }

    #[tokio::test]
    async fn test_read_timeout_succeeds_with_data() {
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"hello")).await.unwrap();
        let out = r.read_multi_buffer_timeout(Duration::from_secs(1)).await.unwrap();
        assert_eq!(out.to_vec(), b"hello");
    }

    // ========== idle_timeout ==========

    #[tokio::test]
    async fn test_idle_timeout_returns_eof() {
        let opt =
            PipeOption { idle_timeout: Some(Duration::from_millis(50)), ..PipeOption::default() };
        let (mut r, _w) = new_with_option(opt);
        // 不写任何数据，reader 应在 idle_timeout 后返回 EOF
        let result = r.read_multi_buffer().await;
        assert!(matches!(result, Err(Error::Eof)));
    }

    #[tokio::test]
    async fn test_idle_timeout_resets_on_data() {
        let opt =
            PipeOption { idle_timeout: Some(Duration::from_millis(100)), ..PipeOption::default() };
        let (mut r, mut w) = new_with_option(opt);
        // 写入数据，reader 应立即返回数据（不触发 idle timeout）
        w.write_multi_buffer(mb(b"hello")).await.unwrap();
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"hello");
        // 数据读完后再读，应触发 idle timeout 返回 EOF
        let result = r.read_multi_buffer().await;
        assert!(matches!(result, Err(Error::Eof)));
    }

    // ========== len / is_empty ==========

    #[tokio::test]
    async fn test_len_tracks_buffered() {
        let (r, mut w) = new();
        assert_eq!(w.len(), 0);
        assert!(w.is_empty());
        w.write_multi_buffer(mb(b"hello")).await.unwrap();
        assert_eq!(w.len(), 5);
        assert_eq!(r.len(), 5);
        assert!(!r.is_empty());
    }

    // ========== Reader/Writer trait ==========

    #[tokio::test]
    async fn test_reader_trait_impl() {
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"trait")).await.unwrap();
        let r_trait: &mut dyn BufReader = &mut r;
        let out = r_trait.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"trait");
    }

    #[tokio::test]
    async fn test_writer_trait_impl() {
        let (mut r, mut w) = new();
        let w_trait: &mut dyn BufWriter = &mut w;
        w_trait.write_multi_buffer(mb(b"trait")).await.unwrap();
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"trait");
    }

    #[tokio::test]
    async fn test_boxed_trait_objects() {
        let (r, w) = new();
        let mut r: Box<dyn BufReader> = Box::new(r);
        let mut w: Box<dyn BufWriter> = Box::new(w);
        w.write_multi_buffer(mb(b"boxed")).await.unwrap();
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"boxed");
    }

    // ========== is_closed ==========

    #[tokio::test]
    async fn test_is_closed_state() {
        let (r, w) = new();
        assert!(!r.is_closed());
        assert!(!w.is_closed());
        w.close().unwrap();
        // watch::send(true) 是同步的，state 立即可见
        assert!(r.is_closed());
        assert!(w.is_closed());
    }

    #[tokio::test]
    async fn test_is_closed_after_interrupt() {
        let (r, w) = new();
        w.interrupt();
        assert!(r.is_closed());
        assert!(w.is_closed());
    }

    // ========== Go TestPipeWriteMultiThread / Interrupt-after-close ==========

    /// Go pipe_test.go TestPipeWriteMultiThread：limit=0 + 10 并发 writer + close。
    /// 语义：恰好一条写入 merge（isFull(cur)>0 阻塞其余），close 唤醒阻塞 writer
    /// 各自释放 mb 不污染 buffered，reader 读到一条完整 "abcd"。
    #[tokio::test]
    async fn test_multi_writer_close_keeps_one_whole_write() {
        let opt = PipeOption { limit: 0, ..PipeOption::default() };
        let (mut r, w) = new_with_option(opt);

        let mut handles = Vec::new();
        for _ in 0..10 {
            let mut w = w.clone();
            handles.push(tokio::spawn(async move { w.write_multi_buffer(mb(b"abcd")).await }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        w.close().unwrap();
        // Go 原版 errg.Wait() 裸调用忽略错误：恰一个 Ok，其余 Err
        for h in handles {
            let _ = h.await.unwrap();
        }

        // buffered 恰好一条完整写入（多条 merge 会是 "abcdabcd..."）
        let out = r.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"abcd");
        // 读完 EOF
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(err, Error::Eof));
    }

    /// Go impl.go Interrupt:194-199：closed 状态且有 buffered data 时 interrupt
    /// → 状态转 Errord、data 被丢弃，reader 得错误而非 drain。
    #[tokio::test]
    async fn test_interrupt_after_close_discards_buffered_data() {
        let (mut r, mut w) = new();
        w.write_multi_buffer(mb(b"data")).await.unwrap();
        w.close().unwrap();
        // close 后 buffered 本可 drain（EOF 语义），interrupt 优先：丢弃并转 errord
        w.interrupt();
        assert_eq!(w.len(), 0);
        let err = r.read_multi_buffer().await.unwrap_err();
        assert!(matches!(err, Error::WriteError(_)), "got {err:?}");
    }

    // ========== Clone ==========

    #[tokio::test]
    async fn test_reader_writer_clone_share_state() {
        let (r, mut w) = new();
        let r2 = r.clone();
        w.write_multi_buffer(mb(b"shared")).await.unwrap();
        // 从 clone 读
        let mut r2 = r2;
        let out = r2.read_multi_buffer().await.unwrap();
        assert_eq!(out.to_vec(), b"shared");
    }

    // ========== poll-once 丢唤醒回归（bd 34nk） ==========

    /// 唤醒计数器：验证「数据到达后读端确实被唤醒」，而不是只靠外部超时轮询。
    #[derive(Default)]
    struct WakeCounter {
        count: AtomicU64,
    }

    impl std::task::Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// 回归（bd 34nk）：直驱 poll 一次（生产 `LinkStream::poll_read` 形态，
    /// 不重建 future）后，写端写入必须真实唤醒读端——注册住 Reader 的持久票据。
    ///
    /// 修复前：pipe 读端靠一次性的 waiter 注册，signal 只剩计数、无 waker 可唤醒
    /// → 读端永久失唤醒（只能等调用方自己的超时轮询）。
    #[tokio::test]
    async fn test_poll_once_reader_woken_by_write() {
        let (mut r, mut w) = new();
        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);

        // 第一次 poll：空管道 → Pending（票据留在 Reader）
        let got = BufReader::poll_read_multi_buffer(&mut r, &mut cx);
        assert!(got.is_pending(), "空管道读端应 Pending");

        // 写端写入 → 读端必须被唤醒
        w.write_multi_buffer(mb(b"hello")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            counter.count.load(Ordering::SeqCst) > 0,
            "写端写入后读端未被唤醒（丢唤醒）：数据只能等外部超时轮询才被取走"
        );

        // 再 poll 一次应拿到数据
        match BufReader::poll_read_multi_buffer(&mut r, &mut cx) {
            Poll::Ready(Ok(data)) => assert_eq!(data.to_vec(), b"hello"),
            Poll::Ready(Err(e)) => panic!("期望读到数据，实际错误：{e}"),
            Poll::Pending => panic!("期望读到数据，实际 Pending"),
        }
    }

    /// 回归（bd 34nk）：对称场景——管道满时写端 Pending（票据留在 Writer），
    /// 读端取走数据腾出空间后写端必须被唤醒。
    #[tokio::test]
    async fn test_poll_once_writer_woken_when_reader_drains() {
        let opt = PipeOption { limit: 10, ..PipeOption::default() };
        let (mut r, mut w) = new_with_option(opt);
        // 填满管道（11 > limit=10）
        w.write_multi_buffer(mb(&[0u8; 11])).await.unwrap();

        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);

        // 写端 poll：管道满 → Pending（数据留在 mb，票据留在 Writer）
        let mut pending = mb(b"more");
        let got = BufWriter::poll_write_multi_buffer(&mut w, &mut cx, &mut pending);
        assert!(got.is_pending(), "满管道写端应 Pending");

        // 读端取走数据 → 写端必须被唤醒
        let data = r.read_multi_buffer().await.unwrap();
        assert_eq!(data.len(), 11);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            counter.count.load(Ordering::SeqCst) > 0,
            "读端腾出空间后写端未被唤醒（丢唤醒）：写入只能等外部超时轮询才推进"
        );
    }

    // ========== 取消侧 waker 回收（bd 1iy99） ==========

    /// 反复 poll 后丢弃读 future（任务取消形态）→ 注册表回落到基线，
    /// 不需要后续 signal/close。
    #[tokio::test]
    async fn test_cancelled_read_futures_release_waiters() {
        let (mut r, _w) = new();
        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter);
        let mut cx = Context::from_waker(&waker);

        let baseline = r.shared.read_signal.waiters.lock().len();
        assert_eq!(baseline, 0);
        let shared = r.shared.clone();

        for _ in 0..32 {
            let mut fut = BufReader::read_multi_buffer(&mut r);
            assert!(fut.as_mut().poll(&mut cx).is_pending(), "空管道读端应 Pending");
            assert_eq!(shared.read_signal.waiters.lock().len(), baseline + 1, "等待时须在册");
            drop(fut); // 读端取消
            assert_eq!(
                shared.read_signal.waiters.lock().len(),
                baseline,
                "取消的读 future 必须注销自己的 waker"
            );
        }
    }

    /// 对称：反复 poll 后丢弃写 future → 写端注册表回落到基线。
    #[tokio::test]
    async fn test_cancelled_write_futures_release_waiters() {
        let opt = PipeOption { limit: 10, ..PipeOption::default() };
        let (_r, mut w) = new_with_option(opt);
        // 填满管道（11 > limit=10）
        w.write_multi_buffer(mb(&[0u8; 11])).await.unwrap();

        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter);
        let mut cx = Context::from_waker(&waker);

        let shared = w.shared.clone();
        for _ in 0..32 {
            let mut fut = BufWriter::write_multi_buffer(&mut w, mb(b"more"));
            assert!(fut.as_mut().poll(&mut cx).is_pending(), "满管道写端应 Pending");
            assert_eq!(shared.write_signal.waiters.lock().len(), 1, "等待时须在册");
            drop(fut); // 写端取消
            assert_eq!(
                shared.write_signal.waiters.lock().len(),
                0,
                "取消的写 future 必须注销自己的 waker"
            );
        }
    }

    /// 生产取消路径：`read_multi_buffer_timeout` 超时丢弃读 future → 注册表回落。
    #[tokio::test]
    async fn test_read_timeout_cancellation_releases_waiter() {
        let (mut r, _w) = new();
        let err = r.read_multi_buffer_timeout(Duration::from_millis(10)).await.unwrap_err();
        assert!(matches!(err, Error::TimeoutError));
        assert_eq!(
            r.shared.read_signal.waiters.lock().len(),
            0,
            "超时取消的读 future 必须注销 waker"
        );
    }

    /// 直驱 poll 的持久票据随 Reader drop 注销（读端任务被取消的形态）。
    #[tokio::test]
    async fn test_dropped_reader_releases_persistent_waiter() {
        let (mut r, _w) = new();
        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter);
        let mut cx = Context::from_waker(&waker);

        assert!(BufReader::poll_read_multi_buffer(&mut r, &mut cx).is_pending());
        let shared = r.shared.clone();
        assert_eq!(shared.read_signal.waiters.lock().len(), 1);
        drop(r);
        assert_eq!(shared.read_signal.waiters.lock().len(), 0, "Reader drop 后必须注销票据");
    }

    /// 对称：直驱 poll 的持久票据随 Writer drop 注销。
    #[tokio::test]
    async fn test_dropped_writer_releases_persistent_waiter() {
        let opt = PipeOption { limit: 10, ..PipeOption::default() };
        let (_r, mut w) = new_with_option(opt);
        w.write_multi_buffer(mb(&[0u8; 11])).await.unwrap();

        let counter = Arc::new(WakeCounter::default());
        let waker = std::task::Waker::from(counter);
        let mut cx = Context::from_waker(&waker);

        let mut pending = mb(b"more");
        assert!(BufWriter::poll_write_multi_buffer(&mut w, &mut cx, &mut pending).is_pending());
        let shared = w.shared.clone();
        assert_eq!(shared.write_signal.waiters.lock().len(), 1);
        drop(w);
        assert_eq!(shared.write_signal.waiters.lock().len(), 0, "Writer drop 后必须注销票据");
    }

    /// close 唤醒全部等待者并清空注册表（多读端）。
    #[tokio::test]
    async fn test_close_wakes_all_waiters_and_drains_registry() {
        let (r, w) = new();
        let mut readers: Vec<Reader> = (0..3).map(|_| r.clone()).collect();
        let mut counters = Vec::new();
        for reader in readers.iter_mut() {
            let counter = Arc::new(WakeCounter::default());
            let waker = std::task::Waker::from(counter.clone());
            let mut cx = Context::from_waker(&waker);
            assert!(BufReader::poll_read_multi_buffer(reader, &mut cx).is_pending());
            counters.push(counter);
        }
        assert_eq!(r.shared.read_signal.waiters.lock().len(), 3);
        w.close().unwrap();
        assert!(
            counters.iter().all(|c| c.count.load(Ordering::SeqCst) > 0),
            "close 须唤醒全部等待者"
        );
        assert_eq!(r.shared.read_signal.waiters.lock().len(), 0, "wake_all 后注册表应清空");
    }
}
