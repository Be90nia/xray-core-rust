//! Connection 核心（对应 Go `connection.go`）。
//!
//! 编排 [`SendingWorker`] + [`ReceivingWorker`] + [`RoundTripInfo`] + State 状态机，
//! 处理 segment 输入、周期 flush、Ping 维持、优雅关闭。
//!
//! # IO 边界
//!
//! - [`ConnectionCloser`]：关闭底层连接（Go `io.Closer`），生产由 dialer/listener 注入。
//! - [`SegmentWriter`]：输出 segment（已在 `output` 模块定义）。
//! - `TokioUpdater`：生产模式 spawn 周期任务；测试模式用 `None`（核心逻辑不依赖 updater）。
//!
//! Read/Write 提供**同步**简化版（不等待窗口/数据，短写或返回 0），上层 adapter
//! 包装成 AsyncRead/AsyncWrite。

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::{
    config::Config,
    error::{KcpError, Result},
    output::SegmentWriter,
    receiving::ReceivingWorker,
    round_trip::RoundTripInfo,
    segment::{
        CmdOnlySegment, Command, DATA_SEGMENT_OVERHEAD, SEGMENT_OPTION_CLOSE, Segment, SegmentKind,
        SegmentOption,
    },
    sending::SendingWorker,
    state::State,
    updater::{TokioUpdater, Updater},
};

/// IO 边界 trait：关闭底层连接（对应 Go `io.Closer`）。
pub trait ConnectionCloser: Send + Sync {
    /// 关闭底层 socket。
    fn close(&self);
}

/// 空实现的 closer（测试用 / dialer 未接入时）。
#[derive(Debug, Default)]
pub struct NoopCloser;

impl ConnectionCloser for NoopCloser {
    fn close(&self) {}
}

/// 连接元数据（对应 Go `ConnMetadata`）。
#[derive(Debug, Clone, Default)]
pub struct ConnMetadata {
    /// 会话 ID。
    pub conv: u16,
    /// 本地地址。
    pub local_addr: Option<std::net::SocketAddr>,
    /// 远端地址。
    pub remote_addr: Option<std::net::SocketAddr>,
}

impl ConnMetadata {
    #[must_use]
    pub fn new(conv: u16) -> Self {
        Self { conv, local_addr: None, remote_addr: None }
    }
}

/// 30 秒无 incoming 则关闭（对应 Go `30000ms`）。
const STALE_TIMEOUT_MS: u32 = 30_000;
/// Ping 间隔（对应 Go `3000ms`）。
const PING_INTERVAL_MS: u32 = 3_000;
/// Terminating 状态最长持续（对应 Go `8000ms`）。
const TERMINATING_TIMEOUT_MS: u32 = 8_000;
/// PeerTerminating 等待（对应 Go `4000ms`）。
const PEER_TERMINATING_TIMEOUT_MS: u32 = 4_000;
/// ReadyToClose 超时（对应 Go `15000ms`）。
const READY_TO_CLOSE_TIMEOUT_MS: u32 = 15_000;
/// PingUpdater 默认间隔（对应 Go `5000ms`）。
const PING_UPDATER_INTERVAL: Duration = Duration::from_millis(5_000);
/// 数据等待快速自旋次数（Go `connection.go:284` `for i := 0; i < 16`）。
const DATA_WAIT_SPINS: u32 = 16;
/// 无 deadline 时单轮数据等待时长（Go `duration := time.Second * 16`）。
/// rd 为零时到点返回 nil **继续等**下一轮（不是错误）。
const DATA_WAIT_DEFAULT: Duration = Duration::from_secs(16);

/// KCP 连接（对应 Go `Connection`）。
///
/// 内部状态通过 `Arc<ConnectionInner>` 共享，workers + closer + output 均在内。
/// `data_updater` / `ping_updater` 可选（测试时 `None`，生产时 `Some(TokioUpdater)`）。
pub struct Connection {
    inner: Arc<ConnectionInner>,
    data_updater: Option<Arc<TokioUpdater>>,
    ping_updater: Option<Arc<TokioUpdater>>,
}

struct ConnectionInner {
    meta: ConnMetadata,
    state: AtomicI32,
    state_begin_time: AtomicU32,
    last_incoming_time: AtomicU32,
    last_ping_time: AtomicU32,
    since: Instant,
    mss: u32,
    round_trip: Arc<RoundTripInfo>,
    #[allow(dead_code)] // Go UDPSession.config 对位：kcp 调参批接线源（wnd/mtu 等），保装配面
    config: Arc<Config>,
    sending_worker: SendingWorker,
    receiving_worker: ReceivingWorker,
    output: Arc<dyn SegmentWriter>,
    closer: Arc<dyn ConnectionCloser>,
    data_input: Notify,
    data_output: Notify,
    read_deadline: Mutex<Option<Instant>>,
    write_deadline: Mutex<Option<Instant>>,
}

impl Drop for ConnectionInner {
    fn drop(&mut self) {
        // 置位底层 socket 关闭标志，唤醒阻塞的 fetch_input/接收循环——否则
        // Runtime::drop 等 blocking task 永不返回。
        self.closer.close();
    }
}

impl Connection {
    /// 生产构造（对应 Go `NewConnection`）。
    ///
    /// 创建后立即 `ping_updater.wake_up_arc()`（Go 源码同样）。需要 tokio runtime。
    #[must_use]
    pub fn new(
        meta: ConnMetadata,
        writer: Arc<dyn SegmentWriter>,
        closer: Arc<dyn ConnectionCloser>,
        config: Arc<Config>,
    ) -> Self {
        Self::build(meta, writer, closer, config, true)
    }

    /// 测试构造：不创建 updater（避免依赖 tokio runtime）。
    #[must_use]
    pub fn new_without_updater(
        meta: ConnMetadata,
        writer: Arc<dyn SegmentWriter>,
        closer: Arc<dyn ConnectionCloser>,
        config: Arc<Config>,
    ) -> Self {
        Self::build(meta, writer, closer, config, false)
    }

    fn build(
        meta: ConnMetadata,
        writer: Arc<dyn SegmentWriter>,
        closer: Arc<dyn ConnectionCloser>,
        config: Arc<Config>,
        with_updaters: bool,
    ) -> Self {
        let conv = meta.conv;
        let tti = config.tti;
        let mss = config.mtu.saturating_sub(DATA_SEGMENT_OVERHEAD as u32);
        let rtt = Arc::new(RoundTripInfo::new(tti));

        let sending_worker = SendingWorker::new(conv, rtt.clone(), config.clone());
        let receiving_worker = ReceivingWorker::new(
            rtt.clone(),
            config.clone(),
            conv,
            mss as usize + DATA_SEGMENT_OVERHEAD,
        );

        #[allow(
            clippy::disallowed_methods,
            reason = "连接创建时刻锚点（since 字段）；Clock 端口注入待 bd 39hko"
        )]
        let inner = Arc::new(ConnectionInner {
            meta,
            state: AtomicI32::new(State::Active as i32),
            state_begin_time: AtomicU32::new(0),
            last_incoming_time: AtomicU32::new(0),
            last_ping_time: AtomicU32::new(0),
            since: Instant::now(),
            mss,
            round_trip: rtt,
            config,
            sending_worker,
            receiving_worker,
            output: writer,
            closer,
            data_input: Notify::new(),
            data_output: Notify::new(),
            read_deadline: Mutex::new(None),
            write_deadline: Mutex::new(None),
        });

        let (data_updater, ping_updater) = if with_updaters {
            let data = TokioUpdater::new(
                Duration::from_millis(tti as u64),
                {
                    let w = Arc::downgrade(&inner);
                    move || {
                        let Some(i) = w.upgrade() else {
                            return false;
                        };
                        let state = State::from_i32(i.state.load(Ordering::SeqCst))
                            .unwrap_or(State::Terminated);
                        !state.is(&[State::Terminating, State::Terminated])
                            && (i.sending_worker.update_necessary()
                                || i.receiving_worker.update_necessary())
                    }
                },
                {
                    let w = Arc::downgrade(&inner);
                    move || {
                        let Some(i) = w.upgrade() else {
                            return true;
                        };
                        let state = State::from_i32(i.state.load(Ordering::SeqCst))
                            .unwrap_or(State::Terminated);
                        state.is(&[State::Terminating, State::Terminated])
                    }
                },
                {
                    let w = Arc::downgrade(&inner);
                    move || {
                        let Some(i) = w.upgrade() else {
                            return;
                        };
                        Connection::flush_inner(&i);
                    }
                },
            );
            let ping = TokioUpdater::new(
                PING_UPDATER_INTERVAL,
                {
                    let w = Arc::downgrade(&inner);
                    move || {
                        let Some(i) = w.upgrade() else {
                            return false;
                        };
                        let state = State::from_i32(i.state.load(Ordering::SeqCst))
                            .unwrap_or(State::Terminated);
                        state != State::Terminated
                    }
                },
                {
                    let w = Arc::downgrade(&inner);
                    move || w.upgrade().is_none()
                },
                {
                    let w = Arc::downgrade(&inner);
                    move || {
                        let Some(i) = w.upgrade() else {
                            return;
                        };
                        Connection::flush_inner(&i);
                    }
                },
            );
            ping.wake_up_arc();
            (Some(data), Some(ping))
        } else {
            (None, None)
        };

        Self { inner, data_updater, ping_updater }
    }

    /// 当前状态（对应 Go `Connection.State`）。
    #[must_use]
    pub fn state(&self) -> State {
        State::from_i32(self.inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated)
    }

    /// 自连接创建以来的毫秒数（对应 Go `Connection.Elapsed`，u32 会 wrap）。
    fn elapsed(&self) -> u32 {
        self.inner.since.elapsed().as_millis() as u32
    }

    /// 设置状态 + 副作用（对应 Go `Connection.SetState`）。
    pub fn set_state(&self, state: State) {
        let current = self.elapsed();
        self.inner.state.store(state as i32, Ordering::SeqCst);
        self.inner.state_begin_time.store(current, Ordering::SeqCst);

        match state {
            State::ReadyToClose => self.inner.receiving_worker.close_read(),
            State::PeerClosed => self.inner.sending_worker.close_write(),
            State::Terminating => {
                self.inner.receiving_worker.close_read();
                self.inner.sending_worker.close_write();
                self.set_ping_interval(Duration::from_secs(1));
            },
            State::PeerTerminating => {
                self.inner.sending_worker.close_write();
                self.set_ping_interval(Duration::from_secs(1));
            },
            State::Terminated => {
                self.inner.receiving_worker.close_read();
                self.inner.sending_worker.close_write();
                self.set_ping_interval(Duration::from_secs(1));
                self.wake_data_updater();
                self.wake_ping_updater();
                self.terminate();
            },
            State::Active => {},
        }
    }

    /// 关闭连接（对应 Go `Connection.Close`）。
    pub fn close(&self) -> Result<()> {
        // permit 语义（票 eapf）：notify_waiters 只唤醒已注册 waiter 且不留
        // permit——close 落在 poll_read 空读与 notified 注册之间时唤醒丢失，
        // 挂起读要等 updater 下次 transition（数秒）才醒。notify_one 留存
        // permit，此后注册的 waiter 立即通过。
        self.inner.data_input.notify_one();
        self.inner.data_output.notify_one();

        match self.state() {
            State::ReadyToClose | State::Terminating | State::Terminated => {
                Err(KcpError::ClosedConnection)
            },
            State::Active => {
                self.set_state(State::ReadyToClose);
                Ok(())
            },
            State::PeerClosed => {
                self.set_state(State::Terminating);
                Ok(())
            },
            State::PeerTerminating => {
                self.set_state(State::Terminated);
                Ok(())
            },
        }
    }

    /// 终止连接：关闭底层 socket + 释放 workers（对应 Go `Connection.Terminate`）。
    pub fn terminate(&self) {
        // 同 close()：permit 语义防唤醒丢失（票 eapf）
        self.inner.data_input.notify_one();
        self.inner.data_output.notify_one();
        self.inner.closer.close();
        self.inner.sending_worker.release();
        self.inner.receiving_worker.release();
    }

    /// 处理对端 CLOSE 选项位（对应 Go `Connection.HandleOption`）。
    pub fn handle_option(&self, opt: SegmentOption) {
        if (opt & SEGMENT_OPTION_CLOSE) == SEGMENT_OPTION_CLOSE {
            self.on_peer_closed();
        }
    }

    /// 对端关闭（对应 Go `Connection.OnPeerClosed`）。
    pub fn on_peer_closed(&self) {
        match self.state() {
            State::ReadyToClose => self.set_state(State::Terminating),
            State::Active => self.set_state(State::PeerClosed),
            _ => {},
        }
    }

    /// 处理收到的 segments（对应 Go `Connection.Input`）。
    pub fn input(&self, segments: Vec<SegmentKind>) {
        let current = self.elapsed();
        self.inner.last_incoming_time.store(current, Ordering::SeqCst);

        for seg in segments {
            if seg.conversation() != self.inner.meta.conv {
                break;
            }
            match seg {
                SegmentKind::Data(data) => {
                    let opt = data.option;
                    self.handle_option(opt);
                    self.inner.receiving_worker.process_segment(data);
                    let avail = self.inner.receiving_worker.is_data_available();
                    if avail {
                        self.inner.data_input.notify_one();
                    }
                    self.wake_data_updater();
                },
                SegmentKind::Ack(ack) => {
                    let opt = ack.option;
                    let rto = self.inner.round_trip.timeout();
                    self.handle_option(opt);
                    self.inner.sending_worker.process_ack_segment(current, ack, rto);
                    self.inner.data_output.notify_one();
                    self.wake_data_updater();
                },
                SegmentKind::Cmd(cmd) => {
                    let opt = cmd.option;
                    let cmd_command = cmd.command();
                    let receiving_next = cmd.receiving_next;
                    let sending_next = cmd.sending_next;
                    let peer_rto = cmd.peer_rto;
                    self.handle_option(opt);
                    if cmd_command == Command::Terminate {
                        match self.state() {
                            State::Active | State::PeerClosed => {
                                self.set_state(State::PeerTerminating);
                            },
                            State::ReadyToClose => self.set_state(State::Terminating),
                            State::Terminating => self.set_state(State::Terminated),
                            _ => {},
                        }
                    }
                    if opt == SEGMENT_OPTION_CLOSE || cmd_command == Command::Terminate {
                        self.inner.data_input.notify_one();
                        self.inner.data_output.notify_one();
                    }
                    self.inner.sending_worker.process_receiving_next(receiving_next);
                    self.inner.receiving_worker.process_sending_next(sending_next);
                    self.inner.round_trip.update_peer_rto(peer_rto, current);
                },
            }
        }
    }

    /// 周期 flush（对应 Go `Connection.flush` + `updateTask`）。
    pub fn flush(&self) {
        Self::flush_inner(&self.inner);
    }

    fn flush_inner(inner: &ConnectionInner) {
        let current = inner.since.elapsed().as_millis() as u32;
        let state =
            State::from_i32(inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated);

        if state == State::Terminated {
            return;
        }
        if state == State::Active
            && current.wrapping_sub(inner.last_incoming_time.load(Ordering::SeqCst))
                >= STALE_TIMEOUT_MS
        {
            // 模拟 Go `c.Close()`：仅推进状态机（不调 close() 避免重复 notify）
            inner.data_input.notify_one();
            inner.data_output.notify_one();
            inner.state.store(State::ReadyToClose as i32, Ordering::SeqCst);
            inner.state_begin_time.store(current, Ordering::SeqCst);
            inner.receiving_worker.close_read();
        }

        let state =
            State::from_i32(inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated);
        if state == State::ReadyToClose && inner.sending_worker.is_empty() {
            inner.state.store(State::Terminating as i32, Ordering::SeqCst);
            inner.state_begin_time.store(current, Ordering::SeqCst);
            inner.receiving_worker.close_read();
            inner.sending_worker.close_write();
            return Self::flush_inner(inner);
        }

        let state =
            State::from_i32(inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated);
        if state == State::Terminating {
            Self::ping_inner(inner, current, Command::Terminate);
            if current.wrapping_sub(inner.state_begin_time.load(Ordering::SeqCst))
                > TERMINATING_TIMEOUT_MS
            {
                inner.state.store(State::Terminated as i32, Ordering::SeqCst);
                inner.state_begin_time.store(current, Ordering::SeqCst);
                inner.receiving_worker.close_read();
                inner.sending_worker.close_write();
                inner.data_input.notify_one();
                inner.data_output.notify_one();
                inner.closer.close();
                inner.sending_worker.release();
                inner.receiving_worker.release();
            }
            return;
        }

        if state == State::PeerTerminating
            && current.wrapping_sub(inner.state_begin_time.load(Ordering::SeqCst))
                > PEER_TERMINATING_TIMEOUT_MS
        {
            inner.state.store(State::Terminating as i32, Ordering::SeqCst);
            inner.state_begin_time.store(current, Ordering::SeqCst);
            inner.receiving_worker.close_read();
            inner.sending_worker.close_write();
            return Self::flush_inner(inner);
        }

        let state =
            State::from_i32(inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated);
        if state == State::ReadyToClose
            && current.wrapping_sub(inner.state_begin_time.load(Ordering::SeqCst))
                > READY_TO_CLOSE_TIMEOUT_MS
        {
            inner.state.store(State::Terminating as i32, Ordering::SeqCst);
            inner.state_begin_time.store(current, Ordering::SeqCst);
            inner.receiving_worker.close_read();
            inner.sending_worker.close_write();
            return Self::flush_inner(inner);
        }

        // flush workers
        let acks = inner.receiving_worker.flush(current, state);
        for ack in acks {
            let _ = inner.output.write_segment(&ack);
        }
        let _ = inner.sending_worker.flush_with_writer(current, &*inner.output, state);

        if current.wrapping_sub(inner.last_ping_time.load(Ordering::SeqCst)) >= PING_INTERVAL_MS {
            Self::ping_inner(inner, current, Command::Ping);
        }
    }

    /// 发送 Ping / Terminate（对应 Go `Connection.Ping`）。
    pub fn ping(&self, current: u32, cmd: Command) {
        Self::ping_inner(&self.inner, current, cmd);
    }

    fn ping_inner(inner: &ConnectionInner, current: u32, cmd: Command) {
        let mut seg = CmdOnlySegment::new();
        seg.conv = inner.meta.conv;
        seg.cmd = cmd;
        seg.receiving_next = inner.receiving_worker.next_number();
        seg.sending_next = inner.sending_worker.first_unacknowledged();
        seg.peer_rto = inner.round_trip.timeout();
        let state =
            State::from_i32(inner.state.load(Ordering::SeqCst)).unwrap_or(State::Terminated);
        if state == State::ReadyToClose {
            seg.option = SEGMENT_OPTION_CLOSE;
        }
        let _ = inner.output.write_segment(&seg);
        inner.last_ping_time.store(current, Ordering::SeqCst);
    }

    /// 同步简化 Read（对应 Go `Connection.Read` 的非阻塞部分）。
    ///
    /// 返回读取字节数（0 表示暂无数据）。状态终态返回 `Err(ClosedConnection)`。
    pub fn read(&self, b: &mut [u8]) -> Result<usize> {
        if self.state().is(&[State::ReadyToClose, State::Terminating, State::Terminated]) {
            return Err(KcpError::ClosedConnection);
        }
        let n = self.inner.receiving_worker.read(b);
        if n > 0 {
            self.wake_data_updater();
        }
        Ok(n)
    }

    /// 同步简化 Write（对应 Go `Connection.Write` 的非阻塞部分）。
    pub fn write(&self, b: &[u8]) -> Result<usize> {
        if self.state() != State::Active {
            return Err(KcpError::ClosedConnection);
        }
        let mss = self.inner.mss as usize;
        let mut written = 0;
        while written < b.len() {
            let end = (written + mss).min(b.len());
            let chunk = &b[written..end];
            // 按本段长度取块：`mtu` 无上界（Go 侧也只校验下界 21），默认 8KB 块装不下
            // 时 `write_from` 静默少写，而下面按 `end` 记账 ⇒ 谎报写入量 + 线上截断段。
            // `new_pooled` 对任意尺寸都保证 `free() >= 请求量`（超最大层走裸分配）。
            let mut buf = xray_buf::buffer::Buffer::new_pooled(chunk.len());
            let staged = buf.write_from(chunk);
            assert_eq!(staged, chunk.len(), "kcp 写块按本段长度取块");
            let state = self.state();
            if !self.inner.sending_worker.push(buf, state) {
                break;
            }
            // 前提：上面的断言保证整段已入 buf ⇒ 记账值 == 实际入段字节数。
            written = end;
        }
        if written > 0 {
            self.wake_data_updater();
        }
        Ok(written)
    }

    fn wake_data_updater(&self) {
        if let Some(u) = &self.data_updater {
            u.wake_up_arc();
        }
    }

    fn wake_ping_updater(&self) {
        if let Some(u) = &self.ping_updater {
            u.wake_up_arc();
        }
    }

    fn set_ping_interval(&self, interval: Duration) {
        if let Some(u) = &self.ping_updater {
            u.set_interval(interval);
        }
    }

    /// 会话 ID。
    #[must_use]
    pub fn conv(&self) -> u16 {
        self.inner.meta.conv
    }

    /// 本地地址。
    #[must_use]
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.meta.local_addr
    }

    /// 远端地址。
    #[must_use]
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.meta.remote_addr
    }

    /// 通知 data_input（上层 async read 可以 await 这个 Notify）。
    pub fn notify_data_input(&self) {
        self.inner.data_input.notify_one();
    }

    /// 通知 data_output（上层 async write 可以 await 这个 Notify）。
    pub fn notify_data_output(&self) {
        self.inner.data_output.notify_one();
    }

    /// 设置读截止时间。
    pub fn set_read_deadline(&self, t: Option<Instant>) -> Result<()> {
        if self.state() != State::Active {
            return Err(KcpError::ClosedConnection);
        }
        *self.inner.read_deadline.lock() = t;
        Ok(())
    }

    /// 设置写截止时间。
    pub fn set_write_deadline(&self, t: Option<Instant>) -> Result<()> {
        if self.state() != State::Active {
            return Err(KcpError::ClosedConnection);
        }
        *self.inner.write_deadline.lock() = t;
        Ok(())
    }
}

/// 等待下行数据 / 发送窗口（Go `waitForDataInput`/`waitForDataOutput`，
/// `connection.go:283-364` 同构）：
///
/// 1. 16 次自旋快速路径（Go `dataInput.Wait()` non-blocking + `runtime.Gosched`）；
/// 2. `duration = 16s` 默认；deadline 非零时取 `deadline - now`，已过期**立即** 返回
///    [`KcpError::IoTimeout`]；
/// 3. `select` 数据到达 vs 超时到点。到点时 deadline 已设 → [`KcpError::IoTimeout`]； 未设 →
///    `Ok`（Go 返回 nil，调用方循环重进 = 继续等下一轮）。
///
/// 时间读全部走 tokio 时钟（[`tokio::time::Instant`]）：与 `tokio::time::pause`
/// 确定性测试对齐；生产（无 pause）下与 std 时钟等价。deadline 在等待开始时读取
/// 一次（Go 同样不因等待中途改 deadline 而唤醒 waiter）。
// 713x6 语义判定：保留 tokio 虚拟钟预算面。deadline 判定必须与 tokio::time::pause
// 确定性测试对齐（std 时钟在 pause 下不推进 → 过期判定不可测），且 duration 最终
// 喂给 tokio::time::sleep（只收 tokio Instant）——与 std/Clock 面禁混换，故不迁。
// 尾表达式位不可挂语句属性（E0658），allow 上移 fn 级。
#[allow(
    clippy::disallowed_methods,
    reason = "713x6 语义判定保留：tokio 虚拟钟预算面（deadline 判定须与 tokio::time::pause 确定性对齐，且 duration 喂 tokio::time::sleep 只收 tokio Instant），与 std/Clock 面禁混换故不迁；Clock 端口注入待 bd 39hko"
)]
async fn wait_for_data(notify: &Notify, deadline: &Mutex<Option<Instant>>) -> Result<()> {
    // 快速路径：permit 已可用立即返回。自旋期间 permit 迟到也不丢——Notified 已
    // 注册，落到下方 select 分支照样被唤醒。
    let mut notified = std::pin::pin!(notify.notified());
    for _ in 0..DATA_WAIT_SPINS {
        if notified.as_mut().enable() {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }

    let rd = *deadline.lock();
    let rd = rd.map(tokio::time::Instant::from_std);
    let now = tokio::time::Instant::now();
    let duration = match rd {
        // Go: duration = time.Until(rd); duration < 0 → ErrIOTimeout。
        // 到点判定用 `<=`（Go 为严格 Before）：deadline 恰等于推进后 now 的纳秒级
        // 锐沿按超时算，使 pause 测试「推进恰好 duration」确定性返回 IoTimeout。
        Some(rd) if rd <= now => return Err(KcpError::IoTimeout),
        Some(rd) => rd.saturating_duration_since(now),
        None => DATA_WAIT_DEFAULT,
    };
    tokio::select! {
        _ = &mut notified => Ok(()),
        _ = tokio::time::sleep(duration) => match rd {
            // Go: rd 非零且已过期 → ErrIOTimeout；rd 为零 → nil（继续等）。
            Some(rd) if rd <= tokio::time::Instant::now() => Err(KcpError::IoTimeout),
            _ => Ok(()),
        },
    }
}

/// 等待下行数据（Go `waitForDataInput`）。
async fn wait_for_data_input(inner: &ConnectionInner) -> Result<()> {
    wait_for_data(&inner.data_input, &inner.read_deadline).await
}

/// 等待发送窗口（Go `waitForDataOutput`）。
async fn wait_for_data_output(inner: &ConnectionInner) -> Result<()> {
    wait_for_data(&inner.data_output, &inner.write_deadline).await
}

/// KCP 等待错误 → `io::Error`（IoTimeout 必须映射 `TimedOut` kind，上游超时判定依赖）。
fn kcp_wait_io_error(e: KcpError) -> std::io::Error {
    match e {
        KcpError::IoTimeout => {
            std::io::Error::new(std::io::ErrorKind::TimedOut, KcpError::IoTimeout.to_string())
        },
        e => std::io::Error::other(e.to_string()),
    }
}

/// 缓存的等待 future（`wait_for_data_input`/`wait_for_data_output`）：唤醒或
/// 到点后丢弃重建，不捕获 poll 调用参数。
type CachedWait = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// KCP `Connection` → `xray_transport::connection::Connection` 异步适配器。
///
/// KCP `Connection` 的 read/write 是同步非阻塞（返回 0 表示暂无数据），
/// 通过 `Notify`（`data_input`/`data_output`）通知数据就绪。
/// 本适配器缓存 `wait_for_data_input`/`wait_for_data_output` future（Go
/// `waitForDataInput`/`waitForDataOutput` 等价：deadline 消费 + 16s 默认 + 自旋
/// 快速路径）+ 同步 read/write 实现异步 IO。
///
/// 缓存的等待 future 不捕获任何 poll 调用参数（buf 大小/数据副本）——对齐 Go
/// `waitForDataInput`/`waitForDataOutput`（connection.go）：唤醒后用当次 poll
/// 的 buf 重新同步读/写，否则换 buf 复用未完成 future 会写出旧参数
/// （put_slice 溢出 panic / 写出旧数据，bd Xray-core-rust-0mp）。
pub struct KcpConn {
    inner: Arc<Connection>,
    read_state: parking_lot::Mutex<Option<CachedWait>>,
    write_state: parking_lot::Mutex<Option<CachedWait>>,
    /// poll_read 持久 scratch（vision read_tmp 同型）：虚假唤醒重 poll 不再
    /// 逐次堆分配（原 `vec![0u8; remaining]` 每 poll 一次，P1 F7）。
    ///
    /// 存储走 `xray_buf` 分层池（bd 0ux3t C18）：`alloc(need)` 取层块、容量恒等
    /// tier ⇒ 连接销毁时 `release` 可回收（归零点 = [`Drop`]）。
    read_scratch: BytesMut,
}

impl KcpConn {
    /// 构造。
    #[must_use]
    pub fn new(inner: Arc<Connection>) -> Self {
        Self {
            inner,
            read_state: parking_lot::Mutex::new(None),
            write_state: parking_lot::Mutex::new(None),
            read_scratch: BytesMut::new(),
        }
    }

    /// 内部引用。
    #[must_use]
    pub fn inner(&self) -> &Arc<Connection> {
        &self.inner
    }
}

impl Drop for KcpConn {
    fn drop(&mut self) {
        // 归零点：连接销毁时 scratch 回分层池（容量恒等 tier 才回收，见 alloc::release）
        xray_buf::alloc::release(std::mem::take(&mut self.read_scratch));
    }
}

impl std::fmt::Debug for KcpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KcpConn").finish_non_exhaustive()
    }
}

impl tokio::io::AsyncRead for KcpConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }

        // 对齐 Go Connection.Read（connection.go:316）：循环「用当前 buf 同步读 →
        // 无数据等通知」。缓存 future 只等 data_input（Go waitForDataInput 不携带
        // 调用参数），唤醒后用本次 poll 的 buf 重读。
        let this = self.get_mut();
        let need = buf.remaining();
        if this.read_scratch.capacity() < need {
            // 换层块（旧块可能因 caller 缩小 buf 而闲置；换掉才不让小块占着大请求）
            xray_buf::alloc::release(std::mem::take(&mut this.read_scratch));
            this.read_scratch = xray_buf::alloc::alloc(need);
        }
        this.read_scratch.resize(need, 0);
        loop {
            match this.inner.read(&mut this.read_scratch[..need]) {
                Ok(0) => {},
                Ok(n) => {
                    buf.put_slice(&this.read_scratch[..n]);
                    return std::task::Poll::Ready(Ok(()));
                },
                Err(e) => return std::task::Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            }

            let mut state = this.read_state.lock();
            if state.is_none() {
                let inner = Arc::clone(&this.inner.inner);
                *state = Some(Box::pin(async move { wait_for_data_input(&inner).await }));
            }
            let outcome = match state.as_mut().expect("state set above when None").as_mut().poll(cx)
            {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(outcome) => outcome,
            };
            // 唤醒（数据到达，或 rd=None 16s 到点 Go 返回 nil 继续）：消费掉缓存的
            // future（防重 poll 已完成 future），重读
            *state = None;
            outcome.map_err(kcp_wait_io_error)?;
        }
    }
}

impl tokio::io::AsyncWrite for KcpConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // 对齐 Go Connection.Write（connection.go:370 + waitForDataOutput）：
        // 循环「用当前 buf 同步写 → 窗口满等通知」。缓存 future 只等
        // data_output、不持有 buf 副本，唤醒后用本次 poll 的 buf 重写。
        loop {
            match self.inner.write(buf) {
                Ok(0) => {},
                Ok(n) => return std::task::Poll::Ready(Ok(n)),
                Err(e) => return std::task::Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            }

            let mut state = self.write_state.lock();
            if state.is_none() {
                let inner = Arc::clone(&self.inner.inner);
                *state = Some(Box::pin(async move { wait_for_data_output(&inner).await }));
            }
            let outcome = match state.as_mut().expect("state set above when None").as_mut().poll(cx)
            {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(outcome) => outcome,
            };
            // 唤醒（窗口可用，或 wd=None 16s 到点继续）：消费掉缓存的 future，重写
            *state = None;
            outcome.map_err(kcp_wait_io_error)?;
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.flush();
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // ponytail: bridge 半关闭时关闭底层 UDP socket——close() 仅置 ReadyToClose，
        // client 端无 listener 触发 Terminated，fetch_input 阻塞 recv 永不返回
        // （Runtime::drop 等 spawn_blocking 测试挂死根因）。Go dialer 由 listener
        // Terminate 兜底；Rust dialer 必经此处。
        self.inner.terminate();
        std::task::Poll::Ready(Ok(()))
    }
}

impl xray_transport::connection::Connection for KcpConn {
    fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(self.inner.remote_addr())
    }

    fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(self.inner.local_addr())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use parking_lot::Mutex as PMutex;

    use super::*;
    use crate::{
        config::default_config,
        segment::{AckSegment, DataSegment, Segment},
    };

    /// 收集所有写入的 segment（测试用 SegmentWriter）。
    struct CollectWriter {
        segments: PMutex<Vec<SegmentKind>>,
    }

    impl CollectWriter {
        fn new() -> Arc<Self> {
            Arc::new(Self { segments: PMutex::new(Vec::new()) })
        }

        fn take(&self) -> Vec<SegmentKind> {
            self.segments.lock().drain(..).collect()
        }

        fn count(&self) -> usize {
            self.segments.lock().len()
        }
    }

    impl SegmentWriter for CollectWriter {
        fn write_segment(&self, seg: &dyn Segment) -> std::io::Result<()> {
            let size = seg.byte_size();
            let mut buf = vec![0u8; size];
            seg.serialize(&mut buf);
            // 写出的段必须能被解析器收回：Go 对端会拒收收不回的帧（如 14 字节零长 Data 头）。
            let (kind, _) = crate::segment::read_segment(&buf)
                .unwrap_or_else(|| panic!("written segment must parse back: {} bytes", buf.len()));
            self.segments.lock().push(kind);
            Ok(())
        }
    }

    fn make_connection(conv: u16) -> (Connection, Arc<CollectWriter>) {
        let writer = CollectWriter::new();
        let config = Arc::new(default_config());
        let conn = Connection::new_without_updater(
            ConnMetadata::new(conv),
            writer.clone(),
            Arc::new(NoopCloser),
            config,
        );
        (conn, writer)
    }

    fn make_data(conv: u16, number: u32, payload: &[u8]) -> DataSegment {
        let mut seg = DataSegment::new();
        seg.conv = conv;
        seg.number = number;
        seg.timestamp = 100;
        seg.data().write_from(payload);
        seg
    }

    fn make_ack(conv: u16, number: u32) -> AckSegment {
        let mut seg = AckSegment::new(128);
        seg.conv = conv;
        seg.receiving_next = 0;
        seg.receiving_window = 32;
        seg.timestamp = 100;
        seg.put_number(number);
        seg
    }

    fn make_cmd(conv: u16, cmd: Command) -> crate::segment::CmdOnlySegment {
        let mut seg = crate::segment::CmdOnlySegment::new();
        seg.conv = conv;
        seg.cmd = cmd;
        seg
    }

    #[test]
    fn new_connection_starts_active() {
        let (conn, _) = make_connection(42);
        assert_eq!(conn.state(), State::Active);
        assert_eq!(conn.conv(), 42);
    }

    #[test]
    fn set_state_transitions_and_side_effects() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::ReadyToClose);
        assert_eq!(conn.state(), State::ReadyToClose);
        conn.set_state(State::PeerClosed);
        assert_eq!(conn.state(), State::PeerClosed);
    }

    #[test]
    fn close_from_active_to_ready_to_close() {
        let (conn, _) = make_connection(1);
        assert!(conn.close().is_ok());
        assert_eq!(conn.state(), State::ReadyToClose);
    }

    #[test]
    fn close_from_ready_to_close_returns_error() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::ReadyToClose);
        assert!(matches!(conn.close(), Err(KcpError::ClosedConnection)));
    }

    #[test]
    fn close_from_peer_closed_to_terminating() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::PeerClosed);
        assert!(conn.close().is_ok());
        assert_eq!(conn.state(), State::Terminating);
    }

    #[test]
    fn close_from_peer_terminating_to_terminated() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::PeerTerminating);
        assert!(conn.close().is_ok());
        assert_eq!(conn.state(), State::Terminated);
    }

    #[test]
    fn input_data_segment_notifies_data_input() {
        let (conn, _) = make_connection(1);
        let seg = make_data(1, 0, b"hello");
        conn.input(vec![SegmentKind::Data(seg)]);
        assert!(conn.read(&mut [0u8; 32]).unwrap() > 0);
    }

    #[test]
    fn input_ignores_wrong_conv() {
        let (conn, _) = make_connection(1);
        let seg = make_data(99, 0, b"hello");
        conn.input(vec![SegmentKind::Data(seg)]);
        let mut buf = [0u8; 32];
        assert_eq!(conn.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn input_ack_segment_processes_sending() {
        let (conn, _) = make_connection(1);
        conn.write(b"test").unwrap();
        let ack = make_ack(1, 0);
        conn.input(vec![SegmentKind::Ack(ack)]);
    }

    #[test]
    fn input_cmd_terminate_transitions_state() {
        let (conn, _) = make_connection(1);
        let cmd = make_cmd(1, Command::Terminate);
        conn.input(vec![SegmentKind::Cmd(cmd)]);
        assert_eq!(conn.state(), State::PeerTerminating);
    }

    #[test]
    fn input_cmd_with_close_option_triggers_on_peer_closed() {
        let (conn, _) = make_connection(1);
        let mut cmd = make_cmd(1, Command::Ping);
        cmd.option = SEGMENT_OPTION_CLOSE;
        conn.input(vec![SegmentKind::Cmd(cmd)]);
        assert_eq!(conn.state(), State::PeerClosed);
    }

    /// GH #588 对拍：未知 cmd 按 Go `Input` 的 CmdOnly 分支处理——不改状态，
    /// 但更新窗口（receiving_next 清发送窗）与 ACK 队列（sending_next 清待确认）。
    #[test]
    fn input_unknown_cmd_updates_window_and_acks_like_go() {
        let (conn, _) = make_connection(1);
        let data = make_data(1, 0, b"x");
        conn.input(vec![SegmentKind::Data(data)]);
        assert!(conn.inner.receiving_worker.update_necessary(), "收到数据后应有待发 ACK");

        conn.write(b"hello").unwrap();
        assert!(!conn.inner.sending_worker.is_empty(), "写入后发送窗有待确认段");

        let mut cmd = make_cmd(1, Command::Unknown(99));
        cmd.sending_next = 1;
        cmd.receiving_next = 1;
        cmd.peer_rto = 555;
        conn.input(vec![SegmentKind::Cmd(cmd)]);

        assert_eq!(conn.state(), State::Active, "未知 cmd 不得触发 Terminate 状态迁移");
        assert!(
            !conn.inner.receiving_worker.update_necessary(),
            "sending_next 必须清空已确认的 ACK 队列"
        );
        assert!(conn.inner.sending_worker.is_empty(), "receiving_next 必须推进并释放发送窗");
        assert_eq!(conn.inner.sending_worker.first_unacknowledged(), 1);
    }

    #[test]
    fn ping_writes_cmd_only_segment() {
        let (conn, writer) = make_connection(7);
        conn.ping(1000, Command::Ping);
        assert_eq!(writer.count(), 1);
        let segs = writer.take();
        match &segs[0] {
            SegmentKind::Cmd(c) => {
                assert_eq!(c.conv, 7);
                assert_eq!(c.cmd, Command::Ping);
            },
            other => panic!("expected Cmd, got {other:?}"),
        }
    }

    #[test]
    fn ping_with_terminate_command() {
        let (conn, writer) = make_connection(1);
        conn.ping(1000, Command::Terminate);
        let segs = writer.take();
        match &segs[0] {
            SegmentKind::Cmd(c) => assert_eq!(c.cmd, Command::Terminate),
            other => panic!("expected Cmd, got {other:?}"),
        }
    }

    #[test]
    fn write_returns_error_when_not_active() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::ReadyToClose);
        assert!(matches!(conn.write(b"x"), Err(KcpError::ClosedConnection)));
    }

    #[test]
    fn read_returns_error_when_terminating() {
        let (conn, _) = make_connection(1);
        conn.set_state(State::Terminating);
        assert!(matches!(conn.read(&mut [0u8; 10]), Err(KcpError::ClosedConnection)));
    }

    #[test]
    fn write_then_input_ack_round_trip() {
        let (conn, _) = make_connection(1);
        let n = conn.write(b"hello world").unwrap();
        assert_eq!(n, 11);
        let ack = make_ack(1, 0);
        conn.input(vec![SegmentKind::Ack(ack)]);
    }

    #[test]
    fn flush_active_sends_nothing_when_no_data() {
        let (conn, writer) = make_connection(1);
        conn.flush();
        assert_eq!(writer.count(), 0);
    }

    /// 大 mtu（> 默认 8KB 块）+ 跨段载荷：写入必须完整入段，不得静默少写（qgdgh）。
    /// `mtu` 无上界（Go 也只校验下界 21），旧实现用 8KB 默认块 + 丢弃 `write_from`
    /// 返回值却按 `end` 记账 ⇒ 段载荷被截断、回报值却仍是全长。
    #[test]
    fn write_large_mtu_keeps_every_segment_payload_whole() {
        let writer = CollectWriter::new();
        let mut config = default_config();
        config.mtu = 9000;
        let conn = Connection::new_without_updater(
            ConnMetadata::new(9),
            writer.clone(),
            Arc::new(NoopCloser),
            Arc::new(config),
        );
        let mss = 9000 - DATA_SEGMENT_OVERHEAD;
        let payload: Vec<u8> = (0..mss * 2 + 100).map(|i| (i % 251) as u8).collect();

        assert_eq!(conn.write(&payload).unwrap(), payload.len(), "回报写入量 = 全长");
        writer.take();
        conn.flush();

        let mut got = Vec::new();
        for seg in writer.take() {
            if let SegmentKind::Data(d) = seg {
                let b = d.payload.as_ref().expect("data segment carries payload");
                assert!(b.len() <= mss, "段载荷 {} 超过 mss {mss}", b.len());
                got.extend_from_slice(b.bytes());
            }
        }
        assert_eq!(got, payload, "跨段载荷必须逐字节完整入段");
    }

    #[test]
    fn flush_after_write_sends_data_segment() {
        let (conn, writer) = make_connection(1);
        conn.write(b"hello").unwrap();
        writer.take();
        conn.flush();
        let segs = writer.take();
        assert!(
            segs.iter().any(|s| matches!(s, SegmentKind::Data(_))),
            "should send at least one DataSegment"
        );
    }

    #[test]
    fn flush_terminating_sends_terminate_cmd() {
        let (conn, writer) = make_connection(1);
        conn.set_state(State::Terminating);
        writer.take();
        conn.flush();
        let segs = writer.take();
        assert!(
            segs.iter().any(|s| match s {
                SegmentKind::Cmd(c) => c.cmd == Command::Terminate,
                _ => false,
            }),
            "Terminating flush should send Terminate cmd"
        );
    }

    #[test]
    fn flush_writes_ack_for_received_data() {
        let (conn, writer) = make_connection(1);
        let data = make_data(1, 0, b"x");
        conn.input(vec![SegmentKind::Data(data)]);
        writer.take();
        conn.flush();
        let segs = writer.take();
        assert!(
            segs.iter().any(|s| matches!(s, SegmentKind::Ack(_))),
            "flush should send AckSegment for received data"
        );
    }

    /// 会话状态快照：状态机 / 接收序号 / 接收窗口 / 待 ACK 队列非空 / 重传窗口首序号与
    /// 是否为空。
    fn snapshot(conn: &Connection) -> (State, u32, bool, bool, u32, bool) {
        let receiving = &conn.inner.receiving_worker;
        let sending = &conn.inner.sending_worker;
        (
            conn.state(),
            receiving.next_number(),
            receiving.is_data_available(),
            receiving.update_necessary(),
            sending.first_unacknowledged(),
            sending.is_empty(),
        )
    }

    /// 被拒帧不得推进接收序号、待 ACK 队列或重传状态：经真实收包入口 `fetch_input`
    /// 喂入后，状态快照与拒绝前逐项相等，随后 flush 上线的 ACK / 数据段也只含合法
    /// 历史（GH #588）。帧内字段取「若被误收就会改状态」的值。
    #[test]
    fn rejected_datagrams_leave_receive_and_retransmit_state_untouched() {
        struct OnePacket(Option<Vec<u8>>);
        impl crate::dialer::PacketInput for OnePacket {
            fn read_packet(&mut self) -> Option<Vec<u8>> {
                self.0.take()
            }
        }
        fn raw_frame(cmd: u8, fields: &[&[u8]]) -> Vec<u8> {
            let mut frame = Vec::with_capacity(20);
            frame.extend_from_slice(&42u16.to_be_bytes());
            frame.push(cmd);
            frame.push(0);
            for field in fields {
                frame.extend_from_slice(field);
            }
            frame
        }
        use crate::{
            dialer::fetch_input,
            io::{KCPPacketReader, PacketReader},
        };
        let num = u32::to_be_bytes;

        let (conn, writer) = make_connection(42);
        conn.write(b"p0").unwrap();
        conn.write(b"p1").unwrap();
        // 合法历史：收到 #0（待 ACK 队列 = [0]，数据在窗未读）。
        let history = make_data(42, 0, b"a");
        let mut packet = vec![0u8; history.byte_size()];
        history.serialize(&mut packet);
        fetch_input(&mut OnePacket(Some(packet)), &KCPPacketReader::new(), &conn);
        let before = snapshot(&conn);
        assert_eq!(before, (State::Active, 0, true, true, 0, false));

        let rejected: [(&str, Vec<u8>); 8] = [
            (
                "零长 Data 头：number=5、sending_next=MAX",
                raw_frame(1, &[&num(0), &num(5), &num(u32::MAX), &[0, 0]]),
            ),
            ("Data 声明 1 字节载荷却没带", raw_frame(1, &[&num(0), &num(5), &num(0), &[0, 1]])),
            (
                "Data 声明 5 字节只带 2 字节：number=0",
                raw_frame(1, &[&num(0), &num(0), &num(0), &[0, 5], &[0, 0]]),
            ),
            (
                "ACK 截断在 12 字节：receiving_window=MAX",
                raw_frame(0, &[&num(u32::MAX), &num(0), &num(0)]),
            ),
            (
                "ACK count=2 只带 1 个号：#0",
                raw_frame(0, &[&num(0), &num(0), &num(0), &[2], &num(0)]),
            ),
            (
                "Ping 截断在 11 字节：receiving_next=MAX",
                raw_frame(3, &[&num(0), &num(u32::MAX), &[0, 0, 0]]),
            ),
            ("Terminate 截断在 11 字节", raw_frame(2, &[&[0; 11]])),
            ("非法 command 99（body 11 字节）", raw_frame(99, &[&[0; 11]])),
        ];
        let reader = KCPPacketReader::new();
        for (name, datagram) in &rejected {
            assert!(reader.read(datagram).is_empty(), "{name}：解析器必须拒");
            fetch_input(&mut OnePacket(Some(datagram.clone())), &reader, &conn);
            assert_eq!(snapshot(&conn), before, "{name}");
        }

        // 终态取证：待 ACK 队列只剩合法历史的 #0；重传窗口仍是完整的 #0、#1。
        let acks = conn.inner.receiving_worker.flush(1_000, conn.state());
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].number_list, vec![0]);
        conn.inner.sending_worker.flush_with_writer(1_000, &*writer, conn.state());
        let on_wire: Vec<(u32, Vec<u8>)> = writer
            .take()
            .into_iter()
            .map(|seg| match seg {
                SegmentKind::Data(d) => {
                    (d.number, d.payload.as_ref().map_or(vec![], |b| b.bytes().to_vec()))
                },
                other => panic!("expected Data, got {other:?}"),
            })
            .collect();
        assert_eq!(on_wire, vec![(0, b"p0".to_vec()), (1, b"p1".to_vec())]);
        let mut buf = [0u8; 8];
        assert_eq!(conn.read(&mut buf).unwrap(), 1, "合法历史的数据仍可读出");
        assert_eq!(buf[0], b'a');
    }

    /// 空应用写是 no-op：不建段，flush 后线上也没有帧（Go `writeMultiBufferInternal`
    /// 读到 0 字节时 `ReadFrom` 返回 EOF 即 return，connection.go:405-410）。对齐 Go 的
    /// 15 字节阈值后，零载荷 Data 段上线即被对端拒收 ⇒ 发送窗口永远等不到 ACK。
    #[test]
    fn empty_write_creates_no_segment_like_go() {
        let (conn, writer) = make_connection(1);
        assert_eq!(conn.write(b"").unwrap(), 0);
        assert!(conn.inner.sending_worker.is_empty(), "空写不得进发送窗口");
        conn.flush();
        assert_eq!(writer.count(), 0, "空写 flush 后不得上线任何段");
    }

    #[test]
    fn terminate_releases_resources() {
        let closer_calls = Arc::new(AtomicUsize::new(0));
        struct CountingCloser(Arc<AtomicUsize>);
        impl ConnectionCloser for CountingCloser {
            fn close(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let closer = Arc::new(CountingCloser(closer_calls.clone()));
        let writer = CollectWriter::new();
        let config = Arc::new(default_config());
        let conn = Connection::new_without_updater(ConnMetadata::new(1), writer, closer, config);
        conn.terminate();
        assert_eq!(closer_calls.load(Ordering::SeqCst), 1);
        conn.terminate();
    }

    #[test]
    fn set_state_terminated_calls_terminate() {
        let closer_calls = Arc::new(AtomicUsize::new(0));
        struct CountingCloser(Arc<AtomicUsize>);
        impl ConnectionCloser for CountingCloser {
            fn close(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let closer = Arc::new(CountingCloser(closer_calls.clone()));
        let writer = CollectWriter::new();
        let config = Arc::new(default_config());
        let conn = Connection::new_without_updater(ConnMetadata::new(1), writer, closer, config);
        conn.set_state(State::Terminated);
        assert_eq!(conn.state(), State::Terminated);
        assert_eq!(closer_calls.load(Ordering::SeqCst), 1, "terminate should close closer");
    }

    // ===== cached future 参数捕获 bug（bd Xray-core-rust-0mp）=====

    fn noop_waker() -> std::task::Waker {
        fn clone(_: *const ()) -> std::task::RawWaker {
            std::task::RawWaker::new(std::ptr::null(), &VTABLE)
        }
        fn noop(_: *const ()) {}
        static VTABLE: std::task::RawWakerVTable =
            std::task::RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: vtable 函数均为 no-op
        unsafe { std::task::Waker::from_raw(std::task::RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    /// 回归保护（bd Xray-core-rust-0mp）：read_state 缓存的 future 必须**不捕获**
    /// 首次 poll 的 buf 大小/指针。旧实现捕获 buf → 唤醒后用旧 buf 写新数据 →
    /// 切到更小 buf 时 `put_slice` assert panic。
    ///
    /// 修复（对齐 Go `waitForDataInput`：等待不携带调用参数）：缓存 future 只等
    /// 通知，唤醒后用**当前** buf 重新同步读。
    ///
    /// macOS arm64 runner 偶发：旧测试用 noop_waker + 跨线程注入，唤醒时序在
    /// macOS arm64 调度粒度下偶发丢通知（20M 轮 spin 仍 Pending），表现
    /// 「should drain all injected bytes losslessly」失败。本测试用真实 runtime
    /// + spawn_blocking 同步注入，唤醒经真实 waker re-poll，零调度依赖。
    #[tokio::test(flavor = "current_thread")]
    async fn poll_read_pending_future_does_not_capture_first_buf_size() {
        use tokio::io::AsyncReadExt as _;

        const CONV: u16 = 7;
        const ROUNDS: usize = 3_000;
        const PAYLOAD: usize = 500;

        let (conn, _writer) = make_connection(CONV);
        let conn = Arc::new(conn);
        let kcp = Arc::new(tokio::sync::Mutex::new(KcpConn::new(conn.clone())));

        // 有界 in-flight 背压（bd Xray-core-rust-z0ni）：receiving 侧
        // process_segment 对窗口外（idx >= window_size）段静默丢弃，本测试
        // 对端不重传 → 丢一段 = 永久序号缺口 = 消费端 stall。故注入器与主测
        // 循环共享 consumed 计数（已消费整段数，PAYLOAD 字节/段；left_over
        // 滞留使其低估真实推进量，保守安全方向），注入 number=N 前自旋等
        // consumed >= N - BOUND，任意时刻在飞段数 ≤ BOUND ≤ window_size/2，
        // 永不超窗。无死锁：主测 Pending ⇔ 已注入段全部交付 ⇔ consumed 已
        // 满足下一注入阈值，注入器必然放行。注入器是 blocking 线程，等待用
        // yield_now 轮询（禁 tokio）。
        let bound = (conn.inner.receiving_worker.window_size() as usize / 2).min(8);
        let consumed = Arc::new(AtomicUsize::new(0));

        // 真实 runtime 注入：spawn_blocking 保证 OS 线程真起（macOS 冷启 ~10ms
        // 足以让主测先走若干 Pending 迭代），且 notify 经真实 waker re-poll。
        let conn_inj = conn.clone();
        let consumed_inj = consumed.clone();
        let injector = tokio::task::spawn_blocking(move || {
            let payload = vec![0xABu8; PAYLOAD];
            for number in 0..ROUNDS as u32 {
                let target = (number as usize).saturating_sub(bound);
                while consumed_inj.load(Ordering::Relaxed) < target {
                    std::thread::yield_now();
                }
                let seg = make_data(CONV, number, &payload);
                conn_inj.input(vec![SegmentKind::Data(seg)]);
            }
        });

        let total = ROUNDS * PAYLOAD;
        let mut received = 0usize;
        // buf 大小交替：1024 / 8 / 1024 / 8 / …，单次 8 字节必落入旧实现
        // put_slice 触发 panic 的容量边界（payload 500 > 8）。
        let mut big = [0u8; 1024];
        let mut small = [0u8; 8];
        let mut use_big = true;

        while received < total {
            let n = if use_big {
                let mut k = kcp.lock().await;
                k.read(&mut big).await.expect("read big")
            } else {
                let mut k = kcp.lock().await;
                k.read(&mut small).await.expect("read small")
            };
            assert!(n > 0, "read returned 0 (received={received}/{total})");
            assert!(received + n <= total, "read more than injected: {received} + {n} > {total}");
            received += n;
            consumed.store(received / PAYLOAD, Ordering::Relaxed);
            use_big = !use_big;
        }
        injector.await.expect("injector join");
        assert_eq!(received, total, "should drain all injected bytes losslessly");
    }

    /// write 侧回归保护：发送窗口满挂起 → ACK 开窗唤醒 → 用当次 poll 的 buf
    /// 写出（read 侧参数捕获 panic 由上方并发测试锁定根因，write 侧为同构
    /// 修复，本测试保护挂起/唤醒路径不回归）。
    #[test]
    fn poll_write_pends_on_full_window_and_resumes_with_current_buf() {
        use tokio::io::AsyncWrite as _;
        const CONV: u16 = 9;
        let (conn, _writer) = make_connection(CONV);
        let conn = Arc::new(conn);
        let mut kcp = Box::pin(KcpConn::new(conn.clone()));
        let waker = noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        // 填满发送窗口（每轮 1 段，直到 push 失败返回 0）
        let filler = vec![0x11u8; 64];
        while conn.write(&filler).unwrap() > 0 {}

        // 窗口满：写挂起
        let a = vec![0xAAu8; 64];
        assert!(kcp.as_mut().poll_write(&mut cx, &a).is_pending());

        // ACK 释放窗口（input 的 Ack 分支会 notify_one 唤醒写端）
        conn.input(vec![SegmentKind::Ack(make_ack(CONV, 0))]);

        // 唤醒后：换 buf 写出当前 buf 的数据（旧实现写出的是挂起时捕获的 a 副本）
        let b = vec![0xBBu8; 64];
        match kcp.as_mut().poll_write(&mut cx, &b) {
            std::task::Poll::Ready(Ok(n)) => assert!(n > 0),
            other => panic!("expected ready after window reopened, got {other:?}"),
        }
        assert!(!conn.inner.sending_worker.is_empty());
    }

    /// 票 eapf：close/terminate 的唤醒必须留 permit（notify_one）。
    /// notify_waiters 不存 permit——无 waiter 时唤醒直接丢失，之后才挂起的
    /// 读/写等不到 EOF 通知，只能等 updater 定时 transition（数秒延迟）。
    #[tokio::test]
    async fn close_wakeup_leaves_permit_for_late_waiter() {
        let (conn, _) = make_connection(1);
        conn.close().unwrap();
        // 修复前：notify_waiters 在无 waiter 时执行 → permit 不存在 → 永久挂起
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            conn.inner.data_input.notified(),
        )
        .await
        .expect("close must leave a wakeup permit on data_input (notify_one)");
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            conn.inner.data_output.notified(),
        )
        .await
        .expect("close must leave a wakeup permit on data_output");
    }

    // ===== G7（票 cjwc G7 = br7l）：deadline 消费语义（Go waitForDataInput/Output）=====

    /// 用 tokio 时钟构造 std deadline：pause 下 std::Instant 不随 advance 走，
    /// tokio 即时值 into_std 保证比较全程在同一时钟域（零偏移、确定性）。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：deadline 构造锚点（tokio 虚拟钟域 → std deadline 换算）"
    )]
    fn deadline_after(secs: u64) -> std::time::Instant {
        tokio::time::Instant::now()
            .checked_add(Duration::from_secs(secs))
            .expect("in range")
            .into_std()
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "测试：deadline 构造锚点（tokio 虚拟钟域 → std deadline 换算）"
    )]
    fn deadline_before(secs: u64) -> std::time::Instant {
        tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(secs))
            .expect("in range")
            .into_std()
    }

    /// G7-a：无数据 + rd=None → 推进 16s 到点返回 **Ok**（Go 返回 nil 继续等，
    /// 不是错误；修复前：deadline 字段/setter 存在但读路径从不消费 → 永久挂起）。
    #[tokio::test(start_paused = true)]
    async fn g7a_no_deadline_16s_expiry_returns_ok_not_error() {
        let (conn, _) = make_connection(1);
        let inner = Arc::clone(&conn.inner);
        #[allow(clippy::disallowed_methods, reason = "测试：deadline 等待任务")]
        let waiter = tokio::spawn(async move { wait_for_data_input(&inner).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(!waiter.is_finished(), "must still be waiting at 15s");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(waiter.await.unwrap().is_ok(), "16s expiry with no rd returns Ok (Go nil)");
    }

    /// G7-b：rd = now+3s → 推进过 3s 后返回 `IoTimeout`（Go `rd.Before(now)` →
    /// ErrIOTimeout）。
    #[tokio::test(start_paused = true)]
    async fn g7b_read_deadline_expiry_returns_io_timeout() {
        let (conn, _) = make_connection(1);
        conn.set_read_deadline(Some(deadline_after(3))).unwrap();
        let inner = Arc::clone(&conn.inner);
        #[allow(clippy::disallowed_methods, reason = "测试：deadline 等待任务")]
        let waiter = tokio::spawn(async move { wait_for_data_input(&inner).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!waiter.is_finished(), "must still be waiting at 2s (deadline 3s)");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(waiter.await.unwrap(), Err(KcpError::IoTimeout)));
    }

    /// G7-c：rd 已过期 → 立即返回 `IoTimeout`，不推进时钟不阻塞。
    #[tokio::test(start_paused = true)]
    // assert_eq! 是宏调用，属性挂宏语句位被忽略（unused attribute），allow 上移 fn 位。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：过期 deadline 判定锚点（tokio 虚拟钟域，pause 确定性）"
    )]
    async fn g7c_expired_deadline_returns_immediately_without_waiting() {
        let (conn, _) = make_connection(1);
        conn.set_read_deadline(Some(deadline_before(60))).unwrap();
        let inner = Arc::clone(&conn.inner);
        let before = tokio::time::Instant::now();
        let r = wait_for_data_input(&inner).await;
        assert!(matches!(r, Err(KcpError::IoTimeout)));
        assert_eq!(tokio::time::Instant::now(), before, "expired rd must not wait");
    }

    /// G7-d：数据到达时即使 rd 未过期也立即返回数据（正常路径不被 deadline 吞掉）。
    #[tokio::test(start_paused = true)]
    async fn g7d_data_arrival_wins_over_future_deadline() {
        let (conn, _) = make_connection(1);
        let conn = Arc::new(conn);
        conn.set_read_deadline(Some(deadline_after(60))).unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：数据注入生产者任务")]
        let producer = tokio::spawn({
            let conn = Arc::clone(&conn);
            async move {
                tokio::task::yield_now().await;
                conn.input(vec![SegmentKind::Data(make_data(1, 0, b"hello"))]);
            }
        });
        let inner = Arc::clone(&conn.inner);
        wait_for_data_input(&inner).await.expect("data arrival must return Ok, not timeout");
        let mut buf = [0u8; 16];
        let n = conn.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        producer.await.unwrap();
    }

    /// G7 补充：set_read_deadline(None) 后必须恢复 16s 默认（不能沿用旧值，
    /// 也不能变成永久等待）。
    #[tokio::test(start_paused = true)]
    async fn g7_clearing_deadline_restores_16s_default_wait() {
        let (conn, _) = make_connection(1);
        conn.set_read_deadline(Some(deadline_before(60))).unwrap();
        conn.set_read_deadline(None).unwrap();
        let inner = Arc::clone(&conn.inner);
        #[allow(clippy::disallowed_methods, reason = "测试：deadline 等待任务")]
        let waiter = tokio::spawn(async move { wait_for_data_input(&inner).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(!waiter.is_finished(), "cleared deadline must not expire at old past instant");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(waiter.await.unwrap().is_ok(), "cleared rd waits the 16s default, then Ok");
    }

    /// G7 写侧同构：wd 已过期 → 立即 `IoTimeout`（Go waitForDataOutput 对称）。
    #[tokio::test(start_paused = true)]
    // assert_eq! 是宏调用，属性挂宏语句位被忽略（unused attribute），allow 上移 fn 位。
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：过期 write deadline 判定锚点（tokio 虚拟钟域，pause 确定性）"
    )]
    async fn g7_write_deadline_expiry_returns_io_timeout_immediately() {
        let (conn, _) = make_connection(1);
        conn.set_write_deadline(Some(deadline_before(60))).unwrap();
        let inner = Arc::clone(&conn.inner);
        let before = tokio::time::Instant::now();
        assert!(matches!(wait_for_data_output(&inner).await, Err(KcpError::IoTimeout)));
        assert_eq!(tokio::time::Instant::now(), before, "expired wd must not wait");
    }

    /// G7 接线：AsyncRead 路径把 deadline 到期映射为 `io::ErrorKind::TimedOut`
    /// + Go `ErrIOTimeout` 文案（上游超时判定依赖 kind）。
    #[tokio::test(start_paused = true)]
    async fn g7_poll_read_maps_deadline_expiry_to_timedout_io_error() {
        use tokio::io::AsyncReadExt as _;
        let (conn, _) = make_connection(1);
        let mut kcp = KcpConn::new(Arc::new(conn));
        kcp.inner().set_read_deadline(Some(deadline_after(2))).unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：读路径任务")]
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            kcp.read(&mut buf).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        let err = reader.await.unwrap().expect_err("deadline expiry must error the read");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "Read/Write timeout");
    }

    /// 票 eapf 验收：并发 close 竞态下挂起读必须及时醒来返回 ClosedConnection，
    /// 而非等 flush_inner 定时 transition。
    #[tokio::test]
    async fn close_wakes_pending_reader_promptly() {
        let (conn, _) = make_connection(1);
        let conn = Arc::new(conn);
        let mut kcp = KcpConn::new(conn.clone());
        #[allow(clippy::disallowed_methods, reason = "测试：读路径任务")]
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let mut buf = [0u8; 16];
            kcp.read(&mut buf).await
        });
        // 先让 reader 挂起（waiter 注册完毕），close 再到
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        conn.close().unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_millis(300), reader).await.expect(
            "pending reader must wake promptly after close, not hang until next transition",
        );
        assert!(res.expect("join").is_err(), "read must fail with closed connection after close");
    }
}
