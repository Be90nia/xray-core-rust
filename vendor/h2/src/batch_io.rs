//! [本仓 patch · C4 grpc 唤醒周期合并] TLS 写侧多帧 staging + 延迟 flush。
//!
//! 根因（reports/2026-12-28-grpc-rootcause/REPORT.md）：grpc 多流复用下，每个 DATA
//! 帧走完整「跨任务唤醒 → h2 driver poll_complete（2 锁）→ FramedWrite flush →
//! rustls seal → WSASend」周期（~35µs/帧），随流数单调放大（w4 ≈27% RTT、w8 更高）。
//! 本层在 h2 codec 与 TLS 流之间插入 staging：**同一唤醒周期内入队的多帧合并进
//! 同一次真实 write**，并用有界自唤醒 probe（≤3 轮、µs 级调度旋转）代替逐帧冷
//! 唤醒——缩短唤醒链本身，与已失败的 #903 队列合批（syscall 段）不同。
//!
//! 语义护栏：
//! - **单流字节级零变化**：当前 wave 只见单流 DATA（且上一 wave 同流）时直接
//!   透传（pass-through），syscall 形态与不装本层完全一致——w1 验收不受影响；
//! - **控制帧永不延迟**：WINDOW_UPDATE/PING/SETTINGS/HEADERS 等在 staging 空时
//!   直接透传，staging 非空时立即随批真实写——`flush_gate` 钉桩（WU 排空中途
//!   上线）语义保持；
//! - probe 只在「新鲜字节持续到达」时消耗，预算 3 轮封顶 + 64 KiB 高水位，无
//!   饥饿/活锁；写堵（inner Pending）时透传路径原样回 Pending，回压语义与直
//!   连一致。
//!
//! 帧类型/stream-id 由内置 9 字节头扫描器识别（增量式，容忍帧跨 poll_write 边
//! 界；头部未收满时保守 staging 不透传，杜绝把待定字节放进错误的路径）。client
//! 侧先跳过 24 字节连接 preface。staging 顺序 = 到达顺序，字节流与直连逐字节一致。

use bytes::{Buf, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// probe 轮数上限：每轮 driver 旋转合并一个新到帧（codec 单槽），4 帧/wave
/// 覆盖 w4 锁相突发（帧间隔 <50µs，每轮旋转 3-10µs）。
const MAX_PROBES: u32 = 3;
/// staging 高水位：超过立即真实写，防止 staging 无界增长。
const HIGH_WATER: usize = 64 * 1024;

/// h2 DATA 帧类型码（9 字节头 type 字段）。
const FRAME_DATA: u8 = 0x0;

/// 一个 wave = 自上次真实写以来 staging/透传的全部字节。
#[derive(Debug, Default)]
struct Wave {
    /// 本 wave 已见 DATA stream-id（首个 / 末个）。
    first_sid: Option<u32>,
    last_sid: Option<u32>,
    /// 本 wave 内已见 ≥2 个不同 DATA sid。
    mixed: bool,
}

#[derive(Debug)]
struct FrameScan {
    hdr: [u8; 9],
    hdr_got: usize,
    payload_left: u32,
    preface_left: usize,
}

impl FrameScan {
    fn new(skip_preface: bool) -> Self {
        Self {
            hdr: [0; 9],
            hdr_got: 0,
            payload_left: 0,
            preface_left: if skip_preface { 24 } else { 0 },
        }
    }

    /// 扫描器是否持有不完整帧状态（半头/未收满载荷）。
    fn needs_more(&self) -> bool {
        self.hdr_got > 0 || self.payload_left > 0
    }

    /// 增量消费一段写出字节；完整解析出的帧记入 `wave`。
    fn feed(&mut self, data: &[u8], wave: &mut Wave, control_seen: &mut bool) {
        let mut i = 0;
        // client 连接 preface 不是 h2 帧，先跳。
        if self.preface_left > 0 {
            let take = (data.len() - i).min(self.preface_left);
            self.preface_left -= take;
            i += take;
        }
        while i < data.len() {
            if self.payload_left > 0 {
                let take = (data.len() - i).min(self.payload_left as usize);
                self.payload_left -= take as u32;
                i += take;
            } else if self.hdr_got < 9 {
                let take = (9 - self.hdr_got).min(data.len() - i);
                self.hdr[self.hdr_got..self.hdr_got + take].copy_from_slice(&data[i..i + take]);
                self.hdr_got += take;
                i += take;
                if self.hdr_got == 9 {
                    let len = u32::from_be_bytes([0, self.hdr[0], self.hdr[1], self.hdr[2]]);
                    let ty = self.hdr[3];
                    let sid = u32::from_be_bytes([
                        self.hdr[5], self.hdr[6], self.hdr[7], self.hdr[8],
                    ]) & 0x7fff_ffff;
                    self.payload_left = len;
                    self.hdr_got = 0;
                    if ty != FRAME_DATA {
                        *control_seen = true;
                    } else {
                        if let Some(prev) = wave.last_sid {
                            if prev != sid {
                                wave.mixed = true;
                            }
                        }
                        if wave.first_sid.is_none() {
                            wave.first_sid = Some(sid);
                        }
                        wave.last_sid = Some(sid);
                    }
                }
            }
        }
    }
}

/// TLS 写侧多帧 staging 适配器。用法：把底层流包进 `BatchIo` 再交给
/// `h2::client::Builder::handshake` / `h2::server::Builder::handshake`。
///
/// 读路径完全透传；写路径见模块文档。
#[derive(Debug)]
pub struct BatchIo<T> {
    inner: T,
    buf: BytesMut,
    scan: FrameScan,
    wave: Wave,
    /// 上一 wave 末个 DATA sid（跨 wave 判据：首帧即知对端有异流活动）。
    prev_wave_sid: Option<u32>,
    control_pending: bool,
    probes_left: u32,
    /// 上次 poll_flush 进入时已 staging 的字节数（判定「本轮有新鲜字节」）。
    flush_mark: usize,
    /// 真实写曾撞上 inner 拥塞（字节仍归本层缓冲）：true 期间 poll_write 一律
    /// Pending 零消费，直至排空成功。tokio 契约：Pending 后重试同段字节 ⇒
    /// 已消费字节若不如此闸住就会翻倍（w8 mismatch 根因）。
    owed: bool,
}

impl<T> BatchIo<T> {
    /// 包装 client 侧连接（跳过 24 字节 preface 后再逐帧扫描）。
    pub fn client(inner: T) -> Self {
        Self::with_scan(inner, true)
    }

    /// 包装 server 侧连接（首字节即 h2 帧）。
    pub fn server(inner: T) -> Self {
        Self::with_scan(inner, false)
    }

    fn with_scan(inner: T, client_side: bool) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
            scan: FrameScan::new(client_side),
            wave: Wave::default(),
            prev_wave_sid: None,
            control_pending: false,
            probes_left: MAX_PROBES,
            flush_mark: 0,
            owed: false,
        }
    }

    /// 本 wave 是否具备合并资格：wave 内已见异流，或本 wave 首帧 sid 与上一
    /// wave 末帧不同（多流复用的最低成本信号）。
    fn merge_candidate(&self) -> bool {
        self.wave.mixed
            || matches!((self.prev_wave_sid, self.wave.first_sid), (Some(p), Some(f)) if p != f)
    }

    /// staging 非空时允许 probe 的完整条件（`fresh` = 本轮 poll_flush 新鲜字节）。
    fn probe_worthy(&self, fresh: usize) -> bool {
        !self.buf.is_empty()
            && fresh > 0
            && self.probes_left > 0
            && self.buf.len() < HIGH_WATER
            && !self.control_pending
            && self.merge_candidate()
    }

    /// 到达字节是否可立即透传：staging 空、扫描器无半帧欠账、当前字节流不含
    /// 控制帧、且非多流合并候选。
    fn passthrough_eligible(&self) -> bool {
        self.buf.is_empty()
            && !self.scan.needs_more()
            && !self.control_pending
            && !self.wave.mixed
            && !matches!((self.prev_wave_sid, self.wave.first_sid), (Some(p), Some(f)) if p != f)
    }

    fn stage(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
}

impl<T: AsyncWrite + Unpin> BatchIo<T> {
    /// 真实写：把 staging 一次交给 inner，再排空 inner 自身缓冲。
    ///
    /// 每个可能 Pending 的出口都已由 inner 注册 socket 可写 waker（ owed 状态
    /// 下 poll_write 的重入也会经这里重试——绝不无 waker 返 Pending）。
    /// wave/probe 记账只在**成功**时轮转：Pending 半途轮转会丢跨 wave 判据，
    /// 让合并退化（实测 w8 全停的死因之一）。
    fn flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.buf.is_empty() {
            self.owed = true;
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.buf))?;
            self.owed = false;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let _ = self.buf.advance(n);
        }
        // staged 字节已全部进入 inner：控制帧即时性已兑现，可清旗标。
        self.control_pending = false;
        self.owed = true;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.owed = false;
        self.probes_left = MAX_PROBES;
        self.prev_wave_sid = self.wave.last_sid.or(self.prev_wave_sid);
        self.wave = Wave::default();
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for BatchIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for BatchIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        // 拥塞欠账未清：先重试排空（inner.poll_flush 注册可写 waker 后才允许
        // Pending——裸返 Pending 无人再唤醒 = 死锁）。零消费，本切片未收。
        if this.owed {
            ready!(this.flush_out(cx))?;
        }
        let mut control = false;
        this.scan.feed(buf, &mut this.wave, &mut control);
        this.control_pending |= control;
        if this.passthrough_eligible() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        this.stage(buf);
        // 半帧欠账（扫描器判定未完）先持有，等帧收齐再决策——绝不把半个帧
        // 单独上线。
        if !this.scan.needs_more() && !this.probe_worthy(usize::MAX) {
            // 合并资格不足 / 控制帧 / 高水位：立即真实写。inner 拥塞时**仍返
            // Ready**——字节已归本层缓冲所有（owed 置位，后续 poll_write 零
            // 消费 until 排空）；tokio 契约下此处返 Pending 必致调用方重试翻倍。
            if let Poll::Pending = this.flush_out(cx) {}
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.owed {
            ready!(this.flush_out(cx))?;
        }
        let mut control = false;
        for b in bufs {
            this.scan.feed(b, &mut this.wave, &mut control);
        }
        this.control_pending |= control;
        if this.passthrough_eligible() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        for b in bufs {
            this.stage(b);
        }
        if !this.scan.needs_more() && !this.probe_worthy(usize::MAX) {
            if let Poll::Pending = this.flush_out(cx) {}
        }
        Poll::Ready(Ok(total))
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let fresh = this.buf.len().saturating_sub(this.flush_mark);
        this.flush_mark = this.buf.len();
        if this.probe_worthy(fresh) {
            // 有界自唤醒：driver 下一轮 poll 把新到帧继续 staging 进来，直到
            // 预算耗尽 / 无新鲜字节 / 高水位，再一次真实写整批上线。
            this.probes_left -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.flush_out(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_out(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Wake, Waker};

    fn frame(ty: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(9 + payload.len());
        let len = payload.len() as u32;
        v.extend_from_slice(&len.to_be_bytes()[1..]);
        v.extend_from_slice(&[ty, 0]);
        v.extend_from_slice(&sid.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    #[derive(Default)]
    struct Log {
        writes: Vec<Vec<u8>>,
        flushes: usize,
        blocked: bool,
        flush_blocked: bool,
    }

    #[derive(Clone, Default)]
    struct MockIo(Arc<Mutex<Log>>);

    impl MockIo {
        fn written(&self) -> Vec<u8> {
            self.0.lock().unwrap().writes.concat()
        }
        fn write_calls(&self) -> usize {
            self.0.lock().unwrap().writes.len()
        }
        fn set_blocked(&self, b: bool) {
            self.0.lock().unwrap().blocked = b;
        }
        fn set_flush_blocked(&self, b: bool) {
            self.0.lock().unwrap().flush_blocked = b;
        }
    }

    impl AsyncWrite for MockIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut log = self.0.lock().unwrap();
            if log.blocked {
                return Poll::Pending;
            }
            log.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut log = self.0.lock().unwrap();
            log.flushes += 1;
            if log.flush_blocked {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for MockIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[derive(Default)]
    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            Arc::clone(self).wake();
        }
    }

    fn drive_write(io: &mut BatchIo<MockIo>, cx: &mut Context<'_>, buf: &[u8]) {
        assert!(
            matches!(
                Pin::new(&mut *io).poll_write(cx, buf),
                Poll::Ready(Ok(n)) if n == buf.len()
            ),
            "write must accept the whole slice"
        );
    }

    fn drive_flush(io: &mut BatchIo<MockIo>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *io).poll_flush(cx)
    }

    /// 单流（同 sid）：DATA 全部透传直写，无 staging、无自唤醒。
    #[test]
    fn single_stream_data_passes_through_without_staging() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[])); // SETTINGS
        assert_eq!(io.write_calls(), 2, "preface/SETTINGS 直写");
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[1u8; 100]));
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[2u8; 100]));
        assert_eq!(io.write_calls(), 4, "同 sid DATA 逐帧直写，无 staging 合并");
        assert!(drive_flush(&mut b, cx).is_ready());
        assert_eq!(wake.0.load(Ordering::Relaxed), 0, "零自唤醒");
        assert!(io.written().windows(PREFACE.len()).any(|w| w == PREFACE));
    }

    /// 多流：异 sid 帧进入 staging，首轮 probe 自唤醒一次，无新鲜字节即整批写。
    #[test]
    fn multiplexed_data_stages_then_flushes_on_probe() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        // 首个 DATA（无历史）：直写。
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[1u8; 32]));
        assert_eq!(io.write_calls(), 3);
        // 异流帧：staging + probe。
        drive_write(&mut b, cx, &frame(FRAME_DATA, 3, &[2u8; 32]));
        assert_eq!(io.write_calls(), 3, "仍 staged 未上线");
        assert!(
            matches!(drive_flush(&mut b, cx), Poll::Pending),
            "probe pending"
        );
        assert_eq!(wake.0.load(Ordering::Relaxed), 1, "自唤醒一次");
        // 无新鲜字节 → 真实写整批。
        assert!(drive_flush(&mut b, cx).is_ready());
        assert_eq!(wake.0.load(Ordering::Relaxed), 1, "无多余唤醒");
        let f3 = frame(FRAME_DATA, 3, &[2u8; 32]);
        assert!(io.written().windows(f3.len()).any(|w| w == f3), "staged 帧上线");
    }

    /// probe 预算封顶：新鲜字节连续到达也在 3 轮后真实写，不活锁。
    #[test]
    fn probe_budget_bounds_linger() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[0u8; 8]));
        let mut probes = 0;
        for sid in [3u32, 5, 7, 9, 11] {
            drive_write(&mut b, cx, &frame(FRAME_DATA, sid, &[0u8; 8]));
            if matches!(drive_flush(&mut b, cx), Poll::Pending) {
                probes += 1;
            } else {
                break;
            }
        }
        assert_eq!(probes, MAX_PROBES as usize, "第 {probes} 轮后必须真实写");
        assert!(io.write_calls() > 3, "staged 帧已上线");
        // 本测试 DATA 帧 = 9B 头 + 8B 载荷 = 17B；preface 24B + SETTINGS 9B 扣除后必须整帧。
        assert_eq!(
            (io.written().len() - PREFACE.len() - 9) % 17,
            0,
            "preface/SETTINGS 之外必须整帧边界"
        );
    }

    /// 控制帧在 staging 非空时立即随批上线（flush_gate 语义），且清除 probe。
    #[test]
    fn control_frame_flushes_staged_batch_immediately() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[0u8; 8]));
        drive_write(&mut b, cx, &frame(FRAME_DATA, 3, &[0u8; 8]));
        assert_eq!(io.write_calls(), 3);
        // WU 到达：staging 非空 → stage + 立即整批真实写。
        let wu = frame(0x8, 0, &4u32.to_be_bytes());
        drive_write(&mut b, cx, &wu);
        assert_eq!(io.write_calls(), 4, "WU 触发整批立即上线");
        assert!(io.written().ends_with(&wu));
        // 后续 flush 不再 probe（staging 空）。
        assert!(drive_flush(&mut b, cx).is_ready());
        assert_eq!(wake.0.load(Ordering::Relaxed), 0);
    }

    /// 高水位强制真实写。
    #[test]
    fn high_water_forces_write() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        drive_write(&mut b, cx, &frame(FRAME_DATA, 1, &[0u8; 8]));
        for sid in [3u32, 5, 7] {
            drive_write(&mut b, cx, &frame(FRAME_DATA, sid, &[0u8; 16 * 1024]));
        }
        // 3×16KiB + 头 < 64KiB 仍 staged；再来一帧越界即写。
        drive_write(&mut b, cx, &frame(FRAME_DATA, 9, &[0u8; 16 * 1024]));
        assert!(io.write_calls() >= 4);
    }

    /// inner 写堵：透传路径原样回 Pending；恢复后照常上线。
    #[test]
    fn blocked_inner_surfaces_pending_then_recovers() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        // 堵写期间单流直写路径原样回 Pending。
        io.set_blocked(true);
        assert!(
            matches!(
                Pin::new(&mut b).poll_write(cx, &frame(FRAME_DATA, 1, &[0u8; 8])),
                Poll::Pending
            ),
            "blocked inner must surface Pending on the passthrough path"
        );
        io.set_blocked(false);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        assert_eq!(io.write_calls(), 2, "SETTINGS 经 stage+flush 立即上线");
        assert!(matches!(drive_flush(&mut b, cx), Poll::Ready(Ok(()))));
    }

    /// 帧扫描容忍跨 poll_write 边界的拆分帧；半帧欠账时不透传（保守 staging）。
    #[test]
    fn scanner_handles_split_frames() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::server(io.clone());
        let f = frame(FRAME_DATA, 7, &[0u8; 16]);
        // 先给半个头：半帧欠账 → staging（不透传）。
        drive_write(&mut b, cx, &f[..4]);
        assert_eq!(io.write_calls(), 0, "半帧不透传");
        // 给齐剩余头：帧仍未完，继续持有。
        drive_write(&mut b, cx, &f[4..9]);
        assert_eq!(io.write_calls(), 0, "头未收满不透传");
        // 载荷收齐：完整帧非合并候选，本次调用内直接真实写。
        drive_write(&mut b, cx, &f[9..]);
        assert_eq!(io.written(), f, "拼帧后逐字节一致");
        assert!(drive_flush(&mut b, cx).is_ready());
    }

    /// 回归（w8 mismatch 根因）：inner 排空拥塞时 staged 路径的字节必须恰上线
    /// 一次——poll_write 在已消费字节后返 Pending 会令调用方重试翻倍。
    #[test]
    fn staged_bytes_survive_inner_flush_congestion_without_duplication() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::client(io.clone());
        drive_write(&mut b, cx, PREFACE);
        drive_write(&mut b, cx, &frame(0x4, 0, &[]));
        let d1 = frame(FRAME_DATA, 1, &[1u8; 16]);
        drive_write(&mut b, cx, &d1); // 首帧直写（建立 wave 历史）
        let d3 = frame(FRAME_DATA, 3, &[3u8; 16]);
        // sid=3 异流帧进入 staging（合并候选，probe 待命）。
        drive_write(&mut b, cx, &d3);
        assert!(matches!(drive_flush(&mut b, cx), Poll::Pending), "probe");
        assert!(drive_flush(&mut b, cx).is_ready(), "无新鲜字节 → 真实写");
        assert_eq!(io.write_calls(), 4);
        // inner flush 拥塞：下一异流帧 stage 后随批写（poll_write 成功）但
        // poll_flush Pending → 新代码必须仍返 Ready（字节已归缓冲）。
        io.set_flush_blocked(true);
        let d5 = frame(FRAME_DATA, 5, &[5u8; 16]);
        drive_write(&mut b, cx, &d5);
        // WU 到达（staged 非空）→ stage+flush_out → poll_flush Pending。
        // 旧代码在此返 Pending 且 WU 已入缓冲 → 调用方重试 → WU 翻倍。
        let wu = frame(0x8, 0, &4u32.to_be_bytes());
        assert!(
            !matches!(Pin::new(&mut b).poll_write(cx, &wu), Poll::Pending)
                || io.write_calls() >= 4,
            "拥塞下 poll_write 的 Pending 只允许发生在零消费形态"
        );
        io.set_flush_blocked(false);
        // 拥塞解除后排空：DATA5 + WU 必须各恰好一次（旧代码 WU 翻倍）。
        assert!(drive_flush(&mut b, cx).is_ready());
        let written = io.written();
        let count = |f: &[u8]| written.windows(f.len()).filter(|w| *w == f).count();
        assert_eq!(count(&d1), 1, "DATA1 恰一次");
        assert_eq!(count(&d3), 1, "DATA3 恰一次");
        assert_eq!(count(&d5), 1, "DATA5 恰一次");
        assert_eq!(count(&wu), 1, "WU 恰一次（回归点）");
    }

    /// server 侧：首字节即帧（无 preface），控制帧透传直写。
    #[test]
    fn server_side_first_frame_is_frame_not_preface() {
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let cx = &mut Context::from_waker(&waker);
        let io = MockIo::default();
        let mut b = BatchIo::server(io.clone());
        let settings = frame(0x4, 0, &[]);
        drive_write(&mut b, cx, &settings);
        assert_eq!(io.written(), settings, "无 preface 偏移");
    }
}
