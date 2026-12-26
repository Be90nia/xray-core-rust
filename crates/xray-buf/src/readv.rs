//! Scatter/gather (readv) 缓冲区读取
//!
//! 对应 Go `common/buf/readv_reader.go` + `readv_posix.go` + `readv_windows.go`。
//!
//! 真实现路径（bd 2o9l）：TCP socket 读半部用 tokio `readable()` + `try_read_vectored`
//! ——Unix 走 `readv(2)`，Windows 走 `WSARecv`——一次系统调用把数据分散填入多个
//! 池化 Buffer（[`AllocStrategy`] 对齐 Go allocStrategy，≤8 缓冲按需扩容）。
//! 非 TCP 源未覆写 `poll_read_vectored` 时走 tokio 默认实现（顺序填充首缓冲），
//! 行为等价 Go `NewReader` 无 `syscall.Conn` 时退回 `SingleReader`（io.go:124-145）。
//!
//! env 闸门 `xray.buf.readv`（alt `XRAY_BUF_READV`）语义对齐 Go
//! readv_reader.go:153-163：未设置 / `auto` / `enable` → 启用；其他任何值 → 禁用。

use std::{
    future::Future,
    io::{ErrorKind, IoSliceMut},
    mem::MaybeUninit,
    pin::Pin,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use tokio::{io::ReadBuf, net::tcp::OwnedReadHalf};

use crate::{
    alloc,
    buffer::Buffer,
    io::{self, Reader, Result},
    multi::MultiBuffer,
};

// ========== env 闸门（Go readv_reader.go:147-163） ==========

/// `xray.buf.readv` 解析结果缓存。LazyLock 首调读 env（未设 → true = Go 缺省开），
/// 热路径零 env 查询；`reload_env_settings` 显式刷新。
static USE_READV: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(parse_readv_env()));

/// 读取 `xray.buf.readv` 环境闸门当前值。
///
/// 唯一事实源：readv 闸门全仓只有本模块的 `USE_READV` AtomicBool 一个判定
/// 存储——生产消费点仅 [`crate::io::new_readv_reader`]；写侧仅
/// `parse_readv_env`（首调）+ [`reload_env_settings`]（显式刷新）。
/// `xray-common::platform::env::use_readv` 是指向这里的转发别名（Go
/// `platform.UseReadV` binding 等价入口），不得在别处另建 env 解析。
///
/// 语义对齐 Go `useReadV()`：未设置（默认）/ `auto` / `enable` → 启用；
/// 其他任何值 → 禁用（顺序读）。
#[inline]
pub fn use_readv() -> bool {
    USE_READV.load(Ordering::Relaxed)
}

/// 重新解析 env 闸门。对应 Go `reloadEnvSettings`（经 platform.RegisterEnvReload
/// 注册；我们无注册机制，进程启动后环境变更需显式调用）。LazyLock 首调已
/// 保证启动正确性（bd xag3③），本函数是显式刷新口。
pub fn reload_env_settings() {
    USE_READV.store(parse_readv_env(), Ordering::Relaxed);
}

/// 读 env 并按三态语义解析 `xray.buf.readv`（原名优先，alt 兜底）。
fn parse_readv_env() -> bool {
    let v = std::env::var("xray.buf.readv").or_else(|_| std::env::var("XRAY_BUF_READV")).ok();
    parse_readv_flag(v.as_deref())
}

/// Go readv_reader.go:154-160 的 switch 翻译：env 未设置 / auto / enable → 启用。
fn parse_readv_flag(v: Option<&str>) -> bool {
    match v {
        None => true,
        Some(s) => matches!(s, "auto" | "enable"),
    }
}

// ========== AllocStrategy（Go readv_reader.go:15-45） ==========

/// readv 读取的缓冲区数量自适应策略。对应 Go `allocStrategy`。
///
/// 语义：`current` 从 1 开始；[`Self::adjust`] 按"填满的缓冲数 ≥ current 则翻倍，
/// 否则收敛到填满数"调整，上界 8、下界 1。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocStrategy {
    current: u32,
}

impl Default for AllocStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl AllocStrategy {
    /// 对应 Go `allocStrategy{current: 1}`。
    #[must_use]
    pub const fn new() -> Self {
        Self { current: 1 }
    }

    /// 对应 Go `Current()`。
    #[must_use]
    pub const fn current(&self) -> u32 {
        self.current
    }

    /// 对应 Go `Adjust(n)`（readv_reader.go:23-37）。
    pub fn adjust(&mut self, n: u32) {
        self.current = if n >= self.current { self.current * 2 } else { n };
        self.current = self.current.clamp(1, 8);
    }
}

// ========== iovec 构建 + 字节分发 ==========

// 堆分配版 alloc/buffer_iovecs/distribute 已删（wfx8-4：零生产调用方，注释
// 声称 bridge.rs 在用系失实）；零分配栈数组路径见下方 IovecBatch/readv 循环。

// ========== 零分配 readv 路径（bd fwhh：ReadVReader 每读 4 alloc → ~1） ==========

/// readv 单次 read 的最大 iovec 数（= [`AllocStrategy`] 上界，Go readv_reader.go:34）。
const MAX_READV: usize = 8;

/// 读块尺寸升窗上限（64KB 池层精确档）。纯内部分配策略，与 wire 无关（k16um A3：
/// Go 侧本无块尺寸升窗，本仓按 2026-11-02 设计基准自主引入）。
const READ_BLOCK_MAX: usize = 64 * 1024;

/// 升窗触发：连续 N 轮「readv 顶格（`count == MAX_READV`）且全部缓冲填满」。
/// 顶格满载 = 稳态大吞吐（每轮 8×8KB=64KB 全收），此时升 64KB 块把单轮读入
/// 提到 8×64KB=512KB，syscall/MB 降 8x。小流/慢流永远到不了顶格 ⇒ 行为与
/// 现状逐字节一致（早期轮次批边界不变，vision 门判定面零扰动）。
const FULL_STREAK_TO_UPGRADE: u32 = 2;

/// 栈上 iovec 批：`read_vectored` 切片与容量表，零堆分配构建。
struct IovecBatch<'a> {
    slices: [IoSliceMut<'a>; MAX_READV],
    lens: [usize; MAX_READV],
    n: usize,
}

impl<'a> IovecBatch<'a> {
    /// 从已填缓冲槽构建 iovec。`bufs[i]`（i < n_bufs）由调用方保证已填。
    fn build(bufs: &'a mut [Option<Buffer>; MAX_READV], n_bufs: usize) -> Self {
        // IoSliceMut::new 非 const fn：运行时 from_fn 填空切片，命中槽位时覆盖
        let mut slices = std::array::from_fn(|_| IoSliceMut::new(&mut []));
        let mut lens = [0usize; MAX_READV];
        for (i, slot) in bufs.iter_mut().enumerate().take(n_bufs) {
            let Some(buf) = slot.as_mut() else { continue };
            let w = buf.writable_bytes();
            lens[i] = w.len();
            // SAFETY: 见 `write_only_view`——切片只交给 `try_read_vectored`（写方向 syscall），
            // 写入量以返回值为界，之后才经 `distribute_slots` 的 `advance_write` 提交。
            slices[i] = IoSliceMut::new(unsafe { write_only_view(w) });
        }
        Self { slices, lens, n: n_bufs }
    }
}

/// `&mut [MaybeUninit<u8>]` → 只写 `&mut [u8]` 视图（scatter-read 专用）。
///
/// # Safety
/// 返回切片**只能**作为写方向 syscall（`readv` / `WSARecv`）的目标，调用方在读入
/// 提交（`advance_write`）前不得读其中任何字节。
///
/// # 为什么本 crate 只留这一处
/// std/tokio 的 vectored 读 API 只有 `IoSliceMut`，它要求 `&mut [u8]`，**没有**未初始化
/// 形态（单缓冲有 `ReadBuf::uninit`，vectored 没有）；tokio 自己在
/// `TcpStream::try_read_buf` 内部做的正是同一件事（`UninitSlice` → `&mut [u8]` 交 syscall）。
/// 迁 `MaybeUninit` 后其余读路径全部走 `ReadBuf`，此处是类型系统无法表达的最后一格。
unsafe fn write_only_view(w: &mut [MaybeUninit<u8>]) -> &mut [u8] {
    // SAFETY: 调用契约见函数文档；`MaybeUninit<u8>` 与 `u8` 同布局、同对齐。
    unsafe { &mut *(w as *mut [MaybeUninit<u8>] as *mut [u8]) }
}

/// 数组版分发：n 字节按 iovec 容量切进各槽（原 Vec 版 distribute 的零分配
/// 形态），消费全部槽位；唯一保留分配 = MultiBuffer 内部 `Vec::with_capacity`。
fn distribute_slots(
    n: usize,
    bufs: &mut [Option<Buffer>; MAX_READV],
    lens: &[usize; MAX_READV],
    n_bufs: usize,
) -> MultiBuffer {
    let mut remaining = n;
    let mut mb = MultiBuffer::with_capacity(n_bufs);
    for (i, slot) in bufs.iter_mut().enumerate().take(n_bufs) {
        let Some(mut buf) = slot.take() else { continue };
        if remaining == 0 {
            buf.release();
            continue;
        }
        let take = remaining.min(lens[i]);
        buf.advance_write(take);
        remaining -= take;
        mb.push(buf);
    }
    mb
}

/// 数组版 release_all：全部槽位释放回池（EOF / 错误路径）。
fn release_slots(bufs: &mut [Option<Buffer>; MAX_READV]) {
    for slot in bufs.iter_mut() {
        if let Some(mut b) = slot.take() {
            b.release();
        }
    }
}

// ========== ReadVReader（Go readv_reader.go:53-145） ==========

/// k16um A3 升窗状态转移（纯函数）：给定当前 `(block_size, full_streak)` 与本轮
/// 观测 `(n, total_cap, observed)`，返回新 `(block_size, full_streak)`。
/// `observed` = 本轮**实际填满的缓冲数**（不是下一轮分配策略 [`AllocStrategy::current`]，
/// 见 GH #649：`current==4` 的一轮读满 4 缓冲时，调整后的策略 8 不等于观测 4）。
/// [`ReadVReader::note_round`] 是它在 reader 状态上的薄封装。
fn next_read_block(
    block_size: usize,
    full_streak: u32,
    n: usize,
    total_cap: usize,
    observed: u32,
) -> (usize, u32) {
    if n == total_cap {
        if observed as usize >= MAX_READV {
            let streak = full_streak + 1;
            let bs = if streak >= FULL_STREAK_TO_UPGRADE && block_size < READ_BLOCK_MAX {
                READ_BLOCK_MAX
            } else {
                block_size
            };
            (bs, streak)
        } else {
            (block_size, 0)
        }
    } else if n * 2 < total_cap {
        (alloc::DEFAULT_SIZE, 0)
    } else {
        (block_size, full_streak)
    }
}

/// Scatter-gather 读取器，对应 Go `ReadVReader`。
///
/// 持有 TCP 读半部（Rust 侧等价 Go 的 `io.Reader + syscall.RawConn` 对）：
/// `current == 1` 时单缓冲读（Go ReadBuffer 分支），填满即扩容到 2；
/// `current >= 2` 时一次 `readv` 填多缓冲，按实填数调整策略。
///
/// 块尺寸升窗（k16um A3，Go 无此机制）：readv **顶格满载**（`count == 8` 且
/// 全部缓冲填满）连续 `FULL_STREAK_TO_UPGRADE` 轮后，读块从 8KB 升到
/// `READ_BLOCK_MAX`（64KB 池层），单轮读入 64KB → 512KB；显著欠载（单轮
/// 填充 < 半载）回落 8KB。小流/慢流到不了顶格 ⇒ 批边界与升窗前逐字节一致。
pub struct ReadVReader {
    src: ReadVSource,
    alloc: AllocStrategy,
    /// 当前读块尺寸（起步 [`alloc::DEFAULT_SIZE`]，块走池精确档）。
    block_size: usize,
    /// 连续「顶格满载」轮数（升窗计数，任何非顶格满载轮清零）。
    full_streak: u32,
}

/// readv 读源。
///
/// [`ReadVSource::Half`] 是既有入站装配的 `into_split` 读半（对偶写半由调用
/// 方持有，无 drop shutdown 问题）；[`ReadVSource::Whole`] 是整条 TcpStream
/// （dup 读腿场景：drop 只关闭 dup 句柄，**不** shutdown 共享 socket——
/// `into_split` 的对偶写半 drop 会 `shutdown(WR)` 打断共享 socket 的写向，
/// 桥接读腿绝不能走它，bd VISIONMAC early-eof 实锤）。
enum ReadVSource {
    Whole(tokio::net::TcpStream),
    Half(OwnedReadHalf),
    /// 测试替身（fy0js）：确定性字节流，`max_read` 限制单次读取上限（= 构造
    /// macOS 式短读）。真实 TCP 的交付粒度由内核决定，测试不可控，故不走 socket。
    #[cfg(test)]
    Scripted {
        data: std::io::Cursor<Vec<u8>>,
        max_read: usize,
    },
}

impl ReadVSource {
    async fn readable(&self) -> std::io::Result<()> {
        match self {
            Self::Whole(s) => s.readable().await,
            Self::Half(s) => s.readable().await,
            #[cfg(test)]
            Self::Scripted { .. } => Ok(()),
        }
    }

    fn try_read_vectored(&mut self, slices: &mut [IoSliceMut<'_>]) -> std::io::Result<usize> {
        match self {
            Self::Whole(s) => s.try_read_vectored(slices),
            Self::Half(s) => s.try_read_vectored(slices),
            #[cfg(test)]
            Self::Scripted { data, max_read } => {
                let start = data.position() as usize;
                let all = data.get_ref();
                let mut budget = (all.len() - start).min(*max_read);
                let mut written = 0;
                for slice in slices.iter_mut() {
                    if budget == 0 {
                        break;
                    }
                    let n = slice.len().min(budget);
                    slice[..n].copy_from_slice(&all[start + written..start + written + n]);
                    written += n;
                    budget -= n;
                }
                data.set_position((start + written) as u64);
                Ok(written)
            },
        }
    }
}

/// 单缓冲读走 tokio 标准读路径（`ReadBuf` 记录已初始化区间，见
/// [`Buffer::read_from`](crate::buffer::Buffer::read_from)）；scatter 读另走
/// [`ReadVSource::try_read_vectored`]（vectored API 无未初始化形态）。
impl tokio::io::AsyncRead for ReadVSource {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Whole(s) => Pin::new(s).poll_read(cx, buf),
            Self::Half(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(test)]
            Self::Scripted { data, max_read } => {
                let start = data.position() as usize;
                let all = data.get_ref();
                let n = (all.len() - start).min(buf.remaining()).min(*max_read);
                buf.put_slice(&all[start..start + n]);
                data.set_position((start + n) as u64);
                Poll::Ready(Ok(()))
            },
        }
    }
}

impl ReadVReader {
    /// 对应 Go `NewReadVReader`。
    #[must_use]
    pub fn new(src: OwnedReadHalf) -> Self {
        Self {
            src: ReadVSource::Half(src),
            alloc: AllocStrategy::new(),
            block_size: alloc::DEFAULT_SIZE,
            full_streak: 0,
        }
    }

    /// 整流读源（dup 读腿装配；`ReadVSource::Whole` 变体，drop 语义见类型注释）。
    #[must_use]
    pub fn new_whole(src: tokio::net::TcpStream) -> Self {
        Self {
            src: ReadVSource::Whole(src),
            alloc: AllocStrategy::new(),
            block_size: alloc::DEFAULT_SIZE,
            full_streak: 0,
        }
    }

    /// 测试读源：确定性字节流；`max_read` 限制单次读取上限（短读注入）。
    #[cfg(test)]
    fn new_scripted(data: Vec<u8>, max_read: usize) -> Self {
        Self {
            src: ReadVSource::Scripted { data: std::io::Cursor::new(data), max_read },
            alloc: AllocStrategy::new(),
            block_size: alloc::DEFAULT_SIZE,
            full_streak: 0,
        }
    }

    /// 当前分配策略（测试与观测用）。
    #[must_use]
    pub const fn alloc_strategy(&self) -> &AllocStrategy {
        &self.alloc
    }

    /// 当前读块尺寸（升窗观测用）。
    #[must_use]
    pub const fn read_block_size(&self) -> usize {
        self.block_size
    }

    /// 一轮读取结束后的块尺寸升降窗判定（k16um A3）。
    ///
    /// - 顶格满载（`observed == MAX_READV` 且 `n == total_cap`）连续 [`FULL_STREAK_TO_UPGRADE`] 轮
    ///   → 块升 [`READ_BLOCK_MAX`]；
    /// - 显著欠载（`n < total_cap / 2`）→ 回落 [`alloc::DEFAULT_SIZE`]；
    /// - 其余（爬升期满载 / 半载以上欠载）维持现状。
    ///
    /// `observed` 是本轮**实际填满的缓冲数**（观测值），与本轮结束后为下一轮选定的
    /// 分配策略无关——两者混用会让「4 缓冲读满」冒充 8 缓冲顶格轮（GH #649）。
    fn note_round(&mut self, n: usize, total_cap: usize, observed: u32) {
        let (block_size, full_streak) =
            next_read_block(self.block_size, self.full_streak, n, total_cap, observed);
        self.block_size = block_size;
        self.full_streak = full_streak;
    }

    /// 就绪等待 + 非阻塞 `readv` 循环。
    ///
    /// tokio 语义：`try_read_vectored` 返回 `WouldBlock` 时已消费 readiness，
    /// 回到 `readable()` 重新注册 waker，不空转。
    async fn read_vectored_ready(
        &mut self,
        slices: &mut [IoSliceMut<'_>],
    ) -> std::io::Result<usize> {
        loop {
            self.src.readable().await?;
            match self.src.try_read_vectored(slices) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// 对应 Go `ReadVReader.ReadMultiBuffer`（readv_reader.go:124-145）。
    ///
    /// 零分配路径（bd fwhh）：缓冲槽与 iovec 批都在栈上（`[Option<Buffer>; 8]` +
    /// `IovecBatch`），每读唯一堆分配 = 返回值 MultiBuffer 内部 Vec。
    pub async fn read_multi(&mut self) -> Result<MultiBuffer> {
        // 单缓冲快速路径：readv 多 iovec 装配对单个 8KB 缓冲净亏，直接单缓冲
        // read。AllocStrategy 节奏不变（填满 → adjust(1) → 升 2）。
        if self.alloc.current() == 1 {
            return self.read_multi_single().await;
        }

        let n_bufs = (self.alloc.current() as usize).min(MAX_READV);

        // 栈上构建：填缓冲槽 → 拼 iovec（对应 Go posixReader.Init 直写 bs[nBuf].v）。
        let mut bufs: [Option<Buffer>; MAX_READV] = std::array::from_fn(|_| None);
        for slot in bufs.iter_mut().take(n_bufs) {
            *slot = Some(Buffer::new_pooled(self.block_size));
        }
        let mut batch = IovecBatch::build(&mut bufs, n_bufs);

        let read = self.read_vectored_ready(&mut batch.slices[..batch.n]).await;
        // lens/n 是纯数据，先拷出结束 batch 对 bufs 的借用，错误/EOF 路径才能释放槽位。
        let (lens, n_iov) = (batch.lens, batch.n);
        let n = match read {
            Ok(n) => n,
            Err(e) => {
                release_slots(&mut bufs);
                return Err(io::classify_io_error(e, true));
            },
        };

        if n == 0 {
            // 对应 Go `nBytes == 0 → io.EOF`；本 crate 约定：空 MultiBuffer 表示 EOF。
            release_slots(&mut bufs);
            return Ok(MultiBuffer::new());
        }

        let mb = distribute_slots(n, &mut bufs, &lens, n_iov);
        // 本轮观测 = 实际填满的缓冲数（distribute 已释放尾部空槽）。
        let observed = mb.buffer_count() as u32;
        // Go :143：多缓冲读按实填缓冲数调整**下一轮**分配策略。
        // 16KiB 请求-响应突发下内核常先交付首个 8KiB：2 缓冲轮只填满 1 个时
        // Go 策略会降回 1 缓冲，下一轮 16KiB 突发又被迫单缓冲 read + 第二读。
        // 已见完整 8KiB 单元时保持 2 缓冲，让下一轮 16KiB 能以一次 readv 读完；
        // 小/部分读仍按 observed 收敛，重载池化块无额外分配。
        if observed == 1 && n >= self.block_size && self.alloc.current() >= 2 {
            if self.alloc.current() > 2 {
                self.alloc.adjust(2);
            }
        } else {
            self.alloc.adjust(observed);
        }
        // 块尺寸升窗判定：顶格满载连续命中 → 升 64KB；显著欠载 → 回落（k16um A3）。
        // 观测值（本轮的 observed）与策略（下一轮的 alloc.current）分开传入（GH #649）。
        let total_cap = n_bufs * self.block_size;
        self.note_round(n, total_cap, observed);
        Ok(mb)
    }

    /// 单缓冲读（Go ReadBuffer 分支，readv_reader.go:124-129 等价语义）：
    /// 分配 1 个池化 Buffer 直读；填满（IsFull）→ adjust(1) → 扩到 2，
    /// 下次起用 readv 多缓冲。
    async fn read_multi_single(&mut self) -> Result<MultiBuffer> {
        let mut buf = Buffer::new_pooled(self.block_size);
        let cap = buf.free();
        let n = match buf.read_from(&mut self.src, cap).await {
            Ok(n) => n,
            Err(e) => {
                buf.release();
                return Err(io::classify_io_error(e, true));
            },
        };
        if n == 0 {
            // 空 MultiBuffer = EOF（本 crate 约定）。
            buf.release();
            return Ok(MultiBuffer::new());
        }
        if n >= cap {
            self.alloc.adjust(1);
        }
        // 块尺寸升窗判定与多缓冲路径同源；本轮观测恒为 1 个缓冲 ⇒ 升窗分支天然
        // 不触发，只保留显著欠载回落语义（k16um A3）。
        self.note_round(n, cap, 1);
        let mut mb = MultiBuffer::with_capacity(1);
        mb.push(buf);
        Ok(mb)
    }
}

impl Reader for ReadVReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<MultiBuffer>> + Send + '_>> {
        Box::pin(self.read_multi())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// env 相关测试（含全局 AtomicBool 翻转）串行化，避免并行互踩。
    static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn readv_flag_parsing_go_semantics() {
        // Go readv_reader.go:154-160：默认值 / auto / enable → true，其余 → false。
        assert!(parse_readv_flag(None));
        assert!(parse_readv_flag(Some("auto")));
        assert!(parse_readv_flag(Some("enable")));
        assert!(!parse_readv_flag(Some("disable")));
        assert!(!parse_readv_flag(Some("false")));
        assert!(!parse_readv_flag(Some("0")));
        assert!(!parse_readv_flag(Some("")));
        assert!(!parse_readv_flag(Some("enabled"))); // 精确匹配，无前缀语义
    }

    #[test]
    fn alloc_strategy_go_adjust_sequence() {
        // 逐步复刻 Go allocStrategy.Adjust 的扩容/收敛序列。
        let mut s = AllocStrategy::new();
        assert_eq!(s.current(), 1);

        // 单缓冲填满 → Adjust(1)：1>=1 翻倍 → 2
        s.adjust(1);
        assert_eq!(s.current(), 2);
        // 2 缓冲全填 → Adjust(2)：2>=2 翻倍 → 4
        s.adjust(2);
        assert_eq!(s.current(), 4);
        s.adjust(4);
        assert_eq!(s.current(), 8);
        // 顶格：8>=8 翻倍 16 → 钳 8
        s.adjust(8);
        assert_eq!(s.current(), 8);
        // 收敛：填满数小于 current → 取填满数
        s.adjust(3);
        assert_eq!(s.current(), 3);
        s.adjust(1);
        assert_eq!(s.current(), 1);
        // 再满 → 升 2
        s.adjust(1);
        assert_eq!(s.current(), 2);
        // 下界保护：n=0 不会钳出 0
        s.adjust(0);
        assert_eq!(s.current(), 1);
    }

    /// 端到端：32KB 分块写入 → ReadVReader 一次聚合读多缓冲 → 字节守恒。
    #[tokio::test]
    async fn tcp_aggregation_byte_conservation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 模式化载荷：可逐字节校验。
        let payload: Vec<u8> = (0..32_768u32).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();

        let writer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            use tokio::io::AsyncWriteExt;
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (rd, _wr) = sock.into_split();
        let mut reader = ReadVReader::new(rd);

        // 写端先行完成，保证首读时 32KB 已在接收队列 → 首次 readv 必聚合 >8KB。
        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .expect("writer finished")
            .unwrap();

        let mut got: Vec<u8> = Vec::with_capacity(32_768);
        let mut saw_multi = false;
        loop {
            let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
                .await
                .expect("read timeout")
                .expect("read ok");
            if mb.is_empty() {
                break; // EOF 约定
            }
            if mb.buffer_count() > 1 {
                saw_multi = true;
            }
            got.extend_from_slice(&mb.to_vec());
        }

        assert_eq!(got.len(), expect.len(), "字节守恒");
        assert_eq!(got, expect, "内容逐字节一致");
        assert!(saw_multi, "32KB 队列下首次 readv 应聚合多缓冲");
    }

    #[tokio::test]
    async fn single_full_promotes_then_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let writer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            use tokio::io::AsyncWriteExt;
            // 3 个满缓冲：单缓冲阶段 readv 的 iovec 总量 = 1 个缓冲，队列有剩余数据时
            // 必然读满 8192 → IsFull 扩容分支确定性触发。
            let chunk = vec![0xABu8; 8192 * 3];
            s.write_all(&chunk).await.unwrap();
            s.flush().await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (rd, _wr) = sock.into_split();
        let mut reader = ReadVReader::new(rd);
        assert_eq!(reader.alloc_strategy().current(), 1);

        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .expect("writer finished")
            .unwrap();

        let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
            .await
            .expect("read timeout")
            .expect("read ok");
        assert_eq!(mb.len(), 8192);
        assert_eq!(
            reader.alloc_strategy().current(),
            2,
            "单缓冲填满后应扩容到 2（Go IsFull → Adjust(1)）"
        );

        // 第二读：current==2，剩余 16KB 恰好聚合进 2 个缓冲。
        let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
            .await
            .expect("read timeout")
            .expect("read ok");
        assert_eq!(mb.len(), 16 * 1024);
        assert_eq!(mb.buffer_count(), 2);
        assert_eq!(reader.alloc_strategy().current(), 4, "2 缓冲全填 → 扩到 4");

        // EOF → 空 MultiBuffer
        let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
            .await
            .expect("read timeout")
            .expect("read ok");
        assert!(mb.is_empty(), "EOF 应产出空 MultiBuffer");
    }

    // 同步 test + block_on 手工驱动（等价 #[tokio::test] 的 current_thread flavor）：
    // ENV_LOCK guard 须贯穿全程（env 闸门进程全局，防并行测试中途改闸门），
    // #[tokio::test] 形态下 guard 会跨 await，clippy -D warnings 报 await_holding_lock。
    #[test]
    fn env_off_falls_back_to_sequential_path() {
        let _guard = ENV_LOCK.lock();
        let prev = use_readv();
        USE_READV.store(false, Ordering::Relaxed);
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                USE_READV.store(self.0, Ordering::Relaxed);
            }
        }
        let _restore = Restore(prev);

        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(
            async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();

                let writer = tokio::spawn(async move {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    use tokio::io::AsyncWriteExt;
                    s.write_all(&b"hello readv gate".repeat(4)).await.unwrap();
                    s.shutdown().await.unwrap();
                });

                let (sock, _) = listener.accept().await.unwrap();
                let (rd, _wr) = sock.into_split();
                // 工厂语义：闸门关 → 不包 ReadVReader，退回顺序读（Go NewReader
                // useReadV()==false）。
                let mut reader = io::new_readv_reader(rd);
                writer.await.unwrap();

                let mut got = Vec::new();
                loop {
                    let mb = reader.read_multi_buffer().await.expect("read ok");
                    if mb.is_empty() {
                        break;
                    }
                    got.extend_from_slice(&mb.to_vec());
                }
                assert_eq!(got, b"hello readv gate".repeat(4));
            },
        );
    }
    /// bd xag3③：use_readv 缓存 + reload 行为等价三态（env 进程全局，串行化）。
    #[test]
    fn use_readv_cached_env_three_states() {
        let _guard = ENV_LOCK.lock();

        const NAME: &str = "xray.buf.readv";
        const ALT: &str = "XRAY_BUF_READV";
        let saved_name = std::env::var_os(NAME);
        let saved_alt = std::env::var_os(ALT);
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
                super::reload_env_settings();
            }
        }
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe {
            std::env::remove_var(NAME);
            std::env::remove_var(ALT);
        }
        let _restore = Restore(saved_name, saved_alt);

        // ① 不设 → Go 缺省开
        reload_env_settings();
        assert!(use_readv(), "未设置应启用（Go 缺省）");

        // ② 显式启用值
        for on in ["auto", "enable"] {
            // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
            unsafe { std::env::set_var(NAME, on) };
            reload_env_settings();
            assert!(use_readv(), "env={on:?} 应启用");
        }

        // ③ 非法值禁用（readv 走 var()：非 UTF-8 与空串同落禁用侧）
        for off in ["disable", "true", "1", ""] {
            // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
            unsafe { std::env::set_var(NAME, off) };
            reload_env_settings();
            assert!(!use_readv(), "env={off:?} 应禁用");
        }

        // ④ 缓存语义：env 变更不 reload 不生效
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "auto") };
        assert!(!use_readv(), "不 reload 不应翻转（缓存生效）");
        reload_env_settings();
        assert!(use_readv(), "reload 后应翻转");

        // ⑤ alt 名兜底 + 原名优先
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe {
            std::env::remove_var(NAME);
            std::env::set_var(ALT, "enable");
        }
        reload_env_settings();
        assert!(use_readv(), "alt 名应兜底");
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "disable") };
        reload_env_settings();
        assert!(!use_readv(), "原名命中时优先于 alt");
    }
    /// bd fwhh：数组版 distribute 与 Vec 版同语义（字节守恒 + 尾部空槽释放）。
    #[test]
    fn distribute_slots_byte_conservation_and_release() {
        let mut lens = [0usize; MAX_READV];
        let fill = |bufs: &mut [Option<Buffer>; MAX_READV],
                    n_bufs: usize,
                    lens: &mut [usize; MAX_READV]| {
            for slot in bufs.iter_mut().take(n_bufs) {
                *slot = Some(Buffer::new());
            }
            for (i, slot) in bufs.iter().enumerate().take(n_bufs) {
                lens[i] = slot.as_ref().map(|b| b.capacity()).unwrap_or(0);
            }
        };

        // 恰好 2.5 个缓冲的量
        let mut bufs: [Option<Buffer>; MAX_READV] = std::array::from_fn(|_| None);
        fill(&mut bufs, 4, &mut lens);
        let cap = lens[0];
        let n = cap * 2 + cap / 2;
        let mb = distribute_slots(n, &mut bufs, &lens, 4);
        assert_eq!(mb.len(), n);
        assert_eq!(mb.buffer_count(), 3);
        assert!(bufs.iter().all(|s| s.is_none()), "全部槽位被消费（尾部释放）");

        // n=0：全部释放，空 MultiBuffer
        let mut bufs: [Option<Buffer>; MAX_READV] = std::array::from_fn(|_| None);
        fill(&mut bufs, 2, &mut lens);
        let mb = distribute_slots(0, &mut bufs, &lens, 2);
        assert!(mb.is_empty());
        assert!(bufs.iter().all(|s| s.is_none()));
    }

    // bd fwhh：IovecBatch::build 的 lens 与被删 Vec 版 buffer_iovecs 同源，
    // 正确性由 distribute_slots_byte_conservation_and_release 覆盖。

    // ========== k16um A3：读块尺寸升窗 ==========

    /// 端到端（真实 TCP）：1MiB 连续灌入驱动「顶格满载 ×2 轮」升窗（8KB→64KB），
    /// 随后 4B 孤星读构成 <半载轮 → 回落 8KB；全程字节守恒。
    /// 回落前置有序性由分阶段写入保证：bulk 写完 sleep 200ms 再发 tail，
    /// 接收侧必先把 1MiB 消化完（每轮耗时毫秒级）。
    #[tokio::test]
    async fn read_block_upgrades_on_sustained_full_rounds_then_falls_back() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        const BULK: usize = 1024 * 1024;
        use tokio::io::AsyncWriteExt;
        let writer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(&vec![0x5Au8; BULK]).await.expect("bulk write");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            s.write_all(b"tail").await.expect("tail write");
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (rd, _wr) = sock.into_split();
        let mut reader = ReadVReader::new(rd);

        let mut total = 0usize;
        let mut upgraded = false;
        let mut saw_tail = false;
        loop {
            let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
                .await
                .expect("read timeout")
                .expect("read ok");
            if mb.is_empty() {
                break;
            }
            total += mb.len();
            if total > BULK {
                saw_tail = true;
                assert_eq!(
                    reader.read_block_size(),
                    alloc::DEFAULT_SIZE,
                    "孤星欠载轮（4B << 半载）必须把读块回落 8KB"
                );
            } else if reader.read_block_size() == READ_BLOCK_MAX {
                upgraded = true;
            }
        }
        writer.await.unwrap();
        assert!(upgraded, "连续顶格满载必须把读块升到 64KB（实测全程未升窗）");
        assert!(saw_tail, "tail 轮未观测到（写入时序破坏）");
        assert_eq!(total, BULK + 4, "升窗/回落全程字节守恒");
    }

    /// 升窗判定状态机（纯函数）：顶格满载计数、爬升期不计、半载维持、欠载回落。
    #[test]
    fn note_round_state_machine() {
        let base = alloc::DEFAULT_SIZE;
        // 爬升期满载（count<8）不计 streak
        assert_eq!(next_read_block(base, 0, base, base, 1), (base, 0));
        // 顶格满载第 1 轮：计数未达阈值，块不变
        let cap8 = MAX_READV * base;
        assert_eq!(next_read_block(base, 0, cap8, cap8, MAX_READV as u32), (base, 1));
        // 顶格满载第 2 轮：升窗
        assert_eq!(next_read_block(base, 1, cap8, cap8, MAX_READV as u32), (READ_BLOCK_MAX, 2));
        // 已升窗后顶格满载：维持 64KB
        let cap64 = MAX_READV * READ_BLOCK_MAX;
        assert_eq!(
            next_read_block(READ_BLOCK_MAX, 2, cap64, cap64, MAX_READV as u32),
            (READ_BLOCK_MAX, 3)
        );
        // 半载以上欠载：块与 streak 均维持
        assert_eq!(
            next_read_block(READ_BLOCK_MAX, 2, cap64 * 3 / 4, cap64, 6),
            (READ_BLOCK_MAX, 2)
        );
        // 显著欠载：回落 8KB + streak 清零
        assert_eq!(next_read_block(READ_BLOCK_MAX, 2, 4, cap64, 1), (base, 0));
    }

    /// GH #649：观测值（本轮填满的缓冲数）不得用「下一轮分配策略」冒充。
    #[test]
    fn note_round_observed_differs_from_next_strategy() {
        let base = alloc::DEFAULT_SIZE;
        // current==4 的一轮读满 4 缓冲：策略将翻到 8，但观测只有 4 ⇒ 不计 streak。
        let cap4 = 4 * base;
        assert_eq!(next_read_block(base, 0, cap4, cap4, 4), (base, 0));
        // 随后一轮真 8 缓冲满载：streak 只到 1（两轮里只有一轮真顶格），不升窗。
        let cap8 = MAX_READV * base;
        assert_eq!(next_read_block(base, 0, cap8, cap8, 8), (base, 1));
        // 再一轮真顶格才升窗。
        assert_eq!(next_read_block(base, 1, cap8, cap8, 8), (READ_BLOCK_MAX, 2));
        // 策略 8 但只读满 6 缓冲：不升窗、streak 不前进（半载以上欠载维持）。
        assert_eq!(next_read_block(base, 1, cap8 * 3 / 4, cap8, 6), (base, 1));
    }

    /// GH #649 端到端：预置 1/2/4/8/8 个满缓冲的字节流（每轮最多读走本轮 iovec
    /// 容量）。第 4 轮（8 缓冲满载）之前只有「4 缓冲满载」一轮 ⇒ 不得升窗；
    /// 旧实现把第 3 轮的策略 8 当观测，会在第 4 轮凑满 streak 提前升 64KB。
    ///
    /// fy0js：源改用确定性替身（每轮恰好填满本轮 iovec），不再依赖 TCP 交付
    /// 粒度——真实 socket 在 macOS 会短读，旧断言 `mb.len() == 本轮容量` 必现
    /// 8192 vs 65536。
    #[tokio::test]
    async fn read_block_ignores_promoted_strategy_as_observation() {
        let per_round = [8 * 1024, 16 * 1024, 32 * 1024, 64 * 1024, 64 * 1024];
        let total: usize = per_round.iter().sum();
        let mut reader = ReadVReader::new_scripted(vec![0x5Au8; total], usize::MAX);

        for (i, want) in per_round.iter().enumerate() {
            let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
                .await
                .expect("read timeout")
                .expect("read ok");
            assert_eq!(mb.len(), *want, "round {i} 必须按本轮 iovec 容量读满");
            if i < 4 {
                assert_eq!(
                    reader.read_block_size(),
                    alloc::DEFAULT_SIZE,
                    "round {i} 后不得升窗（4 缓冲满载不是 8 缓冲顶格轮）"
                );
            }
        }
        // 第 5 轮真顶格（block 仍 8KB → 8×8KB）才满足两连顶格。
        assert_eq!(reader.read_block_size(), READ_BLOCK_MAX, "两轮真顶格后升 64KB");

        let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
            .await
            .expect("read timeout")
            .expect("read ok");
        assert!(mb.is_empty(), "EOF 应产出空 MultiBuffer");
    }

    /// fy0js：短读（单次 ≤8KB）不得被当成「顶格满载」——块尺寸不升窗、字节守恒。
    /// macOS socket 的短读由本替身确定性复现，Windows/Linux 同样覆盖。
    #[tokio::test]
    async fn read_block_short_reads_never_upgrade() {
        const TOTAL: usize = 4 * READ_BLOCK_MAX;
        let mut reader = ReadVReader::new_scripted(vec![0x5Au8; TOTAL], 8 * 1024);
        let mut total = 0;
        loop {
            let mb = reader.read_multi().await.expect("read ok");
            if mb.is_empty() {
                break;
            }
            total += mb.len();
            assert_eq!(
                reader.read_block_size(),
                alloc::DEFAULT_SIZE,
                "短读轮不可能凑满 8 缓冲 ⇒ 不得升窗"
            );
        }
        assert_eq!(total, TOTAL, "短读全程字节守恒");
    }

    /// EAGAIN/挂起就绪（readable 返回 Pending → 唤醒后重试）+ 部分读 + EOF：
    /// 读端先于写端就绪挂起，晚到的小块先交付、随后的大块按当前策略聚合，
    /// 最后 FIN 产出空 MultiBuffer；全程字节守恒。
    #[tokio::test]
    async fn pending_read_wakes_on_late_write_then_partial_then_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        use tokio::io::AsyncWriteExt;
        let writer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // 读端先挂起（readable Pending），50ms 后才来首块 100B（部分读）。
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            s.write_all(&[0x11u8; 100]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            // 再来一块 2×8KiB+：填满首缓冲后进 readv 多缓冲。
            s.write_all(&vec![0x22u8; 17 * 1024]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (rd, _wr) = sock.into_split();
        let mut reader = ReadVReader::new(rd);

        let first = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
            .await
            .expect("pending read timeout")
            .expect("read ok");
        assert_eq!(first.len(), 100, "晚到首块按实收交付（部分读）");
        assert_eq!(first.buffer_count(), 1);
        assert!(first.iter().all(|b| b.bytes().iter().all(|&x| x == 0x11)));

        let mut rest = Vec::new();
        loop {
            let mb = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi())
                .await
                .expect("read timeout")
                .expect("read ok");
            if mb.is_empty() {
                break;
            }
            rest.extend_from_slice(&mb.to_vec());
        }
        writer.await.unwrap();
        assert_eq!(rest.len(), 17 * 1024, "后续读字节守恒");
        assert!(rest.iter().all(|&b| b == 0x22), "内容一致");
    }

    /// 16KiB 请求-响应稳态：2 缓冲轮只填满 1 个 8KiB 后不得降回 1 缓冲，
    /// 否则每个 16KiB 突发都被拆成两次 8KiB 读（下游 MuxWriter 只能逐帧写）。
    #[tokio::test]
    async fn half_capacity_multi_read_keeps_two_buffers() {
        // 3×8KiB 数据、每轮最多 8KiB：第 1 轮单缓冲（1→2），第 2/3 轮是
        // 2 缓冲轮但只填满 1 个（observed=1）。
        let mut reader = ReadVReader::new_scripted(vec![0x5Au8; 3 * alloc::DEFAULT_SIZE], 8192);
        let first = reader.read_multi().await.expect("first read");
        assert_eq!(first.len(), alloc::DEFAULT_SIZE);
        assert_eq!(reader.alloc.current(), 2, "填满单缓冲后升到 2 缓冲");

        let second = reader.read_multi().await.expect("second read");
        assert_eq!(second.len(), alloc::DEFAULT_SIZE);
        assert_eq!(
            reader.alloc.current(),
            2,
            "半载 8KiB 轮不得降回单缓冲（16KiB 突发下一轮仍能一次 readv 读完）"
        );
        let third = reader.read_multi().await.expect("third read");
        assert_eq!(third.len(), alloc::DEFAULT_SIZE);
        assert_eq!(reader.alloc.current(), 2);
        let eof = reader.read_multi().await.expect("eof read");
        assert!(eof.is_empty());
    }
}
