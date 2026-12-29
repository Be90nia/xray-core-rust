//! 分层缓冲池分配器
//!
//! 使用 TLS 缓存 + 分片 Mutex 全局池的两级分配策略，
//! 对应 Go 版本 `common/bytespool` 的 sync.Pool 分层设计。
//!
//! # 分层策略
//! - Tier 0: 2KB   (2048 bytes)
//! - Tier 1: 8KB   (8192 bytes) — 默认缓冲区大小
//! - Tier 2: 16KB  (16384 bytes) — btls 16KiB TLS record 读窗精确档（bd vwl63）
//! - Tier 3: 32KB  (32768 bytes)
//! - Tier 4: 64KB  (65536 bytes) — k16um：消除「要 64KB 拿 128KB」的 2x 档位错配
//! - Tier 5: 128KB (131072 bytes)

use std::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use bytes::BytesMut;
use parking_lot::Mutex;

/// 默认缓冲区大小 (8KB)，对应 Go 的 `buf.Size`。
pub const DEFAULT_SIZE: usize = 8192;

/// 缓冲区分层大小
pub const TIER_SIZES: [usize; 6] = [2048, 8192, 16384, 32768, 65536, 131072];

/// 分层档数（层容器数组长度随它走，加档只改 [`TIER_SIZES`]）。
const TIER_COUNT: usize = TIER_SIZES.len();

/// TLS 每层最大缓存数量
pub const TLS_MAX_PER_TIER: usize = 8;

/// 全局池分片数量
pub const SHARD_COUNT: usize = 8;

/// 全局池每分片每层上限：超出直接丢弃，防高水位无限堆积。
/// 8 分片 × 64 块：2K 层 1MB、64K 层 32MB、128K 层 64MB。
/// **总字节仍由 [`SHARD_POOL_BYTE_BUDGET`] 统收**（跨层跨分片的合计上界，8 MB；
/// TLS 线程缓存不计入该账，见该常量文档）。
pub const SHARD_MAX_PER_TIER: usize = 64;

/// 惰性收缩间隔（近似 Go sync.Pool 被 GC 周期性清池的节奏）。也是单轮全分片维护
/// 的节拍（[`sweep_idle`] 的调用方按它推进注入时钟）。
pub const SWEEP_INTERVAL_MS: u64 = 60_000;

/// 每线程每多少次 `release` 才采样一次墙钟（bd 5bdkl）。分片 pair 里最大未测项就是
/// 每次归还都付的 `SystemTime::now()`（本机实测 ≈24 ns/次；W1 每进程 ~2.4 万次/s），
/// 惰性采样把它摊薄到 1/N，代价是到期判定最多晚 N 次归还。
///
/// shortcut: 到期判定延迟 ≤ [`SWEEP_SAMPLE_EVERY`] 次归还（稀疏负载下 ≈ N × 归还间隔）；
/// 要严格墙钟节拍就由外部周期任务直调 [`sweep_idle`]（已是 pub）。
const SWEEP_SAMPLE_EVERY: u32 = 16;

/// **分片池**常驻字节预算（bd f516k；契约口径见 GH #681）：8 个全局分片的
/// **合计**常驻上界，超限归还即丢弃（块归还系统，不累积）。
///
/// **口径（纠正旧文档）**：本值**只钉分片**，不含各线程 TLS 缓存——TLS 缓存的
/// 128 KiB/线程配额在 [`TLS_BYTE_BUDGET`] 里独立执行（thread_local 计数、无全局
/// 原子，见 [`SHARD_BYTE_BUDGET`] 的 why 注释）。因此**进程常驻上界** =
/// `SHARD_POOL_BYTE_BUDGET + TLS_BYTE_BUDGET × 参与线程数`（参与线程 = 调用过
/// alloc/release 的 OS 线程：tokio worker + spawn_blocking + 调用方线程）。线程
/// 退出时 thread_local 随之 drop，其 TLS 块即时还给系统。
/// 台账口径见 `xray_frame::budget::XRAY_BUF_POOL_TOTAL_MAX_BYTES`（按核数折算
/// 全局面并逐项上报）。实测稳态 0.3–0.7 MB 分片 + 每线程 ≤128 KiB。
pub const SHARD_POOL_BYTE_BUDGET: usize = 8 * 1024 * 1024;

/// 每分片字节预算 = [`SHARD_POOL_BYTE_BUDGET`] / [`SHARD_COUNT`]（静态均分，8 MiB / 8 = 1 MiB）。
///
/// **为什么记账放在分片内、不在全局**（别改回全局原子——审计裁定过的形态，bd f516k）：
/// 全局单一原子会让所有线程的借还打同一条 cache line ⇒ 跨核乒乓；且 CAS 形态的
/// `fetch_update` 是重试循环，不是单条指令。分片计数住在 `Shard` 里，借还本来就取
/// 该分片的锁 ⇒ 记账是**锁内一拍普通加减**，零共享写、零 CAS、零额外同步。
/// 上界仍硬：各分片 ≤ 1 MiB ⇒ 分片合计 ≤ [`SHARD_POOL_BYTE_BUDGET`]（静态均分只会更保守）。
/// 代价：单分片偏热时可能先撞自己的 1 MiB 而别的分片有空余（轻微利用率损失），
/// 稳态总量 0.3–0.7 MB ⇒ 远达不到。全局合计只按需读侧求和（不进热路径）。
/// 片满时 `release` **先锁外轮转迁入其余分片**，8 片全满才丢弃并计数（ovbcn）。
pub const SHARD_BYTE_BUDGET: usize = SHARD_POOL_BYTE_BUDGET / SHARD_COUNT;

/// TLS 缓存**单线程**字节预算（thread_local 计数，无全局原子）：128 KiB/线程。
/// 超限的归还跳过 TLS（继续试分片）。进程常驻上界因而按线程数线性叠加：
/// `SHARD_POOL_BYTE_BUDGET + TLS_BYTE_BUDGET × 参与线程数`（见前者的口径注释）。
pub const TLS_BYTE_BUDGET: usize = 128 * 1024;

/// 进程常驻池内存的最坏上界（诊断/台账用，GH #681）：分片预算 + 每线程 TLS 配额 ×
/// 参与线程数。`threads` = 实际可能触碰池的 OS 线程数（tokio worker + blocking +
/// 调用方线程）；缺省台账按核数折算（`xray_frame::budget`）。
#[must_use]
pub const fn max_retention_bytes(threads: usize) -> usize {
    SHARD_POOL_BYTE_BUDGET + TLS_BYTE_BUDGET * threads
}

/// 因字节上界而丢弃的归还款（可观测：上界拒绝不得静默）。**只挂在丢弃分支**
/// （罕见路径），成功路径零触碰；`clear()` 不归零（单向事实计数，归零会让并行
/// 测试里别的线程读数凭空消失）。
static DROPPED_OVER_BUDGET: AtomicU64 = AtomicU64::new(0);

/// 上次**实际跑过**一轮全分片维护的时间（unix ms）。只决定「这一轮要不要跑」——
/// 各分片自己的到期判定住在 [`Shard::last_sweep_ms`]。到期才 CAS 抢本轮去重权
/// ⇒ 每 [`SWEEP_INTERVAL_MS`] 至多跑一轮全分片维护（GH #480）。
///
/// **时戳只跟实际清扫走、不跟触发尝试走**（bd umytn）：早先用 `fetch_max(now)`，
/// 等于把时戳推到最近一次「触发尝试」——归还间隔 < [`SWEEP_INTERVAL_MS`] 的持续
/// 负载下 `now - last` 恒小于间隔，60 s 周期在数学上永不到期（R5 实测 12/12 进程
/// 只清扫过启动那一轮，高水位回落语义在生产失效）。
static LAST_SWEEP_PASS_MS: AtomicU64 = AtomicU64::new(0);

// 数据面零时钟纪律的唯一登记点：池惰性清扫时戳锚（SWEEP_INTERVAL_MS 周期去重），
// 非时限语义；本 crate 零 skeleton 依赖（接 udf Clock = 新增依赖，红线），故留裸取时。
// bd 5bdkl：只每 SWEEP_SAMPLE_EVERY 次归还付一次（见 `maintain_idle_with`）。
#[allow(
    clippy::disallowed_methods,
    reason = "池惰性清扫时戳锚（非时限语义）：xray-buf 零 skeleton 依赖纪律，接 udf Clock 需新增依赖（红线）；唯一登记点，无第二处"
)]
#[inline]
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// 全局池分片：每个分片每层一个 Vec<BytesMut>（层数 = [`TIER_COUNT`]），外加
/// 本分片**常驻字节记账**（借还都在本分片锁内 ⇒ 普通加减，见 [`SHARD_BYTE_BUDGET`] 的 why 注释）。
struct Shard {
    tiers: [Vec<BytesMut>; TIER_COUNT],
    /// 本分片池内块的字节合计（只统计经 `release` 入池的标准容量块）。
    bytes: usize,
    /// 本分片上次清扫时间（unix ms）。**分片级独立时戳**（GH #480）：一个全局
    /// 时戳会让当次撞上的那一片收缩后，其余 7 片再干等一个周期。
    last_sweep_ms: u64,
}

impl Shard {
    const fn new() -> Self {
        Self { tiers: [const { Vec::new() }; TIER_COUNT], bytes: 0, last_sweep_ms: 0 }
    }
}

impl Shard {
    /// 高水位回落收缩：距**本分片**上次清扫超过 [`SWEEP_INTERVAL_MS`] 时，每层
    /// 释放一半，返回被裁下的块由调用方**在释放锁后** drop（块 drop 要还堆，不得
    /// 压在本分片锁内，GH #480）。
    ///
    /// 近似 Go sync.Pool 被 GC 周期性清池的语义；减半而非全清，活动流量下不抖动。
    /// `now` 由调用方传入（生产 `now_ms()`，测试注入时钟推进）。
    fn maybe_sweep(&mut self, now: u64) -> Vec<BytesMut> {
        let due = now.saturating_sub(self.last_sweep_ms) >= SWEEP_INTERVAL_MS;
        // `max` 而非赋值：测试用 `u64::MAX` 冻结清扫（`now - MAX` 饱和为 0）时不被打穿。
        self.last_sweep_ms = self.last_sweep_ms.max(now);
        if !due {
            return Vec::new();
        }
        let mut retired = Vec::new();
        for (i, tier) in self.tiers.iter_mut().enumerate() {
            let keep = tier.len() / 2;
            // 收缩回系统：销掉被裁掉块的字节额度（分片记账必须跟真实驻留同步，
            // 否则上界会被幽灵字节永久占满）。饱和不减穿：测试可直接往分片塞块
            // （绕过记账），少记只会「少留几块」，不 wrap（否则永久拒收）。
            self.bytes = self.bytes.saturating_sub((tier.len() - keep) * TIER_SIZES[i]);
            retired.extend(tier.drain(keep..));
        }
        retired
    }
}

/// 全局分片池
static SHARDS: [Mutex<Shard>; SHARD_COUNT] = [
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
    Mutex::new(Shard::new()),
];

/// 分片轮询计数器
static SHARD_INDEX: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// TLS 缓存：每层维护一个 Vec<BytesMut>，最多 TLS_MAX_PER_TIER 个
    static TLS_CACHE: RefCell<[Vec<BytesMut>; TIER_COUNT]> = const {
        RefCell::new([const { Vec::new() }; TIER_COUNT])
    };
    /// 本线程 TLS 缓存的字节合计（配额见 [`TLS_BYTE_BUDGET`]）：thread_local 计数
    /// ⇒ 读写都是线程私有，无原子、无共享。
    static TLS_CACHE_BYTES: Cell<usize> = const { Cell::new(0) };
    /// 本线程距上次墙钟采样的 `release` 次数（bd 5bdkl）：thread_local ⇒ 零共享写、
    /// 零系统调用。初值 `SWEEP_SAMPLE_EVERY - 1` ⇒ 首次归还即采样（保留启动轮）。
    static SWEEP_SAMPLE_TICKS: Cell<u32> = const { Cell::new(SWEEP_SAMPLE_EVERY - 1) };
}

/// 根据请求大小选择合适的分层索引。
/// 返回满足 `TIER_SIZES[tier] >= size` 的最小分层索引，
/// 如果请求超过最大分层则返回 `None`。
#[inline]
fn select_tier(size: usize) -> Option<usize> {
    for (i, &tier_size) in TIER_SIZES.iter().enumerate() {
        if tier_size >= size {
            return Some(i);
        }
    }
    None
}

/// 选择下一个分片索引（轮询策略）
#[inline]
fn next_shard() -> usize {
    SHARD_INDEX.fetch_add(1, Ordering::Relaxed) % SHARD_COUNT
}

/// 从池中分配一个 `BytesMut`。
///
/// 分配优先级：TLS 缓存 → 全局分片 → 新分配。
/// 如果请求大小超过最大分层(128KB)，直接新分配而不走池。
pub fn alloc(size: usize) -> BytesMut {
    if let Some(tier) = select_tier(size) {
        let tier_size = TIER_SIZES[tier];

        // 1. 尝试 TLS 缓存
        let from_tls = TLS_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            if !cache[tier].is_empty() {
                let mut buf = cache[tier].pop().expect("已检查 len > 0");
                buf.clear();
                TLS_CACHE_BYTES.set(TLS_CACHE_BYTES.get().saturating_sub(tier_size));
                tracing::trace!(tier, tier_size, "缓冲池 TLS 命中");
                Some(buf)
            } else {
                None
            }
        });
        if let Some(buf) = from_tls {
            return buf;
        }

        // 2. 尝试全局分片
        let shard_idx = next_shard();
        let mut shard = SHARDS[shard_idx].lock();
        if !shard.tiers[tier].is_empty() {
            let mut buf = shard.tiers[tier].pop().expect("已检查 len > 0");
            buf.clear();
            // 命中销账：本分片锁内一拍普通减法（零跨线程原子，见 SHARD_BYTE_BUDGET）。
            shard.bytes = shard.bytes.saturating_sub(tier_size);
            tracing::trace!(tier, tier_size, shard = shard_idx, "缓冲池分片命中");
            return buf;
        }
        drop(shard);

        // 3. 新分配
        tracing::trace!(tier, tier_size, "缓冲池分配新块");
        BytesMut::with_capacity(tier_size)
    } else {
        // 超大请求，直接分配
        tracing::trace!(size, "超大请求直接分配");
        BytesMut::with_capacity(size)
    }
}

/// 将 `BytesMut` 归还到池中。
///
/// 归还优先级：TLS 缓存 → 全局分片 → 丢弃。
/// 归还前仅重置逻辑长度（[`BytesMut::clear`] 置 `len = 0`），**不清除字节内容**——
/// 旧数据留在块内，直到被下一持有者覆写。跨持有者不泄漏的保证不在清零，而在
/// `Buffer` 的视图纪律：读视图恒限 `[start, end)` 游标区间；`[end, cap)` 未提交区
/// 只经 `MaybeUninit` 只写视图（`writable_bytes` / `seal_window` tag /
/// `ReadBuf::uninit` 系统调用写）暴露。全仓调用点核查与 A7/A0 回归锁定见
/// `tests/pooled_logical_len.rs`。
///
/// 确需清零的池（如 udf `ObjectPool` 的明文块）**只许清「已写入区」**（`[..len]`），
/// 禁整块清零：64 KiB 整块清零审计实测 190.8µs/次（bd hdugl，debug 档；release 2.1µs），
/// 而只清 16 KiB 已写区仅 300ns —— 清零成本必须与写入量同阶，不能被借还开销（~100-300ns）反超。
pub fn release(mut buf: BytesMut) {
    let capacity = buf.capacity();
    if let Some(tier) = select_tier(capacity) {
        // 只回收「容量恰等于层大小」的块：`alloc(tier)` 的调用方按
        // TIER_SIZES[tier] 使用返回块，任意小容量真池块（Buffer::with_capacity /
        // from_bytes / Frozen 写时 COW 转正）入池会让下游拿到不足额 buffer
        // （2026-10-20 实测：8KB 层混入 3KB 块，读窗口缩水）。
        // 非标准容量直接丢弃 → 归还系统。
        if capacity != TIER_SIZES[tier] {
            tracing::trace!(capacity, tier, tier_size = TIER_SIZES[tier], "缓冲池丢弃非标准容量块");
            return;
        }
        buf.clear();

        // 1. 尝试 TLS 缓存（单线程字节配额，thread_local 计数 ⇒ 无原子）
        let mut buf = Some(buf);
        TLS_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache[tier].len() < TLS_MAX_PER_TIER
                && TLS_CACHE_BYTES.get() + capacity <= TLS_BYTE_BUDGET
            {
                TLS_CACHE_BYTES.set(TLS_CACHE_BYTES.get() + capacity);
                cache[tier].push(buf.take().expect("buf 只被 take 一次"));
            }
        });
        if buf.is_none() {
            return;
        }
        let buf = buf.expect("is_none 已处理");

        // 2. 尝试全局分片（每分片每层上限 [`SHARD_MAX_PER_TIER`] + 每分片字节预算
        // [`SHARD_BYTE_BUDGET`]，片满先锁外轮转迁入其余分片，8 片全满才丢弃并计数；
        // 每 [`SWEEP_INTERVAL_MS`] 顺带跑一轮全分片惰性收缩，近似 Go sync.Pool 的
        // GC 清池）
        let shard_idx = next_shard();
        // 字节裁决 = 本分片锁内一拍加法 + 比较（零跨线程原子，见 SHARD_BYTE_BUDGET）；
        // 拒收只发生在丢弃分支（罕见路径），成功路径零全局触碰。
        // 片满迁移：逐片取锁、锁不嵌套（先放掉上一片再锁下一片），与 udf
        // `objpool::return_to_shard` 同形态（home 满则迁片、全池满才丢）。
        for step in 0..SHARD_COUNT {
            let idx = (shard_idx + step) % SHARD_COUNT;
            let mut shard = SHARDS[idx].lock();
            if shard.tiers[tier].len() < SHARD_MAX_PER_TIER
                && shard.bytes + capacity <= SHARD_BYTE_BUDGET
            {
                shard.tiers[tier].push(buf);
                shard.bytes += capacity;
                if step == 0 {
                    tracing::trace!(tier, shard = idx, "缓冲池归还到分片");
                } else {
                    tracing::trace!(tier, shard = idx, from = shard_idx, "缓冲池满片迁移归还");
                }
                drop(shard);
                // 锁外触发：锁内只做借还记账，收缩轮遍全部分片（GH #480）。
                maintain_idle();
                return;
            }
        }
        // 全 8 片皆满：buf drop 归还系统——高水位由 sweep 周期回落。
        DROPPED_OVER_BUDGET.fetch_add(1, Ordering::Relaxed);
        // 锁外触发：锁内只做借还记账，收缩轮遍全部分片（GH #480）。
        maintain_idle();
    }
    // 容量不匹配任何分层或超出，直接丢弃
}

/// 一轮有界维护：轮遍**全部**分片，逐片「取锁 → 判到期 → 提交收缩 → 解锁」，
/// 被裁下的块在锁外 drop（GH #480：每片都有清扫机会、锁既不跨释放也不跨 await）。
///
/// `now_ms` 由调用方注入（生产走 `maintain_idle`；测试推进注入时钟即可让所有
/// 分片到期）。一轮最多 [`SHARD_COUNT`] 次取锁、每次只持一片、锁内只做 Vec 截断
/// 与记账提交 ⇒ 有界；无 detached 线程/任务，因而无待 join 的生命周期。
pub fn sweep_idle(now_ms: u64) {
    let mut retired = Vec::new();
    for shard in &SHARDS {
        let mut guard = shard.lock();
        retired.extend(guard.maybe_sweep(now_ms));
        drop(guard);
    }
    // 归还系统在全部锁之外：块 drop 要还堆，不得压在任何分片锁内。
    drop(retired);
}

/// `release` 路径顺带的惰性维护触发：每 [`SWEEP_SAMPLE_EVERY`] 次归还才采样一次墙钟
/// （bd 5bdkl），采样命中且到期才跑一轮 [`sweep_idle`]。
fn maintain_idle() {
    maintain_idle_with(now_ms);
}

/// [`maintain_idle`] 的时源注入形态（生产只传 [`now_ms`]）。
///
/// 未命中采样窗直接返回：既不付 `SystemTime::now()`，也不读共享时戳那条 cache line。
fn maintain_idle_with(clock: impl FnOnce() -> u64) {
    let sample = SWEEP_SAMPLE_TICKS.with(|ticks| {
        let next = ticks.get().wrapping_add(1);
        if next >= SWEEP_SAMPLE_EVERY {
            ticks.set(0);
            true
        } else {
            ticks.set(next);
            false
        }
    });
    if sample {
        maintain_idle_at(clock());
    }
}

/// [`maintain_idle`] 的注入时钟形态（生产只经 [`maintain_idle`] 走真实墙钟）。
///
/// 未到期**只读**时戳（不写共享 cache line，比原 `fetch_max` 少一次 RMW）；到期才
/// CAS 抢本轮去重权，抢到才推进时戳并真跑一轮——时戳必须跟实际清扫走（bd umytn）。
fn maintain_idle_at(now: u64) {
    let last = LAST_SWEEP_PASS_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < SWEEP_INTERVAL_MS {
        return;
    }
    if LAST_SWEEP_PASS_MS.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err()
    {
        return; // 并发的另一个线程已抢到本轮
    }
    sweep_idle(now);
}

/// 清除所有 TLS 缓存和全局分片。
///
/// 主要用于测试清理，确保池状态干净。
pub fn clear() {
    // 清除 TLS
    TLS_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        for tier in &mut *cache {
            tier.clear();
        }
    });

    // 清除全局分片
    //
    // 记账与清扫时戳一并归零：分片与本线程 TLS 缓存已空。他线程 TLS 缓存不在此
    // 清理 ⇒ 这是测试/收尾口径（生产不调 clear）。
    // `DROPPED_OVER_BUDGET` **不归零**：它是单向观测面（丢了多少块是事实），且并行
    // 测试会各调 `clear()`——归零会让别的线程的读数凭空消失（实测踩过：断言偶发 0）。
    for shard_mutex in &SHARDS {
        let mut shard = shard_mutex.lock();
        for tier in &mut shard.tiers {
            tier.clear();
        }
        shard.bytes = 0;
        shard.last_sweep_ms = 0;
    }
    LAST_SWEEP_PASS_MS.store(0, Ordering::Relaxed);
    TLS_CACHE_BYTES.with(|b| b.set(0));
}

/// 池状态快照（bd a7snv 池可观测性：上界够不够在生产可读）。
///
/// **读侧逐分片求和**（8 分片 ≤ O(8) 逐片取锁，非热路径、零分配）——诊断/巡检
/// 面专用，**禁进借还热路径**（热路径的分片字节记账见 [`SHARD_BYTE_BUDGET`]）。
///
/// 两项字节面分开报（GH #681）：[`Self::shard_bytes`] 是全局硬掌管的预算，
/// [`Self::tls_bytes`] 是**本线程**的 TLS 配额（无全局账本）；进程上界按
/// [`max_retention_bytes`] 折算。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    /// 全局分片常驻字节合计（`Σ shard.bytes`——只统计经 `release` 入池的标准
    /// 容量块；TLS 缓存不计入，见 [`PoolStats::tls_bytes`]）。
    pub shard_bytes: u64,
    /// 全局分片常驻块数合计。
    pub shard_blocks: u64,
    /// **本线程** TLS 缓存字节（thread_local 各线程私有；其他线程的 TLS 不在
    /// 本读数——进程级 TLS 合计 = 各线程自报求和，无全局账本）。
    pub tls_bytes: u64,
    /// 因字节/块数上界被丢弃的归还款（进程累计，单向事实计数，`clear()` 不
    /// 归零——增量对账请取两次快照做差）。
    pub dropped_over_budget: u64,
}

/// 池状态快照（诊断读口）：调用即取各分片锁求和 + 读本线程 TLS 计数。
pub fn stats() -> PoolStats {
    let mut shard_bytes = 0u64;
    let mut shard_blocks = 0u64;
    for shard_mutex in &SHARDS {
        let shard = shard_mutex.lock();
        shard_bytes += shard.bytes as u64;
        shard_blocks += shard.tiers.iter().map(Vec::len).sum::<usize>() as u64;
    }
    PoolStats {
        shard_bytes,
        shard_blocks,
        tls_bytes: TLS_CACHE_BYTES.get() as u64,
        dropped_over_budget: DROPPED_OVER_BUDGET.load(Ordering::Relaxed),
    }
}

/// 串行化触碰全局池 static 的测试（`clear`/`release`/`alloc` 均是进程级共享状态）。
///
/// `clear()` 会把分片常驻字节抹零——若与「超预算丢弃」类断言并发，断言会凭空失效
/// （workspace 全量并行下实测偶发红）。`buffer` 模块测试也走本锁（见
/// [`test_serial_guard`]）：它同样调 `clear()`。
#[cfg(test)]
static POOL_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// 取池测试串行锁（跨模块共用；守卫存活期间独占全局池）。
#[cfg(test)]
pub(crate) fn test_serial_guard() -> parking_lot::MutexGuard<'static, ()> {
    POOL_TEST_LOCK.lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_tier() {
        assert_eq!(select_tier(100), Some(0));
        assert_eq!(select_tier(2048), Some(0));
        assert_eq!(select_tier(2049), Some(1));
        assert_eq!(select_tier(8192), Some(1));
        // bd vwl63：16KB 精确档（btls 16KiB 读窗不再 2× 落 32KB）
        assert_eq!(select_tier(10000), Some(2));
        assert_eq!(select_tier(16384), Some(2));
        assert_eq!(select_tier(16385), Some(3));
        assert_eq!(select_tier(32768), Some(3));
        // k16um：64KB 精确档（原 50000/131072 都落 128KB 层）
        assert_eq!(select_tier(32769), Some(4));
        assert_eq!(select_tier(65536), Some(4));
        assert_eq!(select_tier(50000), Some(4));
        assert_eq!(select_tier(65537), Some(5));
        assert_eq!(select_tier(131072), Some(5));
        assert_eq!(select_tier(200000), None);
    }

    /// k16um 验收判据①：`alloc(64KB)` 拿到精确 64KB 层块（不再向上吃 128KB），
    /// 且**归还后同块复用**。
    ///
    /// 池的真实语义（判据成立的前提）：归还进**本线程** TLS 层缓存（LIFO，
    /// ≤8 块/层/线程），下一次同线程 `alloc` **先弹 TLS** ⇒ 同块必然复用；
    /// 跨线程/分片路径不保证身份（Go `sync.Pool` 同样无身份保证）。
    ///
    /// 必须走 `release()` 归还池：直接 `drop()` 只把块还给**堆分配器**，下次
    /// `alloc` 是新鲜分配——地址是否相同纯属分配器 free-list 的巧合，并行负载
    /// 下必漂（2026-11-03 workspace 门禁红点实证：本地绿、并行红）。
    #[test]
    fn alloc_64k_request_lands_exact_tier() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let first = alloc(64 * 1024);
        assert_eq!(first.capacity(), 64 * 1024, "64KB 请求必须落精确 64KB 层（A2 错配修复）");
        let addr = first.as_ptr() as usize;
        release(first);

        // 归还后同线程再取：TLS 层缓存先弹 ⇒ 同块复用（无新鲜分配）。
        let second = alloc(64 * 1024);
        assert_eq!(second.capacity(), 64 * 1024);
        assert_eq!(second.as_ptr() as usize, addr, "64KB 层块必须可归还复用");
        release(second);

        // 连续取块（跨过 TLS 8 块上限 ⇒ 走分片 / 新鲜分配路径）：容量恒为 64KB；
        // 任何一次拿到 131072 即为「64KB 请求被重新路由到 128KB 层」的回归。
        for _ in 0..32 {
            let b = alloc(64 * 1024);
            assert_eq!(b.capacity(), 64 * 1024, "64KB 请求在任何取块路径上都必须精确 64KB");
            release(b);
        }
        clear();
    }

    #[test]
    fn test_alloc_default_size() {
        let buf = alloc(DEFAULT_SIZE);
        assert!(buf.capacity() >= DEFAULT_SIZE);
        assert!(buf.is_empty());
    }

    #[test]
    fn test_alloc_small() {
        let buf = alloc(64);
        assert!(buf.capacity() >= 2048);
    }

    #[test]
    fn test_alloc_huge() {
        let buf = alloc(256 * 1024);
        assert!(buf.capacity() >= 256 * 1024);
    }

    #[test]
    fn test_release_and_reuse() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let buf = alloc(DEFAULT_SIZE);
        let cap = buf.capacity();
        release(buf);

        let buf2 = alloc(DEFAULT_SIZE);
        assert_eq!(buf2.capacity(), cap);
        release(buf2);
        clear();
    }

    #[test]
    fn test_tls_cache_limit() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        for _ in 0..TLS_MAX_PER_TIER {
            release(alloc(DEFAULT_SIZE));
        }
        release(alloc(DEFAULT_SIZE));
        clear();
    }

    #[test]
    fn test_clear_empties_pools() {
        let _g = POOL_TEST_LOCK.lock();
        for _ in 0..5 {
            release(alloc(DEFAULT_SIZE));
        }
        clear();
        let buf = alloc(DEFAULT_SIZE);
        assert!(buf.capacity() >= DEFAULT_SIZE);
        release(buf);
    }

    #[test]
    fn test_default_size_constant() {
        assert_eq!(DEFAULT_SIZE, 8192);
    }

    #[test]
    fn test_multi_tier_operations() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        release(alloc(1024));
        release(alloc(4096));
        release(alloc(16384));
        release(alloc(65536));
        clear();
    }

    /// 全局池总池化块数（tier0）。
    fn shard_tier0_total() -> usize {
        SHARDS.iter().map(|s| s.lock().tiers[0].len()).sum()
    }

    /// 冻结惰性收缩（断言建立在「收缩不得插进来」之上）：分片时戳置 `MAX` ⇒
    /// `now - MAX` 饱和为 0，永不 since-due；维护门同置 `MAX`。`clear()` 会解冻。
    fn freeze_sweep() {
        LAST_SWEEP_PASS_MS.store(u64::MAX, Ordering::Relaxed);
        for shard in &SHARDS {
            shard.lock().last_sweep_ms = u64::MAX;
        }
    }

    /// 填满本线程 TLS 缓存（2×64 KiB = TLS_BYTE_BUDGET），并返回一块待归还块。
    fn quiet_block_and_full_tls() -> BytesMut {
        let b = alloc(TIER_SIZES[4]);
        let a1 = alloc(TIER_SIZES[4]);
        let a2 = alloc(TIER_SIZES[4]);
        release(a1);
        release(a2);
        assert_eq!(TLS_CACHE_BYTES.get(), TLS_BYTE_BUDGET, "TLS 配额应已填满");
        b
    }

    /// 直接往指定分片塞满 64 KiB 层（16 块 = 1 MiB = SHARD_BYTE_BUDGET）。
    fn fill_shard_with_64k(idx: usize) {
        let mut s = SHARDS[idx].lock();
        for _ in 0..(SHARD_BYTE_BUDGET / TIER_SIZES[4]) {
            s.tiers[4].push(BytesMut::with_capacity(TIER_SIZES[4]));
            s.bytes += TIER_SIZES[4];
        }
        assert_eq!(s.bytes, SHARD_BYTE_BUDGET, "分片 {idx} 应被字节预算填满");
    }

    /// ovbcn B0：home 片满时归还块迁入其余分片（不丢弃、计数不变）。
    #[test]
    fn release_migrates_when_home_shard_full() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        freeze_sweep();
        let b = quiet_block_and_full_tls();
        fill_shard_with_64k(0);
        SHARD_INDEX.store(0, Ordering::Relaxed); // home = 分片 0（已满）

        let dropped_before = DROPPED_OVER_BUDGET.load(Ordering::Relaxed);
        let blocks_before = stats().shard_blocks;
        release(b);

        assert_eq!(
            DROPPED_OVER_BUDGET.load(Ordering::Relaxed),
            dropped_before,
            "分片 0 满但其余片有空余 ⇒ 必须迁移，不得丢弃"
        );
        assert_eq!(stats().shard_blocks, blocks_before + 1, "块应落在某一分片内");
        assert_eq!(SHARDS[0].lock().tiers[4].len() * TIER_SIZES[4], SHARD_BYTE_BUDGET);
        let migrated = (1..SHARD_COUNT).any(|i| SHARDS[i].lock().tiers[4].len() == 1);
        assert!(migrated, "归还块必须迁入分片 1..7 之一");
        clear();
    }

    /// ovbcn B0：8 片全满才丢弃并计数，且每片/合计上界保持不变。
    #[test]
    fn release_drops_only_when_all_shards_full() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        freeze_sweep();
        let b = quiet_block_and_full_tls();
        for i in 0..SHARD_COUNT {
            fill_shard_with_64k(i);
        }
        SHARD_INDEX.store(0, Ordering::Relaxed);

        let dropped_before = DROPPED_OVER_BUDGET.load(Ordering::Relaxed);
        let before = stats();
        release(b);
        let after = stats();

        assert_eq!(
            after.dropped_over_budget,
            dropped_before + 1,
            "8 片全满的归还必须丢弃并计数（禁静默）"
        );
        assert_eq!(after.shard_blocks, before.shard_blocks, "全满时不得再入池");
        assert_eq!(after.shard_bytes, before.shard_bytes, "全满时字节账不得漂移");
        for (i, shard) in SHARDS.iter().enumerate() {
            let s = shard.lock();
            assert!(s.bytes <= SHARD_BYTE_BUDGET, "分片 {i} 超每片预算");
            assert!(s.tiers[4].len() * TIER_SIZES[4] <= SHARD_BYTE_BUDGET);
        }
        assert!(after.shard_bytes as usize <= SHARD_POOL_BYTE_BUDGET, "合计超 8 MiB 上界");
        clear();
    }

    #[test]
    fn test_shard_release_cap() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        // 冻结 sweep（分片时戳=MAX 时 now-last 饱和为 0），否则真实墙钟会在塞池
        // 中途触发减半，破坏钳制断言
        freeze_sweep();
        // 归还数远超全局容量上限（TLS 吸收 TLS_MAX_PER_TIER 个后余量进分片）
        let total = SHARD_MAX_PER_TIER * SHARD_COUNT + TLS_MAX_PER_TIER + 50;
        let bufs: Vec<_> = (0..total).map(|_| alloc(1024)).collect();
        for b in bufs {
            release(b);
        }
        let total = shard_tier0_total();
        assert!(
            total <= SHARD_MAX_PER_TIER * SHARD_COUNT,
            "全局池必须不超过分片数×每分片上限(实测{total}, 含并发污染)"
        );
        clear();
    }

    /// 池只回收「容量恰等于层大小」的块。
    ///
    /// 不足额块（Buffer::with_capacity / from_bytes / Frozen 写时 COW 转正的
    /// 任意容量 BytesMut）一旦入池，`alloc(tier)` 的调用方会拿到比层大小小的
    /// buffer（2026-10-20 实测：8KB 层混入 KB 级块，读窗口缩水）。修复=release
    /// 侧按 capacity == TIER_SIZES[tier] 过滤，本测试钉住该不变量。
    #[test]
    fn release_discards_off_size_blocks() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let off = BytesMut::with_capacity(3000);
        assert!(off.capacity() < DEFAULT_SIZE, "前置：3000 落在 tier1 区间但不是标准容量");
        release(off);
        let got = alloc(DEFAULT_SIZE);
        assert_eq!(got.capacity(), DEFAULT_SIZE, "不足额块不得入池（否则下游读窗口缩水）");
        release(got);
        clear();
    }

    #[test]
    fn maybe_sweep_halves_tiers() {
        // 独立分片（不碰全局池）⇒ 不需要 POOL_TEST_LOCK，也不受并行测试影响。
        let mut shard = Shard::new();
        for _ in 0..10 {
            shard.tiers[2].push(BytesMut::with_capacity(TIER_SIZES[2]));
        }
        let retired = shard.maybe_sweep(SWEEP_INTERVAL_MS); // now - last(0) >= 间隔 → 触发
        assert_eq!(shard.tiers[2].len(), 5, "sweep 必须把每层减半");
        assert_eq!(retired.len(), 5, "被裁下的块交回调用方（锁外 drop）");
        // 间隔内不重复触发：last 已被更新为 SWEEP_INTERVAL_MS
        for _ in 0..5 {
            shard.tiers[2].push(BytesMut::with_capacity(TIER_SIZES[2]));
        }
        assert!(shard.maybe_sweep(SWEEP_INTERVAL_MS * 2 - 1).is_empty(), "间隔未到不得收缩");
        assert_eq!(shard.tiers[2].len(), 10, "间隔未到不得收缩");
    }

    /// GH #480 验收①：推进注入时钟跑一轮维护，**每个**分片都到期收缩——不是只有
    /// 被归还撞上的那一片（旧形态：全局时戳 + 只扫当前片 ⇒ 一轮只收缩 1/8）。
    #[test]
    fn sweep_pass_reaches_every_shard_on_injected_clock() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        // 每片 10 块（记账同步写）：所有分片同一时钟起点 ⇒ 注入一个周期后全部到期。
        for shard in &SHARDS {
            let mut s = shard.lock();
            s.last_sweep_ms = 0;
            for _ in 0..10 {
                s.tiers[2].push(BytesMut::with_capacity(TIER_SIZES[2]));
                s.bytes += TIER_SIZES[2];
            }
        }

        sweep_idle(SWEEP_INTERVAL_MS);

        for (i, shard) in SHARDS.iter().enumerate() {
            let s = shard.lock();
            assert_eq!(s.tiers[2].len(), 5, "分片 {i} 未收缩 ⇒ 有分片拿不到清扫机会");
            assert_eq!(s.bytes, 5 * TIER_SIZES[2], "分片 {i} 记账未跟真实驻留同步");
        }

        // 分片级时戳持续生效：再推进一个周期，新插入块同样收缩（非一次性）。
        for shard in &SHARDS {
            let mut s = shard.lock();
            for _ in 0..5 {
                s.tiers[2].push(BytesMut::with_capacity(TIER_SIZES[2]));
                s.bytes += TIER_SIZES[2];
            }
        }
        sweep_idle(SWEEP_INTERVAL_MS * 2);
        for (i, shard) in SHARDS.iter().enumerate() {
            assert_eq!(shard.lock().tiers[2].len(), 5, "分片 {i} 第二个周期未再收缩");
        }
        clear();
    }

    /// GH #480 验收③：账本（`Shard::bytes`）、真实驻留与 `stats()` 读数三者同源；
    /// 收缩把块还回系统后不得留幽灵字节（否则上界会被永久占满）。
    #[test]
    fn stats_matches_shard_ledger_after_sweep() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        for &tier_size in &TIER_SIZES {
            // 批量借再整批还：TLS 只收得下前几块，余量必落分片。单块「借-还」回环
            // 会被 TLS LIFO 全额吸收 ⇒ 分片零驻留、断言空转。
            let bufs: Vec<_> = (0..40).map(|_| alloc(tier_size)).collect();
            for b in bufs {
                release(b);
            }
        }

        sweep_idle(u64::MAX / 2); // 远超任何分片时戳 ⇒ 全片到期

        let (mut ledger, mut resident, mut blocks) = (0usize, 0usize, 0usize);
        for shard in &SHARDS {
            let s = shard.lock();
            let here: usize =
                s.tiers.iter().enumerate().map(|(i, t)| t.len() * TIER_SIZES[i]).sum();
            assert_eq!(s.bytes, here, "账本与真实驻留分叉");
            ledger += s.bytes;
            resident += here;
            blocks += s.tiers.iter().map(Vec::len).sum::<usize>();
        }
        let s = stats();
        assert_eq!(s.shard_bytes as usize, ledger, "stats 字节读数必须与账本同源");
        assert_eq!(s.shard_blocks as usize, blocks, "stats 块数必须与真实驻留同源");
        assert_eq!(resident, ledger, "账本合计必须等于真实驻留合计");
        clear();
    }

    /// 总字节上界（bd f516k，分片记账形态）：每分片常驻 ≤ [`SHARD_BYTE_BUDGET`]
    /// （合计 ⇒ [`SHARD_POOL_BYTE_BUDGET`]），超限归还**被丢弃且计数可见**（禁静默累积）。
    /// **反向自检锚点**：删掉 `release` 里的 `shard.bytes + capacity <= SHARD_BYTE_BUDGET`
    /// 闸，本断言必红（驻留会越过每分片 1 MB）。
    ///
    /// 并发纪律：本 crate 的 `buffer` 模块测试也碰全局池（各自 `clear()`，不持本锁），
    /// 故断言只用「只会被外部行为**减小**」的读数 + `DROPPED_OVER_BUDGET` 的**增量**
    /// （该计数在 `clear()` 后不归零）——避免外部 `clear()` 把读数抹成 0 的偶发红。
    #[test]
    fn release_over_byte_budget_drops_and_counts() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        // 冻结 sweep（真实墙钟可能在塞池中途把驻留减半，破坏上界读数）
        freeze_sweep();
        let dropped_before = DROPPED_OVER_BUDGET.load(Ordering::Relaxed);

        // 64 KiB × 200 = 12.8 MB > 预算（按件上限 8 分片 × 64 块 = 32 MB 装得下，
        // 故只有字节上界能拒收 ⇒ 本用例钉的是字节面）。
        let bufs: Vec<_> = (0..200).map(|_| alloc(TIER_SIZES[4])).collect();
        for b in bufs {
            release(b);
        }

        let mut shard_bytes_total = 0usize;
        for (i, shard_mutex) in SHARDS.iter().enumerate() {
            let bytes = shard_mutex.lock().bytes;
            assert!(
                bytes <= SHARD_BYTE_BUDGET,
                "分片 {i} 常驻 {bytes} 字节超每分片预算 {SHARD_BYTE_BUDGET}"
            );
            shard_bytes_total += bytes;
        }
        assert!(
            shard_bytes_total <= SHARD_POOL_BYTE_BUDGET,
            "分片合计 {shard_bytes_total} 字节超分片总预算 {SHARD_POOL_BYTE_BUDGET}"
        );
        assert!(
            DROPPED_OVER_BUDGET.load(Ordering::Relaxed) > dropped_before,
            "超上界的归还必须留痕（禁静默丢弃）"
        );

        // 上界生效后热路径照常复用（不因拒收打崩）。
        let again = alloc(TIER_SIZES[4]);
        assert_eq!(again.capacity(), TIER_SIZES[4], "上界生效后仍须拿到足额块");
        release(again);
    }

    /// TLS 缓存的**单线程字节配额**（bd f516k）：TLS 层最多留住
    /// `TLS_BYTE_BUDGET / 层大小` 块，超限归还跳过 TLS 直进分片（不丢弃）。
    /// **反向自检锚点**：删掉 `release` TLS 臂的 `TLS_CACHE_BYTES + capacity <=
    /// TLS_BYTE_BUDGET` 条件，本断言必红（TLS 会留满 TLS_MAX_PER_TIER 块）。
    #[test]
    fn release_tls_byte_quota_skips_tls_over_budget() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let dropped_before = DROPPED_OVER_BUDGET.load(Ordering::Relaxed);
        // 128 KiB 预算 / 64 KiB 层 = 至多 2 块进 TLS（件上限 8 不再是有效边界）。
        for _ in 0..TLS_MAX_PER_TIER {
            release(alloc(TIER_SIZES[4]));
        }
        let tls_bytes = TLS_CACHE_BYTES.get();
        assert!(
            tls_bytes <= TLS_BYTE_BUDGET,
            "TLS 常驻 {tls_bytes} 字节超单线程预算 {TLS_BYTE_BUDGET}"
        );
        // 超配额的块不得静默消失：分片预算未满 ⇒ 全部收下，丢弃计数必须为零
        // （单向计数不受并行 clear() 影响，读增量口径）。
        assert_eq!(
            DROPPED_OVER_BUDGET.load(Ordering::Relaxed),
            dropped_before,
            "TLS 拒收的块必须落到分片，不得丢弃"
        );
    }

    // ── 池可观测性（bd a7snv）：stats() 读数与归还状态配平 ────────────────

    /// TLS 收满预算后余量落分片：`stats()` 的 `tls_bytes`（本线程精确）与
    /// `shard_bytes`（全局下界——分片会被并行测试归还污染，只断言增量下界）
    /// 各归其位；`dropped_over_budget` 走增量口径（`clear()` 不归零）。
    #[test]
    fn stats_reports_tls_and_resident_ledger() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        // 冻结 sweep（同 `test_shard_release_cap`：真实墙钟中途减半会破坏读数）
        freeze_sweep();
        let resident_before = stats().shard_bytes;

        // 3 块 64 KiB：TLS 预算 128 KiB 收前 2 块，第 3 块落分片（远低于分片
        // 字节预算 ⇒ 零丢弃）。
        let bufs: Vec<_> = (0..3).map(|_| alloc(TIER_SIZES[4])).collect();
        for b in bufs {
            release(b);
        }

        let s = stats();
        assert_eq!(s.tls_bytes, 2 * TIER_SIZES[4] as u64, "本线程 TLS 收 2 块（128 KiB 预算内）");
        assert!(
            s.shard_bytes >= resident_before + TIER_SIZES[4] as u64,
            "第 3 块必须落分片（resident {} ≥ {} + 64 KiB）",
            s.shard_bytes,
            resident_before
        );
        assert!(s.shard_blocks >= 1, "分片常驻块数随归还增长");
        assert_eq!(
            s.dropped_over_budget,
            DROPPED_OVER_BUDGET.load(Ordering::Relaxed),
            "stats 的 dropped 读数与丢弃计数同源"
        );

        clear();
        assert_eq!(stats().shard_bytes, 0, "clear 后分片常驻归零");
        assert_eq!(stats().shard_blocks, 0, "clear 后分片块数归零");
    }

    /// GH #681：多 OS 线程归还最大档块，进程聚合常驻（分片 + 各线程 TLS）不得越过
    /// 「分片预算 + 每线程 TLS 配额 × 线程数」；线程退出后其 TLS 不计入。
    /// **反向自检锚点**：把 TLS 收块也计入分片账、或放宽 TLS 配额，本断言必红。
    #[test]
    fn aggregate_retention_bounded_across_threads() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        // 冻结 sweep（真实墙钟中途减半会破坏上界读数）
        freeze_sweep();
        const THREADS: usize = 8;
        // 每线程 2 MiB：TLS 只收 1 块（128 KiB 配额 / 128 KiB 层），余量进分片。
        const BLOCKS: usize = 16;
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..BLOCKS {
                        release(alloc(TIER_SIZES[5]));
                    }
                    TLS_CACHE_BYTES.with(|b| b.get())
                })
            })
            .collect();
        let tls_total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();

        assert!(
            tls_total <= THREADS * TLS_BYTE_BUDGET,
            "各线程 TLS 合计 {tls_total} 超 {THREADS} × 128 KiB 配额"
        );
        let s = stats();
        assert!(
            s.shard_bytes as usize <= SHARD_POOL_BYTE_BUDGET,
            "分片常驻 {} 超分片预算 {SHARD_POOL_BYTE_BUDGET}",
            s.shard_bytes
        );
        assert!(
            s.shard_bytes as usize + tls_total <= max_retention_bytes(THREADS),
            "进程聚合常驻 {} 超台账上界 {}",
            s.shard_bytes as usize + tls_total,
            max_retention_bytes(THREADS)
        );
        // 线程退出即 drop 其 TLS 缓存；当前线程从未归还 ⇒ 本线程读数 0。
        assert_eq!(s.tls_bytes, 0, "主线程未归还，TLS 读数应为 0");
        clear();
        assert_eq!(stats().shard_bytes, 0, "clear 后分片常驻归零");
    }

    /// bd vwl63：16K 精确档。btls 读窗（`TLS_RECORD_READBUF` = 16 KiB）此前
    /// 2× 落 32K 档，加档后精确命中；相邻尺寸按「最小足以覆盖」向上取层。
    #[test]
    fn select_tier_hits_exact_16k_tier() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        assert_eq!(alloc(16 * 1024).capacity(), 16 * 1024, "16KiB 读窗必须精确命中 16K 档");
        assert_eq!(alloc(8193).capacity(), 16 * 1024, "8193 向上取进 16K 档");
        assert_eq!(alloc(16 * 1024 + 1).capacity(), 32 * 1024, "16385 向上取进 32K 档");
        clear();
    }

    /// 把去重时戳与全部分片时戳对齐到假时基（取在真实墙钟之上：并行未持锁的
    /// `release()` 走真实 `now_ms()`，其 `now - last` 饱和为 0 ⇒ 抢不到本轮、
    /// 也不写时戳，故不干扰本用例）。
    fn pin_sweep_clock(base: u64) {
        LAST_SWEEP_PASS_MS.store(base, Ordering::Relaxed);
        for shard in &SHARDS {
            shard.lock().last_sweep_ms = base;
        }
    }

    /// bd umytn 回归①：归还间隔 < 60 s 的持续触发下，60 s 周期必须**再次到期**。
    ///
    /// **反向自检锚点**：把 `maintain_idle_at` 的门改回 `fetch_max(now)`（时戳跟
    /// 触发尝试走），本断言必红——间隔 1 s 的持续触发下 `now - last` 恒为 1 s，
    /// 一轮都跑不起来（R5 实测：12/12 进程整生命周期只清扫过启动那一轮）。
    #[test]
    fn sustained_sub_interval_triggers_still_sweep_every_period() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let base = u64::MAX / 4;
        pin_sweep_clock(base);

        // 间隔 1 s 的持续触发，跨 3 个周期；`sweep_idle` 每跑一轮都会把分片时戳推到 now。
        let mut rounds = 0;
        for step in 1..=(3 * SWEEP_INTERVAL_MS / 1_000) {
            let now = base + step * 1_000;
            let before = SHARDS[0].lock().last_sweep_ms;
            maintain_idle_at(now);
            if SHARDS[0].lock().last_sweep_ms > before {
                rounds += 1;
            }
        }
        assert_eq!(rounds, 3, "间隔 1s 的持续触发跨 3 个周期必须跑满 3 轮（实测 {rounds}）");
        clear();
    }

    /// bd umytn 回归②：距上一轮**真实清扫**不足 60 s 的触发不得再跑一轮（去重不变），
    /// 且去重时戳不得被「触发尝试」推进。
    #[test]
    fn sub_interval_triggers_after_a_real_sweep_do_not_re_sweep() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let base = u64::MAX / 4;
        pin_sweep_clock(base);

        maintain_idle_at(base + SWEEP_INTERVAL_MS); // 第一轮真清扫
        let after_first = SHARDS[0].lock().last_sweep_ms;
        assert_eq!(after_first, base + SWEEP_INTERVAL_MS, "满一个周期必须真跑一轮");

        for step in 1..(SWEEP_INTERVAL_MS / 1_000) {
            maintain_idle_at(base + SWEEP_INTERVAL_MS + step * 1_000); // 59 次，每次 1 s
        }
        assert_eq!(
            SHARDS[0].lock().last_sweep_ms,
            after_first,
            "距上一轮不足 60s 的触发不得再跑一轮（去重必须保留）"
        );
        assert_eq!(
            LAST_SWEEP_PASS_MS.load(Ordering::Relaxed),
            base + SWEEP_INTERVAL_MS,
            "去重时戳只跟实际清扫走，不得被触发尝试推进"
        );

        maintain_idle_at(base + 2 * SWEEP_INTERVAL_MS);
        assert_eq!(
            SHARDS[0].lock().last_sweep_ms,
            base + 2 * SWEEP_INTERVAL_MS,
            "满下一个周期必须再跑一轮"
        );
        clear();
    }

    /// bd 5bdkl 回归①：惰性采样（每 N 次归还才取一次墙钟）下，60 s 周期仍按时触发。
    ///
    /// 每次归还墙钟只推进 1 s（远小于 60 s 周期）⇒ 只有采样窗能跨周期。5 分钟（=5 个
    /// 周期）内必须跑满 ≥3 轮：N=16 时实测 4 轮（采样点在第 1/17/33… 次，到期后每 64 s
    /// 一轮）。**反向自检锚点**：采样门恒假（清扫永不判定）时 rounds=0，本断言必红。
    #[test]
    fn lazy_sampling_still_sweeps_every_period() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let base = u64::MAX / 4;
        pin_sweep_clock(base);
        SWEEP_SAMPLE_TICKS.with(|t| t.set(SWEEP_SAMPLE_EVERY - 1));

        let mut rounds = 0;
        for step in 1..=300u64 {
            let now = base + step * 1_000;
            let before = SHARDS[0].lock().last_sweep_ms;
            maintain_idle_with(|| now);
            if SHARDS[0].lock().last_sweep_ms > before {
                rounds += 1;
            }
        }
        assert!(rounds >= 3, "5 分钟内必须跑满 ≥3 轮（实测 {rounds}）——惰性采样不得饿死清扫");
        clear();
    }

    /// bd 5bdkl 回归②：高频归还下时源调用次数必须显著下降（每 N 次才取一次墙钟）。
    ///
    /// **反向自检锚点**：把 `maintain_idle_with` 的采样门恒真（回到「每次归还都
    /// `SystemTime::now()`」的旧形态），本断言必红（1000 次归还 = 1000 次取时）。
    #[test]
    fn high_frequency_release_cuts_clock_samples() {
        let _g = POOL_TEST_LOCK.lock();
        clear();
        let base = u64::MAX / 4;
        pin_sweep_clock(base);
        SWEEP_SAMPLE_TICKS.with(|t| t.set(SWEEP_SAMPLE_EVERY - 1));

        let samples = Cell::new(0u32);
        for step in 1..=1000u64 {
            let now = base + step * 1_000;
            maintain_idle_with(|| {
                samples.set(samples.get() + 1);
                now
            });
        }
        let n = samples.get();
        let limit = 1000 / SWEEP_SAMPLE_EVERY + 1;
        assert!(n >= 1, "至少采样一次（否则清扫永不判定）");
        assert!(n <= limit, "1000 次归还只许采样 ≤ {limit} 次（实测 {n}）——旧形态是 1000 次");
        clear();
    }
}
