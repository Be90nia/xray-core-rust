//! U2 xray-buf 账本影子比对 harness（bd 9j8v1 前置件；设计稿冻结稿执行）。
//!
//! 设计稿：`docs/architecture/udf-u2-账本影子比对设计稿-2026-12-26.md`（§3 形态 / §4 判据表，
//! 预登记后不得临跑改）。接入清单：`docs/architecture/udf-frame-非协议面接入清单-2026-12-26.md`
//! §3.2 面 9 / §4.2 形态差异表。
//!
//! 对照：xray-buf 分片账本（分片锁内普通加减 + TLS thread_local 配额，零新增原子）vs
//! udf `TieredByteBudget`（来源账本 CAS admit；LedgerMode 跑 T0=GlobalCap 与 T2=Aggregated，
//! T1=CounterOnly 为诊断对照仅在 T0/T2 分歧时补跑）。双 udf 臂（设计稿 §3）：
//!   ① 裸账本环 `udf_bare_{t0,t2}`：take/give 与 alloc/release 每块同构，隔离 D3 热路径差；
//!   ② ObjectPool 整池 `udf_pool_{t0,t2}`：acquire/归还池化语境端到端借还，与 alloc/release 对位。
//! #360 多 participant（`acquire_for`/`insert_for`）禁入（#344 裁决 RESERVE_PROTECTION_NOT_ESTABLISHED）。
//!
//! 场景（设计稿 §3 表）：
//!   S-a 单线程热循环：alloc→release 回环，TLS LIFO 全吸收 → 无争用下界；
//!   S-b 批式并发：`threads()` × BATCH=32（现 bench 同形态，75% 走分片锁）→ 争用主战场；
//!   S-c 窗占比扫档：TIER ∈ {2048,16384,65536} × TLS 配额压力 {25%,100%,400%}（工作集 =
//!       TLS_BYTE_BUDGET × pct；TLS_MAX_PER_TIER 与字节配额共同决定真实吸收分摊）。
//!
//! 判据（设计稿 §4 预登记；机器可读编码在 `tools/u2_shadow_criteria.py`，Rust 侧只产
//! 原始槽记录 + 计数器 + 守恒硬断言，判据数学单一来源在脚本，禁两处各算一套）：
//!   ① p50 借还开销：pairwise ABBA 交错（奇轮 [xbuf,udf,udf,xbuf]×2 / 偶轮反相
//! [udf,xbuf,xbuf,udf]×2），     轮内 4 槽取中位、10 轮中位的 median-of-medians；±3% 噪声带 +
//! 方向跨轮稳定；   ② 拒绝等价性：同压档 `dropped_over_budget` 增量 vs udf
//! rejected/dropped_overflow     增量；一臂丢另一臂不丢 → 先修 D1/D2 建模再重跑，禁直接裁决；
//!   ③ 失败路径可观测性：`attempts == granted + rejected` 守恒硬断言（见
//!     `BareState::check_conservation`）；
//!   ④ 治理能力 tie-break：平局归 udf（归一化纪律：性能不输即换，删本地副本优于留两套）。
//!
//! 跑法（U1 pin bump 后，独占测量窗）：
//! ```text
//! # 首编译（U1-ANCHOR 锚核对见各处注释与 REPORT 跑法手册）
//! cargo test --release -p xray-buf --features shadow-tiered --test tiered_shadow_bench --no-run
//! # 正式跑（JSONL 落盘 + stdout；--test-threads=1 串行触碰全局池）
//! U2_SHADOW_OUT=<jsonl 路径> cargo test --release -p xray-buf --features shadow-tiered \
//!     --test tiered_shadow_bench -- --nocapture --test-threads=1
//! # 判据（退出码语义见脚本 --help）
//! python tools/u2_shadow_criteria.py --input <jsonl 路径>
//! ```
//! 缺省（不开 `shadow-tiered`）：udf 臂零编译，只跑本文件 xbuf 侧读数面自检
//! `u2_shadow_self_check_xbuf`；`cargo test -p xray-buf` 零新增依赖编译面
//! （dev-dep 仅随测试目标构建，生产构建零触碰）。

// ===== 共享面（缺省编译）：全局池串行锁 + S-c 压力档换算 + xbuf 读数面自检 =====

use std::sync::Mutex;

use xray_buf::alloc::{
    SHARD_POOL_BYTE_BUDGET, TLS_BYTE_BUDGET, alloc, clear, max_retention_bytes, release, stats,
};

/// 全局池进程级串行锁：self-check 与（开 feature 时的）ABBA harness 互斥触碰
/// `clear()`/`release()` 共享的进程级 static。同文件内多个测试默认并行跑。
static POOL_LOCK: Mutex<()> = Mutex::new(());

/// S-c 压力档换算：目标工作集字节 = `TLS_BYTE_BUDGET × pct`（单线程配额窗），
/// 向上取整到至少 1 块（65536 档 25% 时不足一块 → 1 块，实际 50%，如实记录）。
fn sc_blocks(tier: usize, pressure_pct: usize) -> usize {
    (TLS_BYTE_BUDGET * pressure_pct / 100).max(tier) / tier
}

/// 判据②③的 xbuf 侧读数面自检（缺省编译即可跑，不依赖 udf 臂）：
/// 压力档换算、TLS 吸收记账、分片预算不变式、丢弃计数单向性。
#[test]
fn u2_shadow_self_check_xbuf() {
    let _g = POOL_LOCK.lock().expect("POOL_LOCK 未中毒");
    clear();
    let dropped0 = stats().dropped_over_budget;

    // 判据②横轴（预登记数值自检：改动即临跑改判据，禁）
    assert_eq!(sc_blocks(2048, 25), 16);
    assert_eq!(sc_blocks(2048, 100), 64);
    assert_eq!(sc_blocks(2048, 400), 256);
    assert_eq!(sc_blocks(16384, 25), 2);
    assert_eq!(sc_blocks(16384, 100), 8);
    assert_eq!(sc_blocks(16384, 400), 32);
    assert_eq!(sc_blocks(65536, 25), 1);
    assert_eq!(sc_blocks(65536, 100), 2);
    assert_eq!(sc_blocks(65536, 400), 8);

    // 借还回环 + 读数面
    let tls0 = stats().tls_bytes;
    // TLS 记数语义 = **驻存量**（release 入缓存 +，alloc 命中缓存 −），非累计吸收量。
    // 先整批持有 3 块（测试持有中，不在缓存、计数不动）再整批归还 → 驻存恰 3 块。
    // 交错「alloc/release×3」会把驻存读数钉在 1 块（每对借还净变化 0），确定性断言失败。
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(alloc(8192));
    }
    assert_eq!(
        stats().tls_bytes.saturating_sub(tls0),
        0,
        "持有中的块不计 TLS 驻存（缓存只在 release 入账）"
    );
    for b in held {
        release(b);
    }
    let s = stats();
    assert_eq!(
        s.tls_bytes.saturating_sub(tls0),
        3 * 8192,
        "TLS 吸收：3 块整批归还后本线程 TLS 驻存 3 块"
    );
    assert!(
        s.shard_bytes
            <= u64::from(u32::try_from(SHARD_POOL_BYTE_BUDGET).expect("预算 8 MiB < u32::MAX")),
        "分片常驻 ≤ SHARD_POOL_BYTE_BUDGET"
    );
    assert!(s.dropped_over_budget >= dropped0, "丢弃计数单向不减（clear 不归零口径）");
    assert_eq!(
        max_retention_bytes(4),
        SHARD_POOL_BYTE_BUDGET + 4 * TLS_BYTE_BUDGET,
        "进程常驻上界公式"
    );
    clear();
}

// ===== 门控面（#[cfg(feature = "shadow-tiered")]）：ABBA 测量体 =====

#[cfg(feature = "shadow-tiered")]
mod shadow {
    //! 测量体：Rust 侧只产「原始槽记录 + 计数器 + 守恒硬断言」；
    //! 判据数学（±3% 带/跨轮稳定/离散污染/平局归 udf）全部在
    //! `tools/u2_shadow_criteria.py` —— 单一来源，禁两处各算一套。

    use std::{
        io::{BufWriter, Write},
        sync::{
            Arc, Barrier,
            atomic::{AtomicU64, Ordering},
        },
        thread,
        time::Instant,
    };

    use skeleton_infra::{
        objpool::ObjectPool,
        tiered_budget::{ClaimSource, LedgerMode, TierSpec, TieredByteBudget},
    };
    use xray_buf::alloc::{
        SHARD_POOL_BYTE_BUDGET, alloc, clear, max_retention_bytes, release, stats,
    };

    use super::{POOL_LOCK, sc_blocks};

    // ---- 场景参数（设计稿 §3 表；判据常数在 tools/u2_shadow_criteria.py 未动）----
    // 测量协议修订 rev2（2026-12-28 PM 授权，仅采样时长 ×4/×200——场景定义、hold/release
    // 模式、RUNS/ABBA_GROUPS 不变）：原槽长 6µs~1ms 下 100µs 级抢占即毁 dispersion，
    // 放大后单槽 ≥0.3ms~数 ms，抢占占比 <10%。见 reports/2026-12-28-u2-measure/REPORT.md。
    const RUNS: usize = 10;
    /// 每轮每臂 ABBA 组数：2 组 × [A,B,B,A] ⇒ 每臂 4 槽/轮取中位。设计稿「10×3
    /// median-of-medians」的 ABBA 化承载：3 子样不满足反相对称，以 2×2 组同纪律。
    const ABBA_GROUPS: usize = 2;
    const ARM_XBUF: &str = "xbuf";
    const UDF_ARMS: [&str; 4] = ["udf_bare_t0", "udf_bare_t2", "udf_pool_t0", "udf_pool_t2"];

    // S-a 单线程热循环（TLS LIFO 全吸收 → 无争用下界）
    const TIER_SA: usize = 8192;
    const OPS_SA: usize = 200_000;
    const WARMUP_SA: usize = 2_000;
    // S-b 批式并发（现 bench 同形态：threads() × BATCH=32，75% 分片锁）
    const TIER_SB: usize = 8192;
    const BATCH: usize = 32;
    const CYCLES_SB: usize = 3_000;
    const WARMUP_CYCLES_SB: usize = 2;
    // S-c 窗占比扫档（TIER × TLS 配额压力档）
    const SC_TIERS: [usize; 3] = [2048, 16384, 65536];
    const SC_PRESSURE_PCTS: [usize; 3] = [25, 100, 400];
    const CYCLES_SC: usize = 24_000;
    const WARMUP_CYCLES_SC: usize = 8;

    // ObjectPool 整池臂形态（对照 xbuf 同层驻留面：TLS 8 块 + 分片 8×64 块量级）
    const POOL_MAX: usize = 1024;
    const POOL_IDLE_CAP: usize = 512;
    const POOL_WARMUP: usize = 64;
    const BARE_WARMUP: usize = 64;

    fn threads() -> usize {
        thread::available_parallelism().map(|n| n.get()).unwrap_or(8).clamp(1, 8)
    }

    /// JSONL 输出：stdout（`--nocapture` 可见）+ 可选文件（env `U2_SHADOW_OUT`）。
    struct Emitter {
        file: Option<BufWriter<std::fs::File>>,
    }

    impl Emitter {
        fn open() -> Self {
            let file = std::env::var_os("U2_SHADOW_OUT").map(|p| {
                BufWriter::new(std::fs::File::create(p).expect("U2_SHADOW_OUT 文件可创建"))
            });
            Self { file }
        }

        fn emit(&mut self, line: &str) {
            println!("{line}");
            if let Some(f) = &mut self.file {
                writeln!(f, "{line}").expect("U2_SHADOW_OUT 写入失败");
            }
        }

        fn flush(&mut self) {
            if let Some(f) = &mut self.file {
                f.flush().expect("U2_SHADOW_OUT flush 失败");
            }
        }
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "基准计时锚（测量本身，非数据面时限语义）：harness 专属登记点"
    )]
    fn time_ns(pairs: usize, op: impl FnOnce()) -> f64 {
        let start = Instant::now();
        op();
        start.elapsed().as_nanos() as f64 / pairs.max(1) as f64
    }

    fn median(mut xs: Vec<f64>) -> f64 {
        xs.sort_by(|a, b| a.partial_cmp(b).expect("计时值无 NaN"));
        let n = xs.len();
        if n % 2 == 1 { xs[n / 2] } else { (xs[n / 2 - 1] + xs[n / 2]) / 2.0 }
    }

    /// 一轮 ABBA：偶轮 [A,B,B,A]×2 / 奇轮 [B,A,A,B]×2（反相成对对冲顺序漂移）。
    fn abba_round(
        flipped: bool,
        xbuf_slot: &mut impl FnMut() -> f64,
        udf_slot: &mut impl FnMut() -> f64,
    ) -> (Vec<f64>, Vec<f64>) {
        let mut x = Vec::with_capacity(ABBA_GROUPS * 2);
        let mut u = Vec::with_capacity(ABBA_GROUPS * 2);
        for _ in 0..ABBA_GROUPS {
            if flipped {
                u.push(udf_slot());
                x.push(xbuf_slot());
                x.push(xbuf_slot());
                u.push(udf_slot());
            } else {
                x.push(xbuf_slot());
                u.push(udf_slot());
                u.push(udf_slot());
                x.push(xbuf_slot());
            }
        }
        (x, u)
    }

    /// 槽记录定位字段（emit_slot 参数收敛，避 too_many_arguments）。
    struct SlotRef<'a> {
        scenario: &'a str,
        tier: usize,
        pressure: Option<usize>,
        pair: &'a str,
        arm: &'a str,
        pairs: usize,
    }

    fn emit_slot(e: &mut Emitter, r: &SlotRef, round: usize, slot_idx: usize, ns: f64) {
        let pressure_field =
            r.pressure.map_or_else(String::new, |p| format!(r#","pressure_pct":{p}"#));
        e.emit(&format!(
            r#"{{"type":"slot","scenario":"{}","tier":{}{},"pair":"{}","arm":"{}","round":{},"slot":{},"pairs":{},"ns_per_pair":{:.2}}}"#,
            r.scenario, r.tier, pressure_field, r.pair, r.arm, round, slot_idx, r.pairs, ns
        ));
    }

    fn pressure_field(pressure: Option<usize>) -> String {
        pressure.map_or_else(String::new, |p| format!(r#","pressure_pct":{p}"#))
    }

    /// udf participant 槽位（单 participant 恒 0）。
    /// U1 锚漂移适配：pin 3d6aef91 的 participant 是 usize 槽位索引（非 &str/新类型）。
    fn udf_participant() -> usize {
        0
    }

    fn ledger_mode(arm: &str) -> LedgerMode {
        if arm.ends_with("_t2") { LedgerMode::Aggregated } else { LedgerMode::GlobalCap }
    }

    // ---- xbuf 臂 ----

    /// xbuf 臂状态：TLS/分片为进程全局；dropped 计数按轮取增量（`clear()` 不归零口径）。
    struct XbufState {
        dropped_last: u64,
    }

    impl XbufState {
        fn new(tier: usize, warmup_pairs: usize) -> Self {
            for _ in 0..warmup_pairs {
                let b = alloc(tier);
                release(b);
            }
            Self { dropped_last: stats().dropped_over_budget }
        }

        /// S-a 单线程交错回环（TLS LIFO 全吸收）。
        fn slot_single(&self, tier: usize, pairs: usize) -> f64 {
            time_ns(pairs, || {
                for _ in 0..pairs {
                    let b = alloc(tier);
                    release(b);
                }
            })
        }

        /// S-c 驻留批式：借满 blocks 块同时持有（压出配额窗），整批归还。
        fn slot_held(&self, tier: usize, blocks: usize, cycles: usize) -> f64 {
            let pairs = blocks * cycles;
            time_ns(pairs, || {
                // 持有容器预分配在计时窗外：每周期新建 Vec 会把堆分配/预热漂移
                // （pool 臂 blocks=2 实测 ~45ns/对，第 5 轮堆预热后阶跃）计入借还开销。
                let mut bufs = Vec::with_capacity(blocks);
                for _ in 0..cycles {
                    for _ in 0..blocks {
                        bufs.push(alloc(tier));
                    }
                    // BytesMut 的 Drop 是还堆不是还池——必须显式 release
                    for b in bufs.drain(..) {
                        release(b);
                    }
                }
            })
        }

        /// S-b 并发批式：每槽新线程组；线程内先预热 TLS（新线程 TLS 冷——不预热
        /// 会把新鲜堆分配计入计时，单向偏置 xbuf），双栅栏把 spawn/收尾挡在计时外。
        #[allow(
            clippy::disallowed_methods,
            reason = "基准工作线程：测试进程退出即回收，无托管面（测量本身）"
        )]
        fn slot_threads(&self, tier: usize, batch: usize, cycles: usize, threads_n: usize) -> f64 {
            let pairs = threads_n * cycles * batch;
            let barrier = Arc::new(Barrier::new(threads_n + 1));
            let mut handles = Vec::with_capacity(threads_n);
            for _ in 0..threads_n {
                let bar = Arc::clone(&barrier);
                handles.push(thread::spawn(move || {
                    for _ in 0..WARMUP_CYCLES_SB {
                        let mut bufs = Vec::with_capacity(batch);
                        for _ in 0..batch {
                            bufs.push(alloc(tier));
                        }
                        for b in bufs.drain(..) {
                            release(b);
                        }
                    }
                    bar.wait();
                    let mut bufs = Vec::with_capacity(batch);
                    for _ in 0..cycles {
                        for _ in 0..batch {
                            bufs.push(alloc(tier));
                        }
                        for b in bufs.drain(..) {
                            release(b);
                        }
                    }
                }));
            }
            barrier.wait();
            let start = Instant::now();
            for h in handles {
                h.join().expect("S-b 工作线程不 panic");
            }
            start.elapsed().as_nanos() as f64 / pairs as f64
        }

        fn dropped_delta(&mut self) -> u64 {
            let now = stats().dropped_over_budget;
            let d = now - self.dropped_last;
            self.dropped_last = now;
            d
        }

        fn counters_line(
            &mut self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
        ) -> String {
            let d = self.dropped_delta();
            format!(
                r#"{{"type":"counters","scenario":"{scenario}","tier":{tier}{},"arm":"{ARM_XBUF}","dropped_over_budget_delta":{d}}}"#,
                pressure_field(pressure)
            )
        }

        fn resident_line(
            &self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            threads_n: usize,
        ) -> String {
            let s = stats();
            format!(
                r#"{{"type":"resident","scenario":"{scenario}","tier":{tier}{},"arm":"{ARM_XBUF}","shard_bytes":{},"shard_blocks":{},"tls_bytes":{},"max_retention_bytes":{}}}"#,
                pressure_field(pressure),
                s.shard_bytes,
                s.shard_blocks,
                s.tls_bytes,
                max_retention_bytes(threads_n)
            )
        }
    }

    // ---- udf 臂①：裸账本环（隔离 D3 热路径差）----

    /// udf 裸账本环臂：take/give 与 alloc/release 每块同构；denied 本地计数与
    /// 预算指标交叉核对（判据②③数据源）。
    struct BareState {
        budget: Arc<TieredByteBudget>,
        denied: Arc<AtomicU64>,
        denied_last: u64,
    }

    impl BareState {
        /// U1-ANCHOR(TierSpec/TieredByteBudget)：构造形按设计稿 §1 锚点书写
        /// （`with_ledger_mode(total, tiers, mode)`(:282)；TierSpec 单 participant
        /// 保底 = 全预算，无 elastic 竞争面）。确切构造签名 U1 首编译核对，
        /// 漂移只修本函数与 `PoolState::new` 的构造点。
        fn new(arm: &str, total: usize, tier: usize) -> Self {
            // U1 锚漂移适配：pin 3d6aef91 的 TierSpec 是 struct（无 TierSpec::single），
            // 单 participant 保底 = 全预算 + 禁弹性（无弹性竞争面）；with_ledger_mode 直接返 Arc。
            let spec = TierSpec { reserved_bytes: total, elastic_enabled: false };
            let budget = TieredByteBudget::with_ledger_mode(total, &[spec], ledger_mode(arm));
            // 预热：CAS 路径 + 内部惰性初始化不进计时
            for _ in 0..BARE_WARMUP {
                if let Ok(source) = budget.try_take_for(udf_participant(), tier) {
                    budget.give_back_for(udf_participant(), source, tier);
                }
            }
            Self { budget, denied: Arc::new(AtomicU64::new(0)), denied_last: 0 }
        }

        fn take_give(&self, sz: usize) {
            // U1 锚漂移适配：give_back_for 需原样传回 admit 返回的 ClaimSource。
            if let Ok(source) = self.budget.try_take_for(udf_participant(), sz) {
                self.budget.give_back_for(udf_participant(), source, sz);
            } else {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
        }

        fn slot_single(&self, tier: usize, pairs: usize) -> f64 {
            time_ns(pairs, || {
                for _ in 0..pairs {
                    self.take_give(tier);
                }
            })
        }

        /// S-c 驻留批式：take×blocks 同时持有（预算 held 压至工作集），整批 give。
        fn slot_held(&self, tier: usize, blocks: usize, cycles: usize) -> f64 {
            let pairs = blocks * cycles;
            time_ns(pairs, || {
                // 来源随槽存档：give_back_for 需 ClaimSource 原样回卷（容器在计时窗外预分配）
                let mut sources: Vec<ClaimSource> = Vec::with_capacity(blocks);
                for _ in 0..cycles {
                    sources.clear();
                    for _ in 0..blocks {
                        match self.budget.try_take_for(udf_participant(), tier) {
                            Ok(source) => sources.push(source),
                            Err(_) => {
                                self.denied.fetch_add(1, Ordering::Relaxed);
                            },
                        }
                    }
                    for source in sources.drain(..) {
                        self.budget.give_back_for(udf_participant(), source, tier);
                    }
                }
            })
        }

        #[allow(
            clippy::disallowed_methods,
            reason = "基准工作线程：测试进程退出即回收，无托管面（测量本身）"
        )]
        fn slot_threads(&self, tier: usize, batch: usize, cycles: usize, threads_n: usize) -> f64 {
            let pairs = threads_n * cycles * batch;
            let barrier = Arc::new(Barrier::new(threads_n + 1));
            let mut handles = Vec::with_capacity(threads_n);
            for _ in 0..threads_n {
                let (b, d, bar) =
                    (Arc::clone(&self.budget), Arc::clone(&self.denied), Arc::clone(&barrier));
                handles.push(thread::spawn(move || {
                    bar.wait();
                    for _ in 0..cycles {
                        for _ in 0..batch {
                            if let Ok(source) = b.try_take_for(udf_participant(), tier) {
                                b.give_back_for(udf_participant(), source, tier);
                            } else {
                                d.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }));
            }
            barrier.wait();
            let start = Instant::now();
            for h in handles {
                h.join().expect("S-b 工作线程不 panic");
            }
            start.elapsed().as_nanos() as f64 / pairs as f64
        }

        /// 判据③守恒硬断言（设计稿 §4 预登记：attempts = granted + rejected）。
        /// U1-ANCHOR(指标族)：attempts/granted/rejected(:561-589) getter；
        /// 断言用原始返回值（同 getter 同型），整型宽度不作假设。
        fn check_conservation(&self, arm: &str) {
            assert_eq!(
                self.budget.attempts(),
                self.budget.granted() + self.budget.rejected(),
                "判据③ attempts=granted+rejected 守恒破坏（{arm}）"
            );
        }

        fn counters_line(
            &mut self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            let denied_now = self.denied.load(Ordering::Relaxed);
            let denied_delta = denied_now - self.denied_last;
            self.denied_last = denied_now;
            // U1-ANCHOR(指标族读数)：attempts/granted/rejected 以 Display 格式化为
            // JSON 字符串（usize/u64/u128 任一宽度均可，Python 侧 int() 解析）。
            format!(
                r#"{{"type":"counters","scenario":"{scenario}","tier":{tier}{},"arm":"{arm}","attempts":"{}","granted":"{}","rejected":"{}","denied_local_delta":{denied_delta},"conservation_ok":true}}"#,
                pressure_field(pressure),
                self.budget.attempts(),
                self.budget.granted(),
                self.budget.rejected()
            )
        }

        fn resident_line(
            &self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            format!(
                r#"{{"type":"resident","scenario":"{scenario}","tier":{tier}{},"arm":"{arm}","total":"{}","held":"{}","available":"{}"}}"#,
                pressure_field(pressure),
                self.budget.total(),
                self.budget.held(),
                self.budget.available()
            )
        }
    }

    // ---- udf 臂②：ObjectPool 整池（池化语境端到端借还）----

    #[derive(Clone, Copy)]
    struct PoolSnap {
        dropped_overflow: u64,
        constructed: u64,
        reused: u64,
        idle_bytes: usize,
        byte_budget: usize,
    }

    fn pool_snap(pool: &ObjectPool<Vec<u8>>) -> PoolSnap {
        let m = pool.metrics();
        PoolSnap {
            // U1-ANCHOR(core.dropped_overflow)：容量因计数住共享 PoolMetrics（pin :301
            // 文档「idle/借出/溢出丢弃」读数族）；字段路径 U1 首编译核对。
            dropped_overflow: m.core.dropped_overflow,
            constructed: m.constructed,
            reused: m.reused,
            idle_bytes: m.idle_bytes,
            byte_budget: m.byte_budget,
        }
    }

    /// udf ObjectPool 整池臂：单线程槽走 `acquire`（借用句柄 drop 归还），并发槽走
    /// `acquire_owned`（'static 句柄，每借还一轮一次 Arc 增删——udf 文档明示的
    /// 非零成本，如实计量，不豁免）。
    struct PoolState {
        pool: Arc<ObjectPool<Vec<u8>>>,
        snap_last: PoolSnap,
    }

    impl PoolState {
        /// U1-ANCHOR(with_tiered_byte_budget)：设计稿 §3「`ObjectPool<Vec<u8>>` +
        /// `with_tiered_byte_budget`（单 participant）」；形态对齐 pin 上
        /// `with_byte_quota(max, idle_cap, factory, budget, weight)` + participant
        /// 绑定，确切签名 U1 首编译核对，漂移只修本构造点。
        fn new(arm: &str, tier: usize) -> Self {
            // U1 锚漂移适配：pin 3d6aef91 无 ObjectPool::with_tiered_byte_budget——
            // 单 participant 构造路 = with_tiered_byte_quota(max, idle_cap, factory, budget,
            // participant: usize, weight)；budget 由 with_ledger_mode 直接返 Arc。
            let spec = TierSpec { reserved_bytes: SHARD_POOL_BYTE_BUDGET, elastic_enabled: false };
            let budget = TieredByteBudget::with_ledger_mode(
                SHARD_POOL_BYTE_BUDGET,
                &[spec],
                ledger_mode(arm),
            );
            let b2 = Arc::clone(&budget);
            let pool = Arc::new(ObjectPool::with_tiered_byte_quota(
                POOL_MAX,
                POOL_IDLE_CAP,
                move || Vec::with_capacity(tier),
                b2,
                udf_participant(),
                |v: &Vec<u8>| v.capacity(),
            ));
            // 预热：工厂直构 + 入 idle 槽，稳态复用路径不进计时
            for _ in 0..POOL_WARMUP {
                drop(pool.acquire());
            }
            let snap_last = pool_snap(&pool);
            Self { pool, snap_last }
        }

        fn slot_single(&self, pairs: usize) -> f64 {
            time_ns(pairs, || {
                for _ in 0..pairs {
                    drop(self.pool.acquire());
                }
            })
        }

        /// S-c 驻留批式：借满 blocks 件同时持有（idle 槽清空、预算压力面），整批归还。
        fn slot_held(&self, blocks: usize, cycles: usize) -> f64 {
            let pairs = blocks * cycles;
            time_ns(pairs, || {
                // 持有容器预分配在计时窗外（同 XbufState::slot_held，消除堆预热漂移）
                let mut owned = Vec::with_capacity(blocks);
                for _ in 0..cycles {
                    for _ in 0..blocks {
                        owned.push(self.pool.acquire());
                    }
                    owned.clear(); // Pooled Drop 归还池（idle 满则 dropped_overflow 计数）
                }
            })
        }

        #[allow(
            clippy::disallowed_methods,
            reason = "基准工作线程：测试进程退出即回收，无托管面（测量本身）"
        )]
        fn slot_threads(&self, batch: usize, cycles: usize, threads_n: usize) -> f64 {
            let pairs = threads_n * cycles * batch;
            let barrier = Arc::new(Barrier::new(threads_n + 1));
            let mut handles = Vec::with_capacity(threads_n);
            for _ in 0..threads_n {
                let (p, bar) = (Arc::clone(&self.pool), Arc::clone(&barrier));
                handles.push(thread::spawn(move || {
                    bar.wait();
                    let mut owned = Vec::with_capacity(batch);
                    for _ in 0..cycles {
                        for _ in 0..batch {
                            owned.push(p.acquire_owned());
                        }
                        owned.clear(); // Owned<T> Drop 归还池
                    }
                }));
            }
            barrier.wait();
            let start = Instant::now();
            for h in handles {
                h.join().expect("S-b 工作线程不 panic");
            }
            start.elapsed().as_nanos() as f64 / pairs as f64
        }

        fn counters_line(
            &mut self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            let now = pool_snap(&self.pool);
            let dropped = now.dropped_overflow - self.snap_last.dropped_overflow;
            let constructed = now.constructed - self.snap_last.constructed;
            let reused = now.reused - self.snap_last.reused;
            self.snap_last = now;
            format!(
                r#"{{"type":"counters","scenario":"{scenario}","tier":{tier}{},"arm":"{arm}","dropped_overflow":{dropped},"constructed":{constructed},"reused":{reused}}}"#,
                pressure_field(pressure)
            )
        }

        fn resident_line(
            &self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            let s = pool_snap(&self.pool);
            format!(
                r#"{{"type":"resident","scenario":"{scenario}","tier":{tier}{},"arm":"{arm}","idle_bytes":{},"byte_budget":{}}}"#,
                pressure_field(pressure),
                s.idle_bytes,
                s.byte_budget
            )
        }
    }

    /// udf 臂状态分发（裸账本环 / ObjectPool 整池）。
    enum UdfState {
        Bare(BareState),
        Pool(PoolState),
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SlotShape {
        /// S-a：单线程交错借还。
        Interleaved,
        /// S-c：驻留批式（借满 → 整批归还）。
        Held,
        /// S-b：线程组批式。
        Threads,
    }

    fn shape_of(scenario: &str) -> SlotShape {
        match scenario {
            "Sa" => SlotShape::Interleaved,
            "Sb" => SlotShape::Threads,
            _ => SlotShape::Held,
        }
    }

    impl UdfState {
        fn slot(
            &mut self,
            shape: SlotShape,
            tier: usize,
            pairs_single: usize,
            blocks: usize,
            threads_n: usize,
        ) -> f64 {
            match self {
                Self::Bare(s) => match shape {
                    SlotShape::Interleaved => s.slot_single(tier, pairs_single),
                    SlotShape::Held => s.slot_held(tier, blocks, CYCLES_SC),
                    SlotShape::Threads => s.slot_threads(tier, BATCH, CYCLES_SB, threads_n),
                },
                Self::Pool(p) => match shape {
                    SlotShape::Interleaved => p.slot_single(pairs_single),
                    SlotShape::Held => p.slot_held(blocks, CYCLES_SC),
                    SlotShape::Threads => p.slot_threads(BATCH, CYCLES_SB, threads_n),
                },
            }
        }

        fn counters(
            &mut self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            match self {
                Self::Bare(s) => s.counters_line(scenario, tier, pressure, arm),
                Self::Pool(p) => p.counters_line(scenario, tier, pressure, arm),
            }
        }

        fn resident(
            &self,
            scenario: &str,
            tier: usize,
            pressure: Option<usize>,
            arm: &str,
        ) -> String {
            match self {
                Self::Bare(s) => s.resident_line(scenario, tier, pressure, arm),
                Self::Pool(p) => p.resident_line(scenario, tier, pressure, arm),
            }
        }
    }

    /// 单个 pair（xbuf vs 一个 udf 臂）× 一个场景组的全量 ABBA 轮。
    struct PairCfg<'a> {
        scenario: &'a str,
        tier: usize,
        pressure: Option<usize>,
        arm: &'a str,
        /// S-a/S-c 单线程槽的每槽对数（S-b 忽略）。
        pairs_single: usize,
        /// S-c 每周期驻留块数（其他场景 0）。
        blocks: usize,
        warmup_pairs: usize,
    }

    fn run_pair(e: &mut Emitter, cfg: &PairCfg) {
        let pair = format!("{ARM_XBUF}_vs_{}", cfg.arm);
        let threads_n = threads();
        let shape = shape_of(cfg.scenario);
        let pairs_slot = if shape == SlotShape::Threads {
            threads_n * CYCLES_SB * BATCH
        } else {
            cfg.pairs_single
        };
        let sref = |arm: &'static str| SlotRef {
            scenario: cfg.scenario,
            tier: cfg.tier,
            pressure: cfg.pressure,
            pair: &pair,
            arm,
            pairs: pairs_slot,
        };

        let mut xb = XbufState::new(cfg.tier, cfg.warmup_pairs);
        let mut st = if cfg.arm.starts_with("udf_bare") {
            UdfState::Bare(BareState::new(cfg.arm, SHARD_POOL_BYTE_BUDGET, cfg.tier))
        } else {
            UdfState::Pool(PoolState::new(cfg.arm, cfg.tier))
        };

        for round in 1..=RUNS {
            let (xs, us) = abba_round(
                round % 2 == 0,
                &mut || match shape {
                    SlotShape::Interleaved => xb.slot_single(cfg.tier, cfg.pairs_single),
                    SlotShape::Held => xb.slot_held(cfg.tier, cfg.blocks, CYCLES_SC),
                    SlotShape::Threads => xb.slot_threads(cfg.tier, BATCH, CYCLES_SB, threads_n),
                },
                &mut || st.slot(shape, cfg.tier, cfg.pairs_single, cfg.blocks, threads_n),
            );
            for (i, v) in xs.iter().enumerate() {
                emit_slot(e, &sref(ARM_XBUF), round, i, *v);
            }
            for (i, v) in us.iter().enumerate() {
                let sr = SlotRef { arm: cfg.arm, ..sref(ARM_XBUF) };
                emit_slot(e, &sr, round, i, *v);
            }
            // 判据③：裸账本环臂每轮守恒硬断言（ObjectPool 臂计数走 dropped_overflow 交叉面）
            if let UdfState::Bare(b) = &st {
                b.check_conservation(cfg.arm);
            }
            e.emit(&st.counters(cfg.scenario, cfg.tier, cfg.pressure, cfg.arm));
            e.emit(&xb.counters_line(cfg.scenario, cfg.tier, cfg.pressure));
        }
        e.emit(&st.resident(cfg.scenario, cfg.tier, cfg.pressure, cfg.arm));
        e.emit(&xb.resident_line(cfg.scenario, cfg.tier, cfg.pressure, threads_n));
    }

    /// 正式 ABBA 影子比对（`--features shadow-tiered` 下才编译）。
    #[test]
    fn u2_shadow_abba_ledger_comparison() {
        let _guard = POOL_LOCK.lock().expect("POOL_LOCK 未中毒");
        let mut e = Emitter::open();
        e.emit(&format!(
            r#"{{"type":"meta","schema":1,"runs":{RUNS},"abba_groups":{ABBA_GROUPS},"threads_sb":{},"design":"udf-u2-账本影子比对设计稿-2026-12-26"}}"#,
            threads()
        ));
        // 干净开局；dropped_over_budget 为单向事实计数（clear 不归零），脚本用增量
        clear();

        for arm in UDF_ARMS {
            // S-a 单线程热循环
            run_pair(
                &mut e,
                &PairCfg {
                    scenario: "Sa",
                    tier: TIER_SA,
                    pressure: None,
                    arm,
                    pairs_single: OPS_SA,
                    blocks: 0,
                    warmup_pairs: WARMUP_SA,
                },
            );
            clear();
            // S-b 批式并发（现 bench 同形态）
            run_pair(
                &mut e,
                &PairCfg {
                    scenario: "Sb",
                    tier: TIER_SB,
                    pressure: None,
                    arm,
                    pairs_single: 0,
                    blocks: 0,
                    warmup_pairs: 0,
                },
            );
            clear();
            // S-c 窗占比扫档
            for &tier in &SC_TIERS {
                for &pct in &SC_PRESSURE_PCTS {
                    let blocks = sc_blocks(tier, pct);
                    run_pair(
                        &mut e,
                        &PairCfg {
                            scenario: "Sc",
                            tier,
                            pressure: Some(pct),
                            arm,
                            pairs_single: blocks * CYCLES_SC,
                            blocks,
                            warmup_pairs: blocks * WARMUP_CYCLES_SC,
                        },
                    );
                    clear();
                }
            }
        }
        e.emit(&format!(
            r#"{{"type":"done","scenarios":3,"arms":{},"udf_arms":["udf_bare_t0","udf_bare_t2","udf_pool_t0","udf_pool_t2"]}}"#,
            UDF_ARMS.len()
        ));
        e.flush();
    }
}
