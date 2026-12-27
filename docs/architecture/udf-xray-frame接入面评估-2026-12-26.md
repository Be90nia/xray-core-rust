# udf 新件 × xray-frame 框架层接入面评估（2026-12-26）

> 归属：`udf-frame-非协议面接入清单-2026-12-26.md` 的框架层补充评估。命题：协议不能直接用 udf，但 xray-frame 是派生层（可含 Xray 语义、全部协议经它装配）——**udf 新件接进 xray-frame 即全协议生效**。逐面核实后给出真实边界。
> 红线遵守：`crates/udf-frame` 工作树零触碰（上游读法 = `git show origin/main:<path>`）；零 cargo。

---

## 0. 结论先行（协议全量生效路径的真实边界）

**框架层传导分两类，且只有一类成立**：

1. **白拿类（成立，U1 随 pin 全协议生效）**：FxScope 底座修复（#249 停机序）、ObjectPool 底座修复（#345）、cache 优化（#251/G18）、logx/shutdown 微清理——这些改在 udf 件内部、签名零变，xray-frame 组合包装层**零改动**即传导到全部协议的 spawn/缓冲/停机/日志路径。
2. **调度类（scope→basin 通用后端：**不成立**，三重结构性障碍，见 §2）**：basin 不能作为 scope 托管面的通用执行后端——协作取消语义破坏 ADR-0004 三档分词、ScopeLimits 三轴与 basin 参数映射不完整（双账本）、async 任务体需运行时桥接。调度类 udf 能力进协议的唯一路径 = **逐组件试点**（mux Gate 0 稿已立），不存在「一次接入全协议生效」的杠杆。

**两处前提修正**（对派单收益推算）：
- **Wake Gate 4× 不作用于 scope/FxScope 面**：`skeleton_infra::fx::FxScope` 底座 = **tokio JoinSet**（fx.rs:129-131 `tokio::runtime::Handle`/`Semaphore`/`oneshot`/`watch`/`task::JoinSet`，pin `01c5d106` 与 origin/main 同）；Wake Gate 是 `std_ext::scheduler` 驱动线程的优化（scheduler.rs:1420 Z Owner+Backup）。两件不同底座，FxScope spawn 路径吃不到 4×——Wake Gate 的本仓受益面仍是 geodata cron（接入清单面 2），不因框架层视角扩大。
- **「每连接任务类盆亲和」前提同样不成立**：连接 relay 是 async I/O 循环（零拷贝 vectored/copy loop），无池缓冲、无可下沉 CPU 段——与 mux 泵同判（U3 稿 §1.2 判据逐条过）。basin 对它的可能收益只剩 worker 粘滞（S2 式），而 S2 有 §2.3 的取消语义破坏问题。

---

## 1. 面 1：xray_frame::scope 托管面 → 类盆 executor 后端

### 1.1 现状符号落点

| 件 | 锚点（`crates/xray-frame/src/scope.rs`） |
|---|---|
| udf 底座包装 | 模块头(:5-33)：**组合包装** `skeleton_infra::fx::FxScope`（spawn 唯一托管口 + accepting 闸 + 三段排空）；`use`(:50) `AdmissionError, CancelSource, FxCounts, FxScope, ShutdownReport, Spawned, cancel_pair` |
| 三轴 limits 注入 | `ScopeLimits`(:114)、`apply(self, fx: FxScope) -> FxScope`(:152)、`ArmScope::with_limits` 经 `limits.apply(...)`(:320)、`ConnScope`(:600)、`ComponentScope`(:1343) |
| arm 域 | `ArmScope`(:238)：`fx: Arc<FxScope>`(:240) + 自有取消源(:241，#747 取消权归 xray-frame)；有界准入口 `try_spawn_tracked`(:363-367 注)、`spawn`(:381)、`drain` 排空(:431 udf `shutdown_timeout` 透传)、`cancel`(:457) |
| conn/component 域 | `ConnScope`(:543，fx:545)、`ComponentScope`(:1308，`scope: Arc<FxScope>`:1313)、`spawn`(:1362 fail-closed 回 AdmissionError) |
| 弱句柄 | `ScopeRef`(:1169，`inner: Weak<FxScope>`:1171)、`ScopeRef::spawn`(:1188) |
| 收割 | `reap_if_tracked_pressured`(:1143) |

### 1.2 「FxScope 加 basin 后端」的三重结构性障碍

| # | 障碍 | 证据与机理 |
|---|---|---|
| 1 | **取消语义破坏 ADR-0004 三档分词** | FxScope 停机三段 = close 闸 → **abort 在途**（tokio `AbortHandle` 硬断）→ 等净。basin 任务取消 = `request_cancel` **协作标志**（async_bridge.rs：闭包检查 `CancelToken` 才落 `CancelledCooperative`；闭包忽略则诚实落 Completed）。basin 后端无 abort 硬杀 ⇒ `cancel` 取消档与 `drain` 排空档的兜底语义**无法保持**；要保语义须改造每个连接任务体为逐轮协作检查 = 数据面任务体大改（逼近坑约束 ⑫ 禁区） |
| 2 | **ScopeLimits 双账本** | basin 自带 `worker_count`/`max_pending_tasks`/`metadata_budget`（ExecutorBuilder :1222/:1234/:1228）；ScopeLimits 三轴 = concurrency/pending/tracked。映射不完整：`pending` 可映射 basin 队列上界，但 `concurrency`（**并发任务数**）在阻塞池模型无对应物（worker 数≠并发任务数，队列上界≠在途上界）；自持计数 = **第二本账**，违反 §3.5.6 禁双账本。补齐需改上游 basin 加并发轴（新上游需求 + 三平台 CI 回路） |
| 3 | **async 任务体需运行时桥接** | basin 执行阻塞闭包（`Executor::submit<H,F,R>` :1624）；scope spawn 的是 `Future`。闭包内 `block_on` = 每盆一 runtime 的 S2 桥接（U3 稿 §4）——双调度器栈 + 盆 worker I/O 等待期空占，推广到全部每连接任务 = 每连接一个盆位或大量盆间迁移，K≤64 槽位在连接规模（百级并发）下不够 |

### 1.3 裁决

**不做 scope 层通用 basin 后端**（「opt-in feature/env 给 FxScope 换执行器」形态否决）。理由：障碍 1 是语义级破坏（ADR-0004 红线：三档分词禁混用），障碍 2 触发禁双账本纪律，障碍 3 使「每连接任务」粒度不可行。调度类 udf 能力进协议的唯一可行路径 = **逐组件试点**（现役 = mux Gate 0 稿；今后新组件过 U3 稿 §4.1 判据再立项）。域适配结论：arm 域每连接任务与 component 域长驻任务**都不适合** basin 后端（前者判据不成立，后者多为 I/O 定时循环）。

坑约束 ⑫ 豁免保持：不做通用后端 ⇒ 数据面逐包泵天然不受影响；任何未来逐组件试点仍须过 §3.5.6 ①/②类判定书面化。

### 1.4 收益推算修正（对派单「潜在最大杠杆」的回应）

杠杆不存在的原因：白拿类收益（§0 第 1 类）不依赖 basin；调度类收益前置条件（池亲和/可下沉 CPU 段）在连接 relay 路径不成立（§0 修正 2）；Wake Gate 不在此路径（§0 修正 1）。**量化推算无可给**——不是保守，是前提缺失；若未来 Gate 0 式实测证明 tokio work-stealing 迁移率是真实开销项（连接级任务迁移频率可测且显著），再按逐组件路径重评。

---

## 2. 面 2：xray_frame::pool（XrayBufPool/ManagedBufferPool）+ TieredByteBudget 接 ctx.pool()

### 2.1 现状符号落点

- 适配器：`crates/xray-frame/src/pool.rs`：`XrayBufPool`(:187，xray-buf 分层池外侧挂 udf 管理面记账)、`ManagedBufferPool`(:267+，外壳不持闲槽，只记 borrowed/watermark :333)、`prune_idle_with_clock` 派生件(:378-392)、per-class `SharedPoolRegistry`/`ObjectPool` 分池(:419/:444)、`resize`(:273 注双参形)。
- 装配点（ctx.pool 注入）：`crates/xray-cli/src/framework.rs`:874、`crates/xray-core/src/feature_framework.rs`:140、`crates/xray-frame/src/assembly.rs`:591。消费 = `AssemblyProbe` canary `require_pool`（CLAUDE.md §3.5.4）；协议插件零直接消费（已举证非缺口）。

### 2.2 接法评估：**ctx.pool() 不直接接 TieredByteBudget——依赖 U2 裁决，防双账本**

链路事实：`ctx.pool()` → `ManagedBufferPool`（借出记账壳）→ `XrayBufPool` → **xray-buf 分层池（自带 SHARD/TLS 账本）**。若在壳外再接 `TieredByteBudget` 记字节，同一份缓冲**两本字节账**（xray-buf 分片账 + 壳外 Tiered 账）⇒ 违反禁双账本。正确姿势：

- **U2 裁决先行**：U2 判「udf 换装」→ xray-buf 本地账本删除、TieredByteBudget 成为唯一字节账 ⇒ ctx.pool() 链路自动统一，装配点只需按 `MemoryPlan` 档位参数化 `TierSpec`（装配期一次，零热路径）；U2 判「本仓留任」→ ctx.pool() 维持现状（ManagedBufferPool 借出记账 + xray-buf 分片账），**不接** Tiered。
- #345 白拿（池借还正确性）与本面独立，随 U1 即全协议生效。
- per-class 池（pool.rs:419 多尺寸 class 分池）与 Tiered 多 participant 无关（#360 禁入，接入清单 §5.1）。

**波次**：U2 后。**工程量**：S（U2 换装时的装配参数化）/ 0（U2 留任时无动作）。**回退**：装配参数一行。

---

## 3. 面 3：xray_frame::budget × TieredByteBudget（框架层视角重评）

### 3.1 budget 模块实况（四件，语义互异）

| 件 | 锚点（`crates/xray-frame/src/budget/`） | 语义 |
|---|---|---|
| `plan::MemoryPlan` | plan.rs(:1-13)：一次探测（XRAY_MEM_LIMIT_MB → cgroup v2/v1 → meminfo）+ 一次派生，**无运行时重平衡** | 静态供给 |
| `inflight::InflightBudget` | inflight.rs(:1-13)：进程级 in-flight 字节预算，**async 等待式背压**（许可耗尽挂起） | 等待型 |
| `queue::QueueByteBudget` | queue.rs(:1-8)：共享队列字节账本，**入队前原子预扣、出队/丢弃归还，drop-newest 同步**（MASQUE 隧道/UDP 队列与 IPStack RX 同源，bd es91v） | 拒绝型·原子 |
| `coordinator::MemoryCoordinator` | coordinator.rs(:1-8)：每 Instance 身份化预留（`InstanceMemoryLimits` :19，generation close/rollback） | 代际预留 |

另：dispatcher `DispatchLinkBudget`（admission.rs，permit fail-fast，字节聚合账，GH #254）。

### 3.2 形态对照与裁决（修正接入清单「观察面」的对象与理由）

| 对照 | 同构度 | 裁决 |
|---|---|---|
| `QueueByteBudget` ↔ Tiered `try_take_for/give_back_for` | **高**（同为运行期 take/give 原子账本；差异 = 单/双桶聚合 vs participant 分层 reserve+elastic） | **不换**：queue 面是**每包级**热路径（入队前预扣），现单原子预扣比 Tiered 两层账（T0 全局确认步/T2 来源 CAS）更省；participant 分层在 queue 面无真实需求陈述。观察票挂起 |
| `DispatchLinkBudget` ↔ Tiered | 中（permit take/Drop-give 同构；差异 = 连接级低频、单预算无分层） | **观察票（本稿唯一新增可行方向）**：治理收益真实——多协议混部下单协议洪峰挤占全局连接额度（170 档被 vless 打满 → trojan 拒绝）；按协议类分 participant 可解。**不受 #344 Path B 裁决阴影**（那是池侧 idle-reserve 的高翻滚 churn 画像；link permit 是一次性 take/Drop-give，无翻滚）。性能收益趋零（连接级频率 Mutex 无劣势）⇒ 纯治理驱动，触发条件 = 真实挤占案例 + bd 票，挂 **U4 后** |
| `InflightBudget` ↔ Tiered | 低（async 等待背压 vs 拒绝型，语义互斥——queue.rs:6-8 同款「并列不合并」判据） | 不映射 |
| `MemoryPlan`/`Coordinator` ↔ Tiered | 低（静态供给/代际预留 vs 运行期分层账） | 不映射 |

**波次**：U4 后观察。**工程量**：观察票 S（触发后才立项，预估 M——DispatchLinkBudget 换装 + 按协议类 participant 映射 + ABBA）。

---

## 4. 面 4：accept/dispatch 装配路径可下沉点

`arm_builders`（`INBOUND_CTORS`/`OUTBOUND_CTORS` 纯数据表）→ `arm_registry.rs` 装配 `PluginRegistry`（构造即跑 deps 拓扑门）→ `lookup_inbound_builder`/`lookup_outbound_builder` 查表。**全部为启动期一次性行为**（build 时装配 + 每配置条目查一次表），非每连接热路径——**无可下沉点**（唯一「下沉」候选是把查表换 basin = 给低频查表加调度开销，负收益）。维持接入清单原判「低优先列出即可」，结论 = 无动作。

---

## 5. 最终清单：经 xray-frame，协议能间接用上的 udf 能力（协议全量生效路径）

| 档 | udf 能力 | 传导路径 | 生效条件 | 协议受益 |
|---|---|---|---|---|
| **已生效**（pin `01c5d106` 上已在传导） | FxScope 托管（生命周期集/三段停机/审计）、BoundedRegistry 审计环、ShutdownCoordinator、logx 三通道、SyncTtlCache（serveStale/hot_slot）、ObjectPool 底座、skeleton::lint | scope.rs/pool.rs/logging.rs/state_loop 组合包装 | 已合入 | 全协议：任务托管/停机/审计/缓冲/日志 |
| **U1 随 pin 白拿 → 全协议自动生效** | fx #249 停机序线性化、#345 池借还修复、#251 cache 预哈希+G18、logx/shutdown/retry 微清理 | udf 件内部修复，包装层零改动 | U1 pin bump | 全协议：停机可观测、缓冲借还正确性、dns/tls 缓存查询、重试编排 |
| **条件路径（逐组件，非全量）** | tiered_basin（Executor/AsyncBasinClient/PooledHandle）、TieredByteBudget（经 U2 裁决 → xray-buf） | mux Gate 0 试点稿；U2 影子比对稿 | 各稿判据通过 + 拍板 | mux（试点）/ 全协议数据面缓冲（若 U2 换装） |
| **U4 后观察** | Tiered participant 分层 → DispatchLinkBudget 协议类预算 | dispatcher admission | 真实挤占案例 + bd 票 | 多协议混部隔离 |
| **永不** | basin 化 scope 通用后端、数据面逐包泵调度迁移 | — | §1.3 三重结构性障碍 + 坑约束 ⑫ | — |

---

## 6. 波次插位与工程量汇总

| 面 | 裁决 | 波次 | 量 |
|---|---|---|---|
| scope→basin 通用后端 | **不做**（语义/双账本/桥接三障碍） | — | — |
| ctx.pool() × Tiered | 依赖 U2 裁决（换装时参数化 TierSpec；留任时零动作） | U2 后 | S/0 |
| budget 协议类分层（DispatchLinkBudget） | 观察票，触发条件已登记 | U4 后 | S（票）/M（触发后） |
| QueueByteBudget 换 Tiered | 不换（每包级热路径现形态更省） | — | — |
| 装配路径下沉 | 无下沉点（启动期一次性行为） | — | — |

**文档集一致性**：本稿修正接入清单两处口径——①面 1 观察对象从「DispatchLinkBudget 对照」扩正为「budget 四件对照，DispatchLinkBudget 观察票保留」；②§4.1 mux 前提修正已在此前编辑中落档。接入清单文首将加一行交叉引用指向本稿。

**红线核对**：ADR-0004 三档分词（§1.2 障碍 1 的否决依据）、GH #140（不涉）、vision splice（不涉）、坑约束 ⑫（豁免保持，§1.3）、禁双账本（§1.2 障碍 2 / §2.2）、#360 禁入（§2.2）、udf-frame 工作树零触碰（本稿全程 `git show origin/main` 只读）。
