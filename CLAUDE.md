# CLAUDE.md — Xray-core-rust 项目指南

> **给 OMP/AI 子代理 + 人类贡献者的"5 分钟上手"**
> **优先级**：本文件覆盖**全局** `AGENTS.md`（`C:\Users\Begonia\.omp\agent\AGENTS.md`）的本项目规则
> **必读对象**：所有 PM/子代理派单、新协作者、审计师

---

## 0. 项目一句话

**Xray-core-rust** = Go Xray-core **v26.12.22** Rust 复刻（起点 v26.9.9；**对拍裁定基准 = 26.12.22**，源码 `D:/Project/Xray-core` @ `cb0b20ee`，Go 仓已 checkout 到该 tag；上一轮基准 26.11.9 @ `676eaf66` 与更早基准 26.10.17 @ `92ccc939` 仅用于解释「上游改了什么」不得用于裁定；**2026-12-23 基准由 26.11.9 升到 26.12.22**，增量 = 97 commit / 640 文件 / +35519 −28506 ⇒ 该增量内的上游新增能力**按能力缺口单独登记，禁提前当本仓缺陷**），私有仓 `github.com/Be90nia/xray-core-rust`，master `ceb6a487`（`feature/framework` 领先 695 commit，`7b336a12` 实测），CI 10 门，32/32 协议全通，crates/ 下 804 个 `.rs` ≈ 36.4 万行 Rust，55 个 crate 条目（54 自建 + `udf-frame` 外部仓工作副本）。

---

## 1. 5 分钟上手

```bash
# 1. 构建（btls-sys 冷编坑——见 §6 踩坑；PROTOC/LIBCLANG 缺任一即构建/测试链挂）
cmd /c "set BORING_BSSL_ASSUME_PATCHED=1&& set BORING_BSSL_SOURCE_PATH=D:\Project\Xray-core-rust\target\boringssl-patched&& set PROTOC=D:/Project/tools/bin/protoc.exe&& set LIBCLANG_PATH=D:\Program Files\llvm\bin&& cargo build --release -p xray-cli"

# 2. 测试（CI 10 门宽门镜像）
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo doc --workspace --no-deps

# 3. 跑
./target/release/xray.exe run -c <config.json>
```

**工作流（高频用）**：
- `python tools/loopback_alloc_bench.py --tag <feature> --xray target/release/xray.exe --runs 3` —— 性能 baseline
- `cmd /c "set BORING_BSSL_ASSUME_PATCHED=1 && set BORING_BSSL_SOURCE_PATH=... && python tools/inject_btls_cache.py"` —— btls 冷编注入
- `bd create --title "..." --priority N --label audit` —— 新建 bd 票（前置 `export BD_IGNORE_SCHEMA_SKEW=1`）

---

## 2. 状态快照（2026-10-12 立项级审计——**历史快照，非当前状态**：其后 `feature/framework` 已累积数百 commit，评分与票面均过期）

| 维度 | 评分 | 报告 |
|---|---|---|
| 架构 | 3.8/5 | `docs/audit-架构-2026-10-12.md` |
| 性能 | 3.6/5 | `docs/audit-性能-2026-10-12.md` |
| 安全 | 3.4/5 | `docs/audit-安全-2026-10-12.md` |
| 规范（3 维合一）| 3.3/5 | `docs/audit-规范-2026-10-12.md` |
| 9 票架构审视（专项）| 4.3/5 | `D:/tmp/audit-bd-arch-report.md` |
| **综合** | **3.5/5** | `docs/audit-立项级别-2026-10-12.md` **GO-WITH-CONDITIONS** |

**当前活跃票面**：以 `bd list --status open` 实时输出为准（上表审计时点的票号 `6su8`/`2ktp`/`fzir`/`75rv`/`sf5b`/`syvm`/`mc11`/`akqh`/`8pne` 均已 CLOSED，快照不写死票号）。

**当前态（2026-11-06 审计轮，取代上表历史基线）**：多维终审 + 缺口台账 + 分维报告与修复交付曾落 `reports/audit-2026-11-06/`——⚠️ 2026-12-08 磁盘事故后该目录不在工作树上（未入 git），仅存历史引用；现状以 bd 票面 + `reports/2026-12-*` 批次审计报告为准；上表 2026-10-12 评分仅为立项级历史快照，不得作为现状依据。

---

## 3. 文档地图

| 文档 | 用途 |
|---|---|
| **`ARCHITECTURE.md`（在 `docs/`）** | **治理宪法**——MVVM 五层 + 八条原则 + 五阶段映射（必读）|
| **`docs/refs/`** | 治理输入（v1/v2/v3 裁决 + alloc-audit 报告）——**红线** |
| **`docs/benchmarks/baseline.md`** | 性能 baseline（loopback 154-167 MB/s + alloc/MB 2.15/2.22）|
| **`docs/parity/parity-matrix.md`** | **协议 × Rust 实现状态矩阵**（16 代理协议族 + 12 传输 + 安全栈，逐行 CI/interop 证据；bd 9q08b / GH #2 交付物 1/2）|
| **`docs/parity/optimization-ledger.md`** | **性能优化台账**（窗钉族四案 / 池化波 / btls 汇编 / xhttp CDN；四档分类：保留/需补证/需修正/建议移除；GH #2 交付物 3）|
| **`docs/parity/completion-report.md`** | **Go v26.11.9 对拍完成度总报告**（batch1-17 合入清单 / 31 票审计收口账 / GH 关闭清单 / 残余 8 票；GH #2 交付物 5）|
| **`docs/audit-*-2026-10-12.md`** | 立项级审计 6 份（架构/性能/安全/规范 + 综合 + 立项级）——**历史基线**，当前态以 `reports/audit-2026-11-06/` 为准 |
| **`reports/audit-2026-11-06/`** | **2026-11-06 审计轮产物索引**——⚠️ 12-08 磁盘事故后不在树上（未入 git，历史引用）；现状以 bd 票面 + `reports/2026-12-*` 批次报告为准 |
| **`bd list --status open`** | 当前活跃票面（label=audit/framework/standards 等）|
| **`docs/architecture/xray-frame-强约束插件模型-2026-10-23.md`** | **框架纪律核心**——三层定位 + 五层强制约束 L1-L5 + 协议坑约束表 12 条（造件/评审必读）|
| `docs/research/xray-frame-*.md` | 盘点底料：主仓 53 crate 能力盘点 / udf 机制差距 / 池化归 udf / DNS 面 / inbound-outbound 面（本地文档）|
| **`docs/architecture/xray-frame-udf功能域全景-2026-10-23.md`** | **udf 32 域全景 × 主仓覆盖对照**——udf 有什么/没什么/主仓哪些面能接管/10 个未接线高价值域/3 条反模式（造件选依托件前先查）|
|**`docs/architecture/xray-frame-深度融合战役计划-2026-10-26.md` · `xray-frame-masque-契约级任务书-2026-10-30.md`**|**在飞规划**（未完成）——当前唯一仍有效的框架规划文档|
|**`docs/architecture/xray-frame-masque-实施计划-2026-11-11.md`（bd 55yh7）· `xray-frame-xdrive-实施计划-2026-11-11.md`（bd hjtlk）**|**两条新能力的执行规划**（下游模型照此实施）——**核心是「现有件映射表」**（masque 23 行 / xdrive 28 行）：每行给出真实符号+路径+采用方式（直用/派生/提炼/新写+举证）+消费点；含「本仓已有不新写」清单（8 处 / 6 处）、架构归属判定（§3.5.5 三判据）、B0–B6 分批与每批可执行验收、工作量。**改动这两条能力前必须先读对应规划，禁凭印象新造机制**|
|`docs/architecture/adr/`|**ADR 目录**（37vjq 立）——架构归属裁决五节体（ADR-0001 池派生件 / ADR-0002 登记簿拆分）+ 批次公共 API 记账表；造件归属争议先查此目录|

---

## 3.5 三层定位与继承派生纪律（硬约束）

### 3.5.1 三层比喻（用户 2026-10-23 定调：udf 是地基，udf-frame 是骨架，xray-frame 是硬装血肉）

| 层 | 载体 | 定位 | 边界 |
|---|---|---|---|
| **地基** | `udf-frame` 仓的 `skeleton`（契约层，零依赖）/ `skeleton-infra`（实现层）/ `std-ext`（十三域散件） | 零业务语义的**地基**：机制、契约、标准件、踩坑沉淀 | 不含任何 Xray 语义；不引业务类型 |
| **骨架** | `udf-frame` 仓整体（独立仓 `github.com/Be90nia/udf-frame`，跨项目复用） | **骨架**：机制/契约/规范的整理与演进场所，给派生层装 | 不含 Xray 语义；不做产品装配 |
| **硬装血肉** | 主仓 `crates/xray-frame`（装配与插件骨架）+ 各 `xray-proxy-*` / `xray-app-*`（Xray 特有） | Xray 特有的**硬装血肉**：协议插件、装配、硬连接入 | 依赖骨架与地基；**禁复制骨架已有的功能**（§3.5.2） |

**依赖方向单向**：硬装血肉 → 骨架 → 地基。反向只走**提炼回路**：血肉里的通用件提炼上浮骨架/地基 → udf 发版 → 血肉换依赖并删本地副本。**revision 钉死（issue #68，2026-11-18）**：主仓对 udf 走 **path 依赖**（`crates/udf-frame/*`，整目录被 `.git/info/exclude` 排除在工作树外），`Cargo.lock` **只记 `path`、不记 commit**——消费 revision 钉在仓库根 **`.github/udf-frame.rev`**（单行 40-hex 全 SHA）；CI `fetch-udf` action 按 pin fetch 并硬校验 HEAD==pin（缺失/坏格式/不等一律 fail-closed），校验件 `crates/xray-conf/tests/udf_rev_anchor.rs` 比对工作副本 HEAD vs pin，两侧同源真校验（bd jyjko；CI-SKIP 缺口已收口 bd yyoy9）。**main 最新不再进 required CI**——由 `udf-canary.yml` 每日独立测试（`continue-on-error` 非阻断；**⚠️ 2026-11-23 核实：该 workflow 只存在于 feature 分支，GitHub 的 schedule 只从 default 分支触发 ⇒ 每日 canary 实际从未执行**，上游红绿暂以 `gh api repos/Be90nia/udf-frame/actions/runs` 为准，见 bd Xray-core-rust-b4idb）；更新 pin 必须走人工流程（验证上游全绿 → 改 pin → 本地锚测试+全门 → PR），见 `docs/ops/udf-frame-pin.md`。

### 3.5.2 禁重复造轮子（评审打回项）

1. **造件前必查三处**：udf 三 crate（地基+骨架）→ 主仓 `crates/xray-frame` → 主仓既有 crate 是否已有同功能件。查法：serena-cli 查符号与 API 面（禁凭印象写"这个 udf 没有"）。
2. **udf 已有等价功能时，只允许三种做法**：
   - **直接用**（A 类接线）
   - **继承派生**（B 类：实现 udf 契约 / 组合其组合件——如 `impl PoolManaged` + `PoolBase` 公共逻辑白拿）
   - **回灌提炼**（C 类：件成熟后提炼上浮 udf，再换依赖删本地副本）
   - **禁止**：在主仓复制一份同类实现（"我先写着，以后再说"= 打回项）。
3. **确需例外**（语义/性能/红线冲突）：件头必须写一行「udf 为什么不适用」的判定 + 标注提炼候选（`udf-promotion-candidate` 注释），并经 review 认可。
4. **审计口径**：任何"新增功能"类改动，review 必查"udf 是否已有等价件"；命中重复即打回。
5. **常用白拿清单**（免得重新发明——核对最新签名以 udf 源码为准）：
   - 池化：`skeleton::pool::PoolManaged`（resize/metrics/subscribe_audit 三挂点）｜`skeleton_infra::pool::PoolBase`（校验/水位线/审计环/溢出计数/借还记账）｜`ThreadPool`（core/max/queue_cap、零自旋、优雅缩容）｜`RejectPolicy` 四件套（Abort/CallerRuns/Discard/DiscardOldest）｜`skeleton_infra::memgov::{MemoryPool, BoundedRegistry, CountingAllocator, LeakGuard}`
   - 异步与停机：`skeleton_infra::fx::FxScope`（spawn 唯一托管口）｜`skeleton_infra::shutdown::ShutdownCoordinator`（注册窗+编排窗+超时/panic 隔离）｜`xray_frame::scope::ComponentScope`（**组件 scope 持有件唯一形态**，ADR-0004：`new`/`with_limits`/`spawn`/`close_gate`/`drain`/`in_flight`/`counts`/`fx_scope`/`live_refs`；**三档各一词、禁混用**：`close_gate` 关闸档 / `cancel` 取消档（`ArmScope`/`ConnScope`：关闸 + 发协作取消 + 级联子 scope）/ `drain` 排空档；`close` 一名**不用于任何 scope 持有件**（2026-12-02，设计 #747）；Drop 不作中止保证；禁自引用环 / 双账本 / 绕过自造）｜`xray_frame::scope::ArmScope`/`ConnScope`（arm→conn 父子级联：子源弱登记在父、父 `cancel()` 直取消子源——不经监视任务；登记/注销 O(1) 槽位表）｜`xray_frame::scope::ScopeLimits` + `xray_frame::limits::domain_limits()`（三轴有界准入 `concurrency`/`pending`/`tracked` **各自独立、禁坍缩成一个 max_tasks**；容量拒绝回 typed `AdmissionError`，**禁**折成闸关 `Closed`、禁 panic、禁静默；上限值经 env `XRAY_FRAME_SCOPE_LIMITS`（`域.轴=正整数,…`），写错即由启动入口走 Err 通道拒起；机制件，缺省全不限，策略值待拍板。**域与生产覆盖面（2026-12-03 独立评审更正）**：`arm` 域 = 入站臂的 accept 泵 + **每连接任务** + 插件长驻任务**同账**（`arm.max_concurrency` 过小会被长驻任务饿死连接）；`component` 域 = 走 `ComponentScope`/`ScopeRef` 的组件账本（transport listener 等）；**`conn` 域当前零生产消费方（预留）**——生产每连接任务现落 arm/component 域；Observatory / Stats 与自持裸 `FxScope::new()` 的 handler 不在三域内；`max_pending`/`max_tracked` 只约束有界准入口（经 `compat::spawn_reaping` 旧口的站点不受这两轴约束）。接线归后续票，见 bd）｜`xray_frame::scope::ScopeRef`（`ComponentScope::downgrade()` 的**弱引用句柄**：任务住在本账本里时**只准传它**，禁把 owner 强引用带进任务体＝自引用环；spawn 失败回 typed `AdmissionError`（`Closed` = 闸关，`PendingFull`/`TrackedFull` = 容量触顶，`NoRuntime` 单列），fail-visible）
   - 日志观测：`skeleton_infra::logx`（唯一入口 + `mask_secrets`）｜`log-embed` 埋点规范（target `xray_frame::<域>`）
   - 缓存/重试/调度/时钟：`std_ext::cache::{LruCache, TtlCache}`（⚠️ **单线程 `&mut self`**，并发面另批）｜`std_ext::retry::{RetryPolicy, retry, retry_if, Sleeper}`｜`std_ext::scheduler::Scheduler`（after/every/close/`panic_count`/优雅 join）｜`skeleton::clock::{Clock, MockClock}`
   - 配置/JSON：`skeleton::config::{ConfigPort, EnvSource, StdEnv, MockEnv}`｜`skeleton_infra::config::ConfigFile<C>`（`config-json`/`config-toml` feature：分层折叠 `layer`/`default_layer`/`file_layer` + `load`/`save`，真相不静默丢）｜`skeleton_infra::parse_mock`（解析测试替身）
   - 契约与测试替身：`skeleton::{Reducer, Store, EffectBuf, JournalPort, Driver, Subscription}`｜`skeleton_infra::compose::combine`｜`skeleton_infra::testing::{TestStore, ScriptedRuntime}`（已消费：xray-frame `state_loop` reducer 契约测试 2026-10-31 D5 接线；`MockEnv` 实体住 `skeleton::config` 契约层，测试消费）｜`parse_mock` 归零不接：主仓零 `JsonPort`/`SqlDialectPort`/`MarkdownPort` 采用方（无注入缝；接缝需生产代码改端口依赖=新抽象）

### 3.5.2.1 查法：符号级检索（可直接抄的命令，**禁整读 >500 行的大文件**）

> 查「这个符号在哪 / 函数体是什么 / 改了影响谁」——**先符号级，再行号**，别用 grep 抓几百行回来自己拼。

**① 图谱（最优先，本仓已接）**
```bash
codebase-memory-mcp cli search_code --project=D-Project-Xray-core-rust --query="CacheController upsert find_records"
codebase-memory-mcp cli get_code_snippet --project=D-Project-Xray-core-rust --qualified_name="crates/xray-core/src/inbound.rs::spawn_unix_inbound"
```

**② serena-cli（LSP 后端，按名寻址；PATH 失败就用绝对路径 `D:/Program Files/serena-cli/serena-cli.exe`）**
```bash
serena-cli warm rust                                                    # 先热身（参数是语言名，不是文件）
serena-cli overview <FILE>                                              # 顶层符号列表（禁 read 整文件）
serena-cli symbol-body <FILE> <SYMBOL>                                 # 按名取函数体（免行号往返）
serena-cli edit-context <FILE> <SYMBOL>                                # 改前一次拿齐 body+callers+doc+tests
serena-cli find-referencing-symbols <FILE> <LINE> <COL>                # 改前影响面（行号 1-based 含端）
serena-cli diagnostics <FILE> --wait-gen 1                             # 收尾验证
serena-cli undo                                                        # 改坏了回滚（事务级）
```
写入类：`replace-body <FILE> <SYMBOL> --with <NEW>`（**整符号替换**，`--with` 必须给完整新体）；`insert-text-after-symbol <FILE> <SYMBOL> <TEXT>`（`TEXT` 是**位置参数**）；行级三件套才可用 `--expected-hash`。

**③ 硬纪律（踩过的坑）**
- 行号一律 **1-based 含端**（传 0 是用法错误）；`def/refs` 用的是**行:列**，按名取位置用 `symbol-body`/`edit-context`。
- `--with` / 多行文本**一律走临时文件**（`--with "$(cat 文件)"`）：内容含 `'`/`"` 时内联引号必炸；`cat` 到空文件会把整个符号**静默清空** → 下笔前 `cat 文件 | wc -c` 验非空，改完**回读核对**。
- `replace-body` **连 doc 注释一起换**（想只换函数体就把原 doc 抄进 `--with` 开头）；rust intra-doc link（`` [`x`] ``）过写门会被吃成 `[]` → 换体后回读 doc 区核对。
- `insert-text-after-symbol` 落点可能锚偏 → dry-run 的 `end_line` 与定义行核对不一致就别应用，改走 `insert-at-line` + `--expected-hash`。
- 大文件（`inbound.rs` 5000+ 行）**先 `overview` 再按名取体**；一次 grep 抓几百行 = 白烧 token。

**④ 仍然手写 read/grep 的场合**：跨仓（Go 源码在 `D:/Project/Xray-core`，LSP 不覆盖）、markdown/JSON 配置、proto 文件、纯文本片段。

### 3.5.3 分层纪律边界

- **地基/骨架不引 Xray 类型**（提炼判据：零 xray 类型 = 全泛型/trait）——这是血肉能上浮的前提
- **udf-frame 只放「大部分软件框架通用」的功能；xray-frame 是我们项目的框架**（用户口供 2026-10-23）——**带领域方向的件不进 udf-frame**（即使零 xray 类型）：网络（accept 循环纪律 `accept_policy.rs` 留主仓 xray-transport）/文件/加密/协议等方向件，留主仓最近消费方；udf 只收无方向进程级机制（cache/retry/clock/id/logx/compose 族）
- **血肉不复制骨架功能**（§3.5.2）；需求差异用**组合/特化**解决，不靠复制
- **骨架不感知血肉**（不因某协议需求污染地基语义）
- **改 udf 仓走提炼回路**：独立 PR + CI 三平台绿 + xray-frame 换依赖复测 32/32
- **新功能一律长在框架上（用户口供 2026-10-30 · 硬约束）**：新增能力**不得在框架之外开发** —— 机制落 `udf-frame`（地基/骨架，零 xray 语义）或 `xray-frame`（派生层，可含 xray 语义），协议/应用 crate 只允许留**薄适配**（接线 + Xray 特有语义）。
  - 判据：新功能是否需要被多个协议/场景复用？→ 是 → 机制进 xray-frame；是否零 xray 语义且进程级通用？→ 是 → 进 udf-frame（走提炼回路）。
  - 禁：在 `xray-app-*` / `xray-proxy-*` / `xray-transport-*` 里自造机制再让别的协议来抄；禁把机制留在只有它自己在用的 crate 里。
  - 落地顺序：先在 xray-frame 落机制件（能力句柄挂 `PluginContext`）→ 协议 crate 只调框架 API → 通用部分按 §3.5.4 提炼上浮 udf。
  - 例外：纯协议 wire 语义（字节序/加解密/握手格式）与 Go 对拍差异修正，**留在协议 crate**（属内容不属机制），但必须走 §3.5.2 查重。

### 3.5.4 归一化面（主仓已自造、但属通用件 → **必须提炼回 udf**，主仓不得留副本）

这些是"血肉里已长出的通用骨架"——按 §3.5.2 纪律，它们**不该待在主仓**，应提炼上浮 udf 后主仓换依赖删本地副本：

| 面 | 主仓现状 | 归一化目标 | 备注 |
|---|---|---|---|
| **JSON 工具壳** ✅ 已归一化（P1-9） | 实体机制（RFC 8259 严格解码 / 注释容忍 / 64MiB 输入上限 / 行列位置错误）已上浮 udf `std_ext::json`（`decode`/`decode_str`/`decode_slice` + `JsonMode`）；主仓 `xray-conf/src/json.rs` 只剩 Xray 语义薄壳：4 个 `decode_json*` 按 env 切 strict 后转调 udf | ——（已完成，无剩余动作） | Go 兼容的**序列化**语义（`serial.rs` `to_json_string` 的 `JSONMarshalWithoutEscape` + 4 空格缩进）属 Xray 特有，**留主仓** |
| **配置 lint 阶段编排** ✅ 已归一化（bd bx7my 上浮 udf `skeleton::lint`；udf `n539c` W7） | `xray-conf/src/lint.rs` 只剩 Go 语义窗口层（335 行降为窗口层）：`pub use skeleton::lint::LintStage`，`register_stage`/`clear_stages`/`registered_stages`/`post_process` 全部一行转调 udf（「阶段在锁外执行」纪律随机制上浮） | 编排机制零 xray 语义（与 `JournalPort`/`ConfigPort`/`ShutdownCoordinator` 同族），已按 §3.5.3 提炼回路上浮 | 阶段内容（Xray 配置语义）留主仓；bd d95us「留仓至 P4」裁决已被 bx7my 上浮取代 |
| **日志 Handler 分发 + 双写** ✅ 已归一化（P1-10-b） | 旧 `HANDLERS` 扇出 + tracing 双写已删；主仓 `xray-common/src/log/mod.rs` 收敛为 udf `logx::ChannelRegistry` 单入口：general/access/dns 三通道，`register_channel` 装配期注册（同通道二次注册 fail-visible），`Channel`/`ChannelSink` re-export，便捷入口 `debug`/`info`/`warning`/`error` 只走 general 通道 | ——（已完成；udf 侧多通道 sink 缺口已由 udf `2f586c1` 补上并被主仓消费，原「单 sink 缺口」警示作废） | Go 级别名（`Severity::as_str`）与 Go 消息语义留主仓 |
| **配置装配** | `xray-conf`：`confloader.rs:18 load_file`/`serial.rs:185 merge_configs`+`:211 build_config`/`protocols.rs:35`（各协议 settings 结构体集）/`init.rs:34 register_builtin_stages`/`built.rs:86 BuiltConfig` | 分层装载/端口/测试替身归 udf `ConfigFile<C>`/`ConfigPort`/`MockEnv`/`parse_mock` | `BuiltConfig` 中间态 + proto 双向属 Xray 语义，留主仓。**`ConfigFile<C>` 接管已判 NO-GO（bd 77r0q）**：3 条差异属 Xray 语义（RFC 8259 严格解码 / `JSONMarshalWithoutEscape`+4 空格缩进 / 注释容忍边界），影子比对后不进产；**`config-toml` 无 TOML 配置需求 → 不接**（编造消费方=造假接线）。D5 分母据此重裁为 **11 族**（剔除 config-json/config-toml）。 |
| **注册表族** | 生产 outbound 表 = dispatcher `SimpleOhm`（定位：`grep -n "pub struct SimpleOhm" crates/xray-app-dispatcher/src/default.rs`）；生产 inbound 表 = xray-core `InboundRuntime`（**`ohm: Arc<SimpleOhm>`** —— 与 outbound 同底座，已归一化到 udf `BoundedRegistry`；⚠️ 旧记「slots `RwLock<Vec>` / **O(n) 线性扫**」**已过期**，定位：`grep -n "pub struct InboundRuntime" crates/xray-core/src/inbound.rs`）；proxyman 只提供 handler 载体与 gRPC 命令编排（`lib.rs` 的 pub use 导出面），**无** `InboundManager`/`OutboundManager` 类型（全仓 grep 0 命中）；`TcpWorker`/`UdpWorker` 存在但生产零消费 | 走 udf `BoundedRegistry`（fail-closed insert/确定序 iter/泄漏断言）或 xray-frame `PluginRegistry` 查表 | ⚠️ **反模式警示**：注册表≠池深借还模型，`borrowed` 恒 0 = **假同构**——**禁把注册表整面 impl `PoolManaged`** |
|**BufferPool 接缝（`with_pool`）** ✅ 接缝已落地；插件消费面=canary 装配门（r9z0g 举证，2026-11-06）|`with_pool` 生产装配已接线 2 处：`xray-cli/src/framework.rs`（`assemble`，`XrayBufPool` 并发 1024/常驻 64，懒分配）+ `xray-core/src/feature_framework.rs`（同底座）。`ctx.pool()` 生产消费 = `AssemblyProbe` canary（`require_pool`：build 期借一块立刻归还，未注入即 fail-visible——坑约束 4 装配门）。**协议插件零直接消费（已举证，非缺口）**：数据面缓冲物理池唯一 = `xray_buf` 全局分层池（`Buffer::new_pooled`：buf reader/readv/dispatcher udp_session 消费）；`ctx.pool()`（`XrayBufPool::acquire`）物理分配即委托同一 `xray_buf::alloc`——插件经 ctx 取池与直取分层池**物理同池**，仅多并发记账面；插件形态 = 薄适配（dial_fn 变换既有 MultiBuffer，无原始分配热点）；独立池件 = udf `ObjectPool`（hysteria udphop / splithttp pool_stream 进程池，老化托管见 ADR-0001）。**禁**为「看起来接线」造假消费方；未来插件若出现真实原始分配热点，经 `ctx.pool()` 取池并走性能 A/B 门（CLAUDE.md §5）|目标态已达成（接缝供给）；剩余缺口 = L3 lint 闸（clippy 禁 `xray_buf::alloc` 绕池直取）尚未存在。插件模型文档 §2.3/§2.4 的「已生效」表述以本节为准|
| **中央 match 臂** ✅ 已落地（T4.2 phase 4 + bd 7y07s + W1 表实现收口） | 主路径已表化：`xray-core/src/arm_builders/`（`INBOUND_CTORS`/`OUTBOUND_CTORS` **纯数据源切片**，BTreeMap 已删）→ `arm_registry.rs` 装配成 `xray-frame::PluginRegistry`（构造即跑 deps 拓扑门）；唯一查表入口 `lookup_inbound_builder`/`lookup_outbound_builder`，未命中显式失败：inbound `Err` **拒启**（bd vdl95）/ outbound `BuildError::Unsupported` **整配置拒启**（bd o91s4）；旧 match 与回退 feature 已删。**unix/UDS/tun 的 9 臂已于 2026-10-30 全部收进同一张 `INBOUND_CTORS` 表**（表值 `InboundCtor{stream, needs_listen_addr, uds_stream, uds_transport}`，20 键含 `inbound:tun`；`UDS_SUPPORTED_PROTOCOLS` 白名单与两处内联 match 已删；契约测试 `arm_builders/uds_tests.rs` 覆盖 9 变体起监听 + 无槽协议显式失败） | 已完成 —— 收口方式 = 复用 `arm_builders::inbound` 构造函数（原「inbound unix 变体 4 臂」是旧数，实测 9 臂） | 表实现选型已改写：数据源 → PluginRegistry 装配（`arm_builders/mod.rs` 选型节；旧「明确不用 `xray-frame::PluginRegistry`」判定作废）；wire 语义与协议特化臂留协议 crate |
| **任务托管 / 停机编排** | dispatcher `background_tasks` 单把 async Mutex + 收割债（定位：`grep -n "background_tasks" crates/xray-app-dispatcher/src/default.rs`）；停机多风格并存（各组件自持停机路径，现场为准：`grep -rn "shutdown" crates/xray-core/src/inbound.rs`）；`Instance.close` 逆序无超时无隔离（定位：`grep -n "pub fn close" crates/xray-core/src/instance.rs`） | `FxScope`（spawn 唯一托管口）+ `ShutdownCoordinator`（注册窗/编排窗/超时/panic 隔离/报告） | 组件内容与停机顺序的业务语义 |

> **判定口径**：件内**无 Xray 语义**（Go 兼容语义算 Xray 语义）→ 可提炼；机制与内容分离时**机制上浮、内容留仓**。提炼走 §3.5.3 回路，件头标注 `udf-promotion-candidate`。
>
> **锚点纪律（pzjpj）**：本文档只写**符号名 + 所属 crate**；精确行号仅允许出现在**带 rev 的审计快照**里（行号随树漂移，已多轮实证腐烂）。需要定位时跑可复现命令，如 `grep -n "pub struct SimpleOhm" crates/xray-app-dispatcher/src/default.rs`。
>
> **双主路口径（zhvi3，2026-10-30 PM 拍板；2026-12-02 随 #744/#746 修订，2026-12-03 更正⑤，2026-12-17 ⑤ 落地 bd 2k2yd；2026-12-21 插件实例级身份落地 bd c3q5l）**：装配面有两条并存的**主路**——**生产主路** = `xray_conf::Config::build()` → `xray_core::start_full`（出站经 `arm_builders` 构造表 + `register_outbounds` 填 `SimpleOhm`；**默认可执行文件走这条**）；**目标主路** = `xray-cli` 的 `framework-assembly`（`derive_families → assemble → fill_bridge → start_full_with_outbound_handlers`；尚未进默认构建）。两者由 `crates/xray-core/tests/assembly_path_equivalence.rs` 的**差异台账契约测试**锁住：已知差异五类（① 覆盖差：生产多 `mux`/`naive`、`dokodemo` ↔ `dokodemo-door` 名称不同源；② 失败语义差；③ 框架路额外门：guard 面 `mux`·`sendThrough`·`dialerProxy`·`proxySettings` 拒绝 / 代理链 late-bind（**同 protocol 多条目逐条目各建插件实例**，`PluginRegistry` 按 `(插件名, ConfigTarget)` 成例 ⇒ 原「共享状态族第二条目被拒」差异已消除；行为级取证 `same_protocol_multiple_outbounds_are_isolated_per_family`）；④ 入站同源：框架路把出站 handler 灌进生产 `start_full_with_outbound_handlers`，入站表天然等价；⑤ **重复 tag（Go parity，不是加固）**：框架路在装配期拒绝**同布局内**重复 tag（`config::validate_entry_tags`，零 build 即 Err）——与 Go 对齐：Go `app/proxyman/{inbound,outbound}` 在 handler 登记时返回 `existing tag found`、启动即拒（两管理器各查各的 ⇒ 跨布局同名 tag 合法）；本仓生产主路：入站登记查重 ✓、**出站登记查重 ✓**（`register_outbounds` 前置校验 + `SimpleOhm::add_if_absent`，返回 `existing tag found: <tag>` 整配置拒启、零注册/零默认污染——bd 2k2yd）、gRPC `add_outbound` 查重 ✓；框架路 `fill_bridge` 桥表按布局分表（出站/入站各查各的 ⇒ 跨布局同名 tag 合法、同布局重复仍记 `duplicate tag`——bd 2k2yd））逐条登记，**已知差异不算失败，未知差异即红**。
>
> **配置身份（#746，2026-12-02；插件实例级身份 2026-12-21 bd c3q5l）**：框架路 ctx 一律**逐条目绑定**（`PluginContext::bind_target`，身份 = `ConfigTarget{layout, original_index, protocol, tag}`，全部字段源自配置内容 ⇒ 同一份配置两次装配身份相同；`original_index` 是布局内原始序 ⇒ 无 tag 的重复条目身份互不相同）；`ctx.section()` **未绑定即 `Err`**（fail-visible），旧「首个 protocol 匹配」只保留为**显式**兼容 API `section_first_match()`、非生产默认。`PluginRegistry` 判重 = `(插件名, 实例键)`（`ConfigTarget`，`register_with_target`），`state_loop` 账本/ctx 表/停机协调器按实例键寻址（同名唯一时 = 插件名 ⇒ 单实例路径身份零变化）；框架路逐配置条目派生插件实例 ⇒ 同 protocol 多条目各建实例、各读各段、互不串已 build 状态（未键单例注册保持「首个同 protocol 条目」绑定）。
>
> **关键事实（2026-11-05 复核更正，bd ikk0z）**：**生产主路已是 fail-visible**——出站侧 `register_outbounds`（`xray-core/src/outbound.rs`）任一条目失败即返回 `Err` 并**整配置拒启**（bd o91s4：解析失败 / 协议不支持都不再 warn+skip，避免默认出站前移成明文直连）；入站侧未知协议经 `lookup_inbound_builder`（`xray-core/src/arm_registry.rs`）未命中即 `Err` **拒启**（bd vdl95；旧行为 warn+skip 会让节点静默消失、端口无监听而管理员无感）。因此**「配置写错 → 启动即报」在生产主路成立**。
>
> 需要显式指明主路的是**框架路**：`xray-cli` 的 `framework-assembly` 对未命中协议走 warn+skip（**语义仍真**，已由行为级台账断言钉死：xray-core `tests/assembly_path_equivalence.rs`——37vjq-c 从 `include_str!` 源码文本升级为 `xray_cli::framework::project_assembly` 运行时投影 + dev-dep 闭环（xray-core dev-dep xray-cli，framework-assembly 特性随测试构建启用），`cargo test -p xray-core` 默认执行 ⇒ bd gjqm7「框架路零 CI 保护」就此收口）；`run_framework` 真机端到端门仍另票 je3u3。引用「启动即报」时不得泛化到框架路。

### 3.5.5 能力归属三层判定与派生回路（ADR-1，2026-10-27 PM 拍板 · 评审打回项）

> 背景：融合度若只量"udf 依赖接地率"，会把"udf 装不下"误判成"不可迁/天花板"，于是**一批 Xray 语义机制散在主仓各 crate 各自实现**。本条是**归属宪法条款**，与 §3.5.2（禁造轮子）同级。

**三判据（顺序固定，不可跳步）**
1. 该能力是否**零 Xray 语义**（Go 兼容语义算 Xray 语义）？→ 是 → 归 **udf**（走提炼回路：独立 PR + 三平台 CI 绿 + 主仓换依赖删副本）
2. 否 → 归 **xray-frame**（派生层，**可含 Xray 语义**）——**默认答案**
3. 仅当"**连派生层都放不合适**"才留主仓，且必须**逐条举证**：反向依赖 / 破坏 udf 零依赖纪律 / 第三方栈驱动契约 / 红线文件 / 平台门控公开契约。**不举证 = 判"留主仓" = 打回**

**派生 ≠ 复制**：每件必须写清 `udf 基件 → 派生方式（trait 扩展 / 组合包装 / 新类型）→ xray-frame 派生件 → 主仓消费点`。复制同类实现 = 打回（§3.5.2）。

**优先在 xray-frame 用组合/包装实现**；确需动 udf 父仓 → 走 `n539c` 回路（独立 PR + 三平台 CI 绿 + 主仓换依赖复测 32/32），且**主仓侧 API 面不得因此变化**（将来切换零成本）。

**配套两条（ADR-2）**
- `xray-frame::compat` 进程级能力入口：只读访问 + 一次性 install + 兜底语义 = 迁移前行为；**测试隔离靠显式注入 + 互斥守卫（守卫期间串行化）**。**禁 `thread_local`**（tokio 任务跨线程迁移，thread-local 不跟随 task，语义错）
- `xray-frame::redline` 红线受控入口：治理**调用形态**，红线本体零改动；只登记真正使用逃逸口的站点（**枚举不随迁移增长**），CI 门核对"调用集合 ⊆ 登记集合"

**已定裁决**：`MergePolicy`（tag-aware 数组合并 / outbounds prepend）归 xray-frame，且必须与 udf `merge_over` 的"数组整体替换"语义**并存可见**（后者是 udf 刻意设计，不得被覆盖或混淆）；本轮**不动父仓**加 `ConfigFile::fold_with`。

**详案**：本节即详案（能力收敛方案已于 2026-10-27 完工收口，原文档已随轮次清理删除；裁决以本节 + `CLAUDE.md` §3.5 全表为准）

### 3.5.6 spawn 三分类口径（D6 面⑦ ≡ D7 统一判据，2026-10-30 定案）

> 背景：D6 面⑦ 要求「任务托管迁 FxScope」，D7 判「站点逐个 allow + reason = 语义达标」，同一份代码两种结论（`dod-evidence-audit.md` U3）。以下为唯一判据，两处都按此解释。

| 类 | 判据 | 处理 |
|---|---|---|
| **① 接管类** | 任务生命周期绑定某组件——宿主 drop 或停机时**应当**随之取消（连接级 dispatch、arm/连接任务、装配级批次） | 必须走托管口：`PluginContext` 的 fx 句柄；**无 ctx 站点**走 `xray_frame::scope::ComponentScope`（组合包装 udf `FxScope`；三档分词 `close_gate` 关闸档 / `cancel` 取消档 / `drain` 排空档见 ADR-0004 §2.2 Q1–Q2）；容量触顶回 typed `AdmissionError`，禁折成闸关 |
| **② 豁免类** | 只有三项，**禁自造第四项**（bd xosi9）<br>1. 任务**必须**活得比任何组件久（进程级 `LazyLock` 初始化、日志 flush、指标上报、压测/测试基建）<br>2. 数据面逐包泵（坑约束 ⑫ 零改动红线）<br>3. 公共契约外返（**限两站**：`arm_builders/inbound.rs` 的 tun serve 保活 + `xray-core/src/inbound.rs` 的监控壳——`JoinHandle` 是公开返回契约，改托管即改公开 API） | 允许裸 spawn，但必须逐站 `#[allow(clippy::disallowed_methods, reason = "...")]` 登记；reason **必须是该站自己的实义理由**（寿命/取消语义/为何不能托管），**禁复述分类枚举**；门 (h) 核对「调用集合 ⊆ 登记集合」 |
| **③ 违规** | 裸 spawn 且无 allow / reason | CI 红，不得合入 |

- **口径等价性**：D6 面⑦「任务托管迁 FxScope」的解释 = **① 类站点全部有托管口消费**；② 类逐站登记即视为达成（**不要求**把数据面逐包泵强迁，那会撞坑约束 ⑫）。按此判据，D6 面⑦ 与 D7 是同一结论的两种数法。
- **停机语义**：托管口的 `shutdown_timeout` = udf 三段（close 闸 → **abort 在途** → 等净），**不是**「等任务跑完」；连接级优雅终止由 inbound arm scope 先取消。零残留判据 = 排空后 `in_flight() == 0`。
- **禁止双份账本**：同一组任务不得既自持 `JoinSet` / 自建收割账本、又经托管口记账——两套账本 = 两套停机语义。
- **reason 台账口径（bd xosi9）**：①类站点若托管口尚未接上，reason 前缀写 `①类待迁移（bd xosi9 改判）：<本站在做什么>；寿命 = <宿主>；目标托管口 = <具体 scope>`，**迁移是另一票，改标签不等于迁走**；②类站点 reason 写本站自己的寿命/不可托管依据。门 (h) 红判据 = 裸 spawn 无 allow，或 reason 命中模板串（`任务必须长于组件` / 「进程级+数据面逐包泵+公开契约外返」三连复述）——模板理由视为无理由。

---

| 红线 | 备注 |
|---|---|
| `dist/xray.exe` | baseline 二进制 |
| `xray-transport-tcp/register.rs` | 授权触碰区（原「已知债」已解）：2026-11-08 经用户授权 + bd k2tq1 把注册静默失败改 fail-visible（`let _`→`ignore_already_exists(...)?`）；再触碰须 PM 授权 + 件头触碰记录 |
| `vendor/` | quinn-proto patch |
| `tests/`、`.github/workflows/`、`.gitignore`、根 `cargo*` 配置 | 验证资产 |
| `docs/refs/` | 治理裁决（v1/v2/v3 + alloc-audit）|
| `docs/ARCHITECTURE.md`（**新位置**：从根移来）| 治理宪法 |
| `protos/` | Go proto 镜像——**只读** |
| `cloudflared` 配置 + cert / sing-box 二进制 | 用户自管红线 |
| `feature/framework` 分支起点 `f242e67b` | 框架资产**先验证再合 master**（d820547f 教训）|
| **udf 已有功能的重复实现** | 继承派生时禁自造轮子（§3.5.2）——评审打回项 |

**13 红线来源**：`docs/audit-架构-2026-10-12.md` §13.1

---

## 5. 已知踩坑（必须知道）

### btls-sys 冷编（5-10 min 全量重编）
- **症状**：build/main.rs:646 run() 静默早退 + bindings.rs 缺失
- **解决**：`BORING_BSSL_ASSUME_PATCHED=1` + `BORING_BSSL_SOURCE_PATH=D:/Project/Xray-core-rust/target/boringssl-patched`（**指向已打补丁树**，非主仓 out/boringssl）
- **共享**：`python tools/inject_btls_cache.py`（CI CMakeCache 注入）

### ⚠️ Windows 上 btls 无汇编 → 指纹用户慢 ~7.6×（bd jyipl，P1）
- **根因**：`btls-sys` 的 build.rs 在 Windows 分支**无条件**设 `OPENSSL_NO_ASM=YES`（注释原文：*"not set up for cross-compiling using Visual Studio. Disable assembly support so that it at least builds."*）→ `crypto/cpu_intel.cc` 被排除 → **AES-NI/AVX2 探测恒 false** → 协商 **CHACHA20** 且 chacha 也无汇编 → **纯 C 回退** → 每 record CPU ~7-11×、客户端单核打满
- **症状**：带 `fingerprint`（= 走 btls，即**所有真实节点**）的客户端吞吐塌到 31.6 MB/s；无指纹（rustls/ring）339.5 MB/s。**同一台机器、同一拓扑**，交叉配对定责在客户端侧 btls
- **解决**：`python tools/build_boringssl_asm.py`（用 `D:/Project/tools/nasm.exe` 编**带汇编**的 BoringSSL，产出 `target/boringssl-asm/prebuilt/{crypto.lib,ssl.lib,include/openssl}`），构建时加 `BORING_BSSL_PATH=<该目录>`（btls-sys 走预构建路线，**跳过 cmake → 不触发 NO_ASM**）
- **实测（vless+tcp+tls + chrome 指纹，`D:/tmp/aj0n3_ab.py`）**：31.6 → **241.2 MB/s**（best 253.0），cli CPU 18.8s → **2.48s**；REALITY 组 33.4 → **241.2**。32/32 + interop 12/12 保持
- **副作用（正向）**：开汇编后能探测 AES-NI → 协商 **TLS_AES_128_GCM_SHA256**，与 Go `crypto/tls` 偏好一致（Go 也是 AES-NI 硬件支持则优先 AES-GCM）
- **体检**：`python tools/build_boringssl_asm.py --check`（查 CMakeCache 无 `OPENSSL_NO_ASM` + `CMAKE_ASM_NASM_COMPILER_WORKS=1` + crypto.lib 大小）。**三终态、缺 CMakeCache 不回绿**（bd uuw0e）：`0`=PASS（两条 ASM 判据全绿）／`1`=FAIL（有 `OPENSSL_NO_ASM`、探针 ≠1、产物缺件或体量像无汇编）／`3`=UNVERIFIED（找不到 `CMakeCache.txt`，两条判据**无法评估**——产物侧双证只够排除假货，不算验过，须补证）。判据逻辑自测：`python tools/build_boringssl_asm.py --self-test`（临时树三场景，零编译）
- **交付铁律（三次中招教训，2026-11-08）**：任何 release 构建必带 `BORING_BSSL_PATH=target/boringssl-asm/prebuilt`；交付/换入 v2rayN 前必验（三选一）：①`grep rustc-link-search target/release/build/btls-sys-*/output` 指向 prebuilt ②`--check` 返 **0**（返 3=UNVERIFIED 视为未验过，须改用 ①/③ 补证）③大小启发式 = NO_ASM exe 比汇编版**小 ~47KB**（实测 52,157,952 vs 52,205,056）。非汇编产物禁交付 v2rayN/生产——症状即"xhttp/带指纹卡 30 多 MB/s 上不去"
- **CI 产物现状（2026-11-08 复核）**：`release.yml` 已接 `setup-boringssl-asm` action 并在发布前硬断言（`BORING_BSSL_PATH` 未导出即 exit 1 + 复跑 `--check`，见 `release.yml:153-157`，bd jyipl/qscjv）⇒ 发布产物带汇编；**风险面收窄为本机手工构建**（绕过 action 直跑 cargo 仍会落 NO_ASM，故上条交付铁律适用于手工交付路径）

### 跨平台 crate 改动必须另跑一次 Linux 编译（bd fy8i0 连带发现，2026-11-16）
- **症状**：commit 55a411dee1 把 `ADAPTER_PROPS_BACKOFF` 加 `#[cfg(target_os = "windows")]`，但通用路径 `prepare()`（`crates/xray-proxy-tun/src/sysroute/mod.rs:529`）引用它——`cfg!()` 是**运行期**布尔、Windows 专属分支的代码在所有平台照样参与编译 ⇒ Linux/macOS/FreeBSD 编译 `E0425`，而 **Windows 本机编译 + 全量测试全绿、毫无察觉**（CI 的 Linux 门 `cargo build --workspace` 只在 push 后才跑；该 commit 当时尚未 push 才没红）
- **铁律**：改任何带 `#[cfg(target_os)]` 分支的 crate 后，**Windows 绿不算数**——必须另跑一次 Linux 编译。`cfg!()` 与 `#[cfg]` 混用时，Windows-only 常量要么给非 Windows 一个占位定义（如 `Duration::ZERO`），要么把引用挪进 `#[cfg]` 块
- **WSL 编译验证配方**（ubuntu-xray，约 9 min；工具链齐备：cargo 1.98-nightly + `/usr/local/bin/protoc` + `/usr/lib/llvm-18/lib` + cmake/ninja + `/root/boringssl-patched` 源码树）：
  `rsync -a --exclude target --exclude .git /mnt/d/Project/Xray-core-rust/ /root/xray-src/` → `cd /root/xray-src && BORING_BSSL_ASSUME_PATCHED=1 BORING_BSSL_SOURCE_PATH=/root/boringssl-patched PROTOC=/usr/local/bin/protoc LIBCLANG_PATH=/usr/lib/llvm-18/lib CARGO_TARGET_DIR=/root/target-linux cargo build --release -p xray-cli`
- **⚠️ WSL2 不能做 TUN 真机验证**：`/dev/net/tun` 是微软 no-op 实现（`ip tuntap add` 成功、`TUNSETIFF` ioctl 返回成功，但接口**不出现**在网络命名空间）⇒ 别把「设备没出现」误判成本仓 bug；TUN 真机验证只认真 Linux（CI ubuntu runner / 真机 VPS）

### vision splice 触发逻辑（雷区）
- **历史**：d8562b56 + a427613b 双 revert
- **禁**：池化改造**不碰** vision gate/DIRECT 切换
- **池化方式**：caller-scratch + padding_scratch mem::take 容量流转（已 commit 7681f7cc）

### framework merge 摩擦（d820547f 教训）
- **症状**：poll 化全仓重编 4 轮 CI 红
- **预防**：缺**渐进开关** `#[cfg(feature = "framework-poll")]` + 缺**小步合入粒度拆分**
- **修复方向**：见 `D:/tmp/framework-tech-debt-2026-10-12.md`（v1+v2 共 30 条债）

### 整数边界（7 处 u16 截断已识）
- **VMess chunk size u16 截断静默替换 u16::MAX**——M2 onv9 短期 sync 含此条

### tcping window 钉窗（88m0 战役）
- **症状**：吞吐 = 64KB / RTT
- **修复**：TCP SO_RCVBUF 4MB 缺省（已落地 bd 88m0 + 3e755458）
- **⚠️ 2026-11-05 更正（bd r5j96）**：4MB 缺省**已撤销**——Linux `net.core.rmem_max` 缺省 208KB 会把它钳死且锁死内核 autotune（WSL netem 150ms 实测 ours 0.80 vs go 7.43 vs sing-box 7.43 MB/s，9 倍差）；现缺省 = **不设置**（`TCP_RCVBUF_DEFAULT = 0`，两平台交 OS autotune）。修复后 ours 7.09-7.67 MB/s 追平 go/sing-box（TTFB/出生窗/复用行为三方同档，见 `reports/audit-2026-11-05/ttfb-birth-window.md`）⇒ **窗不是当前杠杆，若再现窗/RTT 塌轮查桥泵/消费节律**（bd cna1g / myppb），不先动 sockopt。
- **显式值仍可用**（Go 无此字段，本仓 opt-in 运维工具，bd o93t 终裁保留）：≤4 MiB 直通 / 4-64 MiB 需 `XRAY_ALLOW_LARGE_RCVBUF=1` / >64 MiB 恒拒（bd u91se），运维指南 `docs/guide-highrtt-sockopt.md` §3.5。

### 性能改动的 A/B 门（用户裁决 2026-11-05，强制）
- **规则**：任何性能/内存类改动**必须**带「改动前基线 + 改动后 A/B 对比」——**测试全绿不算数**，不允许「发现回退了再说」。
- **基线**：取自**改动前**的同一台机器/同一拓扑/同一二进制族（**禁用历史报告旧数字**当基线）。
- **A/B 交错多轮**：`python tools/loopback_alloc_bench.py --ab A --ab-runs N --ab-tol`（逐轮反相成对 + 比值中位）；**离散度 >15% 判 CONTAMINATED（exit 3）重跑**、**单轮判 INDETERMINATE（exit 2）**（同二进制自测已证单轮会给出符号相反的 -6.8%/+11.5%）。
- **判定口径**：TTFB median + 每连接构造数 + 构造成本 + 吞吐（**不用分配次数当主指标**）；内存类另给常驻/账面字节。
- **自证不回归**：任一指标劣化超门限（建议 吞吐 -5% / TTFB +5% / 账面 +10%）⇒ 该改动**自证回退**，不保留（PM 复核后再定）。
- **无法 A/B 时**：写「未验证 + 原因 + 风险」，**禁推理代数字**。

### h2 窗钉（enc8x 战役）
- **症状**：hyper 默认 send_buf 400KB → min(4MB, 4MB)/0.45s ≈ 8.8 Mbps
- **修复**：客户端流窗 16MB + 服务端 send_buf 16MB

---

## 6. OMP 偏好（用户多会话重申）

| 偏好 | 出处 | 应用 |
|---|---|---|
| **"log 经常功能要调用..应该写到框架里面"** | 5 维审计 9 票审视 D1 多源验证 | 5 维报告 P1-001 + 5 维规范 P1-001 → 6su8 P3 log facade |
| **诚实交付不注水** | PM 工作流 | 子代理报告"完成"必须可验证 |
| **审计 5 维自评** | 5 维审计模板 | 所有 specialist 报告结尾必带 5 维自评 |
| **Ponytail 模式只出报告** | 5 维审计红线 | 子代理不实施修复，由 fullstack 执行 |
| **CLAUDE.md/AGENTS.md 优先于全局** | 5 维盲区债 DEBT-028 | 派单任务书必带 CLAUDE.md 路径 |
| **跨会话引用基础设施 IP 以 MEMORY.md 为准** | 5 维盲区教训 | 不信压缩摘要里的 IP 字面值 |
| **kill -9 失败先杀子进程再父进程** | 5 维盲区教训 | bash 工具的 OMP 拦截经验 |

---

## 7. 派单约定（PM 工作流）

- **3 并行上限**（实测高并发曾互斥崩盘+拖垮机器）→ 滚动补位
- **任务书 7-part contract**：目标 / 上下文 / 验收 / 非目标 / 调研源 / 目标环境 / 输出格式
- **只派自家 specialist**：architect / performance-reviewer / security-reviewer / reviewer / debugger / e2e-runner / docs-writer / test-engineer / tdd-guide / metis / momus / oracle / librarian
- **禁派** scout / fullstack-engineer 做审计
- **Ponytail 模式**：只出报告不修代码（红线外可建议改，**不实施**）
- **红线条目**（§4）= 触动一次 = 派回原 agent + 全报告重审
- **PM 推送前必过 docs 门（用户裁决 2026-11-05）**：每次推 GitHub 前本地跑 `cargo doc --workspace --no-deps`（btls 四件套环境变量同 §1）⇒ **本地绿才推**；子代理每交一件产出，PM 先跑该门再推。**理由**：CI 的 Docs 门（`cargo doc --workspace --no-deps` + `#![deny(warnings)]` ⇒ rustdoc 告警即失败）已三次替 PM 抓出悬空内链/私有内链/已删常量内链（`dial_system`、`Self::pool`、`InterfaceFlags::BROADCAST`）—— **别让 CI 当 PM 的 docs 门**。
  - 改完文档/删除符号/改公开 API 后**必跑**（内链悬空与私有项链接是 `deny(warnings)` 下的**硬错**）。
  - 排查口径：CI Docs job 失败 ⇒ `gh run view <id> --log-failed` 取 `unresolved link to ...` / `links to private item` 行号 ⇒ 定位改；本地复跑同一命令确认绿再推。


---

## 8. bd 票面约定

```bash
# 必用 prefix
export BD_IGNORE_SCHEMA_SKEW=1   # db v65 领先 binary v53

# 常用命令
bd list --status open
bd create --title "..." --priority N --label "audit,framework,perf,security,standards" --description "..."
bd close <id> --force  # 遇到 blocks 关系
bd update <id> --append-notes "..."  # 追加，不删历史
```

**当前标签**：`audit` / `framework` / `perf` / `security` / `standards` / `debt` / `gap` / `evaluation` / `supply-chain` / `sync`

---

## 9. 文档同步策略

- 每次新裁决（v4/v5）→ `docs/refs/` + `docs/ARCHITECTURE.md` 同步双更新
- 每次审计 → `docs/audit-*.md` 落档 + `bd update <id> --append-notes`
- 每次 commit → `git log --oneline` 简短，不写废文
- 5 维+9 票+立项级 3 份大报告**未 commit**（per 5 维审计 §14.2）—— 待 PM 评审后批量 commit
- **引用 CI run id 的纪律（bd 4kby0，2026-11-09 立）**：①注释/文档/bd 里写 run id 时**当场验证**：`gh api repos/Be90nia/xray-core-rust/actions/runs/<id> --jq .id` 必须回显同一 id；②run 会被删除/过期（2026-11-09 全仓审计：23 个引用里 5 个已 404，同期其他 id 仍可解析，故非 retention 所致），所以**结论必须自带可独立复核的证据**（失败步骤名 + 日志摘录 + 复现条件），id 只作辅助定位；③报告模板固定加一行「证据可解析性自检：引用的 run id 今日是否仍 404」；(4)`.github/workflows/` 内的 id 引用属红线区，只登记不改。

---

## 10. 给未来协作者的最快路径

1. **读完本文**（10 min）
2. **读 §3.5 三层定位与继承派生纪律**（10 min）——造件前必读，禁重复造轮子
3. **读 `docs/ARCHITECTURE.md` §0.1 三层隐喻**（30 min）—— 宪法骨架
3. **读 `docs/refs/oracle-framing-v3.md`**（1h）—— MVVM 增补裁决
4. **读 `docs/audit-立项级别-2026-10-12.md`**（30 min）—— 立项决议
5. **跑 §1 上手命令**（5 min）
6. **看 `bd list --status open`**（5 min）—— 当前在飞

总计 ~2.5 小时达到"理解项目 + 能上手"。

---

**CLAUDE.md 优先于全局 AGENTS.md 在本项目的规则**

— PM 维护，下次更新：立项级审计后任何状态变化（master commit / 5 维重审 / bd 重大决议）
