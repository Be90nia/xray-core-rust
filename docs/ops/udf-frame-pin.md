# udf-frame revision 钉死与更新流程（issue #68，2026-11-18）

## 模型一览

| 面 | 机制 | 阻断性 |
|---|---|---|
| required CI / release 消费 | pin 文件 `.github/udf-frame.rev`（单行 40-hex 全 SHA）；`fetch-udf` action fetch 该 SHA + 硬校验 `rev-parse HEAD == pin`，缺失/坏格式/不等一律 fail-closed | 阻断（失败即红） |
| 锚校验 | `crates/xray-conf/tests/udf_rev_anchor.rs` 比对工作副本 HEAD vs pin；CI 与本地同源真校验（收口 bd yyoy9 的 CI-SKIP） | 阻断（测试即红） |
| main 最新测试 | `.github/workflows/udf-canary.yml`：每日 cron + 手动，拉 main 最新跑 `cargo test --manifest-path crates/udf-frame/Cargo.toml --workspace --lib --tests`（不含 doctest，理由见 workflow 内注） | **非阻断**（`continue-on-error`，红不拉红 required CI） |

缓存键接口不变：rust-cache 的 `key` 注入 `UDF_HEAD`（= pin），两个不同 pin 的 run
天然各自成缓存空间。

> 历史依据：bd jyjko（锚测试立票）→ bd yyoy9（CI 侧 SKIP 缺口，本改动收口）→
> bd ym69a（三层本地子集闸，随 issue #68 移除 fail-open，职责移交 canary）。

## pin 更新流程（人工，走 PR——唯一的 pin 前进通道）

1. **候选验证（fail-closed 口径）**：候选 commit 的上游 check-runs 必须**全部完成且无红**——
   pending / 缺失 / 坏数据 / 限流一律**不得视为绿**（issue #68 acceptance）：

   ```bash
   gh api repos/Be90nia/udf-frame/commits/<候选SHA>/check-runs \
     --jq 'if (.total_count // 0) == 0 then "FAIL: 无 check-run 记录（不得视为绿）"
           elif ([.check_runs[] | select(.conclusion == null)] | length) > 0 then "FAIL: 有 pending check"
           elif ([.check_runs[] | select(.conclusion != "success" and .conclusion != "skipped" and .conclusion != "neutral")] | length) > 0 then "FAIL: 有红项（见 udf-frame/actions）"
           else "PASS" end'
   ```

   交叉对照 <https://github.com/Be90nia/udf-frame/actions> 与本仓 `udf-canary` 最新 run。

   **main 头有红时的候选选取**（2026-11-23 实例补充）：上游自身 CI 坏掉时，main 头
   check-runs 必红 ⇒ 不得升 main 头。取 main 上**最后一个自身 push CI 全绿**的
   commit 作候选（按 `gh api "repos/Be90nia/udf-frame/actions/runs" --jq
   '.workflow_runs[] | select(.name=="udf-frame CI") | "\(.head_sha[0:7]) \(.conclusion)"'`
   倒查），候选本身仍须过上面那条 fail-closed 查询。实例：main 头 902c265 全红
   ⇒ 候选 0d9a7cd（最后一个全绿 push）。**禁**用「本地 udf 子集测试绿」替代上游
   全绿（见下方明确禁止）。

   **候选还须含「消费者必需的上游修复」**（2026-12-02 实例补充）：判绿之后，候选
   还必须是本仓消费侧所必需的上游修复的**祖先**——例：本仓消费
   `skeleton_infra::logx::ChannelSink`（宿主实现 trait 方法），上游 #129
   （宿主 trait 方法必须在槽锁外调用）是 Xray P0 consumer gate ⇒ 候选必须含其修复
   commit `fd97410`，否则本仓继续暴露在「宿主 trait 在上游锁内被调用」下。判据：
   `git -C crates/udf-frame merge-base --is-ancestor <修复commit> <候选>`。
   注意上游 CI workflow 可能只在某日起才在 main 上跑 ⇒ 更早的 commit 一律
   「无 check-run 记录」⇒ 按 fail-closed 不得视为绿；此时「有记录且全绿」与
   「含消费者修复」两个条件可能无交集 ⇒ 此时走**消费者迁移**（候选内含消费者
   修复）或等上游补 CI 记录，**不放宽绿点口径**。

   **判红必须落在「闸」上**（2026-12-02 实例补充）：上游可能有**不进 push/PR 闸**的
   workflow（如 `e929404f ci(perf): 跨平台矩阵 workflow（仅 workflow_dispatch，不进
   push/PR 闸）`）。这类 workflow 的 job 出现 `cancelled` **不构成** push 闸红；反过来，
   判红也要落在 push 闸的 job 上。实例：main 头 `cda41594` 的 28 条 check-run 里唯一
   非 success 的是 `bench (macos-latest)`（cancelled，2026-12-01），它属上述矩阵
   workflow；而该 commit 在 11-30 的 push 闸 macOS 臂
   `fmt / test / bench / clippy (macos-latest)` 是 success ⇒ `cda41594` 的 push 闸全绿。
   核法：`gh api repos/Be90nia/udf-frame/commits/<sha>/check-runs --jq
   '.check_runs[] | "\(.name)\t\(.conclusion)\t\(.started_at)"'` 逐条看**同名 job 的多条
   记录**（重跑会留多条），按 workflow 归属与时间戳判定。

   **不要走中间站**（2026-12-02 实例补充）：上游每次 pin 升级都有**固定迁移成本**
   （expect_idle / JournalPort::flush / dispatch_with_receipt 等 API 演进）⇒ 退到
   「更早但也全绿」的中间点 = 把这笔成本**付两遍**。故候选优先取 **main 头**；只有
   main 头的 **push 闸**本身红时才退到最后一个全绿点，且退到的那个点必须同时满足
   「含消费者必需修复」。实例：main 头 `cda41594` push 闸全绿 ⇒ 候选即 main 头，
   **不**退到中间绿点 `f1f282f0`。

2. **换本地工作副本**：

   ```bash
   git -C crates/udf-frame fetch origin
   git -C crates/udf-frame checkout --detach <候选SHA>
   ```

3. **更新 pin**（一行全 SHA，LF）：

   ```bash
   git -C crates/udf-frame rev-parse HEAD > .github/udf-frame.rev
   ```

4. **本地锚测试 + 全门**（四环境变量见 CLAUDE.md §1）：

   ```bash
   cargo test -p xray-conf udf_rev_anchor        # 锚：HEAD == pin
   cargo test --workspace --all-targets
   cargo clippy --workspace --all-targets -- -D warnings
   # fmt 必须逐 workspace 成员（CI 同款）：`cargo fmt --all` 会把 crates/udf-frame
   # （workspace excluded 的 path 依赖）纳入格式化面 → 本仓 rustfmt.toml 覆盖上游
   # 排版 → 恒红。工具链用仓库 rust-toolchain.toml 钉的 nightly 即可——CI 各 job
   # 虽写 `dtolnay/rust-toolchain@stable`，但目录里的 rust-toolchain.toml 优先级更高，
   # CI 实际就用它（panic 栈路径 `toolchains/nightly-2026-05-28-*` 可证）；拿 stable
   # 跑 clippy 反而会红在 stable ≥1.99 的 `Atomic::fetch_update` 弃用，不是 CI 门。
   for c in $(cargo metadata --no-deps --format-version 1 | jq -r '.packages[].name'); do
     cargo fmt -p "$c" -- --check
   done
   cargo doc --workspace --no-deps
   ```

5. **PR**：diff 默认只动 `.github/udf-frame.rev` 一行；**若候选 commit 含破坏性上游
   API 变更**，允许在同一 PR 内带**最小消费者迁移**（编译期迁移、无行为变更）
   + 本流程文档的相应修订；PR 描述须列「上游变更 → 本仓消费点」对照表。Xray 自身
   required CI 全绿后合入（issue #68：「候选 pin 上游全绿 + 本仓全绿」双闸后才被接受）。

   实例（2026-12-02）：pin `0d9a7cd` → 上游 main 头 `cda41594`（164 commit）。两处最小
   消费者迁移，均在 `crates/xray-frame/src/state_loop.rs`：① 上游 `compose!` 的「省略
   `lift` 则子件须 `Op = Infallible`」零效果闸收紧 ⇒ 审计分片组合改走上游
   `discard_effects` 臂（语义等价：审计分片本就不产效果，`reduce` 只写
   `next.entries`）；② 上游 `skeleton::JournalPort` 新增**必实现**的 `flush`（刻意无
   默认实现）⇒ 测试替身 `BrokenJournal` 补 `flush`（显式表态进程内语义）。持久化语义
   核对无变化（新旧 `JsonlJournal::append` 同为缓冲接受，持久点仍是 `flush` /
   `persist_snapshot`）。PR：#750。

## CI summary 里在哪看

| 项 | 位置 |
|---|---|
| **pinned SHA** | 任意 required job 的 `Fetch udf-frame at pinned revision` step summary（标题 `### udf-frame 拉料（pinned，issue #68）`，每个 job 都有） |
| **canary SHA + 红绿判定** | `udf-canary` workflow 的 `Summary (verdict + SHA)` step（GitHub → Actions → udf-canary → 最新 run），同一 summary 里附 pinned SHA 对照 |

## 明确禁止

- 回退消费移动 `main`（required CI 的 `git clone main` 已移除，不得复活）
- 把 canary 加进 branch protection required 列表（它 `continue-on-error`，加了也拦不住）
- 用本地 udf 子集测试替代「上游全绿」作为改 pin 依据（fail-open 已移除）
