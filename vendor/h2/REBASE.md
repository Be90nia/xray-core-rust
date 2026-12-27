# vendor/h2 — 本仓 patch 说明（SOP）

## 基线

- 上游：crates.io **h2 0.4.20**（`.crate` 解包原样入库，`Cargo.toml.orig` 保留可核对基线与 patch 差异）。
- 引入方式：`Cargo.toml` 的 `[patch.crates-io]` 段 `h2 = { path = "vendor/h2" }`；
  `[workspace] exclude` 同时排除 `vendor/h2`（path 依赖落在 workspace 目录内会被 cargo 自动纳入 member）。

## patch 面（2026-11-16 起两处 + 2026-12-28 起 C4 一处，共三段）

### 1. `src/proto/streams/flow_control.rs`（WINDOW_UPDATE 回填阈值）

| 项 | 上游行为 | 本仓行为 |
|---|---|---|
| WINDOW_UPDATE 回填阈值 | 窗口的一半（`window_size / 2`）⇒ 稳态在飞只有半窗 | `min(window_size / 2, INFLOW_MIN_REFRESH = 4 KiB)`，与 **Go `x/net/http2` 的 `inflowMinRefresh`（`http2/flow.go:12-14`，`4 << 10`）** 同粒度 |
| 测试 | — | 新增 `window_update_threshold_is_min_of_half_window_and_4kib`（32 MiB 窗 → 4096） |
| 可见性 | `fn window_update_threshold` 私有 | `pub(crate)`（connection.rs 的 flush_gate 捆绑断言跨模块引用）；`streams/mod.rs` 的 `mod flow_control` 同步 `pub(crate)` |

**为什么**：半窗回填把稳态在飞数据砍半 ⇒ 高 RTT 路径吞吐被腰斩（实测 RTT 170 ms 69.8–70.1 MB/s、RTT 400 ms 35.6–35.8 MB/s，恰好一半）。Go 侧因 4 KiB 粒度回填而在同样 RTT 下满窗在飞，这是 xhttp 过 CDN 慢于 Go 的一半根因。

> 注意：另一半是 CF 侧 `BUF/RTT` 信用门（我们窗管不到 CF↔origin 腿），见
> `reports/2026-11-13-cf-buffering-verification.md`。本 patch 只负责「我们自己这半窗」。

### 2. `src/proto/connection.rs`（poll2 循环内非门控 flush，campaign C2，bd hktfy/9wktc）

| 项 | 上游行为 | 本仓行为 |
|---|---|---|
| poll2 逐帧处理后的出站帧 | 只在 poll() 的 Pending 臂（排空拖尾）`poll_complete` ⇒ 读侧持续 Ready 时，生产者 DATA 与消费回填 WINDOW_UPDATE 全部滞留 | poll2 **逐帧处理后**尽力 `poll_complete`：`if let Poll::Ready(res) = ... { res?; }`——**Pending 只吞不传播**（codec 已注册写就绪 waker，滞留帧由既有 Pending 臂收尾），错误仍传播 |
| 测试 | — | 同文件 `#[cfg(test)] mod flush_gate`：三钉桩（①单向大流量 WU 中途上线 ②写堵不停读 ③生产者灌 DATA 时控制帧不上界滞留，全部以 poll_read 快照断言「中途上线」）+ 捆绑断言 `flush_gate_bundles_flow_control_threshold_patch`（引用 patch 面 1 的 `window_update_threshold`，两侧任一被覆盖即红） |

**为什么**：xhttp 下行 = 同连接 GET 持续读 + 回填 WU；读侧热时 WU/出站帧滞留到拖尾 ⇒ 服务端看不到信用回填、在飞掉到半窗（bd 9wktc 实测窗利用率 ~62%）。形态取 Go `transport.go` 同临界区回填+Flush 的同构；**禁改回 `ready!` 透传**——写堵 ⇒ 停读是 h2#975 镜像面。

**测试为什么长这样**： vendored crate 无 fixtures/（`Cargo.toml` exclude）——上游 `hpack::test` 全量 fixture 测试在本树必然红（382 个，与本 patch 无关的环境性失败）；钉桩必须自含 mock io（`SharedIo`：单帧/次 poll_read + written 快照），断言「WU 在排空中途（非拖尾）上线」。

### 3. `src/batch_io.rs`（新增文件，C4 grpc 唤醒周期合并，2026-12-28）

| 项 | 上游行为 | 本仓行为 |
|---|---|---|
| 写路径 | `FramedWrite` 逐帧 `poll_write_buf` → TLS seal+WSASend，每 DATA 帧一次完整「跨任务唤醒 → poll_complete → flush → seal → send」周期（~35µs/帧，多流复用下随事件率放大：w4 ≈27% RTT） | codec 与 TLS 流之间插入 `BatchIo` staging（`client::Builder::handshake` / `server::Builder::handshake` 入口包一层，接线见 `crates/xray-transport-grpc/src/transport.rs` 的 `handshake_h2`/`accept_h2` 两处）：**同唤醒周期内入队的多帧合并进同一次真实 write**；用有界自唤醒 probe（≤3 轮，µs 级调度旋转）代替逐帧冷唤醒——缩短唤醒链本身，与已失败的 #903 队列条件合批（syscall 段）不同 |
| 单流语义 | — | **字节级零变化**：wave 内只见单流 DATA（且与上一 wave 同流）时逐帧透传直写，syscall 形态与上游完全一致；多流判定 = 9 字节头扫描器识别 DATA stream-id（wave 内异流 或 跨 wave 异流） |
| 控制帧 | C2 patch 语义：WU 排空中途上线 | 保持：控制帧在 staging 空时直接透传、staging 非空时立即随批真实写——`flush_gate` 钉桩语义零回退（4/4 绿） |
| 边界保护 | — | probe 预算 3 轮封顶 + 64 KiB 高水位（无饥饿/活锁）；半帧欠账保守 staging 不透传；inner 写堵透传路径原样回 Pending（回压语义不变）；读路径完全透传 |
| 测试 | — | 同文件 `#[cfg(test)] mod tests` 8 钉桩：单流零变化 / 多流 probe 合并 / 预算封顶 / 控制帧立即上线 / 高水位 / 写堵 / 拆帧 / server 无 preface |

**为什么**：grpc gun 多流 ping-pong（4/8 worker 同一池化连接）每 RTT 多帧锁相到达（间隔 <50µs），逐帧冷唤醒税 = Rust−Go 残差主项（+110µs/RTT 级）；Go 以常热 loopyWriter 合并写买掉同位成本。根因链与验收判据（ABBA 必含 w1 窗）见 `reports/2026-12-28-grpc-rootcause/REPORT.md`。

**接线点**：仅 `xray-transport-grpc`（client `handshake_h2` + server `accept_h2` 两处包裹）；`xhttp/splithttp` 等其它 h2 消费方不包（本票非目标）。

**升级携带**：新版解包后整目录带回 `src/batch_io.rs`（纯新增文件，零上游行重叠）+ `src/lib.rs` 一行 `pub mod batch_io;`；钉桩测试随文件走。

## 升级流程（上游发新版时）

1. 下载新版 `.crate` 并解包，**整目录替换** `vendor/h2`（保留本 `REBASE.md`）。
2. 重叠两个 hunk：
   - `src/proto/streams/flow_control.rs`：新增 `INFLOW_MIN_REFRESH` 常量 + 阈值函数改 `min(window/2, INFLOW_MIN_REFRESH)` 并升 `pub(crate)`（`streams/mod.rs` 同步 `pub(crate) mod flow_control`），带上同文件钉桩单测；
   - `src/proto/connection.rs`：poll2 循环内逐帧尽力 `poll_complete`（`if let Poll::Ready(res)`，**禁 `ready!` 透传**）+ 整块带回 `mod flush_gate` 测试。
3. 验证三条，缺一不许提交：
   - `cd vendor/h2 && cargo test`——以 `flush_gate` 4 测试 + `proto::/codec::/frame::` 全绿为准（`hpack::test` 因本树无 fixtures/ 必红，属环境性失败，升级前后一致即视为无回归）；
   - `cargo test -p xray-transport-splithttp` 与 `cargo check --workspace --all-targets`；
   - rig A/B（campaign-plan §3 步 1 判据）确认下行窗利用率与吞吐无回归。
4. 更新本文件「基线」与 `Cargo.toml` 注释里的版本号。

## 禁止事项

- **不要**改 `vendor/h2` 里上述两处之外的任何文件（patch 面保持最小，便于升级时 diff）。
- **不要**把 `vendor/h2` 纳入 workspace member（会重复编译 + feature 解析错乱）。
- **不要**在此目录跑 `cargo fmt`（上游排版不改，避免升级 diff 爆炸）。
- **不要**在 connection.rs 的 flush hunk 上加 `ready!`/门控语义（写堵 ⇒ 停读 = h2#975 镜像，钉桩会红）。
