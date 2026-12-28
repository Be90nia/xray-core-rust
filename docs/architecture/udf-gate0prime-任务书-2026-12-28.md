# Gate 0' 执行任务书（G0'-a stamp 扩展 + G0'-b InlinePump spike）— 2026-12-28

> 设计依据：`docs/architecture/udf-派生层架构设计v2-唤醒链治理-2026-12-28.md` §3（判据已预登记，含 PM 2026-12-28 补充的 BatchIo 交互必测项）。本任务书把它细化为可派单执行稿。**裁决权：判据表预登记后不得临跑改；任一判据不达 ⇒ M1 闭卷登记，不进产品接线。**

## 1. 目标

在 `reports/2026-12-28-grpc-rootcause/stagebench/` harness 内（**零产品代码、零 vendor 改动**）完成：
- **G0'-a**：现有 per-stage stamp 扩展「驱动方任务标识」维度，产出唤醒链基线表（写侧每帧交接段、读侧每 chunk 交接段的 µs 分布 × 任务归属）；
- **G0'-b**：把 harness 的 h2 连接驱动方从「spawn driver」改为「janitor + 生产者内联 drive」（InlinePump 最简形态），三臂对照下裁决 M1 机制是否成立。

## 2. 上下文（硬事实，实现前必读）

| # | 事实 | 锚点 |
|---|---|---|
| F1 | vendored h2 **client** `Connection` 是普通 `Future`，spawn 只是 doc 示例惯例；`SendStream`/`RecvStream` 句柄独立于驱动方 | `vendor/h2/src/client.rs:231/:1463/:220-221` |
| F2 | vendored h2 **server** `Connection` 走 `poll_closed(cx)` 驱动（"driving progress on all the other handles"） | `vendor/h2/src/server.rs:196/:515-521` |
| F3 | BatchIo C4（#1128）位于 `vendor/h2/src/batch_io.rs`：多帧 staging + ≤3 轮有界自唤醒 probe 延迟 flush；**生产接线形态 = BatchIo 常开** | `vendor/h2/src/batch_io.rs`、`vendor/h2/REBASE.md` patch 段 3 |
| F4 | stagebench harness 现状：path-dep vendored h2/rustls/tokio-rustls（16 包版本与主仓 Cargo.lock 逐包钉死），同进程 1 条 TCP+TLS+h2 连接、W 条 stream ping-pong，poll_write/flush/read + app send/recv 全 stamp 落 jsonl | `reports/2026-12-28-grpc-rootcause/stagebench/`（Cargo.toml + main.rs + 既有 sb-*.jsonl 样例） |
| F5 | 既有基线数字（根因轮）：写侧「send_data 返回→wire 首写」p50 ≈16.6µs(cli)；读侧「wire read→app 可读」≈4.6–5.4µs；w1/w4 并发放大已复现 | `reports/2026-12-28-grpc-rootcause/REPORT.md` §4 |

**环境约束**：本机独占基准窗（与在飞构建错开）；harness 独立构建（独立 CARGO_TARGET_DIR 指到显式绝对路径，用完清理——磁盘余量纪律）；**零产品码、零 vendor patch、零 REBASE 登记、不碰 `D:/xray-worktrees/u1-pin`、不碰 `crates/udf-frame`**。

## 3. 执行步骤

### G0'-a stamp 扩展（S，先做——B 臂的对照基线由它产出）

1. stamp 记录增加两个维度（jsonl 新字段，向后兼容）：
   - `task_seq`：harness 内每个驱动相关任务（echo producer / janitor / 原生 driver）spawn 时由 `AtomicU64::fetch_add` 分配的序号；
   - `thread_hint`：stamp 发生时的 OS 线程标识（`std::thread::current().id()` 的 Debug 串即可，零新依赖）。
2. 每条既有分段 stamp（`send_data 返回→wire 首写`、`wire write 时长`、`wire read→app 可读`）补记「**该段由哪个 task_seq 执行**」；
3. 新增 stamp 观测位（G0'-b 判据依赖，本步一并实现）：
   - `enqueue_to_wire_us`：帧 enqueue（send_data 调用点）→ 该帧实际上线（write syscall 完成）的间隔分布；
   - `frames_per_wake`：同一唤醒周期内上线的 DATA 帧数分布（以「相邻上线间隔 <50µs」聚簇，口径同 GrpcProfile）；
   - `flush_actor`：flush/上线发生时的 task_seq（producer inline / janitor / 探测旋转轮次无法直接观测——零 vendor 改动，用 task_seq + 间隔形态间接判）。
4. 跑 **A 臂基线**（现状 spawn driver + BatchIo 常开）w1/w4 各 ≥3 窗，0 errors，产出基线表。

### G0'-b InlinePump spike（S–M）

1. **驱动方改造（harness main.rs 内，client 侧为主判据）**：删除/旁路 `tokio::spawn(connection)`，改为 v2 §2.1 最简形态：
   - janitor 任务：持泵状态循环 poll `Connection`（client）/循环 `poll_closed(cx)`（server，**可选项**——时间不够只做 client 侧，判据只要求 client 写+读段）；
   - producer 侧：echo 循环的 `poll_write` 入口与读入口先 try-drive（try-CAS 抢 guard；抢到 = 内联 poll Connection 到 Pending/队列空；抢不到 = 通知槽唤醒 janitor + 立即继续原路径）；
   - waker 槽协议：最简 (a) last-driver-wins + 通知槽（锁内只 take 所有权、锁外 wake）+ 流关闭显式 re-arm；**必须**加「3s 无进展即 panic」护栏（防挂死吞掉判定）与 paused-clock 思路的丢失唤醒自检（harness 内至少一条断言）。
2. **三臂对照**（同窗 AB/BA 交错，w1 为主判据窗、w4 复核）：
   - **A** = 现状 spawn driver + BatchIo 常开（基线，G0'-a 产出）；
   - **B** = InlinePump + BatchIo 常开（**判据臂**）；
   - **C** = InlinePump + BatchIo 关闭（归因臂，判定交互效应归属）。
3. 每臂记录：分段 p50/p99（写侧、读侧）、`enqueue_to_wire_us` 分布、`frames_per_wake` 分布、`flush_actor` 归属占比、guard 竞争率（try-drive 失败次数 / 总尝试）、吞吐、0 errors 断言、3s 护栏未触发。

## 4. 验收判据（预登记，逐条硬门）

| # | 判据 | 通过线 |
|---|---|---|
| ① | B vs A 写侧「send_data 返回→wire 首写」p50 | **≤8µs**（≥50% 削减） |
| ② | B vs A 读侧「wire read→app 可读」p50 | **≤2.5µs**（≥50% 削减） |
| ③ | w1 吞吐/p50 零回退 | ±5% 带内 |
| ④ | **合批节律（PM 必测项）**：B 的 `frames_per_wake` 分布与 `enqueue_to_wire_us` 分布不劣于 A（90 分位不劣；禁「guard 内联驱动把 BatchIo ≤3 轮 probe 窗提前关掉」的形态——表现为 B 中 staged 字节在 probe 未满轮次即上线的比例显著升高） | 不劣于 A |
| ⑤ | guard 竞争率（观测，先验 <5% 可接受——依据：单流锁相 0ppm + 4 流错相错相叠加） | 记录并评估，不设硬门 |
| ⑥ | errors = 0；3s 无进展护栏未触发 | 全窗 |
| ⑦ | 窗口纪律：AB/BA 交错、离散 >15% 判 CONTAMINATED 重跑 | 全窗 |

**裁决**：①–④ + ⑥ 全绿 ⇒ M1 机制成立，进产品接线票（grpc client 单家族灰度先行，接线任务书另出）；任一不达 ⇒ **M1 闭卷**，REPORT.md 记失败模式（哪个段、哪条交互），不进产品。

## 5. 非目标

不改产品代码；不改 vendored h2（零 patch/零 REBASE——BatchIo probe 节律只从 harness 外部 stamp 观测）；不跑 matrix 端到端；不接 mux/dns/observatory；不开 PR；不碰 u1-pin 工作树与 `crates/udf-frame`；不做 server 侧判据（可选实验臂，判据不依赖）。

## 6. 调研源

`docs/architecture/udf-派生层架构设计v2-唤醒链治理-2026-12-28.md`（§2.1 机制 / §3 判据）；`reports/2026-12-28-grpc-rootcause/REPORT.md` + `stagebench/`（harness 骨架与 stamp 形态）；`reports/2026-12-28-grpc-wake/REPORT.md`（BatchIo 机制与 probe 节律）；`vendor/h2/src/{client,server,batch_io}.rs`（只读）。

## 7. 输出与回执

- `reports/2026-12-28-gate0prime/REPORT.md`：VERDICT（PASS/FAIL/CONTAMINATED）+ 判据表逐条结果 + 三臂原始 jsonl 落盘 + 交互项（判据④）专项图/表；
- 回执 PM 一行（判据结论 + 是否进产品接线票）；
- harness 临时 target 构建产物用完清理（磁盘看守纪律）。
