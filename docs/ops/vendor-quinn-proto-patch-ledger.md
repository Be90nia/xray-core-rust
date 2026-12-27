# vendor/quinn-proto patch 台账 — bd dweqc 对账（2026-12-27）

> 对账对象：`vendor/quinn-proto`（crates.io **quinn-proto 0.11.19** + 本地 patch）。
> 台账本体按 h2 REBASE.md 同族纪律本应落 `vendor/quinn-proto/REBASE.md`，但 vendor/ 红线只读
> （本次任务授权面 = docs/ 台账），故对账结果落本文件；REBASE.md 的补登记列为「残余动作」。
> 分支 `chore/quinn-ledger`，基线 master `63b0b3d9`。

## 基线与方法（可复跑）

- 基线指纹：`.crate` sha256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`
  （本机 cargo registry 实测一致）；`.cargo_vcs_info.json` = `quinn-rs/quinn@8192ed399a26a6e8f0aba43d10ec8badaa5b905e`。
- 接线：根 `Cargo.toml` `[patch.crates-io]` `quinn-proto = { path = "vendor/quinn-proto" }`。
- 方法：本机 registry 解包源 `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/quinn-proto-0.11.19/`
  与 vendor 树 `diff -rq`（剔除 `.cargo-ok`）→ **差异全集 = 6 个 src 文件 + REBASE.md（仅 vendor 侧新增）**；
  `Cargo.toml` / `Cargo.toml.orig` / `LICENSE-*` / `Cargo.lock` 与上游逐字节一致。再逐文件 diff 与
  `vendor/quinn-proto/REBASE.md` 登记面比对。

## 结论

4 个 patch 面。REBASE.md 登记了 2 个（F1/F2，登记内容与实码逐一吻合）；**F3（bd aghxe / GH #236，
3 文件）实码存在但零登记**（票 dweqc 的原始风险）；REBASE.md 三处表述 + 根 `Cargo.toml` quinn-proto
注释因 F3 落地而过期。

## 三列清单

### ① 登记了（REBASE.md 有，与实码一致）

| 面 | 文件 × hunk | 引入 / 重放 commit | 判定 |
|---|---|---|---|
| **F1** assume-peer datagram（hysteria2 UDP 下行，对齐 quic-go `AssumePeerMaxDatagramFrameSize`） | `src/connection/datagrams.rs` `Datagrams::max_size()` 单 hunk：`peer_params.max_datagram_frame_size?` → `match`，`None` 分支按本地 `path.current_mtu()` 推上限 | 引入 `119d9b67`（UDP relay 数据面）；重放 `6e5745c6`（0.11.18）、`4e7be3da`（0.11.19，bd nza5s） | 一致：REBASE「唯一 patch 面」表 4 行语义与 diff 吻合；码内 `REBASE(quinn>=0.11.19)` 注释在位 |
| **F2** GH #231 DATAGRAM 单帧上限 ⊥ 收包队列预算 | `src/config/transport.rs`（字段 + setter + Default 置 None + Debug 一项）；`src/transport_parameters.rs`（广告值 = `buffer_size.map(\|x\| max_datagram_frame_size.unwrap_or(x))`）；`src/connection/datagrams.rs` `received(.., window, max_frame_size)`；`src/connection/mod.rs` `Frame::Datagram` 调用点补传 | `02e07396`（PR #878） | 一致：REBASE「第二个 patch 面」表格 4 行与四文件 diff 逐一吻合；`None` 时逐字节等价上游 |

### ② 没登记（实码有，REBASE.md 无）

**F3 · bd aghxe / GH #236「Brutal 独立 pacing 预算」— 3 文件 4 处生产 hunk + 3 处 vendor 本地测试**
vendor patch 由 `6c08eeb8`（PR #1064：pacing.rs + mod.rs close-bypass）与 `7925ed35`（PR #1070：
congestion.rs 钩子 + mod.rs pacing_window 推导）落地；Rust 侧消费由 `1e55ca1d`（PR #1029）引入。
码内注释已自记「bd aghxe / 2026-12-21 PM 授权」（唯一有码内台账痕迹的面）：

| 文件 | hunk 要点 | 语义 |
|---|---|---|
| `src/congestion.rs` | `Controller` trait 新增默认方法 `pacing_window() -> Option<u64> { None }` | `None`（缺省）⇒ 沿用 `window()`，逐字节等价上游 |
| `src/connection/mod.rs` | ①发包闸条件加 `&& !close`（CONNECTION_CLOSE 绕过 cc/pacing 闸，RFC 9000 §12.5：close 包不做拥塞控制；否则 cwnd 饱和时 close 包永堵、对端只能等 Timer::Close）②`pacing.delay()` 的窗实参 `congestion.window()` → `pacing_window().unwrap_or_else(\|\| window())` ③vendor 本地测试 `close_bypasses_saturated_congestion_window`（`#[cfg(feature = "rustls-ring")]`） | ①是全局行为修正（非仅 Brutal）；②对 None 控制器等价上游 |
| `src/connection/pacing.rs` | `delay` 目标从「补满整个 burst 桶」（`bytes_to_send.max(self.capacity)`）改为「下一 datagram 预算」（`bytes_to_send`）；vendor 本地测试重写 + 新增 `delay_targets_next_datagram_budget`、`coarse_timer_wake_preserves_target_rate`（1ms 粗定时器模型断言 0.95-1.10× 目标速率） | ⚠️ **全局行为变化**（所有控制器，不只 Brutal）：修 1×BDP Brutal 窗（容量≈2ms 流量）下 ~2.5ms 唤醒周期钉死吞吐 0.62-0.85× 的粗定时器耦合 |

- 消费点：`crates/xray-transport-quic/src/congestion_swappable/brutal.rs`（`PACING_WINDOW_MULTIPLIER = 0.8`，master `63b0b3d9` :43；预算 = 0.8×bps×rtt）+ `quinn_bridge.rs`（`pacing_window()` impl：Brutal 返回 Some，CUBIC/BBR 返回 None）；守卫 = `crates/xray-transport-hysteria/tests/brutal_pacing_e2e.rs` + `quinn_bridge.rs` 单测（`brutal_pacing_window_is_pacing_budget_for_quinn_pacer` 等）。
- 升级语义：cwnd 保持 Go 字面 2×bps×rtt（ACK 时钟余量），速率闸移交 `pacing_window()`（0.8×）——**禁把 cwnd 改回 1.0**（票 dweqc 原文）。

### ③ 登记过期（文档与现状不符）

| 位置 | 过期内容 | 现状 |
|---|---|---|
| `vendor/quinn-proto/REBASE.md`「## 唯一 patch 面」节标题 | 暗示全树仅一个 patch 面 | 现共 4 面（F1/F2/F3 及 F2 与 F1 同文件叠加） |
| `vendor/quinn-proto/REBASE.md`「## 升级流程」step 3 | 「重新叠**这一个** hunk」（只写 F1） | 升级需重放 3 组：F1 单 hunk、F2 四文件、F3 三文件——缺 F3 重放指令即票 dweqc 风险本体 |
| `vendor/quinn-proto/REBASE.md`「## 禁止事项」已登记面清单 | `已登记面 = datagrams.rs + config/transport.rs + transport_parameters.rs + connection/mod.rs（#231 调用点）` | 缺 `src/congestion.rs`、`src/connection/pacing.rs`；mod.rs 只记 #231 调用点、漏 aghxe 两处生产 hunk |
| 根 `Cargo.toml` `[patch.crates-io]` quinn-proto 注释（master `63b0b3d9` :262-267） | 「唯一本地 patch 见 REBASE 注释：…datagrams.rs」 | 同上缺 F3 三文件 |

## 升级迁移清单（下次 quinn-proto 升级必须重放，缺一即功能回归）

| 面 | 文件 | 重放要点 | 上游等价判定 |
|---|---|---|---|
| F1 | `src/connection/datagrams.rs` `max_size()` | assume-peer match + 本地 MTU 推导；`REBASE(quinn>=<新版本>)` 注释同步 | 新版 `max_size()` 若仍 `peer_params.max_datagram_frame_size?` ⇒ patch 保留；若上游出等价 assume API ⇒ 删 |
| F2 | `transport.rs` / `transport_parameters.rs` / `datagrams.rs` / `mod.rs` | 独立 `max_datagram_frame_size` 旋钮 4 处 | 上游若自拆两旋钮 ⇒ 按名对齐后删 |
| F3 | `congestion.rs` / `connection/mod.rs` / `connection/pacing.rs` | `pacing_window()` 钩子 + `!close` 闸旁路 + delay 下一 datagram 预算；三处 vendor 本地测试随迁（不进 workspace 测试面） | 钩子 None 路径与 mod.rs 推导对 None 控制器须逐字节等价上游；上游若自带独立 pacing 预算 API ⇒ 钩子面按名对齐后删，`!close` 与 delay 目标两处仍需逐版判定 |

验证四条沿用 REBASE.md 升级流程 step 5（cargo tree / check / `cargo test -p xray-transport-hysteria` /
hysteria2 真机 UDP 互通），另加：`cargo test -p xray-transport-quic brutal` + `brutal_pacing_e2e`。

## 残余动作（1 项，绑定下一次有授权的 vendor 触碰）

`vendor/quinn-proto/REBASE.md` 补 F3 节 + 修上表三处过期表述（根 `Cargo.toml` 注释一并）。本台账已含
全部重放指令与判定依据，迁移知识不因 REBASE.md 滞后而丢失；票 dweqc 的诉求（升级必须迁移 F3、入台账）
由本文件满足。

## 对账验证记录（2026-12-27）

```
sha256sum ~/.cargo/registry/cache/…/quinn-proto-0.11.19.crate
  → 0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe  （与 REBASE.md 基线指纹一致）
diff -rq <registry>/quinn-proto-0.11.19 vendor/quinn-proto --exclude=.cargo-ok
  → 仅 REBASE.md（vendor 侧新增）+ 6 src 文件 differ；其余文件逐字节一致
git log --oneline -- vendor/quinn-proto
  → 7925ed35 / 6c08eeb8 / 02e07396 / 4e7be3da / 6e5745c6 / 119d9b67
git log -S AssumePeerMaxDatagramFrameSize -- vendor/quinn-proto → 119d9b67、4e7be3da
git status --short（本 worktree）→ 干净（仅本台账 docs 改动）
```
