# Xray-core-rust 性能优化规划（基线：26.12.22）

> 日期：2026-12-24 · 状态：规划基线（未改产品代码）
> 基线证据：`reports/2026-12-24-risk-test.md`、`reports/2026-12-24-risk-test/{matrix-15s,singbox-15s,stress-*,*-stress}/`
> 总票：`Xray-core-rust-l2u7m` · UDF 预留票：`Xray-core-rust-9j8v1` · 门禁票：`Xray-core-rust-gdtm3`

## 0. 口径与目标

- **对照实现**：Go Xray `26.12.22`（`D:/tmp/xray-v2612/xray.exe`）+ sing-box `1.14.11`（本地 release 二进制，仅在 `reports/2026-12-24-risk-test/sing-box/`，不进 PATH/用户目录）。
- **每个协议的目标** = **best-of(Go, sing-box)** 之上：
  - 吞吐 ≥ best × **1.05**（stretch ×1.10）
  - p50 ≤ best（延迟）；wireguard/masque 另有轮询税修正目标（→1–2ms 档）
  - 6min 压测 RSS 无持续增长、alloc/MB 不回归、0 新增错误
- **无外部对等实现**（dns inbound）：本仓自对照，qps 不回退、p50 ≤1ms（当前 32k UDP qps / p50 0.11ms）。
- **测量纪律**：10–20% 差异必须同窗交错 A/B 3 轮复核；15s 顺序矩阵仅作巡检，不能当最终裁决。
- **红线**：不动 vision splice gate/DIRECT（双 revert 前科）；不改公共 API/配置语义；不以删校验/降安全/关池换吞吐；不新增无第二消费者的抽象。

## 1. 当前基线（best-of）

### 1.1 15s 全协议矩阵（22 项有外部对照；Rust 仅 5 项打过 best-of）

| 协议 | Rust MB/s | Go | sing-box | best | 差距 | Rust p50 | best p50 |
|---|---:|---:|---:|---:|---:|---:|---:|
| anytls | 128.43 | — | 167.82 | 167.82 | -23.5% | 0.450 | 0.358 |
| grpc | 92.17 | 140.55 | 80.96 | 140.55 | -34.4% | 0.603 | 0.426 |
| http_proxy | 146.83 | 174.68 | — | 174.68 | -15.9% | 0.403 | 0.332 |
| hysteria2 | 53.36 | 41.46 | 38.79 | 41.46 | **+28.7%** | 0.977 | 1.258 |
| naive* | 74.62 | — | 2.04 | 2.04 | **+3558%** | 0.699 | 30.817 |
| reality | 143.06 | 168.82 | 211.11 | 211.11 | -32.2% | 0.405 | 0.285 |
| splithttp | 1.55 | 1.32 | — | 1.32 | **+17.7%** | 45.548 | 60.309 |
| ss | 131.37 | 162.71 | 169.86 | 169.86 | -22.7% | 0.460 | 0.342 |
| ss2022 | 136.17 | 165.80 | 214.68 | 214.68 | -36.6% | 0.441 | 0.280 |
| trojan_grpc | 92.98 | 138.33 | — | 138.33 | -32.8% | 0.608 | 0.430 |
| trojan_tls | 143.17 | 159.21 | 219.24 | 219.24 | -34.7% | 0.413 | 0.274 |
| tuic | 60.24 | — | 42.77 | 42.77 | **+40.8%** | 0.883 | 1.134 |
| vless_httpupgrade | 151.01 | 175.96 | 207.48 | 207.48 | -27.2% | 0.382 | 0.288 |
| vless_kcp | 1.25 | 0.97 | — | 0.97 | **+28.6%** | 46.399 | 50.320 |
| vless_mux | 93.18 | 178.86 | — | 178.86 | **-47.9%** | 0.665 | 0.323 |
| vless_tcp | 159.04 | 178.88 | 193.93 | 193.93 | -18.0% | 0.369 | 0.274 |
| vless_tls | 142.93 | 172.41 | 218.56 | 218.56 | -34.6% | 0.409 | 0.276 |
| vless_vision_enc | 102.05 | 174.06 | — | 174.06 | **-41.4%** | 0.565 | 0.335 |
| vless_vision_tls | 146.66 | 180.52 | 215.21 | 215.21 | -31.9% | 0.398 | 0.280 |
| vless_ws | 151.55 | 59.22 | 221.99 | 221.99 | -31.7% | 0.380 | 0.271 |
| vmess | 125.51 | 168.61 | 170.78 | 170.78 | -26.5% | 0.470 | 0.338 |
| vmess_ws | 122.01 | 98.50 | 164.16 | 164.16 | -25.7% | 0.484 | 0.358 |

> *sing-box naive 15s 仅 2.04 MB/s / p50 30.8ms，明显异常；先复核其配置再作为最终基线，不能据此自满。

### 1.2 6min/模块长测项

| 项 | Rust | 对照 | 差距/结论 |
|---|---|---|---|
| **wireguard** | 6.78 MB/s / p50 11.30ms | Go 30.08 / 1.96ms | **-77.5% / p50 5.8×**（轮询税） |
| **masque** | 0.625 MB/s / p50 94.55ms | Go 56.01 / 1.00ms | **-98.9% / p50 94×**（50ms tick） |
| **reverse** | 76.30 MB/s / p50 0.79ms | Go 112.28 / 0.49ms | **-32% / p50 +61%** |
| **XDRIVE** | 1.16 MB/s / p50 53.9ms | Go 1.83 / 39.7ms | **-37% / p50 +36%** |
| **XMC** | 1.11 MB/s / p50 46.9ms | Go 1.20 / 50.0ms | **-7.5%**（按领先口径未胜；票 `7negh`） |
| **loopback** | 160.87 MB/s / p50 0.32ms | Go 160.31 / 0.36ms | 持平（按“Rust 应有优势”未胜） |
| **dokodemo-door** | 200.88 MB/s / p50 0.247ms | Go 233.63 / 0.232ms | **-14.0%** |
| **dns inbound** | UDP 32,068 qps + TCP 2,069 qps，p50 0.11ms | 无外部实现 | 压测通过；**事务 ID 缺陷 `boo73` 另修** |

## 2. 优化分波

### W0 — 固化基准与性能门禁（2–3 天，先于所有改动）

- 把 `reports/2026-12-24-risk-test/` 的矩阵/压测脚本收敛进 `tools/`（版本化、可复跑），写 `docs/benchmarks/baseline-26.12.22.md`。
- 支持 **quick 15s interleaved A/B ×3** 与 **full 360s + 60s drain** 两档；固定记录 Go/sing-box 版本与校验和。
- 先落 **pre-change** 基线（当前 15s 顺序矩阵不算最终 A/B 基线）。
- 票：`Xray-core-rust-gdtm3`、`ueg6u`（对照组补全）、`w9j4j`（DNS 自对照）。

### W1 — 消除固定轮询税（P1，2–4 天；收益最确定）

| 协议/票 | 根因 | 目标 |
|---|---|---|
| masque `imc3o` | `xray-proxy-masque` 服务端 `DRIVER_POLL_MS=50` 驱动轮询 + relay 5ms | 转事件驱动（smoltcp socket waker），吞吐 >56 MB/s、p50 ≤1ms |
| wireguard `aizj4` | `xray-proxy-wireguard` 双向 `RELAY_POLL_MS=5` | 去定时轮询，吞吐 >30 MB/s、p50 ≤2ms |
| reverse `jh220` | `xray-app-reverse` relay/worker 5ms/2ms 轮询 | 事件驱动，吞吐 >112 MB/s、p50 ≤0.5ms |
| XDRIVE `vgje1` | slot/poll 节律（40/50ms） | 对齐并超过 Go 1.83 MB/s、p50 ≤39ms |

验收：每项单独改、单独同窗 A/B；通过后跑 6min 压测 + RSS/错误门。

### W2 — 核心数据面公共税与协议专项（P1，1–2 周）

**先诊断，再改代码**：对 5 条代表链路（vless_tcp、vless_tls、vmess、ss2022、reality）采集 CPU profile + alloc/MB，区分：
- 缓冲/拷贝/MultiBuffer 装饰链、`Reader/Writer` 动态派发/boxing；
- TLS record 读写与每 record 分配；
- 任务唤醒/调度 hop、每 chunk poll 开销；
- 协议编解码/加密自身开销（mux/vision/grpc/ss 等）。

| 子批 | 覆盖 | 票 |
|---|---|---|
| W2a 公共路径 | vless_tcp、vless_tls、reality、trojan_tls、http_proxy、httpupgrade、ws | `h8apu`、`lqvkk` |
| W2b mux/Vision | vless_mux（-48%）、vless_vision_tls（-32%）、Vision ENC（-41%） | `l5npv`、`3qcfi` |
| W2c gRPC/anytls/VMess/SS | grpc/trojan_grpc（-33%）、anytls（-24%）、vmess/ss/ss2022（-18~27%） | `1ymls`、`xribs`、`6eirh` |
| W2d slot/control 类 | XMC、XDRIVE、loopback 优势化 | `7negh`、`vgje1`、`ojda4` |
| W2e DNS 正确性 | 事务 ID 回写 | `boo73` |

> W2 任何缓冲区/池/调度改动必须走 §3 的既有接缝，避免 UDF 接入时二次返工。

**已证实的拷贝/翻转税（2026-12-24 静态审计，先于 profile 落档）**：

| # | 站点 | 证据 | 性质 | 处置方向 |
|---|---|---|---|---|
| C1 | **mux/carrier 下行入站二次全量拷贝** | `xray-buf/src/reader.rs:155-178` `BufferedReader::read_into`：底层 `read_multi_buffer` 读进池化 MultiBuffer（拷贝①，不可避免）后，`piece` 再逐 buffer `dst.write_from(buf.bytes())` 拷进载荷 Buffer（**拷贝②，纯多余**）；调用点 `xray-mux/src/worker.rs:983-1000` `read_exact_into` | 每字节 1 次额外 memcpy | 载荷路径改交 ownership：缓存空且 piece ≤ limit 时直接返回 MultiBuffer piece（或提供「读直落 dst 池页」原语），消灭拷贝②。对齐 Go `buf.Reader` 零拷贝 view 语义 |
| C2 | 每帧池翻转（非拷贝） | `worker.rs:824` `Buffer::new_pooled(size)` 每帧 acquire/return；`writer.rs:22` `STREAM_CHUNK_SIZE=16KiB` 帧粒度（2026-12-25 随 bd 06cln 从 8KiB 提粒，一 chunk 一帧） | 池 churn + 帧头 4 段读 | 随 C1 一并评估：帧粒度池化保留，避免为此引入跨帧大缓冲 |
| C3 | 已确认干净（免改） | 出站 `writer.rs:308-341` meta scratch 复用 + payload `into_buffers` move 进帧 MultiBuffer → carrier writev；pipe 交接 `mem::take`（`pipe.rs:298/531`）；桥 writev | 零载荷拷贝 | 不动；作 W2 改动的对照基线 |

> 先例：3287ef93 优化波（vision 写路径单 IoSlice 直借 + splithttp/grpc/kcp 池化）与 xtls_padding 每帧 `Vec::new` 修复属同类 C1/C2 税，修复后用户实测显著提升——C1 是同族残留病灶，优先级提到 W2a。

### W3 — UDF 平台性能（用户预告的大幅优化；并行不阻塞 W1/W2）

详见 §4。UDF 四维（内存调度、池、线程调度、任务调度）由上游统一优化；本仓准备接缝 + 接 pin + 同窗 A/B。UDF 收益必须在全协议矩阵与 6min 压测上同时验收，不能只看单个协议。

### W4 — 全量复验与收口（贯穿各波 + 最终 2–3 天）

- 每波后：受影响协议 360s 压测 + RSS/alloc 门；
- W2 收口：全部 22 协议 + 长测 7 项 best-of 矩阵重跑，记录新基线；
- 补 `mb8nk` 剩余覆盖（tun 需管理员/Wintun；control plane 单列）；
- 压测稳定性票（`fgnd6` 等）按需单独处理，不混性能改动。

## 3. 当前性能缺口与票面对应

- **W1（轮询/事件驱动）**：`imc3o`、`aizj4`、`jh220`、`vgje1`
- **W2（数据面/协议）**：`h8apu`（sing-box 总缺口）、`lqvkk`（基础传输）、`6eirh`（vmess/ss）、`3qcfi`（Vision）、`1ymls`（gRPC）、`l5npv`（mux）、`xribs`（anytls）、`ojda4`（loopback）、`7negh`（XMC）、`w9j4j`（DNS 自基线）
- **门禁/对照组**：`gdtm3`、`ueg6u`
- **先记录不修的压测/正确性债**：`boo73`（DNS ID）、`he2fd`、`nak77`、`sxgmk`、`w5ihc`、`umohl`、`fgnd6`、`mb8nk`
- **总图**：`l2u7m`

## 4. UDF 性能优化预留（四维，票 `9j8v1`）

### 4.1 原则

1. **协议/应用 crate 不直接绑定 UDF 新内部件**；新性能路径只依赖 `xray-frame` / `xray-buf` 契约层，UDF 实现从下面替换。
2. **不提前造空 trait/空 provider**；先收敛调用点到单一入口，等 UDF API 落地再注入（第二消费者出现才抽象）。
3. **UDF 升级独立 PR + 上游三平台 CI + pin 升级 + 本仓同窗 A/B**；不与协议优化混批，便于归因。
4. **保留现有语义**：生命周期/关闭/错误面/平台兼容/内存上界语义不因性能换实现而变。

### 4.2 四维接入位

| 维度 | UDF 现有/未来件 | 本仓预留接入点 | 协议侧约束 |
|---|---|---|---|
| **内存调度** | `skeleton_infra::memgov`（MemoryPool/BoundedRegistry/CountingAllocator/LeakGuard）、全局分配器 | 全部热分配经 `xray-buf`（`alloc`/`Buffer`/`MultiBuffer`）；配额/预算经 `xray-frame::budget`；未来分配器/arena/内存类在 `xray-cli` 启动装配 + `xray-buf` 内部替换 | 协议不直接 `Vec`/裸分配；新增分配先过 alloc/MB A/B |
| **池** | `PoolManaged` / `PoolBase` / `ObjectPool` / `ThreadPool` | `xray-frame::pool::{BufferPool, ManagedBufferPool, XrayBufPool}` + `PluginContext::set_pool/pool()`；`xray-buf` 分层池；跨连接对象池走 `ObjectPool` | 协议只用 `ctx.pool()` / `Buffer` / `MultiBuffer`；不自造池、不双账本；`PoolManaged` 不硬套纯注册表 |
| **线程调度** | `ThreadPool`（`ThreadPoolTuning`/`RejectPolicy`）及未来调度器 | 收敛 `tokio::task::spawn_blocking` 散点（dns/router/observatory/metrics 等）到 `xray-frame` 执行器/阻塞池句柄；`xray-cli` 启动拥有 runtime/worker 配置；geodata/router 已在用 udf `ThreadPool` | 协议/应用禁自建 runtime 或裸线程；阻塞/CPU 任务只走框架提供的池口 |
| **任务调度** | `FxScope`、`ShutdownCoordinator`、`scheduler::Scheduler` 及未来优先级/分类调度 | `xray-frame::scope::{ComponentScope, ArmScope, ConnScope}`、`compat::spawn*`；后续任务分类（data/control/maintenance）只加在框架层入口，不改协议调用点 | 所有托管任务走 scope；②类豁免逐站 allow 不扩大；禁 `JoinSet`/自建账本双份记账 |

### 4.3 依赖与排期

- **不被 UDF 阻塞的（先做）**：W1 轮询税、W2 的协议自身编解码/拷贝削减、事件驱动化。
- **依赖 UDF 接缝准备的（W2 中同步收敛）**：缓冲区/池命中率、阻塞调用收敛、任务分类元数据位置。
- **UDF-gated（等上游）**：新分配器/arena、全局池算法、线程池/调度器策略、任务优先级调度。
- 交付顺序：**上游优化 → 本仓 pin 升级 → 全矩阵 A/B → 全绿才合**；若单一协议涨、其他协议退，按矩阵最差项裁决，不合并。

### 4.4 先做 UDF 低依赖项（2026-12-24 用户指示）

在 UDF 自身完成「内存调度 / 池 / 线程调度 / 任务调度」优化前，优先解决不依赖 UDF 新件的确定性缺口，避免等上游：

1. **W1 全部**（事件驱动替代固定轮询）：`imc3o` masque、`aizj4` wireguard、`jh220` reverse、`vgje1` XDRIVE —— 只改各自 relay/driver 唤醒机制，不依赖 UDF 新 API。
2. **W2 协议局部税**：mux/Vision 帧处理、gRPC、AnyTLS、VMess/SS/SS2022 编解码与拷贝、TLS record 边界、DNS 事务 ID（`boo73`）—— 前提是 profile 证明根因在协议/传输自身，不依赖 UDF 新分配器/调度器。
3. 暂缓到 UDF 优化落地后再做：`xray-buf` 分配器/池算法替换、全局 `ThreadPool`/runtime 参数调优、任务优先级/分类调度（W3 接入），以及由此产生的公共数据面行政税（buffer/pool/task hop）。
4. 若某项根因跨公共 buffer/pool/调度层且需要 UDF 新能力，**先登记边界，不强改**；按 `9j8v1` 接缝收敛后等 pin 升级。

## 5. 验收门（每波统一）

1. **同窗交错 A/B ×3**：Rust 改动前 vs 改动后（quick 15s）；主指标 = 吞吐中位 + p50/p95 + alloc/MB + RSS。
2. **受影响协议 full 360s + 60s drain**：0 新增错误；RSS slope 达 `check_stress_leak.py` PASS。
3. **回归门**：未改协议不得劣化 >3%；同协议吞吐目标 ≥ best-of×1.05，延迟 ≤ best-of；未达标不关票。
4. **工程门**：fmt/clippy/doc/质量门（CI 已定义）；平台敏感改动补 Linux（WSL）编译验证。
5. **记录**：所有结果落 `reports/`；新基线写回 `docs/benchmarks/`。

## 6. 风险

- 15s 顺序 quick matrix 噪声大（10–20% 必须同窗交错复核）；sing-box naive 异常需先核对配置。
- W1 去轮询若改成忙等会烧 CPU/挤占其他任务，必须用真正 waker/事件且观察 CPU 利用率。
- W2 “公共税”未经 profile 前不预设根因；每个假设须有 alloc/CPU 证据与 A/B。
- UDF 接缝若变成协议层大改，会与上游演进冲突；坚持“先收敛调用点、后注入实现”，接口变动走提炼回路/pin 流程。
- TUN/Windows 管理员限制、控制面协议（stats/observatory/geo/policy）仍需单独立项补压测。

## 7. 5 维自评

| 维度 | 分 | 依据 |
|---|---|---|
| 准确性 | 4.7 | 基线数字取 2026-12-24 实测矩阵/压测与 best-of 计算；未重跑 15s 矩阵，仅汇总既有结果 |
| 完整性 | 4.8 | 覆盖 22 协议 + 8 长测项、W0–W4、UDF 四维接入位与票面映射；未覆盖 tun/控制面单列 |
| 清晰度 | 5 | 目标/口径/波次/票号/验收表单一来源 |
| 可执行性 | 4.7 | 每个 P1/P2 已有票、W1 有具体根因与目标；W2 前有诊断门 |
| 简洁性 | 4.5 | 单文档承载规划，未重复基线原始数据细节 |
