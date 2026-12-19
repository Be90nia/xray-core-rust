# benches/ — 性能基准测试

> cargo bench 入口；记录 baseline + 性能回归的源头
> 与 `docs/benchmarks/baseline.md` 对齐

## 用途

criterion 风格基准（buf/crypto/readv/router/transport）—— 数据面/控制面关键路径的循环内分配、读向量、加密吞吐等基线；外加 1 个自带的 VMess 生产数据面 harness（`vmess_bench`，见下）。

## 用法

```bash
# 跑全部
cargo bench --workspace

# 单跑某个
cargo bench --bench buf_bench
cargo bench --bench readv_bench   # 真实端点同窗 A/B 锚点（88m0 战役）
cargo bench -p xray-benchmarks --bench vmess_bench -- --quick   # VMess 冒烟矩阵

# 对比基线（需 criterion 0.4+）
cargo bench --bench buf_bench -- --save-baseline my-feature
cargo bench --bench buf_bench -- --baseline my-feature
```

## VMess 生产数据面 harness（`vmess_bench`，GH #452 / bd nuolo）

测的是**真实生产客户端路径**：`xray_proxy_vmess::dispatcher::make_vmess_dial_fn` →
`VmessConn`（TCP）或 `VmessUdpConn`（UDP，chunk 即 packet），走真实 loopback TCP
socket；对端是本文件内基于生产 `ServerSession` 的轻量 echo peer。覆盖
AES-128-GCM / ChaCha20-Poly1305 × TCP / UDP × payload 64B/1KiB/8KiB/64KiB/1MiB ×
并发 1/32/128（512 可经 CLI 指定）。每组合先 warm-up 再重复 `--repeats` 轮，
记录吞吐、P50/P95/P99、进程级 alloc 次数/字节 per GiB、peak RSS/live heap、
生产 `ArmScope` 在途任务数、close 后内存与任务回收。

```bash
# 默认完整矩阵（约 60 组合 × warmup 250ms + 3×500ms；耗时取决于机器）
# 注意：cargo bench 的 cwd = benches/，相对 --out 落在 benches/ 下；跨目录请用 ../reports/... 或绝对路径
cargo bench -p xray-benchmarks --bench vmess_bench -- --out ../reports/2026-12-19-vmess-bench-raw.csv

# 冒烟 / 子集
cargo bench -p xray-benchmarks --bench vmess_bench -- --quick
cargo bench -p xray-benchmarks --bench vmess_bench -- \
  --transports tcp --ciphers aes128gcm --sizes 64,8192 --concurrency 1,32 --repeats 1
```

要点：

- **UDP 单包上限**：`VmessUdpConn` 的 `single_chunk_capacity` = 8110B（GH #541 整帧
  拒收契约），超过它的 payload（8KiB/64KiB/1MiB）在结果里显式标 `skipped`，不静默
  截断。要看 UDP 上限档可显式传 `--sizes 8110`。
- **alloc 口径**：进程级计数分配器，包含被测 Rust 客户端 + 同进程版本 peer 与 tokio
  运行时开销；单包级精确预算见 `xray-proxy-vmess` 的
  `udp_single_packet_{frame,decode}_alloc_budget` 单测（写侧 0 alloc/包、读侧 1
  alloc/包）。
- **RSS 口径**：`sysinfo` 采当前进程 working set；10ms/25ms 采样峰值，close 后等
  peer 连接与 `ArmScope` 在途任务归零再读 after。
- **Go 对照**：`benches/go_vmess_bench/` 是同配置同流量的 Go 生产路径 harness
  （生产 `encoding.ClientSession`/`ServerSession` + `common/crypto` 的
  `AuthenticationWriter`/`AuthenticationReader`），独立 Go module（`replace` 相对指向
  同级的 Go 基准仓 `../Xray-core`；若 checkout 在别处：
  `go mod edit -replace=github.com/xtls/xray-core=/path/to/Xray-core`）：

```bash
cd benches/go_vmess_bench
go build -o ../../target/go-vmess-bench.exe .
../../target/go-vmess-bench.exe --quick
../../target/go-vmess-bench.exe --out ../../reports/2026-12-19-vmess-bench-go-raw.csv
```

  Go 侧时间戳走 QPC（`clock_windows.go`；本机 Go `time.Now()` 只有 ~1ms 粒度，
  不足以测微秒级延迟）。
- 报告：`reports/2026-12-19-vmess-bench.md`。

## 与 5 维审计关系

- **P1-001 perf**（85% P1 债 = 0；含 AUDIT-PERF-001 trait Box::pin）依赖本目录回归
- **DEBT-023**（v2 性能 baseline CI 钩）**直接消费**本目录产物
- 8 sum/enc8x 战役均依赖本目录的 `readv_bench` 同窗交替 A/B

## 红线

- 不删现有 bench 文件（每次战役的基线遗产）
- 新增 bench 必须带 `--baseline` 命名约定（避免命名冲突）
- bench 文件不写集成测试（用 `tests/` 而非 benches/）
