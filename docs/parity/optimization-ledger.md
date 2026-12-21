# 性能优化台账（Rust-only optimization ledger）

> 归属：bd `9q08b`（GH #2 G4）——GH #2 交付物 3「Rust-only optimization ledger（保留 / 需要补证 / 需要修正 / 建议移除 四档）」的文档形态。
> 记录时点：2026-12-22 @ `afb60ebd`。
> 证据纪律：性能改动必过 A/B 门（CLAUDE.md §5 用户裁决 2026-11-05）+ 同窗交错纪律（[baseline](../benchmarks/baseline.md) 2026-10-27 定稿节）；无 A/B 数据的项标「优化假设/尚未证实」，不写成性能提升。
> 注：标「主树未入库」的报告为 2026-12 批次报告（`reports/2026-12-*`），随 batch18 文档票前的批次落档，本文件只引用其数字与出处路径。

## 0. 基线锚（docs/benchmarks/baseline.md）

- loopback 吞吐健康带 **154-167 MB/s**（enc8x 战役同拓扑）；alloc/MB 首测 srv **2.15** / cli **2.22** MiB/MiB（R3，600 MiB 窗）。
- 同一二进制干净窗间漂移可达 ~20%（172→140，同 md5）⇒ 绝对值只在同测量窗内可比；主判据 = 当场交错 A/B 相对差（baseline.md 2026-10-27 校准节）。
- A/B 门判定口径：TTFB median + 每连接构造数 + 构造成本 + 吞吐（不用分配次数当主指标）；劣化超门限（吞吐 -5% / TTFB +5% / 账面 +10%）⇒ 自证回退不保留（CLAUDE.md §5）。

## 1. 窗钉族（四案，同一模型的四例实证）

模型：`吞吐 = min(窗)/RTT` 锁步；窗=计数器零预分配，稳态 ≈ BW×RTT。

| 案 | 症状（票面数字） | 根因 | 修法（commit） | 实测 | 现状/档位 |
|---|---|---|---|---|---|
| **88m0** TCP 接收窗 | 高 RTT 下载吞吐 = 窗/RTT 锁步 433KB/s（接收窗出生掷签钉 64KB） | DRS 自稳定钉窗孪生 | 缺省 SO_RCVBUF 4MB（3e755458，2026-10-08） | Go 对照 10/10 全净实锤 rust 缺陷 | **需要修正（已修正）**：bd r5j96（2026-11-05）撤销 4MB 缺省——Linux `net.core.rmem_max` 缺省 208KB 钳死且锁死内核 autotune（WSL netem 150ms 实测 ours 0.80 vs go/sing-box 7.43 MB/s，9×差）；现缺省 = 不设置（`TCP_RCVBUF_DEFAULT=0`）交 OS autotune，修复后 ours 7.09-7.67 追平；显式 sockopt 值保留为 opt-in 运维工具（o93t/u91se：≤4MiB 直通 / ≤64MiB 需 `XRAY_ALLOW_LARGE_RCVBUF=1` / 更大恒拒；`docs/guide-highrtt-sockopt.md` §3.5） |
| **wz2b** h2 上行窗（splithttp 服务端 + grpc 双向） | splithttp 服务端上行 h2 接收窗缺省 1MB → 17.3MB/s@RTT50ms；grpc 出站下载 RFC 缺省 64KB → 0.9MB/s；grpc 服务端 spec 64KB（全仓最狠钉） | hyper/h2 缺省窗 setter 链未调用（「缺的不是 API 是调用」） | `initial_stream_window_size(16MB)`/`initial_connection_window_size(32MB)`（hyper-1.10.1 / hyper-util 直通）+ grpc 16/32MB + `max_send_buf` 4MB→16MB 次级钉 | 解除后 210.7（**12.2×**）/ 224.8（**250×**）；次级钉修后 23.7<25 判据 | **保留**（bd wz2b closed 2026-10-22）；内存面：计数器零预分配、稳态 6MB/流；`adaptive_window` 评估后**不采纳**（64KB 起爬坡伤短窗测速） |
| **enc8x** h2 下行窗 | hyper 默认 send_buf 400KB → min(4MB, 4MB)/0.45s ≈ 8.8 MB/s | 客户端流窗 + 服务端 send_buf 双缺省 | 客户端流窗 2→16MB + conn 窗 32MB + 上行对称；服务端 `max_send_buf_size` 4→16MB（4a5ea630） | 0.3s RTT 高 BDP 路径 **8.8→40-60MB/s**（三组历史数字闭环） | **保留**；本文件基线锚 master `4a5ea630` 即「enc8x h2 流控窗三连修」（baseline.md 头部） |
| **30gf** 真 WAN regime | 真 WAN 27% 轮塌缩至 30-120KB/s（22/30 clean） | 假说=发送侧 SNDBUF/autotune 饥饿——**被证伪** | 无代码改动（关票裁定） | netem 250ms 仿真 20/20 净；真 WAN 好窗 25/25 净@8.5MB/s 线速，proxied/direct 均值 0.97 零代理开销；异常轮全落坏窗 regime | **方法论产出**（bd 30gf closed 2026-10-09）：无可复现 rust WAN 缺陷；「同窗交替 A/B」由此成为全项目性能终判口径 |

## 2. 池化 / 零拷贝波（P1 协议收口）

| 改动 | commit | 内容 | 实测（R4 同法采样，baseline.md P1 对照表） | 档位 |
|---|---|---|---|---|
| splithttp 四处 to_vec 清零 + grpc hunk 单次成型 + kcp 持久 scratch（对齐 Go output.go）+ vision 写路径单 IoSlice 直借 | 3287ef93 | Bytes 所有权转移 + split freeze，wire 零变化 | alloc 次数 srv 188,209→165,722（**-12.0%**）/ cli 464,870→308,355（**-33.7%**）；alloc/MB 字节口径 -0.6%/-2.3%（小对象成本≈0，**次数大降才是收益正身**）；loopback 持平 | **保留** |
| vision 帧缓冲池化 | 7681f7cc | padding/unpadding 改 out-param，`padding_scratch` mem::take 容量流转，downlink 直写复用，稳态零每帧堆分配 | 见上表合并口径；vision 流量 20+ MB/s 用户实测恢复（CLAUDE.md §5 性能战役记录） | **保留**（红线：不碰 vision gate/DIRECT 切换） |
| clippy 数据面禁令护栏 | 同批 | per-crate clippy.toml（xray-buf / splithttp / dispatcher）禁 `slice::to_vec` 与 `MultiBuffer::to_vec`，生产白名单 9 处带理由（baseline.md） | —（防回归机制，非性能数字） | **保留** |
| io.rs 去 box | P1 波 | 瓶颈消除为小对象 | 字节口径 <5% 且 loopback 无差 ⇒ 触发 v1 可证伪条款：**降级为非性能票**，真实收益待真实端点同窗 A/B 复测（baseline.md，如实标注） | **需要补证** |

## 3. btls 汇编恢复（构建配置类，bd jyipl）

| 项 | 内容 |
|---|---|
| 根因 | `btls-sys` build.rs Windows 分支**无条件** `OPENSSL_NO_ASM=YES` → `cpu_intel.cc` 被排除 → AES-NI/AVX2 探测恒 false → 协商 CHACHA20 且 chacha 同样无汇编 → 纯 C 回退，每 record CPU ~7-11× |
| 修法 | `tools/build_boringssl_asm.py`（nasm 编带汇编 BoringSSL）+ `BORING_BSSL_PATH` 预构建路线跳过 cmake（65fc6dcd） |
| 实测（vless+tcp+tls + chrome 指纹，同窗） | **31.6 → 241.2 MB/s（7.6×，best 253.0）**；cli CPU 18.8s → 2.48s；REALITY 组 33.4 → 241.2；无指纹 rustls 参照 339.5 不变；32/32 真机 + interop 12/12 保持；协商转 TLS_AES_128_GCM_SHA256 与 Go 偏好一致 |
| 制度化 | `--check` 三终态（0=PASS / 1=FAIL / 3=UNVERIFIED，bd uuw0e）；release.yml 接 `setup-boringssl-asm` + 发布前硬断言（release.yml:153-157）⇒ CI 产物带汇编；**交付铁律**：非汇编产物禁交付 v2rayN/生产（CLAUDE.md §5） |
| 档位 | **保留** |

## 4. xhttp CDN 吞吐战役（hktfy / 9wktc / 62o93）

| 票 | 判定 | 数字与证据 | 档位 |
|---|---|---|---|
| **hktfy**（S1：下行 flush 与读侧耦合） | 已修+验证 | 根因 = vendored h2 `connection.rs` poll2 仅 Pending 才 flush → 上行喂帧推迟下行 flush。修 = `6ded3889`（C1 帧 1MiB 广告 + C2 poll2 内逐帧非门控 flush-after-write）+ 回填阈值 `min(W/2,4KiB)`（patch 8ecd57c8）。钉桩验证：`flush_gate` 4/4 + `proto::/codec::/frame::` 30/30（`reports/2026-12-21-xhttp-perf.md` §1.1，主树未入库）。bd hktfy closed 2026-12-21 | **保留** |
| **9wktc**（「有效在途 = 窗 50%」） | 根因改判，closed 2026-12-21 | 票面 38.8-40.2 MB/s = 16MiB@32MiB 窗的 50%（rig 实测 2026-11-16）。12-21 重裁定（xhttp-perf 报告 §1.2-1.4）：①票面 50% 来自 python-relay rig 自身队列伪影（票面自注）；②理论更正：即时消费 + 4KiB 回填下窗口约束 = **W/信用单程延迟 = 2W/RTT**，非 W/RTT——32MiB@RTT450ms 理论帽 142MB/s > 一切单跳 TCP 上限 ⇒ 修复后 h2 窗不构成绑定项；③干净 netem rig 实测：隧道 = 同路径裸 TCP **95-97%**（E1 Windows 客户端 111.3 vs ≥114；E2 全 WSL 110.9 vs 114.5）。披露：两轮隧道数字跑在 h1 回退态（rig TLS 拨号问题），传输面无 50% 钉的证明成立，h2-TLS 态 E2E 复测 = 欠账 | **需要修正（已修正）** |
| **62o93**（CDN 半速第二半） | OPEN（P1，唯一在飞性能票） | 用户实测 60→30（2026-11-15）⇒ 处方 61b351c2（桥闸 small 12→32MiB）+ 3573de8f（h2 send_buf 16→32MiB + in-flight 预算 48→128MiB）+ 176/v2rayN 部署。**11-16 对照实测推翻「BDP 钉死」假设**（10-18 内核 vs HEAD 经 CF 同档）；**11-18 部署后用户重测**：xhttp×CDN 31.3-33.7 仍钉 / ws×CDN 46-60 / xhttp×Argo 51-67.8（协议栈无罪）；**12-21 用户 v2rayN（binary 8a29f546）**：直连全部健康达标（raw+reality 33.3@162ms、vision 39.1、trojan-tls 51.3、vl-xhttp-reality-enc 35.2、naive 36.3），CDN 节点 0.1-2.7 @RTT583-1007ms = 非黄金时段——用户约定黄金窗口复测再定票（bd 62o93 notes） | **需要补证**（等用户真机黄金窗数字；若仍钉，下一步 = CF 中继信用型/延迟型实验 + register/mux 会话行为线） |

## 5. 近波（batch2-17）带 A/B 证据的优化

| 波 | PR/commit | 内容 | 证据 |
|---|---|---|---|
| VMess 基准 + UDP alloc | batch2 #1060（93ed0960） | VMess benchmarks/UDP alloc 对齐 | `reports/2026-12-19-vmess-bench.md` + 4 份 csv（主树未入库） |
| VMess TCP read-half 原地解码 | batch4 #1062（fe364738） | 读半原地解码去拷贝 | A/B 前后 12 份 `reports/2026-12-20-vmess-tcp-alloc-ab*.csv`（主树未入库） |
| Brutal pacing 族 | 1e55ca1d #1029 → #1064 → #1069 → #1070 | Brutal window = quinn pacing 预算（GH #236）→ vendor quinn-proto patch → scoped 定时器分辨率（Windows 后台进程节流，bd gpw69）→ 独立 pacing 预算 | `reports/bench/hysteria-pacer-gap-ab-20261220/`（results-old/new ×2 jsonl + summary）+ `reports/2026-12-21-timer-resolution.md` + `reports/2026-12-21-brutal-pacer.md`（主树未入库） |

## 6. 四档总表（GH #2 交付物 3 口径）

| 档 | 项 |
|---|---|
| **保留** | 窗钉 wz2b / enc8x；88m0 显式 sockopt opt-in 面（r5j96 修正后形态）；池化波 3287ef93 + 7681f7cc + clippy 禁令护栏；btls 汇编 jyipl；xhttp flush C1/C2（hktfy）；Brutal pacing 族 |
| **需要补证** | 62o93 CDN 黄金窗用户复测（在飞 P1）；io.rs 去 box（降级非性能票，真实端点同窗复测欠账，baseline.md）；9wktc h2-over-TLS 端到端复测欠账（xhttp-perf 报告 §4.1） |
| **需要修正（均已修正）** | 88m0 4MB 缺省 → 撤销交 OS autotune（r5j96）；9wktc「50% 有效在飞」根因 → 改判 rig 伪影 + 理论更正（2W/RTT） |
| **建议移除** | 暂无在档建议移除项；评估后不采纳的记录：`adaptive_window(true)`（wz2b 票面，伤短窗测速）、4MB SO_RCVBUF 缺省（r5j96，锁死 autotune） |
