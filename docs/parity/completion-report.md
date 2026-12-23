# Go v26.11.9 对拍完成度总报告

> 归属：bd `9q08b`（GH #2 G4）——GH #2「Audit Go→Rust feature parity」交付物 5「区分实现存在 / 生产接线 / 互操作验证 / 压力验证的总体完成度报告」的文档形态。
> 记录时点：2026-12-22 @ `afb60ebd`（batch17）。
> 基准：Go Xray-core **v26.11.9**（commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`），pin 于 `.github/actions/fetch-go-baseline/action.yml:32-33`，CI 断言版本不符即红（同文件 :47-48）；起点 v26.9.9（README.md:5），基准 2026-11-10 由 26.10.17 升至 26.11.9（CLAUDE.md 头部）。
> 姊妹篇：实现矩阵见 [parity-matrix](parity-matrix.md)，优化台账见 [optimization-ledger](optimization-ledger.md)。

## 1. 审计线与伞票

- **GH #2**（"Audit Go→Rust feature parity and validate Rust-specific optimizations"）：审计记录以 41 条评论形态在票（G0–G6 组记录 + #726–#733 findings），绑定 Rust baseline `684daae1` + Go `676eaf66`（评论 2026-11-24）；2026-11-24/25 完成 audit→design 转段；**2026-12-21T15:48:44Z 关闭**（GitHub API 实证，约在 batch16 #1074 合入后）。
- **伞票收口审计**（bd 0udfb，2026-12-22）：`reports/2026-12-22-umbrella-0udfb-closeout.md`（主树未入库）18 行判定表 = **12 已满足 / 6 缺口（G1–G6）**；G4（交付物 1/3/5 文档形态缺失 + CLAUDE.md 文档地图过期）即本三件文档 + CLAUDE.md §3 索引，本 commit 交付后 G4 收口。

## 2. batch 合入清单（2026-12，git log 实证 @ `afb60ebd`）

| PR | commit | 合入日 | 内容（commit 主题摘录） |
|---|---|---|---|
| #1059 | `2a410b2e` | 2026-12-20 | batch（首批）：集成剩余 functional-group PR（GH #5/#7/#236/#369/#393/430 等） |
| #1060 | `93ed0960` | 2026-12-20 | batch2：MASQUE netbuf/polling + hub gate，VMess benchmarks/UDP alloc，DNS identity/cache warming |
| #1061 | `f0aca38e` | 2026-12-20 | batch3：TUN Windows/config/sysroute parity 组 + 测试隔离清理 |
| #1062 | `fe364738` | 2026-12-20 | batch4：VMess TCP read-half 原地解码、TUN/WG lifecycle+half-close+ICMP+fragments、main-relay bufferSize pipe |
| #1063 | `b5bdc7b1` | 2026-12-20 | batch5：Go protobuf TypedMessage 动态 proxyman 解码（子集）+ DoQ 连接复用证据/竞态修复 |
| #1064 | `6c08eeb8` | 2026-12-20 | batch6：Hysteria FIN EOF + TCPResponse pipelining + Brutal pacing/vendor quinn-proto patch |
| #1065 | `ca789cef` | 2026-12-20 | batch7：Geodata cron 时区、expect panic 清理、runtime hardening、Instance 隔离 |
| #1066 | `a91aef9a` | 2026-12-20 | batch8：事务性 reload contract、TUN DNS/resolveOnOwn、runtime staged inbound/memory coordinator/动态 API policy |
| #1067 | `705a7bac` | 2026-12-20 | batch9：共享队列字节账本、browser dialer parity、bounded admission 生产接线 |
| #1068 | `8a29f546` | 2026-12-21 | batch10：RX 硬账本、component 域残余、TLS profile 修正、事务性 geodata 发布 |
| #1069 | `f461689c` | 2026-12-21 | batch11：scoped Brutal 定时器分辨率、TUN cadence 证明、per-entry 插件实例身份 |
| #1070 | `7925ed35` | 2026-12-21 | batch12：Brutal 独立 pacing 预算、Observatory burst 准入界定、Router Darwin 查找 parity |
| #1071 | `c677510c` | 2026-12-21 | batch13：dispatcher SniffOutcome/parser parity、features contract 更名、DNS Lua 脚本引擎 |
| #1072 | `4e0471cc` | 2026-12-21 | batch14：mux scheduler、reverse portal lifecycle、MASQUE H3 carrier、Android process finder、P3 清理 |
| #1073 | `44a40395` | 2026-12-21 | batch15：proxyman untagged registry + list_handler_tags + mux arm release；curve25519-dalek 5.1 |
| #1074 | `cc6a2f9c` | 2026-12-21 | batch16：BTLS pin d88da9f1 迁移、REALITY 服务端 ML-DSA-65 签名、router Lua scripting |
| #1075 | `afb60ebd` | 2026-12-22 | batch17：本地 CI-parity 门、btls pin ops doc、macOS test-leg fix、ride-along ledger generator |

批次证据：每批 PR required 门全绿（#1074 关联 run `50820399772` 18 门全 pass 为样例，closeout 判定表 #7）；逐批 closeout 报告见主树 `reports/2026-12-20-batch*-closeout.md` 系列（未入库）。

## 3. 31 票审计收口账（22 + 9）

审计 absorbed 票共 **31 张**（GH #115–#740 族，伞票收口审计口径；来源 closeout 判定表 #5 与 G1 行）。

- **收口审计时点（2026-12-22）：22 closed / 9 open**。22 张的关闭载体 = 2026-12-20/21 的 functional-group 与 batch 波（§2 清单 + 更早的 #1004–#1052 修复潮）；逐张明细以 bd 票面为准（export 快照 `D:/tmp/bd-all.jsonl`，随 closeout 审计生成）。
- **当时 9 张 open**（closeout G1 原文）：cl31j（GH #140 mux）、o0zmw（GH #143 reverse）、z2anf（GH #145 link）、9w8rs（GH #734）、0dfxq（GH #735 transport）、mniag（GH #736 TUN）、wbvl4（GH #737 buffer）、hqesk（GH #738 DNS）、gmwog（GH #739 geodata）。
- **审计后再收 6 张**（bd ✓ CLOSED 当场验证 + GitHub 关闭日 2026-12-21）：#145 z2anf、#735 0dfxq、#736 mniag、#737 wbvl4、#738 hqesk、#739 gmwog（另 #291、#745、GH #733 brpfs 同日关闭）。
- **现存 absorbed-open 3 张**：cl31j（#140）、o0zmw（#143）、9w8rs（#734）——现状与 why-open 见 §5。
- 配套簿记：per-Issue ledger 缺口票 sugjv 与 #734 收敛方案伞票 qx5xc 均于 2026-12-21 关闭（bd ✓）；G6 簿记缺口（brpfs 未关）已消除。

## 4. GH issue 关闭清单

- **总量**：44 open / 其余 closed（`gh issue list --state open` @ 2026-12-22）。
- **已关闭的审计族**（GitHub closedAt 实证）：
  - 伞票 **#2**（2026-12-21）；findings 族 #726–#733：#727（12-05）/ #728（12-09）/ #729（12-08）/ #730（12-19）/ #731（12-09）/ #732（12-08）/ #733（12-21）/ #726（12-08）——其中 #726/#732 按 closeout 判定表 #5 归「inherited upstream hardening」；
  - redesign 族：#740（12-14）、#735–#739、#745、#291（均 12-21）。
- **仍 open 的 44 张构成**（family 计数，open 清单实证）：架构三票 + 锚点 4 张（#140/#143/#147/#734）；TUN 族 16 张（#135–#188）；Geodata 族 12 张（#394–#430）+ 接线 #722；Log 族 7 张（#364–#374）；routing 2 张（#12/#19）；文件日志 #489；CI pin #68（bd ptpxr 已关，GH 侧未同步）。功能族 open 票的收敛归属 = #734 重设计线（qx5xc 台账机械分档已落档后关闭）。

## 5. 残余 8 票现状（bd `list --status open` 全集，2026-12-22）

| 票 | 优先级 | 主题 | 为什么还开着 |
|---|---|---|---|
| 62o93 | P1 | xhttp CDN 半速第二半 | 12-21 用户 v2rayN 直连全健康达标、CDN 节点非黄金时段；等用户约定的**黄金窗口 CDN 复测**数字关票（若仍钉 → CF 中继信用/延迟实验 + register/mux 会话线，票面 notes） |
| 9w8rs | P2 | GH #734 全域 redesign 锚 | 26 票组 2026-12-18 判 not-fixed，待锚点批次随收敛线走（closeout G1-(a)/(b) 待 PM 拍板 absorbed 语义） |
| cl31j | P2 | GH #140 mux 架构 | batch14/15 已落 scheduler + LaneGate + arm release；残留控制车道 FIFO 公平性、per-Session 字节预算（closeout G1） |
| ieybd | P2 | CI 基建：macOS-15 Interop runner 饥饿 | runner 未分配 → cancelled/steps=0 阻塞 PR 末门；基建票，与 G3 门可见性策略联动 |
| o0zmw | P2 | GH #143 reverse 架构 | batch14 已落 portal lifecycle；票面无复核 note，state-unclear 自 2026-12-02（closeout G1） |
| xrwhr | P2 | GH #147 runtime lifecycle 设计 | 设计票：「reload contracts 落在现有 owner；无多组件 reload API 前不引入 global generations」——待 coordinator 出现才可落地；票面自注创建后从未复核 |
| yjvru | P2 | GH #2 G2 真机 32-node 矩阵 | batch17 已把 schedule 写进 feature 树（interop.yml:16-18），但 GitHub schedule 只从 default 分支触发 ⇒ **合入 master 前不生效**；还需 secret 节点表跑一轮 full matrix 记录证据（历史 2841 次 run 全 push、0 schedule/dispatch） |
| 9q08b | P3 | 文档三件（本票） | 本 commit 交付三件文档 + CLAUDE.md 索引后可关 |

## 6. 四强度对照（GH #2 验收口径）

| 强度 | 状态 | 证据锚 |
|---|---|---|
| 实现存在 | 16 代理协议族 + 12 传输网络 + TLS/REALITY/ Vision/XUDP/MUX 栈全在树（naive inbound 例外 = Partial） | [parity-matrix](parity-matrix.md) §1-§3 |
| 生产接线 | 生产主路 fail-visible（出站重复 tag/解析失败整配置拒启 o91s4、入站未知协议拒启 vdl95）；中央 match 臂表化；bounded admission 生产接线（batch9 #1067）；每批 PR required 门全绿 | closeout 判定表 #10/#11；§2 |
| 互操作验证 | interop 54 测（Rust↔Rust 12 + Go→Rust 12 + Rust→Go 12 + extra 18）+ UDP 字节级门常开；真机 32-node 最后证据 2026-10-27（93 节点超集 Rust 72/93 vs Go 64/93，仅 Rust 失败 0），其后 CI 缺位 = yjvru 在飞 | [parity-matrix](parity-matrix.md) §4 |
| 压力验证 | 长时压测 12 场景协议矩阵（RSS/FD/吞吐/延迟分位采样，README.md:65 + stress.yml）；ci.yml Test 门 ×4 | README CI 表 |

**结论**：伞票 GH #2 已关闭（2026-12-21）；对拍主线（协议面 + 配置面 + 互操作门）达 release-grade 口径，残余收敛面 = §5 八票（1 张等用户实测、3 张架构/redesign 线、2 张 CI 面真机与 macOS 腿、1 张设计票、1 张本票收口）。上游差异审计可按 fetch-go-baseline 的 pin 对任意新上游 tag 重复执行（closeout 判定表 #18）。

## 7. 文档地图更正

- CLAUDE.md §3 对 `reports/audit-2026-11-06/` 的引用已于 `ea9f506e` 更正为历史快照口径（12-08 磁盘事故后不在树上，未入 git；现状以 bd 票面 + `reports/2026-12-*` 批次报告为准）。
- 本 commit 增补 `docs/parity/` 三行索引（本文件 + [parity-matrix](parity-matrix.md) + [optimization-ledger](optimization-ledger.md)）。
