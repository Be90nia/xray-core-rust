# 协议 × Rust 实现状态矩阵（Go 对拍）

> 归属：bd `9q08b`（GH #2 G4）——GH #2「Audit Go→Rust feature parity」交付物 1/2 的文档形态。
> 记录时点：2026-12-22，Rust @ `afb60ebd`（batch17，分支 feature/batch18-docs）；Go 基准 = **v26.11.9**（commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`），pin 于 `.github/actions/fetch-go-baseline/action.yml:32-33`，CI 断言版本不符即红（同文件 :47-48）。
> 状态口径沿用 GH #2 五分类：**Complete + equivalent / Complete + intentionally redesigned / Partial / Missing / Rust-only extension**。
> 「32/32」一词指 32 节点真机矩阵（`dist/run_full32.py`，节点表走 secret `FULL32_URI_FILE`，不入仓）；本表覆盖协议×传输全清单（16 代理协议族 + 12 传输网络 + 安全栈），逐行给 CI/interop 证据。

## 1. 代理协议（L5）

README 协议清单 16 族（README.md:32）+ 2 个表外形态（naive 出站-only、MASQUE Rust-only）。

| # | 协议 | Rust crate | 方向 | 状态 | 证据（CI/interop/PR） |
|---|---|---|---|---|---|
| 1 | VLESS（Vision / REALITY / mlkem-enc） | `xray-proxy-vless` + `xray-reality` | 双向 | Complete + equivalent | interop vless/vision 用例（`dist/interop_ci.py:156-186`）；本地 12/12 成员（[32-32-acceptance](../../reports/audit-2026-10-27/32-32-acceptance.md) §5）；REALITY 单元 11 + e2e 14（32-32-acceptance §7.1）；batch16 真实 ML-DSA-65 服务端签名（#1074：`crates/xray-reality/src/server.rs` `MldsaServerHooks`/`mldsa65_seed` + Go 逐字节向量 `crates/xray-reality/tests/fixtures/mldsa65_go_vector.txt`）；动态 AddUser 继承 inbound flow（#1004） |
| 2 | VMess | `xray-proxy-vmess` | 双向 | Complete + equivalent | interop vmess 用例（`dist/interop_ci.py:150`）；严格 inbound user/default 解析（#1007）；TCP read-half 原地解码（batch4 #1062，A/B 见 [optimization-ledger](optimization-ledger.md) §5） |
| 3 | Shadowsocks（含 SS2022） | `xray-proxy-ss` | 双向 | Complete + equivalent | interop shadowsocks 两形态（`dist/interop_ci.py:198-205`）；本地 12/12 成员（ss / ss2022，32-32-acceptance §5）；SS2022 UDP relay 落地（GH #525，bd bplls closed） |
| 4 | Trojan | `xray-proxy-trojan` | 双向 | Complete + equivalent | interop trojan+TLS（`dist/interop_ci.py:190`）；fallback path/xver 校验对齐 Go（#1019） |
| 5 | SOCKS | `xray-proxy-socks` | 双向 | Complete + equivalent | Parser Parity 门 SOCKS5 19 用例（ci.yml Parser Parity；口径见 [completion-report](completion-report.md) §2）；全部 interop 用例的客户端入口即 socks inbound；UDP ASSOCIATE 生命周期（GH #510 closed） |
| 6 | HTTP | `xray-proxy-http` | 双向 | Complete + equivalent | Parser Parity 门 HTTP 38 用例（同上）；h2 经 TLS ALPN 协商（GH #629 closed）；重复 inbound start 拒绝（#1005） |
| 7 | DNS（出站协议） | `xray-proxy-dns` | outbound | Complete + equivalent | DnsOutbound 能力检查接受 TCP 53（#1026，a1554b9d） |
| 8 | Dokodemo-door | `xray-proxy-dokodemo` | inbound | Complete + equivalent | Unix-domain stream inbound + KCP unknown-cmd Go parity（#1020，GH #586/#588）；accept/dispatch 数据面补齐（GH #697 closed） |
| 9 | Freedom | `xray-proxy-freedom` | outbound | Complete + equivalent | 拨后终规则复查 + Go 配置 parity（#1030，GH #434）；32 节点真机矩阵每节点直连对照出站即 freedom（`dist/run_full32.py` cfg） |
| 10 | Blackhole | `xray-proxy-blackhole` | inbound | Complete + equivalent | drain 总寿命上限（GH #199，e8c03ce9 #1032）；detached accept/response 任务接管（GH #698 closed） |
| 11 | Loopback | `xray-proxy-loopback` | outbound | Complete + equivalent | 装配路径等价契约测试（`crates/xray-core/tests/assembly_path_equivalence.rs`，共享状态族隔离断言 `same_protocol_multiple_outbounds_are_isolated_per_family`） |
| 12 | TUN | `xray-proxy-tun` | inbound | Complete + equivalent（平台门控） | batch3 Windows/config/sysroute（#1061）+ batch4 lifecycle/half-close/ICMP/fragments（#1062）+ batch8 DNS/resolveOnOwn（#1066）+ cadence proof（#1069）；TUN 真机验证只认真 Linux（WSL2 `/dev/net/tun` 为 no-op，CLAUDE.md §5） |
| 13 | WireGuard | `xray-proxy-wireguard` | 双向 | Complete + equivalent | 路由缓存界定 + booked bytes 预扣（#1052，GH #243/#597）；socket reap（#806）；数据面稳定性（#796） |
| 14 | AnyTLS | `xray-proxy-anytls` | 双向 | Complete + equivalent | 两半链路完成（#1017，GH #602）；入站分片 SOCKS5 目标重组（GH #598 closed） |
| 15 | TUIC v5 | `xray-proxy-tuic` | 双向 | Complete + equivalent | interop tuic 独立协议 inbound/outbound（`dist/interop_ci.py:373-391`）；UDP 关联会话界定（GH #708 closed）；PR #817 |
| 16 | Hysteria2（`hysteria`/`hysteria2` 双注册） | `xray-proxy-hysteria` | 双向 | Complete + equivalent | interop hysteria（`dist/interop_ci.py:317-329`）；幂等 UDP 启动 + 监听关闭保留已建连接（#1046，GH #227/#250/#216）；UDP 会话移除锁（#1018，GH #239）；FIN EOF + TCPResponse pipelining（#1064） |
| 17 | naive | `xray-transport-naive` | outbound only | **Partial** | 出站完整：H2 driver 生命周期绑定 CONNECT/pool slot + 池化多路（#1048，GH #490）；socket options 转发（GH #728 closed）；interop naive 出站用例（`dist/interop_ci.py:393-412`）。**入站未实现**：`dist/interop_ci.py:394-396` 注释「Rust 暂无 naive inbound (xray-transport-naive outbound-only)」，Rust↔Rust 用例因 server 端不支持而 skip |
| 18 | MASQUE（CONNECT-IP over H3） | `xray-proxy-masque` + `xray-transport-masque` | outbound | **Rust-only extension**（Go 基准无独立 MASQUE 协议） | batch14 H3 carrier（#1072，GH #733 closed 2026-12-21）：手工 H3 over quinn + qpack 重写 + hub h2/h3 双栈同端口；Go↔Rust 互操作 4/4 + ALPN 矩阵（`reports/2026-12-21-masque-h3.md`，主树未入库）；残余登记（同报告）：WARP H3 真连未测、H3 客户端未接 SystemDialer UDP 面 |

## 2. 传输网络（L3）

| # | 传输 | Rust crate | 状态 | 证据 |
|---|---|---|---|---|
| 1 | TCP | `xray-transport-tcp` | Complete + equivalent | 全部 interop raw 形态底座；`register.rs` 为授权触碰区（CLAUDE.md §4 红线） |
| 2 | mKCP | `xray-transport-kcp` | Complete + equivalent | interop kcp 形态；unknown-cmd Go parity（#1020）；10-27 门面 kcp 179 tests（32-32-acceptance §6） |
| 3 | WebSocket | `xray-transport-websocket` | Complete + equivalent | interop vless+ws（本地 12/12 成员，32-32-acceptance §5）；fingerprint 面为禁碰区（CLAUDE.md §5 铁律） |
| 4 | HTTPUpgrade | `xray-transport-httpupgrade` | Complete + equivalent | Go HTTP 请求解析/URL path 语义（GH #509 closed）；CRLF/非法 token 拒绝（GH #514 closed） |
| 5 | gRPC | `xray-transport-grpc` | Complete + equivalent | 生命周期收口（#1034，GH #476/#491/#469）；accept loop 关闭唤醒（GH #700 closed）；grpc-status trailers 校验（GH #505 closed）；h2 直构窗钉见 [optimization-ledger](optimization-ledger.md) §1 |
| 6 | QUIC | `xray-transport-quic` | Complete + equivalent | 幂等 UDP 启动/租约关闭（#1046）；Brutal window = quinn pacing budget（1e55ca1d，#1029，GH #236） |
| 7 | SplitHTTP / xHTTP | `xray-transport-splithttp` | Complete + equivalent | range 解析硬错误（#1015，GH #573）；xmux 零分配候选选择（4125c32c，#1021，GH #207）；h2 flush C1+C2（6ded3889，bd hktfy）；TCPResponse pipelining（#1064） |
| 8 | Hysteria 传输 | `xray-transport-hysteria` | Complete + equivalent | FIN EOF + vendor quinn-proto patch（#1064）；Brutal 定时器分辨率（#1069）+ 独立 pacing 预算（#1070） |
| 9 | MASQUE 传输 | `xray-transport-masque` | Rust-only extension | batch2 netbuf/polling + hub gate（#1060）；batch14 H3 carrier（#1072） |
| 10 | XDrive | `xray-transport-xdrive` | Rust-only extension（Go 基准无） | 实施计划 bd hjtlk（`docs/architecture/xray-frame-xdrive-实施计划-2026-11-11.md`）；WAL/内存预算界定 GH #726/#729/#732 closed |
| 11 | naive 传输 | `xray-transport-naive` | Partial（outbound only） | 见 §1 #17 |
| 12 | 传输基座 | `xray-transport` | Complete | 中央 match 臂表化：`INBOUND_CTORS` 20 键（含 `inbound:tun`），唯一查表入口 `lookup_inbound_builder`/`lookup_outbound_builder`，未命中拒启（CLAUDE.md §3.5.4；bd vdl95/o91s4） |

## 3. 安全栈 / 多路复用 / 帧模型

| 面 | Rust crate | 状态 | 证据 |
|---|---|---|---|
| TLS | `xray-tls` | Complete + equivalent | ClientHello 扩展排列 ID 校正 + wire parity（GH #748 closed 2026-12-21）；OCSP stapling 生产接线（GH #590 closed）；TLS profile corrections（batch10 #1068） |
| REALITY | `xray-reality` | Complete + equivalent | 分片 ClientHello 重组（GH #504 closed）；真实 ML-DSA-65 服务端签名（batch16 #1074，Go 逐字节交叉向量 + 真实 BoringSSL loopback E2E，`reports/2026-12-22-reality-mldsa.md` 主树未入库）；Go↔Rust reality 真机 3/3（32-32-acceptance §7.1）。残余登记：Go 完整 REALITY 栈级真机互通未实测（mldsa 报告残余 1） |
| uTLS 指纹（btls） | btls-sys 路径 | Complete + intentionally redesigned | Windows 汇编恢复（bd jyipl，65fc6dcd）：协商 TLS_AES_128_GCM_SHA256 与 Go `crypto/tls` 偏好一致（CLAUDE.md §5；台账见 [optimization-ledger](optimization-ledger.md) §3） |
| Vision（xtls-rprx-vision） | `xray-proxy-vless` | Complete + equivalent | baseline 拓扑即 vless(mlkem-enc)（[baseline](../benchmarks/baseline.md)）；帧缓冲池化 7681f7cc；splice 触发逻辑为雷区（CLAUDE.md §5：池化改造不碰 vision gate/DIRECT 切换） |
| XUDP | `xray-xudp` | Complete + equivalent | End 视作 EOF（GH #721 closed 2026-12-04）；clean EOF 区分截断帧头（GH #675 closed）；XUDP 帧解析/累积 clippy 豁免登记（[baseline](../benchmarks/baseline.md) 白名单） |
| MUX | `xray-mux` | Complete + intentionally redesigned | Link 语义（GH #720 closed）；speculative picker 回收（GH #676 closed）；mux scheduler（batch14 #1072）+ mux arm release（batch15 #1073）；架构残余（控制车道 FIFO 公平性、per-Session 字节预算）= bd cl31j（GH #140）open |
| 帧模型/装配 | `xray-frame` | Complete（三路对拍） | `arm_registry.rs` PluginRegistry 装配 + `dual_write_diff_rate_is_zero` / `l5_gates_fail_visible_at_assembly` 契约测试（closeout 判定表 #11） |

## 4. CI 门证据（实现状态的机器判据）

### 4.1 互通门（interop.yml，`afb60ebd` 树）

- **Interop job**（macos-15 + ubuntu-24.04 双腿）：workspace `--lib` + release 构建 + `dist/interop_ci.py` **54 测 = Rust↔Rust 12 + Go→Rust 12 + Rust→Go 12 + extra 18**（Go 不支持的方向 runtime 探测自动跳过）（`interop.yml:99-100`）。Go 基准按 commit `676eaf66` 源码现场构建（fetch-go-baseline action）。
- **UDP 隧道字节级门**（bd 0m0f6/t0ls1）：vless/vmess/trojan rust→go 逐字节；PR 面跑 `--quick --dest-ports 29090` 子集，nightly 全 4 方向 + sudo 跑 DNS-53 形态（`interop.yml:104-115` 与 full32 job 内）。
- **Full 32-node matrix**：nightly cron `17 3 * * *` + workflow_dispatch（`interop.yml:16-18,126`）；节点表 = secret `FULL32_URI_FILE`（缺失→干净 skip）；判据从 `=== N/N PASS ===` 汇总行取，任一 FAIL/PARSE 或 PASS 数不足即红（`interop.yml:203-216`）。
- ⚠️ **GitHub schedule 只从 default 分支触发**：master 版 interop.yml 历史 2841 次 run 全部 event=push、schedule/dispatch = 0（`reports/2026-12-22-umbrella-0udfb-closeout.md` 判定表 #8，主树未入库）；batch17 已把 schedule 写进本树（`interop.yml:16-18`），**合入 master 前不生效** → bd yjvru（GH #2 G2）open。

### 4.2 必选门（ci.yml）

#1074（batch16）关联 run `50820399772` **18 门全 pass**（closeout 判定表 #7）：Format / Clippy / Build×3 / Test×4（含 TUN 设备生命周期、windows tun、privileged tproxy）/ Parser Parity（Go 裁定基线 vs Rust，HTTP 38 + SOCKS5 19 用例，`ci.yml:412` 起）/ Security & License / Docs / Fuzz Smoke / Proto Drift Gate / Asset Gate / Framework Assembly / Quality Gates / UDP Bind Gate（job 名见 `ci.yml:29-641`）。配置面另有 `crates/xray-core/src/tests_config_parity.rs` 16 族 32 用例（closeout 判定表 #3）。

### 4.3 真机矩阵证据

- 最后一次真机证据 = **2026-10-27 人工 93 节点超集**：Rust **72/93** vs Go **64/93**，**仅 Rust 失败 = 0**（失败族全部节点侧：URI path/host 为空 / 缺 `pbk=` / 对端不可达，见 [32-32-acceptance](../../reports/audit-2026-10-27/32-32-acceptance.md) §4 表）；同夜本地互通 **12/12**（6 协议 × 双向：vmess / vless+vision+TLS / trojan+TLS / vless+ws / ss / ss2022，§5）。
- 其后未再跑真机矩阵（4.1 的 schedule 缺位），期间叠 batch1-17 协议改动 = 已登记缺口（bd yjvru）。

### 4.4 batch12-16（含 batch17）合入记录（git log 实证 @ `afb60ebd`）

| PR | commit | 合入日 | 内容（commit 主题摘录） |
|---|---|---|---|
| #1070 | `7925ed35` | 2026-12-21 | batch12：Brutal 独立 pacing 预算、Observatory burst 准入界定、Router Darwin 查找 parity |
| #1071 | `c677510c` | 2026-12-21 | batch13：dispatcher SniffOutcome/parser parity、features contract 更名、DNS Lua 脚本引擎 |
| #1072 | `4e0471cc` | 2026-12-21 | batch14：mux scheduler、reverse portal lifecycle、MASQUE H3 carrier、Android process finder |
| #1073 | `44a40395` | 2026-12-21 | batch15：proxyman untagged registry + list_handler_tags + mux arm release；curve25519-dalek 5.1 |
| #1074 | `cc6a2f9c` | 2026-12-21 | batch16：BTLS pin d88da9f1 迁移、REALITY 服务端 ML-DSA-65 签名、router Lua scripting |
| #1075 | `afb60ebd` | 2026-12-22 | batch17：本地 CI-parity 门、btls pin ops doc、macOS test-leg fix、ride-along ledger generator |

## 5. 已知静默面与缺口（如实登记，不计入上表状态）

1. **macOS-15 interop 腿**：batch11-15 push run 连续 failure（`condition.rs:3505` E0599，closeout 判定表 #9 / G3）；PR 级 checks 不列 macos-15 腿 ⇒ required 门集测不到该腿（静默门缺失）。batch17 主题声明修复（`afb60ebd`「macOS test-leg fix」）；门可见性策略（required 化与否）待拍板。runner 饥饿（cancelled/steps=0）为独立基建票 ieybd。
2. **naive inbound 未实现**（§1 #17，Partial 的具体面）。
3. **真机 32-node 矩阵 CI 缺位**（§4.1/§4.3，bd yjvru）。
4. **REALITY 栈级真机互通**（§3 残余登记）与 **interop_matrix 6 协议矩阵不含 reality wire 双向**（32-32-acceptance §7.1）。
5. full32 节点表不入仓（红线），真机矩阵证据依赖报告落档。
