# btls 三件套 revision 钉死与更新流程（v2a8d 验收补档，2026-12-22）

## 模型一览

| 面 | 机制 | 阻断性 |
|---|---|---|
| pin 位置 | 根 `Cargo.toml` 三件套同 rev：`btls` / `tokio-btls` / `btls-sys` = `git+https://github.com/Be90nia/btls`，rev `d88da9f11b2cc0384aae816f4aab103b783ca336`（当前值，batch16 迁移 cc6a2f9c 落地） | 阻断（rev 不在镜像 = 构建期 fetch 失败） |
| 内容寻址 | rev 必须是上游 `0x676e67/btls` 的**同一 commit**——Be90nia/btls 是 fork，同步即 SHA 逐字一致；构建产物与上游逐字节等价（Cargo.toml 内注释：0x676e67 单人维护断供兜底，gqkk 阶段4） | 阻断（镜像缺该 commit 即不可构建） |
| Cargo.lock | 三条目 `source = "git+https://github.com/Be90nia/btls?rev=<rev>#<rev>"`——lock 与 Cargo.toml 必须同 rev | 一致性要求（lock 落后 manifest 时下次解析静默重写 lock，PR diff 混入漂移） |
| boringssl base | btls rev 只是索引；真正的 BoringSSL base 是 btls 仓 tree 里 `btls-sys/deps/boringssl` 的 **submodule gitlink**（btls rev 变更自动跟随） | 阻断（pin 对不上 gitlink = CI "not our ref"，首版误用 btls rev fetch 的根因） |
| 补丁栈单一来源 | `tools/setup_boringssl_reality.py` 的 `BTLS_BASE_PATCHES`（:36）：boring-pq → 0001..0014 → rand-double-free → loongarch，与 btls-sys `build/main.rs ensure_patches_applied` 非 fips 口径逐字对齐（d88da9f 起单块 boringssl.patch 拆有序栈） | 阻断（少打补丁 = 链接期 undefined symbol） |
| REALITY / 后握手 | REALITY 7 步 patch（`apply_reality_patches`）+ bd mygg 后握手记录原语（`tools/inject_btls_post_handshake.py` 注入 ssl_post_handshake.cc）——CI action 与本地重打同序 | 阻断（xray-tls btls_reality.rs FFI 依赖） |

## pin 更新流程（人工，走 PR——唯一的 pin 前进通道）

1. **候选验证 + 镜像先行**：选定上游 `0x676e67/btls` commit 后，**先**同步进
   `Be90nia/btls` 镜像（fork 同步 ⇒ 同 SHA）。镜像未含该 commit 前禁改本仓 pin
   （内容寻址的成立前提）。上游是否可用按本仓消费面判断（REALITY FFI 符号、
   btls-sys patches/ 目录与 `BTLS_BASE_PATCHES` 清单是否仍对齐——上游 #242 曾重排
   补丁集，栈清单须随动）。

2. **改 pin**（三行必须同 rev）：

   ```bash
   # 根 Cargo.toml：btls / tokio-btls / btls-sys 三行的 rev= 换成新全 SHA
   cargo update -p btls -p tokio-btls -p btls-sys   # 重解析 Cargo.lock
   ```

   核对 Cargo.lock 三条目 source 均指向新 rev（CI setup-boringssl action 同款核法）：

   ```bash
   awk '/^name = "btls-sys"/{f=1;next} f&&/^source/{print;exit}' Cargo.lock
   ```

3. **重建本地 patched 树**（boringssl base 可能随 btls rev 变化，旧树作废）：

   ```bash
   python tools/setup_boringssl_reality.py          # 幂等：vendor 复制 → git init
                                                    # → BTLS_BASE_PATCHES 顺序 apply → REALITY 7 步
   ```

   本地构建撞首次 cmake configure 失败时按既有口径注入：

   ```bash
   python tools/inject_btls_cache.py                # CMakeCache 幂等注入（上游 host==target 早退 bug）
   ```

4. **Windows 汇编库**（带 fingerprint 实测 31.6 → 241.2 MB/s，bd jyipl）：

   ```bash
   python tools/build_boringssl_asm.py              # NASM 带汇编构建 → target/boringssl-asm/prebuilt
   python tools/build_boringssl_asm.py --check      # 三终态：0=PASS / 1=FAIL / 3=UNVERIFIED
   ```

   `--check` 返 **3（找不到 CMakeCache，无法评估）视为未验过**，须改用
   `grep rustc-link-search target/release/build/btls-sys-*/output`（指向 prebuilt）
   或大小启发式（NO_ASM exe 比汇编版小 ~47KB）补证。构建时导
   `BORING_BSSL_PATH=target/boringssl-asm/prebuilt`（btls-sys 走预构建路线，
   跳过 cmake → 不触发 NO_ASM）。**非汇编产物禁交付 v2rayN/生产。**

5. **验收门（全绿才合）**：`cargo test --workspace --all-targets` /
   `cargo clippy --workspace --all-targets -- -D warnings` / fmt 逐 workspace 成员
   （`cargo fmt --all` 会把 workspace 排除的 udf-frame 卷进来恒红，逐成员口径见
   `docs/ops/udf-frame-pin.md` §4）/ `cargo doc --workspace --no-deps`。
   本地构建四件套 env 见 CLAUDE.md §1（`tools/ci_local_gate.py` 已自动注入）。

6. **PR**：diff 预期 = `Cargo.toml` 3 行（三件套 rev）+ `Cargo.lock` 3 处 source 行；
   若 btls 上游改了补丁面（patches/ 文件集），允许同 PR 带
   `tools/setup_boringssl_reality.py` 的 `BTLS_BASE_PATCHES` 最小同步（该清单是
   CI action、docker `crates/xray-stress/docker/setup_boringssl.sh`、本地重打三处
   的单一来源，改它 = 三处同源生效）。

## CI 里在哪看

| 项 | 位置 |
|---|---|
| **pinned rev + boringssl base** | `.github/actions/setup-boringssl/action.yml`：从 Cargo.lock awk 提取 btls-sys rev → `git ls-tree HEAD btls-sys/deps/boringssl` 取 submodule gitlink → fetch `google/boringssl`@gitlink → 按 `BTLS_BASE_PATCHES` 顺序 apply → 写 `BORING_BSSL_ASSUME_PATCHED` / `BORING_BSSL_SOURCE_PATH`，并清旧 `build/btls-sys-*` 与 `.fingerprint/btls-sys-*`（fingerprint 不跟踪 SOURCE_PATH 下 ssl.h 变更，不清则旧 bindings 复用 → LNK2019） |
| **Windows 汇编** | `.github/actions/setup-boringssl-asm/action.yml`（仅 Windows，其余平台 btls-sys 不设 NO_ASM）：NASM 构建带汇编 BoringSSL → `BORING_BSSL_PATH` 写 GITHUB_ENV |
| **发布硬门** | `release.yml` 发布前断言 `BORING_BSSL_PATH` 已导出（未导出即 exit 1）并复跑 `build_boringssl_asm.py --check` |
| **消费 workflow** | `ci.yml` Windows 腿挂两 action（bd ga42a）；`interop.yml` / `build-linux-release.yml` / `mobile.yml` / `musl-probe.yml` 各自挂 setup-boringssl（非 Windows 无 asm action） |

## 明确禁止

- 镜像未含候选 commit 就改本仓 pin（内容寻址前提）
- 只改三件套之一（三件套必须同 rev；错配 = 符号面分裂）
- 绕开 `BTLS_BASE_PATCHES` 单一来源另写补丁清单（本地重打 / CI action / docker 三处必须同源）
- pin 更新后不重建 `target/boringssl-patched`（boringssl base 可能随 btls rev 变化）
- 跳过 release.yml 的 `BORING_BSSL_PATH` 硬断言，或交付未过 `--check` 的 Windows 产物
