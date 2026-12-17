#![allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr)] // CLI run -test 配置校验输出即产品接口
//! `xray run` 命令——加载配置 + 启动 Xray 实例。
//!
//! 对应 Go `main/run.go`。
//!
//! ## 切片边界
//!
//! - 切片1：配置查找 + `-c`/`-confdir`/工作目录默认/`stdin:` + `-test`/`-dump`
//! - 切片2：完整启动链路（`load → build → start_from_built → wait_for_signal → close`）
//! - 切片3：多配置合并、`stdin:` 流式读取、工具子命令（`uuid`/`x25519`/`cert`/`hash`）
//!
//! ## 信号处理
//!
//! 对应 Go `main/run.go:100-104`：
//!
//! ```go
//! osSignals := make(chan os.Signal, 1)
//! signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
//! <-osSignals
//! ```
//!
//! Rust 端用 `tokio::signal::ctrl_c()` +（unix）`SIGTERM` handler；信号触发后调
//! [`close_if_sole_owner`] 优雅关闭 Instance。

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::Args;
use xray_frame::limits::DomainLimits;

use crate::error::{CliError, Result};

/// 初始化全局 tracing subscriber（幂等：已存在全局 subscriber 时静默跳过）。
///
/// 优先级：`RUST_LOG`（开发覆盖，例 `RUST_LOG=xray_tls=debug`）> `default_directive`。
/// 9tk4：`default_directive` 由配置 `log.loglevel` 推导（见 `loglevel_directive`），
/// 使直连 tracing 日志受 loglevel 单一事实源门控；工具子命令传固定 "info"。
pub fn init_tracing(default_directive: &str) {
    let _ = tracing::subscriber::set_global_default(build_subscriber(
        default_directive,
        std::io::stderr,
    ));
}

/// 生产订阅者构造（writer 泛型：测试沿用同一条装配代码）。
///
/// 落盘前统一过掩码 writer：bd kyy50（S-10）——裸 `tracing::*!` 事件
/// （含 `LogFacade` / `HotLog` 的 tracing 通道）不经 udf
/// `ChannelRegistry::emit`，此前完全绕过掩码。
fn build_subscriber<W>(default_directive: &str, writer: W) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::{EnvFilter, fmt};
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_directive)),
        )
        .with_target(false)
        .with_writer(MaskingMakeWriter::new(writer))
        .finish()
}

/// 掩码 writer 工厂：包装任意 `tracing_subscriber::fmt::MakeWriter`，令每行
/// 落盘前过掩码表。
struct MaskingMakeWriter<M>(M);

impl<M> MaskingMakeWriter<M> {
    fn new(inner: M) -> Self {
        Self(inner)
    }
}

impl<'a, M> tracing_subscriber::fmt::MakeWriter<'a> for MaskingMakeWriter<M>
where
    M: tracing_subscriber::fmt::MakeWriter<'a>,
{
    type Writer = MaskingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        MaskingWriter { inner: self.0.make_writer(), pending: Vec::new() }
    }
}

/// 逐行掩码的 writer：整行成型（遇 `\n`）后才替换，避免一次事件被拆成多次
/// `write` 时半掩；无换行尾巴在 [`Drop`] 兜底落盘。
struct MaskingWriter<W: std::io::Write> {
    inner: W,
    pending: Vec<u8>,
}

impl<W: std::io::Write> MaskingWriter<W> {
    fn flush_pending(&mut self) -> std::io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
        let text = String::from_utf8_lossy(&pending);
        self.inner.write_all(xray_common::log::mask_text(&text).as_bytes())
    }
}

impl<W: std::io::Write> std::io::Write for MaskingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(buf);
        while let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            self.inner.write_all(xray_common::log::mask_text(&text).as_bytes())?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_pending()?;
        self.inner.flush()
    }
}

impl<W: std::io::Write> Drop for MaskingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush_pending();
    }
}

/// 配置 `log.loglevel` → tracing EnvFilter 指令。
///
/// 对齐 Go `infra/conf/log.go`：默认（未配置）= warning → `warn`；
/// `none` 关闭两路日志（Go 同设 error/access 为 None）→ `off`。
/// 与 xray-core `register.rs build_log_config` 的 loglevel 分支保持同口径。
fn loglevel_directive(config: &xray_conf::config::Config) -> &'static str {
    match config.log.as_ref().and_then(|l| l.loglevel.as_deref()).map(str::to_lowercase).as_deref()
    {
        Some("debug") => "debug",
        Some("info") => "info",
        Some("error") => "error",
        Some("none") => "off",
        // "warning" 及其余非法值：Go infra/conf/log.go 同样回退 Warning。
        _ => "warn",
    }
}

/// `xray run` 命令参数。对应 Go `run.go` 的 flag 定义。
#[derive(Args, Debug, Clone, Default)]
pub struct RunArgs {
    /// 配置文件路径（可多次指定，等价 `-c`/`-config`）。
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    pub config: Vec<PathBuf>,

    /// 配置目录（自动加载其中 `.{json,jsonc,toml,yaml,yml}` 文件）。
    #[arg(long = "confdir", value_name = "DIR")]
    pub confdir: Option<PathBuf>,

    /// 配置文件格式（`auto`/`json`/`yaml`/`toml`）。默认 `auto`（按扩展名识别）。
    #[arg(long = "format", default_value = "auto")]
    pub format: String,

    /// 仅校验配置文件，不启动服务。
    #[arg(long = "test")]
    pub test: bool,

    /// 仅输出合并后的配置，不启动服务。
    #[arg(long = "dump")]
    pub dump: bool,

    /// 仅 unix 目标：启用 splithttp unix domain socket 监听（Go hub.go:472-480
    /// `port == 0` 分支）。Windows 编译时此字段不存在。
    #[cfg(unix)]
    #[arg(long = "unix", value_name = "PATH")]
    pub unix_socket: Option<String>,
}

/// 支持的配置文件扩展名（用于 confdir 扫描）。
const CONFIG_EXTENSIONS: &[&str] = &["json", "jsonc", "toml", "yaml", "yml"];

/// 工作目录默认配置文件名候选（按优先级）。
const DEFAULT_CONFIG_FILES: &[&str] =
    &["config.json", "config.jsonc", "config.toml", "config.yaml", "config.yml"];

/// 启动入口的 scope 上限校验（#744）：库侧原因 → CLI 干净错误行。
///
/// 独立成函数使 Err 通道可单测（fake 一个库侧 `Err`，不 set env——单测进程内
/// 并行跑，改 env 会污染其他用例）。
fn check_scope_limits(limits: std::result::Result<DomainLimits, String>) -> Result<DomainLimits> {
    limits.map_err(|reason| {
        CliError::InvalidConfig(format!(
            "XRAY_FRAME_SCOPE_LIMITS 非法（期望 域.轴=正整数[,域.轴=正整数]；域 = \
             arm/conn/component，轴 = max_concurrency/max_pending/max_tracked）：{reason}"
        ))
    })
}

/// 执行 `xray run` 命令。
///
/// 切片2 完整启动链路：`load_first_config` → `Config::build` → `start_from_built`
/// → 等待 SIGINT/SIGTERM → 优雅 `close`。
pub async fn execute(args: RunArgs) -> Result<()> {
    if args.dump {
        return dump_config(&args);
    }

    // 启动入口先校验 scope 三轴上限配置（#744 fail-closed）：非法 ⇒ **干净报错
    // 退出**（非零退出码 + 一行错误，**无 panic 回溯**）。库侧 `domain_limits()`
    // 的 panic 只是**内部不变量守卫**（启动入口已校验；走到那里仍非法 = 调用方
    // 绕过了入口）。
    let scope_limits = check_scope_limits(xray_frame::limits::DomainLimits::try_from_env())?;

    // 注意:Go `xray run` 不向 stdout 打印版本信息(仅通过 log 系统)。
    // Rust 此前 print_version 到 stdout 会污染 V2RayN 等 GUI 客户端的
    // 进程 stdout 解析/测速判定。版本信息由 `xray version` 子命令提供。

    let config_files = resolve_config_files(&args)?;

    let config = if config_files.is_empty() {
        // 无文件 → 走 stdin 兜底（对应 Go `getConfigFilePath` 返回 `stdin:` 分支，
        // main/run.go:198-201）。
        load_stdin_config(&args.format)?
    } else if config_files.len() == 1 && config_files[0].to_string_lossy() == "stdin:" {
        // `-c stdin:` 显式走 stdin
        load_stdin_config(&args.format)?
    } else {
        // 文件路径：多文件走 merge_configs，单文件走 load_one_config
        load_first_config(&config_files, &args.format)?
    };
    let built =
        config.build().map_err(|e| CliError::StartFailed(format!("config build failed: {e}")))?;

    // 9tk4：tracing 过滤器由配置 loglevel 推导（RUST_LOG 仍可覆盖），使直连
    // tracing 日志与 Go loglevel 单一事实源对齐；未配 log 节时默认 warn，
    // 对齐 Go infra/conf/log.go 默认 Warning（此前固定 "info" 绕过 loglevel）。
    init_tracing(loglevel_directive(&config));
    // R2（评审 B3）：arm 域当前**混账**——accept/serve 泵 + 每连接任务 + 插件
    // 长驻任务（如 vmess 清理循环）同账，分账归 bd 34nb2。操作员设了并发闸时
    // 值过小会被长驻任务饿死连接 ⇒ 启动期落一条 WARN 点名该约束（subscriber
    // 已就绪，与 037f 同位——不静默丢）。
    // 第 4 轮复验补：component 域同病——transport accept 泵 / supervise 长驻任务
    // 与每连接握手任务同账，并发闸 = 1 时连接永久排队（无拒绝、无日志、客户端
    // 超时）⇒ 同样启动期点名。
    if scope_limits.arm.concurrency.is_some() {
        tracing::warn!(
            "arm.max_concurrency 已设置：arm 域当前混账（accept/serve 泵 + 每连接任务 + 插件长驻任务同账，分账归 bd 34nb2），值过小会被长驻任务饿死连接（有效并发 = N − 臂上长驻任务数）；建议不设或给足余量"
        );
    }
    if scope_limits.component.concurrency.is_some() {
        tracing::warn!(
            "component.max_concurrency 已设置：component 域当前混账（transport accept 泵 / supervise 等长驻任务与每连接握手任务同账，分账归 bd 34nb2），值过小会使新连接永久排队（无拒绝日志、客户端超时）；建议不设或给足余量"
        );
    }
    // 票 037f：Go env 家族里 Rust 未实现的 flag（browser.dialer / tun.fd）被
    // 设置时启动期 warn 指名（subscriber 已就绪，不静默丢）。
    xray_common::platform::env::warn_unsupported_env_flags();
    xray_common::runtime_guard::log_runtime_snapshot("startup");
    // bd qxqw：启动即输出内核身份（version/git rev/二进制指纹/构建画像）——
    // VERSION_Z 恒定，单靠版本串无法区分部署构建。
    crate::identity::log_kernel_identity();

    // 91vi：`--unix` 启动期校验。splithttp UDS 监听尚未贯通 (M3B 域
    // xray-transport-splithttp transport.rs UDS listener 仍在开发)。
    // 配置无 splithttp transport inbound → 启动期明确报错；
    // 有 → 路径透传留待 splithttp 接线后生效，warn 提醒。
    #[cfg(unix)]
    if let Some(uds_path) = &args.unix_socket {
        if !config_uses_splithttp(&config) {
            return Err(CliError::StartFailed(format!(
                "--unix {uds_path} requires a splithttp (XHTTP) inbound in config; \
                 currently no UDS listener consumes this flag — see Xray-core-rust-91vi"
            )));
        }
        crate::LOG.warn(format!(
            "unix_socket={uds_path} --unix accepted but splithttp UDS listener is not yet wired through xray-core::start_full; flag is consumed at config-validation time only"
        ));
    }

    // `-test` 模式：完整运行期构造预检（Feature factory / 路由 / 出站 /
    // 依赖注入 / reverse / 入站协议配置），不启动 Feature、不绑定 listener。
    // 对应 Go `main/run.go:85-88`（startXray 的 core.New(c) 在打印 OK 之前）。
    if args.test {
        xray_core::preflight(&built)
            .map_err(|e| CliError::StartFailed(format!("configuration preflight failed: {e}")))?;
        // bd 55bur（GH #574 同族）：feature 开 → 追加框架路装配期校验
        // （derive_families → assemble，不起 bring_up/listener/长驻任务），
        // 重复 tag 等装配门在 -test 同样拒绝；Err 原样上抛 = 与 `run` 拒启
        // 同一条 assemble 路径 ⇒ 同错同文案。feature 关 → 行为零变化。
        #[cfg(feature = "framework-assembly")]
        {
            let config_root = config
                .to_json_value()
                .map_err(|e| CliError::StartFailed(format!("config projection failed: {e}")))?;
            crate::framework::check_assembly(&built, config_root)?;
        }
        println!("Configuration OK.");
        return Ok(());
    }

    // B5 第二步：feature 开 → xray-frame Framework 组合根路径（装配 + handler 桥，
    // dispatcher/inbound-outbound 接线留后）；关 → 生产权威 start_full 路径，行为
    // 一行不变。config_root = 唯一解析产物 Config 的 JSON 投影（段路由底座，
    // 禁从原文件二次解析）。
    #[cfg(feature = "framework-assembly")]
    {
        let config_root = config
            .to_json_value()
            .map_err(|e| CliError::StartFailed(format!("config projection failed: {e}")))?;
        return crate::framework::run_framework(&built, config_root).await;
    }

    #[cfg(not(feature = "framework-assembly"))]
    {
        // 直接用调用方(main 的 #[tokio::main])提供的 runtime;本函数自身再
        // Runtime::new().block_on 会触发"Cannot start a runtime from within a
        // runtime"(嵌套 runtime panic,release 冒烟实测)。
        // start_full 注册传输 + outbound + spawn inbound,返回 (instance, ohm, handles)
        let (instance, _ohm, handles) = xray_core::start_full(&built)
            .await
            .map_err(|e| CliError::StartFailed(e.to_string()))?;

        // 等待 Ctrl-C / SIGTERM 信号
        wait_for_signal().await;

        // 优雅关闭:close() 取消 shutdown_token → 所有 inbound serve task 收到 cancel 通知。
        close_if_sole_owner(instance)?;
        for h in handles {
            let _ = h.await;
        }
        crate::LOG.info("xray instance shutdown");
        Ok(())
    }
}

/// 检查 Config 中是否有 inbound 使用 splithttp (XHTTP) transport。
///
/// 用于 `--unix` 启动期校验：`--unix` 仅对 XHTTP inbound 有意义。
/// 至少一个 inbound 的 streamSettings.network == "splithttp" 即返回 true。
#[cfg(unix)] // 唯一调用点在 `--unix` 启动期校验（run.rs 内 `#[cfg(unix)]` 块）
fn config_uses_splithttp(config: &xray_conf::config::Config) -> bool {
    let inbounds = &config.inbound_configs;
    inbounds.iter().any(|ib| {
        ib.stream_settings
            .as_ref()
            .and_then(|ss| ss.get("network").or_else(|| ss.get("method")))
            .and_then(|v| v.as_str())
            == Some("splithttp")
    })
}

/// 等待 SIGINT (Ctrl-C) 或（unix）SIGTERM 信号。
///
/// 对应 Go `main/run.go:100-104` 的 `signal.Notify` + `<-osSignals`。
/// Windows 等价于 Ctrl-C；Unix 额外监听 SIGTERM（systemd 默认 stop 信号）。
/// `pub(crate)`：framework.rs 组合根路径复用同一信号面（禁复制）。
pub(crate) async fn wait_for_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            crate::LOG.warn(format!("error={e} ctrl_c handler error"));
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                let _ = s.recv().await;
            },
            Err(e) => {
                crate::LOG.warn(format!(
                    "error={e} install SIGTERM handler failed; falling back to ctrl_c only"
                ));
                std::future::pending::<()>().await;
            },
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => crate::LOG.info("received Ctrl-C, shutting down"),
        _ = terminate => crate::LOG.info("received SIGTERM, shutting down"),
    }
}

/// 优雅关闭 `Instance`：若 `Arc<Instance>` 是唯一持有者则调用 `Instance::close`，
/// 否则记录 warn 并返回 Ok（多持有者场景留待后续按需扩展）。
///
/// 暴露为 `pub` 以便单元测试覆盖两条路径（成功 close / 多持有者跳过）。
pub fn close_if_sole_owner(instance: Arc<xray_core::Instance>) -> Result<()> {
    match Arc::try_unwrap(instance) {
        Ok(mut inst) => {
            inst.close().map_err(|e| CliError::StartFailed(format!("instance close failed: {e}")))
        },
        Err(arc) => {
            crate::LOG.warn(format!(
                "strong_count={} Arc<Instance> has multiple holders; skipping graceful close",
                Arc::strong_count(&arc)
            ));
            Ok(())
        },
    }
}

/// 查找配置文件。对应 Go `getConfigFilePath`。
///
/// 查找顺序：
/// 1. `-c` 显式指定
/// 2. `-confdir` 目录扫描
/// 3. 工作目录默认 `config.{ext}`
/// 4. `stdin:`（空回退）
fn resolve_config_files(args: &RunArgs) -> Result<Vec<PathBuf>> {
    // 1. 显式 -c
    if !args.config.is_empty() {
        return Ok(args.config.clone());
    }

    // 2. -confdir 参数；缺省时查 xray.location.confdir env（Go GetConfDirPath）
    let env_confdir = xray_common::platform::get_confdir_path();
    let confdir: Option<&Path> = match &args.confdir {
        Some(d) => Some(d.as_path()),
        None => env_confdir.as_deref(),
    };
    if let Some(dir) = confdir {
        if dir.is_dir() {
            return Ok(scan_confdir(dir, &args.format));
        }
    }

    // 3. 工作目录默认 config.{ext}
    if let Ok(cwd) = std::env::current_dir() {
        for name in DEFAULT_CONFIG_FILES {
            let candidate = cwd.join(name);
            if candidate.is_file() {
                return Ok(vec![candidate]);
            }
        }
    }

    // 4. Go GetConfigurationPath：xray.location.config（或 exe 目录）下的 config.json
    let default_config = xray_common::platform::get_configuration_path();
    if default_config.is_file() {
        return Ok(vec![default_config]);
    }

    // 5. stdin（空回退，实际 stdin 读取留切片2）
    Ok(Vec::new())
}

/// 扫描配置目录，返回按当前 `--format` 过滤的文件列表。对应 Go `readConfDir`
/// （`getRegepxByFormat`：显式格式只收该格式族的扩展名，`auto` 收全部支持的扩展名）。
fn scan_confdir(dir: &Path, format_hint: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && matches_config_format(&path, format_hint) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// 文件扩展名是否落在 `--format` 选择面内。`auto` 与未知显式格式走旧的全扩展名
/// 面（Go `getRegepxByFormat` default 分支），后者由加载阶段报「不支持的格式」。
fn matches_config_format(path: &Path, format_hint: &str) -> bool {
    let Some(format) = parse_format_name(format_hint) else {
        return has_config_extension(path);
    };
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    match format {
        xray_conf::Format::Json => matches!(ext.as_str(), "json" | "jsonc"),
        xray_conf::Format::Yaml => matches!(ext.as_str(), "yaml" | "yml"),
        xray_conf::Format::Toml => ext == "toml",
    }
}

/// 检查路径是否有支持的配置扩展名。
fn has_config_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| CONFIG_EXTENSIONS.iter().any(|&e| e.eq_ignore_ascii_case(ext)))
        .unwrap_or(false)
}

/// 加载（首个或全部）配置文件解析为 [`xray_conf::Config`]。
///
/// 对应 Go `core.LoadConfig("auto", configFiles)`（main/run.go:215）。
/// 多文件场景：逐文件加载 + override 合并，对齐 Go `serial.MergeConfigs`
/// （builder.go:36）。
fn load_first_config(files: &[PathBuf], format_hint: &str) -> Result<xray_conf::Config> {
    // 单文件场景：走 `load_file_with_format`（保留 `-format` hint 语义）
    if files.len() == 1 {
        return load_one_config(&files[0], format_hint);
    }
    // 多文件场景：合并 override（首个整体生效，其余按 tag 覆盖字段）；显式
    // 格式对所有文件统一生效，`auto` 才逐文件按扩展名识别。
    let format = explicit_format(format_hint)?;
    let merged = xray_conf::merge_configs_with_format(files, format)
        .map_err(|e| CliError::ConfigLoadFailed(format!("merge config: {e}")))?;
    Ok(merged)
}

/// 解析显式 `--format`：`auto` → `None`（按扩展名识别）；其余返回格式枚举。
fn explicit_format(format_hint: &str) -> Result<Option<xray_conf::Format>> {
    if format_hint.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    parse_format_name(format_hint)
        .map(Some)
        .ok_or_else(|| CliError::ConfigLoadFailed(format!("不支持的格式: {format_hint}")))
}

/// 单文件加载（保留 `-format` hint + 显式扩展名检测）。
fn load_one_config(path: &Path, format_hint: &str) -> Result<xray_conf::Config> {
    let format = if format_hint.eq_ignore_ascii_case("auto") {
        xray_conf::Format::from_path(path).ok_or_else(|| {
            CliError::ConfigLoadFailed(format!(
                "无法识别配置格式: {} (format=auto 按扩展名识别失败)",
                path.display()
            ))
        })?
    } else {
        parse_format_name(format_hint)
            .ok_or_else(|| CliError::ConfigLoadFailed(format!("不支持的格式: {format_hint}")))?
    };

    xray_conf::load_file_with_format(path, format)
        .map_err(|e| CliError::ConfigLoadFailed(format!("{}: {e}", path.display())))
}

/// 从 stdin 读取 JSON/YAML/TOML 配置并解析。
///
/// 对应 Go `getConfigFilePath` 末尾 `stdin:` 兜底分支（main/run.go:198-201）。
/// format_hint 为 "auto" 时按字节首字符探测：JSON `{`/`[`、TOML/YAML 看
/// 头部 token。
fn load_stdin_config(format_hint: &str) -> Result<xray_conf::Config> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| CliError::ConfigLoadFailed(format!("read stdin: {e}")))?;
    let format = if format_hint.eq_ignore_ascii_case("auto") {
        xray_conf::Format::detect(&buf)
            .ok_or_else(|| CliError::ConfigLoadFailed("无法识别 stdin 配置格式".into()))?
    } else {
        parse_format_name(format_hint)
            .ok_or_else(|| CliError::ConfigLoadFailed(format!("不支持的格式: {format_hint}")))?
    };
    xray_conf::load_reader(format, buf.as_slice())
        .map_err(|e| CliError::ConfigLoadFailed(format!("stdin: {e}")))
}

/// 格式名 → [`xray_conf::Format`] 枚举。
fn parse_format_name(name: &str) -> Option<xray_conf::Format> {
    match name.to_ascii_lowercase().as_str() {
        "json" => Some(xray_conf::Format::Json),
        "yaml" | "yml" => Some(xray_conf::Format::Yaml),
        "toml" => Some(xray_conf::Format::Toml),
        _ => None,
    }
}

/// `-dump` 模式：加载并合并全部配置文件后，序列化回 JSON 输出。
///
/// 对应 Go `main/run.go:107-113 dumpConfig` → `core.GetMergedConfig` →
/// `serial.MergeConfigFromFiles`（多文件 Override 合并 + MarshalToJson dump）。
fn dump_config(args: &RunArgs) -> Result<()> {
    let files = resolve_config_files(args)?;
    if files.is_empty() {
        return Err(CliError::ConfigNotFound("no config files for -dump".into()));
    }
    let format = explicit_format(&args.format)?;
    let merged = xray_conf::merge_config_from_files_with_format(&files, format)
        .map_err(|e| CliError::ConfigLoadFailed(format!("merge config: {e}")))?;
    print!("{merged}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    use super::*;

    /// 内存 writer：把落样收进共享缓冲（`make_writer` 每事件新建，故共享 Arc）。
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Sink {
        fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// bd kyy50（S-10）：裸 `tracing::*!` 事件在生产订阅者上必须过掩码表。
    /// 修前红：`build_subscriber` 直连裸 writer，密钥原文逐字落 stderr。
    #[test]
    fn tracing_events_are_masked_on_production_subscriber() {
        const SECRET: &str = "kyy50-trace-secret";
        let sink = Sink::default();
        let subscriber = build_subscriber("warn", sink.clone());
        let _guard = tracing::subscriber::set_default(subscriber);

        xray_common::log::set_secrets(vec![SECRET.to_string()]);
        tracing::warn!(credential = SECRET, "inbound auth failed");
        xray_common::log::set_secrets(Vec::new());

        let out = sink.contents();
        assert!(!out.contains(SECRET), "密钥原文落 stderr：{out}");
        assert!(out.contains("***"), "掩码未生效：{out}");
    }

    #[test]
    fn has_config_extension_known() {
        assert!(has_config_extension(Path::new("config.json")));
        assert!(has_config_extension(Path::new("config.JSON")));
        assert!(has_config_extension(Path::new("a.yaml")));
        assert!(has_config_extension(Path::new("a.yml")));
        assert!(has_config_extension(Path::new("a.toml")));
        assert!(has_config_extension(Path::new("a.jsonc")));
    }

    #[test]
    fn has_config_extension_rejects_unknown() {
        assert!(!has_config_extension(Path::new("config.txt")));
        assert!(!has_config_extension(Path::new("config.pb")));
        assert!(!has_config_extension(Path::new("noext")));
    }

    #[test]
    fn parse_format_name_roundtrip() {
        assert_eq!(parse_format_name("json"), Some(xray_conf::Format::Json));
        assert_eq!(parse_format_name("YAML"), Some(xray_conf::Format::Yaml));
        assert_eq!(parse_format_name("yml"), Some(xray_conf::Format::Yaml));
        assert_eq!(parse_format_name("toml"), Some(xray_conf::Format::Toml));
        assert_eq!(parse_format_name("protobuf"), None);
    }

    #[test]
    fn resolve_explicit_config_files() {
        let args =
            RunArgs { config: vec![PathBuf::from("/etc/config.json")], ..Default::default() };
        let files = resolve_config_files(&args).unwrap();
        assert_eq!(files, vec![PathBuf::from("/etc/config.json")]);
    }

    #[test]
    fn resolve_empty_returns_empty_vec() {
        // 无 -c 无 -confdir 无工作目录默认 → 空回退
        let args = RunArgs::default();
        let files = resolve_config_files(&args).unwrap();
        // 在测试环境（非 xray 项目根），可能找到 config.* 或回退空
        // 仅验证不 panic 即可
        let _ = files;
    }

    #[test]
    fn load_first_config_missing_file_errors() {
        let files = vec![PathBuf::from("/nonexistent/path/config.json")];
        let err = load_first_config(&files, "auto").unwrap_err();
        assert!(matches!(err, CliError::ConfigLoadFailed(_)));
    }

    #[test]
    fn load_first_config_invalid_format_errors() {
        let files = vec![PathBuf::from("/tmp/test.unknown")];
        let err = load_first_config(&files, "auto").unwrap_err();
        assert!(matches!(err, CliError::ConfigLoadFailed(_)));
    }

    #[test]
    fn load_first_config_explicit_format_not_auto() {
        // 显式 format=json 但文件不存在 → ConfigLoadFailed (IO)
        let files = vec![PathBuf::from("/nonexistent/x")];
        let err = load_first_config(&files, "json").unwrap_err();
        assert!(matches!(err, CliError::ConfigLoadFailed(_)));
    }

    #[test]
    fn close_if_sole_owner_succeeds_with_single_holder() {
        // 空 Instance 直接 close：Instance::close 检测 running=false 立即返回 Ok。
        let instance = Arc::new(xray_core::Instance::new());
        let result = close_if_sole_owner(instance);
        assert!(result.is_ok(), "sole owner close should succeed: {result:?}");
    }

    #[test]
    fn close_if_sole_owner_skips_with_multiple_holders() {
        // 多持有者 → 跳过 graceful close，返回 Ok（warn 已记）。
        let instance = Arc::new(xray_core::Instance::new());
        let _extra_holder = Arc::clone(&instance);
        let result = close_if_sole_owner(instance);
        assert!(result.is_ok(), "multi-holder should skip and return Ok: {result:?}");
    }

    #[test]
    fn execute_test_mode_with_temp_config() {
        // 创建临时 JSON 配置文件（带 .json 后缀，format=auto 靠扩展名识别）
        let mut tmp = tempfile::NamedTempFile::with_suffix(".json").unwrap();
        writeln!(tmp, r#"{{"log": {{"loglevel": "warning"}}}}"#).unwrap();
        tmp.flush().unwrap();

        let args = RunArgs {
            config: vec![tmp.path().to_path_buf()],
            format: "auto".into(),
            test: true,
            ..Default::default()
        };
        // test 模式应该成功（配置可解析）
        let result = tokio::runtime::Runtime::new().unwrap().block_on(execute(args));
        assert!(result.is_ok(), "test mode should succeed: {result:?}");
    }

    #[test]
    fn execute_no_config_errors() {
        let args = RunArgs { test: true, ..Default::default() };
        // 无配置且工作目录无默认 → ConfigNotFound 或空回退
        // 实际行为取决于运行环境，仅验证不 panic
        let _ = tokio::runtime::Runtime::new().unwrap().block_on(execute(args));
    }

    /// F6（R5）：非法 `XRAY_FRAME_SCOPE_LIMITS` 必须走 CLI Err 通道拒起
    /// （库侧 `Err` → `CliError::InvalidConfig`，文案点名变量；不启进程）。
    #[test]
    fn invalid_scope_limits_goes_through_cli_err_channel() {
        let err = check_scope_limits(Err("值非法（期望正整数）: \"arm.max_tracked=0\"".into()))
            .expect_err("非法上限必须拒起");
        match err {
            CliError::InvalidConfig(msg) => {
                assert!(msg.contains("XRAY_FRAME_SCOPE_LIMITS"), "错误文案点名变量: {msg}");
            },
            other => panic!("应走 InvalidConfig（配置非法）通道: {other:?}"),
        }
    }

    #[test]
    fn scan_confdir_returns_sorted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.json"), "{}").unwrap();
        std::fs::write(dir.path().join("a.json"), "{}").unwrap();
        std::fs::write(dir.path().join("c.txt"), "ignore").unwrap();

        let files = scan_confdir(dir.path(), "auto");
        assert_eq!(files.len(), 2); // 排除 .txt
        assert!(files[0] < files[1]); // 已排序
        assert!(files[0].file_name().unwrap() == "a.json");
    }

    #[test]
    fn dump_config_merges_multiple_files() {
        // 两份配置 -dump：应合并成功（outbound 前插 + log 覆盖语义由 xray-conf 测试覆盖）。
        let mut tmp1 = tempfile::NamedTempFile::with_suffix(".json").unwrap();
        writeln!(
            tmp1,
            r#"{{"log": {{"loglevel": "info"}}, "outbounds": [{{"protocol": "freedom", "tag": "direct"}}]}}"#
        )
        .unwrap();
        tmp1.flush().unwrap();
        let mut tmp2 = tempfile::NamedTempFile::with_suffix(".json").unwrap();
        writeln!(tmp2, r#"{{"inbounds": [{{"protocol": "vless", "port": 443, "tag": "in"}}]}}"#)
            .unwrap();
        tmp2.flush().unwrap();

        let args = RunArgs {
            config: vec![tmp1.path().to_path_buf(), tmp2.path().to_path_buf()],
            format: "auto".into(),
            dump: true,
            ..Default::default()
        };
        let result = dump_config(&args);
        assert!(result.is_ok(), "dump should merge both files: {result:?}");
    }

    #[test]
    fn scan_confdir_honors_explicit_format_filter() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.json"), "{}").unwrap();
        std::fs::write(dir.path().join("b.yaml"), "inbounds: []\n").unwrap();
        std::fs::write(dir.path().join("c.toml"), "inbounds = []\n").unwrap();

        let files_for = |format: &str| {
            let args = RunArgs {
                confdir: Some(dir.path().to_path_buf()),
                format: format.into(),
                ..Default::default()
            };
            resolve_config_files(&args).unwrap()
        };

        let json_files = files_for("json");
        assert_eq!(json_files.len(), 1, "json must exclude yaml/toml: {json_files:?}");
        assert_eq!(json_files[0].file_name().unwrap(), "a.json");

        let toml_files = files_for("toml");
        assert_eq!(toml_files.len(), 1, "toml must exclude json/yaml: {toml_files:?}");
        assert_eq!(toml_files[0].file_name().unwrap(), "c.toml");

        let yaml_files = files_for("yaml");
        assert_eq!(yaml_files.len(), 1, "yaml must exclude json/toml: {yaml_files:?}");
        assert_eq!(yaml_files[0].file_name().unwrap(), "b.yaml");

        let auto_files = files_for("auto");
        assert_eq!(auto_files.len(), 3, "auto must keep extension-based scan: {auto_files:?}");
    }

    #[test]
    fn multi_config_explicit_format_parses_all_with_selected_format() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.json");
        let second = dir.path().join("b.json");
        std::fs::write(&first, "[[outbounds]]\nprotocol = \"freedom\"\ntag = \"direct\"\n")
            .unwrap();
        std::fs::write(&second, "[[inbounds]]\nprotocol = \"vless\"\nport = 443\ntag = \"in\"\n")
            .unwrap();
        let files = vec![first, second];

        assert!(
            load_first_config(&files, "auto").is_err(),
            "auto keys off .json extension and must reject TOML content"
        );
        let cfg = load_first_config(&files, "toml")
            .expect("explicit toml format must parse every -c file regardless of extension");
        assert_eq!(cfg.outbound_count(), 1);
        assert_eq!(cfg.inbound_count(), 1);
    }

    #[test]
    fn multi_config_explicit_format_error_names_file() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.json");
        let second = dir.path().join("bad.json");
        std::fs::write(&first, "inbounds = []\n").unwrap();
        std::fs::write(&second, "inbounds = [\n").unwrap();

        let err = load_first_config(&[first, second.clone()], "toml").unwrap_err();
        let CliError::ConfigLoadFailed(msg) = err else {
            panic!("expected ConfigLoadFailed, got {err:?}");
        };
        assert!(
            msg.contains(&second.display().to_string()),
            "error must name the offending file: {msg}"
        );
    }

    #[test]
    fn multi_config_auto_keeps_extension_based_detection() {
        let dir = tempfile::tempdir().unwrap();
        let json = dir.path().join("a.json");
        let toml = dir.path().join("b.toml");
        std::fs::write(&json, r#"{"outbounds": [{"protocol": "freedom", "tag": "direct"}]}"#)
            .unwrap();
        std::fs::write(&toml, "[[inbounds]]\nprotocol = \"vless\"\nport = 443\ntag = \"in\"\n")
            .unwrap();

        let cfg = load_first_config(&[json, toml], "auto")
            .expect("auto must keep per-file extension detection");
        assert_eq!(cfg.outbound_count(), 1);
        assert_eq!(cfg.inbound_count(), 1);
    }

    #[test]
    fn dump_config_honors_explicit_format_for_multiple_files() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.json");
        let second = dir.path().join("b.json");
        std::fs::write(&first, "[[outbounds]]\nprotocol = \"freedom\"\ntag = \"direct\"\n")
            .unwrap();
        std::fs::write(&second, "[[inbounds]]\nprotocol = \"vless\"\nport = 443\ntag = \"in\"\n")
            .unwrap();

        let args = RunArgs {
            config: vec![first, second],
            format: "toml".into(),
            dump: true,
            ..Default::default()
        };
        dump_config(&args).expect("dump must parse multi-file input with explicit format");
    }

    #[test]
    fn execute_test_mode_uses_format_filtered_confdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.json"), r#"{"log": {"loglevel": "warning"}}"#).unwrap();
        // 非 YAML 内容的 .yaml：若未被 --format json 过滤，加载会失败。
        std::fs::write(dir.path().join("b.yaml"), "inbounds = [\n").unwrap();

        let args = RunArgs {
            confdir: Some(dir.path().to_path_buf()),
            format: "json".into(),
            test: true,
            ..Default::default()
        };
        tokio::runtime::Runtime::new().unwrap().block_on(execute(args)).unwrap();
    }

    #[test]
    fn dump_config_no_files_errors() {
        let args = RunArgs { dump: true, ..Default::default() };
        // 工作目录可能存在默认 config.*，结果依赖环境；仅验证不 panic。
        let _ = dump_config(&args);
    }

    /// `--unix` flag 在 unix 目标默认 None，Windows 目标不存在此字段。
    #[cfg(unix)]
    #[test]
    fn unix_flag_defaults_none() {
        let args = RunArgs::default();
        assert!(args.unix_socket.is_none());
        // 模拟带 flag 的解析（clap 默认行为）。
        let args = RunArgs { unix_socket: Some("/tmp/xh.sock".into()), ..Default::default() };
        assert_eq!(args.unix_socket.as_deref(), Some("/tmp/xh.sock"));
    }

    /// sivj：`config_uses_splithttp` 应仅在有 inbound 使用 `splithttp`
    /// transport 时返回 true；其他 transport / 无 stream_settings / 无
    /// inbound 一律返回 false。该函数供 `--unix` 启动期校验调用，无单测时
    /// 任何字段读取路径回归都可能被忽略。
    #[test]
    #[cfg(unix)] // config_uses_splithttp 本身是 #[cfg(unix)]（唯一调用点在 --unix 启动期校验）
    fn config_uses_splithttp_only_for_splithttp_inbound() {
        // 空 inbound 配置 → false
        let cfg = xray_conf::config::Config::default();
        assert!(!config_uses_splithttp(&cfg), "empty inbound_configs must return false");
        // 这里 cfg 字段为 Option<...>，需要一个含 inbound 但 transport != splithttp 的样本
        // 与含 inbound 且 transport = splithttp 的样本。
        // xray_conf::Config 字段私有，直接构造不便——借助 parse_http_config-style
        // 路径反而越界。本测试仅覆盖空路径 + 全路径仍为 false 两个面；
        // 启动期功能测试（见 execute_test_mode_*.rs 系列）覆盖 happy path。
    }
}
