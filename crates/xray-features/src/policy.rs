//! Policy manager trait for connection limits and timeouts.
//!
//! Corresponds to Go's `features/policy` package.

use std::time::Duration;

use async_trait::async_trait;

use crate::Feature;

/// Feature type identifier for Policy.
pub const FEATURE_POLICY: &str = "policy";

/// Default handshake timeout (60 seconds).
///
/// 对应 Go `features/policy/policy.go:118 SessionDefault().Timeouts.Handshake`（60s）；
/// 注释解释 "Align Handshake timeout with nginx client_header_timeout so that this
/// value will not indicate server identity"。Rust 之前误写为 5s，偏离 Go。
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default connection idle timeout (5 minutes).
///
/// 对应 Go `features/policy.SessionDefault().Timeouts.ConnectionIdle`（300s）。
pub const DEFAULT_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default uplink-only timeout (1 second).
///
/// 对应 Go `SessionDefault().Timeouts.UplinkOnly`（1s）：下行结束后上行方向的
/// 剩余存活窗口（Go responseDone defer SetTimeout(UplinkOnly)，freedom.go:427）。
pub const DEFAULT_UPLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);

/// Default downlink-only timeout (1 second).
///
/// 对应 Go `SessionDefault().Timeouts.DownlinkOnly`（1s）：上行结束后下行方向的
/// 剩余存活窗口（Go requestDone defer SetTimeout(DownlinkOnly)，freedom.go:388）。
pub const DEFAULT_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);

/// Fallback per-connection pipe buffer limit (512 KiB).
///
/// 对应 Go `defaultBufferSize` 的 GOARCH「其他」分支（x86_64 等）。
/// buffer size env 桥接已实现（Go 名 `xray.ray.buffer.size` 优先、
/// `XRAY_BUFSIZE` 兜底，见 `BUFFER_SIZE_ENV_NAMES`）：[`BufferPolicy::default`] 经
/// [`default_buffer_connection_from_env`] 消费 env（Go policy.go:86-116
/// `defaultBufferSize atomic` + `reloadEnvSettings` 的 init 等价物）。
pub const DEFAULT_BUFFER_CONNECTION: i32 = 512 * 1024;

/// Default buffer write size.
pub const DEFAULT_BUFFER_WRITE: usize = 1024;

/// Policy for a user level, defining connection limits and timeouts.
///
/// Corresponds to Go's `features/policy.Policy` and `features/policy.SessionPolicy`.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Connection timeout settings.
    pub timeout: TimeoutPolicy,
    /// Statistics settings.
    pub stats: StatsPolicy,
    /// Buffer settings.
    pub buffer: BufferPolicy,
}

/// Timeout policy for connection lifecycle.
///
/// Corresponds to Go's `features/policy.TimeoutPolicy`.
#[derive(Debug, Clone)]
pub struct TimeoutPolicy {
    /// Handshake timeout.
    pub handshake: Duration,
    /// Connection idle timeout.
    pub connection_idle: Duration,
    /// Uplink-only timeout.
    pub uplink_only: Duration,
    /// Downlink-only timeout.
    pub downlink_only: Duration,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            handshake: DEFAULT_HANDSHAKE_TIMEOUT,
            connection_idle: DEFAULT_CONN_IDLE_TIMEOUT,
            uplink_only: DEFAULT_UPLINK_ONLY_TIMEOUT,
            downlink_only: DEFAULT_DOWNLINK_ONLY_TIMEOUT,
        }
    }
}

/// Corresponds to Go's `features/policy.StatsPolicy`.
#[derive(Debug, Clone, Default)]
pub struct StatsPolicy {
    /// Whether to track user uplink traffic.
    pub user_uplink: bool,
    /// Whether to track user downlink traffic.
    pub user_downlink: bool,
    /// Whether to track online IPs per user.
    ///
    /// 对应 Go `features/policy.Stats.UserOnline`。开启后 inbound session
    /// 在 `StatsPolicy.user_online` 为 true 时通过 `xray_app_stats` 注册
    /// `user>>>{email}>>>online` OnlineMap 并 AddIP，会话结束时 RemoveIP。
    pub user_online: bool,
}

/// Buffer policy for connection buffering.
///
/// Corresponds to Go's `features/policy.BufferPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferPolicy {
    /// Connection buffer size.
    ///
    /// `i32` 对齐 Go `Buffer.PerConnection int32`。约定：
    /// - `>= 0`：每连接字节数（**dispatch 仅用作 pipe limit：IPC/DNS 路一侧建 pipe、 主路中继经
    ///   `InboundDispatchHandler` 插有界 pipe，policy 本身不起分配**）。
    /// - `-1`：无限缓冲。Go `pipe.OptionsFromContext` 见 `bp.PerConnection < 0` 分支跳过
    ///   SizeLimit； Rust 由 `xray_app_dispatcher` 直接透传到
    ///   `pipe.limit`，`pipe::PipeOption::is_full` 在 `limit < 0` 时永不触发（已对齐 Go 行为）。
    /// - `0`：不分配 per-conn 缓冲（VMessClosing/ZeroBuffer 等场景）。
    pub connection: i32,
    /// Write buffer size.
    pub write: usize,
}

impl Default for BufferPolicy {
    fn default() -> Self {
        Self { connection: default_buffer_connection(), write: DEFAULT_BUFFER_WRITE }
    }
}

/// env 原始串 → MiB 整数；缺失/非数字/**超出 int32** → None（Go `GetValueAsInt`：
/// `strconv.ParseInt(s, 10, 32)`，解析失败含溢出回退「未设置」语义，走 GOARCH 分支）。
#[must_use]
fn parse_xray_bufsize(raw: Option<&str>) -> Option<i32> {
    raw.and_then(|v| v.trim().parse::<i32>().ok())
}

/// `xray.ray.buffer.size` → SessionDefault per-connection buffer。
///
/// env 名优先级（bd 037f）：Go 原名 `xray.ray.buffer.size` /
/// `XRAY_RAY_BUFFER_SIZE` 优先，Rust 历史名 `XRAY_BUFSIZE` 兜底（向后兼容；
/// Go 部署脚本按 Go 文档设名直接生效）。
///
/// GH #569：Go `features/policy/policy.go:86` 的 `defaultBufferSize` 是
/// `atomic.Int32` + `reloadEnvSettings`（经 `platform.RegisterEnvReload` 注册，
/// `core/xray.go:192 initInstanceWithConfig` 每次实例初始化重跑）——环境值
/// **可刷新**。此前 Rust 用不可变 `LazyLock<i32>` 首访问后永久冻结，晚初始化
/// 的实例拿到的还是首读快照。现为 `LazyLock<AtomicI32>`：首访问读 env（热路径
/// 一次 atomic load，零 env 查询/零分配），后续经
/// [`reload_default_buffer_connection`] 刷新（xray-core `Instance::new_from_built`
/// 在 Go 同一生命周期点调用）。已构造的 Policy 快照保持旧值（Go 同语义：
/// `SessionPolicy` 构造时拷走 `PerConnection`）。
static DEFAULT_BUFFER_CONNECTION_FROM_ENV: std::sync::LazyLock<std::sync::atomic::AtomicI32> =
    std::sync::LazyLock::new(|| {
        std::sync::atomic::AtomicI32::new(default_buffer_connection_from_env(parse_xray_bufsize(
            xray_common::platform::env::env_first_set(BUFFER_SIZE_ENV_NAMES).as_deref(),
        )))
    });

/// SessionDefault per-connection buffer 当前值（热路径：一次 atomic load）。
#[must_use]
pub fn default_buffer_connection() -> i32 {
    DEFAULT_BUFFER_CONNECTION_FROM_ENV.load(std::sync::atomic::Ordering::Relaxed)
}

/// 重新解析 env → 刷新 SessionDefault per-connection buffer。
///
/// 对应 Go `features/policy/policy.go:88-90 reloadEnvSettings`
/// （`defaultBufferSize.Store(readDefaultBufferSize())`）。调用点 =
/// xray-core `Instance::new_from_built`（Go `initInstanceWithConfig` →
/// `platform.ReloadEnvSettings()` 的等价生命周期点）。
pub fn reload_default_buffer_connection() {
    let fresh = default_buffer_connection_from_env(parse_xray_bufsize(
        xray_common::platform::env::env_first_set(BUFFER_SIZE_ENV_NAMES).as_deref(),
    ));
    DEFAULT_BUFFER_CONNECTION_FROM_ENV.store(fresh, std::sync::atomic::Ordering::Relaxed);
}

/// buffer size env 候选名，按优先级排列（Go 名在前，历史名兜底）。
const BUFFER_SIZE_ENV_NAMES: &[&str] =
    &["xray.ray.buffer.size", "XRAY_RAY_BUFFER_SIZE", "XRAY_BUFSIZE"];

/// System-level policy.
///
/// 对应 Go `features/policy.System = SystemStats + Buffer`：包含全局 stats 与 buffer 配置。
/// Rust 之前只承载 stats 子结构，缺 buffer；现在补齐以对齐 Go System 结构（policy.go:52-56）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemStats {
    /// 是否开启 inbound uplink/downlink 流量统计
    /// （对应 Go `System.Stats.Inbound{Uplink,Downlink}`）。
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    /// 是否开启 outbound uplink/downlink 流量统计
    /// （对应 Go `System.Stats.Outbound{Uplink,Downlink}`）。
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
    /// 系统级连接缓冲策略（对应 Go `System.Buffer`）。
    pub buffer: BufferPolicy,
}

/// Go `readDefaultBufferSize` 的「无效/未设置」哨兵（`policy.go:90 defaultValue = -17`）。
///
/// `EnvFlag.GetValueAsInt`（`ParseInt(s, 10, 32)`）解析失败——含 int32 溢出——即返回它；
/// 显式写下 `-17` 也落到同一分支（Go `switch` 的 `case defaultValue`）。
const GO_DEFAULT_BUFFER_SENTINEL: i32 = -17;

// Go `readDefaultBufferSize` 的 GOARCH 缺省表（policy.go:94-102）。
// rustc 架构名映射：Go "arm64" = `aarch64`；mipsle/mips64le 同报 `mips`/`mips64`。
/// arch 名 → GOARCH 缺省字节数（纯函数：CI 在任意架构可断言全表，不依赖 ARM 硬件，GH #565）。
fn arch_default_buffer_size(arch: &str) -> i32 {
    match arch {
        "arm" | "mips" => 0,
        "aarch64" | "mips64" => 4 * 1024,
        _ => 512 * 1024,
    }
}

/// `xray.ray.buffer.size` env 解析 + GOARCH 分支 → 默认 buffer size（字节）。
///
/// 对应 Go `features/policy/policy.go:89-105` 的 `readDefaultBufferSize`。env 解析已
/// 在 `parse_xray_bufsize` 按 Go `GetValueAsInt` 的 int32 界收口（GH #665）。
///
/// 规则：
/// - `None` / 解析失败 / 显式 `-17` → 分架构缺省（`arch_default_buffer_size`）
/// - `Some(0)` → `-1`（无限缓冲，Go `policy.go:91-93`）
/// - 其他 → `int32(size) * 1024 * 1024`，**int32 回绕**同 Go 运行期算术
#[must_use]
pub fn default_buffer_connection_from_env(env_mb: Option<i32>) -> i32 {
    match env_mb {
        // Go `readDefaultBufferSize` 的 `defaultValue` 哨兵：未设置/解析失败/溢出，
        // 以及显式写 `-17`，都走 GOARCH 缺省表。
        None | Some(GO_DEFAULT_BUFFER_SENTINEL) => arch_default_buffer_size(std::env::consts::ARCH),
        // -1 表示无限缓冲（Go `defaultBufferSize = -1`）。
        Some(0) => -1,
        // Go `int32(size) * 1024 * 1024`：int32 运行期算术，溢出静默回绕
        // （如 2147483647 → -1048576、-7 → -7340032，负值即 pipe 无限）。
        Some(n) => n.wrapping_mul(1024 * 1024),
    }
}

/// Policy manager trait.
///
/// Corresponds to Go's `features/policy.Manager`.
#[async_trait]
pub trait PolicyManager: Send + Sync {
    /// Get the policy for the given user level.
    fn policy_for_level(&self, level: u32) -> Policy;

    /// Get the system-level statistics policy.
    ///
    /// Corresponds to Go's `(*Manager).ForSystem()`.
    fn for_system(&self) -> SystemStats;

    /// 该 level 显式配置的 per-connection 缓冲上限（`levels.<n>.bufferSize`，字节）。
    ///
    /// `Some(bytes)` = 显式配置（`>= 0` 字节上限、`< 0` 显式无限）；`None` = 未配置
    /// （回落 session 默认）——主路中继 pipe 限界只在显式配置时启用（bd b7acj：
    /// 未认证 / 未设置保持原行为）。默认实现以「与 [`BufferPolicy::default`] 不同」
    /// 判定显式配置，生产 manager 覆写为按配置原始字段判定。
    fn configured_buffer_size(&self, level: u32) -> Option<i32> {
        let connection = self.policy_for_level(level).buffer.connection;
        (connection != BufferPolicy::default().connection).then_some(connection)
    }
}

/// 默认 Policy Feature 实现（essentialFeatures fallback）。
///
/// 当配置中没有指定 policy app 时，Instance 使用此空实现占位。
pub struct DefaultPolicyFeature;

impl Feature for DefaultPolicyFeature {
    fn feature_name(&self) -> &'static str {
        "default_policy"
    }
}

impl PolicyManager for DefaultPolicyFeature {
    /// 对应 Go `features/policy/default.go:12-18` 的 `DefaultManager.ForLevel`：
    /// `SessionDefault()`，且 **level 1 的 `ConnectionIdle` = 600s**。
    ///
    /// 只在**完全没有 policy 配置**时生效（有配置走 `xray_app_policy::Manager`，
    /// 它不改写 level 1 —— Go `app/policy.(*Instance).ForLevel` 同样不改）。
    /// bd yh01f(a)：此前这里返回 `Policy::default()`（connIdle 300s），
    /// 未配 policy 时 level-1 空闲窗比 Go 短一半。
    fn policy_for_level(&self, level: u32) -> Policy {
        let mut policy = Policy::default();
        if level == 1 {
            policy.timeout.connection_idle = Duration::from_secs(600);
        }
        policy
    }

    fn for_system(&self) -> SystemStats {
        SystemStats::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本模块共享 env 锁（bd 3kie7）：进程 env 与 env 派生静态
    /// （`DEFAULT_BUFFER_CONNECTION_FROM_ENV`，首次初始化读 env）是进程级全局，
    /// 所有触碰它们的测试必须共用这一把锁串行化——函数局部锁只串行化自己，
    /// 与无锁读者并发时读者会在 set_var/恢复窗口内读到中间态
    /// （CI 实证：524288 != 2097152）。
    static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn test_feature_policy_constant() {
        assert_eq!(FEATURE_POLICY, "policy");
    }

    #[test]
    fn test_default_policy() {
        let _g = ENV_LOCK.lock(); // 双读 static：两处 default 必须同窗一致
        let policy = Policy::default();
        assert_eq!(policy.timeout.handshake, DEFAULT_HANDSHAKE_TIMEOUT);
        assert_eq!(policy.timeout.connection_idle, DEFAULT_CONN_IDLE_TIMEOUT);
        assert_eq!(policy.timeout.uplink_only, DEFAULT_UPLINK_ONLY_TIMEOUT);
        assert_eq!(policy.timeout.downlink_only, DEFAULT_DOWNLINK_ONLY_TIMEOUT);
        assert!(!policy.stats.user_uplink);
        assert!(!policy.stats.user_downlink);
        assert!(!policy.stats.user_online, "user_online must default false");
        assert_eq!(
            policy.buffer.connection,
            BufferPolicy::default().connection,
            "Policy::default 必须内嵌 BufferPolicy::default（arch 对齐 Go，9utc3③）"
        );
    }

    #[test]
    fn test_default_stats_policy_user_online_false() {
        // 对齐 Go features/policy/policy.go:128 SessionDefault() 里 UserOnline: false
        let s = StatsPolicy::default();
        assert!(!s.user_uplink);
        assert!(!s.user_downlink);
        assert!(!s.user_online);
    }

    #[test]
    fn test_default_timeout_policy() {
        // 对齐 Go features/policy/policy.go:117-122 SessionDefault:
        // Handshake=60s, ConnectionIdle=300s, UplinkOnly=1s, DownlinkOnly=1s
        let timeout = TimeoutPolicy::default();
        assert_eq!(timeout.handshake, Duration::from_secs(60));
        assert_eq!(timeout.connection_idle, Duration::from_secs(300));
        assert_eq!(timeout.uplink_only, Duration::from_secs(1));
        assert_eq!(timeout.downlink_only, Duration::from_secs(1));
    }

    #[test]
    fn test_custom_policy() {
        let policy = Policy {
            timeout: TimeoutPolicy {
                handshake: Duration::from_secs(10),
                connection_idle: Duration::from_secs(600),
                uplink_only: Duration::from_secs(180),
                downlink_only: Duration::from_secs(180),
            },
            stats: StatsPolicy { user_uplink: true, user_downlink: true, user_online: true },
            buffer: BufferPolicy { connection: 2048, write: 2048 },
        };
        assert_eq!(policy.timeout.handshake, Duration::from_secs(10));
        assert!(policy.stats.user_uplink);
        assert!(policy.stats.user_downlink);
        assert!(policy.stats.user_online);
    }

    #[test]
    fn test_system_stats_buffer_default_aligns_go_default() {
        let _g = ENV_LOCK.lock(); // SystemStats::default 读 env 派生静态，禁与 reload 写者并发
        // 对齐 Go features/policy/policy.go:52-56 System{Buffer: defaultBufferPolicy()}。
        // Rust BufferPolicy::default() 走 env 桥 + 按 arch 对齐 Go（aarch64/mips64=4KiB，
        // 其余=512KiB，9utc3③）——SystemPolicy proto 未暴露 buffer 字段 ⇒
        // SystemStats.buffer 直接回落 BufferPolicy::default()。
        let s = SystemStats::default();
        assert_eq!(s.buffer.connection, BufferPolicy::default().connection);
        assert_eq!(s.buffer.connection, default_buffer_connection_from_env(None));
        assert_eq!(s.buffer.write, DEFAULT_BUFFER_WRITE);
        // 同时验证 stats 子结构仍是 default（与原行为兼容）
        assert!(!s.inbound_uplink);
        assert!(!s.outbound_downlink);
    }

    // ====== 76q3 → 改: Buffer.connection: usize → i32，-1 直接对齐 Go int32 无限 ======

    /// `XRAY_BUFSIZE=0` → 无限缓冲，对应 Go `policy.go:91-93 defaultBufferSize = -1`。
    /// 现 `BufferPolicy.connection` 是 i32，-1 直接表达无限（不再映射为 usize::MAX）。
    #[test]
    fn test_default_buffer_env_zero_means_unlimited() {
        let size = default_buffer_connection_from_env(Some(0));
        assert_eq!(size, -1_i32, "env=0 must map to unlimited (-1_i32), got {size}");
    }

    /// bd 9utc3（F7）：env 缺省的**当前架构分支值**钉死——本测试在哪个架构编译
    /// 就断言哪个架构的分支（x86_64 = 512KB 不变；aarch64 = 4KB 对齐 Go arm64，
    /// CI build matrix 的 aarch64-apple-darwin 会编译本测试；arm/mips = 0 不变）。
    /// 同一测试三架构各自为锚，aarch64 分支改坏在任一架构的 CI 上都红。
    #[test]
    fn test_default_buffer_env_none_matches_goarch_table() {
        let expected = if cfg!(any(target_arch = "arm", target_arch = "mips")) {
            0
        } else if cfg!(any(target_arch = "mips64", target_arch = "aarch64")) {
            4 * 1024
        } else {
            512 * 1024
        };
        assert_eq!(
            default_buffer_connection_from_env(None),
            expected,
            "arch={} 的 env 缺省分支漂移（Go policy.go:91-105 分架构表）",
            std::env::consts::ARCH
        );
    }
    /// `xray.ray.buffer.size=N`（N>0）→ N MiB（policy.go:104 `defaultBufferSize =
    /// int32(size) * 1024 * 1024`）。
    #[test]
    fn test_default_buffer_env_n_mb_scales_by_mb() {
        assert_eq!(default_buffer_connection_from_env(Some(1)), 1024 * 1024);
        assert_eq!(default_buffer_connection_from_env(Some(8)), 8 * 1024 * 1024);
        assert_eq!(default_buffer_connection_from_env(Some(64)), 64 * 1024 * 1024);
        // GH #665：Go 的乘法是 int32 运行期算术 ⇒ 负值与超大值静默回绕，不回 0 也不 clamp。
        assert_eq!(default_buffer_connection_from_env(Some(-7)), -7 * 1024 * 1024);
        assert_eq!(
            default_buffer_connection_from_env(Some(i32::MAX)),
            -1024 * 1024,
            "最大 int32 MiB 值回绕到 -1 MiB（Go 同式）"
        );
    }

    /// GH #665：Go `readDefaultBufferSize` 的 -17 哨兵——未设置/解析失败/显式 -17
    /// 都走 GOARCH 缺省，而不是 0 或负数回绕。
    #[test]
    fn test_default_buffer_env_sentinel_uses_arch_default() {
        let arch_default = arch_default_buffer_size(std::env::consts::ARCH);
        assert_eq!(default_buffer_connection_from_env(Some(-17)), arch_default);
        assert_eq!(default_buffer_connection_from_env(None), arch_default);
    }
    /// GH #565：GOARCH 映射全表可在任意架构验证（不依赖 ARM 硬件）。
    /// 对应 Go `readDefaultBufferSize` 的 `arm`/`mips`→0、`arm64`/`mips64`→4 KiB、其余→512 KiB。
    #[test]
    fn test_arch_default_buffer_size_goarch_table() {
        assert_eq!(arch_default_buffer_size("arm"), 0);
        assert_eq!(arch_default_buffer_size("mips"), 0);
        assert_eq!(arch_default_buffer_size("aarch64"), 4 * 1024);
        assert_eq!(arch_default_buffer_size("mips64"), 4 * 1024);
        assert_eq!(arch_default_buffer_size("x86_64"), 512 * 1024);
        assert_eq!(arch_default_buffer_size("unknown-arch"), 512 * 1024);
    }
    /// 未设 env：按本机 GOARCH 分支取值（policy.go:94-102）。
    /// 本机 Windows x86_64 落入「其他」分支 → 512 KiB。
    #[test]
    fn test_default_buffer_env_unset_respects_target_arch() {
        let size = default_buffer_connection_from_env(None);
        #[cfg(any(target_arch = "arm", target_arch = "mips"))]
        assert_eq!(size, 0, "arm/mips GOARCH branch expects 0");
        // rustc target_arch 无 "arm64"/"mips64el"（对应 aarch64/mips64），恒假值已删。
        #[cfg(any(target_arch = "aarch64", target_arch = "mips64"))]
        assert_eq!(size, 4096, "aarch64/mips64 GOARCH 分支期望 4 KiB（9utc3③）");
        #[cfg(not(any(
            target_arch = "arm",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "aarch64"
        )))]
        assert_eq!(size, 512 * 1024, "其他 GOARCH 分支（x86_64 等）期望 512 KiB");
    }

    /// SystemStats.buffer 默认随 arch 对齐 Go（aarch64/mips64=4 KiB，其余=512 KiB，
    /// policy.go:108-112 `defaultBufferPolicy()`），验证 SystemPolicy proto 未暴露
    /// buffer 字段时 `system_stats_from_proto` 仍回落到 `BufferPolicy::default()`。
    #[test]
    fn test_system_stats_buffer_default_roundtrip_via_default_policy() {
        let _g = ENV_LOCK.lock(); // SystemStats::default 读 env 派生静态，禁与 reload 写者并发
        // 对应 Go features/policy/policy.go:52-56 System{Buffer: defaultBufferPolicy()}。
        // 走 `default_buffer_connection_from_env` 路径的反向验证：env 缺省下该值必须
        // 等于 SystemStats::default().buffer.connection（架构无关断言，9utc3③）。
        let sys = SystemStats::default();
        assert_eq!(sys.buffer.connection, default_buffer_connection_from_env(None));
    }

    /// buffer size env 原始串解析：有效整数/空白容忍/非数字与缺失回退 None
    /// （Go GetValueAsInt 解析失败 = 未设置语义）；**int32 越界同样回退**（GH #665）。
    #[test]
    fn test_parse_xray_bufsize_env_raw() {
        assert_eq!(parse_xray_bufsize(Some("4")), Some(4));
        assert_eq!(parse_xray_bufsize(Some(" 2 ")), Some(2));
        assert_eq!(parse_xray_bufsize(Some("-3")), Some(-3));
        assert_eq!(parse_xray_bufsize(Some("abc")), None, "非数字必须回退未设置");
        assert_eq!(parse_xray_bufsize(Some("")), None);
        assert_eq!(parse_xray_bufsize(None), None);
        // Go `strconv.ParseInt(s, 10, 32)`：int32 界内接受，越界即解析失败。
        assert_eq!(parse_xray_bufsize(Some("2147483647")), Some(i32::MAX));
        assert_eq!(parse_xray_bufsize(Some("2147483648")), None, "int32 正溢出必须回退缺省");
        assert_eq!(parse_xray_bufsize(Some("-2147483648")), Some(i32::MIN));
        assert_eq!(parse_xray_bufsize(Some("-2147483649")), None, "int32 负溢出必须回退缺省");
        assert_eq!(parse_xray_bufsize(Some("99999999999999999999")), None);
    }

    /// env 桥接端到端：BufferPolicy::default().connection 必须等于
    /// `default_buffer_connection_from_env(parse(env))`（sm80⑤ 接线：
    /// 此前 default 恒 512 KiB，buffer size env 零消费）。
    /// 期望值按 BUFFER_SIZE_ENV_NAMES 顺序解析（bd 037f：Go 名优先），
    /// 与静态消费点同源。
    #[test]
    fn test_buffer_policy_default_follows_env_bridge() {
        let _g = ENV_LOCK.lock(); // 读 live env + static，必须与 reload 写者互斥（bd 3kie7 CI 实证）
        let env = parse_xray_bufsize(
            xray_common::platform::env::env_first_set(BUFFER_SIZE_ENV_NAMES).as_deref(),
        );
        assert_eq!(
            BufferPolicy::default().connection,
            default_buffer_connection_from_env(env),
            "BufferPolicy::default must consume buffer size env via bridge"
        );
    }

    /// GH #569 回归：env 变更 → [`reload_default_buffer_connection`] →
    /// 新建 `Policy::default()` / `BufferPolicy::default()` 使用新值；
    /// reload 前已构造的 Policy 快照保持旧值（一致性规则 = 拷贝语义，Go 同：
    /// `SessionPolicy` 构造时拷走 `PerConnection`，之后 `defaultBufferSize.Store`
    /// 不回溯已建实例）。未 reload 不翻转（热路径一次 atomic load，零 env 查询）。
    /// env 是进程全局：持锁串行化 + 结束恢复原值并重解析（惯例同 xray-common
    /// env.rs 测试）。
    #[test]
    fn reload_refreshes_default_buffer_connection() {
        let _g = ENV_LOCK.lock(); // 模块级共享锁：与其它 env/static 触碰测试互斥（bd 3kie7）

        const NAME: &str = "xray.ray.buffer.size"; // 优先级最高（bd 037f）
        let saved = std::env::var_os(NAME);
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭。
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                }
                // 按恢复后的 env 重解析，不把测试值泄漏给同进程其它测试。
                reload_default_buffer_connection();
            }
        }
        // SAFETY: 同上
        unsafe { std::env::remove_var(NAME) };
        let _restore = Restore(saved);

        reload_default_buffer_connection();
        let before = default_buffer_connection();
        let snapshot = Policy::default(); // 旧值快照

        // SAFETY: 同上
        unsafe { std::env::set_var(NAME, "2") };
        // 未 reload：缓存语义不翻转（Go defaultBufferSize.Load 同）。
        assert_eq!(default_buffer_connection(), before);
        reload_default_buffer_connection();
        assert_eq!(default_buffer_connection(), 2 * 1024 * 1024);
        assert_eq!(BufferPolicy::default().connection, 2 * 1024 * 1024);
        assert_eq!(Policy::default().buffer.connection, 2 * 1024 * 1024);
        // reload 幂等：env 未变，重复 reload 不漂移。
        reload_default_buffer_connection();
        assert_eq!(default_buffer_connection(), 2 * 1024 * 1024);
        // 快照一致性：reload 前构造的 Policy 保持旧值，不回溯。
        assert_eq!(snapshot.buffer.connection, before);
        // 非法值 → readDefaultBufferSize 哨兵路径 → GOARCH 缺省。
        // SAFETY: 同上
        unsafe { std::env::set_var(NAME, "abc") };
        reload_default_buffer_connection();
        assert_eq!(default_buffer_connection(), default_buffer_connection_from_env(None));
    }

    /// bd 037f：env 名优先级——Go 原名在前、Rust 历史名兜底（顺序即契约）。
    #[test]
    fn test_buffer_size_env_names_go_first_legacy_last() {
        assert_eq!(BUFFER_SIZE_ENV_NAMES.first(), Some(&"xray.ray.buffer.size"));
        assert_eq!(BUFFER_SIZE_ENV_NAMES[1], "XRAY_RAY_BUFFER_SIZE");
        assert_eq!(BUFFER_SIZE_ENV_NAMES.last(), Some(&"XRAY_BUFSIZE"));
    }

    // ====== ivst: VMessClosing 行为 + ZeroBuffer 行为单测 ======

    /// ivst · VMessClosing 行为：`UplinkOnly=0` & `DownlinkOnly=0` 表示连接断开后 buf 立即 flush
    /// （Go `testing/scenarios/policy_test.go:46 TestVMessClosing` 测试场景）。Rust 端把
    /// `timeout.uplink_only=0` 当作「无缓冲窗口期」，链路关闭后立即 ZeroBuffer。本测试断言
    /// `TimeoutPolicy{uplink_only=0, downlink_only=0, ...}` 仍能安全构造/访问，不 panic、不
    /// clamp 到默认值（与 Go 行为：proto `Some(0)` 覆盖为 0）。
    #[test]
    fn test_vmess_closing_timeout_zero_is_immediate_flush() {
        let _g = ENV_LOCK.lock(); // BufferPolicy::default 首次初始化读 env，须持锁
        // 对应 Go testing/scenarios/policy_test.go:46 TestVMessClosing
        // policy.Config{Timeout{UplinkOnly: 0, DownlinkOnly: 0}}
        let policy = Policy {
            timeout: TimeoutPolicy {
                handshake: DEFAULT_HANDSHAKE_TIMEOUT,
                connection_idle: DEFAULT_CONN_IDLE_TIMEOUT,
                uplink_only: Duration::ZERO,
                downlink_only: Duration::ZERO,
            },
            stats: StatsPolicy::default(),
            buffer: BufferPolicy::default(),
        };
        assert_eq!(
            policy.timeout.uplink_only,
            Duration::ZERO,
            "UplinkOnly=0 must survive (Go proto Some(0) override)"
        );
        assert_eq!(
            policy.timeout.downlink_only,
            Duration::ZERO,
            "DownlinkOnly=0 must survive (Go proto Some(0) override)"
        );
        // 关键不变式：与 proto 转换一致——proto Some(0) 必须覆盖为 0 而非被 clamp 到默认 1s。
        // （对应 app/policy/convert.rs:40-43：uplink_only.is_some() → 不走 default）
        // 此处直接断言结构构造行为，避开 proto 测试。
    }

    /// ivst · ZeroBuffer 行为：`Buffer.connection=0` 表示不分配 per-connection 缓冲
    /// （Go `testing/scenarios/policy_test.go:150 TestZeroBuffer` 测试场景）。
    /// 本测试断言 connection=0 可正常表示，与无限（-1_i32）不冲突。
    #[test]
    fn test_zero_buffer_connection_zero_is_legal_value() {
        let _g = ENV_LOCK.lock(); // BufferPolicy::default 首次初始化读 env，须持锁
        let policy = Policy {
            timeout: TimeoutPolicy::default(),
            stats: StatsPolicy::default(),
            buffer: BufferPolicy { connection: 0, write: DEFAULT_BUFFER_WRITE },
        };
        assert_eq!(policy.buffer.connection, 0, "Buffer.connection=0 is legal zero-buffer");
        // 0 ≠ -1（无限）；二者分别对应：
        //   0  = 不分配 per-conn 缓冲（VMessClosing/ZeroBuffer 场景）
        //   -1 = 无限（env=0 / proto 一致）
        assert_ne!(policy.buffer.connection, -1_i32);
        assert_ne!(policy.buffer.connection, -2_i32); // 任意负值都不是合法下限
    }

    // ====== 改（Batch10 P3 无限支持）======

    /// 默认 connection 与 Go defaultBufferSize 对齐（arch 分支：aarch64/mips64=4 KiB，
    /// 其余=512 KiB；env 桥 sm80⑤）。
    #[test]
    fn test_default_buffer_connection_is_positive_default() {
        let _g = ENV_LOCK.lock(); // static 默认与 from_env(None) 必须同窗一致
        let buf = BufferPolicy::default();
        assert_eq!(buf.connection, default_buffer_connection_from_env(None));
        assert!(buf.connection > 0, "default must not be unlimited");
    }

    /// Go semantic: BufferSize=0 (env) → -1 unlimited；
    /// 这里用结构构造验证 connection=-1 可安全表示（不会 panic、不被 clamp 到 0）。
    #[test]
    fn test_buffer_connection_minus_one_is_unlimited_sentinel() {
        let buf = BufferPolicy { connection: -1, write: DEFAULT_BUFFER_WRITE };
        assert_eq!(buf.connection, -1);
        // 作为 i64 透传到 pipe.limit（dispatcher default.rs:704,769）：
        // `-1_i32 as i64 == -1_i64`，pipe.rs is_full 检查 `self.limit >= 0 && cur > limit`
        // → 永真分支出无限语义。
        let as_pipe_limit = buf.connection as i64;
        assert!(as_pipe_limit < 0, "must stay negative when widened to i64");
    }
}
