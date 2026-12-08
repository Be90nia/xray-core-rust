//! 平台环境标志
//!
//! 对应 Go 版本 `platform.NewEnvFlag`，提供环境变量读取和类型转换。

use std::sync::{
    LazyLock,
    atomic::{AtomicBool, Ordering},
};

/// 环境标志：**每次访问现读环境变量**（Go `EnvFlag.GetValue` 用
/// `os.LookupEnv`，不缓存；嵌宿主/热重载中途改 env 后立即生效）。
///
/// 对应 Go 版本 `platform.EnvFlag`。
pub struct EnvFlag {
    name: String,
    alt_name: String,
}

impl EnvFlag {
    /// 创建新的环境标志。
    ///
    /// `name` 为环境变量名称（Go 点式如 `xray.location.asset`）。读取时先查
    /// 原名，再查归一化大写形式（`XRAY_LOCATION_ASSET`），对应 Go
    /// `platform.NewEnvFlag` 的 Name/AltName 双查。
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let alt_name = name.to_uppercase().replace('.', "_");
        Self { name, alt_name }
    }

    /// 获取标志值的原始 OS 字符串：每次调用现读环境变量（对齐 Go `GetValue`，
    /// Go 侧不缓存）。
    ///
    /// 用 `var_os` 而非 `var`：Unix 环境变量可以是任意字节串，Go
    /// `os.LookupEnv` 保留原始字节并视为「已设置」；`var` 遇非 UTF-8 返回
    /// `NotUnicode`，会把它错当成未设置（GH #694）。原名命中即返回，不看 alt
    /// 名——对齐 Go 的主名优先级（原名非 UTF-8 时也不得回落到 alt）。
    pub fn get_value_os(&self) -> Option<std::ffi::OsString> {
        std::env::var_os(&self.name).or_else(|| std::env::var_os(&self.alt_name))
    }

    /// 获取标志值：每次调用现读环境变量（对齐 Go `GetValue`，Go 侧不缓存）。
    ///
    /// 返回环境变量的字符串值，未设置时返回 `None`。**已设置但为空串**时返回
    /// `Some("")`——对齐 Go `GetValue`（`platform.go:38-50` 用 `os.LookupEnv`，
    /// 命中即返回，不过滤空串；bd 3317m(c)）。非 UTF-8 值经 lossy 转换后仍算
    /// 已设置（存在性与原名优先对齐 Go）；需要逐字节路径的消费点用
    /// [`Self::get_value_os`]。调用方若要把空串当「未设置」自行处理
    /// （如 `Option::filter(|v| !v.is_empty())`）。
    pub fn get_value(&self) -> Option<String> {
        self.get_value_os().map(|v| v.to_string_lossy().into_owned())
    }

    /// 获取标志值的布尔形式，默认为 `false`。
    ///
    /// **只有字面量 `"true"` 视为真**（大小写敏感，无 trim）——Go 侧没有
    /// `GetValueAsBool`，实际写法是 `GetValue(默认 "") == "true"`
    /// （`core/xray.go:195-196` cone 判定即此形）。故 `"1"`/`"yes"`/`"on"`/`""`
    /// 一律为假（bd 3317m(c)：旧实现接受 `"1"`，让 `xray.cone.disabled=1`
    /// 在 Rust 侧真的关掉 cone，而 Go 侧保持开启 = 语义反向）。
    pub fn get_value_as_bool(&self) -> bool {
        self.get_value().as_deref() == Some("true")
    }

    /// 获取标志值的整数形式。
    ///
    /// 环境变量未设置或无法解析为整数时返回 `None`。
    pub fn get_value_as_int(&self) -> Option<i64> {
        self.get_value().and_then(|v| v.parse().ok())
    }
}
/// `xray.buf.readv`（alt `XRAY_BUF_READV`）— readv 聚合读闸门。
///
/// 对齐 Go `platform.UseReadV`（common/platform/platform.go:16）等价入口。
///
/// 单一事实源收敛：判定逻辑（env 解析 + 三态 + AtomicBool 缓存）全仓只在
/// `xray-buf::readv`（xray-common 依赖 xray-buf，直接转发）；本 fn 是消费点
/// 别名，热路径一次 atomic load。环境变更走 `xray_buf::readv::reload_env_settings`
/// 刷新（对齐 Go reloadEnvSettings）。
#[must_use]
pub fn use_readv() -> bool {
    xray_buf::readv::use_readv()
}

/// `xray.buf.splice`（alt `XRAY_BUF_SPLICE`）— freedom splice(2) zero-copy 闸门。
///
/// 对应 Go `platform.UseFreedomSplice`（common/platform/platform.go:17）+
/// `reloadEnvSettings`（proxy/freedom/freedom.go:41-51）。语义见
/// [`parse_enabled_env`]。刻意不走 [`EnvFlag`]：`parse_enabled_env` 需要
/// 「未设置（None）」与「设置为空串（Some("")）」两态可分，而
/// `EnvFlag::get_value` 也返回 `Some("")`（bd 3317m(c) 起对齐 Go LookupEnv），
/// 但它的布尔助手只认字面量 `"true"`——与 Go `switch` 三态语义不同（Go 对
/// `xray.buf.splice=""` 判**禁用**）。两者混用必错，故此处直读 `var_os`。
///
/// 缓存语义（bd 1n90/xag3②）：LazyLock 首调解析一次，热路径只做 atomic
/// load（零 env 查询/零分配）。环境变更需显式 [`reload_env_settings`] 刷新，
/// 对齐 Go reloadEnvSettings。
#[must_use]
pub fn use_splice() -> bool {
    SPLICE_FLAG.load(Ordering::Relaxed)
}

/// `xray.buf.splice` 解析结果缓存。首调读 env，之后热路径零查询。
static SPLICE_FLAG: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(parse_splice_env()));

/// 读 env 并按 Go 三态语义解析 `xray.buf.splice`（原名优先，alt 兜底）。
fn parse_splice_env() -> bool {
    let raw = std::env::var_os("xray.buf.splice")
        .or_else(|| std::env::var_os("XRAY_BUF_SPLICE"))
        .map(|v| v.to_string_lossy().into_owned());
    parse_enabled_env(raw.as_deref())
}

/// 重新解析 `xray.buf.splice` 闸门。对应 Go `reloadEnvSettings`
/// （freedom.go:41-51，经 platform.RegisterEnvReload 注册；我们无注册机制，
/// 进程启动后环境变更需显式调用）。生产接线：bin 启动早期调一次。
pub fn reload_env_settings() {
    SPLICE_FLAG.store(parse_splice_env(), Ordering::Relaxed);
}

/// Go 三态启用语义的纯函数形式（freedom.go:45-48 `reloadEnvSettings` 与
/// readv_reader.go:153-163 同形）。
///
/// `None` = 环境变量未设置（Go 的 defaultFlagValue 哨兵）→ 启用；
/// `Some("auto" | "enable")` → 启用；其余一律禁用（大小写敏感，对齐 Go
/// switch 精确匹配，无 trim/小写化，`"true"`/`"1"` 也禁用）。非 UTF-8 值经
/// to_string_lossy 变成非匹配串 → 禁用，与 Go 逐字节比较一致。
#[must_use]
pub fn parse_enabled_env(value: Option<&str>) -> bool {
    match value {
        None => true,
        Some(s) => matches!(s, "auto" | "enable"),
    }
}

/// 按顺序返回第一个**已设置**（含空串值，对齐 Go `os.LookupEnv` 命中语义）
/// 的环境变量；全部未设置返回 `None`。
///
/// bd 037f：跨 Go/Rust 迁移时按 Go 文档设置的 env 名必须生效——各 flag 一律
/// **Go 原名优先、Rust 历史名兜底**（向后兼容），优先级写在各 flag 文档注释。
pub fn env_first_set(names: &[&str]) -> Option<String> {
    // var_os：非 UTF-8 值仍算「已设置」（GH #694，Go 保留任意字节）；lossy 只影响
    // 值内容，存在性判断（`.is_some()`）与 Go 一致。
    names.iter().copied().find_map(std::env::var_os).map(|v| v.to_string_lossy().into_owned())
}

/// `xray.vmess.padding`（alt `XRAY_VMESS_PADDING`）— VMess outbound 全局 padding 开关。
///
/// 对应 Go `platform.UseVmessPadding`（common/platform/platform.go:20）+
/// proxy/vmess/outbound/outbound.go:231-236 `reloadEnvSettings`：Go 语义是
/// **env 被设置即启用**（`!= defaultFlagValue`，值内容无关、空串也算设置）。
/// 消费点：vmess dispatcher 对非 AEAD security 也置 GLOBAL_PADDING（对齐
/// Go `shouldEnablePadding` 的 enablePadding 短路项）。LazyLock 进程级解析
/// 一次（Go 经 RegisterEnvReload 可重载；Rust 无注册机制，变更需重启进程）。
#[must_use]
pub fn use_vmess_padding() -> bool {
    static FLAG: LazyLock<bool> = LazyLock::new(vmess_padding_enabled);
    *FLAG
}

/// Go `UseVmessPadding` 的 **env 被设置即启用** 判定（存在性，值内容无关）。
fn vmess_padding_enabled() -> bool {
    env_first_set(&["xray.vmess.padding", "XRAY_VMESS_PADDING"]).is_some()
}

/// `xray.xudp.show`（alt `XRAY_XUDP_SHOW`）== 真值时启用 XUDP 协议层日志。
///
/// 对应 Go `platform.XUDPLog`（common/xudp/xudp.go:35）。**Go 名优先**
/// （`xray.xudp.show` / `XRAY_XUDP_SHOW`），Rust 历史名 `XUDP_LOG` 兜底
/// （消费点 xray-xudp `XudpConfig::from_env`；bd 037f 前只认旧名）。
#[must_use]
pub fn xudp_show() -> bool {
    static FLAG: LazyLock<bool> = LazyLock::new(|| {
        env_first_set(&["xray.xudp.show", "XRAY_XUDP_SHOW", "XUDP_LOG"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    });
    *FLAG
}

/// `xray.xudp.basekey`（alt `XRAY_XUDP_BASEKEY`）— XUDP BaseKey 原始字符串值。
///
/// 对应 Go `platform.XUDPBaseKey`（common/xudp/xudp.go:42）。**Go 名优先**
/// （`xray.xudp.basekey` / `XRAY_XUDP_BASEKEY`），旧名 `XUDP_BASE_KEY` 兜底。
/// 调用方负责 Base64 URL-safe 解码及 32 字节校验。
#[must_use]
pub fn xudp_basekey_raw() -> Option<String> {
    static FLAG: LazyLock<Option<String>> = LazyLock::new(|| {
        env_first_set(&["xray.xudp.basekey", "XRAY_XUDP_BASEKEY", "XUDP_BASE_KEY"])
    });
    FLAG.clone()
}

/// `xray.cone.disabled`（alt `XRAY_CONE_DISABLED`）== "true" 时禁用 cone 模式。
///
/// 对应 Go `platform.UseCone`（core/xray.go:191：`!= "true"` 决定 cone 是否启用）。
/// 返回值即 Go 「disabled」含义，调用方需取反得到 cone 启用状态。
pub fn cone_disabled() -> bool {
    EnvFlag::new("xray.cone.disabled").get_value_as_bool()
}

/// `xray.tun.fd`（alt `XRAY_TUN_FD`）— Tun Fd 整数字符串。
///
/// 对应 Go `platform.TunFdKey`（proxy/tun/tun_android.go:27 / tun_darwin.go:54）。
/// 未经设置返回 `None`（**设置为空串返回 `Some("")`**，对齐 Go `os.LookupEnv`
/// 命中语义——空串天然解析失败，由调用方的 `str::from_str::<i32>()` 拒掉）。
#[must_use]
pub fn tun_fd_raw() -> Option<String> {
    EnvFlag::new("xray.tun.fd").get_value()
}

/// 启动期扫描「Rust 无消费点」的 Go env：被设置即 warn 指名，不静默丢。
///
/// 覆盖（Go common/platform/platform.go:25,29）：
/// - `xray.browser.dialer`：browser dialer 传输未装配（无生产启动路径；xray-transport 的
///   `browser-dialer` feature 保留占位）。
/// - `xray.tun.fd`：仅 Linux 有 fd 继承消费点（xray-proxy-tun `tun_fd`）；Linux 上设置
///   不告警（值非法由 tun 侧建设备时报错），其余平台无该能力，设置即指名告警 （tun 侧 `create`
///   会硬错，这里提前给运维线索）。
///
/// 生产接线：bin 启动早期与 [`reload_env_settings`] 同点调用一次。
pub fn warn_unsupported_env_flags() {
    // `xray.browser.dialer`：无消费点，被设置即指名。
    if env_first_set(&["xray.browser.dialer", "XRAY_BROWSER_DIALER"]).is_some() {
        tracing::warn!(
            "environment variable xray.browser.dialer is set but the browser dialer \
             transport is not wired in this build; ignoring"
        );
    }

    // `xray.tun.fd` 不进上表：Linux 有消费点（值非法由 tun 侧建设备时报错），告警条件按平台分流。
    #[cfg(not(target_os = "linux"))]
    if env_first_set(&["xray.tun.fd", "XRAY_TUN_FD"]).is_some() {
        tracing::warn!(
            "environment variable xray.tun.fd is set but TUN fd inheritance is not \
             supported on {} in this build; ignoring",
            std::env::consts::OS
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_env_flag_new() {
        let flag = EnvFlag::new("TEST_XRAY_ENV_FLAG_NEW");
        assert_eq!(flag.get_value(), None);
    }

    #[test]
    fn test_env_flag_get_value_as_bool_default_false() {
        let flag = EnvFlag::new("TEST_XRAY_ENV_FLAG_BOOL_UNSET");
        assert!(!flag.get_value_as_bool());
    }

    #[test]
    fn test_env_flag_get_value_as_int_none() {
        let flag = EnvFlag::new("TEST_XRAY_ENV_FLAG_INT_UNSET");
        assert_eq!(flag.get_value_as_int(), None);
    }

    /// GH #694：Unix 上非 UTF-8 的环境值仍算「已设置」，且原名优先（不得回落 alt）。
    ///
    /// 判别力：实现退回 `std::env::var(...).ok()` 即红——`var` 对非 UTF-8 返回
    /// `NotUnicode`，存在性会错成「未设置」，vmess padding 之类按存在性判定的 flag
    /// 随即与 Go 反向。
    #[cfg(unix)]
    mod non_utf8_presence {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        use super::super::{EnvFlag, env_first_set, vmess_padding_enabled};
        use crate::platform::ENV_LOCK;

        /// 保存并清理一组 env 变量，Drop 时恢复（调用方持 [`ENV_LOCK`]）。
        struct EnvGuard(Vec<(&'static str, Option<OsString>)>);

        impl EnvGuard {
            fn new(names: &[&'static str]) -> Self {
                let saved = names.iter().map(|n| (*n, std::env::var_os(n))).collect();
                // SAFETY: 调用方持进程级 env 锁串行化写窗口
                unsafe {
                    for n in names {
                        std::env::remove_var(n);
                    }
                }
                Self(saved)
            }
        }

        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: 调用方持进程级 env 锁串行化写窗口
                unsafe {
                    for (n, v) in &mut self.0 {
                        match v.take() {
                            Some(v) => std::env::set_var(n, v),
                            None => std::env::remove_var(n),
                        }
                    }
                }
            }
        }

        #[test]
        fn non_utf8_value_keeps_go_presence_semantics() {
            const NAME: &str = "xray.test.2ijwy.nonutf8";
            const ALT: &str = "XRAY_TEST_2IJWY_NONUTF8";
            const VMESS: &str = "xray.vmess.padding";
            const VMESS_ALT: &str = "XRAY_VMESS_PADDING";

            let _g = ENV_LOCK.lock();
            let _restore = EnvGuard::new(&[NAME, ALT, VMESS, VMESS_ALT]);

            let non_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
            // SAFETY: 测试持进程级 env 锁串行化写窗口
            unsafe {
                std::env::set_var(NAME, &non_utf8);
                std::env::set_var(ALT, "alt");
                std::env::set_var(VMESS, &non_utf8);
            }

            // 存在性：非 UTF-8 值算已设置（旧 `var().ok()` 判 None）。
            assert!(env_first_set(&[NAME, ALT]).is_some(), "非 UTF-8 值必须仍算已设置");
            // Go `UseVmessPadding`：env 被设置即启用，值内容无关。
            assert!(vmess_padding_enabled(), "按存在性判定的 flag 必须看到非 UTF-8 值");
            // 原名优先：不得因为原名非 UTF-8 就回落到 alt（Go LookupEnv 原名命中即返回）。
            let flag = EnvFlag::new(NAME);
            let got = flag.get_value().expect("非 UTF-8 原名必须算已设置");
            assert_ne!(got, "alt", "原名非 UTF-8 时不得回落到 alt");
            assert!(flag.get_value_os().is_some());
        }
    }

    /// bd 6lw8w：`EnvFlag` 每次现读环境（Go `GetValue`/`os.LookupEnv` 不缓存）。
    ///
    /// 判别力：设值→读→改值→再读必须看到**新**值——恢复首查缓存实现即红。
    #[test]
    fn env_flag_re_reads_env_each_call() {
        use crate::platform::ENV_LOCK;
        let _g = ENV_LOCK.lock();

        const NAME: &str = "xray.test.6lw8w.env.reread";
        const ALT: &str = "XRAY_TEST_6LW8W_ENV_REREAD";
        let saved = (std::env::var_os(NAME), std::env::var_os(ALT));
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持进程级 env 锁串行化写窗口
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
            }
        }
        // SAFETY: 同上；先落到干净态，避免宿主环境干扰断言
        unsafe {
            std::env::remove_var(NAME);
            std::env::remove_var(ALT);
        }
        let _restore = Restore(saved.0, saved.1);

        let flag = EnvFlag::new(NAME);
        assert_eq!(flag.get_value(), None, "未设置 ⇒ None（默认值由调用方给）");

        // SAFETY: 测试持进程级 env 锁串行化写窗口
        unsafe { std::env::set_var(NAME, "first") };
        assert_eq!(flag.get_value().as_deref(), Some("first"));

        // 同一实例改值后再读必须变（缓存实现会停在 "first"）。
        // SAFETY: 同上
        unsafe { std::env::set_var(NAME, "second") };
        assert_eq!(flag.get_value().as_deref(), Some("second"));

        // alt 名兜底同样每次现读。
        // SAFETY: 同上
        unsafe {
            std::env::remove_var(NAME);
            std::env::set_var(ALT, "alt-first");
        }
        assert_eq!(flag.get_value().as_deref(), Some("alt-first"));
        // SAFETY: 同上
        unsafe { std::env::set_var(ALT, "alt-second") };
        assert_eq!(flag.get_value().as_deref(), Some("alt-second"));
    }

    /// bd 3317m(c)：`EnvFlag` 的空串与布尔语义对齐 Go。
    ///
    /// Go `platform.go:38-50` 用 `os.LookupEnv` ⇒ **设置为空串 = 命中 = 返回 ""**；
    /// `core/xray.go:195` 的 cone 判定是 `GetValue(默认 "") != "true"` ⇒ 只有字面量
    /// `"true"` 才翻转。旧实现：空串当未设置 + 布尔接受 `"1"|"yes"|"on"` ⇒
    /// `xray.cone.disabled=1` 在 Rust 侧关掉 cone、Go 侧保持开启（语义反向）。
    #[test]
    fn env_flag_matches_go_empty_and_bool_semantics() {
        static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let _g = LOCK.lock();

        let name = "xray.test.3317m.flag";
        // 每次设值后现读（EnvFlag 不缓存，同一实例跨断言亦可见新值）。
        let with = |value: Option<&str>| {
            // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者）。
            unsafe {
                match value {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
            let flag = EnvFlag::new(name);
            let got = (flag.get_value(), flag.get_value_as_bool());
            // SAFETY: 同上；恢复干净态，不把测试值泄漏给同进程其它测试。
            unsafe { std::env::remove_var(name) };
            got
        };

        assert_eq!(with(None), (None, false), "未设置 ⇒ None/false");
        assert_eq!(with(Some("")), (Some(String::new()), false), "空串 = 命中（Go LookupEnv）");
        assert_eq!(with(Some("true")), (Some("true".into()), true), "字面量 true ⇒ 真");
        // Go 侧这四个都不翻转（旧实现认 "1"/"yes"/"on"）。
        for off in ["1", "yes", "on", "TRUE", " true"] {
            assert_eq!(with(Some(off)), (Some(off.into()), false), "env={off:?} 必须为假");
        }
    }

    #[test]
    fn test_use_readv_returns_bool() {
        // 只验证函数可调用且返回布尔值
        let _val = use_readv();
    }

    /// 单一事实源收敛：xray-common 的 `use_readv` 是 `xray_buf::readv` 闸门的
    /// 转发别名，开/关两态 + 缓存语义必须贯穿转发链。env 是进程全局，串行化
    /// （惯例同上方 SPLICE_ENV_LOCK）。
    static READV_ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn use_readv_forwards_to_xray_buf_gate() {
        let _g = READV_ENV_LOCK.lock();

        const NAME: &str = "xray.buf.readv";
        const ALT: &str = "XRAY_BUF_READV";
        let saved_name = std::env::var_os(NAME);
        let saved_alt = std::env::var_os(ALT);
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
                // 按恢复后的 env 重解析，不把测试态泄漏给后续测试
                xray_buf::readv::reload_env_settings();
            }
        }
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe {
            std::env::remove_var(NAME);
            std::env::remove_var(ALT);
        }
        let _restore = Restore(saved_name, saved_alt);

        // ① 未设置 → Go 缺省开（readv_reader.go defaultFlagValue，经转发链）
        xray_buf::readv::reload_env_settings();
        assert!(use_readv(), "未设置应启用（Go 缺省，经转发链）");

        // ② 关态：非法值禁用（转发别名与 xray-buf 本地读同源）
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "disable") };
        xray_buf::readv::reload_env_settings();
        assert!(!use_readv(), "disable 应经转发链禁用");

        // ③ 缓存语义贯穿转发链：env 变更不 reload 不得翻转
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "enable") };
        assert!(!use_readv(), "不 reload 不应翻转（缓存生效）");
        xray_buf::readv::reload_env_settings();
        assert!(use_readv(), "reload 后应翻转");
    }

    // -------- 7 新 EnvFlag bindings --------
    // 仅验证函数可调用 + 返回类型正确；env 未设置时返回 false/None。
    // 设置真实 env 会污染进程全局且不可并行，跨测不可移植，故仅做「callable」检查。

    #[test]
    fn test_use_splice_returns_bool() {
        let _val: bool = use_splice();
    }

    #[test]
    fn test_parse_enabled_env_go_semantics() {
        // freedom.go:45-48 / readv_reader.go:153-163 同形：未设置/auto/enable → 启用。
        assert!(parse_enabled_env(None), "未设置 = Go 缺省开");
        assert!(parse_enabled_env(Some("auto")));
        assert!(parse_enabled_env(Some("enable")));
        // 禁用侧：Go switch 精确匹配，"true"/"1" 也禁用，大小写敏感不 trim。
        for off in ["", "disable", "true", "1", "on", "yes", "AUTO", "Enable", " default "] {
            assert!(!parse_enabled_env(Some(off)), "env={off:?} 应禁用");
        }
    }

    #[test]
    fn test_use_vmess_padding_returns_bool() {
        let _val: bool = use_vmess_padding();
    }

    #[test]
    fn test_xudp_show_returns_bool() {
        let _val: bool = xudp_show();
    }

    #[test]
    fn test_xudp_basekey_raw_returns_option() {
        let _val: Option<String> = xudp_basekey_raw();
    }

    #[test]
    fn test_cone_disabled_returns_bool() {
        let _val: bool = cone_disabled();
    }

    #[test]
    fn test_tun_fd_raw_returns_option() {
        let _val: Option<String> = tun_fd_raw();
    }
    // -------- bd 1n90/xag3②：use_splice 缓存 + reload 行为等价三态 --------

    /// env 是进程全局：三态测试串行化（惯例同 xray-conf common.rs ENV_LOCK）。
    static SPLICE_ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn use_splice_cached_env_three_states() {
        let _g = SPLICE_ENV_LOCK.lock();

        const NAME: &str = "xray.buf.splice";
        const ALT: &str = "XRAY_BUF_SPLICE";
        let saved_name = std::env::var_os(NAME);
        let saved_alt = std::env::var_os(ALT);
        struct Restore(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
                unsafe {
                    match self.0.take() {
                        Some(v) => std::env::set_var(NAME, v),
                        None => std::env::remove_var(NAME),
                    }
                    match self.1.take() {
                        Some(v) => std::env::set_var(ALT, v),
                        None => std::env::remove_var(ALT),
                    }
                }
                // 按恢复后的 env 重解析，不把测试态泄漏给后续测试
                super::reload_env_settings();
            }
        }
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe {
            std::env::remove_var(NAME);
            std::env::remove_var(ALT);
        }
        let _restore = Restore(saved_name, saved_alt);

        // ① 不设 → Go 缺省开（freedom.go defaultFlagValue）
        reload_env_settings();
        assert!(use_splice(), "未设置应启用（Go 缺省）");

        // ② 显式启用值（精确匹配）
        for on in ["auto", "enable"] {
            // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
            unsafe { std::env::set_var(NAME, on) };
            reload_env_settings();
            assert!(use_splice(), "env={on:?} 应启用");
        }

        // ③ 非法值一律禁用（大小写敏感，空串 = LookupEnv 命中 switch 落空）
        for off in ["disable", "true", "1", "", "AUTO", "Enable"] {
            // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
            unsafe { std::env::set_var(NAME, off) };
            reload_env_settings();
            assert!(!use_splice(), "env={off:?} 应禁用");
        }

        // ④ 缓存语义：env 变更不 reload 不生效（热路径零 env 查询的行为证据）
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "auto") };
        assert!(!use_splice(), "不 reload 不应翻转（缓存生效）");
        reload_env_settings();
        assert!(use_splice(), "reload 后应翻转");

        // ⑤ alt 名兜底 + 原名优先
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe {
            std::env::remove_var(NAME);
            std::env::set_var(ALT, "auto");
        }
        reload_env_settings();
        assert!(use_splice(), "alt 名应兜底");
        // SAFETY: 测试持全局锁串行化 env 访问（进程内无并发读者），set_var 窗口封闭
        unsafe { std::env::set_var(NAME, "disable") };
        reload_env_settings();
        assert!(!use_splice(), "原名命中时优先于 alt");
    }

    /// bd 037f：Go 名优先 / 历史名兜底的顺序解析（含空串 =「已设置」语义）。
    #[test]
    fn env_first_set_go_name_wins_legacy_falls_back() {
        static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let _g = LOCK.lock();

        const GO: &str = "XRAY_TEST_037F_GO_NAME";
        const LEGACY: &str = "XRAY_TEST_037F_LEGACY_NAME";
        let saved = [(GO, std::env::var_os(GO)), (LEGACY, std::env::var_os(LEGACY))];
        struct Restore([(&'static str, Option<std::ffi::OsString>); 2]);
        impl Drop for Restore {
            fn drop(&mut self) {
                for (name, val) in self.0.iter() {
                    // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭
                    unsafe {
                        match val {
                            Some(v) => std::env::set_var(name, v),
                            None => std::env::remove_var(name),
                        }
                    }
                }
            }
        }
        let _restore = Restore(saved);
        // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭
        unsafe {
            std::env::remove_var(GO);
            std::env::remove_var(LEGACY);
        }

        let names = [GO, LEGACY];
        // ① 全未设置 → None
        assert_eq!(env_first_set(&names), None);
        // ② 只有历史名 → 兜底生效
        // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭
        unsafe { std::env::set_var(LEGACY, "legacy") };
        assert_eq!(env_first_set(&names).as_deref(), Some("legacy"));
        // ③ Go 名在场 → 优先于历史名
        // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭
        unsafe { std::env::set_var(GO, "go") };
        assert_eq!(env_first_set(&names).as_deref(), Some("go"));
        // ④ 空串 = LookupEnv 命中（Go presence 语义，vmess.padding 依赖）
        // SAFETY: 测试持全局锁串行化 env 访问，set_var 窗口封闭
        unsafe { std::env::set_var(GO, "") };
        assert_eq!(env_first_set(&names).as_deref(), Some(""));
    }
}
