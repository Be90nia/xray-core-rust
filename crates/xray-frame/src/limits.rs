//! fx 域三轴准入上限（#744）。
//!
//! 三轴**各自独立**（禁坍缩成一个 `max_tasks`）：
//! - `max_concurrency`：并发闸 —— 同时持有并发许可的任务体数上限（udf
//!   `with_concurrency`；许可在**准入时**取走，任务体终局才回收）。
//! - `max_pending`：等待闸 —— 已准入但等待并发许可的任务数上限（udf `with_max_pending`；触顶 ⇒
//!   typed `AdmissionError::PendingFull`）。
//! - `max_tracked`：保留闸 —— 生命周期集合保留条目数上限（udf `with_max_tracked`；
//!   **含**已完成未收割者；触顶 ⇒ typed `AdmissionError::TrackedFull`）。
//!
//! 上界语义 = udf `FxScope` 的 builder 口径（上游 `fx.rs` 是行为真值）：
//! 容量拒绝**只在有界准入口**（`try_spawn_tracked`）发生，且 `Closed` 只表示
//! 准入闸已关 —— 容量拒绝**禁**映射成闸关（见 `AdmissionError`）。
//!
//! 本件只提供**机制 + typed 透传**（上界值 = 策略，由 PM 拍板）：缺省全不限
//! （= 既有 `FxScope::new()` 口径 ⇒ 既有无界构造器行为零变化）。

use std::{num::NonZeroUsize, sync::LazyLock};

use crate::logging::LogFacade;
/// 三轴上限（每轴 `None` = 该轴不限）——**单一权威定义在 [`crate::scope`]**
/// （scope 构造面是它的唯一消费方）；本件只做**按域**聚合与进程级读取。
pub use crate::scope::ScopeLimits;

/// 按域的三轴上限（**按域配置上限的落点**：域 = 生产消费面）。
///
/// 域语义（**生产事实口径**，bd 34nb2 接线后）：
/// - `arm`：入站臂任务——serve 壳与臂上长驻任务（mux carrier、监控壳、serve 任务）。 每连接任务已迁
///   conn 域（`PluginContext::spawn_conn`）⇒ 臂上长驻任务占许可不再 饿死连接；`arm.max_concurrency`
///   过小仍会饿死臂本身的后台任务（如 mux carrier）。
/// - `conn`：每连接任务（`PluginContext::spawn_conn` → `ConnScope::child_of(arm)`）：
///   vless/vmess/trojan/ss/dokodemo 及 socks/http 入站连接的 per-connection 任务、 UDP per-session
///   任务。`conn.max_concurrency=1` 不占监视任务许可（级联取消事件驱动）。
/// - `component`：组件自有账本——transport listener（accept 泵 + 每连接握手/
///   会话任务）、dispatcher、Observatory/Burst、socks/http/tuic/metrics 自持 handler、 vmess
///   清理循环等长驻后台任务。
///
/// **覆盖面**：经 `compat::spawn` / `compat::spawn_reaping` / `compat::spawn_reaping_graceful`
/// 的口均走 udf 有界准入口（typed `AdmissionError`），作用范围取决于所持 scope：
/// 三域句柄（`ArmScope`/`ConnScope`/`ComponentScope`）按本表限额；自持裸
/// `FxScope::new()` 的余留站点仍不受三域约束（逐站点清单见 bd 34nb2 交付报告）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainLimits {
    /// arm 域上限。
    pub arm: ScopeLimits,
    /// conn 域上限。
    pub conn: ScopeLimits,
    /// component 域上限。
    pub component: ScopeLimits,
}

impl DomainLimits {
    /// 三域全不限（缺省口径 = 既有行为）。
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            arm: ScopeLimits::unbounded(),
            conn: ScopeLimits::unbounded(),
            component: ScopeLimits::unbounded(),
        }
    }

    /// 解析 `XRAY_FRAME_SCOPE_LIMITS` 的**纯函数**（`域.轴=值` 逗号分隔；
    /// S2：无 env 读取面 ⇒ 全量单测；不落日志、不 panic——供可测面与调用方
    /// 自决）。
    ///
    /// **fail-closed 规则**（任一项违反 ⇒ `Err`，启动入口走 Err 通道拒起）：
    /// - 项格式 `域.轴=正整数`；域 = `arm`/`conn`/`component`，轴 =
    ///   `max_concurrency`/`max_pending`/`max_tracked`；
    /// - **重复键拒绝**（`arm.max_concurrency=4,arm.max_concurrency=8` ⇒ Err
    ///   ——静默后者覆盖会让「部分生效」难察觉，S2）；
    /// - **`max_pending` 无同域 `max_concurrency` 拒绝**（udf 语义：无并发闸 则等待轴恒不触发 ⇒
    ///   接受它 = 「以为限了、实际空转」的假配置，S2）；
    /// - 空项（`a=1,,b=2` / 尾逗号）与键值空白容忍（token 级 trim）；
    /// - 溢出 / `0` / 负数 / 小数 / 未知域轴 / 缺 `=` ⇒ Err。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut limits = Self::unbounded();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((key, value)) = item.split_once('=') else {
                return Err(format!("项格式非法（期望 域.轴=值）: {item:?}"));
            };
            let parsed = value
                .trim()
                .parse::<NonZeroUsize>()
                .map_err(|_| format!("值非法（期望正整数）: {item:?}"))?;
            let (domain, axis) = key.trim().split_once('.').unwrap_or((key.trim(), ""));
            let slot = match (domain, axis) {
                ("arm", "max_concurrency") => &mut limits.arm.concurrency,
                ("arm", "max_pending") => &mut limits.arm.pending,
                ("arm", "max_tracked") => &mut limits.arm.tracked,
                ("conn", "max_concurrency") => &mut limits.conn.concurrency,
                ("conn", "max_pending") => &mut limits.conn.pending,
                ("conn", "max_tracked") => &mut limits.conn.tracked,
                ("component", "max_concurrency") => &mut limits.component.concurrency,
                ("component", "max_pending") => &mut limits.component.pending,
                ("component", "max_tracked") => &mut limits.component.tracked,
                _ => return Err(format!("域/轴未知: {item:?}")),
            };
            if slot.is_some() {
                return Err(format!(
                    "重复键: {item:?}（同域轴只能设一次；静默后者覆盖会让「部分生效」难察觉）"
                ));
            }
            *slot = Some(parsed);
        }
        for (name, d) in
            [("arm", &limits.arm), ("conn", &limits.conn), ("component", &limits.component)]
        {
            if d.pending.is_some() && d.concurrency.is_none() {
                return Err(format!(
                    "{name}.max_pending 需要同域 max_concurrency（udf 语义：无并发闸则等待轴恒不触发）"
                ));
            }
        }
        Ok(limits)
    }

    /// 解析环境变量 `XRAY_FRAME_SCOPE_LIMITS`（同 [`Self::parse`] 规则；未设
    /// = 全不限）。启动入口（`xray run` / `xray run -test`）先行调用校验，
    /// 非法 ⇒ 干净错误行 + 非零退出（无 panic 回溯）。
    ///
    /// **fail-closed**：未设是预期缺失（全不限）；值不是合法 UTF-8 是意外错误
    /// ⇒ `Err`（禁与缺失合并静默退化为不限——容量防护会无声失效）。
    pub fn try_from_env() -> Result<Self, String> {
        Self::try_from_lookup(|name| match std::env::var(name) {
            Ok(raw) => Ok(Some(raw)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(err) => Err(format!("{name} 值不是合法 UTF-8: {err}")),
        })
    }

    /// [`Self::try_from_env`] 的可注入内核（单测覆盖「意外错误 ≠ 预期缺失」
    /// 分支，免 set_var 并发竞态）。
    fn try_from_lookup(
        get: impl FnOnce(&str) -> Result<Option<String>, String>,
    ) -> Result<Self, String> {
        match get("XRAY_FRAME_SCOPE_LIMITS")? {
            None => Ok(Self::unbounded()),
            Some(raw) => Self::parse(&raw),
        }
    }

    /// 进程级一次性读取的**内部不变量守卫**（**私有**，R7/S6：panic 面不进
    /// 公开 API）。
    ///
    /// 启动入口已先行校验（[`Self::try_from_env`] ⇒ CLI Err 通道）；本方法只在
    /// **调用方绕过入口**时才可能 panic ⇒ 它是「不变量被破坏」的内部守卫
    /// （fail-closed 方向正确：宁可不启动，也不静默回落无界）。
    ///
    /// **为何不「忽略该项 + 继续」**：逐项忽略会让「部分生效」更难察觉（操作员
    /// 以为三个轴都限了、实际只有一个），而**静默回落无界**更糟（容量防护失效
    /// 却无感）⇒ 整份配置作废 + 拒起是唯一诚实口径。与仓库既有 env 配置件
    /// （`XRAY_ALLOC_STATS_*` 等）的差异在此显式说明：那些是**观测**开关（坏了
    /// 只丢观测），本件是**容量防护**（坏了 ⇒ 防护失效 ⇒ 拒起）。
    fn from_env() -> Self {
        match Self::try_from_env() {
            Ok(limits) => limits,
            Err(reason) => {
                // ERROR 先落（诊断留痕），随后内部不变量守卫 panic。
                LogFacade::new("scope-limits", Vec::new()).error(format!(
                    "XRAY_FRAME_SCOPE_LIMITS 非法（启动入口应已校验 ⇒ 内部不变量被破坏）：{reason}"
                ));
                panic!(
                    "XRAY_FRAME_SCOPE_LIMITS 非法（启动入口应已校验 ⇒ 内部不变量被破坏）：{reason}；\
                     请修正为 域.轴=正整数[,域.轴=正整数]（域 = arm/conn/component，\
                     轴 = max_concurrency/max_pending/max_tracked）"
                );
            },
        }
    }
}

/// 进程级按域上限（一次性读取；缺省全不限 ⇒ 既有行为零变化）。
///
/// 生产消费面经 [`domain_limits`] 取本域上限（arm / conn / component）；
/// 上界值 = 策略（PM 拍板），本件只提供**机制 + typed 透传**。
///
/// **fail-closed**：env 非法 ⇒ 启动期拒起（入口在 CLI，见模块文档）。
pub fn domain_limits() -> &'static DomainLimits {
    static LIMITS: LazyLock<DomainLimits> = LazyLock::new(DomainLimits::from_env);
    &LIMITS
}

#[cfg(test)]
mod tests {
    use super::DomainLimits;

    #[test]
    fn absent_env_is_unbounded() {
        let limits = DomainLimits::try_from_lookup(|_| Ok(None)).expect("未设 = 全不限");
        assert_eq!(limits, DomainLimits::unbounded());
    }

    /// F2（R5）：值不是合法 UTF-8 属**意外错误**，禁与「未设」合并静默退化为
    /// 不限（容量防护无声失效）。
    #[test]
    fn non_unicode_env_is_fail_closed() {
        let err = DomainLimits::try_from_lookup(|name| {
            Err(format!("{name} 值不是合法 UTF-8: not unicode"))
        })
        .expect_err("意外错误必须拒起");
        assert!(err.contains("XRAY_FRAME_SCOPE_LIMITS"), "错误点名变量: {err}");
        assert!(err.contains("UTF-8"), "错误点名原因: {err}");
    }

    /// 预期缺失与已知值的解析仍走 [`DomainLimits::parse`]（对照面）。
    #[test]
    fn present_value_is_parsed() {
        let limits = DomainLimits::try_from_lookup(|_| Ok(Some("arm.max_tracked=7".into())))
            .expect("合法值");
        assert_eq!(limits.arm.tracked.map(|n| n.get()), Some(7));
    }
}
