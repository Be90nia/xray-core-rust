//! 进程级 Windows 计时器分辨率守卫（bd gpw69 立，bd 7negh 扩展消费面）。
//!
//! Windows 11 会对后台/受限进程静默忽略 `timeBeginPeriod(1)`（API 返回成功，但
//! `Sleep(1)`/tokio 定时器仍按 ~15.6ms 合并）。tokio 官方无生产级解法
//! （tokio-rs/tokio#5021/#8921），Go 1.23 起自带高分辨率定时器（~0.5ms）——同为
//! 50ms tick 节拍，Go 精确、tokio 抖动，是 XMC −7.5% 吞吐差的一阶根因。
//!
//! # 作用域与功耗取舍（PM 拍板）
//!
//! 生产进程**不做**全局永久抬分辨率（功耗取舍不可接受）。改为按活跃定时敏感
//! 会话作用域化：
//!
//! - xray-transport-quic 的 `BrutalSender` （bd gpw69，quinn `Timer::Pacing` 1.6ms 补充周期）
//! - xmc `finalmask::xmc::tick_stream::run_tick_writer`（bd 7negh，50ms tick 节拍 =
//!   稳态吞吐的一阶乘数）
//!
//! - 进程级 refcount，首个会话构造时进入：经 `GetProcessInformation` 保存当前
//!   `PROCESS_POWER_THROTTLING_STATE`，再以 `ControlMask=IGNORE_TIMER_RESOLUTION, StateMask=0`
//!   清除节流位，随后 `timeBeginPeriod(1)`；
//! - 最后一个会话 drop 时退出：按保存的原状态恢复 `ProcessPowerThrottling`
//!   （`ControlMask`/`StateMask` 一并复原，避免把「未显式控制」误改成显式控制）， 随后
//!   `timeEndPeriod(1)`；
//! - 与其它更高分辨率请求不冲突：Windows 对 period 请求按值独立记账， `timeEndPeriod(1)`
//!   只撤销本守卫的请求；
//! - RAII：panic unwind 也走 Drop；refcount 只在 0↔1 边界触发平台动作，重复 acquire/release 由
//!   [`SessionCount`] 饱和/幂等保护；
//! - 非 Windows 平台无平台动作（no-op）。
//!
//! 取证：`xray-transport-hysteria/tests/brutal_pacing_e2e.rs`（hysteria 侧仍保留
//! 测试级 `TimerGuard`）；`reports/2026-12-27-xmc-7negh-diag/REPORT.md`（xmc 侧）。
//!
//! udf-promotion-candidate：Windows 进程级定时器机制，零 Xray 语义——udf 接入波
//! 统一上浮 skeleton_infra，届时两侧消费点换依赖（现在不动 udf）。

use std::sync::LazyLock;

use parking_lot::Mutex;

/// 进程级活跃定时敏感会话计数（平台无关，便于单测）。
#[derive(Debug, Default)]
struct SessionCount {
    refs: usize,
}

impl SessionCount {
    /// 计数 +1；仅 0→1 返回 `true`（进入平台作用域）。
    fn enter(&mut self) -> bool {
        self.refs = self.refs.saturating_add(1);
        self.refs == 1
    }

    /// 计数 -1；仅 1→0 返回 `true`（退出平台作用域）。计数为 0 时幂等 no-op。
    fn exit(&mut self) -> bool {
        if self.refs == 0 {
            return false;
        }
        self.refs -= 1;
        self.refs == 0
    }
}

struct GuardState {
    sessions: SessionCount,
    /// 进入平台作用域前查询到的原 power throttling 状态；仅成功查询后置 `Some`。
    #[cfg(windows)]
    saved_throttle: Option<windows_sys::Win32::System::Threading::PROCESS_POWER_THROTTLING_STATE>,
}

static STATE: LazyLock<Mutex<GuardState>> = LazyLock::new(|| {
    Mutex::new(GuardState {
        sessions: SessionCount::default(),
        #[cfg(windows)]
        saved_throttle: None,
    })
});

/// 活跃定时敏感会话的 RAII 句柄：构造时进程级进入，Drop 时退出。
#[derive(Debug)]
pub struct TimerResolutionGuard {
    _private: (),
}

impl TimerResolutionGuard {
    /// 进入（refcount）+1；首个活跃会话时抬升进程计时器分辨率。
    pub fn acquire() -> Self {
        let mut state = STATE.lock();
        if state.sessions.enter() {
            platform_engage(&mut state);
        }
        Self { _private: () }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        let mut state = STATE.lock();
        if state.sessions.exit() {
            platform_restore(&mut state);
        }
    }
}

#[cfg(windows)]
fn platform_engage(state: &mut GuardState) {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessInformation, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
        ProcessPowerThrottling, SetProcessInformation,
    };

    let mut current = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    // SAFETY: GetCurrentProcess 返回伪句柄（无需关闭）；current 为合法可写的
    // PROCESS_POWER_THROTTLING_STATE，大小与 API 期望一致。
    let queried = unsafe {
        GetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            (&raw mut current).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    if queried != 0 {
        // 保存整份原状态（含「未显式控制」= ControlMask 0），退出时原样恢复。
        state.saved_throttle = Some(current);
        let desired = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: 0,
        };
        // SAFETY: GetCurrentProcess 返回伪句柄；desired 为合法只读结构，
        // 大小与 API 期望一致（清除 IGNORE_TIMER_RESOLUTION 位）。
        let cleared = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                (&raw const desired).cast(),
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        if cleared == 0 {
            // 清除失败：丢弃保存值，避免退出时按原状态误写。
            state.saved_throttle = None;
            crate::LOG.warn(
                "timer-resolution: SetProcessInformation(ProcessPowerThrottling) clear IGNORE_TIMER_RESOLUTION failed; timeBeginPeriod(1) may stay throttled on Windows 11",
            );
        }
    } else {
        crate::LOG.warn(
            "timer-resolution: GetProcessInformation(ProcessPowerThrottling) failed; skipping power-throttling change",
        );
    }
    // SAFETY: 无指针参数；进程级计时器分辨率请求，与 platform_restore 的
    // timeEndPeriod(1) 成对。
    let res = unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) };
    if res != 0 {
        crate::LOG.warn(format!("timer-resolution: timeBeginPeriod(1) failed: {res}"));
    }
}

#[cfg(windows)]
fn platform_restore(state: &mut GuardState) {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_STATE, ProcessPowerThrottling, SetProcessInformation,
    };

    if let Some(mut saved) = state.saved_throttle.take() {
        saved.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
        // SAFETY: GetCurrentProcess 返回伪句柄；saved 是进入时 GetProcessInformation
        // 返回的合法结构（版本已重置为当前版本）。
        let ok = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                (&raw const saved).cast(),
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        if ok == 0 {
            crate::LOG.warn(
                "timer-resolution: SetProcessInformation(ProcessPowerThrottling) restore failed",
            );
        }
    }
    // SAFETY: 与 platform_engage 的 timeBeginPeriod(1) 成对；只撤销本守卫的请求。
    let res = unsafe { windows_sys::Win32::Media::timeEndPeriod(1) };
    if res != 0 {
        crate::LOG.warn(format!("timer-resolution: timeEndPeriod(1) failed: {res}"));
    }
}

#[cfg(not(windows))]
fn platform_engage(_state: &mut GuardState) {}

#[cfg(not(windows))]
fn platform_restore(_state: &mut GuardState) {}

// 行为测试边界：SessionCount refcount 语义与 RAII 平衡是平台无关可单测面；
// Windows 真实 API 路径（Get/SetProcessInformation、timeBeginPeriod/EndPeriod）
// 无法在单测内模拟断言，由 gpw69 的 brutal_pacing_e2e（hysteria 侧）与 7negh
// 放行后的 xmc ABBA 实测覆盖。
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_count_only_triggers_on_zero_boundaries() {
        let mut count = SessionCount::default();
        // 0 时 exit 幂等，不触发恢复。
        assert!(!count.exit());
        assert_eq!(count.refs, 0);
        // 0→1 触发进入。
        assert!(count.enter());
        // 1→2 不再触发。
        assert!(!count.enter());
        assert_eq!(count.refs, 2);
        // 2→1 不退出。
        assert!(!count.exit());
        assert_eq!(count.refs, 1);
        // 1→0 触发恢复。
        assert!(count.exit());
        assert_eq!(count.refs, 0);
        // 再次 exit 幂等。
        assert!(!count.exit());
        assert_eq!(count.refs, 0);
    }

    #[test]
    fn guard_acquire_drop_is_balanced() {
        // 实际 Win32 路径由首个 guard 触发；仅断言嵌套/乱序 drop 不 panic、
        // 不把共享 refcount 下溢。
        let first = TimerResolutionGuard::acquire();
        let second = TimerResolutionGuard::acquire();
        drop(first);
        drop(second);
    }
}
