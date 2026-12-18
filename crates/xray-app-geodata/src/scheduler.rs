//! Cron 调度器。
//!
//! 对应 Go `app/geodata/geodata.go` 的 `cron.Cron` + `tasker.AddFunc`。
//! 手写最小 5-field cron parser（分 时 日 月 周），支持 `*` / `数字` / `*/n` / `,` 列表。
//! 执行面 = udf `std_ext::scheduler::Scheduler`（bd bf92）：`after` 延迟排程 +
//! 单驱动线程（condvar park 零自旋）+ 回调 panic 隔离（`panic_count`）+ `close`
//! 优雅关闸；cron 解析与「下一次触发」计算留仓（`parse_cron` /
//! `compute_next_fire_at`）。每条 cron 是一条 after 重臂链：点火 → 重算下一槽
//! → 再 after；cancel 置闸 + 取消当前挂账；活跃链归零自动 close（驱动线程
//! 退出，对齐旧「cancel 即线程退出」），close 后再 schedule 自动重建。
//!
//! 日/周两字段的合取语义与 Go robfig `dayMatches` 对齐（GH #392）：任一侧含
//! `*`(`?`) 且 step<=1 ⇒ 两者 AND；两侧都受限 ⇒ OR（`0 0 1 * 0` 每月 1 号 **或**
//! 每周日）。
//!
//! ponytail: 不引入 `tokio-cron-scheduler` / `cron` crate。
//! ponytail: cron 最小粒度 1 分钟（对齐 Go robfig/cron 5-field 默认）。

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::ThreadId,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use parking_lot::{Condvar, Mutex};
use skeleton::clock::{Clock, SystemClock};
use std_ext::scheduler::{Closed, Scheduler as UdfScheduler, TaskHandle, WorkerHandle};

use crate::{
    error::GeodataError,
    instance::{ScheduleHandle, Scheduler},
};

/// Cron 调度器实例。
///
/// 执行面为共享的 udf [`UdfScheduler`]：首次 `schedule` 惰性起驱动线程
/// （无 cron = 零线程）；cancel 使活跃链归零时 `close` 执行面（驱动线程
/// 退出，对齐旧「cancel 即线程退出」）；close 后再 `schedule` 重建执行面。
pub struct CronScheduler {
    /// udf 执行面：`after` 排程 + 驱动线程 + panic 隔离（`close`/`panic_count`）。
    inner: Mutex<Arc<UdfScheduler>>,
    /// 驱动线程句柄（惰性；由活跃归零的 cancel 负责 join，GH #390）。
    worker: Arc<Mutex<Option<WorkerHandle>>>,
    /// 活跃 cron 链计数：归零 → close 执行面。
    active: Arc<AtomicUsize>,
    /// 713x6：cron 挂钟时间源（计算下一触发槽）；生产 `SystemClock`。
    clock: Arc<dyn Clock>,
}

impl CronScheduler {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Arc::new(UdfScheduler::new(Arc::new(SystemClock)))),
            worker: Arc::new(Mutex::new(None)),
            active: Arc::new(AtomicUsize::new(0)),
            clock: Arc::new(SystemClock),
        }
    }

    /// 713x6：注入时钟（`new` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Arc::new(UdfScheduler::new(Arc::clone(&clock)))),
            worker: Arc::new(Mutex::new(None)),
            active: Arc::new(AtomicUsize::new(0)),
            clock,
        }
    }

    /// 解析 cron 表达式并返回距当前时间下一次触发的 Duration。
    ///
    /// 只认严格晚于当前时间的整分界（恰在分界瞬间返回下一分界）——对齐 Go
    /// robfig/cron Next 语义。失败原因：字段数 !=5 / 字段超范围 / token 无效。
    pub fn next_fire_in(&self, expr: &str) -> Result<Duration, GeodataError> {
        let sched = parse_cron(expr)?;
        // 713x6：挂钟取自注入时钟。
        compute_next_fire_at(&sched, self.clock.now_system())
    }

    /// 校验 cron 表达式（只解析，不计算触发时间）。
    ///
    /// 对应 Go `cron.ParseStandard`（infra/conf/geodata.go:52 Build 期校验）。
    pub fn validate(expr: &str) -> Result<(), GeodataError> {
        parse_cron(expr).map(|_| ())
    }

    /// 解析失败返回 `GeodataError::InvalidCron`；与「活跃归零 close」并发时
    /// 执行面已关闸则返回 `ScheduleFailed`（fail-visible，不留死链句柄）。
    pub fn schedule(
        &self,
        expr: &str,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<ScheduleHandle, GeodataError> {
        let table = parse_cron(expr)?;
        let inner = self.ensure_worker();
        self.active.fetch_add(1, Ordering::SeqCst);
        let task = Arc::new(CronTask {
            inner,
            table,
            cb: Arc::new(callback),
            state: Mutex::new(TaskExecState { cancelled: false, running: false, cb_thread: None }),
            state_cv: Condvar::new(),
            current: Mutex::new(None),
            ended: AtomicBool::new(false),
            active: Arc::clone(&self.active),
            clock: Arc::clone(&self.clock),
            worker: Arc::clone(&self.worker),
        });
        match task.arm() {
            Ok(()) => Ok(ScheduleHandle::new(move || task.cancel())),
            Err(_) => Err(GeodataError::ScheduleFailed(
                "udf scheduler closed by concurrent cancel".into(),
            )),
        }
    }

    /// test-only：注册 callback + 不起真实触发（避免 wall-clock 依赖）。
    /// 返回的 handle 可 `fire_for_test` 主动驱动 callback。
    ///
    /// 任务挂到 udf 执行面 `after` 60s 挂账（驱动线程未起则仅入堆不点火
    /// ——与旧「sleep 60s 线程」同形，测试从不依赖它）。
    pub fn schedule_for_test(
        &self,
        expr: &str,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<TestScheduleHandle, GeodataError> {
        parse_cron(expr)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let cb: Arc<dyn Fn() + Send + Sync> = Arc::new(callback);
        let cb_task = Arc::clone(&cb);
        let task = self.inner.lock().after(Duration::from_secs(60), move || cb_task()).ok();
        Ok(TestScheduleHandle { cancelled, callback: cb, _task: task })
    }

    /// 取执行面：驱动线程未起则起；已被 close（活跃归零后重启）则重建。
    /// 锁序恒为 inner → worker（`end` 只锁 inner，无反向获取）。
    fn ensure_worker(&self) -> Arc<UdfScheduler> {
        let mut inner = self.inner.lock();
        let mut worker = self.worker.lock();
        if inner.is_closed() || worker.is_none() {
            if inner.is_closed() {
                // GH #416: rebuild with the injected clock, never SystemClock.
                *inner = Arc::new(UdfScheduler::new(Arc::clone(&self.clock)));
            }
            // GH #390：旧 worker 已关闸；替换前 join，避免遗留 detached 线程。
            if let Some(old) = worker.take() {
                old.join();
            }
            *worker = Some(inner.spawn_worker());
        }
        Arc::clone(&inner)
    }
}

impl Default for CronScheduler {
    fn default() -> Self {
        Self::new()
    }
}

/// Scheduler trait 适配 —— delegate 到 inherent `schedule` 方法。
impl Scheduler for CronScheduler {
    fn schedule(
        &self,
        expr: &str,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<ScheduleHandle, GeodataError> {
        Self::schedule(self, expr, callback)
    }
}

/// 回调执行闸状态（GH #390）：cancel 与回调进入在同一把锁下线性化。
struct TaskExecState {
    cancelled: bool,
    running: bool,
    cb_thread: Option<ThreadId>,
}

/// 一条 cron 的 after 重臂链状态（cancel 线性化点 = `state.cancelled`）。
struct CronTask {
    inner: Arc<UdfScheduler>,
    table: CronSchedule,
    cb: Arc<dyn Fn() + Send + Sync>,
    state: Mutex<TaskExecState>,
    state_cv: Condvar,
    /// 当前挂账的 udf 句柄（cancel 时同步取消，免等到期幽灵点火）。
    current: Mutex<Option<TaskHandle>>,
    /// 链终态幂等闸：cancel / 关闸竞态下 `end` 只生效一次。
    ended: AtomicBool,
    /// 共享活跃计数（归零 → close 执行面）。
    active: Arc<AtomicUsize>,
    /// 713x6：重臂计算下一触发槽的挂钟源（与所属 CronScheduler 同钟）。
    clock: Arc<dyn Clock>,
    /// 共享驱动线程句柄（活跃归零时由 cancel 侧 join）。
    worker: Arc<Mutex<Option<WorkerHandle>>>,
}

impl CronTask {
    /// 重臂：算下一槽 → udf `after` 挂起；点火后自续。执行面已关闸 → Err。
    fn arm(self: &Arc<Self>) -> Result<(), Closed> {
        if self.state.lock().cancelled {
            return Ok(());
        }
        // 713x6：下一触发槽计算取自注入时钟。
        let Ok(delay) = compute_next_fire_at(&self.table, self.clock.now_system()) else {
            // parse 已验证过，实际不可达；防御性终止链（对齐旧线程 `return`）。
            let _ = self.end();
            return Ok(());
        };
        let next = Arc::clone(self);
        match self.inner.after(delay, move || {
            // 回调准入闸：cancel 置位后不接受新回调；正在跑的回调由 cancel 等待。
            {
                let mut st = next.state.lock();
                if st.cancelled {
                    return;
                }
                st.running = true;
                st.cb_thread = Some(std::thread::current().id());
            }
            (next.cb)();
            {
                let mut st = next.state.lock();
                st.running = false;
                st.cb_thread = None;
                next.state_cv.notify_all();
            }
            // 重臂失败只会是执行面已关闸（活跃归零后重启重建，见 ensure_worker），
            // 幽灵链直接终止（end 幂等，不重复计数）。
            let _ = next.arm();
        }) {
            Ok(handle) => {
                *self.current.lock() = Some(handle);
                Ok(())
            },
            Err(err) => {
                let _ = self.end();
                Err(err)
            },
        }
    }

    /// cancel-and-join（GH #390）：封回调准入 → 等在途回调（自回调线程重入
    /// 时不等待、不 join，避免自等死锁）→ 活跃归零时 close + join 驱动线程。
    fn cancel(&self) {
        let current_thread = std::thread::current().id();
        let reentrant = {
            let mut st = self.state.lock();
            st.cancelled = true;
            st.running && st.cb_thread == Some(current_thread)
        };
        if let Some(handle) = self.current.lock().take() {
            handle.cancel();
        }
        if !reentrant {
            let mut st = self.state.lock();
            while st.running {
                self.state_cv.wait(&mut st);
            }
        }
        let closed = self.end();
        if closed && !reentrant {
            if let Some(worker) = self.worker.lock().take() {
                worker.join();
            }
        }
    }

    /// 链终止（cancel / 不可重臂 / 关闸）：活跃归零时 close 执行面，返回是否
    /// 由本次调用触发关闸（驱动线程由 cancel 侧 join）。
    fn end(&self) -> bool {
        if self.ended.swap(true, Ordering::AcqRel) {
            return false;
        }
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.inner.close();
            true
        } else {
            false
        }
    }
}

/// Test-only handle：可主动驱动 callback，不依赖 wall-clock。
pub struct TestScheduleHandle {
    cancelled: Arc<AtomicBool>,
    callback: Arc<dyn Fn() + Send + Sync>,
    /// udf 执行面挂账句柄：Drop/cancel 同步取消挂账（RAII 兜底）。
    _task: Option<TaskHandle>,
}

impl TestScheduleHandle {
    /// 主动触发一次 callback（忽略 cron 表达式和实际时间）。
    /// cancel 之后调用是 no-op。
    pub fn fire_for_test(&self) {
        if !self.cancelled.load(Ordering::Acquire) {
            (self.callback)();
        }
    }

    /// 取消：等价于 `ScheduleHandle::cancel()`。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

/// 纯函数核：从给定 `now` 找下一个触发的整分界，返回距 `now` 的 Duration。
///
/// 搜索起点 = **严格晚于 `now` 的下一整分界**（`secs - secs % 60 + 60`，不读
/// 真实挂钟，纯函数可测）——对齐 Go robfig/cron v3.0.1 `Next`：先
/// `t.Add(1s - nanos)` 跳到严格未来的整秒，standard 5-field 秒字段恒 0，故
/// 恰在分界瞬间也拿下一分界（`* * * * *` @12:00:00 返 60s，非 0）。这也根除
/// 了旧实现「当前分界命中 → delay=0 → 同分界内连环补发自旋」（bd bf92 换 udf
/// 执行面时修复：udf `after` 链继承旧计算会把自旋变成 condvar 连醒）。
fn compute_next_fire_at(sched: &CronSchedule, now: SystemTime) -> Result<Duration, GeodataError> {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    // GH #394：@every = 固定间隔（Go ConstantDelaySchedule.Next：now + delay - nanosecond）。
    if let Some(delay) = sched.every {
        let subsec = Duration::from_nanos(u64::from(dur.subsec_nanos()));
        return Ok(delay - subsec);
    }
    let secs = dur.as_secs();
    let start = secs - secs % 60 + 60;
    let days = (start / 86_400) as i64;
    let mut minute = ((start / 60) % 60) as u32;
    let mut hour = ((start / 3600) % 24) as u32;
    let (mut year, mut month, mut day) = civil_from_days(days);
    let year_limit = year + 5;

    // GH #411：robfig SpecSchedule.Next 的五年来界 + 按字段推进（而非逐分钟扫描）。
    'search: loop {
        if year > year_limit {
            return Err(GeodataError::InvalidCron("no fire within 5 years".into()));
        }
        // 月
        while !sched.month.contains(month) {
            month += 1;
            day = 1;
            hour = 0;
            minute = 0;
            if month > 12 {
                month = 1;
                year += 1;
                if year > year_limit {
                    return Err(GeodataError::InvalidCron("no fire within 5 years".into()));
                }
            }
        }
        // 日
        while !sched.day_matches(year, month, day) {
            day += 1;
            hour = 0;
            minute = 0;
            if day > days_in_month(year, month) {
                day = 1;
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
                // 月/年翻转后回到搜索顶：重查年上限与月份（防 Feb 30 无限循环）。
                continue 'search;
            }
        }
        // 时
        while !sched.hour.contains(hour) {
            hour += 1;
            minute = 0;
            if hour > 23 {
                hour = 0;
                day += 1;
                if day > days_in_month(year, month) {
                    day = 1;
                    month += 1;
                    if month > 12 {
                        month = 1;
                        year += 1;
                    }
                }
                continue 'search;
            }
        }
        // 分
        while !sched.minute.contains(minute) {
            minute += 1;
            if minute > 59 {
                minute = 0;
                hour += 1;
                if hour > 23 {
                    hour = 0;
                    day += 1;
                    if day > days_in_month(year, month) {
                        day = 1;
                        month += 1;
                        if month > 12 {
                            month = 1;
                            year += 1;
                        }
                    }
                }
                continue 'search;
            }
        }
        let days = days_from_civil(year, month, day);
        let candidate = days
            .checked_mul(86_400)
            .and_then(|s| s.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60))
            .and_then(|s| u64::try_from(s).ok())
            .ok_or_else(|| GeodataError::InvalidCron("next fire out of range".into()))?;
        let t = UNIX_EPOCH + Duration::from_secs(candidate);
        return t
            .duration_since(now)
            .map_err(|_| GeodataError::InvalidCron("search start precedes now".into()));
    }
}

/// 公历 `(year, month, day)` → days since 1970-01-01（`civil_from_days` 的逆）。
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 31,
    }
}

/// days since 1970-01-01 → 公历 `(year, month, day)`。
///
/// Howard Hinnant `civil_from_days`（public domain 算法）。Go robfig/cron
/// 按真日历匹配（geodata.go:43-47），day/month 字段必须用真日历而非
/// 30 天月近似（bd issue Xray-core-rust-hxrn）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (y + i64::from(m <= 2), m, d)
}

/// 解析后的 cron 调度表（5 field: 分 时 日 月 周；或 `@every` 固定间隔）。
struct CronSchedule {
    minute: Field,
    hour: Field,
    day: Field,
    month: Field,
    weekday: Field,
    /// 日字段含 Go `starBit`（见 [`is_star_field`]）——决定日/周 AND 还是 OR。
    day_star: bool,
    /// 周字段含 Go `starBit`。
    weekday_star: bool,
    /// `@every <duration>`：固定间隔（None = 日历调度）。
    every: Option<Duration>,
}

impl CronSchedule {
    fn day_matches(&self, year: i64, month: u32, day: u32) -> bool {
        let weekday = (days_from_civil(year, month, day) + 4).rem_euclid(7) as u32;
        // GH #392：日/周与 Go robfig `dayMatches` 对齐——任一侧含 star ⇒ AND，
        // 两侧都受限 ⇒ OR（`0 0 1 * 0` = 每月 1 号 **或** 每周日）。
        if self.day_star || self.weekday_star {
            self.day.contains(day) && self.weekday.contains(weekday)
        } else {
            self.day.contains(day) || self.weekday.contains(weekday)
        }
    }

    #[cfg(test)]
    fn matches(&self, t: SystemTime) -> bool {
        let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = dur.as_secs();
        let minute = ((secs / 60) % 60) as u32;
        let hour = ((secs / 3600) % 24) as u32;
        let days = (secs / 86400) as i64;
        let (year, month, day) = civil_from_days(days);
        self.minute.contains(minute)
            && self.hour.contains(hour)
            && self.month.contains(month)
            && self.day_matches(year, month, day)
    }
}

/// 字段值集合：`lo..=hi` 的原始值映射到 0-based 位图。
///
/// `lo` 由 [`Field::new`] 持有——day/month 下界为 1，set/contains 必须用
/// 同一偏移，否则错位 1（bd issue Xray-core-rust-hxrn 连带发现）。
struct Field {
    lo: u32,
    values: Vec<bool>,
}

impl Field {
    fn new(lo: u32, hi: u32) -> Self {
        Self { lo, values: vec![false; (hi - lo + 1) as usize] }
    }

    fn index(&self, v: u32) -> Option<usize> {
        let i = v.checked_sub(self.lo)? as usize;
        (i < self.values.len()).then_some(i)
    }

    fn contains(&self, v: u32) -> bool {
        self.index(v).is_some_and(|i| self.values[i])
    }

    fn set(&mut self, v: u32) {
        if let Some(i) = self.index(v) {
            self.values[i] = true;
        }
    }
}

fn parse_cron(expr: &str) -> Result<CronSchedule, GeodataError> {
    let expr = expr.trim();
    if expr.is_empty() {
        return Err(GeodataError::InvalidCron("empty expression".into()));
    }
    // GH #394：robfig ParseStandard 描述符与 @every。
    if expr.starts_with('@') {
        let canonical = match expr {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            _ => {
                if let Some(dur_s) = expr.strip_prefix("@every ") {
                    let total_ns = parse_go_duration(dur_s.trim())?;
                    // Go geodata.go::New：`interval.Delay < time.Minute` 拒启。
                    if total_ns < 60_000_000_000 {
                        return Err(GeodataError::InvalidCron(
                            "geodata cron interval must be at least 1 minute".into(),
                        ));
                    }
                    let secs = u64::try_from(total_ns / 1_000_000_000)
                        .map_err(|_| GeodataError::InvalidCron("duration overflow".into()))?;
                    return Ok(CronSchedule {
                        minute: Field::new(0, 59),
                        hour: Field::new(0, 23),
                        day: Field::new(1, 31),
                        month: Field::new(1, 12),
                        weekday: Field::new(0, 6),
                        day_star: true,
                        weekday_star: true,
                        every: Some(Duration::from_secs(secs)),
                    });
                }
                return Err(GeodataError::InvalidCron(format!("unrecognized descriptor: {expr}")));
            },
        };
        return parse_cron(canonical);
    }
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(GeodataError::InvalidCron(format!("expected 5 fields, got {}", parts.len())));
    }

    let minute = parse_field(parts[0], 0, 59, &[])?;
    let hour = parse_field(parts[1], 0, 23, &[])?;
    let day = parse_field(parts[2], 1, 31, &[])?;
    let month = parse_field(parts[3], 1, 12, &MONTH_NAMES)?;
    let weekday = parse_field(parts[4], 0, 6, &DOW_NAMES)?;
    let day_star = is_star_field(parts[2]);
    let weekday_star = is_star_field(parts[4]);

    Ok(CronSchedule { minute, hour, day, month, weekday, day_star, weekday_star, every: None })
}

const MONTH_NAMES: [(&str, u32); 12] = [
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

const DOW_NAMES: [(&str, u32); 7] =
    [("sun", 0), ("mon", 1), ("tue", 2), ("wed", 3), ("thu", 4), ("fri", 5), ("sat", 6)];

/// Go `time.ParseDuration` 兼容解析，返回总纳秒数（必须 >= 0）。
fn parse_go_duration(input: &str) -> Result<i128, GeodataError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(GeodataError::InvalidCron("empty duration".into()));
    }
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    if rest.is_empty() {
        return Err(GeodataError::InvalidCron(format!("invalid duration {input:?}")));
    }
    if rest == "0" {
        return Ok(0);
    }
    let mut bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut total_ns: i128 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return Err(GeodataError::InvalidCron(format!("invalid duration {input:?}")));
        }
        let num_str = &rest[num_start..i];
        if num_str == "." || num_str.matches('.').count() > 1 {
            return Err(GeodataError::InvalidCron(format!("invalid duration {input:?}")));
        }
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &rest[unit_start..i];
        let unit_ns: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(GeodataError::InvalidCron(format!("invalid duration unit {unit:?}"))),
        };
        let (int_part, frac_part) = num_str.split_once('.').unwrap_or((num_str, ""));
        let int_val: i128 = int_part
            .parse()
            .map_err(|_| GeodataError::InvalidCron(format!("invalid duration {input:?}")))?;
        let mut frac_val: i128 = 0;
        let mut scale: i128 = 1;
        for b in frac_part.bytes() {
            frac_val = frac_val * 10 + i128::from(b - b'0');
            scale *= 10;
        }
        total_ns = total_ns
            .checked_add(int_val * unit_ns + frac_val * unit_ns / scale)
            .ok_or_else(|| GeodataError::InvalidCron("duration overflow".into()))?;
        rest = &rest[i..];
        bytes = rest.as_bytes();
        i = 0;
    }
    if neg {
        total_ns = -total_ns;
    }
    if total_ns < 0 {
        return Err(GeodataError::InvalidCron(format!("negative duration {input:?}")));
    }
    Ok(total_ns)
}

/// 该字段是否含 Go robfig 的 `starBit`（parser.go `getRange`）：顶层项首字符
/// `*`/`?` 且 step<=1。`*/n`(n>1) 会清掉 starBit，`1-5` 本就没有——所以
/// `0 0 */2 * 0` 走 OR，而 `0 0 */1 * 0` 走 AND（GH #392）。
fn is_star_field(field: &str) -> bool {
    field.split(',').any(|part| match part.split_once('/') {
        Some((base, step)) => matches!(base, "*" | "?") && step.parse::<u32>() == Ok(1),
        None => matches!(part, "*" | "?"),
    })
}

fn parse_field(s: &str, lo: u32, hi: u32, names: &[(&str, u32)]) -> Result<Field, GeodataError> {
    let mut field = Field::new(lo, hi);
    let parse_value = |expr: &str| -> Result<u32, GeodataError> {
        if let Some(&(_, v)) = names.iter().find(|(n, _)| n.eq_ignore_ascii_case(expr)) {
            return Ok(v);
        }
        expr.parse().map_err(|_| GeodataError::InvalidCron(format!("bad value: {expr}")))
    };
    for part in s.split(',') {
        let (range_expr, step_s) = match part.split_once('/') {
            Some((r, st)) => (r, Some(st)),
            None => (part, None),
        };
        if range_expr.matches('/').count() > 0 {
            return Err(GeodataError::InvalidCron(format!("too many slashes: {part}")));
        }
        if range_expr.matches('-').count() > 1 {
            return Err(GeodataError::InvalidCron(format!("too many hyphens: {part}")));
        }
        let is_star = matches!(range_expr, "*" | "?");
        let single_digit = !range_expr.contains('-');
        let (start, mut end) = if is_star {
            (lo, hi)
        } else if let Some((a_s, b_s)) = range_expr.split_once('-') {
            (parse_value(a_s)?, parse_value(b_s)?)
        } else {
            let v = parse_value(range_expr)?;
            (v, v)
        };
        let step = match step_s {
            None => 1,
            Some(st) => {
                let step: u32 =
                    st.parse().map_err(|_| GeodataError::InvalidCron(format!("bad step: {st}")))?;
                if step == 0 {
                    return Err(GeodataError::InvalidCron("step must be > 0".into()));
                }
                // Go getRange：单值 `N/step` 等价 `N-max/step`。
                if single_digit {
                    end = hi;
                }
                step
            },
        };
        if start < lo {
            return Err(GeodataError::InvalidCron(format!(
                "value {start} out of range [{lo},{hi}]"
            )));
        }
        if end > hi {
            return Err(GeodataError::InvalidCron(format!("value {end} out of range [{lo},{hi}]")));
        }
        if start > end {
            return Err(GeodataError::InvalidCron(format!("bad range {start}-{end}")));
        }
        let mut v = start;
        while v <= end {
            field.set(v);
            v = v.saturating_add(step);
        }
    }
    Ok(field)
}

#[cfg(test)]
mod tests {
    use skeleton::clock::MockClock;

    use super::*;

    #[test]
    fn parse_star_all() {
        let s = parse_cron("* * * * *").unwrap();
        assert!(s.minute.contains(0));
        assert!(s.minute.contains(30));
        assert!(s.minute.contains(59));
        assert!(s.hour.contains(0));
        assert!(s.hour.contains(23));
    }

    #[test]
    fn parse_step() {
        let s = parse_cron("*/15 * * * *").unwrap();
        assert!(s.minute.contains(0));
        assert!(s.minute.contains(15));
        assert!(s.minute.contains(30));
        assert!(s.minute.contains(45));
        assert!(!s.minute.contains(7));
    }

    #[test]
    fn parse_list() {
        let s = parse_cron("0,30 * * * *").unwrap();
        assert!(s.minute.contains(0));
        assert!(s.minute.contains(30));
        assert!(!s.minute.contains(15));
    }

    #[test]
    fn civil_from_days_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19723), (2024, 1, 1));
        assert_eq!(civil_from_days(19782), (2024, 2, 29)); // 闰日
        assert_eq!(civil_from_days(11016), (2000, 2, 29)); // 400 年闰
        assert_eq!(civil_from_days(47541), (2100, 3, 1)); // 世纪非闰次日
        assert_eq!(civil_from_days(20707), (2026, 9, 11));
    }

    /// 独立 oracle 对拍：朴素逐日推进（月份长度表 + 闰年规则）与
    /// civil_from_days 在 ~130 年区间逐日一致。
    #[test]
    fn civil_from_days_matches_naive_calendar_oracle() {
        fn is_leap(y: i64) -> bool {
            (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
        }
        fn days_in_month(y: i64, m: u32) -> u32 {
            match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ if is_leap(y) => 29,
                _ => 28,
            }
        }
        let (mut y, mut m, mut d) = (1970i64, 1u32, 1u32);
        for days in 0..47_500i64 {
            assert_eq!(civil_from_days(days), (y, m, d), "day offset {days}");
            d += 1;
            if d > days_in_month(y, m) {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }

    /// bd issue Xray-core-rust-hxrn 反例：2026-09-11（周五）必须按真日历
    /// 落在 day=11/month=9。旧 30 天月近似把它算成 month=7/day=31，
    /// cron `0 0 11 9 *` 永不命中。
    #[test]
    fn cron_matches_real_calendar_dates() {
        let t = |days: i64| UNIX_EPOCH + Duration::from_secs(days as u64 * 86400);
        let s = parse_cron("0 0 11 9 *").unwrap();
        assert!(s.matches(t(20707)), "2026-09-11 must match `0 0 11 9 *`");
        assert!(!s.matches(t(20706)), "2026-09-10 must not match");
        let fri = parse_cron("0 0 * * 5").unwrap();
        assert!(fri.matches(t(20707)), "2026-09-11 is a Friday");
        // 跨月边界：3 月 1 日命中 3 月字段，2 月末日不命中
        let mar = parse_cron("0 0 1 3 *").unwrap();
        assert!(mar.matches(t(20513)), "2026-03-01 must match `0 0 1 3 *`");
        assert!(!mar.matches(t(20512)), "2026-02-28 must not match March");
    }

    /// GH #392 / Go robfig `dayMatches`（spec.go:179-190）：日与周**两侧都受限**
    /// （均无 star）⇒ OR。`0 0 1 * 0` = 每月 1 号 **或** 每周日。
    #[test]
    fn cron_day_and_weekday_both_restricted_is_or() {
        let t = |days: i64| UNIX_EPOCH + Duration::from_secs(days as u64 * 86400);
        let s = parse_cron("0 0 1 * 0").unwrap();
        // 2026-09-01 周二：非周日但是 1 号 → 命中。
        assert!(s.matches(t(20697)), "2026-09-01 (Tue) is the 1st → hit");
        // 2026-09-06 周日：非 1 号但是周日 → 命中。
        assert!(s.matches(t(20702)), "2026-09-06 (Sun) → hit");
        // 2026-09-08 周二：既非 1 号也非周日 → 不命中。
        assert!(!s.matches(t(20704)), "2026-09-08 (Tue) → miss");
    }

    /// 含 star ⇒ 仍取 AND（Go `starBit` 只要任一侧置位就 AND）。
    #[test]
    fn cron_star_field_keeps_and_semantics() {
        let t = |days: i64| UNIX_EPOCH + Duration::from_secs(days as u64 * 86400);
        // `*/1` 的 step 为 1 ⇒ Go 保留 starBit ⇒ 与周仍 AND（只有周日命中）。
        let s = parse_cron("0 0 */1 * 0").unwrap();
        assert!(s.day_star && !s.weekday_star);
        assert!(!s.matches(t(20697)), "2026-09-01 (Tue) is not Sunday → miss under AND");
        assert!(s.matches(t(20702)), "2026-09-06 (Sun) → hit");
        // `*/2` step>1 ⇒ Go 清 starBit ⇒ 回到 OR（1 号是奇数日，命中）。
        let s2 = parse_cron("0 0 */2 * 0").unwrap();
        assert!(!s2.day_star && !s2.weekday_star);
        // Go 把 `?` 视作 `*`（getRange）⇒ 同样是 star。
        assert!(parse_cron("0 0 ? * 0").unwrap().day_star);
        assert!(s2.matches(t(20697)), "2026-09-01 is an odd day → hit under OR");
    }

    /// 走公开入口（geodata cron 配置串 → 下一触发）：修复前 `0 4 1 * 0` 只在
    /// 「1 号且周日」点火（下一槽 2026-11-01，54.7 天），修复后取日/周 OR，
    /// 下一槽 = 2026-09-13 04:00（周日）。
    #[test]
    fn next_fire_or_semantics_through_public_entry() {
        let clock = Arc::new(MockClock::new());
        // 2026-09-07T12:00:00Z（周一）。
        clock.advance(Duration::from_secs(20_703 * 86_400 + 12 * 3_600));
        let sched = CronScheduler::with_clock(clock);
        let delay = sched.next_fire_in("0 4 1 * 0").expect("parse + next fire");
        // 2026-09-13T04:00:00Z（周日）= 5d16h。
        assert_eq!(delay, Duration::from_secs(5 * 86_400 + 16 * 3_600));
    }

    #[test]
    fn parse_range() {
        let s = parse_cron("0 9-17 * * *").unwrap();
        assert!(s.hour.contains(9));
        assert!(s.hour.contains(17));
        assert!(!s.hour.contains(8));
        assert!(!s.hour.contains(18));
    }

    #[test]
    fn reject_out_of_range() {
        assert!(parse_cron("60 * * * *").is_err());
        assert!(parse_cron("* 24 * * *").is_err());
        assert!(parse_cron("* * 0 * *").is_err());
        assert!(parse_cron("* * 32 * *").is_err());
        assert!(parse_cron("* * * 0 *").is_err());
        assert!(parse_cron("* * * 13 *").is_err());
        assert!(parse_cron("* * * * 7").is_err());
    }

    #[test]
    fn reject_wrong_field_count() {
        assert!(parse_cron("* * * *").is_err());
        assert!(parse_cron("* * * * * *").is_err());
    }

    // ---- bd bf92：执行面换 udf Scheduler + 严格未来分界语义 ----

    /// 纯函数测试锚点：2026-09-11 12:00:00 UTC + 偏移秒（不依赖真实挂钟）。
    fn at(offset_secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(20_707 * 86_400 + 12 * 3_600 + offset_secs)
    }

    #[test]
    fn next_fire_mid_minute_skips_passed_boundary() {
        let s = parse_cron("* * * * *").unwrap();
        // 12:00:30 → 当前分界 12:00:00 已越过，不补发；下一槽 12:01:00 = 30s。
        // 旧实现此处返回 0（同分界内连环补发自旋）。
        assert_eq!(compute_next_fire_at(&s, at(30)).unwrap(), Duration::from_secs(30));
    }

    #[test]
    fn next_fire_at_exact_boundary_returns_next_minute() {
        let s = parse_cron("* * * * *").unwrap();
        // 恰在分界瞬间（12:00:00.000）→ robfig Next 先 Add(1s - nanos) 并要求
        // 秒=0，故拿下一分界 12:01:00 = 60s（不是 0）。
        assert_eq!(compute_next_fire_at(&s, at(0)).unwrap(), Duration::from_secs(60));
        // 半分内 12:00:00.500 → 同一分界，剩 59.5s。
        let half = at(0) + Duration::from_millis(500);
        assert_eq!(compute_next_fire_at(&s, half).unwrap(), Duration::from_millis(59_500));
        // 整分前 1ms → 下一分界 12:00:00，剩 1ms。
        let just_before = at(0) - Duration::from_millis(1);
        assert_eq!(compute_next_fire_at(&s, just_before).unwrap(), Duration::from_millis(1));
        // 公开入口（注入 MockClock）同向量：@12:00:00.000 → 60s，
        // @12:00:00.500 → 59.5s。
        let mock = Arc::new(MockClock::new());
        mock.advance(Duration::from_secs(20_707 * 86_400 + 12 * 3_600));
        let sched = CronScheduler::with_clock(mock.clone());
        assert_eq!(sched.next_fire_in("* * * * *").unwrap(), Duration::from_secs(60));
        mock.advance(Duration::from_millis(500));
        assert_eq!(sched.next_fire_in("* * * * *").unwrap(), Duration::from_millis(59_500));
    }

    #[test]
    fn next_fire_specific_minute_skips_passed_slot() {
        let s = parse_cron("30 * * * *").unwrap();
        // 12:00:30 → 12:30:00 = 1770s；12:30:30 → 12:30 已越过 → 13:30:00 = 3570s。
        assert_eq!(compute_next_fire_at(&s, at(30)).unwrap(), Duration::from_secs(1770));
        assert_eq!(compute_next_fire_at(&s, at(30 * 60 + 30)).unwrap(), Duration::from_secs(3570));
    }

    #[test]
    fn schedule_restart_after_cancel_rebuilds_execution_face() {
        let sched = CronScheduler::new();
        let h1 = sched.schedule("* * * * *", Box::new(|| {})).expect("first schedule");
        h1.cancel(); // 活跃归零 → close 执行面（驱动线程退出）
        let h2 = sched
            .schedule("*/5 * * * *", Box::new(|| {}))
            .expect("reschedule after close must rebuild execution face");
        h2.cancel();
    }

    /// GH #394：robfig ParseStandard 描述符与等价五字段表达式对齐；@every 与
    /// Go duration 解析；非法/过小间隔在 parse 期拒绝。
    #[test]
    fn descriptors_and_every_match_robfig_parse_standard() {
        for (desc, expr) in [
            ("@yearly", "0 0 1 1 *"),
            ("@annually", "0 0 1 1 *"),
            ("@monthly", "0 0 1 * *"),
            ("@weekly", "0 0 * * 0"),
            ("@daily", "0 0 * * *"),
            ("@midnight", "0 0 * * *"),
            ("@hourly", "0 * * * *"),
        ] {
            let a = parse_cron(desc).unwrap_or_else(|e| panic!("{desc}: {e}"));
            let b = parse_cron(expr).unwrap_or_else(|e| panic!("{expr}: {e}"));
            let t = at(0);
            assert_eq!(
                compute_next_fire_at(&a, t).unwrap(),
                compute_next_fire_at(&b, t).unwrap(),
                "{desc} must equal {expr}"
            );
        }
        // @every 24h：now 在整秒 → 恰好 24h；非整秒 → 减去亚秒部分。
        let s = parse_cron("@every 24h").unwrap();
        assert_eq!(compute_next_fire_at(&s, at(0)).unwrap(), Duration::from_secs(86_400));
        let s_half = compute_next_fire_at(&s, at(0) + Duration::from_millis(500)).unwrap();
        assert_eq!(s_half, Duration::from_secs(86_400) - Duration::from_millis(500));
        // 复合 Go duration：1h30m
        let s2 = parse_cron("@every 1h30m").unwrap();
        assert_eq!(compute_next_fire_at(&s2, at(0)).unwrap(), Duration::from_secs(5_400));
        assert_eq!(
            compute_next_fire_at(&s2, at(0) + Duration::from_millis(500)).unwrap(),
            Duration::from_secs(5_400) - Duration::from_millis(500)
        );
        // 低于 Go 最小间隔 1 分钟 → 拒
        assert!(parse_cron("@every 30s").is_err());
        assert!(parse_cron("@every 500ms").is_err());
        // 非法描述符/duration → 错误，不 panic
        assert!(parse_cron("@bogus").is_err());
        assert!(parse_cron("@every nonsense").is_err());
        assert!(parse_cron("@every -5m").is_err());
    }

    /// GH #394 追加语法：JAN..DEC / SUN..SAT（大小写不敏感，含范围）+ `?`。
    #[test]
    fn month_and_weekday_names_parse() {
        let s = parse_cron("0 0 ? * MON-FRI").unwrap();
        assert!(!s.weekday.contains(0));
        for d in 1..=5 {
            assert!(s.weekday.contains(d));
        }
        assert!(!s.weekday.contains(6));
        let s = parse_cron("0 0 1 JAN *").unwrap();
        assert!(s.month.contains(1));
        assert!(!s.month.contains(2));
        let s = parse_cron("0 0 * * Sun").unwrap();
        assert!(s.weekday.contains(0));
        assert!(parse_cron("0 0 * * FUNDAY").is_err());
        assert!(parse_cron("0 0 * FOO *").is_err());
        // 范围/步长：JAN-MAR、MON-FRI/2
        let s = parse_cron("0 0 * JAN-MAR *").unwrap();
        assert!(s.month.contains(1) && s.month.contains(3) && !s.month.contains(4));
        let s = parse_cron("0 0 * * MON-FRI/2").unwrap();
        assert!(s.weekday.contains(1) && s.weekday.contains(3) && !s.weekday.contains(2));
    }

    /// GH #411：五年搜索窗口（robfig yearLimit=t.Year()+5）；稀疏闰日/2 月 30 日。
    #[test]
    fn sparse_schedule_searches_full_five_year_horizon() {
        // 2028-03-01 00:00:00 UTC（刚过闰日）→ 下一个 2/29 是 2032-02-29。
        let start = UNIX_EPOCH + Duration::from_secs(1_835_481_600);
        let s = parse_cron("0 0 29 2 *").unwrap();
        let delay = compute_next_fire_at(&s, start).unwrap();
        let next = start + delay;
        let secs = next.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let (y, m, d) = civil_from_days((secs / 86_400) as i64);
        assert_eq!((y, m, d), (2032, 2, 29), "next Feb 29 after 2028-03-01");
        // 不可能日期：五年来界内无解 → Err（不是 panic/无限循环）。
        let bad = parse_cron("0 0 30 2 *").unwrap();
        assert!(compute_next_fire_at(&bad, start).is_err());
    }

    /// GH #390：sleep 中 cancel 及时 join；阻塞回调中 cancel 等到回调释放
    /// 才返回；close 后不再有回调。
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试：验 cancel 返回耗时需墙钟计时，语义即耗时断言"
    )]
    fn cancel_joins_sleeping_worker_promptly() {
        let sched = CronScheduler::new();
        let h = sched.schedule("* * * * *", Box::new(|| {})).expect("schedule");
        std::thread::sleep(Duration::from_millis(20));
        let t0 = std::time::Instant::now();
        h.cancel();
        assert!(t0.elapsed() < Duration::from_secs(2), "join must be prompt: {:?}", t0.elapsed());
    }

    /// 内部测试缝隙：用任意 delay 构造 after 任务（绕过 1 分钟 cron 粒度）
    /// 以便在 worker 线程上触发回调做 cancel-during-callback 测试。
    fn schedule_after_for_test(
        sched: &CronScheduler,
        delay: Duration,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> ScheduleHandle {
        let inner = sched.ensure_worker();
        sched.active.fetch_add(1, Ordering::SeqCst);
        let task = Arc::new(CronTask {
            inner,
            table: CronSchedule {
                minute: Field::new(0, 59),
                hour: Field::new(0, 23),
                day: Field::new(1, 31),
                month: Field::new(1, 12),
                weekday: Field::new(0, 6),
                day_star: true,
                weekday_star: true,
                every: Some(delay),
            },
            cb: Arc::new(callback),
            state: Mutex::new(TaskExecState { cancelled: false, running: false, cb_thread: None }),
            state_cv: Condvar::new(),
            current: Mutex::new(None),
            ended: AtomicBool::new(false),
            active: Arc::clone(&sched.active),
            clock: Arc::clone(&sched.clock),
            worker: Arc::clone(&sched.worker),
        });
        task.arm().expect("arm");
        ScheduleHandle::new(move || task.cancel())
    }

    #[test]
    #[allow(clippy::disallowed_methods, reason = "测试：并发 cancel 需独立线程持 handle")]
    fn cancel_waits_for_blocked_callback_and_joins_worker() {
        let sched = Arc::new(CronScheduler::new());
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let cb_done = Arc::new(AtomicBool::new(false));
        let s2 = Arc::clone(&started);
        let r2 = Arc::clone(&release);
        let d2 = Arc::clone(&cb_done);
        let h = schedule_after_for_test(
            &sched,
            Duration::from_secs(1),
            Box::new(move || {
                *s2.0.lock() = true;
                s2.1.notify_all();
                let mut r = r2.0.lock();
                while !*r {
                    r2.1.wait(&mut r);
                }
                d2.store(true, Ordering::SeqCst);
            }),
        );
        {
            let mut st = started.0.lock();
            while !*st {
                started.1.wait(&mut st);
            }
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let c2 = Arc::clone(&cancelled);
        let d3 = Arc::clone(&cb_done);
        let joiner = std::thread::spawn(move || {
            h.cancel();
            // cancel 必须等回调结束后才返回
            assert!(d3.load(Ordering::SeqCst), "cancel returned before callback finished");
            c2.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "cancel must still be waiting on blocked callback"
        );
        *release.0.lock() = true;
        release.1.notify_all();
        joiner.join().unwrap();
        assert!(cancelled.load(Ordering::SeqCst));
        // worker 已被 join（handle 取走），重复 cancel 安全（new handle）
        assert!(sched.worker.lock().is_none(), "worker must be joined and taken");
    }

    /// GH #416：close 重建执行面后仍使用注入时钟（以计数时钟验证 UdfScheduler
    /// 的 now_instant 被调用；若回退 SystemClock 计数不增）。
    #[test]
    fn rebuild_preserves_injected_clock() {
        struct CountingClock {
            inner: Arc<MockClock>,
            instants: Arc<AtomicUsize>,
        }
        impl Clock for CountingClock {
            fn now_instant(&self) -> std::time::Instant {
                self.instants.fetch_add(1, Ordering::SeqCst);
                self.inner.now_instant()
            }

            fn now_system(&self) -> SystemTime {
                self.inner.now_system()
            }
        }
        let mock = Arc::new(MockClock::new());
        let instants = Arc::new(AtomicUsize::new(0));
        let clock: Arc<dyn Clock> =
            Arc::new(CountingClock { inner: Arc::clone(&mock), instants: Arc::clone(&instants) });
        let sched = CronScheduler::with_clock(clock);
        let h1 = sched.schedule("* * * * *", Box::new(|| {})).expect("first");
        h1.cancel();
        let before = instants.load(Ordering::SeqCst);
        let h2 = sched.schedule("*/5 * * * *", Box::new(|| {})).expect("rebuild");
        assert!(
            instants.load(Ordering::SeqCst) > before,
            "rebuilt UdfScheduler must use injected clock (not SystemClock)"
        );
        h2.cancel();
    }
}
