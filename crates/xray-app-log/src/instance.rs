//! 日志消息类型 + LogHandler trait + HandlerCreator 注册机制 + Instance 编排。
//!
//! 对应 Go `app/log/log.go` 的 `Instance` + `Handle` 分发，
//! 与 `app/log/log_creator.go` 的全局 `handlerCreatorMap`。

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    sync::{
        Arc, LazyLock,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use parking_lot::{Mutex, RwLock};
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::logx::{Channel, ChannelRegistry, ChannelSink};

use crate::{
    config::{LogConfig, LogFormat, LogType, SeverityLevel},
    error::{LogError, at_error, at_warning},
    mask::mask_addresses,
};

/// Access 日志状态：accepted / rejected。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessStatus {
    Accepted,
    Rejected,
}

impl AccessStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

/// Access 日志消息（对应 Go `log.AccessMessage`）。
#[derive(Debug, Clone, Default)]
pub struct AccessMessage {
    pub from: String,
    pub to: String,
    pub email: String,
    /// 命中出站 tag（含 inTag 组合，对应 Go `AccessMessage.Detour`）。
    pub detour: String,
    pub status: Option<AccessStatus>,
    pub reason: String,
}

impl AccessMessage {
    /// 序列化为单行字符串，逐字节对齐 Go `(*AccessMessage).String()`
    /// （common/log/access.go:32-59）：
    /// `from {From} {status} {To}[ [{Detour}]][ {Reason}][ email: {Email}]`
    pub fn format(&self) -> String {
        // GH #366：Go zero value of AccessStatus is "" (not the Rust-only "unknown").
        let st = self.status.map(|s| s.as_str()).unwrap_or("");
        let mut s = format!("from {} {} {}", self.from, st, self.to);
        if !self.detour.is_empty() {
            s.push_str(&format!(" [{}]", self.detour));
        }
        if !self.reason.is_empty() {
            s.push(' ');
            s.push_str(&self.reason);
        }
        if !self.email.is_empty() {
            s.push_str(&format!(" email: {}", self.email));
        }
        s
    }

    /// json 序列化（Rust 扩展格式，Go v26.6.1 无 json 日志）。
    /// 字段名对齐 Go `AccessMessage` 结构体字段小写：from/to/status/reason/email/detour。
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "from": self.from,
            "to": self.to,
            "status": self.status.map(|s| s.as_str()).unwrap_or("unknown"),
            "reason": self.reason,
            "email": self.email,
            "detour": self.detour,
        })
        .to_string()
    }
}

/// DNS 查询状态。对应 Go `common/log/dns.go:43-49` 的 `dnsStatus`。
///
/// 三态：
/// - `Queried` → "got answer:"（真实查询返回）；
/// - `CacheHit` → "cache HIT:"（缓存命中）；
/// - `CacheOptimiste` → "cache OPTIMISTE:"（缓存过期但仍提供）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsStatus {
    #[default]
    Queried,
    CacheHit,
    CacheOptimiste,
}

impl DnsStatus {
    /// Go `dnsStatus` 的字符串表示。对应 `common/log/dns.go:46-48`：
    /// "got answer:" / "cache HIT:" / "cache OPTIMISTE:"。
    pub const fn as_str(&self) -> &'static str {
        match self {
            DnsStatus::Queried => "got answer:",
            DnsStatus::CacheHit => "cache HIT:",
            DnsStatus::CacheOptimiste => "cache OPTIMISTE:",
        }
    }
}

/// DNS 日志消息（对应 Go `log.DNSLog`）。
///
/// 字段对齐 Go `common/log/dns.go:9-16`：
/// `Server` / `Domain` / `Result` / `Status` / `Elapsed` / `Error`。
///
/// 额外保留 `query`（如 `"A example.com"`，含查询类型，便于人读）作为便捷字段。
#[derive(Debug, Clone, Default)]
pub struct DnsLog {
    pub query: String,
    pub domain: String,
    pub result: String,
    /// 来源服务器名（Go `Server`）。为空时省略。
    pub server: String,
    /// 查询耗时（Go `Elapsed` = `time.Duration`）。GH #372：纳秒精度直通，
    /// 控制台按 Go `Duration.String()` 格式化（500µs / 1.5ms / 2s）；JSON 字段
    /// `elapsed_ms` 维持毫秒数（单位显式，schema 不变）。
    pub elapsed: std::time::Duration,
    /// 三态文案模板（Go `Status`）。
    pub status: DnsStatus,
    /// 错误信息字符串。`None` 时省略。
    pub error: Option<String>,
}

impl DnsLog {
    /// 序列化为可读字符串。对应 Go `(*DNSLog).String()` (common/log/dns.go:18-41)：
    ///
    /// ```text
    /// {server} {status} {domain} -> [{result}] {elapsed}ms <{error}>
    /// ```
    ///
    /// `server` / `error` 为空时省略对应片段；`elapsed_ms == 0` 时省略耗时。
    pub fn format(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        if !self.server.is_empty() {
            s.push_str(&self.server);
            s.push(' ');
        }
        s.push_str(self.status.as_str());
        s.push(' ');
        s.push_str(&self.domain);
        s.push_str(" -> [");
        s.push_str(&self.result);
        s.push(']');
        if self.elapsed > std::time::Duration::ZERO {
            let _ = write!(s, " {}", go_duration_string(self.elapsed));
        }
        if let Some(err) = &self.error {
            s.push_str(" <");
            s.push_str(err);
            s.push('>');
        }
        s
    }

    /// json 序列化（Rust 扩展）。包含所有字段，对齐 Go `DNSLog` 全字段。
    pub fn to_json(&self) -> String {
        // JSON 字段 `elapsed_ms` 维持毫秒数（单位显式，schema 不变；GH #372 只改
        // 控制台精度）。
        let mut obj = serde_json::json!({
            "query": self.query,
            "domain": self.domain,
            "result": self.result,
            "server": self.server,
            "elapsed_ms": self.elapsed.as_millis() as u64,
            "status": self.status.as_str(),
        });
        if let Some(err) = &self.error {
            obj["error"] = serde_json::Value::String(err.clone());
        }
        obj.to_string()
    }
}

/// Go `time.Duration.String()` 的控制台等价格式（GH #372）：
/// `500µs` / `1.5ms` / `2s` / `0s`——按量级选单位，小数位去尾零。
#[must_use]
pub fn go_duration_string(d: std::time::Duration) -> String {
    let nanos = d.as_nanos();
    if nanos == 0 {
        return "0s".to_string();
    }
    if nanos < 1_000 {
        return format!("{nanos}ns");
    }
    // (纳秒数, 单位纳秒, 后缀)：<1µs→ns；<1ms→µs；<1s→ms；≥1s→s（Go 更大单位
    // 的 h/m 仅整值时启用，DNS 耗时面覆盖不到，与 Go 语义一致的 s 段足够）。
    let (unit, suffix) = if nanos < 1_000_000 {
        (1_000_u128, "µs")
    } else if nanos < 1_000_000_000 {
        (1_000_000, "ms")
    } else {
        (1_000_000_000, "s")
    };
    let int_part = nanos / unit;
    let frac = nanos % unit;
    if frac == 0 {
        return format!("{int_part}{suffix}");
    }
    let width = match unit {
        1_000 => 3,
        1_000_000 => 6,
        _ => 9,
    };
    let mut digits = format!("{:0width$}", frac, width = width);
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{int_part}.{digits}{suffix}")
}

/// 通用日志消息（对应 Go `log.GeneralMessage`）。
#[derive(Debug, Clone)]
pub struct GeneralMessage {
    pub severity: SeverityLevel,
    pub content: String,
}

impl GeneralMessage {
    /// Go `GeneralMessage.String()`：`[<Severity enum name>] <content>`（GH #366）。
    pub fn format(&self) -> String {
        format!("[{}] {}", self.severity.go_name(), self.content)
    }

    /// json 序列化（Rust 扩展）。severity 用小写名称（对齐 Go Severity_String）。
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "severity": self.severity.as_str(),
            "content": self.content,
        })
        .to_string()
    }
}

/// Log 消息枚举：按类型路由到 access/dns/error logger。
#[derive(Debug, Clone)]
pub enum LogEntry {
    Access(AccessMessage),
    Dns(DnsLog),
    General(GeneralMessage),
}

impl LogEntry {
    /// 序列化为字符串表示（用于日志 handler 输出）。
    pub fn format(&self) -> String {
        match self {
            Self::Access(m) => m.format(),
            Self::Dns(m) => m.format(),
            Self::General(m) => m.format(),
        }
    }

    /// json 序列化（`LogFormat::Json` 时 handler 输出）。
    pub fn to_json(&self) -> String {
        match self {
            Self::Access(m) => m.to_json(),
            Self::Dns(m) => m.to_json(),
            Self::General(m) => m.to_json(),
        }
    }

    /// 按格式序列化：Console → [`Self::format`]，Json → [`Self::to_json`]。
    pub fn format_with(&self, fmt: LogFormat) -> String {
        match fmt {
            LogFormat::Console => self.format(),
            LogFormat::Json => self.to_json(),
        }
    }
}

/// HandlerCreator options（对应 Go `HandlerCreatorOptions` + Rust 扩展 format）。
#[derive(Debug, Clone, Default)]
pub struct HandlerCreatorOptions {
    pub path: String,
    /// 输出格式（json 为 Rust 扩展，Go v26.6.1 无）。
    pub format: LogFormat,
}

/// LogHandler trait：实际写日志的处理器（console/file）。
///
/// 对应 Go `log.Handler` interface。P1-10-b：分发改走 udf 通道
/// （[`ChannelRegistry`]，general/access/dns）后，handler 只见已格式化的行
/// ——entry → 掩码 → `format_with` 在 [`LogInstance::handle`] 完成，输出体
/// 只负责落 stdout（tracing）/文件，输出文本与改前逐字一致。
pub trait LogHandler: Send + Sync {
    /// 写一条已格式化的行（换行由实现补）。
    fn write_line(&self, level: log::Level, target: &str, line: &str);

    /// 累计丢弃行数（写失败口径，禁静默；console 台面（tracing）恒 0）。
    fn dropped_lines(&self) -> u64 {
        0
    }
}

/// Handler 工厂函数 trait。
pub trait HandlerCreator: Send + Sync {
    fn create(
        &self,
        log_type: LogType,
        options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError>;
}

/// 全局 handler creator 注册表。
///
/// 对应 Go `handlerCreatorMap` + `handlerCreatorMapLock`。`register` 拒绝冲突注册
/// （同一 Arc 重复注册幂等）；`replace` 是显式覆盖操作（对齐 Go `RegisterHandlerCreator`
/// 的赋值语义，GH #374）。
pub struct HandlerCreatorRegistry {
    inner: RwLock<HashMap<LogType, Arc<dyn HandlerCreator>>>,
    generation: AtomicU64,
}

/// 激活期读取的不可变 creator 快照：一次 start 内 access/error 两个创建点看到同一代。
struct HandlerCreatorSnapshot {
    creators: HashMap<LogType, Arc<dyn HandlerCreator>>,
}

impl HandlerCreatorSnapshot {
    fn create(
        &self,
        log_type: LogType,
        options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
        let Some(creator) = self.creators.get(&log_type) else {
            return Err(LogError::NoHandlerCreator(log_type));
        };
        let creator = creator.clone();
        creator.create(log_type, options)
    }
}

impl HandlerCreatorRegistry {
    pub fn new() -> Self {
        Self { inner: RwLock::new(HashMap::new()), generation: AtomicU64::new(0) }
    }

    /// 注册 creator：首次注册成功；同一 Arc 重复注册幂等；冲突注册返回
    /// DuplicateHandlerCreator（显式覆盖须走 [`Self::replace`]）。
    pub fn register(
        &self,
        log_type: LogType,
        creator: Arc<dyn HandlerCreator>,
    ) -> Result<(), LogError> {
        let mut g = self.inner.write();
        if let Some(existing) = g.get(&log_type) {
            if Arc::ptr_eq(existing, &creator) {
                return Ok(());
            }
            return Err(LogError::DuplicateHandlerCreator(log_type));
        }
        g.insert(log_type, creator);
        self.generation.fetch_add(1, SeqCst);
        Ok(())
    }

    /// 显式替换 creator（Go `RegisterHandlerCreator` 语义，GH #374）。
    pub fn replace(&self, log_type: LogType, creator: Arc<dyn HandlerCreator>) {
        self.inner.write().insert(log_type, creator);
        self.generation.fetch_add(1, SeqCst);
    }

    /// 当前注册表代数（每次成功 register/replace 递增；用于快照语义测试）。
    pub fn generation(&self) -> u64 {
        self.generation.load(SeqCst)
    }

    /// 快照当前 creator 表：新激活期整段使用同一代 creator。
    fn snapshot(&self) -> HandlerCreatorSnapshot {
        HandlerCreatorSnapshot { creators: self.inner.read().clone() }
    }

    /// 创建 handler；未注册则返回 NoHandlerCreator。
    pub fn create(
        &self,
        log_type: LogType,
        options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
        self.snapshot().create(log_type, options)
    }
}

impl Default for HandlerCreatorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// None 类型 handler creator：永远返回 None（与 Go 注册的 None creator 一致）。
pub struct NoneHandlerCreator;
impl HandlerCreator for NoneHandlerCreator {
    fn create(
        &self,
        _log_type: LogType,
        _options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
        Ok(None)
    }
}

/// Console handler：经 tracing 宏输出日志行。
///
/// 对应 Go consoleLogWriter（`common/log/logger.go`）：Go v26.6.1 中
/// `LogType_Console` creator 一律用 `CreateStdoutLogWriter`（access 与 error
/// 都写 stdout，`CreateStderrLogWriter` 未被 app/log 使用），此处保持一致不分流。
/// 级别→宏的映射沿用改前 General 匹配臂口径（`Unknown` 落 Info），target 由
/// emit 侧给定（与改前逐字同值）。GH #366：行文本在 emit 侧已按 Go
/// `Message.String()` 格式化，此处补 Go `Ldate|Ltime|Lmicroseconds` 本地时间前缀
/// （tracing 订阅者仍独立负责 RUST_LOG 门控，不改变消息文本）。
pub struct ConsoleHandler {
    format: LogFormat,
    clock: Arc<dyn Clock>,
    local_offset: LocalOffsetResolver,
}

impl ConsoleHandler {
    pub fn new(format: LogFormat) -> Self {
        Self { format, clock: Arc::new(SystemClock), local_offset: Arc::new(host_local_offset) }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_local_offset(mut self, local_offset: LocalOffsetResolver) -> Self {
        self.local_offset = local_offset;
        self
    }

    fn timestamped_line(&self, body: &str) -> String {
        format_line(self.format, &self.clock, &self.local_offset, body)
    }
}

impl Default for ConsoleHandler {
    fn default() -> Self {
        Self::new(LogFormat::Console)
    }
}

impl LogHandler for ConsoleHandler {
    fn write_line(&self, level: log::Level, target: &str, line: &str) {
        let full = self.timestamped_line(line);
        // tracing callsite 的 target/level 必须编译期常量（tracing-0.1.44
        // macros.rs:885，同 xray-frame logging.rs E0435 实证）：运行期 target
        // 折回 emit 侧固定三字面量分派，宏内逐字重写同值。
        match (target, level) {
            ("xray", log::Level::Error) => tracing::error!(target: "xray", "{full}"),
            ("xray", log::Level::Warn) => tracing::warn!(target: "xray", "{full}"),
            ("xray", log::Level::Info) => tracing::info!(target: "xray", "{full}"),
            ("xray", _) => tracing::debug!(target: "xray", "{full}"),
            ("xray.access", _) => tracing::info!(target: "xray.access", "{full}"),
            ("xray.dns", _) => tracing::info!(target: "xray.dns", "{full}"),
            // 散装 general 通道（`xray_common::log::*` 的 target；宏的 target 需
            // 编译期字面量，无法引用那侧常量——值漂移由
            // tests/general_visibility.rs 的 target 断言兜住）。
            ("xray_frame::log", log::Level::Error) => {
                tracing::error!(target: "xray_frame::log", "{full}")
            },
            ("xray_frame::log", log::Level::Warn) => {
                tracing::warn!(target: "xray_frame::log", "{full}")
            },
            ("xray_frame::log", log::Level::Info) => {
                tracing::info!(target: "xray_frame::log", "{full}")
            },
            ("xray_frame::log", _) => tracing::debug!(target: "xray_frame::log", "{full}"),
            // emit 侧目标集固定四值；未知 target 兜底 "xray"（防御臂，不可达）。
            (_, _) => tracing::info!(target: "xray", "{full}"),
        }
    }
}

/// Console handler creator。
pub struct ConsoleHandlerCreator;

impl HandlerCreator for ConsoleHandlerCreator {
    fn create(
        &self,
        _log_type: LogType,
        options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
        Ok(Some(Arc::new(ConsoleHandler::new(options.format))))
    }
}

// udf-promotion-candidate: 轮转面若第二消费方出现则上浮 logx FileSink
/// 本地时区偏移解析器（GH #365）：给定事件时刻，返回该时刻宿主本地时区的
/// UTC 偏移秒数（东八区 = +28_800，纽约夏令时 = −14_400）。
///
/// Go `log` 包（`Ldate|Ltime|Lmicroseconds`，common/log/logger.go:147/157/176
/// 三处 `log.New(...)`）以**宿主本地时区**格式化。以函数注入而非全局开关：
/// 构造期捕获策略快照，此后 TZ 环境变化不突变在飞 handler（issue #365 G4 契约）。
pub type LocalOffsetResolver = Arc<dyn Fn(SystemTime) -> i32 + Send + Sync>;

/// 默认轮转检测周期（GH #489）：维护边界每 1s 最多一次 path metadata 检查，
/// 外部 rename/create 轮转在该上界内被下一行写入感知。
const DEFAULT_ROTATION_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// 统一文件打开助手（GH #371）：所有创建/预检/重开/轮转路径共用；Unix 新建
/// 文件 mode 0600（受 umask 只能更严），已存在文件权限原样保留。
/// Windows 不设 POSIX mode 位（不假装 0600 可生效）：新建文件继承目录 ACL，
/// 已有文件 ACL/权限同样不主动改写。
fn open_log_file(path: &str) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// 文件身份快照：用于轮转判定（只在维护边界比较，不进入每行热路径）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    a: u64,
    b: u64,
}

fn file_identity_from_metadata(md: &std::fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileIdentity { a: md.dev(), b: md.ino() }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        FileIdentity { a: md.creation_time(), b: 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        FileIdentity { a: md.len(), b: 0 }
    }
}

fn path_file_identity(path: &str) -> Option<FileIdentity> {
    std::fs::metadata(path).ok().map(|md| file_identity_from_metadata(&md))
}

/// File handler：追加写入文件。
///
/// 对应 Go `log.FileHandler`。持有一个由 `Mutex<File>` 守护的可重用句柄，
/// 避免每次写入走 open/write/close（高 QPS 写放大）。GH #489：每行热路径
/// 不调用 metadata/open；轮转检测只在 `rotation_interval` 维护边界比较文件
/// 身份，外部 rename/create 在区间内由下一行写入感知并重开。
pub struct FileHandler {
    path: String,
    format: LogFormat,
    /// 写失败（open/writeln）累计丢弃行数（P1-10-b 可观测口径）。
    dropped: AtomicU64,
    /// 首条写失败告警已发（bd sex3y：fail-visible 一次，不按行刷屏）。
    warned: AtomicBool,
    /// 713x6：时间戳前缀时间源；生产 `SystemClock`，测试可注入 `MockClock`。
    clock: Arc<dyn Clock>,
    /// GH #365：本地时区偏移解析（事件时刻 → UTC 偏移秒）；生产默认
    /// `host_local_offset`，测试注入固定偏移（UTC 兼容路径注入恒 0）。
    local_offset: LocalOffsetResolver,
    /// GH #489：轮转身份检查的最小间隔（默认 1s）。
    rotation_interval: Duration,
    inner: Mutex<FileHandleState>,
}

struct FileHandleState {
    file: Option<File>,
    identity: Option<FileIdentity>,
    last_rotation_check: Option<SystemTime>,
}

impl FileHandler {
    pub fn new(path: String) -> Self {
        Self::with_format(path, LogFormat::Console)
    }

    /// 写失败可见化（bd sex3y）：旧形态只 `dropped += 1`，进程静默丢行、零日志。
    /// 首条告警带路径落 `xray_app_log` target（后续失败只计数，不刷屏）。
    fn warn_write_failed(&self, err: &std::io::Error) {
        if self.warned.swap(true, Relaxed) {
            return;
        }
        tracing::warn!(
            target: "xray_app_log",
            path = %self.path,
            "log file write failed (further failures only counted in dropped_lines): {err}"
        );
    }

    /// 组装带前缀的输出行：Console 加 Go 风格时间戳，Json 原样。
    fn timestamped_line(&self, body: &str) -> String {
        format_line(self.format, &self.clock, &self.local_offset, body)
    }

    /// 713x6：注入时钟（`new`/`with_format` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// GH #365：注入本地时区偏移解析器（测试固定偏移；UTC 兼容注入 `|_| 0`）。
    #[must_use]
    pub fn with_local_offset(mut self, local_offset: LocalOffsetResolver) -> Self {
        self.local_offset = local_offset;
        self
    }

    /// GH #489：注入轮转身份检查间隔（测试用 `Duration::ZERO` 可恢复逐行探测）。
    #[must_use]
    pub fn with_rotation_check_interval(mut self, interval: Duration) -> Self {
        self.rotation_interval = interval;
        self
    }

    /// 带输出格式构造。
    pub fn with_format(path: String, format: LogFormat) -> Self {
        Self {
            path,
            format,
            dropped: AtomicU64::new(0),
            warned: AtomicBool::new(false),
            clock: Arc::new(SystemClock),
            local_offset: Arc::new(host_local_offset),
            rotation_interval: DEFAULT_ROTATION_CHECK_INTERVAL,
            inner: Mutex::new(FileHandleState {
                file: None,
                identity: None,
                last_rotation_check: None,
            }),
        }
    }
}

/// Go `log.Ldate|Ltime|Lmicroseconds` 前缀（common/log/logger.go:147/157/176
/// 三处输出均带）：`2006/01/02 15:04:05.000000 `，**宿主本地时区**。
///
/// GH #365：UTC→本地偏移由调用方按事件时刻解析注入（生产 `host_local_offset`，
/// 测试固定偏移）；本函数保持纯函数（显式入参，不私接全局钟/时区）。OS 查询
/// 失败的回退语义由 `host_local_offset` 承担（→ 0 = UTC），格式化层不二次兜底。
/// 713x6：挂钟时刻由调用方从注入时钟取。
fn format_line(
    format: LogFormat,
    clock: &Arc<dyn Clock>,
    local_offset: &LocalOffsetResolver,
    body: &str,
) -> String {
    match format {
        // GH #365：偏移按事件时刻解析（DST 前后各自取规则）；本地化只在
        // 格式化层生效——事件瞬时值/排序/轮转判定均不读偏移。
        LogFormat::Console => {
            let instant = clock.now_system();
            let offset_secs = (local_offset)(instant);
            format!("{}{}", log_timestamp_prefix(instant, offset_secs), body)
        },
        LogFormat::Json => body.to_string(),
    }
}

fn log_timestamp_prefix(now_system: SystemTime, offset_secs: i32) -> String {
    let now = now_system.duration_since(UNIX_EPOCH).unwrap_or_default();
    // 负偏移可把时刻回拨到 epoch 前：钳回 0（同改前 pre-epoch 钳制语义）。
    let secs = (now.as_secs() as i64 + offset_secs as i64).max(0) as u64;
    let micros = now.subsec_micros();
    let (h, m, s) = ((secs / 3600) % 24, (secs % 3600) / 60, secs % 60);
    // civil_from_days（Howard Hinnant 算法）：epoch 天数 → (y, m, d)。
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 };
    format!("{y:04}/{mo:02}/{d:02} {h:02}:{m:02}:{s:02}.{micros:06} ")
}

// GH #365：宿主本地时区偏移（Go log 包同源语义）。OS 查询失败回退 0（UTC）：
// 日志前缀格式化不可因 OS 异常 panic/中断，且回退面仅 OS API 返错（正常宿主
// 永不触达，非吞业务错误）。udf-promotion-candidate：零 Xray 语义，若第二消费方
// 出现按 §3.5.4 上浮 udf 骨架。
#[cfg(windows)]
fn host_local_offset(at: SystemTime) -> i32 {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::{
            FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
        },
    };

    // SystemTime → FILETIME（100ns since 1601-01-01；unix epoch 差 11_644_473_600s）。
    let dur = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let ft_100ns =
        (dur.as_secs() as i64 + 11_644_473_600) * 10_000_000 + (dur.subsec_nanos() / 100) as i64;
    let ft_utc =
        FILETIME { dwLowDateTime: ft_100ns as u32, dwHighDateTime: (ft_100ns >> 32) as u32 };
    let mut st_utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut st_local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: 三处均为参数合法的 Win32 换算调用；FILETIME/SYSTEMTIME 全整数 POD，
    // zeroed 为合法初值；NULL 时区参数 = 用系统当前活动时区规则（按输入时刻所在
    // 年求 DST 边界）。任一步失败回退 UTC（返回 0），不 panic。
    let delta_100ns = unsafe {
        if FileTimeToSystemTime(&ft_utc, &mut st_utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &st_utc, &mut st_local) == 0
        {
            return 0;
        }
        let mut ft_local = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        if SystemTimeToFileTime(&st_local, &mut ft_local) == 0 {
            return 0;
        }
        let as_100ns = |f: &FILETIME| ((f.dwHighDateTime as i64) << 32) | f.dwLowDateTime as i64;
        as_100ns(&ft_local) - as_100ns(&ft_utc)
    };
    // 时区偏移恒为整分钟：100ns 差整除 10^7 得整秒。
    (delta_100ns / 10_000_000) as i32
}

#[cfg(unix)]
fn host_local_offset(at: SystemTime) -> i32 {
    // `as _`：由 localtime_r 参数推断 time_t；直接写 libc::time_t 在 musl 1.2+ 触发
    // deprecated（deny(warnings)）。
    let secs = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as _;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r 为线程安全版 libc 换算（禁不可重入的 localtime）；
    // tm 全整数 POD，zeroed 合法初值；返回空指针 = TZ 数据不可用，回退 UTC。
    let ok = unsafe { libc::localtime_r(&secs, &mut tm) };
    if ok.is_null() { 0 } else { tm.tm_gmtoff as i32 }
}

// std 无时区 API 且非 windows/unix 的平台（如 wasm）：缺省 UTC。
#[cfg(not(any(windows, unix)))]
fn host_local_offset(_at: SystemTime) -> i32 {
    0
}

impl LogHandler for FileHandler {
    fn write_line(&self, _level: log::Level, _target: &str, line: &str) {
        // 4d7t：对齐 Go fileLogWriter（common/log/logger.go:176）——Console 行带
        // 日期时间前缀（access.log 无时间戳则事件排序/审计不可用）。Json 行保持
        // 纯 JSON（Rust 扩展格式，机器可读优先）。
        let full = self.timestamped_line(line);
        let now = self.clock.now_system();
        let mut state = self.inner.lock();
        let check_due = state.file.is_none()
            || match state.last_rotation_check {
                None => true,
                Some(last) => now
                    .duration_since(last)
                    .map_or(true, |elapsed| elapsed >= self.rotation_interval),
            };
        if check_due {
            let current = path_file_identity(&self.path);
            if state.file.is_none() || current != state.identity {
                match open_log_file(&self.path) {
                    Ok(file) => {
                        let opened =
                            file.metadata().ok().map(|md| file_identity_from_metadata(&md));
                        state.file = Some(file);
                        state.identity = opened.or(current);
                    },
                    Err(e) => {
                        self.warn_write_failed(&e);
                        self.dropped.fetch_add(1, Relaxed);
                        state.last_rotation_check = Some(now);
                        return;
                    },
                }
            }
            state.last_rotation_check = Some(now);
        }
        if let Some(f) = state.file.as_mut()
            && let Err(e) = writeln!(f, "{full}")
        {
            self.warn_write_failed(&e);
            self.dropped.fetch_add(1, Relaxed);
        }
    }

    fn dropped_lines(&self) -> u64 {
        self.dropped.load(Relaxed)
    }
}

/// File handler creator。
pub struct FileHandlerCreator;

impl HandlerCreator for FileHandlerCreator {
    fn create(
        &self,
        _log_type: LogType,
        options: &HandlerCreatorOptions,
    ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
        if options.path.is_empty() {
            return Err(LogError::HandlerCreate(
                "file log handler requires a non-empty path".into(),
            ));
        }
        // bd sex3y：Go 在 creator 阶段就打开文件（common/log/logger.go
        // CreateFileLogWriter）→ 路径不可写在**启动期**失败；旧形态只在写入时
        // per-write open 失败、只 `dropped += 1`，进程照常启动且零告警。
        // 此处同参数探测一次（create+append，句柄即弃），把该失败提到启动期。
        if let Err(e) = open_log_file(&options.path) {
            return Err(LogError::HandlerCreate(format!(
                "cannot open log file {:?}: {e}",
                options.path
            )));
        }
        Ok(Some(Arc::new(FileHandler::with_format(options.path.clone(), options.format))))
    }
}

/// 通道 emit target：与改前 ConsoleHandler 的 tracing target 逐字同值
/// （RUST_LOG 按 target 过滤的行为面保留）。
const TARGET_GENERAL: &str = "xray";
const TARGET_ACCESS: &str = "xray.access";
const TARGET_DNS: &str = "xray.dns";

/// GeneralMessage severity → tracing 级别（改前 ConsoleHandler 匹配臂口径；
/// `Unknown` 落 `_` 臂 = Info）。
fn general_message_level(severity: SeverityLevel) -> log::Level {
    match severity {
        SeverityLevel::Error => log::Level::Error,
        SeverityLevel::Warning => log::Level::Warn,
        SeverityLevel::Info | SeverityLevel::Unknown => log::Level::Info,
        SeverityLevel::Debug => log::Level::Debug,
        SeverityLevel::Other(v) => match v {
            1 => log::Level::Error,
            2 => log::Level::Warn,
            3 => log::Level::Info,
            _ => log::Level::Debug,
        },
    }
}

/// 散装 general 通道（`xray_common::log::*`）出口壳：把通道 level 还原成 Go
/// `GeneralMessage.String()` 文本（GH #366），再交给真实 handler（时间戳由
/// Console/File handler 各自补上）。
struct GeneralOutlet {
    inner: Arc<dyn LogHandler>,
    format: LogFormat,
}

fn severity_from_log_level(level: log::Level) -> SeverityLevel {
    match level {
        log::Level::Error => SeverityLevel::Error,
        log::Level::Warn => SeverityLevel::Warning,
        log::Level::Info => SeverityLevel::Info,
        log::Level::Debug | log::Level::Trace => SeverityLevel::Debug,
    }
}

impl LogHandler for GeneralOutlet {
    fn write_line(&self, level: log::Level, target: &str, line: &str) {
        let message =
            GeneralMessage { severity: severity_from_log_level(level), content: line.to_string() };
        let formatted = LogEntry::General(message).format_with(self.format);
        self.inner.write_line(level, target, &formatted);
    }

    fn dropped_lines(&self) -> u64 {
        self.inner.dropped_lines()
    }
}

/// 通道 sink 适配壳：把 LogHandler 输出体挂到 udf 通道（P1-10-b）。
///
/// write 原样转交 `write_line`（文本已由 [`LogInstance::handle`] 按改前
/// handler 口径格式化）→ 输出逐字不变；级别/开关门在 handle 侧（config
/// 语义），sink 全量接收；丢弃计数透传内层 handler。
struct HandlerSink {
    channel: Channel,
    inner: Arc<dyn LogHandler>,
}

impl ChannelSink for HandlerSink {
    fn channel(&self) -> Channel {
        self.channel
    }

    fn level(&self) -> log::LevelFilter {
        log::LevelFilter::Trace
    }

    fn write(&self, level: log::Level, target: &str, message: &str) {
        self.inner.write_line(level, target, message);
    }

    fn dropped_lines(&self) -> u64 {
        self.inner.dropped_lines()
    }
}

/// 进程级 general 落样壳：`xray_common::log::channels()` 的 General 槽注册一次
/// 后无注销面（udf 装配期纪律），故壳常驻、内部出口集随 `LogInstance` 激活期
/// 整体换/清——restart 免重注，close 后 emit 静默。
///
/// 出口集由 [`LogInstance::start`] 装配：Console 配置 → 台面一路；File 配置 →
/// 台面 + 文件两路；None/Event → 空集（`loglevel: "none"` 全静默）。
struct GlobalGeneralSink {
    /// 当前激活期出口集（空 = 未激活）。`Arc` 快照读 → 锁内无 IO。
    outlets: RwLock<Arc<Vec<Arc<dyn LogHandler>>>>,
    /// 等级门（`error_log_level` 口径；registry 侧滤，不计丢弃）。
    level: RwLock<log::LevelFilter>,
    /// 槽位所有权：`register_channel` 成功者才同步槽位级别门；他处（如测试的
    /// 自建 capture sink）占用 General 槽时禁改写他人的门。
    owns_slot: AtomicBool,
    /// install/clear 串行化：世代号与出口集同步换，旧代 close 不误清新 sink。
    lifecycle: Mutex<()>,
    /// 当前出口集所属激活世代（0 = 无激活期）。
    active_generation: AtomicU64,
    /// 单调世代分配器。
    next_generation: AtomicU64,
}

impl GlobalGeneralSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            outlets: RwLock::new(Arc::new(Vec::new())),
            level: RwLock::new(log::LevelFilter::Off),
            owns_slot: AtomicBool::new(false),
            lifecycle: Mutex::new(()),
            active_generation: AtomicU64::new(0),
            next_generation: AtomicU64::new(0),
        })
    }

    /// 换本激活期出口集与等级门，返回本世代号（close 凭它回收）。
    fn install(&self, outlets: Vec<Arc<dyn LogHandler>>, level: log::LevelFilter) -> u64 {
        let _guard = self.lifecycle.lock();
        let generation = self.next_generation.fetch_add(1, SeqCst) + 1;
        *self.level.write() = level;
        *self.outlets.write() = Arc::new(outlets);
        self.active_generation.store(generation, SeqCst);
        // udf 通道契约「先 register 后 set_level」：槽位级别只在 register 时读一次
        // sink 初值（本壳注册那一刻恒为 `new()` 的 Off），而 emit 门读的是槽位
        // 原子、不是 `Self::level()`——不同步写回则散装 general 全族被永久滤空。
        if self.owns_slot.load(Relaxed) {
            xray_common::log::channels().set_level(Channel::General, level);
        }
        generation
    }

    /// 仅当本世代仍是当前激活期时清空出口集与等级门。
    fn clear_generation(&self, generation: u64) {
        let _guard = self.lifecycle.lock();
        if self.active_generation.load(SeqCst) != generation {
            return;
        }
        self.active_generation.store(0, SeqCst);
        *self.level.write() = log::LevelFilter::Off;
        *self.outlets.write() = Arc::new(Vec::new());
        if self.owns_slot.load(Relaxed) {
            xray_common::log::channels().set_level(Channel::General, log::LevelFilter::Off);
        }
    }
}

impl ChannelSink for GlobalGeneralSink {
    fn channel(&self) -> Channel {
        Channel::General
    }

    fn level(&self) -> log::LevelFilter {
        *self.level.read()
    }

    fn write(&self, level: log::Level, target: &str, message: &str) {
        // GH #364 in-flight boundary：持读锁完成同步写，close 的写锁等待在飞
        // 写入排空后才返回（对齐 Go Handle RLock vs Close Lock）。
        let outlets = self.outlets.read();
        for outlet in outlets.iter() {
            outlet.write_line(level, target, message);
        }
    }

    fn dropped_lines(&self) -> u64 {
        self.outlets.read().iter().map(|o| o.dropped_lines()).sum()
    }
}

/// 进程级 general 落样壳（初始化即注册进 global General 槽；本进程唯一注册点）。
/// 注册 Err = 他处已占用该槽：fail-visible 告警后保留他处 sink，禁静默覆盖。
static GLOBAL_GENERAL_SINK: std::sync::LazyLock<Arc<GlobalGeneralSink>> =
    std::sync::LazyLock::new(|| {
        let sink = GlobalGeneralSink::new();
        let as_sink: Arc<dyn ChannelSink> = sink.clone();
        if let Err(e) = xray_common::log::register_channel(as_sink) {
            at_warning(&LogError::HandlerCreate(format!(
                "global general sink register failed: {e}"
            )));
        } else {
            sink.owns_slot.store(true, Relaxed);
        }
        sink
    });

fn global_general_sink() -> &'static Arc<GlobalGeneralSink> {
    &GLOBAL_GENERAL_SINK
}

/// 进程级 DNS 日志生产者的出口（bd sex3y）：`LogFeature::start` 装、`close` 卸。
/// 「只有通用出口、没有生产者」是审计实证的缺口（E1 全程零 DNS 行）——DNS 查询
/// 侧不需要拿 `LogInstance`（它拿不到），只需一行 [`record_dns`]。
static ACTIVE_DNS_INSTANCE: LazyLock<RwLock<Option<Arc<LogInstance>>>> =
    LazyLock::new(|| RwLock::new(None));

/// 未装出口时的首条告警标记（进程级只告警一次）。
static DNS_PRODUCER_WARNED: AtomicBool = AtomicBool::new(false);

/// 装配 DNS 生产者出口（`LogFeature::start` 调，进程内一次激活期一份）。
pub(crate) fn install_dns_producer(instance: &Arc<LogInstance>) {
    *ACTIVE_DNS_INSTANCE.write() = Some(Arc::clone(instance));
}

/// 卸载出口（`LogFeature::close` 调）：仅回收本实例持有的出口，旧代 close
/// 不会清掉新一代已装配的生产者。
pub(crate) fn uninstall_dns_producer(instance: &Arc<LogInstance>) {
    let mut active = ACTIVE_DNS_INSTANCE.write();
    if active.as_ref().is_some_and(|current| Arc::ptr_eq(current, instance)) {
        *active = None;
    }
}

/// DNS 查询日志生产者，等价 Go `log.Record(&DNSLog{...})`（common/log/dns.go）。
///
/// DNS 查询完成处调用一行即可：入口按天关走 [`LogInstance::handle`]（掩码 →
/// `enable_dns_log` 门 → Dns 通道 → 与 access 同汇落 `access_log_path`）。
/// 未装出口（log 未装配 / 已关）时首条告警一行后静默——「写了没人看见」留痕。
pub fn record_dns(dns: DnsLog) {
    let instance = ACTIVE_DNS_INSTANCE.read().clone();
    let Some(instance) = instance else {
        if !DNS_PRODUCER_WARNED.swap(true, Relaxed) {
            tracing::warn!(
                target: "xray_app_log",
                "dns log entry dropped: no log instance installed (log app not started)"
            );
        }
        return;
    };
    instance.handle(&LogEntry::Dns(dns));
}

/// `error_log_level` → registry 等级门。`log::Level` 与 `SeverityLevel` 的详细度
/// 同向（Error < Warn < Info < Debug），直接逐档对齐；`Unknown`（proto 零值 /
/// 未配置）按 Go 缺省 Warning 门处理——warning 及以上可见（bd 8zs12），与
/// [`LogInstance::handle`] 的 General 门同口径。
fn general_level_filter(level: SeverityLevel) -> log::LevelFilter {
    match level {
        SeverityLevel::Error => log::LevelFilter::Error,
        SeverityLevel::Unknown | SeverityLevel::Warning => log::LevelFilter::Warn,
        SeverityLevel::Info => log::LevelFilter::Info,
        SeverityLevel::Debug => log::LevelFilter::Debug,
        SeverityLevel::Other(v) => match v {
            0 | 2 => log::LevelFilter::Warn,
            1 => log::LevelFilter::Error,
            3 => log::LevelFilter::Info,
            _ => log::LevelFilter::Debug,
        },
    }
}

/// 注册默认 handler creators（None/Console/File）到 registry。
///
/// 对应 Go `init()` 中注册 `handlerCreatorMap` 的行为。
/// 在 LogFeature.start() 中调用。
pub fn register_default_creators(registry: &HandlerCreatorRegistry) -> Result<(), LogError> {
    registry.register(LogType::None, Arc::new(NoneHandlerCreator))?;
    registry.register(LogType::Console, Arc::new(ConsoleHandlerCreator))?;
    registry.register(LogType::File, Arc::new(FileHandlerCreator))?;
    Ok(())
}

/// LogInstance：主编排类，对应 Go `app/log.Instance`。
///
/// 持有 config + 通道注册表 + 状态字段，编排（P1-10-b，分发走 udf 通道）：
///   - `start()`：用注册表创建 access/error handler，按 general/access/dns 三通道注册
///     sink（每激活期一枚新 registry，close 即弃 → restart 免重注）
///   - `start()` 同时接管进程级 general 槽出口（散装 `xray_common::log::*` 消息）
///   - `handle(entry)`：掩码 + 格式化后 emit 到对应通道
///   - `close()`：弃通道注册表 + 清 global General 出口集（后续散装消息静默）
pub struct LogInstance {
    config: LogConfig,
    mask4: i32,
    mask6: i32,
    inner: RwLock<InstanceInner>,
}

struct InstanceInner {
    active: bool,
    channels: Option<ChannelRegistry>,
    /// 本激活期占用的进程级 general 出口世代（close 仅回收自己那代）。
    generation: Option<u64>,
}

impl LogInstance {
    /// 用配置 + mask 解析结果构造（已外部解析过 mask）。
    pub fn new_with_mask(config: LogConfig, mask4: i32, mask6: i32) -> Self {
        Self {
            config,
            mask4,
            mask6,
            inner: RwLock::new(InstanceInner { active: false, channels: None, generation: None }),
        }
    }

    /// 用配置构造，自动解析 mask_address。
    pub fn new(config: LogConfig) -> Result<Self, LogError> {
        let (m4, m6) = crate::mask::parse_mask_address(&config.mask_address)?;
        Ok(Self::new_with_mask(config, m4, m6))
    }

    pub fn config(&self) -> &LogConfig {
        &self.config
    }

    pub fn mask4(&self) -> i32 {
        self.mask4
    }

    pub fn mask6(&self) -> i32 {
        self.mask6
    }

    /// Start：用 registry 创建 handler，按三通道注册 sink 并标记 active。
    pub fn start(&self, registry: &HandlerCreatorRegistry) -> Result<(), LogError> {
        let mut g = self.inner.write();
        if g.active {
            return Ok(());
        }

        let channels = ChannelRegistry::new();
        // GH #374：一次激活期对 access/error 两个创建点使用同一代 creator 快照。
        let creators = registry.snapshot();

        let access_opts = HandlerCreatorOptions {
            path: self.config.access_log_path.clone(),
            format: self.config.format,
        };
        // GH #370：任何 creator 错误都上抛（Go startInternal 无按 LogType 容忍分支）。
        let access_handler = creators.create(self.config.access_log_type, &access_opts)?;
        let access_handler = match access_handler {
            Some(h) => {
                // 每激活期新表，首注不可能重复（expect 带证据，非静默吞错）。
                channels
                    .register(Arc::new(HandlerSink {
                        channel: Channel::Access,
                        inner: Arc::clone(&h),
                    }))
                    .expect("fresh per-activation registry: Access 首注恒 Ok");
                if self.config.enable_dns_log {
                    // DNS 与 Access 同汇：改前 Dns 路由到 access_logger（Go 同）。
                    channels
                        .register(Arc::new(HandlerSink {
                            channel: Channel::Dns,
                            inner: Arc::clone(&h),
                        }))
                        .expect("fresh per-activation registry: Dns 首注恒 Ok");
                }
                Some(h)
            },
            None => None,
        };

        let error_opts = HandlerCreatorOptions {
            path: self.config.error_log_path.clone(),
            format: self.config.format,
        };
        let error_handler = match creators.create(self.config.error_log_type, &error_opts) {
            Ok(h) => h,
            Err(e) => {
                // 第二个 creator 失败：释放已创建的第一个候选，不发布任何状态。
                drop(access_handler);
                return Err(e);
            },
        };
        // 散装 general 消息（`xray_common::log::*`）的全局出口集：File 配置下
        // 台面仍恢复（改前那些消息恒走 tracing 台面，与 error_log_type 无关），
        // 文件另加一路；None/Event 留空集 = 静默。
        let mut outlets: Vec<Arc<dyn LogHandler>> = Vec::new();
        if let Some(h) = error_handler {
            if self.config.error_log_type == LogType::File {
                outlets.push(Arc::new(GeneralOutlet {
                    inner: Arc::new(ConsoleHandler::new(self.config.format)),
                    format: self.config.format,
                }));
            }
            outlets.push(Arc::new(GeneralOutlet {
                inner: Arc::clone(&h),
                format: self.config.format,
            }));
            channels
                .register(Arc::new(HandlerSink { channel: Channel::General, inner: h }))
                .expect("fresh per-activation registry: General 首注恒 Ok");
        }
        let generation = global_general_sink()
            .install(outlets, general_level_filter(self.config.error_log_level));

        g.channels = Some(channels);
        g.generation = Some(generation);
        g.active = true;
        Ok(())
    }

    /// Close：标记 inactive + 弃通道注册表 + 清散装 general 出口。
    pub fn close(&self) {
        let mut g = self.inner.write();
        if !g.active {
            return;
        }
        g.active = false;
        g.channels = None;
        // 进程级槽只能清不能注销：出口集清空 + 等级门 Off = 后续 emit 静默；
        // 仅当本激活期仍是当前世代时清，过期 close 不得清掉新一代 sink。
        if let Some(generation) = g.generation.take() {
            global_general_sink().clear_generation(generation);
        }
    }

    /// 是否已启动。
    pub fn is_active(&self) -> bool {
        self.inner.read().active
    }

    /// 全部通道丢弃计数总和（可观测面：File handler 写失败等；udf
    /// `dropped_total` 口径）。散装 general 出口不在本表内——查
    /// `xray_common::log::channels().dropped_total()`。
    pub fn dropped_total(&self) -> u64 {
        self.inner.read().channels.as_ref().map(ChannelRegistry::dropped_total).unwrap_or(0)
    }

    /// 处理一条日志：掩码 + 格式化后按通道分发。
    ///
    /// - Access → Access 通道（target `xray.access`）
    /// - Dns → Dns 通道（`enable_dns_log` 门；通道未注册 = 静默，同改前无 handler）
    /// - General → General 通道（severity 门在 emit 前滤掉；Unknown 归一见 general_level_filter）
    pub fn handle(&self, entry: &LogEntry) {
        let g = self.inner.read();
        let Some(channels) = g.channels.as_ref() else {
            return; // 未激活：无通道表，静默丢弃（同改前 inactive 分支）
        };
        let (channel, level, target, line) = match entry {
            LogEntry::Access(_) => {
                (Channel::Access, log::Level::Info, TARGET_ACCESS, self.entry_line(entry))
            },
            LogEntry::Dns(_) => {
                if !self.config.enable_dns_log {
                    return;
                }
                (Channel::Dns, log::Level::Info, TARGET_DNS, self.entry_line(entry))
            },
            LogEntry::General(m) => {
                // 未配置（proto 零值）按 Go 缺省 Warning 门（bd 8zs12），与
                // general_level_filter 同口径；否则 Unknown 门会滤空全部消息。
                let gate = match self.config.error_log_level {
                    SeverityLevel::Unknown => SeverityLevel::Warning,
                    configured => configured,
                };
                if m.severity > gate {
                    return;
                }
                (
                    Channel::General,
                    general_message_level(m.severity),
                    TARGET_GENERAL,
                    self.general_line(m),
                )
            },
        };
        channels.emit(channel, level, target, &line);
    }

    /// entry 字段 IP 掩码（改前 `MaskingHandler` 的字段级口径原样前移；
    /// 32/128 全宽直通）。对应 Go `MaskedMsgWrapper`。
    fn mask_entry(&self, entry: &LogEntry) -> LogEntry {
        if self.mask4 == 32 && self.mask6 == 128 {
            return entry.clone();
        }
        match entry {
            LogEntry::Access(m) => LogEntry::Access(AccessMessage {
                from: mask_addresses(&m.from, self.mask4, self.mask6),
                to: mask_addresses(&m.to, self.mask4, self.mask6),
                email: m.email.clone(),
                detour: m.detour.clone(),
                status: m.status,
                reason: mask_addresses(&m.reason, self.mask4, self.mask6),
            }),
            LogEntry::Dns(m) => LogEntry::Dns(DnsLog {
                query: mask_addresses(&m.query, self.mask4, self.mask6),
                domain: mask_addresses(&m.domain, self.mask4, self.mask6),
                result: mask_addresses(&m.result, self.mask4, self.mask6),
                server: mask_addresses(&m.server, self.mask4, self.mask6),
                elapsed: m.elapsed,
                status: m.status,
                error: m.error.as_ref().map(|e| mask_addresses(e, self.mask4, self.mask6)),
            }),
            LogEntry::General(m) => LogEntry::General(GeneralMessage {
                severity: m.severity,
                content: mask_addresses(&m.content, self.mask4, self.mask6),
            }),
        }
    }

    /// Access/Dns 行文本：掩码后按格式序列化（改前 handler 侧 format_with 口径）。
    fn entry_line(&self, entry: &LogEntry) -> String {
        self.mask_entry(entry).format_with(self.config.format)
    }

    /// General 行文本：Go `GeneralMessage.String()` 口径 `[<Severity>] <content>`
    /// （GH #366），Console/File 同一消息体；时间戳前缀由 handler 按 format 补。
    fn general_line(&self, m: &GeneralMessage) -> String {
        let masked = GeneralMessage {
            severity: m.severity,
            content: mask_addresses(&m.content, self.mask4, self.mask6),
        };
        LogEntry::General(masked).format_with(self.config.format)
    }

    /// 重启：close + start。
    pub fn restart(&self, registry: &HandlerCreatorRegistry) -> Result<(), LogError> {
        self.close();
        self.start(registry).inspect_err(|e| {
            at_error(e);
        })
    }
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;

    use super::*;

    /// 测试用 LogHandler：把落行追加到共享 Vec。
    struct CapturingHandler {
        recorded: Mutex<Vec<String>>,
    }

    impl CapturingHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self { recorded: Mutex::new(Vec::new()) })
        }

        fn snapshot(&self) -> Vec<String> {
            self.recorded.lock().clone()
        }
    }

    impl LogHandler for CapturingHandler {
        fn write_line(&self, _level: log::Level, _target: &str, line: &str) {
            self.recorded.lock().push(line.to_string());
        }
    }

    struct FixedCreator {
        handler: Arc<dyn LogHandler>,
    }
    impl HandlerCreator for FixedCreator {
        fn create(
            &self,
            _t: LogType,
            _o: &HandlerCreatorOptions,
        ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
            Ok(Some(self.handler.clone()))
        }
    }

    fn registry_with_console(handler: Arc<dyn LogHandler>) -> HandlerCreatorRegistry {
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: handler.clone() })).unwrap();
        r.register(LogType::File, Arc::new(FixedCreator { handler })).unwrap();
        r
    }

    #[test]
    fn access_status_str() {
        assert_eq!(AccessStatus::Accepted.as_str(), "accepted");
        assert_eq!(AccessStatus::Rejected.as_str(), "rejected");
    }

    /// Go `(*AccessMessage).String()` 精确对齐（common/log/access.go:32-59）。
    #[test]
    fn access_format_matches_go() {
        // 全字段：from {from} {status} {to} [{detour}] {reason} email: {email}
        let m = AccessMessage {
            from: "1.1.1.1:1234".into(),
            to: "tcp:2.2.2.2:443".into(),
            email: "u@e".into(),
            detour: "socks-in >> direct".into(),
            status: Some(AccessStatus::Accepted),
            reason: "ok".into(),
        };
        assert_eq!(
            m.format(),
            "from 1.1.1.1:1234 accepted tcp:2.2.2.2:443 [socks-in >> direct] ok email: u@e"
        );

        // 空字段逐段省略
        let m = AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            status: Some(AccessStatus::Rejected),
            ..Default::default()
        };
        assert_eq!(m.format(), "from 1.1.1.1 rejected tcp:2.2.2.2:443");

        // detour 无 inTag 时仅出站 tag
        let m = AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            detour: "direct".into(),
            status: Some(AccessStatus::Accepted),
            ..Default::default()
        };
        assert_eq!(m.format(), "from 1.1.1.1 accepted tcp:2.2.2.2:443 [direct]");

        // GH #366：status 缺省 = Go AccessStatus 零值空串，不是 "unknown"
        let m = AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            ..Default::default()
        };
        assert_eq!(m.format(), "from 1.1.1.1  tcp:2.2.2.2:443");
    }

    /// json 格式（Rust 扩展，字段名对齐 Go AccessMessage 小写）。
    #[test]
    fn access_json_contains_go_fields() {
        let m = AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            email: "u@e".into(),
            detour: "direct".into(),
            status: Some(AccessStatus::Accepted),
            reason: String::new(),
        };
        let j: serde_json::Value = serde_json::from_str(&m.to_json()).unwrap();
        assert_eq!(j["from"], "1.1.1.1");
        assert_eq!(j["to"], "tcp:2.2.2.2:443");
        assert_eq!(j["status"], "accepted");
        assert_eq!(j["detour"], "direct");
        assert_eq!(j["email"], "u@e");
        assert_eq!(j["reason"], "");
    }

    #[test]
    fn entry_format_with_switches_format() {
        let m = LogEntry::Access(AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            detour: "direct".into(),
            status: Some(AccessStatus::Accepted),
            ..Default::default()
        });
        assert_eq!(
            m.format_with(LogFormat::Console),
            "from 1.1.1.1 accepted tcp:2.2.2.2:443 [direct]"
        );
        let j: serde_json::Value = serde_json::from_str(&m.format_with(LogFormat::Json)).unwrap();
        assert_eq!(j["status"], "accepted");
    }

    /// File handler 按 LogFormat 输出 json 行。
    #[test]
    fn file_handler_writes_json_line() {
        let dir = std::env::temp_dir().join(format!("xray-log-json-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.json");
        let _ = std::fs::remove_file(&path);

        let h = FileHandler::with_format(path.to_string_lossy().into_owned(), LogFormat::Json);
        let entry = LogEntry::Access(AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            detour: "direct".into(),
            status: Some(AccessStatus::Accepted),
            ..Default::default()
        });
        h.write_line(log::Level::Info, "xray.access", &entry.format_with(LogFormat::Json));
        let content = std::fs::read_to_string(&path).unwrap();
        let j: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(j["detour"], "direct");
        assert_eq!(j["status"], "accepted");
        let _ = std::fs::remove_file(&path);
    }

    /// 4d7t：FileHandler Console 行带 Go `Ldate|Ltime|Lmicroseconds` 风格时间戳
    /// 前缀（`YYYY/MM/DD HH:MM:SS.ffffff `）；Json 行保持纯 JSON。
    #[test]
    fn file_handler_console_line_has_timestamp_prefix() {
        let dir = std::env::temp_dir().join(format!("xray-log-ts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let _ = std::fs::remove_file(&path);

        let h = FileHandler::with_format(path.to_string_lossy().into_owned(), LogFormat::Console);
        let entry = LogEntry::Access(AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            detour: "direct".into(),
            status: Some(AccessStatus::Accepted),
            ..Default::default()
        });
        h.write_line(log::Level::Info, "xray.access", &entry.format_with(LogFormat::Console));
        let content = std::fs::read_to_string(&path).unwrap();
        // 前缀形如 `2026/09/12 08:09:10.123456 `：10 位日期 + 空格 + 15 位时间 + 空格。
        let prefix = content.chars().take(27).collect::<String>();
        let (date, rest) = prefix.split_once(' ').expect("date part");
        assert_eq!(date.len(), 10, "date must be YYYY/MM/DD, got {date}");
        assert_eq!(date.matches('/').count(), 2);
        let (time, tail) = rest.split_once(' ').expect("time part");
        assert_eq!(time.len(), 15, "time must be HH:MM:SS.ffffff, got {time}");
        assert_eq!(tail, "", "timestamp prefix must end with a space");
        assert!(content.contains("from 1.1.1.1"), "message body must follow prefix");
        let _ = std::fs::remove_file(&path);
    }

    /// td44：rotate 后（外部 rename 删除原 inode + 创建新文件）下一次 handle 写入
    /// 新文件，旧文件不再追加。验证持锁 fd 在 inode 变化时正确 reopen。
    /// Windows 无稳定 inode API，FileHandler 走 per-write open 分支（见 handle
    /// 的 cfg(not(unix)) 分支），rotate 语义天然正确——测试无需在 Windows 跑。
    #[cfg(unix)]
    #[test]
    fn file_handler_rotate_reopens_on_inode_change() {
        let dir = std::env::temp_dir().join(format!("xray-log-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let _ = std::fs::remove_file(&path);

        let clock = Arc::new(MockClock::new());
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let h = FileHandler::new(path.to_string_lossy().into_owned())
            .with_clock(clock_dyn)
            .with_rotation_check_interval(Duration::from_secs(1));
        h.write_line(log::Level::Info, "xray", "[3] before-rotate");
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(before.contains("before-rotate"));

        // 模拟 rotate：rename 旧文件，再创建同 path 的新空文件
        let rotated = dir.join("access.log.1");
        std::fs::rename(&path, &rotated).unwrap();
        std::fs::write(&path, b"").unwrap();

        // GH #489：维护边界内不探测（无每行 metadata syscall），写仍落旧 fd。
        h.write_line(log::Level::Info, "xray", "[3] within-window");
        let rotated_content = std::fs::read_to_string(&rotated).unwrap();
        assert!(rotated_content.contains("within-window"), "{rotated_content}");

        // 越过检测上界后的下一行感知新 inode 并重开。
        clock.advance(Duration::from_secs(1));
        h.write_line(log::Level::Info, "xray", "[3] after-rotate");

        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("after-rotate"), "new entry must land in new file: {after}");
        assert!(!after.contains("within-window"), "window line belongs to old file: {after}");
        let rotated_content = std::fs::read_to_string(&rotated).unwrap();
        assert!(
            !rotated_content.contains("after-rotate"),
            "stale fd must not write to rotated inode: {rotated_content}"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&rotated);
    }

    /// GH #371：Unix 新建日志 0600（预检/写入/轮转重开同助手），已有文件权限不动。
    #[cfg(unix)]
    #[test]
    fn file_creation_uses_mode_0600_and_preserves_existing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("xray-log-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 预检路径创建 0600
        let preflight = dir.join("preflight.log");
        let creator = FileHandlerCreator;
        let handler = creator
            .create(
                LogType::File,
                &HandlerCreatorOptions {
                    path: preflight.to_string_lossy().into_owned(),
                    format: LogFormat::Console,
                },
            )
            .unwrap()
            .unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&preflight), 0o600, "preflight create must use 0600");
        handler.write_line(log::Level::Info, "xray", "line");
        assert_eq!(mode(&preflight), 0o600);

        // 已有文件 0644 不被加宽/收紧
        let existing = dir.join("existing.log");
        std::fs::write(&existing, b"").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let h = FileHandler::new(existing.to_string_lossy().into_owned());
        h.write_line(log::Level::Info, "xray", "line");
        assert_eq!(mode(&existing), 0o644, "existing file permissions must be preserved");

        // 轮转重开新建 replacement 同为 0600
        let recreated = dir.join("recreated.log");
        let rotated = dir.join("recreated.log.1");
        let h = FileHandler::new(recreated.to_string_lossy().into_owned())
            .with_rotation_check_interval(Duration::ZERO);
        h.write_line(log::Level::Info, "xray", "first");
        assert_eq!(mode(&recreated), 0o600);
        std::fs::rename(&recreated, &rotated).unwrap();
        h.write_line(log::Level::Info, "xray", "second");
        assert_eq!(mode(&recreated), 0o600, "reopen create must use 0600");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_format_contains_fields() {
        // 默认字段（空 server/error、elapsed=0）：仅 status + domain + result。
        let m = DnsLog {
            query: "A example.com".into(),
            domain: "example.com".into(),
            result: "1.2.3.4".into(),
            ..Default::default()
        };
        let s = m.format();
        // 默认 DnsStatus::Queried → "got answer:" prefix。
        assert!(s.contains("got answer:"), "status prefix missing: {s}");
        assert!(s.contains("example.com"));
        assert!(s.contains("1.2.3.4"));
        // elapsed=0 → 不出现耗时段。
        assert!(!s.contains("ms"), "elapsed=0 should omit elapsed: {s}");
    }

    #[test]
    fn dns_format_includes_server_elapsed_error() {
        // 全字段填充 → 验证 server/elapsed/error 三段都进入 output。
        let m = DnsLog {
            query: "A foo.com".into(),
            domain: "foo.com".into(),
            result: "9.9.9.9".into(),
            server: "google".into(),
            elapsed: std::time::Duration::from_millis(23),
            status: DnsStatus::Queried,
            error: Some("nxdomain".into()),
        };
        let s = m.format();
        assert!(s.starts_with("google got answer: foo.com -> [9.9.9.9]"), "{s}");
        assert!(s.contains("23ms"), "elapsed missing: {s}");
        assert!(s.ends_with("<nxdomain>"), "error trailing missing: {s}");
    }

    /// GH #372：控制台耗时按 Go `Duration.String()` 格式（亚毫秒保留、单位自适应、
    /// 去尾零）；0 省略。
    #[test]
    fn go_duration_string_matches_go_format() {
        assert_eq!(go_duration_string(std::time::Duration::from_micros(500)), "500µs");
        assert_eq!(go_duration_string(std::time::Duration::from_nanos(500)), "500ns");
        assert_eq!(go_duration_string(std::time::Duration::from_secs_f64(0.0015)), "1.5ms");
        assert_eq!(go_duration_string(std::time::Duration::from_secs(2)), "2s");
        assert_eq!(go_duration_string(std::time::Duration::from_secs_f64(1.234)), "1.234s");
        assert_eq!(go_duration_string(std::time::Duration::from_millis(1500)), "1.5s");
        assert_eq!(go_duration_string(std::time::Duration::ZERO), "0s");
    }

    /// GH #372 端到端：500µs 查询不再被毫秒截断吞掉耗时段。
    #[test]
    fn dns_format_preserves_sub_millisecond_elapsed() {
        let m = DnsLog {
            query: "A fast.com".into(),
            domain: "fast.com".into(),
            result: "1.1.1.1".into(),
            server: "cf".into(),
            elapsed: std::time::Duration::from_micros(500),
            status: DnsStatus::Queried,
            error: None,
        };
        let s = m.format();
        assert!(s.contains("500µs"), "sub-ms elapsed must survive: {s}");
    }

    #[test]
    fn dns_status_strings_match_go() {
        // Go `common/log/dns.go:46-48`：
        // DNSQueried = "got answer:"
        // DNSCacheHit = "cache HIT:"
        // DNSCacheOptimiste = "cache OPTIMISTE:"
        assert_eq!(DnsStatus::Queried.as_str(), "got answer:");
        assert_eq!(DnsStatus::CacheHit.as_str(), "cache HIT:");
        assert_eq!(DnsStatus::CacheOptimiste.as_str(), "cache OPTIMISTE:");
    }

    #[test]
    fn dns_format_cache_optimiste() {
        // 缓存过期优化路径使用不同前缀。
        let m = DnsLog {
            query: "A stale.com".into(),
            domain: "stale.com".into(),
            result: "10.0.0.1".into(),
            server: "cached".into(),
            status: DnsStatus::CacheOptimiste,
            elapsed: std::time::Duration::ZERO,
            error: Some("cached".into()),
        };
        let s = m.format();
        assert!(s.contains("cache OPTIMISTE:"), "{s}");
        assert!(s.contains("cached"));
    }

    #[test]
    fn dns_to_json_includes_all_fields() {
        let m = DnsLog {
            query: "A bar.com".into(),
            domain: "bar.com".into(),
            result: "8.8.8.8".into(),
            server: "cloudflare".into(),
            elapsed: std::time::Duration::from_millis(12),
            status: DnsStatus::CacheHit,
            error: Some("ttl=300".into()),
        };
        let j: serde_json::Value =
            serde_json::from_str(&m.to_json()).expect("DnsLog to_json must be valid JSON");
        assert_eq!(j["server"], "cloudflare");
        assert_eq!(j["elapsed_ms"], 12);
        assert_eq!(j["status"], "cache HIT:");
        assert_eq!(j["error"], "ttl=300");
        assert_eq!(j["domain"], "bar.com");
    }

    #[test]
    fn dns_to_json_omits_error_when_none() {
        let m = DnsLog::default();
        let j: serde_json::Value =
            serde_json::from_str(&m.to_json()).expect("DnsLog to_json must be valid JSON");
        assert!(j.get("error").is_none(), "error=None 应省略");
    }

    #[test]
    fn general_format_contains_severity_and_content() {
        let m = GeneralMessage { severity: SeverityLevel::Warning, content: "watch out".into() };
        let s = m.format();
        assert!(s.contains("watch out"));
    }

    /// GH #366：Go `GeneralMessage.String()` = `[<Severity enum name>] <content>`。
    #[test]
    fn general_format_uses_go_severity_names() {
        for (severity, name) in [
            (SeverityLevel::Unknown, "Unknown"),
            (SeverityLevel::Error, "Error"),
            (SeverityLevel::Warning, "Warning"),
            (SeverityLevel::Info, "Info"),
            (SeverityLevel::Debug, "Debug"),
            (SeverityLevel::Other(99), "99"),
        ] {
            let m = GeneralMessage { severity, content: "body".into() };
            assert_eq!(m.format(), format!("[{name}] body"));
        }
    }

    /// GH #366：Console 与 File 同用 Go 本地时间前缀（固定时钟/偏移）。
    #[test]
    fn console_handler_applies_go_local_timestamp_prefix() {
        let clock = Arc::new(MockClock::new());
        clock.advance(Duration::new(TS_UNIX_SECS, 500_000_000));
        let h = ConsoleHandler::new(LogFormat::Console)
            .with_clock(clock)
            .with_local_offset(Arc::new(|_| 28_800));
        assert_eq!(
            h.timestamped_line("[Warning] body"),
            "2026/06/16 04:30:05.500000 [Warning] body"
        );
        let json = ConsoleHandler::new(LogFormat::Json);
        assert_eq!(json.timestamped_line("{\"a\":1}"), "{\"a\":1}");
    }

    #[test]
    fn entry_format_dispatches() {
        let a = LogEntry::Access(AccessMessage::default());
        let d = LogEntry::Dns(DnsLog::default());
        let g = LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Info,
            content: "x".into(),
        });
        assert!(!a.format().is_empty());
        assert!(!d.format().is_empty());
        assert!(g.format().contains("x"));
    }

    #[test]
    fn registry_register_then_create() {
        let h = CapturingHandler::new();
        let r = registry_with_console(h);
        let created = r.create(LogType::Console, &HandlerCreatorOptions::default()).unwrap();
        assert!(created.is_some());
    }

    #[test]
    fn registry_duplicate_register_rejected() {
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(NoneHandlerCreator)).unwrap();
        let err = r.register(LogType::Console, Arc::new(NoneHandlerCreator)).unwrap_err();
        assert!(matches!(err, LogError::DuplicateHandlerCreator(LogType::Console)));
    }

    /// GH #374：同一 Arc 重复注册幂等；显式 replace 对齐 Go 赋值语义；
    /// 已取得的快照在 replace 后仍用旧代 creator。
    #[test]
    fn registry_replace_and_snapshot_semantics() {
        let old_handler = CapturingHandler::new();
        let old_capture = old_handler.clone();
        let new_handler = CapturingHandler::new();
        let new_capture = new_handler.clone();
        let r = HandlerCreatorRegistry::new();
        let old_creator: Arc<dyn HandlerCreator> = Arc::new(FixedCreator { handler: old_handler });
        r.register(LogType::Console, Arc::clone(&old_creator)).unwrap();
        let g1 = r.generation();
        r.register(LogType::Console, old_creator).expect("same Arc re-register is idempotent");
        assert_eq!(r.generation(), g1, "idempotent re-register must not bump generation");

        let snapshot = r.snapshot();
        r.replace(LogType::Console, Arc::new(FixedCreator { handler: new_handler }));
        assert!(r.generation() > g1, "replace bumps generation");

        snapshot
            .create(LogType::Console, &HandlerCreatorOptions::default())
            .unwrap()
            .unwrap()
            .write_line(log::Level::Info, "xray", "snapshot");
        r.create(LogType::Console, &HandlerCreatorOptions::default()).unwrap().unwrap().write_line(
            log::Level::Info,
            "xray",
            "current",
        );
        assert_eq!(old_capture.snapshot(), vec!["snapshot".to_string()]);
        assert_eq!(new_capture.snapshot(), vec!["current".to_string()]);
    }

    /// GH #370：非 File 类型（Event/未注册 creator）错误同样 fail-fast。
    #[test]
    fn instance_start_propagates_non_file_creator_failure() {
        let registry = HandlerCreatorRegistry::new();
        register_default_creators(&registry).unwrap();
        let cfg = LogConfig { access_log_type: LogType::Event, ..LogConfig::default() };
        let inst = LogInstance::new(cfg).unwrap();
        let err = inst.start(&registry).expect_err("Event access creator missing must fail");
        assert!(matches!(err, LogError::NoHandlerCreator(LogType::Event)), "{err}");
        assert!(!inst.is_active());

        let cfg = LogConfig { error_log_type: LogType::Event, ..LogConfig::default() };
        let inst = LogInstance::new(cfg).unwrap();
        let err = inst.start(&registry).expect_err("Event error creator missing must fail");
        assert!(matches!(err, LogError::NoHandlerCreator(LogType::Event)), "{err}");
        assert!(!inst.is_active());
    }

    /// GH #370：error creator 失败时释放已创建的 access handler 且不发布状态。
    #[test]
    fn instance_start_rolls_back_first_handler_when_second_creator_fails() {
        struct DropTrackingHandler {
            drops: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Drop for DropTrackingHandler {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Relaxed);
            }
        }
        impl LogHandler for DropTrackingHandler {
            fn write_line(&self, _level: log::Level, _target: &str, _line: &str) {}
        }
        struct FailingCreator;
        impl HandlerCreator for FailingCreator {
            fn create(
                &self,
                _log_type: LogType,
                _options: &HandlerCreatorOptions,
            ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
                Err(LogError::HandlerCreate("boom".into()))
            }
        }

        struct DropTrackingCreator {
            drops: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl HandlerCreator for DropTrackingCreator {
            fn create(
                &self,
                _log_type: LogType,
                _options: &HandlerCreatorOptions,
            ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
                Ok(Some(Arc::new(DropTrackingHandler { drops: Arc::clone(&self.drops) })))
            }
        }

        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let registry = HandlerCreatorRegistry::new();
        registry
            .register(LogType::Console, Arc::new(DropTrackingCreator { drops: Arc::clone(&drops) }))
            .unwrap();
        registry.register(LogType::File, Arc::new(FailingCreator)).unwrap();
        let cfg = LogConfig {
            access_log_type: LogType::Console,
            error_log_type: LogType::File,
            error_log_path: "unused-because-creator-fails".into(),
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        let err = inst.start(&registry).expect_err("error creator failure must propagate");
        assert!(format!("{err}").contains("boom"), "{err}");
        assert!(!inst.is_active());
        assert_eq!(drops.load(Relaxed), 1, "first candidate handler must be dropped");
    }

    /// GH #370：Console/None/File 的 creator Err 一律上抛（不再仅 File 上抛、
    /// 非 File 降级 warn 后继续启动）。
    #[test]
    fn instance_start_propagates_creator_error_for_console_none_and_file() {
        struct FailingCreator;
        impl HandlerCreator for FailingCreator {
            fn create(
                &self,
                _log_type: LogType,
                _options: &HandlerCreatorOptions,
            ) -> Result<Option<Arc<dyn LogHandler>>, LogError> {
                Err(LogError::HandlerCreate("custom creator failure".into()))
            }
        }

        for log_type in [LogType::Console, LogType::None, LogType::File] {
            let registry = HandlerCreatorRegistry::new();
            registry.register(log_type, Arc::new(FailingCreator)).unwrap();
            if log_type != LogType::None {
                registry.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
            }
            let cfg = LogConfig { error_log_type: log_type, ..LogConfig::default() };
            let inst = LogInstance::new(cfg).unwrap();
            let err = inst.start(&registry).expect_err("creator error must propagate");
            assert!(
                matches!(&err, LogError::HandlerCreate(msg) if msg == "custom creator failure"),
                "log_type={log_type:?}: {err}"
            );
            assert!(!inst.is_active(), "log_type={log_type:?}: failed start must stay inactive");
        }
    }

    #[test]
    fn registry_create_unknown_returns_err() {
        let r = HandlerCreatorRegistry::new();
        let err = match r.create(LogType::Event, &HandlerCreatorOptions::default()) {
            Err(e) => e,
            Ok(_) => panic!("expected Err"),
        };
        assert!(matches!(err, LogError::NoHandlerCreator(LogType::Event)));
    }

    #[test]
    fn none_creator_returns_none_handler() {
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
        let h = r.create(LogType::None, &HandlerCreatorOptions::default()).unwrap();
        assert!(h.is_none());
    }

    #[test]
    fn instance_start_marks_active() {
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(NoneHandlerCreator)).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
        assert!(!inst.is_active());
        inst.start(&r).unwrap();
        assert!(inst.is_active());
    }

    #[test]
    fn instance_start_twice_is_noop() {
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(NoneHandlerCreator)).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
        inst.start(&r).unwrap();
        inst.start(&r).unwrap();
        assert!(inst.is_active());
    }

    #[test]
    fn instance_close_clears_active() {
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(NoneHandlerCreator)).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
        inst.start(&r).unwrap();
        inst.close();
        assert!(!inst.is_active());
    }

    #[test]
    fn instance_close_twice_is_noop() {
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        inst.close();
        inst.close();
        assert!(!inst.is_active());
    }

    #[test]
    fn instance_handle_when_inactive_is_dropped() {
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        let entry = LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Error,
            content: "x".into(),
        });
        inst.handle(&entry); // not active → dropped
    }

    #[test]
    fn instance_handle_access_routes_to_handler() {
        let h = CapturingHandler::new();
        let snap = h.clone();

        // 自定义 registry 直接返回 capturing handler
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();

        let cfg = LogConfig { access_log_type: LogType::Console, ..LogConfig::default() };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();

        let entry =
            LogEntry::Access(AccessMessage { from: "1.1.1.1".into(), ..Default::default() });
        inst.handle(&entry);
        let s = snap.snapshot();
        assert_eq!(s.len(), 1);
        assert!(s[0].contains("1.1.1.1"));
    }

    #[test]
    fn instance_handle_dns_disabled_drops() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();

        let cfg = LogConfig {
            access_log_type: LogType::Console,
            enable_dns_log: false,
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();
        inst.handle(&LogEntry::Dns(DnsLog { query: "q".into(), ..Default::default() }));
        assert!(snap.snapshot().is_empty());
    }

    #[test]
    fn instance_handle_dns_enabled_routes() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();

        let cfg = LogConfig {
            access_log_type: LogType::Console,
            enable_dns_log: true,
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();
        inst.handle(&LogEntry::Dns(DnsLog { query: "Q".into(), ..Default::default() }));
        assert_eq!(snap.snapshot().len(), 1);
    }

    #[test]
    fn instance_handle_general_below_level_drops() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();

        let cfg = LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Error, // 只记 Error
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();

        inst.handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Debug, // Debug > Error，被丢弃
            content: "ignored".into(),
        }));
        assert!(snap.snapshot().is_empty());
    }

    #[test]
    fn instance_handle_general_at_level_routes() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();

        let cfg = LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Warning,
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();

        inst.handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Warning,
            content: "kept".into(),
        }));
        assert_eq!(snap.snapshot().len(), 1);
    }

    /// 字段级 IP 掩码经通道分发后仍生效（P1-10-b：MaskingHandler 掩码逻辑
    /// 前移到 LogInstance::handle，断言口径不变）。
    #[test]
    fn instance_applies_field_mask_on_channel_path() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();

        let cfg = LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Debug, // Info 不得被级别门滤掉
            ..LogConfig::default()
        };
        // mask4=0：IPv4 全掩码（等价旧 MaskingHandler::new(h, 0, 128)）。
        let inst = LogInstance::new_with_mask(cfg, 0, 128);
        inst.start(&r).unwrap();

        inst.handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Info,
            content: "from 192.168.1.1".into(),
        }));
        let s = snap.snapshot();
        assert!(s[0].contains("[Masked IPv4]"));
        assert!(!s[0].contains("192.168.1.1"));
    }

    /// 32/128 全宽直通不掩码（等价旧 MaskingHandler::new(h, 32, 128)）。
    #[test]
    fn instance_no_mask_passthrough() {
        let h = CapturingHandler::new();
        let snap = h.clone();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();

        let cfg = LogConfig {
            error_log_type: LogType::Console,
            error_log_level: SeverityLevel::Debug,
            ..LogConfig::default()
        };
        let inst = LogInstance::new_with_mask(cfg, 32, 128);
        inst.start(&r).unwrap();

        inst.handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Info,
            content: "from 192.168.1.1".into(),
        }));
        let s = snap.snapshot();
        assert!(s[0].contains("192.168.1.1"));
    }

    #[test]
    fn restart_close_then_start() {
        let h = CapturingHandler::new();
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: h })).unwrap();
        r.register(LogType::None, Arc::new(NoneHandlerCreator)).unwrap();
        let cfg = LogConfig::default();
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();
        assert!(inst.is_active());
        inst.restart(&r).unwrap();
        assert!(inst.is_active());
    }

    #[test]
    fn instance_new_invalid_mask_returns_err() {
        let cfg = LogConfig {
            mask_address: "7+64".into(), // ipv4 mask 不整除 8
            ..LogConfig::default()
        };
        let r = LogInstance::new(cfg);
        assert!(r.is_err());
    }

    #[test]
    fn instance_mask_getters_expose_parsed() {
        let cfg = LogConfig { mask_address: "half".into(), ..LogConfig::default() };
        let inst = LogInstance::new(cfg).unwrap();
        assert_eq!(inst.mask4(), 16);
        assert_eq!(inst.mask6(), 32);
    }

    // 确保关键类型 Send + Sync
    fn _assert<T: Send + Sync>() {}

    #[test]
    fn types_are_send_sync() {
        _assert::<HandlerCreatorRegistry>();
        _assert::<LogInstance>();
        _assert::<Arc<dyn LogHandler>>();
        _assert::<Arc<dyn HandlerCreator>>();
    }

    /// P1-10-b 契约验收①：三通道不串道——Access/Dns/General 各自落到对应
    /// 通道（target 与行文本 = 改前快照逐字口径：General 裸 content、
    /// Access/Dns 走 format_with）。
    #[test]
    fn instance_channels_route_without_crosstalk() {
        /// 记录 (target, line) 的共享 handler（access/error 槽共用，按 target 区分通道）。
        struct RecordingHandler {
            lines: Mutex<Vec<(String, String)>>,
        }

        impl LogHandler for RecordingHandler {
            fn write_line(&self, _level: log::Level, target: &str, line: &str) {
                self.lines.lock().push((target.to_string(), line.to_string()));
            }
        }

        let recorder = Arc::new(RecordingHandler { lines: Mutex::new(Vec::new()) });
        let r = HandlerCreatorRegistry::new();
        r.register(LogType::Console, Arc::new(FixedCreator { handler: recorder.clone() })).unwrap();

        let cfg = LogConfig {
            access_log_type: LogType::Console,
            error_log_type: LogType::Console,
            enable_dns_log: true,
            error_log_level: SeverityLevel::Debug,
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        inst.start(&r).unwrap();

        inst.handle(&LogEntry::Access(AccessMessage {
            from: "1.1.1.1".into(),
            to: "tcp:2.2.2.2:443".into(),
            status: Some(AccessStatus::Accepted),
            ..Default::default()
        }));
        inst.handle(&LogEntry::Dns(DnsLog {
            domain: "d.io".into(),
            result: "9.9.9.9".into(),
            ..Default::default()
        }));
        inst.handle(&LogEntry::General(GeneralMessage {
            severity: SeverityLevel::Warning,
            content: "G-CONTENT".into(),
        }));

        let lines = recorder.lines.lock().clone();
        assert_eq!(
            lines,
            vec![
                ("xray.access".to_string(), "from 1.1.1.1 accepted tcp:2.2.2.2:443".to_string()),
                ("xray.dns".to_string(), "got answer: d.io -> [9.9.9.9]".to_string()),
                ("xray".to_string(), "[Warning] G-CONTENT".to_string()),
            ],
            "三事件各进对应通道，target/行文本逐字 = 改前 ConsoleHandler 口径: {lines:?}"
        );
    }

    /// bd sex3y 验收：写失败**可见**——路径不可写在装配期直接 Err（Go
    /// `CreateFileLogWriter` 同义），不再「照常启动 + 只 dropped+=1」。
    #[test]
    fn instance_unwritable_file_log_fails_at_start() {
        let bad = std::env::temp_dir()
            .join(format!("p110-no-such-dir-{}", std::process::id()))
            .join("a.log");
        let _ = std::fs::remove_dir_all(bad.parent().expect("有父目录"));
        let cfg = LogConfig {
            access_log_type: LogType::File,
            access_log_path: bad.to_string_lossy().into_owned(),
            ..LogConfig::default()
        };
        let inst = LogInstance::new(cfg).unwrap();
        let r = HandlerCreatorRegistry::new();
        register_default_creators(&r).unwrap();
        let err = inst.start(&r).expect_err("不可写路径必须在启动期失败");
        assert!(format!("{err}").contains("cannot open log file"), "错误必须点明打不开文件: {err}");
        assert!(!inst.is_active(), "启动失败不得置 active");
    }

    // —— GH #365：文件日志时间戳走宿主本地时区（注入式偏移，测试确定性）——

    use std::time::Duration;

    use skeleton::clock::MockClock;

    /// 测试锚点：UTC 2026/06/15 20:30:05.500000（unix 秒，python datetime 复核）。
    const TS_UNIX_SECS: u64 = 1_781_555_405;

    /// 固定偏移注入（UTC+8）：前缀反映本地日/时，UTC 20:30 → 次日 04:30
    /// （跨日边界）；MockClock 冻结事件时刻，亚毫秒精度保留（issue #372）。
    #[test]
    fn file_handler_console_prefix_uses_injected_local_offset() {
        let dir = std::env::temp_dir().join(format!("xray-log-tz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("local.log");
        let _ = std::fs::remove_file(&path);

        let clock = Arc::new(MockClock::new());
        clock.advance(Duration::new(TS_UNIX_SECS, 500_000_000));
        let h = FileHandler::with_format(path.to_string_lossy().into_owned(), LogFormat::Console)
            .with_clock(clock)
            .with_local_offset(Arc::new(|_at| 28_800));
        h.write_line(log::Level::Info, "xray", "[I] body");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.starts_with("2026/06/16 04:30:05.500000 [I] body"),
            "local offset must shift date across the day boundary: {content}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// UTC 兼容路径：注入 0 偏移 = 改前 UTC 输出逐字保持（Go 格式串不变，
    /// 尾随空格在）；epoch 前时刻钳回 epoch（同改前 pre-epoch 语义）。
    #[test]
    fn log_timestamp_prefix_offset_zero_matches_utc_layout() {
        let t = UNIX_EPOCH + Duration::new(TS_UNIX_SECS, 500_000_000);
        assert_eq!(log_timestamp_prefix(t, 0), "2026/06/15 20:30:05.500000 ");
        assert_eq!(log_timestamp_prefix(UNIX_EPOCH, -1), "1970/01/01 00:00:00.000000 ");
    }

    /// DST 类边界：同一事件时刻、两个合法偏移（纽约 EDT −4h / EST −5h）各自
    /// 产出对应本地时间；偏移只作用于格式化层，事件瞬时值/排序不受影响。
    #[test]
    fn log_timestamp_prefix_applies_dst_style_offsets() {
        let t = UNIX_EPOCH + Duration::new(TS_UNIX_SECS, 500_000_000);
        assert_eq!(log_timestamp_prefix(t, -14_400), "2026/06/15 16:30:05.500000 ");
        assert_eq!(log_timestamp_prefix(t, -18_000), "2026/06/15 15:30:05.500000 ");
    }

    /// 生产偏移解析器（FFI 路径）的健全性：注入时刻的偏移必须落在合法时区
    /// 范围（±14h，最东 Kiribati / 最西 Baker Island）内——抓 FFI 换算错误
    /// （秒/100ns 混淆、1601 epoch 差漏算等）这类消费方可见的 bug；UTC 宿主
    /// 返回 0 同样在范围内。时刻走 MockClock（713x6 钟面唯一源纪律）。
    #[test]
    fn host_local_offset_stays_in_sane_range() {
        let clock = MockClock::new();
        clock.advance(Duration::new(TS_UNIX_SECS, 500_000_000));
        let off = host_local_offset(clock.now_system());
        assert!((-50_400..=50_400).contains(&off), "host offset must be within ±14h, got {off}s");
    }
}
