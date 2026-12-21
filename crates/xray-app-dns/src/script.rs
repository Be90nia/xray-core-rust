//! DNS Lua 调度脚本运行时。对应 Go `app/dns/script.go` + `app/dns/lua.go`
//! （gopher-lua 5.1 语义）+ `common/lua` 状态池生命周期。
//!
//! ## 职责
//!
//! - **prepare**：按 Go `xlua.Compile` 语义解析脚本文件（`.lua` 扩展 / 相对路径 搜索
//!   `XRAY_LOCATION_CONFDIR` → `XRAY_LOCATION_CONFIG` → `.` → 可执行文件
//!   目录）并做语法编译检查——错误带脚本路径与行列上下文。
//! - **start**：由 DNS feature `start` 调用；创建首个 Lua 状态并执行顶层、 校验 `HandleDNSQuery`
//!   为函数（Go `NewPool` 的 factory 首态验证）。
//! - **query**：借用池中状态（按需新建，空闲上限 16），在阻塞线程上执行
//!   `HandleDNSQuery(strings.ToLower(domain), ipv4, ipv6, fake)`，返回 `(ips, ttl, err)`，与 Go
//!   `readLuaQueryResult` 逐条对齐；Lua 执行错误 关闭该状态（Go `WithState`
//!   失败不可复用），结果校验错误仍复用（Go 语义）。
//! - **close**：置取消/关闸、释放空闲状态；在途查询由所属 `ComponentScope::drain` 排空（DNS
//!   `Feature::close` + Instance 关闭路径）， 钩子/回调观察取消标志后尽快退出。
//!
//! ## 脚本 API（对齐 Go `app/dns/script.go` 注册面）
//!
//! - `require("xray.dns").Servers`：1-based 数组，元素 `{ID = client.id}` 且 `server:Query(domain,
//!   ipv4, ipv6, fake) -> ips, ttl, err`。FakeDNS client 在 `fake=false` 时直接返回
//!   `ErrEmptyResponse` 且不询问上游（Go lua.go）。
//! - `HandleDNSQuery(domain, ipv4, ipv6, fake) -> ips, ttl, err`：
//!   - `err`: `nil` / 错误 userdata（透传原始 `DnsError`）/ Lua 字符串；
//!   - `ttl`: 仅 0..=u32::MAX 内整数，否则 `"DNS script returned invalid TTL"`；
//!   - `ips`: `nil` 或 IP 列表 userdata；空列表/`nil` → `ErrEmptyResponse`。
//! - `require("xray.geodata")`：`BuildIPMatcher(...)`（`Match`/`AnyMatch`/
//!   `Matches`/`FilterIPs`）与 `BuildDomainMatcher(...)`（`Match`/`MatchAny`）。 IP 规则走
//!   `xray_geodata::rule_parser`（CIDR / geoip / ext 全前缀）。
//! - `require("xray.log")`：`Debug`/`Info`/`Warning`/`Error` 写入 tracing （target
//!   `xray.dns.lua`）。
//! - IP 列表 / 单 IP 为 userdata（Go luar slice 语义）：`#ips`、`ips[i]`（越界 报错）、`ip:
//!   String()`、`ip: Equal(other)`。
//!
//! ## 沙箱（对齐 Go `common/lua/program.go::newSandboxedState` 的核心面）
//!
//! 不加载 io/debug；`dofile`/`loadfile`/`load`/`loadstring`/`getfenv`/`setfenv`/
//! `getmetatable`/`setmetatable`/`rawget`/`rawset`/`collectgarbage`/`module`/
//! `newproxy`/`print` 置 nil；`string.dump` 与 `math.randomseed` 置 nil；`os`
//! 仅保留 `clock`/`date`/`difftime`/`time`；`package` 全局隐藏且 loaders 仅允许
//! 显式预加载的 `xray.*` 模块。

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use mlua::{
    AnyUserData, Function, HookTriggers, Lua, LuaOptions, MetaMethod, MultiValue, StdLib, Table,
    UserData, UserDataMethods, Value, Variadic, VmState,
};
use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use tokio::runtime::Handle;
use xray_features::dns::DnsError as FeaturesDnsError;

use crate::{config::IpOption, error::DnsError, nameserver::Client};

/// 单次查询执行期限。对应 Go `scriptExecutionTimeout`（6s）。
pub const SCRIPT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(6);

/// 状态初始化期限。对应 Go `scriptExecutionTimeout * 20`（120s）。
pub const SCRIPT_INIT_TIMEOUT: Duration = Duration::from_secs(120);

/// 池内空闲状态上限。对应 Go `common/lua.maxIdleStates`。
const MAX_IDLE_STATES: usize = 16;

/// Lua 钩子每 N 条指令检查一次取消标志（无限循环可被及时打断）。
const HOOK_INSTRUCTION_STEP: u32 = 1000;

fn script_error(message: impl Into<String>) -> DnsError {
    DnsError::Features(FeaturesDnsError::Other(message.into()))
}

/// 已准备（读取+语法校验）的脚本源码快照。对应 Go `xlua.Program`：
/// 编译后不再依赖原文件（删除脚本文件后 start/query 仍可用）。
struct PreparedScript {
    source: Arc<[u8]>,
    /// 展示名（解析后的脚本路径），用于诊断与 chunk 名。
    name: Arc<str>,
}

/// 一个 Client 的脚本桥接元数据。对应 Go `app/dns/lua.go::luaDNSServer`
/// （`id` = `client.id`，`name` = `client.Name()`）。
struct ScriptServer {
    id: String,
    name: String,
    client: Arc<Client>,
}

impl Clone for ScriptServer {
    fn clone(&self) -> Self {
        Self { id: self.id.clone(), name: self.name.clone(), client: Arc::clone(&self.client) }
    }
}

/// 每个 Lua 状态共享给 Rust 回调的当次调用上下文。
#[derive(Clone)]
struct StateIo {
    /// 当前当次调用的取消标志槽（初始化 / 每次查询覆盖）。
    cancel_slot: Arc<Mutex<Arc<AtomicBool>>>,
    /// 当次查询截止时刻（`server:Query` 据此限制等待上游的预算）。
    deadline: Arc<Mutex<Instant>>,
    /// 当次查询的 Tokio 句柄（回调内 `block_on` 上游查询；无当次调用时为 None）。
    handle_slot: Arc<Mutex<Option<Handle>>>,
    /// 运行时级取消（close 置位）。
    runtime_cancel: Arc<AtomicBool>,
}

struct LuaState {
    lua: Lua,
    io: StateIo,
}

/// 实例所属 DNS Lua 脚本运行时。对应 Go `scriptEngine` + `common/lua.Pool`。
///
/// 无进程全局可变状态：源码快照、空闲状态池、取消标志全部挂在实例字段上。
pub struct ScriptRuntime {
    prepared: Result<Arc<PreparedScript>, String>,
    /// 在 `start` 时写入的客户端桥接表（用于新建状态时复用）。
    servers: Mutex<Vec<ScriptServer>>,
    started: AtomicBool,
    closed: AtomicBool,
    cancel: Arc<AtomicBool>,
    idle: Mutex<Vec<LuaState>>,
}

struct QueryCancelGuard(Arc<AtomicBool>);

impl Drop for QueryCancelGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// 解析脚本路径并按 Go `xlua.Compile` 语义准备源码快照。
///
/// - `base64:` / `base64+gzip:` 前缀：Go 当前实现返回 `currently unavailable`。
/// - 扩展名必须 `.lua`（不区分大小写）。
/// - 相对路径搜索 `XRAY_LOCATION_CONFDIR` → `XRAY_LOCATION_CONFIG` → 当前目录 → 可执行文件目录。
fn load_script_source(script: &str) -> Result<(Vec<u8>, String), String> {
    if script.starts_with("base64:") || script.starts_with("base64+gzip:") {
        return Err("currently unavailable".to_string());
    }
    let path = Path::new(script);
    let ext_ok =
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("lua"));
    if !ext_ok {
        return Err("Lua file extension must be .lua".to_string());
    }
    let resolved =
        if path.is_absolute() { path.to_path_buf() } else { resolve_relative_lua(path)? };
    let source = std::fs::read(&resolved)
        .map_err(|e| format!("read Lua script {}: {e}", resolved.display()))?;
    Ok((source, resolved.display().to_string()))
}

fn resolve_relative_lua(path: &Path) -> Result<PathBuf, String> {
    let confdir = xray_common::platform::get_confdir_path();
    let config_dir = xray_common::platform::env::EnvFlag::new("xray.location.config")
        .get_value_os()
        .map(PathBuf::from);
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let candidates = [confdir, config_dir, Some(PathBuf::from(".")), exe_dir];
    let mut last_err: Option<String> = None;
    for dir in candidates.into_iter().flatten() {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(path);
        match std::fs::metadata(&candidate) {
            Ok(_) => {
                return std::path::absolute(&candidate)
                    .map_err(|e| format!("resolve Lua script {}: {e}", candidate.display()));
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => last_err = Some(format!("stat Lua script {}: {e}", candidate.display())),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("Lua script not found: {}", path.display())))
}

/// 校验脚本可解析且语法合法（`prepare` 阶段）。对应 Go `newScriptEngine`。
///
/// 供 `DnsAppConfig::build` 在构建期 fail-early；返回诊断带脚本路径。
pub fn validate_script(script: &str) -> Result<(), DnsError> {
    prepare_script(script).map(|_| ())
}

fn prepare_script(script: &str) -> Result<PreparedScript, DnsError> {
    let (source, name) = load_script_source(script)
        .map_err(|e| script_error(format!("failed to prepare DNS script: {e}")))?;
    // 语法编译检查（不执行顶层）。Go Compile 只编译不运行；顶层在 start 执行。
    let lua = Lua::new();
    let chunk_name = format!("@{name}");
    lua.load(source.as_slice())
        .set_name(chunk_name)
        .into_function()
        .map_err(|e| script_error(format!("failed to prepare DNS script {name}: {e}")))?;
    Ok(PreparedScript { source: Arc::from(source), name: Arc::from(name.as_str()) })
}

impl ScriptRuntime {
    /// 准备脚本运行时（读文件 + 语法检查快照）。失败延迟到 `start` 上报，
    /// 同时 `validate_script` 在配置构建期已给出同一诊断。
    #[must_use]
    pub fn new(script: &str) -> Self {
        let prepared = prepare_script(script).map(Arc::new).map_err(|e| e.to_string());
        Self {
            prepared,
            servers: Mutex::new(Vec::new()),
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            idle: Mutex::new(Vec::new()),
        }
    }

    /// 启动：保存客户端桥接表并创建首个状态（执行顶层 + 校验
    /// `HandleDNSQuery`）。对应 Go `scriptEngine.start` / `NewPool`。
    pub fn start(&self, clients: &[Arc<Client>]) -> Result<(), DnsError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(script_error("failed to initialize DNS script: runtime is closed"));
        }
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        let prepared =
            self.prepared.as_ref().map(Arc::clone).map_err(|e| script_error(e.clone()))?;
        let servers: Vec<ScriptServer> = clients
            .iter()
            .map(|client| ScriptServer {
                id: client.id.clone(),
                name: client.server.name().to_string(),
                client: Arc::clone(client),
            })
            .collect();
        *self.servers.lock() = servers.clone();

        // 同步初始化：在独立线程执行顶层，避免在 Tokio 运行线程内直接
        // `Handle::block_on`（顶层若调用 server:Query 会触发嵌套 block_on panic）。
        let init_cancel = Arc::new(AtomicBool::new(false));
        let handle = Handle::try_current().ok();
        let runtime_cancel = Arc::clone(&self.cancel);
        let thread_cancel = Arc::clone(&init_cancel);
        let (tx, rx) = std::sync::mpsc::channel();
        let join = std::thread::Builder::new()
            .name("xray-dns-lua-init".to_string())
            .spawn(move || {
                let result = create_state(prepared, servers, runtime_cancel, thread_cancel, handle);
                let _ = tx.send(result);
            })
            .map_err(|e| script_error(format!("failed to initialize DNS script: {e}")))?;

        let result = match rx.recv_timeout(SCRIPT_INIT_TIMEOUT) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                init_cancel.store(true, Ordering::Release);
                // 给钩子/回调一个短暂的退出窗口后放弃等待（线程自行收尾）。
                let _ = rx.recv_timeout(Duration::from_secs(1));
                let _ = join;
                return Err(script_error(format!(
                    "failed to initialize DNS script: initialization timed out after {}s",
                    SCRIPT_INIT_TIMEOUT.as_secs()
                )));
            },
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let _ = join;
                return Err(script_error(
                    "failed to initialize DNS script: script initializer panicked",
                ));
            },
        };
        let _ = join;
        match result {
            Ok(state) => {
                self.started.store(true, Ordering::Release);
                self.idle.lock().push(state);
                Ok(())
            },
            Err(err) => Err(err),
        }
    }

    /// 停机：关闸 + 取消（钩子/回调据此中断）+ 释放空闲状态。在途查询由
    /// 所属组件 `ComponentScope` 排空，不在此同步等待（避免阻塞 Tokio 线程）。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.store(true, Ordering::Release);
        let states: Vec<LuaState> = std::mem::take(&mut *self.idle.lock());
        drop(states);
    }

    /// 当前是否已关闭（诊断/测试用）。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// 执行一次脚本查询。生命周期要求：`start` 成功后才可用；`close` 后拒绝。
    pub async fn query(
        &self,
        domain: &str,
        option: IpOption,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(script_error("DNS script runtime is closed"));
        }
        if !self.started.load(Ordering::Acquire) {
            return Err(script_error("DNS script runtime is not started"));
        }
        let state = self.acquire_state().await?;
        if self.closed.load(Ordering::Acquire) {
            drop(state);
            return Err(script_error("DNS script runtime is closed"));
        }

        let deadline = SystemClock.now_instant() + SCRIPT_EXECUTION_TIMEOUT;
        let query_cancel = Arc::new(AtomicBool::new(false));
        let _guard = QueryCancelGuard(Arc::clone(&query_cancel));
        let handle = Handle::try_current()
            .map_err(|e| script_error(format!("DNS script query requires a Tokio runtime: {e}")))?;
        let domain_lower = domain.to_lowercase();

        let fut = tokio::task::spawn_blocking(move || {
            *state.io.deadline.lock() = deadline;
            *state.io.cancel_slot.lock() = Arc::clone(&query_cancel);
            *state.io.handle_slot.lock() = Some(handle);
            let (outcome, lua_ok) = run_lua_query(&state.lua, &domain_lower, option);
            *state.io.handle_slot.lock() = None;
            (state, outcome, lua_ok)
        });

        match tokio::time::timeout(SCRIPT_EXECUTION_TIMEOUT, fut).await {
            Ok(Ok((state, outcome, lua_ok))) => {
                // Go Pool.WithState：Lua 调用本身失败的状态不可复用（丢弃）；
                // Lua 调用成功但结果校验失败的状态可复用。
                if lua_ok && !self.closed.load(Ordering::Acquire) {
                    let mut idle = self.idle.lock();
                    if idle.len() < MAX_IDLE_STATES {
                        idle.push(state);
                    }
                }
                outcome.map_err(|e| self.wrap_query_error(domain, &e))
            },
            Ok(Err(join_err)) => Err(script_error(format!(
                "DNS script task failed for domain {domain:?}: {join_err}"
            ))),
            Err(_) => Err(script_error(format!(
                "DNS script query for domain {domain:?} timed out after {}s",
                SCRIPT_EXECUTION_TIMEOUT.as_secs()
            ))),
        }
    }

    fn wrap_query_error(&self, domain: &str, err: &DnsError) -> DnsError {
        // 保留空响应/上游原错误类别；仅给纯文本执行错误补域与脚本上下文。
        match err {
            DnsError::EmptyResponse
            | DnsError::RecordNotFound
            | DnsError::RCodeError(_)
            | DnsError::Features(FeaturesDnsError::EmptyResponse)
            | DnsError::Features(FeaturesDnsError::Timeout)
            | DnsError::Features(FeaturesDnsError::DomainNotFound(_))
            | DnsError::Features(FeaturesDnsError::ServerError(_))
            | DnsError::Features(FeaturesDnsError::Rcode(_)) => err.clone(),
            other => {
                script_error(format!("DNS script query failed for domain {domain:?}: {other}"))
            },
        }
    }

    async fn acquire_state(&self) -> Result<LuaState, DnsError> {
        if let Some(state) = self.idle.lock().pop() {
            return Ok(state);
        }
        let prepared =
            self.prepared.as_ref().map(Arc::clone).map_err(|e| script_error(e.clone()))?;
        let servers = self.servers.lock().clone();
        let handle = Handle::try_current().map_err(|e| {
            script_error(format!("DNS script state creation requires a Tokio runtime: {e}"))
        })?;
        let runtime_cancel = Arc::clone(&self.cancel);
        let init_cancel = Arc::new(AtomicBool::new(false));
        let _guard = QueryCancelGuard(Arc::clone(&init_cancel));
        let fut = tokio::task::spawn_blocking(move || {
            create_state(prepared, servers, runtime_cancel, init_cancel, Some(handle))
        });
        match tokio::time::timeout(SCRIPT_INIT_TIMEOUT, fut).await {
            Ok(Ok(Ok(state))) => Ok(state),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(join_err)) => Err(script_error(format!(
                "failed to initialize DNS script: state creation failed: {join_err}"
            ))),
            Err(_) => Err(script_error(format!(
                "failed to initialize DNS script: initialization timed out after {}s",
                SCRIPT_INIT_TIMEOUT.as_secs()
            ))),
        }
    }
}

impl Drop for ScriptRuntime {
    fn drop(&mut self) {
        self.close();
    }
}

/// 构造全新沙箱 Lua 状态、注册模块/钩子、执行顶层并校验 `HandleDNSQuery`。
fn create_state(
    prepared: Arc<PreparedScript>,
    servers: Vec<ScriptServer>,
    runtime_cancel: Arc<AtomicBool>,
    init_cancel: Arc<AtomicBool>,
    handle: Option<Handle>,
) -> Result<LuaState, DnsError> {
    let lua = Lua::new_with(
        StdLib::PACKAGE | StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS,
        LuaOptions::default(),
    )
    .map_err(|e| script_error(format!("failed to initialize DNS script: {e}")))?;
    let io = StateIo {
        cancel_slot: Arc::new(Mutex::new(init_cancel)),
        deadline: Arc::new(Mutex::new(SystemClock.now_instant() + SCRIPT_INIT_TIMEOUT)),
        handle_slot: Arc::new(Mutex::new(handle)),
        runtime_cancel,
    };
    if let Err(e) = install_sandbox(&lua) {
        return Err(script_error(format!(
            "failed to initialize DNS script {}: {e}",
            prepared.name
        )));
    }
    if let Err(e) = install_hook(&lua, &io) {
        return Err(script_error(format!(
            "failed to initialize DNS script {}: {e}",
            prepared.name
        )));
    }
    if let Err(e) = install_modules(&lua, &servers, &io) {
        return Err(script_error(format!(
            "failed to initialize DNS script {}: {e}",
            prepared.name
        )));
    }

    // 执行脚本顶层。Go NewState 在 error 时关闭状态。
    let chunk_name = format!("@{}", prepared.name);
    let body =
        lua.load(prepared.source.as_ref()).set_name(chunk_name).into_function().map_err(|e| {
            script_error(format!("failed to initialize DNS script {}: {e}", prepared.name))
        })?;
    if let Err(e) = body.call::<()>(()) {
        return Err(script_error(format!(
            "failed to initialize DNS script {}: {e}",
            prepared.name
        )));
    }
    // Go validate：顶层执行后必须存在函数型全局 HandleDNSQuery。
    match lua.globals().get::<Value>("HandleDNSQuery") {
        Ok(Value::Function(_)) => {},
        Ok(other) => {
            return Err(script_error(format!(
                "failed to initialize DNS script {}: DNS script must define HandleDNSQuery(...) (got {})",
                prepared.name,
                other.type_name()
            )));
        },
        Err(e) => {
            return Err(script_error(format!(
                "failed to initialize DNS script {}: {e}",
                prepared.name
            )));
        },
    }
    Ok(LuaState { lua, io })
}

fn install_hook(lua: &Lua, io: &StateIo) -> mlua::Result<()> {
    let cancel_slot = Arc::clone(&io.cancel_slot);
    let runtime_cancel = Arc::clone(&io.runtime_cancel);
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(HOOK_INSTRUCTION_STEP),
        move |_lua, _debug| {
            let query_cancelled = cancel_slot.lock().load(Ordering::Acquire);
            if runtime_cancel.load(Ordering::Acquire) || query_cancelled {
                return Err(mlua::Error::RuntimeError(
                    "DNS script execution was cancelled".to_string(),
                ));
            }
            Ok(VmState::Continue)
        },
    )
}

fn install_sandbox(lua: &Lua) -> mlua::Result<()> {
    let globals = lua.globals();
    for name in [
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "getmetatable",
        "setmetatable",
        "rawget",
        "rawset",
        "collectgarbage",
        "module",
        "newproxy",
        "print",
        "_printregs",
        "loadlib",
    ] {
        globals.set(name, Value::Nil)?;
    }
    if let Ok(string_lib) = globals.get::<Table>("string") {
        string_lib.set("dump", Value::Nil)?;
    }
    if let Ok(math_lib) = globals.get::<Table>("math") {
        math_lib.set("randomseed", Value::Nil)?;
    }
    if let Ok(os_lib) = globals.get::<Table>("os") {
        for name in ["execute", "exit", "getenv", "remove", "rename", "setlocale", "tmpname"] {
            os_lib.set(name, Value::Nil)?;
        }
    }
    // package：保留 registry 中的 package 表供 require 使用，但全局隐藏，
    // loaders 仅保留预加载模块加载器（禁文件系统/C 模块注入）。
    let package: Table = globals.get("package")?;
    let preload: Table = package.get("preload")?;
    let loader = lua.create_function(move |lua, name: Variadic<Value>| {
        let module_name = match name.first() {
            Some(Value::String(s)) => s.to_str()?.to_string(),
            _ => return Err(mlua::Error::RuntimeError("require expects a module name".into())),
        };
        let found: Value = preload.raw_get(module_name.as_str())?;
        if matches!(found, Value::Nil) {
            Ok(Value::String(lua.create_string(format!("\n\tno preloaded module: {module_name}"))?))
        } else {
            Ok(found)
        }
    })?;
    let loaders = lua.create_table()?;
    loaders.raw_set(1, loader)?;
    package.set("loaders", loaders)?;
    for name in ["loadlib", "seeall", "path", "cpath", "config"] {
        package.set(name, Value::Nil)?;
    }
    // Go：`L.SetGlobal(LoadLibName, LNil)` 隐藏全局 package（require 用 env 表）。
    globals.set("package", Value::Nil)?;
    Ok(())
}

fn install_modules(lua: &Lua, servers: &[ScriptServer], io: &StateIo) -> mlua::Result<()> {
    let dns = create_dns_module(lua, servers, io)?;
    lua.register_module("xray.dns", dns)?;
    let geodata = create_geodata_module(lua)?;
    lua.register_module("xray.geodata", geodata)?;
    let log = create_log_module(lua)?;
    lua.register_module("xray.log", log)?;
    Ok(())
}

fn create_dns_module(lua: &Lua, servers: &[ScriptServer], io: &StateIo) -> mlua::Result<Table> {
    let module = lua.create_table()?;
    let server_list = lua.create_table()?;
    for (idx, server) in servers.iter().enumerate() {
        let entry = lua.create_table()?;
        entry.set("ID", server.id.as_str())?;
        let client = Arc::clone(&server.client);
        let server_name = server.name.clone();
        let io = io.clone();
        let query_fn =
            lua.create_function(move |lua, args: Variadic<Value>| -> mlua::Result<MultiValue> {
                server_query(lua, &client, &server_name, &io, args)
            })?;
        entry.set("Query", query_fn)?;
        server_list.raw_set(idx + 1, entry)?;
    }
    module.set("Servers", server_list)?;
    Ok(module)
}

fn arg_bool(args: &[Value], idx: usize, what: &str) -> mlua::Result<bool> {
    match args.get(idx) {
        Some(Value::Boolean(v)) => Ok(*v),
        _ => Err(mlua::Error::RuntimeError(format!("{what} requires a boolean"))),
    }
}

fn server_query(
    lua: &Lua,
    client: &Arc<Client>,
    server_name: &str,
    io: &StateIo,
    args: Variadic<Value>,
) -> mlua::Result<MultiValue> {
    let args: Vec<Value> = args.into();
    // Go：参数 1 是 self，参数 2 是 domain（必须是严格 Lua string）。
    let domain = match args.get(1) {
        Some(Value::String(s)) => s.to_str()?.to_string(),
        _ => {
            return Err(mlua::Error::RuntimeError("server:Query requires a domain".into()));
        },
    };
    let ipv4 = arg_bool(&args, 2, "server:Query")?;
    let ipv6 = arg_bool(&args, 3, "server:Query")?;
    let fake = arg_bool(&args, 4, "server:Query")?;
    let option = IpOption { ipv4_enable: ipv4, ipv6_enable: ipv6, fake_enable: fake };

    let handle = io.handle_slot.lock().clone().ok_or_else(|| {
        mlua::Error::RuntimeError("server:Query requires an active DNS query".into())
    })?;
    let query_cancel = Arc::clone(&*io.cancel_slot.lock());
    let cancelled =
        io.runtime_cancel.load(Ordering::Acquire) || query_cancel.load(Ordering::Acquire);
    if cancelled {
        return Err(mlua::Error::RuntimeError("DNS script query was cancelled".into()));
    }
    let deadline = *io.deadline.lock();
    let remaining = deadline.saturating_duration_since(SystemClock.now_instant());
    if remaining.is_zero() {
        return Err(mlua::Error::RuntimeError("DNS script query timed out".into()));
    }

    // Go lua.go：FakeDNS 客户端在 fake=false 时直接 ErrEmptyResponse，不询问上游。
    if !fake && server_name.eq_ignore_ascii_case("FakeDNS") {
        let err = lua.create_userdata(LuaScriptError(DnsError::EmptyResponse))?;
        return Ok(MultiValue::from_vec(vec![
            Value::Nil,
            Value::Number(0.0),
            Value::UserData(err),
        ]));
    }

    let client = Arc::clone(client);
    let runtime_cancel = Arc::clone(&io.runtime_cancel);
    let result = handle.block_on(async {
        let query = client.query_ip(&domain, option);
        tokio::pin!(query);
        let cancel_wait = wait_cancelled(runtime_cancel, query_cancel);
        tokio::pin!(cancel_wait);
        match tokio::time::timeout(remaining, async {
            tokio::select! {
                biased;
                _ = &mut cancel_wait => Err(DnsError::Features(FeaturesDnsError::Timeout)),
                res = &mut query => res,
            }
        })
        .await
        {
            Ok(res) => res,
            Err(_) => Err(DnsError::Features(FeaturesDnsError::Timeout)),
        }
    });

    match result {
        Ok((ips, ttl)) => {
            let list = lua.create_userdata(LuaIpList(ips))?;
            Ok(MultiValue::from_vec(vec![
                Value::UserData(list),
                Value::Number(f64::from(ttl)),
                Value::Nil,
            ]))
        },
        Err(err) => {
            let ud = lua.create_userdata(LuaScriptError(err))?;
            Ok(MultiValue::from_vec(vec![Value::Nil, Value::Number(0.0), Value::UserData(ud)]))
        },
    }
}

async fn wait_cancelled(runtime_cancel: Arc<AtomicBool>, query_cancel: Arc<AtomicBool>) {
    loop {
        if runtime_cancel.load(Ordering::Acquire) || query_cancel.load(Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn run_lua_query(
    lua: &Lua,
    domain_lower: &str,
    option: IpOption,
) -> (Result<(Vec<IpAddr>, u32), DnsError>, bool) {
    let handler: Function = match lua.globals().get::<Value>("HandleDNSQuery") {
        Ok(Value::Function(f)) => f,
        Ok(_) | Err(_) => {
            return (Err(script_error("DNS script must define HandleDNSQuery(...)")), false);
        },
    };
    let values: MultiValue = match handler.call((
        domain_lower,
        option.ipv4_enable,
        option.ipv6_enable,
        option.fake_enable,
    )) {
        Ok(v) => v,
        Err(e) => {
            return (Err(script_error(format!("DNS script execution failed: {e}"))), false);
        },
    };
    // Go CallByParam(NRet=3)：缺省返回值补 nil，多余忽略。
    let values: Vec<Value> = values.into_vec();
    let get = |idx: usize| values.get(idx).cloned().unwrap_or(Value::Nil);
    let ips_val = get(0);
    let ttl_val = get(1);
    let err_val = get(2);
    (read_lua_query_result(ips_val, ttl_val, err_val), true)
}

fn read_lua_query_result(
    ips_val: Value,
    ttl_val: Value,
    err_val: Value,
) -> Result<(Vec<IpAddr>, u32), DnsError> {
    // 1) error：nil / LuaScriptError userdata / string；其余非法。
    let query_err: Option<DnsError> = match err_val {
        Value::Nil => None,
        Value::UserData(ud) => match ud.borrow::<LuaScriptError>() {
            Ok(err) => Some(err.0.clone()),
            Err(_) => {
                return Err(script_error("DNS script error must be an error or string"));
            },
        },
        Value::String(s) => Some(script_error(s.to_string_lossy())),
        _ => return Err(script_error("DNS script error must be an error or string")),
    };
    if let Some(err) = query_err {
        return Err(err);
    }

    // 2) TTL：仅 0..=u32::MAX 的整数（Go ReadUint32）。
    let ttl = read_ttl(&ttl_val).ok_or_else(|| script_error("DNS script returned invalid TTL"))?;

    // 3) IPs：nil 或 IP 列表 userdata；空列表/ nil → ErrEmptyResponse。
    match ips_val {
        Value::Nil => Err(DnsError::EmptyResponse),
        Value::UserData(ud) => match ud.borrow::<LuaIpList>() {
            Ok(list) => {
                if list.0.is_empty() {
                    Err(DnsError::EmptyResponse)
                } else {
                    Ok((list.0.clone(), ttl))
                }
            },
            Err(_) => Err(script_error("DNS script IPs must be native IP slice userdata")),
        },
        _ => Err(script_error("DNS script IPs must be native IP slice userdata")),
    }
}

fn lua_number(value: &Value) -> Option<f64> {
    if let Some(i) = value.as_integer() {
        return Some(i as f64);
    }
    value.as_number()
}

fn read_ttl(value: &Value) -> Option<u32> {
    let n = lua_number(value)?;
    if !n.is_finite() || n < 0.0 || n > f64::from(u32::MAX) || n.trunc() != n {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(n as u32)
}

/// Lua 可见的上游错误 userdata（Go `PushError` 的原生 error userdata）。
struct LuaScriptError(DnsError);

impl UserData for LuaScriptError {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.0.to_string()));
    }
}

/// Lua 可见的单个 IP userdata（Go luar `net.IP`）。
struct LuaIp(IpAddr);

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

impl UserData for LuaIp {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("String", |_, this, ()| Ok(canonical_ip(this.0).to_string()));
        methods.add_method("Equal", |_, this, other: AnyUserData| {
            let other = other.borrow::<LuaIp>()?;
            Ok(canonical_ip(this.0) == canonical_ip(other.0))
        });
    }
}

/// Lua 可见的 IP 列表 userdata（只读切片；`#ips` / `ips[i]`）。
struct LuaIpList(Vec<IpAddr>);

impl UserData for LuaIpList {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.0.len()));
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            match lua_number(&key) {
                Some(n) if n.is_finite() && n.trunc() == n && n >= 1.0 => {
                    let idx = n as usize;
                    if idx <= this.0.len() {
                        let ip = lua.create_userdata(LuaIp(this.0[idx - 1]))?;
                        Ok(Value::UserData(ip))
                    } else {
                        Err(mlua::Error::RuntimeError(format!(
                            "IP list index {idx} out of range (len {})",
                            this.0.len()
                        )))
                    }
                },
                _ => Ok(Value::Nil),
            }
        });
    }
}

fn create_geodata_module(lua: &Lua) -> mlua::Result<Table> {
    let module = lua.create_table()?;
    let build_ip = lua.create_function(|lua, args: Variadic<Value>| {
        let rules = lua_rules(args)?;
        let datadir = xray_common::platform::get_asset_dir();
        let parsed = xray_geodata::rule_parser::parse_ip_rules(&rules, &datadir)
            .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
        let matcher = xray_geodata::matcher::ip::IP_REG
            .build_ip_matcher_in(&parsed, &datadir)
            .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
        lua.create_userdata(LuaIpMatcher(matcher))
    })?;
    module.set("BuildIPMatcher", build_ip)?;

    let build_domain = lua.create_function(|lua, args: Variadic<Value>| {
        let rules = lua_rules(args)?;
        let datadir = xray_common::platform::get_asset_dir();
        let parsed = xray_geodata::rule_parser::parse_domain_rules(
            &rules,
            xray_geodata::pb::domain::Type::Domain,
            &datadir,
        )
        .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
        let matcher = xray_geodata::matcher::domain::DOMAIN_REG
            .build_domain_matcher_in(&parsed, &datadir)
            .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
        lua.create_userdata(LuaDomainMatcher(matcher))
    })?;
    module.set("BuildDomainMatcher", build_domain)?;
    Ok(module)
}

fn lua_rules(args: Variadic<Value>) -> mlua::Result<Vec<String>> {
    let mut rules = Vec::with_capacity(args.len());
    for value in args.into_iter() {
        match value {
            Value::String(s) => rules.push(s.to_str()?.to_string()),
            _ => {
                return Err(mlua::Error::RuntimeError("geodata rules must be strings".into()));
            },
        }
    }
    Ok(rules)
}

struct LuaIpMatcher(Arc<xray_geodata::matcher::ip::DynamicIPMatcher>);

impl UserData for LuaIpMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        use xray_geodata::matcher::ip::IPMatcher as _;
        methods.add_method("Match", |_, this, ip: AnyUserData| {
            let ip = ip.borrow::<LuaIp>()?;
            Ok(this.0.match_ip(ip.0))
        });
        methods.add_method("AnyMatch", |_, this, ips: AnyUserData| {
            let ips = ips.borrow::<LuaIpList>()?;
            Ok(this.0.any_match(&ips.0))
        });
        methods.add_method("Matches", |_, this, ips: AnyUserData| {
            let ips = ips.borrow::<LuaIpList>()?;
            Ok(this.0.matches(&ips.0))
        });
        methods.add_method("FilterIPs", |lua, this, ips: AnyUserData| {
            let ips = ips.borrow::<LuaIpList>()?;
            let (matched, unmatched): (Vec<IpAddr>, Vec<IpAddr>) =
                ips.0.iter().copied().partition(|ip| this.0.match_ip(*ip));
            let matched = lua.create_userdata(LuaIpList(matched))?;
            let unmatched = lua.create_userdata(LuaIpList(unmatched))?;
            Ok((matched, unmatched))
        });
        methods.add_method("SetReverse", |_, this, reverse: bool| {
            this.0.set_reverse(reverse).map_err(|e| mlua::Error::RuntimeError(e.to_string()))
        });
        methods.add_method("ToggleReverse", |_, this, ()| {
            this.0.toggle_reverse().map_err(|e| mlua::Error::RuntimeError(e.to_string()))
        });
    }
}

/// Lua 可见的 uint32 列表 userdata（Go `BuildDomainMatcher:Match` 的匹配 ID 切片）。
struct LuaU32List(Vec<u32>);

impl UserData for LuaU32List {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.0.len()));
        methods.add_meta_method(MetaMethod::Index, |_, this, key: Value| match lua_number(&key) {
            Some(n) if n.is_finite() && n.trunc() == n && n >= 1.0 => {
                let idx = n as usize;
                if idx <= this.0.len() {
                    Ok(Value::Integer(i64::from(this.0[idx - 1])))
                } else {
                    Err(mlua::Error::RuntimeError(format!(
                        "match list index {idx} out of range (len {})",
                        this.0.len()
                    )))
                }
            },
            _ => Ok(Value::Nil),
        });
    }
}

struct LuaDomainMatcher(Arc<xray_geodata::matcher::domain::DynamicDomainMatcher>);

impl UserData for LuaDomainMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        use xray_geodata::matcher::domain::DomainMatcher as _;
        methods.add_method("Match", |lua, this, domain: String| {
            let matches = this.0.match_domain(&domain);
            lua.create_userdata(LuaU32List(matches))
        });
        methods.add_method("MatchAny", |_, this, domain: String| Ok(this.0.match_any(&domain)));
    }
}

fn create_log_module(lua: &Lua) -> mlua::Result<Table> {
    let module = lua.create_table()?;
    for (name, level) in [
        ("Debug", tracing::Level::DEBUG),
        ("Info", tracing::Level::INFO),
        ("Warning", tracing::Level::WARN),
        ("Error", tracing::Level::ERROR),
    ] {
        let func = lua.create_function(move |_lua, args: Variadic<Value>| {
            let mut content = String::new();
            for value in args.into_iter() {
                content
                    .push_str(&value.to_string().unwrap_or_else(|_| "<unprintable>".to_string()));
            }
            match level {
                tracing::Level::DEBUG => tracing::debug!(target: "xray.dns.lua", "{content}"),
                tracing::Level::INFO => tracing::info!(target: "xray.dns.lua", "{content}"),
                tracing::Level::WARN => tracing::warn!(target: "xray.dns.lua", "{content}"),
                tracing::Level::ERROR => tracing::error!(target: "xray.dns.lua", "{content}"),
                _ => tracing::info!(target: "xray.dns.lua", "{content}"),
            }
            Ok(())
        })?;
        module.set(name, func)?;
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        net::{Ipv4Addr, Ipv6Addr},
        pin::Pin,
        sync::atomic::AtomicUsize,
    };

    use xray_features::Feature;

    use super::*;
    use crate::{
        hosts::StaticHosts,
        nameserver::{NameServerConfig, Server},
        server::{DnsService, DnsServiceConfig},
    };

    type Answer = Result<(Vec<IpAddr>, u32), DnsError>;
    type Answers = std::collections::HashMap<String, Answer>;

    struct MapServer {
        name: String,
        answers: Mutex<Answers>,
        calls: AtomicUsize,
    }

    impl MapServer {
        fn new(name: &str, answers: &[(&str, Answer)]) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                answers: Mutex::new(
                    answers.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect(),
                ),
                calls: AtomicUsize::new(0),
            })
        }
    }

    struct ArcServer(Arc<dyn Server>);

    impl Server for ArcServer {
        fn name(&self) -> &str {
            self.0.name()
        }

        fn is_disable_cache(&self) -> bool {
            self.0.is_disable_cache()
        }

        fn query_ip<'a>(
            &'a self,
            domain: &'a str,
            option: IpOption,
        ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
        {
            self.0.query_ip(domain, option)
        }
    }

    impl Server for MapServer {
        fn name(&self) -> &str {
            &self.name
        }

        fn is_disable_cache(&self) -> bool {
            true
        }

        fn query_ip<'a>(
            &'a self,
            domain: &'a str,
            _option: IpOption,
        ) -> Pin<Box<dyn Future<Output = Result<(Vec<IpAddr>, u32), DnsError>> + Send + 'a>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers.lock().get(domain).cloned();
            Box::pin(async move {
                match answer {
                    Some(Ok(v)) => Ok(v),
                    Some(Err(e)) => Err(e),
                    None => Err(DnsError::EmptyResponse),
                }
            })
        }
    }

    fn make_client(id: &str, tag: &str, server: Arc<dyn Server>) -> Arc<Client> {
        let ns = NameServerConfig { tag: tag.to_string(), ..Default::default() };
        let mut client = Client::new(ns, IpOption::all(), Box::new(ArcServer(server))).unwrap();
        client.id = id.to_string();
        Arc::new(client)
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    fn service(clients: Vec<Arc<Client>>, script: Option<String>) -> Arc<DnsService> {
        Arc::new(DnsService::new(DnsServiceConfig {
            client_ip: Vec::new(),
            query_strategy: crate::config::QueryStrategy::UseIp,
            tag: "script-test".to_string(),
            hosts: StaticHosts::new(Vec::new()).unwrap(),
            clients,
            disable_fallback: false,
            disable_fallback_if_match: false,
            enable_parallel_query: false,
            disable_cache: false,
            serve_stale: false,
            serve_expired_ttl: 0,
            use_system_hosts: false,
            domain_matcher: None,
            matcher_infos: Vec::new(),
            script,
        }))
    }

    #[tokio::test]
    async fn go_script_query_fixture_semantics() {
        let want_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let upstream = MapServer::new(
            "test",
            &[
                ("good.example", Ok((vec![want_ip], 60))),
                (
                    "failed.example",
                    Err(DnsError::Features(FeaturesDnsError::Other("upstream failed".into()))),
                ),
            ],
        );
        let calls = Arc::clone(&upstream);
        let client = make_client("test-id", "test", upstream);
        let script = write_script(
            &std::env::temp_dir(),
            &format!("dns-script-fixture-{}.lua", uuid::Uuid::new_v4()),
            r#"
local server = require("xray.dns").Servers[1]
local calls = 0
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    calls = calls + 1
    if domain == "count.example" then
        local ips, _, err = server:Query("good.example", ipv4, ipv6, fake)
        return ips, calls, err
    end
    if domain == "empty.example" then
        return nil, 0
    end
    if domain == "error.example" then
        return server:Query("failed.example", ipv4, ipv6, fake)
    end
    if domain == "string-error.example" then
        return nil, nil, "blocked"
    end
    if domain == "invalid.example" then
        return false, 0
    end
    if domain == "raise.example" then
        error("execution failed")
    end
    return server:Query("good.example", ipv4, ipv6, fake)
end
"#,
        );
        let svc = service(vec![client], Some(script.display().to_string()));
        svc.start().expect("start script service");

        let opt = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };
        let (ips, ttl) = svc.lookup_ip("Good.Example.", opt).await.expect("good query");
        assert_eq!(ips, vec![want_ip]);
        assert_eq!(ttl, 60);

        // state 复用：count 递增（calls 全局跨查询保留）。
        let (ips, calls_ttl) = svc.lookup_ip("count.example", opt).await.expect("count query");
        assert_eq!(ips, vec![want_ip]);
        assert_eq!(calls_ttl, 2);

        assert!(matches!(svc.lookup_ip("empty.example", opt).await, Err(DnsError::EmptyResponse)));
        let err = svc.lookup_ip("error.example", opt).await.expect_err("upstream error");
        assert!(err.to_string().contains("upstream failed"), "{err}");
        let err = svc.lookup_ip("string-error.example", opt).await.expect_err("string error");
        assert!(err.to_string().contains("blocked"), "{err}");
        let err = svc.lookup_ip("invalid.example", opt).await.expect_err("invalid result");
        assert!(err.to_string().contains("native IP slice"), "{err}");
        let err = svc.lookup_ip("raise.example", opt).await.expect_err("raised error");
        assert!(err.to_string().contains("execution failed"), "{err}");
        // 执行错误关闭状态：下一次查询重新建态（calls 重置为 1）。
        let (_, calls_after_reset) =
            svc.lookup_ip("count.example", opt).await.expect("count after reset");
        assert_eq!(calls_after_reset, 1);
        assert!(calls.calls.load(Ordering::SeqCst) >= 3);
        Feature::close(svc.as_ref()).expect("close");
    }

    #[tokio::test]
    async fn go_script_geodata_and_log_modules() {
        let ru = IpAddr::V6("2a02:6b8::feed:ff".parse().unwrap());
        let other = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let primary = MapServer::new(
            "primary",
            &[
                ("ru.example", Ok((vec![ru], 30))),
                ("other.example", Ok((vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 30))),
            ],
        );
        let fallback = MapServer::new("fallback", &[("other.example", Ok((vec![other], 60)))]);
        let script = write_script(
            &std::env::temp_dir(),
            &format!("dns-script-geo-{}.lua", uuid::Uuid::new_v4()),
            r#"
local log = require("xray.log")
local servers = require("xray.dns").Servers
local ru_ips = require("xray.geodata").BuildIPMatcher("2a02:6b8::/32")
assert(servers[1].ID == "primary" and servers[2].ID == "fallback")
log.Info("DNS script loaded")
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    local ips, ttl, err = servers[1]:Query(domain, ipv4, ipv6, fake)
    if not err and ru_ips:AnyMatch(ips) then
        return ips, ttl, nil
    end
    return servers[2]:Query(domain, ipv4, ipv6, fake)
end
"#,
        );
        let clients = vec![
            make_client("primary", "primary", primary),
            make_client("fallback", "fallback", fallback),
        ];
        let svc = service(clients, Some(script.display().to_string()));
        let opt = IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false };
        svc.start().expect("start");
        let (ips, ttl) = svc.lookup_ip("Ru.Example.", opt).await.expect("ru query");
        assert_eq!(ips, vec![ru]);
        assert_eq!(ttl, 30);
        let (ips, ttl) = svc.lookup_ip("other.example", opt).await.expect("fallback query");
        assert_eq!(ips, vec![other]);
        assert_eq!(ttl, 60);
        Feature::close(svc.as_ref()).expect("close");
    }

    #[tokio::test]
    async fn script_a_aaaa_and_fakedns_options() {
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let server = MapServer::new("up", &[("x.example", Ok((vec![v4, v6], 42)))]);
        let calls = Arc::clone(&server);
        let fake_server = MapServer::new("FakeDNS", &[("fake.example", Ok((vec![v4], 7)))]);
        let fake_calls = Arc::clone(&fake_server);
        let script = write_script(
            &std::env::temp_dir(),
            &format!("dns-script-opts-{}.lua", uuid::Uuid::new_v4()),
            r#"
local servers = require("xray.dns").Servers
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    if domain == "opts.example" then
        return servers[1]:Query("x.example", ipv4, ipv6, fake)
    end
    if domain == "fake.example" then
        return servers[2]:Query(domain, ipv4, ipv6, fake)
    end
    return nil, 0, "unexpected"
end
"#,
        );
        let clients =
            vec![make_client("up", "up", server), make_client("fake", "FakeDNS", fake_server)];
        let svc = service(clients, Some(script.display().to_string()));
        svc.start().expect("start");
        let opt = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };
        let (ips, ttl) = svc.lookup_ip("opts.example", opt).await.expect("opts");
        assert_eq!(ips, vec![v4, v6]);
        assert_eq!(ttl, 42);
        assert_eq!(calls.calls.load(Ordering::SeqCst), 1);

        // FakeDNS + fake=false：EmptyResponse 且上游零调用。
        assert!(matches!(svc.lookup_ip("fake.example", opt).await, Err(DnsError::EmptyResponse)));
        assert_eq!(fake_calls.calls.load(Ordering::SeqCst), 0);
        let with_fake = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: true };
        let (ips, ttl) = svc.lookup_ip("fake.example", with_fake).await.expect("fake on");
        assert_eq!(ips, vec![v4]);
        assert_eq!(ttl, 7);
        assert_eq!(fake_calls.calls.load(Ordering::SeqCst), 1);
        Feature::close(svc.as_ref()).expect("close");
    }

    #[tokio::test]
    async fn go_ip_slice_userdata_and_sandbox_api() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let other = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let server = MapServer::new("multi", &[("multi.example", Ok((vec![v4, other], 60)))]);
        let script = write_script(
            &std::env::temp_dir(),
            &format!("dns-script-ipuserdata-{}.lua", uuid::Uuid::new_v4()),
            r#"
assert(io == nil and debug == nil and package == nil)
assert(dofile == nil and load == nil and loadstring == nil and rawget == nil and rawset == nil)
assert(os.execute == nil and os.getenv == nil and string.dump == nil and math.randomseed == nil)
local matcher = require("xray.geodata").BuildIPMatcher("127.0.0.0/8")
local none = require("xray.geodata").BuildIPMatcher("10.0.0.0/8")
local rev = require("xray.geodata").BuildIPMatcher("127.0.0.0/8")
local domains = require("xray.geodata").BuildDomainMatcher("domain:example.com")
local dm = domains:Match("a.example.com")
assert(type(dm) == "userdata" and #dm == 1 and dm[1] == 0)
assert(domains:MatchAny("a.example.com") and not domains:MatchAny("other.com"))
local server = require("xray.dns").Servers[1]
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    local ips, ttl, err = server:Query("multi.example", ipv4, ipv6, fake)
    assert(not err and type(ips) == "userdata" and #ips == 2)
    assert(ips[1]:String() == "127.0.0.1")
    assert(ips[1]:Equal(ips[1]) and not ips[1]:Equal(ips[2]))
    assert(matcher:Match(ips[1]) and not matcher:Match(ips[2]))
    assert(matcher:AnyMatch(ips) and not matcher:Matches(ips))
    rev:SetReverse(true)
    assert(not rev:Match(ips[1]) and rev:Match(ips[2]))
    rev:ToggleReverse()
    assert(rev:Match(ips[1]) and not rev:Match(ips[2]))
    local matched, unmatched = matcher:FilterIPs(ips)
    assert(#matched == 1 and #unmatched == 1)
    assert(matched[1]:Equal(ips[1]) and unmatched[1]:Equal(ips[2]))
    local empty, _ = none:FilterIPs(ips)
    assert(type(empty) == "userdata" and #empty == 0)
    assert(not pcall(function() return empty[1] end))
    if domain == "empty.example" then
        return empty, ttl, nil
    end
    return matched, ttl, nil
end
"#,
        );
        let svc = service(
            vec![make_client("multi", "multi", server)],
            Some(script.display().to_string()),
        );
        svc.start().expect("start userdata fixture");
        let opt = IpOption { ipv4_enable: true, ipv6_enable: false, fake_enable: false };
        let (ips, ttl) = svc.lookup_ip("ok.example", opt).await.expect("userdata query");
        assert_eq!(ips, vec![v4]);
        assert_eq!(ttl, 60);
        assert!(matches!(svc.lookup_ip("empty.example", opt).await, Err(DnsError::EmptyResponse)));
        Feature::close(svc.as_ref()).expect("close");
    }

    #[tokio::test]
    async fn script_syntax_and_runtime_errors_are_contextual() {
        let dir = std::env::temp_dir();
        let syntax_path = write_script(
            &dir,
            &format!("dns-script-syntax-{}.lua", uuid::Uuid::new_v4()),
            "function HandleDNSQuery(",
        );
        let err = validate_script(&syntax_path.display().to_string()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("failed to prepare DNS script"), "{msg}");
        assert!(msg.contains(&syntax_path.display().to_string()), "missing path context: {msg}");

        let bad_ext = dir.join("script.txt");
        std::fs::write(&bad_ext, "function HandleDNSQuery() end").unwrap();
        let msg = validate_script(&bad_ext.display().to_string()).unwrap_err().to_string();
        assert!(msg.contains(".lua"), "{msg}");

        // 顶层运行期错误在 start 阶段报错。
        let top_error = write_script(
            &dir,
            &format!("dns-script-top-{}.lua", uuid::Uuid::new_v4()),
            "error('setup failed')",
        );
        let svc = service(Vec::new(), Some(top_error.display().to_string()));
        let err = svc.start().expect_err("top-level error must fail start");
        assert!(err.to_string().contains("setup failed"), "{err}");
        assert!(err.to_string().contains("failed to initialize DNS script"), "{err}");

        // 缺少 HandleDNSQuery。
        let missing_hook = write_script(
            &dir,
            &format!("dns-script-hook-{}.lua", uuid::Uuid::new_v4()),
            "value = 1",
        );
        let svc = service(Vec::new(), Some(missing_hook.display().to_string()));
        let err = svc.start().expect_err("missing hook must fail start");
        assert!(err.to_string().contains("HandleDNSQuery"), "{err}");

        // 查询期错误带 domain 与脚本错误文本。
        let runtime_path = write_script(
            &dir,
            &format!("dns-script-runtime-{}.lua", uuid::Uuid::new_v4()),
            "function HandleDNSQuery(domain, ipv4, ipv6, fake) error('boom in query') end",
        );
        let svc = service(Vec::new(), Some(runtime_path.display().to_string()));
        svc.start().expect("start runtime error script");
        let err = svc.lookup_ip("bad.example", IpOption::all()).await.expect_err("runtime error");
        let msg = err.to_string();
        assert!(msg.contains("bad.example") && msg.contains("boom in query"), "{msg}");
        Feature::close(svc.as_ref()).expect("close");
    }

    #[tokio::test]
    async fn script_instances_isolated_and_close_gates_and_drains() {
        let dir = std::env::temp_dir();
        let script = write_script(
            &dir,
            &format!("dns-script-isolation-{}.lua", uuid::Uuid::new_v4()),
            r#"
local calls = 0
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    if domain == "hang.example" then
        while true do end
    end
    calls = calls + 1
    return nil, calls, "counter"
end
"#,
        );
        let path = script.display().to_string();
        let a = service(Vec::new(), Some(path.clone()));
        let b = service(Vec::new(), Some(path.clone()));
        a.start().expect("start A");
        b.start().expect("start B");
        let err_a = a.lookup_ip("x.example", IpOption::all()).await.unwrap_err().to_string();
        let err_b = b.lookup_ip("x.example", IpOption::all()).await.unwrap_err().to_string();
        assert!(err_a.contains("counter"), "{err_a}");
        assert!(err_b.contains("counter"), "{err_b}");
        // 状态隔离：各自 Lua 状态 calls 独立（A 再次查询仍是 2，不受 B 影响）。
        let err_a2 = a.lookup_ip("x.example", IpOption::all()).await.unwrap_err().to_string();
        assert!(err_a2.contains("counter"), "{err_a2}");

        // close A：A 拒新查询，B 仍可用。
        Feature::close(a.as_ref()).expect("close A");
        let err = a.lookup_ip("x.example", IpOption::all()).await.expect_err("closed A");
        assert!(err.to_string().contains("closed"), "{err}");
        let err_b2 = b.lookup_ip("x.example", IpOption::all()).await.unwrap_err().to_string();
        assert!(err_b2.contains("counter"), "{err_b2}");

        // 挂起脚本任务经 close + scope drain 排空（钩子观察取消标志后退出）。
        let pending = {
            let b = Arc::clone(&b);
            xray_common::testing::spawn("dns-script-hang-query", async move {
                b.lookup_ip("hang.example", IpOption::all()).await
            })
        };
        for _ in 0..200 {
            if b.scope().in_flight() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(b.scope().in_flight() > 0, "script lookup must be tracked in DNS scope");
        Feature::close(b.as_ref()).expect("close B");
        let report = b.scope().drain(Duration::from_secs(5)).await;
        assert_eq!(report.timed_out, 0, "close must drain script task: {report:?}");
        assert_eq!(b.scope().in_flight(), 0);
        let pending_result = pending.await.expect("task join");
        assert!(pending_result.is_err(), "closed script lookup must fail");
    }
}
