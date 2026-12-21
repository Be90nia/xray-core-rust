//! Xray Lua 脚本引擎基建（DNS / Router 共用）。对应 Go `common/lua` 的
//! Program/Pool/StateFactory 生命周期 + `app/{dns,router}` 注册面的公共部分
//! （沙箱、指令钩子、状态池簿记、IP/错误 userdata、geodata/log/dns-client 模块）。
//!
//! DNS 侧（`super`）与 Router 侧（`xray_app_router::script`）各自持有运行时编排
//! （query/route 的 spawn_blocking + 超时 + 归还语义），共享这里的全部状态级机制——
//! 不存在第二份引擎。错误类型经 `kind` 标签参数化（"DNS" / "routing"），返回
//! `String` 由调用方折进各自的 typed error。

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
    AnyUserData, HookTriggers, Lua, LuaOptions, MetaMethod, StdLib, Table, UserData,
    UserDataMethods, Value, Variadic, VmState,
};
use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use tokio::runtime::Handle;

/// 单次脚本执行期限。对应 Go `scriptExecutionTimeout`（6s，DNS/router 同值）。
pub const SCRIPT_EXECUTION_TIMEOUT: Duration = Duration::from_secs(6);

/// 状态初始化期限。对应 Go `scriptExecutionTimeout * 20`（120s）。
pub const SCRIPT_INIT_TIMEOUT: Duration = Duration::from_secs(120);

/// 池内空闲状态上限。对应 Go `common/lua.maxIdleStates`。
const MAX_IDLE_STATES: usize = 16;

/// Lua 钩子每 N 条指令检查一次取消标志（无限循环可被及时打断）。
const HOOK_INSTRUCTION_STEP: u32 = 1000;

/// 已准备（读取+语法校验）的脚本源码快照。对应 Go `xlua.Program`：
/// 编译后不再依赖原文件（删除脚本文件后 start/pick 仍可用）。
pub struct PreparedScript {
    pub(super) source: Arc<[u8]>,
    /// 展示名（解析后的脚本路径），用于诊断与 chunk 名。
    pub(super) name: Arc<str>,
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
/// `kind` 是应用标签（"DNS" / "routing"），只进诊断文案；语义与 Go 的
/// `failed to prepare DNS script` / `failed to prepare routing script` 前缀一致。
pub fn validate(script: &str, kind: &str) -> Result<(), String> {
    prepare(script, kind).map(|_| ())
}

/// 读取 + 语法编译检查，产出可复用的源码快照。
pub fn prepare(script: &str, kind: &str) -> Result<Arc<PreparedScript>, String> {
    let (source, name) =
        load_script_source(script).map_err(|e| format!("failed to prepare {kind} script: {e}"))?;
    // 语法编译检查（不执行顶层）。Go Compile 只编译不运行；顶层在 start 执行。
    let lua = Lua::new();
    let chunk_name = format!("@{name}");
    lua.load(source.as_slice())
        .set_name(chunk_name)
        .into_function()
        .map_err(|e| format!("failed to prepare {kind} script {name}: {e}"))?;
    Ok(Arc::new(PreparedScript { source: Arc::from(source), name: Arc::from(name.as_str()) }))
}

/// 每个 Lua 状态共享给 Rust 回调的当次调用上下文。
#[derive(Clone)]
pub struct StateIo {
    /// 当前当次调用的取消标志槽（初始化 / 每次调用覆盖）。
    pub cancel_slot: Arc<Mutex<Arc<AtomicBool>>>,
    /// 当次调用截止时刻（模块回调据此限制等待上游的预算）。
    pub deadline: Arc<Mutex<Instant>>,
    /// 当次调用的 Tokio 句柄（回调内 `block_on` 上游查询；无当次调用时为 None）。
    pub handle_slot: Arc<Mutex<Option<Handle>>>,
    /// 运行时级取消（close 置位）。
    pub runtime_cancel: Arc<AtomicBool>,
}

/// 一个已初始化（沙箱 + 模块 + 顶层 + 入口点校验）的 Lua 状态。
pub struct LuaState {
    pub lua: Lua,
    pub io: StateIo,
}

/// 在途脚本调用的取消守卫：drop 时置当次调用取消标志（超时/panic 路径兜底）。
pub struct QueryCancelGuard(pub Arc<AtomicBool>);

impl Drop for QueryCancelGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// 状态池簿记（Go `common/lua.Pool` 的空闲/关闭/取消面）。状态借用编排
/// （spawn_blocking + 超时 + 归还判定）留在各应用运行时。
pub struct StatePool {
    prepared: Result<Arc<PreparedScript>, String>,
    closed: std::sync::atomic::AtomicBool,
    cancel: Arc<AtomicBool>,
    idle: Mutex<Vec<LuaState>>,
}

impl StatePool {
    #[must_use]
    pub fn new(prepared: Result<Arc<PreparedScript>, String>) -> Self {
        Self {
            prepared,
            closed: std::sync::atomic::AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            idle: Mutex::new(Vec::new()),
        }
    }

    /// 源码快照（start/按需建态用；prepare 失败时给出同一诊断）。
    pub fn prepared(&self) -> Result<Arc<PreparedScript>, String> {
        self.prepared.clone()
    }

    /// 运行时级取消标志（建态/调用共享；close 置位后钩子尽快退出）。
    #[must_use]
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn pop_idle(&self) -> Option<LuaState> {
        self.idle.lock().pop()
    }

    /// 归还状态（Go Pool.Release 可复用分支）：closed 丢弃、空闲上限截断。
    pub fn push_idle(&self, state: LuaState) {
        if self.is_closed() {
            return;
        }
        let mut idle = self.idle.lock();
        if idle.len() < MAX_IDLE_STATES {
            idle.push(state);
        }
    }

    /// 停机：关闸 + 取消 + 释放空闲状态。在途调用由各应用的组件 scope 排空。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.store(true, Ordering::Release);
        let states: Vec<LuaState> = std::mem::take(&mut *self.idle.lock());
        drop(states);
    }
}

/// 在独立线程执行状态初始化（顶层 + 入口点校验），带 [`SCRIPT_INIT_TIMEOUT`] 期限。
///
/// 同步初始化：独立线程执行顶层，避免在 Tokio 运行线程内直接 `Handle::block_on`
/// （顶层若调用需要 runtime 的模块回调会触发嵌套 block_on panic）。
/// `make` 接收当次初始化取消标志（超时置位后钩子中止顶层执行）。
pub fn bootstrap_state_on_thread<F>(make: F, kind: &str) -> Result<LuaState, String>
where
    F: FnOnce(Arc<AtomicBool>) -> Result<LuaState, String> + Send + 'static,
{
    let init_cancel = Arc::new(AtomicBool::new(false));
    let thread_cancel = Arc::clone(&init_cancel);
    let (tx, rx) = std::sync::mpsc::channel();
    let join = std::thread::Builder::new()
        .name(format!("xray-{kind}-lua-init"))
        .spawn(move || {
            let _ = tx.send(make(thread_cancel));
        })
        .map_err(|e| format!("failed to initialize {kind} script: {e}"))?;

    let result = match rx.recv_timeout(SCRIPT_INIT_TIMEOUT) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            init_cancel.store(true, Ordering::Release);
            // 给钩子/回调一个短暂的退出窗口后放弃等待（线程自行收尾）。
            let _ = rx.recv_timeout(Duration::from_secs(1));
            let _ = join;
            return Err(format!(
                "failed to initialize {kind} script: initialization timed out after {}s",
                SCRIPT_INIT_TIMEOUT.as_secs()
            ));
        },
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = join;
            return Err(format!("failed to initialize {kind} script: script initializer panicked"));
        },
    };
    let _ = join;
    result
}

/// 构造全新沙箱 Lua 状态、注册模块/钩子、执行顶层并校验入口点全局。
///
/// 对应 Go `Program.NewStateFactory(...)`：`entrypoint` = `HandleDNSQuery` /
/// `HandleRoute`；`kind` 进全部诊断文案；`register` 安装各应用自己的 `xray.*` 模块。
pub fn create_state(
    prepared: &PreparedScript,
    runtime_cancel: Arc<AtomicBool>,
    init_cancel: Arc<AtomicBool>,
    handle: Option<Handle>,
    entrypoint: &str,
    kind: &str,
    register: impl Fn(&Lua, &StateIo) -> mlua::Result<()>,
) -> Result<LuaState, String> {
    let lua = Lua::new_with(
        StdLib::PACKAGE | StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS,
        LuaOptions::default(),
    )
    .map_err(|e| format!("failed to initialize {kind} script: {e}"))?;
    let io = StateIo {
        cancel_slot: Arc::new(Mutex::new(init_cancel)),
        deadline: Arc::new(Mutex::new(SystemClock.now_instant() + SCRIPT_INIT_TIMEOUT)),
        handle_slot: Arc::new(Mutex::new(handle)),
        runtime_cancel,
    };
    let name = prepared.name.as_ref();
    if let Err(e) = install_sandbox(&lua) {
        return Err(format!("failed to initialize {kind} script {name}: {e}"));
    }
    if let Err(e) = install_hook(&lua, &io) {
        return Err(format!("failed to initialize {kind} script {name}: {e}"));
    }
    if let Err(e) = register(&lua, &io) {
        return Err(format!("failed to initialize {kind} script {name}: {e}"));
    }

    // 执行脚本顶层。Go NewState 在 error 时关闭状态。
    let chunk_name = format!("@{name}");
    let body = lua
        .load(prepared.source.as_ref())
        .set_name(chunk_name)
        .into_function()
        .map_err(|e| format!("failed to initialize {kind} script {name}: {e}"))?;
    if let Err(e) = body.call::<()>(()) {
        return Err(format!("failed to initialize {kind} script {name}: {e}"));
    }
    // Go validate：顶层执行后必须存在函数型入口点全局。
    match lua.globals().get::<Value>(entrypoint) {
        Ok(Value::Function(_)) => {},
        Ok(other) => {
            return Err(format!(
                "failed to initialize {kind} script {name}: {kind} script must define \
                 {entrypoint}(...) (got {})",
                other.type_name()
            ));
        },
        Err(e) => {
            return Err(format!("failed to initialize {kind} script {name}: {e}"));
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
            let call_cancelled = cancel_slot.lock().load(Ordering::Acquire);
            if runtime_cancel.load(Ordering::Acquire) || call_cancelled {
                return Err(mlua::Error::RuntimeError(
                    "script execution was cancelled".to_string(),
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

/// Lua 数值统一读取（integer / number 双形态）。Go `lua.LNumber` 语义。
pub(crate) fn lua_number(value: &Value) -> Option<f64> {
    if let Some(i) = value.as_integer() {
        return Some(i as f64);
    }
    value.as_number()
}

/// 参数位读取布尔（Go `CheckBool`）。`what` 进错误文案。
pub(crate) fn arg_bool(args: &[Value], idx: usize, what: &str) -> mlua::Result<bool> {
    match args.get(idx) {
        Some(Value::Boolean(v)) => Ok(*v),
        _ => Err(mlua::Error::RuntimeError(format!("{what} requires a boolean"))),
    }
}

/// 在剩余预算内等待上游查询或取消（10ms 轮询取消标志；Go `L.Context()` 取消同位）。
pub(crate) async fn wait_cancelled(runtime_cancel: Arc<AtomicBool>, call_cancel: Arc<AtomicBool>) {
    loop {
        if runtime_cancel.load(Ordering::Acquire) || call_cancel.load(Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Lua 可见的脚本错误 userdata（Go `PushError` 的原生 error userdata）。
/// 泛型负载：DNS 侧装 `DnsError`、Router 侧装 `RouterError`——Lua 侧只见
/// `tostring(err)` 与 userdata 身份。
pub struct ScriptError<E>(pub E);

impl<E: std::fmt::Display + Clone + Send + Sync + 'static> UserData for ScriptError<E> {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.0.to_string()));
    }
}

/// Lua 可见的单个 IP userdata（Go luar `net.IP`）。
pub struct LuaIp(pub IpAddr);

/// IPv4-mapped IPv6 归一（Go `net.IP` 相等语义）。
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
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

/// Lua 可见的 IP 列表 userdata（只读切片；`#ips` / `ips[i]`）。Go
/// `NewReadOnlySlicePusher` 产物；Rust `&[IpAddr]` 无 nil/空区分，恒为 userdata
/// （Go nil slice → nil 的分支不可表达，见 bd cp9gh 报告）。
pub struct LuaIpList(pub Vec<IpAddr>);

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

/// Lua 可见的 uint32 列表 userdata（Go `BuildDomainMatcher:Match` 的匹配 ID 切片）。
pub struct LuaU32List(pub Vec<u32>);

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

pub(crate) fn lua_rules(args: Variadic<Value>) -> mlua::Result<Vec<String>> {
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

/// `xray.geodata` 模块：`BuildIPMatcher` / `BuildDomainMatcher`（DNS/Router 共用，
/// 对应 Go `geodata.RegisterLua`）。
pub fn create_geodata_module(lua: &Lua) -> mlua::Result<Table> {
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

pub(crate) struct LuaIpMatcher(pub Arc<xray_geodata::matcher::ip::DynamicIPMatcher>);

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

pub(crate) struct LuaDomainMatcher(pub Arc<xray_geodata::matcher::domain::DynamicDomainMatcher>);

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

/// `xray.log` 模块：`Debug`/`Info`/`Warning`/`Error` 写 tracing（对应 Go
/// `log.RegisterLua`）。`target` 由调用方给（DNS = `xray.dns.lua`，Router =
/// `xray.router.lua`），Go 按 host 包名分流，Rust 以模块归属近似。
pub fn create_log_module(lua: &Lua, target: &'static str) -> mlua::Result<Table> {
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
                tracing::Level::DEBUG => tracing::debug!(target, "{content}"),
                tracing::Level::INFO => tracing::info!(target, "{content}"),
                tracing::Level::WARN => tracing::warn!(target, "{content}"),
                tracing::Level::ERROR => tracing::error!(target, "{content}"),
                _ => tracing::info!(target, "{content}"),
            }
            Ok(())
        })?;
        module.set(name, func)?;
    }
    Ok(module)
}

/// `xray.dns` 模块（Router 脚本形态，Go `dns.RegisterLua(L, client)` 的
/// 非 `*DNS`/`*localdns` 分支）：仅 `Query(domain, ipv4, ipv6, fake)`，由
/// feature `DnsClient` 背书。Rust feature 面无 server 枚举 ⇒ 不发 `Servers` 键
/// （Go 对未知 client 类型同形）。
///
/// `client_resolver` 在**调用期**解析 client（Go 在 state factory 期捕获
/// `router.dns`，那时 feature 已接线；Rust Router 的 `set_dns_client` 晚于
/// `init` 的首个状态创建，故模块闭包活引 owner 每次解析——首个 pick 前
/// dns 必已注入，生产等价）。解析不到 → 调用期显式报错。
pub fn create_client_dns_module(
    lua: &Lua,
    client_resolver: impl Fn() -> Option<Arc<dyn xray_features::dns::DnsClient>> + Send + 'static,
    io: &StateIo,
) -> mlua::Result<Table> {
    let module = lua.create_table()?;
    let io = io.clone();
    let query_fn =
        lua.create_function(move |lua, args: Variadic<Value>| -> mlua::Result<mlua::MultiValue> {
            let args: Vec<Value> = args.into();
            let Some(client) = client_resolver() else {
                let ud = lua.create_userdata(ScriptError(xray_features::dns::DnsError::Other(
                    "dns client is not available".into(),
                )))?;
                return Ok(mlua::MultiValue::from_vec(vec![
                    Value::Nil,
                    Value::Number(0.0),
                    Value::UserData(ud),
                ]));
            };
            // Go：参数 1 是 domain（必须是严格 Lua string）。
            let domain = match args.first() {
                Some(Value::String(s)) => s.to_str()?.to_string(),
                _ => {
                    return Err(mlua::Error::RuntimeError("dns.Query requires a domain".into()));
                },
            };
            let ipv4 = arg_bool(&args, 1, "dns.Query")?;
            let ipv6 = arg_bool(&args, 2, "dns.Query")?;
            let fake = arg_bool(&args, 3, "dns.Query")?;
            let option = xray_features::dns::IpOption {
                ipv4_enable: ipv4,
                ipv6_enable: ipv6,
                fake_enable: fake,
            };

            let handle = io.handle_slot.lock().clone().ok_or_else(|| {
                mlua::Error::RuntimeError("dns.Query requires an active DNS query".into())
            })?;
            let call_cancel = Arc::clone(&*io.cancel_slot.lock());
            let cancelled =
                io.runtime_cancel.load(Ordering::Acquire) || call_cancel.load(Ordering::Acquire);
            if cancelled {
                return Err(mlua::Error::RuntimeError("script query was cancelled".into()));
            }
            let deadline = *io.deadline.lock();
            let remaining = deadline.saturating_duration_since(SystemClock.now_instant());
            if remaining.is_zero() {
                return Err(mlua::Error::RuntimeError("script query timed out".into()));
            }

            let runtime_cancel = Arc::clone(&io.runtime_cancel);
            let result = handle.block_on(async {
                let query = client.lookup_ip(&domain, option);
                tokio::pin!(query);
                let cancel_wait = wait_cancelled(runtime_cancel, call_cancel);
                tokio::pin!(cancel_wait);
                match tokio::time::timeout(remaining, async {
                    tokio::select! {
                        biased;
                        _ = &mut cancel_wait => Err(xray_features::dns::DnsError::Timeout),
                        res = &mut query => res,
                    }
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(xray_features::dns::DnsError::Timeout),
                }
            });

            match result {
                Ok((ips, ttl)) => {
                    let list = lua.create_userdata(LuaIpList(ips))?;
                    Ok(mlua::MultiValue::from_vec(vec![
                        Value::UserData(list),
                        Value::Number(f64::from(ttl)),
                        Value::Nil,
                    ]))
                },
                Err(err) => {
                    let ud = lua.create_userdata(ScriptError(err))?;
                    Ok(mlua::MultiValue::from_vec(vec![
                        Value::Nil,
                        Value::Number(0.0),
                        Value::UserData(ud),
                    ]))
                },
            }
        })?;
    module.set("Query", query_fn)?;
    Ok(module)
}
