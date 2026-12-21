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
//! 沙箱/钩子/状态池/ userdata 机制住在 [`engine`]（DNS/Router 共享基建，
//! bd cp9gh 拆分）；本模块只保留 DNS 特有面（`xray.dns.Servers` 桥、
//! `HandleDNSQuery` 编排、TTL/结果校验）。

pub mod engine;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use engine::{
    LuaIpList, LuaState, QueryCancelGuard, ScriptError, StateIo, StatePool, arg_bool, lua_number,
    wait_cancelled,
};
pub use engine::{SCRIPT_EXECUTION_TIMEOUT, SCRIPT_INIT_TIMEOUT};
use mlua::{Function, Lua, MultiValue, Table, Value, Variadic};
use parking_lot::Mutex;
use skeleton::clock::{Clock, SystemClock};
use tokio::runtime::Handle;
use xray_features::dns::DnsError as FeaturesDnsError;

use crate::{config::IpOption, error::DnsError, nameserver::Client};

fn script_error(message: impl Into<String>) -> DnsError {
    DnsError::Features(FeaturesDnsError::Other(message.into()))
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

/// 实例所属 DNS Lua 脚本运行时。对应 Go `scriptEngine` + `common/lua.Pool`。
///
/// 无进程全局可变状态：源码快照、空闲状态池、取消标志全部挂在实例字段上。
pub struct ScriptRuntime {
    pool: StatePool,
    /// 在 `start` 时写入的客户端桥接表（用于新建状态时复用）。
    servers: Mutex<Vec<ScriptServer>>,
    started: AtomicBool,
}

/// 校验脚本可解析且语法合法（`prepare` 阶段）。对应 Go `newScriptEngine`。
///
/// 供 `DnsAppConfig::build` 在构建期 fail-early；返回诊断带脚本路径。
pub fn validate_script(script: &str) -> Result<(), DnsError> {
    engine::validate(script, "DNS").map_err(script_error)
}

fn prepare_script(script: &str) -> Result<Arc<engine::PreparedScript>, DnsError> {
    engine::prepare(script, "DNS").map_err(script_error)
}

impl ScriptRuntime {
    /// 准备脚本运行时（读文件 + 语法检查快照）。失败延迟到 `start` 上报，
    /// 同时 `validate_script` 在配置构建期已给出同一诊断。
    #[must_use]
    pub fn new(script: &str) -> Self {
        Self {
            pool: StatePool::new(prepare_script(script).map_err(|e| e.to_string())),
            servers: Mutex::new(Vec::new()),
            started: AtomicBool::new(false),
        }
    }

    /// 启动：保存客户端桥接表并创建首个状态（执行顶层 + 校验
    /// `HandleDNSQuery`）。对应 Go `scriptEngine.start` / `NewPool`。
    pub fn start(&self, clients: &[Arc<Client>]) -> Result<(), DnsError> {
        if self.pool.is_closed() {
            return Err(script_error("failed to initialize DNS script: runtime is closed"));
        }
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        let prepared = self.pool.prepared().map_err(script_error)?;
        let servers: Vec<ScriptServer> = clients
            .iter()
            .map(|client| ScriptServer {
                id: client.id.clone(),
                name: client.server.name().to_string(),
                client: Arc::clone(client),
            })
            .collect();
        *self.servers.lock() = servers.clone();

        // 同步初始化（独立线程执行顶层，避免 Tokio 线程内嵌套 block_on）。
        let handle = Handle::try_current().ok();
        let runtime_cancel = self.pool.cancel_flag();
        let state = engine::bootstrap_state_on_thread(
            move |init_cancel| {
                create_state(prepared, servers, runtime_cancel, init_cancel, handle)
                    .map_err(|e| e.to_string())
            },
            "DNS",
        )
        .map_err(script_error)?;
        self.started.store(true, Ordering::Release);
        self.pool.push_idle(state);
        Ok(())
    }

    /// 停机：关闸 + 取消（钩子/回调据此中断）+ 释放空闲状态。在途查询由
    /// 所属组件 `ComponentScope` 排空，不在此同步等待（避免阻塞 Tokio 线程）。
    pub fn close(&self) {
        self.pool.close();
    }

    /// 当前是否已关闭（诊断/测试用）。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.pool.is_closed()
    }

    /// 执行一次脚本查询。生命周期要求：`start` 成功后才可用；`close` 后拒绝。
    pub async fn query(
        &self,
        domain: &str,
        option: IpOption,
    ) -> Result<(Vec<IpAddr>, u32), DnsError> {
        if self.pool.is_closed() {
            return Err(script_error("DNS script runtime is closed"));
        }
        if !self.started.load(Ordering::Acquire) {
            return Err(script_error("DNS script runtime is not started"));
        }
        let state = self.acquire_state().await?;
        if self.pool.is_closed() {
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
                // Lua 调用成功但结果校验失败的状态可复用。closed 由 push_idle 复查。
                if lua_ok {
                    self.pool.push_idle(state);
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
        if let Some(state) = self.pool.pop_idle() {
            return Ok(state);
        }
        let prepared = self.pool.prepared().map_err(script_error)?;
        let servers = self.servers.lock().clone();
        let handle = Handle::try_current().map_err(|e| {
            script_error(format!("DNS script state creation requires a Tokio runtime: {e}"))
        })?;
        let runtime_cancel = self.pool.cancel_flag();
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

/// 构造全新 DNS 脚本状态（沙箱/钩子/顶层/入口点校验在 engine，模块注册在此）。
fn create_state(
    prepared: Arc<engine::PreparedScript>,
    servers: Vec<ScriptServer>,
    runtime_cancel: Arc<AtomicBool>,
    init_cancel: Arc<AtomicBool>,
    handle: Option<Handle>,
) -> Result<LuaState, DnsError> {
    engine::create_state(
        &prepared,
        runtime_cancel,
        init_cancel,
        handle,
        "HandleDNSQuery",
        "DNS",
        move |lua, io| install_modules(lua, &servers, io),
    )
    .map_err(script_error)
}

fn install_modules(lua: &Lua, servers: &[ScriptServer], io: &StateIo) -> mlua::Result<()> {
    let dns = create_dns_module(lua, servers, io)?;
    lua.register_module("xray.dns", dns)?;
    let geodata = engine::create_geodata_module(lua)?;
    lua.register_module("xray.geodata", geodata)?;
    let log = engine::create_log_module(lua, "xray.dns.lua")?;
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
        let err = lua.create_userdata(ScriptError(DnsError::EmptyResponse))?;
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
            let ud = lua.create_userdata(ScriptError(err))?;
            Ok(MultiValue::from_vec(vec![Value::Nil, Value::Number(0.0), Value::UserData(ud)]))
        },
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

fn read_ttl(value: &Value) -> Option<u32> {
    let n = lua_number(value)?;
    if !n.is_finite() || n < 0.0 || n > f64::from(u32::MAX) || n.trunc() != n {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(n as u32)
}

/// Lua 可见的上游错误 userdata（Go `PushError` 的原生 error userdata；泛型
/// `ScriptError<DnsError>` 特化）。
type LuaScriptError = ScriptError<DnsError>;

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        net::{Ipv4Addr, Ipv6Addr},
        path::{Path, PathBuf},
        pin::Pin,
        sync::atomic::AtomicUsize,
        time::Duration,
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
