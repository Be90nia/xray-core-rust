//! 路由 Lua 调度脚本运行时。对应 Go `app/router/script.go` + `app/router/lua.go`
//! （gopher-lua 5.1 语义）。状态级机制（沙箱/钩子/池/超时）复用
//! `xray_app_dns::script::engine` 共享基建（bd cp9gh：不复制第二份引擎）。
//!
//! ## 职责
//!
//! - **prepare**：`Router::init` 按 Go `newScriptEngine` 语义读脚本 + 语法编译
//!   检查——错误带脚本路径与行列上下文，失败即拒启（Go Init 同位）。
//! - **start**：由 `Router::init` 在 `Arc` 建立后调用（Go 把它放在 `Router.Start`； Rust Router
//!   无独立 start 钩子，合并到 init = 同为「启动期失败」）。创建首个 Lua 状态、执行顶层并校验
//!   `HandleRoute` 为函数。
//! - **pick_route**：借用池中状态（按需新建，空闲上限 16），在阻塞线程上执行 `HandleRoute(ctx,
//!   inboundTag, sourcePort, targetPort, localPort, targetDomain, network, protocol, user,
//!   vlessRoute, skipDNSResolve)`（Go `callLuaRoute` 的 11 参，无第 12 参），返回 `(outboundTag,
//!   ruleTag, err)`——结果校验与 Go `readLuaRouteResult` 逐条对齐（err 形态先于 tag 校验；空
//!   outbound 短路返回 `NoClue` 且不校验 ruleTag）；Lua 执行错误丢弃该状态（不可复用），结果校验
//!   错误仍复用（Go `WithState` 语义）。**脚本优先于规则与 domainStrategy** （Go `PickRoute`
//!   开头短路），且不触发 DNS 解析。
//! - **close**：`Router::close` 调用；置取消/关闸、释放空闲状态。
//!
//! ## 脚本 API（对齐 Go `app/router/lua.go` + `script.go` 注册面）
//!
//! - `require("xray.router")`：`NetworkUnknown=0` / `NetworkTCP=2` / `NetworkUDP=3` /
//!   `NetworkUNIX=4`（Go proto 枚举值）、`LocalOS`（Go `runtime.GOOS` 名，macOS 映射
//!   `darwin`）、`PickOutbound(balancerTag) -> tag, err`（live balancers 查表 +
//!   `Balancer::pick_outbound`）、`FindProcess(ctx) -> pid, name, path, err` （condition.rs
//!   平台进程反查，含 Android provider）。
//! - Context userdata（仅 4 方法，Go `xray.router.Context` 同形）： `GetSourceIPs` / `GetTargetIPs`
//!   / `GetLocalIPs`（IP 列表 userdata）与 `GetAttributes`（只读属性 userdata，`attrs.key`
//!   取值、缺失为 nil）。
//! - `require("xray.dns")`：仅 `Query(domain, ipv4, ipv6, fake)`（feature `DnsClient` 背书；Rust
//!   feature 面无 server 枚举 ⇒ 无 `Servers` 键，Go 对未知 client
//!   类型同形）；`require("xray.geodata")` / `require("xray.log")` 与 DNS 脚本共用。
//!
//! ## Rust 适配差异（Go parity 备注）
//!
//! - 模块闭包经 `Weak<Router>` 活引 live balancers/dns（避免 Router→engine→ state→闭包→Router
//!   强引用环）；Router 已释放时回调显式报错（Go 靠 GC 永活）。
//! - Context 是每次调用的**快照** userdata（Go 传活引用；Rust 状态池化后无法
//!   借用跨调用上下文）。nil slice vs 空 slice 在 `&[IpAddr]` 不可区分 ⇒ IP 列表 恒
//!   userdata（空列表 `#ips == 0`）。
//! - 同步 `Router::pick_route` 的脚本路径在专用线程 + 独立 current-thread runtime 上执行（Go
//!   `Pool.WithState` 本就阻塞；生产异步路径走 `pick_route_resolved` 的 spawn_blocking
//!   版本，不占执行器线程）。

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use mlua::{Function, Lua, MetaMethod, MultiValue, UserData, UserDataMethods, Value, Variadic};
use skeleton::clock::Clock as _;
use tokio::runtime::Handle;
use xray_app_dns::script::{engine, engine::ScriptError};
use xray_common::net::network::Network;

use crate::{
    condition::{ProcessQuery, find_process, go_os_name},
    context::RoutingContext,
    error::RouterError,
    router::{Route, Router},
};

fn script_err(message: impl Into<String>) -> RouterError {
    RouterError::Other(message.into())
}

/// 每次 pick 的上下文快照（caller 线程构造，moved 进阻塞线程）。
pub(crate) struct RouteSnapshot {
    pub(crate) source_ips: Vec<IpAddr>,
    pub(crate) target_ips: Vec<IpAddr>,
    pub(crate) local_ips: Vec<IpAddr>,
    pub(crate) attributes: HashMap<String, String>,
    pub(crate) inbound_tag: String,
    pub(crate) source_port: u16,
    pub(crate) target_port: u16,
    pub(crate) local_port: u16,
    pub(crate) target_domain: String,
    pub(crate) network: Network,
    pub(crate) protocol: String,
    pub(crate) user: String,
    pub(crate) vless_route: u16,
    pub(crate) skip_dns_resolve: bool,
}

impl RouteSnapshot {
    #[must_use]
    pub(crate) fn from_ctx(ctx: &dyn RoutingContext) -> Self {
        Self {
            source_ips: ctx.get_source_ips().to_vec(),
            target_ips: ctx.get_target_ips().to_vec(),
            local_ips: ctx.get_local_ips().to_vec(),
            attributes: ctx.get_attributes().clone(),
            inbound_tag: ctx.get_inbound_tag().to_string(),
            source_port: ctx.get_source_port().value(),
            target_port: ctx.get_target_port().value(),
            local_port: ctx.get_local_port().value(),
            target_domain: ctx.get_target_domain().to_string(),
            network: ctx.get_network(),
            protocol: ctx.get_protocol().to_string(),
            user: ctx.get_user().to_string(),
            vless_route: ctx.get_vless_route().value(),
            skip_dns_resolve: ctx.get_skip_dns_resolve(),
        }
    }
}

/// Go proto `Network` 枚举值（Lua 常量与 ctx network 参数共用）。
fn network_lua_number(network: Network) -> f64 {
    match network {
        Network::TCP => 2.0,
        Network::UDP => 3.0,
        Network::Unix => 4.0,
    }
}

/// 实例所属路由 Lua 脚本运行时。对应 Go `router.scriptEngine` + `common/lua.Pool`。
pub struct RouterScriptEngine {
    pool: engine::StatePool,
    started: AtomicBool,
}

impl RouterScriptEngine {
    /// 读脚本 + 语法编译检查（Go `newScriptEngine` / Router.Init 期）。
    pub fn prepare(script: &str) -> Result<Self, RouterError> {
        Ok(Self {
            // 池持有 String 形诊断（pool.prepared() 出口统一 script_err 折错）。
            pool: engine::StatePool::new(engine::prepare(script, "routing")),
            started: AtomicBool::new(false),
        })
    }

    /// 启动：创建首个状态（执行顶层 + 校验 `HandleRoute`）。对应 Go
    /// `scriptEngine.start` / `NewPool`；失败即启动失败（Go Router.Start 同位）。
    pub fn start(&self, owner: std::sync::Weak<Router>) -> Result<(), RouterError> {
        if self.pool.is_closed() {
            return Err(script_err("failed to initialize routing script: runtime is closed"));
        }
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        let prepared = self.pool.prepared().map_err(script_err)?;
        let runtime_cancel = self.pool.cancel_flag();
        let state = engine::bootstrap_state_on_thread(
            move |init_cancel| create_state(&prepared, runtime_cancel, init_cancel, None, owner),
            "routing",
        )
        .map_err(script_err)?;
        self.started.store(true, Ordering::Release);
        self.pool.push_idle(state);
        Ok(())
    }

    /// 停机：关闸 + 取消 + 释放空闲状态。在途 pick 由调用方 await 到期。
    pub fn close(&self) {
        self.pool.close();
    }

    /// 当前是否已关闭（诊断/测试用）。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.pool.is_closed()
    }

    /// 执行一次脚本选路（异步路径；生产 `pick_route_resolved` 入口）。
    /// `pub(crate)`：签名带 crate 内 `RouteSnapshot`（快照按值 move 进阻塞线程）。
    pub(crate) async fn pick_route(
        self: Arc<Self>,
        snapshot: RouteSnapshot,
        owner: std::sync::Weak<Router>,
    ) -> Result<Route, RouterError> {
        if self.pool.is_closed() {
            return Err(script_err("routing script runtime is closed"));
        }
        if !self.started.load(Ordering::Acquire) {
            return Err(script_err("routing script runtime is not started"));
        }
        let state = self.acquire_state(owner).await?;
        if self.pool.is_closed() {
            drop(state);
            return Err(script_err("routing script runtime is closed"));
        }

        let deadline =
            skeleton::clock::SystemClock.now_instant() + engine::SCRIPT_EXECUTION_TIMEOUT;
        let call_cancel = Arc::new(AtomicBool::new(false));
        let _guard = engine::QueryCancelGuard(Arc::clone(&call_cancel));
        let handle = Handle::try_current().map_err(|e| {
            script_err(format!("routing script execution requires a Tokio runtime: {e}"))
        })?;

        let fut = tokio::task::spawn_blocking(move || {
            *state.io.deadline.lock() = deadline;
            *state.io.cancel_slot.lock() = Arc::clone(&call_cancel);
            *state.io.handle_slot.lock() = Some(handle);
            let (outcome, lua_ok) = run_lua_route(&state.lua, snapshot);
            *state.io.handle_slot.lock() = None;
            (state, outcome, lua_ok)
        });

        match tokio::time::timeout(engine::SCRIPT_EXECUTION_TIMEOUT, fut).await {
            Ok(Ok((state, outcome, lua_ok))) => {
                // Go Pool.WithState：Lua 调用本身失败的状态不可复用（丢弃）；
                // Lua 调用成功但结果校验失败的状态可复用。closed 由 push_idle 复查。
                if lua_ok {
                    self.pool.push_idle(state);
                }
                outcome
            },
            Ok(Err(join_err)) => Err(script_err(format!("routing script task failed: {join_err}"))),
            Err(_) => Err(script_err(format!(
                "routing script execution timed out after {}s",
                engine::SCRIPT_EXECUTION_TIMEOUT.as_secs()
            ))),
        }
    }

    async fn acquire_state(
        &self,
        owner: std::sync::Weak<Router>,
    ) -> Result<engine::LuaState, RouterError> {
        if let Some(state) = self.pool.pop_idle() {
            return Ok(state);
        }
        let prepared = self.pool.prepared().map_err(script_err)?;
        let handle = Handle::try_current().map_err(|e| {
            script_err(format!("routing script state creation requires a Tokio runtime: {e}"))
        })?;
        let runtime_cancel = self.pool.cancel_flag();
        let init_cancel = Arc::new(AtomicBool::new(false));
        let _guard = engine::QueryCancelGuard(Arc::clone(&init_cancel));
        let fut = tokio::task::spawn_blocking(move || {
            create_state(&prepared, runtime_cancel, init_cancel, Some(handle), owner)
        });
        match tokio::time::timeout(engine::SCRIPT_INIT_TIMEOUT, fut).await {
            Ok(Ok(Ok(state))) => Ok(state),
            Ok(Ok(Err(err))) => Err(script_err(err)),
            Ok(Err(join_err)) => Err(script_err(format!(
                "failed to initialize routing script: state creation failed: {join_err}"
            ))),
            Err(_) => Err(script_err(format!(
                "failed to initialize routing script: initialization timed out after {}s",
                engine::SCRIPT_INIT_TIMEOUT.as_secs()
            ))),
        }
    }
}

impl Drop for RouterScriptEngine {
    fn drop(&mut self) {
        self.close();
    }
}

/// 同步 `Router::pick_route` 的脚本路径：专用线程 + 独立 current-thread runtime
/// 上执行异步 pick（Go `Pool.WithState` 本就阻塞调用方；此处把阻塞搬出 Tokio
/// 执行器线程，纯同步/测试上下文与异步上下文行为一致）。
pub(crate) fn pick_route_blocking(
    engine: &Arc<RouterScriptEngine>,
    snapshot: RouteSnapshot,
    owner: std::sync::Weak<Router>,
) -> Result<Route, RouterError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let engine = Arc::clone(engine);
    let join = std::thread::Builder::new()
        .name("xray-router-lua-route".to_string())
        .spawn(move || {
            let result = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt.block_on(engine.pick_route(snapshot, owner)),
                Err(e) => Err(script_err(format!("routing script runtime unavailable: {e}"))),
            };
            let _ = tx.send(result);
        })
        .map_err(|e| script_err(format!("failed to run routing script: {e}")))?;
    match rx.recv() {
        Ok(result) => {
            let _ = join;
            result
        },
        Err(_) => {
            let _ = join;
            Err(script_err("routing script worker panicked"))
        },
    }
}

/// 构造全新路由脚本状态（沙箱/钩子/顶层/入口点校验在共享 engine，模块注册在此）。
fn create_state(
    prepared: &engine::PreparedScript,
    runtime_cancel: Arc<AtomicBool>,
    init_cancel: Arc<AtomicBool>,
    handle: Option<Handle>,
    owner: std::sync::Weak<Router>,
) -> Result<engine::LuaState, String> {
    engine::create_state(
        prepared,
        runtime_cancel,
        init_cancel,
        handle,
        "HandleRoute",
        "routing",
        move |lua, io| install_modules(lua, &owner, io),
    )
}

fn install_modules(
    lua: &Lua,
    owner: &std::sync::Weak<Router>,
    io: &engine::StateIo,
) -> mlua::Result<()> {
    // Go `dns.RegisterLua(L, router.dns)`：模块背书 router.dns——Rust 在调用期
    // 经 owner 弱引用解析（set_dns_client 晚于 init 的首态创建，生产等价）。
    let dns_owner = owner.clone();
    let dns = engine::create_client_dns_module(
        lua,
        move || dns_owner.upgrade().and_then(|router| router.dns_client()),
        io,
    )?;
    lua.register_module("xray.dns", dns)?;
    let geodata = engine::create_geodata_module(lua)?;
    lua.register_module("xray.geodata", geodata)?;
    let log = engine::create_log_module(lua, "xray.router.lua")?;
    lua.register_module("xray.log", log)?;
    let router_module = create_router_module(lua, owner)?;
    lua.register_module("xray.router", router_module)?;
    Ok(())
}

/// `xray.router` 模块（Go `Router.RegisterLua` 的 preload 面）。
fn create_router_module(lua: &Lua, owner: &std::sync::Weak<Router>) -> mlua::Result<mlua::Table> {
    let module = lua.create_table()?;
    module.set("NetworkUnknown", 0.0)?;
    module.set("NetworkTCP", 2.0)?;
    module.set("NetworkUDP", 3.0)?;
    module.set("NetworkUNIX", 4.0)?;
    module.set("LocalOS", go_os_name(std::env::consts::OS))?;

    let pick_owner = owner.clone();
    module.set(
        "PickOutbound",
        lua.create_function(move |lua, args: Variadic<Value>| {
            let tag = match args.first() {
                Some(Value::String(s)) => s.to_str()?.to_string(),
                _ => {
                    return Err(mlua::Error::RuntimeError("balancer tag must be a string".into()));
                },
            };
            let Some(router) = pick_owner.upgrade() else {
                return Err(mlua::Error::RuntimeError("router is unavailable".into()));
            };
            let Some(balancer) = router.get_balancer(&tag) else {
                let err = lua.create_userdata(ScriptError(RouterError::BalancerNotFound(tag)))?;
                return Ok((Value::Nil, Value::UserData(err)));
            };
            match balancer.pick_outbound() {
                Ok(tag) => Ok((Value::String(lua.create_string(tag)?), Value::Nil)),
                Err(e) => {
                    let empty = lua.create_string("")?;
                    let err = lua.create_userdata(ScriptError(e))?;
                    Ok((Value::String(empty), Value::UserData(err)))
                },
            }
        })?,
    )?;

    module.set(
        "FindProcess",
        lua.create_function(move |lua, args: Variadic<Value>| {
            let ud = match args.first() {
                Some(Value::UserData(ud)) => ud,
                _ => {
                    return Err(mlua::Error::RuntimeError("routing context expected".into()));
                },
            };
            let ctx = ud
                .borrow::<LuaRouteContext>()
                .map_err(|_| mlua::Error::RuntimeError("routing context expected".into()))?;
            let (pid, name, path, err) = match find_process_query(&ctx) {
                Ok(query) => match find_process(
                    query.network,
                    query.source_ip,
                    query.source_port,
                    query.dest,
                ) {
                    Some(info) => {
                        (Value::Integer(i64::from(info.pid)), info.name, info.exe_path, Value::Nil)
                    },
                    // Rust 平台反查把「未找到/不支持/非本机源」折叠为 None
                    // （内部已按站点诊断），Lua 面统一报 process not found。
                    None => (
                        Value::Integer(0),
                        String::new(),
                        String::new(),
                        Value::UserData(lua.create_userdata(ScriptError(RouterError::Other(
                            "process not found".into(),
                        )))?),
                    ),
                },
                Err(msg) => (
                    Value::Integer(0),
                    String::new(),
                    String::new(),
                    Value::UserData(lua.create_userdata(ScriptError(RouterError::Other(msg)))?),
                ),
            };
            Ok((pid, name, path, err))
        })?,
    )?;
    Ok(module)
}

/// Go `findProcess(ctx, finder)` 的 ctx→查询参数推导（纯函数，可直接对拍单测）：
/// 源 IP 取首个、网络必须 TCP/UDP、目标取首个 target IP + 端口（无目标 = None，
/// 对应 Go 空 `dstIP`/`dstPort`）。
fn find_process_query(ctx: &LuaRouteContext) -> Result<ProcessQuery, String> {
    let Some(&source_ip) = ctx.source_ips.first() else {
        return Err("process lookup requires a source IP".to_string());
    };
    let network = match ctx.network {
        Network::TCP | Network::UDP => ctx.network,
        Network::Unix => return Err("process lookup requires TCP or UDP".to_string()),
    };
    let dest = ctx.target_ips.first().map(|ip| (*ip, ctx.target_port));
    Ok(ProcessQuery { network, source_ip, source_port: ctx.source_port, dest })
}

/// Lua 可见的路由上下文快照 userdata（Go `xray.router.Context`；仅 4 方法）。
struct LuaRouteContext {
    source_ips: Vec<IpAddr>,
    target_ips: Vec<IpAddr>,
    local_ips: Vec<IpAddr>,
    attributes: HashMap<String, String>,
    network: Network,
    source_port: u16,
    target_port: u16,
}

impl From<&RouteSnapshot> for LuaRouteContext {
    fn from(snapshot: &RouteSnapshot) -> Self {
        Self {
            source_ips: snapshot.source_ips.clone(),
            target_ips: snapshot.target_ips.clone(),
            local_ips: snapshot.local_ips.clone(),
            attributes: snapshot.attributes.clone(),
            network: snapshot.network,
            source_port: snapshot.source_port,
            target_port: snapshot.target_port,
        }
    }
}

impl UserData for LuaRouteContext {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("GetSourceIPs", |lua, this, ()| {
            lua.create_userdata(engine::LuaIpList(this.source_ips.clone())).map(Value::UserData)
        });
        methods.add_method("GetTargetIPs", |lua, this, ()| {
            lua.create_userdata(engine::LuaIpList(this.target_ips.clone())).map(Value::UserData)
        });
        methods.add_method("GetLocalIPs", |lua, this, ()| {
            lua.create_userdata(engine::LuaIpList(this.local_ips.clone())).map(Value::UserData)
        });
        methods.add_method("GetAttributes", |lua, this, ()| {
            lua.create_userdata(LuaAttributes(this.attributes.clone())).map(Value::UserData)
        });
    }
}

/// Lua 可见的只读属性 userdata（Go `xray.router.Attributes`；`attrs.key` 取值，
/// 缺失为 nil，赋值因无 `__newindex` 而报错——Go 只读语义同）。
struct LuaAttributes(HashMap<String, String>);

impl UserData for LuaAttributes {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |_, this, key: String| {
            Ok(this.0.get(&key).cloned())
        });
    }
}

/// 执行 `HandleRoute` 并读 `(outboundTag, ruleTag, err)`。返回
/// `(结果, Lua 调用本身是否成功)`——后者驱动状态归还（Go `WithState` 语义）。
fn run_lua_route(lua: &Lua, snapshot: RouteSnapshot) -> (Result<Route, RouterError>, bool) {
    let handler: Function = match lua.globals().get::<Value>("HandleRoute") {
        Ok(Value::Function(f)) => f,
        Ok(_) | Err(_) => {
            return (Err(script_err("routing script must define HandleRoute(...)")), false);
        },
    };
    let ctx_ud = match lua.create_userdata(LuaRouteContext::from(&snapshot)) {
        Ok(ud) => ud,
        Err(e) => {
            return (Err(script_err(format!("routing script execution failed: {e}"))), false);
        },
    };
    // Go `callLuaRoute` 的 11 参（顺序一致；端口为 Lua number，targetDomain 小写）。
    let args = (
        Value::UserData(ctx_ud),
        snapshot.inbound_tag.clone(),
        f64::from(snapshot.source_port),
        f64::from(snapshot.target_port),
        f64::from(snapshot.local_port),
        snapshot.target_domain.to_lowercase(),
        network_lua_number(snapshot.network),
        snapshot.protocol.clone(),
        snapshot.user.clone(),
        f64::from(snapshot.vless_route),
        snapshot.skip_dns_resolve,
    );
    let values: MultiValue = match handler.call(args) {
        Ok(v) => v,
        Err(e) => {
            return (Err(script_err(format!("routing script execution failed: {e}"))), false);
        },
    };
    // Go CallByParam(NRet=3)：缺省返回值补 nil，多余忽略。
    let values = values.into_vec();
    let get = |idx: usize| values.get(idx).cloned().unwrap_or(Value::Nil);
    (read_lua_route_result(get(0), get(1), get(2)), true)
}

/// 读 `(outboundTag, ruleTag, err)`。对齐 Go `readLuaRouteResult`：
/// err 形态**先**校验（native error 优先返回）；outbound 空/nil 短路返回
/// `NoClue` 且不校验 ruleTag（Go early-return）；否则 ruleTag 必须 string/nil。
fn read_lua_route_result(
    out_val: Value,
    rule_val: Value,
    err_val: Value,
) -> Result<Route, RouterError> {
    let route_err: Option<RouterError> = match err_val {
        Value::Nil => None,
        Value::UserData(ud) => match ud.borrow::<ScriptError<RouterError>>() {
            Ok(err) => Some(err.0.clone()),
            Err(_) => {
                return Err(script_err("routing script error must be an error or string"));
            },
        },
        Value::String(s) => Some(script_err(s.to_string_lossy())),
        _ => return Err(script_err("routing script error must be an error or string")),
    };
    if let Some(err) = route_err {
        return Err(err);
    }

    let outbound_tag = match out_val {
        Value::Nil => String::new(),
        Value::String(s) => s.to_str().map_err(|e| script_err(e.to_string()))?.to_string(),
        _ => {
            return Err(script_err("routing script outboundTag must be a string or nil"));
        },
    };
    // Go：`if err != nil || outboundTag == "" { return "", "", err }`——空 tag
    // 不再看 ruleTag；pickRoute 侧空 tag → common.ErrNoClue。
    if outbound_tag.is_empty() {
        return Err(RouterError::NoClue);
    }
    let rule_tag = match rule_val {
        Value::Nil => String::new(),
        Value::String(s) => s.to_str().map_err(|e| script_err(e.to_string()))?.to_string(),
        _ => return Err(script_err("routing script ruleTag must be a string")),
    };
    Ok(Route { outbound_tag, rule_tag, outbound_group_tags: Vec::new() })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——时钟禁令只约束生产路径"
    )]
    use std::{net::Ipv4Addr, path::PathBuf, time::Duration};

    use xray_proto::xray::app::router::{BalancingRule, Config};

    use super::*;
    use crate::{balancing::SimpleSelector, context::RoutingData};

    /// Go `writeRouteScript` 同形：临时目录写唯一 .lua。
    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    fn route_script(dir: &std::path::Path, body: &str) -> String {
        write_script(dir, &format!("route-script-{}.lua", uuid::Uuid::new_v4()), body)
            .display()
            .to_string()
    }

    /// Go `startLuaRouter` 同形：roundrobin 单成员 balancer + 脚本路由。
    fn start_script_router(script_path: &str) -> Result<Arc<Router>, RouterError> {
        let cfg = Config {
            script: script_path.to_string(),
            balancing_rule: vec![BalancingRule {
                tag: "balance".into(),
                outbound_selector: vec!["a".into()],
                strategy: "roundrobin".into(),
                strategy_settings: None,
                fallback_tag: String::new(),
            }],
            ..Config::default()
        };
        let ohm = Arc::new(SimpleSelector::from_tags(["a"]));
        Router::init(&cfg, ohm, None, None)
    }

    fn lua_test_ctx() -> RoutingData {
        // Go `newLuaRouteTestContext` 同参（lua_test.go:29-48 对拍基准）。
        let mut ctx = RoutingData::new()
            .with_target_port(443.into())
            .with_target_domain("Mixed.Example.")
            .with_network(Network::TCP);
        ctx.source_ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        ctx.source_port = 1234.into();
        ctx.target_ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))];
        ctx.local_ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        ctx.local_port = 5678.into();
        ctx.vless_route = 4321.into();
        ctx.protocol = "tls".into();
        ctx.user = "user@example.com".into();
        ctx.inbound_tag = "in".into();
        ctx.skip_dns_resolve = true;
        ctx.attributes.insert("key".into(), "value".into());
        ctx
    }

    // ── Go TestRouterScriptRouting 的 8 用例对拍 ─────────────────────

    /// (name, body, wantTag, wantRule, wantMessage)
    type FixtureCase = (
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
    );

    #[tokio::test]
    async fn go_route_script_fixture_semantics() {
        let dir = std::env::temp_dir();
        let cases: &[FixtureCase] = &[
            // (name, body, wantTag, wantRule, wantMessage)
            ("route", r#"return "lua-out", "lua-rule""#, Some("lua-out"), Some("lua-rule"), None),
            ("no match", "return nil", None, None, None),
            ("empty tag", r#"return """#, None, None, None),
            (
                "balancer error",
                r#"local tag, err = router.PickOutbound("missing"); return tag, nil, err"#,
                None,
                None,
                Some("not found"),
            ),
            ("string error", r#"return nil, nil, "blocked""#, None, None, Some("blocked")),
            ("invalid tag", "return false", None, None, Some("outboundTag")),
            ("invalid rule", r#"return "lua-out", false"#, None, None, Some("ruleTag")),
            (
                "execution error",
                r#"error("execution failed")"#,
                None,
                None,
                Some("execution failed"),
            ),
        ];
        for (name, body, want_tag, want_rule, want_msg) in cases {
            let script = route_script(
                &dir,
                &format!(
                    r#"
local router = require("xray.router")
local calls = 0
function HandleRoute(ctx, inbound)
    calls = calls + 1
    if inbound == "count" then return "lua-out", tostring(calls) end
    {body}
end
"#
                ),
            );
            let router = start_script_router(&script).expect("start router");
            let route = router.pick_route(&lua_test_ctx());
            match (want_tag, want_msg) {
                (Some(tag), _) => {
                    let route = route.unwrap_or_else(|e| {
                        panic!("[{name}] unexpected error: {e}");
                    });
                    assert_eq!(route.outbound_tag, *tag, "[{name}] tag");
                    assert_eq!(route.rule_tag, want_rule.unwrap_or_default(), "[{name}] rule");
                },
                (None, Some(msg)) => {
                    let err = route.expect_err(&format!("[{name}] want error"));
                    assert!(err.to_string().contains(msg), "[{name}] {err}");
                },
                (None, None) => {
                    let err = route.expect_err(&format!("[{name}] want NoClue"));
                    assert!(matches!(err, RouterError::NoClue), "[{name}] {err}");
                },
            }

            // 状态复用：第二次 pick 走同一状态，calls 递增（Go wantCalls="2"）。
            let mut ctx = lua_test_ctx();
            ctx.inbound_tag = "count".into();
            let route = router.pick_route(&ctx).expect("count pick");
            let expected_calls = if *want_msg == Some("execution failed") { "1" } else { "2" };
            assert_eq!(route.rule_tag, expected_calls, "[{name}] calls counter");
        }
    }

    // ── Go TestRouterScriptStartup 对拍（Rust 合并 Init/Start 期，全在 init 失败）──

    #[test]
    fn route_script_startup_validation() {
        let dir = std::env::temp_dir();
        // 语法错误：prepare 期失败。
        let script = route_script(&dir, "function HandleRoute(");
        let err = start_script_router(&script)
            .err()
            .unwrap_or_else(|| panic!("syntax error must fail init"));
        assert!(err.to_string().contains("failed to prepare routing script"), "{err}");
        assert!(err.to_string().contains("route-script"), "missing path context: {err}");

        // 缺少 HandleRoute / 入口非函数 / 顶层错误：start 期失败。
        for (name, body) in [
            ("missing hook", "value = 1"),
            ("invalid hook", "HandleRoute = true"),
            ("init error", r#"error("setup failed")"#),
        ] {
            let script = route_script(&dir, body);
            let err = start_script_router(&script)
                .err()
                .unwrap_or_else(|| panic!("{name} must fail init"));
            assert!(
                err.to_string().contains("failed to initialize routing script"),
                "[{name}] {err}"
            );
        }

        // 缺文件：prepare 期失败。
        let missing = dir.join(format!("missing-{}.lua", uuid::Uuid::new_v4()));
        let err = start_script_router(&missing.display().to_string()).err().expect("missing file");
        assert!(err.to_string().contains("failed to prepare routing script"), "{err}");
    }

    // ── Go TestRouterScriptModules 对拍（client 形 dns 模块）────────────

    struct StubDns {
        ips: Vec<IpAddr>,
        ttl: u32,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl xray_features::dns::DnsClient for StubDns {
        async fn lookup_ip(
            &self,
            domain: &str,
            option: xray_features::dns::IpOption,
        ) -> Result<(Vec<IpAddr>, u32), xray_features::dns::DnsError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Go callLuaRoute 传 strings.ToLower(targetDomain)：带尾点的小写形。
            assert_eq!(domain, "mixed.example.", "dns.Query domain");
            assert!(option.ipv4_enable && !option.ipv6_enable && option.fake_enable);
            Ok((self.ips.clone(), self.ttl))
        }
    }

    #[tokio::test]
    async fn go_route_script_modules_surface() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local dns = require("xray.dns")
local router = require("xray.router")
local matcher = require("xray.geodata").BuildIPMatcher("127.0.0.0/8")
assert(dns.Servers == nil and type(dns.Query) == "function")
assert(type(require("xray.log").Info) == "function")
assert(router.NetworkUnknown == 0 and router.NetworkTCP == 2)
assert(router.NetworkUDP == 3 and router.NetworkUNIX == 4)
assert(router.BuildIPMatcher == nil and router.BuildDomainMatcher == nil)
assert(type(router.LocalOS) == "string")
function HandleRoute(ctx, inbound, sourcePort, targetPort, localPort, domain)
    assert(sourcePort == 1234 and targetPort == 443 and localPort == 5678)
    local ips, ttl, err = dns.Query(domain, true, false, true)
    assert(not err and ttl == 17)
    assert(matcher:AnyMatch(ips) and matcher:AnyMatch(ctx:GetTargetIPs()))
    return "out"
end
"#,
        );
        let router = start_script_router(&script).expect("start");
        let stub = Arc::new(StubDns {
            ips: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7))],
            ttl: 17,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        router.set_dns_client(stub.clone() as Arc<dyn xray_features::dns::DnsClient>);
        let ctx = lua_test_ctx();
        let route = router.pick_route_resolved(&ctx).await.expect("script route");
        assert_eq!(route.outbound_tag, "out");
        assert_eq!(stub.calls.load(Ordering::SeqCst), 1, "dns.Query called once");
    }

    // ── Go TestLuaRouteBinding 对拍（11 参 + ctx 面 + 只读属性）─────────

    #[tokio::test]
    async fn go_lua_route_binding() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r##"
local router = require("xray.router")
local matcher = require("xray.geodata").BuildIPMatcher("127.0.0.0/8")
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort,
    targetDomain, network, protocol, user, vlessRoute, skipDNSResolve, ...)
    assert(select("#", ...) == 0)
    assert(inboundTag == "in" and sourcePort == 1234 and targetPort == 443 and localPort == 5678)
    assert(targetDomain == "mixed.example." and network == router.NetworkTCP)
    assert(protocol == "tls" and user == "user@example.com" and vlessRoute == 4321 and skipDNSResolve)
    assert(ctx.GetNetwork == nil and ctx.Context == nil)
    local sourceIPs, targetIPs, localIPs = ctx:GetSourceIPs(), ctx:GetTargetIPs(), ctx:GetLocalIPs()
    local attributes = ctx:GetAttributes()
    assert(#sourceIPs == 1 and #targetIPs == 1 and #localIPs == 1)
    assert(sourceIPs[1]:String() == "127.0.0.2" and targetIPs[1]:String() == "127.0.0.3")
    assert(localIPs[1]:String() == "127.0.0.1")
    assert(matcher:Match(sourceIPs[1]) and matcher:Match(targetIPs[1]) and matcher:Match(localIPs[1]))
    assert(matcher:AnyMatch(sourceIPs) and matcher:AnyMatch(targetIPs) and matcher:AnyMatch(localIPs))
    local matched = matcher:FilterIPs(targetIPs)
    assert(#matched == 1 and matched[1]:Equal(targetIPs[1]))
    assert(attributes.key == "value" and attributes.missing == nil)
    assert(not pcall(function() attributes.key = "changed" end))
    return "out", "rule"
end
"##,
        );
        let router = start_script_router(&script).expect("start");
        let ctx = lua_test_ctx();
        let route = router.pick_route(&ctx).expect("binding route");
        assert_eq!(route.outbound_tag, "out");
        assert_eq!(route.rule_tag, "rule");
    }

    /// Go TestLuaRouteEmptyIPs 的「empty」分支（nil slice 在 `&[IpAddr]` 不可表达，
    /// 恒 userdata `#ips == 0`）。
    #[tokio::test]
    async fn lua_route_empty_ips() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
function HandleRoute(ctx)
    for _, name in ipairs({"GetSourceIPs", "GetTargetIPs", "GetLocalIPs"}) do
        local ips = ctx[name](ctx)
        assert(type(ips) == "userdata" and #ips == 0)
        assert(not pcall(function() return ips[1] end))
    end
    return "out"
end
"#,
        );
        let router = start_script_router(&script).expect("start");
        let ctx = RoutingData::new();
        let route = router.pick_route(&ctx).expect("empty ips route");
        assert_eq!(route.outbound_tag, "out");
    }

    // ── Go TestFindProcess 对拍：ctx→查询推导（纯函数）+ Lua 面错误路径 ──

    #[test]
    fn find_process_query_derivation() {
        let mut ctx = lua_test_ctx();
        let snapshot = RouteSnapshot::from_ctx(&ctx);
        let lua_ctx = LuaRouteContext::from(&snapshot);
        let query = find_process_query(&lua_ctx).expect("tcp query");
        assert_eq!(query.network, Network::TCP);
        assert_eq!(query.source_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        assert_eq!(query.source_port, 1234);
        assert_eq!(query.dest, Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), 443)));

        ctx.source_ips.clear();
        let snapshot = RouteSnapshot::from_ctx(&ctx);
        let err = find_process_query(&LuaRouteContext::from(&snapshot)).unwrap_err();
        assert_eq!(err, "process lookup requires a source IP");

        // UNIX 网络：源 IP 先恢复（推导顺序 = 源校验先于网络校验，Go 同序）。
        ctx.source_ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        ctx.network = Network::Unix;
        let snapshot = RouteSnapshot::from_ctx(&ctx);
        let err = find_process_query(&LuaRouteContext::from(&snapshot)).unwrap_err();
        assert_eq!(err, "process lookup requires TCP or UDP");

        // 无目标：dest = None（Go 空 dstIP/dstPort）。
        ctx.network = Network::UDP;
        ctx.target_ips.clear();
        let snapshot = RouteSnapshot::from_ctx(&ctx);
        let query = find_process_query(&LuaRouteContext::from(&snapshot)).expect("udp query");
        assert_eq!(query.network, Network::UDP);
        assert_eq!(query.dest, None);
    }

    #[tokio::test]
    async fn lua_find_process_error_paths() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local router = require("xray.router")
function HandleRoute(ctx)
    local pid, name, path, err
    if ctx:GetAttributes()["mode"] == "nosource" then
        pid, name, path, err = 0, "", "", "forced"
    else
        pid, name, path, err = router.FindProcess(ctx)
    end
    if err then return nil, nil, tostring(err) end
    return pid
end
"#,
        );
        let router = start_script_router(&script).expect("start");
        // 本机源 + 未占用端口：平台反查 None → err（Windows/Linux/macOS/其他一致）。
        let route_err =
            router.pick_route(&lua_test_ctx()).expect_err("unbound socket must yield lookup error");
        assert!(route_err.to_string().contains("process"), "{route_err}");

        // UNIX 网络：推导期错误，平台反查不被调用。
        let mut unix_ctx = RoutingData::new().with_network(Network::Unix);
        unix_ctx.source_ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        let route_err =
            router.pick_route(&unix_ctx).expect_err("unix network must yield derivation error");
        assert!(
            route_err.to_string().contains("process lookup requires TCP or UDP"),
            "{route_err}"
        );
    }

    // ── Go TestRouterScriptBalancerReload 对拍 ───────────────────────

    #[tokio::test]
    async fn route_script_balancer_reload_and_override() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, "balanced", err
end
"#,
        );
        let mk_cfg = |selector: &str| Config {
            script: script.clone(),
            balancing_rule: vec![BalancingRule {
                tag: "balance".into(),
                outbound_selector: vec![selector.into()],
                strategy: "roundrobin".into(),
                strategy_settings: None,
                fallback_tag: String::new(),
            }],
            ..Config::default()
        };
        // Go `luaRouteOutboundManager.Select` 原样返回 selectors（不过滤）；
        // Rust 用 SimpleSelector 充当 ohm，候选须包含 reload 前后的 tag。
        let router = Router::init(
            &Config {
                script: script.clone(),
                balancing_rule: vec![BalancingRule {
                    tag: "balance".into(),
                    outbound_selector: vec!["a".into()],
                    strategy: "roundrobin".into(),
                    strategy_settings: None,
                    fallback_tag: String::new(),
                }],
                ..Config::default()
            },
            Arc::new(SimpleSelector::from_tags(["a", "b"])),
            None,
            None,
        )
        .expect("start");
        let pick = |router: &Router| -> String {
            let route = router.pick_route(&RoutingData::new()).expect("pick");
            assert_eq!(route.rule_tag, "balanced");
            route.outbound_tag
        };
        assert_eq!(pick(&router), "a");
        router.override_balancer("balance", "override").expect("override");
        assert_eq!(pick(&router), "override");
        router.override_balancer("balance", "").expect("clear override");
        assert_eq!(pick(&router), "a");
        let reloaded = mk_cfg("b");
        router.reload_rules(&reloaded, false).expect("reload");
        assert_eq!(pick(&router), "b");

        // 未配置 tag 不存在时脚本拿 Go "balancer <tag> not found" 错误。
        let missing = route_script(
            &dir,
            r#"
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("missing")
    assert(tag == nil and err ~= nil)
    return nil, nil, tostring(err)
end
"#,
        );
        let router = start_script_router(&missing).expect("start");
        let err = router.pick_route(&RoutingData::new()).expect_err("missing balancer");
        assert!(err.to_string().contains("balancer missing not found"), "{err}");
    }

    // ── Go TestRouterScriptConcurrentBalancerReload 对拍 ─────────────

    #[tokio::test]
    async fn route_script_concurrent_picks_and_reload() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local router = require("xray.router")
function HandleRoute()
    local tag, err = router.PickOutbound("balance")
    return tag, nil, err
end
"#,
        );
        let cfg = Config {
            script: script.clone(),
            balancing_rule: vec![BalancingRule {
                tag: "balance".into(),
                outbound_selector: vec!["a".into(), "b".into()],
                strategy: "roundrobin".into(),
                strategy_settings: None,
                fallback_tag: String::new(),
            }],
            ..Config::default()
        };
        let router =
            Router::init(&cfg, Arc::new(SimpleSelector::from_tags(["a", "b"])), None, None)
                .expect("start");
        let mk_cfg = |tag: &str| Config {
            balancing_rule: vec![BalancingRule {
                tag: "balance".into(),
                outbound_selector: vec![tag.into()],
                strategy: "roundrobin".into(),
                strategy_settings: None,
                fallback_tag: String::new(),
            }],
            ..Config::default()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let router = Arc::clone(&router);
            tasks.spawn(async move {
                for _ in 0..20 {
                    let route =
                        router.pick_route_resolved(&RoutingData::new()).await.expect("pick");
                    let tag = route.outbound_tag;
                    assert!(tag == "a" || tag == "b", "unexpected tag {tag}");
                }
            });
        }
        let reloader = Arc::clone(&router);
        tasks.spawn(async move {
            for _ in 0..20 {
                for tag in ["a", "b"] {
                    reloader.reload_rules(&mk_cfg(tag), false).expect("reload");
                }
            }
        });
        while let Some(result) = tasks.join_next().await {
            result.expect("task join");
        }
    }

    // ── 状态生命周期：执行错误丢状态（计数复位）、close 关闸、取消排空 ──

    #[tokio::test]
    async fn route_script_state_discard_and_close_gates() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local calls = 0
function HandleRoute(ctx)
    if ctx:GetAttributes()["hang"] then
        while true do end
    end
    calls = calls + 1
    if ctx:GetAttributes()["boom"] then
        error("boom")
    end
    return "out", tostring(calls)
end
"#,
        );
        let router = start_script_router(&script).expect("start");

        let mut boom = RoutingData::new();
        boom.attributes.insert("boom".into(), "1".into());
        let err = router.pick_route(&boom).expect_err("boom");
        assert!(err.to_string().contains("boom"), "{err}");
        // 执行错误关状态：下次 pick 重建（calls 从 1 重新计数）。
        let route = router.pick_route(&RoutingData::new()).expect("rebuild");
        assert_eq!(route.rule_tag, "1");

        // 挂起脚本被 close 取消（6s 执行期限的取消路径等价物：指令钩子观察
        // 取消标志后中止无限循环，确定性）。短睡让挂起 pick 先进入执行窗口。
        let mut hang = RoutingData::new();
        hang.attributes.insert("hang".into(), "1".into());
        let pending = {
            let router = Arc::clone(&router);
            xray_common::testing::spawn(
                "router-lua-hang-pick",
                async move { router.pick_route(&hang) },
            )
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        router.close();
        let result = pending.await.expect("task join");
        assert!(result.is_err(), "closed/cancelled script pick must fail");
        let err = router.pick_route(&RoutingData::new()).expect_err("closed");
        assert!(err.to_string().contains("closed"), "{err}");
    }

    // ── read_lua_route_result 形态表（Go TestReadLuaRouteResult 子集）──

    #[test]
    fn read_lua_route_result_shape_table() {
        let lua = Lua::new();
        let native =
            lua.create_userdata(ScriptError(RouterError::Other("native failure".into()))).unwrap();
        // Go "wrong error userdata"：非 error 载荷的 userdata（Rust 用 IP 列表
        // userdata 充当异型——borrow::<ScriptError<RouterError>> 失败同判）。
        let wrong = lua.create_userdata(engine::LuaIpList(Vec::new())).unwrap();
        let s = |text: &str| Value::String(lua.create_string(text).unwrap());

        let route = read_lua_route_result(s("out"), s("rule"), Value::Nil).unwrap();
        assert_eq!((route.outbound_tag.as_str(), route.rule_tag.as_str()), ("out", "rule"));

        for case in [Value::Nil, s("")] {
            let err = read_lua_route_result(case, Value::Boolean(false), Value::Nil)
                .expect_err("empty tag -> NoClue");
            assert!(matches!(err, RouterError::NoClue));
        }

        let route = read_lua_route_result(s("out"), Value::Nil, Value::Nil).unwrap();
        assert_eq!(route.rule_tag, "");

        let err = read_lua_route_result(Value::Integer(1), Value::Nil, Value::Nil)
            .expect_err("invalid tag");
        assert!(err.to_string().contains("outboundTag"), "{err}");
        let err = read_lua_route_result(s("out"), Value::Boolean(false), Value::Nil)
            .expect_err("invalid rule");
        assert!(err.to_string().contains("ruleTag"), "{err}");
        let err = read_lua_route_result(Value::Nil, Value::Nil, s("script failure"))
            .expect_err("string error");
        assert!(err.to_string().contains("script failure"), "{err}");
        let err = read_lua_route_result(Value::Nil, Value::Nil, Value::UserData(native))
            .expect_err("native error");
        assert!(err.to_string().contains("native failure"), "{err}");
        // err 优先于非法 tag（Go "error overrides invalid tags"）。
        let err = read_lua_route_result(
            Value::Boolean(false),
            Value::Boolean(false),
            Value::UserData(
                lua.create_userdata(ScriptError(RouterError::Other("native failure".into())))
                    .unwrap(),
            ),
        )
        .expect_err("native error");
        assert!(err.to_string().contains("native failure"), "{err}");
        let err = read_lua_route_result(s("out"), s("rule"), Value::UserData(wrong))
            .expect_err("wrong userdata");
        assert!(err.to_string().contains("error or string"), "{err}");
    }

    // ── LocalOS：Go runtime.GOOS 名（macos→darwin 映射）──────────────

    #[tokio::test]
    async fn local_os_matches_goos() {
        let dir = std::env::temp_dir();
        let script = route_script(
            &dir,
            r#"
local router = require("xray.router")
function HandleRoute()
    return "out", router.LocalOS
end
"#,
        );
        let router = start_script_router(&script).expect("start");
        let route = router.pick_route(&RoutingData::new()).expect("pick");
        assert_eq!(route.rule_tag, go_os_name(std::env::consts::OS));
    }
}
