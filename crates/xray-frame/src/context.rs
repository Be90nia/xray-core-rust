//! L2 能力层：插件能力集句柄（模型 §2.2 L2 行、§4 能力获取规则表）。
//!
//! 插件只能经 [`PluginContext`] 拿异步托管/超时/时钟/标识/日志/配置/handler
//! 登记八类能力；裸 `FxScope`、裸 tokio 句柄不给插件（scope 的 close/shutdown
//! 留在装配根）。段路由按 PM 拍板（2026-10-23）：**复用既有
//! `outbounds[]`/`inbounds[]` 布局，按 `protocol` 字段路由，不新增 `plugins`
//! 段**（Go 配置兼容铁律）；指纹派生按拍板：`std_ext::hash::stable64` 对主
//! 监听地址串派生，无地址退化 pid+启动时刻。

use std::{
    any::{Any, TypeId},
    collections::HashMap,
    sync::Arc,
    time::Duration,
};

use skeleton::{
    clock::{Clock, SystemClock},
    config::{ConfigError, ConfigPort, EnvError, EnvSource, StdEnv},
};
use skeleton_infra::fx::{AdmissionError, CancelToken, Spawned};
use std_ext::{hash::stable64, id::IdGen};

use crate::{
    audit::AuditHandle, error::PluginError, logging::LogFacade, pool::BufferPool, scope::ArmScope,
};

/// 进程指纹派生（PM 拍板 2026-10-23）：有主监听地址 → `stable64(地址串)`；
/// 无地址 → `stable64(pid-启动时刻纳秒)`。指纹需进程内唯一且可复现
/// （同配置同地址 → 同指纹 → conn_id 前缀稳定）；装配根启动时调用一次。
pub fn derive_fingerprint(listen_addr: Option<&str>) -> u64 {
    match listen_addr {
        Some(addr) => stable64(addr.as_bytes()),
        None => {
            // 时钟走 udf Clock 合同面（SystemClock = 合同的系统钟实现；禁裸 SystemTime::now）
            let startup_nanos = SystemClock
                .now_system()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            stable64(format!("{}-{startup_nanos}", std::process::id()).as_bytes())
        },
    }
}

/// 组合环境源：插件段值优先、装配注入的环境回落（坑约束 7 组合源半边）。
/// 段面只承载字符串值（JSON object）；非字符串段值跳过段面回落环境。
///
/// **回落只认命名空间键** `XRAY_PLUGIN_<NAME>_<KEY>`（security F10：裸同名
/// env 会让外部环境给插件注入它没在配置里写的 settings 键）。`<NAME>`/`<KEY>`
/// 归一规则固定为：转大写、非 `[A-Z0-9]` 字符替换 `_`（`vmess-in` + `web.port`
/// → `XRAY_PLUGIN_VMESS_IN_WEB_PORT`）。不构造小写变体、不做多形态回退——
/// 唯一规范形态在 Windows（键不分大小写）与 Unix（区分）上同解。
struct SectionEnv<'a> {
    /// 插件名（命名空间前缀源）。
    plugin: &'static str,
    section: Option<&'a serde_json::Map<String, serde_json::Value>>,
    fallback: &'a dyn EnvSource,
}

impl SectionEnv<'_> {
    /// 回落键的规范形态（规则见结构体文档）。
    fn env_key(&self, key: &str) -> String {
        let mut out = String::with_capacity(self.plugin.len() + key.len() + 13);
        out.push_str("XRAY_PLUGIN_");
        push_normalized(&mut out, self.plugin);
        out.push('_');
        push_normalized(&mut out, key);
        out
    }
}

/// 大写 + 非字母数字 → `_`。
fn push_normalized(out: &mut String, raw: &str) {
    out.extend(raw.chars().map(|c| {
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            c
        } else if c.is_ascii_lowercase() {
            c.to_ascii_uppercase()
        } else {
            '_'
        }
    }));
}

impl EnvSource for SectionEnv<'_> {
    fn get(&self, key: &str) -> Result<String, EnvError> {
        if let Some(section) = self.section
            && let Some(value) = section.get(key)
            && let Some(text) = value.as_str()
        {
            return Ok(text.to_owned());
        }
        self.fallback.get(&self.env_key(key))
    }
}

/// 插件能力句柄。构造只在装配根（P0-5 Framework）；插件经 `build`/生命周期
/// 方法拿到引用，拿不到裸 scope/runtime。
pub struct PluginContext {
    /// 当前装配插件（段路由键 / handler 登记归属标注）。
    plugin_name: &'static str,
    /// 共享托管 scope（拓扑：装配根建一份，Arc 注入；close/shutdown 留装配根）。
    /// arm 级关闭信号中枢（[`ArmScope`]，内嵌 udf `FxScope`）：`close` 同步段
    /// 内关闸 + `watch` 广播，conn scope 级联取消事件化（bd mzput，去 20ms 轮询）。
    fx: Arc<ArmScope>,
    clock: Arc<dyn Clock>,
    /// conn_id 生成器（同指纹单权威：同毫秒 4096 配额 fail-closed，udf id.rs）。
    ids: IdGen,
    /// 组合源回落环境（生产 StdEnv；测试 MockEnv 注入）。
    env: Arc<dyn EnvSource>,
    /// 全局配置值面（段路由底座）。
    config_root: serde_json::Value,
    log: LogFacade,
    /// 缓冲池能力句柄（P1-1 Context 扩容件）：装配根经 `set_pool` 接线；
    /// 缺省未接线 → `pool()` fail-visible panic（装配门 L5 语义）。
    pool: Option<Arc<dyn BufferPool>>,
    /// 审计事件流句柄（L2 第⑦柄，`ctx.audit()`）：底座 = udf `memgov::
    /// BoundedRegistry` 有界环（`EvictOldest` + 溢出显式计数）。装配根建一份
    /// 共享，全插件事件落同一环（`plugin` 字段标注归属）。
    audit: Arc<AuditHandle>,
    /// 擦除登记表（原型 xray-core/src/instance.rs:60 feature_typed）。
    handlers: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    /// arm scope 登记表（宿主停机编排面，bd a9xgp）：宿主经
    /// [`Self::with_arm_registry`] 接线后，spawn 宿主（xray-core
    /// `spawn_inbound_serve`）按装配序登记本 ctx 的 scope，宿主 `close` 逆序
    /// 显式关停。`None` = 未接线（独立装配配方/测试 ctx；停机级联由 Drop 兜底）。
    arm_registry: Option<Arc<crate::scope::ArmScopeRegistry>>,
    /// 已绑定的配置条目身份（#746）：装配期逐条目绑定 ⇒ [`Self::section`] 直返
    /// **那一条**的段，**不再**按 protocol 名回扫 root。`None` = 未绑定 ⇒
    /// [`Self::section`] **`Err`**（fail-visible；旧「首个 protocol 匹配」语义
    /// 在显式 API [`Self::section_first_match`]）。
    target: Option<crate::config::ConfigTarget>,
    /// 已绑定的配置段（#746）：与 `target` 字段同生死（绑定即有段）。
    bound_section: Option<serde_json::Value>,
}

impl PluginContext {
    /// 装配根构造入口。`fingerprint` 经 [`derive_fingerprint`] 派生；
    /// `log` 域约定 = 插件名（`LogFacade::new(plugin_name, secrets)`）。
    // nn8os 2a 打回处置（2026-10-26 PM）：8 参 = L2 能力清单一一映射（fx/
    // clock/env/config_root/log/audit 为装配根**分别持有**的异质能力源，
    // 非内聚数据结构）——打包成结构体只是参数搬家 + 新增 pub 类型 + 11 处
    // 构造点改写，零行为收益；构造器逐能力注入是 L2 设计的直接形态，
    // 故 allow 而非改签名。
    #[allow(
        clippy::too_many_arguments,
        reason = "能力句柄构造器：参数=能力清单（L2 §4 表），异质源由装配根分别持有，打包属参数搬家"
    )]
    pub fn new(
        plugin_name: &'static str,
        fx: Arc<ArmScope>,
        clock: Arc<dyn Clock>,
        fingerprint: u64,
        env: Arc<dyn EnvSource>,
        config_root: serde_json::Value,
        log: LogFacade,
        audit: Arc<AuditHandle>,
    ) -> Self {
        Self {
            plugin_name,
            ids: IdGen::new(fingerprint, Arc::clone(&clock)),
            fx,
            clock,
            env,
            config_root,
            log,
            pool: None,
            audit,
            handlers: HashMap::new(),
            arm_registry: None,
            target: None,
            bound_section: None,
        }
    }

    /// 独立装配配方（臂构造/单测用）：自持 scope + 系统钟 + pid-启动时刻指纹
    /// + `StdEnv` + 空配置根 + 插件域日志门面 + 独享审计环。
    ///
    /// 与装配根 [`crate::assembly::FrameworkBuilder`] 的差异：不共享 scope/指纹/
    /// 审计环（scope close 权随 ctx 所有方——臂构造的 handler 持 ctx，scope 随
    /// handler drop 兜底 abort，blackhole B6 自持面同款生命周期）。
    /// `plugin_name` 必须传协议 kind 常量（`'static`）；运行期 kind 串由调用方
    /// 走 intern 表冻结（上界 = 协议表大小），禁传 per-instance tag。
    pub fn for_plugin(plugin_name: &'static str) -> Self {
        Self::new(
            plugin_name,
            // 日志域 = 协议名（R3：拒发分流日志——容量限频 WARN / 预期停机
            // DEBUG——可定位协议族）。
            ArmScope::new_labelled(plugin_name),
            Arc::new(SystemClock),
            derive_fingerprint(None),
            Arc::new(StdEnv),
            serde_json::json!({}),
            LogFacade::new(plugin_name, vec![]),
            Arc::new(AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
        )
    }

    // ── 异步托管（能力①）——唯一合法 spawn 口，透传 FxScope 契约 ──
    /// 闸关 → `Err(AdmissionError::Closed)`；**容量触顶 → typed 原因**
    /// （`PendingFull` / `TrackedFull`，#744）——**禁**把容量拒绝折成闸关
    /// （`Closed` 只表示准入闸已关）。
    ///
    /// join 责任归插件，泄漏断言归 `expect_body_idle`（PM 拍板 2026-10-23：
    /// 透传 `FxScope::Spawned`，不新造句柄类型）。
    pub fn spawn<T>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> Result<Spawned<T>, AdmissionError>
    where
        T: Send + 'static,
    {
        self.fx.spawn(fut)
    }

    /// 每连接托管 spawn：新建 `ConnScope::child_of(本 ctx 的 arm)` 并把任务放进
    /// conn 域（三轴上限取进程级 `conn` 项）。任务体内持 scope 存活锚，局部句柄
    /// drop 后任务不被提前关闭；scope 在任务终局/取消后释放。
    ///
    /// 拒发口径同 [`crate::scope::ConnScope::spawn`]：typed [`AdmissionError`]，
    /// 容量触顶禁折成闸关。
    #[inline(always)]
    pub fn spawn_conn<T>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> Result<Spawned<Option<T>>, AdmissionError>
    where
        T: Send + 'static,
    {
        let scope = Arc::new(self.conn_scope());
        let anchor = Arc::clone(&scope);
        scope.spawn(async move {
            let _anchor = anchor;
            fut.await
        })
    }

    /// 取消令牌观察面（Clone = 同一取消态；任务内携带判停）。
    ///
    /// **arm 自有令牌**（#747）：`ArmScope::cancel()` / `shutdown_timeout()` 后
    /// 本令牌观察到的即 cancelled（arm 级取消权归 xray-frame，udf 停机/Drop
    /// 不代取消）。
    pub fn token(&self) -> CancelToken {
        self.fx.token()
    }

    // ── 两级 scope（面 6）：连接级子 scope ──
    /// 连接级子 scope（arm scope = 本 ctx 的共享 scope → connection scope）。
    ///
    /// 语义：父（arm）scope 关闸 → 本 scope 级联取消 → 本 scope 的任务结束；
    /// 本 scope 关闭不影响父与其他连接（两级模型让 mux link 这类**跨连接**
    /// 任务可归 arm scope、每连接任务归 connection scope）。
    ///
    /// **只加不改**：本方法为新增面（既有 `spawn` / `token` 语义零变化）。
    pub fn conn_scope(&self) -> crate::scope::ConnScope {
        crate::scope::ConnScope::child_of(&self.fx)
    }

    // ── 停机编排（bd a9xgp）：arm scope 登记表接线与观察面 ──
    /// 接线宿主 arm scope 登记表（装配期一次；**只加不改**，`new` 签名零变化）。
    /// 接线后 spawn 宿主把本 ctx 的 scope 登记进表，宿主停机逆序显式关停。
    pub fn with_arm_registry(mut self, registry: Arc<crate::scope::ArmScopeRegistry>) -> Self {
        self.arm_registry = Some(registry);
        self
    }

    /// 已接线的登记表（`None` = 未接线，停机级联由 Drop 兜底）。
    pub fn arm_registry(&self) -> Option<&Arc<crate::scope::ArmScopeRegistry>> {
        self.arm_registry.as_ref()
    }

    /// 本 ctx 的 arm scope 句柄（宿主停机监视/登记用；能力仍受 L2 约束——
    /// 返回的是共享句柄，close/shutdown 权在宿主编排面，插件拿不到）。
    pub fn arm_scope(&self) -> &Arc<ArmScope> {
        &self.fx
    }

    // ── 超时（能力②；坑约束 2 唯一入口）──
    /// `tokio::time::timeout` 包装；禁裸 sleep 由 P0-6 L3 拦。
    /// 返回具体类型 `Timeout<F>`（不借 `self`，任务可 'static 移交）。
    /// P1-4：实现委托 `crate::deadline::timeout`（构造形态，语义零变化）；
    /// 带 clock 记账的 await 形态见 `crate::deadline::with_deadline`。
    pub fn with_deadline<F: Future>(&self, fut: F, d: Duration) -> tokio::time::Timeout<F> {
        crate::deadline::timeout(fut, d)
    }

    // ── 时钟（能力③）/ 标识（能力④）──
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// 标识能力句柄（模型 §4 表 `ctx.ids()`）：udf `IdGen` 本体，进程级单权威
    /// （同指纹共享计数器——跨句柄、跨插件严格递增，坑约束 3「禁自造 id 生成
    /// 器」）。
    ///
    /// 能力受限：句柄上只有生成面，**构造权不在插件**（指纹 + 钟由装配根
    /// 注入；`IdGen::new` 的自选指纹形态属 L3 禁令面）。取值入口二选一：
    /// [`Self::next_conn_id`]（u128，连接面惯例）或本句柄的 `r#gen()`
    /// （值类型 / 字符串面）。
    pub fn ids(&self) -> &IdGen {
        &self.ids
    }

    /// conn_id 统一标识源（坑约束 3）：`ids()` 句柄的 u128 便捷面。
    pub fn next_conn_id(&self) -> u128 {
        self.ids().r#gen().as_u128()
    }

    // ── 日志（能力⑤；P0-7 实体）──
    pub fn log(&self) -> &LogFacade {
        &self.log
    }

    // ── 审计（L2 第⑦柄；模型 §4：禁裸 tracing 事件）──
    /// 审计事件流句柄：发射 [`AuditHandle::record`]（装配根共享环，`plugin`
    /// 字段标注归属）；消费面（取证/对账）走 [`AuditHandle::take_events`]。
    pub fn audit(&self) -> &Arc<AuditHandle> {
        &self.audit
    }

    // ── 配置（能力⑥；坑约束 7 per-plugin 段路由）──
    /// **绑定配置条目身份 + 段**（#746）：装配期逐条目绑定 ⇒ 后续
    /// [`Self::section`] 直返**那一条**的段（精确配置身份，**不**按 protocol
    /// 名回扫 root）。
    ///
    /// 绑定后本 ctx 即**该条目专属**：同 protocol 的多个条目各自持一份 ctx，
    /// 互不串段（namespace = 布局 + 原始序，见
    /// [`crate::config::ConfigTarget`]）。
    pub fn bind_target(
        mut self,
        target: crate::config::ConfigTarget,
        section: serde_json::Value,
    ) -> Self {
        self.target = Some(target);
        self.bound_section = Some(section);
        self
    }

    /// 段路由：**已绑定** ⇒ 直返绑定的那一条（#746 精确身份）。
    ///
    /// **未绑定 ⇒ `Err`（fail-visible，禁静默回落）**（打回项 C9）：逐条目装配
    /// 路径（`FrameworkBuilder::register_with_target` / `build_plugins_per_entry`）
    /// 每个插件实例绑到自己的 `ConfigTarget` 段；未键单例注册保持既有「首个同
    /// protocol 条目」绑定（`Context` 只绑定一次）。确需旧「首个 protocol 匹配」
    /// 语义 ⇒ 显式调 [`Self::section_first_match`]（**显式 opt-in 的兼容 API**，
    /// 非生产默认）。
    pub fn section(&self) -> Result<&serde_json::Value, PluginError> {
        if let Some(section) = self.bound_section.as_ref() {
            return Ok(section);
        }
        Err(PluginError::Config(ConfigError::Missing {
            key: format!(
                "outbounds[]/inbounds[] protocol={} (section unbound: 装配期未 bind_target；\
                 兼容语义请显式调 section_first_match())",
                self.plugin_name
            ),
        }))
    }

    /// **兼容面**（显式 opt-in，非生产默认）：`outbounds[]` 内取
    /// `protocol == plugin_name` 的元素，回落 `inbounds[]`（PM 拍板：复用既有
    /// 布局，不新增 `plugins` 段）；缺段 → `Err`。
    ///
    /// 与 [`Self::section`] 的差别 = 未绑定 ctx 的**首个 protocol 匹配**回落
    /// （多实例同协议会路由到同一段）——**生产装配路径不走本面**（逐条目绑定）。
    pub fn section_first_match(&self) -> Result<&serde_json::Value, PluginError> {
        for layout in ["outbounds", "inbounds"] {
            let Some(items) = self.config_root.get(layout).and_then(|v| v.as_array()) else {
                continue;
            };
            if let Some(found) = items.iter().find(|item| {
                item.get("protocol").and_then(|p| p.as_str()) == Some(self.plugin_name)
            }) {
                return Ok(found);
            }
        }
        Err(PluginError::Config(ConfigError::Missing {
            key: format!("outbounds[]/inbounds[] protocol={} (section missing)", self.plugin_name),
        }))
    }

    /// 组合源装配：插件段优先、环境回落，喂给插件的 `ConfigPort`
    /// （`ConfigPort::load(&self, env: &dyn EnvSource)`，skeleton/src/config.rs）。
    /// 段的键值面取 outbound/inbound 元素的 `settings` 子对象（xray 既有布局）；
    /// 元素**无** `settings` 键时退化用元素本体（P0 期自持 fixture）。
    ///
    /// `settings` **存在但非对象**（字符串/数组/数字）⇒ `Err`：旧实现 `and_then`
    /// 落空后回退到整段，把 `protocol`/`tag`/`port` 当键值面 ⇒ 缺键静默走默认值，
    /// 配置写错却启动成功（bd 3317m(d)；Go `infra/conf` 对类型不匹配直接报错）。
    pub fn load_config<T: ConfigPort>(&self, port: T) -> Result<T::Config, PluginError> {
        let section = self.section()?;
        let kv = match section.get("settings") {
            None => section.as_object(),
            Some(settings) => Some(settings.as_object().ok_or_else(|| {
                PluginError::Config(ConfigError::Invalid {
                    key: format!("{}: settings", self.plugin_name),
                    reason: "must be a JSON object".into(),
                })
            })?),
        };
        let combined = SectionEnv { plugin: self.plugin_name, section: kv, fallback: &*self.env };
        port.load(&combined).map_err(PluginError::Config)
    }

    // ── 缓冲池（坑约束 4/9 唯一取池口；P1-1 Context 扩容件）──
    /// 装配根接线点：装配时注入调好参的池（`ManagedBufferPool<XrayBufPool>`
    /// 或等价 `BufferPool` 实现）；构造后、插件 `build` 前调用。
    pub fn set_pool(&mut self, pool: Arc<dyn BufferPool>) {
        self.pool = Some(pool);
    }

    /// 缓冲池能力句柄（坑约束 4：插件只经此取池，裸 `xray_buf::alloc` 由
    /// P2 批次 per-crate clippy.toml `disallowed-methods` 拦——规范源 §2.3 第 10 条）。
    ///
    /// # Panics
    ///
    /// 装配根未接线（`set_pool` 未调）→ fail-visible panic（装配门 L5：
    /// 能力缺失启动期炸，禁运行期静默）。
    pub fn pool(&self) -> &dyn BufferPool {
        self.pool.as_deref().unwrap_or_else(|| {
            panic!(
                "pool capability not wired: assembler must set_pool before plugins build (plugin {})",
                self.plugin_name
            )
        })
    }

    // ── handler 登记面（缺口 #6；插件层产出 → 查表分发的登记半边）──
    /// 擦除登记（TypeId 键 → `Arc<dyn Any>`）；同型重复登记 → `Err(Handler)`。
    /// handler trait 本体（含 xray 连接类型）在 P2 协议层定义——本面零 xray 类型。
    pub fn register_handler<T: Any + Send + Sync>(
        &mut self,
        handler: Arc<T>,
    ) -> Result<(), PluginError> {
        let id = TypeId::of::<T>();
        if self.handlers.contains_key(&id) {
            return Err(PluginError::Handler(format!(
                "handler for type {} already registered (plugin {})",
                std::any::type_name::<T>(),
                self.plugin_name
            )));
        }
        self.handlers.insert(id, handler);
        Ok(())
    }

    /// 登记面只读半边（P3-1 S1 查表 `crate::dispatch::lookup` 的取数口）：
    /// 非消费 clone（Arc 计数 +1），register/take 语义零改动。
    pub(crate) fn peek_handler_erased(
        &self,
        type_id: &TypeId,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        self.handlers.get(type_id).cloned()
    }

    /// 登记面消费半边：未登记/型不匹配 → `Err(Handler)`（取走即移除）。
    /// `pub(crate)`：消费边界在 P0-8 registry（同 crate）。曾为集成验收升格
    /// `pub`，覆盖迁入本文件单元测后收回（P0 审计打回项）。
    // P0-8 registry 接线后删除此 expect：真实调用方出现即落空报 unfulfilled。
    // 仅挂非 test 编译（--all-targets 的 lib test 目标有单元测调用，expect 会落空）。
    #[cfg_attr(not(test), expect(dead_code, reason = "消费方 P0-8 registry 落地前暂无生产调用"))]
    pub(crate) fn take_handler<T: Any + Send + Sync>(&mut self) -> Result<Arc<T>, PluginError> {
        self.handlers
            .remove(&TypeId::of::<T>())
            .and_then(|handler| handler.downcast::<T>().ok())
            .ok_or_else(|| {
                PluginError::Handler(format!(
                    "no handler registered for type {} (plugin {})",
                    std::any::type_name::<T>(),
                    self.plugin_name
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use skeleton::{
        clock::{MockClock, SystemClock},
        config::MockEnv,
    };

    use super::*;

    const FIXED_ADDR: &str = "127.0.0.1:10808";

    /// 组装配方（同集成测 ctx_at：FxScope + SystemClock + MockEnv）。
    fn ctx_at(plugin: &'static str, config: serde_json::Value) -> PluginContext {
        let ctx = PluginContext::new(
            plugin,
            ArmScope::new(),
            Arc::new(SystemClock),
            derive_fingerprint(Some(FIXED_ADDR)),
            Arc::new(MockEnv::new()),
            config.clone(),
            LogFacade::new(plugin, vec![]),
            Arc::new(AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
        );
        bind_first_entry(ctx, plugin, &config)
    }

    /// 绑定面（与生产装配同口径）：把 ctx 绑到 config_root 内**首个**同 protocol
    /// 条目 ⇒ `ctx.section()` 直返那一条（未绑定 ctx 的 `section()` 是
    /// fail-visible，见 `PluginContext::section`）。
    fn bind_first_entry(
        ctx: PluginContext,
        plugin: &str,
        root: &serde_json::Value,
    ) -> PluginContext {
        let entries = crate::config::config_entries(root).expect("entries enumerate");
        match entries.into_iter().find(|e| e.target.protocol == plugin) {
            Some(entry) => ctx.bind_target(entry.target, entry.section),
            None => ctx,
        }
    }

    /// 原 P0-3 集成测例迁入（take_handler 收回 `pub(crate)` 后 crate 外不可达）。
    #[test]
    fn handler_register_take_roundtrip_and_conflicts() {
        let mut ctx = ctx_at("stub", json!({}));

        ctx.register_handler(Arc::new(7u32)).expect("first register");
        assert!(
            matches!(ctx.register_handler(Arc::new(8u32)), Err(PluginError::Handler(_))),
            "同型重复登记 → Err(Handler)"
        );
        assert_eq!(*ctx.take_handler::<u32>().expect("typed take"), 7);
        assert!(
            matches!(ctx.take_handler::<u32>(), Err(PluginError::Handler(_))),
            "取走后再取 → Err(Handler)"
        );

        ctx.register_handler(Arc::new(9u32)).expect("re-register");
        assert!(
            matches!(ctx.take_handler::<u64>(), Err(PluginError::Handler(_))),
            "型不匹配（u32 登记取 u64）→ Err(Handler)"
        );
        assert_eq!(*ctx.take_handler::<u32>().expect("u32 unaffected"), 9);
    }

    /// env 回落键探针：缺键 → `None`（插件 settings 缺省键的语义）。
    struct KeyProbe(&'static str);

    impl ConfigPort for KeyProbe {
        type Config = Option<String>;

        fn load(&self, env: &dyn EnvSource) -> Result<Self::Config, ConfigError> {
            match env.get(self.0) {
                Ok(value) => Ok(Some(value)),
                Err(EnvError::Missing) => Ok(None),
                Err(e) => {
                    Err(ConfigError::Invalid { key: self.0.to_string(), reason: e.to_string() })
                },
            }
        }
    }

    fn ctx_with_env(
        plugin: &'static str,
        settings: serde_json::Value,
        env: MockEnv,
    ) -> PluginContext {
        let root = json!({ "inbounds": [{ "protocol": plugin, "settings": settings }] });
        let ctx = PluginContext::new(
            plugin,
            ArmScope::new(),
            Arc::new(SystemClock),
            derive_fingerprint(Some(FIXED_ADDR)),
            Arc::new(env),
            root.clone(),
            LogFacade::new(plugin, vec![]),
            Arc::new(AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
        );
        bind_first_entry(ctx, plugin, &root)
    }

    /// security F10：裸同名 env 是注入面——不得喂入插件 settings 缺省键。
    #[test]
    fn bare_env_key_does_not_fall_through() {
        let ctx = ctx_with_env(
            "vmess-in",
            json!({}),
            MockEnv::new().with("PORT", "6666").with("web.port", "7777"),
        );
        assert_eq!(ctx.load_config(KeyProbe("PORT")).expect("load"), None, "裸 PORT 不回落");
        assert_eq!(
            ctx.load_config(KeyProbe("web.port")).expect("load"),
            None,
            "裸 web.port 不回落"
        );
    }

    /// bd 3317m(d)：`settings` 存在但**非对象**必须报错，不许退化用整段。
    ///
    /// 旧实现 `settings.and_then(as_object).or_else(|| section.as_object())`：
    /// 类型写错时把 `protocol`/`tag` 当键值面 ⇒ 键全缺 ⇒ 插件静默走默认值，
    /// 启动「成功」但配置没生效（Go `infra/conf` 对类型不匹配直接报错）。
    #[test]
    fn non_object_settings_is_rejected() {
        let ctx = ctx_with_env("vmess-in", json!("not-an-object"), MockEnv::new());
        let err = ctx.load_config(KeyProbe("PORT")).expect_err("settings 非对象必须拒");
        let msg = err.to_string();
        assert!(msg.contains("settings"), "错误必须点名 settings：{msg}");
        assert!(msg.contains("JSON object"), "错误必须说清期望类型：{msg}");
    }

    /// 缺 `settings` 键仍退化用段本体（P0 期自持 fixture 依赖），行为不变。
    #[test]
    fn missing_settings_falls_back_to_section_body() {
        let root = json!({ "inbounds": [{ "protocol": "vmess-in", "PORT": "1080" }] });
        let ctx = PluginContext::new(
            "vmess-in",
            ArmScope::new(),
            Arc::new(SystemClock),
            derive_fingerprint(Some(FIXED_ADDR)),
            Arc::new(MockEnv::new()),
            root.clone(),
            LogFacade::new("vmess-in", vec![]),
            Arc::new(AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
        );
        let ctx = bind_first_entry(ctx, "vmess-in", &root);
        assert_eq!(
            ctx.load_config(KeyProbe("PORT")).expect("load").as_deref(),
            Some("1080"),
            "无 settings 键 ⇒ 用段本体（旧 fixture 形态）"
        );
    }

    /// 命名空间键（大写 + 非字母数字 → `_`）回落生效；段值优先于环境。
    #[test]
    fn namespaced_env_key_falls_through_and_section_wins() {
        let ctx = ctx_with_env(
            "vmess-in",
            json!({ "PORT": "1080" }),
            MockEnv::new().with("XRAY_PLUGIN_VMESS_IN_PORT", "6666"),
        );
        assert_eq!(
            ctx.load_config(KeyProbe("PORT")).expect("load").as_deref(),
            Some("1080"),
            "段值优先于回落环境"
        );

        let ctx = ctx_with_env(
            "vmess-in",
            json!({}),
            MockEnv::new().with("XRAY_PLUGIN_VMESS_IN_WEB_PORT", "7777"),
        );
        assert_eq!(
            ctx.load_config(KeyProbe("web.port")).expect("load").as_deref(),
            Some("7777"),
            "vmess-in + web.port → XRAY_PLUGIN_VMESS_IN_WEB_PORT"
        );
    }

    /// L2 注入面（nn8os 2a 验收③）：假钟 / 假审计环可注入且经句柄可达——
    /// 插件侧 `ctx.clock()` / `ctx.audit()` 拿到的就是装配方注入的那份。
    #[test]
    fn injected_mock_clock_and_audit_are_visible_via_handles() {
        let clock = Arc::new(MockClock::new());
        clock.advance(Duration::from_millis(42));
        let audit = Arc::new(AuditHandle::new(4));

        let ctx = PluginContext::new(
            "stub",
            ArmScope::new(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            derive_fingerprint(Some(FIXED_ADDR)),
            Arc::new(MockEnv::new()),
            json!({}),
            LogFacade::new("stub", vec![]),
            Arc::clone(&audit),
        );

        // 假钟推进对插件可见（同一实例，非各造各的 SystemClock）：
        // MockClock 挂钟 = UNIX_EPOCH + 虚拟偏移，经 dyn Clock 读数精确可比。
        let read = |ctx: &PluginContext| {
            ctx.clock()
                .now_system()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("MockClock 挂钟恒在纪元后")
        };
        assert_eq!(read(&ctx), Duration::from_millis(42));
        clock.advance(Duration::from_millis(8));
        assert_eq!(read(&ctx), Duration::from_millis(50));

        // 审计环同址：经 ctx 发射，装配方持有的 handle 可取走同一事件。
        assert!(Arc::ptr_eq(ctx.audit(), &audit), "audit() 必须返回注入的那份 Arc");
        ctx.audit().record("stub", "via-ctx");
        let events = audit.take_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message, "via-ctx");
    }

    /// 标识能力柄（nn8os W2 2a 验收①）：`ctx.ids()` 可构造 + 语义断言——
    /// 非零 / 唯一 / 严格递增（同毫秒 counter 前进、跨毫秒时间序），且
    /// `next_conn_id()` 与之同一权威（不是第二套生成器）。
    ///
    /// 独占指纹常量：udf `IdGen` 按指纹进程级共享权威（同指纹跨句柄递增），
    /// 用独立指纹与并行测试的时间线隔离；`0x4000 >> 13 & 0xFFF = 2` →
    /// 同毫秒配额 4094，本测连发量远小于此。
    #[test]
    fn ids_handle_is_single_authority_monotonic_and_unique() {
        const ISOLATED_FP: u64 = 0x4000;

        let clock = Arc::new(MockClock::new());
        // 推进 1ms：首调即走跨毫秒臂（counter 重置为基址），避开 GenState 初值
        // 与挂钟 ms=0 重合的同毫秒配额面。
        clock.advance(Duration::from_millis(1));
        let make_ctx = |plugin: &'static str| {
            PluginContext::new(
                plugin,
                ArmScope::new(),
                Arc::clone(&clock) as Arc<dyn Clock>,
                ISOLATED_FP,
                Arc::new(MockEnv::new()),
                json!({}),
                LogFacade::new(plugin, vec![]),
                Arc::new(AuditHandle::new(crate::audit::DEFAULT_AUDIT_RING_CAP)),
            )
        };

        let ctx = make_ctx("stub");
        let mut seen: Vec<u128> = (0..16).map(|_| ctx.ids().r#gen().as_u128()).collect();
        // 同一权威：句柄面与 u128 便捷面交替取值仍严格递增。
        seen.push(ctx.next_conn_id());
        seen.push(ctx.ids().r#gen().as_u128());
        // 跨毫秒：时间戳字段前进，序列仍严格递增。
        clock.advance(Duration::from_millis(1));
        seen.push(ctx.next_conn_id());

        assert!(seen.iter().all(|id| *id != 0), "id 不得为零：{seen:?}");
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "同指纹单权威必须严格递增：{seen:?}");
        let unique: std::collections::HashSet<_> = seen.iter().collect();
        assert_eq!(unique.len(), seen.len(), "id 必须唯一：{seen:?}");

        // 同指纹的第二个 ctx = 同一权威（udf 注册表语义，非各造各的计数器）。
        let sibling = make_ctx("stub-2");
        assert!(*seen.last().expect("seen 非空") < sibling.next_conn_id(), "同指纹跨 ctx 严格递增");
    }
}
