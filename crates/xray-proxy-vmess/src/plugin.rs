//! VMess 协议插件（P2 批次 B，统一迁移契约模板 A1–A12）。
//!
//! 五层映射：
//! - **L1**：[`VmessPlugin`] 实现必选方法集（name/version/deps/contract/
//!   lifecycle/build），缺一编译不过。
//! - **L2**：能力只经 [`PluginContext`] 取——build 期 `ctx.section()` 读 per-plugin 段（缺段
//!   fail-fast，坑约束 7 装配半边）。
//! - **L3**：无裸能力（无 println/裸 spawn/裸 sleep/Instant）。
//! - **L4**：`assert_plugin_contract!(VmessPlugin)`（tests/plugin_contract.rs）。
//! - **L5**：装配门——缺段 / 已移除的嵌套 `vnext` 形态 → build `Err` → 整链 fail-visible。
//!
//! wire 零改动：`aead/`（KDF + AuthID）、`encoding/`（body chunk / size parser）、
//! `inbound/`、`outbound/` 一行不动。插件只做配置解析与构建接缝：
//! - 出站面复用 crate 既有 [`parse_vmess_config`] + [`make_vmess_dial_fn`]（生产同源）；
//! - 入站面用 crate 既有 [`MemoryAccount`] / [`MemoryUser`] / [`Validator`] 装配用户表。
//! - 用户表语义同规 `xray-core` 的 `build_vmess_validator`：clients 覆盖 users。
//! - `default.level` 为 level 回落；alterId≠0 只 warn（同 Go 静默忽略，bd fpmj8）；非法 UUID 硬错。
//! - 与 core 的解析面收敛属 P3 入口收口，此处不回头改 core。
//!
//! **AEAD KDF 是每连接 CPU 成本**（互喂禁入面）：插件不包装认证/加密路径，也不引入
//! 任何缓冲拷贝或线程池转手（差异表 §2.2 第 2 行 ★ 注）。
//!
//! udf 判定（A7，非通用件）：vmess AEAD/chunk wire 是协议方向件——按 CLAUDE.md
//! §3.5.3「带领域方向的件不进 udf-frame」，留主仓最近消费方；无提炼候选。

use std::sync::{Arc, OnceLock};

use xray_app_dispatcher::default::DialFn;
use xray_common::{errors::removed_feature_message, uuid::UUID};
use xray_frame::{
    ClauseId, Lifecycle, Plugin, PluginContext, PluginContract, PluginDep, PluginError,
};

use crate::{
    account::MemoryAccount,
    dispatcher::{VmessOutboundConfig, json_uint, make_vmess_dial_fn, parse_vmess_config},
    validator::{MemoryUser, TimedUserValidator, Validator},
};

/// 通用条款适用子集（差异表 §2.2 第 2 行：vmess **12 条全适用**——AEAD 认证 →
/// 1/11；AEAD 请求头握手 → 2；body chunk 分帧/缓冲 → 4；其余照常）。
static VMESS_CLAUSES: &[ClauseId] = &[
    ClauseId::AuthErrorClassified,
    ClauseId::HandshakeDeadline,
    ClauseId::ConnIdPresent,
    ClauseId::PoolDiscipline,
    ClauseId::SpawnManaged,
    ClauseId::StopRegistered,
    ClauseId::ConfigSectionOnly,
    ClauseId::ErrorClassifiedNoPanicEscape,
    ClauseId::BoundedResources,
    ClauseId::LogDiscipline,
    ClauseId::SecretMasking,
    ClauseId::HotPathFreeze,
];

/// 协议专属条款（差异表 §2.2 第 2 行 vmess-chunk-u16-explicit；存量落点：
/// `inbound/server.rs:510-513`（中止流）/ `:588-591`（UDP 显式报错）/
/// `dispatcher.rs:854-857` / `aead/mod.rs:243 PayloadTooLarge`——本单不碰）。
static VMESS_EXTRA: &[(&str, &str)] =
    &[("VMESS-U16", "VMess chunk size u16 截断必须显式报错，禁静默替换 u16::MAX")];

static VMESS_CONTRACT: PluginContract =
    PluginContract { clauses: VMESS_CLAUSES, extra: VMESS_EXTRA, not_applicable: &[] };

static VMESS_LIFECYCLE: VmessLifecycle = VmessLifecycle;

/// 段解析产物：一份 vmess 段只可能是入站（`clients`/`users`）或出站
/// （扁平 `address`）之一（Go `infra/conf/vmess.go` 两侧配置面互斥；嵌套 `vnext` 已移除）。
pub enum VmessFace {
    /// 入站用户表（`TimedUserValidator`，`serve_vmess` / transport 入站消费）。
    Inbound(Arc<TimedUserValidator>),
    /// 出站配置（`make_vmess_dial_fn` 消费）。
    Outbound(Arc<VmessOutboundConfig>),
}

/// VMess 协议插件（L1 必选方法集全量）。
///
/// `build(ctx)` 从 per-plugin 段（`inbounds[]/outbounds[]` 内
/// `protocol == "vmess"` 的元素）解析 `settings` 并持有；handler / 拨号闭包经
/// [`built_validator`](VmessPlugin::built_validator) /
/// [`dial_fn`](VmessPlugin::dial_fn) 由插件产出（tag/listen/policy 属实例注册期信息）。
#[derive(Default)]
pub struct VmessPlugin {
    /// build 期解析产物（装配根单线程 build → OnceLock 单写安全）。
    face: OnceLock<VmessFace>,
}

impl VmessPlugin {
    fn built_face(&self) -> Result<&VmessFace, PluginError> {
        self.face.get().ok_or_else(|| {
            PluginError::Other("vmess plugin not built yet (build must run first)".into())
        })
    }

    /// build 产物观察面（入站用户表）；build 前或出站段 → `Err`（fail-visible）。
    pub fn built_validator(&self) -> Result<&Arc<TimedUserValidator>, PluginError> {
        match self.built_face()? {
            VmessFace::Inbound(validator) => Ok(validator),
            VmessFace::Outbound(_) => {
                Err(PluginError::Other("vmess plugin built for outbound (no inbound users)".into()))
            },
        }
    }

    /// build 产物观察面（出站配置）；build 前或入站段 → `Err`（fail-visible）。
    pub fn built_outbound(&self) -> Result<&Arc<VmessOutboundConfig>, PluginError> {
        match self.built_face()? {
            VmessFace::Outbound(config) => Ok(config),
            VmessFace::Inbound(_) => Err(PluginError::Other(
                "vmess plugin built for inbound (no outbound config)".into(),
            )),
        }
    }

    /// 插件产出：出站拨号闭包（[`make_vmess_dial_fn`] 既有构造，wire 不变）。
    ///
    /// 本接缝暂自持 `for_plugin` ctx（PluginContext 非 Clone，build(&mut) 无法
    /// 移交句柄）；P3 装配接线时改传装配根 ctx。
    pub fn dial_fn(&self) -> Result<DialFn, PluginError> {
        Ok(make_vmess_dial_fn(
            Arc::clone(self.built_outbound()?),
            Arc::new(PluginContext::for_plugin("vmess")),
        ))
    }
}

impl Plugin for VmessPlugin {
    fn name(&self) -> &'static str {
        "vmess"
    }

    fn version(&self) -> &'static str {
        "0.1.0"
    }

    fn deps(&self) -> &'static [PluginDep] {
        &[]
    }

    fn contract(&self) -> &PluginContract {
        &VMESS_CONTRACT
    }

    fn lifecycle(&self) -> &dyn Lifecycle {
        &VMESS_LIFECYCLE
    }

    fn build(&self, ctx: &mut PluginContext) -> Result<(), PluginError> {
        let face = parse_section(ctx.section()?)?;
        self.face
            .set(face)
            .map_err(|_| PluginError::Other("vmess plugin built twice (assembly bug)".into()))?;
        Ok(())
    }
}

/// VMess 生命周期三相：插件级无在途异步任务 / 无外部资源，三相直通。
/// 连接级 accept/pump 任务的托管（坑约束 5/6 运行时半边）属 `serve_vmess` /
/// `handle_vmess_connection` 实例面（既有行为；FxScope/ShutdownCoordinator
/// 接线随 P3 入口收口统一迁移）。
pub struct VmessLifecycle;

impl Lifecycle for VmessLifecycle {
    fn init(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
        Ok(())
    }

    fn start(&self, _ctx: &PluginContext) -> Result<(), PluginError> {
        Ok(())
    }

    fn stop(&self) -> Result<(), PluginError> {
        Ok(())
    }
}

/// per-plugin 段 → 面判定 + 解析。入站/出站互斥（Go `infra/conf/vmess.go`
/// 两个 Build 分支消费不同键）：扁平 `address` 非空 → 出站；嵌套 `vnext`
/// 已在 Go 5780f0df / 4bcc8d55 移除 → 键在场即明确硬错。
fn parse_section(section: &serde_json::Value) -> Result<VmessFace, PluginError> {
    let settings = section.get("settings").unwrap_or(section);
    if settings.get("vnext").is_some() {
        return Err(PluginError::Other(
            removed_feature_message(
                r#"VMess outbound "settings.vnext""#,
                r#"flat "settings" ("address", "port", ... directly in "settings")"#,
            )
            .into(),
        ));
    }
    let flat_outbound =
        settings.get("address").and_then(|a| a.as_str()).is_some_and(|a| !a.is_empty());
    if flat_outbound {
        parse_vmess_config(&serde_json::to_vec(settings).map_err(|e| {
            PluginError::Other(format!("vmess outbound settings re-encode: {e}").into())
        })?)
        .map(|config| VmessFace::Outbound(Arc::new(config)))
        .map_err(|e| PluginError::Other(format!("vmess outbound settings: {e}").into()))
    } else {
        parse_inbound_validator(settings)
            .map(VmessFace::Inbound)
            .map_err(|e| PluginError::Other(e.into()))
    }
}

/// 畸形 JSON 字段的错误（携带路径；Go `encoding/json` 类型不匹配的等价面）。
fn type_error(path: &str, expected: &str, got: &serde_json::Value) -> String {
    format!(r#"vmess "{path}": expected {expected}, got {got}"#)
}

/// `users`/`clients`：缺省/null 合法；非数组即 Err（Go `[]json.RawMessage`）。
fn inbound_user_array<'a>(
    obj: Option<&'a serde_json::Map<String, serde_json::Value>>,
    key: &str,
) -> Result<Option<&'a [serde_json::Value]>, String> {
    match obj.and_then(|o| o.get(key)) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => Ok(Some(items.as_slice())),
        Some(other) => Err(type_error(key, "an array or null", other)),
    }
}

/// 字符串字段：缺省/null 合法（Go null no-op），其余非字符串即 Err。
fn inbound_user_str<'a>(
    obj: Option<&'a serde_json::Map<String, serde_json::Value>>,
    field: &str,
    idx: usize,
    key: &str,
) -> Result<&'a str, String> {
    match obj.and_then(|o| o.get(key)) {
        None | Some(serde_json::Value::Null) => Ok(""),
        Some(serde_json::Value::String(s)) => Ok(s.as_str()),
        Some(other) => Err(type_error(&format!("{field}[{idx}].{key}"), "a string or null", other)),
    }
}

/// `clients`/`users` → [`TimedUserValidator`]（生产解析唯一实现；插件与 xray-core
/// `build_vmess_validator` 同源）。
///
/// Go `infra/conf/vmess.go::VMessInboundConfig` 是强类型结构体（`Users/Clients
/// []json.RawMessage`、`Defaults *VMessDefaultConfig`，每用户再解进 `protocol.User`
/// + `VMessAccount`），故畸形形状必须在配置期拒启（GH #551）：
/// - 顶层 settings：对象或 null（Go null no-op）；
/// - `users`/`clients`：缺省/null 合法，非数组即 Err；二者都在场时仍各自做类型 校验（Go 先整体
///   Unmarshal）。`clients` 非 null（含空数组）完全覆盖 `users` （Go vmess.go:73-75）；
/// - `default`：缺省/null 合法；非对象即 Err；`level` 是 Go `byte`（uint8）；
/// - 用户元素：对象或 null；`id`/`email`/`security`/`experiments` 为字符串 （null no-op）、`level`
///   为 `uint32`；未知键（含 legacy `alterId`）忽略， `alterId`≠0 仅 WARN（bd fpmj8）；UUID 非法 /
///   重名 email 硬错。
pub fn parse_inbound_validator(
    settings: &serde_json::Value,
) -> Result<Arc<TimedUserValidator>, String> {
    let obj = match settings {
        serde_json::Value::Null => None,
        serde_json::Value::Object(obj) => Some(obj),
        other => return Err(type_error("inbound settings", "an object or null", other)),
    };
    // Go `VMessDefaultConfig.Level byte`（uint8）：>255 / 负数 / 小数 / 字符串即拒启。
    let default_level = match obj.and_then(|o| o.get("default")) {
        None | Some(serde_json::Value::Null) => 0,
        Some(serde_json::Value::Object(defaults)) => {
            json_uint::<u8>(defaults.get("level"), "default.level")?.unwrap_or(0)
        },
        Some(other) => return Err(type_error("default", "an object or null", other)),
    };
    // Go 先整体 Unmarshal 两个切片字段：即便 clients 会覆盖 users，users 的
    // 错误类型也必须在配置期报错。
    let users = inbound_user_array(obj, "users")?;
    let clients = inbound_user_array(obj, "clients")?;
    let (field, selected) = match (clients, users) {
        (Some(clients), _) => ("clients", Some(clients)),
        (None, Some(users)) => ("users", Some(users)),
        (None, None) => ("clients", None),
    };
    let validator = TimedUserValidator::new();
    if let Some(raw_users) = selected {
        for (idx, raw_user) in raw_users.iter().enumerate() {
            let user_obj = match raw_user {
                serde_json::Value::Object(obj) => Some(obj),
                serde_json::Value::Null => None,
                other => {
                    return Err(type_error(&format!("{field}[{idx}]"), "an object or null", other));
                },
            };
            let id = inbound_user_str(user_obj, field, idx, "id")?;
            let email = inbound_user_str(user_obj, field, idx, "email")?.to_string();
            // Go `VMessAccount.Security string`：服务端不消费，但类型必须合法。
            let _security = inbound_user_str(user_obj, field, idx, "security")?;
            let experiments = inbound_user_str(user_obj, field, idx, "experiments")?;
            // Go `protocol.User.Account *serial.TypedMessage`：显式携带该键时
            // 类型必须是对象或 null（encoding/json 对错误类型报错）；VMess 入站
            // 自身用扁平 id/security/experiments，不消费该字段。
            match user_obj.and_then(|o| o.get("account")) {
                None | Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => {},
                Some(other) => {
                    return Err(type_error(
                        &format!("{field}[{idx}].account"),
                        "an object or null",
                        other,
                    ));
                },
            }
            // Go `protocol.User.Level uint32`：越界/非无符号整数即拒启（不得回绕）。
            let level = json_uint::<u32>(
                user_obj.and_then(|o| o.get("level")),
                &format!("{field}[{idx}].level"),
            )?
            .unwrap_or(u32::from(default_level));
            let alter_id = user_obj
                .and_then(|o| o.get("alterId"))
                .and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse::<i64>().ok())))
                .unwrap_or(0);
            // Go `infra/conf/vmess.go:20-24` 的 VMessAccount 无 alterId 字段 ⇒
            // encoding/json 忽略未知键、配置照常启动（AEAD 本就不用 alterId）。
            // 旧 v2rayN 配置普遍带 `"alterId": 64`，拒启等于整入站消失（bd fpmj8）。
            if alter_id != 0 {
                crate::VMESS_LOG
                    .warn(format!("vmess inbound: ignoring legacy alterId={alter_id} (AEAD-only)"));
            }
            let uuid = UUID::parse(id).ok_or_else(|| {
                format!(
                    r#"vmess "{field}[{idx}].id": invalid uuid: not a parseable UUID ({} bytes)"#,
                    id.len()
                )
            })?;
            // Go `infra/conf/vmess.go:18-22`：`experiments` 写进 account
            // （`tests_enabled`），运行期 `inbound.go:217` 消费 `NoTerminationSignal`。
            let mut account = MemoryAccount::new(uuid);
            if experiments.contains("AuthenticatedLength") {
                account = account.with_authenticated_length();
            }
            if experiments.contains("NoTerminationSignal") {
                account = account.with_no_termination_signal();
            }
            let user = MemoryUser::new(email, account).with_level(level);
            // 同 Go AddUser：重名 email 即拒（整入站 build 失败）。
            Validator::add(&validator, user).map_err(|e| format!("vmess user: {e}"))?;
        }
    }
    Ok(Arc::new(validator))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const UUID_A: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
    const UUID_B: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    /// `VmessFace` 无 Debug（内持 validator 锁）→ 不用 `expect_err`，手取 `Err`。
    fn parse_err(section: &serde_json::Value) -> PluginError {
        match parse_section(section) {
            Ok(_) => panic!("expected parse error"),
            Err(e) => e,
        }
    }

    #[test]
    fn inbound_clients_fill_validator_with_default_level() {
        let face = parse_section(&json!({
            "protocol": "vmess",
            "settings": {
                "default": { "level": 2 },
                "clients": [{ "id": UUID_A, "email": "alice" }, { "id": UUID_B }]
            }
        }))
        .expect("parse");
        let VmessFace::Inbound(validator) = face else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*validator), 2);
    }

    /// GH #545：default.level 是 Go `byte`（≤255）、user level 是 `uint32`，
    /// 越界即拒启（此前 `as u32` 回绕到 0 / 静默接受 256）。
    #[test]
    fn inbound_level_bounds_match_go() {
        let inbound = |default: Option<u32>, level: Option<u64>| {
            let mut settings = json!({ "clients": [{ "id": UUID_A }] });
            if let Some(level) = level {
                settings["clients"][0]["level"] = json!(level);
            }
            if let Some(default) = default {
                settings["default"] = json!({ "level": default });
            }
            parse_section(&json!({ "protocol": "vmess", "settings": settings }))
        };
        for default in [0, 255] {
            assert!(inbound(Some(default), None).is_ok(), "default.level={default} 合法");
        }
        assert!(inbound(Some(256), None).is_err(), "default.level=256 必须拒启（Go byte）");
        assert!(inbound(None, Some(u64::from(u32::MAX))).is_ok(), "user level=u32::MAX 合法");
        assert!(
            inbound(None, Some(u64::from(u32::MAX) + 1)).is_err(),
            "user level=u32::MAX+1 必须拒启（不得回绕）"
        );
        assert!(inbound(None, Some(1)).is_ok());
    }

    #[test]
    fn clients_override_users_and_null_falls_back() {
        let VmessFace::Inbound(override_case) = parse_section(&json!({
            "users": [{ "id": UUID_B }],
            "clients": [{ "id": UUID_A }]
        }))
        .expect("parse") else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*override_case), 1, "clients 覆盖 users");
        let VmessFace::Inbound(null_case) =
            parse_section(&json!({ "clients": null, "users": [{ "id": UUID_A }] })).expect("parse")
        else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*null_case), 1, "clients: null 回落 users");
    }

    /// bd fpmj8：alterId≠0 只 warn 不拒启（Go `infra/conf/vmess.go:20-24` 的 Account
    /// 无 alterId 字段 ⇒ encoding/json 忽略未知键、配置照常启动）。旧 v2rayN 配置普遍带
    /// `"alterId": 64`，拒启等于整入站消失。字符串形态（老配置生成器输出）同等忽略。
    #[test]
    fn legacy_alter_id_is_warned_and_ignored() {
        let VmessFace::Inbound(validator) =
            parse_section(&json!({ "clients": [{ "id": UUID_A, "alterId": "64" }] }))
                .expect("alterId≠0 不得拒启")
        else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*validator), 1, "alterId 是残留键，用户照常建");
    }

    /// GH #552：重名 email 拒绝插件 build（Go `AddUser` → 入站 New 失败）。
    #[test]
    fn duplicate_email_is_rejected() {
        let err = parse_err(&json!({
            "clients": [
                { "id": UUID_A, "email": "a@example.com" },
                { "id": UUID_B, "email": "A@Example.com" }
            ]
        }));
        assert!(err.to_string().contains("already exists"), "实际: {err}");
    }

    #[test]
    fn invalid_uuid_is_rejected() {
        let long_id = "x".repeat(40);
        let err = parse_err(&json!({ "clients": [{ "id": long_id }] }));
        assert!(err.to_string().contains("invalid uuid"), "实际: {err}");
    }

    #[test]
    fn outbound_flat_form_parses_and_vnext_rejected() {
        let VmessFace::Outbound(flat) = parse_section(&json!({
            "settings": { "address": "example.com", "port": 443,
                          "id": UUID_A, "security": "aes-128-gcm", "level": 1 }
        }))
        .expect("flat parse") else {
            panic!("扁平 address 段必须解析为 Outbound")
        };
        assert_eq!(flat.server_port.value(), 443);
        assert_eq!(flat.level, 1);

        let err = parse_err(&json!({
            "vnext": [{ "address": "example.com", "port": 443,
                        "users": [{ "id": UUID_A }] }]
        }));
        assert!(err.to_string().contains(r#"VMess outbound "settings.vnext""#), "实际: {err}");
        assert!(err.to_string().contains("has been removed"), "实际: {err}");
    }

    // ── 安全 F1（bd 0rtm）：UUID 掩码 ──
    /// 日志捕获闭环 writer（同 xray-frame/tests/log_discipline.rs 配方）。
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn snapshot(&self) -> String {
            String::from_utf8(self.0.lock().expect("no poison").clone()).expect("utf8")
        }
    }

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("no poison").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `set_default` 重建 callsite interest（换订阅者后首评估不残留 never）。
    fn capture_log(buf: SharedBuf) -> tracing::subscriber::DefaultGuard {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || buf.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    }

    #[test]
    fn legacy_alter_id_and_invalid_uuid_paths_never_leak_raw_uuid() {
        let log = SharedBuf::default();
        let _guard = capture_log(log.clone());

        // alterId≠0 只 warn 不拒启（bd fpmj8）；诊断留 alterId，不落 UUID 凭据（S-11）。
        assert!(
            parse_section(&json!({ "clients": [{ "id": UUID_A, "alterId": 64 }] })).is_ok(),
            "alterId≠0 不得拒启"
        );

        let bad_id = "x".repeat(40);
        let err = parse_err(&json!({ "clients": [{ "id": bad_id }] })).to_string();
        assert!(err.contains("invalid uuid"), "错误链: {err}");
        assert!(!err.contains(&bad_id), "错误链泄露 UUID: {err}");

        let out = log.snapshot();
        assert!(out.contains("ignoring legacy alterId=64"), "warn 必须仍有诊断信息: {out}");
        assert!(!out.contains(UUID_A), "日志泄露 UUID: {out}");
    }

    /// GH #551：畸形 users/clients/default/用户字段形状拒启（插件 build 路径同规）。
    #[test]
    fn inbound_malformed_shapes_are_rejected() {
        let rejected = [
            ("users as string", json!({ "users": "not-an-array" })),
            ("users as object", json!({ "users": { "id": UUID_A } })),
            ("clients as number", json!({ "clients": 1 })),
            ("default as string", json!({ "default": "3" })),
            ("default as array", json!({ "default": [] })),
            ("user element not object", json!({ "clients": ["bad"] })),
            ("email wrong type", json!({ "clients": [{ "id": UUID_A, "email": 1 }] })),
            ("security wrong type", json!({ "clients": [{ "id": UUID_A, "security": 1 }] })),
            ("account wrong type", json!({ "clients": [{ "id": UUID_A, "account": "bad" }] })),
            (
                "users malformed even with clients",
                json!({ "clients": [{ "id": UUID_A }], "users": "bad" }),
            ),
        ];
        for (case, settings) in rejected {
            let err = parse_err(&json!({ "protocol": "vmess", "settings": settings }));
            assert!(!err.to_string().is_empty(), "GH #551: `{case}` 必须拒启");
        }
    }

    /// GH #551：clients:[] 覆盖 users；缺省/null 保留 Go 语义。
    #[test]
    fn inbound_empty_clients_overrides_users_and_null_falls_back() {
        let VmessFace::Inbound(empty) =
            parse_section(&json!({ "clients": [], "users": [{ "id": UUID_A }] })).expect("parse")
        else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*empty), 0, "clients:[] 覆盖 users");
        let VmessFace::Inbound(null) =
            parse_section(&json!({ "clients": null, "users": [{ "id": UUID_A }] })).expect("parse")
        else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*null), 1, "clients:null 回落 users");
        let VmessFace::Inbound(absent) = parse_section(&json!({})).expect("parse") else {
            panic!("入站段必须解析为 Inbound")
        };
        assert_eq!(Validator::count(&*absent), 0, "缺省 users/clients 合法");
    }
}
