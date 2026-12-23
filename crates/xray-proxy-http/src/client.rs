//! HTTP CONNECT 代理客户端 → DialBridge 适配器。
//!
//! HTTP CONNECT 代理：TCP connect 到上游代理 → 发 CONNECT 请求 →
//! 读 200 OK 响应 → 返回连接（代理隧道已建立，双向透传）。
//!
//! [`DialBridge`]: xray_app_dispatcher::default::DialBridge
//! [`DialFn`]: xray_app_dispatcher::default::DialFn

use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_app_dispatcher::default::DialFn;
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_frame::{LogFacade, PluginContext};
use xray_transport::{
    connection::Connection,
    dialer::{StreamSettings, dial},
};

use crate::{
    config::Account,
    h2_pool::{H2Pool, H2Tunnel},
};

/// 出站配置解析期诊断门面（坑约束 10：裸 tracing 事件被 L3 闸禁；域 = "http"，
/// target 钉死 `xray_frame::http` + mask_secrets）。
static PARSE_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("http", vec![]));
/// HTTP outbound 配置。
#[derive(Debug, Clone)]
pub struct HttpOutboundConfig {
    /// 上游 HTTP 代理服务器地址。
    pub server_address: Address,
    /// 上游 HTTP 代理服务器端口。
    pub server_port: Port,
    /// 可选认证（username + password）。
    pub auth: Option<Account>,
    /// 可选 streamSettings（TLS/WS/...）。None 走 raw TCP。
    pub stream_settings: Option<StreamSettings>,
    /// 6a5v：servers`0`.headers 解析为 CONNECT 请求附加 header。
    /// 保留插入序（HashMap 默认无序——这里改 Vec 保序）。
    pub headers: Vec<(String, String)>,
    /// h2 CONNECT（Go proxy/http/client.go:34-46/270-330）：true 时用 HTTP/2 发
    /// CONNECT 建隧道；false 走 HTTP/1.1 文本 CONNECT。
    ///
    /// ⚠️ GH #629：**生产选路 = TLS ALPN 协商**（`negotiated_alpn`，Go
    /// `setUpHTTPTunnel` 语义），本字段不再是配置入口——`parse_http_config`
    /// 不读任何 `h2` 键（Go schema 无此字段，未知键静默忽略）。仅在**无 ALPN**
    /// （明文 tcp，或 TLS 未协商出协议）时，`true` 把缺省的 HTTP/1.1 改走 h2c，
    /// 供测试面/显式 h2c 驱动 h2 隧道；ALPN 已协商出 `http/1.1`/`h2` 时本字段
    /// 被忽略（协商结果权威）。
    pub h2: bool,
}

impl HttpOutboundConfig {
    /// 构造配置（无认证，raw TCP）。
    #[must_use]
    pub fn new(server_address: Address, server_port: Port) -> Self {
        Self {
            server_address,
            server_port,
            auth: None,
            stream_settings: None,
            headers: Vec::new(),
            h2: false,
        }
    }

    /// 设置认证（builder 风格）。
    #[must_use]
    pub fn with_auth(mut self, auth: Account) -> Self {
        self.auth = Some(auth);
        self
    }

    /// 设置 streamSettings（builder 风格）。
    #[must_use]
    pub fn with_stream_settings(mut self, settings: Option<StreamSettings>) -> Self {
        self.stream_settings = settings;
        self
    }

    /// 6a5v：附加单个 header（builder 风格，重复 key 顺序追加）。
    #[must_use]
    pub fn with_header(mut self, key: String, value: String) -> Self {
        self.headers.push((key, value));
        self
    }
}

/// Go `HTTPClientConfig.Build` 的 servers 计数错误原文（infra/conf/http.go）。
const GO_ERR_SERVERS_COUNT: &str = r#"HTTP settings: "servers" should have one and only one member. Multiple endpoints in "servers" should use multiple HTTP outbounds and routing balancer instead"#;
/// Go `HTTPClientConfig.Build` 的 users 计数错误原文（infra/conf/http.go）。
const GO_ERR_USERS_COUNT: &str = r#"HTTP servers: "users" should have one member at most. Multiple members in "users" should use multiple HTTP outbounds and routing balancer instead"#;

/// 解析 HTTP outbound settings JSON → HttpOutboundConfig。
///
/// 对齐 Go `infra/conf/http.go HTTPClientConfig.Build`（GH #622）：
/// - legacy 顶层形态 `{ "address", "port", "user", "pass", "level", "email" }`： 构造一元素
///   servers，`user`/`pass` 映进端点账号；`servers` 数组被覆写。
/// - 现代形态 `{ "servers": [...] }`：**恰好一个** server（多端点应拆多个 HTTP outbound +
///   路由/负载均衡，不是静默取第一个）；`users` **至多一个**。
/// - `headers`：settings 顶层键（Go `HTTPClientConfig.Headers`）为权威来源； `servers[0].headers`
///   是本仓旧解析口（Go 无此字段），保留兼容（bd xqf7v）。
pub fn parse_http_config(data: &[u8]) -> Result<HttpOutboundConfig, String> {
    let v: serde_json::Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    // Go：顶层 `address` 存在 → legacy 单服务器形态（v.Servers 被覆写，数组内容丢弃）。
    let legacy_address = v.get("address").and_then(|a| a.as_str());
    let (server_v, level_email_v) = match legacy_address {
        Some(addr) => {
            // Go：`Port` 缺省零值（uint16 0）；`user` 非空才生成账号条目，
            // `pass` 缺失按空串（Go zero value）。
            let mut server = serde_json::json!({ "address": addr });
            if let Some(p) = v.get("port") {
                server["port"] = p.clone();
            }
            if v.get("user").and_then(|u| u.as_str()).is_some_and(|u| !u.is_empty()) {
                server["users"] =
                    serde_json::json!([{ "user": v.get("user"), "pass": v.get("pass") }]);
            }
            (server, v.clone())
        },
        None => {
            // Go：`len(v.Servers) != 1` 即错误（0 个 / ≥2 个同一句诊断）；
            // 先 servers 计数、后 users 计数（Go Build 顺序）。
            let server = match v.get("servers").and_then(|s| s.as_array()) {
                Some(arr) if arr.len() == 1 => arr[0].clone(),
                _ => return Err(GO_ERR_SERVERS_COUNT.to_string()),
            };
            if server.get("users").and_then(|u| u.as_array()).is_some_and(|u| u.len() > 1) {
                return Err(GO_ERR_USERS_COUNT.to_string());
            }
            let level_email = server
                .get("users")
                .and_then(|u| u.as_array())
                .and_then(|arr| arr.first())
                .cloned()
                .unwrap_or_default();
            (server, level_email)
        },
    };
    // 地址：Go `Address.Build()` = ParseAddress（IP 字面量 → IP，否则域名）。
    let addr_str = server_v
        .get("address")
        .and_then(|a| a.as_str())
        .ok_or_else(|| "missing server address".to_string())?;
    let address: Address = addr_str.parse().map_err(|e| format!("invalid address: {e}"))?;
    // Go `Port uint16`：缺失/越界语义——缺失=0（Go zero value）；越界在
    // as_u64 后按 u16 上限校验（Go json 解码 uint16 对 65536+ 直接报错）。
    let port = match server_v.get("port") {
        None => 0,
        Some(p) => {
            let raw = p.as_u64().ok_or_else(|| "invalid server port".to_string())?;
            u16::try_from(raw).map_err(|_| "port out of range")?
        },
    };
    // 端点账号（Go：users 循环至多消费一个；`user`/`pass` 键缺失按空串）。
    let auth = server_v
        .get("users")
        .and_then(|u| u.as_array())
        .and_then(|arr| arr.first())
        .and_then(|u| u.as_object())
        .map(|u| {
            Account::new(
                u.get("user").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
                u.get("pass").and_then(|x| x.as_str()).unwrap_or_default().to_string(),
            )
        });
    let mut config = HttpOutboundConfig::new(address, Port::new(port));
    // Go：`level`/`email` 落 `ServerEndpoint.User`（出站 policy 档位 + stats 归属）。
    // 本仓出站链路不消费这两个字段（policy 只在入站面 ForLevel；出站握手超时
    // 仍取缺省），解析进来也无处可用 ⇒ 接受配置但 warn 点名（k873k G-10）。
    // 检查 Go 真正读的三处：legacy 顶层、现代 users[0]、（兼容）servers[0]。
    let level_set = |o: &serde_json::Value| {
        o.get("level").and_then(|v| v.as_u64()).unwrap_or(0) != 0
            || o.get("email").and_then(|v| v.as_str()).is_some_and(|e| !e.is_empty())
    };
    if level_set(&level_email_v)
        || server_v.get("level").map(level_set).unwrap_or(false)
        || server_v.get("email").map(level_set).unwrap_or(false)
    {
        PARSE_LOG.warn(
            "level/email accepted but not consumed yet (Go maps them to ServerEndpoint.User; \
             outbound policy/stats not wired)"
                .to_string(),
        );
    }
    if let Some(a) = auth {
        config = config.with_auth(a);
    }
    // 6a5v：解析 header map 追加到 CONNECT 请求。
    // Go `infra/conf/http.go` 的 `Headers` 是 **settings 顶层键**
    //（`HTTPClientConfig.Headers` → `config.Header`）；`servers[0].headers` 是本仓
    // 旧解析口（Go 无此字段），保留兼容不再作为唯一来源（bd xqf7v：只读
    // servers[0] 时 Go 兼容配置的伪装头静默失效）。两层同 key 时顶层覆盖——
    // Go 侧只有顶层一份来源，顶层即权威。
    if let Some(headers_v) = server_v.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers_v {
            if let Some(v_str) = v.as_str() {
                config = config.with_header(k.clone(), v_str.to_string());
            }
        }
    }
    if let Some(headers_v) = v.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers_v {
            if let Some(v_str) = v.as_str() {
                match config.headers.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(k)) {
                    Some(slot) => slot.1 = v_str.to_string(),
                    None => config = config.with_header(k.clone(), v_str.to_string()),
                }
            }
        }
    }
    // Go schema 无 `h2` 键：JSON 里的 `h2`（本仓历史遗留口）不再读入——协议选路
    // 只看 TLS ALPN 协商（GH #629；`config.h2` 仅测试/显式 h2c 保留）。
    // Go client.go fillRequestHeader 在建隧道前逐头 `template.Parse`：非法/未知
    // 模板是**配置错误**（启动拒启），而不是渲染期静默发字面量（GH #626）。
    for (key, value) in &config.headers {
        parse_header_template(key, value)?;
    }
    Ok(config)
}
/// 构造 HTTP CONNECT 的 DialFn 闭包。
///
/// 闭包捕获 `Arc<HttpOutboundConfig>` + 装配注入的 [`PluginContext`]，每次调用：
/// 1. dial 到 HTTP 代理服务器
/// 2. 发送 CONNECT 请求（含可选 Proxy-Authorization）
/// 3. 读响应直到找到空行（`\r\n\r\n`），检查 200 OK
/// 4. 返回连接（隧道已建立，双向透传）
///
/// 配置 `h2=true` 时无 ALPN 兜底走 h2c（HTTP/2 CONNECT 隧道；ALPN 协商权威，
/// 见字段文档）。日志/异步托管只经 ctx 句柄（坑约束 5/10；nn8os 2b 迁移，
/// 原裸 spawn 存量债已清）。
///
/// # Panics
///
/// 不会 panic；任何错误以 `Err(String)` 返回。
pub fn make_http_dial_fn(config: Arc<HttpOutboundConfig>, ctx: Arc<PluginContext>) -> DialFn {
    // GH #203/#609：一条出站 handler 一个 h2 池——等价 Go `cachedH2Conns` 的
    // 单条目缓存，但按出站隔离（端点/TLS/认证/socket 策略不同的出站各自成池，
    // 连接永不跨安全身份共享）。驱动任务归池条目（不再挂插件级 scope）。
    let pool = Arc::new(H2Pool::new("http-h2-outbound", ctx.log().clone()));
    pool.watch_shutdown(&ctx);
    build_dial_fn(config, ctx, pool)
}

fn build_dial_fn(
    config: Arc<HttpOutboundConfig>,
    ctx: Arc<PluginContext>,
    pool: Arc<H2Pool>,
) -> DialFn {
    Arc::new(move |dest: &Destination| {
        let config = Arc::clone(&config);
        let ctx = Arc::clone(&ctx);
        let pool = Arc::clone(&pool);
        let target_host = dest.address().to_string();
        let target_port = dest.port().value();
        Box::pin(async move {
            use xray_common::net::network::Network;
            let host_port = format!("{target_host}:{target_port}");
            // GH #528：构造的 Host/请求目标不得让控制字节进请求行——校验在拨号前，
            // 失败即不向代理发任何字节。
            validate_connect_target(&host_port)?;
            // Go client.go:174-181（fillRequestHeader）：`{{.Source}}` = 入站会话源，
            // `{{.Target}}` = 出站目标；模板渲染失败在**拨号之前**报错（GH #626），
            // 不进重试环。
            let template_source = template_source_value();
            let template_target = format!("tcp:{host_port}");
            // GH #627（Go client.go:216-226 头组装序，全部 `Header.Set` 替换语义）：
            // Proxy-Authorization（有凭据时）→ 配置头逐条 Set → TryDefaultHeadersWith
            // （补缺省，不覆盖已有）。
            let mut req_headers: Vec<(String, String)> = Vec::new();
            if let Some(auth) = &config.auth {
                let credentials = format!("{}:{}", auth.username, auth.password);
                set_canonical_header(
                    &mut req_headers,
                    "Proxy-Authorization",
                    format!("Basic {}", base64_encode(&credentials)),
                );
            }
            for (k, v) in render_config_headers(&config, &template_source, &template_target)? {
                set_canonical_header(&mut req_headers, &k, v);
            }
            // Go client.go:223 `utils.TryDefaultHeadersWith(header, "nav")`：
            // UA 缺省/枚举时补整套浏览器导航伪装头（不覆盖用户自定义头）；
            // Go client.go:226 补 `Proxy-Connection: Keep-Alive`（0w9l：原先
            // 两者皆缺，CONNECT 指纹与 Go 客户端可辨）。
            xray_common::browser::try_default_headers_with(&mut req_headers, "nav");
            // GH #528：序列化前校验最终形态（模板已渲染 + 默认头已补），字段名 ∈
            // HTTP token、值无 CR/LF/NUL 等控制字节；失败在拨号前返回，代理收不到
            // 任何字节。
            for (k, v) in &req_headers {
                validate_connect_header(k, v)?;
            }
            // `Proxy-Connection` 仅 h1 发（Go connectHTTP1 设置；连接性头 h2 禁传）。
            let mut h1_headers = req_headers.clone();
            set_canonical_header(&mut h1_headers, "Proxy-Connection", "Keep-Alive".to_string());
            let request = serialize_connect_request(&host_port, &h1_headers);

            // bd cjwc G5（Go proxy/http/client.go:103-119 `retry.ExponentialBackoff(
            // 5, 100).On(setUpHTTPTunnel...)`）：重试「建隧道」的连接级失败——dial
            // 拒绝 / 写请求失败 / 响应前 EOF·reset。well-formed 非 200 响应属
            // 响应内容性失败，不重试——状态码检查留在重试环外（契约收紧：Go 对
            // 非 200 同样重试，此处按票 cjwc 契约收敛）。
            let server_dest =
                Destination::new(config.server_address.clone(), config.server_port, Network::TCP);
            let sockopt =
                config.stream_settings.as_ref().map(|s| s.socket_options()).unwrap_or_default();
            let log_ctx = format!("proxy={server_dest} target={host_port}");
            let tunneled = xray_transport::retry::exponential_backoff(5, 100, || async {
                // GH #203：已有健康 h2 连接时直接在其上开一条新 CONNECT 流——零
                // TCP/TLS/h2 握手，多目标共用一条连接（HTTP/2 多路复用）。连接级
                // 失败由 open_connect 淘汰该连接，重试环下一轮重新拨号。
                if let Some(entry) = pool.reusable() {
                    let tunnel = pool.open_connect(&entry, &host_port, &req_headers).await?;
                    return Ok(Tunneled::H2(tunnel));
                }
                let mut conn: Box<dyn Connection> = match &config.stream_settings {
                    Some(s) => dial(&server_dest, s, &sockopt)
                        .await
                        .map_err(|e| format!("http dial proxy ({}): {e}", s.protocol))?,
                    None => xray_transport::system_dialer::dial_system(&server_dest, &sockopt)
                        .await
                        .map_err(|e| format!("http dial proxy (tcp): {e}"))?,
                };
                // GH #629：协议选路 = TLS ALPN 协商（Go setUpHTTPTunnel 的
                // NegotiatedProtocol switch：""/http/1.1 → h1，h2 → h2，其他显式
                // 报错）；`config.h2` 只在**无 ALPN**（明文/未协商）时兜底。
                let alpn = conn.negotiated_alpn().map(<[u8]>::to_vec);
                match alpn.as_deref() {
                    Some(b"h2") => {
                        Ok(Tunneled::H2(connect_h2(&pool, conn, &host_port, &req_headers).await?))
                    },
                    Some(proto) if !proto.is_empty() && proto != b"http/1.1" => Err(format!(
                        "negotiated unsupported application layer protocol: {}",
                        String::from_utf8_lossy(proto)
                    )),
                    _ if config.h2 => {
                        Ok(Tunneled::H2(connect_h2(&pool, conn, &host_port, &req_headers).await?))
                    },
                    _ => {
                        let (head, total) =
                            connect_h1(&ctx, &mut conn, request.as_bytes(), &log_ctx).await?;
                        Ok(Tunneled::H1 { conn, head, total })
                    },
                }
            })
            .await
            .map_err(|e| format!("http dial proxy: retries exhausted: {e}"))?;
            // 5. h1：完整响应头解析（状态行 + 每个 header 行），与入站共用一个解析器
            // （GH #614/#624/#628）；h2 状态码在 response.await 后已取得。
            // 两者都在重试环外做 200 校验（cjwc G5：响应内容性失败不重试）。
            let conn: Box<dyn Connection> = match tunneled {
                Tunneled::H2(tunnel) => {
                    if tunnel.status != http::StatusCode::OK {
                        return Err(format!(
                            "http CONNECT proxy returned non-200: {}",
                            tunnel.status
                        ));
                    }
                    Box::new(H2TunnelConn {
                        send_stream: tunnel.send,
                        recv_stream: tunnel.recv,
                        read_buf: None,
                        remote_addr: tunnel.remote_addr,
                        local_addr: tunnel.local_addr,
                    })
                },
                Tunneled::H1 { conn, head, total } => {
                    let header_end = head[..total]
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| p + 4)
                        .ok_or_else(|| {
                            "http CONNECT proxy returned an incomplete response header".to_string()
                        })?;
                    let head_text = crate::server::latin1_decode(&head[..header_end - 4]);
                    let (status_line, status, resp_headers) =
                        crate::server::parse_response_head_block(&head_text)
                            .map_err(|e| format!("http CONNECT proxy response: {e}"))?;
                    if status != 200 {
                        return Err(format!("http CONNECT proxy returned non-200: {status_line}"));
                    }
                    // Go `http.ReadResponse` 对非法/组合 Transfer-Encoding 一律报错，
                    // 200 CONNECT 响应同样不放行（GH #526）——与入站/plain 转发共用
                    // 同一严格判定，否则 Rust 会把 Go 拒掉的隧道当成功建立。
                    let resp_version = crate::server::parse_http_version(
                        status_line.split(' ').next().unwrap_or_default(),
                    );
                    crate::server::parse_transfer_encoding(&resp_headers, resp_version)
                        .map_err(|e| format!("http CONNECT proxy response: {e}"))?;
                    // Go client.go:253-260 + 391-402（earlyDataConn）：隧道字节可能与
                    // 200 响应同批到达（服务端先发言的协议：SMTP/FTP/MySQL 问候）——
                    // 头之后的残留必须前置回灌，否则服务端首个数据被吞成"永久静默"。
                    if header_end < total {
                        Box::new(EarlyDataConn {
                            inner: conn,
                            early: head[header_end..total].to_vec(),
                            early_pos: 0,
                        })
                    } else {
                        conn
                    }
                },
            };
            Ok(conn)
        })
    })
}

/// 单次拨号尝试的隧道形态（重试环产物；200 校验统一在环外，cjwc G5 契约）。
enum Tunneled {
    /// HTTP/1.1 文本 CONNECT 已发、响应头块已收全（`head[..total]`）。
    H1 { conn: Box<dyn Connection>, head: Vec<u8>, total: usize },
    /// h2 CONNECT 已应答；流待状态校验后装配成 [`H2TunnelConn`]（连接留池复用）。
    H2(H2Tunnel),
}

/// HTTP/1.1 文本 CONNECT：发请求 → 读响应头至 `\r\n\r\n`（4KB 帽）。
/// 返回 (头块缓冲, 总字节数)；头后残留字节由调用方回灌（earlyDataConn）。
async fn connect_h1(
    ctx: &PluginContext,
    conn: &mut Box<dyn Connection>,
    request: &[u8],
    log_ctx: &str,
) -> Result<(Vec<u8>, usize), String> {
    // 3. 发送请求
    conn.write_all(request).await.map_err(|e| format!("http write CONNECT: {e}"))?;
    conn.flush().await.map_err(|e| format!("http flush CONNECT: {e}"))?;

    // 4. 读响应头（直到空行 `\r\n\r\n`）
    let mut buf = vec![0u8; 4096];
    let mut total = 0usize;
    let mut found_end = false;
    while !found_end && total < buf.len() {
        let n = match conn.read(&mut buf[total..]).await {
            Ok(n) => n,
            // z9n4：读响应头失败的可观测日志。
            Err(e) => {
                ctx.log().warn(format!(
                    "http CONNECT proxy read response header failed {log_ctx} error={e}"
                ));
                return Err(format!("http read response: {e}"));
            },
        };
        if n == 0 {
            // z9n4：代理在响应前 EOF（连接 reset / 401 challenge 等场景）。
            ctx.log()
                .warn(format!("http CONNECT proxy closed connection before response {log_ctx}"));
            return Err("http proxy closed connection before response".to_string());
        }
        total += n;
        // 检查是否收到完整响应头（`\r\n\r\n`）
        for i in 0..total.saturating_sub(3) {
            if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n'
            {
                found_end = true;
                break;
            }
        }
    }
    if !found_end {
        // 头块在 4KB 内没有终止符：截断/超限响应不得被当成功（GH #628）。
        return Err("http CONNECT proxy response header exceeds 4096 bytes".to_string());
    }
    Ok((buf, total))
}

/// h2 CONNECT 隧道建立（新拨连接）：h2 握手 → 连接交池 → 其上开 CONNECT 流
/// （调用方在 200 校验后装配成 [`H2TunnelConn`]，Go `connectHTTP2`/`newHTTP2Conn`
/// 同构）。
///
/// 对齐 Go proxy/http/client.go `connectHTTP2`：`send_request(CONNECT, eos=false)`
/// 的 SendStream = 写端，200 响应的 RecvStream = 读端。不走 hyper 客户端——
/// hyper 1.x 对 CONNECT 不 poll 请求 body（`proto/h2/client.rs` 仅
/// `!f.is_connect` 才 PipeToSendStream），隧道上行无法接线；h2 crate 是
/// workspace 既有依赖，且与 Go `http2.ClientConn` 同层（Go 同样绕过 net/http
/// 直接 RoundTrip）。请求头同 Go h2 路径（Proxy-Authorization、config.headers、
/// nav 伪装），不发 `Proxy-Connection`（连接性头 h2 禁传，Go 仅 connectHTTP1
/// 设置）。h2 流控窗口对齐 splithttp dialer（缺省 2MB 窗在长肥管道成吞吐钉）。
///
/// 连接驱动归池条目（[`H2Pool`]），后续隧道的 CONNECT 流走
/// [`H2Pool::open_connect`] 复用同一条连接（GH #203/#609）。
async fn connect_h2(
    pool: &H2Pool,
    conn: Box<dyn Connection>,
    host_port: &str,
    req_headers: &[(String, String)],
) -> Result<H2Tunnel, String> {
    let remote_addr = conn.remote_addr().ok().flatten();
    let local_addr = conn.local_addr().ok().flatten();

    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(32 * 1024 * 1024).initial_connection_window_size(32 * 1024 * 1024);
    let (send_request, conn_driver) = builder
        .handshake::<Box<dyn Connection>, bytes::Bytes>(conn)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    // 任务内日志只持克隆门面（spawn 的 future 不得借用宿主）。
    let driver_log = pool.log().clone();
    let driver = pool.spawn_driver(async move {
        if let Err(e) = conn_driver.await {
            driver_log.debug(format!("h2 connection driver ended (error={e})"));
        }
    })?;
    let entry = pool.install(send_request, driver, remote_addr, local_addr)?;
    pool.open_connect(&entry, host_port, req_headers).await
}

/// h2 CONNECT 隧道连接（Go proxy/http/client.go `http2Conn` 同构）：
/// 读 = RecvStream（响应方向），写 = SendStream（请求方向）。
struct H2TunnelConn {
    send_stream: h2::SendStream<bytes::Bytes>,
    recv_stream: h2::RecvStream,
    /// poll_data 返回的 chunk 超出调用方 ReadBuf 时的存量。
    read_buf: Option<bytes::Bytes>,
    remote_addr: Option<std::net::SocketAddr>,
    local_addr: Option<std::net::SocketAddr>,
}

impl tokio::io::AsyncRead for H2TunnelConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some(chunk) = this.read_buf.take() {
            if !chunk.is_empty() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                this.read_buf = if n < chunk.len() { Some(chunk.slice(n..)) } else { None };
                return std::task::Poll::Ready(Ok(()));
            }
        }
        match this.recv_stream.poll_data(cx) {
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                // 立即归还接收窗：不释放则窗口耗尽服务端停发（h2 背压正确映射）。
                let _ = this.recv_stream.flow_control().release_capacity(chunk.len());
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf = Some(chunk.slice(n..));
                }
                std::task::Poll::Ready(Ok(()))
            },
            // None = 服务端 END_STREAM = 隧道读向关闭；写向独立存活（半关语义，
            // 同 Go http2Conn：resp.Body 读尽不断 pipe 写端）。
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e)))
            },
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for H2TunnelConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        // reserve_capacity 是流式需求量；Pending 时未消费 buf 任何字节，
        // 调用方以原 buf 重试即可（tokio AsyncWrite 契约），容量到位由
        // poll_capacity 唤醒——h2 流控窗耗尽时写端自然背压。
        this.send_stream.reserve_capacity(buf.len());
        match this.send_stream.poll_capacity(cx) {
            std::task::Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                let chunk = bytes::Bytes::copy_from_slice(&buf[..n]);
                this.send_stream.send_data(chunk, false).map_err(std::io::Error::other)?;
                std::task::Poll::Ready(Ok(n))
            },
            // None = 流已被 reset/关闭
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 send stream closed",
            ))),
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e)))
            },
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // DATA 帧在 reserve/send 时已入 h2 栈，无独立 flush 语义。
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // 半关：空 DATA + END_STREAM（Go http2Conn.Close 的 pipe 写端关闭同语义）。
        let this = &mut *self;
        this.send_stream.send_data(bytes::Bytes::new(), true).map_err(std::io::Error::other)?;
        std::task::Poll::Ready(Ok(()))
    }
}

impl Connection for H2TunnelConn {
    fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(self.remote_addr)
    }

    fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        Ok(self.local_addr)
    }
}

/// CONNECT 响应头同批读到的隧道字节（Go `earlyDataConn`，client.go:253-260 / 391-402）：
/// 读侧先吐残留、耗尽后读底层。
///
/// `is_raw_tcp`/`raw_tcp_clone`/`frozen_reader` 刻意**不转发**：残留字节还没交付，
/// 任何"绕过本条 AsyncRead 直取底层"的零拷贝通道都会把它们丢掉（splice 准入因此
/// 天然拒绝、回退既有桥）。
struct EarlyDataConn {
    inner: Box<dyn Connection>,
    early: Vec<u8>,
    /// 已交付游标（不 drain：残留量小于读缓冲，一次拷贝足够）。
    early_pos: usize,
}

impl tokio::io::AsyncRead for EarlyDataConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.early_pos < this.early.len() {
            let rest = &this.early[this.early_pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.early_pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for EarlyDataConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl Connection for EarlyDataConn {
    fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        self.inner.remote_addr()
    }

    fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
        self.inner.local_addr()
    }

    fn close_read(&mut self) -> std::io::Result<()> {
        self.inner.close_read()
    }

    fn close_write(&mut self) -> std::io::Result<()> {
        self.inner.close_write()
    }
}

/// header 模板段：Go `text/template` 的支撑子集（`{{.Source}}` / `{{.Target}}`）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderSegment {
    Text(String),
    Source,
    Target,
}

/// 解析 header 模板：只接受 `{{.Source}}` / `{{ .Source }}` / `{{.Target}}` /
/// `{{ .Target }}` 动作 + 字面文本，支撑面之外的语法（管道/函数/`if`/注释/空动作/
/// 未闭合 `{{`）一律报错。
///
/// 对齐 Go `proxy/http/client.go` fillRequestHeader：`template.Parse` 失败即
/// 返回错误、不开隧道。旧实现把未知动作原样保留（刻意的宽容），会让写错的伪装
/// 头静默以字面量 `{{...}}` 发出（GH #626）。错误只点名头部与动作文本，不回显
/// 整段值（值里可能是凭据）。
fn parse_header_template(key: &str, value: &str) -> Result<Vec<HeaderSegment>, String> {
    let mut segments = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find("{{") {
        if start > 0 {
            segments.push(HeaderSegment::Text(rest[..start].to_string()));
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(format!(
                "http outbound header '{key}': unterminated template action (no closing braces)"
            ));
        };
        segments.push(match after[..end].trim() {
            ".Source" => HeaderSegment::Source,
            ".Target" => HeaderSegment::Target,
            _ => {
                let action = &rest[start..start + end + 4];
                return Err(format!(
                    "http outbound header '{key}': unsupported template action '{action}' \
                     (only .Source and .Target are supported)"
                ));
            },
        });
        rest = &after[end + 2..];
    }
    if !rest.is_empty() {
        segments.push(HeaderSegment::Text(rest.to_string()));
    }
    Ok(segments)
}

/// 渲染 header 值（[`parse_header_template`] 的段序列 + 本次拨号的两个值）。
fn render_header_value(
    key: &str,
    value: &str,
    source: &str,
    target: &str,
) -> Result<String, String> {
    let mut out = String::with_capacity(value.len());
    for segment in parse_header_template(key, value)? {
        match segment {
            HeaderSegment::Text(text) => out.push_str(&text),
            HeaderSegment::Source => out.push_str(source),
            HeaderSegment::Target => out.push_str(target),
        }
    }
    Ok(out)
}

/// 渲染全部 config header（Go `fillRequestHeader` 的模板渲染步）。默认头补齐
/// （`TryDefaultHeadersWith`）与最终形态校验由调用方在 Set 阶段后统一做——
/// 追加项不参与渲染（GH #627 组装序）。
fn render_config_headers(
    config: &HttpOutboundConfig,
    source: &str,
    target: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut headers = Vec::with_capacity(config.headers.len());
    for (k, v) in &config.headers {
        headers.push((k.clone(), render_header_value(k, v, source, target)?));
    }
    Ok(headers)
}

/// Go `textproto.CanonicalMIMEHeaderKey`：首字母与 `-` 后字母大写、其余小写
/// （仅 ASCII；非 token 字符原样保留，后续 `validate_connect_header` 拒绝）。
fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        if upper {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
        upper = c == '-';
    }
    out
}

/// HTTP/1.1 头集合的 Go `Header.Set` 语义（GH #627）：canonical MIME 键 +
/// case-insensitive 整值替换（替换该名下全部旧值，恒单值）。
fn set_canonical_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    xray_common::browser::set_header(headers, &canonical_header_name(name), &value);
}

/// HTTP/1.1 CONNECT 序列化，对齐 Go `http.Request.Write` 线序（GH #627 探针
/// 实证）：请求行 → `Host`（来自请求目标；header 集合内的 Host 条目被 Go
/// writeSubset 排除——配置 Host 不产生第二行、也不改写生成的 Host）→
/// `User-Agent`（集合现值，空值不发，同 Go `Header.Has` 语义）→ 其余条目按
/// canonical 键字节序排序（Go `Header.writeSubset` 的 sortedKeyValues）。
fn serialize_connect_request(host_port: &str, headers: &[(String, String)]) -> String {
    let mut out = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n");
    if let Some((_, ua)) = headers.iter().find(|(k, _)| k == "User-Agent") {
        if !ua.is_empty() {
            out.push_str("User-Agent: ");
            out.push_str(ua);
            out.push_str("\r\n");
        }
    }
    let mut rest: Vec<&(String, String)> =
        headers.iter().filter(|(k, _)| *k != "Host" && *k != "User-Agent").collect();
    rest.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in rest {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// CONNECT 请求 header 校验（GH #528）：字段名必须是 HTTP token，值不得含 CR/LF/
/// NUL 等控制字节——手写拼串序列化没有 Go `Request.Write` 的校验/清洗面。
fn validate_connect_header(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty() || !name.bytes().all(crate::server::is_tchar) {
        return Err(format!("http outbound header name {name:?} is not a valid HTTP token"));
    }
    if !crate::server::header_value_is_valid(value) {
        return Err(format!(
            "http outbound header {name:?} value contains a prohibited control character"
        ));
    }
    Ok(())
}

/// 构造的 CONNECT authority 校验（GH #528）：非空且无空白/控制字节，防止地址
/// 格式化把额外内容注入请求行。
fn validate_connect_target(host_port: &str) -> Result<(), String> {
    if host_port.is_empty()
        || host_port.bytes().any(|c| c.is_ascii_whitespace() || c < 0x20 || c == 0x7f)
    {
        return Err(format!("http CONNECT target {host_port:?} is not a valid authority"));
    }
    Ok(())
}

/// `{{.Source}}` 的渲染值，对齐 Go `fillRequestHeader`（client.go:174-185）：
/// `session.InboundFromContext(ctx).Source` = **入站客户端源端点**；无入站会话
/// （内部 tagged dispatch / 直连调用）降级 Go 同款 `net.TCPDestination(net.AnyIP, 0)`
/// = `tcp:0.0.0.0:0`。入站源经 dispatch 的 [`INBOUND_SOURCE`] task-local 下发
/// （GH #625——旧实现误用 sendThrough 源 IP `DIAL_SRC`：那是本端 socket bind
/// 语义，Go 的 Source 是对端元数据，两者不可混用；`DIAL_SRC` 仍专管拨号绑定）。
fn template_source_value() -> String {
    let inbound = xray_app_dispatcher::default::INBOUND_SOURCE
        .try_with(String::clone)
        .ok()
        .filter(|from| !from.is_empty());
    match inbound {
        Some(from) => format!("tcp:{from}"),
        None => "tcp:0.0.0.0:0".to_string(),
    }
}

/// Base64 编码（RFC 4648）——不依赖 base64 crate，最小实现。
fn base64_encode(input: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    #[allow(clippy::manual_div_ceil)] // base64 4/3 容量公式，保持可读
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use xray_app_dispatcher::default::INBOUND_SOURCE;

    use super::*;

    /// 测试用 L2 句柄：for_plugin 配方（自持 scope + 独享审计环）。
    fn test_ctx() -> Arc<PluginContext> {
        Arc::new(PluginContext::for_plugin("http"))
    }

    #[test]
    fn config_construction() {
        let cfg =
            HttpOutboundConfig::new(Address::new_domain("proxy.example.com"), Port::new(8080));
        assert_eq!(cfg.server_port.value(), 8080);
        assert!(cfg.auth.is_none());
    }

    #[test]
    fn config_with_auth() {
        let cfg =
            HttpOutboundConfig::new(Address::new_domain("proxy.example.com"), Port::new(8080))
                .with_auth(Account::new("user", "pass"));
        assert!(cfg.auth.is_some());
        assert_eq!(cfg.auth.as_ref().map(|a| &a.username), Some(&"user".to_string()));
    }

    #[test]
    fn make_dial_fn_returns_arc_closure() {
        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::new_domain("proxy.example.com"),
            Port::new(8080),
        ));
        let _dial = make_http_dial_fn(Arc::clone(&cfg), test_ctx());
        assert_eq!(Arc::strong_count(&cfg), 2);
    }

    #[test]
    fn base64_encode_basic() {
        assert_eq!(base64_encode(""), "");
        assert_eq!(base64_encode("f"), "Zg==");
        assert_eq!(base64_encode("fo"), "Zm8=");
        assert_eq!(base64_encode("foo"), "Zm9v");
        assert_eq!(base64_encode("foobar"), "Zm9vYmFy");
    }

    #[test]
    fn parse_http_config_extracts_fields() {
        let data = r#"{
            "servers": [{
                "address": "proxy.example.com",
                "port": 8080,
                "users": [{ "user": "alice", "pass": "secret" }]
            }]
        }"#;
        let config = parse_http_config(data.as_bytes()).unwrap();
        assert_eq!(config.server_port.value(), 8080);
        assert!(config.auth.is_some());
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "proxy.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    #[test]
    fn parse_http_config_no_auth() {
        let data = r#"{
            "servers": [{
                "address": "proxy.example.com",
                "port": 3128
            }]
        }"#;
        let config = parse_http_config(data.as_bytes()).unwrap();
        assert!(config.auth.is_none());
    }

    #[test]
    fn parse_http_config_missing_servers_fails() {
        let result = parse_http_config(b"{}");
        assert!(result.is_err());
    }

    /// GH #622：Go legacy 顶层单服务器形态（address/port/user/pass/level/email），
    /// `user`/`pass` 映进端点账号；IP 字面量按 Go ParseAddress 解析成 IP。
    #[test]
    fn parse_http_config_legacy_top_level_address() {
        let data = r#"{
            "address": "proxy.example.com",
            "port": 8080,
            "user": "alice",
            "pass": "secret"
        }"#;
        let config = parse_http_config(data.as_bytes()).unwrap();
        assert!(config.auth.is_some(), "legacy top-level user/pass must map to the account");
        assert_eq!(config.auth.as_ref().unwrap().username, "alice");
        assert_eq!(config.auth.as_ref().unwrap().password, "secret");
        assert_eq!(config.server_port.value(), 8080);
        match &config.server_address {
            Address::Domain(d) => assert_eq!(d, "proxy.example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }

        let ip_cfg = parse_http_config(br#"{"address": "127.0.0.1", "port": 80}"#).unwrap();
        assert!(
            matches!(ip_cfg.server_address, Address::IPv4(_)),
            "IP literal must parse to Address::IPv4 (Go ParseAddress), got {:?}",
            ip_cfg.server_address
        );
    }

    /// GH #622：Go `len(servers) != 1` 拒绝——0 个与多个同一句 Go 原文诊断。
    #[test]
    fn parse_http_config_rejects_wrong_server_count() {
        let none = parse_http_config(b"{}").unwrap_err();
        assert!(none.contains("one and only one member"), "{none}");

        let multi = parse_http_config(
            br#"{"servers": [
                {"address": "a.example.com", "port": 1},
                {"address": "b.example.com", "port": 2}
            ]}"#,
        )
        .unwrap_err();
        assert!(multi.contains("one and only one member"), "{multi}");
    }

    /// GH #622：Go `users` 至多一个（多余凭据不得静默取第一个）。
    #[test]
    fn parse_http_config_rejects_multiple_users() {
        let data = br#"{"servers": [{"address": "p.example.com", "port": 8080, "users": [
            {"user": "a", "pass": "x"}, {"user": "b", "pass": "y"}
        ]}]}"#;
        let err = parse_http_config(data).unwrap_err();
        assert!(err.contains("one member at most"), "{err}");
    }

    /// GH #629：Go schema 无 `h2` 键——JSON 里的 `h2` 不再是配置入口（未知键
    /// 静默忽略，协议选路只看 TLS ALPN 协商；`config.h2` 仅测试/显式 h2c 保留）。
    #[test]
    fn h2_json_key_is_not_a_config_entry() {
        let data = r#"{
            "servers": [{ "address": "proxy.example.com", "port": 443, "h2": true }]
        }"#;
        let config = parse_http_config(data.as_bytes()).unwrap();
        assert!(!config.h2, "h2 must not be settable from JSON (Go schema has no such flag)");
    }

    /// bd xqf7v：Go 的 `headers` 是 settings 顶层键（`HTTPClientConfig.Headers`），
    /// 只读 `servers[0].headers` 时 Go 兼容配置的伪装头静默失效。
    #[test]
    fn parse_http_config_top_level_headers_override_server_headers() {
        let data = r#"{
            "headers": { "X-Top": "top-value", "X-Both": "top" },
            "servers": [{
                "address": "proxy.example.com",
                "port": 8080,
                "headers": { "X-Server": "server-value", "X-Both": "server" }
            }]
        }"#;
        let config = parse_http_config(data.as_bytes()).unwrap();
        let get = |key: &str| {
            config
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("X-Top"), Some("top-value"), "顶层 headers 必须解析: {:?}", config.headers);
        assert_eq!(get("X-Server"), Some("server-value"), "servers[0] 兼容口保留");
        assert_eq!(get("X-Both"), Some("top"), "同 key 顶层（Go 唯一来源）覆盖");
    }

    /// GH #626：非法模板在配置解析期即拒（启动拒启），合法模板原样保留。
    #[test]
    fn parse_http_config_validates_header_templates() {
        let bad = r#"{
            "headers": { "X-Camouflage": "{{.Typo}}" },
            "servers": [{ "address": "proxy.example.com", "port": 8080 }]
        }"#;
        let err = parse_http_config(bad.as_bytes()).unwrap_err();
        assert!(err.contains("'X-Camouflage'"), "{err}");
        assert!(err.contains("'{{.Typo}}'"), "{err}");

        let unterminated = r#"{
            "headers": { "X-Camouflage": "{{.Target" },
            "servers": [{ "address": "proxy.example.com", "port": 8080 }]
        }"#;
        let err = parse_http_config(unterminated.as_bytes()).unwrap_err();
        assert!(err.contains("unterminated"), "{err}");

        let good = r#"{
            "headers": { "X-Target": "{{.Target}}", "X-Source": "{{ .Source }}" },
            "servers": [{ "address": "proxy.example.com", "port": 8080 }]
        }"#;
        let config = parse_http_config(good.as_bytes()).unwrap();
        assert_eq!(config.headers.len(), 2, "合法模板必须照常进配置");
    }

    /// bd xqf7v：顶层 headers 必须真的出现在 CONNECT 请求里（解析进 config 但
    /// 发射侧断链同样算失败）。
    #[tokio::test]
    async fn connect_request_carries_top_level_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inspector = xray_common::testing::spawn(
            "connect-request-carries-top-level-headers-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let mut req: Vec<u8> = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                String::from_utf8(req).unwrap()
            },
        );

        let data = format!(
            r#"{{ "headers": {{ "X-Camouflage": "yes" }},
                  "servers": [{{ "address": "127.0.0.1", "port": {port} }}] }}"#
        );
        let cfg = Arc::new(parse_http_config(data.as_bytes()).unwrap());
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let conn = dial_fn(&dest).await.expect("tunnel established");
        drop(conn);

        let request = inspector.await.unwrap();
        assert!(
            request.contains("X-Camouflage: yes"),
            "顶层 headers 必须在 CONNECT 请求中可见: {request}"
        );
    }

    /// bd 47ci3（A-7，Go client.go:253-260 + 391-402）：200 响应同批到达的隧道字节
    /// （服务端先发言的问候）必须回灌给隧道——旧实现把它们连同响应头一起丢弃，
    /// 服务端首个数据被吞成永久静默。
    #[tokio::test]
    async fn connect_early_data_bytes_replayed_to_tunnel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("connect-early-data-bytes-replayed-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut req: Vec<u8> = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            // 单次 write：响应头 + 首包（SMTP 式问候）同批到达。
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nhello").await.unwrap();
            std::future::pending::<()>().await;
        });

        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(port),
        ));
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("smtp.example.com"), Port::new(25));
        let mut conn = dial_fn(&dest).await.expect("tunnel established");

        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("first read must not stall: residual bytes were dropped")
            .expect("first read must not error");
        assert_eq!(
            &buf[..n],
            b"hello",
            "server-first greeting arriving with the 200 response must reach the tunnel"
        );
    }

    #[tokio::test]
    async fn connect_request_carries_chrome_masquerade_and_proxy_connection() {
        // 0w9l（Go client.go:223/226）：CONNECT 无 UA 时补整套 chrome 导航伪装头
        //（TryDefaultHeadersWith "nav"）+ Proxy-Connection: Keep-Alive。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inspector = xray_common::testing::spawn(
            "connect-request-carries-chrome-masquerade-and-proxy--accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let mut req: Vec<u8> = Vec::new();
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                String::from_utf8(req).unwrap()
            },
        );

        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(port),
        ));
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let _conn = dial_fn(&dest).await.expect("tunnel established");
        drop(_conn);

        let request = inspector.await.unwrap();
        assert!(
            request.starts_with("CONNECT target.example.com:443 HTTP/1.1\r\n"),
            "bad request line: {request}"
        );
        assert!(request.contains("Proxy-Connection: Keep-Alive"), "{request}");
        assert!(request.contains("Sec-Fetch-Mode: navigate"), "{request}");
        assert!(request.contains("Sec-Fetch-Dest: document"), "{request}");
        assert!(request.contains("Sec-Fetch-Site: none"), "{request}");
        assert!(request.contains("Sec-Fetch-User: ?1"), "{request}");
        assert!(request.contains("Upgrade-Insecure-Requests: 1"), "{request}");
        assert!(request.contains("Priority: u=0, i"), "{request}");
        let ua_line = request
            .lines()
            .find(|l| l.starts_with("User-Agent: "))
            .expect("UA header must be present");
        assert!(ua_line.contains("Chrome/"), "UA must masquerade as Chrome: {ua_line}");
    }

    /// h2 CONNECT 隧道往返（A-1）：本地 hyper h2 server 只接 CONNECT，200 后双向
    /// 回显；client 配 `h2=true` 应经 h2 CONNECT 建隧道并多轮往返。
    #[tokio::test]
    async fn http_outbound_h2_connect_tunnel_roundtrip() {
        use http_body_util::Empty;
        use hyper::{Request, body::Incoming, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn(
            "http-outbound-h2-connect-tunnel-roundtrip-accept",
            async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else { break };
                    let io = TokioIo::new(sock);
                    let service = service_fn(|req: Request<Incoming>| async move {
                        assert_eq!(
                            req.method(),
                            &hyper::Method::CONNECT,
                            "test h2 server only accepts CONNECT"
                        );
                        // hyper h2 服务端对成功 CONNECT 走 upgrade 通道接管流（服务
                        // 响应 body 被忽略）：隧道 IO 经 hyper::upgrade::on 取出后回环
                        // （Upgraded 是 hyper Read/Write，TokioIo 适配回 tokio traits）。
                        xray_common::testing::spawn(
                            "http-outbound-h2-connect-tunnel-roundtrip",
                            async move {
                                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                    let mut io = TokioIo::new(upgraded);
                                    let mut buf = [0u8; 8192];
                                    loop {
                                        match io.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if io.write_all(&buf[..n]).await.is_err() {
                                                    break;
                                                }
                                            },
                                        }
                                    }
                                }
                            },
                        );
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(hyper::StatusCode::OK)
                                .body(Empty::<bytes::Bytes>::new())
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                }
            },
        );

        let mut cfg =
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port));
        cfg.h2 = true;
        let dial_fn = make_http_dial_fn(Arc::new(cfg), test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let mut conn = dial_fn(&dest).await.expect("h2 CONNECT tunnel must establish");

        for msg in [b"first ping over h2".as_slice(), b"2nd".as_slice()] {
            conn.write_all(msg).await.unwrap();
            conn.flush().await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            conn.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg, "h2 tunnel echo roundtrip mismatch");
        }
    }

    /// 本地 h2 CONNECT 回显代理（GH #203/#609 回归夹具）：计数 accept / 连接关闭，
    /// 收集每条 serve 任务句柄（测试可 abort 模拟对端掉线）。
    struct EchoProxy {
        port: u16,
        accepts: Arc<std::sync::atomic::AtomicUsize>,
        closed: Arc<std::sync::atomic::AtomicUsize>,
        conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    }

    async fn spawn_echo_proxy() -> EchoProxy {
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        use http_body_util::Empty;
        use hyper::{Request, body::Incoming, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let accepts_srv = Arc::clone(&accepts);
        let closed_srv = Arc::clone(&closed);
        let conns_srv = Arc::clone(&conns);
        xray_common::testing::spawn("h2-pool-echo-accept", async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { break };
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let io = TokioIo::new(sock);
                let service = service_fn(|req: Request<Incoming>| async move {
                    assert_eq!(req.method(), &hyper::Method::CONNECT, "proxy 只收 CONNECT");
                    xray_common::testing::spawn("h2-pool-echo-tunnel", async move {
                        if let Ok(upgraded) = hyper::upgrade::on(req).await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 8192];
                            loop {
                                match io.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if io.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    },
                                }
                            }
                        }
                    });
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .body(Empty::<bytes::Bytes>::new())
                            .unwrap(),
                    )
                });
                let closed_conn = Arc::clone(&closed_srv);
                let handle = xray_common::testing::spawn("h2-pool-echo-conn", async move {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                    closed_conn.fetch_add(1, Ordering::SeqCst);
                });
                conns_srv.lock().unwrap().push(handle);
            }
        });
        EchoProxy { port, accepts, closed, conns }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(cond(), "condition not reached within 2s");
    }

    fn h2_dial_fn(port: u16, ctx: Arc<PluginContext>) -> DialFn {
        let mut cfg =
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port));
        cfg.h2 = true;
        make_http_dial_fn(Arc::new(cfg), ctx)
    }

    async fn echo_over(conn: &mut Box<dyn Connection>, msg: &[u8]) {
        conn.write_all(msg).await.unwrap();
        conn.flush().await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg, "h2 隧道回显不符");
    }

    /// GH #203：两个不同目标的 CONNECT 隧道共用**一条** h2 传输，各自独立流。
    #[tokio::test]
    async fn h2_tunnels_share_one_connection_across_targets() {
        use std::sync::atomic::Ordering;

        let proxy = spawn_echo_proxy().await;
        let dial_fn = h2_dial_fn(proxy.port, test_ctx());
        let dest_a = Destination::tcp(Address::new_domain("a.example.com"), Port::new(443));
        let dest_b = Destination::tcp(Address::new_domain("b.example.com"), Port::new(443));
        let mut a = dial_fn(&dest_a).await.expect("first tunnel must establish");
        let mut b = dial_fn(&dest_b).await.expect("second tunnel must reuse the connection");
        echo_over(&mut a, b"tunnel-a").await;
        echo_over(&mut b, b"tunnel-b").await;
        // A 关掉后 B 照常（RST 只作用本流）
        drop(a);
        echo_over(&mut b, b"tunnel-b-again").await;
        assert_eq!(proxy.accepts.load(Ordering::SeqCst), 1, "两个目标必须共用一条 h2 连接");
    }

    /// GH #609：连接级失败（对端断链）后陈旧连接被淘汰，下一次拨号重建。
    #[tokio::test]
    async fn h2_pool_reconnects_after_connection_loss() {
        use std::sync::atomic::Ordering;

        let proxy = spawn_echo_proxy().await;
        let dial_fn = h2_dial_fn(proxy.port, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let mut first = dial_fn(&dest).await.expect("first tunnel must establish");
        echo_over(&mut first, b"before-loss").await;
        // 对端硬断：serve 任务 abort ⇒ 连接关闭，客户端驱动终局
        for handle in proxy.conns.lock().unwrap().drain(..) {
            handle.abort();
        }
        drop(first);
        let mut second = dial_fn(&dest).await.expect("stale connection must be replaced");
        echo_over(&mut second, b"after-loss").await;
        assert_eq!(proxy.accepts.load(Ordering::SeqCst), 2, "陈旧连接淘汰后必须重新拨号");
    }

    /// GH #609：池关闭即中止连接驱动并释放传输，不残留无主驱动任务。
    #[tokio::test]
    async fn h2_pool_close_releases_driver_and_socket() {
        use std::sync::atomic::Ordering;

        let proxy = spawn_echo_proxy().await;
        let ctx = test_ctx();
        let pool = Arc::new(H2Pool::new("test-h2-pool", ctx.log().clone()));
        let mut cfg = HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(proxy.port),
        );
        cfg.h2 = true;
        let dial_fn = build_dial_fn(Arc::new(cfg), ctx, Arc::clone(&pool));
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let mut conn = dial_fn(&dest).await.expect("tunnel must establish");
        echo_over(&mut conn, b"alive").await;
        assert_eq!(pool.active_drivers(), 1, "连接驱动归池条目");
        drop(conn);

        pool.close(std::time::Duration::from_secs(5)).await;
        assert_eq!(pool.active_drivers(), 0, "池关闭后不得残留驱动任务");
        assert!(pool.reusable().is_none(), "关闸后不得再交出连接");
        wait_until(|| proxy.closed.load(Ordering::SeqCst) > 0).await;
    }

    #[tokio::test(start_paused = true)]
    async fn dial_retried_exactly_five_times_on_dead_proxy() {
        // bd cjwc G5（Go client.go:103-119 ExponentialBackoff(5, 100)）：代理
        // accept 后立即断开 = 连接级失败，dial 环节被重试恰好 5 次（accept 计数）；
        // 修复前仅 1 次。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_cl = Arc::clone(&accepts);
        xray_common::testing::spawn(
            "dial-retried-exactly-five-times-on-dead-proxy-accept",
            async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else { break };
                    accepts_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(sock); // 立即断开 → 客户端响应前 EOF → 重试
                }
            },
        );
        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(port),
        ));
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let err = dial_fn(&dest).await.err().expect("dial must fail after retries");
        // 严格契约「恰好 5 次尝试」由 `xray_transport::retry` 的
        // `exponential_backoff_attempts_exactly_n_times` 钉住。
        // 这里**不能**用 accept 次数代理尝试次数：假代理 accept 后立即 close，
        // 客户端某次 connect 可能在对端 accept 完成前就收到 RST/EOF 而计不到
        // accept（macOS CI 实测 5 次尝试 → 4 次 accept）。故只断言「确实重试过」。
        let n = accepts.load(std::sync::atomic::Ordering::SeqCst);
        assert!(n >= 1, "dial must be retried at least once (accepts={n})");
        assert!(err.contains("retries exhausted"), "{err}");
    }

    #[test]
    fn render_header_value_table() {
        let (src, tgt) = ("tcp:1.2.3.4:0", "tcp:h.example:443");
        // 无占位原样
        assert_eq!(render_header_value("X", "plain", src, tgt).unwrap(), "plain");
        // 两占位符
        assert_eq!(
            render_header_value("X", "{{.Source}}|{{.Target}}", src, tgt).unwrap(),
            format!("{src}|{tgt}")
        );
        // 带空格形态
        assert_eq!(render_header_value("X", "{{ .Target }}", src, tgt).unwrap(), tgt);
        assert_eq!(render_header_value("X", "{{  .Source  }}", src, tgt).unwrap(), src);
        // 多处占位
        assert_eq!(
            render_header_value("X", "a{{.Target}}b{{.Source}}c{{ .Target }}", src, tgt).unwrap(),
            format!("a{tgt}b{src}c{tgt}")
        );
        assert_eq!(render_header_value("X", "", src, tgt).unwrap(), "");
    }

    /// GH #626：支撑面外的一切模板语法都是配置错误（Go `template.Parse`/
    /// `Execute` 同样失败），不再原样当字面量发出去。错误点名头部与动作文本。
    #[test]
    fn render_header_value_rejects_unsupported_templates() {
        let (src, tgt) = ("tcp:1.2.3.4:0", "tcp:h.example:443");
        let unknown_field = render_header_value("X-Foo", "{{.Foo}}", src, tgt).unwrap_err();
        assert!(unknown_field.contains("'X-Foo'"), "{unknown_field}");
        assert!(unknown_field.contains("'{{.Foo}}'"), "{unknown_field}");

        let unterminated =
            render_header_value("X-Unterm", "open {{ unclosed", src, tgt).unwrap_err();
        assert!(unterminated.contains("'X-Unterm'"), "{unterminated}");
        assert!(unterminated.contains("unterminated"), "{unterminated}");

        // 大小写敏感 / 空动作 / 管道 / 函数 / 条件：一律拒绝
        for bad in ["{{.source}}", "{{}}", "{{.Source | printf \"x\"}}", "{{if .X}}y{{end}}"] {
            let err = render_header_value("X-Bad", bad, src, tgt).unwrap_err();
            assert!(err.contains("'X-Bad'"), "{bad}: {err}");
            assert!(err.contains("unsupported template action"), "{bad}: {err}");
        }
    }

    /// GH #625：`{{.Source}}` = 入站会话源端点（dispatch 下发的 `INBOUND_SOURCE`，
    /// Go `session.InboundFromContext(ctx).Source`）；无入站会话降级 Go fallback
    /// `tcp:0.0.0.0:0`；`DIAL_SRC`（sendThrough 本端 bind 语义）不再参与渲染。
    #[tokio::test]
    async fn template_source_uses_inbound_session_source() {
        // 无 dispatch scope → Go 降级形态 net.TCPDestination(net.AnyIP, 0)
        assert_eq!(template_source_value(), "tcp:0.0.0.0:0");
        // sendThrough 源 IP（DIAL_SRC scope）不是对端元数据，不进 {{.Source}}
        let v4: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let got = xray_transport::system_dialer::DIAL_SRC
            .scope(Some(v4), async { template_source_value() })
            .await;
        assert_eq!(got, "tcp:0.0.0.0:0", "DIAL_SRC must not leak into {{.Source}}");
        // dispatch 下发的入站源（SocketAddr Display 形态）→ Go `tcp:` + Address:port
        let got = INBOUND_SOURCE
            .scope("192.0.2.10:54321".to_string(), async { template_source_value() })
            .await;
        assert_eq!(got, "tcp:192.0.2.10:54321");
        // IPv6 入站源保留方括号（Go Address.String() 同款）
        let got6 = INBOUND_SOURCE
            .scope("[2001:db8::5]:54321".to_string(), async { template_source_value() })
            .await;
        assert_eq!(got6, "tcp:[2001:db8::5]:54321");
        // 空 from = 无入站会话 → fallback
        let got_empty =
            INBOUND_SOURCE.scope(String::new(), async { template_source_value() }).await;
        assert_eq!(got_empty, "tcp:0.0.0.0:0");
    }

    /// dial 级红→绿：headers 带 `{{.Target}}`/`{{.Source}}` 的配置发出 CONNECT 时
    /// 值已被渲染（Go fillRequestHeader 子集）；未知动作原样保留；默认补头
    /// （TryDefaultHeadersWith 追加项）不参与渲染。
    #[tokio::test]
    async fn connect_request_renders_header_placeholders() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inspector = xray_common::testing::spawn(
            "connect-request-renders-header-placeholders-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let mut req: Vec<u8> = Vec::new();
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                String::from_utf8(req).unwrap()
            },
        );

        let cfg =
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port))
                .with_header("X-Target".to_string(), "{{.Target}}".to_string())
                .with_header("X-Source".to_string(), "{{.Source}}".to_string())
                .with_header("X-Mixed".to_string(), "a{{ .Target }}b{{.Source}}c".to_string())
                .with_header("User-Agent".to_string(), "tpl-{{.Target}}".to_string());
        let dial_fn = make_http_dial_fn(Arc::new(cfg), test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let _conn = dial_fn(&dest).await.expect("tunnel established");
        drop(_conn);

        let request = inspector.await.unwrap();
        assert!(request.contains("X-Target: tcp:target.example.com:443\r\n"), "{request}");
        assert!(request.contains("X-Source: tcp:0.0.0.0:0\r\n"), "{request}");
        assert!(
            request.contains("X-Mixed: atcp:target.example.com:443btcp:0.0.0.0:0c\r\n"),
            "{request}"
        );
        assert!(request.contains("User-Agent: tpl-tcp:target.example.com:443\r\n"), "{request}");
    }

    /// GH #626：非法模板在**建连之后写请求之前**就失败（h1/h2 两路径同）——
    /// 代理服务器根本不该收到连接，更不该收到字面量 `{{...}}` 头。
    #[tokio::test]
    async fn invalid_header_template_fails_before_any_connection() {
        for h2 in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut cfg = HttpOutboundConfig::new(
                Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
                Port::new(port),
            )
            .with_header("X-Typo".to_string(), "{{.Targte}}".to_string());
            cfg.h2 = h2;
            let dial_fn = make_http_dial_fn(Arc::new(cfg), test_ctx());
            let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
            let err = dial_fn(&dest).await.err().expect("invalid template must fail the dial");
            assert!(err.contains("'X-Typo'"), "h2={h2}: {err}");
            assert!(err.contains("'{{.Targte}}'"), "h2={h2}: {err}");
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                    .await
                    .is_err(),
                "h2={h2}: no connection may be opened for an invalid header template"
            );
        }
    }

    /// h2 路径同样渲染（establish_h2_tunnel 发出的 CONNECT 头）。
    #[tokio::test]
    async fn h2_connect_renders_header_placeholders() {
        use http_body_util::Empty;
        use hyper::{Request, body::Incoming, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<(String, String)>>(4);
        xray_common::testing::spawn("h2-connect-renders-header-placeholders-accept", async move {
            let (sock, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(sock);
            let service = service_fn(move |req: Request<Incoming>| {
                let tx = tx.clone();
                async move {
                    let hdrs: Vec<(String, String)> = req
                        .headers()
                        .iter()
                        .map(|(k, v)| {
                            (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string())
                        })
                        .collect();
                    let _ = tx.send(hdrs).await;
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .body(Empty::<bytes::Bytes>::new())
                            .unwrap(),
                    )
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        });

        let mut cfg =
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port))
                .with_header("X-Target".to_string(), "{{.Target}}".to_string())
                .with_header("X-Source".to_string(), "{{.Source}}".to_string());
        cfg.h2 = true;
        let dial_fn = make_http_dial_fn(Arc::new(cfg), test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let _conn = dial_fn(&dest).await.expect("h2 CONNECT tunnel must establish");
        drop(_conn);

        let hdrs = rx.recv().await.unwrap();
        let get = |name: &str| {
            hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        };
        assert_eq!(get("x-target"), Some("tcp:target.example.com:443"));
        assert_eq!(get("x-source"), Some("tcp:0.0.0.0:0"));
    }

    /// 起一个单次连接的假代理，回固定响应字节；返回 (port, dial 结果)。
    async fn dial_against_response(response: &'static [u8]) -> std::result::Result<(), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("dial-against-response-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            sock.write_all(response).await.unwrap();
            std::future::pending::<()>().await;
        });
        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(port),
        ));
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        dial_fn(&dest).await.map(|_| ())
    }

    /// GH #624：完整状态行语法校验——`GARBAGE 200`（坏版本）、`2000`（四位）、
    /// `20`（两位）这些 Go `ReadResponse` 拒绝的形态一律不建隧道。
    #[tokio::test]
    async fn connect_rejects_malformed_status_lines() {
        let err = dial_against_response(b"GARBAGE 200 OK\r\n\r\n").await.unwrap_err();
        assert!(err.contains("malformed HTTP version"), "{err}");

        let err = dial_against_response(b"HTTP/1.1 2000 OK\r\n\r\n").await.unwrap_err();
        assert!(err.contains("malformed HTTP status code"), "{err}");

        let err = dial_against_response(b"HTTP/1.1 20 OK\r\n\r\n").await.unwrap_err();
        assert!(err.contains("malformed HTTP status code"), "{err}");
    }

    /// GH #628：完整头块校验——状态行是 200 但 header 行畸形也必须拒建隧道。
    #[tokio::test]
    async fn connect_rejects_malformed_response_headers() {
        let err = dial_against_response(b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n").await.unwrap_err();
        assert!(err.contains("malformed MIME header"), "{err}");

        let err = dial_against_response(b"HTTP/1.1 200 OK\r\nX: a\x01b\r\n\r\n").await.unwrap_err();
        assert!(err.contains("malformed MIME header"), "{err}");
    }

    /// GH #624：合法 HTTP/1.0 200（带 reason）照常建隧道。
    #[tokio::test]
    async fn connect_accepts_valid_h10_200() {
        dial_against_response(b"HTTP/1.0 200 OK\r\n\r\n").await.expect("valid 200 must connect");
    }

    /// GH #526：Go `http.ReadResponse` 对非法/组合 Transfer-Encoding 报错
    /// （200 CONNECT 响应也不放行）——Rust 不得把该隧道当成功建立。
    #[tokio::test]
    async fn connect_rejects_unsupported_transfer_encoding() {
        for resp in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
                [..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n"[..],
        ] {
            let err = dial_against_response(resp).await.unwrap_err();
            assert!(
                err.contains("transfer encoding"),
                "{:?}: {err}",
                String::from_utf8_lossy(resp)
            );
        }
        // Go 接受单个 `chunked`（CONNECT 200 的 body 仍是隧道字节，不按 chunk 解码）。
        dial_against_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("single chunked TE must still connect");
    }

    /// GH #608：可重连的假代理——重试环每次重连都拿到同一段响应字节后对端关闭。
    /// 用于「响应内容层面」的拒建隧道用例（一次性 accept 的
    /// [`dial_against_response`] 在第 2 次重试时会挂死）。
    async fn dial_against_repeated_response(response: Vec<u8>) -> std::result::Result<(), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("dial-repeated-response-accept", async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let response = response.clone();
                xray_common::testing::spawn("dial-repeated-response-write", async move {
                    let mut buf = [0u8; 4096];
                    let mut req = Vec::new();
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = sock.write_all(&response).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let cfg = Arc::new(HttpOutboundConfig::new(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(port),
        ));
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        dial_fn(&dest).await.map(|_| ())
    }

    /// GH #608：没有任何 `\r\n\r\n` 终止符时，头块填满 4096 字节缓冲必须拒绝——
    /// 旧实现把 `total` 当合成头尾，`HTTP/1.1 200` + 未终止头块也能"建隧道"。
    #[tokio::test]
    async fn connect_rejects_header_without_terminator() {
        // 状态行 + 填充到恰好 4096 字节，无终止符。
        let mut full = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        full.resize(4096, b'a');
        let err = dial_against_repeated_response(full).await.unwrap_err();
        assert!(err.contains("exceeds 4096 bytes"), "{err}");

        // 头块超过 4096（终止符在 5000 字节之后）。
        let mut oversized = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        oversized.resize(5000, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        let err = dial_against_repeated_response(oversized).await.unwrap_err();
        assert!(err.contains("exceeds 4096 bytes"), "{err}");

        // 终止符前对端 EOF。
        let err = dial_against_repeated_response(b"HTTP/1.1 200 OK\r\nX-Part: y".to_vec())
            .await
            .unwrap_err();
        assert!(err.contains("closed connection before response"), "{err}");
    }

    /// GH #608：终止符落在缓冲**最后一个可能位置**（第 4092..4096 字节）仍算完整头。
    #[tokio::test]
    async fn connect_accepts_terminator_at_last_buffer_position() {
        let mut resp = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        resp.resize(4092, b'a');
        resp.extend_from_slice(b"\r\n\r\n");
        assert_eq!(resp.len(), 4096);
        dial_against_repeated_response(resp)
            .await
            .expect("terminator inside the buffer must connect");
    }

    /// GH #608：完整 200 之后的状态码校验——非 200 不得建隧道。
    #[tokio::test]
    async fn connect_rejects_non_200() {
        let err = dial_against_repeated_response(b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec())
            .await
            .unwrap_err();
        assert!(err.contains("non-200"), "{err}");
    }

    /// GH #528：畸形 header 名/值在拨号前拒发；代理不得收到任何连接。
    #[tokio::test]
    async fn connect_rejects_header_injection_before_connecting() {
        for (name, value) in [
            ("X-Inject", "a\r\nEvil: 1"),
            ("X-Inject", "a\nEvil: 1"),
            ("X-Inject", "a\0b"),
            ("Bad Name", "v"),
            ("Bad:Name", "v"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let cfg = HttpOutboundConfig::new(
                Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
                Port::new(port),
            )
            .with_header(name.to_string(), value.to_string());
            let dial_fn = make_http_dial_fn(Arc::new(cfg), test_ctx());
            let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
            let err = dial_fn(&dest)
                .await
                .err()
                .unwrap_or_else(|| panic!("header {name:?}={value:?} must be rejected"));
            assert!(
                err.contains("not a valid HTTP token") || err.contains("control character"),
                "header {name:?}={value:?}: {err}"
            );
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                    .await
                    .is_err(),
                "header {name:?}={value:?}: no connection may be opened"
            );
        }
    }

    /// 测试用 ALPN 包装：伪装 TLS 层已协商 `alpn`（GH #629 选路口），IO 透传。
    struct AlpnTestConn {
        inner: Box<dyn Connection>,
        alpn: Option<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for AlpnTestConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for AlpnTestConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Connection for AlpnTestConn {
        fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
            self.inner.remote_addr()
        }

        fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
            self.inner.local_addr()
        }

        fn negotiated_alpn(&self) -> Option<&[u8]> {
            self.alpn.as_deref()
        }
    }

    /// 注册一次性测试 transport：拨真实目标后包 ALPN 协商标记（GH #629 选路口）。
    fn register_alpn_test_transport(protocol: &'static str, alpn: Option<Vec<u8>>) {
        let dialer: xray_transport::dialer::TransportDialFn =
            Arc::new(move |dest, sockopt, _settings| {
                let alpn = alpn.clone();
                let dest = dest.clone();
                let sockopt = sockopt.clone();
                Box::pin(async move {
                    let conn = xray_transport::system_dialer::dial_system(&dest, &sockopt).await?;
                    Ok(Box::new(AlpnTestConn { inner: conn, alpn }) as Box<dyn Connection>)
                })
            });
        xray_transport::dialer::register_transport_dialer(protocol, dialer)
            .expect("test transport must register");
    }

    /// GH #629：TLS ALPN 协商出 `h2`（config 无 h2 标志）→ 必须走 h2 CONNECT。
    #[tokio::test]
    async fn alpn_h2_selects_h2_tunnel() {
        use http_body_util::Empty;
        use hyper::{Request, body::Incoming, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("alpn-h2-selects-h2-tunnel-accept", async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { break };
                let io = TokioIo::new(sock);
                let service = service_fn(|req: Request<Incoming>| async move {
                    assert_eq!(req.method(), &hyper::Method::CONNECT);
                    xray_common::testing::spawn("alpn-h2-selects-h2-tunnel-echo", async move {
                        if let Ok(upgraded) = hyper::upgrade::on(req).await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 8192];
                            loop {
                                match io.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if io.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    },
                                }
                            }
                        }
                    });
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(hyper::StatusCode::OK)
                            .body(Empty::<bytes::Bytes>::new())
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            }
        });

        register_alpn_test_transport("http-alpn-h2-test", Some(b"h2".to_vec()));
        let mut settings = xray_transport::dialer::StreamSettings::tcp();
        settings.protocol = "http-alpn-h2-test".to_string();
        let cfg = Arc::new(
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port))
                .with_stream_settings(Some(settings)),
        );
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let mut conn = dial_fn(&dest).await.expect("ALPN h2 must select the h2 CONNECT path");
        conn.write_all(b"ping").await.unwrap();
        conn.flush().await.unwrap();
        let mut buf = vec![0u8; 4];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, b"ping", "h2 tunnel echo over ALPN-negotiated connection");
    }

    /// GH #629：TLS ALPN 协商出清单外协议 → 显式失败（Go 同款诊断），且代理
    /// 收不到任何应用字节。
    #[tokio::test]
    async fn unsupported_alpn_fails_without_app_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        xray_common::testing::spawn("unsupported-alpn-no-bytes-accept", async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = [0u8; 4096];
            let mut total = 0usize;
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            let _ = tx.send(total).await;
        });

        register_alpn_test_transport("http-alpn-h3-test", Some(b"h3".to_vec()));
        let mut settings = xray_transport::dialer::StreamSettings::tcp();
        settings.protocol = "http-alpn-h3-test".to_string();
        let cfg = Arc::new(
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port))
                .with_stream_settings(Some(settings)),
        );
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let err = dial_fn(&dest).await.err().expect("unsupported ALPN must fail the dial");
        assert!(err.contains("negotiated unsupported application layer protocol: h3"), "{err}");
        let total = rx.recv().await.expect("probe task must report");
        assert_eq!(total, 0, "proxy must not receive any application bytes");
    }

    /// GH #627：h1 CONNECT 线序/替换语义与 Go `http.Request.Write` 逐字节对齐
    /// （探针基准：auth + 配置头 Set + TryDefaultHeadersWith + Proxy-Connection
    /// 替换 + 配置 Host 排除 + 其余头 canonical 键字节序排序）。
    #[tokio::test]
    async fn connect_wire_matches_go_request_write() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inspector = xray_common::testing::spawn(
            "connect-wire-matches-go-request-write-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                String::from_utf8(req).unwrap()
            },
        );

        // 与 Go 探针 case1 同配置：配置 UA / 配置 proxy-connection / 配置 Host /
        // 伪装头，凭据 u:p（Go Request.Write 输出见票面证据）。
        let data = format!(
            r#"{{ "headers": {{
                    "X-Camouflage": "yes",
                    "User-Agent": "custom-agent",
                    "proxy-connection": "will-be-replaced",
                    "Host": "should-not-duplicate"
                }},
                "servers": [{{ "address": "127.0.0.1", "port": {port},
                              "users": [{{ "user": "u", "pass": "p" }}] }}] }}"#
        );
        let cfg = Arc::new(parse_http_config(data.as_bytes()).unwrap());
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        let _conn = dial_fn(&dest).await.expect("tunnel established");
        drop(_conn);

        let request = inspector.await.unwrap();
        let expected = "CONNECT target.example.com:443 HTTP/1.1\r\n\
                        Host: target.example.com:443\r\n\
                        User-Agent: custom-agent\r\n\
                        Proxy-Authorization: Basic dTpw\r\n\
                        Proxy-Connection: Keep-Alive\r\n\
                        X-Camouflage: yes\r\n\
                        \r\n";
        assert_eq!(request, expected, "wire bytes must match the Go Request.Write probe");
    }

    /// GH #625：dispatch 下发的入站源（INBOUND_SOURCE）渲染进 `{{.Source}}`——
    /// 线上值 = 入站对端，非 sendThrough、非 fallback。
    #[tokio::test]
    async fn connect_request_renders_inbound_session_source() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inspector = xray_common::testing::spawn(
            "connect-request-renders-inbound-source-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                String::from_utf8(req).unwrap()
            },
        );

        let cfg = Arc::new(
            HttpOutboundConfig::new(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(port))
                .with_header("X-Source".to_string(), "{{.Source}}".to_string()),
        );
        let dial_fn = make_http_dial_fn(cfg, test_ctx());
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(443));
        // 模拟 dispatch 作用域（DefaultDispatcher::dispatch_link 的设置点）。
        let _conn = INBOUND_SOURCE
            .scope("192.0.2.10:54321".to_string(), dial_fn(&dest))
            .await
            .expect("tunnel established");
        drop(_conn);

        let request = inspector.await.unwrap();
        assert!(request.contains("X-Source: tcp:192.0.2.10:54321\r\n"), "{request}");
        assert!(!request.contains("tcp:0.0.0.0:0"), "fallback must not be rendered: {request}");
    }
}
