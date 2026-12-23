//! HTTP proxy 服务端——HTTP CONNECT 隧道 + plain HTTP 转发（keep-alive 循环）
//! + Proxy-Authorization 认证。
//!
//! 对应 Go `proxy/http/server.go` 的 `Process` + `handleConnect` +
//! `handlePlainHTTP` + `parseBasicAuth`。
//!
//! ## 连接模型（对齐 Go）
//!
//! - **CONNECT 终结性**：tunnel 结束（或 dial 失败）即关连接，不回循环 （Go `handleConnect` 直接
//!   return）。
//! - **plain HTTP**：每请求拨一条新上游连接（对齐 Go `Dispatch` 每请求新 link），响应后按「客户端
//!   `Proxy-Connection: keep-alive` **且** 上游响应 Content-Length >=
//!   0」双条件决定回循环读下一请求（Go `goto Start`）， 否则关连接。
//! - 每轮读头 deadline 60s（Go `SetReadDeadline(Timeouts.Handshake)`）。

use std::{
    collections::HashMap,
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU8, AtomicU16, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader,
    },
    net::{TcpListener, TcpStream},
    sync::{Mutex, watch},
};
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::{LogFacade, scope::ComponentScope};

use crate::{
    config::ServerConfig,
    error::{HttpProxyError, Result},
};

/// HTTP 请求行版本（plain HTTP/1.x 仅此两档；解析见 [`parse_http_version`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// `HTTP/1.0`——连接缺省非持久（RFC 7230 §A.1）。
    H10,
    /// `HTTP/1.1` 及其它未知版本——缺省持久（未知版本按 1.1 处理是既有
    /// 行为：此前版本段整段被丢弃不校验，不引入新的拒绝行为）。
    H11,
}

/// 请求行第三段 → 版本。仅精确匹配 `HTTP/1.0` 判 1.0（Go `http.ReadRequest`
/// 只接受 HTTP/1.x，此处保持纯增量：非 1.0 一律按 1.1 语义，不新增拒绝）。
#[must_use]
pub fn parse_http_version(token: &str) -> HttpVersion {
    if token.eq_ignore_ascii_case("HTTP/1.0") { HttpVersion::H10 } else { HttpVersion::H11 }
}

/// HTTP 握手结果——包含解析出的目标、方法、请求行 target 和 headers。
///
/// CONNECT 隧道只需 `dest` + `method`；plain HTTP 代理需要 `target` + `headers`
/// 重建转发请求（对应 Go `handlePlainHTTP`）。
#[derive(Debug, Clone)]
pub struct HandshakeResult {
    /// 解析出的目标地址（CONNECT 从 authority，plain HTTP 从 Host header）。
    pub dest: Destination,
    /// HTTP 方法（保留原 token 大小写；Go `ReadRequest` 语义）。
    pub method: String,
    /// 请求行 target 字段（CONNECT = `host:port`，plain HTTP = 绝对 URL 或路径）。
    pub target: String,
    /// 请求行版本段（HTTP/1.0 侧剥除 Transfer-Encoding 等按版本分叉，
    /// Go net/http transfer.go `parseTransferEncoding`）。
    pub http_version: HttpVersion,
    /// 解析出的 headers（key 全小写）。同名多值保留（对齐 Go `http.Header`
    /// `map[string][]string`——双 Cookie 等逐行转发，不折叠丢失）。
    pub headers: HashMap<String, Vec<String>>,
    /// 认证通过的用户名（Go `inbound.User.Email = user`，server.go:127）。
    /// 未配置 accounts（匿名）时为 `None`；认证失败不会返回握手结果。
    pub user: Option<String>,
}

/// Hop-by-hop headers（RFC 7230 §6.1）+ 代理专有 header——转发时移除。
///
/// 注意不含 `transfer-encoding`：本实现不解析请求体，body 的 chunked 帧原样
/// 透传，剥掉该头目标会按无 body 请求解析 → chunked POST 丢体（bd 04n8）。
/// Go 的 wire 等价路径：ReadRequest 解码 body 后 `request.Write` 重新 chunked
/// 编码——保留头 + 原样帧透传与之线路上等价。
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "upgrade",
];

/// 每连接请求头读取超时。对应 Go `Process` 的
/// `conn.SetReadDeadline(time.Now().Add(s.policy().Timeouts.Handshake))`，
/// 默认值 60s（Go `features/policy/policy.go:130`）。Go 无独立空闲超时——
/// 同一 deadline 覆盖「空闲等待请求头」。
const REQUEST_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// 关闭相关的 500ms 上限：连接优雅关闭的读向排空（[`graceful_close`]），以及
/// inbound `close` 的 scope 排空（abort 在途任务后的等净上限，票 GH #611）。
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// 头解析失败 / 非透明 origin-form 的 400 响应（字节与既有 origin-form 分支一致）。
///
/// 头序对齐 Go `Response.Write`（`net/http/header.go:186-224` 按 canonical 名排序 +
/// `response.go` 尾段补 CL:0）：`Connection` 先于 `Proxy-Connection`，`Content-Length: 0`
/// 落在最后（Go 实测锚点：同一构造路径的 503 头块）。
const RESPONSE_BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\
    Connection: close\r\n\
    Proxy-Connection: close\r\n\
    Content-Length: 0\r\n\r\n";

/// plain HTTP 读上游响应失败 / 响应头非法的 503 响应（对齐 Go handlePlainHTTP
/// 503 分支：Close=true + 双 close 头 + Content-Length 0）。
const RESPONSE_SERVICE_UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
    Connection: close\r\n\
    Proxy-Connection: close\r\n\
    Content-Length: 0\r\n\r\n";

/// 绝对 URI 的 scheme 前缀（大小写不敏感，Go `net/url` 语义）→ scheme 之后的
/// 剩余部分；非绝对 URI 返回 `None`。
fn absolute_form_rest(target: &str) -> Option<&str> {
    let scheme_len = if target.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        7
    } else if target.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        8
    } else {
        return None;
    };
    Some(&target[scheme_len..])
}

/// authority 在该段里的结束偏移（Go `net/url`：`/`、`?`、`#` 都终结 authority）。
fn authority_end(rest: &str) -> usize {
    rest.find(['/', '?', '#']).unwrap_or(rest.len())
}

/// origin-form path（保留 query，**不**切 fragment）。空 path → `/`（Go
/// `URL.RequestURI`：`EscapedPath` 为空时补 `/`，`ForceQuery`/RawQuery 保留）。
///
/// Go `ReadRequest`（`url.ParseRequestURI` viaRequest 模式）只在第一个 `?` 切
/// query，`#` 留在 path 里由 `EscapedPath` 转义成 `%23`（与 Go 1.25 实测一致：
/// `/path#section` → `/path%23section`）；`?` 之后的 `#` 属 RawQuery，原样写出。
fn path_from_origin(origin: &str) -> String {
    let (path, query) = match origin.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (origin, None),
    };
    let mut out = if path.is_empty() { "/".to_string() } else { escape_path(path) };
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    out
}

/// 从请求行 target 提取 path（含 query），对齐 Go `http.Request.Write` 的
/// `URL.RequestURI()`：绝对 URI 的大小写混合 scheme 一样剥除 authority，空 path
/// 补 `/`，query 保留（含空 query 的 `?`），path 内 `#` 按 EscapedPath 转义。
///
/// `http://example.com/path?q=1` → `/path?q=1`
/// `HTTP://example.com?x=1` → `/?x=1`
/// `http://example.com/path#section` → `/path%23section`
/// `/path` → `/path`（透明代理）
/// `example.com:8080/path` → `/path`（无 scheme）
/// `example.com` → `/`（无 path，既有行为）
/// `*` → `*`（OPTIONS 星号形态；Go `URL.RequestURI` 对 `Path == "*"` 原样写）
pub fn extract_request_path(target: &str) -> String {
    if target == "*" {
        return "*".to_string();
    }
    match absolute_form_rest(target) {
        Some(rest) => path_from_origin(&rest[authority_end(rest)..]),
        None => match target.find('/') {
            Some(slash) => path_from_origin(&target[slash..]),
            None => "/".to_string(),
        },
    }
}

// 字节 ↔ String 的无损承载共用件（头行由 `from_utf8_lossy` 会把 `e9ff` 变成
// `efbfbdefbfbd`，bd t3lzr；DNS QNAME 同款需求）。实现在 `xray-common::text`，
// 此处 re-export 保持既有 `xray_proxy_http::latin1_*` 调用点不变（禁复制第二份）。
pub use xray_common::text::{latin1_decode, latin1_encode};

/// 只剥 SP / HTAB（Go `textproto.trimString` 语义）。
///
/// `str::trim` 连带剥掉 U+0085 / U+00A0 等 Unicode 空白——Latin-1 解码后它们正是
/// 原始字节 0x85 / 0xA0，剥掉即丢字节。
pub fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Go `url.encodePath` 模式下**不转义**的字节：unreserved + reserved 里
/// RFC 允许原样留在 path 的那些（`shouldEscape(c, encodePath)` 的补集）。
/// `?` 会转义，但 query 已完成切分，path 段不会出现 `?`。
fn encode_path_keeps(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'$'
                | b'&'
                | b'+'
                | b','
                | b'/'
                | b':'
                | b';'
                | b'='
                | b'@'
        )
}

/// Go `url.validEncoded(s, encodePath)`：`%XX` 结构性合法，其余字节要么在
/// `encodePath` 保留集内，要么命中 Go 显式放行的 sub-delims / `[` `]`
/// （RFC 3986 pchar 宽松集，`!` `'` `(` `)` `*` 等原样保留）。
fn is_valid_encoded_path(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        let kept =
            encode_path_keeps(b) || matches!(b, b'!' | b'\'' | b'(' | b')' | b'*' | b'[' | b']');
        if !kept {
            return false;
        }
        i += 1;
    }
    true
}

fn hex_value(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

/// Go `url.unescape(s, encodePath)`。非法 `%` 保留字面量：Go 在更早的
/// `ReadRequest` 已因非法转义拒绝整条请求，本仓读头未做该校验，这里退化为把
/// `%` 原样转义成 `%25`（不放大、不丢字节）。
fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push(hex_value(bytes[i + 1]) * 16 + hex_value(bytes[i + 2]));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Go `url.escape(path, encodePath)`：保留集之外逐字节 `%XX`（大写十六进制）。
fn percent_encode_path(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if encode_path_keeps(b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Go `url.URL.EscapedPath`：请求行原始 path 已是合法 `encodePath` 编码
/// （Go `validEncoded`）→ 原样保留（Go 保留 `RawPath`，含 `%41` 的小写/大写原形）；
/// 否则丢弃原编码，`unescape → escape` 归一化——`%41` 变 `A`、`%2F` 变 `/`，并把
/// `\` `^` 反引号 `{` `|` `}` `"` `<` `>` `#` 这类 Go path 模式要转义的字节转成 `%XX`。
///
/// query（`?` 之后）走 Go `RawQuery` 原样写出，不经过本函数。
fn escape_path(raw_path: &str) -> String {
    let bytes = latin1_encode(raw_path);
    if is_valid_encoded_path(&bytes) {
        return raw_path.to_string();
    }
    percent_encode_path(&percent_decode(&bytes))
}

/// 构建转发给目标服务器的 HTTP 请求（request line + headers）。
///
/// 布局对齐 Go `handlePlainHTTP` 的 `request.Write`（`net/http/request.go:674-735`）：
/// 1. 请求行；
/// 2. `Host: <host>`（`request.go:679` 单独先写）；
/// 3. `User-Agent: <v>`（仅当头存在且非空；Go 对空 UA 不写）；
/// 4. `transferWriter.writeHeader`：chunked 时 `Transfer-Encoding: chunked`， 否则 `Content-Length:
///    N`（`transfer.go:278-320` + `shouldSendContentLength`）；
/// 5. 其余头（含强制 `Connection: close`）按 canonical 名排序（`header.go:167-224`
///    `WriteSubset`），跳过头名在 `Connection` 值中点名的那些头 （`RemoveHopByHopHeaders`，Go
///    `common/protocol/http/headers.go:59-66`）。
///
/// 头名写 canonical 形态、头序确定——上游可见字节与 Go 逐字节一致（D-H7/D-H8）；
/// 排序也消除了原 `HashMap` 迭代序导致的每次运行头序不同（非确定性）。
pub fn build_forwarded_request(
    method: &str,
    path: &str,
    headers: &HashMap<String, Vec<String>>,
    chunked: bool,
) -> Vec<u8> {
    // 删除集 = hop-by-hop 固定名单 + `Connection` 头点名的其它头。
    let mut named: Vec<String> = Vec::new();
    if let Some(values) = headers.get("connection") {
        for value in values {
            for token in value.split(',') {
                named.push(trim_ows(token).to_ascii_lowercase());
            }
        }
    }
    let is_hop = |key: &str| HOP_BY_HOP_HEADERS.contains(&key) || named.iter().any(|n| n == key);
    let first = |key: &str| headers.get(key).and_then(|values| values.first());

    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(method.as_bytes());
    buf.push(b' ');
    // 头值/路径按 Latin-1 还原原始字节（读入侧 [`latin1_decode`] 的逆）：非 UTF-8
    // 头值原样到达上游（bd t3lzr）。方法名与头名已被 tchar 校验为 ASCII。
    buf.extend_from_slice(&latin1_encode(path));
    buf.extend_from_slice(b" HTTP/1.1\r\n");

    // Go 恒写 Host 行（空 host 亦是合法 Host 值）。
    buf.extend_from_slice(b"Host: ");
    buf.extend_from_slice(&latin1_encode(first("host").map_or("", String::as_str)));
    buf.extend_from_slice(b"\r\n");
    if let Some(ua) = first("user-agent").filter(|value| !value.is_empty()) {
        buf.extend_from_slice(b"User-Agent: ");
        buf.extend_from_slice(&latin1_encode(ua));
        buf.extend_from_slice(b"\r\n");
    }

    // transferWriter：chunked 优先（`shouldSendContentLength` 在 chunked 时返 false）。
    // `chunked` 由调用方按 [`parse_transfer_encoding`] 的**同一判定**传入——
    // 读体方式与转发头必须同源，否则两侧帧定义分叉（GH #606）。
    if chunked {
        buf.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if let Some(n) = first("content-length")
        .and_then(|value| trim_ows(value).parse::<u64>().ok())
        .filter(|n| *n > 0 || matches!(method, "POST" | "PUT" | "PATCH"))
    {
        // Go 写的是解析后的十进制值（`strconv.FormatInt`），不是原始字符串。
        buf.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
    }

    // 其余头：canonical 名 + 按名排序；`Connection: close` 参与同一排序
    // （Go 由 `request.Header.Set("Connection","close")` 放入 map 后经 WriteSubset 写出）。
    let mut entries: Vec<(String, Vec<&str>)> = headers
        .iter()
        .filter(|(key, _)| {
            !matches!(key.as_str(), "host" | "user-agent" | "content-length" | "transfer-encoding")
                && !is_hop(key)
        })
        .map(|(key, values)| {
            (canonical_header_key(key), values.iter().map(String::as_str).collect())
        })
        .collect();
    entries.push(("Connection".into(), vec!["close"]));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, values) in entries {
        for value in values {
            buf.extend_from_slice(&latin1_encode(&key));
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(&latin1_encode(value));
            buf.extend_from_slice(b"\r\n");
        }
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

/// 监听器生命周期状态：start/close 经 CAS 状态机串行化（不持 tokio 锁跨 await）。
const LIFECYCLE_STOPPED: u8 = 0;
const LIFECYCLE_STARTING: u8 = 1;
const LIFECYCLE_RUNNING: u8 = 2;
const LIFECYCLE_CLOSING: u8 = 3;

/// HTTP proxy inbound 服务器。
///
/// 切片2：listen + accept + HTTP CONNECT handshake + 认证。
///
/// 身份与策略归因不在本 listener：它直连上游、无 dispatcher，`user_level` 在此不消费。
/// 生产入口（`xray-core` 的 `serve_http`，经 `build_http_inbound` 装配）按 userLevel 取
/// 握手超时与 per-level 会话策略，并用 [`HandshakeResult::user`] 挂认证用户。
pub struct HttpServer {
    tag: String,
    config: ServerConfig,
    /// 配置的监听地址（由装配/插件边界注入；`start` 绑它，不再自造 loopback
    /// 临时端口——GH #620）。端口 0 仅在配置显式要求时使用。
    bind_addr: SocketAddr,
    /// 实际绑定端口（`start` 成功后写入，`close` 归零）；`port()` 读它，
    /// 与 async 账本解耦（同步方法读不了 async Mutex）。
    local_port: AtomicU16,
    /// 监听器代际生命周期状态（`LIFECYCLE_*`）：start/close 经 CAS 状态机
    /// 串行化，重复 start 在绑定前拒（GH #621），不覆盖原 listener owner；
    /// close 排空期间并发 start 等待落定 Stopped 后才可绑定新 listener。
    lifecycle: AtomicU8,
    /// 状态变化唤醒源（watch：新订阅者不会漏掉已发生的变化）。
    lifecycle_tx: watch::Sender<u8>,
    /// 监听器 + 本代组件账本（accept 环 + 每连接任务同账；ADR-0004 组件自有
    /// 账本）。`start` 每次新建一本 ⇒ 关闭后可重启（旧账本不会把新代拒之门外）；
    /// `close` = [`ComponentScope::drain`]：关闸 → abort 在途 → 等净。
    slot: Mutex<Option<(Arc<TcpListener>, ComponentScope)>>,
    /// 域规范日志门面（nn8os 2b 打回处置，socks SocksServer 同型）：target 钉死
    /// `xray_frame::http` + mask_secrets 过 L3；spawn 任务只持克隆门面。
    log: LogFacade,
}

impl HttpServer {
    /// 构造 HTTP 代理服务端。`bind_addr` 是配置的监听地址（装配/插件边界注入，
    /// GH #620）；`start` 绑它而非自造 loopback 临时端口。
    #[must_use]
    pub fn new(tag: impl Into<String>, config: ServerConfig, bind_addr: SocketAddr) -> Self {
        let (lifecycle_tx, _lifecycle_rx) = watch::channel(LIFECYCLE_STOPPED);
        Self {
            tag: tag.into(),
            config,
            bind_addr,
            local_port: AtomicU16::new(0),
            lifecycle: AtomicU8::new(LIFECYCLE_STOPPED),
            lifecycle_tx,
            slot: Mutex::new(None),
            log: LogFacade::new("http", vec![]),
        }
    }

    /// 获取实际绑定端口（start 后有效，否则返回 0）。
    pub async fn bound_port(&self) -> u16 {
        self.local_port.load(Ordering::SeqCst)
    }

    /// 等待进行中的 start/close 落到稳定态（Stopped/Running）。
    async fn settle_lifecycle(&self) {
        let mut rx = self.lifecycle_tx.subscribe();
        loop {
            let state = self.lifecycle.load(Ordering::Acquire);
            if state != LIFECYCLE_STARTING && state != LIFECYCLE_CLOSING {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
            rx.borrow_and_update();
        }
    }

    /// CAS 迁移生命周期状态并通知等待者。
    fn transition_lifecycle(&self, from: u8, to: u8) -> bool {
        if self.lifecycle.compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            self.lifecycle_tx.send_replace(to);
            true
        } else {
            false
        }
    }

    /// 落定生命周期状态并通知等待者。
    fn set_lifecycle(&self, state: u8) {
        self.lifecycle.store(state, Ordering::Release);
        self.lifecycle_tx.send_replace(state);
    }

    /// 绑定 + 启动 accept 环并发布 listener owner（仅 Starting 独占权持有者调用）。
    async fn start_listener(&self) -> std::result::Result<(), InboundError> {
        // GH #620：绑配置地址（装配/插件边界注入），端口 0 仅在配置显式要求时
        // 由 OS 选。bind 失败在登记/spawn 之前返回 ⇒ 无残留 accept 任务。
        let listener = Arc::new(
            TcpListener::bind(self.bind_addr)
                .await
                .map_err(|e| InboundError::ListenError(format!("bind failed: {e}")))?,
        );
        let bound = listener
            .local_addr()
            .map_err(|e| InboundError::ListenError(format!("local_addr: {e}")))?;
        self.local_port.store(bound.port(), Ordering::SeqCst);
        self.log.info(format!("HTTP proxy server started tag={} addr={bound}", self.tag));

        let tag = self.tag.clone();
        let config = self.config.clone();
        let listener_clone = Arc::clone(&listener);
        // 本代账本（ADR-0004 组件自有账本）：accept 环 + 每连接任务同账（⑧）；
        // 循环体只持弱引用句柄（破自引用环，§2.2 Q4）——owner 留在 slot。
        let scope = ComponentScope::new(format!("http-inbound:{}", self.tag));
        let conns = scope.downgrade();
        // 任务内日志只持克隆门面（spawn 的 future 不得借用 self；socks 同款）。
        let log = self.log.clone();
        if let Err(err) = scope.spawn(async move {
            loop {
                match listener_clone.accept().await {
                    Ok((stream, peer)) => {
                        let tag = tag.clone();
                        let config = config.clone();
                        let log_tag = tag.clone();
                        if let Err(err) = conns.spawn(async move {
                            handle_connection(stream, config, tag, peer).await;
                        }) {
                            log.debug(format!("http conn task rejected tag={log_tag} error={err}"));
                        }
                    },
                    Err(e) => {
                        log.warn(format!("accept failed tag={tag} error={e}"));
                        break;
                    },
                }
            }
        }) {
            // 登记前失败 ⇒ 回滚已写的绑定端口（不留「port() 有值但无 accept 任务」态）。
            self.local_port.store(0, Ordering::SeqCst);
            return Err(InboundError::AcceptError(format!(
                "http accept loop spawn rejected: {err}"
            )));
        }

        *self.slot.lock().await = Some((listener, scope));
        Ok(())
    }
}

#[async_trait]
impl InboundListener for HttpServer {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> std::result::Result<(), InboundError> {
        // GH #621：Stopped -> Starting 是独占权；并发 start 等待后看到 Running
        // 返 AlreadyStarted，重复启动在绑定前即拒且不覆盖原 listener owner。
        loop {
            self.settle_lifecycle().await;
            let state = self.lifecycle.load(Ordering::Acquire);
            if state == LIFECYCLE_RUNNING {
                return Err(InboundError::AlreadyStarted(self.tag.clone()));
            }
            if state == LIFECYCLE_STOPPED
                && self.transition_lifecycle(LIFECYCLE_STOPPED, LIFECYCLE_STARTING)
            {
                break;
            }
        }

        match self.start_listener().await {
            Ok(()) => {
                self.set_lifecycle(LIFECYCLE_RUNNING);
                Ok(())
            },
            Err(err) => {
                self.set_lifecycle(LIFECYCLE_STOPPED);
                Err(err)
            },
        }
    }

    async fn close(&self) -> std::result::Result<(), InboundError> {
        loop {
            self.settle_lifecycle().await;
            let state = self.lifecycle.load(Ordering::Acquire);
            if state == LIFECYCLE_STOPPED {
                return Ok(());
            }
            if state == LIFECYCLE_RUNNING
                && self.transition_lifecycle(LIFECYCLE_RUNNING, LIFECYCLE_CLOSING)
            {
                break;
            }
        }

        let entry = self.slot.lock().await.take();
        let result = if let Some((_listener, scope)) = entry {
            // 排空档（三段：关闸 → abort 在途 → 等净）：accept 环与已 accept 的
            // 客户端/CONNECT 任务一并取消（票 GH #611）。状态为 Closing：并发
            // start 在 settle 处等待，直到本代 close 落定 Stopped 才可绑定新 listener。
            let report = scope.drain(CLOSE_DRAIN_TIMEOUT).await;
            self.local_port.store(0, Ordering::SeqCst);
            self.log.info(format!("HTTP proxy server closed tag={}", self.tag));
            if report.timed_out > 0 {
                Err(InboundError::Closed(format!(
                    "{}: {} task(s) unfinished after drain",
                    self.tag, report.timed_out
                )))
            } else {
                Ok(())
            }
        } else {
            self.local_port.store(0, Ordering::SeqCst);
            Ok(())
        };
        self.set_lifecycle(LIFECYCLE_STOPPED);
        result
    }

    fn port(&self) -> u16 {
        // 同步方法读不了 async Mutex ⇒ 读绑定端口原子（GH #620：运行中返回真实
        // 端口，未启动/已关闭返回 0，兑现 trait「未启动即 0」契约）。
        self.local_port.load(Ordering::SeqCst)
    }
}

/// 连接处理路径诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目
/// 工具链上 `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶
/// 三形态实测无效），迁移为唯一关红路径。域 = "http"，target 钉死
/// `xray_frame::http` + mask_secrets。free 函数不持 ctx，模块级门面 = 最小
/// 涟漪形态（socks RELAY_LOG / dokodemo OUTBOUND_LOG 同款；克隆穿参需改
/// 3 个私有签名无收益）。
static CONN_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("http", vec![]));

/// 单连接处理：读头 → 转发（CONNECT 隧道 / plain HTTP），连接终结性对齐 Go。
///
/// 对应 Go `Process`：读头带 handshake deadline（默认 60s，`policy.go:130`）；
/// **CONNECT 终结性**——tunnel 结束/失败即关连接（Go `handleConnect` 直接
/// return，隧道结束后字节流已非 HTTP 边界）；plain HTTP 按 keep-alive 双条件
/// 回循环（见 [`serve_connection`]）。
async fn handle_connection(
    mut stream: TcpStream,
    config: ServerConfig,
    tag: String,
    peer: SocketAddr,
) {
    serve_connection(&mut stream, &config, &tag, peer).await;
    graceful_close(&mut stream).await;
}

/// 优雅关闭：先 shutdown 写向（让已写响应先出去），再短排空读向。
///
/// Windows 上直接 drop 带未读数据的 socket 会 RST，连带丢弃发送缓冲中的
/// 最终响应（400 / EOF 前的最后写入）；读空接收缓冲后 close 才是干净 FIN。
async fn graceful_close(stream: &mut TcpStream) {
    if stream.shutdown().await.is_err() {
        return;
    }
    let _ = tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, async {
        let mut sink = [0u8; 4096];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {},
            }
        }
    })
    .await;
}

/// 单连接处理体（关闭策略见 [`graceful_close`]）。
///
/// 对应 Go `Process` 的 `Start` 循环：每轮读头带 handshake deadline（默认 60s，
/// `policy.go:130`）。CONNECT → 隧道后终结（Go `handleConnect` return）；非
/// CONNECT → plain HTTP 转发（[`handle_plain_http`]），客户端请求头
/// `Proxy-Connection: keep-alive` 且上游响应 Content-Length >= 0 时回循环读
/// 下一请求（Go `goto Start`），否则关连接。
async fn serve_connection(
    stream: &mut TcpStream,
    config: &ServerConfig,
    tag: &str,
    peer: SocketAddr,
) {
    // Go `ProcessWithFirstbyte` 的 `bufio.NewReaderSize(readerOnly{conn}, buf.Size)`：
    // 整个连接（请求头 + body + CONNECT 隧道上行）都走同一个 8KB 缓冲读器。
    // 缓冲里多读到的字节属于 body / 下一请求 / 隧道数据，必须随 reader 存活
    // 交给后续阶段（bd y5cy9：此前逐字节直读流，1MB 头 = 100 万次 syscall）。
    let mut client = BufReader::new(stream);
    loop {
        // 对应 Go Start 段的 handshake read deadline（policy 默认 60s）；
        // 超时同时覆盖"空闲等待请求头"——Go 无独立空闲超时。
        let handshake = tokio::time::timeout(
            REQUEST_HEADER_TIMEOUT,
            http_server_handshake(&mut client, config),
        );
        let mut hs = match handshake.await {
            Err(_) => {
                CONN_LOG.info(format!(
                    "HTTP proxy connection idle/header timeout, closing tag={tag} \
                     peer={peer} timeout={REQUEST_HEADER_TIMEOUT:?}"
                ));
                return;
            },
            Ok(Err(e)) => {
                // 400/407 响应已在 handshake 内写回；EOF/解析失败一律关闭
                CONN_LOG.warn(format!(
                    "HTTP proxy handshake failed, closing connection tag={tag} \
                     peer={peer} error={e}"
                ));
                return;
            },
            Ok(Ok(hs)) => hs,
        };
        if !hs.method.eq_ignore_ascii_case("CONNECT") {
            // Go Process: keepAlive := TrimSpace(ToLower(Proxy-Connection)) == "keep-alive"
            let keep_alive_req = request_keep_alive(&hs.headers);
            match handle_plain_http(&mut client, &mut hs).await {
                // Go: err == errWaitAnother → keepAlive ? goto Start : err = nil
                Ok(PlainOutcome::WaitAnother) if keep_alive_req => continue,
                Ok(PlainOutcome::WaitAnother) => {},
                Ok(PlainOutcome::Close) => {},
                Err(e) => {
                    CONN_LOG.warn(format!(
                        "plain HTTP forwarding failed, closing connection tag={tag} \
                         peer={peer} method={} error={e}",
                        hs.method
                    ));
                },
            }
            return;
        }
        CONN_LOG.info(format!(
            "HTTP proxy CONNECT established tag={tag} peer={peer} dest={:?}",
            hs.dest
        ));
        // CONNECT 终结性（对齐 Go handleConnect → return）：tunnel 成功、dial 失败、
        // 拷贝错误任一结局都关连接——隧道结束后字节流已非 HTTP 边界。
        match dial_destination(&hs.dest).await {
            Err(e) => {
                CONN_LOG.warn(format!(
                    "CONNECT dial failed, closing connection tag={tag} peer={peer} \
                     dest={:?} error={e}",
                    hs.dest
                ));
            },
            Ok(mut upstream) => {
                if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    CONN_LOG.warn(format!(
                        "CONNECT tunnel copy failed, closing connection tag={tag} \
                         peer={peer} dest={:?} error={e}",
                        hs.dest
                    ));
                    return;
                }
                CONN_LOG.info(format!(
                    "CONNECT tunnel finished, closing connection tag={tag} dest={:?}",
                    hs.dest
                ));
            },
        }
        return;
    }
}

/// plain HTTP 转发结果——对应 Go `handlePlainHTTP` 的返回值语义：
/// `errWaitAnother`（响应已完成且上游响应可保持连接）或 `nil`（必须关连接）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlainOutcome {
    /// 响应已完整回写；是否复用客户端连接由调用方按客户端 keep-alive 请求头决定。
    WaitAnother,
    /// 必须关连接（上游响应不可定界 / 显式 close / 请求体不支持）。
    Close,
}

/// 上游读响应空闲上限。Go 读响应无 deadline（dispatcher 侧 policy 管理）；本
/// crate 直连无 policy 层，此上限仅兜"上游 accept 后永不响应"的挂死连接——
/// 正常慢响应（数据持续到达）不受影响。
const UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Transfer-Encoding 判定（请求体/响应体共用，GH #606）。
///
/// 对齐 Go `net/http` `transferReader.parseTransferEncoding`（transfer.go）：
/// 只接受**一个** `Transfer-Encoding` 字段且值恰为 `chunked`（OWS 无关）。
/// 旧实现用子串匹配：`gzip, chunked` 被当 chunked 读体，而转发头侧只认
/// 恰好 `chunked` → 本端按 chunked 帧读、上游按普通字节读，帧定义分叉
/// （请求走私 / 响应错位面）。
///
/// `Ok(true)` = chunked 定界；`Ok(false)` = 无 TE（含 HTTP/1.0 忽略语义）；
/// `Err` = Go 同样拒绝的编码（请求侧 = `ReadRequest` 失败断链，响应侧 = 503）。
pub fn parse_transfer_encoding(
    headers: &HashMap<String, Vec<String>>,
    http_version: HttpVersion,
) -> Result<bool> {
    let Some(values) = headers.get("transfer-encoding") else {
        return Ok(false);
    };
    // Go `parseTransferEncoding`：`!protoAtLeast(1, 1)`（HTTP/1.0）忽略该头。
    if http_version == HttpVersion::H10 {
        return Ok(false);
    }
    // Go：支持面刻意最窄（nginx 同款）——多字段/多值一律拒。
    if values.len() != 1 {
        return Err(HttpProxyError::Protocol(format!("too many transfer encodings: {values:?}")));
    }
    if !trim_ows(&values[0]).eq_ignore_ascii_case("chunked") {
        return Err(HttpProxyError::Protocol(format!(
            "unsupported transfer encoding: {:?}",
            values[0]
        )));
    }
    Ok(true)
}

/// plain HTTP 转发（对应 Go `handlePlainHTTP`）。
///
/// 每次调用拨一条新上游连接（对齐 Go `Dispatch` 每请求新 link）。请求体按
/// Content-Length 定长原样透传（不解码不重编码）；chunked 请求体同样原样透传
/// chunked 帧（Go 走 `ReadRequest` 解码 + `request.Write` 重编码，转发语义相同），
/// 非法帧回 400。响应按上游可定界性分派：
/// - Content-Length >= 0 → 回写 keep-alive 头，body 定长透传，返回 [`PlainOutcome::WaitAnother`]；
/// - chunked / close-delimited → 回写 close 头，body 原样透传，返回 [`PlainOutcome::Close`]；
/// - 读响应失败 → 503 + close 头，返回 [`PlainOutcome::WaitAnother`]（对齐 Go： 503 分支不重置
///   `result`，`Process` 层仍按客户端 keep-alive 头决定循环）。
async fn handle_plain_http<S>(client: &mut S, hs: &mut HandshakeResult) -> Result<PlainOutcome>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    // Go net/http transfer.go `parseTransferEncoding`（:631-641，Issue 12785）：
    // `!protoAtLeast(1, 1)` 时先 `delete(t.Header, "Transfer-Encoding")` 再直接
    // return——HTTP/1.0 请求声明的 Transfer-Encoding 不参与 body 定界，
    // 按 Content-Length / 无 body 处理，且该头不转发给上游。对齐后走私防护
    // 不弱于 Go：TE 声明在 1.0 侧被剥除，1.1 chunked 仍显式拒绝。
    if hs.http_version == HttpVersion::H10 {
        hs.headers.remove("transfer-encoding");
    }
    // Go `net/http` `ReadRequest`（`parseTransferEncoding` + `chunkedReader`）解
    // chunked 请求体，`request.Write` 再按 chunked 重编码 ⇒ 代理侧语义 = 请求体
    // 完整转发。本实现同响应侧口径：chunked **帧原样透传**（size 行/数据/CRLF/
    // trailer 逐帧复制，不解码不重编码），终止块即请求体结束（bd yhyjn：此前
    // 直接 400，`curl -T -` 式流式上传必失败）。
    // GH #606：TE 判定与转发头写出共用 [`parse_transfer_encoding`]——非法/组合
    // 编码整条拒绝（Go `ReadRequest` 失败即断链），不再子串匹配当 chunked。
    let req_chunked = parse_transfer_encoding(&hs.headers, hs.http_version)?;
    // Go `fixLength`：CL 校验在 chunked 分支**之前**——TE+非法/矛盾 CL 照样整条拒。
    let declared_len = parse_content_length(&hs.headers)?;
    if req_chunked {
        // RFC 9112 §6.3：TE 覆盖 CL——转发的头里剥除 CL（Go `header.Del`）。
        hs.headers.remove("content-length");
    }
    let req_body_len = if req_chunked { None } else { declared_len };

    // Go `handlePlainHTTP`：`request.Host = request.URL.Host`（绝对 URI 的 host
    // 优先，origin-form 时即 Host 头）→ 转发请求的 Host 头用同一个值。
    if let Some(host) = resolve_request_host(&hs.target, &hs.headers) {
        hs.headers.insert("host".into(), vec![host]);
    }
    let path = extract_request_path(&hs.target);

    // Go: dispatcher.Dispatch(ctx, dest) —— 每请求新上游连接
    let mut upstream = BufReader::new(dial_destination(&hs.dest).await?);

    // requestDone：Connection: close + 请求头（体在下面与响应读取并发泵）
    let forwarded = build_forwarded_request(&hs.method, &path, &hs.headers, req_chunked);
    upstream.write_all(&forwarded).await?;

    // Go `handlePlainHTTP` 用 `task.Run(requestDone, responseDone)` 并发写请求体与
    // 读上游响应：`Expect: 100-continue` 时客户端持 body 等上游 100，串行会让两侧
    // 互等（GH #607）。拆读写半后请求泵读 client 写 upstream、响应泵读 upstream 写
    // client，`try_join!` 任一失败即取消另一侧（Go task.Run 的取消语义）。
    //
    // `ReadHalf` 不实现 `AsyncBufRead`，且对 client 侧预读会把 keep-alive 下一请求
    // 的字节吞进临时缓冲——故请求侧经 [`ChunkSource`] 的 blanket 实现逐字节读
    // framing 行（见 [`relay_chunked_frames`]）；上游连接一次性使用（请求带
    // Connection: close），可包 `BufReader` 块读。
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let mut upstream_write = upstream_write;
    let mut upstream_read = BufReader::new(upstream_read);

    let mut chunked_failed = false;
    let mut response_started = false;

    let request_done = async {
        if req_chunked {
            if let Err(e) = relay_chunked_frames(&mut client_read, &mut upstream_write).await {
                chunked_failed = true;
                return Err(HttpProxyError::Io(e));
            }
        } else if let Some(n) = req_body_len {
            copy_exact_n(&mut client_read, &mut upstream_write, n)
                .await
                .map_err(HttpProxyError::Io)?;
        }
        Ok::<(), HttpProxyError>(())
    };

    let response_done = async {
        let resp = match tokio::time::timeout(
            UPSTREAM_RESPONSE_TIMEOUT,
            read_response_head(&mut upstream_read, &mut client_write, &mut response_started),
        )
        .await
        {
            Err(_) | Ok(Err(_)) => {
                // 对齐 Go：503 + 双 close 头；result 保持 errWaitAnother
                response_started = true;
                let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
                return Ok::<PlainOutcome, HttpProxyError>(PlainOutcome::WaitAnother);
            },
            Ok(Ok(resp)) => resp,
        };

        // GH #606：响应侧同一条严格 TE 判定。Go `ReadResponse` 对非法/组合编码
        // 报错 → Xray 回 503（与非法状态行/CL 同路），不得按子串猜成 chunked。
        let resp_version =
            parse_http_version(resp.status_line.split(' ').next().unwrap_or_default());
        let chunked_resp = match parse_transfer_encoding(&resp.headers, resp_version) {
            Ok(chunked) => chunked,
            Err(_) => {
                response_started = true;
                let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
                return Ok::<PlainOutcome, HttpProxyError>(PlainOutcome::WaitAnother);
            },
        };
        // 非法 Content-Length 属上游协议错 → 同 503 路径
        let declared_len = match parse_content_length(&resp.headers) {
            Ok(len) => len,
            Err(_) => {
                response_started = true;
                let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
                return Ok(PlainOutcome::WaitAnother);
            },
        };
        // HEAD / 204 / 304：有长度声明但无 body（Go http.ReadResponse 语义——
        // HEAD 无 CL 头时 ContentLength 也按 0 处理，仍走 keep-alive 分支）
        let bodyless = hs.method == "HEAD" || resp.code == 204 || resp.code == 304;
        // Go `response.ContentLength`（readTransfer/fixLength 语义）：chunked → -1；
        // HEAD → 声明的 CL（无则 0）；204/304 → 0；其余 → 声明的 CL（无则 -1）。
        // `>= 0` ⇔ Go 的 keep-alive 三头 + `response.Close = false`。
        let effective_cl: Option<u64> = if chunked_resp {
            None
        } else if bodyless {
            Some(if hs.method == "HEAD" { declared_len.unwrap_or(0) } else { 0 })
        } else {
            declared_len
        };
        let head = serialize_go_response_head(
            &resp.status_line,
            resp.code,
            &resp.headers,
            effective_cl,
            chunked_resp,
        );
        response_started = true;
        client_write.write_all(&head).await?;

        if effective_cl.is_some() {
            // Go: response.ContentLength >= 0 → keep-alive 三头 + Close=false，
            // result 保持 errWaitAnother
            let body_len = if bodyless { 0 } else { declared_len.unwrap_or(0) };
            copy_exact_n(&mut upstream_read, &mut client_write, body_len).await?;
            return Ok(PlainOutcome::WaitAnother);
        }

        // Go: response.Close = true; result = nil —— chunked / close-delimited 不循环
        if !bodyless {
            if chunked_resp {
                relay_chunked_frames(&mut upstream_read, &mut client_write).await?;
            } else if declared_len.is_none() {
                // close-delimited：透传到上游 EOF
                let mut buf = [0u8; 8192];
                loop {
                    let n = upstream_read.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    client_write.write_all(&buf[..n]).await?;
                }
            }
        }
        Ok::<PlainOutcome, HttpProxyError>(PlainOutcome::Close)
    };

    match tokio::try_join!(request_done, response_done) {
        Ok(((), outcome)) => Ok(outcome),
        Err(e) => {
            if chunked_failed && !response_started {
                // 非法 chunked 帧（size 行不可解析 / 提前 EOF）→ 400 + close，保持
                // fail-visible；仅当响应侧尚未写出任何字节时补 400（否则会污染响应）。
                CONN_LOG
                    .warn(format!("malformed chunked request body method={} error={e}", hs.method));
                let _ = client_write.write_all(RESPONSE_BAD_REQUEST).await;
                Ok(PlainOutcome::Close)
            } else {
                Err(e)
            }
        },
    }
}

/// 从请求/响应头解析 Content-Length。缺失 → `None`；非法值 / 多值不一致 → 报错
/// （静默当 0 会截断 body，静默取首个会让 body 边界与对端不一致）。
fn parse_content_length(headers: &HashMap<String, Vec<String>>) -> Result<Option<u64>> {
    let Some(values) = headers.get("content-length") else { return Ok(None) };
    let mut length: Option<u64> = None;
    for value in values {
        let bad = || HttpProxyError::InvalidRequest(format!("malformed Content-Length: {value:?}"));
        let trimmed = value.trim();
        // Go `strconv.ParseUint(v, 10, 63)`：空串 / 带符号 / 非数字 / 超 i64::MAX 全拒。
        // `str::parse::<u64>` 恰好接受 `+5`，故先逐字节校验数字（同 xray-core
        // `parse_content_length_value` 口径）。
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let parsed =
            trimmed.parse::<u64>().ok().filter(|n| *n <= i64::MAX as u64).ok_or_else(bad)?;
        // 多值必须一致（Go `fixLength` 对 `Content-Length` 多值同样报错）：不一致是
        // 请求/响应走私面，静默取首个会让两侧对 body 边界理解不同。
        if length.is_some_and(|prev| prev != parsed) {
            return Err(HttpProxyError::InvalidRequest(
                "conflicting Content-Length headers".into(),
            ));
        }
        length = Some(parsed);
    }
    Ok(length)
}

/// 客户端请求是否要求代理级 keep-alive。
///
/// 对应 Go `Process`：`TrimSpace(ToLower(Get("Proxy-Connection"))) == "keep-alive"`。
#[must_use]
pub fn request_keep_alive(headers: &HashMap<String, Vec<String>>) -> bool {
    headers
        .get("proxy-connection")
        .and_then(|vals| vals.first())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("keep-alive"))
}

/// 从请求行 target 提取绝对 URI 的 authority（对齐 Go `request.URL.Host`）。
///
/// 仅 `http://`/`https://` 前缀（absolute-form）有 authority；origin-form /
/// authority-form 返回 `None`（等价 Go `request.URL.Host == ""`）。
/// scheme 大小写不敏感（Go `url.Parse` 会把 scheme 归一为小写）。
///
/// authority 里的 `user:pass@` 归 `URL.User`，不进 host（Go `net/url`
/// `parseAuthority`：`LastIndex("@")` 之后才是 host）——不剥会把整段当域名去解析，
/// 必然 503（H30）。
fn extract_url_host(target: &str) -> Option<&str> {
    let rest = absolute_form_rest(target)?;
    let authority = &rest[..authority_end(rest)];
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    (!host.is_empty()).then_some(host)
}

/// 请求目标 host（Go `http.ReadRequest` + `Process` 语义）。
///
/// Go：`request.Host = request.URL.Host`，URL 的 host 为空时才取 Host 头
/// （net/http/request.go:1149）——即**绝对 URI 的 host 决定路由**，客户端给的
/// Host 头只在 origin-form 时生效（空 Host 头 → 无 host → Go 报
/// "malformed proxy host" 断链）。重复 Host 已在读头阶段拒收。
#[must_use]
pub fn resolve_request_host(
    target: &str,
    headers: &HashMap<String, Vec<String>>,
) -> Option<String> {
    if let Some(host) = extract_url_host(target) {
        return Some(host.to_string());
    }
    headers
        .get("host")
        .and_then(|vals| vals.first())
        .map(|v| trim_ows(v).to_string())
        .filter(|v| !v.is_empty())
}

/// 上游响应头（解析结果）。
struct ResponseHead {
    /// 原始状态行（如 `HTTP/1.1 200 OK`），回写时原样保留。
    status_line: String,
    /// 状态码。
    code: u16,
    /// 解析出的 headers（key 全小写，同名多值保留）。
    headers: HashMap<String, Vec<String>>,
}

/// 读上游响应头。1xx 中间响应头块原样透传给客户端后继续读最终响应
/// （对齐 Go `readResponseAndHandle100Continue`）。
async fn read_response_head<R, W>(
    upstream: &mut R,
    client: &mut W,
    response_started: &mut bool,
) -> Result<ResponseHead>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        // 状态行 + header 行攒成一块（不含结尾空行），交给与 CONNECT 客户端、
        // xray-core 内联转发共用的严格解析器——错误分类与严格度只此一处。
        let mut block = String::new();
        loop {
            let line = read_http_line(upstream).await?;
            if line.is_empty() {
                break;
            }
            if !block.is_empty() {
                block.push_str("\r\n");
            }
            block.push_str(&line);
        }
        let (status_line, code, headers) =
            parse_response_head_block(&block).map_err(HttpProxyError::Protocol)?;
        if (100..200).contains(&code) {
            *response_started = true;
            // 1xx：透传头块，继续读最终响应（非代理处理目标）。逐字节还原
            // （Latin-1 逆编码），非 UTF-8 头值不在透传中变形。
            let mut out = Vec::with_capacity(256);
            out.extend_from_slice(&latin1_encode(&status_line));
            out.extend_from_slice(b"\r\n");
            for (k, vals) in &headers {
                for v in vals {
                    out.extend_from_slice(&latin1_encode(k));
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(&latin1_encode(v));
                    out.extend_from_slice(b"\r\n");
                }
            }
            out.extend_from_slice(b"\r\n");
            client.write_all(&out).await?;
            continue;
        }
        return Ok(ResponseHead { status_line, code, headers });
    }
}

/// Go `http.Response.Write` 的响应头字节布局（Go v26.10.17 实测逐字节对齐）。
///
/// Go 的写出顺序（net/http/response.go:296-330 + transfer.go:278-330）：
/// 1. 状态行 + CRLF；
/// 2. `transferWriter.writeHeader`：`Close` 时先写 `Connection: close` （hop-by-hop 已移除 → map
///    内无 Connection token → 必写），随后 `Content-Length: N`（CL > 0）或 `Transfer-Encoding:
///    chunked`；
/// 3. 其余响应头：`Header.WriteSubset` 语义——canonical 名 + 按名排序 + 逐值成行 （排除
///    Content-Length / Transfer-Encoding / Trailer 与 hop-by-hop）； keep-alive
///    分支的三个连接头也在此集合内（Go `Header.Set` 后参与排序）；
/// 4. `Content-Length: 0`（CL == 0 且状态允许 body）追加在排序头之后；
/// 5. 空行结束头块。
///
/// `content_length` 即 Go 的 `response.ContentLength`：`Some(n)`（>= 0）→
/// keep-alive 三头；`None`（-1，长度未知）→ close 语义。
#[must_use]
pub fn serialize_go_response_head(
    status_line: &str,
    code: u16,
    headers: &HashMap<String, Vec<String>>,
    content_length: Option<u64>,
    chunked: bool,
) -> Vec<u8> {
    /// Go `RemoveHopByHopHeaders` 的头名集合（小写形态）。
    /// 注意 `trailer` 是 Go 侧拼写，与请求侧 `HOP_BY_HOP_HEADERS` 的 `trailers` 不同源，勿合并。
    const GO_HOP_BY_HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];

    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&latin1_encode(status_line));
    buf.extend_from_slice(b"\r\n");
    // Go：ContentLength < 0 → response.Close = true → 只由 transferWriter 写
    // "Connection: close"（**不发 Proxy-Connection**——Go 仅在 400/503 错误路径
    // `proxy/http/server.go:218-219` / `:294-295` 才成对置位）。实测取证：
    // Go 26.10.17 二进制在 chunked 上游下响应头恰为 `Connection: close` +
    // `Transfer-Encoding: chunked`。
    let keep_alive = content_length.is_some();
    if !keep_alive {
        buf.extend_from_slice(b"Connection: close\r\n");
    }
    // Go：CL > 0 → transferWriter 先写 Content-Length；chunked → Transfer-Encoding。
    let mut sent_content_length = false;
    if chunked {
        buf.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if let Some(n) = content_length.filter(|n| *n > 0) {
        buf.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        sent_content_length = true;
    }
    // 其余响应头：canonical 名 + 排序（Go `Header.WriteSubset`）。
    let mut entries: Vec<(String, Vec<&str>)> = headers
        .iter()
        .filter(|(key, _)| {
            !GO_HOP_BY_HOP.contains(&key.as_str())
                && !matches!(key.as_str(), "content-length" | "transfer-encoding" | "trailer")
        })
        .map(|(key, values)| {
            (canonical_header_key(key), values.iter().map(String::as_str).collect())
        })
        .collect();
    if keep_alive {
        entries.push(("Connection".into(), vec!["keep-alive"]));
        entries.push(("Keep-Alive".into(), vec!["timeout=60"]));
        entries.push(("Proxy-Connection".into(), vec!["keep-alive"]));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, values) in entries {
        for value in values {
            buf.extend_from_slice(&latin1_encode(&key));
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(&latin1_encode(value));
            buf.extend_from_slice(b"\r\n");
        }
    }
    // Go `Response.Write` 尾段：CL == 0 且状态允许 body → 追加 "Content-Length: 0"。
    if !chunked && !sent_content_length && content_length == Some(0) && body_allowed(code) {
        buf.extend_from_slice(b"Content-Length: 0\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

/// 状态码是否允许 body（Go `bodyAllowedForStatus`：1xx / 204 / 304 不允许）。
fn body_allowed(code: u16) -> bool {
    !(code / 100 == 1 || code == 204 || code == 304)
}

/// 头名 canonical 化（Go `textproto.CanonicalMIMEHeaderKey`）：首字母与
/// `-` 后的字母大写，其余小写。
fn canonical_header_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut upper = true;
    for ch in key.chars() {
        if ch == '-' {
            out.push('-');
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

/// 定长透传 `n` 字节（请求/响应 body）。上游提前 EOF → 错误（静默截断不可接受）。
async fn copy_exact_n<R, W>(from: &mut R, to: &mut W, n: u64) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    let mut remaining = n;
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let read = from.read(&mut buf[..want]).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("peer closed with {remaining} body bytes remaining"),
            ));
        }
        to.write_all(&buf[..read]).await?;
        remaining -= read as u64;
    }
    Ok(())
}

/// chunked trailer 段总字节上限：Go `body.readTrailer` 要求终止的 `\r\n\r\n` 落在
/// bufio 默认 4KB 缓冲内，否则报 "suspiciously long trailer"。
const MAX_CHUNK_TRAILER_BYTES: usize = 4096;

/// 坏帧错误（Go `net/http/internal/chunked.go` 各解析错误的统一归宿）。
fn chunk_malformed(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

/// chunked 帧 relay 的读侧。socket 读半走 blanket 实现；`xray-core` 内联 plain HTTP
/// 转发的下行 pipe 只需实现 [`ChunkSource::read_chunk_data`]——framing 行 / 精确读
/// 是 provided method，帧语法只在 [`relay_chunked_frames`] 一处。
///
/// 实现约束：**不得预读** `out` 之外的字节。请求方向终止块之后是流水线上的下一
/// 请求，多读一字节即错位（需要内部缓冲的实现自行留存余量）。
pub trait ChunkSource {
    /// framing 行上限（Go `net/http/internal` `maxLineLength`）：含行尾 CRLF 在内
    /// 第 4096 字节仍未见 LF 即拒绝（Go `bufio.ReadSlice` 缓冲上限）。
    const MAX_LINE_BYTES: usize = 4096;

    /// 读至多 `out.len()` 字节；EOF → `Ok(0)`，其余 I/O 错误原样上抛。
    fn read_chunk_data(&mut self, out: &mut [u8]) -> impl Future<Output = std::io::Result<usize>>;

    /// 读满 `out`；提前 EOF → `UnexpectedEof`。
    fn read_chunk_exact(&mut self, out: &mut [u8]) -> impl Future<Output = std::io::Result<()>> {
        async {
            let mut filled = 0;
            while filled < out.len() {
                let read = self.read_chunk_data(&mut out[filled..]).await?;
                if read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "peer closed mid chunk frame",
                    ));
                }
                filled += read;
            }
            Ok(())
        }
    }

    /// 读一行 framing 行（size 行 / trailer 行），返回**不含行尾 LF** 的原始字节
    /// （行尾 CR 是否合规由 relay 判定）。EOF → `UnexpectedEof`；`MAX_LINE_BYTES`
    /// 字节内未见 LF → `InvalidData`。
    fn read_chunk_line_raw(&mut self) -> impl Future<Output = std::io::Result<Vec<u8>>> {
        // 逐字节读到 LF：socket 读半因此绝不预读（`tokio::io::split` 的读半不能包
        // `BufReader`，会把 keep-alive 下一请求的字节吞进临时缓冲）；读半背后已是
        // `BufReader` 时，单字节读只是一次缓冲内拷贝。
        async {
            let mut line = Vec::with_capacity(16);
            let mut byte = [0u8; 1];
            loop {
                if self.read_chunk_data(&mut byte).await? == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "chunked encoding ends inside a chunk line",
                    ));
                }
                if byte[0] == b'\n' {
                    return Ok(line);
                }
                line.push(byte[0]);
                if line.len() >= Self::MAX_LINE_BYTES {
                    return Err(chunk_malformed(format!(
                        "chunk line exceeds {} bytes",
                        Self::MAX_LINE_BYTES
                    )));
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> ChunkSource for R {
    async fn read_chunk_data(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.read(out).await
    }
}

/// chunked 帧 relay 的写侧。socket 写半走 blanket 实现；pipe 写端在 `xray-core` 适配。
pub trait ChunkSink {
    /// 写出全部 `bytes`。
    fn write_chunk(&mut self, bytes: &[u8]) -> impl Future<Output = std::io::Result<()>>;
}

impl<W: AsyncWrite + Unpin> ChunkSink for W {
    async fn write_chunk(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_all(bytes).await
    }
}

/// chunk-size 行解析（Go `chunkedReader.beginChunk`）。
///
/// 顺序固定：先剥行尾 OWS，再丢弃 `;` 起的扩展（Go `removeChunkExtension` 不校验
/// 扩展语法），最后按 `parseHexUint` 严判十六进制段——非空、全 hex、位数 ≤ 16
/// （Go 在第 17 位报 "chunk length too large"）。不做前置空白容忍：`" 4"`、`"+4"`
/// 与 Go 一致拒绝。
fn parse_chunk_size_line(line: &str) -> std::io::Result<u64> {
    let line = line.trim_end_matches([' ', '\t']);
    let size_token = line.split(';').next().unwrap_or_default();
    if size_token.is_empty() {
        return Err(chunk_malformed(format!("empty chunk size: {line:?}")));
    }
    if size_token.len() > 16 {
        return Err(chunk_malformed(format!("chunk size too large: {size_token:?}")));
    }
    let mut size: u64 = 0;
    for byte in size_token.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => {
                return Err(chunk_malformed(format!("invalid byte in chunk size: {size_token:?}")));
            },
        };
        size = (size << 4) | u64::from(digit);
    }
    Ok(size)
}

/// chunk framing 行的行尾判定（Go `readChunkLine`）：裸 LF / 行内 CR 都拒。
fn parse_chunk_line(mut raw: Vec<u8>) -> std::io::Result<String> {
    if raw.last() != Some(&b'\r') {
        return Err(chunk_malformed("chunked line ends with bare LF"));
    }
    raw.pop();
    if raw.contains(&b'\r') {
        return Err(chunk_malformed("invalid CR in chunked line"));
    }
    Ok(latin1_decode(&raw))
}

/// trailer 行校验（与普通头共用 Go `textproto.ReadMIMEHeader` 校验器）：无冒号 /
/// 非法字段名 / 值含 CTL / 首行即续行 → 拒。名字里的空格是 Go 刻意容忍
/// （go.dev/issue/34540）。Go **不**禁止 CL/TE/Host 出现在 trailer（pinned 行为
/// 实测接受），故这里不额外禁止，避免与对拍基准分叉。
fn validate_chunk_trailer_line(line: &str, first: bool) -> std::io::Result<()> {
    let malformed = |reason: &str| chunk_malformed(format!("{reason}: {line:?}"));
    if line.starts_with([' ', '\t']) {
        if first {
            return Err(malformed("malformed MIME header initial line in chunked trailer"));
        }
        return if header_value_is_valid(line) {
            Ok(())
        } else {
            Err(malformed("malformed MIME header line in chunked trailer"))
        };
    }
    parse_header_line(line).map(|_| ()).map_err(|e| chunk_malformed(e.to_string()))
}

/// trailer 段整块读取 + 校验（到空行为止），返回不含终止空行的各行。
async fn read_chunk_trailers<S: ChunkSource>(from: &mut S) -> std::io::Result<Vec<String>> {
    let mut trailers = Vec::new();
    let mut trailer_bytes = 0usize;
    let mut first = true;
    loop {
        let line = parse_chunk_line(from.read_chunk_line_raw().await?)?;
        // Latin-1 承载：char 数即原始字节数；+2 是行尾 CRLF。
        trailer_bytes += line.chars().count() + 2;
        if trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
            return Err(chunk_malformed("chunked trailer too large"));
        }
        if line.is_empty() {
            return Ok(trailers);
        }
        validate_chunk_trailer_line(&line, first)?;
        first = false;
        trailers.push(line);
    }
}

/// chunked 帧校验 + 原样转发（请求体 / 响应体、socket / pipe 通用，GH #613）。
///
/// 对齐 Go `net/http` 的 `chunkedReader`（`net/http/internal/chunked.go`）——帧先
/// 校验后转发，坏帧不会以「合法 framing」的身份过境：
/// - size 行：严格 CRLF（裸 LF / 行内 CR 拒），剥行尾 OWS、丢弃 `;` 扩展后按 `parseHexUint`
///   严判十六进制（非空 / 全 hex / ≤ 16 位；`" 4"`、`"+4"` 拒）；
/// - 数据后定界必须是精确 `\r\n`（Go `malformed chunked encoding`）；
/// - trailer：逐行走与普通头同一套 MIME header 校验器（缺冒号 / 非法字段名 / 值含 CTL / 首行即续行
///   → 拒），整块（≤ 4 KiB）校验通过后才连同终止块一起 写出——Go 的 body 读失败时连 `0\r\n` 都不发。
///
/// 合法帧逐字节原样转发（不解码重编码），到终止块为止、不等 EOF；终止块之后的
/// 字节不属于本消息。错误统一为 `io::Error`：坏帧 `InvalidData`、截断
/// `UnexpectedEof`，其余为底层 I/O 错误。
pub async fn relay_chunked_frames<S, K>(from: &mut S, to: &mut K) -> std::io::Result<()>
where
    S: ChunkSource,
    K: ChunkSink,
{
    // chunk 数据的流式拷贝缓冲：随帧循环复用，不逐帧分配。
    let mut buf = [0u8; 8192];
    loop {
        let size_line = parse_chunk_line(from.read_chunk_line_raw().await?)?;
        let size = parse_chunk_size_line(&size_line)?;
        if size == 0 {
            let trailers = read_chunk_trailers(from).await?;
            to.write_chunk(&latin1_encode(&size_line)).await?;
            to.write_chunk(b"\r\n").await?;
            for line in &trailers {
                to.write_chunk(&latin1_encode(line)).await?;
                to.write_chunk(b"\r\n").await?;
            }
            to.write_chunk(b"\r\n").await?;
            return Ok(());
        }
        to.write_chunk(&latin1_encode(&size_line)).await?;
        to.write_chunk(b"\r\n").await?;
        let mut remaining = size;
        while remaining > 0 {
            let want = buf.len().min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let read = from.read_chunk_data(&mut buf[..want]).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("peer closed with {remaining} chunk data bytes remaining"),
                ));
            }
            to.write_chunk(&buf[..read]).await?;
            remaining -= read as u64;
        }
        // 数据后定界必须是精确 CRLF——坏定界不得当数据转发。
        let mut crlf = [0u8; 2];
        from.read_chunk_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(chunk_malformed(
                "malformed chunked encoding: chunk data not followed by CRLF",
            ));
        }
        to.write_chunk(&crlf).await?;
    }
}

/// 按 [`Destination`] 拨号 TCP。IP 直连；域名走系统解析（tokio `ToSocketAddrs`）。
async fn dial_destination(dest: &Destination) -> Result<TcpStream> {
    let port = dest.port().value();
    let target = match dest.address().ip() {
        Some(ip) => SocketAddr::new(ip, port),
        None => {
            let domain = dest.address().as_domain().unwrap_or_default();
            return TcpStream::connect((domain, port)).await.map_err(HttpProxyError::Io);
        },
    };
    TcpStream::connect(target).await.map_err(HttpProxyError::Io)
}

/// HTTP proxy 服务端握手。解析请求行 + 认证 + 解析目标。
///
/// 返回 [`HandshakeResult`]（含 dest、method、target、headers）。
/// CONNECT → 回 `200 Connection established`；非 CONNECT → 不回响应（由调用方处理 plain HTTP
/// 转发）。请求行/头协议格式错 → 回 400 后返回错误；EOF（客户端关闭）直接返回错误不回写。
///
/// ## 流程
///
/// 1. 读 HTTP/1.1 请求行（`METHOD TARGET HTTP/1.1\r\n`）
/// 2. 读 headers 直到空行（`\r\n`）
/// 3. 如配置了 accounts：校验 `Proxy-Authorization: Basic <base64>`
/// 4. 解析 dest：CONNECT 的 target（`host:port`）或 Host header
/// 5. CONNECT → 回 `HTTP/1.1 200 Connection established\r\n\r\n`
pub async fn http_server_handshake<RW>(
    stream: &mut RW,
    config: &ServerConfig,
) -> Result<HandshakeResult>
where
    RW: AsyncBufRead + AsyncWrite + Unpin,
{
    // 1+2. 读请求行 + headers；协议格式错 → **断链不回响应**（Go
    // `http.ReadRequest` 失败 → `Process` 直接 return error → 连接关闭，Go 不写
    // 400）；EOF（客户端正常关闭）同样直接断。
    let (method, target, http_version, headers) = match read_request_head(stream).await {
        Ok(head) => head,
        Err(e) => return Err(e),
    };

    // 3. 认证（如配置了 accounts）。通过后保留用户名，身份随会话进 dispatch
    // （Go `inbound.User.Email = user`，server.go:127）。
    let mut user = None;
    if !config.accounts.is_empty() {
        let authenticated = headers
            .get("proxy-authorization")
            .and_then(|vals| vals.first())
            .and_then(|v| parse_basic_auth(v))
            .filter(|(name, pass)| config.has_account(name, pass))
            .map(|(name, _)| name);
        let Some(name) = authenticated else {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n")
                .await?;
            return Err(HttpProxyError::AuthFailed(
                "invalid or missing Proxy-Authorization".into(),
            ));
        };
        user = Some(name);
    }

    // 4. 解析 dest（Go `Process`：`defaultPort = 80`，`strings.EqualFold(URL.Scheme, "https")` →
    //    443；`host = request.Host`，而 `http.ReadRequest` 令 `request.Host` = 绝对 URI 的 host
    //    优先、其次 Host 头——即 **URL 的 host 决定路由**，客户端给的 Host 头不参与选路（重复 Host
    //    已在读头阶段拒收））。
    let default_port =
        if target.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://")) {
            443
        } else {
            80
        };
    // 4.5 透明代理检查（对应 Go handlePlainHTTP proxy/http/server.go:209：
    // `!AllowTransparent && request.URL.Host == ""` → 400 Bad Request）。
    // target 非绝对 URI（无 scheme）等价 Go `request.URL.Host == ""`。
    //
    // **先于 dest 解析**（bd 0snlt）：Go 侧 `ParseHost("")` 不报错，缺 Host 头的
    // origin-form 请求一路走到 handlePlainHTTP 才回 400；Rust 的 host 解析对空 host
    // 直接报错 → 退化成静默断链（方向与 Go 相反）。条件与 Go 等价，故把 400 判定
    // 提到解析之前即可两侧对齐。
    if !method.eq_ignore_ascii_case("CONNECT")
        && !config.allow_transparent
        && !target.contains("://")
    {
        stream.write_all(RESPONSE_BAD_REQUEST).await?;
        return Err(HttpProxyError::InvalidRequest(
            "origin-form request target requires allowTransparent".into(),
        ));
    }

    let dest = if method.eq_ignore_ascii_case("CONNECT") {
        // CONNECT 的 target 是 authority-form：`http.ReadRequest` 把它包成
        // `http://host:port` 再剥掉 scheme → URL.Host = authority → 同一条规则。
        // `user:pass@` 归 URL.User（net/url `parseAuthority` 按 LastIndex('@') 切），
        // 路由只认 `@` 之后——不剥会让 `user:pass@h:443` 命中 too-many-colons 断链，
        // 而 Go 能通（GH #520）。
        let authority = target.rsplit_once('@').map_or(target.as_str(), |(_, host)| host);
        parse_host_port(authority, default_port)?
    } else {
        let host = resolve_request_host(&target, &headers)
            .ok_or_else(|| HttpProxyError::Protocol("missing Host header".into()))?;
        parse_host_port(&host, default_port)?
    };

    // 5. 回 200（CONNECT）
    if method.eq_ignore_ascii_case("CONNECT") {
        stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    }

    Ok(HandshakeResult { dest, method, target, http_version, headers, user })
}

/// 读请求行 + headers（握手第 1-2 步）。
///
/// 返回 (method 大写, target, 请求行版本, headers)；EOF/超长/畸形请求行/畸形 header
/// 统一报 [`HttpProxyError::Protocol`]（或 [`HttpProxyError::Io`]），**不回任何响应**
/// ——对齐 Go `http.ReadRequest` 失败后 `Process` 直接断链（`proxy/http/server.go:116`）。
async fn read_request_head<RW>(
    stream: &mut RW,
) -> Result<(String, String, HttpVersion, HashMap<String, Vec<String>>)>
where
    RW: AsyncBufRead + Unpin,
{
    // 读请求行（严格三段，见 [`parse_request_line`]）
    let request_line = read_http_line(stream).await?;
    let (method, target, version_token) = parse_request_line(&request_line)?;
    // Go `net/url` `parse`（url.go:517）：URL 里出现 CTL 字节（<0x20 或 0x7f）直接
    // `invalid control character in URL`。控制字符会被原样写进上游请求行 = 请求注入面。
    if target.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return Err(HttpProxyError::Protocol(format!(
            "invalid control character in request target: {target:?}"
        )));
    }
    // Go `net/http.ReadRequest` 保留方法原大小写；CONNECT 判定走
    // `strings.EqualFold`（Go `proxy/http/server.go:155`），序列化用原 token。
    let method = method.to_string();
    let http_version = parse_http_version(version_token);
    let target = target.to_string();

    // 读 headers：总字节预算 [`MAX_HTTP_HEAD_BYTES`]（Go 侧无行数/行长上限，见该常量）。
    // 行首空格/制表符是 obs-fold 续行，按 Go `textproto.readContinuedLineSlice`
    // 折进上一头的值（H21 两侧一致面）。
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    // Latin-1 解码后 char 数 = 原始字节数，预算按字节计（Go 侧同）。
    let mut head_bytes = request_line.chars().count() + 2;
    let mut last_name: Option<String> = None;
    loop {
        let line = read_http_line(stream).await?;
        head_bytes += line.chars().count() + 2;
        if head_bytes > MAX_HTTP_HEAD_BYTES {
            return Err(HttpProxyError::Protocol(format!(
                "http request head exceeds {MAX_HTTP_HEAD_BYTES} bytes"
            )));
        }
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            // 首行即续行 → Go `textproto` 报 "malformed MIME header initial line"
            let Some(name) = last_name.as_ref() else {
                return Err(HttpProxyError::Protocol(format!(
                    "malformed MIME header initial line: {line:?}"
                )));
            };
            // 续行字节与普通值同一校验器（Go 把续行折进值后逐字节判
            // `validHeaderValueByte`）：NUL/CTL 不得借 obs-fold 混入值（GH #527）。
            if !header_value_is_valid(&line) {
                return Err(HttpProxyError::Protocol(format!(
                    "malformed MIME header line: {line:?}"
                )));
            }
            if let Some(value) = headers.get_mut(name).and_then(|values| values.last_mut()) {
                value.push(' ');
                value.push_str(trim_ows(&line));
            }
            continue;
        }
        let (name, value) = parse_header_line(&line)?;
        let name = trim_ows(name).to_ascii_lowercase();
        headers.entry(name.clone()).or_default().push(trim_ows(value).to_string());
        last_name = Some(name);
    }
    // Go `http.ReadRequest`（net/http/request.go:1138）：多个 Host 头 → 报
    // "too many Host headers" → ReadRequest 失败 → 上层断链（不回响应）。
    // 重复 Host 是请求走私面（首个 Host 决定路由、第二个到达上游），必须拒。
    if headers.get("host").is_some_and(|values| values.len() > 1) {
        return Err(HttpProxyError::Protocol("too many Host headers".into()));
    }
    // Go 的 `http.ReadRequest` 内部就跑 `readTransfer`→`fixLength`：Content-Length
    // 非纯十进制 / 超 i64::MAX / 多值不一致都让 ReadRequest 失败 → `Process` 断链
    // 且**不回响应**。Rust 旧序把 CL 校验留在 handle_plain_http，于是
    // 「origin-form + 坏 CL」会先命中 4.5 的 400——与 Go 方向相反（bd 0snlt）。
    // 校验点前移到读头阶段后两侧一致：坏 CL 一律静默断链。
    parse_content_length(&headers)?;
    Ok((method, target, http_version, headers))
}

/// 请求头（请求行 + 全部 header 行）总字节上限。
///
/// Go `http.ReadRequest` 是手工调用，不套 `http.Server` 的 `MaxHeaderBytes`——`ReadMIMEHeader`
/// 的预算参数是 `math.MaxInt64`（`net/textproto/reader.go:512-514`，调用点
/// `net/http/request.go:1133`），实测 Go 接受 16KB 级请求行/头行与 200 个 header
/// （H08/H17/H18）。本实现保留 1MB 上限：即 Go `net/http.DefaultMaxHeaderBytes`
/// 的服务端默认值，作「真实流量绝不会触及、又不让单连接无界吃内存」的界。
const MAX_HTTP_HEAD_BYTES: usize = 1024 * 1024;

/// 读一行 HTTP header（到 `\n`，返回不含行尾 `\r\n` / 裸 `\n` 的内容）。
///
/// 对齐 Go `net/textproto.readLineSlice`：以 `\n` 断行（**裸 LF 合法**，RFC 7230
/// §3.5 容忍），仅在行尾剥一个 `\r`，行内 CR 原样保留。
/// 按**块**读底层（Go `bufio.NewReaderSize(..., buf.Size)` = 8KB 语义）：`fill_buf`
/// 一次拿满调用方 `BufReader` 的内部缓冲，在块内切行、只 `consume` 到行尾——行后
/// 多余字节留在 reader 里，请求 body / 下一请求 / CONNECT 隧道数据都不丢。逐字节
/// `read` 是 1MB 头 = 100 万次 syscall（bd y5cy9），块读后同量级输入只剩 128 次调用。
async fn read_http_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut buf = Vec::with_capacity(128);
    loop {
        // 单块处理结果；`available` 借用在本作用域内结束，之后才能 `consume`。
        let step = {
            let available = reader.fill_buf().await.map_err(HttpProxyError::Io)?;
            if available.is_empty() {
                LineStep::Eof
            } else if let Some(end) = available.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&available[..end]);
                LineStep::Done(end + 1)
            } else {
                buf.extend_from_slice(available);
                LineStep::More(available.len())
            }
        };
        match step {
            LineStep::Done(n) => {
                reader.consume(n);
                break;
            },
            LineStep::More(n) => {
                reader.consume(n);
                if buf.len() > MAX_HTTP_HEAD_BYTES {
                    return Err(HttpProxyError::Protocol(format!(
                        "http header line exceeds {MAX_HTTP_HEAD_BYTES} bytes"
                    )));
                }
            },
            LineStep::Eof => {
                if buf.is_empty() {
                    // 客户端正常关闭（EOF）不是协议错误：走 Io/UnexpectedEof，
                    // 上层不回 400 直接断链（读头中途断仍走 malformed → 400）
                    return Err(HttpProxyError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "connection closed before request",
                    )));
                }
                break;
            },
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    // 头行按字节透传（Go 不解 UTF-8，≥0x80 原始字节合法，H06）：Latin-1 逐字节
    // 1:1 映射，写回上游/客户端时经 [`latin1_encode`] 原样还原（bd t3lzr）。
    Ok(latin1_decode(&buf))
}

/// [`read_http_line`] 单次 `fill_buf` 的处理结果：命中行尾（消费 n 字节）/ 未命中 / EOF。
enum LineStep {
    Done(usize),
    More(usize),
    Eof,
}

/// 请求行三段切分（对齐 Go `net/http/request.go:1027` `parseRequestLine` +
/// `validMethod` + `ParseHTTPVersion`）。
///
/// 单空格两次 `Cut`：多空格、尾空格、URI 内空格都会把余量留进第三段而版本非法
/// （Go 实测日志 `malformed HTTP version " HTTP/1.1"` / `"HTTP/1.1 "` /
/// `"b HTTP/1.1"`），即 Rust 原实现用 `split_whitespace` 是过宽面（请求走私）。
fn parse_request_line(line: &str) -> Result<(&str, &str, &str)> {
    let malformed = || HttpProxyError::Protocol(format!("malformed request line: {line:?}"));
    let (method, rest) = line.split_once(' ').ok_or_else(malformed)?;
    let (target, version) = rest.split_once(' ').ok_or_else(malformed)?;
    let method_ok = !method.is_empty() && method.bytes().all(is_tchar);
    if !method_ok || target.is_empty() || !is_http_version_token(version) {
        return Err(malformed());
    }
    Ok((method, target, version))
}

/// RFC 7230 `tchar`（Go `validHeaderFieldByte` / `isToken`）。
pub(crate) fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Go `net/http.ParseHTTPVersion`（request.go:817）：`HTTP/1.1`/`HTTP/1.0` 之外只认
/// **恰好 8 字节**的 `HTTP/<digit>.<digit>`——`HTTP/9.9` 合法（H12 两侧一致），
/// `HTTP/1.1 ` 非法。
fn is_http_version_token(version: &str) -> bool {
    let b = version.as_bytes();
    b.len() == 8
        && &b[..5] == b"HTTP/"
        && b[5].is_ascii_digit()
        && b[6] == b'.'
        && b[7].is_ascii_digit()
}

/// Go `http.ReadResponse` 的状态码规则：第二段必须**恰好 3 个字符**且
/// `strconv.Atoi` 可解析为非负（⇒ 3 位十进制，或 `+` 加 2 位；`020` → 20）。
fn parse_status_code(token: &str) -> Option<u16> {
    if token.len() != 3 {
        return None;
    }
    let digits = token.strip_prefix('+').unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u16>().ok()
}

/// 解析完整状态行（Go `http.ReadResponse` / `ParseHTTPVersion` 语义）：
/// `HTTP/<d>.<d> SP 3 位状态码 [SP reason]`。首个空格切 proto/status，status
/// 左剥空格后取到下一个空格为状态码；reason 原样保留、不参与 token 判定。
/// 返回 `(状态码, 归一化状态行)`——归一化即 Go `response.Write` 的
/// `Proto + " " + Status`（单空格分隔，保留 reason 内部空格）。
fn parse_status_line(line: &str) -> std::result::Result<(u16, String), String> {
    let Some((proto, rest)) = line.split_once(' ') else {
        return Err(format!("malformed HTTP response status line: {line:?}"));
    };
    let status = rest.trim_start_matches(' ');
    let code_token = status.split(' ').next().unwrap_or_default();
    let code = parse_status_code(code_token)
        .ok_or_else(|| format!("malformed HTTP status code: {code_token:?}"))?;
    if !is_http_version_token(proto) {
        return Err(format!("malformed HTTP version: {proto:?}"));
    }
    Ok((code, format!("{proto} {status}")))
}

/// Go `validHeaderValueByte`：HTAB / SP / VCHAR / obs-text(≥0x80) 合法，
/// 其余 CTL（含 CR/LF/NUL）与 DEL 非法。
pub(crate) fn header_value_is_valid(value: &str) -> bool {
    !value.bytes().any(|c| c != b'\t' && (c < 0x20 || c == 0x7f))
}

/// 解析一行 header（对齐 Go `net/textproto/reader.go:544-560` `readMIMEHeader`）。
///
/// 缺冒号 / 空头名 / 头名含 tchar 与空格之外字节 / 值含 CTL → 协议错误。原实现
/// `if let Some((k, v)) = line.split_once(':')` 把这类行**静默丢弃**——无日志、无拒绝，
/// 是走私面（H19/H20）。头名里的空格是 Go 的刻意容忍（go.dev/issue/34540，H16 实测 200）。
fn parse_header_line(line: &str) -> Result<(&str, &str)> {
    let malformed = || HttpProxyError::Protocol(format!("malformed MIME header line: {line:?}"));
    let (name, value) = line.split_once(':').ok_or_else(malformed)?;
    if name.is_empty() || !name.bytes().all(|c| is_tchar(c) || c == b' ') {
        return Err(malformed());
    }
    if !header_value_is_valid(value) {
        return Err(malformed());
    }
    Ok((name, value))
}

/// [`parse_response_head_block`] 的解析结果：`(归一化状态行, 状态码, headers)`。
pub type ParsedResponseHead = (String, u16, HashMap<String, Vec<String>>);

/// 解析完整响应头块（状态行 + header 行；**不含**结尾空行），返回
/// `(归一化状态行, 状态码, headers)`。Go `textproto.readMIMEHeader` 严格度：
/// 状态行按 `parse_status_line`（版本 token + 恰好 3 位状态码），obs-fold 折进
/// 上一头的值，缺冒号/空头名/控制字节整块拒绝。
///
/// 入站响应读、出站 CONNECT 校验与 `xray-core` 内联 plain HTTP 转发共用同一份
/// 语法——三处解析严格度不得分叉（GH #614/#624/#628）。
pub fn parse_response_head_block(text: &str) -> std::result::Result<ParsedResponseHead, String> {
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let (code, normalized) = parse_status_line(status_line)?;
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut last_name: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // Go `textproto.readMIMEHeader`：行首 SP/HTAB 是续行，折进上一头的值。
        // 首行即续行 → "malformed MIME header initial line"。
        if line.starts_with([' ', '\t']) {
            let Some(name) = last_name.as_ref() else {
                return Err(format!("malformed MIME header initial line: {line:?}"));
            };
            if !header_value_is_valid(line) {
                return Err(format!("malformed MIME header line: {line:?}"));
            }
            if let Some(value) = headers.get_mut(name).and_then(|values| values.last_mut()) {
                value.push(' ');
                value.push_str(trim_ows(line));
            }
            continue;
        }
        let (name, value) = parse_header_line(line).map_err(|e| e.to_string())?;
        let name = trim_ows(name).to_ascii_lowercase();
        headers.entry(name.clone()).or_default().push(trim_ows(value).to_string());
        last_name = Some(name);
    }
    Ok((normalized, code, headers))
}

/// Go `net.SplitHostPort` 的失败分类（`ParseHost` 只对「missing port」回退）。
enum SplitHostPortError {
    /// "missing port in address"：Go `ParseHost` 回退「整串作为 host + 默认端口」。
    MissingPort,
    /// 其余失败（too many colons / missing ']' / unexpected bracket）：整条拒绝。
    Other,
}

/// Go `net.SplitHostPort`（`net/ipsock.go`）：按**最后一个** `:` 切分。
///
/// host/port 用 Latin-1 字节承载——Go 全程按字节处理，非 ASCII 字节不能按
/// UTF-8 索引切（会切在字符中间）。
fn split_host_port(host_port: &str) -> std::result::Result<(String, String), SplitHostPortError> {
    let bytes = latin1_encode(host_port);
    let Some(colon) = bytes.iter().rposition(|&b| b == b':') else {
        return Err(SplitHostPortError::MissingPort);
    };
    let (host, port);
    if bytes.first() == Some(&b'[') {
        let Some(end) = bytes.iter().position(|&b| b == b']') else {
            return Err(SplitHostPortError::Other);
        };
        match end + 1 {
            after if after == bytes.len() => return Err(SplitHostPortError::MissingPort),
            after if after == colon => {},
            after => {
                return Err(if bytes[after] == b':' {
                    SplitHostPortError::Other
                } else {
                    SplitHostPortError::MissingPort
                });
            },
        }
        if bytes[1..].contains(&b'[') || bytes[end + 1..].contains(&b']') {
            return Err(SplitHostPortError::Other);
        }
        host = latin1_decode(&bytes[1..end]);
        port = latin1_decode(&bytes[colon + 1..]);
    } else {
        if bytes[..colon].contains(&b':') {
            return Err(SplitHostPortError::Other);
        }
        if bytes.contains(&b'[') || bytes.contains(&b']') {
            return Err(SplitHostPortError::Other);
        }
        host = latin1_decode(&bytes[..colon]);
        port = latin1_decode(&bytes[colon + 1..]);
    }
    Ok((host, port))
}

/// Go `strconv.Atoi` + `net.Port`（uint16）截断语义：`-1`→65535、`65536`→0、
/// 超出 i64 → 拒。`+80`/前导零合法，空白/非十进制 → 拒。
fn parse_port_suffix(raw: &str) -> Result<u16> {
    raw.parse::<i64>()
        .map(|port| port as u16)
        .map_err(|_| HttpProxyError::InvalidRequest(format!("invalid port: {raw:?}")))
}

/// 解析 `host:port` 字符串为 [`Destination`]。无端口时用 `default_port`。
///
/// 对齐 Go Xray `http_proto.ParseHost`：默认端口由调用方给（CONNECT authority-form
/// 无 scheme ⇒ 80）；显式端口非法**整条拒绝**（不再把整串降级成域名）；无方括号的
/// IPv6（`::1:443`）按 Go `SplitHostPort` 的 too-many-colons 拒绝。
fn parse_host_port(host_port: &str, default_port: u16) -> Result<Destination> {
    let (host, raw_port) = match split_host_port(host_port) {
        Ok(split) => split,
        Err(SplitHostPortError::MissingPort) => {
            // Go `ParseHost`：SplitHostPort 报 missing port → host = 原始整串。
            let address = parse_host_to_address(host_port)?;
            return Ok(Destination::tcp(address, Port::new(default_port)));
        },
        Err(SplitHostPortError::Other) => {
            return Err(HttpProxyError::InvalidRequest(format!(
                "invalid host:port authority: {host_port:?}"
            )));
        },
    };
    let port = if raw_port.is_empty() { default_port } else { parse_port_suffix(&raw_port)? };
    Ok(Destination::tcp(parse_host_to_address(&host)?, Port::new(port)))
}

/// 把 host 字符串转换为 [`Address`]（Go `net.ParseAddress` 语义）。
///
/// 成对 `[...]` 先剥括号（`[::1]` → IPv6）；未成对括号原样留作域名
/// （Go 侧 `[::1]x` 是 Domain）。IP → Domain 顺序与 Go 一致。
fn parse_host_to_address(host: &str) -> Result<Address> {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Address::IPv4(ip));
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Ok(Address::IPv6(ip));
    }
    if host.is_empty() {
        return Err(HttpProxyError::InvalidRequest("empty host".into()));
    }
    Ok(Address::Domain(host.to_string()))
}

/// 解析 `Proxy-Authorization: Basic <base64>` header 值为 (username, password)。
///
/// 对应 Go `parseBasicAuth`。返回 `None` 表示格式不合法。
fn parse_basic_auth(header_value: &str) -> Option<(String, String)> {
    const PREFIX: &str = "Basic ";
    let rest = header_value.strip_prefix(PREFIX)?;
    let decoded = base64_decode(rest)?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let sep = decoded_str.find(':')?;
    Some((decoded_str[..sep].to_string(), decoded_str[sep + 1..].to_string()))
}

/// 手写 base64 解码，语义对齐 Go `base64.StdEncoding.DecodeString`（GH #623）。
///
/// udf 为什么不适用：`std_ext::encode::base64_decode` 是 RFC 4648 规范语义（收
/// no-pad、拒非规范尾位、拒 `\r\n`），与 Go `StdEncoding` 非 strict 语义三处相反
/// ——直接用会把 Go 接受的凭据判成 407。Go 兼容语义属 Xray 语义（CLAUDE.md
/// §3.5.1），不上浮 udf，归最近消费方。主仓其余 base64 用点（`base64` crate 的
/// `STANDARD` engine）同样不是 Go 语义，无可直接复用件。
///
/// Go 非 strict 模式的确切规则（`encoding/base64` `decodeQuantum`）：
/// - `\r`/`\n` 在任意位置跳过；
/// - padding 必需且只在末尾：`j==2` 的第一个 `=` 后必须再来一个 `=`（跳换行）， `j==3` 的单个 `=`
///   合法；padding 之后只剩换行，否则 trailing garbage；
/// - 缺 padding 的 1/2/3 字符尾段一律拒；多余/四元组内 padding 拒；
/// - 非 strict：末段零填充位非零也接受（与 Go 一致，勿加 strict 校验）。
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let src = input.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 4 * 3);
    let mut si = 0;
    loop {
        let mut quantum = [0u8; 4];
        let mut dlen = 4;
        let mut j = 0;
        while j < 4 {
            let Some(&byte) = src.get(si) else {
                // 无 padding 收尾：只有四元组边界（j==0）是合法结束。
                return if j == 0 { Some(out) } else { None };
            };
            si += 1;
            if let Some(value) = TABLE.iter().position(|&t| t == byte) {
                quantum[j] = value as u8;
                j += 1;
                continue;
            }
            if byte == b'\r' || byte == b'\n' {
                continue;
            }
            if byte != b'=' {
                return None;
            }
            match j {
                0 | 1 => return None,
                2 => {
                    // 第一个 '=' 后必须再有一个 '='（Go 允许中间夹换行）。
                    while matches!(src.get(si), Some(b'\r' | b'\n')) {
                        si += 1;
                    }
                    if src.get(si) != Some(&b'=') {
                        return None;
                    }
                    si += 1;
                },
                _ => {},
            }
            while matches!(src.get(si), Some(b'\r' | b'\n')) {
                si += 1;
            }
            if si < src.len() {
                return None; // trailing garbage
            }
            dlen = j;
            break;
        }
        let val = u32::from(quantum[0]) << 18
            | u32::from(quantum[1]) << 12
            | u32::from(quantum[2]) << 6
            | u32::from(quantum[3]);
        out.push((val >> 16) as u8);
        if dlen > 2 {
            out.push((val >> 8) as u8);
        }
        if dlen > 3 {
            out.push(val as u8);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    use super::*;

    // ===== base64 / parse_host_port 纯函数测试 =====

    #[test]
    fn base64_decode_vectors() {
        assert_eq!(base64_decode("dXNlcjpwYXNz"), Some(b"user:pass".to_vec()));
        assert_eq!(base64_decode("YWJjZA=="), Some(b"abcd".to_vec()));
        assert_eq!(base64_decode(""), Some(vec![]));
        assert_eq!(base64_decode("!!!"), None);
        // GH #623：与 Go 1.27 `base64.StdEncoding.DecodeString` 实测逐条对齐
        // （D:/tmp/goprobe）。padding 1/2/3 字节、换行容忍、tail bits 非 strict。
        assert_eq!(base64_decode("YQ=="), Some(b"a".to_vec()));
        assert_eq!(base64_decode("AB=="), Some(vec![0x00]));
        assert_eq!(base64_decode("ABC="), Some(vec![0x00, 0x10]));
        assert_eq!(base64_decode("dXNlcjpwYXN="), Some(b"user:pas".to_vec()));
        assert_eq!(base64_decode("YWJjZA==\r\n"), Some(b"abcd".to_vec()));
        assert_eq!(base64_decode("YWJj\r\nZA=="), Some(b"abcd".to_vec()));
        // Go 拒绝：缺 padding、多余 padding、四元组内 padding、尾段 1 字符、trailing garbage
        for bad in [
            "YWJjZA=",
            "YWJjZA",
            "YWJjZ===",
            "YWJjZA===",
            "YW=j=",
            "YWJjZA ==",
            "dXNlcjpwYXNz====",
            "dXNlcjpwYXNz=",
            "====",
            "aGVsbG8",
            "aGVsbG8===",
            "YWJjZA==YWJjZA==",
            "YQ=",
            "YQ",
        ] {
            assert!(base64_decode(bad).is_none(), "{bad:?} must be rejected like Go");
        }
    }

    #[test]
    fn parse_basic_auth_roundtrip() {
        let (u, p) = parse_basic_auth("Basic dXNlcjpwYXNz").unwrap();
        assert_eq!(u, "user");
        assert_eq!(p, "pass");
        assert!(parse_basic_auth("basic xyz").is_none());
        assert!(parse_basic_auth("Basic bm9jb2xvbg==").is_none()); // no colon
    }

    #[test]
    fn parse_host_port_variants() {
        let d = parse_host_port("example.com:443", 80).unwrap();
        assert_eq!(d.port().value(), 443);

        let d = parse_host_port("example.com", 8080).unwrap();
        assert_eq!(d.port().value(), 8080);

        let d = parse_host_port("1.2.3.4:80", 443).unwrap();
        assert!(matches!(d.address(), Address::IPv4(_)));
        assert_eq!(d.port().value(), 80);

        let d = parse_host_port("[::1]:443", 80).unwrap();
        assert!(matches!(d.address(), Address::IPv6(_)));
        assert_eq!(d.port().value(), 443);

        assert!(parse_host_port("", 80).is_err());
    }

    /// GH #520：与 Go 1.27 + Xray v26.11.9 `http_proto.ParseHost` 实测逐条对齐
    /// （D:/tmp/goprobe）。空端口走默认；显式端口按 `Atoi` + uint16 截断；
    /// 非法端口整条拒；无方括号 IPv6 按 too-many-colons 拒。
    #[test]
    fn parse_host_port_matches_go_parse_host() {
        let port = |authority: &str, default_port: u16| {
            parse_host_port(authority, default_port).unwrap().port().value()
        };
        assert_eq!(port("example.com:", 8080), 8080, "Go: empty port -> default");
        assert_eq!(port("example.com:+80", 1), 80, "Go Atoi accepts leading '+'");
        assert_eq!(port("example.com:00080", 1), 80);
        assert_eq!(port("example.com:-1", 1), 65535, "Go: Atoi(-1) -> Port(uint16) -1");
        assert_eq!(port("example.com:65536", 1), 0, "Go: Port(uint16) truncates");

        for bad in [
            "example.com:abc",
            "example.com: 80",
            "example.com:99999999999999999999",
            "example.com:80:90",
            "::1",
            "::1:443",
            "[::1]:abc",
            "user:pass@example.com:443",
        ] {
            assert!(parse_host_port(bad, 80).is_err(), "{bad:?} must be rejected like Go");
        }

        // Go `ParseAddress`：成对括号剥掉（[::1] → IPv6），未成对留作 Domain。
        let d = parse_host_port("[::1]", 80).unwrap();
        assert!(matches!(d.address(), Address::IPv6(_)), "port-less bracketed IPv6 stays IPv6");
        let d = parse_host_port("[::1]x", 80).unwrap();
        assert!(matches!(d.address(), Address::Domain(_)), "Go keeps '[::1]x' as a domain");
    }

    // ===== plain HTTP 转发辅助函数测试 =====

    #[test]
    fn extract_url_host_variants() {
        assert_eq!(extract_url_host("http://example.com/path"), Some("example.com"));
        assert_eq!(extract_url_host("https://example.com:8443/"), Some("example.com:8443"));
        assert_eq!(extract_url_host("http://example.com"), Some("example.com"));
        // origin-form / authority-form 无绝对 URI host（等价 Go request.URL.Host == ""）
        assert_eq!(extract_url_host("/path?q=1"), None);
        assert_eq!(extract_url_host("example.com:8080"), None);
        assert_eq!(extract_url_host("http:///path"), None);
    }

    #[test]
    fn parse_content_length_variants() {
        let mut h: HashMap<String, Vec<String>> = HashMap::new();
        assert_eq!(parse_content_length(&h).unwrap(), None);
        h.insert("content-length".into(), vec!["123".into()]);
        assert_eq!(parse_content_length(&h).unwrap(), Some(123));
        h.insert("content-length".into(), vec![" 456 ".into()]);
        assert_eq!(parse_content_length(&h).unwrap(), Some(456));
        h.insert("content-length".into(), vec!["abc".into()]);
        assert!(parse_content_length(&h).is_err(), "malformed value must error");
        h.insert("content-length".into(), vec!["-1".into()]);
        assert!(parse_content_length(&h).is_err(), "negative must error");
        // 重复字段（GH #606 的 TE+CL 组合面）：同值折叠接受（Go `fixLength`
        // dedupe），冲突值拒绝——Go 实测断链。
        h.insert("content-length".into(), vec!["7".into(), "7".into()]);
        assert_eq!(parse_content_length(&h).unwrap(), Some(7));
        h.insert("content-length".into(), vec!["7".into(), "8".into()]);
        assert!(parse_content_length(&h).is_err(), "conflicting values must error");
    }

    #[test]
    fn request_keep_alive_detection() {
        let mut h: HashMap<String, Vec<String>> = HashMap::new();
        assert!(!request_keep_alive(&h));
        h.insert("proxy-connection".into(), vec!["Keep-Alive".into()]);
        assert!(request_keep_alive(&h), "case-insensitive");
        h.insert("proxy-connection".into(), vec![" keep-alive ".into()]);
        assert!(request_keep_alive(&h), "trimmed");
        h.insert("proxy-connection".into(), vec!["close".into()]);
        assert!(!request_keep_alive(&h));
    }

    #[test]
    fn serialize_go_response_head_keep_alive_branch_matches_go_bytes() {
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        headers.insert("content-type".into(), vec!["text/plain".into()]);
        headers.insert("content-length".into(), vec!["17".into()]);
        headers.insert("connection".into(), vec!["close".into()]); // hop-by-hop，必被移除
        let out = String::from_utf8(serialize_go_response_head(
            "HTTP/1.1 200 OK",
            200,
            &headers,
            Some(17),
            false,
        ))
        .unwrap();
        // Go v26.10.17 实测布局：Content-Length 由 transferWriter 先写，其余头
        // canonical + 排序（Header.WriteSubset），keep-alive 三头参与排序。
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\n\
             Content-Length: 17\r\n\
             Connection: keep-alive\r\n\
             Content-Type: text/plain\r\n\
             Keep-Alive: timeout=60\r\n\
             Proxy-Connection: keep-alive\r\n\r\n"
        );
    }

    #[test]
    fn serialize_go_response_head_close_branch_matches_go_bytes() {
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        headers.insert("content-type".into(), vec!["text/plain".into()]);
        let out = String::from_utf8(serialize_go_response_head(
            "HTTP/1.1 200 OK",
            200,
            &headers,
            None,
            false,
        ))
        .unwrap();
        assert_eq!(out, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n");
    }

    #[test]
    fn serialize_go_response_head_chunked_matches_go_bytes() {
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        headers.insert("transfer-encoding".into(), vec!["chunked".into()]);
        let out = String::from_utf8(serialize_go_response_head(
            "HTTP/1.1 200 OK",
            200,
            &headers,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
    }

    // ===== TCP 端到端 handshake 测试 =====

    /// 简化 helper：bind TCP listener, client 发请求字节, server 跑 handshake, 返回 (response_str,
    /// result)
    async fn tcp_handshake(
        request: &[u8],
        config: ServerConfig,
    ) -> (String, std::result::Result<HandshakeResult, HttpProxyError>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = xray_common::testing::spawn("tcp-handshake-accept", async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            http_server_handshake(&mut stream, &config).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        client.flush().await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut response = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_millis(100), client.read(&mut response))
            .await
            .map(|r| r.unwrap_or(0))
            .unwrap_or(0);
        response.truncate(n);

        let result = server.await.unwrap();
        (String::from_utf8_lossy(&response).to_string(), result)
    }

    #[tokio::test]
    async fn handshake_connect_no_auth_200() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "CONNECT");
        assert_eq!(hs.dest.port().value(), 443);
        assert!(resp.contains("200"), "got: {resp}");
    }

    #[tokio::test]
    async fn handshake_connect_valid_auth_200() {
        let req =
            b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
        let mut cfg = ServerConfig::default();
        cfg.accounts.insert("user".into(), "pass".into());
        let (resp, result) = tcp_handshake(req, cfg).await;
        result.unwrap();
        assert!(resp.contains("200"), "got: {resp}");
    }

    #[tokio::test]
    async fn handshake_connect_invalid_auth_407() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n";
        let mut cfg = ServerConfig::default();
        cfg.accounts.insert("user".into(), "pass".into());
        let (resp, result) = tcp_handshake(req, cfg).await;
        assert!(result.is_err());
        assert!(resp.contains("407"), "got: {resp}");
        assert!(resp.contains("Proxy-Authenticate"));
    }

    /// GH #617：认证通过的用户名随握手结果返回（Go `inbound.User.Email = user`），
    /// 两个账号各自取出自己的名字 = 身份不是连接间共享态。
    #[tokio::test]
    async fn handshake_returns_authenticated_username() {
        let mut cfg = ServerConfig::default();
        cfg.accounts.insert("alice".into(), "a".into());
        cfg.accounts.insert("bob".into(), "b".into());
        for (auth, user) in [("YWxpY2U6YQ==", "alice"), ("Ym9iOmI=", "bob")] {
            let request = format!(
                "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            );
            let (_, result) = tcp_handshake(request.as_bytes(), cfg.clone()).await;
            assert_eq!(result.unwrap().user.as_deref(), Some(user));
        }
    }

    /// GH #617：未配置 accounts 的匿名连接不装载身份。
    #[tokio::test]
    async fn handshake_anonymous_has_no_user() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert_eq!(result.unwrap().user, None);
    }

    /// GH #617：认证失败是显式 AuthFailed（407 已写出），不返回任何握手结果。
    #[tokio::test]
    async fn handshake_invalid_auth_is_auth_failed() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n";
        let mut cfg = ServerConfig::default();
        cfg.accounts.insert("user".into(), "pass".into());
        let (_, result) = tcp_handshake(req, cfg).await;
        assert!(matches!(result, Err(HttpProxyError::AuthFailed(_))));
    }

    #[tokio::test]
    async fn handshake_rejects_oversized_head() {
        // 请求头总字节 > MAX_HTTP_HEAD_BYTES（Go DefaultMaxHeaderBytes）→ 拒绝。
        // 单看行长没有独立上限：Go 走 http.ReadRequest 时无任何行长/行数闸
        // （net/textproto/reader.go:511 预算 = math.MaxInt64），故只用总量兜底。
        let mut req = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        for i in 0..96 {
            req.extend_from_slice(format!("X-Pad-{i}: ").as_bytes());
            req.extend(std::iter::repeat_n(b'a', 12 * 1024));
            req.extend_from_slice(b"\r\n");
        }
        req.extend_from_slice(b"\r\n");
        assert!(req.len() > MAX_HTTP_HEAD_BYTES);
        let (_, result) = tcp_handshake(&req, ServerConfig::default()).await;
        assert!(result.is_err(), "request head over budget must be rejected");
    }

    #[tokio::test]
    async fn handshake_accepts_many_header_lines() {
        // 200 个 header 行（H18）Go 照收——行数不再有闸，只受总预算约束。
        let mut req = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        for i in 0..200 {
            req.extend_from_slice(format!("X-Pad-{i}: v\r\n").as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        let (_, result) = tcp_handshake(&req, ServerConfig::default()).await;
        assert!(result.is_ok(), "200 header lines must be accepted: {result:?}");
    }

    #[test]
    fn parse_request_line_strict_single_space() {
        // Go parseRequestLine + ParseHTTPVersion：单空格两次切分 + 8 字节版本段
        assert!(parse_request_line("GET http://h/cl HTTP/1.1").is_ok());
        assert!(parse_request_line("GET http://h/cl HTTP/9.9").is_ok());
        assert!(parse_request_line("GET  http://h/cl HTTP/1.1").is_err()); // H03
        assert!(parse_request_line("GET http://h/cl  HTTP/1.1").is_err()); // H04
        assert!(parse_request_line("GET http://h/cl HTTP/1.1 ").is_err()); // H05
        assert!(parse_request_line("GET http://h/a b HTTP/1.1").is_err()); // H13
        assert!(parse_request_line("GET http://h/cl").is_err()); // H02
        assert!(parse_request_line("GET  HTTP/1.1").is_err()); // 空 target
    }

    #[test]
    fn parse_header_line_rejects_malformed() {
        assert!(parse_header_line("BadHeader").is_err()); // H19：无冒号
        assert!(parse_header_line(": v").is_err()); // H20：空头名
        assert!(parse_header_line("X: a\x01b").is_err()); // 值含 CTL
        assert!(parse_header_line("Ho st: x").is_ok()); // H16：Go 刻意容忍名字里的空格
        assert_eq!(parse_header_line("Host: a:b").unwrap(), ("Host", " a:b")); // 值内冒号
    }

    #[test]
    fn extract_url_host_strips_userinfo() {
        // H30：Go net/url parseAuthority 按 LastIndex('@') 切
        assert_eq!(extract_url_host("http://user:pass@127.0.0.1:8080/cl"), Some("127.0.0.1:8080"));
        assert_eq!(extract_url_host("http://user@h/p"), Some("h"));
        assert_eq!(extract_url_host("http://h/p"), Some("h"));
    }

    #[tokio::test]
    async fn handshake_accepts_bare_lf() {
        // H15：裸 LF 断行（Go textproto.ReadLineSlice 只认 '\n'）必须立即正常解析
        let req = b"GET http://example.com/path HTTP/1.1\nHost: example.com\n\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "GET");
        assert_eq!(hs.target, "http://example.com/path");
        assert_eq!(hs.headers.get("host").unwrap()[0], "example.com");
    }

    #[tokio::test]
    async fn handshake_folds_obs_fold_continuation() {
        // H21：行首空格是续行，折进上一头的值（Go readContinuedLineSlice）
        let req =
            b"GET http://example.com/p HTTP/1.1\r\nHost: example.com\r\nX-A: v\r\n more\r\n\r\n";
        let (_resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.headers.get("x-a").unwrap()[0], "v more");
    }

    /// GH #527：续行字节与普通值同校验器——CTL（如 NUL）不得借 obs-fold 混入值。
    #[tokio::test]
    async fn handshake_rejects_control_bytes_in_continuation() {
        let req =
            b"GET http://example.com/p HTTP/1.1\r\nHost: example.com\r\nX-A: v\r\n a\x00b\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err(), "control byte in obs-fold continuation must be rejected");
    }

    /// GH #527：无冒号行 / 非法字段名 / 值含 CTL 一律断链（Go ReadRequest 失败，
    /// 不回响应），不得静默丢弃后继续转发。
    #[tokio::test]
    async fn handshake_rejects_malformed_header_lines() {
        for req in [
            &b"GET http://example.com/p HTTP/1.1\r\nHost: example.com\r\nNoColonLine\r\n\r\n"[..],
            &b"GET http://example.com/p HTTP/1.1\r\nHost: example.com\r\nHo\tst: x\r\n\r\n"[..],
            &b"GET http://example.com/p HTTP/1.1\r\nHost: example.com\r\nX: a\x7fb\r\n\r\n"[..],
        ] {
            let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
            assert!(result.is_err(), "{req:?} must be rejected like Go");
            assert!(resp.is_empty(), "Go closes without a response: {resp:?}");
        }
    }

    /// GH #520：CONNECT authority 的 `user:pass@` 归 URL.User（Go `url.Parse`），
    /// 路由只认 `@` 之后的 host:port。
    #[tokio::test]
    async fn handshake_connect_strips_userinfo_like_go() {
        let req =
            b"CONNECT user:pass@example.com:443 HTTP/1.1\r\nHost: user:pass@example.com:443\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.dest.address().as_domain(), Some("example.com"));
        assert_eq!(hs.dest.port().value(), 443);
        assert!(resp.contains("200 Connection established"), "got: {resp}");
    }

    /// GH #520：显式非法端口整条拒绝（Go `url.Parse`/`ParseHost` 失败 → 断链无响应），
    /// 不再把 `example.com:abc` 当域名转发。
    #[tokio::test]
    async fn handshake_connect_rejects_invalid_port_like_go() {
        let req = b"CONNECT example.com:abc HTTP/1.1\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err());
        assert!(resp.is_empty(), "Go closes without a response: {resp:?}");
    }

    #[tokio::test]
    async fn handshake_rejects_leading_continuation() {
        // 首行即续行 → Go textproto "malformed MIME header initial line"
        let req = b"GET http://example.com/p HTTP/1.1\r\n Host: example.com\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err(), "leading continuation line must be rejected");
    }

    #[tokio::test]
    async fn handshake_connect_missing_auth_407() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let mut cfg = ServerConfig::default();
        cfg.accounts.insert("admin".into(), "secret".into());
        let (resp, result) = tcp_handshake(req, cfg).await;
        assert!(result.is_err());
        assert!(resp.contains("407"), "got: {resp}");
    }

    #[tokio::test]
    async fn handshake_connect_ipv4_dest() {
        let req = b"CONNECT 1.2.3.4:8080 HTTP/1.1\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert!(matches!(hs.dest.address(), Address::IPv4(_)));
        assert_eq!(hs.dest.port().value(), 8080);
    }

    #[tokio::test]
    async fn handshake_connect_ipv6_dest() {
        let req = b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert!(matches!(hs.dest.address(), Address::IPv6(_)));
        assert_eq!(hs.dest.port().value(), 443);
    }

    #[tokio::test]
    async fn handshake_connect_default_port_80() {
        // Go `net/http/request.go:1118-1130`：CONNECT 的 authority 被包成
        // `http://<authority>` 解析后**清空 scheme** → xray `Process` 的
        // `defaultPort = 80`（只有 `URL.Scheme == "https"` 才是 443）。
        let req = b"CONNECT example.com HTTP/1.1\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.dest.port().value(), 80);
    }

    #[tokio::test]
    async fn handshake_get_extracts_host_port_80() {
        let req = b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "GET");
        assert!(matches!(hs.dest.address(), Address::Domain(_)));
        assert_eq!(hs.dest.port().value(), 80);
    }

    /// GH #518：方法 token 保留原大小写（Go `ReadRequest` 语义），CONNECT 判定走
    /// `strings.EqualFold`（Go `proxy/http/server.go:155`）——小写 `connect` 同样进
    /// 隧道，`get` 不被提升成 `GET`。
    #[tokio::test]
    async fn handshake_preserves_method_case() {
        let req = b"connect example.com:443 HTTP/1.1\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "connect", "原 token 必须保留");
        assert_eq!(hs.dest.port().value(), 443, "EqualFold 判定 → 仍是 CONNECT 目标");

        let req = b"get http://example.com/p HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "get", "扩展方法不得被提升为大写");
    }

    // ===== plain HTTP proxy 辅助函数测试 =====

    #[test]
    fn extract_request_path_absolute_url() {
        assert_eq!(extract_request_path("http://example.com/path?q=1"), "/path?q=1");
        assert_eq!(extract_request_path("https://example.com/"), "/");
        assert_eq!(extract_request_path("http://example.com:8080/deep/path"), "/deep/path");
    }

    #[test]
    fn extract_request_path_no_path() {
        assert_eq!(extract_request_path("http://example.com"), "/");
        assert_eq!(extract_request_path("example.com:8080"), "/");
    }

    #[test]
    fn extract_request_path_transparent() {
        assert_eq!(extract_request_path("/index.html"), "/index.html");
        assert_eq!(extract_request_path("/"), "/");
    }

    #[test]
    fn latin1_roundtrip_preserves_every_byte() {
        // bd t3lzr：任意字节（含非法 UTF-8 序列与合法 UTF-8 多字节序列）必须 1:1 往返
        for raw in [
            &b"e9ff"[..],
            &b"\xe9\xff\x80\x01"[..],
            &b"\xe4\xb8\xad"[..], // 合法 UTF-8（中）
            &b"\x85\xa0"[..],     // U+0085/U+00A0：Unicode 空白，trim 会误剥
            &b""[..],
        ] {
            let s = latin1_decode(raw);
            assert_eq!(latin1_encode(&s), raw, "decode→encode 必须字节全等");
        }
        assert_eq!(trim_ows("\u{85}\u{a0}v\u{85}"), "\u{85}\u{a0}v\u{85}");
        assert_eq!(trim_ows(" \tv \t"), "v");
    }

    /// Go 1.25 实测：`ReadRequest` 只在第一个 `?` 切 query；path 内 `#` 按
    /// EscapedPath 转成 `%23`（不是丢弃），`?` 之后的 `#` 属 RawQuery 原样保留。
    #[test]
    fn extract_request_path_query_only_and_fragment() {
        assert_eq!(extract_request_path("http://example.com?x=1"), "/?x=1");
        assert_eq!(extract_request_path("https://example.com?x=1&y=2"), "/?x=1&y=2");
        assert_eq!(extract_request_path("http://example.com/path#section"), "/path%23section");
        assert_eq!(
            extract_request_path("http://example.com/path?q=1#section"),
            "/path?q=1#section"
        );
        assert_eq!(extract_request_path("http://example.com?"), "/?");
        assert_eq!(extract_request_path("/path#section"), "/path%23section");
        assert_eq!(extract_request_path("/path?q=1#section"), "/path?q=1#section");
        // OPTIONS 星号形态：Go `URL.RequestURI` 对 `Path == "*"` 原样写
        assert_eq!(extract_request_path("*"), "*");
    }

    /// GH #604：绝对 URI 的 scheme 大小写不敏感，authority 不得漏进 path。
    #[test]
    fn extract_request_path_scheme_case_insensitive() {
        assert_eq!(extract_request_path("http://example.com/a?b=1"), "/a?b=1");
        assert_eq!(extract_request_path("HTTP://example.com/a?b=1"), "/a?b=1");
        assert_eq!(extract_request_path("HtTpS://example.com/a"), "/a");
        assert_eq!(extract_request_path("HTTPS://user:pass@[::1]:8443/a"), "/a");
        // 路由 authority 与转发 path 用同一份 scheme 判定
        assert_eq!(extract_url_host("HTTP://example.com/a"), Some("example.com"));
        assert_eq!(extract_url_host("http://example.com?x=1"), Some("example.com"));
    }

    /// GH #614：状态行按 Go `http.ReadResponse` 规则解析（Go 1.27 实测矩阵）。
    #[test]
    fn parse_status_line_matches_go_read_response() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK").unwrap(), (200, "HTTP/1.1 200 OK".into()));
        assert_eq!(parse_status_line("HTTP/1.0 200").unwrap(), (200, "HTTP/1.0 200".into()));
        // 多余空格被归一化（Go `Status = TrimLeft(rest, " ")`）
        assert_eq!(parse_status_line("HTTP/1.1  200 OK").unwrap(), (200, "HTTP/1.1 200 OK".into()));
        // Go Atoi：三位十进制 / `+` 加两位 / 前导零都接受
        assert_eq!(parse_status_line("HTTP/1.1 020 OK").unwrap().0, 20);
        assert_eq!(parse_status_line("HTTP/1.1 +20 OK").unwrap().0, 20);
        assert_eq!(parse_status_line("HTTP/1.1 999 OK").unwrap().0, 999);
        // 拒绝：Go 实测同款
        for bad in [
            "HTTP/1.1 2000 OK",
            "HTTP/1.1 20 OK",
            "HTTP/1.1 -20 OK",
            "GARBAGE 200 OK",
            "HTTP/x.y 200 OK",
            "HTTP/1.1\t200 OK",
            "200 OK",
            "HTTP/1.1",
        ] {
            assert!(parse_status_line(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    /// GH #628：完整响应头块逐行校验（缺冒号/空名/控制字节/首行续行即拒）。
    #[test]
    fn parse_response_head_validates_all_header_lines() {
        assert_eq!(parse_response_head_block("HTTP/1.1 200 OK\r\nX: y\r\nX: z").unwrap().1, 200);
        for bad in [
            "HTTP/1.1 200 OK\r\nBadHeader",
            "HTTP/1.1 200 OK\r\n: v",
            "HTTP/1.1 200 OK\r\nX: a\x01b",
            "HTTP/1.1 200 OK\r\n cont",
        ] {
            assert!(parse_response_head_block(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn extract_request_path_percent_encodes_non_ascii_bytes() {
        // Go `url.URL.EscapedPath`：路径段 ≥0x80 字节 → %XX（实测锚点 /t2/%E9）；
        // query 走 RawQuery 原样写出。入参是读头侧 Latin-1 解码后的形态。
        assert_eq!(extract_request_path("/t2/\u{e9}"), "/t2/%E9");
        assert_eq!(extract_request_path("http://h:1/t2/\u{e9}"), "/t2/%E9");
        assert_eq!(extract_request_path("/t2/\u{e9}?q=\u{ff}"), "/t2/%E9?q=\u{ff}");
        assert_eq!(extract_request_path("/t2/%E9"), "/t2/%E9"); // 已转义原样保留
        assert_eq!(extract_request_path("/t2/\u{e9}\u{ff}"), "/t2/%E9%FF");
    }

    /// GH #603：Go `url.EscapedPath(encodePath)` 对 reserved/非法 ASCII 的转义
    /// 矩阵（Go 1.25 `http.ReadRequest` + `Request.Write` 实测锚点）。
    ///
    /// - `!$&'()*+,;=:@[]` 保留（`validEncoded` 的 RFC 3986 pchar 宽松集）；
    /// - `\ ^ { | } " < > #` 转 `%XX`（大写）；
    /// - 原文含非法字节时丢弃 RawPath：`unescape → escape` 归一化（`%41`→`A`）。
    #[test]
    fn extract_request_path_escapes_reserved_ascii_like_go() {
        for kept in ["/a!b", "/a'b", "/a(b", "/a)b", "/a*b", "/a[b", "/a]b", "/a$b", "/a&b"] {
            assert_eq!(extract_request_path(kept), kept, "Go keeps {kept:?} raw");
        }
        for (raw, want) in [
            ("/a\\b", "/a%5Cb"),
            ("/a^b", "/a%5Eb"),
            ("/a`b", "/a%60b"),
            ("/a{b", "/a%7Bb"),
            ("/a|b", "/a%7Cb"),
            ("/a}b", "/a%7Db"),
            ("/a\"b", "/a%22b"),
            ("/a<b", "/a%3Cb"),
            ("/a>b", "/a%3Eb"),
            ("/a#b", "/a%23b"),
            ("http://h/a\\b", "/a%5Cb"),
        ] {
            assert_eq!(extract_request_path(raw), want, "raw {raw:?}");
        }
        // 非法编码使 RawPath 失效 → 先 unescape 再 escape（Go 实测同款）
        assert_eq!(extract_request_path("/a%41\\b"), "/aA%5Cb");
        assert_eq!(extract_request_path("/a%2Fb\\c"), "/a/b%5Cc");
        // 合法编码原样保留（`!` 在宽松集内，RawPath 不被丢弃）
        assert_eq!(extract_request_path("/a%41!b"), "/a%41!b");
        assert_eq!(extract_request_path("/a%25b"), "/a%25b");
        // query（RawQuery）完全不经转义
        assert_eq!(extract_request_path("/p?q=a\\b"), "/p?q=a\\b");
        assert_eq!(extract_request_path("/p?q=%41"), "/p?q=%41");
    }

    #[test]
    fn build_forwarded_request_writes_raw_header_bytes() {
        // bd t3lzr：非 UTF-8 头值原样写上游（读入侧 Latin-1 的逆）
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["h".into()]);
        headers.insert("x-bin".into(), vec!["\u{e9}\u{ff}".into()]);
        headers.insert("x-utf8".into(), vec!["\u{e4}\u{b8}\u{ad}".into()]);
        let req = build_forwarded_request("GET", "/t2/%E9", &headers, false);
        // 转发字节本就可能是非法 UTF-8（这正是本票要保真的），故只按字节断言
        assert!(req.starts_with(b"GET /t2/%E9 HTTP/1.1\r\n"), "request line: {req:?}");
        assert!(find_bytes(&req, b"X-Bin: \xe9\xff\r\n"), "非 UTF-8 头值必须原样写上游: {req:?}");
        // U+00E4/U+00B8/U+00AD 解码自 e4b8ad，编码回来仍是同一串字节
        assert!(find_bytes(&req, b"X-Utf8: \xe4\xb8\xad\r\n"), "UTF-8 头值不变: {req:?}");
    }

    #[tokio::test]
    async fn read_http_line_leaves_bytes_after_newline_in_reader() {
        // bd y5cy9：块读多取的字节必须留在读器里（请求体 / 下一 keep-alive 请求 /
        // CONNECT 隧道数据都靠它续读），逐行读不得把它们吃掉。
        let mut src = &b"GET / HTTP/1.1\r\n\r\nBODY"[..];
        assert_eq!(read_http_line(&mut src).await.unwrap(), "GET / HTTP/1.1");
        assert_eq!(read_http_line(&mut src).await.unwrap(), "");
        let mut rest = Vec::new();
        src.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"BODY");
    }

    #[tokio::test]
    async fn read_http_line_keeps_non_utf8_bytes() {
        // 读头侧：非 UTF-8 字节不得退化成 U+FFFD
        let mut src = &b"X-Bin: \xe9\xff\r\n"[..];
        let line = read_http_line(&mut src).await.unwrap();
        assert_eq!(line, "X-Bin: \u{e9}\u{ff}");
        assert_eq!(latin1_encode(&line), b"X-Bin: \xe9\xff");
    }

    fn find_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn build_forwarded_request_strips_hop_by_hop() {
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["example.com".into()]);
        headers.insert("proxy-connection".into(), vec!["keep-alive".into()]);
        headers.insert("connection".into(), vec!["keep-alive".into()]);
        headers.insert("user-agent".into(), vec!["curl/8.0".into()]);
        headers.insert("proxy-authorization".into(), vec!["Basic abc".into()]);

        let req = build_forwarded_request("GET", "/path", &headers, false);
        let req_str = String::from_utf8(req).unwrap();

        assert!(req_str.starts_with("GET /path HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: example.com"));
        assert!(req_str.contains("User-Agent: curl/8.0"));
        assert!(!req_str.contains("Proxy-Connection"));
        assert!(!req_str.contains("Proxy-Authorization"));
        assert!(req_str.contains("Connection: close\r\n\r\n"), "get: {req_str:?}");
    }

    #[test]
    fn build_forwarded_request_post() {
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["api.example.com".into()]);
        headers.insert("content-length".into(), vec!["42".into()]);

        let req = build_forwarded_request("POST", "/submit", &headers, false);
        let req_str = String::from_utf8(req).unwrap();

        assert!(req_str.starts_with("POST /submit HTTP/1.1\r\n"));
        // Go：Content-Length 由 transferWriter 写在排序头之前（transfer.go:278-320）。
        assert_eq!(
            req_str,
            "POST /submit HTTP/1.1\r\nHost: api.example.com\r\n\
             Content-Length: 42\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn build_forwarded_request_keeps_transfer_encoding() {
        // bd 04n8：chunked body 原样透传，transfer-encoding 头必须保留——
        // 剥掉后目标按无 body 解析，chunked 帧被当垃圾丢弃。
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["echo.example".into()]);
        headers.insert("transfer-encoding".into(), vec!["chunked".into()]);

        let req = build_forwarded_request("POST", "/upload", &headers, true);
        let req_str = String::from_utf8(req).unwrap();

        assert_eq!(
            req_str,
            "POST /upload HTTP/1.1\r\nHost: echo.example\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn build_forwarded_request_keeps_multi_value_headers() {
        // bd z8i0：同名多值头（双 Cookie）逐行保留，不折叠丢失（Go request.Write 语义）
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["api.example.com".into()]);
        headers.insert("cookie".into(), vec!["a=1".into(), "b=2".into()]);

        let req = build_forwarded_request("GET", "/", &headers, false);
        let req_str = String::from_utf8(req).unwrap();

        assert!(req_str.contains("Cookie: a=1\r\n"));
        assert!(req_str.contains("Cookie: b=2\r\n"));
    }

    /// D-H7 + D-H8：头名写 canonical（Go `WriteSubset` 写 parser canonicalize 后的名），
    /// 头序固定——`Host` 先、其余按 canonical 名排序（Go `header.go:167-224`），
    /// 与 `HashMap` 迭代序（每次运行不同）解耦。
    #[test]
    fn build_forwarded_request_canonical_names_and_sorted_order() {
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["127.0.0.1:8080".into()]);
        headers.insert("x-mixed-case".into(), vec!["v".into()]);
        headers.insert("accept".into(), vec!["*/*".into()]);
        headers.insert("zeta".into(), vec!["1".into()]);
        headers.insert("alpha-beta".into(), vec!["2".into()]);

        let expected = "GET /cl HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\
                        Accept: */*\r\nAlpha-Beta: 2\r\nConnection: close\r\n\
                        X-Mixed-Case: v\r\nZeta: 1\r\n\r\n";
        // 连跑 5 次必须逐字节一致（HashMap 随机种子不得泄到 wire）
        for _ in 0..5 {
            let req = build_forwarded_request("GET", "/cl", &headers, false);
            assert_eq!(String::from_utf8(req).unwrap(), expected);
        }
    }

    /// D-H10：`Connection` 头点名的其它头一并删除（Go `RemoveHopByHopHeaders`
    /// `common/protocol/http/headers.go:59-66`），不只是固定 hop-by-hop 名单。
    #[test]
    fn build_forwarded_request_deletes_headers_named_by_connection() {
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["h".into()]);
        headers.insert("connection".into(), vec!["X-Custom, close".into()]);
        headers.insert("x-custom".into(), vec!["v".into()]);
        headers.insert("x-kept".into(), vec!["v".into()]);

        let req = build_forwarded_request("GET", "/", &headers, false);
        let req_str = String::from_utf8(req).unwrap();

        assert!(!req_str.to_ascii_lowercase().contains("x-custom"), "get: {req_str:?}");
        assert!(req_str.contains("X-Kept: v"), "get: {req_str:?}");
        assert_eq!(req_str, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nX-Kept: v\r\n\r\n");
    }

    /// Go `transferWriter.shouldSendContentLength`（transfer.go）：`Content-Length: 0`
    /// 只有 POST/PUT/PATCH 才写；GET 的 CL:0 被丢弃（不转发该头）。
    #[test]
    fn build_forwarded_request_drops_zero_content_length_for_get() {
        let mut headers = HashMap::new();
        headers.insert("host".into(), vec!["h".into()]);
        headers.insert("content-length".into(), vec!["0".into()]);

        let get = String::from_utf8(build_forwarded_request("GET", "/", &headers, false)).unwrap();
        assert_eq!(get, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");

        let post =
            String::from_utf8(build_forwarded_request("POST", "/", &headers, false)).unwrap();
        assert_eq!(
            post,
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn handshake_get_returns_target_and_headers() {
        let req = b"GET http://example.com/page?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "GET");
        assert_eq!(hs.target, "http://example.com/page?q=1");
        assert_eq!(hs.headers["host"][0], "example.com");
        assert_eq!(hs.headers["user-agent"][0], "test");
    }

    #[tokio::test]
    async fn handshake_preserves_multi_value_headers() {
        // bd z8i0：同一 header 出现两次（双 Cookie）都保留，按序 push
        let req = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n";
        let (_, result) = tcp_handshake(req, ServerConfig::default()).await;
        let hs = result.unwrap();
        assert_eq!(hs.headers["cookie"], vec!["a=1".to_string(), "b=2".to_string()]);
    }

    // ===== allowTransparent（透明代理）分支 =====

    #[tokio::test]
    async fn handshake_origin_form_rejected_without_allow_transparent() {
        // origin-form（相对路径 target）在非透明模式下 400，对齐 Go
        // proxy/http/server.go:209 `!AllowTransparent && request.URL.Host == ""`。
        let req = b"GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err(), "origin-form should be rejected");
        assert!(resp.contains("400"), "got: {resp}");
        assert!(resp.contains("Connection: close"), "got: {resp}");
    }

    #[tokio::test]
    async fn handshake_bad_content_length_closes_without_response() {
        // bd 0snlt：坏 Content-Length 在 Go 里由 `ReadRequest`→`fixLength` 拒绝 →
        // `Process` 断链且不回响应。Rust 旧序把校验留在 handle_plain_http，origin-form
        // 会先命中透明代理 400（方向相反）；校验前移到读头后两侧一致（静默断链）。
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err(), "bad Content-Length must be rejected");
        assert!(resp.is_empty(), "must close silently, got: {resp}");
    }

    #[test]
    fn parse_content_length_matches_go_strictness() {
        let mut h: HashMap<String, Vec<String>> = HashMap::new();
        h.insert("content-length".into(), vec!["11".into()]);
        assert_eq!(parse_content_length(&h).unwrap(), Some(11));
        // Go `ParseUint` 不接受带符号
        h.insert("content-length".into(), vec!["+5".into()]);
        assert!(parse_content_length(&h).is_err());
        // 多值不一致 = 走私面
        h.insert("content-length".into(), vec!["5".into(), "6".into()]);
        assert!(parse_content_length(&h).is_err());
        // 多值一致可接受（Go 折叠后同值）
        h.insert("content-length".into(), vec!["5".into(), "5".into()]);
        assert_eq!(parse_content_length(&h).unwrap(), Some(5));
    }

    #[tokio::test]
    async fn handshake_origin_form_without_host_returns_400() {
        // bd 0snlt：缺 Host 头的 origin-form 请求，Go 侧 `ParseHost("")` 不报错、一路
        // 走到 `handlePlainHTTP` 的 `!AllowTransparent && request.URL.Host == ""` 回 400；
        // Rust 旧序在 host 解析就报错 → 静默断链（两侧方向相反）。
        let req = b"GET / HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_err(), "missing Host must be rejected");
        assert!(resp.contains("400 Bad Request"), "got: {resp}");
    }

    #[tokio::test]
    async fn handshake_origin_form_allowed_with_transparent() {
        // allowTransparent=true 放行 origin-form，dest 从 Host header 解析。
        let req = b"GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let cfg = ServerConfig { allow_transparent: true, ..Default::default() };
        let (_, result) = tcp_handshake(req, cfg).await;
        let hs = result.unwrap();
        assert_eq!(hs.method, "GET");
        assert_eq!(hs.target, "/path?q=1");
        assert!(matches!(hs.dest.address(), Address::Domain(_)));
    }

    #[tokio::test]
    async fn handshake_absolute_url_unaffected_by_transparent_flag() {
        // 绝对 URI（代理正规形态）不受 allowTransparent 影响。
        let req = b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (resp, result) = tcp_handshake(req, ServerConfig::default()).await;
        assert!(result.is_ok());
        assert!(!resp.contains("400"), "got: {resp}");
    }

    #[tokio::test]
    async fn start_close_releases_listener_port() {
        // 回归测试 68n: close 后 accept loop abort，端口释放
        let server = HttpServer::new(
            "test-close",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        server.start().await.unwrap();
        let port = server
            .slot
            .lock()
            .await
            .as_ref()
            .and_then(|(l, _)| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        assert!(port > 0, "server should bind to a port");

        server.close().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let addr = format!("127.0.0.1:{port}");
        let result = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(&addr)).await;
        if let Ok(Ok(_)) = result {
            panic!("listener should be closed after close()");
        }
    }

    /// GH #611：已接受并在跑的连接（CONNECT 隧道）必须在 close 时被取消——
    /// close 返回后旧连接不得继续承载流量。
    #[tokio::test]
    async fn close_cancels_active_connection() {
        let (echo, _echo_handle) = spawn_echo().await;
        let (server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response_head(&mut client))
            .await
            .expect("response timeout");
        assert!(resp.contains("200"), "got: {resp}");
        // 隧道活性：echo 往返证明连接任务确实在跑（不是尚未 accept）。
        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(&echoed, b"ping");

        tokio::time::timeout(Duration::from_secs(5), server.close())
            .await
            .expect("close must not hang")
            .expect("close must drain without timeout");
        assert_eq!(read_eof(&mut client).await, 0, "CONNECT tunnel must terminate on close");
    }

    /// GH #621：重复 start 必须 Err 且不覆盖原 listener owner；首次监听仍可用。
    #[tokio::test]
    async fn duplicate_start_rejected_and_preserves_original_listener() {
        let server = HttpServer::new(
            "test-duplicate",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        server.start().await.unwrap();
        let original =
            server.slot.lock().await.as_ref().expect("first start must publish listener").0.clone();
        let port = server.port();

        let err = server.start().await.expect_err("duplicate start must be rejected");
        assert!(
            matches!(err, InboundError::AlreadyStarted(_)),
            "duplicate start must return AlreadyStarted, got {err:?}"
        );
        let current = server
            .slot
            .lock()
            .await
            .as_ref()
            .expect("original listener owner must be preserved")
            .0
            .clone();
        assert!(
            Arc::ptr_eq(&original, &current),
            "duplicate start must not replace listener owner"
        );
        assert_eq!(server.port(), port, "duplicate start must not change bound port");

        // 首次 listener 的 accept 任务仍可服务连接（不仅端口仍绑定）。
        let (echo, _echo_handle) = spawn_echo().await;
        let mut client = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .expect("connect to original listener");
        client
            .write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .expect("write CONNECT");
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response_head(&mut client))
            .await
            .expect("response timeout on original listener");
        assert!(resp.contains("200"), "original listener must still handle CONNECT, got: {resp}");
        drop(client);

        server.close().await.unwrap();
    }

    /// GH #621：并发 double start 只能产生一个 listener，输家返 AlreadyStarted。
    #[tokio::test]
    async fn concurrent_start_creates_single_listener() {
        let server = HttpServer::new(
            "test-concurrent-start",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        let (first, second) = tokio::join!(server.start(), server.start());
        let successes = usize::from(first.is_ok()) + usize::from(second.is_ok());
        assert_eq!(successes, 1, "exactly one start must succeed: {first:?} / {second:?}");
        let err = first.err().or_else(|| second.err()).expect("one start must fail");
        assert!(
            matches!(err, InboundError::AlreadyStarted(_)),
            "losing start must return AlreadyStarted, got {err:?}"
        );
        let listener_port = server
            .slot
            .lock()
            .await
            .as_ref()
            .map(|(l, _)| l.local_addr().unwrap().port())
            .expect("exactly one listener must be registered");
        assert_eq!(listener_port, server.port());
        server.close().await.unwrap();
    }

    /// GH #621：close/start 并发竞态线性化——任一顺序下最终状态与操作结果一致。
    #[tokio::test]
    async fn close_start_race_is_linearized() {
        let server = HttpServer::new(
            "test-close-start-race",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        server.start().await.unwrap();
        let (closed, restarted) = tokio::join!(server.close(), async {
            tokio::task::yield_now().await;
            server.start().await
        });
        closed.expect("close must succeed");
        match restarted {
            Ok(()) => {
                assert!(server.port() > 0, "restart linearized after close must bind a listener");
                assert!(server.slot.lock().await.is_some());
                server.close().await.unwrap();
            },
            Err(InboundError::AlreadyStarted(_)) => {
                assert_eq!(server.port(), 0, "rejected restart must not alter closed state");
                assert!(server.slot.lock().await.is_none());
            },
            Err(other) => panic!("unexpected restart error: {other:?}"),
        }
    }

    /// 关闭后重启：每次 start 新建本代账本，旧账本闸关不得拒发新代 accept 环。
    #[tokio::test]
    async fn restart_after_close_binds_fresh_listener() {
        let server = HttpServer::new(
            "test-restart",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        server.start().await.unwrap();
        assert!(server.bound_port().await > 0);
        server.close().await.unwrap();
        assert_eq!(server.bound_port().await, 0, "closed server must release its listener");
        server.start().await.unwrap();
        assert!(server.bound_port().await > 0, "restart must bind a fresh listener");
        server.close().await.unwrap();
    }

    // ===== GH #620：绑定配置地址（不再自造 loopback 临时端口）=====

    /// 固定端口：`start` 必须绑配置端口，`port()` 报它（旧实现恒绑 127.0.0.1:0）。
    #[tokio::test]
    async fn start_binds_configured_fixed_port() {
        // 先占端口再释放，取其号作「固定端口」目标（本地测试端口复用竞态可忽略）。
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixed = probe.local_addr().unwrap();
        drop(probe);

        let server = HttpServer::new("test-fixed", ServerConfig::default(), fixed);
        server.start().await.unwrap();
        assert_eq!(server.port(), fixed.port(), "start 必须绑配置端口");
        let bound = server.slot.lock().await.as_ref().map(|(l, _)| l.local_addr().unwrap());
        assert_eq!(bound, Some(fixed), "socket 绑定地址 = 配置地址");
        server.close().await.unwrap();
    }

    /// 非 loopback 地址（通配 0.0.0.0）：socket 必须绑配置地址而非强制 127.0.0.1。
    #[tokio::test]
    async fn start_binds_configured_nonloopback_address() {
        let want = SocketAddr::from(([0, 0, 0, 0], 0));
        let server = HttpServer::new("test-wildcard", ServerConfig::default(), want);
        server.start().await.unwrap();
        let bound_ip = server.slot.lock().await.as_ref().unwrap().0.local_addr().unwrap().ip();
        assert_eq!(bound_ip, std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), "必须绑配置的通配地址");
        assert!(server.port() > 0);
        server.close().await.unwrap();
    }

    /// 端口 0 显式配置：OS 选端口，须经 trait `port()` 可发现；关闭后归零。
    #[tokio::test]
    async fn explicit_port_zero_is_discoverable() {
        let server = HttpServer::new(
            "test-zero",
            ServerConfig::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        );
        server.start().await.unwrap();
        let port = server.port();
        assert!(port > 0, "端口 0 = OS 选，必须可从 port() 发现");
        assert_eq!(server.bound_port().await, port, "port() 与 bound_port() 同源");
        server.close().await.unwrap();
        assert_eq!(server.port(), 0, "关闭后 port() 归零");
    }

    /// 端口被占：`start` 返 ListenError，且不登记 listener / 不留 accept 任务。
    #[tokio::test]
    async fn occupied_port_fails_start_without_accept_task() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let server = HttpServer::new("test-occupied", ServerConfig::default(), addr);

        let err = server.start().await.expect_err("占用端口必须 bind 失败");
        assert!(matches!(err, InboundError::ListenError(_)), "got {err:?}");
        assert_eq!(server.port(), 0, "bind 失败不得写绑定端口");
        assert!(server.slot.lock().await.is_none(), "bind 失败不得登记 listener/accept 任务");
        drop(holder);
    }

    // ===== 连接终结性测试（对齐 Go：CONNECT 终结，无 keep-alive 循环）=====

    /// 起 HttpServer 并返回 (server, 绑定端口)。server 需保活到断言结束。
    async fn start_server(config: ServerConfig) -> (HttpServer, u16) {
        let server = HttpServer::new("test-ka", config, SocketAddr::from(([127, 0, 0, 1], 0)));
        server.start().await.unwrap();
        let port = server
            .slot
            .lock()
            .await
            .as_ref()
            .and_then(|(l, _)| l.local_addr().ok())
            .map(|a| a.port())
            .expect("server should bind a port");
        (server, port)
    }

    /// 制造一个当前无监听的端口：bind 后立刻 drop，再用 connect 探针确认连接被拒；
    /// 探针意外连通（端口被兄弟用例抢到监听）则换新探针重试，最多 5 轮。
    async fn dead_port() -> u16 {
        for _ in 0..5 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let probe = tokio::time::timeout(
                Duration::from_millis(500),
                TcpStream::connect(("127.0.0.1", port)),
            )
            .await;
            if !matches!(probe, Ok(Ok(_))) {
                return port;
            }
        }
        panic!("dead_port: 5 轮探针端口均被意外连通");
    }

    /// 回显 TCP 服务：读到什么回什么，EOF 关闭。
    async fn spawn_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = xray_common::testing::spawn("spawn-echo-accept", async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                xray_common::testing::spawn("spawn-echo", async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    /// 逐字节读到 HTTP 响应头结束（`\r\n\r\n`），返回响应头文本。
    async fn read_response_head(client: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = client.read(&mut byte).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading response head");
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(buf.len() < 8192, "response head too large");
        }
        String::from_utf8(buf).unwrap()
    }

    /// 等待对端关闭连接并返回读到的字节数（期望 0 = 真实 EOF）。
    /// 超时或读错误直接 panic——不得当成合法 EOF（否则假绿）。
    async fn read_eof(client: &mut TcpStream) -> usize {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte))
            .await
            .expect("timed out waiting for EOF: connection still open")
            .expect("read error while waiting for EOF")
    }

    #[tokio::test]
    async fn connect_dial_failure_closes_connection() {
        // 对齐 Go `handleConnect`：dial/DispatchLink 失败 → 错误返回 → 连接关闭。
        // 200 已回（对齐 Go：200 在 dial 前写），客户端读到 EOF。
        let dead = dead_port().await;
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{dead} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response_head(&mut client))
            .await
            .expect("response timeout");
        assert!(resp.contains("200"), "got: {resp}");
        assert_eq!(read_eof(&mut client).await, 0, "dial failure must close connection");
    }

    #[tokio::test]
    async fn connect_tunnel_echo_then_close() {
        // 派单验收①"数据正确" + 返工①：CONNECT tunnel 建立后双向转发，echo
        // 回显逐字节一致；tunnel 结束（客户端写半关）后连接必须关闭
        // （Go handleConnect → return 语义）。
        let (echo_addr, echo) = spawn_echo().await;
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let resp = read_response_head(&mut client).await;
        assert!(resp.contains("200"), "got: {resp}");

        client.write_all(b"ping-1").await.unwrap();
        let mut echoed = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("echo roundtrip timeout")
            .unwrap();
        assert_eq!(&echoed, b"ping-1");

        // 写半关驱动 tunnel EOF → 服务端终结连接
        client.shutdown().await.unwrap();
        assert_eq!(read_eof(&mut client).await, 0, "server should close after tunnel EOF");
        echo.abort();
    }

    #[tokio::test]
    async fn keepalive_connection_close_terminates() {
        // `Connection: close` 头被容忍且行为不变：200 响应后服务端必须关闭。
        // （CONNECT 本就终结，close 头不再改变结局——钉住该头不引发异常路径。）
        let dead = dead_port().await;
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{dead} HTTP/1.1\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response_head(&mut client))
            .await
            .expect("response timeout");
        assert!(resp.contains("200"), "got: {resp}");
        assert_eq!(read_eof(&mut client).await, 0, "server must close after Connection: close");
    }

    #[tokio::test]
    async fn connect_proxy_connection_close_terminates() {
        // `Proxy-Connection: close` 头被容忍且行为不变（CONNECT 本就终结）。
        let dead = dead_port().await;
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{dead} HTTP/1.1\r\nProxy-Connection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response_head(&mut client))
            .await
            .expect("response timeout");
        assert!(resp.contains("200"), "got: {resp}");
        assert_eq!(
            read_eof(&mut client).await,
            0,
            "server must close after Proxy-Connection: close"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn connect_idle_timeout_closes_connection() {
        // 连上不发请求 → 60s（Go policy Handshake 默认）后关闭。
        // start_paused 下 tokio auto-advance 虚拟时钟，测试瞬时完成。
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut byte = [0u8; 1];
        let n = client.read(&mut byte).await.unwrap_or(0);
        assert_eq!(n, 0, "server should close connection after idle timeout");
    }

    #[tokio::test]
    async fn malformed_request_closes_without_response() {
        // Go 语义（`http.ReadRequest` 失败 → `Process` 直接 return error）：
        // **不回任何响应**，直接关连接（差分矩阵 A31/A32 实测 Go = EMPTY）。
        let (_server, port) = start_server(ServerConfig::default()).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"GARBAGE\r\n\r\n").await.unwrap();
        assert_eq!(
            read_eof(&mut client).await,
            0,
            "malformed request must close silently (no 400)"
        );
    }

    // ===== plain HTTP TE 语义（Go net/http transfer.go parseTransferEncoding）=====

    /// 驱动一次 `handle_plain_http`：mock 上游收齐请求（头 + body）后回固定 200
    /// 响应，返回 (上游 task 句柄, 客户端收到的响应, handler 结论)。`body` 由
    /// 客户端写入（chunked 用例传完整帧序列）；上游读到终止块（chunked）或头
    /// 结束即回响应。
    async fn run_plain_http(
        http_version: HttpVersion,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (tokio::task::JoinHandle<Vec<u8>>, String, PlainOutcome) {
        run_plain_http_with_response(
            http_version,
            headers,
            body,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .await
    }

    async fn run_plain_http_with_response(
        http_version: HttpVersion,
        headers: &[(&str, &str)],
        body: &[u8],
        upstream_response: &'static [u8],
    ) -> (tokio::task::JoinHandle<Vec<u8>>, String, PlainOutcome) {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        // 上游实际收到的定界方式：HTTP/1.0 的 TE 被服务端剥除（Go parseTransferEncoding），
        // 1.1 chunked 才是帧透传。
        let chunked = http_version != HttpVersion::H10
            && headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            });
        let upstream = xray_common::testing::spawn("run-plain-http-accept", async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
                let head_done = head.windows(4).any(|w| w == b"\r\n\r\n");
                // chunked：等终止块（0 + 空行）；否则头结束即回。
                if head_done && (!chunked || head.ends_with(b"0\r\n\r\n")) {
                    break;
                }
            }
            let _ = sock.write_all(upstream_response).await;
            head
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let server_side = xray_common::testing::spawn("run-plain-http-accept", async move {
            proxy_listener.accept().await.unwrap().0
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let mut server_stream = BufReader::new(server_side.await.unwrap());
        if !body.is_empty() {
            client.write_all(body).await.unwrap();
        }

        let dest = parse_host_port(&format!("127.0.0.1:{}", upstream_addr.port()), 80).unwrap();
        let mut hs = HandshakeResult {
            dest,
            method: "POST".into(),
            target: format!("http://127.0.0.1:{}/up", upstream_addr.port()),
            http_version,
            headers: headers.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect(),
            user: None,
        };
        let outcome = handle_plain_http(&mut server_stream, &mut hs).await.unwrap();
        drop(server_stream);
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp)).await;
        (upstream, String::from_utf8_lossy(&resp).into_owned(), outcome)
    }

    #[tokio::test]
    async fn plain_http_h10_transfer_encoding_ignored_like_go() {
        // Go net/http 对 1.0 忽略 TE（删头、按 CL/无 body 定界）：不 400，
        // 转发头不含 transfer-encoding。
        let (upstream, client_resp, outcome) = run_plain_http(
            HttpVersion::H10,
            &[("transfer-encoding", "chunked"), ("host", "127.0.0.1")],
            b"",
        )
        .await;
        let upstream_head = String::from_utf8_lossy(&upstream.await.unwrap()).into_owned();
        assert!(
            !upstream_head.to_ascii_lowercase().contains("transfer-encoding"),
            "1.0 TE must be stripped, forwarded head = {upstream_head}"
        );
        assert!(client_resp.starts_with("HTTP/1.1 200"), "got: {client_resp}");
        assert_eq!(outcome, PlainOutcome::WaitAnother);
    }

    /// bd yhyjn：Go 经 `ReadRequest` 解 chunked 请求体（2026-10-28 差分矩阵 A12
    /// 两侧一致成功），本实现按 chunked 帧原样透传——体完整到上游、客户端拿 200。
    #[tokio::test]
    async fn plain_http_h11_chunked_body_forwarded_to_upstream() {
        let (upstream, client_resp, outcome) = run_plain_http(
            HttpVersion::H11,
            &[("transfer-encoding", "chunked"), ("host", "127.0.0.1")],
            b"5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let upstream_bytes = upstream.await.unwrap();
        let forwarded = String::from_utf8_lossy(&upstream_bytes).into_owned();
        assert!(
            forwarded.to_ascii_lowercase().contains("transfer-encoding: chunked"),
            "chunked 请求必须带 TE 头转发: {forwarded}"
        );
        assert!(
            forwarded.ends_with("5\r\nhello\r\n0\r\n\r\n"),
            "chunked 帧必须逐字节到达上游: {forwarded}"
        );
        assert!(client_resp.starts_with("HTTP/1.1 200"), "got: {client_resp}");
        assert_eq!(outcome, PlainOutcome::WaitAnother);
    }

    /// bd yhyjn：非法 chunked 帧维持 fail-visible（400 + close），不静默吞。
    #[tokio::test]
    async fn plain_http_h11_malformed_chunked_returns_400() {
        let (_upstream, client_resp, outcome) = run_plain_http(
            HttpVersion::H11,
            &[("transfer-encoding", "chunked"), ("host", "127.0.0.1")],
            b"zz\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert!(client_resp.starts_with("HTTP/1.1 400"), "got: {client_resp}");
        assert_eq!(outcome, PlainOutcome::Close);
    }

    /// GH #613：坏数据定界不得被当数据转发——整条走 400 路径。
    #[tokio::test]
    async fn plain_http_h11_bad_chunk_delimiter_returns_400() {
        let (_upstream, client_resp, outcome) = run_plain_http(
            HttpVersion::H11,
            &[("transfer-encoding", "chunked"), ("host", "127.0.0.1")],
            b"5\r\nhelloXX0\r\n\r\n",
        )
        .await;
        assert!(client_resp.starts_with("HTTP/1.1 400"), "got: {client_resp}");
        assert_eq!(outcome, PlainOutcome::Close);
    }

    /// GH #613：chunk 帧语法对齐 Go `net/http/internal` chunkedReader——size 行
    /// 严格十六进制（扩展丢弃、行尾 OWS 容忍）、数据后必须精确 CRLF、trailer
    /// 行走 MIME header 校验器。读侧两种形态（`BufReader` / 裸 `AsyncRead`）与
    /// 请求/响应方向共用同一 [`relay_chunked_frames`]。
    #[tokio::test]
    async fn relay_chunked_frames_matches_go_chunk_grammar() {
        async fn run_buffered(input: &[u8]) -> (std::io::Result<()>, Vec<u8>) {
            let mut from = BufReader::new(input);
            let mut out = Vec::new();
            (relay_chunked_frames(&mut from, &mut out).await, out)
        }
        async fn run_unbuffered(input: &[u8]) -> (std::io::Result<()>, Vec<u8>) {
            let mut from = input;
            let mut out = Vec::new();
            (relay_chunked_frames(&mut from, &mut out).await, out)
        }

        for input in [
            &b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"[..],
            &b"4;foo=bar\r\nWiki\r\n0;ext\r\n\r\n"[..],
            &b"4 \r\nWiki\r\n0\r\n\r\n"[..],
            &b"004\r\nWiki\r\n0\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\nX-Trailer: yes\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\nBad Name: x\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\nContent-Length: 5\r\n\r\n"[..],
            // 非 UTF-8 trailer 值逐字节保真（Latin-1 往返，bd t3lzr）
            &b"4\r\nWiki\r\n0\r\nX-Trailer: caf\xe9\r\n\r\n"[..],
        ] {
            for (result, out) in [run_buffered(input).await, run_unbuffered(input).await] {
                assert!(result.is_ok(), "{input:?} -> {result:?}");
                assert_eq!(out, input, "valid frames must be relayed verbatim");
            }
        }

        for input in [
            &b"4\r\nWikiXX0\r\n\r\n"[..],
            &b"4\r\nWiki\n\r0\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\nBadTrailer\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\nX: a\x01b\r\n\r\n"[..],
            &b"4\r\nWiki\r\n0\r\n bad: fold\r\n\r\n"[..],
            &b"+4\r\nWiki\r\n0\r\n\r\n"[..],
            &b" 4\r\nWiki\r\n0\r\n\r\n"[..],
            &b"zz\r\nWiki\r\n0\r\n\r\n"[..],
            &b"4\nWiki\r\n0\r\n\r\n"[..],
            &b"FFFFFFFFFFFFFFFFF\r\nWiki\r\n0\r\n\r\n"[..],
        ] {
            for (result, out) in [run_buffered(input).await, run_unbuffered(input).await] {
                assert!(result.is_err(), "{input:?} must be rejected");
                assert!(!out.ends_with(b"XX"), "bad delimiter must not be forwarded: {out:?}");
                assert!(!out.ends_with(b"BadTrailer\r\n"), "bad trailer must not be forwarded");
            }
        }

        // 任意边界截断（size 行 / 数据 / 定界 / 终止块 / trailer）都是错误，不得静默补齐。
        let full = b"4\r\nWiki\r\n0\r\nX: y\r\n\r\n";
        for cut in 1..full.len() {
            let (result, _) = run_unbuffered(&full[..cut]).await;
            assert!(result.is_err(), "truncated at byte {cut} must be rejected");
        }

        // 不预读：终止块之后的字节（流水线上的下一请求）必须原封不动留在读侧。
        let mut from = &b"4\r\nWiki\r\n0\r\n\r\nGET /next HTTP/1.1\r\n"[..];
        let mut out = Vec::new();
        relay_chunked_frames(&mut from, &mut out).await.unwrap();
        assert_eq!(out, b"4\r\nWiki\r\n0\r\n\r\n");
        assert_eq!(from, b"GET /next HTTP/1.1\r\n");
    }

    /// GH #606：TE 判定与 Go `transferReader.parseTransferEncoding` 同语义——
    /// 只认单个 `chunked`；子串/组合/重复/空值一律拒；HTTP/1.0 忽略该头。
    #[test]
    fn parse_transfer_encoding_matches_go() {
        let mk = |values: &[&str]| -> HashMap<String, Vec<String>> {
            [("transfer-encoding".to_string(), values.iter().map(|v| (*v).to_string()).collect())]
                .into_iter()
                .collect()
        };
        assert!(!parse_transfer_encoding(&HashMap::new(), HttpVersion::H11).unwrap());
        // 精确 chunked（大小写 / OWS 无关）
        for ok in ["chunked", "CHUNKED", " chunked\t"] {
            assert!(parse_transfer_encoding(&mk(&[ok]), HttpVersion::H11).unwrap(), "{ok:?}");
        }
        // Go 拒绝：子串、组合、空值、identity、重复 coding、重复字段
        for bad in
            ["xchunked", "gzip, chunked", "chunked, gzip", "chunked, chunked", "", "identity"]
        {
            assert!(
                parse_transfer_encoding(&mk(&[bad]), HttpVersion::H11).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(parse_transfer_encoding(&mk(&["chunked", "chunked"]), HttpVersion::H11).is_err());
        // HTTP/1.0：忽略 TE（不拒绝、也不按 chunked 定界）
        assert!(!parse_transfer_encoding(&mk(&["gzip, chunked"]), HttpVersion::H10).unwrap());
    }

    /// GH #606：非法 TE 的请求在**拨上游之前**整条拒绝（Go `ReadRequest` 失败断链），
    /// 不再「按 chunked 读体、转发头却不带 TE」造成两侧帧定义分叉。
    #[tokio::test]
    async fn plain_http_request_rejects_invalid_transfer_encoding_before_dial() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        for bad in ["gzip, chunked", "xchunked", ""] {
            let (client_side, _client_keepalive) = tokio::io::duplex(4096);
            let mut server_stream = tokio::io::BufReader::new(client_side);
            let mut hs = HandshakeResult {
                dest: parse_host_port(&format!("127.0.0.1:{}", upstream_addr.port()), 80).unwrap(),
                method: "POST".into(),
                target: format!("http://127.0.0.1:{}/up", upstream_addr.port()),
                http_version: HttpVersion::H11,
                headers: [
                    ("host".to_string(), vec!["127.0.0.1".to_string()]),
                    ("transfer-encoding".to_string(), vec![bad.to_string()]),
                ]
                .into_iter()
                .collect(),
                user: None,
            };
            let err = handle_plain_http(&mut server_stream, &mut hs).await.unwrap_err();
            assert!(
                err.to_string().contains("unsupported transfer encoding"),
                "bad={bad:?}: {err}"
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream_listener.accept())
                .await
                .is_err(),
            "invalid TE must be rejected before dialing the upstream"
        );
    }

    /// GH #606：上游响应的非法/组合 TE 同样拒（Go `ReadResponse` 报错 → 503），
    /// 不得按子串误判成 chunked 原样透传。
    #[tokio::test]
    async fn plain_http_upstream_invalid_transfer_encoding_returns_503() {
        for bad in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n"[..],
        ] {
            let (_upstream, client_resp, outcome) =
                run_plain_http_with_response(HttpVersion::H11, &[("host", "127.0.0.1")], b"", bad)
                    .await;
            assert!(client_resp.starts_with("HTTP/1.1 503"), "bad={bad:?} got: {client_resp}");
            assert_eq!(outcome, PlainOutcome::WaitAnother);
        }
    }

    /// GH #606：TE+CL 并存 → TE 定界，转发的头里剥除 Content-Length
    /// （Go `fixLength`：chunked 时 `header.Del("Content-Length")`）。
    #[tokio::test]
    async fn plain_http_chunked_request_drops_content_length() {
        let (upstream, client_resp, _) = run_plain_http(
            HttpVersion::H11,
            &[("transfer-encoding", "chunked"), ("content-length", "5"), ("host", "127.0.0.1")],
            b"5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let forwarded = String::from_utf8_lossy(&upstream.await.unwrap()).into_owned();
        assert!(
            forwarded.to_ascii_lowercase().contains("transfer-encoding: chunked"),
            "{forwarded}"
        );
        assert!(!forwarded.to_ascii_lowercase().contains("content-length"), "{forwarded}");
        assert!(client_resp.starts_with("HTTP/1.1 200"), "got: {client_resp}");
    }

    /// GH #606：TE 不掩盖非法 Content-Length——Go `fixLength` 先校验 CL 再走
    /// chunked 分支，非法 CL 整条拒绝（旧实现先把 CL 删了，非法值静默放过）。
    #[tokio::test]
    async fn plain_http_chunked_request_with_invalid_content_length_rejected() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (client_side, _client_keepalive) = tokio::io::duplex(4096);
        let mut server_stream = tokio::io::BufReader::new(client_side);
        let mut hs = HandshakeResult {
            dest: parse_host_port(&format!("127.0.0.1:{}", upstream_addr.port()), 80).unwrap(),
            method: "POST".into(),
            target: format!("http://127.0.0.1:{}/up", upstream_addr.port()),
            http_version: HttpVersion::H11,
            headers: [
                ("host".to_string(), vec!["127.0.0.1".to_string()]),
                ("transfer-encoding".to_string(), vec!["chunked".to_string()]),
                ("content-length".to_string(), vec!["abc".to_string()]),
            ]
            .into_iter()
            .collect(),
            user: None,
        };
        let err = handle_plain_http(&mut server_stream, &mut hs).await.unwrap_err();
        assert!(err.to_string().contains("malformed Content-Length"), "{err}");
    }

    /// GH #614：上游状态行非法 → 受控 503 + close，非法状态行不得回写给客户端。
    #[tokio::test]
    async fn plain_http_malformed_upstream_status_returns_503() {
        for bad in [
            &b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n"[..],
            &b"GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n"[..],
        ] {
            let (_upstream, client_resp, outcome) =
                run_plain_http_with_response(HttpVersion::H11, &[("host", "127.0.0.1")], b"", bad)
                    .await;
            assert!(client_resp.starts_with("HTTP/1.1 503"), "bad={bad:?} got: {client_resp}");
            assert!(!client_resp.contains("2000"), "malformed status must not leak: {client_resp}");
            assert_eq!(outcome, PlainOutcome::WaitAnother);
        }
    }

    /// GH #607：客户端持 body 等上游 100 时，代理必须先并发转发 100（旧串行实现
    /// 在 body 转发完成后才读响应 → 两侧互等死锁）。
    #[tokio::test]
    async fn plain_http_expect_100_continue_unblocks_body() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream = xray_common::testing::spawn("expect-100-upstream-accept", async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                head.extend_from_slice(&buf[..n]);
            }
            // 先回 100，再等请求体——与「客户端等 100 才发 body」形成互等。
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            let mut body = [0u8; 5];
            sock.read_exact(&mut body).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
            body.to_vec()
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (server_side, _) = proxy_listener.accept().await.unwrap();
        let mut server_stream = BufReader::new(server_side);

        let client_task = xray_common::testing::spawn("expect-100-client", async move {
            let mut byte = [0u8; 1];
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = client.read(&mut byte).await.unwrap();
                assert!(n > 0, "proxy closed before 100 Continue");
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            assert!(head.starts_with("HTTP/1.1 100"), "first interim response: {head}");
            client.write_all(b"hello").await.unwrap();
            let mut resp = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp)).await;
            String::from_utf8_lossy(&resp).into_owned()
        });

        let dest = parse_host_port(&format!("127.0.0.1:{}", upstream_addr.port()), 80).unwrap();
        let mut hs = HandshakeResult {
            dest,
            method: "POST".into(),
            target: format!("http://127.0.0.1:{}/up", upstream_addr.port()),
            http_version: HttpVersion::H11,
            headers: [
                ("host".to_string(), vec!["127.0.0.1".to_string()]),
                ("content-length".to_string(), vec!["5".to_string()]),
                ("expect".to_string(), vec!["100-continue".to_string()]),
            ]
            .into_iter()
            .collect(),
            user: None,
        };
        let outcome = handle_plain_http(&mut server_stream, &mut hs).await.unwrap();
        drop(server_stream);
        let body = upstream.await.unwrap();
        let client_resp = client_task.await.unwrap();
        assert_eq!(body, b"hello", "request body must reach upstream after 100 Continue");
        assert!(client_resp.starts_with("HTTP/1.1 200"), "final response: {client_resp}");
        assert_eq!(outcome, PlainOutcome::WaitAnother);
    }
}
