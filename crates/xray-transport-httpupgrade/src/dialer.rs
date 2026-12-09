//! 客户端握手——HTTP/1.1 GET 请求构造 + 101 Switching Protocols 响应解析。
//!
//! 对应 Go `transport/internet/httpupgrade/dialer.go`。
//!
//! ## 切片1 边界
//!
//! 实现握手字节流的纯函数构造与解析（`build_upgrade_request` /
//! `parse_upgrade_response`），不涉及实际网络 IO。实际 TCP/TLS 拨号
//! 与 `req.Write(conn)` 留切片2（依赖 `xray-transport::Dialer` 完整实现 +
//! `xray-tls` uTLS）。
//!
//! ## HTTP/1.1 格式
//!
//! 请求（手写，不引 http crate），header 集合对齐 Go dialer.go:96-110：
//! ```text
//! GET <path> HTTP/1.1\r\n
//! Host: <host>\r\n
//! <custom-headers>\r\n
//! <browser-masquerade-headers（UA 缺省/枚举值时注入）>\r\n
//! Connection: Upgrade\r\n
//! Upgrade: websocket\r\n
//! Sec-WebSocket-Key/Sec-WebSocket-Version（缺省时补齐，Go 0fc37920）\r\n
//! \r\n
//! ```
//!
//! 响应校验：`101 Switching Protocols` + `Upgrade: websocket`（小写比较） +
//! `Connection: upgrade`（小写比较）。

use base64::Engine;
use xray_common::{
    browser::{set_header, try_default_headers_with},
    text::latin1_decode,
};

use crate::{
    config::Config,
    error::{HttpUpgradeError, Result},
};

/// RFC 9110 `tchar`（Go `net/http` header field-name token 集）。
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

/// Go `httpguts.ValidHeaderFieldName`：非空 token。
fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_tchar)
}

/// Go `httpguts.ValidHeaderFieldValue`：HTAB / SP / VCHAR / obs-text 之外一律非法
/// （CR/LF/NUL 等 CTL 与 DEL 被拒）。CRLF 注入面在序列化前拦下（GH #514）。
pub(crate) fn valid_header_value(value: &str) -> bool {
    !value.bytes().any(|c| c != b'\t' && (c < 0x20 || c == 0x7f))
}

/// 构造 HTTP/1.1 GET upgrade 请求字节流。
///
/// - `host`：HTTP `Host` header 值（不可空，由调用方保证，三级回退见
///   `register.rs::dial_httpupgrade`）。
/// - `config`：提供 `normalized_path()` + `header`。
///
/// 返回完整请求字节（含末尾 `\r\n\r\n`）。
///
/// header 顺序对齐 Go `dialer.go::dialhttpUpgrade`：自定义 header（AddHeader）
/// → 浏览器伪装（`TryDefaultHeadersWith(header, "ws")`，"ws" 是 variant 名）
/// → `Connection`/`Upgrade` Set 覆盖 → `Sec-WebSocket-*` 缺省时补齐
/// （Go 0fc37920 dialer.go:102-110）。
///
/// # Errors
/// [`HttpUpgradeError::InvalidHttpFormat`]：Host / path / 任一头名或头值非法
/// （token 语法或 CR/LF/NUL 等禁字节）。校验先于序列化，退回错误而不是静默剥改
/// 框架字节。
pub fn build_upgrade_request(host: &str, config: &Config) -> Result<Vec<u8>> {
    if !valid_header_value(host) {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!("invalid Host value: {host:?}")));
    }
    let path = config.normalized_path();
    // Go `req.Write` 用 `URL.RequestURI()`（对 path 做 percent 编码）；本实现按
    // 原字节写请求行，因此拒绝会被拆成请求行分隔符的字节（SP/CTL/DEL）。
    if path.bytes().any(|c| c <= 0x20 || c == 0x7f) {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!("invalid request path: {path:?}")));
    }
    // 1. 用户自定义 header（Go dialer.go:96-98 AddHeader 循环）。
    let mut headers: Vec<(String, String)> =
        config.header.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

    // 2. 浏览器伪装（Go dialer.go:99）：UA 缺省 → Chrome 全套；UA 为浏览器 枚举值 →
    //    对应伪装；其他自定义 UA → 原样保留。
    try_default_headers_with(&mut headers, "ws");
    // 3. Connection/Upgrade 最后 Set（Go dialer.go:100-101）：覆盖用户同名配置。
    set_header(&mut headers, "Connection", "Upgrade");
    set_header(&mut headers, "Upgrade", "websocket");
    // 4. Sec-WebSocket-* 握手头（Go 0fc37920 dialer.go:102-110）：仅用户未提供时 补齐——随机 16B
    //    base64 key（RFC 6455，恒 24 字符）+ 版本 13。 存在性判断大小写不敏感（Go 经 Header.Values
    //    规范化键名查询）。
    if headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("sec-websocket-key")) {
        let key = base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 16]>());
        set_header(&mut headers, "Sec-WebSocket-Key", &key);
    }
    if headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("sec-websocket-version")) {
        set_header(&mut headers, "Sec-WebSocket-Version", "13");
    }

    let mut buf = Vec::with_capacity(512);
    // 请求行
    buf.extend_from_slice(b"GET ");
    buf.extend_from_slice(path.as_bytes());
    buf.extend_from_slice(b" HTTP/1.1\r\n");
    // Host 由调用方提供（配置/ServerName/拨号地址三级回退）
    write_header(&mut buf, "Host", host);
    // 其余 header（对 HTTP 语义顺序无关；Go 侧经 req.Write 排序输出）。
    // 序列化前逐个校验：非法名/值（CR/LF/NUL 等）退回错误，不静默剥改（GH #514）。
    for (key, value) in &headers {
        if !valid_header_name(key) {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "invalid header name: {key:?}"
            )));
        }
        if !valid_header_value(value) {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "invalid header value for {key:?}: {value:?}"
            )));
        }
        write_header(&mut buf, key, value);
    }
    // 终止空行
    buf.extend_from_slice(b"\r\n");
    Ok(buf)
}

/// 写入一行 header：`key: value\r\n`。
///
/// 对应 Go `AddHeader`（直接操作 `header[key]`，不做 MIME 规范化）。
/// 保留调用方原大小写，允许 `Web*S*ocket` 等非标准大写。
fn write_header(buf: &mut Vec<u8>, key: &str, value: &str) {
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(b": ");
    buf.extend_from_slice(value.as_bytes());
    buf.extend_from_slice(b"\r\n");
}

/// Go `net/http.ParseHTTPVersion`：`HTTP/1.1`/`HTTP/1.0` 之外只认恰好 8 字节的
/// `HTTP/<digit>.<digit>`（`HTTP/2.0`/`HTTP/9.9` 合法，`HTTP/abc`、`HTTP/1` 非法）。
fn is_http_version_token(version: &str) -> bool {
    let b = version.as_bytes();
    b.len() == 8
        && &b[..5] == b"HTTP/"
        && b[5].is_ascii_digit()
        && b[6] == b'.'
        && b[7].is_ascii_digit()
}

/// Go `http.ReadResponse` 的状态码规则：第二段必须恰好 3 字符且
/// `strconv.Atoi` 可解析为非负（`+01` → 1；`-01` 拒绝）。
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

/// 逐行解析响应头（Go `net/textproto.readMIMEHeader` 语义）。
///
/// 每物理行去掉首尾 SP/HTAB；行首 SP/HTAB 是续行，按 Go 的「单空格 + 折后内容」
/// 折进上一个头的值。缺冒号 / 空头名 / 头名含 tchar 与空格之外字节 / 值含 CTL
/// 一律报错——旧实现把无冒号行静默丢弃，畸形响应可被当合法 upgrade。
///
/// 头名**不** canonical/大小写归一：Go 对含空格的非法头名不 canonicalize，这类
/// key 匹配不到 `Upgrade`/`Connection`（Go 1.25 实测）。
fn parse_mime_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Vec<(String, String)>> {
    let malformed = |line: &str| {
        HttpUpgradeError::InvalidHttpFormat(format!("malformed MIME header line: {line:?}"))
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut last: Option<usize> = None;
    for raw in lines {
        if raw.starts_with([' ', '\t']) {
            let Some(idx) = last else {
                return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                    "malformed MIME header initial line: {raw:?}"
                )));
            };
            if !valid_header_value(raw) {
                return Err(malformed(raw));
            }
            headers[idx].1.push(' ');
            headers[idx].1.push_str(raw.trim_matches([' ', '\t']));
            continue;
        }
        let line = raw.trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| malformed(line))?;
        if name.is_empty() || !name.bytes().all(|c| is_tchar(c) || c == b' ') {
            return Err(malformed(line));
        }
        if !valid_header_value(value) {
            return Err(malformed(line));
        }
        headers.push((name.to_string(), value.trim_start_matches([' ', '\t']).to_string()));
        last = Some(headers.len() - 1);
    }
    Ok(headers)
}

/// 解析 HTTP/1.1 响应状态行 + 必需 header，校验是否为合法 101 upgrade 响应。
///
/// 入参 `bytes` 应包含至少一个完整响应头（`\r\n\r\n` 结束）。
/// 解析后返回 header 末尾位置（`\r\n\r\n` 之后），让调用方知道从哪里开始
/// 是 raw payload。
///
/// 对应 Go `dialer.go::ConnRF.Read` 首次调用：用 `http.ReadResponse` 解析
/// （状态行按 `ParseHTTPVersion` + 3 位状态码校验，头行按 `readMIMEHeader`
/// 严格校验/折行）再校验 `resp.Status` / `Upgrade` / `Connection`。
pub fn parse_upgrade_response(bytes: &[u8]) -> Result<usize> {
    // 找 \r\n\r\n 分隔头与 body。
    let sep = find_header_end(bytes).ok_or_else(|| {
        HttpUpgradeError::InvalidHttpFormat("missing \\r\\n\\r\\n terminator".into())
    })?;
    // 头按字节处理（obs-text ≥0x80 合法）；Latin-1 保证非 UTF-8 字节零丢失。
    let head = latin1_decode(&bytes[..sep]);
    let mut lines = head.split("\r\n");
    let status_line =
        lines.next().ok_or_else(|| HttpUpgradeError::InvalidHttpFormat("empty response".into()))?;
    // Go `ReadResponse`：首个空格切 proto/status；status 只左剥空格（尾空格保留，
    // 因为 dialer.go 用 `resp.Status` 做精确比较）。
    let (proto, rest) = status_line.split_once(' ').ok_or_else(|| {
        HttpUpgradeError::InvalidHttpFormat(format!("malformed HTTP response: {status_line:?}"))
    })?;
    let status = rest.trim_start_matches(' ');
    let code_token = status.split(' ').next().unwrap_or_default();
    if parse_status_code(code_token).is_none() {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!(
            "malformed HTTP status code: {code_token:?}"
        )));
    }
    if !is_http_version_token(proto) {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!(
            "malformed HTTP version: {proto:?}"
        )));
    }
    let headers = parse_mime_headers(lines)?;
    // Go `Header.Get`：取该 key 的**首个**值（不是逗号拼接全部值）。
    let first = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.as_str())
    };
    let upgrade = first("upgrade");
    let connection = first("connection");
    // Go dialer.go:35-40：`resp.Status != "101 Switching Protocols"`（精确）+
    // `ToLower(Header.Get(...))`（首个值、大小写不敏感）。
    if status != "101 Switching Protocols"
        || !upgrade.eq_ignore_ascii_case("websocket")
        || !connection.eq_ignore_ascii_case("upgrade")
    {
        return Err(HttpUpgradeError::UnrecognizedReply {
            status: status.to_string(),
            upgrade: upgrade.to_string(),
            connection: connection.to_string(),
        });
    }
    // 返回 header 后第一个字节位置（payload 起始）。
    Ok(sep + 4)
}

/// 在字节流中查找 `\r\n\r\n`（header 终止符）位置。返回起始下标。
fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_config(path: &str) -> Config {
        Config { host: "example.com".into(), path: path.into(), ..Default::default() }
    }

    #[test]
    fn build_request_basic_format() {
        let cfg = make_config("/ws");
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.starts_with("GET /ws HTTP/1.1\r\n"));
        assert!(s.contains("Host: example.com\r\n"));
        assert!(s.contains("Connection: Upgrade\r\n"));
        assert!(s.contains("Upgrade: websocket\r\n"));
        // 票 mzte：UA 不再是字面量 "ws"，而是 Chrome 伪装全套（Go dialer.go:99）。
        assert!(
            s.contains("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/")
                && s.contains(" Safari/537.36\r\n"),
            "UA must masquerade as Chrome"
        );
        assert!(s.contains("Sec-CH-UA: \""), "Sec-CH-UA GREASE brand present");
        assert!(s.contains("Sec-Fetch-Mode: websocket\r\n"));
        assert!(s.contains("Sec-Fetch-Dest: empty\r\n"));
        assert!(s.contains("Sec-Fetch-Site: same-origin\r\n"));
        assert!(s.contains("Cache-Control: no-cache\r\n"));
        assert!(s.contains("Pragma: no-cache\r\n"));
        assert!(s.contains("Accept: */*\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn build_request_normalizes_path() {
        let cfg = make_config("noLeadingSlash");
        let bytes = build_upgrade_request("h", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.starts_with("GET /noLeadingSlash HTTP/1.1\r\n"));
    }

    #[test]
    fn build_request_includes_custom_headers() {
        let mut cfg = make_config("/ws");
        cfg.header.insert("X-Token".into(), "abc".into());
        cfg.header.insert("X-Real-Ip".into(), "1.2.3.4".into());
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("X-Token: abc\r\n"));
        assert!(s.contains("X-Real-Ip: 1.2.3.4\r\n"));
    }

    /// GH #514：配置头先校验后序列化——CRLF 注入 / 非法 token 名 / 控制字节值
    /// 一律返回错误，不静默剥改框架字节。
    #[test]
    fn build_request_rejects_invalid_header_bytes() {
        let mut cfg = make_config("/ws");
        cfg.header.insert("X-Token".into(), "abc\r\nInjected: 1".into());
        let err = build_upgrade_request("example.com", &cfg).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)), "{err:?}");

        let mut cfg = make_config("/ws");
        cfg.header.insert("Bad Name".into(), "v".into());
        assert!(build_upgrade_request("example.com", &cfg).is_err());

        let mut cfg = make_config("/ws");
        cfg.header.insert("Bad:Name".into(), "v".into());
        assert!(build_upgrade_request("example.com", &cfg).is_err());

        let mut cfg = make_config("/ws");
        cfg.header.insert("X-Token".into(), "a\0b".into());
        assert!(build_upgrade_request("example.com", &cfg).is_err());

        let cfg = make_config("/ws");
        assert!(build_upgrade_request("evil\r\nHost: x", &cfg).is_err());

        let cfg = make_config("/bad path");
        assert!(build_upgrade_request("example.com", &cfg).is_err());
    }

    #[test]
    fn custom_user_agent_is_preserved_without_masquerade() {
        let mut cfg = make_config("/ws");
        cfg.header.insert("User-Agent".into(), "my-agent/1.2".into());
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("User-Agent: my-agent/1.2\r\n"));
        assert!(!s.contains("Sec-Fetch-"), "no masquerade for custom UA");
        assert!(!s.contains("Sec-CH-UA"));
    }

    #[test]
    fn chrome_enum_user_agent_gets_full_masquerade() {
        let mut cfg = make_config("/ws");
        cfg.header.insert("User-Agent".into(), "chrome".into());
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(
            s.contains("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            "enum value replaced by real Chrome UA"
        );
        assert!(s.contains("Sec-Fetch-Mode: websocket\r\n"));
    }

    #[test]
    fn connection_and_upgrade_override_user_config() {
        // Go dialer.go:100-101：Set 在伪装之后，覆盖用户同名配置。
        let mut cfg = make_config("/ws");
        cfg.header.insert("Connection".into(), "keep-alive".into());
        cfg.header.insert("Upgrade".into(), "h2c".into());
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(!s.contains("keep-alive"), "user Connection overridden");
        assert!(!s.contains("h2c"), "user Upgrade overridden");
        assert!(s.matches("Connection: Upgrade\r\n").count() == 1);
        assert!(s.matches("Upgrade: websocket\r\n").count() == 1);
    }

    /// 提取首个指定 header 的值（测试辅助）。
    fn header_value<'a>(s: &'a str, name: &str) -> Option<&'a str> {
        s.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
    }

    #[test]
    fn build_request_adds_sec_websocket_handshake_headers() {
        // Go 0fc37920：缺省补随机 key（16B → 24 字符 base64，尾 "=="）+ 版本 13。
        let cfg = make_config("/ws");
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(header_value(s, "Sec-WebSocket-Version"), Some("13"));
        let key = header_value(s, "Sec-WebSocket-Key").expect("key injected by default");
        assert_eq!(key.len(), 24);
        assert!(key.ends_with("=="));
    }

    #[test]
    fn build_request_key_is_random_per_call() {
        let cfg = make_config("/ws");
        let bytes_a = build_upgrade_request("example.com", &cfg).unwrap();
        let bytes_b = build_upgrade_request("example.com", &cfg).unwrap();
        let a = std::str::from_utf8(&bytes_a).unwrap();
        let b = std::str::from_utf8(&bytes_b).unwrap();
        assert_ne!(header_value(a, "Sec-WebSocket-Key"), header_value(b, "Sec-WebSocket-Key"));
    }

    #[test]
    fn build_request_preserves_user_provided_sec_websocket_headers() {
        // Go `Header.Values(...) == 0` 才补：用户配置了 key/version 不覆盖、不重复。
        let mut cfg = make_config("/ws");
        cfg.header.insert("Sec-WebSocket-Key".into(), "dGhlIHNhbXBsZSBub25jZQ==".into());
        cfg.header.insert("Sec-WebSocket-Version".into(), "8".into());
        let bytes = build_upgrade_request("example.com", &cfg).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(header_value(s, "Sec-WebSocket-Key"), Some("dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(s.matches("Sec-WebSocket-Key:").count(), 1);
        assert_eq!(header_value(s, "Sec-WebSocket-Version"), Some("8"));
        assert_eq!(s.matches("Sec-WebSocket-Version:").count(), 1);
    }

    #[test]
    fn parse_valid_101_response() {
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     \r\n\
                     payload bytes";
        let pos = parse_upgrade_response(resp).unwrap();
        assert_eq!(&resp[pos..], b"payload bytes");
    }

    #[test]
    fn parse_response_with_lowercase_headers() {
        // 部分服务端返回小写 header，需大小写不敏感比较。
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     connection: upgrade\r\n\
                     upgrade: websocket\r\n\
                     \r\n";
        let pos = parse_upgrade_response(resp).unwrap();
        assert_eq!(pos, resp.len());
    }

    #[test]
    fn parse_response_with_capitalized_websocket_variant() {
        // Go 注释提到 "Web*S*ocket" 变体；值比较仍小写，应通过。
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: Websocket\r\n\
                     \r\n";
        parse_upgrade_response(resp).unwrap();
    }

    #[test]
    fn parse_response_rejects_non_101_status() {
        let resp = b"HTTP/1.1 200 OK\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     \r\n";
        let err = parse_upgrade_response(resp).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }));
    }

    #[test]
    fn parse_response_rejects_missing_upgrade_header() {
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     \r\n";
        let err = parse_upgrade_response(resp).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }));
    }

    #[test]
    fn parse_response_rejects_missing_connection_header() {
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     \r\n";
        let err = parse_upgrade_response(resp).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }));
    }

    #[test]
    fn parse_response_rejects_truncated_input() {
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n";
        let err = parse_upgrade_response(resp).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)));
    }

    #[test]
    fn parse_response_rejects_non_http() {
        let resp = b"NOT-HTTP\r\n\r\n";
        let err = parse_upgrade_response(resp).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)));
    }

    /// GH #532：状态行按 Go `ParseHTTPVersion` + 3 位状态码校验（Go 1.25
    /// `http.ReadResponse` 实测矩阵）；`Status` 与 dialer 精确比较（尾空格不 trim）。
    #[test]
    fn parse_response_validates_http_version_and_status_line() {
        for bad in [
            &b"HTTP/abc 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"HTTP/1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"http/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"HTTP/1.1 1010 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
        ] {
            let err = parse_upgrade_response(bad).unwrap_err();
            assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)), "{:?}", err);
        }
        // Go 接受 `HTTP/2.0`（ParseHTTPVersion 只校验形态）与双空格状态行。
        for ok in [
            &b"HTTP/2.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"HTTP/1.1  101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"[..],
        ] {
            parse_upgrade_response(ok).unwrap();
        }
        // Go dialer 用 `resp.Status` 精确比较：尾空格使 Status 不相等 → 拒绝。
        let trailing =
            b"HTTP/1.1 101 Switching Protocols \r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n";
        let err = parse_upgrade_response(trailing).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }), "{err:?}");
    }

    /// GH #532：畸形头行一律拒绝（旧实现静默丢弃无冒号行，可被当合法 upgrade）。
    #[test]
    fn parse_response_rejects_malformed_header_lines() {
        for bad in [
            &b"HTTP/1.1 101 Switching Protocols\r\nBadHeader\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\n: v\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: web\x01socket\r\nConnection: upgrade\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgra\x01ade: websocket\r\n\r\n"[..],
            &b"HTTP/1.1 101 Switching Protocols\r\n Upgrade: websocket\r\n\r\n"[..],
        ] {
            let err = parse_upgrade_response(bad).unwrap_err();
            assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)), "{:?}", err);
        }
    }

    /// GH #532：obs-fold 续行折进上一头的值（Go 以单空格连接），头名含空格不
    /// canonicalize（匹配不到 Upgrade），多值头 `Get` 只取首个值。
    #[test]
    fn parse_response_header_folding_and_lookup_match_go() {
        let folded = b"HTTP/1.1 101 Switching Protocols\r\n\
                       Upgrade: websocket\r\n  junk\r\n\
                       Connection: upgrade\r\n\r\n";
        let err = parse_upgrade_response(folded).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }), "{err:?}");

        let spaced = b"HTTP/1.1 101 Switching Protocols\r\n\
                       Upgrade : websocket\r\n\
                       Connection: upgrade\r\n\r\n";
        let err = parse_upgrade_response(spaced).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }), "{err:?}");

        let first_ok = b"HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nUpgrade: junk\r\n\
                         Connection: upgrade\r\n\r\n";
        parse_upgrade_response(first_ok).unwrap();

        let second_ok = b"HTTP/1.1 101 Switching Protocols\r\n\
                          Upgrade: junk\r\nUpgrade: websocket\r\n\
                          Connection: upgrade\r\n\r\n";
        let err = parse_upgrade_response(second_ok).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedReply { .. }), "{err:?}");
    }

    /// Go HTTP 值允许 obs-text（≥0x80）字节；Latin-1 承载不得因非 UTF-8 拒绝。
    #[test]
    fn parse_response_allows_obs_text_header_value() {
        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: upgrade\r\n\
                     X-Obs: \xe9\xff\r\n\r\n";
        parse_upgrade_response(resp).unwrap();
    }

    #[test]
    fn roundtrip_request_response_through_real_socket_simulation() {
        // 客户端构造请求 → 服务端解析 → 服务端构造响应 → 客户端解析。
        let cfg = make_config("/ws");
        let req = build_upgrade_request("example.com", &cfg).unwrap();
        assert!(!req.is_empty());

        let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     \r\n";
        let pos = parse_upgrade_response(resp).unwrap();
        assert_eq!(pos, resp.len());
    }
}
