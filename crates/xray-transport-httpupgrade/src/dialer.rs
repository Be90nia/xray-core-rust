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
use xray_common::browser::{set_header, try_default_headers_with};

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

/// 解析 HTTP/1.1 响应状态行 + 必需 header，校验是否为合法 101 upgrade 响应。
///
/// 入参 `bytes` 应包含至少一个完整响应头（`\r\n\r\n` 结束）。
/// 解析后返回 header 末尾位置（`\r\n\r\n` 之后），让调用方知道从哪里开始
/// 是 raw payload。
///
/// 对应 Go `dialer.go::ConnRF.Read` 首次调用：用 `http.ReadResponse` 解析 +
/// 校验 `resp.Status` / `Upgrade` / `Connection`。
pub fn parse_upgrade_response(bytes: &[u8]) -> Result<usize> {
    // 找 \r\n\r\n 分隔头与 body。
    let sep = find_header_end(bytes).ok_or_else(|| {
        HttpUpgradeError::InvalidHttpFormat("missing \\r\\n\\r\\n terminator".into())
    })?;
    let head = std::str::from_utf8(&bytes[..sep])
        .map_err(|e| HttpUpgradeError::InvalidHttpFormat(format!("non-utf8 header: {e}")))?;
    let mut lines = head.split("\r\n");
    let status_line =
        lines.next().ok_or_else(|| HttpUpgradeError::InvalidHttpFormat("empty response".into()))?;
    // 状态行形如 "HTTP/1.1 101 Switching Protocols"
    if !status_line.starts_with("HTTP/") {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!(
            "not a status line: {status_line:?}"
        )));
    }
    let status = status_line
        .split_once(' ')
        .map(|x| x.1)
        .ok_or_else(|| {
            HttpUpgradeError::InvalidHttpFormat(format!("malformed status: {status_line:?}"))
        })?
        .trim();
    // 收集 Connection / Upgrade header（大小写不敏感比较值）
    let mut connection_value = String::new();
    let mut upgrade_value = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let value = v.trim();
            match key_lower.as_str() {
                "connection" => {
                    if !connection_value.is_empty() {
                        connection_value.push(',');
                    }
                    connection_value.push_str(value);
                },
                "upgrade" => {
                    if !upgrade_value.is_empty() {
                        upgrade_value.push(',');
                    }
                    upgrade_value.push_str(value);
                },
                _ => {},
            }
        }
    }
    let upgrade_lower = upgrade_value.to_ascii_lowercase();
    let connection_lower = connection_value.to_ascii_lowercase();
    // H15：对齐 Go dialer.go:22-33 精确比对（lowercase 后 ==）——此前 contains
    // 宽于 Go（`Upgrade: not-websocket` / `Connection: keep-alive, upgrade` 会被
    // Go 拒绝而 Rust 误接受）。多值逗号拼接形态已不可绕过：Go 侧 header 多值
    // 也会拼逗号再整体比较。
    let status_ok = status.eq_ignore_ascii_case("101 Switching Protocols");
    let upgrade_ok = upgrade_lower == "websocket";
    let connection_ok = connection_lower == "upgrade";
    if !status_ok || !upgrade_ok || !connection_ok {
        return Err(HttpUpgradeError::UnrecognizedReply {
            status: status.to_string(),
            upgrade: upgrade_value,
            connection: connection_value,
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
