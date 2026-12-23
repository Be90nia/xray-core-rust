//! 服务端握手——HTTP/1.1 GET 请求解析 + 101 Switching Protocols 响应构造。
//!
//! 对应 Go `transport/internet/httpupgrade/hub.go`。
//!
//! ## 切片1 边界
//!
//! 实现握手字节流的纯函数解析与构造（`parse_upgrade_request` /
//! `build_upgrade_response`），不涉及实际网络 IO。`keepAccepting` 循环、
//! TLS 包装、PROXY protocol 解析留切片2。

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

use base64::Engine;
use sha1::{Digest, Sha1};

use crate::{
    config::Config,
    dialer::{is_tchar, valid_header_value},
    error::{HttpUpgradeError, Result},
};

/// 服务端解析后的请求摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    /// 请求行 path（`req.URL.Path`）。已校验与 `config.normalized_path()` 一致。
    pub path: String,
    /// `Host` header 值。已校验（若配置要求）。
    pub host: String,
    /// 所有 header（小写键），保留原始顺序信息丢失（HashMap）。
    pub headers: HashMap<String, String>,
    /// `X-Forwarded-For` 解析结果（按从近到远顺序，`0` 是最源端）。
    pub forwarded_for: Vec<IpAddr>,
}

/// 解析客户端 HTTP/1.1 GET upgrade 请求，并按 `config` 校验。
///
/// 入参 `bytes` 应包含完整请求头（`\r\n\r\n` 结束）。
/// 返回解析后的 [`UpgradeRequest`]。
///
/// 对应 Go `hub.go::server.upgrade`（请求部分）+ host/path 校验；请求行/头行的
/// 语法与严格度对齐 `http.ReadRequest`（`net/http` + `net/textproto`），path 比对
/// 用 Go `req.URL.Path` 语义（query 剥离 + percent 解码），见 GH #509。
pub fn parse_upgrade_request(bytes: &[u8], config: &Config) -> Result<UpgradeRequest> {
    let sep = find_header_end(bytes).ok_or_else(|| {
        HttpUpgradeError::InvalidHttpFormat("missing \\r\\n\\r\\n terminator".into())
    })?;
    let head = std::str::from_utf8(&bytes[..sep])
        .map_err(|e| HttpUpgradeError::InvalidHttpFormat(format!("non-utf8 request: {e}")))?;
    let mut lines = head.split("\r\n");
    // Go `http.readRequest`：跳过请求行前的空行。
    let request_line = loop {
        match lines.next() {
            Some("") => continue,
            Some(line) => break line,
            None => return Err(HttpUpgradeError::InvalidHttpFormat("empty request".into())),
        }
    };
    let (method, target, _version) = parse_request_line(request_line)?;
    if method != "GET" {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!("expected GET, got {method:?}")));
    }
    let (raw_path, url_host) = split_request_target(target)?;
    let path_bytes = percent_decode_path(&raw_path)?;

    // 头行严格解析：必须有合法 token 名与冒号、值禁 CTL；行首 SP/HTAB 是
    // obs-fold 续行（Go `readContinuedLineSlice`：trim 后单空格拼接）。
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            let Some((_, value)) = pairs.last_mut() else {
                return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                    "malformed MIME header initial line: {line:?}"
                )));
            };
            if !valid_header_value(line) {
                return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                    "malformed MIME header line: {line:?}"
                )));
            }
            value.push(' ');
            value.push_str(trim_ows(line));
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "malformed MIME header line: {line:?}"
            )));
        };
        // Go `canonicalMIMEHeaderKey`：非空且只含 token 字节（容忍名里空格，
        // go.dev/issue/34540）。
        if name.is_empty() || !name.bytes().all(|c| is_tchar(c) || c == b' ') {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "malformed MIME header key: {name:?}"
            )));
        }
        if !valid_header_value(value) {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "malformed MIME header line: {line:?}"
            )));
        }
        pairs.push((trim_ows(name).to_ascii_lowercase(), trim_ows(value).to_string()));
    }
    // Go `http.ReadRequest`：多个 Host 头 → "too many Host headers" 断链。
    if pairs.iter().filter(|(name, _)| name.as_str() == "host").count() > 1 {
        return Err(HttpUpgradeError::InvalidHttpFormat("too many Host headers".into()));
    }
    // Go `Header.Get` = 该字段首个值（重复字段保留首值，供 Connection/Upgrade/
    // XFF 判定）。
    let mut headers: HashMap<String, String> = HashMap::new();
    for (name, value) in pairs {
        headers.entry(name).or_insert(value);
    }

    // Go `http.readRequest`：绝对 URI 的 URL.Host 优先，否则取 Host 头。
    let host = url_host
        .filter(|h| !h.is_empty())
        .or_else(|| headers.get("host").cloned())
        .unwrap_or_default();

    // 校验 Host（如果 config 配置了 host）。
    if !config.host.is_empty() && !is_valid_http_host(&host, &config.host) {
        return Err(HttpUpgradeError::BadHost { host });
    }

    // 校验 Path：比对 `req.URL.Path`（query 已剥离、percent 已解码）。
    let expected_path = config.normalized_path();
    if path_bytes != expected_path.as_bytes() {
        return Err(HttpUpgradeError::BadPath {
            path: String::from_utf8_lossy(&path_bytes).into_owned(),
        });
    }
    let path = expected_path;

    // 校验 Connection / Upgrade header（Go `Header.Get` → 首值）。
    let connection = headers.get("connection").cloned().unwrap_or_default();
    let upgrade = headers.get("upgrade").cloned().unwrap_or_default();
    if !connection.eq_ignore_ascii_case("upgrade") || !upgrade.eq_ignore_ascii_case("websocket") {
        return Err(HttpUpgradeError::UnrecognizedRequest { connection, upgrade });
    }

    // 解析 X-Forwarded-For。
    let forwarded_for =
        headers.get("x-forwarded-for").map(|v| parse_x_forwarded_for(v)).unwrap_or_default();

    Ok(UpgradeRequest { path, host, headers, forwarded_for })
}

/// Go `net/http.parseRequestLine` + `ParseHTTPVersion`：单空格两次切分，方法须为
/// token，版本须为 8 字节 `HTTP/<digit>.<digit>`。
fn parse_request_line(line: &str) -> Result<(&str, &str, &str)> {
    let malformed =
        || HttpUpgradeError::InvalidHttpFormat(format!("malformed request line: {line:?}"));
    let (method, rest) = line.split_once(' ').ok_or_else(malformed)?;
    let (target, version) = rest.split_once(' ').ok_or_else(malformed)?;
    if method.is_empty() || !method.bytes().all(is_tchar) || target.is_empty() {
        return Err(malformed());
    }
    let v = version.as_bytes();
    if v.len() != 8
        || &v[..5] != b"HTTP/"
        || !v[5].is_ascii_digit()
        || v[6] != b'.'
        || !v[7].is_ascii_digit()
    {
        return Err(malformed());
    }
    Ok((method, target, version))
}

/// 从请求目标解析 `(URL.Path 原始段, URL.Host)`，对齐 Go `url.ParseRequestURI`：
/// 只接受 absolute URI 或 path-absolute；query 用首个 `?` 剥离（fragment 按 Go
/// 注释「假定无 `#` 后缀」，`#` 属 path 字节）。
fn split_request_target(target: &str) -> Result<(String, Option<String>)> {
    // Go `stringContainsCTLByte`：CTL 字节在 URL 中非法。
    if target.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return Err(HttpUpgradeError::InvalidHttpFormat(format!(
            "invalid control character in request target: {target:?}"
        )));
    }
    if target == "*" {
        return Ok(("*".into(), None));
    }
    let (scheme, rest) = split_scheme(target);
    // query 在 authority 之前切分（Go `strings.Cut(rest, "?")`）。
    let (path_and_authority, _query) = rest.split_once('?').unwrap_or((rest, Default::default()));
    let (raw_path, host) = match scheme {
        Some(_) => match path_and_authority.strip_prefix("//") {
            Some(after) => match after.find('/') {
                Some(idx) => (&after[idx..], Some(parse_url_host(&after[..idx])?)),
                None => ("", Some(parse_url_host(after)?)),
            },
            // 无 authority 的绝对 URI：host 空（Go `OmitHost`），Path 即剩余部分。
            None => (path_and_authority, None),
        },
        None => {
            if !path_and_authority.starts_with('/') {
                return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                    "invalid URI for request: {target:?}"
                )));
            }
            (path_and_authority, None)
        },
    };
    Ok((raw_path.to_string(), host))
}

/// Go `url.getScheme`：`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`；不匹配
/// 时整串按无 scheme 处理。
fn split_scheme(target: &str) -> (Option<&str>, &str) {
    let Some((candidate, rest)) = target.split_once(':') else { return (None, target) };
    let mut chars = candidate.bytes();
    let Some(first) = chars.next() else { return (None, target) };
    if !first.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    {
        return (None, target);
    }
    (Some(candidate), rest)
}

/// Go `url.parseAuthority` + `parseHost`：剥 userinfo，校验 IP-literal 方括号与
/// `:port`（空或纯数字）形态。
fn parse_url_host(authority: &str) -> Result<String> {
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "invalid IP-literal in request target: {host:?}"
            )));
        };
        if !valid_optional_port(&rest[end + 1..]) {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "invalid port in request target: {host:?}"
            )));
        }
    } else if let Some(idx) = host.rfind(':') {
        if !valid_optional_port(&host[idx..]) {
            return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                "invalid port in request target: {host:?}"
            )));
        }
    }
    Ok(host.to_string())
}

/// Go `url.validOptionalPort`：空串或 `:` + 纯十进制数字。
fn valid_optional_port(s: &str) -> bool {
    match s.strip_prefix(':') {
        Some(port) => port.bytes().all(|b| b.is_ascii_digit()),
        None => s.is_empty(),
    }
}

/// Go `url.setPath` 的 percent 解码（`unescape(..., encodePath)`）：`%XX` 非法即
/// 拒；其余字节原样保留（`+` 在 path 里不是空格）。
fn percent_decode_path(raw: &str) -> Result<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|b| hex_val(*b)),
                bytes.get(i + 2).and_then(|b| hex_val(*b)),
            ) else {
                return Err(HttpUpgradeError::InvalidHttpFormat(format!(
                    "invalid URL escape in request target: {raw:?}"
                )));
            };
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Go `textproto.trimString(..., " \t")`。
fn trim_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// RFC 6455 全局 GUID，参与 `Sec-WebSocket-Accept` 计算
/// （Go hub.go 注释：magic number in RFC 6455）。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 构造 101 Switching Protocols 响应字节流。对应 Go `hub.go::server.upgrade`
/// 响应部分。
///
/// `ws_key` 为客户端 `Sec-WebSocket-Key`（`None` 或空串都不回 Accept——
/// Go `wsKey != ""`，0fc37920 hub.go:86-89）。
#[must_use]
pub fn build_upgrade_response(ws_key: Option<&str>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    buf.extend_from_slice(b"Connection: Upgrade\r\n");
    buf.extend_from_slice(b"Upgrade: websocket\r\n");
    if let Some(key) = ws_key.filter(|k| !k.is_empty()) {
        let mut sha = Sha1::new();
        sha.update(key.as_bytes());
        sha.update(WS_GUID.as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());
        buf.extend_from_slice(b"Sec-WebSocket-Accept: ");
        buf.extend_from_slice(accept.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

/// 解析 `X-Forwarded-For` header 值为 IP 列表。
///
/// 格式：`client, proxy1, proxy2`（按从源到近的顺序）。
/// 无效条目静默跳过（与 Go `ParseXForwardedFor` 一致）。
///
/// 对应 Go `common/protocol/http.ParseXForwardedFor`。
pub fn parse_x_forwarded_for(value: &str) -> Vec<IpAddr> {
    value.split(',').map(|s| s.trim()).filter_map(|s| s.parse::<IpAddr>().ok()).collect()
}

/// 按信任门控从请求头提取 `X-Forwarded-For` 覆盖源地址。对应 Go
/// `common/protocol/http/headers.go::ApplyTrustedXForwardedFor`（hub.go:89-94 应用点）。
///
/// 返回 `Some(addr)`（端口恒 0，对齐 Go `TCPAddr{IP, 0}`）仅当：`trusted`
/// 名单中任一 header 出现在请求中，且 XFF 首段（逗号前）解析为 IP。
/// 其余情况一律返回 `None`（调用方保持真实连接地址）：
/// - 请求无 XFF —— 无日志
/// - 名单命中但 XFF 首段非 IP —— 无日志（对齐 Go for 循环内直接 return）
/// - 无名单（默认不信任，防伪造）—— Go LogWarning
/// - 有名单但名单 header 均不在场 —— Go LogError（疑似伪造）
///
/// `headers` 为 `parse_upgrade_request` 产出的小写键 map；`trusted` 条目
/// 按小写匹配（Go `http.Header` 大小写不敏感语义）。
pub fn apply_trusted_x_forwarded_for(
    headers: &HashMap<String, String>,
    trusted: &[String],
) -> Option<SocketAddr> {
    let value = headers.get("x-forwarded-for").filter(|v| !v.is_empty())?;
    // 首段 + trim（Go value[:idx] 后 ParseAddress 对首尾非 alnum 串 TrimSpace）。
    let first = value.split(',').next().unwrap_or(value).trim();
    if trusted.iter().any(|t| headers.contains_key(t.to_ascii_lowercase().as_str())) {
        return first.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0));
    }
    if trusted.is_empty() {
        crate::LOG.warn(format!(
            "xff={value} received \"X-Forwarded-For\" but \"sockopt.trustedXForwardedFor\" is not configured; ignoring it and using the real remote address"
        ));
    } else {
        crate::LOG.warn(format!("xff={value} ignored potentially forged \"X-Forwarded-For\""));
    }
    None
}

/// 校验请求 Host 是否匹配配置允许的 host 列表（逗号分隔）。
///
/// 单个 host 的比对走 Go `internet.IsValidHTTPHost`（H2 对齐 internet.go:8-16：
/// lowercase + 请求侧剥端口 + 精确匹配，见
/// [`xray_common::protocol::http::is_valid_http_host`]）。
fn is_valid_http_host(actual: &str, allowed: &str) -> bool {
    allowed
        .split(',')
        .map(str::trim)
        .any(|allowed_host| xray_common::protocol::http::is_valid_http_host(actual, allowed_host))
}

/// 在字节流中查找 `\r\n\r\n`（header 终止符）位置。返回起始下标。
fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_config(host: &str, path: &str) -> Config {
        Config { host: host.into(), path: path.into(), ..Default::default() }
    }

    fn make_request(host: &str, path: &str) -> Vec<u8> {
        format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             \r\n"
        )
        .into_bytes()
    }

    #[test]
    fn parse_valid_request() {
        let cfg = make_config("", "/ws");
        let bytes = make_request("example.com", "/ws");
        let req = parse_upgrade_request(&bytes, &cfg).unwrap();
        assert_eq!(req.path, "/ws");
        assert_eq!(req.host, "example.com");
        assert_eq!(req.headers.get("connection").map(String::as_str), Some("Upgrade"));
        assert!(req.forwarded_for.is_empty());
    }

    #[test]
    fn parse_rejects_wrong_path() {
        let cfg = make_config("", "/ws");
        let bytes = make_request("h", "/other");
        let err = parse_upgrade_request(&bytes, &cfg).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::BadPath { .. }));
    }

    #[test]
    fn parse_rejects_wrong_host_when_configured() {
        let cfg = make_config("allowed.example", "/ws");
        let bytes = make_request("evil.example", "/ws");
        let err = parse_upgrade_request(&bytes, &cfg).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::BadHost { .. }));
    }

    #[test]
    fn parse_allows_any_host_when_config_empty() {
        let cfg = make_config("", "/ws");
        let bytes = make_request("anything.example", "/ws");
        parse_upgrade_request(&bytes, &cfg).unwrap();
    }

    #[test]
    fn parse_allows_multiple_allowed_hosts() {
        let cfg = make_config("a.com, b.com, c.com", "/ws");
        for h in &["a.com", "b.com", "c.com"] {
            let bytes = make_request(h, "/ws");
            parse_upgrade_request(&bytes, &cfg).unwrap();
        }
    }

    #[test]
    fn parse_rejects_missing_upgrade_header() {
        let cfg = make_config("", "/ws");
        let bytes = b"GET /ws HTTP/1.1\r\n\
                       Host: h\r\n\
                       Connection: Upgrade\r\n\
                       \r\n";
        let err = parse_upgrade_request(bytes, &cfg).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::UnrecognizedRequest { .. }));
    }

    #[test]
    fn parse_rejects_non_get_method() {
        let cfg = make_config("", "/");
        let bytes = b"POST / HTTP/1.1\r\n\r\n";
        let err = parse_upgrade_request(bytes, &cfg).unwrap_err();
        assert!(matches!(err, HttpUpgradeError::InvalidHttpFormat(_)));
    }

    /// GH #509：path 用 Go `req.URL.Path` 语义——query 剥离、percent 解码。
    #[test]
    fn parse_path_uses_go_url_path_semantics() {
        let cfg = make_config("", "/ws");
        for path in ["/ws?x=1", "/%77s", "/ws?next=/other"] {
            let bytes = make_request("h", path);
            let req = parse_upgrade_request(&bytes, &cfg).unwrap();
            assert_eq!(req.path, "/ws", "request target {path:?}");
        }
        // 非法 percent 转义是 URL 解析错误（Go `EscapeError`）。
        let bytes = make_request("h", "/ws%zz");
        assert!(parse_upgrade_request(&bytes, &cfg).is_err());
        // query 里的 path 不参与比对。
        let bytes = make_request("h", "/other?p=/ws");
        assert!(matches!(
            parse_upgrade_request(&bytes, &cfg).unwrap_err(),
            HttpUpgradeError::BadPath { .. }
        ));
    }

    /// GH #509：请求行版本按 Go `ParseHTTPVersion`（HTTP/d.d），并对畸形版本、
    /// 缺段、方法 token 非法整条拒。
    #[test]
    fn parse_request_line_version_and_shape() {
        let cfg = make_config("", "/ws");
        let base = "\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        for ok in ["HTTP/1.0", "HTTP/1.1", "HTTP/9.9"] {
            let bytes = format!("GET /ws {ok}{base}");
            assert!(parse_upgrade_request(bytes.as_bytes(), &cfg).is_ok(), "{ok}");
        }
        for bad in ["HTTP/2", "HTTP/1", "HTTP/2.0.0", "http/1.1", ""] {
            let bytes = format!("GET /ws {bad}{base}");
            assert!(
                parse_upgrade_request(bytes.as_bytes(), &cfg).is_err(),
                "version {bad:?} must be rejected"
            );
        }
        for bad in ["GET  /ws HTTP/1.1", "GET /ws  HTTP/1.1", "GET /ws HTTP/1.1 "] {
            let bytes = format!("{bad}{base}");
            assert!(parse_upgrade_request(bytes.as_bytes(), &cfg).is_err(), "{bad:?}");
        }
    }

    /// GH #509：头行按 Go textproto 严格度——无冒号/非法 token 名/值含 CTL 一律
    /// 拒（不静默丢弃），重复字段取首值，重复 Host 拒绝。
    #[test]
    fn parse_headers_match_go_textproto_strictness() {
        let cfg = make_config("", "/ws");
        let mk = |extra: &str| {
            format!(
                "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{extra}\r\n"
            )
        };
        for bad in [
            "BadHeader\r\n",    // 无冒号
            ": v\r\n",          // 空头名
            "Bad\tName: v\r\n", // 名含 tab
            "Bad(Name: v\r\n",  // 名含非 token
            "X-A: a\x01b\r\n",  // 值含 CTL
            "X-A: a\0b\r\n",    // 值含 NUL
        ] {
            let bytes = mk(bad);
            assert!(parse_upgrade_request(bytes.as_bytes(), &cfg).is_err(), "{bad:?}");
        }
        // 名里的空格是 Go 刻意容忍（go.dev/issue/34540）。
        let bytes = mk("Ho st: v\r\n");
        assert!(parse_upgrade_request(bytes.as_bytes(), &cfg).is_ok());

        // 重复 Host → Go "too many Host headers"。
        let bytes = "GET /ws HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert!(parse_upgrade_request(bytes.as_bytes(), &cfg).is_err());

        // 重复 Connection：Go `Header.Get` 只取首值。
        let first_ok = "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nConnection: close\r\nUpgrade: websocket\r\n\r\n";
        assert!(parse_upgrade_request(first_ok.as_bytes(), &cfg).is_ok());
        let first_bad = "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: close\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert!(parse_upgrade_request(first_bad.as_bytes(), &cfg).is_err());
    }

    /// GH #509：absolute-form 目标取 URL.Host（Host 头不参与选路），非法端口
    /// 按 Go `parseHost` 拒绝。
    #[test]
    fn parse_absolute_form_uses_url_host() {
        let cfg = make_config("", "/ws");
        let bytes = b"GET http://example.com/ws HTTP/1.1\r\nHost: ignored.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let req = parse_upgrade_request(bytes, &cfg).unwrap();
        assert_eq!(req.host, "example.com");
        assert_eq!(req.path, "/ws");

        let bytes = b"GET http://example.com:abc/ws HTTP/1.1\r\nHost: ignored.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert!(parse_upgrade_request(bytes, &cfg).is_err());
    }

    #[test]
    fn parse_extracts_x_forwarded_for() {
        let cfg = make_config("", "/ws");
        let bytes = b"GET /ws HTTP/1.1\r\n\
                       Host: h\r\n\
                       Connection: Upgrade\r\n\
                       Upgrade: websocket\r\n\
                       X-Forwarded-For: 10.0.0.1, 192.168.1.1, 172.16.0.1\r\n\
                       \r\n";
        let req = parse_upgrade_request(bytes, &cfg).unwrap();
        assert_eq!(req.forwarded_for.len(), 3);
        assert_eq!(req.forwarded_for[0].to_string(), "10.0.0.1");
        assert_eq!(req.forwarded_for[2].to_string(), "172.16.0.1");
    }

    #[test]
    fn parse_skips_invalid_xff_entries() {
        let cfg = make_config("", "/ws");
        let bytes = b"GET /ws HTTP/1.1\r\n\
                       Host: h\r\n\
                       Connection: Upgrade\r\n\
                       Upgrade: websocket\r\n\
                       X-Forwarded-For: 10.0.0.1, not-an-ip, ::1\r\n\
                       \r\n";
        let req = parse_upgrade_request(bytes, &cfg).unwrap();
        assert_eq!(req.forwarded_for.len(), 2);
    }

    #[test]
    fn build_response_format() {
        let bytes = build_upgrade_response(None);
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(s.contains("Connection: Upgrade\r\n"));
        assert!(s.contains("Upgrade: websocket\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn build_response_accept_matches_rfc6455_vector() {
        // Go 0fc37920 hub.go:86-89 + RFC 6455 §1.3 官方向量。
        let bytes = build_upgrade_response(Some("dGhlIHNhbXBsZSBub25jZQ=="));
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    }

    #[test]
    fn build_response_empty_key_omits_accept() {
        // Go `wsKey != ""`：空值等同缺失。
        for key in [None, Some("")] {
            let bytes = build_upgrade_response(key);
            let s = std::str::from_utf8(&bytes).unwrap();
            assert!(!s.contains("Sec-WebSocket-Accept"));
        }
    }

    #[test]
    fn parse_xff_helper_directly() {
        let ips = parse_x_forwarded_for("1.2.3.4, ::1, not-ip");
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].to_string(), "1.2.3.4");
        assert_eq!(ips[1].to_string(), "::1");
    }

    #[test]
    fn parse_xff_empty_returns_empty() {
        assert!(parse_x_forwarded_for("").is_empty());
        assert!(parse_x_forwarded_for("not-an-ip").is_empty());
    }

    #[test]
    fn roundtrip_server_side() {
        // 客户端构造请求 → 服务端解析 → 服务端构造响应。
        let cfg = make_config("example.com", "/ws");
        let req = crate::dialer::build_upgrade_request("example.com", &cfg).unwrap();
        let parsed = parse_upgrade_request(&req, &cfg).unwrap();
        assert_eq!(parsed.path, "/ws");
        // 0fc37920 后客户端缺省带 key → 响应恒回 Accept。
        let ws_key = parsed.headers.get("sec-websocket-key").map(String::as_str);
        let resp = build_upgrade_response(ws_key);
        assert!(!resp.is_empty());
        assert!(std::str::from_utf8(&resp).unwrap().contains("Sec-WebSocket-Accept: "));
    }

    #[test]
    fn xff_gate_empty_trusted_never_adopts() {
        // 名单为空（默认）→ 永不采纳，即使请求带 XFF。
        let mut h = HashMap::new();
        h.insert("x-forwarded-for".to_string(), "10.0.0.1".to_string());
        assert!(apply_trusted_x_forwarded_for(&h, &[]).is_none());
    }

    #[test]
    fn xff_gate_trusted_header_present_adopts_first_ip_with_zero_port() {
        let mut h = HashMap::new();
        h.insert("x-forwarded-for".to_string(), "10.0.0.1, 192.168.1.1".to_string());
        h.insert("x-real-ip".to_string(), "1.2.3.4".to_string());
        let trusted = vec!["X-Real-IP".to_string()]; // 大小写不敏感匹配
        let addr = apply_trusted_x_forwarded_for(&h, &trusted).unwrap();
        assert_eq!(addr.port(), 0);
        assert_eq!(addr.ip().to_string(), "10.0.0.1"); // 首段
    }

    #[test]
    fn xff_gate_trusted_configured_but_header_absent_rejects() {
        let mut h = HashMap::new();
        h.insert("x-forwarded-for".to_string(), "10.0.0.1".to_string());
        let trusted = vec!["X-Real-IP".to_string()];
        assert!(apply_trusted_x_forwarded_for(&h, &trusted).is_none());
    }

    #[test]
    fn xff_gate_non_ip_first_segment_rejects() {
        let mut h = HashMap::new();
        h.insert("x-forwarded-for".to_string(), "evil.example, 1.2.3.4".to_string());
        h.insert("x-real-ip".to_string(), "1.2.3.4".to_string());
        let trusted = vec!["X-Real-IP".to_string()];
        assert!(apply_trusted_x_forwarded_for(&h, &trusted).is_none());
    }

    #[test]
    fn xff_gate_no_xff_returns_none() {
        let h: HashMap<String, String> = HashMap::new();
        let trusted = vec!["X-Real-IP".to_string()];
        assert!(apply_trusted_x_forwarded_for(&h, &trusted).is_none());
        // XFF 值为空串等同不存在（Go header.Get == ""）。
        let mut h_empty = HashMap::new();
        h_empty.insert("x-forwarded-for".to_string(), String::new());
        assert!(apply_trusted_x_forwarded_for(&h_empty, &trusted).is_none());
    }
}
