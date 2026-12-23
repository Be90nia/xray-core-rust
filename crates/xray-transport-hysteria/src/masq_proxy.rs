//! masquerade「proxy」反代（Go `transport/internet/hysteria/hub.go:219-265`）。
//!
//! Go 侧 = `httputil.ReverseProxy` + `Rewrite` 回调，语义逐条对齐：
//!
//! | Go 行为 | 本实现 |
//! |---|---|
//! | `r.SetURL(u)`：出站 scheme/host 取 `MasqUrl`；path = `joinURLPath(MasqUrl.path, 入站 path)`；query = `MasqUrl.query` + "&" + 入站 query；`r.Out.Host = ""` | [`MasqTarget`] 解析 + `join_url_path` / `join_query` |
//! | `if !MasqUrlRewriteHost { r.Out.Host = r.In.Host }` | `rewrite_host=false`（**Go 默认**）→ Host 头保留**客户端原始 Host**；`true` → Host 头 = 上游 authority |
//! | `MasqUrlInsecure`（仅 http/https）→ 上游 TLS `InsecureSkipVerify` | `tls_client_config` 的 `insecure` 分支（跳过证书校验） |
//! | Rewrite 前剥除客户端自带 `X-Forwarded-*` | `strip_forwarded_headers` |
//! | `if MasqUrlXForwarded { r.SetXForwarded() }` | [`ProxyMasqHandler::with_x_forwarded`]：注入 XFF（客户端 IP）/ XFH（入站 Host）/ XFP（`https`，hysteria 恒 QUIC+TLS） |
//! | hop-by-hop 头不转发（Go `ReverseProxy`） | `HOP_BY_HOP` |
//! | `ErrorHandler` → `502 Bad Gateway` | `proxy_bad_gateway` |
//! | 上游连接复用（Go `http.Transport` 连接池） | hyper-util legacy 连接池：TLS 配置每 handler 只建一次，空闲 90s / 每 host 8 条（池随 handler（listener）drop 关闭） |
//! | scheme `""`/`unix` → unix socket 上游 | 未实现：构造期报错（Rust 侧无 unix socket 上游面） |
//!
//! 未对齐（已知偏差，报告登记）：Go 的 `cleanQueryParams`（丢弃不可解析的 query
//! 参数）。
//!
//! 资源边界（票 #225）：整段上游交换受 `UPSTREAM_TIMEOUT` 绝对截止时间约束，
//! 响应体受 `MAX_UPSTREAM_BODY_BYTES` 上限约束；两者只在测试里可调（无配置面）。

use std::{collections::HashMap, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request,
    header::{HeaderName, HeaderValue},
};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};

use crate::hub::{MasqBody, MasqRequest, MasqResponse, MasqueradeHandler};

/// 上游整段交换（DNS/TCP 连接 + TLS 握手 + 请求 + 响应体）的**绝对**截止时间
/// （票 #225）。
///
/// 一个 deadline 包住整段：body 分块慢速到达（trickle）不会重置计时，
/// 慢连接/停摆上游无法无限占用 Hysteria 的 masquerade 任务与 H3 流。
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// 上游响应体字节上限（票 #225；与入站 masquerade body 的 8 MiB 同档）。
///
/// 超限即报错 → 502，不保留完整 body（`Limited` 逐帧判定后中止）。
const MAX_UPSTREAM_BODY_BYTES: usize = 8 * 1024 * 1024;

/// 上游连接池空闲超时（Go `http.Transport.IdleConnTimeout` 缺省 90s，同值）。
const UPSTREAM_POOL_IDLE: Duration = Duration::from_secs(90);

/// 每 host 保留的空闲连接数上界：8 条（反代目标通常只有单一 origin，取比 Go
/// `http.Transport` 的每 host 缺省更宽的值，覆盖并发的伪装请求）。
const UPSTREAM_POOL_MAX_IDLE_PER_HOST: usize = 8;

/// 反代上游 HTTP 客户端（hyper-util 连接池：按 scheme+authority 复用 TCP/TLS/HTTP/1.1）。
type UpstreamClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// hop-by-hop 头（Go `ReverseProxy` 不转发；RFC 7230 §6.1）。
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// 客户端自带的转发头（Go `Rewrite` 前剥除）。
const FORWARDED_HEADERS: &[&str] =
    &["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"];

/// 上游 URL 解析结果（Go `url.Parse(config.MasqUrl)`）。
#[derive(Debug, Clone)]
pub struct MasqTarget {
    /// `http` / `https`（URI scheme 与连接池选路用）。
    scheme: String,
    /// URL 里显式写的 authority（URI authority 与 Host 头用；Go `URL.Host`
    /// 保留原样，含端口）。端口合法性在解析期已校验。
    authority: String,
    /// `MasqUrl` 的 path（参与 `joinURLPath`）。
    path: String,
    /// `MasqUrl` 的 query（参与 query 拼接）。
    query: String,
}

impl MasqTarget {
    /// 上游 authority（Host 头；Go `URL.Host` 语义：无显式端口则不含端口）。
    fn authority(&self) -> &str {
        &self.authority
    }
}

/// 解析 `MasqUrl`（Go `url.Parse` + scheme 分支）。
///
/// # Errors
/// scheme 缺失/非 http(s)、端口非法 → Err（Go：`Listen` 直接报错；本仓构造期
/// 报错并让 handler 固定回 502，见 [`ProxyMasqHandler`]）。
pub fn parse_masq_target(url: &str) -> Result<MasqTarget, String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(format!("masq url missing scheme: {url}"));
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("masq url unsupported scheme: {scheme}"));
    }
    let (authority, path_query) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_query.to_string(), String::new()),
    };
    Ok(MasqTarget { scheme, authority: split_authority(authority)?, path, query })
}

/// 校验 authority 的端口并原样返回（IPv6 `[::1]:port` 形态；缺省端口不补全——
/// Go `URL.Host` 保留原样）。端口非法 = 配置错误（Go `Listen` 期报错）。
fn split_authority(authority: &str) -> Result<String, String> {
    if authority.is_empty() {
        return Err("masq url missing authority".into());
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let Some(close) = stripped.find(']') else {
            return Err(format!("masq url bad ipv6 authority: {authority}"));
        };
        let tail = &stripped[close + 1..];
        if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| format!("masq url bad port: {p}"))?;
        }
        return Ok(authority.to_string());
    }
    match authority.rsplit_once(':') {
        Some((_, p)) => {
            p.parse::<u16>().map_err(|_| format!("masq url bad port: {p}"))?;
            Ok(authority.to_string())
        },
        None => Ok(authority.to_string()),
    }
}

/// Go `joinURLPath`（`httputil` 内部）：目标 path 与入站 path 拼接。
///
/// 无转义 path 时等价 Go `singleJoiningSlash`：目标以 `/` 结尾且入站以 `/` 开头
/// → 去重斜杠；两侧都无斜杠 → 补一个；其余直连。
fn join_url_path(target_path: &str, in_path: &str) -> String {
    let aslash = target_path.ends_with('/');
    let bslash = in_path.starts_with('/');
    match (aslash, bslash) {
        (true, true) => format!("{target_path}{}", &in_path[1..]),
        (false, false) => format!("{target_path}/{in_path}"),
        _ => format!("{target_path}{in_path}"),
    }
}

/// Go `rewriteRequestURL` 的 query 拼接：目标 query + "&" + 入站 query。
fn join_query(target_query: &str, in_query: &str) -> String {
    match (target_query.is_empty(), in_query.is_empty()) {
        (true, _) => in_query.to_string(),
        (false, true) => target_query.to_string(),
        (false, false) => format!("{target_query}&{in_query}"),
    }
}

/// 剥除 hop-by-hop 与客户端自带转发头（Go `ReverseProxy` + `Rewrite`）。
fn strip_forwarded_headers(headers: &mut HashMap<String, String>) {
    headers.retain(|k, _| {
        let lower = k.to_ascii_lowercase();
        !HOP_BY_HOP.contains(&lower.as_str()) && !FORWARDED_HEADERS.contains(&lower.as_str())
    });
}

/// 上游 TLS 客户端配置（`MasqUrlInsecure` → 跳过证书校验）。
///
/// 每 handler 只建一次（票 #225）：旧实现每请求重建 root store / ClientConfig /
/// TLS connector 并重新握手，反代面每次请求白付一次 TLS 状态构造。
fn tls_client_config(insecure: bool) -> rustls::ClientConfig {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
    }
}

/// 建上游连接池客户端（票 #225）：TCP/TLS/HTTP 状态按 origin 复用，空闲超时与
/// 每 host 空闲上限有界；池随 handler（listener）drop 关闭。
fn build_upstream_client(insecure: bool) -> UpstreamClient {
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_client_config(insecure))
        .https_or_http()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(UPSTREAM_POOL_IDLE)
        .pool_max_idle_per_host(UPSTREAM_POOL_MAX_IDLE_PER_HOST)
        .pool_timer(TokioTimer::new())
        .build(connector)
}

/// `MasqUrlInsecure` 的校验器：接受任意证书（Go `InsecureSkipVerify`）。
#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Go `ErrorHandler`：反代失败 → 502 Bad Gateway。
fn proxy_bad_gateway(reason: &str) -> MasqResponse {
    (
        502,
        HashMap::from([("Content-Type".to_string(), "text/plain; charset=utf-8".to_string())]),
        MasqBody::Bytes(format!("Bad Gateway: {reason}\n").into_bytes()),
    )
}

/// masquerade「proxy」反代 handler（Go `httputil.ReverseProxy`）。
#[derive(Debug, Clone)]
pub struct ProxyMasqHandler {
    /// 上游目标（解析失败 → 固定 502，fail-visible）。
    target: Result<MasqTarget, String>,
    /// `MasqUrlRewriteHost`：false（Go 默认）保留客户端原始 Host。
    rewrite_host: bool,
    /// `MasqUrlXForwarded`：注入 `X-Forwarded-For/Host/Proto`（Go `r.SetXForwarded()`）。
    x_forwarded: bool,
    /// 上游连接池客户端（票 #225；TLS 配置已在此内固化，pool 随 handler drop 关闭）。
    client: UpstreamClient,
    /// 整段上游交换的绝对截止时间（票 #225）。
    upstream_timeout: Duration,
    /// 上游响应体字节上限（票 #225）。
    upstream_body_cap: usize,
}

impl ProxyMasqHandler {
    /// 构造反代 handler（对应 Go `Listen` 的 `"proxy"` 分支）。
    #[must_use]
    pub fn new(url: &str, rewrite_host: bool, insecure: bool) -> Self {
        Self {
            target: parse_masq_target(url),
            rewrite_host,
            x_forwarded: false,
            client: build_upstream_client(insecure),
            upstream_timeout: UPSTREAM_TIMEOUT,
            upstream_body_cap: MAX_UPSTREAM_BODY_BYTES,
        }
    }

    /// `MasqUrlXForwarded`（Go `hub.go:254`）：反代请求注入 `X-Forwarded-*`。
    #[must_use]
    pub fn with_x_forwarded(mut self, on: bool) -> Self {
        self.x_forwarded = on;
        self
    }

    /// 测试用：收紧上游 deadline / body 上限（生产无配置面）。
    #[cfg(test)]
    fn with_upstream_limits(mut self, timeout: Duration, body_cap: usize) -> Self {
        self.upstream_timeout = timeout;
        self.upstream_body_cap = body_cap;
        self
    }

    /// 反代一次请求（Go `ReverseProxy.ServeHTTP`）。
    ///
    /// 票 #225：连接/TLS 状态来自 [`Self::client`] 的池（按 origin 复用）；整段
    /// 交换受 [`Self::upstream_timeout`] 绝对截止时间约束（trickle 不重置）；响应体
    /// 受 [`Self::upstream_body_cap`] 上限约束（超限中止，不保留完整 body）。
    async fn forward(&self, req: MasqRequest) -> Result<MasqResponse, String> {
        let target = self.target.as_ref().map_err(Clone::clone)?;
        let (in_path, in_query) = match req.path.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (req.path.clone(), String::new()),
        };
        let path = join_url_path(&target.path, &in_path);
        let query = join_query(&target.query, &in_query);
        let path_and_query = if query.is_empty() { path } else { format!("{path}?{query}") };
        // 连接池按 URI 的 scheme+authority 选路：必须给绝对 URI（旧实现直连可用相对 path）。
        let uri = format!("{}://{}{}", target.scheme, target.authority(), path_and_query);

        // 请求头：剥 hop-by-hop + 客户端转发头；Host 按 MasqUrlRewriteHost 语义。
        let mut headers = req.headers.clone();
        strip_forwarded_headers(&mut headers);
        headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
        let host_header = if self.rewrite_host {
            target.authority().to_string()
        } else if !req.host.is_empty() {
            req.host.clone()
        } else {
            target.authority().to_string()
        };
        // Go `ProxyRequest.SetXForwarded()`（httputil，reverseproxy.go:81-98）：客户端
        // 转发头已在上一步剥除，故三条都是「首次写入」语义——XFF = 客户端 IP（无端口，
        // `SplitHostPort` 失败则不写），XFH = 入站 Host（Go 无条件 Set），XFP = https
        // （hysteria 恒 QUIC+TLS；quic-go `http3/server_conn.go:165-167` 给 h3 请求填了
        // 非 nil `req.TLS` ⇒ Go 侧取值同为 "https"）。
        if self.x_forwarded {
            if let Some(ip) = req.remote_ip {
                headers.insert("x-forwarded-for".to_string(), ip.to_string());
            }
            headers.insert("x-forwarded-host".to_string(), req.host.clone());
            headers.insert("x-forwarded-proto".to_string(), "https".to_string());
        }
        let mut builder = Request::builder().method(req.method.as_str()).uri(uri);
        for (k, v) in &headers {
            if let (Ok(name), Ok(value)) =
                (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v))
            {
                builder = builder.header(name, value);
            }
        }
        builder = builder.header(
            http::header::HOST,
            HeaderValue::from_str(&host_header).map_err(|e| format!("bad host header: {e}"))?,
        );
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|e| format!("build request: {e}"))?;

        let exchange = async {
            let response =
                self.client.request(request).await.map_err(|e| format!("upstream request: {e}"))?;
            let (parts, body) = response.into_parts();
            let bytes = Limited::new(body, self.upstream_body_cap)
                .collect()
                .await
                .map_err(|e| format!("upstream body: {e}"))?
                .to_bytes();
            let mut out_headers = HashMap::new();
            for (name, value) in parts.headers.iter() {
                let lower = name.as_str().to_ascii_lowercase();
                if HOP_BY_HOP.contains(&lower.as_str()) {
                    continue;
                }
                if let Ok(v) = value.to_str() {
                    out_headers.insert(name.as_str().to_string(), v.to_string());
                }
            }
            Ok::<MasqResponse, String>((
                parts.status.as_u16(),
                out_headers,
                MasqBody::Bytes(bytes.to_vec()),
            ))
        };
        // 一个绝对 deadline 包住整段交换：慢 connect / TLS / 请求 / body trickle 都算在内。
        tokio::time::timeout(self.upstream_timeout, exchange)
            .await
            .map_err(|_| format!("upstream timeout after {:?}", self.upstream_timeout))?
    }
}

impl MasqueradeHandler for ProxyMasqHandler {
    fn serve(
        &self,
        method: &str,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = MasqResponse> + Send>> {
        let req = MasqRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers: headers.clone(),
            host: headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            body: Vec::new(),
            // `serve()` 是老签名，没有对端地址（Go 侧 RemoteAddr 恒有值）——
            // 走这条的调用方拿不到 X-Forwarded-For。
            remote_ip: None,
        };
        self.serve_request(req)
    }

    fn serve_request(
        &self,
        req: MasqRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = MasqResponse> + Send>> {
        // handler 本身 Clone（client 为 Arc 句柄）：把副本移进 'static future，
        // 请求期间池/TLS 状态共享，drop 副本不关池。
        let this = self.clone();
        Box::pin(async move {
            match this.forward(req).await {
                Ok(resp) => resp,
                Err(e) => {
                    crate::LOG.debug(format!("masq proxy error: {e}"));
                    proxy_bad_gateway(&e)
                },
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! 反代测试夹具：记录请求的本地 HTTP 上游（Rust/Go 对照共用观测面）。

    use std::sync::Arc;

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    /// 上游观测到的请求（method / path / query / Host / body / 全部头）。
    #[derive(Debug, Clone, Default)]
    pub(crate) struct UpstreamSeen {
        pub(crate) method: String,
        pub(crate) path: String,
        pub(crate) query: String,
        pub(crate) host: String,
        pub(crate) body: String,
        /// 全部请求头（小写名 → 值），用于断言转发头注入。
        pub(crate) headers: Vec<(String, String)>,
    }

    /// 起一个记录请求的本地 HTTP 上游（响应固定 200 + "upstream-ok"）。
    pub(crate) async fn start_recording_upstream()
    -> (u16, Arc<tokio::sync::Mutex<Vec<UpstreamSeen>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let port = listener.local_addr().expect("addr").port();
        let seen: Arc<tokio::sync::Mutex<Vec<UpstreamSeen>>> =
            Arc::new(tokio::sync::Mutex::new(vec![]));
        let sink = Arc::clone(&seen);
        xray_common::testing::spawn("masq-proxy-upstream", async move {
            while let Ok((mut sock, _peer)) = listener.accept().await {
                let sink = Arc::clone(&sink);
                xray_common::testing::spawn("masq-proxy-upstream-conn", async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    // 读到请求头结束
                    let head_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = find_head_end(&buf) {
                            break p;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or_default().to_string();
                    let mut parts = request_line.split(' ');
                    let method = parts.next().unwrap_or_default().to_string();
                    let target = parts.next().unwrap_or_default().to_string();
                    let (path, query) = match target.split_once('?') {
                        Some((p, q)) => (p.to_string(), q.to_string()),
                        None => (target.clone(), String::new()),
                    };
                    let mut host = String::new();
                    let mut content_length = 0usize;
                    let mut headers: Vec<(String, String)> = Vec::new();
                    for line in lines {
                        let Some((k, v)) = line.split_once(':') else { continue };
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if key == "host" {
                            host = val.clone();
                        } else if key == "content-length" {
                            content_length = val.parse().unwrap_or(0);
                        }
                        headers.push((key, val));
                    }
                    // 读 body
                    let mut body = buf[head_end..].to_vec();
                    while body.len() < content_length {
                        let Ok(n) = sock.read(&mut tmp).await else { break };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    sink.lock().await.push(UpstreamSeen {
                        method,
                        path,
                        query,
                        host,
                        body: String::from_utf8_lossy(&body).to_string(),
                        headers,
                    });
                    let payload = b"upstream-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(payload).await;
                    let _ = sock.flush().await;
                });
            }
        });
        (port, seen)
    }

    /// buf 中 "\r\n\r\n" 的结束位置（None = 尚未出现）。
    pub(crate) fn find_head_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use tokio::net::TcpListener;

    use super::*;
    use crate::{hub::MasqueradeHandler, masq_proxy::test_support::start_recording_upstream};

    fn masq_request(method: &str, path: &str, host: &str, body: &str) -> MasqRequest {
        MasqRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers: HashMap::from([("x-test".to_string(), "1".to_string())]),
            host: host.to_string(),
            body: body.as_bytes().to_vec(),
            remote_ip: None,
        }
    }

    /// bd mxxzi：`MasqUrlXForwarded=true` → 上游收到 Go `SetXForwarded()` 的三头
    /// （XFF = 客户端 IP、XFH = 入站 Host、XFP = https）；关闭时连客户端自带的
    /// 转发头也不转发（Go `Rewrite` 前剥除）。
    #[tokio::test]
    async fn proxy_injects_x_forwarded_headers_only_when_enabled() {
        let (port, seen) = start_recording_upstream().await;
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/base"), false, false)
            .with_x_forwarded(true);
        let mut req = masq_request("GET", "/probe", "masq.example.com", "");
        req.remote_ip = Some("203.0.113.7".parse().expect("client ip"));
        let _ = handler.serve_request(req).await;

        let seen = seen.lock().await;
        let header =
            |name: &str| seen[0].headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        assert_eq!(header("x-forwarded-for").as_deref(), Some("203.0.113.7"));
        assert_eq!(header("x-forwarded-host").as_deref(), Some("masq.example.com"));
        assert_eq!(header("x-forwarded-proto").as_deref(), Some("https"));
        drop(seen);

        let (port, seen) = start_recording_upstream().await;
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/base"), false, false);
        let mut req = masq_request("GET", "/probe", "masq.example.com", "");
        req.headers.insert("x-forwarded-for".to_string(), "1.2.3.4".to_string());
        req.remote_ip = Some("203.0.113.7".parse().expect("client ip"));
        let _ = handler.serve_request(req).await;
        let seen = seen.lock().await;
        assert!(
            seen[0].headers.iter().all(|(k, _)| !k.starts_with("x-forwarded")),
            "xForwarded=false 时既不自造也不转发客户端自带转发头，got {:?}",
            seen[0].headers
        );
    }

    /// bd 4zcki：`MasqUrlRewriteHost=false`（Go 默认）→ 上游 Host 头 = 客户端原始
    /// Host；path/query 按 Go `rewriteRequestURL` 拼接；body 透传。
    #[tokio::test]
    async fn proxy_forwards_request_to_upstream_keeping_client_host() {
        let (port, seen) = start_recording_upstream().await;
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/base"), false, false);
        let resp = handler
            .serve_request(masq_request("POST", "/probe?x=1", "masq.example.com", "hello-body"))
            .await;

        assert_eq!(resp.0, 200, "上游 200 必须原样回传");
        assert_eq!(resp.2.into_bytes().await, b"upstream-ok");

        let seen = seen.lock().await;
        assert_eq!(seen.len(), 1, "上游必须收到恰好一个请求");
        let got = &seen[0];
        assert_eq!(got.method, "POST", "method 透传");
        assert_eq!(got.path, "/base/probe", "path = joinURLPath(目标 path, 入站 path)");
        assert_eq!(got.query, "x=1", "query 透传");
        assert_eq!(got.host, "masq.example.com", "rewrite_host=false → 保留客户端原始 Host");
        assert_eq!(got.body, "hello-body", "body 透传");
    }

    /// `MasqUrlRewriteHost=true` → 上游 Host 头 = 上游 authority（Go
    /// `r.Out.Host = ""` → transport 用 URL.Host）。
    #[tokio::test]
    async fn proxy_rewrites_host_when_rewrite_host_enabled() {
        let (port, seen) = start_recording_upstream().await;
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/base"), true, false);
        let _ = handler.serve_request(masq_request("GET", "/probe", "masq.example.com", "")).await;
        let seen = seen.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].host,
            format!("127.0.0.1:{port}"),
            "rewrite_host=true → Host = 上游 authority"
        );
    }

    /// 上游不可达 → 502（Go `ErrorHandler`），不是 503。
    #[tokio::test]
    async fn proxy_upstream_unreachable_returns_502() {
        // 监听后立刻 drop → 端口大概率无监听（连接被拒）
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/"), false, false);
        let resp = handler.serve_request(masq_request("GET", "/", "masq.example.com", "")).await;
        assert_eq!(resp.0, 502, "上游不可达 → Go ErrorHandler 的 502");
    }

    /// 上游 URL 非法 → 502（fail-visible；Go 是 Listen 期报错）。
    #[tokio::test]
    async fn proxy_invalid_target_returns_502() {
        let handler = ProxyMasqHandler::new("not-a-url", false, false);
        let resp = handler.serve_request(masq_request("GET", "/", "h", "")).await;
        assert_eq!(resp.0, 502);
    }

    /// Go `joinURLPath` / `rewriteRequestURL` 的 query 拼接语义。
    #[test]
    fn go_path_and_query_join_semantics() {
        assert_eq!(join_url_path("", "/x"), "/x");
        assert_eq!(join_url_path("/base", "/x"), "/base/x");
        assert_eq!(join_url_path("/base/", "/x"), "/base/x");
        assert_eq!(join_url_path("/base", "x"), "/base/x");
        // Go singleJoiningSlash("/base", "") = "/base/"（两侧都无斜杠 → 补一个）
        assert_eq!(join_url_path("/base", ""), "/base/");
        assert_eq!(join_query("", "a=1"), "a=1");
        assert_eq!(join_query("t=1", ""), "t=1");
        assert_eq!(join_query("t=1", "a=1"), "t=1&a=1");
    }

    /// `MasqUrl` 解析（Go `url.Parse` + scheme 分支）。
    #[test]
    fn masq_target_parsing() {
        let t = parse_masq_target("http://example.com:8080/base?x=1").expect("parse");
        assert_eq!(t.scheme, "http");
        assert_eq!(t.authority(), "example.com:8080");
        assert_eq!(t.path, "/base");
        assert_eq!(t.query, "x=1");

        // 缺省端口不补全（Go `URL.Host` 原样保留）。
        let t = parse_masq_target("https://example.com").expect("parse");
        assert_eq!(t.scheme, "https");
        assert_eq!(t.authority(), "example.com");

        assert!(parse_masq_target("example.com").is_err(), "缺 scheme 必须报错");
        assert!(parse_masq_target("unix:/tmp/s.sock").is_err(), "unix scheme 未实现");
        assert!(parse_masq_target("http://example.com:bad/").is_err(), "端口非法必须报错");
    }

    /// 票 #225：上游沉默 → 绝对 deadline 到点回 502（trickle 不重置，任务不无限占用）。
    #[tokio::test]
    async fn proxy_silent_upstream_times_out_to_502() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        xray_common::testing::spawn("masq-proxy-silent-upstream", async move {
            if let Ok((sock, _)) = listener.accept().await {
                let _ = tokio::time::sleep(Duration::from_secs(30)).await;
                drop(sock);
            }
        });
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/"), false, false)
            .with_upstream_limits(Duration::from_millis(200), 1024);
        let started = std::time::Instant::now();
        let resp = handler.serve_request(masq_request("GET", "/", "h", "")).await;
        assert_eq!(resp.0, 502, "上游沉默超 deadline → 502");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "deadline 必须收敛，实耗 {:?}",
            started.elapsed()
        );
    }

    /// 票 #225：上游响应体超上限 → 502，不因 body 大小无界增长。
    #[tokio::test]
    async fn proxy_rejects_oversized_upstream_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        xray_common::testing::spawn("masq-proxy-big-upstream", async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut tmp = [0u8; 1024];
                let _ = sock.read(&mut tmp).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = sock.write_all(&[b'x'; 64]).await;
            }
        });
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/"), false, false)
            .with_upstream_limits(Duration::from_secs(5), 32);
        let resp = handler.serve_request(masq_request("GET", "/", "h", "")).await;
        assert_eq!(resp.0, 502, "超上限的上游 body 必须拒绝");
    }

    /// 票 #225：反代面复用上游连接（TCP/TLS/HTTP 状态不再每请求重建）。
    #[tokio::test]
    async fn proxy_reuses_pooled_upstream_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        xray_common::testing::spawn("masq-proxy-keepalive-upstream", async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                xray_common::testing::spawn("masq-proxy-keepalive-conn", async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(end) =
                            buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
                        {
                            buf.drain(..end);
                            if sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                                      Connection: keep-alive\r\n\r\nok",
                                )
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let handler = ProxyMasqHandler::new(&format!("http://127.0.0.1:{port}/"), false, false);
        let first = handler.serve_request(masq_request("GET", "/a", "h", "")).await;
        assert_eq!(first.0, 200, "首请求应成功");
        // 等连接归还进池（hyper 在后台连接任务里回填）。
        tokio::time::sleep(Duration::from_millis(100)).await;
        let second = handler.serve_request(masq_request("GET", "/b", "h", "")).await;
        assert_eq!(second.0, 200, "第二请求应成功");
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "两条请求必须复用同一上游 TCP 连接");
    }
}
