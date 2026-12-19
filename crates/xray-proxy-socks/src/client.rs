//! SOCKS 客户端 outbound
//!
//! 对应 Go `proxy/socks/client.go::Client.Process`。
//!
//! ## 设计
//!
//! `SocksClient` 持有 server endpoint + auth 配置。`dial(target)` 流程：
//! 1. TCP 连接到 SOCKS server（`server_addr`）
//! 2. SOCKS5 version + method negotiation（NoAuth / Password）
//! 3. 如选 Password：RFC 1929 用户名/密码子协议
//! 4. CONNECT 请求透传 target → server 返回 success → stream 已就绪
//! 5. 返回 `TcpStream`（上层包装为 [`Connection`] 后双向 copy 即可）
//!
//! [`Connection`]: xray_transport::connection::Connection

use std::net::Ipv4Addr;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    error::{Result, SocksError},
    protocol::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_NOT_REQUIRED, AUTH_PASSWORD, CMD_TCP_CONNECT,
        SOCKS5_VERSION, STATUS_SUCCESS, SocksAddr, host_from_ipv6_bytes, write_address_port,
    },
};

/// SOCKS 握手 deadline（Go `proxy/socks/client.go:104`
/// `conn.SetDeadline(now + p.Timeouts.Handshake)`）。缺省 policy Handshake =
/// 60s（Go `features/policy/policy.go` `SessionDefault`，注释注明对齐 nginx
/// client_header_timeout 以免暴露服务端身份）。
// shortcut: policyManager 未接线，握手超时恒取 policy 缺省 60s；接线后按 level 取值
pub(crate) const SOCKS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// SOCKS 客户端配置：server 地址 + 可选认证。
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// SOCKS 服务器地址（`host:port`）。
    pub server_addr: String,
    /// 用户名（可选；存在时优先尝试 Password 认证）。
    pub username: Option<String>,
    /// 密码（可选；与 username 配对）。
    pub password: Option<String>,
}

impl ClientConfig {
    /// 创建 NoAuth 配置。
    #[must_use]
    pub fn new_noauth(server_addr: impl Into<String>) -> Self {
        Self { server_addr: server_addr.into(), username: None, password: None }
    }

    /// 创建带密码认证的配置。
    #[must_use]
    pub fn new_with_auth(
        server_addr: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            server_addr: server_addr.into(),
            username: Some(username.into()),
            password: Some(password.into()),
        }
    }
}

/// SOCKS 客户端：拨号到 SOCKS server，SOCKS5 handshake 后返回 `TcpStream`。
///
/// 对应 Go `proxy/socks/client.go::Client`。无状态（每次 dial 都新建连接），
/// `SocksClient` 仅作为配置载体。
pub struct SocksClient {
    config: ClientConfig,
}

impl SocksClient {
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self { config }
    }

    /// 暴露内部配置（测试用）。
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// 拨号到 `target`（经 SOCKS server 中转）。返回建立好的 `TcpStream`。
    ///
    /// 流程见模块文档。
    pub async fn dial(&self, target: &SocksAddr) -> Result<TcpStream> {
        // bd cjwc G6（Go proxy/socks/client.go:66）：连接级退避 ExponentialBackoff(5, 100)。
        // 只重试 TCP connect；SOCKS5 握手在环外（Go 同），握手字节不重复发。
        let server_addr = &self.config.server_addr;
        let mut stream =
            xray_transport::retry::exponential_backoff(5, 100, || TcpStream::connect(server_addr))
                .await
                .map_err(|e| {
                    SocksError::HandshakeFailed(format!(
                        "connect to socks server {server_addr}: {e}"
                    ))
                })?;

        // bd cjwc G4（Go proxy/socks/client.go:104 SetDeadline(now+Handshake)）：
        // 握手阶段（method 协商 + auth + CONNECT 往返）统一 deadline，修复前
        // 沉默服务端下 read_exact 永久 Pending。Go :117 `SetDeadline(time.Time{})`
        // 清零语义 = deadline 只约束握手：timeout 作用域仅包握手，成功即失效，
        // 返回的 stream 数据面读写不受 60s 限制。
        match tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, self.handshake(&mut stream, target))
            .await
        {
            Ok(handshake) => handshake?,
            Err(_) => {
                return Err(SocksError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "socks handshake timeout",
                )));
            },
        }
        Ok(stream)
    }

    /// SOCKS5 握手本体（method 协商 → 可选 RFC 1929 auth → CONNECT 往返）。
    /// deadline 由 [`SocksClient::dial`] 的 timeout 施加，此处不设。
    async fn handshake(&self, stream: &mut TcpStream, target: &SocksAddr) -> Result<()> {
        // 1+2. method negotiation + auth（与 UDP ASSOCIATE 握手共用）
        negotiate(stream, &self.config).await?;

        // 3. CONNECT 请求
        let mut req = vec![SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00];
        write_address_port(&mut req, target)?;
        stream.write_all(&req).await?;

        // 4. 读响应头 [VER, REP, RSV, ATYP]
        let mut resp_header = [0u8; 4];
        stream.read_exact(&mut resp_header).await?;
        if resp_header[0] != SOCKS5_VERSION {
            return Err(SocksError::HandshakeFailed(format!(
                "invalid version in connect response: {}",
                resp_header[0]
            )));
        }
        if resp_header[1] != STATUS_SUCCESS {
            return Err(SocksError::HandshakeFailed(format!(
                "connect request rejected with status: {}",
                resp_header[1]
            )));
        }

        // 5. 读 BND.ADDR + BND.PORT（按 ATYP 决定长度；CONNECT 路径上层不用，
        // 读掉保持与服务端帧对齐——UDP ASSOCIATE 路径复用同一解析）
        let atyp = resp_header[3];
        let _ = read_reply_addr(stream, atyp).await?;

        Ok(())
    }
}

/// SOCKS5 method 协商 + 可选 RFC 1929 auth（CONNECT / UDP ASSOCIATE 握手共用首段）。
///
/// Go protocol.go:443-447：按凭据有无二选一只发 1 个 method
/// （带凭据 `[05 01 02]` / 无凭据 `[05 01 00]`；发两个 method 的
/// `[05 02 00 02]` 是 DPI 可辨的 Rust 指纹，票 g6kn）。
pub(crate) async fn negotiate(stream: &mut TcpStream, config: &ClientConfig) -> Result<()> {
    let auth_method: u8 = if config.username.is_some() { AUTH_PASSWORD } else { AUTH_NOT_REQUIRED };
    stream.write_all(&[SOCKS5_VERSION, 0x01, auth_method]).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != SOCKS5_VERSION {
        return Err(SocksError::HandshakeFailed(format!(
            "invalid SOCKS version in method response: {}",
            resp[0]
        )));
    }

    // Go `ClientHandshake`（protocol.go:443-455）：server 选中的 method 必须等于
    // 客户端**唯一**提供的那个（`b.Byte(1) != authByte` 即拒）。只按「是否认得」
    // 分支会让带凭据客户端被降级到 0x00 no-auth（GH #519）。
    if resp[1] != auth_method {
        return Err(SocksError::HandshakeFailed(format!(
            "server selected method {:#x}, expected {auth_method:#x}",
            resp[1]
        )));
    }
    if auth_method == AUTH_PASSWORD {
        let (u, p) = match (&config.username, &config.password) {
            (Some(u), Some(p)) => (u.as_str(), p.as_str()),
            _ => {
                return Err(SocksError::AuthFailed(
                    "client configured with username but missing password".into(),
                ));
            },
        };
        auth_password(stream, u, p).await?;
    }
    Ok(())
}

/// RFC 1929 用户名/密码子协议。
pub(crate) async fn auth_password(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
) -> Result<()> {
    let ub = username.as_bytes();
    let pb = password.as_bytes();
    if ub.len() > 255 || pb.len() > 255 {
        return Err(SocksError::AuthFailed("username/password exceeds 255 bytes".into()));
    }
    let mut buf = Vec::with_capacity(3 + ub.len() + pb.len());
    buf.push(0x01); // RFC 1929 版本
    buf.push(ub.len() as u8);
    buf.extend_from_slice(ub);
    buf.push(pb.len() as u8);
    buf.extend_from_slice(pb);
    stream.write_all(&buf).await?;

    let mut auth_resp = [0u8; 2];
    stream.read_exact(&mut auth_resp).await?;
    if auth_resp[0] != 0x01 {
        return Err(SocksError::AuthFailed(format!(
            "invalid auth sub-negotiation version: {}",
            auth_resp[0]
        )));
    }
    if auth_resp[1] != 0x00 {
        return Err(SocksError::AuthFailed(format!("auth failed with status: {}", auth_resp[1])));
    }
    Ok(())
}

/// 读取请求响应的 BND.ADDR + BND.PORT（按 ATYP 决定长度）。
///
/// CONNECT 路径丢弃返回值（读掉保持与服务端帧对齐）；
/// UDP ASSOCIATE 路径把返回值用作 relay 地址。
pub(crate) async fn read_reply_addr(stream: &mut TcpStream, atyp: u8) -> Result<SocksAddr> {
    match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            Ok(SocksAddr::ipv4(Ipv4Addr::from(octets), u16::from_be_bytes(port)))
        },
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            // Go `ClientHandshake` 的 BND.ADDR 走 `ReadAddressPort` → `net.IPAddress`：
            // 映射形式归一化为 IPv4（GH #71），与入站解析同口径。
            Ok(SocksAddr { host: host_from_ipv6_bytes(octets), port: u16::from_be_bytes(port) })
        },
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut rest = vec![0u8; dlen + 2];
            stream.read_exact(&mut rest).await?;
            let domain = std::str::from_utf8(&rest[..dlen])
                .map_err(|e| SocksError::InvalidFrame(format!("bnd domain utf8 error: {e}")))?;
            let port = u16::from_be_bytes([rest[dlen], rest[dlen + 1]]);
            Ok(SocksAddr::domain(domain, port))
        },
        other => Err(SocksError::InvalidFrame(format!("unknown ATYP in reply: {other:#x}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::{config::ServerConfig, server::socks5_server_handshake};

    /// bd cjwc G6（Go client.go:66）：connect 拒绝退避 5 次。裸 TcpStream::connect
    /// 无内部定时器 → start_paused 虚拟时钟精确断言 sleep 阶梯
    /// （末次失败不再延迟：0+100+200+300=600ms）+ 最终错误（握手从不启动，
    /// 无握手字节重复）。
    #[tokio::test(start_paused = true)]
    // nn8os 2b 残余豁免：tokio 虚拟钟（start_paused）的 Instant 是测试基建
    // 配套，非插件能力面（Clock 注入断言归 xray-frame l4 夹具）。
    #[allow(clippy::disallowed_methods, reason = "start_paused 虚拟钟测试配套，非生产时钟取用")]
    async fn dial_connect_refused_backs_off_five_times() {
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80);
        // 死端口探针（bd m5o6o）：探针端口可能被并发用例抢到监听 ⇒ handshake 启动/
        // 超时，阶梯计时失真。换新死端口重试，错误与虚拟钟阶梯断言不变。
        let mut last = String::new();
        for _ in 0..5 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener); // 立即关闭 → connect 全拒

            let client = SocksClient::new(ClientConfig::new_noauth(addr.to_string()));
            let start = tokio::time::Instant::now();
            let r = client.dial(&target).await;
            let elapsed = start.elapsed();
            let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
            if r.is_err() && (600..=800).contains(&ms) {
                return;
            }
            last = format!("is_ok={} ms={ms} err={:?}", r.is_ok(), r.as_ref().err());
        }
        panic!("连续 5 次探针未得到 600..=800ms 退避阶梯（死端口被抢占或退避回归）：{last}");
    }

    /// 启动一个 mock SOCKS5 server：完成 handshake，然后把 client 的流量 echo 给 target。
    /// 用于 e2e 验证 client handshake 正确 + 数据流透传。
    fn start_echo_socks_server(
        listener: TcpListener,
        server_config: ServerConfig,
    ) -> tokio::task::JoinHandle<()> {
        xray_common::testing::spawn("start-echo-socks-server-accept", async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cfg = server_config.clone();
                xray_common::testing::spawn("start-echo-socks-server-echo", async move {
                    // 1. handshake 解析 client 想连哪
                    let target = match socks5_server_handshake(&mut sock, &cfg).await {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    // 2. ponytail: mock 不真去连 target，直接 echo （target
                    //    在握手成功后已透明——client 写啥我们 echo 回去）
                    let _ = target;
                    let mut buf = [0u8; 1024];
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
                    let _ = sock;
                });
            }
        })
    }

    #[tokio::test]
    async fn dial_noauth_handshake_succeeds_and_echoes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = start_echo_socks_server(listener, ServerConfig::default());

        let client = SocksClient::new(ClientConfig::new_noauth(server_addr.to_string()));
        let target = SocksAddr::domain("example.com", 443);
        let mut stream = client.dial(&target).await.expect("dial succeed");

        // 验证 echo 通道
        stream.write_all(b"hello socks").await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"hello socks");

        server.abort();
    }

    /// GH #513：CONNECT 目标域名 > 255 字节 → 编码期即拒，不向代理发错位帧
    /// （旧实现钳位长度字段却追加整个域名 ⇒ 接收端把域名尾部当端口）。
    #[tokio::test]
    async fn dial_rejects_domain_longer_than_255() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = start_echo_socks_server(listener, ServerConfig::default());

        let client = SocksClient::new(ClientConfig::new_noauth(server_addr.to_string()));
        let target = SocksAddr::domain("a".repeat(256), 443);
        let err = client.dial(&target).await.unwrap_err();
        assert!(matches!(err, SocksError::InvalidFrame(_)), "got: {err:?}");

        server.abort();
    }

    #[tokio::test]
    async fn dial_password_handshake_succeeds() {
        // 启动带密码的 SOCKS server
        let mut accounts = std::collections::HashMap::new();
        accounts.insert("user1".to_string(), "pass1".to_string());
        let server_cfg = ServerConfig {
            auth_type: crate::config::AuthType::Password,
            accounts,
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = start_echo_socks_server(listener, server_cfg.clone());

        let client = SocksClient::new(ClientConfig::new_with_auth(
            server_addr.to_string(),
            "user1",
            "pass1",
        ));
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4), 80);
        let mut stream = client.dial(&target).await.expect("dial succeed");

        stream.write_all(b"auth ok").await.unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"auth ok");

        server.abort();
    }

    #[tokio::test]
    async fn dial_wrong_password_rejected() {
        let mut accounts = std::collections::HashMap::new();
        accounts.insert("user1".to_string(), "correct".to_string());
        let server_cfg = ServerConfig {
            auth_type: crate::config::AuthType::Password,
            accounts,
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = start_echo_socks_server(listener, server_cfg);

        let client = SocksClient::new(ClientConfig::new_with_auth(
            server_addr.to_string(),
            "user1",
            "wrong",
        ));
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80);
        let r = client.dial(&target).await;
        assert!(r.is_err(), "wrong password should fail handshake");
        server.abort();
    }

    #[tokio::test]
    async fn dial_to_unreachable_server_fails() {
        // 用一个保证未监听的端口
        let client = SocksClient::new(ClientConfig::new_noauth("127.0.0.1:1"));
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80);
        let r = client.dial(&target).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn dial_with_credentials_sends_single_method_0x02() {
        // g6kn（Go protocol.go:443-447）：带凭据只发 1 个 method，首包字节
        // 必须 [05 01 02]；此前发 [05 02 00 02]（nmethods=2）是 DPI 可辨指纹。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let acceptor = xray_common::testing::spawn(
            "dial-with-credentials-sends-single-method-0x02-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut first = [0u8; 3];
                sock.read_exact(&mut first).await.unwrap();
                first
            },
        );
        let client = SocksClient::new(ClientConfig::new_with_auth(
            server_addr.to_string(),
            "user1",
            "pass1",
        ));
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80);
        // server 不回 method 响应即断开 → dial Err 可忽略，断言点在首包字节
        let _ = client.dial(&target).await;
        let first = acceptor.await.unwrap();
        assert_eq!(first, [SOCKS5_VERSION, 0x01, AUTH_PASSWORD]);
    }

    /// GH #519：server 选中的 method 必须等于客户端唯一提供的那个（Go
    /// `ClientHandshake` 的 `b.Byte(1) != authByte` 即拒）。带凭据客户端被降级到
    /// no-auth 必须在发 CONNECT 前失败。
    #[tokio::test]
    async fn dial_rejects_server_selected_method_not_offered() {
        for (with_credentials, selected) in [
            (true, AUTH_NOT_REQUIRED), // 降级面
            (false, AUTH_PASSWORD),    // 反向
            (false, 0xff),             // no acceptable
            (true, 0x03),              // 未知
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let acceptor = xray_common::testing::spawn(
                "dial-rejects-server-selected-method-not-offered",
                async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut greet = [0u8; 3];
                    sock.read_exact(&mut greet).await.unwrap();
                    sock.write_all(&[SOCKS5_VERSION, selected]).await.unwrap();
                    // 客户端应直接断链（不发 RFC1929/CONNECT）；读到 EOF 保持连接。
                    let mut rest = [0u8; 8];
                    let _ = sock.read(&mut rest).await;
                },
            );
            let client = if with_credentials {
                SocksClient::new(ClientConfig::new_with_auth(server_addr.to_string(), "u", "p"))
            } else {
                SocksClient::new(ClientConfig::new_noauth(server_addr.to_string()))
            };
            let err =
                client.dial(&SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80)).await.unwrap_err();
            assert!(
                matches!(err, SocksError::HandshakeFailed(_)),
                "with_credentials={with_credentials} selected={selected:#x}: {err:?}"
            );
            acceptor.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_silent_server_times_out_after_60s() {
        // bd cjwc G4（Go client.go:104 SetDeadline(now+Handshake)）：服务端
        // accept 后不回 method 选择，修复前 read_exact 永久 Pending；修复后
        // 60s（policy 缺省）触发 TimedOut。暂停时钟自动推进，真实耗时毫秒级。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn(
            "handshake-silent-server-times-out-after-60s-accept",
            async move {
                let (_sock, _) = listener.accept().await.unwrap();
                // 沉默服务端：不回 method 选择（虚拟 sleep 只为持有 socket）。
                tokio::time::sleep(Duration::from_secs(3600)).await;
            },
        );
        let client = SocksClient::new(ClientConfig::new_noauth(addr.to_string()));
        let target = SocksAddr::ipv4(std::net::Ipv4Addr::LOCALHOST, 80);
        let dial_task = xray_common::testing::spawn(
            "handshake-silent-server-times-out-after-60s",
            async move { client.dial(&target).await },
        );
        let err = dial_task.await.unwrap().unwrap_err();
        assert!(
            matches!(&err, SocksError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected handshake timeout, got: {err:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn data_plane_not_limited_by_handshake_deadline() {
        // bd cjwc G4（Go client.go:117 SetDeadline(time.Time{})）：握手 deadline
        // 不得泄漏到数据面——握手成功后，虚拟时间越过 60s，echo 通道仍可用。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = start_echo_socks_server(listener, ServerConfig::default());
        let client = SocksClient::new(ClientConfig::new_noauth(server_addr.to_string()));
        let target = SocksAddr::domain("example.com", 443);
        let dial_task = xray_common::testing::spawn(
            "data-plane-not-limited-by-handshake-deadline",
            async move { client.dial(&target).await },
        );
        // advance 步进：给真实 loopback 握手 I/O 完成窗口（10s 虚拟预算，
        // 远小于 60s deadline）。
        for _ in 0..1000 {
            tokio::time::advance(Duration::from_millis(10)).await;
            if dial_task.is_finished() {
                break;
            }
        }
        let mut stream =
            dial_task.await.unwrap().expect("handshake must succeed within stepped budget");
        // 虚拟时间越过 60s deadline（若 deadline 仍作用于数据面，此处即死）。
        tokio::time::advance(Duration::from_secs(61)).await;
        stream.write_all(b"after-deadline").await.unwrap();
        let mut buf = [0u8; 16];
        // 不套 `tokio::time::timeout`：本测试是 start_paused（虚拟时钟），虚拟超时
        // 会在真实 loopback I/O 完成前就到期（macOS CI 实测 Elapsed）。契约本身不受
        // 影响——若 60s deadline 漏到数据面，read 会返回超时/错误（下面的 unwrap）
        // 而不是正常数据；服务端是本地 echo，不会真挂住。
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after-deadline");
        server.abort();
    }

    #[test]
    fn config_noauth_constructor() {
        let c = ClientConfig::new_noauth("1.2.3.4:1080");
        assert_eq!(c.server_addr, "1.2.3.4:1080");
        assert!(c.username.is_none());
        assert!(c.password.is_none());
    }

    #[test]
    fn config_with_auth_constructor() {
        let c = ClientConfig::new_with_auth("1.2.3.4:1080", "u", "p");
        assert_eq!(c.server_addr, "1.2.3.4:1080");
        assert_eq!(c.username.as_deref(), Some("u"));
        assert_eq!(c.password.as_deref(), Some("p"));
    }
}
