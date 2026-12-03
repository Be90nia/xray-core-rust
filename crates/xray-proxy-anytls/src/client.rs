//! AnyTLS 客户端 outbound 实现。
//!
//! 设计要点：
//! - `AnytlsClient` 持有 long-lived `anytls::Client`（复用 session 池）
//! - `dial()` 内部 `create_stream` → 协议首帧写 SOCKS5 目标 → spawn pump 桥接 `tokio::io::duplex`
//! - `AnytlsConn` 包装 duplex client 端，天然 `impl AsyncRead + AsyncWrite + Unpin`
//!
//! 选用 `tokio::io::duplex` 桥接而非手动 `impl AsyncRead`：`anytls::Session` 只暴露
//! `async fn read/write(&self, ...)`（非 `AsyncRead` trait），在 `poll_read` 里直接 poll
//! 它的 future 会遇到 buf 生命周期问题（future 借用 buf 无法存到 self）。`duplex + pump`
//! 一次性桥接，代码最简。
//!
//! 协议参考：[anytls-go protocol.md](https://github.com/anytls/anytls-go)。

use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

use anytls::{
    AsyncReadWrite, DialOutFunc,
    core::{Command, Frame},
    proxy::session::{Client as AnytlsClientInner, DEFAULT_SID},
    runtime::DefaultPaddingFactory,
};
use sha2::{Digest, Sha256};
use skeleton_infra::fx::Spawned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_rustls::TlsConnector;
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT;
use xray_frame::{LogFacade, PluginContext};
use xray_transport::sockopt::SocketOptions;

use crate::{error::Result, socks::SocksAddr};

/// 出站泵诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "anytls"，target `xray_frame::anytls` +
/// mask_secrets。只在 pump 错误分支发射；pump 循环外取一次引用（坑约束⑫
/// 热路径零每包开销）。
static CLIENT_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("anytls", vec![]));

/// `host:port` → Destination：IP 字面量直取，其余按域名（解析下沉 dial_system）。
/// IPv6 必须用 `[..]:port` 完整括号形态；裸 IPv6（无括号）与单边括号一律
/// 报错（wfx8-8 收紧：旧 trim_matches 会吞掉任意位置的括号，无端口裸 IPv6
/// 会被 rsplit_once 错切成 `host="fe80:" port=1` 之类的静默畸形结果）。
fn server_destination(server_addr: &str) -> std::io::Result<Destination> {
    let (host, port) = server_addr.rsplit_once(':').ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("anytls server_addr missing port: {server_addr}"),
        )
    })?;
    let port: u16 = port.parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("anytls server_addr bad port: {port}"),
        )
    })?;
    let host = match (host.starts_with('['), host.ends_with(']')) {
        (true, true) => &host[1..host.len() - 1],
        (false, false) => host,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("anytls server_addr malformed bracket form: {server_addr}"),
            ));
        },
    };
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("anytls server_addr invalid IPv6 literal: {host}"),
        ));
    }
    let address = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Address::from(ip),
        Err(_) => Address::new_domain(host),
    };
    Ok(Destination::tcp(address, Port::new(port)))
}

/// anytls duplex 缓冲（64 KiB）。
const DUPLEX_BUF_SIZE: usize = 64 * 1024;

/// AnyTLS 客户端配置。
#[derive(Clone)]
pub struct ClientConfig {
    /// 服务端地址（`host:port`）。
    pub server_addr: String,
    /// TLS SNI（伪装域名）。
    pub sni: String,
    /// 协议认证密码（`anytls://<password>@host:port`）。
    pub password: String,
    /// TLS 客户端配置（验证服务端证书）。
    pub tls_config: Arc<rustls::ClientConfig>,
    /// 空闲会话检查间隔。
    pub idle_check_interval: Duration,
    /// 空闲会话超时。
    pub idle_timeout: Duration,
    /// 最少保留空闲会话数（预热）。
    pub min_idle_sessions: usize,
    /// 拨号 sockopt（mark/dialerProxy/happyEyeballs/domainStrategy 等）。
    /// 经 `dial_system` 生效；对齐 anytls-go 可注入 `SystemDialer` 语义。
    pub sockopt: SocketOptions,
    /// 握手/首包限时：覆盖 dial_out 全程（TCP + TLS + 认证帧）与 `dial()`
    /// 建流（含 anytls-rs 对 `open_stream` 失败的内部 3 次重试循环）。
    /// 缺省对齐 policy `Timeouts.Handshake`（Go SessionDefault 60s 同源）。
    pub handshake_timeout: Duration,
}

impl ClientConfig {
    /// 用最少参数构造（其它字段 anytls 推荐默认值）。
    #[must_use]
    pub fn new(
        server_addr: impl Into<String>,
        sni: impl Into<String>,
        password: impl Into<String>,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            server_addr: server_addr.into(),
            sni: sni.into(),
            password: password.into(),
            tls_config,
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            min_idle_sessions: 0,
            sockopt: SocketOptions::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// 指定拨号 sockopt（builder 风格，xray-core 装配处注入）。
    #[must_use]
    pub fn with_sockopt(mut self, sockopt: SocketOptions) -> Self {
        self.sockopt = sockopt;
        self
    }

    /// 指定握手/首包限时（测试注入短超时；生产走 60s policy 缺省）。
    #[must_use]
    pub fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }
}

/// AnyTLS 客户端，复用 TLS 会话池。
pub struct AnytlsClient {
    inner: AnytlsClientInner,
    /// 托管句柄（坑约束 5）：per-dial 泵任务经 `ctx.spawn` 落 FxScope 记账。
    ctx: Arc<PluginContext>,
    /// 握手/首包限时（`ClientConfig::handshake_timeout`；`dial()` 建流兜底用）。
    handshake_timeout: Duration,
}

impl AnytlsClient {
    /// 创建客户端。`tls_config` 决定 TLS 验证策略。`ctx` = 装配注入的
    /// [`PluginContext`]（坑约束 5 异步托管唯一口）。
    #[must_use]
    pub fn new(config: ClientConfig, ctx: Arc<PluginContext>) -> Self {
        let server_addr = config.server_addr.clone();
        let sni = config.sni.clone();
        let password_sha256: [u8; 32] = Sha256::digest(config.password.as_bytes()).into();
        let tls_config = config.tls_config.clone();
        let padding = DefaultPaddingFactory::load();

        // dial_out：会话池 miss 时被调用，建立到 server 的 TLS 连接。
        // 协议要求（protocol.md Authentication）：TLS 握手完成后必须立即发送认证帧
        // `sha256(password) || padding0_len(BE u16) || padding0`，不发则 server 拒识/挂起。
        // 拨号经 dial_system：多 IP 域名 Happy Eyeballs + sockopt（mark/dialerProxy/
        // domainStrategy 等）生效，对齐 anytls-go 可注入 SystemDialer 语义（bd n65u）。
        let dial_padding = padding.clone();
        let dial_sockopt = config.sockopt.clone();
        let dial_handshake_timeout = config.handshake_timeout;
        let dial_out: DialOutFunc = Box::new(move || {
            let server_addr = server_addr.clone();
            let sni = sni.clone();
            let tls_config = tls_config.clone();
            let padding = dial_padding.clone();
            let sockopt = dial_sockopt.clone();
            Box::pin(async move {
                let dest = server_destination(&server_addr)?;
                tokio::time::timeout(dial_handshake_timeout, async {
                    let tcp = xray_transport::system_dialer::dial_system(&dest, &sockopt).await?;
                    let connector = TlsConnector::from(tls_config);
                    let server_name = rustls::pki_types::ServerName::try_from(sni.clone())
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                    let mut tls = connector.connect(server_name, tcp).await?;
                    let padding_len = {
                        let factory = padding.read().await;
                        factory.generate_record_payload_sizes(0).first().copied().unwrap_or(0)
                            as u16
                    };
                    let auth_frame = build_auth_frame(&password_sha256, padding_len);
                    tls.write_all(&auth_frame).await?;
                    Ok(Box::new(tls) as Box<dyn AsyncReadWrite>)
                })
                .await
                .map_err(|_| {
                    // 对端不回应（TCP 连上但 TLS/认证无响应）→ 显式超时错误，
                    // 禁静默重试（anytls-rs 对 open_stream 失败会内部重试，
                    // 本限时由 dial() 外层兜底砍掉整个重试循环）。
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "anytls handshake timeout after {dial_handshake_timeout:?}: \
                             server unresponsive"
                        ),
                    )
                })?
            })
        });

        let inner = AnytlsClientInner::new(
            dial_out,
            padding,
            config.idle_check_interval,
            config.idle_timeout,
            config.min_idle_sessions,
        );
        Self { inner, ctx, handshake_timeout: config.handshake_timeout }
    }

    /// 拨号到目标地址。返回的 `AnytlsConn` 实现 `AsyncRead + AsyncWrite + Unpin`。
    ///
    /// 流程：create_stream → 写 SOCKS5 目标 → spawn pump → 返回 duplex 包装。
    /// 建流全程受 `handshake_timeout` 限时：`create_stream` 内部对 `open_stream`
    /// 失败会静默重试 3 次（anytls-rs 0.3.x），对端不回应时整个循环挂死——
    /// 外层超时兜底砍掉，返回显式超时错误。
    pub async fn dial(&self, target: &SocksAddr) -> Result<AnytlsConn> {
        let stream = tokio::time::timeout(self.handshake_timeout, self.inner.create_stream())
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "anytls dial timeout after {:?}: server unresponsive",
                        self.handshake_timeout
                    ),
                )
            })??;
        // 补发 cmdSYN：anytls-rs 0.3.x 单流模式不再自动发 SYN，但 sing-box/anytls-go
        // server 为多路复用语义——须收到 cmdSYN(sid=1) 才打开流，否则 Psh 被静默忽略。
        // 帧序 Settings → SYN → PSH(socks target)，对齐 protocol.md packet 1 定义。
        stream.write_frame(Frame::new(Command::Syn, DEFAULT_SID)).await?;
        // 协议要求：客户端在 stream 首帧写 SOCKS5 格式目标地址
        let socks_bytes = target.encode()?;
        stream.write(&socks_bytes).await?;

        let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        // 拒发（闸关停机 / 容量触顶）typed 上抛：泵缺位 = 连接不可用，禁 panic。
        let pump = self
            .ctx
            .spawn(pump_stream(stream, server_io))
            .map_err(|err| std::io::Error::other(format!("anytls pump spawn rejected: {err}")))?;

        Ok(AnytlsConn { inner: client_io, _pump: pump })
    }

    /// 关闭客户端，回收所有 session 池资源。
    pub async fn close(&self) -> Result<()> {
        self.inner.close().await?;
        Ok(())
    }
}

/// AnyTLS 协议层连接，包装 `tokio::io::DuplexStream`。
///
/// 天然 `impl AsyncRead + AsyncWrite + Unpin`。`_pump` 字段确保桥接 task 生命周期与
/// 连接一致——`AnytlsConn` drop 时 pump task 被 abort（`JoinHandle::drop` 自动 abort）。
pub struct AnytlsConn {
    inner: DuplexStream,
    _pump: Spawned<()>,
}

impl AsyncRead for AnytlsConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AnytlsConn {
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

/// 双向桥接 anytls `Session` 与 `tokio::io::duplex` 的 server 端。
///
/// 任何一端 EOF 或出错都终止。
async fn pump_stream(session: Arc<anytls::proxy::session::Session>, server_io: DuplexStream) {
    let log = &*CLIENT_LOG;
    let (mut rd, mut wr) = tokio::io::split(server_io);
    let session_clone = session.clone();
    let down = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match session_clone.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = wr.write_all(&buf[..n]).await {
                        log.debug(format!("pump session→duplex write error: {e}"));
                        break;
                    }
                },
                Err(e) => {
                    log.debug(format!("pump session→duplex read error: {e}"));
                    break;
                },
            }
        }
        let _ = wr.shutdown().await;
    };
    let up = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = session.write(&buf[..n]).await {
                        log.debug(format!("pump duplex→session write error: {e}"));
                        break;
                    }
                },
                Err(e) => {
                    log.debug(format!("pump duplex→session read error: {e}"));
                    break;
                },
            }
        }
        // 流结束按协议发 FIN + 标记本地半关（anytls-go Pipe 关闭语义）。禁止在此
        // terminate()：它是纯本地标记（不发 FIN、不关 TLS socket、不唤醒阻塞在
        // TLS read 的 recv_loop），服务端永远不知道流已结束 → 双端 TLS fd 挂死在
        // 活跃 sessions map（s9 压测 fd +5222/min 根因）。会话 fd 的最终释放由
        // 服务端收到 FIN 后关闭底层连接驱动（server.rs finish_session）。
        let _ = session.write_frame(Frame::new(Command::Fin, DEFAULT_SID)).await;
        let _ = session.mark_local_stream_closed(DEFAULT_SID).await;
    };
    tokio::join!(down, up);
}

/// 构造 AnyTLS 认证帧（protocol.md Authentication，开销 34 字节 + padding0）：
/// `sha256(password)`(32B) || padding0 长度（Big-Endian uint16）|| padding0（全零）。
fn build_auth_frame(password_sha256: &[u8; 32], padding_len: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(34 + padding_len as usize);
    frame.extend_from_slice(password_sha256);
    frame.extend_from_slice(&padding_len.to_be_bytes());
    frame.resize(frame.len() + padding_len as usize, 0);
    frame
}

#[cfg(test)]
mod tests {
    fn test_ctx() -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("anytls"))
    }
    use super::*;

    /// sha256(b"test-password") 预期值（sha256sum 实算锚定，防算法被误改）。
    const TEST_PASSWORD_SHA256_HEX: &str =
        "c638833f69bbfb3c267afa0a74434812436b8f08a81fd263c6be6871de4f1265";

    fn expected_sha256() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, chunk) in TEST_PASSWORD_SHA256_HEX.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        out
    }

    #[test]
    fn auth_frame_layout_matches_protocol() {
        let sha: [u8; 32] = Sha256::digest(b"test-password").into();
        assert_eq!(sha, expected_sha256());

        // 默认 paddingScheme `0=30-30` → padding0 = 30B，总长 64B。
        let frame = build_auth_frame(&sha, 30);
        assert_eq!(frame.len(), 64);
        assert_eq!(&frame[..32], &sha);
        // padding0 长度 Big-Endian u16
        assert_eq!(&frame[32..34], &[0x00, 0x1e]);
        assert!(frame[34..].iter().all(|&b| b == 0));
    }

    #[test]
    fn auth_frame_zero_padding() {
        let sha = expected_sha256();
        let frame = build_auth_frame(&sha, 0);
        assert_eq!(frame.len(), 34);
        assert_eq!(&frame[..32], &sha);
        assert_eq!(&frame[32..34], &[0x00, 0x00]);
    }

    #[test]
    fn server_destination_parses_ip_domain_ipv6() {
        // IPv4 字面量直取
        let dest = server_destination("127.0.0.1:8443").unwrap();
        assert_eq!(dest.port().value(), 8443);
        assert!(!dest.address().is_domain());

        // 域名保留给 dial_system 解析
        let dest = server_destination("proxy.example.com:443").unwrap();
        assert!(dest.address().is_domain());

        // IPv6 括号形态（同 TcpStream::connect 接受格式）
        let dest = server_destination("[::1]:9000").unwrap();
        assert_eq!(dest.port().value(), 9000);
        assert!(!dest.address().is_domain());

        // 坏端口 / 缺端口显式报错
        assert!(server_destination("host:notaport").is_err());
        assert!(server_destination("host_without_port").is_err());
    }

    /// bd v57c：对端 accept 后不回包（TLS ClientHello 无响应）→ dial 在注入的
    /// 短超时内返回显式超时错误（禁静默重试、禁永久挂起）。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn dial_timeout_when_server_silent() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        // 静默对端：accept 后持有 socket 不读不写（dial_system connect 成功，
        // TLS connect 等 ServerHello 挂住 → 注入超时触发）。整体持有 sock——
        // into_split 后 write half 绑 `_` 会立即 drop 产生 FIN，破坏静默语义。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("dial-timeout-when-server-silent-accept", async move {
            let Ok((sock, _)) = listener.accept().await else { return };
            let _silent_sock = sock;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let config = ClientConfig::new(silent_addr.to_string(), "localhost", "pw", tls)
            .with_handshake_timeout(Duration::from_millis(300));
        let client = AnytlsClient::new(config, test_ctx());

        let started = std::time::Instant::now();
        let res = client.dial(&SocksAddr::from_socket("127.0.0.1:9".parse().unwrap())).await;
        let elapsed = started.elapsed();

        let msg = match res {
            Err(e) => e.to_string(),
            Ok(_) => panic!("dial against silent server must fail with timeout"),
        };
        assert!(msg.contains("timeout"), "error must mention timeout, got: {msg}");
        assert!(msg.contains("server unresponsive"), "error must name the cause, got: {msg}");
        // 触发在注入窗口（≥250ms 容忍调度抖动），而非 60s 缺省
        assert!(elapsed >= Duration::from_millis(250), "fired too early: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "must fire at injected 300ms, took {elapsed:?}");
        client.close().await.ok();
    }
}
