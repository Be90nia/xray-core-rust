//! gRPC transport: h2 client/server tunnel.
// L3 存量登记（bd a5r4j/lzzja / f17zu）：本文件多处裸 spawn（生产 + 测试），
// 超 clippy.toml 的 20 处/文件分层阈值 → 文件头 inner allow（含 reason，逐点属性
// 海不经济）。构成：数据面连接/泵任务（h2 conn driver（含客户端 keepalive）、
// grpc accept 泵、duplex 桥 copy 泵等）+ 测试 echo/handshake 任务。服务端每连接的
// 任务（RPC 流泵 + keepalive pinger）自 bd #506 起归连接内任务组（不再
// 裸 spawn；连接结束时由宿主显式 shutdown）。
// 托管裁决（bd hj3jf）：本 crate 生产依赖图无 PluginContext（ctx 不可达）→ 数据面
// 任务显式脱管，寿命随所属 h2 连接 / stream 对象。listener 的 accept 循环例外：
// 归 FxScope 托管（GH #700 / 坑约束 5，照 TcpHubListener 形态）。
#![allow(
    clippy::disallowed_methods,
    reason = "grpc transport 生产 conn driver（含客户端 keepalive）/accept/duplex 泵等裸 spawn >20 处/文件（含测试任务），按 clippy.toml 分层规则挂文件级；ctx 不可达 + 显式脱管：寿命随 h2 连接/stream 对象（bd hj3jf）"
)]

use std::{
    collections::VecDeque,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use h2::{client, server};
use http::Request;
use skeleton_infra::fx::Spawned;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_buf::{buffer::Buffer, multi::MultiBuffer};
use xray_common::net::destination::Destination;
use xray_frame::scope::ComponentScope;
#[cfg(unix)]
use xray_transport::sockopt::SocketOptions;
use xray_transport::{
    accept_policy::supervise_accept_loop,
    connection::Connection,
    dialer::StreamSettings,
    listener_registry::{ConnHandler, TransportListener},
};

use crate::config::Config;

/// 服务端 h2 允许的对端并发流数（票 2xgln）。
///
/// 不设时 hyper/h2 取 `usize::MAX`：单 TCP 可无限开流，每流一份 handler 状态 +
/// 收流窗，一个连接即把内存打满。取值对齐 Go `net/http` h2 服务端缺省
/// `MaxConcurrentStreams = 250`（splithttp 侧同值）。注意 Go grpc-go 服务端缺省
/// 是 MaxUint32（不设上限），故此门是 Rust 侧加固：它只发在 SETTINGS 里，对端
/// （grpc-go / Rust h2 client）按 SETTINGS 排队，互通语义不受影响。
const H2_MAX_CONCURRENT_STREAMS: u32 = 250;

/// gRPC :authority 判定（Go dial.go:147-153，票 0tnw）。
///
/// 三级回退：一级 `grpcSettings.Authority`；二级只看 tlsConfig 的 serverName
/// （Go `tlsConfig != nil` 即 security==tls——reality 下 tlsConfig 为 nil，
/// reality serverName 不进 authority）；三级非 reality 且目标为域名。
/// 全空时 Go `grpc.WithAuthority("")` 由 grpc-go 回退 endpoint host:port
/// （JoinHostPort 语义，IPv6 加方括号）。
fn grpc_authority(cfg_authority: &str, settings: &StreamSettings, dest: &Destination) -> String {
    let server_name = settings
        .security_json
        .as_ref()
        .and_then(|v| v.get("serverName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let authority = if !cfg_authority.is_empty() {
        cfg_authority.to_string()
    } else if settings.security == "tls" && !server_name.is_empty() {
        server_name.to_string()
    } else if settings.security != "reality" && dest.address().is_domain() {
        dest.address().to_string()
    } else {
        String::new()
    };
    if authority.is_empty() {
        let host = dest.address().to_string();
        if host.contains(':') {
            format!("[{host}]:{}", dest.port().value())
        } else {
            format!("{host}:{}", dest.port().value())
        }
    } else {
        authority
    }
}

/// 客户端 h2 连接池容量上限（有界；超限按 LRU 逐出）。
const CLIENT_POOL_MAX: usize = 16;
/// 空闲连接保留窗：池项最后一次使用超过该时长后，下次拨号时惰性逐出。
const CLIENT_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(90);

/// 共享的 h2 客户端连接（GH #479）。
///
/// 池按 [`client_pool_key`] 索引；每条逻辑连接只在共享连接上开一条独立 RPC
/// stream。stream 的 owner drop 只 RST 自己的 stream，不关闭共享连接；连接死亡
/// （GOAWAY / EOF / PING 超时）由 driver 置 `alive = false`，下次拨号换新。
struct SharedH2 {
    send_req: client::SendRequest<Bytes>,
    alive: std::sync::atomic::AtomicBool,
    /// 连接驱动/保活任务；连接对象 drop（池逐出/实例停机）时 abort。
    driver: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

type ClientPool = std::collections::HashMap<String, CachedH2>;
type DialLocks = std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>;

struct CachedH2 {
    conn: Arc<SharedH2>,
    last_used: std::time::Instant,
}

/// 进程级客户端 h2 连接池（受 [`CLIENT_POOL_MAX`] / [`CLIENT_IDLE_TTL`] 约束）。
static H2_CLIENTS: std::sync::LazyLock<std::sync::Mutex<ClientPool>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(ClientPool::new()));

/// 每 key 一把建连锁：并发冷拨号只让一个建连，其余等锁后命中池（防建连风暴）。
static H2_DIAL_LOCKS: std::sync::LazyLock<std::sync::Mutex<DialLocks>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(DialLocks::new()));

/// 锁中毒一律取回内层数据：池/锁表都是纯缓存，panic 后残留的中间态不比空表更坏。
fn lock_or_recover<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SharedH2 {
    /// 从已握手的 h2 连接建共享句柄并启动驱动/保活任务。
    fn new<T>(
        send_req: client::SendRequest<Bytes>,
        h2_conn: client::Connection<T, Bytes>,
        cfg: &Config,
    ) -> Arc<Self>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let shared = Arc::new(Self {
            send_req,
            alive: std::sync::atomic::AtomicBool::new(true),
            driver: std::sync::Mutex::new(None),
        });
        // driver 只持弱引用回写 alive（持 Arc 会造成「句柄持有任务、任务持有句柄」环）。
        let weak = Arc::downgrade(&shared);
        let ka_idle = cfg.idle_timeout;
        let ka_timeout = cfg.health_check_timeout;
        let task = tokio::spawn(async move {
            run_h2_driver(h2_conn, ka_idle, ka_timeout).await;
            if let Some(shared) = weak.upgrade() {
                shared.alive.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        });
        *lock_or_recover(&shared.driver) = Some(task);
        shared
    }

    fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn close(&self) {
        self.alive.store(false, std::sync::atomic::Ordering::Relaxed);
        if let Some(task) = lock_or_recover(&self.driver).take() {
            task.abort();
        }
    }
}

impl Drop for SharedH2 {
    fn drop(&mut self) {
        if let Ok(driver) = self.driver.get_mut() {
            if let Some(task) = driver.take() {
                task.abort();
            }
        }
    }
}

/// 连接驱动 + keepalive 泵（原 dial_h2 内联任务，抽出以便连接跨 stream 存活）。
///
/// Go dial.go:166-172 keepalive：idle_timeout 周期发 PING，health_check_timeout
/// 内未回 PONG 视为死链断连。h2 无内置 keepalive，用 ping_pong 手动泵驱动；
/// permit_without_stream 由恒保活近似（h2 无法感知活跃流数）。
async fn run_h2_driver<T>(mut h2_conn: client::Connection<T, Bytes>, ka_idle: i32, ka_timeout: i32)
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if ka_idle <= 0 {
        let _ = h2_conn.await;
        return;
    }
    let mut pinger = h2_conn.ping_pong();
    let Some(pinger) = pinger.as_mut() else {
        let _ = h2_conn.await;
        return;
    };
    let period = std::time::Duration::from_secs(ka_idle as u64);
    // H5：grpc-go defaults.go:33 `defaultClientKeepaliveTimeout = 20s` +
    // http2_client.go:269-270 `if kp.Timeout == 0 { kp.Timeout = 20s }`——
    // Timeout==0 是"用默认 20s"而非"立即超时"。
    let pong_timeout =
        std::time::Duration::from_secs(if ka_timeout > 0 { ka_timeout as u64 } else { 20 });
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // 首跳立即返回
    // a9p7：h2 client::Connection 没有显式 poll_closed API，靠 future 完成触发
    // （peer GOAWAY / EOF / 错误）。
    loop {
        tokio::select! {
            _ = tick.tick() => {
                match tokio::time::timeout(pong_timeout, pinger.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => {}
                    // PONG 超时 / PING 失败 → 断链。bd x0v47：断链留痕。
                    Ok(Err(e)) => {
                        crate::LOG.warn(format!("grpc keepalive PING 失败，关闭连接: {e}"));
                        break;
                    },
                    Err(_) => {
                        crate::LOG.warn(format!(
                            "grpc keepalive PONG 超时（{pong_timeout:?}），关闭连接"
                        ));
                        break;
                    },
                }
            }
            res = &mut h2_conn => {
                crate::LOG.debug(format!("grpc h2 conn closed: {:?}", res.as_ref().err()));
                break;
            },
        }
    }
}

/// 建连身份键：覆盖所有影响 TCP/TLS/h2 建连或连接行为的输入。同键复用、异键绝不共享。
#[allow(clippy::too_many_arguments)] // Go dial.go 参数面直译；键必须逐项覆盖
fn client_pool_key(
    addr: &str,
    uri: &http::Uri,
    user_agent: Option<&str>,
    security: &str,
    tls: Option<&TlsDialReady>,
    cfg: &Config,
    security_json: Option<&serde_json::Value>,
    finalmask_json: Option<&serde_json::Value>,
    sockopt: &xray_transport::sockopt::SocketOptions,
) -> String {
    let json = |v: Option<&serde_json::Value>| {
        v.and_then(|v| serde_json::to_string(v).ok()).unwrap_or_default()
    };
    // U+001F（单元分隔符）不可能出现在地址/URI/UA 中，作字段分隔避免拼接歧义。
    format!(
        "{addr}\u{1f}{}\u{1f}{uri}\u{1f}{}\u{1f}{}\u{1f}{security}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        tls.map(|t| t.sni.as_str()).unwrap_or(""),
        user_agent.unwrap_or(""),
        cfg.multi_mode,
        cfg.initial_windows_size,
        cfg.idle_timeout,
        cfg.health_check_timeout,
        cfg.permit_without_stream,
        sockopt.receive_buffer_size,
        sockopt.send_buffer_size,
        json(security_json),
        json(finalmask_json),
    )
}

/// 池命中（顺带惰性逐出死亡/过期项）。
fn pool_lookup(key: &str) -> Option<Arc<SharedH2>> {
    let mut pool = lock_or_recover(&H2_CLIENTS);
    let stale = match pool.get(key) {
        Some(e) => !e.conn.is_alive() || e.last_used.elapsed() >= CLIENT_IDLE_TTL,
        None => false,
    };
    if stale {
        pool.remove(key);
        return None;
    }
    let entry = pool.get_mut(key)?;
    entry.last_used = std::time::Instant::now();
    Some(Arc::clone(&entry.conn))
}

/// 入池并做容量/存活裁剪（LRU 逐出）。
fn pool_store(key: String, conn: Arc<SharedH2>) {
    let mut pool = lock_or_recover(&H2_CLIENTS);
    pool.retain(|_, e| e.conn.is_alive() && e.last_used.elapsed() < CLIENT_IDLE_TTL);
    if pool.len() >= CLIENT_POOL_MAX {
        if let Some(oldest) =
            pool.iter().min_by_key(|(_, e)| e.last_used).map(|(key, _)| key.clone())
        {
            pool.remove(&oldest);
        }
    }
    pool.insert(key, CachedH2 { conn, last_used: std::time::Instant::now() });
}

fn pool_remove(key: &str) {
    lock_or_recover(&H2_CLIENTS).remove(key);
}

/// 释放进程级 gRPC 客户端连接池（`Instance::close()` 停机末段调用）。
///
/// 清池并 abort 每个连接的驱动任务（h2 连接未来 drop ⇒ TCP fd 释放）。幂等；
/// 之后拨号重新建立连接。
pub fn close_shared_clients() {
    let drained: Vec<Arc<SharedH2>> = {
        let mut pool = lock_or_recover(&H2_CLIENTS);
        pool.drain().map(|(_, e)| e.conn).collect()
    };
    for conn in drained {
        conn.close();
    }
    lock_or_recover(&H2_DIAL_LOCKS).clear();
}

pub async fn dial(
    dest: &Destination,
    sockopt: &xray_transport::sockopt::SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    // bd w5jhf：预算闸先于拨号（超限 ⇒ 终态 Err，不进退避重试循环）。
    check_receive_buffer_budget(sockopt)?;
    let addr = format!("{}:{}", dest.address(), dest.port().value());
    let cfg = parse_config(settings)?;
    // gRPC path：`/{service}/{stream}`（Go grpc URI 契约；无前导 '/' 的裸服务名
    // 是非法 h2 URI → RST_STREAM）。防御性规整：service/stream 段为空或缺前导 '/'
    // 时补默认（Go `TunCustomName` 等价但上游 service_name 对 "/foo" 返回空串）。
    //
    // **已知且有意的偏离**（bd yzl0n）：`service_name()` 已按 Go `config.go:29-32`
    // 返回空串（单段绝对路径 `/foo` / `/`），但这里把空服务名补成 `GunService` 而
    // 不是 Go 的 `//foo`——空段路径在 h2 上是非法 URI。触发面仅「serviceName 恰写
    // 单段绝对路径」，普通配置（`GunService` / `/A/B/Tun`）与 Go 逐字一致。
    let path = normalize_grpc_path(&cfg);

    // Go dial.go:147-153 authority 三级判定（0tnw：grpc_authority）。
    let server_name = settings
        .security_json
        .as_ref()
        .and_then(|v| v.get("serverName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let authority = grpc_authority(&cfg.authority, settings, dest);
    // Go dial.go:190-202：UA 预设映射（golang → 不发 UA）。
    let user_agent = resolve_user_agent(&cfg.user_agent);

    // :authority 伪头：配了 authority 才发完整 URI（h2 由 URI 生成
    // :scheme/:authority/:path）；未配保持 path-only URI（现状兼容）。
    // URI 与 TLS 静态件都在退避循环外构建——无效 path/authority/指纹/TLS 配置是
    // 永久错误，重试不可能修复，必须直接失败（否则退避循环空转）。
    let use_tls = !settings.security.is_empty() && settings.security != "none";
    let scheme = if use_tls { "https" } else { "http" };
    let uri = if authority.is_empty() {
        path.parse::<http::Uri>().map_err(io_err)?
    } else {
        http::Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(io_err)?
    };
    let tls = if use_tls {
        let sni = if server_name.is_empty() { dest.address().to_string() } else { server_name };
        let tls_cfg = xray_tls::client_config::build_client_config(
            &settings.security,
            settings.security_json.as_ref(),
            &sni,
        )?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS config None"))?;
        // Go dial.go:138-145：fingerprint 配置时走 tls.UClient（btls 真实
        // 浏览器 ClientHello），否则标准 TLS 客户端。
        let fp_name = settings
            .security_json
            .as_ref()
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("fingerprint"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let fingerprint = if fp_name.is_empty() {
            None
        } else {
            Some(xray_tls::fingerprint::get_fingerprint(fp_name).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid fingerprint: {e}"))
            })?)
        };
        Some(TlsDialReady { sni, config: tls_cfg, fingerprint })
    } else {
        None
    };
    let security_json = settings.security_json.as_ref();

    // G8（票 cjwc）：Go dial.go:92-101 `grpc.WithConnectParams`——grpc.ClientConn
    // 拨号失败按 backoff.Config（BaseDelay 500ms × Multiplier 1.5，Jitter ±20%，
    // MaxDelay 19s）重连直到 ctx 结束。等价落地：退避后重试；取消 = 调用方
    // drop/timeout 本 future（循环内无 detached spawn，drop 即停）。
    // 调用面语义（PM 复核修正）：本入口（TransportDialFn）无 ctx/外层超时，无界
    // 重试会把「对端不可达」从快速失败变成拨号永久挂起（比 Go Dial 非阻塞返回更
    // 差）。故**首次建连整体收口在 deadline 内**：退避重试发生在 deadline 之内，
    // 到期返回 Err(TimedOut)。
    // shortcut: policy Handshake(60s) 未接线到 transport 层（dial 只见 grpcSettings，
    // Go 侧 policy 属全局配置层），取 DefaultDialTimeout；接线后此处应优先取 policy 值。
    // finalmask（bd dppv）：Go grpc/dial.go:129-135 WrapConnClient——TCP 建立
    // 后、TLS/h2 之前套上（首字节 = mask 头而非 HTTP/2 preface）。空 manager = 恒等。
    // 按配置内容复用（bd nzli6）：xmc 派生 67ms 只在首次构建付一次。
    let tcpmask = xray_transport::finalmask::shared_tcpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?;
    // GH #479：建连身份键（重试循环外算一次；同键复用共享 h2 连接）。
    let pool_key = client_pool_key(
        &addr,
        &uri,
        user_agent.as_deref(),
        &settings.security,
        tls.as_ref(),
        &cfg,
        security_json,
        settings.finalmask_json.as_ref(),
        sockopt,
    );
    let attempt_budget = xray_transport::system_dialer::DEFAULT_DIAL_TIMEOUT;
    let connected = tokio::time::timeout(attempt_budget, async {
        let mut attempt: u32 = 0;
        loop {
            match connect_once(
                &pool_key,
                &addr,
                &uri,
                user_agent.as_deref(),
                &cfg,
                tls.as_ref(),
                security_json,
                &tcpmask,
                sockopt,
            )
            .await
            {
                Ok(conn) => break Ok(conn),
                Err(e) => {
                    let delay = grpc_backoff_delay(attempt);
                    attempt = attempt.saturating_add(1);
                    crate::LOG.debug(format!(
                        "grpc dial attempt {attempt} failed ({e}); retrying in {delay:?}"
                    ));
                    tokio::time::sleep(delay).await;
                },
            }
        }
    })
    .await;
    match connected {
        // finalmask 已在 connect_once 内（TCP 后、TLS/h2 前）套上（bd dppv）。
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(e)) => Err(e),
        Err(_elapsed) => Err(io::Error::new(io::ErrorKind::TimedOut, "grpc dial timeout")),
    }
}

/// TLS 拨号静态件（`dial` 一次构建，跨重试复用——`Arc<ClientConfig>` 与指纹模板
/// 均为 Clone/Copy，重试不重建证书配置）。
struct TlsDialReady {
    sni: String,
    config: Arc<rustls::ClientConfig>,
    fingerprint: Option<xray_tls::fingerprint::Fingerprint>,
}

/// bd w5jhf：用户显式 `receiveBufferSize` 预算闸**先于拨号**判定——超限 ⇒ 终态
/// 失败（不进退避重试循环），统一口在 sockopt 机制面（三 transport 共用）。
/// 以用户设定值判定（不用回读值）：Linux 受 rmem_max 钳制时回读远小于设定值，
/// 但用户填 16 MiB 就是 16 MiB 的语义。
fn check_receive_buffer_budget(sockopt: &xray_transport::sockopt::SocketOptions) -> io::Result<()> {
    xray_transport::sockopt::check_explicit_receive_buffer_size(sockopt)
}

/// 单次拨号尝试：取池中（或新建）共享 h2 连接，并在其上开一条独立 RPC stream
/// （GH #479）。Err 一律视为暂时性、由 `dial` 退避循环决定重试；永久性错误
/// （配置/指纹/TLS 构建非法/URI 非法）已在 `dial` 进入循环前直接返回。
///
/// 命中死连接（GOAWAY 后未及时感知）时逐出池项并返回错误，由外层退避循环换新。
#[allow(clippy::too_many_arguments)] // Go dial.go 参数面直译；bd w5jhf 增 sockopt 一参
async fn connect_once(
    pool_key: &str,
    addr: &str,
    uri: &http::Uri,
    user_agent: Option<&str>,
    cfg: &Config,
    tls: Option<&TlsDialReady>,
    security_json: Option<&serde_json::Value>,
    tcpmask: &xray_transport::finalmask::TcpmaskManager,
    sockopt: &xray_transport::sockopt::SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    let shared = acquire_shared(pool_key, addr, cfg, tls, security_json, tcpmask, sockopt).await?;
    match open_stream(&shared, uri, user_agent, cfg).await {
        Ok(conn) => Ok(conn),
        Err(e) => {
            pool_remove(pool_key);
            Err(e)
        },
    }
}

/// 池命中或建连入池；同 key 的并发冷拨号由 per-key 锁串行化（防建连风暴）。
#[allow(clippy::too_many_arguments)] // 同 connect_once
async fn acquire_shared(
    pool_key: &str,
    addr: &str,
    cfg: &Config,
    tls: Option<&TlsDialReady>,
    security_json: Option<&serde_json::Value>,
    tcpmask: &xray_transport::finalmask::TcpmaskManager,
    sockopt: &xray_transport::sockopt::SocketOptions,
) -> io::Result<Arc<SharedH2>> {
    if let Some(shared) = pool_lookup(pool_key) {
        return Ok(shared);
    }
    let lock = {
        let mut locks = lock_or_recover(&H2_DIAL_LOCKS);
        Arc::clone(
            locks
                .entry(pool_key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    };
    let guard = lock.lock().await;
    if let Some(shared) = pool_lookup(pool_key) {
        drop(guard);
        drop(lock);
        release_dial_lock(pool_key);
        return Ok(shared);
    }
    let connected = connect_transport(addr, cfg, tls, security_json, tcpmask, sockopt).await;
    let (send_req, h2_conn) = match connected {
        Ok(v) => v,
        Err(e) => {
            drop(guard);
            drop(lock);
            release_dial_lock(pool_key);
            return Err(e);
        },
    };
    let shared = SharedH2::new(send_req, h2_conn, cfg);
    pool_store(pool_key.to_string(), Arc::clone(&shared));
    drop(guard);
    drop(lock);
    release_dial_lock(pool_key);
    Ok(shared)
}

/// 释放当前 key 的建连锁表项（只删「表里唯一引用」的项；有等待者时留给最后一个走的人）。
fn release_dial_lock(key: &str) {
    let mut locks = lock_or_recover(&H2_DIAL_LOCKS);
    if locks.get(key).is_some_and(|l| Arc::strong_count(l) == 1) {
        locks.remove(key);
    }
}

/// 建立一条新的 TCP/[TLS]/h2 客户端连接（池未命中路径）。
async fn connect_transport(
    addr: &str,
    cfg: &Config,
    tls: Option<&TlsDialReady>,
    security_json: Option<&serde_json::Value>,
    tcpmask: &xray_transport::finalmask::TcpmaskManager,
    sockopt: &xray_transport::sockopt::SocketOptions,
) -> io::Result<(
    client::SendRequest<Bytes>,
    client::Connection<h2::batch_io::BatchIo<Box<dyn Connection>>, Bytes>,
)> {
    // r7a9：拨号外层 timeout 包装。Go xray-core system_dialer 用 DefaultSystemDialer
    // 16s 超时；这里与 system_dialer::DEFAULT_DIAL_TIMEOUT 对齐（与 hysteria/quic 拨号同源）。
    // 域名前置（CDN 后端）下 IP 直连极快；DNS hang/路由黑洞下裸 connect 永不返回。
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(16),
        xray_transport::sockopt::dial_client_tcp(addr),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "grpc dial timeout"))??;
    tcp.set_nodelay(true).ok();
    // bd 88m0/0kqj 客户端侧：缺省**不设置**下行 SO_RCVBUF（交 OS autotune）。
    xray_transport::sockopt::apply_client_dial_rcvbuf(&tcp)?;
    xray_transport::sockopt::apply_explicit_receive_buffer_size(&tcp, sockopt)?;
    // finalmask（bd dppv）：TCP 建立后、TLS/h2 之前（Go dial.go:129-135 层序，
    // 首字节 = mask 头而非 HTTP/2 preface）。空 manager = 恒等。
    let conn: Box<dyn Connection> = xray_transport::finalmask::wrap_conn_client_into_connection(
        tcpmask,
        Box::new(xray_transport::connection::TcpConnection::new(tcp)),
    )?;
    let stream: Box<dyn Connection> = match tls {
        Some(t) => match t.fingerprint {
            Some(fp) => Box::new(
                xray_tls::utls::u_client(
                    conn,
                    &t.sni,
                    Arc::clone(&t.config),
                    fp,
                    None,
                    security_json,
                )
                .await
                .map_err(io_err)?,
            ),
            None => Box::new(
                xray_tls::utls::client(conn, &t.sni, Arc::clone(&t.config))
                    .await
                    .map_err(io_err)?,
            ),
        },
        None => conn,
    };
    handshake_h2(stream, cfg).await
}

/// Go dial.go:93-101 `ConnectParams` 退避延迟：BaseDelay(500ms) × Multiplier(1.5)^n
/// 封顶 MaxDelay(19s)，再乘 (1 + Jitter(0.2) × (2×rand−1)) ∈ [0.8, 1.2]
/// （grpc-go `backoff.Backoff` 顺序：先封顶后加抖动）。n=0 为首次失败后的延迟。
#[allow(
    clippy::disallowed_methods,
    reason = "抖动源刻意取真实挂钟纳秒（只为打散重连风暴，mock 钟会把抖动钉成常量 → 重连尖峰回归）；本函数无 ctx.clock() 注入面 → 待 grpc 拨号接 Clock 端口后迁"
)]
fn grpc_backoff_delay(attempt: u32) -> std::time::Duration {
    const BASE_DELAY: f64 = 0.5;
    const MULTIPLIER: f64 = 1.5;
    const JITTER: f64 = 0.2;
    const MAX_DELAY: f64 = 19.0;
    // 1.5^60 已远超 MaxDelay，封顶防 powf 巨数
    let n = f64::from(attempt.min(60));
    let raw = (BASE_DELAY * MULTIPLIER.powf(n)).min(MAX_DELAY);
    // 抖动源：SystemTime 纳秒（仅打散重连风暴，非密码学随机——避免为几行加 rand 依赖）
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(0);
    let factor = 1.0 + JITTER * ((nanos % 1000) as f64 / 500.0 - 1.0);
    std::time::Duration::from_secs_f64(raw * factor)
}

/// gRPC 终止状态校验（gRPC over HTTP/2 §Responses）：终止必须带十进制
/// `grpc-status`（0 = OK）；Trailers-Only 响应把 status 放在 HEADERS 上。
/// 缺失/畸形/非 0 都是 RPC 失败，不能降级为干净 EOF（bd #505）。
fn validate_grpc_status(headers: &http::HeaderMap) -> io::Result<()> {
    let status = headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "grpc: missing or malformed grpc-status")
        })?;
    if status == 0 {
        return Ok(());
    }
    // grpc-message 只留可打印 ASCII 并限长，避免服务端数据污染错误串。
    let message: String = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(200)
        .collect();
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("grpc: RPC failed with status {status}: {message}"),
    ))
}

async fn handshake_h2<T>(
    conn: T,
    cfg: &Config,
) -> io::Result<(client::SendRequest<Bytes>, client::Connection<h2::batch_io::BatchIo<T>, Bytes>)>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Go dial.go:174-176：initialWindowsSize → SETTINGS_INITIAL_WINDOW_SIZE。
    // bd wz2b W3：裸 h2 缺省路径 SETTINGS 省略 0x4 → RFC 9113 缺省 65535（64KB）
    // 生效，下载钉 64KB/RTT（RTT50ms 实测 0.9MB/s，verify/audit-r2-w2-ab D 组）；
    // 连接窗/send buffer 同落 spec/h2 缺省（64KB/400KB）。0 值补缺省 16MB 流窗，
    // 显式 initialWindowsSize>0 仍优先（选 builder 站点补缺省而非改 config 缺省
    // 值：Config::default 语义不动，测试 fixture 的 65535 显式值不受影响）。
    let mut builder = client::Builder::new();
    builder
        .initial_window_size(if cfg.initial_windows_size > 0 {
            cfg.initial_windows_size as u32
        } else {
            16 * 1024 * 1024
        })
        // h2 连接级窗目标缺省同 64KB（client.rs:1395-1399 doc）；send buffer h2 缺省
        // 400KB 钉上行。16/32MB 与 splithttp dialer.rs 同批同值。
        // 内存预算（bd s8eio）见 crate 级「内存预算（h2 流控窗）」：每连接 ≈ 32MiB
        // 收（连接窗封顶）+ 16MiB 发 ≈ 48MiB，与并发流数无关（16MiB×流 是错算——
        // 连接窗先封顶）。GH #479 起同 key 会话共用一条连接，账面按**连接数**计。
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_send_buffer_size(16 * 1024 * 1024);
    // [本仓 vendor/h2 C4] 写侧多帧 staging + 延迟 flush：多流复用同一条 h2 连接
    // 时，同唤醒周期入队的多帧合并进同一次 TLS write，并以有界 probe 自唤醒代
    // 替逐帧冷唤醒（根因见 reports/2026-12-28-grpc-rootcause/REPORT.md）。单流
    // 与控制帧路径字节级透传，w1 语义零变化。
    builder.handshake(h2::batch_io::BatchIo::client(conn)).await.map_err(io_err)
}

/// 在共享 h2 连接上开一条独立 RPC stream（每条逻辑连接一条）。
///
/// bd 1ymls GunConn 直驱形态（Go gunConn 对齐）：无 tokio duplex、无泵任务——
/// [`GunConnClient`] 直接实现 AsyncRead+AsyncWrite 挂在 h2 SendStream/RecvStream
/// 上，业务任务单任务驱动 h2。消除 duplex 拷贝×2/方向、碎段翻帧（每方向一个
/// gun 帧一个 DATA 帧）、泵任务唤醒（reports/2026-12-25-grpc-tax-diag/）。
/// Go grpc-gun 语义保持：HEADERS 发出后立即写上行 DATA（poll_write 不等响应头）——
/// grpc server 收满一个完整 message 才回 :status 200；若先等响应头，双方互等 →
/// 服务端超时 RST（interop 实测 wire 证据）。响应头校验在首读 poll 时做（原
/// down 泵 await resp_fut 的对应物），校验失败从 poll_read 返回 Err——错误直达
/// relayer，语义同原 cancel_rx 通道（bd 29mq2 同族）。
async fn open_stream(
    shared: &Arc<SharedH2>,
    uri: &http::Uri,
    user_agent: Option<&str>,
    cfg: &Config,
) -> io::Result<Box<dyn Connection>> {
    if !shared.is_alive() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "grpc: pooled h2 connection is closed",
        ));
    }
    // ready().await：等待流槽（服务端 maxConcurrentStreams 满时排队）；
    // 连接已死（GOAWAY/EOF）时立即 Err，由外层退避重连。
    let send_req = shared.send_req.clone();
    let mut send_req = send_req.ready().await.map_err(io_err)?;
    let mut rb = Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(ua) = user_agent {
        rb = rb.header("user-agent", ua);
    }
    let req = rb.body(()).map_err(io_err)?;
    let (resp_fut, send_stream) = send_req.send_request(req, false).map_err(io_err)?;
    Ok(Box::new(GunConnClient {
        send: send_stream,
        up_done: false,
        shared: Arc::new(GunConnClientShared {
            read: Mutex::new(GunConnClientRead {
                resp: Some(resp_fut),
                recv: None,
                trailers_only: false,
                rx_done: false,
                decoder: HunkDecoder::new(cfg.multi_mode),
            }),
            err: Arc::new(Mutex::new(None)),
            multi_mode: cfg.multi_mode,
        }),
        _shared: Some(Arc::clone(shared)),
    }))
}

/// 非池化路径（仅测试）：握手 + 开一条流；drop 即随 `Arc` 关闭连接。
#[cfg(test)]
async fn dial_h2<T>(
    conn: T,
    uri: http::Uri,
    user_agent: Option<&str>,
    cfg: &Config,
) -> io::Result<Box<dyn Connection>>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (send_req, h2_conn) = handshake_h2(conn, cfg).await?;
    let shared = SharedH2::new(send_req, h2_conn, cfg);
    open_stream(&shared, &uri, user_agent, cfg).await
}

pub async fn listen(
    addr: SocketAddr,
    settings: &StreamSettings,
    handler: ConnHandler,
    trusted: Vec<String>,
) -> io::Result<Box<dyn TransportListener>> {
    Ok(Box::new(listen_inner(addr, settings, handler, trusted).await?))
}

/// [`listen`] 的实体（测试经此拿到具体类型以观察 accept 循环托管面）。
async fn listen_inner(
    addr: SocketAddr,
    settings: &StreamSettings,
    handler: ConnHandler,
    trusted: Vec<String>,
) -> io::Result<GrpcListener> {
    let cfg = parse_config(settings)?;
    // serviceName 校验（Go `RegisterGRPCServiceServerX` 同时注册 Tun + TunMulti 两条
    // stream ⇒ 两条 path 都接受，帧格式由命中 path 决定，见 `server_stream_paths`）；
    // 空 serviceName 保持现状全放行（兼容既有部署）。
    let expected_path =
        if cfg.service_name.is_empty() { None } else { Some(server_stream_paths(&cfg)) };
    let multi_mode = cfg.multi_mode;
    let listener = xray_transport::system_listener::bind_tcp_listener(
        addr,
        xray_transport::system_listener::effective_listen_backlog(),
    )
    .await?;
    let local = listener.local_addr()?;
    let tls_cfg = if !settings.security.is_empty() && settings.security != "none" {
        Some(
            xray_tls::server_config::build_server_config(
                &settings.security,
                settings.security_json.as_ref(),
            )?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS server config None"))?,
        )
    } else {
        None
    };
    // Tcpmask（Go grpc/hub.go:123-125：`TcpmaskManager.WrapListener` → 每条
    // accept conn 过 `WrapConnServer`；空 manager = 恒等）。
    let tcpmask = Arc::new(xray_transport::finalmask::build_tcpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?);
    // H13：Go hub.go:86-93——仅当 IdleTimeout>0 或 HealthCheckTimeout>0 时启用
    // keepalive ServerParameters（Time=IdleTimeout，Timeout=HealthCheckTimeout）；
    // 零值超时回退 grpc-go defaults（server Time=2h / Timeout=20s）。
    let (ka_time, ka_timeout) = {
        let cfg = &cfg;
        (
            if cfg.idle_timeout > 0 { cfg.idle_timeout as u64 } else { 7200 },
            if cfg.health_check_timeout > 0 { cfg.health_check_timeout as u64 } else { 20 },
        )
    };
    let keepalive_enabled = cfg.idle_timeout > 0 || cfg.health_check_timeout > 0;
    let trusted_for_task = Arc::new(trusted);
    // bd #506：close 用一个 watch 广播给 accept 循环和每条在途连接——关闭时
    // 在途 H2 连接/流任务随之终止（Go `grpc.Server.Stop()` 语义，不是只停 accept）。
    let (close_tx, close_rx) = tokio::sync::watch::channel(false);
    let mut accept_close = close_rx.clone();
    let source = GrpcSource::Tcp(Arc::new(listener));
    // GH #700 / 坑约束 5：accept 循环 + 意外退出监控归 FxScope 托管（照
    // TcpHubListener 形态）——协作停机走 close watch，句柄 drop 时 scope 兜底
    // abort；socket 只归循环所有 ⇒ 循环终止即端口释放。
    let fx = ComponentScope::new("xray_transport_grpc::listener");
    // accept 循环任务自身归 fx；循环内再 clone 出 per-conn 账本句柄（见下方
    // conn_fx）⇒ 外层 `fx.spawn` 的借用与闭包内 clone 互斥，须走独立句柄。
    let accept_fx = fx.clone();
    let Ok(loop_task) = accept_fx.clone().spawn(async move {
        loop {
            let accept_fut = accept_grpc_conn(&source, &tcpmask);
            tokio::pin!(accept_fut);
            let accepted = tokio::select! {
                result = &mut accept_fut => result,
                // lfrg③：close 即时唤醒（无新连接时也必须生效）。
                _ = wait_closed(&mut accept_close) => break,
            };
            let Some((stream, peer)) = accepted else {
                continue;
            };
            let h = handler.clone();
            let tls = tls_cfg.clone();
            let ep = expected_path.clone();
            let mm = multi_mode;
            let tr = trusted_for_task.clone();
            let mut conn_close = close_rx.clone();
            // 单账本（ADR-0004 §2.7）：每连接任务与其流泵同归本 ComponentScope
            // （fx clone 进连接任务，accept_h2 内的流泵 spawn 复用同一账本）。
            let conn_fx = accept_fx.clone();
            tokio::spawn(async move {
                serve_grpc_conn(
                    stream,
                    h,
                    tls,
                    ep,
                    mm,
                    peer,
                    tr,
                    ka_time,
                    ka_timeout,
                    keepalive_enabled,
                    &mut conn_close,
                    &conn_fx,
                )
                .await;
            });
        }
    }) else {
        return Err(io::Error::other("grpc accept loop spawn rejected"));
    };
    if fx.spawn(supervise_accept_loop("grpc", local.to_string(), loop_task.join())).is_err() {
        return Err(io::Error::other("grpc supervise spawn rejected"));
    }
    Ok(GrpcListener { local, close: close_tx, fx })
}

/// [`listen`] 的底层连接源（Go grpc/hub.go:57-65 + 107-112 `port == net.Port(0)`
/// unix 分支）。unix 侧无 PROXY protocol/finalmask，对齐 Go system_listener
/// UnixAddr 分支。
#[derive(Clone)]
enum GrpcSource {
    Tcp(Arc<tokio::net::TcpListener>),
    #[cfg(unix)]
    Unix(Arc<xray_transport::system_listener::UnixListener>),
}

/// 连接获取 + 传输层包装（set_nodelay + finalmask，仅 TCP 分支）。
///
/// 返回 `None` = 该连接丢弃/accept 瞬时错误已退避，循环继续（错误永不退出
/// ——退出唯一来源是 listener close 广播，ijk1/bd #506）。
async fn accept_grpc_conn(
    source: &GrpcSource,
    tcpmask: &Arc<xray_transport::finalmask::TcpmaskManager>,
) -> Option<(Box<dyn Connection>, SocketAddr)> {
    match source {
        GrpcSource::Tcp(listener) => {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    // ijk1：EMFILE/临时错误退避后重试，无条件 continue=EMFILE 时活锁烧 CPU。
                    // Go xray-core listener.Accept 内部循环对 EMFILE 短暂 backoff；这里用 100ms
                    // 兜底。
                    if matches!(e.kind(), io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy)
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    } else {
                        crate::LOG.debug(format!("gRPC accept error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    return None;
                },
            };
            tcp.set_nodelay(true).ok();
            // finalmask（bd dppv）：Go grpc/hub.go:123-125 WrapListener——mask
            // 在 TLS/h2 之下、最贴近 wire（首字节 = mask 头而非 HTTP/2
            // preface）；wrap 失败丢弃该 conn。空 manager = 恒等。
            let stream: Box<dyn Connection> =
                match xray_transport::finalmask::wrap_conn_server_into_connection(
                    tcpmask,
                    Box::new(xray_transport::connection::TcpConnection::new(tcp)),
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        crate::LOG.debug(format!("grpc tcpmask wrap failed: {e}"));
                        return None;
                    },
                };
            Some((stream, peer))
        },
        #[cfg(unix)]
        GrpcSource::Unix(listener) => {
            use xray_transport::system_listener::SystemListener as _;
            let stream = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    // 同 TCP 分处置（EMFILE 退避，其余 debug 短歇）。
                    if matches!(e.kind(), io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy)
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    } else {
                        crate::LOG.debug(format!("gRPC unix accept error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    return None;
                },
            };
            Some((stream, SocketAddr::from(([0, 0, 0, 0], 0))))
        },
    }
}

/// 单条已 accept 连接：TLS（可选）→ h2 服务分发。TCP 与 unix 共用。
///
/// `close` 是 listener 级关闭广播（bd #506）：TLS 握手期命中即放弃该连接（此时
/// 尚无流任务）；h2 服务期交给 [`accept_h2`]——停止收新流并显式中止本连接的任务组。
#[allow(clippy::too_many_arguments)] // 同 accept_h2：Go 装配 API 参数面直译，打包结构属 API 变更
async fn serve_grpc_conn(
    stream: Box<dyn Connection>,
    h: ConnHandler,
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    ep: Option<(String, String)>,
    mm: bool,
    peer: SocketAddr,
    tr: Arc<Vec<String>>,
    ka_time: u64,
    ka_timeout: u64,
    keepalive_enabled: bool,
    close: &mut tokio::sync::watch::Receiver<bool>,
    fx: &ComponentScope,
) {
    if let Some(tc) = tls {
        // bd xmv43：eager 握手套显式超时窗（同 splithttp transport）——半开连接
        // 「连了不发 ClientHello」在窗尾被清，不再无限期占任务 + fd。
        let acc = tokio_rustls::TlsAcceptor::from(tc);
        let accepted = tokio::select! {
            r = xray_transport::tls_handshake_gate::accept_tls_with_timeout(
                &acc,
                stream,
                xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT,
            ) => r,
            // bd #506：TLS 握手期 listener close → 放弃本连接，不等握手兜底窗。
            _ = wait_closed(close) => return,
        };
        if let Ok(c) = accepted {
            accept_h2(c, h, ep, mm, peer, &tr, ka_time, ka_timeout, keepalive_enabled, close, fx)
                .await;
        }
    } else {
        accept_h2(stream, h, ep, mm, peer, &tr, ka_time, ka_timeout, keepalive_enabled, close, fx)
            .await;
    }
}

/// 等待 listener 关闭广播：值为 `true` 即关闭；发送端先被 drop（listener 未显式
/// `close()` 就被释放）同样按关闭处理——那是兜底的实现事实，非契约保证，停机契约
/// 只来自显式 `close()`。
async fn wait_closed(close: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = close.wait_for(|closed| *closed).await;
}

/// unix 路径 gRPC 监听（对应 Go grpc/hub.go:57-65 + 107-112 `port==0` 分支：
/// `net.UnixAddr` → `internet.ListenSystem`，TLS/h2 服务层全复用）。
///
/// Go 该分支支持 `FinalMask.Listen(ctx, unixAddr)`；Rust tcpmask 为 TCP 语义
/// 载体，unix 上无对应能力——非空显式拒绝而非静默忽略（对齐 tcp/ws/httpupgrade/
/// splithttp hub unix finalmask 拒绝惯例）。
#[cfg(unix)]
pub async fn listen_unix(
    path: String,
    settings: StreamSettings,
    sockopt: SocketOptions,
    handler: ConnHandler,
    trusted: Vec<String>,
) -> io::Result<Box<dyn TransportListener>> {
    if settings.finalmask_json.as_ref().is_some_and(|v| !v.is_null()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "finalmask is not supported on unix listeners; remove the finalmask key",
        ));
    }
    let cfg = parse_config(&settings)?;
    let expected_path =
        if cfg.service_name.is_empty() { None } else { Some(server_stream_paths(&cfg)) };
    let multi_mode = cfg.multi_mode;
    let listener =
        xray_transport::system_listener::UnixListener::bind(&path, sockopt.clone()).await?;
    // unix socket 无 SocketAddr：全零占位（对齐 tcp/ws/httpupgrade/splithttp
    // hub unix 契约）。
    let local = SocketAddr::from(([0, 0, 0, 0], 0));
    let tls_cfg = if !settings.security.is_empty() && settings.security != "none" {
        Some(
            xray_tls::server_config::build_server_config(
                &settings.security,
                settings.security_json.as_ref(),
            )?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TLS server config None"))?,
        )
    } else {
        None
    };
    // 恒等 manager 占位（unix 无 finalmask，入口已拒绝非空配置）。
    let tcpmask = Arc::new(xray_transport::finalmask::TcpmaskManager::new(Vec::new()));
    let source = GrpcSource::Unix(Arc::new(listener));
    let (ka_time, ka_timeout) = {
        (
            if cfg.idle_timeout > 0 { cfg.idle_timeout as u64 } else { 7200 },
            if cfg.health_check_timeout > 0 { cfg.health_check_timeout as u64 } else { 20 },
        )
    };
    let keepalive_enabled = cfg.idle_timeout > 0 || cfg.health_check_timeout > 0;
    let trusted_for_task = Arc::new(trusted);
    // bd #506：与 TCP 同一 watch 广播（close → 在途连接/流终止）。
    let (close_tx, close_rx) = tokio::sync::watch::channel(false);
    let mut accept_close = close_rx.clone();
    // GH #700 / 坑约束 5：与 TCP 分支同一托管形态（协作停机走 close watch）。
    let fx = ComponentScope::new("xray_transport_grpc::listener");
    // accept 循环任务自身归 fx；循环内再 clone 出 per-conn 账本句柄（见下方
    // conn_fx）⇒ 外层 `fx.spawn` 的借用与闭包内 clone 互斥，须走独立句柄。
    let accept_fx = fx.clone();
    let Ok(loop_task) = accept_fx.clone().spawn(async move {
        loop {
            let accept_fut = accept_grpc_conn(&source, &tcpmask);
            tokio::pin!(accept_fut);
            let accepted = tokio::select! {
                result = &mut accept_fut => result,
                // lfrg③：close 即时唤醒（同 TCP 分支注释）。
                _ = wait_closed(&mut accept_close) => break,
            };
            let Some((stream, peer)) = accepted else {
                continue;
            };
            let h = handler.clone();
            let tls = tls_cfg.clone();
            let ep = expected_path.clone();
            let mm = multi_mode;
            let tr = trusted_for_task.clone();
            let mut conn_close = close_rx.clone();
            // 单账本（ADR-0004 §2.7）：每连接任务与其流泵同归本 ComponentScope
            // （fx clone 进连接任务，accept_h2 内的流泵 spawn 复用同一账本）。
            let conn_fx = accept_fx.clone();
            tokio::spawn(async move {
                serve_grpc_conn(
                    stream,
                    h,
                    tls,
                    ep,
                    mm,
                    peer,
                    tr,
                    ka_time,
                    ka_timeout,
                    keepalive_enabled,
                    &mut conn_close,
                    &conn_fx,
                )
                .await;
            });
        }
    }) else {
        return Err(io::Error::other("grpc unix accept loop spawn rejected"));
    };
    if fx.spawn(supervise_accept_loop("grpc", local.to_string(), loop_task.join())).is_err() {
        return Err(io::Error::other("grpc unix supervise spawn rejected"));
    }
    Ok(Box::new(GrpcListener { local, close: close_tx, fx }))
}

#[allow(clippy::too_many_arguments)] // Go 装配 API 参数面直译，打包结构属 API 变更
async fn accept_h2<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    conn: T,
    handler: ConnHandler,
    expected_path: Option<(String, String)>,
    multi_mode: bool,
    peer: SocketAddr,
    trusted: &[String],
    ka_time: u64,
    ka_timeout: u64,
    keepalive_enabled: bool,
    close: &mut tokio::sync::watch::Receiver<bool>,
    fx: &ComponentScope,
) {
    // bd wz2b W3：server::handshake 直调 = 零 Builder 零设置 → 收流窗/连接窗落 RFC
    // 9113 缺省 65535（全仓最狠钉：64KB/RTT@150ms≈0.43MB/s 上行）、每流 send buffer
    // h2 缺省 400KB 钉下行。显式 Builder 16MB 流窗 + 32MB 连接窗 + 16MB send buffer。
    // 内存预算（bd s8eio）见 crate 级「内存预算（h2 流控窗）」：每连接 ≈ 32MiB 收
    //（连接窗封顶）+ 16MiB 发 ≈ 48MiB；每个 accept 的 TCP 连接各算一份。
    let mut builder = server::Builder::new();
    builder
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_send_buffer_size(16 * 1024 * 1024)
        // 票 2xgln：对端并发流上限（见常量注释）。h2 侧据此发 SETTINGS，并对
        // 越限的 HEADERS 回 RST_STREAM(REFUSED_STREAM)。
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    // bd lfeu：handshake 对发完 preface 即静默/hard-close 的对端无限等待
    // （N-1 fd 泄漏族，同 724cc20 ws serve_h2_reject 30s 兜底形态）。
    // 合法握手毫秒级完成，30s 仅覆盖慢链路重传窗。
    let mut h2_srv = tokio::select! {
        r = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            builder.handshake::<_, Bytes>(h2::batch_io::BatchIo::server(conn)),
        ) => match r {
            Ok(Ok(s)) => s,
            _ => return,
        },
        // bd #506：握手期 listener close → 即时放弃本连接，不等 30s 兜底窗。
        _ = wait_closed(close) => return,
    };
    // 本连接的任务组（keepalive pinger + RPC 流泵），bd #506：连接结束时由宿主
    // 显式中止 + 等净，见 accept 循环之后。单账本（ADR-0004 §2.7）：任务归
    // listener 的 ComponentScope，本 Vec 只做句柄簿记（Spawned drop 不 abort——
    // udf 语义 ⇒ 连接结束的显式 abort 面不可省）。
    let mut streams: Vec<Spawned<()>> = Vec::new();
    // H13：server keepalive ping（Go hub.go:86-93 ServerParameters → grpc-go
    // http2_server 每 Time 无活动发 ping、Timeout 内无 pong 断连）。
    if keepalive_enabled {
        if let Some(mut pinger) = h2_srv.ping_pong() {
            // scope 关闭（listener 停机竞态）= 拒发即放弃 pinger（连接随 close 终结）。
            if let Ok(handle) = fx.spawn(async move {
                let mut tick =
                    tokio::time::interval(std::time::Duration::from_secs(ka_time.max(1)));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await; // 首跳立即返回
                loop {
                    tick.tick().await;
                    let pong_timeout = std::time::Duration::from_secs(ka_timeout.max(1));
                    if tokio::time::timeout(pong_timeout, pinger.ping(h2::Ping::opaque()))
                        .await
                        .is_err()
                    {
                        // bd x0v47：断链留痕（此前静默 break，线上零痕迹）。
                        crate::LOG.warn(format!(
                            "grpc keepalive PONG 超时（{pong_timeout:?}），关闭连接"
                        ));
                        break; // PONG 超时 → task 退出（PingPong drop，连接由 accept 循环终结）
                    }
                }
            }) {
                streams.push(handle);
            }
        }
    }
    // a9p7 短期治本：h2 server::Connection 有 poll_closed API，但当前
    // `h2_srv.accept()` 循环在 peer GOAWAY 后 accept() 返回 None 隐式退出 = 已具备
    // GOAWAY 监听能力。match 显式 trace 让 GOAWAY 触发在日志可见。
    loop {
        // bd #506：listener close 广播 → 停止收新流；在途任务由循环之后的显式
        // shutdown 中止（否则流泵任务只随对端句柄停，listener close 后仍会滞留）。
        let r = tokio::select! {
            r = h2_srv.accept() => r,
            _ = wait_closed(close) => break,
        };
        // 回收已结束的任务，防任务表随连接寿命无界增长。
        streams.retain(|h| !h.is_finished());
        let (req, mut respond) = match r {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                crate::LOG.debug(format!("grpc h2 server accept error (peer GOAWAY?): {e}"));
                continue;
            },
            // 对端 GOAWAY / EOF：accept() 返回 None。
            None => break,
        };
        if req.method() != "POST" {
            let r = http::Response::builder().status(404).body(()).expect("fixed 404 response");
            let _ = respond.send_response(r, true);
            continue;
        }
        // lv34：gRPC 客户端必须发 application/grpc（gRPC wire spec §Content-Type），
        // 否则 Go hub.go:104 直接 415 Unimplemented。
        // 缺此校验=任意 content-type 一律 200，主动探测面与 Go 可区分。
        let req_ct = req.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
        if !req_ct.starts_with("application/grpc") {
            let r = http::Response::builder().status(415).body(()).expect("fixed 415 response");
            let _ = respond.send_response(r, true);
            continue;
        }
        // H13：源地址信任门控（Go encoding/remoteaddr.go:13-40
        // remoteAddrFromContext：XFF 存在且名单 header 命中才采纳首段 IP）。
        let remote_addr = extract_trusted_remote(req.headers(), peer, trusted);
        // Go 同时注册 Tun + TunMulti 两条 stream（bd dlzd5）：命中哪条 path 决定帧格式，
        // 与自身 multiMode 配置无关。自定义名无 `|` 时两条 path 同名（Go 同样歧义），
        // 由自身 multiMode 兜底。
        let multi_mode = match &expected_path {
            Some((single, multi)) if single == multi => multi_mode,
            Some((_, multi)) if req.uri().path() == multi => true,
            Some((single, _)) if req.uri().path() == single => false,
            Some(_) => {
                // H13：未知路径回 gRPC Trailers-Only 响应（:status 200 +
                // grpc-status 12 Unimplemented），对齐 grpc-go WriteStatus
                // 语义——此前裸 404 与合法 gRPC 探测可区分。
                let r = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12")
                    .header("grpc-message", "unknown service")
                    .body(())
                    .expect("fixed trailers-only response");
                let _ = respond.send_response(r, true);
                continue;
            },
            None => multi_mode,
        };
        let recv_body = req.into_body();
        let send_resp = match respond.send_response(
            http::Response::builder()
                .status(200)
                // Go grpc-go 校验响应 content-type（缺失报 "malformed header: missing HTTP
                // content-type"）
                .header("content-type", "application/grpc")
                .body(())
                .expect("fixed response"),
            false,
        ) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let h2 = handler.clone();
        // finalmask 已在 accept 层（TLS/h2 之前）套上——此处只交付 hunk 管道
        // （bd dppv）。bd 1ymls：无 duplex 无流泵任务——[`GunConnServer`] 直驱
        // h2 SendStream/RecvStream（Go hub.go gun server 形态），终态 trailers
        // （0/13）由 poll_shutdown/Drop/错误路径驱动，语义逐条对齐原泵（见 impl）。
        h2(Box::new(GunConnServer {
            shared: Arc::new(GunConnServerShared {
                send: Mutex::new(GunConnServerSend { stream: send_resp, trailers_done: false }),
                read: Mutex::new(GunConnServerRead {
                    recv: recv_body,
                    decoder: HunkDecoder::new(multi_mode),
                    rx_done: false,
                }),
                err: Arc::new(Mutex::new(None)),
                remote: remote_addr,
                multi_mode,
            }),
        }));
    }
    // bd #506：连接结束（对端关闭/GOAWAY 或 listener close）时由宿主显式中止并等净
    // 本连接全部任务（Go `grpc.Server.Stop()` 语义）——在途终止来自这次显式
    // abort（Spawned drop 不 abort，udf 语义），不以 Drop 为手段。
    for handle in &streams {
        handle.abort();
    }
    for handle in streams.drain(..) {
        let _ = handle.join().await;
    }
}

/// H13：按信任门控从 `X-Forwarded-For` 提取源地址。对应 Go
/// `encoding/remoteaddr.go:13-40`：XFF 存在非空且名单中任一 header 在请求中
/// 出现时，采纳首段 IP（端口 0 对齐 Go `TCPAddr{IP, 0}`）；否则保持真实
/// peer 地址。默认（名单空）永不采纳。
fn extract_trusted_remote(
    headers: &http::HeaderMap,
    peer: SocketAddr,
    trusted: &[String],
) -> SocketAddr {
    let Some(val) =
        headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty())
    else {
        return peer;
    };
    if trusted.iter().any(|t| headers.contains_key(t.as_str())) {
        if let Some(first) = val.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<std::net::IpAddr>() {
                return SocketAddr::new(ip, 0);
            }
        }
        return peer;
    }
    crate::LOG.warn(format!("xff={val} ignored potentially forged \"X-Forwarded-For\""));
    peer
}

fn parse_config(s: &StreamSettings) -> io::Result<Config> {
    crate::config::parse_grpc_config(s.transport_json.as_ref())
}
fn io_err<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

/// `grpc-message` 头值只接受可见 ASCII（gRPC 规范要求 percent-encode；详细
/// 错误文本的载体是服务端日志，这里只做最小替换避免非法 header 值）。
fn grpc_message_header(e: &io::Error) -> String {
    e.to_string().chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

/// gRPC hunk 字节流的增量解帧器（GunConn 直驱与零拷贝读腿共用）。
///
/// - 完整落在同一 h2 DATA chunk 内的帧：借用 `decode_*_hunk_frame_ref` 解出 payload，未压缩帧直接
///   `Bytes::slice_ref` 零拷贝切出；
/// - 跨 chunk 边界的帧：只把缺失的残余字节拷进 `acc`（必要拷贝），帧齐后 `freeze` 仍零拷贝切出
///   payload；
/// - 解出的 payload 块进 `pending`，AsyncRead 拷贝视图与 frozen 零拷贝视图共享。
///
/// 未压缩帧零拷贝；gzip 帧解压产物 `Bytes::from(Vec)`（必要拷贝，零再拷贝）。
struct HunkDecoder {
    multi_mode: bool,
    /// 对端压缩算法（当前传输层不协商 `grpc-encoding`，恒 None；解码器保留
    /// 同一路径以对齐 `decode_*_frame_ref` 的压缩语义）。
    encoding: Option<crate::CompressionEncoding>,
    /// 跨 chunk 残留的未完成帧字节（只收残余；正常单 chunk 帧不经过这里）。
    acc: BytesMut,
    /// 已解出 payload 块，等待两视图消费。
    pending: VecDeque<Bytes>,
}

impl HunkDecoder {
    fn new(multi_mode: bool) -> Self {
        Self { multi_mode, encoding: None, acc: BytesMut::new(), pending: VecDeque::new() }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// 一次性取走全部已解 payload，包成 `Buffer::from_bytes_frozen`（零拷贝）。
    fn drain_pending_buffers(&mut self) -> MultiBuffer {
        let mut buffers = Vec::with_capacity(self.pending.len());
        for data in self.pending.drain(..) {
            buffers.push(Buffer::from_bytes_frozen(data));
        }
        MultiBuffer::from_buffers(buffers)
    }

    /// 喂入一块 h2 DATA 字节流，解出所有完整帧追加入 `pending`；返回是否解出帧。
    fn push_chunk(&mut self, chunk: &Bytes) -> Result<bool, crate::error::GrpcError> {
        let mut produced = false;
        let mut off = 0usize;
        while off < chunk.len() || !self.acc.is_empty() {
            if self.acc.is_empty() {
                let avail = &chunk[off..];
                match crate::encoding::frame_total_len(avail)? {
                    None => {
                        // <5B 帧头：残余拷进 acc，等下一 chunk。
                        self.acc.extend_from_slice(avail);
                        off = chunk.len();
                    },
                    Some(total) if avail.len() >= total => {
                        // 整帧在当前 chunk 内：零拷贝解出 payload。
                        produced |= self.push_decoded(&avail[..total], chunk)?;
                        off += total;
                    },
                    Some(_) => {
                        // 帧跨 chunk 边界：前缀拷进 acc（必要拷贝）。
                        self.acc.extend_from_slice(avail);
                        off = chunk.len();
                    },
                }
                continue;
            }
            // acc 里有未完成帧：补齐头部（若不足 5B）再补 payload，只拷缺失字节。
            let total = match crate::encoding::frame_total_len(&self.acc)? {
                Some(total) => total,
                None => {
                    let need = crate::encoding::FRAME_HEADER_LEN - self.acc.len();
                    let take = need.min(chunk.len() - off);
                    if take == 0 {
                        break;
                    }
                    self.acc.extend_from_slice(&chunk[off..off + take]);
                    off += take;
                    if self.acc.len() < crate::encoding::FRAME_HEADER_LEN {
                        break;
                    }
                    self.header_total()?
                },
            };
            if self.acc.len() < total {
                let need = total - self.acc.len();
                let take = need.min(chunk.len() - off);
                if take == 0 {
                    break;
                }
                self.acc.extend_from_slice(&chunk[off..off + take]);
                off += take;
                if self.acc.len() < total {
                    break;
                }
            }
            debug_assert_eq!(self.acc.len(), total);
            // 帧已齐：freeze 转移整帧所有权（零拷贝），再按 slice_ref 切 payload。
            let frame_bytes = std::mem::take(&mut self.acc).freeze();
            produced |= self.push_decoded(&frame_bytes, &frame_bytes)?;
        }
        Ok(produced)
    }

    /// `acc` 头部已满 5 字节时取整帧长度（调用方保证长度 ≥ 5）。
    fn header_total(&self) -> Result<usize, crate::error::GrpcError> {
        debug_assert!(self.acc.len() >= crate::encoding::FRAME_HEADER_LEN);
        crate::encoding::frame_total_len(&self.acc)?.ok_or_else(|| {
            crate::error::GrpcError::ProtocolError("grpc frame: header vanished".into())
        })
    }

    /// 解一帧恰好完整的 frame 字节（不完整返回错误，正常不会发生）。
    fn push_decoded(
        &mut self,
        frame: &[u8],
        source: &Bytes,
    ) -> Result<bool, crate::error::GrpcError> {
        let mut pushed = false;
        if self.multi_mode {
            let (_, datas) = crate::encoding::decode_multi_hunk_frame_ref(frame, self.encoding)?
                .ok_or_else(|| {
                    crate::error::GrpcError::ProtocolError("grpc frame: incomplete frame".into())
                })?;
            for data in datas {
                self.pending.push_back(hunk_data_to_bytes(data, source));
                pushed = true;
            }
        } else {
            let (_, data) = crate::encoding::decode_hunk_frame_ref(frame, self.encoding)?
                .ok_or_else(|| {
                    crate::error::GrpcError::ProtocolError("grpc frame: incomplete frame".into())
                })?;
            self.pending.push_back(hunk_data_to_bytes(data, source));
            pushed = true;
        }
        Ok(pushed)
    }

    /// 干净 END_STREAM 处必须恰好落在帧边界：残留字节 = 半截帧（GH #511）。
    fn ensure_boundary(&self) -> io::Result<()> {
        if self.acc.is_empty() {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("grpc: truncated frame at stream end ({} trailing bytes)", self.acc.len()),
        ))
    }
}

/// 借用帧载荷 → `Bytes`：未压缩帧从源 `Bytes` 零拷贝切片，压缩帧解压产物
/// `Bytes::from(Vec)` 接管分配（无再拷贝）。
fn hunk_data_to_bytes(data: crate::encoding::HunkData<'_>, source: &Bytes) -> Bytes {
    match data {
        crate::encoding::HunkData::Borrowed(slice) => source.slice_ref(slice),
        crate::encoding::HunkData::Owned(data) => Bytes::from(data),
    }
}

/// 从已解 payload 队列向 `ReadBuf` 直写（尾块留队列，`Bytes::slice` 零拷贝）。
fn fill_pending(decoder: &mut HunkDecoder, buf: &mut ReadBuf<'_>) {
    while let Some(front) = decoder.pending.pop_front() {
        if front.is_empty() {
            continue;
        }
        let n = front.len().min(buf.remaining());
        buf.put_slice(&front[..n]);
        if n < front.len() {
            decoder.pending.push_front(front.slice(n..));
            break;
        }
    }
}

/// io::Error 不可 Clone：终态错误复发时按 kind+message 重建。poll 在 Err 后被
/// 再调属防御路径（relayer 契约是见到 Err 即拆连接），重建只为幂等。
fn err_again(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

/// 终态错误槽（读写两腿 + frozen 读腿共享）：首错胜出，后续 poll 复发同错误。
type ErrSlot = Arc<Mutex<Option<io::Error>>>;

/// 读当前终态错误副本（无错误 → None）。
fn check_err(slot: &ErrSlot) -> Option<io::Error> {
    lock_or_recover(slot).as_ref().map(err_again)
}

/// 存终态错误并返回可转发副本；已存在时保留首错（io::Error 不可 Clone）。
fn store_err(slot: &ErrSlot, e: io::Error) -> io::Error {
    let (copy, _) = store_first_err(slot, e);
    copy
}

/// 存终态错误：返回（错误副本, 是否本次首错）。
fn store_first_err(slot: &ErrSlot, e: io::Error) -> (io::Error, bool) {
    let mut guard = lock_or_recover(slot);
    let first = guard.is_none();
    if first {
        *guard = Some(e);
    }
    (err_again(guard.as_ref().expect("err stored one line above")), first)
}

/// client 侧读状态（AsyncRead 拷贝视图与 frozen 零拷贝视图共享）：
/// 响应头状态机 + hunk 解帧器 + 已解 payload 队列。
///
/// 两视图共享同一状态（frozen_reader 文档契约：取走后 AsyncRead 侧仍保有完整
/// 功能）。锁只在本状态上短持，读腿绝不持锁等待 h2 Pending。
struct GunConnClientRead {
    /// 未决响应头；poll 出 head 并校验后填 `recv`。
    resp: Option<client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    /// 响应头校验产物：Trailers-Only（grpc-status 在 HEADERS）。
    trailers_only: bool,
    /// 下行已 EOF（END_STREAM + trailers 校验完），后续 poll 恒 EOF。
    rx_done: bool,
    decoder: HunkDecoder,
}

/// client 侧共享状态：读状态 + 终态错误槽（读写两腿 + frozen 读腿）。
struct GunConnClientShared {
    read: Mutex<GunConnClientRead>,
    /// 终态错误（head 校验失败 / h2 错误 / send 失败）：后续 poll 复发同错误。
    err: ErrSlot,
    /// 请求模式（写编码用，构造后不变）。
    multi_mode: bool,
}

impl GunConnClientRead {
    /// 响应头解析至 `recv` 就绪（原 down 泵 await resp_fut 的 poll 形态）。
    fn ensure_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_some() {
            return Poll::Ready(Ok(()));
        }
        let mut resp_fut = self.resp.take().expect("recv None implies resp Some");
        match Pin::new(&mut resp_fut).poll(cx) {
            Poll::Pending => {
                self.resp = Some(resp_fut);
                Poll::Pending
            },
            // 对端 RST / 连接错误——h2 把 RST 折进 ResponseFuture 错误。
            Poll::Ready(Err(e)) => Poll::Ready(Err(io_err(e))),
            Poll::Ready(Ok(resp)) => match validate_head(&resp) {
                Ok(trailers_only) => {
                    self.trailers_only = trailers_only;
                    self.recv = Some(resp.into_body());
                    Poll::Ready(Ok(()))
                },
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    /// 拉一块 h2 DATA 直到解出帧 / 干净 EOF / Pending。
    /// `Ok(true)` = 有新 payload（或空 hunk 产出标记），`Ok(false)` = 干净 EOF。
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            let poll = { self.recv.as_mut().expect("head ensured").poll_data(cx) };
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    {
                        let recv = self.recv.as_mut().expect("head ensured");
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    let produced = match self.decoder.push_chunk(&chunk) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(io_err(e))),
                    };
                    if produced || self.decoder.has_pending() {
                        return Poll::Ready(Ok(true));
                    }
                    // 半帧：继续等下一 chunk。
                },
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io_err(e))),
                Poll::Ready(None) => {
                    // GH #511：END_STREAM 处残留 = 截断帧 → 传输错误（不是干净半关）。
                    self.decoder.ensure_boundary()?;
                    // bd #505：非 Trailers-Only 必须从 trailing HEADERS 取到合法
                    // grpc-status——服务端失败不能再被当成干净 EOF。
                    if !self.trailers_only {
                        let poll = { self.recv.as_mut().expect("head ensured").poll_trailers(cx) };
                        match poll {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(Some(trailers))) => {
                                validate_grpc_status(&trailers)?;
                            },
                            Poll::Ready(Ok(None)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "grpc: missing grpc-status trailer",
                                )));
                            },
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(io_err(e))),
                        }
                    }
                    self.rx_done = true;
                    return Poll::Ready(Ok(false));
                },
            }
        }
    }

    /// AsyncRead 拷贝视图：优先服务已解 payload，不足再拉 h2 chunk。
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.rx_done {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(self.ensure_head(cx))?;
        if self.decoder.has_pending() {
            fill_pending(&mut self.decoder, buf);
            return Poll::Ready(Ok(()));
        }
        let produced = std::task::ready!(self.poll_chunk(cx))?;
        if produced {
            fill_pending(&mut self.decoder, buf);
        }
        Poll::Ready(Ok(()))
    }

    /// frozen 零拷贝视图：直接交出已解 payload 的 `Bytes` 切片。
    fn poll_multi_buffer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<MultiBuffer>> {
        if self.rx_done {
            return Poll::Ready(Ok(MultiBuffer::new()));
        }
        std::task::ready!(self.ensure_head(cx))?;
        if self.decoder.has_pending() {
            return Poll::Ready(Ok(self.decoder.drain_pending_buffers()));
        }
        let produced = std::task::ready!(self.poll_chunk(cx))?;
        if produced {
            Poll::Ready(Ok(self.decoder.drain_pending_buffers()))
        } else {
            Poll::Ready(Ok(MultiBuffer::new()))
        }
    }
}

/// 9d7a：响应头校验（原 down 泵逻辑逐字保留）。Go grpc-go client 行为：
/// 非 200 → errMalformedHeader；缺 content-type → "malformed header: missing
/// HTTP content-type"。缺此校验 = CF challenge/404 HTML 被当帧头静默截断
/// （B 类节点排障黑洞）。返回 trailers_only（bd #505：grpc-status 在 HEADERS）。
fn validate_head(resp: &http::Response<h2::RecvStream>) -> io::Result<bool> {
    if resp.status() != http::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("grpc: server returned non-200 status: {}", resp.status()),
        ));
    }
    let resp_ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !resp_ct.starts_with("application/grpc") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("grpc: malformed response: missing or wrong content-type (got {resp_ct:?})"),
        ));
    }
    let trailers_only = resp.headers().contains_key("grpc-status");
    if trailers_only {
        validate_grpc_status(resp.headers())?;
    }
    Ok(trailers_only)
}

/// client 侧 GunConn 直驱适配器（bd 1ymls）：AsyncRead+AsyncWrite 直接挂在 h2
/// SendStream/RecvStream 上，业务任务单任务驱动，无 duplex 无泵任务。
///
/// 语义对照原 duplex+双泵形态（红线逐条）：
/// - 上行：poll_write = encode 一帧 + send_data；poll_shutdown/Drop = 空 DATA + END_STREAM（原 up
///   泵读到 EOF 分支）。drop 不 shutdown 同为干净上行半关 （原 duplex 写端 drop → 泵 EOF），不
///   RST。
/// - 下行：首读 poll 先校验响应头（原 down 泵 await resp_fut；9d7a：校验失败 立即 Err
///   到读端），随后 poll_data + 解帧；GH #511 END_STREAM 截断校验、 bd #505 trailers grpc-status
///   校验逐字保留。
/// - 错误：终态错误存入 `err` 从 poll 路径直达 relayer——原 cancel_rx「读优先 返错不降级 EOF」语义由
///   err 检查承担（bd 29mq2 同族）；写路径失败同样入 err（原 up 泵 Err 经 try_join 连带杀掉 down
///   半边）。
/// - 零拷贝读腿：`frozen_reader()` 与 AsyncRead 共享读状态，payload 直接是 h2 `Bytes` 切片（省去
///   chunk→acc 与 acc→ReadBuf 两次拷贝）。
/// - 池化（GH #479）：`_shared` 锚定共享连接生命周期，drop 本 stream 只结束 自己的流。
struct GunConnClient {
    send: h2::SendStream<Bytes>,
    /// 上行 END_STREAM 已发（shutdown/Drop 一次性）。
    up_done: bool,
    shared: Arc<GunConnClientShared>,
    /// 池化路径持有共享 h2 连接的生命周期锚：drop 本 stream 不会关闭连接；
    /// 最后一个持有者 drop 时 `SharedH2` 才 abort 驱动、释放 TCP fd。
    _shared: Option<Arc<SharedH2>>,
}

impl AsyncRead for GunConnClient {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // 终态错误优先于一切（原 cancel_rx：读优先返错，不降级 EOF）。
        if let Some(e) = check_err(&this.shared.err) {
            return Poll::Ready(Err(e));
        }
        let res = lock_or_recover(&this.shared.read).poll_read(cx, buf);
        match res {
            Poll::Ready(Err(e)) => Poll::Ready(Err(store_err(&this.shared.err, e))),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for GunConnClient {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(e) = check_err(&this.shared.err) {
            return Poll::Ready(Err(e));
        }
        // 每次写 = 一个完整 gun 帧 + 一个 DATA 帧（原 duplex 形态被 64KB 内部
        // 缓冲拆段，每方向翻倍——bd 1ymls 主修项）。send_data 进 h2 发送缓冲
        // 即返回（原泵同模式），conn driver 按窗推送。
        let frame = if this.shared.multi_mode {
            crate::encoding::encode_multi_hunk_frame(&[buf])
        } else {
            crate::encoding::encode_hunk_frame(buf)
        };
        match this.send.send_data(Bytes::from(frame), false) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            // 流已 RST/连接挂 = 终态：err 缓存同样从读路径可见（原 up 泵
            // Err 经 try_join 连带终止 down）。
            Err(e) => Poll::Ready(Err(store_err(&this.shared.err, io_err(e)))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // 上行半关 = 空 DATA + END_STREAM（原 up 泵读到 EOF 分支）。发送失败
        // 忽略：连接已挂，失败从读路径（resp/recv 错误）必现；poll_shutdown
        // 保持原 duplex 恒 Ok 形态。
        if !this.up_done {
            this.up_done = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for GunConnClient {
    fn drop(&mut self) {
        // 原形态 drop（未 shutdown）→ duplex 写端 drop → up 泵读 EOF →
        // send_data(end=true)：drop 也是干净上行半关，不 RST。
        if !self.up_done {
            self.up_done = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
    }
}

impl Connection for GunConnClient {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn frozen_reader(&mut self) -> Option<Box<dyn xray_buf::io::Reader>> {
        Some(Box::new(GunConnClientReader { shared: Arc::clone(&self.shared) }))
    }
}

/// client 侧 frozen 零拷贝读腿：payload 直接是 h2 DATA 块的 `Bytes` 切片
/// （`Buffer::from_bytes_frozen`），与 [`GunConnClient`] 共享响应头/trailers/
/// 截断状态机；AsyncRead 侧仍可继续使用同一底层流。
struct GunConnClientReader {
    shared: Arc<GunConnClientShared>,
}

impl xray_buf::io::Reader for GunConnClientReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        Box::pin(std::future::poll_fn(|cx| self.poll_read_multi_buffer(cx)))
    }

    fn poll_read_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<xray_buf::io::Result<MultiBuffer>> {
        if let Some(e) = check_err(&self.shared.err) {
            return Poll::Ready(Err(xray_buf::io::classify_io_error(e, true)));
        }
        let res = lock_or_recover(&self.shared.read).poll_multi_buffer(cx);
        match res {
            Poll::Ready(Err(e)) => Poll::Ready(Err(xray_buf::io::classify_io_error(
                store_err(&self.shared.err, e),
                true,
            ))),
            Poll::Ready(Ok(mb)) => Poll::Ready(Ok(mb)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// server 侧读状态（AsyncRead 拷贝视图与 frozen 零拷贝视图共享）。
struct GunConnServerRead {
    recv: h2::RecvStream,
    decoder: HunkDecoder,
    rx_done: bool,
}

/// server 侧写状态：SendStream + 终态 trailers 记账（正常收尾/失败/错误路径共用）。
struct GunConnServerSend {
    stream: h2::SendStream<Bytes>,
    /// 终态 trailers 已处理（0 或 13，无论发送成败）——Drop 兜底只走一次。
    trailers_done: bool,
}

/// server 侧共享状态：读/写各自独立锁（读热路径不占写锁），终态错误槽首错
/// 胜出；`remote`/`multi_mode` 构造后不变。
struct GunConnServerShared {
    send: Mutex<GunConnServerSend>,
    read: Mutex<GunConnServerRead>,
    err: ErrSlot,
    /// H13：trust-gated 源地址（XFF 采纳或真实 peer；warn 日志用）。
    remote: SocketAddr,
    multi_mode: bool,
}

impl GunConnServerShared {
    /// 终态失败：尽力回 grpc-status 13 + warn 留痕（bd 29mq2）+ 缓存错误。
    /// 首错胜出（并发双绑只触发一次）；返回错误副本。
    fn fail(&self, e: io::Error) -> io::Error {
        let (err, first) = store_first_err(&self.err, e);
        if !first {
            return err;
        }
        let mut send = lock_or_recover(&self.send);
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("13"));
        let message = grpc_message_header(&err);
        if let Ok(msg) = http::HeaderValue::from_str(&message) {
            trailers.insert("grpc-message", msg);
        }
        let warn_text = err.to_string();
        let sent = send.stream.send_trailers(trailers);
        let status = match sent {
            Ok(()) => "sent".to_string(),
            Err(te) => format!("not sent ({te})"),
        };
        crate::LOG.warn(format!(
            "grpc server stream pump failed (peer={} multi={}): {warn_text} — grpc-status 13 {status}",
            self.remote, self.multi_mode
        ));
        send.trailers_done = true;
        err
    }

    /// 正常终止：trailers grpc-status 0（bd #505）。失败态/已处理则不动。
    fn finish_ok(&self) {
        let err = lock_or_recover(&self.err);
        if err.is_some() {
            return;
        }
        let mut send = lock_or_recover(&self.send);
        if !send.trailers_done {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send.stream.send_trailers(trailers);
            send.trailers_done = true;
        }
    }

    /// 写一个完整 gun 帧（encode + send_data；send 锁只护 h2 帧入队）。
    fn write_frame(&self, buf: &[u8]) -> io::Result<usize> {
        let frame = if self.multi_mode {
            crate::encoding::encode_multi_hunk_frame(&[buf])
        } else {
            crate::encoding::encode_hunk_frame(buf)
        };
        let sent = {
            let mut send = lock_or_recover(&self.send);
            send.stream.send_data(Bytes::from(frame), false)
        };
        match sent {
            Ok(()) => Ok(buf.len()),
            // client 已 RST/连接挂 = 终态失败面（bd 29mq2）。
            Err(e) => Err(self.fail(io_err(e))),
        }
    }
}

impl GunConnServerRead {
    /// 拉一块 h2 DATA 直到解出帧 / 干净 EOF / Pending。
    /// `Ok(true)` = 有新 payload（或空 hunk 产出标记），`Ok(false)` = 干净 EOF。
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    let produced = match self.decoder.push_chunk(&chunk) {
                        Ok(p) => p,
                        Err(e) => return Poll::Ready(Err(io_err(e))),
                    };
                    if produced || self.decoder.has_pending() {
                        return Poll::Ready(Ok(true));
                    }
                    // 半帧：继续等下一 chunk。
                },
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io_err(e))),
                Poll::Ready(None) => {
                    // GH #511：END_STREAM 处残留 = 截断帧 → 传输错误（不是干净半关）。
                    self.decoder.ensure_boundary()?;
                    self.rx_done = true;
                    return Poll::Ready(Ok(false));
                },
            }
        }
    }

    /// AsyncRead 拷贝视图：优先服务已解 payload，不足再拉 h2 chunk。
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.rx_done {
            return Poll::Ready(Ok(()));
        }
        if self.decoder.has_pending() {
            fill_pending(&mut self.decoder, buf);
            return Poll::Ready(Ok(()));
        }
        let produced = std::task::ready!(self.poll_chunk(cx))?;
        if produced {
            fill_pending(&mut self.decoder, buf);
        }
        Poll::Ready(Ok(()))
    }

    /// frozen 零拷贝视图：直接交出已解 payload 的 `Bytes` 切片。
    fn poll_multi_buffer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<MultiBuffer>> {
        if self.rx_done {
            return Poll::Ready(Ok(MultiBuffer::new()));
        }
        if self.decoder.has_pending() {
            return Poll::Ready(Ok(self.decoder.drain_pending_buffers()));
        }
        let produced = std::task::ready!(self.poll_chunk(cx))?;
        if produced {
            Poll::Ready(Ok(self.decoder.drain_pending_buffers()))
        } else {
            Poll::Ready(Ok(MultiBuffer::new()))
        }
    }
}

/// server 侧 GunConn 直驱适配器（bd 1ymls）：无 duplex 无流泵任务（Go hub.go
/// gun server 形态），终态 trailers 由 poll_shutdown/Drop/错误路径驱动。
///
/// 语义对照原 duplex+泵形态（红线逐条）：
/// - 上行（h2 → handler）：poll_read = poll_data + 解帧直写（原 r 泵）。 END_STREAM → GH #511
///   截断校验 → 给读端 EOF（原 wr.shutdown 同语义）； 下行继续，终止状态仍由 trailers 0 定（bd
///   #505）。
/// - 下行（handler → h2）：poll_write = encode 一帧 + send_data（原 s 泵）。
/// - 正常终止（bd #505：Go hub.go `Tun`——HunkConn.Close() → RPC 返回 nil = status OK）：handler
///   下行半关（poll_shutdown）→ trailers grpc-status 0； drop 兜底同语义（原 s 泵读 EOF → outcome
///   Ok → trailers 0）。
/// - 失败（bd 29mq2：不再吞成干净 EOF）：解帧失败/h2 错误/send 失败 → warn 留痕（error 本体 +
///   peer/mode）+ 尽力回 gRPC status 13（流已关则同一行 说明）+ 错误从 poll 路径直达 relayer（原
///   cancel_rx「读优先返错」同语义）。 原 r 泵 BrokenPipe 容忍分支随 duplex
///   消失（无中间写层：handler 不 poll 即无写，无失败面）。
/// - 零拷贝读腿：`frozen_reader()` 与 AsyncRead 共享状态，payload 直接是 h2 `Bytes`
///   切片（省去两次拷贝）。
struct GunConnServer {
    shared: Arc<GunConnServerShared>,
}

impl AsyncRead for GunConnServer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // 终态错误优先于一切（bd 29mq2：读优先返错，不降级 EOF）。
        if let Some(e) = check_err(&this.shared.err) {
            return Poll::Ready(Err(e));
        }
        let res = lock_or_recover(&this.shared.read).poll_read(cx, buf);
        match res {
            Poll::Ready(Err(e)) => Poll::Ready(Err(this.shared.fail(e))),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for GunConnServer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(e) = check_err(&this.shared.err) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(this.shared.write_frame(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // handler 下行半关 = RPC 正常终止（bd #505：Go Close → status OK）。
        // 发送失败忽略：连接已挂，失败从读路径必现；恒 Ok 对齐原 duplex 形态。
        self.shared.finish_ok();
        Poll::Ready(Ok(()))
    }
}

impl Drop for GunConnServer {
    fn drop(&mut self) {
        // 原形态 drop → duplex 断 → s 泵读 EOF → outcome Ok → trailers 0：
        // handler 半关/整体丢弃都按正常终止收尾（bd #505）。失败态已处理过
        // 13 则不重发。
        self.shared.finish_ok();
    }
}

impl Connection for GunConnServer {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some(self.shared.remote))
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn frozen_reader(&mut self) -> Option<Box<dyn xray_buf::io::Reader>> {
        Some(Box::new(GunConnServerReader { shared: Arc::clone(&self.shared) }))
    }
}

/// server 侧 frozen 零拷贝读腿：payload 直接是 h2 DATA 块的 `Bytes` 切片
/// （`Buffer::from_bytes_frozen`），与 [`GunConnServer`] 共享截断/错误/trailers
/// 状态机；AsyncRead 侧仍可继续使用同一底层流。
struct GunConnServerReader {
    shared: Arc<GunConnServerShared>,
}

impl xray_buf::io::Reader for GunConnServerReader {
    fn read_multi_buffer(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<MultiBuffer>> + Send + '_>> {
        Box::pin(std::future::poll_fn(|cx| self.poll_read_multi_buffer(cx)))
    }

    fn poll_read_multi_buffer(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<xray_buf::io::Result<MultiBuffer>> {
        if let Some(e) = check_err(&self.shared.err) {
            return Poll::Ready(Err(xray_buf::io::classify_io_error(e, true)));
        }
        let res = lock_or_recover(&self.shared.read).poll_multi_buffer(cx);
        match res {
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(xray_buf::io::classify_io_error(self.shared.fail(e), true)))
            },
            Poll::Ready(Ok(mb)) => Poll::Ready(Ok(mb)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct GrpcListener {
    local: SocketAddr,
    // bd #506：单一 close 广播。`true` → accept 循环退出（端口/socket 释放），
    // 在途连接停止收新流并显式 shutdown 各自的任务组（Go `grpc.Server.Stop()`）。
    close: tokio::sync::watch::Sender<bool>,
    /// GH #700 / 坑约束 5：accept 循环 + 意外退出监控的唯一托管口。协作停机走
    /// `close` watch；句柄 drop 时 scope 的 JoinSet 兜底语义（abort）收口。生产侧只持不读
    /// （存活锚），`in_flight` 读回面仅回归测试使用。
    #[cfg_attr(not(test), allow(dead_code))]
    fx: ComponentScope,
}

impl xray_transport::listener_registry::TransportListener for GrpcListener {
    fn close(&self) -> io::Result<()> {
        // 幂等：watch 值已是 true 时重复 send 无副作用；无 receiver 时 send
        // 返回 Err（连接与 accept 循环都已结束），同样无需处理。
        let _ = self.close.send(true);
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

impl Drop for GrpcListener {
    fn drop(&mut self) {
        // v7nqa：停机只 drop 监听句柄 → 不通知则 accept 循环继续持有 socket
        // （Go worker.close 显式 hub.Close()，worker.go:151-158；grpc 侧
        // hub.go:45-48 `Close()` = `s.Stop()`）。
        let _ = xray_transport::listener_registry::TransportListener::close(self);
    }
}

/// gRPC 路径规整：`/{service}/{stream}`（Go `TunCustomName` 等价）。
pub(crate) fn normalize_grpc_path(cfg: &Config) -> String {
    let (raw_service, raw_stream) = if cfg.multi_mode {
        (cfg.service_name(), cfg.tun_multi_stream_name())
    } else {
        (cfg.service_name(), cfg.tun_stream_name())
    };
    let service = if raw_service.is_empty() {
        "/GunService".to_string()
    } else if raw_service.starts_with('/') {
        raw_service
    } else {
        format!("/{raw_service}")
    };
    let stream = if raw_stream.is_empty() {
        if cfg.multi_mode { "TunMulti".to_string() } else { "Tun".to_string() }
    } else if raw_stream.starts_with('/') {
        raw_stream
    } else {
        format!("/{raw_stream}")
    };
    format!("{service}{stream}")
}

/// 服务端接受的两条 stream path：`(Tun, TunMulti)`。
///
/// Go `RegisterGRPCServiceServerX` 把 **两条** stream handler 同时注册进同一
/// ServiceDesc（`encoding/customSeviceName.go:9-30`：`StreamName: tun` +
/// `StreamName: tunMulti`），帧格式由**命中的 stream** 决定，与自身 `multiMode`
/// 配置无关（`hub.go` 的 `Tun`/`TunMulti` 两个 handler）。Rust 旧实现按自身
/// multiMode 只认一条 ⇒ 客户端 multiMode 与服务端不一致即 Unimplemented（bd dlzd5）。
///
/// 自定义名无 `|` 时 Go 的 `getTunMultiStreamName()` 与 `getTunStreamName()` 返回
/// **同一串**（路径本身歧义）——此时由服务端自身 `multiMode` 兜底决定帧格式。
fn server_stream_paths(cfg: &Config) -> (String, String) {
    let single = normalize_grpc_path(&Config { multi_mode: false, ..cfg.clone() });
    let multi = normalize_grpc_path(&Config { multi_mode: true, ..cfg.clone() });
    (single, multi)
}

/// Go dial.go:190-202 的 userAgent 预设映射。
///
/// H8 对齐（dial.go:182-202 + common/utils/browser.go）：chrome/firefox/edge
/// 走共享动态版本实现（`xray_common::browser::build_user_agent`，Chrome 144
/// 起按日轮换，与 ws/xhttp 同源）；`"golang"` → **发空 UA 头**（Go
/// `setUserAgent("")`；grpc-go http2_client.go:337,584 无条件发 user-agent，
/// 空值也发）——旧实现返回 None 不发头。其他值原样。
fn resolve_user_agent(ua: &str) -> Option<String> {
    match ua {
        "" | "chrome" => Some(xray_common::browser::build_user_agent("chrome")),
        "firefox" => Some(xray_common::browser::build_user_agent("firefox")),
        "edge" => Some(xray_common::browser::build_user_agent("edge")),
        "golang" => Some(String::new()),
        other => Some(other.to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    use xray_buf::io::Reader as _;

    use super::*;

    /// 池化测试串行锁（PR #1094 打回修复）。
    ///
    /// `H2_CLIENTS` 是进程级 static：每个池化 dial 测试把 `SharedH2`（driver
    /// spawn 在该测试自己的 runtime）放进同一张池；任何测试收尾的
    /// `close_shared_clients()` 会 drain 全池并 abort **所有** driver——并行
    /// 时误杀他测在用连接（write=inactive stream / read=broken pipe）。
    /// 实证：WSL 20 核全量循环 19/20 挂（register.rs:514 broken pipe），
    /// 基线 1e9373ab 同挂 = 既有债，本 PR 新增池化测试后 CI 上成为新受害者。
    /// 池化/清池测试统一先取此锁再 dial/清池（串行 + 开头清死池项）；
    /// 非池化测试不受影响照常并行。
    pub(crate) static POOL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // ===== bd 1ymls 续：零拷贝读腿（HunkDecoder + frozen_reader）=====

    /// 单 chunk 整帧：payload 直接是 h2 chunk 的 Bytes 切片（零拷贝），经
    /// `Buffer::from_bytes_frozen` 后指针仍落在源 chunk 内。
    #[test]
    fn hunk_decoder_single_frame_is_zero_copy() {
        let chunk = Bytes::from(crate::encoding::encode_hunk_frame(b"hello-zero-copy"));
        let base = chunk.as_ptr() as usize;
        let mut decoder = HunkDecoder::new(false);
        assert!(decoder.push_chunk(&chunk).unwrap());
        assert_eq!(decoder.pending.len(), 1);
        let mb = decoder.drain_pending_buffers();
        let buf = mb.iter().next().expect("one payload buffer");
        assert_eq!(buf.bytes(), b"hello-zero-copy");
        let p = buf.bytes().as_ptr() as usize;
        assert!(
            p >= base && p + buf.len() <= base + chunk.len(),
            "payload must be a zero-copy slice of the h2 chunk"
        );
    }

    /// 跨 chunk 帧：任意切分点（帧头内/载荷内/两帧之间）都被重建且帧序不变。
    #[test]
    fn hunk_decoder_cross_chunk_any_split_point() {
        let mut wire = crate::encoding::encode_hunk_frame(b"alpha");
        wire.extend_from_slice(&crate::encoding::encode_hunk_frame(b"beta-cross"));
        for cut in 0..=wire.len() {
            let mut decoder = HunkDecoder::new(false);
            let mut out = Vec::new();
            for part in [&wire[..cut], &wire[cut..]] {
                let chunk = Bytes::copy_from_slice(part);
                decoder.push_chunk(&chunk).unwrap();
                let mb = decoder.drain_pending_buffers();
                for buf in mb.iter() {
                    out.push(buf.bytes().to_vec());
                }
            }
            assert_eq!(out, vec![b"alpha".to_vec(), b"beta-cross".to_vec()], "cut={cut}");
            assert!(decoder.ensure_boundary().is_ok(), "cut={cut} residual");
        }
    }

    /// multiMode：一帧多元素按序进入 pending，每元素都是源 chunk 的零拷贝切片；
    /// 跨 chunk 切分同样重建。
    #[test]
    fn hunk_decoder_multi_mode_zero_copy_and_cross_chunk() {
        let frame = crate::encoding::encode_multi_hunk_frame(&[b"one", b"two", b"three"]);
        let chunk = Bytes::from(frame.clone());
        let base = chunk.as_ptr() as usize;
        let mut decoder = HunkDecoder::new(true);
        assert!(decoder.push_chunk(&chunk).unwrap());
        let mb = decoder.drain_pending_buffers();
        let got: Vec<&Buffer> = mb.iter().collect();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].bytes(), b"one");
        assert_eq!(got[1].bytes(), b"two");
        assert_eq!(got[2].bytes(), b"three");
        for buf in &got {
            let p = buf.bytes().as_ptr() as usize;
            assert!(p >= base && p + buf.len() <= base + chunk.len());
        }

        // 在载荷中段切两半：acc 拼帧后 freeze，payload 仍是零拷贝切片。
        let cut = 5 + 4;
        let c1 = Bytes::copy_from_slice(&frame[..cut]);
        let c2 = Bytes::copy_from_slice(&frame[cut..]);
        let mut decoder = HunkDecoder::new(true);
        assert!(!decoder.push_chunk(&c1).unwrap());
        assert!(decoder.push_chunk(&c2).unwrap());
        let mb = decoder.drain_pending_buffers();
        let got: Vec<Vec<u8>> = mb.iter().map(|b| b.bytes().to_vec()).collect();
        assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
    }

    /// gzip 帧：解压产物是 Owned（必要拷贝）→ `Bytes::from(Vec)` 无再拷贝；
    /// 跨 chunk 拼接在解压前完成。
    #[test]
    fn hunk_decoder_gzip_owned_payload() {
        use std::io::Write as _;

        use flate2::write::GzEncoder;

        let original = b"gzip-decompressed-payload";
        let payload = crate::encoding::Hunk::new(original.to_vec()).encode_to_vec();
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();
        let mut frame = vec![0x01u8];
        frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        frame.extend_from_slice(&compressed);

        let c1 = Bytes::copy_from_slice(&frame[..7]);
        let c2 = Bytes::copy_from_slice(&frame[7..]);
        let mut decoder = HunkDecoder::new(false);
        decoder.encoding = Some(crate::CompressionEncoding::Gzip);
        let p1 = decoder.push_chunk(&c1).unwrap();
        let p2 = decoder.push_chunk(&c2).unwrap();
        assert!(!p1 && p2);
        let mb = decoder.drain_pending_buffers();
        let buf = mb.iter().next().expect("one payload buffer");
        assert_eq!(buf.bytes(), original);
        // 解压产物不是源 chunk 的切片（新分配所有权）。
        let base = c1.as_ptr() as usize;
        let p = buf.bytes().as_ptr() as usize;
        assert!(p < base || p >= base + c1.len());
    }

    /// 非法 compressed flag 在帧头到齐、payload 尚未到时就拒（语义同
    /// `frame_decode_rejects_illegal_flag_before_payload_arrives`）；
    /// compressed=1 未协商编码同 `decode_hunk_frame_ref` 文案。
    #[test]
    fn hunk_decoder_flag_errors_before_payload() {
        let mut decoder = HunkDecoder::new(false);
        let err =
            decoder.push_chunk(&Bytes::from_static(&[0x02, 0x00, 0x00, 0x00, 0x04])).unwrap_err();
        assert!(format!("{err}").contains("unexpected compressed flag 2"), "{err}");

        let mut decoder = HunkDecoder::new(false);
        let err =
            decoder.push_chunk(&Bytes::from_static(&[0x01, 0x00, 0x00, 0x00, 0x00])).unwrap_err();
        assert!(format!("{err}").contains("compressed flag set with identity"), "{err}");

        // 截断帧：END_STREAM 前残留字节 → GH #511 错误。
        let mut decoder = HunkDecoder::new(false);
        decoder.push_chunk(&Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x0a])).unwrap();
        let err = decoder.ensure_boundary().unwrap_err();
        assert!(err.to_string().contains("truncated frame"), "{err}");
    }

    /// frozen 测试脚手架：建一条 `dial_h2` 连接，服务端响应由 `serve` 驱动。
    async fn dial_h2_with_server<F>(cfg: Config, serve: F) -> Box<dyn Connection>
    where
        F: FnOnce(server::SendResponse<Bytes>) + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, respond) = h2s.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            serve(respond);
            while let Some(Ok(_)) = h2s.accept().await {}
        });
        dialer.await.unwrap().expect("dial returns conn")
    }

    /// 客户端一个 DATA chunk 读完整帧 + 跨 chunk 拆帧（帧头拆在 3B/2B）：
    /// frozen 读腿按序还原 payload，并在 trailers 0 后 EOF。
    #[tokio::test]
    async fn frozen_reader_client_single_and_cross_chunk_payloads() {
        let f1 = crate::encoding::encode_hunk_frame(b"onepiece");
        let f2 = crate::encoding::encode_hunk_frame(b"cross-boundary");
        let mut chunk1 = f1;
        chunk1.extend_from_slice(&f2[..3]);
        let chunk2 = f2[3..].to_vec();
        let mut conn = dial_h2_with_server(Config::default(), move |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(Bytes::from(chunk1), false).ok();
            sr.send_data(Bytes::from(chunk2), false).ok();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            sr.send_trailers(trailers).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("grpc client frozen_reader");
        let mut got = Vec::new();
        loop {
            let mb = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
                .await
                .expect("frozen read must not hang")
                .expect("frozen read ok");
            if mb.is_empty() {
                break;
            }
            for buf in mb.iter() {
                got.extend_from_slice(buf.bytes());
            }
        }
        assert_eq!(got, b"onepiececross-boundary");
    }

    /// multiMode：frozen 读腿按元素边界交 Buffer（每元素一个 Buffer）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn frozen_reader_client_multi_mode_elements() {
        let mut cfg = Config::default();
        cfg.multi_mode = true;
        let frame = crate::encoding::encode_multi_hunk_frame(&[b"one", b"two"]);
        let chunk1 = Bytes::copy_from_slice(&frame[..6]);
        let chunk2 = Bytes::copy_from_slice(&frame[6..]);
        let mut conn = dial_h2_with_server(cfg, move |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(chunk1, false).ok();
            sr.send_data(chunk2, false).ok();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            sr.send_trailers(trailers).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("grpc client frozen_reader");
        let mut elements = Vec::new();
        loop {
            let mb = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
                .await
                .expect("frozen read must not hang")
                .expect("frozen read ok");
            if mb.is_empty() {
                break;
            }
            for buf in mb.iter() {
                if !buf.is_empty() {
                    elements.push(buf.bytes().to_vec());
                }
            }
        }
        assert_eq!(elements, vec![b"one".to_vec(), b"two".to_vec()]);
    }

    /// 两视图共享底层流：AsyncRead 先读前缀，frozen 读剩余与 EOF（frozen_reader
    /// 文档契约）。
    #[tokio::test]
    async fn frozen_reader_shares_state_with_async_read() {
        let frame = crate::encoding::encode_hunk_frame(b"shared-view");
        let mut conn = dial_h2_with_server(Config::default(), move |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(Bytes::from(frame), false).ok();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            sr.send_trailers(trailers).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("grpc client frozen_reader");
        let mut head = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut head))
            .await
            .expect("async read must not hang")
            .expect("async read prefix");
        assert_eq!(&head, b"shared");
        let mb = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("frozen read must not hang")
            .expect("frozen read tail");
        let tail: Vec<u8> = mb.iter().flat_map(|b| b.bytes().to_vec()).collect();
        assert_eq!(tail, b"-view");
        let eof = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("frozen EOF must not hang")
            .expect("frozen EOF ok");
        assert!(eof.is_empty());
        let mut tail = [0u8; 4];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut tail))
            .await
            .expect("async EOF must not hang")
            .expect("async EOF ok");
        assert_eq!(n, 0);
    }

    /// frozen 读腿头/trailers 校验与 AsyncRead 逐条对齐：非 200、Trailers-Only
    /// status 13、trailing status 13 都要浮出 Err（bd #505）。
    #[tokio::test]
    async fn frozen_reader_client_validates_head_and_trailers() {
        // ① 非 200 响应头
        let mut conn = dial_h2_with_server(Config::default(), |mut respond| {
            let resp = http::Response::builder()
                .status(404)
                .header("content-type", "text/html")
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("404 must be Err");
        assert!(err.to_string().contains("non-200"), "unexpected: {err}");
        drop(reader);
        drop(conn);

        // ② Trailers-Only grpc-status 13 → validate_head Err
        let mut conn = dial_h2_with_server(Config::default(), |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .header("grpc-status", "13")
                .header("grpc-message", "boom")
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("status 13 must be Err");
        assert!(err.to_string().contains("status 13"), "unexpected: {err}");
        drop(reader);
        drop(conn);

        // ③ 正常数据 + trailing grpc-status 13 → 数据读完后 EOF 处 Err
        let frame = crate::encoding::encode_hunk_frame(b"x");
        let mut conn = dial_h2_with_server(Config::default(), move |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(Bytes::from(frame), false).ok();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("13"));
            sr.send_trailers(trailers).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let mb = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect("data read ok");
        let data: Vec<u8> = mb.iter().flat_map(|b| b.bytes().to_vec()).collect();
        assert_eq!(data, b"x");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("status 13 trailer must be Err");
        assert!(err.to_string().contains("status 13"), "unexpected: {err}");
    }

    /// frozen 读腿错误面：GH #511 截断帧 / 非法 compressed flag / 压缩未协商。
    #[tokio::test]
    async fn frozen_reader_client_rejects_truncated_and_compressed_frames() {
        // ① END_STREAM 处半截帧
        let mut conn = dial_h2_with_server(Config::default(), |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02]), false)
                .ok();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            sr.send_trailers(trailers).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("truncated frame must be Err");
        assert!(err.to_string().contains("truncated frame"), "unexpected: {err}");
        drop(reader);
        drop(conn);

        // ② compressed flag=2（非法）在帧头到齐时即拒
        let mut conn = dial_h2_with_server(Config::default(), |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(
                Bytes::from_static(&[0x02, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'h', b'i']),
                true,
            )
            .ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("flag 2 must be Err");
        assert!(err.to_string().contains("unexpected compressed flag 2"), "unexpected: {err}");
        drop(reader);
        drop(conn);

        // ③ compressed=1 但传输层未协商 grpc-encoding → Decompression 错误
        let mut conn = dial_h2_with_server(Config::default(), |mut respond| {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sr = respond.send_response(resp, false).unwrap();
            sr.send_data(Bytes::from_static(&[0x01, 0x00, 0x00, 0x00, 0x00]), true).ok();
        })
        .await;
        let mut reader = conn.frozen_reader().expect("frozen");
        let err = tokio::time::timeout(Duration::from_secs(2), reader.read_multi_buffer())
            .await
            .expect("must not hang")
            .expect_err("compressed without encoding must be Err");
        assert!(err.to_string().contains("compressed flag set with identity"), "unexpected: {err}");
    }

    /// server 侧 GunConnServer frozen_reader：handler 经零拷贝读腿收客户端帧。
    #[tokio::test]
    async fn frozen_reader_server_reads_client_frames() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handler: ConnHandler = Arc::new(move |mut conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut reader = conn.frozen_reader().expect("grpc server frozen_reader");
                let mut got = Vec::new();
                loop {
                    let mb = reader.read_multi_buffer().await.expect("frozen read");
                    if mb.is_empty() {
                        break;
                    }
                    for buf in mb.iter() {
                        got.extend_from_slice(buf.bytes());
                    }
                }
                let _ = tx.send(got).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        tokio::spawn(async move {
            let _ = resp_fut.await;
        });
        stream
            .send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"server-frozen")), true)
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("server frozen read must not hang")
            .expect("handler reported");
        assert_eq!(got, b"server-frozen");
        drop(stream);
        listener.close().expect("close");
    }

    /// bd 1ymls：GunConn 直驱两端数据面（真实 listen + dial 装配，dial 走池化
    /// 路径），echo handler 下 16KB ping-pong。listen 系列单测的客户端与 dial
    /// 系列的服务端都是裸 h2 直构——产品适配器的双向数据面此前零覆盖（e2e
    /// 才暴露），本测试补位。
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "刻意跨 await 持锁：池串行化正要求独占到测试结束（防并行 close_shared_clients 误杀本测 driver）"
    )]
    async fn dial_listen_pingpong_16k_roundtrip() {
        let _pool = POOL_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // 清掉并行前任留下的死池项（其 runtime 已结束，driver 已死）。
        close_shared_clients();
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|conn| {
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = conn.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if conn.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = conn.shutdown().await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();
        let dest = Destination::tcp(
            xray_common::net::address::Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            xray_common::net::port::Port::new(addr.port()),
        );
        let sockopt = xray_transport::sockopt::SocketOptions::default();
        let mut conn = dial(&dest, &sockopt, &settings).await.expect("dial");
        let payload = vec![7u8; 16384];
        for round in 0..10 {
            conn.write_all(&payload).await.expect("write");
            let mut got = vec![0u8; payload.len()];
            conn.read_exact(&mut got).await.unwrap_or_else(|e| {
                panic!("round {round} read failed: {e}");
            });
            assert_eq!(got, payload, "round {round} payload mismatch");
        }
        // 半关收尾：上行 END_STREAM → 服务端 status 0 → 下行 EOF。
        conn.shutdown().await.expect("shutdown");
        let mut tail = [0u8; 16];
        let n = conn.read(&mut tail).await.expect("tail read");
        assert_eq!(n, 0, "after server status-0 trailers the read side must EOF");
        drop(conn);
        listener.close().expect("close");
        close_shared_clients();
    }

    /// dial() 的 URI 构造镜像（authority 空 → path-only；否则完整 URI）。
    fn test_uri(path: &str, authority: &str, scheme: &str) -> http::Uri {
        if authority.is_empty() {
            path.parse::<http::Uri>().unwrap()
        } else {
            http::Uri::builder()
                .scheme(scheme)
                .authority(authority)
                .path_and_query(path)
                .build()
                .unwrap()
        }
    }

    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn cfg_single(name: &str) -> Config {
        let mut c = Config::default();
        c.service_name = name.to_string();
        c
    }
    fn cfg_multi(name: &str) -> Config {
        let mut c = cfg_single(name);
        c.multi_mode = true;
        c
    }
    #[test]
    fn normalize_old_school_single() {
        assert_eq!(normalize_grpc_path(&cfg_single("GunService")), "/GunService/Tun");
    }
    #[test]
    fn normalize_old_school_multi() {
        assert_eq!(normalize_grpc_path(&cfg_multi("GunService")), "/GunService/TunMulti");
    }
    #[test]
    fn normalize_custom_path() {
        assert_eq!(normalize_grpc_path(&cfg_single("/A/B/Tun")), "/A/B/Tun");
    }
    #[test]
    fn normalize_empty_service_fallback() {
        assert_eq!(normalize_grpc_path(&cfg_single("")), "/GunService/Tun");
    }
    #[test]
    fn normalize_degenerate_service_fallback() {
        // serviceName="/foo" → service_name()=""（Go 退化），tun="foo"。
        assert_eq!(normalize_grpc_path(&cfg_single("/foo")), "/GunService/foo");
    }

    #[test]
    fn resolve_user_agent_presets() {
        // build_user_agent 按日轮换版本，两次调用可能落不同 Chrome 版本——
        // 断言形制（空串等价 chrome 默认）而非整串相等。
        assert!(resolve_user_agent("").unwrap().contains("Chrome/"));
        // H8：动态版本（Chrome 144 起按日轮换），断言形制而非固定版本。
        let chrome = resolve_user_agent("chrome").unwrap();
        assert!(
            chrome.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/")
                && chrome.ends_with(" Safari/537.36"),
            "chrome UA shape, got: {chrome}"
        );
        assert!(resolve_user_agent("edge").unwrap().contains("Edg/"));
        assert!(resolve_user_agent("firefox").unwrap().contains("Firefox/"));
        // H8：golang 发**空 UA 头**（Some("")，grpc-go 无条件发 user-agent），
        // 旧实现 None（不发头）。
        assert_eq!(resolve_user_agent("golang").as_deref(), Some(""));
        assert_eq!(resolve_user_agent("custom/9").as_deref(), Some("custom/9"));
    }

    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn dial_h2_sends_authority_and_user_agent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = Config::default();
        cfg.idle_timeout = 30;
        cfg.health_check_timeout = 10;
        cfg.permit_without_stream = true;
        cfg.initial_windows_size = 65535;
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(
                tcp,
                test_uri("/GunService/Tun", "auth.example.com", "http"),
                Some("custom/1.0"),
                &cfg,
            )
            .await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (req, mut respond) = h2s.accept().await.unwrap().unwrap();
        // :authority/:scheme/:path 伪头由完整 URI 生成；user-agent 透传。
        assert_eq!(req.uri().host(), Some("auth.example.com"));
        assert_eq!(req.uri().scheme_str(), Some("http"));
        assert_eq!(req.uri().path(), "/GunService/Tun");
        assert_eq!(
            req.headers().get("user-agent").map(|v| v.to_str().unwrap()),
            Some("custom/1.0")
        );
        let resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut sr = respond.send_response(resp, false).unwrap();
        // bd #505：正常结束必须发 trailing grpc-status:0（DATA END_STREAM 不是合法终止）。
        sr.send_data(Bytes::new(), false).ok();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        sr.send_trailers(trailers).ok();
        assert!(dialer.await.unwrap().is_ok());
    }

    /// GH #479：同 key 的并发逻辑连接复用一条 TCP+h2 连接，各自开独立 RPC stream。
    ///
    /// 服务端按 TCP accept 数 + h2 stream 数取证：3 条并发 dial ⇒ 1 条 TCP、3 条流；
    /// 换 authority（不同池键）⇒ 第 2 条 TCP；drop 单个逻辑连接不关闭共享连接
    /// （再拨仍复用）；`close_shared_clients()` 后新拨号才建新连接。
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "刻意跨 await 持锁：池串行化正要求独占到测试结束（防并行 close_shared_clients 误杀本测 driver）"
    )]
    async fn concurrent_dials_share_one_h2_connection() {
        let _pool = POOL_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        use std::sync::atomic::{AtomicUsize, Ordering};

        use xray_common::net::{address::Address, port::Port};

        async fn wait_at_least(counter: &AtomicUsize, want: usize) {
            let ok = tokio::time::timeout(Duration::from_secs(2), async {
                while counter.load(Ordering::SeqCst) < want {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            assert!(
                ok.is_ok(),
                "timed out waiting for {want}, got {}",
                counter.load(Ordering::SeqCst)
            );
        }

        close_shared_clients();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        {
            let tcp_accepts = Arc::clone(&tcp_accepts);
            let streams = Arc::clone(&streams);
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    tcp_accepts.fetch_add(1, Ordering::SeqCst);
                    let streams = Arc::clone(&streams);
                    tokio::spawn(async move {
                        let Ok(mut h2s) = server::handshake(tcp).await else { return };
                        while let Some(Ok((_req, mut respond))) = h2s.accept().await {
                            streams.fetch_add(1, Ordering::SeqCst);
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut sr) = respond.send_response(resp, false) else { continue };
                            let _ = sr.send_data(Bytes::new(), false);
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = sr.send_trailers(trailers);
                        }
                    });
                }
            });
        }

        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "GunService"})),
            ..StreamSettings::tcp()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let sockopt = xray_transport::sockopt::SocketOptions::default();

        let (a, b, c) = tokio::join!(
            dial(&dest, &sockopt, &settings),
            dial(&dest, &sockopt, &settings),
            dial(&dest, &sockopt, &settings),
        );
        let a = a.expect("dial 1");
        let b = b.expect("dial 2");
        let c = c.expect("dial 3");
        wait_at_least(&streams, 3).await;
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1, "同 key 必须复用一条 TCP 连接");

        // 不同 authority ⇒ 不同池键，绝不共享。
        let other = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({
                "serviceName": "GunService",
                "authority": "other.example"
            })),
            ..StreamSettings::tcp()
        };
        let d = dial(&dest, &sockopt, &other).await.expect("dial other authority");
        wait_at_least(&streams, 4).await;
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2, "异键不得共享连接");

        // 单个逻辑连接 drop 不得关闭共享 h2 连接：再拨同 key 仍复用。
        drop(a);
        let _e = dial(&dest, &sockopt, &settings).await.expect("dial after peer drop");
        wait_at_least(&streams, 5).await;
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2, "drop 单条流不得关闭共享连接");

        // 停机释放池：清池后新拨号建新连接。
        close_shared_clients();
        let _f = dial(&dest, &sockopt, &settings).await.expect("dial after shutdown");
        wait_at_least(&streams, 6).await;
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 3, "停机后池必须清空");

        drop((b, c, d));
        close_shared_clients();
    }

    /// 9d7a：响应 :status 非 200 → dial 立即返回成功，down 闭包校验失败时
    /// 关闭上行 + 收 side，client reader 立即看到 EOF（0 字节）。
    /// Go grpc-go 等价：SendMsg 之前 ready 检查；Rust 端用更简单语义——client 立即可写，
    /// reader 立即 EOF = 调用方可通过 read 0 识别错误页/被劫持。
    /// 9d7a：响应 :status/content-type 校验在 down 闭包内。
    /// 行为：校验失败时关闭收 side → client reader 立即 EOF（不把 html 当帧头解）。
    /// 完整测试需要让 server task 持续 poll h2s flush HEADERS；这里只验证 dial 流程不 panic。
    /// （详细行为测试在 binary 重编后补——本切片只保代码路径正确）
    #[tokio::test]
    async fn dial_h2_does_not_panic_on_non_200_or_missing_content_type() {
        // 9d7a：down 闭包校验代码已在 transport.rs:189-209 — 验证 dial 路径
        // 不 panic。完整行为测试需 server 持续 poll h2s flush HEADERS（多 5s+ 时序），
        // 留给后续 binary 重编后补。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        // 启动 dial 但 server 立即关闭——dial 不会 panic（down 闭包在 background 处理）。
        let r = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let d = tokio::spawn(async move {
                dial_h2(tcp, test_uri("/svc/Tun", "", "http"), None, &cfg).await
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            drop(server_tcp); // 立即关 server
            d.await.unwrap()
        })
        .await;
        // dial 路径不 panic 即可（Ok 或 Err 都行——server 立即断导致 handshake fail）
        let _ = r;
    }

    /// 4tap 回归：down 闭包错误（非 200 响应头校验失败）必须以 Err 从
    /// DuplexConn::read 浮出，而非干净 EOF（数据截断伪装正常关闭）。
    #[tokio::test]
    async fn dial_h2_down_error_propagates_to_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, mut respond) = h2s.accept().await.unwrap().unwrap();
        // 9d7a 遗留坑：h2 连接必须被持续 poll 才会把 HEADERS 刷到线上，
        // 否则 client 侧 resp_fut 永远 Pending → down 闭包错误不产生。
        tokio::spawn(async move {
            // CF challenge 页形态：404 + text/html → down 闭包 content-type 校验失败
            let resp = http::Response::builder()
                .status(404)
                .header("content-type", "text/html")
                .body(())
                .unwrap();
            if respond.send_response(resp, true).is_ok() {
                // 持续 accept 驱动连接，把 HEADERS 刷到线上
                while let Some(Ok(_)) = h2s.accept().await {}
            }
        });

        let mut conn = dialer.await.unwrap().expect("dial returns conn immediately");
        let mut buf = [0u8; 64];
        let r = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang");
        let err = r.expect_err("read must return Err, not Ok(0)");
        assert!(err.to_string().contains("non-200"), "unexpected error: {err}");
    }

    /// GH #529：对端发来 compressed flag 非 0/1 的帧，read 必须浮出 flag 协议错误
    /// （Go grpc-go checkRecvPayload 同款拒绝），不能被当作压缩帧。
    #[tokio::test]
    async fn dial_h2_rejects_frame_with_illegal_compressed_flag() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, mut respond) = h2s.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            if let Ok(mut send_stream) = respond.send_response(resp, false) {
                // flag=2 + 本可解码的 Hunk 载荷
                let frame = vec![0x02, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'h', b'i'];
                send_stream.send_data(Bytes::from(frame), true).ok();
            }
            while let Some(Ok(_)) = h2s.accept().await {}
        });

        let mut conn = dialer.await.unwrap().expect("dial returns conn immediately");
        let mut buf = [0u8; 64];
        let r = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang");
        let err = r.expect_err("read must return Err, not Ok");
        assert!(
            err.to_string().contains("unexpected compressed flag 2"),
            "unexpected error: {err}"
        );
    }

    /// GH #511：响应体 DATA 在 trailers 前截断（半截帧）→ 客户端 read 必须拿到
    /// Err（对端 reset/截断不得折成干净 EOF），且不能挂住。
    #[tokio::test]
    async fn dial_h2_truncated_response_body_surfaces_error_not_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, mut respond) = h2s.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            if let Ok(mut send_stream) = respond.send_response(resp, false) {
                // 帧头声明 4 字节 Hunk，只发 2 字节载荷就收尾 = 半截消息。
                send_stream
                    .send_data(
                        Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02]),
                        false,
                    )
                    .ok();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                send_stream.send_trailers(trailers).ok();
            }
            while let Some(Ok(_)) = h2s.accept().await {}
        });

        let mut conn = dialer.await.unwrap().expect("dial returns conn immediately");
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang")
            .expect_err("truncated response body must surface as Err, not clean EOF");
        assert!(err.to_string().contains("truncated frame"), "unexpected error: {err}");
    }

    /// GH #511 对照：完整帧 + `grpc-status: 0` trailers → read 先拿到数据、随后
    /// Ok(0) EOF（干净收尾必须让读端看到 EOF，而不是永久挂住）。
    #[tokio::test]
    async fn dial_h2_clean_response_end_surfaces_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, mut respond) = h2s.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            if let Ok(mut send_stream) = respond.send_response(resp, false) {
                send_stream
                    .send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"hi")), false)
                    .ok();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                send_stream.send_trailers(trailers).ok();
            }
            while let Some(Ok(_)) = h2s.accept().await {}
        });

        let mut conn = dialer.await.unwrap().expect("dial returns conn immediately");
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang")
            .expect("data read must succeed");
        assert_eq!(&buf[..n], b"hi");
        let eof = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("EOF read must not hang")
            .expect("clean end must surface as EOF, not Err");
        assert_eq!(eof, 0);
    }

    #[tokio::test]
    async fn grpc_rejects_wrong_service_name_but_accepts_expected() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|_conn| {});
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let connect = async || {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (send_req, conn) = client::handshake(tcp).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            send_req
        };

        // 正确 path → 200（进入 gun 泵）。
        let mut send_req = connect().await;
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _stream) = send_req.send_request(req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);

        // 错误 path → 200 + grpc-status:12（Trailers-Only，对齐 Go hub.go:88-92
        // 未知 method 返回 Unimplemented 而非 HTTP 404）。
        let mut send_req = connect().await;
        let req = Request::builder()
            .method("POST")
            .uri("/Other/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _stream) = send_req.send_request(req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("grpc-status").map(|v| v.to_str().unwrap()), Some("12"));
    }

    #[tokio::test]
    async fn grpc_empty_service_name_allows_any_path() {
        // 空 serviceName = 现状兼容：全放行。
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|_conn| {});
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/Anything/Goes")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _stream) = send_req.send_request(req, true).unwrap();
        assert_eq!(resp.await.unwrap().status(), 200);
    }

    /// GH #700：close 唤醒空闲 accept 并释放端口；accept 循环归 FxScope 托管，
    /// close 后无任务存活（旧实现脱管 spawn + 无 JoinHandle，任务可跨过 close）；
    /// 同址 restart 恰好得到一个在收连接的新 listener。
    #[tokio::test]
    async fn close_wakes_idle_accept_loop_and_releases_port() {
        // 与同文件其它 close 轮询断言同取 5s（CI 满载下的调度余量）。
        const LIMIT: Duration = Duration::from_secs(5);

        async fn wait_idle(fx: &ComponentScope, what: &str) {
            let deadline = tokio::time::Instant::now() + LIMIT;
            while fx.in_flight() != 0 {
                assert!(tokio::time::Instant::now() < deadline, "{what} survived close");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        let settings = StreamSettings { protocol: "grpc".to_string(), ..StreamSettings::tcp() };
        let handler: ConnHandler = Arc::new(|_conn| {});
        let listener =
            listen_inner("127.0.0.1:0".parse().unwrap(), &settings, handler.clone(), Vec::new())
                .await
                .expect("listen");
        let addr = listener.local;

        listener.close().expect("close");
        // 托管面：accept 循环 + 退出监控都随 close 收尾（无任务跨过 close 收据）。
        wait_idle(&listener.fx, "accept loop").await;
        drop(listener);

        // socket 只归 accept 循环所有 ⇒ 循环终止即端口可重新 bind：同址 restart
        // 成功，且新 listener 真在服务（h2 握手 + 请求 → 200）。
        let deadline = tokio::time::Instant::now() + LIMIT;
        let restarted = loop {
            match listen_inner(addr, &settings, handler.clone(), Vec::new()).await {
                Ok(l) => break l,
                Err(e) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "port {addr} not released for restart: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                },
            }
        };
        let tcp = TcpStream::connect(addr).await.expect("connect after restart");
        let (mut send_req, conn) =
            client::handshake(tcp).await.expect("h2 handshake after restart");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/Anything/Goes")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _stream) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(LIMIT, resp)
            .await
            .expect("restarted listener must answer gRPC")
            .unwrap();
        assert_eq!(resp.status(), 200, "restarted listener must serve gRPC");

        restarted.close().expect("close again");
        wait_idle(&restarted.fx, "restarted accept loop").await;
    }

    /// multiMode 客户端（TunMulti）：上行每帧 MultiHunk；下行多元素 MultiHunk
    /// 帧全部元素拼接到达（修复前 decode_hunk_frame 把 repeated bytes 覆盖
    /// 合并只留最后元素 = 截断）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn dial_h2_multi_mode_roundtrips_multi_element_frames() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = Config::default();
        cfg.multi_mode = true;

        let server = tokio::spawn(async move {
            let (server_tcp, _) = listener.accept().await.unwrap();
            let mut h2s = server::handshake(server_tcp).await.unwrap();
            // 每请求独立任务：accept 环是 h2 连接 I/O 的唯一驱动者，环内 `await`
            // `data()` 会把驱动者堵死——DATA 帧不推进 ⇒ 服务端永不回帧 ⇒ 客户端读超时
            // （bd ll2hr 同族：Linux 上 HEADERS/DATA 不同段到达即必现）。
            let mut reqs = Vec::new();
            while let Some(r) = h2s.accept().await {
                let Ok((req, mut respond)) = r else { break };
                reqs.push(tokio::spawn(async move {
                    // multiMode 路径名（normalize_grpc_path cfg_multi 语义）
                    assert_eq!(req.uri().path(), "/GunService/TunMulti");
                    // 上行首帧是 MultiHunk（单元素）。fail-loud 护栏：读不到 =
                    // 连接驱动被堵（把读取挪回 accept 环即复发），不留哑挂。
                    let mut body = req.into_body();
                    let d = tokio::time::timeout(Duration::from_secs(5), body.data())
                        .await
                        .expect("请求体未在 5s 内收齐：h2 连接驱动被堵")
                        .unwrap()
                        .unwrap();
                    let (used, datas) =
                        crate::encoding::decode_multi_hunk_frame(&d, None).unwrap().unwrap();
                    assert_eq!(used, d.len());
                    assert_eq!(datas, vec![b"ping".to_vec()]);
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut sr = respond.send_response(resp, false).unwrap();
                    // 回多元素 MultiHunk 帧
                    let frame = crate::encoding::encode_multi_hunk_frame(&[b"first", b"second"]);
                    sr.send_data(Bytes::from(frame), false).ok();
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                    sr.send_trailers(trailers).ok();
                }));
            }
            // 内层断言 panic 必须传回测试（detached spawn 的 panic 会被吞掉）。
            for req in reqs {
                req.await.unwrap();
            }
            // 本循环本身即「驱动 h2 server 连接直到客户端关闭」：task 提前结束会
            // drop h2s 发 GOAWAY，把 client 侧还没消费的 DATA 帧掐死（EOF 竞速）。
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut conn =
            dial_h2(tcp, test_uri("/GunService/TunMulti", "", "http"), None, &cfg).await.unwrap();
        conn.write_all(b"ping").await.unwrap();
        // 读侧自然等待 server 收到上行并回帧（慢 runner 上固定 sleep 不是
        // 同步手段；预算放宽到 5s 防 flake）。
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"firstsecond", "multi-element MultiHunk must not truncate");
        // 先关客户端连接：server task 的 accept 循环要等对端关闭才退出。
        drop(conn);
        server.await.unwrap();
    }

    /// multiMode 服务端：listen(multiMode) → client 发多元素 MultiHunk 帧 →
    /// handler 连接读出全部元素拼接（accept_h2 下行泵 decode_multi_hunk_frame）。
    #[tokio::test]
    async fn listen_multi_mode_delivers_all_hunk_elements() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc", "multiMode": true})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::watch::channel(Vec::new());
        let handler: ConnHandler = Arc::new(move |conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut conn = conn;
                use tokio::io::AsyncReadExt;
                let mut buf = vec![0u8; 64];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(buf[..n].to_vec());
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/TunMulti")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        tokio::spawn(async move {
            let _ = resp_fut.await;
        });
        stream
            .send_data(
                Bytes::from(crate::encoding::encode_multi_hunk_frame(&[
                    b"alpha", b"beta", b"gamma",
                ])),
                true,
            )
            .unwrap();

        let _ = tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|v| !v.is_empty())).await;
        let got = rx.borrow().clone();
        assert_eq!(got, b"alphabetagamma", "multi-element MultiHunk must not truncate");
    }

    /// bd dlzd5：服务端 `multiMode=false` 也必须接受 `/{svc}/TunMulti`（Go
    /// `RegisterGRPCServiceServerX` 同时注册 Tun + TunMulti 两条 stream），帧格式按
    /// **命中 path** 解——此前服务端只认自身 multiMode 那条，跨配置即 Unimplemented。
    #[tokio::test]
    async fn listen_single_mode_accepts_multi_mode_client() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            // multiMode 缺省 false：服务端自身是单流模式。
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::watch::channel(Vec::new());
        let handler: ConnHandler = Arc::new(move |conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut conn = conn;
                use tokio::io::AsyncReadExt;
                let mut buf = vec![0u8; 64];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(buf[..n].to_vec());
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/TunMulti")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        tokio::spawn(async move {
            let _ = resp_fut.await;
        });
        stream
            .send_data(
                Bytes::from(crate::encoding::encode_multi_hunk_frame(&[b"alpha", b"beta"])),
                true,
            )
            .unwrap();

        let _ = tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|v| !v.is_empty())).await;
        assert_eq!(rx.borrow().clone(), b"alphabeta", "单流模式服务端必须按 path=Multi 解帧");
    }

    // ===== bd 29mq2：服务端泵错误可见 + 连接错误语义 =====

    /// 极简 warn 捕获 subscriber（同族：xray-app-dns jsonconf 用例）。
    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<String>>>);

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::WARN
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Fmt(String);
            impl tracing::field::Visit for Fmt {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push_str(&format!("{}={value} ", field.name()));
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            let mut v = Fmt(String::new());
            event.record(&mut v);
            self.0.lock().unwrap().push(v.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// bd 29mq2 回归：客户端上行非法 gRPC 帧（compressed flag=2）→ 服务端 `r`
    /// 泵解码失败。断言 ① warn 留痕（error 本体 + peer）② handler 侧连接以
    /// Err 结束（修复前干净 EOF＝Ok(0)）③ 客户端收到 grpc-status 13。
    /// 变异（恢复 `let _ = tokio::try_join!`）⇒ ①②③ 全红。
    #[tokio::test]
    async fn listen_pump_decode_failure_is_logged_and_surfaces_as_error() {
        let capture = LogCapture::default();
        // 单线程 runtime：spawned 泵 task 在测试线程内 poll，线程级 default 可见。
        let _guard = tracing::subscriber::set_default(capture.clone());

        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<usize, String>>(1);
        let handler: ConnHandler = Arc::new(move |conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut conn = conn;
                let mut buf = [0u8; 16];
                let res = conn.read(&mut buf).await.map_err(|e| e.to_string());
                let _ = tx.send(res).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        // compressed flag=2：服务端 drain_grpc_frames 必拒（Go checkRecvPayload 同款）。
        stream
            .send_data(
                Bytes::from(vec![0x02, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'h', b'i']),
                true,
            )
            .unwrap();

        // ② handler 侧读必须拿到 Err（而非 Ok(0)）。
        let handler_res = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("handler read must not hang")
            .expect("handler must report");
        let err = handler_res.expect_err("conn must end with Err, not clean EOF");
        assert!(err.contains("unexpected compressed flag 2"), "unexpected error: {err}");

        // ① 日志留痕：warn 带 error 本体。
        let logs = capture.0.lock().unwrap().clone();
        assert!(
            logs.iter().any(|l| l.contains("grpc server stream pump failed")
                && l.contains("unexpected compressed flag 2")),
            "pump failure must be logged, got: {logs:?}"
        );

        // ③ gRPC 语义：客户端收 trailers grpc-status=13。
        let trailers = tokio::time::timeout(Duration::from_secs(2), async {
            let mut body = resp_fut.await.unwrap().into_body();
            while let Some(d) = body.data().await {
                d.expect("response body must not error");
            }
            body.trailers().await.unwrap()
        })
        .await
        .expect("client must observe stream end")
        .expect("trailers must be present");
        assert_eq!(trailers.get("grpc-status").map(|v| v.to_str().unwrap()), Some("13"));
    }

    /// GH #511：请求体 DATA 在 END_STREAM 前截断（帧不完整）→ handler 侧读必须
    /// 拿到 Err（Go grpc-go 对半截 message 报 io.ErrUnexpectedEOF），不能被折成
    /// 干净半关闭——否则 dispatcher 会把被截断的上传当成功 finalize。
    #[tokio::test]
    async fn listen_truncated_request_body_surfaces_error_not_eof() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<usize, String>>(1);
        let handler: ConnHandler = Arc::new(move |conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut conn = conn;
                let mut buf = [0u8; 16];
                let res = conn.read(&mut buf).await.map_err(|e| e.to_string());
                let _ = tx.send(res).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        tokio::spawn(async move {
            let _ = resp_fut.await;
        });
        // 帧头声明 4 字节 Hunk，只发 2 字节载荷就 END_STREAM = 半截消息。
        stream
            .send_data(Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02]), true)
            .unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("handler read must not hang")
            .expect("handler must report");
        let err = res.expect_err("truncated request body must surface as Err, not clean EOF");
        assert!(err.contains("truncated frame"), "unexpected error: {err}");
    }

    /// GH #511 对照：完整帧 + 干净 END_STREAM → handler 先读到数据、随后 Ok(0)
    /// （正常流结束 = EOF，Go `Recv()` 返回 io.EOF 同款），不挂住也不报错。
    #[tokio::test]
    async fn listen_clean_request_half_close_surfaces_eof() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<(usize, usize), String>>(1);
        let handler: ConnHandler = Arc::new(move |conn| {
            let tx = tx.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut conn = conn;
                let mut buf = [0u8; 16];
                let res = async {
                    let first = conn.read(&mut buf).await.map_err(|e| e.to_string())?;
                    let second = conn.read(&mut buf).await.map_err(|e| e.to_string())?;
                    Ok::<_, String>((first, second))
                }
                .await;
                let _ = tx.send(res).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/MySvc/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        tokio::spawn(async move {
            let _ = resp_fut.await;
        });
        stream.send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"hi")), true).unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("handler read must not hang")
            .expect("handler must report");
        assert_eq!(res.expect("clean half-close must surface as EOF, not Err"), (2, 0));
    }

    /// bd #505：服务端正常收尾必须发 trailing `grpc-status: 0`（DATA END_STREAM
    /// 不是合法 gRPC 终止；grpc-go 客户端会报 unknown status）。
    #[tokio::test]
    async fn listen_sends_grpc_status_zero_trailer_on_clean_end() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({})),
            ..StreamSettings::tcp()
        };
        // handler 立即丢弃连接 → 下行泵 EOF → 正常结束路径。
        let handler: ConnHandler = Arc::new(|_conn| {});
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/GunService/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        stream.send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"hi")), true).unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), resp_fut)
            .await
            .expect("response head")
            .unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        while let Some(d) = body.data().await {
            d.unwrap();
        }
        let trailers = tokio::time::timeout(Duration::from_secs(2), body.trailers())
            .await
            .expect("trailers must not hang")
            .unwrap()
            .expect("clean end must carry trailers");
        assert_eq!(
            trailers.get("grpc-status").map(|v| v.to_str().unwrap()),
            Some("0"),
            "clean stream end must be grpc-status 0"
        );
    }

    /// bd #505：常规收尾序——客户端先 END_STREAM（上行 half-close），handler 收完
    /// 数据后关连接 → 下行 EOF → 仍必须是 grpc-status 0：上行先结束既不终止流，
    /// 也不得让随后的下行 EOF 被当成失败。
    #[tokio::test]
    async fn listen_clean_end_after_uplink_half_close_sends_status_zero() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({})),
            ..StreamSettings::tcp()
        };
        // handler 读完一帧就关连接（上行 half-close 不向 handler 传 EOF 是既有行为）。
        let handler: ConnHandler = Arc::new(|conn| {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut conn = conn;
                let mut buf = [0u8; 16];
                let _ = conn.read(&mut buf).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("POST")
            .uri("/GunService/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
        stream.send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"hi")), true).unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), resp_fut)
            .await
            .expect("response head")
            .unwrap();
        let mut body = resp.into_body();
        while let Some(d) = body.data().await {
            d.unwrap();
        }
        let trailers = tokio::time::timeout(Duration::from_secs(2), body.trailers())
            .await
            .expect("trailers must not hang")
            .unwrap()
            .expect("stream end must carry trailers");
        assert_eq!(
            trailers.get("grpc-status").map(|v| v.to_str().unwrap()),
            Some("0"),
            "uplink half-close followed by downlink EOF must be grpc-status 0"
        );
    }

    /// bd #505：客户端必须把非 0 / 缺失 / 畸形 grpc-status 变成读错误
    /// （服务端失败不能被当干净 EOF）。
    #[test]
    fn validate_grpc_status_rejects_missing_malformed_and_nonzero() {
        let mut ok = http::HeaderMap::new();
        ok.insert("grpc-status", http::HeaderValue::from_static("0"));
        validate_grpc_status(&ok).expect("status 0 is OK");

        assert!(validate_grpc_status(&http::HeaderMap::new()).is_err(), "missing status");

        let mut malformed = http::HeaderMap::new();
        malformed.insert("grpc-status", http::HeaderValue::from_static("abc"));
        assert!(validate_grpc_status(&malformed).is_err(), "malformed status");

        let mut failed = http::HeaderMap::new();
        failed.insert("grpc-status", http::HeaderValue::from_static("13"));
        failed.insert("grpc-message", http::HeaderValue::from_static("boom"));
        let err = validate_grpc_status(&failed).unwrap_err();
        assert!(err.to_string().contains("status 13"), "unexpected: {err}");
        assert!(err.to_string().contains("boom"), "message must survive: {err}");
    }

    /// bd #505 端到端：远端 trailer 为非 0 grpc-status 时 `DuplexConn::read`
    /// 立即报错，而不是读到 EOF 就结束。
    #[tokio::test]
    async fn dial_h2_rejects_nonzero_grpc_status_trailer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Config::default();
        let dialer = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            dial_h2(tcp, test_uri("/GunService/Tun", "", "http"), None, &cfg).await
        });
        let (server_tcp, _) = listener.accept().await.unwrap();
        let mut h2s = server::handshake(server_tcp).await.unwrap();
        let (_req, mut respond) = h2s.accept().await.unwrap().unwrap();
        tokio::spawn(async move {
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            if let Ok(mut sr) = respond.send_response(resp, false) {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("13"));
                trailers.insert("grpc-message", http::HeaderValue::from_static("boom"));
                sr.send_trailers(trailers).ok();
            }
            // 持续驱动 h2 连接，把 HEADERS/trailers 刷到线上。
            while let Some(Ok(_)) = h2s.accept().await {}
        });

        let mut conn = dialer.await.unwrap().expect("dial returns conn immediately");
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("read must not hang")
            .expect_err("non-zero grpc-status must surface as read error");
        assert!(err.to_string().contains("status 13"), "unexpected error: {err}");
    }

    /// bd #506：close 必须终止在途 H2 连接与 RPC 流（Go `grpc.Server.Stop()`），
    /// 不是只停 accept 循环；新连接随后被拒；close 幂等。
    #[tokio::test]
    async fn close_terminates_inflight_connections_and_refuses_new() {
        use tokio::io::AsyncReadExt;

        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "MySvc"})),
            ..StreamSettings::tcp()
        };
        // handler 连接读到底（EOF/Err）即上报 = dispatcher link 已终止。
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel::<()>(8);
        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(8);
        let handler: ConnHandler = Arc::new(move |conn| {
            let started_tx = started_tx.clone();
            let done_tx = done_tx.clone();
            tokio::spawn(async move {
                let mut conn = conn;
                let _ = started_tx.send(()).await;
                let mut buf = [0u8; 16];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {},
                    }
                }
                let _ = done_tx.send(()).await;
            });
        });
        let listener = listen("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen");
        let addr = listener.local_addr().unwrap();

        // 3 条长活 RPC 流（上行不 half-close，保持流常开）。
        let mut streams = Vec::new();
        for _ in 0..3 {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (mut send_req, conn) = client::handshake(tcp).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method("POST")
                .uri("/MySvc/Tun")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let (resp_fut, mut stream) = send_req.send_request(req, false).unwrap();
            tokio::spawn(async move {
                let _ = resp_fut.await;
            });
            stream
                .send_data(Bytes::from(crate::encoding::encode_hunk_frame(b"hi")), false)
                .unwrap();
            streams.push(stream);
        }
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
                .await
                .expect("handler must start")
                .expect("started signal");
        }

        listener.close().unwrap();
        listener.close().unwrap(); // 幂等

        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
                .await
                .expect("in-flight stream must terminate after close")
                .expect("done signal");
        }
        // accept 循环已退出、listener drop → 新连接被拒。Windows 上连到关闭的
        // loopback 端口要等 SYN 重传窗（实测 ~2s）才报 refused，预算同既有
        // `drop_without_close_rejects_new_connections` 取 5s。
        tokio::time::timeout(Duration::from_secs(5), async {
            while TcpStream::connect(addr).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("listener must stop accepting after close");
        drop(streams);
    }

    #[test]
    fn grpc_authority_three_level_fallback() {
        // 0tnw（Go dial.go:147-153）：二级只认 tlsConfig（reality 下为 nil，
        // serverName 不进 authority）；全空 → grpc-go 回退 endpoint host:port。
        use xray_common::net::{address::Address, port::Port};
        let domain = Destination::tcp(Address::new_domain("example.com"), Port::new(443));
        let ip =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), Port::new(8443));

        // 一级：显式 authority 恒优先
        let tls = StreamSettings { security: "tls".into(), ..StreamSettings::tcp() };
        assert_eq!(grpc_authority("explicit.com", &tls, &domain), "explicit.com");

        // 二级：tls + serverName
        let tls_sn = StreamSettings {
            security: "tls".into(),
            security_json: Some(serde_json::json!({"serverName": "tls.example.com"})),
            ..StreamSettings::tcp()
        };
        assert_eq!(grpc_authority("", &tls_sn, &domain), "tls.example.com");
        // 二级落空（tls 无 serverName）→ 三级域名
        assert_eq!(grpc_authority("", &tls, &domain), "example.com");

        // reality + serverName：tlsConfig=nil → 二级跳过；三级被 reality 门控 →
        // endpoint host:port（原先错发 serverName，Go 对照 = host:port）
        let reality = StreamSettings {
            security: "reality".into(),
            security_json: Some(serde_json::json!({"serverName": "real.example.com"})),
            ..StreamSettings::tcp()
        };
        assert_eq!(grpc_authority("", &reality, &domain), "example.com:443");
        assert_eq!(grpc_authority("", &reality, &ip), "1.2.3.4:8443");

        // 无 security：域名走三级；IP 全空回退 host:port
        let none = StreamSettings::tcp();
        assert_eq!(grpc_authority("", &none, &domain), "example.com");
        assert_eq!(grpc_authority("", &none, &ip), "1.2.3.4:8443");
    }

    // ===== H13：服务端 trusted XFF（Go encoding/remoteaddr.go:13-40）=====

    fn hdrs(kv: &[(&str, &str)]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for (k, v) in kv {
            // HeaderName 拷贝出所有权（&'static str 才实现 IntoHeaderName，
            // 直接 insert(*k) 会要求 kv: 'static）
            h.insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        h
    }

    /// H13 回归：名单空（默认）→ XFF 永不采纳，保持真实 peer（此前 server
    /// 完全没有 XFF 概念，trustedXForwardedFor 部署下日志全是真实 socket 地址）。
    #[test]
    fn h13_xff_rejected_by_default() {
        let peer: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let h = hdrs(&[("X-Forwarded-For", "1.2.3.4"), ("X-Real-IP", "x")]);
        let got = extract_trusted_remote(&h, peer, &[]);
        assert_eq!(got, peer);
    }

    /// 名单命中 → 采纳 XFF 首段，端口 0（对齐 Go TCPAddr{IP, 0}）。
    #[test]
    fn h13_xff_adopted_when_trusted_header_present() {
        let peer: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let h = hdrs(&[("X-Forwarded-For", "1.2.3.4, 10.0.0.1"), ("X-Real-IP", "x")]);
        let got = extract_trusted_remote(&h, peer, &["X-Real-IP".to_string()]);
        assert_eq!(got, "1.2.3.4:0".parse::<SocketAddr>().unwrap());
    }

    /// 有名单但名单 header 不在场 → 保持真实 peer。
    #[test]
    fn h13_xff_rejected_when_trusted_header_absent() {
        let peer: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let h = hdrs(&[("X-Forwarded-For", "1.2.3.4")]);
        assert_eq!(extract_trusted_remote(&h, peer, &["X-Real-IP".to_string()]), peer);
    }

    /// XFF 缺失 → peer 原样。
    #[test]
    fn h13_xff_missing_keeps_peer() {
        let peer: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let h = hdrs(&[("X-Real-IP", "x")]);
        assert_eq!(extract_trusted_remote(&h, peer, &["X-Real-IP".to_string()]), peer);
    }

    /// G8（票 cjwc）：拨号失败按 Go dial.go:93-101 ConnectParams 退避重连
    /// （连接计数 ≥2），调用方取消（abort = drop/timeout dial future）后不再
    /// 重连。pause + 显式 advance 驱动。
    ///
    /// 失败点选 TLS 握手：h2 client handshake 只写 preface 即返回，accept-then-drop
    /// 在 dial 层仍是「成功」（实测）；rustls 握手要读 ServerHello，accept 即断 →
    /// EOF → dial 级 Err，且服务端可见（可计数）。
    #[tokio::test(start_paused = true)]
    async fn g8_dial_retries_with_backoff_and_stops_on_cancel() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use xray_common::net::{address::Address, port::Port};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((c, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(c); // accept 即断：客户端 TLS 握手必失败 → 退避重试
            }
        });

        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(peer.port()));
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            security: "tls".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "GunService"})),
            ..StreamSettings::tcp()
        };
        let dial_task = tokio::spawn(async move {
            let _ = dial(&dest, &Default::default(), &settings).await;
        });

        // 首次连接：真实 loopback IO；虚拟时间 1ms 小步推进（advance 的内部
        // await 让 IO 驱动得到轮询机会）。
        let mut turns = 0u32;
        while accepts.load(Ordering::SeqCst) == 0 {
            turns += 1;
            assert!(turns < 2000, "first dial never reached the server");
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // backoff 门：首个重试延迟 ∈ [500×0.8, 500×1.2]ms；累计远小于 400ms
        // 时不得出现第 2 连（修复前：一次性 dial 失败直接返回，永远到不了 2 连；
        // 无退避的紧循环则在 100ms 内即可见到第 2 连）。
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "reconnect must wait for the backoff delay");

        // 推进跨过首个延迟上界（600ms）→ 第 2 次连接
        let mut turns = 0u32;
        while accepts.load(Ordering::SeqCst) < 2 {
            turns += 1;
            assert!(turns < 200, "client did not reconnect after backoff");
            tokio::time::advance(Duration::from_millis(50)).await;
        }
        assert!(accepts.load(Ordering::SeqCst) >= 2, "client must reconnect after backoff");

        // 取消：此刻 dial 必在退避 sleep 中（下次尝试 ≥400ms 之外，无在飞 connect）
        dial_task.abort();
        let stable = accepts.load(Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), stable, "no reconnect after cancellation");
        let join = dial_task.await;
        assert!(matches!(&join, Err(e) if e.is_cancelled()), "dial ends by cancel, got {join:?}");
    }

    /// G8 deadline（PM 复核修正）：首次建连整体收口在 DefaultDialTimeout（16s）内——
    /// 到期返回 `TimedOut` 且不再重试。无界重试会把「对端不可达」从快速失败变成
    /// 拨号永久挂起（TransportDialFn 入口无 ctx/外层超时）。
    #[tokio::test(start_paused = true)]
    async fn g8_dial_returns_timedout_at_deadline_and_stops_retrying() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use xray_common::net::{address::Address, port::Port};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((c, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(c); // accept 即断：TLS 握手失败 → 退避重试
            }
        });

        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(peer.port()));
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            security: "tls".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "GunService"})),
            ..StreamSettings::tcp()
        };
        let dial_task =
            tokio::spawn(async move { dial(&dest, &Default::default(), &settings).await });

        // 1s 步进推进跨过 16s deadline：dial 必须终结并返回 TimedOut
        let mut turns = 0u32;
        while !dial_task.is_finished() {
            turns += 1;
            assert!(turns < 40, "dial outlived the 16s connect deadline");
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let r = dial_task.await.unwrap();
        assert!(
            matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "deadline must surface as TimedOut, got {:?}",
            r.as_ref().err()
        );

        // 吸收在途 connect 的尾巴 accept（socket 已随 dial 返回被 drop），此后零新连接
        tokio::time::advance(Duration::from_millis(100)).await;
        let stable = accepts.load(Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), stable, "no retries after deadline");
    }

    /// bd lfeu 回归：对端发完 h2 preface 即静默/hard-close 时，accept_h2 的
    /// handshake 30s 兜底必须切断（hyper 对此无限等待 → N-1 fd 泄漏族，
    /// 同 724cc20 ws serve_h2_reject 形态）。paused 时间下快进 31s 验证任务
    /// 终结；修前（无 timeout 包裹）handshake 永挂，本测试挂死。
    #[tokio::test(start_paused = true)]
    async fn accept_h2_handshake_times_out_on_silent_peer() {
        let handler: ConnHandler = Arc::new(|_conn| {
            panic!("handler must not be called when handshake times out");
        });
        // 持住 client 半不写不关：hyper 读完前置等待（无 EOF 无数据）→ 挂起。
        let (_client, server) = tokio::io::duplex(64 * 1024);
        let peer: std::net::SocketAddr = "127.0.0.1:65000".parse().unwrap();
        // 发送端存活到测试结束：关闭广播保持 open，才轮得到 30s 握手兜底窗。
        let (_close_tx, mut close_rx) = tokio::sync::watch::channel(false);
        let serve = tokio::spawn(async move {
            let fx = ComponentScope::new("grpc-test");
            accept_h2(server, handler, None, false, peer, &[], 7200, 20, false, &mut close_rx, &fx)
                .await;
        });
        // paused：显式快进越过 30s 兜底窗，timeout Elapsed → accept_h2 返回。
        tokio::time::advance(Duration::from_secs(31)).await;
        serve.await.expect("accept_h2 must return after handshake timeout");
    }

    /// bd #506：h2 握手期（对端静默）listener close 也必须即时切断——bd lfeu 的
    /// 30s 兜底窗只管「对端不发 preface」，不能让已关闭 listener 的连接再挂 30s。
    #[tokio::test]
    async fn accept_h2_close_broadcast_cuts_silent_handshake() {
        let handler: ConnHandler = Arc::new(|_conn| {
            panic!("handler must not be called when the listener closes");
        });
        let (_client, server) = tokio::io::duplex(64 * 1024);
        let peer: std::net::SocketAddr = "127.0.0.1:65000".parse().unwrap();
        let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);
        let serve = tokio::spawn(async move {
            let fx = ComponentScope::new("grpc-test");
            accept_h2(server, handler, None, false, peer, &[], 7200, 20, false, &mut close_rx, &fx)
                .await;
        });
        close_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), serve)
            .await
            .expect("close must cut the handshake long before the 30s window")
            .unwrap();
    }

    // ===== 2xgln：h2 并发流上限（raw h2 客户端，忽略 SETTINGS 才能越限）=====

    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const EMPTY_SETTINGS: [u8; 9] = [0, 0, 0, 0x04, 0x00, 0, 0, 0, 0];
    const SETTINGS_ACK: [u8; 9] = [0, 0, 0, 0x04, 0x01, 0, 0, 0, 0];

    struct RawFrame {
        kind: u8,
        sid: u32,
        payload: Vec<u8>,
    }

    async fn read_raw_frame(s: &mut tokio::net::TcpStream) -> io::Result<RawFrame> {
        let mut hdr = [0u8; 9];
        s.read_exact(&mut hdr).await?;
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await?;
        Ok(RawFrame { kind: hdr[3], sid, payload })
    }

    /// 最小 HPACK：全字面量、无索引、不更新动态表。
    ///
    /// 编码要点（RFC 7541 §6.2.2 "Literal Header Field without Indexing — New
    /// Name"）：首字节 `0x00`（pattern 0000 + 4 位索引 0 = 新名字），随后名字与值
    /// 各为 7 位前缀字符串字面量（H=0，≤127 时单字节长度）。
    fn push_literal(block: &mut Vec<u8>, name: &str, value: &str) {
        assert!(name.len() < 127 && value.len() < 127, "测试只编短头字段（免 varint）");
        block.push(0x00);
        block.push(name.len() as u8);
        block.extend_from_slice(name.as_bytes());
        block.push(value.len() as u8);
        block.extend_from_slice(value.as_bytes());
    }

    fn raw_headers_frame(stream_id: u32, path: &str) -> Vec<u8> {
        let mut block = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", path),
            (":authority", "h"),
            ("content-type", "application/grpc"),
        ] {
            push_literal(&mut block, name, value);
        }
        let len = block.len();
        let mut f = vec![0u8; 9];
        f[0] = (len >> 16) as u8;
        f[1] = (len >> 8) as u8;
        f[2] = len as u8;
        f[3] = 0x01; // HEADERS
        f[4] = 0x04; // END_HEADERS（不带 END_STREAM → 流保持活跃）
        f[5..9].copy_from_slice(&stream_id.to_be_bytes());
        f.extend_from_slice(&block);
        f
    }

    /// 2xgln：gRPC 服务端 SETTINGS 声明 MAX_CONCURRENT_STREAMS=250，第 251 条流被
    /// RST_STREAM(REFUSED_STREAM)。
    #[tokio::test]
    async fn h2_server_advertises_and_enforces_max_concurrent_streams() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // 持住每条流的连接：流保持活跃，才能越限（否则响应即关流，计数回落）。
        let held: Arc<std::sync::Mutex<Vec<Box<dyn xray_transport::connection::Connection>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let held_srv = Arc::clone(&held);
        let handler: ConnHandler = Arc::new(move |conn| {
            held_srv.lock().expect("held 锁").push(conn);
        });
        let serve = tokio::spawn(async move {
            let (tcp, peer) = listener.accept().await.unwrap();
            // 关闭广播保持 open：发送端存活到 accept_h2 返回。
            let (close_tx, mut close) = tokio::sync::watch::channel(false);
            let fx = ComponentScope::new("grpc-test");
            accept_h2(tcp, handler, None, false, peer, &[], 7200, 20, false, &mut close, &fx).await;
            drop(close_tx);
        });

        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(H2_PREFACE).await.unwrap();
        s.write_all(&EMPTY_SETTINGS).await.unwrap();

        let settings = tokio::time::timeout(Duration::from_secs(5), read_raw_frame(&mut s))
            .await
            .expect("服务端 SETTINGS 必须在 5s 内到达")
            .expect("读 SETTINGS");
        assert_eq!(settings.kind, 0x04, "首帧必须是 SETTINGS");
        let mut max_concurrent = None;
        for chunk in settings.payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            if id == 3 {
                max_concurrent = Some(u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]));
            }
        }
        assert_eq!(max_concurrent, Some(250), "SETTINGS_MAX_CONCURRENT_STREAMS 必须为 250");
        s.write_all(&SETTINGS_ACK).await.unwrap();

        for i in 0..251u32 {
            s.write_all(&raw_headers_frame(2 * i + 1, "/svc/Tun")).await.expect("写 HEADERS");
        }

        let refused = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let f = read_raw_frame(&mut s).await.ok()?;
                if f.kind == 0x03 && f.payload.len() >= 4 {
                    let code = u32::from_be_bytes([
                        f.payload[0],
                        f.payload[1],
                        f.payload[2],
                        f.payload[3],
                    ]);
                    return Some((f.sid, code));
                }
            }
        })
        .await
        .expect("RST_STREAM 必须在 15s 内到达")
        .expect("连接不得提前断开");

        assert_eq!(refused.1, 7, "越限流必须 RST_STREAM(REFUSED_STREAM=7)，实际 {refused:?}");
        assert_eq!(refused.0, 501, "被拒的必须是第 251 条流（id=501）");

        drop(s);
        let _ = tokio::time::timeout(Duration::from_secs(5), serve).await;
    }

    /// bd w5jhf 预算闸（统一口在 sockopt 机制面）：显式 `receiveBufferSize`
    /// ≤ 1 MiB 判定通过；**超限 ⇒ 拨号终态失败且错误点名上限值**（fail-visible，
    /// 禁静默钳制）——超限判定在退避重试循环**之前**，故不进重试。
    #[tokio::test]
    async fn explicit_receive_buffer_budget_gate_blocks_dial() {
        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };

        let dest = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(1),
            Network::TCP,
        );
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName": "GunService"})),
            ..StreamSettings::tcp()
        };

        // 显式 4 MiB（免确认档）：判定通过。
        let ok_opts = xray_transport::sockopt::SocketOptions {
            receive_buffer_size: xray_transport::sockopt::SO_RCVBUF_FREE_TIER_MAX as i32,
            ..Default::default()
        };
        xray_transport::sockopt::check_explicit_receive_buffer_size(&ok_opts)
            .expect("4 MiB = 免确认档，判定须通过");

        // 显式大档（16 MiB，未确认）：终态 Err（不进重试循环），错误点名确认开关。
        let over_opts = xray_transport::sockopt::SocketOptions {
            receive_buffer_size: 16 * 1024 * 1024,
            ..Default::default()
        };
        let err = match dial(&dest, &over_opts, &settings).await {
            Ok(_) => panic!("未确认的大档 receiveBufferSize 必须让拨号失败（不得静默钳制）"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains(xray_transport::sockopt::ALLOW_LARGE_RCVBUF_ENV),
            "错误须点名确认开关 {}：{msg}",
            xray_transport::sockopt::ALLOW_LARGE_RCVBUF_ENV
        );
    }
}
