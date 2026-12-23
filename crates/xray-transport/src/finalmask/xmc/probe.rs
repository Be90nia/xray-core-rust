//! # XMC 协议版本探测（对应 Go `xmc/protocol_probe.go`）
//!
//! 未配置 `protocolVersion` 的客户端先对同一目的地发一次 vanilla status 查询，
//! 读出对端 `version.protocol`，用对应的协议行登录；结果按目的地缓存（TTL 10
//! 分钟，最多 256 项）。对端不回 status（或不是裸 Minecraft）时回退最新行。
//! 版本不匹配被拒时清空缓存，下次重新探测。

use std::{collections::HashMap, io, net::SocketAddr, sync::LazyLock, time::Duration};

use parking_lot::Mutex;

use super::{Config, conn, protocol, protocol_table};

/// 单次 status 往返上限：连 status 都答不出的对端也不会答 Login。
const PROTOCOL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// 命中缓存后 10 分钟内不重复探测（真实客户端也只在服务器列表刷新时查询）。
const PROTOCOL_PROBE_TTL: Duration = Duration::from_secs(10 * 60);
/// 缓存条目上限，防止代理拨不同目的地时无界增长。
const MAX_PROTOCOL_PROBE_ENTRIES: usize = 256;

#[derive(Clone)]
struct ProbeEntry {
    number: i32,
    name: String,
    expires: std::time::Instant,
}

static PROBE_CACHE: LazyLock<Mutex<HashMap<String, ProbeEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn probe_key(remote: SocketAddr) -> String {
    format!("tcp|{}|{}", remote.ip(), remote.port())
}

/// 向对端发一次 status 查询，返回其上报的 `(protocol, name)`。
pub(crate) async fn probe_protocol_version(
    remote: SocketAddr,
    hostname: &str,
) -> Result<(i32, String), String> {
    tokio::time::timeout(PROTOCOL_PROBE_TIMEOUT, probe_inner(remote, hostname))
        .await
        .map_err(|_| "status probe: timed out".to_string())?
}

async fn probe_inner(remote: SocketAddr, hostname: &str) -> Result<(i32, String), String> {
    let mut conn = tokio::net::TcpStream::connect(remote)
        .await
        .map_err(|e| format!("status probe: dial: {e}"))?;

    let address = if hostname.is_empty() { remote.ip().to_string() } else { hostname.to_string() };
    let mut p = Vec::new();
    protocol::write_varint(&mut p, protocol_table::latest_protocol_version().number)
        .map_err(|e| format!("status probe: encode handshake: {e}"))?;
    protocol::write_string(&mut p, &address)
        .map_err(|e| format!("status probe: encode handshake: {e}"))?;
    protocol::write_u16_be(&mut p, remote.port())
        .map_err(|e| format!("status probe: encode handshake: {e}"))?;
    protocol::write_varint(&mut p, 1) // nextState = status
        .map_err(|e| format!("status probe: encode handshake: {e}"))?;
    conn::write_plain_packet_async(&mut conn, protocol_table::HANDSHAKE_SERVERBOUND_INTENTION, &p)
        .await
        .map_err(|e| format!("status probe: write handshake: {e}"))?;
    conn::write_plain_packet_async(&mut conn, protocol_table::STATUS_SERVERBOUND_REQUEST, &[])
        .await
        .map_err(|e| format!("status probe: write status request: {e}"))?;

    let (packet_id, data) = conn::read_packet_async(&mut conn)
        .await
        .map_err(|e| format!("status probe: read status response: {e}"))?;
    if packet_id != protocol_table::STATUS_CLIENTBOUND_RESPONSE {
        return Err(format!("status probe: unexpected status packet id: 0x{packet_id:02x}"));
    }
    let mut cursor = io::Cursor::new(data);
    let payload = protocol::read_string(&mut cursor)
        .map_err(|e| format!("status probe: read status payload: {e}"))?;
    let status: serde_json::Value = serde_json::from_str(&payload)
        .map_err(|e| format!("status probe: decode status response: {e}"))?;
    let version = status
        .get("version")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "status probe: status response has no version".to_string())?;
    let protocol_number = version
        .get("protocol")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| "status probe: status response has no version".to_string())?;
    if protocol_number <= 0 || protocol_number > i64::from(i32::MAX) {
        return Err("status probe: status response has no version".to_string());
    }
    let name =
        version.get("name").and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
    Ok((protocol_number as i32, name))
}

/// 取对端协议版本；同目的地命中未过期缓存直接返回（对应 Go `detectProtocolVersion`）。
pub(crate) async fn detect_protocol_version(
    remote: SocketAddr,
    hostname: &str,
) -> Result<(i32, String), String> {
    let key = probe_key(remote);
    // 缓存过期取时走进程级时钟（clippy::disallowed_methods 禁裸 Instant::now）。
    let now = xray_frame::compat::clock().now_instant();
    {
        let cache = PROBE_CACHE.lock();
        if let Some(entry) = cache.get(&key) {
            if entry.expires > now {
                return Ok((entry.number, entry.name.clone()));
            }
        }
    }

    let (number, name) = probe_protocol_version(remote, hostname).await?;

    {
        let mut cache = PROBE_CACHE.lock();
        if cache.len() >= MAX_PROTOCOL_PROBE_ENTRIES {
            cache.retain(|_, entry| entry.expires > now);
            if cache.len() >= MAX_PROTOCOL_PROBE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(
            key,
            ProbeEntry { number, name: name.clone(), expires: now + PROTOCOL_PROBE_TTL },
        );
    }
    Ok((number, name))
}

/// 清空全部探测缓存（版本不匹配拒绝说明缓存行已过期）。
pub(crate) fn forget_probed_versions() {
    PROBE_CACHE.lock().clear();
}

impl Config {
    /// 解析显式配置的协议行（对应 Go `Config.gameVersion`）。
    pub fn game_version(&self) -> io::Result<&'static protocol_table::ProtocolVersion> {
        protocol_table::validate_protocol_version(self.protocol_version)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if self.protocol_version == 0 {
            return Ok(protocol_table::latest_protocol_version());
        }
        let number = i32::try_from(self.protocol_version).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported protocol version")
        })?;
        protocol_table::protocol_version_by_number(number).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unsupported protocol version")
        })
    }

    /// 客户端登录使用的协议行（对应 Go `Config.clientProtocol`）。
    ///
    /// 配置值 → 直接用；0 → 对同一目的地做 status 探测（有 remote 地址时），探测
    /// 失败告警并回退最新行；对端上报表外版本 → 错误（需显式配置 `protocolVersion`）。
    pub(crate) async fn client_protocol(
        &self,
        remote: Option<SocketAddr>,
    ) -> io::Result<&'static protocol_table::ProtocolVersion> {
        protocol_table::validate_protocol_version(self.protocol_version)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if self.protocol_version != 0 {
            return self.game_version();
        }
        let Some(remote) = remote else {
            // 无目的地可探测（如直接包装内存流）：与 Go 探测失败时一致回退最新行。
            return Ok(protocol_table::latest_protocol_version());
        };
        match detect_protocol_version(remote, &self.hostname).await {
            Ok((number, name)) => protocol_table::protocol_version_by_number(number).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the peer reports Minecraft {name:?} (protocol {number}), which is not in the supported table ({}); set protocolVersion to override the detection",
                        protocol_table::protocol_version_range()
                    ),
                )
            }),
            Err(err) => {
                let latest = protocol_table::latest_protocol_version();
                crate::LOG.warn(format!(
                    "XMC: cannot detect the peer's protocol version ({err}), advertising {} ({}); set protocolVersion to pin it",
                    latest.name, latest.number
                ));
                Ok(latest)
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use tokio::{io::AsyncWriteExt as _, net::TcpListener, sync::Mutex as AsyncMutex};

    use super::*;

    static TEST_LOCK: LazyLock<AsyncMutex<()>> = LazyLock::new(|| AsyncMutex::new(()));

    /// 答一次 status 交换的测试服务端。
    fn spawn_status_server(
        protocol: i32,
        name: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("from_std");
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let _ = conn::read_packet_async(&mut stream).await;
            let _ = conn::read_packet_async(&mut stream).await;
            let payload = format!(
                r#"{{"description":"test","players":{{"max":0,"online":0}},"version":{{"name":{name:?},"protocol":{protocol}}}}}"#
            );
            let mut p = Vec::new();
            let _ = protocol::write_string(&mut p, &payload);
            let _ = conn::write_plain_packet_async(
                &mut stream,
                protocol_table::STATUS_CLIENTBOUND_RESPONSE,
                &p,
            )
            .await;
            let _ = stream.shutdown().await;
        });
        (addr, task)
    }

    #[test]
    fn status_response_shape_pins_latest_version() {
        let latest = protocol_table::latest_protocol_version();
        let got = crate::finalmask::xmc::conn::status_response(latest);
        let want = r#"{"description":"A Minecraft Server","players":{"max":20,"online":0,"sample":[]},"version":{"name":"26.3","protocol":777},"enforcesSecureChat":true}"#;
        assert_eq!(got, want);
        let first = &protocol_table::PROTOCOL_VERSIONS[0];
        assert!(
            crate::finalmask::xmc::conn::status_response(first)
                .contains(r#""version":{"name":"1.21.1","protocol":767}"#)
        );
    }

    #[tokio::test]
    async fn probe_reads_status_version() {
        let _guard = TEST_LOCK.lock().await;
        let (addr, handle) = spawn_status_server(767, "1.21.1");
        let got = probe_protocol_version(addr, "localhost").await.expect("probe");
        handle.await.expect("server task");
        assert_eq!(got, (767, "1.21.1".to_string()));
    }

    #[tokio::test]
    async fn probe_rejects_peer_without_version() {
        let _guard = TEST_LOCK.lock().await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("from_std");
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let _ = conn::read_packet_async(&mut stream).await;
            let _ = conn::read_packet_async(&mut stream).await;
            let mut p = Vec::new();
            let _ = protocol::write_string(&mut p, r#"{"description":"no version here"}"#);
            let _ = conn::write_plain_packet_async(
                &mut stream,
                protocol_table::STATUS_CLIENTBOUND_RESPONSE,
                &p,
            )
            .await;
            let _ = stream.shutdown().await;
        });
        let err = probe_protocol_version(addr, "localhost").await.unwrap_err();
        handle.await.expect("server task");
        assert!(err.contains("no version"), "{err}");
    }

    #[tokio::test]
    async fn detect_caches_and_forget_forces_reprobe() {
        let _guard = TEST_LOCK.lock().await;
        forget_probed_versions();
        let (addr, handle) = spawn_status_server(776, "26.2");
        let got = detect_protocol_version(addr, "localhost").await.expect("detect");
        assert_eq!(got, (776, "26.2".to_string()));
        handle.await.expect("server task");

        // 不再拨号（地址已无监听），缓存命中。
        let cached = detect_protocol_version(addr, "localhost").await.expect("cached");
        assert_eq!(cached.0, 776);
        forget_probed_versions();
        assert!(detect_protocol_version(addr, "localhost").await.is_err(), "must reprobe");
    }

    #[tokio::test]
    async fn client_protocol_covers_configured_detected_unknown_fallback() {
        let _guard = TEST_LOCK.lock().await;
        forget_probed_versions();

        let configured = Config { protocol_version: 775, ..Config::default() };
        let version = configured.client_protocol(None).await.expect("configured");
        assert_eq!(version.number, 775);

        let (addr, handle) = spawn_status_server(767, "1.21.1");
        let detected = Config::default().client_protocol(Some(addr)).await.expect("detected");
        assert_eq!((detected.number, detected.name), (767, "1.21.1"));
        handle.await.expect("server task");

        let (addr, handle) = spawn_status_server(999, "999");
        let err = Config::default().client_protocol(Some(addr)).await.unwrap_err();
        handle.await.expect("server task");
        assert!(err.to_string().contains("not in the supported table"), "{err}");

        // 已关闭的随机端口探测失败 → 回退最新行。
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr")
        };
        let fallback = Config::default().client_protocol(Some(closed)).await.expect("fallback");
        assert_eq!(fallback.number, protocol_table::latest_protocol_version().number);
    }
}
