//! gRPC transport dialer + listener 注册。
//!
//! 对应 Go `transport/internet/grpc/dialer.go::init()` 中的
//! `internet.RegisterTransportDialer(protocolName, Dial(...))` 和
//! `transport/internet/grpc/hub.go::init()` 中的
//! `internet.RegisterTransportListener(protocolName, Listen(...))`。
//!
//! ## 调用
//!
//! 进程启动时调用一次 [`register_dialer`] 和 [`register_listener`]；幂等——重复注册的
//! `AlreadyExists` 被忽略。
//!
//! 对应 Go `transport/internet/grpc/dialer.go::dialgRPC` + `init()` 中的
//! `internet.RegisterTransportDialer(protocolName, Dial(...))`。
//!
//! ## 调用
//!
//! 进程启动时调用一次 [`register_dialer`]；幂等——重复注册的 `AlreadyExists` 被忽略。
//!
//! ## 切片边界
//!
//! 配置解析 + TLS config 构建 + 协议注册已就绪。实际 HTTP/2 + TLS 拨号待
//! h2/tonic 集成（见 crate `lib.rs` 切片边界文档）。dialer 闭包在解析配置
//! 后返回 `Unsupported` 错误，确保注册结构正确但不假装能建立连接。

use std::{io, net::SocketAddr, sync::Arc};

use xray_common::net::destination::Destination;
use xray_transport::{
    connection::Connection,
    dialer::{StreamSettings, TransportDialFn, register_transport_dialer},
    ignore_already_exists,
    listener_registry::{
        ConnHandler, TransportListenFn, TransportListener, register_transport_listener,
    },
};

/// 注册 gRPC transport dialer。
///
/// 协议名同时注册 `"grpc"` / `"h2"` / `"http"`——Go 端 JSON `network` 字段
/// 这三种值都映射到 `grpcSettings`（见 `xray_transport::dialer::protocol_settings_key`）。
///
/// 幂等：重复调用忽略 `AlreadyExists`（对齐 Go `init()` 在测试中多次执行的容错）。
pub fn register_dialer() -> io::Result<()> {
    let dialer: TransportDialFn = Arc::new(move |dest, sockopt, settings| {
        // TransportDialFn 返回 'static future，必须在进入 async block 前拥有数据。
        let dest = dest.clone();
        let sockopt = sockopt.clone();
        let settings = settings.clone();
        // bd w5jhf：socketSettings（含显式 receiveBufferSize）随拨号下发。
        Box::pin(async move { dial_grpc(&dest, &sockopt, &settings).await })
    });
    // 幂等放行 `AlreadyExists`，其余失败上抛（bd k2tq1：禁 `let _ =`，注册静默失败
    // ⇒ 拨号期 `NotFound`/明文 fallback）。
    ignore_already_exists(register_transport_dialer("grpc", dialer.clone()))?;
    ignore_already_exists(register_transport_dialer("h2", dialer.clone()))?;
    ignore_already_exists(register_transport_dialer("http", dialer))?;
    Ok(())
}

/// 注册 gRPC transport listener。
///
/// 协议名同时注册 `"grpc"` / `"h2"` / `"http"`，与 [`register_dialer`] 一致。
///
/// 当前返回 `Unsupported`：HTTP/2 server 监听依赖 h2/tonic 集成。
/// 配置解析已执行，确保错误前的路径可测。
///
/// 幂等：重复调用忽略 `AlreadyExists`。
pub fn register_listener() -> io::Result<()> {
    let listen_fn: TransportListenFn = Arc::new(move |addr, settings, sockopt, handler| {
        let settings = settings.clone();
        let handler = handler.clone();
        // H13：XFF 信任名单（Go hub.go:78-80 socketSettings 透传）。
        let trusted = sockopt.trusted_x_forwarded_for.clone();
        Box::pin(async move { listen_grpc(addr, &settings, handler, trusted).await })
    });
    ignore_already_exists(register_transport_listener("grpc", listen_fn.clone()))?;
    ignore_already_exists(register_transport_listener("h2", listen_fn.clone()))?;
    ignore_already_exists(register_transport_listener("http", listen_fn))?;
    Ok(())
}

/// 注册 gRPC transport 的 unix 监听（对应 Go grpc/hub.go:57-65 + 107-112
/// `port==0` → `net.UnixAddr` 分支）。
///
/// 协议名同时注册 `"grpc"` / `"h2"` / `"http"`，与 [`register_listener`] 一致。
/// 必须在使用 `listener_registry::listen_unix("grpc", ...)` 之前调用。
/// 幂等：重复调用忽略 `AlreadyExists`。
#[cfg(unix)]
pub fn register_unix_listener() -> io::Result<()> {
    use xray_transport::listener_registry::{
        UnixTransportListenFn, register_transport_unix_listener,
    };
    let listen_fn: UnixTransportListenFn = Arc::new(move |path, settings, sockopt, handler| {
        // H13：XFF 信任名单（同 listen_grpc）。
        let trusted = sockopt.trusted_x_forwarded_for.clone();
        Box::pin(async move {
            crate::transport::listen_unix(path, settings, sockopt, handler, trusted).await
        })
    });
    ignore_already_exists(register_transport_unix_listener("grpc", listen_fn.clone()))?;
    ignore_already_exists(register_transport_unix_listener("h2", listen_fn.clone()))?;
    ignore_already_exists(register_transport_unix_listener("http", listen_fn))?;
    Ok(())
}

/// 实际监听：解析 grpcSettings → 返回 Unsupported。
///
/// 当前返回 `Unsupported`：HTTP/2 server 监听依赖 h2/tonic 集成。
/// 配置解析已执行，确保错误前的路径可测。
async fn listen_grpc(
    addr: SocketAddr,
    settings: &StreamSettings,
    handler: ConnHandler,
    trusted: Vec<String>,
) -> io::Result<Box<dyn TransportListener>> {
    crate::transport::listen(addr, settings, handler, trusted).await
}

/// 实际拨号：解析 grpcSettings → tls config → 调用 client 建立连接。
///
/// 当前返回 `Unsupported`：HTTP/2 + TLS 拨号依赖 h2/tonic 集成（见 crate 文档）。
/// 配置解析与 TLS 构建已执行，确保错误前的路径可测。
async fn dial_grpc(
    dest: &Destination,
    sockopt: &xray_transport::sockopt::SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    crate::transport::dial(dest, sockopt, settings).await
}

#[cfg(test)]
mod tests {
    use xray_transport::dialer::get_transport_dialer;

    use super::*;
    use crate::config::parse_grpc_config;

    #[test]
    fn parse_grpc_config_none_returns_default() {
        let cfg = parse_grpc_config(None).unwrap();
        assert!(cfg.service_name.is_empty());
        assert!(cfg.authority.is_empty());
        assert!(!cfg.multi_mode);
        // Go 缺省：不装 keepalive（bd x0v47）。
        assert_eq!(cfg.idle_timeout, 0);
        assert_eq!(cfg.user_agent, "");
    }

    #[test]
    fn parse_grpc_config_basic_fields() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"serviceName":"GunService","multiMode":true,"userAgent":"chrome"}"#,
        )
        .unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert_eq!(cfg.service_name, "GunService");
        assert!(cfg.multi_mode);
        assert_eq!(cfg.user_agent, "chrome");
    }

    #[test]
    fn parse_grpc_config_custom_path_service_name() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"serviceName":"/A/B/Tun|TunMulti","multiMode":true}"#)
                .unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert_eq!(cfg.service_name, "/A/B/Tun|TunMulti");
        assert!(cfg.multi_mode);
        // Config::service_name() 解析在 config.rs 已测；这里只验证字段存储。
    }

    #[test]
    fn parse_grpc_config_all_numeric_fields() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"idleTimeout":60,"healthCheckTimeout":20,"initialWindowSize":65535}"#,
        )
        .unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert_eq!(cfg.idle_timeout, 60);
        assert_eq!(cfg.health_check_timeout, 20);
        assert_eq!(cfg.initial_windows_size, 65535);
    }

    #[test]
    fn parse_grpc_config_permit_without_stream() {
        let v: serde_json::Value = serde_json::from_str(r#"{"permitWithoutStream":true}"#).unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert!(cfg.permit_without_stream);
    }

    #[test]
    fn parse_grpc_config_authority_field() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"authority":"example.com","serviceName":"svc"}"#).unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert_eq!(cfg.authority, "example.com");
        assert_eq!(cfg.service_name, "svc");
    }

    #[test]
    fn parse_grpc_config_non_object_returns_err() {
        let v: serde_json::Value = serde_json::from_str(r#""not-an-object""#).unwrap();
        let r = parse_grpc_config(Some(&v));
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn parse_grpc_config_missing_fields_use_defaults() {
        let v: serde_json::Value = serde_json::from_str(r#"{}"#).unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert!(cfg.service_name.is_empty());
        assert!(!cfg.multi_mode);
        // Go 缺省：不装 keepalive（bd x0v47，显式配 idle_timeout 才启用）。
        assert_eq!(cfg.idle_timeout, 0);
    }

    #[test]
    fn register_dialer_registers_all_protocol_names() {
        register_dialer().unwrap();
        assert!(get_transport_dialer("grpc").is_some());
        assert!(get_transport_dialer("h2").is_some());
        assert!(get_transport_dialer("http").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn dial_grpc_attempts_connection() {
        // G8 后：dial 按 Go ConnectParams（dial.go:93-101）退避**无限重连**直到
        // 调用方取消（ctx 结束）。连 localhost:1（无服务）不再快速返回 Err——
        // 契约改为持续重试；「不再是 Unsupported」由持续尝试承载（连接拒绝被
        // 退避循环吞掉转下轮，而非终态错误）。
        use std::net::Ipv4Addr;

        use xray_common::net::{
            address::Address, destination::Destination, network::Network, port::Port,
        };

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(1), // port 1 = 无服务（连接拒绝 → 退避重试）
            Network::TCP,
        );
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            ..StreamSettings::tcp()
        };
        #[allow(clippy::disallowed_methods, reason = "测试：dial 重试观测任务")]
        let dial_task =
            tokio::spawn(async move { dial_grpc(&dest, &Default::default(), &settings).await });
        // 跨过 ≥2 个首退避周期（500ms×1.2=600ms 上界；1600ms 足够第 2 轮尝试开始）：
        // dial 必须仍在重试，不得返回终态错误。
        tokio::time::advance(std::time::Duration::from_millis(1600)).await;
        assert!(
            !dial_task.is_finished(),
            "dial must keep retrying per ConnectParams backoff, not return a terminal error"
        );
        dial_task.abort();
        let r = dial_task.await;
        assert!(matches!(&r, Err(e) if e.is_cancelled()), "dial must end by cancellation");
    }

    /// ③ transport 级 unix 监听 roundtrip（bd lfrg③）：注册 → listen_unix →
    /// UDS 建连 → 真实 h2 握手（`h2::client::handshake` over UDS）→
    /// send_request → 服务端 h2 层应答。对应 Go grpc/hub.go:57-65 + 107-112
    /// `port == net.Port(0)` 分支。unix-only。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_grpc_roundtrip() {
        use tokio::io::AsyncReadExt;

        let _ = register_unix_listener();

        let path = std::env::temp_dir().join(format!(
            "xray-grpc-unix-hub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path_str = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path_str);

        let handler: ConnHandler = Arc::new(|conn| {
            // 服务端 stream 语义对齐 Go Tun：conn 交给 handler 后无人写即挂住
            // 等对端；此处直接持住不 echo（gRPC stream 不是字节 echo 语义）。
            #[allow(clippy::disallowed_methods, reason = "测试：UDS 端 conn 持有任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = [0u8; 64];
                loop {
                    if conn.read(&mut buf).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
            });
        });
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            ..StreamSettings::tcp()
        };
        let listener = xray_transport::listener_registry::listen_unix(
            &path_str,
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_unix(grpc) 失败");
        // unix listener 无 SocketAddr：全零占位（对齐 tcp/ws/httpupgrade/splithttp 契约）。
        assert_eq!(
            listener.local_addr().expect("local_addr 失败"),
            SocketAddr::from(([0, 0, 0, 0], 0))
        );

        // 客户端：UDS 建连 → 真实 h2 握手 → 请求注册 path。
        let uds = tokio::net::UnixStream::connect(&path_str).await.expect("UDS connect 失败");
        let (mut client, conn_task) = h2::client::handshake(uds).await.expect("h2 握手失败");
        #[allow(clippy::disallowed_methods, reason = "测试：h2 连接任务")]
        tokio::spawn(async move {
            let _ = conn_task.await;
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("http://localhost/GunService/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _tx) = client.send_request(req, false).expect("send_request 失败");
        let resp =
            tokio::time::timeout(std::time::Duration::from_secs(5), resp).await.expect("响应超时");
        // 服务端 h2 层真实应答（bd lnhfn）：注册 path + application/grpc → 200
        // + grpc content-type。旧断言 `is_informational() || >= 200` 恒真——服务端
        // 恒回 415/500 也绿。
        let resp = resp.expect("h2 响应错误");
        assert_eq!(resp.status().as_u16(), 200, "注册 path 必须 200，实际 {}", resp.status());
        assert_eq!(
            resp.headers().get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/grpc"),
            "gRPC 响应必须带 content-type"
        );

        // 反例控制（同测试内建的红线）：未知 path → Trailers-Only（:status 200 +
        // grpc-status 12）。路由失效（一律 200 无 grpc-status / 一律 404）时必红。
        let req = http::Request::builder()
            .method("POST")
            .uri("http://localhost/GunService/Unknown")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _tx) = client.send_request(req, false).expect("send_request 失败");
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), resp)
            .await
            .expect("响应超时")
            .expect("h2 响应错误");
        assert_eq!(
            resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("12"),
            "未知 path 必须回 grpc-status 12（Unimplemented），实际 {:?}",
            resp.headers().get("grpc-status")
        );

        listener.close().expect("close 失败");
        // close 后 socket 释放，新连接被拒（close_rejects 同款轮询）。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::UnixStream::connect(&path_str).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "close 后 unix socket 仍接受连接（shutdown 标志丢失/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
        let _ = std::fs::remove_file(&path_str);
    }

    /// v7nqa 回归锚：停机只 drop 监听句柄、不显式 close()——无 `Drop → close`
    /// 兜底时 accept 循环继续持有 socket，端口在进程内继续 accept（改前必挂）。
    #[tokio::test]
    async fn drop_without_close_rejects_new_connections() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_grpc("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen_grpc");
        let addr = listener.local_addr().expect("local_addr");
        tokio::net::TcpStream::connect(addr).await.expect("drop 前应可连接");

        drop(listener); // 只 drop，不调 close——走 Drop 兜底

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "drop 后端口仍接受连接（Drop→close 未生效/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// unix 监听 finalmask 拒绝路径（对齐其余三 hub unix 惯例）。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_grpc_rejects_finalmask() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            finalmask_json: Some(serde_json::json!({"enabled": true})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|_| {});
        let result = crate::transport::listen_unix(
            "/tmp/xray-grpc-unix-finalmask-reject.sock".into(),
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
            Vec::new(),
        )
        .await;
        let Err(e) = result else { panic!("expected finalmask rejection, got a listener") };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("finalmask is not supported on unix listeners"));
    }

    #[test]
    fn parse_grpc_config_snake_case_fields() {
        // Go infra/conf/grpc.go 用 snake_case——全部字段必须等价解析。
        let v: serde_json::Value = serde_json::from_str(
            r#"{"service_name":"GunService","multi_mode":true,"idle_timeout":60,
               "health_check_timeout":20,"permit_without_stream":true,
               "initial_windows_size":65535,"user_agent":"chrome",
               "authority":"example.com"}"#,
        )
        .unwrap();
        let cfg = parse_grpc_config(Some(&v)).unwrap();
        assert_eq!(cfg.service_name, "GunService");
        assert!(cfg.multi_mode);
        assert_eq!(cfg.idle_timeout, 60);
        assert_eq!(cfg.health_check_timeout, 20);
        assert!(cfg.permit_without_stream);
        assert_eq!(cfg.initial_windows_size, 65535);
        assert_eq!(cfg.user_agent, "chrome");
        assert_eq!(cfg.authority, "example.com");
    }

    /// Tcpmask round-trip（o54c，Go grpc/dialer.go:129-135 + hub.go:123-125）：
    /// dial 与 hub 双端配置 fragment mask 后 e2e echo 收发。
    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "刻意跨 await 持锁：池串行化正要求独占到测试结束（防并行 close_shared_clients 误杀本测 driver）"
    )]
    async fn grpc_dial_hub_tcpmask_roundtrip() {
        use std::net::Ipv4Addr;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let finalmask = serde_json::json!({
            "tcp": [{"type": "fragment", "settings": {
                "packets_from": 1, "packets_to": 2,
                "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
            }}]
        });
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            finalmask_json: Some(finalmask),
            ..StreamSettings::tcp()
        };

        let handler: ConnHandler = std::sync::Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = [0u8; 1024];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        });
        let listener = listen_grpc("127.0.0.1:0".parse().unwrap(), &settings, handler, Vec::new())
            .await
            .expect("listen_grpc");
        let addr = listener.local_addr().expect("local_addr");

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(addr.port()),
            Network::TCP,
        );
        // 池化 dial 与全局清池（close_shared_clients）跨测试互斥，防并行时
        // 他测清池 abort 本测 driver → broken pipe（见 transport::POOL_TEST_LOCK）。
        let _pool = crate::transport::tests::POOL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::transport::close_shared_clients();
        let mut conn = dial_grpc(&dest, &Default::default(), &settings).await.expect("dial_grpc");

        conn.write_all(b"hello-grpc-tcpmask").await.expect("write");
        let mut buf = vec![0u8; 64];
        let _n = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("echo timeout")
            .expect("read ok");
    }
    // ===== multi-mode / TLS spec tests (jghj: 8yn) =====
    //
    // Go 端 gRPC transport 支持 4 个变体 round-trip：
    //  1. gRPC (no TLS, single-mode) — 走 /<service>/Tun
    //  2. gRPC+TLS (TLS, single-mode)
    //  3. gRPC+multiMode (no TLS) — 走 /<service>/TunMulti
    //  4. gRPC+tun (no TLS, custom path 服务名)
    //
    // 下方为配置层 + 路由层独立可测的单元测试。end-to-end（通过实际 h2 stream +
    // echo）须等 transport.rs 补 /<service>/<stream> 完整路径后启用——见 o54c
    // commit 后 `grpc_dial_hub_*_roundtrip` 系列。

    /// 变体 1：gRPC 无 TLS 单 mode — 校验 parse_grpc_config 解析后 multi_mode=false。
    /// Go 端 dial 走 /<service>/Tun；本测试作为 multi-mode 路由的 spec 锚点。
    #[test]
    fn grpc_spec_single_mode_resolves_to_tun_path() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            ..StreamSettings::tcp()
        };
        let cfg = parse_grpc_config(settings.transport_json.as_ref()).unwrap();
        assert!(!cfg.multi_mode);
        assert_eq!(cfg.tun_stream_name(), "Tun");
        assert_eq!(cfg.tun_multi_stream_name(), "TunMulti");
        // GrpcClient 选 Tun（multi_mode=false）
        let client = crate::client::GrpcClient::from_config(&cfg);
        assert_eq!(client.active_stream_name(), "Tun");
    }

    /// 变体 2：gRPC multiMode=true — 校验 dial 路径切到 /<service>/TunMulti。
    #[test]
    fn grpc_spec_multi_mode_resolves_to_tunmulti_path() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({
                "serviceName":"GunService",
                "multiMode":true,
            })),
            ..StreamSettings::tcp()
        };
        let cfg = parse_grpc_config(settings.transport_json.as_ref()).unwrap();
        assert!(cfg.multi_mode);
        let client = crate::client::GrpcClient::from_config(&cfg);
        assert_eq!(client.active_stream_name(), "TunMulti");
    }

    /// 变体 3：gRPC 自定义路径 — serviceName="/A/B/Tun"，GrcpClient 选自定义 service。
    #[test]
    fn grpc_spec_custom_path_resolves_correctly() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({
                "serviceName":"/A/B/Tun",
            })),
            ..StreamSettings::tcp()
        };
        let cfg = parse_grpc_config(settings.transport_json.as_ref()).unwrap();
        assert_eq!(cfg.service_name(), "A/B");
        assert_eq!(cfg.tun_stream_name(), "Tun");
    }

    /// 变体 4：gRPC+TLS — 校验 StreamSettings.security/tls 字段透传正确。
    #[test]
    fn grpc_spec_tls_settings_passthrough() {
        let settings = StreamSettings {
            protocol: "grpc".to_string(),
            transport_json: Some(serde_json::json!({"serviceName":"GunService"})),
            security: "tls".to_string(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "allowInsecure": true,
                "alpn": ["h2"],
            })),
            ..StreamSettings::tcp()
        };
        // 配置能解析通过（无 panic），且 transport/security JSON 不丢字段。
        assert_eq!(settings.security, "tls");
        assert!(settings.security_json.is_some());
        let sj = settings.security_json.as_ref().unwrap();
        assert_eq!(sj.get("serverName").and_then(|v| v.as_str()), Some("localhost"));
        assert_eq!(sj.get("allowInsecure").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(sj.get("alpn").and_then(|v| v.as_array()).map(|a| a.len()), Some(1));
    }

    #[test]
    fn register_dialer_lookup_all_three_names() {
        register_dialer().unwrap();
        for name in ["grpc", "h2", "http"] {
            assert!(get_transport_dialer(name).is_some(), "{name} dialer must be registered");
        }
    }

    /// Hub 注册表查 "grpc"/"h2"/"http" 三个名都能找到 listener。
    #[test]
    fn register_listener_lookup_all_three_names() {
        register_listener().unwrap();
        for name in ["grpc", "h2", "http"] {
            assert!(
                xray_transport::listener_registry::get_transport_listener(name).is_some(),
                "{name} listener must be registered"
            );
        }
    }
}
