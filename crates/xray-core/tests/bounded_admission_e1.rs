//! E1 真实路径（#744 / bd 34nb2）：`arm.max_concurrency=1` + `conn.max_concurrency=1`。
//!
//! 生产主路 `Config::build()` → `start_full` 起 socks 入站：serve 任务占掉唯一
//! arm 并发许可；每连接任务经 `PluginContext::spawn_conn` 落 conn 域（独立
//! `FxScope`，conn 并发=1）。旧形态（每连接任务走 arm `spawn`）会在 arm 许可被
//! serve 任务占满时永排队 ⇒ 握手超时。本用例断言 SOCKS5 握手在窗口内完成，
//! 且多次连接均可服务。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_conf::Config;
use xray_core::start_full;

const CASE_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arm_and_conn_max_concurrency_one_serves_socks_handshake() {
    // 进程级上限一次性读取（LazyLock）：必须在任何 scope 构造之前设置。本文件
    // 只有这一条用例 ⇒ 本进程内无并发竞态。
    // SAFETY: 测试进程内尚无其他线程读取环境变量。
    unsafe {
        std::env::set_var("XRAY_FRAME_SCOPE_LIMITS", "arm.max_concurrency=1,conn.max_concurrency=1")
    };

    let port = xray_common::testing::pick_free_ports(1).await[0];
    let cfg = Config::from_json_str(
        &serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {}
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]
        })
        .to_string(),
    )
    .expect("config json parses");
    let built = cfg.build().expect("config builds");
    let (instance, _ohm, handles) = start_full(&built).await.expect("socks inbound starts");

    for attempt in 0..3 {
        let mut conn =
            tokio::time::timeout(CASE_TIMEOUT, tokio::net::TcpStream::connect(("127.0.0.1", port)))
                .await
                .expect("connect timeout")
                .expect("socks inbound must accept");
        // SOCKS5 no-auth greeting.
        conn.write_all(&[0x05, 0x01, 0x00]).await.expect("write greeting");
        let mut resp = [0u8; 2];
        tokio::time::timeout(CASE_TIMEOUT, conn.read_exact(&mut resp))
            .await
            .unwrap_or_else(|_| {
                panic!("attempt {attempt}: per-connection task starved (arm limit must not block conn scope)")
            })
            .expect("read greeting reply");
        assert_eq!(resp, [0x05, 0x00], "SOCKS5 no-auth must be negotiated");
        drop(conn);
    }

    instance.shutdown_token().cancel();
    for handle in handles {
        tokio::time::timeout(CASE_TIMEOUT, handle)
            .await
            .expect("serve task must end on shutdown")
            .expect("serve task must not panic");
    }
}
