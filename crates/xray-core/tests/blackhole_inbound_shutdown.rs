//! blackhole inbound 停机接线取证（bd efnk4 / GH #698）。
//!
//! 生产主路：`Config::build()` → `start_full`（与默认可执行文件同源）→
//! `build_blackhole_inbound` → `spawn_inbound_serve`。本用例断言：
//!
//! 1. **运行期真监听**：连得上，且按 `response.type=http` 回写；
//! 2. **停机释放端口**：token cancel（`Instance::close` 的第一动作）+ serve 任务 join
//!    之后，旧端口必须拒连——accept 环没被停住时这里会连上。
//!
//! 判别口径：本用例断言生产**停机收据**——serve 任务 join 后端口必须已释放（accept
//! 环若继续持有 listener，这里会连上）。接线的「close 真被执行」另由探针取证（见
//! `reports/impl-efnk4.md` §4）：退回 `pending()` 占位时 close 不再由本任务执行，
//! 端口只能靠 drop-abort 兜底，本用例未必红，故不拿它当接线细节的判别器。

use std::time::Duration;

use tokio::{io::AsyncReadExt, net::TcpStream};
use xray_conf::Config;
use xray_core::start_full;

const CASE_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blackhole_inbound_shutdown_closes_listener() {
    let port = xray_common::testing::pick_free_ports(1).await[0];
    let cfg = Config::from_json_str(
        &serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "bh-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "blackhole",
                "settings": {"response": {"type": "http"}},
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        })
        .to_string(),
    )
    .expect("config json parses");
    let built = cfg.build().expect("config builds");
    let (instance, _ohm, handles) = start_full(&built).await.expect("blackhole inbound starts");

    // ① 运行期真监听 + 响应配置生效。
    let mut conn = tokio::time::timeout(CASE_TIMEOUT, TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("运行期 connect 超时")
        .expect("运行期必须可连");
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(CASE_TIMEOUT, conn.read(&mut buf))
        .await
        .expect("运行期 read 超时")
        .expect("读响应");
    assert!(n > 0, "http 响应配置必须回写");
    drop(conn);

    // ② 停机：token cancel → 全部 inbound serve 任务结束 → 端口释放。
    instance.shutdown_token().cancel();
    for handle in handles {
        tokio::time::timeout(CASE_TIMEOUT, handle)
            .await
            .expect("inbound serve 任务必须在停机窗口内结束")
            .expect("serve 任务不得 panic");
    }
    // serve 任务结束即「停机收据」：accept 环已结束、listener 已释放 ⇒ 这里直接
    // 断言拒连（不再轮询）。生产接线把 handler.close() 放在取消壳令牌之前，
    // listener 真泄漏时此处必红。
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "停机后旧端口必须拒连（能连上 = accept 环与 listener 仍在跑）"
    );
}
