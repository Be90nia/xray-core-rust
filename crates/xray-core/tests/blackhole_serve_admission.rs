//! bd ry67f：arm scope 准入拒发 serve 任务时不得「零监听却报 serving」。
//!
//! 公开入口复现：blackhole 双端口入站 + `XRAY_FRAME_SCOPE_LIMITS=arm.max_tracked=1`。
//! 一条逻辑入站的各端口共享同一 arm scope ⇒ 首端口 serve 任务占掉唯一保留槽，
//! 次端口 serve 任务被 typed 拒发（TrackedFull）。修复前 `spawn_inbound_serve`
//! 把拒发折成 `None`，调用方仍拿到 JoinHandle 并计入 serving；修复后启动事务
//! fail-visible 拒启（Err），并回滚已起 listener（端口全部释放）。

use std::time::Duration;

use xray_conf::Config;
use xray_core::start_full;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arm_tracked_capacity_rejection_fails_startup_instead_of_serving() {
    // 进程级上限一次性读取（LazyLock）：必须在任何 scope 构造之前设置。本测试
    // 文件只有这一条用例 ⇒ 本进程内无并发竞态。
    // SAFETY: 测试进程内尚无其他线程读取环境变量。
    unsafe { std::env::set_var("XRAY_FRAME_SCOPE_LIMITS", "arm.max_tracked=1") };

    let ports = xray_common::testing::pick_free_ports(2).await;
    let cfg = Config::from_json_str(
        &serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "bh-in",
                "listen": "127.0.0.1",
                "port": [ports[0], ports[1]],
                "protocol": "blackhole",
                "settings": {"response": {"type": "http"}},
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        })
        .to_string(),
    )
    .expect("config json parses");
    let built = cfg.build().expect("config builds");

    let err = match start_full(&built).await {
        Ok((_instance, _ohm, handles)) => {
            panic!("容量拒发 serve 任务不得启动成功（零监听却报 {} 个 serving）", handles.len())
        },
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(msg.contains("serve task spawn rejected"), "错误须点名 serve 拒发面: {msg}");
    assert!(msg.contains("tracked capacity exhausted"), "错误须保留 typed 容量原因: {msg}");

    // 启动失败必须回滚：两个端口都不得再处于监听态（可重新 bind）。
    for port in ports {
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind(("127.0.0.1", port)),
        )
        .await
        .expect("bind 探测不得超时")
        .expect("启动失败后端口必须已释放");
    }
}
