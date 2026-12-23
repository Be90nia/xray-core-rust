//! naive DialFn 构造（与其它 outbound `make_*_dial_fn` 模式一致）。

use std::sync::Arc;

use xray_app_dispatcher::default::{DialFn, PinFuture};
use xray_common::net::destination::Destination;
use xray_transport::sockopt::SocketOptions;

use crate::{dial::NaiveH2Pool, uri::NaiveConfig};

/// 构造 naive 拨号闭包：`dest`（最终目标）→ 经 naive 隧道建立的连接。
///
/// 一个出站 handler 一个 `NaiveH2Pool`：该 handler 的全部隧道多路复用到同一
/// 条 h2 连接（不同 handler 的凭据/TLS/sockopt 各自成池，互不共享）；闭包随
/// handler 关闭被 drop 时池连带 abort driver 并释放 socket。
///
/// `sockopt` = 出站 `streamSettings.sockopt`，原样带到 server TCP 拨号
/// （GH #728；与 vless/anytls 等经 `dial_system` 的形态一致）。
pub fn make_naive_dial_fn(config: NaiveConfig, sockopt: SocketOptions) -> DialFn {
    let pool = Arc::new(NaiveH2Pool::new());
    Arc::new(move |dest: &Destination| {
        let config = config.clone();
        let sockopt = sockopt.clone();
        let pool = Arc::clone(&pool);
        let target_host = dest.address().to_string();
        let target_port = dest.port().value();
        Box::pin(async move { pool.dial(&config, &target_host, target_port, &sockopt).await })
            as PinFuture<Result<Box<dyn xray_transport::connection::Connection>, String>>
    })
}
