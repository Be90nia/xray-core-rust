//! `Blackhole dispatcher：把 `Handler` 接入
//! [`DispatchHandler`](xray_app_dispatcher::default::DispatchHandler)。`
//!
//! 对应 Go `proxy/blackhole/blackhole.go::Handler.Process(ctx, link, dialer)`。
//!
//! ## 行为
//!
//! 与拨号型 outbound（DialBridge）不同：blackhole **不拨号**，直接接管 link：
//! 1. 把预置 [`ResponseConfig`] 写到 `link.writer`（如果有）；写后 sleep 1s 让客户端读走。
//! 2. 持续 drain `link.reader` 直到 EOF / 出错 / 超时。
//!     - TCP：drain 到 EOF。
//!     - UDP：drain 60s 后退出（Go 行为：UDP 客户端可能持续重发，留时间排空）。
//!
//! [`DispatchHandler`]: xray_app_dispatcher::default::DispatchHandler

use std::{sync::Arc, time::Duration};

use xray_app_dispatcher::default::{DispatchHandler, PinFuture};
use xray_common::net::{destination::Destination, network::Network};
use xray_frame::PluginContext;
use xray_proto::xray::proxy::blackhole::Config;
use xray_transport::link::Link;

use crate::{
    BlackholeError,
    response::{ResponseConfig, get_internal_response},
};

/// 写完响应后让客户端读走的等待时间（与 Go `time.Sleep(time.Second)` 一致）。
const RESPONSE_SETTLE: Duration = Duration::from_secs(1);

/// UDP drain 空闲超时。Go `signal.CancelAfterInactivity` 是空闲计时器（30+dice.Roll(61)
/// 秒 = 30-90s）；Rust tokio 无内置 inactivity timer，固定上限取中位数 60s。
/// 客户端持续重发时按本上限退出（防单连接无限挂）。
const UDP_DRAIN: Duration = Duration::from_secs(60);

/// TCP drain 总生命周期上限（从 drain 循环开始计时）。Go `Process` 没有超时，靠
/// `common.Interrupt` defer 关 reader；Rust 用 `Duration::MAX` 与 Go 等价但永远不关
/// 易挂——折中给一个保守上限（5min 远超正常 EOF，又不至于真挂死）。客户端主动断 →
/// EOF → 立即返回；周期发包不刷新总 deadline。
const TCP_DRAIN_MAX: Duration = Duration::from_secs(300);
/// Blackhole 出站 handler，impl [`DispatchHandler`]。
///
/// 对应 Go `proxy/blackhole.Handler`。`tag` 由注册时给出，`response` 来自
/// [`Config`] 解析（None / Http403）。
pub struct BlackholeHandler {
    tag: String,
    response: ResponseConfig,
    /// L2 能力句柄（nn8os 2b：日志只经 ctx——坑约束 10）。Arc 形态随 dispatch
    /// future 'static 移交（仅克隆日志门面入 future）。
    ctx: Arc<PluginContext>,
}

impl BlackholeHandler {
    /// 从 protobuf [`Config`] 构造。
    ///
    /// 对应 Go `New(ctx, config)`。
    pub fn new(
        ctx: Arc<PluginContext>,
        tag: impl Into<String>,
        config: Config,
    ) -> Result<Self, BlackholeError> {
        Ok(Self { tag: tag.into(), response: get_internal_response(&config)?, ctx })
    }

    /// 用显式 [`ResponseConfig`] 构造（测试 / 上层 adapter 复用）。
    #[must_use]
    pub fn with_response(
        ctx: Arc<PluginContext>,
        tag: impl Into<String>,
        response: ResponseConfig,
    ) -> Self {
        Self { tag: tag.into(), response, ctx }
    }

    /// 暴露响应配置（测试用）。
    pub fn response(&self) -> ResponseConfig {
        self.response.clone()
    }
}

impl std::fmt::Debug for BlackholeHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlackholeHandler")
            .field("tag", &self.tag)
            .field("response", &self.response)
            .finish()
    }
}

impl DispatchHandler for BlackholeHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dispatch(&self, dest: &Destination, link: Link) -> PinFuture<()> {
        let response = self.response.clone();
        // edwo：TCP drain 上限封顶（之前 Duration::MAX 在客户端永不 EOF 时挂死）。
        // 5 分钟上限远超正常 EOF 时间；客户端主动断 / EOF 仍立即返回。
        let drain_timeout = if dest.network() == Network::UDP { UDP_DRAIN } else { TCP_DRAIN_MAX };
        let tag = self.tag.clone();
        // 任务内日志只持克隆门面（spawn/dispatch 的 future 不得借用 ctx）。
        let log = self.ctx.log().clone();
        Box::pin(async move {
            let mut writer = link.writer;
            let mut reader = link.reader;

            // 1. 写预置响应（若有）
            if !response.is_empty() {
                if let Err(e) = response.write_to(&mut writer).await {
                    log.warn(format!("blackhole write response tag={tag} error={e}"));
                }
                // bd lqvkk：写端可能套写聚合壳（socks/mixed 入站响应写端
                // AggWriter，预算 32KiB 攒批）——poll_write Ok ≠ 到 wire，
                // 响应积压须显式推净；下方 1s settle 只对写穿型 writer 有效，
                // drop 会把未下发积压一起丢掉（geoip:private block 403 不达
                // 客户端，integration_routing_geoip_private_blocks 实锤）。
                if let Err(e) = writer.flush_pending().await {
                    log.warn(format!("blackhole flush response tag={tag} error={e}"));
                }
                // ponytail: Go sleep 1s 让客户端把响应读走，再开始 drain
                tokio::time::sleep(RESPONSE_SETTLE).await;
            }
            drop(writer);

            // 2. drain reader（Go Process 里 buf.Copy(link.Reader, buf.Discard)）
            // 空.MultiBuffer 是本 crate 的 EOF 约定（readv.rs:289-292）——必须 break，
            // 否则 EOF 后每次立即 Ready 自旋拖垮调度（bd 8cry 实测整条 inbound 停摆）。
            // 单次 timeout 包住整个循环 = 总生命周期上限；每次 read 重置超时会让周期发包无限续命。
            let _ = tokio::time::timeout(drain_timeout, async {
                while let Ok(mb) = reader.read_multi_buffer().await {
                    if mb.is_empty() {
                        break;
                    }
                    // drain 一帧
                }
            })
            .await;
        })
    }
}

/// 构造 [`BlackholeHandler`] 的 `Arc<dyn DispatchHandler>`，便于直接注册到 ohm。
///
/// [`DispatchHandler`]: xray_app_dispatcher::default::DispatchHandler
pub fn make_blackhole_handler(
    ctx: Arc<PluginContext>,
    tag: impl Into<String>,
    config: Config,
) -> Result<Arc<dyn DispatchHandler>, BlackholeError> {
    Ok(Arc::new(BlackholeHandler::new(ctx, tag, config)?))
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    use xray_buf::{
        io::{self, Reader, Writer},
        multi::MultiBuffer,
    };
    use xray_common::net::{address::Address, port::Port};

    use super::*;

    /// 测试用 L2 句柄：for_plugin 配方（自持 scope + 独享审计环）。
    fn test_ctx() -> Arc<PluginContext> {
        Arc::new(PluginContext::for_plugin("blackhole"))
    }

    /// 周期性持续发帧的 reader（模拟永不关闭、持续发数据的对端）。
    struct PeriodicReader {
        period: Duration,
        frames: Arc<AtomicUsize>,
    }
    impl Reader for PeriodicReader {
        fn read_multi_buffer<'a>(
            &'a mut self,
        ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<MultiBuffer>> + Send + 'a>> {
            Box::pin(async move {
                tokio::time::sleep(self.period).await;
                self.frames.fetch_add(1, Ordering::Relaxed);
                let mut mb = MultiBuffer::new();
                mb.merge_bytes(b"x");
                Ok(mb)
            })
        }
    }

    /// 立即返回错误的 reader（模拟 EOF / 已关闭）。
    struct EofReader;
    impl Reader for EofReader {
        fn read_multi_buffer<'a>(
            &'a mut self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<MultiBuffer>> + Send + 'a>>
        {
            Box::pin(async { Err(io::Error::ReadError("eof".into())) })
        }
    }

    /// 计数所有写入字节数的 writer。
    struct CountingWriter(Arc<AtomicUsize>);
    impl Writer for CountingWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            mb: MultiBuffer,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>>
        {
            let n = mb.iter().map(|b| b.bytes().len()).sum::<usize>();
            self.0.fetch_add(n, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    }

    fn tcp_dest() -> Destination {
        Destination::new(Address::new_domain("example.com"), Port::new(443), Network::TCP)
    }

    // 虚拟时钟（start_paused）下运行：TCP_DRAIN_MAX=300s 在毫秒级墙钟内走完。
    #[allow(clippy::disallowed_methods, reason = "测试虚拟时钟耗时断言配套，非生产时钟取用")]
    #[tokio::test(start_paused = true)]
    async fn tcp_drain_timeout_is_total_lifetime_cap_not_per_read() {
        let frames = Arc::new(AtomicUsize::new(0));
        let handler = BlackholeHandler::with_response(test_ctx(), "bh", ResponseConfig::None);
        let link = Link::new(
            Box::new(PeriodicReader { period: Duration::from_secs(1), frames: frames.clone() }),
            Box::new(CountingWriter(Arc::new(AtomicUsize::new(0)))),
        );
        let start = tokio::time::Instant::now();
        let outcome = tokio::time::timeout(
            TCP_DRAIN_MAX + Duration::from_secs(120),
            handler.dispatch(&tcp_dest(), link),
        )
        .await;
        let elapsed = start.elapsed();
        assert!(
            outcome.is_ok(),
            "TCP drain 必须是总生命周期上限：周期发包不得刷新 deadline（虚拟时间 {:?} 仍未退出）",
            elapsed
        );
        assert!(frames.load(Ordering::Relaxed) > 1, "reader 应已周期发送多帧，证明不是单次读超时");
        assert!(
            elapsed >= TCP_DRAIN_MAX && elapsed <= TCP_DRAIN_MAX + Duration::from_secs(5),
            "drain 应在总上限 {:?} 处结束，实际 {:?}",
            TCP_DRAIN_MAX,
            elapsed
        );
    }

    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn none_response_with_eof_reader_returns_fast() {
        // None response → 不写、不 sleep；EOF reader → drain 立即 break
        let handler = BlackholeHandler::with_response(test_ctx(), "bh", ResponseConfig::None);
        let link =
            Link::new(Box::new(EofReader), Box::new(CountingWriter(Arc::new(AtomicUsize::new(0)))));
        let start = Instant::now();
        handler.dispatch(&tcp_dest(), link).await;
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "none response + EOF reader 应立即返回，实际 {:?}",
            start.elapsed()
        );
    }

    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn http_response_writes_403_and_settles_before_drain() {
        use crate::response::HTTP_403_RESPONSE;
        let handler = BlackholeHandler::with_response(test_ctx(), "bh", ResponseConfig::Http403);
        let counter = Arc::new(AtomicUsize::new(0));
        let link = Link::new(Box::new(EofReader), Box::new(CountingWriter(counter.clone())));
        let start = Instant::now();
        handler.dispatch(&tcp_dest(), link).await;
        assert_eq!(
            counter.load(Ordering::Relaxed),
            HTTP_403_RESPONSE.len(),
            "应写入完整 HTTP 403 响应"
        );
        assert!(
            start.elapsed() >= RESPONSE_SETTLE,
            "写完响应应 sleep RESPONSE_SETTLE，实际 {:?}",
            start.elapsed()
        );
    }

    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn udp_dest_eof_reader_still_returns_fast() {
        // UDP dest 用 60s 超时——但 EOF reader 立即 break，不等超时
        let handler = BlackholeHandler::with_response(test_ctx(), "bh", ResponseConfig::None);
        let dest =
            Destination::new(Address::new_domain("example.com"), Port::new(443), Network::UDP);
        let link =
            Link::new(Box::new(EofReader), Box::new(CountingWriter(Arc::new(AtomicUsize::new(0)))));
        let start = Instant::now();
        handler.dispatch(&dest, link).await;
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "EOF reader 即使 UDP 也应立即返回（drain 不等待超时）"
        );
    }

    #[test]
    fn new_from_config_accepts_none_response() {
        let config = Config { response: None };
        let h = BlackholeHandler::new(test_ctx(), "bh", config).unwrap();
        assert_eq!(h.tag(), "bh");
        assert_eq!(h.response(), ResponseConfig::None);
    }

    #[test]
    fn new_from_config_accepts_empty_type() {
        let config =
            Config { response: Some(crate::response::proto_response(String::new(), Vec::new())) };
        let h = BlackholeHandler::new(test_ctx(), "bh", config).unwrap();
        assert_eq!(h.response(), ResponseConfig::None);
    }

    #[test]
    fn new_from_config_accepts_http_response_type() {
        let config =
            Config { response: Some(crate::response::proto_response("http".into(), Vec::new())) };
        let h = BlackholeHandler::new(test_ctx(), "bh", config).unwrap();
        assert_eq!(h.response(), ResponseConfig::Http403);
    }

    #[test]
    fn new_rejects_unknown_response_type() {
        let config =
            Config { response: Some(crate::response::proto_response("bogus".into(), Vec::new())) };
        let r = BlackholeHandler::new(test_ctx(), "bh", config);
        assert!(matches!(r, Err(BlackholeError::UnknownResponseType(_))));
    }

    #[test]
    fn make_handler_returns_arc_dyn() {
        let config = Config { response: None };
        let h = make_blackhole_handler(test_ctx(), "test", config).unwrap();
        assert_eq!(h.tag(), "test");
    }

    #[test]
    fn debug_includes_tag_and_response() {
        let h = BlackholeHandler::with_response(test_ctx(), "bh", ResponseConfig::Http403);
        let s = format!("{h:?}");
        assert!(s.contains("bh"));
        assert!(s.contains("Http403"));
    }
}
