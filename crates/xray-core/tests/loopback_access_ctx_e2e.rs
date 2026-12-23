//! GH #435 端到端：Loopback 重分发保留原始入站 access 上下文。
//!
//! 拓扑（经**真实** `DefaultDispatcher` 两跳）：
//! ```text
//! test ──dispatch_link(forced="loopback-out", access=origin)──▶ DefaultDispatcher
//!   ──▶ LoopbackHandler::dispatch_with_access（换 tag + SkipDNSResolve=true）
//!   ──▶ test sink ──▶ DefaultDispatcher.dispatch_link（无 forced tag）
//!   ──▶ CaptureDispatch（默认出站）：记录 access + 数据回环
//! ```
//!
//! 断言（对应 Go `proxy/loopback.Process` 浅拷贝 Inbound + 全新 Content）：
//! - `inbound_tag` 替换为回环目标 tag；
//! - `skip_dns_resolve = true`；
//! - `from`/`email`/`level`/`inbound_name` 原样保留（source-IP/user 路由、 per-user policy、access
//!   log 身份不再丢失）；
//! - 数据字节经两跳 dispatch 完整往返。

use std::{sync::Arc, time::Duration};

use xray_app_dispatcher::{
    AccessContext,
    default::{DefaultDispatcher, DispatchHandler, PinFuture, SimpleOhm, SniffingRequest},
};
use xray_buf::{
    io::{Reader, Writer},
    multi::MultiBuffer,
};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_proxy_loopback::{LoopbackError, LoopbackFuture, LoopbackHandler, LoopbackSink};
use xray_transport::link::Link;

/// 默认出站：记录 access + 回 "ok"（同 xray-core inbound.rs 测试桩形态）。
#[derive(Debug)]
struct CaptureDispatch {
    seen: Arc<parking_lot::Mutex<Vec<AccessContext>>>,
}

impl DispatchHandler for CaptureDispatch {
    fn tag(&self) -> &str {
        "capture-out"
    }

    fn dispatch(&self, _dest: &Destination, _link: Link) -> PinFuture<()> {
        Box::pin(async move {
            panic!("loopback e2e must route through dispatch_with_access");
        })
    }

    fn dispatch_with_access(
        &self,
        _dest: &Destination,
        link: Link,
        access: AccessContext,
    ) -> PinFuture<()> {
        self.seen.lock().push(access);
        Box::pin(async move {
            let Link { mut writer, mut reader } = link;
            let mut mb = MultiBuffer::new();
            mb.merge_bytes(b"ok");
            let _ = writer.write_multi_buffer(mb).await;
            loop {
                match reader.read_multi_buffer().await {
                    Ok(mb) if mb.is_empty() => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        })
    }
}

/// 生产 `DispatcherLoopbackSink` 的测试同型：原样下传 `dispatch_link`。
#[derive(Debug)]
struct TestLoopbackSink {
    dispatcher: Arc<DefaultDispatcher>,
}

impl LoopbackSink for TestLoopbackSink {
    fn dispatch_loopback(
        &self,
        destination: Destination,
        sniffing: SniffingRequest,
        link: Link,
        access: AccessContext,
    ) -> LoopbackFuture<Result<(), LoopbackError>> {
        match self.dispatcher.dispatch_link(&destination, link, &sniffing, Some(access), None) {
            Ok(()) => Box::pin(async { Ok(()) }),
            Err(e) => Box::pin(async move { Err(LoopbackError::DispatchFailed(e.to_string())) }),
        }
    }
}

#[tokio::test]
async fn loopback_redispatch_preserves_access_context_end_to_end() {
    let ohm = Arc::new(SimpleOhm::new());

    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let capture = Arc::new(CaptureDispatch { seen: Arc::clone(&seen) });
    ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);

    // dispatcher 先持有 ohm（SimpleOhm 表内可后置注册），再 Arc 化供 sink 回注——
    // 生产 functions.rs 同序（init 完成 → Arc → DispatcherLoopbackSink）。
    let mut dispatcher = DefaultDispatcher::new();
    dispatcher.ohm = Some(Arc::clone(&ohm) as Arc<dyn xray_app_dispatcher::OutboundHandlerManager>);
    let dispatcher = Arc::new(dispatcher);

    let sink = Arc::new(TestLoopbackSink { dispatcher: Arc::clone(&dispatcher) });
    let loopback = LoopbackHandler::with_inbound_tag("loopback-out", "target-in")
        .with_sink(sink as Arc<dyn LoopbackSink>);
    // 后置注册（生产 register_outbounds 在 dispatcher Arc 化后同款）。
    ohm.add("loopback-out", Arc::new(loopback) as Arc<dyn DispatchHandler>);

    // 原始入站 access：source/user/level 齐全（Go session.Inbound + AccessMessage）。
    let origin = AccessContext {
        from: "10.0.0.9:5555".to_string(),
        email: "lb-user@example.com".to_string(),
        inbound_tag: "client-in".to_string(),
        inbound_name: "vless".to_string(),
        level: 7,
        skip_dns_resolve: false,
        ..AccessContext::default()
    };

    let dest =
        Destination::new(Address::Domain("loopback.test".to_string()), Port::new(80), Network::TCP);
    let (up_r, mut up_w) = xray_buf::pipe::new();
    let (dn_r, dn_w) = xray_buf::pipe::new();
    let outbound = Link::new(Box::new(up_r), Box::new(dn_w));

    // 第一跳：forced tag = loopback-out（生产路由选中 loopback 出站的等价形态）。
    dispatcher
        .dispatch_link(
            &dest,
            outbound,
            &SniffingRequest::default(),
            Some(origin),
            Some("loopback-out"),
        )
        .expect("outer dispatch");

    // 上游写字节 → 经 loopback 两跳 → capture 读到；capture 回 "ok" → 读回。
    up_w.write_multi_buffer({
        let mut mb = MultiBuffer::new();
        mb.merge_bytes(b"ping-loopback");
        mb
    })
    .await
    .expect("write upstream");

    let captured = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(a) = seen.lock().first().cloned() {
                return a;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("capture 未在 5s 内收到重分发 access");

    // GH #435 ①：只换 inbound tag。
    assert_eq!(captured.inbound_tag, "target-in", "inbound tag 必须替换为回环目标");
    // GH #435 ②：Go content.SkipDNSResolve = true。
    assert!(captured.skip_dns_resolve, "重分发必须置 SkipDNSResolve");
    // 其余入站元数据原样保留。
    assert_eq!(captured.from, "10.0.0.9:5555", "源地址必须跨 loopback 保留");
    assert_eq!(captured.email, "lb-user@example.com", "认证用户必须跨 loopback 保留");
    assert_eq!(captured.level, 7, "per-user policy level 必须跨 loopback 保留");
    assert_eq!(captured.inbound_name, "vless", "入站协议名必须跨 loopback 保留");

    // 数据面完整往返。
    let mut down = dn_r;
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), down.read_multi_buffer())
        .await
        .expect("response within 5s")
        .expect("read response");
    for buffer in read.iter() {
        got.extend_from_slice(buffer.bytes());
    }
    assert_eq!(got, b"ok".to_vec(), "回环后默认出站响应必须回到上游");
}
