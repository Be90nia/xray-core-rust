//! bd xahsj：UDP 建派发会话失败必须**默认可见**（warn 留痕），不得静默 break。
//!
//! 触发路径：进程级 UDP dispatch 会话上限写成 1 → 先占住唯一槽位 → SS UDP relay
//! 首包 `send_packet` 的懒建链超限 → `ss_udp_client_relay` 打 warn 并以错误本体
//! （`udp dispatch sessions exceeded 1`）+ 协议 + 客户端地址留痕。
//!
//! 本文件只有一个测试 ⇒ **独占进程**（同 `udp_session_cap.rs` 的理由）：生效会话
//! 上限与存活会话数都是进程级全局（`EFFECTIVE_MAX_UDP_SESSIONS` / `LIVE_SESSIONS`），
//! 同进程内并行测试会互相干扰。独占进程也让线程局部日志捕获天然确定。

use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::net::UdpSocket;
use xray_app_dispatcher::{
    DispatchHandler, UdpDispatchSession, default::PinFuture, udp_session::MAX_UDP_SESSIONS,
};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_proxy_ss::{
    CipherType as SsCipherType, SsInbound, config::MemoryAccount as SsAccount,
    protocol::encode_udp_packet,
};
use xray_transport::link::Link;

/// WARN 级捕获（形态取自 `inbound.rs::dispatch_link_failure_warns_with_tag_and_reason`）。
#[derive(Clone, Default)]
struct WarnCapture(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for WarnCapture {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.level() <= &tracing::Level::WARN
    }

    fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Fmt(String);
        impl tracing::field::Visit for Fmt {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.push_str(&format!("{}={value} ", field.name()));
            }

            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={value:?} ", field.name()));
            }
        }
        let mut v = Fmt(String::new());
        event.record(&mut v);
        self.0.lock().expect("capture lock").push(v.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// handler 必须**留活** dispatch link（duplex 读半边）：一旦释放，写半边
/// broken pipe，占位会话的 `send_packet` 会误报失败。
#[derive(Debug, Default)]
struct HoldLink {
    link: Mutex<Option<Link>>,
}

impl DispatchHandler for HoldLink {
    fn tag(&self) -> &str {
        "xahsj-hold"
    }

    fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
        *self.link.lock().expect("link slot lock") = Some(link);
        Box::pin(async {})
    }
}

/// 生效会话上限还原（`set_*` 夹到 1、写不回「未写入」→ 按实现硬顶写回）。
struct RestoreUdpCap(Option<usize>);

impl Drop for RestoreUdpCap {
    fn drop(&mut self) {
        xray_frame::budget::plan::set_effective_max_udp_sessions(
            self.0.unwrap_or(MAX_UDP_SESSIONS),
        );
    }
}

#[tokio::test]
async fn ss_udp_establish_failure_is_logged() {
    // 生效上限 = 1：先占住唯一槽位，relay 的首包建链必超限。
    let previous = xray_frame::budget::plan::effective_max_udp_sessions();
    assert_eq!(
        xray_frame::budget::plan::set_effective_max_udp_sessions(1),
        1,
        "写 1 必须原样生效（执行点读同一份值）"
    );
    let _restore = RestoreUdpCap(previous);

    let dest = Destination::new(Address::IPv4(Ipv4Addr::LOCALHOST), Port::new(53), Network::UDP);
    let mut holder = UdpDispatchSession::new(Arc::new(HoldLink::default()));
    holder.send_packet(&dest, b"hold").await.expect("占位会话必须建立成功");

    let account = SsAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
        password: "xahsj-udp-pass".into(),
        cipher_type: SsCipherType::Aes128Gcm.as_i32(),
        iv_check: false,
    })
    .expect("ss account");
    let ib = Arc::new(SsInbound::new(account.clone(), "u@xahsj"));
    let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
    let relay_addr = relay.local_addr().expect("relay addr");
    let handler: Arc<dyn DispatchHandler> = Arc::new(HoldLink::default());

    // current_thread runtime + 线程局部捕获：serve/relay 任务都在本线程轮询。
    let capture = WarnCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let serve = xray_core::inbound::serve_ss_udp(
        Arc::new(relay),
        Arc::clone(&ib),
        handler,
        Arc::new(xray_frame::PluginContext::for_plugin("shadowsocks")),
    );
    // pin：select 只借用，serve 不被丢弃（否则重复包无人接收，断言失去意义）。
    tokio::pin!(serve);

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let client_addr = client.local_addr().expect("client addr");
    let packet = encode_udp_packet(&account, &Address::IPv4(Ipv4Addr::LOCALHOST), 53, b"ping")
        .expect("encode ss udp packet");
    client.send_to(&packet, relay_addr).await.expect("send ss udp packet");

    let wait_log = async {
        loop {
            if let Some(line) = capture
                .0
                .lock()
                .expect("capture lock")
                .iter()
                .find(|line| line.contains("dispatch session failed"))
                .cloned()
            {
                return line;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let line = tokio::select! {
        line = tokio::time::timeout(Duration::from_secs(5), wait_log) => {
            line.expect("establish 失败必须留痕：5s 内未捕获 warn")
        },
        _ = &mut serve => panic!("serve_ss_udp 提前退出，relay 未执行"),
    };

    assert!(line.contains("protocol=shadowsocks"), "留痕必须点名协议: {line}");
    assert!(line.contains(&format!("client={client_addr}")), "留痕必须带客户端地址: {line}");
    assert!(
        line.contains("dispatch sessions exceeded"),
        "留痕必须带错误本体（来源 crates/xray-app-dispatcher/src/udp_session.rs 的 establish 错误）: {line}"
    );

    // 同一失败重复发生：relay 按包重建 → 建链再失败，但计数器挂在 serve 循环侧
    // 共享 ⇒ 未满 1024 次只有首条留痕。若计数器退回「每 relay 自持」，重建的
    // relay 会各自算首条 ⇒ 这里捕获到第 2 条 warn 即红。
    for _ in 0..3 {
        client.send_to(&packet, relay_addr).await.expect("send repeat packet");
    }
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(300)) => {},
        _ = &mut serve => panic!("serve_ss_udp 中途退出，重复包未处理"),
    }
    let warns = capture
        .0
        .lock()
        .expect("capture lock")
        .iter()
        .filter(|line| line.contains("dispatch session failed"))
        .count();
    assert_eq!(warns, 1, "首条之后未满 1024 次失败不得再刷 warn（实得 {warns} 条）");
}
