//! bd z7fg4：VMess UDP 建派发会话失败必须**默认可见**（`VMESS_LOG` warn 留痕），
//! 不得静默 break。
//!
//! 触发路径：进程级 UDP dispatch 会话上限写成 1 → 先占住唯一槽位 → 真实 VMess
//! UDP 会话首包 `send_packet` 的懒建链超限 → `pump_udp_session` 打 warn，带协议 /
//! 目标 / 用户 / 错误本体。
//!
//! 本文件只有一个测试 ⇒ **独占进程**（口径同 `xray-core/tests/
//! udp_establish_failure_log.rs`）：生效会话上限与存活会话数都是进程级全局
//! （`EFFECTIVE_MAX_UDP_SESSIONS` / `LIVE_SESSIONS`），同进程内并行测试会互相干扰。
//!
//! 日志走 `LogFacade`（`LogFacade::emit` 手工构造 Event 分发，见
//! `crates/xray-frame/src/logging.rs`）⇒ 捕获面 = 线程局部 `tracing` 订阅者；
//! `#[tokio::test]` 默认 current_thread，服务端 future 与客户端在同一 task 内
//! `join!` 轮询，捕获天然确定。

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_app_dispatcher::{
    DispatchHandler, UdpDispatchSession, default::PinFuture, udp_session::MAX_UDP_SESSIONS,
};
use xray_common::{
    net::{address::Address, destination::Destination, port::Port},
    protocol::{Command, RequestHeader, SecurityType},
    uuid::UUID,
};
use xray_proxy_vmess::{
    MemoryAccount, MemoryUser, SessionHistory, TimedUserValidator, VERSION, Validator,
    encoding::client::ClientSession, handle_vmess_connection,
};
use xray_transport::link::Link;

/// WARN 级捕获（只收 `xray_frame::vmess`——LogFacade 的 target 契约）。
#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target() == "xray_frame::vmess" && *meta.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0 = value.to_owned();
                }
            }

            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().expect("capture lock").push(message.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// handler 必须**留活** dispatch link（读半边）：一旦释放，写半边 broken pipe，
/// 占位会话的 `send_packet` 会误报失败、槽位随 `Inner::drop` 归还。
#[derive(Debug, Default)]
struct HoldLink {
    link: Mutex<Option<Link>>,
}

impl DispatchHandler for HoldLink {
    fn tag(&self) -> &str {
        "z7fg4-hold"
    }

    fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
        *self.link.lock().expect("link slot lock") = Some(link);
        Box::pin(async {})
    }
}

/// 生效会话上限还原（`set_*` 夹到 ≥1、写不回「未写入」→ 按实现硬顶写回）。
struct RestoreUdpCap(Option<usize>);

impl Drop for RestoreUdpCap {
    fn drop(&mut self) {
        xray_frame::budget::plan::set_effective_max_udp_sessions(
            self.0.unwrap_or(MAX_UDP_SESSIONS),
        );
    }
}

#[tokio::test]
async fn vmess_udp_establish_failure_is_logged() {
    // 生效上限 = 1：先占住唯一槽位，VMess 会话首包建链必超限。
    let previous = xray_frame::budget::plan::effective_max_udp_sessions();
    assert_eq!(
        xray_frame::budget::plan::set_effective_max_udp_sessions(1),
        1,
        "写 1 必须原样生效（执行点读同一份值）"
    );
    let _restore = RestoreUdpCap(previous);

    let dest = Destination::udp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(53));
    let mut holder = UdpDispatchSession::new(Arc::new(HoldLink::default()));
    holder.send_packet(&dest, b"hold").await.expect("占位会话必须建立成功");

    // 用户 + 认证夹具（与 src/inbound/server.rs 测试同源：固定 UUID 防反重放污染）。
    let account = MemoryAccount::new(UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").unwrap());
    let cmd_key = account.cmd_key();
    let validator = TimedUserValidator::new();
    validator.add(MemoryUser::new("alice@example.com", account)).expect("add user");
    let validator = Arc::new(validator);
    let handler: Arc<dyn DispatchHandler> = Arc::new(HoldLink::default());
    let history = Arc::new(SessionHistory::new());

    let capture = LogCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    // 真实 VMess UDP 握手 + 数据报：header(Command::Udp) → body chunk。
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let client_session = ClientSession::new();
    let header = RequestHeader::new(VERSION, Command::Udp, dest, SecurityType::Aes128Gcm);
    let sealed = client_session.encode_request_header(&header, &cmd_key).expect("encode header");

    let client_task = async {
        client.write_all(&sealed).await.expect("write request header");
        client_session
            .decode_response_header_async(&mut client)
            .await
            .expect("decode response header");
        client_session
            .encode_request_body_async(&header, b"ping", &mut client)
            .await
            .expect("encode udp body");
        // 服务端告警后结束会话：读到 EOF 即返回（不关心内容）。
        let mut sink = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read(&mut sink)).await;
    };
    let server_task = handle_vmess_connection(
        server,
        &handler,
        &validator,
        &history,
        false,
        Duration::from_secs(10),
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        let (client_out, server_out) = tokio::join!(client_task, server_task);
        (client_out, server_out)
    })
    .await
    .expect("vmess udp 建链失败路径 10s 内必须走完")
    .1
    .expect("UDP 建链失败应走正常收尾（warn 后 break），不得把错误抛给连接层");

    let captured = capture.0.lock().expect("capture lock").clone();
    let line = captured
        .iter()
        .find(|line| line.contains("vmess udp dispatch session failed"))
        .unwrap_or_else(|| panic!("建链失败必须留痕（warn），实得 {captured:?}"));
    assert!(line.contains("protocol=vmess"), "留痕必须点名协议: {line}");
    assert!(line.contains("dest=udp:127.0.0.1:53"), "留痕必须带目标: {line}");
    assert!(line.contains("user=alice@example.com"), "留痕必须带用户身份: {line}");
    assert!(
        line.contains("error=udp dispatch sessions exceeded 1"),
        "留痕必须带错误本体（来源 crates/xray-app-dispatcher/src/udp_session.rs 的 establish 错误）: {line}"
    );
}
