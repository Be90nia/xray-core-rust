//! Go-compatible handler facade contract test (GH #662).
//!
//! Proves:
//! - `xray_app_proxyman::inbound::InboundHandler` / `outbound::OutboundHandler` expose typed
//!   immutable settings snapshots;
//! - `OutboundHandler` is the explicit owner of bidirectional Link dispatch and its returned future
//!   is the completion receipt;
//! - both Link directions are forwarded to/from a remote endpoint.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use xray_app_proxyman::{
    ProxymanError, SniffingRequest,
    inbound::{AlwaysOnInboundHandler, InboundHandler},
    outbound::{
        OutboundDialer as ProxyOutboundDialer, OutboundHandler, OutboundHandlerEntry, ProxyOutbound,
    },
};
use xray_buf::{
    io::{Reader, Writer},
    multi::MultiBuffer,
};
use xray_common::session::Session;
use xray_proto::xray::{
    app::proxyman::{MultiplexingConfig, ReceiverConfig, SenderConfig},
    common::net::{PortList, PortRange},
};
use xray_transport::link::Link;

/// Test proxy: forwards both Link directions to/from a remote endpoint.
struct ForwardingProxy {
    to_remote: parking_lot::Mutex<Option<Box<dyn Writer>>>,
    from_remote: parking_lot::Mutex<Option<Box<dyn Reader>>>,
    uplink_bytes: Arc<AtomicUsize>,
    downlink_bytes: Arc<AtomicUsize>,
}

impl ForwardingProxy {
    fn new(to_remote: Box<dyn Writer>, from_remote: Box<dyn Reader>) -> Self {
        Self {
            to_remote: parking_lot::Mutex::new(Some(to_remote)),
            from_remote: parking_lot::Mutex::new(Some(from_remote)),
            uplink_bytes: Arc::new(AtomicUsize::new(0)),
            downlink_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

async fn pump(
    mut reader: Box<dyn Reader>,
    mut writer: Box<dyn Writer>,
    counter: Arc<AtomicUsize>,
) -> Result<(), ProxymanError> {
    loop {
        match reader.read_multi_buffer().await {
            Ok(mb) if mb.is_empty() => break,
            Ok(mb) => {
                let n = mb.len();
                writer
                    .write_multi_buffer(mb)
                    .await
                    .map_err(|e| ProxymanError::Other(format!("link forward write failed: {e}")))?;
                counter.fetch_add(n, Ordering::SeqCst);
            },
            Err(xray_buf::io::Error::Eof) => break,
            Err(e) => {
                return Err(ProxymanError::Other(format!("link forward read failed: {e}")));
            },
        }
    }
    writer.shutdown();
    Ok(())
}

#[async_trait]
impl ProxyOutbound for ForwardingProxy {
    async fn process(
        &self,
        _session: &Session,
        link: Link,
        _dialer: Arc<dyn ProxyOutboundDialer>,
    ) -> Result<(), ProxymanError> {
        let (link_reader, link_writer) = link.into_parts();
        let to_remote = self
            .to_remote
            .lock()
            .take()
            .ok_or_else(|| ProxymanError::Other("ForwardingProxy reused".to_string()))?;
        let from_remote = self
            .from_remote
            .lock()
            .take()
            .ok_or_else(|| ProxymanError::Other("ForwardingProxy reused".to_string()))?;
        let uplink = xray_common::testing::spawn(
            "link-contract-uplink",
            pump(link_reader, to_remote, Arc::clone(&self.uplink_bytes)),
        );
        let downlink = xray_common::testing::spawn(
            "link-contract-downlink",
            pump(from_remote, link_writer, Arc::clone(&self.downlink_bytes)),
        );

        uplink.await.map_err(|e| ProxymanError::Other(format!("uplink task failed: {e}")))??;
        downlink
            .await
            .map_err(|e| ProxymanError::Other(format!("downlink task failed: {e}")))??;
        Ok(())
    }
}

#[test]
fn go_facade_exposes_typed_settings_snapshots() {
    let sender = SenderConfig {
        via_cidr: "10.0.0.0/24".to_string(),
        multiplex_settings: Some(MultiplexingConfig {
            enabled: true,
            concurrency: 3,
            ..Default::default()
        }),
        ..Default::default()
    };
    let outbound: Arc<dyn OutboundHandler> = Arc::new(OutboundHandlerEntry::new(
        "go-out",
        Some(sender),
        "xray.proxy.freedom.Config",
        None,
    ));
    assert_eq!(outbound.tag(), "go-out");
    assert_eq!(outbound.sender_type_url(), Some("xray.app.proxyman.SenderConfig"));
    assert_eq!(outbound.proxy_type_url(), "xray.proxy.freedom.Config");
    let stored_sender = outbound.sender_settings().expect("typed sender settings");
    assert_eq!(stored_sender.via_cidr, "10.0.0.0/24");
    assert_eq!(stored_sender.multiplex_settings.as_ref().unwrap().concurrency, 3);

    let receiver = ReceiverConfig {
        port_list: Some(PortList { range: vec![PortRange { from: 1080, to: 1080 }] }),
        ..Default::default()
    };
    let inbound = AlwaysOnInboundHandler::new(
        "go-in",
        Some(receiver),
        "xray.proxy.socks.ServerConfig",
        SniffingRequest::default(),
        None,
    );
    let inbound_facade: &dyn InboundHandler = &inbound;
    assert_eq!(inbound_facade.tag(), "go-in");
    assert_eq!(inbound_facade.proxy_type_url(), "xray.proxy.socks.ServerConfig");
    let stored_receiver = inbound_facade.receiver_settings().expect("typed receiver settings");
    let range = &stored_receiver.port_list.as_ref().expect("port list").range[0];
    assert_eq!((range.from, range.to), (1080, 1080));
}

#[tokio::test]
async fn go_facade_owns_bidirectional_link_dispatch_with_completion_receipt() {
    const UPLINK: &[u8] = b"client-to-remote";
    const DOWNLINK: &[u8] = b"remote-to-client";

    let (client_up_r, mut client_up_w) = xray_buf::pipe::new();
    let (mut client_down_r, client_down_w) = xray_buf::pipe::new();
    let (mut remote_up_r, remote_up_w) = xray_buf::pipe::new();
    let (remote_down_r, mut remote_down_w) = xray_buf::pipe::new();

    let proxy = Arc::new(ForwardingProxy::new(
        Box::new(remote_up_w) as Box<dyn Writer>,
        Box::new(remote_down_r) as Box<dyn Reader>,
    ));
    let uplink_bytes = Arc::clone(&proxy.uplink_bytes);
    let downlink_bytes = Arc::clone(&proxy.downlink_bytes);

    let mut entry = OutboundHandlerEntry::new("go-out", None, "xray.proxy.freedom.Config", None);
    entry.set_proxy(Arc::clone(&proxy) as Arc<dyn ProxyOutbound>);
    let handler: Arc<dyn OutboundHandler> = Arc::new(entry);

    let link = Link::new(
        Box::new(client_up_r) as Box<dyn Reader>,
        Box::new(client_down_w) as Box<dyn Writer>,
    );
    let owner = Arc::clone(&handler);
    let receipt = xray_common::testing::spawn("link-contract-dispatch", async move {
        owner.dispatch(Session::new(), link).await
    });

    // Uplink: client -> remote.
    let mut mb = MultiBuffer::new();
    mb.merge_bytes(UPLINK);
    client_up_w.write_multi_buffer(mb).await.expect("write uplink");
    let got_up = tokio::time::timeout(Duration::from_secs(5), remote_up_r.read_multi_buffer())
        .await
        .expect("uplink forward within 5s")
        .expect("read remote uplink");
    assert_eq!(got_up.to_vec(), UPLINK);

    // Downlink: remote -> client.
    let mut mb = MultiBuffer::new();
    mb.merge_bytes(DOWNLINK);
    remote_down_w.write_multi_buffer(mb).await.expect("write downlink");
    let got_down = tokio::time::timeout(Duration::from_secs(5), client_down_r.read_multi_buffer())
        .await
        .expect("downlink forward within 5s")
        .expect("read client downlink");
    assert_eq!(got_down.to_vec(), DOWNLINK);

    tokio::task::yield_now().await;
    assert!(!receipt.is_finished(), "completion receipt must wait for both Link directions");

    // Both directions close -> the dispatch future is the completion receipt.
    client_up_w.close().expect("close uplink");
    remote_down_w.close().expect("close downlink");
    tokio::time::timeout(Duration::from_secs(5), receipt)
        .await
        .expect("dispatch completion receipt within 5s")
        .expect("dispatch task join")
        .expect("dispatch completion");
    assert_eq!(uplink_bytes.load(Ordering::SeqCst), UPLINK.len());
    assert_eq!(downlink_bytes.load(Ordering::SeqCst), DOWNLINK.len());

    // Downlink EOF reached the client after the receipt.
    let eof = tokio::time::timeout(Duration::from_secs(5), client_down_r.read_multi_buffer())
        .await
        .expect("downlink EOF within 5s");
    assert!(matches!(eof, Err(xray_buf::io::Error::Eof)), "downlink must close with EOF");
}
