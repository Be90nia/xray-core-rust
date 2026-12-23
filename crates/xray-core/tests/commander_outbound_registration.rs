//! GH #587 / bd 4uoad: production outbound-mode Commander registration.
//!
//! `api` with no `listen` value runs Commander in outbound mode. Go
//! `app/commander/commander.go::Start` removes any existing handler for the
//! configured tag and registers its outbound handler via `ohm.AddHandler`, so
//! routing traffic to the API tag reaches the gRPC server. The production Rust
//! assembly must register that handler in the same `SimpleOhm`.
//!
//! This test drives the public `Config::from_json_str` → `Config::build()` →
//! `start_full` path, fetches the handler for the configured API tag from the
//! instance's production `SimpleOhm`, hands it a real Link (as dispatcher
//! routing does), and completes a HandlerService gRPC exchange.

#![cfg(test)]

use std::time::Duration;

use tokio::net::TcpListener;
use xray_app_dispatcher::OutboundHandlerManager as _;
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_conf::Config;
use xray_core::start_full;
use xray_proto::xray::app::proxyman::command::{
    ListInboundsRequest, handler_service_client::HandlerServiceClient,
};

const CASE_TIMEOUT: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_mode_api_tag_is_registered_in_production_simple_ohm_and_reachable() {
    let cfg = Config::from_json_str(
        &serde_json::json!({
            "log": {"loglevel": "warning"},
            "api": {"tag": "api", "services": ["HandlerService"]},
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        })
        .to_string(),
    )
    .expect("Go-style api config without listen parses");
    let built = cfg.build().expect("config builds without listen");
    let (_instance, ohm, _handles) =
        start_full(&built).await.expect("instance starts with outbound-mode api");

    let handler = ohm
        .get_handler("api")
        .expect("outbound-mode api tag must be registered in production SimpleOhm");

    // Transport-side stand-in: accept the real TCP gRPC client connection and
    // hand its Link to the Commander outbound handler, exactly as dispatcher
    // routing to `outboundTag: "api"` does.
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind bridge");
    let bridge_port = bridge_listener.local_addr().expect("bridge addr").port();
    let dispatch_task = xray_common::testing::spawn("commander-api-dispatch", async move {
        let (sock, _) = bridge_listener.accept().await.expect("accept grpc client");
        let (reader, writer) = sock.into_split();
        let link = xray_transport::link::Link::new(
            xray_buf::io::new_reader(reader),
            xray_buf::io::new_writer(writer),
        );
        let dest = Destination::new(
            Address::new_domain("api.internal".to_string()),
            Port::new(0),
            Network::TCP,
        );
        handler.dispatch(&dest, link).await;
    });

    let mut client = HandlerServiceClient::connect(format!("http://127.0.0.1:{bridge_port}"))
        .await
        .expect("connect commander grpc via outbound tag");
    let resp = tokio::time::timeout(
        CASE_TIMEOUT,
        client.list_inbounds(ListInboundsRequest { is_only_tags: false }),
    )
    .await
    .expect("no timeout")
    .expect("ListInbounds ok (outbound handler reached gRPC server)")
    .into_inner();
    assert!(resp.inbounds.is_empty(), "no inbounds configured, got {:?}", resp.inbounds);
    dispatch_task.abort();
}
