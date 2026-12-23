//! # `proxy-protocol` TCP finalmask
//!
//! 对应 Go `transport/internet/finalmask/proxyprotocol`（7daa8e4b）：把旧
//! freedom `proxyProtocol` 迁到 `streamSettings.finalmask.tcp`。
//!
//! - **配置**：`{"type":"proxy-protocol","settings":{"version":1|2}}`；`version` 缺省/0 → 2（Go
//!   `ProxyProtocol.Build`），非 1/2 硬错 `"PROXY protocol version must be 1 or 2"`。
//! - **客户端**：在首个字节前写 PROXY 头（Go `HeaderProxyFromAddrs`）。源地址取入站
//!   客户端源（dispatch 下发的 [`INBOUND_SOURCE_ADDR`]，Go `finalmask.go DialTCP` 的 `dialer.Source
//!   = inbound.Source`），缺失则回落连接本地地址。
//! - **服务端**：REQUIRE 语义（Go `proxyproto.NewConn(..., WithPolicy(REQUIRE))`）： 首个
//!   read/write 前必须读到合法 v1/v2 头，缺失或畸形返回 `InvalidData` 错误而不是静默放行。

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{AsyncIo, ConnAddrs, Tcpmask, mask_err};
use crate::proxy_protocol::build_proxy_header;

const V2_SIG: [u8; 12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];
const MAX_V1_HEADER_SIZE: usize = 107;
const MAX_V2_HEADER_SIZE: usize = 4096;

tokio::task_local! {
    /// 当前连接的入站客户端源端点（Go `session.Inbound.Source`）。
    ///
    /// 设置点 = `xray-app-dispatcher` `dispatch_link`（与 `INBOUND_SOURCE` 同层）；
    /// 消费点 = proxy-protocol 客户端头源地址（Go `finalmask.go DialTCP` 的
    /// `dialer.Source = inbound.Source.RawNetAddr()`）。未设置时回落连接本地地址。
    pub static INBOUND_SOURCE_ADDR: Option<SocketAddr>;
}

/// `proxy-protocol` TCP mask 配置（对应 Go proto `proxyprotocol.Config`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Config {
    /// 1 或 2（配置解析后已把 0 归一为 2；0 仅存在于手工构造）。
    pub version: u32,
}

impl Config {
    /// Go `ProxyProtocol.Build` + `WrapConnClient` 的版本校验：0→2，非 1/2 硬错。
    fn normalized_version(version: u32) -> io::Result<u8> {
        let version = if version == 0 { 2 } else { version };
        if version == 1 || version == 2 {
            Ok(version as u8)
        } else {
            Err(mask_err("PROXY protocol version must be 1 or 2"))
        }
    }

    /// 解析 `finalmask.tcp[]` 条目的 `settings`（Go `ProxyProtocol` JSON 形态）。
    pub(super) fn from_json(settings: &serde_json::Value) -> io::Result<Self> {
        let version = match settings {
            serde_json::Value::Null => 0,
            serde_json::Value::Object(obj) => match obj.get("version") {
                None | Some(serde_json::Value::Null) => 0,
                Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| {
                    mask_err(format!(
                        "finalmask: proxy-protocol: \"version\" must be a non-negative \
                             32-bit integer, got {v}"
                    ))
                })?,
            },
            other => {
                return Err(mask_err(format!(
                    "finalmask: proxy-protocol: \"settings\" must be an object, got {other}"
                )));
            },
        };
        let version = if version == 0 { 2 } else { version };
        if version != 1 && version != 2 {
            return Err(mask_err("PROXY protocol version must be 1 or 2"));
        }
        Ok(Self { version })
    }
}

impl Tcpmask for Config {
    fn wrap_conn_client(&self, raw: Box<dyn AsyncIo>) -> io::Result<Box<dyn AsyncIo>> {
        self.wrap_conn_client_with_addrs(raw, ConnAddrs::default())
    }

    fn wrap_conn_server(&self, raw: Box<dyn AsyncIo>) -> io::Result<Box<dyn AsyncIo>> {
        self.wrap_conn_server_with_addrs(raw, ConnAddrs::default())
    }

    fn wrap_conn_client_with_addrs(
        &self,
        raw: Box<dyn AsyncIo>,
        addrs: ConnAddrs,
    ) -> io::Result<Box<dyn AsyncIo>> {
        let version = Self::normalized_version(self.version)?;
        let source = INBOUND_SOURCE_ADDR.try_with(|v| *v).ok().flatten().or(addrs.local);
        let header = build_client_header(version, source, addrs.remote);
        Ok(Box::new(ClientConn { raw, header, sent: 0, failure: None, needs_flush: false }))
    }

    fn wrap_conn_server_with_addrs(
        &self,
        raw: Box<dyn AsyncIo>,
        _addrs: ConnAddrs,
    ) -> io::Result<Box<dyn AsyncIo>> {
        Self::normalized_version(self.version)?;
        Ok(Box::new(ServerConn {
            raw,
            buf: Vec::new(),
            pending: Vec::new(),
            state: ServerState::Reading,
            failure: None,
        }))
    }
}

/// Go `HeaderProxyFromAddrs`：两端地址齐全且有同族时写 PROXY 头，否则 LOCAL/UNKNOWN。
fn build_client_header(
    version: u8,
    source: Option<SocketAddr>,
    dest: Option<SocketAddr>,
) -> Vec<u8> {
    match (source, dest) {
        (Some(src), Some(dst)) => build_proxy_header(version, src, dst),
        _ => local_header(version),
    }
}

fn local_header(version: u8) -> Vec<u8> {
    if version == 1 {
        return b"PROXY UNKNOWN\r\n".to_vec();
    }
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&V2_SIG);
    // v2 LOCAL + UNSPEC + length 0（Go `Command LOCAL` + `TransportProtocol UNSPEC`）。
    out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    out
}

struct ClientConn {
    raw: Box<dyn AsyncIo>,
    header: Vec<u8>,
    sent: usize,
    failure: Option<String>,
    needs_flush: bool,
}

impl ClientConn {
    fn ensure_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(msg) = &self.failure {
            return Poll::Ready(Err(io::Error::other(msg.clone())));
        }
        while self.sent < self.header.len() {
            match Pin::new(&mut self.raw).poll_write(cx, &self.header[self.sent..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let msg = "failed to write PROXY protocol header: write zero".to_string();
                    self.failure = Some(msg.clone());
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, msg)));
                },
                Poll::Ready(Ok(n)) => {
                    self.sent += n;
                    if self.sent == self.header.len() {
                        self.needs_flush = true;
                    }
                },
                Poll::Ready(Err(e)) => {
                    let msg = format!("failed to write PROXY protocol header: {e}");
                    self.failure = Some(msg.clone());
                    return Poll::Ready(Err(io::Error::new(e.kind(), msg)));
                },
            }
        }
        Poll::Ready(Ok(()))
    }

    fn flush_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.ensure_header(cx) {
            Poll::Ready(Ok(())) => {},
            other => return other,
        }
        if self.needs_flush {
            match Pin::new(&mut self.raw).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => self.needs_flush = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ClientConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut this.raw).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.ensure_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut this.raw).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut this.raw).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut this.raw).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    Reading,
    Done,
}

struct ServerConn {
    raw: Box<dyn AsyncIo>,
    buf: Vec<u8>,
    pending: Vec<u8>,
    state: ServerState,
    failure: Option<String>,
}

impl ServerConn {
    fn fail(&mut self, msg: String) -> io::Error {
        self.failure = Some(msg.clone());
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    fn ensure_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(msg) = &self.failure {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone())));
        }
        if self.state == ServerState::Done {
            return Poll::Ready(Ok(()));
        }
        loop {
            match parse_header(&self.buf) {
                Ok(HeaderParse::Complete(consumed)) => {
                    self.pending.extend_from_slice(&self.buf[consumed..]);
                    self.buf.clear();
                    self.state = ServerState::Done;
                    return Poll::Ready(Ok(()));
                },
                Ok(HeaderParse::NeedMore) => {
                    let mut tmp = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut self.raw).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                let err = self.fail("expected proxy protocol header".into());
                                return Poll::Ready(Err(err));
                            }
                            self.buf.extend_from_slice(filled);
                        },
                        Poll::Ready(Err(e)) => {
                            let msg = e.to_string();
                            self.failure = Some(msg.clone());
                            return Poll::Ready(Err(io::Error::new(e.kind(), msg)));
                        },
                    }
                },
                Err(msg) => {
                    let err = self.fail(msg);
                    return Poll::Ready(Err(err));
                },
            }
        }
    }
}

impl AsyncRead for ServerConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.ensure_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        if !this.pending.is_empty() {
            let n = this.pending.len().min(buf.remaining());
            buf.put_slice(&this.pending[..n]);
            this.pending.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.raw).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.ensure_header(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut this.raw).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().raw).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().raw).poll_shutdown(cx)
    }
}

#[derive(Debug)]
enum HeaderParse {
    NeedMore,
    Complete(usize),
}

/// 增量解析 PROXY 头（对齐 Go `go-proxyproto` v0.16 的 `Read`/v1/v2 校验）。
fn parse_header(buf: &[u8]) -> Result<HeaderParse, String> {
    let Some(&first) = buf.first() else { return Ok(HeaderParse::NeedMore) };
    match first {
        b'P' => {
            const PREFIX: &[u8; 6] = b"PROXY ";
            let check = buf.len().min(PREFIX.len());
            if buf[..check] != PREFIX[..check] {
                return Err("expected proxy protocol header".into());
            }
            if buf.len() < PREFIX.len() {
                return Ok(HeaderParse::NeedMore);
            }
            let limit = buf.len().min(MAX_V1_HEADER_SIZE);
            if let Some(pos) = buf[..limit].windows(2).position(|w| w == b"\r\n") {
                parse_v1_line(&buf[..pos])?;
                return Ok(HeaderParse::Complete(pos + 2));
            }
            if buf.len() >= MAX_V1_HEADER_SIZE {
                return Err("proxy protocol v1 header too long".into());
            }
            Ok(HeaderParse::NeedMore)
        },
        0x0D => {
            let check = buf.len().min(V2_SIG.len());
            if buf[..check] != V2_SIG[..check] {
                return Err("expected proxy protocol header".into());
            }
            if buf.len() < 16 {
                return Ok(HeaderParse::NeedMore);
            }
            let ver_cmd = buf[12];
            if !matches!(ver_cmd, 0x20 | 0x21) {
                return Err("unsupported proxy protocol v2 version or command".into());
            }
            let fam = buf[13];
            const SUPPORTED_FAM: [u8; 7] = [0x00, 0x11, 0x12, 0x21, 0x22, 0x31, 0x32];
            if !SUPPORTED_FAM.contains(&fam) {
                return Err("unsupported proxy protocol v2 address family".into());
            }
            if ver_cmd == 0x21 && fam == 0x00 {
                return Err("unsupported proxy protocol v2 address family".into());
            }
            let length = u16::from_be_bytes([buf[14], buf[15]]) as usize;
            if length > MAX_V2_HEADER_SIZE {
                return Err(format!(
                    "proxy protocol v2 header too long: {length} > {MAX_V2_HEADER_SIZE}"
                ));
            }
            let required = match fam {
                0x11 | 0x12 => 12,
                0x21 | 0x22 => 36,
                0x31 | 0x32 => 216,
                _ => 0,
            };
            if ver_cmd == 0x21 && length < required {
                return Err(format!(
                    "invalid proxy protocol v2 header length: {length} < {required}"
                ));
            }
            let total = 16 + length;
            if buf.len() < total {
                return Ok(HeaderParse::NeedMore);
            }
            Ok(HeaderParse::Complete(total))
        },
        _ => Err("expected proxy protocol header".into()),
    }
}

fn parse_v1_line(line: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(line)
        .map_err(|_| "proxy protocol v1 line is not valid UTF-8".to_string())?;
    let tokens: Vec<&str> = text.split(' ').collect();
    if tokens.first() != Some(&"PROXY") {
        return Err("expected proxy protocol header".into());
    }
    let Some(proto) = tokens.get(1) else {
        return Err("invalid proxy protocol v1 header".into());
    };
    match *proto {
        "UNKNOWN" => Ok(()),
        "TCP4" | "TCP6" => {
            if tokens.len() != 6 {
                return Err("invalid proxy protocol v1 header: expected 6 fields".into());
            }
            let parse_ip = |s: &str| -> bool {
                if *proto == "TCP4" {
                    s.parse::<Ipv4Addr>().is_ok()
                } else {
                    s.parse::<Ipv6Addr>().is_ok()
                }
            };
            if !parse_ip(tokens[2]) {
                return Err("invalid proxy protocol v1 source address".into());
            }
            if !parse_ip(tokens[3]) {
                return Err("invalid proxy protocol v1 destination address".into());
            }
            tokens[4]
                .parse::<u16>()
                .map_err(|_| "invalid proxy protocol v1 source port".to_string())?;
            tokens[5]
                .parse::<u16>()
                .map_err(|_| "invalid proxy protocol v1 destination port".to_string())?;
            Ok(())
        },
        other => Err(format!("invalid proxy protocol v1 transport protocol: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(local: &str, remote: &str) -> ConnAddrs {
        ConnAddrs { local: Some(local.parse().unwrap()), remote: Some(remote.parse().unwrap()) }
    }

    #[test]
    fn config_parse_version_defaults_and_rejects_invalid() {
        assert_eq!(Config::from_json(&serde_json::Value::Null).unwrap().version, 2);
        assert_eq!(Config::from_json(&serde_json::json!({})).unwrap().version, 2);
        assert_eq!(Config::from_json(&serde_json::json!({"version": 0})).unwrap().version, 2);
        assert_eq!(Config::from_json(&serde_json::json!({"version": 1})).unwrap().version, 1);
        assert_eq!(Config::from_json(&serde_json::json!({"version": 2})).unwrap().version, 2);
        let err = Config::from_json(&serde_json::json!({"version": 3})).unwrap_err();
        assert!(err.to_string().contains("PROXY protocol version must be 1 or 2"), "{err}");
        let err = Config::from_json(&serde_json::json!({"version": -1})).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
        let err = Config::from_json(&serde_json::json!({"version": "2"})).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
        let err = Config::from_json(&serde_json::json!([1])).unwrap_err();
        assert!(err.to_string().contains("settings"), "{err}");
    }

    #[test]
    fn manager_builds_proxy_protocol_tcp_mask_and_rejects_unknown_version() {
        let mgr = super::super::build_tcpmask_manager_from_json(Some(&serde_json::json!({
            "tcp": [{"type": "proxy-protocol", "settings": {"version": 1}}]
        })))
        .expect("mask builds");
        assert_eq!(mgr.tcpmasks.len(), 1);
        let err = super::super::build_tcpmask_manager_from_json(Some(&serde_json::json!({
            "tcp": [{"type": "proxy-protocol", "settings": {"version": 4}}]
        })))
        .err()
        .expect("invalid version rejected");
        assert!(err.to_string().contains("PROXY protocol version must be 1 or 2"), "{err}");
    }

    #[test]
    fn client_writes_v1_header_with_inbound_source_override() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (client_raw, mut server_raw) = tokio::io::duplex(1024);
            let cfg = Config { version: 1 };
            let wrapped = INBOUND_SOURCE_ADDR
                .scope(Some("198.51.100.7:4444".parse().unwrap()), async {
                    cfg.wrap_conn_client_with_addrs(
                        Box::new(client_raw),
                        addrs("127.0.0.1:5555", "203.0.113.9:443"),
                    )
                })
                .await
                .expect("wrap client");
            let mut client = wrapped;
            use tokio::io::AsyncWriteExt;
            client.write_all(b"hello").await.unwrap();

            let mut expected = b"PROXY TCP4 198.51.100.7 203.0.113.9 4444 443\r\n".to_vec();
            expected.extend_from_slice(b"hello");
            let mut got = vec![0u8; expected.len()];
            use tokio::io::AsyncReadExt;
            server_raw.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn client_writes_v2_header_using_local_addr_fallback() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (client_raw, mut server_raw) = tokio::io::duplex(1024);
            let cfg = Config { version: 2 };
            let mut client = cfg
                .wrap_conn_client_with_addrs(
                    Box::new(client_raw),
                    addrs("127.0.0.1:5555", "203.0.113.9:443"),
                )
                .expect("wrap client");
            use tokio::io::AsyncWriteExt;
            client.write_all(b"payload").await.unwrap();

            let mut expected = build_proxy_header(
                2,
                "127.0.0.1:5555".parse().unwrap(),
                "203.0.113.9:443".parse().unwrap(),
            );
            expected.extend_from_slice(b"payload");
            let mut got = vec![0u8; expected.len()];
            use tokio::io::AsyncReadExt;
            server_raw.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected);
        });
    }

    #[test]
    fn server_requires_and_consumes_v1_and_v2_headers() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for version in [1u8, 2u8] {
                let (mut raw_client, server_raw) = tokio::io::duplex(1024);
                let cfg = Config { version: u32::from(version) };
                let mut server = cfg
                    .wrap_conn_server_with_addrs(
                        Box::new(server_raw),
                        addrs("203.0.113.9:443", "198.51.100.7:4444"),
                    )
                    .expect("wrap server");
                let header = build_proxy_header(
                    version,
                    "198.51.100.7:4444".parse().unwrap(),
                    "203.0.113.9:443".parse().unwrap(),
                );
                // 头与 payload 同批写入，验证 buffer 余量不丢字节。
                let mut wire = header;
                wire.extend_from_slice(b"payload-after-header");
                raw_client.write_all(&wire).await.unwrap();

                let mut got = vec![0u8; b"payload-after-header".len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got.as_slice(), b"payload-after-header", "version={version}");
                // 双向：服务端写入回 raw client。
                server.write_all(b"server->client").await.unwrap();
                server.flush().await.unwrap();
                let mut back = vec![0u8; b"server->client".len()];
                raw_client.read_exact(&mut back).await.unwrap();
                assert_eq!(back.as_slice(), b"server->client");
            }
        });
    }

    #[test]
    fn server_rejects_missing_or_malformed_header() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for wire in [
                &b"GET / HTTP/1.1\r\n"[..],
                b"PROXY TCP4 bad 203.0.113.9 1 2\r\n",
                b"PROXY TCP4 198.51.100.7 203.0.113.9 1 2\r\n",
            ] {
                let (mut raw_client, server_raw) = tokio::io::duplex(1024);
                let cfg = Config { version: 2 };
                let mut server = cfg
                    .wrap_conn_server_with_addrs(
                        Box::new(server_raw),
                        addrs("203.0.113.9:443", "198.51.100.7:4444"),
                    )
                    .expect("wrap server");
                raw_client.write_all(wire).await.unwrap();
                raw_client.shutdown().await.unwrap();
                let mut buf = [0u8; 16];
                let res = server.read(&mut buf).await;
                if wire.starts_with(b"PROXY TCP4 198.51.100.7") {
                    // 语法合法头随后就是 EOF（无 payload）：header 被接受，读到的第二段为 0。
                    assert!(res.is_ok(), "valid header must parse: {res:?}");
                } else {
                    let err = res.expect_err("invalid/missing header must fail");
                    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
                }
            }
        });
    }

    #[test]
    fn v2_header_validation_matches_go_limits() {
        // 构造 16 字节前缀：合法签名 + PROXY + TCP4 + len 12。
        let mut good = V2_SIG.to_vec();
        good.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C]);
        assert!(matches!(parse_header(&good), Ok(HeaderParse::NeedMore)));
        good.extend_from_slice(&[0u8; 12]);
        assert!(matches!(parse_header(&good), Ok(HeaderParse::Complete(28))));

        let mut too_long = V2_SIG.to_vec();
        too_long.extend_from_slice(&[0x21, 0x11, 0x10, 0x01]); // 4097 > cap
        let err = parse_header(&too_long).unwrap_err();
        assert!(err.contains("v2 header too long"), "{err}");

        let mut short_len = V2_SIG.to_vec();
        short_len.extend_from_slice(&[0x21, 0x11, 0x00, 0x0B]); // TCP4 需 12
        let err = parse_header(&short_len).unwrap_err();
        assert!(err.contains("invalid proxy protocol v2 header length"), "{err}");

        let mut unsupported = V2_SIG.to_vec();
        unsupported.extend_from_slice(&[0x21, 0x13, 0x00, 0x00]);
        let err = parse_header(&unsupported).unwrap_err();
        assert!(err.contains("unsupported proxy protocol v2 address family"), "{err}");
    }
}
