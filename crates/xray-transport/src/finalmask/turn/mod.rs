//! # TURN finalmask（UDP-only，对应 Go `transport/internet/finalmask/turn/` d936ae39）
//!
//! 客户端把 UDP 流量经 TURN 服务器 relay 到目标 peer：
//!
//! - [`Config`] / [`Server`]：Go `turn.Config` proto 的镜像配置（JSON 键 `servers[]` /
//!   `timeout`(ms) / `lifetime`(s) / `idle`(s) / `noChannelBind`）。
//! - [`protocol`]：STUN/TURN wire 原语 + `ParseServer`。
//! - [`allocation`]：共享 allocation（Allocate/Refresh/CreatePermission/ChannelBind、 401/438
//!   鉴权重试、权限与 channel 维护、空闲回收）。
//! - [`conn`]：每连接 `UdpIo` 包装。
//!
//! 仅 client（`wrap_packet_conn_server` 同 Go 报 `turn: client only`）；Go 的
//! `WrapPacketConnClient(ctx, _, dest, dialer)` 忽略传入 raw conn 且通过 dialer 新拨
//! UDP socket——Rust `Udpmask` seam 无 ctx/dialer/dest：本实现丢弃 raw、裸 bind 新
//! socket（sockopt 与 DNS 目标由 `send_to` 首次地址确定），`wrap` 期间不阻塞（异步
//! 建 allocation 的失败在首个 `send_to`/`recv_from` 上报，同 realm 既有范式）。

mod allocation;
mod conn;
mod protocol;
#[cfg(test)]
mod tests;

use std::{fmt, io, sync::Arc};

use allocation::{Entry, Settings};
use parking_lot::Mutex;
pub(crate) use protocol::parse_server;

use super::{UdpIo, Udpmask};

/// TURN server 条目（对应 Go `turn.Server`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// 已规范化的 `host:port`（`parse_server` 产物）。
    pub server: String,
    pub username: String,
    pub password: String,
}

/// TURN mask 配置（对应 Go `turn.Config`；`timeout` 单位毫秒，`lifetime`/`idle` 秒）。
pub struct Config {
    pub servers: Vec<Server>,
    pub timeout: i64,
    pub lifetime: i64,
    pub idle: i64,
    /// Go `DisableChannelBind`（JSON `noChannelBind`）。
    pub disable_channel_bind: bool,
    /// 配置级共享 allocation 入口（惰性建；Go `entryOf(cfg)` 按 Config 指针缓存）。
    entry: Mutex<Option<Arc<Entry>>>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("servers", &self.servers)
            .field("timeout", &self.timeout)
            .field("lifetime", &self.lifetime)
            .field("idle", &self.idle)
            .field("disable_channel_bind", &self.disable_channel_bind)
            .finish()
    }
}

impl Clone for Config {
    fn clone(&self) -> Self {
        Self {
            servers: self.servers.clone(),
            timeout: self.timeout,
            lifetime: self.lifetime,
            idle: self.idle,
            disable_channel_bind: self.disable_channel_bind,
            entry: Mutex::new(None),
        }
    }
}

impl Config {
    pub(crate) fn new(
        servers: Vec<Server>,
        timeout: i64,
        lifetime: i64,
        idle: i64,
        disable_channel_bind: bool,
    ) -> Self {
        Self { servers, timeout, lifetime, idle, disable_channel_bind, entry: Mutex::new(None) }
    }

    fn entry(&self) -> Arc<Entry> {
        let mut guard = self.entry.lock();
        if let Some(entry) = guard.as_ref() {
            return Arc::clone(entry);
        }
        let entry = Entry::new(Settings {
            servers: self.servers.clone(),
            timeout_ms: self.timeout,
            lifetime_secs: self.lifetime,
            idle_secs: self.idle,
            disable_channel_bind: self.disable_channel_bind,
        });
        *guard = Some(Arc::clone(&entry));
        entry
    }
}

impl Udpmask for Config {
    fn wrap_packet_conn_client(
        &self,
        raw: Box<dyn UdpIo>,
        _level: usize,
        _level_count: usize,
    ) -> io::Result<Box<dyn UdpIo>> {
        if self.servers.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "turn: no server configured"));
        }
        // Go newAllocation 跳过语法非法 server；全部非法时 wrap 即返回最后一个解析错。
        let mut last_err = None;
        let mut any_valid = false;
        for server in &self.servers {
            match parse_server(&server.server) {
                Ok(_) => {
                    any_valid = true;
                    break;
                },
                Err(e) => last_err = Some(e),
            }
        }
        if !any_valid {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "turn: no server configured")
            }));
        }
        // Go `_ xnet.PacketConn`：忽略传入 raw（TURN 自建到服务器的 socket）。
        drop(raw);
        Ok(Box::new(conn::TurnConn::new(self.entry())))
    }

    fn wrap_packet_conn_server(
        &self,
        _raw: Box<dyn UdpIo>,
        _level: usize,
        _level_count: usize,
    ) -> io::Result<Box<dyn UdpIo>> {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "turn: client only"))
    }
}
