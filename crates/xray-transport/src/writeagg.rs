//! 写聚合 Connection 装配壳（bd Xray-core-rust-lqvkk）。
//!
//! `xray-buf::writeagg::AggStream` 是零协议语义机制件；本文件只做
//! [`Connection`] trait 的薄壳实现与 env 门控装配入口，供 outbound dial
//! 产物（`Box<dyn Connection>`）在无 splice 语义的协议消费点包上写聚合。
//!
//! **raw/splice 纪律**：`raw_tcp_clone`/`is_raw_tcp` 转发内层，供读腿 readv
//! dup（只读共享 socket，不碰写积压）使用；**写面 splice 直写必须避开本壳**
//! （裸写 vs 未下发积压乱序）——当前写面 splice 装配点（vision DIRECT、
//! Linux bridge splice admitted 分支）全部在 wrap 点之外，vision/DIRECT
//! 路径不经本壳（红线）。`frozen_reader` 沿 trait 默认不转发（包装层契约）；
//! `tls_readbuf_size` / `negotiated_alpn` / `poll_read_multi` 转发内层
//! （保持 F3 读批、ALPN 分流与 readv 读腿能力不变）。

use std::{
    io,
    net::SocketAddr,
    task::{Context, Poll},
};

use tokio::net::TcpStream;
use xray_buf::writeagg::{AggStream, enabled};

use crate::connection::Connection;

impl<S> Connection for AggStream<S>
where
    S: Connection,
{
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner_ref().remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner_ref().local_addr()
    }

    fn close_read(&mut self) -> io::Result<()> {
        self.inner_mut().close_read()
    }

    fn close_write(&mut self) -> io::Result<()> {
        self.inner_mut().close_write()
    }

    fn raw_tcp_clone(&self) -> Option<TcpStream> {
        // 转发内层：生产 raw 消费点只有「读腿 readv dup」（bridge_link_with_stream_full，
        // 只读共享 socket，不碰写积压，安全）与 splice 桥准入（admitted 分支在 wrap
        // 点之外拿原连接，不经本壳）。**写面 splice 直写禁用本通道**：裸写会与
        // 未下发积压乱序——当前无此消费点，新增装配点前必须先审计本注释。
        self.inner_ref().raw_tcp_clone()
    }

    fn is_raw_tcp(&self) -> bool {
        // 转发：bridge_link_with_stream_full 据此建 readv 读腿 dup（读侧，安全）。
        self.inner_ref().is_raw_tcp()
    }

    fn tls_readbuf_size(&self) -> usize {
        self.inner_ref().tls_readbuf_size()
    }

    fn frozen_reader(&mut self) -> Option<Box<dyn xray_buf::io::Reader>> {
        // 必须转发（bd du5tn 组合腿契约）：内层 ResponseHeaderReader 的
        // frozen_reader 返回「raw dup 读腿 + 响应头剥离器」组合腿；本壳不
        // 转发会让桥选**无剥头的裸 dup 腿** → 2B vless 响应头漏进下行数据
        // 流（users-form integration 实锤）。读腿绕过本壳 ⇒ 本壳读侧
        // flush（R3）不再被驱动——写侧积压由桥写腿 write_all_mb 的每批
        // flush 驱动（write_all_mb 恒 w.flush()），无滞留。
        self.inner_mut().frozen_reader()
    }

    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner_ref().negotiated_alpn()
    }

    fn poll_read_multi(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner_mut().poll_read_multi(cx, bufs)
    }
}

/// env 门控的 Connection 装配：开 → `AggStream` 壳，关 → 原连接。
pub fn wrap_conn(c: Box<dyn Connection>) -> Box<dyn Connection> {
    if enabled() { Box::new(AggStream::new(c)) } else { c }
}
