//! Listener（对应 Go `listener.go`）。
//!
//! IO 边界 stub：实际 UDP hub bind + TLS server 留 trait 注入。
//! 核心会话路由逻辑（OnReceive + sessions map）可测。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Weak},
};

use parking_lot::Mutex;

use crate::{
    connection::{ConnMetadata, Connection, ConnectionCloser},
    error::Result,
    io::PacketReader,
    output::SegmentWriter,
    segment::Command,
};

/// 会话标识（对应 Go `ConnectionID`）。
///
/// 由远端地址 + conv 唯一确定一个 KCP 会话。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    /// 远端 socket 地址。
    pub remote: SocketAddr,
    /// 会话 ID。
    pub conv: u16,
}

impl ConnectionId {
    #[must_use]
    pub fn new(remote: SocketAddr, conv: u16) -> Self {
        Self { remote, conv }
    }
}

/// 新连接 handler（对应 Go `internet.ConnHandler`）。
///
/// 每当 listener 接收到新 conv 的首包时调用，把构造的 Connection 交给上层。
pub trait ConnHandler: Send + Sync {
    fn add_conn(&self, conn: Arc<Connection>);
}

/// UDP hub trait（对应 Go `udp.Hub`）。
///
/// 生产实现包装 UDP socket + 接收循环；测试用 mock。
pub trait UdpHub: Send + Sync {
    /// 阻塞读一个 UDP 包，返回 (payload, source_addr)。关闭/EOF 返回 None。
    fn receive(&self) -> Option<(Vec<u8>, SocketAddr)>;

    /// 向指定目标写 UDP 包。
    fn write_to(&self, payload: &[u8], dest: SocketAddr) -> std::io::Result<()>;

    /// 关闭 hub。
    fn close(&self);

    /// 本地绑定地址。
    fn local_addr(&self) -> Option<SocketAddr>;
}

/// KCP Listener（对应 Go `Listener struct`）。
///
/// 维护 sessions map，接收 UDP 包后路由到对应 Connection。
pub struct Listener {
    inner: Mutex<ListenerInner>,
    reader: Arc<dyn PacketReader>,
    hub: Arc<dyn UdpHub>,
    config: Arc<crate::config::Config>,
    add_conn: Arc<dyn ConnHandler>,
    /// 自身弱引用（[`Listener::new`] 经 `Arc::new_cyclic` 注入），供 ListenerWriter
    /// close 时回摘 sessions 表项（对应 Go Writer 持 `listener *Listener`）。
    self_weak: Weak<Listener>,
}

struct ListenerInner {
    /// rd8yj④ 判不改（与 Go 同形，收紧会偏离 parity 口径）：本表无条目上界，
    /// 任意「源地址+conv」首包即建表项——Go 26.10.17
    /// `transport/internet/kcp/listener.go:21` `sessions map[ConnectionID]*Connection`
    /// 同样无界（`OnReceive` :86-133 首包建表项亦无上界/每源配额）；摘表仅
    /// `Writer.Close → Remove`（Go :167-170 同源）与 `Close`。Go 的
    /// `udp.HubCapacity(1024)`（listener.go:60）只是收包队列长度，不构成会话上界。
    /// 属内存放大增强项而非 parity 缺口；如需收紧须另行出票并接受行为偏离 Go。
    sessions: HashMap<ConnectionId, Arc<Connection>>,
    closed: bool,
}

impl Listener {
    /// 构造（对应 Go `NewListener`，但不 spawn 接收循环）。
    ///
    /// 返回 `Arc<Listener>`：ListenerWriter 需要自身弱引用以在会话 close 时
    /// 从 sessions 表摘除自己。接收循环由调用方负责（生产用 tokio::spawn
    /// 调 `handle_one_packet`）。
    #[must_use]
    pub fn new(
        hub: Arc<dyn UdpHub>,
        reader: Arc<dyn PacketReader>,
        config: Arc<crate::config::Config>,
        add_conn: Arc<dyn ConnHandler>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            inner: Mutex::new(ListenerInner { sessions: HashMap::new(), closed: false }),
            hub,
            reader,
            config,
            add_conn,
        })
    }

    /// 处理一个 UDP 包（对应 Go `Listener.OnReceive`）。
    ///
    /// 解析 segments，查/建 Connection，调 `conn.input(segments)`。
    /// 返回是否成功处理（false = 丢弃/包无效）。
    pub fn on_receive(&self, payload: &[u8], src: SocketAddr) -> bool {
        let segments = self.reader.read(payload);
        if segments.is_empty() {
            // Go listener.go:75-77：无效载荷丢弃打 Info，不静默（bd z5x9v）。
            tracing::info!(%src, len = payload.len(), "discarding invalid payload");
            return false;
        }

        let conv = segments[0].conversation();
        let cmd = segments[0].command();
        let id = ConnectionId::new(src, conv);

        let (conn, created) = {
            let mut inner = self.inner.lock();
            // close 已 drain 会话表：迟到的收包不得复活会话（否则表项无人终止，
            // 且与关闭路径竞争）。
            if inner.closed {
                return false;
            }
            match inner.sessions.get(&id).cloned() {
                Some(c) => (c, false),
                None => {
                    // 新会话：Terminate 包直接丢弃（对应 Go 逻辑）
                    if cmd == Command::Terminate {
                        return false;
                    }
                    let local = self.hub.local_addr();
                    let writer = Arc::new(ListenerWriter::new(
                        id.clone(),
                        Arc::clone(&self.hub),
                        self.self_weak.clone(),
                    ));
                    let closer = writer.clone();
                    let meta = ConnMetadata { conv, local_addr: local, remote_addr: Some(src) };
                    let new_conn =
                        Arc::new(Connection::new(meta, writer, closer, Arc::clone(&self.config)));
                    inner.sessions.insert(id, Arc::clone(&new_conn));
                    (new_conn, true)
                },
            }
        };

        if created {
            // add_conn 在锁外调用：handler 可能同步 close/terminate 新连接
            // （→ ListenerWriter::close → Listener::remove），持锁回调会重入同一
            // 不可重入 Mutex 自死锁。
            self.add_conn.add_conn(Arc::clone(&conn));
        }
        conn.input(segments);
        true
    }

    /// 从 hub 读一个包并处理（对应 Go `handlePackets` 单次迭代）。
    ///
    /// 返回 false 表示 hub 已关闭。
    pub fn handle_one_packet(&self) -> bool {
        let (payload, src) = match self.hub.receive() {
            Some(p) => p,
            None => return false,
        };
        self.on_receive(&payload, src);
        true
    }

    /// 移除会话（对应 Go `Listener.Remove`）。
    pub fn remove(&self, id: &ConnectionId) {
        // 表项 drop 必须在锁外：它可能是最后一份 Arc<Connection>，其 Drop →
        // ConnectionInner::drop → ListenerWriter::close → Listener::remove 会
        // 重入本表同一 Mutex（parking_lot 不可重入）= 自死锁。
        let removed = {
            let mut inner = self.inner.lock();
            inner.sessions.remove(id)
        };
        drop(removed);
    }

    /// 活跃会话数（对应 Go `Listener.ActiveConnections`）。
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.inner.lock().sessions.len()
    }

    /// 关闭 listener（对应 Go `Listener.Close`）。
    ///
    /// 关闭 hub + terminate 所有会话。已建立的连接不会被关闭（Go 同样）。
    pub fn close(&self) -> Result<()> {
        self.hub.close();
        let mut inner = self.inner.lock();
        inner.closed = true;
        let sessions: Vec<Arc<Connection>> = inner.sessions.drain().map(|(_, v)| v).collect();
        drop(inner);
        // terminate 所有会话（Go 用 goroutine，这里同步调）
        for conn in sessions {
            conn.terminate();
        }
        Ok(())
    }

    /// 本地绑定地址（对应 Go `Listener.Addr`）。
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.hub.local_addr()
    }
}

/// Listener 会话 writer（对应 Go `Writer struct`）。
///
/// 每个会话一个：写 UDP + close 时持自身 `Weak<Listener>` 回摘 sessions 表项
/// （对应 Go listener.go:167-170 `Writer.Close → listener.Remove(id)`），
/// 终止的 mKCP 会话不再无限累积。
pub struct ListenerWriter {
    id: ConnectionId,
    hub: Arc<dyn UdpHub>,
    listener: Weak<Listener>,
    /// 持久序列化 scratch（同 output.go `buffer.Clear+Extend`），容量跨 segment 复用。
    scratch: parking_lot::Mutex<Vec<u8>>,
}

impl ListenerWriter {
    #[must_use]
    pub fn new(id: ConnectionId, hub: Arc<dyn UdpHub>, listener: Weak<Listener>) -> Self {
        Self { id, hub, listener, scratch: parking_lot::Mutex::new(Vec::new()) }
    }
}

impl SegmentWriter for ListenerWriter {
    fn write_segment(&self, seg: &dyn crate::segment::Segment) -> std::io::Result<()> {
        let size = seg.byte_size();
        let mut scratch = self.scratch.lock();
        if scratch.len() < size {
            scratch.resize(size, 0);
        }
        seg.serialize(&mut scratch[..size]);
        self.hub.write_to(&scratch[..size], self.id.remote)
    }
}

impl ConnectionCloser for ListenerWriter {
    fn close(&self) {
        // 对齐 Go `Writer.Close`：从 sessions 表摘除本会话。Listener 已全部释放时
        // upgrade 失败即无需摘除；HashMap::remove 幂等，重复 close 安全。
        if let Some(listener) = self.listener.upgrade() {
            listener.remove(&self.id);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{
        config::default_config,
        segment::{CmdOnlySegment, DataSegment, Segment},
    };

    /// Mock hub：预填包队列，写计数。
    struct MockHub {
        incoming: Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        written: AtomicUsize,
        closed: AtomicUsize,
    }

    impl MockHub {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                incoming: Mutex::new(Vec::new()),
                written: AtomicUsize::new(0),
                closed: AtomicUsize::new(0),
            })
        }

        #[allow(dead_code)] // 测试辅助队列入口，保留对称 API
        fn push(&self, payload: Vec<u8>, src: SocketAddr) {
            self.incoming.lock().push((payload, src));
        }
    }

    impl UdpHub for MockHub {
        fn receive(&self) -> Option<(Vec<u8>, SocketAddr)> {
            self.incoming.lock().pop()
        }

        fn write_to(&self, _payload: &[u8], _dest: SocketAddr) -> std::io::Result<()> {
            self.written.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn close(&self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }

        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }
    }

    struct CountingHandler {
        count: AtomicUsize,
        conns: Mutex<Vec<Arc<Connection>>>,
    }
    impl CountingHandler {
        fn new() -> Arc<Self> {
            Arc::new(Self { count: AtomicUsize::new(0), conns: Mutex::new(Vec::new()) })
        }
    }
    impl ConnHandler for CountingHandler {
        fn add_conn(&self, conn: Arc<Connection>) {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.conns.lock().push(conn);
        }
    }

    fn make_listener() -> (Arc<Listener>, Arc<MockHub>, Arc<CountingHandler>) {
        let hub = MockHub::new();
        let reader = Arc::new(crate::io::KCPPacketReader::new());
        let config = Arc::new(default_config());
        let handler = CountingHandler::new();
        let listener = Listener::new(
            Arc::clone(&hub) as Arc<dyn UdpHub>,
            reader,
            config,
            Arc::clone(&handler) as Arc<dyn ConnHandler>,
        );
        (listener, hub, handler)
    }

    /// 合法 Data 包：带 1 字节载荷——Go `DataSegment.parse` 要求 body ≥ 15
    /// （segment.go:61），无载荷的 14 字节纯头会被 Go 对端拒收（GH #588）。
    fn make_data_packet(conv: u16, number: u32) -> Vec<u8> {
        make_data_packet_with(conv, number, b"x")
    }

    fn make_data_packet_with(conv: u16, number: u32, payload: &[u8]) -> Vec<u8> {
        let mut seg = DataSegment::new();
        seg.conv = conv;
        seg.number = number;
        seg.data().write_from(payload);
        let mut buf = vec![0u8; seg.byte_size()];
        seg.serialize(&mut buf);
        buf
    }

    fn make_cmd_packet(conv: u16, cmd: Command) -> Vec<u8> {
        let mut seg = CmdOnlySegment::new();
        seg.conv = conv;
        seg.cmd = cmd;
        let mut buf = vec![0u8; seg.byte_size()];
        seg.serialize(&mut buf);
        buf
    }

    #[test]
    fn connection_id_equality() {
        let addr = "127.0.0.1:8080".parse().unwrap();
        let a = ConnectionId::new(addr, 1);
        let b = ConnectionId::new(addr, 1);
        let c = ConnectionId::new(addr, 2);
        let d = ConnectionId::new("127.0.0.1:9090".parse().unwrap(), 1);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn on_receive_empty_payload_returns_false() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        assert!(!listener.on_receive(&[], src));
        assert_eq!(handler.count.load(Ordering::SeqCst), 0);
    }

    /// 被拒数据报不建会话（Go `Listener.OnReceive`：`len(segments) == 0` 即记
    /// "discarding invalid payload" 返回，listener.go:74-77）。已建会话收到被拒
    /// 数据报时状态机不动，后续按序数据照常交付。
    #[tokio::test]
    async fn rejected_datagrams_create_no_session_and_leave_existing_one_active() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        let mut zero_len = DataSegment::new();
        zero_len.conv = 42;
        let mut zero_len_header = vec![0u8; zero_len.byte_size()];
        zero_len.serialize(&mut zero_len_header);
        let truncate = |packet: &[u8]| packet[..packet.len() - 1].to_vec();
        let rejected = [
            zero_len_header,                               // 14 字节纯头 + data_len=0（GH #588）
            truncate(&make_data_packet(42, 0)),            // 声明 1 字节载荷却没带
            truncate(&make_cmd_packet(42, Command::Ping)), // CmdOnly body 11 < 12
            truncate(&make_cmd_packet(42, Command::Terminate)), // 截断的 Terminate 同样拒
        ];

        for datagram in &rejected {
            assert!(!listener.on_receive(datagram, src), "{datagram:x?}");
        }
        assert_eq!(handler.count.load(Ordering::SeqCst), 0);
        assert_eq!(listener.active_connections(), 0);

        assert!(listener.on_receive(&make_data_packet(42, 0), src));
        let conn = handler.conns.lock()[0].clone();
        for datagram in &rejected {
            assert!(!listener.on_receive(datagram, src), "{datagram:x?}");
        }
        assert_eq!(listener.active_connections(), 1);
        assert_eq!(conn.state(), crate::state::State::Active);

        assert!(listener.on_receive(&make_data_packet(42, 1), src));
        let mut buf = [0u8; 16];
        assert_eq!(conn.read(&mut buf).unwrap(), 2, "接收序号未被扰动：#0、#1 按序读出");
        assert_eq!(&buf[..2], b"xx");
    }

    /// 分片乱序到达时，后一片的有效载荷留在接收窗口，直到前一片凑齐才按序交付
    /// （issue #588 回归项 3；Go `ReceivingWorker.ReadMultiBuffer`，receiving.go:196-204）。
    #[tokio::test]
    async fn out_of_order_payload_stays_buffered_until_the_gap_is_filled() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet_with(42, 0, b"ab"), src);
        listener.on_receive(&make_data_packet_with(42, 2, b"ef"), src);
        let conn = handler.conns.lock()[0].clone();

        let mut buf = [0u8; 16];
        assert_eq!(conn.read(&mut buf).unwrap(), 2, "#2 在窗内缓冲，未凑齐不交付");
        assert_eq!(&buf[..2], b"ab");
        assert_eq!(conn.read(&mut buf).unwrap(), 0, "#1 未到：无可读数据");

        listener.on_receive(&make_data_packet_with(42, 1, b"cd"), src);
        assert_eq!(conn.read(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"cdef", "凑齐后按序交付 #1 + #2");
    }

    #[tokio::test]
    async fn on_receive_new_conv_creates_connection() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        let payload = make_data_packet(42, 0);
        assert!(listener.on_receive(&payload, src));
        assert_eq!(handler.count.load(Ordering::SeqCst), 1);
        assert_eq!(listener.active_connections(), 1);
    }

    #[tokio::test]
    async fn on_receive_existing_conv_reuses_connection() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        let payload1 = make_data_packet(42, 0);
        let payload2 = make_data_packet(42, 1);
        listener.on_receive(&payload1, src);
        listener.on_receive(&payload2, src);
        // 同 conv 同 src 复用
        assert_eq!(handler.count.load(Ordering::SeqCst), 1);
        assert_eq!(listener.active_connections(), 1);
    }

    #[tokio::test]
    async fn on_receive_different_conv_creates_separate_connections() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet(1, 0), src);
        listener.on_receive(&make_data_packet(2, 0), src);
        assert_eq!(handler.count.load(Ordering::SeqCst), 2);
        assert_eq!(listener.active_connections(), 2);
    }

    #[test]
    fn on_receive_terminate_for_new_session_discarded() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        let payload = make_cmd_packet(42, Command::Terminate);
        assert!(!listener.on_receive(&payload, src));
        assert_eq!(handler.count.load(Ordering::SeqCst), 0);
        assert_eq!(listener.active_connections(), 0);
    }

    /// GH #588 对拍：未知 cmd 首包在 Go 不是 Terminate ⇒ 正常建会话（CmdOnly 接受）。
    #[test]
    fn on_receive_unknown_cmd_creates_session_like_go() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        let payload = make_cmd_packet(42, Command::Unknown(99));
        assert!(listener.on_receive(&payload, src), "未知 cmd 必须被接受而非丢弃");
        assert_eq!(handler.count.load(Ordering::SeqCst), 1);
        assert_eq!(listener.active_connections(), 1);
        assert_eq!(handler.conns.lock()[0].state(), crate::state::State::Active);
    }

    #[tokio::test]
    async fn remove_drops_session() {
        let (listener, _, _) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet(42, 0), src);
        assert_eq!(listener.active_connections(), 1);
        let id = ConnectionId::new(src, 42);
        listener.remove(&id);
        assert_eq!(listener.active_connections(), 0);
    }
    #[tokio::test]
    async fn conn_terminate_removes_session_from_listener() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet(7, 0), src);
        assert_eq!(listener.active_connections(), 1);
        let conn = handler.conns.lock()[0].clone();
        // 对齐 Go Writer.Close → listener.Remove：会话终止即摘表，防 sessions 泄漏。
        conn.terminate();
        assert_eq!(listener.active_connections(), 0);
    }

    #[tokio::test]
    async fn close_terminates_all_sessions() {
        let (listener, hub, _) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet(1, 0), src);
        listener.on_receive(&make_data_packet(2, 0), src);
        assert_eq!(listener.active_connections(), 2);
        listener.close().unwrap();
        assert_eq!(hub.closed.load(Ordering::SeqCst), 1);
        assert_eq!(listener.active_connections(), 0);
    }

    #[test]
    fn handle_one_packet_returns_false_when_hub_empty() {
        let (listener, _, _) = make_listener();
        assert!(!listener.handle_one_packet());
    }

    /// 回归：close 之后迟到的收包不得新建会话（closed 标志曾被写入但无人读取）。
    #[tokio::test]
    async fn on_receive_after_close_creates_no_session() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.close().unwrap();
        assert!(!listener.on_receive(&make_data_packet(42, 0), src));
        assert_eq!(handler.count.load(Ordering::SeqCst), 0);
        assert_eq!(listener.active_connections(), 0);
    }

    /// 回归：sessions 表项持最后一份 Arc<Connection> 时，remove 在锁内 drop 会触发
    /// ConnectionInner::drop → ListenerWriter::close → Listener::remove 重入同一
    /// Mutex 自死锁（mask_roundtrip teardown 挂死根因）。隔离线程 + 超时把它变成
    /// 可判红断言而不是挂测试进程。
    #[tokio::test]
    async fn remove_last_connection_ref_does_not_self_deadlock() {
        let (listener, _, handler) = make_listener();
        let src = "127.0.0.1:8080".parse().unwrap();
        listener.on_receive(&make_data_packet(42, 0), src);
        handler.conns.lock().clear(); // 仅剩 sessions 表一份强引用
        let id = ConnectionId::new(src, 42);
        let (tx, rx) = std::sync::mpsc::channel();
        let l = Arc::clone(&listener);
        #[allow(clippy::disallowed_methods, reason = "测试：隔离线程 + 超时捕获旧实现的自死锁")]
        let handle = std::thread::spawn(move || {
            l.remove(&id);
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("remove must not self-deadlock when dropping the last Arc<Connection>");
        handle.join().unwrap();
        assert_eq!(listener.active_connections(), 0);
    }
}
