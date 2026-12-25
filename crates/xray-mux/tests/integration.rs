//! Mux 集成测试
//!
//! 端到端测试: 帧格式序列化/反序列化、SessionManager 并发安全、
//! ServerWorker 与 Dispatcher 集成、ClientWorker 会话分配。

use std::{future::Future, pin::Pin, sync::Arc};

use xray_buf::io::Writer;
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_mux::{
    client::{ClientManager, ClientWorker, Link, MUX_COOL_ADDRESS, WorkerPicker},
    frame::{FrameMetadata, SessionStatus},
    session::{ClientStrategy, SessionManager},
    worker::{DispatchError, Dispatcher, Server, ServerWorker},
};

/// 回环 carrier 的测试 worker。
fn loop_worker(strategy: ClientStrategy) -> Arc<ClientWorker> {
    let (r, w) = xray_buf::pipe::new();
    ClientWorker::new(Link { reader: Box::new(r), writer: Box::new(w) }, strategy)
}

/// 空底层 handler（dispatch 立即返回）。
#[derive(Debug)]
struct NopUnderlying;
impl xray_app_dispatcher::DispatchHandler for NopUnderlying {
    fn tag(&self) -> &str {
        "nop"
    }

    fn dispatch(
        &self,
        _dest: &Destination,
        _link: xray_transport::link::Link,
    ) -> xray_app_dispatcher::default::PinFuture<()> {
        Box::pin(async {})
    }
}
// ========== Mock Dispatcher ==========

struct MockDispatcher;

#[async_trait::async_trait]
impl Dispatcher for MockDispatcher {
    async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
        Err(DispatchError::NoRoute("mock no route".to_string()))
    }
}

// ========== 常量验证 ==========

#[test]
fn test_mux_constants() {
    assert_eq!(MUX_COOL_ADDRESS, "v1.mux.cool");
    assert_eq!(xray_mux::client::MUX_COOL_PORT, 9527);
    assert_eq!(xray_mux::client::MAX_DISPATCH_RETRY, 16);
    assert_eq!(xray_mux::worker::SERVER_MONITOR_INTERVAL, std::time::Duration::from_secs(60));
}

// ========== SessionManager 集成 ==========

#[tokio::test]
async fn test_session_manager_allocate_and_size() {
    let mgr = Arc::new(SessionManager::new());
    let strategy = ClientStrategy::default();

    let s1 = mgr.allocate(&strategy).await;
    assert!(s1.is_some(), "should allocate a session");
    let s1 = s1.unwrap();
    assert_eq!(s1.id(), 1);
    assert_eq!(mgr.size().await, 1);

    let s2 = mgr.allocate(&strategy).await;
    assert!(s2.is_some());
    assert_eq!(mgr.size().await, 2);
}

#[tokio::test]
async fn test_session_manager_get_and_remove() {
    let mgr = Arc::new(SessionManager::new());
    let strategy = ClientStrategy::default();
    let s = mgr.allocate(&strategy).await.unwrap();
    assert_eq!(mgr.size().await, 1);

    let got = mgr.get(s.id()).await;
    assert!(got.is_some());

    mgr.remove(s.id()).await;
    assert_eq!(mgr.size().await, 0);
    assert!(mgr.get(s.id()).await.is_none());
}

#[tokio::test]
async fn test_session_manager_max_concurrency() {
    let mgr = Arc::new(SessionManager::new());
    let strategy = ClientStrategy { max_concurrency: 2, max_connection: 0 };

    let s1 = mgr.allocate(&strategy).await;
    assert!(s1.is_some());
    let s2 = mgr.allocate(&strategy).await;
    assert!(s2.is_some());
    let s3 = mgr.allocate(&strategy).await;
    assert!(s3.is_none(), "should fail when max concurrency reached");
}

#[tokio::test]
async fn test_session_manager_close_if_no_session() {
    let mgr = Arc::new(SessionManager::new());
    let closed = mgr.close_if_no_session_and_idle(0, 0).await;
    assert!(closed);
    assert!(mgr.is_closed());
}

// ========== FrameMetadata 往返 ==========

#[test]
fn test_frame_metadata_roundtrip_new_session() {
    let dest = Destination::new(
        Address::new_domain("example.com".to_string()),
        Port::new(443),
        Network::TCP,
    );
    let meta = FrameMetadata::new_session(42, dest);
    let bytes = meta.to_bytes().unwrap();
    let (parsed, _) = FrameMetadata::read_from_bytes(&bytes).unwrap();
    assert_eq!(parsed.session_id(), 42);
    assert_eq!(parsed.session_status(), SessionStatus::New);
    assert!(parsed.target().is_some());
}

#[test]
fn test_frame_metadata_roundtrip_end_session() {
    let meta = FrameMetadata::end_session(7);
    let bytes = meta.to_bytes().unwrap();
    let (parsed, _) = FrameMetadata::read_from_bytes(&bytes).unwrap();
    assert_eq!(parsed.session_id(), 7);
    assert_eq!(parsed.session_status(), SessionStatus::End);
}

#[test]
fn test_frame_metadata_roundtrip_keep_alive() {
    let meta = FrameMetadata::keep_alive(99);
    let bytes = meta.to_bytes().unwrap();
    let (parsed, _) = FrameMetadata::read_from_bytes(&bytes).unwrap();
    assert_eq!(parsed.session_id(), 99);
    assert_eq!(parsed.session_status(), SessionStatus::KeepAlive);
}

#[test]
fn test_frame_metadata_udp_target() {
    let dest = Destination::new(
        Address::ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        Port::new(53),
        Network::UDP,
    );
    let meta = FrameMetadata::new_session(10, dest);
    let bytes = meta.to_bytes().unwrap();
    let (parsed, _) = FrameMetadata::read_from_bytes(&bytes).unwrap();
    assert_eq!(parsed.session_id(), 10);
    assert!(parsed.is_udp_target());
}

// ========== ServerWorker 集成 ==========

#[tokio::test]
async fn test_server_worker_new_and_close() {
    let worker = ServerWorker::new(Arc::new(MockDispatcher));
    assert!(!worker.is_closed());
    assert_eq!(worker.active_connections().await, 0);
    worker.close();
    assert!(worker.is_closed());
}

#[tokio::test]
async fn test_server_worker_dispatch_fails_with_mock() {
    let worker = ServerWorker::new(Arc::new(MockDispatcher));
    let dest = Destination::new(
        Address::new_domain("example.com".to_string()),
        Port::new(443),
        Network::TCP,
    );
    let link_writer = Arc::new(tokio::sync::Mutex::new(None::<Box<dyn Writer>>));
    let meta = FrameMetadata::new_session(1, dest);
    let result =
        worker.handle_normal_new(&meta, xray_buf::multi::MultiBuffer::new(), &link_writer).await;
    assert!(result.is_err());
}

#[test]
fn test_server_is_mux_destination() {
    let d_mux = Destination::new(
        Address::new_domain(MUX_COOL_ADDRESS.to_string()),
        Port::new(9527),
        Network::TCP,
    );
    assert!(Server::is_mux_destination(&d_mux));

    let d_normal = Destination::new(
        Address::new_domain("example.com".to_string()),
        Port::new(443),
        Network::TCP,
    );
    assert!(!Server::is_mux_destination(&d_normal));
}

// ========== ClientWorker 集成 ==========

#[tokio::test]
async fn test_client_worker_allocate_session() {
    let worker = loop_worker(ClientStrategy::default());
    let session = worker.allocate_session().await;
    assert!(session.is_some());
    let s = session.unwrap();
    assert!(!s.is_closed());
    assert_eq!(worker.session_count(), 1);
}

#[tokio::test]
async fn test_client_worker_max_concurrency() {
    let strategy = ClientStrategy { max_concurrency: 1, max_connection: 0 };
    let worker = loop_worker(strategy);
    let s1 = worker.allocate_session().await;
    assert!(s1.is_some());
    let s2 = worker.allocate_session().await;
    assert!(s2.is_none(), "should fail when max concurrency reached");
}

#[tokio::test]
async fn test_client_worker_close() {
    let worker = loop_worker(ClientStrategy::default());
    assert!(!worker.is_closed());
    worker.close();
    assert!(worker.is_closed());
}

#[tokio::test]
async fn test_client_worker_is_full_with_max_connection() {
    let strategy = ClientStrategy { max_concurrency: 0, max_connection: 1 };
    let worker = loop_worker(strategy);
    assert!(!worker.is_full());
    assert!(!worker.is_closing());

    let _s = worker.allocate_session().await;
    assert!(worker.is_closing());
    assert!(worker.is_full());
}

// ========== ClientManager 集成 ==========

struct AlwaysFailPicker;

#[async_trait::async_trait]
impl WorkerPicker for AlwaysFailPicker {
    async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
        None
    }
}

#[tokio::test]
async fn test_client_manager_dispatch_fails() {
    let mgr = ClientManager::new(false, Box::new(AlwaysFailPicker));
    let result = mgr.dispatch().await;
    assert!(result.is_err());
}

struct SingleWorkerPicker {
    worker: Arc<ClientWorker>,
}

#[async_trait::async_trait]
impl WorkerPicker for SingleWorkerPicker {
    async fn pick_available(&self) -> Option<Arc<ClientWorker>> {
        Some(self.worker.clone())
    }
}

#[tokio::test]
async fn test_client_manager_dispatch_success() {
    let worker = loop_worker(ClientStrategy::default());
    let mgr = ClientManager::new(true, Box::new(SingleWorkerPicker { worker }));
    let result = mgr.dispatch().await;
    assert!(result.is_ok());
}

// ========== Session 关闭信号 ==========

#[tokio::test]
async fn test_session_close_signal() {
    let mgr = Arc::new(SessionManager::new());
    let strategy = ClientStrategy::default();
    let s = mgr.allocate(&strategy).await.unwrap();

    let mut rx = s.done_receiver();
    assert!(!s.is_closed());

    s.close().await;
    assert!(s.is_closed());

    let changed = rx.changed().await;
    assert!(changed.is_ok());
    assert!(*rx.borrow_and_update());
}

// ========== IncrementalWorkerPicker 集成 ==========

#[tokio::test]
async fn test_incremental_picker_empty_initially() {
    use xray_mux::client::{DialingWorkerFactory, IncrementalWorkerPicker};

    let factory =
        Arc::new(DialingWorkerFactory::new(Arc::new(NopUnderlying), ClientStrategy::default()));
    let picker = IncrementalWorkerPicker::new(factory);
    assert_eq!(picker.worker_count().await, 0);
}

// ========== process_frame E2E 多路复用 ==========

/// 成功 Dispatcher：返回空 Cursor 包装的 Link，记录所有 dispatch 的 dest。
struct SuccessDispatcher {
    dests: Arc<tokio::sync::Mutex<Vec<Destination>>>,
}

#[async_trait::async_trait]
impl Dispatcher for SuccessDispatcher {
    async fn dispatch(&self, dest: Destination) -> Result<Link, DispatchError> {
        self.dests.lock().await.push(dest);
        // ponytail: 返回空 Cursor，反向 task 立即 EOF 退出（多 session 反向回写另见 follow-up）
        let reader: Box<dyn xray_buf::io::Reader> =
            xray_buf::io::new_reader(std::io::Cursor::new(Vec::<u8>::new()));
        let writer: Box<dyn Writer> =
            xray_buf::io::new_writer(std::io::Cursor::new(Vec::<u8>::new()));
        Ok(Link { reader, writer })
    }
}

/// 端到端验证：单 TCP 字节流上多 session frame 复用 → process_frame 分发。
///
/// 构造 2 个 session 的 New + data + End 序列，调 process_frame 循环，验证：
/// - 4 个 metadata 帧全部正确解析
/// - dispatcher 收到 2 个不同 dest（顺序保留）
/// - EOF 干净退出（Ok(false)）
#[tokio::test]
async fn test_e2e_multi_session_dispatch_via_process_frame() {
    use xray_buf::{io::new_reader, reader::BufferedReader};
    use xray_common::serial;

    let dests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let dispatcher = Arc::new(SuccessDispatcher { dests: dests.clone() });
    let worker = ServerWorker::new(dispatcher);

    let dest1 =
        Destination::new(Address::new_domain("a.com".to_string()), Port::new(80), Network::TCP);
    let dest2 =
        Destination::new(Address::new_domain("b.com".to_string()), Port::new(80), Network::TCP);

    // 构造字节流：session 1 New + data + End, session 2 New + data + End
    let mut bytes = Vec::new();
    FrameMetadata::new_session(1, dest1.clone()).write_to(&mut bytes).unwrap();
    bytes.extend_from_slice(&serial::write_uint16(5));
    bytes.extend_from_slice(b"hello");
    FrameMetadata::end_session(1).write_to(&mut bytes).unwrap();
    FrameMetadata::new_session(2, dest2.clone()).write_to(&mut bytes).unwrap();
    bytes.extend_from_slice(&serial::write_uint16(5));
    bytes.extend_from_slice(b"world");
    FrameMetadata::end_session(2).write_to(&mut bytes).unwrap();

    let reader = new_reader(std::io::Cursor::new(bytes));
    let mut br = BufferedReader::new(reader);
    let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let mut frame_count = 0;
    loop {
        match worker.process_frame(&mut br, &link_writer).await {
            Ok(true) => frame_count += 1,
            Ok(false) => break,
            Err(e) => panic!("process_frame error: {:?}", e),
        }
    }

    // 4 个 metadata 帧：New(s1) + End(s1) + New(s2) + End(s2)
    // data 是 New frame 的伴随 payload（OPTION_DATA），不是独立 metadata 帧
    assert_eq!(frame_count, 4);

    let dests_guard = dests.lock().await;
    assert_eq!(dests_guard.len(), 2);
    assert_eq!(dests_guard[0].address().to_string(), "a.com");
    assert_eq!(dests_guard[1].address().to_string(), "b.com");
}

/// 验证 process_frame 处理 Keep 帧：data 路由到已注册 session.output 不 panic。
#[tokio::test]
async fn test_e2e_keep_frame_routes_to_existing_session() {
    use xray_buf::{io::new_reader, reader::BufferedReader};
    use xray_common::bitmask::Bitmask;
    use xray_mux::frame::OPTION_DATA;

    let dests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let dispatcher = Arc::new(SuccessDispatcher { dests });
    let worker = ServerWorker::new(dispatcher);

    // 通过 SessionManager.allocate 创建 session（Session::new 为 pub(crate)）
    let strategy = ClientStrategy::default();
    let session = worker.session_manager().allocate(&strategy).await.unwrap();
    let sid = session.id();

    // 构造 Keep + data 帧（session.output 为 None，写入是 no-op，但不 panic）
    let mut bytes = Vec::new();
    let mut option = Bitmask::default();
    option.set(OPTION_DATA);
    let keep_meta = FrameMetadata::new(sid, SessionStatus::Keep, option);
    keep_meta.write_to(&mut bytes).unwrap();
    bytes.extend_from_slice(&xray_common::serial::write_uint16(5));
    bytes.extend_from_slice(b"keep!");

    let reader = new_reader(std::io::Cursor::new(bytes));
    let mut br = BufferedReader::new(reader);
    let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let result = worker.process_frame(&mut br, &link_writer).await;
    assert!(result.is_ok());
    assert!(result.unwrap());
    assert!(!session.is_closed());
}

/// 验证空输入时 process_frame 干净返 Ok(false)。
#[tokio::test]
async fn test_e2e_process_frame_clean_eof() {
    use xray_buf::{io::new_reader, reader::BufferedReader};

    let dests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let dispatcher = Arc::new(SuccessDispatcher { dests });
    let worker = ServerWorker::new(dispatcher);

    let reader = new_reader(std::io::Cursor::new(Vec::<u8>::new()));
    let mut br = BufferedReader::new(reader);
    let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let result = worker.process_frame(&mut br, &link_writer).await;
    assert!(result.is_ok());
    assert!(!result.unwrap()); // Ok(false) = EOF
}

// ========== 车道调度 E2E（GH #140） ==========

/// carrier 上行写端探针：每帧固定耗时（模拟真实 carrier 背压），并记录落盘的
/// 帧状态字节序（0x01 New / 0x02 Keep / 0x03 End）。
struct CarrierProbe {
    inner: Box<dyn Writer>,
    frames: Arc<std::sync::Mutex<Vec<(std::time::Instant, u8)>>>,
}

const CARRIER_FRAME_DELAY: std::time::Duration = std::time::Duration::from_millis(30);
const END_STATUS: u8 = 0x03;

impl Writer for CarrierProbe {
    fn write_multi_buffer<'a>(
        &'a mut self,
        mb: xray_buf::multi::MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let status = {
                let head = mb.iter().next().expect("mux frame head");
                head.bytes()[4]
            };
            tokio::time::sleep(CARRIER_FRAME_DELAY).await;
            #[allow(
                clippy::disallowed_methods,
                reason = "测试：帧落盘时刻夹具（只量相对时延，不进生产时钟面）"
            )]
            let now = std::time::Instant::now();
            self.frames.lock().unwrap().push((now, status));
            self.inner.write_multi_buffer(mb).await
        })
    }
}

/// 服务端 sink：上游永不发数据（会话保持存活），下行丢弃。
struct DrainDispatcher {
    upstream: std::sync::Mutex<Vec<xray_buf::pipe::Writer>>,
}

#[async_trait::async_trait]
impl Dispatcher for DrainDispatcher {
    async fn dispatch(&self, _dest: Destination) -> Result<Link, DispatchError> {
        let (reader, writer) = xray_buf::pipe::new();
        self.upstream.lock().unwrap().push(writer);
        Ok(Link { reader: Box::new(reader), writer: Box::new(xray_buf::writer::Discard) })
    }
}

async fn wait_frames(frames: &Arc<std::sync::Mutex<Vec<(std::time::Instant, u8)>>>, want: usize) {
    for _ in 0..1_000 {
        if frames.lock().unwrap().len() >= want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    panic!("carrier 在超时内没有写出 {want} 帧");
}

async fn wait_status(
    frames: &Arc<std::sync::Mutex<Vec<(std::time::Instant, u8)>>>,
    status: u8,
) -> usize {
    for _ in 0..1_000 {
        if let Some(index) = frames.lock().unwrap().iter().position(|frame| frame.1 == status) {
            return index;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    panic!("carrier 在超时内没有写出状态 {status:#04X} 的帧");
}

/// 真实 mux 双流配置下的控制帧时延（GH #140 验收）：一条 carrier 承载 8 条
/// 数据洪峰会话 + 1 条控制会话，carrier 每帧固定耗时 30 ms（模拟背压）。
///
/// 量的是控制会话的 End 帧落盘时越过了多少帧数据：车道闸门应让它只等当前在写
/// 的那一帧；FIFO 排队（旧实现）下它会排在全部洪峰会话之后。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_end_frame_latency_bounded_under_data_flood() {
    use std::{
        sync::Mutex as StdMutex,
        time::{Duration, Instant},
    };

    use tokio::sync::Mutex as AsyncMutex;
    use xray_buf::{buffer::Buffer, multi::MultiBuffer, pipe, reader::BufferedReader};

    const FLOOD_SESSIONS: usize = 8;
    const FLOOD_CHUNKS: usize = 8;
    // 16 KiB 块与提粒后的帧同宽：8 KiB 块在 16K 帧化下全链只出 ~18 个 carrier
    // 回合，wait_frames(20) 永不满足；字节量翻倍才能铺满闸门。
    const FLOOD_CHUNK_BYTES: usize = 16 * 1024;
    // 车道闸门：End 只等「当前在写的一帧 + 至多一次调度插入」。FIFO 队列深度
    // 是全洪峰会话（≥ FLOOD_SESSIONS - 1），因此本阈值足以区分两种调度。
    const BOUNDED_FRAMES: usize = 3;

    let frames = Arc::new(StdMutex::new(Vec::<(Instant, u8)>::new()));
    let (server_read, client_write) = pipe::new();
    let (client_read, server_write) = pipe::new();

    let client = ClientWorker::new(
        Link {
            reader: Box::new(client_read),
            writer: Box::new(CarrierProbe {
                inner: Box::new(client_write),
                frames: Arc::clone(&frames),
            }),
        },
        ClientStrategy::default(),
    );

    let server = Arc::new(ServerWorker::new(Arc::new(DrainDispatcher {
        upstream: StdMutex::new(Vec::new()),
    })));
    let mut frame_reader = BufferedReader::new(Box::new(server_read));
    let link_writer: Arc<AsyncMutex<Option<Box<dyn Writer>>>> =
        Arc::new(AsyncMutex::new(Some(Box::new(server_write))));
    let monitor = server.spawn_monitor(Arc::clone(&link_writer));
    let frame_server = Arc::clone(&server);
    #[allow(clippy::disallowed_methods, reason = "测试：carrier 帧处理泵")]
    tokio::spawn(async move {
        while matches!(frame_server.process_frame(&mut frame_reader, &link_writer).await, Ok(true))
        {
        }
        frame_server.close();
        monitor.abort();
    });

    let dest = Destination::new(Address::new_domain("drain.internal"), Port::new(80), Network::TCP);

    // 8 条数据会话：每条连写 8 个 16 KiB 块（首帧 New 之后全是 Keep+数据）
    let mut flood_inputs = Vec::new();
    for _ in 0..FLOOD_SESSIONS {
        let (req_rd, req_wr) = pipe::new();
        let (resp_rd, resp_wr) = pipe::new();
        drop(resp_rd); // 服务端不产生下行
        let worker = Arc::clone(&client);
        let target = dest.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：洪峰会话 dispatch 任务")]
        tokio::spawn(async move {
            worker
                .dispatch(&target, Link { reader: Box::new(req_rd), writer: Box::new(resp_wr) })
                .await
        });
        flood_inputs.push(req_wr);
    }
    for mut input in flood_inputs {
        #[allow(clippy::disallowed_methods, reason = "测试：洪峰数据注入任务")]
        tokio::spawn(async move {
            for _ in 0..FLOOD_CHUNKS {
                let mb = MultiBuffer::from_buffer(Buffer::from_vec(vec![0x5A; FLOOD_CHUNK_BYTES]));
                if input.write_multi_buffer(mb).await.is_err() {
                    break;
                }
            }
        });
    }

    // 控制会话：小载荷 + 主动关闭 ⇒ End 帧（控制车道）
    let (ctl_rd, mut ctl_wr) = pipe::new();
    let (ctl_resp_rd, ctl_resp_wr) = pipe::new();
    drop(ctl_resp_rd);
    let worker = Arc::clone(&client);
    let target = dest.clone();
    #[allow(clippy::disallowed_methods, reason = "测试：控制会话 dispatch 任务")]
    tokio::spawn(async move {
        worker
            .dispatch(&target, Link { reader: Box::new(ctl_rd), writer: Box::new(ctl_resp_wr) })
            .await
    });
    ctl_wr
        .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(vec![0x11; 64])))
        .await
        .expect("control payload");

    // 等全部 New 帧出完、数据帧铺满闸门（20 帧后剩余 ~6 个回合数据在排队）
    wait_frames(&frames, 20).await;
    let writes_at_close = frames.lock().unwrap().len();
    #[allow(clippy::disallowed_methods, reason = "测试：控制帧时延测量起点（相对时延夹具）")]
    let closed_at = Instant::now();
    let _ = ctl_wr.close();

    let end_index = wait_status(&frames, END_STATUS).await;
    let elapsed = closed_at.elapsed();
    assert!(
        end_index >= writes_at_close,
        "首个 End 帧早于本次关会话（基线不可比：{} < {writes_at_close}）",
        end_index
    );
    let overtaken = end_index - writes_at_close;
    if overtaken > BOUNDED_FRAMES {
        let log = frames.lock().unwrap();
        for (index, (at, status)) in log.iter().enumerate().skip(writes_at_close.saturating_sub(2))
        {
            let (sign, offset) = if *at >= closed_at {
                ("+", at.duration_since(closed_at))
            } else {
                ("-", closed_at.duration_since(*at))
            };
            eprintln!("frame[{index}] status={status:#04X} {sign}{offset:?} rel close");
        }
    }
    eprintln!(
        "control End latency: {elapsed:?} after {overtaken} data frames \
         (bound {BOUNDED_FRAMES}, flood {FLOOD_SESSIONS} sessions, \
         {CARRIER_FRAME_DELAY:?}/frame)"
    );
    assert!(
        overtaken <= BOUNDED_FRAMES,
        "End 帧越过了 {overtaken} 帧数据（车道闸门失效时约为 {FLOOD_SESSIONS}）"
    );
    // 时延上界是兜底（区分调度形态靠上面的帧数）：FIFO 排在 8 个洪峰会话之后
    // ≈ 8 × 帧时，车道闸门只等一帧。
    assert!(
        elapsed < Duration::from_millis(400),
        "End 帧时延 {elapsed:?} 超出兜底上限（帧时 {CARRIER_FRAME_DELAY:?} × 队列 {FLOOD_SESSIONS}）"
    );
}
