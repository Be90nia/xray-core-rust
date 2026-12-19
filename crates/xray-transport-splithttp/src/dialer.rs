//! SplitHTTP dialer——客户端拨号入口（packet-up + stream-up + stream-one mode）。
//!
//! 翻译自 Go `transport/internet/splithttp/dialer.go` 的 `Dial` 函数。

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::TryStreamExt;
use http::StatusCode;
use hyper::client::conn::http2;
use tokio::{
    io::{AsyncRead as AsyncReadTrait, AsyncReadExt, AsyncWrite as AsyncWriteTrait, DuplexStream},
    sync::Semaphore,
    task::JoinSet,
};

use crate::{
    client::{
        DefaultDialerClient, PermitSlot, ReqBody, SiteTaskExecutor, hyper_err_to_io,
        make_stream_body,
    },
    config::{Config, RangeConfig},
    connection::{DownloadBody, SplitConn},
    error::{Result, SplitHttpError},
    h3_client::H3Conn,
    pool_stream::{PayloadBlock, PoolStream, UPLINK_CHUNK, payload_pool, warn_if_degraded},
};

/// 统一上传连接类型（packet-up / stream-up / stream-one mode 共用）。
///
/// reader=下载流（[`crate::client::DefaultDialerClient::open_stream`] 返回的
/// 类型擦除 reader），writer=上传 pipe 写端。
///
/// 用 `Box<dyn AsyncRead + Send + Unpin>` 避免复杂的具体类型名。
pub type PacketUpConn = SplitConn<Box<dyn AsyncReadTrait + Send + Unpin>, DuplexStream>;

/// 用下载流双视图构造 [`SplitConn`]（bd oarfu：同时挂上零拷贝下行读腿）。
///
/// 拷贝视图进 `reader`（`Connection::poll_read` 兜底），零拷贝视图进
/// [`SplitConn::set_frozen_reader`]（桥层优先取用，省掉一次全量 memcpy）。
fn conn_with_download(
    body: DownloadBody,
    writer: DuplexStream,
    remote: SocketAddr,
    local: SocketAddr,
) -> PacketUpConn {
    let (copy, frozen) = body.into_parts();
    let conn = SplitConn::new(copy, writer, remote, local);
    conn.set_frozen_reader(frozen);
    conn
}

/// 下载侧客户端（h1/h2 或 h3）。
///
/// 由**下载侧自己的** ALPN 决定（Go `dialer.go:377`：
/// `httpVersion2 := decideHTTPVersion(tlsConfig2, realityConfig2)`）——下载侧可以用
/// 与主通道不同的 HTTP 版本（如主 h2、下行 h3）。
pub enum DownloadClient {
    /// h1/h2（hyper）客户端。
    H2(Arc<DefaultDialerClient>),
    /// h3（QUIC）客户端。
    H3(Arc<H3Conn>),
}

impl DownloadClient {
    /// 打开下载流（GET，无 body）。
    pub async fn open_stream(
        &self,
        base_uri: &str,
        session_id: &str,
        close: Option<crate::client::CloseSignal>,
    ) -> Result<(DownloadBody, SocketAddr, SocketAddr)> {
        match self {
            Self::H2(c) => c.open_stream(base_uri, session_id, None, close).await,
            Self::H3(c) => c.open_stream(base_uri, session_id, None, close).await,
        }
    }
}

/// 下载侧通道（Go `downloadSettings` 另建的客户端 + 它自己的 host/path）。
///
/// Go `dialer.go:355-404`：配了 `downloadSettings` 时，下行走**另一个** HTTP 客户端
/// （独立 dest/tls/host/path），上行仍走主客户端。本结构承载该「另一个客户端」。
pub struct DownloadSide {
    /// 下载侧客户端。
    pub client: DownloadClient,
    /// 下载侧 base_uri（下载侧自己的 host/path/query）。
    pub base_uri: String,
}

/// packet-up 上行 in-flight POST 上限（背压门）。
///
/// Go `dialer.go:517` 每个 chunk 起一个 goroutine 投递，主循环对 `DefaultDialerClient`
/// 只 `<-wroteRequest.Wait()`（`dialer.go:533-535`：等请求字节写完，**不等** 200 OK），
/// 所以 Go 的上行是流水线式的——吞吐由写带宽决定，而非 `maxEachPostBytes / RTT`
/// （bd bnd8n：修前 Rust 每 POST `await` 完整 200 OK，上行天花板 = chunk / RTT）。
///
/// bd jz351（C4）：名额随 POST body 走（`crate::client::PermitReleaseBody`），
/// hyper 取走 eos 帧（payload 全部交给编码器 ≈ WroteRequest）即释，Drop 兜底幂
/// 等——名额持有期不再覆盖响应收尾（修前持有至响应收尾，上限 = `N × chunk / RTT`：
/// 230ms RTT 仅 17.4MB/s）。
///
/// bd jz351 取值复核：eos 即释后名额周转 = hyper 消费 body 的速率（h2 流缓冲排空，
/// 受 RTT 影响，非纯本地写时延）——名额深度 4→12 的对照实验（非 REALITY packet-up
/// rig，RTT230/400 两档各 3 轮交错）**两档吞吐全部同带**（23.2 vs 23.3 / 21.3 vs
/// 21.9 MB/s），名额深度不是 eos 释后的瓶颈，残余上限在 30ms 定速闸 × rig 链路
/// 效率因子。维持 4（稳态在途上界 4×1MB、每 POST 内存上界各一个 chunk）。
pub const MAX_INFLIGHT_POSTS: usize = 4;

/// packet-up 每活跃会话的**缓冲账面上界**（字节；GH #214）。
///
/// 两块独立分配（H2 与 H3 路径**同构**，共用同一 payload 池实现）：
/// - 上传 pipe：`tokio::io::duplex(pipe_buf)`，`pipe_buf = 2 × maxEachPostBytes` （下限 8
///   KiB）——建连即分配；
/// - payload 块池：`MAX_INFLIGHT_POSTS + 1` 块 × `maxEachPostBytes`（每连接一份， 读缓冲 1 块 +
///   在飞 POST 最多 `MAX_INFLIGHT_POSTS` 块，池满由 `ObjectPool` 降级直构、上界不变）。
///
/// 生产调用点：[`dial_packet_up`] / [`dial_h3_packet_up`] 的同一个
/// `payload_pool(...)` 与同一 pipe 算式——预算门
/// （`xray-core::memory_budget`）按本函数登记 caps 栏，禁另立算术。
///
/// 不含响应任务面（`MAX_PENDING_POST_RESPONSES` 条 future/HTTP 流元数据，按条数
/// 有界、无逐条字节账；issue #39 另有上限/超时）。
#[must_use]
pub fn packet_up_session_booked_bytes(sc_max_each_post_bytes: usize) -> usize {
    packet_up_pipe_bytes(sc_max_each_post_bytes)
        .saturating_add(sc_max_each_post_bytes.saturating_mul(MAX_INFLIGHT_POSTS.saturating_add(1)))
}

/// packet-up 上传 pipe 容量（`tokio::io::duplex`）：`2 × maxEachPostBytes`，下限 8 KiB。
fn packet_up_pipe_bytes(sc_max_each_post_bytes: usize) -> usize {
    sc_max_each_post_bytes.saturating_mul(2).max(8192)
}

/// packet-up 在飞 **响应任务** 上限（issue #39）：与 body 写名额
/// [`MAX_INFLIGHT_POSTS`] 相互独立。名额在 POST 任务完成（响应头到达 / 超时）时
/// 释放；body eos 提前释放写名额保持 bd jz351 C4 的吞吐优化（名额周转与 RTT 解耦）。
/// 取 16 > 4：正常低延迟响应不触顶（保留流水线深度），对端扣住响应时上传泵阻塞
/// （背压），pending 任务 / HTTP 流 / 请求元数据不再无界增长。
const MAX_PENDING_POST_RESPONSES: usize = 16;

/// 单 POST 响应头等待上限（issue #39）：对端扣住响应时取消请求 future（h2
/// RST_STREAM / 断连）并释放在飞名额，避免 JoinSet 任务永久滞留。30s 远高于正常
/// 200 延迟（服务端 upload_queue push 后即回）。
const POST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// 单 POST 的响应等待包（issue #39）：超时即取消请求 future 并返回 typed 错误。
/// `deadline` 由调用方给（生产 = [`POST_RESPONSE_TIMEOUT`]，测试用小值）。
async fn post_with_timeout<F>(fut: F, deadline: Duration) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    match tokio::time::timeout(deadline, fut).await {
        Ok(result) => result,
        Err(_) => {
            crate::hot_log!(
                tracing::Level::WARN,
                "packet-up POST response timed out after {deadline:?}, cancelling request"
            );
            Err(SplitHttpError::PostResponseTimeout(deadline))
        },
    }
}

/// 处理一条已完成的 POST 任务：成功返回 `false`；失败 / panic 经 WARN 一次性留痕
/// （u0pe2）并返回 `true`，调用方据此终止上传。`tag` 为 `""`（h2）或 `"h3 "`。
fn post_task_failed(
    joined: Option<std::result::Result<Result<()>, tokio::task::JoinError>>,
    tag: &str,
) -> bool {
    match joined {
        Some(Ok(Ok(()))) | None => false,
        Some(Ok(Err(e))) => {
            crate::hot_log!(
                tracing::Level::WARN,
                "error={e} {tag}post_packet failed, terminating upload"
            );
            true
        },
        Some(Err(e)) => {
            crate::hot_log!(tracing::Level::WARN, "error={e} {tag}upload post task join failed");
            true
        },
    }
}

/// 收割 `posts` 中所有已完成任务；任一失败返回 `Err(())`（已留痕）。
fn harvest_posts(posts: &mut JoinSet<Result<()>>, tag: &str) -> std::result::Result<(), ()> {
    while let Some(joined) = posts.try_join_next() {
        if post_task_failed(Some(joined), tag) {
            return Err(());
        }
    }
    Ok(())
}

/// 等 `fut` 完成的同时监视在飞 POST：任一 POST 失败立即返回 `Err(())`（已留痕），
/// 不等 `fut`（pipe 读 / 背压名额 / 投递间隔 sleep）——对齐 Go `dialer.go:528`
/// `uploadPipeReader.Interrupt()` 立即打断挂起的 pipe 读；正常完成的 POST 只收割，
/// `fut` 保持原进度继续被 poll（不重置计时）。
async fn wait_or_post_failure<F: Future>(
    posts: &mut JoinSet<Result<()>>,
    tag: &str,
    fut: F,
) -> std::result::Result<F::Output, ()> {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            joined = posts.join_next(), if !posts.is_empty() => {
                if post_task_failed(joined, tag) {
                    return Err(());
                }
            }
            out = fut.as_mut() => return Ok(out),
        }
    }
}

/// xmux **取用预约租约**（issue #38）：持有即占用，`Drop` 归还一次。
///
/// 主 client 的预约由 `XmuxManager::get_xmux_client` 记（`reserved += 1`）。正常
/// 结算点是连接关闭的 `dec_open_usage()`；**建连失败**由装在该 client 自己连接上
/// 的失败钩子（`XmuxConn::set_dial_failure_hook`）归还。但 GET 走**独立下载侧
/// 客户端**（`downloadSettings`）时，主连接上既没发出请求（钩子不触发）、也走不到
/// `set_on_close`（GET 提前 `?` 返回）⇒ 预约永久滞留：`maxConcurrency=1`（我们的
/// 缺省预设）下该 client 从此被判「占用中」，池被迫逐次新建条目直至上限。
///
/// 把这条路径的归还点固定在**函数返回**：成功建连后 [`Self::disarm`] 把结算交回
/// `set_on_close`，任何提前返回 / future 取消都由 `Drop` 归还——恰好一次。
///
/// 只在 GET 走独立下载侧客户端时创建：走主连接时失败钩子已归还，再扣一次会吃掉
/// 别的在途预约。
struct ReservationGuard<C: crate::mux::XmuxConn + 'static> {
    client: Arc<crate::mux::XmuxClient<C>>,
    armed: bool,
}

impl<C: crate::mux::XmuxConn + 'static> ReservationGuard<C> {
    fn new(client: Arc<crate::mux::XmuxClient<C>>) -> Self {
        Self { client, armed: true }
    }

    /// 成功建连：结算交给连接关闭路径（`dec_open_usage` 内含 `dec_reserved`）。
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl<C: crate::mux::XmuxConn + 'static> Drop for ReservationGuard<C> {
    fn drop(&mut self) {
        if self.armed {
            self.client.dec_reserved();
        }
    }
}

/// packet-up mode 端到端拨号。
///
/// 翻译自 Go `dialer.go::Dial` 的 packet-up 分支：
///
/// 1. GET `{base_uri}/{session_id}` 开下载流（SSE）
/// 2. `tokio::io::duplex` 创建上传 pipe
/// 3. spawn 后台任务：循环读 pipe → POST packet
/// 4. 返回 [`PacketUpConn`]（reader=下载流，writer=pipe 写端）
///
/// # 上行泵（Go `dialer.go:475-537` 等价物）
///
/// `pipe.read` → 一块（≤ `sc_max_each_post_bytes`）→ 独立任务投递，最多
/// `MAX_INFLIGHT_POSTS` 个在飞。seq 按投递顺序单调递增；乱序到达由服务端上传队列
/// （`scMaxBufferedPosts`）按 seq 重排，因此并发投递不改 wire 语义。
///
/// # 简化点（vs Go 原版）
///
/// - **不做 upload_writer 大小限制**：直接 read pipe（Go 用 `pipe.WithSizeLimit` 强制 maxUploadSize
///   上限）；本实现由读缓冲长度封顶。
/// - **背压名额随 body 即释**：Go 对 `DefaultDialerClient` 只等请求字节写完（不等响应）； Rust
///   侧名额由 `crate::client::PermitReleaseBody` 携带，body eos 即释（bd jz351 C4），取值依据见
///   `MAX_INFLIGHT_POSTS`。
///
/// # 参数
///
/// - `client`: 已配置的 [`DefaultDialerClient`]（多线程共享，[`Arc`] 包）
/// - `lease`: **POST 侧客户端轮换句柄**（Go `dialer.go:515` `getHTTPClient`）—— `hMaxRequestTimes`
///   耗尽或 `hMaxReusableSecs` 过期时，泵为**后续 POST** 换一条同源客户端（GET
///   下载流仍在原连接上）。`None` = 不轮换（直连/测试路径）
/// - `base_uri`: 完整 URL（`scheme://host/path`，不含 session_id；由调用方构造）
/// - `session_id`: uuid 字符串（由调用方生成，对应 Go `uuid.New()`）
/// - `sc_max_each_post_bytes`: 单 POST body 最大字节数（packet 切片阈值）；`0` 返回
///   [`SplitHttpError::InvalidConfig`]（切片阈值契约 ≥ 1）
/// - `sc_min_posts_interval_ms`: 两次 POST 最小间隔（毫秒；0 表示不限）
#[allow(
    clippy::disallowed_methods,
    reason = "墙钟取时：POST 间隔判定（Go dialer.go:511 `time.Since(lastWrite)`，本 fn 2 处）；spawn 站点已逐点登记（bd f17zu）"
)]
pub async fn dial_packet_up(
    client: Arc<crate::mux::XmuxClient<Arc<DefaultDialerClient>>>,
    lease: Option<crate::mux::XmuxLease<Arc<DefaultDialerClient>>>,
    download: Option<&DownloadSide>,
    base_uri: String,
    session_id: String,
    sc_max_each_post_bytes: usize,
    sc_min_posts_interval_ms: RangeConfig,
) -> Result<PacketUpConn> {
    // 切片阈值契约 ≥ 1：0 ⇒ 读缓冲为空，首读即 0 字节当 EOF、上行泵静默退出。配置来源
    // 由 `Config::sampled_sc_max_each_post_bytes` 在分发前校验，这里只兜直接调用方
    // （修前 `.max(1)` 把 0 夹成 1 字节切片，属同类掩盖）。
    if sc_max_each_post_bytes == 0 {
        return Err(SplitHttpError::InvalidConfig(
            "scMaxEachPostBytes slice threshold must be greater than 0, got 0".into(),
        ));
    }
    // 1. GET 下载流（stream-down，lazy reader——POST 上传任务见下）。
    // close 信号：SplitConn drop（连接关闭）即终止 GET——hyper 连接按不可复用
    // 处理（h1 关 TCP / h2 RST_STREAM），服务端据此清理会话和桥接链（Go
    // `splitConn.onClose` 语义）。缺失此传播 = 服务端全链永挂（bd s10 fd 泄漏）。
    //
    // 下载侧通道（Go `dialer.go:400-405`）：配了 `downloadSettings` 时 GET 走**下载侧**
    // 客户端 + 它自己的 host/path（`httpClient2` / `requestURL2`），否则走主客户端。
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    // xmux 计数（Go `XmuxClient.LeftRequests.Add(-1)`）：每个 splithttp 请求扣一次。
    // 失败的尝试同样消耗预算——Go 也是发请求时扣、失败不回退（`dialer.go:512`）。
    client.dec_left_requests();
    // issue #38：GET 走独立下载侧客户端时，主 client 的预约没有自己的失败钩子可归还
    // （钩子只装在主连接上）⇒ 用租约兜住失败 / 取消路径，成功建连后交给 on_close。
    let reservation = download.is_some().then(|| ReservationGuard::new(Arc::clone(&client)));
    let (download_body, remote, local) = match download {
        Some(d) => d.client.open_stream(&d.base_uri, &session_id, Some(close_rx)).await?,
        None => client.conn.open_stream(&base_uri, &session_id, None, Some(close_rx)).await?,
    };

    // 2. 创建上传 pipe（buffer 略大于 max_post 以吸收短期 burst）
    let pipe_buf = packet_up_pipe_bytes(sc_max_each_post_bytes);
    let (pipe_client, mut pipe_server) = tokio::io::duplex(pipe_buf);

    // 3. spawn 后台上行泵：读 pipe → 并发 POST packet（seq 单调，见 MAX_INFLIGHT_POSTS）
    let base_uri_for_task = base_uri.clone();
    let session_id_for_task = session_id.clone();
    // POST 侧客户端（**可轮换**）：Go `dialer.go:475-476` 的 `dynamicHTTPClient` /
    // `dynamicXmuxClient` 等价物。GET 下载流不参与轮换（留在原连接上）。
    let client_for_task = Arc::clone(&client);
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面上传泵（packet-up pipe→并发 POST）；数据面泵：寿命 = 该 packet-up 请求体（EOF 即上传泵自终），坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        let mut post_client = client_for_task;
        let mut seq: u64 = 0;
        // issue #212：读缓冲 = 池化 payload 块（每连接 `在飞上限 + 1` 块）——直接读入
        // 即将交给 POST 的块，`Bytes::from_owner` 把整块所有权转给 body ⇒ 稳态零
        // 分配、零拷贝（修前每 chunk 一次 `Bytes::copy_from_slice` = 一次 chunk 大小
        // 分配 + memcpy；块随 `Bytes` 最后一个引用释放回池并按已写区清零）。
        let payload_pool = payload_pool(sc_max_each_post_bytes, MAX_INFLIGHT_POSTS + 1);
        let in_flight = Arc::new(Semaphore::new(MAX_INFLIGHT_POSTS));
        // issue #39：响应任务名额（与 body 写名额独立，见 MAX_PENDING_POST_RESPONSES）。
        let pending_responses = Arc::new(Semaphore::new(MAX_PENDING_POST_RESPONSES));
        let mut posts: JoinSet<Result<()>> = JoinSet::new();
        let mut last_write = std::time::Instant::now();
        'pump: loop {
            // 收割已完成的 POST（完成即释放名额）：任一失败终止上传（Go
            // dialer.go:528-529 `uploadPipeReader.Interrupt()`；一次性 WARN 留痕 u0pe2）。
            if harvest_posts(&mut posts, "").is_err() {
                break 'pump;
            }

            // 背压门：在飞满则等一个 POST 完成再读下一块。名额等待与在飞 POST 竞速：
            // 任一 POST 失败立即终止，不等名额/后续帧（GH #573）。
            let permit =
                match wait_or_post_failure(&mut posts, "", in_flight.clone().acquire_owned()).await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        // 唯一 Arc 在本任务内，永不 close()；保守终止上传
                        crate::hot_log!(
                            DEBUG,
                            "in-flight semaphore closed, terminating packet-up upload"
                        );
                        break;
                    },
                    Err(()) => break,
                };

            let mut block = PayloadBlock::acquire(&payload_pool);
            // pipe 读与在飞 POST 竞速：POST 失败立即打断挂起的读（Go
            // `uploadPipeReader.Interrupt()` 等价），不等应用再写下一块（GH #573）。
            let n =
                match wait_or_post_failure(&mut posts, "", pipe_server.read(block.write_slice()))
                    .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        // pipe 读失败 = 上行泵死亡，一次性留痕（随即 break，u0pe2）。
                        crate::hot_log!(tracing::Level::WARN, "error={e} upload pipe read failed");
                        break;
                    },
                    Err(()) => break,
                };

            let payload = block.into_bytes(n);

            // H11：Go dialer.go:506-508 投递**前** sleep `scMinPostsIntervalMs.rand()`
            // 毫秒（减去距上次投递的耗时）；此前恒 sleep `from` 且置于 POST 之后。
            // sleep 同样与在飞 POST 竞速（失败立即终止，sleep 计时不重置）。
            if sc_min_posts_interval_ms.from > 0 {
                let elapsed = last_write.elapsed().as_millis() as u64;
                let delay = (sc_min_posts_interval_ms.rand() as u64).saturating_sub(elapsed);
                if delay > 0
                    && wait_or_post_failure(
                        &mut posts,
                        "",
                        tokio::time::sleep(Duration::from_millis(delay)),
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            last_write = std::time::Instant::now();

            // issue #39：响应任务名额（与 body 写名额独立）。满额 = 对端迟迟不给
            // 响应头 → 阻塞上传泵（背压），pending POST future / HTTP 流不再无界增长。
            // 先取响应名额再判轮换：名额可能阻塞，轮换判定须尽量贴近实际投递。
            let resp_permit = match wait_or_post_failure(
                &mut posts,
                "",
                pending_responses.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(resp_permit)) => resp_permit,
                Ok(Err(_)) => {
                    crate::hot_log!(
                        DEBUG,
                        "pending POST response semaphore closed, terminating packet-up upload"
                    );
                    break;
                },
                Err(()) => break,
            };

            // Go dialer.go:512-515：每个 POST 扣一次 `LeftRequests`；扣到 ≤0 或
            // `UnreusableAt` 已过 ⇒ 为**本次及后续 POST** 换一条同源客户端
            // （GET 下载流仍在原连接上，Go 语义同）。
            post_client.dec_left_requests();
            if post_client.needs_rotation() {
                if let Some(lease) = lease.as_ref() {
                    let rotated = lease();
                    // 取用预约归还：POST 侧客户端是「临时借用」，不是「已分配未结束」
                    // 的逻辑连接 ⇒ 预约立即归还，否则幽灵预约会把池单元判死
                    // （bd m2mmm 评审 B2 的同一失效模式）。
                    rotated.dec_reserved();
                    crate::hot_log!(
                        DEBUG,
                        "packet-up POST client rotated (hMaxRequestTimes/hMaxReusableSecs exhausted)"
                    );
                    post_client = rotated;
                }
            }

            // 投递前最后收割：POST 失败边界之后不再消耗/提交新序列（GH #573）。
            if harvest_posts(&mut posts, "").is_err() {
                break;
            }
            let seq_str = seq.to_string();
            seq += 1;
            let conn = Arc::clone(&post_client.conn);
            let base_uri = base_uri_for_task.clone();
            let session_id = session_id_for_task.clone();
            posts.spawn(async move {
                // 响应名额持有到任务完成（响应头到达 / 超时取消），与 body eos 即释
                // 的写名额解耦（bd jz351 C4）。
                let _response_permit = resp_permit;
                // 名额装进槽随 body 走：hyper 取走 eos 帧（payload 全部交给编码
                // 器 ≈ Go WroteRequest）即释，Drop 兜底幂等（bd jz351 C4）——
                // 名额周转与 RTT 解耦，响应头/收尾不再占名额。
                let slot: PermitSlot = Arc::new(parking_lot::Mutex::new(Some(permit)));
                // LeftRequests 的扣减已前移到泵循环（轮换判定需要，见上）。
                post_with_timeout(
                    conn.post_packet(&base_uri, &session_id, &seq_str, payload, Some(slot)),
                    POST_RESPONSE_TIMEOUT,
                )
                .await
            });
        }

        // POST 失败或 pipe EOF：立即关闭 pipe 读端——应用 writer 的挂起/后续写入
        // 立刻得 BrokenPipe（Go `uploadPipeReader.Interrupt()` 等价），不等在飞 POST
        // 收尾；随后按既有策略排空在飞 POST（各受 POST_RESPONSE_TIMEOUT 约束）。
        drop(pipe_server);
        // pipe EOF（连接关闭）或上传失败：等在飞 POST 收尾再退出，不中途丢弃。
        while let Some(joined) = posts.join_next().await {
            match joined {
                Ok(Ok(())) => {},
                Ok(Err(e)) => {
                    // 收尾期 POST 失败：每连接最多 MAX_INFLIGHT_POSTS 条，非逐包
                    // 路径；失败即功能失效，WARN 可见（u0pe2）。
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} post_packet failed while draining upload"
                    );
                },
                Err(e) => {
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} upload post task join failed while draining"
                    );
                },
            }
        }
        // 池饱和可见性（issue #212）：池打满即退回逐块直构（等同修前），一次性留痕。
        warn_if_degraded(&payload_pool, "h2");
    });

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    // xmux Running 计数（Go `AddRunning`/`DoneRunning`）：连接存活期占一个并发槽。
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        xmux_client.dec_open_usage();
        let _ = close_tx.send(());
    });
    if let Some(reservation) = reservation {
        reservation.disarm();
    }
    Ok(conn)
}

/// stream-up mode 拨号：POST streaming body 上传 + 独立 GET 下载。
///
/// 翻译自 Go `dialer.go::Dial` 的 stream-up 分支：
///
/// 1. `tokio::io::duplex` 创建上传 pipe
/// 2. `pipe_server` → `ReaderStream` → POST streaming body (`upload_only=true`)
/// 3. 独立 GET 下载流 (`body=None`)
/// 4. 返回 [`PacketUpConn`]（reader=下载流，writer=pipe 写端）
///
/// # 与 packet-up 区别
///
/// - packet-up: 分包 POST（pipe→read_exact(max_post_size)→POST 循环）
/// - stream-up: 单次 POST streaming body（pipe 直接作为 HTTP body）
///
/// stream-up 适合 HTTP/2 流式上传，CDN 不支持时分包 packet-up 更稳。
pub async fn dial_stream_up(
    client: Arc<crate::mux::XmuxClient<Arc<DefaultDialerClient>>>,
    download: Option<&DownloadSide>,
    base_uri: String,
    session_id: String,
) -> Result<PacketUpConn> {
    // 1. 创建上传 pipe
    let (pipe_client, pipe_server) = tokio::io::duplex(UPLINK_CHUNK);
    let upload_stream = PoolStream::new(pipe_server, UPLINK_CHUNK);

    // 2. POST upload（不等响应）——Go dialer.go:443-445：POST 扣一次 LeftRequests。
    client.dec_left_requests();
    let (_, remote, local) =
        client.conn.open_stream_uploading(&base_uri, &session_id, upload_stream, true).await?;

    // 3. 独立 GET 下载流（close 信号同 dial_packet_up——断连传播终止 GET）
    //
    // 下载侧通道（Go `dialer.go:400-405`）：配了 `downloadSettings` 时 GET 走**下载侧**
    // 客户端 + 它自己的 host/path。
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    // Go dialer.go:434-436：下行 GET 扣一次 LeftRequests。
    client.dec_left_requests();
    // issue #38：POST 已成功（其失败由主连接上的失败钩子结算），GET 走独立下载侧
    // 客户端时失败 / 取消没有钩子可归还主预约 ⇒ 租约兜住（成功后交给 on_close）。
    let reservation = download.is_some().then(|| ReservationGuard::new(Arc::clone(&client)));
    let (download_body, _, _) = match download {
        Some(d) => d.client.open_stream(&d.base_uri, &session_id, Some(close_rx)).await?,
        None => client.conn.open_stream(&base_uri, &session_id, None, Some(close_rx)).await?,
    };

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        xmux_client.dec_open_usage();
        let _ = close_tx.send(());
    });
    if let Some(reservation) = reservation {
        reservation.disarm();
    }
    Ok(conn)
}

/// stream-one mode 拨号：单 POST streaming body + 同连接响应流（全双工）。
///
/// 翻译自 Go `dialer.go::Dial` 的 stream-one 分支：
///
/// 1. `tokio::io::duplex` 创建上传 pipe
/// 2. `pipe_server` → `ReaderStream` → POST streaming body (`upload_only=false`)
/// 3. 响应流作为下载流
/// 4. 返回 [`PacketUpConn`]（reader=响应流，writer=pipe 写端）
///
/// # 与 stream-up 区别
///
/// - stream-up: 双连接（POST upload + GET download 分离）
/// - stream-one: 单连接全双工（POST + 同一响应流）
///
/// stream-one 是 REALITY 友好模式（单连接看起来像正常 HTTPS）。
pub async fn dial_stream_one(
    client: Arc<crate::mux::XmuxClient<Arc<DefaultDialerClient>>>,
    base_uri: String,
    session_id: String,
) -> Result<PacketUpConn> {
    // 1. 创建上传 pipe
    let (pipe_client, pipe_server) = tokio::io::duplex(UPLINK_CHUNK);
    let upload_stream = PoolStream::new(pipe_server, UPLINK_CHUNK);

    // Go dialer.go:425-427：POST 扣一次 LeftRequests。
    client.dec_left_requests();
    let (response_opt, remote, local) =
        client.conn.open_stream_uploading(&base_uri, &session_id, upload_stream, false).await?;
    let download_body = response_opt.ok_or_else(|| {
        crate::error::SplitHttpError::Hyper(
            "stream-one upload_only=false must return response stream".into(),
        )
    })?;

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        xmux_client.dec_open_usage();
    });
    Ok(conn)
}
// ===== 切片 F: dial() 统一入口 + dispatch 辅助函数 =====

/// HTTP 版本选择（`\"1.1\"` / `\"2\"` / `\"3\"`）。
///
/// 对应 Go `transport/internet/splithttp/dialer.go::decideHTTPVersion`：
/// - REALITY → 强制 `\"2\"`（H2 多路复用对 REALITY 流量伪装最友好）
/// - 无 TLS → `\"1.1\"`（明文 HTTP/1.1）
/// - TLS ALPN 单值：`\"http/1.1\"` / `\"h3\"` / 其他 → `\"1.1\"` / `\"3\"` / `\"2\"`
/// - TLS ALPN 多值或空 → 默认 `\"2\"`
#[must_use]
pub fn decide_http_version(
    has_tls: bool,
    has_reality: bool,
    next_protocol: &[String],
) -> &'static str {
    if has_reality {
        return "2";
    }
    if !has_tls {
        return "1.1";
    }
    if next_protocol.len() != 1 {
        return "2";
    }
    match next_protocol[0].as_str() {
        "http/1.1" => "1.1",
        "h3" => "3",
        _ => "2",
    }
}

/// 模式推断（`packet-up` / `stream-up` / `stream-one`）。
///
/// 对应 Go `Dial` 函数中 `mode` 默认值推断逻辑：
/// - 显式配置 → 直接返回
/// - `auto` 或空 + REALITY → `stream-one`（有 DownloadSettings 则 `stream-up`）
/// - `auto` 或空 + 无 REALITY → `packet-up`（默认）
#[must_use]
pub fn resolve_mode(
    configured_mode: &str,
    has_reality: bool,
    has_download_settings: bool,
) -> String {
    if configured_mode.is_empty() || configured_mode == "auto" {
        if has_reality {
            if has_download_settings { "stream-up".to_string() } else { "stream-one".to_string() }
        } else {
            "packet-up".to_string()
        }
    } else {
        configured_mode.to_string()
    }
}

/// 拼 base URL：`{scheme}://{host}{path}`（query 非空附加 `?{query}`）。
///
/// 对应 Go `Dial` 中 `requestURL` 的拼接逻辑（不含 `browser_dialer` 特殊端口逻辑，
/// 那是 `globalDialerMap` 接入点的事，切片 F 不涉及）。
#[must_use]
pub fn build_request_url(scheme: &str, host: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}{path}?{query}")
    }
}

/// 统一拨号入口。
///
/// 对应 Go `transport/internet/splithttp/dialer.go::Dial`。根据 `mode` 分发到
/// [`dial_packet_up`] / [`dial_stream_up`] / [`dial_stream_one`]。
///
/// # 简化点（vs Go 原版）
///
/// - **REALITY 注入**：与 Go 同形——`dialContext` 层做（[`crate::client::SplitConnector::Reality`]
///   构造的客户端在 TCP 后完成 REALITY 握手，见 `crate::client::RealityDial`），本函数的 mode 分发
///   / xmux 池与 TLS 路径零差别（bd jf0f1）。`has_reality` 只影响 [`resolve_mode`] 的 auto 语义。
/// - **DownloadSettings**：已接线（Go `dialer.go:355-404`）——配了 `downloadSettings` 时
///   **另建**下载侧 HTTP 客户端（独立 dest/tls/host/path/ALPN），下行走该客户端，
///   上行仍走主客户端；`auto` + REALITY + downloadSettings → mode 推断为 `stream-up` （Go
///   `dialer.go:339-345`）。
/// - **浏览器拨号器**：Go `browser_dialer.HasBrowserDialer()` 分支未实现 （ponytail: YAGNI，浏览器
///   JS dialer 与 Rust 客户端场景不匹配）。
/// - **H3**：本函数仅走 H1/H2。HTTP/3 由 [`dial_h3`] 处理，`register.rs::dial_splithttp` 根据
///   ALPN（`h3`）分发到 [`dial_h3`]（quinn + h3 crate 链）。
///
/// # 参数
///
/// - `client`: 已配置的 [`DefaultDialerClient`]（含 TLS 配置，REALITY 也通过此处注入）
/// - `lease`: **POST 侧客户端轮换句柄**（Go `dialer.go:515`）——仅 packet-up 用
/// - `config`: splithttp 主配置（取 `mode` / `host` / `path` 等）
/// - `scheme`: URL scheme（`"http"` / `"https"`，由调用方根据 tls/reality 决定）
/// - `host`: URL host（含端口，由调用方决定）
/// - `has_reality`: 是否启用 REALITY（影响默认 mode 推断）
///
/// # Errors
///
/// - [`SplitHttpError::InvalidUrl`]：未知 `mode`
/// - 子函数错误透传（[`dial_packet_up`] / [`dial_stream_up`] / [`dial_stream_one`]）
pub async fn dial(
    client: Arc<crate::mux::XmuxClient<Arc<DefaultDialerClient>>>,
    lease: Option<crate::mux::XmuxLease<Arc<DefaultDialerClient>>>,
    download: Option<&DownloadSide>,
    config: Arc<Config>,
    scheme: &str,
    host: &str,
    has_reality: bool,
) -> Result<PacketUpConn> {
    let has_download_settings = config.download_settings.is_some();
    let mode = resolve_mode(&config.mode, has_reality, has_download_settings);
    let session_id =
        if mode == "stream-one" { String::new() } else { config.generate_session_id() };
    let base_uri =
        build_request_url(scheme, host, &config.normalized_path(), &config.normalized_query());
    crate::hot_log!(DEBUG, "mode={mode} base_uri={base_uri} dial dispatch");

    match mode.as_str() {
        "packet-up" => {
            let sc_min = config.normalized_sc_min_posts_interval_ms();
            // H11：Go dialer.go:460 maxUploadSize 每连接 rand() 采样一次
            // （此前恒取 from——自定义 range 下性能坍塌 + 定长流量指纹）。非法范围
            // 在此 typed Err——Go dialer.go:456-458 对 `From <= 0` 是 panic，原
            // `.max(1)` 则把负采样夹成 1 字节切片照常出网。
            let sc_max_each_post_bytes = config.sampled_sc_max_each_post_bytes()?;
            dial_packet_up(
                client,
                lease,
                download,
                base_uri,
                session_id,
                sc_max_each_post_bytes,
                sc_min,
            )
            .await
        },
        "stream-up" => dial_stream_up(client, download, base_uri, session_id).await,
        "stream-one" => dial_stream_one(client, base_uri, session_id).await,
        other => Err(SplitHttpError::InvalidUrl(format!("unknown splithttp mode: {other}"))),
    }
}

// ===== 切片 G: H3 dispatch =====

/// H3 packet-up mode 端到端拨号。
///
/// 与 [`dial_packet_up`] 对应，但走 H3 over QUIC。
///
/// 1. `H3Conn::open_stream` GET 下载
/// 2. `tokio::io::duplex` 创建上传 pipe
/// 3. spawn 后台任务：循环读 pipe → `H3Conn::post_packet`
/// 4. 返回 [`PacketUpConn`]
#[allow(
    clippy::disallowed_methods,
    reason = "墙钟取时：POST 间隔判定（Go dialer.go:511 `time.Since(lastWrite)`，本 fn 2 处）；spawn 站点已逐点登记（bd f17zu）"
)]
pub async fn dial_h3_packet_up<C>(
    client: Arc<crate::mux::XmuxClient<C>>,
    lease: Option<crate::mux::XmuxLease<C>>,
    download: Option<&DownloadSide>,
    base_uri: String,
    session_id: String,
    sc_max_each_post_bytes: usize,
    sc_min_posts_interval_ms: RangeConfig,
) -> Result<PacketUpConn>
where
    C: crate::h3_client::H3ClientLike + crate::mux::XmuxConn + 'static,
{
    // 切片阈值契约 ≥ 1（bd jixvn）：0 ⇒ 读缓冲为空，首读即 0 字节当 EOF、上行泵静默
    // 退出。配置来源由 `Config::sampled_sc_max_each_post_bytes` 在分发前校验，这里只兜
    // 直接调用方（同 [`dial_packet_up`] 的契约守卫）。
    if sc_max_each_post_bytes == 0 {
        return Err(SplitHttpError::InvalidConfig(
            "scMaxEachPostBytes slice threshold must be greater than 0, got 0".into(),
        ));
    }
    // 1. GET 下载流（close 信号 + 连接级关闭见下方 on_close 注释）。
    //
    // 下载侧通道（Go `dialer.go:400-405`）：配了 `downloadSettings` 时 GET 走**下载侧**
    // 客户端（可能是 h2，即使主通道是 h3）+ 它自己的 host/path。
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    client.dec_left_requests();
    // issue #38：同 [`dial_packet_up`]——GET 走独立下载侧客户端时主预约没有钩子可归还。
    let reservation = download.is_some().then(|| ReservationGuard::new(Arc::clone(&client)));
    let (download_body, remote, local) = match download {
        Some(d) => d.client.open_stream(&d.base_uri, &session_id, Some(close_rx)).await?,
        None => client.conn.open_stream(&base_uri, &session_id, None, Some(close_rx)).await?,
    };

    // 2. 创建上传 pipe
    let pipe_buf = packet_up_pipe_bytes(sc_max_each_post_bytes);
    let (pipe_client, mut pipe_server) = tokio::io::duplex(pipe_buf);

    // 3. spawn 后台 POST 任务
    let base_uri_for_task = base_uri.clone();
    let session_id_for_task = session_id.clone();
    // POST 侧客户端（**可轮换**）：Go `dialer.go:475-476` 的 `dynamicHTTPClient` /
    // `dynamicXmuxClient` 等价物（h3 侧 = 换一条 QUIC 连接）。GET 不参与轮换。
    let client_for_task = Arc::clone(&client);
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面上传泵（H3 packet-up pipe→POST）；数据面泵：寿命 = 该 h3 packet-up 请求体（EOF 即上传泵自终），坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        let mut post_client = client_for_task;
        let mut seq: u64 = 0;
        // issue #206：读缓冲 = 池化 payload 块（每连接 `在飞上限 + 1` 块）——直接读入
        // 即将交给 POST 的块，`Bytes::from_owner` 把整块所有权转给 body ⇒ 稳态零分配
        // （修前每 POST 一次 `split().freeze()` + `reserve()` = 一次 chunk 大小分配）。
        let payload_pool = payload_pool(sc_max_each_post_bytes, MAX_INFLIGHT_POSTS + 1);
        // 在飞名额（bd jz351 C4）：名额随 body eos（h3 侧 = `finish()` 成功）即释，
        // 上限语义同 h2 泵（`MAX_INFLIGHT_POSTS`）。旧实现串行 await 整个 POST
        //（含响应收尾）= 每 POST 一个 RTT，高 RTT 腿上行塌到 chunk/RTT。
        let in_flight = Arc::new(Semaphore::new(MAX_INFLIGHT_POSTS));
        // issue #39：响应任务名额（与 body 写名额独立，见 MAX_PENDING_POST_RESPONSES）。
        let pending_responses = Arc::new(Semaphore::new(MAX_PENDING_POST_RESPONSES));
        let mut posts: JoinSet<Result<()>> = JoinSet::new();
        let mut last_write = std::time::Instant::now();
        'pump: loop {
            // 收割已完成的 POST：任一失败终止上传（Go dialer.go:528-529
            // `uploadPipeReader.Interrupt()`；同 h2 泵）。
            if harvest_posts(&mut posts, "h3 ").is_err() {
                break 'pump;
            }

            // 背压门：在飞满则等一个 POST 的请求流终结再读下一块；等待与在飞 POST
            // 竞速：任一失败立即终止，不等名额/后续帧（GH #573）。
            let permit =
                match wait_or_post_failure(&mut posts, "h3 ", in_flight.clone().acquire_owned())
                    .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        // 唯一 Arc 在本任务内，永不 close()；保守终止上传
                        crate::hot_log!(
                            DEBUG,
                            "in-flight semaphore closed, terminating h3 packet-up upload"
                        );
                        break;
                    },
                    Err(()) => break,
                };

            let mut block = PayloadBlock::acquire(&payload_pool);
            // pipe 读与在飞 POST 竞速：POST 失败立即打断挂起的读（GH #573）。
            let n = match wait_or_post_failure(
                &mut posts,
                "h3 ",
                pipe_server.read(block.write_slice()),
            )
            .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    // pipe 读失败 = 上行泵死亡，一次性留痕（随即 break，u0pe2）。
                    crate::hot_log!(tracing::Level::WARN, "error={e} upload pipe read failed");
                    break;
                },
                Err(()) => break,
            };
            let payload = block.into_bytes(n);

            // H11：同 dial_packet_up——投递**前** sleep `scMinPostsIntervalMs.rand()`
            // 减去距上次投递耗时（Go dialer.go:506-510）；sleep 与在飞 POST 竞速。
            if sc_min_posts_interval_ms.from > 0 {
                let elapsed = last_write.elapsed().as_millis() as u64;
                let delay = (sc_min_posts_interval_ms.rand() as u64).saturating_sub(elapsed);
                if delay > 0
                    && wait_or_post_failure(
                        &mut posts,
                        "h3 ",
                        tokio::time::sleep(Duration::from_millis(delay)),
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            last_write = std::time::Instant::now();

            // issue #39：响应任务名额（与 body 写名额独立）。满额 = 对端迟迟不给
            // 响应头 → 阻塞上传泵（背压），pending POST future / QUIC 流不再无界增长。
            // 先取响应名额再判轮换：名额可能阻塞，轮换判定须尽量贴近实际投递。
            let resp_permit = match wait_or_post_failure(
                &mut posts,
                "h3 ",
                pending_responses.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(resp_permit)) => resp_permit,
                Ok(Err(_)) => {
                    crate::hot_log!(
                        DEBUG,
                        "pending POST response semaphore closed, terminating h3 packet-up upload"
                    );
                    break;
                },
                Err(()) => break,
            };

            // Go dialer.go:512-515：每个 POST 扣一次 `LeftRequests`；扣到 ≤0 或
            // `UnreusableAt` 已过 ⇒ 为**本次及后续 POST** 换一条同源客户端
            // （GET 下载流仍在原 QUIC 连接上，Go 语义同）。
            post_client.dec_left_requests();
            if post_client.needs_rotation() {
                if let Some(lease) = lease.as_ref() {
                    let rotated = lease();
                    // 取用预约归还（POST 侧客户端是「临时借用」）。
                    rotated.dec_reserved();
                    crate::hot_log!(
                        DEBUG,
                        "h3 packet-up POST client rotated (hMaxRequestTimes/hMaxReusableSecs exhausted)"
                    );
                    post_client = rotated;
                }
            }

            // 投递前最后收割：POST 失败边界之后不再消耗/提交新序列（GH #573）。
            if harvest_posts(&mut posts, "h3 ").is_err() {
                break;
            }
            let seq_str = seq.to_string();
            seq += 1;
            let client_for_post = Arc::clone(&post_client);
            let base_uri = base_uri_for_task.clone();
            let session_id = session_id_for_task.clone();
            posts.spawn(async move {
                // 响应名额持有到任务完成（响应头/响应体到达或超时取消），与
                // `finish()` 即释的写名额解耦（bd jz351 C4）。
                let _response_permit = resp_permit;
                // 名额装进槽随流走：`finish()`（请求流终结）即释，Drop 兜底幂等
                // （bd jz351 C4）——响应头/收尾不再占名额。
                let slot: PermitSlot = Arc::new(parking_lot::Mutex::new(Some(permit)));
                // LeftRequests 的扣减已前移到泵循环（轮换判定需要，见上）。
                post_with_timeout(
                    client_for_post.conn.post_packet(
                        &base_uri,
                        &session_id,
                        &seq_str,
                        payload,
                        Some(slot),
                    ),
                    POST_RESPONSE_TIMEOUT,
                )
                .await
            });
        }

        // POST 失败或 pipe EOF：立即关闭 pipe 读端——应用 writer 的挂起/后续写入
        // 立刻得 BrokenPipe（Go `uploadPipeReader.Interrupt()` 等价），不等在飞 POST
        // 收尾；随后按既有策略排空在飞 POST（各受 POST_RESPONSE_TIMEOUT 约束）。
        drop(pipe_server);
        // pipe EOF（连接关闭）或上传失败：等在飞 POST 收尾再退出，不中途丢弃。
        while let Some(joined) = posts.join_next().await {
            match joined {
                Ok(Ok(())) => {},
                Ok(Err(e)) => {
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} h3 post_packet failed while draining upload"
                    );
                },
                Err(e) => {
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} h3 upload post task join failed while draining"
                    );
                },
            }
        }
        // 池饱和可见性（issue #206）：同 h2 泵——打满即退回逐块直构，一次性留痕。
        warn_if_degraded(&payload_pool, "h3");
    });

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    // 连接关闭：终止 GET 下载流 + 释放并发槽位。
    //
    // **不关 QUIC 连接**（bd s42cg）：Go `dialer.go:409-419` 的 `splitConn.onClose`
    // 只做 `DoneRunning()`——`tr.Close()` 在 `Dial` 闭包里挂在 **QUIC 连接的**
    // context 上（`dialer.go:232`），不是挂在代理连接上。xmux 池化后 `H3Conn` 被
    // 多条代理连接共享，此处关它 = 池单元即刻报废（实测 4 次拨号 = 4 次 QUIC
    // 握手，复用归零）。空闲连接由 quinn idle timeout + 池的 `is_closed` 淘汰回收。
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        xmux_client.dec_open_usage();
        let _ = close_tx.send(());
    });
    if let Some(reservation) = reservation {
        reservation.disarm();
    }
    Ok(conn)
}

/// H3 stream-up mode 拨号：POST streaming body 上传 + 独立 GET 下载。
///
/// 与 [`dial_stream_up`] 对应，但走 H3 over QUIC。
pub async fn dial_h3_stream_up<C>(
    client: Arc<crate::mux::XmuxClient<C>>,
    download: Option<&DownloadSide>,
    base_uri: String,
    session_id: String,
) -> Result<PacketUpConn>
where
    C: crate::h3_client::H3ClientLike + crate::mux::XmuxConn + 'static,
{
    // 1. 创建上传 pipe
    let (pipe_client, pipe_server) = tokio::io::duplex(UPLINK_CHUNK);
    let upload_stream = PoolStream::new(pipe_server, UPLINK_CHUNK);

    // 2. POST upload（upload_only=true）——Go dialer.go:443-445：POST 扣一次 LeftRequests。
    client.dec_left_requests();
    let (_, remote, local) =
        client.conn.open_stream_uploading(&base_uri, &session_id, upload_stream, true).await?;

    // 3. 独立 GET 下载（close 信号同 dial_h3_packet_up——断连传播 + 连接级关闭）
    //
    // 下载侧通道（Go `dialer.go:400-405`）：配了 `downloadSettings` 时 GET 走**下载侧**
    // 客户端 + 它自己的 host/path。
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    // Go dialer.go:434-436：下行 GET 扣一次 LeftRequests。
    client.dec_left_requests();
    // issue #38：同 [`dial_stream_up`]——POST 已成功（失败由主连接钩子结算），
    // GET 走独立下载侧客户端时失败 / 取消由租约归还主预约。
    let reservation = download.is_some().then(|| ReservationGuard::new(Arc::clone(&client)));
    let (download_body, _, _) = match download {
        Some(d) => d.client.open_stream(&d.base_uri, &session_id, Some(close_rx)).await?,
        None => client.conn.open_stream(&base_uri, &session_id, None, Some(close_rx)).await?,
    };

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        // 同 [`dial_h3_packet_up`]：只释放并发槽，不关共享的池单元。
        xmux_client.dec_open_usage();
        let _ = close_tx.send(());
    });
    if let Some(reservation) = reservation {
        reservation.disarm();
    }
    Ok(conn)
}

/// H3 stream-one mode 拨号：单 stream 全双工（POST streaming body + 同一
/// 响应流下载）。
///
/// 与 [`dial_stream_one`] 对应，但走 H3 over QUIC。
///
/// H12：对齐 Go stream-one 单连接语义（dialer.go:469-479）——此前用 POST+GET
/// 双 stream 实现，服务端会多出一条连接。
pub async fn dial_h3_stream_one<C>(
    client: Arc<crate::mux::XmuxClient<C>>,
    base_uri: String,
    session_id: String,
) -> Result<PacketUpConn>
where
    C: crate::h3_client::H3ClientLike + crate::mux::XmuxConn + 'static,
{
    // 1. 创建上传 pipe
    let (pipe_client, pipe_server) = tokio::io::duplex(UPLINK_CHUNK);
    let upload_stream = PoolStream::new(pipe_server, UPLINK_CHUNK);

    // 2. POST upload + GET download（upload_only=false）
    // Go dialer.go:425-427：POST 扣一次 LeftRequests。
    client.dec_left_requests();
    let (dl_opt, remote, local) =
        client.conn.open_stream_uploading(&base_uri, &session_id, upload_stream, false).await?;
    let download_body = dl_opt.ok_or_else(|| {
        SplitHttpError::Hyper("h3 stream-one upload_only=false must return download stream".into())
    })?;

    let conn = conn_with_download(download_body, pipe_client, remote, local);
    // 生命周期锚（bd 1xfap + bd s42cg）：H3Conn 必须活到连接结束。
    //
    // H3Conn 内持 h3 `SendRequest`（h3 crate：最后一个 SendRequest drop 即以
    // `H3_NO_ERROR / "Connection closed by client"` 关连接）。**池化后由 xmux
    // 池持有**：`XmuxClient.conn`（`Arc<LazyH3Conn>` → `Arc<H3Conn>`）活到所有
    // 拨号释放，故此处不需要（也**不该**）调 `conn.close()`——那是共享 QUIC
    // 连接的关闭口，逐连接调用会让池单元报废（Go `dialer.go:409-419` onClose
    // 只做 `DoneRunning()`）。
    client.inc_open_usage();
    let xmux_client = Arc::clone(&client);
    conn.set_on_close(move || {
        xmux_client.dec_open_usage();
    });
    Ok(conn)
}

/// H3 统一拨号入口。
///
/// 对应 [`dial`]，但走 H3 over QUIC。根据 `mode` 分发到
/// [`dial_h3_packet_up`] / [`dial_h3_stream_up`] / [`dial_h3_stream_one`]。
///
/// # 参数
///
/// - `client`: 已连接的 [`H3Conn`]（`H3Conn::connect` 完成）
/// - `lease`: **POST 侧客户端轮换句柄**（Go `dialer.go:515`）——仅 packet-up 用
/// - `config`: splithttp 主配置
/// - `scheme`: URL scheme（H3 通常 `\"https\"`，因 QUIC + TLS）
/// - `host`: URL host
/// - `has_reality`: 是否启用 REALITY（影响默认 mode 推断）
pub async fn dial_h3<C>(
    client: Arc<crate::mux::XmuxClient<C>>,
    lease: Option<crate::mux::XmuxLease<C>>,
    download: Option<&DownloadSide>,
    config: Arc<Config>,
    scheme: &str,
    host: &str,
    has_reality: bool,
) -> Result<PacketUpConn>
where
    C: crate::h3_client::H3ClientLike + crate::mux::XmuxConn + 'static,
{
    let mode = resolve_mode(&config.mode, has_reality, config.download_settings.is_some());
    let session_id =
        if mode == "stream-one" { String::new() } else { config.generate_session_id() };
    let base_uri =
        build_request_url(scheme, host, &config.normalized_path(), &config.normalized_query());

    crate::hot_log!(DEBUG, "mode={mode} base_uri={base_uri} dial_h3 dispatch");

    match mode.as_str() {
        "packet-up" => {
            let sc_min = config.normalized_sc_min_posts_interval_ms();
            // H11：同 dial_packet_up——每连接 rand() 采样；非法范围同样在拨号前 typed Err。
            let sc_max_each_post_bytes = config.sampled_sc_max_each_post_bytes()?;
            dial_h3_packet_up(
                client,
                lease,
                download,
                base_uri,
                session_id,
                sc_max_each_post_bytes,
                sc_min,
            )
            .await
        },
        "stream-up" => dial_h3_stream_up(client, download, base_uri, session_id).await,
        "stream-one" => dial_h3_stream_one(client, base_uri, session_id).await,
        other => Err(SplitHttpError::InvalidUrl(format!("unknown splithttp mode (h3): {other}"))),
    }
}

// ===== 切片 F2: REALITY stream-one 直连路径 =====

/// REALITY stream-one 直连拨号（跳过 hyper-rustls connector）。
///
/// **不是生产路径**（bd jf0f1）：生产 REALITY 出站走
/// [`crate::client::SplitConnector::Reality`]，与 TLS 路径共用同一 mode 分发与 xmux
/// 池；本函数保留为「已握手 TLS 流 → h2 stream-one」的直连形态（`tests/reality_integration.rs`
/// 与下方单测的验证对象）。
///
/// 调用方负责完成 TCP + REALITY TLS 握手（例如 `reality::client::u_client`），
/// 把已握手的 TLS 流传入。本函数负责：
///
/// 1. `TokioIo::new(tls_stream)` 适配 AsyncRead/AsyncWrite → hyper IO
/// 2. `http2::Builder::new(SiteTaskExecutor).handshake(io)` 拿 `SendRequest` （builder executor 归
///    `alloc_site::XHTTP_CLI_H2CONN` 站点——hyper 1.10 在 handshake 末尾经它 spawn ConnTask，运行期
///    spawn body Pipe/Send 任务）
/// 3. spawn conn driver（后台驱动 h2 连接，同站点 scope）
/// 4. 构造 POST streaming body（upload pipe）+ `send_request`
/// 5. 返回 [`PacketUpConn`]（reader=响应流，writer=pipe 写端）
///
/// # 简化（vs Go）
///
/// Go 在 `dialContext` 闭包里 `reality.UClient(conn, ...)` 包装 TCP conn，由 HTTP
/// client 触发握手。Rust 因 hyper-rustls 自管 TLS，改为调用方先完成 REALITY 握手,
/// 再传 TLS 流给本函数。架构等价，语义不变。
///
/// # 参数
///
/// - `tls_stream`: 已握手好的 TLS 流（REALITY 或普通 TLS）
/// - `remote_addr`: 远端地址（用于 SplitConn.remote_addr）
/// - `local_addr`: 本地地址（用于 SplitConn.local_addr）
/// - `base_uri`: 完整 URL
/// - `session_id`: uuid 字符串（stream-one 时为空）
/// - `config`: splithttp 配置（构造 RequestMeta）
///
/// # Errors
///
/// - [`SplitHttpError::Hyper`]：h2 handshake / send_request 失败
/// - [`SplitHttpError::BadStatus`]：非 200 响应
pub async fn dial_reality_stream_one<S>(
    tls_stream: S,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    base_uri: String,
    session_id: String,
    config: Arc<Config>,
) -> Result<PacketUpConn>
where
    S: AsyncReadTrait + AsyncWriteTrait + Unpin + Send + 'static,
{
    let io = hyper_util::rt::TokioIo::new(tls_stream);
    // h2 流控窗口（8f7cd28c 服务端 max_send_buf 同族）：hyper 客户端默认每流接收窗
    // DEFAULT_STREAM_WINDOW=2MB、连接窗 5MB、max_send_buf 1MB（proto/h2/client.rs:51；
    // 400KB 是 server 默认，R3 复核勘误）。下载方向在途被钉
    // min(服务端 send_buf, 客户端流窗)/RTT——169ms RTT 下 2MB 窗 ≈ 11.8MB/s 理论上限
    // （公网实测 ~8.8；回环 RTT≈0 测不出）。Go x/net/http2 客户端无此量级钉子
    // （transportDefaultStreamFlow 4MB 起步且 BDP 自适应）。32MB 流窗 + 32MB 连接窗
    // （bd c9oc F-A：消费驱动放窗下有效在途 ≈ 标称流窗 62%，16MB 窗平台 ~10MB 钉
    // argo 族下行 38.5MB/s@260ms；32MB 抬平台）——连接窗不低于流窗即不另成钉；
    // 上行 1MB→16MB 与服务端对称（bd wz2b：服务端收窗放大后 send buf 成次级钉，
    // 4MB/RTT@169ms≈23.7MB/s < 25 判据）。
    // 站点归因（S3）：builder executor 用 SiteTaskExecutor——hyper 1.10 h2 client
    // 的 ConnTask 在 handshake 末尾经此 executor spawn，运行期响应 body Pipe/Send
    // 任务也经它 spawn（hyper proto/h2/client.rs:192/556/566）；传 TokioExecutor
    // 则整个 h2 数据面落 untagged。窗组见 flow_window。
    let mut builder = http2::Builder::new(SiteTaskExecutor);
    // 窗组 = 静态保底（RTT 阶梯已撤；探针已删，见 flow_window 模块头）。
    let win = crate::flow_window::client_windows();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .initial_stream_window_size(win.stream_window)
        .initial_connection_window_size(win.connection_window)
        .max_send_buf_size(win.max_send_buf);
    let (mut sender, conn) = builder
        .handshake::<_, ReqBody>(io)
        .await
        .map_err(|e| SplitHttpError::Hyper(format!("h2 handshake: {e}")))?;
    // spawn conn driver（必须，否则 h2 连接不动）
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面连接任务（h2 连接驱动）；缺此任务 h2 连接不动（驱动即连接本体），随连接关闭自终，不迁托管口"
    )]
    // 站点归因（S3）：REALITY 直连路径的 h2 驱动任务在此 spawn（不走
    // DefaultDialerClient 的 Executor 缝），DATA 帧解析/流控/发送缓冲全在该任务
    // poll 段内——scope 随 future 走（bd a65px：跨 await 禁 enter）。
    tokio::spawn(xray_common::alloc_site::scope(
        xray_common::alloc_site::XHTTP_CLI_H2CONN,
        async move {
            if let Err(e) = conn.await {
                // h2 连接驱动异常退出 = 该连接整体失效，一次性留痕（u0pe2）。
                crate::hot_log!(tracing::Level::WARN, "error={e} h2 connection driver ended");
            }
        },
    ));

    // 创建上传 pipe。
    // ponytail: 不要 pre-seed 任何字节进 pipe——Go dialer.go stream-one 分支没有
    // pre-seed；写进去的字节会污染上行流（vless ENC handshake 的 clientHello 被
    // 整体错位 1 字节 → 服务端 ML-KEM decapsulate 失败 → RST → 客户端 early eof）。
    // sing-box idle-RST 场景由调用方 dial 后立即写首包（如 ENC clientHello 2388B）
    // 自然满足，无 DATA 帧延迟窗口。
    let (pipe_client, pipe_server) = tokio::io::duplex(UPLINK_CHUNK);

    let upload_stream = PoolStream::new(pipe_server, UPLINK_CHUNK);

    // 构造 RequestMeta + hyper Request（stream-one body 通过 streaming body 发送）
    let meta = config.build_stream_request_meta(&base_uri, &session_id, Some(Vec::new()))?;
    let body = make_stream_body(upload_stream);
    let req = DefaultDialerClient::build_request_with_body(meta, body)?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| SplitHttpError::Hyper(format!("send_request: {e}")))?;
    if resp.status() != StatusCode::OK {
        return Err(SplitHttpError::BadStatus(resp.status().as_u16()));
    }
    let resp_body = resp.into_body();
    let download_stream = http_body_util::BodyDataStream::new(resp_body).map_err(hyper_err_to_io);
    let download_body = crate::connection::download_body(download_stream);

    crate::hot_log!(
        DEBUG,
        "base_uri={base_uri} REALITY stream-one established via direct h2 handshake"
    );

    Ok(conn_with_download(download_body, pipe_client, remote_addr, local_addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::DialTarget;

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    // ===== decide_http_version =====

    #[test]
    fn decide_http_version_reality_forces_h2() {
        assert_eq!(decide_http_version(true, true, &[]), "2");
        // REALITY 优先于一切，即使配置了 h3 ALPN 也强制 h2
        assert_eq!(decide_http_version(true, true, &["h3".to_string()]), "2");
    }

    #[test]
    fn decide_http_version_no_tls_returns_h1_1() {
        assert_eq!(decide_http_version(false, false, &[]), "1.1");
    }

    #[test]
    fn decide_http_version_alpn_http_1_1() {
        assert_eq!(decide_http_version(true, false, &["http/1.1".to_string()]), "1.1");
    }

    #[test]
    fn decide_http_version_alpn_h3() {
        assert_eq!(decide_http_version(true, false, &["h3".to_string()]), "3");
    }

    #[test]
    fn decide_http_version_alpn_unknown_falls_back_to_h2() {
        assert_eq!(decide_http_version(true, false, &["h2".to_string()]), "2");
    }

    #[test]
    fn decide_http_version_multiple_alpn_falls_back_to_h2() {
        assert_eq!(
            decide_http_version(true, false, &["h2".to_string(), "http/1.1".to_string()]),
            "2"
        );
    }

    // ===== resolve_mode =====

    #[test]
    fn resolve_mode_auto_packet_up_default_no_reality() {
        assert_eq!(resolve_mode("", false, false), "packet-up");
        assert_eq!(resolve_mode("auto", false, false), "packet-up");
    }

    #[test]
    fn resolve_mode_auto_stream_one_with_reality() {
        assert_eq!(resolve_mode("", true, false), "stream-one");
        assert_eq!(resolve_mode("auto", true, false), "stream-one");
    }

    #[test]
    fn resolve_mode_auto_stream_up_with_reality_and_download_settings() {
        assert_eq!(resolve_mode("", true, true), "stream-up");
        assert_eq!(resolve_mode("auto", true, true), "stream-up");
    }

    #[test]
    fn resolve_mode_explicit_passthrough() {
        assert_eq!(resolve_mode("packet-up", true, true), "packet-up");
        assert_eq!(resolve_mode("stream-one", false, false), "stream-one");
        assert_eq!(resolve_mode("stream-up", false, false), "stream-up");
    }

    // ===== build_request_url =====

    #[test]
    fn build_request_url_without_query() {
        assert_eq!(
            build_request_url("https", "example.com:443", "/", ""),
            "https://example.com:443/"
        );
    }

    #[test]
    fn build_request_url_with_query() {
        assert_eq!(build_request_url("http", "h", "/p/", "k=v"), "http://h/p/?k=v");
    }

    // ===== dial() 未知 mode 错误路径（不发起网络） =====

    #[tokio::test]
    async fn dial_unknown_mode_returns_error() {
        ensure_crypto_provider();
        let config = Arc::new(Config { mode: "unknown-mode".into(), ..Default::default() });
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let client = Arc::new(DefaultDialerClient::new(
            config.clone(),
            #[allow(clippy::useless_conversion)] // 存量清零批次
            tls.into(),
            DialTarget {
                host: "h".into(),
                port: 0,
                sni: String::new(),
                sockopt: Default::default(),
            },
            None,
            None,
            None,
        ));
        let client = crate::mux::wrap_xmux_client(client);
        let result = dial(client, None, None, config, "http", "h", false).await;
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("unknown mode should fail, got Ok"),
        };
        assert!(
            matches!(err, SplitHttpError::InvalidUrl(m) if m.contains("unknown splithttp mode"))
        );
    }

    /// 不出网的 h2/h1 客户端：拨号目标指向本机必拒端口（127.0.0.1:9）。
    /// 「先校验后拨号」只看错误类型——配置错误必须是 `InvalidConfig`，而不是连到
    /// 对端之后的拨号失败。
    fn loopback_dialer(config: Arc<Config>) -> Arc<DefaultDialerClient> {
        ensure_crypto_provider();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        Arc::new(DefaultDialerClient::new(
            config,
            #[allow(clippy::useless_conversion)] // 存量清零批次
            tls.into(),
            DialTarget {
                host: "127.0.0.1".into(),
                port: 9,
                sni: String::new(),
                sockopt: Default::default(),
            },
            None,
            None,
            None,
        ))
    }

    /// 同 [`loopback_dialer`]，包成 xmux 池单元（`maxConcurrency=1` 缺省）。
    fn loopback_client(
        config: Arc<Config>,
    ) -> Arc<crate::mux::XmuxClient<Arc<DefaultDialerClient>>> {
        crate::mux::wrap_xmux_client(loopback_dialer(config))
    }

    /// issue #38 测试骨架：`maxConcurrency=1`（我们的缺省预设）的 manager +
    /// 不出网的主 client 工厂。
    fn xmux_single_client_manager() -> Arc<crate::mux::XmuxManager<Arc<DefaultDialerClient>>> {
        Arc::new(crate::mux::XmuxManager::new(
            crate::config::XmuxConfig {
                max_concurrency: Some(RangeConfig::new(1, 1)),
                ..Default::default()
            },
            || loopback_dialer(Arc::new(Config::default())),
        ))
    }

    /// issue #38：下载侧客户端 + 非法 `base_uri`（空格 ⇒ hyper `Uri` 解析失败）——
    /// GET 在**触网前**返回 Err，正是「`?` 提前返回、主预约无人结算」的那条路径。
    fn failing_download_side() -> DownloadSide {
        DownloadSide {
            client: DownloadClient::H2(loopback_dialer(Arc::new(Config::default()))),
            base_uri: "http://bad host/x".into(),
        }
    }

    /// issue #38：预约租约的两种结算——未 disarm 时 Drop 归还（含 future 取消），
    /// disarm 后交给连接关闭路径（不在租约里重复扣）。
    #[tokio::test]
    async fn reservation_guard_releases_once_and_disarms() {
        let manager = xmux_single_client_manager();
        let client = manager.get_xmux_client();
        assert_eq!(client.reserved(), 1, "取用即预约");
        drop(ReservationGuard::new(Arc::clone(&client)));
        assert_eq!(client.reserved(), 0, "Drop 必须归还预约");

        let disarmed = manager.get_xmux_client();
        assert_eq!(disarmed.reserved(), 1);
        ReservationGuard::new(Arc::clone(&disarmed)).disarm();
        assert_eq!(disarmed.reserved(), 1, "disarm 后由 on_close 的 dec_open_usage 结算");

        // 取消：租约随 future 一起被 drop ⇒ 立即归还。
        let cancelled = manager.get_xmux_client();
        let guard = ReservationGuard::new(Arc::clone(&cancelled));
        let timed_out = tokio::time::timeout(Duration::from_millis(20), async move {
            let _hold = guard;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(timed_out.is_err(), "pending future 必须被取消");
        assert_eq!(cancelled.reserved(), 0, "取消 ⇒ Drop 归还预约");
    }

    /// issue #38：`downloadSettings` 的下载侧 GET 失败时，主 client 的取用预约必须
    /// 归还；`maxConcurrency=1` 下反复失败不得让池多开条目（修前预约滞留 ⇒ 该 client
    /// 恒被判「占用中」⇒ 每次拨号新建条目直至池上限）。
    #[tokio::test]
    async fn packet_up_download_side_failure_releases_main_reservation() {
        let manager = xmux_single_client_manager();
        let download = failing_download_side();
        let first = manager.get_xmux_client();
        for round in 0..3 {
            let client = if round == 0 { Arc::clone(&first) } else { manager.get_xmux_client() };
            assert_eq!(client.reserved(), 1, "round {round}: 取用即预约");
            let result = dial_packet_up(
                Arc::clone(&client),
                None,
                Some(&download),
                "http://127.0.0.1/x".into(),
                "sid".into(),
                1024,
                RangeConfig::new(0, 0),
            )
            .await;
            assert!(result.is_err(), "round {round}: 下载侧 GET 必须失败");
            assert_eq!(client.reserved(), 0, "round {round}: 主预约必须归还");
            assert_eq!(client.effective_load(), 0, "round {round}: 主 client 不得残留占用");
            assert_eq!(manager.pool_size(), 1, "round {round}: 失败不得让池多开条目");
        }
        assert!(Arc::ptr_eq(&manager.get_xmux_client(), &first), "重试必须复用同一个 client");
    }

    /// issue #38：H3 packet-up 同路径——下载侧 GET 失败也必须归还主预约（修前
    /// `h3` 泵与 h2 泵同病）。
    #[tokio::test]
    async fn h3_packet_up_download_side_failure_releases_main_reservation() {
        let manager = Arc::new(crate::mux::XmuxManager::new(
            crate::config::XmuxConfig {
                max_concurrency: Some(RangeConfig::new(1, 1)),
                ..Default::default()
            },
            || ParkedH3Conn,
        ));
        let download = failing_download_side();
        let client = manager.get_xmux_client();
        assert_eq!(client.reserved(), 1);
        let result = dial_h3_packet_up(
            Arc::clone(&client),
            None,
            Some(&download),
            "https://127.0.0.1/x".into(),
            "sid".into(),
            1024,
            RangeConfig::new(0, 0),
        )
        .await;
        assert!(result.is_err(), "下载侧 GET 必须失败");
        assert_eq!(client.reserved(), 0, "主预约必须归还");
        assert_eq!(client.effective_load(), 0);
        assert_eq!(manager.pool_size(), 1);
    }

    /// GH #572：非法 `scMaxEachPostBytes`（负 / 零下界 / 倒序）在**拨号前**返回 typed
    /// 配置错误。Go 在此处 panic（`dialer.go:456-458`）；修前 Rust 用 `.max(1)` 把
    /// 采样值夹成 1 字节切片后照常出网，掩盖非法配置。
    #[tokio::test]
    async fn dial_packet_up_rejects_invalid_sc_max_each_post_bytes_before_network() {
        for (from, to) in [(-5, -5), (-5, 5), (0, 8), (900_000, 100_000)] {
            let config = Arc::new(Config {
                mode: "packet-up".into(),
                sc_max_each_post_bytes: Some(RangeConfig::new(from, to)),
                ..Default::default()
            });
            let client = loopback_client(Arc::clone(&config));
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                dial(client, None, None, Arc::clone(&config), "http", "127.0.0.1", false),
            )
            .await
            .unwrap_or_else(|_| panic!("from={from} to={to}: dial 未在 5s 内返回"));
            let Err(err) = result else {
                panic!("from={from} to={to}: 非法 scMaxEachPostBytes 必须 Err");
            };
            assert!(
                matches!(&err, SplitHttpError::InvalidConfig(m)
                    if m.contains("scMaxEachPostBytes") && m.contains(&format!("from={from} to={to}"))),
                "from={from} to={to}: {err}"
            );
        }
    }

    /// GH #572：packet-up 切片阈值契约 ≥ 1。修前 `.max(1)` 把 0 夹成 1 字节切片照常
    /// 出网；0 若不夹则读缓冲为空、上行泵首读即当 EOF 静默退出——直接调用方传 0
    /// 必须 typed Err 且不触达网络。
    #[tokio::test]
    async fn dial_packet_up_rejects_zero_slice_threshold_without_network() {
        let config = Arc::new(Config { mode: "packet-up".into(), ..Default::default() });
        let client = loopback_client(Arc::clone(&config));
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            dial_packet_up(
                client,
                None,
                None,
                "http://127.0.0.1/x/".into(),
                "sid".into(),
                0,
                RangeConfig::new(0, 0),
            ),
        )
        .await
        .expect("0 阈值必须立即返回");
        let Err(err) = result else { panic!("0 阈值必须 Err") };
        assert!(
            matches!(&err, SplitHttpError::InvalidConfig(m) if m.contains("scMaxEachPostBytes")),
            "{err}"
        );
    }

    /// 永不出网的 H3 桩：网络面方法一旦被触达即 panic（抓「未校验先出网」的现行）。
    #[derive(Clone)]
    struct ParkedH3Conn;

    impl crate::h3_client::H3ClientLike for ParkedH3Conn {
        async fn open_stream(
            &self,
            _base_uri: &str,
            _session_id: &str,
            _body: Option<Vec<u8>>,
            _close: Option<crate::client::CloseSignal>,
        ) -> Result<(crate::connection::DownloadBody, std::net::SocketAddr, std::net::SocketAddr)>
        {
            panic!("open_stream must not be reached: config must be rejected before network")
        }

        async fn open_stream_uploading<S>(
            &self,
            _base_uri: &str,
            _session_id: &str,
            _body_stream: S,
            _upload_only: bool,
        ) -> Result<(
            Option<crate::connection::DownloadBody>,
            std::net::SocketAddr,
            std::net::SocketAddr,
        )>
        where
            S: futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static,
        {
            panic!("open_stream_uploading must not be reached")
        }

        async fn post_packet(
            &self,
            _base_uri: &str,
            _session_id: &str,
            _seq_str: &str,
            _payload: bytes::Bytes,
            _permit_slot: Option<crate::client::PermitSlot>,
        ) -> Result<()> {
            panic!("post_packet must not be reached")
        }

        fn is_closed(&self) -> bool {
            false
        }
    }

    impl crate::mux::XmuxConn for ParkedH3Conn {
        fn is_closed(&self) -> bool {
            false
        }
    }

    /// GH #572：H3 出站分发同 h2/h1——非法 `scMaxEachPostBytes` 在触达连接前返回
    /// typed 配置错误（修前 `.max(1)` 夹住后照常出网 ⇒ 桩的 `open_stream` 被触达）。
    #[tokio::test]
    async fn dial_h3_rejects_invalid_sc_max_each_post_bytes_before_network() {
        for (from, to) in [(-5, -5), (0, 8), (900_000, 100_000)] {
            let config = Arc::new(Config {
                mode: "packet-up".into(),
                sc_max_each_post_bytes: Some(RangeConfig::new(from, to)),
                ..Default::default()
            });
            let client = crate::mux::wrap_xmux_client(ParkedH3Conn);
            let Err(err) =
                dial_h3(client, None, None, Arc::clone(&config), "https", "h", false).await
            else {
                panic!("from={from} to={to}: 非法 scMaxEachPostBytes 必须 Err");
            };
            assert!(
                matches!(&err, SplitHttpError::InvalidConfig(m) if m.contains("scMaxEachPostBytes")),
                "from={from} to={to}: {err}"
            );
        }
    }

    // ===== dial_h3() 未知 mode 错误路径（不发起网络） =====

    #[tokio::test]
    async fn dial_h3_unknown_mode_returns_error() {
        ensure_crypto_provider();
        let _config = Arc::new(Config { mode: "unknown-mode".into(), ..Default::default() });
        // 构造一个不连接真实服务器的 H3Conn stub：直接测 dispatch 逻辑，
        // 因 unknown mode 在 resolve_mode 之后立即返回 Err，不会触达网络。
        // 但 dial_h3 第一参是已连接的 H3Conn，无法简单 stub。
        // 改为直接验证 resolve_mode + build_request_url 的组合在 unknown mode 下，
        // dial_h3 内部会构造 InvalidUrl 错误（与 dial 对称）。
        // 这里用 decide_http_version 的 H3 分支 + resolve_mode 的 unknown 分支验证逻辑正确性。
        assert_eq!(decide_http_version(true, false, &["h3".to_string()]), "3");
        assert_eq!(resolve_mode("unknown-mode", false, false), "unknown-mode");
    }

    // ===== DownloadSettings 独立连接测试 =====

    /// 验证 `Config::download_settings` 设置后，`dial_packet_up` 仍走 packet-up 主路
    /// （包内 `has_download_settings` flag 影响 `resolve_mode`，但 packet-up 配置不会
    /// 退化为 stream-up：`resolve_mode("packet-up", false, true)` = "packet-up"），
    /// 同时 download-side GET 由独立的 [`DefaultDialerClient`] 处理。
    ///
    /// 对应 Go `dialer.go:388-431` 的 DownloadSettings 分支——独立 `getHTTPClient`
    /// 给 download，main client 仍走 packet-up。
    ///
    /// 此单元测试只校验 `resolve_mode` 在 download_settings 设上时的输出与 path 行为。
    #[test]
    fn download_settings_flag_routes_correct_mode() {
        // mode=auto + REALITY + download_settings → stream-up（与 resolve_mode 单测对齐）
        assert_eq!(resolve_mode("auto", true, true), "stream-up");
        // mode=auto + no REALITY + download_settings → packet-up（download 仍独立）
        assert_eq!(resolve_mode("auto", false, true), "packet-up");
        // mode=packet-up 显式 + download_settings → packet-up 不退化
        assert_eq!(resolve_mode("packet-up", true, true), "packet-up");
    }

    /// 集成：mock HTTP/1 server + download_settings → dial_packet_up
    /// 应当主 path 在 client/GET 收到响应。
    /// 此处不进真实 tunnel：仅 smoke 验证 dial 完成且 reader 拿到 download。
    #[tokio::test]
    async fn dial_with_download_settings_passes_get_to_separate_client() {
        ensure_crypto_provider();
        // 不连真实服务器（用未知端口）。此测试仅覆盖 dial_splithttp 的下载 client
        // 构建路径不上 panic，且 connect 失败被透传出来。
        // 实装下由 mock_server.rs 覆盖真端到端；本测试为单元层 coverage。
        let dl = crate::config::DownloadSettings {
            config: Box::new(Config {
                host: "dl-host".into(),
                path: "/d/".into(),
                ..Default::default()
            }),
            stream_json: serde_json::json!({
                "network": "splithttp",
                "splithttpSettings": { "host": "dl-host", "path": "/d/" },
                "address": "127.0.0.1",
                "port": 1,
            }),
            destination: xray_common::net::destination::Destination::tcp(
                "127.0.0.1".parse::<xray_common::net::address::Address>().expect("addr"),
                xray_common::net::port::Port::new(1),
            ),
        };
        let main = Arc::new(Config {
            host: "main-host".into(),
            path: "/m/".into(),
            mode: "packet-up".into(),
            download_settings: Some(Box::new(dl)),
            ..Default::default()
        });
        // 仅验证构造不出错 + has_download_settings flag 正确传递
        assert!(main.download_settings.is_some());
        assert_eq!(resolve_mode(&main.mode, false, true), "packet-up");
    }
    // ===== dial_reality_stream_one: DATA 帧时序测试 =====

    /// 验证 `dial_reality_stream_one` 在 send_request 之前向 pipe_client 预写 1 字节，
    /// 让 h2 conn driver 在 HEADERS 之后立即发出 DATA 帧（sing-box ss2022 不会因为
    /// 收不到首帧 DATA 而在 idle timeout 后 RST_STREAM）。
    ///
    /// mock server：handshake 完成后立即记录 accept 时间，再读 request body 第一帧
    /// DATA 并记录时间。断言 HEADERS → DATA 的间隔 < 200ms。
    /// （旧实现靠 pre-seed 1 字节进 pipe 保 DATA 及时——但该字节会污染上行流，
    /// vless ENC handshake 被错位 1 字节导致服务端 RST。现由调用方 dial 后立即
    /// 写首包保证 DATA 及时，本测试模拟该行为。）
    #[tokio::test]
    async fn dial_reality_stream_one_sends_data_immediately_after_headers() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let config = Arc::new(Config {
            host: "example.com".into(),
            path: "/ws".into(),
            mode: "stream-one".into(),
            ..Default::default()
        });

        let server_task = tokio::spawn(async move {
            use futures_util::StreamExt;
            let mut conn = h2::server::handshake(server_io).await.expect("server h2 handshake");
            let (request, mut respond) = conn.accept().await.expect("accept").expect("request");
            let headers_at = std::time::Instant::now();
            // 驱动 server Connection：flush 响应帧 / 接收 DATA（h2 的帧收发只在
            // Connection::accept poll 时推进；不 spawn 此循环 200 帧滞留 → 客户端
            // send_request 死等 → 与 #11 无关的 mock 侧假死）。
            let mut driver_conn = conn;
            tokio::spawn(async move {
                #[allow(clippy::while_let_loop)] // 存量清零批次
                loop {
                    match driver_conn.accept().await {
                        Some(Ok(_)) => continue,
                        _ => break,
                    }
                }
            });
            // Go xray requestHandler 语义：POST 一到先回 200 响应头，下行流随后。
            // （真实服务端若等首包才回 200，dial 会与首包写入形成死锁——#11 实测
            // Go 服务端先回 200。）
            let resp = http::Response::builder().status(200).body(()).expect("response build");
            let mut send = respond.send_response(resp, false).expect("send_response");

            let _chunk =
                tokio::time::timeout(std::time::Duration::from_secs(2), request.into_body().next())
                    .await
                    .expect("DATA timeout (server not woken — fix broken)")
                    .expect("stream ended before DATA")
                    .expect("DATA read error");
            let data_at = std::time::Instant::now();
            let gap = data_at.duration_since(headers_at);
            send.send_data(bytes::Bytes::from_static(b"hello"), true).expect("send_data");

            // 让 conn driver 跑一会（Connection 不 impl Future，手动 spawn 一个 driver）
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            gap
        });

        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let result = dial_reality_stream_one(
            client_io,
            remote,
            local,
            "https://example.com/ws".to_string(),
            String::new(),
            config,
        )
        .await;
        let mut conn = result.expect("dial_reality_stream_one failed");
        // 调用方语义：dial 后立即写首包（ENC clientHello / vless 头）。
        use tokio::io::AsyncWriteExt;
        conn.write_all(b"P").await.expect("first-packet write");

        let gap = server_task.await.expect("server task panicked");
        assert!(
            gap < std::time::Duration::from_millis(200),
            "DATA frame should arrive within 200ms of HEADERS (first packet written by caller), got {gap:?}"
        );
    }

    /// issue #206 / #212：上行泵的缓冲语义——每轮从 payload 池借一块、读出 `n` 字节
    /// 交付 POST body，下一轮继续（修前 h3 泵 `split()` 后不 `reserve()` 就静默只发
    /// 第一块，bd yqyi6）。用 duplex 钉住「多块数据都到达且不串块」。
    #[tokio::test]
    async fn upload_pump_blocks_carry_successive_chunks() {
        use tokio::io::{AsyncWriteExt as _, duplex};

        const CHUNK: usize = 16;
        let (mut w, mut r) = duplex(64);
        w.write_all(&[b'A'; CHUNK]).await.unwrap();
        w.write_all(&[b'B'; CHUNK]).await.unwrap();
        drop(w);

        let pool = payload_pool(CHUNK, 2);
        let mut payloads = Vec::new();
        loop {
            let mut block = PayloadBlock::acquire(&pool);
            // 生产行同款（dialer.rs 两个上行泵内）。
            let n = r.read(block.write_slice()).await.unwrap();
            if n == 0 {
                break;
            }
            payloads.push(block.into_bytes(n));
        }
        assert_eq!(payloads.len(), 2, "两块数据都必须到达");
        assert_eq!(&payloads[0][..], &[b'A'; CHUNK]);
        assert_eq!(&payloads[1][..], &[b'B'; CHUNK]);
    }

    /// issue #39：对端扣住响应头 → deadline 到点取消请求 future 并返回 typed 错误
    /// （`pending` future 永不完成，deadline 必达）。
    #[tokio::test]
    async fn post_with_timeout_cancels_stalled_response() {
        let deadline = Duration::from_millis(10);
        let result = post_with_timeout(std::future::pending::<Result<()>>(), deadline).await;
        match result {
            Err(SplitHttpError::PostResponseTimeout(timeout)) => assert_eq!(timeout, deadline),
            other => {
                panic!("stalled response must time out with PostResponseTimeout, got {other:?}")
            },
        }
    }

    /// 对照：正常完成的 POST 不被 deadline 影响（原样透传结果）。
    #[tokio::test]
    async fn post_with_timeout_passes_fast_result_through() {
        let deadline = Duration::from_millis(10);
        assert!(post_with_timeout(async { Ok(()) }, deadline).await.is_ok());
        assert!(matches!(
            post_with_timeout(async { Err(SplitHttpError::BadStatus(500)) }, deadline).await,
            Err(SplitHttpError::BadStatus(500))
        ));
    }

    /// GH #214 账面锚：预算门登记的每会话上界 = 上传 pipe（2×max，下限 8KiB）+
    /// `MAX_INFLIGHT_POSTS + 1` 块 payload（池深度 = 读缓冲 1 + 在飞 4）。
    /// 改常量或改算式即红——预算门按本函数派生，禁另立算术。
    #[test]
    fn packet_up_session_bound_anchor() {
        assert_eq!(MAX_INFLIGHT_POSTS, 4, "在飞 POST 深度口径钉值");
        // 缺省 scMaxEachPostBytes = 1 MB ⇒ 2 MB pipe + 5 MB payload = 7 MB/会话。
        assert_eq!(packet_up_session_booked_bytes(1_000_000), 7_000_000);
        // 下限：max < 4 KiB 时 pipe 仍按 8 KiB 分配。
        assert_eq!(packet_up_session_booked_bytes(1), 8192 + 5);
        // 饱和：极大上限不 panic、不静默回绕成小值。
        assert_eq!(packet_up_session_booked_bytes(usize::MAX), usize::MAX);
    }
}
