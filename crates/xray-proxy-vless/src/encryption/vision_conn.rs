// 仅测试诊断（tap2/tap3/chop 现场打印）；生产面裸 print/tracing 宏 0 处，豁免面收窄到 cfg(test)
#![cfg_attr(test, allow(clippy::disallowed_macros, clippy::print_stdout, clippy::print_stderr))]
//! XTLS-Vision 连接包装（对应 Go `proxy/proxy.go` 的 VisionReader/VisionWriter）。
//!
//! 在 [`CommonConn`]（AEAD 加密层）之上提供 Vision padding：
//! - [`VisionConn::poll_write`]: 明文 padding 包装 → 底层 conn（CommonConn AEAD 或 TLS 直传）
//! - [`VisionConn::poll_read`]: 底层 conn 读取 → unpadding → 返回明文
//!
//! 切片 2a：padding 模式完整（Continue/End）。
//! 切片 2b：splice（command=Direct 触发，绕过 Vision padding，仍走底层 conn）。

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use rand::{SeedableRng, rngs::StdRng};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use xray_frame::redline::{self, RedlineSite};
use xray_transport::connection::Connection;

use crate::encryption::{
    common_conn::CommonConn,
    vision::{
        COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END,
        DEFAULT_PADDING_SEED, DirectionState, TrafficState, tls_record_end, xtls_filter_tls,
        xtls_padding, xtls_unpadding,
    },
};

/// padding 块 content 上限（对齐 Go ReshapeMultiBuffer 的 `Size-21` 拆分上限：
/// BUF_SIZE(2048) - header(5) - uuid(16) = 2027）。必须与 vision::BUF_SIZE
/// 同步：xtls_padding 的 cap = BUF_SIZE-21-content_len，content 超过该值会
/// 使 cap 变负。
const MAX_PADDING_CONTENT: usize = 2027;
/// 稳态写聚合预算（bd 7prg4 修法 A，对齐 `writeagg::WRITE_AGG_BUDGET`）：
/// server 端响应写端（消费泵 relay_pump 无批尾 flush）branch 2 直透改攒批的
/// 上限。稳态上游 mb ~12.3KB（TCP 段节奏），2-3 条合并一批 → TLS 2×16KiB
/// record，record/单元 1.33→~0.7，send 减半，下游 TCP 段/泵 hop 唤醒级联截断。
const STEADY_AGG_BUDGET: usize = 32 * 1024;
/// 内层裸 TCP 克隆入口（vision splice 用）。
///
/// 生产链内层是 `Box<dyn Connection>`（实现 [`Connection`]，穿透到最底层
/// `TcpConnection::raw_tcp_clone`）；tests/inbound 的内层（`CommonConn<DuplexStream>`、
/// `tokio::io::Join`）无裸 TCP 可克隆，走默认 `None`。
#[allow(private_bounds)] // trait 有意 crate 内私有，公开类型 bound 泄露为既定设计
pub(crate) trait InnerRawClone {
    fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
        None
    }
}

impl InnerRawClone for Box<dyn Connection> {
    fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
        (**self).raw_tcp_clone()
    }
}

impl<A: AsyncRead, B: AsyncWrite> InnerRawClone for tokio::io::Join<A, B> {}

impl InnerRawClone for CommonConn<tokio::net::TcpStream> {
    fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
        xray_transport::connection::dup_tcp_stream(self.inner_conn())
    }
}

impl InnerRawClone for CommonConn<tokio::io::DuplexStream> {}
/// Vision 连接：包装 [`CommonConn`]，提供 XTLS-Vision padding。
///
/// 对应 Go 的 VisionReader/VisionWriter。padding 模式下每个读写都包装/解包
/// Vision padding 块，直到 command=End（关闭 padding）或 command=Direct（splice，待办）。
pub struct VisionConn<C> {
    inner: C,
    /// user_uuid（始终保留，downlink unpadding 匹配首块用）。
    user_uuid: Vec<u8>,
    /// uplink 首次 padding 附带的 uuid（take 后 None）。
    uplink_uuid_pending: Option<Vec<u8>>,
    /// uplink（writer）方向状态。
    #[allow(dead_code)] // 写路径经 inner conn 承载，字段保留与 downlink_state 对称
    uplink_state: DirectionState,
    /// downlink（reader）方向状态。
    downlink_state: DirectionState,
    /// unpadding 后待返回的 content。
    downlink_pending: Vec<u8>,
    downlink_pending_pos: usize,
    /// 初始 Vision 头（uuid16 + 5 字节 header）的跨 read 暂存长度（GH #36）。
    /// AsyncRead 只保证 ≥1 字节：不足 16 无法判 uuid、不足 21 无法解 header。
    /// 暂存字节留在 `read_tmp` 头部，长度记本字段（上限 21）。
    prefix_stage_len: usize,
    /// 初始前缀已判定非 Vision（前 16 字节 ≠ uuid）：此后直通不再暂存
    /// （否则非 Vision 流的每次短 read 都会被无谓扣留到 16 字节）。
    prefix_not_vision: bool,
    /// padding 块待写入底层（padded, sent_in_padded, original_buf_len）。
    uplink_pending: VecDeque<UpFrame>,
    /// 在途批次（`uplink_pending` 所属那一次 write 的全部字节数）：帧逐帧出队后
    /// 总量必须留存，直到整批写完才报数——否则整批中途 Pending 后按剩余队内容
    /// 报量会少报前缀帧，caller 把剩余字节当新数据重发（GH #33 同类损坏）。
    uplink_batch_total: usize,
    /// padding 模式标志（command=End 后关闭）。
    uplink_padding: bool,
    downlink_padding: bool,
    rng: StdRng,
    /// 账户级 padding seed（testseed，归一化后 4 元素；上/下行 padding 共用）。
    padding_seed: [u32; 4],
    /// uplink TLS 过滤状态（检测 TLS 1.3 → enable_xtls → splice）。
    uplink_traffic: TrafficState,
    /// downlink TLS 过滤状态（检测服务器 TLS 1.3 → enable_xtls → splice）。
    downlink_traffic: TrafficState,
    /// splice 后的裸 TCP 读直通道（DIRECT 帧后启用：取 raw_tcp 或克隆内层）。
    raw_fallback: Option<TcpStream>,
    /// server 模式注入的裸 TCP 克隆（accept 层 dup，DIRECT 前不启用）。
    raw_tcp: Option<TcpStream>,
    /// poll_read 阶段 16KB 临时缓冲提升为堆字段，避免握手/首请求期高频
    /// poll_read 时的 16KB 栈帧占用（栈帧不被编译器复用）。Vec 容量在
    /// new/new_server 中按 16KB 预分配后稳态复用。
    read_tmp: Vec<u8>,
    /// uplink padding 帧构建 scratch（clear+写入复用；帧经 mem::take 拥有
    /// 所有权入 uplink_pending 队列，出队后把帧缓冲 swap 回本字段流转容量，
    /// 稳态零每帧堆分配。容量 = vision::BUF_SIZE，单帧最大 21+2027+padding
    /// ≤ 2048 覆盖）。
    padding_scratch: Vec<u8>,
    /// 写侧 DIRECT 已判定、待「当前 write 完成」才激活 raw_fallback 的挂起标志。
    /// 对齐 Go f926ee4a（issue #4878）：激活提前于 in-flight 写时，第二个
    /// writer（splice 泵/half-close）会与安全层写并发触碰同一 TCP fd →
    /// SSL out-of-order。判定时仅置位；poll_write 把 pending 帧写完返回
    /// Ok 时经 [`Self::arm_splice_raw`] 真正启用。
    splice_armed: bool,
    /// End 提交闸（bd VISIONMAC）：End 帧已入队/写完但 inner flush 尚未确认
    /// 上线。commit（flush Ready → `uplink_padding=false`）之前 branch 2
    /// 不可达——未成帧明文永不逃逸，switch 帧绝不丢失。
    end_commit: bool,
    /// 角色标记（new=client / new_server=server）：写侧 TLS 过滤按角色选
    /// 流量状态（client 过滤下行 / server 过滤上行）。
    is_server: bool,
    /// 稳态写聚合闸（bd 7prg4 修法 A）。开启时 branch 2 inner 直写把批收进
    /// [`STEADY_AGG_BUDGET`] 预算积压；关闭时直透（逐字保持改前行为）。
    ///
    /// 只在 server 端响应写端开启（装配面显式 [`Self::with_steady_agg`]）：
    /// 消费泵 relay_pump 用 `Writer::write_multi_buffer` 无批尾 flush，积压
    /// 跨批存活才有聚合收益，排空由 ①预算满自推 ②泵回合 flush 臂
    /// （`VisionWriteHalf` 的 `has_pending`/`flush_pending`）③读腿回合边界
    /// 非阻塞推 ④收尾 `shutdown_flush` 四路驱动。客户端不开启：bridge 写腿
    /// `write_all_mb` 每批恒 flush → 攒批当场被打回，只剩 memcpy 纯负收益；
    /// Mux carrier 场景帧批语义独立（#1093），显式不开。
    steady_agg: bool,
    /// 稳态写聚合积压 + 排空游标（仅 [`Self::steady_agg`] 且 branch 2 inner
    /// 直写场景写入）。**不变量（构造保证，raw 直写分支 debug_assert 表达）**：
    /// 非空 ⇒ `!uplink_padding` 且 `raw_fallback.is_none()`——积压只产自
    /// branch 2 inner 分支；DIRECT/END 提交闸全部发生在 padding 相位
    /// （branch 3 分帧的尾帧 gate），padding 关闭后 branch 3 不可达 ⇒ 积压与
    /// commit 闸/DIRECT 裸写构造上无交集（#1098 红线：DIRECT 裸写通道与
    /// 聚合积压乱序不兼容——本设计按构造排除，不靠注释）。
    steady_pending: Vec<u8>,
    steady_sent: usize,
    /// raw 写入起步闸：arm 后首个 raw 写延迟 RAW_WRITE_ARM_DELAY，等对端
    /// 读完 DIRECT 帧（其 rustls 的同 recv 过读会把紧随的 raw 字节当隧道
    /// 记录解密 → BadRecordMac fatal alert → 双端皆死，macOS #08 实测）。
    /// 定时器到期后清 None，后续 raw 写零开销。
    raw_write_gate: Option<Pin<Box<tokio::time::Sleep>>>,
    /// 写侧 splice 观测（bd fwnr7 / LF-12）：整批含完整 record 组（DIRECT/END 可
    /// 触发）的批数。
    splice_complete_batches: u64,
    /// 写侧 splice 观测（bd fwnr7 / LF-12）：批被切碎（已是 TLS app-data 且 TLS
    /// 已识别，但不是完整 record 组）⇒ DIRECT 静默不触发的批数。「vision 开着
    /// 但吞吐像 padding 态」的唯一现场证据（判定逻辑本身不改）。
    splice_fragmented_batches: u64,
    /// 写侧跨写 TLS record 追踪（对齐 Go `VisionWriter.recordRemaining/recordType`）：
    /// 上一次写末尾未覆盖完的内层 TLS record 尚缺字节数（-1 = 未知）与类型。
    record_remaining: i32,
    record_type: u8,
    /// 完整 record 边界截出的批尾余量：提交 DIRECT/END 翻转后 unpadded 直写
    /// （对齐 Go `rest` 递归），跨 Pending 保留。
    rest: Vec<u8>,
    rest_sent: usize,
    /// DIRECT 之后的明文透传指令（ENC 组合专用，bd tgf3v）：vision 在既有 DIRECT
    /// 点翻转对应位，ENC 层（`CommonConn`）见位即停止帧化 ⇒ payload 走 ENC 之上
    /// 的连接（对齐 Go `UnwrapRawConn`）。非 ENC 组合为 `None`（零影响）。
    splice_directives: Option<std::sync::Arc<crate::encryption::SpliceDirectives>>,
}

/// 上行待写帧：padded 帧字节 + 已写偏移 + 提交闸类别。
/// 多帧队列 = GO MultiBuffer 批语义（批内 Continue，末帧 End/Direct）。
#[derive(Default)]
struct UpFrame {
    padded: Vec<u8>,
    sent: usize,
    gate: UpGate,
}

/// 尾帧提交闸类别。
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum UpGate {
    #[default]
    None,
    /// Direct 帧写完 → poll_arm_gate（arm raw + commit 翻转）。
    DirectArm,
    /// End 帧写完 → inner flush Ready（commit 翻转）。
    EndCommit,
}
/// raw 起步闸延迟：覆盖对端「收 DIRECT 帧 → 处理 → 切 raw 读」的调度
/// 延迟。实测恶性窗口 ~1.5ms（loopback 合流），5ms=3x 余量；arm 受
/// is_none 守卫仅建立一次，每次 splice 切换仅首个上游写承担一次。
///
/// **口径（bd fwnr7 / LF-11）**：这是 **每连接一次的墙钟延迟下限**——短连接
/// （一次请求即断）的上行 TTFB 恒 +5ms，属刻意换正确性的代价，不是可优化
/// 噪音。两条例外：①半关闭（`poll_shutdown`）时闸被取消，不再白等；②闸到期
/// 即清（`raw_write_gate = None`），后续 raw 写零开销。**下探常数必须先实测**
/// （1.5ms 窗口来自一次实测的余量推导，没有第二次独立实测前禁降到 2ms）。
const RAW_WRITE_ARM_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

#[allow(private_interfaces)] // InnerRawClone 为 crate 内实现细节，随公开方法泄露属刻意
impl<C> VisionConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// 创建 Vision 连接，包装一个已建立的底层连接。
    ///
    /// `conn` 可以是 `CommonConn`（encryption=mlkem768 场景）或 TLS conn
    /// （encryption=none + flow=xtls-rprx-vision 场景）。
    /// `user_uuid` 为首块 padding 附带的 UUID（Vision 协议要求）。
    #[must_use]
    pub fn new(conn: C, user_uuid: Vec<u8>) -> Self {
        let uplink_uuid_pending = Some(user_uuid.clone());
        Self {
            inner: conn,
            user_uuid: user_uuid.clone(),
            uplink_uuid_pending,
            uplink_state: DirectionState::default(),
            downlink_state: DirectionState::default(),
            downlink_pending: Vec::new(),
            downlink_pending_pos: 0,
            prefix_stage_len: 0,
            prefix_not_vision: false,
            uplink_pending: VecDeque::new(),
            uplink_batch_total: 0,
            uplink_padding: true,
            downlink_padding: true,
            rng: StdRng::from_os_rng(),
            padding_seed: DEFAULT_PADDING_SEED,
            uplink_traffic: TrafficState::new(user_uuid.clone()),
            downlink_traffic: TrafficState::new(user_uuid.clone()),
            raw_fallback: None,
            raw_tcp: None,
            read_tmp: Vec::with_capacity(16 * 1024),
            padding_scratch: Vec::with_capacity(2048), // vision::BUF_SIZE
            splice_armed: false,
            end_commit: false,
            is_server: false,
            raw_write_gate: None,
            splice_complete_batches: 0,
            splice_fragmented_batches: 0,
            record_remaining: 0,
            record_type: 0,
            rest: Vec::new(),
            rest_sent: 0,
            splice_directives: None,
            steady_agg: false,
            steady_pending: Vec::new(),
            steady_sent: 0,
        }
    }

    /// 开启稳态写聚合（bd 7prg4 修法 A）：branch 2 inner 直写收 32KiB 预算
    /// 积压。仅 server 端响应写端装配面调用（见 `steady_agg` 字段注释）。
    #[must_use]
    pub fn with_steady_agg(mut self, on: bool) -> Self {
        self.steady_agg = on;
        self
    }

    /// 注入账户级 padding seed（对应 Go `MemoryAccount.Testseed`，经
    /// `normalize_padding_seed` 归一化：<4 用默认兜底，≥4 取前 4）。
    ///
    /// 不调用时走 [`DEFAULT_PADDING_SEED`]，与 Go `len(testseed)<4` 兜底一致。
    #[must_use]
    pub fn with_padding_seed(mut self, seed: &[u32]) -> Self {
        self.padding_seed = crate::encryption::vision::normalize_padding_seed(seed);
        self
    }

    /// 注入 DIRECT 之后的明文透传指令（ENC 组合用，bd tgf3v）。
    ///
    /// 装上后：读侧收到对端 DIRECT、写侧自家 DIRECT 帧确认上线时，各自翻转对应位，
    /// ENC 层随即停止帧化 ⇒ payload 走 ENC 之上的连接（Go `UnwrapRawConn` 语义，
    /// proxy/proxy.go:719-729）。非 ENC 组合不调用（保持 `None`）。
    #[must_use]
    pub fn with_splice_directives(
        mut self,
        directives: std::sync::Arc<crate::encryption::SpliceDirectives>,
    ) -> Self {
        self.splice_directives = Some(directives);
        self
    }

    /// server 模式构造（vision splice）：accept 层在 TLS accept 消费 socket 前
    /// dup 出的裸 TCP 克隆。仅 DIRECT 帧（双向都切裸流）后启用；END 只关
    /// padding 不切 raw——对端仍在安全层内说话，提前直通裸流会读到密文。
    #[must_use]
    pub fn new_server(conn: C, user_uuid: Vec<u8>, raw_tcp: TcpStream) -> Self {
        Self::new_server_with_raw(conn, user_uuid, Some(raw_tcp))
    }

    /// server 模式但**不给 splice 裸通道**：VLESS ENC（`CommonConn`）在场时使用。
    ///
    /// Go `UnwrapRawConn` 在 ENC 下返回的是 `commonConn.Conn`（**ENC 之上**的 TLS
    /// 连接，proxy.go:719-729 `isEncryption` 跳过 TLS 解包），双向都按该层切直通；
    /// 本仓 splice 通道只有「裸 TCP」一种形态，无法表达「ENC 之上的连接」这第二个
    /// 持有者。若仍给裸通道，DIRECT 后 payload 会写到外层 TLS **之下** → 对端
    /// 外层 TLS `BAD_DECRYPT`（bd ci3uy 实测形态）。无 raw 通道时 DIRECT 语义退化为
    /// 「只关 padding」：payload 继续经 `CommonConn` 帧化，双端对称、功能正确，代价
    /// 仅是没有 splice 优化的每字节拷贝。
    #[must_use]
    pub fn new_server_no_splice(conn: C, user_uuid: Vec<u8>) -> Self {
        Self::new_server_with_raw(conn, user_uuid, None)
    }

    fn new_server_with_raw(conn: C, user_uuid: Vec<u8>, raw_tcp: Option<TcpStream>) -> Self {
        let uplink_uuid_pending = Some(user_uuid.clone());
        Self {
            inner: conn,
            user_uuid: user_uuid.clone(),
            uplink_uuid_pending,
            uplink_state: DirectionState::default(),
            downlink_state: DirectionState::default(),
            downlink_pending: Vec::new(),
            downlink_pending_pos: 0,
            prefix_stage_len: 0,
            prefix_not_vision: false,
            uplink_pending: VecDeque::new(),
            uplink_batch_total: 0,
            uplink_padding: true,
            downlink_padding: true,
            rng: StdRng::from_os_rng(),
            padding_seed: DEFAULT_PADDING_SEED,
            uplink_traffic: TrafficState::new(user_uuid.clone()),
            downlink_traffic: TrafficState::new(user_uuid.clone()),
            raw_fallback: None,
            raw_tcp,
            read_tmp: Vec::with_capacity(16 * 1024),
            padding_scratch: Vec::with_capacity(2048), // vision::BUF_SIZE
            splice_armed: false,
            end_commit: false,
            is_server: true,
            raw_write_gate: None,
            splice_complete_batches: 0,
            splice_fragmented_batches: 0,
            record_remaining: 0,
            record_type: 0,
            rest: Vec::new(),
            rest_sent: 0,
            splice_directives: None,
            steady_agg: false,
            steady_pending: Vec::new(),
            steady_sent: 0,
        }
    }

    /// dial 同步阶段主动发 uuid-only padding 块,后续 chunk 进 vision content。
    /// 对齐 Go outbound VisionWriter `mb[0]=nil` → XtlsPadding(None, CommandPaddingContinue)。
    pub async fn write_uuid_only_padding(&mut self) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        use crate::encryption::vision::{COMMAND_PADDING_CONTINUE, xtls_padding};
        xtls_padding(
            None,
            COMMAND_PADDING_CONTINUE,
            &mut self.uplink_uuid_pending,
            true,
            &self.padding_seed,
            &mut self.rng,
            &mut self.padding_scratch,
        );
        self.inner.write_all(&self.padding_scratch).await?;
        Ok(())
    }
}

impl<C> VisionConn<C> {
    /// 出队队首帧并把帧缓冲（`padded`）swap 回 padding_scratch：容量随帧
    /// 流转，稳态构建零每帧分配；此刻 `frame.padded` 为空 Vec，drop 零释放。
    fn pop_frame_recycle(&mut self) {
        if let Some(mut frame) = self.uplink_pending.pop_front() {
            std::mem::swap(&mut self.padding_scratch, &mut frame.padded);
        }
    }
}

impl<C> AsyncRead for VisionConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin + InnerRawClone,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 读腿回合边界兜底（AggStream R3 同形，bd 7prg4）：非阻塞推稳态写积压，
        // 推不净不挡读（写事件已由 inner waker 注册，后续触发器续推）。推遇
        // Err 不在此上抛——写错误由写路径（下次 poll_write_steady 排空/shutdown）
        // 原样传播，读腿只负责给积压一个被推的机会。steady_agg 关闭时积压
        // 恒空，本段 no-op。
        if this.steady_sent < this.steady_pending.len() {
            match this.drain_steady(cx, false) {
                Poll::Ready(Ok(())) => {},
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {},
            }
        }
        loop {
            // 1. pending 优先返回
            if this.downlink_pending_pos < this.downlink_pending.len() {
                let avail = &this.downlink_pending[this.downlink_pending_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.downlink_pending_pos += n;
                if this.downlink_pending_pos >= this.downlink_pending.len() {
                    this.downlink_pending.clear();
                    this.downlink_pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // 2. padding 关闭 → 优先裸 TCP 直读；raw 通道不可用（无 TLS 或 非生产链内层）才退
            //    inner。splice 后读 inner 会把对端在裸 TCP 上发的明文 TLS records 当外层密文解密 →
            //    永远解不开。
            if !this.downlink_padding {
                if let Some(raw) = this.raw_fallback.as_mut() {
                    return Pin::new(raw).poll_read(cx, buf);
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            // 3. padding 模式 → CommonConn read + unpadding。临时缓冲提升为 struct
            //    字段（read_tmp）避免每 poll_read 16KB 栈帧；栈帧不被 编译器复用 →
            //    握手/首请求期高频 poll_read 时栈占膨胀。 容量稳态复用：len
            //    不足才补零扩容（仅首次），此前 clear+resize(16K,0) 每 poll 16KB memset
            //    已免（wfx8-1）。 有效字节以 rb.filled().len() 为界，旧数据不会被读出。
            if this.read_tmp.len() < 16 * 1024 {
                this.read_tmp.resize(16 * 1024, 0);
            }
            // ReadBuf::new 接收可变借用，poll_read 期间独占 read_tmp 切片。
            // borrow 结束后 n = rb.filled().len() 可读回已填充字节。
            // GH #36：初始 Vision 头可跨多次 read（AsyncRead 只保证 ≥1 字节）。
            // 未决前缀留在 read_tmp 头部（长度 = prefix_stage_len），内层续读其
            // 后空间 ⇒ read_tmp[..staged + 新读] 仍是「暂存 + 新读」连续切片。
            let staged = this.prefix_stage_len;
            let mut rb = ReadBuf::new(&mut this.read_tmp[staged..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let new = rb.filled().len();
                    if new == 0 {
                        // 无新字节 = EOF。初始前缀未决即断流：半截 uuid/header
                        // 绝不当明文吐给上层（GH #36）；已决流正常 EOF。
                        if staged > 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vision: EOF inside initial header prefix",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let n = staged + new;
                    // 初始状态：不足 16 字节无法判 uuid；命中 uuid 后不足 21 字节
                    // 不得解析（header 会截断）。暂存不外泄，直到能判定。
                    let initial = this.downlink_state.remaining_command == -1
                        && this.downlink_state.remaining_content == -1
                        && this.downlink_state.remaining_padding == -1;
                    if initial && this.user_uuid.len() == 16 && !this.prefix_not_vision {
                        if n < 16 {
                            this.prefix_stage_len = n;
                            continue;
                        }
                        if this.read_tmp[..16] != this.user_uuid[..] {
                            // 非 Vision 流：已判定，此后直通（不等第 21 字节）。
                            this.prefix_not_vision = true;
                        } else if n < 21 {
                            this.prefix_stage_len = n;
                            continue;
                        }
                    }
                    this.prefix_stage_len = 0;
                    // unpadding 直写 downlink_pending（scratch 复用：消费完
                    // clear 保留容量，跨帧零分配）。
                    this.downlink_pending.clear();
                    xtls_unpadding(
                        &this.read_tmp[..n],
                        &mut this.downlink_state,
                        &this.user_uuid,
                        &mut this.downlink_pending,
                    );
                    let cmd = this.downlink_state.current_command;
                    // server 关闭下行 padding：END=只关 padding（继续读 TLS 层），
                    // DIRECT=splice——server 已 UnwrapRawConn，此后在裸 TCP 上
                    // 收发端到端 TLS records。本帧 content 先入 pending 返回给
                    // caller，再克隆裸 socket 切换读通道（对齐 Go XtlsRead）。
                    // 对齐 Go VisionReader（proxy.go L244-253）：仅当当前帧
                    // 完成（content/padding 无残留）时 END/DIRECT 才生效；
                    // End/Direct 帧可能跨块，帧未完成就切 raw 会跳过帧尾字节
                    // 并把外层 TLS 密文当裸流转发 → curl 解密失败。
                    let frames_done = this.downlink_state.remaining_content <= 0
                        && this.downlink_state.remaining_padding <= 0
                        && cmd != 0;
                    if frames_done {
                        if cmd == COMMAND_PADDING_END as i32 {
                            this.downlink_padding = false;
                        } else if cmd == COMMAND_PADDING_DIRECT as i32 {
                            this.downlink_padding = false;
                            // DIRECT：payload 改走 ENC 之上的连接（Go `UnwrapRawConn`）。
                            // 无 raw 通道（ENC 组合）时这就是唯一生效的切换点。
                            if let Some(directives) = this.splice_directives.as_ref() {
                                directives.engage_read();
                            }
                            if this.raw_fallback.is_none() {
                                this.raw_fallback = this
                                    .raw_tcp
                                    .take()
                                    .or_else(|| this.inner.inner_raw_tcp_clone());
                            }
                            // 切换后**禁止再读 inner**（txno-splice 终版语义，
                            // 取代 dbe9f49 的 drain 循环）：DIRECT 是对端安全层
                            // 的最后一条隧道记录（其 writer 同步切裸流），TCP 字
                            // 节流全序保证此帧之前的字节已按序交付，inner 的
                            // received_plaintext 此刻必空。此后 inner 上的任何额
                            // 外 poll_read 都是对 socket 的一次 recv：把对端已切
                            // 裸流的端到端明文字节拉进 rustls deframer——
                            // - 完整记录：用隧道密钥解密 → DecryptError → 字节 被 TLS
                            //   层吞掉（静默数据丢失）；
                            // - 半条记录：Pending 滞留 opaque 缓冲，切 raw dup
                            //   后该前缀永久不可达（字节流断裂）。
                            // dbe9f49 的 drain 恰好制造第一种丢失（其 Err 吞掉
                            // 分支），且对真实 TLS 层永远回收不到东西（DIRECT
                            // 帧之后不存在可解密记录）。Go 无此坑：crypto/tls
                            // readFromUntil 按当前记录精确读取不过读，且
                            // UnwrapRawConn 前经 unsafe 反射抓私有 input/
                            // rawInput 清空（inbound.go:583-586 + proxy.go
                            // L259-270）。rustls 无公开 API 触达 deframer 内部
                            // 缓冲，唯一安全解 = DIRECT 帧交付后封读 inner。
                            // 已知残余边界（读侧过读窗口）：若对端 raw 字节与
                            // DIRECT 帧同段合流、在同一次 recv 进入 deframer，
                            // 该尾段仍不可达——需 record-framer 级改造（对齐 Go
                            // readFromUntil 精确读形态）方可根治，概率远低于
                            // 写侧激活竞态（本轮 macOS #08 实测定罪为写侧）。
                            //
                            // **建链契约（bd fwnr7 / LF-13，翻转即不可逆）**：读侧
                            // 翻转的正确性依赖 inner 之下的读腿已按 **record 边界**
                            // 聚合（`xray-transport/src/bridge.rs` 的 record 对齐读腿
                            // 形态，即 `RecordFramer` 垫在 TLS 之下）。本层无类型化
                            // 约束——任何新增/替换装配点若拿掉该读腿，尾段字节会
                            // 静默丢失（不是报错，是永久停摆）。
                            redline::event(
                                RedlineSite::VisionSpliceEvent,
                                tracing::Level::DEBUG,
                                format_args!(
                                    "vision downlink DIRECT flip: raw channel engaged \
                                     (irreversible; requires record-aligned reader below TLS)"
                                ),
                            );
                        }
                    }
                    if !this.downlink_pending.is_empty() {
                        // downlink TLS 过滤：检测下行 TLS 1.3 → enable_xtls
                        // 对齐 Go VisionReader 的 xtls_filter_tls 调用
                        if this.downlink_traffic.number_of_packet_to_filter > 0 {
                            xtls_filter_tls(&[&this.downlink_pending], &mut this.downlink_traffic);
                        }
                        this.downlink_pending_pos = 0;
                    }
                    // content 空（纯 padding 块）或已存 pending → continue
                },
                Poll::Ready(Err(e)) => {
                    // 结构化观测：TLS 层 fatal（如对端安全层误解 raw 流的
                    // BadRecordMac）是 splice 边界问题的第一现场。
                    // 面 5 红线受控入口（nn8os 2b → 台账 RedlineSite::VisionSpliceEvent）：
                    // target/level 由站点钉死（= 原裸 event! 的模块 target → 订阅者过滤串不变）；
                    // redline::event 只承载单条 message，原结构化字段 error 折叠进 message 尾部。
                    redline::event(
                        RedlineSite::VisionSpliceEvent,
                        tracing::Level::WARN,
                        format_args!("vision inner read error: error={e}"),
                    );
                    return Poll::Ready(Err(e));
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<C> AsyncWrite for VisionConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin + InnerRawClone,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 单片批：与 poll_write_vectored 共用整批判定状态机（bd VISIONMAC）。
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    fn is_write_vectored(&self) -> bool {
        // 写侧整批判定依赖 vectored 入口拿到完整批次（Go WriteMultiBuffer 的
        // 整 mb 语义）；bridge write_all_mb 据此选择聚合路径。
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 1. 上次调用留下的批次（底层背压 ⇒ 上一 poll 返回 Pending，帧仍在队）：整批写完
        //    才报数，返回量 = 整个批次的提交字节数。绝不「报部分量 + 留着未上报后缀」—— caller
        //    有权改用未报字节重试（AsyncWrite partial-write 契约，GH #33），
        //    留着旧后缀会把陈旧字节当新数据发上线。
        if !this.uplink_pending.is_empty() || this.rest_sent < this.rest.len() {
            let total = this.uplink_batch_total;
            return match this.poll_finish_batch(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(total)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }

        // 2. padding 关闭 → 裸 TCP 直写（Direct commit 后）或 inner 直写 （End commit 后，无 raw
        //    通道不 splice）。vectored 聚合直透。
        if !this.uplink_padding {
            if let Some(raw) = this.raw_fallback.as_mut() {
                // raw 起步闸：等对端消费 DIRECT 帧（见 raw_write_gate 注释）。
                if let Some(sleep) = this.raw_write_gate.as_mut() {
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    this.raw_write_gate = None;
                }
                // 不变量断言（字段注释）：稳态积压只产自本函数 inner 直写分支；
                // raw_fallback 激活仅发生在 padding 相位 commit（arm_splice_raw），
                // 此后 branch 3 不可达 ⇒ 走 raw 直写时积压必空——聚合与 DIRECT
                // 裸写通道按构造互斥（#1098 红线），非注释约定。
                debug_assert!(
                    this.steady_sent >= this.steady_pending.len(),
                    "steady backlog must be empty before raw splice writes"
                );
                return Pin::new(raw).poll_write_vectored(cx, bufs);
            }
            // 稳态写聚合（bd 7prg4 修法 A）：steady_agg 装配面（server 响应写端，
            // 消费泵无批尾 flush）→ 收 32KiB 预算积压跨批合并；其余（客户端：
            // bridge 写腿 write_all_mb 每批恒 flush，攒批当场被打回）直透保持改前行为。
            if this.steady_agg {
                return this.poll_write_steady(cx, bufs);
            }
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }

        // 3. padding 模式 → 跨写 TLS record 边界判定 + 整批分帧入队（GO MultiBuffer
        //    批语义的跨写形态 #7452：padding 在本次写最后一个完整 app-data record
        //    边界收口，边界后的余量 rest 在切换后 unpadded 直写；末帧携 End/Direct， 其余帧
        //    Continue。record 可跨多次写 ⇒ 必须带 recordRemaining/recordType 状态，8KB
        //    单缓冲粒度判定是 Direct 触发不足的写侧半边）。
        let total: usize = bufs.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        // TLS filter（过滤窗口内；探针取批首 ≤2KB，跨片拷贝，对齐 GO 按缓冲计数）
        let probe_end = total.min(MAX_PADDING_CONTENT);
        let mut probe = [0u8; MAX_PADDING_CONTENT];
        copy_io_slice_span(bufs, 0, probe_end, &mut probe[..probe_end]);
        if this.uplink_traffic.number_of_packet_to_filter > 0 {
            xtls_filter_tls(&[&probe[..probe_end]], &mut this.uplink_traffic);
        }
        // 跨写 record 边界（对齐 Go tlsRecordEnd）：上一写留下的未完成 record 从
        // 本批头部扣 skip；最后一个完整 app-data record 末尾 = padding 收口点。
        let (record_end, remaining, last_type) =
            tls_record_end(bufs, this.record_remaining.max(0), this.record_type);
        this.record_remaining = remaining;
        this.record_type = last_type;
        let write_side = if this.is_server { &this.uplink_traffic } else { &this.downlink_traffic };
        let is_app_data = total >= 3 && probe[0] == 0x17 && probe[1] == 0x03 && probe[2] == 0x03;
        let whole_complete = write_side.is_tls && record_end > 0;
        let head_total = if whole_complete && (record_end as usize) < total {
            record_end as usize
        } else {
            total
        };
        // 观测（bd fwnr7 / LF-12）：批被切碎时 DIRECT 静默不触发，现象是「vision
        // 开着但吞吐像 padding 态」而全链路无任何告警。只计数 + 首现/每 1024 批
        // 记一次 debug（逐批记会在高吞吐连接上刷屏）。
        if write_side.is_tls {
            if whole_complete {
                this.splice_complete_batches += 1;
            } else if is_app_data {
                this.splice_fragmented_batches += 1;
                let fragmented = this.splice_fragmented_batches;
                if fragmented == 1 || fragmented % 1024 == 0 {
                    redline::event(
                        RedlineSite::VisionSpliceEvent,
                        tracing::Level::DEBUG,
                        format_args!(
                            "vision DIRECT not triggered: fragmented batch (batch_bytes={total}, \
                                 complete_batches={}, fragmented_batches={fragmented})",
                            this.splice_complete_batches
                        ),
                    );
                }
            }
        }
        let is_early_end =
            !write_side.is_tls12_or_above && write_side.number_of_packet_to_filter <= 1;
        let batch_command = if whole_complete && write_side.enable_xtls {
            COMMAND_PADDING_DIRECT
        } else if whole_complete || is_early_end {
            COMMAND_PADDING_END
        } else {
            COMMAND_PADDING_CONTINUE
        };
        let long_padding = if whole_complete {
            true
        } else {
            this.uplink_traffic.is_tls || this.downlink_traffic.is_tls
        };
        // record 边界后的余量截入 rest：提交翻转（DIRECT/END）后由
        // poll_drain_rest unpadded 直写（对齐 Go rest 递归）。
        if head_total < total {
            let rest_len = total - head_total;
            this.rest.clear();
            this.rest.resize(rest_len, 0);
            copy_io_slice_span(bufs, head_total, total, &mut this.rest);
            this.rest_sent = 0;
        }
        // 批头分帧：≤MAX_PADDING_CONTENT 逐片 Continue；末片携 End/Direct。
        // early_end 时末片即 End 帧，commit 后 caller 余量经 branch 2 inner
        // 直写（= GO break 后剩余缓冲 unpadded 的等价时序）。跨片片段
        // 拷入栈缓冲（xtls_padding 随后仍要拷入 padded 帧，双拷贝仅跨片
        // 发生）。
        let mut off = 0usize;
        while off < head_total {
            let end = (off + MAX_PADDING_CONTENT).min(head_total);
            let is_last = end == head_total;
            let (piece_cmd, piece_gate) = if is_last {
                match batch_command {
                    COMMAND_PADDING_DIRECT => (COMMAND_PADDING_DIRECT, UpGate::DirectArm),
                    COMMAND_PADDING_END => (COMMAND_PADDING_END, UpGate::EndCommit),
                    _ => (COMMAND_PADDING_CONTINUE, UpGate::None),
                }
            } else {
                (COMMAND_PADDING_CONTINUE, UpGate::None)
            };
            let plen = end - off;
            // 片段落在单个 IoSlice 内 → 直接借用批内切片传 xtls_padding
            //（免跨片栈中转整片拷贝）；跨片片段仍拷入栈缓冲拼接。
            let mut piece = [0u8; MAX_PADDING_CONTENT];
            let content: &[u8] = match locate_io_slice_span(bufs, off, end) {
                Some(span) => span,
                None => {
                    copy_io_slice_span(bufs, off, end, &mut piece[..plen]);
                    &piece[..plen]
                },
            };
            xtls_padding(
                Some(content),
                piece_cmd,
                &mut this.uplink_uuid_pending,
                long_padding,
                &this.padding_seed,
                &mut this.rng,
                &mut this.padding_scratch,
            );
            // mem::take：帧缓冲拥有所有权入队；scratch 容量由出队回收流转
            //（pop_frame_recycle），批内多帧时 Vec 自动扩容兜底。
            let padded = std::mem::take(&mut this.padding_scratch);
            this.uplink_pending.push_back(UpFrame { padded, sent: 0, gate: piece_gate });
            off = end;
        }
        // 尾帧 Direct/End 的模式翻转推迟到提交（commit-record）
        match batch_command {
            COMMAND_PADDING_DIRECT => this.splice_armed = true,
            COMMAND_PADDING_END => this.end_commit = true,
            _ => {},
        }
        // 整批字节数留在结构上：中途 Pending 后重入必须仍按全批报数（帧出队会
        // 丢掉前缀帧的 orig_len）。
        this.uplink_batch_total = total;
        // 4. 推进队列到写不动为止：批头帧 + 切换后 rest 全量上线才报数（= total）； 底层背压 ⇒
        //    Pending，批次留在队里（frame.sent / rest_sent 续写，不重复 投递），caller
        //    按契约重递同一批。
        match this.poll_finish_batch(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(total)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 先排空已入队帧与切换后 rest（GH #29）：flush 必须覆盖适配器自己缓冲的
        // 数据，不能只 flush 底层把在途帧尾（含 Vision 命令/content/padding 尾）
        // 或边界后余量留在队里。
        match this.poll_finish_batch(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        // 稳态写积压（bd 7prg4）：同 GH #29 语义——flush 必须覆盖聚合件自己
        // 缓冲的数据（客户端 write_all_mb 恒 flush 场景即主排空路径；
        // steady_agg 关闭时积压恒空 no-op）。
        std::task::ready!(this.drain_steady(cx, true))?;
        if let Some(raw) = this.raw_fallback.as_mut() {
            return Pin::new(raw).poll_flush(cx);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 先排空已入队帧与切换后 rest（GH #29）：半关闭前必须把已接受/成帧中的
        // 字节全部交付，否则 END/DIRECT 尾帧、普通 CONTINUE 内容或边界后余量会
        // 被静默截断（对端停在半条帧头/命令上）。
        match this.poll_finish_batch(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        // 稳态写积压（bd 7prg4）：半关闭前排空聚合缓冲，否则尾批随断链蒸发
        // （bd VISIONMAC 截断同型）。
        std::task::ready!(this.drain_steady(cx, true))?;
        if let Some(raw) = this.raw_fallback.as_mut() {
            // splice 后对端已拆外层 TLS：半关闭通知必须走裸 TCP（inner 的
            // TLS close_notify 会被对端当 raw bytes 转发污染下游流）。
            //
            // 起步闸在此取消（bd fwnr7）：闸保护的是「首个 raw **数据**写」不被
            // 对端 TLS 栈同段过读吞掉；半关闭不承载 raw 数据，且已经是终态
            // （此后再写必然 EPIPE）⇒ 不再白等剩余时长。
            this.raw_write_gate = None;
            return Pin::new(raw).poll_shutdown(cx);
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 从 IoSlice 批中拷出逻辑区间 `[start, end)`（跨片拼接，片内直接拷贝）。
/// 批语义下片段跨片的场景仅 8KB 缓冲边界一处（片长 ≥ 片段上限 2027B 的
/// 整数倍边界），双拷贝开销可忽略。
fn copy_io_slice_span(bufs: &[io::IoSlice<'_>], start: usize, end: usize, out: &mut [u8]) {
    debug_assert!(end >= start && out.len() >= end - start);
    let mut pos = 0usize;
    let mut oi = 0usize;
    for s in bufs {
        let (sbegin, send) = (pos, pos + s.len());
        pos = send;
        if send <= start {
            continue;
        }
        if sbegin >= end {
            break;
        }
        let lo = start.max(sbegin) - sbegin;
        let hi = end.min(send) - sbegin;
        let n = hi - lo;
        out[oi..oi + n].copy_from_slice(&s[lo..hi]);
        oi += n;
    }
    debug_assert_eq!(oi, end - start);
}

#[allow(private_bounds)] // InnerRawClone 有意 crate 内私有；bound 泄露为既定设计（rustc private-bounds）
impl<C> VisionConn<C>
where
    C: InnerRawClone + AsyncWrite + Unpin,
{
    /// 把 `uplink_pending` 的帧按序写完（含逐帧提交闸）；队空才 `Ready(Ok(()))`。
    ///
    /// `Pending` 时队首帧留在队里：`frame.sent` 记录已写偏移，重入不重复投递；
    /// 提交闸（DIRECT arm / END commit）只在帧全量写入后才过，闸未过时
    /// `uplink_padding` / `raw_fallback` 不动（VISIONMAC commit-record 契约）。
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some(frame) = self.uplink_pending.front_mut() else {
                // 整批写完（rest 是否待写由 poll_finish_batch 决定并复位批次总量）。
                return Poll::Ready(Ok(()));
            };
            if frame.sent < frame.padded.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &frame.padded[frame.sent..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "inner conn accepted 0 bytes",
                        )));
                    },
                    Poll::Ready(Ok(n)) => {
                        frame.sent += n;
                        if frame.sent < frame.padded.len() {
                            continue;
                        }
                    },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            // 帧已全量写入：过提交闸（尾帧 gate）或直接完成
            match frame.gate {
                UpGate::None => self.pop_frame_recycle(),
                UpGate::DirectArm => match self.poll_arm_gate(cx) {
                    Poll::Ready(Ok(())) => self.pop_frame_recycle(),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                },
                UpGate::EndCommit => match Pin::new(&mut self.inner).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.uplink_padding = false;
                        self.end_commit = false;
                        self.pop_frame_recycle();
                    },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }

    /// 写出切换判定后的批尾余量 rest（对齐 Go `rest` 递归：switch 后 unpadded）。
    /// 走与 branch 2 相同的出口（DIRECT 后 raw_fallback + 起步闸，END 后 inner）。
    fn poll_drain_rest(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.rest_sent < self.rest.len() {
            let res = if let Some(raw) = self.raw_fallback.as_mut() {
                if let Some(sleep) = self.raw_write_gate.as_mut() {
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.raw_write_gate = None;
                }
                Pin::new(raw).poll_write(cx, &self.rest[self.rest_sent..])
            } else {
                Pin::new(&mut self.inner).poll_write(cx, &self.rest[self.rest_sent..])
            };
            match res {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "conn accepted 0 rest bytes",
                    )));
                },
                Poll::Ready(Ok(n)) => self.rest_sent += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// 稳态写聚合入口（branch 2 inner 直写且 [`Self::steady_agg`]）：收批进
    /// 积压，预算满当场排空。恒 `Ready(Ok(total))`（`AggWriter` 同语义：字节
    /// 已被本件收下，caller 不再重递；上线时机由四路排空触发器驱动——①预算
    /// 满自推（此处）②泵回合 flush 臂 ③读腿回合边界非阻塞推 ④收尾
    /// shutdown）。排空中途 Pending 的字节留在积压里，由 waker 唤醒后的
    /// 下一路触发器续传（电平语义，不丢）。
    fn poll_write_steady(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total: usize = bufs.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        // 预算判定（AggWriter 同形，bd lqvkk）：旧积压 + 本批 ≥ 预算才排旧；
        // 否则积压续攒（2-3 条 12.3KB mb 合并成一次 inner 写的主路径）。
        let backlog = self.steady_pending.len() - self.steady_sent;
        let need_drain = backlog >= STEADY_AGG_BUDGET || backlog + total >= STEADY_AGG_BUDGET;
        if need_drain && backlog > 0 {
            // Pending = 本批未收下，caller 按契约重递同一批；积压游标留驻续传。
            std::task::ready!(self.drain_steady(cx, true))?;
        }
        // 收批合并（memcpy ≈0.5-1µs/批，VisionTailFix 已证拷贝远便宜于唤醒税）。
        if self.steady_pending.capacity() == 0 {
            self.steady_pending.reserve(STEADY_AGG_BUDGET);
        }
        for s in bufs {
            self.steady_pending.extend_from_slice(s);
        }
        // 收后积压 ≥ 预算（异常大批兜底）：当场排，不依赖泵臂（臂只是尾批
        // 兜底）。Pending 时字节已收下 → 照常 `Ok(total)`，积压等 waker 唤醒
        // 后的下一路触发器续传（电平语义，不丢）。
        if self.steady_pending.len() - self.steady_sent >= STEADY_AGG_BUDGET {
            match self.drain_steady(cx, true) {
                Poll::Ready(Ok(())) | Poll::Pending => {},
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(total))
    }

    /// 排空稳态积压到 inner。`blocking=true`：Pending 原样返回（数据留积压，
    /// 游标续传）；`blocking=false`（读腿回合边界兜底）：推不动就停，不挡读。
    /// 错误路径（Err）一律上抛——错误留在积压里也会由下一次写路径排空时
    /// 传播，不静默丢弃。
    fn drain_steady(&mut self, cx: &mut Context<'_>, blocking: bool) -> Poll<io::Result<()>> {
        while self.steady_sent < self.steady_pending.len() {
            let sent = self.steady_sent;
            match Pin::new(&mut self.inner).poll_write(cx, &self.steady_pending[sent..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "inner conn accepted 0 steady bytes",
                    )));
                },
                Poll::Ready(Ok(n)) => self.steady_sent += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending if blocking => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        if self.steady_sent >= self.steady_pending.len() && !self.steady_pending.is_empty() {
            self.steady_pending.clear();
            self.steady_sent = 0;
        }
        Poll::Ready(Ok(()))
    }

    /// 批次收尾：排空 pending 帧 → 过提交闸 → 直写 rest → 复位批次总量。
    fn poll_finish_batch(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        match self.poll_drain_rest(cx) {
            Poll::Ready(Ok(())) => {
                self.rest.clear();
                self.rest_sent = 0;
                self.uplink_batch_total = 0;
                Poll::Ready(Ok(()))
            },
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// 写侧 splice 激活闸门：DIRECT 帧写完 → 先确认 inner 安全层密文全部
    /// 落 socket → 才 arm raw。返回 `Ready(Ok(()))` = 已（或无需）激活。
    ///
    /// 为什么必须 flush：tokio-rustls 的 `poll_write` 是 BufWriter 语义
    /// （common/mod.rs poll_write 的 `(n, true) => Poll::Ready(Ok(n))` 分支）
    /// ——`Ok(len)` 只保证密文进入内部 sendable_tls 缓冲，write_io 撞
    /// WouldBlock 时尾巴仍滞留缓冲。若看到 Ok(len) 就 arm raw：
    /// - 尾巴滞留时激活后 `poll_flush`/`poll_shutdown` 已改道 raw_fallback， TLS
    ///   记录尾巴**永久出不去**——对端 deframer 停在半条记录上永久 Pending（双方零 error
    ///   静默停摆，macOS Interop #08 r2 实测形态）；
    /// - 尾巴随后被下一次 inner 写带出时，后续 raw 字节已先上线——线序 颠倒，对端把 raw 明文当隧道
    ///   TLS 记录解析 → DecryptError 级联。
    ///
    /// Go 无此坑：crypto/tls.Conn.Write 从不虚报写完。
    fn poll_arm_gate(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.splice_armed {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.arm_splice_raw();
                    Poll::Ready(Ok(()))
                },
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        } else if self.end_commit {
            // End 提交闸：End 帧（含密文尾巴）确认全部上线，才放行未成帧直写
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.uplink_padding = false;
                    self.end_commit = false;
                    Poll::Ready(Ok(()))
                },
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }

    /// 写侧 splice 激活收口：pending DIRECT 帧完整写入底层后才调用。
    /// 对齐 Go f926ee4a "Enable splice only after this write has completed"
    /// （proxy.go WriteMultiBuffer 尾段）：激活只允许发生在 in-flight 写
    /// 完成之后，防第二个 writer 并发触碰同一 TCP fd（issue #4878）。
    fn arm_splice_raw(&mut self) {
        if self.splice_armed {
            self.splice_armed = false;
            // Direct commit：switch 帧已确认上线，此后 caller 写入走裸流
            self.uplink_padding = false;
            // ENC 组合：让 ENC 层停止帧化，payload 直接落到 ENC 之上（Go
            // VisionWriter 切 `buf.NewWriter(UnwrapRawConn(conn))` 的等价形态）。
            if let Some(directives) = self.splice_directives.as_ref() {
                directives.engage_write();
            }
            // 仅首次 arm（结构保证）：重复置位不得重建/重置起步闸计时——
            // 5ms 余量收紧后重置会把 raw 写背压拖过 1.5ms 恶性窗口数倍。
            if self.raw_write_gate.is_none() {
                self.raw_write_gate = Some(Box::pin(tokio::time::sleep(RAW_WRITE_ARM_DELAY)));
            }
            if self.raw_fallback.is_none() {
                self.raw_fallback =
                    self.raw_tcp.take().or_else(|| self.inner.inner_raw_tcp_clone());
            }
        }
    }
}

/// 读写半共享的 VisionConn 宿主。锁形态 = `Arc<std::sync::Mutex<…>>`，与
/// `tokio::io::split` 内部完全同形（每次 poll 取锁、临界区 = 单次 poll 不跨
/// await）——只做一层锁，不叠层（bd 32u7q：join 再 split 叠第二把锁是实测
/// 教训）。自研 split 的唯一目的：写半能同步回答 [`xray_buf::io::Writer::
/// has_pending`]（tokio 的 `WriteHalf` 不暴露内部状态，泵 flush 臂会失明）。
type VisionShared<C> = std::sync::Arc<std::sync::Mutex<VisionConn<C>>>;

/// 取锁辅助：poison 时恢复内部值（单 task 顺序 poll 无跨线程不变量破坏，
/// 同 tokio split `with_lock` 的 poison 处理）。
fn lock_vision<C>(shared: &VisionShared<C>) -> std::sync::MutexGuard<'_, VisionConn<C>> {
    shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// VisionConn 读半（[`VisionConn::into_split`] 产物）：稳态写积压的读腿
/// 回合边界兜底推（R3）由 [`VisionConn::poll_read`] 自带，本壳纯转发。
pub struct VisionReadHalf<C> {
    inner: VisionShared<C>,
}

/// VisionConn 写半（[`VisionConn::into_split`] 产物）：实现
/// [`xray_buf::io::Writer`]，把稳态聚合积压暴露给消费泵的 flush 臂
/// （`res = writer.flush_pending(), if writer.has_pending()`，wiring.rs
/// relay_pump down 腿同形）。
pub struct VisionWriteHalf<C> {
    inner: VisionShared<C>,
}

impl<C> VisionConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    /// 拆成共享同一状态机的读写半（server inbound vision 装配面用：Link
    /// 需要 reader/writer 分离，而写聚合积压必须被写半同步观测）。
    #[must_use]
    pub fn into_split(self) -> (VisionReadHalf<C>, VisionWriteHalf<C>) {
        let inner = std::sync::Arc::new(std::sync::Mutex::new(self));
        (VisionReadHalf { inner: Arc::clone(&inner) }, VisionWriteHalf { inner })
    }
}

impl<C> AsyncRead for VisionReadHalf<C>
where
    C: AsyncRead + AsyncWrite + Unpin + InnerRawClone,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock_vision(&this.inner);
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

impl<C> AsyncWrite for VisionWriteHalf<C>
where
    C: AsyncRead + AsyncWrite + Unpin + InnerRawClone,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = lock_vision(&this.inner);
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = lock_vision(&this.inner);
        Pin::new(&mut *guard).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        lock_vision(&self.inner).is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock_vision(&this.inner);
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock_vision(&this.inner);
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

impl<C> xray_buf::io::Writer for VisionWriteHalf<C>
where
    C: AsyncRead + AsyncWrite + Unpin + InnerRawClone + Send + 'static,
{
    fn write_multi_buffer(
        &mut self,
        mb: xray_buf::multi::MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + '_>> {
        // 逐 buffer 写尽（SequentialWriter write_sequential 的锁内 poll 形态）；
        // guard 每 poll 重取（不跨 await 持锁），buffer 池化释放在锁外做。
        let mut buffers = mb.into_buffers();
        let mut idx = 0usize;
        let mut pos = 0usize;
        Box::pin(std::future::poll_fn(move |cx| {
            loop {
                let Some(buf) = buffers.get_mut(idx) else {
                    return Poll::Ready(Ok(()));
                };
                let data = &buf.bytes()[pos..];
                if data.is_empty() {
                    buf.release();
                    idx += 1;
                    pos = 0;
                    continue;
                }
                let mut guard = lock_vision(&self.inner);
                match Pin::new(&mut *guard).poll_write(cx, data) {
                    Poll::Ready(Ok(n)) => {
                        pos += n;
                        if pos >= buf.bytes().len() {
                            drop(guard);
                            buf.release();
                            idx += 1;
                            pos = 0;
                        }
                    },
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(xray_buf::io::classify_io_error(e, false)));
                    },
                    Poll::Pending => return Poll::Pending,
                }
            }
        }))
    }

    fn shutdown(&self) {
        // 对齐 SequentialWriter：EOF 信号交给 Link 收尾链（pipe.Writer close），
        // 本壳无自身缓冲可关。
    }

    /// 排空 + 半关闭写向（VisionConn::poll_shutdown 内含稳态积压排空）。
    fn shutdown_flush(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(std::future::poll_fn(move |cx| {
            let mut guard = lock_vision(&self.inner);
            Pin::new(&mut *guard).poll_shutdown(cx)
        }))
    }

    /// 稳态聚合积压是否未净（泵回合边界 flush 判据）。锁忙 = 另一半正持锁
    /// poll（临界区单次 poll，瞬态）——保守报有货：漏报在「读臂 Pending 挂
    /// waker、对端等尾批上线」的串行因果链上是死锁（bd 7choj 同型），臂空推
    /// 一次的成本远低于死锁。
    fn has_pending(&self) -> bool {
        match self.inner.try_lock() {
            Ok(guard) => guard.steady_sent < guard.steady_pending.len(),
            Err(_) => true,
        }
    }

    /// 推净稳态聚合积压（VisionConn::poll_flush 内含 drain_steady → inner
    /// flush；raw 直写场景积压构造为空，flush 原样转发）。
    fn flush_pending(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(std::future::poll_fn(move |cx| {
            let mut guard = lock_vision(&self.inner);
            Pin::new(&mut *guard).poll_flush(cx)
        }))
    }
}

/// `Connection` 转发（地址信息透传内层，padding 层不改变连接属性），
/// 让 `VisionConn<Box<dyn Connection>>` 可作为 `Box<dyn Connection>` 返回生产路径。
impl<C> xray_transport::connection::Connection for VisionConn<C>
where
    C: xray_transport::connection::Connection + InnerRawClone,
{
    fn remote_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
        self.inner.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
        self.inner.local_addr()
    }

    fn tls_readbuf_size(&self) -> usize {
        // 只转发读批窗口（bd 3qcfi）：写批 IsCompleteRecord 状态机不动；
        // poll_read 内层 read_tmp 16KiB 自然封顶，仅避免外层读腿退回 8KiB。
        self.inner.tls_readbuf_size()
    }
}

/// 在 IoSlice 批上定位全局偏移 `[off, end)` 是否落在单个切片内；
/// 是则返回该连续子切片（vision 写路径免栈中转直借），否则 None。
#[must_use]
fn locate_io_slice_span<'a>(
    bufs: &'a [io::IoSlice<'a>],
    off: usize,
    end: usize,
) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    for slice in bufs {
        let len = slice.len();
        if end <= pos + len {
            if off >= pos {
                return Some(&slice[off - pos..end - pos]);
            }
            return None;
        }
        pos += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::encryption::aead::Aead;

    /// 构造 TCP 回环 socket 对 + 各自的裸克隆件（server splice 测试）。
    async fn make_tcp_pair() -> (
        (tokio::net::TcpStream, tokio::net::TcpStream),
        (tokio::net::TcpStream, tokio::net::TcpStream),
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (s, _) = listener.accept().await.unwrap();
        let c2 = xray_transport::connection::dup_tcp_stream(&c).unwrap();
        let s2 = xray_transport::connection::dup_tcp_stream(&s).unwrap();
        ((c, c2), (s, s2))
    }

    /// 构造一对互连的 VisionConn（共享相同 AEAD key，模拟 handshake 后状态）。
    fn make_pair() -> (
        VisionConn<CommonConn<tokio::io::DuplexStream>>,
        VisionConn<CommonConn<tokio::io::DuplexStream>>,
    ) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let ctx = b"ctx";
        let common_a = CommonConn::new(
            a,
            Aead::new(ctx, &key, true),
            Aead::new(ctx, &key, true),
            true,
            key.clone(),
        );
        let common_b = CommonConn::new(
            b,
            Aead::new(ctx, &key, true),
            Aead::new(ctx, &key, true),
            true,
            key.clone(),
        );
        (VisionConn::new(common_a, uuid.clone()), VisionConn::new(common_b, uuid.clone()))
    }

    /// 稳态聚合测试 inner：记录每次 poll_write 的批长；可编程让下一次写
    /// Pending（背压路径）。读端恒 0 字节（测试只关心写计数）。
    struct SteadySim {
        writes: Vec<usize>,
        pending_next: bool,
    }

    impl AsyncRead for SteadySim {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for SteadySim {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.pending_next {
                this.pending_next = false;
                // 背压一次后立即恢复可写：Pending 必须注册 waker，否则 caller
                // （真实 socket 会注册，mock 不注册）等不到唤醒 = 测试挂死。
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.writes.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl InnerRawClone for SteadySim {}

    /// 稳态聚合 conn（END commit 后形态：padding 已关、无 raw 通道）。直置
    /// 稳态形态（同 crate 测试面访问私有字段；走真实 commit 闸的端到端覆盖在
    /// reg_end_commit_* / reg_direct_switch_* 套件）。
    fn make_steady_conn(pending_next: bool) -> VisionConn<SteadySim> {
        let mut conn =
            VisionConn::new(SteadySim { writes: Vec::new(), pending_next }, vec![0xABu8; 16])
                .with_steady_agg(true);
        conn.uplink_padding = false;
        conn
    }

    #[tokio::test]
    async fn steady_agg_coalesces_small_writes_within_budget() {
        let mut conn = make_steady_conn(false);
        // 3×12KiB：第一条收进积压（12<32 不排），第二条收（24<32 不排），
        // 第三条触发先排旧（24KB 一次 inner 写）再收 → 净 inner 写 1 次。
        let chunk = vec![0u8; 12 * 1024];
        for _ in 0..3 {
            conn.write_all(&chunk).await.unwrap();
        }
        let total = 3 * chunk.len();
        conn.flush().await.unwrap();
        let sim = &conn.inner;
        assert_eq!(sim.writes, vec![24 * 1024, 12 * 1024]);
        assert_eq!(total, 36 * 1024);
        assert_eq!(
            sim.writes.iter().sum::<usize>(),
            36 * 1024,
            "coalesced batch must carry every accepted byte"
        );
    }

    #[tokio::test]
    async fn steady_agg_client_passthrough_keeps_batch_shape() {
        // steady_agg 关闭（client 装配）：逐批直透，批形与写调用一一对应。
        let mut conn = VisionConn::new(
            SteadySim { writes: Vec::new(), pending_next: false },
            vec![0xABu8; 16],
        );
        conn.uplink_padding = false;
        let chunk = vec![0u8; 12 * 1024];
        for _ in 0..3 {
            conn.write_all(&chunk).await.unwrap();
        }
        let sim = &conn.inner;
        assert_eq!(sim.writes, vec![12 * 1024; 3], "passthrough must not merge");
    }

    #[tokio::test]
    async fn steady_agg_padding_phase_frames_untouched() {
        // padding 相位（branch 3 可达，uplink_padding 保持默认 true）：聚合闸
        // 即使开着也够不着——分帧路径逐帧直写，帧数 = 分帧结果，绝不被合并。
        let mut conn = VisionConn::new(
            SteadySim { writes: Vec::new(), pending_next: false },
            vec![0xABu8; 16],
        )
        .with_steady_agg(true);
        let chunk = vec![0u8; 3 * 1024];
        conn.write_all(&chunk).await.unwrap();
        conn.flush().await.unwrap();
        assert_eq!(
            conn.inner.writes.len(),
            2,
            "3KiB payload pads into 2 frames, not 1 merged write"
        );
    }

    #[tokio::test]
    async fn steady_agg_flush_pending_drains_backlog() {
        let mut conn = make_steady_conn(false);
        let chunk = vec![0u8; 12 * 1024];
        conn.write_all(&chunk).await.unwrap();
        assert!(conn.inner.writes.is_empty(), "sub-budget write stays in backlog");
        conn.flush().await.unwrap();
        assert_eq!(conn.inner.writes, vec![12 * 1024], "flush drains the backlog whole");
    }

    #[tokio::test]
    async fn steady_agg_budget_full_drains_inline() {
        let mut conn = make_steady_conn(false);
        // 单批 40KiB ≥ 预算：收进后当场排（不依赖泵臂），逐字节交付。
        let chunk = vec![0u8; 40 * 1024];
        conn.write_all(&chunk).await.unwrap();
        let sim = &conn.inner;
        assert_eq!(sim.writes, vec![40 * 1024], "over-budget batch drains inline");
    }

    #[tokio::test]
    async fn steady_agg_read_boundary_kicks_backlog() {
        // 首次 inner 写背压：积压留驻（游标续传），poll_read 的回合边界非阻塞
        // 推（R3）把积压送上线——串行因果链的保命路径。
        let mut conn = make_steady_conn(true);
        let chunk = vec![0u8; 12 * 1024];
        conn.write_all(&chunk).await.unwrap();
        conn.flush().await.unwrap();
        {
            let sim = &conn.inner;
            assert_eq!(sim.writes, vec![12 * 1024], "first drain attempt hits backlog");
        }
        // 读回合：R3 非阻塞推排净余量（本次 mock 已恢复 Ready）。
        let mut buf = [0u8; 64];
        let _ = conn.read(&mut buf).await;
        assert!(
            conn.inner.writes.iter().sum::<usize>() >= 12 * 1024,
            "read boundary kicked the backlog"
        );
    }

    #[tokio::test]
    async fn steady_agg_writer_half_pump_arm_contract() {
        // into_split 产物写半：Writer 形态的 has_pending/flush_pending/
        // shutdown_flush 必须真转发积压状态（relay_pump flush 臂契约）。
        let conn = make_steady_conn(false);
        let (_rh, mut wh) = conn.into_split();
        use xray_buf::io::Writer as _;
        assert!(!wh.has_pending());
        let mb =
            xray_buf::multi::MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(vec![
                0u8;
                12 * 1024
            ]));
        wh.write_multi_buffer(mb).await.unwrap();
        assert!(wh.has_pending(), "pump arm must see the backlog");
        wh.flush_pending().await.unwrap();
        assert!(!wh.has_pending(), "flush_pending drains it");
    }

    #[tokio::test]
    async fn steady_agg_shutdown_flush_delivers_tail() {
        // 收尾路径：尾批 < 预算攒在积压 → shutdown_flush 必须交付（对端停在
        // 半条响应上的 bd VISIONMAC 截断同型防御）。
        let conn = make_steady_conn(false);
        let (_rh, mut wh) = conn.into_split();
        use xray_buf::io::Writer as _;
        let mb =
            xray_buf::multi::MultiBuffer::from_buffer(xray_buf::buffer::Buffer::from_vec(vec![
                7u8;
                5 * 1024
            ]));
        wh.write_multi_buffer(mb).await.unwrap();
        assert!(wh.has_pending());
        tokio::time::timeout(std::time::Duration::from_secs(2), wh.shutdown_flush())
            .await
            .expect("shutdown flush must not hang")
            .unwrap();
        let _ = wh;
    }
    #[tokio::test]
    async fn round_trip_basic() {
        let (mut a, mut b) = make_pair();
        a.write_all(b"hello vision").await.unwrap();
        a.flush().await.unwrap();

        let mut buf = [0u8; 12];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello vision");
    }

    #[tokio::test]
    async fn round_trip_bidirectional() {
        let (mut a, mut b) = make_pair();
        a.write_all(b"c2s-hello").await.unwrap();
        a.flush().await.unwrap();
        b.write_all(b"s2c-world").await.unwrap();
        b.flush().await.unwrap();

        let mut buf = [0u8; 9];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"c2s-hello");
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"s2c-world");
    }

    #[tokio::test]
    async fn multiple_writes() {
        let (mut a, mut b) = make_pair();
        a.write_all(b"msg1-").await.unwrap();
        a.write_all(b"msg2-").await.unwrap();
        a.write_all(b"msg3").await.unwrap();
        a.flush().await.unwrap();

        let mut buf = [0u8; 14];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"msg1-msg2-msg3");
    }

    #[tokio::test]
    async fn medium_write() {
        // 100 字节（一个 CommonConn record），验证基本 padding/unpadding。
        let (mut a, mut b) = make_pair();
        let payload: Vec<u8> = (0u8..=255).cycle().take(100).collect();
        a.write_all(&payload).await.unwrap();
        a.flush().await.unwrap();

        let mut buf = vec![0u8; 100];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    }
    #[tokio::test]
    async fn large_write() {
        // 跨多个 CommonConn record（每段 ≤8192）验证 unpadding 跨 record 累积。
        // 用 join! 并发 write+read，避免顺序死锁（write 缓冲满时需 read 消费）。
        let (mut a, mut b) = make_pair();
        let payload: Vec<u8> = (0u8..=255).cycle().take(16_384).collect();
        let payload_clone = payload.clone();

        tokio::join!(
            async {
                a.write_all(&payload).await.unwrap();
                a.flush().await.unwrap();
            },
            async {
                let mut buf = vec![0u8; 16_384];
                b.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, payload_clone);
            }
        );
    }

    /// 构造 TLS 1.3 ServerHello record（触发 xtls_filter_tls enable_xtls）。
    fn build_tls13_server_hello_record() -> Vec<u8> {
        let mut buf = Vec::new();
        // record header placeholder (len 填后补)
        buf.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x00]);
        let hs_start = buf.len();
        buf.push(0x02); // ServerHello
        buf.extend_from_slice(&[0x00, 0x00, 0x00]); // handshake len placeholder
        let hs_body_start = buf.len();
        buf.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        buf.extend_from_slice(&[0xAB; 32]); // random
        buf.push(32); // session_id_len
        buf.extend_from_slice(&[0xCD; 32]); // session_id
        buf.extend_from_slice(&[0x13, 0x01]); // cipher TLS_AES_128_GCM_SHA256
        buf.push(0x00); // compression null
        let ext_start = buf.len();
        buf.extend_from_slice(&[0x00, 0x00]); // ext len placeholder
        // supported_versions: type=0x002b + len=2 + 0x0304 (TLS 1.3)
        buf.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let ext_len = buf.len() - ext_start - 2;
        buf[ext_start..ext_start + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
        let hs_len = buf.len() - hs_body_start;
        buf[hs_start + 1..hs_start + 4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        let rec_len = buf.len() - 5;
        buf[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
        buf
    }

    /// 构造 TLS ApplicationData record。
    fn build_tls_app_data(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[tokio::test]
    async fn splice_uplink_on_tls13() {
        let (mut a, mut b) = make_pair();
        // 1. TLS 1.3 ServerHello → xtls_filter_tls enable_xtls
        let sh = build_tls13_server_hello_record();
        a.write_all(&sh).await.unwrap();
        a.flush().await.unwrap();
        // 2. TLS ApplicationData → enable_xtls + 完整 record 边界 → Direct + splice
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");
        a.write_all(&app).await.unwrap();
        a.flush().await.unwrap();
        // 3. splice 后明文直写（绕过 padding）
        a.write_all(b"post-splice").await.unwrap();
        a.flush().await.unwrap();
        // reader b: sh（Continue padding）+ app（Direct padding content）+ post-splice（splice
        // 后直读）
        let mut buf = vec![0u8; sh.len() + app.len() + 11];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[..sh.len()], &sh);
        assert_eq!(&buf[sh.len()..sh.len() + app.len()], &app);
        assert_eq!(&buf[sh.len() + app.len()..], b"post-splice");
    }

    #[tokio::test]
    async fn splice_bidirectional() {
        // 双向独立 splice：a uplink + b uplink 各自触发
        let (mut a, mut b) = make_pair();
        let sh = build_tls13_server_hello_record();
        let app = build_tls_app_data(b"data");
        // a → b: sh + app（触发 a uplink splice）
        a.write_all(&sh).await.unwrap();
        a.write_all(&app).await.unwrap();
        a.flush().await.unwrap();
        // b → a: sh + app（触发 b uplink splice）
        b.write_all(&sh).await.unwrap();
        b.write_all(&app).await.unwrap();
        b.flush().await.unwrap();
        // 并发读验证双向
        let total = sh.len() + app.len();
        let mut buf_a = vec![0u8; total];
        let mut buf_b = vec![0u8; total];
        tokio::join!(
            async {
                a.read_exact(&mut buf_a).await.unwrap();
            },
            async {
                b.read_exact(&mut buf_b).await.unwrap();
            }
        );
        let mut expected = sh.clone();
        expected.extend_from_slice(&app);
        assert_eq!(buf_a, expected);
        assert_eq!(buf_b, expected);
    }
    /// 跨缓冲窗口流式压力：512KB 经 64KB duplex 窗口（读侧=server 角色）。
    /// 内置 timeout 防挂死整个套件；超时打印两侧进度。
    #[tokio::test]
    async fn server_mode_uplink_stream_stress() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let (mut a, mut b) = make_pair();
        const TOTAL: usize = 512 * 1024;
        let payload: Vec<u8> = (0u8..=255).cycle().take(TOTAL).collect();
        let payload_clone = payload.clone();
        let wrote = Arc::new(AtomicUsize::new(0));
        let read = Arc::new(AtomicUsize::new(0));
        let (w, r) = (wrote.clone(), read.clone());
        let work = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(
                async move {
                    let mut off = 0;
                    while off < payload.len() {
                        let n = a.write(&payload[off..]).await.unwrap();
                        off += n;
                        w.store(off, Ordering::Relaxed);
                    }
                    a.flush().await.unwrap();
                },
                async move {
                    let mut got = vec![0u8; TOTAL];
                    let mut off = 0;
                    while off < TOTAL {
                        let n = b.read(&mut got[off..]).await.unwrap();
                        if n == 0 {
                            panic!("EOF at {off}");
                        }
                        off += n;
                        r.store(off, Ordering::Relaxed);
                    }
                    assert_eq!(got, payload_clone);
                }
            )
        })
        .await;
        if work.is_err() {
            panic!(
                "stress timeout: wrote={} read={}",
                wrote.load(Ordering::Relaxed),
                read.load(Ordering::Relaxed)
            );
        }
    }

    /// server 下行 splice：enable_xtls + 完整 app-data record → 发 DIRECT 帧 +
    /// 自身写切裸 TCP。对端经安全层收到 DIRECT 帧 content，随后在裸 socket
    /// 上直收后续明文。
    #[tokio::test]
    async fn server_splice_downlink_direct_and_raw_write() {
        let ((c, _c2), (s, s2)) = make_tcp_pair().await;
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                s,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            uuid,
            s2,
        );
        // 白盒置位（39824 修 C：服务端写侧判定读写方向实例——生产由
        // 下行 ServerHello 流经 poll_write 被 uplink_traffic 的 filter 置位）
        server.uplink_traffic.enable_xtls = true;
        server.uplink_traffic.is_tls = true;
        server.uplink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");
        server.write_all(&app).await.unwrap();
        server.flush().await.unwrap();
        let mut peer = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );

        let frame_len = 16 + 5 + app.len();
        let mut frame = vec![0u8; frame_len];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[..16], &vec![0xABu8; 16][..], "首帧带 uuid 前缀");
        assert_eq!(frame[16], COMMAND_PADDING_DIRECT);
        let clen = u16::from_be_bytes([frame[17], frame[18]]) as usize;
        assert_eq!(clen, app.len());
        assert_eq!(&frame[21..], &app);
        // splice 后 server 直写裸 TCP：对端裸 socket 直收（无 AEAD 包装）
        server.write_all(b"raw-after-splice").await.unwrap();
        server.flush().await.unwrap();
        let mut raw = [0u8; 16];
        peer.inner_conn_mut().read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-after-splice");
    }

    /// server 读侧 splice：收 client DIRECT 帧 → 自身读切裸 TCP。
    #[allow(dead_code)] // 场景脚本保留未挂 runner（splice 读切换路径历史 revert，有效性待重验）
    async fn server_splice_read_switch_on_client_direct() {
        let ((c, mut c2), (s, s2)) = make_tcp_pair().await;
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                s,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            uuid.clone(),
            s2,
        );
        // client 发 DIRECT padding 帧（content=app record），经安全层
        let app = build_tls_app_data(b"hello-direct");
        let mut padded = Vec::new();
        xtls_padding(
            Some(&app),
            COMMAND_PADDING_DIRECT,
            &mut Some(uuid.clone()),
            false,
            &DEFAULT_PADDING_SEED,
            &mut StdRng::from_os_rng(),
            &mut padded,
        );
        let mut client = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        client.write_all(&padded).await.unwrap();
        client.flush().await.unwrap();

        // server 读：unpadding 提取 content + 切 raw
        let mut got = vec![0u8; app.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, app);

        // client 此后在裸 socket 上发明文：server 直收
        c2.write_all(b"raw-upstream").await.unwrap();
        c2.flush().await.unwrap();
        let mut raw = [0u8; 12];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-upstream");
    }
    /// [reg L1/L2] 泵压中途 DIRECT（bd VISIONMAC 回归）：8KB 块 = [rec 8098][rec 84]，
    /// 尾写 = 完整小 0x17 record → DIRECT 在尾帧触发；BufSim 提供 BufWriter 语义 +
    /// drip 背压 flush（gate Pending 路径）。客户端 sim 字节流式解帧，cmd>2 = 断裂。
    #[tokio::test]
    async fn reg_midpump_direct_frame_chain() {
        use std::time::Duration;

        fn rec(payload: &[u8]) -> Vec<u8> {
            let mut v = vec![0x17, 0x03, 0x03, (payload.len() >> 8) as u8, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }

        /// tokio-rustls BufWriter 语义模拟：poll_write 只缓冲（Ok），flush 每轮
        /// 至多吐一条 record + 1ms drip 背压——逼出 poll_arm_gate 的 Pending 路径。
        struct BufSim {
            inner: CommonConn<tokio::net::TcpStream>,
            pending: Vec<Vec<u8>>,
            drip: Pin<Box<tokio::time::Sleep>>,
        }
        impl AsyncRead for BufSim {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for BufSim {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                this.pending.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                loop {
                    if this.pending.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let rec = this.pending.remove(0);
                    match Pin::new(&mut this.inner).poll_write(cx, &rec) {
                        Poll::Ready(Ok(n)) if n == rec.len() => {},
                        Poll::Ready(Ok(_)) => {
                            return Poll::Ready(Err(io::Error::other("bufsim short write")));
                        },
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            this.pending.insert(0, rec);
                            return Poll::Pending;
                        },
                    }
                    this.drip
                        .as_mut()
                        .reset(tokio::time::Instant::now() + std::time::Duration::from_millis(1));
                    if this.drip.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }
        impl InnerRawClone for BufSim {
            fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
                self.inner.inner_raw_tcp_clone()
            }
        }

        let ((c, mut c2), (s, s2)) = make_tcp_pair().await;
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            BufSim {
                inner: CommonConn::new(
                    s,
                    Aead::new(b"ctx", &key, true),
                    Aead::new(b"ctx", &key, true),
                    true,
                    key.clone(),
                ),
                pending: Vec::new(),
                drip: Box::pin(tokio::time::sleep(std::time::Duration::from_millis(1))),
            },
            uuid.clone(),
            s2,
        );
        server.uplink_traffic.enable_xtls = true;
        server.uplink_traffic.is_tls = true;
        server.uplink_traffic.is_tls12_or_above = true;

        let mut chunk = rec(&vec![0xA0u8; 8103]);
        chunk.extend_from_slice(&rec(&[0xB7u8; 79]));
        assert_eq!(chunk.len(), 8192);
        let pump = xray_common::testing::spawn("inner-raw-tcp-clone", async move {
            for _ in 0..6u8 {
                server.write_all(&chunk).await.expect("pump write");
                server.flush().await.expect("pump flush");
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let mut client = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        let mut pending: Vec<u8> = Vec::new();
        let mut phase = 0u8; // 0=uuid,1=hdr,2=content,3=pad
        let mut hdr_pos = 0u8;
        let mut cmd = 0i32;
        let mut content_left = 0i32;
        let mut pad_left = 0i32;
        let mut saw_direct = false;
        let mut frames = 0usize;
        let mut buf = [0u8; 16384];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "deadline; frames={frames} saw_direct={saw_direct} pending={}",
                    pending.len()
                );
            }
            if saw_direct {
                let n = tokio::time::timeout(Duration::from_secs(10), c2.read(&mut buf))
                    .await
                    .expect("raw read deadline")
                    .expect("raw read io");
                assert!(n > 0, "raw stream must flow after DIRECT");
                assert_eq!(buf[0], 0x17, "raw stream must start with the next chunk record header");
                pump.abort();
                return;
            }
            let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf))
                .await
                .expect("frame read deadline")
                .expect("frame read io");
            if n == 0 {
                panic!(
                    "EOF before DIRECT; frames={frames} pending={:?}",
                    &pending[..pending.len().min(24)]
                );
            }
            pending.extend_from_slice(&buf[..n]);
            let mut pos = 0usize;
            loop {
                if phase == 0 {
                    if pending.len() - pos < 21 {
                        break;
                    }
                    assert_eq!(&pending[pos..pos + 16], &uuid[..], "UUID mismatch");
                    pos += 16;
                    phase = 1;
                    hdr_pos = 0;
                }
                while phase == 1 {
                    if pos >= pending.len() {
                        break;
                    }
                    let b = pending[pos] as i32;
                    pos += 1;
                    match hdr_pos {
                        0 => cmd = b,
                        1 => content_left = b << 8,
                        2 => content_left |= b,
                        3 => pad_left = b << 8,
                        _ => pad_left |= b,
                    }
                    hdr_pos += 1;
                    if hdr_pos == 5 {
                        frames += 1;
                        if cmd > 2 || content_left > 2047 || pad_left > 1943 {
                            panic!(
                                "FRAME ANOMALY at frame #{frames}: cmd={cmd} content={content_left} pad={pad_left}"
                            );
                        }
                        if cmd == 2 {
                            saw_direct = true;
                        }
                        phase = if content_left > 0 {
                            2
                        } else if pad_left > 0 {
                            3
                        } else {
                            1
                        };
                        hdr_pos = 0;
                    }
                }
                if phase == 2 {
                    let take = (content_left as usize).min(pending.len() - pos);
                    pos += take;
                    content_left -= take as i32;
                    if content_left == 0 {
                        phase = if pad_left > 0 { 3 } else { 1 };
                        hdr_pos = 0;
                    }
                }
                if phase == 3 {
                    let take = (pad_left as usize).min(pending.len() - pos);
                    pos += take;
                    pad_left -= take as i32;
                    if pad_left == 0 {
                        phase = 1;
                        hdr_pos = 0;
                    }
                }
                if pos >= pending.len() && phase != 0 {
                    break;
                }
                if phase == 0 && pending.len() - pos < 21 {
                    break;
                }
            }
            pending.drain(..pos);
        }
    }

    /// [reg End-commit] commit-record 契约（bd VISIONMAC :39057 间歇死亡回归）：
    /// End 帧判定后、inner flush 确认上线前——① `uplink_padding` 必须保持 true、
    /// ② 重入 poll_write 不得产生任何未成帧字节（帧只入队一次）、③ flush 解除后
    /// commit 翻转，后续写入走 inner 直写且严格排在 End 帧之后。
    #[tokio::test]
    async fn reg_end_commit_pending_flush_reentry() {
        use std::task::{Context, Poll, Waker};

        /// 内层模拟：镜像 tokio-rustls 语义——poll_write 消费即封帧入 send
        /// 缓冲；socket 阻塞期间（blocked）重入 poll_write 一律 Pending 且
        /// 不重复消费；flush 在 unblock 前 Pending，unblock 后把 send 缓冲
        /// 全量上线。
        struct GateMock {
            sealed: Vec<u8>,
            wire: Vec<u8>,
            blocked: bool,
            unblock: bool,
        }
        impl AsyncRead for GateMock {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for GateMock {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if this.blocked {
                    return Poll::Pending;
                }
                this.sealed.extend_from_slice(buf);
                this.blocked = true; // 首推即撞背压（真实栈：write_io WouldBlock）
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.unblock {
                    this.wire.extend_from_slice(&this.sealed);
                    this.sealed.clear();
                    this.blocked = false;
                    Poll::Ready(Ok(()))
                } else {
                    this.blocked = true;
                    Poll::Pending
                }
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }
        impl InnerRawClone for GateMock {
            fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
                None
            }
        }

        let (_raw_peer, raw_own) = make_std_tcp_pair();
        let uuid = vec![0xABu8; 16];
        let mut server = VisionConn::new_server(
            GateMock { sealed: Vec::new(), wire: Vec::new(), blocked: false, unblock: false },
            uuid.clone(),
            raw_own,
        );
        // 白盒：非 TLS12+ 流量 + 过滤窗口将尽 → 首写即 is_early_end（Go proxy.go:382-386）
        server.uplink_traffic.number_of_packet_to_filter = 1;
        server.uplink_traffic.is_tls12_or_above = false;
        server.uplink_traffic.is_tls = true;

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let block1 = vec![0x11u8; 1000];
        let block2 = vec![0x22u8; 700];

        // 写 #1：End 判定 → End 帧入 mock send 缓冲 → flush Pending → 写 Pending
        //（Pending = 背压窗口开启：commit 闸持有中）
        match Pin::new(&mut server).poll_write(&mut cx, &block1) {
            Poll::Pending => {},
            other => panic!("write#1 unexpected: {other:?}"),
        }
        assert!(server.end_commit, "End 帧在途，commit 闸必须持有");
        assert!(server.uplink_padding, "commit 前 padding 必须未翻转");
        assert!(server.raw_fallback.is_none());
        // End 帧已在 send 缓冲（未上线）：cmd=End，content=block1，长 pad ∈ [0,255]
        let sealed_len = server.inner.sealed.len();
        // 首帧携带 UUID 前缀（16B）+ 5B 帧头
        assert_eq!(&server.inner.sealed[..16], &uuid[..], "UUID 前缀");
        assert_eq!(server.inner.sealed[16], COMMAND_PADDING_END);
        // 帧几何契约：unpadding 必须精确还原 block1（pad 随机值无关；内容
        // 截断/长度场损坏在此暴露）
        {
            let mut st = crate::encryption::vision::DirectionState::default();
            let mut content = Vec::new();
            crate::encryption::vision::xtls_unpadding(
                &server.inner.sealed,
                &mut st,
                &uuid,
                &mut content,
            );
            assert_eq!(
                content,
                block1,
                "End 帧 content 必须精确还原 block1: got={}B cmd={}",
                content.len(),
                st.current_command
            );
            assert_eq!(st.current_command, COMMAND_PADDING_END as i32);
        }
        assert!(server.inner.wire.is_empty(), "flush 未解除不得上线");

        // 写 #2（重入，同一 flush 窗口）：必须 Pending 且不产生任何新字节
        match Pin::new(&mut server).poll_write(&mut cx, &block2) {
            Poll::Pending => {},
            other => panic!("commit 前重入必须 Pending 且零逃逸: {other:?}"),
        }
        assert!(server.uplink_padding, "重入后 padding 仍须未翻转");
        assert_eq!(server.inner.sealed.len(), sealed_len, "重入不得追加任何字节");
        assert!(server.inner.wire.is_empty());

        // 解除背压：重入驱动 → flush Ready → commit → 写 #1 完成
        server.inner.unblock = true;
        let n = loop {
            match Pin::new(&mut server).poll_write(&mut cx, &block1) {
                Poll::Ready(Ok(done)) => break done,
                Poll::Pending => continue,
                other => panic!("write#1 retry unexpected: {other:?}"),
            }
        };
        assert_eq!(n, block1.len());
        assert!(!server.end_commit, "commit 后闸必须复位");
        assert!(!server.uplink_padding, "commit 后 padding 必须关闭");
        // End 帧已上线
        assert_eq!(server.inner.wire[16], COMMAND_PADDING_END);
        assert_eq!(server.inner.wire.len(), sealed_len); // End 帧 + pad 全量上线

        // commit 后写入走 inner 直写（无帧），严格排在 End 帧之后
        server.write_all(&block2).await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(
            &server.inner.wire[sealed_len..],
            &block2[..],
            "unframed bytes must follow End frame"
        );

        // 线上帧链可被 Go 语义解帧验证：End 帧 content == block1
        let mut st = crate::encryption::vision::DirectionState::default();
        let mut content = Vec::new();
        crate::encryption::vision::xtls_unpadding(
            &server.inner.wire[..sealed_len],
            &mut st,
            &uuid,
            &mut content,
        );
        assert_eq!(content, block1);
        assert_eq!(st.current_command, COMMAND_PADDING_END as i32);
    }

    /// [reg L3/L4] DIRECT 提交窗口过读吞流（bd VISIONMAC 终局）：背压暂停跨过
    /// RAW_WRITE_ARM_DELAY 窗口时，对端 raw 字节与 DIRECT 帧同段落入 rustls 一次
    /// recv —— 无记录钳制时 raw 前缀被 deframer 当半条隧道记录扣留，切 raw 后
    /// 永久不可达（下游字节流断 2921B → 永久停滞）。修复形态 = 读侧记录对齐
    /// （RecordFramer 垫在 rustls 之下，等价 Go readFromUntil 精确读形态）。
    /// 客户端 csock 的 framer 包装镜像生产 dial_tcp 的 security=tls 钳制。
    #[tokio::test]
    async fn reg_direct_switch_coalesce_swallow_backpressure() {
        use std::sync::Arc;

        use rustls::{
            DigitallySignedStruct, SignatureScheme,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
        };
        use tokio_rustls::TlsConnector;
        use xray_transport::{
            TlsAcceptor,
            connection::dup_tcp_stream,
            rustls::{ClientConfig, ServerConfig},
        };

        fn rec(payload: &[u8]) -> Vec<u8> {
            let mut v = vec![0x17, 0x03, 0x03, (payload.len() >> 8) as u8, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }

        fn make_chunk(tag: u8) -> Vec<u8> {
            let mut p1 = vec![0xA0u8; 8103];
            p1[0] = tag;
            let mut chunk = rec(&p1);
            let mut p2 = vec![0xB7u8; 79];
            p2[0] = tag.wrapping_add(1);
            chunk.extend_from_slice(&rec(&p2));
            assert_eq!(chunk.len(), 8192);
            chunk
        }

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let key = PrivateKeyDer::try_from(key_der).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let mut client_cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let uuid = vec![0xABu8; 16];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let uuid_srv = uuid.clone();
        let server = xray_common::testing::spawn("supported-verify-schemes-accept", async move {
            let (stream, _) = listener.accept().await.unwrap();
            let raw = dup_tcp_stream(&stream).unwrap();
            let framer = xray_transport::record_framer::RecordFramer::new(stream);
            let tls = acceptor.accept_with(framer, |_| ()).await.expect("server tls accept");
            let (r, w) = tokio::io::split(tls);
            let mut vision = VisionConn::new_server(tokio::io::join(r, w), uuid_srv, raw);
            vision.uplink_traffic.enable_xtls = true;
            vision.uplink_traffic.is_tls = true;
            vision.uplink_traffic.is_tls12_or_above = true;
            let (mut _sr, mut sw) = tokio::io::split(vision);
            // chunk 0：padded 批，末帧 Direct → arm（50ms raw 起步闸在写侧）
            let chunk = make_chunk(0);
            sw.write_all(&chunk).await.expect("srv chunk0 write");
            sw.flush().await.expect("srv chunk0 flush");
            eprintln!("[tap3][srv] chunk0 (direct batch) written, gate 50ms");
            // t≈50ms：gate 到期，第一段 raw 只发 2921B（半条记录），随后静默
            // 300ms——客户端背压暂停跨过 arm 窗口，recv 必然把 DIRECT 帧 + 该
            // 前缀合流拉进 deframer。
            let chunk1 = make_chunk(1);
            sw.write_all(&chunk1[..2921]).await.expect("srv raw piece-a write");
            sw.flush().await.expect("srv raw piece-a flush");
            eprintln!("[tap3][srv] raw piece-a (2921B) written, pausing 300ms");
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            // t≈350ms：发剩余 raw 流（piece-b + chunks 2..5）
            sw.write_all(&chunk1[2921..]).await.expect("srv raw piece-b write");
            for i in 2..6u8 {
                let c = make_chunk(i);
                sw.write_all(&c).await.expect("srv raw tail write");
            }
            sw.flush().await.expect("srv raw tail flush");
            eprintln!("[tap3][srv] raw tail written, parking 30s");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });

        let csock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let craw = dup_tcp_stream(&csock).unwrap();
        // 镜像生产 dial_tcp（security=tls）：记录对齐钳制垫在 rustls 客户端之下。
        let framer = xray_transport::record_framer::RecordFramer::new(csock);
        let tls = connector
            .connect(ServerName::try_from("localhost".to_string()).unwrap(), framer)
            .await
            .expect("client tls connect");
        let (r, w) = tokio::io::split(tls);
        let mut cvision = VisionConn::new_server(tokio::io::join(r, w), uuid.clone(), craw);
        cvision.downlink_traffic.enable_xtls = true;
        cvision.downlink_traffic.is_tls = true;
        cvision.downlink_traffic.is_tls12_or_above = true;

        let (mut cr, _cw) = tokio::io::split(cvision);
        // 背压暂停 60ms > 50ms arm 闸：DIRECT 帧 + piece-a 同段 recv 的窗口。
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let mut got: Vec<u8> = Vec::new();
        let mut buf = [0u8; 16384];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        while got.len() < 6 * 8192 {
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "deadline: got={} (expected {}); swallow signature = {} bytes",
                    got.len(),
                    6 * 8192,
                    6 * 8192 - got.len()
                );
            }
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(10), cr.read(&mut buf)).await;
            let n = match read {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => panic!("EOF at {}", got.len()),
                Ok(Err(e)) => panic!("cli read io at {}: {e}", got.len()),
                Err(_) => panic!("cli read deadline at {} bytes received", got.len()),
            };
            got.extend_from_slice(&buf[..n]);
            eprintln!("[tap3][cli] progress: {} bytes (+{n})", got.len());
        }
        let mut rebuilt: Vec<u8> = Vec::new();
        for i in 0..6u8 {
            rebuilt.extend_from_slice(&make_chunk(i));
        }
        assert_eq!(got.len(), rebuilt.len(), "downlink content length mismatch");
        assert_eq!(got, rebuilt, "downlink content stream corrupted");
        server.abort();
    }

    /// [reg L3/L4] 全栈实验室（bd VISIONMAC 回归）：真 rustls 双端 + RecordFramer +
    /// 双向并发 8KB record 形态泵 + 双向 DIRECT（对齐生产 :39057 拓扑）+ 读侧背压。
    /// 下行输出流做字节级连续性验证。
    #[tokio::test]
    async fn reg_fullstack_direct_backpressure() {
        use std::sync::Arc;

        use rustls::{
            DigitallySignedStruct, SignatureScheme,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
        };
        use tokio_rustls::TlsConnector;
        use xray_transport::{
            TlsAcceptor,
            connection::dup_tcp_stream,
            rustls::{ClientConfig, ServerConfig},
        };

        fn rec(payload: &[u8]) -> Vec<u8> {
            let mut v = vec![0x17, 0x03, 0x03, (payload.len() >> 8) as u8, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }

        fn make_chunk(tag: u8) -> Vec<u8> {
            let mut p1 = vec![0xA0u8; 8103];
            p1[0] = tag;
            let mut chunk = rec(&p1);
            let mut p2 = vec![0xB7u8; 79];
            p2[0] = tag.wrapping_add(1);
            chunk.extend_from_slice(&rec(&p2));
            assert_eq!(chunk.len(), 8192);
            chunk
        }

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let key = PrivateKeyDer::try_from(key_der).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let mut client_cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let uuid = vec![0xABu8; 16];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let uuid_srv = uuid.clone();
        let server = xray_common::testing::spawn("supported-verify-schemes-accept", async move {
            let (stream, _) = listener.accept().await.unwrap();
            let raw = dup_tcp_stream(&stream).unwrap();
            let framer = xray_transport::record_framer::RecordFramer::new(stream);
            let tls = acceptor.accept_with(framer, |_| ()).await.expect("server tls accept");
            let (r, w) = tokio::io::split(tls);
            let mut vision = VisionConn::new_server(tokio::io::join(r, w), uuid_srv, raw);
            vision.uplink_traffic.enable_xtls = true;
            vision.uplink_traffic.is_tls = true;
            vision.uplink_traffic.is_tls12_or_above = true;
            let (mut sr, mut sw) = tokio::io::split(vision);
            // 上行汇：并发读 VisionConn 读半（含 DIRECT 后 raw 切换），防止客户端
            // 上行无汇导致的缓冲填满假死
            let sink = xray_common::testing::spawn("supported-verify-schemes", async move {
                let mut tmp = [0u8; 16384];
                let mut total = 0usize;
                let dl = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                while tokio::time::Instant::now() < dl {
                    match tokio::time::timeout(std::time::Duration::from_secs(5), sr.read(&mut tmp))
                        .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => total += n,
                        _ => break,
                    }
                }
                eprintln!("[tap2][srv] uplink sink total={total}");
            });
            for i in 0..6u8 {
                let chunk = make_chunk(i);
                sw.write_all(&chunk).await.expect("srv pump write");
                sw.flush().await.expect("srv pump flush");
                eprintln!("[tap2][srv] chunk {i} written");
            }
            eprintln!("[tap2][srv] pump done, parking 60s");
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let _ = sink.await;
        });

        let csock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let craw = dup_tcp_stream(&csock).unwrap();
        // 镜像生产 dial_tcp（security=tls）：记录对齐钳制垫在 rustls 客户端之下
        // （与 reg_direct_switch_coalesce_swallow_backpressure / reg 中帧实验室
        // 同型）。缺失时 gate 窗口收窄后 raw 前缀混入 rustls recv 被 deframer
        // 扣留——50ms 时代被窗口施舍掩盖的测试拓扑缺陷（:1710 注释自称含
        // RecordFramer，生产 xray-transport-tcp/register.rs security=tls 亦垫）。
        let framer = xray_transport::record_framer::RecordFramer::new(csock);
        let tls = connector
            .connect(ServerName::try_from("localhost".to_string()).unwrap(), framer)
            .await
            .expect("client tls connect");
        let (r, w) = tokio::io::split(tls);
        let mut cvision = VisionConn::new_server(tokio::io::join(r, w), uuid.clone(), craw);
        cvision.downlink_traffic.enable_xtls = true;
        cvision.downlink_traffic.is_tls = true;
        cvision.downlink_traffic.is_tls12_or_above = true;

        let (mut cr, mut cw) = tokio::io::split(cvision);
        let upump = xray_common::testing::spawn("supported-verify-schemes", async move {
            for _ in 0..3u8 {
                let chunk = make_chunk(0x40);
                cw.write_all(&chunk).await.expect("cli uplink write");
                cw.flush().await.expect("cli uplink flush");
            }
        });

        let mut got: Vec<u8> = Vec::new();
        let mut buf = [0u8; 16384];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        while got.len() < 6 * 8192 {
            if tokio::time::Instant::now() >= deadline {
                panic!("deadline: got={}", got.len());
            }
            // 读侧 3ms 停顿：逼服务端 rustls write_io 撞 WouldBlock（背压路径）
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(30), cr.read(&mut buf)).await;
            let n = match read {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => panic!("EOF at {}", got.len()),
                Ok(Err(e)) => panic!("cli read io at {}: {e}", got.len()),
                Err(_) => panic!("cli read deadline at {} bytes received", got.len()),
            };
            got.extend_from_slice(&buf[..n]);
            if got.len() % 65536 < n {
                eprintln!("[tap2][cli] downlink progress: {} bytes", got.len());
            }
        }
        let mut rebuilt: Vec<u8> = Vec::new();
        for i in 0..6u8 {
            rebuilt.extend_from_slice(&make_chunk(i));
        }
        assert_eq!(got.len(), rebuilt.len(), "downlink content length mismatch");
        assert_eq!(got, rebuilt, "downlink content stream corrupted");
        upump.await.ok();
        server.abort();
    }

    /// [VISIONMAC 截断] End 模式（内层明文，无 DIRECT）+ 客户端线缆切碎器：
    /// 服务端早发 End 后整流为裸 payload TLS records；切碎器把服务端→客户端
    /// 密文按随机小片（200-3000B）+ 微停顿重发，强制「单条 TLS 记录跨多个
    /// TCP 段」。镜像 VPS :39058 netem 截断签名：服务端全量写出、内核全量
    /// 送达、客户端 userspace 读路径停止消费。字节级连续性验证。
    #[tokio::test]
    async fn tmp_end_mode_segmented_stall_repro() {
        use std::sync::Arc;

        use rand::{Rng, SeedableRng};
        use rustls::{
            DigitallySignedStruct, SignatureScheme,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
        };
        use tokio_rustls::TlsConnector;
        use xray_transport::{
            TlsAcceptor,
            connection::dup_tcp_stream,
            rustls::{ClientConfig, ServerConfig},
        };

        const CHUNKS: usize = 640;
        const CHUNK: usize = 8192;
        const TOTAL: usize = CHUNKS * CHUNK;

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::RSA_PKCS1_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let mut client_cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let uuid = vec![0xABu8; 16];
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let back = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let back_addr = back.local_addr().unwrap();

        // 真 TLS 服务端：End 模式（plain content，写侧早 End 后裸 payload 直出）。
        let uuid_srv = uuid.clone();
        let server = xray_common::testing::spawn("supported-verify-schemes-accept", async move {
            let (stream, _) = back.accept().await.unwrap();
            let raw = dup_tcp_stream(&stream).unwrap();
            let framer = xray_transport::record_framer::RecordFramer::new(stream);
            let tls = acceptor.accept_with(framer, |_| ()).await.expect("server tls accept");
            let (r, w) = tokio::io::split(tls);
            let mut vision = VisionConn::new_server(tokio::io::join(r, w), uuid_srv, raw);
            // 白盒：plain content（非 TLS12+）+ 过滤窗将尽 → 首批即 End（Go proxy.go:382-386）。
            vision.uplink_traffic.is_tls = false;
            vision.uplink_traffic.is_tls12_or_above = false;
            vision.uplink_traffic.number_of_packet_to_filter = 1;
            let (_sr, mut sw) = tokio::io::split(vision);
            for i in 0..CHUNKS {
                let mut chunk = vec![0u8; CHUNK];
                chunk[0] = (i & 0xff) as u8;
                chunk[1..9].copy_from_slice(&(i as u64).to_be_bytes());
                sw.write_all(&chunk).await.expect("srv pump write");
                sw.flush().await.expect("srv pump flush");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            eprintln!("[chop][srv] pump done ({TOTAL}B), parking 30s");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });

        // 切碎器：front←accept / back←connect 裸字节搬运。上行直通；下行随机小片 + 微停顿。
        let front_conn =
            xray_common::testing::spawn("supported-verify-schemes-accept", async move {
                let (sock_front, _) = front.accept().await.unwrap();
                let sock_back = tokio::net::TcpStream::connect(back_addr).await.unwrap();
                let (mut fr, mut fw) = tokio::io::split(sock_front);
                let (mut br, mut bw) = tokio::io::split(sock_back);
                // 上行直通
                xray_common::testing::spawn("supported-verify-schemes-echo", async move {
                    let _ = tokio::io::copy(&mut fr, &mut bw).await;
                });
                // 下行切碎
                let mut rng = StdRng::seed_from_u64(0xC0FFEE);
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match br.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut off = 0;
                    while off < n {
                        let piece = rng.random_range(200..=3000).min(n - off);
                        if fw.write_all(&buf[off..off + piece]).await.is_err() {
                            return;
                        }
                        let _ = fw.flush().await;
                        tokio::time::sleep(std::time::Duration::from_micros(
                            rng.random_range(80..=400),
                        ))
                        .await;
                        off += piece;
                    }
                }
            });

        let csock = tokio::net::TcpStream::connect(front_addr).await.unwrap();
        // 等 TLS 服务端就绪：chopper 已把 front↔back 桥好，直连 back_addr 的
        // 握手会绕过切碎器——此处必须连 front，让握手字节也走切碎器。
        let _ = back_addr;
        let craw = dup_tcp_stream(&csock).unwrap();
        let framer = xray_transport::record_framer::RecordFramer::new(csock);
        let tls = connector
            .connect(ServerName::try_from("localhost".to_string()).unwrap(), framer)
            .await
            .expect("client tls connect");
        let (r, w) = tokio::io::split(tls);
        let mut cvision = VisionConn::new_server(tokio::io::join(r, w), uuid.clone(), craw);
        cvision.downlink_traffic.is_tls = false;
        cvision.downlink_traffic.is_tls12_or_above = false;

        // 生产形态客户端读路径：curl 侧 duplex + 真 bridge（mpsc 64 + 超时窗 +
        // BiLock split）——手工读循环换下，复刻 VPS 停摆的调用形态。
        let (mut fake_client, curl_io) = tokio::io::duplex(64 * 1024);
        let (curl_rd, curl_wr) = tokio::io::split(curl_io);
        let link = xray_transport::link::Link::new(
            xray_buf::io::new_reader(curl_rd),
            xray_buf::io::new_writer(curl_wr),
        );
        // Join<ReadHalf,WriteHalf> 不实现 Connection（VisionConn<C: Connection>
        // 约束）——测试侧薄 shim 透传 AsyncRead/Write，语义与生产 Box<dyn> 路径一致。
        struct ConnShim<V>(V);
        impl<V: AsyncRead + Unpin> AsyncRead for ConnShim<V> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl<V: AsyncWrite + Unpin> AsyncWrite for ConnShim<V> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }
        use std::net::SocketAddr;
        impl<V: AsyncRead + AsyncWrite + Send + Sync + Unpin> xray_transport::connection::Connection
            for ConnShim<V>
        {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }
        impl<V> crate::encryption::vision_conn::InnerRawClone for ConnShim<V> {}
        let cvision_box: Box<dyn xray_transport::connection::Connection> =
            Box::new(ConnShim(cvision));
        // 桥任务独立运行，测试以读侧进度判定，JoinHandle 即弃（detached）。
        xray_common::testing::spawn("local-addr", async move {
            let policy = xray_features::policy::TimeoutPolicy::default();
            xray_transport::bridge::bridge_link_with_stream_full(link, cvision_box, &policy).await
        });

        let mut got: Vec<u8> = Vec::with_capacity(TOTAL);
        let mut buf = [0u8; 16384];
        let mut reads = 0usize;
        let macro_every: usize =
            std::env::var("XRAY_STALL_MACRO_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
        let macro_ms: u64 =
            std::env::var("XRAY_STALL_MACRO_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(150);
        let macro_seed: u64 =
            std::env::var("XRAY_STALL_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let macro_seed = if macro_seed == 0 {
            let s = (std::process::id() as u64) << 32
                | std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos() as u64)
                    .unwrap_or(0);
            eprintln!("[chop][cli] macro seed (time-derived) = {s}");
            s
        } else {
            macro_seed
        };
        let mut macro_rng = StdRng::seed_from_u64(macro_seed);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
        while got.len() < TOTAL {
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "[chop][cli] STALL: got={}/{} (missing {}), eof_signature=none",
                    got.len(),
                    TOTAL,
                    TOTAL - got.len()
                );
            }
            reads += 1;
            // 宏背压：周期性停读——对齐 VPS netem RTT 窗口效应
            //（接收窗关闭 → 服务端 write_io 撞 WouldBlock → 单条记录被
            // 分段写出 → 客户端线缆出现跨段半记录）。
            // 88m0 复现加压旋钮（缺省=原 40/150 行为）：XRAY_STALL_MACRO_EVERY
            // 控制停读周期，XRAY_STALL_MACRO_MS 控制停读基准时长（±50% 抖动），
            // XRAY_STALL_SEED 固定抖动种子（0=时间+pid 每轮独立抽样，启动时打印）。
            if reads % macro_every == 0 {
                let ms = macro_rng.random_range(macro_ms / 2..=macro_ms + macro_ms / 2);
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            }
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                fake_client.read(&mut buf),
            )
            .await;
            let n = match read {
                Ok(Ok(n)) if n > 0 => n,
                Ok(Ok(_)) => panic!("[chop][cli] premature EOF at {}/{}", got.len(), TOTAL),
                Ok(Err(e)) => panic!("[chop][cli] io error at {}: {e}", got.len()),
                Err(_) => panic!("[chop][cli] single-read 15s deadline at {}/{}", got.len(), TOTAL),
            };
            got.extend_from_slice(&buf[..n]);
        }
        eprintln!("[chop][cli] full {TOTAL}B received");
        // 字节级连续性
        for i in 0..CHUNKS {
            let off = i * CHUNK;
            assert_eq!(got[off], (i & 0xff) as u8, "chunk {i} tag mismatch");
            assert_eq!(&got[off + 1..off + 9], &(i as u64).to_be_bytes(), "chunk {i} seq");
        }
        front_conn.abort();
        server.abort();
    }

    /// 造 std 回环 socket 对并转 tokio（#[test] 无 runtime 场景用）。
    fn make_std_tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c = std::net::TcpStream::connect(addr).unwrap();
        let (s, _) = listener.accept().unwrap();
        let mut pair = [(c, true), (s, false)];
        for (stream, _) in pair.iter_mut() {
            stream.set_nonblocking(true).unwrap();
        }
        let [c, s] = pair;
        (
            tokio::net::TcpStream::from_std(c.0).unwrap(),
            tokio::net::TcpStream::from_std(s.0).unwrap(),
        )
    }

    /// 6odi（Go f926ee4a / issue #4878）：DIRECT 帧仍 in-flight 时，写侧
    /// splice 通道不得激活；且 half-close 必须先排空在途帧（GH #29）——raw
    /// 腿零触碰。激活只允许发生在 pending 帧完整写入之后。
    #[tokio::test]
    async fn splice_activation_deferred_until_write_completes() {
        let (raw_peer, raw_own) = make_std_tcp_pair();
        let (inner, _inner_peer) = tokio::io::duplex(1);
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                inner,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            vec![0xABu8; 16],
            raw_own,
        );
        // 白盒置位（39824 修 C：服务端写侧判定读 uplink_traffic——生产由
        // 下行 ServerHello 流经 poll_write 被 filter 置位）
        server.uplink_traffic.enable_xtls = true;
        server.uplink_traffic.is_tls = true;
        server.uplink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        // 首次 poll_write：判 DIRECT → 置 armed → pending 帧写 inner 撞 1 字节
        // duplex 背压 → Pending 返回。此刻帧 in-flight。
        let poll = Pin::new(&mut server).poll_write(&mut cx, &app);
        assert!(matches!(poll, Poll::Pending), "expected in-flight Pending, got {poll:?}");
        // 判定已完成但写未完成：raw 通道必须仍未激活（f926ee4a 契约本体）
        assert!(server.splice_armed, "DIRECT judged but not armed");
        assert!(server.raw_fallback.is_none(), "raw must stay unactivated while write in-flight");
        // 探针：in-flight 期间 half-close 必须先排空在途帧（GH #29：不得丢弃
        // 已成帧字节直接半关闭）；更不得提前切 raw。raw 对端必须零感知。
        let poll = Pin::new(&mut server).poll_shutdown(&mut cx);
        assert!(
            matches!(poll, Poll::Pending),
            "shutdown must drain the in-flight frame first, got {poll:?}"
        );
        assert!(server.raw_fallback.is_none(), "raw must stay unactivated while write in-flight");
        let mut probe = [0u8; 1];
        match raw_peer.try_read(&mut probe) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
            Ok(0) => panic!("raw peer saw EOF: shutdown leaked to raw while write in-flight"),
            other => panic!("raw peer unexpectedly readable while write in-flight: {other:?}"),
        }
    }

    /// 6odi 写序契约：DIRECT 帧完整写完的那一刻 raw 通道才激活，其后写全走
    /// raw 直传明文（判定期零激活 → 写完激活 → raw 明文可收）。
    #[tokio::test]
    async fn splice_raw_write_only_after_direct_completes() {
        #[allow(unused_mut)] // 存量清零批次
        let ((mut c, _c2), (s, s2)) = make_tcp_pair().await;
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                s,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            vec![0xABu8; 16],
            s2,
        );
        server.uplink_traffic.enable_xtls = true;
        server.uplink_traffic.is_tls = true;
        server.uplink_traffic.is_tls12_or_above = true;
        assert!(server.raw_fallback.is_none(), "pre-judgement must not activate raw");
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");
        server.write_all(&app).await.unwrap();
        server.flush().await.unwrap();
        // 写完成点激活（armed 已消费）
        assert!(!server.splice_armed, "armed flag consumed at write completion");
        assert!(server.raw_fallback.is_some(), "raw activated right after write completes");
        // 其后写全走 raw：对端先用 CommonConn 解密收 DIRECT 帧（dup 克隆
        // 共对端，帧经 inner TLS 层），再切裸 socket 直收 raw 明文
        let mut peer = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        let mut frame = vec![0u8; 16 + 5 + app.len()];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[16], COMMAND_PADDING_DIRECT, "frame went through inner");
        server.write_all(b"raw-after-splice").await.unwrap();
        server.flush().await.unwrap();
        let mut raw = [0u8; 16];
        peer.inner_conn_mut().read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-after-splice");
    }

    /// SslStream 语义替身：模拟外层 TLS 流的「过读 + opaque 缓冲」——单次
    /// 底层 recv 把「DIRECT 记录 + 其后裸字节」一起吞进内部缓冲，但只吐出
    /// 第一段（DIRECT 记录明文）。真实 SslStream/rustls 现状：裸尾滞留
    /// opaque 缓冲永不浮现，DIRECT 切换后不可再从 inner 回收。`reads` 记
    /// 录 poll_read 调用次数，用于断言「DIRECT 帧交付后封读 inner」契约。
    struct SslSwallowMock {
        first: Vec<u8>,
        swallowed: Vec<u8>,
        delivered: bool,
        reads: usize,
    }
    impl AsyncRead for SslSwallowMock {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.reads += 1;
            if !this.delivered {
                this.delivered = true;
                let n = this.first.len().min(buf.remaining());
                buf.put_slice(&this.first[..n]);
                return Poll::Ready(Ok(()));
            }
            if !this.swallowed.is_empty() {
                let n = this.swallowed.len().min(buf.remaining());
                buf.put_slice(&this.swallowed[..n]);
                this.swallowed.clear();
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }
    impl AsyncWrite for SslSwallowMock {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl InnerRawClone for SslSwallowMock {}

    /// txno-splice 终版读侧契约（macOS Interop #08 r2 定罪链，取代
    /// dbe9f49 的 drain 契约）：DIRECT 帧交付后 VisionConn **不得再读
    /// inner**。对端 writer 在 DIRECT 帧后已切裸流，inner（TLS 层）此后的
    /// 每次 recv 都会把端到端明文拉进 deframer：完整记录被 DecryptError
    /// 吞掉（dbe9f49 drain 的 Err 分支恰在制造这种静默丢失），半条记录
    /// 滞留 opaque 缓冲切 raw dup 后永久不可达。两种都是字节流断裂。
    /// 契约本体 = 读计数实锤：DIRECT 帧消费后 inner poll_read 次数停在
    /// 消费该帧的那一次，后续数据必须全部经 raw 通道。
    #[tokio::test]
    async fn direct_switch_never_reads_inner_again() {
        let uuid = vec![0xABu8; 16];
        let app = build_tls_app_data(b"hello-direct");
        let mut frame = Vec::new();
        xtls_padding(
            Some(&app),
            COMMAND_PADDING_DIRECT,
            &mut Some(uuid.clone()),
            false,
            &DEFAULT_PADDING_SEED,
            &mut StdRng::from_os_rng(),
            &mut frame,
        );
        let (_raw_peer, raw_own) = make_std_tcp_pair();
        let mut rx = VisionConn::new_server(
            SslSwallowMock {
                first: frame,
                swallowed: b"COALESCED-RAW-TAIL".to_vec(),
                delivered: false,
                reads: 0,
            },
            uuid,
            raw_own,
        );
        rx.downlink_traffic.enable_xtls = true;

        // 读 #1：DIRECT 帧 content 正常解出（基线）
        let mut got = vec![0u8; app.len()];
        rx.read_exact(&mut got).await.unwrap();
        assert_eq!(got, app, "DIRECT content must decode");

        // 契约本体：DIRECT 帧交付后不得再读 inner（防把裸流字节拉进
        // deframer 被 DecryptError 吞掉/滞留）。读计数必须停在 1。
        assert_eq!(
            rx.inner.reads, 1,
            "inner must never be polled again after the DIRECT frame is delivered"
        );

        // raw 通道接管：对端裸发明文必须直达 caller，且 inner 读计数不动
        #[allow(unused_mut)] // 存量清零批次
        let (mut raw_peer, mut raw_own2) = make_std_tcp_pair();
        rx.raw_fallback = Some(raw_own2);
        raw_peer.write_all(b"raw-downlink").await.unwrap();
        let mut tail = [0u8; 12];
        tokio::time::timeout(std::time::Duration::from_secs(2), rx.read_exact(&mut tail))
            .await
            .expect("raw downlink bytes must flow after the switch")
            .unwrap();
        assert_eq!(&tail, b"raw-downlink");
        assert_eq!(rx.inner.reads, 1, "raw-path reads must not touch the inner TLS layer");
    }

    /// 写侧激活闸门实锤（macOS Interop #08 r2 定罪，本轮修复本体）：
    /// tokio-rustls `poll_write` 是 BufWriter 语义——`Ok(len)` 只代表密文
    /// 进入内部 sendable_tls 缓冲，write_io 撞 WouldBlock 时尾巴滞留缓冲
    /// （common/mod.rs poll_write 的 `(n, true) => Ok(n)` 分支）。旧实现见
    /// Ok(len) 即 arm raw：激活后 poll_flush/poll_shutdown 改道 raw，TLS
    /// 记录尾巴**永久出不去** → 对端 deframer 停在半条记录上永久 Pending
    /// （双方零 error 静默停摆，run 35207920919 c8/s8 形态）；或尾巴被
    /// 下次 inner 写带出时后续 raw 字节已先上线（线序颠倒 → DecryptError
    /// 级联 → curl "HTTP2 framing layer"）。契约：DIRECT 帧写完后，raw
    /// 通道必须等 inner flush Ready 才激活；flush Pending 期间 poll_write
    /// 不得虚报写完成、raw_fallback 必须保持 None。
    struct DeferredFlushMock {
        flush_polls: usize,
    }
    impl AsyncRead for DeferredFlushMock {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for DeferredFlushMock {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // BufWriter 语义：无条件虚报「全部写完」（尾巴留在内部缓冲）
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.flush_polls += 1;
            if this.flush_polls == 1 {
                Poll::Pending // write_io 撞 WouldBlock，尾巴滞留
            } else {
                Poll::Ready(Ok(())) // 尾巴落 socket
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl InnerRawClone for DeferredFlushMock {
        fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
            Some(make_std_tcp_pair().1)
        }
    }

    #[tokio::test]
    async fn splice_raw_activation_waits_for_inner_flush() {
        let mock = DeferredFlushMock { flush_polls: 0 };
        let mut client = VisionConn::new(mock, vec![0xABu8; 16]);
        // 白盒置位（生产由读侧 xtls_filter_tls 检测 ServerHello 置位；
        // 39824 修 C 分支 1 新增 IsTLS 前提，白盒同步补齐）
        client.downlink_traffic.enable_xtls = true;
        client.downlink_traffic.is_tls = true;
        client.downlink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        // poll_write #1：判 DIRECT → 帧写入 inner（虚报 Ok）→ 激活闸门
        // flush #1 Pending → poll_write 必须返回 Pending，raw 保持未激活
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(
            matches!(poll, Poll::Pending),
            "must not report write completion while inner flush pending, got {poll:?}"
        );
        assert!(client.splice_armed, "gate engaged");
        assert!(
            client.raw_fallback.is_none(),
            "raw must stay unactivated while inner flush pending"
        );

        // poll_write #2（桥重试）：闸门 flush #2 Ready → arm raw → 写完成
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(
            matches!(poll, Poll::Ready(Ok(n)) if n == app.len()),
            "write completes only after inner flush, got {poll:?}"
        );
        assert!(!client.splice_armed, "armed flag consumed");
        assert!(client.raw_fallback.is_some(), "raw activates exactly after inner flush completes");
        assert_eq!(client.inner.flush_polls, 2, "gate drove exactly two flush polls");
    }

    /// [reg fix-perf-p1-2026-10-12] arm 幂等契约：raw_write_gate 只建立一次，
    /// 重复 arm（splice_armed 被再置位）不得重建/重置起步闸计时——5ms 余量
    /// 收紧后重置会把 raw 写背压拖过 1.5ms 恶性窗口数倍。
    #[tokio::test]
    async fn raw_write_gate_armed_exactly_once() {
        let mock = DeferredFlushMock { flush_polls: 0 };
        let mut client = VisionConn::new(mock, vec![0xABu8; 16]);
        client.downlink_traffic.enable_xtls = true;
        client.downlink_traffic.is_tls = true;
        client.downlink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        // poll #1：判 DIRECT → 帧写入（虚报 Ok）→ flush #1 Pending → 整体 Pending
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(
            matches!(poll, Poll::Pending),
            "must not complete while inner flush pending, got {poll:?}"
        );
        // poll #2：flush #2 Ready → arm_splice_raw（gate 建立）→ 写完成
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(
            matches!(poll, Poll::Ready(Ok(n)) if n == app.len()),
            "write must complete through the arm path, got {poll:?}"
        );
        assert!(!client.splice_armed, "armed flag consumed");
        let gate1 = client.raw_write_gate.as_ref().expect("gate established at arm");
        let deadline1 = gate1.deadline();

        // 时间前进 ≥1ms：保证「重置计时」必然推后 deadline（同毫秒粒度会假绿）
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;

        // 防御契约：人为再置位 + 重复 arm，gate 不得被覆盖
        client.splice_armed = true;
        client.arm_splice_raw();
        let gate2 = client.raw_write_gate.as_ref().expect("gate must survive a repeated arm");
        assert_eq!(
            gate2.deadline(),
            deadline1,
            "repeated arm must not rebuild/reset the raw write gate"
        );
        assert!(!client.splice_armed, "repeated arm still consumes the flag");
    }

    /// 极简 tracing 订阅者：只捕获 event 的 message 字段（断言 debug 事件确实发射）。
    struct CaptureEvents {
        sink: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl tracing::Subscriber for CaptureEvents {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Msg(String);
            impl tracing::field::Visit for Msg {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut msg = Msg(String::new());
            event.record(&mut msg);
            if let Ok(mut sink) = self.sink.lock() {
                sink.push(msg.0);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// bd fwnr7 / LF-12：批被切碎（TLS app-data 但整批不含完整 record 组）⇒
    /// DIRECT 静默不触发。此前该退化「无日志、无计数」——现场只剩「vision 开着
    /// 但吞吐像 padding 态」。契约：切碎必须可见（计数 + debug 事件），而
    /// 完整批必须照旧触发 DIRECT（判定逻辑不变）。
    #[tokio::test]
    async fn fragmented_batch_skips_direct_with_counter_and_event() {
        let mock = DeferredFlushMock { flush_polls: 0 };
        let mut client = VisionConn::new(mock, vec![0xABu8; 16]);
        client.downlink_traffic.enable_xtls = true;
        client.downlink_traffic.is_tls = true;
        client.downlink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");

        let events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        // current_thread 测试运行时：thread-local 订阅者跨 await 有效。
        let _guard = tracing::subscriber::set_default(CaptureEvents { sink: Arc::clone(&events) });
        // bd w8ez8：本 callsite 的 interest 是**进程级**缓存，只在首次执行时计算。若首次
        // 执行落在没有 thread-local 订阅者的并发兄弟用例线程（tracing `Rebuilder::JustOne`
        // 用调用线程的 default 判定 ⇒ NoSubscriber ⇒ `Interest::never`），此后 `event!`
        // 直接短路——本用例再装订阅者也只捕到空（停顿/低核机器上 1/300）。故先在**本线程**
        // 预热一条同 callsite 事件把注册抢下来（此刻 default = 本用例订阅者 ⇒ always，
        // 与别的订阅者 AND 后也只会是 sometimes：两种都会在发射时问本线程的订阅者）。
        redline::event(
            RedlineSite::VisionSpliceEvent,
            tracing::Level::DEBUG,
            format_args!("warmup: register this callsite on the test thread"),
        );

        // 切碎批：record 头声明的长度大于批内实际字节 ⇒ 本写无完整 record 边界，
        // 跨写状态记下尚缺 1 字节。
        client.write_all(&app[..app.len() - 1]).await.unwrap();
        assert_eq!(client.splice_fragmented_batches, 1, "切碎批必须计数");
        assert_eq!(client.splice_complete_batches, 0, "切碎批不算完整批");
        assert!(!client.splice_armed, "切碎批不得判 DIRECT");
        assert!(client.raw_fallback.is_none(), "切碎批不得激活 raw");
        assert_eq!(client.record_remaining, 1, "跨写 record 尚缺字节数必须记录");
        assert_eq!(client.record_type, 0x17);
        let captured = events.lock().unwrap().clone();
        println!("[fwnr7] captured events after fragmented batch: {captured:?}");
        assert!(
            captured.iter().any(|m| m.contains("fragmented batch")),
            "切碎必须发 debug 事件（此前静默），实际捕获: {captured:?}"
        );

        // 补齐 record 尾字节（跨写）：该写补齐了 app-data record ⇒ 触发 DIRECT。
        // DeferredFlushMock 的 poll_flush 首 poll 返回 Pending 且不注册 waker（模拟
        // WouldBlock），因此这里不能 `await write_all`——按既有用例形态逐次 poll。
        let tail = &app[app.len() - 1..];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let poll = Pin::new(&mut client).poll_write(&mut cx, tail);
        assert!(matches!(poll, Poll::Pending), "inner flush 未就绪时不得报写完成, got {poll:?}");
        let poll = Pin::new(&mut client).poll_write(&mut cx, tail);
        assert!(
            matches!(poll, Poll::Ready(Ok(n)) if n == tail.len()),
            "闸门过后写必须完成, got {poll:?}"
        );
        assert_eq!(client.splice_complete_batches, 1, "完整批必须计入 complete");
        assert_eq!(client.splice_fragmented_batches, 1, "完整批不得误计为切碎");
        assert_eq!(client.record_remaining, 0, "记录补齐后剩余归零");
        assert!(client.raw_fallback.is_some(), "完整批必须照旧翻转 DIRECT");
    }

    /// 对齐 Go `TestVisionWriterSwitchesOnBackToBackRecords`（3f47266d #7452 / #7164）：
    /// record 跨写边界追踪 —— padding 在本次写最后一个完整 app-data record 边界收尾
    /// （Command=Direct），边界后的余量在切换后 unpadded 直写；record 跨 8KiB/短批
    /// 切分时跨写状态不丢边界。
    #[tokio::test]
    async fn vision_writer_switches_on_back_to_back_records() {
        use std::{
            cell::RefCell,
            sync::{Arc, Mutex},
            time::Duration,
        };

        fn tls_record(typ: u8, n: usize) -> Vec<u8> {
            let mut r = vec![0u8; 5 + n];
            r[0] = typ;
            r[1] = 3;
            r[2] = 3;
            r[3] = (n >> 8) as u8;
            r[4] = n as u8;
            for (i, b) in r[5..].iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            r
        }

        /// 内层写替身：padded 帧逐条收集；DIRECT 后裸流走 inner_raw_tcp_clone
        /// 返回的 TcpStream 对端。
        struct SplitRecordMock {
            frames: Arc<Mutex<Vec<Vec<u8>>>>,
            raw_clone: RefCell<Option<TcpStream>>,
        }
        impl AsyncRead for SplitRecordMock {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for SplitRecordMock {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.get_mut().frames.lock().unwrap().push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl InnerRawClone for SplitRecordMock {
            fn inner_raw_tcp_clone(&self) -> Option<TcpStream> {
                self.raw_clone.borrow_mut().take()
            }
        }

        let uuid = vec![0xABu8; 16];
        // 对端握手消息之后紧跟全尺寸 app-data record（无间隔，Go 用例同源）。
        let mut up = tls_record(0x14, 1); // client: ChangeCipherSpec
        up.extend_from_slice(&tls_record(0x17, 53)); // Finished
        let mut down = tls_record(0x16, 1679); // server: ServerHello 等握手 flight
        for _ in 0..8 {
            up.extend_from_slice(&tls_record(0x17, 16401));
            down.extend_from_slice(&tls_record(0x17, 16401));
        }

        struct Case<'a> {
            name: &'a str,
            stream: Vec<u8>,
            batches: &'a [usize],
            want: usize,
            server_role: bool,
        }
        let cases = vec![
            Case {
                name: "upload, first batch ends on the boundary",
                stream: up.clone(),
                batches: &[64],
                want: 64,
                server_role: false,
            },
            Case {
                name: "upload, 8 KiB first batch",
                stream: up.clone(),
                batches: &[8192],
                want: 64,
                server_role: false,
            },
            Case {
                name: "upload, boundary inside a short batch",
                stream: up.clone(),
                batches: &[100],
                want: 64,
                server_role: false,
            },
            Case {
                name: "download, records cut by every batch",
                stream: down.clone(),
                batches: &[1684, 8192, 16384],
                want: 1684 + 16406,
                server_role: true,
            },
            Case {
                name: "download, 64 KiB batches",
                stream: down.clone(),
                batches: &[1684],
                want: 1684 + 3 * 16406,
                server_role: true,
            },
        ];
        for Case { name, stream, batches, want, server_role } in cases {
            let frames = Arc::new(Mutex::new(Vec::new()));
            let (raw_peer, raw_own) = make_std_tcp_pair();
            let raw_len = stream.len() - want;
            let reader = (raw_len > 0).then(|| {
                xray_common::testing::spawn("vision-raw-reader", async move {
                    let mut peer = raw_peer;
                    let mut buf = vec![0u8; raw_len];
                    peer.read_exact(&mut buf).await.expect("raw stream read");
                    buf
                })
            });
            let mut writer = if server_role {
                VisionConn::new_server(
                    SplitRecordMock { frames: Arc::clone(&frames), raw_clone: RefCell::new(None) },
                    uuid.clone(),
                    raw_own,
                )
            } else {
                VisionConn::new(
                    SplitRecordMock {
                        frames: Arc::clone(&frames),
                        raw_clone: RefCell::new(Some(raw_own)),
                    },
                    uuid.clone(),
                )
            };
            let side =
                if server_role { &mut writer.uplink_traffic } else { &mut writer.downlink_traffic };
            side.number_of_packet_to_filter = 0;
            side.is_tls = true;
            side.is_tls12_or_above = true;
            side.enable_xtls = true;
            if server_role {
                writer.downlink_traffic.number_of_packet_to_filter = 0;
            } else {
                writer.uplink_traffic.number_of_packet_to_filter = 0;
            }

            let mut i = 0usize;
            let mut j = 0usize;
            tokio::time::timeout(Duration::from_secs(10), async {
                while i < stream.len() {
                    let mut n = 65536usize;
                    if j < batches.len() {
                        n = batches[j];
                    }
                    n = n.min(stream.len() - i);
                    writer.write_all(&stream[i..i + n]).await.expect("vision write");
                    i += n;
                    j += 1;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{name}: write timed out at {i}"));

            let raw = match reader {
                Some(handle) => tokio::time::timeout(Duration::from_secs(10), handle)
                    .await
                    .unwrap_or_else(|_| panic!("{name}: raw reader timed out"))
                    .expect("raw reader task"),
                None => Vec::new(),
            };
            let frames = frames.lock().unwrap().clone();
            let mut st = DirectionState::default();
            let mut content = Vec::new();
            for frame in frames {
                let mut out = Vec::new();
                xtls_unpadding(&frame, &mut st, &uuid, &mut out);
                content.extend_from_slice(&out);
            }
            assert_eq!(
                st.current_command, COMMAND_PADDING_DIRECT as i32,
                "{name}: padding must end with CommandPaddingDirect"
            );
            assert_eq!(content.len(), want, "{name}: padding ended at {}", content.len());
            let mut joined = content;
            joined.extend_from_slice(&raw);
            assert_eq!(joined, stream, "{name}: padded + raw bytes must match stream");
        }
    }

    /// bd fwnr7 / LF-11：raw 起步闸可取消 —— 连接在半关闭时不再白等闸剩余时长
    /// （闸保护的是首个 raw **数据**写，shutdown 不承载数据；此后再写必然 EPIPE）。
    #[tokio::test]
    async fn raw_write_gate_cancelled_by_shutdown() {
        let mock = DeferredFlushMock { flush_polls: 0 };
        let mut client = VisionConn::new(mock, vec![0xABu8; 16]);
        client.downlink_traffic.enable_xtls = true;
        client.downlink_traffic.is_tls = true;
        client.downlink_traffic.is_tls12_or_above = true;
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        // DIRECT 判定 → inner flush #1 Pending（DeferredFlushMock 不注册 waker）→ Pending
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(matches!(poll, Poll::Pending), "flush 未就绪时必须 Pending, got {poll:?}");
        // flush #2 Ready → arm（建立起步闸）→ 写完成
        let poll = Pin::new(&mut client).poll_write(&mut cx, &app);
        assert!(matches!(poll, Poll::Ready(Ok(_))), "arm 后写必须完成, got {poll:?}");
        assert!(client.raw_write_gate.is_some(), "arm 后起步闸必须建立");

        let poll = Pin::new(&mut client).poll_shutdown(&mut cx);
        assert!(matches!(poll, Poll::Ready(Ok(()))), "shutdown 不得停在起步闸上等待，got {poll:?}");
        assert!(client.raw_write_gate.is_none(), "半关闭必须取消起步闸");
    }

    /// 帧感知读取对端 CommonConn 流上的 vision 帧，返回 (command, content)。
    /// 帧布局 `[uuid?][cmd][content_len 2B][padding_len 2B][content][padding]`；
    /// `first_frame` = true 时帧带 16B uuid 前缀（writeOnceUserUUID 语义）。
    /// 定长读「16+5+content」会因随机 padding 与后续帧无 uuid 而错位，必须
    /// 按 content_len+padding_len 消费整帧。
    async fn read_vision_frame<R: tokio::io::AsyncRead + Unpin>(
        peer: &mut R,
        first_frame: bool,
    ) -> (u8, Vec<u8>) {
        let head_len = if first_frame { 21 } else { 5 };
        let mut head = vec![0u8; head_len];
        peer.read_exact(&mut head).await.unwrap();
        let off = usize::from(first_frame) * 16;
        let cmd = head[off];
        let clen = u16::from_be_bytes([head[off + 1], head[off + 2]]) as usize;
        let plen = u16::from_be_bytes([head[off + 3], head[off + 4]]) as usize;
        let mut rest = vec![0u8; clen + plen];
        peer.read_exact(&mut rest).await.unwrap();
        rest.truncate(clen);
        (cmd, rest)
    }

    /// 构造最小 TLS 1.3 ServerHello record（85B：触发 filter 的 b.len()>=79
    /// + session_id 解析 + supported_versions 扫描，cipher = AES_128_GCM）。
    fn build_server_hello() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x00]); // record header（len 回填）
        buf.push(0x02); // handshake_type = ServerHello
        buf.extend_from_slice(&[0x00, 0x00, 0x00]); // handshake length（占位）
        buf.extend_from_slice(&[0x03, 0x03]); // server_version
        buf.extend_from_slice(&[0u8; 32]); // random
        buf.push(0x20); // session_id_len = 32
        buf.extend_from_slice(&[0u8; 32]); // session_id
        buf.extend_from_slice(&[0x13, 0x01]); // cipher = TLS_AES_128_GCM_SHA256
        buf.push(0x00); // compression_method
        buf.extend_from_slice(&crate::encryption::vision::TLS13_SUPPORTED_VERSIONS);
        let record_payload_len = buf.len() - 5;
        buf[3] = (record_payload_len >> 8) as u8;
        buf[4] = record_payload_len as u8;
        buf
    }

    /// 39824 修 C 回归：服务端下行 splice 判定必须读**本写方向**的 filter
    /// 实例。Go TrafficState 单实例共享（proxy.go WriteMultiBuffer）：下行
    /// ServerHello 经服务端 poll_write 被 filter 捕获置位 EnableXtls，写侧
    /// 判定读同一状态。Rust 双实例下服务端写方向 = uplink_traffic；此前判
    /// 定恒读 downlink_traffic（客户端角色实例）→ 服务端下行永远发不出
    /// Direct，Go 客户端永不 splice。
    /// 生产装配形态（非白盒）：ServerHello 字节真实流经 poll_write →
    /// xtls_filter_tls 置位 → 首个完整 0x17 批次触发 DIRECT。
    #[tokio::test]
    async fn server_write_path_direct_on_write_side_server_hello() {
        let ((c, _c2), (s, s2)) = make_tcp_pair().await;
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                s,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            uuid.clone(),
            s2,
        );
        // ServerHello 流经写路径（生产 = 网站下行 TLS 流），filter 真实置位
        let server_hello = build_server_hello();
        server.write_all(&server_hello).await.unwrap();
        assert!(
            server.uplink_traffic.enable_xtls,
            "ServerHello through the write path must arm uplink xtls"
        );

        // 对端消费 SH 的 Continue 帧（帧感知读取：uuid 头 + 随机 padding）
        let mut peer = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        let (cmd, sh_content) = read_vision_frame(&mut peer, true).await;
        assert_eq!(cmd, COMMAND_PADDING_CONTINUE, "ServerHello batch is not an app-data frame");
        assert_eq!(sh_content, server_hello);

        // 首个完整 0x17 app-data 批次 → 必须 DIRECT（修复前恒 Continue）
        let app = build_tls_app_data(b"GET / HTTP/1.1\r\n\r\n");
        server.write_all(&app).await.unwrap();
        server.flush().await.unwrap();
        let (cmd, content) = read_vision_frame(&mut peer, false).await;
        assert_eq!(content, app, "app-data batch content must round-trip");
        assert_eq!(
            cmd, COMMAND_PADDING_DIRECT,
            "server downlink must splice on write-side ServerHello"
        );
        assert!(!server.uplink_padding, "padding must end after DIRECT");
    }

    /// 39824 修 C End 分支（Go proxy.go:382-386）：非 TLS12+ 流量过滤窗口
    /// 将尽（NumberOfPacketToFilter <= 1）→ 提前发 End 结束 padding，不再
    /// 无限 Continue（此前写路径无 End 分支）。
    #[tokio::test]
    async fn server_write_path_early_end_for_non_tls_traffic() {
        let ((c, _c2), (s, s2)) = make_tcp_pair().await;
        let uuid = vec![0xABu8; 16];
        let key = b"united-key".to_vec();
        let mut server = VisionConn::new_server(
            CommonConn::new(
                s,
                Aead::new(b"ctx", &key, true),
                Aead::new(b"ctx", &key, true),
                true,
                key.clone(),
            ),
            uuid.clone(),
            s2,
        );
        let mut peer = CommonConn::new(
            c,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        // 非 TLS 明文写 7 块：filter 窗口 8 → 逐块递减，块 6 递减后 counter=1
        // 命中 Go `NumberOfPacketToFilter <= 1`（proxy.go:382-386）→ 该帧 End；
        // 前 6 帧 Continue。第 8 块在 padding 关闭后走 inner 直写（无帧包装）。
        for i in 0..7u32 {
            let block = format!("GET /plain/{i} HTTP/1.1\r\n\r\n");
            server.write_all(block.as_bytes()).await.unwrap();
            server.flush().await.unwrap();
            let (cmd, content) = read_vision_frame(&mut peer, i == 0).await;
            assert_eq!(content, block.as_bytes(), "block {i} content must round-trip");
            let expect = if i < 6 { COMMAND_PADDING_CONTINUE } else { COMMAND_PADDING_END };
            assert_eq!(
                cmd, expect,
                "block {i}: non-TLS traffic must end padding at filter-window exhaustion"
            );
        }
        assert!(!server.uplink_padding, "padding must end after the early End frame");
        // End 后 caller 数据不再 padding：直写明文（无帧头），对端裸收
        let tail = b"plain after end";
        server.write_all(tail).await.unwrap();
        server.flush().await.unwrap();
        let mut raw = vec![0u8; tail.len()];
        peer.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, tail, "post-End writes must bypass padding");
    }

    /// 有界内层写替身：`quota` 字节内如实接受，耗尽即 Pending（模拟 socket 背压）。
    /// `out` = 实际上线字节；`shutdown` = 半关闭是否落到内层。不注册 waker（测试
    /// 自己驱动轮询）。
    struct QuotaWriter {
        out: Vec<u8>,
        quota: usize,
        shutdown: bool,
    }
    impl AsyncRead for QuotaWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for QuotaWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.quota == 0 {
                return Poll::Pending;
            }
            let n = buf.len().min(this.quota);
            this.out.extend_from_slice(&buf[..n]);
            this.quota -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().shutdown = true;
            Poll::Ready(Ok(()))
        }
    }
    impl InnerRawClone for QuotaWriter {}

    /// GH #33：整批成帧后**全批写完才报数**。底层只收前缀 ⇒ 本次 poll 返回
    /// Pending（报 0 = 未消费），重递同一批按 `frame.sent` 续写、不重复投递；
    /// 全批上线才返回整批量（绝不以首帧 orig_len 冒充部分消费）。
    #[tokio::test]
    async fn vectored_write_reports_only_fully_written_batch() {
        let uuid = vec![0xABu8; 16];
        let mut conn = VisionConn::new(
            QuotaWriter { out: Vec::new(), quota: 3000, shutdown: false },
            uuid.clone(),
        );
        // 5000B 跨 3 帧（2027 / 2027 / 946），且跨 2 个 IoSlice（片边界落在第 2 帧内）
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let (head, tail) = payload.split_at(2500);
        let bufs = [io::IoSlice::new(head), io::IoSlice::new(tail)];
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // 首 poll：底层只收 3000B（帧 2 写一半）⇒ Pending，且不报任何数
        match Pin::new(&mut conn).poll_write_vectored(&mut cx, &bufs) {
            Poll::Pending => {},
            other => panic!("partial inner write must surface as Pending, got {other:?}"),
        }
        assert_eq!(conn.inner.out.len(), 3000, "only the accepted prefix is on the wire");
        assert!(!conn.uplink_pending.is_empty(), "unwritten frames must stay queued");

        // 重递同一批（契约：Pending = 零消费）：已上线字节不得重发
        match Pin::new(&mut conn).poll_write_vectored(&mut cx, &bufs) {
            Poll::Pending => {},
            other => panic!("still blocked must stay Pending, got {other:?}"),
        }
        assert_eq!(conn.inner.out.len(), 3000, "retry must not duplicate bytes");

        // 解除背压：全批一次写完，返回量 = 整批量（而非首帧 2027）
        conn.inner.quota = usize::MAX;
        let n = loop {
            match Pin::new(&mut conn).poll_write_vectored(&mut cx, &bufs) {
                Poll::Ready(Ok(n)) => break n,
                Poll::Ready(Err(e)) => panic!("write failed: {e}"),
                Poll::Pending => continue,
            }
        };
        assert_eq!(n, payload.len(), "Ready count must cover the whole submitted batch");
        assert!(conn.uplink_pending.is_empty(), "Ready count must not leave frames queued");

        let mut st = DirectionState::default();
        let mut got = Vec::new();
        xtls_unpadding(&conn.inner.out, &mut st, &uuid, &mut got);
        assert_eq!(got, payload, "peer must receive exactly the submitted bytes once");
    }

    /// GH #29：写 future 在 Pending 处被放弃（caller 不再重写）后，`flush` 必须把
    /// 队列里半写的 padding 帧排空——否则对端停在半条帧上，内容/命令/padding 尾
    /// 永久缺失；已发字节不得重复。
    #[tokio::test]
    async fn flush_drains_frames_left_by_cancelled_write() {
        let uuid = vec![0xABu8; 16];
        let mut conn = VisionConn::new(
            QuotaWriter { out: Vec::new(), quota: 2500, shutdown: false },
            uuid.clone(),
        );
        let payload: Vec<u8> = (0..4000u32).map(|i| (i % 97) as u8).collect();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match Pin::new(&mut conn).poll_write(&mut cx, &payload) {
            Poll::Pending => {},
            other => panic!("expected backpressure Pending, got {other:?}"),
        }
        assert_eq!(conn.inner.out.len(), 2500, "frame 2 must be mid-flight");

        // caller 放弃这次写：直接 flush
        conn.inner.quota = usize::MAX;
        conn.flush().await.unwrap();
        assert!(conn.uplink_pending.is_empty(), "flush must drain every queued frame");

        let mut st = DirectionState::default();
        let mut got = Vec::new();
        xtls_unpadding(&conn.inner.out, &mut st, &uuid, &mut got);
        assert_eq!(got, payload, "flush must deliver the complete frames exactly once");
    }

    /// GH #29：END 提交闸未过时 `shutdown` 不得直接半关闭底层——先排空 End 帧
    /// 并过闸（`uplink_padding` 翻转），再半关闭；对端在 EOF 前收齐完整帧。
    #[tokio::test]
    async fn shutdown_drains_end_frame_before_half_close() {
        let uuid = vec![0xABu8; 16];
        let mut conn = VisionConn::new(
            QuotaWriter { out: Vec::new(), quota: 1000, shutdown: false },
            uuid.clone(),
        );
        // early_end：非 TLS12+ 且过滤窗口将尽 ⇒ 尾帧即 END
        conn.downlink_traffic.number_of_packet_to_filter = 1;
        conn.downlink_traffic.is_tls12_or_above = false;
        let payload = vec![0x22u8; 3000];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match Pin::new(&mut conn).poll_write(&mut cx, &payload) {
            Poll::Pending => {},
            other => panic!("expected backpressure Pending, got {other:?}"),
        }
        assert!(conn.uplink_padding, "padding must stay on until the End frame commits");

        conn.inner.quota = usize::MAX;
        conn.shutdown().await.unwrap();
        assert!(conn.inner.shutdown, "half-close must reach the inner after draining");
        assert!(!conn.uplink_padding, "End commit must flip padding off before half-close");

        let mut st = DirectionState::default();
        let mut got = Vec::new();
        xtls_unpadding(&conn.inner.out, &mut st, &uuid, &mut got);
        assert_eq!(got, payload, "every accepted byte must precede the half-close");
        assert_eq!(st.current_command, COMMAND_PADDING_END as i32);
    }

    /// GH #36：模拟 AsyncRead 的任意短读——每次 poll 最多吐 `chunk` 字节。
    struct ShortReadMock {
        data: Vec<u8>,
        pos: usize,
        chunk: usize,
    }
    impl AsyncRead for ShortReadMock {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let n = (this.data.len() - this.pos).min(this.chunk).min(buf.remaining());
            buf.put_slice(&this.data[this.pos..this.pos + n]);
            this.pos += n;
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for ShortReadMock {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl InnerRawClone for ShortReadMock {}

    /// 首帧线上字节：`uuid + cmd + content_len + padding_len(0) + content`。
    fn vision_first_frame(uuid: &[u8], command: u8, content: &[u8]) -> Vec<u8> {
        let mut v = uuid.to_vec();
        v.push(command);
        v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(content);
        v
    }

    /// GH #36：首个 poll_read 只拿到 1..20 字节（TCP/TLS 分片）时，初始
    /// uuid+header 前缀必须暂存，不得先当明文外泄。1..=20 每个切分点都要
    /// 解出与整片读取逐字节相同的 content。
    #[tokio::test]
    async fn initial_vision_prefix_survives_short_reads() {
        let uuid = vec![0xABu8; 16];
        let content: Vec<u8> = (0u8..=255).cycle().take(300).collect();
        let wire = vision_first_frame(&uuid, COMMAND_PADDING_CONTINUE, &content);
        for chunk in 1..=20usize {
            let mut conn =
                VisionConn::new(ShortReadMock { data: wire.clone(), pos: 0, chunk }, uuid.clone());
            let mut got = vec![0u8; content.len()];
            conn.read_exact(&mut got)
                .await
                .unwrap_or_else(|e| panic!("chunk={chunk}: initial header must decode: {e}"));
            assert_eq!(got, content, "chunk={chunk}: fragmented prefix must not corrupt/leak");
        }
    }

    /// GH #36：前 16 字节已与 uuid 不符 ⇒ 立即判定非 Vision 直通，不得为凑
    /// 21 字节继续扣留（后续流也不再暂存）。
    #[tokio::test]
    async fn initial_non_vision_prefix_passes_through_at_uuid_mismatch() {
        let uuid = vec![0xABu8; 16];
        let mut data = vec![0xCDu8; 16];
        data.extend_from_slice(b"tail");
        let mut conn = VisionConn::new(ShortReadMock { data, pos: 0, chunk: 16 }, uuid);
        let mut got = vec![0u8; 20];
        tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_exact(&mut got))
            .await
            .expect("non-vision passthrough must not wait for byte 21")
            .unwrap();
        assert_eq!(&got[..16], &[0xCDu8; 16][..]);
        assert_eq!(&got[16..], b"tail");
    }

    /// GH #36：uuid 命中但连接在 21 字节 header 前关闭 ⇒ 明确报错，半截前缀
    /// 绝不当明文吐给上层。
    #[tokio::test]
    async fn initial_vision_prefix_truncated_before_21_is_error() {
        let uuid = vec![0xABu8; 16];
        let mut conn =
            VisionConn::new(ShortReadMock { data: uuid.clone(), pos: 0, chunk: 8 }, uuid);
        let mut got = [0u8; 32];
        let err = conn.read(&mut got).await.expect_err("truncated header must not become payload");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// bd 3qcfi：VisionConn 读窗透传内层（桥层按此建读器；不转发则 8KiB 劈批）。
    /// 负向对照：删掉 Connection impl 的 `tls_readbuf_size` → 缺省 0 必红。
    #[tokio::test]
    async fn connection_forwards_tls_readbuf_size() {
        struct WindowConn;
        impl AsyncRead for WindowConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for WindowConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl InnerRawClone for WindowConn {}
        impl Connection for WindowConn {
            fn remote_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<std::net::SocketAddr>> {
                Ok(None)
            }

            fn tls_readbuf_size(&self) -> usize {
                64 * 1024
            }
        }
        let conn = VisionConn::new(WindowConn, vec![0xABu8; 16]);
        assert_eq!(
            conn.tls_readbuf_size(),
            64 * 1024,
            "内层 64KiB 读窗必须透传（不转发则 0 → 读器退回 8KiB）"
        );
    }
}
