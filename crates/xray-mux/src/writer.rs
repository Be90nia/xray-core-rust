//! Mux 帧数据写入器
//!
//! 实现 MuxWriter 用于写入 Mux 协议帧数据

use std::{future::Future, pin::Pin, sync::Arc};

use xray_buf::{
    buffer::Buffer,
    io::{self as buf_io, Writer},
    multi::MultiBuffer,
};
use xray_common::{bitmask::Bitmask, net::destination::Destination};

use crate::{
    frame::{FrameMetadata, MAX_METADATA_LEN, MuxError, OPTION_DATA, OPTION_ERROR, SessionStatus},
    lanes::{Lane, LaneGate},
    scheduler::{EnqueueReceipt, SessionKey, SubmitError},
    session::{RegistrationToken, TransferType},
};

/// 流式传输分块大小 (8KB)
const STREAM_CHUNK_SIZE: usize = 8 * 1024;

/// 单次 write_frame 最多合并的数据帧数（对齐 Go `encodeBatch` 的 4 帧上限）。
///
/// 帧仍逐帧编码成完整线格式并保序；合并的只是共享 carrier 写端的落盘回合，
/// 避免 16KiB 写被拆成两帧时串行等两次写回执。
const STREAM_BATCH_FRAMES: usize = 4;

/// Mux 帧写入器
///
/// `global_id` 用 `Option<[u8;8]>` 表达 Go 端 `xudp.GetGlobalID` 在 cone=false
/// 或非 UDP inbound 时返回的全零值（Go 服务端 `if meta.GlobalID != [8]byte{}`
/// 短路跳过 XUDP 路径）。Rust 旧版恒设 `[0;8]`，UDP dest 帧被服务端误判走 XUDP
/// 路径丢弃内联 data。Option 化后 `[0;8]` → None → 仅在显式传入非零时下发。
pub struct MuxWriter {
    dest: Option<Destination>,
    writer: Box<dyn FrameSink>,
    id: u16,
    followup: bool,
    /// 上一次 I/O 写失败后禁止复用（GH #711）：失败可能发生在部分字节已落 wire
    /// 之后，重试会写出 Keep 却没有完整的 New。本地预检失败（payload 超 u16）
    /// 不置此位——那种失败一个字节都没写，保留初始 New 状态即可重试。
    failed: bool,
    has_error: bool,
    transfer_type: TransferType,
    global_id: Option<[u8; 8]>,
    /// Reverse-mux 入站元数据（Go `Writer.inbound *session.Inbound`，
    /// writer.go:23）。New 帧写出 source/local（Go frame.go:87-99），与
    /// GlobalID 互斥（frame.go:100 else 分支）。txno④ portal 写侧消费。
    inbound: Option<(Destination, Destination)>,
    /// 注册身份（GH #140 残余 3）：随帧进调度键（wire id + token），杜绝将来
    /// wire id 复用时的调度撞键。缺省 `UNREGISTERED`（无注册面的回帧）。
    registration: RegistrationToken,
    /// meta 序列化 scratch（clear + 复用容量，免每帧 `Vec` 堆分配）。
    meta_scratch: Vec<u8>,
}

impl MuxWriter {
    /// 创建新的客户端写入器。
    ///
    /// `global_id`：UDP 会话源追踪的 8 字节标识，由 `xudp::global_id(&GlobalIdInput)`
    /// 计算；非 UDP 场景或 cone=false 时传 `None`。
    pub(crate) fn new(
        id: u16,
        dest: Destination,
        writer: Box<dyn FrameSink>,
        transfer_type: TransferType,
        global_id: Option<[u8; 8]>,
    ) -> Self {
        Self {
            id,
            dest: Some(dest),
            writer,
            followup: false,
            failed: false,
            has_error: false,
            transfer_type,
            global_id,
            inbound: None,
            registration: RegistrationToken::UNREGISTERED,
            meta_scratch: Vec::with_capacity(MAX_METADATA_LEN + 2),
        }
    }

    /// 绑定会话注册身份（GH #140 残余 3）：生产泵创建 writer 时从 `Session`
    /// 带入；缺省 `UNREGISTERED`（对端未知会话的 End 回帧等无注册面）。
    #[must_use]
    pub(crate) fn with_registration(mut self, token: RegistrationToken) -> Self {
        self.registration = token;
        self
    }

    /// 本 writer 的调度键（wire id + 注册身份）。
    fn schedule_key(&self) -> SessionKey {
        SessionKey::new(self.id, self.registration)
    }

    /// 携带 Reverse-mux 入站 source/local（Go `NewWriter(..., inbound)` 的
    /// inbound 参数；client.go:268-271 仅 `IsReverseMuxFromContext` 时传入）。
    #[must_use]
    pub fn with_inbound(mut self, source: Destination, local: Destination) -> Self {
        self.inbound = Some((source, local));
        self
    }

    /// 创建新的响应写入器（服务端从 carrier 写到客户端方向）。
    pub(crate) fn new_response_writer(
        id: u16,
        writer: Box<dyn FrameSink>,
        transfer_type: TransferType,
    ) -> Self {
        Self {
            id,
            dest: None,
            writer,
            followup: true,
            failed: false,
            has_error: false,
            transfer_type,
            global_id: None,
            inbound: None,
            registration: RegistrationToken::UNREGISTERED,
            meta_scratch: Vec::with_capacity(MAX_METADATA_LEN + 2),
        }
    }

    /// 设置全局 ID（用于 UDP 关联会话复用 packet session）。
    pub fn set_global_id(&mut self, id: [u8; 8]) {
        self.global_id = Some(id);
    }

    /// 构造下一帧的元数据（不提交 New→Keep）。
    ///
    /// GH #711：`followup` 由写入成功路径提交（[`Self::write_meta_only`] /
    /// [`Self::write_data`]）——先在构造期提交，会让「本地预检失败」也推进状态。
    ///
    /// `target`：本数据报的逐包目标（#123，来自 Buffer 元数据）；缺省回退会话目标。
    /// cone-NAT 复用的会话目标只是关联上下文，不能当后续数据报的默认目标。
    fn next_frame_meta(&self, target: Option<&Destination>) -> FrameMetadata {
        let status = if self.followup { SessionStatus::Keep } else { SessionStatus::New };
        self.frame_meta(status, target)
    }

    /// 按指定帧状态构造元数据（批处理时首帧之后均为 Keep）。
    fn frame_meta(&self, status: SessionStatus, target: Option<&Destination>) -> FrameMetadata {
        let mut meta = FrameMetadata::new(self.id, status, Bitmask::default());
        if let Some(dest) = target.or(self.dest.as_ref()) {
            meta.set_target(dest.clone());
        }
        if let Some(gid) = self.global_id {
            meta.set_global_id(gid);
        }
        // Reverse-mux：New 帧携带 source/local（Go frame.go:87-99 写出；
        // Keep 帧不带——Go Writer 的 inbound 虽挂在每帧 meta 上，但 WriteTo
        // 仅 SessionStatusNew 分支序列化它）。
        if status == SessionStatus::New {
            if let Some((source, local)) = &self.inbound {
                meta.set_inbound(source.clone(), local.clone());
            }
        }
        meta
    }

    /// 仅写入元数据帧。
    /// 整帧单次落盘（Go writer.go:62-69 `WriteMultiBuffer({b})` 同形）。
    async fn write_meta_only(&mut self) -> Result<(), MuxError> {
        let meta = self.next_frame_meta(None);
        let lane = lane_for(meta.session_status(), false)?;
        self.meta_scratch.clear();
        meta.write_bytes_into(&mut self.meta_scratch)
            .map_err(|e| MuxError::Io(format!("meta: {:?}", e)))?;
        // 直序进池化 Buffer（同 write_meta_with_frame 形态）：免 from_vec
        // 二次拷贝，scratch 容量留在 self 跨帧复用。
        let mut frame = Buffer::new();
        let written = frame.write_from(&self.meta_scratch);
        assert_eq!(written, self.meta_scratch.len(), "mux meta exceeds buffer writable capacity");
        let mb = MultiBuffer::from_buffer(frame);
        match self.writer.write_frame(self.schedule_key(), lane, mb).await {
            Ok(()) => {
                self.followup = true;
                Ok(())
            },
            Err(e) => {
                self.failed = true;
                Err(MuxError::Io(format!("write: {:?}", e)))
            },
        }
    }

    /// 写入元数据+数据帧。`target` = 本数据报的逐包目标（#123）。
    async fn write_data(
        &mut self,
        data: MultiBuffer,
        target: Option<Destination>,
    ) -> Result<(), MuxError> {
        // GH #711：payload 长度是本地可判预检——必须在 New→Keep 提交之前完成，
        // 否则一次超限失败后的重试会把 Keep 当成首帧写出（对端收到未知会话的 Keep）。
        let data_len = u16::try_from(data.len()).map_err(|_| {
            MuxError::Io(format!(
                "mux frame payload {} exceeds u16 length field max {}",
                data.len(),
                u16::MAX
            ))
        })?;
        let mut meta = self.next_frame_meta(target.as_ref());
        meta.set_option(OPTION_DATA);
        let lane = lane_for(meta.session_status(), true)?;
        // 先取键再借写端：schedule_key 借 &self，与 writer 可变借用不相交。
        let key = self.schedule_key();
        let result = write_meta_with_frame(
            self.writer.as_mut(),
            key,
            lane,
            meta,
            data,
            data_len,
            &mut self.meta_scratch,
        )
        .await;
        match result {
            Ok(()) => {
                self.followup = true;
                Ok(())
            },
            Err(e) => {
                self.failed = true;
                Err(e)
            },
        }
    }

    /// 写入 MultiBuffer 数据
    pub async fn write(&mut self, mut mb: MultiBuffer) -> Result<(), MuxError> {
        if self.failed {
            return Err(MuxError::Io(
                "mux writer is terminal after a previous write failure".to_string(),
            ));
        }
        if mb.is_empty() {
            return self.write_meta_only().await;
        }
        while !mb.is_empty() {
            if self.transfer_type != TransferType::Stream {
                let chunk = match mb.split_first() {
                    Some(b) => {
                        let mut c = MultiBuffer::new();
                        c.push(b);
                        c
                    },
                    None => break,
                };
                // 逐包目标随载荷走（#123）：mux wire 段的 Buffer 元数据来自
                // XudpUnframingReader，Keep 帧必须用它而不是会话首包目标。
                let target = chunk.iter().find_map(|b| b.udp()).map(Destination::from_udp_target);
                self.write_data(chunk, target).await?;
                continue;
            }
            // 首帧（New）走控制车道单独落盘：保持控制优先级与 New→Keep 提交语义。
            if !self.followup {
                let chunk = mb.split_size(STREAM_CHUNK_SIZE);
                let target = chunk.iter().find_map(|b| b.udp()).map(Destination::from_udp_target);
                self.write_data(chunk, target).await?;
                continue;
            }
            // 后续 Keep 帧（数据车道）：单次提交最多 STREAM_BATCH_FRAMES 帧，
            // 帧序/线格式不变，省去逐帧写回执的串行等待（对齐 Go encodeBatch）。
            let mut batch = Vec::with_capacity(STREAM_BATCH_FRAMES);
            for _ in 0..STREAM_BATCH_FRAMES {
                if mb.is_empty() {
                    break;
                }
                let chunk = mb.split_size(STREAM_CHUNK_SIZE);
                let target = chunk.iter().find_map(|b| b.udp()).map(Destination::from_udp_target);
                batch.push((chunk, target));
            }
            self.write_keep_batch(batch).await?;
        }
        Ok(())
    }

    /// 将若干 Keep+DATA 流帧编码进一个 MultiBuffer 后单次提交（数据车道）。
    ///
    /// 所有帧都在写之前完成长度预检与编码；任一帧出错不提交任何字节。
    async fn write_keep_batch(
        &mut self,
        batch: Vec<(MultiBuffer, Option<Destination>)>,
    ) -> Result<(), MuxError> {
        let key = self.schedule_key();
        let lane = lane_for(SessionStatus::Keep, true)?;
        let mut frames = MultiBuffer::with_capacity(batch.len() * 2);
        for (data, target) in batch {
            let data_len = u16::try_from(data.len()).map_err(|_| {
                MuxError::Io(format!(
                    "mux frame payload {} exceeds u16 length field max {}",
                    data.len(),
                    u16::MAX
                ))
            })?;
            let mut meta = self.frame_meta(SessionStatus::Keep, target.as_ref());
            meta.set_option(OPTION_DATA);
            self.meta_scratch.clear();
            meta.write_bytes_into(&mut self.meta_scratch)
                .map_err(|e| MuxError::Io(format!("meta: {:?}", e)))?;
            let mut frame = Buffer::new();
            let meta_len = self.meta_scratch.len();
            let len_field = data_len.to_be_bytes();
            let written = frame.write_from(&self.meta_scratch);
            let len_written = frame.write_from(&len_field);
            assert_eq!(
                written + len_written,
                meta_len + len_field.len(),
                "mux meta + length exceeds buffer writable capacity"
            );
            frames.push(frame);
            frames.merge(data);
        }
        match self.writer.write_frame(key, lane, frames).await {
            Ok(()) => {
                self.followup = true;
                Ok(())
            },
            Err(e) => {
                self.failed = true;
                Err(MuxError::Io(format!("write: {:?}", e)))
            },
        }
    }

    /// 关闭写入器，发送 End 帧（整帧单次落盘）
    pub async fn close(&mut self) -> Result<(), MuxError> {
        if self.failed {
            return Err(MuxError::Io(
                "mux writer is terminal after a previous write failure".to_string(),
            ));
        }
        let mut option = Bitmask::default();
        if self.has_error {
            option.set(OPTION_ERROR);
        }
        let meta = FrameMetadata::new(self.id, SessionStatus::End, option);
        let lane = lane_for(meta.session_status(), false)?;
        self.meta_scratch.clear();
        meta.write_bytes_into(&mut self.meta_scratch)
            .map_err(|e| MuxError::Io(format!("close meta: {:?}", e)))?;
        let mut frame = Buffer::new();
        let written = frame.write_from(&self.meta_scratch);
        assert_eq!(written, self.meta_scratch.len(), "mux meta exceeds buffer writable capacity");
        let mb = MultiBuffer::from_buffer(frame);
        self.writer
            .write_frame(self.schedule_key(), lane, mb)
            .await
            .map_err(|e| MuxError::Io(format!("close write: {:?}", e)))
    }

    pub fn set_error(&mut self) {
        self.has_error = true;
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn transfer_type(&self) -> TransferType {
        self.transfer_type
    }

    pub fn is_followup(&self) -> bool {
        self.followup
    }

    pub fn has_error(&self) -> bool {
        self.has_error
    }
}

/// 写入元数据+数据帧到底层 Writer。
///
/// 整帧（帧头+全部载荷）经 `FrameSink::write_frame` 单次交付——共享
/// carrier 写端的多个 MuxWriter 间帧不可拆分（Go writer.go:71-87 把
/// frame 与 data append 进同一 mb 后一次 `WriteMultiBuffer`；Rust 旧实现
/// 走 `write_multi_buffer_impl` 逐 Buffer 写，帧头先 flush、载荷直写，
/// 两个锁临界区之间会被并发会话的完整帧插隔 → 读端把孤立载荷当前帧头
/// 解析出 `meta_len too large` → 整条 carrier 静默死亡，bd txhn）。
async fn write_meta_with_frame(
    writer: &mut dyn FrameSink,
    key: SessionKey,
    lane: Lane,
    meta: FrameMetadata,
    data: MultiBuffer,
    // 载荷长度字段是 u16（Go `serial.WriteUint16`，writer.go:82 同样无守卫）——
    // `as u16` 把 65536 静默截成 0，读端把整块载荷当「空数据」后帧序失步、carrier
    // 静默死亡（bd gfech）。Go 侧同为截断，本仓选择 fail-visible；预检在
    // `MuxWriter::write_data` 提交 New→Keep 之前完成（GH #711）。
    data_len: u16,
    scratch: &mut Vec<u8>,
) -> Result<(), MuxError> {
    // 直序进池化 Buffer（wfx8-3，对齐 Go FrameMetadata.WriteTo(buf.Buffer) 直写
    // 形态）：meta 序列化走调用方 scratch（fzir 池化，7681f7cc 范式），免每数据帧
    // 一次 Vec 分配 + Buffer::from_vec 的二次拷贝。
    scratch.clear();
    meta.write_bytes_into(scratch).map_err(|e| MuxError::Io(format!("meta: {:?}", e)))?;
    let mut frame = Buffer::new();
    let meta_len = scratch.len();
    let len_field = data_len.to_be_bytes();
    let written = frame.write_from(scratch);
    let len_written = frame.write_from(&len_field);
    assert_eq!(
        written + len_written,
        meta_len + len_field.len(),
        "mux meta + length exceeds buffer writable capacity"
    );
    let mut mb = MultiBuffer::with_capacity(data.buffer_count() + 1);
    mb.push(frame);
    for buf in data.into_buffers() {
        mb.push(buf);
    }
    writer.write_frame(key, lane, mb).await.map_err(|e| MuxError::Io(format!("write: {:?}", e)))
}

// ========== 帧落盘端与车道分类 ==========

/// 帧落盘端：调用方逐帧声明车道（GH #140）。
///
/// 普通 [`Writer`]（测试替身、独占写端）走默认实现——它只有一条车道；控制/数据
/// 的仲裁只属于被多会话共享的 carrier 写端。
pub(crate) trait FrameSink: Send {
    /// `key` = 调度键（wire id + 注册身份，GH #140 残余 3）：共享 carrier 写端
    /// 时供调度器区分会话身份；独占写端实现可忽略。
    fn write_frame<'a>(
        &'a mut self,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>>;
}

impl<T: Writer> FrameSink for T {
    fn write_frame<'a>(
        &'a mut self,
        _key: SessionKey,
        _lane: Lane,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
        self.write_multi_buffer(mb)
    }
}

/// 帧种类 → 车道（唯一分类入口）。
///
/// New 属控制面：它建立同会话的排序前置（该会话后续数据必须排在它之后）。End
/// 与仅带元数据的 Keep 同属控制面；带载荷的 Keep 是数据面。Go 双端从不发
/// KeepAlive（见 `worker::ServerWorker::spawn_monitor` 注释），出口侧出现即非法
/// 帧类型——显式拒绝，不允许静默落到数据车道。
fn lane_for(status: SessionStatus, has_data: bool) -> Result<Lane, MuxError> {
    match status {
        SessionStatus::New | SessionStatus::End => Ok(Lane::Control),
        SessionStatus::Keep if has_data => Ok(Lane::Data),
        SessionStatus::Keep => Ok(Lane::Control),
        SessionStatus::KeepAlive => {
            Err(MuxError::Io("mux egress never emits KeepAlive frames".to_string()))
        },
    }
}

impl Writer for MuxWriter {
    fn write_multi_buffer<'a>(
        &'a mut self,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.write(mb).await.map_err(|e| match e {
                MuxError::Io(msg) => buf_io::Error::WriteError(msg),
                other => buf_io::Error::WriteError(format!("{:?}", other)),
            })
        })
    }
}

// ========== 共享写端适配器 ==========

/// 共享写端适配器：多个 [`MuxWriter`] 经由它共写同一底层 writer。
///
/// mux carrier 写端被 worker 的全部 session 复用。所有帧提交给
/// [`LaneGate`] 背后的**唯一 carrier writer 任务**（GH #140）：有界控制/数据
/// 队列、每会话 FIFO 保序、控制优先 + burst 公平、字节预算背压、部分写
/// 毒化与带外中止都在调度器内完成。底层 writer 槽只在 writer 任务启动时
/// 取走一次（`take()`），此后独占持有到 Carrier 终止。
pub(crate) struct SharedWriter {
    inner: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
    gate: Arc<LaneGate>,
}

impl SharedWriter {
    pub(crate) fn new(
        inner: Arc<tokio::sync::Mutex<Option<Box<dyn Writer>>>>,
        gate: Arc<LaneGate>,
    ) -> Self {
        Self { inner, gate }
    }

    /// 仅入队（返回入队接纳回执，不等待写完成）。测试用/指标面。
    pub(crate) async fn enqueue_frame(
        &mut self,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Result<EnqueueReceipt, SubmitError> {
        self.gate.enqueue(&self.inner, key, lane, mb).await
    }
}

impl FrameSink for SharedWriter {
    fn write_frame<'a>(
        &'a mut self,
        key: SessionKey,
        lane: Lane,
        mb: MultiBuffer,
    ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let receipt = self
                .enqueue_frame(key, lane, mb)
                .await
                .map_err(|e| buf_io::Error::WriteError(e.to_string()))?;
            receipt
                .await_write()
                .await
                .map(|_written| ())
                .map_err(|e| buf_io::Error::WriteError(e.to_string()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use xray_buf::io::new_writer;
    use xray_common::net::{address::Address, network::Network, port::Port};

    use super::*;

    fn make_tcp_dest() -> Destination {
        Destination::tcp(Address::Domain("127.0.0.1".to_string()), Port::new(80))
    }

    fn create_mux_writer(tt: TransferType) -> MuxWriter {
        let w = new_writer(Cursor::new(Vec::<u8>::new()));
        MuxWriter::new(1u16, make_tcp_dest(), Box::new(w), tt, None)
    }

    fn create_response_writer(tt: TransferType) -> MuxWriter {
        let w = new_writer(Cursor::new(Vec::<u8>::new()));
        MuxWriter::new_response_writer(1u16, Box::new(w), tt)
    }

    /// 收集落盘字节的 writer（检帧序 / 首帧状态用）。
    struct CollectWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Writer for CollectWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                for buf in mb.into_buffers() {
                    self.0.lock().unwrap().extend_from_slice(buf.bytes());
                }
                Ok(())
            })
        }
    }

    /// 底层写必失败的 writer（终态语义用）。
    struct FailingWriter;

    impl Writer for FailingWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            _mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            Box::pin(async { Err(buf_io::Error::WriteError("boom".to_string())) })
        }
    }

    #[test]
    fn test_writer_new_initial_state() {
        let w = create_mux_writer(TransferType::Stream);
        assert_eq!(w.id(), 1);
        assert!(!w.is_followup());
        assert!(!w.has_error());
        assert_eq!(w.transfer_type(), TransferType::Stream);
    }

    #[test]
    fn test_response_writer_initial_state() {
        let w = create_response_writer(TransferType::Packet);
        assert!(w.is_followup());
        assert_eq!(w.transfer_type(), TransferType::Packet);
    }

    #[test]
    fn test_next_frame_meta_first_is_new() {
        let w = create_mux_writer(TransferType::Stream);
        let meta = w.next_frame_meta(None);
        assert_eq!(meta.session_status(), SessionStatus::New);
        // GH #711：构造不提交状态（首帧写出成功才推进）。
        assert!(!w.is_followup());
    }

    #[test]
    fn test_next_frame_meta_subsequent_is_keep() {
        let mut w = create_mux_writer(TransferType::Stream);
        w.followup = true; // 首帧已成功写出（write_data 成功路径）
        let meta = w.next_frame_meta(None);
        assert_eq!(meta.session_status(), SessionStatus::Keep);
    }

    #[test]
    fn test_response_writer_first_meta_is_keep() {
        let w = create_response_writer(TransferType::Stream);
        let meta = w.next_frame_meta(None);
        assert_eq!(meta.session_status(), SessionStatus::Keep);
    }

    #[test]
    fn test_set_error() {
        let mut w = create_mux_writer(TransferType::Stream);
        assert!(!w.has_error());
        w.set_error();
        assert!(w.has_error());
    }

    #[tokio::test]
    async fn test_write_empty_buffer() {
        let mut w = create_mux_writer(TransferType::Stream);
        assert!(w.write(MultiBuffer::new()).await.is_ok());
    }

    #[tokio::test]
    async fn test_write_stream_data() {
        let mut w = create_mux_writer(TransferType::Stream);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(b"hello".to_vec()));
        assert!(w.write(mb).await.is_ok());
    }

    #[tokio::test]
    async fn test_write_packet_data() {
        let mut w = create_mux_writer(TransferType::Packet);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(b"packet".to_vec()));
        assert!(w.write(mb).await.is_ok());
    }

    #[tokio::test]
    async fn test_close_normal() {
        let mut w = create_mux_writer(TransferType::Stream);
        assert!(w.close().await.is_ok());
    }

    #[tokio::test]
    async fn test_close_with_error() {
        let mut w = create_mux_writer(TransferType::Stream);
        w.set_error();
        assert!(w.close().await.is_ok());
    }

    #[test]
    fn test_meta_contains_dest() {
        let w = create_mux_writer(TransferType::Stream);
        let meta = w.next_frame_meta(None);
        assert!(meta.target().is_some());
        assert_eq!(meta.target().unwrap().network(), Network::TCP);
    }

    #[test]
    fn test_response_writer_no_dest() {
        let w = create_response_writer(TransferType::Stream);
        let meta = w.next_frame_meta(None);
        assert!(meta.target().is_none());
    }

    #[tokio::test]
    async fn test_write_large_stream_splits() {
        let mut w = create_mux_writer(TransferType::Stream);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(vec![0u8; STREAM_CHUNK_SIZE + 100]));
        assert!(w.write(mb).await.is_ok());
    }

    #[tokio::test]
    async fn test_write_multiple_packet_buffers() {
        let mut w = create_mux_writer(TransferType::Packet);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(b"first".to_vec()));
        mb.push(Buffer::from_vec(b"second".to_vec()));
        assert!(w.write(mb).await.is_ok());
    }

    /// bd gfech 回归：载荷长度字段是 u16，超限必须 fail-visible。
    ///
    /// 旧实现 `data.len() as u16` 把 65536 截成 0（Go writer.go:82 同病）——读端
    /// 由长度 0 判定「本帧无载荷」，整块数据被当成下一帧帧头解析，帧序失步。
    /// 断言两边都钉住：超限 Err（并报出真实长度）、u16::MAX 仍可写。
    #[tokio::test]
    async fn payload_over_u16_max_is_rejected_not_truncated() {
        let mut w = create_mux_writer(TransferType::Packet);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(vec![0u8; 65_536]));
        let err = w.write(mb).await.expect_err("65536B payload cannot fit the u16 length field");
        assert!(
            err.to_string().contains("65536"),
            "error must name the offending length (否则与截断形态无法区分), got {err}"
        );

        // 边界：65535 = u16::MAX 必须照旧可写（守卫不得收窄成非法区间）。
        let mut w = create_mux_writer(TransferType::Packet);
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(vec![0u8; u16::MAX as usize]));
        w.write(mb).await.expect("65535B payload is representable");
    }

    /// GH #711 回归：本地预检失败（payload 超 u16）不得推进 New→Keep。
    ///
    /// 旧实现先 `get_next_frame_meta()` 提交 followup、再做长度预检——超限失败后
    /// 重试的首帧写成 Keep，对端收到未知会话的 Keep，整条 Mux 会话不可用。
    #[tokio::test]
    async fn payload_preflight_failure_preserves_initial_new_state() {
        let out = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let mut w = MuxWriter::new(
            1u16,
            make_tcp_dest(),
            Box::new(CollectWriter(Arc::clone(&out))),
            TransferType::Packet,
            None,
        );

        let mut oversized = MultiBuffer::new();
        oversized.push(Buffer::from_vec(vec![0u8; u16::MAX as usize + 1]));
        let err = w.write(oversized).await.expect_err("oversized payload must fail preflight");
        assert!(err.to_string().contains("65536"), "error must name the length, got {err}");
        assert!(!w.is_followup(), "preflight failure must not commit New→Keep");
        assert!(out.lock().unwrap().is_empty(), "preflight failure must emit no bytes");

        let mut valid = MultiBuffer::new();
        valid.push(Buffer::from_vec(b"hello".to_vec()));
        w.write(valid).await.expect("retry with a valid payload");

        let bytes = out.lock().unwrap().clone();
        let meta_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        let (meta, _) =
            FrameMetadata::read_from_bytes(&bytes[..meta_len + 2]).expect("parse first frame meta");
        assert_eq!(
            meta.session_status(),
            SessionStatus::New,
            "retry must still open with New (the peer sees Keep for an unknown session otherwise)"
        );
        assert!(meta.has_data());
        // 重试帧携带与配置一致的目标元数据（网络 + 端口；地址的线格式解析归 frame 模块）。
        let target = meta.target().expect("New frame carries the target");
        assert_eq!(target.network(), Network::TCP);
        assert_eq!(target.port(), Port::new(80));
        let off = meta_len + 2;
        let plen = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
        assert_eq!(&bytes[off + 2..off + 2 + plen], b"hello");
    }

    /// GH #711：真实底层 I/O 失败后 writer 进入终态——失败可能已把部分帧落 wire，
    /// 重试会写出 Keep 而没有完整 New，因此拒绝后续 write/close。
    #[tokio::test]
    async fn io_failure_makes_writer_terminal() {
        let mut w = MuxWriter::new(
            1u16,
            make_tcp_dest(),
            Box::new(FailingWriter),
            TransferType::Packet,
            None,
        );
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(b"hello".to_vec()));
        w.write(mb).await.expect_err("underlying write failure");
        assert!(!w.is_followup(), "failed I/O must not commit New→Keep");

        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(b"hello".to_vec()));
        let err = w.write(mb).await.expect_err("writer must stay terminal");
        assert!(err.to_string().contains("terminal"), "got {err}");
        assert!(w.close().await.is_err(), "terminal writer must not emit an End frame");
    }

    /// bd txhn 回归：共享写端上多个 MuxWriter 并发整帧写入必须帧原子。
    ///
    /// 旧实现帧头经 BufferedWriter 内部缓冲 flush、载荷（> 容量半量）直写，
    /// 两个共享锁临界区之间可被并发会话的完整帧插隔——读端把孤立载荷当
    /// 帧头解析出 `meta_len too large`，整条 carrier 静默死亡、全部子会话
    /// 断流。修后整帧单次落盘（对齐 Go writer.go:71-87），并发下流内帧序
    /// 仍可逐帧解析，载荷不跨会话污染。
    #[tokio::test]
    async fn shared_writer_interleaved_frame_writes_stay_atomic() {
        use std::sync::Arc;

        use tokio::sync::Mutex;
        use xray_buf::{pipe, reader::BufferedReader};

        const SESSIONS: u16 = 2;
        const CHUNKS: usize = 24;
        const CHUNK_LEN: usize = STREAM_CHUNK_SIZE; // > 缓冲半量，走直写分支
        // 各会话独立填充字节：错位时孤儿载荷的前两字节必为 0xA1xx/0xB2xx
        // （> 512），meta_len 合法性断言即刻击穿
        const FILL: [u8; 2] = [0xA1, 0xB2];

        let (raw_r, raw_w) = pipe::new_with_option(xray_buf::pipe::PipeOption {
            limit: 64 * 1024,
            ..Default::default()
        });
        let shared: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(raw_w))));
        let mut reader = BufferedReader::new(Box::new(raw_r));

        let gate = Arc::new(LaneGate::default());
        let mut writers = Vec::new();
        for sid in 1..=SESSIONS {
            let shared = Arc::clone(&shared);
            let gate = Arc::clone(&gate);
            let fill = FILL[(sid - 1) as usize];
            #[allow(clippy::disallowed_methods, reason = "测试：并发 MuxWriter 压测任务")]
            writers.push(tokio::spawn(async move {
                let mut mw = MuxWriter::new(
                    sid,
                    make_tcp_dest(),
                    Box::new(SharedWriter::new(shared, gate)),
                    TransferType::Stream,
                    None,
                );
                for _ in 0..CHUNKS {
                    let mut mb = MultiBuffer::new();
                    mb.push(Buffer::from_vec(vec![fill; CHUNK_LEN]));
                    mw.write(mb).await.expect("frame write");
                }
            }));
        }

        // 并发解析：帧流量（2×192KB）远超管道上限（64KB），写侧必然在管道
        // 背压点交错挂起——这正是旧实现暴露拆帧窗口的调度形态
        let mut counts = [0usize; (SESSIONS + 1) as usize];
        let mut frames = 0usize;
        let mut head = [0u8; 2];
        // BufferedReader 无 read_exact 原语（client.rs read_frame 同款循环）
        async fn read_exact_local(reader: &mut BufferedReader, dst: &mut [u8]) {
            let mut off = 0;
            while off < dst.len() {
                let n = reader.read(&mut dst[off..]).await.expect("unexpected read error");
                assert!(n > 0, "unexpected EOF at offset {off}");
                off += n;
            }
        }
        while frames < SESSIONS as usize * CHUNKS {
            let rd = async {
                let mut off = 0;
                while off < head.len() {
                    let n = reader.read(&mut head[off..]).await.expect("unexpected read error");
                    assert!(n > 0, "carrier EOF at frame {frames}");
                    off += n;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(30), rd)
                .await
                .expect("frame header read stalled");
            let meta_len = u16::from_be_bytes(head) as usize;
            assert!(
                (4..=512).contains(&meta_len),
                "frame stream desync: bogus meta_len {meta_len} at frame {frames}"
            );
            let mut meta_buf = vec![0u8; meta_len + 2];
            meta_buf[..2].copy_from_slice(&head);
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                read_exact_local(&mut reader, &mut meta_buf[2..]),
            )
            .await
            .expect("meta read stalled");
            let (meta, _) =
                FrameMetadata::read_from_bytes(&meta_buf).expect("parse meta at frame {frames}");
            let sid = meta.session_id();
            assert!((1..=SESSIONS).contains(&sid), "frame stream desync: unknown session {sid}");
            if meta.has_data() {
                let mut len_buf = [0u8; 2];
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    read_exact_local(&mut reader, &mut len_buf),
                )
                .await
                .expect("payload len read stalled");
                let payload_len = u16::from_be_bytes(len_buf) as usize;
                assert_eq!(
                    payload_len, CHUNK_LEN,
                    "frame stream desync: payload split at frame {frames}"
                );
                let mut payload = vec![0u8; payload_len];
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    read_exact_local(&mut reader, &mut payload),
                )
                .await
                .expect("payload read stalled");
                assert!(
                    payload.iter().all(|&b| b == FILL[(sid - 1) as usize]),
                    "frame stream desync: cross-session payload at frame {frames}"
                );
            }
            counts[sid as usize] += 1;
            frames += 1;
        }
        for t in writers {
            t.await.expect("writer task");
        }
        for sid in 1..=SESSIONS {
            assert_eq!(counts[sid as usize], CHUNKS, "session {sid} frame count");
        }
    }

    /// 车道分类回归（GH #140）：未知/出口非法帧类型必须显式拒绝。
    #[test]
    fn egress_lane_classification_rejects_unknown_kind() {
        assert_eq!(lane_for(SessionStatus::New, true).unwrap(), Lane::Control);
        assert_eq!(lane_for(SessionStatus::Keep, true).unwrap(), Lane::Data);
        assert_eq!(lane_for(SessionStatus::Keep, false).unwrap(), Lane::Control);
        assert_eq!(lane_for(SessionStatus::End, false).unwrap(), Lane::Control);
        // 双端从不发 KeepAlive（Go 同源，见 spawn_monitor 注释）：出口侧出现即
        // 非法帧类型，不得静默落到数据车道。
        assert!(lane_for(SessionStatus::KeepAlive, false).is_err());
        // 线上未知状态字节在读侧即被拒（无对应类型，写侧也无从产生）
        assert!(SessionStatus::from_byte(0x09).is_none());
    }

    /// 每条底层写入都要等测试发放 permit 的 writer：把 carrier 背压变成可控的
    /// 「一帧一放」闸门，用于测控制帧在数据排队时的落盘次序。
    struct TrickleWriter {
        permits: Arc<tokio::sync::Semaphore>,
        log: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Writer for TrickleWriter {
        fn write_multi_buffer<'a>(
            &'a mut self,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                let permit =
                    self.permits.clone().acquire_owned().await.expect("permit source stays alive");
                permit.forget();
                // 单 Buffer = 仅元数据的控制帧；带载荷帧 = 元数据帧 + 载荷
                self.log.lock().unwrap().push(if mb.buffer_count() == 1 { b'C' } else { b'D' });
                Ok(())
            })
        }
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..2_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("等待超时：{what}");
    }

    /// GH #140 验收：数据背压下控制帧延迟有界。
    ///
    /// 4 个会话一起抢 carrier：第一帧卡在背压点，其余在闸门排队。随后放行两帧，
    /// 第二帧必须是控制帧（End）——旧实现按 FIFO 排队，控制帧要排在全部数据帧后。
    #[tokio::test]
    async fn control_frame_overtakes_queued_data_under_backpressure() {
        use tokio::sync::{Mutex, Semaphore};

        let permits = Arc::new(Semaphore::new(0));
        let log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let shared: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(TrickleWriter {
                permits: Arc::clone(&permits),
                log: Arc::clone(&log),
            }))));
        let gate = Arc::new(LaneGate::default());

        let mut data_tasks = Vec::new();
        for sid in 1..=4u16 {
            let (shared, gate) = (Arc::clone(&shared), Arc::clone(&gate));
            #[allow(clippy::disallowed_methods, reason = "测试：数据背压下并发写帧任务")]
            data_tasks.push(tokio::spawn(async move {
                // 响应写入器首帧即 Keep ⇒ 全部落在数据车道（New 属控制车道）
                let mut w = MuxWriter::new_response_writer(
                    sid,
                    Box::new(SharedWriter::new(shared, gate)),
                    TransferType::Stream,
                );
                let mut mb = MultiBuffer::new();
                mb.push(Buffer::from_vec(vec![sid as u8; 16]));
                w.write(mb).await
            }));
        }
        wait_until("三个数据帧在调度队列排队", || gate.pending_frames() == 3).await;

        let control = {
            let (shared, gate) = (Arc::clone(&shared), Arc::clone(&gate));
            #[allow(clippy::disallowed_methods, reason = "测试：数据背压下控制帧任务")]
            tokio::spawn(async move {
                let mut w = MuxWriter::new_response_writer(
                    9,
                    Box::new(SharedWriter::new(shared, gate)),
                    TransferType::Stream,
                );
                w.close().await
            })
        };
        wait_until("控制帧在调度队列排队", || gate.pending_frames() == 4).await;

        permits.add_permits(2);
        wait_until("两帧落盘", || log.lock().unwrap().len() == 2).await;
        assert_eq!(
            *log.lock().unwrap(),
            vec![b'D', b'C'],
            "控制帧必须越过排队中的数据帧（FIFO 下第二帧会是数据帧）"
        );

        permits.add_permits(3);
        for task in data_tasks {
            task.await.expect("数据任务").expect("数据帧写入");
        }
        control.await.expect("控制任务").expect("End 帧写入");
    }

    type RecordedCalls = Arc<std::sync::Mutex<Vec<(Lane, Vec<u8>)>>>;

    /// 记录每次 FrameSink::write_frame 提交（车道 + 完整线字节）的测试替身。
    struct RecordingSink {
        calls: RecordedCalls,
    }

    impl FrameSink for RecordingSink {
        fn write_frame<'a>(
            &'a mut self,
            _key: SessionKey,
            lane: Lane,
            mb: MultiBuffer,
        ) -> Pin<Box<dyn Future<Output = buf_io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                let mut bytes = Vec::new();
                for buf in mb.into_buffers() {
                    bytes.extend_from_slice(buf.bytes());
                }
                self.calls.lock().unwrap().push((lane, bytes));
                Ok(())
            })
        }
    }

    /// 解析线字节为 (帧状态, 载荷)，用于校验批处理的帧序与内容。
    fn parse_wire_frames(bytes: &[u8]) -> Vec<(SessionStatus, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            let meta_len = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
            let (meta, _) = FrameMetadata::read_from_bytes(&bytes[off..off + 2 + meta_len])
                .expect("frame meta");
            off += 2 + meta_len;
            let payload = if meta.has_data() {
                let len = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
                let start = off + 2;
                off = start + len;
                bytes[start..off].to_vec()
            } else {
                Vec::new()
            };
            frames.push((meta.session_status(), payload));
        }
        frames
    }

    fn recording_stream_writer(calls: &RecordedCalls) -> MuxWriter {
        MuxWriter::new(
            1u16,
            make_tcp_dest(),
            Box::new(RecordingSink { calls: Arc::clone(calls) }),
            TransferType::Stream,
            None,
        )
    }

    /// 流首帧（New）单独走控制车道；后续 16KiB 写入的 Keep 帧合并为一次提交。
    #[tokio::test]
    async fn stream_new_frame_stays_separate_from_keep_batches() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut w = recording_stream_writer(&calls);
        let payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(payload.clone()));
        w.write(mb).await.expect("write 16KiB stream");

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "New frame alone + one Keep batch");
        assert_eq!(calls[0].0, Lane::Control);
        let first = parse_wire_frames(&calls[0].1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, SessionStatus::New);
        assert_eq!(first[0].1, payload[..STREAM_CHUNK_SIZE]);

        assert_eq!(calls[1].0, Lane::Data);
        let second = parse_wire_frames(&calls[1].1);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].0, SessionStatus::Keep);
        assert_eq!(second[0].1, payload[STREAM_CHUNK_SIZE..]);
    }

    /// 已打开会话的 40KiB 写入按 4 帧一批拆分（4 + 1），帧序与载荷不丢不重。
    #[tokio::test]
    async fn stream_keep_frames_batch_up_to_four_preserving_order() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut w = recording_stream_writer(&calls);
        // 空写发仅元数据 New 帧，把会话推进到后续 Keep 帧。
        w.write(MultiBuffer::new()).await.expect("open session");
        let payload: Vec<u8> = (0..40 * 1024).map(|i| (i % 251) as u8).collect();
        let mut mb = MultiBuffer::new();
        mb.push(Buffer::from_vec(payload.clone()));
        w.write(mb).await.expect("write 40KiB stream");

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 3, "New meta + batch(4) + batch(1)");
        assert_eq!(calls[0].0, Lane::Control);
        assert_eq!(calls[1].0, Lane::Data);
        assert_eq!(calls[2].0, Lane::Data);

        let batch1 = parse_wire_frames(&calls[1].1);
        assert_eq!(batch1.len(), STREAM_BATCH_FRAMES);
        assert!(
            batch1
                .iter()
                .all(|(status, p)| *status == SessionStatus::Keep && p.len() == STREAM_CHUNK_SIZE)
        );
        let batch2 = parse_wire_frames(&calls[2].1);
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].0, SessionStatus::Keep);
        assert_eq!(batch2[0].1.len(), STREAM_CHUNK_SIZE);

        let mut reassembled = Vec::new();
        for (_, p) in batch1.iter().chain(batch2.iter()) {
            reassembled.extend_from_slice(p);
        }
        assert_eq!(reassembled, payload, "批处理不得改变载荷内容与帧序");
    }

    /// 逐帧解析 carrier 字节流（测试用）：(会话号, 帧状态, 载荷长度)。
    fn parse_frames(bytes: &[u8]) -> Vec<(u16, SessionStatus, usize)> {
        let mut frames = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            let meta_len = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
            let (meta, _) = FrameMetadata::read_from_bytes(&bytes[off..off + 2 + meta_len])
                .expect("frame meta");
            off += 2 + meta_len;
            let payload = if meta.has_data() {
                let len = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
                off += 2 + len;
                len
            } else {
                0
            };
            frames.push((meta.session_id(), meta.session_status(), payload));
        }
        frames
    }

    /// GH #140 验收：同会话帧序在外部会话灌数据时保持不变。
    ///
    /// 闸门只重排不同会话之间的帧；同会话由「写完一帧才产生下一帧」保证，
    /// 因此会话 7 的 New → Keep → End 不会被会话 2 的数据帧打乱。
    #[tokio::test]
    async fn same_session_frames_keep_order_under_foreign_flood() {
        use tokio::sync::Mutex;

        let out = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let shared: Arc<Mutex<Option<Box<dyn Writer>>>> =
            Arc::new(Mutex::new(Some(Box::new(CollectWriter(Arc::clone(&out))))));
        let gate = Arc::new(LaneGate::default());

        let flood = {
            let (shared, gate) = (Arc::clone(&shared), Arc::clone(&gate));
            #[allow(clippy::disallowed_methods, reason = "测试：外部会话灌数据任务")]
            tokio::spawn(async move {
                let mut w = MuxWriter::new(
                    2,
                    make_tcp_dest(),
                    Box::new(SharedWriter::new(shared, gate)),
                    TransferType::Stream,
                    None,
                );
                for _ in 0..16 {
                    let mut mb = MultiBuffer::new();
                    mb.push(Buffer::from_vec(vec![0x5A; 64]));
                    w.write(mb).await.expect("flood frame");
                }
                w.close().await.expect("flood end");
            })
        };

        let mut ordered = MuxWriter::new(
            7,
            make_tcp_dest(),
            Box::new(SharedWriter::new(Arc::clone(&shared), Arc::clone(&gate))),
            TransferType::Stream,
            None,
        );
        for _ in 0..2 {
            let mut mb = MultiBuffer::new();
            mb.push(Buffer::from_vec(b"payload".to_vec()));
            ordered.write(mb).await.expect("ordered frame");
        }
        ordered.close().await.expect("ordered end");
        flood.await.expect("flood task");

        let frames = parse_frames(&out.lock().unwrap());
        let session7: Vec<_> = frames.iter().filter(|frame| frame.0 == 7).copied().collect();
        assert_eq!(
            session7.iter().map(|frame| frame.1).collect::<Vec<_>>(),
            vec![SessionStatus::New, SessionStatus::Keep, SessionStatus::End],
            "同会话帧序必须保持 New → Keep → End"
        );
        assert_eq!(session7[0].2, 7, "首帧载荷随 New 一起落盘");
        assert_eq!(session7[1].2, 7, "次帧载荷随 Keep 一起落盘");
        assert_eq!(
            frames.iter().filter(|frame| frame.0 == 2).count(),
            17,
            "外部会话 16 帧数据 + End 全部落盘"
        );
    }
}
