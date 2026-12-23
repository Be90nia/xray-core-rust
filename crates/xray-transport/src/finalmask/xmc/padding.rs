//! # XMC 启动 + Play 阶段 padding 调度（对应 Go `xmc/padding.go`）
//!
//! Minecraft Login 握手结束后、`PacketStream` 加密代理通道建立之前，双
//! 方便携可观测的"方向性 padding 调度"，模拟 MC 26.1.2 的客户端与服务端
//! 流量形状（短握手 burst + play_join 大量随机的 client/server 字节流）。
//!
//! 设计要点：
//! - 每个 turn 写成普通 Minecraft custom payload 包（channel `xmc:pad`，零填充 body），对应 Go
//!   f781c687 native frame padding（packet id 取 configuration state 的 clientbound/serverbound
//!   custom payload）。
//! - 调度方向（client→server / server→client）由调用方的 `is_client` 与 `turn.direction`
//!   共同决定；本地写 padding 的同时并发排空对端来的 `xmc:pad` 包（对应 Go
//!   `paddingReader`），避免双向 startup padding 写满两端缓冲而死锁；遇到首个非 padding
//!   包即停止排空，把它原样留给后续 packet stream 读取。
//! - 每个 turn 的 `delay` 落在该 turn 之前：发送侧在区间内采样，对端在其 turn 位置
//!   等待区间下界；最后一个 turn 的发送写完后不再停顿（Go a32023be 语义）。
//! - 多 chunk 写入时按 chunk 间 `chunk_delay` 切分；每个 frame 写完即 flush（对应 Go
//!   writeFull，确保停顿前字节已交给底层流）。
//! - 异步包装 `tokio::time::sleep`；测试可注入 fake sleeper 跳过延时或模拟关闭错误。

use std::{future::Future, io, pin::Pin, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{channels::DEFAULT_PADDING_CHANNEL, protocol, protocol_table::ConfigurationPacketIds};

/// Sleeper 类型别名：`Fn(Duration) -> Pin<Box<dyn Future<Output=io::Result<()>> + Send>>`。
/// 等待可以被取消（未来被 drop）或返回错误（连接关闭），调用链逐层上抛。
pub type Sleeper =
    dyn Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync;

/// MC 启动 + play padding 调度常量（对应 Go `paddingBufferLength` 等）。
pub const PADDING_BUFFER_LENGTH: usize = 16 * 1024;
pub const MAX_PADDING_CHUNK_LENGTH: i32 = 48 * 1024;
pub const MAX_PADDING_TURN_LENGTH: i32 = 8 * 1024 * 1024;

/// ServerboundCustomPayloadPacket 的 data 上限 32767 字节（双向同用）。
const MAX_PADDING_FRAME_DATA_LENGTH: usize = 32767;

/// 某个 padding 通道的 custom payload 帧格式常量（对应 Go `paddingFraming`）。
/// channel 名决定帧开销，因此 exact frame length 随配置通道变化。
#[derive(Debug, Clone)]
pub struct PaddingFraming {
    pub channel: String,
}

impl PaddingFraming {
    #[must_use]
    pub fn new(channel: impl Into<String>) -> Self {
        Self { channel: channel.into() }
    }

    /// 长度 varint、packet id、channel 长度 varint 与 channel 本身（最小长度 varint）。
    #[must_use]
    pub fn overhead(&self) -> usize {
        1 + 1 + 1 + self.channel.len()
    }

    #[must_use]
    pub fn max_frame_length(&self) -> usize {
        self.frame_length(MAX_PADDING_FRAME_DATA_LENGTH)
    }

    /// payload body 为 `data_length` 字节的帧 wire 长度。
    #[must_use]
    pub fn frame_length(&self, data_length: usize) -> usize {
        let body_length = 1 + 1 + self.channel.len() + data_length;
        protocol::varint_size(body_length as i32) + body_length
    }

    /// 使帧长恰为 `frame_length` 的 payload body 字节数；length varint 跳档造成
    /// 不可达长度。
    #[must_use]
    pub fn frame_data_length(&self, frame_length: usize) -> Option<usize> {
        let overhead = self.overhead();
        for candidate_overhead in overhead..=overhead + 2 {
            if frame_length < candidate_overhead {
                continue;
            }
            let data_length = frame_length - candidate_overhead;
            if data_length > MAX_PADDING_FRAME_DATA_LENGTH {
                continue;
            }
            if self.frame_length(data_length) == frame_length {
                return Some(data_length);
            }
        }
        None
    }

    /// 把 `length` 字节切成可达帧长；短于最小帧（2 字节回合）向上取整到最小帧
    /// （对应 Go `paddingFraming.plan`）。
    pub fn plan(&self, length: i32) -> Result<Vec<i32>, io::Error> {
        if length <= 0 {
            return Ok(Vec::new());
        }
        let overhead = self.overhead() as i32;
        if length < overhead {
            return Ok(vec![overhead]);
        }
        let max_frame = self.max_frame_length() as i32;
        let mut frame_lengths = Vec::new();
        let mut remaining = length;
        while remaining > 0 {
            let mut candidate = remaining.min(max_frame);
            let mut picked = 0;
            while candidate >= overhead {
                if self.frame_data_length(candidate as usize).is_none() {
                    candidate -= 1;
                    continue;
                }
                let rest = remaining - candidate;
                if rest > 0 && rest < overhead {
                    candidate -= 1;
                    continue;
                }
                picked = candidate;
                break;
            }
            if picked == 0 {
                return Err(io_err(format!("cannot frame {length} padding bytes")));
            }
            frame_lengths.push(picked);
            remaining -= picked;
        }
        Ok(frame_lengths)
    }
}

/// 缺省通道（`xmc:pad`）的帧格式。
#[must_use]
pub fn default_padding_framing() -> PaddingFraming {
    PaddingFraming::new(DEFAULT_PADDING_CHANNEL)
}

/// padding 帧的 configuration-state custom payload packet id（随协商版本）。
fn padding_frame_packet_id(packet_ids: ConfigurationPacketIds, is_client: bool) -> i32 {
    if is_client {
        packet_ids.serverbound_custom_payload
    } else {
        packet_ids.clientbound_custom_payload
    }
}

/// 配置化 schedule 的上界（对应 Go `maxPaddingTurns` / `maxPaddingTotalLength`）。
pub const MAX_PADDING_TURNS: usize = 256;
pub const MAX_PADDING_TOTAL_LENGTH: u64 = 64 << 20;
/// 对应 Go `maxPaddingScheduleDelay = handshakeTimeout - 10s`：配置停顿之和必须能
/// 在握手 deadline 前结束。
pub const MAX_PADDING_SCHEDULE_DELAY: Duration =
    Duration::from_secs(super::conn::HANDSHAKE_TIMEOUT.as_secs() - 10);
/// Go `maxPaddingDelayMilliseconds`：毫秒值可转换为 `time.Duration` 的上界。
const MAX_PADDING_DELAY_MILLISECONDS: i64 = i64::MAX / 1_000_000;

/// Padding turn 方向（对应 Go `paddingDirection`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingDirection {
    ClientToServer,
    ServerToClient,
}

/// 区间延时（对应 Go `paddingDelayRange`）。
#[derive(Debug, Clone, Copy)]
pub struct PaddingDelayRange {
    pub min: Duration,
    pub max: Duration,
}

impl PaddingDelayRange {
    pub const ZERO: PaddingDelayRange =
        PaddingDelayRange { min: Duration::ZERO, max: Duration::ZERO };

    pub fn from_millis(min: u64, max: u64) -> Self {
        Self { min: Duration::from_millis(min), max: Duration::from_millis(max) }
    }
}

/// Variant：固定 chunk 模板 + 可选每 chunk 独立延时（对应 Go `paddingVariant`）。
#[derive(Debug, Clone)]
pub struct PaddingVariant {
    pub chunks: Vec<i32>,
    pub delays: Vec<PaddingDelayRange>,
}

/// Padding turn：方向 + 长度约束 + variant 列表 + 写入参数（对应 Go `paddingTurn`）。
#[derive(Debug, Clone)]
pub struct PaddingTurn {
    pub direction: PaddingDirection,
    pub min_length: i32,
    pub max_length: i32,
    /// 进入本 turn 前的停顿（对应 Go `paddingTurn.delay`，a32023be 语义）：
    /// 发送侧在 `[min, max]` 采样，对端在 schedule 中同一 turn 位置等待 `min`；
    /// 最后一个 turn 的发送写完后不再停顿。
    pub delay: PaddingDelayRange,
    pub variants: Vec<PaddingVariant>,
    pub start_delay: PaddingDelayRange,
    pub chunk_delay: PaddingDelayRange,
    pub write_chunk_min_length: i32,
    pub write_chunk_length: i32,
    pub send_min_length: i32,
    pub send_max_length: i32,
    pub send_variants: Vec<usize>,
}

impl Default for PaddingTurn {
    fn default() -> Self {
        Self {
            direction: PaddingDirection::ClientToServer,
            min_length: 0,
            max_length: 0,
            delay: PaddingDelayRange::ZERO,
            variants: Vec::new(),
            start_delay: PaddingDelayRange::ZERO,
            chunk_delay: PaddingDelayRange::ZERO,
            write_chunk_min_length: 0,
            write_chunk_length: 0,
            send_min_length: 0,
            send_max_length: 0,
            send_variants: Vec::new(),
        }
    }
}

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn rand_u32() -> u32 {
    rand::random::<u32>()
}

fn rand_delay(range: PaddingDelayRange) -> Duration {
    let min = range.min.as_nanos();
    let max = range.max.as_nanos();
    if min == max {
        return range.min;
    }
    // span 按 u128 计：`from_millis` 接受任意 u64 毫秒，纳秒区间可远超 u32。
    // 旧实现 `span as u32` 把区间截到低 32 位（5s 区间实际只取到 ~0.7s），
    // 且 span 为 2^32 倍数时除零 panic；Go 对应实现用 big.Int 无宽度限制。
    let span = max - min + 1;
    let offset = (u128::from(rand::random::<u64>()) % span) as u64;
    range.min + Duration::from_nanos(offset)
}

fn rand_index(length: usize) -> usize {
    if length == 0 {
        return 0;
    }
    if length == 1 {
        return 0;
    }
    (rand_u32() as usize) % length
}

fn rand_target(min: i32, max: i32) -> i32 {
    if min == max {
        return min;
    }
    let span = (max - min + 1) as u32;
    min + (rand_u32() % span) as i32
}

fn validate_delay_range(range: PaddingDelayRange, label: &str) -> Result<(), io::Error> {
    if range.max < range.min {
        return Err(io_err(format!(
            "invalid padding delay range {label}: {:?}-{:?}",
            range.min, range.max
        )));
    }
    Ok(())
}

fn variant_length(variant: &PaddingVariant) -> i32 {
    variant.chunks.iter().sum()
}

fn turn_bounds(turn: &PaddingTurn) -> Result<(i32, i32), io::Error> {
    if turn.variants.is_empty() {
        if turn.min_length < 1
            || turn.max_length < turn.min_length
            || turn.max_length > MAX_PADDING_TURN_LENGTH
        {
            return Err(io_err(format!(
                "invalid length range: {}-{}",
                turn.min_length, turn.max_length
            )));
        }
        return Ok((turn.min_length, turn.max_length));
    }
    if turn.min_length != 0 || turn.max_length != 0 {
        return Err(io_err("variants cannot be combined with a length range"));
    }
    let mut min_length = MAX_PADDING_TURN_LENGTH + 1;
    let mut max_length = 0i32;
    for (i, variant) in turn.variants.iter().enumerate() {
        if variant.chunks.is_empty() {
            return Err(io_err(format!("variant {i} has no chunks")));
        }
        if !variant.delays.is_empty() && variant.delays.len() != variant.chunks.len() {
            return Err(io_err(format!(
                "variant {i} has {} chunks and {} delays",
                variant.chunks.len(),
                variant.delays.len()
            )));
        }
        for (j, chunk) in variant.chunks.iter().enumerate() {
            if *chunk < 1 || *chunk > MAX_PADDING_CHUNK_LENGTH {
                return Err(io_err(format!("variant {i} chunk {j} has invalid length: {chunk}")));
            }
            if !variant.delays.is_empty() {
                validate_delay_range(variant.delays[j], &format!("variant {i} chunk {j}"))?;
            }
        }
        let length = variant_length(variant);
        if length > MAX_PADDING_TURN_LENGTH {
            return Err(io_err(format!("variant {i} is too long: {length}")));
        }
        min_length = min_length.min(length);
        max_length = max_length.max(length);
    }
    for index in &turn.send_variants {
        if *index >= turn.variants.len() {
            return Err(io_err(format!("invalid send variant index: {index}")));
        }
    }
    Ok((min_length, max_length))
}

fn default_chunks(record_length: i32, chunk_length: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let mut remaining = record_length;
    while remaining > 0 {
        let n = remaining.min(chunk_length);
        out.push(n);
        remaining -= n;
    }
    out
}

fn trim_padding_prefix(
    variant: &PaddingVariant,
    prefix_length: i32,
) -> Result<(Vec<i32>, Vec<PaddingDelayRange>), io::Error> {
    let mut remaining_prefix = prefix_length;
    let mut first_chunk = 0usize;
    while first_chunk < variant.chunks.len() && remaining_prefix > 0 {
        let chunk_length = variant.chunks[first_chunk];
        if remaining_prefix < chunk_length {
            return Err(io_err(format!(
                "prefix length {prefix_length} splits chunk {first_chunk}"
            )));
        }
        remaining_prefix -= chunk_length;
        first_chunk += 1;
    }
    if remaining_prefix != 0 || first_chunk == variant.chunks.len() {
        return Err(io_err(format!("prefix length {prefix_length} leaves no padding record")));
    }
    let chunks: Vec<i32> = variant.chunks[first_chunk..].to_vec();
    let mut delays = vec![PaddingDelayRange::ZERO; chunks.len()];
    if !variant.delays.is_empty() {
        for (i, d) in variant.delays[first_chunk..].iter().enumerate() {
            delays[i] = *d;
        }
    }
    Ok((chunks, delays))
}

fn select_variant(
    turn: &PaddingTurn,
    prefix_length: i32,
) -> Result<(i32, Vec<i32>, Vec<PaddingDelayRange>), io::Error> {
    if turn.variants.is_empty() {
        let minimum = if turn.send_min_length != 0 || turn.send_max_length != 0 {
            turn.send_min_length
        } else {
            turn.min_length
        };
        let maximum = if turn.send_min_length != 0 || turn.send_max_length != 0 {
            turn.send_max_length
        } else {
            turn.max_length
        };
        return Ok((rand_target(minimum, maximum), Vec::new(), Vec::new()));
    }

    let indices: Vec<usize> = if turn.send_variants.is_empty() {
        (0..turn.variants.len()).collect()
    } else {
        turn.send_variants.clone()
    };
    let selected = rand_index(indices.len());
    let variant_index = indices[selected];
    let variant = &turn.variants[variant_index];
    let target_length = variant_length(variant);
    let (chunks, delays) = trim_padding_prefix(variant, prefix_length)?;
    Ok((target_length, chunks, delays))
}

/// 同步验证整个 schedule（对应 Go `validatePaddingSchedule`）。
pub fn validate_padding_schedule(
    schedule: &[PaddingTurn],
    first_turn_prefix_length: i32,
) -> Result<(), io::Error> {
    if schedule.is_empty() {
        return Err(io_err("empty padding schedule"));
    }
    if schedule.len() > MAX_PADDING_TURNS {
        return Err(io_err(format!(
            "too many padding turns: {} (at most {})",
            schedule.len(),
            MAX_PADDING_TURNS
        )));
    }
    if first_turn_prefix_length < 0 {
        return Err(io_err(format!(
            "negative first turn prefix length: {first_turn_prefix_length}"
        )));
    }
    if first_turn_prefix_length > 0 && schedule[0].direction != PaddingDirection::ClientToServer {
        return Err(io_err("first prefixed padding turn is not client-to-server"));
    }

    let mut total_length: u64 = 0;
    let mut total_delay = Duration::ZERO;
    for (i, turn) in schedule.iter().enumerate() {
        if turn.direction != PaddingDirection::ClientToServer
            && turn.direction != PaddingDirection::ServerToClient
        {
            return Err(io_err(format!("padding turn {i} has invalid direction")));
        }
        validate_delay_range(turn.start_delay, &format!("turn {i} start"))?;
        validate_delay_range(turn.chunk_delay, &format!("turn {i} chunk"))?;
        validate_delay_range(turn.delay, &format!("turn {i} delay"))?;
        if turn.write_chunk_min_length < 0
            || turn.write_chunk_length < turn.write_chunk_min_length
            || turn.write_chunk_length > MAX_PADDING_CHUNK_LENGTH
        {
            return Err(io_err(format!(
                "padding turn {i} has an invalid write chunk range: {}-{}",
                turn.write_chunk_min_length, turn.write_chunk_length
            )));
        }
        if !turn.variants.is_empty() && turn.write_chunk_length != 0 {
            return Err(io_err(format!(
                "padding turn {i} combines variants with generated write chunks"
            )));
        }

        let (min_length, max_length) = turn_bounds(turn)?;
        total_length = total_length.saturating_add(max_length.max(0) as u64);
        if total_length > MAX_PADDING_TOTAL_LENGTH {
            return Err(io_err(format!(
                "padding turns are longer than {MAX_PADDING_TOTAL_LENGTH} bytes in total"
            )));
        }
        total_delay = total_delay.saturating_add(turn.delay.max);
        if total_delay > MAX_PADDING_SCHEDULE_DELAY {
            return Err(io_err(format!(
                "padding pauses are longer than {MAX_PADDING_SCHEDULE_DELAY:?} in total"
            )));
        }
        let has_send_range = turn.send_min_length != 0 || turn.send_max_length != 0;
        if has_send_range {
            if !turn.variants.is_empty() {
                return Err(io_err(format!(
                    "padding turn {i} combines variants with a send range"
                )));
            }
            if turn.send_min_length < min_length
                || turn.send_max_length < turn.send_min_length
                || turn.send_max_length > max_length
            {
                return Err(io_err(format!(
                    "padding turn {i} has an invalid send range: {}-{}",
                    turn.send_min_length, turn.send_max_length
                )));
            }
        }
        if i == 0 && min_length - first_turn_prefix_length < 1 {
            return Err(io_err(format!(
                "padding turn 0 is too short for {first_turn_prefix_length} prefix bytes"
            )));
        }
        if i == 0 && !turn.variants.is_empty() {
            for (j, variant) in turn.variants.iter().enumerate() {
                trim_padding_prefix(variant, first_turn_prefix_length)
                    .map_err(|e| io_err(format!("padding turn 0 variant {j}: {e}")))?;
            }
        }
    }
    Ok(())
}

/// 从配置构造完整 schedule（对应 Go `paddingScheduleFromConfig`）。
///
/// 配置列表整体替换内置 preset（含 play_join 尾）；空列表返回空 schedule。
/// 与 Go 一致，按 Login Acknowledged 的 2 字节 wire 长度校验首轮回合。
pub fn padding_schedule_from_config(
    paddings: &[super::Padding],
) -> Result<Vec<PaddingTurn>, io::Error> {
    if paddings.is_empty() {
        return Ok(Vec::new());
    }
    if paddings.len() > MAX_PADDING_TURNS {
        return Err(io_err(format!(
            "too many padding turns: {} (at most {})",
            paddings.len(),
            MAX_PADDING_TURNS
        )));
    }
    let mut schedule = Vec::with_capacity(paddings.len());
    for (i, turn) in paddings.iter().enumerate() {
        if turn.length_min < 1
            || turn.length_max < turn.length_min
            || turn.length_max > i64::from(MAX_PADDING_TURN_LENGTH)
        {
            return Err(io_err(format!("invalid padding length range at turn {i}")));
        }
        if turn.delay_min < 0 || turn.delay_max < turn.delay_min {
            return Err(io_err(format!(
                "invalid padding delay range {}-{} at turn {i} (must be non-negative and ordered)",
                turn.delay_min, turn.delay_max
            )));
        }
        if turn.delay_max > MAX_PADDING_DELAY_MILLISECONDS {
            return Err(io_err(format!(
                "padding delay range {}-{} at turn {i} is too large",
                turn.delay_min, turn.delay_max
            )));
        }
        let direction = match turn.direction {
            1 => PaddingDirection::ClientToServer,
            2 => PaddingDirection::ServerToClient,
            direction => {
                return Err(io_err(format!(
                    "invalid padding direction {direction} at turn {i} \
                     (1=client-to-server, 2=server-to-client)"
                )));
            },
        };
        schedule.push(PaddingTurn {
            direction,
            min_length: turn.length_min as i32,
            max_length: turn.length_max as i32,
            delay: PaddingDelayRange {
                min: Duration::from_millis(turn.delay_min as u64),
                max: Duration::from_millis(turn.delay_max as u64),
            },
            ..PaddingTurn::default()
        });
    }
    // 首轮包含两字节 Login Acknowledged 的 wire 长度（Go `validatePaddingSchedule(schedule, 2)`）。
    validate_padding_schedule(&schedule, 2)?;
    Ok(schedule)
}

async fn sleep_duration<F>(delay: Duration, sleeper: &F) -> io::Result<()>
where
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    if delay.is_zero() {
        return Ok(());
    }
    sleeper(delay).await
}

async fn sleep_range<F>(range: PaddingDelayRange, sleeper: &F) -> io::Result<()>
where
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    sleep_duration(rand_delay(range), sleeper).await
}

/// 写一个 padding turn：拆成若干合法 Minecraft custom payload frame，body 全零
/// 保留抓包形状（对应 Go `writePaddingTurnFrames`）。
async fn write_padding_turn_frames<W, F>(
    writer: &mut W,
    turn: &PaddingTurn,
    prefix_length: i32,
    packet_id: i32,
    framing: &PaddingFraming,
    sleeper: &F,
) -> Result<i32, io::Error>
where
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    sleep_range(turn.start_delay, sleeper).await?;
    let (target_length, mut chunks, mut delays) = select_variant(turn, prefix_length)?;
    let payload_length = target_length - prefix_length;
    if payload_length < 1 {
        return Err(io_err(format!(
            "target length {target_length} leaves an invalid padding payload of {payload_length} bytes"
        )));
    }
    if chunks.is_empty() {
        let mut write_chunk_length = turn.write_chunk_length;
        if write_chunk_length == 0 {
            write_chunk_length = PADDING_BUFFER_LENGTH as i32;
        } else if turn.write_chunk_min_length > 0 {
            write_chunk_length = rand_target(turn.write_chunk_min_length, write_chunk_length);
        }
        chunks = default_chunks(payload_length, write_chunk_length);
        delays = vec![PaddingDelayRange::ZERO; chunks.len()];
        for d in delays.iter_mut().skip(1) {
            *d = turn.chunk_delay;
        }
    }

    let zeros = vec![0u8; MAX_PADDING_FRAME_DATA_LENGTH];
    let mut written = 0i32;
    for (i, chunk_length) in chunks.iter().enumerate() {
        if i < delays.len() {
            sleep_range(delays[i], sleeper).await?;
        }
        for frame_length in framing.plan(*chunk_length)? {
            let data_length = framing
                .frame_data_length(frame_length as usize)
                .ok_or_else(|| io_err(format!("unframed padding length {frame_length}")))?;
            let mut payload = Vec::with_capacity(1 + framing.channel.len() + data_length);
            protocol::write_string(&mut payload, &framing.channel)?;
            payload.extend_from_slice(&zeros[..data_length]);
            let mut frame = Vec::with_capacity(frame_length as usize);
            protocol::write_packet(&mut frame, packet_id, &payload)?;
            debug_assert_eq!(frame.len(), frame_length as usize);
            writer.write_all(&frame).await?;
            // Flush before the next optional pause so a buffering wrapper (e.g.
            // the CFB8 sink) hands every byte to the connection before sleeping.
            writer.flush().await?;
            written += frame_length;
        }
    }
    Ok(written)
}

enum FrontFrame {
    Incomplete,
    Padding(usize),
    Other,
}

fn decode_varint_slice(buf: &[u8]) -> io::Result<Option<(i32, usize)>> {
    let mut value: i32 = 0;
    for i in 0..5 {
        if i >= buf.len() {
            return Ok(None);
        }
        let b = buf[i];
        value |= i32::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    Err(io_err("xmc padding varint too large"))
}

/// 检查缓冲头部的一个完整 MC 包：对端 padding frame（peer 的 custom payload id +
/// channel `xmc:pad`）返回其字节数，其它完整包返回 `Other`，不足一包返回 `Incomplete`。
fn inspect_front(
    buf: &[u8],
    expected_padding_id: i32,
    padding_channel: &str,
) -> io::Result<FrontFrame> {
    let Some((packet_length, length_varint_len)) = decode_varint_slice(buf)? else {
        return Ok(FrontFrame::Incomplete);
    };
    let max_packet_body = protocol::PACKET_DATA_MAX + 5;
    if packet_length < 1 || packet_length > max_packet_body {
        return Err(io_err(format!("xmc packet bad length: {packet_length}")));
    }
    let total = length_varint_len + packet_length as usize;
    if buf.len() < total {
        return Ok(FrontFrame::Incomplete);
    }
    let body = &buf[length_varint_len..total];
    let Some((packet_id, id_len)) = decode_varint_slice(body)? else {
        return Err(io_err("xmc packet truncated packet id"));
    };
    let data = &body[id_len..];
    if data.len() > protocol::PACKET_DATA_MAX as usize {
        return Err(io_err(format!("xmc packet bad data length: {}", data.len())));
    }
    if packet_id == expected_padding_id {
        let mut cursor = io::Cursor::new(data);
        if let Ok(channel) = protocol::read_string(&mut cursor) {
            if channel == padding_channel {
                return Ok(FrontFrame::Padding(total));
            }
        }
    }
    Ok(FrontFrame::Other)
}

/// 异步跑 padding 调度（对应 Go a32023be `runPaddingSchedule` + 82b5b76b
/// `paddingReader` 语义）。
///
/// 本端发送的 turn 按 `delay`（进入 turn 前）和 `start_delay`/chunk 延时写成
/// native custom payload frame；对端发送的 turn 由并发 reader 排空（只丢弃
/// custom payload id 匹配、channel 为 `xmc:pad` 的完整包），避免两端同时写入时
/// 把连接缓冲写满而死锁。`delay` 的对端停顿仍按 `min` 在本地 schedule 的同一
/// turn 位置等待，让两端时间线保持同相；最后一个 turn 发送写完后不再停顿。
/// 任一方向出现错误会立刻取消另一方向（对应 Go 关闭连接时 `paddingPause`
/// 提前返回）。
///
/// 返回尚未消费的已读字节（首包可能已被读出或只读到半包）：调用方须先由这段
/// 前缀供给后续 packet stream 读取（对应 Go `paddingReader` 的首包缓冲）。
///
/// `is_client=true`：本端是 MC 客户端，按 `direction == ClientToServer` 判定本端是否发送。
pub async fn run_padding_schedule<R, W>(
    reader: &mut R,
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
    padding_channel: &str,
    packet_ids: ConfigurationPacketIds,
) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let sleeper = |d: Duration| -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
        Box::pin(async move {
            tokio::time::sleep(d).await;
            Ok(())
        })
    };
    run_padding_schedule_with_sleeper(
        reader,
        writer,
        is_client,
        first_turn_prefix_length,
        schedule,
        padding_channel,
        packet_ids,
        &sleeper,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_padding_schedule_with_sleeper<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
    padding_channel: &str,
    packet_ids: ConfigurationPacketIds,
    sleeper: &F,
) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    if schedule.is_empty() {
        return Ok(Vec::new());
    }
    validate_padding_schedule(schedule, first_turn_prefix_length)?;

    let expected_padding_id = padding_frame_packet_id(packet_ids, !is_client);
    let mut buffered = Vec::new();
    let mut scratch = vec![0u8; PADDING_BUFFER_LENGTH];
    let write = write_local_padding(
        writer,
        is_client,
        first_turn_prefix_length,
        schedule,
        padding_channel,
        packet_ids,
        sleeper,
    );
    tokio::pin!(write);
    loop {
        match inspect_front(&buffered, expected_padding_id, padding_channel)? {
            FrontFrame::Padding(total) => {
                buffered.drain(..total);
                continue;
            },
            FrontFrame::Other => {
                write.as_mut().await?;
                return Ok(buffered);
            },
            FrontFrame::Incomplete => {},
        }
        tokio::select! {
            result = write.as_mut() => {
                result?;
                return Ok(buffered);
            },
            read = reader.read(&mut scratch) => {
                let n = read?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "xmc peer closed during startup padding",
                    ));
                }
                buffered.extend_from_slice(&scratch[..n]);
            },
        }
    }
}

/// 按 schedule 写本地 padding turn 并施加停顿（对应 Go `runPaddingSchedule`）。
#[allow(clippy::too_many_arguments)]
async fn write_local_padding<W, F>(
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
    padding_channel: &str,
    packet_ids: ConfigurationPacketIds,
    sleeper: &F,
) -> Result<(), io::Error>
where
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    let framing = PaddingFraming::new(padding_channel);
    for (i, turn) in schedule.iter().enumerate() {
        let local_sends = is_client == (turn.direction == PaddingDirection::ClientToServer);
        if !local_sends {
            // 对端发送本 turn：在同一时间线位置等待其 delay 下界。
            sleep_duration(turn.delay.min, sleeper).await?;
            continue;
        }
        let prefix_length = if i == 0 { first_turn_prefix_length } else { 0 };
        // delay 属于本 turn：先停顿再写字节；最后一个 turn 之后不再停顿。
        let delay = rand_delay(turn.delay);
        sleep_duration(delay, sleeper).await?;
        write_padding_turn_frames(
            writer,
            turn,
            prefix_length,
            padding_frame_packet_id(packet_ids, is_client),
            &framing,
            sleeper,
        )
        .await?;
    }
    Ok(())
}

/// `Sleeper` 跳过所有延时（测试用）。
pub fn no_op_sleeper(_: Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
    Box::pin(async { Ok(()) })
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll};

    use super::{super::protocol_table::CONFIGURATION_PACKET_IDS_121, *};

    const IDS: ConfigurationPacketIds = CONFIGURATION_PACKET_IDS_121;

    struct YieldingWriter {
        yielded: bool,
        written: Vec<u8>,
    }

    impl AsyncWrite for YieldingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.yielded {
                self.yielded = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn parse_channel(data: &[u8]) -> (String, usize) {
        let mut cursor = io::Cursor::new(data);
        let channel = protocol::read_string(&mut cursor).unwrap();
        (channel, cursor.position() as usize)
    }

    #[test]
    fn reject_empty_schedule() {
        assert!(validate_padding_schedule(&[], 0).is_err());
    }

    /// bd 3q3h0：`rand_delay` 的 span 曾按 u32 截断——>4.29s 的区间取样被截到低 32 位，
    /// 且 span 恰为 2^32 时 rem-by-zero panic。两种失效形态各留一处断言。
    #[test]
    fn rand_delay_covers_spans_wider_than_u32() {
        // span = 2^32 纳秒：旧实现在此除零 panic
        let exact = PaddingDelayRange {
            min: Duration::ZERO,
            max: Duration::from_nanos(u64::from(u32::MAX)),
        };
        for _ in 0..32 {
            let d = rand_delay(exact);
            assert!(
                d >= exact.min && d <= exact.max,
                "{d:?} 越出 {:?}..={:?}",
                exact.min,
                exact.max
            );
        }
        // 10s 区间：旧实现取样上限只有 ~1.41s，4096 次不可能有一次超过 5s
        let wide = PaddingDelayRange::from_millis(0, 10_000);
        let over_half = (0..4096).filter(|_| rand_delay(wide) > Duration::from_secs(5)).count();
        assert!(over_half > 0, "10s 区间取样被截断在 5s 以下（4096 次全落低段）");
    }

    #[test]
    fn reject_negative_prefix() {
        let turn = PaddingTurn { min_length: 100, max_length: 200, ..PaddingTurn::default() };
        assert!(validate_padding_schedule(&[turn], -1).is_err());
    }

    #[test]
    fn reject_first_turn_prefix_without_client_direction() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ServerToClient,
            min_length: 100,
            max_length: 200,
            ..PaddingTurn::default()
        };
        assert!(validate_padding_schedule(&[turn], 10).is_err());
    }

    #[test]
    fn accept_valid_range_schedule() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 10,
            max_length: 200,
            ..PaddingTurn::default()
        };
        assert!(validate_padding_schedule(&[turn], 0).is_ok());
    }

    /// Go 5d17b872 起允许相邻同向 turn（配置化 schedule 不再要求方向交替）。
    #[test]
    fn accept_consecutive_same_direction() {
        let a = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 1,
            max_length: 10,
            ..PaddingTurn::default()
        };
        let b = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 1,
            max_length: 10,
            ..PaddingTurn::default()
        };
        assert!(validate_padding_schedule(&[a, b], 0).is_ok());
    }

    #[tokio::test]
    async fn round_trip_two_turns() {
        let turns = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 100,
                max_length: 100,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ServerToClient,
                min_length: 100,
                max_length: 100,
                ..PaddingTurn::default()
            },
        ];
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let (mut cr, mut cw) = tokio::io::split(client_raw);
        let (mut sr, mut sw) = tokio::io::split(server_raw);

        let client_fut = async {
            run_padding_schedule_with_sleeper(
                &mut cr,
                &mut cw,
                true,
                0,
                &turns,
                DEFAULT_PADDING_CHANNEL,
                IDS,
                &no_op_sleeper,
            )
            .await
            .unwrap();
        };
        let server_fut = async {
            run_padding_schedule_with_sleeper(
                &mut sr,
                &mut sw,
                false,
                0,
                &turns,
                DEFAULT_PADDING_CHANNEL,
                IDS,
                &no_op_sleeper,
            )
            .await
            .unwrap();
        };
        let _ = tokio::join!(client_fut, server_fut);
    }

    #[tokio::test]
    async fn empty_schedule_is_disabled_noop() {
        let mut reader: &[u8] = b"";
        let mut sink = Vec::new();
        run_padding_schedule_with_sleeper(
            &mut reader,
            &mut sink,
            true,
            0,
            &[],
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &no_op_sleeper,
        )
        .await
        .unwrap();
        assert!(sink.is_empty(), "empty schedule must not write or wait");
    }

    async fn run_writer_events(is_client: bool, schedule: &[PaddingTurn]) -> Vec<String> {
        use std::sync::{Arc, Mutex};

        struct EventWriter {
            events: Arc<Mutex<Vec<String>>>,
        }

        impl AsyncWrite for EventWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.events.lock().unwrap().push("write".to_string());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let sleeper_events = events.clone();
        let sleeper = move |d: Duration| -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
            if d > Duration::ZERO {
                sleeper_events.lock().unwrap().push(format!("pause {}ms", d.as_millis()));
            }
            Box::pin(async { Ok(()) })
        };
        let mut writer = EventWriter { events: events.clone() };
        write_local_padding(
            &mut writer,
            is_client,
            2,
            schedule,
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &sleeper,
        )
        .await
        .unwrap();
        events.lock().unwrap().clone()
    }

    /// Go a32023be `TestPaddingDelayLeadsIntoTheTurn`：delay 属于它进入的 turn，
    /// 对端在 schedule 同一位置等待 min，最后一个发送 turn 之后不再停顿。
    #[tokio::test]
    async fn padding_delay_leads_into_the_turn() {
        let schedule = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                delay: PaddingDelayRange::from_millis(10, 10),
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ServerToClient,
                min_length: 20,
                max_length: 20,
                delay: PaddingDelayRange::from_millis(20, 20),
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                delay: PaddingDelayRange::from_millis(30, 30),
                ..PaddingTurn::default()
            },
        ];
        let client = run_writer_events(true, &schedule).await.join(",");
        assert_eq!(client, "pause 10ms,write,pause 20ms,pause 30ms,write");
        let server = run_writer_events(false, &schedule).await.join(",");
        assert_eq!(server, "pause 10ms,pause 20ms,write,pause 30ms");
    }

    /// Go a32023be `TestPaddingDelayRangeJittersOnlyTheSender`。
    #[tokio::test]
    async fn padding_delay_range_jitters_only_the_sender() {
        let schedule = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                delay: PaddingDelayRange::from_millis(20, 200),
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                ..PaddingTurn::default()
            },
        ];
        let peer = run_writer_events(false, &schedule).await;
        let peer_pauses: Vec<&String> = peer.iter().filter(|e| e.starts_with("pause ")).collect();
        assert_eq!(peer_pauses, vec!["pause 20ms"], "peer waits exactly the minimum");

        let mut seen_above_min = false;
        for _ in 0..64 {
            let events = run_writer_events(true, &schedule).await;
            let pauses: Vec<&String> = events.iter().filter(|e| e.starts_with("pause ")).collect();
            assert_eq!(pauses.len(), 1, "sender pauses = {pauses:?}");
            let ms: u128 =
                pauses[0].trim_start_matches("pause ").trim_end_matches("ms").parse().unwrap();
            assert!((20..=200).contains(&ms), "sender pause {ms}ms outside range");
            if ms > 20 {
                seen_above_min = true;
            }
        }
        assert!(seen_above_min, "sender never sampled above the minimum");
    }

    #[tokio::test]
    async fn padding_schedule_stops_when_sleeper_reports_closed() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let schedule = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                delay: PaddingDelayRange::from_millis(1000, 1000),
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                ..PaddingTurn::default()
            },
        ];
        let pauses = Arc::new(AtomicUsize::new(0));
        let pauses_c = pauses.clone();
        let sleeper = move |d: Duration| -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
            if !d.is_zero() {
                pauses_c.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
                });
            }
            Box::pin(async { Ok(()) })
        };
        let mut sink = Vec::new();
        let err = write_local_padding(
            &mut sink,
            true,
            0,
            &schedule,
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &sleeper,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(pauses.load(Ordering::SeqCst), 1);
        assert!(sink.is_empty(), "a cancelled pause must precede any padding bytes");
    }

    #[tokio::test]
    async fn padding_turn_frames_match_go_native_wire_vector() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 44,
            max_length: 44,
            ..PaddingTurn::default()
        };
        let mut sink = Vec::new();
        let framing = default_padding_framing();
        let written = write_padding_turn_frames(
            &mut sink,
            &turn,
            2,
            padding_frame_packet_id(IDS, true),
            &framing,
            &no_op_sleeper,
        )
        .await
        .unwrap();
        // payload 44-2=42 -> single frame: VarInt(41) + id 0x02 + String("xmc:pad")
        // + 32 zero bytes.
        assert_eq!(written, 42);
        let mut want = vec![0x29, 0x02, 0x07];
        want.extend_from_slice(b"xmc:pad");
        want.extend_from_slice(&[0u8; 32]);
        assert_eq!(sink, want);
        let mut cursor = io::Cursor::new(&sink[..]);
        let (id, data) = protocol::read_packet(&mut cursor).unwrap();
        assert_eq!(id, 0x02);
        let (channel, pos) = parse_channel(&data);
        assert_eq!(channel, "xmc:pad");
        assert_eq!(&data[pos..], &[0u8; 32]);
        assert_eq!(cursor.position() as usize, sink.len());
    }

    #[tokio::test]
    async fn padding_turn_frames_use_configuration_packet_ids() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 10,
            max_length: 10,
            ..PaddingTurn::default()
        };
        let framing = default_padding_framing();
        for is_client in [true, false] {
            let mut sink = Vec::new();
            write_padding_turn_frames(
                &mut sink,
                &turn,
                0,
                padding_frame_packet_id(IDS, is_client),
                &framing,
                &no_op_sleeper,
            )
            .await
            .unwrap();
            // target 10 -> minimal frame: VarInt(9) + id + String("xmc:pad").
            let mut want = vec![0x09, if is_client { 0x02 } else { 0x01 }, 0x07];
            want.extend_from_slice(b"xmc:pad");
            assert_eq!(sink, want, "is_client={is_client}");
        }
    }

    #[test]
    fn padding_frame_length_round_trips_every_data_length() {
        let framing = default_padding_framing();
        for data_length in 0..=MAX_PADDING_FRAME_DATA_LENGTH {
            let frame_length = framing.frame_length(data_length);
            assert_eq!(framing.frame_data_length(frame_length), Some(data_length));
        }
        assert_eq!(framing.max_frame_length(), 32779);
    }

    #[test]
    fn padding_frame_plan_totals_match_requested_length() {
        let framing = default_padding_framing();
        let max_frame = framing.max_frame_length() as i32;
        let overhead = framing.overhead() as i32;
        let lengths = [
            overhead,
            overhead + 1,
            128,
            129,
            130,
            131,
            140,
            1024,
            48 * 1024,
            max_frame - 1,
            max_frame,
            max_frame + 1,
            3 * max_frame,
            1024 * 1024,
        ];
        for length in lengths {
            let plan = framing.plan(length).unwrap();
            let mut total = 0;
            for frame_length in plan {
                assert!(
                    framing.frame_data_length(frame_length as usize).is_some(),
                    "unreachable frame {frame_length}"
                );
                assert!(frame_length <= max_frame, "oversized frame {frame_length}");
                total += frame_length;
            }
            assert_eq!(total, length, "plan {length}");
        }
    }

    #[test]
    fn padding_frame_plan_rounds_up_short_turn() {
        let framing = default_padding_framing();
        assert_eq!(framing.plan(2).unwrap(), vec![framing.overhead() as i32]);
    }

    #[tokio::test]
    async fn write_padding_turn_frames_is_minecraft_traffic() {
        let framing = default_padding_framing();
        let max_frame = framing.max_frame_length() as i32;
        let turns = [
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 2,
                max_length: 2,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: max_frame,
                max_length: max_frame,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 3 * max_frame + 7,
                max_length: 3 * max_frame + 7,
                ..PaddingTurn::default()
            },
        ];
        for (i, turn) in turns.iter().enumerate() {
            let mut buffer = Vec::new();
            let written = write_padding_turn_frames(
                &mut buffer,
                turn,
                0,
                padding_frame_packet_id(IDS, true),
                &framing,
                &no_op_sleeper,
            )
            .await
            .unwrap();
            assert_eq!(written as usize, buffer.len(), "turn {i}");
            assert!(written >= turn.min_length, "turn {i} wrote {written}");
            let mut cursor = io::Cursor::new(&buffer[..]);
            let mut frames = 0;
            while (cursor.position() as usize) < buffer.len() {
                let (id, data) = protocol::read_packet(&mut cursor).unwrap();
                assert_eq!(id, 0x02, "turn {i} frame {frames}");
                let (channel, _) = parse_channel(&data);
                assert_eq!(channel, framing.channel, "turn {i} frame {frames}");
                frames += 1;
            }
            assert!(frames > 0);
        }
    }

    /// Go f781c687 `TestRunPaddingScheduleLeavesPeerTurnsAlone`：schedule 里对端
    /// 的 turn 不写；首轮前缀 2B 计入 target，总字节 = 44-2+25。
    #[tokio::test]
    async fn run_padding_schedule_leaves_peer_turns_alone() {
        let schedule = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 44,
                max_length: 44,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ServerToClient,
                min_length: 64,
                max_length: 64,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: 25,
                max_length: 25,
                ..PaddingTurn::default()
            },
        ];
        let mut out = Vec::new();
        let (_peer_tx, mut peer_rx) = tokio::io::duplex(64);
        run_padding_schedule_with_sleeper(
            &mut peer_rx,
            &mut out,
            true,
            2,
            &schedule,
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &no_op_sleeper,
        )
        .await
        .unwrap();
        let mut cursor = io::Cursor::new(&out[..]);
        let mut total = 0;
        while (cursor.position() as usize) < out.len() {
            let (id, data) = protocol::read_packet(&mut cursor).unwrap();
            assert_eq!(id, 0x02);
            let (channel, _) = parse_channel(&data);
            assert_eq!(channel, DEFAULT_PADDING_CHANNEL);
            total += data.len() - (1 + 1 + DEFAULT_PADDING_CHANNEL.len());
        }
        assert_eq!(out.len(), 44 - 2 + 25);
        assert!(total > 0);
    }

    #[tokio::test]
    async fn run_padding_schedule_rejects_invalid_schedule() {
        let schedule = vec![PaddingTurn {
            direction: PaddingDirection::ServerToClient,
            min_length: 10,
            max_length: 10,
            ..PaddingTurn::default()
        }];
        let mut writer = Vec::new();
        let mut reader: &[u8] = b"";
        let err = run_padding_schedule_with_sleeper(
            &mut reader,
            &mut writer,
            true,
            2,
            &schedule,
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &no_op_sleeper,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("client-to-server"), "{err}");
    }

    /// 排空对端 padding frame 后，紧随其后的非 padding 包必须原样留在返回前缀里。
    #[tokio::test]
    async fn padding_reader_preserves_trailing_packet() {
        for is_client in [true, false] {
            let framing = default_padding_framing();
            let schedule = vec![
                PaddingTurn {
                    direction: PaddingDirection::ClientToServer,
                    min_length: 10,
                    max_length: 10,
                    ..PaddingTurn::default()
                },
                PaddingTurn {
                    direction: PaddingDirection::ServerToClient,
                    min_length: 12,
                    max_length: 12,
                    ..PaddingTurn::default()
                },
            ];
            let mut wire = Vec::new();
            for (i, turn) in schedule.iter().enumerate() {
                let local_sends = is_client == (turn.direction == PaddingDirection::ClientToServer);
                if local_sends {
                    continue;
                }
                let prefix = if i == 0 { 2 } else { 0 };
                write_padding_turn_frames(
                    &mut wire,
                    turn,
                    prefix,
                    padding_frame_packet_id(IDS, !is_client),
                    &framing,
                    &no_op_sleeper,
                )
                .await
                .unwrap();
            }
            let mut trailing = Vec::new();
            protocol::write_packet(&mut trailing, 0x04, &[0x2a, 0x2b]).unwrap();
            wire.extend_from_slice(&trailing);

            let mut reader: &[u8] = &wire;
            let mut writer = YieldingWriter { yielded: false, written: Vec::new() };
            let buffered = run_padding_schedule_with_sleeper(
                &mut reader,
                &mut writer,
                is_client,
                2,
                &schedule,
                DEFAULT_PADDING_CHANNEL,
                IDS,
                &no_op_sleeper,
            )
            .await
            .unwrap();
            assert_eq!(buffered, trailing, "is_client={is_client}: trailing packet changed");
            assert!(!writer.written.is_empty(), "local padding must still be written");
        }
    }

    #[test]
    fn reject_too_many_padding_turns() {
        let schedule: Vec<PaddingTurn> = (0..=MAX_PADDING_TURNS)
            .map(|i| PaddingTurn {
                direction: if i % 2 == 0 {
                    PaddingDirection::ClientToServer
                } else {
                    PaddingDirection::ServerToClient
                },
                min_length: 3,
                max_length: 3,
                ..PaddingTurn::default()
            })
            .collect();
        let err = validate_padding_schedule(&schedule, 0).unwrap_err();
        assert!(err.to_string().contains("too many padding turns"), "{err}");
    }

    #[test]
    fn reject_padding_schedule_over_total_length() {
        let length = MAX_PADDING_TURN_LENGTH;
        let mut schedule: Vec<PaddingTurn> = (0..8)
            .map(|i| PaddingTurn {
                direction: if i % 2 == 0 {
                    PaddingDirection::ClientToServer
                } else {
                    PaddingDirection::ServerToClient
                },
                min_length: length,
                max_length: length,
                ..PaddingTurn::default()
            })
            .collect();
        assert!(validate_padding_schedule(&schedule, 0).is_ok(), "64 MiB exactly is allowed");
        schedule.push(PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: length,
            max_length: length,
            ..PaddingTurn::default()
        });
        let err = validate_padding_schedule(&schedule, 0).unwrap_err();
        assert!(err.to_string().contains("longer than"), "{err}");
    }

    #[test]
    fn padding_delay_total_is_bounded() {
        let limit_ms = MAX_PADDING_SCHEDULE_DELAY.as_millis() as u64;
        let at_limit = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 3,
            max_length: 3,
            delay: PaddingDelayRange::from_millis(limit_ms, limit_ms),
            ..PaddingTurn::default()
        };
        assert!(validate_padding_schedule(&[at_limit], 0).is_ok());
        let over_limit = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 3,
            max_length: 3,
            delay: PaddingDelayRange::from_millis(limit_ms + 1, limit_ms + 1),
            ..PaddingTurn::default()
        };
        let err = validate_padding_schedule(&[over_limit], 0).unwrap_err();
        assert!(err.to_string().contains("pauses are longer"), "{err}");
    }

    #[test]
    fn padding_schedule_from_config_caps() {
        use super::super::Padding;

        let turn = |length: i64, delay: i64| Padding {
            length_min: length,
            length_max: length,
            direction: 1,
            delay_min: delay,
            delay_max: delay,
        };
        let too_many = vec![turn(3, 0); MAX_PADDING_TURNS + 1];
        assert!(padding_schedule_from_config(&too_many).is_err());
        let too_long = vec![
            turn(i64::from(MAX_PADDING_TURN_LENGTH), 0);
            (MAX_PADDING_TOTAL_LENGTH / u64::from(MAX_PADDING_TURN_LENGTH as u32) + 1)
                as usize
        ];
        assert!(padding_schedule_from_config(&too_long).is_err());
        let too_much_delay = MAX_PADDING_SCHEDULE_DELAY.as_millis() as i64 + 1;
        assert!(padding_schedule_from_config(&[turn(3, too_much_delay)]).is_err());
        assert!(
            padding_schedule_from_config(&[turn(3, MAX_PADDING_SCHEDULE_DELAY.as_millis() as i64)])
                .is_ok()
        );
        assert!(padding_schedule_from_config(&[]).unwrap().is_empty());
    }

    #[tokio::test]
    async fn padding_reader_rejects_oversized_packet_length() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 100,
            max_length: 100,
            ..PaddingTurn::default()
        };
        let mut wire = Vec::new();
        protocol::write_varint(&mut wire, protocol::PACKET_DATA_MAX + 6).unwrap();
        let mut reader: &[u8] = &wire;
        let mut writer = YieldingWriter { yielded: false, written: Vec::new() };
        let err = run_padding_schedule_with_sleeper(
            &mut reader,
            &mut writer,
            true,
            0,
            &[turn],
            DEFAULT_PADDING_CHANNEL,
            IDS,
            &no_op_sleeper,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad length"), "got {err}");
    }

    /// Go `TestPaddingFramingDependsOnChannelLength`：配置通道名改变帧开销。
    #[test]
    fn padding_framing_depends_on_channel_length() {
        let channel = "my-long-namespace:padding-channel";
        let framing = PaddingFraming::new(channel);
        assert_eq!(
            framing.overhead(),
            default_padding_framing().overhead() + channel.len() - DEFAULT_PADDING_CHANNEL.len()
        );
        for length in [1024, 48 * 1024, 1024 * 1024] {
            let plan = framing.plan(length).unwrap();
            let total: i32 = plan.iter().sum();
            for frame_length in plan {
                assert!(
                    framing.frame_data_length(frame_length as usize).is_some(),
                    "unreachable frame {frame_length}"
                );
            }
            assert_eq!(total, length);
        }
    }

    /// Go `TestPaddingChannelIsConfigurable`：padding reader 只排空配置通道，其它
    /// 通道的 payload 原样留给后续读取。
    #[test]
    fn padding_channel_is_configurable() {
        use super::super::channels::DEFAULT_DATA_CHANNEL;

        let padding_channel = "myxmc:noise";
        let packet_id = padding_frame_packet_id(IDS, false);
        let mut padding_frame = Vec::new();
        let mut frame_body = Vec::new();
        protocol::write_string(&mut frame_body, padding_channel).unwrap();
        frame_body.extend_from_slice(&[0u8; 64]);
        protocol::write_packet(&mut padding_frame, packet_id, &frame_body).unwrap();
        let mut data_frame = Vec::new();
        let mut data_body = Vec::new();
        protocol::write_string(&mut data_body, DEFAULT_DATA_CHANNEL).unwrap();
        data_body.extend_from_slice(b"tunnel bytes");
        protocol::write_packet(&mut data_frame, packet_id, &data_body).unwrap();

        // 配置通道的 padding 帧被识别并排空，其它通道的帧保持 Other。
        assert!(matches!(
            inspect_front(&padding_frame, packet_id, padding_channel).unwrap(),
            FrontFrame::Padding(n) if n == padding_frame.len()
        ));
        assert!(matches!(
            inspect_front(&padding_frame, packet_id, "other:pad").unwrap(),
            FrontFrame::Other
        ));
        assert!(matches!(
            inspect_front(&data_frame, packet_id, padding_channel).unwrap(),
            FrontFrame::Other
        ));
        // 前缀缓冲含 padding + data 时，先排空 padding 再停在 data。
        let mut wire = padding_frame.clone();
        wire.extend_from_slice(&data_frame);
        match inspect_front(&wire, packet_id, padding_channel).unwrap() {
            FrontFrame::Padding(n) => {
                assert_eq!(&wire[n..], data_frame.as_slice());
            },
            _ => panic!("first frame must be recognized as padding"),
        }
    }
}
