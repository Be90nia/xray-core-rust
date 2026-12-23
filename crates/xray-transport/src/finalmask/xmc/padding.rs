//! # XMC 启动 + Play 阶段 padding 调度（对应 Go `xmc/padding.go`）
//!
//! Minecraft Login 握手结束后、`PacketStream` 加密代理通道建立之前，双
//! 方便携可观测的"方向性 padding 调度"，模拟 MC 26.1.2 的客户端与服务端
//! 流量形状（短握手 burst + play_join 大量随机的 client/server 字节流）。
//!
//! 设计要点：
//! - 每个 turn 一段连续字节流，由 VarInt 长度前缀 + body 组成。
//! - 调度方向（client→server / server→client）由调用方的 `is_client` 与 `turn.direction`
//!   共同决定；本地发送与对端 padding 的读取并发进行（对应 Go `runPaddingSchedule` +
//!   `paddingReader`），避免双向 startup padding 写满两端缓冲而死锁。
//! - 每个 turn 的 `delay` 落在该 turn 之前：发送侧在区间内采样，对端在其 turn 位置
//!   等待区间下界；最后一个 turn 的发送写完后不再停顿（Go a32023be 语义）。
//! - 多 chunk 写入时按 chunk 间 `chunk_delay` 切分；每个 chunk 写完即 flush（对应 Go
//!   writeFull，确保停顿前字节已交给底层流）。
//! - 异步包装 `tokio::time::sleep`；测试可注入 fake sleeper 跳过延时或模拟关闭错误。

use std::{future::Future, io, pin::Pin, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xray_common::padding::validate_padding_len;

use super::protocol;

/// Sleeper 类型别名：`Fn(Duration) -> Pin<Box<dyn Future<Output=io::Result<()>> + Send>>`。
/// 等待可以被取消（未来被 drop）或返回错误（连接关闭），调用链逐层上抛。
pub type Sleeper =
    dyn Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync;

/// MC 启动 + play padding 调度常量（对应 Go `paddingBufferLength` 等）。
pub const PADDING_BUFFER_LENGTH: usize = 16 * 1024;
pub const MAX_PADDING_CHUNK_LENGTH: i32 = 48 * 1024;
pub const MAX_PADDING_TURN_LENGTH: i32 = 8 * 1024 * 1024;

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

fn turn_accepts_length(turn: &PaddingTurn, length: i32) -> bool {
    if turn.variants.is_empty() {
        return length >= turn.min_length && length <= turn.max_length;
    }
    turn.variants.iter().any(|v| variant_length(v) == length)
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

async fn read_varint_async<R>(reader: &mut R) -> io::Result<i32>
where
    R: AsyncRead + Unpin,
{
    let mut value: i32 = 0;
    let mut position: i32 = 0;
    let mut buf = [0u8; 1];
    for _ in 0..5 {
        reader.read_exact(&mut buf).await?;
        let b = buf[0];
        value |= i32::from(b & 0x7F) << position;
        if b & 0x80 == 0 {
            return Ok(value);
        }
        position += 7;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "xmc padding varint too large"))
}

async fn read_padding_turn<R>(
    reader: &mut R,
    turn: &PaddingTurn,
    prefix_length: i32,
) -> Result<(), io::Error>
where
    R: AsyncRead + Unpin,
{
    let encoded_length = read_varint_async(reader).await?;
    let header_length = protocol::varint_size(encoded_length) as i32;
    let record_length = encoded_length;
    if record_length < header_length
        || validate_padding_len(record_length as u64, MAX_PADDING_TURN_LENGTH as u64).is_err()
    {
        return Err(io_err(format!("invalid padding record length: {record_length}")));
    }
    let total_length = prefix_length + record_length;
    if !turn_accepts_length(turn, total_length) {
        if !turn.variants.is_empty() {
            return Err(io_err(format!(
                "padding turn length {total_length} is not an allowed variant"
            )));
        }
        return Err(io_err(format!(
            "padding turn length {total_length} is outside {}-{}",
            turn.min_length, turn.max_length
        )));
    }

    let mut buf = [0u8; PADDING_BUFFER_LENGTH];
    let mut remaining = record_length - header_length;
    while remaining > 0 {
        let chunk_length = remaining.min(buf.len() as i32) as usize;
        reader.read_exact(&mut buf[..chunk_length]).await?;
        remaining -= chunk_length as i32;
    }
    Ok(())
}

pub async fn write_padding_turn_with_sleeper<W, F>(
    writer: &mut W,
    turn: &PaddingTurn,
    prefix_length: i32,
    sleeper: &F,
) -> Result<(), io::Error>
where
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    sleep_range(turn.start_delay, sleeper).await?;
    let (target_length, mut chunks, mut delays) = select_variant(turn, prefix_length)?;
    let record_length = target_length - prefix_length;
    if record_length < 1 {
        return Err(io_err(format!(
            "target length {target_length} leaves an invalid record length {record_length}"
        )));
    }

    let header_length = protocol::varint_size(record_length);
    let mut header = Vec::with_capacity(header_length);
    protocol::write_varint(&mut header, record_length)?;

    if chunks.is_empty() {
        let mut write_chunk_length = turn.write_chunk_length;
        if write_chunk_length == 0 {
            write_chunk_length = PADDING_BUFFER_LENGTH as i32;
        } else if turn.write_chunk_min_length > 0 {
            write_chunk_length = rand_target(turn.write_chunk_min_length, write_chunk_length);
        }
        chunks = default_chunks(record_length, write_chunk_length);
        delays = vec![PaddingDelayRange::ZERO; chunks.len()];
        for d in delays.iter_mut().skip(1) {
            *d = turn.chunk_delay;
        }
    }

    if chunks[0] < header_length as i32 {
        return Err(io_err(format!(
            "first padding chunk {} is shorter than header {}",
            chunks[0], header_length
        )));
    }
    let max_chunk_length = chunks.iter().copied().max().unwrap_or(0);
    let mut buffer = vec![0u8; max_chunk_length as usize];
    buffer[..header_length].copy_from_slice(&header);

    let mut written = 0i32;
    for (i, chunk_length) in chunks.iter().enumerate() {
        if i < delays.len() {
            sleep_range(delays[i], sleeper).await?;
        }
        writer.write_all(&buffer[..*chunk_length as usize]).await?;
        // Flush before the next optional pause so a buffering wrapper (e.g.
        // the CFB8 sink) hands every byte to the connection before sleeping.
        writer.flush().await?;
        written += *chunk_length;
        if i == 0 {
            for b in buffer[..header_length].iter_mut() {
                *b = 0;
            }
        }
    }
    if written != record_length {
        return Err(io_err(format!("padding chunks total {written}, want {record_length}")));
    }
    Ok(())
}

/// 异步跑 padding 调度（对应 Go a32023be `runPaddingSchedule` + 82b5b76b
/// `paddingReader` 语义）。
///
/// 本端发送的 turn 按 `delay`（进入 turn 前）和 `start_delay`/chunk 延时写出；
/// 对端发送的 turn 由并发 reader 立即排空，避免两端同时写入时把连接缓冲写满
/// 而死锁。`delay` 的对端停顿仍按 `min` 在本地 schedule 的同一 turn 位置等待，
/// 让两端时间线保持同相；最后一个 turn 发送写完后不再停顿。任一方向出现错误
/// 会立刻取消另一方向的等待（对应 Go 关闭连接时 `paddingPause` 提前返回）。
///
/// `is_client=true`：本端是 MC 客户端，按 `direction == ClientToServer` 判定本端是否发送。
pub async fn run_padding_schedule<R, W>(
    reader: &mut R,
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
) -> Result<(), io::Error>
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
        &sleeper,
    )
    .await
}

pub async fn run_padding_schedule_with_sleeper<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
    sleeper: &F,
) -> Result<(), io::Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
    if schedule.is_empty() {
        return Ok(());
    }
    validate_padding_schedule(schedule, first_turn_prefix_length)?;
    tokio::try_join!(
        read_peer_padding(reader, is_client, first_turn_prefix_length, schedule),
        write_local_padding(writer, is_client, first_turn_prefix_length, schedule, sleeper),
    )?;
    Ok(())
}

/// 排空对端在 startup schedule 里发送的 padding turn。只消费精确的 padding
/// 回合，不预读数据面包；错误立刻返回并取消本地写方向（Go `paddingReader` +
/// 首包缓冲的等价形态：Rust 的 raw record 以 varint 长度自定界，按 schedule
/// 读取即可，无须缓冲后续包）。
async fn read_peer_padding<R>(
    reader: &mut R,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
) -> Result<(), io::Error>
where
    R: AsyncRead + Unpin,
{
    for (i, turn) in schedule.iter().enumerate() {
        let local_sends = is_client == (turn.direction == PaddingDirection::ClientToServer);
        if local_sends {
            continue;
        }
        let prefix_length = if i == 0 { first_turn_prefix_length } else { 0 };
        read_padding_turn(reader, turn, prefix_length).await?;
    }
    Ok(())
}

/// 按 schedule 写本地 padding turn 并施加停顿（对应 Go `runPaddingSchedule`）。
async fn write_local_padding<W, F>(
    writer: &mut W,
    is_client: bool,
    first_turn_prefix_length: i32,
    schedule: &[PaddingTurn],
    sleeper: &F,
) -> Result<(), io::Error>
where
    W: AsyncWrite + Unpin,
    F: Fn(Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
{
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
        write_padding_turn_with_sleeper(writer, turn, prefix_length, sleeper).await?;
    }
    Ok(())
}

/// `Sleeper` 跳过所有延时（测试用）。
pub fn no_op_sleeper(_: Duration) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
    Box::pin(async { Ok(()) })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            run_padding_schedule_with_sleeper(&mut cr, &mut cw, true, 0, &turns, &no_op_sleeper)
                .await
                .unwrap();
        };
        let server_fut = async {
            run_padding_schedule_with_sleeper(&mut sr, &mut sw, false, 0, &turns, &no_op_sleeper)
                .await
                .unwrap();
        };
        let _ = tokio::join!(client_fut, server_fut);
    }

    #[tokio::test]
    async fn empty_schedule_is_disabled_noop() {
        let mut reader: &[u8] = b"";
        let mut sink = Vec::new();
        run_padding_schedule_with_sleeper(&mut reader, &mut sink, true, 0, &[], &no_op_sleeper)
            .await
            .unwrap();
        assert!(sink.is_empty(), "empty schedule must not write or wait");
    }

    async fn run_writer_events(is_client: bool, schedule: &[PaddingTurn]) -> Vec<String> {
        use std::{
            sync::{Arc, Mutex},
            task::{Context, Poll},
        };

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
        write_local_padding(&mut writer, is_client, 2, schedule, &sleeper).await.unwrap();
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
        let err = write_local_padding(&mut sink, true, 0, &schedule, &sleeper).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(pauses.load(Ordering::SeqCst), 1);
        assert!(sink.is_empty(), "a cancelled pause must precede any padding bytes");
    }

    #[tokio::test]
    async fn padding_turn_wire_format_is_varint_length_and_zero_body() {
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 44,
            max_length: 44,
            ..PaddingTurn::default()
        };
        let mut sink = Vec::new();
        write_padding_turn_with_sleeper(&mut sink, &turn, 2, &no_op_sleeper).await.unwrap();
        // target 44 with 2-byte Login Ack prefix -> record_length 42:
        // VarInt(42) + 41 zero bytes.
        assert_eq!(sink.len(), 42);
        assert_eq!(sink[0], 42);
        assert!(sink[1..].iter().all(|b| *b == 0));
    }

    #[tokio::test]
    async fn padding_reader_stops_before_following_packets() {
        for is_client in [true, false] {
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
                PaddingTurn {
                    direction: PaddingDirection::ClientToServer,
                    min_length: 14,
                    max_length: 14,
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
                let record = turn.min_length - prefix;
                let mut header = Vec::new();
                protocol::write_varint(&mut header, record).unwrap();
                let mut frame = vec![0u8; record as usize];
                frame[..header.len()].copy_from_slice(&header);
                wire.extend_from_slice(&frame);
            }
            let trailing = b"\x02\x04data";
            wire.extend_from_slice(trailing);
            let mut cursor: &[u8] = &wire;
            read_peer_padding(&mut cursor, is_client, 2, &schedule).await.unwrap();
            assert_eq!(cursor, &trailing[..], "is_client={is_client}: trailing bytes changed");
        }
    }

    /// Go 82b5b76b 同型回归：双向大 padding 在受限连接缓冲上不能死锁。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bidirectional_large_padding_does_not_deadlock() {
        let length = 1024 * 1024;
        let turns = vec![
            PaddingTurn {
                direction: PaddingDirection::ClientToServer,
                min_length: length,
                max_length: length,
                ..PaddingTurn::default()
            },
            PaddingTurn {
                direction: PaddingDirection::ServerToClient,
                min_length: length,
                max_length: length,
                ..PaddingTurn::default()
            },
        ];
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let (mut cr, mut cw) = tokio::io::split(client_raw);
        let (mut sr, mut sw) = tokio::io::split(server_raw);
        let run = async {
            let client = run_padding_schedule_with_sleeper(
                &mut cr,
                &mut cw,
                true,
                0,
                &turns,
                &no_op_sleeper,
            );
            let server = run_padding_schedule_with_sleeper(
                &mut sr,
                &mut sw,
                false,
                0,
                &turns,
                &no_op_sleeper,
            );
            tokio::try_join!(client, server).unwrap();
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("bidirectional startup padding must not deadlock");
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
    async fn read_rejects_oversized_record_length() {
        // bd p67v 收敛点：wire 声明 record_length 超 8 MiB 必须在读 padding 前拒绝。
        let turn = PaddingTurn {
            direction: PaddingDirection::ClientToServer,
            min_length: 100,
            max_length: 200,
            ..PaddingTurn::default()
        };
        let mut payload = Vec::new();
        protocol::write_varint(&mut payload, MAX_PADDING_TURN_LENGTH + 1).unwrap();
        let mut sink = Vec::new();
        let err = run_padding_schedule_with_sleeper(
            &mut &payload[..],
            &mut sink,
            false,
            0,
            &[turn],
            &no_op_sleeper,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("invalid padding record length: 8388609"), "got {err}");
    }
}
