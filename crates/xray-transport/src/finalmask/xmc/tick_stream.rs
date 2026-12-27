//! # XMC 20 Hz 数据整形（对应 Go `xmc/packet_stream.go`）
//!
//! 握手与启动 padding 之后，代理字节流按 Minecraft 20 Hz tick 节拍发送：代理
//! `Write` 进入有界队列（4 MiB，队列满时对上游施加背压），每 50 ms 一个 tick
//! 把排队数据切成 ≤24 KiB 的 custom payload 包（数据通道）并追加一个 1 字节
//! padding 帧（padding 通道），整批一次加密写出；空闲连接也保持每 tick 一帧，
//! 维持真实客户端的 20 Hz 形状。服务端每 15 s 额外发 configuration Keep Alive。
//!
//! 读侧按协商版本的 configuration 包 id 解析：数据通道 payload 交给上游；客户端
//! 回应服务端 Keep Alive / Ping（4 字节大端 Int）/ Cookie Request，遇到 Disconnect
//! 报错；其余 configuration 闲聊包（registry/tags/…）跳过，服务端只取数据通道。

use std::{io, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
};

use super::{cfb8::Cfb8Enc, protocol, protocol_table::ConfigurationPacketIds};

/// 单个 custom payload 数据包承载的代理字节上限（与 Go `maxPacketData` 一致）。
pub(super) const MAX_PACKET_DATA: usize = 24 * 1024;
/// 排队代理数据上限（Go `maxQueuedData`）：队列满时写侧阻塞形成背压。
pub(super) const MAX_QUEUED_DATA: usize = 4 * 1024 * 1024;
/// 一个游戏 tick（20 Hz）。
pub(super) const TICK_INTERVAL: Duration = Duration::from_millis(50);
/// 每个 tick 至少写 1 字节 padding，保持双向空闲连接也有 20 Hz 节拍。
const TICK_PADDING_SIZE: usize = 1;
/// 服务端 Keep Alive 周期（Go `keepAlivePeriod`）。
pub(super) const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);
/// 编码泵 → tick 写任务的队列深度（字节有界由 tick 写任务的 `pending` 保证）。
pub(super) const DATA_QUEUE_CHUNKS: usize = 4;
/// 控制帧队列深度（Keep Alive / Pong / Cookie Response，均立即写出）。
pub(super) const CTRL_QUEUE_CHUNKS: usize = 8;

/// 编码完整 Minecraft packet（VarInt 总长 + VarInt ID + payload）。
pub(super) fn encode_packet(packet_id: i32, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(payload.len() + 10);
    protocol::write_packet(&mut buf, packet_id, payload)?;
    Ok(buf)
}

/// 编码 custom payload 包：channel String 前缀 + 裸数据（对应 Go `RestBytes`）。
pub(super) fn encode_custom_payload(
    packet_id: i32,
    channel: &str,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(payload.len() + channel.len() + 5);
    protocol::write_string(&mut body, channel)?;
    body.extend_from_slice(payload);
    encode_packet(packet_id, &body)
}

fn local_custom_payload_id(ids: ConfigurationPacketIds, is_client: bool) -> i32 {
    if is_client { ids.serverbound_custom_payload } else { ids.clientbound_custom_payload }
}

fn remote_custom_payload_id(ids: ConfigurationPacketIds, is_client: bool) -> i32 {
    if is_client { ids.clientbound_custom_payload } else { ids.serverbound_custom_payload }
}

/// 加密并写出一个完整明文批次（一整 tick 或一个控制帧）。
///
/// `compression=true`（Set Compression 协商后）时先给批内每个完整包套
/// Data Length=0 的 compression framing，再整体加密（写侧永不压缩）。
async fn write_encrypted_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    enc: &mut Cfb8Enc,
    batch: Vec<u8>,
    compression: bool,
) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut batch =
        if compression { super::compression::compress_plain_frames(&batch)? } else { batch };
    enc.encrypt(&mut batch);
    writer.write_all(&batch).await?;
    writer.flush().await
}

fn encode_tick_batch(
    pending: &[u8],
    local_id: i32,
    data_channel: &str,
    padding_channel: &str,
) -> io::Result<Vec<u8>> {
    let mut batch = Vec::with_capacity(pending.len() + 128);
    for chunk in pending.chunks(MAX_PACKET_DATA) {
        batch.extend_from_slice(&encode_custom_payload(local_id, data_channel, chunk)?);
    }
    let padding = [0u8; TICK_PADDING_SIZE];
    batch.extend_from_slice(&encode_custom_payload(local_id, padding_channel, &padding)?);
    Ok(batch)
}

fn encode_data_batch(pending: &[u8], local_id: i32, data_channel: &str) -> io::Result<Vec<u8>> {
    let mut batch = Vec::with_capacity(pending.len() + 64);
    for chunk in pending.chunks(MAX_PACKET_DATA) {
        batch.extend_from_slice(&encode_custom_payload(local_id, data_channel, chunk)?);
    }
    Ok(batch)
}

/// tick 写任务：拥有加密写半，每 50 ms 发一个 tick 批次，控制帧立即写。
///
/// `input_closed` 表示代理写端已 EOF（半关闭）：先按 Go `Close` → `Flush`
/// 语义把排队数据立即刷出（最多等 1 s）并关闭写半，读侧继续直到对端 EOF。
/// `stop` 表示整条连接终止（对端关闭/读侧失败）。
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_tick_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut enc: Cfb8Enc,
    compression: bool,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    mut ctrl_rx: mpsc::Receiver<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
    mut input_closed: watch::Receiver<bool>,
    is_client: bool,
    ids: ConfigurationPacketIds,
    data_channel: String,
    padding_channel: String,
) -> bool {
    // bd 7negh：50ms tick 节拍是 xmc 稳态吞吐的一阶乘数——Windows 缺省 15.6ms
    // 定时器合并把 interval 抖成 50/62.5/75ms（实测 p95 107.7 vs Go 0.78ms 级，
    // tokio#5021）。连接存活期持守卫（进程 refcount，非 Windows no-op），任务
    // 任一路径退出即由 Drop 恢复原分辨率。
    let _timer_resolution = crate::timer_resolution::TimerResolutionGuard::acquire();
    let local_id = local_custom_payload_id(ids, is_client);
    #[allow(
        clippy::disallowed_methods,
        reason = "tick 调度锚点必须是 tokio::time::Instant 才能与 start_paused 虚拟钟对齐（compat::clock 只出 std Instant 面，本 crate 无 ctx.clock 注入面）；单点：interval_at(now + 50ms)"
    )]
    let first_tick = tokio::time::Instant::now() + TICK_INTERVAL;
    let mut ticker = tokio::time::interval_at(first_tick, TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut pending: Vec<u8> = Vec::new();
    let mut data_open = true;
    let mut ctrl_open = true;
    let mut write_failed = false;

    loop {
        if *stop.borrow() || (!data_open && !ctrl_open) {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = input_closed.changed() => break,
            _ = ticker.tick() => {
                let data = std::mem::take(&mut pending);
                match encode_tick_batch(&data, local_id, &data_channel, &padding_channel) {
                    Ok(batch) => {
                        if write_encrypted_batch(&mut writer, &mut enc, batch, compression)
                            .await
                            .is_err()
                        {
                            write_failed = true;
                            break;
                        }
                    },
                    Err(_) => {
                        write_failed = true;
                        break;
                    },
                }
            },
            r = data_rx.recv(), if data_open && pending.len() < MAX_QUEUED_DATA => {
                match r {
                    Some(chunk) => pending.extend_from_slice(&chunk),
                    None => data_open = false,
                }
            },
            r = ctrl_rx.recv(), if ctrl_open => {
                match r {
                    Some(pkt) => {
                        if write_encrypted_batch(&mut writer, &mut enc, pkt, compression)
                            .await
                            .is_err()
                        {
                            write_failed = true;
                            break;
                        }
                    },
                    None => ctrl_open = false,
                }
            },
        }
    }

    if !write_failed {
        // 半关闭或退出时把队列里与 pending 的数据立即刷出（同 Go Close → Flush，
        // 不再追加 padding 帧）；通道容量有界，最多再追加一个队列容量的字节。
        while let Ok(chunk) = data_rx.try_recv() {
            pending.extend_from_slice(&chunk);
        }
        if !pending.is_empty() {
            if let Ok(batch) = encode_data_batch(&pending, local_id, &data_channel) {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    write_encrypted_batch(&mut writer, &mut enc, batch, compression),
                )
                .await;
            }
        }
    }
    let _ = writer.shutdown().await;
    write_failed || *stop.borrow()
}

/// 代理 pipe → 数据队列：读出 ≤24 KiB 分块交给 tick 写任务（队列满即阻塞读）。
pub(super) async fn run_encode_pump<R: AsyncRead + Unpin>(
    mut pipe_r: R,
    tx: mpsc::Sender<Vec<u8>>,
) {
    let mut buf = vec![0u8; MAX_PACKET_DATA];
    loop {
        match pipe_r.read(&mut buf).await {
            Ok(0) => break,
            Err(e) => {
                // 桥数据腿死亡 = xmc 隧道功能失效，一次性留痕（循环随即终止，
                // 无刷屏面）；DEBUG 在生产默认 warn 门下不可见（bd u0pe2 ①）。
                crate::hot_log!(
                    tracing::Level::WARN,
                    "error={e} xmc bridge proxy-side read failed"
                );
                break;
            },
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            },
        }
    }
}

/// 解密读循环：数据通道 payload → pipe；客户端回应 Keep Alive / Ping / Cookie，
/// Disconnect 终止；服务端只读数据通道，其余 configuration 闲聊一律跳过。
pub(super) async fn run_read_loop<R, W>(
    mut reader: R,
    mut pipe_w: W,
    ctrl_tx: mpsc::Sender<Vec<u8>>,
    is_client: bool,
    ids: ConfigurationPacketIds,
    data_channel: String,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let remote_id = remote_custom_payload_id(ids, is_client);
    loop {
        let (packet_id, data) = match super::conn::read_packet_async(&mut reader).await {
            Ok(v) => v,
            Err(e) => {
                crate::hot_log!(tracing::Level::WARN, "error={e} xmc packet stream read failed");
                break;
            },
        };

        if packet_id == remote_id {
            let mut cursor = io::Cursor::new(&data);
            let Ok(channel) = protocol::read_string(&mut cursor) else {
                crate::hot_log!(
                    tracing::Level::WARN,
                    "xmc packet stream read failed: bad custom payload channel"
                );
                break;
            };
            if channel != data_channel {
                continue;
            }
            let pos = cursor.position() as usize;
            if pos >= data.len() {
                continue;
            }
            if pipe_w.write_all(&data[pos..]).await.is_err() {
                break;
            }
            continue;
        }

        // 其余是 configuration 闲聊：客户端回应 vanilla 会回应的，服务端全跳过。
        if !is_client {
            continue;
        }
        if packet_id == ids.clientbound_keep_alive {
            // Keep Alive 的 id 是 8 字节大端 Long；短包按协议错误结束读循环。
            if data.len() < 8 {
                crate::hot_log!(
                    tracing::Level::WARN,
                    "len={} xmc packet stream read failed: short keep-alive",
                    data.len()
                );
                break;
            }
            let Ok(pkt) = encode_packet(ids.serverbound_keep_alive, &data[..8]) else { break };
            if ctrl_tx.send(pkt).await.is_err() {
                break;
            }
        } else if packet_id == ids.clientbound_ping {
            // Ping/Pong 的 id 是 4 字节大端 Int（不是 VarInt）。
            if data.len() < 4 {
                crate::hot_log!(
                    tracing::Level::WARN,
                    "len={} xmc packet stream read failed: short ping",
                    data.len()
                );
                break;
            }
            let Ok(pkt) = encode_packet(ids.serverbound_pong, &data[..4]) else { break };
            if ctrl_tx.send(pkt).await.is_err() {
                break;
            }
        } else if packet_id == ids.clientbound_cookie_request {
            let mut cursor = io::Cursor::new(&data);
            let Ok(key) = protocol::read_string(&mut cursor) else {
                crate::hot_log!(
                    tracing::Level::WARN,
                    "xmc packet stream read failed: bad cookie request"
                );
                break;
            };
            let mut payload = Vec::new();
            if protocol::write_string(&mut payload, &key).is_err()
                || protocol::write_bool(&mut payload, false).is_err()
            {
                break;
            }
            let Ok(pkt) = encode_packet(ids.serverbound_cookie_response, &payload) else { break };
            if ctrl_tx.send(pkt).await.is_err() {
                break;
            }
        } else if packet_id == ids.clientbound_disconnect {
            let mut cursor = io::Cursor::new(&data);
            let reason = protocol::read_string(&mut cursor).unwrap_or_default();
            crate::hot_log!(tracing::Level::WARN, "reason={reason:?} xmc minecraft disconnected");
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll},
    };

    use super::*;
    use crate::finalmask::xmc::{
        cfb8::Cfb8Dec,
        channels::{DEFAULT_DATA_CHANNEL, DEFAULT_PADDING_CHANNEL},
        protocol_table::CONFIGURATION_PACKET_IDS_121,
    };

    const KEY: [u8; 16] = [0x11; 16];

    #[derive(Clone, Default)]
    struct RecordingWriter {
        batches: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl RecordingWriter {
        fn snapshot(&self) -> Vec<Vec<u8>> {
            self.batches.lock().expect("lock").clone()
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.batches.lock().expect("lock").push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn decrypt_packets(batch: &[u8], dec: &mut Cfb8Dec) -> Vec<(i32, Vec<u8>)> {
        let mut plain = batch.to_vec();
        dec.decrypt(&mut plain);
        let mut cursor = io::Cursor::new(plain.as_slice());
        let mut packets = Vec::new();
        while (cursor.position() as usize) < plain.len() {
            let (id, data) = protocol::read_packet(&mut cursor).expect("complete tick packets");
            packets.push((id, data));
        }
        packets
    }

    fn decrypt_batches(batches: &[Vec<u8>]) -> Vec<(i32, Vec<u8>)> {
        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        batches.iter().flat_map(|batch| decrypt_packets(batch, &mut dec)).collect()
    }

    fn parse_channel(data: &[u8]) -> (String, Vec<u8>) {
        let mut cursor = io::Cursor::new(data);
        let channel = protocol::read_string(&mut cursor).expect("channel");
        let pos = cursor.position() as usize;
        (channel, data[pos..].to_vec())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_ticks_keep_20hz_cadence_on_padding_channel() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_input_tx, input_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            false,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            true,
            ids,
            DEFAULT_DATA_CHANNEL.into(),
            DEFAULT_PADDING_CHANNEL.into(),
        ));
        // 先让 writer 注册 ticker（interval_at 相对首次 poll 的 now）。
        tokio::task::yield_now().await;

        for _ in 0..3 {
            tokio::time::advance(TICK_INTERVAL).await;
            tokio::task::yield_now().await;
        }
        drop(data_tx);
        drop(ctrl_tx);
        let _ = stop_tx.send(true);
        task.await.expect("writer task");

        let batches = recorded.snapshot();
        assert_eq!(batches.len(), 3, "three 50ms ticks in 150ms");
        let packets = decrypt_batches(&batches);
        assert_eq!(packets.len(), batches.len(), "one idle padding packet per tick");
        for (id, data) in packets {
            assert_eq!(id, ids.serverbound_custom_payload);
            let (channel, payload) = parse_channel(&data);
            assert_eq!(channel, DEFAULT_PADDING_CHANNEL);
            assert_eq!(payload, vec![0u8; TICK_PADDING_SIZE]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queued_data_rides_one_tick_batch_with_padding() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_input_tx, input_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            false,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            true,
            ids,
            DEFAULT_DATA_CHANNEL.into(),
            DEFAULT_PADDING_CHANNEL.into(),
        ));
        tokio::task::yield_now().await;

        let payload: Vec<u8> = (0..(MAX_PACKET_DATA + 10_000)).map(|i| (i % 251) as u8).collect();
        for chunk in payload.chunks(MAX_PACKET_DATA) {
            data_tx.send(chunk.to_vec()).await.expect("queue");
        }
        tokio::task::yield_now().await;
        tokio::time::advance(TICK_INTERVAL).await;
        tokio::task::yield_now().await;
        drop(data_tx);
        drop(ctrl_tx);
        let _ = stop_tx.send(true);
        task.await.expect("writer task");

        let batches = recorded.snapshot();
        assert!(!batches.is_empty());
        let mut got = Vec::new();
        let mut data_packets = 0;
        let mut padding_frames = 0;
        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        for batch in &batches {
            for (id, data) in decrypt_packets(batch, &mut dec) {
                assert_eq!(id, ids.serverbound_custom_payload);
                let (channel, body) = parse_channel(&data);
                if channel == DEFAULT_DATA_CHANNEL {
                    data_packets += 1;
                    got.extend_from_slice(&body);
                } else if channel == DEFAULT_PADDING_CHANNEL {
                    padding_frames += 1;
                } else {
                    panic!("unexpected channel {channel:?}");
                }
            }
        }
        assert_eq!(got, payload);
        let want_packets = payload.len().div_ceil(MAX_PACKET_DATA);
        // 数据可能跨多个 tick（每 tick 只取已排队部分），但总量与分包数精确。
        assert_eq!(data_packets, want_packets);
        assert!(padding_frames >= 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_flushes_pending_data_without_waiting_for_tick() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (_ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_input_tx, input_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            false,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            true,
            ids,
            "myxmc:stream".into(),
            "myxmc:noise".into(),
        ));
        data_tx.send(b"flush me".to_vec()).await.expect("queue");
        tokio::task::yield_now().await;
        let _ = stop_tx.send(true);
        task.await.expect("writer task");

        let mut got = Vec::new();
        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        for batch in recorded.snapshot() {
            for (id, data) in decrypt_packets(&batch, &mut dec) {
                assert_eq!(id, ids.serverbound_custom_payload);
                let (channel, body) = parse_channel(&data);
                assert_eq!(channel, "myxmc:stream");
                got.extend_from_slice(&body);
            }
        }
        assert_eq!(got, b"flush me");
    }

    #[tokio::test]
    async fn read_loop_delivers_data_and_answers_client_chatter() {
        let ids = CONFIGURATION_PACKET_IDS_121;
        let mut wire = Vec::new();
        // 数据通道 payload
        wire.extend_from_slice(
            &encode_custom_payload(ids.clientbound_custom_payload, DEFAULT_DATA_CHANNEL, b"hello")
                .expect("encode"),
        );
        // 非数据通道跳过
        wire.extend_from_slice(
            &encode_custom_payload(ids.clientbound_custom_payload, DEFAULT_PADDING_CHANNEL, &[0])
                .expect("encode"),
        );
        // 空数据 payload 跳过
        wire.extend_from_slice(
            &encode_custom_payload(ids.clientbound_custom_payload, DEFAULT_DATA_CHANNEL, &[])
                .expect("encode"),
        );
        // Keep Alive id=42
        wire.extend_from_slice(
            &encode_packet(ids.clientbound_keep_alive, &42i64.to_be_bytes()).expect("ka"),
        );
        // Ping id=0x01020304（4 字节大端 Int）
        wire.extend_from_slice(
            &encode_packet(ids.clientbound_ping, &0x0102_0304i32.to_be_bytes()).expect("ping"),
        );
        // Cookie request
        let mut cookie = Vec::new();
        protocol::write_string(&mut cookie, "test:cookie").expect("cookie");
        wire.extend_from_slice(
            &encode_packet(ids.clientbound_cookie_request, &cookie).expect("cookie packet"),
        );

        let (mut pipe_w, mut pipe_r) = tokio::io::duplex(1024);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let mut reader: &[u8] = &wire;
        run_read_loop(&mut reader, &mut pipe_w, ctrl_tx, true, ids, DEFAULT_DATA_CHANNEL.into())
            .await;
        drop(pipe_w);
        let mut got = Vec::new();
        pipe_r.read_to_end(&mut got).await.expect("pipe read");
        assert_eq!(got, b"hello");

        let mut controls = Vec::new();
        while let Ok(pkt) = ctrl_rx.try_recv() {
            let mut cursor = io::Cursor::new(&pkt);
            controls.push(protocol::read_packet(&mut cursor).expect("control packet"));
        }
        assert_eq!(controls.len(), 3);
        assert_eq!(controls[0].0, ids.serverbound_keep_alive);
        assert_eq!(controls[0].1, 42i64.to_be_bytes());
        assert_eq!(controls[1].0, ids.serverbound_pong);
        assert_eq!(controls[1].1, 0x0102_0304i32.to_be_bytes());
        assert_eq!(controls[2].0, ids.serverbound_cookie_response);
        let mut cursor = io::Cursor::new(&controls[2].1);
        let key = protocol::read_string(&mut cursor).expect("key");
        assert_eq!(key, "test:cookie");
        assert!(!protocol::read_bool(&mut cursor).expect("bool"));
    }

    #[tokio::test]
    async fn read_loop_server_skips_chatter_and_reports_disconnect() {
        let ids = CONFIGURATION_PACKET_IDS_121;
        let mut wire = Vec::new();
        wire.extend_from_slice(
            &encode_custom_payload(ids.serverbound_custom_payload, DEFAULT_DATA_CHANNEL, b"tunnel")
                .expect("encode"),
        );
        wire.extend_from_slice(
            &encode_packet(ids.clientbound_keep_alive, &1i64.to_be_bytes()).expect("ka"),
        );
        let (mut pipe_w, mut pipe_r) = tokio::io::duplex(1024);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let mut reader: &[u8] = &wire;
        run_read_loop(&mut reader, &mut pipe_w, ctrl_tx, false, ids, DEFAULT_DATA_CHANNEL.into())
            .await;
        drop(pipe_w);
        let mut got = Vec::new();
        pipe_r.read_to_end(&mut got).await.expect("pipe read");
        assert_eq!(got, b"tunnel");
        assert!(ctrl_rx.try_recv().is_err(), "server never answers client chatter");

        // Disconnect 终止读循环。
        let mut reason = Vec::new();
        protocol::write_string(&mut reason, "kicked").expect("reason");
        let wire = encode_packet(ids.clientbound_disconnect, &reason).expect("disc");
        let (mut pipe_w, _pipe_r) = tokio::io::duplex(1024);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let mut reader: &[u8] = &wire;
        run_read_loop(&mut reader, &mut pipe_w, ctrl_tx, true, ids, DEFAULT_DATA_CHANNEL.into())
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn control_frames_are_written_immediately_encrypted() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_input_tx, input_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            false,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            false,
            ids,
            DEFAULT_DATA_CHANNEL.into(),
            DEFAULT_PADDING_CHANNEL.into(),
        ));
        tokio::task::yield_now().await;
        ctrl_tx
            .send(
                encode_packet(ids.clientbound_keep_alive, &7i64.to_be_bytes()).expect("keepalive"),
            )
            .await
            .expect("ctrl queue");
        tokio::task::yield_now().await;
        let _ = stop_tx.send(true);
        drop(data_tx);
        let _ = task.await.expect("writer task");

        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        let batches = recorded.snapshot();
        assert_eq!(batches.len(), 1, "control frame written immediately in its own batch");
        let packets = decrypt_packets(&batches[0], &mut dec);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].0, ids.clientbound_keep_alive);
        assert_eq!(packets[0].1, 7i64.to_be_bytes());
    }

    /// Set Compression 协商后写侧永不压缩：批内每个包都带 Data Length=0 的
    /// compression framing，加密后仍可还原出与明文相同的 tick 包。
    #[tokio::test(start_paused = true)]
    async fn compressed_tick_batches_use_zero_data_length_framing() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (_input_tx, input_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            true,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            true,
            ids,
            DEFAULT_DATA_CHANNEL.into(),
            DEFAULT_PADDING_CHANNEL.into(),
        ));
        tokio::task::yield_now().await;

        data_tx.send(b"compressed".to_vec()).await.expect("queue");
        tokio::time::advance(TICK_INTERVAL).await;
        tokio::task::yield_now().await;
        drop(data_tx);
        drop(ctrl_tx);
        let _ = stop_tx.send(true);
        task.await.expect("writer task");

        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        let mut got = Vec::new();
        let mut saw_padding = false;
        for batch in recorded.snapshot() {
            for (id, data) in decrypt_compressed_packets(&batch, &mut dec) {
                assert_eq!(id, ids.serverbound_custom_payload);
                let (channel, body) = parse_channel(&data);
                if channel == DEFAULT_DATA_CHANNEL {
                    got.extend_from_slice(&body);
                } else {
                    assert_eq!(channel, DEFAULT_PADDING_CHANNEL);
                    saw_padding = true;
                }
            }
        }
        assert_eq!(got, b"compressed");
        assert!(saw_padding, "every tick still carries the padding frame");
    }

    /// 读侧经 CompressionReader 解析协商后的入站帧：未压缩（Data Length=0）与
    /// zlib 压缩（Data Length>0）两种数据包都必须送进 pipe。
    #[tokio::test]
    async fn compressed_reader_loop_decodes_both_framed_variants() {
        let ids = CONFIGURATION_PACKET_IDS_121;
        let plain_zlib =
            encode_custom_payload(ids.clientbound_custom_payload, DEFAULT_DATA_CHANNEL, b"hello")
                .expect("encode");
        let mut wire = compress_zlib_frame(&plain_zlib);
        let plain_raw =
            encode_custom_payload(ids.clientbound_custom_payload, DEFAULT_DATA_CHANNEL, b"-world")
                .expect("encode");
        wire.extend_from_slice(
            &super::super::compression::compress_plain_frames(&plain_raw).expect("frame"),
        );

        let (mut pipe_w, mut pipe_r) = tokio::io::duplex(1024);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let mut reader = super::super::compression::CompressionReader::new(wire.as_slice());
        run_read_loop(&mut reader, &mut pipe_w, ctrl_tx, true, ids, DEFAULT_DATA_CHANNEL.into())
            .await;
        drop(pipe_w);
        let mut got = Vec::new();
        pipe_r.read_to_end(&mut got).await.expect("pipe read");
        assert_eq!(got, b"hello-world");
    }

    /// 测试侧把单个普通帧编码成 zlib 压缩后的协商帧（Data Length>0）。
    fn compress_zlib_frame(plain_frame: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut cursor = io::Cursor::new(plain_frame);
        let body_len = protocol::read_varint(&mut cursor).expect("body length") as usize;
        let body = &plain_frame[cursor.position() as usize..cursor.position() as usize + body_len];
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(body).expect("zlib write");
        let zipped = encoder.finish().expect("zlib finish");
        let mut data_length = Vec::new();
        protocol::write_varint(&mut data_length, body.len() as i32).expect("data length");
        let mut out = Vec::new();
        protocol::write_varint(&mut out, (data_length.len() + zipped.len()) as i32)
            .expect("packet length");
        out.extend_from_slice(&data_length);
        out.extend_from_slice(&zipped);
        out
    }

    /// 解密并解析写侧发出的协商帧，断言每帧 Data Length=0 且还原出明文包。
    fn decrypt_compressed_packets(batch: &[u8], dec: &mut Cfb8Dec) -> Vec<(i32, Vec<u8>)> {
        let mut plain = batch.to_vec();
        dec.decrypt(&mut plain);
        let mut cursor = io::Cursor::new(plain.as_slice());
        let mut packets = Vec::new();
        while (cursor.position() as usize) < plain.len() {
            let packet_length = protocol::read_varint(&mut cursor).expect("packet length");
            let data_length = protocol::read_varint(&mut cursor).expect("data length");
            assert_eq!(data_length, 0, "writer must never compress");
            let data_len_size = protocol::varint_size(data_length) as i32;
            let body_length = packet_length - data_len_size;
            let mut body = vec![0u8; body_length as usize];
            std::io::Read::read_exact(&mut cursor, &mut body).expect("frame body");
            let mut body_cursor = io::Cursor::new(body.as_slice());
            let packet_id = protocol::read_varint(&mut body_cursor).expect("packet id");
            let data = body[body_cursor.position() as usize..].to_vec();
            packets.push((packet_id, data));
        }
        packets
    }

    #[tokio::test(start_paused = true)]
    async fn input_close_flushes_data_without_stopping_read_side() {
        let writer = RecordingWriter::default();
        let recorded = writer.clone();
        let (data_tx, data_rx) = mpsc::channel(DATA_QUEUE_CHUNKS);
        let (_ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let (input_tx, input_rx) = watch::channel(false);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let ids = CONFIGURATION_PACKET_IDS_121;
        let task = tokio::spawn(run_tick_writer(
            writer,
            Cfb8Enc::new(&KEY, &KEY),
            false,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            true,
            ids,
            DEFAULT_DATA_CHANNEL.into(),
            DEFAULT_PADDING_CHANNEL.into(),
        ));
        tokio::task::yield_now().await;
        data_tx.send(b"half-close".to_vec()).await.expect("queue");
        let _ = input_tx.send(true);
        let stop_others = task.await.expect("writer task");
        assert!(!stop_others, "input EOF must not stop the read side");

        let mut dec = Cfb8Dec::new(&KEY, &KEY);
        let mut got = Vec::new();
        for batch in recorded.snapshot() {
            for (id, data) in decrypt_packets(&batch, &mut dec) {
                assert_eq!(id, ids.serverbound_custom_payload);
                let (channel, body) = parse_channel(&data);
                assert_eq!(channel, DEFAULT_DATA_CHANNEL);
                got.extend_from_slice(&body);
            }
        }
        assert_eq!(got, b"half-close");
    }
}
