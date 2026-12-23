//! # Salamander Gecko 子模式（QUIC 长头部分片重组）
//!
//! 对应 Go `transport/internet/finalmask/salamander/gecko.go` + `conn.go` 的 Gecko 部分。
//!
//! ## 原理
//!
//! 在 Salamander BLAKE2b-256 XOR 混淆之上，把 QUIC 长头包（首字节 `0x80` 位 set）
//! 拆成 2-8 个分片，每个分片加 Gecko frame header 后再 Salamander 加密发出。
//! 接收端按 `(src_addr, msg_id)` 重组，全部分片到齐后还原原始 QUIC 包。
//! QUIC 短头包透传。
//!
//! ## 内存限制
//!
//! - 全局 reassembly 表上限 4096 条，retained 预算 8 MiB（条目/字节双 cap）
//! - 每个 source 地址上限 8 条；单条 TTL 8s，GC ticker 4s
//! - 单条重组包 ≤ 4096；单片 payload ≤ 2048（整包上限 ÷ 分片下限）
//! - 超限帧在建条目前丢弃：不分片、不复制、不占字节

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use skeleton_infra::fx::Spawned;
use xray_frame::scope::ComponentScope;

use super::{UDP_SIZE, UdpIo, Udpmask, salamander::SalamanderObfuscator};

/// Gecko frame header 标志位（首字节高 bit set = 分片帧）。
const GECKO_FLAG_FRAGMENT: u8 = 0x80;
/// Gecko frame header 固定长度（5 字节：flag + msgID + chunkIdx/total + padLen u16）。
const GECKO_HEADER_SIZE: usize = 5;
/// 单 source 地址最大 reassembly 条目数。
const GECKO_MAX_PER_SOURCE: usize = 8;
/// 全局最大 reassembly 条目数（超限时 LRU 驱逐）。
const GECKO_MAX_REASSEMBLY: usize = 4096;
/// reassembly 缓冲区大小。
const GECKO_BUFFER_SIZE: usize = 2048;
/// 单条重组整包字节上限（= 接收缓冲 `UDP_SIZE`，Go `finalmask.UDPSize`）。
const GECKO_MAX_REASSEMBLED: usize = UDP_SIZE;
/// 单分片 payload 上限（整包上限 / 分片数下限：分片 ≥ 2 ⇒ 单片 ≤ 整包一半）。
const GECKO_MAX_CHUNK_PAYLOAD: usize = GECKO_MAX_REASSEMBLED / GECKO_MIN_FRAGMENT_CHUNKS;
/// 全局 retained 字节预算（条目上限 × 每包上限 = 文档承诺的 8 MiB 界）。
const GECKO_MAX_RETAINED_BYTES: usize = GECKO_MAX_REASSEMBLY * GECKO_BUFFER_SIZE;
/// 收发 scratch 池自留容量上界：超过即丢弃（不常驻异常大包留下的缓冲）。
const SCRATCH_CAPACITY_LIMIT: usize = UDP_SIZE + SM_SALT_LEN;
/// 单条 reassembly 默认最小包大小。
const GECKO_DEFAULT_MIN_PACKET: u32 = 512;
/// 单条 reassembly 默认最大包大小。
const GECKO_DEFAULT_MAX_PACKET: u32 = 1200;
/// reassembly TTL（超时丢弃）。
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
/// GC ticker 周期。
const GECKO_GC_INTERVAL: Duration = Duration::from_secs(4);
/// 分片块数下限。
const GECKO_MIN_FRAGMENT_CHUNKS: usize = 2;
/// 分片块数上限。
const GECKO_MAX_FRAGMENT_CHUNKS: usize = 8;
/// Salamander salt 长度。
const SM_SALT_LEN: usize = 8;

/// Gecko frame header（对应 Go `frameHeader`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub pad_len: u16,
    pub msg_id: u8,
    pub chunk_idx: u8,
    pub total_chunks: u8,
}

/// 编码 frame 到 `out`（对应 Go `encodeFrame`）。
///
/// `out` 长度必须 ≥ `GECKO_HEADER_SIZE + pad_len + payload.len()`。
///
/// # Errors
/// - `InvalidData`：`total_chunks` 不在 `[2, 8]`，或 `chunk_idx >= total_chunks`，或 `out` 过短。
pub fn encode_frame(h: &FrameHeader, payload: &[u8], out: &mut [u8]) -> io::Result<usize> {
    if h.total_chunks < GECKO_MIN_FRAGMENT_CHUNKS as u8
        || h.total_chunks > GECKO_MAX_FRAGMENT_CHUNKS as u8
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gecko: total_chunks out of range [2, 8]",
        ));
    }
    if h.chunk_idx >= h.total_chunks {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: chunk_idx >= total_chunks"));
    }
    let needed = GECKO_HEADER_SIZE + h.pad_len as usize + payload.len();
    if out.len() < needed {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: out buffer truncated"));
    }
    out[0] = GECKO_FLAG_FRAGMENT;
    out[1] = h.msg_id;
    out[2] = (h.chunk_idx << 4) | (h.total_chunks & 0x0F);
    out[3..5].copy_from_slice(&h.pad_len.to_be_bytes());
    // 填充随机 padding
    rand::rng().fill_bytes(&mut out[GECKO_HEADER_SIZE..GECKO_HEADER_SIZE + h.pad_len as usize]);
    out[GECKO_HEADER_SIZE + h.pad_len as usize..needed].copy_from_slice(payload);
    Ok(needed)
}

/// 解码 frame，返回 `(header, payload_start, payload_len)`（对应 Go `decodeFrame`）。
///
/// payload 是 `in[payload_start..payload_start + payload_len]`。
///
/// # Errors
/// - `InvalidData`：长度不足、flag 位未 set、字段越界。
pub fn decode_frame(input: &[u8]) -> io::Result<(FrameHeader, usize, usize)> {
    if input.len() < GECKO_HEADER_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: frame truncated"));
    }
    if input[0] & GECKO_FLAG_FRAGMENT == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: not a fragment frame"));
    }
    let h = FrameHeader {
        msg_id: input[1],
        chunk_idx: input[2] >> 4,
        total_chunks: input[2] & 0x0F,
        pad_len: u16::from_be_bytes([input[3], input[4]]),
    };
    if h.total_chunks < GECKO_MIN_FRAGMENT_CHUNKS as u8
        || h.total_chunks > GECKO_MAX_FRAGMENT_CHUNKS as u8
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gecko: total_chunks out of range [2, 8]",
        ));
    }
    if h.chunk_idx >= h.total_chunks {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: chunk_idx >= total_chunks"));
    }
    let payload_start = GECKO_HEADER_SIZE + h.pad_len as usize;
    if payload_start > input.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gecko: padding exceeds frame"));
    }
    Ok((h, payload_start, input.len()))
}

/// Gecko 配置（对应 Go `salamander.GckoConfig`）。
#[derive(Debug, Clone, Default)]
pub struct GeckoConfig {
    /// PSK（password），最少 4 字节。
    pub password: String,
    /// 目标最小包大小（0 = 默认 512）。
    pub min_packet_size: u32,
    /// 目标最大包大小（0 = 默认 1200）。
    pub max_packet_size: u32,
}

/// reassembly 表 key（对应 Go `reassemblyKey`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReassemblyKey {
    addr: String,
    msg_id: u8,
}

/// reassembly 表项（对应 Go `reassemblyEntry`）。
struct ReassemblyEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    /// 已存分片 payload 总字节（单条聚合上限判定 + 全局账面扣减）。
    bytes: usize,
    deadline: Instant,
    /// 驱逐堆代际号：同一 key 被删后重插，旧堆项 seq 对不上即失效。
    seq: u64,
}

/// 驱逐堆项。`seq` 严格单调且 deadline = 插入时刻 + TTL ⇒ seq 最小 = 到期最早
/// （对应 Go `evictOldestLocked` 的 min deadline，但堆顶 O(log n) 而非全表 O(n) 扫）。
struct EvictItem {
    seq: u64,
    key: ReassemblyKey,
}

impl PartialEq for EvictItem {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq
    }
}

impl Eq for EvictItem {}

impl PartialOrd for EvictItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EvictItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.seq.cmp(&other.seq)
    }
}

/// GeckoConn 共享状态（GC task 与 conn 共享）。
#[derive(Default)]
struct GeckoState {
    reassembly: HashMap<ReassemblyKey, ReassemblyEntry>,
    per_source: HashMap<String, usize>,
    /// 全表已存 payload 字节（新建/完成/驱逐/过期同步增减）。
    retained_bytes: usize,
    /// 按插入序的驱逐堆（`Reverse` ⇒ 堆顶最早插入）；旧代际项由代际校验跳过。
    evict: BinaryHeap<Reverse<EvictItem>>,
    next_seq: u64,
}

impl GeckoState {
    /// 清掉堆顶已被删除/覆盖的旧代际项（GC 顺手做，堆不随正常流量增长）。
    fn prune_evict_heap(&mut self) {
        while let Some(Reverse(item)) = self.evict.peek() {
            let live = self.reassembly.get(&item.key).is_some_and(|e| e.seq == item.seq);
            if live {
                break;
            }
            self.evict.pop();
        }
    }
}

/// 收发 scratch 池：各方向各用途各自一块（不同大小混在一池会因 LIFO 换位反复
/// realloc），并发调用多出即新建、不阻塞 await——缓冲所有权随调用方走，不跨 await 持锁。
#[derive(Default)]
struct ScratchPools {
    recv_wire: ScratchPool,
    recv_plain: ScratchPool,
    send_frame: ScratchPool,
    send_wire: ScratchPool,
}

#[derive(Default)]
struct ScratchPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl ScratchPool {
    /// 自留块数（一次并发调用一块，多出即新建）。
    const SLOTS: usize = 2;

    fn take(&self, len: usize) -> Vec<u8> {
        let mut buf = self.free.lock().pop().unwrap_or_default();
        // 不 memset：每次调用都会把要用的区间整体覆写（recv_from/obfuscate/
        // deobfuscate），稳态长度不变时这里只是长度调整。
        if buf.len() < len {
            buf.resize(len, 0);
        } else {
            buf.truncate(len);
        }
        buf
    }

    fn put(&self, buf: Vec<u8>) {
        if buf.capacity() > SCRATCH_CAPACITY_LIMIT {
            return;
        }
        let mut free = self.free.lock();
        if free.len() < Self::SLOTS {
            free.push(buf);
        }
    }
}

/// Gecko PacketConn 包装（对应 Go `geckoConn`）。
pub struct GeckoConn {
    inner: Box<dyn UdpIo>,
    obfs: SalamanderObfuscator,
    min_pkt: usize,
    max_pkt: usize,
    msg_id: AtomicU32,
    state: Arc<Mutex<GeckoState>>,
    gc_abort: Spawned<()>,
    /// 单条重组包字节上限（测试可注入小值验证账面）。
    max_reassembled: usize,
    /// 全局 retained 字节预算（同上）。
    retained_budget: usize,
    /// 收发 scratch 复用池（bd #232：每包不再 alloc）。
    scratch: ScratchPools,
    /// B6（bd t975）：GC task 唯一托管口（坑约束 5）。abort 走 `gc_abort`，
    /// scope 随 conn drop 兜底 abort（双保险）。
    // fx 仅经 drop glue 生效（JoinSet 兜底 abort），无显式读点——同 uot/TcpWorker 先例。
    #[allow(dead_code)]
    fx: ComponentScope,
}

impl GeckoConn {
    /// 构造 GeckoConn，启动 GC 后台 task。
    ///
    /// # Errors
    /// - `InvalidInput`：PSK 过短，或 min/max packet 非法。
    pub fn new(config: &GeckoConfig, raw: Box<dyn UdpIo>) -> io::Result<Self> {
        let obfs = SalamanderObfuscator::new(config.password.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut min_pkt = config.min_packet_size;
        let mut max_pkt = config.max_packet_size;
        if min_pkt == 0 {
            min_pkt = GECKO_DEFAULT_MIN_PACKET;
        }
        if max_pkt == 0 {
            max_pkt = GECKO_DEFAULT_MAX_PACKET;
        }
        if min_pkt == 0 || min_pkt > max_pkt || max_pkt as usize > GECKO_BUFFER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gecko: invalid min/max packet size",
            ));
        }
        let state = Arc::new(Mutex::new(GeckoState::default()));
        let fx = ComponentScope::new("xray_transport::finalmask::gecko");
        let Some(gc_abort) = spawn_gc_task(state.clone(), &fx) else {
            return Err(io::Error::other("gecko gc task spawn rejected"));
        };
        Ok(Self {
            inner: raw,
            obfs,
            min_pkt: min_pkt as usize,
            max_pkt: max_pkt as usize,
            msg_id: AtomicU32::new(0),
            state,
            gc_abort,
            max_reassembled: GECKO_MAX_REASSEMBLED,
            retained_budget: GECKO_MAX_RETAINED_BYTES,
            scratch: ScratchPools::default(),
            fx,
        })
    }

    /// 下一个 msg_id（u8 wrap-around，对应 Go `atomic.Uint32.Add(1)` 强转 u8）。
    fn next_msg_id(&self) -> u8 {
        let v = self.msg_id.fetch_add(1, Ordering::Relaxed);
        v as u8
    }

    /// 随机分片块数 `[2, 8]`（对应 Go `randomFragmentChunks`）。
    fn random_fragment_chunks() -> usize {
        rand::rng().random_range(GECKO_MIN_FRAGMENT_CHUNKS..=GECKO_MAX_FRAGMENT_CHUNKS)
    }

    /// 随机 padding 长度（对应 Go `randomPadLen`）。
    ///
    /// 使最终包大小落入 `[min_pkt, max_pkt]`，否则返回 0（不加 padding）。
    fn random_pad_len(&self, chunk_len: usize) -> usize {
        let base = SM_SALT_LEN + GECKO_HEADER_SIZE + chunk_len;
        let lo = self.min_pkt.max(base);
        if lo > self.max_pkt {
            return 0;
        }
        let extra = self.max_pkt - lo + 1;
        lo - base + rand::rng().random_range(0..extra)
    }

    /// Salamander-obfuscate 后写入 inner（对应 Go `writeObfs`）。
    ///
    /// `wire` 是调用方复用的输出 scratch（长度 ≥ `p.len() + SM_SALT_LEN`）。
    async fn write_obfs(&self, p: &[u8], addr: SocketAddr, wire: &mut [u8]) -> io::Result<usize> {
        let n = self.obfs.obfuscate(p, wire);
        if n == 0 {
            return Err(io::Error::other("gecko: obfuscate produced 0"));
        }
        self.inner.send_to(&wire[..n], addr).await
    }

    /// Salamander-deobfuscate 读取（对应 Go `readObfs`）。
    ///
    /// `wire` 是 wire 缓冲（≥ `plain.len() + SM_SALT_LEN`），`plain` 是明文输出。
    /// 过短包（< salt）丢弃继续读。
    async fn read_obfs(
        &self,
        wire: &mut [u8],
        plain: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = self.inner.recv_from(wire).await?;
            if n < SM_SALT_LEN {
                continue;
            }
            let payload_len = self.obfs.deobfuscate(&wire[..n], plain);
            if payload_len == 0 {
                continue;
            }
            return Ok((payload_len, addr));
        }
    }

    /// 分片写入 QUIC 长头包（对应 Go `writeFragmented`）。
    ///
    /// `frame`/`wire` 是调用方复用的 scratch，跨分片/跨包不再分配。
    async fn write_fragmented(
        &self,
        p: &[u8],
        addr: SocketAddr,
        frame: &mut [u8],
        wire: &mut [u8],
    ) -> io::Result<usize> {
        let chunks = Self::random_fragment_chunks();
        let chunk_size = p.len() / chunks;
        let msg_id = self.next_msg_id();
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i < chunks - 1 { start + chunk_size } else { p.len() };
            let chunk = &p[start..end];
            let pad_len = self.random_pad_len(chunk.len());
            let n = encode_frame(
                &FrameHeader {
                    pad_len: pad_len as u16,
                    msg_id,
                    chunk_idx: i as u8,
                    total_chunks: chunks as u8,
                },
                chunk,
                frame,
            )?;
            self.write_obfs(&frame[..n], addr, wire).await?;
        }
        Ok(p.len())
    }

    /// 接收并处理分片（对应 Go `acceptChunk`）。
    ///
    /// 返回 `Some(reassembled)` 当全部分片到齐，否则 `None`（继续读）。
    /// 超限帧（单片 > 2048 / 聚合 > 4096 / 全局字节预算）在复制前拒绝。
    fn accept_chunk(
        &self,
        key: &ReassemblyKey,
        h: &FrameHeader,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        // 协议上限：合法整包 ≤ UDP_SIZE 且分片 ≥ 2 ⇒ 单片 ≤ 2048。
        // 在加锁/复制之前拒绝：恶意大分片既不建条目也不占字节。
        if payload.len() > GECKO_MAX_CHUNK_PAYLOAD {
            return None;
        }
        let mut state = self.state.lock();
        // 已存在 → 校验 total 一致；不存在 → 新建（检查 cap）
        if !state.reassembly.contains_key(key) {
            if state.per_source.get(&key.addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            // 条目数与全局字节双 cap：先按插入序驱逐最旧腾位（堆顶 O(log n)），
            // 表空仍放不下则拒绝（单片 ≤ 2048 < 预算，实际不可达）。
            while state.reassembly.len() >= GECKO_MAX_REASSEMBLY
                || state.retained_bytes + payload.len() > self.retained_budget
            {
                if !evict_oldest(&mut state) {
                    return None;
                }
            }
            state.next_seq += 1;
            let seq = state.next_seq;
            state.evict.push(Reverse(EvictItem { seq, key: key.clone() }));
            state.reassembly.insert(
                key.clone(),
                ReassemblyEntry {
                    chunks: vec![None; h.total_chunks as usize],
                    received: 0,
                    total: h.total_chunks,
                    bytes: 0,
                    deadline: xray_frame::compat::clock().now_instant() + GECKO_REASSEMBLY_TTL,
                    seq,
                },
            );
            *state.per_source.entry(key.addr.clone()).or_insert(0) += 1;
        } else if state.reassembly[key].total != h.total_chunks {
            return None;
        }

        let idx = h.chunk_idx as usize;
        let entry = state.reassembly.get_mut(key).expect("entry inserted or verified present");
        let duplicate = idx >= entry.chunks.len() || entry.chunks[idx].is_some();
        if duplicate {
            return None;
        }
        if entry.bytes + payload.len() > self.max_reassembled {
            // 聚合超上限：该 msg 已被污染，整条丢弃（重传由上层 QUIC 负责）。
            drop_entry(&mut state, key);
            return None;
        }
        entry.chunks[idx] = Some(payload.to_vec());
        entry.received += 1;
        entry.bytes += payload.len();
        let complete = (entry.received as u8) == entry.total;
        let total_bytes = entry.bytes;
        state.retained_bytes += payload.len();
        if !complete {
            return None;
        }

        // 全部分片到齐 → 重组
        let mut out = Vec::with_capacity(total_bytes);
        for c in state.reassembly[key].chunks.iter().flatten() {
            out.extend_from_slice(c);
        }
        drop_entry(&mut state, key);
        Some(out)
    }
}

impl Drop for GeckoConn {
    fn drop(&mut self) {
        // GC task 持有 Arc<Mutex<GeckoState>>，GeckoConn drop 时 abort 它。
        self.gc_abort.abort();
    }
}

impl Udpmask for GeckoConfig {
    fn wrap_packet_conn_client(
        &self,
        raw: Box<dyn UdpIo>,
        _level: usize,
        _level_count: usize,
    ) -> io::Result<Box<dyn UdpIo>> {
        let conn = GeckoConn::new(self, raw)?;
        Ok(Box::new(conn))
    }

    fn wrap_packet_conn_server(
        &self,
        raw: Box<dyn UdpIo>,
        level: usize,
        level_count: usize,
    ) -> io::Result<Box<dyn UdpIo>> {
        self.wrap_packet_conn_client(raw, level, level_count)
    }
}

#[async_trait]
impl UdpIo for GeckoConn {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // frame 上界 = header + 最大 padding + 单片（≥2 分片 ⇒ 单片 ≤ 整包一半）；
        // wire 上界 = 被混淆内容 + salt。两块从池里拿、用完归还（bd #232）。
        let frame_len = GECKO_HEADER_SIZE + self.max_pkt + buf.len().div_ceil(2);
        let wire_len = buf.len().max(frame_len) + SM_SALT_LEN;
        let mut frame = self.scratch.send_frame.take(frame_len);
        let mut wire = self.scratch.send_wire.take(wire_len);
        let result = if buf[0] & 0x80 != 0 {
            // QUIC 长头 → 分片
            self.write_fragmented(buf, addr, &mut frame, &mut wire).await
        } else {
            // QUIC 短头 → 透传（仅 Salamander 加密）
            self.write_obfs(buf, addr, &mut wire).await
        };
        self.scratch.send_frame.put(frame);
        self.scratch.send_wire.put(wire);
        result
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut wire = self.scratch.recv_wire.take(UDP_SIZE + SM_SALT_LEN);
        let mut plain = self.scratch.recv_plain.take(UDP_SIZE);
        let result = self.recv_loop(&mut wire, &mut plain, buf).await;
        self.scratch.recv_wire.put(wire);
        self.scratch.recv_plain.put(plain);
        result
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

impl GeckoConn {
    /// `recv_from` 的重组循环（scratch 由 [`UdpIo::recv_from`] 提供并复用）。
    async fn recv_loop(
        &self,
        wire: &mut [u8],
        plain: &mut [u8],
        out: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (n, addr) = self.read_obfs(wire, plain).await?;
            if n == 0 {
                continue;
            }
            // 顶位 0 → 短头包/垃圾，透传给 QUIC 处理
            if plain[0] & 0x80 == 0 {
                let len = n.min(out.len());
                out[..len].copy_from_slice(&plain[..len]);
                return Ok((len, addr));
            }
            // 顶位 1 → Gecko 分片帧
            let (header, payload_start, payload_end) = match decode_frame(&plain[..n]) {
                Ok(v) => v,
                Err(_) => continue, // malformed，静默丢弃
            };
            let key = ReassemblyKey { addr: addr.to_string(), msg_id: header.msg_id };
            match self.accept_chunk(&key, &header, &plain[payload_start..payload_end]) {
                Some(data) => {
                    let len = data.len().min(out.len());
                    out[..len].copy_from_slice(&data[..len]);
                    return Ok((len, addr));
                },
                None => continue, // 等待更多分片
            }
        }
    }
}

// =============================================================================
// 状态操作 helper（GC task 与 accept_chunk 共用）
// =============================================================================

/// 删除一条 reassembly 表项（同步更新 per_source 与全局字节账面）。
fn drop_entry(state: &mut GeckoState, key: &ReassemblyKey) {
    if let Some(entry) = state.reassembly.remove(key) {
        state.retained_bytes = state.retained_bytes.saturating_sub(entry.bytes);
        if let Some(count) = state.per_source.get_mut(&key.addr) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_source.remove(&key.addr);
            }
        }
    }
}

/// 全局 cap 触发时驱逐最旧（最早插入 = 最早到期）的 entry（对应 Go
/// `evictOldestLocked`，由全表 O(n) 扫描改为堆顶 O(log n)）。
///
/// 堆里的旧代际项（key 已删/已重插）跳过；返回 `false` = 表已空、无可驱逐。
fn evict_oldest(state: &mut GeckoState) -> bool {
    while let Some(Reverse(item)) = state.evict.pop() {
        if state.reassembly.get(&item.key).is_some_and(|e| e.seq == item.seq) {
            drop_entry(state, &item.key);
            return true;
        }
    }
    false
}

/// 清理过期 entry（对应 Go `gcExpired`），并顺手清掉堆顶失效项。
fn gc_expired(state: &mut GeckoState, now: Instant) {
    let expired: Vec<ReassemblyKey> =
        state.reassembly.iter().filter(|(_, e)| now > e.deadline).map(|(k, _)| k.clone()).collect();
    for k in expired {
        drop_entry(state, &k);
    }
    state.prune_evict_heap();
}

/// 后台 GC task：周期性扫描过期 entry（对应 Go `gcLoop`）。
fn spawn_gc_task(state: Arc<Mutex<GeckoState>>, scope: &ComponentScope) -> Option<Spawned<()>> {
    scope
        .spawn(async move {
            let mut interval = tokio::time::interval(GECKO_GC_INTERVAL);
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await; // 跳过立即触发的首次
            loop {
                interval.tick().await;
                let mut s = state.lock();
                gc_expired(&mut s, xray_frame::compat::clock().now_instant());
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_frame_roundtrip() {
        let payload = b"hello gecko";
        let h = FrameHeader { pad_len: 4, msg_id: 7, chunk_idx: 1, total_chunks: 3 };
        let mut out = vec![0u8; GECKO_HEADER_SIZE + 4 + payload.len()];
        let n = encode_frame(&h, payload, &mut out).unwrap();
        assert_eq!(n, out.len());

        let (h2, start, end) = decode_frame(&out).unwrap();
        assert_eq!(h2, h);
        assert_eq!(&out[start..end], payload);
    }

    #[test]
    fn encode_frame_rejects_bad_total() {
        let h = FrameHeader {
            pad_len: 0,
            msg_id: 0,
            chunk_idx: 0,
            total_chunks: 1, // < 2
        };
        let mut out = [0u8; 16];
        assert!(encode_frame(&h, b"x", &mut out).is_err());

        let h2 = FrameHeader {
            pad_len: 0,
            msg_id: 0,
            chunk_idx: 0,
            total_chunks: 9, // > 8
        };
        assert!(encode_frame(&h2, b"x", &mut out).is_err());
    }

    #[test]
    fn encode_frame_rejects_chunk_idx_ge_total() {
        let h = FrameHeader { pad_len: 0, msg_id: 0, chunk_idx: 3, total_chunks: 3 };
        let mut out = [0u8; 16];
        assert!(encode_frame(&h, b"x", &mut out).is_err());
    }

    #[test]
    fn decode_frame_rejects_non_fragment() {
        let mut input = [GECKO_FLAG_FRAGMENT; GECKO_HEADER_SIZE];
        input[0] = 0; // 清掉 flag 位
        assert!(decode_frame(&input).is_err());
    }

    #[test]
    fn decode_frame_rejects_truncated() {
        assert!(decode_frame(&[0x80, 1]).is_err()); // < 5 字节
    }

    #[test]
    fn random_fragment_chunks_in_range() {
        for _ in 0..100 {
            let n = GeckoConn::random_fragment_chunks();
            assert!((GECKO_MIN_FRAGMENT_CHUNKS..=GECKO_MAX_FRAGMENT_CHUNKS).contains(&n));
        }
    }

    // ===== 重组上限 / 账面（#237 / #233） =====

    fn key(addr: &str, msg_id: u8) -> ReassemblyKey {
        ReassemblyKey { addr: addr.into(), msg_id }
    }

    fn header(chunk_idx: u8, total_chunks: u8) -> FrameHeader {
        FrameHeader { pad_len: 0, msg_id: 0, chunk_idx, total_chunks }
    }

    fn entry(seq: u64, bytes: usize, deadline: Instant) -> ReassemblyEntry {
        ReassemblyEntry { chunks: vec![None; 2], received: 0, total: 2, bytes, deadline, seq }
    }

    /// 单片超协议上限：在建条目前丢弃（不占条目、不占字节）。
    #[tokio::test]
    async fn oversized_fragment_rejected_before_entry_creation() {
        let conn = mock_conn_with_bounds(512, 1200);
        let k = key("10.0.0.1:1", 1);
        let payload = vec![0u8; GECKO_MAX_CHUNK_PAYLOAD + 1];
        assert!(conn.accept_chunk(&k, &header(0, 2), &payload).is_none());
        let state = conn.state.lock();
        assert!(state.reassembly.is_empty(), "超限帧不得建条目");
        assert_eq!(state.retained_bytes, 0);
        assert!(state.evict.is_empty());
    }

    /// 分片聚合超整包上限：整条丢弃且账面归零。
    #[tokio::test]
    async fn aggregate_over_limit_drops_entry() {
        let conn = mock_conn_with_bounds(512, 1200);
        let k = key("10.0.0.2:1", 2);
        let chunk = vec![0u8; GECKO_MAX_REASSEMBLED / 4];
        for idx in 0..4 {
            assert!(conn.accept_chunk(&k, &header(idx, 8), &chunk).is_none());
        }
        assert_eq!(conn.state.lock().retained_bytes, GECKO_MAX_REASSEMBLED);
        // 第 5 片会让聚合达 5120 > 4096 → 整条丢弃
        assert!(conn.accept_chunk(&k, &header(4, 8), &chunk).is_none());
        let state = conn.state.lock();
        assert!(state.reassembly.is_empty(), "聚合超限必须整条丢弃");
        assert_eq!(state.retained_bytes, 0, "丢弃后字节账面归零");
        assert!(!state.per_source.contains_key(&k.addr));
    }

    /// 满片洪泛下 retained 字节不超预算、条目数不超预算折算值。
    #[tokio::test]
    async fn retained_bytes_stay_within_budget_under_flood() {
        let mut conn = mock_conn_with_bounds(512, 1200);
        conn.retained_budget = 4 * GECKO_BUFFER_SIZE;
        let chunk = vec![0u8; GECKO_BUFFER_SIZE];
        for i in 0..12u8 {
            let k = key(&format!("10.0.1.{i}:1"), i);
            assert!(conn.accept_chunk(&k, &header(0, 2), &chunk).is_none());
            let state = conn.state.lock();
            assert!(state.retained_bytes <= conn.retained_budget, "retained 必须 ≤ 预算");
            assert!(state.reassembly.len() <= 4);
        }
        let state = conn.state.lock();
        assert_eq!(state.reassembly.len(), 4, "预算内恰好留 4 条");
        assert_eq!(state.retained_bytes, 4 * GECKO_BUFFER_SIZE);
        assert_eq!(state.per_source.len(), 4, "被驱逐 source 的计数必须清零");
    }

    /// 驱逐按插入序（= 到期序）先驱逐最旧者。
    #[tokio::test]
    async fn eviction_is_oldest_first() {
        let mut conn = mock_conn_with_bounds(512, 1200);
        conn.retained_budget = 2 * GECKO_BUFFER_SIZE;
        let chunk = vec![0u8; GECKO_BUFFER_SIZE];
        for i in 0..3u8 {
            conn.accept_chunk(&key(&format!("10.0.2.{i}:1"), i), &header(0, 2), &chunk);
        }
        let state = conn.state.lock();
        assert!(!state.reassembly.contains_key(&key("10.0.2.0:1", 0)), "最早插入者先被驱逐");
        assert!(state.reassembly.contains_key(&key("10.0.2.1:1", 1)));
        assert!(state.reassembly.contains_key(&key("10.0.2.2:1", 2)));
    }

    /// 旧代际堆项（同 key 已重插）不得驱逐 live 条目，也不得重复计数。
    #[tokio::test]
    async fn stale_heap_generation_never_evicts_live_reinsertion() {
        let conn = mock_conn_with_bounds(512, 1200);
        let k = key("10.0.3.1:1", 1);
        let mut state = conn.state.lock();
        state.evict.push(Reverse(EvictItem { seq: 1, key: k.clone() }));
        state.evict.push(Reverse(EvictItem { seq: 2, key: k.clone() }));
        state.reassembly.insert(
            k.clone(),
            entry(2, 0, xray_frame::compat::clock().now_instant() + GECKO_REASSEMBLY_TTL),
        );
        state.per_source.insert(k.addr.clone(), 1);
        // 第一轮：跳过 stale(seq=1)，驱逐 live(seq=2)
        assert!(evict_oldest(&mut state));
        assert!(state.reassembly.is_empty());
        // 第二轮只剩已失效旧项：必须报告无可驱逐
        assert!(!evict_oldest(&mut state));
        assert_eq!(state.retained_bytes, 0);
    }

    /// 过期清理：字节/条目/堆账面同步归零。
    #[tokio::test]
    async fn gc_expiry_updates_accounting_and_prunes_heap() {
        let conn = mock_conn_with_bounds(512, 1200);
        let k = key("10.0.4.1:1", 1);
        let now = xray_frame::compat::clock().now_instant();
        let mut state = conn.state.lock();
        state.next_seq = 1;
        state.evict.push(Reverse(EvictItem { seq: 1, key: k.clone() }));
        state.reassembly.insert(k.clone(), entry(1, 100, now - Duration::from_secs(1)));
        state.per_source.insert(k.addr.clone(), 1);
        state.retained_bytes = 100;

        gc_expired(&mut state, now);

        assert!(state.reassembly.is_empty());
        assert_eq!(state.retained_bytes, 0);
        assert!(state.per_source.is_empty());
        assert!(state.evict.is_empty(), "过期项对应的堆项必须被清掉");
    }

    // ===== scratch 复用（#232） =====

    #[test]
    fn scratch_pool_reuses_same_allocation() {
        let pool = ScratchPool::default();
        let a = pool.take(64);
        let ptr = a.as_ptr();
        pool.put(a);
        let b = pool.take(64);
        assert_eq!(b.as_ptr(), ptr, "take/put 必须复用同一块分配");
        assert_eq!(b, vec![0u8; 64]);
        pool.put(b);
        pool.put(Vec::with_capacity(SCRATCH_CAPACITY_LIMIT + 1));
        assert_eq!(pool.free.lock().len(), 1, "超上界缓冲不常驻");
    }

    /// 并发收发 + 分片长头突发：scratch 复用不得串包/损坏。
    #[tokio::test]
    async fn gecko_roundtrip_fragmented_burst_reuses_scratch_without_corruption() {
        use tokio::net::UdpSocket;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = GeckoConfig { password: "burst-password".into(), ..Default::default() };
        let gecko_client = cfg.wrap_packet_conn_client(Box::new(client), 0, 0).unwrap();
        let gecko_server = cfg.wrap_packet_conn_server(Box::new(server), 0, 0).unwrap();

        // 覆盖短包到协议上限（4096）与分片/聚合边界。
        let lens = [64usize, 300, 1000, 2000, 3000, 4096];
        let packet = |i: usize, len: usize| {
            let mut plain = vec![0u8; len];
            plain[0] = 0x80 | (i as u8 & 0x3F);
            for (j, b) in plain.iter_mut().enumerate().skip(1) {
                *b = (j.wrapping_mul(31).wrapping_add(i)) as u8;
            }
            plain
        };

        let sender = async {
            for (i, len) in lens.iter().copied().enumerate() {
                gecko_client.send_to(&packet(i, len), server_addr).await.unwrap();
            }
        };
        let receiver = async {
            let mut buf = vec![0u8; UDP_SIZE];
            for (i, len) in lens.iter().copied().enumerate() {
                let (n, _) = gecko_server.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], &packet(i, len)[..], "第 {i} 包被 scratch 复用损坏");
            }
        };
        tokio::join!(sender, receiver);
    }

    #[tokio::test]
    async fn random_pad_len_respects_bounds() {
        let conn = mock_conn_with_bounds(100, 200);
        // chunk_len=10 → base = 8+5+10 = 23
        // pad 应使最终大小 (8 + 5 + pad + 10) ∈ [100, 200]
        for _ in 0..100 {
            let pad = conn.random_pad_len(10);
            let total = SM_SALT_LEN + GECKO_HEADER_SIZE + pad + 10;
            assert!((100..=200).contains(&total), "total={total}, pad={pad}");
        }
    }

    #[tokio::test]
    async fn random_pad_len_zero_when_base_exceeds_max() {
        let conn = mock_conn_with_bounds(50, 60);
        // chunk_len=100 → base=113 > max=60 → pad 应为 0
        assert_eq!(conn.random_pad_len(100), 0);
    }

    /// 构造一个 mock GeckoConn（绕过 UdpIo，仅测 pad/bounds）。
    fn mock_conn_with_bounds(min_pkt: u32, max_pkt: u32) -> GeckoConn {
        // 注入 dummy inner：用 closure mock 不现实，直接构造字段
        // 通过 GeckoConfig::new 走完整流程，inner 是 MockUdpIo。
        let cfg = GeckoConfig {
            password: "test-password-123".into(),
            min_packet_size: min_pkt,
            max_packet_size: max_pkt,
        };
        let inner: Box<dyn UdpIo> = Box::new(MockUdpIo);
        GeckoConn::new(&cfg, inner).unwrap()
    }

    struct MockUdpIo;

    #[async_trait]
    impl UdpIo for MockUdpIo {
        async fn send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
            Ok(0)
        }

        async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            Err(io::Error::other("mock"))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Err(io::Error::other("mock"))
        }
    }

    /// bd 4l6c6：自持 scope 已关闭时 GC task 拒发返回 None（计数 + 留痕），不 panic。
    #[tokio::test]
    async fn gc_task_spawn_on_closed_scope_returns_none_without_panic() {
        let scope = ComponentScope::new("gecko-test");
        scope.close_gate();
        let state = Arc::new(Mutex::new(GeckoState::default()));
        assert!(spawn_gc_task(state, &scope).is_none());
    }

    #[tokio::test]
    async fn gecko_roundtrip_quic_long_header() {
        // 端到端：gecko client 发，gecko server 收 → 还原
        use tokio::net::UdpSocket;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let cfg = GeckoConfig { password: "roundtrip-password".into(), ..Default::default() };
        let gecko_client: Box<dyn UdpIo> =
            cfg.wrap_packet_conn_client(Box::new(client), 0, 0).unwrap();
        let gecko_server: Box<dyn UdpIo> =
            cfg.wrap_packet_conn_server(Box::new(server), 0, 0).unwrap();

        // QUIC 长头包：首字节 & 0x80 != 0
        let original: Vec<u8> =
            std::iter::once(0x80u8).chain(std::iter::repeat_n(0xAB, 100)).collect();
        gecko_client.send_to(&original, server_addr).await.unwrap();

        let mut buf = vec![0u8; UDP_SIZE];
        let (n, _) = gecko_server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &original);
    }

    #[tokio::test]
    async fn gecko_short_header_passthrough() {
        use tokio::net::UdpSocket;

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let cfg = GeckoConfig { password: "roundtrip-password".into(), ..Default::default() };
        let gecko_client: Box<dyn UdpIo> =
            cfg.wrap_packet_conn_client(Box::new(client), 0, 0).unwrap();
        let gecko_server: Box<dyn UdpIo> =
            cfg.wrap_packet_conn_server(Box::new(server), 0, 0).unwrap();

        // QUIC 短头包：首字节 & 0x80 == 0
        let original: Vec<u8> = vec![0x40, 1, 2, 3, 4, 5];
        gecko_client.send_to(&original, server_addr).await.unwrap();

        let mut buf = vec![0u8; UDP_SIZE];
        let (n, _) = gecko_server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &original);
    }
}
