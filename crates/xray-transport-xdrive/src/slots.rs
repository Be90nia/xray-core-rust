//! 会话环形槽位 v2（Go `slots.go` @ `c932fd8f`，v26.12.22）。
//!
//! 线格式：
//! - description = base64(std, padded) of `magic(8) | descriptor(seq 8 | mode 1 | size 4) | ack(seq
//!   8 | rate 8 | mask_low 4) | [wide: words 1 + words*4] | data`； magic =
//!   `XDRVSL07`（窄）/`XDRVSL08`（mask 高字非零）。
//! - `slotInline=1`（≤16KiB 载荷内联在 description）、`slotStream=5`（媒体体经 Drive
//!   multipart/alt=media，带每 256KiB 块 8B 序列 tag）、`slotEnd=3`、`slotErr=4`。
//! - `slotCredit{Mask(256b),Seq,Rate}` 选择性确认；水位线对象 JSON `{m,s,r,x?}`。
//! - 环公告 JSON `{u:{s,w},d:{s,w},first?,lazy:true}`；lazy 环的槽位/水位线对象
//!   首次写才创建（`writeFile` 带名字）。
//!
//! 并发模型：Go goroutine → `SessionTasks` 托管任务；channel/notifier → tokio
//! `mpsc`/`watch`/`Semaphore`。语义按 Go 直译，HTTP 级 `spanRescue` 对冲在
//! [`SlotStore`] 侧收敛（本文件保留轮询节拍/DelayedPoll/frontier/信用闭环）。

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use skeleton_infra::fx::{CancelSource, CancelToken, cancel_pair};
use std_ext::encode::{Base64Alphabet, base64_decode, base64_encode};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};

use crate::{
    conn::SessionTasks,
    drive::is_auth_error,
    params::Params,
    storage::{
        DriveFile, SlotStore, WriteCreditCheck, drive_size_error, invalid_credit_error,
        is_drive_scope, is_invalid_credit, is_not_found,
    },
    xdrive::{downlink_prefix, uplink_prefix},
};

// ── 常量（Go slots.go 顶部）─────────────────────────────────────────────────

pub const SLOT_MAGIC: &[u8; 8] = b"XDRVSL07";
pub const SLOT_WIDE_MAGIC: &[u8; 8] = b"XDRVSL08";
/// sequence 8 + mode 1 + payload length 4。
pub const SLOT_DESCRIPTOR_LEN: usize = 8 + 1 + 4;
pub const SLOT_ACK_OFFSET: usize = 8 + SLOT_DESCRIPTOR_LEN;
/// ack: seq 8 + rate 8 + mask low word 4。
pub const SLOT_HEADER_LEN: usize = SLOT_ACK_OFFSET + 20;
pub const SLOT_INLINE_LIMIT: usize = 16 << 10;
pub const SLOT_INLINE: u8 = 1;
pub const SLOT_END: u8 = 3;
pub const SLOT_ERR: u8 = 4;
pub const SLOT_STREAM: u8 = 5;
pub const SLOT_STALL_TIMEOUT: Duration = Duration::from_secs(60);

pub const SLOT_BODY_HEADER: usize = 8;
pub const SLOT_TAG_BLOCK: usize = 256 << 10;
pub const SLOT_READ_CHUNK: usize = 32 << 10;
pub const SLOT_MAX_FRAME: usize = 4 << 20;
pub const SLOT_INITIAL_FRAME_MAX: usize = 1 << 20;
pub const SLOT_MAX_MEDIA_BODY: usize = 6 * (1 << 20) / 5;
pub const SLOT_MAX_UPLOAD_FRAME: usize =
    SLOT_MAX_MEDIA_BODY - SLOT_MAX_MEDIA_BODY.div_ceil(SLOT_TAG_BLOCK) * SLOT_BODY_HEADER;
pub const SLOT_READ_AHEAD: i64 = 24;
pub const SLOT_POLL_AHEAD: i64 = 4;
pub const SLOT_POLL_INTERVAL: Duration = Duration::from_millis(40);
pub const MAX_CONCURRENCY: usize = 256;
pub const SLOT_MASK_WORDS: usize = MAX_CONCURRENCY / 32;
const MAX_SEGMENT_BYTES: usize = 16 << 20;
const HINT_REQUEST_W1: u8 = 1 << 7;

pub fn slot_blocks(size: usize) -> usize {
    size.div_ceil(SLOT_TAG_BLOCK)
}

fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

// ── slotMask（256-bit 选择性确认）───────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotMask {
    pub words: [u32; SLOT_MASK_WORDS],
}

fn low_bits(n: i64) -> u32 {
    if n <= 0 {
        0
    } else if n >= 32 {
        u32::MAX
    } else {
        (1u32 << n) - 1
    }
}

impl SlotMask {
    /// offset 1 是交付头，永不选择性确认。
    #[must_use]
    pub fn has(&self, offset: i64) -> bool {
        if offset <= 1 || offset > MAX_CONCURRENCY as i64 {
            return false;
        }
        let bit = offset - 1;
        let word = (bit / 32) as usize;
        self.words[word] & (1u32 << (bit % 32)) != 0
    }

    pub fn set(&mut self, offset: i64) {
        let bit = offset - 1;
        let word = (bit / 32) as usize;
        self.words[word] |= 1u32 << (bit % 32);
    }

    #[must_use]
    pub fn bounded(&self, width: i64) -> Self {
        let mut out = *self;
        for (i, word) in out.words.iter_mut().enumerate() {
            let n = (width - 32 * i as i64).clamp(0, 32);
            *word &= low_bits(n);
        }
        out.words[0] &= !1;
        out
    }

    #[must_use]
    pub fn shifted(&self, delta: u64) -> Self {
        let mut out = Self::default();
        if delta < MAX_CONCURRENCY as u64 {
            let words = (delta / 32) as usize;
            let shift = (delta % 32) as u32;
            for i in words..SLOT_MASK_WORDS {
                let mut value = self.words[i] >> shift;
                if shift != 0 && i + 1 < SLOT_MASK_WORDS {
                    value |= self.words[i + 1] << (32 - shift);
                }
                out.words[i - words] = value;
            }
        }
        out.words[0] &= !1;
        out
    }

    #[must_use]
    pub fn with(&self, other: Self) -> Self {
        let mut out = *self;
        for (a, b) in out.words.iter_mut().zip(other.words) {
            *a |= b;
        }
        out
    }

    #[must_use]
    pub fn extra(&self) -> usize {
        for i in (1..SLOT_MASK_WORDS).rev() {
            if self.words[i] != 0 {
                return i;
            }
        }
        0
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.words.iter().all(|w| *w == 0)
    }
}

/// Seq 覆盖连续前缀（帧 0 之前为 -1）。Mask 确认已验证的后继帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotCredit {
    pub mask: SlotMask,
    pub seq: i64,
    pub rate: i64,
}

impl SlotCredit {
    pub(crate) fn initial() -> Self {
        Self { mask: SlotMask::default(), seq: -1, rate: 0 }
    }
}

fn bounded_mask(a: &SlotCredit, last: i64, depth: usize) -> SlotMask {
    if a.seq < -1 || last <= a.seq {
        return SlotMask::default();
    }
    let width = (last - a.seq).min(depth as i64).max(0);
    a.mask.bounded(width)
}

fn bound_and_validate(mut a: SlotCredit, last: i64, depth: usize) -> Option<SlotCredit> {
    a.mask = bounded_mask(&a, last, depth);
    if a.seq == -1 {
        return (a.rate == 0 && !a.mask.is_zero()).then_some(a);
    }
    let max_rate = SLOT_MAX_FRAME as i64 * MAX_CONCURRENCY as i64;
    (a.seq >= 0 && a.seq <= last && a.rate >= 0 && a.rate <= max_rate).then_some(a)
}

fn selectively_confirms(a: &SlotCredit, seq: i64) -> bool {
    if seq <= a.seq {
        return false;
    }
    let delta = (seq as u64).wrapping_sub(a.seq as u64) as i64;
    delta <= MAX_CONCURRENCY as i64 && a.mask.has(delta)
}

fn advances(a: &SlotCredit, seq: i64, mask: SlotMask) -> bool {
    a.seq > seq || (a.seq == seq && mask.with(a.mask) != mask)
}

// ── 水位线（Go slotWatermark）───────────────────────────────────────────────

#[must_use]
pub fn encode_watermark(a: &SlotCredit) -> String {
    let mut s = format!("{{\"m\":{},\"s\":{},\"r\":{}", a.mask.words[0], a.seq, a.rate);
    let extra = a.mask.extra();
    if extra > 0 {
        s.push_str(",\"x\":[");
        for (i, word) in a.mask.words[1..=extra].iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&word.to_string());
        }
        s.push(']');
    }
    s.push('}');
    s
}

#[must_use]
pub fn decode_watermark(text: &str) -> Option<SlotCredit> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let obj = value.as_object()?;
    let mut credit = SlotCredit { mask: SlotMask::default(), seq: -1, rate: -1 };
    if let Some(m) = obj.get("m") {
        credit.mask.words[0] = u32::try_from(m.as_u64()?).ok()?;
    }
    if let Some(s) = obj.get("s") {
        credit.seq = s.as_i64()?;
    }
    if let Some(r) = obj.get("r") {
        credit.rate = r.as_i64()?;
    }
    if let Some(x) = obj.get("x") {
        let arr = x.as_array()?;
        if arr.len() >= SLOT_MASK_WORDS {
            return None;
        }
        for (i, item) in arr.iter().enumerate() {
            credit.mask.words[1 + i] = u32::try_from(item.as_u64()?).ok()?;
        }
    }
    Some(credit)
}

// ── 槽位帧（Go slotFrame）──────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct SlotFrame {
    pub request_w1: bool,
    pub seq: i64,
    pub mode: u8,
    pub size: usize,
    pub ack: SlotCredit,
    pub data: Vec<u8>,
    /// 并行发布前捕获的前一数据帧 hint（Go `previous`）。
    pub previous: String,
}

fn descriptor_bytes(seq: i64, mode: u8, size: usize) -> [u8; SLOT_DESCRIPTOR_LEN] {
    let mut b = [0u8; SLOT_DESCRIPTOR_LEN];
    b[..8].copy_from_slice(&seq.to_be_bytes());
    b[8] = mode;
    b[9..].copy_from_slice(&(u32::try_from(size).unwrap_or(u32::MAX)).to_be_bytes());
    b
}

impl SlotFrame {
    pub(crate) fn inline(seq: i64, data: Vec<u8>) -> Self {
        let size = data.len();
        Self { seq, mode: SLOT_INLINE, size, data, ack: SlotCredit::initial(), ..Self::default() }
    }

    pub(crate) fn stream(seq: i64, data: Vec<u8>) -> Self {
        let size = data.len();
        Self { seq, mode: SLOT_STREAM, size, data, ack: SlotCredit::initial(), ..Self::default() }
    }

    pub(crate) fn end(seq: i64) -> Self {
        Self { seq, mode: SLOT_END, ack: SlotCredit::initial(), ..Self::default() }
    }

    pub(crate) fn err(seq: i64) -> Self {
        Self { seq, mode: SLOT_ERR, ack: SlotCredit::initial(), ..Self::default() }
    }

    pub(crate) fn append_descriptor(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&descriptor_bytes(self.seq, self.mode, self.size));
    }

    /// 精确 seq+mode+size 绑定提示（`xdrivePrev` 属性；`hintRequestW1` 位借 mode 高位）。
    pub(crate) fn hint(&self) -> String {
        let mode = if self.request_w1 { self.mode | HINT_REQUEST_W1 } else { self.mode };
        let bytes = descriptor_bytes(self.seq, mode, self.size);
        base64_encode(&bytes, Base64Alphabet::Std, true)
    }

    pub(crate) fn wire_bytes(&self) -> Vec<u8> {
        let words = self.ack.mask.extra();
        let magic = if words > 0 { SLOT_WIDE_MAGIC } else { SLOT_MAGIC };
        let mut header = SLOT_HEADER_LEN;
        if words > 0 {
            header += 1 + 4 * words;
        }
        let mut b = Vec::with_capacity(header + self.data.len());
        b.extend_from_slice(magic);
        self.append_descriptor(&mut b);
        b.extend_from_slice(&self.ack.seq.to_be_bytes());
        b.extend_from_slice(&self.ack.rate.to_be_bytes());
        // bit 0 从不信用头帧；本 wire 版本用它承载 requestW1。
        let mut mask = self.ack.mask.words[0] & !1;
        if self.request_w1 {
            mask |= 1;
        }
        b.extend_from_slice(&mask.to_be_bytes());
        if words > 0 {
            b.push(words as u8);
            for word in &self.ack.mask.words[1..=words] {
                b.extend_from_slice(&word.to_be_bytes());
            }
        }
        b.extend_from_slice(&self.data);
        b
    }
}

/// 解码槽位 description（Go `decodeSlot`）；不合法/超限 → `None`。
#[must_use]
pub fn decode_slot(description: &str) -> Option<SlotFrame> {
    let b = base64_decode(description, Base64Alphabet::Std).ok()?;
    if b.len() < SLOT_HEADER_LEN {
        return None;
    }
    let desc = &b[8..SLOT_ACK_OFFSET];
    let seq = i64::from_be_bytes(desc[..8].try_into().ok()?);
    let mode = desc[8];
    let size = u32::from_be_bytes(desc[9..13].try_into().ok()?) as usize;
    let ack_seq = i64::from_be_bytes(b[SLOT_ACK_OFFSET..SLOT_ACK_OFFSET + 8].try_into().ok()?);
    let ack_rate =
        i64::from_be_bytes(b[SLOT_ACK_OFFSET + 8..SLOT_ACK_OFFSET + 16].try_into().ok()?);
    let mut mask_low =
        u32::from_be_bytes(b[SLOT_ACK_OFFSET + 16..SLOT_ACK_OFFSET + 20].try_into().ok()?);
    let request_w1 = mask_low & 1 != 0;
    mask_low &= !1;
    let mut ack = SlotCredit { mask: SlotMask::default(), seq: ack_seq, rate: ack_rate };
    ack.mask.words[0] = mask_low;
    let mut header = SLOT_HEADER_LEN;
    match &b[..8] {
        m if m == SLOT_MAGIC => {},
        m if m == SLOT_WIDE_MAGIC => {
            if b.len() <= header {
                return None;
            }
            let words = b[header] as usize;
            header += 1;
            if words == 0 || words >= SLOT_MASK_WORDS || b.len() < header + 4 * words {
                return None;
            }
            for i in 1..=words {
                ack.mask.words[i] = u32::from_be_bytes(b[header..header + 4].try_into().ok()?);
                header += 4;
            }
        },
        _ => return None,
    }
    let data = b[header..].to_vec();
    let n = data.len();
    let inline = mode == SLOT_INLINE && n > 0 && n == size;
    let stream = mode == SLOT_STREAM && n == 0 && size > 0;
    let terminal = (mode == SLOT_END || mode == SLOT_ERR) && n == 0 && size == 0;
    let valid = seq >= 0
        && size <= MAX_SEGMENT_BYTES
        && n <= SLOT_INLINE_LIMIT
        && (inline || stream || terminal);
    valid.then_some(SlotFrame { request_w1, seq, mode, size, ack, data, previous: String::new() })
}

/// 上一数据帧的 metadata hint（Go `previousHint`）。
#[must_use]
pub fn previous_hint(value: &str, seq: i64) -> Option<SlotFrame> {
    let encoded_len = SLOT_DESCRIPTOR_LEN.div_ceil(3) * 4;
    if seq <= 0 || value.len() != encoded_len {
        return None;
    }
    let b = base64_decode(value, Base64Alphabet::Std).ok()?;
    if b.len() != SLOT_DESCRIPTOR_LEN {
        return None;
    }
    let pseq = i64::from_be_bytes(b[..8].try_into().ok()?);
    let raw_mode = b[8];
    let size = u32::from_be_bytes(b[9..13].try_into().ok()?) as usize;
    let request_w1 = raw_mode & HINT_REQUEST_W1 != 0;
    let mode = raw_mode & !HINT_REQUEST_W1;
    if pseq != seq - 1
        || size == 0
        || size > SLOT_MAX_FRAME
        || (mode != SLOT_INLINE && mode != SLOT_STREAM)
        || (mode == SLOT_INLINE && size > SLOT_INLINE_LIMIT)
    {
        return None;
    }
    Some(SlotFrame {
        request_w1,
        seq: pseq,
        mode,
        size,
        ack: SlotCredit::initial(),
        data: Vec::new(),
        previous: String::new(),
    })
}

// ── 环（Go slotTable / ring）────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct SlotTable {
    pub slots: Vec<String>,
    pub watermark: String,
    /// 本端前缀（uplink/downlink），不参与 JSON。
    pub name: String,
    /// 对端已在下行末槽位建立 admission 对象（Go `claimed`）。
    pub claimed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Ring {
    pub up: SlotTable,
    pub down: SlotTable,
    pub first: Vec<u8>,
    pub lazy: bool,
}

/// 槽位/水位线/公告对象 ID 形态（Go `slotIDPattern`：`^[A-Za-z0-9_-]{1,128}$`）。
#[must_use]
pub fn slot_id_pattern(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn slot_table_json(t: &SlotTable) -> String {
    let slots = serde_json::to_string(&t.slots).unwrap_or_else(|_| "[]".to_string());
    let watermark = serde_json::to_string(&t.watermark).unwrap_or_else(|_| "\"\"".to_string());
    format!("{{\"s\":{slots},\"w\":{watermark}}}")
}

/// 编码环（Go `json.Marshal(ring)` 字段序：u, d, first, lazy）。
#[must_use]
pub fn encode_ring(r: &Ring) -> Vec<u8> {
    let mut s = String::from("{\"u\":");
    s.push_str(&slot_table_json(&r.up));
    s.push_str(",\"d\":");
    s.push_str(&slot_table_json(&r.down));
    if !r.first.is_empty() {
        let first = base64_encode(&r.first, Base64Alphabet::Std, true);
        s.push_str(",\"first\":");
        s.push_str(&serde_json::to_string(&first).unwrap_or_else(|_| "\"\"".to_string()));
    }
    if r.lazy {
        s.push_str(",\"lazy\":true");
    }
    s.push('}');
    s.into_bytes()
}

/// lazy 环：`ids` = up slots(depth) + up watermark + down slots(depth) + down
/// watermark + announcement（Go `lazyRing`）。
pub fn lazy_ring(session: &str, depth: usize, ids: &[String]) -> Ring {
    let table = |name: String, batch: &[String]| SlotTable {
        slots: batch[..depth].to_vec(),
        watermark: batch[depth].clone(),
        name,
        claimed: false,
    };
    Ring {
        up: table(uplink_prefix(session), ids),
        down: table(downlink_prefix(session), &ids[depth + 1..]),
        first: Vec::new(),
        lazy: true,
    }
}

fn decode_table(v: &serde_json::Value, name: String) -> Option<SlotTable> {
    let arr = v.get("s")?.as_array()?;
    let mut slots = Vec::with_capacity(arr.len());
    for item in arr {
        slots.push(item.as_str()?.to_string());
    }
    let watermark = v.get("w")?.as_str()?.to_string();
    Some(SlotTable { slots, watermark, name, claimed: false })
}

/// 解码环（Go `decodeRing`）：强制 `lazy=true`、`first ≤ 16KiB`；ID 形态 + 全局
/// 唯一绑定进 `unchecked`（id → 期望落盘名），供后续 `readFile` 校验作用域。
pub fn decode_ring(
    b: &[u8],
    session: &str,
    unchecked: &mut HashMap<String, String>,
) -> Option<Ring> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    if v.get("lazy").and_then(|x| x.as_bool()) != Some(true) {
        return None;
    }
    let first = match v.get("first") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::String(s)) => base64_decode(s, Base64Alphabet::Std).ok()?,
        Some(_) => return None,
    };
    if first.len() > SLOT_INLINE_LIMIT {
        return None;
    }
    let mut r = Ring {
        up: decode_table(v.get("u")?, uplink_prefix(session))?,
        down: decode_table(v.get("d")?, downlink_prefix(session))?,
        first,
        lazy: true,
    };
    if r.up.slots.is_empty()
        || r.up.slots.len() > MAX_CONCURRENCY
        || r.down.slots.is_empty()
        || r.down.slots.len() > MAX_CONCURRENCY
    {
        return None;
    }
    // 水位线先于槽位绑定（Go 同序）；重复/坏形态整体拒。
    for table in [&r.up, &r.down] {
        let wname = format!("{}/w", table.name);
        if !bind_slot_id(unchecked, &table.watermark, &wname) {
            return None;
        }
        for (i, id) in table.slots.iter().enumerate() {
            if !bind_slot_id(unchecked, id, &format!("{}/s{i}", table.name)) {
                return None;
            }
        }
    }
    r.up.claimed = false;
    r.down.claimed = false;
    Some(r)
}

fn bind_slot_id(unchecked: &mut HashMap<String, String>, id: &str, name: &str) -> bool {
    if !slot_id_pattern(id) {
        return false;
    }
    if unchecked.contains_key(id) {
        return false;
    }
    unchecked.insert(id.to_string(), name.replace('/', "~"));
    true
}

/// W1 请求阈值（Go `needCredit`）。
#[must_use]
pub fn need_credit(used: i64, depth: i64, queued: i64, window: i64) -> bool {
    used >= (1i64).max(depth * 5 / 8) || queued * 2 >= window
}

// ── 写侧（Go slotWriter）────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct HeldFrame {
    seq: i64,
    gate: watch::Sender<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CarriedCredit {
    first: i64,
    last: i64,
    through: i64,
    rate: i64,
}

struct WriterCore {
    acked: i64,
    started: i64,
    selective: SlotMask,
    through: Vec<i64>,
    next: i64,
    frame: usize,
    window: i64,
    media_sent: i64,
    media_acked: i64,
    applied_rate: i64,
    peer_rate: i64,
    held: Vec<HeldFrame>,
    held_seq: i64,
    previous: String,
    last_service: Option<Instant>,
    spacing: Duration,
}

#[derive(Default)]
struct InputLoad {
    drain: Option<Instant>,
    through: Option<Instant>,
}

impl InputLoad {
    fn add(&mut self, now: Instant, n: usize) {
        let load_interval = (Duration::from_secs(1) + Duration::from_nanos(8)) / 9;
        let mut drain = match self.drain {
            Some(d) if d >= now => d,
            _ => now,
        };
        let advance_ns = u128::try_from(n)
            .ok()
            .and_then(|n| n.checked_mul(load_interval.as_nanos()))
            .map(|v| v / SLOT_INLINE_LIMIT as u128)
            .unwrap_or(u128::MAX);
        let advance = Duration::from_nanos(u64::try_from(advance_ns).unwrap_or(u64::MAX));
        drain = drain.checked_add(advance).unwrap_or(now + Duration::from_secs(3600));
        if drain.saturating_duration_since(now) > 4 * load_interval {
            drain = now + 4 * load_interval;
            self.through = Some(now + Duration::from_millis(600));
        }
        self.drain = Some(drain);
    }
}

fn bulk_rate(bytes_per_second: i64) -> f64 {
    const LOW: i64 = 340_000;
    const HIGH: i64 = 820_000;
    let clamped = bytes_per_second.clamp(LOW, HIGH);
    6.0 - 2.0 * (clamped - LOW) as f64 / (HIGH - LOW) as f64
}

pub(crate) struct SlotWriterShared {
    store: Arc<dyn SlotStore>,
    table: SlotTable,
    params: Params,
    tasks: SessionTasks,
    input: mpsc::Sender<Vec<u8>>,
    write_waker: Mutex<Option<Waker>>,
    state: Mutex<WriterCore>,
    local_credit: Arc<Mutex<SlotCredit>>,
    frame_credit: Mutex<Option<SlotCredit>>,
    credit_gen: watch::Sender<u64>,
    credit_ready: Notify,
    carried: Mutex<Option<CarriedCredit>>,
    flight: Arc<Semaphore>,
    limit: i64,
    slot_done: watch::Sender<Vec<i64>>,
    uploads: watch::Sender<usize>,
    closing: watch::Sender<bool>,
    done: watch::Sender<bool>,
    error: Mutex<Option<String>>,
    progress: Mutex<Instant>,
    first: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
}

/// 环槽写侧句柄（Go `slotWriter`）。
pub(crate) struct SlotWriter {
    shared: Arc<SlotWriterShared>,
}

pub(crate) fn new_slot_writer(
    store: Arc<dyn SlotStore>,
    table: SlotTable,
    params: &Params,
    tasks: SessionTasks,
    first: Option<mpsc::Sender<Vec<u8>>>,
) -> Arc<SlotWriter> {
    let depth = table.slots.len();
    let lanes = store.media_lanes().max(1) as i64;
    let limit = lanes * SLOT_MAX_FRAME as i64;
    let (input_tx, input_rx) = mpsc::channel(1);
    let (credit_gen, _) = watch::channel(0u64);
    let (slot_done_tx, _) = watch::channel(vec![i64::MIN; depth]);
    let (uploads_tx, uploads_rx) = watch::channel(0usize);
    let (closing_tx, closing_rx) = watch::channel(false);
    let (done_tx, _) = watch::channel(false);
    let local_credit = Arc::new(Mutex::new(SlotCredit::initial()));
    let shared = Arc::new(SlotWriterShared {
        store,
        table,
        params: *params,
        tasks: tasks.clone(),
        input: input_tx,
        write_waker: Mutex::new(None),
        state: Mutex::new({
            let mut core = WriterCore {
                acked: -1,
                started: 0,
                selective: SlotMask::default(),
                through: vec![0; 2 * depth],
                next: 0,
                frame: SLOT_TAG_BLOCK,
                window: 4 << 20,
                media_sent: 0,
                media_acked: 0,
                applied_rate: 0,
                peer_rate: 0,
                held: Vec::new(),
                held_seq: 0,
                previous: String::new(),
                last_service: None,
                spacing: Duration::ZERO,
            };
            set_rate_locked(&mut core, 0, params.segment_bytes);
            core
        }),
        local_credit,
        frame_credit: Mutex::new(None),
        credit_gen,
        credit_ready: Notify::new(),
        carried: Mutex::new(None),
        flight: Arc::new(Semaphore::new(usize::try_from(limit).unwrap_or(usize::MAX))),
        limit,
        slot_done: slot_done_tx,
        uploads: uploads_tx,
        closing: closing_tx,
        done: done_tx,
        error: Mutex::new(None),
        progress: Mutex::new(now_instant()),
        first: Mutex::new(first),
    });
    let writer = Arc::new(SlotWriter { shared: Arc::clone(&shared) });
    let run_shared = Arc::clone(&shared);
    if let Err(e) = tasks.spawn(async move {
        slot_writer_run(run_shared, input_rx, uploads_rx, closing_rx).await;
    }) {
        shared.set_error(format!("slot writer run spawn rejected: {e}"));
        shared.done.send_replace(true);
    }
    writer
}

fn set_rate_locked(core: &mut WriterCore, rate: i64, segment_bytes: usize) {
    let seed = segment_bytes.min(SLOT_INITIAL_FRAME_MAX) as i64;
    let chosen = if rate != 0 { rate } else { seed };
    let chosen = usize::try_from(chosen).unwrap_or(usize::MAX);
    core.frame = SLOT_MAX_UPLOAD_FRAME.min(SLOT_TAG_BLOCK.max(chosen));
    core.window = (24i64 << 20).min((4i64 << 20).max(4 * rate + SLOT_MAX_UPLOAD_FRAME as i64));
    core.applied_rate = rate;
}

impl SlotWriterShared {
    fn segment_bytes(&self) -> usize {
        self.params.segment_bytes
    }

    fn set_error(&self, msg: String) {
        let mut err = self.error.lock();
        if err.is_none() {
            *err = Some(msg);
        }
    }

    pub(crate) fn error_text(&self) -> Option<String> {
        self.error.lock().clone()
    }

    fn fail(&self, msg: impl Into<String>) {
        let msg = msg.into();
        self.set_error(msg);
        self.closing.send_replace(true);
        self.tasks.cancel.cancel();
        self.wake_write();
    }

    fn wake_write(&self) {
        if let Some(waker) = self.write_waker.lock().take() {
            waker.wake();
        }
    }

    fn mark_progress(&self) {
        *self.progress.lock() = now_instant();
    }

    fn last_progress(&self) -> Instant {
        *self.progress.lock()
    }

    fn is_closing(&self) -> bool {
        *self.closing.borrow()
    }

    fn wake_text(&self, cx: &mut Context<'_>) {
        *self.write_waker.lock() = Some(cx.waker().clone());
    }

    fn take_input(&self, tail: &mut Vec<u8>, chunk: Vec<u8>, load: &mut InputLoad) {
        if tail.is_empty() {
            *tail = chunk;
        } else {
            tail.extend_from_slice(&chunk);
        }
        load.add(now_instant(), tail.len());
    }

    fn has_tail(&self, tail: &mut Vec<u8>, rx: &mut mpsc::Receiver<Vec<u8>>) -> bool {
        if !tail.is_empty() {
            return true;
        }
        match rx.try_recv() {
            Ok(chunk) => {
                *tail = chunk;
                self.wake_write();
                true
            },
            Err(_) => false,
        }
    }

    fn selective_bytes_locked(&self, core: &WriterCore) -> i64 {
        let base = core.acked;
        let span = core.through.len() as i64;
        if span == 0 {
            return 0;
        }
        let mut saved = 0i64;
        for (word_idx, word) in core.selective.words.iter().enumerate() {
            let mut mask = *word;
            while mask != 0 {
                let tz = mask.trailing_zeros() as i64;
                let prev = base + word_idx as i64 * 32 + tz;
                let p = prev.rem_euclid(span) as usize;
                let np = (prev + 1).rem_euclid(span) as usize;
                saved += core.through[np] - core.through[p];
                mask &= mask - 1;
            }
        }
        saved
    }

    fn credit_limit_locked(&self, core: &WriterCore) -> i64 {
        if core.held_seq != 0 { core.started.min(core.held_seq - 1) } else { core.started }
    }

    fn credit_limit(&self) -> i64 {
        let core = self.state.lock();
        self.credit_limit_locked(&core)
    }

    fn release_held_locked(&self, core: &mut WriterCore, seq: i64) {
        let depth = self.table.slots.len() as i64;
        let mut keep = Vec::with_capacity(core.held.len());
        for h in core.held.drain(..) {
            let offset = h.seq - depth - seq;
            if offset <= 0 || core.selective.has(offset) {
                h.gate.send_replace(true);
            } else {
                keep.push(h);
            }
        }
        core.held = keep;
        core.held_seq = core.held.first().map(|h| h.seq).unwrap_or(0);
    }

    fn can_hold_locked(&self, core: &WriterCore, offset: i64) -> bool {
        let available = 4usize.saturating_sub(core.held.len()) as i64;
        let charge = (SLOT_MAX_UPLOAD_FRAME as i64).max(self.limit / 32);
        for holes in 0..=available {
            if available <= 0 {
                return false;
            }
            if core.selective.has(offset + holes) {
                return (core.held.len() as i64 + holes + 1) * charge <= self.limit;
            }
        }
        false
    }

    fn apply_rate_locked(&self, core: &mut WriterCore, cooling: bool) {
        if core.peer_rate != core.applied_rate && !cooling {
            let rate = core.peer_rate;
            set_rate_locked(core, rate, self.segment_bytes());
        }
    }

    fn apply_credit(&self, ack: Option<SlotCredit>) -> bool {
        let cooling = self.store.cooling();
        let mut core = self.state.lock();
        let old = core.acked;
        let depth = self.table.slots.len();
        let valid = match ack {
            Some(a) => {
                !(a.seq < old
                    || a.seq >= core.next
                    || (!core.held.is_empty() && a.seq >= core.held_seq))
            },
            None => false,
        };
        if !valid {
            self.apply_rate_locked(&mut core, cooling);
            return false;
        }
        let a = ack.expect("validated above");
        if a.seq > old && a.rate > 0 {
            core.peer_rate = a.rate;
        }
        self.apply_rate_locked(&mut core, cooling);
        let prev = core.selective;
        let bounded = bounded_mask(&a, core.next - 1, depth);
        core.selective = prev.shifted((a.seq - old) as u64).with(bounded);
        if a.seq == old && prev == core.selective {
            return false;
        }
        if !core.held.is_empty() {
            self.release_held_locked(&mut core, a.seq);
        }
        if a.seq == old {
            return true;
        }
        let span = core.through.len() as i64;
        if span > 0 {
            let pos = a.seq.rem_euclid(span) as usize;
            core.media_acked = core.through[pos];
        }
        core.acked = a.seq;
        drop(core);
        self.mark_progress();
        true
    }

    fn offer_frame_credit(&self, ack: SlotCredit) {
        let (last, depth, acked) = {
            let core = self.state.lock();
            (self.credit_limit_locked(&core), self.table.slots.len(), core.acked)
        };
        let Some(mut ack) = bound_and_validate(ack, last, depth) else { return };
        if !advances(&ack, acked, SlotMask::default()) {
            return;
        }
        {
            let mut fc = self.frame_credit.lock();
            if let Some(prev) = *fc {
                if prev.seq > ack.seq {
                    return;
                }
                let shifted = prev.mask.shifted((ack.seq - prev.seq) as u64);
                ack.mask = ack.mask.with(shifted);
                if prev.seq == ack.seq && prev.mask == ack.mask {
                    return;
                }
            }
            *fc = Some(ack);
        }
        self.credit_gen.send_modify(|g| *g = g.wrapping_add(1));
        self.credit_ready.notify_one();
    }

    fn remember_carrier(&self, seq: i64, credit: SlotCredit) {
        let mut carried = self.carried.lock();
        let next = CarriedCredit { first: seq, last: seq, through: credit.seq, rate: credit.rate };
        if let Some(prior) = *carried {
            if prior.through > credit.seq {
                return;
            }
            if prior.through == credit.seq && prior.rate == credit.rate {
                if self.carrier_received(&prior) {
                    return;
                }
                let merged = CarriedCredit {
                    first: prior.first.min(seq),
                    last: prior.last.max(seq),
                    ..next
                };
                if merged == prior {
                    return;
                }
                *carried = Some(merged);
                return;
            }
            if prior.through == credit.seq && prior.last >= seq {
                return;
            }
        }
        *carried = Some(next);
    }

    fn carrier_received(&self, carried: &CarriedCredit) -> bool {
        if self.state.lock().acked >= carried.first {
            return true;
        }
        let peer = *self.frame_credit.lock();
        peer.is_some_and(|p| {
            p.seq >= carried.first
                || selectively_confirms(&p, carried.first)
                || selectively_confirms(&p, carried.last)
        })
    }

    pub(crate) fn credit_carried(&self, current: SlotCredit) -> bool {
        let carried = *self.carried.lock();
        let Some(carried) = carried else { return false };
        if !current.mask.is_zero()
            || carried.through < current.seq
            || (current.rate != 0 && carried.rate != current.rate)
        {
            return false;
        }
        self.carrier_received(&carried)
    }

    fn service_pause(&self, changed: bool) -> Duration {
        let now = now_instant();
        if !changed {
            return Duration::from_millis(200);
        }
        let mut core = self.state.lock();
        if let Some(last) = core.last_service {
            let gap = now.saturating_duration_since(last);
            if gap > Duration::ZERO && gap < Duration::from_millis(1500) {
                if core.spacing.is_zero() {
                    core.spacing = gap;
                } else {
                    core.spacing = (core.spacing * 3 + gap) / 4;
                }
            } else {
                core.spacing = Duration::ZERO;
            }
        }
        core.last_service = Some(now);
        let spacing = core.spacing;
        Duration::from_millis(100)
            .max(Duration::from_millis(425).min(spacing.saturating_sub(Duration::from_millis(300))))
    }

    async fn read_credit(&self) -> io::Result<SlotCredit> {
        let file = self.store.read_file(&self.table.watermark, "description").await;
        let last = self.credit_limit();
        let depth = self.table.slots.len();
        match file {
            Ok(f) if !f.description.is_empty() => {
                let a = decode_watermark(&f.description).ok_or_else(invalid_credit_error)?;
                bound_and_validate(a, last, depth).ok_or_else(invalid_credit_error)
            },
            Ok(_) => {
                let mut a = SlotCredit::initial();
                a.rate = -1;
                Ok(a)
            },
            Err(e) => Err(e),
        }
    }

    /// 合并输入成帧（Go `gather`）：低负压时把短突发拆进 16KiB 内联帧。
    async fn gather(
        &self,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        closing_rx: &mut watch::Receiver<bool>,
        mut buf: Vec<u8>,
        submitted: Option<Instant>,
        load: &mut InputLoad,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        if buf.is_empty() {
            loop {
                if self.tasks.token.is_cancelled() {
                    return None;
                }
                if *closing_rx.borrow() {
                    // 关闭时仍要排空已入缓冲的尾块（Rust mpsc 有 1 格前瞻，
                    // Go 无缓冲 chan 不存在此窗口）。
                    match rx.try_recv() {
                        Ok(chunk) => {
                            load.add(now_instant(), chunk.len());
                            buf = chunk;
                            break;
                        },
                        Err(_) => return None,
                    }
                }
                tokio::select! {
                    chunk = rx.recv() => match chunk {
                        Some(chunk) => { buf = chunk; load.add(now_instant(), buf.len()); self.wake_write(); break; }
                        None => return None,
                    },
                    _ = closing_rx.changed() => { continue; },
                    _ = self.tasks.token.cancelled() => return None,
                }
            }
        }
        let (media_unconfirmed, peer_rate_delta, applied_rate) = {
            let core = self.state.lock();
            (
                core.media_sent > core.media_acked,
                core.peer_rate != core.applied_rate,
                core.applied_rate,
            )
        };
        if media_unconfirmed || peer_rate_delta {
            let ack = *self.frame_credit.lock();
            self.apply_credit(ack);
        }
        let frame = self.state.lock().frame;
        if buf.len() >= frame {
            let tail = buf.split_off(frame);
            return Some((buf, tail));
        }
        let now = now_instant();
        let mut high = load.through.is_some_and(|t| now < t) || {
            let core = self.state.lock();
            core.media_sent - core.media_acked > self.selective_bytes_locked(&core)
        };
        let rate = bulk_rate(applied_rate);
        let bulk_gap = Duration::from_nanos((1_000_000_000.0 / rate).ceil().max(1.0) as u64);
        let bulk_due = submitted.map(|s| s + bulk_gap).unwrap_or(now + bulk_gap);
        let mut due = now + Duration::from_millis(2);
        if high && bulk_due > now && (buf.len() > SLOT_INLINE_LIMIT || bulk_due < due) {
            due = bulk_due;
        }
        while buf.len() < frame {
            let left = due.saturating_duration_since(now_instant());
            if left.is_zero() {
                break;
            }
            if *closing_rx.borrow() {
                break;
            }
            tokio::select! {
                chunk = rx.recv() => match chunk {
                    Some(chunk) => {
                        let at = now_instant();
                        load.add(at, chunk.len());
                        buf.extend_from_slice(&chunk);
                        self.wake_write();
                        high = high || load.through.is_some_and(|t| at < t);
                        if high && buf.len() > SLOT_INLINE_LIMIT && bulk_due > due {
                            due = bulk_due;
                        }
                    },
                    None => break,
                },
                _ = tokio::time::sleep(left) => break,
                _ = closing_rx.changed() => { if *closing_rx.borrow() { break; } },
                _ = self.tasks.token.cancelled() => return None,
            }
        }
        if *closing_rx.borrow() {
            while let Ok(chunk) = rx.try_recv() {
                let at = now_instant();
                load.add(at, chunk.len());
                buf.extend_from_slice(&chunk);
                self.wake_write();
            }
        }
        let mut n = buf.len().min(frame);
        if !high && buf.len() <= 4 * SLOT_INLINE_LIMIT {
            n = n.min(SLOT_INLINE_LIMIT);
        }
        let tail = buf.split_off(n);
        Some((buf, tail))
    }

    async fn admit(
        &self,
        size: i64,
        entry_window: i64,
        tail: Option<&mut Vec<u8>>,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        load: &mut InputLoad,
    ) -> Option<i64> {
        let draining = size == 0 && !self.state.lock().held.is_empty();
        let idle_tail = draining && tail.is_some();
        let mut tail = tail;
        let start = now_instant();
        let depth = self.table.slots.len() as i64;
        let media = size > SLOT_INLINE_LIMIT as i64;
        let mut retry_at: Option<Instant> = None;
        while !self.tasks.token.is_cancelled() {
            let ack = *self.frame_credit.lock();
            self.apply_credit(ack);
            let (queued, limit, draining_done, offset) = {
                let core = self.state.lock();
                let queued =
                    core.media_sent - core.media_acked - self.selective_bytes_locked(&core);
                (
                    queued,
                    core.window.max(entry_window).max(size),
                    draining && core.held.is_empty(),
                    core.next - core.acked - depth,
                )
            };
            if draining_done {
                return Some(queued);
            }
            if !draining && (!media || queued + size <= limit) {
                let mut eligible = offset <= 0;
                if !eligible && size > 0 && depth >= 32 && offset <= depth {
                    eligible = self.state.lock().selective.has(offset);
                    if !eligible {
                        if let Some(t) = tail.as_deref_mut() {
                            let can = {
                                let core = self.state.lock();
                                self.can_hold_locked(&core, offset)
                            };
                            if can && self.has_tail(t, rx) {
                                let mut core = self.state.lock();
                                if core.held.is_empty() {
                                    core.held_seq = core.next;
                                }
                                let (gate, _) = watch::channel(false);
                                let seq = core.next;
                                core.held.push(HeldFrame { seq, gate });
                                eligible = true;
                            }
                        }
                    }
                }
                if eligible {
                    return Some(queued);
                }
            }
            if let Some(at) = retry_at {
                if let Some(delay) = at.checked_duration_since(now_instant()) {
                    if !delay.is_zero() {
                        if idle_tail {
                            tokio::select! {
                                chunk = rx.recv() => {
                                    let chunk = chunk?;
                                    self.wake_write();
                                    if let Some(t) = tail.as_deref_mut() {
                                        self.take_input(t, chunk, load);
                                        return Some(queued);
                                    }
                                },
                                _ = tokio::time::sleep(delay) => {},
                                _ = self.tasks.token.cancelled() => return None,
                                _ = self.credit_ready.notified() => {},
                            }
                        } else {
                            tokio::select! {
                                _ = tokio::time::sleep(delay) => {},
                                _ = self.tasks.token.cancelled() => return None,
                                _ = self.credit_ready.notified() => {},
                            }
                        }
                        continue;
                    }
                }
            }
            // 读水位线（15s 上限），与带内信用/空闲输入赛跑。
            let credit_rx = self.credit_gen.subscribe();
            let mut credit_rx = credit_rx;
            let mut poll = Box::pin(async {
                tokio::time::timeout(Duration::from_secs(15), self.read_credit()).await
            });
            enum Outcome {
                Credit(Result<SlotCredit, io::Error>),
                Input(Vec<u8>),
                InBand,
                Cancel,
            }
            let outcome = tokio::select! {
                r = poll.as_mut() => Outcome::Credit(match r {
                    Ok(inner) => inner,
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")),
                }),
                chunk = rx.recv(), if idle_tail => match chunk {
                    Some(chunk) => { self.wake_write(); Outcome::Input(chunk) }
                    None => return None,
                },
                _ = wait_credit_change(&mut credit_rx) => Outcome::InBand,
                _ = self.tasks.token.cancelled() => Outcome::Cancel,
            };
            match outcome {
                Outcome::Cancel => return None,
                Outcome::Input(chunk) => {
                    if let Some(t) = tail.as_deref_mut() {
                        self.take_input(t, chunk, load);
                    }
                    let ack = *self.frame_credit.lock();
                    self.apply_credit(ack);
                    return if self.tasks.token.is_cancelled() { None } else { Some(queued) };
                },
                Outcome::InBand => {
                    let ack = *self.frame_credit.lock();
                    if self.apply_credit(ack) {
                        retry_at = None;
                        continue;
                    }
                    retry_at = Some(now_instant() + self.service_pause(false));
                },
                Outcome::Credit(Err(e)) => {
                    if is_auth_error(&e) || is_invalid_credit(&e) || is_drive_scope(&e) {
                        self.fail(e.to_string());
                        return None;
                    }
                    retry_at = Some(now_instant() + self.service_pause(false));
                    if timeout_stalled(self, start) {
                        self.fail("timed out waiting for receiver watermark");
                        return None;
                    }
                },
                Outcome::Credit(Ok(ack)) => {
                    self.offer_frame_credit(ack);
                    if let Some(t) = tail.as_deref_mut() {
                        if !t.is_empty() {
                            let latest = *self.frame_credit.lock();
                            self.apply_credit(latest);
                            return if self.tasks.token.is_cancelled() {
                                None
                            } else {
                                Some(queued)
                            };
                        }
                    }
                    let latest = *self.frame_credit.lock();
                    let changed = self.apply_credit(latest);
                    retry_at = Some(now_instant() + self.service_pause(changed));
                    if changed || self.apply_credit(*self.frame_credit.lock()) {
                        continue;
                    }
                    if timeout_stalled(self, start) {
                        self.fail("timed out waiting for receiver watermark");
                        return None;
                    }
                },
            }
        }
        None
    }

    async fn write_frame(self: &Arc<Self>, mut f: SlotFrame) -> io::Result<()> {
        let depth = self.table.slots.len();
        if depth == 0 {
            return Err(io::Error::other("slot table is empty"));
        }
        let id = self.table.slots[(f.seq.rem_euclid(depth as i64)) as usize].clone();
        let body = if f.mode == SLOT_STREAM { Some(std::mem::take(&mut f.data)) } else { None };
        let mut name = String::new();
        if f.seq < depth as i64 && !(self.table.claimed && f.seq == depth as i64 - 1) {
            name = format!("{}/s{}", self.table.name, f.seq);
        }
        let check_ack: Option<Arc<dyn WriteCreditCheck>> = if f.seq > 0 && f.size > 0 {
            {
                let mut core = self.state.lock();
                if f.seq > core.started {
                    core.started = f.seq;
                }
            }
            Some(Arc::new(WriterAckCheck { shared: Arc::clone(self), seq: f.seq, id: id.clone() }))
        } else {
            None
        };
        f.ack = *self.local_credit.lock();
        if f.seq > 0 && f.size > 0 && f.ack.seq >= 0 {
            self.remember_carrier(f.seq, f.ack);
        }
        let wire = f.wire_bytes();
        let mut file = DriveFile {
            description: base64_encode(&wire, Base64Alphabet::Std, true),
            ..DriveFile::default()
        };
        if !f.previous.is_empty() {
            file.properties.insert("xdrivePrev".to_string(), f.previous.clone());
        }
        let tag = &wire[8..16];
        self.store.write_file(&id, &name, file, body.as_deref(), tag, check_ack).await
    }

    async fn publish_frame(self: &Arc<Self>, f: SlotFrame, credit: Duration) {
        let _ = credit;
        let seq = f.seq;
        let started = now_instant();
        if let Err(e) = self.write_frame(f).await {
            if crate::storage::is_refused_payload(&e) && !self.tasks.token.is_cancelled() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.write_frame(SlotFrame::err(seq)),
                )
                .await;
            }
            self.fail(e.to_string());
            return;
        }
        let _ = started;
        self.mark_progress();
    }

    async fn submit(
        self: &Arc<Self>,
        data: Vec<u8>,
        entry_window: i64,
        tail: Option<&mut Vec<u8>>,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        load: &mut InputLoad,
    ) {
        let size = data.len() as i64;
        let charge_i = size.max(self.limit / self.table.slots.len().clamp(1, 32) as i64);
        let charge = u32::try_from(charge_i).unwrap_or(u32::MAX);
        let started = now_instant();
        let Some(mut queued) = self.admit(size, entry_window, tail, rx, load).await else {
            return;
        };
        let permit = tokio::select! {
            p = self.flight.clone().acquire_many_owned(charge) => match p { Ok(p) => p, Err(_) => return },
            _ = self.tasks.token.cancelled() => return,
        };
        let credit_delay = started.elapsed();
        let (seq, previous, mut f) = {
            let mut core = self.state.lock();
            let seq = core.next;
            let previous = core.previous.clone();
            if size > SLOT_INLINE_LIMIT as i64 {
                core.media_sent += size;
                queued += size;
                (seq, previous, SlotFrame::stream(seq, data))
            } else {
                (seq, previous, SlotFrame::inline(seq, data))
            }
        };
        if seq == 0 {
            // 先取 sender 再发：if-let 的锁临时量不得跨 try_send 后再次加锁。
            let first = self.first.lock().take();
            if let Some(first) = first {
                let _ = first.try_send(f.data.clone());
            }
        }
        let used = seq - self.state.lock().acked;
        let depth = self.table.slots.len() as i64;
        let window = self.state.lock().window;
        f.request_w1 = need_credit(used, depth, queued, window);
        f.previous = previous;
        let hint = f.hint();
        let (gate_rx, slot) = {
            let mut core = self.state.lock();
            let gate_rx = core.held.last().filter(|h| h.seq == seq).map(|h| h.gate.subscribe());
            core.previous = hint;
            core.next = seq + 1;
            let pos = seq.rem_euclid(core.through.len() as i64) as usize;
            core.through[pos] = core.media_sent;
            let slot = seq.rem_euclid(depth) as usize;
            (gate_rx, slot)
        };
        self.uploads.send_modify(|n| *n += 1);
        let shared = Arc::clone(self);
        let upload = async move {
            if let Some(mut gate) = gate_rx {
                tokio::select! {
                    _ = wait_watch_true(&mut gate) => {},
                    _ = shared.tasks.token.cancelled() => {},
                }
            }
            let prior = seq - depth;
            if prior >= 0 {
                let mut done_rx = shared.slot_done.subscribe();
                let _ = wait_slot_done(&mut done_rx, slot, prior, &shared.tasks.token).await;
            }
            if !shared.tasks.token.is_cancelled() {
                shared.publish_frame(f, credit_delay).await;
            }
            shared.slot_done.send_modify(|v| {
                if let Some(entry) = v.get_mut(slot) {
                    *entry = (*entry).max(seq);
                }
            });
            shared.uploads.send_modify(|n| *n = n.saturating_sub(1));
            drop(permit);
        };
        if self.tasks.spawn(upload).is_err() {
            self.uploads.send_modify(|n| *n = n.saturating_sub(1));
            self.fail(format!("failed to store segment {seq}: task spawn rejected"));
        }
    }
}

impl SlotWriter {
    pub(crate) fn shared_handle(&self) -> Arc<SlotWriterShared> {
        Arc::clone(&self.shared)
    }

    pub(crate) fn last_progress(&self) -> Instant {
        self.shared.last_progress()
    }

    /// 写侧（Go `Write` → `writeUntil`）：无空闲输入位 → 登记 waker 回压。
    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let shared = &self.shared;
        if let Some(err) = shared.error_text() {
            return Poll::Ready(Err(io::Error::other(err)));
        }
        if shared.is_closing() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io.ErrClosedPipe: slot writer closed",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_chunk = shared.segment_bytes().clamp(1, SLOT_MAX_FRAME);
        let n = data.len().min(max_chunk);
        let chunk = data[..n].to_vec();
        match shared.input.try_send(chunk) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(chunk)) => {
                shared.wake_text(cx);
                match shared.input.try_send(chunk) {
                    Ok(()) => {
                        let _ = shared.write_waker.lock().take();
                        Poll::Ready(Ok(n))
                    },
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                    Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "io.ErrClosedPipe: slot writer closed",
                    ))),
                }
            },
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io.ErrClosedPipe: slot writer closed",
            ))),
        }
    }

    /// 关闭（Go `Close`）：发 closing → 等 run 冲净 + END 落盘。
    pub(crate) async fn close(&self) -> io::Result<()> {
        self.shared.closing.send_replace(true);
        self.shared.wake_write();
        wait_watch_true_sender(&self.shared.done).await;
        match self.shared.error_text() {
            Some(msg) => Err(io::Error::other(msg)),
            None => Ok(()),
        }
    }

    pub(crate) fn fail(&self, msg: String) {
        self.shared.fail(msg);
    }
}

struct WriterAckCheck {
    shared: Arc<SlotWriterShared>,
    seq: i64,
    id: String,
}

impl WriterAckCheck {
    fn bound(&self) -> bool {
        !self.shared.store.is_unchecked(&self.id)
    }

    fn confirms(ack: &SlotCredit, seq: i64, depth: i64) -> bool {
        selectively_confirms(ack, seq) || (ack.seq >= seq && ack.seq - seq < depth)
    }

    fn cached_ack(&self) -> SlotCredit {
        let mut ack =
            SlotCredit { mask: SlotMask::default(), seq: self.shared.state.lock().acked, rate: 0 };
        if let Some(latest) = *self.shared.frame_credit.lock() {
            if latest.seq >= ack.seq {
                ack = latest;
            }
        }
        ack
    }

    fn cached_inner(&self) -> bool {
        let depth = self.shared.table.slots.len() as i64;
        Self::confirms(&self.cached_ack(), self.seq, depth)
    }
}

#[async_trait::async_trait]
impl WriteCreditCheck for WriterAckCheck {
    fn cached(&self) -> bool {
        self.bound() && self.cached_inner()
    }

    async fn poll(&self) -> io::Result<bool> {
        if !self.bound() {
            return Ok(false);
        }
        if self.cached_inner() {
            return Ok(true);
        }
        let ack = self.shared.read_credit().await?;
        self.shared.offer_frame_credit(ack);
        let depth = self.shared.table.slots.len() as i64;
        Ok(Self::confirms(&ack, self.seq, depth))
    }
}

async fn wait_slot_done(
    rx: &mut watch::Receiver<Vec<i64>>,
    slot: usize,
    prior: i64,
    token: &CancelToken,
) {
    loop {
        if rx.borrow_and_update().get(slot).copied().unwrap_or(i64::MIN) >= prior {
            return;
        }
        tokio::select! {
            r = rx.changed() => { if r.is_err() { return; } },
            _ = token.cancelled() => return,
        }
    }
}

fn timeout_stalled(shared: &SlotWriterShared, start: Instant) -> bool {
    let now = now_instant();
    now.saturating_duration_since(start) > SLOT_STALL_TIMEOUT
        && now.saturating_duration_since(shared.last_progress()) > SLOT_STALL_TIMEOUT
}

async fn slot_writer_run(
    shared: Arc<SlotWriterShared>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    mut uploads_rx: watch::Receiver<usize>,
    mut closing_rx: watch::Receiver<bool>,
) {
    let mut submitted: Option<Instant> = None;
    let mut tail: Vec<u8> = Vec::new();
    let mut load = InputLoad::default();
    while !shared.tasks.token.is_cancelled() {
        let entry_window = shared.state.lock().window;
        let Some((buf, new_tail)) = shared
            .gather(&mut rx, &mut closing_rx, std::mem::take(&mut tail), submitted, &mut load)
            .await
        else {
            break;
        };
        tail = new_tail;
        if buf.is_empty() || shared.tasks.token.is_cancelled() {
            break;
        }
        shared.submit(buf, entry_window, Some(&mut tail), &mut rx, &mut load).await;
        submitted = Some(now_instant());
        if !shared.state.lock().held.is_empty() && !shared.has_tail(&mut tail, &mut rx) {
            let window = shared.state.lock().window;
            if shared.admit(0, window, Some(&mut tail), &mut rx, &mut load).await.is_none() {
                break;
            }
        }
    }
    // 等待全部在飞上传落定（Go `for _, done := range w.stored { <-done }`）。
    loop {
        if *uploads_rx.borrow_and_update() == 0 {
            break;
        }
        if uploads_rx.changed().await.is_err() {
            break;
        }
    }
    if !shared.tasks.token.is_cancelled() {
        let window = shared.state.lock().window;
        if shared.admit(0, window, None, &mut rx, &mut load).await.is_some() {
            let seq = shared.state.lock().next;
            let previous = shared.state.lock().previous.clone();
            let mut end = SlotFrame::end(seq);
            end.previous = previous;
            shared.publish_frame(end, Duration::ZERO).await;
        }
    }
    shared.done.send_replace(true);
}

// ── 读侧（Go slotReader）────────────────────────────────────────────────────

struct DeliveryRate {
    state: Mutex<DeliveryState>,
}

#[derive(Default)]
struct DeliveryState {
    first: Option<Instant>,
    last: Option<Instant>,
    fast: f64,
    slow: f64,
}

impl DeliveryRate {
    fn new() -> Self {
        Self { state: Mutex::new(DeliveryState::default()) }
    }

    fn observe(&self, now: Instant, size: usize) -> i64 {
        const TAU: f64 = 2.0;
        let mut st = self.state.lock();
        let now = match st.last {
            Some(last) if now < last => last,
            _ => now,
        };
        let stale = match st.last {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= Duration::from_secs_f64(5.0 * TAU),
        };
        if stale {
            if size > 0 {
                st.first = Some(now);
                st.last = Some(now);
                st.fast = size as f64 / TAU;
                st.slow = 0.0;
            }
            return 0;
        }
        let last = st.last.expect("checked non-none");
        let x = now.saturating_duration_since(last).as_secs_f64() / TAU;
        let decay = (-x).exp();
        let slow = decay * (st.slow + x * st.fast);
        if size > 0 {
            st.fast = decay * st.fast + size as f64 / TAU;
            st.last = Some(now);
            st.slow = slow;
        }
        let first = st.first.expect("set with last");
        if now.saturating_duration_since(first).as_secs_f64() < TAU {
            return 0;
        }
        let max_rate = (SLOT_MAX_FRAME * MAX_CONCURRENCY) as f64;
        slow.min(max_rate) as i64
    }
}

struct DelayedPoll {
    through: i64,
    reached: watch::Sender<bool>,
}

#[derive(Debug, Clone, Copy)]
enum FrameOutcome {
    Done,
    End,
}

pub(crate) struct ReaderShared {
    store: Arc<dyn SlotStore>,
    table: SlotTable,
    params: Params,
    writer: Arc<SlotWriterShared>,
    hints: Vec<Mutex<Option<SlotFrame>>>,
    delayed_polls: Vec<Mutex<Option<Arc<DelayedPoll>>>>,
    request_through: AtomicI64,
    frontier: AtomicI64,
    verified: Arc<AtomicI64>,
    delivery: DeliveryRate,
    active_at: Mutex<Instant>,
    wake_gen: watch::Sender<u64>,
    ack_gen: watch::Sender<u64>,
    run_cancel: CancelSource,
    run_token: CancelToken,
    peer_end: AtomicBool,
    error: Mutex<Option<io::Error>>,
    done: watch::Sender<bool>,
    budget: Arc<Semaphore>,
}

/// 环槽读侧句柄（Go `slotReader`）：任务族 + 段通道。
pub(crate) struct SlotReader {
    shared: Arc<ReaderShared>,
    receiver: mpsc::Receiver<Vec<u8>>,
}

pub(crate) fn new_slot_reader(
    store: Arc<dyn SlotStore>,
    table: SlotTable,
    params: &Params,
    tasks: SessionTasks,
    first: Option<Vec<u8>>,
    writer: Arc<SlotWriterShared>,
) -> SlotReader {
    let depth = table.slots.len();
    let (tx, receiver) = mpsc::channel(2);
    let (wake_gen, _) = watch::channel(0u64);
    let (ack_gen, _) = watch::channel(0u64);
    let (run_cancel, run_token) = cancel_pair();
    let (done_tx, _) = watch::channel(false);
    let budget =
        Arc::new(Semaphore::new(usize::try_from(writer.limit.max(1)).unwrap_or(usize::MAX)));
    let shared = Arc::new(ReaderShared {
        store,
        table,
        params: *params,
        writer,
        hints: (0..depth).map(|_| Mutex::new(None)).collect(),
        delayed_polls: (0..depth).map(|_| Mutex::new(None)).collect(),
        request_through: AtomicI64::new(0),
        frontier: AtomicI64::new(-1),
        verified: Arc::new(AtomicI64::new(-1)),
        delivery: DeliveryRate::new(),
        active_at: Mutex::new(now_instant()),
        wake_gen,
        ack_gen,
        run_cancel,
        run_token,
        peer_end: AtomicBool::new(false),
        error: Mutex::new(None),
        done: done_tx,
        budget,
    });
    let first_bytes = first.filter(|f| !f.is_empty());
    let primed = first_bytes.is_some();
    if let Some(first) = first_bytes {
        shared.delivery.observe(now_instant(), first.len());
        let _ = tx.try_send(first);
    }
    {
        let mut credit = shared.writer.local_credit.lock();
        let mut v = *credit;
        v.seq = if primed { 0 } else { -1 };
        *credit = v;
        shared.frontier.store(v.seq, Ordering::SeqCst);
    }
    if primed {
        shared.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
    }
    let run_shared = Arc::clone(&shared);
    let run_tasks = tasks.clone();
    if let Err(e) = tasks.spawn(async move {
        slot_reader_run(run_shared, run_tasks, tx).await;
    }) {
        shared.set_err(io::Error::other(format!("slot reader run spawn rejected: {e}")));
        shared.done.send_replace(true);
    }
    let watch_shared = Arc::clone(&shared);
    let conn_token = tasks.token.clone();
    if tasks
        .spawn(async move {
            conn_token.cancelled().await;
            if !watch_shared.peer_end.load(Ordering::SeqCst) && watch_shared.error.lock().is_none()
            {
                let msg = watch_shared
                    .writer
                    .error_text()
                    .unwrap_or_else(|| "context canceled".to_string());
                watch_shared.fail(io::Error::other(msg));
            }
        })
        .is_err()
    {
        // 关闭路径的取消桥接失败不影响读循环自身的取消面。
    }
    SlotReader { shared, receiver }
}

impl SlotReader {
    pub(crate) fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<Vec<u8>>> {
        self.receiver.poll_recv(cx)
    }

    pub(crate) fn take_err(&self) -> Option<io::Error> {
        self.shared.error.lock().take()
    }

    pub(crate) fn wake(&self) {
        self.shared.wake();
    }

    pub(crate) fn shared_handle(&self) -> Arc<ReaderShared> {
        Arc::clone(&self.shared)
    }

    pub(crate) fn last_progress(&self) -> Instant {
        *self.shared.active_at.lock()
    }
}

impl ReaderShared {
    pub(crate) async fn wait(&self) {
        wait_watch_true_sender(&self.done).await;
    }

    pub(crate) fn take_err(&self) -> Option<io::Error> {
        self.error.lock().take()
    }

    pub(crate) fn set_err(&self, err: io::Error) {
        {
            let mut slot = self.error.lock();
            if slot.is_none() {
                *slot = Some(err);
            }
        }
        self.run_cancel.cancel();
        self.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn fail(&self, err: io::Error) {
        self.set_err(err);
    }

    fn head(&self) -> i64 {
        self.writer.local_credit.lock().seq + 1
    }

    fn wake(&self) {
        *self.active_at.lock() = now_instant();
        self.wake_gen.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn touch_active(&self) {
        *self.active_at.lock() = now_instant();
    }

    fn active(&self) -> bool {
        now_instant().saturating_duration_since(*self.active_at.lock()) < self.params.eager_window
    }

    fn advance_frontier(&self, seq: i64) {
        loop {
            let old = self.frontier.load(Ordering::SeqCst);
            if old >= seq {
                return;
            }
            if self.frontier.compare_exchange(old, seq, Ordering::SeqCst, Ordering::SeqCst).is_err()
            {
                continue;
            }
            let depth = self.table.slots.len() as i64;
            if depth == 0 {
                return;
            }
            let through = seq.min(i64::MAX - SLOT_POLL_AHEAD) + SLOT_POLL_AHEAD;
            let first = (old + 1).max(through - depth + 1);
            if through < first {
                return;
            }
            for offset in 0..=(through - first) {
                let idx = (first + offset).rem_euclid(depth) as usize;
                let mut entry = self.delayed_polls[idx].lock();
                if let Some(poll) = entry.as_ref() {
                    if poll.through <= seq {
                        let poll = entry.take().expect("checked");
                        poll.reached.send_replace(true);
                    }
                }
            }
            return;
        }
    }

    fn advance_verified(&self, seq: i64) {
        loop {
            let old = self.verified.load(Ordering::SeqCst);
            if old >= seq {
                return;
            }
            if self.verified.compare_exchange(old, seq, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            {
                return;
            }
        }
    }

    fn note_demand(&self, f: &SlotFrame) {
        if f.request_w1 && f.seq < i64::MAX {
            loop {
                let old = self.request_through.load(Ordering::SeqCst);
                if old > f.seq {
                    break;
                }
                if self
                    .request_through
                    .compare_exchange(old, f.seq + 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break;
                }
            }
            self.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    fn confirm_read(&self, n: i64) {
        let depth = self.table.slots.len() as i64;
        let mut credit = self.writer.local_credit.lock();
        let delta = n - credit.seq;
        if delta <= 1 || delta > depth {
            return;
        }
        let mut v = *credit;
        v.mask.set(delta);
        if v.mask == credit.mask {
            return;
        }
        *credit = v;
        drop(credit);
        self.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_watch_true_sender(tx: &watch::Sender<bool>) {
    let mut rx = tx.subscribe();
    wait_watch_true(&mut rx).await;
}

async fn wait_credit_change(rx: &mut watch::Receiver<u64>) {
    let _ = rx.changed().await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WakeKind {
    Head,
    Ahead,
}

async fn fetch_wait(
    run_token: &CancelToken,
    ahead_token: &CancelToken,
    delay: Duration,
    kind: WakeKind,
    wake_rx: &mut watch::Receiver<u64>,
    reached_rx: Option<&mut watch::Receiver<bool>>,
) {
    if delay.is_zero() {
        return;
    }
    let mut sleep = Box::pin(tokio::time::sleep(delay));
    match kind {
        WakeKind::Head => {
            tokio::select! {
                _ = run_token.cancelled() => {},
                _ = wake_rx.changed() => {},
                _ = sleep.as_mut() => {},
                _ = async {
                    if let Some(rx) = reached_rx { wait_watch_true(rx).await } else { std::future::pending::<()>().await }
                } => {},
            }
        },
        WakeKind::Ahead => {
            tokio::select! {
                _ = run_token.cancelled() => {},
                _ = ahead_token.cancelled() => {},
                _ = sleep.as_mut() => {},
                _ = async {
                    if let Some(rx) = reached_rx { wait_watch_true(rx).await } else { std::future::pending::<()>().await }
                } => {},
            }
        },
    }
}

async fn slot_fetch(
    shared: Arc<ReaderShared>,
    run_token: CancelToken,
    ahead_token: CancelToken,
    seq: i64,
    events_tx: mpsc::Sender<Vec<u8>>,
    result_tx: oneshot::Sender<io::Result<FrameOutcome>>,
) {
    let result = slot_fetch_inner(&shared, &run_token, &ahead_token, seq, &events_tx).await;
    let _ = result_tx.send(result);
}

async fn slot_fetch_inner(
    shared: &Arc<ReaderShared>,
    run_token: &CancelToken,
    ahead_token: &CancelToken,
    seq: i64,
    events_tx: &mpsc::Sender<Vec<u8>>,
) -> io::Result<FrameOutcome> {
    let depth = shared.table.slots.len() as i64;
    if depth == 0 {
        return Err(io::Error::other("slot table is empty"));
    }
    let start = now_instant();
    let mut probe_at = start + SLOT_STALL_TIMEOUT;
    let mut offset: i64 = 0;
    let initial_probe_interval = shared.params.max_poll_interval.max(Duration::from_millis(250));
    let mut initial_probe_at = start + initial_probe_interval;
    let mut initial_offset: i64 = 0;
    let mut gap_since: Option<Instant> = None;
    let mut misses: i64 = 0;
    let mut delayed_poll: Option<Arc<DelayedPoll>> = None;
    let mut wake_rx = shared.wake_gen.subscribe();

    loop {
        if run_token.is_cancelled() {
            return Ok(FrameOutcome::Done);
        }
        let head = shared.head();
        let frontier = shared.frontier.load(Ordering::SeqCst);
        if seq - head >= SLOT_READ_AHEAD && seq - SLOT_POLL_AHEAD > frontier {
            let poll = Arc::new(DelayedPoll {
                through: seq - SLOT_POLL_AHEAD,
                reached: watch::channel(false).0,
            });
            let slot = seq.rem_euclid(depth) as usize;
            *shared.delayed_polls[slot].lock() = Some(Arc::clone(&poll));
            if shared.frontier.load(Ordering::SeqCst) < poll.through {
                let mut rx = poll.reached.subscribe();
                tokio::select! {
                    _ = run_token.cancelled() => return Ok(FrameOutcome::Done),
                    _ = wait_watch_true(&mut rx) => {},
                }
            }
            {
                let mut entry = shared.delayed_polls[slot].lock();
                if entry.as_ref().is_some_and(|p| Arc::ptr_eq(p, &poll)) {
                    *entry = None;
                }
            }
            continue;
        }
        let active = shared.active();
        let mut target = seq;
        let mut kind = WakeKind::Ahead;
        let mut delay = if active { SLOT_POLL_INTERVAL } else { shared.params.max_poll_interval };
        let mut reached: Option<watch::Receiver<bool>> = None;
        let mut speculative = false;
        if seq == head {
            kind = WakeKind::Head;
            if active {
                delay = Duration::from_millis(25);
            }
        } else if seq == head + 1
            && frontier < head
            && now_instant() > probe_at
            && !shared.store.cooling()
            && depth > 1
        {
            target = seq + offset.rem_euclid(depth - 1);
            offset += 1;
            probe_at = now_instant() + SLOT_STALL_TIMEOUT / 12;
        } else if active
            && seq == head + 1
            && frontier < 0
            && now_instant() >= initial_probe_at
            && !shared.store.cooling()
            && depth > 1
        {
            let span = (depth - 1).clamp(1, SLOT_POLL_AHEAD);
            target = seq + initial_offset.rem_euclid(span);
            initial_offset += 1;
            initial_probe_at = now_instant() + initial_probe_interval;
        } else if !active || frontier < 0 || seq > frontier.max(head) + SLOT_POLL_AHEAD {
            misses = 0;
            fetch_wait(
                run_token,
                ahead_token,
                shared.params.max_poll_interval,
                WakeKind::Ahead,
                &mut wake_rx,
                None,
            )
            .await;
            continue;
        } else if seq > frontier {
            speculative = true;
        }

        let id = shared.table.slots[(target.rem_euclid(depth)) as usize].clone();
        let file_res = shared.store.read_file(&id, "description,properties(xdrivePrev)").await;
        if run_token.is_cancelled() {
            return Ok(FrameOutcome::Done);
        }
        let (err, file) = match file_res {
            Ok(file) => (None, Some(file)),
            Err(e) => (Some(e), None),
        };
        let desc = file.as_ref().map(|f| f.description.as_str()).unwrap_or("");
        let f_opt = file.as_ref().and_then(|f| decode_slot(&f.description));
        let ok = f_opt.is_some();
        if err.is_none() {
            if let Some(f) = f_opt.as_ref() {
                if f.seq >= target && f.seq.rem_euclid(depth) == target.rem_euclid(depth) {
                    if f.seq == target {
                        shared.writer.offer_frame_credit(f.ack);
                        shared.note_demand(f);
                    }
                    if let Some(prev_prop) =
                        file.as_ref().and_then(|file| file.properties.get("xdrivePrev"))
                    {
                        if let Some(p) = previous_hint(prev_prop, f.seq) {
                            if p.seq >= shared.head() {
                                let idx = p.seq.rem_euclid(depth) as usize;
                                *shared.hints[idx].lock() = Some(p.clone());
                                shared.note_demand(&p);
                                if p.seq == shared.head() {
                                    shared.wake();
                                }
                            }
                        }
                    }
                    if f.mode == SLOT_INLINE {
                        shared.advance_verified(f.seq);
                    }
                    shared.advance_frontier(f.seq);
                    shared.touch_active();
                }
            }
        }
        let idle = err.as_ref().is_some_and(is_not_found) && seq < depth;
        let stale = ok
            && f_opt
                .as_ref()
                .is_some_and(|f| f.seq < seq && f.seq.rem_euclid(depth) == seq.rem_euclid(depth));
        if speculative
            && shared.frontier.load(Ordering::SeqCst) < seq
            && (idle || (err.is_none() && (desc.is_empty() || stale)))
        {
            misses = (misses + 1).min(3);
            delay *= u32::try_from(misses).unwrap_or(3);
            if misses > 1 {
                if delayed_poll.is_none() {
                    let poll =
                        Arc::new(DelayedPoll { through: seq, reached: watch::channel(false).0 });
                    let slot = seq.rem_euclid(depth) as usize;
                    *shared.delayed_polls[slot].lock() = Some(Arc::clone(&poll));
                    delayed_poll = Some(poll);
                }
                let poll = delayed_poll.as_ref().expect("set above");
                reached = Some(poll.reached.subscribe());
                if shared.frontier.load(Ordering::SeqCst) >= seq {
                    delay = Duration::ZERO;
                }
            }
        } else {
            misses = 0;
        }

        if target != seq {
            fetch_wait(run_token, ahead_token, delay, kind, &mut wake_rx, reached.as_mut()).await;
            continue;
        }
        if let Some(e) = err.as_ref() {
            if is_drive_scope(e) || is_auth_error(e) {
                return Err(io::Error::new(e.kind(), e.to_string()));
            }
        } else if let Some(f) = f_opt.as_ref() {
            if f.seq > seq {
                return Err(io::Error::other(format!(
                    "Drive slot {seq} was overwritten by sequence {}",
                    f.seq
                )));
            }
            if f.seq == seq {
                let outcome = reader_read_frame(shared, f.clone(), events_tx.clone()).await;
                if let Some(ep) = delayed_poll.as_ref() {
                    let slot = seq.rem_euclid(depth) as usize;
                    let mut entry = shared.delayed_polls[slot].lock();
                    if entry.as_ref().is_some_and(|p| Arc::ptr_eq(p, ep)) {
                        *entry = None;
                    }
                }
                return outcome;
            }
        }
        // 空洞跟踪（Go gapSince 逻辑）
        let head_now = shared.head();
        let settled = head_now != seq
            || ((err_some_or(&err, idle))
                && (desc.is_empty() || ok)
                && shared.frontier.load(Ordering::SeqCst) <= seq);
        let _ = (frontier,);
        let e_opt = err.as_ref();
        if settled {
            gap_since = None;
        } else if gap_since.is_none() {
            gap_since = Some(now_instant());
        } else if gap_since.expect("set").elapsed() >= SLOT_STALL_TIMEOUT {
            return Err(io::Error::other(format!(
                "Drive slot {seq} did not become readable: {}",
                e_opt.map(|e| e.to_string()).unwrap_or_default()
            )));
        }
        fetch_wait(run_token, ahead_token, delay, kind, &mut wake_rx, reached.as_mut()).await;
    }
}

fn err_some_or(err: &Option<io::Error>, idle: bool) -> bool {
    err.is_none() || idle
}

async fn reader_read_frame(
    shared: &Arc<ReaderShared>,
    f: SlotFrame,
    events_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<FrameOutcome> {
    match f.mode {
        SLOT_END => return Ok(FrameOutcome::End),
        SLOT_ERR => {
            return Err(io::Error::other(format!("peer could not store segment {}", f.seq)));
        },
        _ if f.size > SLOT_MAX_FRAME => return Err(drive_size_error()),
        _ => {},
    }
    if f.mode == SLOT_INLINE {
        let len = f.data.len();
        events_tx
            .send(f.data)
            .await
            .map_err(|_| io::Error::other("slot reader body channel closed"))?;
        shared.delivery.observe(now_instant(), len);
        shared.confirm_read(f.seq);
        return Ok(FrameOutcome::Done);
    }
    // stream 模式：媒体体经 store.read_frame_stream（block tag + Range）。
    let depth = shared.table.slots.len() as i64;
    let id = shared.table.slots[(f.seq.rem_euclid(depth)) as usize].clone();
    let charge = u32::try_from(f.size).unwrap_or(u32::MAX);
    let permit = shared.budget.clone().try_acquire_many_owned(charge).ok();
    let res =
        shared.store.read_frame_stream(&id, &f, events_tx, Arc::clone(&shared.verified)).await;
    drop(permit);
    res?;
    shared.delivery.observe(now_instant(), f.size);
    shared.confirm_read(f.seq);
    shared.advance_verified(f.seq);
    Ok(FrameOutcome::Done)
}

async fn slot_reader_ack_loop(shared: Arc<ReaderShared>) {
    let mut sent = SlotCredit { mask: SlotMask::default(), seq: -1, rate: 0 };
    let mut name = format!("{}/w", shared.table.name);
    let mut ack_rx = shared.ack_gen.subscribe();
    loop {
        if shared.run_token.is_cancelled() || shared.peer_end.load(Ordering::SeqCst) {
            return;
        }
        let current = *shared.writer.local_credit.lock();
        if advances(&current, sent.seq, sent.mask) {
            let demand = shared.request_through.load(Ordering::SeqCst) - 1;
            let skip =
                demand <= sent.seq && current.seq - sent.seq < shared.table.slots.len() as i64;
            if !skip && !shared.writer.credit_carried(current) {
                let file =
                    DriveFile { description: encode_watermark(&current), ..DriveFile::default() };
                match shared
                    .store
                    .write_file(&shared.table.watermark, &name, file, None, &[], None)
                    .await
                {
                    Ok(()) => {},
                    Err(e) => {
                        if shared.peer_end.load(Ordering::SeqCst) {
                            return;
                        }
                        shared
                            .fail(io::Error::other(format!("cannot publish Drive watermark: {e}")));
                        return;
                    },
                }
                sent = current;
                name = String::new();
                continue;
            }
        }
        tokio::select! {
            _ = ack_rx.changed() => {},
            _ = shared.run_token.cancelled() => return,
        }
    }
}

async fn slot_reader_run(
    shared: Arc<ReaderShared>,
    tasks: SessionTasks,
    tx: mpsc::Sender<Vec<u8>>,
) {
    let ack_shared = Arc::clone(&shared);
    if let Err(e) = tasks.spawn(async move { slot_reader_ack_loop(ack_shared).await }) {
        shared.fail(io::Error::other(format!("slot reader ack loop spawn rejected: {e}")));
    }
    struct Job {
        events_rx: mpsc::Receiver<Vec<u8>>,
        result_rx: oneshot::Receiver<io::Result<FrameOutcome>>,
        ahead_cancel: CancelSource,
    }
    let width = shared.table.slots.len();
    let mut jobs: std::collections::VecDeque<Job> =
        std::collections::VecDeque::with_capacity(width);
    while !shared.run_token.is_cancelled() && !shared.peer_end.load(Ordering::SeqCst) {
        while jobs.len() < width {
            let seq = shared.head() + jobs.len() as i64;
            let (events_tx, events_rx) = mpsc::channel::<Vec<u8>>(2);
            let (result_tx, result_rx) = oneshot::channel();
            let (ahead_cancel, ahead_token) = cancel_pair();
            let fetch_shared = Arc::clone(&shared);
            let run_token = shared.run_token.clone();
            let spawn_res = tasks.spawn(async move {
                slot_fetch(fetch_shared, run_token, ahead_token, seq, events_tx, result_tx).await;
            });
            let result_rx = match spawn_res {
                Ok(_) => result_rx,
                Err(e) => {
                    let (tx2, rx2) = oneshot::channel();
                    let _ =
                        tx2.send(Err(io::Error::other(format!("slot fetch spawn rejected: {e}"))));
                    rx2
                },
            };
            jobs.push_back(Job { events_rx, result_rx, ahead_cancel });
        }
        let Some(mut job) = jobs.pop_front() else { break };
        job.ahead_cancel.cancel();
        loop {
            let chunk = tokio::select! {
                c = job.events_rx.recv() => c,
                _ = shared.run_token.cancelled() => None,
            };
            let Some(chunk) = chunk else { break };
            if shared.run_token.is_cancelled() {
                break;
            }
            if !shared.writer.is_closing() && tx.send(chunk).await.is_err() {
                // 消费端已丢弃：继续验证与信用推进（Go 同款）。
            }
            shared.touch_active();
        }
        if shared.run_token.is_cancelled() {
            break;
        }
        let result = tokio::select! {
            r = &mut job.result_rx => match r {
                Ok(r) => r,
                Err(_) => Err(io::Error::other("slot fetch task vanished")),
            },
            _ = shared.run_token.cancelled() => Err(io::Error::other("context canceled")),
        };
        match result {
            Ok(FrameOutcome::End) => {
                shared.peer_end.store(true, Ordering::SeqCst);
                shared.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
                break;
            },
            Ok(FrameOutcome::Done) => {},
            Err(e) => {
                if !shared.run_token.is_cancelled() {
                    shared.fail(e);
                }
                break;
            },
        }
        if shared.run_token.is_cancelled() {
            break;
        }
        let rate = shared.delivery.observe(now_instant(), 0);
        {
            let mut credit = shared.writer.local_credit.lock();
            let mut v = *credit;
            v.mask = v.mask.shifted(1);
            v.seq += 1;
            v.rate = rate;
            *credit = v;
        }
        shared.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
    }
    // 退出：确保错误面可见（非正常 END 的取消）。
    if !shared.peer_end.load(Ordering::SeqCst) && shared.error.lock().is_none() {
        if let Some(writer_err) = shared.writer.error_text() {
            shared.set_err(io::Error::other(writer_err));
        } else if shared.run_token.is_cancelled() {
            shared.set_err(io::Error::other("context canceled"));
        }
    }
    shared.run_cancel.cancel();
    shared.ack_gen.send_modify(|v| *v = v.wrapping_add(1));
    shared.done.send_replace(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_matches_go_constants_and_vectors() {
        assert_eq!(SLOT_DESCRIPTOR_LEN, 13);
        assert_eq!(SLOT_ACK_OFFSET, 21);
        assert_eq!(SLOT_HEADER_LEN, 41);
        assert_eq!(SLOT_INLINE_LIMIT, 16 << 10);
        assert_eq!(SLOT_MAX_MEDIA_BODY, 1_258_291);
        assert_eq!(SLOT_MAX_UPLOAD_FRAME, 1_258_251);
        assert_eq!(SLOT_MAX_UPLOAD_FRAME, 1_258_291 - 5 * 8);
        assert_eq!(slot_blocks(0), 0);
        assert_eq!(slot_blocks(1), 1);
        assert_eq!(slot_blocks(SLOT_TAG_BLOCK), 1);
        assert_eq!(slot_blocks(SLOT_TAG_BLOCK + 1), 2);

        // 内联帧 seq=7, 载荷 "hello", ack = {seq:-1, rate:0, mask 0}。
        let f = SlotFrame::inline(7, b"hello".to_vec());
        let wire = f.wire_bytes();
        assert_eq!(&wire[..8], b"XDRVSL07");
        assert_eq!(&wire[8..16], &7i64.to_be_bytes());
        assert_eq!(wire[16], SLOT_INLINE);
        assert_eq!(&wire[17..21], &5u32.to_be_bytes());
        assert_eq!(&wire[21..29], &(-1i64).to_be_bytes());
        assert_eq!(&wire[29..37], &0i64.to_be_bytes());
        assert_eq!(&wire[37..41], &0u32.to_be_bytes());
        assert_eq!(&wire[41..], b"hello");
        assert_eq!(wire.len(), 46);
        // 固定 base64 向量（golden）：与 Go base64.StdEncoding 一致。
        let desc = base64_encode(&wire, Base64Alphabet::Std, true);
        assert_eq!(desc, "WERSVlNMMDcAAAAAAAAABwEAAAAF//////////8AAAAAAAAAAAAAAABoZWxsbw==");
        let decoded = decode_slot(&desc).expect("decode");
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.mode, SLOT_INLINE);
        assert_eq!(decoded.size, 5);
        assert_eq!(decoded.data, b"hello");
        assert_eq!(decoded.ack.seq, -1);
        assert_eq!(decoded.ack.rate, 0);
        assert!(!decoded.request_w1);

        // 宽帧（mask 高字）：words = 1，header = 41 + 1 + 4 = 46。
        let mut wide = SlotFrame::stream(300, vec![0; 0]);
        wide.size = 512;
        wide.ack = SlotCredit {
            mask: SlotMask { words: [0, 0x8000_0001, 0, 0, 0, 0, 0, 0] },
            seq: 299,
            rate: 1234,
        };
        wide.request_w1 = true;
        let wire = wide.wire_bytes();
        assert_eq!(&wire[..8], b"XDRVSL08");
        assert_eq!(wire[41], 1u8, "wide word count");
        assert_eq!(&wire[42..46], &0x8000_0001u32.to_be_bytes());
        assert_eq!(wire.len(), 46);
        assert_eq!(&wire[37..41], &1u32.to_be_bytes(), "requestW1 shares mask bit 0");
        let decoded = decode_slot(&base64_encode(&wire, Base64Alphabet::Std, true)).unwrap();
        assert_eq!(decoded.ack.seq, 299);
        assert_eq!(decoded.ack.rate, 1234);
        assert_eq!(decoded.ack.mask.words[0], 0);
        assert!(decoded.ack.mask.words[0] & 1 == 0);
        assert_eq!(decoded.ack.mask.words[1], 0x8000_0001);
        assert!(decoded.request_w1);
        assert_eq!(decoded.mode, SLOT_STREAM);
        assert_eq!(decoded.size, 512);

        // 终止帧。
        for (mode, frame) in [(SLOT_END, SlotFrame::end(9)), (SLOT_ERR, SlotFrame::err(10))] {
            let d = decode_slot(&base64_encode(&frame.wire_bytes(), Base64Alphabet::Std, true))
                .unwrap();
            assert_eq!(d.mode, mode);
            assert_eq!(d.size, 0);
            assert!(d.data.is_empty());
        }
        // 非法形态（Go decodeSlot 拒绝面）。
        let mut bad = Vec::new();
        bad.push(String::new());
        bad.push("not-base64".to_string());
        // 旧魔数 XDRVSL01 必须拒。
        let mut old = SlotFrame::inline(1, b"x".to_vec()).wire_bytes();
        old[..8].copy_from_slice(b"XDRVSL01");
        bad.push(base64_encode(&old, Base64Alphabet::Std, true));
        // inline 帧 size 与载荷不符。
        let mut mismatch = SlotFrame::inline(1, b"abc".to_vec()).wire_bytes();
        mismatch[17..21].copy_from_slice(&4u32.to_be_bytes());
        bad.push(base64_encode(&mismatch, Base64Alphabet::Std, true));
        // stream 帧却带内联数据。
        let mut stream_bad = SlotFrame::stream(2, b"x".to_vec()).wire_bytes();
        stream_bad[16] = SLOT_STREAM;
        bad.push(base64_encode(&stream_bad, Base64Alphabet::Std, true));
        for b in bad {
            assert!(decode_slot(&b).is_none(), "{b:?} decoded");
        }
        // 拒绝 seq<0 / size>16MiB。
        let mut neg = SlotFrame::inline(0, b"a".to_vec()).wire_bytes();
        neg[8..16].copy_from_slice(&(-1i64).to_be_bytes());
        assert!(decode_slot(&base64_encode(&neg, Base64Alphabet::Std, true)).is_none());
        let mut huge = SlotFrame::stream(1, b"".to_vec()).wire_bytes();
        huge[17..21].copy_from_slice(&((16usize << 20) as u32 + 1).to_be_bytes());
        assert!(decode_slot(&base64_encode(&huge, Base64Alphabet::Std, true)).is_none());
    }

    #[test]
    fn hint_roundtrip_and_binding() {
        let mut f = SlotFrame::inline(5, b"abc".to_vec());
        f.request_w1 = true;
        let hint = f.hint();
        assert_eq!(hint.len(), 20);
        let p = previous_hint(&hint, 6).expect("hint");

        assert_eq!(p.seq, 5);
        assert_eq!(p.mode, SLOT_INLINE);
        assert_eq!(p.size, 3);
        assert!(p.request_w1);
        assert_eq!(p.ack.seq, -1);
        assert!(previous_hint(&hint, 5).is_none(), "seq must bind seq-1");
        assert!(previous_hint(&hint, 7).is_none());
        assert!(previous_hint("AAAA", 6).is_none());
        // 非法 mode / size 拒绝。
        let mut bad = f.clone();
        bad.mode = SLOT_END;
        assert!(previous_hint(&bad.hint(), 6).is_none());
        let mut zero = SlotFrame::inline(5, Vec::new());
        zero.size = 0;
        assert!(previous_hint(&zero.hint(), 6).is_none());
        let mut big = SlotFrame::stream(5, b"".to_vec());
        big.size = SLOT_MAX_FRAME + 1;
        assert!(previous_hint(&big.hint(), 6).is_none());
        let mut over = SlotFrame::inline(5, b"".to_vec());
        over.size = SLOT_INLINE_LIMIT + 1;
        assert!(previous_hint(&over.hint(), 6).is_none());
    }

    #[test]
    fn mask_operations_match_go() {
        let mut m = SlotMask::default();
        assert!(!m.has(0));
        assert!(!m.has(1), "head bit reserved");
        m.set(2);
        assert!(m.has(2));
        assert!(!m.has(1));
        // bounded width 1 清掉所有（bit0 也清）。
        let b = m.bounded(1);
        assert!(b.is_zero());
        assert!(m.bounded(2).has(2));
        assert!(!m.bounded(1).has(2));
        // shifted 1：bit2 → bit1（has(1) 恒 false 因保留位）。
        let s = m.shifted(1);
        assert!(!s.has(1));
        m.set(3);
        let s = m.shifted(1);
        assert!(s.has(2));
        // 跨字位移：word1 bit1（offset 34）右移 32 → word0 bit1（offset 2）。
        let m2 = SlotMask { words: [0, 1 << 1, 0, 0, 0, 0, 0, 0] };
        let s2 = m2.shifted(32);
        assert!(s2.has(2));
        assert_eq!(m2.extra(), 1);
        let merged = m2.with(SlotMask { words: [1 << 1, 0, 0, 0, 0, 0, 0, 0] });
        assert!(merged.has(2) && merged.has(34));
        assert!(m2.bounded(2).is_zero());
        // 偏移 >= 256 全清。
        assert!(m2.shifted(256).is_zero());
    }

    #[test]
    fn credit_bounds_validation_and_watermark_json() {
        let depth = 8usize;
        let last = 10i64;
        // seq=-1 要求 rate==0 且 mask 非空。
        let mut a = SlotCredit { mask: SlotMask::default(), seq: -1, rate: 0 };
        assert!(bound_and_validate(a, last, depth).is_none());
        a.mask.set(2);
        let v = bound_and_validate(a, last, depth).unwrap();
        assert_eq!(v.mask, a.mask);
        // seq 超 last → 拒。
        let mut b = SlotCredit { mask: SlotMask::default(), seq: 11, rate: 0 };
        b.mask.set(2);
        assert!(bound_and_validate(b, last, depth).is_none());
        // rate 上限。
        let max = (SLOT_MAX_FRAME * MAX_CONCURRENCY) as i64;
        let c = SlotCredit { mask: SlotMask::default(), seq: 1, rate: max + 1 };
        assert!(bound_and_validate(c, last, depth).is_none());
        let c = SlotCredit { mask: SlotMask::default(), seq: 1, rate: max };
        assert!(bound_and_validate(c, last, depth).is_some());

        // 选择性确认：delta=2 mask bit2。
        let mut d = SlotCredit { seq: 0, ..Default::default() };
        d.mask.set(2);
        assert!(!selectively_confirms(&d, 0));
        assert!(!selectively_confirms(&d, 1));
        assert!(selectively_confirms(&d, 2));
        assert!(!selectively_confirms(&d, 3));
        // advances。
        assert!(advances(
            &SlotCredit { mask: SlotMask::default(), seq: 2, rate: 0 },
            1,
            SlotMask::default()
        ));
        assert!(advances(&d, 0, SlotMask::default()));
        let zero = SlotMask::default();
        assert!(advances(&d, 0, SlotMask::default()));
        assert!(!advances(&SlotCredit { seq: 0, ..Default::default() }, 0, zero));

        // 水位线 JSON（Go 字段序 m,s,r,x）。
        let credit = SlotCredit {
            mask: SlotMask { words: [0x0000_0004, 0x0000_0001, 0, 0, 0, 0, 0, 0] },
            seq: 42,
            rate: 777,
        };
        let json = encode_watermark(&credit);
        assert_eq!(json, "{\"m\":4,\"s\":42,\"r\":777,\"x\":[1]}");
        let parsed = decode_watermark(&json).unwrap();
        assert_eq!(parsed, credit);
        let plain = decode_watermark("{\"m\":2,\"s\":5,\"r\":9}").unwrap();
        assert_eq!(plain.mask.words, [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(plain.seq, 5);
        assert_eq!(plain.rate, 9);
        // 空对象保持 Seq/Rate=-1（Go 预置）。
        let empty = decode_watermark("{}").unwrap();
        assert_eq!((empty.seq, empty.rate), (-1, -1));
        assert!(decode_watermark("not json").is_none());
        assert!(decode_watermark("{\"m\":0,\"s\":1,\"r\":0,\"x\":[1,2,3,4,5,6,7,8]}").is_none());
    }

    #[test]
    fn ring_json_lazy_decode_binding() {
        let ids: Vec<String> = (0..2 * (3 + 1) + 1).map(|i| format!("id-{i}")).collect();
        let r = lazy_ring("sess", 3, &ids);
        assert!(r.lazy);
        assert_eq!(r.up.slots, vec!["id-0", "id-1", "id-2"]);
        assert_eq!(r.up.watermark, "id-3");
        assert_eq!(r.down.slots, vec!["id-4", "id-5", "id-6"]);
        assert_eq!(r.down.watermark, "id-7");
        assert_eq!(r.up.name, "streams/sess/c2s");
        let mut ring = r.clone();
        ring.first = b"hi".to_vec();
        let encoded = encode_ring(&ring);
        let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(json["lazy"], true);
        assert_eq!(json["u"]["s"][0], "id-0");
        assert_eq!(json["first"], "aGk=");
        let mut unchecked = HashMap::new();
        let decoded = decode_ring(&encoded, "sess", &mut unchecked).expect("decode");
        assert_eq!(decoded.up.slots, ring.up.slots);
        assert_eq!(decoded.down.watermark, "id-7");
        assert_eq!(decoded.first, b"hi");
        assert_eq!(unchecked.get("id-0").map(String::as_str), Some("streams~sess~c2s~s0"));
        assert_eq!(unchecked.get("id-7").map(String::as_str), Some("streams~sess~s2c~w"));

        // lazy 缺失/false 拒绝。
        let mut no_lazy = ring.clone();
        no_lazy.lazy = false;
        let mut u = HashMap::new();
        assert!(decode_ring(&encode_ring(&no_lazy), "sess", &mut u).is_none());
        // first 超 16KiB 拒绝。
        let mut big_first = ring.clone();
        big_first.first = vec![1; SLOT_INLINE_LIMIT + 1];
        let mut u = HashMap::new();
        assert!(decode_ring(&encode_ring(&big_first), "sess", &mut u).is_none());
        // 重复 ID 拒绝。
        let mut dup = ring.clone();
        dup.first.clear();
        dup.down.slots[0] = dup.up.slots[0].clone();
        let mut u = HashMap::new();
        assert!(decode_ring(&encode_ring(&dup), "sess", &mut u).is_none());
        // 非法 ID 字符拒绝。
        let mut bad = ring.clone();
        bad.first.clear();
        let mut bad_ids = ids.clone();
        bad_ids[0] = "bad/id".to_string();
        bad.lazy = true;
        let br = lazy_ring("sess", 3, &bad_ids);
        assert!(decode_ring(&encode_ring(&br), "sess", &mut u).is_none());
        // 空槽位表拒绝。
        let mut zero = ring.clone();
        zero.up.slots.clear();
        let mut u = HashMap::new();
        assert!(decode_ring(&encode_ring(&zero), "sess", &mut u).is_none());
        // 超 256 槽拒绝。
        let deep_ids: Vec<String> = (0..2 * (257 + 1) + 1).map(|i| format!("d{i}")).collect();
        let deep = lazy_ring("sess", 257, &deep_ids);
        let mut u = HashMap::new();
        assert!(decode_ring(&encode_ring(&deep), "sess", &mut u).is_none());
    }

    #[test]
    fn need_credit_matches_go_thresholds() {
        assert!(!need_credit(0, 8, 0, 4 << 20));
        assert!(need_credit(5, 8, 0, 4 << 20), "5/8 of depth 8 = 5");
        assert!(!need_credit(4, 8, 0, 4 << 20));
        assert!(need_credit(0, 8, 2 << 20, 4 << 20), "half window");
        assert!(!need_credit(0, 8, (2 << 20) - 1, 4 << 20));
    }
}
