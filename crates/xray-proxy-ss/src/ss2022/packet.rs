//! SS-2022 UDP 帧编解码（SIP022 UDP）。
//!
//! 对齐 Go `proxy/shadowsocks_2022/packet.go`（v26.9.30 终态，65e853ed+00863626
//! 去 sing 重写后的 `UDPCodec`/`ClientUDPSession`/`ServerUDPSession`）。
//!
//! # 帧格式（AES cipher，支持 n 层 PSK；chacha 见下）
//!
//! client → server（多用户 n 层 PSK，单用户 n=1）：
//! ```text
//! [0:16]             AES-ECB(psk_list[0], sessionId_be8 || packetId_be8)
//! [16:16+(n-1)*16]   EIH[i] = AES-ECB(psk_list[i],
//!                                psk_identity(psk_list[i+1]) XOR (sessionId||packetId))
//! [16+(n-1)*16:]     AEAD(SessionKey(psk_list[n-1], sessionId_be8),
//!                          nonce=(sessionId||packetId)[4..16])
//!                      .seal(type=0 || ts_be8 || padLen_be2 || padding || addr || payload)
//! ```
//!
//! server → client（无 EIH，回包恒 padding=0）：
//! ```text
//! [0:16]   AES-ECB(psk, serverSessionId_be8 || serverPacketId_be8)
//! [16:]    AEAD(SessionKey(psk, serverSessionId_be8),
//!               nonce=(serverSessionId||serverPacketId)[4..16])
//!              .seal(type=1 || ts_be8 || clientSessionId_be8 || padLen_be2 || padding || addr || payload)
//! ```
//!
//! # chacha20-poly1305（SIP022 §4，仅单 PSK）
//!
//! 无 ECB 包头、无 EIH、无 session subkey 派生：24B 随机 nonce 明文前缀 +
//! XChaCha20-Poly1305(finalPSK) 直 seal，sessionId/packetId 在 AEAD 明文头：
//! ```text
//! [0:24]  nonce（明文随机）
//! [24:]   XChaCha20Poly1305(psk).seal(sessionId || packetId || type || ts
//!                                        || [clientSessionId] || padLen || padding || addr || payload)
//! ```
//! 多 PSK + chacha 出站/codec 构造即硬错（Go outbound.go:48-50 /
//! packet.go NewUDPPacketCodec）。
//!
//! 与 TCP EIH 的差异：UDP EIH 用 **raw iPSK** 直接作 ECB 密钥（TCP 用
//! salt 派生的 identity subkey），且明文是与包头头的 XOR。

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

use parking_lot::Mutex;
use xray_common::net::address::Address;
use xray_crypto::aead::{AeadCipher, Aes128Gcm, Aes256Gcm, XChaCha20Poly1305Aead};

use crate::{
    error::{Result, SsError},
    protocol::{read_address_port_ss, write_address_port_ss},
    ss2022::key::{CipherKind2022, derive_psk, derive_session_subkey, ecb_block, psk_identity},
};

/// client 帧类型字节。
pub const HEADER_TYPE_CLIENT: u8 = 0;
/// server 帧类型字节。
pub const HEADER_TYPE_SERVER: u8 = 1;
/// 最大 padding 长度（Go `MaxPaddingLength`）。
pub const MAX_PADDING_LENGTH: usize = 900;
/// 时间戳容忍窗口（秒，Go ±30s）。
pub const TIMESTAMP_TOLERANCE_SECS: i64 = 30;

/// 包头长度（sessionId 8B + packetId 8B）。
const PACKET_HEADER_LEN: usize = 16;
/// chacha UDP nonce 长度（XChaCha20-Poly1305，SIP022 §4 / Go PacketNonceSize）。
const UDP_CHACHA_NONCE_SIZE: usize = 24;
/// AEAD 最小明文：type(1) + ts(8) + 2/8 + padLen(2) + addr(7) 。
const MIN_PLAINTEXT: usize = 1 + 8 + 2 + 7;

/// UDP 包会话当前 Unix 秒（Go `packet.go` 同语义）。
fn now_unix() -> i64 {
    xray_frame::compat::clock()
        .now_system()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `now` 与 `ts` 之差是否在容忍窗口内（溢出安全：`abs_diff` 对极端 `ts` 给出
/// 精确 u64 距离；`now - ts` 会回绕、`i64::MIN.abs()` 会 panic/留负值）。
fn timestamp_within_tolerance(now: i64, ts: i64) -> bool {
    now.abs_diff(ts) <= TIMESTAMP_TOLERANCE_SECS as u64
}

/// UDP 明文时间戳校验（client/server 两个解析器共用，防逻辑漂移）。
fn check_timestamp(ts: i64) -> Result<()> {
    let now = now_unix();
    if !timestamp_within_tolerance(now, ts) {
        return Err(SsError::Ss2022TimestampCheck(format!("diff {}s", now.abs_diff(ts))));
    }
    Ok(())
}

/// chacha + 多 PSK 硬错（Go outbound.go:48-50 / packet.go NewUDPPacketCodec）。
fn ensure_psk_list_len(kind: CipherKind2022, psk_list: &[Vec<u8>]) -> Result<()> {
    if kind == CipherKind2022::ChaCha20Poly1305 && psk_list.len() > 1 {
        return Err(SsError::Ss2022UnsupportedMethod(
            "multi-key is not supported for chacha20-poly1305".to_string(),
        ));
    }
    Ok(())
}

/// UDP 会话 AEAD（Go `newUDPCodec`/`NewClientSession`/`EnsureServerState`）：
/// AES → `SessionKey(psk, session_salt)` 派生后 AES-GCM；
/// chacha → XChaCha20-Poly1305 以 raw PSK 直作 key（SIP022 §4，24B nonce）。
fn udp_aead(
    kind: CipherKind2022,
    psk: &[u8],
    session_salt: &[u8],
) -> Result<Box<dyn AeadCipher + Send + Sync>> {
    match kind {
        CipherKind2022::Aes128Gcm => {
            let subkey = derive_session_subkey(psk, session_salt, kind);
            Ok(Box::new(Aes128Gcm::new(&subkey)?))
        },
        CipherKind2022::Aes256Gcm => {
            let subkey = derive_session_subkey(psk, session_salt, kind);
            Ok(Box::new(Aes256Gcm::new(&subkey)?))
        },
        CipherKind2022::ChaCha20Poly1305 => Ok(Box::new(XChaCha20Poly1305Aead::new(psk)?)),
    }
}

// ============================================================================
// 重放窗口
// ============================================================================

/// packetId 重放窗口，sing `slidingwindow.go` 同构翻译：
/// `last`（最高已见 counter）+ 128 块 × 64 bit ring，窗口宽 127×64=8128。
///
/// Check 语义：超前（> last）接受；落后窗口（last-counter > 8128）**直接拒绝**
/// （淘汰后旧 id 不可能重新接受，对齐 Go bitmap；此前 BTreeSet 淘汰最小 id
/// 后旧 id 会重新放行，弱于 Go）；窗口内查 bit。
#[derive(Debug)]
pub struct SlidingWindow {
    last: u64,
    ring: [u64; SW_RING_BLOCKS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self { last: 0, ring: [0u64; SW_RING_BLOCKS] }
    }
}

const SW_BLOCK_BIT_LOG: u64 = 6; // 1<<6 == 64 bits
const SW_BLOCK_BITS: u64 = 1 << SW_BLOCK_BIT_LOG; // must be power of 2
const SW_RING_BLOCKS: usize = 1 << 7; // must be power of 2
const SW_BLOCK_MASK: u64 = (SW_RING_BLOCKS - 1) as u64;
const SW_BIT_MASK: u64 = SW_BLOCK_BITS - 1;
const SW_SIZE: u64 = ((SW_RING_BLOCKS - 1) as u64) * SW_BLOCK_BITS;

impl SlidingWindow {
    /// id 未见过（可接受）返回 true（sing `SlidingWindow.Check`）。
    #[must_use]
    pub fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true; // ahead of window
        }
        if self.last - counter > SW_SIZE {
            return false; // behind window
        }
        // In window. Check bit.
        let block_index = (counter >> SW_BLOCK_BIT_LOG) & SW_BLOCK_MASK;
        let bit_index = counter & SW_BIT_MASK;
        (self.ring[block_index as usize] >> bit_index) & 1 == 0
    }

    /// 记录 id（sing `SlidingWindow.Add`；超前时推进 last 并清空跳过的块）。
    pub fn add(&mut self, counter: u64) {
        let block_index = counter >> SW_BLOCK_BIT_LOG;
        if counter > self.last {
            let mut last_block_index = self.last >> SW_BLOCK_BIT_LOG;
            let mut diff = block_index - last_block_index;
            if diff > SW_RING_BLOCKS as u64 {
                diff = SW_RING_BLOCKS as u64;
            }
            for _ in 0..diff {
                last_block_index = (last_block_index + 1) & SW_BLOCK_MASK;
                self.ring[last_block_index as usize] = 0;
            }
            self.last = counter;
        }
        let block_index = block_index & SW_BLOCK_MASK;
        let bit_index = counter & SW_BIT_MASK;
        self.ring[block_index as usize] |= 1 << bit_index;
    }
}

// ============================================================================
// 内部：帧明文区解析/构造
// ============================================================================

/// DNS(53) 且 payload 较短时加随机 padding（对齐 Go WritePacket）。
fn padding_len_for(port: u16, payload_len: usize) -> usize {
    if port == 53 && payload_len < MAX_PADDING_LENGTH {
        rand::random::<u32>() as usize % (MAX_PADDING_LENGTH - payload_len) + 1
    } else {
        0
    }
}

/// 构造 client 帧明文区：type || ts || padLen || padding || addr || payload（追加写入 `out`）。
fn build_client_plaintext_into(
    addr: &Address,
    port: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let pad = padding_len_for(port, payload.len());
    out.reserve(MIN_PLAINTEXT + pad + payload.len() + 4);
    out.push(HEADER_TYPE_CLIENT);
    out.extend_from_slice(&now_unix().to_be_bytes());
    out.extend_from_slice(&(pad as u16).to_be_bytes());
    out.resize(out.len() + pad, 0);
    write_address_port_ss(out, addr, port)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// 构造 server 帧明文区：type || ts || clientSessionId || padLen || padding || addr || payload
/// （追加写入 `out`）。Go `EncodeServerPacket` 回包恒 padding=0（两种 cipher 均如此），此处对齐。
fn build_server_plaintext_into(
    client_session_id: u64,
    addr: &Address,
    port: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    out.reserve(MIN_PLAINTEXT + 8 + payload.len() + 4);
    out.push(HEADER_TYPE_SERVER);
    out.extend_from_slice(&now_unix().to_be_bytes());
    out.extend_from_slice(&client_session_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    write_address_port_ss(out, addr, port)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// 解析 client 帧明文区（server 侧）：type/ts/pad/addr/payload；payload 写入 `payload_out`。
fn parse_client_plaintext(mut plain: &[u8], payload_out: &mut Vec<u8>) -> Result<(Address, u16)> {
    if plain.len() < MIN_PLAINTEXT {
        return Err(SsError::InsufficientData(plain.len()));
    }
    let ty = plain[0];
    if ty != HEADER_TYPE_CLIENT {
        return Err(SsError::Ss2022InvalidHeaderType(ty));
    }
    let ts = i64::from_be_bytes(
        plain[1..9].try_into().expect("plain.len() >= MIN_PLAINTEXT checked above"),
    );
    check_timestamp(ts)?;
    let pad = u16::from_be_bytes(
        plain[9..11].try_into().expect("plain.len() >= MIN_PLAINTEXT checked above"),
    ) as usize;
    plain = &plain[11..];
    if plain.len() < pad {
        return Err(SsError::InsufficientData(plain.len()));
    }
    plain = &plain[pad..];
    let (addr, port, used) = read_address_port_ss(plain)?;
    payload_out.clear();
    payload_out.extend_from_slice(&plain[used..]);
    Ok((addr, port))
}

/// 解析 server 帧明文区（client 侧）：type/ts/clientSessionId/pad/addr/payload；
/// payload 写入 `payload_out`。
fn parse_server_plaintext(
    mut plain: &[u8],
    expect_client_session_id: u64,
    payload_out: &mut Vec<u8>,
) -> Result<(Address, u16)> {
    if plain.len() < MIN_PLAINTEXT + 8 {
        return Err(SsError::InsufficientData(plain.len()));
    }
    let ty = plain[0];
    if ty != HEADER_TYPE_SERVER {
        return Err(SsError::Ss2022InvalidHeaderType(ty));
    }
    let ts = i64::from_be_bytes(
        plain[1..9].try_into().expect("plain.len() >= MIN_PLAINTEXT + 8 checked above"),
    );
    check_timestamp(ts)?;
    let csid = u64::from_be_bytes(
        plain[9..17].try_into().expect("plain.len() >= MIN_PLAINTEXT + 8 checked above"),
    );
    if csid != expect_client_session_id {
        return Err(SsError::Ss2022BadClientSessionId);
    }
    let pad = u16::from_be_bytes(
        plain[17..19].try_into().expect("plain.len() >= MIN_PLAINTEXT + 8 checked above"),
    ) as usize;
    plain = &plain[19..];
    if plain.len() < pad {
        return Err(SsError::InsufficientData(plain.len()));
    }
    plain = &plain[pad..];
    let (addr, port, used) = read_address_port_ss(plain)?;
    payload_out.clear();
    payload_out.extend_from_slice(&plain[used..]);
    Ok((addr, port))
}

// ============================================================================
// Client 侧会话
// ============================================================================

/// SS-2022 UDP client 会话（对齐 Go `udpSession` + `clientPacketConn`）。
///
/// 一个 UDP 出站连接持有一个：随机 sessionId + 递增 packetId +
/// 按 sessionId 派生的 AEAD。服务端回包的 remote session 最多保留
/// 当前 + 上一代两代（Go 语义，server 重绑定后旧会话仍可收尾包）。
pub struct ClientUdpSession2022 {
    kind: CipherKind2022,
    /// PSK 链（单用户 [psk]；多用户 [iPSK, uPSK]）。
    psk_list: Vec<Vec<u8>>,
    session_id: u64,
    packet_id: AtomicU64,
    cipher: Box<dyn AeadCipher + Send + Sync>,
    remote: Mutex<RemoteState>,
}

struct RemoteState {
    current: Option<RemoteGeneration>,
    old: Option<RemoteGeneration>,
}

/// 一代 server 会话状态（Go `serverSessionState`）：独立重放窗口 + 最后
/// 成功提交时间（`lastSeen`，两代 60s 时限语义的基准）。
struct RemoteGeneration {
    session_id: u64,
    /// AES：由该 server sessionId 派生的解包 AEAD；chacha 恒 None（整包共用
    /// [`ClientUdpSession2022::cipher`]，SIP022 §4 无 subkey 派生）。
    cipher: Option<Box<dyn AeadCipher + Send + Sync>>,
    window: SlidingWindow,
    last_seen: i64,
}

/// 命中的 server 会话代（Go `current` / `old` 指针）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoteSlot {
    Current,
    Old,
}

impl RemoteState {
    /// Go `ClientUDPSession.findServerSession`：定位命中代，并执行 SIP022
    /// §3.2.4 的两条 60s 约束（旧代静默 >60s 拒绝；旧代活跃 <60s 拒新代）。
    fn find_server_session(&self, session_id: u64, now: i64) -> Result<Option<RemoteSlot>> {
        if let Some(current) = &self.current {
            if current.session_id == session_id {
                return Ok(Some(RemoteSlot::Current));
            }
        }
        if let Some(old) = &self.old {
            if old.session_id == session_id {
                if now - old.last_seen > 60 {
                    return Err(SsError::Ss2022OldServerSessionExpired);
                }
                return Ok(Some(RemoteSlot::Old));
            }
            // Spec §3.2.4: reject newer server sessions when the last packet
            // received from the old session is less than 1 minute old.
            if now - old.last_seen < 60 {
                return Err(SsError::Ss2022TooManyServerSessions);
            }
        }
        Ok(None)
    }

    fn slot(&self, slot: RemoteSlot) -> &RemoteGeneration {
        match slot {
            RemoteSlot::Current => self.current.as_ref().expect("current slot exists"),
            RemoteSlot::Old => self.old.as_ref().expect("old slot exists"),
        }
    }

    fn slot_mut(&mut self, slot: RemoteSlot) -> &mut RemoteGeneration {
        match slot {
            RemoteSlot::Current => self.current.as_mut().expect("current slot exists"),
            RemoteSlot::Old => self.old.as_mut().expect("old slot exists"),
        }
    }

    /// Go `ClientUDPSession.transitionServerSession`：仅完整校验成功后调用；
    /// 锁内二次判定归属后才登记新会话、把当前代降级为上一代。
    fn transition_server_session(
        &mut self,
        session_id: u64,
        cipher: Option<Box<dyn AeadCipher + Send + Sync>>,
        now: i64,
    ) -> Result<RemoteSlot> {
        if let Some(slot) = self.find_server_session(session_id, now)? {
            return Ok(slot);
        }
        let new_state = RemoteGeneration {
            session_id,
            cipher,
            window: SlidingWindow::default(),
            last_seen: now,
        };
        if let Some(previous_current) = self.current.take() {
            self.old = Some(previous_current);
        }
        self.current = Some(new_state);
        Ok(RemoteSlot::Current)
    }
}

/// Go `serverSessionState.commit`：窗口 check+add 与 lastSeen 刷新在同一把
/// 锁内原子完成（调用方持 `remote` 锁）。
fn commit_remote_packet(generation: &mut RemoteGeneration, packet_id: u64, now: i64) -> Result<()> {
    if !generation.window.check(packet_id) {
        return Err(SsError::Ss2022PacketIdNotUnique);
    }
    generation.window.add(packet_id);
    generation.last_seen = now;
    Ok(())
}

impl ClientUdpSession2022 {
    /// 构造 client 会话。sessionId 随机，首个 packetId = 0（Go `packetId--` 后自增）。
    ///
    /// chacha 仅接受单 PSK（多 PSK 硬错，Go `NewUDPPacketCodec`）；AES 的
    /// session AEAD 从 final PSK + sessionId 派生（chacha 用 raw PSK 直作 key）。
    ///
    /// # Errors
    /// - [`SsError::Ss2022UnsupportedMethod`]：chacha + 多 PSK。
    /// - [`SsError::InvalidPassword`]：PSK 长度不匹配。
    pub fn new(kind: CipherKind2022, psk_list: Vec<Vec<u8>>) -> Result<Self> {
        if psk_list.is_empty() {
            return Err(SsError::Ss2022MissingKey);
        }
        let psk_list: Vec<Vec<u8>> =
            psk_list.into_iter().map(|p| derive_psk(&p, kind)).collect::<Result<Vec<_>>>()?;
        ensure_psk_list_len(kind, &psk_list)?;
        let session_id = rand::random::<u64>();
        let cipher = udp_aead(kind, &psk_list[psk_list.len() - 1], &session_id.to_be_bytes())?;
        Ok(Self {
            kind,
            cipher,
            psk_list,
            session_id,
            packet_id: AtomicU64::new(u64::MAX),
            remote: Mutex::new(RemoteState { current: None, old: None }),
        })
    }

    /// 本会话 sessionId。
    #[must_use]
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// 编码一个 client → server UDP 帧。
    ///
    /// # Errors
    /// - [`SsError::AeadSeal`]：AEAD 加密失败。
    pub fn encode(&self, addr: &Address, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut plain = Vec::new();
        self.encode_into(addr, port, payload, &mut out, &mut plain)?;
        Ok(out)
    }

    /// [`Self::encode`] 的 out-param 形态：帧写入 `out`，明文组装用 `plain`
    /// （relay 热路径双 scratch 容量流转，稳态零每包堆分配，AUDIT-PERF-003）。
    ///
    /// # Errors
    /// - [`SsError::AeadSeal`]：AEAD 加密失败。
    pub fn encode_into(
        &self,
        addr: &Address,
        port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<()> {
        // atomic fetch_add 溢出 wrap：u64::MAX + 1 → 0（首包 id=0）
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let hdr = pk_header(self.session_id, packet_id);
        out.clear();
        plain.clear();

        // chacha（SIP022 §4）：无 ECB 头、无 EIH；24B 随机 nonce 明文前缀 +
        // XChaCha(finalPSK) 直 seal，sessionId/packetId 在 AEAD 明文头
        //（Go EncodePacket chacha 分支）。
        if self.kind == CipherKind2022::ChaCha20Poly1305 {
            let nonce: [u8; UDP_CHACHA_NONCE_SIZE] = rand::random();
            out.extend_from_slice(&nonce);
            plain.extend_from_slice(&hdr);
            build_client_plaintext_into(addr, port, payload, plain)?;
            return self
                .cipher
                .seal_into(&nonce, b"", plain, out)
                .map_err(|e| SsError::AeadSeal(e.to_string()));
        }

        let eih_count = self.psk_list.len().saturating_sub(1);
        // 包头 ECB 加密在最前（nonce 用明文头）
        out.extend_from_slice(&ecb_block(self.kind, &self.psk_list[0], &hdr, true)?);
        // EIH：raw iPSK 直接作 ECB key（与 TCP 的 salt 派生不同）
        for i in 0..eih_count {
            let mut pt = psk_identity(&self.psk_list[i + 1]);
            for (b, h) in pt.iter_mut().zip(hdr.iter()) {
                *b ^= h;
            }
            out.extend_from_slice(&ecb_block(self.kind, &self.psk_list[i], &pt, true)?);
        }
        build_client_plaintext_into(addr, port, payload, plain)?;
        // AEAD 密文体
        self.cipher
            .seal_into(&hdr[4..16], b"", plain, out)
            .map_err(|e| SsError::AeadSeal(e.to_string()))
    }

    /// 解码一个 server → client UDP 帧，返回 (来源地址, 端口, payload)。
    ///
    /// 服务端 remote session 最多保留两代（Go `serverSessionState` 两代词）；
    /// 会话状态/`last_seen` 仅在完整解密+解析成功后提交（Go `commit`）。
    ///
    /// # Errors
    /// - [`SsError::InsufficientData`]：包过短。
    /// - [`SsError::Ss2022PacketIdNotUnique`]：重放。
    /// - [`SsError::AeadOpen`]：解密失败。
    /// - [`SsError::Ss2022BadClientSessionId`]：clientSessionId 不匹配。
    /// - [`SsError::Ss2022TooManyServerSessions`]：旧代会话 60s 内仍活跃时拒绝新代。
    /// - [`SsError::Ss2022OldServerSessionExpired`]：旧代会话静默超过 60s。
    pub fn decode(&self, pkt: &[u8]) -> Result<(Address, u16, Vec<u8>)> {
        let mut payload = Vec::new();
        let (addr, port) = self.decode_into(pkt, &mut payload)?;
        Ok((addr, port, payload))
    }

    /// [`Self::decode`] 的 out-param 形态：payload 写入 `payload_out`（relay
    /// 热路径每包复用 scratch，AUDIT-PERF-003）。
    ///
    /// # Errors
    /// 与 [`Self::decode`] 一致。
    pub fn decode_into(&self, pkt: &[u8], payload_out: &mut Vec<u8>) -> Result<(Address, u16)> {
        let now = now_unix();
        self.decode_into_at(pkt, payload_out, now)
    }

    /// 注入 `now`（秒）的解码入口：两代会话 60s 语义可确定性单测；包时间戳
    /// 校验仍按真实墙钟（Go `parsePlainUDPPacket` 同口径）。
    #[cfg(test)]
    fn decode_at(&self, pkt: &[u8], now: i64) -> Result<(Address, u16, Vec<u8>)> {
        let mut payload = Vec::new();
        let (addr, port) = self.decode_into_at(pkt, &mut payload, now)?;
        Ok((addr, port, payload))
    }

    fn decode_into_at(
        &self,
        pkt: &[u8],
        payload_out: &mut Vec<u8>,
        now: i64,
    ) -> Result<(Address, u16)> {
        if self.kind == CipherKind2022::ChaCha20Poly1305 {
            return self.decode_chacha_into_at(pkt, payload_out, now);
        }
        if pkt.len() < PACKET_HEADER_LEN + MIN_PLAINTEXT {
            return Err(SsError::InsufficientData(pkt.len()));
        }
        let last = &self.psk_list[self.psk_list.len() - 1];
        let hdr = ecb_block(
            self.kind,
            last,
            pkt[..16]
                .try_into()
                .expect("pkt.len() >= PACKET_HEADER_LEN + MIN_PLAINTEXT checked above"),
            false,
        )?;
        let session_id =
            u64::from_be_bytes(hdr[..8].try_into().expect("hdr is the 16B ecb_block output"));
        let packet_id =
            u64::from_be_bytes(hdr[8..].try_into().expect("hdr is the 16B ecb_block output"));

        let mut st = self.remote.lock();
        let slot = st.find_server_session(session_id, now)?;
        if let Some(slot) = slot {
            // Go AES 分支：既有会话先重放快速拒绝（CheckPacketID），再解密。
            if !st.slot(slot).window.check(packet_id) {
                return Err(SsError::Ss2022PacketIdNotUnique);
            }
        }
        // 新 server session：AES body cipher 从 finalPSK + 新 sessionId 派生
        //（Go DecodePacket 的 bodyAead == nil 分支）。
        let candidate_cipher = match slot {
            Some(_) => None,
            None => Some(udp_aead(self.kind, last, &hdr[..8])?),
        };
        let plain = {
            let cipher: &(dyn AeadCipher + Send + Sync) = match slot {
                Some(slot) => st
                    .slot(slot)
                    .cipher
                    .as_deref()
                    .ok_or_else(|| SsError::AeadOpen("remote cipher missing".into()))?,
                None => candidate_cipher
                    .as_deref()
                    .expect("candidate cipher present for an unknown server session"),
            };
            cipher
                .open(&hdr[4..16], b"", &pkt[PACKET_HEADER_LEN..])
                .map_err(|e| SsError::AeadOpen(e.to_string()))?
        };
        let (addr, port) = parse_server_plaintext(&plain, self.session_id, payload_out)?;
        // 只有解密+解析+校验全部通过后才登记新会话（Go transition 在校验后）。
        let slot = match slot {
            Some(slot) => slot,
            None => st.transition_server_session(session_id, candidate_cipher, now)?,
        };
        commit_remote_packet(st.slot_mut(slot), packet_id, now)?;
        Ok((addr, port))
    }

    /// chacha 分支：整包一次 XChaCha(finalPSK) 解开，sessionId/packetId 在明文头
    /// （Go `ClientUDPSession.DecodePacket` chacha 分支：先解析校验，再定位/
    /// 登记会话并 commit）。
    fn decode_chacha_into_at(
        &self,
        pkt: &[u8],
        payload_out: &mut Vec<u8>,
        now: i64,
    ) -> Result<(Address, u16)> {
        if pkt.len() < UDP_CHACHA_NONCE_SIZE + PACKET_HEADER_LEN + MIN_PLAINTEXT {
            return Err(SsError::InsufficientData(pkt.len()));
        }
        let plain = self
            .cipher
            .open(&pkt[..UDP_CHACHA_NONCE_SIZE], b"", &pkt[UDP_CHACHA_NONCE_SIZE..])
            .map_err(|e| SsError::AeadOpen(e.to_string()))?;
        if plain.len() < PACKET_HEADER_LEN + MIN_PLAINTEXT {
            return Err(SsError::InsufficientData(plain.len()));
        }
        let session_id = u64::from_be_bytes(
            plain[..8]
                .try_into()
                .expect("plain.len() >= PACKET_HEADER_LEN + MIN_PLAINTEXT checked above"),
        );
        let packet_id = u64::from_be_bytes(
            plain[8..16]
                .try_into()
                .expect("plain.len() >= PACKET_HEADER_LEN + MIN_PLAINTEXT checked above"),
        );

        let (addr, port) =
            parse_server_plaintext(&plain[PACKET_HEADER_LEN..], self.session_id, payload_out)?;
        let mut st = self.remote.lock();
        let slot = match st.find_server_session(session_id, now)? {
            Some(slot) => slot,
            None => st.transition_server_session(session_id, None, now)?,
        };
        commit_remote_packet(st.slot_mut(slot), packet_id, now)?;
        Ok((addr, port))
    }
}
fn pk_header(session_id: u64, packet_id: u64) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    hdr[..8].copy_from_slice(&session_id.to_be_bytes());
    hdr[8..].copy_from_slice(&packet_id.to_be_bytes());
    hdr
}

// ============================================================================
// Server 侧解包 + 会话
// ============================================================================

/// server 侧解出的 client 包头（借用 users 的 PSK 供 AEAD 派生）。
#[derive(Debug)]
pub struct DecodedClientHeader<'a> {
    /// client sessionId。
    pub session_id: u64,
    /// client packetId。
    pub packet_id: u64,
    /// 已 ECB 解密的明文包头（nonce/派生材料）；chacha 模式恒零（不用）。
    pub hdr: [u8; 16],
    /// EIH 块字节数（multi = (n-1)*16，single = 0）。
    pub eih_len: usize,
    /// AEAD 派生 PSK（single→server_psk；multi→匹配用户 uPSK）。
    pub aead_psk: &'a [u8],
    /// chacha 模式：整包解出的明文体（sessionId/packetId 之后），
    /// 供 [`ServerUdpSession2022::decode_chacha_body`] 做窗口检查 + 解析。
    pub chacha_plain: Option<Vec<u8>>,
    /// 命中的用户在 `users` 表中的下标（多用户模式；单用户/chacha 无 EIH
    /// 识别 → `None`）。调用方据此取该用户的 email/level 进会话 identity
    /// （Go `sessionItem.User = user`，GH #524）。
    pub user_index: Option<usize>,
}

/// server 侧解 client 包第一步：ECB 解包头 + EIH 识别用户。
///
/// `users`：多用户 (identity, psk) 列表（identity = `psk_identity(psk)`，
/// 可由 [`crate::ss2022::key::psk_identity`] 预计算）。空 = 单用户模式。
///
/// # Errors
/// - [`SsError::InsufficientData`]：包过短。
/// - [`SsError::Ss2022NoUserMatched`]：EIH 无用户匹配。
pub fn server_decode_header<'a>(
    kind: CipherKind2022,
    server_psk: &'a [u8],
    users: &'a [([u8; 16], Vec<u8>)],
    pkt: &[u8],
) -> Result<DecodedClientHeader<'a>> {
    // chacha：整包一次 XChaCha(psk) 解开（无 ECB 头、无 EIH、无用户识别），
    // sessionId/packetId 在明文头；body 明文随 hdr.chacha_plain 交付，
    // 调用方建 session 后用 `decode_chacha_body` 做重放窗口 + 解析
    //（Go `UDPCodec.DecodePacket` chacha 分支）。
    if kind == CipherKind2022::ChaCha20Poly1305 {
        if pkt.len() < UDP_CHACHA_NONCE_SIZE + PACKET_HEADER_LEN + MIN_PLAINTEXT {
            return Err(SsError::InsufficientData(pkt.len()));
        }
        let aead = XChaCha20Poly1305Aead::new(server_psk)?;
        let plain = aead
            .open(&pkt[..UDP_CHACHA_NONCE_SIZE], b"", &pkt[UDP_CHACHA_NONCE_SIZE..])
            .map_err(|e| SsError::AeadOpen(e.to_string()))?;
        if plain.len() < PACKET_HEADER_LEN + MIN_PLAINTEXT {
            return Err(SsError::InsufficientData(plain.len()));
        }
        return Ok(DecodedClientHeader {
            session_id: u64::from_be_bytes(
                plain[..8]
                    .try_into()
                    .expect("plain.len() >= PACKET_HEADER_LEN + MIN_PLAINTEXT checked above"),
            ),
            packet_id: u64::from_be_bytes(
                plain[8..16]
                    .try_into()
                    .expect("plain.len() >= PACKET_HEADER_LEN + MIN_PLAINTEXT checked above"),
            ),
            hdr: [0u8; 16],
            eih_len: 0,
            aead_psk: server_psk,
            chacha_plain: Some(plain[PACKET_HEADER_LEN..].to_vec()),
            user_index: None,
        });
    }

    let eih_len = if users.is_empty() { 0 } else { 16 };
    if pkt.len() < PACKET_HEADER_LEN + eih_len + MIN_PLAINTEXT {
        return Err(SsError::InsufficientData(pkt.len()));
    }
    let hdr = ecb_block(
        kind,
        server_psk,
        pkt[..16]
            .try_into()
            .expect("pkt.len() >= PACKET_HEADER_LEN + eih_len + MIN_PLAINTEXT checked above"),
        false,
    )?;
    let session_id =
        u64::from_be_bytes(hdr[..8].try_into().expect("hdr is the 16B ecb_block output"));
    let packet_id =
        u64::from_be_bytes(hdr[8..].try_into().expect("hdr is the 16B ecb_block output"));

    let mut matched_user_index = None;
    let aead_psk = if users.is_empty() {
        server_psk
    } else {
        // EIH 块：ECB(iPSK) 解密后 XOR 明文包头 → 用户 PSK identity
        let eih = ecb_block(
            kind,
            server_psk,
            pkt[16..32]
                .try_into()
                .expect("users non-empty implies eih_len == 16; pkt.len() checked above"),
            false,
        )?;
        let mut ident = eih;
        for (b, h) in ident.iter_mut().zip(hdr.iter()) {
            *b ^= h;
        }
        let (idx, (_, psk)) = users
            .iter()
            .enumerate()
            .find(|(_, (identity, _))| identity == &ident)
            .ok_or(SsError::Ss2022NoUserMatched)?;
        matched_user_index = Some(idx);
        psk.as_slice()
    };

    Ok(DecodedClientHeader {
        session_id,
        packet_id,
        hdr,
        eih_len,
        aead_psk,
        chacha_plain: None,
        user_index: matched_user_index,
    })
}

/// SS-2022 UDP server 会话（per client sessionId 的 NAT entry，
/// 对齐 Go `serverUDPSession`）。
pub struct ServerUdpSession2022 {
    kind: CipherKind2022,
    psk: Vec<u8>,
    /// server 自身随机 sessionId（回包 AEAD 派生 + client 校验）。
    session_id: u64,
    packet_id: AtomicU64,
    /// 回包 AEAD：SessionKey(psk, server_session_id)。
    cipher: Box<dyn AeadCipher + Send + Sync>,
    /// client sessionId（回包头里回填）。
    client_session_id: u64,
    /// 解包 AEAD：SessionKey(psk, client_session_id)。
    remote_cipher: Box<dyn AeadCipher + Send + Sync>,
    window: Mutex<SlidingWindow>,
}

impl ServerUdpSession2022 {
    /// 构造 server 会话（首包时按解出的 client sessionId + 匹配 PSK）。
    ///
    /// AES：回包 AEAD 从 server sessionId 派生、解包 AEAD 从 client sessionId 派生；
    /// chacha：两者同为一个 XChaCha(rawPSK)（SIP022 §4，无 subkey 派生）。
    ///
    /// # Errors
    /// - 透传 AEAD 初始化错误。
    pub fn new(kind: CipherKind2022, psk: Vec<u8>, client_session_id: u64) -> Result<Self> {
        let session_id = rand::random::<u64>();
        let (cipher, remote_cipher) = if kind == CipherKind2022::ChaCha20Poly1305 {
            // chacha：raw PSK 直作 key，回包/解包同 key（SIP022 §4）
            let c = udp_aead(kind, &psk, &[])?;
            let rc = udp_aead(kind, &psk, &[])?;
            (c, rc)
        } else {
            let c = udp_aead(kind, &psk, &session_id.to_be_bytes())?;
            let rc = udp_aead(kind, &psk, &client_session_id.to_be_bytes())?;
            (c, rc)
        };
        Ok(Self {
            kind,
            psk,
            session_id,
            packet_id: AtomicU64::new(u64::MAX),
            cipher,
            client_session_id,
            remote_cipher,
            window: Mutex::new(SlidingWindow::default()),
        })
    }

    /// server 会话第二步（AES）：AEAD 解密 body + 解析 client 帧明文区。
    ///
    /// `hdr` = [`server_decode_header`] 解出的明文包头；
    /// `body` = `pkt[16 + eih_len ..]`。
    ///
    /// # Errors
    /// - [`SsError::Ss2022PacketIdNotUnique`]：重放。
    /// - [`SsError::AeadOpen`]：解密失败。
    pub fn decode_body(
        &self,
        hdr: &[u8; 16],
        packet_id: u64,
        body: &[u8],
    ) -> Result<(Address, u16, Vec<u8>)> {
        {
            let mut w = self.window.lock();
            if !w.check(packet_id) {
                return Err(SsError::Ss2022PacketIdNotUnique);
            }
            let plain = self
                .remote_cipher
                .open(&hdr[4..16], b"", body)
                .map_err(|e| SsError::AeadOpen(e.to_string()))?;
            let mut payload = Vec::new();
            let (addr, port) = parse_client_plaintext(&plain, &mut payload)?;
            w.add(packet_id);
            Ok((addr, port, payload))
        }
    }

    /// server 会话第二步（chacha）：`hdr.chacha_plain` 已整包解开，这里只做
    /// 重放窗口 check → 解析 → add（Go chacha 分支的 CheckPacketID/parse/Add 次序）。
    ///
    /// # Errors
    /// - [`SsError::Ss2022PacketIdNotUnique`]：重放。
    pub fn decode_chacha_body(
        &self,
        plain: &[u8],
        packet_id: u64,
    ) -> Result<(Address, u16, Vec<u8>)> {
        let mut w = self.window.lock();
        if !w.check(packet_id) {
            return Err(SsError::Ss2022PacketIdNotUnique);
        }
        let mut payload = Vec::new();
        let (addr, port) = parse_client_plaintext(plain, &mut payload)?;
        w.add(packet_id);
        Ok((addr, port, payload))
    }

    /// 编码 server → client 回包帧。
    ///
    /// # Errors
    /// - [`SsError::AeadSeal`]：AEAD 加密失败。
    pub fn encode(&self, addr: &Address, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut plain = Vec::new();
        self.encode_into(addr, port, payload, &mut out, &mut plain)?;
        Ok(out)
    }

    /// [`Self::encode`] 的 out-param 形态：帧写入 `out`，明文组装用 `plain`
    /// （relay 热路径双 scratch 容量流转，稳态零每包堆分配，AUDIT-PERF-003）。
    ///
    /// # Errors
    /// - [`SsError::AeadSeal`]：AEAD 加密失败。
    pub fn encode_into(
        &self,
        addr: &Address,
        port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<()> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let hdr = pk_header(self.session_id, packet_id);
        out.clear();
        plain.clear();

        // chacha：24B 随机 nonce 明文前缀 + XChaCha 直 seal，
        // serverSessionId/serverPacketId 在 AEAD 明文头（Go EncodeServerPacket）。
        if self.kind == CipherKind2022::ChaCha20Poly1305 {
            let nonce: [u8; UDP_CHACHA_NONCE_SIZE] = rand::random();
            out.extend_from_slice(&nonce);
            plain.extend_from_slice(&hdr);
            build_server_plaintext_into(self.client_session_id, addr, port, payload, plain)?;
            return self
                .cipher
                .seal_into(&nonce, b"", plain, out)
                .map_err(|e| SsError::AeadSeal(e.to_string()));
        }

        // 包头 ECB 加密在最前（nonce 用明文头）
        out.extend_from_slice(&ecb_block(self.kind, &self.psk, &hdr, true)?);
        build_server_plaintext_into(self.client_session_id, addr, port, payload, plain)?;
        self.cipher
            .seal_into(&hdr[4..16], b"", plain, out)
            .map_err(|e| SsError::AeadSeal(e.to_string()))
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ss2022::key::psk_identity;

    fn psk16() -> Vec<u8> {
        (0..16u8).collect()
    }
    fn psk16b() -> Vec<u8> {
        (16..32u8).collect()
    }

    /// client encode → server decode（单用户）roundtrip。
    #[test]
    fn client_to_server_roundtrip_single() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();

        let frame =
            client.encode(&Address::Domain("example.com".into()), 443, b"hello udp").unwrap();
        let hdr = server_decode_header(kind, &psk, &[], &frame).unwrap();
        assert_eq!(hdr.session_id, client.session_id());
        assert_eq!(hdr.packet_id, 0); // 首包 id=0
        assert_eq!(hdr.eih_len, 0);

        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        let (addr, port, payload) =
            session.decode_body(&hdr.hdr, hdr.packet_id, &frame[16 + hdr.eih_len..]).unwrap();
        assert_eq!(addr, Address::Domain("example.com".into()));
        assert_eq!(port, 443);
        assert_eq!(payload, b"hello udp");
    }

    /// client encode → server decode（多用户 EIH）roundtrip。
    #[test]
    fn client_to_server_roundtrip_multi() {
        let kind = CipherKind2022::Aes256Gcm;
        let ipsk = (0..32u8).collect::<Vec<u8>>();
        let upsk = (32..64u8).collect::<Vec<u8>>();
        let client = ClientUdpSession2022::new(kind, vec![ipsk.clone(), upsk.clone()]).unwrap();

        let frame = client
            .encode(&Address::IPv4(std::net::Ipv4Addr::new(192, 168, 1, 1)), 53, b"dns-q")
            .unwrap();
        let users = vec![(psk_identity(&upsk), upsk.clone())];
        let hdr = server_decode_header(kind, &ipsk, &users, &frame).unwrap();
        assert_eq!(hdr.eih_len, 16);
        assert_eq!(hdr.session_id, client.session_id());

        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        let (addr, port, payload) =
            session.decode_body(&hdr.hdr, hdr.packet_id, &frame[16 + hdr.eih_len..]).unwrap();
        assert_eq!(addr, Address::IPv4(std::net::Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(port, 53);
        assert_eq!(payload, b"dns-q");
    }

    /// 多用户 EIH：错误用户集合不匹配。
    #[test]
    fn multi_eih_wrong_user_rejected() {
        let kind = CipherKind2022::Aes128Gcm;
        let ipsk = psk16();
        let upsk = psk16b();
        let client = ClientUdpSession2022::new(kind, vec![ipsk.clone(), upsk]).unwrap();
        let frame =
            client.encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 80, b"x").unwrap();
        let wrong = vec![(
            psk_identity(&(100..116u8).collect::<Vec<u8>>()),
            (100..116u8).collect::<Vec<u8>>(),
        )];
        let err = server_decode_header(kind, &ipsk, &wrong, &frame).unwrap_err();
        assert!(matches!(err, SsError::Ss2022NoUserMatched));
    }

    /// server encode → client decode roundtrip（单/多用户 client 均可解）。
    #[test]
    fn server_to_client_roundtrip() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let server = ServerUdpSession2022::new(kind, psk, client.session_id()).unwrap();

        let frame =
            server.encode(&Address::IPv6(std::net::Ipv6Addr::LOCALHOST), 853, b"resp").unwrap();
        let (addr, port, payload) = client.decode(&frame).unwrap();
        assert!(matches!(addr, Address::IPv6(_)));
        assert_eq!(port, 853);
        assert_eq!(payload, b"resp");
    }

    /// server 回包 clientSessionId 不匹配被拒。
    #[test]
    fn server_packet_bad_client_session_rejected() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let server = ServerUdpSession2022::new(kind, psk, 0xdead).unwrap();
        let frame =
            server.encode(&Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53, b"r").unwrap();
        let err = client.decode(&frame).unwrap_err();
        assert!(matches!(err, SsError::Ss2022BadClientSessionId));
    }

    /// packetId 重放被拒（client→server 方向）。
    #[test]
    fn client_packet_replay_rejected() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let frame =
            client.encode(&Address::IPv4(std::net::Ipv4Addr::new(9, 9, 9, 9)), 80, b"p").unwrap();
        let hdr = server_decode_header(kind, &psk, &[], &frame).unwrap();
        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        let body = &frame[16 + hdr.eih_len..];
        assert!(session.decode_body(&hdr.hdr, hdr.packet_id, body).is_ok());
        let err = session.decode_body(&hdr.hdr, hdr.packet_id, body).unwrap_err();
        assert!(matches!(err, SsError::Ss2022PacketIdNotUnique));
    }

    /// packetId 递增 + server session 重绑定（两代轮换）。
    #[test]
    fn packet_id_increments_and_server_rebind() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();

        // server 会话 1
        let s1 = ServerUdpSession2022::new(kind, psk.clone(), client.session_id()).unwrap();
        let f1 = s1.encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 80, b"a").unwrap();
        let f2 = s1.encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 80, b"b").unwrap();
        let (.., p1) = client.decode(&f1).unwrap();
        let (.., p2) = client.decode(&f2).unwrap();
        assert_eq!((p1, p2), (b"a".to_vec(), b"b".to_vec()));

        // server 重绑定（新 server session）：client 自动轮换两代窗口
        let s2 = ServerUdpSession2022::new(kind, psk, client.session_id()).unwrap();
        let f3 = s2.encode(&Address::IPv4(std::net::Ipv4Addr::new(5, 6, 7, 8)), 99, b"c").unwrap();
        let (addr, port, p3) = client.decode(&f3).unwrap();
        assert_eq!(addr, Address::IPv4(std::net::Ipv4Addr::new(5, 6, 7, 8)));
        assert_eq!((port, p3), (99, b"c".to_vec()));
    }

    /// 窗口推进后 behind-window 的旧 id 必须拒绝（sing SlidingWindow.Check 语义；
    /// 旧 BTreeSet 实现容量淘汰后旧 id 会重新放行，弱于 Go bitmap）。
    #[test]
    fn sliding_window_rejects_ids_behind_window() {
        let mut w = SlidingWindow::default();
        assert!(w.check(0)); // 首次可接受
        w.add(0);
        assert!(!w.check(0), "replay within window rejected");
        // 大幅推进 last（跨整个 ring），旧块被清零
        w.add(10000);
        assert!(!w.check(0), "id 8128+ behind window must be rejected");
        assert!(!w.check(1871), "just outside window (diff 8129) rejected");
        assert!(w.check(5000), "inside window unseen id accepted");
    }

    /// server session 轮换 60s 限速（sing protocol.go:643-653
    /// ErrTooManyServerSessions）：首包建代 + 一次轮换 free，第二次轮换拒绝。
    #[test]
    fn server_session_rebind_rate_limited_to_once_per_60s() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let mk_server =
            || ServerUdpSession2022::new(kind, psk.clone(), client.session_id()).unwrap();
        let addr = Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        // 首包：建立当前代
        let s1 = mk_server();
        let f1 = s1.encode(&addr, 80, b"a").unwrap();
        client.decode(&f1).unwrap();
        // 第一次轮换：允许（sing lastRemoteSeen=0 初始）
        let s2 = mk_server();
        let f2 = s2.encode(&addr, 80, b"b").unwrap();
        client.decode(&f2).unwrap();
        // 第二次轮换（60s 内）：拒绝
        let s3 = mk_server();
        let f3 = s3.encode(&addr, 80, b"c").unwrap();
        let err = client.decode(&f3).unwrap_err();
        assert!(matches!(err, SsError::Ss2022TooManyServerSessions));
    }

    /// 包损坏（翻转密文体字节）解密失败。
    #[test]
    fn corrupted_packet_rejected() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let server = ServerUdpSession2022::new(kind, psk, client.session_id()).unwrap();
        let mut frame =
            server.encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 80, b"zz").unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        assert!(client.decode(&frame).is_err());
    }

    /// chacha 单用户 UDP：client ↔ server 双向 roundtrip（XChaCha 24B nonce，
    /// 无 ECB 头/EIH；Go EncodePacket/EncodeServerPacket chacha 分支对齐）。
    #[test]
    fn chacha_udp_roundtrip() {
        let kind = CipherKind2022::ChaCha20Poly1305;
        let psk = (0..32u8).collect::<Vec<u8>>();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();

        // client → server
        let frame = client.encode(&Address::Domain("c.example".into()), 443, b"up").unwrap();
        let hdr = server_decode_header(kind, &psk, &[], &frame).unwrap();
        assert_eq!(hdr.session_id, client.session_id());
        assert_eq!(hdr.packet_id, 0);
        assert_eq!(hdr.eih_len, 0);
        let plain = hdr.chacha_plain.clone().expect("chacha plain");
        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        let (addr, port, payload) = session.decode_chacha_body(&plain, hdr.packet_id).unwrap();
        assert_eq!(addr, Address::Domain("c.example".into()));
        assert_eq!(port, 443);
        assert_eq!(payload, b"up");

        // server → client（回包 padding 恒 0）
        let reply = session
            .encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 443, b"down")
            .unwrap();
        let (addr, port, payload) = client.decode(&reply).unwrap();
        assert_eq!(addr, Address::IPv4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(port, 443);
        assert_eq!(payload, b"down");
    }

    /// chacha + 多 PSK：codec 构造硬错（Go NewUDPPacketCodec / outbound.go:48-50）。
    #[test]
    fn chacha_udp_multi_psk_rejected() {
        let kind = CipherKind2022::ChaCha20Poly1305;
        let err = match ClientUdpSession2022::new(
            kind,
            vec![(0..32u8).collect(), (32..64u8).collect()],
        ) {
            Err(e) => e,
            Ok(_) => panic!("chacha multi-psk must be rejected"),
        };
        assert!(matches!(err, SsError::Ss2022UnsupportedMethod(_)));
    }

    /// chacha UDP 重放（同 packetId 二次）被拒。
    #[test]
    fn chacha_udp_replay_rejected() {
        let kind = CipherKind2022::ChaCha20Poly1305;
        let psk = (0..32u8).collect::<Vec<u8>>();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let frame =
            client.encode(&Address::IPv4(std::net::Ipv4Addr::new(2, 2, 2, 2)), 80, b"p").unwrap();
        let hdr = server_decode_header(kind, &psk, &[], &frame).unwrap();
        let plain = hdr.chacha_plain.expect("chacha plain");
        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        assert!(session.decode_chacha_body(&plain, hdr.packet_id).is_ok());
        let err = session.decode_chacha_body(&plain, hdr.packet_id).unwrap_err();
        assert!(matches!(err, SsError::Ss2022PacketIdNotUnique));
    }

    /// DNS(53) 包带 padding 也能正确 roundtrip（padding 剥离）。
    #[test]
    fn dns_padding_stripped() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let payload = vec![7u8; 64];
        let frame = client.encode(&Address::Domain("dns.example".into()), 53, &payload).unwrap();
        let hdr = server_decode_header(kind, &psk, &[], &frame).unwrap();
        let session =
            ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
        let (_, port, out) =
            session.decode_body(&hdr.hdr, hdr.packet_id, &frame[16 + hdr.eih_len..]).unwrap();
        assert_eq!(port, 53);
        assert_eq!(out, payload);
    }

    /// 真实 UDP socket 回环 e2e：client encode → socket → server 解包 →
    /// 回包 encode → socket → client decode（多用户 EIH 全路径）。
    #[tokio::test]
    async fn udp_socket_roundtrip_e2e() {
        use std::net::SocketAddr;

        use tokio::net::UdpSocket;

        let kind = CipherKind2022::Aes256Gcm;
        let ipsk: Vec<u8> = (0..32u8).collect();
        let upsk: Vec<u8> = (32..64u8).collect();
        let users = vec![(psk_identity(&upsk), upsk.clone())];

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr: SocketAddr = server_sock.local_addr().unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(server_addr).await.unwrap();

        let client = ClientUdpSession2022::new(kind, vec![ipsk.clone(), upsk.clone()]).unwrap();

        // server 侧：收包 → 解头/解体 → 回包 encode → send_to
        let server = xray_common::testing::spawn("udp-socket-roundtrip-e2e-udp", async move {
            let mut buf = vec![0u8; 65_535];
            let (n, peer) = server_sock.recv_from(&mut buf).await.unwrap();
            let hdr = server_decode_header(kind, &ipsk, &users, &buf[..n]).unwrap();
            let session =
                ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), hdr.session_id).unwrap();
            let (addr, port, payload) =
                session.decode_body(&hdr.hdr, hdr.packet_id, &buf[16 + hdr.eih_len..n]).unwrap();
            // echo 回包（来源 = 解出的目标）
            let enc = session.encode(&addr, port, &payload).unwrap();
            server_sock.send_to(&enc, peer).await.unwrap();
        });

        // client 侧：发帧 → 收回包 → decode
        let payload = b"ss2022 udp e2e payload".to_vec();
        let frame = client.encode(&Address::Domain("echo.local".into()), 5353, &payload).unwrap();
        client_sock.send(&frame).await.unwrap();

        let mut rbuf = vec![0u8; 65_535];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), client_sock.recv(&mut rbuf))
                .await
                .expect("recv timeout")
                .expect("recv");
        let (addr, port, echoed) = client.decode(&rbuf[..n]).unwrap();
        assert_eq!(addr, Address::Domain("echo.local".into()));
        assert_eq!(port, 5353);
        assert_eq!(echoed, payload);

        server.await.unwrap();
    }

    // ===== GH #28：溢出安全时间戳校验 =====

    #[test]
    fn timestamp_tolerance_is_overflow_safe() {
        let now = 1_700_000_000i64;
        assert!(timestamp_within_tolerance(now, now), "当前时间");
        assert!(timestamp_within_tolerance(now, now - 30), "恰好 -30s");
        assert!(timestamp_within_tolerance(now, now + 30), "恰好 +30s");
        assert!(!timestamp_within_tolerance(now, now - 31), "刚超出 -30s");
        assert!(!timestamp_within_tolerance(now, now + 31), "刚超出 +30s");
        // 极端值：减法会回绕、abs() 对 i64::MIN 会 panic/留负值——必须一律拒绝。
        assert!(!timestamp_within_tolerance(now, i64::MIN));
        assert!(!timestamp_within_tolerance(now, i64::MAX));
        assert!(!timestamp_within_tolerance(i64::MIN, i64::MIN + 31));
    }

    /// GH #28：AEAD 合法但 ts=i64::MIN 的 client 包必须回 Ss2022TimestampCheck，
    /// 不 panic、不接受（release/debug 同判）。
    #[test]
    fn aead_valid_packet_with_overflow_timestamp_rejected() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let session_id = 0x0102_0304_0506_0708u64;
        let hdr = pk_header(session_id, 0);
        let mut plain = vec![HEADER_TYPE_CLIENT];
        plain.extend_from_slice(&i64::MIN.to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        plain.extend_from_slice(&[0x01, 1, 2, 3, 4, 0x1f, 0x90]);
        let mut frame = ecb_block(kind, &psk, &hdr, true).unwrap().to_vec();
        udp_aead(kind, &psk, &session_id.to_be_bytes())
            .unwrap()
            .seal_into(&hdr[4..16], b"", &plain, &mut frame)
            .unwrap();

        let decoded = server_decode_header(kind, &psk, &[], &frame).unwrap();
        let session =
            ServerUdpSession2022::new(kind, decoded.aead_psk.to_vec(), decoded.session_id).unwrap();
        let err = session.decode_body(&decoded.hdr, decoded.packet_id, &frame[16..]).unwrap_err();
        assert!(matches!(err, SsError::Ss2022TimestampCheck(_)), "got {err:?}");
    }

    /// 编码一个 server → client 回包帧（新建一代 server 会话）。
    fn server_reply_frame(
        kind: CipherKind2022,
        psk: &[u8],
        _client: &ClientUdpSession2022,
        client_session_id: u64,
        payload: &[u8],
    ) -> (ServerUdpSession2022, Vec<u8>) {
        let server = ServerUdpSession2022::new(kind, psk.to_vec(), client_session_id).unwrap();
        let frame = server
            .encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 53, payload)
            .unwrap();
        (server, frame)
    }

    /// Go db6664bd `ClientUDPSession.findServerSession`：旧代 server 会话静默
    /// >60s 后其包必须报 old-server-session-expired（边界 =60s 仍收）。
    #[test]
    fn client_old_server_session_expires_after_sixty_seconds() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let base = now_unix();

        // s1 成为当前代，s2 触发第一次轮换（old=s1，last_seen=base）
        let (s1, f1) = server_reply_frame(kind, &psk, &client, client.session_id(), b"one");
        client.decode_at(&f1, base).unwrap();
        let (_s2, f2) = server_reply_frame(kind, &psk, &client, client.session_id(), b"two");
        client.decode_at(&f2, base + 1).unwrap();

        // 恰好 60s 静默：旧代仍收（Go `> 60` 才拒），并刷新 old.last_seen=base+60
        let f1b = s1.encode(&Address::IPv4(std::net::Ipv4Addr::new(2, 2, 2, 2)), 53, b"b").unwrap();
        client.decode_at(&f1b, base + 60).expect("old session at exactly 60s stays valid");

        // 再过 61s：>60s ⇒ 明确拒绝（不再永久接受旧代）
        let f1c = s1.encode(&Address::IPv4(std::net::Ipv4Addr::new(2, 2, 2, 2)), 53, b"c").unwrap();
        let err = client.decode_at(&f1c, base + 121).unwrap_err();
        assert!(matches!(err, SsError::Ss2022OldServerSessionExpired), "got {err:?}");
    }

    /// Go db6664bd 两代 60s 门：新代拒绝基准是 old（上一代）的最后成功收包
    /// 时刻，不是轮换时刻；且新代在 `now - old.last_seen >= 60` 时放行。
    #[test]
    fn client_new_server_session_gate_uses_old_last_seen() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let base = now_unix();

        let (_s1, f1) = server_reply_frame(kind, &psk, &client, client.session_id(), b"s1");
        client.decode_at(&f1, base).unwrap();
        // 第一次 transition：old 尚不存在，s2 无条件放行（即使 s1 刚收包）
        let (_s2, f2) = server_reply_frame(kind, &psk, &client, client.session_id(), b"s2");
        client.decode_at(&f2, base + 50).unwrap();

        // s3：old=s1 last_seen=base，61s >= 60 ⇒ 放行（旧实现按轮换时刻 base+50
        // 计算会把 s3 误拒）
        let (_s3, f3) = server_reply_frame(kind, &psk, &client, client.session_id(), b"s3");
        client.decode_at(&f3, base + 61).expect("old idle >=60s allows new server session");

        // s4：old=s2 last_seen=base+50，20s < 60 ⇒ 拒（边界来自成功 commit 的 last_seen）
        let (_s4, f4) = server_reply_frame(kind, &psk, &client, client.session_id(), b"s4");
        let err = client.decode_at(&f4, base + 70).unwrap_err();
        assert!(matches!(err, SsError::Ss2022TooManyServerSessions), "got {err:?}");
    }

    /// Go db6664bd：解密/解析校验失败的新 server session 包不得推进两代会话
    /// 状态（旧 Rust 在 AEAD/parse 之前就轮换，可被单包打乱状态）。
    #[test]
    fn client_failed_new_server_session_does_not_rotate_state() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let base = now_unix();

        let (s1, f1) = server_reply_frame(kind, &psk, &client, client.session_id(), b"a");
        client.decode_at(&f1, base).unwrap();

        // AEAD 合法但 clientSessionId 不匹配（parse 阶段失败）
        let (_bad, bad) =
            server_reply_frame(kind, &psk, &client, client.session_id().wrapping_add(1), b"bad");
        let err = client.decode_at(&bad, base + 1).unwrap_err();
        assert!(matches!(err, SsError::Ss2022BadClientSessionId), "got {err:?}");

        // AEAD 标签损坏（open 阶段失败）
        let s2 = ServerUdpSession2022::new(kind, psk.clone(), client.session_id()).unwrap();
        let mut corrupt =
            s2.encode(&Address::IPv4(std::net::Ipv4Addr::new(3, 3, 3, 3)), 53, b"c").unwrap();
        *corrupt.last_mut().unwrap() ^= 0xff;
        let err = client.decode_at(&corrupt, base + 2).unwrap_err();
        assert!(matches!(err, SsError::AeadOpen(_)), "got {err:?}");

        // 状态仍是 s1 当前代：其后续包直接通过；新 session 仍可正常轮换
        // （old 仍为空，若坏包推进过状态此步会被 60s 门拒绝）
        let f1b =
            s1.encode(&Address::IPv4(std::net::Ipv4Addr::new(2, 2, 2, 2)), 53, b"a2").unwrap();
        client.decode_at(&f1b, base + 3).unwrap();
        let (_s3, f3) = server_reply_frame(kind, &psk, &client, client.session_id(), b"a3");
        client.decode_at(&f3, base + 4).expect("failed packets must not rotate session state");
    }

    /// chacha 分支同约束：AEAD 已开但 parse（clientSessionId）失败的新会话包
    /// 不得登记/轮换两代状态（Go chacha 先 parse 后 find/transition）。
    #[test]
    fn chacha_client_failed_new_session_does_not_rotate_state() {
        let kind = CipherKind2022::ChaCha20Poly1305;
        let psk = (0..32u8).collect::<Vec<u8>>();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let base = now_unix();

        let (_bad, bad) =
            server_reply_frame(kind, &psk, &client, client.session_id().wrapping_add(1), b"bad");
        let err = client.decode_at(&bad, base).unwrap_err();
        assert!(matches!(err, SsError::Ss2022BadClientSessionId), "got {err:?}");

        let (_s1, f1) = server_reply_frame(kind, &psk, &client, client.session_id(), b"one");
        client.decode_at(&f1, base + 1).unwrap();
        // 第二次合法 server 会话轮换（old 尚不存在）必须仍放行
        let (_s2, f2) = server_reply_frame(kind, &psk, &client, client.session_id(), b"two");
        client.decode_at(&f2, base + 2).expect("failed chacha packet must not consume rotation");
    }

    /// Go db6664bd `ServerUDPSession.Commit`：解析/校验失败的 client 包不得提交
    /// packetId（窗口不被消耗；同 id 的合法包仍可解）。
    #[test]
    fn server_failed_decode_does_not_consume_packet_id() {
        let kind = CipherKind2022::Aes128Gcm;
        let psk = psk16();
        let client = ClientUdpSession2022::new(kind, vec![psk.clone()]).unwrap();
        let session_id = client.session_id();

        // 手工构造 headerType=server 的非法包（packet_id=0）
        let hdr = pk_header(session_id, 0);
        let mut plain = vec![HEADER_TYPE_SERVER];
        plain.extend_from_slice(&now_unix().to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        write_address_port_ss(&mut plain, &Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 80)
            .unwrap();
        plain.extend_from_slice(b"bad");
        let mut bad_frame = ecb_block(kind, &psk, &hdr, true).unwrap().to_vec();
        udp_aead(kind, &psk, &session_id.to_be_bytes())
            .unwrap()
            .seal_into(&hdr[4..16], b"", &plain, &mut bad_frame)
            .unwrap();

        let bad_hdr = server_decode_header(kind, &psk, &[], &bad_frame).unwrap();
        let server = ServerUdpSession2022::new(kind, psk.clone(), session_id).unwrap();
        let err =
            server.decode_body(&bad_hdr.hdr, bad_hdr.packet_id, &bad_frame[16..]).unwrap_err();
        assert!(matches!(err, SsError::Ss2022InvalidHeaderType(t) if t == HEADER_TYPE_SERVER));

        // 同 packetId=0 的合法包必须仍可提交
        let good =
            client.encode(&Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), 80, b"ok").unwrap();
        let h = server_decode_header(kind, &psk, &[], &good).unwrap();
        assert_eq!(h.packet_id, 0);
        let (_, port, payload) = server.decode_body(&h.hdr, h.packet_id, &good[16..]).unwrap();
        assert_eq!((port, payload), (80, b"ok".to_vec()));
    }
}
