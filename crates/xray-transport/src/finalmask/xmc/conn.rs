//! # 客户端/服务端握手 + TCP bridge（对应 Go `xmc/client.go` + `xmc/server.go` + `xmc/stream.go` + `xmc/packet_stream.go`）
//!
//! 握手流程（Minecraft Login，state=2）：
//! 1. C → S：Handshake (0x00)：protocol=协商版本（默认最新 26.3/777）, hostname, port, next=2
//! 2. C → S：Login Start (0x00)：username + uuid（来自配置 profile 或 Yggdrasil）
//! 3. S → C：Encryption Request (0x01)：serverId="", publicKey, verifyToken(4B), shouldAuth=1
//! 4. C → S：Encryption Response (0x01)：RSA-enc(sharedSecret 16B), RSA-enc(verifyToken||password)
//! 5. 双方启用 AES-128-CFB8（key=iv=sharedSecret）
//! 6. S → C：Login Finished (0x02)：uuid + username + textures 属性（26.2+ 追加 session id）
//!    （密码错/非白名单 → 加密流上的 Login Disconnect；挑战错 → 安装密文前断开）
//! 7. C → S：Login Acknowledged (0x03)：空 payload；其 wire 长度并入 padding 第一轮
//! 8. 双方跑 2612 padding 调度（首轮前缀 = Login Acknowledged wire 长度）
//!
//! 数据面（对应 Go `tickStream`）：配置协商版本的 configuration 包 id 与通道，
//! 代理字节流按 20 Hz tick 批量装在 custom payload 包（数据通道，单包 ≤24KiB）
//! 里双向传输，每 tick 至少 1 帧 padding；服务端每 15s 发 Keep Alive，客户端
//! 回应 Keep Alive / Ping(4B 大端 Int) / Cookie Request。
//!
//! 握手 + padding 整体受 2 分钟 deadline（对应 Go `deadline.go` handshakeTimeout）。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll},
    time::Duration,
};

use rand::{Rng, RngCore};
use rsa::{pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::{mpsc, watch},
};
use xray_frame::{
    deadline::{Budget, BudgetDeadline},
    scope::ComponentScope,
};

use super::{
    super::AsyncIo,
    Config, Profile, YggdrasilAllow,
    cfb8::{Cfb8Dec, Cfb8Enc},
    compression::{self, CompressionReader, CompressionWriter},
    handshake_secret::{self, SHARED_SECRET_SIZE},
    kick, probe, protocol,
    protocol_table::{
        self, ConfigurationPacketIds, HANDSHAKE_SERVERBOUND_INTENTION, ProtocolVersion,
        STATUS_CLIENTBOUND_PONG, STATUS_CLIENTBOUND_RESPONSE, STATUS_SERVERBOUND_PING,
        STATUS_SERVERBOUND_REQUEST,
    },
    tick_stream::{
        self, CTRL_QUEUE_CHUNKS, DATA_QUEUE_CHUNKS, KEEP_ALIVE_PERIOD, run_encode_pump,
        run_read_loop, run_tick_writer,
    },
    yggdrasil::{
        self, MAX_LOGIN_PROPERTIES, YggdrasilAuth, YggdrasilVerifier, minecraft_server_id,
        normalize_minecraft_uuid,
    },
};

// hot-log 归口（能力收敛方案 §2 面 4）: xmc 伪装桥读循环内每包失败记录
// —— 经 crate::HOT_LOG 栈缓冲门面（先过滤后格式化，级别未命中零格式化零分配）
type DynIo = Box<dyn AsyncIo>;

/// 握手整体 deadline（对应 Go `deadline.go` `handshakeTimeout`）。
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
/// 服务端登录窗口（对应 Go `serverHandshakeTimeout`）：vanilla 30s 后发
/// `multiplayer.disconnect.slow_login` 并关闭。
const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// 登录窗口超时后留给 slow_login 写出的时间（对应 Go `loginTimeoutWriteWindow`）。
const LOGIN_TIMEOUT_WRITE_WINDOW: Duration = Duration::from_secs(5);
/// 1.7 之前的 server list ping 前缀字节（对应 Go `legacyPingPrefix`）。
const LEGACY_PING_PREFIX: u8 = 0xFE;
const LEGACY_PING_VERSION_ONE: u8 = 0x01;
const LEGACY_PING_PROTOCOL_VERSION: i32 = 127;
const LEGACY_CUSTOM_PAYLOAD_PACKET: u8 = 250;
const LEGACY_PING_HOST_CHANNEL: &str = "MC|PingHost";
const LEGACY_PING_MIN_PROTOCOL: u8 = 73;
/// 读到 0xFE 后等同一批到达字节的短暂窗口（Go bufio.Peek 读缓冲的近似）。
const LEGACY_PING_SETTLE: Duration = Duration::from_millis(10);
/// Yggdrasil hasJoined 校验总时限（对应 Go `yggdrasilVerifyTimeout`）。
const YGGDRASIL_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// hasJoined 首次轮询间隔；未命中时指数退避到 [`YGGDRASIL_VERIFY_MAX_POLL`]。
const YGGDRASIL_VERIFY_FIRST_POLL: Duration = Duration::from_millis(10);
const YGGDRASIL_VERIFY_MAX_POLL: Duration = Duration::from_millis(200);
/// vanilla Login Start 名字长度上限（`readUtf(16)`）。
const MAX_PLAYER_NAME_LENGTH: usize = 16;
/// `readUtf(16)` 的编码字节上限（`ByteBufUtil.utf8MaxBytes(16)`）。
const MAX_PLAYER_NAME_ENCODED_LENGTH: i32 = 3 * MAX_PLAYER_NAME_LENGTH as i32;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// 恒时密码比较（对齐 Go `subtle.ConstantTimeCompare(...) != 1` 三态语义）。
fn ct_password_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// status 伪装 JSON（对应 Go `statusResponse`）：折叠 description、玩家计数、
/// 服务端呈现的版本名/协议号。vanilla 只在玩家列表非空时才写 `sample`。
pub(super) fn status_response(version: &ProtocolVersion) -> String {
    format!(
        r#"{{"description":"A Minecraft Server","players":{{"max":20,"online":0}},"version":{{"name":{:?},"protocol":{}}},"enforcesSecureChat":true}}"#,
        version.name, version.number
    )
}

/// vanilla 26.x Login Start 玩家名校验：≤16 字节且全为可打印 ASCII。
fn valid_player_name(name: &str) -> bool {
    name.len() <= MAX_PLAYER_NAME_LENGTH && name.bytes().all(|b| (33..=126).contains(&b))
}

#[derive(Debug)]
enum PlayerNameError {
    TooLong,
    Io(io::Error),
}

/// vanilla `playerName.readFrom`（`readUtf(16)`）：先按编码字节上限 48 判错，
/// 再按 UTF-16 code unit 数判超长。两者都对应 decoder 异常而非用户名校验失败。
fn read_player_name(cursor: &mut io::Cursor<&[u8]>) -> Result<String, PlayerNameError> {
    let length = protocol::read_varint(cursor).map_err(PlayerNameError::Io)?;
    if !(0..=MAX_PLAYER_NAME_ENCODED_LENGTH).contains(&length) {
        return Err(PlayerNameError::TooLong);
    }
    let mut buf = vec![0u8; length as usize];
    std::io::Read::read_exact(cursor, &mut buf).map_err(PlayerNameError::Io)?;
    // Go `[]rune(name)` 对无效 UTF-8 每字节计 1 个 RuneError（1 个 UTF-16 单元），
    // 而 Rust lossy 替换可能合并坏序列；长度判罚必须与 Go 逐字节口径一致。
    if count_utf16_code_units(&buf) > MAX_PLAYER_NAME_LENGTH {
        return Err(PlayerNameError::TooLong);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Go `utf16.Encode([]rune(s))` 的 code unit 计数：合法 UTF-8 序列按 char 展开，
/// 非法/截断字节各计 1 个 RuneError。
fn count_utf16_code_units(bytes: &[u8]) -> usize {
    let mut units = 0;
    let mut offset = 0;
    while offset < bytes.len() {
        match std::str::from_utf8(&bytes[offset..]) {
            Ok(valid) => {
                units += valid.encode_utf16().count();
                break;
            },
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    let valid = std::str::from_utf8(&bytes[offset..offset + valid_up_to])
                        .expect("valid utf8 prefix");
                    units += valid.encode_utf16().count();
                    offset += valid_up_to;
                }
                units += 1;
                offset += 1;
            },
        }
    }
    units
}

/// 1.7 之前的 ping 应答（对应 Go `legacyResponse`）。
fn legacy_response(data: &[u8], server: &ProtocolVersion) -> Option<(usize, String)> {
    if data.is_empty() || data[0] != LEGACY_PING_PREFIX {
        return None;
    }
    const MOTD: &str = "A Minecraft Server";
    const ONLINE: usize = 0;
    const MAX_PLAYERS: usize = 20;
    let version0 = format!("{MOTD}§{ONLINE}§{MAX_PLAYERS}");
    let version1 = format!(
        "§1\0{LEGACY_PING_PROTOCOL_VERSION}\0{}\0{MOTD}\0{ONLINE}\0{MAX_PLAYERS}",
        server.name
    );
    if data.len() == 1 {
        return Some((1, version0));
    }
    if data[1] != LEGACY_PING_VERSION_ONE {
        return None;
    }
    if data.len() == 2 {
        return Some((2, version1));
    }
    if !valid_legacy_custom_payload(&data[2..]) {
        return None;
    }
    Some((data.len(), version1))
}

/// 对应 Go `validLegacyCustomPayload`：1.6 ping 的 `MC|PingHost` 插件消息。
fn valid_legacy_custom_payload(data: &[u8]) -> bool {
    struct Reader<'a> {
        data: &'a [u8],
        offset: usize,
    }
    impl Reader<'_> {
        fn byte(&mut self) -> Option<u8> {
            let value = *self.data.get(self.offset)?;
            self.offset += 1;
            Some(value)
        }

        fn short(&mut self) -> Option<usize> {
            let hi = usize::from(self.byte()?);
            let lo = usize::from(self.byte()?);
            Some((hi << 8) | lo)
        }

        fn int(&mut self) -> Option<i64> {
            let mut value = 0i64;
            for _ in 0..4 {
                value = (value << 8) | i64::from(self.byte()?);
            }
            Some(value)
        }

        fn legacy_string(&mut self) -> Option<String> {
            let char_count = self.short()?;
            if char_count * 2 > self.data.len() - self.offset {
                return None;
            }
            let mut units = Vec::with_capacity(char_count);
            for i in 0..char_count {
                let hi = u16::from(self.data[self.offset + 2 * i]);
                let lo = u16::from(self.data[self.offset + 2 * i + 1]);
                units.push((hi << 8) | lo);
            }
            self.offset += char_count * 2;
            Some(String::from_utf16_lossy(&units))
        }
    }
    let mut reader = Reader { data, offset: 0 };
    let Some(packet_id) = reader.byte() else { return false };
    if packet_id != LEGACY_CUSTOM_PAYLOAD_PACKET {
        return false;
    }
    let Some(channel) = reader.legacy_string() else { return false };
    if channel != LEGACY_PING_HOST_CHANNEL {
        return false;
    }
    let Some(payload_size) = reader.short() else { return false };
    if payload_size != data.len() - reader.offset {
        return false;
    }
    let Some(protocol) = reader.byte() else { return false };
    if protocol < LEGACY_PING_MIN_PROTOCOL {
        return false;
    }
    if reader.legacy_string().is_none() {
        return false;
    }
    let Some(port) = reader.int() else { return false };
    port <= 65535
}

/// 对应 Go `writeLegacyKick`：0xFF + UTF-16 code unit 数（BE short）+ UTF-16BE 原因。
fn encode_legacy_kick(reason: &str) -> Vec<u8> {
    let units: Vec<u16> = reason.encode_utf16().collect();
    let mut buf = Vec::with_capacity(3 + 2 * units.len());
    buf.push(0xFF);
    buf.extend_from_slice(&(units.len() as u16).to_be_bytes());
    for unit in units {
        buf.extend_from_slice(&unit.to_be_bytes());
    }
    buf
}

fn format_minecraft_uuid(id: &[u8; 16]) -> String {
    let hex = hex::encode(id);
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

fn yggdrasil_allows(allow: &[YggdrasilAllow], uuid: &[u8; 16]) -> bool {
    allow.is_empty() || allow.iter().any(|entry| &entry.uuid == uuid)
}

fn log_yggdrasil_not_allowed(profile: &LoginProfile) {
    crate::LOG.info(format!(
        "XMC: player {} ({}) passed Yggdrasil login but is not in the allow list",
        profile.username,
        format_minecraft_uuid(&profile.uuid)
    ));
}

/// 异步读 Minecraft VarInt（int32，7-bit 编码，最多 5 字节）。
async fn read_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<i32> {
    let mut value: i32 = 0;
    let mut position: i32 = 0;
    let mut buf = [0u8; 1];
    for _ in 0..5 {
        r.read_exact(&mut buf).await?;
        let b = buf[0];
        value |= i32::from(b & 0x7F) << position;
        if b & 0x80 == 0 {
            return Ok(value);
        }
        position += 7;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "xmc varint too large"))
}

/// 异步读完整 packet：返回 `(packet_id, payload)`（probe 与数据面共用）。
pub(super) async fn read_packet_async<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(i32, Vec<u8>)> {
    let (id, data, _) = read_packet_with_length_async(r).await?;
    Ok((id, data))
}

/// 异步读完整 packet，附带完整 wire 长度（长度前缀字节 + 包体）。
async fn read_packet_with_length_async<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(i32, Vec<u8>, i32)> {
    let packet_length = read_varint_async(r).await?;
    let packet_id = read_varint_async(r).await?;
    let id_size = protocol::varint_size(packet_id) as i32;
    let data_length = packet_length
        .checked_sub(id_size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xmc packet length underflow"))?;
    if !(0..=protocol::PACKET_DATA_MAX).contains(&data_length) {
        return Err(io_err(format!("xmc packet bad data length: {data_length}")));
    }
    let mut data = vec![0u8; data_length as usize];
    r.read_exact(&mut data).await?;
    let wire_len = protocol::varint_size(packet_length) as i32 + packet_length;
    Ok((packet_id, data, wire_len))
}

/// 异步写完整明文 packet，返回完整 wire 长度。
async fn write_packet_with_length_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    packet_id: i32,
    payload: &[u8],
) -> io::Result<i32> {
    let buf = tick_stream::encode_packet(packet_id, payload)?;
    w.write_all(&buf).await?;
    Ok(buf.len() as i32)
}

/// 异步写完整明文 packet（probe 与 status 分支）。
pub(super) async fn write_plain_packet_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    packet_id: i32,
    payload: &[u8],
) -> io::Result<i32> {
    write_packet_with_length_async(w, packet_id, payload).await
}

/// CFB8 解密流包装：实现 AsyncRead（对应 Go `cryptoStream` 读侧）。
pub(crate) struct DecryptReader<R> {
    inner: R,
    dec: Option<Cfb8Dec>,
    buf: Box<[u8]>,
}

impl<R: AsyncRead + Unpin> DecryptReader<R> {
    fn new(inner: R, dec: Cfb8Dec) -> Self {
        Self {
            inner,
            dec: Some(dec),
            buf: vec![0u8; super::super::UDP_SIZE * 4].into_boxed_slice(),
        }
    }

    /// 取回底层流与解密流状态（CFB8 IV 状态必须延续，不得重建）。
    fn into_parts(self) -> (R, Cfb8Dec) {
        match self.dec {
            Some(dec) => (self.inner, dec),
            None => unreachable!("dec present until into_parts"),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DecryptReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let Some(dec) = this.dec.as_mut() else {
            return Poll::Ready(Err(io::Error::other("xmc decrypt reader consumed")));
        };
        // 单次读入量不得超过 caller 缓冲剩余容量（poll_read 契约）。
        let cap = out.remaining().min(this.buf.len());
        let mut inner_buf = ReadBuf::new(&mut this.buf[..cap]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut inner_buf)? {
            Poll::Ready(()) => {
                let n = inner_buf.filled().len();
                dec.decrypt(&mut this.buf[..n]);
                out.initialize_unfilled_to(n).copy_from_slice(&this.buf[..n]);
                out.advance(n);
                Poll::Ready(Ok(()))
            },
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 登录期读端：Encryption Request 前读明文，Encryption Response 写完后切 CFB8 解密，
/// Set Compression (threshold >= 0) 后在外层套 compression framing 解码。
/// 用枚举持有底层读半，避免不可重赋类型的借用冲突。
enum LoginReader<R> {
    Plain(R),
    Encrypted(Box<DecryptReader<R>>),
    Compressed(Box<CompressionReader<Box<DecryptReader<R>>>>),
}

impl<R: AsyncRead + Unpin> AsyncRead for LoginReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Encrypted(inner) => Pin::new(&mut **inner).poll_read(cx, buf),
            Self::Compressed(inner) => Pin::new(&mut **inner).poll_read(cx, buf),
        }
    }
}

/// CFB8 加密写包装（借用写 half 与加密流状态）：padding 阶段把字节加密后写 raw。
struct EncryptSink<'a, W> {
    inner: &'a mut W,
    enc: &'a mut Cfb8Enc,
    pending: Vec<u8>,
    pending_offset: usize,
}

impl<'a, W> EncryptSink<'a, W> {
    fn new(inner: &'a mut W, enc: &'a mut Cfb8Enc) -> Self {
        Self { inner, enc, pending: Vec::new(), pending_offset: 0 }
    }
}

fn flush_encrypt_pending<W: AsyncWrite + Unpin>(
    sink: &mut EncryptSink<'_, W>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while sink.pending_offset < sink.pending.len() {
        let buf = &sink.pending[sink.pending_offset..];
        match Pin::new(&mut *sink.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "xmc encrypted write returned zero",
                )));
            },
            Poll::Ready(Ok(n)) => sink.pending_offset += n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    sink.pending.clear();
    sink.pending_offset = 0;
    Poll::Ready(Ok(()))
}

impl<W: AsyncWrite + Unpin> AsyncWrite for EncryptSink<'_, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            match flush_encrypt_pending(this, cx) {
                Poll::Ready(Ok(())) => {},
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.pending.clear();
        this.pending.extend_from_slice(buf);
        this.enc.encrypt(&mut this.pending);
        this.pending_offset = 0;
        match flush_encrypt_pending(this, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match flush_encrypt_pending(this, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match flush_encrypt_pending(this, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 在加密流上写完整 packet，返回普通帧 wire 长度（明文态编码后整体加密）。
///
/// `compression=true` 时在加密前套 compression framing（Data Length=0）；返回值
/// 保持 Go `writePacketWithLength` 口径——压缩协商前的普通帧长度（padding 首轮
/// 前缀长度用），不是压缩帧长度。
async fn write_encrypted_packet_len<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
    packet_id: i32,
    payload: &[u8],
    compression: bool,
) -> io::Result<i32> {
    let mut buf = tick_stream::encode_packet(packet_id, payload)?;
    let wire_len = buf.len() as i32;
    if compression {
        buf = compression::compress_plain_frames(&buf)?;
    }
    enc.encrypt(&mut buf);
    w.write_all(&buf).await?;
    Ok(wire_len)
}

/// 在加密流上写 Disconnect（单 String 字段，id 随协议版本；登录拒绝均在
/// Set Compression 前，永不压缩）。
async fn write_encrypted_disconnect<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
    packet_id: i32,
    reason: &str,
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(reason.len() + 5);
    protocol::write_string(&mut payload, reason)?;
    write_encrypted_packet_len(w, enc, packet_id, &payload, false).await?;
    Ok(())
}

/// 握手产物：Login Acknowledged wire 长度 + 延续到数据面的 CFB8 状态 + 协商版本
/// + 是否协商了 compression framing。
struct HandshakeDone {
    login_ack_wire_len: i32,
    dec: Cfb8Dec,
    enc: Cfb8Enc,
    protocol: ProtocolVersion,
    compression: bool,
}

/// 登录档案属性（对应 Go `loginProperty`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginProperty {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) signature: String,
    pub(crate) signed: bool,
}

/// 登录档案（对应 Go `loginProfile`：配置档案或 Yggdrasil hasJoined 结果转成）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginProfile {
    pub(crate) username: String,
    pub(crate) uuid: [u8; 16],
    pub(crate) properties: Vec<LoginProperty>,
}

impl LoginProfile {
    pub(crate) fn from_config(profile: &Profile) -> Self {
        Self {
            username: profile.username.clone(),
            uuid: profile.uuid,
            properties: vec![LoginProperty {
                name: "textures".into(),
                value: profile.textures_value.clone(),
                signature: profile.textures_signature.clone(),
                signed: true,
            }],
        }
    }

    pub(crate) fn textures(&self) -> Option<&LoginProperty> {
        self.properties.iter().find(|property| property.name == "textures")
    }
}

fn same_profile_identity(a: &LoginProfile, b: &LoginProfile) -> bool {
    a.username == b.username && a.uuid == b.uuid
}

/// 同身份 + 已签名 textures 相等（对应 Go `sameLoginProfile`）。
fn same_login_profile(a: &LoginProfile, b: &LoginProfile) -> bool {
    if !same_profile_identity(a, b) {
        return false;
    }
    match (a.textures(), b.textures()) {
        (Some(a), Some(b)) => a.value == b.value && a.signature == b.signature,
        (None, None) => true,
        _ => false,
    }
}

fn property_list_from_yggdrasil(properties: &[yggdrasil::YggdrasilProperty]) -> Vec<LoginProperty> {
    properties
        .iter()
        .map(|property| LoginProperty {
            name: property.name.clone(),
            value: property.value.clone(),
            signature: property.signature.clone(),
            signed: !property.signature.is_empty(),
        })
        .collect()
}

/// 26.2 起 Login Finished 追加的 connection session id：每进程一个值。
static SESSION_ID: LazyLock<[u8; 16]> = LazyLock::new(|| {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id
});

fn server_session_id() -> [u8; 16] {
    *SESSION_ID
}

/// 服务端写 Login Finished：uuid + username + 属性列表（26.2+ 追加 session id）。
async fn write_login_finished<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
    protocol_version: &ProtocolVersion,
    profile: &LoginProfile,
) -> io::Result<()> {
    let mut p = Vec::new();
    protocol::write_uuid(&mut p, &profile.uuid)?;
    protocol::write_string(&mut p, &profile.username)?;
    protocol::write_varint(&mut p, profile.properties.len() as i32)?;
    for property in &profile.properties {
        protocol::write_string(&mut p, &property.name)?;
        protocol::write_string(&mut p, &property.value)?;
        protocol::write_bool(&mut p, property.signed)?;
        if property.signed {
            protocol::write_string(&mut p, &property.signature)?;
        }
    }
    if protocol_version.login_finished_session_id {
        let session_id = server_session_id();
        protocol::write_uuid(&mut p, &session_id)?;
    }
    write_encrypted_packet_len(
        w,
        enc,
        protocol_version.login.clientbound_login_finished,
        &p,
        false,
    )
    .await?;
    Ok(())
}

/// 客户端读 Login Finished（对应 Go `readLoginFinished`）：26.2+ 必须携带 16 字节
/// session id；尾随字节按 Go 语义忽略。
fn read_login_finished(data: &[u8], version: &ProtocolVersion) -> io::Result<LoginProfile> {
    let mut cur = io::Cursor::new(data);
    let uuid = protocol::read_uuid(&mut cur)?;
    let username = protocol::read_string(&mut cur)?;
    let count = protocol::read_varint(&mut cur)?;
    if count < 0 || count as usize > MAX_LOGIN_PROPERTIES {
        return Err(io_err(format!("read property count: bad value: {count}")));
    }
    let mut properties = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let name = protocol::read_string(&mut cur)?;
        let value = protocol::read_string(&mut cur)?;
        let signed = protocol::read_bool(&mut cur)?;
        let signature = if signed { protocol::read_string(&mut cur)? } else { String::new() };
        properties.push(LoginProperty { name, value, signature, signed });
    }
    if version.login_finished_session_id {
        let _session_id = protocol::read_uuid(&mut cur)?;
    }
    Ok(LoginProfile { username, uuid, properties })
}

/// 服务端 Yggdrasil 校验错误（区分未 join session 与 API/校验其他失败）。
#[derive(Debug)]
pub(crate) enum YggdrasilVerifyError {
    NotJoined(String),
    /// API 返回的角色与正在登录的客户端不符（UUID/名字）：vanilla 按
    /// unverified_username 拒绝，而不是 authservers_down。
    ProfileMismatch(String),
    Other(String),
}

impl YggdrasilVerifyError {
    pub(crate) fn is_verification_failure(&self) -> bool {
        matches!(self, Self::NotJoined(_) | Self::ProfileMismatch(_))
    }
}

impl std::fmt::Display for YggdrasilVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotJoined(message) | Self::ProfileMismatch(message) | Self::Other(message) => {
                f.write_str(message)
            },
        }
    }
}

async fn verify_yggdrasil_login(
    verifier: &YggdrasilVerifier,
    username: &str,
    uuid: &[u8; 16],
    server_id: &str,
) -> Result<LoginProfile, YggdrasilVerifyError> {
    verify_yggdrasil_login_with(
        verifier,
        username,
        uuid,
        server_id,
        YGGDRASIL_VERIFY_TIMEOUT,
        YGGDRASIL_VERIFY_FIRST_POLL,
        YGGDRASIL_VERIFY_MAX_POLL,
    )
    .await
}

pub(crate) async fn verify_yggdrasil_login_with(
    verifier: &YggdrasilVerifier,
    username: &str,
    uuid: &[u8; 16],
    server_id: &str,
    timeout: Duration,
    first_poll: Duration,
    max_poll: Duration,
) -> Result<LoginProfile, YggdrasilVerifyError> {
    let mut waiting_for_session = false;
    let result = tokio::time::timeout(timeout, async {
        let mut poll = first_poll;
        loop {
            waiting_for_session = false;
            let account = verifier
                .has_joined(username, server_id)
                .await
                .map_err(YggdrasilVerifyError::Other)?;
            if let Some(account) = account {
                let profile_uuid =
                    normalize_minecraft_uuid(&account.id).map_err(YggdrasilVerifyError::Other)?;
                if profile_uuid != *uuid {
                    return Err(YggdrasilVerifyError::ProfileMismatch(
                        "yggdrasil profile UUID mismatch".into(),
                    ));
                }
                if account.name != username {
                    return Err(YggdrasilVerifyError::ProfileMismatch(
                        "yggdrasil profile name mismatch".into(),
                    ));
                }
                return Ok(LoginProfile {
                    username: account.name,
                    uuid: profile_uuid,
                    properties: property_list_from_yggdrasil(&account.properties),
                });
            }
            waiting_for_session = true;
            tokio::time::sleep(poll).await;
            if poll < max_poll {
                poll = (poll * 2).min(max_poll);
            }
        }
    })
    .await;

    match result {
        Ok(result) => result,
        Err(_) if waiting_for_session => Err(YggdrasilVerifyError::NotJoined(format!(
            "player did not join the minecraft session: {username:?}"
        ))),
        Err(_) => Err(YggdrasilVerifyError::Other(
            "yggdrasil hasJoined: yggdrasil request: context deadline exceeded".into(),
        )),
    }
}

/// 白名单查找（对应 Go `findProfile`：username + uuid 双匹配）。
fn find_profile<'a>(
    profiles: &'a [Profile],
    username: &str,
    uuid: &[u8; 16],
) -> Option<&'a Profile> {
    profiles.iter().find(|p| p.username == username && p.uuid == *uuid)
}

/// 处理 Encryption Request：校验标志/公钥、生成共享密钥与加密响应、Yggdrasil
/// join session。对应 Go `handleEncryptionRequest`（写响应/切加密由调用方完成）。
async fn process_encryption_request(
    request_data: &[u8],
    selected: LoginProfile,
    yggdrasil: Option<&YggdrasilAuth>,
    pinned_public_key_der: Option<&[u8]>,
    password: &str,
) -> io::Result<(LoginProfile, bool, [u8; SHARED_SECRET_SIZE], Vec<u8>)> {
    let mut cursor = io::Cursor::new(request_data);
    let server_id = protocol::read_string(&mut cursor)
        .map_err(|e| io_err(format!("read encryption request fields: {e}")))?;
    let server_public_key = protocol::read_bytes(&mut cursor)
        .map_err(|e| io_err(format!("read encryption request fields: {e}")))?;
    let verify_token = protocol::read_bytes(&mut cursor)
        .map_err(|e| io_err(format!("read encryption request fields: {e}")))?;
    let should_authenticate = protocol::read_bool(&mut cursor)
        .map_err(|e| io_err(format!("read encryption request fields: {e}")))?;

    // shouldAuthenticate=false 是离线模式服务端；XMC 只复现在线模式登录。
    if yggdrasil.is_some() && !should_authenticate {
        return Err(io_err(
            "server asked the client not to authenticate: offline-mode servers are not supported",
        ));
    }
    if let Some(pinned) = pinned_public_key_der {
        if server_public_key != pinned {
            return Err(io_err("server public key mismatch"));
        }
    }
    let rsa_public_key = rsa::RsaPublicKey::from_public_key_der(&server_public_key)
        .map_err(|e| io_err(format!("parse server public key: {e}")))?;
    let bits = rsa_public_key.n().bits();
    if bits < 1024 {
        return Err(io_err(format!("server public key is too short: {bits} bits")));
    }

    let mut shared_secret = [0u8; SHARED_SECRET_SIZE];
    rand::rng().fill_bytes(&mut shared_secret);
    let mut rng = rsa::rand_core::OsRng;
    let encrypted_shared = rsa_public_key
        .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &shared_secret)
        .map_err(|e| io_err(format!("encrypt shared secret: {e}")))?;

    let mut verify_with_pw = verify_token.clone();
    if yggdrasil.is_none() {
        verify_with_pw.extend_from_slice(password.as_bytes());
    }
    let encrypted_verify = rsa_public_key
        .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &verify_with_pw)
        .map_err(|e| io_err(format!("encrypt verify token: {e}")))?;

    let mut response_payload = Vec::new();
    protocol::write_bytes(&mut response_payload, &encrypted_shared)?;
    protocol::write_bytes(&mut response_payload, &encrypted_verify)?;

    // 在线模式：用握手数据摘要 join session，服务端经 hasJoined 校验。
    let mut selected = selected;
    let mut joined_session = false;
    if let Some(auth) = yggdrasil {
        let server_id_hash = minecraft_server_id(&server_id, &shared_secret, &server_public_key);
        let token = auth
            .join(&server_id_hash)
            .await
            .map_err(|e| io_err(format!("yggdrasil session join: {e}")))?;
        let uuid = normalize_minecraft_uuid(&token.profile.id)
            .map_err(|e| io_err(format!("yggdrasil session join: {e}")))?;
        selected = LoginProfile { username: token.profile.name, uuid, properties: Vec::new() };
        joined_session = true;
    }
    Ok((selected, joined_session, shared_secret, response_payload))
}

/// 登录查询应答 payload：transaction id + Boolean(false)（空 payload 标记）。
fn custom_query_answer_payload(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut cursor = io::Cursor::new(data);
    let transaction_id =
        protocol::read_varint(&mut cursor).map_err(|e| io_err(format!("read login query: {e}")))?;
    let mut payload = Vec::with_capacity(8);
    protocol::write_varint(&mut payload, transaction_id)?;
    protocol::write_bool(&mut payload, false)?;
    Ok(payload)
}

/// Cookie 请求应答 payload：cookie key + Boolean(false)（无 cookie）。
fn cookie_request_answer_payload(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut cursor = io::Cursor::new(data);
    let key = protocol::read_string(&mut cursor)
        .map_err(|e| io_err(format!("read login cookie request: {e}")))?;
    let mut payload = Vec::with_capacity(key.len() + 8);
    protocol::write_string(&mut payload, &key)?;
    protocol::write_bool(&mut payload, false)?;
    Ok(payload)
}

async fn write_login_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: Option<&mut Cfb8Enc>,
    packet_id: i32,
    payload: &[u8],
    compression: bool,
) -> io::Result<()> {
    match enc {
        Some(enc) => {
            write_encrypted_packet_len(w, enc, packet_id, payload, compression).await?;
            Ok(())
        },
        None => {
            if compression {
                let mut buf = tick_stream::encode_packet(packet_id, payload)?;
                buf = compression::compress_plain_frames(&buf)?;
                w.write_all(&buf).await?;
                Ok(())
            } else {
                write_packet_with_length_async(w, packet_id, payload).await?;
                Ok(())
            }
        },
    }
}

/// 客户端握手：广告 `protocol.number`，按该版本的 Login 包 id 走完整登录循环。
#[allow(clippy::too_many_arguments)]
async fn client_handshake<RW>(
    raw: &mut RW,
    protocol_version: ProtocolVersion,
    remote: Option<SocketAddr>,
    hostname: &str,
    profiles: &[Profile],
    rsa_public_key_der: &[u8],
    password: &str,
    yggdrasil: Option<&YggdrasilAuth>,
) -> io::Result<HandshakeDone>
where
    RW: AsyncRead + AsyncWrite + Unpin,
{
    if password.len() > super::MAX_LEGACY_PASSWORD_LENGTH {
        return Err(io_err(format!(
            "password is longer than {} bytes",
            super::MAX_LEGACY_PASSWORD_LENGTH
        )));
    }
    if profiles.is_empty() && yggdrasil.is_none() {
        return Err(io_err("empty profiles"));
    }
    if yggdrasil.is_none() && rsa_public_key_der.is_empty() {
        return Err(io_err("empty rsa public key"));
    }

    let (rd, mut wr) = tokio::io::split(&mut *raw);

    // 1. Handshake：协议号来自版本表；端口/地址取远端（无远端时用 hostname/25565）。
    let server_address = if hostname.is_empty() {
        remote.map(|r| r.ip().to_string()).unwrap_or_default()
    } else {
        hostname.to_string()
    };
    let server_port = remote.map_or(25565, |r| r.port());
    let mut p = Vec::new();
    protocol::write_varint(&mut p, protocol_version.number)?;
    protocol::write_string(&mut p, &server_address)?;
    protocol::write_u16_be(&mut p, server_port)?;
    protocol::write_varint(&mut p, 2)?; // nextState = Login
    write_packet_with_length_async(&mut wr, HANDSHAKE_SERVERBOUND_INTENTION, &p).await?;

    // 同一 Yggdrasil 账号的登录从 Login Start 到收到 Login Finished 串行化
    // （session server 每角色仅保留最近一次 /join 的 server id）。
    let login_guard = match yggdrasil {
        Some(auth) => Some(auth.lock_login().await),
        None => None,
    };

    // 2. Login Start：Yggdrasil 模式用登录所得角色，否则随机选一个配置档案。
    let mut selected = if let Some(auth) = yggdrasil {
        let token = auth.login().await.map_err(|e| io_err(format!("yggdrasil login: {e}")))?;
        let uuid = normalize_minecraft_uuid(&token.profile.id)
            .map_err(|e| io_err(format!("yggdrasil login: {e}")))?;
        LoginProfile { username: token.profile.name, uuid, properties: Vec::new() }
    } else {
        let idx = rand::rng().random_range(0..profiles.len());
        LoginProfile::from_config(&profiles[idx])
    };
    let mut p = Vec::new();
    protocol::write_string(&mut p, &selected.username)?;
    protocol::write_uuid(&mut p, &selected.uuid)?;
    write_packet_with_length_async(&mut wr, protocol_version.login.serverbound_login_start, &p)
        .await?;

    // 3. 登录循环：Encryption Request / Set Compression / Query / Cookie / Login Finished /
    //    Disconnect 都可能按任意顺序出现（vanilla 客户端同构）。
    let mut reader = LoginReader::Plain(rd);
    let mut enc: Option<Cfb8Enc> = None;
    let mut handled_encryption = false;
    let mut joined_session = false;
    let mut compression_enabled = false;

    loop {
        let (packet_id, data) = read_packet_async(&mut reader)
            .await
            .map_err(|e| io_err(format!("read login packet: {e}")))?;

        if packet_id == protocol_version.login.clientbound_hello {
            if handled_encryption {
                return Err(io_err("duplicate encryption request"));
            }
            handled_encryption = true;
            let pinned = if yggdrasil.is_none() { Some(rsa_public_key_der) } else { None };
            let (new_selected, joined, shared_secret, response_payload) =
                process_encryption_request(&data, selected, yggdrasil, pinned, password).await?;
            selected = new_selected;
            joined_session = joined;

            // 先写 Encryption Response，再把 CFB8 装上（vanilla 时序）。
            write_packet_with_length_async(
                &mut wr,
                protocol_version.login.serverbound_key,
                &response_payload,
            )
            .await
            .map_err(|e| io_err(format!("write encryption response: {e}")))?;
            let enc_state = Cfb8Enc::new(&shared_secret, &shared_secret);
            let dec_state = Cfb8Dec::new(&shared_secret, &shared_secret);
            enc = Some(enc_state);
            reader = match reader {
                LoginReader::Plain(rd) => {
                    LoginReader::Encrypted(Box::new(DecryptReader::new(rd, dec_state)))
                },
                LoginReader::Encrypted(_) | LoginReader::Compressed(_) => {
                    return Err(io_err("duplicate encryption request"));
                },
            };
        } else if packet_id == protocol_version.login.clientbound_login_compression {
            // Set Compression 自身未压缩；threshold >= 0 时从此包之后的帧都切换为
            // compression framing（Data Length + 可选 zlib），< 0 不启用（vanilla
            // network-compression-threshold=-1）。读侧解压任意压缩帧，写侧永不压缩。
            if !handled_encryption {
                return Err(io_err("login compression before encryption request"));
            }
            let threshold = compression::read_varint_canonical(&data)
                .map_err(|e| io_err(format!("read login compression threshold: {e}")))?;
            if threshold >= 0 {
                if compression_enabled {
                    return Err(io_err("duplicate login compression"));
                }
                compression_enabled = true;
                reader = match reader {
                    LoginReader::Encrypted(dec) => {
                        LoginReader::Compressed(Box::new(CompressionReader::new(dec)))
                    },
                    LoginReader::Compressed(_) => {
                        return Err(io_err("duplicate login compression"));
                    },
                    LoginReader::Plain(_) => {
                        return Err(io_err("login compression before encryption request"));
                    },
                };
            }
        } else if packet_id == protocol_version.login.clientbound_custom_query {
            let payload = custom_query_answer_payload(&data)?;
            write_login_packet(
                &mut wr,
                enc.as_mut(),
                protocol_version.login.serverbound_custom_query_answer,
                &payload,
                compression_enabled,
            )
            .await
            .map_err(|e| io_err(format!("write login query answer: {e}")))?;
        } else if packet_id == protocol_version.login.clientbound_cookie_request {
            let payload = cookie_request_answer_payload(&data)?;
            write_login_packet(
                &mut wr,
                enc.as_mut(),
                protocol_version.login.serverbound_cookie_response,
                &payload,
                compression_enabled,
            )
            .await
            .map_err(|e| io_err(format!("write login cookie response: {e}")))?;
        } else if packet_id == protocol_version.login.clientbound_login_disconnect {
            let mut cursor = io::Cursor::new(&data);
            let reason = protocol::read_string(&mut cursor)
                .map_err(|_| io_err("authentication rejected"))?;
            if protocol_table::is_protocol_version_reject(&reason) {
                probe::forget_probed_versions();
            }
            return Err(io_err(format!("authentication rejected: {reason}")));
        } else if packet_id == protocol_version.login.clientbound_login_finished {
            if !handled_encryption {
                return Err(io_err(
                    "server finished the login without an encryption request: offline-mode servers are not supported",
                ));
            }
            let received = read_login_finished(&data, &protocol_version)
                .map_err(|e| io_err(format!("read login finished fields: {e}")))?;
            // Login Finished 只在服务端 hasJoined 成功后写出，会话已确认，可放行同账号下一登录。
            drop(login_guard);
            if joined_session {
                if !same_profile_identity(&received, &selected) {
                    return Err(io_err("login profile mismatch"));
                }
                let auth =
                    yggdrasil.ok_or_else(|| io_err("yggdrasil session join: missing auth"))?;
                auth.verify_login_profile(&received)
                    .await
                    .map_err(|e| io_err(format!("verify login profile: {e}")))?;
            } else if yggdrasil.is_none() && !same_login_profile(&received, &selected) {
                return Err(io_err("login profile mismatch"));
            }

            let enc_state = enc.as_mut().ok_or_else(|| io_err("encryption is not enabled"))?;
            let ack_wire_len = write_encrypted_packet_len(
                &mut wr,
                enc_state,
                protocol_version.login.serverbound_login_acknowledged,
                &[],
                compression_enabled,
            )
            .await
            .map_err(|e| io_err(format!("write login acknowledged: {e}")))?;
            let enc_state = enc.take().ok_or_else(|| io_err("encryption is not enabled"))?;
            let dec_state = match reader {
                LoginReader::Encrypted(reader) => (*reader).into_parts().1,
                LoginReader::Compressed(reader) => (*reader.into_inner()).into_parts().1,
                LoginReader::Plain(_) => return Err(io_err("encryption is not enabled")),
            };
            return Ok(HandshakeDone {
                login_ack_wire_len: ack_wire_len,
                dec: dec_state,
                enc: enc_state,
                protocol: protocol_version,
                compression: compression_enabled,
            });
        } else {
            return Err(io_err(format!("unexpected login packet: 0x{packet_id:02x}")));
        }
    }
}

fn timeout_error(stage: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("xmc {stage}: login window timed out"))
}

async fn deadline_op<T, F>(deadline: &BudgetDeadline, stage: &str, fut: F) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    match deadline.timeout(fut).await {
        Ok(result) => result,
        Err(_) => Err(timeout_error(stage)),
    }
}

enum LoginReadError {
    Io(io::Error),
    Timeout(bool),
}

async fn read_login_packet<T, F>(
    deadline: &BudgetDeadline,
    login_heard: &mut bool,
    fut: F,
) -> Result<T, LoginReadError>
where
    F: Future<Output = io::Result<T>>,
{
    match deadline.timeout(fut).await {
        Ok(Ok(value)) => {
            *login_heard = true;
            Ok(value)
        },
        Ok(Err(e)) => Err(LoginReadError::Io(e)),
        Err(_) => Err(LoginReadError::Timeout(*login_heard)),
    }
}

async fn write_plain_disconnect<W: AsyncWrite + Unpin>(
    writer: &mut W,
    packet_id: i32,
    reason: &str,
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(reason.len() + 5);
    protocol::write_string(&mut payload, reason)?;
    write_packet_with_length_async(writer, packet_id, &payload).await?;
    Ok(())
}

async fn write_plain_reject<W: AsyncWrite + Unpin>(
    writer: &mut W,
    protocol_version: &ProtocolVersion,
    reason: &str,
    deadline: &BudgetDeadline,
) -> io::Result<()> {
    match deadline
        .timeout(write_plain_disconnect(
            writer,
            protocol_version.login.clientbound_login_disconnect,
            reason,
        ))
        .await
    {
        Ok(result) => result,
        Err(_) => Err(timeout_error("write login disconnect")),
    }
}

async fn reject_login_plain<W: AsyncWrite + Unpin>(
    writer: &mut W,
    protocol_version: &ProtocolVersion,
    reason: &str,
    deadline: &BudgetDeadline,
) -> io::Error {
    match write_plain_reject(writer, protocol_version, reason, deadline).await {
        Ok(()) => io_err(format!("login rejected: {reason}")),
        Err(e) => io_err(format!("write login disconnect: {e}")),
    }
}

async fn write_encrypted_reject<W: AsyncWrite + Unpin>(
    writer: &mut W,
    enc: &mut Cfb8Enc,
    protocol_version: &ProtocolVersion,
    reason: &str,
    deadline: &BudgetDeadline,
) -> io::Result<()> {
    match deadline
        .timeout(write_encrypted_disconnect(
            writer,
            enc,
            protocol_version.login.clientbound_login_disconnect,
            reason,
        ))
        .await
    {
        Ok(result) => result,
        Err(_) => Err(timeout_error("write login disconnect")),
    }
}

async fn reject_login_encrypted<W: AsyncWrite + Unpin>(
    writer: &mut W,
    enc: &mut Cfb8Enc,
    protocol_version: &ProtocolVersion,
    reason: &str,
    deadline: &BudgetDeadline,
) -> io::Error {
    match write_encrypted_reject(writer, enc, protocol_version, reason, deadline).await {
        Ok(()) => io_err(format!("login rejected: {reason}")),
        Err(e) => io_err(format!("write login disconnect: {e}")),
    }
}

/// 超时后尽力写出明文 slow_login（对应 Go `noteLoginPacket`）：写失败与 Go 一致
/// 被忽略，连接随即关闭。
async fn write_slow_login_plain<W: AsyncWrite + Unpin>(
    writer: &mut W,
    protocol_version: &ProtocolVersion,
) {
    let budget = Budget::tokio().deadline(LOGIN_TIMEOUT_WRITE_WINDOW);
    let _ = budget
        .timeout(write_plain_disconnect(
            writer,
            protocol_version.login.clientbound_login_disconnect,
            kick::DISCONNECT_SLOW_LOGIN,
        ))
        .await;
}

/// 超时后尽力写出加密 slow_login（Login Finished 后的窗口）；写失败被忽略。
async fn write_slow_login_encrypted<W: AsyncWrite + Unpin>(
    writer: &mut W,
    enc: &mut Cfb8Enc,
    protocol_version: &ProtocolVersion,
) {
    let budget = Budget::tokio().deadline(LOGIN_TIMEOUT_WRITE_WINDOW);
    let _ = budget
        .timeout(write_encrypted_disconnect(
            writer,
            enc,
            protocol_version.login.clientbound_login_disconnect,
            kick::DISCONNECT_SLOW_LOGIN,
        ))
        .await;
}

/// 服务端登录（握手包读完、协议行选定之后；对应 Go `serverConn.login`）。
#[allow(clippy::too_many_arguments)]
async fn server_login<R, W>(
    mut reader: R,
    mut writer: W,
    protocol_version: ProtocolVersion,
    profiles: &[Profile],
    rsa_private_key_der: &[u8],
    rsa_public_key_der: &[u8],
    password: &str,
    yggdrasil: Option<&YggdrasilVerifier>,
    yggdrasil_allow: &[YggdrasilAllow],
    deadline: &BudgetDeadline,
) -> io::Result<HandshakeDone>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let rsa_private_key = rsa::RsaPrivateKey::from_pkcs1_der(rsa_private_key_der).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("parse rsa private key: {e}"))
    })?;
    let mut login_heard = false;

    // 1. 读 Login Start（版本对应 id）
    let (packet_id, data) =
        match read_login_packet(deadline, &mut login_heard, read_packet_async(&mut reader)).await {
            Ok(value) => value,
            Err(LoginReadError::Io(e)) => {
                return Err(io_err(format!("read login start packet: {e}")));
            },
            Err(LoginReadError::Timeout(after_hello)) => {
                if after_hello {
                    write_slow_login_plain(&mut writer, &protocol_version).await;
                }
                return Err(timeout_error("read login start packet"));
            },
        };
    if packet_id != protocol_version.login.serverbound_login_start {
        return Err(io_err("bad login start packet id"));
    }
    let mut cursor = io::Cursor::new(data.as_slice());
    let username = match read_player_name(&mut cursor) {
        Ok(name) => name,
        Err(PlayerNameError::TooLong) => {
            let reason = kick::generic_reason(kick::EXCEPTION_NAME_TOO_LONG);
            return Err(reject_login_plain(&mut writer, &protocol_version, &reason, deadline).await);
        },
        Err(PlayerNameError::Io(e)) => {
            return Err(io_err(format!("read login start packet: {e}")));
        },
    };
    let uuid = protocol::read_uuid(&mut cursor)
        .map_err(|e| io_err(format!("read login start packet: {e}")))?;
    if !valid_player_name(&username) {
        let reason = kick::generic_reason(kick::EXCEPTION_INVALID_USERNAME);
        return Err(reject_login_plain(&mut writer, &protocol_version, &reason, deadline).await);
    }
    let found_profile = find_profile(profiles, &username, &uuid);

    // 2. 写 Encryption Request
    let mut verify_token = [0u8; 4];
    rand::rng().fill_bytes(&mut verify_token);
    let mut p = Vec::new();
    protocol::write_string(&mut p, "")?;
    protocol::write_bytes(&mut p, rsa_public_key_der)?;
    protocol::write_bytes(&mut p, &verify_token)?;
    protocol::write_bool(&mut p, true)?; // shouldAuthenticate
    deadline_op(
        deadline,
        "write encryption request",
        write_packet_with_length_async(&mut writer, protocol_version.login.clientbound_hello, &p),
    )
    .await
    .map_err(|e| io_err(format!("write encryption request: {e}")))?;

    // 3. 读 Encryption Response
    let (packet_id, data) =
        match read_login_packet(deadline, &mut login_heard, read_packet_async(&mut reader)).await {
            Ok(value) => value,
            Err(LoginReadError::Io(e)) => {
                return Err(io_err(format!("read encrypt response: {e}")));
            },
            Err(LoginReadError::Timeout(after_hello)) => {
                if after_hello {
                    write_slow_login_plain(&mut writer, &protocol_version).await;
                }
                return Err(timeout_error("read encrypt response"));
            },
        };
    if packet_id == protocol_version.login.serverbound_login_start {
        let reason = kick::generic_reason(kick::EXCEPTION_UNEXPECTED_HELLO);
        return Err(reject_login_plain(&mut writer, &protocol_version, &reason, deadline).await);
    }
    if packet_id != protocol_version.login.serverbound_key {
        return Err(io_err("bad encrypt response packet id"));
    }
    let mut cursor = io::Cursor::new(data.as_slice());
    let encrypted_shared_secret = protocol::read_bytes(&mut cursor)
        .map_err(|e| io_err(format!("read encrypt response: {e}")))?;
    let encrypted_verify_token = protocol::read_bytes(&mut cursor)
        .map_err(|e| io_err(format!("read encrypt response: {e}")))?;

    // 4. 顺序与 vanilla 一致：challenge 在安装密文前校验（失败仍按 vanilla 发 genericReason
    //    Protocol error 明文包）；共享密钥走 RFC 3218 session-key 反制。
    let Some(decrypted_verify_token) =
        handshake_secret::decrypt_verify_token(&rsa_private_key, &encrypted_verify_token)
    else {
        let reason = kick::generic_reason(kick::EXCEPTION_PROTOCOL_ERROR);
        return Err(reject_login_plain(&mut writer, &protocol_version, &reason, deadline).await);
    };
    if !handshake_secret::challenges_equal(&verify_token, &decrypted_verify_token) {
        let reason = kick::generic_reason(kick::EXCEPTION_PROTOCOL_ERROR);
        return Err(reject_login_plain(&mut writer, &protocol_version, &reason, deadline).await);
    }
    let shared_secret =
        handshake_secret::decrypt_shared_secret(&rsa_private_key, &encrypted_shared_secret);
    let mut enc = Cfb8Enc::new(&shared_secret, &shared_secret);
    let mut dec = DecryptReader::new(reader, Cfb8Dec::new(&shared_secret, &shared_secret));

    // 5. 认证（此后所有拒绝都是加密流上的 Login Disconnect）
    let profile = if let Some(verifier) = yggdrasil {
        if decrypted_verify_token.len() != verify_token.len() {
            let reason = kick::generic_reason(kick::EXCEPTION_PROTOCOL_ERROR);
            return Err(reject_login_encrypted(
                &mut writer,
                &mut enc,
                &protocol_version,
                &reason,
                deadline,
            )
            .await);
        }
        let server_id = minecraft_server_id("", &shared_secret, rsa_public_key_der);
        match verify_yggdrasil_login(verifier, &username, &uuid, &server_id).await {
            Ok(profile) => {
                if !yggdrasil_allows(yggdrasil_allow, &profile.uuid) {
                    log_yggdrasil_not_allowed(&profile);
                    if let Err(e) = write_encrypted_reject(
                        &mut writer,
                        &mut enc,
                        &protocol_version,
                        kick::DISCONNECT_NOT_WHITELISTED,
                        deadline,
                    )
                    .await
                    {
                        return Err(io_err(format!("write login disconnect: {e}")));
                    }
                    return Err(io_err("authentication rejected"));
                }
                profile
            },
            Err(err) => {
                let reason = if err.is_verification_failure() {
                    kick::DISCONNECT_UNVERIFIED_USERNAME
                } else {
                    kick::DISCONNECT_AUTH_SERVERS_DOWN
                };
                if let Err(e) = write_encrypted_reject(
                    &mut writer,
                    &mut enc,
                    &protocol_version,
                    reason,
                    deadline,
                )
                .await
                {
                    return Err(io_err(format!("write login disconnect: {e}")));
                }
                return Err(io_err("authentication rejected"));
            },
        }
    } else {
        let received_password = &decrypted_verify_token[verify_token.len()..];
        let reason = if !ct_password_eq(received_password, password.as_bytes()) {
            // 传统模式无 vanilla 等价退出，最贴近的是 unverified_username。
            Some(kick::DISCONNECT_UNVERIFIED_USERNAME)
        } else if found_profile.is_none() {
            Some(kick::DISCONNECT_NOT_WHITELISTED)
        } else {
            None
        };
        if let Some(reason) = reason {
            if let Err(e) =
                write_encrypted_reject(&mut writer, &mut enc, &protocol_version, reason, deadline)
                    .await
            {
                return Err(io_err(format!("write login disconnect: {e}")));
            }
            return Err(io_err("authentication rejected"));
        }
        LoginProfile::from_config(found_profile.expect("profile presence checked above"))
    };

    // 6. 写 Login Finished（无 Set Compression，同 Go 语义）
    match deadline
        .timeout(write_login_finished(&mut writer, &mut enc, &protocol_version, &profile))
        .await
    {
        Ok(Ok(())) => {},
        Ok(Err(e)) => return Err(io_err(format!("write login finished: {e}"))),
        Err(_) => return Err(timeout_error("write login finished")),
    }

    // 7. 读 Login Acknowledged（版本对应 id，空 payload），记完整 wire 长度
    let (packet_id, data, wire_len) = match read_login_packet(
        deadline,
        &mut login_heard,
        read_packet_with_length_async(&mut dec),
    )
    .await
    {
        Ok(value) => value,
        Err(LoginReadError::Io(e)) => {
            return Err(io_err(format!("read login acknowledged: {e}")));
        },
        Err(LoginReadError::Timeout(after_hello)) => {
            if after_hello {
                write_slow_login_encrypted(&mut writer, &mut enc, &protocol_version).await;
            }
            return Err(timeout_error("read login acknowledged"));
        },
    };
    if packet_id == protocol_version.login.serverbound_login_start {
        let reason = kick::generic_reason(kick::EXCEPTION_UNEXPECTED_HELLO);
        return Err(reject_login_encrypted(
            &mut writer,
            &mut enc,
            &protocol_version,
            &reason,
            deadline,
        )
        .await);
    }
    if packet_id == protocol_version.login.serverbound_key {
        let reason = kick::generic_reason(kick::EXCEPTION_UNEXPECTED_KEY);
        return Err(reject_login_encrypted(
            &mut writer,
            &mut enc,
            &protocol_version,
            &reason,
            deadline,
        )
        .await);
    }
    if packet_id != protocol_version.login.serverbound_login_acknowledged {
        return Err(io_err(format!("bad login acknowledged packet id: {packet_id}")));
    }
    if !data.is_empty() {
        return Err(io_err(format!("bad login acknowledged packet data length: {}", data.len())));
    }
    let (_, dec_state) = dec.into_parts();
    Ok(HandshakeDone {
        login_ack_wire_len: wire_len,
        dec: dec_state,
        enc,
        protocol: protocol_version,
        // Go 服务端不发 Set Compression（同 network-compression-threshold=-1）。
        compression: false,
    })
}

/// 服务端握手：解析 Handshake → status/transfer/版本选择 → 登录。
///
/// 对应 Go `server.go`：整个登录前阶段受 `login_window`（vanilla 30s）约束；
/// 收到首个登录包后超时发 `slow_login`，未收到则静默关闭。
#[allow(clippy::too_many_arguments)]
async fn server_handshake<RW>(
    raw: &mut RW,
    server_protocol: &ProtocolVersion,
    profiles: &[Profile],
    rsa_private_key_der: &[u8],
    rsa_public_key_der: &[u8],
    password: &str,
    yggdrasil: Option<&YggdrasilVerifier>,
    yggdrasil_allow: &[YggdrasilAllow],
    login_window: Duration,
) -> io::Result<HandshakeDone>
where
    RW: AsyncRead + AsyncWrite + Unpin,
{
    if profiles.is_empty() && yggdrasil.is_none() {
        return Err(io_err("empty profiles"));
    }
    if rsa_private_key_der.is_empty() {
        return Err(io_err("empty rsa private key"));
    }
    if rsa_public_key_der.is_empty() {
        return Err(io_err("empty rsa public key"));
    }

    let deadline = Budget::tokio().deadline(login_window);

    // 1.7 之前的 ping 以 0xFE 开头，不可能是本协议的帧长度；vanilla 由帧解码器之前的
    // pipeline handler 应答，这里先看首字节并回同形 0xFF+UTF-16BE 踢出包。
    let mut first = [0u8; 1];
    match deadline.timeout(raw.read_exact(&mut first)).await {
        Ok(Ok(_)) => {},
        Ok(Err(e)) => return Err(io_err(format!("read handshake packet: {e}"))),
        Err(_) => return Err(timeout_error("read handshake packet")),
    }
    let mut prefix = vec![first[0]];
    if first[0] == LEGACY_PING_PREFIX {
        let mut more = [0u8; 4096];
        let settle = Budget::tokio().deadline(LEGACY_PING_SETTLE);
        if let Ok(Ok(n)) = settle.timeout(raw.read(&mut more)).await {
            if n > 0 {
                prefix.extend_from_slice(&more[..n]);
            }
        }
        if let Some((_consumed, body)) = legacy_response(&prefix, server_protocol) {
            let frame = encode_legacy_kick(&body);
            match deadline.timeout(raw.write_all(&frame)).await {
                Ok(Ok(())) => {},
                Ok(Err(e)) => return Err(io_err(format!("write legacy ping response: {e}"))),
                Err(_) => return Err(timeout_error("write legacy ping response")),
            }
            return Err(io_err("legacy ping"));
        }
    }

    let (rd, mut wr) = tokio::io::split(&mut *raw);
    let mut rd = PrefixedReader::new(rd, prefix);

    // 2. 读 Handshake (0x00)
    let (packet_id, data) = match deadline.timeout(read_packet_async(&mut rd)).await {
        Ok(Ok(packet)) => packet,
        Ok(Err(e)) => return Err(io_err(format!("read handshake packet: {e}"))),
        Err(_) => return Err(timeout_error("read handshake packet")),
    };
    if packet_id != HANDSHAKE_SERVERBOUND_INTENTION {
        return Err(io_err("bad handshake packet id"));
    }
    let mut cursor = io::Cursor::new(data.as_slice());
    let protocol_number = protocol::read_varint(&mut cursor)
        .map_err(|e| io_err(format!("read handshake packet: {e}")))?;
    let _address = protocol::read_string(&mut cursor)
        .map_err(|e| io_err(format!("read handshake packet: {e}")))?;
    let _port = protocol::read_u16_be(&mut cursor)
        .map_err(|e| io_err(format!("read handshake packet: {e}")))?;
    let next_state = protocol::read_varint(&mut cursor)
        .map_err(|e| io_err(format!("read handshake packet: {e}")))?;

    match next_state {
        1 => server_status(&mut rd, &mut wr, server_protocol, &deadline).await,
        2 | 3 => {
            if next_state == 3 {
                // Go `_ = writePacket`：应答写失败不改变「连接按拒绝关闭」的结果。
                let _ = write_plain_reject(
                    &mut wr,
                    server_protocol,
                    kick::DISCONNECT_TRANSFERS_DISABLED,
                    &deadline,
                )
                .await;
                return Err(io_err("transfers are disabled"));
            }

            // 一份配置只呈现一个 vanilla 版本：status 上报它、登录只接受它。
            let matches = protocol_table::protocol_version_by_number(protocol_number)
                .is_some_and(|selected| selected.number == server_protocol.number);
            if !matches {
                let reason = protocol_table::login_reject_reason(server_protocol, protocol_number);
                let _ = write_plain_reject(&mut wr, server_protocol, &reason, &deadline).await;
                return Err(io_err(format!(
                    "unsupported protocol version: {protocol_number} (server presents {})",
                    server_protocol.number
                )));
            }

            server_login(
                rd,
                wr,
                *server_protocol,
                profiles,
                rsa_private_key_der,
                rsa_public_key_der,
                password,
                yggdrasil,
                yggdrasil_allow,
                &deadline,
            )
            .await
        },
        _ => Err(io_err(format!("bad handshake packet: bad next state: {next_state}"))),
    }
}

/// status 状态（对应 Go `status`）：首个 Status Request 应答一次，第二次无应答
/// 直接关闭；Ping 回显后关闭（未先请求也可应答）。
async fn server_status<R, W>(
    reader: &mut R,
    writer: &mut W,
    server_protocol: &ProtocolVersion,
    deadline: &BudgetDeadline,
) -> io::Result<HandshakeDone>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut responded = false;
    loop {
        let (packet_id, data) = match deadline.timeout(read_packet_async(reader)).await {
            Ok(Ok(packet)) => packet,
            Ok(Err(e)) => return Err(io_err(format!("read status packet: {e}"))),
            Err(_) => return Err(timeout_error("read status packet")),
        };
        match packet_id {
            STATUS_SERVERBOUND_REQUEST => {
                if responded {
                    return Err(io_err("duplicate status request"));
                }
                responded = true;
                let mut payload = Vec::with_capacity(256);
                protocol::write_string(&mut payload, &status_response(server_protocol))?;
                deadline_op(
                    deadline,
                    "write status response",
                    write_packet_with_length_async(writer, STATUS_CLIENTBOUND_RESPONSE, &payload),
                )
                .await
                .map_err(|e| io_err(format!("write status response: {e}")))?;
            },
            STATUS_SERVERBOUND_PING => {
                let mut cursor = io::Cursor::new(data.as_slice());
                let payload = protocol::read_i64_be(&mut cursor)
                    .map_err(|e| io_err(format!("read ping packet: {e}")))?;
                let mut p = Vec::with_capacity(8);
                protocol::write_i64_be(&mut p, payload)?;
                deadline_op(
                    deadline,
                    "write ping response",
                    write_packet_with_length_async(writer, STATUS_CLIENTBOUND_PONG, &p),
                )
                .await
                .map_err(|e| io_err(format!("write ping response: {e}")))?;
                return Err(io_err("ping"));
            },
            _ => return Err(io_err(format!("bad status packet id: {packet_id}"))),
        }
    }
}

/// 握手后读端：按是否协商 Set Compression 在解密读流外再套 compression framing。
pub(crate) enum PostLoginReader<R> {
    Plain(DecryptReader<R>),
    Compressed(CompressionReader<DecryptReader<R>>),
}

impl<R: AsyncRead + Unpin> AsyncRead for PostLoginReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Compressed(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

/// 握手 + padding 产物（数据面所需）。
pub(crate) struct HandshakeOutput {
    pub(crate) dec_reader: PostLoginReader<ReadHalf<DynIo>>,
    pub(crate) writer: WriteHalf<DynIo>,
    pub(crate) enc: Cfb8Enc,
    pub(crate) padding_prefix: Vec<u8>,
    pub(crate) configuration: ConfigurationPacketIds,
    pub(crate) compression: bool,
}

/// 握手 + padding 阶段。客户端整体受 2 分钟 deadline；服务端登录窗口 30s（超时
/// 语义在 `server_handshake` 内处理），Login Acknowledged 后 padding 重置为 2 分钟。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handshake_phase(
    raw: DynIo,
    is_client: bool,
    config: &Config,
    padding_schedule: &[super::padding::PaddingTurn],
    padding_channel: &str,
    remote: Option<SocketAddr>,
) -> io::Result<HandshakeOutput> {
    let client_protocol =
        if is_client { Some(config.client_protocol(remote).await?) } else { None };
    if let Some(protocol_version) = client_protocol {
        let phase = async {
            let mut raw = raw;
            let protocol_version = *protocol_version;
            let auth = match config.yggdrasil.as_ref() {
                Some(y) => Some(
                    yggdrasil::yggdrasil_auth_for(&y.api, &y.username, &y.password, &y.player)
                        .map_err(io_err)?,
                ),
                None => None,
            };
            let done = client_handshake(
                &mut raw,
                protocol_version,
                remote,
                &config.hostname,
                &config.profiles,
                &config.rsa_public_key,
                &config.password,
                auth.as_deref(),
            )
            .await?;
            finish_handshake_phase(raw, done, is_client, padding_schedule, padding_channel).await
        };
        return match Budget::tokio().deadline(HANDSHAKE_TIMEOUT).timeout(phase).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("xmc handshake timeout after {HANDSHAKE_TIMEOUT:?}"),
            )),
        };
    }

    let mut raw = raw;
    let server_protocol = *config.game_version()?;
    let verifier = match config.yggdrasil.as_ref() {
        Some(y) => Some(yggdrasil::yggdrasil_verifier_for(&y.api).map_err(io_err)?),
        None => None,
    };
    let yggdrasil_allow: &[YggdrasilAllow] =
        config.yggdrasil.as_ref().map_or(&[], |y| y.allow.as_slice());
    let done = server_handshake(
        &mut raw,
        &server_protocol,
        &config.profiles,
        &config.rsa_private_key,
        &config.rsa_public_key,
        &config.password,
        verifier.as_deref(),
        yggdrasil_allow,
        SERVER_HANDSHAKE_TIMEOUT,
    )
    .await?;
    let padding = finish_handshake_phase(raw, done, is_client, padding_schedule, padding_channel);
    match Budget::tokio().deadline(HANDSHAKE_TIMEOUT).timeout(padding).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("xmc handshake timeout after {HANDSHAKE_TIMEOUT:?}"),
        )),
    }
}

async fn finish_handshake_phase(
    raw: DynIo,
    done: HandshakeDone,
    is_client: bool,
    padding_schedule: &[super::padding::PaddingTurn],
    padding_channel: &str,
) -> io::Result<HandshakeOutput> {
    let (rr, mut ww) = tokio::io::split(raw);
    let dec_reader = DecryptReader::new(rr, done.dec);
    let mut reader = if done.compression {
        PostLoginReader::Compressed(CompressionReader::new(dec_reader))
    } else {
        PostLoginReader::Plain(dec_reader)
    };
    let mut enc = done.enc;

    // padding 跑在加密流上；首轮前缀 = Login Acknowledged 完整 wire 长度。
    // compression 协商后 padding 帧同样走 Data Length=0 framing。
    let mut enc_sink = EncryptSink::new(&mut ww, &mut enc);
    let padding_prefix = if done.compression {
        let mut writer = CompressionWriter::new(&mut enc_sink);
        super::padding::run_padding_schedule(
            &mut reader,
            &mut writer,
            is_client,
            done.login_ack_wire_len,
            padding_schedule,
            padding_channel,
            done.protocol.configuration,
        )
        .await?
    } else {
        super::padding::run_padding_schedule(
            &mut reader,
            &mut enc_sink,
            is_client,
            done.login_ack_wire_len,
            padding_schedule,
            padding_channel,
            done.protocol.configuration,
        )
        .await?
    };

    Ok(HandshakeOutput {
        dec_reader: reader,
        writer: ww,
        enc,
        padding_prefix,
        configuration: done.protocol.configuration,
        compression: done.compression,
    })
}

/// 解密读流前缀包装：先吐出 padding 阶段已读出的字节，再读底层流。
struct PrefixedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> PrefixedReader<R> {
    fn new(inner: R, prefix: Vec<u8>) -> Self {
        Self { prefix, offset: 0, inner }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.offset += n;
            if this.offset == this.prefix.len() {
                this.prefix.clear();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

async fn wait_stopped(mut rx: watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// TCP bridge task：握手 + padding（2 分钟 deadline），随后进入 20 Hz tick 数据面。
#[allow(clippy::too_many_arguments)]
pub(super) async fn tcp_bridge(
    raw: DynIo,
    pipe: tokio::io::DuplexStream,
    is_client: bool,
    config: Config,
    padding_schedule: Vec<super::padding::PaddingTurn>,
    data_channel: String,
    padding_channel: String,
    remote: Option<SocketAddr>,
) {
    let output =
        match handshake_phase(raw, is_client, &config, &padding_schedule, &padding_channel, remote)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                // Go 侧握手错误从 Read/Write 冒泡给代理调用方记录；Rust bridge 代为
                // 记录后断开 pipe（对端读到 EOF）。
                crate::LOG.warn(format!("error={e} is_client={is_client} xmc handshake failed"));
                return;
            },
        };
    let HandshakeOutput { dec_reader, writer, enc, padding_prefix, configuration, compression } =
        output;

    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(DATA_QUEUE_CHUNKS);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(CTRL_QUEUE_CHUNKS);
    let (stop_tx, stop_rx) = watch::channel(false);
    let (input_tx, input_rx) = watch::channel(false);

    let (pipe_r, pipe_w) = tokio::io::split(pipe);
    let read_data_channel = data_channel.clone();

    // tick 写任务：加密写半 + 每 50 ms 一 tick（数据帧 + padding 帧），控制帧立即写。
    // 代理写端 EOF（半关闭）只刷数据并关写半；读侧继续直到对端 EOF。
    let stop_writer = stop_tx.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（xmc 20Hz tick 写泵）；数据面泵：寿命 = 该连接 pipe 两端，EOF/错误即自终，坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        let stop_others = run_tick_writer(
            writer,
            enc,
            compression,
            data_rx,
            ctrl_rx,
            stop_rx,
            input_rx,
            is_client,
            configuration,
            data_channel,
            padding_channel,
        )
        .await;
        if stop_others {
            let _ = stop_writer.send(true);
        }
    });

    // 代理 pipe → 20 Hz 写队列（4 MiB 有界背压）。
    let pump_stop_rx = stop_tx.subscribe();
    let input_tx = input_tx.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（xmc pipe→tick 队列编码泵）；数据面泵：寿命 = 该连接 pipe 两端，EOF/错误即自终，坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        tokio::select! {
            _ = wait_stopped(pump_stop_rx) => {},
            _ = run_encode_pump(pipe_r, data_tx) => {
                let _ = input_tx.send(true);
            },
        }
    });

    // §3.5.6 ①类托管口（bd fsdbw）：服务端 keepalive tick 的账本（寿命 = 本会话）。
    // owner 交给 raw→pipe 读泵（其退出 = 数据面终止）；keeper 任务体只持 ctrl tx。
    let keepalive_scope = ComponentScope::new("xray_frame::transport::finalmask:xmc-keepalive");
    if !is_client {
        spawn_server_keepalive(&keepalive_scope, ctrl_tx.clone(), configuration);
    }

    // 解密读任务：数据通道 → pipe；客户端回应 Keep Alive/Ping/Cookie，Disconnect 终止。
    let read_stop_rx = stop_tx.subscribe();
    let stop_reader = stop_tx.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（xmc raw→pipe 解密读泵）；数据面泵：寿命 = 该连接 pipe 两端，EOF/错误即自终，坑约束⑫ 数据面零改动红线，不迁托管口。另持本会话 keepalive 账本 owner（账本归零即 abort 该 tick）"
    )]
    tokio::spawn(async move {
        let _keepalive_scope = keepalive_scope;
        let reader = PrefixedReader::new(dec_reader, padding_prefix);
        tokio::select! {
            _ = wait_stopped(read_stop_rx) => {},
            _ = run_read_loop(
                reader,
                pipe_w,
                ctrl_tx,
                is_client,
                configuration,
                read_data_channel,
            ) => {},
        }
        let _ = stop_reader.send(true);
    });
}

/// 服务端 keepalive tick（对应 Go `keepAliveLoop`）：每 15s 发递增 id。
///
/// §3.5.6 ①类托管（bd fsdbw）：寿命 = 本会话，任务体只持控制帧发送端（不持账本
/// owner ⇒ 无自引用环）。闸关（构造期不可达）时 fail-visible 留痕。
fn spawn_server_keepalive(
    scope: &ComponentScope,
    tx: mpsc::Sender<Vec<u8>>,
    ids: ConfigurationPacketIds,
) {
    if scope
        .spawn(async move {
            let mut id: i64 = 0;
            loop {
                tokio::time::sleep(KEEP_ALIVE_PERIOD).await;
                id += 1;
                let mut p = Vec::with_capacity(8);
                if protocol::write_i64_be(&mut p, id).is_err() {
                    break;
                }
                match tick_stream::encode_packet(ids.clientbound_keep_alive, &p) {
                    Ok(pkt) => {
                        if tx.send(pkt).await.is_err() {
                            break;
                        }
                    },
                    Err(_) => break,
                }
            }
        })
        .is_err()
    {
        crate::LOG.warn("xmc: keepalive scope closed — server keepalive disabled");
    }
}

#[cfg(test)]
mod tests {
    use rsa::{RsaPrivateKey, RsaPublicKey, pkcs1::EncodeRsaPrivateKey, pkcs8::EncodePublicKey};

    use super::*;
    use crate::finalmask::{
        Tcpmask,
        xmc::{
            channels::{DEFAULT_DATA_CHANNEL, DEFAULT_PADDING_CHANNEL},
            derivation,
            protocol_table::{CONFIGURATION_PACKET_IDS_121, LOGIN_PACKET_IDS_121},
        },
    };

    fn latest() -> ProtocolVersion {
        *protocol_table::latest_protocol_version()
    }

    fn test_config() -> Config {
        let password = "super-secure-shared-key-12345";
        let private_key = derivation::derive_rsa_key(password).expect("derive");
        let private_der = private_key.to_pkcs1_der().expect("der").as_bytes().to_vec();
        let public_key = RsaPublicKey::from(&private_key);
        let public_der = public_key.to_public_key_der().expect("der").as_bytes().to_vec();
        Config {
            profiles: vec![Profile {
                username: "test_user".into(),
                uuid: [0x42; 16],
                textures_value: "tv".into(),
                textures_signature: "ts".into(),
            }],
            password: password.into(),
            rsa_private_key: private_der,
            rsa_public_key: public_der,
            hostname: "localhost".into(),
            paddings: Vec::new(),
            no_padding: false,
            yggdrasil: None,
            data_channel: String::new(),
            padding_channel: String::new(),
            protocol_version: 0,
        }
    }

    fn encode_packet_for_test(packet_id: i32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        protocol::write_packet(&mut out, packet_id, payload).expect("encode packet");
        out
    }

    fn protocol_for(number: i32) -> ProtocolVersion {
        *protocol_table::protocol_version_by_number(number).expect("protocol row")
    }

    fn handshake_payload(protocol_number: i32, next_state: i32) -> Vec<u8> {
        let mut payload = Vec::new();
        protocol::write_varint(&mut payload, protocol_number).unwrap();
        protocol::write_string(&mut payload, "localhost").unwrap();
        protocol::write_u16_be(&mut payload, 25565).unwrap();
        protocol::write_varint(&mut payload, next_state).unwrap();
        payload
    }

    fn login_start_payload(username: &str, uuid: &[u8; 16]) -> Vec<u8> {
        let mut payload = Vec::new();
        protocol::write_string(&mut payload, username).unwrap();
        protocol::write_uuid(&mut payload, uuid).unwrap();
        payload
    }

    fn spawn_server_with(
        config: &Config,
        server_protocol: ProtocolVersion,
        window: Duration,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<io::Result<HandshakeDone>>) {
        let config = config.clone();
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move {
            server_handshake(
                &mut server,
                &server_protocol,
                &config.profiles,
                &config.rsa_private_key,
                &config.rsa_public_key,
                &config.password,
                None,
                &[],
                window,
            )
            .await
        });
        (client, handle)
    }

    async fn read_disconnect(stream: &mut tokio::io::DuplexStream) -> (i32, String) {
        let (packet_id, data) = read_packet_async(stream).await.expect("read disconnect");
        let mut cursor = io::Cursor::new(data.as_slice());
        let reason = protocol::read_string(&mut cursor).expect("read disconnect reason");
        (packet_id, reason)
    }

    async fn read_encryption_request_token(stream: &mut tokio::io::DuplexStream) -> [u8; 4] {
        let (packet_id, data) = read_packet_async(stream).await.expect("read encryption request");
        assert_eq!(packet_id, LOGIN_PACKET_IDS_121.clientbound_hello);
        let mut cursor = io::Cursor::new(data.as_slice());
        assert_eq!(protocol::read_string(&mut cursor).unwrap(), "");
        let _public_key = protocol::read_bytes(&mut cursor).unwrap();
        let token = protocol::read_bytes(&mut cursor).unwrap();
        assert!(protocol::read_bool(&mut cursor).unwrap());
        token.try_into().expect("verify token 4 bytes")
    }

    fn rsa_encrypt(public_der: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let key = rsa::RsaPublicKey::from_public_key_der(public_der).expect("parse public key");
        key.encrypt(&mut rsa::rand_core::OsRng, rsa::Pkcs1v15Encrypt, plaintext)
            .expect("rsa encrypt")
    }

    fn encryption_response_payload(
        config: &Config,
        shared_secret: &[u8; 16],
        verify_token: &[u8],
        password: &[u8],
    ) -> Vec<u8> {
        let encrypted_shared = rsa_encrypt(&config.rsa_public_key, shared_secret);
        let mut token_plaintext = verify_token.to_vec();
        token_plaintext.extend_from_slice(password);
        let encrypted_token = rsa_encrypt(&config.rsa_public_key, &token_plaintext);
        let mut payload = Vec::new();
        protocol::write_bytes(&mut payload, &encrypted_shared).unwrap();
        protocol::write_bytes(&mut payload, &encrypted_token).unwrap();
        payload
    }

    async fn read_encrypted_byte(
        stream: &mut tokio::io::DuplexStream,
        dec: &mut Cfb8Dec,
    ) -> io::Result<u8> {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        dec.decrypt(&mut byte);
        Ok(byte[0])
    }

    async fn read_encrypted_packet(
        stream: &mut tokio::io::DuplexStream,
        dec: &mut Cfb8Dec,
    ) -> io::Result<(i32, Vec<u8>)> {
        let mut length: i32 = 0;
        let mut position: i32 = 0;
        loop {
            let byte = read_encrypted_byte(stream, dec).await?;
            length |= i32::from(byte & 0x7F) << position;
            if byte & 0x80 == 0 {
                break;
            }
            position += 7;
            if position >= 35 {
                return Err(io_err("test varint too large"));
            }
        }
        let mut body = Vec::with_capacity(length as usize);
        for _ in 0..length {
            body.push(read_encrypted_byte(stream, dec).await?);
        }
        let mut cursor = io::Cursor::new(body.as_slice());
        let packet_id = protocol::read_varint(&mut cursor)?;
        let data = body[cursor.position() as usize..].to_vec();
        Ok((packet_id, data))
    }

    fn legacy_string_bytes(value: &str) -> Vec<u8> {
        let units: Vec<u16> = value.encode_utf16().collect();
        let mut out = Vec::with_capacity(2 + 2 * units.len());
        out.extend_from_slice(&(units.len() as u16).to_be_bytes());
        for unit in units {
            out.extend_from_slice(&unit.to_be_bytes());
        }
        out
    }

    fn legacy_ping_payload(protocol: u8, host: &str, port: u32) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(LEGACY_CUSTOM_PAYLOAD_PACKET);
        payload.extend_from_slice(&legacy_string_bytes(LEGACY_PING_HOST_CHANNEL));
        let host_bytes = legacy_string_bytes(host);
        let payload_size = 1 + host_bytes.len() + 4;
        payload.extend_from_slice(&(payload_size as u16).to_be_bytes());
        payload.push(protocol);
        payload.extend_from_slice(&host_bytes);
        payload.extend_from_slice(&port.to_be_bytes());
        payload
    }

    /// §3.5.6 ①类托管（bd fsdbw）：keepalive tick 住会话账本、任务体不持 owner；
    /// 账本最后一份强引用归零 ⇒ tick 被 abort（不再发包）。
    #[tokio::test(start_paused = true)]
    async fn keepalive_tick_is_hosted_and_aborts_with_ledger() {
        let (tx, mut rx) = mpsc::channel(CTRL_QUEUE_CHUNKS);
        let scope = ComponentScope::new("xmc-keepalive-test");
        spawn_server_keepalive(&scope, tx, CONFIGURATION_PACKET_IDS_121);
        assert_eq!(scope.in_flight(), 1, "keepalive tick 入托管账本");
        assert_eq!(scope.live_refs(), 1, "任务体不持 owner ⇒ 无自引用环");

        tokio::task::yield_now().await;
        tokio::time::advance(KEEP_ALIVE_PERIOD).await;
        tokio::task::yield_now().await;
        let mut sent = 0;
        while let Ok(pkt) = rx.try_recv() {
            let mut cur = io::Cursor::new(&pkt);
            let (id, data) = protocol::read_packet(&mut cur).expect("parse keepalive");
            assert_eq!(id, CONFIGURATION_PACKET_IDS_121.clientbound_keep_alive);
            assert_eq!(data.len(), 8);
            sent += 1;
        }
        assert!(sent >= 1, "周期到点发出 keepalive，实际 {sent}");

        drop(scope);
        tokio::time::advance(KEEP_ALIVE_PERIOD * 3).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "账本归零 ⇒ tick 已 abort，不再发包");
    }

    /// 客户端握手超时：对端永不响应，start_paused 推进 2 分钟后返回 TimedOut。
    #[tokio::test(start_paused = true)]
    async fn client_handshake_times_out_after_two_minutes() {
        let mut config = test_config();
        config.protocol_version = 777;
        let (_keep, raw) = tokio::io::duplex(4096);
        let raw: DynIo = Box::new(raw);
        let started = tokio::time::Instant::now();
        let err =
            match handshake_phase(raw, true, &config, &[], DEFAULT_PADDING_CHANNEL, None).await {
                Ok(_) => panic!("handshake should time out"),
                Err(e) => e,
            };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("handshake timeout"), "err: {err}");
        assert_eq!(started.elapsed(), HANDSHAKE_TIMEOUT, "timeout fires at 2m");
    }

    /// 服务端登录窗口：对端握手前沉默 30s 后静默关闭（vanilla 同款，不发包）。
    #[tokio::test(start_paused = true)]
    async fn server_handshake_times_out_after_30s_without_packet() {
        let config = test_config();
        let (_keep, raw) = tokio::io::duplex(4096);
        let raw: DynIo = Box::new(raw);
        let started = tokio::time::Instant::now();
        let err =
            match handshake_phase(raw, false, &config, &[], DEFAULT_PADDING_CHANNEL, None).await {
                Ok(_) => panic!("handshake should time out"),
                Err(e) => e,
            };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("login window timed out"), "err: {err}");
        assert_eq!(started.elapsed(), SERVER_HANDSHAKE_TIMEOUT, "server window is 30s");
    }

    /// 真实双向握手 + padding + 20Hz 数据面 64KB 往返快速完成。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_pipeline_with_padding_roundtrip() {
        let config = test_config();
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let wrapped_client: DynIo = config.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: DynIo = config.wrap_conn_server(Box::new(server_raw)).unwrap();

        let (mut cr, mut cw) = tokio::io::split(wrapped_client);
        let (mut sr, mut sw) = tokio::io::split(wrapped_server);

        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let write_fut = async {
            cw.write_all(&payload).await.unwrap();
            cw.flush().await.unwrap();
            let mut back = vec![0u8; payload.len()];
            cr.read_exact(&mut back).await.unwrap();
            assert_eq!(back, payload);
        };
        #[allow(clippy::disallowed_methods, reason = "测试：xmc echo 任务")]
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut sw).await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(60), write_fut)
            .await
            .expect("full pipeline should complete well under 2 minutes");
    }

    /// 协议行选择：配置 767/775/777 时两端按同一行完成登录与数据往返（26.3
    /// 走带 session id 的 Login Finished；旧行不带）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configured_protocol_versions_complete_handshake_and_roundtrip() {
        for number in [767u32, 775, 777] {
            let mut config = test_config();
            config.protocol_version = number;
            config.no_padding = true;
            let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
            let wrapped_client: DynIo = config.wrap_conn_client(Box::new(client_raw)).unwrap();
            let wrapped_server: DynIo = config.wrap_conn_server(Box::new(server_raw)).unwrap();
            let (mut cr, mut cw) = tokio::io::split(wrapped_client);
            let (mut sr, mut sw) = tokio::io::split(wrapped_server);
            #[allow(clippy::disallowed_methods, reason = "测试：xmc echo 任务")]
            tokio::spawn(async move {
                let mut buf = [0u8; 32];
                if sr.read_exact(&mut buf).await.is_ok() {
                    let _ = sw.write_all(&buf).await;
                }
            });
            let payload: Vec<u8> = (0..32u8).collect();
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                cw.write_all(&payload).await.unwrap();
                let mut back = vec![0u8; payload.len()];
                cr.read_exact(&mut back).await.unwrap();
                assert_eq!(back, payload, "protocol {number}");
            })
            .await
            .unwrap_or_else(|_| panic!("protocol {number} roundtrip timed out"));
        }
    }

    /// Go 82b5b76b 同型回归：受限缓冲上双方发 1 MiB 启动 padding 不得死锁。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handshake_with_bidirectional_large_padding_roundtrips() {
        let mut config = test_config();
        let length = 1024 * 1024;
        config.paddings = vec![
            super::super::Padding {
                length_min: length,
                length_max: length,
                direction: 1,
                delay_min: 0,
                delay_max: 0,
            },
            super::super::Padding {
                length_min: length,
                length_max: length,
                direction: 2,
                delay_min: 0,
                delay_max: 0,
            },
        ];
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let wrapped_client: DynIo = config.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: DynIo = config.wrap_conn_server(Box::new(server_raw)).unwrap();
        let (mut cr, mut cw) = tokio::io::split(wrapped_client);
        let (mut sr, mut sw) = tokio::io::split(wrapped_server);

        let c2s: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let s2c: Vec<u8> = (0..64 * 1024).map(|i| (i % 239) as u8).collect();
        let c2s_expect = c2s.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：xmc 双向 payload 任务")]
        let client_task = tokio::spawn(async move {
            cw.write_all(&c2s).await.unwrap();
            cw.flush().await.unwrap();
            let mut got = vec![0u8; 64 * 1024];
            cr.read_exact(&mut got).await.unwrap();
            got
        });
        let s2c_expect = s2c.clone();
        let server_task = async move {
            let mut got = vec![0u8; 64 * 1024];
            sr.read_exact(&mut got).await.unwrap();
            assert_eq!(got, c2s_expect, "c2s payload after padding changed");
            sw.write_all(&s2c).await.unwrap();
            sw.flush().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), server_task)
            .await
            .expect("bidirectional startup padding deadlocked");
        let client_got = tokio::time::timeout(std::time::Duration::from_secs(30), client_task)
            .await
            .expect("client payload wait deadlocked")
            .unwrap();
        assert_eq!(client_got, s2c_expect, "s2c payload after padding changed");
    }

    /// 写方向不饿死：数据面每方向独立 task + 4 MiB 有界队列；app 不读时写侧
    /// 仍可推进到队列上限，不丢字节。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_side_survives_unread_echo_ladder() {
        let config = test_config();
        for &size in &[16 * 1024usize, 64 * 1024, 256 * 1024, 512 * 1024] {
            let (client_raw, server_raw) = tokio::io::duplex(4 << 20);
            let wrapped_client: DynIo = config.wrap_conn_client(Box::new(client_raw)).unwrap();
            let wrapped_server: DynIo = config.wrap_conn_server(Box::new(server_raw)).unwrap();
            let (mut sr, mut sw) = tokio::io::split(wrapped_server);
            #[allow(clippy::disallowed_methods, reason = "测试：xmc echo 任务（饿死阶梯）")]
            let _echo = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut sr, &mut sw).await;
            });
            let (mut cr, mut cw) = tokio::io::split(wrapped_client);

            let payload: Vec<u8> = (0..size).map(|i| (i & 0xFF) as u8).collect();
            tokio::time::timeout(Duration::from_secs(30), cw.write_all(&payload))
                .await
                .unwrap_or_else(|_| panic!("{size}B: write side starved while echo unread"))
                .expect("write ok");
            cw.flush().await.unwrap();
            let mut got = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(30), cr.read_exact(&mut got))
                .await
                .unwrap_or_else(|_| panic!("{size}B: echo stalled after write"))
                .expect("echo read ok");
            assert_eq!(got, payload, "{size}B: echo corrupted");
        }
    }

    /// 慢 peer（下游不读）时编码泵被有界队列阻塞（Go maxQueuedData 同款背压）。
    #[tokio::test]
    async fn encode_pump_backpressures_on_slow_consumer() {
        let (mut pipe_w, pipe_r) = tokio::io::duplex(2 * super::super::UDP_SIZE);
        let (tx, _rx) = mpsc::channel::<Vec<u8>>(DATA_QUEUE_CHUNKS);
        #[allow(clippy::disallowed_methods, reason = "测试：xmc 编码泵任务")]
        let pump = tokio::spawn(run_encode_pump(pipe_r, tx.clone()));

        let payload = vec![0u8; 1 << 20];
        let blocked =
            tokio::time::timeout(Duration::from_millis(300), pipe_w.write_all(&payload)).await;
        assert!(
            blocked.is_err(),
            "慢 peer 下 writer 必须被阻塞（有界队列背压）；实际无阻塞吞下 1MiB"
        );
        assert_eq!(tx.max_capacity(), DATA_QUEUE_CHUNKS, "队列容量必须是有界常量");
        assert_eq!(tx.capacity(), 0, "队列应已饱和（无可再塞槽位）");
        pump.abort();
    }

    /// vanilla 26.x Login Start 名字规则（对应 Go `TestValidPlayerName`）。
    #[test]
    fn valid_player_name_matches_26x_rules() {
        for name in ["Notch", "a", "Player_123", "Player.Name-1", "aaaaaaaaaaaaaaaa"] {
            assert!(valid_player_name(name), "{name:?}");
        }
        for name in
            ["aaaaaaaaaaaaaaaaa", "name with space", "tab\tname", "high\u{7f}", "unicode\u{e9}"]
        {
            assert!(!valid_player_name(name), "{name:?}");
        }
    }

    /// 恒时比较语义锁。
    #[test]
    fn ct_password_eq_semantics() {
        assert!(ct_password_eq(b"secret-abc", b"secret-abc"));
        assert!(!ct_password_eq(b"secret-abc", b"secret-XXX"));
        assert!(!ct_password_eq(b"secret-abc", b"secret-abcd"));
        assert!(!ct_password_eq(b"", b"x"));
        assert!(ct_password_eq(b"", b""));
    }

    #[tokio::test]
    async fn prefixed_reader_serves_prefix_then_inner() {
        let mut prefix = Vec::new();
        protocol::write_packet(&mut prefix, 0x04, &[0x01, 0x02]).unwrap();
        let mut wire = Vec::new();
        protocol::write_packet(&mut wire, 0x04, &[0x03, 0x04]).unwrap();
        let inner: &[u8] = &wire;
        let mut reader = PrefixedReader::new(inner, prefix);
        let (id1, data1) = read_packet_async(&mut reader).await.unwrap();
        assert_eq!((id1, data1), (0x04, vec![0x01, 0x02]));
        let (id2, data2) = read_packet_async(&mut reader).await.unwrap();
        assert_eq!((id2, data2), (0x04, vec![0x03, 0x04]));
    }

    /// nextState=1 主动探测（对应 Go server.go）：Status Request→最新 26.3
    /// statusResponse、Ping→回显 payload；恰好 2 包后连接按错误关闭。
    #[tokio::test]
    async fn status_ping_probe_gets_vanilla_masquerade() {
        let config = test_config();
        let (raw_probe, raw_network) = tokio::io::duplex(64 * 1024);
        let wrapped: DynIo = config.wrap_conn_server(Box::new(raw_network)).unwrap();

        let mut p = Vec::new();
        protocol::write_varint(&mut p, latest().number).unwrap();
        protocol::write_string(&mut p, "localhost").unwrap();
        protocol::write_u16_be(&mut p, 25565).unwrap();
        protocol::write_varint(&mut p, 1).unwrap();

        let ping_payload = 1_234_567_890_i64.to_be_bytes().to_vec();
        let mut raw = raw_probe;
        raw.write_all(&encode_packet_for_test(HANDSHAKE_SERVERBOUND_INTENTION, &p)).await.unwrap();
        raw.write_all(&encode_packet_for_test(STATUS_SERVERBOUND_REQUEST, &[])).await.unwrap();
        raw.write_all(&encode_packet_for_test(STATUS_SERVERBOUND_PING, &ping_payload))
            .await
            .unwrap();

        let (id, data) = read_packet_async(&mut raw).await.unwrap();
        assert_eq!(id, STATUS_CLIENTBOUND_RESPONSE, "first reply must be status response");
        let mut cur = io::Cursor::new(data);
        let resp = protocol::read_string(&mut cur).unwrap();
        assert_eq!(resp, status_response(protocol_table::latest_protocol_version()));

        let (id, data) = read_packet_async(&mut raw).await.unwrap();
        assert_eq!(id, STATUS_CLIENTBOUND_PONG, "second reply must be ping echo");
        assert_eq!(data, ping_payload);

        let mut wrapped = wrapped;
        let mut drained = Vec::new();
        let n = wrapped.read_to_end(&mut drained).await.unwrap();
        assert_eq!(n, 0, "proxy-facing pipe must be torn down after probe");
    }

    #[test]
    fn custom_query_and_cookie_answers_match_go_wire() {
        let version = latest();
        // transaction id = 7，nullable payload 缺席 = Boolean(false)。
        let mut query = Vec::new();
        protocol::write_varint(&mut query, 7).unwrap();
        protocol::write_string(&mut query, "test:query").unwrap();
        let payload = custom_query_answer_payload(&query).unwrap();
        assert_eq!(protocol::read_varint(&mut io::Cursor::new(&payload[..])).unwrap(), 7);
        assert!(!protocol::read_bool(&mut io::Cursor::new(&payload[1..])).unwrap());
        assert_eq!(payload, vec![0x07, 0x00]);
        assert_eq!(
            version.login.serverbound_custom_query_answer,
            LOGIN_PACKET_IDS_121.serverbound_custom_query_answer
        );

        let mut cookie = Vec::new();
        protocol::write_string(&mut cookie, "test:cookie").unwrap();
        let payload = cookie_request_answer_payload(&cookie).unwrap();
        let mut cur = io::Cursor::new(&payload[..]);
        assert_eq!(protocol::read_string(&mut cur).unwrap(), "test:cookie");
        assert!(!protocol::read_bool(&mut cur).unwrap());
    }

    #[test]
    fn read_login_finished_handles_session_id_shape_per_version() {
        for number in [767i32, 775, 777] {
            let version = *protocol_table::protocol_version_by_number(number).unwrap();
            let profile = LoginProfile {
                username: "TestUser".into(),
                uuid: [1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                properties: vec![LoginProperty {
                    name: "textures".into(),
                    value: "v".into(),
                    signature: "s".into(),
                    signed: true,
                }],
            };
            let mut body = Vec::new();
            protocol::write_uuid(&mut body, &profile.uuid).unwrap();
            protocol::write_string(&mut body, &profile.username).unwrap();
            protocol::write_varint(&mut body, profile.properties.len() as i32).unwrap();
            for p in &profile.properties {
                protocol::write_string(&mut body, &p.name).unwrap();
                protocol::write_string(&mut body, &p.value).unwrap();
                protocol::write_bool(&mut body, p.signed).unwrap();
                protocol::write_string(&mut body, &p.signature).unwrap();
            }
            if version.login_finished_session_id {
                protocol::write_uuid(&mut body, &[9; 16]).unwrap();
            }
            let got = read_login_finished(&body, &version).unwrap();
            assert_eq!(got.username, "TestUser");
            assert_eq!(got.uuid, profile.uuid);

            if version.login_finished_session_id {
                let mut short = Vec::new();
                protocol::write_uuid(&mut short, &profile.uuid).unwrap();
                protocol::write_string(&mut short, &profile.username).unwrap();
                protocol::write_varint(&mut short, 0).unwrap();
                assert!(
                    read_login_finished(&short, &version).is_err(),
                    "{number}: missing session id must fail"
                );
            }
        }
    }

    #[tokio::test]
    async fn server_rejects_unknown_protocol_and_transfer() {
        let (_key, private_der, public_der) = oracle_key();
        let profiles = vec![Profile {
            username: "TestUser".into(),
            uuid: [0x42; 16],
            textures_value: "v".into(),
            textures_signature: "s".into(),
        }];

        // 未知版本 999 → Login Disconnect(incompatible) + 错误文本。
        let (mut client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let profiles_c = profiles.clone();
        let private_c = private_der.clone();
        let public_c = public_der.clone();
        let server_task = tokio::spawn(async move {
            let mut raw = server_raw;
            server_handshake(
                &mut raw,
                &latest(),
                &profiles_c,
                &private_c,
                &public_c,
                "right-password",
                None,
                &[],
                SERVER_HANDSHAKE_TIMEOUT,
            )
            .await
            .err()
            .map(|e| e.to_string())
        });
        let mut p = Vec::new();
        protocol::write_varint(&mut p, 999).unwrap();
        protocol::write_string(&mut p, "localhost").unwrap();
        protocol::write_u16_be(&mut p, 25565).unwrap();
        protocol::write_varint(&mut p, 2).unwrap();
        client_raw
            .write_all(&encode_packet_for_test(HANDSHAKE_SERVERBOUND_INTENTION, &p))
            .await
            .unwrap();
        let (id, data) = read_packet_async(&mut client_raw).await.unwrap();
        assert_eq!(id, latest().login.clientbound_login_disconnect);
        let mut cur = io::Cursor::new(data);
        let reason = protocol::read_string(&mut cur).unwrap();
        assert!(reason.contains("multiplayer.disconnect.incompatible"), "{reason}");
        let err = server_task.await.unwrap().expect("server error");
        assert!(err.contains("unsupported protocol version"), "{err}");

        // nextState=3（TRANSFER）→ transfers_disabled。
        let (mut client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut raw = server_raw;
            server_handshake(
                &mut raw,
                &latest(),
                &profiles,
                &private_der,
                &public_der,
                "right-password",
                None,
                &[],
                SERVER_HANDSHAKE_TIMEOUT,
            )
            .await
            .err()
            .map(|e| e.to_string())
        });
        let mut p = Vec::new();
        protocol::write_varint(&mut p, 777).unwrap();
        protocol::write_string(&mut p, "localhost").unwrap();
        protocol::write_u16_be(&mut p, 25565).unwrap();
        protocol::write_varint(&mut p, 3).unwrap();
        client_raw
            .write_all(&encode_packet_for_test(HANDSHAKE_SERVERBOUND_INTENTION, &p))
            .await
            .unwrap();
        let (id, data) = read_packet_async(&mut client_raw).await.unwrap();
        assert_eq!(id, latest().login.clientbound_login_disconnect);
        let mut cur = io::Cursor::new(data);
        let reason = protocol::read_string(&mut cur).unwrap();
        assert!(reason.contains("transfers_disabled"), "{reason}");
        let err = server_task.await.unwrap().expect("server error");
        assert!(err.contains("transfers are disabled"), "{err}");
    }

    #[tokio::test]
    async fn client_rejects_offline_login_without_encryption_request() {
        let (_private_key, _private_der, public_der) = oracle_key();
        let profiles = vec![Profile {
            username: "TestUser".into(),
            uuid: [0x42; 16],
            textures_value: "v".into(),
            textures_signature: "s".into(),
        }];
        let (mut client_raw, mut server_raw) = tokio::io::duplex(64 * 1024);
        let version = latest();
        let public_key = public_der.clone();
        let task = tokio::spawn(async move {
            client_handshake(
                &mut client_raw,
                version,
                None,
                "localhost",
                &profiles,
                &public_key,
                "right-password",
                None,
            )
            .await
            .err()
            .map(|e| e.to_string())
        });
        // 服务端读 Handshake + Login Start，然后直接回 Login Finished（离线模式）。
        let _ = read_packet_async(&mut server_raw).await.unwrap();
        let _ = read_packet_async(&mut server_raw).await.unwrap();
        let username = "TestUser";
        let mut body = Vec::new();
        protocol::write_uuid(&mut body, &[0x42; 16]).unwrap();
        protocol::write_string(&mut body, username).unwrap();
        protocol::write_varint(&mut body, 0).unwrap();
        protocol::write_uuid(&mut body, &[9; 16]).unwrap();
        server_raw
            .write_all(&encode_packet_for_test(version.login.clientbound_login_finished, &body))
            .await
            .unwrap();
        let err = task.await.unwrap().expect("client error");
        assert!(err.contains("offline-mode servers are not supported"), "{err}");
    }

    #[tokio::test]
    async fn client_rejects_unauthenticated_server_flag_in_yggdrasil_mode() {
        let auth = yggdrasil::yggdrasil_auth_for(
            "https://skin.example.invalid/api/yggdrasil",
            "user@example.com",
            "password",
            "",
        )
        .expect("auth stub");
        let selected =
            LoginProfile { username: "TestUser".into(), uuid: [1; 16], properties: Vec::new() };
        let mut request = Vec::new();
        protocol::write_string(&mut request, "").unwrap();
        protocol::write_bytes(&mut request, &[1, 2, 3]).unwrap();
        protocol::write_bytes(&mut request, &[4, 5, 6, 7]).unwrap();
        protocol::write_bool(&mut request, false).unwrap();
        let err = process_encryption_request(&request, selected, Some(&auth), None, "pw")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("offline-mode servers are not supported"), "{err}");
    }

    // ---- 握手加密 oracle 回归（对应 Go handshake_oracle_test.go）----

    fn oracle_key() -> (RsaPrivateKey, Vec<u8>, Vec<u8>) {
        let key = derivation::derive_rsa_key("oracle-test-password").expect("derive");
        let private_der = key.to_pkcs1_der().expect("priv der").as_bytes().to_vec();
        let public_der =
            RsaPublicKey::from(&key).to_public_key_der().expect("pub der").as_bytes().to_vec();
        (key, private_der, public_der)
    }

    fn encrypt_shortest(public: &RsaPublicKey, plaintext: &[u8]) -> Vec<u8> {
        let mut ciphertext = public
            .encrypt(&mut rsa::rand_core::OsRng, rsa::Pkcs1v15Encrypt, plaintext)
            .expect("encrypt");
        while ciphertext.len() > 1 && ciphertext[0] == 0 {
            ciphertext.remove(0);
        }
        ciphertext
    }

    /// 驱动真实 server_login：喂 Login Start + Encryption Response，返回 (结果, 服务端应答原文)。
    async fn drive_server_login(
        password: &str,
        profiles: Vec<Profile>,
        login_name: &str,
        login_uuid: [u8; 16],
        make_blocks: impl FnOnce(&RsaPublicKey, &[u8]) -> (Vec<u8>, Vec<u8>),
    ) -> (io::Result<HandshakeDone>, Vec<u8>) {
        let (_key, private_der, public_der) = oracle_key();
        let public = RsaPublicKey::from_public_key_der(&public_der).expect("parse pub");
        let (mut c2s_w, c2s_r) = tokio::io::duplex(64 * 1024);
        let (s2c_w, mut s2c_r) = tokio::io::duplex(64 * 1024);
        let password_owned = password.to_string();
        let version = latest();
        let task = tokio::spawn(async move {
            let deadline = Budget::tokio().deadline(SERVER_HANDSHAKE_TIMEOUT);
            server_login(
                c2s_r,
                s2c_w,
                version,
                &profiles,
                &private_der,
                &public_der,
                &password_owned,
                None,
                &[],
                &deadline,
            )
            .await
        });

        let mut start = Vec::new();
        protocol::write_string(&mut start, login_name).unwrap();
        protocol::write_uuid(&mut start, &login_uuid).unwrap();
        c2s_w
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &start,
            ))
            .await
            .unwrap();

        let (id, request) = read_packet_async(&mut s2c_r).await.unwrap();
        assert_eq!(id, LOGIN_PACKET_IDS_121.clientbound_hello);
        let mut cur = io::Cursor::new(&request[..]);
        let _server_id = protocol::read_string(&mut cur).unwrap();
        let _pubkey = protocol::read_bytes(&mut cur).unwrap();
        let challenge = protocol::read_bytes(&mut cur).unwrap();
        let _should_auth = protocol::read_bool(&mut cur).unwrap();

        let (enc_shared, enc_verify) = make_blocks(&public, &challenge);
        let mut response = Vec::new();
        protocol::write_bytes(&mut response, &enc_shared).unwrap();
        protocol::write_bytes(&mut response, &enc_verify).unwrap();
        c2s_w
            .write_all(&encode_packet_for_test(LOGIN_PACKET_IDS_121.serverbound_key, &response))
            .await
            .unwrap();
        drop(c2s_w);

        let result = task.await.expect("server_login task");
        let mut answer = Vec::new();
        s2c_r.read_to_end(&mut answer).await.unwrap();
        (result, answer)
    }

    fn decrypt_with_key(answer: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let mut plain = answer.to_vec();
        Cfb8Dec::new(key, key).decrypt(&mut plain);
        plain
    }

    fn read_disconnect_reason(plaintext: &[u8]) -> String {
        let mut cur = io::Cursor::new(plaintext);
        let (id, data) = protocol::read_packet(&mut cur).expect("disconnect packet");
        assert_eq!(id, LOGIN_PACKET_IDS_121.clientbound_login_disconnect);
        let mut data_cur = io::Cursor::new(&data[..]);
        protocol::read_string(&mut data_cur).expect("reason")
    }

    fn sample_profiles() -> Vec<Profile> {
        vec![Profile {
            username: "TestUser".into(),
            uuid: [0x42; 16],
            textures_value: "tv".into(),
            textures_signature: "ts".into(),
        }]
    }

    #[tokio::test]
    async fn encryption_response_bad_shared_secret_is_random_and_same_shape() {
        let profiles = sample_profiles();
        let baseline = drive_server_login(
            "right-password",
            profiles.clone(),
            "TestUser",
            [0x42; 16],
            |public, challenge| {
                let mut token = challenge.to_vec();
                token.extend_from_slice(b"wrong-password");
                (
                    encrypt_shortest(public, &[0u8; SHARED_SECRET_SIZE]),
                    encrypt_shortest(public, &token),
                )
            },
        )
        .await;
        assert!(baseline.0.is_err(), "wrong password must be rejected");
        assert!(
            !baseline.1.is_empty(),
            "valid block + wrong password answered in encrypted stream"
        );
        let plain = decrypt_with_key(&baseline.1, &[0u8; SHARED_SECRET_SIZE]);
        assert!(
            read_disconnect_reason(&plain).contains("multiplayer.disconnect.unverified_username"),
            "baseline reason"
        );
        let want_len = baseline.1.len();

        // 合法 padding 但长度不是 16 的共享密钥块：随机回退，应答字节数与基线一致。
        for len in [0usize, 1, 15, 17] {
            let (result, answer) = drive_server_login(
                "right-password",
                profiles.clone(),
                "TestUser",
                [0x42; 16],
                move |public, challenge| {
                    let mut token = challenge.to_vec();
                    token.extend_from_slice(b"wrong-password");
                    (encrypt_shortest(public, &vec![0u8; len]), encrypt_shortest(public, &token))
                },
            )
            .await;
            let err = result.err().expect("must reject").to_string();
            assert!(!err.contains("verify token mismatch"), "rejected before cipher: {err}");
            assert_eq!(answer.len(), want_len, "len {len}: oracle-visible answer length");
        }

        // 非法密文（零块、1、等于模数、空字段、超模数长度）：同一形态，不提前拒。
        let (_key, _priv_der, public_der) = oracle_key();
        // 取模数 N 的大端字节（RSA-1024 = 128 字节）。
        let modulus = {
            let public = RsaPublicKey::from_public_key_der(&public_der).expect("pub");
            let n = public.n();
            let mut bytes = n.to_bytes_be();
            if bytes.len() > 128 {
                bytes.truncate(128);
            }
            bytes
        };
        let bad_blocks: Vec<Vec<u8>> = vec![
            vec![0u8; 128],
            {
                let mut b = vec![0u8; 128];
                b[127] = 1;
                b
            },
            modulus,
            Vec::new(),
            vec![0xAB; 129],
        ];
        for bad in bad_blocks {
            let bad_len = bad.len();
            let (result, answer) = drive_server_login(
                "right-password",
                profiles.clone(),
                "TestUser",
                [0x42; 16],
                move |public, challenge| {
                    let mut token = challenge.to_vec();
                    token.extend_from_slice(b"wrong-password");
                    (bad.clone(), encrypt_shortest(public, &token))
                },
            )
            .await;
            let err = result.err().expect("must reject").to_string();
            assert!(
                !err.contains("verify token mismatch"),
                "invalid shared block {bad_len} rejected before cipher: {err}"
            );
            assert_eq!(answer.len(), want_len, "block len {bad_len}: answer length");
        }
    }

    #[tokio::test]
    async fn encryption_response_challenge_and_rejection_shapes_match_vanilla() {
        let profiles = sample_profiles();

        // 错误 challenge：安装密文前仍按 vanilla 发明文 genericReason Protocol error。
        let (result, answer) = drive_server_login(
            "right-password",
            profiles.clone(),
            "TestUser",
            [0x42; 16],
            |public, _challenge| {
                (
                    encrypt_shortest(public, &[0u8; SHARED_SECRET_SIZE]),
                    encrypt_shortest(public, &[1, 2, 3, 4]),
                )
            },
        )
        .await;
        let err = result.err().expect("bad challenge").to_string();
        assert!(err.contains("login rejected"), "{err}");
        assert_eq!(
            read_disconnect_reason(&answer),
            r#"{"translate":"disconnect.genericReason","with":["Internal Exception: java.lang.IllegalStateException: Protocol error"]}"#,
            "bad challenge answered with vanilla protocol error"
        );

        // 未知档案 + 正确密码：加密流内白名单拒绝。
        let known = vec![Profile {
            username: "Known".into(),
            uuid: [9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            textures_value: "v".into(),
            textures_signature: "s".into(),
        }];
        let (result, answer) = drive_server_login(
            "right-password",
            known,
            "TestUser",
            [1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            |public, challenge| {
                let mut token = challenge.to_vec();
                token.extend_from_slice(b"right-password");
                (
                    encrypt_shortest(public, &[0u8; SHARED_SECRET_SIZE]),
                    encrypt_shortest(public, &token),
                )
            },
        )
        .await;
        assert!(result.is_err());
        let plain = decrypt_with_key(&answer, &[0u8; SHARED_SECRET_SIZE]);
        let reason = read_disconnect_reason(&plain);
        assert!(reason.contains("multiplayer.disconnect.not_whitelisted"), "{reason}");
    }

    #[test]
    fn read_player_name_matches_read_utf16_rules() {
        let parse = |len: i32, bytes: &[u8]| -> Result<String, PlayerNameError> {
            let mut payload = Vec::new();
            protocol::write_varint(&mut payload, len).unwrap();
            payload.extend_from_slice(bytes);
            let mut cursor = io::Cursor::new(payload.as_slice());
            read_player_name(&mut cursor)
        };
        assert_eq!(parse(16, &[b'a'; 16]).unwrap(), "aaaaaaaaaaaaaaaa");
        assert!(matches!(parse(17, &[b'a'; 17]), Err(PlayerNameError::TooLong)));
        assert!(matches!(parse(49, &[b'a'; 49]), Err(PlayerNameError::TooLong)));
        let emoji = "😀".repeat(9);
        assert!(matches!(
            parse(emoji.len() as i32, emoji.as_bytes()),
            Err(PlayerNameError::TooLong)
        ));
        // Go []rune 对坏 UTF-8 每字节计 1 个 RuneError：34 个坏字节 > 16 个单元。
        let bad_utf8 = [0xE0, 0x80].repeat(17);
        assert!(matches!(parse(bad_utf8.len() as i32, &bad_utf8), Err(PlayerNameError::TooLong)));
        let nine_ascii = [b'x'; 9];
        assert_eq!(parse(9, &nine_ascii).unwrap(), "xxxxxxxxx");

        // 负长度 VarInt（-1 编码 5 字节）也按 readUtf(16) 过长处理。
        let negative = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
        let mut cursor = io::Cursor::new(negative.as_slice());
        assert!(matches!(read_player_name(&mut cursor), Err(PlayerNameError::TooLong)));
    }

    #[test]
    fn legacy_ping_vectors_match_vanilla() {
        let server = latest();
        assert_eq!(
            legacy_response(&[LEGACY_PING_PREFIX], &server).unwrap(),
            (1, "A Minecraft Server§0§20".to_string())
        );
        let version1 = format!(
            "§1\0{}\0{}\0A Minecraft Server\0{}\0{}",
            LEGACY_PING_PROTOCOL_VERSION, server.name, 0, 20
        );
        assert_eq!(
            legacy_response(&[LEGACY_PING_PREFIX, LEGACY_PING_VERSION_ONE], &server).unwrap(),
            (2, version1.clone())
        );

        let mut data = vec![LEGACY_PING_PREFIX, LEGACY_PING_VERSION_ONE];
        data.extend_from_slice(&legacy_ping_payload(74, "localhost", 25565));
        assert_eq!(legacy_response(&data, &server).unwrap(), (data.len(), version1.clone()));

        assert!(legacy_response(&[LEGACY_PING_PREFIX, 0x02], &server).is_none());
        let mut low_protocol = vec![LEGACY_PING_PREFIX, LEGACY_PING_VERSION_ONE];
        low_protocol.extend_from_slice(&legacy_ping_payload(72, "localhost", 25565));
        assert!(legacy_response(&low_protocol, &server).is_none());
        let mut bad_port = vec![LEGACY_PING_PREFIX, LEGACY_PING_VERSION_ONE];
        bad_port.extend_from_slice(&legacy_ping_payload(74, "localhost", 70_000));
        assert!(legacy_response(&bad_port, &server).is_none());
        let mut truncated = data.clone();
        truncated.pop();
        assert!(legacy_response(&truncated, &server).is_none());

        let old = protocol_for(767);
        let old_version1 =
            legacy_response(&[LEGACY_PING_PREFIX, LEGACY_PING_VERSION_ONE], &old).unwrap().1;
        assert!(old_version1.contains("\u{0}1.21.1\u{0}"), "{old_version1:?}");

        let kick = encode_legacy_kick("A Minecraft Server§0§20");
        assert_eq!(kick[0], 0xFF);
        let count = usize::from(u16::from_be_bytes([kick[1], kick[2]]));
        let units: Vec<u16> =
            kick[3..].chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
        assert_eq!(count, units.len());
        assert_eq!(String::from_utf16(&units).unwrap(), "A Minecraft Server§0§20");
    }

    #[tokio::test]
    async fn server_answers_legacy_ping_end_to_end() {
        let config = test_config();
        let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
        client.write_all(&[LEGACY_PING_PREFIX]).await.unwrap();
        let mut header = [0u8; 3];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0xFF);
        let count = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut body = vec![0u8; count * 2];
        client.read_exact(&mut body).await.unwrap();
        let units: Vec<u16> =
            body.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), "A Minecraft Server§0§20");
        let err = handle.await.unwrap().err().expect("legacy ping error");
        assert!(err.to_string().contains("legacy ping"), "{err}");
    }

    #[tokio::test]
    async fn status_server_pins_configured_protocol_and_rejects_duplicate_request() {
        let config = test_config();
        let server_protocol = protocol_for(767);
        let (mut client, handle) =
            spawn_server_with(&config, server_protocol, Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(767, 1),
            ))
            .await
            .unwrap();
        client.write_all(&encode_packet_for_test(STATUS_SERVERBOUND_REQUEST, &[])).await.unwrap();
        let (packet_id, data) = read_packet_async(&mut client).await.unwrap();
        assert_eq!(packet_id, STATUS_CLIENTBOUND_RESPONSE);
        let resp = protocol::read_string(&mut io::Cursor::new(data.as_slice())).unwrap();
        assert_eq!(
            resp,
            r#"{"description":"A Minecraft Server","players":{"max":20,"online":0},"version":{"name":"1.21.1","protocol":767},"enforcesSecureChat":true}"#
        );
        assert!(!resp.contains("sample"));

        client.write_all(&encode_packet_for_test(STATUS_SERVERBOUND_REQUEST, &[])).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0, "duplicate request closes silently");
        let err = handle.await.unwrap().err().expect("duplicate status error");
        assert!(err.to_string().contains("duplicate status request"), "{err}");
    }

    #[tokio::test]
    async fn status_ping_without_request_gets_pong() {
        let config = test_config();
        let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 1),
            ))
            .await
            .unwrap();
        let ping = 42_i64.to_be_bytes();
        client.write_all(&encode_packet_for_test(STATUS_SERVERBOUND_PING, &ping)).await.unwrap();
        let (packet_id, data) = read_packet_async(&mut client).await.unwrap();
        assert_eq!(packet_id, STATUS_CLIENTBOUND_PONG);
        assert_eq!(data, ping);
        let err = handle.await.unwrap().err().expect("ping error");
        assert_eq!(err.to_string(), "ping", "{err}");
    }

    #[tokio::test]
    async fn protocol_version_mismatch_and_transfer_use_vanilla_disconnects() {
        let config = test_config();
        let old = protocol_for(767);
        let (mut client, handle) = spawn_server_with(&config, old, Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        let (packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(packet_id, old.login.clientbound_login_disconnect);
        assert_eq!(
            reason,
            r#"{"translate":"multiplayer.disconnect.incompatible","with":["1.21.1"]}"#
        );
        let err = handle.await.unwrap().err().expect("version mismatch");
        assert!(err.to_string().contains("server presents 767"), "{err}");

        let (mut client, handle) = spawn_server_with(&config, old, Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(700, 2),
            ))
            .await
            .unwrap();
        let (_packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(
            reason,
            r#"{"translate":"multiplayer.disconnect.outdated_client","with":["1.21.1"]}"#
        );
        let _ = handle.await;

        let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 3),
            ))
            .await
            .unwrap();
        let (_packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(reason, kick::DISCONNECT_TRANSFERS_DISABLED);
        let err = handle.await.unwrap().err().expect("transfer error");
        assert!(err.to_string().contains("transfers are disabled"), "{err}");
    }

    #[tokio::test]
    async fn login_start_name_rejections_use_vanilla_components() {
        let config = test_config();
        let long_name = "a".repeat(49);
        let cases = [
            ("bad name", kick::generic_reason(kick::EXCEPTION_INVALID_USERNAME)),
            ("aaaaaaaaaaaaaaaaa", kick::generic_reason(kick::EXCEPTION_NAME_TOO_LONG)),
            (long_name.as_str(), kick::generic_reason(kick::EXCEPTION_NAME_TOO_LONG)),
        ];
        for (username, want_reason) in cases {
            let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
            client
                .write_all(&encode_packet_for_test(
                    HANDSHAKE_SERVERBOUND_INTENTION,
                    &handshake_payload(777, 2),
                ))
                .await
                .unwrap();
            client
                .write_all(&encode_packet_for_test(
                    LOGIN_PACKET_IDS_121.serverbound_login_start,
                    &login_start_payload(username, &[0x42; 16]),
                ))
                .await
                .unwrap();
            let (packet_id, reason) = read_disconnect(&mut client).await;
            assert_eq!(packet_id, LOGIN_PACKET_IDS_121.clientbound_login_disconnect);
            assert_eq!(reason, want_reason, "username {username:?}");
            let err = handle.await.unwrap().err().expect("name rejection");
            assert!(err.to_string().contains("login rejected"), "{err}");
        }
    }

    #[tokio::test]
    async fn login_start_second_hello_and_bad_challenge_rejected() {
        let config = test_config();
        let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        client
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &login_start_payload("test_user", &[0x42; 16]),
            ))
            .await
            .unwrap();
        let _token = read_encryption_request_token(&mut client).await;
        client
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &login_start_payload("test_user", &[0x42; 16]),
            ))
            .await
            .unwrap();
        let (_packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(reason, kick::generic_reason(kick::EXCEPTION_UNEXPECTED_HELLO));
        let _ = handle.await;

        let (mut client, handle) = spawn_server_with(&config, latest(), Duration::from_secs(2));
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        client
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &login_start_payload("test_user", &[0x42; 16]),
            ))
            .await
            .unwrap();
        let token = read_encryption_request_token(&mut client).await;
        let mut wrong_token = token;
        wrong_token[0] ^= 0xFF;
        let payload =
            encryption_response_payload(&config, &[0x11; SHARED_SECRET_SIZE], &wrong_token, b"");
        client
            .write_all(&encode_packet_for_test(LOGIN_PACKET_IDS_121.serverbound_key, &payload))
            .await
            .unwrap();
        let (_packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(reason, kick::generic_reason(kick::EXCEPTION_PROTOCOL_ERROR));
        let _ = handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn server_login_window_timeout_paths() {
        let config = test_config();
        let window = Duration::from_secs(10);

        // 握手后沉默：不发 slow_login，静默关闭。
        let (mut client, handle) = spawn_server_with(&config, latest(), window);
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(window).await;
        let err = handle.await.unwrap().err().expect("silent timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let mut buf = [0u8; 16];
        assert_eq!(client.read(&mut buf).await.unwrap(), 0, "no packet before hello");

        // 收到 Login Start 后沉默：明文 Login Disconnect(slow_login)。
        let (mut client, handle) = spawn_server_with(&config, latest(), window);
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        client
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &login_start_payload("test_user", &[0x42; 16]),
            ))
            .await
            .unwrap();
        let _token = read_encryption_request_token(&mut client).await;
        tokio::time::advance(window).await;
        let (_packet_id, reason) = read_disconnect(&mut client).await;
        assert_eq!(reason, kick::DISCONNECT_SLOW_LOGIN);
        let err = handle.await.unwrap().err().expect("login timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn encrypted_slow_login_follows_login_finished() {
        let config = test_config();
        let window = Duration::from_secs(10);
        let (mut client, handle) = spawn_server_with(&config, latest(), window);
        client
            .write_all(&encode_packet_for_test(
                HANDSHAKE_SERVERBOUND_INTENTION,
                &handshake_payload(777, 2),
            ))
            .await
            .unwrap();
        client
            .write_all(&encode_packet_for_test(
                LOGIN_PACKET_IDS_121.serverbound_login_start,
                &login_start_payload("test_user", &[0x42; 16]),
            ))
            .await
            .unwrap();
        let token = read_encryption_request_token(&mut client).await;
        let shared_secret = [0x21; SHARED_SECRET_SIZE];
        let payload = encryption_response_payload(
            &config,
            &shared_secret,
            &token,
            config.password.as_bytes(),
        );
        client
            .write_all(&encode_packet_for_test(LOGIN_PACKET_IDS_121.serverbound_key, &payload))
            .await
            .unwrap();
        let mut dec = Cfb8Dec::new(&shared_secret, &shared_secret);
        let (finished_id, _) = tokio::time::timeout(
            Duration::from_secs(2),
            read_encrypted_packet(&mut client, &mut dec),
        )
        .await
        .expect("login finished timeout")
        .expect("login finished read");
        assert_eq!(finished_id, LOGIN_PACKET_IDS_121.clientbound_login_finished);

        tokio::time::advance(window).await;
        let (packet_id, data) = tokio::time::timeout(
            Duration::from_secs(2),
            read_encrypted_packet(&mut client, &mut dec),
        )
        .await
        .expect("slow login timeout")
        .expect("slow login read");
        assert_eq!(packet_id, LOGIN_PACKET_IDS_121.clientbound_login_disconnect);
        let reason = protocol::read_string(&mut io::Cursor::new(data.as_slice())).unwrap();
        assert_eq!(reason, kick::DISCONNECT_SLOW_LOGIN);
        let err = handle.await.unwrap().err().expect("ack timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    // ---- Set Compression (0x03) 客户端协商测试（对应 Go compression.go 接线）----

    fn varint_bytes(value: i32) -> Vec<u8> {
        let mut out = Vec::new();
        protocol::write_varint(&mut out, value).expect("varint");
        out
    }

    fn spawn_client_login(
        config: &Config,
        version: ProtocolVersion,
    ) -> (tokio::task::JoinHandle<io::Result<HandshakeDone>>, tokio::io::DuplexStream) {
        let (mut client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let profiles = config.profiles.clone();
        let public_key = config.rsa_public_key.clone();
        let password = config.password.clone();
        let task = tokio::spawn(async move {
            client_handshake(
                &mut client_raw,
                version,
                None,
                "localhost",
                &profiles,
                &public_key,
                &password,
                None,
            )
            .await
        });
        (task, server_raw)
    }

    /// 模拟服务端完成 Encryption Request / Response 交换，返回 CFB8 两头状态。
    async fn accept_client_encryption(
        server: &mut tokio::io::DuplexStream,
        config: &Config,
        version: ProtocolVersion,
    ) -> (Cfb8Enc, Cfb8Dec) {
        let (handshake_id, _) = read_packet_async(server).await.expect("handshake");
        assert_eq!(handshake_id, HANDSHAKE_SERVERBOUND_INTENTION);
        let (start_id, _) = read_packet_async(server).await.expect("login start");
        assert_eq!(start_id, version.login.serverbound_login_start);

        let mut request = Vec::new();
        protocol::write_string(&mut request, "").unwrap();
        protocol::write_bytes(&mut request, &config.rsa_public_key).unwrap();
        protocol::write_bytes(&mut request, &[1, 2, 3, 4]).unwrap();
        protocol::write_bool(&mut request, true).unwrap();
        server
            .write_all(&encode_packet_for_test(version.login.clientbound_hello, &request))
            .await
            .unwrap();

        let (response_id, response) = read_packet_async(server).await.expect("encryption response");
        assert_eq!(response_id, version.login.serverbound_key);
        let mut cursor = io::Cursor::new(response.as_slice());
        let encrypted_shared = protocol::read_bytes(&mut cursor).unwrap();
        let encrypted_token = protocol::read_bytes(&mut cursor).unwrap();
        let key = derivation::derive_rsa_key(&config.password).expect("derive rsa key");
        let shared = handshake_secret::decrypt_shared_secret(&key, &encrypted_shared);
        let token_plain = handshake_secret::decrypt_verify_token(&key, &encrypted_token)
            .expect("verify token decrypt");
        assert_eq!(&token_plain[..4], &[1, 2, 3, 4]);
        assert_eq!(&token_plain[4..], config.password.as_bytes());
        (Cfb8Enc::new(&shared, &shared), Cfb8Dec::new(&shared, &shared))
    }

    fn mock_login_finished_payload(version: ProtocolVersion) -> Vec<u8> {
        let mut p = Vec::new();
        protocol::write_uuid(&mut p, &[0x42; 16]).unwrap();
        protocol::write_string(&mut p, "test_user").unwrap();
        protocol::write_varint(&mut p, 1).unwrap();
        protocol::write_string(&mut p, "textures").unwrap();
        protocol::write_string(&mut p, "tv").unwrap();
        protocol::write_bool(&mut p, true).unwrap();
        protocol::write_string(&mut p, "ts").unwrap();
        if version.login_finished_session_id {
            protocol::write_uuid(&mut p, &[9; 16]).unwrap();
        }
        p
    }

    async fn write_encrypted_plain_mock(
        server: &mut tokio::io::DuplexStream,
        enc: &mut Cfb8Enc,
        packet_id: i32,
        payload: &[u8],
    ) {
        let mut buf = encode_packet_for_test(packet_id, payload);
        enc.encrypt(&mut buf);
        server.write_all(&buf).await.unwrap();
    }

    fn zlib_compress_bytes(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn compress_plain_frame_with_zlib(plain_frame: &[u8]) -> Vec<u8> {
        let mut cursor = io::Cursor::new(plain_frame);
        let body_len = protocol::read_varint(&mut cursor).unwrap() as usize;
        let body = &plain_frame[cursor.position() as usize..cursor.position() as usize + body_len];
        let zipped = zlib_compress_bytes(body);
        let data_length = varint_bytes(body.len() as i32);
        let mut frame = varint_bytes((data_length.len() + zipped.len()) as i32);
        frame.extend_from_slice(&data_length);
        frame.extend_from_slice(&zipped);
        frame
    }

    async fn write_encrypted_compressed_mock(
        server: &mut tokio::io::DuplexStream,
        enc: &mut Cfb8Enc,
        packet_id: i32,
        payload: &[u8],
    ) {
        let plain = encode_packet_for_test(packet_id, payload);
        let mut framed = compress_plain_frame_with_zlib(&plain);
        enc.encrypt(&mut framed);
        server.write_all(&framed).await.unwrap();
    }

    async fn read_encrypted_varint_mock(
        stream: &mut tokio::io::DuplexStream,
        dec: &mut Cfb8Dec,
    ) -> io::Result<i32> {
        let mut value = 0i32;
        let mut position = 0i32;
        loop {
            let byte = read_encrypted_byte(stream, dec).await?;
            value |= i32::from(byte & 0x7f) << position;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            position += 7;
            if position >= 35 {
                return Err(io_err("test varint too large"));
            }
        }
    }

    /// 读客户端发来的协商帧：返回 (packet_length, data_length, 明文 frame body)。
    async fn read_encrypted_compression_frame_mock(
        stream: &mut tokio::io::DuplexStream,
        dec: &mut Cfb8Dec,
    ) -> io::Result<(i32, i32, Vec<u8>)> {
        use std::io::Read;
        let packet_length = read_encrypted_varint_mock(stream, dec).await?;
        let data_length = read_encrypted_varint_mock(stream, dec).await?;
        let data_len_size = protocol::varint_size(data_length);
        let payload_length = packet_length - data_len_size as i32;
        if payload_length < 0 {
            return Err(io_err("test negative payload length"));
        }
        let mut payload = vec![0u8; payload_length as usize];
        for byte in payload.iter_mut() {
            *byte = read_encrypted_byte(stream, dec).await?;
        }
        let body = if data_length > 0 {
            let mut decoder = flate2::read::ZlibDecoder::new(payload.as_slice());
            let mut body = vec![0u8; data_length as usize];
            decoder.read_exact(&mut body).map_err(|e| io_err(format!("test inflate: {e}")))?;
            body
        } else {
            payload
        };
        Ok((packet_length, data_length, body))
    }

    fn parse_frame_body_packet(body: &[u8]) -> (i32, Vec<u8>) {
        let mut cursor = io::Cursor::new(body);
        let packet_id = protocol::read_varint(&mut cursor).expect("frame body packet id");
        (packet_id, body[cursor.position() as usize..].to_vec())
    }

    #[tokio::test]
    async fn client_handshake_accepts_set_compression_and_acks_uncompressed_framing() {
        let config = test_config();
        let version = latest();
        let (task, mut server_raw) = spawn_client_login(&config, version);
        let (mut enc, mut dec) = accept_client_encryption(&mut server_raw, &config, version).await;

        // threshold=0：Server 端此后所有帧走 compression framing（Login Finished 压缩体）。
        write_encrypted_plain_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_compression,
            &varint_bytes(0),
        )
        .await;
        write_encrypted_compressed_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_finished,
            &mock_login_finished_payload(version),
        )
        .await;

        let (packet_length, data_length, body) =
            read_encrypted_compression_frame_mock(&mut server_raw, &mut dec)
                .await
                .expect("client login acknowledged");
        assert_eq!(packet_length, 2, "ack body is one packet id byte (+1 Data Length)");
        assert_eq!(data_length, 0, "client writer never compresses even at threshold 0");
        let (ack_id, ack_data) = parse_frame_body_packet(&body);
        assert_eq!(ack_id, version.login.serverbound_login_acknowledged);
        assert!(ack_data.is_empty());

        let done = task.await.unwrap().expect("client login completes");
        assert!(done.compression, "compression negotiated");
        assert_eq!(done.protocol.number, version.number);
        assert_eq!(done.login_ack_wire_len, 2, "Go writePacketWithLength returns plain frame len");
    }

    #[tokio::test]
    async fn client_handshake_negative_threshold_leaves_framing_plain() {
        let config = test_config();
        let version = latest();
        let (task, mut server_raw) = spawn_client_login(&config, version);
        let (mut enc, mut dec) = accept_client_encryption(&mut server_raw, &config, version).await;

        // threshold = -1（5 字节规范 VarInt）：不启用 compression framing。
        write_encrypted_plain_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_compression,
            &[0xff, 0xff, 0xff, 0xff, 0x0f],
        )
        .await;
        write_encrypted_plain_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_finished,
            &mock_login_finished_payload(version),
        )
        .await;

        let (ack_id, ack_data) = read_encrypted_packet(&mut server_raw, &mut dec)
            .await
            .expect("plain-framed login acknowledged");
        assert_eq!(ack_id, version.login.serverbound_login_acknowledged);
        assert!(ack_data.is_empty());

        let done = task.await.unwrap().expect("client login completes");
        assert!(!done.compression, "negative threshold disables framing");
    }

    #[tokio::test]
    async fn client_handshake_rejects_malformed_set_compression_threshold() {
        let config = test_config();
        let version = latest();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty payload", Vec::new()),
            ("non-canonical varint", vec![0x80, 0x00]),
            ("varint too large", vec![0x80, 0x80, 0x80, 0x80, 0x80]),
        ];
        for (name, payload) in cases {
            let (task, mut server_raw) = spawn_client_login(&config, version);
            let (mut enc, _dec) = accept_client_encryption(&mut server_raw, &config, version).await;
            write_encrypted_plain_mock(
                &mut server_raw,
                &mut enc,
                version.login.clientbound_login_compression,
                &payload,
            )
            .await;
            let err = task.await.unwrap().err().expect(name).to_string();
            assert!(err.contains("read login compression threshold"), "{name}: {err}");
        }
    }

    #[tokio::test]
    async fn client_handshake_rejects_set_compression_before_encryption() {
        let config = test_config();
        let version = latest();
        let (task, mut server_raw) = spawn_client_login(&config, version);
        let (handshake_id, _) = read_packet_async(&mut server_raw).await.unwrap();
        assert_eq!(handshake_id, HANDSHAKE_SERVERBOUND_INTENTION);
        let (start_id, _) = read_packet_async(&mut server_raw).await.unwrap();
        assert_eq!(start_id, version.login.serverbound_login_start);
        server_raw
            .write_all(&encode_packet_for_test(
                version.login.clientbound_login_compression,
                &varint_bytes(0),
            ))
            .await
            .unwrap();
        let err = task.await.unwrap().err().expect("must reject pre-encryption compression");
        assert!(err.to_string().contains("login compression before encryption request"), "{err}");
    }

    /// 握手 + padding + 数据面读端：协商压缩后 padding 帧与配置帧都走协商帧格式。
    #[tokio::test]
    async fn client_handshake_phase_frames_padding_and_data_after_compression() {
        let mut config = test_config();
        config.paddings = vec![super::super::Padding {
            length_min: 128,
            length_max: 128,
            direction: 1,
            delay_min: 0,
            delay_max: 0,
        }];
        let schedule = config.padding_schedule(true).expect("padding schedule");
        let version = latest();
        let (client_raw, mut server_raw) = tokio::io::duplex(256 * 1024);
        let raw: DynIo = Box::new(client_raw);
        let config_for_task = config.clone();
        let schedule_for_task = schedule.clone();
        let client_task = tokio::spawn(async move {
            handshake_phase(
                raw,
                true,
                &config_for_task,
                &schedule_for_task,
                DEFAULT_PADDING_CHANNEL,
                None,
            )
            .await
        });

        let (mut enc, mut dec) = accept_client_encryption(&mut server_raw, &config, version).await;
        write_encrypted_plain_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_compression,
            &varint_bytes(0),
        )
        .await;
        write_encrypted_compressed_mock(
            &mut server_raw,
            &mut enc,
            version.login.clientbound_login_finished,
            &mock_login_finished_payload(version),
        )
        .await;

        let (_len, data_length, body) =
            read_encrypted_compression_frame_mock(&mut server_raw, &mut dec)
                .await
                .expect("login acknowledged");
        assert_eq!(data_length, 0);
        let (ack_id, _) = parse_frame_body_packet(&body);
        assert_eq!(ack_id, version.login.serverbound_login_acknowledged);

        let (_len, pad_data_length, pad_body) =
            read_encrypted_compression_frame_mock(&mut server_raw, &mut dec)
                .await
                .expect("client padding frame");
        assert_eq!(pad_data_length, 0, "padding frames use Data Length=0 framing");
        let (pad_id, pad_payload) = parse_frame_body_packet(&pad_body);
        assert_eq!(pad_id, version.configuration.serverbound_custom_payload);
        let mut pad_cursor = io::Cursor::new(pad_payload.as_slice());
        assert_eq!(
            protocol::read_string(&mut pad_cursor).unwrap(),
            DEFAULT_PADDING_CHANNEL,
            "padding frame channel"
        );

        // 服务端随后发一个 zlib 压缩的 configuration custom payload，读端须解压。
        let mut custom = Vec::new();
        protocol::write_string(&mut custom, DEFAULT_DATA_CHANNEL).unwrap();
        custom.extend_from_slice(b"post-login");
        write_encrypted_compressed_mock(
            &mut server_raw,
            &mut enc,
            version.configuration.clientbound_custom_payload,
            &custom,
        )
        .await;

        let mut output = tokio::time::timeout(Duration::from_secs(10), client_task)
            .await
            .expect("handshake_phase timeout")
            .unwrap()
            .expect("handshake_phase succeeds");
        assert!(output.compression);
        assert!(output.padding_prefix.is_empty(), "no peer padding frames expected");
        let (data_id, data) = read_packet_async(&mut output.dec_reader)
            .await
            .expect("read compressed configuration frame");
        assert_eq!(data_id, version.configuration.clientbound_custom_payload);
        let mut cursor = io::Cursor::new(data.as_slice());
        assert_eq!(protocol::read_string(&mut cursor).unwrap(), DEFAULT_DATA_CHANNEL);
        assert_eq!(&data[cursor.position() as usize..], b"post-login");
    }

    #[test]
    fn yggdrasil_allow_matches_uuid_only() {
        let allowed = [0x11; 16];
        let allow = vec![YggdrasilAllow { uuid: allowed, name: "AllowedName".into() }];
        assert!(yggdrasil_allows(&allow, &allowed));
        assert!(!yggdrasil_allows(&allow, &[0x22; 16]));
        assert!(yggdrasil_allows(&[], &[0x22; 16]));
        assert_eq!(
            format_minecraft_uuid(&[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10
            ]),
            "01020304-0506-0708-090a-0b0c0d0e0f10"
        );
    }
}
