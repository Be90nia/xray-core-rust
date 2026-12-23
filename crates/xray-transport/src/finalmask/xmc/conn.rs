//! # 客户端/服务端握手 + TCP bridge（对应 Go `xmc/client.go` + `xmc/server.go` + `xmc/stream.go` + `xmc/packet_stream.go`）
//!
//! 握手流程（Minecraft Login，state=2）：
//! 1. C → S：Handshake (0x00)：proto=775, hostname, port, next=2
//! 2. C → S：Login Start (0x00)：username + uuid（来自配置 profile）
//! 3. S → C：Encryption Request (0x01)：serverId="", publicKey, verifyToken(4B), shouldAuth=1
//! 4. C → S：Encryption Response (0x01)：RSA-enc(sharedSecret 16B), RSA-enc(verifyToken+password)
//! 5. 双方启用 AES-128-CFB8（key=iv=sharedSecret）
//! 6. S → C：Login Success (0x02)：uuid + username + textures property（1 项，signed）
//!    （密码错/非白名单 → Disconnect (0x00)，加密流上发送）
//! 7. C → S：Login Acknowledged (0x03)：空 payload；其 wire 长度并入 padding 第一轮
//! 8. 双方跑 2612 padding 调度（首轮前缀 = Login Acknowledged wire 长度）
//!
//! 数据面（对应 Go `packetStream`）：代理字节流装在 configuration 状态的
//! custom payload 包（channel `xmc:data`，单包 ≤24KiB）里双向传输；服务端每
//! 15s 发 configuration Keep Alive (0x04)，客户端收到后原样回写。
//!
//! 握手 + padding 整体受 2 分钟 deadline（对应 Go `deadline.go` handshakeTimeout）。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use rand::{Rng, RngCore};
use rsa::{pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::mpsc,
};
use xray_frame::{deadline::Budget, scope::ComponentScope};

use super::{
    super::AsyncIo,
    Config, Profile, UDP_SIZE,
    cfb8::{Cfb8Dec, Cfb8Enc},
    protocol,
    yggdrasil::{
        self, MAX_LOGIN_PROPERTIES, YggdrasilAuth, YggdrasilVerifier, minecraft_server_id,
        normalize_minecraft_uuid,
    },
};

// hot-log 归口（能力收敛方案 §2 面 4）: xmc 伪装桥读循环内每包失败记录
// —— 经 crate::HOT_LOG 栈缓冲门面（先过滤后格式化，级别未命中零格式化零分配）
type DynIo = Box<dyn AsyncIo>;

/// 共享密钥长度（AES-128 key，同时也是 IV）。
pub const SHARED_SECRET_SIZE: usize = 16;
/// MC 协议版本（1.17.x，对应 Go `775`）。
pub const PROTOCOL_VERSION: i32 = 775;
/// 握手整体 deadline（对应 Go `deadline.go` `handshakeTimeout`）。
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
/// Yggdrasil hasJoined 校验总时限（对应 Go `yggdrasilVerifyTimeout`）。
const YGGDRASIL_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// hasJoined 首次轮询间隔；未命中时指数退避到 [`YGGDRASIL_VERIFY_MAX_POLL`]。
const YGGDRASIL_VERIFY_FIRST_POLL: Duration = Duration::from_millis(10);
const YGGDRASIL_VERIFY_MAX_POLL: Duration = Duration::from_millis(200);

// packetStream 常量（对应 Go `packet_stream.go`）。
pub(super) const CONFIGURATION_CLIENTBOUND_CUSTOM_PAYLOAD: i32 = 0x01;
pub(super) const CONFIGURATION_SERVERBOUND_CUSTOM_PAYLOAD: i32 = 0x02;
const CONFIGURATION_KEEP_ALIVE: i32 = 0x04;
const PACKET_CHANNEL: &str = "xmc:data";
const MAX_PACKET_DATA: usize = 24 * 1024;
const KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);

/// 编码泵 → 加密写泵队列深度（bd f0j08）。
///
/// Go `packetStream.Write` 在 `writeMu` 下**同步**写（`packet_stream.go:103-127`），
/// 队列深度为 0、一次只有一包在途；tokio 有界 mpsc 最小容量 1，等价「一包在途 +
/// 一包排队」= 每连接最多 2×24KiB 用户态缓冲。队列满时编码泵阻塞在
/// [`mpsc::Sender::send`]，其上游 `pipe_r.read` 随即停读 → DuplexStream 8KiB
/// 缓冲填满 → 代理写方 `write_all` 阻塞（背压传导），慢 peer 下不再堆积。
const PIPE_QUEUE_DEPTH: usize = 1;

/// 数据面发送队列（深度与理由见 [`PIPE_QUEUE_DEPTH`]）。
fn packet_channel() -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    mpsc::channel(PIPE_QUEUE_DEPTH)
}

/// nextState=1 status 探测的伪装应答原文（vanilla 26.1.2 服务端原文，对应 Go
/// `server.go` `statusResponse`——单包主动探测不可区分 vanilla MC）。
const STATUS_RESPONSE: &str = r#"{"description":"A Minecraft Server","players":{"max":20,"online":0},"version":{"name":"26.1.2","protocol":775},"enforcesSecureChat":true}"#;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// 恒时密码比较（对齐 Go `subtle.ConstantTimeCompare(...) != 1` 三态语义：相等
/// true / 不等或长度不等 false；长度不等分支非常量时间——与 Go 标准库实现同构，
/// 不引入 Go 没有的行为）。
fn ct_password_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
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

/// 异步读完整 packet：返回 `(packet_id, payload)`。
async fn read_packet_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(i32, Vec<u8>)> {
    let (id, data, _) = read_packet_with_length_async(r).await?;
    Ok((id, data))
}

/// 异步读完整 packet，附带完整 wire 长度（长度前缀字节 + 包体，对应 Go
/// `readPacketWithLength` 返回值）。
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

/// 异步写完整 packet，返回完整 wire 长度（对应 Go `writePacketWithLength`）。
async fn write_packet_with_length_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    packet_id: i32,
    payload: &[u8],
) -> io::Result<i32> {
    let buf = encode_packet(packet_id, payload)?;
    w.write_all(&buf).await?;
    Ok(buf.len() as i32)
}

/// 编码完整 packet 字节（VarInt 总长 + VarInt ID + payload）。
fn encode_packet(packet_id: i32, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(payload.len() + 10);
    protocol::write_packet(&mut buf, packet_id, payload)?;
    Ok(buf)
}

/// 编码 custom payload 包字节：channel string 前缀 + 裸数据（对应 Go `RestBytes`，
/// 数据无长度前缀）。
fn encode_custom_payload(packet_id: i32, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(data.len() + PACKET_CHANNEL.len() + 5);
    protocol::write_string(&mut payload, PACKET_CHANNEL)?;
    payload.extend_from_slice(data);
    encode_packet(packet_id, &payload)
}

/// CFB8 解密流包装：实现 AsyncRead（对应 Go `cryptoStream` 读侧）。
pub(crate) struct DecryptReader<R> {
    inner: R,
    dec: Option<Cfb8Dec>,
    buf: Box<[u8]>,
}

impl<R: AsyncRead + Unpin> DecryptReader<R> {
    fn new(inner: R, dec: Cfb8Dec) -> Self {
        Self { inner, dec: Some(dec), buf: vec![0u8; UDP_SIZE * 4].into_boxed_slice() }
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

/// CFB8 加密写包装（借用写 half 与加密流状态）：padding 阶段把字节加密后写 raw
/// （对应 Go `cryptoStream` 写侧）。
///
/// 底层 `poll_write` 可能只接受部分字节或返回 `Pending`；加密流状态不能回退，
/// 因此加密结果先存放在 `pending`，再按底层实际接受的字节数推进 offset。只有
/// `pending` 清空后才接受下一段明文，避免丢掉未写出的密文尾或重复推进密钥流。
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

/// 将 `pending` 中尚未写出的密文字节尽量刷给底层；全部写完时清空。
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
            // 密文已接收进 pending；下一次写/flush 会先排空它再接受新明文。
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

/// 在加密流上写完整 packet，返回完整 wire 长度（明文态编码后整体加密）。
async fn write_encrypted_packet_len<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
    packet_id: i32,
    payload: &[u8],
) -> io::Result<i32> {
    let mut buf = encode_packet(packet_id, payload)?;
    let wire_len = buf.len() as i32;
    enc.encrypt(&mut buf);
    w.write_all(&buf).await?;
    Ok(wire_len)
}

/// 加密流上写 Disconnect（单 String 字段，对应 Go `writeDisconnectPacket`）。
async fn write_encrypted_disconnect<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
    reason: &str,
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(reason.len() + 5);
    protocol::write_string(&mut payload, reason)?;
    write_encrypted_packet_len(w, enc, 0x00, &payload).await?;
    Ok(())
}

/// 握手产物：共享密钥 + Login Acknowledged wire 长度 + 延续到数据面的 CFB8 流
/// 状态（写侧状态含 Login Success/Acknowledged 字节，读侧同理——对应 Go 把
/// `cryptoStream` 挂在 conn 上全程复用）。
struct HandshakeDone {
    login_ack_wire_len: i32,
    dec: Cfb8Dec,
    enc: Cfb8Enc,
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

/// 服务端写 Login Success（0x02）：uuid + username + 属性列表（旧模式 = 1 项
/// signed textures；Yggdrasil 模式 = hasJoined 返回的属性，对应 Go
/// `writeLoginSuccess`）。
async fn write_login_success<W: AsyncWrite + Unpin>(
    w: &mut W,
    enc: &mut Cfb8Enc,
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
    write_encrypted_packet_len(w, enc, 0x02, &p).await?;
    Ok(())
}

/// 客户端读 Login Success 的 uuid + username + 属性列表（对应 Go
/// `readLoginSuccess` + `loginProperties.readFrom`，属性数上限 16）。
fn read_login_success(data: &[u8]) -> io::Result<LoginProfile> {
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
    Ok(LoginProfile { username, uuid, properties })
}

/// 服务端 Yggdrasil 校验错误（区分未 join session 与 API/校验其他失败，对应
/// Go `errYggdrasilNotJoined` 与两条 disconnect 文案）。
#[derive(Debug)]
pub(crate) enum YggdrasilVerifyError {
    NotJoined(String),
    Other(String),
}

impl YggdrasilVerifyError {
    pub(crate) fn is_not_joined(&self) -> bool {
        matches!(self, Self::NotJoined(_))
    }
}

impl std::fmt::Display for YggdrasilVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotJoined(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

/// 服务端经 hasJoined 轮询校验玩家（对应 Go `verifyYggdrasilLogin`）：10ms 起步
/// 指数退避到 200ms，整体受 [`YGGDRASIL_VERIFY_TIMEOUT`] 约束。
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
                    return Err(YggdrasilVerifyError::Other(
                        "yggdrasil profile UUID mismatch".into(),
                    ));
                }
                if account.name != username {
                    return Err(YggdrasilVerifyError::Other(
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

/// 客户端握手。成功返回 sharedSecret + Login Acknowledged wire 长度 + CFB8 流状态。
async fn client_handshake<RW>(
    raw: &mut RW,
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
    // Yggdrasil 模式不锚定配置公钥：服务端公钥经 session hash 认证，Encryption
    // Request 下发的公钥只需是 ≥1024 bit 的 RSA 公钥。
    let pinned_public_key = if yggdrasil.is_none() {
        if rsa_public_key_der.is_empty() {
            return Err(io_err("empty rsa public key"));
        }
        Some(rsa::RsaPublicKey::from_public_key_der(rsa_public_key_der).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("parse rsa public key: {e}"))
        })?)
    } else {
        None
    };

    // 1. Handshake (0x00)。端口与 Go 缺省一致用 25565（服务端不校验该字段； Go 会用 RemoteAddr
    //    实际端口覆盖，Rust 的 Tcpmask 接口拿不到 dest 端口）。
    let mut p = Vec::new();
    protocol::write_varint(&mut p, PROTOCOL_VERSION)?;
    protocol::write_string(&mut p, hostname)?;
    protocol::write_u16_be(&mut p, 25565)?;
    protocol::write_varint(&mut p, 2)?; // nextState = Login
    write_packet_with_length_async(raw, 0x00, &p).await?;

    // 2. Login Start (0x00)：Yggdrasil 模式用登录所得角色；否则随机选一个配置档案。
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
    write_packet_with_length_async(raw, 0x00, &p).await?;

    // 3. 读 Encryption Request (0x01)
    let (packet_id, data) = read_packet_async(raw).await?;
    if packet_id != 0x01 {
        return Err(io_err(format!("expected encryption request 0x01, got {packet_id:#x}")));
    }
    let mut cursor = io::Cursor::new(data);
    let server_id = protocol::read_string(&mut cursor)?;
    let server_public_key = protocol::read_bytes(&mut cursor)?;
    let verify_token = protocol::read_bytes(&mut cursor)?;
    // shouldAuthenticate 字段客户端不使用，跳过

    if pinned_public_key.is_some() && server_public_key != rsa_public_key_der {
        return Err(io_err("server public key mismatch"));
    }
    let rsa_public_key =
        rsa::RsaPublicKey::from_public_key_der(&server_public_key).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("parse server public key: {e}"))
        })?;
    let public_key_bits = rsa_public_key.n().bits();
    if public_key_bits < 1024 {
        return Err(io_err(format!("server public key is too short: {public_key_bits} bits")));
    }

    // 4. 生成 sharedSecret + RSA 加密
    let mut shared_secret = [0u8; SHARED_SECRET_SIZE];
    rand::rng().fill_bytes(&mut shared_secret);

    let mut rng = rsa::rand_core::OsRng;
    let enc_shared = rsa_public_key
        .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &shared_secret)
        .map_err(|e| io::Error::other(format!("rsa encrypt shared: {e}")))?;

    let mut verify_with_pw = verify_token.clone();
    if yggdrasil.is_none() {
        verify_with_pw.extend_from_slice(password.as_bytes());
    }
    let enc_verify = rsa_public_key
        .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &verify_with_pw)
        .map_err(|e| io::Error::other(format!("rsa encrypt verify: {e}")))?;

    // 5. 写 Encryption Response (0x01)
    let mut p = Vec::new();
    protocol::write_bytes(&mut p, &enc_shared)?;
    protocol::write_bytes(&mut p, &enc_verify)?;
    write_packet_with_length_async(raw, 0x01, &p).await?;

    // 6. 启用加密流；Yggdrasil 模式先 join session（hash 含服务端实际公钥）， 再读 Login Success
    //    (0x02) 或 Disconnect (0x00)。
    let mut enc = Cfb8Enc::new(&shared_secret, &shared_secret);
    let mut dec_reader =
        DecryptReader::new(&mut *raw, Cfb8Dec::new(&shared_secret, &shared_secret));

    if let Some(auth) = yggdrasil {
        let session_hash = minecraft_server_id(&server_id, &shared_secret, &server_public_key);
        let token = auth
            .join(&session_hash)
            .await
            .map_err(|e| io_err(format!("yggdrasil session join: {e}")))?;
        let uuid = normalize_minecraft_uuid(&token.profile.id)
            .map_err(|e| io_err(format!("yggdrasil session join: {e}")))?;
        selected = LoginProfile { username: token.profile.name, uuid, properties: Vec::new() };
    }

    let (packet_id, data) = read_packet_async(&mut dec_reader).await?;
    if packet_id == 0x00 {
        let mut cursor = io::Cursor::new(data);
        let reason = protocol::read_string(&mut cursor)?;
        return Err(io_err(format!("authentication rejected: {reason}")));
    }
    if packet_id != 0x02 {
        return Err(io_err(format!("bad login finished packet id: {packet_id}")));
    }
    let received = read_login_success(&data)?;
    if let Some(auth) = yggdrasil {
        if !same_profile_identity(&received, &selected) {
            return Err(io_err("login profile mismatch"));
        }
        auth.verify_login_profile(&received)
            .await
            .map_err(|e| io_err(format!("verify login profile: {e}")))?;
    } else if !same_login_profile(&received, &selected) {
        return Err(io_err("login profile mismatch"));
    }
    let (_, dec) = dec_reader.into_parts();

    // 7. 写 Login Acknowledged (0x03)：空 payload，wire 长度并入 padding 首轮。
    let login_ack_wire_len = write_encrypted_packet_len(raw, &mut enc, 0x03, &[]).await?;

    Ok(HandshakeDone { login_ack_wire_len, dec, enc })
}

/// 服务端握手。成功返回 sharedSecret + Login Acknowledged wire 长度 + CFB8 流状态。
async fn server_handshake<RW>(
    raw: &mut RW,
    profiles: &[Profile],
    rsa_private_key_der: &[u8],
    rsa_public_key_der: &[u8],
    password: &str,
    yggdrasil: Option<&YggdrasilVerifier>,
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
    let rsa_private_key = rsa::RsaPrivateKey::from_pkcs1_der(rsa_private_key_der).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("parse rsa private key: {e}"))
    })?;

    // 1. 读 Handshake (0x00)。nextState=1 走 status ping 伪装分支（上方），2 走 Login。
    let (packet_id, data) = read_packet_async(raw).await?;
    if packet_id != 0x00 {
        return Err(io_err(format!("bad handshake packet id: {packet_id}")));
    }
    let mut cursor = io::Cursor::new(data);
    let _proto = protocol::read_varint(&mut cursor)?;
    let _addr = protocol::read_string(&mut cursor)?;
    let _port = protocol::read_u16_be(&mut cursor)?;
    let next_state = protocol::read_varint(&mut cursor)?;
    if next_state == 1 {
        // status ping 伪装（对应 Go server.go:83-118 nextState==1 分支）：恰好消费
        // 2 包（Status Request→回静态 statusResponse / Ping→回显 payload，其他 id
        // 静默消费），随后按 Go 同款以错误关闭连接——主动探测与 vanilla MC 不可区分。
        for _ in 0..2 {
            let (packet_id, data) = read_packet_async(raw).await?;
            match packet_id {
                0 => {
                    // Status Request（0x00，无字段）→ 回 statusResponse。
                    let mut p = Vec::with_capacity(STATUS_RESPONSE.len() + 5);
                    protocol::write_string(&mut p, STATUS_RESPONSE)?;
                    write_packet_with_length_async(raw, 0, &p).await?;
                },
                1 => {
                    // Ping：Go readFields(Long) 不足 8 字节报错、多余字节不回传。
                    if data.len() < 8 {
                        return Err(io_err("read ping packet: short payload"));
                    }
                    write_packet_with_length_async(raw, 1, &data[..8]).await?;
                },
                _ => {},
            }
        }
        return Err(io_err("ping"));
    }
    if next_state != 2 {
        return Err(io_err(format!("bad handshake packet: bad next state: {next_state}")));
    }

    // 2. 读 Login Start (0x00)
    let (packet_id, data) = read_packet_async(raw).await?;
    if packet_id != 0x00 {
        return Err(io_err(format!("bad login start packet id: {packet_id}")));
    }
    let mut cursor = io::Cursor::new(data);
    let username = protocol::read_string(&mut cursor)?;
    let uuid = protocol::read_uuid(&mut cursor)?;

    // 3. 写 Encryption Request (0x01)
    let mut verify_token = [0u8; 4];
    rand::rng().fill_bytes(&mut verify_token);

    let mut p = Vec::new();
    protocol::write_string(&mut p, "")?;
    protocol::write_bytes(&mut p, rsa_public_key_der)?;
    protocol::write_bytes(&mut p, &verify_token)?;
    protocol::write_varint(&mut p, 1)?; // shouldAuthenticate
    write_packet_with_length_async(raw, 0x01, &p).await?;

    // 4. 读 Encryption Response (0x01)
    let (packet_id, data) = read_packet_async(raw).await?;
    if packet_id != 0x01 {
        return Err(io_err(format!("bad encryption response packet id: {packet_id}")));
    }
    let mut cursor = io::Cursor::new(data);
    let enc_shared = protocol::read_bytes(&mut cursor)?;
    let enc_verify = protocol::read_bytes(&mut cursor)?;

    // 5. RSA 解密 + verifyToken 校验（明文流上，与 Go 顺序一致）。
    //
    // 走带 rng 的盲化解密（bd 2emrf）：Go 是 `rsa.DecryptPKCS1v15(rand.Reader, ...)`，
    // 那个 `rand.Reader` 就是盲化源；`RsaPrivateKey::decrypt` 的 `Option::None` 路径
    // 无盲化 ⇒ 私钥由口令派生，直接把口令暴露在时序侧信道下。这里两步都必须在
    // token/口令校验**之前**完成（与 Go 同序），因此盲化是这两次运算唯一的防护。
    let shared_secret = rsa_private_key
        .decrypt_blinded(&mut rsa::rand_core::OsRng, rsa::Pkcs1v15Encrypt, &enc_shared)
        .map_err(|e| io::Error::other(format!("rsa decrypt shared: {e}")))?;
    if shared_secret.len() != SHARED_SECRET_SIZE {
        return Err(io_err(format!("bad shared secret length: {}", shared_secret.len())));
    }
    let decrypted_verify = rsa_private_key
        .decrypt_blinded(&mut rsa::rand_core::OsRng, rsa::Pkcs1v15Encrypt, &enc_verify)
        .map_err(|e| io::Error::other(format!("rsa decrypt verify: {e}")))?;

    if decrypted_verify.len() < 4 || decrypted_verify[..4] != verify_token {
        return Err(io_err("verify token mismatch"));
    }
    let secret16: [u8; SHARED_SECRET_SIZE] =
        shared_secret.as_slice().try_into().expect("length checked above");

    // 6. 启用加密流。密码/白名单校验失败都在加密流上回 Disconnect（对应 Go cryptoWriter 启用后的
    //    writeDisconnectPacket）。
    let mut enc = Cfb8Enc::new(&secret16, &secret16);

    let profile = if let Some(verifier) = yggdrasil {
        // 在线模式登录：verify token 必须原样 4 字节（无追加共享密码），玩家由
        // session server 的 hasJoined 校验，不再看静态档案白名单。
        if decrypted_verify.as_slice() != verify_token.as_slice() {
            return Err(io_err("verify token mismatch"));
        }
        let server_id = minecraft_server_id("", &secret16, rsa_public_key_der);
        match verify_yggdrasil_login(verifier, &username, &uuid, &server_id).await {
            Ok(profile) => profile,
            Err(err) => {
                let reason = if err.is_not_joined() {
                    r#"{"type":"translatable","translate":"multiplayer.disconnect.unverified_username"}"#
                } else {
                    r#"{"type":"translatable","translate":"multiplayer.disconnect.authservers_down"}"#
                };
                write_encrypted_disconnect(raw, &mut enc, reason)
                    .await
                    .map_err(|e| io_err(format!("write yggdrasil disconnect: {e}")))?;
                return Err(io_err(format!("verify yggdrasil login: {err}")));
            },
        }
    } else {
        let received_pw = &decrypted_verify[4..];
        if !ct_password_eq(received_pw, password.as_bytes()) {
            write_encrypted_disconnect(
                raw,
                &mut enc,
                r#"{"type":"translatable","translate":"multiplayer.disconnect.authservers_down"}"#,
            )
            .await?;
            return Err(io_err("bad password"));
        }

        match find_profile(profiles, &username, &uuid) {
            Some(p) => LoginProfile::from_config(p),
            None => {
                write_encrypted_disconnect(
                    raw,
                    &mut enc,
                    r#"{"text":"You are not white-listed on this server!"}"#,
                )
                .await?;
                return Err(io_err(format!("unknown login profile: {username}")));
            },
        }
    };

    // 7. 写 Login Success (0x02)
    write_login_success(raw, &mut enc, &profile).await?;

    // 8. 读 Login Acknowledged (0x03)：空 payload，记录完整 wire 长度。
    let mut dec_reader = DecryptReader::new(&mut *raw, Cfb8Dec::new(&secret16, &secret16));
    let (packet_id, data, wire_len) = read_packet_with_length_async(&mut dec_reader).await?;
    if packet_id != 0x03 {
        return Err(io_err(format!("bad login acknowledged packet id: {packet_id}")));
    }
    if !data.is_empty() {
        return Err(io_err(format!("bad login acknowledged packet data length: {}", data.len())));
    }
    let (_, dec) = dec_reader.into_parts();

    Ok(HandshakeDone { login_ack_wire_len: wire_len, dec, enc })
}

/// 握手 + padding 阶段（受 2 分钟整体 deadline，对应 Go `beginHandshake`/
/// `endHandshake` 包住的整段）。成功返回数据面所需的读半（含解密流状态）、
/// 写半与加密流状态。
pub(crate) async fn handshake_phase(
    mut raw: DynIo,
    is_client: bool,
    config: &Config,
    padding_schedule: &[super::padding::PaddingTurn],
) -> io::Result<(DecryptReader<ReadHalf<DynIo>>, WriteHalf<DynIo>, Cfb8Enc, Vec<u8>)> {
    let phase = async {
        let done = if is_client {
            let auth = match config.yggdrasil.as_ref() {
                Some(y) => Some(
                    yggdrasil::yggdrasil_auth_for(&y.api, &y.username, &y.password, &y.player)
                        .map_err(io_err)?,
                ),
                None => None,
            };
            client_handshake(
                &mut raw,
                &config.hostname,
                &config.profiles,
                &config.rsa_public_key,
                &config.password,
                auth.as_deref(),
            )
            .await?
        } else {
            let verifier = match config.yggdrasil.as_ref() {
                Some(y) => Some(yggdrasil::yggdrasil_verifier_for(&y.api).map_err(io_err)?),
                None => None,
            };
            server_handshake(
                &mut raw,
                &config.profiles,
                &config.rsa_private_key,
                &config.rsa_public_key,
                &config.password,
                verifier.as_deref(),
            )
            .await?
        };

        let (rr, mut ww) = tokio::io::split(raw);
        let mut dec_reader = DecryptReader::new(rr, done.dec);
        let mut enc = done.enc;

        // padding 跑在加密流上（对应 Go cryptoWriter 启用后的 runPaddingSchedule），
        // 首轮前缀 = Login Acknowledged 完整 wire 长度。空 schedule 为 no-op
        // （no_padding / 显式空配置），否则本地写与对端 padding 读取并发执行。
        // 并发期间排空对端 padding frame，已读出的尾随字节作为前缀交还 packet stream。
        let padding_prefix = super::padding::run_padding_schedule(
            &mut dec_reader,
            &mut EncryptSink::new(&mut ww, &mut enc),
            is_client,
            done.login_ack_wire_len,
            padding_schedule,
        )
        .await?;

        Ok::<_, io::Error>((dec_reader, ww, enc, padding_prefix))
    };

    match Budget::tokio().deadline(HANDSHAKE_TIMEOUT).timeout(phase).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("xmc handshake timeout after {HANDSHAKE_TIMEOUT:?}"),
        )),
    }
}

/// pipe → raw 分块编码泵：代理字节读出，≤24KiB 分块装进 xmc:data custom payload
/// 包（对应 Go packetStream.Write）。队列满即阻塞读（背压，见 [`PIPE_QUEUE_DEPTH`]）。
async fn run_encode_pump<R: AsyncRead + Unpin>(
    mut pipe_r: R,
    tx: mpsc::Sender<Vec<u8>>,
    local_cp_id: i32,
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
            Ok(n) => match encode_custom_payload(local_cp_id, &buf[..n]) {
                Ok(pkt) => {
                    if tx.send(pkt).await.is_err() {
                        break;
                    }
                },
                Err(_) => break,
            },
        }
    }
}

/// 解密读流前缀包装：先吐出 padding 阶段已读出的字节，再读底层流（对应 Go
/// `paddingReader` 的首包缓冲）。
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

/// TCP bridge task：握手 + padding（2 分钟 deadline），随后进入 packetStream 数据面。
pub(super) async fn tcp_bridge(
    raw: DynIo,
    pipe: tokio::io::DuplexStream,
    is_client: bool,
    config: Config,
    padding_schedule: Vec<super::padding::PaddingTurn>,
) {
    let (dec_reader, ww, mut enc, padding_prefix) =
        match handshake_phase(raw, is_client, &config, &padding_schedule).await {
            Ok(v) => v,
            Err(e) => {
                // Go 侧握手错误从 Read/Write 冒泡给代理调用方记录；Rust bridge 代为
                // 记录后断开 pipe（对端读到 EOF）。拒绝类事件（密码错/非白名单/探测）
                // 由此可观测，不再静默。
                crate::LOG.warn(format!("error={e} is_client={is_client} xmc handshake failed"));
                return;
            },
        };

    let (tx, mut rx) = packet_channel();

    // 唯一写者任务：明文 MC 包字节 → CFB8 加密 → raw（对应 Go cryptoStream 写侧）。
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（xmc 加密写泵）；数据面泵：寿命 = 该连接 pipe 两端（EOF 即加密写泵自终），坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        let mut ww = ww;
        while let Some(mut pkt) = rx.recv().await {
            enc.encrypt(&mut pkt);
            if ww.write_all(&pkt).await.is_err() {
                break;
            }
        }
    });

    let local_cp_id = if is_client {
        CONFIGURATION_SERVERBOUND_CUSTOM_PAYLOAD
    } else {
        CONFIGURATION_CLIENTBOUND_CUSTOM_PAYLOAD
    };
    let remote_cp_id = if is_client {
        CONFIGURATION_CLIENTBOUND_CUSTOM_PAYLOAD
    } else {
        CONFIGURATION_SERVERBOUND_CUSTOM_PAYLOAD
    };

    let (pipe_r, mut pipe_w) = tokio::io::split(pipe);

    // pipe → raw：代理字节读出，≤24KiB 分块装进 xmc:data custom payload 包
    // （对应 Go packetStream.Write）。
    let tx_data = tx.clone();
    let tx_ka = tx.clone();
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（pipe→raw 分块编码泵）；数据面泵：寿命 = 该连接 pipe 两端（EOF 即分块编码泵自终），坑约束⑫ 数据面零改动红线，不迁托管口"
    )]
    tokio::spawn(async move {
        run_encode_pump(pipe_r, tx_data, local_cp_id).await;
    });

    // §3.5.6 ①类托管口（bd fsdbw）：服务端 keepalive tick 的账本（寿命 = 本会话）。
    // owner 交给下面的 raw→pipe 读泵（其退出 = 数据面终止）；keeper 任务体只持 tx
    // ⇒ 无自引用环。client 路径无 keepalive 任务，账本随同一读泵空转归零。
    let keepalive_scope = ComponentScope::new("xray_frame::transport::finalmask:xmc-keepalive");
    // 服务端 keep alive 循环：每 15s 发递增 id（对应 Go keepAliveLoop，仅 server）。
    if !is_client {
        spawn_server_keepalive(&keepalive_scope, tx_ka);
    }

    // raw → pipe：解密读 MC 包循环，xmc:data payload 写回 pipe（对应 Go
    // packetStream.Read）；keep alive 客户端回显，其余包吞掉。任务退出（drop
    // pipe_w / tx）即向对端传导断连。
    let tx_read = tx;
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵任务（raw→pipe 解密读泵）；数据面泵：寿命 = 该连接 pipe 两端（EOF 即解密读泵自终），坑约束⑫ 数据面零改动红线，不迁托管口。另持本会话 keepalive 账本 owner（账本归零即 abort 该 tick）"
    )]
    tokio::spawn(async move {
        let _keepalive_scope = keepalive_scope;
        let tx = tx_read;
        let mut dec_reader = PrefixedReader::new(dec_reader, padding_prefix);
        loop {
            let (id, data) = match read_packet_async(&mut dec_reader).await {
                Ok(v) => v,
                Err(e) => {
                    // 解密读泵死亡 = xmc 数据面失效，一次性留痕（循环随即 break）；
                    // DEBUG 在生产默认 warn 门下不可见（bd u0pe2 ①）。
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} xmc packet stream read failed"
                    );
                    break;
                },
            };
            if id == remote_cp_id {
                let mut cur = io::Cursor::new(&data);
                let channel = match protocol::read_string(&mut cur) {
                    Ok(c) => c,
                    Err(_) => break,
                };
                if channel != PACKET_CHANNEL {
                    continue;
                }
                let pos = cur.position() as usize;
                if pos >= data.len() {
                    continue;
                }
                if pipe_w.write_all(&data[pos..]).await.is_err() {
                    break;
                }
            } else if id == CONFIGURATION_KEEP_ALIVE && is_client {
                // 客户端收到 keep alive 原样回写（对应 Go packetStream.Read 回显；
                // 队列满时等待，与 Go 在 writeMu 上阻塞同构）。
                match encode_packet(CONFIGURATION_KEEP_ALIVE, &data) {
                    Ok(pkt) => {
                        if tx.send(pkt).await.is_err() {
                            break;
                        }
                    },
                    Err(_) => break,
                }
            }
        }
    });
}

/// 服务端 keepalive tick（对应 Go `keepAliveLoop`）：每 15s 发递增 id。
///
/// §3.5.6 ①类托管（bd fsdbw）：寿命 = 本会话，任务体只持发送端（不持账本 owner
/// ⇒ 无自引用环）。闸关（构造期不可达）时 fail-visible 留痕。
fn spawn_server_keepalive(scope: &ComponentScope, tx: mpsc::Sender<Vec<u8>>) {
    if scope
        .spawn(async move {
            let mut id: i64 = 0;
            loop {
                tokio::time::sleep(KEEP_ALIVE_PERIOD).await;
                id += 1;
                let mut p = Vec::with_capacity(9);
                if protocol::write_i64_be(&mut p, id).is_err() {
                    break;
                }
                match encode_packet(CONFIGURATION_KEEP_ALIVE, &p) {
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
    use super::{super::super::Tcpmask, *};

    /// §3.5.6 ①类托管（bd fsdbw）：keepalive tick 住会话账本、任务体不持 owner；
    /// 账本最后一份强引用归零 ⇒ tick 被 abort（不再发包）。
    #[tokio::test(start_paused = true)]
    async fn keepalive_tick_is_hosted_and_aborts_with_ledger() {
        let (tx, mut rx) = packet_channel();
        let scope = ComponentScope::new("xmc-keepalive-test");
        spawn_server_keepalive(&scope, tx);
        assert_eq!(scope.in_flight(), 1, "keepalive tick 入托管账本");
        assert_eq!(scope.live_refs(), 1, "任务体不持 owner ⇒ 无自引用环");

        // 先让 tick 跑一轮注册 sleep（虚拟时间此刻为 0），否则 advance 后注册的
        // 定时器落在未来，永不到点。
        tokio::task::yield_now().await;
        tokio::time::advance(KEEP_ALIVE_PERIOD).await;
        tokio::task::yield_now().await;
        let mut sent = 0;
        while rx.try_recv().is_ok() {
            sent += 1;
        }
        assert!(sent >= 1, "周期到点发出 keepalive，实际 {sent}");

        drop(scope);
        tokio::time::advance(KEEP_ALIVE_PERIOD * 3).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "账本归零 ⇒ tick 已 abort，不再发包");
    }

    fn test_config() -> Config {
        let password = "super-secure-shared-key-12345";
        let private_key = super::super::derivation::derive_rsa_key(password).expect("derive");
        let private_der = rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&private_key)
            .expect("der")
            .as_bytes()
            .to_vec();
        let public_key = <rsa::RsaPublicKey as From<&rsa::RsaPrivateKey>>::from(&private_key);
        let public_der = rsa::pkcs8::EncodePublicKey::to_public_key_der(&public_key)
            .expect("der")
            .as_bytes()
            .to_vec();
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
        }
    }

    /// 握手超时：对端永不响应，start_paused 推进 2 分钟后返回 TimedOut。
    #[tokio::test(start_paused = true)]
    async fn handshake_times_out_after_two_minutes() {
        let config = test_config();
        // server 侧挂等 handshake 包：对端 keep 端不写任何数据 → read 永远 pending。
        let (_keep, raw) = tokio::io::duplex(4096);
        let raw: DynIo = Box::new(raw);
        let started = tokio::time::Instant::now();
        let err = match handshake_phase(raw, false, &config, &[]).await {
            Ok(_) => panic!("handshake should time out"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("handshake timeout"), "err: {err}");
        assert_eq!(started.elapsed(), HANDSHAKE_TIMEOUT, "timeout fires at 2m");
    }

    /// 不足 2 分钟不误报：真实双向握手 + padding + 数据面 64KB 往返快速完成。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_pipeline_with_padding_roundtrip() {
        let config = test_config();
        // 缓冲 ≥ 2×payload：duplex 太小（16KB）时 caller write_all(64KB) 挂起会与
        // bridge 回程流形成环（真 TCP 的内核缓冲远大于 64KB，不触发）。
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let wrapped_client: DynIo = config.wrap_conn_client(Box::new(client_raw)).unwrap();
        let wrapped_server: DynIo = config.wrap_conn_server(Box::new(server_raw)).unwrap();

        let (mut cr, mut cw) = tokio::io::split(wrapped_client);
        let (mut sr, mut sw) = tokio::io::split(wrapped_server);

        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let write_fut = async {
            cw.write_all(&payload).await.unwrap();
            cw.flush().await.unwrap();
            // 等服务端 echo 全部回来（数据面 64KB 往返的完成即证明）。
            let mut back = vec![0u8; payload.len()];
            cr.read_exact(&mut back).await.unwrap();
            assert_eq!(back, payload);
        };
        // server echo 任务后台跑：io.copy 等待 EOF，而 bridge 读侧任务在连接不断开时
        // 不会退出（与真实 TCP 场景一致——进程退出才拆线），join 它会假死。
        #[allow(clippy::disallowed_methods, reason = "测试：xmc echo 任务")]
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut sw).await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(60), write_fut)
            .await
            .expect("full pipeline should complete well under 2 minutes");
    }

    /// Go 82b5b76b `TestHandshakeWithBidirectionalPadding` 同型回归：受限连接缓冲
    /// 上双方都发 1 MiB startup padding，handshake 不得死锁；padding frame 排空
    /// 后首笔代理 payload 双向逐字节到达（native frame 线格式端到端）。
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

    /// 写方向不饿死（bd hjkf 同族复核）：xmc 数据面是「每方向各自独立 task +
    /// 写方向有界队列（深度见 [`PIPE_QUEUE_DEPTH`]）」，app 不读时回程只堆在回程
    /// task 里，不传染写方向——无需改造成 fragment 的 spawn 形态。阶梯
    /// 16K/64K/256K/512K 写-后-读。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_side_survives_unread_echo_ladder() {
        let config = test_config();
        for &size in &[16 * 1024usize, 64 * 1024, 256 * 1024, 512 * 1024] {
            // inner 缓冲需容纳「上行 + 回程」两向积压（各 ≤512K）。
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
                .unwrap_or_else(|_| {
                    panic!("{size}B: write side starved while echo unread (head-of-line blocking)")
                })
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

    /// 慢 peer（下游不读）时编码泵被背压阻塞、用户态缓冲有界（bd f0j08）。
    ///
    /// 判别器：无界队列会把 1MiB 全吞进队列（`write_all` 不阻塞即返回）；有界队列
    /// 只容 ~2 包在途，其余字节留在 pipe 里 → `write_all` 必须阻塞。
    #[tokio::test]
    async fn encode_pump_backpressures_on_slow_consumer() {
        let (mut pipe_w, pipe_r) = tokio::io::duplex(UDP_SIZE * 2);
        let (tx, mut rx) = packet_channel();
        #[allow(clippy::disallowed_methods, reason = "测试：xmc 编码泵任务")]
        let pump = tokio::spawn(run_encode_pump(
            pipe_r,
            tx.clone(),
            CONFIGURATION_SERVERBOUND_CUSTOM_PAYLOAD,
        ));

        // 下游永不读：1MiB 远超 pipe 缓冲（2×UDP_SIZE）+ 队列容量。
        let payload = vec![0u8; 1 << 20];
        let blocked =
            tokio::time::timeout(Duration::from_millis(300), pipe_w.write_all(&payload)).await;
        assert!(
            blocked.is_err(),
            "慢 peer 下 writer 必须被阻塞（有界队列背压）；实际无阻塞吞下 1MiB"
        );

        assert_eq!(tx.max_capacity(), PIPE_QUEUE_DEPTH, "队列深度必须是有界常量");
        assert_eq!(tx.capacity(), 0, "队列应已饱和（无可再塞槽位）");
        let mut queued = 0usize;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        // 绝对上界（不随实现常量放大）：一包排队 + 一包在途 = 2。
        assert!((1..=2).contains(&queued), "用户态排队包数超界（≤2）：{queued}");
        pump.abort();
    }

    /// 恒时比较语义锁：相等 true / 等长异字节 false / 长度不等 false（对应 Go
    /// ConstantTimeCompare 三态 1/0/0）。恒时性本身不做 CI 断言——无 dudect 基建，
    /// 时间断言在共享 CI runner 上必然 flaky。
    #[test]
    fn ct_password_eq_semantics() {
        assert!(ct_password_eq(b"secret-abc", b"secret-abc"));
        assert!(!ct_password_eq(b"secret-abc", b"secret-XXX"));
        assert!(!ct_password_eq(b"secret-abc", b"secret-abcd"));
        assert!(!ct_password_eq(b"", b"x"));
        assert!(ct_password_eq(b"", b""));
    }

    /// PrefixedReader 先吐出 padding 阶段已读出的前缀，再无缝接底层流。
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

    /// nextState=1 主动探测（对应 Go server.go:83-118）：Status Request→回静态
    /// statusResponse、Ping→回显 payload；恰好 2 包后连接按错误关闭——单次探测
    /// 与 vanilla MC 不可区分，代理侧半管被拆（读到 EOF）。
    #[tokio::test]
    async fn status_ping_probe_gets_vanilla_masquerade() {
        let config = test_config();
        let (raw_probe, raw_network) = tokio::io::duplex(64 * 1024);
        let wrapped: DynIo = config.wrap_conn_server(Box::new(raw_network)).unwrap();

        // MC 探测字节：handshake(next=1) + Status Request(0x00) + Ping(0x01)。
        let mut p = Vec::new();
        protocol::write_varint(&mut p, PROTOCOL_VERSION).unwrap();
        protocol::write_string(&mut p, "localhost").unwrap();
        protocol::write_u16_be(&mut p, 25565).unwrap();
        protocol::write_varint(&mut p, 1).unwrap();

        let ping_payload = 1_234_567_890_i64.to_be_bytes().to_vec();
        let mut raw = raw_probe;
        raw.write_all(&encode_packet(0x00, &p).unwrap()).await.unwrap();
        raw.write_all(&encode_packet(0x00, &[]).unwrap()).await.unwrap();
        raw.write_all(&encode_packet(0x01, &ping_payload).unwrap()).await.unwrap();

        // ① statusResponse 原文返回
        let (id, data) = read_packet_async(&mut raw).await.unwrap();
        assert_eq!(id, 0, "first reply must be status response");
        let mut cur = io::Cursor::new(data);
        let resp = protocol::read_string(&mut cur).unwrap();
        assert_eq!(resp, STATUS_RESPONSE);

        // ② Ping payload 原样回显
        let (id, data) = read_packet_async(&mut raw).await.unwrap();
        assert_eq!(id, 1, "second reply must be ping echo");
        assert_eq!(data, ping_payload);

        // ③ 恰好 2 包后桥退出：代理侧半管 EOF（Go 以 fmt.Errorf("ping") 关连接）。
        let mut wrapped = wrapped;
        let mut drained = Vec::new();
        let n = wrapped.read_to_end(&mut drained).await.unwrap();
        assert_eq!(n, 0, "proxy-facing pipe must be torn down after probe");
    }
}
