//! REALITY 服务端。
//!
//! 翻译自 Go `transport/internet/reality/reality.go` 的 `Server`/`Conn` 部分。
//!
//! # 为什么 ClientHello 手动解析
//! Go 借助 `tls.Server` 读 ClientHello。Rust rustls 的 `server::Acceptor` 不直接暴露
//! session_id / Random / key_share（TLS 内部字段）。本实现手动解析 TLS record 字节，
//! 仅提取 REALITY 验证需要的字段，参考 Go `common/protocol/tls/sniff.go::ReadClientHello`。

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use btls::ssl::SslRef;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use xray_tls::btls_reality::{RealityHooks, RealitySslPtr};

use crate::{
    error::RealityError,
    mitm::{
        build_server_config, generate_reality_ed25519_cert,
        generate_reality_ed25519_cert_mldsa65_hmac,
    },
};

/// 外发 Certificate 消息里叶子 DER 的起始偏移：
/// `type(1) + len(3) + cert_request_context len(1，服务端恒 0) + cert_list len(3) + leaf len(3)`。
const CERTIFICATE_MSG_LEAF_START: usize = 11;

/// 服务端 ML-DSA-65 证书签发握手钩子（bd b62b5，Go xtls/reality
/// handshake_server_tls13.go pickCertificate 块 mldsa65 分支的 Rust 编排）。
///
/// BoringSSL REALITY patch 在两个窗口回调：
/// 1. [`RealityHooks::on_server_hello`]——`do_send_server_hello` 出站 ServerHello 入队前（ECH
///    确认信号已填充），拿线上原始字节；
/// 2. [`RealityHooks::rewrite_client_hello_msg`]——外发 Certificate 消息 序列化后、计入
///    transcript/flight 前（`ssl_add_message_cbb`，C 侧过滤 `ssl->server` + type 11），此时 1
///    已就绪，把 `ML-DSA-65(HMAC-SHA512(auth_key, pub ‖ CH.Raw ‖ SH.Raw))` 原位写进 叶子证书的 OID
///    0.0 扩展占位区。改写发生在 transcript 计入前 ⇒ CertificateVerify（对 transcript
///    签名）与线上字节一致——Go fork （`copy(cert[126:], sig)` 后才编码 Certificate）同窗口同语义。
struct MldsaServerHooks {
    auth_key: [u8; 32],
    /// 本连接 ClientHello handshake message（accept 前置验证已重组）。
    client_hello_raw: Vec<u8>,
    mldsa65_seed: [u8; 32],
    /// 模板 Ed25519 公钥（HMAC 消息首段，Go `ed25519Priv[32:]`）。
    template_pub: [u8; 32],
    /// 叶子 DER 内签名落点（OID 0.0 扩展 value 区偏移，accept 期定位）。
    sig_off: usize,
    server_hello_raw: Mutex<Option<Vec<u8>>>,
}

impl RealityHooks for MldsaServerHooks {
    /// 服务端不使用 BIO 层改写（transcript 一致性要求走 message 窗口）。
    fn rewrite_client_hello(&self, _ssl: &SslRef, _record: &mut [u8]) -> std::io::Result<()> {
        Err(std::io::Error::other(
            "REALITY: server hooks only sign Certificate messages (transcript window)",
        ))
    }

    fn rewrite_client_hello_msg(
        &self,
        _ssl_ptr: RealitySslPtr,
        msg: &mut [u8],
    ) -> std::io::Result<()> {
        // 非 Certificate（EncryptedExtensions 等）直接放行；C 侧已过滤
        // ssl->server，这里再守消息形态。
        if msg.len() < CERTIFICATE_MSG_LEAF_START || msg[0] != 11 || msg[4] != 0 {
            return Ok(());
        }
        let Some(sh) = self.server_hello_raw.lock().clone() else {
            return Err(std::io::Error::other(
                "REALITY: ServerHello not captured before Certificate message (hook ordering bug)",
            ));
        };
        let msg_digest = crate::crypto::hmac_reality_message(
            &self.auth_key,
            &self.template_pub,
            &self.client_hello_raw,
            &sh,
        )
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        let sig = crate::crypto::sign_mldsa65_signature(&self.mldsa65_seed, &msg_digest)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let start = CERTIFICATE_MSG_LEAF_START + self.sig_off;
        let end = start + sig.len();
        if end > msg.len() {
            return Err(std::io::Error::other(format!(
                "REALITY: Certificate message too short for mldsa65 signature splice \
                 (need {end}, have {})",
                msg.len()
            )));
        }
        msg[start..end].copy_from_slice(&sig);
        Ok(())
    }

    fn on_server_hello(&self, msg: &[u8]) -> std::io::Result<()> {
        *self.server_hello_raw.lock() = Some(msg.to_vec());
        Ok(())
    }
}

/// bd tce2：REALITY 握手成功后的 TLS 流（rustls 默认 / btls opt-in）。
///
/// 两路在「ClientHello 判定 / dest fallback / probe 喂值」三处共享同一前置
/// （`verify_and_probe`），仅 TLS 握手执行者不同；调用方按 AsyncRead +
/// AsyncWrite 消费，无感知具体实现。
#[allow(clippy::large_enum_variant)] // 双 TLS 栈 variant 尺寸差为 btls/rustls 事实，Box 化破坏零成本
pub enum RealityTlsStream<C> {
    /// 默认：rustls（tokio-rustls）TLS 1.3 握手。
    Rustls(TlsStream<PrefixedReader<C>>),
    /// bd tce2 opt-in：BoringSSL（btls）服务端握手。
    /// iOS 无注入 FFI（bd mygg 教训），整体 cfg 门控，opt-in 配置双保险。
    #[cfg(not(target_os = "ios"))]
    Btls(xray_tls::btls_server::BtlsServerStream<PrefixedReader<C>>),
}

impl<C: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<C> {
    /// 明文「一批交付」所需的读窗口（bd lqvkk）：rustls 多 record 批量解密
    /// ⇒ 64KiB；btls `SSL_read` 单 record ⇒ 16KiB（同 `InboundTlsStream::readbuf_size`）。
    #[must_use]
    pub fn readbuf_size(&self) -> usize {
        match self {
            Self::Rustls(_) => 64 * 1024,
            #[cfg(not(target_os = "ios"))]
            Self::Btls(_) => 16 * 1024,
        }
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<C> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(tls) => std::pin::Pin::new(tls).poll_read(cx, buf),
            #[cfg(not(target_os = "ios"))]
            Self::Btls(tls) => std::pin::Pin::new(tls).poll_read(cx, buf),
        }
    }
}

impl<C: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<C> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Rustls(tls) => std::pin::Pin::new(tls).poll_write(cx, buf),
            #[cfg(not(target_os = "ios"))]
            Self::Btls(tls) => std::pin::Pin::new(tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(tls) => std::pin::Pin::new(tls).poll_flush(cx),
            #[cfg(not(target_os = "ios"))]
            Self::Btls(tls) => std::pin::Pin::new(tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(tls) => std::pin::Pin::new(tls).poll_shutdown(cx),
            #[cfg(not(target_os = "ios"))]
            Self::Btls(tls) => std::pin::Pin::new(tls).poll_shutdown(cx),
        }
    }
}

/// 解析后的 TLS 1.3 ClientHello（仅提取 REALITY 验证需要的字段）。
#[derive(Debug, Clone)]
pub struct ParsedClientHello<'a> {
    /// 完整 ClientHello handshake message 字节（record payload，作为 AES-GCM AAD）。
    pub handshake_message: &'a [u8],
    /// ClientHello.legacy_version（2 字节，如 TLS 1.3 仍发 `[0x03, 0x03]`）。
    /// fs0o: REALITY 版本门控字段——按字典序与 `min_client_ver`/`max_client_ver` 比较。
    pub legacy_version: [u8; 2],
    /// ClientHello.Random（32 字节）。前 20 字节是 HKDF salt，后 12 字节是 AES-GCM nonce。
    pub random: [u8; 32],
    /// ClientHello.SessionId（32 字节，REALITY 加密载荷 = ciphertext(16) + tag(16)）。
    pub session_id: [u8; 32],
    /// key_share extension 中的 X25519 公钥（32 字节）；无则 `None`。
    pub key_share_x25519: Option<[u8; 32]>,
    /// key_share 中存在合格 X25519MLKEM768 entry（Go `peerPub2 != nil`，
    /// tls.go:222-231）。**验证门**（bd 2ktp ①，对齐 Go tls.go:233-235）：
    /// false 时 `verify_reality_client_hello` 返回 NoKeyShareX25519，调用方
    /// reject→forward——X25519-only 的 ClientHello 不进 REALITY 认证。
    pub key_share_mlkem768: bool,
    /// server_name extension 中的 SNI；无则 `None`（用于 server_names 白名单匹配）。
    pub server_name: Option<String>,
    /// bd frxi：alpn extension 中的协议名列表（按 ClientHello 顺序；无 extension 则空）。
    /// Go `tls.go:411-417` 用 `alpn_protocols[0]` 推导探测 key 的 alpn 段。
    pub alpn_protocols: Vec<String>,
}

/// 解析 TLS record，提取 REALITY 验证需要的 ClientHello 字段。
///
/// 输入 = 完整 TLS record 字节（含 5 字节 record header）。
/// 对应 Go `crypto/tls` 的 ClientHello 解析 + `sniff.ReadClientHello` 的 SNI 提取。
///
/// REALITY 要求 ClientHello.SessionId 恰好 32 字节（承载加密载荷）；
/// 非标准长度（0 或其他）返回 [`RealityError::InvalidConnection`]。
pub fn parse_client_hello(record: &[u8]) -> Result<ParsedClientHello<'_>, RealityError> {
    // TLS record header: type(1) + version(2) + length(2) = 5
    if record.len() < 5 || record[0] != 0x16 {
        return Err(RealityError::InvalidConnection);
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + rec_len {
        return Err(RealityError::InvalidConnection);
    }
    parse_handshake(&record[5..5 + rec_len])
}

fn parse_handshake(msg: &[u8]) -> Result<ParsedClientHello<'_>, RealityError> {
    // handshake header: type(1) + length(3)
    if msg.len() < 4 || msg[0] != 0x01 {
        return Err(RealityError::InvalidConnection);
    }
    let hs_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
    if msg.len() < 4 + hs_len {
        return Err(RealityError::InvalidConnection);
    }
    let handshake_message = &msg[..4 + hs_len];
    let body = &msg[4..4 + hs_len];
    // body: legacy_version(2) + random(32) + session_id(1+n)
    if body.len() < 2 + 32 + 1 {
        return Err(RealityError::InvalidConnection);
    }
    let mut legacy_version = [0u8; 2];
    legacy_version.copy_from_slice(&body[..2]);
    let mut off = 2; // skip legacy_version

    let mut random = [0u8; 32];
    random.copy_from_slice(&body[off..off + 32]);
    off += 32;
    let sid_len = body[off] as usize;
    off += 1;
    if sid_len != 32 || body.len() < off + 32 {
        return Err(RealityError::InvalidConnection);
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&body[off..off + 32]);
    off += 32;
    // cipher_suites(2+n)
    if body.len() < off + 2 {
        return Err(RealityError::InvalidConnection);
    }
    let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2 + cs_len;
    // compression_methods(1+n)
    if body.len() < off + 1 {
        return Err(RealityError::InvalidConnection);
    }
    let cm_len = body[off] as usize;
    off += 1 + cm_len;
    // extensions(2+n)
    if body.len() < off + 2 {
        return Err(RealityError::InvalidConnection);
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if body.len() < off + ext_total {
        return Err(RealityError::InvalidConnection);
    }
    let exts = &body[off..off + ext_total];

    let mut key_share_x25519 = None;
    let mut key_share_mlkem768 = false;
    let mut server_name = None;
    let mut alpn_protocols = Vec::new();
    let mut e_off = 0;
    while e_off + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[e_off], exts[e_off + 1]]);
        let elen = u16::from_be_bytes([exts[e_off + 2], exts[e_off + 3]]) as usize;
        e_off += 4;
        if e_off + elen > exts.len() {
            break;
        }
        let edata = &exts[e_off..e_off + elen];
        e_off += elen;
        match etype {
            0x0000 if server_name.is_none() => server_name = parse_sni(edata),
            0x0033 if key_share_x25519.is_none() => {
                let (pub_key, mlkem_ok) = parse_key_shares(edata);
                key_share_x25519 = pub_key;
                key_share_mlkem768 = mlkem_ok;
            },
            // bd frxi：alpn extension（RFC 7301）。畸形项跳过——REALITY 验证
            // 不依赖 alpn，此处只服务探测 key 推导，不必硬错。
            0x0010 if alpn_protocols.is_empty() => alpn_protocols = parse_alpn(edata),
            _ => {},
        }
    }
    Ok(ParsedClientHello {
        handshake_message,
        legacy_version,
        random,
        session_id,
        key_share_x25519,
        key_share_mlkem768,
        server_name,
        alpn_protocols,
    })
}

/// 解析 alpn extension data（RFC 7301：`alpn_list(2) + [len(1)+name]*`）。
///
/// 畸形（长度越界）按截断处理返回已解析项——调用方仅用于探测 key 推导。
fn parse_alpn(edata: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if edata.len() < 2 {
        return out;
    }
    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
    let end = std::cmp::min(2 + list_len, edata.len());
    let mut off = 2;
    while off < end {
        let name_len = edata[off] as usize;
        off += 1;
        if off + name_len > end {
            break;
        }
        if let Ok(name) = std::str::from_utf8(&edata[off..off + name_len]) {
            out.push(name.to_string());
        }
        off += name_len;
    }
    out
}

/// 解析 server_name extension (0x0000)，返回第一个 host_name 类型的 SNI。
fn parse_sni(edata: &[u8]) -> Option<String> {
    if edata.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
    if edata.len() < 2 + list_len {
        return None;
    }
    let mut d = &edata[2..2 + list_len];
    while d.len() >= 3 {
        let name_type = d[0];
        let name_len = u16::from_be_bytes([d[1], d[2]]) as usize;
        if d.len() < 3 + name_len {
            return None;
        }
        if name_type == 0 {
            return std::str::from_utf8(&d[3..3 + name_len]).ok().map(String::from);
        }
        d = &d[3 + name_len..];
    }
    None
}

/// 解析 key_share extension (0x0033)，返回 `(选中的 client X25519 公钥, 是否
/// 存在合格 MLKEM768 entry)`。
///
/// 字节级对齐 Go xtls/reality@20260908 tls.go:214-238 单轮扫描（bd 2ktp ①）：
/// - 合格 MLKEM768 entry（group 0x11EC，data 1216B = mlkem ek(1184) + x25519
///   pub(32)）**必须在门**：缺席（或位于独立 X25519 之后未被消费）时 第二返回值为
///   `false`，验证层据此 reject→forward（tls.go:233-235）；
/// - 独立 X25519（group 0x001D，32B）**首遇即选中并终止扫描**——其后 entry （含
///   MLKEM768）不再消费（tls.go:224-231 `break // ensure order`）， 故 MLKEM768 必须位于独立 X25519
///   之前（真实 Chrome/btls 形态）；
/// - 重复合格 MLKEM768 → Go `peerPub2 = nil // ensure fail` → 同 reject；
/// - 两者皆合格 → 独立 X25519 优先（Go peerPub），否则取 hybrid 末段 （Go `peerPub = peerPub2`
///   次选，tls.go:236-238）。
///
/// Go `MlkemEcdhe.ECDH(serverPub)` 仅返回 X25519 段（`ecdh.PrivateKey.ECDH`
/// 是纯 X25519），hybrid MLKEM 段在 auth_key 派生中不参与；REALITY 10.0
/// PQC 安全性来自 TLS session key 的 hybrid 派生，而非 auth_key 本身。
///
/// 历史（2ktp 回贴）：t2js 曾以「旧客户端 interop」为由放宽为顺序/重复无关的
/// accept-more（X25519-only 也进 REALITY 认证），与钉定基线的 reject→forward
/// 门不符，已恢复 Go 门禁语义。
fn parse_key_shares(edata: &[u8]) -> (Option<[u8; 32]>, bool) {
    if edata.len() < 2 {
        return (None, false);
    }
    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
    if edata.len() < 2 + list_len {
        return (None, false);
    }
    let mut d = &edata[2..2 + list_len];
    let mut peer_pub: Option<[u8; 32]> = None; // Go peerPub：独立 X25519
    let mut peer_pub2: Option<[u8; 32]> = None; // Go peerPub2：hybrid 末段
    while d.len() >= 4 {
        let group = u16::from_be_bytes([d[0], d[1]]);
        let key_len = u16::from_be_bytes([d[2], d[3]]) as usize;
        if d.len() < 4 + key_len {
            // 畸形 entry：标准 TLS 解析层早该拒掉的 CH，这里硬拒对齐 Go
            // （Go 的 keyShares 由 crypto/tls 解析，到不了带畸形项这一步）
            return (None, false);
        }
        if group == 0x11ec && key_len == 1216 {
            if peer_pub2.is_some() {
                peer_pub2 = None; // Go `ensure fail`：重复 MLKEM768 拒绝
                break;
            }
            // X25519MLKEM768 hybrid：1184B MLKEM ek + 32B X25519 pub（末段）。
            // Go 端 `MlkemEcdhe.ECDH(serverPub)` 只消费 X25519 段。
            let mut k = [0u8; 32];
            k.copy_from_slice(&d[4 + 1184..4 + 1184 + 32]);
            peer_pub2 = Some(k);
        } else if group == 0x001d && key_len == 32 {
            if peer_pub.is_some() {
                // Go `ensure fail`（首遇即 break，正常输入不可达，保 Go 结构）
                peer_pub2 = None;
                break;
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&d[4..4 + 32]);
            peer_pub = Some(k);
            break; // Go `break // ensure order`：其后 entry 不再消费
        }
        d = &d[4 + key_len..];
    }
    // Go 结构：扫描照常选出 peerPub，门在扫描之后判——合格 MLKEM768 缺席
    // （或在独立 X25519 之后未被消费）时第二返回值为 false，验证层据此
    // reject→forward（tls.go:233-235），parse 本身不改变选中结果。
    (peer_pub.or(peer_pub2), peer_pub2.is_some())
}

/// `session_id` 在 handshake_message 中的字节偏移。
///
/// handshake_message 布局：
/// `[type(1)][length(3)][legacy_version(2)][random(32)][sid_len(1)=32][session_id(32)][...]`
/// session_id 起始 = 1 + 3 + 2 + 32 + 1 = 39。
const SESSION_ID_OFFSET_IN_HANDSHAKE: usize = 39;

/// 服务端 REALITY 验证：组合 ECDH + HKDF + AES-GCM 解密 + timestamp/short_id 校验。
///
/// 对应 Go `transport/internet/reality/reality.go::Server` 的 session_id 校验。
/// watfaq-rustls 仅暴露 client 端 REALITY（`compute_session_id`），服务端验证需自行实现。
///
/// # AAD 协议（关键，来自 watfaq `hs.rs` line 770-779）
///
/// client 端 `compute_session_id` 编码时先把 session_id 置全 0，再编码整个 handshake message，
/// 用此 zero-session-id 版本作为 AES-GCM AAD。因此服务端验证时必须取 handshake_message，
/// 把 session_id 字段（偏移 `SESSION_ID_OFFSET_IN_HANDSHAKE`，32 字节）替换为全 0 再解密。
///
/// # 参数
///
/// - `parsed`: [`parse_client_hello`] 的输出。
/// - `server_static_private`: 服务端静态 X25519 私钥（对应 client 配置的 `public_key`）。
/// - `now_unix`: 当前 Unix 时间戳（秒）。
/// - `max_diff`: 允许的 timestamp 偏差秒数（Go 默认 ±12h = 43200）。
/// - `allowed_short_ids`: 允许的 short_id 白名单（每个 8 字节）。
/// - `min_client_ver`/`max_client_ver`：fs0o REALITY 版本门控，字节字典序比较 **解密 payload 前 3
///   字节 ClientVer**（客户端 Xray 版本，client `encode_session_id` 写入 `[0..3)`；Go xtls/reality
///   tls.go:259-267 `copy(hs.c.ClientVer[:], plainText)`。Go 端默认 `MinClientVer=[26,3,27]` 即
///   Xray-core v26.3.27，空切片=不校验）。
pub fn verify_reality_client_hello(
    parsed: &ParsedClientHello<'_>,
    server_static_private: &[u8; 32],
    now_unix: u32,
    max_diff: u32,
    allowed_short_ids: &[[u8; 8]],
    min_client_ver: &[u8],
    max_client_ver: &[u8],
) -> Result<(crate::crypto::SessionPayload, [u8; 32]), RealityError> {
    // 1. 提取 client X25519 公钥：独立 X25519 entry 首选，缺席时取 X25519MLKEM768 hybrid 末段（Go
    //    tls.go:214-238 扫描语义已对齐 parse_key_shares）。 Go 门 tls.go:233-235：合格 MLKEM768
    //    必须在门（peerPub2 == nil → break = reject→forward），X25519-only 的 CH 不进 REALITY
    //    认证（bd 2ktp ①）。
    if !parsed.key_share_mlkem768 {
        return Err(RealityError::NoKeyShareX25519);
    }
    let client_pub = parsed.key_share_x25519.ok_or(RealityError::NoKeyShareX25519)?;

    // 2. 构造 zero-session-id handshake message（AES-GCM AAD） 复用
    //    parsed.handshake_message（record payload，含 handshake type+length header）， 把
    //    session_id 字段替换为全 0，对齐 watfaq client 端编码行为。
    let mut aad = parsed.handshake_message.to_vec();
    let sid_end = SESSION_ID_OFFSET_IN_HANDSHAKE + crate::crypto::SESSION_ID_LEN;
    if aad.len() < sid_end {
        return Err(RealityError::InvalidConnection);
    }
    // 防御性校验：sid_len 字段（偏移 38）必须 == 32
    if aad[SESSION_ID_OFFSET_IN_HANDSHAKE - 1] != crate::crypto::SESSION_ID_LEN as u8 {
        return Err(RealityError::InvalidConnection);
    }
    aad[SESSION_ID_OFFSET_IN_HANDSHAKE..sid_end].fill(0);

    // 3. ECDH(server_priv, client_pub) → auth_key X25519 ECDH 对称：ECDH(server_priv, client_pub)
    //    == ECDH(client_priv, server_pub)， 与 client 端 derive_auth_key(client_priv, server_pub,
    //    ...) 产出相同 auth_key。
    let auth_key = crate::crypto::derive_auth_key(
        server_static_private,
        &client_pub,
        &parsed.random[..crate::crypto::HKDF_SALT_LEN],
    )?;

    // 4. AES-256-GCM 解密 session_id（nonce = random[20..32]）
    let plaintext = crate::crypto::decrypt_session_id(
        &auth_key,
        &parsed.random[crate::crypto::HKDF_SALT_LEN..],
        &parsed.session_id,
        &aad,
    )?;

    // 5. 校验 timestamp 窗口 + short_id 白名单
    let payload =
        crate::crypto::verify_session_payload(&plaintext, now_unix, max_diff, allowed_short_ids)?;

    // 6. ft0g: 版本门控——对齐 Go xtls/reality tls.go:259-267，比较**解密 payload 前 3 字节
    //    ClientVer**（客户端 Xray 版本），而非 ClientHello.legacy_version （TLS1.3 恒
    //    [0x03,0x03]，读它 = min 配置下全客户端被拒 / max 恒过）。 字典序：[major, minor,
    //    patch]；空切片=无限边界（不限制）。
    if !min_client_ver.is_empty() && payload.version.as_slice() < min_client_ver {
        return Err(RealityError::ClientVersionTooOld);
    }
    if !max_client_ver.is_empty() && payload.version.as_slice() > max_client_ver {
        return Err(RealityError::ClientVersionTooNew);
    }
    Ok((payload, auth_key))
}

/// [`server_tls`] 的返回：REALITY 验证成功返回 TLS 连接，失败返回原连接 + 已读 record 供 fallback。
#[allow(clippy::large_enum_variant)] // TLS 连接 vs 原连接 + record 的尺寸差为协议事实
pub enum RealityServerOutcome<C> {
    /// REALITY 验证通过，返回 TLS 连接（rustls 或 btls，见
    /// [`RealityTlsStream`]；可传给 VLESS 入站）。
    ///
    /// `max_useless_records`（bd frxi）：本连接的"连续未推进 record"上限——
    /// 启动期探测值（[`crate::probe::probe_for_key`]），miss 时按配置 fallback
    /// （缺省 Go 默认 32，`reality/common.go:70`）。Go 侧由定制 BoringSSL 在
    /// record 循环消费（`reality/conn.go:830-836`，超限 alert）；btls 路径
    /// 另消费为后握手记录模仿触发条件（bd 26zn，见 [`server_tls_btls`]）。
    Verified { tls: RealityTlsStream<C>, max_useless_records: u32 },
    /// REALITY 验证失败。调用方可拿回 `conn` + `record` 做 [`fallback_to_dest`]。
    Invalid { conn: C, record: Vec<u8>, reason: RealityError },
}

/// bd frxi：server_tls 的启动期探测消费上下文。
///
/// listener 启动时若配置启用探测（[`crate::config::MaxUselessRecordsSetting::Probe`]），
/// 创建 [`crate::probe::ProbeTable`] 并 spawn [`crate::probe::detect_max_useless_records`]，
/// 再把表 + dest + fallback 打包为本结构传给 [`server_tls`]；未启用传 `None`
/// （行为与改动前一致：不查表，喂 Go 默认 32）。
#[derive(Clone)]
pub struct ProbeContext {
    pub table: crate::probe::ProbeTable,
    /// 探测 dest（即 fallback_dest，Go `config.Dest`）。
    pub dest: String,
    /// 查表 miss 时的 fallback 值（Disabled→32 / Probe(n)→n）。
    pub fallback: crate::config::MaxUselessRecordsSetting,
}

impl ProbeContext {
    /// Go `tls.go:411-417` key 推导的 Rust 等价：dest + " " + sni + " " + alpn_id。
    /// alpn_id：无 ALPN → None；首个协议为 "h2" → H2；否则 → Http11。
    fn key_for(&self, server_name: &str, alpn_protocols: &[String]) -> crate::probe::ProbeKey {
        let alpn = match alpn_protocols.first().map(String::as_str) {
            None => crate::probe::AlpnId::None,
            Some("h2") => crate::probe::AlpnId::H2,
            Some(_) => crate::probe::AlpnId::Http11,
        };
        crate::probe::ProbeKey {
            dest: self.dest.clone(),
            server_name: server_name.to_string(),
            alpn,
        }
    }
}

/// 前置验证结果（rustls/btls 两路共享，bd tce2）。
struct VerifiedHandshake {
    /// REALITY auth_key（派生 HMAC 证书用）。
    auth_key: [u8; 32],
    /// 本连接的 maxUselessRecords 消费值（探测命中值或配置 fallback）。
    max_useless_records: u32,
    /// dest 主动发的后握手 type23 记录长度列表（bd 26zn：Go `tls.go:414-416`
    /// `GlobalPostHandshakeRecordsLens.Load(key)` 等价；空 = dest 未主动发
    /// type23 / 未启用探测 / 查表 miss）。非空 = 发送 gate 命中，逐条发送
    /// 字节级等价 mirror（bd z32z，见 [`server_tls_btls`] 处置记录）。
    // 75rv ② 隐性回归:仅 rustls server_tls 路径消费,btls/iOS 等路径 dead_code
    #[allow(dead_code)]
    mirror_record_lens: Vec<u32>,
}

/// REALITY 前置验证（rustls/btls 两路共享语义，bd tce2）：
/// parse → SNI 前置门 → session_id verify → probe 查表。
///
/// `handshake` 是 [`read_client_hello`] 重组出的 handshake message 字节
/// （不含 record 头；跨 record 分片的 ClientHello 已在读取层拼接）。
///
/// Err = REALITY 验证失败（调用方转 [`RealityServerOutcome::Invalid`] 走
/// fallback）；不返回 Err 的约定由各 server_tls* 函数保持。
#[allow(clippy::too_many_arguments)] // Go 装配 API 参数面直译，打包结构属 API 变更
#[allow(
    clippy::disallowed_methods,
    reason = "replay window 判据必须真实挂钟（wire timestamp 与本地 now 比对；mock 钟会破互通）；本函数是 record 级纯函数无 ctx.clock() 注入面 → 待 REALITY 握手面接 Clock 后迁"
)]
fn verify_and_probe(
    handshake: &[u8],
    server_private_key: &[u8; 32],
    allowed_short_ids: &[[u8; 8]],
    max_diff: u32,
    min_client_ver: &[u8],
    max_client_ver: &[u8],
    server_names: &[String],
    probe: Option<&ProbeContext>,
) -> Result<VerifiedHandshake, RealityError> {
    let parsed = parse_handshake(handshake)?;
    // t38j：SNI 白名单前置门。Go xtls/reality tls.go:211 `!config.ServerNames[
    // serverName]` → break（steal-oneself fallback），在 short_id/timestamp
    // 校验之前；精确匹配（map 查找），无 SNI 视为不匹配。
    if !server_names.is_empty() {
        let sni = parsed.server_name.as_deref().unwrap_or("");
        if !server_names.iter().any(|n| n == sni) {
            return Err(RealityError::InvalidServerName(sni.to_string()));
        }
    }

    // F2（bd hg1q）：时钟早于 epoch 时不再静默取 0——0 会以异常时间戳流入
    // auth_sig/重放窗校验，形成难查的隐性握手拒绝。显式报错带原因。
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| RealityError::TlsHandshake(format!("system clock before epoch: {e}")))?
        .as_secs() as u32;
    let (_payload, auth_key) = verify_reality_client_hello(
        &parsed,
        server_private_key,
        now_unix,
        max_diff,
        allowed_short_ids,
        min_client_ver,
        max_client_ver,
    )?;

    // bd frxi：Go tls.go:435-437 Load(GlobalMaxCSSMsgCount) 等价——查表喂值，
    // miss 用配置 fallback（缺省 32）。Go 在握手完成前 sleep(5s) 轮询等探测
    // 结果；Rust 不阻塞握手（探测为启动期后台任务，miss 只损失该连接的
    // 精确值），偏差登记在案。
    let (max_useless_records, mirror_record_lens) = match probe {
        Some(ctx) => {
            let sni = parsed.server_name.as_deref().unwrap_or("");
            let key = ctx.key_for(sni, &parsed.alpn_protocols);
            let tier = crate::probe::probe_for_key(&ctx.table, &key);
            // bd 26zn：Go tls.go:414-416 Load(GlobalPostHandshakeRecordsLens)
            // 等价——miss（探测中/未启用）与空列表同判"不发"。
            let lens = ctx.table.record_lens_for_key(&key).unwrap_or_default();
            (tier.unwrap_or_else(|| ctx.fallback.fallback()), lens)
        },
        None => (crate::config::MaxUselessRecordsSetting::Disabled.fallback(), Vec::new()),
    };
    Ok(VerifiedHandshake { auth_key, max_useless_records, mirror_record_lens })
}

/// REALITY 服务端握手窗（bd 5lmcm）：未认证连接不得无限占用握手 task。
///
/// TLS/h3/quic 家族都已立闸（`tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT` 4s /
/// `QUIC_HANDSHAKE_TIMEOUT` 8s），唯 REALITY 监听路径原来裸等——连上不发或
/// 发一半 ClientHello 的 slowloris 可无限堆积握手 task。这里复用同族 4s 窗，
/// 超时按 [`RealityError::TlsHandshake`] 返回（调用方连接级失败，不污染入站）。
async fn within_handshake_window<T>(
    fut: impl Future<Output = std::io::Result<T>>,
    what: &str,
) -> std::result::Result<T, RealityError> {
    let within = xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT;
    match tokio::time::timeout(within, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(RealityError::TlsHandshake(format!("{what}: {e}"))),
        Err(_) => Err(RealityError::TlsHandshake(format!(
            "{what}: timed out after {within:?} (unauthenticated peer held the handshake task)"
        ))),
    }
}

/// REALITY 服务端握手（rustls 默认路径）。
///
/// 流程：
/// 1. `read_client_hello` 读并重组 ClientHello（handshake message 可跨多条 record）
/// 2. `verify_and_probe` 验证（parse/SNI 门/verify/查表）
/// 3. 成功：[`generate_reality_ed25519_cert`] + [`build_server_config`] + rustls TLS 握手
/// 4. 失败：返回 [`RealityServerOutcome::Invalid`]，调用方决定 fallback
///
/// btls（BoringSSL）opt-in 路径见 [`server_tls_btls`]；两路前置语义共享
/// （`verify_and_probe`），dest fallback / probe 喂值行为一致。
///
/// # 参数
///
/// - `conn`：客户端 TCP 连接
/// - `server_private_key`：服务端 X25519 静态私钥（对应 client 配置的 `public_key`）
/// - `allowed_short_ids`：允许的 short_id 白名单
/// - `max_diff`：允许的 timestamp 偏差秒数（Go 默认 ±12h = 43200）
/// - `min_client_ver`/`max_client_ver`：fs0o REALITY 版本门控；slice 与解密 payload 前 3 字节
///   ClientVer 字典序比较（ft0g 对齐 Go tls.go:259-267）。 空切片=无限边界（不限制）。
/// - `server_names`：SNI 白名单（精确匹配，对齐 Go `xtls/reality` tls.go:211/466
///   `config.ServerNames[serverName]`：无 SNI 或不在白名单 → 前置失败走 steal-oneself
///   fallback）。空切片 = 门禁用（仅测试用低层 API；生产 parse 层已强制非空白名单，Go
///   transport_security.go:94-96 空 serverNames 拒启）。
/// - `probe`：bd frxi 启动期探测消费上下文；`None` = 未启用探测（不查表，
///   `Verified.max_useless_records` 恒为配置 fallback / Go 默认 32）。
///
/// # Errors
///
/// - ClientHello 读取/重组 IO 错误 → [`RealityError::TlsHandshake`]
/// - 证书生成 / ServerConfig 构建失败 → [`RealityError::CertGenerate`]
/// - TLS 握手失败 → [`RealityError::TlsHandshake`]
///
/// 验证失败（parse/verify）**不返回 Err**，而是返回 [`RealityServerOutcome::Invalid`]，
/// 让调用方决定是否 [`fallback_to_dest`]。
#[allow(clippy::too_many_arguments)] // Go reality 握手装配参数集
pub async fn server_tls<C>(
    mut conn: C,
    server_private_key: &[u8; 32],
    allowed_short_ids: &[[u8; 8]],
    max_diff: u32,
    min_client_ver: &[u8],
    max_client_ver: &[u8],
    server_names: &[String],
    probe: Option<&ProbeContext>,
) -> std::result::Result<RealityServerOutcome<C>, RealityError>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (record, handshake) =
        within_handshake_window(read_client_hello(&mut conn), "read ClientHello").await?;
    // bd frxi：探测 key 需 sni + alpn，verify 失败路径（Invalid）不查表——
    // Go 侧消费点在 REALITY 握手成功分支内（tls.go:410-437），fallback 连接
    // 走原样转发，无消费。
    let verified = match verify_and_probe(
        &handshake,
        server_private_key,
        allowed_short_ids,
        max_diff,
        min_client_ver,
        max_client_ver,
        server_names,
        probe,
    ) {
        Ok(v) => v,
        Err(reason) => {
            return Ok(RealityServerOutcome::Invalid { conn, record, reason });
        },
    };

    // 3. 成功分支：生成 REALITY HMAC 证书 + TLS 握手
    // （证书为进程级固定空模板，Go init() 语义，与 SNI 无关）
    let (cert_der, key_der) = generate_reality_ed25519_cert(&verified.auth_key)?;
    let server_config = build_server_config(cert_der, key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let prefixed = PrefixedReader::new(record, conn);
    let tls = within_handshake_window(acceptor.accept(prefixed), "tls accept").await?;
    Ok(RealityServerOutcome::Verified {
        tls: RealityTlsStream::Rustls(tls),
        max_useless_records: verified.max_useless_records,
    })
}

/// dest 后握手记录长度列表探测可用性（Go `GlobalPostHandshakeRecordsLens`
/// 等价物，表在 [`crate::probe::ProbeTable`]，探测入口
/// [`crate::probe::detect_post_handshake_record_lens`]）。
///
/// Go 只在探测到 **dest 主动发的 type 23 记录长度列表非空**时才发 mirror
/// （`record_detect.go:124-139`：列表 = 真实 TLS 连 dest 后 `io.ReadAll`
/// 收到的记录；列表为空则服务端不发，客户端无丢弃逻辑也不受影响）。Rust
/// probe（frxi）早期只有 CCS tier——tier<MaxInt 只证明 dest 对 CCS 有
/// alert 行为，**不是** dest 握手后主动发记录的证据。VPS 生产实测
/// （2026-09-20）：按 tier<MaxInt 即发的保守做法 mirror 会泄漏进客户端
/// VLESS 数据流（REALITY 客户端 TLS 栈把 mirror 当 app data 交付上层，
/// curl 3/3 失败）。现 gate = 记录长度列表非空（`tls.go:414-416` 语义），
/// tier 与 mirror gate 解耦（tier 只喂 `maxUselessRecords` 上限消费）。
/// Rust 侧 gate 命中亦**不发**（bd 26zn 方案 B，见下方处置记录）。
/// REALITY 服务端握手（btls/BoringSSL opt-in 路径，bd tce2）。
///
/// 前置与 [`server_tls`] 完全共享（`verify_and_probe`：ClientHello 预读
/// 判定 / SNI 门 / session_id verify / probe 查表），dest fallback 语义一致
/// （Invalid → 调用方 [`fallback_to_dest`]）；差异仅在握手执行者：
/// BoringSSL server SSL（[`xray_tls::btls_server::accept`]）。
///
/// # bd 26zn：后握手记录模仿（方案 B 处置记录）
///
/// Go reality tls.go:414-424 在探测确认 dest 主动发 type23 记录后，把 dest
/// 的后握手记录逐条重放给 REALITY 客户端（使 REALITY 连接与 dest 直连的
/// 记录序列不可区分）。
///
/// **Rust 侧 mirror 发送体已恢复（bd z32z，字节级等价）**：gate 命中
/// （`mirror_record_lens` 非空）逐条发送 Go 同款 mirror 记录——inner
/// plaintext `[0x17] + 全零`，经 btls 新原语 `SSL_seal_raw_tls13_record`
/// （inner-plaintext 级 seal，不追加 inner type）产出 wire 字节后直写底层
/// 流。历史：26zn 方案 B 曾删发送体（标准 `SSL_write` 恒追加 inner type，
/// 无法构造剥尾空记录；此前保守实现发 48B 零 padding wire 70B，被 REALITY
/// 客户端 TLS 栈当非空 app data 交付上层泄漏进 VLESS 数据流，VPS 生产实测
/// curl 3/3 失败）。字节级等价语义：客户端剥尾解出 type=appData + 空载荷，
/// 被空记录重试路径吞掉（utls conn.go:766-768），对应用层不可见——与 Go
/// tls.go:417-426 逐字节同构。rustls 路径维持不发（Go 也仅 btls 形态等价）。
///
/// # bd b62b5：`mldsa65_seed` 参数
///
/// `Some(seed)`（32 字节服务端 `mldsa65Seed`，Go `Mldsa65Key` 派生源）=
/// ML-DSA-65 变体证书路径：accept 装配变体模板
/// （[`crate::mitm::generate_reality_ed25519_cert_mldsa65_hmac`]，HMAC 尾 +
/// 3309B OID 0.0 占位扩展），握手内经 `MldsaServerHooks` 在 ServerHello
/// 出站捕获后把签名原位写进外发 Certificate 消息（Go
/// handshake_server_tls13.go 同窗口，改写先于 transcript 计入）。
/// `None` = 标准 REALITY 路径，行为与改动前一致（不注册钩子）。rustls
/// acceptor 拿不到 ServerHello，`mldsa65Seed` + 非 btls 组合在配置解析层
/// 拒启，不会走到这里。
///
/// # Errors
///
/// - ClientHello 读取/重组 IO 错误 → [`RealityError::TlsHandshake`]
/// - 证书生成失败 → [`RealityError::CertGenerate`]
/// - mldsa65 签名钩子失败（ServerHello 未捕获 / 落点越界）→
///   [`RealityError::TlsHandshake`]（握手中止，fail-visible）
/// - btls 握手失败 → [`RealityError::TlsHandshake`]
///
/// 验证失败不返回 Err，返回 [`RealityServerOutcome::Invalid`]（同 [`server_tls`]）。
#[cfg(not(target_os = "ios"))]
#[allow(clippy::too_many_arguments)] // Go btls 版装配参数集对称
pub async fn server_tls_btls<C>(
    mut conn: C,
    server_private_key: &[u8; 32],
    allowed_short_ids: &[[u8; 8]],
    max_diff: u32,
    min_client_ver: &[u8],
    max_client_ver: &[u8],
    server_names: &[String],
    probe: Option<&ProbeContext>,
    // `mldsa65Seed`（bd b62b5）：`Some` = ML-DSA-65 变体（Go `Mldsa65Key`）。
    // 由 `MldsaServerHooks` 在握手内签名（ServerHello 捕获窗口）；配置层
    // 保证非 btls acceptor 不会走到这里（rustls + seed 配置期拒启）。
    mldsa65_seed: Option<&[u8]>,
) -> std::result::Result<RealityServerOutcome<C>, RealityError>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (record, handshake) =
        within_handshake_window(read_client_hello(&mut conn), "read ClientHello").await?;
    let verified = match verify_and_probe(
        &handshake,
        server_private_key,
        allowed_short_ids,
        max_diff,
        min_client_ver,
        max_client_ver,
        server_names,
        probe,
    ) {
        Ok(v) => v,
        Err(reason) => {
            return Ok(RealityServerOutcome::Invalid { conn, record, reason });
        },
    };

    // bd b62b5：`mldsa65Seed` 路径换 mldsa65 变体模板（Go `signedCertMldsa65`
    // 等价：HMAC 尾已写、3309B OID 0.0 扩展签名占位全零），并在 SSL 上注册
    // 握手钩子——ServerHello 出站捕获 + Certificate 消息原位签名。无 seed
    // 路径行为与改动前逐字节一致（不注册钩子）。
    let (cert_der, key_der, hooks) = match mldsa65_seed {
        Some(seed) => {
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| RealityError::InvalidMldsa65SeedLen { actual: seed.len() })?;
            let info = generate_reality_ed25519_cert_mldsa65_hmac(&verified.auth_key)?;
            let hooks = Arc::new(MldsaServerHooks {
                auth_key: verified.auth_key,
                client_hello_raw: handshake,
                mldsa65_seed: seed,
                template_pub: info.public_key_raw,
                sig_off: info.ext_value_off,
                server_hello_raw: Mutex::new(None),
            });
            (info.cert_der, info.key_der, Some(hooks as Arc<dyn RealityHooks>))
        },
        None => {
            let (cert_der, key_der) = generate_reality_ed25519_cert(&verified.auth_key)?;
            (cert_der, key_der, None)
        },
    };
    let prefixed = PrefixedReader::new(record, conn);
    let mut tls = within_handshake_window(
        xray_tls::btls_server::accept_with_hooks(prefixed, &cert_der, &key_der, hooks),
        "btls accept",
    )
    .await?;

    // bd z32z：mirror 发送体恢复——字节级等价形态（Go tls.go:417-426 镜像）。
    // 每条 dest 记录长度 L 构造 inner plaintext = [0x17] + (L-22) 个全零，
    // 经 inner-plaintext 级 seal（不追加 inner type）产出 wire 字节后直写
    // 底层流（Go hs.c.write 镜像）。明文剥尾语义 = type appData + 空载荷，
    // 客户端 TLS 栈按空记录吞掉（utls conn.go:766-768）。seal 共享标准
    // write_sequence（NST 等握手后记录自然计入），seq 无需手工对齐。
    // gate 条件 = dest 记录长度列表非空（Go record_detect.go:124-139）。
    if !verified.mirror_record_lens.is_empty() {
        use tokio::io::AsyncWriteExt;
        use xray_tls::btls_reality::seal_post_handshake_raw_record;
        // wire 上界 = 5B 头 + 明文 16385 + tag 16 = 16406；分支内堆分配，
        // gate miss（默认配置）路径零开销。
        let mut wire = vec![0u8; 5 + 16385 + 16];
        let mut inner = vec![0u8; 16385];
        for &record_len in &verified.mirror_record_lens {
            // 票面边界：len<22 / len>16406 非法，skip+log（Go 侧列表来自
            // record_detect 采集的合法 dest 记录，防御上游畸形数据）。
            if !(22..=16406).contains(&record_len) {
                tracing::debug!(
                    record_len,
                    "reality btls: mirror record length out of range, skipped"
                );
                continue;
            }
            // 21 = 头 5 + tag 16；明文 = [0x17] + (L-22) 个全零（后续轮次
            // [1..] 恒零无需重置，inner[0] 每轮覆写）。
            let inner_len = record_len as usize - 21;
            inner[0] = 0x17;
            // seal 是同步 FFI：ssl_ptr 的裸指针借用止于本块，不得跨 await
            //（*mut SSL 非 Send，跨 await 会毒化 tokio::spawn 的 future）。
            let sealed = {
                let ssl_ptr = tls.ssl_ptr();
                match seal_post_handshake_raw_record(ssl_ptr, &inner[..inner_len], &mut wire) {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!(error = e, record_len, "reality btls: mirror seal failed");
                        continue;
                    },
                }
            };
            // 直写底层流（Go hs.c.write 镜像）。写失败即中止（对端断开形态；
            // Go 侧忽略写错误，此处保留可观测性，连接交由后续路径自然失败）。
            if let Err(e) = tls.get_mut().write_all(&wire[..sealed]).await {
                tracing::warn!(error = %e, record_len, "reality btls: mirror write failed");
                break;
            }
        }
    }

    Ok(RealityServerOutcome::Verified {
        tls: RealityTlsStream::Btls(tls),
        max_useless_records: verified.max_useless_records,
    })
}

/// TLS record 最大长度（RFC 5246: 2^14 bytes，防止恶意 OOM）。
const MAX_TLS_RECORD_LEN: usize = 16384;

/// ClientHello handshake message 体长上限 = Go `crypto/tls` `maxHandshake`
/// （65536；协议 24-bit 长度最大 16 MB，Go 握手读取器在服务端收敛到该值）。
const MAX_CLIENT_HELLO_HANDSHAKE_LEN: usize = 65536;

/// 读取 ClientHello 期间允许累计的 wire 字节上限（握手消息上限 + 一条最大
/// record）：有界缓冲，防零长度 handshake record 无限堆积。
const MAX_CLIENT_HELLO_WIRE_LEN: usize = MAX_CLIENT_HELLO_HANDSHAKE_LEN + MAX_TLS_RECORD_LEN + 5;

/// 从流读取一个完整 TLS record（5 字节 header + payload），返回完整 record 字节。
///
/// 翻译自 Go `common/protocol/tls/sniff.go::ReadClientHello` 的 record 读取部分。
/// REALITY 服务端经内部重组读取器消费（handshake message 可跨多条 record）。
pub async fn read_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if length > MAX_TLS_RECORD_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("TLS record length {length} exceeds max {MAX_TLS_RECORD_LEN}"),
        ));
    }
    let mut record = Vec::with_capacity(5 + length);
    record.extend_from_slice(&header);
    record.resize(5 + length, 0);
    reader.read_exact(&mut record[5..]).await?;
    Ok(record)
}

/// 读取并重组 ClientHello：TLS 允许 handshake message 跨多条 handshake record
/// （RFC 8446 §5.1），Go `crypto/tls::readHandshakeBytes` 同样重组。
///
/// 返回 `(record, handshake)`：
/// - `record` = 已读原始 wire 字节（按序，含 record 头）——回灌 TLS 后端； Invalid 时交
///   `fallback_to_dest` 原样转发。末尾 record 中超出 ClientHello 的字节原样保留。
/// - `handshake` = 去掉 record 头的 handshake 消息字节（REALITY AEAD AAD 取其 中完整 ClientHello
///   消息）。
///
/// 首条非 handshake record / 非 ClientHello 时提前返回不完整 `handshake`，由
/// [`parse_handshake`] 判 [`RealityError::InvalidConnection`] 走 fallback——与
/// 改动前「单 record 解析失败即 Invalid」语义一致。声明体长超 Go
/// `maxHandshake`、或 wire 累计超限则显式报错（对齐 Go 拒绝超限握手）。
async fn read_client_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut record = Vec::new();
    let mut handshake = Vec::new();
    let mut needed: Option<usize> = None;
    loop {
        let chunk = read_tls_record(reader).await?;
        if record.len() + chunk.len() > MAX_CLIENT_HELLO_WIRE_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "ClientHello wire exceeds {MAX_CLIENT_HELLO_WIRE_LEN} bytes without a complete handshake message"
                ),
            ));
        }
        record.extend_from_slice(&chunk);
        // 非 handshake record：交 parse 层显式拒绝（fallback 转发已读 wire）。
        if chunk[0] != 0x16 {
            return Ok((record, handshake));
        }
        handshake.extend_from_slice(&chunk[5..]);
        if needed.is_none() {
            // handshake 头本身也可被拆到多条 record：攒够 4 字节再读声明长度。
            if handshake.len() < 4 {
                continue;
            }
            if handshake[0] != 0x01 {
                return Ok((record, handshake));
            }
            let hs_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if hs_len > MAX_CLIENT_HELLO_HANDSHAKE_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "ClientHello handshake length {hs_len} exceeds max {MAX_CLIENT_HELLO_HANDSHAKE_LEN}"
                    ),
                ));
            }
            needed = Some(4 + hs_len);
        }
        let Some(needed_len) = needed else { continue };
        if handshake.len() >= needed_len {
            // 末条 record 可带 ClientHello 之后的字节：wire 保留，AAD 只取消息体。
            handshake.truncate(needed_len);
            return Ok((record, handshake));
        }
    }
}

/// 先返回 `prefix` 字节，耗尽后转发到 `inner` 的 [`AsyncRead`]；写操作直接转发到 `inner`。
///
/// REALITY 服务端读出 ClientHello record 后，rustls 服务端需要完整 TLS 字节流
/// （不能跳过已读的 ClientHello）。[`PrefixedReader`] 把已读 record 重新注入流头，
/// 让 rustls 像读新连接一样处理。写方向不需 prefix（直接写原连接）。
///
/// REALITY 服务端读出 ClientHello record 后，rustls 服务端需要完整 TLS 字节流
/// （不能跳过已读的 ClientHello）。[`PrefixedReader`] 把已读 record 重新注入流头，
/// 让 rustls 像读新连接一样处理。
pub struct PrefixedReader<R> {
    prefix: Vec<u8>,
    prefix_pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    /// 创建：`prefix` 是已读字节（如 ClientHello record），`inner` 是原连接。
    pub fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self { prefix, prefix_pos: 0, inner }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let remaining = self.prefix.len() - self.prefix_pos;
            let n = std::cmp::min(remaining, buf.remaining());
            let filled = buf.initialize_unfilled();
            filled[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
            self.prefix_pos += n;
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for PrefixedReader<R> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// PROXY protocol 编码与 fallback 转发已上移至 `xray_transport::fallback`
//（VLESS/Trojan/REALITY 共用的通用逻辑）。
pub use xray_transport::fallback::{encode_proxy_header, fallback_to_dest};

#[cfg(test)]
mod tests {
    use super::*;

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    #[tokio::test]
    async fn read_tls_record_roundtrip() {
        let mut record = vec![0x16, 0x03, 0x01, 0x00, 0x0a];
        record.extend_from_slice(&[0u8; 10]);
        let mut reader = &record[..];
        let got = read_tls_record(&mut reader).await.unwrap();
        assert_eq!(got, record);
    }

    #[tokio::test]
    async fn read_tls_record_rejects_too_long() {
        let record = [0x16, 0x03, 0x01, 0x4e, 0x20]; // length=20000
        let mut reader = &record[..];
        let err = read_tls_record(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn read_tls_record_eof_on_truncated_header() {
        let record = [0x16, 0x03];
        let mut reader = &record[..];
        let err = read_tls_record(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // ===== GH #504：ClientHello 跨 record 重组 =====

    /// 把 handshake message 分片装成连续 TLS handshake record（type 0x16）。
    fn handshake_records(payloads: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for payload in payloads {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.extend_from_slice(payload);
        }
        out
    }

    fn test_client_hello() -> Vec<u8> {
        build_test_client_hello(&[0x55u8; 32], &[0x77u8; 32], &[0x88u8; 32], Some("example.com"))
    }

    /// 单 record ClientHello 行为不变：wire 原样、handshake = record payload。
    #[tokio::test]
    async fn read_client_hello_single_record_unchanged() {
        let record = test_client_hello();
        let mut reader = &record[..];
        let (wire, handshake) = read_client_hello(&mut reader).await.unwrap();
        assert_eq!(wire, record);
        assert_eq!(handshake, record[5..]);
        assert_eq!(parse_handshake(&handshake).unwrap().session_id, [0x77u8; 32]);
    }

    /// 在 ClientHello 的**每个**边界切成两条 record：重组结果与单 record 逐字节一致。
    #[tokio::test]
    async fn read_client_hello_reassembles_at_every_split() {
        let record = test_client_hello();
        let hs = &record[5..];
        for split in 1..hs.len() {
            let wire = handshake_records(&[&hs[..split], &hs[split..]]);
            let mut reader = &wire[..];
            let (got_wire, got_hs) = read_client_hello(&mut reader).await.unwrap();
            assert_eq!(got_wire, wire, "split {split}: wire must be replayed verbatim");
            assert_eq!(got_hs, hs, "split {split}: handshake message must be reassembled");
            let parsed = parse_handshake(&got_hs).unwrap();
            assert_eq!(parsed.key_share_x25519, Some([0x88u8; 32]), "split {split}");
            assert_eq!(parsed.server_name.as_deref(), Some("example.com"), "split {split}");
        }
    }

    /// 三段分片（header / session_id / key_share 边界附近）同样重组。
    #[tokio::test]
    async fn read_client_hello_reassembles_three_records() {
        let record = test_client_hello();
        let hs = &record[5..];
        for (a, b) in [(1usize, 2usize), (3, 40), (4, 41), (hs.len() / 2, hs.len() - 1)] {
            let wire = handshake_records(&[&hs[..a], &hs[a..b], &hs[b..]]);
            let mut reader = &wire[..];
            let (got_wire, got_hs) = read_client_hello(&mut reader).await.unwrap();
            assert_eq!(got_wire, wire, "split {a}/{b}");
            assert_eq!(got_hs, hs, "split {a}/{b}");
        }
    }

    /// 末条 record 中 ClientHello 之后的字节：wire 保留全部，AAD 只到消息体末尾。
    #[tokio::test]
    async fn read_client_hello_preserves_trailing_bytes() {
        let record = test_client_hello();
        let hs = &record[5..];
        let mut payload = hs.to_vec();
        payload.extend_from_slice(b"trailing-handshake-data");
        let wire = handshake_records(&[&payload]);
        let mut reader = &wire[..];
        let (got_wire, got_hs) = read_client_hello(&mut reader).await.unwrap();
        assert_eq!(got_wire, wire, "wire beyond ClientHello must not be dropped");
        assert_eq!(got_hs, hs, "AAD must stop at the handshake message end");
    }

    /// 首条非 handshake record：返回已读 wire + 不完整 handshake，由 parse 判
    /// Invalid（dest fallback 语义与改动前一致）。
    #[tokio::test]
    async fn read_client_hello_non_handshake_record_falls_back_to_parse_error() {
        let wire = vec![0x17, 0x03, 0x01, 0x00, 0x03, b'a', b'b', b'c'];
        let mut reader = &wire[..];
        let (got_wire, handshake) = read_client_hello(&mut reader).await.unwrap();
        assert_eq!(got_wire, wire);
        assert!(handshake.is_empty());
        assert!(parse_handshake(&handshake).is_err());
    }

    /// 声明握手体长超 Go maxHandshake（65536）→ 显式 InvalidData。
    #[tokio::test]
    async fn read_client_hello_rejects_oversized_declared_handshake() {
        // body len = 0x010001 = 65537
        let wire = handshake_records(&[&[0x01, 0x01, 0x00, 0x01]]);
        let mut reader = &wire[..];
        let err = read_client_hello(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// 零长度 handshake record 无限堆积 → wire 上限显式报错（有界缓冲）。
    #[tokio::test]
    async fn read_client_hello_rejects_unbounded_empty_records() {
        let mut wire = Vec::new();
        for _ in 0..(MAX_CLIENT_HELLO_WIRE_LEN / 5 + 2) {
            wire.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        }
        let mut reader = &wire[..];
        let err = read_client_hello(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// session_id / key_share 跨 record 分片：REALITY AAD 重组后解密验证仍通过
    /// （字节不一致则 GCM tag 必失败）。
    #[tokio::test]
    async fn read_client_hello_fragmented_session_id_verifies() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let short_id = [0xaa; 8];
        let now = 1_700_000_000u32;
        let record =
            build_reality_client_hello(&random, &server_priv, &client_priv, now, &short_id, None);
        let hs = &record[5..];
        // 39 = session_id 起点（handshake header 4 + version 2 + random 32 + sid_len 1）；
        // 40/45 = session_id 内部；len-3 = key_share 尾部。
        for split in [1usize, 40, 45, hs.len() - 3] {
            let wire = handshake_records(&[&hs[..split], &hs[split..]]);
            let mut reader = &wire[..];
            let (_, got_hs) = read_client_hello(&mut reader).await.unwrap();
            let parsed = parse_handshake(&got_hs).unwrap();
            verify_reality_client_hello(&parsed, &server_priv, now, 43200, &[short_id], &[], &[])
                .unwrap_or_else(|e| panic!("split {split}: REALITY verify failed: {e:?}"));
        }
    }

    /// 残缺的分片 ClientHello（声明体长未补齐）不得无限占用握手 task。
    #[tokio::test(start_paused = true)]
    async fn server_tls_incomplete_fragmented_client_hello_hits_timeout() {
        use tokio::io::{AsyncWriteExt, duplex};
        use xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT;

        // 声明体长 16，只给 6 字节 payload。
        let record = handshake_records(&[&[0x01, 0x00, 0x00, 0x10, 0x03, 0x03]]);
        let (mut client, server) = duplex(64);
        client.write_all(&record).await.unwrap();

        let t0 = tokio::time::Instant::now();
        let result =
            server_tls(server, &[0x11u8; 32], &[[0xaa; 8]], 43200, &[], &[], &[], None).await;
        let waited = t0.elapsed();
        drop(client);

        let err = match result {
            Ok(_) => panic!("incomplete ClientHello must not hold the handshake task"),
            Err(e) => e,
        };
        assert!(matches!(err, RealityError::TlsHandshake(_)), "got {err:?}");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(waited >= TLS_HANDSHAKE_TIMEOUT, "gate fired too early: {waited:?}");
    }

    /// 跨 record 分片 ClientHello 的真实握手 loopback：客户端（uTLS/btls 指纹）
    /// → 代理把首条 ClientHello record 在 `split_at` 处拆成两条 handshake record
    /// → 服务端（rustls 或 btls 同一共享重组路径）。
    async fn fragmented_client_hello_loopback(
        split_at: usize,
        use_btls: bool,
        mldsa65_seed: Option<[u8; 32]>,
    ) -> (
        Result<
            Result<
                crate::client::RealityTlsStream<xray_transport::connection::DuplexConnection>,
                RealityError,
            >,
            tokio::time::error::Elapsed,
        >,
        Result<RealityServerOutcome<tokio::io::DuplexStream>, RealityError>,
    ) {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];
        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        let mut proto = ProtoConfig {
            fingerprint: "chrome".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        // bd b62b5：服务端配 mldsa65Seed 时客户端配对应 mldsa65Verify
        // （1952B 公钥；对齐 Go 客户端配置面）。
        let mldsa65_verify =
            mldsa65_seed.map(|seed| crate::crypto::derive_mldsa65_pubkey(&seed).unwrap());
        if let Some(verify) = &mldsa65_verify {
            proto.mldsa65_verify = verify.clone();
        }
        let reality_config = RealityConfig::from_proto(&proto).unwrap();
        let state = UConnState::new(reality_config).unwrap();

        let (client, mut proxy_client) = duplex(65536);
        let (mut proxy_server, server) = duplex(65536);

        #[allow(clippy::disallowed_methods, reason = "测试：ClientHello 分片代理任务")]
        tokio::spawn(async move {
            let mut header = [0u8; 5];
            proxy_client.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut payload = vec![0u8; len];
            proxy_client.read_exact(&mut payload).await.unwrap();
            let split = split_at.clamp(1, payload.len().saturating_sub(1));
            for part in [&payload[..split], &payload[split..]] {
                let mut record = header.to_vec();
                record[3..5].copy_from_slice(&(part.len() as u16).to_be_bytes());
                record.extend_from_slice(part);
                proxy_server.write_all(&record).await.unwrap();
            }
            let _ = tokio::io::copy_bidirectional(&mut proxy_client, &mut proxy_server).await;
        });

        let names = ["example.com".to_string()];
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            if use_btls {
                server_tls_btls(
                    server,
                    &server_priv_array,
                    &[short_id],
                    43200,
                    &[],
                    &[],
                    &names,
                    None,
                    mldsa65_seed.as_ref().map(|s| &s[..]),
                )
                .await
            } else {
                server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &names, None)
                    .await
            }
        });

        let client = xray_transport::connection::DuplexConnection::new(client);
        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();
        (client_result, server_result)
    }

    /// rustls 路径：分片 ClientHello 仍完成 REALITY 验证 + full TLS 握手。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_handshake_succeeds_with_fragmented_client_hello() {
        use xray_transport::connection::Connection as _;

        for split_at in [1usize, 40] {
            let (client_result, server_result) =
                fragmented_client_hello_loopback(split_at, false, None).await;
            match server_result {
                Ok(RealityServerOutcome::Verified { tls, .. }) => {
                    // bd lqvkk：服务端 rustls 读窗 64KiB（serve_reality_vless 写 options）
                    assert_eq!(tls.readbuf_size(), 64 * 1024, "服务端 rustls 读窗必须 64KiB");
                },
                Ok(_) => panic!("split {split_at}: server returned Invalid"),
                Err(e) => panic!("split {split_at}: server error: {e:?}"),
            }
            match client_result {
                Ok(Ok(stream)) => {
                    // bd lqvkk：客户端 chrome 指纹走 btls（单 record 16KiB），
                    // RealityConnection 转发同一读窗。
                    assert_eq!(
                        stream.tls_readbuf_size(),
                        16 * 1024,
                        "客户端 btls 读窗必须 16KiB（不转发则 0）"
                    );
                    let wrapped = crate::register::RealityConnection::new(stream);
                    assert_eq!(
                        wrapped.tls_readbuf_size(),
                        16 * 1024,
                        "RealityConnection 必须转发读窗"
                    );
                },
                Ok(Err(e)) => panic!("split {split_at}: client u_client failed: {e:?}"),
                Err(_) => panic!("split {split_at}: client handshake timeout"),
            }
        }
    }

    /// bd b62b5 端到端：btls 服务端 `mldsa65Seed` 路径 ↔ btls REALITY 客户端
    /// `mldsa65Verify` 验签。覆盖真实 BoringSSL 窗口——ServerHello 出站捕获
    /// （`ssl_reality_server_hello_out_maybe`）+ Certificate 消息原位签名
    /// （`ssl_reality_rewrite_maybe` 服务端 Certificate 放行）+ 客户端扩展
    /// 验签（cm97）。签名/验签任一侧失配都会让本测试红。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_btls_mldsa65_loopback_signs_and_client_verifies() {
        let (client_result, server_result) =
            fragmented_client_hello_loopback(40, true, Some([0x07u8; 32])).await;
        match server_result {
            Ok(RealityServerOutcome::Verified { tls, .. }) => {
                assert!(matches!(tls, RealityTlsStream::Btls(_)));
                // bd lqvkk：btls 服务端 SSL_read 单 record ⇒ 16KiB 读窗
                assert_eq!(tls.readbuf_size(), 16 * 1024, "服务端 btls 读窗必须 16KiB");
            },
            Ok(_) => panic!("server returned Invalid (mldsa65 signing hook must not fail)"),
            Err(e) => panic!("server error: {e:?}"),
        }
        match client_result {
            Ok(Ok(_)) => {},
            Ok(Err(e)) => {
                panic!("client u_client failed (mldsa65 verify rejected the server): {e:?}")
            },
            Err(_) => panic!("client handshake timeout"),
        }
    }

    /// 合成外发 Certificate 消息（leaf + 空 extensions；BoringSSL 编码形态）。
    fn build_certificate_message(leaf_der: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(CERTIFICATE_MSG_LEAF_START + leaf_der.len() + 2);
        msg.push(11); // handshake type = Certificate
        let body_len = 1 + 3 + 3 + leaf_der.len() + 2;
        msg.extend_from_slice(&(body_len as u32).to_be_bytes()[1..]);
        msg.push(0); // certificate_request_context length（服务端恒 0）
        let list_len = 3 + leaf_der.len() + 2;
        msg.extend_from_slice(&(list_len as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&(leaf_der.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(leaf_der);
        msg.extend_from_slice(&[0, 0]); // extensions length = 0
        msg
    }

    /// bd b62b5 钩子契约：ServerHello 捕获后 Certificate 消息原位写入的
    /// 签名 == 离线契约函数（`generate_reality_ed25519_cert_mldsa65`）产出；
    /// 非 Certificate 消息透传；ServerHello 未捕获时 Err（fail-visible）。
    #[test]
    fn mldsa_server_hooks_sign_certificate_message_in_place() {
        let auth_key = [0x42u8; 32];
        let seed = [0x07u8; 32];
        let ch = vec![0x11u8; 256];
        let sh = vec![0x22u8; 90];

        let info = crate::mitm::generate_reality_ed25519_cert_mldsa65_hmac(&auth_key).unwrap();
        let hooks = MldsaServerHooks {
            auth_key,
            client_hello_raw: ch.clone(),
            mldsa65_seed: seed,
            template_pub: info.public_key_raw,
            sig_off: info.ext_value_off,
            server_hello_raw: Mutex::new(None),
        };

        // ServerHello 未捕获 → Err（握手中止，不得静默发出未签名证书）
        let mut msg = build_certificate_message(&info.cert_der);
        assert!(
            hooks.rewrite_client_hello_msg(std::ptr::null_mut(), &mut msg).is_err(),
            "missing ServerHello capture must fail the hook"
        );

        hooks.on_server_hello(&sh).unwrap();
        let mut msg = build_certificate_message(&info.cert_der);
        hooks.rewrite_client_hello_msg(std::ptr::null_mut(), &mut msg).unwrap();

        // 原位签名结果 == 离线全链契约函数（同一 (auth_key, pub, CH, SH, seed)）
        let (expected_cert, _) =
            crate::mitm::generate_reality_ed25519_cert_mldsa65(&auth_key, &ch, &sh, &seed).unwrap();
        let leaf_end = CERTIFICATE_MSG_LEAF_START + expected_cert.len();
        assert_eq!(&msg[CERTIFICATE_MSG_LEAF_START..leaf_end], &expected_cert[..]);

        // 客户端视角重验（cm97 验签函数）：扩展签名必须通过
        let (off, len) = crate::util::find_oid_0_0_extension(&expected_cert).unwrap();
        let ext_sig = &expected_cert[off..off + len];
        let digest =
            crate::crypto::hmac_reality_message(&auth_key, &info.public_key_raw, &ch, &sh).unwrap();
        let pubkey = crate::crypto::derive_mldsa65_pubkey(&seed).unwrap();
        assert!(crate::crypto::verify_mldsa65_signature(&pubkey, &digest, ext_sig).unwrap());

        // 非 Certificate 消息（EncryptedExtensions 形态）透传不改动
        let mut ee = vec![8u8, 0, 0, 1, 0];
        hooks.rewrite_client_hello_msg(std::ptr::null_mut(), &mut ee).unwrap();
        assert_eq!(ee, vec![8u8, 0, 0, 1, 0]);

        // 篡改 ServerHello（模拟对端上下文失配）→ 重算签名不同 → 客户端验签必败
        let hooks2 = MldsaServerHooks {
            auth_key,
            client_hello_raw: ch,
            mldsa65_seed: seed,
            template_pub: info.public_key_raw,
            sig_off: info.ext_value_off,
            server_hello_raw: Mutex::new(None),
        };
        hooks2.on_server_hello(&[0x23u8; 90]).unwrap();
        let mut msg2 = build_certificate_message(&info.cert_der);
        hooks2.rewrite_client_hello_msg(std::ptr::null_mut(), &mut msg2).unwrap();
        assert_ne!(&msg[CERTIFICATE_MSG_LEAF_START..leaf_end], &msg2[11..leaf_end]);
    }

    /// btls 路径走同一共享重组：分片 ClientHello 仍完成 REALITY 验证 + full 握手。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_btls_handshake_succeeds_with_fragmented_client_hello() {
        let (client_result, server_result) = fragmented_client_hello_loopback(40, true, None).await;
        match server_result {
            Ok(RealityServerOutcome::Verified { tls, .. }) => {
                assert!(matches!(tls, RealityTlsStream::Btls(_)));
            },
            Ok(_) => panic!("server returned Invalid"),
            Err(e) => panic!("server error: {e:?}"),
        }
        match client_result {
            Ok(Ok(_)) => {},
            Ok(Err(e)) => panic!("client u_client failed: {e:?}"),
            Err(_) => panic!("client handshake timeout"),
        }
    }

    #[tokio::test]
    async fn prefixed_reader_drains_prefix_then_inner() {
        use tokio::io::AsyncReadExt;
        let prefix = b"hello".to_vec();
        let inner = b" world";
        let mut reader = PrefixedReader::new(prefix, &inner[..]);
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello world");
    }

    #[tokio::test]
    async fn prefixed_reader_empty_prefix_forwards_inner() {
        use tokio::io::AsyncReadExt;
        let mut reader = PrefixedReader::new(Vec::new(), &b"data"[..]);
        let mut buf = [0u8; 4];
        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"data");
    }

    #[tokio::test]
    async fn prefixed_reader_partial_reads() {
        use tokio::io::AsyncReadExt;
        let prefix = b"abcdef".to_vec();
        let inner = b"XYZ";
        let mut reader = PrefixedReader::new(prefix, &inner[..]);
        let mut buf = [0u8; 2];
        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ab");
        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"cd");
        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ef");
        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"XY");
        let mut one = [0u8; 1];
        reader.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"Z");
    }
    /// 构造最小 TLS 1.3 ClientHello record（测试用，含 session_id + key_share + 可选 SNI）。
    fn build_test_client_hello(
        random: &[u8; 32],
        session_id: &[u8; 32],
        key_share_x25519: &[u8; 32],
        sni: Option<&str>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(random);
        body.push(32); // session_id_len
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites: TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[1, 0]); // compression_methods: null

        let mut exts = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            sni_ext.push(0); // host_name type
            sni_ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(nb);
            exts.extend_from_slice(&[0x00, 0x00]); // server_name
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        let mut ks_ext = Vec::new();
        ks_ext.extend_from_slice(&((2 + 2 + 32) as u16).to_be_bytes());
        ks_ext.extend_from_slice(&[0x00, 0x1d]); // x25519
        ks_ext.extend_from_slice(&[0x00, 0x20]); // key_len=32
        ks_ext.extend_from_slice(key_share_x25519);
        exts.extend_from_slice(&[0x00, 0x33]); // key_share
        exts.extend_from_slice(&(ks_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_ext);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        // handshake header
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push((blen >> 16) as u8);
        hs.push((blen >> 8) as u8);
        hs.push(blen as u8);
        hs.extend_from_slice(&body);

        // record header
        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // legacy record version
        let hl = hs.len();
        record.push((hl >> 8) as u8);
        record.push(hl as u8);
        record.extend_from_slice(&hs);
        record
    }

    /// 构造最小 TLS 1.3 ClientHello record（测试用，含 session_id + key_share + 可选 SNI）。
    /// `legacy_version` 可定制——fs0o 测试用。
    fn build_test_client_hello_with_legacy_version(
        random: &[u8; 32],
        session_id: &[u8; 32],
        key_share_x25519: &[u8; 32],
        sni: Option<&str>,
        legacy_version: &[u8; 2],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(legacy_version);
        body.extend_from_slice(random);
        body.push(32);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);

        let mut exts = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            sni_ext.push(0);
            sni_ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(nb);
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        let mut ks_ext = Vec::new();
        ks_ext.extend_from_slice(&((2 + 2 + 32) as u16).to_be_bytes());
        ks_ext.extend_from_slice(&[0x00, 0x1d]);
        ks_ext.extend_from_slice(&[0x00, 0x20]);
        ks_ext.extend_from_slice(key_share_x25519);
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&(ks_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_ext);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let blen = body.len();
        hs.push((blen >> 16) as u8);
        hs.push((blen >> 8) as u8);
        hs.push(blen as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        let hl = hs.len();
        record.push((hl >> 8) as u8);
        record.push(hl as u8);
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn parse_client_hello_valid_full() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let key_share = [0x88u8; 32];
        let record = build_test_client_hello(&random, &session_id, &key_share, Some("example.com"));
        let parsed = parse_client_hello(&record).unwrap();
        assert_eq!(parsed.random, random);
        assert_eq!(parsed.session_id, session_id);
        assert_eq!(parsed.key_share_x25519, Some(key_share));
        assert_eq!(parsed.server_name.as_deref(), Some("example.com"));
        // handshake_message 应非空且指向 record 内部
        assert!(!parsed.handshake_message.is_empty());
    }

    #[test]
    fn parse_client_hello_no_sni() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let key_share = [0x88u8; 32];
        let record = build_test_client_hello(&random, &session_id, &key_share, None);
        let parsed = parse_client_hello(&record).unwrap();
        assert!(parsed.server_name.is_none());
        assert_eq!(parsed.key_share_x25519, Some(key_share));
    }

    #[test]
    fn parse_client_hello_too_short() {
        assert!(matches!(
            parse_client_hello(&[0u8; 3]).unwrap_err(),
            RealityError::InvalidConnection
        ));
    }

    #[test]
    fn parse_client_hello_not_handshake_record() {
        let mut record = vec![0u8; 10];
        record[0] = 0x17; // ApplicationData
        assert!(parse_client_hello(&record).is_err());
    }

    #[test]
    fn parse_client_hello_wrong_handshake_type() {
        let random = [0u8; 32];
        let session_id = [0u8; 32];
        let key_share = [0u8; 32];
        let mut record = build_test_client_hello(&random, &session_id, &key_share, None);
        record[5] = 0x02; // 改 handshake type 为 ServerHello
        assert!(parse_client_hello(&record).is_err());
    }

    #[test]
    fn parse_client_hello_session_id_not_32() {
        // 构造 session_id_len=0 的 ClientHello（非 REALITY 客户端）
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len=0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&[0x00, 0x00]); // extensions_len=0

        let mut hs = vec![0x01];
        let blen = body.len();
        hs.push((blen >> 16) as u8);
        hs.push((blen >> 8) as u8);
        hs.push(blen as u8);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        let hl = hs.len();
        record.push((hl >> 8) as u8);
        record.push(hl as u8);
        record.extend_from_slice(&hs);

        assert!(matches!(
            parse_client_hello(&record).unwrap_err(),
            RealityError::InvalidConnection
        ));
    }

    /// tvky (REALITY 10.0)：X25519MLKEM768 hybrid key_share entry（group=0x4588，
    /// 1216B = 1184B ML-KEM ek + 32B X25519 pub）→ parse 出末尾 X25519 段。
    fn build_test_client_hello_hybrid_key_share(
        random: &[u8; 32],
        session_id: &[u8; 32],
        mlkem_ek: &[u8; 1184],
        x25519_pub_tail: &[u8; 32],
        sni: Option<&str>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(random);
        body.push(32);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);

        let mut exts = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            sni_ext.push(0);
            sni_ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(nb);
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        // X25519MLKEM768 hybrid key share entry（group 0x11EC = 十进制 4588）
        let mut ks_ext = Vec::new();
        ks_ext.extend_from_slice(&((2 + 2 + 1216) as u16).to_be_bytes());
        ks_ext.extend_from_slice(&[0x11, 0xEC]); // X25519MLKEM768 = 0x11EC
        ks_ext.extend_from_slice(&[0x04, 0xC0]); // key_len = 1216
        ks_ext.extend_from_slice(mlkem_ek);
        ks_ext.extend_from_slice(x25519_pub_tail);
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&(ks_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_ext);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let blen = body.len();
        hs.push((blen >> 16) as u8);
        hs.push((blen >> 8) as u8);
        hs.push(blen as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        let hl = hs.len();
        record.push((hl >> 8) as u8);
        record.push(hl as u8);
        record.extend_from_slice(&hs);
        record
    }

    /// tvky：hybrid key_share 解析——确认从 1216B 末尾 32B 取出 X25519 公钥。
    #[test]
    fn parse_client_hello_x25519mlkem768_hybrid_key_share() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        // 模拟 ML-KEM-768 encapsulation key（1184B，任意值）
        let mlkem_ek = [0xAAu8; 1184];
        let x25519_pub_tail = [0xBBu8; 32]; // hybrid entry 末尾 X25519 公钥
        let record = build_test_client_hello_hybrid_key_share(
            &random,
            &session_id,
            &mlkem_ek,
            &x25519_pub_tail,
            Some("example.com"),
        );
        let parsed = parse_client_hello(&record).unwrap();
        // 关键断言：parse 出末尾 32B 而非 MLKEM 段前 32B
        assert_eq!(parsed.key_share_x25519, Some(x25519_pub_tail));
        assert_eq!(parsed.random, random);
        assert_eq!(parsed.session_id, session_id);
        assert_eq!(parsed.server_name.as_deref(), Some("example.com"));
    }

    /// 构造完整 REALITY ClientHello record（含真实加密 session_id），测试 verify 用。
    ///
    /// 流程对齐 watfaq client `compute_session_id`：session_id=0 编码拿 AAD →
    /// derive_auth_key → encrypt_session_id → 用密文 session_id 重新编码。
    fn build_reality_client_hello(
        random: &[u8; 32],
        server_static_private: &[u8; 32],
        client_private: &[u8; 32],
        timestamp: u32,
        short_id: &[u8; 8],
        sni: Option<&str>,
    ) -> Vec<u8> {
        build_reality_client_hello_with_version(
            random,
            server_static_private,
            client_private,
            [1, 8, 1], // version（对齐 watfaq 默认）
            timestamp,
            short_id,
            sni,
        )
    }

    /// [`build_reality_client_hello`] 的 ClientVer 定制版（ft0g 版本门控测试用）。
    ///
    /// sb6g：key_share 用 X25519MLKEM768 hybrid entry（真实 Chrome/btls 形态，
    /// Go tls.go:233-235 要求 MLKEM768 存在才进 REALITY 验证）——纯 X25519
    /// 单 share 的 ClientHello 会被服务端 reject→forward。
    fn build_reality_client_hello_with_version(
        random: &[u8; 32],
        server_static_private: &[u8; 32],
        client_private: &[u8; 32],
        version: [u8; 3],
        timestamp: u32,
        short_id: &[u8; 8],
        sni: Option<&str>,
    ) -> Vec<u8> {
        use x25519_dalek::{PublicKey, StaticSecret};

        use crate::crypto::{derive_auth_key, encrypt_session_id};

        let client_secret = StaticSecret::from(*client_private);
        let client_pub = PublicKey::from(&client_secret);
        let server_pub = PublicKey::from(&StaticSecret::from(*server_static_private));
        let mlkem_ek_placeholder = [0xAAu8; 1184];

        // 1. 构造 session_id=0 的 hybrid ClientHello（拿 AAD = handshake_message）
        let zero_sid = [0u8; 32];
        let record_zero = build_test_client_hello_hybrid_key_share(
            random,
            &zero_sid,
            &mlkem_ek_placeholder,
            client_pub.as_bytes(),
            sni,
        );
        let parsed_zero = parse_client_hello(&record_zero).unwrap();

        // 2. derive auth_key（client 视角：client_priv + server_pub）
        let auth_key =
            derive_auth_key(client_private, server_pub.as_bytes(), &random[..20]).unwrap();

        // 3. 构造 plaintext[16] = [version(3)|reserved(1)|timestamp(4 BE)|short_id(8)]
        let mut plaintext = [0u8; 16];
        plaintext[0..3].copy_from_slice(&version);
        plaintext[3] = 0; // reserved
        plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
        plaintext[8..16].copy_from_slice(short_id);

        // 4. encrypt session_id[:16] → 密文 32 字节
        let mut sid = [0u8; 32];
        sid[..16].copy_from_slice(&plaintext);
        encrypt_session_id(&auth_key, &random[20..32], &mut sid, parsed_zero.handshake_message)
            .unwrap();

        // 5. 构造最终 ClientHello（session_id = 密文）
        build_test_client_hello_hybrid_key_share(
            random,
            &sid,
            &mlkem_ek_placeholder,
            client_pub.as_bytes(),
            sni,
        )
    }

    #[test]
    fn verify_reality_client_hello_ok() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = 1_700_000_000u32;
        let short_id = [0xaa; 8];

        let record = build_reality_client_hello(
            &random,
            &server_priv,
            &client_priv,
            now,
            &short_id,
            Some("example.com"),
        );
        let parsed = parse_client_hello(&record).unwrap();
        let (payload, _auth_key) =
            verify_reality_client_hello(&parsed, &server_priv, now, 43200, &[short_id], &[], &[])
                .unwrap();
        assert_eq!(payload.timestamp, now);
        assert_eq!(payload.short_id, short_id);
        assert_eq!(payload.version, [1, 8, 1]);
    }

    /// tvky：X25519MLKEM768 hybrid ClientHello 走完整 verify 路径——auth_key
    /// 仅从 hybrid entry 末尾 X25519 段派生（与 Go `MlkemEcdhe.ECDH(serverPub)`
    /// 语义一致），AES-GCM 解密成功 → payload 校验通过。
    #[test]
    fn verify_reality_client_hello_x25519mlkem768_hybrid_ok() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = 1_700_000_000u32;
        let short_id = [0xaa; 8];

        // sb6g 后 build_reality_client_hello 产 hybrid（0x11EC）key_share CH
        let record = build_reality_client_hello(
            &random,
            &server_priv,
            &client_priv,
            now,
            &short_id,
            Some("example.com"),
        );
        let parsed = parse_client_hello(&record).unwrap();
        // 关键断言：hybrid entry 解析出末尾 X25519 公钥 + MLKEM768 检测命中
        assert!(parsed.key_share_x25519.is_some());
        assert!(parsed.key_share_mlkem768, "hybrid entry must set key_share_mlkem768");
        let (payload, auth_key) =
            verify_reality_client_hello(&parsed, &server_priv, now, 43200, &[short_id], &[], &[])
                .unwrap();
        assert_eq!(payload.timestamp, now);
        assert_eq!(payload.short_id, short_id);
        // auth_key 与纯 X25519 路径派生一致（hybrid 仅扩展 transport layer，
        // auth_key 仍走 X25519-only ECDH，与 Go MlkemEcdhe.ECDH 对齐）
        assert_eq!(auth_key.len(), 32);
        assert!(auth_key.iter().any(|&b| b != 0));
    }

    #[test]
    fn verify_reality_client_hello_no_key_share() {
        // 构造无 key_share 的 ClientHello（extensions_len=0）
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&random);
        body.push(32);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&[0x00, 0x00]);

        let mut hs = vec![0x01];
        let blen = body.len();
        hs.push((blen >> 16) as u8);
        hs.push((blen >> 8) as u8);
        hs.push(blen as u8);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        let hl = hs.len();
        record.push((hl >> 8) as u8);
        record.push(hl as u8);
        record.extend_from_slice(&hs);

        let parsed = parse_client_hello(&record).unwrap();
        assert!(parsed.key_share_x25519.is_none());
        let err =
            verify_reality_client_hello(&parsed, &[0u8; 32], 0, 0, &[], &[], &[]).unwrap_err();
        assert!(matches!(err, RealityError::NoKeyShareX25519));
    }

    // ===== 2ktp ①：key_share 选择语义（Go tls.go:214-238 单轮扫描 + MLKEM768 在门）=====

    /// 构造任意 key_share entries 的 ClientHello record（sb6g 测试专用）。
    /// entries 按 wire 顺序编码进单一 key_share extension。
    fn build_test_client_hello_with_key_share_entries(
        random: &[u8; 32],
        session_id: &[u8; 32],
        entries: &[(u16, Vec<u8>)],
        sni: Option<&str>,
    ) -> Vec<u8> {
        let mut ks_list = Vec::new();
        for (group, key) in entries {
            ks_list.extend_from_slice(&group.to_be_bytes());
            ks_list.extend_from_slice(&(key.len() as u16).to_be_bytes());
            ks_list.extend_from_slice(key);
        }
        let mut ks_ext = Vec::with_capacity(2 + ks_list.len());
        ks_ext.extend_from_slice(&(ks_list.len() as u16).to_be_bytes());
        ks_ext.extend_from_slice(&ks_list);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(random);
        body.push(32);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);

        let mut exts = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            sni_ext.push(0);
            sni_ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(nb);
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&(ks_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_ext);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let blen = body.len();
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        let hl = hs.len();
        record.extend_from_slice(&[(hl >> 8) as u8, hl as u8]);
        record.extend_from_slice(&hs);
        record
    }

    /// 2ktp ①：纯 X25519 单 share（无 MLKEM768）——Go tls.go:233-235 门：
    /// `peerPub2 == nil → break` = reject→forward，不进 REALITY 认证。
    #[test]
    fn verify_reality_client_hello_pure_x25519_rejected_no_mlkem() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x001d, vec![0x88u8; 32])],
            Some("example.com"),
        );
        let parsed = parse_client_hello(&record).unwrap();
        assert!(parsed.key_share_x25519.is_some());
        assert!(!parsed.key_share_mlkem768);
        let err =
            verify_reality_client_hello(&parsed, &[0u8; 32], 0, 0, &[], &[], &[]).unwrap_err();
        assert!(
            matches!(err, RealityError::NoKeyShareX25519),
            "X25519-only must be rejected at keyshare gate, got {err:?}"
        );
    }

    /// Chrome 双 share 形态 [X25519MLKEM768, X25519]（MLKEM 在前）：独立
    /// X25519 entry 优先（Go peerPub），MLKEM 检测命中。
    #[test]
    fn parse_client_hello_dual_share_mlkem_then_x25519() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let x_pub = [0xBBu8; 32];
        let mut hybrid = vec![0xAAu8; 1216];
        hybrid[1184..].copy_from_slice(&x_pub);
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x11ec, hybrid), (0x001d, vec![0xCCu8; 32])],
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        // 独立 X25519 entry 优先（Go `peerPub = keyShare.data; break`）
        assert_eq!(parsed.key_share_x25519, Some([0xCCu8; 32]));
        assert!(parsed.key_share_mlkem768);
    }

    /// MLKEM-only 单 entry（无独立 X25519）：取 hybrid 末段
    /// （Go `if peerPub == nil { peerPub = peerPub2 }` 次选）。
    #[test]
    fn parse_client_hello_hybrid_only_uses_mlkem_tail() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let x_pub = [0xBBu8; 32];
        let mut hybrid = vec![0xAAu8; 1216];
        hybrid[1184..].copy_from_slice(&x_pub);
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x11ec, hybrid)],
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        assert_eq!(parsed.key_share_x25519, Some(x_pub));
        assert!(parsed.key_share_mlkem768);
    }

    /// 顺序颠倒 [X25519, X25519MLKEM768]：Go tls.go:224-231 独立 X25519 首遇
    /// 即 break——其后 entry（含 MLKEM768）不再消费，peerPub2 恒 nil →
    /// reject→forward（2ktp ① 对齐：X25519 选中但 mlkem 门不过）。
    #[test]
    fn parse_client_hello_x25519_before_mlkem_mlkem_not_consumed() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x001d, vec![0xCCu8; 32]), (0x11ec, vec![0xAAu8; 1216])],
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        // X25519 首遇选中并终止扫描 → MLKEM768 entry 未被消费
        assert_eq!(parsed.key_share_x25519, Some([0xCCu8; 32]));
        assert!(!parsed.key_share_mlkem768);
    }

    /// 重复合格 MLKEM entry：Go tls.go:225-229 `peerPub2 = nil // ensure fail`
    /// → 无合格 MLKEM768 → reject→forward（2ktp ① 对齐）。
    #[test]
    fn parse_client_hello_duplicate_mlkem_rejected() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x11ec, vec![0xAAu8; 1216]), (0x11ec, vec![0xABu8; 1216])],
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        // Go `ensure fail`：重复 MLKEM768 → peerPub2 置空 → 整体拒绝
        assert_eq!(parsed.key_share_x25519, None);
        assert!(!parsed.key_share_mlkem768);
    }

    /// server_tls e2e：纯 X25519 单 share CH 被键 share 门拒（Go tls.go:233-235
    /// `peerPub2 == nil → break`）→ `Invalid`（调用方拿回 conn+record 走
    /// `fallback_to_dest`），reason = NoKeyShareX25519（2ktp ① 回贴 Go 门禁）。
    #[tokio::test]
    async fn server_tls_pure_x25519_ch_invalid_for_fallback() {
        use tokio::io::{AsyncWriteExt, duplex};

        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x001d, vec![0x88u8; 32])],
            Some("example.com"),
        );

        let (client, server) = duplex(65536);
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &[0x11u8; 32], &[[0xaa; 8]], 43200, &[], &[], &[], None).await
        });

        let mut client = client;
        client.write_all(&record).await.unwrap();
        drop(client); // 半关闭：让 server 侧读完 record 后完成 verify

        match server_task.await.unwrap() {
            Ok(RealityServerOutcome::Invalid { reason, .. }) => {
                assert!(
                    matches!(reason, RealityError::NoKeyShareX25519),
                    "expected NoKeyShareX25519, got {reason:?}"
                );
            },
            Ok(RealityServerOutcome::Verified { .. }) => {
                panic!("expected Invalid outcome, got Verified")
            },
            Err(e) => panic!("expected Invalid outcome, got server error: {e:?}"),
        }
    }

    #[test]
    fn verify_reality_client_hello_wrong_server_key() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = 1_700_000_000u32;
        let short_id = [0xaa; 8];

        let record =
            build_reality_client_hello(&random, &server_priv, &client_priv, now, &short_id, None);
        let parsed = parse_client_hello(&record).unwrap();
        // 用错误的 server key 验证 → AES-GCM 解密失败
        let wrong_priv = [0x99u8; 32];
        let err =
            verify_reality_client_hello(&parsed, &wrong_priv, now, 43200, &[short_id], &[], &[])
                .unwrap_err();
        assert!(matches!(err, RealityError::SessionIdDecryptFailed));
    }

    #[test]
    fn verify_reality_client_hello_timestamp_out_of_window() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let client_time = 1_700_000_000u32;
        let short_id = [0xaa; 8];

        let record = build_reality_client_hello(
            &random,
            &server_priv,
            &client_priv,
            client_time,
            &short_id,
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        // server 时间偏离 100000s，max_diff=43200 → 超窗
        let server_now = client_time + 100_000;
        let _err = verify_reality_client_hello(
            &parsed,
            &server_priv,
            server_now,
            43200,
            &[short_id],
            &[],
            &[],
        )
        .unwrap_err();
    }

    #[test]
    fn verify_reality_client_hello_short_id_not_allowed() {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = 1_700_000_000u32;
        let client_short_id = [0xaa; 8];
        let server_allowed = [[0xbb; 8]]; // 不含 client_short_id

        let record = build_reality_client_hello(
            &random,
            &server_priv,
            &client_priv,
            now,
            &client_short_id,
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        let err = verify_reality_client_hello(
            &parsed,
            &server_priv,
            now,
            43200,
            &server_allowed,
            &[],
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, RealityError::ShortIdNotAllowed));
    }

    // ===== fs0o/ft0g: REALITY 版本门控行为测试 =====
    // ft0g: 门控读**解密 payload 的 ClientVer**（Go xtls/reality tls.go:259-267
    // `copy(hs.c.ClientVer[:], plainText)`），不再读 ClientHello.legacy_version。

    /// 统一构造：真加密 ClientHello（定制 ClientVer）→ verify，时间窗/short_id 合法。
    fn ft0g_verify_with_ver(
        ver: [u8; 3],
        min: &[u8],
        max: &[u8],
    ) -> Result<crate::crypto::SessionPayload, RealityError> {
        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = 1_700_000_000u32;
        let short_id = [0xaa; 8];
        let record = build_reality_client_hello_with_version(
            &random,
            &server_priv,
            &client_priv,
            ver,
            now,
            &short_id,
            None,
        );
        let parsed = parse_client_hello(&record).unwrap();
        verify_reality_client_hello(&parsed, &server_priv, now, 43200, &[short_id], min, max)
            .map(|(p, _)| p)
    }

    /// 解密 ClientVer 低于 `min_client_ver` → 拒绝并报 ClientVersionTooOld。
    #[test]
    fn fs0o_min_client_ver_rejects_old_version() {
        // 客户端报 [1,8,1]（watfaq 默认），min=[26,3,27]（Xray v26.3.27）→ 拒。
        let err = ft0g_verify_with_ver([1, 8, 1], &[26, 3, 27], &[]).unwrap_err();
        assert!(matches!(err, RealityError::ClientVersionTooOld));
    }

    /// 解密 ClientVer 高于 `max_client_ver` → 拒绝并报 ClientVersionTooNew。
    #[test]
    fn fs0o_max_client_ver_rejects_new_version() {
        let err = ft0g_verify_with_ver([26, 9, 10], &[], &[26, 9, 9]).unwrap_err();
        assert!(matches!(err, RealityError::ClientVersionTooNew));
    }

    /// min..max 区间内 → 通过，且 payload.version 原样返回。
    ///
    /// fixture 用 `[26,5,0]`（与真实客户端声明版本无关：客户端侧版本头取自
    /// `xray_common::version`，见 `client::REALITY_VERSION`）。
    #[test]
    fn fs0o_in_range_version_passes() {
        let payload = ft0g_verify_with_ver([26, 5, 0], &[26, 3, 27], &[26, 9, 9]).unwrap();
        assert_eq!(payload.version, [26, 5, 0]);
    }

    /// ft0g 回归：门控不再读 legacy_version——TLS1.3 恒 [0x03,0x03]，旧实现下
    /// min=[26,3,27] 会把所有真实客户端拒掉（fail-closed DoS）；现在合法
    /// ClientVer 过闸。此测试在旧实现（读 legacy_version）下必失败。
    #[test]
    fn ft0g_gate_reads_decrypted_client_ver_not_legacy_version() {
        // legacy_version 恒 [0x03,0x03]（build_test_client_hello 写死）；
        // 若门控读它，[3,3] < [26,3,27] → 误拒。解密 ClientVer=[26,9,9] → 应过。
        let payload = ft0g_verify_with_ver([26, 9, 9], &[26, 3, 27], &[]).unwrap();
        assert_eq!(payload.version, [26, 9, 9]);
    }

    /// ft0g 回归：ClientVer 恰等于 min/max 边界 → 过（Go `>=`/`<=` 含等号）。
    #[test]
    fn ft0g_boundary_version_equals_min_passes() {
        let payload = ft0g_verify_with_ver([26, 3, 27], &[26, 3, 27], &[]).unwrap();
        assert_eq!(payload.version, [26, 3, 27]);
    }

    /// 空切片=不限制（向后兼容）：任意 ClientVer 全过。
    #[test]
    fn fs0o_empty_min_max_means_unbounded() {
        let payload = ft0g_verify_with_ver([0, 0, 0], &[], &[]).unwrap();
        assert_eq!(payload.version, [0, 0, 0]);
    }

    #[test]
    fn fs0o_legacy_version_parsed_correctly() {
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let key_share = [0x88u8; 32];
        let record = build_test_client_hello_with_legacy_version(
            &random,
            &session_id,
            &key_share,
            Some("example.com"),
            &[0x03, 0x04],
        );
        let parsed = parse_client_hello(&record).unwrap();
        assert_eq!(parsed.legacy_version, [0x03, 0x04]);
    }

    #[tokio::test]
    async fn server_tls_invalid_returns_invalid_outcome() {
        use tokio::io::{AsyncWriteExt, duplex};

        // 构造合法 hybrid CH 但 session_id 不含 REALITY 加密载荷（verify 失败）。
        // sb6g 后 key_share 需带 MLKEM768 才过门禁，故用 hybrid entry——
        // 失败点落在 session_id 解密（而非 key share 门禁）。
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32]; // 非加密载荷
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x11ec, vec![0xAAu8; 1216])],
            Some("example.com"),
        );

        let (mut client, server) = duplex(4096);
        let server_priv = [0x11u8; 32];
        let short_id = [0xaa; 8];

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv, &[short_id], 43200, &[], &[], &[], None).await
        });

        // client 发送 ClientHello record 后保持连接（让 server_tls 完成 verify）
        client.write_all(&record).await.unwrap();

        let outcome = server_task.await.unwrap().unwrap();
        match outcome {
            RealityServerOutcome::Invalid { record: rec, reason, .. } => {
                assert_eq!(rec, record, "Invalid outcome 应保留原 record 供 fallback");
                assert!(
                    matches!(reason, RealityError::SessionIdDecryptFailed),
                    "expected SessionIdDecryptFailed, got {reason:?}"
                );
            },
            RealityServerOutcome::Verified { .. } => panic!("expected Invalid, got Verified"),
        }
    }

    /// t38j：SNI 不在白名单 → 前置 Invalid（调用方 fallback_to_dest，
    /// Go xtls/reality tls.go:211 break 语义），在 short_id/timestamp 校验之前。
    #[tokio::test]
    async fn server_tls_sni_mismatch_returns_invalid() {
        use tokio::io::{AsyncWriteExt, duplex};

        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let key_share = [0x88u8; 32];
        let record = build_test_client_hello(&random, &session_id, &key_share, Some("example.com"));

        let (mut client, server) = duplex(4096);
        let server_priv = [0x11u8; 32];
        let whitelist = vec!["other.com".to_string()];

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv, &[[0xaa; 8]], 43200, &[], &[], &whitelist, None).await
        });
        client.write_all(&record).await.unwrap();

        let outcome = server_task.await.unwrap().unwrap();
        match outcome {
            RealityServerOutcome::Invalid { reason, .. } => match reason {
                RealityError::InvalidServerName(sni) => {
                    assert_eq!(sni, "example.com");
                },
                other => panic!("expected InvalidServerName, got {other:?}"),
            },
            RealityServerOutcome::Verified { .. } => panic!("expected Invalid, got Verified"),
        }
    }

    /// t38j：无 SNI（ClientHello 不带 server_name extension）→ 视为不匹配。
    #[tokio::test]
    async fn server_tls_missing_sni_returns_invalid() {
        use tokio::io::{AsyncWriteExt, duplex};

        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let key_share = [0x88u8; 32];
        let record = build_test_client_hello(&random, &session_id, &key_share, None);

        let (mut client, server) = duplex(4096);
        let server_priv = [0x11u8; 32];
        let whitelist = vec!["example.com".to_string()];

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv, &[[0xaa; 8]], 43200, &[], &[], &whitelist, None).await
        });
        client.write_all(&record).await.unwrap();

        let outcome = server_task.await.unwrap().unwrap();
        assert!(
            matches!(
                outcome,
                RealityServerOutcome::Invalid { reason: RealityError::InvalidServerName(_), .. }
            ),
            "missing SNI must not pass the whitelist gate"
        );
    }

    #[tokio::test]
    async fn server_tls_eof_returns_tls_handshake_err() {
        use tokio::io::duplex;

        let (client, server) = duplex(4096);
        drop(client); // 立即关闭 client → server 读 EOF

        let server_priv = [0x11u8; 32];
        let result = server_tls(server, &server_priv, &[], 43200, &[], &[], &[], None).await;

        assert!(
            matches!(result, Err(RealityError::TlsHandshake(_))),
            "expected Err(TlsHandshake) on EOF"
        );
    }

    /// bd 5lmcm：连上不发一个字节的对端必须在同族握手窗内被清掉（slowloris 防护）。
    ///
    /// 改前 `read_tls_record` 裸等 ⇒ 未认证连接可无限占用握手 task。窗口取
    /// `xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT`（TLS/h3/quic 同族 4s）。
    #[tokio::test(start_paused = true)]
    async fn server_tls_half_open_peer_hits_handshake_timeout() {
        use tokio::io::duplex;
        use xray_transport::tls_handshake_gate::TLS_HANDSHAKE_TIMEOUT;

        let (client, server) = duplex(64); // client 只保持连接，不发 ClientHello
        let t0 = tokio::time::Instant::now();
        let result =
            server_tls(server, &[0x11u8; 32], &[[0xaa; 8]], 43200, &[], &[], &[], None).await;
        let waited = t0.elapsed();
        drop(client);

        let err = match result {
            Ok(_) => panic!("half-open peer must not hold the handshake task"),
            Err(e) => e,
        };
        assert!(matches!(err, RealityError::TlsHandshake(_)), "got {err:?}");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(waited >= TLS_HANDSHAKE_TIMEOUT, "gate fired too early: {waited:?}");
    }

    /// verify 通过后进入 acceptor.accept 阶段（成功分支标志）。
    ///
    /// server_tls 在 verify 失败时返回 `Ok(Invalid)`，不会进入 Err 路径。
    /// 此测试发送合法 REALITY ClientHello，verify 通过 → 进入 accept → 因 client
    /// 端不响应 TLS 1.3 ServerHello，accept 失败 → `Err(TlsHandshake)`。
    /// `Err` + 已发送 record = verify 通过 + accept 阶段失败 = 成功分支进入标志。
    /// 完整 TLS 握手由 VPS #13 + 单元测试覆盖。
    #[tokio::test]
    async fn server_tls_verified_branch_enters_tls_accept() {
        ensure_crypto_provider();
        use tokio::io::{AsyncWriteExt, duplex};

        let random = [0x55u8; 32];
        let server_priv = [0x11u8; 32];
        let client_priv = [0x22u8; 32];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000);
        let short_id = [0xaa; 8];
        let record = build_reality_client_hello(
            &random,
            &server_priv,
            &client_priv,
            now,
            &short_id,
            Some("example.com"),
        );

        let (mut client, server) = duplex(8192);
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv, &[short_id], 43200, &[], &[], &[], None).await
        });

        // client 发送合法 REALITY ClientHello（verify 会通过）
        client.write_all(&record).await.unwrap();

        let result = server_task.await.unwrap();
        match result {
            // verify 通过 + accept 阶段失败（client 没继续 TLS）
            Err(RealityError::TlsHandshake(_)) => { /* 成功分支进入标志 */ },
            Ok(RealityServerOutcome::Invalid { reason, .. }) => {
                panic!("expected verify pass + TLS accept, got Invalid: {reason:?}");
            },
            Ok(RealityServerOutcome::Verified { .. }) => { /* 不可能：client 未完成 TLS */ },
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }

    /// 真 REALITY loopback：reality u_client (watfaq-rustls with_reality) + server_tls
    /// (HMAC 签名 cert)。验证完整 REALITY 握手成功。
    #[tokio::test]
    async fn reality_loopback_u_client_with_server_tls() {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];

        // server X25519 公钥（client RealityConfig.public_key）
        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        // client RealityConfig（fingerprint/server_name/public_key/short_id）
        let proto = ProtoConfig {
            fingerprint: "chrome".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let reality_config = RealityConfig::from_proto(&proto).unwrap();
        let state = UConnState::new(reality_config).unwrap();

        // 双向管道（足够大 buffer 避免 TCP 反压）+ Connection 适配（btls 路径要求）
        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);

        // spawn server_tls
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None).await
        });

        // client 端：reality u_client 握手
        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;

        let server_result = server_task.await.unwrap();

        match (client_result, server_result) {
            (Ok(Ok(_tls_stream)), Ok(RealityServerOutcome::Verified { .. })) => {
                // 完整 REALITY 握手成功！
            },
            (Ok(Ok(_)), Ok(_)) => panic!("server unexpected outcome"),
            (Ok(Ok(_)), Err(e)) => panic!("server error: {e:?}"),
            (Ok(Err(e)), _) => panic!("client u_client failed: {e:?}"),
            (Err(_timeout), _) => panic!("client u_client timeout"),
        }
    }

    /// `randomizednoalpn` 指纹 loopback。
    ///
    /// 566y 注释修正：randomizednoalpn **并非** watfaq-rustls fallback——
    /// btls_client.rs 已将其就近映射为 Chrome 133 no-ALPN connector
    /// （key_shares = CHROME_133_KEY_SHARES 双 share，含 MLKEM768），本测试
    /// 实际锁 btls no-ALPN 变体全链。真正走 watfaq fallback 的唯一预设是
    /// `unsafe`（btls 清单外）；fallback CH 为纯 X25519 单 share，在 sb6g 的
    /// Go MLKEM 门禁下会被服务端 reject→forward（Go 一致），其行为由
    /// [`server_tls_pure_x25519_ch_invalid_for_fallback`] 锁定。
    #[tokio::test]
    async fn reality_loopback_watfaq_fallback_fingerprint() {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];

        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        let proto = ProtoConfig {
            fingerprint: "randomizednoalpn".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let reality_config = RealityConfig::from_proto(&proto).unwrap();
        let state = UConnState::new(reality_config).unwrap();

        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None).await
        });

        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();

        match (client_result, server_result) {
            (Ok(Ok(_tls_stream)), Ok(RealityServerOutcome::Verified { .. })) => {
                // 完整 REALITY 握手成功（watfaq 路径 + 固定模板证书）
            },
            (Ok(Ok(_)), Ok(_)) => panic!("server unexpected outcome"),
            (Ok(Ok(_)), Err(e)) => panic!("server error: {e:?}"),
            (Ok(Err(e)), _) => panic!("client u_client failed: {e:?}"),
            (Err(_timeout), _) => panic!("client u_client timeout"),
        }
    }

    /// bd xvkh：REALITY 指纹矩阵 e2e。
    ///
    /// 覆盖 Go 基准指纹表全集（D:/Project/Xray-core/transport/internet/tls/tls.go:203-232）：
    /// - `PresetFingerprints`（tls.go:204-217）：chrome/firefox/safari/ios/android/
    ///   edge/360/qq（random 系走 fallback 矩阵）
    /// - `ModernFingerprints`（tls.go:219-232）：hellofirefox_120/148、hellochrome_120/
    ///   131/133、helloios_13/14、helloedge_106、hellosafari_26_3、hello360_11_0、 helloqq_11_1
    /// - 旧版变体（btls 映射到就近 connector，见 xray-tls btls_client.rs）
    ///
    /// 注：派单提及的 "2345" 在 Go v26.6.1 基准不存在（PresetFingerprints 无此键），
    /// 矩阵按 Go 实际集合执行。
    async fn reality_loopback_with_fingerprint(fp: &str) {
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];

        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        let proto = ProtoConfig {
            fingerprint: fp.to_string(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let reality_config = RealityConfig::from_proto(&proto).unwrap();
        let state = UConnState::new(reality_config).unwrap();

        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None).await
        });

        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();

        match (client_result, server_result) {
            (Ok(Ok(_tls_stream)), Ok(RealityServerOutcome::Verified { .. })) => {},
            (Ok(Ok(_)), Ok(_)) => panic!("[{fp}] server unexpected outcome"),
            (Ok(Ok(_)), Err(e)) => panic!("[{fp}] server error: {e:?}"),
            (Ok(Err(e)), _) => panic!("[{fp}] client u_client failed: {e:?}"),
            (Err(_timeout), _) => panic!("[{fp}] client u_client timeout"),
        }
    }

    /// bd f6mc9：firefox 系 / edge 变体的**实测归类**（取代"firefox 有独立兼容性
    /// 问题、EOF 先于门禁"的旧注释）。
    ///
    /// 实测（2026-11-07，本机 loopback，rustls 服务端 + btls 客户端）：
    /// - `firefox` / `safari` 预设：**REALITY 全链通过**（client ok + server `Verified`） ⇒
    ///   旧注释的 EOF 现象已不复现，不需与 Go 侧再对照（无缺陷可对照）。
    /// - `hellofirefox_120` / `edge`：服务端在 key_share 门禁处 reject （`key_share extension
    ///   missing or no X25519 entry`）⇒ 与 Go 对非 MLKEM ClientHello 的 reject→forward 同一分类（见
    ///   `server_tls_pure_x25519_ch_invalid_for_fallback`），非 firefox 特有缺陷。
    #[tokio::test]
    async fn fingerprint_firefox_family_classified() {
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let short_id = [0xaa; 8];
        let server_priv_array = [0x11u8; 32];
        let server_pub = PublicKey::from(&StaticSecret::from(server_priv_array));
        let state_for = |fp: &str| {
            let proto = ProtoConfig {
                fingerprint: fp.to_string(),
                public_key: server_pub.as_bytes().to_vec(),
                server_name: "example.com".into(),
                short_id: short_id.to_vec(),
                ..Default::default()
            };
            UConnState::new(RealityConfig::from_proto(&proto).unwrap()).unwrap()
        };

        // ① 全链通过组。
        for fp in ["firefox", "safari"] {
            let (client, server) = duplex(65536);
            let client = xray_transport::connection::DuplexConnection::new(client);
            #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
            let server_task = tokio::spawn(async move {
                server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None)
                    .await
            });
            let client_result =
                tokio::time::timeout(Duration::from_secs(10), u_client(client, state_for(fp)))
                    .await;
            let server_result = server_task.await.unwrap();
            assert!(
                matches!(client_result, Ok(Ok(_))),
                "[{fp}] firefox-family preset must complete the REALITY handshake"
            );
            assert!(
                matches!(&server_result, Ok(RealityServerOutcome::Verified { .. })),
                "[{fp}] server must report Verified"
            );
        }

        // ② 门禁 reject 组（Go 一致分类，不做全链断言——客户端只会等超时）。
        for fp in ["hellofirefox_120", "edge"] {
            let (client, server) = duplex(65536);
            let client = xray_transport::connection::DuplexConnection::new(client);
            #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
            let server_task = tokio::spawn(async move {
                server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None)
                    .await
            });
            // 客户端只需推进到"发出 ClientHello"；门禁拒绝后服务端立即返回。
            let _ =
                tokio::time::timeout(Duration::from_millis(500), u_client(client, state_for(fp)))
                    .await;
            let server_result = server_task.await.unwrap();
            match server_result {
                Ok(RealityServerOutcome::Invalid { reason, .. }) => assert!(
                    reason.to_string().contains("key_share"),
                    "[{fp}] expected key_share gate rejection, got {reason}"
                ),
                Ok(RealityServerOutcome::Verified { .. }) => {
                    panic!("[{fp}] expected Invalid(key_share), got Verified")
                },
                Err(e) => panic!("[{fp}] expected Invalid(key_share), got Err: {e}"),
            }
        }
    }

    /// 566y：btls 主路径 **MLKEM-capable 指纹 active 矩阵**（实测 2026-09-19）。
    ///
    /// 从原 21 指纹大矩阵中摘出**当前 btls 栈上真实可完成 REALITY 全链**的
    /// 子集：仅 Chrome 133/131 系模板（`CHROME_133_KEY_SHARES` /
    /// `CHROME_131_KEY_SHARES` = `[X25519MLKEM768, X25519]` 双 share）满足
    /// sb6g 的 Go MLKEM768 门禁（xtls/reality tls.go:233-235）。android 就近
    /// 映射 Chrome 133（btls_client.rs），同样双 share。
    ///
    /// 非失败语义：其余 17 指纹模板（firefox/ios/safari/edge/360/qq/120/100/99
    /// 系）key share 无 MLKEM768，被服务端 reject→forward——与 Go 上游对
    /// outdated ClientHello 的行为**一致**（Go REALITY 10.0 同样只接受
    /// MLKEM-capable 客户端），非本仓缺口；行为由
    /// [`server_tls_pure_x25519_ch_invalid_for_fallback`] 单测锁定。
    /// 单指纹 timeout/EOF 细节见下方 ignored 大矩阵注释。
    #[tokio::test]
    async fn reality_fingerprint_matrix_btls_mlkem() {
        ensure_crypto_provider();
        for fp in ["chrome", "android", "hellochrome_131", "hellochrome_133"] {
            reality_loopback_with_fingerprint(fp).await;
        }
    }

    /// btls 浏览器指纹主路径矩阵：preset 8 + modern 11 + 旧版 2 = 21 例。
    ///
    /// **566y 实测分类（2026-09-19，对 21 指纹逐个 loopback 探针）**：
    /// - PASS（4）：chrome / android / hellochrome_131 / hellochrome_133 —— 已摘为上方 active 矩阵
    ///   [`reality_fingerprint_matrix_btls_mlkem`]；
    /// - FAIL（17）：非 MLKEM 模板。服务端按 Go 语义 reject→forward（正确行为）， 客户端等不到
    ///   ServerHello → 10s timeout（edge/360/qq/safari/100/99 系）。
    ///
    /// **bd f6mc9 更正（2026-11-07 实测）**：旧注释的"firefox 系 EOF 先于门禁发生、
    /// 属独立兼容性问题"**已不复现**——`firefox` / `safari` 预设现在完整走通 REALITY
    /// 全链（client ok + server `Verified`）；`hellofirefox_120` / `edge` 在
    /// key_share 门禁处 reject（非 firefox 特有）。归类由
    /// `fingerprint_firefox_family_classified` 锁定。
    ///
    /// **ignore 根因更新**：旧注释声称的"btls transcript mismatch → DECODE_ERROR"
    /// 已不复现（chrome 全链实测通过）；当前保留 ignore 是因为矩阵混合
    /// PASS/FAIL 形态，单测无法断言统一结果。治本方向（二选一）：
    /// ① btls 指纹模板为 firefox/edge 等现代变体补 X25519MLKEM768 key share
    /// entry（对齐真实浏览器 131+ 形态，随后可摘入 active 矩阵）；
    /// ② btls fork 提供 pre-hash 注入 API 修 transcript（已非 chrome 路径阻塞）。
    /// 修复后按门禁语义逐指纹归类，不做单一全矩阵断言。
    #[tokio::test]
    #[ignore = "mixed PASS(4 MLKEM-capable, extracted as active matrix)/FAIL(17 non-MLKEM templates, Go-consistent reject); see doc above"]
    async fn reality_fingerprint_matrix_btls() {
        ensure_crypto_provider();
        let matrix = [
            // PresetFingerprints（Go tls.go:204-212）
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            // ModernFingerprints（Go tls.go:221-231）
            "hellofirefox_120",
            "hellofirefox_148",
            "hellochrome_120",
            "hellochrome_131",
            "hellochrome_133",
            "helloios_13",
            "helloios_14",
            "helloedge_106",
            "hellosafari_26_3",
            "hello360_11_0",
            "helloqq_11_1",
            // 旧版变体（btls 就近映射）
            "hellochrome_100",
            "hellofirefox_99",
        ];
        for fp in matrix {
            reality_loopback_with_fingerprint(fp).await;
        }
    }

    /// `randomizednoalpn` / `hellorandomizednoalpn` 矩阵。
    ///
    /// 566y 注释修正：两者均被 btls_client.rs 就近映射为 Chrome 133 no-ALPN
    /// connector（key_shares = CHROME_133_KEY_SHARES，含 MLKEM768 双 share），
    /// 走 **btls 路径**而非 watfaq-rustls fallback（旧注释已过时）；本测试锁
    /// 该 no-ALPN 映射的全链可用性。真正走 fallback 的唯一预设是 `unsafe`
    /// （btls 清单外），其 CH 纯 X25519 单 share 在 Go MLKEM 门禁下被
    /// reject→forward，行为由 [`server_tls_pure_x25519_ch_invalid_for_fallback`]
    /// 锁定。
    #[tokio::test]
    async fn reality_fingerprint_matrix_watfaq_fallback() {
        ensure_crypto_provider();
        for fp in ["randomizednoalpn", "hellorandomizednoalpn"] {
            reality_loopback_with_fingerprint(fp).await;
        }
    }

    /// 全 21 指纹名查表（无 btls 握手）——验证 xray-tls::fingerprint::get_fingerprint
    /// 能识别 21 个目标指纹名（preset 8 + modern 11 + 旧版 2 = 21）。
    /// 真实握手测试见 `reality_fingerprint_matrix_btls_mlkem`（active，
    /// MLKEM-capable 子集）与 `reality_fingerprint_matrix_btls`（#[ignore]，
    /// 全矩阵实测分类见其注释）。
    #[test]
    fn all_21_fingerprints_resolve() {
        let names = [
            // PresetFingerprints（Go tls.go:204-212）
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            // ModernFingerprints（Go tls.go:221-231）
            "hellofirefox_120",
            "hellofirefox_148",
            "hellochrome_120",
            "hellochrome_131",
            "hellochrome_133",
            "helloios_13",
            "helloios_14",
            "helloedge_106",
            "hellosafari_26_3",
            "hello360_11_0",
            "helloqq_11_1",
            // 旧版变体（btls 就近映射）
            "hellochrome_100",
            "hellofirefox_99",
        ];
        assert_eq!(names.len(), 21, "matrix must be 21");
        for name in names {
            let fp = xray_tls::fingerprint::get_fingerprint(name)
                .unwrap_or_else(|e| panic!("fingerprint {name} must resolve: {e}"));
            // 解析后 enum variant 必非空/必可被 btls_client 路由
            let supported = xray_tls::btls_client::fingerprint_supported(&fp);
            assert!(
                supported
                    || matches!(
                        fp,
                        xray_tls::fingerprint::Fingerprint::HelloRandomized
                            | xray_tls::fingerprint::Fingerprint::HelloRandomizedAlpn
                            | xray_tls::fingerprint::Fingerprint::HelloRandomizedNoAlpn
                            | xray_tls::fingerprint::Fingerprint::Randomized
                            | xray_tls::fingerprint::Fingerprint::RandomizedNoAlpn
                    ),
                "{name} ({fp:?}) must be either btls-supported or randomized-fallback"
            );
        }
    }

    // ===== bd frxi：alpn 解析 + ProbeTable 喂值联动 =====

    /// 向已构造的 ClientHello record extensions 尾部追加 alpn extension
    /// 并修正三层长度字段（record/handshake/ext_total）。
    fn append_alpn_ext(mut record: Vec<u8>, protos: &[&str]) -> Vec<u8> {
        let mut names = Vec::new();
        for p in protos {
            names.push(p.len() as u8);
            names.extend_from_slice(p.as_bytes());
        }
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x10]); // extension_type: alpn
        ext.extend_from_slice(&((2 + names.len()) as u16).to_be_bytes());
        ext.extend_from_slice(&(names.len() as u16).to_be_bytes());
        ext.extend_from_slice(&names);

        let hs_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let body_end = 5 + hs_len; // record payload = 4B hs header + body
        let body = record[9..body_end].to_vec();
        // 按结构偏移找 ext_total 字段（对齐 parse_handshake）：
        // legacy_version(2) + random(32) + session_id(1+32) + cipher_suites(2+n)
        // + compression(1+n) → ext_total(2) + exts...
        let mut off = 2 + 32 + 1 + 32;
        let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2 + cs_len;
        let cm_len = body[off] as usize;
        off += 1 + cm_len;
        let old_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        assert_eq!(off + 2 + old_total, body.len(), "fixture ext_total must be self-consistent");

        let mut new_body = body[..off].to_vec();
        new_body.extend_from_slice(&((old_total + ext.len()) as u16).to_be_bytes());
        new_body.extend_from_slice(&body[off + 2..]);
        new_body.extend_from_slice(&ext);

        // fixture 惯例：handshake length 字段只含 body（不含 4B header）
        let new_hs_len = new_body.len();
        record.truncate(5);
        // record 层长度（2B）= handshake 整长（4B header + body）
        record[3..5].copy_from_slice(&((4 + new_hs_len) as u16).to_be_bytes());
        // 重建 handshake header（type 1B + length 3B）
        record.push(0x01);
        record.push((new_hs_len >> 16) as u8);
        record.push((new_hs_len >> 8) as u8);
        record.push(new_hs_len as u8);
        record.extend_from_slice(&new_body);
        record
    }

    #[test]
    fn parse_client_hello_alpn_protocols() {
        let base =
            build_test_client_hello(&[0x55; 32], &[0x77; 32], &[0x88; 32], Some("example.com"));
        // 无 alpn extension → 空
        assert!(parse_client_hello(&base).unwrap().alpn_protocols.is_empty());
        // 带 alpn → 按序解析
        let record = append_alpn_ext(base, &["h2", "http/1.1"]);
        let parsed = parse_client_hello(&record).unwrap();
        assert_eq!(parsed.alpn_protocols, vec!["h2", "http/1.1"]);
        // 其余字段不受追加影响
        assert_eq!(parsed.server_name.as_deref(), Some("example.com"));
        assert_eq!(parsed.session_id, [0x77; 32]);
    }

    /// Go `tls.go:411-417` key 推导等价：无 ALPN→0 / 首个 h2→2 / 其他→1。
    #[test]
    fn probe_context_key_for_matches_go_derivation() {
        use crate::probe::AlpnId;
        let ctx = ProbeContext {
            table: crate::probe::ProbeTable::new(),
            dest: "dest:443".into(),
            fallback: crate::config::MaxUselessRecordsSetting::Disabled,
        };
        assert_eq!(ctx.key_for("s", &[]).alpn, AlpnId::None);
        assert_eq!(ctx.key_for("s", &["h2".into(), "http/1.1".into()]).alpn, AlpnId::H2);
        assert_eq!(ctx.key_for("s", &["http/1.1".into()]).alpn, AlpnId::Http11);
    }

    /// ProbeTable 喂值联动（Go tls.go:435-437 等价）：真 u_client loopback 握手，
    /// ProbeTable 插入 (dest, sni, alpn) key → Verified.max_useless_records 携带
    /// 插值；miss 的 key → 配置 fallback；probe=None → Go 默认 32。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_feeds_probe_result_into_verified() {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
            probe::{AlpnId, ProbeKey},
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];
        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        let proto = ProtoConfig {
            fingerprint: "chrome".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let state = UConnState::new(RealityConfig::from_proto(&proto).unwrap()).unwrap();

        // 插 H2=16 / None=8 两档 key（u_client chrome 指纹的 CH 实际 alpn 由
        // btls 模板决定，双插消除对模板细节的依赖，miss 则暴露模板回归）。
        let table = crate::probe::ProbeTable::new();
        for (alpn, v) in [(AlpnId::H2, 16u32), (AlpnId::None, 8u32)] {
            table.insert(
                ProbeKey {
                    dest: "dest.example:443".into(),
                    server_name: "example.com".into(),
                    alpn,
                },
                v,
            );
        }
        let ctx = ProbeContext {
            table,
            dest: "dest.example:443".into(),
            fallback: crate::config::MaxUselessRecordsSetting::Probe(20),
        };

        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], Some(&ctx))
                .await
        });
        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();

        match (client_result, server_result) {
            (Ok(Ok(_)), Ok(RealityServerOutcome::Verified { max_useless_records, .. })) => {
                assert!(
                    max_useless_records == 16 || max_useless_records == 8,
                    "probe value must come from the table (got {max_useless_records})"
                );
            },
            (Ok(Ok(_)), _other) => panic!("server unexpected outcome (see outcome variant)"),
            (Ok(Err(e)), _) => panic!("client u_client failed: {e:?}"),
            (Err(_timeout), _) => panic!("client u_client timeout"),
        }
    }

    /// probe=None（未启用探测）时 Verified.max_useless_records 恒为 Go 默认 32。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_without_probe_defaults_to_go_max_useless_records() {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];
        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);
        let proto = ProtoConfig {
            fingerprint: "chrome".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let state = UConnState::new(RealityConfig::from_proto(&proto).unwrap()).unwrap();

        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);
        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls(server, &server_priv_array, &[short_id], 43200, &[], &[], &[], None).await
        });
        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();

        match (client_result, server_result) {
            (Ok(Ok(_)), Ok(RealityServerOutcome::Verified { max_useless_records, .. })) => {
                assert_eq!(max_useless_records, 32)
            },
            (Ok(Ok(_)), _other) => panic!("server unexpected outcome (see outcome variant)"),
            (Ok(Err(e)), _) => panic!("client u_client failed: {e:?}"),
            (Err(_timeout), _) => panic!("client u_client timeout"),
        }
    }

    // ===== bd tce2：btls server acceptor =====

    /// wire tap：包装服务端连接，记录全部写出字节（bd z32z mirror wire
    /// 形态断言用）。
    struct WireTap<S> {
        inner: S,
        written: std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WireTap<S> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WireTap<S> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, buf) {
                std::task::Poll::Ready(Ok(n)) => {
                    this.written.lock().extend_from_slice(&buf[..n]);
                    std::task::Poll::Ready(Ok(n))
                },
                other => other,
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// btls 路径 loopback 共享装配：REALITY 客户端（u_client chrome btls 指纹）
    /// ↔ [`server_tls_btls`]。
    ///
    /// `probe_tier`：`Some(tier)` = 三档 alpn key 全插表（命中）并配非空记录
    /// 长度列表（mirror gate 就绪态）；`None` = 不启用探测（gate miss）。
    /// 返回（客户端握手结果, 服务端 outcome, 服务端 wire 写出字节 tap）。
    async fn btls_reality_loopback(
        probe_tier: Option<u32>,
    ) -> (
        Result<
            Result<
                crate::client::RealityTlsStream<xray_transport::connection::DuplexConnection>,
                RealityError,
            >,
            tokio::time::error::Elapsed,
        >,
        Result<RealityServerOutcome<WireTap<tokio::io::DuplexStream>>, RealityError>,
        std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
    ) {
        ensure_crypto_provider();
        use std::time::Duration;

        use tokio::io::duplex;
        use x25519_dalek::{PublicKey, StaticSecret};
        use xray_proto::transport::internet::reality::Config as ProtoConfig;

        use crate::{
            client::{UConnState, u_client},
            config::RealityConfig,
        };

        let server_priv_array = [0x11u8; 32];
        let short_id = [0xaa; 8];
        let server_secret = StaticSecret::from(server_priv_array);
        let server_pub = PublicKey::from(&server_secret);

        let proto = ProtoConfig {
            fingerprint: "chrome".into(),
            public_key: server_pub.as_bytes().to_vec(),
            server_name: "example.com".into(),
            short_id: short_id.to_vec(),
            ..Default::default()
        };
        let reality_config = RealityConfig::from_proto(&proto).unwrap();
        let state = UConnState::new(reality_config).unwrap();

        let (client, server) = duplex(65536);
        let client = xray_transport::connection::DuplexConnection::new(client);
        let wire = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = WireTap { inner: server, written: std::sync::Arc::clone(&wire) };

        let probe_ctx = probe_tier.map(|tier| {
            let table = crate::probe::ProbeTable::new();
            // chrome 模板 ALPN 档不硬编码——三档全插保证 key 命中。
            for alpn in
                [crate::probe::AlpnId::None, crate::probe::AlpnId::Http11, crate::probe::AlpnId::H2]
            {
                let key = crate::probe::ProbeKey {
                    dest: "fallback.example:443".to_string(),
                    server_name: "example.com".to_string(),
                    alpn,
                };
                table.insert(key.clone(), tier);
                // mirror gate 输入：模拟探测采集的 dest 记录长度列表（bd z32z）。
                // L=70 驱动 mirror 发送；21/99999 两条非法值验证边界 skip
                // （合法域 [22, 16406]，票面约定）。
                table.insert_record_lens(key, vec![70, 21, 99999]);
            }
            ProbeContext {
                table,
                dest: "fallback.example:443".to_string(),
                fallback: crate::config::MaxUselessRecordsSetting::Disabled,
            }
        });

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls_btls(
                server,
                &server_priv_array,
                &[short_id],
                43200,
                &[],
                &[],
                &["example.com".to_string()],
                probe_ctx.as_ref(),
                None,
            )
            .await
        });

        let client_result =
            tokio::time::timeout(Duration::from_secs(10), u_client(client, state)).await;
        let server_result = server_task.await.unwrap();
        (client_result, server_result, wire)
    }

    /// btls 路径 REALITY 全链：Verified（Btls 变体）+ 双向数据 roundtrip。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_btls_loopback_verified_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_result, server_result, _wire) = btls_reality_loopback(None).await;
        // 服务端 outcome 解构（Verified 且 btls 变体）
        let RealityServerOutcome::Verified { tls: mut server_tls, .. } = server_result.unwrap()
        else {
            panic!("server outcome not Verified");
        };
        assert!(matches!(server_tls, RealityTlsStream::Btls(_)));
        let Ok(Ok(mut client)) = client_result else {
            panic!("client u_client failed or timeout");
        };
        // 双向数据 roundtrip（enum AsyncRead/AsyncWrite 语义）
        client.write_all(b"hello btls").await.unwrap();
        let mut buf = [0u8; 10];
        server_tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello btls");
        server_tls.write_all(&buf).await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello btls");
    }

    /// 解析连续 TLS 记录序列（tap 里的服务端写出恒为整记录流：每条记录一次
    /// poll_write，duplex 无合并/分片）。返回 (外层 type, 记录总长) 列表；
    /// 尾部截断时停在完整记录边界。
    fn parse_tls_records(wire: &[u8]) -> Vec<(u8, usize)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 5 <= wire.len() {
            let len = u16::from_be_bytes([wire[i + 3], wire[i + 4]]) as usize;
            let total = 5 + len;
            if i + total > wire.len() {
                break;
            }
            out.push((wire[i], total));
            i += total;
        }
        out
    }

    /// bd z32z：gate 命中（dest 记录长度列表非空）→ 逐条发送字节级等价
    /// mirror。多断言：
    /// 1. wire 末条 = mirror 记录（L=70：外层头 `[17 03 03 00 41]` + 65B AEAD 产物，总长 70 —— 与
    ///    Go mirror-lab 参考输出同构）；
    /// 2. malformed lens（21<22，99999>16406）被 skip，wire 无对应记录；
    /// 3. 客户端首读 = 真实响应——mirror 明文 `[0x17]+全零` 被客户端 TLS 栈 剥尾成空 app-data
    ///    吞掉（26zn 击穿形态回归断言：旧 48B 零 padding 形态下首读会拿到 mirror 载荷）；
    /// 4. mirror 吞掉后连接完好（双向 roundtrip）；
    /// 5. gate miss 对照：记录流恰好少一条 70B mirror。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_btls_sends_post_handshake_mirror_on_probe_hit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_result, server_result, wire_gate_hit) = btls_reality_loopback(Some(16)).await;
        let RealityServerOutcome::Verified { tls: mut server_tls, .. } = server_result.unwrap()
        else {
            panic!("server outcome not Verified");
        };
        let Ok(Ok(mut client)) = client_result else {
            panic!("client u_client failed or timeout");
        };

        // 快照在写任何 app data 之前 = 握手记录流 + mirror。
        let records_hit = parse_tls_records(&wire_gate_hit.lock());

        // 断言 1：wire 末条 = mirror 记录（accept 返回后无其他写出）。
        let &(mirror_type, mirror_len) =
            records_hit.last().expect("server wire must end with the mirror record");
        assert_eq!(mirror_type, 0x17, "mirror record outer type must be application data");
        assert_eq!(mirror_len, 70, "mirror record total length must equal the dest record length");
        {
            let w = wire_gate_hit.lock();
            let start = w.len() - 70;
            assert_eq!(
                &w[start..start + 5],
                &[0x17, 0x03, 0x03, 0x00, 0x41],
                "mirror header must be [17 03 03 (L-5)=00 41], Go mirror-lab reference form"
            );
        }

        // 断言 2：malformed lens 被 skip，wire 无 21B/99999B 记录。
        assert!(
            !records_hit.iter().any(|&(_, n)| n == 21 || n == 99999),
            "malformed lens must be skipped, not sent"
        );

        // 断言 3：客户端首读 = 真实响应（mirror 被客户端 TLS 栈吞掉）。
        server_tls.write_all(b"real response").await.unwrap();
        server_tls.flush().await.unwrap();
        let mut buf = [0u8; 13];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .expect("real response should arrive within 5s")
            .expect("read real response");
        assert_eq!(
            &buf, b"real response",
            "client first read must be the real response; mirror must be swallowed as an empty record"
        );

        // 断言 4：mirror 吞掉后连接完好（双向 roundtrip）。
        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        server_tls.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        server_tls.write_all(&echo).await.unwrap();
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        // 断言 5：gate miss 对照——记录流恰好少一条 70B mirror。
        let (_, _, wire_gate_miss) = btls_reality_loopback(None).await;
        let records_miss = parse_tls_records(&wire_gate_miss.lock());
        assert_eq!(
            records_hit.len() - records_miss.len(),
            1,
            "gate hit must carry exactly one extra (mirror) record vs gate miss"
        );
        assert!(
            !records_miss.iter().any(|&(_, n)| n == 70),
            "gate miss must not carry a 70B mirror record"
        );
    }

    /// 未启用探测（probe=None）→ 记录列表表 miss → 不发模仿记录（gate
    /// 输入 = dest 记录长度列表，Go tls.go:414-424；与 CCS tier 无关——
    /// 原「MaxInt tier 不发」断言随 tier-gate 契约废除移除，三态判定见
    /// probe.rs parse/gate 单测）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_tls_btls_no_mirror_without_probe_optin() {
        use tokio::io::AsyncReadExt;

        let (client_result, server_result, _wire) = btls_reality_loopback(None).await;
        match (client_result, server_result) {
            (Ok(Ok(mut client)), Ok(RealityServerOutcome::Verified { .. })) => {
                let mut buf = [0u8; 48];
                let r =
                    tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
                        .await;
                assert!(r.is_err(), "no mirror record must be sent without probe opt-in");
            },
            (Ok(Ok(_)), _) => panic!("server outcome not Verified"),
            (Ok(Err(e)), _) => panic!("client u_client failed: {e:?}"),
            (Err(_), _) => panic!("client u_client timeout"),
        }
    }

    /// btls 路径非 REALITY ClientHello → Invalid（dest fallback 语义与 rustls
    /// 路径一致，共享 [`verify_and_probe`]）。
    #[tokio::test]
    async fn server_tls_btls_invalid_returns_invalid_outcome() {
        use tokio::io::{AsyncWriteExt, duplex};

        // 合法 hybrid CH 但 session_id 非加密载荷（verify 失败点在解密，
        // 与 rustls 版 server_tls_invalid_returns_invalid_outcome 同构）。
        let random = [0x55u8; 32];
        let session_id = [0x77u8; 32];
        let record = build_test_client_hello_with_key_share_entries(
            &random,
            &session_id,
            &[(0x11ec, vec![0xAAu8; 1216])],
            Some("example.com"),
        );

        let (mut client, server) = duplex(4096);
        let server_priv = [0x11u8; 32];
        let short_id = [0xaa; 8];

        #[allow(clippy::disallowed_methods, reason = "测试：server_tls 任务")]
        let server_task = tokio::spawn(async move {
            server_tls_btls(server, &server_priv, &[short_id], 43200, &[], &[], &[], None, None)
                .await
        });
        client.write_all(&record).await.unwrap();

        let outcome = server_task.await.unwrap().unwrap();
        match outcome {
            RealityServerOutcome::Invalid { record: rec, reason, .. } => {
                assert_eq!(rec, record, "Invalid outcome 应保留原 record 供 fallback");
                assert!(matches!(reason, RealityError::SessionIdDecryptFailed));
            },
            RealityServerOutcome::Verified { .. } => panic!("expected Invalid, got Verified"),
        }
    }
}
