//! VMess 客户端会话：编码请求头 + body chunk 编解码 + 响应头解密。
//!
//! 对应 Go 版本 `proxy/vmess/encoding/client.go`。
//!
//! # 实现范围
//!
//! - **完整**：`ClientSession::new` + `encode_request_header`
//! - **完整**：`encode_request_body` / `decode_response_header` / `decode_response_body`
//!   （AES-128-GCM + ChaCha20-Poly1305 + PlainChunkSizeParser 路径）
//! - **留 follow-up**：AuthenticatedLength option + ShakeSizeParser（ChunkMasking）+ async 化
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use xray_common::{
    bitmask::Bitmask,
    drain::{BehaviorSeedLimitedDrainer, Drainer as _},
    net::address::Address,
    protocol::{
        Command, RequestHeader, ResponseCommand, ResponseHeader, SecurityType, SwitchAccountCommand,
    },
};
use xray_crypto::aead::{AeadCipher, Aes128Gcm, ChaCha20Poly1305Aead};

use crate::{
    VmessCommand,
    aead::{self, SealHeaderError, consts},
    encoding::{
        ChunkNonceGenerator, authenticate,
        body_chunk::{
            self, ChunkNonceAdapter, PlainSizeParser, ShakeSizeParserAdapter, SizeParser,
            make_authenticated_length_size_parser,
        },
        generate_chacha20poly1305_key, write_address_port,
    },
    error::{Result, VmessError},
    request_option,
};

/// VMess 客户端会话（对应 Go `ClientSession`）。
///
/// 持有请求/响应 body 加密所需的 key/IV（随机生成），以及响应头首字节。
#[derive(Debug, Clone)]
pub struct ClientSession {
    /// 请求 body key（16B 随机）。
    pub request_body_key: [u8; 16],
    /// 请求 body IV（16B 随机）。
    pub request_body_iv: [u8; 16],
    /// 响应 body key = SHA256(request_body_key)[..16]。
    pub response_body_key: [u8; 16],
    /// 响应 body IV = SHA256(request_body_iv)[..16]。
    pub response_body_iv: [u8; 16],
    /// 响应头首字节（1B 随机，用于服务端响应校验）。
    pub response_header: u8,
    /// 响应头解码失败时的排空器（Go `readDrainer`，抗探测指纹）。
    pub read_drainer: Arc<BehaviorSeedLimitedDrainer>,
    /// `NoTerminationSignal` 实验（Go `MemoryAccount.NoTerminationSignal`）：客户端
    /// **本地**开关，不占 wire option 字节（Go `common/protocol` 没有该位）。仅决定
    /// [`Self::encode_request_body`] 是否写请求侧终止 chunk（Go `outbound.go:180`）。
    pub no_termination_signal: bool,
}

/// 响应头 AEAD length 段的线上长度（2B 长度 + 16B tag）。
const RESP_HEADER_LEN_SEALED: usize = 18;

/// 响应头增量解码结果（poll 直挂连接用：wire 半头是正常中间态，不得报错）。
#[derive(Debug, Clone)]
pub(crate) enum ResponseHeaderProgress {
    /// 已解出：响应头 + 本条响应头占用的线上字节数。
    Done(ResponseHeader, usize),
    /// 字节不足：还需累计这么多字节。
    Need(usize),
}

impl ClientSession {
    /// 创建新会话（无行为种子：排空量按种子 0 派生，等价 Go 测试路径）。
    #[must_use]
    pub fn new() -> Self {
        Self::with_behavior_seed(0)
    }

    /// 创建新会话，用 Go `NewClientSession(ctx, behaviorSeed)` 的行为种子初始化排空器。
    ///
    /// 种子由出站用户身份派生（HMAC-SHA256("VMessBF", UUID) → crc64.ISO），见
    /// `dispatcher::behavior_seed`。排空量 = `18 + Intn(3266) + Intn(Intn(64)+1)`。
    #[must_use]
    pub fn with_behavior_seed(behavior_seed: i64) -> Self {
        use rand::RngCore;
        let mut buf = [0u8; 33];
        rand::rng().fill_bytes(&mut buf);
        let mut request_body_key = [0u8; 16];
        let mut request_body_iv = [0u8; 16];
        request_body_key.copy_from_slice(&buf[..16]);
        request_body_iv.copy_from_slice(&buf[16..32]);
        let response_header = buf[32];

        let body_key_hash = Sha256::digest(request_body_key);
        let body_iv_hash = Sha256::digest(request_body_iv);
        let mut response_body_key = [0u8; 16];
        let mut response_body_iv = [0u8; 16];
        response_body_key.copy_from_slice(&body_key_hash[..16]);
        response_body_iv.copy_from_slice(&body_iv_hash[..16]);

        Self {
            request_body_key,
            request_body_iv,
            response_body_key,
            response_body_iv,
            response_header,
            read_drainer: Arc::new(BehaviorSeedLimitedDrainer::new(behavior_seed, 18, 3266, 64)),
            no_termination_signal: false,
        }
    }

    /// 响应头阶段已从 wire 读掉的字节记账（Go `readDrainer.AcknowledgeReceive`）。
    pub fn acknowledge_header_bytes(&self, size: usize) {
        self.read_drainer.acknowledge_receive(size);
    }

    /// 响应头解码失败后仍需从连接读掉的字节数（Go `BehaviorSeedLimitedDrainer.Drain`，
    /// 预算已耗尽 = 0）。调用方必须先 [`Self::acknowledge_header_bytes`]。
    #[must_use]
    pub fn header_drain_remaining(&self) -> usize {
        usize::try_from(self.read_drainer.drain_size()).unwrap_or(0)
    }

    /// 响应头解码失败后按 Go 口径排空连接，然后原样返回解码错误。
    async fn drain_after_header_error<R: AsyncRead + Unpin + Send>(
        &self,
        reader: &mut R,
        consumed: usize,
        err: VmessError,
    ) -> VmessError {
        self.acknowledge_header_bytes(consumed);
        // 排空侧错误不覆盖原始错误（Go `drain.WithError` 也是把原始错误放内层）。
        let _ = self.read_drainer.drain(reader).await;
        err
    }

    /// 编码请求头（对应 Go `EncodeRequestHeader`）。
    ///
    /// # 算法
    ///
    /// 1. 构造 38B base buffer：`[Ver=1 | requestBodyIV | requestBodyKey | respHeader | option |
    ///    sec/pad | reserved | cmd]`
    /// 2. 若 cmd ≠ Mux，追加地址 + 端口
    /// 3. 追加 padding（随机长度，最多 16B）
    /// 4. 追加 FNV1a 校验和（4B BE）
    /// 5. 用 cmd_key 通过 `seal_vmess_aead_header` 加密整个 buffer
    ///
    /// # Errors
    ///
    /// - [`VmessError::AeadReadFailed`]：AEAD 加密失败。
    /// - [`VmessError::DomainTooLong`]：目标域名超过 1 字节线长上限（GH #535）。
    pub fn encode_request_header(
        &self,
        header: &RequestHeader,
        cmd_key: &[u8; 16],
    ) -> Result<Vec<u8>> {
        // 取账户（Go 端是 `header.User.Account.(*vmess.MemoryAccount)`）
        // Rust 端 RequestHeader.user 是 Option<MemoryUser>，且本地没有 account 信息
        // 这里要求调用方在传入前确保 header.user.account 已设；本函数只用 cmd_key 参数

        let mut buffer: Vec<u8> = Vec::with_capacity(64);
        // 1B version
        buffer.push(crate::encoding::VERSION);

        // 16B IV + 16B key
        buffer.extend_from_slice(&self.request_body_iv);
        buffer.extend_from_slice(&self.request_body_key);

        // 1B response header
        buffer.push(self.response_header);

        // 1B option
        buffer.push(header.option.bits());

        // padding len (high 4 bits) + security (low 4 bits)
        use rand::RngCore;
        let mut pad_buf = [0u8; 1];
        rand::rng().fill_bytes(&mut pad_buf);
        let padding_len = (pad_buf[0] as usize) % 16;
        let security_byte = (u8::try_from(padding_len << 4).unwrap_or(0)) | header.security.as_u8();
        buffer.push(security_byte);

        // 1B reserved
        buffer.push(0);

        // 1B command
        let vmess_cmd = VmessCommand::from(header.command);
        buffer.push(vmess_cmd.as_u8());

        // 地址 + 端口（非 Mux）
        if vmess_cmd != VmessCommand::Mux {
            let addr = header.destination.address();
            let port = header.destination.port().value();
            write_address_port(&mut buffer, addr, port)?;
        }

        // padding
        if padding_len > 0 {
            let mut pad = vec![0u8; padding_len];
            rand::rng().fill_bytes(&mut pad);
            buffer.extend_from_slice(&pad);
        }

        // FNV1a 4B BE 校验和
        let auth = authenticate(&buffer);
        buffer.extend_from_slice(&auth.to_be_bytes());

        // AEAD seal
        // 713x6 台账：VMess AEAD header seal 时间戳为协议 wire 字段（Go
        // sealVMessAEADHeader time.Now() 对齐）；encoding 层纯 codec 无 ctx。
        #[allow(
            clippy::disallowed_methods,
            reason = "VMess AEAD seal 时间戳 wire 字段；encoding 纯 codec 无 ctx 注入面（713x6 台账：结构性不可达→出口已就位 xray-frame::compat::clock，待迁）"
        )]
        let now =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        aead::seal_vmess_aead_header(cmd_key, &buffer, now).map_err(|e| match e {
            SealHeaderError::InvalidKeyLength(n) => {
                VmessError::Other(format!("cmd_key length mismatch: {n}"))
            },
            SealHeaderError::PayloadTooLarge(n) => {
                VmessError::Other(format!("request header payload too large: {n}"))
            },
            SealHeaderError::Crypto(c) => VmessError::Crypto(c),
        })
    }

    /// 编码请求 body：把明文 data 加密为 chunk 流写入 writer。
    ///
    /// 对应 Go `EncodeRequestBody`。
    ///
    /// # 算法
    ///
    /// 1. 构造 AES-128-GCM cipher（key = `request_body_key`）
    /// 2. 构造 ChunkNonce 生成器（IV = `request_body_iv`，nonce_size = 12）
    /// 3. 选 SizeParser（默认 Plain，`RequestOptionChunkMasking` 选 Shake 留 follow-up）
    /// 4. 调用 `body_chunk::encode_chunk_stream` 分块 seal + 写入
    ///
    /// # Errors
    ///
    /// - [`VmessError::Other`]：security 不支持（当前仅 AES-128-GCM / ChaCha20-Poly1305）
    /// - [`VmessError::Crypto`]：AES key 长度错误
    /// - [`VmessError::Io`]：writer IO 错误
    pub fn encode_request_body<W: std::io::Write>(
        &self,
        request: &RequestHeader,
        data: &[u8],
        writer: &mut W,
    ) -> Result<()> {
        // ponytail: 支持 AES-128-GCM（默认）+ ChaCha20-Poly1305
        let cipher: Box<dyn AeadCipher> = match request.security {
            SecurityType::Aes128Gcm => Box::new(Aes128Gcm::new(&self.request_body_key)?),
            SecurityType::Chacha20Poly1305 => {
                let key = generate_chacha20poly1305_key(&self.request_body_key);
                Box::new(ChaCha20Poly1305Aead::new(&key)?)
            },
            other => {
                return Err(VmessError::Other(format!(
                    "encode_request_body: unsupported security {:?}",
                    other
                )));
            },
        };
        let mut nonce_gen = ChunkNonceAdapter::new(&self.request_body_iv, 12);
        let mut size_parser: Box<dyn SizeParser> =
            if request.option.has(request_option::AUTHENTICATED_LENGTH) {
                Box::new(make_authenticated_length_size_parser(
                    &self.request_body_key,
                    &self.request_body_iv,
                    request.security,
                )?)
            } else if request.option.has(request_option::CHUNK_MASKING) {
                Box::new(ShakeSizeParserAdapter::new(&self.request_body_iv))
            } else {
                Box::new(PlainSizeParser)
            };
        body_chunk::encode_chunk_stream(
            writer,
            data,
            cipher.as_ref(),
            &mut nonce_gen,
            size_parser.as_mut(),
            request.option.has(request_option::GLOBAL_PADDING),
            self.no_termination_signal,
        )?;
        Ok(())
    }

    /// 解码响应头：AEAD 解密响应头 length + payload，返回 ResponseHeader。
    ///
    /// 对应 Go `DecodeResponseHeader`。
    ///
    /// **不排空**：本同步入口只有测试在用（生产走
    /// [`decode_response_header_async`](Self::decode_response_header_async) 或
    /// dispatcher 的 poll 增量解码，抗探测排空在那边）。
    ///
    /// # 算法
    ///
    /// 1. KDF16 派生 len key，KDF 派生 len `IV[:12]`
    /// 2. 读 18B 加密 length，AES-128-GCM Open → 2B length BE u16
    /// 3. KDF16 派生 payload key，KDF 派生 payload `IV[:12]`
    /// 4. 读 (length+16)B 加密 payload，AES-128-GCM Open
    /// 5. 解析 payload: [1B response_header | 1B option | 1B cmd_id | 1B data_len | N B data]
    /// 6. 验证 response_header == self.response_header
    ///
    /// # Errors
    ///
    /// 参见 [`VmessError`] 各变体。
    pub fn decode_response_header<R: std::io::Read>(
        &self,
        reader: &mut R,
    ) -> Result<ResponseHeader> {
        let mut buf = Vec::new();
        let mut need = RESP_HEADER_LEN_SEALED;
        loop {
            let have = buf.len();
            buf.resize(need, 0);
            reader.read_exact(&mut buf[have..])?;
            match self.decode_response_header_from_buf(&buf)? {
                ResponseHeaderProgress::Done(header, _) => return Ok(header),
                ResponseHeaderProgress::Need(n) => need = n,
            }
        }
    }

    /// 从**已读到的字节**解响应头（poll 直挂连接用）。
    ///
    /// 与 [`decode_response_header`](Self::decode_response_header) 同算法、同线上字节，
    /// 唯一区别：字节不够时返回 [`ResponseHeaderProgress::Need`] 而不是报错——服务端会把
    /// 响应头缓冲到首块下行数据才 flush（Go `SetFlushNext`），**半截响应头是正常中间态**。
    ///
    /// # Errors
    ///
    /// 同 [`decode_response_header`](Self::decode_response_header)（仅在实际解出的字节非法时）。
    pub(crate) fn decode_response_header_from_buf(
        &self,
        buf: &[u8],
    ) -> Result<ResponseHeaderProgress> {
        // 1. 派生 len key/IV
        let len_key = aead::kdf16(&self.response_body_key, &[consts::AEAD_RESP_HEADER_LEN_KEY]);
        let len_iv_full = aead::kdf(&self.response_body_iv, &[consts::AEAD_RESP_HEADER_LEN_IV]);
        let len_cipher = Aes128Gcm::new(&len_key)?;

        // 2. 18B 加密 length + AEAD Open
        if buf.len() < RESP_HEADER_LEN_SEALED {
            return Ok(ResponseHeaderProgress::Need(RESP_HEADER_LEN_SEALED));
        }
        let decrypted_len_bytes = len_cipher
            .open(&len_iv_full[..12], &[], &buf[..RESP_HEADER_LEN_SEALED])
            .map_err(|_| VmessError::DecryptResponseHeaderLengthFailed)?;
        if decrypted_len_bytes.len() < 2 {
            return Err(VmessError::ReadResponseHeaderFailed);
        }
        let payload_len = u16::from_be_bytes([decrypted_len_bytes[0], decrypted_len_bytes[1]]);
        let total = RESP_HEADER_LEN_SEALED + usize::from(payload_len) + 16;
        if buf.len() < total {
            return Ok(ResponseHeaderProgress::Need(total));
        }

        // 3. 派生 payload key/IV
        let payload_key =
            aead::kdf16(&self.response_body_key, &[consts::AEAD_RESP_HEADER_PAYLOAD_KEY]);
        let payload_iv_full =
            aead::kdf(&self.response_body_iv, &[consts::AEAD_RESP_HEADER_PAYLOAD_IV]);
        let payload_cipher = Aes128Gcm::new(&payload_key)?;

        // 4. (payload_len+16)B 加密 payload + AEAD Open
        let payload = payload_cipher
            .open(&payload_iv_full[..12], &[], &buf[RESP_HEADER_LEN_SEALED..total])
            .map_err(|_| VmessError::DecryptResponseHeaderPayloadFailed)?;

        // 5. 解析 payload
        if payload.len() < 4 {
            return Err(VmessError::ReadResponseHeaderFailed);
        }
        // 6. 验证 response_header
        if payload[0] != self.response_header {
            return Err(VmessError::UnexpectedResponseHeader {
                expected: self.response_header,
                actual: payload[0],
            });
        }
        let option = Bitmask::new(payload[1]);
        // payload[2] = cmd_id, payload[3] = data_len
        let response_command = Self::parse_response_command(&payload[2..])?;
        Ok(ResponseHeaderProgress::Done(
            ResponseHeader { command: Command::Tcp, option, response_command },
            total,
        ))
    }

    /// 解析 VMess 响应命令。
    ///
    /// 格式：`[1B cmd_id][1B data_len][data_len B data]`
    /// cmd_id=0 → None, cmd_id=1 → SwitchAccount
    fn parse_response_command(payload: &[u8]) -> Result<ResponseCommand> {
        if payload.len() < 2 {
            return Ok(ResponseCommand::None);
        }
        let cmd_id = payload[0];
        let data_len = payload[1] as usize;
        if cmd_id == 0 || data_len == 0 {
            return Ok(ResponseCommand::None);
        }
        let data = payload.get(2..2 + data_len).ok_or(VmessError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "response command data truncated",
        )))?;
        match cmd_id {
            0x01 => {
                // SwitchAccount: [1B addr_type][addr][2B port][1B alterID_count][1B security][N*4B
                // alterIDs] ponytail: 仅解析 detour_tag（host+port），alterID
                // 机制已废弃
                if data.is_empty() {
                    return Ok(ResponseCommand::None);
                }
                let addr_type = data[0];
                let (host, consumed) = match addr_type {
                    0x01 => {
                        // IPv4: 4B
                        if data.len() < 5 {
                            return Ok(ResponseCommand::None);
                        }
                        let ip = <[u8; 4]>::try_from(&data[1..5])
                            .expect("data.len() >= 5 checked above");
                        (Some(Address::IPv4(Ipv4Addr::from(ip))), 5)
                    },
                    0x03 => {
                        // Domain: 1B len + domain
                        if data.len() < 2 {
                            return Ok(ResponseCommand::None);
                        }
                        let domain_len = data[1] as usize;
                        if data.len() < 2 + domain_len {
                            return Ok(ResponseCommand::None);
                        }
                        let domain = String::from_utf8_lossy(&data[2..2 + domain_len]).to_string();
                        (Some(Address::Domain(domain)), 2 + domain_len)
                    },
                    0x04 => {
                        // IPv6: 16B
                        if data.len() < 17 {
                            return Ok(ResponseCommand::None);
                        }
                        let ip = <[u8; 16]>::try_from(&data[1..17])
                            .expect("data.len() >= 17 checked above");
                        (Some(Address::IPv6(Ipv6Addr::from(ip))), 17)
                    },
                    _ => (None, 1),
                };
                let port = if data.len() >= consumed + 2 {
                    u16::from_be_bytes([data[consumed], data[consumed + 1]])
                } else {
                    0
                };
                // detour_tag: 在 Go 中由 DetourConfig 提供，不在 wire 格式中
                // wire 格式的 host:port 用于直接连接，detour_tag 由服务端配置注入
                let detour_tag = None;
                Ok(ResponseCommand::SwitchAccount(SwitchAccountCommand { host, port, detour_tag }))
            },
            _ => Ok(ResponseCommand::None),
        }
    }

    /// 解码响应 body：从 reader 读取 chunk 流解密，返回所有明文。
    ///
    /// 对应 Go `DecodeResponseBody`。
    ///
    /// # 算法
    ///
    /// 1. 构造 AES-128-GCM cipher（key = `response_body_key`）
    /// 2. 构造 ChunkNonce 生成器（IV = `response_body_iv`，nonce_size = 12）
    /// 3. 选 SizeParser（默认 Plain）
    /// 4. 调用 `body_chunk::decode_chunk_stream`
    ///
    /// # Errors
    ///
    /// - [`VmessError::Other`]：security 不支持（当前仅 AES-128-GCM / ChaCha20-Poly1305）
    /// - [`VmessError::Io`]：reader IO 错误（含 EOF）
    /// - [`VmessError::Crypto`]：AEAD 解密失败
    pub fn decode_response_body<R: std::io::Read>(
        &self,
        request: &RequestHeader,
        reader: &mut R,
    ) -> Result<Vec<u8>> {
        // ponytail: 支持 AES-128-GCM（默认）+ ChaCha20-Poly1305
        let cipher: Box<dyn AeadCipher> = match request.security {
            SecurityType::Aes128Gcm => Box::new(Aes128Gcm::new(&self.response_body_key)?),
            SecurityType::Chacha20Poly1305 => {
                let key = generate_chacha20poly1305_key(&self.response_body_key);
                Box::new(ChaCha20Poly1305Aead::new(&key)?)
            },

            other => {
                return Err(VmessError::Other(format!(
                    "decode_response_body: unsupported security {:?}",
                    other
                )));
            },
        };
        let mut nonce_gen = ChunkNonceAdapter::new(&self.response_body_iv, 12);
        let mut size_parser: Box<dyn SizeParser> =
            if request.option.has(request_option::AUTHENTICATED_LENGTH) {
                // AuthenticatedLength 始终用 request_body_key/iv（Go 端双向一致）
                Box::new(make_authenticated_length_size_parser(
                    &self.request_body_key,
                    &self.request_body_iv,
                    request.security,
                )?)
            } else if request.option.has(request_option::CHUNK_MASKING) {
                Box::new(ShakeSizeParserAdapter::new(&self.response_body_iv))
            } else {
                Box::new(PlainSizeParser)
            };
        let plaintext = body_chunk::decode_chunk_stream(
            reader,
            cipher.as_ref(),
            &mut nonce_gen,
            size_parser.as_mut(),
            request.option.has(request_option::GLOBAL_PADDING),
        )?;
        Ok(plaintext)
    }

    /// 构造 chunk nonce 生成器（对应 Go `GenerateChunkNonce(iv, nonce_size)`）。
    ///
    /// 用 `request_body_iv` 初始化，nonce 大小由 AEAD
    /// 算法决定（AES-GCM=12，ChaCha20-Poly1305=12）。
    #[must_use]
    pub fn chunk_nonce_generator(&self, nonce_size: usize) -> ChunkNonceGenerator {
        ChunkNonceGenerator::new(&self.request_body_iv, nonce_size)
    }

    // ========================================================================
    // async 版本（tokio::io::AsyncRead/AsyncWrite）
    // ========================================================================

    /// 编码请求 body（async 版）。
    ///
    /// 逻辑与 [`encode_request_body`](Self::encode_request_body) 相同，
    /// IO 用 `tokio::io::AsyncWrite`。AEAD seal 是 CPU 密集型，直接调同步 API。
    ///
    /// # Errors
    ///
    /// 同 [`encode_request_body`](Self::encode_request_body)。
    pub async fn encode_request_body_async<W: AsyncWrite + Unpin>(
        &self,
        request: &RequestHeader,
        data: &[u8],
        writer: &mut W,
    ) -> Result<()> {
        let cipher: Box<dyn AeadCipher> = match request.security {
            SecurityType::Aes128Gcm => Box::new(Aes128Gcm::new(&self.request_body_key)?),
            SecurityType::Chacha20Poly1305 => {
                let key = generate_chacha20poly1305_key(&self.request_body_key);
                Box::new(ChaCha20Poly1305Aead::new(&key)?)
            },

            other => {
                return Err(VmessError::Other(format!(
                    "encode_request_body_async: unsupported security {:?}",
                    other
                )));
            },
        };
        let mut nonce_gen = ChunkNonceAdapter::new(&self.request_body_iv, 12);
        let mut size_parser: Box<dyn SizeParser> =
            if request.option.has(request_option::AUTHENTICATED_LENGTH) {
                Box::new(make_authenticated_length_size_parser(
                    &self.request_body_key,
                    &self.request_body_iv,
                    request.security,
                )?)
            } else if request.option.has(request_option::CHUNK_MASKING) {
                Box::new(ShakeSizeParserAdapter::new(&self.request_body_iv))
            } else {
                Box::new(PlainSizeParser)
            };
        body_chunk::encode_chunk_stream_async(
            writer,
            data,
            cipher.as_ref(),
            &mut nonce_gen,
            size_parser.as_mut(),
            request.option.has(request_option::GLOBAL_PADDING),
            self.no_termination_signal,
        )
        .await?;
        Ok(())
    }

    /// 解码响应头（async 版）。
    ///
    /// 逻辑与 [`decode_response_header`](Self::decode_response_header) 相同，
    /// IO 用 `tokio::io::AsyncRead`。AEAD open 是 CPU 密集型，直接调同步 API。
    ///
    /// 失败时按 Go `DecodeResponseHeader` 口径先排空连接（行为种子派生的确定性
    /// 字节量，已读字节从预算中扣除）再返回原始错误——不排空就是探测指纹。
    ///
    /// # Errors
    ///
    /// 同 [`decode_response_header`](Self::decode_response_header)。
    pub async fn decode_response_header_async<R: AsyncRead + Unpin + Send>(
        &self,
        reader: &mut R,
    ) -> Result<ResponseHeader> {
        let mut buf = Vec::new();
        let mut need = RESP_HEADER_LEN_SEALED;
        loop {
            let have = buf.len();
            buf.resize(need, 0);
            if let Err(e) = reader.read_exact(&mut buf[have..]).await {
                return Err(self.drain_after_header_error(reader, buf.len(), e.into()).await);
            }
            match self.decode_response_header_from_buf(&buf) {
                Ok(ResponseHeaderProgress::Done(header, _)) => return Ok(header),
                Ok(ResponseHeaderProgress::Need(n)) => need = n,
                Err(e) => return Err(self.drain_after_header_error(reader, buf.len(), e).await),
            }
        }
    }

    /// 解码响应 body（async 版）。
    ///
    /// 逻辑与 [`decode_response_body`](Self::decode_response_body) 相同，
    /// IO 用 `tokio::io::AsyncRead`。
    ///
    /// # Errors
    ///
    /// 同 [`decode_response_body`](Self::decode_response_body)。
    pub async fn decode_response_body_async<R: AsyncRead + Unpin>(
        &self,
        request: &RequestHeader,
        reader: &mut R,
    ) -> Result<Vec<u8>> {
        let cipher: Box<dyn AeadCipher> = match request.security {
            SecurityType::Aes128Gcm => Box::new(Aes128Gcm::new(&self.response_body_key)?),
            SecurityType::Chacha20Poly1305 => {
                let key = generate_chacha20poly1305_key(&self.response_body_key);
                Box::new(ChaCha20Poly1305Aead::new(&key)?)
            },

            other => {
                return Err(VmessError::Other(format!(
                    "decode_response_body_async: unsupported security {:?}",
                    other
                )));
            },
        };
        let mut nonce_gen = ChunkNonceAdapter::new(&self.response_body_iv, 12);
        let mut size_parser: Box<dyn SizeParser> =
            if request.option.has(request_option::AUTHENTICATED_LENGTH) {
                Box::new(make_authenticated_length_size_parser(
                    &self.request_body_key,
                    &self.request_body_iv,
                    request.security,
                )?)
            } else if request.option.has(request_option::CHUNK_MASKING) {
                Box::new(ShakeSizeParserAdapter::new(&self.response_body_iv))
            } else {
                Box::new(PlainSizeParser)
            };
        let plaintext = body_chunk::decode_chunk_stream_async(
            reader,
            cipher.as_ref(),
            &mut nonce_gen,
            size_parser.as_mut(),
            request.option.has(request_option::GLOBAL_PADDING),
        )
        .await?;
        Ok(plaintext)
    }
}

impl Default for ClientSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use xray_common::{
        net::{address::Address, destination::Destination, port::Port},
        protocol::{Command, SecurityType},
        uuid::UUID,
    };

    use super::*;
    use crate::validator::Validator;

    fn sample_cmd_key() -> [u8; 16] {
        let uuid = UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").expect("uuid");
        crate::account::cmd_key_of(&uuid)
    }

    fn sample_request_header_tcp() -> RequestHeader {
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)), Port::new(80));
        RequestHeader::new(crate::encoding::VERSION, Command::Tcp, dest, SecurityType::Aes128Gcm)
    }

    #[test]
    fn new_session_has_random_keys() {
        let s1 = ClientSession::new();
        let s2 = ClientSession::new();
        // 极大概率两次随机会得到不同 key/iv（各 16 字节）
        assert_ne!(s1.request_body_key, s2.request_body_key);
        assert_ne!(s1.request_body_iv, s2.request_body_iv);
        // response_header 只有 1 字节：两次相同属正常（概率 1/256），不能断言不等
        // ——改看多样本，64 次全同的概率是 256^-63，只可能是随机源坏了。
        let mut headers: Vec<u8> = (0..64).map(|_| ClientSession::new().response_header).collect();
        headers.sort_unstable();
        headers.dedup();
        assert!(headers.len() > 1, "response_header 应为随机字节，实际 64 次全同");
    }

    #[test]
    fn response_body_key_derived_from_request_body_key() {
        let s = ClientSession::new();
        let hash = Sha256::digest(s.request_body_key);
        let mut expected = [0u8; 16];
        expected.copy_from_slice(&hash[..16]);
        assert_eq!(s.response_body_key, expected);
    }

    #[test]
    fn response_body_iv_derived_from_request_body_iv() {
        let s = ClientSession::new();
        let hash = Sha256::digest(s.request_body_iv);
        let mut expected = [0u8; 16];
        expected.copy_from_slice(&hash[..16]);
        assert_eq!(s.response_body_iv, expected);
    }

    /// GH #556：`NoTerminationSignal` 是客户端本地开关，只吞掉请求侧终止 chunk。
    #[test]
    fn encode_request_body_no_termination_signal_skips_request_terminator() {
        let mut session = ClientSession::new();
        session.no_termination_signal = true;
        let header = sample_request_header_tcp();
        let mut out = Vec::new();
        session.encode_request_body(&header, b"abc", &mut out).expect("encode");
        // 只有数据 chunk：[2B plain size][3B 明文 + 16B AEAD tag]；无 18B 空终止 chunk。
        assert_eq!(out.len(), 2 + 3 + 16);
    }

    #[test]
    fn encode_request_header_returns_sealed_bytes() {
        let session = ClientSession::new();
        let header = sample_request_header_tcp();
        let cmd_key = sample_cmd_key();
        let sealed = session.encode_request_header(&header, &cmd_key).expect("encode");
        // sealed = authID(16) + encrypted_len(18) + nonce(8) + encrypted_payload(N+16)
        // 至少 16 + 18 + 8 + 16 + 16 = 74 字节
        assert!(sealed.len() > 60);
    }

    #[test]
    fn encode_request_header_aead_can_be_decoded() {
        // 客户端 encode → 服务端 decode 完整往返
        let session = ClientSession::new();
        let header = sample_request_header_tcp();
        let cmd_key = sample_cmd_key();
        let sealed = session.encode_request_header(&header, &cmd_key).expect("encode");

        let mut auth_id = [0u8; 16];
        auth_id.copy_from_slice(&sealed[..16]);
        let mut reader = &sealed[16..];
        let opened = aead::open_vmess_aead_header(&cmd_key, &auth_id, &mut reader).expect("open");

        // 验证解码后的 buffer 结构
        let payload = opened.payload;
        assert_eq!(payload[0], crate::encoding::VERSION);
        // 1B ver + 16B IV + 16B key + 1B resp + 1B opt + 1B sec/pad + 1B reserved + 1B cmd = 38
        // + 2 port + 1 type + 4 ipv4 = 7
        // + 0..16 padding + 4 fnv1a
        assert!(payload.len() >= 38 + 7 + 4);
    }

    #[test]
    fn encode_request_header_mux_skips_address() {
        let session = ClientSession::new();
        let dest = Destination::tcp(Address::Domain("v1.mux.cool".to_string()), Port::new(0));
        let header = RequestHeader::new(
            crate::encoding::VERSION,
            Command::Mux,
            dest,
            SecurityType::Aes128Gcm,
        );
        let cmd_key = sample_cmd_key();
        let sealed = session.encode_request_header(&header, &cmd_key).expect("encode");

        let mut auth_id = [0u8; 16];
        auth_id.copy_from_slice(&sealed[..16]);
        let mut reader = &sealed[16..];
        let opened = aead::open_vmess_aead_header(&cmd_key, &auth_id, &mut reader).expect("open");

        // Mux 不写地址：38 + 0..16 padding + 4 fnv1a
        assert!(opened.payload.len() < 38 + 16 + 16 + 4);
    }

    #[test]
    fn encode_request_body_writes_chunk_stream() {
        let session = ClientSession::new();
        let header = sample_request_header_tcp();
        let mut buf: Vec<u8> = Vec::new();
        session.encode_request_body(&header, b"hello body", &mut buf).expect("encode");
        // 至少包含一个 chunk（2B size + payload + 16B tag）+ 终止 chunk（2B + 16B）
        assert!(buf.len() > 2 + 16);
    }

    #[test]
    fn decode_response_header_roundtrip_with_server_encode() {
        // 客户端 decode_response_header ↔ 服务端 encode_response_header 往返
        use xray_common::protocol::ResponseHeader;

        use crate::{
            encoding::server::{ServerSession, SessionHistory},
            validator::{MemoryUser, TimedUserValidator},
        };

        let validator = TimedUserValidator::new();
        let history = SessionHistory::new();
        let uuid = UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").expect("uuid");
        let account = crate::account::MemoryAccount::new(uuid);
        let user = MemoryUser::new("alice@example.com", account);
        validator.add(user).expect("add");

        let client_session = ClientSession::new();
        let mut server = ServerSession::new(&validator, &history);
        // 手动同步 server 的 request_body_key/iv 与 client 一致
        server.request_body_key = client_session.request_body_key;
        server.request_body_iv = client_session.request_body_iv;
        // 手动同步 server.response_header（否则 encode 写的字节 ≠ client 期望）
        server.response_header = client_session.response_header;

        let resp_header = ResponseHeader {
            command: Command::Tcp,
            option: Bitmask::new(0),
            response_command: ResponseCommand::None,
        };
        let mut buf: Vec<u8> = Vec::new();
        server.encode_response_header(&resp_header, &mut buf).expect("server encode");

        let mut reader = &buf[..];
        let decoded = client_session.decode_response_header(&mut reader).expect("client decode");
        assert_eq!(decoded.option.bits(), 0);
    }

    /// 响应头**半截**是正常中间态（Go `SetFlushNext` 把响应头缓冲到首块下行数据）：
    /// 按已读字节解时，任何真前缀都只能返回 `Need`，**禁止报错**；整头到齐才 `Done`。
    ///
    /// 判别器覆盖两段：① < 18B（连长度段都不够）② 18B ≤ n < 全长（长度已解出、
    /// payload 半截）——② 是旧 `read_exact` 形态唯一会阻塞的窗口，也是直挂 poll 形态
    /// 最容易误报错的位置。
    #[test]
    fn response_header_partial_bytes_needs_more_without_error() {
        use xray_common::protocol::ResponseHeader;

        use crate::{
            encoding::server::{ServerSession, SessionHistory},
            validator::{MemoryUser, TimedUserValidator},
        };

        let validator = TimedUserValidator::new();
        let history = SessionHistory::new();
        let uuid = UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").expect("uuid");
        validator
            .add(MemoryUser::new("bob@example.com", crate::account::MemoryAccount::new(uuid)))
            .expect("add");
        let client_session = ClientSession::new();
        let mut server = ServerSession::new(&validator, &history);
        server.request_body_key = client_session.request_body_key;
        server.request_body_iv = client_session.request_body_iv;
        server.response_header = client_session.response_header;

        let resp_header = ResponseHeader {
            command: Command::Tcp,
            option: Bitmask::new(0),
            response_command: ResponseCommand::None,
        };
        let mut wire: Vec<u8> = Vec::new();
        server.encode_response_header(&resp_header, &mut wire).expect("server encode");
        assert!(wire.len() > RESP_HEADER_LEN_SEALED, "响应头必须跨过第二段才有判别力");

        for n in 0..wire.len() {
            match client_session
                .decode_response_header_from_buf(&wire[..n])
                .expect("半截响应头不得报错")
            {
                ResponseHeaderProgress::Need(need) => {
                    assert!(n < need, "Need({need}) 必须大于已有 {n} 字节");
                },
                ResponseHeaderProgress::Done(..) => panic!("{n}B 不足以解出响应头"),
            }
        }
        match client_session.decode_response_header_from_buf(&wire).expect("整头") {
            ResponseHeaderProgress::Done(decoded, used) => {
                assert_eq!(decoded.option.bits(), 0);
                assert_eq!(used, wire.len(), "消费字节数必须等于响应头线长");
            },
            ResponseHeaderProgress::Need(need) => panic!("整头到齐仍报缺 {need}B"),
        }
    }

    #[test]
    fn decode_response_body_roundtrip_with_server_encode() {
        // 客户端 decode_response_body ↔ 服务端 encode_response_body 往返
        use crate::{
            encoding::server::{ServerSession, SessionHistory},
            validator::{MemoryUser, TimedUserValidator},
        };

        let validator = TimedUserValidator::new();
        let history = SessionHistory::new();
        let uuid = UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").expect("uuid");
        let account = crate::account::MemoryAccount::new(uuid);
        let user = MemoryUser::new("alice@example.com", account);
        validator.add(user).expect("add");

        let client_session = ClientSession::new();
        let mut server = ServerSession::new(&validator, &history);
        server.request_body_key = client_session.request_body_key;
        server.request_body_iv = client_session.request_body_iv;
        // encode_response_body 依赖 response_body_key/iv，手动同步
        server.response_body_key = client_session.response_body_key;
        server.response_body_iv = client_session.response_body_iv;

        let header = sample_request_header_tcp();
        let payload = b"response body payload from server";
        let mut buf: Vec<u8> = Vec::new();
        server.encode_response_body(&header, payload, &mut buf).expect("server encode");

        let mut reader = &buf[..];
        let decoded =
            client_session.decode_response_body(&header, &mut reader).expect("client decode");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn chunk_nonce_generator_uses_request_body_iv() {
        let session = ClientSession::new();
        let mut nonce_gen = session.chunk_nonce_generator(12);
        let nonce = nonce_gen.next();
        assert_eq!(nonce.len(), 12);
        // 前 2 字节是 count=0
        assert_eq!(nonce[0], 0);
        assert_eq!(nonce[1], 0);
        // 后 10 字节来自 request_body_iv[2..12]（nonce_size=12）
        assert_eq!(&nonce[2..], &session.request_body_iv[2..12]);
    }

    #[test]
    fn session_default_eq_new() {
        let _ = ClientSession::default();
    }

    #[test]
    fn session_clone_preserves_keys() {
        let s1 = ClientSession::new();
        let s2 = s1.clone();
        assert_eq!(s1.request_body_key, s2.request_body_key);
        assert_eq!(s1.request_body_iv, s2.request_body_iv);
        assert_eq!(s1.response_header, s2.response_header);
    }

    /// GH #543（Go `DecodeResponseHeader` 的 readDrainer 口径）：长度段 AEAD
    /// 失败时先把已读的 18B 计入预算，再排空剩余预算字节，最后返回原始错误。
    #[tokio::test]
    async fn decode_response_header_async_drains_budget_after_length_failure() {
        let session = ClientSession::with_behavior_seed(1_967_772_642_352_020_455);
        let budget = session.header_drain_remaining();
        assert!((1706..1758).contains(&budget), "drain budget {budget}");

        // 18B 垃圾长度段（tag 必错）+ 足够排空的后续字节。
        let mut reader = std::io::Cursor::new(vec![0u8; 8192]);
        let err = session.decode_response_header_async(&mut reader).await.unwrap_err();
        assert!(matches!(err, VmessError::DecryptResponseHeaderLengthFailed), "{err:?}");
        assert_eq!(reader.position() as usize, budget, "已读 18B 计入预算，余量须全部排空");
    }

    /// 排空只发生在失败路径：成功解出的响应头不得吃掉 body 字节。
    #[tokio::test]
    async fn decode_response_header_async_does_not_drain_on_success() {
        use crate::{
            encoding::server::{ServerSession, SessionHistory},
            validator::{MemoryUser, TimedUserValidator},
        };

        let validator = TimedUserValidator::new();
        let history = SessionHistory::new();
        let uuid = UUID::parse("66ad4540-b58c-4ad2-9926-ea63445a9b57").expect("uuid");
        validator
            .add(MemoryUser::new("alice@example.com", crate::account::MemoryAccount::new(uuid)))
            .expect("add");
        let session = ClientSession::with_behavior_seed(42);
        let mut server = ServerSession::new(&validator, &history);
        server.request_body_key = session.request_body_key;
        server.request_body_iv = session.request_body_iv;
        server.response_body_key = session.response_body_key;
        server.response_body_iv = session.response_body_iv;
        // 响应头首字节必须回显客户端期望值（Go 服务端 echo RequestHeader.responseHeader）。
        server.response_header = session.response_header;

        let mut wire: Vec<u8> = Vec::new();
        server
            .encode_response_header(&ResponseHeader::new(Command::Tcp), &mut wire)
            .expect("server encode header");
        let header_len = wire.len();
        wire.extend_from_slice(b"body-bytes-must-survive");

        let mut reader = std::io::Cursor::new(wire);
        session.decode_response_header_async(&mut reader).await.expect("header");
        assert_eq!(reader.position() as usize, header_len, "成功路径只消费响应头字节");
    }
}
