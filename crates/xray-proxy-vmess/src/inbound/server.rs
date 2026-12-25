//! VMess inbound server：accept TCP → decode_request_header → body chunk pump → dispatch。
//!
//! 对应 Go `app/proxyman/inbound/always.go::handle_connection` +
//! `proxy/vmess/inbound/inbound.go::Process`。最小端到端切片：
//! TCP accept → decode_request_header_async → RequestHeader → Destination →
//! body chunk pump（duplex + 双向 AEAD 加解密）→ `DispatchHandler::dispatch(dest, link)`。
//!
//! 不含：TLS 包装（raw TCP）、XUDP。Mux command 与 TCP 同路径（dest 恒
//! `v1.mux.cool:0`，carrier 由上层 MuxCarrierHandler 接管）。

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xray_app_dispatcher::{
    DispatchHandler, OutboundHandlerManager, UdpDispatchSession, default::SimpleOhm,
};
use xray_buf::io::{Reader, Writer};
use xray_common::{
    net::destination::Destination,
    protocol::{Command, ResponseCommand, ResponseHeader, SecurityType},
};
use xray_crypto::aead::{AeadCipher, Aes128Gcm, ChaCha20Poly1305Aead};
use xray_frame::{PluginContext, deadline::Budget};
use xray_transport::{
    link::Link,
    system_listener::InboundTcpListener,
    tls_handshake_gate::{TLS_HANDSHAKE_TIMEOUT, accept_stream_with_timeout},
};

use crate::{
    encoding::{
        ChunkNonceGenerator,
        body_chunk::{
            PlainSizeParser, ShakeSizeParserAdapter, SizeParser,
            make_authenticated_length_size_parser, read_size_field_or_eof_async,
        },
        generate_chacha20poly1305_key,
        server::{ServerSession, SessionHistory},
    },
    inbound::chunk_stream::{ChunkReader, ChunkWriter, ClosingPipeWriter},
    request_option,
    validator::TimedUserValidator,
};

/// VMess body 加密枚举：统一 Aes128Gcm / ChaCha20Poly1305 两种安全类型为同一类型，
/// 供 pump 函数泛型使用（避免 `Box<dyn AeadCipher>` 跨 await 的 Send 问题）。
#[allow(clippy::large_enum_variant)] // 双算法 variant 尺寸差是协议事实，Box 化徒增间接
pub(crate) enum BodyCipher {
    Aes(Aes128Gcm),
    Chacha(ChaCha20Poly1305Aead),
}

impl AeadCipher for BodyCipher {
    fn nonce_size(&self) -> usize {
        match self {
            BodyCipher::Aes(c) => c.nonce_size(),
            BodyCipher::Chacha(c) => c.nonce_size(),
        }
    }

    fn tag_size(&self) -> usize {
        match self {
            BodyCipher::Aes(c) => c.tag_size(),
            BodyCipher::Chacha(c) => c.tag_size(),
        }
    }

    fn key_size(&self) -> usize {
        match self {
            BodyCipher::Aes(c) => c.key_size(),
            BodyCipher::Chacha(c) => c.key_size(),
        }
    }

    fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, xray_crypto::aead::CryptoError> {
        match self {
            BodyCipher::Aes(c) => c.seal(nonce, aad, plaintext),
            BodyCipher::Chacha(c) => c.seal(nonce, aad, plaintext),
        }
    }

    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, xray_crypto::aead::CryptoError> {
        match self {
            BodyCipher::Aes(c) => c.open(nonce, aad, ciphertext),
            BodyCipher::Chacha(c) => c.open(nonce, aad, ciphertext),
        }
    }

    fn seal_into(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), xray_crypto::aead::CryptoError> {
        match self {
            BodyCipher::Aes(c) => c.seal_into(nonce, aad, plaintext, out),
            BodyCipher::Chacha(c) => c.seal_into(nonce, aad, plaintext, out),
        }
    }

    fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &'a mut [u8],
    ) -> Result<&'a mut [u8], xray_crypto::aead::CryptoError> {
        match self {
            BodyCipher::Aes(c) => c.open_in_place(nonce, aad, ciphertext),
            BodyCipher::Chacha(c) => c.open_in_place(nonce, aad, ciphertext),
        }
    }

    /// 原地 seal（数据面下行热路径）：不覆写则落到 trait 默认实现 seal+split，
    /// 会静默把载荷再搬一遍。
    fn seal_in_place_with_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        payload: &mut [u8],
        tag: &mut [std::mem::MaybeUninit<u8>],
    ) -> Result<(), xray_crypto::aead::CryptoError> {
        match self {
            BodyCipher::Aes(c) => c.seal_in_place_with_tag(nonce, aad, payload, tag),
            BodyCipher::Chacha(c) => c.seal_in_place_with_tag(nonce, aad, payload, tag),
        }
    }
}

/// Pump 单次 read 缓冲（与 body_chunk `DEFAULT_PAYLOAD_SIZE` 对齐）。
const PUMP_BUF: usize = 8192;

/// VMess UDP 会话空闲淘汰时限（Go `transport/internet/udp/dispatcher.go`
/// `getInboundRay` 的 `CancelAfterInactivity(..., time.Minute)`）。
///
/// 上行结束不再用固定 500ms 收尾窗（旧行为会把晚于 500ms 的回包静默丢弃，
/// GH #548）：改为按该一分钟空闲窗存活，任一方向有活动即续期（Go vmess
/// `requestDone`/`transferResponse` 的 `buf.UpdateActivity(timer)` 同款）。
const VMESS_UDP_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// 裸 TCP/Unix 连接的认证失败 drain 准入（GH #546）。
///
/// Go `Handler.Process`（inbound.go:233-237）只在 stats 解包后的具体类型是
/// `*net.TCPConn` / `*net.UnixConn` 时 drain；`tcpSettings.header` 与 finalmask
/// 包装后不再是该类型 ⇒ 不 drain。TLS 分支由调用方恒传 `false`。
fn drains_plain_stream(header_auth: bool, masked: bool) -> bool {
    !header_auth && !masked
}

/// VMess inbound 服务入口。
///
/// 绑定 `listener` 监听，每个连接 spawn 独立 task：
/// 1. `decode_request_header_async` 解析 VMess 请求头（含 AuthID + AEAD 解密 + 反重放）
/// 2. TCP 命令读 address+port → `Destination`；Mux 命令 dest 恒 `v1.mux.cool:0`
/// 3. `encode_response_header_async` 发送响应头（客户端收到后开始 body 流）
/// 4. body chunk pump：duplex 桥接，客户端→server 方向解密 chunks 为明文交给 dispatch， dispatch
///    回的明文按 chunk 格式加密发回客户端
///
/// # 参数
/// - `listener`：已绑定的 TCP listener
/// - `ohm`：出站管理器（至少有 default handler）。生产装配（xray-core `per_inbound_ohm`）把 default
///   替换为携带 inbound tag 与 sniffing 配置的 `InboundDispatchHandler`：本函数取出的 handler 即经
///   `DefaultDispatcher` 的路由分发入口（Go `dispatcher.DispatchLink`），`dispatch_with_access`
///   把认证用户 email/level 带进会话（GH #538/#549）。
/// - `validator`：VMess 用户 validator（AuthID → MemoryUser）
///
/// # 错误
/// accept 循环自身错误返回；单个连接错误只 log 不中断循环。
///
/// # 限制
/// 仅支持 `Aes128Gcm` + `Chacha20Poly1305` + `PlainSizeParser`（默认 body 选项）。
/// `AUTHENTICATED_LENGTH` / `CHUNK_MASKING` 选项 warn 后关闭连接（YAGNI）。
pub async fn serve_vmess(
    ctx: std::sync::Arc<PluginContext>,
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    validator: Arc<TimedUserValidator>,
    tls: Option<Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>>,
    // sm80④：装配层传 policy_for_level(level).timeout.handshake（Go
    // server.go::Process SetReadDeadline(policy)）；测试可传短值。
    handshake_timeout: std::time::Duration,
) -> std::io::Result<()> {
    // Go VMess inbound 无 detour 字段：认证后经 dispatcher.DispatchLink 路由。
    // 生产装配传入的 ohm default = per-inbound InboundDispatchHandler（DefaultDispatcher
    // 路由包装）；此处取它作分发入口，不绕过路由/嗅探/统计（GH #549）。
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let history = Arc::new(SessionHistory::new());
    // 长驻清理循环归 component 域（bd 34nb2）；scope 随本 serve future 存活。
    let cleanup_scope = xray_frame::scope::ComponentScope::new("vmess-session-cleanup");
    history.start_cleanup(&cleanup_scope);

    crate::VMESS_LOG.info(format!("vmess inbound listening addr={}", listener.local_addr()?));

    // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；TLS 解包后应用）。
    let header = listener.header_auth().cloned();

    loop {
        // finalmask.tcp 在 accept 后立即套上（wire 最外层，TLS 握手在其内）。
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                crate::VMESS_LOG.warn(format!("vmess accept failed error={e}"));
                continue;
            },
        };

        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let history = Arc::clone(&history);
        let tls = tls.clone();
        let header = header.clone();
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可；拒发 typed 由 ConnScope 分流件留痕，连接随闭包 drop。
        let _ = ctx.spawn_conn(async move {
            let result = if let Some(acc) = tls {
                match accept_stream_with_timeout(acc.accept(stream), TLS_HANDSHAKE_TIMEOUT).await {
                    Ok(tls_stream) => {
                        // Go hub.go:106-113：TLS 解包后 authConfig.Server（伪装在 TLS
                        // 隧道内）。
                        let conn = xray_transport::headers::conn::maybe_wrap_server(
                            tls_stream,
                            header.as_deref(),
                        );
                        handle_connection(
                            conn,
                            &handler,
                            &validator,
                            &history,
                            false,
                            handshake_timeout,
                        )
                        .await
                    },
                    // 半开连接在窗尾被清：预期丢弃走 debug（R-1，audit 2026-11-15）。
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        crate::VMESS_LOG.debug(format!(
                            "vmess TLS handshake timeout after {TLS_HANDSHAKE_TIMEOUT:?}, \
                             closing silent connection peer={peer}"
                        ));
                        return;
                    },
                    Err(e) => {
                        crate::VMESS_LOG.warn(format!("vmess TLS accept failed error={e}"));
                        return;
                    },
                }
            } else {
                // GH #546 / Go inbound.go:233-237：drain 准入只看统计解包后的**具体
                // 连接类型**（*net.TCPConn/*net.UnixConn）。header-auth 与 finalmask
                // 包装后的流不再是裸连接，不 drain；TLS 分支恒不 drain。
                let is_drain = drains_plain_stream(header.is_some(), stream.plain().is_none());
                let conn =
                    xray_transport::headers::conn::maybe_wrap_server(stream, header.as_deref());
                handle_connection(conn, &handler, &validator, &history, is_drain, handshake_timeout)
                    .await
            };
            if let Err(e) = result {
                // Go vmess inbound.go:250：拒绝 AtInfo + RemoteAddr。
                crate::VMESS_LOG
                    .info(format!("vmess connection ended with error peer={peer} error={e}"));
            }
        });
    }
}

pub async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    handler: &Arc<dyn DispatchHandler>,
    validator: &Arc<TimedUserValidator>,
    history: &Arc<SessionHistory>,
    is_drain: bool,
    // sm80④：policy Timeouts.Handshake（Go server.go::Process SetReadDeadline）
    handshake_timeout: std::time::Duration,
) -> std::io::Result<()> {
    // 写聚合（bd lqvkk）：整流包一层——响应帧写进积压攒批（预算 32KiB），
    // 读腿回合边界（请求读将 Pending 前）非阻塞推积压，串行因果链不断。
    // env 门 XRAY_WRITE_AGG=0 关闭（对照测量）。
    let stream = xray_buf::writeagg::maybe_wrap_stream(stream);
    let (mut stream_r, mut stream_w) = tokio::io::split(stream);

    // 1. decode VMess 请求头（async：先读 16B auth_id → AEAD 解密 → 解析）
    let mut session = ServerSession::new(validator, history);
    // Go `server.go::Process`：conn.SetReadDeadline(Timeouts.Handshake) 一次性
    // 覆盖 decode 与 drain 总时长（绝对 deadline 语义）。sm80④ 起由装配层注入。
    // 面 3 步 3：预算入口统一走 xray-frame deadline（Tokio 源 = tokio 虚拟钟，
    // `tokio::time::advance` 语义不变；713x6「禁换 std/Clock」仍成立——只换
    // 入口，未换时钟实现）。
    //
    // 形态取构造式 `deadline::timeout(fut, remaining())` 而非
    // `BudgetDeadline::timeout` 的 async-fn 形态：本 fn 是巨型 future（尾部
    // `join!(up, relay)`），async-fn 包装逐站点撑大（实测单测线程 2MiB 栈 →
    // STATUS_STACK_OVERFLOW）；构造式返回具名 `Timeout<F>`，与裸
    // `tokio::time::timeout` 同体积，绝对截止点由 `remaining()` 每次现算承接
    // （漂移 = 计算间隙，纳秒级）。
    let handshake_deadline = Budget::tokio().deadline(handshake_timeout);
    let decoded = match xray_frame::deadline::timeout(
        session.decode_request_header_async(&mut stream_r),
        handshake_deadline.remaining(),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "vmess handshake read timeout")
                .into())
        },
    };
    let (header, user) = match decoded {
        Ok(v) => v,
        Err(e) => {
            let err = std::io::Error::other(format!("vmess decode header: {e}"));
            // Go `server.go::DecodeRequestHeader`：只有 authID 查表失败与 AEAD 头
            // 读/解密失败先 AcknowledgeReceive 再 drain（裸 TCP/Unix）；初始 16B
            // 短读与解密后校验失败（checksum/地址/重放会话/security）直接关闭。
            if is_drain {
                if let Some(aead_bytes) = e.drain_ack_bytes() {
                    use xray_common::drain::{BehaviorSeedLimitedDrainer, Drainer as _};
                    let drainer = BehaviorSeedLimitedDrainer::new(
                        crate::validator::Validator::behavior_seed(validator.as_ref()) as i64,
                        16 + 38,
                        3266,
                        64,
                    );
                    // drainConnection 恒 acknowledge buffer.Len()=16（auth_id）；
                    // AEAD 解密失败分支另 acknowledge AEAD 层精确 bytesRead。
                    drainer.acknowledge_receive(16);
                    drainer.acknowledge_receive(aead_bytes);
                    // drain 受同一 handshake deadline 限制（Go SetReadDeadline 覆盖
                    // decode+drain 总时长）。
                    let _ = xray_frame::deadline::timeout(
                        drainer.drain(&mut stream_r),
                        handshake_deadline.remaining(),
                    )
                    .await;
                }
            }
            return Err(err);
        },
    };

    // 用户删除关在途连接（Go 760df396：ctx 派生自 account.Ctx）：令牌随连接
    // 全程观察，取消即 drop 本连接处理 future（TCP join / UDP pump 同口）。
    let user_cancel = user.account.cancel.token();
    if user_cancel.is_cancelled() {
        return Ok(());
    }

    // 2. TCP/UDP/Mux 同走数据路径。Mux command 无地址字段，decode 已把 dest 钉为
    //    `v1.mux.cool:0`（Go encoding/server.go:207-211）——carrier 拦截不在本层， 由上层
    //    MuxCarrierHandler（Go proxyman always.go:89 `mux.NewServer`）按 dest 域名接管，与 vless
    //    入站同构。

    // 3. 构造 SizeParser（支持 AUTHENTICATED_LENGTH / CHUNK_MASKING / Plain 三条路径）
    let req_key = session.request_body_key;
    let req_size_parser: Box<dyn SizeParser + Send> =
        if header.option.has(request_option::AUTHENTICATED_LENGTH) {
            match make_authenticated_length_size_parser(
                &req_key,
                &session.request_body_iv,
                header.security,
            ) {
                Ok(sp) => Box::new(sp),
                Err(e) => {
                    return Err(std::io::Error::other(format!("vmess auth_len size parser: {e}")));
                },
            }
        } else if header.option.has(request_option::CHUNK_MASKING) {
            Box::new(ShakeSizeParserAdapter::new(&session.request_body_iv))
        } else {
            Box::new(PlainSizeParser)
        };
    let resp_size_parser: Box<dyn SizeParser + Send> =
        if header.option.has(request_option::AUTHENTICATED_LENGTH) {
            match make_authenticated_length_size_parser(
                &req_key,
                &session.request_body_iv,
                header.security,
            ) {
                Ok(sp) => Box::new(sp),
                Err(e) => {
                    return Err(std::io::Error::other(format!("vmess auth_len size parser: {e}")));
                },
            }
        } else if header.option.has(request_option::CHUNK_MASKING) {
            Box::new(ShakeSizeParserAdapter::new(&session.response_body_iv))
        } else {
            Box::new(PlainSizeParser)
        };
    let global_padding = header.option.has(request_option::GLOBAL_PADDING);
    // Go `proxy/vmess/inbound/inbound.go:217`：`request.Option.Has(ChunkStream) &&
    // !account.NoTerminationSignal` —— 只看**服务端账户**（config `users[].experiments`，
    // k873k G-11）；请求 option 字节没有该位（GH #556：0x80 是本仓自造，Go 对保留位
    // 无语义，对端置位不得改变服务端响应帧）。
    let no_termination = user.account.no_termination_signal;

    // 5. 发送响应头（客户端收到后开始 body 流）
    let resp_header = ResponseHeader {
        command: header.command,
        option: header.option,
        response_command: ResponseCommand::None,
    };
    session
        .encode_response_header_async(&resp_header, &mut stream_w)
        .await
        .map_err(|e| std::io::Error::other(format!("vmess encode response header: {e}")))?;

    // 4. 取 dest + body 加密状态（已由 parse_decoded_header_payload 填充）
    let dest = header.destination.clone();
    let req_iv = session.request_body_iv;
    let resp_iv = session.response_body_iv;

    // 6. 构造 body ciphers（按 request.security 分支，与 encoding/server.rs 同语义）
    // 6. 构造 body ciphers（按 request.security 分支，统一封装为 BodyCipher 避免类型不匹配）
    let (req_cipher, resp_cipher): (BodyCipher, BodyCipher) = match header.security {
        SecurityType::Aes128Gcm => {
            let r = Aes128Gcm::new(&session.request_body_key)
                .map_err(|e| std::io::Error::other(format!("vmess aes128 req key: {e}")))?;
            let s = Aes128Gcm::new(&session.response_body_key)
                .map_err(|e| std::io::Error::other(format!("vmess aes128 resp key: {e}")))?;
            (BodyCipher::Aes(r), BodyCipher::Aes(s))
        },
        SecurityType::Chacha20Poly1305 => {
            let rk = generate_chacha20poly1305_key(&session.request_body_key);
            let r = ChaCha20Poly1305Aead::new(&rk)
                .map_err(|e| std::io::Error::other(format!("vmess chacha req key: {e}")))?;
            let sk = generate_chacha20poly1305_key(&session.response_body_key);
            let s = ChaCha20Poly1305Aead::new(&sk)
                .map_err(|e| std::io::Error::other(format!("vmess chacha resp key: {e}")))?;
            (BodyCipher::Chacha(r), BodyCipher::Chacha(s))
        },

        other => {
            return Err(std::io::Error::other(format!("vmess unsupported security: {other:?}")));
        },
    };

    // 7. TCP：直挂 dispatch pipe（无中转层，背压 16KiB 同旧 duplex 形态）；
    // UDP：chunk 即 packet（Go 非 cone 语义）
    // 会话 policy 层级：`ForLevel(request.User.Level)`（Go
    // `proxy/vmess/inbound/inbound.go:276`）——dispatcher 据此取 per-level
    // policy（buffer 上限 + connIdle）。VMess 无已认证前的 per-user 读点，
    // 层级只能来自认证后的 user。
    let access = xray_app_dispatcher::AccessContext {
        email: user.email.clone(),
        level: user.level,
        // Go `proxy/vmess/inbound/inbound.go:265`：`inbound.Name = "vmess"`——协议名随
        // 会话进 dispatcher（XUDP cone 白名单判定、loopback/access 透传等消费，GH #549）。
        inbound_name: "vmess".to_string(),
        user_cancel: Some(user_cancel.clone()),
        ..Default::default()
    };
    if header.command == Command::Udp {
        let fut = pump_udp_session(
            stream_r,
            stream_w,
            &dest,
            Arc::clone(handler),
            req_cipher,
            resp_cipher,
            req_iv,
            resp_iv,
            req_size_parser,
            resp_size_parser,
            global_padding,
            no_termination,
            access,
        );
        return match user_cancel.run_until_cancelled(fut).await {
            Some(r) => r,
            None => Ok(()),
        };
    }

    // 7. TCP：chunk 编解码 + **MultiBuffer 中转**（Go `proxy/vmess/inbound` 同构）。 旧实现是「wire
    //    ↔ chunk 泵 ↔ `tokio::io::duplex`（**字节**环）↔ dispatch」—— 字节环每方向固定多 2 遍用户态
    //    memcpy；改为 MultiBuffer pipe 后载荷**零搬运** （Buffer 所有权在 pipe 里转移）。chunk
    //    帧仍由同一份 `write_chunk_frame` 产出 ⇒ wire 逐字节不变。
    let pipe_opt = xray_buf::pipe::PipeOption {
        // 上限同旧 duplex 环（16 KiB）：满时阻塞 ⇒ 背压语义不变
        limit: 16 * 1024,
        ..Default::default()
    };
    // 请求方向：wire chunk → 明文 MultiBuffer → dispatch
    let (up_r, up_w) = xray_buf::pipe::new_with_option(pipe_opt);
    // 响应方向：dispatch → 明文 MultiBuffer → wire chunk
    let (dn_r, dn_w) = xray_buf::pipe::new_with_option(pipe_opt);
    let link = Link::new(
        Box::new(up_r) as Box<dyn Reader>,
        Box::new(ClosingPipeWriter::new(dn_w)) as Box<dyn Writer>,
    );

    // 上行腿：解密 chunk → pipe → dispatch（读到终止 chunk/EOF 即止；dispatch 不再
    // 消费时继续排空 wire——残留未读字节会让对端收到 RST）。
    let req_task = async move {
        let mut r = ChunkReader::new(stream_r, req_cipher, req_iv, req_size_parser, global_padding);
        let mut w = up_w;
        let result = loop {
            match r.read_multi_buffer().await {
                Ok(mb) if !mb.is_empty() => {
                    if let Err(e) = w.write_multi_buffer(mb).await {
                        // dispatch 不再消费：继续排空 wire（残留未读字节会让对端收到 RST）。
                        while r.read_multi_buffer().await.map(|m| !m.is_empty()).unwrap_or(false) {}
                        break Err(std::io::Error::from(e));
                    }
                },
                Ok(_) => break Ok(()),
                Err(e) => break Err(std::io::Error::from(e)),
            }
        };
        w.shutdown(); // dispatch reader EOF
        result
    };

    // 下行腿：pipe → 装帧 → wire；pipe EOF（dispatch 结束）后写终止 chunk + flush + FIN。
    let resp_task = async move {
        let mut r = dn_r;
        let mut w = ChunkWriter::new(
            stream_w,
            resp_cipher,
            resp_iv,
            resp_size_parser,
            global_padding,
            no_termination,
        );
        let result = loop {
            match r.read_multi_buffer().await {
                Ok(mb) if !mb.is_empty() => {
                    if let Err(e) = w.write_multi_buffer(mb).await {
                        break Err(std::io::Error::from(e));
                    }
                    // bd lqvkk：每批写后 flush 到 wire——响应写端套写聚合壳
                    // （handle_connection 入口整流 wrap）时 poll_write Ok 只是
                    // 进积压，须显式推净；cli 等响应不发新请求，泵挂在读上
                    // 无人再驱动 flush ⇒ 死锁（matrix vmess 0 吞吐实锤）。
                    if let Err(e) = w.flush_wire().await {
                        break Err(std::io::Error::from(e));
                    }
                },
                Ok(_) => break Ok(()),
                Err(xray_buf::io::Error::Eof) => break Ok(()),
                Err(e) => break Err(std::io::Error::from(e)),
            }
        };
        match result {
            // 干净 EOF（pipe 关闭）才补终止 chunk
            Ok(()) => w.shutdown_flush().await,
            Err(e) => {
                // 读/写失败后不得再补发终止 chunk（GH #537）
                w.abort().await;
                Err(e)
            },
        }
    };

    let dispatch_fut = handler.dispatch_with_access(&dest, link, access);
    let join_fut = async {
        let (req_res, resp_res, ()) = tokio::join!(req_task, resp_task, dispatch_fut);
        req_res?;
        resp_res
    };
    match user_cancel.run_until_cancelled(join_fut).await {
        Some(r) => r,
        None => Ok(()),
    }
}
/// 将 payload 加密为单个 response chunk 写入 stream（VMess UDP 会话专用）。
///
/// 与 [`ChunkWriter`] 的 chunk 写法一致；`payload` 为空时即终止 chunk
/// （`seal([])`，客户端 chunk reader 以空明文为流结束信号）。
async fn write_udp_chunk<W: AsyncWrite + Unpin>(
    stream_w: &mut W,
    cipher: &BodyCipher,
    nonce_gen: &mut ChunkNonceGenerator,
    sp: &mut (dyn SizeParser + Send),
    global_padding: bool,
    payload: &[u8],
    chunk_buf: &mut Vec<u8>,
) -> std::io::Result<()> {
    // SHAKE128 流消费顺序：next_padding_len → encode（与 decode 侧对称）
    let padding_size = if global_padding { usize::from(sp.next_padding_len()) } else { 0 };
    let nonce = nonce_gen.next_ref();
    let sb = sp.size_bytes();
    chunk_buf.clear();
    chunk_buf.resize(sb, 0);
    cipher
        .seal_into(nonce, &[], payload, chunk_buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if padding_size > 0 {
        use rand::RngCore;
        let start = chunk_buf.len();
        chunk_buf.resize(start + padding_size, 0);
        rand::rng().fill_bytes(&mut chunk_buf[start..]);
    }
    // size 字段 u16：超出即显式报错（静默回退 u16::MAX 会致收端按 65535 读、错位）
    let size_value = u16::try_from(chunk_buf.len() - sb).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "vmess udp chunk size exceeds u16")
    })?;
    sp.encode(size_value, &mut chunk_buf[..sb])?;
    stream_w.write_all(chunk_buf).await
}

/// VMess UDP 会话（Go 非 cone 语义）：chunk 边界即 UDP packet 边界。
///
/// - up：解密 request chunk → `UdpDispatchSession::send_packet`
/// - down：`UdpDispatchSession::recv_packet` → 加密为 response chunk 写回
///
/// 数据报经 dispatch（routing 规则选择 outbound），不再 per-session 直连
/// raw socket；目标取自 request header，域名不本地解析（outbound 侧解析）。
/// chunk 读取（多次 read_exact）不可取消，up 独立 async block 经 channel
/// 与 relay 循环并发；客户端断开（up EOF）后保留收尾窗口，双侧同退。
#[allow(clippy::too_many_arguments)] // UDP relay 上下文全集（对齐 Go server.UDPSession）
async fn pump_udp_session<R, W>(
    mut stream_r: R,
    mut stream_w: W,
    dest: &Destination,
    handler: Arc<dyn DispatchHandler>,
    req_cipher: BodyCipher,
    resp_cipher: BodyCipher,
    req_iv: [u8; 16],
    resp_iv: [u8; 16],
    mut req_sp: Box<dyn SizeParser + Send>,
    mut resp_sp: Box<dyn SizeParser + Send>,
    global_padding: bool,
    no_termination: bool,
    access: xray_app_dispatcher::AccessContext,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let udp_dest = Destination::udp(dest.address().clone(), dest.port());
    // bd xahsj：失败留痕要用用户身份，但 access 随会话移交后不可读 → 先留一份。
    let user_email = access.email.clone();
    let mut session = UdpDispatchSession::new(handler).with_access(access);

    // up：解密 request chunk（与 pump_request_body 同构）→ channel 交 relay。
    // 读/认证失败必须上抛（GH #537/#503），不得折成干净会话结束；仅 chunk
    // 边界干净 EOF 与 dispatch 侧退出按正常结束处理。
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let up = async move {
        let result: std::io::Result<()> = async {
            let mut nonce_gen = ChunkNonceGenerator::new(&req_iv, 12);
            let mut size_field = Vec::with_capacity(18);
            let mut ciphertext = Vec::with_capacity(PUMP_BUF + 96);
            loop {
                // padding → size → ciphertext → open
                let padding_size =
                    if global_padding { usize::from(req_sp.next_padding_len()) } else { 0 };
                let sb = req_sp.size_bytes();
                size_field.resize(sb, 0);
                // 0 字节 = chunk 边界干净 EOF；半截 size 字段 = 截断 → Err。
                if !read_size_field_or_eof_async(&mut stream_r, &mut size_field).await? {
                    break;
                }
                // 认证失败/长度不足必须上抛（0 = 已认证的终止信号）。
                let total_size = usize::from(
                    req_sp
                        .decode(&size_field)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
                );
                if total_size == 0 {
                    break; // 终止 chunk
                }
                let ciphertext_size = total_size.saturating_sub(padding_size);
                ciphertext.resize(total_size, 0);
                stream_r.read_exact(&mut ciphertext).await?; // 半截密文 = 截断
                let nonce = nonce_gen.next_ref();
                // 空明文 chunk = 请求流终止（chunk writer Close 语义），不作为
                // 数据报转发（dispatch 侧也会丢弃空 payload，转发即死锁）。
                #[allow(clippy::redundant_guards)] // is_empty 守卫表达终止 chunk 语义
                match req_cipher.open_in_place(nonce, &[], &mut ciphertext[..ciphertext_size]) {
                    Ok(packet) if packet.is_empty() => break,
                    Ok(packet) => {
                        // 明文 = ciphertext 原地前缀：truncate 后 take 整缓冲零拷贝
                        // 移交，重建缓冲（容量不变）供下一轮 read_exact 复用。
                        let plaintext_len = packet.len();
                        ciphertext.truncate(plaintext_len);
                        if up_tx.send(std::mem::take(&mut ciphertext)).await.is_err() {
                            break; // relay 已退出
                        }
                        ciphertext = Vec::with_capacity(PUMP_BUF + 96);
                    },
                    Err(e) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("vmess udp request body chunk authentication failed: {e}"),
                        ));
                    },
                }
            }
            Ok(())
        }
        .await;
        drop(up_tx); // 唤醒 relay 退出（错误路径同样要释放）
        result
    };

    // relay：session 双向。up 包 → send_packet（select 分支体内 await，不可
    // 取消，无半帧风险）；recv_packet → 加密写回 stream_w（recv_packet 可
    // 取消：半帧累积在 session 内部，取消不丢数据）。
    let relay = async {
        let mut nonce_gen = ChunkNonceGenerator::new(&resp_iv, 12);
        let mut chunk_buf = Vec::with_capacity(PUMP_BUF + 96);
        let result: std::io::Result<()> = async {
            // 空闲淘汰（Go `transport/internet/udp/dispatcher.go`
            // `CancelAfterInactivity(1min)`）：会话按 [`VMESS_UDP_IDLE`] 存活，
            // 上行/下行任一方向有活动即续期（Go `buf.UpdateActivity(timer)` 同款），
            // 取代旧「up EOF 后固定 500ms 收尾窗」（GH #548：>500ms 的回包被丢）。
            let mut idle = Budget::tokio().deadline(VMESS_UDP_IDLE);
            let mut up_done = false;
            loop {
                let incoming = tokio::select! {
                    // 上行包：仅上行未结束时参与；up EOF 后置 up_done 关掉该分支。
                    pkt = up_rx.recv(), if !up_done => {
                        match pkt {
                            Some(p) => {
                                // bd xahsj：建派发会话失败（典型：进程级 UDP 会话上限）
                                // 旧实现直接 break，一条日志都没有。
                                if let Err(e) = session.send_packet(&udp_dest, &p).await {
                                    crate::VMESS_LOG.warn(format!(
                                        "vmess udp dispatch session failed protocol=vmess \
                                         dest={udp_dest} user={user_email} error={e}"
                                    ));
                                    break Ok(()); // dispatch link 已断，按正常结束收尾
                                }
                                idle = Budget::tokio().deadline(VMESS_UDP_IDLE);
                                continue;
                            }
                            None => {
                                up_done = true;
                                // Go `task.OnSuccess(requestDone, task.Close(link.Writer))`：
                                // 半关到 outbound 的请求流，让其按自身 DownlinkOnly
                                // 空闲窗收尾响应方向（不再用固定 500ms 本地截止）。
                                if let Err(e) = session.close_request().await {
                                    crate::VMESS_LOG.debug(format!(
                                        "vmess udp close request link failed user={user_email} error={e}"
                                    ));
                                }
                                continue;
                            }
                        }
                    }
                    r = session.recv_packet() => r,
                    // 空闲淘汰：VMESS_UDP_IDLE 内无活动 → 会话结束。
                    _ = xray_frame::deadline::timeout(
                        std::future::pending::<()>(),
                        idle.remaining(),
                    ) => break Ok(()),
                };
                let (_source, payload) = match incoming {
                    Ok(Some(v)) => v,
                    Ok(None) => break Ok(()), // outbound 关闭
                    Err(_) => break Ok(()),
                };
                if let Err(e) = write_udp_chunk(
                    &mut stream_w,
                    &resp_cipher,
                    &mut nonce_gen,
                    resp_sp.as_mut(),
                    global_padding,
                    &payload,
                    &mut chunk_buf,
                )
                .await
                {
                    // 写失败不得再补发终止 chunk（GH #537）：直接上抛。
                    break Err(e);
                }
                let _ = stream_w.flush().await;
                // 下行活动续期空闲窗（Go `transferResponse` 的
                // `buf.UpdateActivity(timer)`）。
                idle = Budget::tokio().deadline(VMESS_UDP_IDLE);
            }
        }
        .await;
        // 仅干净结束补终止 chunk（seal([])），与 pump_response_body 流结束
        // 行为一致——客户端 chunk reader 以空明文为流结束信号，缺失则挂起。
        if result.is_ok() && !no_termination {
            let _ = write_udp_chunk(
                &mut stream_w,
                &resp_cipher,
                &mut nonce_gen,
                resp_sp.as_mut(),
                global_padding,
                &[],
                &mut chunk_buf,
            )
            .await;
        }
        let _ = stream_w.shutdown().await;
        result
    };

    // 两侧互斥收尾（Go `task.Run`：一侧出错即取消另一侧）。上行认证/解码错误
    // 立即上抛（不再等 relay 空闲窗）；上行正常终止（终止 chunk）后才等 relay
    // 按空闲/DownlinkOnly 窗收尾。relay 先结束（空闲淘汰/outbound 关闭）则
    // 丢弃 `up`（取消阻塞中的 chunk 读），避免半开会话把 pump 永久挂住。
    tokio::pin!(up);
    tokio::pin!(relay);
    tokio::select! {
        r = &mut up => {
            r?;
            (&mut relay).await
        }
        r = &mut relay => r,
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use xray_app_dispatcher::default::DialBridge;
    use xray_common::{
        net::{address::Address, destination::Destination, port::Port},
        protocol::RequestHeader,
        uuid::UUID,
    };
    use xray_proxy_freedom::{FreedomDispatchBridge, make_freedom_dial_fn};

    use super::*;
    use crate::{
        account::MemoryAccount,
        encoding::{VERSION, client::ClientSession},
        validator::{MemoryUser, Validator},
    };

    fn test_ctx() -> Arc<PluginContext> {
        Arc::new(PluginContext::for_plugin("vmess"))
    }

    const SAMPLE_UUID_STR: &str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";

    /// 构造测试用 validator（含一个已注册用户）+ 对应 cmd_key。
    fn make_validator_with_user() -> (Arc<TimedUserValidator>, [u8; 16]) {
        let uuid = UUID::parse(SAMPLE_UUID_STR).expect("uuid");
        let account = MemoryAccount::new(uuid);
        let cmd_key = account.cmd_key();
        let user = MemoryUser::new("alice@example.com", account);
        let v = TimedUserValidator::new();
        v.add(user).expect("add user");
        (Arc::new(v), cmd_key)
    }

    /// 启动 echo server，返回监听端口。
    async fn spawn_echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        xray_common::testing::spawn("spawn-echo-server-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });
        port
    }

    /// 构造 SimpleOhm + freedom 默认 outbound。
    fn make_ohm_with_freedom() -> Arc<SimpleOhm> {
        let ohm = Arc::new(SimpleOhm::new());
        // 与生产 wiring（xray-core/src/outbound.rs）一致：
        // TCP 走 DialBridge，UDP 走 FreedomDispatchBridge → freedom udp::relay。
        let tcp_bridge = Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()));
        let bridge = Arc::new(FreedomDispatchBridge::from_bridge(test_ctx(), tcp_bridge))
            as Arc<dyn DispatchHandler>;
        ohm.set_default(bridge);
        ohm
    }

    /// 同 [`make_ohm_with_freedom`]，但用 freedom `redirect` 把 UDP 目标端口改写到
    /// `udp_port`——cone 恒开后出站仅 53/443 走 `Command::Udp`，测试用 443 触发该
    /// 路径、再回环到临时 echo 端口。
    fn make_ohm_with_freedom_udp_rewrite(udp_port: u16) -> Arc<SimpleOhm> {
        let ohm = Arc::new(SimpleOhm::new());
        let tcp_bridge = Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()));
        let ov =
            xray_proxy_freedom::config::DestinationOverride::from_redirect(&format!(":{udp_port}"))
                .expect("redirect :port");
        let freedom = Arc::new(
            FreedomDispatchBridge::from_bridge(test_ctx(), tcp_bridge)
                .with_destination_override(Some(ov)),
        ) as Arc<dyn DispatchHandler>;
        ohm.set_default(freedom);
        ohm
    }

    /// 记录被读走字节数的内存流（GH #554 drain 行为测试）。
    struct CountingStream {
        data: Vec<u8>,
        pos: usize,
        read: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingStream {
        fn new(data: Vec<u8>) -> (Self, Arc<std::sync::atomic::AtomicUsize>) {
            let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (Self { data, pos: 0, read: Arc::clone(&read) }, read)
        }
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let rest = &self.data[self.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.pos += n;
            self.read.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 对给定字节流跑一次请求头解码，返回 (结果, 实际读走字节数)。
    async fn run_header_case(
        stream: Vec<u8>,
        validator: Arc<TimedUserValidator>,
    ) -> (std::io::Result<()>, usize) {
        run_header_case_with_drain(stream, validator, true).await
    }

    /// 同 [`run_header_case`]，但显式指定 drain 准入。
    async fn run_header_case_with_drain(
        stream: Vec<u8>,
        validator: Arc<TimedUserValidator>,
        is_drain: bool,
    ) -> (std::io::Result<()>, usize) {
        let ohm = make_ohm_with_freedom();
        let handler = ohm.get_default_handler().expect("default handler");
        let history = Arc::new(SessionHistory::new());
        let (io, read) = CountingStream::new(stream);
        let res = handle_connection(
            io,
            &handler,
            &validator,
            &history,
            is_drain,
            std::time::Duration::from_secs(5),
        )
        .await;
        (res, read.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// GH #546：drain 准入只看具体连接类型（Go `inbound.go:233-237`）——
    /// header-auth / finalmask 包装后的流不是裸 TCP/Unix，不得 drain。
    #[test]
    fn drain_eligibility_depends_on_concrete_stream_type() {
        assert!(drains_plain_stream(false, false), "裸 TCP/Unix 必须 drain");
        assert!(!drains_plain_stream(true, false), "header-auth 包装后不 drain");
        assert!(!drains_plain_stream(false, true), "finalmask 包装后不 drain");
        assert!(!drains_plain_stream(true, true), "双重包装不 drain");
    }

    /// GH #546：包装连接（header-auth/finalmask）认证失败不得 drain——否则会吞掉
    /// 包装层/传输层后续字节。行为级对照 [`unknown_user_drains_extra_bytes`]。
    #[tokio::test]
    async fn wrapped_stream_auth_failure_does_not_consume_bytes() {
        let mut stream = vec![0u8; 16]; // 未注册 authID
        stream.extend_from_slice(&[0xAB; 4096]);
        let (res, read) =
            run_header_case_with_drain(stream, Arc::new(TimedUserValidator::new()), false).await;
        assert!(res.is_err());
        assert_eq!(read, 16, "非裸连接不得 drain 后续字节");
    }

    /// GH #554：invalid user（authID 查表失败）按 Go 语义 drain 后备字节。
    #[tokio::test]
    async fn unknown_user_drains_extra_bytes() {
        let mut stream = vec![0u8; 16]; // 未注册 authID
        stream.extend_from_slice(&[0u8; 4096]); // 供 drain 消费
        let (res, read) = run_header_case(stream, Arc::new(TimedUserValidator::new())).await;
        assert!(res.is_err());
        assert!(read > 16, "drain must consume beyond authID, read={read}");
    }

    /// GH #554：AEAD length 解密失败 → drain（Go `OpenVMessAEADHeader` 错误）。
    #[tokio::test]
    async fn aead_decrypt_failure_drains() {
        let (validator, cmd_key) = make_validator_with_user();
        let client = ClientSession::new();
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(80));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, SecurityType::Aes128Gcm);
        let mut sealed = client.encode_request_header(&header, &cmd_key).expect("encode");
        sealed[20] ^= 0xFF; // 破坏 18B 加密 length（offset 16..34）的 tag
        sealed.extend_from_slice(&[0u8; 4096]);
        let (res, read) = run_header_case(sealed, validator).await;
        assert!(res.is_err());
        assert!(read > 42, "AEAD failure must drain beyond 16B authID + 26B AEAD, read={read}");
    }

    /// GH #554：解密后校验失败（security=AUTO）直接关闭，不 drain。
    #[tokio::test]
    async fn post_decrypt_validation_failure_does_not_drain() {
        let (validator, cmd_key) = make_validator_with_user();
        let client = ClientSession::new();
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(80));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, SecurityType::Auto);
        let sealed = client.encode_request_header(&header, &cmd_key).expect("encode");
        let mut stream = sealed.clone();
        stream.extend_from_slice(&[0u8; 4096]);
        let (res, read) = run_header_case(stream, validator).await;
        assert!(res.is_err());
        assert_eq!(read, sealed.len(), "post-decrypt rejection must not drain");
    }

    /// 端到端测试核心：VMess client → serve_vmess → freedom → echo。
    async fn run_vmess_e2e(security: SecurityType) {
        // 1. echo server
        let echo_port = spawn_echo_server().await;

        // 2. dispatcher: freedom outbound → SimpleOhm default
        let ohm = make_ohm_with_freedom();

        // 3. validator + serve_vmess
        let (validator, cmd_key) = make_validator_with_user();
        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("run-vmess-e2e", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm_clone,
                validator_clone,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        // 4. VMess client：connect → encode header → decode response header → echo round-trip
        let mut client = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();
        let client_session = ClientSession::new();
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(echo_port));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, security);

        let sealed_header =
            client_session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed_header).await.unwrap();

        // 读响应头（客户端收到后才能开始 body 流）
        let _resp = client_session
            .decode_response_header_async(&mut client)
            .await
            .expect("decode response header");

        // 发请求 body（一次性 chunk stream，含终止 chunk）
        let payload = b"hello vmess proxy!";
        client_session
            .encode_request_body_async(&header, payload, &mut client)
            .await
            .expect("encode request body");

        // 读响应 body（一次性 chunk stream，读到终止 chunk 返回）
        let response = client_session
            .decode_response_body_async(&header, &mut client)
            .await
            .expect("decode response body");
        assert_eq!(response, payload, "should receive echo through vmess proxy ({security:?})");
    }

    #[tokio::test]
    async fn vmess_inbound_to_freedom_outbound_e2e_aes128gcm() {
        run_vmess_e2e(SecurityType::Aes128Gcm).await;
    }

    #[tokio::test]
    async fn vmess_inbound_to_freedom_outbound_e2e_chacha20poly1305() {
        run_vmess_e2e(SecurityType::Chacha20Poly1305).await;
    }

    /// 回归（生产 30 分钟 199 次 `vmess mux command not yet supported`）：Mux
    /// command 不再被拒。Go 语义（encoding/server.go:207-211）：Mux 头无地址字段，
    /// dest 恒 `v1.mux.cool:0`；carrier 拦截在上层 dispatcher 装饰器
    /// （proxyman always.go:89 `mux.NewServer` = 本仓 `MuxCarrierHandler`），
    /// 故入站只需像 TCP 一样把 link 交出去。
    #[tokio::test]
    async fn vmess_inbound_mux_command_dispatches_carrier() {
        use xray_buf::io::{Reader as _, Writer as _};

        /// 一次性 echo probe：记录 dispatch 的 dest，回写收到的字节后关写半边。
        #[derive(Debug)]
        struct CarrierProbe {
            seen: Arc<parking_lot::Mutex<Option<Destination>>>,
        }
        impl DispatchHandler for CarrierProbe {
            fn tag(&self) -> &str {
                "mux-carrier-probe"
            }

            fn dispatch(
                &self,
                dest: &Destination,
                link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let seen = Arc::clone(&self.seen);
                let dest = dest.clone();
                Box::pin(async move {
                    *seen.lock() = Some(dest);
                    let mut reader = link.reader;
                    let mut writer = link.writer;
                    if let Ok(mb) = reader.read_multi_buffer().await {
                        if !mb.is_empty() {
                            let _ = writer.write_multi_buffer(mb).await;
                        }
                    }
                    writer.shutdown();
                })
            }
        }

        let seen = Arc::new(parking_lot::Mutex::new(None));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(CarrierProbe { seen: Arc::clone(&seen) }));

        let (validator, cmd_key) = make_validator_with_user();
        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        xray_common::testing::spawn("vmess-inbound-mux-command", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm,
                validator,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();
        let client_session = ClientSession::new();
        let dest = Destination::tcp(Address::new_domain("v1.mux.cool"), Port::new(0));
        let header = RequestHeader::new(VERSION, Command::Mux, dest, SecurityType::Aes128Gcm);
        let sealed_header =
            client_session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed_header).await.unwrap();

        // 响应头到达 = Mux 连接被接受（修复前此处 EOF）。
        client_session
            .decode_response_header_async(&mut client)
            .await
            .expect("mux command must not be rejected before response header");

        // carrier 链路双向可用：body chunk 明文进 probe、回显经 response chunk 返回。
        let payload = b"vmess mux carrier probe payload";
        client_session
            .encode_request_body_async(&header, payload, &mut client)
            .await
            .expect("encode request body");
        let response = client_session
            .decode_response_body_async(&header, &mut client)
            .await
            .expect("decode response body");
        assert_eq!(response, payload, "carrier link must round-trip body bytes");

        let dest = seen.lock().clone().expect("mux connection must reach dispatch");
        assert_eq!(
            dest.address().as_domain(),
            Some("v1.mux.cool"),
            "Go server.go:209 fixes the carrier domain"
        );
        assert_eq!(dest.port().value(), 0, "Mux command carries no port (Go server.go:210)");
    }

    /// bd g3dat：认证用户的 `level` 必须随 dispatch 进 dispatcher（Go
    /// `sessionPolicy = ForLevel(request.User.Level)`，vmess/inbound.go:276），
    /// 否则按 level 配的 buffer/connIdle 档位静默失效。
    /// 变异 = 回退到 `handler.dispatch(...)`（无 access）→ 探针收不到 access。
    #[tokio::test]
    async fn vmess_user_level_reaches_dispatch_access() {
        #[derive(Debug)]
        struct AccessProbe {
            seen: Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::default::AccessContext>>>,
        }
        impl DispatchHandler for AccessProbe {
            fn tag(&self) -> &str {
                "vmess-access-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::default::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                self.seen.lock().push(access);
                Box::pin(async move {})
            }
        }

        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(AccessProbe { seen: Arc::clone(&seen) }));

        // 用户配 level = 2（Go `users[].level`）。
        let uuid = UUID::parse(SAMPLE_UUID_STR).expect("uuid");
        let account = MemoryAccount::new(uuid);
        let cmd_key = account.cmd_key();
        let validator = TimedUserValidator::new();
        validator
            .add(MemoryUser::new("alice@example.com", account).with_level(2))
            .expect("add user");
        let validator = Arc::new(validator);

        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        xray_common::testing::spawn("vmess-inbound-access-level", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm,
                validator,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();
        let client_session = ClientSession::new();
        let dest = Destination::tcp(Address::new_domain("level.test"), Port::new(443));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, SecurityType::Aes128Gcm);
        let sealed_header =
            client_session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed_header).await.unwrap();
        // 响应头发出后服务端即 dispatch：读到它表示 access 已投递。
        client_session
            .decode_response_header_async(&mut client)
            .await
            .expect("decode response header");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                // 内层块：MutexGuard 不得跨 await（clippy await_holding_lock）
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "dispatch 必须恰好投递一次 access");
                    assert_eq!(snapshot[0].level, 2, "用户 level 必须进会话 policy 层级");
                    assert_eq!(snapshot[0].email, "alice@example.com");
                    assert_eq!(
                        snapshot[0].inbound_name, "vmess",
                        "Go inbound.Name = \"vmess\" 必须进 dispatch access (GH #549)"
                    );
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// 无效用户（validator 中不存在）→ server drain（Go 语义等满 60s handshake
    /// deadline 才关闭，防时序指纹）后关连接，client 收到 EOF 或 reset。
    /// start_paused 让 60s drain deadline 挂钟自动推进，测试瞬间完成。
    #[tokio::test(start_paused = true)]
    async fn vmess_inbound_rejects_unknown_user() {
        let ohm = make_ohm_with_freedom();

        // 空 validator（无任何用户）
        let validator = Arc::new(TimedUserValidator::new());
        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vmess-inbound-rejects-unknown-user", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm_clone,
                validator_clone,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        // client 用未注册的随机 UUID
        let unknown_uuid = UUID::new();
        let cmd_key = crate::account::cmd_key_of(&unknown_uuid);
        let mut client = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();

        let client_session = ClientSession::new();
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(80));
        let header = RequestHeader::new(VERSION, Command::Tcp, dest, SecurityType::Aes128Gcm);
        let sealed_header =
            client_session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed_header).await.unwrap();

        // server 因 UserNotFound 关闭 → client 读响应得到 EOF 或 reset
        let mut buf = [0u8; 16];
        let result = client.read(&mut buf).await;
        match result {
            Ok(0) => {},
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {},
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {},
            other => panic!("expected EOF or connection reset, got {other:?}"),
        }
    }
    /// link 侧 XUDP 帧（手拼线格式——vmess crate 不依赖 xray-xudp，与
    /// `dispatcher::tests::xudp_frame` 同格式）：`[2B meta_len][2B session]
    /// [1B status][1B opt][1B net][2B port][atyp][addr][?8B gid][2B len][payload]`。
    /// 帧内目标只是格式占位：vmess 服务端转发目标取自请求头（bd uhg2）。
    fn xudp_frame(payload: &[u8], first: bool) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_be_bytes()); // session id
        body.push(if first { 1 } else { 2 }); // status: New / Keep
        body.push(1); // opt = Data
        body.push(2); // network = UDP
        body.extend_from_slice(&53u16.to_be_bytes()); // port（PortThenAddress）
        body.push(1); // atyp = IPv4
        body.extend_from_slice(&[127, 0, 0, 1]);
        if first {
            body.extend_from_slice(&[3u8; 8]); // GlobalID（仅 New）
        }
        let mut f = Vec::new();
        f.extend_from_slice(&(body.len() as u16).to_be_bytes());
        f.extend_from_slice(&body);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// 从 link 读一帧 XUDP：按帧内长度逐段 read_exact（帧不可分，不越读）。
    /// 返回 (帧状态, 载荷)——1=New / 2=Keep，用于断言会话复用。
    async fn read_xudp_payload(conn: &mut (impl tokio::io::AsyncRead + Unpin)) -> (u8, Vec<u8>) {
        use tokio::io::AsyncReadExt;

        let mut meta_len = [0u8; 2];
        conn.read_exact(&mut meta_len).await.expect("xudp meta len");
        let mut meta = vec![0u8; u16::from_be_bytes(meta_len) as usize];
        conn.read_exact(&mut meta).await.expect("xudp meta");
        let mut data_len = [0u8; 2];
        conn.read_exact(&mut data_len).await.expect("xudp data len");
        let mut payload = vec![0u8; u16::from_be_bytes(data_len) as usize];
        conn.read_exact(&mut payload).await.expect("xudp payload");
        // meta = [session_id(2B)][status(1B)][opt(1B)]…
        (meta[2], payload)
    }

    /// e2e（bd uhg2）：vmess 出站 UDP（make_vmess_dial_fn + UDP dest，chunk 即 packet）
    /// → serve_vmess `pump_udp_session` → freedom → UDP echo 全链路往返。
    ///
    /// Go ce074ce5 移除 `XRAY_CONE_DISABLED` 后 cone 恒开：出站仅 53/443 走
    /// `Command::Udp`（其余目标转 Mux）。本用例目标钉 443 以覆盖直发 UDP 链路，
    /// 服务端把 443 改写到临时 echo 端口。
    #[tokio::test]
    async fn vmess_outbound_udp_roundtrip_e2e() {
        use std::time::Duration;

        use tokio::{net::UdpSocket, time::timeout};

        use crate::dispatcher::{VmessOutboundConfig, make_vmess_dial_fn};

        // 1. UDP echo
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        xray_common::testing::spawn("vmess-outbound-udp-roundtrip-e2e-echo", async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        // 2. serve_vmess（freedom UDP 腿，与生产 wiring 一致；443 → echo_port）
        let ohm = make_ohm_with_freedom_udp_rewrite(echo_port);
        let (validator, _cmd_key) = make_validator_with_user();
        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        xray_common::testing::spawn("vmess-outbound-udp-roundtrip-e2e", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm,
                validator,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        // 3. 出站：UDP dest（同一 uuid；vmess security 出站自主选择）
        let uuid = UUID::parse(SAMPLE_UUID_STR).expect("uuid");
        let cfg = Arc::new(
            VmessOutboundConfig::new(
                uuid,
                Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
                Port::new(vmess_addr.port()),
            )
            .with_security(SecurityType::Aes128Gcm),
        );
        let dial = make_vmess_dial_fn(cfg, test_ctx());
        let dest = Destination::udp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(443));
        let mut conn = timeout(Duration::from_secs(10), dial(&dest))
            .await
            .expect("dial timeout")
            .expect("udp dial");

        // 4. 往返（两包不同尺寸）：Command::Udp chunk 原样透传 xudp_frame 字节， 下行 chunk
        //    原样回显，read_xudp_payload 按 XUDP 帧解析验证往返。
        use tokio::io::AsyncWriteExt;
        for (idx, payload) in [&b"ping"[..], &[9u8; 600][..]].into_iter().enumerate() {
            conn.write_all(&xudp_frame(payload, idx == 0)).await.unwrap();
            conn.flush().await.unwrap();
            let (status, got) = timeout(Duration::from_secs(10), read_xudp_payload(&mut conn))
                .await
                .expect("roundtrip timeout");
            // 首帧 New / 次帧 Keep：同一 UDP 会话复用，帧序与发送序一致
            assert_eq!(status, [1u8, 2u8][idx], "下行帧状态（New→Keep）");
            assert_eq!(got, payload);
        }
    }

    /// VMess UDP e2e：client Command::Udp → server chunk→packet 转发 → UDP echo → 回包 chunk。
    /// 对应 Go 非 cone 语义（chunk 边界即 packet 边界）。
    #[tokio::test]
    async fn vmess_inbound_udp_relay_e2e() {
        use tokio::net::UdpSocket;

        // 1. UDP echo server
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        xray_common::testing::spawn("vmess-inbound-udp-relay-e2e-echo", async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        // 2. serve_vmess（UDP 经 dispatch → freedom outbound 转发）
        let ohm = make_ohm_with_freedom();
        let (validator, cmd_key) = make_validator_with_user();
        let vmess_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let vmess_addr = vmess_listener.local_addr().unwrap();
        let ohm_clone = Arc::clone(&ohm);
        let validator_clone = Arc::clone(&validator);
        xray_common::testing::spawn("vmess-inbound-udp-relay-e2e", async move {
            let _ = serve_vmess(
                test_ctx(),
                vmess_listener,
                ohm_clone,
                validator_clone,
                None,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        // 3. client：UDP command header 指向 echo
        let mut client = tokio::net::TcpStream::connect(vmess_addr).await.unwrap();
        let client_session = ClientSession::new();
        let dest = Destination::udp(
            Address::ipv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(echo_addr.port()),
        );
        let header = RequestHeader::new(VERSION, Command::Udp, dest, SecurityType::Aes128Gcm);

        let sealed_header =
            client_session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed_header).await.unwrap();
        let _resp = client_session
            .decode_response_header_async(&mut client)
            .await
            .expect("decode response header");

        // 4. 发一个 UDP packet chunk（encode_request_body_async 含终止 chunk）
        let payload = b"hello vmess udp!";
        client_session
            .encode_request_body_async(&header, payload, &mut client)
            .await
            .expect("encode request body");

        // 5. 读回包（终止 chunk 前收到 echo packet chunk）
        let response = client_session
            .decode_response_body_async(&header, &mut client)
            .await
            .expect("decode response body");
        assert_eq!(response, payload);
    }

    /// 静默客户端（握手半途不写数据）→ 60s 握手读超时终止连接
    /// （Go SessionDefault().Timeouts.Handshake=60s；start_paused 自动推进挂钟；
    /// 修复前该连接 task 永远挂起占位，drain 也卡在硬编码 4s 起点前）。
    #[tokio::test(start_paused = true)]
    async fn vmess_inbound_handshake_read_timeout() {
        let ohm = make_ohm_with_freedom();
        let handler = ohm.get_default_handler().expect("default handler");
        let (validator, _cmd_key) = make_validator_with_user();
        let history = Arc::new(SessionHistory::new());

        // 对端只写 8 字节（不足 16B auth_id）后沉默 → decode 在 60s deadline 终止
        let (mut client, server) = tokio::io::duplex(64);
        let server_task =
            xray_common::testing::spawn("vmess-inbound-handshake-read-timeout", async move {
                handle_connection(
                    server,
                    &handler,
                    &validator,
                    &history,
                    true,
                    xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
                )
                .await
            });
        client.write_all(&[0u8; 8]).await.unwrap();

        let started = std::time::Instant::now();
        let result = server_task.await.expect("task join");
        assert!(
            result.is_err(),
            "silent client must be terminated by handshake deadline, got {result:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "paused clock must auto-advance past the 60s deadline"
        );
    }

    /// R-1 回归（audit 2026-11-15）：半开连接（TCP 建连后不发 ClientHello）在
    /// `TLS_HANDSHAKE_TIMEOUT` 窗尾被清（改前 `acc.accept` 裸等 = 任务 + fd 永久占用）。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn vmess_tls_handshake_half_open_peer_is_closed_within_window() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = Arc::new(xray_tls::inbound_acceptor::InboundTlsAcceptor::Rustls(
            Arc::new(server_config).into(),
        ));

        let ohm = make_ohm_with_freedom();
        let (validator, _cmd_key) = make_validator_with_user();
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("vmess-tls-half-open-serve", async move {
            let _ = serve_vmess(
                test_ctx(),
                listener,
                ohm,
                validator,
                Some(acceptor),
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        let mut probe = [0u8; 1];
        let read = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(5),
            async { client.read(&mut probe).await },
        )
        .await
        .expect("半开连接必须在窗尾被清（改前 = 无界等待）");
        let elapsed = started.elapsed();
        assert!(matches!(read, Ok(0) | Err(_)), "窗尾必须关闭连接: {read:?}");
        assert!(
            elapsed >= TLS_HANDSHAKE_TIMEOUT - std::time::Duration::from_millis(500),
            "窗未生效（清得太早，改前无界等待形态）: {elapsed:?}"
        );
    }

    // ── GH #548：UDP 空闲策略（取代固定 500ms 收尾窗；虚钟可推进、内存 duplex）──

    /// 按 `schedule` 逐次（相对前一次的延迟）写一个 XUDP 回包帧，随后保持响应
    /// 方向打开，收尾交给会话空闲策略。
    struct ScheduledResponder {
        schedule: Vec<std::time::Duration>,
        payload: Vec<u8>,
    }

    impl std::fmt::Debug for ScheduledResponder {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ScheduledResponder").field("schedule", &self.schedule).finish()
        }
    }

    impl DispatchHandler for ScheduledResponder {
        fn tag(&self) -> &str {
            "scheduled-responder"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let schedule = self.schedule.clone();
            let payload = self.payload.clone();
            Box::pin(async move {
                let mut writer = link.writer;
                for delay in schedule {
                    tokio::time::sleep(delay).await;
                    let frame = xudp_frame(&payload, true);
                    let mut out = xray_buf::multi::MultiBuffer::new();
                    out.merge_bytes(&frame);
                    use xray_buf::io::Writer;
                    if writer.write_multi_buffer(out).await.is_err() {
                        return; // 响应方向已断
                    }
                }
                let _keep_open = link.reader; // 保持 link 打开：收尾交给空闲策略
                std::future::pending::<()>().await
            })
        }
    }

    /// 永不应答：保持 link 打开，验证一分钟空闲淘汰。
    struct SilentDispatcher;

    impl std::fmt::Debug for SilentDispatcher {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("SilentDispatcher")
        }
    }

    impl DispatchHandler for SilentDispatcher {
        fn tag(&self) -> &str {
            "silent"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async move {
                let _link = link;
                std::future::pending::<()>().await
            })
        }
    }

    /// outbound 立即关闭响应方向：验证 session 取消即刻收尾。
    struct ClosingDispatcher;

    impl std::fmt::Debug for ClosingDispatcher {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ClosingDispatcher")
        }
    }

    impl DispatchHandler for ClosingDispatcher {
        fn tag(&self) -> &str {
            "closing"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(async {})
        }
    }

    /// 内存 duplex 驱动一次 VMess UDP 会话：发一个 packet + 终止 chunk，读回
    /// 完整响应 body（至终止 chunk/EOF），返回 (body, 从发 body 到读毕的耗时)。
    async fn run_inmemory_udp_session(
        handler: Arc<dyn DispatchHandler>,
    ) -> (Vec<u8>, std::time::Duration) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (validator, cmd_key) = make_validator_with_user();
        let history = Arc::new(SessionHistory::new());
        let server_task = xray_common::testing::spawn("vmess-udp-idle-inmemory", async move {
            handle_connection(
                server,
                &handler,
                &validator,
                &history,
                true,
                xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .await
        });

        let session = ClientSession::new();
        let dest = Destination::udp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(53));
        let header = RequestHeader::new(VERSION, Command::Udp, dest, SecurityType::Aes128Gcm);
        let sealed = session.encode_request_header(&header, &cmd_key).expect("encode header");
        client.write_all(&sealed).await.expect("write header");
        let _resp = session
            .decode_response_header_async(&mut client)
            .await
            .expect("decode response header");

        let started = tokio::time::Instant::now();
        session
            .encode_request_body_async(&header, b"ping", &mut client)
            .await
            .expect("encode request body");
        let body = session
            .decode_response_body_async(&header, &mut client)
            .await
            .expect("decode response body");
        let elapsed = started.elapsed();

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server_task).await;
        (body, elapsed)
    }

    /// 回包晚于 500ms（旧固定收尾窗会丢）但远在一分钟空闲窗内 → 必须投递。
    #[tokio::test(start_paused = true)]
    async fn udp_response_after_500ms_is_delivered() {
        let handler: Arc<dyn DispatchHandler> = Arc::new(ScheduledResponder {
            schedule: vec![std::time::Duration::from_millis(700)],
            payload: b"late-pong".to_vec(),
        });
        let (body, elapsed) = run_inmemory_udp_session(handler).await;
        assert_eq!(body, b"late-pong", ">500ms 的回包必须投递（旧 500ms 截止窗会丢弃）");
        assert!(
            elapsed >= std::time::Duration::from_millis(700),
            "回包确实晚于 500ms: {elapsed:?}"
        );
    }

    /// 无回包会话：一分钟空闲窗到期才收尾（旧 500ms 会过早退出）。
    #[tokio::test(start_paused = true)]
    async fn udp_idle_session_expires_after_one_minute() {
        let handler: Arc<dyn DispatchHandler> = Arc::new(SilentDispatcher);
        let (body, elapsed) = run_inmemory_udp_session(handler).await;
        assert!(body.is_empty(), "无回包会话应以终止 chunk 收尾: {body:?}");
        assert!(
            elapsed >= std::time::Duration::from_secs(59),
            "必须按一分钟空闲窗淘汰（旧 500ms 会过早退出）: {elapsed:?}"
        );
    }

    /// 回包活动续期空闲窗：两次回包间隔 50s（< 60s），第二次必须仍被投递。
    #[tokio::test(start_paused = true)]
    async fn udp_response_activity_refreshes_idle_deadline() {
        let handler: Arc<dyn DispatchHandler> = Arc::new(ScheduledResponder {
            schedule: vec![std::time::Duration::from_secs(50), std::time::Duration::from_secs(50)],
            payload: b"pong".to_vec(),
        });
        let (body, elapsed) = run_inmemory_udp_session(handler).await;
        assert_eq!(body, b"pongpong", "回包活动必须续期空闲窗: {body:?}");
        assert!(elapsed >= std::time::Duration::from_secs(100), "第二次回包在 100s: {elapsed:?}");
    }

    /// outbound 关闭响应方向（显式取消）→ 立即收尾，不等空闲窗。
    #[tokio::test(start_paused = true)]
    async fn udp_outbound_close_ends_relay_promptly() {
        let handler: Arc<dyn DispatchHandler> = Arc::new(ClosingDispatcher);
        let (body, elapsed) = run_inmemory_udp_session(handler).await;
        assert!(body.is_empty(), "outbound 关闭 → 终止 chunk");
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "显式取消/关闭必须即刻收尾，不得等空闲窗: {elapsed:?}"
        );
    }
}
