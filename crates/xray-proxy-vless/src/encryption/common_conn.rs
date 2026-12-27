//! 加密连接包装（对应 Go `encryption.CommonConn`）。
//!
//! 在底层连接上提供透明的加解密：
//! - [`CommonConn::poll_write`]：明文分段（≤8192）→ TLS record header + AEAD 加密 → 写底层
//! - [`CommonConn::poll_read`]：从底层读 → 按 TLS record 切片 → AEAD 解密 → 返回明文
//!
//! nonce 达到 MaxNonce 时按 Go 语义换派生 AEAD（以完整 wire 记录为 context）。
//! 0-RTT：上行 AEAD 构造时给定（context=加密后 ticket）；下行 AEAD 延迟到首次
//! 读，用 server 首发的 16B 随机数建立（[`CommonConn::new_zero_rtt`]）。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    encryption::{
        aead::{Aead, TAG_LEN},
        common::{
            TLS_PAYLOAD_MAX, TLS_RECORD_HEADER_LEN, decode_tls_record_header,
            write_tls_record_header,
        },
    },
    error::{Result, VlessError},
};

/// 单段明文上限（16KiB 读窗整批一条 record，bd 64wlg）。
///
/// Go `CommonConn.Write` 按 8192 切段，但其 `DecodeHeader` 接受载荷
/// `17..=16640`（本段 16384 + 16B tag = 16400 在范围内）⇒ 16KiB 段与 Go 互通。
/// 外层读窗（客户端 btls 16KiB / 服务端 rustls 64KiB）下，一条 record 即一整批
/// 16KiB 明文：客户端 btls 一次 `SSL_read` 只给一条 TLS record 时，也能在
/// record 完整后整批交付（免两条 8KiB record 跨 wakeup 各成 8KiB 批）。
const MAX_SEGMENT: usize = 16 * 1024;

/// `加密连接：包装底层 `C`，实现 `EncryptionConn`。`
///
/// 对应 Go 的 `*CommonConn`。构造时传入握手后的 AEAD 对（`aead` 发送 / `peer_aead` 接收）。
pub struct CommonConn<C> {
    conn: C,
    aead: Aead,
    /// 下行 AEAD。0-RTT 时为 `None`：延迟到首次读，用 server 首发的 16B 随机数
    /// 建立（Go common.go:84-93）。
    peer_aead: Option<Aead>,
    /// 重建 AEAD 所需：UnitedKey + use_aes（对齐 Go 轮换语义）。
    united_key: Vec<u8>,
    use_aes: bool,
    /// 从底层读到但尚未切分成 record 的原始字节；`raw_pos` 为已消费游标。
    /// 游标追平长度即整体清空——整 record 消费路径零 memmove（替代 drain 搬移）。
    raw_buf: Vec<u8>,
    raw_pos: usize,
    /// 已解密待读的明文（复用缓冲，原地解密，Go 池化等价物）。
    decrypted: Vec<u8>,
    /// 已解密待读的明文偏移。
    decrypted_pos: usize,
    /// 常驻写缓冲（Go 池化等价物）：[pre_write] || header || ciphertext || tag。
    /// pending 发送期间保持不动，发送完毕后下一段复用——写路径零堆分配。
    write_buf: Vec<u8>,
    /// 待发送：(write_buf 已发送偏移, 对应明文长度)。
    write_pending: Option<(usize, usize)>,
    /// 0-RTT 缓存 handle（仅 0-RTT 构造注入）：票据失效时清空三缓存。
    cache: Option<std::sync::Arc<super::ZeroRttCache>>,
    /// 首写前缀（Go `CommonConn.PreWrite`）：server 0-RTT 握手后的首个下行
    /// record 前附加的 16B 明文随机数，client 以其派生下行 AEAD（Go common.go:69-72，
    /// 首写时取出拼接后清空）。
    pre_write: Option<Vec<u8>>,
    closed: bool,
    /// DIRECT 之后的明文透传指令（vision 翻转、本层消费，bd tgf3v）。
    /// `None` = 未安装（非 ENC 组合 / 未包装 vision）⇒ 行为与安装前逐字节一致。
    splice: Option<std::sync::Arc<super::SpliceDirectives>>,
    /// 内层连接报告的读批窗口（握手时由调用方传入；0 = 池化 8KiB 缺省）。
    /// 经 [`super::EncryptionConn::tls_readbuf_size`] 交给桥层读器（bd 64wlg）。
    inner_readbuf: usize,
}

impl<C> CommonConn<C> {
    /// 内层连接访问（vision splice 的 `InnerRawClone` 穿透与测试裸读用）。
    pub(crate) fn inner_conn(&self) -> &C {
        &self.conn
    }

    #[allow(dead_code)] // 对称 accessor：inner_conn() 已接线，mut 版为 passthrough 场景预留
    pub(crate) fn inner_conn_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// 记录内层连接的读批窗口（握手期调用；泛型内层 `C` 不约束 `Connection`，
    /// 窗口由调用方在装箱前取号传入，bd 64wlg）。
    pub(crate) fn with_inner_readbuf(mut self, size: usize) -> Self {
        self.inner_readbuf = size;
        self
    }

    /// `raw_buf` 未消费窗口内下一条完整 record 的明文长度
    /// （头合法、密文+tag 齐全；`None` = 无完整 record）。
    fn raw_buf_next_plaintext_len(&self) -> Option<usize> {
        let avail = self.raw_buf.len() - self.raw_pos;
        if avail < TLS_RECORD_HEADER_LEN {
            return None;
        }
        let base = self.raw_pos;
        let header: [u8; TLS_RECORD_HEADER_LEN] =
            self.raw_buf[base..base + TLS_RECORD_HEADER_LEN].try_into().expect("header slice len");
        let len = decode_tls_record_header(&header).ok()? as usize;
        if avail < TLS_RECORD_HEADER_LEN + len {
            return None;
        }
        len.checked_sub(TAG_LEN)
    }
}

impl<C> CommonConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// 创建加密连接（handshake 后调用，AEAD 对已协商完成）。
    #[must_use]
    pub fn new(conn: C, aead: Aead, peer_aead: Aead, use_aes: bool, united_key: Vec<u8>) -> Self {
        Self {
            conn,
            aead,
            peer_aead: Some(peer_aead),
            use_aes,
            united_key,
            cache: None,
            pre_write: None,
            raw_buf: Vec::with_capacity(16_384),
            raw_pos: 0,
            decrypted: Vec::with_capacity(TLS_PAYLOAD_MAX as usize),
            decrypted_pos: 0,
            write_buf: Vec::with_capacity(16 + TLS_RECORD_HEADER_LEN + MAX_SEGMENT + TAG_LEN),
            write_pending: None,
            closed: false,
            splice: None,
            inner_readbuf: 0,
        }
    }

    /// 0-RTT 构造（Go client.go:122-126）：上行 AEAD 已就绪（context=加密后
    /// ticket 32B），下行 `peer_aead` 延迟到首次读时用 server 随机数建立。
    pub fn new_zero_rtt(
        conn: C,
        aead: Aead,
        united_key: Vec<u8>,
        use_aes: bool,
        cache: Option<std::sync::Arc<super::ZeroRttCache>>,
    ) -> Self {
        Self {
            conn,
            aead,
            peer_aead: None,
            use_aes,
            united_key,
            cache,
            pre_write: None,
            raw_buf: Vec::with_capacity(16_384),
            raw_pos: 0,
            decrypted: Vec::with_capacity(TLS_PAYLOAD_MAX as usize),
            decrypted_pos: 0,
            write_buf: Vec::with_capacity(16 + TLS_RECORD_HEADER_LEN + MAX_SEGMENT + TAG_LEN),
            write_pending: None,
            closed: false,
            splice: None,
            inner_readbuf: 0,
        }
    }

    /// server 0-RTT 构造（Go server.go:227-230）：下行 AEAD 已就绪
    /// （context=PreWrite 16B 随机数），上行 `peer_aead` context=客户端加密 ticket
    /// 32B；`pre_write` 在首个下行 record 前明文写出（Go common.go:69-72）。
    pub fn new_server_zero_rtt(
        conn: C,
        aead: Aead,
        peer_aead: Aead,
        pre_write: Vec<u8>,
        united_key: Vec<u8>,
        use_aes: bool,
    ) -> Self {
        Self {
            conn,
            aead,
            peer_aead: Some(peer_aead),
            use_aes,
            united_key,
            cache: None,
            pre_write: Some(pre_write),
            raw_buf: Vec::with_capacity(16_384),
            raw_pos: 0,
            decrypted: Vec::with_capacity(TLS_PAYLOAD_MAX as usize),
            decrypted_pos: 0,
            write_buf: Vec::with_capacity(16 + TLS_RECORD_HEADER_LEN + MAX_SEGMENT + TAG_LEN),
            write_pending: None,
            closed: false,
            splice: None,
            inner_readbuf: 0,
        }
    }
}

impl<C> AsyncRead for CommonConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 本次 poll 是否已向调用方交付过明文字节：已交付后不得以 Pending/新错误
        // 收场（AsyncRead 契约下会丢失已写 ReadBuf 的字节）。
        let mut wrote = false;
        loop {
            // 0-RTT（Go common.go:84-93）：下行 AEAD 未建立时先读 server 首发的
            // 16B 随机数，以其为 context 建立（恰好 16B，不属于任何 record）。
            if this.peer_aead.is_none() {
                while this.raw_buf.len() - this.raw_pos < 16 {
                    // 直读 raw_buf 余量（0-RTT 阶段 raw_buf 仅数 KiB，余量恒非空），
                    // 免 4KB 栈清零与 extend 回拼拷贝
                    let spare = this.raw_buf.spare_capacity_mut();
                    let mut rb = ReadBuf::uninit(spare);
                    match Pin::new(&mut this.conn).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF before 0-RTT server random",
                                )));
                            }
                            // SAFETY: poll_read 契约保证 filled 前缀已被底层实现写入（初始化）
                            unsafe { this.raw_buf.set_len(this.raw_buf.len() + n) };
                        },
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let server_random: [u8; 16] = this.raw_buf[this.raw_pos..this.raw_pos + 16]
                    .try_into()
                    .expect("16B server random");
                this.peer_aead = Some(Aead::new(&server_random, &this.united_key, this.use_aes));
                this.raw_pos += 16;
                if this.raw_pos == this.raw_buf.len() {
                    this.raw_buf.clear();
                    this.raw_pos = 0;
                }
            }
            // 1. 已解密明文优先返回
            if this.decrypted_pos < this.decrypted.len() {
                let avail = &this.decrypted[this.decrypted_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                if n > 0 {
                    wrote = true;
                }
                this.decrypted_pos += n;
                let drained = this.decrypted_pos >= this.decrypted.len();
                if drained {
                    this.decrypted.clear();
                    this.decrypted_pos = 0;
                }
                // 同批合并多 record（bd 64wlg 保留面）：仅当 raw_buf 已缓冲**完整**
                // 下一条 record 且读窗装得下整条时，才同 poll 继续解出；装不下整条
                // 立即交付（不拆半条 record 泄进 tiny 暂存缓冲）。
                // raw_buf 无完整下一条时必须收手（bd gbpgs）：同 poll 再拉下层会把
                // 对端紧随 DIRECT 帧的裸流写误当 ENC 记录（AEAD open 必败）→ 杀连接
                // 丢已交付载荷。对齐 Go CommonConn.Read 一帧一次精确读：把「继续拉」
                // 交给外层调用循环，让上层 vision 有机会处理（可能为 DIRECT 的）帧
                // 并翻转透传后再读下一条。
                if drained && !this.splice.as_ref().is_some_and(|d| d.raw_read()) {
                    match this.raw_buf_next_plaintext_len() {
                        Some(next) if next <= buf.remaining() => continue,
                        Some(_) => return Poll::Ready(Ok(())),
                        None => return Poll::Ready(Ok(())),
                    }
                }
                return Poll::Ready(Ok(()));
            }

            // 2'. DIRECT 之后：payload 走 **ENC 之上** 的连接（对齐 Go
            //     `UnwrapRawConn` 的 readV 读腿，proxy/proxy.go:733-757）。仅读侧收到
            //     对端 DIRECT 才翻转；已解密的残余明文已在步骤 1 交付。
            //     翻转即接管残留窗口：窗口内只可能是对端 DIRECT 帧之后的裸流字节
            //     （协议上 DIRECT 后不再 ENC 帧化），按裸流原样交付上层、不解析不
            //     丢弃（bd gbpgs：内层一次 poll 可跨 record 聚合，窗口可能装着完整
            //     裸记录，清窗丢弃 = 静默丢对端首段裸流）。
            if this.splice.as_ref().is_some_and(|d| d.raw_read()) {
                let avail = this.raw_buf.len() - this.raw_pos;
                if avail > 0 && buf.remaining() > 0 {
                    let n = avail.min(buf.remaining());
                    buf.put_slice(&this.raw_buf[this.raw_pos..this.raw_pos + n]);
                    this.raw_pos += n;
                    if this.raw_pos == this.raw_buf.len() {
                        this.raw_buf.clear();
                        this.raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                this.raw_buf.clear();
                this.raw_pos = 0;
                return Pin::new(&mut this.conn).poll_read(cx, buf);
            }

            // 2. 尝试从 raw_buf 窗口提取完整 record
            let avail = this.raw_buf.len() - this.raw_pos;
            if avail >= TLS_RECORD_HEADER_LEN {
                let base = this.raw_pos;
                let header: [u8; TLS_RECORD_HEADER_LEN] = this.raw_buf
                    [base..base + TLS_RECORD_HEADER_LEN]
                    .try_into()
                    .expect("header slice len");
                let len = match decode_tls_record_header(&header) {
                    Ok(l) => l,
                    Err(e) => {
                        if wrote {
                            // 已交付明文：坏头错误/票据失效留到下一次 poll 上报
                            // （本次不改票据缓存、不丢已读字节）。
                            return Poll::Ready(Ok(()));
                        }
                        // 0-RTT 票据失效（Go server.go:210-222 session miss → 回噪声）：
                        // 噪声的 [16..21] 不是合法 record header。比对 united_key 前缀
                        // 64B 与缓存 pfs_key 确认本连接确用缓存票据建立，清空三缓存让
                        // 下条连接回到 1-RTT 慢路径，并返回专用错误供 dispatcher 自动重试。
                        if this.united_key.len() >= 64 {
                            if let Some(cache) = &this.cache {
                                if cache.matches_pfs_key(&this.united_key[..64]) {
                                    cache.clear();
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        super::TICKET_REJECTED_MSG,
                                    )));
                                }
                            }
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    },
                };
                let total = TLS_RECORD_HEADER_LEN + len as usize;
                if avail >= total {
                    // 完整 record：密文||tag 拷入复用的 decrypted 原地解密（零分配），
                    // 消费游标推进替代 drain memmove。
                    this.decrypted.clear();
                    this.decrypted.extend_from_slice(
                        &this.raw_buf[base + TLS_RECORD_HEADER_LEN..base + total],
                    );
                    let peer_aead =
                        this.peer_aead.as_mut().expect("peer_aead established at loop top");
                    // nonce 达 MaxNonce：先以 header||密文 为 context 预派生新 AEAD
                    // （Go common.go:134-137），旧 AEAD 以回绕后的 nonce 0 解开耗尽记录，
                    // 解开后换新（Go common.go:138-140：swap 先于错误上抛）。
                    let mut rotate: Option<Aead> = None;
                    if peer_aead.is_max() {
                        let mut ctx =
                            Vec::with_capacity(TLS_RECORD_HEADER_LEN + this.decrypted.len());
                        ctx.extend_from_slice(&header);
                        ctx.extend_from_slice(&this.decrypted);
                        rotate = Some(Aead::new(&ctx, &this.united_key, this.use_aes));
                    }
                    let opened = peer_aead.open_in_place(None, &mut this.decrypted, &header);
                    if let Some(new_aead) = rotate {
                        this.peer_aead = Some(new_aead);
                    }
                    if let Err(e) = opened {
                        if wrote {
                            // 已交付明文：认证失败留到下一次 poll 上报（与 decode 分支
                            // 同形，不丢已交付字节）；先清掉未通过认证的密文残片，
                            // 防止下次 poll 把它当明文交付。
                            this.decrypted.clear();
                            this.decrypted_pos = 0;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                    this.raw_pos = base + total;
                    if this.raw_pos == this.raw_buf.len() {
                        this.raw_buf.clear();
                        this.raw_pos = 0;
                    }
                    this.decrypted_pos = 0;
                    continue; // 回到步骤 1 返回明文
                }
            }
            // 3. raw_buf 不足，从底层读——直读 raw_buf 余量（免 16KB 栈 memset 与
            // extend 回拼）；余量为空时按单 record 上限扩容（total 可达
            // 5 + TLS_PAYLOAD_MAX = 16645 > 16KiB 初始容量）
            //
            // 已消费前缀必须回收（bd h10vg）：raw_buf 只在 `raw_pos == len` 时整清，
            // 而持续成流时尾部几乎总留着半条 record ⇒ 整清永不触发，`raw_pos` 之前
            // 的死区只增不减；余量一旦耗尽就只能 `reserve` 翻倍，容量随**累计流量**
            // 无限增长（200 MiB 上行实测常驻 258 MiB 且永不回落）。死区过半时整体
            // 前移（每次搬 ≤ 半缓冲，摊还 O(1)/byte），容量随即回到「半条 record +
            // 一次读」量级。
            let need = TLS_RECORD_HEADER_LEN + TLS_PAYLOAD_MAX as usize;
            if this.raw_buf.spare_capacity_mut().len() < need {
                if this.raw_pos > 0 && this.raw_pos * 2 >= this.raw_buf.len() {
                    this.raw_buf.copy_within(this.raw_pos.., 0);
                    this.raw_buf.truncate(this.raw_buf.len() - this.raw_pos);
                    this.raw_pos = 0;
                }
                if this.raw_buf.spare_capacity_mut().len() < need {
                    this.raw_buf.reserve(need);
                }
            }
            let spare = this.raw_buf.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(spare);
            match Pin::new(&mut this.conn).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if wrote {
                            // 已交付明文：EOF 语义（干净 EOF / 截断 record）留到下一次 poll。
                            return Poll::Ready(Ok(()));
                        }
                        // EOF：raw_buf 残留 = 不完整 record
                        if this.raw_pos == this.raw_buf.len() {
                            return Poll::Ready(Ok(())); // 干净 EOF
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated record at EOF",
                        )));
                    }
                    // SAFETY: poll_read 契约保证 filled 前缀已被底层实现写入（初始化）
                    unsafe { this.raw_buf.set_len(this.raw_buf.len() + n) };
                },
                Poll::Ready(Err(e)) => {
                    if wrote {
                        // 已交付明文：错误留到下一次 poll 重现（不丢已读字节）。
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                },
                Poll::Pending => {
                    if wrote {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                },
            }
        }
    }
}

impl<C> CommonConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    /// `poll_write` / `poll_write_vectored` 共用：把切片批合并成一段明文
    /// （≤ [`MAX_SEGMENT`]）封成一条 record 发完（bd 64wlg）。
    fn poll_write_slices(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "write on closed CommonConn",
                )));
            }

            // 1. 先发完 pending（发送窗口 = 常驻 write_buf 的已发送偏移起）
            if let Some((sent, plain_len)) = self.write_pending.take() {
                match Pin::new(&mut self.conn).poll_write(cx, &self.write_buf[sent..]) {
                    // AsyncWrite 协议：非空 buf 的 Ok(0) = 写入器无法再接受数据。
                    // 裸 Pending 此处没有 waker 注册（底层返回的是 Ready），
                    // 返回它会丢唤醒——部分写入 + 跨缓冲窗口时即死锁。
                    Poll::Ready(Ok(0)) => {
                        self.write_pending = Some((sent, plain_len));
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "inner conn accepted 0 bytes",
                        )));
                    },
                    Poll::Ready(Ok(n)) => {
                        let new_sent = sent + n;
                        if new_sent >= self.write_buf.len() {
                            return Poll::Ready(Ok(plain_len));
                        }
                        self.write_pending = Some((new_sent, plain_len));
                        // 底层刚返回 Ready（部分写入）：立即重试剩余字节。
                        // 若在此返回 Pending，没有任何 poll 注册过 waker，
                        // 上层不再被唤醒 → 剩余字节滞留 → 对端凑不齐 record
                        // → 跨缓冲窗口流式死锁。
                        continue;
                    },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    // 唯一合法的 Pending 出口：底层本次确实 Pending，
                    // 已用当前 cx 注册 waker。
                    Poll::Pending => {
                        self.write_pending = Some((sent, plain_len));
                        return Poll::Pending;
                    },
                }
            }

            // 2'. DIRECT 之后：payload 直写 **ENC 之上** 的连接（Go VisionWriter 切
            //     `buf.NewWriter(UnwrapRawConn(conn))` 的等价形态，proxy/proxy.go:346-350）。
            //     能走到这里说明 in-flight 帧已在步骤 1 发完——vision 只在自家 DIRECT 帧
            //     flush 确认后才翻转写位，故帧边界不会被打断。
            if self.splice.as_ref().is_some_and(|d| d.raw_write()) {
                return Pin::new(&mut self.conn).poll_write_vectored(cx, bufs);
            }

            // 2. 构造新段（全部写入常驻 write_buf 复用，零堆分配——Go 池化等价物）
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            let n = total.min(MAX_SEGMENT);
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut header = [0u8; TLS_RECORD_HEADER_LEN];
            let payload_len = u16::try_from(n + TAG_LEN).expect("segment + tag fits in u16");
            write_tls_record_header(&mut header, payload_len);

            // nonce 达 MaxNonce：本记录仍以旧 AEAD（回绕 nonce 0）加密，封完后以完整
            // wire 记录（header||密文||tag）为 context 换新（Go common.go:61-68）。
            let rotate = self.aead.is_max();

            self.write_buf.clear();
            // 首写前缀（Go common.go:69-72）：server 0-RTT 的 16B 明文随机数
            // 与首个 record 同次写出，随后清空（后续写不含前缀）。
            if let Some(pre) = self.pre_write.take() {
                self.write_buf.extend_from_slice(&pre);
            }
            self.write_buf.extend_from_slice(&header);
            let hdr_end = self.write_buf.len();
            let mut copied = 0usize;
            for b in bufs {
                if copied == n {
                    break;
                }
                let take = (n - copied).min(b.len());
                self.write_buf.extend_from_slice(&b[..take]);
                copied += take;
            }
            let tag = self
                .aead
                .seal_in_place(None, &mut self.write_buf[hdr_end..], &header)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.write_buf.extend_from_slice(&tag);
            if rotate {
                // rec_start 跳过 PreWrite 前缀：Go 的 NewAEAD context 只含本 record。
                let rec_start = hdr_end - TLS_RECORD_HEADER_LEN;
                self.aead = Aead::new(&self.write_buf[rec_start..], &self.united_key, self.use_aes);
            }
            self.write_pending = Some((0, n));
            // continue → 下次迭代进入“发 pending”分支
        }
    }
}

impl<C> AsyncWrite for CommonConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, &[io::IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        // 整批（≤MAX_SEGMENT）合并成一条 ENC record（bd 64wlg）：桥 write_all_mb
        // 据此走 vectored 路径，2×8KiB 批不再拆成两条 8KiB record。
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

impl<C> super::EncryptionConn for CommonConn<C>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + Sync,
{
    fn set_splice_directives(&mut self, directives: std::sync::Arc<super::SpliceDirectives>) {
        self.splice = Some(directives);
    }

    fn close(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            self.closed = true;
            self.conn.shutdown().await.map_err(VlessError::from)?;
            Ok(())
        })
    }

    fn tls_readbuf_size(&self) -> usize {
        self.inner_readbuf
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// round-trip：A 写 → 底层 → B 读。
    /// A.aead 与 B.peer_aead 同配置，seal(None)/open(None) nonce 同步递增，互通。
    #[tokio::test]
    async fn round_trip_basic() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut conn_a = CommonConn::new(
            client_io,
            Aead::new(b"ctx", b"united-key", true),
            Aead::new(b"ctx", b"united-key", true),
            true,
            b"united-key".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            server_io,
            Aead::new(b"ctx", b"united-key", true),
            Aead::new(b"ctx", b"united-key", true),
            true,
            b"united-key".to_vec(),
        );

        conn_a.write_all(b"hello world").await.unwrap();
        conn_a.flush().await.unwrap();

        let mut buf = [0u8; 11];
        conn_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello world");
    }

    /// 多段写 + 读（验证分段 8192 不破坏流）。
    #[tokio::test]
    async fn round_trip_multi_segment() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let payload = vec![0xABu8; 20_000]; // > 8192，触发分段

        let mut conn_a = CommonConn::new(
            client_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            server_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );

        conn_a.write_all(&payload).await.unwrap();
        conn_a.flush().await.unwrap();

        let mut got = vec![0u8; payload.len()];
        conn_b.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    /// bd h10vg 回归：持续成流时 `raw_buf` 的已消费前缀必须回收。
    ///
    /// 复现形态 = 生产读块（8 KiB）读一条**连续**记录流：整清条件 `raw_pos == len`
    /// 因尾部半条 record 而永不成立，若只靠 `reserve` 扩容，容量随累计流量增长
    /// （200 MiB 上行实测常驻 258 MiB）。判据 = 读完 512 KiB 后容量仍在同一量级。
    #[tokio::test]
    async fn raw_buf_capacity_stays_bounded_on_continuous_stream() {
        const READ_BLOCK: usize = 8 * 1024; // = 生产 SingleReader 缺省读块
        const TOTAL: usize = 512 * 1024;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut conn_a = CommonConn::new(
            client_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            server_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let capacity_after = conn_b.raw_buf.capacity();

        let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let writer = async {
            conn_a.write_all(&payload).await.unwrap();
            conn_a.flush().await.unwrap();
        };
        let reader = async {
            let mut got = vec![0u8; TOTAL];
            let mut off = 0;
            while off < TOTAL {
                let end = (off + READ_BLOCK).min(TOTAL);
                let n = conn_b.read(&mut got[off..end]).await.unwrap();
                assert!(n > 0, "读到 EOF 但还差 {} 字节", TOTAL - off);
                off += n;
            }
            got
        };
        let ((), got) = tokio::join!(writer, reader);

        assert_eq!(got, expect, "载荷必须逐字节一致");
        let grown = conn_b.raw_buf.capacity();
        assert!(
            grown <= capacity_after * 4,
            "raw_buf 容量随流量增长（已消费前缀未回收）：{capacity_after} → {grown}"
        );
    }

    /// ChaCha20 路径 round-trip（验证非 AES 分支）。
    #[tokio::test]
    async fn round_trip_chacha() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let mut conn_a = CommonConn::new(
            client_io,
            Aead::new(b"ctx", b"k", false),
            Aead::new(b"ctx", b"k", false),
            false,
            b"k".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            server_io,
            Aead::new(b"ctx", b"k", false),
            Aead::new(b"ctx", b"k", false),
            false,
            b"k".to_vec(),
        );

        conn_a.write_all(b"chacha test").await.unwrap();
        conn_a.flush().await.unwrap();

        let mut buf = [0u8; 11];
        conn_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"chacha test");
    }

    /// 双向通信：A↔B 互发互收。
    #[tokio::test]
    async fn bidirectional() {
        let (a_io, b_io) = tokio::io::duplex(64 * 1024);

        let mut conn_a = CommonConn::new(
            a_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx-r", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            b_io,
            Aead::new(b"ctx-r", b"k", true), // B 发用 ctx-r（对应 A 收）
            Aead::new(b"ctx", b"k", true),   // B 收用 ctx（对应 A 发）
            true,
            b"k".to_vec(),
        );

        // A → B
        conn_a.write_all(b"a-to-b").await.unwrap();
        conn_a.flush().await.unwrap();
        let mut buf1 = [0u8; 6];
        conn_b.read_exact(&mut buf1).await.unwrap();
        assert_eq!(&buf1, b"a-to-b");

        // B → A
        conn_b.write_all(b"b-to-a").await.unwrap();
        conn_b.flush().await.unwrap();
        let mut buf2 = [0u8; 6];
        conn_a.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"b-to-a");
    }

    /// MaxNonce 耗尽边界（票 8jp6，Go common.go:134-141）：双向 nonce 各自钉在
    /// MAX_NONCE，首个记录须以旧钥（回绕 nonce 0）解开并以该记录换派生新 AEAD；
    /// 读侧若无轮换，open 以 nonce=MaxNonce 校验 tag 必败。轮换后新 AEAD 继续互通。
    /// bd tgf3v：DIRECT 之后的透传指令——读/写两侧**各自独立**生效；未翻位时仍严格
    /// 帧化（写 = TLS record 头 + tag，读 = 明文当 record 解必报错），翻位后字节原样
    /// 过线。透传是「ENC 之上」语义（Go `UnwrapRawConn`），不是解码失败后的兜底。
    #[tokio::test]
    async fn splice_directives_bypass_framing_per_direction() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::encryption::{EncryptionConn as _, SpliceDirectives};

        let (local_io, mut peer) = tokio::io::duplex(64 * 1024);
        let key = b"united-key".to_vec();
        let mut conn = CommonConn::new(
            local_io,
            Aead::new(b"ctx", &key, true),
            Aead::new(b"ctx", &key, true),
            true,
            key.clone(),
        );
        let directives = std::sync::Arc::new(SpliceDirectives::default());
        conn.set_splice_directives(std::sync::Arc::clone(&directives));

        // 写侧未翻位：走 ENC 帧化（首 3 字节恒为 TLS record 头 0x17 0x03 0x03）。
        conn.write_all(b"abc").await.unwrap();
        conn.flush().await.unwrap();
        let mut header = [0u8; TLS_RECORD_HEADER_LEN];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..3], &[23, 3, 3], "未翻位必须仍是 ENC record");
        let body = usize::from(header[3]) << 8 | usize::from(header[4]);
        let mut rest = vec![0u8; body];
        peer.read_exact(&mut rest).await.unwrap();
        assert_eq!(body, 3 + TAG_LEN, "record 体 = 明文 + AEAD tag");

        // 写侧翻位：payload 原样落到 inner（ENC 之上）。
        directives.engage_write();
        let plain = b"plain-payload";
        conn.write_all(plain).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = vec![0u8; plain.len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, plain, "翻位后必须逐字节原样");

        // 读侧未翻位：对端明文被当 record 头解析 ⇒ InvalidData（不是静默吞错）。
        peer.write_all(b"not-a-record").await.unwrap();
        let mut buf = [0u8; 32];
        let err = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // 读侧翻位（独立于写侧）：残留窗口按裸流交付（bd gbpgs：残留可能是对端
        // DIRECT 后的裸流，清窗丢弃 = 静默丢数据），随后新写入原样读出。
        directives.engage_read();
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"not-a-record", "残留窗口按裸流字节交付");
        peer.write_all(b"read-plain").await.unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"read-plain");
    }

    #[tokio::test]
    async fn round_trip_rotates_at_max_nonce() {
        use crate::encryption::aead::MAX_NONCE;

        let (a_io, b_io) = tokio::io::duplex(64 * 1024);

        let mut conn_a = CommonConn::new(
            a_io,
            Aead::new(b"ctx", b"k", true),   // A 发（→B）
            Aead::new(b"ctx-r", b"k", true), // A 收（B→）
            true,
            b"k".to_vec(),
        );
        let mut conn_b = CommonConn::new(
            b_io,
            Aead::new(b"ctx-r", b"k", true), // B 发（→A）
            Aead::new(b"ctx", b"k", true),   // B 收（A→）
            true,
            b"k".to_vec(),
        );

        // 两个方向各自的发送/接收计数器同步钉满（真实路径需 2^96 条记录）。
        conn_a.aead.set_nonce_for_test(MAX_NONCE);
        conn_b.peer_aead.as_mut().unwrap().set_nonce_for_test(MAX_NONCE);
        conn_b.aead.set_nonce_for_test(MAX_NONCE);
        conn_a.peer_aead.as_mut().unwrap().set_nonce_for_test(MAX_NONCE);

        // A→B 首记录：耗尽记录旧钥互解 + 双侧换新。
        conn_a.write_all(b"boundary").await.unwrap();
        conn_a.flush().await.unwrap();
        let mut buf = [0u8; 8];
        conn_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"boundary");

        // B→A 首记录：B 侧发送计数器同样耗尽，A 侧接收计数器同步轮换。
        conn_b.write_all(b"after-rotate").await.unwrap();
        conn_b.flush().await.unwrap();
        let mut buf2 = [0u8; 12];
        conn_a.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"after-rotate");

        // 轮换后的新 AEAD（nonce 0 起步）继续互通。
        conn_a.write_all(b"post").await.unwrap();
        conn_a.flush().await.unwrap();
        let mut buf3 = [0u8; 4];
        conn_b.read_exact(&mut buf3).await.unwrap();
        assert_eq!(&buf3, b"post");
    }

    /// 模拟 btls `SSL_read`：一次 poll_read 最多交付一条 ENC record 的 wire 字节
    /// （8213B），即便底层缓冲里已有下一条 —— 逼出 CommonConn 同 poll 重试读。
    struct OneRecordPerPoll {
        inner: tokio::io::DuplexStream,
    }

    impl tokio::io::AsyncRead for OneRecordPerPoll {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let limit = (TLS_RECORD_HEADER_LEN + MAX_SEGMENT + TAG_LEN).min(buf.remaining());
            if limit == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = vec![0u8; limit];
            let mut rb = ReadBuf::new(&mut tmp);
            std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            buf.put_slice(rb.filled());
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for OneRecordPerPoll {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// 一次 poll_read 交付全部缓冲字节（模拟 rustls 合流：多条 record 同批进
    /// raw_buf，逼出「raw_buf 已缓冲完整下一条」与 AEAD wrote 兜底的交互）。
    struct DumpAll {
        data: Vec<u8>,
        pos: usize,
    }

    impl tokio::io::AsyncRead for DumpAll {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = buf.remaining().min(self.data.len() - self.pos);
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for DumpAll {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len())) // sink：测试只读，写入即丢弃
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 经 CommonConn 产出若干条合法 ENC record 的 wire 字节（AEAD ctx=b"ctx"、
    /// key=b"k"，nonce 从 0 起步与读侧 peer_aead 对齐）。
    async fn enc_record_wires(chunks: &[&[u8]]) -> Vec<u8> {
        let (w_io, mut w_peer) = tokio::io::duplex(64 * 1024);
        let mut writer = CommonConn::new(
            w_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        for chunk in chunks {
            writer.write_all(chunk).await.unwrap();
        }
        writer.flush().await.unwrap();
        let total: usize = chunks.iter().map(|c| TLS_RECORD_HEADER_LEN + c.len() + TAG_LEN).sum();
        let mut wire = vec![0u8; total];
        w_peer.read_exact(&mut wire).await.unwrap();
        wire
    }

    /// bd 64wlg 保留面 + bd gbpgs 契约：同 poll 合并仅发生在 raw_buf 已缓冲
    /// **完整**下一条 record 且读窗装得下整条（DumpAll 合流 → 16KiB 一批）；
    /// raw_buf 无完整下一条时一帧一次精确读（OneRecordPerPoll 下 16KiB 窗也
    /// 分两条 8KiB 交付，对齐 Go CommonConn.Read——同 poll 再拉下层会把紧跟
    /// DIRECT 帧的裸流误当 ENC 记录）。8KiB 窗保持每条 8KiB 一批；单条缓冲
    /// 立即交付，不为凑批等待内层。
    #[tokio::test]
    async fn poll_read_batches_buffered_records_up_to_window() {
        let payload: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();

        let (a_io, b_io) = tokio::io::duplex(64 * 1024);
        let mut writer = CommonConn::new(
            a_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut reader = CommonConn::new(
            OneRecordPerPoll { inner: b_io },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        // 分两次 8KiB 写 → 两条 8KiB record 全部压进 duplex（容量 64KiB）。
        // bd gbpgs 后：raw_buf 无完整下一条 → 一帧一批（16KiB 窗也分两条 8KiB）。
        writer.write_all(&payload[..8 * 1024]).await.unwrap();
        writer.write_all(&payload[8 * 1024..]).await.unwrap();
        writer.flush().await.unwrap();
        let mut big = vec![0u8; 16 * 1024];
        let n = reader.read(&mut big).await.unwrap();
        assert_eq!(n, 8 * 1024, "raw_buf 无完整下一条：一帧一批（gbpgs 精确读）");
        assert_eq!(&big[..n], &payload[..8 * 1024]);
        let n = reader.read(&mut big).await.unwrap();
        assert_eq!(n, 8 * 1024, "第二条 record 下一批交付");
        assert_eq!(&big[..n], &payload[8 * 1024..]);

        // 8KiB 读窗：同样两条 record 分两次、每次 8KiB。
        let (c_io, d_io) = tokio::io::duplex(64 * 1024);
        let mut writer2 = CommonConn::new(
            c_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut reader2 = CommonConn::new(
            d_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        writer2.write_all(&payload[..8 * 1024]).await.unwrap();
        writer2.write_all(&payload[8 * 1024..]).await.unwrap();
        writer2.flush().await.unwrap();
        let mut small = vec![0u8; 8 * 1024];
        assert_eq!(reader2.read(&mut small).await.unwrap(), 8 * 1024, "8KiB 窗一批一条 record");
        assert_eq!(reader2.read(&mut small).await.unwrap(), 8 * 1024, "下一条 record 下一批交付");

        // 只缓存一条 record：立即交付 8KiB，不得为凑满 16KiB 等待内层（否则挂起）。
        let (e_io, f_io) = tokio::io::duplex(64 * 1024);
        let mut writer3 = CommonConn::new(
            e_io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let mut reader3 = CommonConn::new(
            OneRecordPerPoll { inner: f_io },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        writer3.write_all(&payload[..8 * 1024]).await.unwrap();
        writer3.flush().await.unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), reader3.read(&mut big))
            .await
            .expect("单条 record 必须立即交付，不得等凑批挂起")
            .unwrap();
        assert_eq!(n, 8 * 1024);

        // 保留面正向：两条 record 已同批压进 raw_buf（DumpAll 一次 pull）+
        // 16KiB 窗装得下整条 → 同 poll 合并成一批 16KiB。
        let wire = enc_record_wires(&[&payload[..8 * 1024], &payload[8 * 1024..]]).await;
        let mut reader4 = CommonConn::new(
            DumpAll { data: wire, pos: 0 },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let n = reader4.read(&mut big).await.unwrap();
        assert_eq!(n, 16 * 1024, "完整下一条已缓冲且窗装得下 → 同 poll 合并");
        assert_eq!(&big[..n], &payload[..]);
    }

    /// bd gbpgs 回归（interop #21 curl 56/0B）：交付一条完整帧（恰为 vision
    /// DIRECT 帧）后，raw_buf 无完整下一帧时不得同 poll 再拉下层——Go 客户端
    /// 紧随 DIRECT 帧的裸流写（外层 TLS 记录头 17 03 03 形似 ENC 记录头）会被
    /// 误当 ENC 记录 → AEAD open 失败（修复前 AEAD 分支无 wrote 兜底）→ Err
    /// 杀连接丢已交付载荷。修复后一帧一次精确读（对齐 Go CommonConn.Read），
    /// 裸字节留给上层（vision 翻转透传后）读取。
    #[tokio::test]
    async fn poll_read_returns_after_frame_leaving_bare_stream_to_upper_layer() {
        use crate::encryption::{EncryptionConn as _, SpliceDirectives};

        // 一条合法 ENC record（满段 16KiB 明文，wire 恰好填满 OneRecordPerPoll
        // 的单 poll 上限）作 DIRECT 帧替身 → 帧交付时 raw_buf 必空，命中根修的
        // `None` 分支（同 poll 不再拉下层）。
        let payload = vec![0x41u8; MAX_SEGMENT];
        let frame = enc_record_wires(&[&payload]).await;

        // Go 客户端紧随 DIRECT 帧的裸流（CI 取样 66B = 17 03 03 00 3d + 61B）。
        let mut bare = vec![0x17, 0x03, 0x03, 0x00, 0x3d];
        bare.extend_from_slice(&[0x5au8; 61]);

        // [帧][裸流] 都压进内层 duplex；OneRecordPerPoll 单 poll 上限恰等于帧
        // wire 长度 → 帧、裸流分两次 pull，帧交付时裸流尚未离开内层。
        let (r_io, mut feeder) = tokio::io::duplex(64 * 1024);
        feeder.write_all(&frame).await.unwrap();
        feeder.write_all(&bare).await.unwrap();
        let mut conn = CommonConn::new(
            OneRecordPerPoll { inner: r_io },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let directives = std::sync::Arc::new(SpliceDirectives::default());
        conn.set_splice_directives(std::sync::Arc::clone(&directives));

        let mut buf = vec![0u8; 2 * MAX_SEGMENT];
        // 修复前：帧交付后同 poll 继续拉下层 → 裸流被当 ENC 记录 → AEAD 失败 Err。
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read1 不得挂起：帧交付即返回")
            .unwrap();
        assert_eq!(n, MAX_SEGMENT, "帧交付即返回，不得同 poll 再拉下层撞裸流");
        assert_eq!(&buf[..n], &payload[..]);

        // 上层处理完 DIRECT 帧后翻转透传（生产时序）：裸流字节原样过线。
        directives.engage_read();
        let n2 = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read2 不得挂起：裸流字节留给上层")
            .unwrap();
        assert_eq!(&buf[..n2], &bare, "裸流字节必须留给上层透传");
    }

    /// bd gbpgs 纵深：已交付明文后同 poll 撞上 AEAD open 失败（[帧][裸记录]
    /// 合流进 raw_buf → Some 分支继续）→ 延迟上报（与 decode 分支同形），
    /// 已交付字节不丢；未通过认证的密文残片必须清掉，下次 poll 不得当明文交付。
    #[tokio::test]
    async fn poll_read_defers_aead_failure_after_delivered_frame() {
        let payload = vec![0x41u8; 8 * 1024];
        let mut wire = enc_record_wires(&[&payload]).await;
        let mut bare = vec![0x17, 0x03, 0x03, 0x00, 0x3d];
        bare.extend_from_slice(&[0x5au8; 61]);
        wire.extend_from_slice(&bare);

        let mut conn = CommonConn::new(
            DumpAll { data: wire, pos: 0 },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );

        let mut buf = vec![0u8; 16 * 1024];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(n, 8 * 1024, "已交付字节不因后续 AEAD 失败丢失");
        assert_eq!(&buf[..n], &payload[..]);

        // 下一次 poll：重解析裸记录（wrote=false）→ 显式 InvalidData；若残片
        // 未清，这里会先 Ok 出未认证密文（垃圾字节）而漏过断言。
        let err = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// bd gbpgs 合流纵深：[DIRECT 帧][裸记录] 被一次 pull 聚合进 raw_buf（内层
    /// 一次 poll 可跨 record 聚合，rustls 同形态）→ 帧交付后 Some 分支继续解析
    /// 裸记录 → AEAD 失败走 wrote 延迟上报；engage 后残留窗口按裸流交付，
    /// 对端首段裸流零丢失。
    #[tokio::test]
    async fn poll_read_engage_delivers_coalesced_bare_residue() {
        use crate::encryption::{EncryptionConn as _, SpliceDirectives};

        let payload = vec![0x41u8; 8 * 1024];
        let mut wire = enc_record_wires(&[&payload]).await;
        let mut bare = vec![0x17, 0x03, 0x03, 0x00, 0x3d];
        bare.extend_from_slice(&[0x5au8; 61]);
        wire.extend_from_slice(&bare);

        let mut conn = CommonConn::new(
            DumpAll { data: wire, pos: 0 },
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        let directives = std::sync::Arc::new(SpliceDirectives::default());
        conn.set_splice_directives(std::sync::Arc::clone(&directives));

        let mut buf = vec![0u8; 2 * MAX_SEGMENT];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read1 不得挂起：帧交付即返回")
            .unwrap();
        assert_eq!(n, 8 * 1024, "帧交付即返回（裸记录 AEAD 失败走延迟上报）");
        assert_eq!(&buf[..n], &payload[..]);

        // engage 后：残留窗口里的裸记录按裸流字节原样交付（不清窗丢弃）。
        directives.engage_read();
        let n2 = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read2 不得挂起：残留按裸流交付")
            .unwrap();
        assert_eq!(&buf[..n2], &bare, "合流残留必须按裸流交付，不得丢弃");
    }

    /// bd 64wlg：内层读窗经 `with_inner_readbuf` 上报给 `EncryptionConn`
    /// （缺省 `handshake` 不设 → 0 = 池化 8KiB）。
    #[tokio::test]
    async fn encryption_conn_reports_captured_readbuf() {
        use crate::encryption::EncryptionConn as _;

        let (io, _peer) = tokio::io::duplex(64);
        let conn = CommonConn::new(
            io,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        )
        .with_inner_readbuf(64 * 1024);
        assert_eq!(conn.tls_readbuf_size(), 64 * 1024);

        let (io0, _peer0) = tokio::io::duplex(64);
        let conn0 = CommonConn::new(
            io0,
            Aead::new(b"ctx", b"k", true),
            Aead::new(b"ctx", b"k", true),
            true,
            b"k".to_vec(),
        );
        assert_eq!(conn0.tls_readbuf_size(), 0, "缺省 0 = 池化 8KiB");
    }
}
