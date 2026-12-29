//! 核心 Buffer 结构
//!
//! 对应 Go 版本 `common/buf.Buffer`，封装 `BytesMut` 并维护读写游标。
//! Buffer 是单所有权的（Rust 所有权系统天然保证）；
//! [`Buffer::from_bytes_frozen`] 补回 Go ownership enum 的只读形态
//! （oracle v1 §2.2-3）：外部 `Bytes` 零拷贝进入 relay，Drop 不回池。

use std::{mem::MaybeUninit, pin::Pin, task::Poll};

use bytes::{Buf, Bytes, BytesMut};

use crate::alloc;

/// Buffer 内部存储三态。
enum Inner {
    /// 池化管理：Drop / release 归还分配池。
    Pooled(BytesMut),
    /// 外部所有权可变（[`Buffer::from_bytes`] 接管外部 `BytesMut`）。
    /// 非池来源：Drop / release 直接释放，**不回池**（外部块的容量任意，
    /// 恰好等于标准档时入池会污染分层）。
    Unmanaged(BytesMut),
    /// 外部所有权冻结只读（hyper/h2 chunk 经 [`Buffer::from_bytes_frozen`] 进入）。
    /// 非池来源：Drop 直接释放。首次可变访问写时复制（引用计数唯一则零拷贝转正）。
    Frozen(Bytes),
}

/// 池化块降级为非池：切分后两半共享同一父分配，回池会让账本按半块容量记账、
/// 真实驻留却是整块父分配（见 [`Buffer::split_to`]）。
fn demote_pooled(inner: &mut Inner) {
    let owned = match inner {
        Inner::Pooled(m) => std::mem::take(m),
        Inner::Unmanaged(_) | Inner::Frozen(_) => return,
    };
    *inner = Inner::Unmanaged(owned);
}

/// 核心缓冲区，封装 `BytesMut`（或冻结 `Bytes`）并维护读写游标。
///
/// - `start`: 读游标（已读数据起始位置）
/// - `end`: 写游标（已写数据结束位置）
///
/// 有效数据范围: `inner[start..end]`
#[must_use = "Buffer 持有池化内存，丢弃前应调用 release() 或让 Drop 自动回收"]
pub struct Buffer {
    inner: Inner,
    start: usize,
    end: usize,
    /// UDP 目的地覆盖，对应 Go `buf.Buffer.UDP`。
    /// 当 Buffer 承载 UDP 数据时，此字段记录目标地址，
    /// 用于 UDP NAT 和 endpoint override 场景。
    udp: Option<UdpTarget>,
}

/// 逐包 UDP 目标，对应 Go `buf.Buffer.UDP`（`*net.Destination`）。
///
/// `xray-buf` 不能依赖 `xray-common`（依赖方向相反），故用独立形态：
/// IP 目标零分配；域名目标保留主机名，避免把逐包目标降成不完整的
/// `SocketAddr`（XUDP 帧头可带域名目标，cone-NAT 复用不得改道）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpTarget {
    /// IP 目标（IPv4/IPv6 统一形态）。
    Ip(std::net::SocketAddr),
    /// 域名目标。
    Domain { host: String, port: u16 },
}

impl From<std::net::SocketAddr> for UdpTarget {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self::Ip(addr)
    }
}

impl std::fmt::Display for UdpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// 原地 seal 窗口：[`Buffer::seal_window`] 借出的两块**同一分配内相邻**可变切片。
///
/// `payload` 的尾地址 == `tag` 的首地址，因此 AEAD 原地加密后 wire 上的
/// `[ciphertext][tag]` 是连续一段，无需第二块缓冲。
#[must_use = "seal 窗口须被消费（写入密文与 tag）或显式丢弃"]
pub struct SealWindow<'a> {
    /// 数据区 `[start, end)`：当前为明文，调用方覆写为密文（长度不变）。
    pub payload: &'a mut [u8],
    /// 紧随数据区的 tag 区 `[end, end + tag_len)`：调用方写入 AEAD tag。
    ///
    /// 该区间可能越过底层已初始化 `len`，故形态是未初始化视图：
    /// 消费方**只写不读**，写完经 [`Buffer::advance_write`] 提交。
    pub tag: &'a mut [MaybeUninit<u8>],
}

impl Buffer {
    // ========== 构造函数 ==========

    /// 从池中分配默认大小 (8KB) 的缓冲区。
    ///
    /// 对应 Go 的 `New()` 构造函数。
    pub fn new() -> Self {
        Self::new_pooled(alloc::DEFAULT_SIZE)
    }

    /// 从分配池取一个可容纳 `size` 的块：按 [`crate::alloc`] 分层**向上取整**
    /// （9KB 请求 → 32KB 层；64KB 请求 → 64KB 精确档），Drop / [`Buffer::release`] 归还池。
    ///
    /// 与 [`Buffer::with_capacity`] 的区别：那个走裸 `BytesMut::with_capacity`，
    /// 每次调用都是新鲜分配且容量不落层（释放即弃）；本函数稳态零新鲜分配。
    pub fn new_pooled(size: usize) -> Self {
        let inner = alloc::alloc(size);
        Self { inner: Inner::Pooled(inner), start: 0, end: 0, udp: None }
    }

    /// 分配指定大小的缓冲区（直接分配，不经过池）。
    ///
    /// 对应 Go 的 `NewWithSize(size)`，创建精确大小的非池化缓冲区。
    /// 如需池化分配，使用 [`Buffer::new_pooled()`]。
    pub fn with_capacity(size: usize) -> Self {
        let inner = BytesMut::with_capacity(size);
        Self { inner: Inner::Pooled(inner), start: 0, end: 0, udp: None }
    }

    /// 从外部数据构造缓冲区（非池化所有权，可继续可变写）。
    ///
    /// 写游标设置为数据末尾，即所有数据都可读。
    /// 释放 / Drop 直接丢弃，**不回池**：外部块的容量任意，容量恰好等于标准档
    /// （2/8/32/64/128 KiB）时标 Pooled 会把它留在池里污染分层。
    pub fn from_bytes(data: impl Into<BytesMut>) -> Self {
        let inner = data.into();
        let end = inner.len();
        Self { inner: Inner::Unmanaged(inner), start: 0, end, udp: None }
    }

    /// 持有外部 `Bytes`（零拷贝只读入口，所有权转移 freeze）。
    ///
    /// 对应 Go ownership enum 的只读形态（oracle v1 §2.2-3）：hyper/h2 产出的
    /// `Bytes` 无拷贝进入 Buffer/MultiBuffer relay。语义要点：
    /// - **所有权转移**：`Bytes` move 进 Buffer，全程零拷贝；
    /// - **Drop 不回池**：frozen 来源非池，Drop 直接释放（与池化路径的关口）；
    /// - 需要可变访问（`as_mut`/写路径）时写时复制：引用计数唯一则 零拷贝转正，共享（如
    ///   `BytesMut::split_to().freeze()` 的姊妹份 仍存活）才真实拷贝。
    pub fn from_bytes_frozen(data: Bytes) -> Self {
        let end = data.len();
        Self { inner: Inner::Frozen(data), start: 0, end, udp: None }
    }

    /// 从 Vec 构造缓冲区。经 `Bytes::from(Vec)`（零拷贝接管 Vec 分配）——XF-2
    /// 零拷贝，无二次拷贝。
    ///
    /// ponytail: **必须是 Frozen（非池）来源**——Vec 接管的 BytesMut 容量是原
    /// Vec 的任意值，若标 Pooled，Drop 会把它按实际 capacity 回池（alloc::release
    /// 按 capacity 选层、alloc 取层不验容量），小容量假块污染池分层 + TLS_CACHE
    /// 粘线程，下游拿到后写入触发重分配/行为错乱——节点级选择性死亡
    /// （2026-10-17 us1 cdn 钉死节点实证）。Frozen 写路径走 COW 转**非池**可变块，读零拷贝。
    pub fn from_vec(data: Vec<u8>) -> Self {
        let end = data.len();
        Self { inner: Inner::Frozen(Bytes::from(data)), start: 0, end, udp: None }
    }

    /// 写路径统一入口：`Frozen` → `Unmanaged` 写时复制（COW）。
    ///
    /// frozen 是非池只读所有权，首次可变访问转正为可变外部块（**非池**：
    /// 其内存来自外部分配，容量任意，回池会污染分层）；
    /// 引用计数唯一走 `try_into_mut` 零拷贝，共享才真实拷贝——永不 panic，
    /// 只读 relay 热路径（`bytes()`/`advance`/`split_to`）完全不经过这里。
    fn pooled_mut(&mut self) -> &mut BytesMut {
        if let Inner::Frozen(data) = &mut self.inner {
            let owned = std::mem::take(data);
            let converted = match owned.try_into_mut() {
                Ok(vec) => vec,
                Err(shared) => {
                    let mut m = BytesMut::with_capacity(shared.len());
                    m.extend_from_slice(&shared);
                    m
                },
            };
            self.inner = Inner::Unmanaged(converted);
        }
        match &mut self.inner {
            Inner::Pooled(m) | Inner::Unmanaged(m) => m,
            Inner::Frozen(_) => unreachable!("上一分支已转正"),
        }
    }

    // ========== 读操作 ==========

    /// 返回缓冲区中未读数据的字节数。
    ///
    /// 对应 Go 的 `Buffer.Len()`。
    #[inline]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// 缓冲区是否为空（无未读数据）。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// 返回未读数据的字节切片引用。
    ///
    /// 对应 Go 的 `Buffer.Bytes()`。
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        match &self.inner {
            Inner::Pooled(m) | Inner::Unmanaged(m) => &m[self.start..self.end],
            Inner::Frozen(b) => &b[self.start..self.end],
        }
    }

    /// 返回索引 `index` 处的字节（相对于未读数据起始位置）。
    ///
    /// 对应 Go 的 `Buffer.Byte(index)`。`index=0` 表示第一个未读字节。
    ///
    /// # Panics
    /// 如果 `index >= len()` 会 panic。
    #[inline]
    pub fn byte(&self, index: usize) -> u8 {
        assert!(index < self.len(), "byte index {index} 超过未读数据长度 {}", self.len());
        self.bytes()[index]
    }

    /// 设置索引 `index` 处的字节为 `value`（相对于未读数据起始位置）。
    ///
    /// 对应 Go 的 `Buffer.SetByte(index, value)`。`index=0` 表示第一个未读字节。
    ///
    /// # Panics
    /// 如果 `index >= len()` 会 panic。
    #[inline]
    pub fn set_byte(&mut self, index: usize, value: u8) {
        assert!(index < self.len(), "set_byte index {index} 超过未读数据长度 {}", self.len());
        let idx = self.start + index;
        self.pooled_mut()[idx] = value;
    }

    /// 将读游标前进 n 字节（跳过 n 字节数据）。
    /// 对应 Go 的 `Buffer.Advance()`。
    ///
    /// # Panics
    /// 如果 n 超过未读数据长度会 panic。
    pub fn advance(&mut self, n: usize) {
        assert!(n <= self.len(), "advance {n} 超过未读数据长度 {}", self.len());
        self.start += n;
    }

    /// 把读游标**回退** n 字节（提交写侧预留的头部区）。
    ///
    /// 装帧场景：写侧先用 `advance(n)` 跳过块首 n 字节做帧头预留区，正文（含原地
    /// seal 的 tag）写在预留区之后；帧头就位后调用本函数把读游标退回预留区起点，
    /// 整帧（帧头‖正文）即 `[start, end)` 一段连续字节 ⇒ **一次单缓冲写**发出，
    /// 不需要 `write_vectored` 拼 2~3 段（Windows 上多 iovec send 的每条 iovec 都是
    /// 一次额外的内核 MDL 处理，实测每帧 3 段 send ≈ 3 倍内核态开销，bd 7choj）。
    ///
    /// # Panics
    /// 如果 n 超过已读游标（`start < n`）会 panic——预留不足即调用方算错。
    pub fn prepend_head(&mut self, n: usize) {
        assert!(n <= self.start, "prepend_head {n} 超过已读游标 start={}", self.start);
        self.start -= n;
    }

    /// 从缓冲区读取数据到 `dst`，返回实际读取的字节数。
    ///
    /// 对应 Go 的 `Buffer.Read()`。
    pub fn read_to(&mut self, dst: &mut [u8]) -> usize {
        let n = self.len().min(dst.len());
        dst[..n].copy_from_slice(&self.bytes()[..n]);
        self.start += n;
        n
    }

    /// 读取单个字节。
    pub fn read_byte(&mut self) -> Option<u8> {
        if self.is_empty() {
            return None;
        }
        let b = self.byte(0);
        self.start += 1;
        Some(b)
    }

    // ========== 写操作 ==========

    /// 返回缓冲区总容量。
    ///
    /// Frozen 变体无可写容量（返回数据长度，`free()` 恒为 0）。
    #[inline]
    pub fn capacity(&self) -> usize {
        match &self.inner {
            Inner::Pooled(m) | Inner::Unmanaged(m) => m.capacity(),
            Inner::Frozen(b) => b.len(),
        }
    }

    /// 返回剩余可写空间。
    ///
    /// 对应 Go 的 `Buffer.Free()`。
    #[inline]
    pub fn free(&self) -> usize {
        self.capacity() - self.end
    }

    /// 尾部预留空间（rear headroom）字节数 = `capacity - end`。
    ///
    /// 只读视图：不触分配路径、不改 `start`/`end`。语义上等于 [`free`](Self::free)，
    /// 但命名区分「尾部可写区」与「整块剩余可写空间」，供原地 seal 的能力层引用。
    #[inline]
    pub fn rear_headroom(&self) -> usize {
        self.free()
    }

    /// 借出「数据区（将被原地覆写为密文）」+「紧随其后的 tag 区」两块**相邻**可变切片。
    ///
    /// 原地 AEAD：`payload` 覆写为密文（长度不变），`tag` 写入 AEAD tag ⇒ 同一分配内
    /// `[ciphertext][tag]` 连续，wire 上一段连续字节，不需要第二块缓冲。
    ///
    /// 返回 `None` ⇔ 尾部空间不足（`rear_headroom() < tag_len`）——**绝不静默截断**，
    /// 且此时 `Buffer` 一字节未动（调用方仍可取回原明文）。
    ///
    /// 不变式：调用期间 `start`/`end` 不变，**不谎报底层 `BytesMut` 的 `len`**；
    /// 写完 tag 后调用方须显式 [`advance_write`](Self::advance_write)`(tag_len)` 提交。
    pub fn seal_window(&mut self, tag_len: usize) -> Option<SealWindow<'_>> {
        if tag_len > self.rear_headroom() {
            return None;
        }
        let start = self.start;
        let end = self.end;
        let m = self.pooled_mut();
        let cap = m.capacity();
        assert!(end <= cap, "seal_window 前写游标越界: end={end}, cap={cap}");
        let base = m.as_mut_ptr();
        // SAFETY: ①start <= end <= cap 且 end + tag_len <= cap（rear_headroom 已确认）
        // ⇒ 两段都在同一分配容量内、互不重叠且相邻（payload 尾地址 == tag 首地址）
        // ②payload 区 `[start, end)` 恒在已初始化区内（未读数据）；
        //   tag 区落在尾部可写区、可能跨 `len`（[end, len) 是已初始化死字节，
        //   [len, cap) 是 spare），故 tag 用 MaybeUninit 视图——消费方只写不读。
        let payload = unsafe { std::slice::from_raw_parts_mut(base.add(start), end - start) };
        let tag = unsafe {
            std::slice::from_raw_parts_mut(base.add(end).cast::<MaybeUninit<u8>>(), tag_len)
        };
        Some(SealWindow { payload, tag })
    }

    /// 返回可写区域的可变引用：**逻辑可写区** `[end, capacity)`，长度 = [`free`](Self::free)。
    ///
    /// 用于直接写入操作（如系统调用 read）。**不谎报底层 `BytesMut` 的 `len`**（历史
    /// `set_len(capacity)` 会把已初始化字节数谎报成容量，令 `into_bytes` 等按 len 取数的
    /// 路径把死字节当数据外发）；越过 `len` 的部分是未初始化 spare 区，故视图形态是
    /// `&mut [MaybeUninit<u8>]`（构造 `&mut [u8]` 会越过 `len`，属形式 UB）。调用方写完
    /// **必须** [`advance_write`](Self::advance_write) 提交，写入前不得读该切片。
    ///
    /// # Panics
    /// 写游标越过容量时 panic（内部不变式被破坏）。
    pub fn writable_bytes(&mut self) -> &mut [MaybeUninit<u8>] {
        let end = self.end;
        let m = self.pooled_mut();
        let cap = m.capacity();
        assert!(end <= cap, "writable_bytes 前写游标越界: end={end}, cap={cap}");
        let base = m.as_mut_ptr();
        // SAFETY: end <= cap ⇒ 切片在同一分配内；`MaybeUninit<u8>` 接受未初始化字节，
        // 故 [end, cap) 整体（含跨 `len` 的 spare）都是合法引用目标。
        // 视图只用于写入，写入后经 advance_write 提交。
        unsafe {
            std::slice::from_raw_parts_mut(base.add(end).cast::<MaybeUninit<u8>>(), cap - end)
        }
    }

    /// 将写游标前进 n 字节（确认写入了 n 字节）。
    ///
    /// # Panics
    /// 如果 n 超过剩余可写空间会 panic。
    pub fn advance_write(&mut self, n: usize) {
        let new_end = self.end + n;
        assert!(
            new_end <= self.capacity(),
            "advance_write {n} 超过可写空间 (end={}, cap={})",
            self.end,
            self.capacity()
        );
        let m = self.pooled_mut();
        // 确保 BytesMut 知道数据已写入
        if new_end > m.len() {
            // SAFETY: 我们只在已分配的 capacity 范围内扩展 length，
            // 调用方负责确保通过 writable_bytes() 写入了有效数据。
            unsafe {
                m.set_len(new_end);
            }
        }
        self.end = new_end;
    }

    /// 从 `src` 写入数据到缓冲区，返回实际写入的字节数。
    ///
    /// 对应 Go 的 `Buffer.Write()`。只写入可用空间允许的量。
    ///
    /// # 写不满（`返回值 < src.len()`）时的契约
    ///
    /// 实际写入量恒为 `min(src.len(), free())`：容量不足时**静默少写**尾部，
    /// 缓冲区里留下的是前缀 `src[..返回值]`。Go 在同处返回 `ErrBufferFull`，
    /// Rust 侧只回返回值——**没有错误信道**，写不满即调用方的容量判断错了。
    /// 因此每个调用点必须自证容量，二选一：
    /// - 容量可静态/构造期确定 → 断言写满（`assert_eq!`，release 也生效）；
    /// - 容量取决于运行时数据 → 先按需取块（[`Buffer::new_pooled`] 按请求量分层，
    ///   取到的块必定装得下）或返回显式错误。
    ///
    /// 注意 `Frozen` 变体（[`Buffer::from_vec`] / [`Buffer::from_bytes_frozen`]）
    /// `free()` 恒为 0 ⇒ 恒返回 0，写前须经可变访问转正（见 `pooled_mut`）。
    pub fn write_from(&mut self, src: &[u8]) -> usize {
        let available = self.free();
        let n = src.len().min(available);
        if n == 0 {
            return 0;
        }
        let end = self.end;
        let new_end = end + n;
        {
            let m = self.pooled_mut();
            // SAFETY: free() 已确认容量充足（Pooled 变体 capacity>=end+n），
            // 先扩展 len 到目标位置再填充数据。
            if new_end > m.len() {
                unsafe {
                    m.set_len(new_end);
                }
            }
            m[end..new_end].copy_from_slice(&src[..n]);
        }
        self.end = new_end;
        n
    }

    /// 写入单个字节，成功返回 `true`，缓冲区满返回 `false`。
    pub fn write_byte(&mut self, b: u8) -> bool {
        if self.free() == 0 {
            return false;
        }
        let end = self.end;
        let new_end = end + 1;
        {
            let m = self.pooled_mut();
            // SAFETY: 同 write_from，free() 已确认容量充足
            if new_end > m.len() {
                unsafe {
                    m.set_len(new_end);
                }
            }
            m[end] = b;
        }
        self.end = new_end;
        true
    }

    /// 从 `r` 读最多 `limit` 字节（按 [`free`](Self::free) 截断）**直落**可写区，
    /// 成功后提交写游标；返回实读字节数（`0` = 对端 EOF）。
    ///
    /// 这是「系统调用读进未初始化尾部」的唯一入口：内核写满的字节由 `ReadBuf`
    /// 记账初始化，`advance_write` 之前不会有 `&mut [u8]` 越过底层 `len`。
    pub async fn read_from<R>(&mut self, r: &mut R, limit: usize) -> std::io::Result<usize>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
    {
        let limit = limit.min(self.free());
        let n = {
            let spare = self.writable_bytes();
            let mut rb = tokio::io::ReadBuf::uninit(&mut spare[..limit]);
            std::future::poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, &mut rb)).await?;
            rb.filled().len()
        };
        self.advance_write(n);
        Ok(n)
    }

    /// 从 `r` 读满 `limit` 字节直落可写区，成功后提交写游标（`read_exact` 语义）；
    /// 中途 EOF / 出错时写游标**不推进**，已读字节按死字节留在尾部。
    ///
    /// # Panics
    /// `limit` 超过 [`free`](Self::free)（容量不足是调用方的界失效，非对端行为）。
    pub async fn read_exact_from<R>(&mut self, r: &mut R, limit: usize) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
    {
        assert!(limit <= self.free(), "read_exact_from {limit} 超过可写空间 {}", self.free());
        {
            let spare = self.writable_bytes();
            let mut rb = tokio::io::ReadBuf::uninit(&mut spare[..limit]);
            std::future::poll_fn(|cx| {
                while rb.filled().len() < limit {
                    let before = rb.filled().len();
                    std::task::ready!(Pin::new(&mut *r).poll_read(cx, &mut rb))?;
                    if rb.filled().len() == before {
                        return Poll::Ready(Err(std::io::Error::from(
                            std::io::ErrorKind::UnexpectedEof,
                        )));
                    }
                }
                Poll::Ready(Ok(()))
            })
            .await?;
        }
        self.advance_write(limit);
        Ok(())
    }

    /// 将 `Bytes` 数据写入缓冲区末尾。
    ///
    /// 如果剩余空间不足，会扩展内部存储（非池化行为）。
    /// 对应 Go 的 `Buffer.Write()`。
    pub fn put(&mut self, b: impl Into<Bytes>) {
        let data = b.into();
        let data_len = data.len();
        if data_len == 0 {
            return;
        }
        let new_end = self.end + data_len;
        let end = self.end;
        {
            let m = self.pooled_mut();
            // 确保有足够的 capacity
            if new_end > m.capacity() {
                m.resize(new_end, 0);
            }
            // SAFETY: 扩展 len 以覆盖写入区域
            if new_end > m.len() {
                unsafe {
                    m.set_len(new_end);
                }
            }
            m[end..new_end].copy_from_slice(&data);
        }
        self.end = new_end;
    }

    // ========== 工具方法 ==========

    /// 重置缓冲区（丢弃所有未读数据，游标归零）。
    ///
    /// 对应 Go 的 `Buffer.Clear()`。
    pub fn clear(&mut self) {
        self.start = 0;
        self.end = 0;
        self.udp = None;
        // Frozen 非池来源没有「可清后复用」语义：丢弃 Bytes 并转出一份
        // 池化空缓冲，保证 clear 后的写路径仍走池化（与 Pooled 行为一致）。
        if let Inner::Frozen(b) = &mut self.inner {
            *b = Bytes::new();
            self.inner = Inner::Pooled(alloc::alloc(alloc::DEFAULT_SIZE));
        }
    }

    /// 截断缓冲区，仅保留前 n 字节未读数据。
    ///
    /// 如果 n 大于当前长度则不做任何操作。
    pub fn truncate(&mut self, n: usize) {
        if n < self.len() {
            self.end = self.start + n;
        }
    }

    /// 获取 UDP 目的地覆盖。
    ///
    /// 对应 Go 的 `buf.Buffer.UDP`。
    /// 当 Buffer 承载 UDP 数据时，此字段记录目标地址。
    #[inline]
    pub fn udp(&self) -> Option<&UdpTarget> {
        self.udp.as_ref()
    }

    /// 设置 UDP 目的地覆盖。
    ///
    /// 对应 Go 的 `buf.Buffer.UDP = dest`。
    /// 用于 UDP NAT 和 endpoint override 场景。
    #[inline]
    pub fn set_udp(&mut self, dest: Option<UdpTarget>) {
        self.udp = dest;
    }

    /// 从缓冲区前端分割出 n 字节，返回新的 Buffer。
    ///
    /// 对应 Go 的 `Buffer.Slice()` 和分割操作。
    /// 原缓冲区的读游标前进 n 字节。
    ///
    /// 双态均零拷贝：Pooled 走 `BytesMut` 引用计数分割（O(1)），Frozen 走
    /// `Bytes::slice`（姊妹份共享底层分配，与 `BytesMut::split_to().freeze()`
    /// 的零拷贝语义同源）。
    ///
    /// **切分产物不回池**：两半共享同一父分配（引用计数），而
    /// [`crate::alloc::release`] 只按 `capacity` 选层记账；前段 cap 被 bytes 钳到
    /// 切点 ⇒ 入池即「按半块记账、钉住整块父分配」，账本低估真实驻留（GH #681
    /// 的 8 MiB 承诺失真）。唯一例外是前段独占整块分配（无已读前缀且父半容量
    /// 归零）——此时账本与物理一致，仍回池。
    ///
    /// # Panics
    /// 如果 n 超过未读数据长度会 panic。
    pub fn split_to(&mut self, n: usize) -> Buffer {
        assert!(n <= self.len(), "split_to {n} 超过未读数据长度 {}", self.len());
        let split_end = self.start + n;
        let remaining = self.len() - n;
        let mut demote = false;
        let new_inner = match &mut self.inner {
            Inner::Pooled(m) => {
                // O(1) 引用计数分割：先摘走已读前缀，再摘出前 n 字节；
                // 原缓冲余量随之从 0 起（end 之后不可见区保持不可见）
                let start = self.start;
                if start > 0 {
                    m.advance(start);
                }
                let front = m.split_to(n);
                self.start = 0;
                self.end = remaining;
                if start == 0 && m.capacity() == 0 {
                    Inner::Pooled(front)
                } else {
                    demote = true;
                    Inner::Unmanaged(front)
                }
            },
            Inner::Unmanaged(m) => {
                // 同 Pooled 的 O(1) 分割，两半都保持非池所有权。
                if self.start > 0 {
                    m.advance(self.start);
                }
                let front = m.split_to(n);
                self.start = 0;
                self.end = remaining;
                Inner::Unmanaged(front)
            },
            Inner::Frozen(b) => {
                // 底层不动：返回切片，原缓冲纯游标推进
                let front = b.slice(self.start..split_end);
                self.start = split_end;
                Inner::Frozen(front)
            },
        };
        if demote {
            demote_pooled(&mut self.inner);
        }
        Buffer { inner: new_inner, start: 0, end: n, udp: None }
    }

    /// 在 n 字节处分割，保留后段，返回前段。
    ///
    /// 原缓冲区保留第 n 字节之后的数据。零拷贝语义同 [`Buffer::split_to`]
    /// （含「切分产物不回池」）。
    pub fn split_off(&mut self, n: usize) -> Buffer {
        assert!(n <= self.len(), "split_off {n} 超过未读数据长度 {}", self.len());
        let split_end = self.start + n;
        let remaining = self.len() - n;
        let mut demote = false;
        let new_inner = match &mut self.inner {
            Inner::Pooled(m) => {
                let start = self.start;
                if start > 0 {
                    m.advance(start);
                }
                let front = m.split_to(n);
                self.start = 0;
                self.end = remaining;
                if start == 0 && m.capacity() == 0 {
                    Inner::Pooled(front)
                } else {
                    demote = true;
                    Inner::Unmanaged(front)
                }
            },
            Inner::Unmanaged(m) => {
                if self.start > 0 {
                    m.advance(self.start);
                }
                let front = m.split_to(n);
                self.start = 0;
                self.end = remaining;
                Inner::Unmanaged(front)
            },
            Inner::Frozen(b) => {
                let front = b.slice(self.start..split_end);
                self.start = split_end;
                Inner::Frozen(front)
            },
        };
        if demote {
            demote_pooled(&mut self.inner);
        }
        Buffer { inner: new_inner, start: 0, end: n, udp: None }
    }

    /// 消费缓冲区，返回 `Bytes`（零拷贝冻结）。
    ///
    /// 对应 Go 的将 Buffer 内容转为字节切片的场景。
    ///
    /// 双态都按**逻辑游标**取数（`[start, end)`）：底层 `BytesMut` 的 `len` 可能大于
    /// 逻辑长度（`clear`/`resize` 收缩/历史 len 谎报），按 `len` 取会把池块里上一次
    /// 连接的残留字节当数据外发（跨连接明文泄漏 + wire 帧长错乱）。
    pub fn into_bytes(mut self) -> Bytes {
        let logical = self.len();
        match &mut self.inner {
            Inner::Pooled(m) | Inner::Unmanaged(m) => {
                // 取出所有权：尾部余块随 Bytes 离开池（与 `split()` 的旧行为一致），
                // 也避免把「部分容量」的块按错误分层归还给池。
                let mut owned = std::mem::replace(m, BytesMut::new());
                if self.start > 0 {
                    owned.advance(self.start);
                }
                owned.split_to(logical).freeze()
            },
            Inner::Frozen(b) => b.slice(self.start..self.end),
        }
    }

    /// 调整缓冲区大小。
    ///
    /// - 如果 new_len < 当前长度，截断
    /// - 如果 new_len > 当前长度，用零填充
    pub fn resize(&mut self, new_len: usize) {
        let current = self.len();
        if new_len <= current {
            self.end = self.start + new_len;
            return;
        }
        let extra = new_len - current;
        let needed = self.end + extra;
        let end = self.end;
        {
            let m = self.pooled_mut();
            // 使用 resize 扩展并填充零
            if needed > m.len() {
                m.resize(needed, 0);
            } else {
                // 已有足够 len，只需填充零
                for i in end..needed {
                    m[i] = 0;
                }
            }
        }
        self.end = needed;
    }

    // ========== 释放/回收 ==========

    /// 释放缓冲区回池中。
    ///
    /// 对应 Go 的 `Buffer.Release()`。重置游标并归还 `BytesMut` 到分配池。
    /// 非池来源（[`Buffer::from_bytes`] 的外部可变块 /
    /// [`Buffer::from_bytes_frozen`]）直接释放，**不回池**。
    pub fn release(&mut self) {
        self.start = 0;
        self.end = 0;
        self.udp = None;
        match &mut self.inner {
            Inner::Pooled(m) => {
                // 将 inner 替换为空，把旧的归还池中
                let old = std::mem::replace(m, BytesMut::new());
                alloc::release(old);
            },
            Inner::Unmanaged(m) => *m = BytesMut::new(),
            Inner::Frozen(b) => *b = Bytes::new(),
        }
    }

    /// 检查缓冲区是否已释放（inner 为空）。
    #[inline]
    pub fn is_released(&self) -> bool {
        match &self.inner {
            Inner::Pooled(m) | Inner::Unmanaged(m) => m.capacity() == 0,
            Inner::Frozen(b) => b.is_empty(),
        }
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // 只有池化分支回池；Unmanaged/Frozen 非池来源随底层分配自然释放。
        if let Inner::Pooled(m) = &mut self.inner {
            if m.capacity() > 0 {
                self.start = 0;
                self.end = 0;
                let old = std::mem::replace(m, BytesMut::new());
                alloc::release(old);
            }
        }
    }
}

// ========== Trait 实现 ==========

impl std::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Buffer")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .field("start", &self.start)
            .field("end", &self.end)
            .field("udp", &self.udp)
            .finish()
    }
}

impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        let start = self.start;
        let end = self.end;
        &mut self.pooled_mut()[start..end]
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = String::from_utf8_lossy(self.bytes());
        write!(f, "{s}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 取池串行锁并清池，返回守卫（测试期间独占全局池）。
    ///
    /// `buffer` 与 `alloc` 测试都碰**进程级**全局池：并发的 `clear()` 会把分片常驻
    /// 抹零，让 `alloc` 侧「超预算必须丢弃」的断言凭空失效（workspace 全量并行下
    /// 实测偶发红）。同一把锁 = 两模块测试互斥。
    fn init() -> parking_lot::MutexGuard<'static, ()> {
        let guard = alloc::test_serial_guard();
        alloc::clear();
        guard
    }

    #[test]
    fn test_new_buffer() {
        let _g = init();
        let buf = Buffer::new();
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
        assert!(buf.capacity() >= alloc::DEFAULT_SIZE);
    }

    /// 票 4y9ns：`new_pooled` 取层块，Drop 归池后下一次取**复用同一分配**
    /// （读路径稳态零新鲜分配的直接证据）。
    #[test]
    fn test_pooled_buffer_is_reused_after_drop() {
        let _g = init();
        let mut first = Buffer::new_pooled(64 * 1024);
        assert_eq!(
            first.capacity(),
            64 * 1024,
            "64KB 请求落 64KB 精确档（k16um：不再向上吃 128KB）"
        );
        let addr = first.writable_bytes().as_ptr() as usize;
        drop(first);

        let mut second = Buffer::new_pooled(64 * 1024);
        assert_eq!(
            second.writable_bytes().as_ptr() as usize,
            addr,
            "同层块必须复用同一分配（池命中），而非新鲜分配"
        );
    }

    #[test]
    fn test_with_capacity() {
        let _g = init();
        let buf = Buffer::with_capacity(1024);
        assert!(buf.is_empty());
        assert!(buf.capacity() >= 1024);
    }

    #[test]
    fn test_from_bytes() {
        let buf = Buffer::from_bytes(BytesMut::from("hello"));
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.bytes(), b"hello");
    }

    /// #682（i27r5）：`from_bytes` 的外部块是非池所有权——即使容量恰等于
    /// 标准档，release 也不得入池（入池会污染分层、下游拿到不足额块）。
    #[test]
    fn test_from_bytes_not_returned_to_pool() {
        let _g = init();
        let mut buf = Buffer::from_bytes(BytesMut::with_capacity(alloc::DEFAULT_SIZE));
        assert_eq!(buf.write_from(b"x"), 1);
        let before = alloc::stats();
        buf.release();
        drop(buf);
        let after = alloc::stats();
        assert_eq!(after.shard_blocks, before.shard_blocks, "外部块不得入全局分片池");
        assert_eq!(after.tls_bytes, before.tls_bytes, "外部块不得入 TLS 缓存");
    }

    #[test]
    fn test_from_vec() {
        let buf = Buffer::from_vec(vec![1, 2, 3, 4, 5]);
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.bytes(), &[1, 2, 3, 4, 5]);
    }

    /// from_vec 假池污染回归（2026-10-17 us1 cdn 钉死实证）：Vec 接管的
    /// BytesMut 若标 Pooled，Drop 按 capacity 回池，小容量假块经 TLS_CACHE
    /// （LIFO）直达下一次 alloc——下游拿到不足额 buffer。Frozen 语义不回池。
    /// 修复前：drop 17B 假块 → alloc(2048) LIFO 弹出它 → 红；修复后绿。
    #[test]
    fn from_vec_does_not_pollute_pool() {
        {
            let buf = Buffer::from_vec(vec![7u8; 17]);
            assert_eq!(buf.bytes(), &[7u8; 17][..]);
        } // drop——修复前：17 容量假块入池顶
        let b = crate::alloc::alloc(2048);
        assert!(b.capacity() >= 2048, "pool returned undersized buffer: {}", b.capacity());
    }

    #[test]
    fn test_write_read() {
        let _g = init();
        let mut buf = Buffer::new();
        let written = buf.write_from(b"hello world");
        assert_eq!(written, 11);
        assert_eq!(buf.len(), 11);

        let mut dst = [0u8; 5];
        let read = buf.read_to(&mut dst);
        assert_eq!(read, 5);
        assert_eq!(&dst, b"hello");
        assert_eq!(buf.len(), 6);
        assert_eq!(buf.bytes(), b" world");
    }

    #[test]
    fn test_write_byte() {
        let _g = init();
        let mut buf = Buffer::new();
        assert!(buf.write_byte(0x41));
        assert!(buf.write_byte(0x42));
        assert_eq!(buf.len(), 2);
        assert_eq!(buf.bytes(), b"AB");
    }

    #[test]
    fn test_read_byte() {
        let buf = Buffer::from_bytes(BytesMut::from("ABC"));
        let mut buf = buf;
        assert_eq!(buf.read_byte(), Some(b'A'));
        assert_eq!(buf.read_byte(), Some(b'B'));
        assert_eq!(buf.read_byte(), Some(b'C'));
        assert_eq!(buf.read_byte(), None);
    }

    #[test]
    fn test_advance() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        buf.advance(2);
        assert_eq!(buf.bytes(), b"llo");
        assert_eq!(buf.len(), 3);
    }

    #[test]
    #[should_panic]
    fn test_advance_overflow() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hi"));
        buf.advance(10);
    }

    #[test]
    fn test_free_space() {
        let _g = init();
        let buf = Buffer::new();
        let cap = buf.capacity();
        assert_eq!(buf.free(), cap);
        drop(buf);
    }

    #[test]
    fn test_writable_bytes_and_advance_write() {
        let _g = init();
        let mut buf = Buffer::new();
        let writable = buf.writable_bytes();
        assert!(writable.len() >= alloc::DEFAULT_SIZE);

        // 模拟直接写入（未初始化视图：逐字节 write，不读）
        let data = b"direct";
        for (dst, src) in buf.writable_bytes().iter_mut().zip(data) {
            dst.write(*src);
        }
        buf.advance_write(data.len());
        assert_eq!(buf.len(), 6);
        assert_eq!(buf.bytes(), b"direct");
    }

    /// 零成本证据（票 gimpm）：可写视图 → 提交 → 原地 seal 循环不触发重分配。
    ///
    /// 分配地址/容量恒定即证明改造没有引入新的分配或扩容（重分配必然漂移起点）。
    #[test]
    fn writable_view_cycle_does_not_realloc() {
        let _g = init();
        let mut buf = Buffer::new_pooled(alloc::DEFAULT_SIZE);
        let addr = buf.writable_bytes().as_ptr() as usize;
        let cap = buf.capacity();
        for _ in 0..64 {
            buf.clear();
            for (dst, src) in buf.writable_bytes().iter_mut().take(1000).zip([0xABu8; 1000]) {
                dst.write(src);
            }
            buf.advance_write(1000);
            {
                let win = buf.seal_window(16).expect("尾部足够");
                for b in win.tag.iter_mut() {
                    b.write(0xCD);
                }
            }
            buf.advance_write(16);
            assert_eq!(buf.len(), 1016);
        }
        buf.clear();
        assert_eq!(buf.writable_bytes().as_ptr() as usize, addr, "可写视图起点漂移 = 发生重分配");
        assert_eq!(buf.capacity(), cap, "容量变化 = 发生重分配");
    }

    #[test]
    fn test_put() {
        let _g = init();
        let mut buf = Buffer::new();
        buf.put(Bytes::from("hello"));
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.bytes(), b"hello");
    }

    #[test]
    fn test_clear() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        assert_eq!(buf.len(), 5);
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn test_truncate() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello world"));
        buf.truncate(5);
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.bytes(), b"hello");
    }

    #[test]
    fn test_truncate_larger() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hi"));
        buf.truncate(100);
        assert_eq!(buf.len(), 2); // 不变
    }

    #[test]
    fn test_split_to() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello world"));
        let front = buf.split_to(5);
        assert_eq!(front.bytes(), b"hello");
        assert_eq!(buf.bytes(), b" world");
    }

    #[test]
    fn test_split_off() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello world"));
        let front = buf.split_off(5);
        assert_eq!(front.bytes(), b"hello");
        assert_eq!(buf.bytes(), b" world");
    }

    #[test]
    fn test_into_bytes() {
        let buf = Buffer::from_bytes(BytesMut::from("hello"));
        let bytes = buf.into_bytes();
        assert_eq!(&bytes[..], b"hello");
    }

    #[test]
    fn test_resize_shrink() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello world"));
        buf.resize(5);
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.bytes(), b"hello");
    }

    #[test]
    fn test_resize_grow() {
        let _g = init();
        let mut buf = Buffer::with_capacity(64);
        buf.write_from(b"hi");
        buf.resize(10);
        assert_eq!(buf.len(), 10);
        assert_eq!(&buf.bytes()[..2], b"hi");
        // 扩展部分应为零
        assert_eq!(&buf.bytes()[2..], &[0u8; 8]);
    }

    #[test]
    fn test_release() {
        let _g = init();
        let mut buf = Buffer::new();
        buf.write_from(b"data");
        buf.release();
        assert!(buf.is_released());
        assert!(buf.is_empty());
    }

    #[test]
    fn test_drop_auto_release() {
        let _g = init();
        {
            let mut buf = Buffer::new();
            buf.write_from(b"temporary");
        }
        // Drop 应该已将缓冲区归还池中
    }

    #[test]
    fn test_debug_format() {
        let buf = Buffer::from_bytes(BytesMut::from("test"));
        let debug = format!("{buf:?}");
        assert!(debug.contains("len: 4"));
        assert!(debug.contains("capacity"));
    }

    #[test]
    fn test_as_ref() {
        let buf = Buffer::from_bytes(BytesMut::from("hello"));
        assert_eq!(buf.as_ref(), b"hello");
    }

    #[test]
    fn test_as_mut() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        buf.as_mut()[0] = b'H';
        assert_eq!(buf.bytes(), b"Hello");
    }

    #[test]
    fn test_display() {
        let buf = Buffer::from_bytes(BytesMut::from("hello"));
        assert_eq!(format!("{buf}"), "hello");
    }

    #[test]
    fn test_default() {
        let _g = init();
        let buf = Buffer::default();
        assert!(buf.is_empty());
    }

    #[test]
    fn test_large_write() {
        let _g = init();
        let mut buf = Buffer::new();
        let data = vec![0xABu8; 7000];
        let written = buf.write_from(&data);
        assert_eq!(written, 7000);
        assert_eq!(buf.len(), 7000);
    }

    #[test]
    fn test_write_full_buffer() {
        let _g = init();
        let mut buf = Buffer::with_capacity(8);
        let written = buf.write_from(b"12345678");
        assert_eq!(written, 8);
        // 再写应该失败（0 字节）
        let written2 = buf.write_from(b"9");
        assert_eq!(written2, 0);
    }

    #[test]
    fn test_write_byte_full() {
        let _g = init();
        let mut buf = Buffer::with_capacity(2);
        assert!(buf.write_byte(1));
        assert!(buf.write_byte(2));
        assert!(!buf.write_byte(3)); // 满了
    }

    #[test]
    fn test_read_to_partial() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        let mut dst = [0u8; 3];
        let n = buf.read_to(&mut dst);
        assert_eq!(n, 3);
        assert_eq!(&dst, b"hel");
        assert_eq!(buf.bytes(), b"lo");
    }

    #[test]
    fn test_read_to_dst_larger() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hi"));
        let mut dst = [0u8; 10];
        let n = buf.read_to(&mut dst);
        assert_eq!(n, 2);
        assert_eq!(&dst[..2], b"hi");
    }

    #[test]
    fn test_udp_field_default_none() {
        let buf = Buffer::new();
        assert!(buf.udp().is_none());
    }

    #[test]
    fn test_udp_set_and_get() {
        let mut buf = Buffer::new();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8080));
        buf.set_udp(Some(addr.into()));
        assert_eq!(buf.udp(), Some(&UdpTarget::Ip(addr)));
    }

    #[test]
    fn test_udp_cleared_on_clear() {
        let mut buf = Buffer::new();
        buf.set_udp(Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9090)).into()));
        buf.clear();
        assert!(buf.udp().is_none());
    }

    #[test]
    fn test_udp_cleared_on_release() {
        let _g = init();
        let mut buf = Buffer::new();
        buf.set_udp(Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9090)).into()));
        buf.release();
        assert!(buf.udp().is_none());
    }

    #[test]
    fn test_udp_not_carried_to_split() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello world"));
        buf.set_udp(Some(std::net::SocketAddr::from(([192, 168, 1, 1], 53)).into()));
        let front = buf.split_to(5);
        // Split buffer 不继承 udp（新 Buffer 从 split 产生，语义上属于不同的数据包）
        assert!(front.udp().is_none());
    }

    #[test]
    fn test_set_byte_basic() {
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        buf.set_byte(0, b'H');
        buf.set_byte(4, b'X');
        assert_eq!(buf.bytes(), b"HellX");
    }

    #[test]
    fn test_byte_basic() {
        let buf = Buffer::from_bytes(BytesMut::from("hello"));
        assert_eq!(buf.byte(0), b'h');
        assert_eq!(buf.byte(1), b'e');
        assert_eq!(buf.byte(4), b'o');
    }

    #[test]
    fn test_byte_after_advance() {
        // Byte 索引是相对于未读数据起始位置的全局 index。
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        buf.advance(2);
        assert_eq!(buf.byte(0), b'l');
        assert_eq!(buf.byte(2), b'o');
    }

    #[test]
    fn test_set_byte_after_advance() {
        // advance(2) 后未读数据为 "llo"（len=3），set_byte(0,'L') → "Llo"。
        let mut buf = Buffer::from_bytes(BytesMut::from("hello"));
        buf.advance(2);
        buf.set_byte(0, b'L');
        assert_eq!(buf.bytes(), b"Llo");
        assert_eq!(buf.byte(2), b'o');
    }

    // ========== from_bytes_frozen（P1 零拷贝入口） ==========

    #[test]
    fn test_frozen_basics() {
        let data = Bytes::from_static(b"hello frozen");
        let len = data.len();
        let buf = Buffer::from_bytes_frozen(data);
        assert_eq!(buf.len(), len);
        assert_eq!(buf.bytes(), b"hello frozen");
        assert_eq!(buf.as_ref(), b"hello frozen");
        assert!(buf.capacity() >= len);
        // Frozen 无可写空间：free 恒 0，写不进去（与池化满缓冲行为一致）
        assert_eq!(buf.free(), 0);
    }

    #[test]
    fn test_frozen_advance_and_read() {
        let mut buf = Buffer::from_bytes_frozen(Bytes::from_static(b"abcdef"));
        buf.advance(2);
        assert_eq!(buf.bytes(), b"cdef");
        let mut dst = [0u8; 2];
        assert_eq!(buf.read_to(&mut dst), 2);
        assert_eq!(&dst, b"cd");
        assert_eq!(buf.bytes(), b"ef");
    }

    #[test]
    fn test_frozen_release_not_pooled() {
        let _g = init();
        let mut buf = Buffer::from_bytes_frozen(Bytes::from_static(b"temp"));
        assert!(!buf.is_released());
        buf.release();
        assert!(buf.is_released());
        // release 后写入仍安全（转出池化空缓冲语义由 clear 同款路径承接）
    }

    #[test]
    fn test_frozen_cow_write_unique_is_cheap() {
        // 唯一引用：try_into_mut 零拷贝转正
        let mut buf = Buffer::from_bytes_frozen(Bytes::from(b"hello".to_vec()));
        buf.put(Bytes::from_static(b"!"));
        assert_eq!(buf.bytes(), b"hello!");
    }

    #[test]
    fn test_frozen_cow_write_shared() {
        // 共享引用（姊妹份存活）：COW 真实拷贝，内容正确、互不可见
        let shared = Bytes::from(b"hello".to_vec());
        let sister = shared.clone();
        let mut buf = Buffer::from_bytes_frozen(shared);
        buf.set_byte(0, b'H');
        assert_eq!(buf.bytes(), b"Hello");
        assert_eq!(&sister[..], b"hello");
    }

    #[test]
    fn test_frozen_split_to() {
        let buf = Buffer::from_bytes_frozen(Bytes::from_static(b"hello world"));
        let mut it = buf;
        let front = it.split_to(5);
        assert_eq!(front.bytes(), b"hello");
        assert_eq!(it.bytes(), b" world");
        let tail = it.split_to(1);
        assert_eq!(tail.bytes(), b" ");
        assert_eq!(it.bytes(), b"world");
    }

    #[test]
    fn test_frozen_into_bytes_zero_copy() {
        let mut buf = Buffer::from_bytes_frozen(Bytes::from(b"abcdef".to_vec()));
        buf.advance(2);
        let bytes = buf.into_bytes();
        assert_eq!(&bytes[..], b"cdef");
    }

    #[test]
    fn test_pooled_split_to_after_partial_read() {
        // 回归守卫：已读前缀（start>0）存在时 split_to 的余量游标必须正确。
        let mut buf = Buffer::from_bytes(BytesMut::from(&b"0123456789"[..]));
        buf.advance(2); // 未读 "23456789"
        let front = buf.split_to(2); // front = "23"
        assert_eq!(front.bytes(), b"23");
        assert_eq!(buf.bytes(), b"456789");
        let rest = buf.split_off(buf.len()); // 余量整体摘出
        assert_eq!(rest.bytes(), b"456789");
        assert!(buf.is_empty());
    }

    #[test]
    fn test_frozen_clear_transitions_to_pooled() {
        let _g = init();
        let mut buf = Buffer::from_bytes_frozen(Bytes::from_static(b"gone"));
        buf.clear();
        assert!(buf.is_empty());
        // clear 后转池化：可继续写
        assert_eq!(buf.write_from(b"new"), 3);
        assert_eq!(buf.bytes(), b"new");
    }
}
