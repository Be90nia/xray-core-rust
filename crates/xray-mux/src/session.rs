//! Mux 会话管理
//!
//! 对应 Go 版本 `common/mux/session.go`，实现 Mux 多路复用的会话生命周期管理。
//!
//! # 核心组件
//!
//! - `TransferType`：传输类型（流式/包式）
//! - `Session`：单个 Mux 会话
//! - `SessionManager`：会话管理器
//! - `XUDP`：UDP 会话扩展
//! - `XUDPManager`：UDP 会话管理器

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex as SyncMutex;
use skeleton_infra::fx::Spawned;
use tokio::sync::{Mutex, RwLock, oneshot, watch};
use tracing::{debug, warn};
use xray_buf::{io::Writer as _, reader::BufferedReader, writer::BufferedWriter};
use xray_frame::scope::ComponentScope;

// ========== 传输类型 ==========

/// 传输类型。
///
/// 对应 Go 版本 `protocol.TransferType`，区分流式和包式传输。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TransferType {
    /// 流式传输（TCP）。
    Stream = 0,
    /// 包式传输（UDP）。
    Packet = 1,
}

impl TransferType {
    /// 从字节值解析传输类型。
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Stream),
            1 => Some(Self::Packet),
            _ => None,
        }
    }

    /// 转换为字节值。
    #[must_use]
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

// ========== 客户端策略 ==========

/// 客户端策略。
///
/// 对应 Go 版本 `ClientStrategy`，控制会话分配的限制条件。
#[derive(Debug, Clone, Default)]
pub struct ClientStrategy {
    /// 最大并发会话数（0 表示无限制）。
    pub max_concurrency: u32,
    /// 最大连接数（0 表示无限制）。
    pub max_connection: u32,
}

// ========== XUDP 状态 ==========

/// XUDP 会话状态。
///
/// 对应 Go 版本的常量定义：`Initializing`, `Active`, `Expiring`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum XudpStatus {
    /// 初始化中。
    Initializing = 0,
    /// 活跃状态。
    Active = 1,
    /// 过期中（等待清理）。
    Expiring = 2,
}

/// 会话注册身份（GH #139）。
///
/// 独立于 wire u16 的单调代际号：wire 帧只带 u16，同一 ID 可能先后承载
/// 不同注册（Carrier 命名空间边界 / 预留回滚后重排）。关闭按
/// `(wire id, RegistrationToken)` 精确校验，旧注册的迟到 close 不得摘除
/// 新注册；`0` = 未入册（`Session::new` 直建的会话）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegistrationToken(u64);

impl RegistrationToken {
    /// 未注册占位身份。
    pub(crate) const UNREGISTERED: Self = Self(0);

    /// 测试面代际号构造（生产由 [`SessionManager`] 发号）：调度键唯一性测试
    /// 需要在同一 wire id 上构造两代身份（GH #140 残余 3）。
    #[cfg(test)]
    pub(crate) const fn for_test(generation: u64) -> Self {
        Self(generation)
    }
}

// ========== 错误类型 ==========

/// 会话终结失败（GH #140 错误传播观测面）。
///
/// 区分「目的地下游 writer 失败（会话局部）」「carrier 帧写失败（共享写端）」
/// 与「End 帧写失败」。只本地记录，不进 wire 协议。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFailure {
    /// 会话下游目标 writer 写失败（WriteError，会话级，不毒化 Carrier）。
    DestinationWrite(String),
    /// carrier 帧写失败（共享写端拒绝/毒化/关闭）。
    CarrierWrite(String),
    /// End 帧写失败（本地终结回执失败，不得静默忽略）。
    EndWrite(String),
    /// 输入读失败。
    Read(String),
}

/// 会话管理错误。
#[derive(thiserror::Error, Debug, Clone, PartialEq)]
pub enum SessionError {
    /// 会话已关闭。
    #[error("session is closed")]
    SessionClosed,
    /// 会话管理器已关闭。
    #[error("session manager is closed")]
    ManagerClosed,
    /// 会话不存在。
    #[error("session not found: {0}")]
    SessionNotFound(u16),
    /// 达到最大并发限制。
    #[error("max concurrency limit reached: {0}")]
    MaxConcurrencyReached(u32),
    /// 达到最大连接限制。
    #[error("max connection limit reached: {0}")]
    MaxConnectionReached(u32),
}

// ========== SessionManager 共享状态 ==========

/// 会话管理器内部状态（RwLock 保护）。
struct SessionManagerInner {
    /// 会话映射表（= Active 会话，可被 Keep/End 路由）。
    sessions: HashMap<u16, Arc<Session>>,
    /// Carrier 生命周期内**用过的** 16-bit wire ID（GH #128），会话关闭后不归还。
    ///
    /// wire 帧只带 u16，没有代际号：一旦本侧（或对端 New）用过某个 ID，对端
    /// 可能仍有该 ID 的迟到 End 在途。ID 归还后再分配给新会话，迟到 End 会把
    /// 新会话关掉，且协议层无法区分。故 ID 一经使用即占用到本 Carrier 销毁
    /// （`close*` 清空）为止；耗尽即 fail-visible 拒新会话，绝不回绕复用。
    used_ids: HashSet<u16>,
    /// 预留（Provisional）注册：wire ID → 注册身份。`get` 不查此表，
    /// 故装配中的会话对 Keep/End 不可见（GH #139）。
    provisional: HashMap<u16, RegistrationToken>,
    /// 计数器（已分配的会话总数，包括已关闭的）。
    count: u16,
    /// 是否已关闭。
    closed: bool,
}

/// 会话管理器共享状态。
///
/// 将 SessionManager 的核心状态提取为共享结构，
/// 使 Session 可以持有弱引用并在关闭时回调 parent。
pub(crate) struct SessionManagerShared {
    /// 内部状态（RwLock 保护）。
    inner: RwLock<SessionManagerInner>,
    /// 计数器（原子操作，用于快速读取）。
    count: AtomicU16,
    /// 注册身份发号器（每次入册递增，独立于 wire u16）。
    next_registration: AtomicU64,
    /// 活跃会话数镜像（`inner.sessions.len()` 的原子副本，锁内同点维护，
    /// 供 `is_full` 等同步路径无锁读取——Go `sm.Size()` 语义）。
    size: AtomicUsize,
    /// 关闭标志。
    closed_flag: AtomicBool,
}

// ========== 弱引用类型别名 ==========

type WeakSession = Weak<Session>;

// ========== Session ==========

/// Mux 会话。
///
/// 对应 Go 版本 `Session`，表示 Mux 连接中的一个客户端连接。
///
/// # 生命周期
///
/// 1. 由 `SessionManager::allocate` 创建
/// 2. 可通过 `set_input`/`set_output` 绑定 I/O
/// 3. 关闭时触发 `done` 信号，自动从管理器移除
/// 4. 若有 XUDP 扩展，关闭后进入 Expiring 状态等待清理
pub struct Session {
    /// 会话 ID。
    id: u16,
    /// 注册身份（入册时由 [`SessionManager`] 分配）。
    registration: RegistrationToken,
    /// 传输类型。
    transfer_type: TransferType,
    /// 关闭标志（原子操作，用于无锁快速检查）。
    closed_flag: Arc<AtomicBool>,
    /// 关闭信号发送端（发送 true 表示已关闭）。
    done_tx: watch::Sender<bool>,
    /// 关闭信号接收端（可克隆分发给等待者）。
    done_rx: watch::Receiver<bool>,
    /// 输入读取器（BufferedReader 支持中断）。
    input: Mutex<Option<BufferedReader>>,
    /// 输出写入器（BufferedWriter 支持刷新/关闭）。
    output: Mutex<Option<BufferedWriter>>,
    /// 父管理器的弱引用（关闭时回调移除）。
    parent: Weak<SessionManagerShared>,
    /// XUDP 扩展及其注册表（可选；close 时向注册表发布 Active→Expiring）。
    xudp: Mutex<Option<XudpAttach>>,
    /// 输出泵静默点（GH #119）：泵任务结束（发送端 Drop，含 panic）即唤醒等待者。
    output_pump_done: Mutex<Option<oneshot::Receiver<()>>>,
    /// 上行字节数（客户端→服务端方向）。
    uplink_bytes: AtomicU64,
    /// 下行字节数（服务端→客户端方向）。
    downlink_bytes: AtomicU64,
    /// 首个终结失败（GH #140）：只记录、不覆盖已有主因。
    failure: SyncMutex<Option<SessionFailure>>,
}

impl Session {
    /// 创建新会话。
    ///
    /// 对应 Go 版本 `Session` 的初始化。
    /// 通过 `SessionManager::allocate` 调用，不应直接构造。
    pub(crate) fn new(id: u16, transfer_type: TransferType) -> Self {
        let (done_tx, done_rx) = watch::channel(false);
        Self {
            id,
            registration: RegistrationToken::UNREGISTERED,
            transfer_type,
            closed_flag: Arc::new(AtomicBool::new(false)),
            done_tx,
            done_rx,
            input: Mutex::new(None),
            output: Mutex::new(None),
            parent: Weak::new(),
            xudp: Mutex::new(None),
            output_pump_done: Mutex::new(None),
            uplink_bytes: AtomicU64::new(0),
            downlink_bytes: AtomicU64::new(0),
            failure: SyncMutex::new(None),
        }
    }

    /// 获取会话 ID。
    #[must_use]
    pub fn id(&self) -> u16 {
        self.id
    }

    /// 获取传输类型。
    #[must_use]
    pub fn transfer_type(&self) -> TransferType {
        self.transfer_type
    }

    /// 获取注册身份（`UNREGISTERED` = 尚未入册）。
    #[must_use]
    pub fn registration_token(&self) -> RegistrationToken {
        self.registration
    }

    /// 入册时由管理器写入注册身份（Arc 共享前调用）。
    pub(crate) fn set_registration(&mut self, token: RegistrationToken) {
        self.registration = token;
    }

    /// 检查会话是否已关闭。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    /// 获取关闭标志的 Arc（用于外部等待）。
    #[must_use]
    pub fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closed_flag)
    }

    /// 记录终结失败（GH #140）：保留首个主因，不静默丢错误。
    pub(crate) fn record_failure(&self, failure: SessionFailure) {
        let mut slot = self.failure.lock();
        if slot.is_none() {
            *slot = Some(failure);
        }
    }

    /// 读取已记录的终结失败（无失败 = `None`）。
    #[must_use]
    pub fn failure(&self) -> Option<SessionFailure> {
        self.failure.lock().clone()
    }

    /// 获取 done 信号接收端的克隆（用于等待关闭）。
    ///
    /// 对应 Go 版本通过 `done.Wait()` 等待会话关闭。
    pub fn done_receiver(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    /// 登记输出泵静默点（GH #119）：泵任务结束即 Drop 发送端，等待者被唤醒。
    pub(crate) async fn set_output_pump_done(&self, done: oneshot::Receiver<()>) {
        *self.output_pump_done.lock().await = Some(done);
    }

    /// 等待输出泵退出（GH #119）。未登记泵（如测试直建会话）立即返回。
    pub async fn wait_output_pump_done(&self) {
        let done = self.output_pump_done.lock().await.take();
        if let Some(done) = done {
            // 发送端 Drop = 泵已退出（正常结束与 panic 都算）；取消态无需区分。
            let _ = done.await;
        }
    }

    /// 设置父管理器弱引用。
    pub(crate) fn set_parent(&mut self, parent: Weak<SessionManagerShared>) {
        self.parent = parent;
    }

    /// 设置输入读取器。
    ///
    /// 对应 Go 版本 `Session.input` 的赋值。
    ///
    /// 会话已关闭时拒绝安装并**原样交还** reader（GH #70）：`close` 先置关闭
    /// 标志再走过 I/O 槽，晚到的安装不再有清理者，必须由调用方回收。
    pub async fn set_input(&self, reader: BufferedReader) -> Result<(), BufferedReader> {
        let mut guard = self.input.lock().await;
        if self.is_closed() {
            return Err(reader);
        }
        *guard = Some(reader);
        Ok(())
    }

    /// 设置输出写入器。
    ///
    /// 对应 Go 版本 `Session.output` 的赋值。
    ///
    /// 会话已关闭时拒绝安装并原样交还 writer（GH #70，见 [`Self::set_input`]）。
    pub async fn set_output(&self, writer: BufferedWriter) -> Result<(), BufferedWriter> {
        let mut guard = self.output.lock().await;
        if self.is_closed() {
            return Err(writer);
        }
        *guard = Some(writer);
        Ok(())
    }

    /// 获取输入读取器的互斥锁守护。
    ///
    /// 用于需要直接操作 BufferedReader 的场景（如 read_multi_buffer）。
    pub async fn input(&self) -> tokio::sync::MutexGuard<'_, Option<BufferedReader>> {
        self.input.lock().await
    }

    /// 获取输出写入器的互斥锁守护。
    ///
    /// 用于需要直接操作 BufferedWriter 的场景（如 write_multi_buffer）。
    pub async fn output(&self) -> tokio::sync::MutexGuard<'_, Option<BufferedWriter>> {
        self.output.lock().await
    }

    /// 关闭会话。
    ///
    /// 对应 Go 版本 `Session.Close(locked bool)`。
    ///
    /// # 逻辑
    ///
    /// 1. 设置关闭标志，发送 done 信号
    /// 2. 若无 XUDP：中断 input，关闭 output
    /// 3. 若有 XUDP 且状态为 Active：转为 Expiring，设置 60 秒过期
    /// 4. 从父管理器移除自身
    ///
    /// 返回 `true` 表示本次调用实际关闭了会话，`false` 表示会话已关闭。
    // 本 fn 内 1 处 Instant::now（XUDP Active→Expiring 60s 过期锚点）：
    // 赋值表达式语句位挂属性在本工具链 E0658（无 stmt_expr_attributes），故挂 fn 位。
    #[allow(
        clippy::disallowed_methods,
        reason = "XUDP 过期锚点取时（1 处）；Clock 端口注入待 bd 39hko"
    )]
    pub async fn close(&self) -> bool {
        if self.closed_flag.swap(true, Ordering::AcqRel) {
            return false;
        }

        // 发送 done 信号
        let _ = self.done_tx.send(true);

        let has_xudp = {
            // PM-13：xudp 锁只罩状态判定/迁移，不跨下方 input/output 锁与 inner 写锁
            // （旧写法 else 路径的 guard 一直活到函数尾，跨 parent.inner.write().await）。
            let mut xudp_guard = self.xudp.lock().await;
            match xudp_guard.as_mut() {
                None => false,
                Some(attach) => {
                    // 有 XUDP：Active 状态转为 Expiring，设置 60 秒过期
                    if attach.xudp.status == XudpStatus::Active {
                        attach.xudp.status = XudpStatus::Expiring;
                        attach.xudp.expire = Instant::now() + Duration::from_secs(60);
                        // GH #61：注册表存的是独立 clone，必须显式发布；代际
                        // 守卫保证旧会话改不到新认领的条目。
                        attach.manager.expire(&attach.xudp);
                        debug!("XUDP put: {:?}", attach.xudp.global_id);
                    }
                    true
                },
            }
        };

        if !has_xudp {
            // 无 XUDP：中断输入，关闭输出
            if let Some(reader) = &mut *self.input.lock().await {
                reader.interrupt();
                reader.close();
            }
            // PM-13：output 锁不跨 flush——take 出所有权落盘再原样归还（落盘后
            // 槽内状态与旧实现一致：Some(已 shutdown 的 writer)）。持锁 flush 在
            // carrier 停滞时会让 close 与 SessionManager 摘除链相互卡死。
            if let Some(mut writer) = { self.output.lock().await.take() } {
                let _ = writer.flush().await;
                // Go Session.Close：common.Close(s.output)——pipe 关闭让 app
                // 下行读端收 EOF；只 flush 不关会让 dispatcher 下行 bridge 永久
                // 悬挂（bd txhn：carrier 死后 8 流 87s 零字节冻结）。
                writer.shutdown();
                *self.output.lock().await = Some(writer);
            }
        }

        // 从父管理器摘除（GH #139）：按 (wire id, RegistrationToken) 精确校验，
        // 旧注册的迟到 close 不得摘掉同 u16 的新注册；尚未发布的预留在此撤销，
        // 不留僵尸 Provisional 条目。
        if let Some(shared) = self.parent.upgrade() {
            let mut inner = shared.inner.write().await;
            if !inner.closed {
                let token = self.registration;
                if inner.sessions.get(&self.id).is_some_and(|s| s.registration_token() == token) {
                    inner.sessions.remove(&self.id);
                    shared.size.fetch_sub(1, Ordering::Release);
                }
                if inner.provisional.get(&self.id) == Some(&token) {
                    inner.provisional.remove(&self.id);
                }
            }
        }

        true
    }

    /// 设置 XUDP 扩展及其所属注册表。
    ///
    /// `manager` 必须是装配该条目的注册表：`Session::close` 用它把
    /// Active→Expiring 发布回注册表（GH #61）。
    pub async fn set_xudp(&self, xudp: XUDP, manager: Arc<XUDPManager>) {
        let mut guard = self.xudp.lock().await;
        *guard = Some(XudpAttach { xudp, manager });
    }

    /// 获取 XUDP 扩展。
    pub async fn xudp(&self) -> Option<XUDP> {
        let guard = self.xudp.lock().await;
        guard.as_ref().map(|attach| attach.xudp.clone())
    }

    // ========== 流量统计 ==========

    /// 增加上行字节数。
    pub fn add_uplink_bytes(&self, n: u64) {
        self.uplink_bytes.fetch_add(n, Ordering::Relaxed);
    }

    /// 增加下行字节数。
    pub fn add_downlink_bytes(&self, n: u64) {
        self.downlink_bytes.fetch_add(n, Ordering::Relaxed);
    }

    /// 获取上行字节数。
    #[must_use]
    pub fn uplink_bytes(&self) -> u64 {
        self.uplink_bytes.load(Ordering::Relaxed)
    }

    /// 获取下行字节数。
    #[must_use]
    pub fn downlink_bytes(&self) -> u64 {
        self.downlink_bytes.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("transfer_type", &self.transfer_type)
            .field("closed", &self.is_closed())
            .finish()
    }
}

// ========== XUDP ==========

/// XUDP 会话扩展。
///
/// 对应 Go 版本 `XUDP`，用于 UDP 会话的源追踪和过期管理。
#[derive(Debug, Clone)]
pub struct XUDP {
    /// 全局 ID（8 字节）。
    pub global_id: [u8; 8],
    /// 状态。
    pub status: XudpStatus,
    /// 过期时间。
    pub expire: Instant,
    /// 关联的会话（弱引用避免循环引用）。
    mux: Option<WeakSession>,
    /// 领取代际号（registry claim epoch；0 = 未经 [`XUDPManager::claim`] 的条目）。
    ///
    /// GH #56/#61：提交与 Active→Expiring 发布都按代际校验，旧代际的会话
    /// 不得改写在位的新条目。
    generation: u64,
}

impl XUDP {
    /// 创建新的 XUDP 扩展。
    #[must_use]
    #[allow(
        clippy::disallowed_methods,
        reason = "XUDP 创建时刻 = 过期锚点（结构体尾表达式，属性挂 fn 位）；Clock 注入待 bd 39hko"
    )]
    pub fn new(global_id: [u8; 8]) -> Self {
        Self {
            global_id,
            status: XudpStatus::Initializing,
            expire: Instant::now(),
            mux: None,
            generation: 0,
        }
    }

    /// 设置关联会话。
    pub fn set_mux(&mut self, session: &Arc<Session>) {
        self.mux = Some(Arc::downgrade(session));
    }

    /// 借出关联会话的弱引用（kgjo：hit 复用路径升级旧 session）。
    #[must_use]
    pub fn mux(&self) -> Option<&WeakSession> {
        self.mux.as_ref()
    }

    /// 中断关联会话的输入，关闭输出。
    ///
    /// 对应 Go 版本 `XUDP.Interrupt()`，调用 mux.input.Interrupt()
    /// 和 mux.output.Close()。
    pub async fn interrupt(&self) {
        if let Some(ref weak) = self.mux {
            if let Some(session) = weak.upgrade() {
                // 中断输入
                if let Some(ref mut reader) = *session.input.lock().await {
                    reader.interrupt();
                }
                // 关闭输出
                // PM-13：output 锁不跨 flush——take 出所有权落盘再原样归还（同
                // Session::close 的修法）。持锁 flush 会与该会话的写路径（worker/
                // client 持 output 锁 write）互卡在 carrier 写上；落盘窗口内并发
                // 写看到 None 直接跳过 = 写入已关闭会话失败的同义（Go Interrupt 后
                // output.Close 同样拒新写）。
                if let Some(mut writer) = { session.output.lock().await.take() } {
                    let _ = writer.flush().await;
                    // Go XUDP.Interrupt：common.Close(x.Mux.output)。过期清理只
                    // flush 不关时，等下行 EOF 的任务（dispatcher 桥）永不苏醒。
                    writer.shutdown();
                    *session.output.lock().await = Some(writer);
                }
            }
        }
    }
}

/// 会话持有的 XUDP 绑定：扩展状态 + 装配它的注册表。
///
/// 注册表条目与会话内快照是两份 clone（同 Go 的共享指针语义不同），
/// `Session::close` 经 `manager` 把 Active→Expiring 发布回去（GH #61）。
struct XudpAttach {
    xudp: XUDP,
    manager: Arc<XUDPManager>,
}

// ========== SessionManager ==========

/// 从 `start` 起找一个**从未用过**的会话 ID（最多试探 `used.len() + 1` 个位置）。
///
/// Go `SessionManager.Allocate` 用 `m.sessions[s.ID] = s` 直接覆盖同名条目；Rust
/// 侧不覆盖（覆盖会顶掉仍在位的会话，旧会话 close 时 `remove(id)` 又摘掉新条目
/// ⇒ size 漂移 + 两条连接串流，bd gg862），改为顺延到空位。判据取
/// [`SessionManagerInner::used_ids`]（Carrier 生命周期）而非在位的 `sessions`
/// 表：已关闭会话的 ID 仍在 `used_ids` 里，不会因表被摘空而重新可分配
/// （GH #128 迟到 End 误杀新会话）。u16 空间只有 65536 个 ID，全被用过时返回
/// `None`（调用方 fail-visible 拒新会话）。
fn next_unused_session_id(used: &HashSet<u16>, start: u16) -> Option<u16> {
    let mut id = start;
    for _ in 0..=used.len() {
        if !used.contains(&id) {
            return Some(id);
        }
        id = id.wrapping_add(1);
    }
    None
}

/// 会话管理器。
///
/// 对应 Go 版本 `SessionManager`，管理所有 Mux 会话的生命周期。
///
/// # 线程安全
///
/// - `shared.inner` 通过 RwLock 保护会话映射表
/// - `shared.count` 和 `shared.closed_flag` 使用原子操作实现无锁快速读取
/// - Session 关闭时通过弱引用回调自动从管理器移除
pub struct SessionManager {
    /// 共享状态（Arc 允许 Session 持有弱引用）。
    shared: Arc<SessionManagerShared>,
}

impl SessionManager {
    /// 创建新的会话管理器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            shared: Arc::new(SessionManagerShared {
                inner: RwLock::new(SessionManagerInner {
                    sessions: HashMap::with_capacity(16),
                    used_ids: HashSet::new(),
                    provisional: HashMap::new(),
                    count: 0,
                    closed: false,
                }),
                count: AtomicU16::new(0),
                next_registration: AtomicU64::new(0),
                size: AtomicUsize::new(0),
                closed_flag: AtomicBool::new(false),
            }),
        }
    }

    /// 检查管理器是否已关闭。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.closed_flag.load(Ordering::Acquire)
    }

    /// 获取当前活跃会话数（无锁原子读，Go `Size()` 等价）。
    pub async fn size(&self) -> usize {
        self.active_count()
    }

    /// 当前活跃会话数（同步无锁）。
    ///
    /// 对应 Go `SessionManager.Size()`（session.go:40-45）=`len(sessions)`。
    /// 与累计 [`Self::count`] 的区分是 bd 4uuo 修复核心：`is_full` 必须
    /// 用活跃数，累计数会让 worker 提前饱和退化为逐连接拨号。
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.shared.size.load(Ordering::Acquire)
    }

    /// 获取已分配的会话总数（包括已关闭的）。
    #[must_use]
    pub fn count(&self) -> u16 {
        self.shared.count.load(Ordering::Acquire)
    }

    /// 测试专用：把累计计数拨到 `count`，用于复现 u16 回绕/耗尽路径。
    #[cfg(test)]
    pub(crate) async fn force_count(&self, count: u16) {
        self.shared.inner.write().await.count = count;
    }

    /// 分配新会话。
    ///
    /// 对应 Go 版本 `SessionManager.Allocate(ClientStrategy)`。
    ///
    /// 根据 `strategy` 的限制条件分配新会话：
    /// - 若管理器已关闭，返回 `None`
    /// - 若当前并发数超过 `max_concurrency`，返回 `None`
    /// - 若累计连接数超过 `max_connection`，返回 `None`
    ///
    /// 新会话自动添加到管理器，ID 递增分配（u16 回绕；回绕到的 ID 已被本 Carrier
    /// 用过时顺延到下一个未用过的位；全 65536 个 ID 都用过则 `warn!` + `None`）。
    pub async fn allocate(&self, strategy: &ClientStrategy) -> Option<Arc<Session>> {
        let mut inner = self.shared.inner.write().await;

        if inner.closed {
            return None;
        }

        let max_concurrency = strategy.max_concurrency as usize;
        if max_concurrency > 0 && inner.sessions.len() >= max_concurrency {
            return None;
        }

        let max_connection = strategy.max_connection as u16;
        if max_connection > 0 && inner.count >= max_connection {
            return None;
        }

        // Go session.go:65 `m.count++`（uint16 回绕复用）：旧版 `saturating_add`
        // 饱和在 65535 ⇒ 第 65536 次分配起恒取同一 ID，insert 顶掉仍在位的会话、
        // 旧会话 close 又摘掉新条目（bd gg862 / 08wkx-b）。回绕到的 ID 已被本
        // Carrier 用过（含已关闭会话的）时顺延——归还即等于允许迟到 End 误杀
        // 复用该 ID 的新会话（GH #128）。
        inner.count = inner.count.wrapping_add(1);
        self.shared.count.store(inner.count, Ordering::Release);
        // 耗尽不退让：命名空间只随 Carrier 销毁重置（GH #128 设计规则 6）——
        // 回绕复用等于把迟到 End 交给新会话；恢复靠 worker 轮换/空闲关闸换新 Carrier。
        let Some(id) = next_unused_session_id(&inner.used_ids, inner.count) else {
            warn!(
                "mux wire session id space exhausted (all 65536 ids used on this carrier), \
                 refusing new session"
            );
            return None;
        };
        inner.used_ids.insert(id);

        let mut session = Session::new(id, TransferType::Stream);
        session.set_registration(self.next_registration_token());
        session.set_parent(Arc::downgrade(&self.shared));
        let session = Arc::new(session);
        if inner.sessions.insert(session.id, Arc::clone(&session)).is_none() {
            self.shared.size.fetch_add(1, Ordering::Release);
        }
        Some(session)
    }

    /// 分配注册身份（独立于 wire u16 的单调代际号）。
    fn next_registration_token(&self) -> RegistrationToken {
        RegistrationToken(self.shared.next_registration.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// 预留一次会话注册（Provisional）：原子占用 wire ID + 分配注册身份。
    ///
    /// 事务前半（GH #139）：会话此时**不可被 Keep/End 路由**（[`Self::get`] 只查
    /// Ready 表），等 [`Self::publish_ready`] 发布。失败（管理器已关闭 / wire ID
    /// 本 Carrier 已用过，GH #128）把会话**原样交还**，由调用方回收持有的 I/O。
    pub async fn reserve(&self, session: Session) -> Result<Arc<Session>, Session> {
        let mut inner = self.shared.inner.write().await;
        self.reserve_locked(&mut inner, session).map_err(|failed| *failed)
    }

    /// `Err` 用 `Box<Session>`：`Session` 体大，避免 clippy `result_large_err`；
    /// 失败路径（管理器已关/ID 已用）不常走，多一次装箱可接受。
    fn reserve_locked(
        &self,
        inner: &mut SessionManagerInner,
        mut session: Session,
    ) -> Result<Arc<Session>, Box<Session>> {
        if inner.closed {
            return Err(Box::new(session));
        }

        // GH #128：本 Carrier 用过的 wire ID 一律不收编——替换在位条目会让旧
        // 会话的迟到 End 命中新条目（`handle_status_end` 只按 u16 路由），
        // 摘掉在职会话还让 size 漂移。对端 New 撞上已用 ID = 协议冲突，拒收。
        if !inner.used_ids.insert(session.id()) {
            warn!(
                session = session.id(),
                "duplicate mux wire session id (already used on this carrier), refusing New"
            );
            return Err(Box::new(session));
        }

        // Go session.go:85 `m.count++`：uint16 回绕（非饱和，bd gg862）。服务端
        // 会话 ID 取自对端 New 帧，count 仅作分配计数/空闲判据，故不参与 ID 生成。
        inner.count = inner.count.wrapping_add(1);
        self.shared.count.store(inner.count, Ordering::Release);

        session.set_registration(self.next_registration_token());
        session.set_parent(Arc::downgrade(&self.shared));
        inner.provisional.insert(session.id(), session.registration_token());
        Ok(Arc::new(session))
    }

    /// 发布预留注册（Provisional → Ready）：此后 Keep/End 才可路由到该会话。
    ///
    /// 仅在预留身份与会话一致时发布（重复调用是 no-op）；管理器已关闭则放弃，
    /// 由调用方关闭会话撤销预留。
    pub async fn publish_ready(&self, session: &Arc<Session>) -> bool {
        let mut inner = self.shared.inner.write().await;
        self.publish_ready_locked(&mut inner, session)
    }

    fn publish_ready_locked(
        &self,
        inner: &mut SessionManagerInner,
        session: &Arc<Session>,
    ) -> bool {
        if inner.closed {
            return false;
        }
        let token = session.registration_token();
        if inner.provisional.get(&session.id()) != Some(&token) {
            return false;
        }
        inner.provisional.remove(&session.id());
        // 同 token 不会重复发布（预留已摘除）；`is_none` 仅作 size 记账守卫。
        if inner.sessions.insert(session.id(), Arc::clone(session)).is_none() {
            self.shared.size.fetch_add(1, Ordering::Release);
        }
        true
    }

    /// 预留并立即发布为 Ready（Go `SessionManager.Add` 语义，普通 TCP 会话路径）。
    ///
    /// 接收未共享的 `Session`，Arc 包装在本方法内完成：父引用必须在首次
    /// clone 前设置——若入参已是共享 Arc，`Arc::get_mut` 恒失败导致 parent
    /// 缺失，会话关闭时无法从管理器摘除（条目泄漏，size 永不归零，
    /// monitor 空闲判定 `CloseIfNoSessionAndIdle` 永不满足 → worker 不回收）。
    ///
    /// 返回 `Ok(Arc<Session>)` 表示添加成功（新会话的唯一强引用交还调用方），
    /// `Err(Session)` 表示管理器已关闭、或该 wire ID 本 Carrier 已经用过（对端
    /// New 撞已用 ID = 协议冲突，GH #128）——把会话**原样交还**，让调用方回收
    /// 它持有的 I/O（drop 不会关闭会话管道，直接丢会泄漏，GH #59）。
    pub async fn add(&self, session: Session) -> Result<Arc<Session>, Session> {
        let mut inner = self.shared.inner.write().await;
        let session = self.reserve_locked(&mut inner, session).map_err(|failed| *failed)?;
        // 同一把写锁内：reserve 已确认管理器未关闭，发布不可能失败。
        assert!(
            self.publish_ready_locked(&mut inner, &session),
            "fresh reservation is always publishable under the same lock"
        );
        Ok(session)
    }

    /// 移除会话。
    ///
    /// 对应 Go 版本 `SessionManager.Remove(locked bool, id uint16)`。
    ///
    /// 只摘 Active 条目：wire ID 仍留在 `used_ids` 里占用到 Carrier 销毁
    /// （GH #128），不得视为可再分配。若管理器已关闭则忽略。
    pub async fn remove(&self, id: u16) {
        let mut inner = self.shared.inner.write().await;
        if !inner.closed && inner.sessions.remove(&id).is_some() {
            self.shared.size.fetch_sub(1, Ordering::Release);
        }
    }

    /// 获取会话。
    ///
    /// 对应 Go 版本 `SessionManager.Get(id uint16)`。
    ///
    /// 若管理器已关闭或会话不存在，返回 `None`。
    pub async fn get(&self, id: u16) -> Option<Arc<Session>> {
        let inner = self.shared.inner.read().await;
        if inner.closed {
            return None;
        }
        inner.sessions.get(&id).cloned()
    }

    /// 检查是否可以关闭（无会话且空闲）。
    ///
    /// 对应 Go 版本 `SessionManager.CloseIfNoSessionAndIdle`。
    ///
    /// 当满足以下所有条件时关闭管理器：
    /// - 无活跃会话
    /// - `check_size` 为 0（外部确认无待处理数据）
    /// - `check_count` 等于内部 count（外部确认无待处理连接）
    pub async fn close_if_no_session_and_idle(&self, check_size: usize, check_count: u16) -> bool {
        let mut inner = self.shared.inner.write().await;

        if inner.closed {
            return true;
        }

        // 有预留（New 装配中）同样不得关：关掉会让在途注册发布失败（GH #139）。
        if !inner.sessions.is_empty()
            || !inner.provisional.is_empty()
            || check_size != 0
            || check_count != inner.count
        {
            return false;
        }

        inner.closed = true;
        self.shared.closed_flag.store(true, Ordering::Release);
        inner.sessions.clear();
        inner.provisional.clear();
        // Carrier 销毁 = wire ID 命名空间作废：下一个 Carrier 从干净命名空间起。
        inner.used_ids.clear();
        self.shared.size.store(0, Ordering::Release);
        true
    }

    /// 关闭管理器及所有会话。
    pub async fn close(&self) {
        let sessions: Vec<Arc<Session>> = {
            let mut inner = self.shared.inner.write().await;

            if inner.closed {
                return;
            }

            inner.closed = true;
            self.shared.closed_flag.store(true, Ordering::Release);

            inner.sessions.values().cloned().collect()
        };

        // 在锁外关闭所有会话（避免与 Session::close 的 parent.remove 死锁）
        for session in sessions {
            session.close().await;
        }

        // 清理映射表（wire ID 命名空间随 Carrier 一起作废，GH #128）
        let mut inner = self.shared.inner.write().await;
        inner.sessions.clear();
        inner.provisional.clear();
        inner.used_ids.clear();
        self.shared.size.store(0, Ordering::Release);
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("count", &self.shared.count.load(Ordering::Acquire))
            .field("closed", &self.is_closed())
            .finish()
    }
}

// ========== XUDPManager ==========

/// XUDP 管理器。
///
/// 对应 Go 版本 `common/mux/session.go` 的包级 `XUDPManager`，但作用域收到
/// **owner**（一个 mux 装配/实例），不是进程：同 owner 的多条 carrier 共享
/// GlobalID 表（cone NAT 60s Expiring 复用），不同 owner 互不可见（GH #139/#710）。
/// 故**没有**进程级单例——GlobalID 只由入站 UDP 源推导，进程单表会让不同 owner
/// 的同名 GlobalID 互相认领/重绑；owner 自建一份并注入其 carrier。
///
/// # 并发模型
/// 内部 `entries` 用 `parking_lot::RwLock` 替代 `tokio::sync::Mutex`：
/// 实际数据访问（`get`/`len`/`register`/`unregister`/`cleanup`）均为非阻塞
/// 同步操作，无 `.await` 持锁点；在 multi_thread runtime 下亦不会因 `await`
/// 切换线程而出现锁迁移或阻塞清理任务。对应 Go `XUDPManager` 仅 `sync.Mutex`
/// 保护 map 的语义。
pub struct XUDPManager {
    /// 条目映射表（**按 owner 实例化**：进程级单表会让不同 owner 的同名
    /// GlobalID 互相认领/重绑，GH #139/#710）。
    entries: Arc<parking_lot::RwLock<HashMap<[u8; 8], XUDP>>>,
    /// 领取代际号发号器（GH #56：每次 claim 递增；提交/过期按代际校验）。
    next_generation: AtomicU64,
    /// 清理任务句柄（close 取走后 join；Drop 兜底 abort）。
    cleanup_handle: parking_lot::Mutex<Option<Spawned<()>>>,
    /// close 已封口（禁新 claim/register；幂等）。
    closed: AtomicBool,
    /// 封口时摘出的条目，交给 `close()` 统一中断 I/O（GH #710 close 序列）。
    closing: parking_lot::Mutex<Vec<XUDP>>,
    /// B6（bd t975）：清理/中断任务唯一托管口（坑约束 5）。scope 随 manager
    /// drop 兜底 abort（Drop 先显式 abort 清理任务）。
    fx: ComponentScope,
}

impl XUDPManager {
    /// 创建新的 XUDP 管理器（清理任务在首次进入 runtime 后惰性启动）。
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            next_generation: AtomicU64::new(0),
            cleanup_handle: parking_lot::Mutex::new(None),
            closed: AtomicBool::new(false),
            closing: parking_lot::Mutex::new(Vec::new()),
            fx: ComponentScope::new("xray_mux::xudp-manager"),
        }
    }

    /// 是否已封口（GH #710：close 后拒绝新 XUDP 认领）。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// 清理任务是否在跑（测试/观测面）。
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.fx.in_flight()
    }

    /// 是否还有待中断的已封口条目（同步 close 判定用）。
    #[must_use]
    pub fn has_pending(&self) -> bool {
        !self.closing.lock().is_empty()
    }

    /// 启动清理任务（幂等；无 runtime 时延后到首次 claim/register 再起）。
    ///
    /// 每 60 秒清理一次过期的 XUDP 条目。
    pub fn start_cleanup(&mut self) {
        self.ensure_cleanup_started();
    }

    fn ensure_cleanup_started(&self) {
        if self.is_closed() {
            return;
        }
        let mut guard = self.cleanup_handle.lock();
        if guard.is_some() {
            return;
        }
        let entries = Arc::clone(&self.entries);
        let fx = self.fx.downgrade();
        // 无 runtime 时 typed NoRuntime，等首次进入 runtime 的 claim/register 再起；
        // runtime 内拒发（闸关/容量）按 bd 4l6c6 优雅返回：不 panic、不登记清理句柄。
        let handle = match self.fx.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                #[allow(
                    clippy::disallowed_methods,
                    reason = "XUDP 清理循环墙钟取时；Clock 端口注入待 bd 39hko"
                )]
                let now = Instant::now();
                // 写锁仅在清理窗口内持锁；xudp.interrupt() 在 spawn 中独立运行，
                // 不再在持锁状态下跨 .await，避免 multi_thread runtime 下的锁迁移。
                let expired: Vec<(XUDP, [u8; 8])> = {
                    let mut guard = entries.write();
                    let mut out = Vec::new();
                    let ids: Vec<[u8; 8]> = guard
                        .iter()
                        .filter(|(_, x)| x.status == XudpStatus::Expiring && now >= x.expire)
                        .map(|(id, _)| {
                            debug!("XUDP del: {:?}", id);
                            *id
                        })
                        .collect();
                    for id in ids {
                        if let Some(x) = guard.remove(&id) {
                            out.push((x, id));
                        }
                    }
                    out
                };
                for (xudp, _id) in expired {
                    // 每条目 spawn 前先收割（bd 86i4h 阶段2）：条目不随条目数增长。
                    // 拒发（bd 4l6c6）：计数 + 留痕；未起任务时内联中断（不泄漏）。
                    let xudp_interrupt = xudp.clone();
                    if fx
                        .spawn(async move {
                            xudp_interrupt.interrupt().await;
                        })
                        .is_err()
                    {
                        xudp.interrupt().await;
                    }
                }
            }
        }) {
            Ok(handle) => handle,
            Err(skeleton_infra::fx::AdmissionError::NoRuntime) => return,
            Err(err) => {
                tracing::debug!(?err, "mux xudp cleanup spawn rejected");
                return;
            },
        };
        *guard = Some(handle);
    }

    /// 封口：禁新认领，把在位条目摘出交给 [`Self::close`] 中断（幂等）。
    pub fn seal(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let drained: Vec<XUDP> = {
            let mut guard = self.entries.write();
            guard.drain().map(|(_, x)| x).collect()
        };
        if !drained.is_empty() {
            self.closing.lock().extend(drained);
        }
    }

    /// 关闭管理器（GH #710）：停新认领 → 摘出并中断全部条目 I/O → 中止/join 清理任务。
    pub async fn close(&self) {
        self.seal();
        let closing: Vec<XUDP> = std::mem::take(&mut *self.closing.lock());
        for xudp in closing {
            // 先 signal session done：输出泵持 input 锁阻塞在读上的路径需要它退出，
            // 否则后续 interrupt 抢 input 锁会与泵互等。
            if let Some(session) = xudp.mux().and_then(|w| w.upgrade()) {
                session.close().await;
            }
            xudp.interrupt().await;
        }
        // 清理任务可能已在 seal 里 abort；join 等其真正终局（已取走则跳过）。
        let handle = self.cleanup_handle.lock().take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.join().await;
        }
    }

    /// 同步收口（无 pending 条目时用）：封口并中止清理任务（不等 join）。
    pub fn close_sync(&self) {
        self.seal();
        if let Some(handle) = self.cleanup_handle.lock().take() {
            handle.abort();
        }
    }

    /// 注册 XUDP 条目。
    pub async fn register(&self, xudp: XUDP) {
        if self.is_closed() {
            return;
        }
        self.ensure_cleanup_started();
        // 同步锁，无 .await 持锁点；方法签名仍 async 以兼容调用方。
        self.entries.write().insert(xudp.global_id, xudp);
    }

    /// 原子认领 GlobalID（GH #56）。
    ///
    /// 单写锁内完成「查表 + 置 `Initializing` + 分配代际号」，等价 Go
    /// `common/mux/server.go:203-218` 持 `XUDPManager` 全局锁的语义：
    ///
    /// - 表内无条目 → 插入 `Initializing` 条目（`previous_status` 为 `None`）；
    /// - 条目已 `Initializing` → `None`（其他 carrier 正在初始化，Go 冲突分支）；
    /// - 条目 Active/Expiring → 原子改判 `Initializing`（旧 mux 弱引用保留供 hit
    ///   复用），`previous_status` 为该状态。
    ///
    /// 返回的 [`XudpClaim`] 是唯一认领者：成功路径 [`XudpClaim::commit`] 发布
    /// 最终条目；未提交即 drop 会回滚本次认领（GH #60）。
    pub async fn claim(&self, global_id: &[u8; 8]) -> Option<XudpClaim> {
        if self.is_closed() {
            return None;
        }
        self.ensure_cleanup_started();
        // 方法签名仍 async（与其余表操作一致）；实现无 .await 持锁点。
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let mut guard = self.entries.write();
        let (xudp, previous) = match guard.get(global_id).cloned() {
            None => {
                let mut xudp = XUDP::new(*global_id);
                xudp.generation = generation;
                (xudp, None)
            },
            Some(existing) => {
                if existing.status == XudpStatus::Initializing {
                    return None;
                }
                let previous = existing.status;
                let mut xudp = existing;
                xudp.status = XudpStatus::Initializing;
                xudp.generation = generation;
                (xudp, Some(previous))
            },
        };
        guard.insert(*global_id, xudp.clone());
        drop(guard);
        Some(XudpClaim { entries: Arc::clone(&self.entries), xudp, previous, committed: false })
    }

    /// 发布 Active→Expiring（GH #61）。
    ///
    /// 仅当注册表条目代际号与会话快照一致且条目仍 `Active` 时迁移——旧代际
    /// 会话的 close 不得把新认领/新条目标成 Expiring（否则清理任务会 interrupt
    /// 正在服务的新会话）。
    pub fn expire(&self, xudp: &XUDP) {
        let mut guard = self.entries.write();
        let Some(entry) = guard.get_mut(&xudp.global_id) else { return };
        if entry.generation == xudp.generation && entry.status == XudpStatus::Active {
            entry.status = XudpStatus::Expiring;
            entry.expire = xudp.expire;
        }
    }

    /// 注销 XUDP 条目。
    pub async fn unregister(&self, global_id: &[u8; 8]) {
        self.entries.write().remove(global_id);
    }

    /// 获取 XUDP 条目。
    pub async fn get(&self, global_id: &[u8; 8]) -> Option<XUDP> {
        self.entries.read().get(global_id).cloned()
    }

    /// 手动清理过期条目。
    ///
    /// 与周期路径（`start_cleanup`）同语义：先在表锁内摘除条目，再在锁外
    /// [`XUDP::interrupt`]。只删表项会让被摘除条目的上游 I/O 失去清理者
    /// （条目已不可达，后续清理再也看不到它）——GH #62。
    pub async fn cleanup(&self) {
        #[allow(clippy::disallowed_methods, reason = "手动清理墙钟取时；Clock 端口注入待 bd 39hko")]
        let now = Instant::now();
        let expired: Vec<XUDP> = {
            let mut guard = self.entries.write();
            let ids: Vec<[u8; 8]> = guard
                .iter()
                .filter(|(_, x)| x.status == XudpStatus::Expiring && now >= x.expire)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for xudp in expired {
            xudp.interrupt().await;
        }
    }

    /// 获取条目数量。
    pub async fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// 检查是否为空。
    pub async fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }
}

/// 一次 GlobalID 认领（GH #56/#60）。
///
/// 认领窗口内条目恒为 `Initializing` 且带唯一代际号；其他 carrier 的
/// [`XUDPManager::claim`] 得到 `None`（冲突）。成功路径必须 [`commit`]；
/// 未提交即 drop 时回滚本次认领的条目（仅当代际号仍匹配）。
///
/// [`commit`]: XudpClaim::commit
#[derive(Debug)]
pub struct XudpClaim {
    entries: Arc<parking_lot::RwLock<HashMap<[u8; 8], XUDP>>>,
    /// 认领时的条目快照（`Initializing` + 本次代际号；旧条目保留 mux 弱引用）。
    xudp: XUDP,
    /// 认领前的状态（`None` = 该 GlobalID 首次出现）。
    previous: Option<XudpStatus>,
    committed: bool,
}

impl XudpClaim {
    /// 认领前的条目状态（`None` = 该 GlobalID 首次出现）。
    #[must_use]
    pub fn previous_status(&self) -> Option<XudpStatus> {
        self.previous
    }

    /// 认领的条目快照（含旧会话弱引用，供 hit 复用）。
    #[must_use]
    pub fn xudp(&self) -> &XUDP {
        &self.xudp
    }

    /// 发布装配完成的条目。
    ///
    /// 代际号以本次认领为准（调用方无需自行维护）：若条目已被更新的认领
    /// 替换，本次提交是 no-op，不覆盖新条目。
    pub fn commit(&mut self, mut xudp: XUDP) {
        xudp.generation = self.xudp.generation;
        let mut guard = self.entries.write();
        if guard.get(&xudp.global_id).is_some_and(|e| e.generation == self.xudp.generation) {
            guard.insert(xudp.global_id, xudp);
        }
        self.committed = true;
    }
}

impl Drop for XudpClaim {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut guard = self.entries.write();
        if guard.get(&self.xudp.global_id).is_some_and(|e| e.generation == self.xudp.generation) {
            guard.remove(&self.xudp.global_id);
        }
    }
}

impl Default for XUDPManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for XUDPManager {
    fn drop(&mut self) {
        self.fx.close_gate();
        if let Some(handle) = self.cleanup_handle.lock().take() {
            handle.abort();
        }
    }
}

impl std::fmt::Debug for XUDPManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XUDPManager").field("entries", &"<locked>").finish()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use xray_buf::io::{new_reader, new_writer};

    use super::*;

    // ========== TransferType 测试 ==========

    #[test]
    fn test_transfer_type_from_byte() {
        assert_eq!(TransferType::from_byte(0), Some(TransferType::Stream));
        assert_eq!(TransferType::from_byte(1), Some(TransferType::Packet));
        assert_eq!(TransferType::from_byte(2), None);
    }

    #[test]
    fn test_transfer_type_to_byte() {
        assert_eq!(TransferType::Stream.to_byte(), 0);
        assert_eq!(TransferType::Packet.to_byte(), 1);
    }

    /// bd 4l6c6：自持 scope 已关闭时 start_cleanup 拒发不 panic（计数 + 留痕），
    /// 不登记清理句柄。
    #[tokio::test]
    async fn start_cleanup_on_closed_scope_does_not_panic() {
        let mut manager = XUDPManager::new();
        manager.fx.close_gate();
        manager.start_cleanup();
        assert!(manager.cleanup_handle.lock().is_none(), "拒发不得登记清理句柄");
    }

    // ========== Session 基础测试 ==========

    #[tokio::test]
    async fn test_session_new_and_close() {
        let session = Session::new(1, TransferType::Stream);
        assert_eq!(session.id(), 1);
        assert_eq!(session.transfer_type(), TransferType::Stream);
        assert!(!session.is_closed());

        let closed = session.close().await;
        assert!(closed);
        assert!(session.is_closed());

        // 重复关闭返回 false
        let closed_again = session.close().await;
        assert!(!closed_again);
    }

    #[tokio::test]
    async fn test_session_done_signal() {
        let session = Session::new(2, TransferType::Packet);
        let rx = session.done_receiver();

        // 初始值为 false
        assert!(!*rx.borrow());

        // 关闭后发送 done 信号
        session.close().await;
        assert!(*rx.borrow());
    }

    #[tokio::test]
    async fn test_session_input_output() {
        let session = Session::new(3, TransferType::Stream);

        // 初始无 input/output
        let input_guard = session.input().await;
        assert!(input_guard.is_none());
        drop(input_guard);

        let output_guard = session.output().await;
        assert!(output_guard.is_none());
        drop(output_guard);

        // 设置 input/output
        let cursor = Cursor::new(b"hello".to_vec());
        let reader = BufferedReader::new(new_reader(cursor));
        session.set_input(reader).await.ok().expect("fresh session is never closed");

        let buffer: Vec<u8> = Vec::new();
        let writer = BufferedWriter::new(Box::new(new_writer(buffer)));
        session.set_output(writer).await.ok().expect("fresh session is never closed");

        // 确认已设置
        let input_guard = session.input().await;
        assert!(input_guard.is_some());
        drop(input_guard);

        let output_guard = session.output().await;
        assert!(output_guard.is_some());
    }

    #[tokio::test]
    async fn test_session_close_interrupts_input() {
        let session = Session::new(4, TransferType::Stream);

        let cursor = Cursor::new(b"test data".to_vec());
        let reader = BufferedReader::new(new_reader(cursor));
        session.set_input(reader).await.ok().expect("fresh session is never closed");

        // 关闭后输入应被中断
        session.close().await;

        let input_guard = session.input().await;
        if let Some(ref reader) = *input_guard {
            assert!(reader.is_interrupted());
        }
    }

    // ========== PM-13 回归：output 锁不跨 flush（take/put-back） ==========

    use std::future::Future;

    /// flush 卡死型 carrier：`write_multi_buffer` 进入即挂起，Notify 放行后才
    /// Ready。用于证明 close/interrupt 的 flush 发生在 **take 出 writer 之后
    /// 的无锁窗口内**（旧实现持 output 锁跨 flush，carrier 停滞时锁永占）。
    struct GatedCarrier {
        gate: Arc<tokio::sync::Notify>,
    }

    impl xray_buf::io::Writer for GatedCarrier {
        fn write_multi_buffer<'a>(
            &'a mut self,
            _mb: xray_buf::multi::MultiBuffer,
        ) -> std::pin::Pin<Box<dyn Future<Output = xray_buf::io::Result<()>> + Send + 'a>> {
            let gate = Arc::clone(&self.gate);
            Box::pin(async move {
                gate.notified().await;
                Ok(())
            })
        }
    }

    /// 装载预填了 1 字节的卡死型 output。merge_bytes 产出池化 DEFAULT_SIZE
    /// 缓冲（1 ≤ 容量一半 ⇒ 留在 BufferedWriter 内部缓冲，不触 carrier），
    /// close 的 flush 才会真正走进底层写——空缓冲 flush 立即返回，测不到持锁形态。
    async fn set_gated_output(session: &Session, gate: Arc<tokio::sync::Notify>) {
        use xray_buf::io::Writer as _;
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(&b"x"[..]);
        let mut writer = BufferedWriter::new(Box::new(GatedCarrier { gate }));
        writer.write_multi_buffer(mb).await.expect("预填内部缓冲");
        session.set_output(writer).await.ok().expect("fresh session is never closed");
    }

    /// PM-13 回归（`Session::close`）：flush 卡死在 carrier 上时 output 锁必须
    /// **自由**（take 出所有权无锁 flush）。旧实现锁跨 flush ⇒ 探针的
    /// `output().await` 永挂 ⇒ 5s 截止红。take/put-back 在位：探针观察到槽位
    /// 被 take（None）且 close 未完成（carrier 未放行），放行后 close 完成、
    /// 槽位恢复 Some（与旧实现落盘态一致的并发写语义）。
    #[allow(clippy::disallowed_methods, reason = "测试：卡死 flush 的 close 任务")]
    #[tokio::test]
    async fn session_close_output_lock_free_while_flush_pending() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let session = Arc::new(Session::new(20, TransferType::Stream));
        set_gated_output(&session, Arc::clone(&gate)).await;

        // done 标志：close 任务真正返回才置位（JoinHandle 不可克隆，探针用标志
        // 观测「close 未提前完成」，handle 本体留给收尾 await）。
        let close_done = Arc::new(AtomicBool::new(false));
        let closer_done = Arc::clone(&close_done);
        let closer_session = Arc::clone(&session);
        let closer = tokio::spawn(async move {
            let closed = closer_session.close().await;
            closer_done.store(true, Ordering::SeqCst);
            closed
        });

        let probe_session = Arc::clone(&session);
        let probe_done = Arc::clone(&close_done);
        let probe = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            loop {
                let guard = probe_session.output().await;
                if guard.is_none() {
                    // writer 已被 take、flush 正在 carrier 上 Pending；此刻
                    // close 绝不能已完成（notify 在 break 之后才发生）。
                    assert!(
                        !probe_done.load(Ordering::SeqCst),
                        "flush 未放行 close 就结束 = take/put-back 语义破坏"
                    );
                    break;
                }
                drop(guard);
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(probe.is_ok(), "close 持 output 锁跨 flush（PM-13 回归：take/put-back 被回退）");

        gate.notify_one(); // 放行 flush
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), closer)
            .await
            .expect("放行后 close 必须完成")
            .expect("close 任务不应 panic");
        assert!(closed, "close 必须以 true 完成");
        assert!(session.output().await.is_some(), "close 后 output 槽必须恢复 Some（put-back）");
    }

    /// PM-13 回归（`XUDP::interrupt`）：同款 take/flush/put-back。interrupt 的
    /// flush 卡死窗口内 output 锁必须自由（持锁 flush 会与该会话写路径互卡在
    /// carrier 写上）；放行后 interrupt 完成、槽位恢复 Some。
    #[allow(clippy::disallowed_methods, reason = "测试：卡死 flush 的 interrupt 任务")]
    #[tokio::test]
    async fn xudp_interrupt_output_lock_free_while_flush_pending() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let session = Arc::new(Session::new(21, TransferType::Packet));
        set_gated_output(&session, Arc::clone(&gate)).await;

        // done 标志：interrupt 任务真正返回才置位（JoinHandle 不可克隆，探针用
        // 标志观测「interrupt 未提前完成」，handle 本体留给收尾 await）。
        let intr_done = Arc::new(AtomicBool::new(false));
        let interrupter_done = Arc::clone(&intr_done);
        let mut xudp = XUDP::new([7u8; 8]);
        xudp.set_mux(&session);
        let interrupter = tokio::spawn(async move {
            xudp.interrupt().await;
            interrupter_done.store(true, Ordering::SeqCst);
        });

        let probe_session = Arc::clone(&session);
        let probe_done = Arc::clone(&intr_done);
        let probe = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            loop {
                let guard = probe_session.output().await;
                if guard.is_none() {
                    assert!(
                        !probe_done.load(Ordering::SeqCst),
                        "flush 未放行 interrupt 就结束 = take/put-back 语义破坏"
                    );
                    break;
                }
                drop(guard);
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            probe.is_ok(),
            "interrupt 持 output 锁跨 flush（PM-13 回归：take/put-back 被回退）"
        );

        gate.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), interrupter)
            .await
            .expect("放行后 interrupt 必须完成")
            .expect("interrupt 任务不应 panic");
        assert!(
            session.output().await.is_some(),
            "interrupt 后 output 槽必须恢复 Some（put-back）"
        );
    }

    /// GH #58 夹具：output 接 pipe 的会话（下行读端 = 返回的 pipe Reader）。
    async fn pipe_backed_session(id: u16) -> (xray_buf::pipe::Reader, Arc<Session>) {
        let (pipe_reader, pipe_writer) = xray_buf::pipe::new();
        let session = Arc::new(Session::new(id, TransferType::Packet));
        session
            .set_output(BufferedWriter::new(Box::new(pipe_writer)))
            .await
            .ok()
            .expect("fresh session is never closed");
        (pipe_reader, session)
    }

    /// 给会话挂一个 Active XUDP（`Session::close` 才会走 Active→Expiring 分支）。
    ///
    /// 走生产同源装配（`worker` 的 New 路径）：claim → 置 Active → set_xudp →
    /// commit，注册表条目与会话快照共享代际号（GH #61 发布前置）；清理任务
    /// 随注册表启动（GH #58 端到端走真实 `start_cleanup` 路径）。
    async fn attach_active_xudp(session: &Arc<Session>, global_id: [u8; 8]) -> Arc<XUDPManager> {
        let mut manager = XUDPManager::new();
        manager.start_cleanup();
        let manager = Arc::new(manager);
        let mut claim = manager.claim(&global_id).await.expect("claim vacant GlobalID");
        let mut xudp = claim.xudp().clone();
        xudp.status = XudpStatus::Active;
        xudp.set_mux(session);
        session.set_xudp(xudp.clone(), Arc::clone(&manager)).await;
        claim.commit(xudp);
        manager
    }

    /// GH #58：过期清理的 `XUDP::interrupt` 必须关闭 output——下行读端收 EOF
    /// （pipe 空且 Closed ⇒ `read_multi_buffer` 回 `Error::Eof`）。只 flush 不关时
    /// 该读永久 Pending，5s 超时即红。
    #[tokio::test]
    async fn xudp_interrupt_shuts_down_output_pipe() {
        let (mut pipe_reader, session) = pipe_backed_session(11).await;
        let mut xudp = XUDP::new([0xBB; 8]);
        xudp.set_mux(&session);
        xudp.interrupt().await;
        let eof = tokio::time::timeout(Duration::from_secs(5), pipe_reader.read_multi_buffer())
            .await
            .expect("interrupt 后下行必须及时收 EOF（只 flush 会永久悬挂）");
        assert!(matches!(eof, Err(xray_buf::io::Error::Eof)));
    }

    /// GH #58 端到端：Active→Expiring（output 仍开）→ 到期 → 周期清理回收条目 →
    /// 下行读端收 EOF（走真实 `start_cleanup` 路径，而非直调 interrupt）。
    #[tokio::test(start_paused = true)]
    #[allow(clippy::disallowed_methods, reason = "测试：过期截止改写（1 处 Instant::now）")]
    async fn xudp_periodic_cleanup_closes_expired_session_output() {
        let (mut pipe_reader, session) = pipe_backed_session(13).await;
        let manager = attach_active_xudp(&session, [0xDD; 8]).await;

        // 会话关闭：Active→Expiring（rebind 窗口，output 必须仍开）。
        session.close().await;
        let expired = session.xudp().await.expect("session keeps xudp");
        assert_eq!(expired.status, XudpStatus::Expiring);
        assert!(!pipe_reader.is_closed(), "Expiring 窗口内 output 必须保持打开");

        // 截止时间改到过去（免等 60s），周期清理（夹具随注册表启动）回收并 interrupt。
        manager.entries.write().get_mut(&[0xDD; 8]).expect("registry keeps entry").expire =
            Instant::now() - Duration::from_secs(1);
        // 快进 61s 触发清理 tick（同 test_xudp_manager_start_cleanup_reclaims_expired）。
        tokio::time::advance(Duration::from_secs(61)).await;

        let eof = tokio::time::timeout(Duration::from_secs(5), pipe_reader.read_multi_buffer())
            .await
            .expect("周期清理后下行必须及时收 EOF");
        assert!(matches!(eof, Err(xray_buf::io::Error::Eof)));
    }

    /// 反向：Active→Expiring（`Session::close`）不得关闭 output——下一 carrier
    /// 复用它；只有到期清理（`XUDP::interrupt`）才关。
    #[tokio::test]
    async fn xudp_active_to_expiring_keeps_output_open() {
        let (pipe_reader, session) = pipe_backed_session(12).await;
        attach_active_xudp(&session, [0xCC; 8]).await;

        session.close().await;

        assert!(!pipe_reader.is_closed(), "rebind 窗口内 output 必须保持打开");
    }

    // ========== SessionManager 测试 ==========

    #[tokio::test]
    async fn test_session_manager_new() {
        let manager = SessionManager::new();
        assert!(!manager.is_closed());
        assert_eq!(manager.count(), 0);
        assert_eq!(manager.size().await, 0);
    }

    #[tokio::test]
    async fn test_session_manager_allocate() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let session = manager.allocate(&strategy).await;
        assert!(session.is_some());

        let s = session.unwrap();
        assert_eq!(s.id(), 1);
        assert_eq!(manager.count(), 1);
        assert_eq!(manager.size().await, 1);

        // 分配第二个
        let session2 = manager.allocate(&strategy).await;
        assert!(session2.is_some());
        assert_eq!(session2.unwrap().id(), 2);
        assert_eq!(manager.count(), 2);
        assert_eq!(manager.size().await, 2);
    }

    #[tokio::test]
    async fn test_session_manager_allocate_max_concurrency() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy { max_concurrency: 2, max_connection: 0 };

        let s1 = manager.allocate(&strategy).await;
        assert!(s1.is_some());
        let s2 = manager.allocate(&strategy).await;
        assert!(s2.is_some());
        let s3 = manager.allocate(&strategy).await;
        assert!(s3.is_none()); // 超过 max_concurrency
    }

    #[tokio::test]
    async fn test_session_manager_allocate_max_connection() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy { max_concurrency: 0, max_connection: 3 };

        for _ in 0..3 {
            let s = manager.allocate(&strategy).await;
            assert!(s.is_some());
        }
        // 超过 max_connection
        let s4 = manager.allocate(&strategy).await;
        assert!(s4.is_none());
    }

    #[tokio::test]
    async fn test_session_manager_get_and_remove() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let session = manager.allocate(&strategy).await.unwrap();
        let id = session.id();

        // Get
        let fetched = manager.get(id).await;
        assert!(fetched.is_some());
        assert_eq!(fetched.unwrap().id(), id);

        // 获取不存在 ID
        let missing = manager.get(999).await;
        assert!(missing.is_none());

        // Remove
        manager.remove(id).await;
        assert_eq!(manager.size().await, 0);
        let after_remove = manager.get(id).await;
        assert!(after_remove.is_none());
    }

    /// GH #139：Provisional 注册不可被 Keep 查找（`get` 只查 Ready 表），发布
    /// 之后才可见；同一注册重复发布是 no-op，不能让活跃数漂移。
    #[tokio::test]
    async fn provisional_registration_is_not_routable_until_published() {
        let manager = SessionManager::new();
        let session =
            manager.reserve(Session::new(5, TransferType::Stream)).await.expect("reserve");

        assert!(manager.get(5).await.is_none(), "Provisional 不得被 Keep/End 路由");
        assert_eq!(manager.active_count(), 0, "Provisional 不计入活跃数");

        assert!(manager.publish_ready(&session).await, "预留必须可发布");
        assert!(manager.get(5).await.is_some());
        assert_eq!(manager.active_count(), 1);

        assert!(!manager.publish_ready(&session).await, "重复发布会摘空预留后变 no-op");
        assert_eq!(manager.active_count(), 1);
    }

    /// GH #139：预留即原子占用 wire ID——同 ID 的第二个注册被拒，且不顶掉
    /// 在位的预留（与 GH #128 的 incoming New 拒收同源）。
    #[tokio::test]
    async fn reserve_rejects_duplicate_wire_id_atomically() {
        let manager = SessionManager::new();
        let _first =
            manager.reserve(Session::new(3, TransferType::Stream)).await.expect("first reserve");

        assert!(
            manager.reserve(Session::new(3, TransferType::Stream)).await.is_err(),
            "provisional 已占用该 wire ID"
        );
        assert_eq!(manager.active_count(), 0);
    }

    /// GH #139 取消语义：未发布即关闭必须撤销预留，不留僵尸 Provisional 条目
    /// （否则会话计数与空闲判定会被一条永不发布的位置卡住）。
    #[tokio::test]
    async fn close_before_publish_revokes_provisional_reservation() {
        let manager = SessionManager::new();
        let session =
            manager.reserve(Session::new(9, TransferType::Stream)).await.expect("reserve");

        session.close().await;
        assert!(manager.shared.inner.read().await.provisional.is_empty(), "预留必须被撤销");
        assert_eq!(manager.active_count(), 0);
        assert!(!manager.publish_ready(&session).await, "已撤销的预留不可再发布");
    }

    /// GH #139：关闭按 (wire id, RegistrationToken) 精确校验——旧注册的迟到
    /// close 不得摘除同 u16 的新注册，也不得改动活跃数。
    #[tokio::test]
    async fn stale_close_keeps_newer_registration_with_same_wire_id() {
        let manager = SessionManager::new();
        let old = manager.add(Session::new(7, TransferType::Stream)).await.expect("old");
        let stale_token = old.registration_token();

        // 同 u16 的新注册（命名空间边界/预留回滚后重排的重叠窗口）：直接落表，
        // 模拟旧注册仍持有关闭路径、但槽位已换代。
        let mut newer = Session::new(7, TransferType::Stream);
        newer.set_registration(RegistrationToken(stale_token.0 + 1));
        newer.set_parent(Arc::downgrade(&manager.shared));
        let newer = Arc::new(newer);
        {
            let mut inner = manager.shared.inner.write().await;
            inner.sessions.insert(7, Arc::clone(&newer));
        }

        old.close().await;
        let resident = manager.get(7).await.expect("新注册必须留在位");
        assert!(Arc::ptr_eq(&resident, &newer), "旧注册的 close 不得摘除新注册");
        assert_eq!(manager.active_count(), 1, "活跃数不得漂移");

        // 对照：当前注册自己的 close 正常摘除。
        newer.close().await;
        assert!(manager.get(7).await.is_none());
        assert_eq!(manager.active_count(), 0);
    }

    #[tokio::test]
    async fn test_session_manager_close() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let s1 = manager.allocate(&strategy).await.unwrap();
        let s2 = manager.allocate(&strategy).await.unwrap();

        manager.close().await;
        assert!(manager.is_closed());
        assert_eq!(manager.size().await, 0);
        assert!(s1.is_closed());
        assert!(s2.is_closed());

        // 关闭后 allocate 返回 None
        let s3 = manager.allocate(&strategy).await;
        assert!(s3.is_none());
    }

    #[tokio::test]
    async fn test_session_manager_close_if_no_session_and_idle() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        // 分配然后关闭会话（触发自动移除）
        let s = manager.allocate(&strategy).await.unwrap();
        let count = manager.count();
        s.close().await;

        // 会话已从管理器移除
        assert_eq!(manager.size().await, 0);
        assert_eq!(manager.count(), count);

        // 满足空闲条件可关闭
        let result = manager.close_if_no_session_and_idle(0, count).await;
        assert!(result);
        assert!(manager.is_closed());
    }

    #[tokio::test]
    async fn test_session_manager_close_if_no_session_not_idle() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let _s = manager.allocate(&strategy).await.unwrap();

        // 有活跃会话，不应关闭
        let result = manager.close_if_no_session_and_idle(0, 0).await;
        assert!(!result);
        assert!(!manager.is_closed());
    }

    /// bd gg862 / 08wkx-b：会话 ID 计数对齐 Go `m.count++` 的 uint16 **回绕**
    /// （旧版 `saturating_add` 饱和在 65535 ⇒ 第 65536 次分配起恒取同一 ID）。
    #[tokio::test]
    async fn allocate_wraps_session_id_at_u16_max() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        // 逼近上限：下一次分配必然回绕到 0
        manager.shared.inner.write().await.count = u16::MAX;

        let s = manager.allocate(&strategy).await.expect("wrap must allocate");
        assert_eq!(s.id(), 0, "65535+1 必须回绕到 0（Go uint16++）");
        assert_eq!(manager.count(), 0);
        assert_eq!(manager.size().await, 1);
    }

    /// 回绕命中的 ID 仍存活时必须顺延到下一个空位，而不是覆盖在位会话
    /// （覆盖会顶掉旧会话：旧会话 close 时 `remove(id)` 摘掉新条目、size 漂移、
    /// 两条连接串流）。
    #[tokio::test]
    async fn allocate_skips_live_id_after_wrap() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let first = manager.allocate(&strategy).await.expect("first");
        assert_eq!(first.id(), 1);

        // 让下一次分配回绕到已被占用的 1
        manager.shared.inner.write().await.count = 0;

        let second = manager.allocate(&strategy).await.expect("second");
        assert_eq!(second.id(), 2, "回绕命中的 id=1 存活 ⇒ 顺延到 2");
        assert_eq!(manager.count(), 1, "count 仍是回绕后的计数值（Go uint16++）");
        assert_eq!(manager.size().await, 2, "两条会话都必须留在表内");

        manager.remove(second.id()).await;
        assert!(manager.get(1).await.is_some(), "旧会话仍在位");
        assert!(manager.get(2).await.is_none());
        assert_eq!(manager.size().await, 1);
    }

    /// 服务端 `add` 的 count 同样回绕（Go session.go:85），不饱和。
    #[tokio::test]
    async fn add_wraps_count_at_u16_max() {
        let manager = SessionManager::new();
        manager.shared.inner.write().await.count = u16::MAX;

        let added = manager.add(Session::new(7, TransferType::Stream)).await.expect("add");
        assert_eq!(added.id(), 7);
        assert_eq!(manager.count(), 0, "count++ 回绕到 0");
    }

    // ========== XUDP 测试 ==========

    #[test]
    fn test_xudp_new() {
        let id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let xudp = XUDP::new(id);
        assert_eq!(xudp.global_id, id);
        assert_eq!(xudp.status, XudpStatus::Initializing);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "测试：过期截止改写（1 处 Instant::now）")]
    async fn test_session_xudp_expiring_on_close_publishes_to_manager() {
        let manager = Arc::new(XUDPManager::new());
        let session = Arc::new(Session::new(10, TransferType::Packet));
        // 经认领装配（注册表条目与会话快照共享代际号）——GH #61 发布前置。
        let mut claim = manager.claim(&[0xAA; 8]).await.expect("claim vacant GlobalID");
        let mut xudp = claim.xudp().clone();
        xudp.status = XudpStatus::Active;
        xudp.set_mux(&session);
        session.set_xudp(xudp.clone(), Arc::clone(&manager)).await;
        claim.commit(xudp);

        // 关闭时 Active → Expiring 且必须发布回注册表
        session.close().await;

        let local = session.xudp().await.expect("session retains xudp");
        assert_eq!(local.status, XudpStatus::Expiring);
        let entry = manager.get(&[0xAA; 8]).await.expect("registry entry persists");
        assert_eq!(
            entry.status,
            XudpStatus::Expiring,
            "close must publish Expiring to the registry (GH #61)"
        );
        assert!(entry.expire > Instant::now(), "expiry deadline set ~60s out");

        // 到期后 cleanup 回收该条目（测试同模块可直接改私有截止时间）。
        manager.entries.write().get_mut(&[0xAA; 8]).unwrap().expire =
            Instant::now() - Duration::from_secs(1);
        manager.cleanup().await;
        assert!(manager.get(&[0xAA; 8]).await.is_none(), "expired entry reclaimed");
    }

    // ========== XUDPManager 测试 ==========

    /// GH #56：查表 + Initializing 迁移在单写锁内原子完成——同一 GlobalID 的
    /// 并发认领只有一个赢家，其余走冲突分支。
    #[tokio::test]
    async fn xudp_claim_transition_is_atomic() {
        let manager = XUDPManager::new();
        let id = [0x11; 8];

        // 空位认领：唯一赢家；第二个 caller 看到 Initializing → 冲突。
        let mut first = manager.claim(&id).await.expect("first claim wins");
        assert_eq!(first.previous_status(), None);
        assert!(manager.claim(&id).await.is_none(), "concurrent claim must conflict");
        assert_eq!(manager.get(&id).await.unwrap().status, XudpStatus::Initializing);

        // 不同 GlobalID 互不阻塞。
        assert!(
            manager.claim(&[0x12; 8]).await.is_some(),
            "distinct GlobalIDs claim independently (GH #56)"
        );

        let mut active = first.xudp().clone();
        active.status = XudpStatus::Active;
        first.commit(active);
        assert_eq!(manager.get(&id).await.unwrap().status, XudpStatus::Active);

        // Active hit：认领者独占 Active→Initializing 迁移。
        let second = manager.claim(&id).await.expect("Active hit claim");
        assert_eq!(second.previous_status(), Some(XudpStatus::Active));
        assert!(manager.claim(&id).await.is_none(), "second claim takes sole ownership");
        assert_eq!(manager.get(&id).await.unwrap().status, XudpStatus::Initializing);
    }

    /// GH #60：未提交的认领（setup 失败）在 drop 时回滚，不留下卡死的
    /// Initializing 条目；后续 New 可重试。
    #[tokio::test]
    async fn xudp_claim_drop_rolls_back_initializing_entry() {
        let manager = XUDPManager::new();
        let id = [0x22; 8];
        {
            let _claim = manager.claim(&id).await.expect("claim");
            assert!(manager.get(&id).await.is_some());
        }
        assert!(manager.get(&id).await.is_none(), "failed setup must not poison the GlobalID");
        assert!(manager.claim(&id).await.is_some(), "later New can retry");
    }

    /// GH #56 回归 5：Expiring 条目在 60s 窗口内可被新的 New 认领重建。
    #[tokio::test]
    async fn xudp_claim_reuses_expiring_entry() {
        let manager = XUDPManager::new();
        let id = [0x44; 8];
        let mut expiring = XUDP::new(id);
        expiring.status = XudpStatus::Expiring;
        manager.register(expiring).await;

        let mut claim = manager.claim(&id).await.expect("Expiring entry is reclaimable");
        assert_eq!(claim.previous_status(), Some(XudpStatus::Expiring));
        let mut active = claim.xudp().clone();
        active.status = XudpStatus::Active;
        claim.commit(active);
        assert_eq!(manager.get(&id).await.unwrap().status, XudpStatus::Active);
    }

    /// GH #61：Active→Expiring 发布按代际校验——旧代际会话的 close 改不到
    /// 新认领/新条目。
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "测试：过期截止构造（2 处 Instant::now）")]
    async fn xudp_expire_is_generation_guarded() {
        let manager = XUDPManager::new();
        let id = [0x33; 8];

        let mut first = manager.claim(&id).await.expect("claim");
        let mut gen1 = first.xudp().clone();
        gen1.status = XudpStatus::Active;
        first.commit(gen1.clone());

        // 新认领换代并重新发布 Active。
        let mut second = manager.claim(&id).await.expect("reclaim Active");
        let mut gen2 = second.xudp().clone();
        gen2.status = XudpStatus::Active;
        second.commit(gen2.clone());

        // 旧代际会话 close：注册表仍是 Active，不得被标 Expiring。
        let mut stale = gen1;
        stale.status = XudpStatus::Expiring;
        stale.expire = Instant::now();
        manager.expire(&stale);
        assert_eq!(
            manager.get(&id).await.unwrap().status,
            XudpStatus::Active,
            "stale session close must not expire a newer generation (GH #61)"
        );

        // 当前代际会话 close：正常发布。
        let mut fresh = gen2;
        fresh.status = XudpStatus::Expiring;
        fresh.expire = Instant::now() + Duration::from_secs(60);
        manager.expire(&fresh);
        assert_eq!(manager.get(&id).await.unwrap().status, XudpStatus::Expiring);
    }

    #[tokio::test]
    async fn test_xudp_manager_register_and_get() {
        let manager = XUDPManager::new();
        let id = [1u8, 2, 3, 4, 5, 6, 7, 8];

        let xudp = XUDP::new(id);
        manager.register(xudp).await;

        assert_eq!(manager.len().await, 1);
        assert!(!manager.is_empty().await);

        let fetched = manager.get(&id).await;
        assert!(fetched.is_some());
        assert_eq!(fetched.unwrap().global_id, id);
    }

    #[tokio::test]
    async fn test_xudp_manager_unregister() {
        let manager = XUDPManager::new();
        let id = [1u8, 2, 3, 4, 5, 6, 7, 8];

        let xudp = XUDP::new(id);
        manager.register(xudp).await;
        manager.unregister(&id).await;

        assert_eq!(manager.len().await, 0);
        assert!(manager.is_empty().await);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "测试：过期条目构造（2 处 Instant::now）")]
    async fn test_xudp_manager_cleanup_expired() {
        let manager = XUDPManager::new();

        // 已过期 Expiring 条目挂 pipe-backed 会话：手动 cleanup 必须像周期清理
        // 一样 interrupt 其 I/O，而不只是删表项（GH #62）。
        let (in_r, _in_w) = xray_buf::pipe::new();
        let reader = BufferedReader::new(Box::new(in_r));
        let interrupt = reader.interrupt_handle();
        let (out_r, out_w) = xray_buf::pipe::new();
        let session = Arc::new(Session::new(20, TransferType::Packet));
        session.set_input(reader).await.ok().expect("fresh session is never closed");
        session
            .set_output(BufferedWriter::new(Box::new(out_w)))
            .await
            .ok()
            .expect("fresh session is never closed");

        let mut xudp1 = XUDP::new([1u8; 8]);
        xudp1.status = XudpStatus::Expiring;
        xudp1.expire = Instant::now() - Duration::from_secs(1); // 已过期
        xudp1.set_mux(&session);
        manager.register(xudp1).await;

        // 注册一个未过期的 Expiring 条目
        let mut xudp2 = XUDP::new([2u8; 8]);
        xudp2.status = XudpStatus::Expiring;
        xudp2.expire = Instant::now() + Duration::from_secs(60); // 未过期
        manager.register(xudp2).await;

        // 注册一个 Active 条目（不会被清理）
        let mut xudp3 = XUDP::new([3u8; 8]);
        xudp3.status = XudpStatus::Active;
        manager.register(xudp3).await;

        manager.cleanup().await;

        // 只有已过期的 Expiring 条目被清理
        assert_eq!(manager.len().await, 2);
        assert!(manager.get(&[1u8; 8]).await.is_none());
        assert!(manager.get(&[2u8; 8]).await.is_some());
        assert!(manager.get(&[3u8; 8]).await.is_some());

        // 被摘除条目的上游 I/O 必须已收口（GH #62）
        assert!(interrupt.is_interrupted(), "manual cleanup must interrupt expired input");
        assert!(out_r.is_closed(), "manual cleanup must shut down expired output");
    }

    /// bd lahx：`start_cleanup` 常驻任务到期回收 Expiring 条目——对应 Go
    /// `XUDPManager` init goroutine（session.go:235-252）每分钟扫描。
    #[tokio::test(start_paused = true)]
    #[allow(clippy::disallowed_methods, reason = "测试：过期/存活条目构造（2 处 Instant::now）")]
    async fn test_xudp_manager_start_cleanup_reclaims_expired() {
        let mut manager = XUDPManager::new();

        // 已过期 Expiring（应被回收）+ 未过期 Expiring（应保留）。
        let mut expired = XUDP::new([7u8; 8]);
        expired.status = XudpStatus::Expiring;
        expired.expire = Instant::now() - Duration::from_secs(1);
        manager.register(expired).await;
        let mut alive = XUDP::new([8u8; 8]);
        alive.status = XudpStatus::Expiring;
        alive.expire = Instant::now() + Duration::from_secs(3600);
        manager.register(alive).await;
        assert_eq!(manager.len().await, 2);

        manager.start_cleanup();
        // 快进 61s 让 interval tick 触发清理（首个 tick 立即 + 已过 pause 时钟）。
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        assert_eq!(manager.len().await, 1, "expired entry reclaimed by periodic task");
        assert!(manager.get(&[7u8; 8]).await.is_none());
        assert!(manager.get(&[8u8; 8]).await.is_some());
    }

    // ========== Session.Close 自动从管理器移除 ==========

    #[tokio::test]
    async fn test_session_close_removes_from_manager() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        let session = manager.allocate(&strategy).await.unwrap();
        assert_eq!(manager.size().await, 1);

        // 关闭会话时自动从管理器移除
        session.close().await;
        assert_eq!(manager.size().await, 0);
        assert!(manager.get(session.id()).await.is_none());
    }

    /// add() 路径的 parent 接线回归：经 add() 入册的会话关闭后必须从管理器
    /// 摘除（旧实现入参为共享 Arc，`Arc::get_mut` 恒失败 → parent 缺失 →
    /// 条目泄漏，size 永不归零）。
    #[tokio::test]
    async fn test_session_manager_add_close_removes_entry() {
        let manager = SessionManager::new();
        let session =
            manager.add(Session::new(7, TransferType::Stream)).await.expect("add on open manager");
        assert_eq!(manager.size().await, 1);

        session.close().await;
        assert_eq!(manager.size().await, 0, "entry must be removed on close");
        assert!(manager.get(7).await.is_none());

        // 已关闭的管理器 add 把会话原样交还（Err）
        manager.close().await;
        assert!(manager.add(Session::new(8, TransferType::Stream)).await.is_err());
    }

    /// GH #128（取代 GH #54 的替换语义）：同一 wire ID 的第二次 `add` 一律拒收，
    /// 在位条目原样保留——替换会让旧会话的迟到 End 命中新条目（`handle_status_end`
    /// 只按 u16 路由），摘掉在职会话还让 size 漂移。会话关闭后 ID 仍占用
    /// （Carrier 生命周期），不得再入册。
    #[tokio::test]
    async fn add_rejects_reused_wire_id() {
        let manager = SessionManager::new();
        let incumbent =
            manager.add(Session::new(7, TransferType::Stream)).await.expect("first add");

        // 在位冲突：拒收，不替换，活跃数与表长不变。
        let rejected = manager.add(Session::new(7, TransferType::Stream)).await;
        assert!(rejected.is_err(), "duplicate New on a live id must be rejected");
        let resident = manager.get(7).await.expect("incumbent keeps the id");
        assert!(Arc::ptr_eq(&resident, &incumbent), "incumbent registration must not be replaced");
        assert_eq!(manager.active_count(), 1);
        assert_eq!(manager.active_count(), manager.shared.inner.read().await.sessions.len());

        // 退休后冲突：ID 已用（Carrier 生命周期）⇒ 仍然拒收。
        incumbent.close().await;
        assert_eq!(manager.active_count(), 0);
        assert!(manager.add(Session::new(7, TransferType::Stream)).await.is_err());
        assert!(manager.get(7).await.is_none(), "retired id must stay unroutable");

        // 未用过的 ID 正常入册。
        let fresh = manager.add(Session::new(8, TransferType::Stream)).await.expect("fresh id");
        assert_eq!(fresh.id(), 8);
        assert_eq!(manager.active_count(), 1);
    }

    /// GH #128：已用过的 wire ID 在回绕压力下也不得重新分配——否则对端为该 ID
    /// 保留的迟到 End 会命中新会话（wire 帧只有 u16，本侧无从区分）。
    #[tokio::test]
    async fn retired_wire_id_is_not_reallocated_after_wrap() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();

        manager.force_count(u16::MAX).await;
        let old = manager.allocate(&strategy).await.expect("wrap allocate");
        assert_eq!(old.id(), 0, "65535+1 回绕到 0（Go uint16++）");
        old.close().await;
        assert!(manager.get(0).await.is_none(), "会话已摘除");

        // 同样的回绕压力：老实现会把 0 号重新发出去。
        manager.force_count(u16::MAX).await;
        let new = manager.allocate(&strategy).await.expect("second wrap allocate");
        assert_ne!(new.id(), 0, "已用过的 0 号 ID 不得复用（GH #128 隔离）");
        assert_eq!(new.id(), 1, "顺延到未用过的 1 号");
        assert!(!new.is_closed(), "新会话必须存活");

        // 迟到的旧 End 按 0 号查表 ⇒ 无命中（保持不误杀）。
        assert!(manager.get(0).await.is_none(), "退休 ID 不可路由");
        assert!(manager.get(new.id()).await.is_some(), "新会话仍在位");
    }

    /// GH #128：65536 个 wire ID 全部用过 ⇒ fail-visible 拒新会话，绝不回绕复用。
    #[tokio::test]
    async fn wire_id_exhaustion_refuses_new_session() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();
        manager.shared.inner.write().await.used_ids.extend(0..=u16::MAX);

        assert!(manager.allocate(&strategy).await.is_none(), "命名空间耗尽必须拒新会话");
        assert!(manager.get(0).await.is_none());
    }

    /// GH #128：Carrier 销毁（管理器关闭）才作废 wire ID 命名空间。
    #[tokio::test]
    async fn close_resets_wire_id_namespace() {
        let manager = SessionManager::new();
        let strategy = ClientStrategy::default();
        let s = manager.allocate(&strategy).await.expect("allocate");
        s.close().await;
        assert_eq!(manager.shared.inner.read().await.used_ids.len(), 1, "退休 ID 仍占用");

        manager.close().await;
        assert!(manager.shared.inner.read().await.used_ids.is_empty(), "Carrier 销毁作废命名空间");

        // 下一个 Carrier（新管理器）从干净的命名空间重新开始。
        let next = SessionManager::new();
        next.force_count(u16::MAX).await;
        assert_eq!(next.allocate(&strategy).await.expect("fresh carrier").id(), 0);
    }

    // ========== Debug 格式化测试 ==========

    #[test]
    fn test_session_debug_format() {
        let session = Session::new(42, TransferType::Stream);
        let debug_str = format!("{session:?}");
        assert!(debug_str.contains("42"));
        assert!(debug_str.contains("Stream"));
        assert!(debug_str.contains("closed: false"));
    }

    #[test]
    fn test_session_manager_debug_format() {
        let manager = SessionManager::new();
        let debug_str = format!("{manager:?}");
        assert!(debug_str.contains("count: 0"));
        assert!(debug_str.contains("closed: false"));
    }

    #[test]
    fn test_xudp_status_values() {
        assert_eq!(XudpStatus::Initializing as u8, 0);
        assert_eq!(XudpStatus::Active as u8, 1);
        assert_eq!(XudpStatus::Expiring as u8, 2);
    }

    #[test]
    fn test_session_error_display() {
        assert_eq!(format!("{}", SessionError::SessionClosed), "session is closed");
        assert_eq!(format!("{}", SessionError::ManagerClosed), "session manager is closed");
        assert_eq!(format!("{}", SessionError::SessionNotFound(42)), "session not found: 42");
    }

    // ========== 流量统计测试 ==========

    #[test]
    fn test_session_traffic_stats_initial() {
        let session = Session::new(1, TransferType::Stream);
        assert_eq!(session.uplink_bytes(), 0);
        assert_eq!(session.downlink_bytes(), 0);
    }

    #[test]
    fn test_session_traffic_stats_increment() {
        let session = Session::new(1, TransferType::Stream);
        session.add_uplink_bytes(100);
        session.add_downlink_bytes(200);
        assert_eq!(session.uplink_bytes(), 100);
        assert_eq!(session.downlink_bytes(), 200);
        session.add_uplink_bytes(50);
        session.add_downlink_bytes(150);
        assert_eq!(session.uplink_bytes(), 150);
        assert_eq!(session.downlink_bytes(), 350);
    }

    // ========== multi_thread runtime 锁迁移回归 ==========

    /// 模拟 vmess_over_mux_tcp_e2e 风格的并发场景：多 worker 线程同时
    /// register/get/unregister。`parking_lot::RwLock` 的 .read()/.write()
    /// 为同步短持锁，避免 multi_thread 下 `tokio::sync::Mutex` 的锁迁移。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::disallowed_methods, reason = "测试：并发 worker 压测任务")]
    async fn test_xudp_manager_concurrent_multi_thread_no_deadlock() {
        let manager = Arc::new(XUDPManager::new());
        let mut handles = Vec::new();
        for w in 0u8..8 {
            let m = Arc::clone(&manager);
            handles.push(tokio::spawn(async move {
                for i in 0u8..50 {
                    let id = [w, i, 0, 0, 0, 0, 0, 0];
                    m.register(XUDP::new(id)).await;
                    let _ = m.get(&id).await;
                    m.unregister(&id).await;
                }
            }));
        }
        for h in handles {
            h.await.expect("worker join");
        }
        assert_eq!(manager.len().await, 0);
    }
}
