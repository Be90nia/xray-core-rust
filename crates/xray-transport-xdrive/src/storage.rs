//! `Storage` 契约 + 构造分派 + 共享实例表。对应 Go `storage.go`。
//!
//! 归属（规划 §4.1）：对象名布局是 xdrive 的 wire 契约 → 协议方向件留本 crate。
//! [`SlotStore`] 是 Go `driveStorage` 槽位/媒体帧线协议面的 trait 形态（B5 环形
//! 槽位 v2 由 `slots.rs` 消费）。

use std::{collections::HashMap, fmt, io, sync::Arc, time::SystemTime};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::{config::Config, local::LocalStorage};

/// 临时件命名前缀：resolve 拒写、list 滤除（Go `tempPrefix`；Put 的临时件与
/// fsx 崩溃残留隔离于对象命名空间之外）。
pub const TEMP_PREFIX: &str = ".xdrive-tmp-";

/// 单条 list 结果（Go `Entry`）。`inline` 只有槽位/announce 内联载荷才有值；
/// local 后端恒 `None`。`created` / `drive_*` 仅 google-drive 列表填充
/// （Go `Entry.created` / `driveID` / `driveDescription` / `driveParentID`）。
#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub name: String,
    pub inline: Option<Vec<u8>>,
    /// 后端给出的创建时刻（已换算到本端时钟；Go `Entry.created`）。
    pub created: Option<SystemTime>,
    pub drive_id: String,
    pub drive_description: String,
    pub drive_parent_id: String,
}

/// 序号窗口列举结果（GH #732 / bd 8da8i）：只带序号落在 `[from, from + limit]`
/// 的条目，外加「窗口之后还有条目」位（读侧空洞判定用 `ahead`）。
#[derive(Debug, Default)]
pub struct SegmentWindow {
    pub entries: Vec<Entry>,
    /// 存在序号 > `from + limit` 的条目（列举没有把全部历史/全量目录拉回内存）。
    pub ahead: bool,
}

impl SegmentWindow {
    /// 从全量列举过滤窗口（缺省契约实现；远端分页后端应覆写为 start-after）。
    #[must_use]
    pub fn from_listing(listed: Vec<Entry>, from: i64, limit: usize) -> Self {
        let until = from.saturating_add(i64::try_from(limit).unwrap_or(i64::MAX));
        let mut window = Self { entries: Vec::new(), ahead: false };
        for entry in listed {
            let seq = match crate::wal::parse_entry(&entry.name) {
                Some(seq) => seq,
                None => match crate::wal::parse_commit_entry(&entry.name) {
                    Some(seq) => seq,
                    None => continue,
                },
            };
            if seq < from {
                continue; // 已消费的历史段：不占本轮状态
            }
            if seq > until {
                window.ahead = true;
                continue;
            }
            window.entries.push(entry);
        }
        window
    }
}

/// 对象存储后端契约（Go `Storage` 接口）。
///
/// 取消语义：Go 每方法带 ctx；Rust 侧取消由任务层的 scope 令牌表达（存储操作
/// 本身是短临界区，后端内部再处理各自的重试/预算——B2+ 云后端）。
#[async_trait]
pub trait Storage: Send + Sync {
    async fn put(&self, name: &str, data: &[u8]) -> io::Result<()>;

    /// 缺失 → [`ErrorKind::NotFound`](std::io::ErrorKind)（对齐 Go `errNotFound`
    /// 哨兵；调用方用 [`is_not_found`] 判定）。
    async fn get(&self, name: &str) -> io::Result<Vec<u8>>;

    /// 带上限读取（Go `adapterObjectLimit` 的 ctx 覆写面；template 据此把
    /// 响应体上限收到调用方额度，其余后端缺省忽略）。
    async fn get_limited(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        let _ = limit;
        self.get(name).await
    }

    /// 是否需要 WAL `.commit` 旁证（Go `requiresWALCommit`：仅 template 后端）。
    fn requires_wal_commit(&self) -> bool {
        false
    }

    async fn delete(&self, name: &str) -> io::Result<()>;

    /// 列出 prefix 一级目录下的条目（名不含路径；Go `os.ReadDir` 单级语义，
    /// 名称按字典序）。
    async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>>;

    /// 序号窗口列举（GH #732 / bd 8da8i）：只返回 `[from, from + limit]` 内的
    /// 条目 +「窗口之后还有条目」位，读侧不必把整段历史拉回内存。
    ///
    /// 缺省实现过滤 [`Storage::list`]（local/template/drive 的目录/查询本就单次
    /// 读取）；分页远端（S3）覆写为 start-after + 提前停页。
    async fn list_window(
        &self,
        prefix: &str,
        from: i64,
        limit: usize,
    ) -> io::Result<SegmentWindow> {
        Ok(SegmentWindow::from_listing(self.list(prefix).await?, from, limit))
    }

    async fn close(&self) -> io::Result<()>;

    /// 会话视图（Go `sessionStorage`）：云后端返回绑定 XMUX 连接池的会话存储
    /// （模板/token/缓存共享，连接面独立、`close` 归还池记账）；local 无连接
    /// 面 → `None`（原样返回）。
    fn session(&self) -> Option<Arc<dyn Storage>> {
        None
    }

    /// 槽位能力判定位（Go `storage.(slotStore)` 类型断言的等价口）。
    /// 仅 google-drive 有槽位能力。
    fn as_slot_store(&self) -> Option<&dyn SlotStore> {
        None
    }

    /// 槽位能力的所有权转移面（`as_slot_store` 的 Arc 形态）：环槽读写任务
    /// 需要 `'static` 的槽位存储句柄（Go 把 `slotStore` 以引用传给
    /// slotWriter/slotReader 的等价面）。仅 google-drive 覆写。
    fn slot_store(self: Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        None
    }
}

/// Drive 文件元数据（Go `driveFile`）。槽位/公告对象除 `description` 外还携带
/// `properties` / 名字 / 父目录等确认字段。
#[derive(Debug, Clone, Default)]
pub struct DriveFile {
    pub properties: HashMap<String, String>,
    pub mime_type: String,
    pub trashed: bool,
    pub created_time: String,
    pub id: String,
    pub name: String,
    pub description: String,
    pub parents: Vec<String>,
}

impl DriveFile {
    /// Go `driveFile.regular`：非 Google 原生文档（对象创建用 `application/octet-stream`）。
    #[must_use]
    pub fn regular(&self) -> bool {
        !self.mime_type.is_empty() && !self.mime_type.starts_with("application/vnd.google-apps.")
    }
}

/// Drive 写回确认钩子（Go `driveWriteCredit`）：写后读回确认等待期间，可由
/// 缓存命中或对端信用先行判定成功，避免整段宽限窗空等。
#[async_trait]
pub trait WriteCreditCheck: Send + Sync {
    /// 已缓存/带内信用是否已证实该帧（Go `cached()`）。
    fn cached(&self) -> bool;
    /// 主动读对端水位线核验（Go `poll(ctx)`）。
    async fn poll(&self) -> io::Result<bool>;
}

/// 环形槽位 + 媒体帧存储契约（Go `*driveStorage` 的槽位读写面）。
#[async_trait]
pub trait SlotStore: Send + Sync {
    /// 预留 `2*(depth+1)+1` 个槽位/公告对象 ID（Go `takeIDs` → `generateIds`）。
    async fn take_ids(&self, depth: usize) -> io::Result<Vec<String>>;

    /// 按 id 读对象元数据（Go `readFile`；字段列表逗号分隔）。
    async fn read_file(&self, id: &str, fields: &str) -> io::Result<DriveFile>;

    /// 写对象（Go `writeFile`）：`name` 非空 = 创建（展平名字），空 = PATCH 既有
    /// id；`payload` 非空 = multipart（`tag` 为每 256KiB 块前缀的 8B 序列 tag）。
    async fn write_file(
        &self,
        id: &str,
        name: &str,
        file: DriveFile,
        payload: Option<&[u8]>,
        tag: &[u8],
        check_ack: Option<Arc<dyn WriteCreditCheck>>,
    ) -> io::Result<()>;

    /// 流式读一帧媒体体（Go `readFrameStream`）：256KiB 块 8B tag + Range 续传。
    async fn read_frame_stream(
        &self,
        id: &str,
        frame: &crate::slots::SlotFrame,
        out: tokio::sync::mpsc::Sender<Vec<u8>>,
        verified: Arc<std::sync::atomic::AtomicI64>,
    ) -> io::Result<()>;

    /// 从公告条目读并解码环（Go `readRing`）；不合法 → `Ok(None)`。
    async fn read_ring(
        &self,
        session: &str,
        entry: &Entry,
    ) -> io::Result<Option<crate::slots::Ring>>;

    /// 认领下行环末槽位（写 `xdriveAccepted` 属性，Go `claimAnnouncement`）。
    async fn claim_announcement(
        &self,
        table: &mut crate::slots::SlotTable,
        owner: &str,
    ) -> io::Result<()>;

    /// 目录列举（Go `lookup`）：`cleanup=false` 列目录条目；`cleanup=true` 列
    /// 待删物理 id（键为 id，含空键占位）。仅 `sessions`/`streams` 及其清理面。
    async fn lookup(&self, path: &str, cleanup: bool) -> io::Result<HashMap<String, Entry>>;

    /// 按物理 id 删对象（Go `deleteFile`）；404 视为成功。
    async fn delete_file(&self, id: &str) -> io::Result<()>;

    /// 读媒体体（Go `getMedia`），带上限。
    async fn get_media(&self, id: &str, limit: usize) -> io::Result<Vec<u8>>;

    /// Drive 共享冷却窗是否生效（Go `rideStorage.cooling`；环槽读写据此让路）。
    fn cooling(&self) -> bool;

    /// 该 id 是否仍在对端预选未核验集合中（Go `driveStorage.unchecked.Load`）。
    fn is_unchecked(&self, _id: &str) -> bool {
        false
    }

    /// 是否 Drive `appDataFolder` 空间（Go `drive.space == "appDataFolder"`）：
    /// 公告清理据此按物理 file id 删除而非按名字再查。
    fn app_data_folder(&self) -> bool {
        false
    }

    /// 媒体读并发车道数（Go `len(store.pools[mediaLane].lanes)`，至少 4）。
    fn media_lanes(&self) -> usize {
        4
    }
}

/// 「对象不存在」哨兵（Go `errNotFound`）。
pub fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "object not found")
}

/// 是否「对象不存在」（Go `err == errNotFound` 判定）。
#[must_use]
pub fn is_not_found(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

macro_rules! typed_error {
    ($name:ident, $text:expr) => {
        #[derive(Debug)]
        pub struct $name;

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($text)
            }
        }

        impl std::error::Error for $name {}
    };
}

typed_error!(DriveSizeError, "Drive response exceeds size limit");
typed_error!(DriveScopeError, "Drive file does not belong to the announced session");
typed_error!(DriveRangeError, "Drive range not yet available");
typed_error!(InvalidCreditError, "invalid receiver watermark");
typed_error!(AnnouncementClaimedError, "Drive announcement already claimed");

/// 模板适配层永久错误（Go `adapterPermanentError`）：不可重试的配置/响应缺陷。
#[derive(Debug)]
pub struct AdapterPermanentError(pub String);
impl fmt::Display for AdapterPermanentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for AdapterPermanentError {}

/// 拒收上传载荷（Go `refusedPayload`，400/413 on POST/PATCH）：不可重试/不可覆写。
#[derive(Debug)]
pub struct RefusedPayloadError(pub String);
impl fmt::Display for RefusedPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RefusedPayloadError {}

/// 可重放的创建失败（Go `retryableDriveCreate`）：POST 5xx 可换生成 ID 重放一次。
#[derive(Debug)]
pub struct RetryableDriveCreateError(pub String);
impl fmt::Display for RetryableDriveCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RetryableDriveCreateError {}

pub(crate) fn drive_size_error() -> io::Error {
    io::Error::other(DriveSizeError)
}
pub(crate) fn drive_scope_error() -> io::Error {
    io::Error::other(DriveScopeError)
}
pub(crate) fn drive_range_error() -> io::Error {
    io::Error::other(DriveRangeError)
}
pub(crate) fn invalid_credit_error() -> io::Error {
    io::Error::other(InvalidCreditError)
}
pub(crate) fn announcement_claimed_error() -> io::Error {
    io::Error::other(AnnouncementClaimedError)
}
pub(crate) fn refused_payload_error(message: impl Into<String>) -> io::Error {
    io::Error::other(RefusedPayloadError(message.into()))
}
pub(crate) fn retryable_create_error(message: impl Into<String>) -> io::Error {
    io::Error::other(RetryableDriveCreateError(message.into()))
}
pub(crate) fn adapter_permanent_error(message: impl Into<String>) -> io::Error {
    io::Error::other(AdapterPermanentError(message.into()))
}
#[must_use]
pub(crate) fn is_adapter_permanent(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<AdapterPermanentError>())
}

#[must_use]
pub(crate) fn is_drive_size(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<DriveSizeError>())
}

#[must_use]
pub(crate) fn is_drive_scope(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<DriveScopeError>())
}
#[must_use]
pub(crate) fn is_drive_range(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<DriveRangeError>())
}
#[must_use]
pub(crate) fn is_invalid_credit(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<InvalidCreditError>())
}
#[must_use]
pub(crate) fn is_announcement_claimed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<AnnouncementClaimedError>())
}
#[must_use]
pub(crate) fn is_refused_payload(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<RefusedPayloadError>())
}
#[must_use]
pub(crate) fn is_retryable_create(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<RetryableDriveCreateError>())
}

/// 该 `service` 是否提供槽位后端（`Storage::as_slot_store` 的覆写面：当前仅
/// google-drive）。[`new_storage`] 的槽位分支与 [`Params::for_config`] 的归一化
/// 共用本判据——装配期账本拿不到后端句柄，按 service 名判定时不得另写一份名单。
///
/// 名单取自 `config::DRIVE_SERVICES`（服务名单一源，配置期 3-secrets 校验同源）——
/// 禁在此另写一份 `matches!`。
///
/// [`Params::for_config`]: crate::params::Params::for_config
#[must_use]
pub fn service_has_slots(service: &str) -> bool {
    crate::config::DRIVE_SERVICES.contains(&service)
}

/// 按流设置构造后端（Go `newStorage`），返回带 root 计数的持有者。
///
/// 非 local 且无 finalmask 掩码的后端按 [`share_key`] 进程级去重；命中即共享
/// 同一后端并累加 root 计数；末持有者 `release` 后摘除并调用后端 `Close`。
pub fn new_storage_owner(
    settings: &xray_transport::dialer::StreamSettings,
) -> io::Result<Arc<StorageOwner>> {
    // Go `testStorageFactory`：测试替换后端工厂（生产恒 None）。测试后端不走共享表。
    let factory = TEST_FACTORY.read().clone();
    if let Some(factory) = factory {
        let backend = factory(settings)?;
        return Ok(StorageOwner::new(backend, String::new()));
    }
    let config = Config::from_settings(settings)?;
    if let Some(key) = sharing_key(settings, &config) {
        let mut table = SHARED.lock();
        if let Some(owner) = table.owners.get(&key).cloned() {
            owner.hold_locked("", 1);
            return Ok(owner);
        }
        let backend = build_backend(settings, &config)?;
        let owner = StorageOwner::new(backend, key.clone());
        table.owners.insert(key, Arc::clone(&owner));
        return Ok(owner);
    }
    let backend = build_backend(settings, &config)?;
    Ok(StorageOwner::new(backend, String::new()))
}

fn build_backend(
    settings: &xray_transport::dialer::StreamSettings,
    config: &Config,
) -> io::Result<Arc<dyn Storage>> {
    match config.service.as_str() {
        "local" => Ok(Arc::new(LocalStorage::new(&config.remote_folder)?)),
        service if service_has_slots(service) => {
            Ok(Arc::new(crate::drive::DriveStorage::new(settings, config)?))
        },
        "template" => Ok(Arc::new(crate::template::TemplateStorage::new(settings, config)?)),
        "s3" => Ok(Arc::new(crate::s3::S3Storage::new(settings, config)?)),
        other => Err(io::Error::other(format!("unsupported service: {other}"))),
    }
}

/// 按流设置构造后端（兼容面：返回 root 持有者的 `Storage` 视图，不自动释放 root）。
///
/// 生产路径（dial/serve）用 [`new_storage_owner`] 显式 `session`/`release`。
pub fn new_storage(
    settings: &xray_transport::dialer::StreamSettings,
) -> io::Result<Arc<dyn Storage>> {
    Ok(new_storage_owner(settings)? as Arc<dyn Storage>)
}

// ── 测试替换工厂（Go `testStorageFactory`）────────────────────────────────
//
// Go：`atomic.Pointer[func(config) (Storage, error)]`，nil in production。Rust 面
// 以进程级 RwLock<Option<Arc<dyn Fn>>> 承载；仅集成测试注入（dial/serve →
// new_storage 的入口替换），`reset_test_storage_factory` 收尾恢复。

type TestStorageFactory = Arc<
    dyn Fn(&xray_transport::dialer::StreamSettings) -> io::Result<Arc<dyn Storage>> + Send + Sync,
>;

static TEST_FACTORY: std::sync::LazyLock<parking_lot::RwLock<Option<TestStorageFactory>>> =
    std::sync::LazyLock::new(|| parking_lot::RwLock::new(None));

/// 注册测试替换工厂（Go `testStorageFactory.Store` 的等价面；仅测试注入）。
#[doc(hidden)]
pub fn set_test_storage_factory(factory: TestStorageFactory) {
    *TEST_FACTORY.write() = Some(factory);
}

/// 撤销测试替换工厂（Go 测试 cleanup 恢复 nil 的等价面）。
#[doc(hidden)]
pub fn reset_test_storage_factory() {
    *TEST_FACTORY.write() = None;
}

/// 会话存储（Go `sessionStorage` 的直接会话视图面；生产 dial/serve 走
/// [`StorageOwner::session`] 租约）。云后端返回会话视图，其余原样返回。
#[must_use]
pub fn session_storage(storage: Arc<dyn Storage>) -> Arc<dyn Storage> {
    storage.session().unwrap_or(storage)
}

// ── 共享实例表（Go `shared`/`shareKey`/`storageOwner`/`resetSharedStorage`）────

struct SharedTable {
    owners: HashMap<String, Arc<StorageOwner>>,
}

static SHARED: std::sync::LazyLock<parking_lot::Mutex<SharedTable>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(SharedTable { owners: HashMap::new() }));

/// 共享实例去重键（Go `shareKey`）：JSON profile（字段/元素边界保留、map 键有序）
/// 覆盖 Template/Xmux/TLS/Socket/Quic/Destination/S3；sha256 hex。
#[must_use]
pub fn share_key(
    settings: Option<&xray_transport::dialer::StreamSettings>,
    config: &Config,
) -> String {
    let mut profile = vec![
        serde_json::json!(config.service),
        serde_json::json!(config.remote_folder),
        config.template.clone().unwrap_or(serde_json::Value::Null),
        serde_json::json!(config.secrets),
        config.xmux.clone().unwrap_or(serde_json::Value::Null),
        serde_json::json!(settings.map_or("", |s| s.security.as_str())),
        settings.and_then(|s| s.security_json.clone()).unwrap_or(serde_json::Value::Null),
        settings.and_then(|s| s.sockopt_json.clone()).unwrap_or(serde_json::Value::Null),
        settings
            .and_then(|s| s.finalmask_json.as_ref())
            .and_then(|f| f.get("quicParams"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    ];
    if let Some((address, port)) = settings.and_then(|s| s.fronting.as_ref()) {
        profile.push(serde_json::json!(format!("tcp:{address}:{port}")));
    }
    if let Some(s3) = config.s3.as_ref() {
        let get = |k: &str| s3.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let path_style = s3.get("pathStyle").and_then(|v| v.as_bool()).unwrap_or(false);
        let region = get("region");
        profile.push(serde_json::json!(get("endpoint")));
        profile.push(serde_json::json!(if region.is_empty() {
            "us-east-1".to_string()
        } else {
            region
        }));
        profile.push(serde_json::json!(get("bucket")));
        profile.push(serde_json::json!(path_style));
    }
    let bytes = serde_json::to_vec(&profile).unwrap_or_default();
    let sum = Sha256::digest(&bytes);
    std_ext::encode::hex_encode(&sum, std_ext::encode::HexCase::Lower)
}

fn finalmask_has_masks(settings: &xray_transport::dialer::StreamSettings) -> bool {
    let Some(fm) = settings.finalmask_json.as_ref() else { return false };
    let non_empty =
        |key: &str| fm.get(key).and_then(|v| v.as_array()).is_some_and(|arr| !arr.is_empty());
    non_empty("tcp") || non_empty("udp")
}

/// 共享键（Go `newStorage` 条件）：local 与带 finalmask 掩码的配置不共享。
fn sharing_key(
    settings: &xray_transport::dialer::StreamSettings,
    config: &Config,
) -> Option<String> {
    if config.service == "local" || finalmask_has_masks(settings) {
        return None;
    }
    Some(share_key(Some(settings), config))
}

/// 共享后端持有者（Go `storageOwner`）：空 ID 计 root（Dial/Listener）；会话 ID
/// 计连接或独占清理标记（-1）。
pub struct StorageOwner {
    backend: Arc<dyn Storage>,
    key: String,
    sessions: parking_lot::Mutex<HashMap<String, i64>>,
}

impl StorageOwner {
    /// 新建持有者（root 计数 1）；仅测试/分派内部使用。
    pub(crate) fn new(backend: Arc<dyn Storage>, key: String) -> Arc<Self> {
        let mut sessions = HashMap::new();
        sessions.insert(String::new(), 1);
        Arc::new(Self { backend, key, sessions: parking_lot::Mutex::new(sessions) })
    }

    fn hold_locked(&self, id: &str, delta: i64) -> bool {
        let mut sessions = self.sessions.lock();
        let n = sessions.get(id).copied().unwrap_or(0);
        if n < 0 || (n > 0 && delta < 0) {
            return false;
        }
        let next = n + delta;
        if next == 0 {
            sessions.remove(id);
        } else {
            sessions.insert(id.to_string(), next);
        }
        true
    }

    /// 计数变动（Go `hold`）：独占清理标记 `delta=-1` 要求当前位置无持有者。
    pub fn hold(&self, id: &str, delta: i64) -> bool {
        let _table = SHARED.lock();
        self.hold_locked(id, delta)
    }

    /// 计数回退与末持有者收尾（Go `release`）：先摘表再调后端 `Close`。
    pub async fn release(&self, id: &str) -> io::Result<()> {
        let should_close = {
            let mut table = SHARED.lock();
            let mut sessions = self.sessions.lock();
            let next = sessions.get(id).copied().unwrap_or(0) - 1;
            if next <= 0 {
                sessions.remove(id);
            } else {
                sessions.insert(id.to_string(), next);
            }
            let empty = sessions.is_empty();
            if empty
                && !self.key.is_empty()
                && table.owners.get(&self.key).is_some_and(|owner| {
                    std::ptr::eq(Arc::as_ptr(owner), self as *const StorageOwner)
                })
            {
                table.owners.remove(&self.key);
            }
            empty
        };
        if should_close { self.backend.close().await } else { Ok(()) }
    }

    /// 当前持有计数（Go `storage.sessions[id]` 读侧；prune/测试观测用）。
    #[must_use]
    pub fn session_count(&self, id: &str) -> i64 {
        let _table = SHARED.lock();
        self.sessions.lock().get(id).copied().unwrap_or(0)
    }

    /// 会话租约（Go `session(id)`）：`errSessionInUse` 拒绝活会话/清理中的 ID；
    /// 返回的会话视图 `close()` 时归还子视图并减计数。
    pub fn session(self: &Arc<Self>, id: &str) -> io::Result<Arc<dyn Storage>> {
        let held = {
            let _table = SHARED.lock();
            self.hold_locked(id, 1)
        };
        if !held {
            return Err(io::Error::other("session is live or already being collected"));
        }
        let child = self.backend.session().unwrap_or_else(|| Arc::clone(&self.backend));
        Ok(Arc::new(SessionLeaseStorage {
            owner: Arc::clone(self),
            id: id.to_string(),
            child,
            closed: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// 底层后端句柄（collector 的整会话删除面）。
    #[must_use]
    pub fn backend(&self) -> &Arc<dyn Storage> {
        &self.backend
    }

    /// 槽位能力句柄（上层 `slot_store` 所有权转移）。
    pub fn slot_store_arc(self: &Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        Arc::clone(&self.backend).slot_store()
    }
}

#[async_trait]
impl Storage for StorageOwner {
    async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
        self.backend.put(name, data).await
    }

    async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
        self.backend.get(name).await
    }

    async fn get_limited(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.backend.get_limited(name, limit).await
    }

    async fn delete(&self, name: &str) -> io::Result<()> {
        self.backend.delete(name).await
    }

    async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
        self.backend.list(prefix).await
    }

    async fn list_window(
        &self,
        prefix: &str,
        from: i64,
        limit: usize,
    ) -> io::Result<SegmentWindow> {
        self.backend.list_window(prefix, from, limit).await
    }

    async fn close(&self) -> io::Result<()> {
        self.release("").await
    }

    fn requires_wal_commit(&self) -> bool {
        self.backend.requires_wal_commit()
    }

    fn as_slot_store(&self) -> Option<&dyn SlotStore> {
        self.backend.as_slot_store()
    }

    fn slot_store(self: Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        self.slot_store_arc()
    }
}

/// 会话租约视图（Go `session()` 子后端 + `release` 闭包）：`close` 恰一次归还。
struct SessionLeaseStorage {
    owner: Arc<StorageOwner>,
    id: String,
    child: Arc<dyn Storage>,
    closed: std::sync::atomic::AtomicBool,
}

impl SessionLeaseStorage {
    fn lease_slot_store(&self) -> Option<&dyn SlotStore> {
        self.child.as_slot_store()
    }
}

#[async_trait]
impl Storage for SessionLeaseStorage {
    async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
        self.child.put(name, data).await
    }

    async fn get(&self, name: &str) -> io::Result<Vec<u8>> {
        self.child.get(name).await
    }

    async fn get_limited(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.child.get_limited(name, limit).await
    }

    async fn delete(&self, name: &str) -> io::Result<()> {
        self.child.delete(name).await
    }

    async fn list(&self, prefix: &str) -> io::Result<Vec<Entry>> {
        self.child.list(prefix).await
    }

    async fn list_window(
        &self,
        prefix: &str,
        from: i64,
        limit: usize,
    ) -> io::Result<SegmentWindow> {
        self.child.list_window(prefix, from, limit).await
    }

    async fn close(&self) -> io::Result<()> {
        if self.closed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let child_result = self.child.close().await;
        let release_result = self.owner.release(&self.id).await;
        child_result.and(release_result)
    }

    fn requires_wal_commit(&self) -> bool {
        self.child.requires_wal_commit()
    }

    fn as_slot_store(&self) -> Option<&dyn SlotStore> {
        self.lease_slot_store()
    }

    fn slot_store(self: Arc<Self>) -> Option<Arc<dyn SlotStore>> {
        Arc::clone(&self.child).slot_store()
    }
}

/// 进程级共享实例获取（Go `sharedStorage` 兼容面）：命中复用并累加 root 计数。
pub fn shared_storage(
    settings: Option<&xray_transport::dialer::StreamSettings>,
    config: &Config,
    build: impl FnOnce() -> io::Result<Arc<dyn Storage>>,
) -> io::Result<Arc<dyn Storage>> {
    let key = share_key(settings, config);
    let mut table = SHARED.lock();
    if let Some(owner) = table.owners.get(&key).cloned() {
        owner.hold_locked("", 1);
        return Ok(owner as Arc<dyn Storage>);
    }
    let backend = build()?;
    let owner = StorageOwner::new(backend, key.clone());
    table.owners.insert(key, Arc::clone(&owner));
    Ok(owner as Arc<dyn Storage>)
}

/// 清空共享实例表（Go `resetSharedStorage`；测试隔离用）。
pub fn reset_shared_storage() {
    SHARED.lock().owners.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(service: &str, folder: &str) -> Config {
        Config {
            service: service.to_string(),
            remote_folder: folder.to_string(),
            ..Config::default()
        }
    }

    #[test]
    fn share_key_distinguishes_service_and_folder() {
        let a = share_key(None, &config("local", "/tmp/a"));
        let b = share_key(None, &config("local", "/tmp/b"));
        let c = share_key(None, &config("s3", "/tmp/a"));
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn share_key_covers_secrets_and_security() {
        let mut with_secret = config("local", "/x");
        with_secret.secrets = vec!["tok".to_string()];
        let base = share_key(None, &config("local", "/x"));
        let sec = share_key(None, &with_secret);
        let mut settings = xray_transport::dialer::StreamSettings::tcp();
        settings.security = "tls".to_string();
        let tls = share_key(Some(&settings), &config("local", "/x"));
        assert_ne!(base, sec);
        assert_ne!(base, tls);
    }

    /// Go profile：Template/Xmux/TLS/Socket/Quic/Destination/S3 逐维区分。
    #[test]
    fn share_key_profile_covers_adapter_dimensions() {
        let base_cfg = config("template", "folder");
        let base = share_key(None, &base_cfg);

        let mut varied = base_cfg.clone();
        varied.template = Some(serde_json::json!({"put": {"url": "http://x"}}));
        assert_ne!(share_key(None, &varied), base, "template must enter the profile");
        let mut varied = base_cfg.clone();
        varied.xmux = Some(serde_json::json!({"maxConnections": {"from": 2, "to": 2}}));
        assert_ne!(share_key(None, &varied), base, "xmux must enter the profile");
        let mut varied = base_cfg.clone();
        varied.secrets = vec!["tok".to_string()];
        assert_ne!(share_key(None, &varied), base, "secrets must enter the profile");

        let mut settings = xray_transport::dialer::StreamSettings::tcp();
        let plain = share_key(Some(&settings), &base_cfg);
        settings.security = "tls".to_string();
        assert_ne!(share_key(Some(&settings), &base_cfg), plain, "security type must differ");
        settings.security_json = Some(serde_json::json!({"serverName": "relay"}));
        assert_ne!(share_key(Some(&settings), &base_cfg), plain, "tls settings must differ");
        settings.security = String::new();
        settings.security_json = None;
        settings.sockopt_json = Some(serde_json::json!({"tcpKeepAliveInterval": 5}));
        assert_ne!(share_key(Some(&settings), &base_cfg), plain, "socket settings must differ");
        settings.sockopt_json = None;
        settings.finalmask_json = Some(serde_json::json!({"quicParams": {"congestion": "bbr"}}));
        assert_ne!(share_key(Some(&settings), &base_cfg), plain, "quic params must differ");
        settings.finalmask_json = None;
        settings.fronting = Some((xray_common::net::address::Address::new_domain("relay"), 443));
        assert_ne!(share_key(Some(&settings), &base_cfg), plain, "fronting must differ");

        let mut s3 = config("s3", "folder");
        s3.s3 = Some(serde_json::json!({
            "endpoint": "http://e", "region": "", "bucket": "b", "pathStyle": true
        }));
        let first = share_key(None, &s3);
        s3.s3 = Some(serde_json::json!({
            "endpoint": "http://e2", "region": "eu", "bucket": "b2", "pathStyle": false
        }));
        assert_ne!(share_key(None, &s3), first, "s3 fields must differ");
        assert_ne!(first, base);
    }

    static SHARED_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn shared_storage_reuses_instance() {
        let _guard = SHARED_TEST_LOCK.lock().await;
        reset_shared_storage();
        let root = std::env::temp_dir().join(format!("xdrive-shared-{}", std::process::id()));
        let c = config("local", root.to_string_lossy().as_ref());
        let first = shared_storage(None, &c, || Ok(Arc::new(LocalStorage::new(&c.remote_folder)?)))
            .unwrap();
        let second =
            shared_storage(None, &c, || panic!("build must not run for a cached key")).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        reset_shared_storage();
        let _ = std::fs::remove_dir_all(root);
    }

    fn template_owner_settings() -> xray_transport::dialer::StreamSettings {
        xray_transport::dialer::StreamSettings::from_json(Some(&serde_json::json!({
            "network": "xdrive",
            "xdriveSettings": {
                "service": "template",
                "remoteFolder": "folder",
                "template": {
                    "flatten": false,
                    "put": {"method": "PUT", "url": "http://127.0.0.1:1/put/{name}"},
                    "get": {"method": "GET", "url": "http://127.0.0.1:1/get/{name}"},
                    "delete": {"method": "DELETE", "url": "http://127.0.0.1:1/del/{name}"},
                    "list": {
                        "method": "GET",
                        "url": "http://127.0.0.1:1/list?prefix={prefix}",
                        "namesRegex": "\"n\":\"([^\"]+)\""
                    }
                }
            }
        })))
    }

    /// Go `storageOwner`：同 profile 共享、租约/独占清理互斥、末持有者摘表关闭。
    #[tokio::test]
    async fn owner_shares_and_closes_on_last_release() {
        let _guard = SHARED_TEST_LOCK.lock().await;
        reset_shared_storage();
        let settings = template_owner_settings();
        let first = new_storage_owner(&settings).unwrap();
        let second = new_storage_owner(&settings).unwrap();
        assert!(Arc::ptr_eq(&first, &second), "same profile must share one owner");
        assert_eq!(second.session_count(""), 2);

        let lease = second.session("s1").unwrap();
        assert_eq!(second.session_count("s1"), 1);
        assert!(!second.hold("s1", -1), "a live session must block the cleanup lease");

        let mut masked = settings.clone();
        masked.finalmask_json = Some(serde_json::json!({"tcp": [{"type": "sudoku"}]}));
        let masked_owner = new_storage_owner(&masked).unwrap();
        assert!(!Arc::ptr_eq(&masked_owner, &second), "finalmask profiles must not share");

        let local_root =
            std::env::temp_dir().join(format!("xdrive-owner-local-{}", std::process::id()));
        let local_settings =
            xray_transport::dialer::StreamSettings::from_json(Some(&serde_json::json!({
                "network": "xdrive",
                "xdriveSettings": {
                    "service": "local",
                    "remoteFolder": local_root.to_string_lossy()
                }
            })));
        let l1 = new_storage_owner(&local_settings).unwrap();
        let l2 = new_storage_owner(&local_settings).unwrap();
        assert!(!Arc::ptr_eq(&l1, &l2), "local stores must not share");

        first.release("").await.unwrap();
        second.release("").await.unwrap();
        masked_owner.release("").await.unwrap();
        l1.release("").await.unwrap();
        l2.release("").await.unwrap();
        let _ = std::fs::remove_dir_all(local_root);

        let third = new_storage_owner(&settings).unwrap();
        assert!(Arc::ptr_eq(&third, &second), "the session lease must keep the owner shared");
        third.release("").await.unwrap();
        lease.close().await.unwrap();
        assert_eq!(second.session_count(""), 0);

        let fourth = new_storage_owner(&settings).unwrap();
        assert!(!Arc::ptr_eq(&fourth, &second), "last release must evict the shared owner");
        fourth.release("").await.unwrap();
        reset_shared_storage();
    }
}
