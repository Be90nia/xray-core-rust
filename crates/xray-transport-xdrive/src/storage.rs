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
            let Some(seq) = crate::wal::parse_entry(&entry.name) else { continue };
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

/// 按流设置构造后端（Go `newStorage`）。
///
/// `local` 直建；`template` 经共享实例表去重（Go `sharedStorage`）——dial/serve
/// 同配置共享同一后端与 XMUX 连接池；`s3`/`google-drive` 随 B3/B4 接入。
pub fn new_storage(
    settings: &xray_transport::dialer::StreamSettings,
) -> io::Result<Arc<dyn Storage>> {
    // Go `testStorageFactory`：测试替换后端工厂（生产恒 None）。
    let factory = TEST_FACTORY.read().clone();
    if let Some(factory) = factory {
        return factory(settings);
    }
    let config = Config::from_settings(settings)?;
    match config.service.as_str() {
        "local" => Ok(Arc::new(LocalStorage::new(&config.remote_folder)?)),
        service if service_has_slots(service) => shared_storage(Some(settings), &config, || {
            Ok(Arc::new(crate::drive::DriveStorage::new(settings, &config)?))
        }),
        "template" => shared_storage(Some(settings), &config, || {
            Ok(Arc::new(crate::template::TemplateStorage::new(settings, &config)?))
        }),
        // s3 分派臂：XdriveB3 移交（bd hjtlk B3；构造在 S3Storage::new 内 fail-visible）。
        "s3" => shared_storage(Some(settings), &config, || {
            Ok(Arc::new(crate::s3::S3Storage::new(settings, &config)?))
        }),
        other => Err(io::Error::other(format!("unsupported service: {other}"))),
    }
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

/// 会话存储（Go `sessionStorage`）：云后端返回会话视图（走 XMUX 连接池），
/// 其余原样返回（Dial 每会话、Listener 每接受连接各取一次）。
#[must_use]
pub fn session_storage(storage: Arc<dyn Storage>) -> Arc<dyn Storage> {
    storage.session().unwrap_or(storage)
}

// ── 共享实例表（Go `shared`/`sharedStorage`/`shareKey`/`resetSharedStorage`）──
//
// 云后端按 share_key 进程级去重（token/连接复用）：B2 起 `template` 分派臂消费
// （`new_storage`），dial 与 serve 同配置共享同一后端实例与 XMUX 连接池。

static SHARED: std::sync::LazyLock<parking_lot::Mutex<HashMap<String, Arc<dyn Storage>>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

/// 共享实例去重键（Go `shareKey`）：service/remoteFolder/s3 三元/secrets/
/// security 类型/destination 以 `\0` 连接后 sha256 hex（禁 FNV/XXH——非加密摘要
/// 做凭据键会引入可碰撞面）。
#[must_use]
pub fn share_key(
    settings: Option<&xray_transport::dialer::StreamSettings>,
    config: &Config,
) -> String {
    let mut parts: Vec<String> = vec![config.service.clone(), config.remote_folder.clone()];
    if let Some(s3) = config.s3.as_ref() {
        // s3 子对象 B3 才强类型化；去重键按 Go 字段直读（缺省空串 + region 缺省）。
        let get = |k: &str| s3.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let path_style = s3.get("pathStyle").and_then(|v| v.as_bool()).unwrap_or(false);
        parts.push(get("endpoint"));
        parts.push(if get("region").is_empty() { "us-east-1".to_string() } else { get("region") });
        parts.push(get("bucket"));
        parts.push(if path_style { "path-style" } else { "virtual-hosted-style" }.to_string());
    }
    parts.extend(config.secrets.iter().cloned());
    if let Some(settings) = settings {
        parts.push(settings.security.clone());
        if let Some((address, port)) = settings.fronting.as_ref() {
            parts.push(format!("{address}:{port}"));
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(parts.join("\x00"));
    let sum = hasher.finalize();
    std_ext::encode::hex_encode(&sum, std_ext::encode::HexCase::Lower)
}

/// 进程级共享实例获取（Go `sharedStorage`）：命中即复用，未命中 build 后入表。
pub fn shared_storage(
    settings: Option<&xray_transport::dialer::StreamSettings>,
    config: &Config,
    build: impl FnOnce() -> io::Result<Arc<dyn Storage>>,
) -> io::Result<Arc<dyn Storage>> {
    let key = share_key(settings, config);
    let mut table = SHARED.lock();
    if let Some(storage) = table.get(&key) {
        return Ok(Arc::clone(storage));
    }
    let storage = build()?;
    table.insert(key, Arc::clone(&storage));
    Ok(storage)
}

/// 清空共享实例表（Go `resetSharedStorage`；测试隔离用）。
pub fn reset_shared_storage() {
    SHARED.lock().clear();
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

    #[test]
    fn shared_storage_reuses_instance() {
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
}
