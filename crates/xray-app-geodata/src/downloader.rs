//! HTTP 下载 trait + 调度注入。
//!
//! 对应 Go `app/geodata/download.go` 的 `downloader` + `idleConn` + `http.Client`。
//! 传输面 = HTTP/2 over TLS（Go `x/net/http2.Transport`）+ Chrome uTLS 指纹
//! （Go `utls.HelloChrome_Auto`）；socket 获取经注入的 [`GeodataDialer`]
//! （Go `tagged.Dialer`），下载器不直连。

use std::{
    future::Future,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use h2::RecvStream;
use http::{HeaderMap, StatusCode, header};
use parking_lot::RwLock;
use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::{CancelSource, CancelToken};
use tokio::runtime::{Handle, Runtime};
use url::Url;
use xray_common::platform::filesystem::validate_local_name;
use xray_frame::reload::{CommitToken, PreparedApply, ReloadError, RetiredApply};
use xray_geodata::{
    loader::AssetOverrides,
    matcher::{
        domain::{DOMAIN_REG, PreparedDomainReload},
        ip::{IP_REG, PreparedIpReload},
    },
};
use xray_tls::{ConnInterface, btls_client::BtlsConn, fingerprint::Fingerprint};
use xray_transport::connection::Connection;

use crate::{
    config::GeodataAsset,
    error::GeodataError,
    swap::{Stage, clean, swap_all},
};

/// 资产下载的 TCP 连接建立面（Go `tagged.Dialer`）。
///
/// 装配层（xray-core）用 Instance Dispatcher 实现并注入；`outbound = None`
/// 表示走正常路由（Go 空 tag 同义），`Some(tag)` 是显式 forced-tag
/// （`SkipDNSResolve=true`，防递归路由）。
///
/// 下载器只消费该 trait，不再直连 `TcpStream::connect`（GH #409）。
pub trait GeodataDialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        outbound: Option<&'a str>,
    ) -> GeodataDialFuture<'a>;
}

/// [`GeodataDialer::dial`] 的返回形状（命名类型替代行内嵌套，clippy::type_complexity）。
pub type GeodataDialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, GeodataError>> + Send + 'a>>;

/// 对应 Go `downloader.downloadOne`。
pub trait AssetDownloader: Send + Sync {
    /// 把 url 内容**追加**到指定的 temp 文件路径。
    ///
    /// staging（`stage_download`）已在该文件写入 Go `luaGuardHeader`，故实现必须
    /// 追加而非截断（Go `downloadOne` 同形态：头先落盘，正文 `io.Copy` 续写）。
    fn download_to(&self, url: &str, temp_path: &std::path::Path) -> Result<(), GeodataError>;

    /// 解析 asset.file 为本地目标路径。
    ///
    /// 对应 Go `filesystem.ResolveAsset(asset.File)`。
    fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError>;

    /// 中止在途下载（Go `downloader.ctx` 取消：Instance/Feature close 时在途 fetch
    /// 立即结束）。幂等、单向（取消后不再复位）。
    ///
    /// 缺省 no-op：注入实现若没有可取消的阻塞 IO 则无需覆盖。
    fn cancel_in_flight(&self) {}

    /// 注入 Dispatcher 背书的拨号器 + 配置的 outbound tag（Go `newClient` 的
    /// `tagged.Dialer` + `outbound`）。缺省 no-op（测试替身无网络面）。
    fn install_geodata_dialer(&self, _dialer: Arc<dyn GeodataDialer>, _outbound: &str) {}

    /// 生产实现需要 dialer（装配期缺位 = 拒启）；测试替身返回 false。
    fn requires_geodata_dialer(&self) -> bool {
        false
    }

    /// dialer 是否已注入。
    fn has_geodata_dialer(&self) -> bool {
        false
    }
}

/// 解析资产名为 `dir` 内的路径，先过 Go `filepath.IsLocal` 等价守卫。
///
/// Go `downloadOne` 经 `filesystem.ResolveAsset` 间接做该校验；Rust 侧资产目录可注入，
/// 所以在拼接点显式调用（`bd 20aie` S-06 路径穿越面），拒绝即 fail-visible 报错。
fn resolve_under_dir(dir: &Path, file: &str) -> Result<PathBuf, GeodataError> {
    if file.is_empty() {
        return Err(GeodataError::InvalidFilePath("empty asset file".into()));
    }
    validate_local_name(file).map_err(|e| GeodataError::InvalidFilePath(format!("{file}: {e}")))?;
    Ok(dir.join(file))
}

/// 默认实现：用 std HTTP（实际上层应注入 reqwest/hyper 实现）。
///
/// `DefaultAssetDownloader` 仅暴露解析逻辑，下载实际需用户自定义实现。
pub struct DefaultAssetDownloader {
    asset_dir: PathBuf,
}

impl DefaultAssetDownloader {
    pub fn new(asset_dir: PathBuf) -> Self {
        Self { asset_dir }
    }

    pub fn with_temp_dir() -> Self {
        Self { asset_dir: std::env::temp_dir().join("xray-geodata-default") }
    }
}

impl AssetDownloader for DefaultAssetDownloader {
    fn download_to(&self, _url: &str, _temp: &std::path::Path) -> Result<(), GeodataError> {
        Err(GeodataError::Other(
            "DefaultAssetDownloader does not implement download; inject a real client".into(),
        ))
    }

    fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError> {
        resolve_under_dir(&self.asset_dir, file)
    }
}

/// 把一组 asset 下载为 stage 列表。
///
/// 对应 Go `downloader.download`：每个 asset 下载到 temp 文件；任一失败 → clean 已下载的。
pub fn download_assets<D: AssetDownloader + ?Sized>(
    downloader: &D,
    assets: &[GeodataAsset],
) -> Result<Vec<Stage>, GeodataError> {
    let mut staged: Vec<Stage> = Vec::with_capacity(assets.len());
    for asset in assets {
        match stage_download(downloader, asset) {
            Ok(s) => staged.push(s),
            Err(e) => {
                clean(&staged);
                return Err(e);
            },
        }
    }
    Ok(staged)
}

/// 建 temp、写入 Go `luaGuardHeader`，再让 downloader 追加正文，产出 stage。
///
/// 对应 Go `downloader.downloadOne`：守卫头先于响应体落盘。串行
/// [`download_assets`] 与并行 [`crate::loader::download_assets_parallel`] 共用本函数，
/// 保证每条 staging 路径产出的资产都带守卫头。
///
/// 下载器 panic 也按失败处理（GH #412）：转 typed `WorkerPanicked`，且已建 temp
/// 必删——panic 隔离放在本函数内，是因为这里是 temp 的持有者（并行路径的池侧
/// catch 只兜 `validate_extension` / `resolve_target` 阶段的 panic）。
pub(crate) fn stage_download<D: AssetDownloader + ?Sized>(
    downloader: &D,
    asset: &GeodataAsset,
) -> Result<Stage, GeodataError> {
    // Go `app/geodata/geodata.go` `New()`：资产文件扩展名必须 `.dat`（大小写不敏感）。
    // 拒收 = 显式失败（fail-visible），**禁**静默跳过、**禁**降级为其他格式。
    asset.validate_extension()?;
    let target = downloader.resolve_target(&asset.file)?;
    let (mut file, temp) = crate::swap::temp_file(&target, ".tmp")?;
    let written = {
        use std::io::Write;
        file.write_all(&LUA_GUARD_HEADER)
    };
    drop(file); // 下载 trait 自己管理 fd（按追加写正文）
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e.into());
    }

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        downloader.download_to(&asset.url, &temp)
    }))
    .unwrap_or_else(|payload| {
        Err(GeodataError::WorkerPanicked { message: crate::error::panic_message(payload.as_ref()) })
    });
    if let Err(e) = outcome {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }

    Ok(Stage { target, temp })
}
/// 完整下载 + swap + reload + commit/rollback 流程。
pub fn reload_with_update<D: AssetDownloader + ?Sized, R: GeodataReloader + ?Sized>(
    downloader: &D,
    reloader: &R,
    assets: &[GeodataAsset],
) -> Result<(), GeodataError> {
    let staged = match download_assets(downloader, assets) {
        Ok(staged) => staged,
        Err(err) => {
            crate::error::at_info(&err);
            return Err(err);
        },
    };
    apply_staged_assets(reloader, staged)
}

/// 并行下载版更新路径（GH #722）：从 [`crate::loader::download_assets_parallel`]
/// 走池下载/暂存，之后与串行路径共用同一 swap/reload/commit/rollback 实现。
pub fn reload_with_update_parallel(
    downloader: Arc<dyn AssetDownloader>,
    reloader: &dyn GeodataReloader,
    assets: &[GeodataAsset],
    pool: &crate::loader::GeodataLoadPool,
) -> Result<(), GeodataError> {
    let staged = match crate::loader::download_assets_parallel(pool, downloader, assets) {
        Ok(staged) => staged,
        Err(err) => {
            crate::error::at_info(&err);
            return Err(err);
        },
    };
    apply_staged_assets(reloader, staged)
}

/// 全局 geodata 更新事务串行化（单飞）：并发更新不得交错 prepare/publish，旧候选
/// 也不能覆盖较新提交的世代（GH #739 stale-update 约束）。
static RELOAD_TX_LOCK: std::sync::LazyLock<parking_lot::Mutex<()>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(()));

/// 事务式更新编排：prepare（不可见候选）→ 文件 swap → 单次 publish → 文件 commit →
/// post-commit retire（契约同 [`xray_frame::reload::ConfigReloadListener`]）。
///
/// 与旧 `swap_all -> reload -> commit/rollback` 的时序差异：旧流程先把 live runtime
/// 改一半（如 IP 成功、域名失败）再回滚文件，会留下旧文件/新运行时混合态；新流程
/// 先在 staged temp 上构建全部候选用 runtime 状态，失败零副作用，发布失败则候选
/// abort + 文件事务回滚，旧代完整保持。
fn apply_staged_assets<R: GeodataReloader + ?Sized>(
    reloader: &R,
    staged: Vec<Stage>,
) -> Result<(), GeodataError> {
    let _serial = RELOAD_TX_LOCK.lock();
    let target = staged
        .first()
        .map_or_else(|| "geodata assets".to_owned(), |s| s.target.display().to_string());
    let token = CommitToken::new(target);

    // 1) prepare：从 staged temp 构建不可见候选；失败时文件/runtime 都未动。
    let mut prepared = match reloader.prepare_reload(&staged, token.clone()) {
        Ok(prepared) => prepared,
        Err(err) => {
            crate::error::at_error(&err);
            clean(&staged);
            return Err(err);
        },
    };

    // 2) 文件事务 swap（账本 Prepared，尚未 commit）：失败则失效候选并清理 temp。
    let tx = match swap_all(&staged) {
        Ok(tx) => tx,
        Err(err) => {
            let _ = token.invalidate();
            prepared.abort();
            crate::error::at_error(&err);
            clean(&staged);
            return Err(err);
        },
    };

    // 3) 单次发布：失败 → 候选失效 + abort（旧运行时保持）+ 文件事务回滚。
    let retired = match prepared.publish() {
        Ok(retired) => retired,
        Err(err) => {
            let _ = token.invalidate();
            prepared.abort();
            let mapped = crate::swap::map_err(err);
            crate::error::at_error(&mapped);
            return match tx.rollback(crate::swap::log()) {
                Ok(()) => Err(mapped),
                Err(rb) => Err(GeodataError::Other(format!("{mapped}; rollback: {rb}").into())),
            };
        },
    };
    drop(prepared);

    // 4) 文件事务 commit；成功后旧代方才 retire（不提前释放）。
    match tx.commit() {
        Ok(()) => {
            retired.retire();
            Ok(())
        },
        Err(err) => {
            let mapped = crate::swap::map_err(err);
            crate::error::at_error(&mapped);
            // 运行时已发布 ⇒ 新代权威（与 ConfigReloadListener 同语义）；文件已是新内容，
            // 仅账本/清理失败。旧代仍走 post-commit retire。
            retired.retire();
            Err(mapped)
        },
    }
}

/// No-op 候选：`GeodataReloader::prepare_reload` 的默认/测试实现用。
pub(crate) struct NoopPreparedApply;
impl PreparedApply for NoopPreparedApply {
    fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
        Ok(RetiredApply::noop())
    }

    fn abort(&mut self) {}
}

/// GeodataReloader trait：reload 重新加载已注册的 GeoIP/GeoSite 数据。
///
/// 对应 Go `reload()`：调用 `commongeodata.IPReg.Reload()` + `DomainReg.Reload()`。
pub trait GeodataReloader: Send + Sync {
    fn reload(&self) -> Result<(), GeodataError>;

    /// 事务契约：从 staged 资产（`Stage.temp` 是新内容，`target` 仍是旧内容）构建
    /// **不可见**运行时候选；不得修改 live 状态。`token` 是唯一发布闸门。
    ///
    /// 默认实现显式拒绝：不支持事务候选的 reloader 不得静默退回非事务
    /// `swap_all -> reload` 模式（防旧文件/新运行时混合态）。
    fn prepare_reload(
        &self,
        _staged: &[Stage],
        _token: CommitToken,
    ) -> Result<Box<dyn PreparedApply>, GeodataError> {
        Err(GeodataError::ReloadFailed(
            "reloader does not support transactional staged apply".into(),
        ))
    }
}

/// Noop reloader：测试用。
pub struct NoopReloader;
impl GeodataReloader for NoopReloader {
    fn reload(&self) -> Result<(), GeodataError> {
        Ok(())
    }

    fn prepare_reload(
        &self,
        _staged: &[Stage],
        _token: CommitToken,
    ) -> Result<Box<dyn PreparedApply>, GeodataError> {
        Ok(Box::new(NoopPreparedApply))
    }
}

/// 真实 AssetDownloader：HTTP/2 over TLS + Chrome uTLS 指纹。
///
/// 对应 Go `app/geodata/download.go` 的 `downloader` + `idleConn` + `http.Client`：
///
/// - **只支持 `https://`**；TLS 握手 = [`BtlsConn`] 的 Chrome 指纹模板 （Go
///   `utls.HelloChrome_Auto`），ALPN 固定 `h2`
/// - HTTP/2 帧/HPACK/流控由 `h2` crate 承担（Go `x/net/http2.Transport`）
/// - 连接获取经注入的 [`GeodataDialer`]（Go `tagged.Dialer` 走 Instance Dispatcher）；未注入 =
///   `MissingDispatcher`（显式失败，绝不直连）
/// - 跟随 redirect：Go `CheckRedirect` 语义（目标必须 https，`len(via) >= 20` 即停）
/// - Body 流式落 temp 文件，落盘字节受 [`MAX_DOWNLOAD_SIZE`] 限制，gzip 流式解压
/// - 默认 30s **每次读的空闲预算**（Go `idleConn.Read` 同语义，不是总时长），可用 `with_timeout`
///   覆盖；握手/建连共享同一预算
/// - `cancel_in_flight` 可中止在途下载（Go `downloader.ctx` 取消）
/// - 状态码非 2xx → `UnexpectedStatus`；响应体为空 → `EmptyResponse`
pub struct RealAssetDownloader {
    asset_dir: PathBuf,
    timeout: std::time::Duration,
    /// 713x6：下载 deadline 时间源（P1-12 同款；生产 `SystemClock`，测试可注入
    /// `MockClock` 冻结时间线）。
    clock: Arc<dyn Clock>,
    /// 下载体上限（字节）。缺省 [`MAX_DOWNLOAD_SIZE`]；测试可下调。
    max_download_size: u64,
    /// 额外信任根（自签 / 私有 CA）。缺省仅平台根 ∪ webpki-roots。
    extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// 取消对（udf `CancelSource`，粘性）：`cancel_in_flight` 置位后，
    /// 建连 / 握手 / 读 body 每个等待点立即返回 `Cancelled`。
    cancel: CancelSource,
    cancel_token: CancelToken,
    /// 装配层注入的 Dispatcher 拨号器（GH #409）。
    dialer: RwLock<Option<Arc<dyn GeodataDialer>>>,
    /// `geodata.outbound`（空 = 正常路由）。
    outbound: RwLock<String>,
    /// 生产注入的运行时句柄；缺省（测试）自建 current-thread runtime。
    runtime: RwLock<Option<Handle>>,
    fallback_runtime: RwLock<Option<Arc<Runtime>>>,
}

impl RealAssetDownloader {
    pub fn new(asset_dir: PathBuf) -> Self {
        // 取消是粘性状态（无接收者期间也存下），读侧即 `CancelToken` 异步等待。
        let (cancel, cancel_token) = skeleton_infra::fx::cancel_pair();
        Self {
            asset_dir,
            timeout: std::time::Duration::from_secs(30),
            clock: Arc::new(SystemClock),
            max_download_size: MAX_DOWNLOAD_SIZE,
            extra_roots: Vec::new(),
            cancel,
            cancel_token,
            dialer: RwLock::new(None),
            outbound: RwLock::new(String::new()),
            runtime: RwLock::new(Handle::try_current().ok()),
            fallback_runtime: RwLock::new(None),
        }
    }

    /// 下调下载体上限（字节）。生产用缺省 [`MAX_DOWNLOAD_SIZE`]；测试用小限额。
    #[must_use]
    pub fn with_max_download_size(mut self, max: u64) -> Self {
        self.max_download_size = max;
        self
    }

    /// 追加信任根（DER）。用于私有 CA / 自签源；缺省仅 webpki-roots。
    #[must_use]
    pub fn with_extra_root_cert(
        mut self,
        cert: rustls::pki_types::CertificateDer<'static>,
    ) -> Self {
        self.extra_roots.push(cert);
        self
    }

    /// 713x6：注入时钟（`new` 缺省 `SystemClock`，行为不变）。
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// 覆盖默认超时。用于测试或特殊网络环境。
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn download_runtime(&self) -> Result<DownloadRuntime, GeodataError> {
        if let Some(handle) = self.runtime.read().clone() {
            return Ok(DownloadRuntime::Shared(handle));
        }
        let mut guard = self.fallback_runtime.write();
        if let Some(rt) = guard.as_ref() {
            return Ok(DownloadRuntime::Owned(Arc::clone(rt)));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| download_failed("geodata", format!("build tokio runtime: {e}")))?;
        let rt = Arc::new(rt);
        *guard = Some(Arc::clone(&rt));
        Ok(DownloadRuntime::Owned(rt))
    }

    fn dialer_handle(&self) -> Result<Arc<dyn GeodataDialer>, GeodataError> {
        self.dialer.read().clone().ok_or(GeodataError::TaggedDialerMissing)
    }

    fn outbound_tag(&self) -> Option<String> {
        let tag = self.outbound.read().clone();
        (!tag.is_empty()).then_some(tag)
    }

    /// 每次握手都按当前信任根重建验证器（extra_roots 只在构造期追加，代价可忽略）。
    fn server_verifier(
        &self,
    ) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, GeodataError> {
        xray_common::ensure_default_crypto_provider();
        let mut roots = xray_common::tls_roots::default_client_root_store();
        for cert in &self.extra_roots {
            roots.add(cert.clone()).map_err(|e| {
                download_failed("geodata", format!("invalid extra root certificate: {e}"))
            })?;
        }
        rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map(|v| v as Arc<dyn rustls::client::danger::ServerCertVerifier>)
            .map_err(|e| download_failed("geodata", format!("tls verifier: {e}")))
    }

    /// 把所有等待点包进 Go 语义的 deadline（30s 默认；取消另由 `cancel_token` 竞争）。
    async fn within_deadline<F: Future>(&self, fut: F) -> Result<F::Output, GeodataError> {
        xray_frame::deadline::with_deadline(Arc::clone(&self.clock), fut, self.timeout)
            .await
            .map_err(|_| GeodataError::IdleTimeout)
    }

    /// 建立一条 h2 连接并发出 GET，返回已收到响应头的状态。
    async fn request(&self, parsed: &ParsedUrl) -> Result<PendingResponse, GeodataError> {
        let url = parsed.url.to_string();
        let dialer = self.dialer_handle()?;
        let port = parsed.url.port_or_known_default().unwrap_or(443);
        let outbound = self.outbound_tag();
        let stream = self
            .within_deadline(self.cancel_token.run_until_cancelled(dialer.dial(
                &parsed.sni_host,
                port,
                outbound.as_deref(),
            )))
            .await?
            .ok_or(GeodataError::Cancelled)?
            .map_err(|e| download_failed(&url, format!("dial {}: {e}", parsed.sni_host)))?;

        let verifier = self.server_verifier()?;
        let tls = self
            .within_deadline(BtlsConn::connect_with_alpn(
                stream,
                &parsed.sni_host,
                Fingerprint::DEFAULT,
                None,
                Some(verifier),
                0,
                Some(H2_ALPN_WIRE),
                false,
                false,
                None,
            ))
            .await?
            .map_err(|e| download_failed(&url, format!("tls handshake: {e}")))?;
        // Go `http2.Transport` 只认 h2：服务端选了别的（或没协商）即失败，不降级 HTTP/1.1。
        let negotiated = tls.negotiated_protocol().await;
        if negotiated != "h2" {
            return Err(download_failed(
                &url,
                format!("TLS ALPN negotiated {negotiated:?}, want \"h2\""),
            ));
        }

        let (send, conn) = self
            .within_deadline(
                h2::client::Builder::new()
                    .max_header_list_size(MAX_HEADER_BYTES as u32)
                    .handshake::<_, Bytes>(tls),
            )
            .await?
            .map_err(|e| download_failed(&url, format!("h2 handshake: {e}")))?;
        let mut send: h2::client::SendRequest<Bytes> = self
            .within_deadline(send.ready())
            .await?
            .map_err(|e| download_failed(&url, format!("h2 ready: {e}")))?;
        let request = build_request(parsed)?;
        let (response, _send_stream) = send
            .send_request(request, true)
            .map_err(|e| download_failed(&url, format!("h2 send request: {e}")))?;

        let mut conn: Pin<Box<dyn Future<Output = Result<(), h2::Error>> + Send>> = Box::pin(conn);
        let response = {
            let cancel = self.cancel_token.clone();
            let url = url.clone();
            self.within_deadline(async {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(GeodataError::Cancelled),
                    r = response => r.map_err(|e| download_failed(&url, format!("h2 response: {e}"))),
                    _ = &mut conn => {
                        Err(download_failed(&url, "h2 connection closed before response"))
                    },
                }
            })
            .await?
        }?;

        let (parts, recv) = response.into_parts();
        Ok(PendingResponse { status: parts.status, headers: parts.headers, recv, conn, url })
    }

    /// 单跳 GET。返回 `Some(下一跳绝对 URL)` = 3xx 重定向（尚未落盘），`None` = 已落盘。
    fn fetch_once(
        &self,
        url: &str,
        temp_path: &std::path::Path,
    ) -> Result<Option<String>, GeodataError> {
        let parsed = self.parse_url(url)?;
        let runtime = self.download_runtime()?;
        let pending = runtime.block_on(self.request(&parsed))?;
        let PendingResponse { status, headers, recv, conn, url: response_url } = pending;

        let header_bytes: usize =
            headers.iter().map(|(name, value)| name.as_str().len() + value.as_bytes().len()).sum();
        if header_bytes > MAX_HEADER_BYTES {
            return Err(GeodataError::HeaderTooLarge { limit: MAX_HEADER_BYTES });
        }

        let status_code = status.as_u16();
        if (300..400).contains(&status_code) {
            // Go `http.Client` 自动跟随 redirect；缺 Location 的 3xx 无从跟随。
            return match headers.get(header::LOCATION) {
                Some(location) => {
                    let location = location.to_str().map_err(|e| {
                        download_failed(url, format!("invalid Location header: {e}"))
                    })?;
                    parsed.resolve_location(location).map(Some)
                },
                None => Err(GeodataError::UnexpectedStatus(status_code)),
            };
        }
        if !(200..300).contains(&status_code) {
            return Err(GeodataError::UnexpectedStatus(status_code));
        }

        let content_lengths: Vec<String> = headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect();
        let content_length = parse_content_length(&content_lengths, url)?;
        if let Some(len) = content_length {
            if len > self.max_download_size {
                return Err(GeodataError::DownloadTooLarge { limit: self.max_download_size });
            }
        }

        let body = H2Body {
            recv,
            conn,
            pending: Bytes::new(),
            runtime,
            clock: Arc::clone(&self.clock),
            idle: self.timeout,
            cancel: self.cancel_token.clone(),
            url: response_url,
            finished: false,
        };
        write_body(
            body,
            BodySink { path: temp_path, append: true },
            url,
            content_length,
            self.max_download_size,
        )?;
        Ok(None)
    }

    fn parse_url(&self, raws: &str) -> Result<ParsedUrl, GeodataError> {
        let raw = raws.trim();
        let fail = |reason: String| GeodataError::DownloadFailed {
            url: crate::error::redact_url(raw),
            reason,
        };
        let url = Url::parse(raw).map_err(|e| fail(format!("invalid url: {e}")))?;
        // Go v26.11.9 `app/geodata/download.go`：非 TLS 客户端已删除，只剩 https
        // 路径（`downloader.httpsClient` 单一 client）。故 http:// 一律拒收。
        if url.scheme() != "https" {
            return Err(fail("scheme must be https".into()));
        }
        // Go 会把 userinfo 写成 Basic 认证头；本客户端无该能力，显式拒收
        //（fail-visible，优于静默发出不带凭据的请求）。
        if !url.username().is_empty() || url.password().is_some() {
            return Err(fail("userinfo in url is not supported".into()));
        }
        let host = url.host().ok_or_else(|| fail("url has no host".into()))?;
        // rustls `ServerName` 要裸 IP/域名：IPv6 的 URL 方括号必须去掉。
        let sni_host = match &host {
            url::Host::Ipv6(ip) => ip.to_string(),
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Domain(domain) => domain.to_string(),
        };
        Ok(ParsedUrl { url, sni_host })
    }
}

/// Go `CheckRedirect`：`len(via) >= 20` 即停 —— 最多发出 20 个请求（即跟随 19 跳），
/// 第 20 个重定向响应报 `TooManyRedirects`（Go 文案 `stopped after 20 redirects`）。
const MAX_REDIRECT_REQUESTS: usize = 20;

/// Go `luaGuardHeader`（`app/geodata/download.go`，注释 `DO NOT EDIT`）：
/// geodata 解析器按 proto 未知字段跳过（`0x12 0x01 0x00`），Lua 解释器拒收。
pub(crate) const LUA_GUARD_HEADER: [u8; 3] = [0x12, 0x01, 0x00];

/// 下载体大小上限：256 MiB。
///
/// 对齐 Go v26.11.9 `app/geodata/download.go`：`maxDownloadSize int64 = 256 * 1024 * 1024`。
/// Go 的两处判定：① `resp.ContentLength > maxDownloadSize` → 拒（头部即拒）；
/// ② `io.Copy(writer, io.LimitReader(body, maxDownloadSize+1))` 后 `n > maxDownloadSize`
/// → 拒（读到第 max+1 字节即中止）。故**恰好 256 MiB 允许**，超出 1 字节即拒。
pub const MAX_DOWNLOAD_SIZE: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
struct ParsedUrl {
    /// 解析后的完整 URL：h2 请求的 `:scheme`/`:authority`/`:path` 都从它派生，
    /// 也是重定向相对解析的基准。
    url: Url,
    /// TLS SNI：IPv6 去方括号。
    sni_host: String,
}

impl ParsedUrl {
    /// 把响应 `Location` 解析为绝对 URL，并按 Go `CheckRedirect` 校验 scheme。
    ///
    /// Go `http.Client` 按 RFC 3986 相对解析；[`Url::join`] 同语义（绝对 /
    /// 根相对 / 相对路径全部覆盖），比手写拼接更接近 Go。
    fn resolve_location(&self, location: &str) -> Result<String, GeodataError> {
        let next = self.url.join(location.trim()).map_err(|e| GeodataError::DownloadFailed {
            url: crate::error::redact_url(self.url.as_str()),
            reason: format!("invalid redirect location {location}: {e}"),
        })?;
        // Go CheckRedirect：`req.URL.Scheme != "https"` 一律拒绝（含 http→http）。
        if next.scheme() != "https" {
            return Err(GeodataError::InsecureRedirect(next.to_string()));
        }
        Ok(next.to_string())
    }
}

impl AssetDownloader for RealAssetDownloader {
    fn download_to(&self, url: &str, temp_path: &std::path::Path) -> Result<(), GeodataError> {
        // GH #409：下载用 `block_on` 驱动（cron 调度线程 / GeodataLoadPool 专用线程），
        // 在 Tokio worker 上再嵌套 block_on 会卡死运行时——显式失败而不是阻塞 worker。
        if Handle::try_current().is_ok() {
            return Err(download_failed(
                url,
                "geodata download must run off the Tokio runtime (dedicated load/scheduler thread)",
            ));
        }
        let mut current = url.trim().to_string();
        // Go `http.Client` 自动跟随 redirect（CheckRedirect：目标必须 https、`len(via) >= 20`
        // 停）。 github.com/.../raw/... 会 302 到 raw.githubusercontent.com，不跟随则恒
        // UnexpectedStatus。
        let mut requests = 0usize;
        loop {
            requests += 1;
            match self.fetch_once(&current, temp_path)? {
                Some(next) => {
                    // Go：via 长度达到 20 时拒发下一跳（19 跳放行，第 20 跳拒）。
                    if requests >= MAX_REDIRECT_REQUESTS {
                        return Err(GeodataError::TooManyRedirects);
                    }
                    current = next;
                },
                None => return Ok(()),
            }
        }
    }

    fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError> {
        if file.is_empty() {
            return Err(GeodataError::InvalidFilePath("empty asset file".into()));
        }
        validate_local_name(file)
            .map_err(|e| GeodataError::InvalidFilePath(format!("{file}: {e}")))?;
        // GH #419：下载目标与 loader 共用同一按文件解析（平台候选目录→按文件
        // 回退；自定义注入目录→目录内直拼），且判定不随文件存在性漂移。
        Ok(xray_common::platform::resolve_geodata_file(&self.asset_dir, file))
    }

    fn cancel_in_flight(&self) {
        self.cancel.cancel();
    }

    fn install_geodata_dialer(&self, dialer: Arc<dyn GeodataDialer>, outbound: &str) {
        if let Ok(handle) = Handle::try_current() {
            *self.runtime.write() = Some(handle);
        }
        *self.outbound.write() = outbound.to_string();
        *self.dialer.write() = Some(dialer);
    }

    fn requires_geodata_dialer(&self) -> bool {
        true
    }

    fn has_geodata_dialer(&self) -> bool {
        self.dialer.read().is_some()
    }
}
/// 响应头上限（Go `http.DefaultMaxHeaderBytes` = 1 MiB）：h2 `max_header_list_size`
/// 与响应头逐项长度和双闸。
const MAX_HEADER_BYTES: usize = 1024 * 1024;

/// ALPN wire 格式（openssl：单字节长度 + 协议名）。Go `http2.Transport` 的
/// `NextProtos` 只有 `h2`。
const H2_ALPN_WIRE: &[u8] = b"\x02h2";

/// Chrome UA（Go `utils.ChromeUA` 同形；版本随指纹模板代际演进，改版时同步）。
const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                         (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36";

/// Go `utils.TryDefaultHeadersWith(header, "nav")` 的 chrome 导航态 Accept。
const NAV_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,\
                          image/avif,image/webp,image/apng,*/*;q=0.8,\
                          application/signed-exchange;v=b3;q=0.7";

/// 构造 h2 GET 请求：`:scheme/:authority/:path` 由完整 URL 派生，头部对齐 Go
/// 的 chrome 导航态伪装（`TryDefaultHeadersWith(.., "nav")`）。
fn build_request(parsed: &ParsedUrl) -> Result<http::Request<()>, GeodataError> {
    http::Request::builder()
        .method(http::Method::GET)
        .uri(parsed.url.as_str())
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT, NAV_ACCEPT)
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .header("cache-control", "max-age=0")
        .header("upgrade-insecure-requests", "1")
        .header("sec-fetch-site", "none")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-user", "?1")
        .header("sec-fetch-dest", "document")
        .header("priority", "u=0, i")
        .header("dnt", "1")
        .body(())
        .map_err(|e| download_failed(parsed.url.as_str(), format!("build request: {e}")))
}

fn download_failed(url: &str, reason: impl Into<String>) -> GeodataError {
    GeodataError::DownloadFailed { url: crate::error::redact_url(url), reason: reason.into() }
}

/// 下载运行的载体：生产用装配期注入的进程 runtime；同步 `#[test]` 自建
/// current-thread runtime（下载入口只允许在非 runtime 线程上 block）。
#[derive(Clone)]
enum DownloadRuntime {
    Shared(Handle),
    Owned(Arc<Runtime>),
}

impl DownloadRuntime {
    fn block_on<F: Future>(&self, fut: F) -> F::Output {
        match self {
            Self::Shared(handle) => handle.block_on(fut),
            Self::Owned(runtime) => runtime.block_on(fut),
        }
    }
}

/// 已收到响应头的 h2 事务：body 流按需拉取（[`H2Body`]）。
struct PendingResponse {
    status: StatusCode,
    headers: HeaderMap,
    recv: RecvStream,
    conn: Pin<Box<dyn Future<Output = Result<(), h2::Error>> + Send>>,
    url: String,
}

/// h2 响应 body 的同步 `Read` 门面：每次读经 [`DownloadRuntime::block_on`] 拉
/// 一个 DATA 帧，空闲预算与取消逐读竞争（Go `idleConn.Read` 语义：每读一次即重置
/// 预算）。背压通过 `release_capacity` 逐字节归还。
struct H2Body {
    recv: RecvStream,
    conn: Pin<Box<dyn Future<Output = Result<(), h2::Error>> + Send>>,
    pending: Bytes,
    runtime: DownloadRuntime,
    clock: Arc<dyn Clock>,
    idle: Duration,
    cancel: CancelToken,
    url: String,
    finished: bool,
}

impl H2Body {
    fn next_chunk(&mut self) -> Result<Option<Bytes>, GeodataError> {
        if self.finished {
            return Ok(None);
        }
        let runtime = self.runtime.clone();
        let clock = Arc::clone(&self.clock);
        let cancel = self.cancel.clone();
        let idle = self.idle;
        let url = self.url.clone();
        let out = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(GeodataError::Cancelled),
                chunk = xray_frame::deadline::with_deadline(clock, self.recv.data(), idle) => {
                    match chunk {
                        Err(_) => Err(GeodataError::IdleTimeout),
                        Ok(None) => Ok(None),
                        Ok(Some(Ok(bytes))) => Ok(Some(bytes)),
                        Ok(Some(Err(e))) => {
                            Err(download_failed(&url, format!("h2 body: {e}")))
                        },
                    }
                },
                _ = &mut self.conn => {
                    Err(download_failed(&url, "h2 connection closed mid-body"))
                },
            }
        });
        if matches!(out, Ok(None)) {
            self.finished = true;
        }
        out
    }
}

impl Read for H2Body {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            match self.next_chunk() {
                Ok(Some(bytes)) if !bytes.is_empty() => self.pending = bytes,
                Ok(_) => return Ok(0),
                Err(GeodataError::Cancelled) => {
                    return Err(std::io::Error::from(ErrorKind::Interrupted));
                },
                Err(GeodataError::IdleTimeout) => {
                    return Err(std::io::Error::from(ErrorKind::TimedOut));
                },
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        let _ = self.recv.flow_control().release_capacity(n);
        self.pending = self.pending.slice(n..);
        Ok(n)
    }
}

/// Go `fixLength` + `parseContentLength`：多个 Content-Length 值必须逐字相同
/// （RFC 7230 §3.3.2，Go 去重后接受）；值必须是十进制数字（空/带符号/非数字拒）。
fn parse_content_length(values: &[String], url: &str) -> Result<Option<u64>, GeodataError> {
    let Some(first) = values.first() else {
        return Ok(None);
    };
    let first = first.trim();
    if values[1..].iter().any(|v| v.trim() != first) {
        return Err(GeodataError::DownloadFailed {
            url: crate::error::redact_url(url),
            reason: format!("message cannot contain multiple Content-Length headers: {values:?}"),
        });
    }
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GeodataError::DownloadFailed {
            url: crate::error::redact_url(url),
            reason: format!("bad Content-Length: {first:?}"),
        });
    }
    first.parse::<u64>().map(Some).map_err(|e| GeodataError::DownloadFailed {
        url: crate::error::redact_url(url),
        reason: format!("bad Content-Length {first:?}: {e}"),
    })
}

/// 按声明的 `Content-Length` 读满：底层提前 EOF 报 `UnexpectedEof`（Go
/// `io.Copy` 传播 `io.ErrUnexpectedEOF`，GH #401）。
struct ExactBody<R> {
    inner: R,
    remaining: u64,
}

impl<R> ExactBody<R> {
    fn new(inner: R, len: u64) -> Self {
        Self { inner, remaining: len }
    }
}

impl<R: Read> Read for ExactBody<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let cap = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
        match self.inner.read(&mut buf[..cap]) {
            Ok(0) => Err(std::io::Error::from(ErrorKind::UnexpectedEof)),
            Ok(n) => {
                self.remaining -= n as u64;
                Ok(n)
            },
            Err(e) => Err(e),
        }
    }
}

/// body 落盘目标：路径 + 打开方式。
struct BodySink<'a> {
    path: &'a std::path::Path,
    /// `true` = 续写在既有内容之后（staging 的守卫头在前）；`false` = 覆盖写（默认契约）。
    append: bool,
}

/// 把已定界的 h2 body 流式落盘（GH #408）：
/// - `Content-Length` 已知 → 精确读满，提前 EOF 报错（GH #401）；
/// - body 前两字节 `1f 8b` → 流式解压（Go `gzip.NewReader`，多 member 语义），
///   上限作用在**解压后**字节（防解压炸弹）；
/// - 落盘字节累计 `> max_size` → 拒（Go `io.LimitReader(body, max+1)` 语义： 恰好 max 允许，max+1
///   拒）；
/// - 空 body → [`GeodataError::EmptyResponse`]。
///
/// 内存上界与 body 大小无关：8 KiB 读缓冲 + 解码器自带缓冲。
fn write_body<R: Read>(
    body: R,
    sink: BodySink<'_>,
    url: &str,
    content_length: Option<u64>,
    max_size: u64,
) -> Result<(), GeodataError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true);
    if sink.append {
        opts.append(true);
    } else {
        opts.write(true).truncate(true);
    }
    let mut out =
        opts.open(sink.path).map_err(|e| download_failed(url, format!("open temp file: {e}")))?;

    let raw: Box<dyn Read> = match content_length {
        Some(len) => Box::new(ExactBody::new(body, len)),
        None => Box::new(body),
    };
    // gzip magic 探测（Go `br.Peek(2)`）：只看前两字节，与文件名/URL 后缀无关。
    let mut head = [0u8; 2];
    let mut head_len = 0usize;
    let mut raw = raw;
    while head_len < head.len() {
        match raw.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(e) => return Err(body_read_error(url, e)),
        }
    }
    let is_gzip = head[..head_len] == [0x1f_u8, 0x8b];
    // 已 peek 的字节接回 body 流（Go 侧由 bufio.Reader 天然回填）。
    let body: Box<dyn Read> = Box::new(std::io::Cursor::new(head).take(head_len as u64).chain(raw));

    let total = if is_gzip {
        // `MultiGzDecoder` = Go `gzip.NewReader` 缺省 `Multistream(true)`。
        let mut decoder = flate2::read::MultiGzDecoder::new(body);
        copy_body(&mut decoder, &mut out, url, max_size)?
    } else {
        let mut body = body;
        copy_body(&mut body, &mut out, url, max_size)?
    };
    if total == 0 {
        return Err(GeodataError::EmptyResponse(crate::error::redact_url(url)));
    }
    Ok(())
}

/// 把 `reader` 流式写到 `out`，返回落盘字节数。
///
/// Go `io.Copy(writer, io.LimitReader(body, max+1))` + `n > max → 拒` 的等价语义：
/// 恰好 `max_size` 允许，超 1 字节即拒（超限字节不写进 temp）。
///
/// 内存上界：固定 8 KiB 栈缓冲，与 body 大小无关。
fn copy_body<R: Read>(
    reader: &mut R,
    out: &mut std::fs::File,
    url: &str,
    max_size: u64,
) -> Result<u64, GeodataError> {
    let mut chunk = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if total + n as u64 > max_size {
                    return Err(GeodataError::DownloadTooLarge { limit: max_size });
                }
                out.write_all(&chunk[..n])?;
                total += n as u64;
            },
            Err(e) => return Err(body_read_error(url, e)),
        }
    }
    Ok(total)
}

/// body 读错误 → GeodataError。取消/空闲由 [`H2Body`] 以 `Interrupted`/`TimedOut`
/// 载体上报（跨 `flate2` 解码层也能保真）；其余是传输错误。
fn body_read_error(url: &str, e: std::io::Error) -> GeodataError {
    match e.kind() {
        ErrorKind::Interrupted => GeodataError::Cancelled,
        ErrorKind::TimedOut => GeodataError::IdleTimeout,
        _ => download_failed(url, format!("read body: {e}")),
    }
}

/// geodata 热更完成后的派生消费方回调（bd 2bmns G-2）。
///
/// 注册表只重建**登记过**的 matcher；仍在装配期从 `.dat` 本地派生的状态
/// （如整条路由规则链重建）由一个回调处理：谁在热更后必须重建自己的派生状态，
/// 谁注册一个。回调失败 = 热更失败（fail-visible，不静默留旧规则）。
pub type ReloadListener = Arc<dyn Fn() -> Result<(), GeodataError> + Send + Sync>;

/// 全进程热更监听表。
///
/// 全局表是装配序逼出来的：geodata feature 由 `xray-core::register` 的工厂
/// 先造（无上下文可用），路由在装配后段才建好，两者无法互相持有。测试用
/// [`clear_reload_listeners`] 隔离。
static RELOAD_LISTENERS: std::sync::LazyLock<parking_lot::Mutex<Vec<(u64, ReloadListener)>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

static NEXT_RELOAD_LISTENER_ID: AtomicU64 = AtomicU64::new(1);

/// 热更监听注册凭据（RAII）：持有方（路由装配 / 实例生命周期）释放时按自身
/// owner token 摘除对应条目，不误伤其它实例的注册。
#[must_use = "dropping the guard immediately unregisters the listener"]
pub struct ReloadListenerGuard {
    id: u64,
}

impl Drop for ReloadListenerGuard {
    fn drop(&mut self) {
        RELOAD_LISTENERS.lock().retain(|(id, _)| *id != self.id);
    }
}

/// 注册 geodata 热更监听。生产唯一注册点 = `xray-core::wiring`（路由装配后）。
///
/// 返回的 guard 必须随监听方的生命周期持有；释放即按 owner token 摘除本条目
/// （已被 [`clear_reload_listeners`] 清空时幂等无副作用）。
pub fn register_reload_listener(listener: ReloadListener) -> ReloadListenerGuard {
    let id = NEXT_RELOAD_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
    RELOAD_LISTENERS.lock().push((id, listener));
    ReloadListenerGuard { id }
}

/// 清空热更监听（测试隔离 / 停机卸载）。
pub fn clear_reload_listeners() {
    RELOAD_LISTENERS.lock().clear();
}

/// 当前已注册的监听数（测试断言用）。
#[must_use]
pub fn reload_listener_count() -> usize {
    RELOAD_LISTENERS.lock().len()
}

/// `GeodataReloader` 实现：调用全局 IP + 域名注册表的 reload，随后逐个触发
/// 热更监听（bd 2bmns G-2：路由规则重建）。
///
/// 对应 Go `app/geodata/geodata.go:88-90 reload() = IPReg.Reload() + DomainReg.Reload()`。
/// `IP_REG`/`DOMAIN_REG` 只有登记进去的 matcher 才会被重建——域名侧路由 matcher
/// 已经由 `DOMAIN_REG.build_domain_matcher` 登记（bd ochlx），热更直接生效；
/// 未登记的派生状态仍靠 `RELOAD_LISTENERS`（bd 2bmns G-2）。
pub struct ReloadBothRegistries;

/// 事务式运行时候选：IP/域名两份预构建世代 + 监听方，发布点由 `CommitToken` 闸门
/// 单次提交。prepare 阶段全部可失败构建已完成；publish 先在闸门内跑监听方（唯一
/// 可失败步骤，失败时两个注册表都尚未切换），再做不可失败的指针替换。
struct PreparedRegistryApply {
    token: CommitToken,
    ip: Option<PreparedIpReload>,
    domain: Option<PreparedDomainReload>,
    published: bool,
}

impl PreparedApply for PreparedRegistryApply {
    fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
        let target = self.token.target().to_owned();
        let (Some(ip), Some(domain)) = (self.ip.take(), self.domain.take()) else {
            return Err(ReloadError::PublishFailed {
                target,
                reason: "candidate already published or aborted".into(),
            });
        };
        let result = self.token.commit(move || {
            // 监听方先跑（可失败）：失败时 IP/DOMAIN 注册表尚未切换，旧代完整保持。
            let listeners: Vec<(u64, ReloadListener)> = RELOAD_LISTENERS.lock().clone();
            for (idx, (_, listener)) in listeners.iter().enumerate() {
                if let Err(e) = listener() {
                    tracing::warn!(
                        target: "xray_app_geodata",
                        listener = idx,
                        "geodata reload listener failed: {e}"
                    );
                    return Err(ReloadError::PublishFailed {
                        target: format!("{target} listener#{idx}"),
                        reason: e.to_string(),
                    });
                }
            }
            // 不可失败切换；旧快照进 receipt，等文件事务 commit 后才 retire。
            let ip_receipt = IP_REG.publish_reload(ip);
            let domain_receipt = DOMAIN_REG.publish_reload(domain);
            Ok((ip_receipt, domain_receipt))
        });
        match result {
            Ok((ip_receipt, domain_receipt)) => {
                self.published = true;
                Ok(RetiredApply::new(move || {
                    drop(ip_receipt);
                    drop(domain_receipt);
                }))
            },
            Err(err) => Err(err),
        }
    }

    fn abort(&mut self) {
        if self.published {
            return;
        }
        self.ip = None;
        self.domain = None;
    }
}

impl GeodataReloader for ReloadBothRegistries {
    fn reload(&self) -> Result<(), GeodataError> {
        let _serial = RELOAD_TX_LOCK.lock();
        let token = CommitToken::new("geodata reload");
        let mut prepared = self.prepare_reload(&[], token.clone())?;
        match prepared.publish() {
            Ok(retired) => {
                retired.retire();
                Ok(())
            },
            Err(err) => {
                let _ = token.invalidate();
                prepared.abort();
                Err(GeodataError::ReloadFailed(err.to_string()))
            },
        }
    }

    fn prepare_reload(
        &self,
        staged: &[Stage],
        token: CommitToken,
    ) -> Result<Box<dyn PreparedApply>, GeodataError> {
        // staged temp 覆盖表：候选构建读新内容，target 仍是旧内容（未 swap）。
        let overrides: AssetOverrides =
            Arc::new(staged.iter().map(|s| (s.target.clone(), s.temp.clone())).collect());

        // IP 侧：每个已登记 matcher 用**自己的 rules** 从新资产重建（bd hdgz9）。
        // 任一条失败 ⇒ 候选构建失败，live 状态零改动（不半切）。
        let ip = IP_REG.prepare_reload_with_overrides(&overrides).map_err(|e| {
            tracing::warn!(target: "xray_app_geodata", "IP_REG.reload failed: {e}");
            GeodataError::ReloadFailed(format!("IP_REG: {e}"))
        })?;
        // 域名侧：每个已登记 matcher 用**自己的 pb 规则 + 资产目录**重建（bd ochlx）。
        let domain = DOMAIN_REG.prepare_reload_with_overrides(&overrides).map_err(|e| {
            tracing::warn!(target: "xray_app_geodata", "DOMAIN_REG.reload failed: {e}");
            GeodataError::ReloadFailed(format!("DOMAIN_REG: {e}"))
        })?;

        Ok(Box::new(PreparedRegistryApply {
            token,
            ip: Some(ip),
            domain: Some(domain),
            published: false,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时/线程不得改语义（契约）——测试取时与 stub 线程只服务断言，时钟禁令只约束生产路径"
    )]
    use std::io::Write;

    use parking_lot::Mutex;
    use xray_geodata::matcher::domain::DomainMatcher;

    use super::*;

    struct StubDownloader {
        fail_url: Option<String>,
        calls: Mutex<Vec<(String, PathBuf)>>,
        resolve_dir: PathBuf,
    }

    impl StubDownloader {
        fn new(dir: PathBuf) -> Self {
            Self { fail_url: None, calls: Mutex::new(Vec::new()), resolve_dir: dir }
        }

        fn snapshot(&self) -> Vec<(String, PathBuf)> {
            self.calls.lock().clone()
        }
    }

    impl AssetDownloader for StubDownloader {
        fn download_to(&self, url: &str, temp: &std::path::Path) -> Result<(), GeodataError> {
            self.calls.lock().push((url.to_string(), temp.to_path_buf()));
            if let Some(fail) = &self.fail_url {
                if url == fail {
                    return Err(GeodataError::DownloadFailed {
                        url: url.into(),
                        reason: "stub fail".into(),
                    });
                }
            }
            std::fs::OpenOptions::new()
                .append(true)
                .open(temp)
                .unwrap()
                .write_all(b"data")
                .unwrap();
            Ok(())
        }

        fn resolve_target(&self, file: &str) -> Result<PathBuf, GeodataError> {
            Ok(self.resolve_dir.join(file))
        }
    }

    fn unique_dir(name: &str) -> PathBuf {
        let mut base = std::env::temp_dir();
        base.push(format!(
            "xray-geodata-dl-test-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn default_downloader_rejects_download() {
        let d = DefaultAssetDownloader::with_temp_dir();
        let r = d.download_to("http://x", std::path::Path::new("/tmp/foo"));
        assert!(r.is_err());
    }

    #[test]
    fn default_downloader_resolve_target_under_dir() {
        let d = DefaultAssetDownloader::new(PathBuf::from("/var/geo"));
        let p = d.resolve_target("ip.dat").unwrap();
        assert!(p.starts_with("/var/geo"));
        assert!(p.ends_with("ip.dat"));
    }

    #[test]
    fn default_downloader_resolve_target_rejects_empty() {
        let d = DefaultAssetDownloader::with_temp_dir();
        assert!(d.resolve_target("").is_err());
    }

    /// S-06（bd 20aie）：资产名必须局限在资产目录内，穿越名 fail-visible 报错。
    #[test]
    fn resolve_target_rejects_path_traversal() {
        let d = DefaultAssetDownloader::new(PathBuf::from("/var/geo"));
        for bad in ["../etc/passwd", "a/../../b", "/abs/path", "./rel", ".", "geo//double"] {
            let err = d.resolve_target(bad).unwrap_err();
            assert!(matches!(err, GeodataError::InvalidFilePath(_)), "应报 InvalidFilePath: {bad}");
            let msg = err.to_string();
            assert!(msg.contains(bad), "错误信息应含违规名 {bad}: {msg}");
        }
    }

    /// Windows 专属越界形态：盘符、盘符相对、UNC、NUL 设备名。
    #[cfg(windows)]
    #[test]
    fn resolve_target_rejects_windows_absolute_names() {
        let d = DefaultAssetDownloader::new(PathBuf::from("C:\\geo"));
        for bad in ["C:\\x", "C:x", "\\\\server\\share\\x", "NUL"] {
            assert!(d.resolve_target(bad).is_err(), "应拒绝: {bad}");
        }
    }

    /// 生产下载器（`RealAssetDownloader`）走同一守卫。
    #[test]
    fn real_downloader_resolve_target_applies_is_local() {
        let d = RealAssetDownloader::new(PathBuf::from("/var/geo"));
        assert!(d.resolve_target("../etc/passwd").is_err());
        let ok = d.resolve_target("ip.dat").unwrap();
        assert_eq!(ok, PathBuf::from("/var/geo/ip.dat"));
    }

    #[test]
    fn download_assets_creates_stages() {
        let dir = unique_dir("dl_ok");
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "u2".into(), file: "b.dat".into() },
        ];
        let stages = download_assets(&dl, &assets).unwrap();
        assert_eq!(stages.len(), 2);
        let calls = dl.snapshot();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "u1");
        assert_eq!(calls[1].0, "u2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_assets_failure_cleans_previous() {
        let dir = unique_dir("dl_fail");
        let mut dl = StubDownloader::new(dir.clone());
        dl.fail_url = Some("u2".into());
        let assets = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "u2".into(), file: "b.dat".into() },
        ];
        let err = download_assets(&dl, &assets).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadFailed { .. }));
        let calls = dl.snapshot();
        assert_eq!(calls.len(), 2);
        assert!(!calls[0].1.exists());
        assert!(!calls[1].1.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_with_update_success_commits() {
        let dir = unique_dir("reload_ok");
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];
        reload_with_update(&dl, &NoopReloader, &assets).unwrap();
        let target = dir.join("a.dat");
        assert!(target.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"\x12\x01\x00data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct FailingReloader;
    impl GeodataReloader for FailingReloader {
        fn reload(&self) -> Result<(), GeodataError> {
            Err(GeodataError::ReloadFailed("stub".into()))
        }

        fn prepare_reload(
            &self,
            _staged: &[Stage],
            _token: CommitToken,
        ) -> Result<Box<dyn PreparedApply>, GeodataError> {
            Err(GeodataError::ReloadFailed("stub".into()))
        }
    }

    #[test]
    fn reload_with_update_reload_failure_rolls_back() {
        let dir = unique_dir("reload_rollback");
        let target = dir.join("a.dat");
        std::fs::write(&target, "original").unwrap();

        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];
        let err = reload_with_update(&dl, &FailingReloader, &assets).unwrap_err();
        assert!(matches!(err, GeodataError::ReloadFailed { .. }));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noop_reloader_returns_ok() {
        assert!(NoopReloader.reload().is_ok());
    }

    // ── 事务契约（bd yfiid）：prepare/publish/commit/retire 时序 ──

    #[derive(Default)]
    struct TxRuntime {
        ip: Mutex<&'static str>,
        domain: Mutex<&'static str>,
        aborts: std::sync::atomic::AtomicUsize,
        retired: std::sync::atomic::AtomicBool,
        clean_at_retire: std::sync::atomic::AtomicBool,
    }

    impl TxRuntime {
        fn state(&self) -> (&'static str, &'static str) {
            (*self.ip.lock(), *self.domain.lock())
        }
    }

    struct MidFailCandidate {
        rt: Arc<TxRuntime>,
        token: CommitToken,
        old_ip: &'static str,
        old_domain: &'static str,
        aborted: bool,
    }

    impl PreparedApply for MidFailCandidate {
        fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
            // 发布中段失败：先改了一个子组件（IP），再返回失败。
            *self.rt.ip.lock() = "new-ip";
            Err(ReloadError::PublishFailed {
                target: self.token.target().to_owned(),
                reason: "injected mid-publish".into(),
            })
        }

        fn abort(&mut self) {
            if self.aborted {
                return;
            }
            self.aborted = true;
            *self.rt.ip.lock() = self.old_ip;
            *self.rt.domain.lock() = self.old_domain;
            self.rt.aborts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct MidFailReloader {
        rt: Arc<TxRuntime>,
    }

    impl GeodataReloader for MidFailReloader {
        fn reload(&self) -> Result<(), GeodataError> {
            Err(GeodataError::ReloadFailed("unexpected non-transactional reload".into()))
        }

        fn prepare_reload(
            &self,
            _staged: &[Stage],
            token: CommitToken,
        ) -> Result<Box<dyn PreparedApply>, GeodataError> {
            let (old_ip, old_domain) = self.rt.state();
            Ok(Box::new(MidFailCandidate {
                rt: Arc::clone(&self.rt),
                token,
                old_ip,
                old_domain,
                aborted: false,
            }))
        }
    }

    /// 发布中段失败：候选 abort 恢复旧运行时、文件事务回滚旧文件、无混合态/无残留。
    #[test]
    fn staged_apply_mid_publish_failure_rolls_back_runtime_and_file() {
        let dir = unique_dir("tx_mid_fail");
        let target = dir.join("a.dat");
        std::fs::write(&target, "original").unwrap();

        let rt = Arc::new(TxRuntime::default());
        *rt.ip.lock() = "old-ip";
        *rt.domain.lock() = "old-domain";
        let reloader = MidFailReloader { rt: Arc::clone(&rt) };
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];

        let err = reload_with_update(&dl, &reloader, &assets).unwrap_err();
        assert!(err.to_string().contains("injected mid-publish"), "err: {err}");
        assert_eq!(rt.state(), ("old-ip", "old-domain"), "旧代完整保持，无新旧混合态");
        assert_eq!(rt.aborts.load(std::sync::atomic::Ordering::SeqCst), 1, "候选 abort 恰一次");
        assert!(!rt.retired.load(std::sync::atomic::Ordering::SeqCst), "失败不得 retire");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original", "文件回滚旧代");
        assert_eq!(dir_names(&dir), vec!["a.dat"], "无 temp/backup/journal 残留");
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct OkCandidate {
        rt: Arc<TxRuntime>,
        dir: PathBuf,
    }

    impl PreparedApply for OkCandidate {
        fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
            *self.rt.ip.lock() = "new-ip";
            *self.rt.domain.lock() = "new-domain";
            let rt = Arc::clone(&self.rt);
            let dir = self.dir.clone();
            Ok(RetiredApply::new(move || {
                // retire 必须在文件事务 commit 之后：此时账本/backup 已清理。
                let artifacts = std::fs::read_dir(&dir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().starts_with(".xray-frame."))
                    .count();
                rt.clean_at_retire.store(artifacts == 0, std::sync::atomic::Ordering::SeqCst);
                rt.retired.store(true, std::sync::atomic::Ordering::SeqCst);
            }))
        }

        fn abort(&mut self) {
            self.rt.aborts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct OkReloader {
        rt: Arc<TxRuntime>,
        dir: PathBuf,
    }

    impl GeodataReloader for OkReloader {
        fn reload(&self) -> Result<(), GeodataError> {
            Err(GeodataError::ReloadFailed("unexpected non-transactional reload".into()))
        }

        fn prepare_reload(
            &self,
            _staged: &[Stage],
            _token: CommitToken,
        ) -> Result<Box<dyn PreparedApply>, GeodataError> {
            Ok(Box::new(OkCandidate { rt: Arc::clone(&self.rt), dir: self.dir.clone() }))
        }
    }

    /// 正常路径：新代发布生效、无 abort、旧代 retire 发生在 commit 之后。
    #[test]
    fn staged_apply_success_retires_after_file_commit() {
        let dir = unique_dir("tx_ok");
        let target = dir.join("a.dat");
        std::fs::write(&target, "original").unwrap();

        let rt = Arc::new(TxRuntime::default());
        *rt.ip.lock() = "old-ip";
        *rt.domain.lock() = "old-domain";
        let reloader = OkReloader { rt: Arc::clone(&rt), dir: dir.clone() };
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];

        reload_with_update(&dl, &reloader, &assets).unwrap();
        assert_eq!(rt.state(), ("new-ip", "new-domain"), "发布后新代生效");
        assert_eq!(rt.aborts.load(std::sync::atomic::Ordering::SeqCst), 0, "成功不 abort");
        assert!(rt.retired.load(std::sync::atomic::Ordering::SeqCst), "旧代已 retire");
        assert!(
            rt.clean_at_retire.load(std::sync::atomic::Ordering::SeqCst),
            "retire 必须晚于文件 commit（此时账本/backup 已清理）"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"\x12\x01\x00data");
        assert_eq!(dir_names(&dir), vec!["a.dat"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── 生产 ReloadBothRegistries 事务测试（全局注册表，串行隔离）──

    static PROD_TX_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn geosite_dat(domains: &[&str]) -> Vec<u8> {
        use prost::Message;
        use xray_geodata::pb::{Domain, GeoSite, GeoSiteList};
        let hot = GeoSite {
            code: "HOT".into(),
            domain: domains
                .iter()
                .map(|d| Domain { r#type: 3, value: (*d).into(), attribute: vec![] })
                .collect(),
        };
        GeoSiteList { entry: vec![hot] }.encode_to_vec()
    }

    fn hot_domain_rule() -> xray_geodata::pb::DomainRule {
        use xray_geodata::pb::{DomainRule, GeoSiteRule, domain_rule::Value};
        DomainRule {
            value: Some(Value::Geosite(GeoSiteRule {
                file: "geosite.dat".into(),
                code: "HOT".into(),
                attrs: String::new(),
            })),
        }
    }

    fn staged_geosite(dir: &Path, bytes: &[u8]) -> Stage {
        let target = dir.join("geosite.dat");
        let (file, temp) = crate::swap::temp_file(&target, ".tmp").unwrap();
        drop(file);
        std::fs::write(&temp, bytes).unwrap();
        Stage { target, temp }
    }

    /// 正常路径：staged temp 构建候选 → 发布 → 新资产在既有 matcher 上生效。
    #[test]
    fn production_staged_reload_publishes_new_assets() {
        let _guard = PROD_TX_TEST_LOCK.lock();
        let dir = unique_dir("prod_ok");
        std::fs::write(dir.join("geosite.dat"), geosite_dat(&["old.example"])).unwrap();
        let matcher = DOMAIN_REG.build_domain_matcher_in(&[hot_domain_rule()], &dir).unwrap();
        assert!(matcher.match_any("old.example"));
        assert!(!matcher.match_any("new.example"));

        let stage = staged_geosite(&dir, &geosite_dat(&["old.example", "new.example"]));
        apply_staged_assets(&ReloadBothRegistries, vec![stage]).unwrap();

        assert!(matcher.match_any("new.example"), "发布后新资产生效");
        assert!(matcher.match_any("old.example"), "旧域名仍命中");
        assert_eq!(
            std::fs::read(dir.join("geosite.dat")).unwrap(),
            geosite_dat(&["old.example", "new.example"])
        );
        assert_eq!(dir_names(&dir), vec!["geosite.dat"], "commit 后无事务残留");
        drop(matcher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 发布中段失败（注册监听方失败）：旧代继续服务、文件回滚、无混合态。
    #[test]
    fn production_staged_reload_listener_failure_keeps_old_generation() {
        let _guard = PROD_TX_TEST_LOCK.lock();
        let dir = unique_dir("prod_listener_fail");
        let old_bytes = geosite_dat(&["old.example"]);
        std::fs::write(dir.join("geosite.dat"), &old_bytes).unwrap();
        let matcher = DOMAIN_REG.build_domain_matcher_in(&[hot_domain_rule()], &dir).unwrap();
        assert!(matcher.match_any("old.example"));

        let stage = staged_geosite(&dir, &geosite_dat(&["old.example", "new.example"]));
        let listener_guard = register_reload_listener(Arc::new(|| {
            Err(GeodataError::ReloadFailed("injected listener failure".into()))
        }));
        let err = apply_staged_assets(&ReloadBothRegistries, vec![stage]).unwrap_err();
        drop(listener_guard);

        assert!(err.to_string().contains("injected listener failure"), "err: {err}");
        assert!(matcher.match_any("old.example"), "旧域名仍命中");
        assert!(!matcher.match_any("new.example"), "失败后不得留下新旧混合态");
        assert_eq!(std::fs::read(dir.join("geosite.dat")).unwrap(), old_bytes, "文件回滚旧代");
        assert_eq!(dir_names(&dir), vec!["geosite.dat"], "回滚后无事务残留");
        drop(matcher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// prepare 阶段失败（staged 资产损坏）在 swap 前拒绝：文件与旧代都原封不动。
    #[test]
    fn production_staged_reload_invalid_asset_fails_before_swap() {
        let _guard = PROD_TX_TEST_LOCK.lock();
        let dir = unique_dir("prod_bad_asset");
        let old_bytes = geosite_dat(&["old.example"]);
        std::fs::write(dir.join("geosite.dat"), &old_bytes).unwrap();
        let matcher = DOMAIN_REG.build_domain_matcher_in(&[hot_domain_rule()], &dir).unwrap();

        let stage = staged_geosite(&dir, &[0xff, 0xff, 0xff, 0xff]);
        let err = apply_staged_assets(&ReloadBothRegistries, vec![stage]).unwrap_err();
        assert!(matches!(err, GeodataError::ReloadFailed(_)), "err: {err}");
        assert!(matcher.match_any("old.example"));
        assert_eq!(std::fs::read(dir.join("geosite.dat")).unwrap(), old_bytes, "未 swap 文件");
        assert_eq!(dir_names(&dir), vec!["geosite.dat"], "失败 prepare 清理 temp");
        drop(matcher);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn parsed(url: &str) -> ParsedUrl {
        RealAssetDownloader::new(PathBuf::from("/var/geo")).parse_url(url).unwrap()
    }

    #[test]
    fn resolve_location_accepts_absolute_https() {
        let p = parsed("https://example.com/a");
        let got = p.resolve_location("https://cdn.test/f.dat").unwrap();
        assert_eq!(got, "https://cdn.test/f.dat");
    }

    #[test]
    fn resolve_location_rejects_non_https_target() {
        let p = parsed("https://127.0.0.1:8080/a");
        let err = p.resolve_location("http://127.0.0.1:8080/b").unwrap_err();
        assert!(matches!(err, GeodataError::InsecureRedirect(_)), "got {err:?}");
        assert_eq!(p.resolve_location("/b").unwrap(), "https://127.0.0.1:8080/b");
    }

    #[test]
    fn resolve_location_builds_root_relative_on_same_origin() {
        let p = parsed("https://example.com/a");
        assert_eq!(p.resolve_location("/f.dat").unwrap(), "https://example.com/f.dat");
        let p = parsed("https://example.com:8443/a");
        assert_eq!(p.resolve_location("/f.dat").unwrap(), "https://example.com:8443/f.dat");
    }

    /// Go `net/url` 支持任意相对 `Location`：裸相对路径也按当前路径解析。
    #[test]
    fn resolve_location_accepts_bare_relative_like_go() {
        let p = parsed("https://example.com/dir/a.dat");
        assert_eq!(p.resolve_location("f.dat").unwrap(), "https://example.com/dir/f.dat");
    }

    /// GH #406：RFC 3986 各类相对引用都按 Go `net/url` 解析，scheme 大小写不敏感。
    #[test]
    fn resolve_location_handles_rfc3986_references_like_go() {
        let p = parsed("https://example.com/dir/a.dat");
        assert_eq!(p.resolve_location("../asset.dat").unwrap(), "https://example.com/asset.dat");
        assert_eq!(p.resolve_location("./asset.dat").unwrap(), "https://example.com/dir/asset.dat");
        assert_eq!(
            p.resolve_location("?token=x").unwrap(),
            "https://example.com/dir/a.dat?token=x"
        );
        assert_eq!(
            p.resolve_location("//cdn.example/asset.dat").unwrap(),
            "https://cdn.example/asset.dat"
        );
        assert_eq!(p.resolve_location("HTTPS://cdn.test/f.dat").unwrap(), "https://cdn.test/f.dat");
        assert!(matches!(
            p.resolve_location("http://cdn.test/f.dat").unwrap_err(),
            GeodataError::InsecureRedirect(_)
        ));
    }

    #[test]
    fn parse_url_rejects_plain_http() {
        let d = RealAssetDownloader::new(PathBuf::from("/var/geo"));
        let err = d.parse_url("http://example.com/geoip.dat").unwrap_err();
        assert!(err.to_string().contains("https"));
        assert!(d.parse_url("https://example.com/geoip.dat").is_ok());
    }

    /// h2 请求的 `:authority` 由完整 URL 派生；SNI 对 IPv6 去方括号。
    #[test]
    fn parse_url_extracts_authority_like_net_url() {
        let p = parsed("https://example.com/geoip.dat");
        assert_eq!(p.url.as_str(), "https://example.com/geoip.dat");
        assert_eq!(p.sni_host, "example.com");

        let p = parsed("https://example.com:8443/geoip.dat?x=1");
        assert_eq!(p.url.port(), Some(8443));
        assert_eq!(p.url.path(), "/geoip.dat");
        assert_eq!(p.url.query(), Some("x=1"));

        let p = parsed("https://[::1]:8443/geoip.dat");
        assert_eq!(p.sni_host, "::1", "SNI 不能带 URL 方括号");
    }

    #[test]
    fn max_download_size_is_256_mib() {
        assert_eq!(MAX_DOWNLOAD_SIZE, 256 * 1024 * 1024);
    }

    /// GH #409：未注入 dialer 时下载显式失败，不落回裸 TCP。
    #[test]
    fn download_without_dialer_fails_visible() {
        let dir = unique_dir("no_dialer");
        let dl = RealAssetDownloader::new(dir.clone());
        let err = dl.download_to("https://example.com/x.dat", &dir.join("x.tmp")).unwrap_err();
        assert!(matches!(err, GeodataError::TaggedDialerMissing), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #409：取消在途建连（挂起的 dial future）立即归还 worker。
    #[test]
    fn cancel_in_flight_aborts_pending_dial() {
        struct PendingDialer;
        impl GeodataDialer for PendingDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _outbound: Option<&'a str>,
            ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, GeodataError>> + Send + 'a>>
            {
                Box::pin(std::future::pending())
            }
        }

        let dir = unique_dir("cancel_dial");
        let dl = Arc::new(RealAssetDownloader::new(dir.clone()));
        dl.install_geodata_dialer(Arc::new(PendingDialer), "");
        let worker = Arc::clone(&dl);
        let temp = dir.join("x.tmp");
        let handle =
            std::thread::spawn(move || worker.download_to("https://example.com/x.dat", &temp));
        std::thread::sleep(Duration::from_millis(100));
        dl.cancel_in_flight();
        let result = handle.join().unwrap();
        assert!(matches!(result, Err(GeodataError::Cancelled)), "got {result:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── body 落盘（h2 响应体语义，GH #408）──────────────────────

    fn body_bytes(data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn write_to_temp(
        data: &[u8],
        dir: &Path,
        content_length: Option<u64>,
        max: u64,
        append: bool,
    ) -> Result<Vec<u8>, GeodataError> {
        let path = dir.join("body.out");
        write_body(
            std::io::Cursor::new(body_bytes(data)),
            BodySink { path: &path, append },
            "https://example.com/x.dat",
            content_length,
            max,
        )?;
        Ok(std::fs::read(&path).unwrap())
    }

    #[test]
    fn write_body_passes_through_non_gzip_body() {
        let dir = unique_dir("body_plain");
        let got = write_to_temp(b"hello", &dir, Some(5), 1024, true).unwrap();
        assert_eq!(got, b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 覆盖写：同一路径两次调用 = 覆盖而非追加（默认契约）。
    #[test]
    fn write_body_overwrites_instead_of_appending() {
        let dir = unique_dir("body_overwrite");
        let path = dir.join("out.bin");
        write_body(
            std::io::Cursor::new(b"first".to_vec()),
            BodySink { path: &path, append: false },
            "https://x/y",
            Some(5),
            1024,
        )
        .unwrap();
        write_body(
            std::io::Cursor::new(b"second".to_vec()),
            BodySink { path: &path, append: false },
            "https://x/y",
            Some(6),
            1024,
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// staging 已在 temp 写入守卫头，正文必须续写（GH #410）。
    #[test]
    fn write_body_appends_after_existing_content() {
        let dir = unique_dir("body_append");
        let path = dir.join("out.bin");
        std::fs::write(&path, LUA_GUARD_HEADER).unwrap();
        write_body(
            std::io::Cursor::new(b"payload".to_vec()),
            BodySink { path: &path, append: true },
            "https://x/y",
            Some(7),
            1024,
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"\x12\x01\x00payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_body_decompresses_gzip_body() {
        let dir = unique_dir("body_gzip");
        let got = write_to_temp(&gzip(b"compressed-data"), &dir, None, 1024, true).unwrap();
        assert_eq!(got, b"compressed-data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go `gzip.NewReader` 缺省 `Multistream(true)`：串联 member 全部解压。
    #[test]
    fn write_body_decompresses_concatenated_gzip_members() {
        let dir = unique_dir("body_gzip_multi");
        let mut data = gzip(b"one");
        data.extend_from_slice(&gzip(b"two"));
        let got = write_to_temp(&data, &dir, None, 1024, true).unwrap();
        assert_eq!(got, b"onetwo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_body_rejects_gzip_expanding_over_limit() {
        let dir = unique_dir("body_gzip_bomb");
        let err = write_to_temp(&gzip(&[0u8; 4096]), &dir, None, 1024, true).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_body_rejects_empty_body() {
        let dir = unique_dir("body_empty");
        let err = write_to_temp(b"", &dir, Some(0), 1024, true).unwrap_err();
        assert!(matches!(err, GeodataError::EmptyResponse(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_body_rejects_truncated_gzip() {
        let dir = unique_dir("body_gzip_truncated");
        let mut data = gzip(b"payload");
        data.truncate(data.len() - 4);
        let err = write_to_temp(&data, &dir, None, 1024, true).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadFailed { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Content-Length 声明未读满即 EOF → 错误（GH #401），不是「成功但缺尾」。
    #[test]
    fn write_body_rejects_truncated_content_length() {
        let dir = unique_dir("body_truncated_len");
        let err = write_to_temp(b"short", &dir, Some(10), 1024, true).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadFailed { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 恰好 max 允许，max+1 拒（Go `io.LimitReader(body, max+1)` 语义）。
    #[test]
    fn write_body_limit_boundary_is_exact() {
        let dir = unique_dir("body_limit");
        let got = write_to_temp(&[7u8; 16], &dir, Some(16), 16, true).unwrap();
        assert_eq!(got.len(), 16);
        let err = write_to_temp(&[7u8; 17], &dir, Some(17), 16, true).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 16 }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go `fixLength`：重复 Content-Length 必须逐字一致，值必须是十进制数字。
    #[test]
    fn parse_content_length_matches_go_fix_length() {
        let url = "https://example.com/x.dat";
        assert_eq!(parse_content_length(&[], url).unwrap(), None);
        assert_eq!(parse_content_length(&["10".into(), "10".into()], url).unwrap(), Some(10));
        assert!(parse_content_length(&["10".into(), "11".into()], url).is_err());
        assert!(parse_content_length(&["+10".into()], url).is_err());
        assert!(parse_content_length(&["".into()], url).is_err());
        assert!(parse_content_length(&["12a".into()], url).is_err());
    }

    /// 监听 guard 按 owner token 摘除：释放一个只摘自己那条，不误伤另一个。
    ///
    /// 断言只看本测试自己的 owner token 条目，不用全局计数差值——同二进制
    /// 其它并行测试（如 download_assets）也会注册/摘除 guard，全局 baseline
    /// 在并发下不成立（bd 9ggr1，CI 三连败实证）。
    #[test]
    fn reload_listener_guard_removes_only_its_own_entry() {
        let first = register_reload_listener(Arc::new(|| Ok(())));
        let second = register_reload_listener(Arc::new(|| Ok(())));
        let (fid, sid) = (first.id, second.id);
        let contains = |id: u64| RELOAD_LISTENERS.lock().iter().any(|(eid, _)| *eid == id);
        assert!(contains(fid), "first entry registered");
        assert!(contains(sid), "second entry registered");
        drop(first);
        assert!(!contains(fid), "first guard removes its own entry");
        assert!(contains(sid), "unrelated entry untouched");
        drop(second);
        assert!(!contains(sid), "second guard removes its own entry");
    }
}
