//! HTTP 下载 trait + 调度注入。
//!
//! 对应 Go `app/geodata/download.go` 的 `downloader` + `idleConn` + `http.Client`。
//! HTTP fetch 与 dispatcher dial 全部留 trait 注入，避免绑定 hyper/reqwest。

use std::{
    io::{ErrorKind, Read},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use skeleton::clock::{Clock, SystemClock};
use skeleton_infra::fx::CancelSource;
use url::Url;
use xray_common::platform::filesystem::validate_local_name;

use crate::{
    config::GeodataAsset,
    error::GeodataError,
    swap::{Stage, clean, swap_all},
};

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
    let staged = download_assets(downloader, assets)?;

    // 无论后续 swap 成功与否，staged.temp 都已被 rename，不再是 temp。
    // 仅在 swap 失败时清理 staged.temp 残留。
    let tx = match swap_all(&staged) {
        Ok(tx) => tx,
        Err(e) => {
            clean(&staged);
            return Err(e);
        },
    };

    match reloader.reload() {
        Ok(()) => tx.commit().map_err(crate::swap::map_err),
        Err(reload_err) => {
            crate::error::at_error(&reload_err);
            // 回滚走 frame 唯一实现（每次回滚失败由 ReloadTx::rollback 内 error! 留痕）。
            let rollback_err = tx.rollback(crate::swap::log());
            match rollback_err {
                Ok(()) => Err(reload_err),
                Err(rb) => Err(GeodataError::Other(format!("{reload_err}; rollback: {rb}").into())),
            }
        },
    }
}

/// GeodataReloader trait：reload 重新加载已注册的 GeoIP/GeoSite 数据。
///
/// 对应 Go `reload()`：调用 `commongeodata.IPReg.Reload()` + `DomainReg.Reload()`。
pub trait GeodataReloader: Send + Sync {
    fn reload(&self) -> Result<(), GeodataError>;
}

/// Noop reloader：测试用。
pub struct NoopReloader;
impl GeodataReloader for NoopReloader {
    fn reload(&self) -> Result<(), GeodataError> {
        Ok(())
    }
}

/// 真实 AssetDownloader：用 std::net TCP 写最小 HTTP/1.1 GET。
///
/// 对应 Go `downloader` + `idleConn` + `http.Client` 中"实际下字节"的子集：
/// 不走 dispatcher dial（Go 走 tagged dialer）——这可由 trait 上层包装覆盖。当前实现：
///
/// - **只支持 `https://`**（rustls + webpki-roots 同步握手）：Go v26.11.9 `app/geodata/download.go`
///   已删除非 TLS 客户端，只剩 `httpsClient` 单一路径
/// - 跟随 redirect：Go `CheckRedirect` 语义（目标必须 https，`len(via) >= 20` 即停）
/// - 单连接一次性 GET，Body 流式落 temp 文件，落盘字节受 [`MAX_DOWNLOAD_SIZE`] 限制
/// - 默认 30s **每次读的空闲预算**（Go `idleConn.Read` 同语义，不是总时长），可用 `with_timeout`
///   覆盖；TLS 握手另有 30s 预算
/// - `cancel_in_flight` 可中止在途下载（Go `downloader.ctx` 取消）
/// - 状态码非 2xx → `UnexpectedStatus`
/// - 响应体为空 → `EmptyResponse`
pub struct RealAssetDownloader {
    asset_dir: PathBuf,
    timeout: std::time::Duration,
    /// 713x6：下载 deadline 时间源（P1-12 同款；生产 `SystemClock`，测试可注入
    /// `MockClock` 冻结时间线）。
    clock: Arc<dyn Clock>,
    /// 下载体上限（字节）。缺省 [`MAX_DOWNLOAD_SIZE`]；测试可下调。
    max_download_size: u64,
    /// 额外信任根（自签 / 私有 CA）。缺省仅 webpki-roots。
    extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// 取消对（udf `CancelSource`，粘性）：`cancel_in_flight` 置位后，
    /// connect / 握手 / 读写每个 IO 边界立即返回 `Cancelled`。
    cancel: CancelSource,
}

impl RealAssetDownloader {
    pub fn new(asset_dir: PathBuf) -> Self {
        // 只留源：取消是粘性状态（无接收者期间也存下），读侧即 `CancelSource::is_cancelled`。
        let (cancel, _token) = skeleton_infra::fx::cancel_pair();
        Self {
            asset_dir,
            timeout: std::time::Duration::from_secs(30),
            clock: Arc::new(SystemClock),
            max_download_size: MAX_DOWNLOAD_SIZE,
            extra_roots: Vec::new(),
            cancel,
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

    fn parse_url(&self, raws: &str) -> Result<ParsedUrl, GeodataError> {
        let raw = raws.trim();
        let fail = |reason: String| GeodataError::DownloadFailed { url: raw.to_string(), reason };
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
        // Host 头 = URL authority 原样：IPv6 保留方括号，显式非默认端口保留
        //（Go `net/http` 写 `req.URL.Host`）。
        let authority = url.host_str().unwrap_or_default();
        let host_header = match url.port() {
            Some(port) => format!("{authority}:{port}"),
            None => authority.to_string(),
        };
        // 请求目标 = path[?query]；空路径由 url crate 归一为 `/`（特殊 scheme），
        // 百分号编码原样保留。
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_string(),
        };
        Ok(ParsedUrl { url, sni_host, host_header, target })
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
    /// 解析后的完整 URL（重定向相对解析的基准）。
    url: Url,
    /// TLS SNI：IPv6 去方括号。
    sni_host: String,
    /// HTTP `Host` 头：authority 原样（含方括号 / 显式端口）。
    host_header: String,
    /// 请求目标：`path[?query]`。
    target: String,
}

impl ParsedUrl {
    /// 把响应 `Location` 解析为绝对 URL，并按 Go `CheckRedirect` 校验 scheme。
    ///
    /// Go `http.Client` 按 RFC 3986 相对解析；[`Url::join`] 同语义（绝对 /
    /// 根相对 / 相对路径全部覆盖），比手写拼接更接近 Go。
    fn resolve_location(&self, location: &str) -> Result<String, GeodataError> {
        let next = self.url.join(location.trim()).map_err(|e| GeodataError::DownloadFailed {
            url: self.url.to_string(),
            reason: format!("invalid redirect location {location}: {e}"),
        })?;
        // Go CheckRedirect：`req.URL.Scheme != "https"` 一律拒绝（含 http→http）。
        if next.scheme() != "https" {
            return Err(GeodataError::InsecureRedirect(next.to_string()));
        }
        Ok(next.to_string())
    }
}

impl RealAssetDownloader {
    /// 单跳 GET。返回 `Some(下一跳绝对 URL)` = 3xx 重定向（尚未落盘），`None` = 已落盘。
    fn fetch_once(
        &self,
        url: &str,
        temp_path: &std::path::Path,
    ) -> Result<Option<String>, GeodataError> {
        let parsed = self.parse_url(url)?;

        use std::io::Write;

        let addrs = parsed.url.socket_addrs(|| None).map_err(|e| GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!("resolve {}: {e}", parsed.sni_host),
        })?;
        let mut tcp = connect_with_cancel(&addrs, self.timeout, &self.cancel, url)?;
        // 读超时只是「IO 分片」：空闲预算与取消由 `IdleStream` 在每片到期时判定
        //（Go 用独立 goroutine 关连接，本同步实现用可轮询的短读窗口等价）。
        tcp.set_read_timeout(Some(IO_SLICE)).map_err(|e| GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!("set_read_timeout: {e}"),
        })?;
        // Go `idleConn.Write` 直通底层连接、不设写超时：此处同样不设。

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: xray-rust/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path = parsed.target,
            host = parsed.host_header,
        );
        // 713x6：deadline 起点取自注入时钟（原 bd 39hko 挂账收口，逐点 allow 已撤）。
        // Go v26.11.9 `app/geodata/download.go`：非 TLS 客户端已删除，只剩 https
        // 单一路径，故此处无 http 分支（`parse_url` 亦拒绝 http://）。
        // rustls::Stream 仅借用 &mut conn + &mut tcp，故 ClientConnection 须在
        // caller 栈上持有以延长 Stream 借用生命周期；https_handshake 内部用
        // `*conn = ClientConnection::new(...)` 重赋值。
        // 占位 ClientConnection 的裸 builder() 同样依赖进程级 provider（真 config 由
        // https_handshake 重建）：不先装好，workspace 双 provider 统一特性时此处 panic。
        xray_common::ensure_default_crypto_provider();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            ),
            rustls::pki_types::ServerName::try_from(parsed.sni_host.clone()).map_err(|e| {
                GeodataError::DownloadFailed {
                    url: url.to_string(),
                    reason: format!("invalid server name for SNI: {e}"),
                }
            })?,
        )
        .map_err(|e| GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!(
                "rustls ClientConnection (initial; will be overwritten by https_handshake): {e}"
            ),
        })?;
        let mut tls = https_handshake(
            &mut conn,
            &mut tcp,
            &parsed.sni_host,
            self.clock.as_ref(),
            self.timeout,
            &self.extra_roots,
            &self.cancel,
        )?;
        if self.cancel.is_cancelled() {
            return Err(GeodataError::Cancelled);
        }
        tls.write_all(req.as_bytes()).map_err(|e| GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!("write request (tls): {e}"),
        })?;
        let redirect = read_http_body(
            tls,
            url,
            temp_path,
            self.clock.as_ref(),
            self.timeout,
            &self.cancel,
            self.max_download_size,
        )?;
        match redirect {
            Some(location) => Ok(Some(parsed.resolve_location(&location)?)),
            None => Ok(None),
        }
    }
}

impl AssetDownloader for RealAssetDownloader {
    fn download_to(&self, url: &str, temp_path: &std::path::Path) -> Result<(), GeodataError> {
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
        resolve_under_dir(&self.asset_dir, file)
    }

    fn cancel_in_flight(&self) {
        self.cancel.cancel();
    }
}
/// 同步 IO 的轮询分片：socket 读超时按此设置，空闲/取消判定不必等满整个预算。
const IO_SLICE: Duration = Duration::from_millis(500);

/// 响应头上限（Go `http.DefaultMaxHeaderBytes` = 1 MiB）。去掉绝对 deadline 后，
/// 「每字节都有进展」的响应能无限增长，必须有独立上限。
const MAX_HEADER_BYTES: usize = 1024 * 1024;

/// 空闲读的 abort 码：读端写在这里，错误落 `GeodataError` 时再定因
/// （gzip 解码层可能包装 `io::Error`，不能只靠 kind 区分）。
const ABORT_IDLE: u8 = 1;
const ABORT_CANCEL: u8 = 2;

/// 把读错误落成 `GeodataError`：先看 abort 槽（空闲 / 取消），否则是传输错误。
fn read_error(abort: &AtomicU8, url: &str, what: &str, e: std::io::Error) -> GeodataError {
    match abort.load(Ordering::Acquire) {
        ABORT_IDLE => GeodataError::IdleTimeout,
        ABORT_CANCEL => GeodataError::Cancelled,
        _ => GeodataError::DownloadFailed { url: url.to_string(), reason: format!("{what}: {e}") },
    }
}

/// 可取消的阻塞 `connect`（Go `task.Run(ctx, dial)` 的同步等价）。
///
/// std 没有「可打断的 connect」：阻塞拨号放到旁路线程（自带 `idle` 预算，最迟
/// 预算到期自行退出并释放 socket），调用线程每 [`IO_SLICE`] 轮询取消令牌，因此
/// Feature/Instance close 能立刻归还下载 worker。按解析出的地址逐个尝试
/// （同 std `TcpStream::connect` 的多地址语义）。
fn connect_with_cancel(
    addrs: &[SocketAddr],
    idle: Duration,
    cancel: &CancelSource,
    url: &str,
) -> Result<TcpStream, GeodataError> {
    if addrs.is_empty() {
        return Err(GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: "url resolved to no address".into(),
        });
    }
    let mut last = String::new();
    for addr in addrs {
        let (tx, rx) = mpsc::channel();
        let addr = *addr;
        // §3.5.6 ①类站点：本同步路径没有 async 托管口；线程只做一次阻塞 connect，
        // 寿命 <= idle 预算，取消后最迟预算到期自行退出。
        #[allow(
            clippy::disallowed_methods,
            reason = "同步 HTTP 客户端无 async 托管口；阻塞 connect 必须旁路才能被取消打断，线程寿命 <= idle 预算"
        )]
        let _spawned = std::thread::spawn(move || {
            let _ = tx.send(TcpStream::connect_timeout(&addr, idle));
        });
        // 线程创建失败不影响正确性：错误经 channel 断开体现。
        loop {
            if cancel.is_cancelled() {
                return Err(GeodataError::Cancelled);
            }
            match rx.recv_timeout(IO_SLICE) {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => {
                    last = format!("connect {addr}: {e}");
                    break;
                },
                Err(mpsc::RecvTimeoutError::Timeout) => {},
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    last = format!("connect {addr}: worker exited");
                    break;
                },
            }
        }
    }
    Err(GeodataError::DownloadFailed { url: url.to_string(), reason: last })
}

/// 空闲读端（Go `idleConn.Read` 语义）。
///
/// 底层 socket 读超时是 [`IO_SLICE`] 而非整个预算，故每片到期都能检查取消令牌与
/// 空闲预算：每读成功一次即重置预算 ⇒ 慢而持续（每片都有进展）的响应不会被总时长
/// 误拒；单次停滞超过 `idle` 才报 `IdleTimeout`；取消令牌置位即返回。
struct IdleStream<'a, R: Read> {
    inner: R,
    clock: &'a dyn Clock,
    idle: Duration,
    deadline: Instant,
    cancel: &'a CancelSource,
    abort: &'a AtomicU8,
}

impl<'a, R: Read> IdleStream<'a, R> {
    fn new(
        inner: R,
        clock: &'a dyn Clock,
        idle: Duration,
        cancel: &'a CancelSource,
        abort: &'a AtomicU8,
    ) -> Self {
        Self { inner, clock, idle, deadline: clock.now_instant() + idle, cancel, abort }
    }

    fn abort_with(&self, code: u8) -> std::io::Error {
        self.abort.store(code, Ordering::Release);
        // 只借 TimedOut 做载体：定因看 abort 槽（`read_error`）。
        std::io::Error::from(ErrorKind::TimedOut)
    }
}

impl<R: Read> Read for IdleStream<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.cancel.is_cancelled() {
                return Err(self.abort_with(ABORT_CANCEL));
            }
            match self.inner.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        self.deadline = self.clock.now_instant() + self.idle;
                    }
                    return Ok(n);
                },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.clock.now_instant() >= self.deadline {
                        return Err(self.abort_with(ABORT_IDLE));
                    }
                },
                Err(e) if e.kind() == ErrorKind::Interrupted => {},
                Err(e) => return Err(e),
            }
        }
    }
}

/// 把 rustls「对端未发 close_notify 即关连接」的 `UnexpectedEof` 当 body 结束。
///
/// Go `crypto/tls.Conn` 对无 close_notify 的关闭按 EOF 处理；HTTP/1.1 body 本就以
/// Content-Length 或连接关闭定界。不翻译的话，多 member gzip 读完末 member 再探
/// 下一 member 时会把正常响应误判成传输中断。
struct TolerantEof<R>(R);

impl<R: Read> Read for TolerantEof<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(0),
            other => other,
        }
    }
}

/// 共享 HTTP/1.1 响应解析与 body 落盘逻辑。
///
/// 接收任意 `R: Read`：裸 TCP（http） 或 `rustls::Stream<...>`（https）。
/// 解析状态行 + Content-Length，按协议规定读取 body 到 `temp_path`。
///
/// 返回 `Some(Location)` 表示 3xx 需跟跳（未落盘），`None` 表示 body 已落盘。
///
/// `max_size` = 下载体上限（Go `maxDownloadSize`，默认 [`MAX_DOWNLOAD_SIZE`]）：
/// ① `Content-Length > max_size` → 头部即拒；② 落盘字节累计 `> max_size` → 中止拒收
/// （Go `io.LimitReader(body, max+1)` + `n > max` 的等价语义：恰好 max 允许，max+1 拒）。
///
/// gzip：body 前两字节为 `1f 8b` 时流式解压后落盘（Go `gzip.NewReader(br)`），
/// 此时 ② 的上限作用在**解压后**字节。内存上界与 body 大小无关：8 KiB 读缓冲 +
/// 解码器自带 8 KiB BufReader + 32 KiB inflate 窗口。
///
/// 超时 = Go `idleConn.Read` 语义：`idle` 是**每次读**的空闲预算（成功读一次即
/// 重置），不是整段响应的总时长；`cancel` 置位即中止。
fn read_http_body<R: std::io::Read>(
    stream: R,
    url: &str,
    temp_path: &std::path::Path,
    clock: &dyn Clock,
    idle: std::time::Duration,
    cancel: &CancelSource,
    max_size: u64,
) -> Result<Option<String>, GeodataError> {
    let abort = AtomicU8::new(0);
    let mut stream = IdleStream::new(stream, clock, idle, cancel, &abort);

    // 读 headers 到 \r\n\r\n。
    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if header_buf.len() > MAX_HEADER_BYTES {
                    return Err(GeodataError::DownloadFailed {
                        url: url.to_string(),
                        reason: format!("response headers exceed {MAX_HEADER_BYTES} bytes"),
                    });
                }
            },
            Err(e) => return Err(read_error(&abort, url, "read header", e)),
        }
    }

    let header_str =
        std::str::from_utf8(&header_buf).map_err(|e| GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!("invalid header utf-8: {e}"),
        })?;

    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let _http_ver = status_parts.next();
    let status_code: u16 = status_parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
        GeodataError::DownloadFailed {
            url: url.to_string(),
            reason: format!("invalid status line: {status_line}"),
        }
    })?;

    let mut content_length: Option<usize> = None;
    let mut location: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.trim().eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
            }
        }
    }

    if (300..400).contains(&status_code) {
        // Go 客户端自动跟随 redirect；缺 Location 的 3xx 无从跟随 → Go fetch 按
        // "status < 200 || >= 300" 报 UnexpectedStatus。
        return match location {
            Some(loc) => Ok(Some(loc)),
            None => Err(GeodataError::UnexpectedStatus(status_code)),
        };
    }

    if !(200..300).contains(&status_code) {
        return Err(GeodataError::UnexpectedStatus(status_code));
    }

    // Go `app/geodata/download.go`：`resp.ContentLength > maxDownloadSize` → 头部即拒
    // （未知长度 = -1，不触发本分支，落到下面的流式计数）。
    if let Some(len) = content_length {
        if len as u64 > max_size {
            return Err(GeodataError::DownloadTooLarge { limit: max_size });
        }
    }

    // 追加写：staging 已把 Go `luaGuardHeader` 写进 temp（`downloadOne` 同形态），
    // 正文必须续写在其后而非截断（截断会抹掉守卫头）。
    let mut out =
        std::fs::OpenOptions::new().create(true).append(true).open(temp_path).map_err(|e| {
            GeodataError::DownloadFailed {
                url: url.to_string(),
                reason: format!("open temp file: {e}"),
            }
        })?;

    // gzip magic 探测（Go `br.Peek(2)`；判定条件 `len(header) == 2 && 1f 8b`）：
    // 只看前两字节，与文件名/URL 后缀无关。不足 2 字节 → 按非 gzip 处理。
    let mut head = [0u8; 2];
    let mut head_len = 0usize;
    while head_len < head.len() {
        match stream.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(e) => return Err(read_error(&abort, url, "read body head", e)),
        }
    }
    let is_gzip = head[..head_len] == [0x1f_u8, 0x8b];
    // 已 peek 的字节接回 body 流（Go 侧由 bufio.Reader 天然回填）。
    let mut body = std::io::Cursor::new(head).take(head_len as u64).chain(stream);

    let total = if is_gzip {
        // 上限作用在**解压后**字节（Go `io.LimitReader(zr, max+1)`）：防解压炸弹。
        // 截断/损坏的 gzip 由解码器报错（member 中途 EOF → `unexpected end of file`），
        // 半截 temp 文件由 `download_one` 在错误路径删掉，不会静默当资产用。
        //
        // body 边界：Content-Length 已知就钳住（Go `http.body` 同语义），末 member
        // 后是干净 EOF；未知长度时把「无 close_notify 的 TLS EOF」当 body 结束，
        // 否则多 member 探测会把正常响应误判成传输中断（判错由 gzip 层兜住：
        // 截断的 member 仍报错）。
        let body: Box<dyn std::io::Read + '_> = match content_length {
            Some(len) => Box::new(TolerantEof(body.take(len as u64))),
            None => Box::new(TolerantEof(body)),
        };
        // `MultiGzDecoder` = Go `gzip.NewReader` 缺省 `Multistream(true)`：
        // 串联 member 逐个解压到 body 结束，不再停在第一个 member。
        let mut decoder = flate2::read::MultiGzDecoder::new(body);
        copy_body(&mut decoder, &mut out, url, max_size, &abort)?
    } else {
        // 明文 body：长度已知则钳住；未知长度读到连接关闭（rustls 的 EOF 报错
        // 仍按传输错误上抛，不吞截断）。
        match content_length {
            Some(len) => copy_body(&mut body.take(len as u64), &mut out, url, max_size, &abort)?,
            None => copy_body(&mut body, &mut out, url, max_size, &abort)?,
        }
    };

    if total == 0 {
        return Err(GeodataError::EmptyResponse(url.to_string()));
    }
    Ok(None)
}

/// 把 `reader` 流式写到 `out`，返回落盘字节数。
///
/// Go `io.Copy(writer, io.LimitReader(body, max+1))` + `n > max → 拒` 的等价语义：
/// 恰好 `max_size` 允许，超 1 字节即拒（超限字节不写进 temp）。
/// body 边界由调用方钳住（Content-Length / 连接关闭），此处读到 EOF 为止。
///
/// 内存上界：固定 8 KiB 栈缓冲，与 body 大小无关。
fn copy_body<R: std::io::Read>(
    reader: &mut R,
    out: &mut std::fs::File,
    url: &str,
    max_size: u64,
    abort: &AtomicU8,
) -> Result<u64, GeodataError> {
    use std::io::Write;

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
            Err(e) => return Err(read_error(abort, url, "read body", e)),
        }
    }
    Ok(total)
}

/// rustls 0.23 同步 TLS 握手：吃 std TCP，包成 `rustls::Stream<ClientConnection, TcpStream>`。
///
/// 默认信任根 = 平台系统根 ∪ webpki（`xray_common::tls_roots`，对齐 Go 系统根池，
/// GH #346）；`extra_roots` 追加其上。SNI 取 host。
/// 握手循环到 `is_handshaking=false` 为止（rustls 0.23 同步 API）。
/// rustls 0.23 同步 TLS 握手：构造 ClientConnection + 同步握手 + 返回借用 conn/tcp 的 Stream。
///
/// lifetime 约束：caller 在 `https_handshake` 同一 scope 内持有 `conn`（栈上），
/// `tcp` 来自 caller 拥有的 TcpStream（也需 caller 在 stream 使用期间存活）。
/// 返回的 Stream 借用两者，caller 在该 scope 内消费完毕后 conn/tcp 顺序 drop。
///
/// 默认信任根 = 平台系统根 ∪ webpki（`xray_common::tls_roots`，对齐 Go 系统根池，
/// GH #346）；`extra_roots` 追加其上。SNI 取 host。
///
/// 握手推进用 [`rustls::ClientConnection::complete_io`]（bd vfu5l）：阻塞 socket +
/// `SO_RCVTIMEO` 下由墙钟 deadline 兜底，无热旋。
fn https_handshake<'a>(
    conn: &'a mut rustls::ClientConnection,
    tcp: &'a mut std::net::TcpStream,
    host: &str,
    clock: &dyn Clock,
    timeout: std::time::Duration,
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
    cancel: &CancelSource,
) -> Result<rustls::Stream<'a, rustls::ClientConnection, std::net::TcpStream>, GeodataError> {
    use rustls::{ClientConfig, pki_types::ServerName};

    xray_common::ensure_default_crypto_provider();

    // 默认信任根 = 平台系统根 ∪ webpki（与 xray-tls 默认 config / Router webhook
    // 同一策略，GH #346）；`extra_roots` 在其上追加（显式定制根优先）。
    let mut roots = xray_common::tls_roots::default_client_root_store();
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|e| GeodataError::DownloadFailed {
            url: host.to_string(),
            reason: format!("invalid extra root certificate: {e}"),
        })?;
    }
    let config =
        Arc::new(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth());
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|e| GeodataError::DownloadFailed {
            url: host.to_string(),
            reason: format!("invalid server name for SNI: {e}"),
        })?;
    *conn = rustls::ClientConnection::new(config, server_name).map_err(|e| {
        GeodataError::DownloadFailed {
            url: host.to_string(),
            reason: format!("rustls ClientConnection::new: {e}"),
        }
    })?;

    // 713x6：握手墙钟截止取自注入时钟（原 bd 39hko 挂账收口，逐点 allow 已撤）。
    let deadline = clock.now_instant() + timeout;
    // bd vfu5l：必须用 `complete_io` 驱动握手。旧实现用零字节缓冲
    // `tls.read(&mut [0u8; 0])` 推进——rustls `Reader::read` 在 `buf.is_empty()`
    // 时直接 `Ok(0)` 早返（conn.rs:233-241），record 从不进状态机 ⇒
    // `is_handshaking()` 恒 true，循环热旋到 deadline（https 下载 100% 失败且
    // 期间 100% CPU）。`complete_io` 是 rustls 官方驱动方式（read → process_new_packets
    // → write，直到握手完成）。
    while conn.is_handshaking() {
        if cancel.is_cancelled() {
            return Err(GeodataError::Cancelled);
        }
        if clock.now_instant() > deadline {
            return Err(GeodataError::IdleTimeout);
        }
        match conn.complete_io(&mut *tcp) {
            // 有进展则 continue（脱手时握手可能已完成）；零进展仍在握手 = 停滞，
            // 不能再转（否则退化成热旋）。
            Ok((0, 0)) => {
                return Err(GeodataError::DownloadFailed {
                    url: host.to_string(),
                    reason: "rustls handshake stalled: no IO progress".to_string(),
                });
            },
            Ok(_) => {},
            // 阻塞 socket + SO_RCVTIMEO：本次窗口内无数据（Windows=TimedOut，
            // Unix=WouldBlock），回循环顶由 deadline 判定，不当作握手失败。
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {},
            Err(e) => {
                return Err(GeodataError::DownloadFailed {
                    url: host.to_string(),
                    reason: format!("rustls handshake: {e}"),
                });
            },
        }
    }

    Ok(rustls::Stream::new(&mut *conn, &mut *tcp))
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
static RELOAD_LISTENERS: std::sync::LazyLock<parking_lot::Mutex<Vec<ReloadListener>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

/// 注册 geodata 热更监听。生产唯一注册点 = `xray-core::wiring`（路由装配后）。
pub fn register_reload_listener(listener: ReloadListener) {
    RELOAD_LISTENERS.lock().push(listener);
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

impl GeodataReloader for ReloadBothRegistries {
    fn reload(&self) -> Result<(), GeodataError> {
        use xray_geodata::matcher::{domain::DOMAIN_REG, ip::IP_REG};

        // IP 侧：真 reload——每个已登记 matcher 用**自己的 rules** 从新资产重建
        //（bd hdgz9：旧 `reload_with(&[])` 是假成功标记，且 Go 无「同一份新规则
        // 覆盖所有 matcher」语义）。任一条失败 ⇒ 整次热更失败（不半切）。
        if let Err(e) = IP_REG.reload() {
            tracing::warn!(target: "xray_app_geodata", "IP_REG.reload failed: {e}");
            return Err(GeodataError::ReloadFailed(format!("IP_REG: {e}")));
        }
        // 域名侧：真 reload——每个已登记 matcher 用**自己的 pb 规则 + 资产目录**
        // 重建（bd ochlx：旧 `reload_with(Vec::new())` 是假成功标记，Go 无「同一份
        // 新规则覆盖所有 matcher」语义）。任一条失败 ⇒ 整次热更失败（不半切）。
        if let Err(e) = DOMAIN_REG.reload() {
            tracing::warn!(target: "xray_app_geodata", "DOMAIN_REG.reload failed: {e}");
            return Err(GeodataError::ReloadFailed(format!("DOMAIN_REG: {e}")));
        }
        // bd 2bmns G-2：真正的派生消费方（路由规则）由监听方自行从新 `.dat` 重新
        // 派生。任一失败 → 整次热更失败。
        let listeners: Vec<ReloadListener> = RELOAD_LISTENERS.lock().clone();
        for (idx, listener) in listeners.iter().enumerate() {
            if let Err(e) = listener() {
                tracing::warn!(
                    target: "xray_app_geodata",
                    listener = idx,
                    "geodata reload listener failed: {e}"
                );
                return Err(GeodataError::ReloadFailed(format!("listener#{idx}: {e}")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——unique_dir 取时保持原语义，时钟禁令只约束生产路径"
    )]
    use std::io::Write;

    use parking_lot::Mutex;
    use skeleton::clock::MockClock;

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
        // temp 文件应被清理
        let calls = dl.snapshot();
        assert_eq!(calls.len(), 2);
        // 第一个 temp 应被 clean 删除
        assert!(!calls[0].1.exists());
        // 失败 asset 自己的 temp（已写入守卫头）同样删除
        assert!(!calls[1].1.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_with_update_success_commits() {
        let dir = unique_dir("reload_ok");
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];
        reload_with_update(&dl, &NoopReloader, &assets).unwrap();
        // target 应存在：staging 守卫头（GH #410）+ 下载正文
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
    }

    #[test]
    fn reload_with_update_reload_failure_rolls_back() {
        let dir = unique_dir("reload_rollback");
        // 先准备 original
        let target = dir.join("a.dat");
        std::fs::write(&target, "original").unwrap();

        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "a.dat".into() }];
        let err = reload_with_update(&dl, &FailingReloader, &assets).unwrap_err();
        assert!(matches!(err, GeodataError::ReloadFailed { .. }));
        // 回滚后内容应是 original
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noop_reloader_returns_ok() {
        assert!(NoopReloader.reload().is_ok());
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
        // Go CheckRedirect: `req.URL.Scheme != "https"` → 拒绝（http→http 也拒）。
        let p = parsed("https://127.0.0.1:8080/a");
        let err = p.resolve_location("http://127.0.0.1:8080/b").unwrap_err();
        assert!(matches!(err, GeodataError::InsecureRedirect(_)), "got {err:?}");
        // 同一基址 + 根相对路径 → 解析结果仍是 https → 放行（Go 同语义）
        assert_eq!(
            p.resolve_location("/b").unwrap(),
            "https://127.0.0.1:8080/b",
            "根相对路径应与 Go net/url 一样解析"
        );
    }

    #[test]
    fn resolve_location_builds_root_relative_on_same_origin() {
        let p = parsed("https://example.com/a");
        assert_eq!(p.resolve_location("/f.dat").unwrap(), "https://example.com/f.dat");
        // 非默认端口需带回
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
        // scheme-relative：继承当前 https，authority 换成 Location 的。
        assert_eq!(
            p.resolve_location("//cdn.example/asset.dat").unwrap(),
            "https://cdn.example/asset.dat"
        );
        // scheme 名大小写不敏感（Go net/url 同样归一为小写）。
        assert_eq!(p.resolve_location("HTTPS://cdn.test/f.dat").unwrap(), "https://cdn.test/f.dat");
        // 解析后仍是 http → 降级拒绝（无论相对 / 绝对）。
        assert!(matches!(
            p.resolve_location("http://cdn.test/f.dat").unwrap_err(),
            GeodataError::InsecureRedirect(_)
        ));
    }

    /// bd vfu5l 验收：TLS 握手必须真的推进。
    ///
    /// 改前用零字节缓冲 `tls.read(&mut [0u8; 0])` 驱动握手——rustls
    /// `Reader::read` 在 `buf.is_empty()` 时直接 `Ok(0)`（conn.rs:233-241），
    /// record 永不进状态机 ⇒ `is_handshaking()` 恒 true ⇒ 循环热旋到
    /// `IdleTimeout`（https geodata 下载 100% 失败 + 100% CPU）。
    ///
    /// 本地回环真 rustls 服务端（自签证书，不在 webpki-roots 内）：握手推进后
    /// 客户端必然在**证书校验**处失败——错误必须来自握手层而不是 IdleTimeout，
    /// 且必须立即返回。
    #[test]
    fn https_handshake_progresses_to_cert_verification() {
        // workspace feature unification 可能同时启用 ring + aws-lc-rs 两个
        // CryptoProvider，rustls 进程级自动裁决会 panic（bd rknm/jrh7）⇒
        // 测试按全仓惯例显式安装（生产路径走同一入口）。
        xray_common::ensure_default_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_cfg = std::sync::Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(server_cfg).unwrap();
            // 客户端验签失败即断开 → 服务端拿到 EOF / alert，结果无关紧要。
            let _ = conn.complete_io(&mut tcp);
        });

        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            ),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        let started = std::time::Instant::now();
        let (cancel, _) = skeleton_infra::fx::cancel_pair();
        let err = match https_handshake(
            &mut conn,
            &mut tcp,
            "localhost",
            &SystemClock,
            std::time::Duration::from_secs(5),
            &[],
            &cancel,
        ) {
            Ok(_) => panic!("self-signed cert must fail verification"),
            Err(e) => e,
        };
        let elapsed = started.elapsed();
        drop(tcp);
        server.join().unwrap();

        assert!(!matches!(err, GeodataError::IdleTimeout), "改前症状（热旋到 IdleTimeout）: {err}");
        assert!(err.to_string().contains("rustls handshake"), "应为握手层错误: {err}");
        assert!(elapsed < std::time::Duration::from_secs(5), "握手必须立即推进，实际 {elapsed:?}");
    }

    // ===== bd dr0fu B-7：geodata 下载加固（对齐 Go v26.11.9 48f62b80）=====

    /// Go v26.11.9 `app/geodata/download.go`：非 TLS 客户端已删除（只剩
    /// `httpsClient`），故 http:// URL 一律拒收。
    #[test]
    fn parse_url_rejects_plain_http() {
        let d = RealAssetDownloader::new(PathBuf::from("/var/geo"));
        let err = match d.parse_url("http://example.com/geoip.dat") {
            Ok(_) => panic!("http:// 必须拒收"),
            Err(e) => e,
        };
        assert!(matches!(err, GeodataError::DownloadFailed { .. }), "got {err:?}");
        assert!(err.to_string().contains("https"), "错误信息应指明 https 约束: {err}");
        // https 正常放行
        assert!(d.parse_url("https://example.com/geoip.dat").is_ok());
    }

    /// Go `maxDownloadSize = 256 * 1024 * 1024`：上限常量口径。
    #[test]
    fn max_download_size_is_256_mib() {
        assert_eq!(MAX_DOWNLOAD_SIZE, 256 * 1024 * 1024);
    }

    /// 测试空闲预算（远大于任何本地回环读的「进展间隔」）。
    const TEST_IDLE: Duration = Duration::from_secs(5);

    fn no_cancel() -> CancelSource {
        skeleton_infra::fx::cancel_pair().0
    }

    /// 自签服务器 config：SAN = 127.0.0.1（IP SAN）。
    ///
    /// 客户端 SNI 走 `ServerName::try_from("127.0.0.1")` → `ServerName::IpAddress`，
    /// webpki 走 IP SAN 校验路径；证书经 `with_extra_root_cert` 注入信任根。
    fn self_signed_server()
    -> (std::sync::Arc<rustls::ServerConfig>, rustls::pki_types::CertificateDer<'static>) {
        xray_common::ensure_default_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let cfg = std::sync::Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        (cfg, cert_der)
    }

    /// 本地回环 TLS server：回写固定 HTTP 响应，并把收到的请求回传给测试。
    ///
    /// 返回 `(addr, 自签证书, 请求文本 rx)` —— 证书供 `with_extra_root_cert` 注入
    /// 信任根；请求文本用于断言请求行 / `Host` 头。
    fn spawn_tls_responder(
        response: Vec<u8>,
    ) -> (std::net::SocketAddr, rustls::pki_types::CertificateDer<'static>, mpsc::Receiver<String>)
    {
        let (server_cfg, cert_der) = self_signed_server();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (request_tx, request_rx) = mpsc::channel();
        #[allow(
            clippy::disallowed_methods,
            reason = "测试：本地 TLS stub 服务器线程，随进程退出回收"
        )]
        std::thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else { return };
            let mut conn = match rustls::ServerConnection::new(server_cfg) {
                Ok(c) => c,
                Err(_) => return,
            };
            if conn.complete_io(&mut tcp).is_err() {
                return;
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            use std::io::{Read, Write};
            // 读走请求（客户端写完 GET 后等响应），再回写响应。
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).unwrap_or(0);
            let _ = request_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = tls.write_all(&response);
            let _ = tls.flush();
        });
        (addr, cert_der, request_rx)
    }

    /// 本地回环 TLS server：前 `redirects` 个连接回 302 到自身 URL，其后的连接回 200 + body。
    ///
    /// 用于 Go `CheckRedirect`（`len(via) >= 20`）跳数语义测试：Location 指回自身
    /// 即重定向环，客户端每跳重新拨号；连接数按上限封顶，超限时末次 302 由客户端
    /// 自行拒绝（服务端线程不再 accept，随进程退出回收）。
    fn spawn_self_redirect_responder(
        redirects: usize,
        body: Vec<u8>,
    ) -> (std::net::SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        let (server_cfg, cert_der) = self_signed_server();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_response = response(&body, true);
        // 19 跳及以下：redirects 次 302 + 1 次 200；达上限：只剩 20 次 302。
        let connections =
            if redirects >= MAX_REDIRECT_REQUESTS { MAX_REDIRECT_REQUESTS } else { redirects + 1 };
        #[allow(
            clippy::disallowed_methods,
            reason = "测试：本地 TLS stub 服务器线程，随进程退出回收"
        )]
        std::thread::spawn(move || {
            for hop in 0..connections {
                let Ok((mut tcp, _)) = listener.accept() else { return };
                let mut conn = match rustls::ServerConnection::new(server_cfg.clone()) {
                    Ok(c) => c,
                    Err(_) => return,
                };
                if conn.complete_io(&mut tcp).is_err() {
                    return;
                }
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                use std::io::{Read, Write};
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf);
                let resp = if hop < redirects {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{}/geoip.dat\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        addr.port()
                    )
                    .into_bytes()
                } else {
                    ok_response.clone()
                };
                let _ = tls.write_all(&resp);
                let _ = tls.flush();
            }
        });
        (addr, cert_der)
    }

    /// Go `resp.ContentLength > maxDownloadSize` → 头部即拒（不下载 body）。
    ///
    /// 直接驱动 `read_http_body`（HTTP 响应字节流），无需真造 256 MiB 流量。
    #[test]
    fn read_http_body_rejects_content_length_over_limit() {
        let dir = unique_dir("size_cl");
        let temp = dir.join("out.tmp");
        let body = vec![b'x'; 4096];
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);

        let err = read_http_body(
            std::io::Cursor::new(resp),
            "https://example.com/geoip.dat",
            &temp,
            &SystemClock,
            TEST_IDLE,
            &no_cancel(),
            1024,
        )
        .unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 1024 }), "got {err:?}");
        // 拒收时不得留下半截文件内容被当成有效资产。
        let written = std::fs::read(&temp).unwrap_or_default();
        assert!(written.len() <= 1024, "超限 body 不得整段落盘，实际 {} 字节", written.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go `io.Copy(writer, io.LimitReader(body, max+1))` + `n > max → 拒`：
    /// 恰好等于上限**允许**，超 1 字节拒收（无 Content-Length 的流式响应路径）。
    #[test]
    fn read_http_body_allows_exactly_limit_and_rejects_one_byte_over() {
        let dir = unique_dir("size_edge");

        // ① 恰好 1024 字节（无 Content-Length 头 → 走流式计数路径）→ 成功。
        let temp = dir.join("exact.tmp");
        let mut resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        resp.extend_from_slice(&vec![b'x'; 1024]);
        read_http_body(
            std::io::Cursor::new(resp),
            "https://example.com/geoip.dat",
            &temp,
            &SystemClock,
            TEST_IDLE,
            &no_cancel(),
            1024,
        )
        .expect("恰好等于上限应放行");
        assert_eq!(std::fs::read(&temp).unwrap().len(), 1024);

        // ② 1025 字节（超 1 字节）→ 拒收。
        let temp2 = dir.join("over.tmp");
        let mut resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        resp.extend_from_slice(&vec![b'x'; 1025]);
        let err = read_http_body(
            std::io::Cursor::new(resp),
            "https://example.com/geoip.dat",
            &temp2,
            &SystemClock,
            TEST_IDLE,
            &no_cancel(),
            1024,
        )
        .unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 1024 }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 端到端：超限 body（TLS 回环）被拒 —— 走真实 `download_to` 路径。
    #[test]
    fn download_rejects_body_larger_than_limit() {
        let dir = unique_dir("size_e2e");
        let body = vec![b'x'; 4096];
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let (addr, cert, _req) = spawn_tls_responder(resp);

        let dl = RealAssetDownloader::new(dir.clone())
            .with_extra_root_cert(cert)
            .with_max_download_size(1024);
        let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
        let temp = dir.join("out.tmp");
        let err = dl.download_to(&url, &temp).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 1024 }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 正常下载仍工作（TLS 回环，200 + body 落 temp 文件）。
    #[test]
    fn download_over_tls_succeeds_for_normal_payload() {
        let dir = unique_dir("tls_ok");
        let body = b"PAYLOAD-123".to_vec();
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let (addr, cert, _req) = spawn_tls_responder(resp);

        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
        let temp = dir.join("downloaded.tmp");
        dl.download_to(&url, &temp).expect("https 下载应成功");
        assert_eq!(std::fs::read(&temp).unwrap(), body);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go `app/geodata/geodata.go` `New()`：扩展名非 `.dat` → 拒收（fail-visible）。
    #[test]
    fn download_assets_rejects_non_dat_extension() {
        let dir = unique_dir("ext_reject");
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![GeodataAsset { url: "u1".into(), file: "asset.lua".into() }];
        let err = download_assets(&dl, &assets).unwrap_err();
        assert!(matches!(err, GeodataError::InvalidAssetExtension { .. }), "got {err:?}");
        // 拒收 = 显式失败，且不产生任何 stage（禁静默跳过）。
        assert!(dl.snapshot().is_empty(), "拒收前不得发起下载");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `.dat` / `.DAT` 放行（Go `strings.EqualFold` 大小写不敏感）。
    #[test]
    fn download_assets_accepts_dat_extension_case_insensitively() {
        let dir = unique_dir("ext_ok");
        let dl = StubDownloader::new(dir.clone());
        let assets = vec![
            GeodataAsset { url: "u1".into(), file: "a.dat".into() },
            GeodataAsset { url: "u2".into(), file: "b.DAT".into() },
        ];
        let stages = download_assets(&dl, &assets).unwrap();
        assert_eq!(stages.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 测试用 gzip 压缩（Go 侧用 `compress/gzip`）。
    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// 拼一个 200 响应（`content_length` = 是否带 Content-Length 头）。
    fn response(body: &[u8], with_content_length: bool) -> Vec<u8> {
        let mut resp = if with_content_length {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes()
        } else {
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec()
        };
        resp.extend_from_slice(body);
        resp
    }

    fn body_into(resp: Vec<u8>, temp: &std::path::Path, max_size: u64) -> Result<(), GeodataError> {
        read_http_body(
            std::io::Cursor::new(resp),
            "https://example.com/geoip.dat",
            temp,
            &SystemClock,
            TEST_IDLE,
            &no_cancel(),
            max_size,
        )
        .map(|_| ())
    }

    /// 非 gzip body 原样落盘（前两字节 peek 后必须把这两个字节接回流，不得吞字节）。
    #[test]
    fn read_http_body_passes_through_non_gzip_body() {
        let dir = unique_dir("gz_none");
        let payload = b"NOT-GZIP-PAYLOAD-0123456789".to_vec();
        for with_cl in [true, false] {
            // 每轮独立 temp：`read_http_body` 按追加写（守卫头契约），复用同路径会叠加。
            let temp = dir.join(format!("out-{with_cl}.tmp"));
            body_into(response(&payload, with_cl), &temp, 1024).expect("非 gzip 应原样落盘");
            assert_eq!(std::fs::read(&temp).unwrap(), payload, "with_content_length={with_cl}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// gzip body 解压后落盘（Go `gzip.NewReader(br)`）。
    #[test]
    fn read_http_body_decompresses_gzip_body() {
        let dir = unique_dir("gz_ok");
        let temp = dir.join("out.tmp");
        let plain = b"GZIP-PAYLOAD-0123456789".repeat(64);
        let packed = gzip(&plain);
        assert!(packed.starts_with(&[0x1f, 0x8b]));
        body_into(response(&packed, true), &temp, 1024 * 1024).expect("gzip 应解压落盘");
        assert_eq!(std::fs::read(&temp).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 上限作用在**解压后**字节（Go `io.LimitReader(zr, max+1)`）：压缩体远小于上限
    /// 也要拒 —— 防解压炸弹。
    #[test]
    fn read_http_body_rejects_gzip_expanding_over_limit() {
        let dir = unique_dir("gz_bomb");
        let temp = dir.join("out.tmp");
        let plain = vec![b'x'; 4096];
        let packed = gzip(&plain);
        assert!(
            packed.len() < 1024,
            "压缩体必须小于上限，才能真正验到解压后计数，实际 {}",
            packed.len()
        );
        let err = body_into(response(&packed, true), &temp, 1024).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 1024 }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 空 body → `empty response body`（Go `n == 0` 判定）。
    #[test]
    fn read_http_body_rejects_empty_body() {
        let dir = unique_dir("empty_body");
        let temp = dir.join("out.tmp");
        let err = body_into(response(b"", false), &temp, 1024).unwrap_err();
        assert!(matches!(err, GeodataError::EmptyResponse(_)), "got {err:?}");
        // 合法但解压后为空的 gzip 同样按空 body 处理（Go 计数在解压后）。
        let empty_gz = gzip(b"");
        let err = body_into(response(&empty_gz, true), &temp, 1024).unwrap_err();
        assert!(matches!(err, GeodataError::EmptyResponse(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 截断的 gzip → 报错（禁静默写半截文件）。
    #[test]
    fn read_http_body_rejects_truncated_gzip() {
        let dir = unique_dir("gz_trunc");
        let temp = dir.join("out.tmp");
        let packed = gzip(&b"GZIP-PAYLOAD-0123456789".repeat(64));
        let cut = packed.len() / 2;
        let err = body_into(response(&packed[..cut], true), &temp, 1024 * 1024).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadFailed { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 端到端：gzip 响应经真实 `download_to`（TLS 回环）解压落盘 —— 证明 gzip 分支
    /// 接在生产下载入口上（`fetch_once` → `read_http_body`）。
    #[test]
    fn download_over_tls_decompresses_gzip_payload() {
        let dir = unique_dir("gz_e2e");
        let plain = b"GZIP-E2E-PAYLOAD-".repeat(32);
        let packed = gzip(&plain);
        let (addr, cert, _req) = spawn_tls_responder(response(&packed, true));

        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
        let temp = dir.join("gzipped.tmp");
        dl.download_to(&url, &temp).expect("gzip https 下载应成功");
        assert_eq!(std::fs::read(&temp).unwrap(), plain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===== GH #407：Go `CheckRedirect` 的 `len(via) >= 20` 跳数语义 =====

    /// 19 跳放行（共 20 个请求）、第 20 个 302 响应即 `TooManyRedirects`。
    #[test]
    fn redirect_limit_matches_go_checkredirect() {
        for hops in [0usize, 1, 10, 19] {
            let dir = unique_dir(&format!("redir_ok_{hops}"));
            let (addr, cert) = spawn_self_redirect_responder(hops, b"PAYLOAD".to_vec());
            let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
            let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
            let temp = dir.join("out.tmp");
            dl.download_to(&url, &temp).unwrap_or_else(|e| panic!("{hops} 跳必须放行: {e}"));
            assert_eq!(std::fs::read(&temp).unwrap(), b"PAYLOAD", "{hops} hops");
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 重定向环：20 个 302 响应 → 第 20 个（via 长度 20）即拒，不再发第 21 个请求。
        let dir = unique_dir("redir_limit");
        let (addr, cert) =
            spawn_self_redirect_responder(MAX_REDIRECT_REQUESTS, b"PAYLOAD".to_vec());
        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
        let err = dl.download_to(&url, &dir.join("out.tmp")).unwrap_err();
        assert!(matches!(err, GeodataError::TooManyRedirects), "got {err:?}");
        assert!(err.to_string().contains(">=20"), "错误文案应指向上限 20: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===== GH #410：Go `luaGuardHeader` 前置到 staged 资产 =====

    /// staging 产出 = 守卫头 + 响应体（串行 `download_assets` 生产路径）。
    #[test]
    fn staged_assets_carry_lua_guard_header() {
        let dir = unique_dir("guard_stage");
        let (addr, cert, _req) = spawn_tls_responder(response(b"PAYLOAD-123", true));
        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let assets = vec![GeodataAsset {
            url: format!("https://127.0.0.1:{}/geoip.dat", addr.port()),
            file: "geoip.dat".into(),
        }];
        let stages = download_assets(&dl, &assets).unwrap();
        assert_eq!(std::fs::read(&stages[0].temp).unwrap(), b"\x12\x01\x00PAYLOAD-123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 守卫头在 gzip 流之外：先头，后解压正文（Go `downloadOne` 同序）。
    #[test]
    fn staged_gzip_asset_puts_guard_before_decompressed_body() {
        let dir = unique_dir("guard_gzip");
        let (addr, cert, _req) = spawn_tls_responder(response(&gzip(b"GZIP-BODY"), true));
        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let assets = vec![GeodataAsset {
            url: format!("https://127.0.0.1:{}/geosite.dat", addr.port()),
            file: "geosite.dat".into(),
        }];
        let stages = download_assets(&dl, &assets).unwrap();
        assert_eq!(std::fs::read(&stages[0].temp).unwrap(), b"\x12\x01\x00GZIP-BODY");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 多资产 swap 后每个 target 仍带守卫头（swap 只 rename，不改字节）。
    #[test]
    fn reload_with_update_keeps_guard_on_every_asset() {
        let dir = unique_dir("guard_multi");
        let (a1, c1, _) = spawn_tls_responder(response(b"ONE", true));
        let (a2, c2, _) = spawn_tls_responder(response(b"TWO", true));
        let dl =
            RealAssetDownloader::new(dir.clone()).with_extra_root_cert(c1).with_extra_root_cert(c2);
        let assets = vec![
            GeodataAsset {
                url: format!("https://127.0.0.1:{}/geoip.dat", a1.port()),
                file: "geoip.dat".into(),
            },
            GeodataAsset {
                url: format!("https://127.0.0.1:{}/geosite.dat", a2.port()),
                file: "geosite.dat".into(),
            },
        ];
        reload_with_update(&dl, &NoopReloader, &assets).unwrap();
        assert_eq!(std::fs::read(dir.join("geoip.dat")).unwrap(), b"\x12\x01\x00ONE");
        assert_eq!(std::fs::read(dir.join("geosite.dat")).unwrap(), b"\x12\x01\x00TWO");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===== bd vja0u（GH #405）：URL authority 解析与 Host 端口 =====

    #[test]
    fn parse_url_extracts_authority_like_net_url() {
        let d = RealAssetDownloader::new(PathBuf::from("/var/geo"));

        let p = d.parse_url("https://example.com/geoip.dat").unwrap();
        assert_eq!(p.sni_host, "example.com");
        assert_eq!(p.host_header, "example.com");
        assert_eq!(p.target, "/geoip.dat");

        // 显式非默认端口：Host 头必须带端口（旧实现丢端口 → 路由到错虚拟主机）。
        let p = d.parse_url("https://example.com:8443/g.dat").unwrap();
        assert_eq!(p.host_header, "example.com:8443");
        assert_eq!(p.target, "/g.dat");

        // bracketed IPv6（无端口）：Host 头保留方括号，SNI 去方括号。
        let p = d.parse_url("https://[2001:db8::1]/g.dat").unwrap();
        assert_eq!(p.sni_host, "2001:db8::1");
        assert_eq!(p.host_header, "[2001:db8::1]");
        // bracketed IPv6 + 显式端口（旧实现把末段 IPv6 当端口 → 直接报错）。
        let p = d.parse_url("https://[2001:db8::1]:8443/g.dat").unwrap();
        assert_eq!(p.sni_host, "2001:db8::1");
        assert_eq!(p.host_header, "[2001:db8::1]:8443");

        // query-only（无斜杠）：query 属于请求目标，不得并入 authority。
        let p = d.parse_url("https://example.com?token=x").unwrap();
        assert_eq!(p.sni_host, "example.com");
        assert_eq!(p.target, "/?token=x");

        // 百分号编码原样保留（不二次编解码）。
        let p = d.parse_url("https://example.com/a%20b/c?q=1%2F2").unwrap();
        assert_eq!(p.target, "/a%20b/c?q=1%2F2");

        // fragment 不进请求目标（Go 也不发）。
        let p = d.parse_url("https://example.com/g.dat#frag").unwrap();
        assert_eq!(p.target, "/g.dat");

        // userinfo：Go 会转 Basic 认证头，本客户端无该能力 → 显式拒收。
        let err = d.parse_url("https://user:pass@example.com/g.dat").unwrap_err();
        assert!(err.to_string().contains("userinfo"), "got {err}");
    }

    /// IPv6 去方括号后可交给 rustls 作 `ServerName`；目标地址解析保留方括号。
    #[test]
    fn parse_url_ipv6_sni_is_valid_server_name() {
        let p = RealAssetDownloader::new(PathBuf::from("/var/geo"))
            .parse_url("https://[::1]:8443/x.dat")
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from(p.sni_host.clone()).unwrap();
        assert!(
            matches!(name, rustls::pki_types::ServerName::IpAddress(_)),
            "SNI 必须是裸 IP（不含 URL 方括号）: {name:?}"
        );
        let addrs = p.url.socket_addrs(|| None).unwrap();
        assert_eq!(addrs, vec!["[::1]:8443".parse::<SocketAddr>().unwrap()]);
    }

    /// Host 头带显式端口，请求目标带 path[?query]（Go `net/http` 同语义）。
    #[test]
    fn download_sends_authority_in_host_header() {
        let dir = unique_dir("host_header");
        let (addr, cert, req) = spawn_tls_responder(response(b"OK", true));
        let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
        let url = format!("https://127.0.0.1:{}/geoip.dat?token=abc", addr.port());
        let temp = dir.join("out.tmp");
        dl.download_to(&url, &temp).expect("下载应成功");

        let request =
            req.recv_timeout(std::time::Duration::from_secs(5)).expect("server 应回传收到的请求");
        assert!(
            request.starts_with("GET /geoip.dat?token=abc HTTP/1.1\r\n"),
            "请求行须带 query: {request}"
        );
        assert!(
            request.contains(&format!("Host: 127.0.0.1:{}\r\n", addr.port())),
            "Host 头须带显式端口: {request}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ===== bd xajtq（GH #402）：串联 gzip member（Go `gzip.Reader` 缺省 Multistream）=====

    fn gzip_members(members: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for member in members {
            out.extend_from_slice(&gzip(member));
        }
        out
    }

    #[test]
    fn read_http_body_decompresses_concatenated_gzip_members() {
        let dir = unique_dir("gz_multi");
        let temp = dir.join("out.tmp");
        let packed = gzip_members(&[b"AAAA".to_vec(), b"BBBBBB".to_vec(), b"CC".to_vec()]);
        body_into(response(&packed, true), &temp, 1024 * 1024).expect("多 member 应全部解压");
        assert_eq!(std::fs::read(&temp).unwrap(), b"AAAABBBBBBCC");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 第二个 member 截断 → 报错（不得静默停在第一个 member）。
    #[test]
    fn read_http_body_rejects_truncated_second_gzip_member() {
        let dir = unique_dir("gz_multi_trunc");
        let temp = dir.join("out.tmp");
        let mut packed = gzip(b"FIRST-MEMBER");
        let second = gzip(&b"SECOND-MEMBER".repeat(16));
        packed.extend_from_slice(&second[..second.len() / 2]);
        let err = body_into(response(&packed, true), &temp, 1024 * 1024).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadFailed { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 解压后上限跨 member 累计（Go `io.LimitReader` 在解压后的整体流上）。
    #[test]
    fn read_http_body_gzip_limit_applies_across_members() {
        let dir = unique_dir("gz_multi_cap");
        let temp = dir.join("out.tmp");
        let packed = gzip_members(&[vec![b'x'; 600], vec![b'y'; 600]]);
        let err = body_into(response(&packed, true), &temp, 1024).unwrap_err();
        assert!(matches!(err, GeodataError::DownloadTooLarge { limit: 1024 }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 端到端多 member（TLS 回环）：Content-Length 已知 / 未知各一次。未知长度分支
    /// 同时验证「无 close_notify 的 TLS EOF 不把正常响应变成错误」。
    #[test]
    fn download_over_tls_decompresses_concatenated_gzip_members() {
        for with_cl in [true, false] {
            let dir = unique_dir(&format!("gz_multi_e2e_{with_cl}"));
            let packed = gzip_members(&[b"ONE-".to_vec(), b"TWO".to_vec()]);
            let (addr, cert, _req) = spawn_tls_responder(response(&packed, with_cl));
            let dl = RealAssetDownloader::new(dir.clone()).with_extra_root_cert(cert);
            let url = format!("https://127.0.0.1:{}/geoip.dat", addr.port());
            let temp = dir.join("multi.tmp");
            dl.download_to(&url, &temp).expect("多 member https 下载应成功");
            assert_eq!(std::fs::read(&temp).unwrap(), b"ONE-TWO", "with_content_length={with_cl}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    // ===== bd uy898（GH #398）：Go 逐读空闲超时 / 取消 =====

    /// 慢而持续：每次 read 交付 1 字节并把虚拟时钟推进 `step`（总时长可远超 idle）。
    struct SlowReader {
        data: Vec<u8>,
        pos: usize,
        clock: Arc<MockClock>,
        step: Duration,
    }

    impl Read for SlowReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() || self.pos == self.data.len() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            self.clock.advance(self.step);
            Ok(1)
        }
    }

    /// 停滞：每次 read 都返回 `WouldBlock` 并推进虚拟时钟；可选在第 N 次触发取消。
    struct StallReader {
        clock: Arc<MockClock>,
        step: Duration,
        reads: usize,
        cancel_at: Option<(usize, CancelSource)>,
    }

    impl Read for StallReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            self.clock.advance(self.step);
            if let Some((at, source)) = &self.cancel_at {
                if self.reads >= *at {
                    source.cancel();
                }
            }
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        }
    }

    /// 慢而持续（每读 < idle，总时长 > idle）→ 必须成功（旧实现按单一绝对 deadline 误拒）。
    #[test]
    fn read_http_body_accepts_slow_but_progressing_response() {
        let dir = unique_dir("slow_hdr");
        let temp = dir.join("out.tmp");
        let clock = Arc::new(MockClock::new());
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nX-Pad: ".to_vec();
        resp.extend_from_slice(&[b'p'; 32]);
        resp.extend_from_slice(b"\r\n\r\n");
        resp.extend_from_slice(&[b'd'; 40]);
        let reader =
            SlowReader { data: resp, pos: 0, clock: clock.clone(), step: Duration::from_secs(1) };
        read_http_body(
            reader,
            "https://example.com/g.dat",
            &temp,
            clock.as_ref(),
            Duration::from_secs(30),
            &no_cancel(),
            1024,
        )
        .expect("每读都有进展 ⇒ 不得按总时长拒");
        assert_eq!(std::fs::read(&temp).unwrap().len(), 40);
        assert!(
            clock.unix_offset() > Duration::from_secs(30),
            "用例必须真的超过 30s 总时长，实际 {:?}",
            clock.unix_offset()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 单次停滞超过 idle → IdleTimeout（逐读重置，不是整段响应总时长）。
    #[test]
    fn read_http_body_fails_after_single_idle_window() {
        let dir = unique_dir("idle_stall");
        let temp = dir.join("out.tmp");
        let clock = Arc::new(MockClock::new());
        let reader = StallReader {
            clock: clock.clone(),
            step: Duration::from_secs(1),
            reads: 0,
            cancel_at: None,
        };
        let err = read_http_body(
            reader,
            "https://example.com/g.dat",
            &temp,
            clock.as_ref(),
            Duration::from_secs(30),
            &no_cancel(),
            1024,
        )
        .unwrap_err();
        assert!(matches!(err, GeodataError::IdleTimeout), "got {err:?}");
        assert!(clock.unix_offset() >= Duration::from_secs(30));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 取消令牌置位 → 在途读立刻返回 Cancelled（不等 idle 预算耗尽）。
    #[test]
    fn read_http_body_returns_cancelled_when_cancelled_mid_transfer() {
        let dir = unique_dir("cancel_read");
        let temp = dir.join("out.tmp");
        let clock = Arc::new(MockClock::new());
        let (cancel, _) = skeleton_infra::fx::cancel_pair();
        let reader = StallReader {
            clock: clock.clone(),
            step: Duration::from_secs(1),
            reads: 0,
            cancel_at: Some((3, cancel.clone())),
        };
        let err = read_http_body(
            reader,
            "https://example.com/g.dat",
            &temp,
            clock.as_ref(),
            Duration::from_secs(30),
            &cancel,
            1024,
        )
        .unwrap_err();
        assert!(matches!(err, GeodataError::Cancelled), "got {err:?}");
        assert!(
            clock.unix_offset() < Duration::from_secs(30),
            "取消不得等满 idle 预算，实际 {:?}",
            clock.unix_offset()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Feature/Instance close 取消在途 connect：挂起的拨号立刻归还 worker。
    ///
    /// 192.0.2.1 = TEST-NET-1（RFC 5737，不可路由）⇒ connect 挂起到超时；
    /// 取消后必须远早于 idle 预算返回。
    #[test]
    fn cancel_in_flight_aborts_pending_connect() {
        let dir = unique_dir("cancel_connect");
        let dl =
            Arc::new(RealAssetDownloader::new(dir.clone()).with_timeout(Duration::from_secs(30)));
        let canceller = Arc::clone(&dl);
        #[allow(clippy::disallowed_methods, reason = "测试：触发取消的旁观线程")]
        let watcher = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            canceller.cancel_in_flight();
        });
        let temp = dir.join("out.tmp");
        let started = std::time::Instant::now();
        let err = dl.download_to("https://192.0.2.1/geoip.dat", &temp).unwrap_err();
        watcher.join().unwrap();
        assert!(matches!(err, GeodataError::Cancelled), "got {err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "取消必须立刻归还 worker，实际 {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 虚拟钟每次读取前跳 10s：握手在几个检查点内超过 30s 预算 → IdleTimeout。
    struct JumpClock {
        base: std::time::Instant,
        calls: std::sync::atomic::AtomicU32,
    }

    impl Clock for JumpClock {
        fn now_instant(&self) -> std::time::Instant {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.base + Duration::from_secs(u64::from(n) * 10)
        }

        fn now_system(&self) -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }
    }

    /// TLS 握手超过 30s 预算 → IdleTimeout（Go `context.WithTimeout(ctx, idleTimeout)`）。
    #[test]
    fn https_handshake_fails_when_it_exceeds_timeout() {
        xray_common::ensure_default_crypto_provider();
        // 对端只 accept 不回字节：握手永远停在等 ServerHello。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：静默 TLS 对端线程")]
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(5));
            drop(tcp);
        });

        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            ),
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let clock = JumpClock {
            base: std::time::Instant::now(),
            calls: std::sync::atomic::AtomicU32::new(0),
        };
        let (cancel, _) = skeleton_infra::fx::cancel_pair();
        let err = match https_handshake(
            &mut conn,
            &mut tcp,
            "localhost",
            &clock,
            Duration::from_secs(30),
            &[],
            &cancel,
        ) {
            Ok(_) => panic!("静默对端不可能完成握手"),
            Err(e) => e,
        };
        assert!(matches!(err, GeodataError::IdleTimeout), "got {err:?}");
        drop(tcp);
        drop(server);
    }
}
