//! SplitHTTP 传输配置。
//!
//! 对应 Go `transport/internet/splithttp/config.go` + `config.proto`。
//!
//! ## 字段规模
//!
//! SplitHTTP 是 Xray 最复杂的 transport：`Config` 有 28 字段，配合 `RangeConfig`
//! 随机范围、`XmuxConfig` 多路复用调优、7 种 `Placement` 策略（session/seq/
//! uplinkData/xPadding 可放在 path/query/header/cookie/body/auto）。
//!
//! ## 切片边界（P5-3 切片1）
//!
//! 实现所有 `GetNormalized*` 纯函数方法（默认值推断 + Placement 依赖判定）
//! + prost 双向转换。复杂方法（依赖 `http.Request` / `XPadding`）留切片2：
//! - `WriteResponseHeader` / `GetRequestHeaderWithPayload` / `ApplyMetaToRequest` /
//!   `FillStreamRequest` / `FillPacketRequest` / `ExtractMetaFromRequest`。

use std::collections::HashMap;

use bytes::Bytes;
use rand::Rng;

use crate::{
    error::{Result, SplitHttpError},
    xpadding::{
        PADDING_METHOD_REPEAT_X, XPaddingConfig, XPaddingPlacement, apply_xpadding_to_request_meta,
    },
};

// ===== Placement 常量（对应 Go `common.go`）=====

/// Placement 策略：参数放在 query 的特殊 header。
pub const PLACEMENT_QUERY_IN_HEADER: &str = "queryInHeader";
/// Placement 策略：参数放在 cookie。
pub const PLACEMENT_COOKIE: &str = "cookie";
/// Placement 策略：参数放在 header。
pub const PLACEMENT_HEADER: &str = "header";
/// Placement 策略：参数放在 query string。
pub const PLACEMENT_QUERY: &str = "query";
/// Placement 策略：参数放在 URL path。
pub const PLACEMENT_PATH: &str = "path";
/// Placement 策略：参数放在 body。
pub const PLACEMENT_BODY: &str = "body";
/// Placement 策略：自动选择（实现决定）。
pub const PLACEMENT_AUTO: &str = "auto";

// ===== Session ID 字符集预设（对应 Go `splithttp.PredefinedTable`）=====

/// 命名字符集 → 字面字符集。命中时 [`Config::generate_session_id`] 用字面值替换预设名。
///
/// 对应 Go `config.go:494-504` `PredefinedTable`。空字符串对应"无预设"分支。
pub const PREDEFINED_SESSION_ID_TABLE: &[(&str, &str)] = &[
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// 按预设名查找字符集（区分大小写），未命中返回 `None`。
#[must_use]
pub fn lookup_predefined_session_id_table(name: &str) -> Option<&'static str> {
    PREDEFINED_SESSION_ID_TABLE.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

/// Go `2<<30`（`infra/conf/transport_method.go:424`）= 2147483648：sessionID 空间下限。
const GO_SESSION_ID_ROOM_FLOOR: u128 = 2u128 << 30;

/// Go `roomSize`（`infra/conf/transport_method.go:523-533`）与上述下限的比较：
/// `Σ_{k=from..=to} table_len^k >= 2<<30`。
///
/// Go 用 `big.Int` 精确求和（只为防溢出）；此处只需符号 ⇒ 饱和累加 + 够下限即停，
/// 不必引入大整数。`k < 0` 的项按 Go `big.Int.Exp` 的「负指数返回 1」各贡献 1。
/// `table_len` 由调用方保证 >= 1（Go 同款 gate：`sessionIDTable != ""`）。
fn room_size_reaches_floor(table_len: usize, from: i32, to: i32) -> bool {
    let (from, to) = (i64::from(from), i64::from(to));
    if from > to {
        return false; // Go 的 for 不进入 ⇒ Σ = 0
    }
    // 每项 >= 1 ⇒ 项数本身就是下界。
    let terms = (to - from + 1) as u128;
    let base = table_len as u128;
    if base == 1 {
        return terms >= GO_SESSION_ID_ROOM_FLOOR; // 1^k 与负指数项恒 1
    }
    if terms >= GO_SESSION_ID_ROOM_FLOOR {
        return true;
    }
    // base >= 2：任一项 k >= 31 即单独越界（2^31 == 下限）。
    if to >= 31 {
        return true;
    }
    // 余下 to <= 30 ⇒ 非负指数项至多 31 个；负指数项（k < 0）各 1。
    let mut sum = if from < 0 { (to.min(-1) - from + 1) as u128 } else { 0 };
    let mut term: u128 = 1;
    for k in 0..=to {
        if k > 0 {
            term = term.saturating_mul(base);
        }
        if k >= from {
            sum = sum.saturating_add(term);
        }
    }
    sum >= GO_SESSION_ID_ROOM_FLOOR
}

/// `sessionIDTable` / `sessionIDLength` 校验，镜像 Go `transport_method.go:420-433`
/// 的三条（ASCII / roomSize / `from > 0`）。
///
/// 供两条配置入口共用（JSON 解析与 [`Config::from_proto`]）：原实现内联在 JSON
/// 解析里，proto 入口据此旁路校验，非 ASCII 表会让 [`Config::generate_session_id`]
/// 静默退化成空 session id（bd 1a2yy）。
///
/// roomSize 方向（bd bnt45）：Go `:422-425` 拒 **`Σ_{k=from..to} table^k < 2<<30`**
/// —— 拒「太小」、上界无限。本仓原实现反着拒「太大」（`len(table)^to >= 2^30`），
/// 把 `HEX` + `sessionIDLength` 8（16^8 = 4.29e9）这类常见配置拒启。现按 Go 的求和
/// 式与方向重写；`sessionIDLength` 缺失按 Go 的零值 `{0,0}` 参与（Σ = table^0 = 1
/// ⇒ 拒，与 Go 一致：配了 `sessionIDTable` 就必须配 `sessionIDLength`）。
pub(crate) fn validate_session_id(table: &str, length: Option<RangeConfig>) -> std::io::Result<()> {
    // 预定义名先解析成字面字符集（proto 侧 Go conf 已替换；此处幂等）。
    let table = lookup_predefined_session_id_table(table).unwrap_or(table);
    // ASCII 置于最前：Go 的顺序是 room(:422) → from(:427) → ASCII(:430)，两者皆错时
    // 只有文案不同，此处优先报更具体的 ASCII。
    if table.as_bytes().iter().any(|b| *b >= 0x80) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "splithttpSettings.sessionIDTable must contain only ASCII characters",
        ));
    }
    // Go `:420` 整块只在 sessionIDTable 非空时执行（空表 ⇒ sessionIDLength 被忽略，
    // `GenerateSessionID` 走 UUID）。
    if !table.is_empty() {
        let range = length.unwrap_or_default();
        if !room_size_reaches_floor(table.len(), range.from, range.to) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "splithttpSettings.sessionIDTable or sessionIDLength is too small \
                 (need sum of table^k, k in [from, to], to reach 2<<30)",
            ));
        }
    }
    let Some(len_range) = length else { return Ok(()) };
    // Go transport_method.go:427-429：from <= 0 直接拒绝配置。
    if len_range.from <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "splithttpSettings.sessionIDLength.from must be greater than 0",
        ));
    }
    Ok(())
}

// ===== RangeConfig =====

/// 范围配置（含随机采样）。对应 proto `RangeConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Copy)]
pub struct RangeConfig {
    /// 范围下界（含）。
    pub from: i32,
    /// 范围上界（含）。
    pub to: i32,
}

impl RangeConfig {
    /// 构造 `[from, to]` 范围。
    #[must_use]
    pub fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    /// 返回随机值（含端点）。对应 Go `RangeConfig.rand()`。
    ///
    /// 使用 `rand` crate 的 `thread_rng().gen_range(from..=to)` 生成
    /// 密码学安全的随机值，与 Go `crypto/rand` 行为一致。
    #[must_use]
    pub fn rand(&self) -> i32 {
        if self.from >= self.to {
            return self.from;
        }
        use rand::Rng;
        rand::rng().random_range(self.from..=self.to)
    }
}

// ===== XmuxConfig =====

/// xmux 多路复用配置。对应 proto `XmuxConfig`。
///
/// 所有 `RangeConfig` 字段在 proto 中是 sub-message，Rust 端用 `Option`
/// 表达 nil 语义（`None` 时用默认 `RangeConfig { 0, 0 }`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmuxConfig {
    /// 最大并发请求数 / 连接。
    pub max_concurrency: Option<RangeConfig>,
    /// 最大连接数。
    pub max_connections: Option<RangeConfig>,
    /// 连接最大复用次数。
    pub c_max_reuse_times: Option<RangeConfig>,
    /// HTTP/2 stream 最大请求次数。
    pub h_max_request_times: Option<RangeConfig>,
    /// HTTP/2 stream 最大复用秒数。
    pub h_max_reusable_secs: Option<RangeConfig>,
    /// HTTP/2 keepalive 周期（秒）。
    pub h_keep_alive_period: i64,
}

impl XmuxConfig {
    /// 对应 Go `GetNormalizedMaxConcurrency`。`None` 返回 `RangeConfig { 0, 0 }`。
    #[must_use]
    pub fn normalized_max_concurrency(&self) -> RangeConfig {
        self.max_concurrency.unwrap_or(RangeConfig { from: 0, to: 0 })
    }

    #[must_use]
    pub fn normalized_max_connections(&self) -> RangeConfig {
        self.max_connections.unwrap_or(RangeConfig { from: 0, to: 0 })
    }

    #[must_use]
    pub fn normalized_c_max_reuse_times(&self) -> RangeConfig {
        self.c_max_reuse_times.unwrap_or(RangeConfig { from: 0, to: 0 })
    }

    #[must_use]
    pub fn normalized_h_max_request_times(&self) -> RangeConfig {
        self.h_max_request_times.unwrap_or(RangeConfig { from: 0, to: 0 })
    }

    #[must_use]
    pub fn normalized_h_max_reusable_secs(&self) -> RangeConfig {
        self.h_max_reusable_secs.unwrap_or(RangeConfig { from: 0, to: 0 })
    }
}

/// **我们自己的** xmux 缺省预设（用户未提供 `xmux` 子对象时套用）。
///
/// 与 Go v26.7.28 `infra/conf/transport_method.go:452` 的缺省预设相比：
/// - `hMaxRequestTimes {600,900}` / `hMaxReusableSecs {1800,3000}`：**与 Go 一致**
/// - 连接拓扑那一维**换成我们自己的**：`maxConcurrency {1,1}`（= 每个并发请求
///   独占一条连接，池按并发需求增长）取代 Go 的 `maxConnections {3,3}` （= 固定 3 条连接复用）。
///
/// 理由（bd m2mmm）：高 RTT 腿的吞吐受**连接数**封顶（每连接 ≈ snd_wnd/RTT，
/// RFC 7323 §1.1 / RFC 9293 §3.8.6），3 条连接 = 聚合上限的 1/3；缺省跟随并发
/// 需求后，10 并发 ⇒ 10 条连接 ⇒ 聚合吞吐回到 ws 量级。
///
/// 互通口径：**Go 配置面逐项不变**（键名 / 取值区间 / `maxConnections` 与
/// `maxConcurrency` 互斥硬错 / `RangeConfig` 语义）——只有「用户什么都没写」
/// 时的缺省不同；显式写 `maxConnections` 的用户拿到的仍是 Go 的连接数语义。
/// 池上限取整机内存份额派生（见 `xray_frame::budget::plan::conn_budget`），
/// 不得无界。
///
/// **两条配置入口共用本函数**（JSON 入口 [`crate::register::parse_splithttp_config`]、
/// proto 入口 [`Config::from_proto`]）——禁两处漂移（bd m2mmm 收口）。
pub(crate) fn default_xmux_config() -> XmuxConfig {
    XmuxConfig {
        max_concurrency: Some(RangeConfig::new(1, 1)),
        h_max_request_times: Some(RangeConfig::new(600, 900)),
        h_max_reusable_secs: Some(RangeConfig::new(1800, 3000)),
        ..Default::default()
    }
}

// ===== Config =====

/// 下载侧通道配置（对应 Go `splithttp.Config.DownloadSettings` = 完整 StreamConfig）。
///
/// Go 侧（`transport/internet/splithttp/dialer.go:355-404`）用 `downloadSettings`
/// 的**完整 StreamConfig** 另建一个下载侧 HTTP 客户端：
/// - `dest2` = 它的 address/port（下载侧**自己的**拨号目标）
/// - `tlsConfig2` / `realityConfig2` = 它的 security（下载侧自己的 TLS/REALITY）
/// - `httpVersion2` = 它的 ALPN 推出的 HTTP 版本（下载侧可以与主通道不同，如主 h2 下载 h3）
/// - `config2` = 它的 `splithttpSettings`（下载侧自己的 host/path/query）
///
/// Rust 侧承载三段，**复用既有承载面**（不另造配置体系）：
/// - 协议段 → [`Config`]（下载侧 `splithttpSettings`）
/// - 传输层段 → 下载侧 StreamConfig 的原始 JSON（network/security/tlsSettings/
///   realitySettings/sockopt/finalmask），拨号时经
///   [`xray_transport::dialer::StreamSettings::from_json`] 转成既有承载类型
/// - 拨号目标 → `Destination`（下载侧 address/port）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadSettings {
    /// 下载侧 splithttp 协议段（下载侧自己的 host/path/query/session id 表）。
    pub config: Box<Config>,
    /// 下载侧 StreamConfig 原始 JSON（= Go `downloadSettings` 的那个对象）。
    pub stream_json: serde_json::Value,
    /// 下载侧拨号目标（下载侧自己的 address/port）。
    pub destination: xray_common::net::destination::Destination,
}

/// SplitHTTP 主配置。对应 proto `xray.transport.internet.splithttp.Config`。
///
/// **xmux 缺省在 Config 层物化**（bd m2mmm 收口）：`Default::default()` 与两条
/// 配置入口（JSON / proto）在「用户没填任何 xmux 字段」时都拿到**同一份**缺省
/// 预设 `default_xmux_config()` ⇒ 入口之间零漂移，且 `to_proto` → `from_proto`
/// 往返等值天然成立（缺省已是物化值，不是"往返才补"）。
///
/// 注意：`XmuxConfig::default()` **不带**缺省（它被 `XmuxManager::new` 的
/// `unwrap_or_default()` 消费 ⇒ 带缺省会改池的「None=不限」语义）；物化只做在
/// Config 层。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// HTTP `Host` header。
    pub host: String,
    /// URL 路径（可带 `?query`，由 `normalized_query` 提取）。
    pub path: String,
    /// 工作模式（`auto` / `packet-up` / `stream-up` / `stream-one`）。
    pub mode: String,
    /// 自定义 HTTP headers。
    pub headers: HashMap<String, String>,
    /// X-Padding 字节数随机范围。
    pub x_padding_bytes: Option<RangeConfig>,
    /// 是否禁用 gRPC Content-Type header。
    pub no_grpc_header: bool,
    /// 是否禁用 SSE 响应 header。
    pub no_sse_header: bool,
    /// 服务端：单个 POST body 最大字节数随机范围。
    pub sc_max_each_post_bytes: Option<RangeConfig>,
    /// 服务端：两次 POST 最小间隔毫秒随机范围。
    pub sc_min_posts_interval_ms: Option<RangeConfig>,
    /// 服务端：最大缓冲 POST 数。
    pub sc_max_buffered_posts: i64,
    /// 服务端：stream-up 模式上传服务端推送周期随机范围（秒）。
    pub sc_stream_up_server_secs: Option<RangeConfig>,
    /// xmux 多路复用配置。
    pub xmux: Option<XmuxConfig>,
    /// 下载流配置（Go `splithttp.Config.DownloadSettings` = 完整 StreamConfig）。
    ///
    /// Go `infra/conf/transport_method.go:295`：`DownloadSettings *StreamConfig`——
    /// 嵌套的**完整** StreamConfig（address/port/method/security/tls/reality + 协议段）；
    /// `dialer.go:355-404` 用它**另建**下载侧 HTTP 客户端（独立 dest/tls/host/path）。
    ///
    /// 仅 JSON 配置入口承载：[`Config::from_proto`] 遇 proto `downloadSettings` 报错
    /// （传输层段无 proto→JSON 映射），`to_proto` 不写出该字段。
    pub download_settings: Option<Box<DownloadSettings>>,
    /// 是否启用 X-Padding 混淆模式。
    pub x_padding_obfs_mode: bool,
    /// X-Padding key（混淆模式用）。
    pub x_padding_key: String,
    /// X-Padding header 名（混淆模式用）。
    pub x_padding_header: String,
    /// X-Padding placement（混淆模式用）。
    pub x_padding_placement: String,
    /// X-Padding 填充方法（`padding` / `garble`）。
    pub x_padding_method: String,
    /// 上行 HTTP method（默认 `POST`）。
    pub uplink_http_method: String,
    /// session id placement（默认 `path`）。
    pub session_placement: String,
    /// session key 名。
    pub session_key: String,
    /// 服务端 h2 参数（proto `h2Params=30`；Go `http.HTTP2Config` 的 JSON blob）。
    ///
    /// 原样透传：消费点在 hub 侧（对应 Go `splithttp/hub.go` 把 `h2Params` unmarshal
    /// 后塞进 `http.Server{HTTP2: ...}`）。
    pub h2_params: Vec<u8>,
    /// seq placement（默认 `path`）。
    pub seq_placement: String,
    /// seq key 名。
    pub seq_key: String,
    /// 上行数据 placement（默认 `body`）。
    pub uplink_data_placement: String,
    /// 上行数据 key 名。
    pub uplink_data_key: String,
    /// 上行 chunk 大小随机范围。
    pub uplink_chunk_size: Option<RangeConfig>,
    /// 服务端：最大 header 字节数。
    pub server_max_header_bytes: i32,
    /// 自定义 sessionID 字符集。命中 [`PREDEFINED_SESSION_ID_TABLE`] 预设名时
    /// 替换为预设字符集（如 `"HEX"` → `"0123456789ABCDEF"`），否则按字面字符串处理。
    /// 对应 proto `sessionIDTable=28`（Go `Config.SessionIDTable`）。
    pub session_id_table: String,
    /// sessionID 长度随机范围（from..=to）。`None` 或 `from<=0` 时
    /// [`Config::generate_session_id`] 退化为 UUID。
    /// 对应 proto `sessionIDLength=29`（Go `Config.SessionIDLength`）。
    pub session_id_length: Option<RangeConfig>,
}

impl Default for Config {
    /// **xmux 缺省在 Config 层物化**（bd m2mmm 收口）：`Config::default()` 与两条
    /// 配置入口（JSON / proto）在「用户没填任何 xmux 字段」时都拿到**同一份**缺省
    /// 预设 `default_xmux_config()` ⇒ 三条入口零漂移。
    ///
    /// 与 Go 的对应关系：Go 在 **conf 层**（`infra/conf/transport_method.go:462-467`）
    /// 物化缺省，本仓放在 **Config 层**——同一层语义（配置对象即已解析值）。
    ///
    /// 注意：`XmuxConfig::default()` **不带**缺省（它被 `XmuxManager::new` 的
    /// `unwrap_or_default()` 消费 ⇒ 带缺省会改池的「None=不限」语义）；物化只做在
    /// Config 层。
    fn default() -> Self {
        Self {
            host: String::new(),
            path: String::new(),
            mode: String::new(),
            headers: HashMap::new(),
            x_padding_bytes: None,
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: None,
            sc_min_posts_interval_ms: None,
            sc_max_buffered_posts: 0,
            sc_stream_up_server_secs: None,
            xmux: Some(default_xmux_config()),
            download_settings: None,
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: String::new(),
            x_padding_method: String::new(),
            uplink_http_method: String::new(),
            session_placement: String::new(),
            session_key: String::new(),
            h2_params: Vec::new(),
            seq_placement: String::new(),
            seq_key: String::new(),
            uplink_data_placement: String::new(),
            uplink_data_key: String::new(),
            uplink_chunk_size: None,
            server_max_header_bytes: 0,
            session_id_table: String::new(),
            session_id_length: None,
        }
    }
}

impl Config {
    /// 规范化路径：补 `/` 前后缀，剥离 `?query`。对应 Go `GetNormalizedPath`。
    ///
    /// - 空或非 `/` 开头 → 补 `/`
    /// - 末尾非 `/` → 补 `/`
    /// - `?` 后部分剥离（query 由 [`Self::normalized_query`] 提取）
    #[must_use]
    pub fn normalized_path(&self) -> String {
        let mut path = self.path.split('?').next().unwrap_or("").to_string();
        if path.is_empty() || !path.starts_with('/') {
            path.insert(0, '/');
        }
        if !path.ends_with('/') {
            path.push('/');
        }
        path
    }

    /// 提取 path 中的 `?query` 部分（不含 `?`）。对应 Go `GetNormalizedQuery`。
    #[must_use]
    pub fn normalized_query(&self) -> String {
        match self.path.split_once('?') {
            Some((_, q)) => q.to_string(),
            None => String::new(),
        }
    }

    /// 上行 HTTP method。空时默认 `POST`。对应 Go `GetNormalizedUplinkHTTPMethod`。
    #[must_use]
    pub fn normalized_uplink_http_method(&self) -> &str {
        if self.uplink_http_method.is_empty() { "POST" } else { &self.uplink_http_method }
    }

    /// 单次 POST 最大字节数范围。None 或 `to=0` 返回默认 `1_000_000..=1_000_000`。
    ///
    /// 对应 Go `GetNormalizedScMaxEachPostBytes`。
    #[must_use]
    pub fn normalized_sc_max_each_post_bytes(&self) -> RangeConfig {
        match self.sc_max_each_post_bytes {
            Some(r) if r.to != 0 => r,
            _ => RangeConfig { from: 1_000_000, to: 1_000_000 },
        }
    }

    /// [`Self::normalized_sc_max_each_post_bytes`] 的受校验形态：原始区间不得
    /// 负值 / 零下界，归一化结果必须 `from > 0`、`to > 0`、`from <= to`，否则返回
    /// 点名字段与实际值的文案（前缀对齐 Go 5d3b40fc
    /// `` `scMaxEachPostBytes` must be greater than 0 ``）。两条配置入口（JSON
    /// [`crate::register::parse_splithttp_config`] / proto [`Self::from_proto`]）与
    /// 运行期消费点（[`Self::sc_max_each_post_bytes_limit`] /
    /// [`Self::sampled_sc_max_each_post_bytes`]）共用同一判据。
    ///
    /// Go 配置期不校验，恶果留到运行期：出站 packet-up 拨号见 `From <= 0` 直接 panic
    /// （`dialer.go:456-458`）；服务端把 `To` 当上限（`hub.go:188`），负值让正常载荷
    /// 全 413，proto 倒序时出站采样（`RandBetween` 会交换，`config.go:491-496`）可超过
    /// 服务端上限。本仓口径是 fail-visible 的配置错误，且在入口即拒。JSON 入口的倒序
    /// 已先按 Go `ensureOrder` 交换，不在此列。
    pub(crate) fn validated_sc_max_each_post_bytes(
        &self,
    ) -> std::result::Result<RangeConfig, String> {
        // Go `SplitHTTPConfig.Build`（5d3b40fc）：先按原始区间拒负值 / 零下界，
        // 再归一（`to == 0` → 默认 1MB）。修前 `Some({from:-1,to:0})` 归一成默认
        // 而绕过校验（Go 报 From<0）。错误前缀与 Go 同文，并保留区间细节便于定位。
        if let Some(raw) = self.sc_max_each_post_bytes {
            if raw.from < 0 || raw.to < 0 || (raw.to > 0 && raw.from <= 0) {
                return Err(format!(
                    "`scMaxEachPostBytes` must be greater than 0 (from={} to={})",
                    raw.from, raw.to
                ));
            }
        }
        let range = self.normalized_sc_max_each_post_bytes();
        if range.from > 0 && range.to > 0 && range.from <= range.to {
            Ok(range)
        } else {
            Err(format!(
                "`scMaxEachPostBytes` must be greater than 0 (from={} to={})",
                range.from, range.to
            ))
        }
    }

    /// 服务端消费口：受校验上界（Go `hub.go:188` `int(...To)`——有符号 `int` 不回绕；
    /// `as usize` 会把负数回绕成巨大上限，等于关掉请求体上限）。
    pub(crate) fn sc_max_each_post_bytes_limit(&self) -> Result<usize> {
        let to = self.validated_sc_max_each_post_bytes().map_err(SplitHttpError::InvalidConfig)?.to;
        usize::try_from(to).map_err(|_| {
            SplitHttpError::InvalidConfig(format!(
                "scMaxEachPostBytes.to={to} does not fit in usize"
            ))
        })
    }

    /// 出站消费口：每连接采样一次（Go `dialer.go:460` `maxUploadSize := ...rand()`）
    /// 并 checked 换算到 `usize` 域。Go dialer.go:456-458 对 `From <= 0` 是 panic，
    /// 本仓是 typed Err。
    pub(crate) fn sampled_sc_max_each_post_bytes(&self) -> Result<usize> {
        let sample =
            self.validated_sc_max_each_post_bytes().map_err(SplitHttpError::InvalidConfig)?.rand();
        usize::try_from(sample).map_err(|_| {
            SplitHttpError::InvalidConfig(format!(
                "scMaxEachPostBytes sampled {sample} does not fit in usize"
            ))
        })
    }

    /// 两次 POST 最小间隔（毫秒）范围。None 或 `to=0` 返回默认 `30..=30`。
    #[must_use]
    pub fn normalized_sc_min_posts_interval_ms(&self) -> RangeConfig {
        match self.sc_min_posts_interval_ms {
            Some(r) if r.to != 0 => r,
            _ => RangeConfig { from: 30, to: 30 },
        }
    }

    /// 最大缓冲 POST 数。0 返回默认 30。对应 Go `GetNormalizedScMaxBufferedPosts`。
    #[must_use]
    pub fn normalized_sc_max_buffered_posts(&self) -> i64 {
        if self.sc_max_buffered_posts == 0 { 30 } else { self.sc_max_buffered_posts }
    }

    /// [`Self::normalized_sc_max_buffered_posts`] 的受校验形态：负值在配置入口即拒
    /// （GH #571）。Go `GetNormalizedScMaxBufferedPosts` 原样放行负值，恶果留到运行期
    /// `make(chan Packet, maxPackets)` panic（`upload_queue.go`）；本仓口径是
    /// fail-visible 的配置错误。两条配置入口（JSON [`crate::register::parse_splithttp_config`]
    /// / proto [`Self::from_proto`]）与运行期消费口 [`Self::sc_max_buffered_posts_limit`]
    /// 共用本判据；0 = 未配置，归一化回落默认 30，不在此拒。
    pub(crate) fn validated_sc_max_buffered_posts(&self) -> std::result::Result<i64, String> {
        let posts = self.normalized_sc_max_buffered_posts();
        if posts < 0 { Err(format!("scMaxBufferedPosts={posts} must be >= 0")) } else { Ok(posts) }
    }

    /// 服务端消费口：[`Self::normalized_sc_max_buffered_posts`] 的受校验 `usize` 形态
    /// （同时是 ingress channel 容量与 reorder 堆上限，GH #570）。`as usize` 会把负值
    /// 回绕成巨大容量、让 `mpsc::channel` panic（Go `make(chan Packet, -1)` 同样 panic，
    /// `upload_queue.go:29`）；本仓是 typed Err。入口侧判据见
    /// [`Self::validated_sc_max_buffered_posts`]，此处 `usize::try_from` 为运行期
    /// 纵深防御（绕过配置入口直接构造 `Config` 的站点，GH #571）。
    pub(crate) fn sc_max_buffered_posts_limit(&self) -> Result<usize> {
        let posts =
            self.validated_sc_max_buffered_posts().map_err(SplitHttpError::InvalidConfig)?;
        usize::try_from(posts).map_err(|_| {
            SplitHttpError::InvalidConfig(format!("scMaxBufferedPosts={posts} must be >= 0"))
        })
    }

    /// stream-up 服务端推送周期（秒）范围。None 或 `to=0` 返回默认 `20..=80`。
    #[must_use]
    pub fn normalized_sc_stream_up_server_secs(&self) -> RangeConfig {
        match self.sc_stream_up_server_secs {
            Some(r) if r.to != 0 => r,
            _ => RangeConfig { from: 20, to: 80 },
        }
    }

    /// 上行 chunk 大小范围。依赖 [`Self::normalized_uplink_data_placement`]:
    ///
    /// - `cookie` → `2_048..=3_072` (2-3 KiB)
    /// - `header` → `3_000..=4_000` (3-4 KB)
    /// - 其他 → 复用 [`Self::normalized_sc_max_each_post_bytes`]
    ///
    /// 显式配置时：`from < 64` 强制抬到 64（header 长度限制）。
    ///
    /// 对应 Go `GetNormalizedUplinkChunkSize`。
    #[must_use]
    pub fn normalized_uplink_chunk_size(&self) -> RangeConfig {
        match self.uplink_chunk_size {
            Some(r) if r.to != 0 => {
                if r.from < 64 {
                    RangeConfig { from: 64, to: r.to.max(64) }
                } else {
                    r
                }
            },
            _ => match self.normalized_uplink_data_placement() {
                PLACEMENT_COOKIE => RangeConfig { from: 2 * 1024, to: 3 * 1024 },
                PLACEMENT_HEADER => RangeConfig { from: 3 * 1000, to: 4 * 1000 },
                _ => self.normalized_sc_max_each_post_bytes(),
            },
        }
    }

    /// 服务端最大 header 字节数。≤0 返回默认 8192。
    #[must_use]
    pub fn normalized_server_max_header_bytes(&self) -> i32 {
        if self.server_max_header_bytes <= 0 { 8192 } else { self.server_max_header_bytes }
    }

    /// sessionID 字符集：命中预设名（如 `"HEX"`）则替换为字面值，否则返回原字符串。
    /// 空字符串返回空（[`Config::generate_session_id`] 会退化为 UUID）。
    /// 对应 Go `GetNormalizedSessionIDTable` 行为（proto conf 层替换，预设查表）。
    #[must_use]
    pub fn normalized_session_id_table(&self) -> &str {
        match lookup_predefined_session_id_table(&self.session_id_table) {
            Some(s) => s,
            None => &self.session_id_table,
        }
    }

    /// sessionID 长度随机范围。`None` 或 `from<=0` 返回 `{0,0}`，
    /// 让 [`Config::generate_session_id`] 的 `length > 0` 分支失败，退化到 UUID。
    /// 对应 Go `GetNormalizedSessionIDLength`（proto nil → {0,0}）。
    #[must_use]
    pub fn normalized_session_id_length(&self) -> RangeConfig {
        match self.session_id_length {
            Some(r) if r.from > 0 => r,
            _ => RangeConfig { from: 0, to: 0 },
        }
    }

    /// 生成 sessionID。对应 Go `Config.GenerateSessionID()`（config.go:506-522）。
    ///
    /// 行为：
    /// - 若 `normalized_session_id_table` 非空 **且** `normalized_session_id_length.from > 0`：
    ///   从字符集随机取 `length` 字节（length 在 `[from, to]` 范围内随机）。
    /// - 否则：返回标准 UUID 字符串（与现有 XHTTP 默认行为兼容）。
    ///
    /// 注意：stream-one 模式下 Go 端直接跳过 `GenerateSessionID`（`sessionId = ""`），
    /// 本方法不做此判定，由调用方负责（`dialer::dial` 的 stream-one 分支传 `String::new()`）。
    #[must_use]
    pub fn generate_session_id(&self) -> String {
        let table = self.normalized_session_id_table();
        let length_cfg = self.normalized_session_id_length();
        let length = length_cfg.rand();
        if !table.is_empty() && length > 0 {
            let table_bytes = table.as_bytes();
            let mut buf = vec![0u8; length as usize];
            let mut rng = rand::rng();
            for b in &mut buf {
                *b = table_bytes[rng.random_range(0..table_bytes.len())];
            }
            // SAFETY: 所有随机字节来自 ASCII 字符集（按 conf 层校验过），UTF-8 安全。
            String::from_utf8(buf).unwrap_or_default()
        } else {
            uuid::Uuid::new_v4().to_string()
        }
    }

    /// session placement。空返回默认 `path`。
    #[must_use]
    pub fn normalized_session_placement(&self) -> &str {
        if self.session_placement.is_empty() { PLACEMENT_PATH } else { &self.session_placement }
    }

    /// seq placement。空返回默认 `path`。
    #[must_use]
    pub fn normalized_seq_placement(&self) -> &str {
        if self.seq_placement.is_empty() { PLACEMENT_PATH } else { &self.seq_placement }
    }

    /// 上行数据 placement。空返回默认 `body`。
    #[must_use]
    pub fn normalized_uplink_data_placement(&self) -> &str {
        if self.uplink_data_placement.is_empty() {
            PLACEMENT_BODY
        } else {
            &self.uplink_data_placement
        }
    }

    /// session key 名。空时根据 placement 推断默认：
    ///
    /// - `header` → `X-Session`
    /// - `cookie` / `query` → `x_session`
    /// - 其他 → 空
    #[must_use]
    pub fn normalized_session_key(&self) -> &str {
        if !self.session_key.is_empty() {
            return &self.session_key;
        }
        match self.normalized_session_placement() {
            PLACEMENT_HEADER => "X-Session",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_session",
            _ => "",
        }
    }

    /// seq key 名。空时根据 placement 推断默认：
    ///
    /// - `header` → `X-Seq`
    /// - `cookie` / `query` → `x_seq`
    /// - 其他 → 空
    #[must_use]
    pub fn normalized_seq_key(&self) -> &str {
        if !self.seq_key.is_empty() {
            return &self.seq_key;
        }
        match self.normalized_seq_placement() {
            PLACEMENT_HEADER => "X-Seq",
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_seq",
            _ => "",
        }
    }

    /// xmux 配置。None 返回默认空配置。
    #[must_use]
    pub fn normalized_xmux(&self) -> XmuxConfig {
        self.xmux.clone().unwrap_or_default()
    }

    /// 拼接 path + value。末尾有 `/` 直接接，否则补 `/` 再接。
    ///
    /// 对应 Go `appendToPath`。
    #[must_use]
    pub fn append_to_path(path: &str, value: &str) -> String {
        if path.ends_with('/') { format!("{path}{value}") } else { format!("{path}/{value}") }
    }

    /// 从 prost 生成的 proto Config 构造。
    ///
    /// `downloadSettings` 不在 proto 入口承载：Go（`dialer.go:337-339`、`:353`）只在
    /// `DownloadSettings != nil` 时另建下载侧客户端，未配则回落顶层 StreamConfig——
    /// 本函数返回 `None` 即该回退。而 [`DownloadSettings`] 需要下载侧 StreamConfig 的
    /// 传输层段（tls/reality/sockopt）JSON，proto→JSON 序列化器尚不存在 ⇒ 配了即
    /// fail-visible，不静默当未配（bd 1a2yy）。JSON 路径是唯一承载。
    pub fn from_proto(p: xray_proto::xray::transport::internet::splithttp::Config) -> Result<Self> {
        if p.download_settings.is_some() {
            return Err(SplitHttpError::InvalidConfig(
                "splithttp downloadSettings is only supported via JSON config: the proto entry \
                 has no StreamConfig transport-section (tls/reality/sockopt) mapping"
                    .into(),
            ));
        }
        let xmux = xmux_from_proto_or_default(p.xmux);
        let cfg = Self {
            host: p.host,
            path: p.path,
            mode: p.mode,
            headers: p.headers.into_iter().collect(),
            x_padding_bytes: p.x_padding_bytes.map(range_from_proto),
            no_grpc_header: p.no_grpc_header,
            no_sse_header: p.no_sse_header,
            sc_max_each_post_bytes: p.sc_max_each_post_bytes.map(range_from_proto),
            sc_min_posts_interval_ms: p.sc_min_posts_interval_ms.map(range_from_proto),
            sc_max_buffered_posts: p.sc_max_buffered_posts,
            sc_stream_up_server_secs: p.sc_stream_up_server_secs.map(range_from_proto),
            xmux: Some(xmux),
            download_settings: None,
            x_padding_obfs_mode: p.x_padding_obfs_mode,
            x_padding_key: p.x_padding_key,
            x_padding_header: p.x_padding_header,
            x_padding_placement: p.x_padding_placement,
            x_padding_method: p.x_padding_method,
            uplink_http_method: p.uplink_http_method,
            session_placement: p.session_id_placement,
            session_key: p.session_id_key,
            seq_placement: p.seq_placement,
            seq_key: p.seq_key,
            uplink_data_placement: p.uplink_data_placement,
            uplink_data_key: p.uplink_data_key,
            uplink_chunk_size: p.uplink_chunk_size.map(range_from_proto),
            server_max_header_bytes: p.server_max_header_bytes,
            session_id_table: p.session_id_table,
            session_id_length: p.session_id_length.map(range_from_proto),
            h2_params: p.h2_params,
        };
        validate_session_id(&cfg.session_id_table, cfg.session_id_length)?;
        cfg.validated_sc_max_each_post_bytes().map_err(SplitHttpError::InvalidConfig)?;
        // GH #571：proto 入口同样拒负值（Go 原样放行、运行期 panic；本仓 fail-visible）。
        cfg.validated_sc_max_buffered_posts().map_err(SplitHttpError::InvalidConfig)?;
        Ok(cfg)
    }

    /// 转换为 prost Config。
    #[must_use]
    pub fn to_proto(&self) -> xray_proto::xray::transport::internet::splithttp::Config {
        xray_proto::xray::transport::internet::splithttp::Config {
            host: self.host.clone(),
            path: self.path.clone(),
            mode: self.mode.clone(),
            headers: self.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            x_padding_bytes: self.x_padding_bytes.map(range_to_proto),
            no_grpc_header: self.no_grpc_header,
            no_sse_header: self.no_sse_header,
            sc_max_each_post_bytes: self.sc_max_each_post_bytes.map(range_to_proto),
            sc_min_posts_interval_ms: self.sc_min_posts_interval_ms.map(range_to_proto),
            sc_max_buffered_posts: self.sc_max_buffered_posts,
            sc_stream_up_server_secs: self.sc_stream_up_server_secs.map(range_to_proto),
            xmux: self.xmux.as_ref().map(xmux_to_proto),
            download_settings: None,
            x_padding_obfs_mode: self.x_padding_obfs_mode,
            x_padding_key: self.x_padding_key.clone(),
            x_padding_header: self.x_padding_header.clone(),
            x_padding_placement: self.x_padding_placement.clone(),
            x_padding_method: self.x_padding_method.clone(),
            uplink_http_method: self.uplink_http_method.clone(),
            session_id_placement: self.session_placement.clone(),
            session_id_key: self.session_key.clone(),
            seq_placement: self.seq_placement.clone(),
            seq_key: self.seq_key.clone(),
            uplink_data_placement: self.uplink_data_placement.clone(),
            uplink_data_key: self.uplink_data_key.clone(),
            uplink_chunk_size: self.uplink_chunk_size.map(range_to_proto),
            server_max_header_bytes: self.server_max_header_bytes,
            session_id_table: self.session_id_table.clone(),
            session_id_length: self.session_id_length.map(range_to_proto),
            h2_params: self.h2_params.clone(),
        }
    }
}

// ===== Request 元数据（client.rs 用于构造 hyper::Request） =====

/// 构造好的 HTTP 请求元数据：method + uri + headers + cookies + body。
///
/// 由 [`Config::build_packet_request_meta`] / [`Config::build_stream_request_meta`] 输出，
/// `client.rs` 转换为 `hyper::Request<B>` 发送。与 Go 直接操作 `*http.Request` 不同，
/// Rust 端以值传递 + 值聚合，避免生命周期耦合。
#[derive(Debug, Clone)]
pub struct RequestMeta {
    /// HTTP method（`POST` / `GET` / `PUT` 等）。
    pub method: String,
    /// 完整请求 URL（`scheme://host/path[?query]`，已含 session/seq 注入）。
    pub uri: String,
    /// 请求 header 列表（name, value）。含默认 User-Agent + 自定义 + session/seq/padding。
    pub headers: Vec<(String, String)>,
    /// Cookie 列表（name, value）。调用方需合并为单个 `Cookie:` header。
    pub cookies: Vec<(String, String)>,
    /// 请求 body（packet-up / stream-up 有；GET stream-down 为 None）。
    /// `Bytes`：客户端 freeze 块零拷贝进 meta，重放 clone 为引用计数（不再深拷贝）。
    pub body: Option<Bytes>,
}

impl Config {
    /// 默认请求 header 列表：复制 `c.headers` + 浏览器伪装默认头。
    ///
    /// 对应 Go 26.7.28 `GetRequestHeader` → `utils.TryDefaultHeadersWith(header, "fetch")`：
    /// UA 未配置 → 整套 Chrome 伪装头；UA 为 chrome/firefox/safari/edge/curl/golang
    /// → 对应伪装；其他自定义值 → 原样保留。见 [`xray_common::browser`]。
    #[must_use]
    pub fn get_request_header(&self) -> Vec<(String, String)> {
        let mut headers: Vec<(String, String)> =
            self.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        // 对齐 Go 26.7.28 `GetRequestHeader`：UA 缺省时生成整套 Chrome 伪装头
        // （`utils.TryDefaultHeadersWith(header, "fetch")`），过 CDN bot 检测。
        xray_common::browser::try_default_headers_with(&mut headers, "fetch");
        headers
    }

    /// 计算 CORS 响应 header。对应 Go `Config.WriteResponseHeader`。
    ///
    /// 在 hub 侧对**每个**响应调用，把返回的 `(name, value)` 对追加到响应 header。
    ///
    /// 逻辑：
    /// - 请求无 `Origin` header → `Access-Control-Allow-Origin: *`
    /// - 有 `Origin` → 回显该 origin（浏览器 dialer credentials 模式要求）
    /// - session/seq/xpadding/uplink_data 任一 placement 为 cookie →
    ///   `Access-Control-Allow-Credentials: true`
    /// - `OPTIONS` preflight → 追加 `Access-Control-Allow-Methods` /
    ///   `Access-Control-Allow-Headers`（从请求的对应 header 取，缺失用 `*`）
    #[must_use]
    pub fn write_response_header(
        &self,
        request_method: &str,
        request_headers: &http::HeaderMap,
    ) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let origin = header_get(request_headers, "origin");
        if origin.is_empty() {
            out.push(("Access-Control-Allow-Origin".into(), "*".into()));
        } else {
            out.push(("Access-Control-Allow-Origin".into(), origin));
        }
        if self.normalized_session_placement() == PLACEMENT_COOKIE
            || self.normalized_seq_placement() == PLACEMENT_COOKIE
            || self.x_padding_placement == PLACEMENT_COOKIE
            || self.normalized_uplink_data_placement() == PLACEMENT_COOKIE
        {
            out.push(("Access-Control-Allow-Credentials".into(), "true".into()));
        }
        if request_method == "OPTIONS" {
            let req_method = header_get(request_headers, "access-control-request-method");
            out.push((
                "Access-Control-Allow-Methods".into(),
                if req_method.is_empty() { "*".into() } else { req_method },
            ));
            let req_headers = header_get(request_headers, "access-control-request-headers");
            out.push((
                "Access-Control-Allow-Headers".into(),
                if req_headers.is_empty() { "*".into() } else { req_headers },
            ));
        }
        out
    }

    /// XPadding 字节范围。None 或 `to=0` 返回默认 `100..=1000`。
    ///
    /// 对应 Go `GetNormalizedXPaddingBytes`。
    #[must_use]
    pub fn get_normalized_x_padding_bytes(&self) -> RangeConfig {
        match self.x_padding_bytes {
            Some(r) if r.to != 0 => r,
            _ => RangeConfig { from: 100, to: 1000 },
        }
    }

    /// 构造 XPaddingConfig。采样 padding 长度 + 根据 `x_padding_obfs_mode` 选择 placement。
    ///
    /// `obfs_mode = false`（默认）：placement=queryInHeader, header=Referer, key=x_padding
    /// （Go `config.go:315-320` 客户端非 obfs 形态）。`obfs_mode = true`：placement/key/header
    /// 来自 config 字段，空时用 Go 缺省 queryInHeader / x_padding / **X-Padding**
    /// （Go `infra/conf/transport_method.go:348-358`，bd h49yy）。
    #[must_use]
    pub(crate) fn build_xpadding_config(&self, base_uri: &str) -> XPaddingConfig {
        let range = self.get_normalized_x_padding_bytes();
        let length = if range.from >= range.to {
            range.from
        } else {
            rand::rng().random_range(range.from..=range.to)
        };
        if self.x_padding_obfs_mode {
            XPaddingConfig {
                length,
                placement: XPaddingPlacement {
                    placement: if self.x_padding_placement.is_empty() {
                        PLACEMENT_QUERY_IN_HEADER.to_string()
                    } else {
                        self.x_padding_placement.clone()
                    },
                    key: if self.x_padding_key.is_empty() {
                        "x_padding".to_string()
                    } else {
                        self.x_padding_key.clone()
                    },
                    header: if self.x_padding_header.is_empty() {
                        "X-Padding".to_string()
                    } else {
                        self.x_padding_header.clone()
                    },
                    raw_url: base_uri.to_string(),
                },
                method: if self.x_padding_method.is_empty() {
                    PADDING_METHOD_REPEAT_X.to_string()
                } else {
                    self.x_padding_method.clone()
                },
            }
        } else {
            XPaddingConfig {
                length,
                placement: XPaddingPlacement {
                    placement: PLACEMENT_QUERY_IN_HEADER.into(),
                    key: "x_padding".into(),
                    header: "Referer".into(),
                    raw_url: base_uri.into(),
                },
                method: PADDING_METHOD_REPEAT_X.into(),
            }
        }
    }

    /// 根据 placement 策略注入 `session_id` / `seq_str` 到 `uri` / `headers` / `cookies`。
    ///
    /// 返回 `(final_uri, extra_headers, extra_cookies)`。
    /// 对应 Go `ApplyMetaToRequest`（session_id / seq_str 为空表示跳过对应字段）。
    ///
    /// 默认 placement：session_id 与 seq_str 都在 URL path（`/ws/{session}/{seq}`）,
    /// 与 Go `Xray-core` 默认一致。
    pub fn apply_meta_to_uri(
        &self,
        mut uri: String,
        session_id: &str,
        seq_str: &str,
    ) -> (String, Vec<(String, String)>, Vec<(String, String)>) {
        let session_placement = self.normalized_session_placement();
        let seq_placement = self.normalized_seq_placement();
        let session_key = self.normalized_session_key();
        let seq_key = self.normalized_seq_key();
        let mut extra_headers: Vec<(String, String)> = Vec::new();
        let mut extra_cookies: Vec<(String, String)> = Vec::new();

        if !session_id.is_empty() {
            match session_placement {
                PLACEMENT_PATH => uri = Self::append_to_path(&uri, session_id),
                PLACEMENT_QUERY => uri = uri_append_query(&uri, session_key, session_id),
                PLACEMENT_HEADER => {
                    extra_headers.push((session_key.to_string(), session_id.to_string()));
                },
                PLACEMENT_COOKIE => {
                    extra_cookies.push((session_key.to_string(), session_id.to_string()));
                },
                _ => {},
            }
        }
        if !seq_str.is_empty() {
            match seq_placement {
                PLACEMENT_PATH => uri = Self::append_to_path(&uri, seq_str),
                PLACEMENT_QUERY => uri = uri_append_query(&uri, seq_key, seq_str),
                PLACEMENT_HEADER => {
                    extra_headers.push((seq_key.to_string(), seq_str.to_string()));
                },
                PLACEMENT_COOKIE => {
                    extra_cookies.push((seq_key.to_string(), seq_str.to_string()));
                },
                _ => {},
            }
        }
        (uri, extra_headers, extra_cookies)
    }

    /// 构造 packet-up mode 的 POST 请求元数据。
    ///
    /// `base_uri` 应为完整 URL（`scheme://host/path`，不含 session/seq）。
    /// 切片 A padding 简化：硬编码 `x_padding=0` 写入 Referer header
    /// （对齐 minidialer 默认行为）。切片 B 接入完整 XPadding 后由 padding 模块注入。
    ///
    /// payload 按上行数据 placement 放置（Go config.go:330-350 FillPacketRequest）：
    /// body/auto → 请求体；header → base64 分块写 `{key}-N` 头；cookie →
    /// `{key}_N` cookie。分块大小采样 `normalized_uplink_chunk_size`
    /// （Go config.go:64-96 GetRequestHeaderWithPayload/CookiesWithPayload）。
    ///
    /// # Errors
    /// - `SplitHttpError::InvalidPlacement`: session/seq placement 值非合法常量
    pub fn build_packet_request_meta(
        &self,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: impl Into<Bytes>,
    ) -> Result<RequestMeta> {
        let payload = payload.into();
        let mut headers = self.get_request_header();

        let (uri, meta_headers, meta_cookies) =
            self.apply_meta_to_uri(base_uri.to_string(), session_id, seq_str);
        headers.extend(meta_headers);

        let mut cookies = meta_cookies;
        let placement = self.normalized_uplink_data_placement().to_string();
        let body = match placement.as_str() {
            PLACEMENT_BODY | PLACEMENT_AUTO => Some(payload),
            PLACEMENT_HEADER => {
                headers.extend(self.uplink_payload_chunks(&payload, '-'));
                None
            },
            PLACEMENT_COOKIE => {
                cookies.extend(self.uplink_payload_chunks(&payload, '_'));
                None
            },
            // 其余值对齐 Go：无 body 无 chunk（FillPacketRequest else 分支只处理
            // header/cookie），payload 不上行。
            _ => None,
        };

        let mut meta = RequestMeta {
            method: self.normalized_uplink_http_method().to_string(),
            uri,
            headers,
            cookies,
            body,
        };
        let xpad = self.build_xpadding_config(base_uri);
        apply_xpadding_to_request_meta(&mut meta, &xpad);
        Ok(meta)
    }

    /// payload base64 RawURL 编码后按 chunk 上限分块为 `{key}{sep}{i}` 序列
    /// （Go config.go:64-96；header 用 `sep='-'`，cookie 用 `sep='_'`）。
    fn uplink_payload_chunks(&self, payload: &[u8], sep: char) -> Vec<(String, String)> {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let key = &self.uplink_data_key;
        let mut chunks = Vec::new();
        let mut rest = encoded.as_str();
        let mut i = 0u32;
        while !rest.is_empty() {
            // max(1)：防非法配置 chunk=0 时死循环（正常配置下 rand ≥64）。
            let n = (self.normalized_uplink_chunk_size().rand().max(1) as usize).min(rest.len());
            chunks.push((format!("{key}{sep}{i}"), rest[..n].to_string()));
            rest = &rest[n..];
            i += 1;
        }
        chunks
    }

    /// 构造 stream-up / stream-one / stream-down mode 的请求元数据。
    ///
    /// - `body = None` → GET（stream-down，下载流）
    /// - `body = Some` → method = `normalized_uplink_http_method`（stream-up/one，上传流）
    ///
    /// stream-up/one 时设 `Content-Type: application/grpc`（除非 `no_grpc_header=true`）。
    ///
    /// # Errors
    /// - `SplitHttpError::InvalidPlacement`: session placement 值非合法常量
    pub fn build_stream_request_meta(
        &self,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
    ) -> Result<RequestMeta> {
        let mut headers = self.get_request_header();

        let (uri, meta_headers, meta_cookies) =
            self.apply_meta_to_uri(base_uri.to_string(), session_id, "");
        headers.extend(meta_headers);

        let has_body = body.is_some();
        if has_body && !self.no_grpc_header {
            headers.push(("Content-Type".to_string(), "application/grpc".to_string()));
        }

        let method = if has_body {
            self.normalized_uplink_http_method().to_string()
        } else {
            "GET".to_string()
        };
        let body = body.map(Bytes::from);
        let mut meta = RequestMeta { method, uri, headers, cookies: meta_cookies, body };
        let xpad = self.build_xpadding_config(base_uri);
        apply_xpadding_to_request_meta(&mut meta, &xpad);
        Ok(meta)
    }
}

/// URL query 追加 helper：`uri` 已含 `?` 用 `&` 连接，否则补 `?`。
pub(crate) fn uri_append_query(uri: &str, key: &str, value: &str) -> String {
    if uri.contains('?') { format!("{uri}&{key}={value}") } else { format!("{uri}?{key}={value}") }
}

/// 从 `http::HeaderMap` 按名称取值（不区分大小写），缺失返回空串。
fn header_get(headers: &http::HeaderMap, name: &str) -> String {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

// ===== proto 转换辅助 =====

fn range_from_proto(
    r: xray_proto::xray::transport::internet::splithttp::RangeConfig,
) -> RangeConfig {
    RangeConfig { from: r.from, to: r.to }
}

fn range_to_proto(r: RangeConfig) -> xray_proto::xray::transport::internet::splithttp::RangeConfig {
    xray_proto::xray::transport::internet::splithttp::RangeConfig { from: r.from, to: r.to }
}

/// proto 入口的 xmux 解析：proto 未给 xmux ⇒ 套用**与 JSON 入口同一份**缺省预设。
///
/// 与 JSON 入口（[`crate::register::parse_splithttp_config`]）同源同值：两条入口在
/// 「用户没填任何 xmux 字段」时拿到**同一份**缺省（`default_xmux_config()`），
/// 禁两处漂移（bd m2mmm 收口）。
///
/// proto 给了 xmux ⇒ **按用户值原样透传**（不与缺省合并）：Go 的
/// `maxConnections` × `maxConcurrency` 互斥硬错语义因此不变（两侧都只在
/// 「用户显式填了 xmux」时才可能有互斥冲突，且该判定仍留在 JSON 入口）。
fn xmux_from_proto_or_default(
    p: Option<xray_proto::xray::transport::internet::splithttp::XmuxConfig>,
) -> XmuxConfig {
    match p {
        Some(m) => xmux_from_proto(m),
        None => default_xmux_config(),
    }
}

fn xmux_from_proto(m: xray_proto::xray::transport::internet::splithttp::XmuxConfig) -> XmuxConfig {
    XmuxConfig {
        max_concurrency: m.max_concurrency.map(range_from_proto),
        max_connections: m.max_connections.map(range_from_proto),
        c_max_reuse_times: m.c_max_reuse_times.map(range_from_proto),
        h_max_request_times: m.h_max_request_times.map(range_from_proto),
        h_max_reusable_secs: m.h_max_reusable_secs.map(range_from_proto),
        h_keep_alive_period: m.h_keep_alive_period,
    }
}

fn xmux_to_proto(m: &XmuxConfig) -> xray_proto::xray::transport::internet::splithttp::XmuxConfig {
    xray_proto::xray::transport::internet::splithttp::XmuxConfig {
        max_concurrency: m.max_concurrency.map(range_to_proto),
        max_connections: m.max_connections.map(range_to_proto),
        c_max_reuse_times: m.c_max_reuse_times.map(range_to_proto),
        h_max_request_times: m.h_max_request_times.map(range_to_proto),
        h_max_reusable_secs: m.h_max_reusable_secs.map(range_to_proto),
        h_keep_alive_period: m.h_keep_alive_period,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ===== Placement 常量 =====

    #[test]
    fn placement_constants_match_go() {
        assert_eq!(PLACEMENT_QUERY_IN_HEADER, "queryInHeader");
        assert_eq!(PLACEMENT_COOKIE, "cookie");
        assert_eq!(PLACEMENT_HEADER, "header");
        assert_eq!(PLACEMENT_QUERY, "query");
        assert_eq!(PLACEMENT_PATH, "path");
        assert_eq!(PLACEMENT_BODY, "body");
        assert_eq!(PLACEMENT_AUTO, "auto");
    }

    // ===== RangeConfig =====

    #[test]
    fn range_rand_returns_value_in_range() {
        let r = RangeConfig::new(0, 100);
        for _ in 0..50 {
            let v = r.rand();
            assert!((0..=100).contains(&v), "rand() returned {v}, outside [0, 100]");
        }
    }

    #[test]
    fn range_rand_from_ge_to_returns_from() {
        assert_eq!(RangeConfig::new(100, 100).rand(), 100);
        assert_eq!(RangeConfig::new(100, 50).rand(), 100); // from > to 也返回 from
    }

    // ===== normalized_path / query =====

    #[test]
    fn normalized_path_empty_becomes_slash() {
        let cfg = Config::default();
        assert_eq!(cfg.normalized_path(), "/");
    }

    #[test]
    fn normalized_path_no_leading_slash_prepended() {
        let cfg = Config { path: "ws".into(), ..Default::default() };
        assert_eq!(cfg.normalized_path(), "/ws/");
    }

    #[test]
    fn normalized_path_already_valid_gets_trailing_slash() {
        let cfg = Config { path: "/api".into(), ..Default::default() };
        assert_eq!(cfg.normalized_path(), "/api/");
    }

    #[test]
    fn normalized_path_strips_query() {
        let cfg = Config { path: "/ws?x=1".into(), ..Default::default() };
        assert_eq!(cfg.normalized_path(), "/ws/");
    }

    #[test]
    fn normalized_query_extracted() {
        let cfg = Config { path: "/ws?x=1&y=2".into(), ..Default::default() };
        assert_eq!(cfg.normalized_query(), "x=1&y=2");
    }

    #[test]
    fn normalized_query_empty_when_no_question_mark() {
        let cfg = Config { path: "/ws".into(), ..Default::default() };
        assert_eq!(cfg.normalized_query(), "");
    }

    // ===== normalized_uplink_http_method =====

    #[test]
    fn uplink_http_method_default_post() {
        assert_eq!(Config::default().normalized_uplink_http_method(), "POST");
    }

    #[test]
    fn uplink_http_method_custom_passthrough() {
        let cfg = Config { uplink_http_method: "PUT".into(), ..Default::default() };
        assert_eq!(cfg.normalized_uplink_http_method(), "PUT");
    }

    // ===== normalized_sc_* =====

    #[test]
    fn sc_max_each_post_bytes_default_1m() {
        let r = Config::default().normalized_sc_max_each_post_bytes();
        assert_eq!((r.from, r.to), (1_000_000, 1_000_000));
    }

    #[test]
    fn sc_max_each_post_bytes_custom_passthrough() {
        let cfg = Config {
            sc_max_each_post_bytes: Some(RangeConfig::new(500_000, 800_000)),
            ..Default::default()
        };
        let r = cfg.normalized_sc_max_each_post_bytes();
        assert_eq!((r.from, r.to), (500_000, 800_000));
    }

    #[test]
    fn sc_max_each_post_bytes_to_zero_falls_back() {
        // 与 None 一致：to=0 触发默认值
        let cfg = Config {
            sc_max_each_post_bytes: Some(RangeConfig::new(500_000, 0)),
            ..Default::default()
        };
        let r = cfg.normalized_sc_max_each_post_bytes();
        assert_eq!((r.from, r.to), (1_000_000, 1_000_000));
    }

    /// GH #572：运行期消费口与两条配置入口同判据——非法范围 typed Err（文案点名字段与
    /// 实际值），缺省 / `1` / 正常大值给出确定的上界与采样值。
    #[test]
    fn sc_max_each_post_bytes_runtime_accessors_share_boundary_verdict() {
        let config = |sc: Option<(i32, i32)>| Config {
            sc_max_each_post_bytes: sc.map(|(from, to)| RangeConfig::new(from, to)),
            ..Default::default()
        };
        for (from, to) in [(-5, -5), (-5, -1), (-5, 5), (0, 8), (900_000, 100_000)] {
            let cfg = config(Some((from, to)));
            let msg = cfg.validated_sc_max_each_post_bytes().expect_err("非法范围必须 Err");
            assert!(
                msg.contains("scMaxEachPostBytes") && msg.contains(&format!("from={from} to={to}")),
                "{msg}"
            );
            match cfg.sc_max_each_post_bytes_limit() {
                Err(SplitHttpError::InvalidConfig(_)) => {},
                other => panic!("from={from} to={to}: limit 应 InvalidConfig，得 {other:?}"),
            }
            match cfg.sampled_sc_max_each_post_bytes() {
                Err(SplitHttpError::InvalidConfig(_)) => {},
                other => panic!("from={from} to={to}: sample 应 InvalidConfig，得 {other:?}"),
            }
        }
        for (sc, expected) in [
            (None, 1_000_000usize),
            (Some((0, 0)), 1_000_000),
            (Some((500_000, 0)), 1_000_000),
            (Some((1, 1)), 1),
            (Some((2_000_000, 2_000_000)), 2_000_000),
            (Some((i32::MAX, i32::MAX)), i32::MAX as usize),
        ] {
            let cfg = config(sc);
            assert_eq!(cfg.sc_max_each_post_bytes_limit().expect("合法范围"), expected, "{sc:?}");
            assert_eq!(cfg.sampled_sc_max_each_post_bytes().expect("合法范围"), expected, "{sc:?}");
        }
        // 区间形态：上界 = to，采样落在 [from, to] 内。
        let cfg = config(Some((100_000, 900_000)));
        assert_eq!(cfg.sc_max_each_post_bytes_limit().unwrap(), 900_000);
        for _ in 0..32 {
            let sample = cfg.sampled_sc_max_each_post_bytes().unwrap();
            assert!((100_000..=900_000).contains(&sample), "sample={sample}");
        }
    }

    #[test]
    fn sc_min_posts_interval_ms_default_30() {
        let r = Config::default().normalized_sc_min_posts_interval_ms();
        assert_eq!((r.from, r.to), (30, 30));
    }

    #[test]
    fn sc_min_posts_interval_ms_zero_falls_back_to_30() {
        // Go config.go:151-160 GetNormalizedScMinPostsIntervalMs：To == 0 → {30,30}
        // （7b0j trap 语义对齐：显式 0 视为未配置，不产生 0ms 限流旁路）。
        let cfg =
            Config { sc_min_posts_interval_ms: Some(RangeConfig::new(0, 0)), ..Default::default() };
        let r = cfg.normalized_sc_min_posts_interval_ms();
        assert_eq!((r.from, r.to), (30, 30));
    }

    #[test]
    fn sc_min_posts_interval_ms_explicit_value_honored() {
        // 7b0j 用户侧修复路径：{"scMinPostsIntervalMs": {"from": 1, "to": 1}}
        // 必须 1:1 生效（不被 30ms 缺省覆盖，dialer.go:506-508 按 From>0 门控 sleep）。
        let cfg =
            Config { sc_min_posts_interval_ms: Some(RangeConfig::new(1, 1)), ..Default::default() };
        let r = cfg.normalized_sc_min_posts_interval_ms();
        assert_eq!((r.from, r.to), (1, 1));
    }

    #[test]
    fn sc_max_buffered_posts_default_30() {
        assert_eq!(Config::default().normalized_sc_max_buffered_posts(), 30);
    }

    /// GH #570：消费口受校验——0 归一为缺省 30，显式值原样；负值 typed Err，不回绕成
    /// 巨大 channel 容量。
    #[test]
    fn sc_max_buffered_posts_limit_rejects_negative() {
        let config = |n: i64| Config { sc_max_buffered_posts: n, ..Default::default() };
        assert_eq!(config(0).sc_max_buffered_posts_limit().unwrap(), 30);
        assert_eq!(config(4).sc_max_buffered_posts_limit().unwrap(), 4);
        match config(-1).sc_max_buffered_posts_limit() {
            Err(SplitHttpError::InvalidConfig(msg)) => {
                assert!(msg.contains("scMaxBufferedPosts=-1"), "{msg}");
            },
            other => panic!("负值应 InvalidConfig，得 {other:?}"),
        }
    }

    #[test]
    fn sc_stream_up_server_secs_default_20_to_80() {
        let r = Config::default().normalized_sc_stream_up_server_secs();
        assert_eq!((r.from, r.to), (20, 80));
    }

    #[test]
    fn server_max_header_bytes_default_8192() {
        assert_eq!(Config::default().normalized_server_max_header_bytes(), 8192);
    }

    // ===== normalized_uplink_chunk_size (placement 依赖) =====

    #[test]
    fn uplink_chunk_size_default_depends_on_placement() {
        // body → 复用 scMaxEachPostBytes (默认 1M)
        let cfg = Config::default();
        let r = cfg.normalized_uplink_chunk_size();
        assert_eq!((r.from, r.to), (1_000_000, 1_000_000));

        // cookie → 2-3 KiB
        let cfg = Config { uplink_data_placement: "cookie".into(), ..Default::default() };
        let r = cfg.normalized_uplink_chunk_size();
        assert_eq!((r.from, r.to), (2 * 1024, 3 * 1024));

        // header → 3-4 KB
        let cfg = Config { uplink_data_placement: "header".into(), ..Default::default() };
        let r = cfg.normalized_uplink_chunk_size();
        assert_eq!((r.from, r.to), (3 * 1000, 4 * 1000));
    }

    #[test]
    fn uplink_chunk_size_explicit_below_64_raised_to_64() {
        let cfg =
            Config { uplink_chunk_size: Some(RangeConfig::new(10, 100)), ..Default::default() };
        let r = cfg.normalized_uplink_chunk_size();
        assert_eq!((r.from, r.to), (64, 100));
    }

    #[test]
    fn uplink_chunk_size_explicit_to_zero_falls_back_to_placement() {
        let cfg = Config {
            uplink_chunk_size: Some(RangeConfig::new(100, 0)),
            uplink_data_placement: "cookie".into(),
            ..Default::default()
        };
        let r = cfg.normalized_uplink_chunk_size();
        assert_eq!((r.from, r.to), (2 * 1024, 3 * 1024));
    }

    // ===== placement 默认值 =====

    #[test]
    fn session_placement_default_path() {
        assert_eq!(Config::default().normalized_session_placement(), "path");
    }

    #[test]
    fn seq_placement_default_path() {
        assert_eq!(Config::default().normalized_seq_placement(), "path");
    }

    #[test]
    fn uplink_data_placement_default_body() {
        assert_eq!(Config::default().normalized_uplink_data_placement(), "body");
    }

    // ===== key 默认值推断 =====

    #[test]
    fn session_key_inferred_from_placement() {
        let mut cfg = Config::default();
        // 默认 placement=path → key 为空
        assert_eq!(cfg.normalized_session_key(), "");

        // header → X-Session
        cfg.session_placement = "header".into();
        assert_eq!(cfg.normalized_session_key(), "X-Session");

        // cookie → x_session
        cfg.session_placement = "cookie".into();
        assert_eq!(cfg.normalized_session_key(), "x_session");

        // query → x_session
        cfg.session_placement = "query".into();
        assert_eq!(cfg.normalized_session_key(), "x_session");
    }

    #[test]
    fn seq_key_inferred_from_placement() {
        let mut cfg = Config::default();
        assert_eq!(cfg.normalized_seq_key(), "");

        cfg.seq_placement = "header".into();
        assert_eq!(cfg.normalized_seq_key(), "X-Seq");

        cfg.seq_placement = "cookie".into();
        assert_eq!(cfg.normalized_seq_key(), "x_seq");
    }

    #[test]
    fn explicit_session_key_overrides_inference() {
        let cfg = Config {
            session_placement: "header".into(),
            session_key: "X-Custom".into(),
            ..Default::default()
        };
        assert_eq!(cfg.normalized_session_key(), "X-Custom");
    }

    // ===== append_to_path =====

    #[test]
    fn append_to_path_with_trailing_slash() {
        assert_eq!(Config::append_to_path("/ws/", "abc"), "/ws/abc");
    }

    #[test]
    fn append_to_path_without_trailing_slash() {
        assert_eq!(Config::append_to_path("/ws", "abc"), "/ws/abc");
    }

    // ===== XmuxConfig =====

    #[test]
    fn xmux_default_all_zero_range() {
        let x = XmuxConfig::default();
        assert_eq!(x.normalized_max_concurrency(), RangeConfig { from: 0, to: 0 });
        assert_eq!(x.normalized_max_connections(), RangeConfig { from: 0, to: 0 });
        assert_eq!(x.normalized_c_max_reuse_times(), RangeConfig { from: 0, to: 0 });
        assert_eq!(x.normalized_h_max_request_times(), RangeConfig { from: 0, to: 0 });
        assert_eq!(x.normalized_h_max_reusable_secs(), RangeConfig { from: 0, to: 0 });
    }

    #[test]
    fn xmux_custom_passthrough() {
        let x = XmuxConfig {
            max_concurrency: Some(RangeConfig::new(10, 20)),
            max_connections: Some(RangeConfig::new(1, 5)),
            ..Default::default()
        };
        assert_eq!(x.normalized_max_concurrency(), RangeConfig::new(10, 20));
        assert_eq!(x.normalized_max_connections(), RangeConfig::new(1, 5));
    }

    // ===== proto roundtrip =====

    #[test]
    fn proto_roundtrip_minimal() {
        let cfg = Config {
            host: "example.com".into(),
            path: "/ws".into(),
            mode: "auto".into(),
            ..Default::default()
        };
        let proto = cfg.to_proto();
        let cfg2 = Config::from_proto(proto).unwrap();
        assert_eq!(cfg, cfg2);
    }

    #[test]
    fn proto_roundtrip_full() {
        let cfg = Config {
            host: "h".into(),
            path: "/ws?x=1".into(),
            mode: "packet-up".into(),
            headers: [("X-Token".into(), "v".into())].into_iter().collect(),
            x_padding_bytes: Some(RangeConfig::new(100, 200)),
            no_grpc_header: true,
            no_sse_header: false,
            sc_max_each_post_bytes: Some(RangeConfig::new(500_000, 1_000_000)),
            sc_min_posts_interval_ms: Some(RangeConfig::new(10, 50)),
            sc_max_buffered_posts: 60,
            sc_stream_up_server_secs: Some(RangeConfig::new(15, 90)),
            xmux: Some(XmuxConfig {
                max_concurrency: Some(RangeConfig::new(0, 100)),
                h_keep_alive_period: 60,
                ..Default::default()
            }),
            x_padding_obfs_mode: true,
            x_padding_key: "k".into(),
            uplink_http_method: "PUT".into(),
            session_placement: "header".into(),
            seq_placement: "query".into(),
            uplink_data_placement: "cookie".into(),
            uplink_chunk_size: Some(RangeConfig::new(1024, 2048)),
            server_max_header_bytes: 16384,
            ..Default::default()
        };
        let proto = cfg.to_proto();
        let cfg2 = Config::from_proto(proto).unwrap();
        assert_eq!(cfg, cfg2);
    }

    // ===== RequestMeta / fill_* =====

    #[test]
    fn get_request_header_default_masquerades_as_chrome() {
        let cfg = Config::default();
        let headers = cfg.get_request_header();
        let ua = headers
            .iter()
            .find(|(k, _)| k == "User-Agent")
            .map(|(_, v)| v.as_str())
            .expect("User-Agent must be set when headers empty");
        assert!(
            ua.contains("Chrome/") && ua.contains("Safari/537.36"),
            "default UA must masquerade as Chrome (Go 26.7.28 TryDefaultHeadersWith), got: {ua}"
        );
        assert!(
            headers.iter().any(|(k, v)| k == "Sec-Fetch-Mode" && v == "cors"),
            "fetch variant Sec-Fetch-Mode required"
        );
    }

    #[test]
    fn get_request_header_preserves_custom_user_agent() {
        let cfg = Config {
            headers: [("User-Agent".to_string(), "Chrome/123".to_string())].into_iter().collect(),
            ..Default::default()
        };
        let headers = cfg.get_request_header();
        let ua = headers.iter().find(|(k, _)| k == "User-Agent");
        assert_eq!(ua, Some(&("User-Agent".to_string(), "Chrome/123".to_string())));
    }

    #[test]
    fn apply_meta_to_uri_default_path_path() {
        let cfg = Config::default();
        let (uri, h, c) = cfg.apply_meta_to_uri("https://h/ws".into(), "sess123", "5");
        assert_eq!(uri, "https://h/ws/sess123/5");
        assert!(h.is_empty());
        assert!(c.is_empty());
    }

    #[test]
    fn apply_meta_to_uri_query_query() {
        let cfg = Config {
            session_placement: "query".into(),
            seq_placement: "query".into(),
            ..Default::default()
        };
        let (uri, h, c) = cfg.apply_meta_to_uri("https://h/ws?x=1".into(), "sess123", "5");
        assert_eq!(uri, "https://h/ws?x=1&x_session=sess123&x_seq=5");
        assert!(h.is_empty());
        assert!(c.is_empty());
    }

    #[test]
    fn apply_meta_to_uri_header_header() {
        let cfg = Config {
            session_placement: "header".into(),
            seq_placement: "header".into(),
            ..Default::default()
        };
        let (uri, h, c) = cfg.apply_meta_to_uri("https://h/ws".into(), "sess123", "5");
        assert_eq!(uri, "https://h/ws");
        assert!(h.iter().any(|(k, v)| k == "X-Session" && v == "sess123"));
        assert!(h.iter().any(|(k, v)| k == "X-Seq" && v == "5"));
        assert!(c.is_empty());
    }

    #[test]
    fn apply_meta_to_uri_cookie_cookie() {
        let cfg = Config {
            session_placement: "cookie".into(),
            seq_placement: "cookie".into(),
            ..Default::default()
        };
        let (uri, h, c) = cfg.apply_meta_to_uri("https://h/ws".into(), "sess123", "5");
        assert_eq!(uri, "https://h/ws");
        assert!(h.is_empty());
        assert!(c.iter().any(|(k, v)| k == "x_session" && v == "sess123"));
        assert!(c.iter().any(|(k, v)| k == "x_seq" && v == "5"));
    }

    #[test]
    fn apply_meta_to_uri_skip_empty() {
        let cfg = Config::default();
        let (uri, h, c) = cfg.apply_meta_to_uri("https://h/ws".into(), "", "");
        assert_eq!(uri, "https://h/ws");
        assert!(h.is_empty());
        assert!(c.is_empty());
    }

    #[test]
    fn build_packet_request_meta_body_filled() {
        let cfg = Config { host: "example.com".into(), path: "/ws".into(), ..Default::default() };
        let meta = cfg
            .build_packet_request_meta("https://example.com/ws", "sess", "3", b"payload".to_vec())
            .unwrap();
        assert_eq!(meta.method, "POST");
        assert_eq!(meta.uri, "https://example.com/ws/sess/3");
        assert_eq!(meta.body.as_deref(), Some(&b"payload"[..]));
        // padding length 默认范围 [100, 1000]，采样后注入 Referer 的 x_padding query。
        // 由于长度随机，这里只验证 Referer 存在、url 前缀正确、x_padding 值非空。
        let referer = meta
            .headers
            .iter()
            .find_map(|(k, v)| if k == "Referer" { Some(v.clone()) } else { None })
            .expect("Referer header must exist");
        assert!(referer.starts_with("https://example.com/ws?x_padding="), "referer={referer}");
        let pad_value = referer.strip_prefix("https://example.com/ws?x_padding=").unwrap();
        assert!(!pad_value.is_empty(), "padding value must be non-empty, got empty");
        assert!(
            pad_value.chars().all(|c| c == 'X'),
            "default repeat-x padding should be all X, got {pad_value}"
        );
        let ua = meta
            .headers
            .iter()
            .find(|(k, _)| k == "User-Agent")
            .map(|(_, v)| v.as_str())
            .expect("User-Agent must be set");
        assert!(ua.contains("Chrome/"), "UA must masquerade as Chrome, got: {ua}");
    }

    #[test]
    fn build_xpadding_config_obfs_defaults_match_go() {
        // bd h49yy：Go `infra/conf/transport_method.go:348-358` 的缺省是
        // key=x_padding / header=X-Padding / placement=queryInHeader；本仓此前 header
        // 缺省写 Referer ⇒ obfs 模式下服务端按 X-Padding 取不到 padding ⇒ 双向 400。
        let cfg = Config { x_padding_obfs_mode: true, ..Default::default() };
        let placement = cfg.build_xpadding_config("https://h/ws").placement;
        assert_eq!(placement.key, "x_padding");
        assert_eq!(placement.header, "X-Padding");
        assert_eq!(placement.placement, PLACEMENT_QUERY_IN_HEADER);
    }

    #[test]
    fn build_stream_request_meta_get_when_no_body() {
        let cfg = Config::default();
        let meta = cfg.build_stream_request_meta("https://example.com/ws", "sess", None).unwrap();
        assert_eq!(meta.method, "GET");
        assert!(meta.body.is_none());
        assert!(!meta.headers.iter().any(|(k, _)| k == "Content-Type"));
    }

    #[test]
    fn build_stream_request_meta_post_when_body() {
        let cfg = Config::default();
        let meta = cfg
            .build_stream_request_meta("https://example.com/ws", "sess", Some(b"hello".to_vec()))
            .unwrap();
        assert_eq!(meta.method, "POST");
        assert_eq!(meta.body.as_deref(), Some(&b"hello"[..]));
        assert!(meta.headers.iter().any(|(k, v)| k == "Content-Type" && v == "application/grpc"));
    }

    #[test]
    fn build_stream_request_meta_no_grpc_header_skips_content_type() {
        let cfg = Config { no_grpc_header: true, ..Default::default() };
        let meta = cfg
            .build_stream_request_meta("https://example.com/ws", "sess", Some(b"hello".to_vec()))
            .unwrap();
        assert!(!meta.headers.iter().any(|(k, _)| k == "Content-Type"));
    }

    // ===== write_response_header (对应 Go WriteResponseHeader) =====

    fn assert_header(h: &[(String, String)], name: &str, value: &str) {
        let found = h.iter().find(|(k, _)| k == name);
        assert!(found.is_some(), "expected header {name} in {h:?}");
        assert_eq!(found.unwrap().1, value, "header {name} value mismatch");
    }

    #[test]
    fn write_response_header_no_origin_returns_wildcard() {
        let cfg = Config::default();
        let headers = http::HeaderMap::new();
        let out = cfg.write_response_header("GET", &headers);
        assert_header(&out, "Access-Control-Allow-Origin", "*");
        // 无 cookie placement → 无 credentials
        assert!(!out.iter().any(|(k, _)| k == "Access-Control-Allow-Credentials"));
    }

    #[test]
    fn write_response_header_with_origin_echoes_origin() {
        let cfg = Config::default();
        let mut headers = http::HeaderMap::new();
        headers.insert("Origin", "https://evil.example".parse().unwrap());
        let out = cfg.write_response_header("GET", &headers);
        assert_header(&out, "Access-Control-Allow-Origin", "https://evil.example");
    }

    #[test]
    fn write_response_header_cookie_placement_adds_credentials() {
        let cfg = Config { session_placement: PLACEMENT_COOKIE.into(), ..Default::default() };
        let headers = http::HeaderMap::new();
        let out = cfg.write_response_header("GET", &headers);
        assert_header(&out, "Access-Control-Allow-Credentials", "true");
    }

    #[test]
    fn write_response_header_options_preflow_adds_methods_and_headers() {
        let cfg = Config::default();
        let mut headers = http::HeaderMap::new();
        headers.insert("Access-Control-Request-Method", "POST".parse().unwrap());
        headers.insert("Access-Control-Request-Headers", "Content-Type".parse().unwrap());
        let out = cfg.write_response_header("OPTIONS", &headers);
        assert_header(&out, "Access-Control-Allow-Methods", "POST");
        assert_header(&out, "Access-Control-Allow-Headers", "Content-Type");
    }

    #[test]
    fn write_response_header_options_no_request_defaults_to_wildcard() {
        let cfg = Config::default();
        let headers = http::HeaderMap::new();
        let out = cfg.write_response_header("OPTIONS", &headers);
        assert_header(&out, "Access-Control-Allow-Methods", "*");
        assert_header(&out, "Access-Control-Allow-Headers", "*");
    }
    // ===== sessionIDTable / sessionIDLength / generate_session_id =====

    #[test]
    fn lookup_predefined_session_id_table_finds_all_named_alphabets() {
        // 9 个预设名必须全部命中（与 Go config.go:494-504 PredefinedTable 对齐）。
        for (name, expected) in [
            ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            ("Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
            ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            ("Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
            ("HEX", "0123456789ABCDEF"),
            ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
            ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
            ("hex", "0123456789abcdef"),
            ("number", "0123456789"),
        ] {
            assert_eq!(lookup_predefined_session_id_table(name), Some(expected));
        }
        assert_eq!(lookup_predefined_session_id_table(""), None);
        assert_eq!(lookup_predefined_session_id_table("nonexistent"), None);
    }

    /// bd bnt45：`room_size_reaches_floor` 与 Go `roomSize`（`transport_method.go:523-533`）
    /// 加 `:424` 的 `2<<30` 比较逐例同判。期望列由 Go 1.25 直跑同一表达式得出。
    #[test]
    fn room_size_threshold_matches_go_truth_table() {
        // (table_len, from, to, Σ >= 2<<30)
        for (table_len, from, to, want) in [
            (2, 31, 31, true),  // Σ = 2^31 == 下限（Go 用 `<` 比，边界放行）
            (2, 30, 30, false), // 2^30
            (2, 1, 31, true),   // Σ = 4294967294
            (2, 5, 3, false),   // from > to ⇒ Σ = 0
            (16, 8, 8, true),   // HEX + 长度 8：16^8 = 4294967296（旧实现误拒）
            (16, 1, 8, true),
            (16, 0, 0, false), // 无 sessionIDLength（Go 零值）⇒ Σ = 1
            (16, 16, 16, true),
            (1, 1, 64, false),  // 1^k 恒 1 ⇒ Σ = 64
            (2, -5, 2, false),  // 负指数项各 1 ⇒ Σ = 12
            (2, -5, 40, true),  // 2^40 单项越界
            (3, 6, 6, false),   // 729
            (3, 20, 20, true),  // 3486784401
            (62, 6, 6, true),   // Base62 + 长度 6
            (9, 9, 9, false),   // 387420489
            (9, 10, 10, true),  // 3486784401
            (5, 13, 13, false), // 1220703125
        ] {
            assert_eq!(
                room_size_reaches_floor(table_len, from, to),
                want,
                "table_len={table_len} [{from}, {to}]"
            );
        }
        // 极端区间不得让解析卡死：i32 全域项数已达下限（Go 同判真）。
        assert!(room_size_reaches_floor(2, i32::MIN, i32::MAX));
        // 1 字符表 + i32 全域：项数 = 2^31 == 下限 ⇒ 放行（Go 同）。
        assert!(room_size_reaches_floor(1, 0, i32::MAX));
    }

    #[test]
    fn normalized_session_id_table_resolves_predefined_passthrough_literal() {
        // 命中预设 → 返回字面值
        let cfg = Config { session_id_table: "HEX".into(), ..Default::default() };
        assert_eq!(cfg.normalized_session_id_table(), "0123456789ABCDEF");
        // 未命中 → 原样返回（用户自定义字符集）
        let cfg = Config { session_id_table: "abc123".into(), ..Default::default() };
        assert_eq!(cfg.normalized_session_id_table(), "abc123");
        // 空 → 空（fallback 到 UUID）
        assert_eq!(Config::default().normalized_session_id_table(), "");
    }

    #[test]
    fn normalized_session_id_length_defaults_to_zero_when_invalid() {
        // None / from<=0 / 缺失都退化为 {0,0}，让 generate_session_id fallback。
        assert_eq!(
            Config::default().normalized_session_id_length(),
            RangeConfig { from: 0, to: 0 }
        );
        let cfg = Config { session_id_length: Some(RangeConfig::new(0, 8)), ..Default::default() };
        assert_eq!(cfg.normalized_session_id_length(), RangeConfig { from: 0, to: 0 });
        let cfg = Config { session_id_length: Some(RangeConfig::new(-5, 8)), ..Default::default() };
        assert_eq!(cfg.normalized_session_id_length(), RangeConfig { from: 0, to: 0 });
        // from>0 → 原样
        let cfg = Config { session_id_length: Some(RangeConfig::new(8, 16)), ..Default::default() };
        assert_eq!(cfg.normalized_session_id_length(), RangeConfig { from: 8, to: 16 });
    }

    #[test]
    fn generate_session_id_no_table_returns_uuid() {
        // 向后兼容：未配置 table/length 时返回 UUID 字符串。
        let cfg = Config::default();
        let id = cfg.generate_session_id();
        let parsed = uuid::Uuid::parse_str(&id).expect("must be valid UUID");
        assert_eq!(parsed.get_version_num(), 4);
    }

    #[test]
    fn generate_session_id_custom_table_returns_chars_in_table_with_length() {
        // 有 table + length>0：每次返回的字符串每个字节必须是 table 成员，且长度 ==
        // length_cfg.rand()。
        let cfg = Config {
            session_id_table: "ABC".into(),                  // 字面值字符集
            session_id_length: Some(RangeConfig::new(8, 8)), // 固定 length=8
            ..Default::default()
        };
        for _ in 0..20 {
            let id = cfg.generate_session_id();
            assert_eq!(id.len(), 8, "expected len=8, got {id:?}");
            for c in id.chars() {
                assert!(matches!(c, 'A' | 'B' | 'C'), "char {c:?} not in table");
            }
        }
    }

    #[test]
    fn generate_session_id_predefined_hex_returns_hex_chars_with_length() {
        // 预设名 "HEX" → 字面值 "0123456789ABCDEF"，length=12。
        let cfg = Config {
            session_id_table: "HEX".into(),
            session_id_length: Some(RangeConfig::new(12, 12)),
            ..Default::default()
        };
        let id = cfg.generate_session_id();
        assert_eq!(id.len(), 12);
        for c in id.chars() {
            assert!(matches!(c, '0'..='9' | 'A'..='F'), "char {c:?} not in HEX");
        }
    }

    #[test]
    fn generate_session_id_length_without_table_falls_back_to_uuid() {
        // 只有 length 没有 table → fallback UUID（Go 行为：table=="" 时走 else 分支）。
        let cfg = Config { session_id_length: Some(RangeConfig::new(8, 8)), ..Default::default() };
        let id = cfg.generate_session_id();
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "expected UUID, got {id:?}");
    }

    #[test]
    fn proto_roundtrip_preserves_session_id_fields() {
        // from_proto → to_proto → from_proto 必须保持字段一致。
        let cfg = Config {
            session_id_table: "HEX".into(),
            session_id_length: Some(RangeConfig::new(16, 32)),
            ..Default::default()
        };
        let proto = cfg.to_proto();
        assert_eq!(proto.session_id_table, "HEX");
        assert_eq!(proto.session_id_length.as_ref().unwrap().from, 16);
        assert_eq!(proto.session_id_length.as_ref().unwrap().to, 32);
        let cfg2 = Config::from_proto(proto).expect("from_proto");
        assert_eq!(cfg2.session_id_table, "HEX");
        assert_eq!(cfg2.session_id_length, Some(RangeConfig::new(16, 32)));
        // 整 struct round-trip 不要求相等（其他字段非覆盖项不必全一致），仅断言本字段。
    }
    /// bd 1a2yy(c)：proto 入口不再旁路 sessionIDTable 校验（非 ASCII ⇒ 拒配置）。
    #[test]
    fn from_proto_rejects_non_ascii_session_id_table() {
        let p = xray_proto::xray::transport::internet::splithttp::Config {
            session_id_table: "abc\u{00ff}".into(),
            ..Default::default()
        };
        let err = Config::from_proto(p).expect_err("non-ASCII sessionIDTable must be rejected");
        assert!(err.to_string().contains("ASCII"), "{err}");
    }

    /// bd 1a2yy(c)：proto 承载不了 downloadSettings（传输层段无 proto→JSON 映射）⇒
    /// fail-visible；未配时 `None` 即 Go 的回落顶层语义（`dialer.go:353`）。
    #[test]
    fn from_proto_rejects_download_settings_but_absent_key_ok() {
        let absent = xray_proto::xray::transport::internet::splithttp::Config::default();
        assert_eq!(Config::from_proto(absent).expect("absent ok").download_settings, None);

        let present = xray_proto::xray::transport::internet::splithttp::Config {
            download_settings: Some(Default::default()),
            ..Default::default()
        };
        let err = Config::from_proto(present).expect_err("downloadSettings must not be dropped");
        assert!(err.to_string().contains("downloadSettings"), "{err}");
    }

    /// GH #571：proto 入口拒负 scMaxBufferedPosts（-1 / i64::MIN），0（归一化默认
    /// 30）/ 1 / i64::MAX 合法；判据与 JSON 入口共用（validated_sc_max_buffered_posts）。
    #[test]
    fn from_proto_rejects_negative_sc_max_buffered_posts() {
        for v in [-1i64, i64::MIN] {
            let p = xray_proto::xray::transport::internet::splithttp::Config {
                sc_max_buffered_posts: v,
                ..Default::default()
            };
            let err = Config::from_proto(p).expect_err("负值必须在入口即拒");
            let msg = err.to_string();
            assert!(
                msg.contains("scMaxBufferedPosts") && msg.contains("must be >= 0"),
                "v={v}: {msg}"
            );
        }
        for v in [0i64, 1, i64::MAX] {
            let p = xray_proto::xray::transport::internet::splithttp::Config {
                sc_max_buffered_posts: v,
                ..Default::default()
            };
            let cfg = Config::from_proto(p).unwrap_or_else(|e| panic!("v={v} must be ok: {e}"));
            assert_eq!(cfg.sc_max_buffered_posts, v);
        }
        // 0 = 未配置 → 归一化默认 30。
        let p = xray_proto::xray::transport::internet::splithttp::Config::default();
        assert_eq!(Config::from_proto(p).unwrap().normalized_sc_max_buffered_posts(), 30);
    }

    /// GH #572：proto 入口对负 / 零下界 / 倒序一律 typed Err，文案点名字段与实际值。
    ///
    /// proto 路径没有 JSON 层的 `ensureOrder`：Go 对这些值是「接受后坏」——出站
    /// packet-up 拨号 panic（`dialer.go:456-458`）、服务端取 `To` 当上限（`hub.go:188`；
    /// 倒序时出站采样上界超过它 ⇒ 间歇 413）。显式拒绝是有意加固。
    #[test]
    fn from_proto_rejects_non_positive_or_reversed_sc_max_each_post_bytes() {
        for (from, to) in [(-5, -5), (-5, -1), (-5, 5), (0, 8), (900_000, 100_000)] {
            let p = xray_proto::xray::transport::internet::splithttp::Config {
                sc_max_each_post_bytes: Some(
                    xray_proto::xray::transport::internet::splithttp::RangeConfig { from, to },
                ),
                ..Default::default()
            };
            let err = Config::from_proto(p).expect_err("非法 scMaxEachPostBytes 必须拒");
            let msg = err.to_string();
            assert!(
                matches!(&err, SplitHttpError::InvalidConfig(_) if msg.contains("scMaxEachPostBytes")),
                "from={from} to={to}: {err}"
            );
            assert!(msg.contains(&format!("from={from} to={to}")), "from={from} to={to}: {msg}");
        }
    }

    /// GH #572：proto 入口的缺省（缺失 / `to == 0`）归一化不变，`1` 与正常大值放行。
    #[test]
    fn from_proto_keeps_default_and_legal_sc_max_each_post_bytes() {
        let normalized = |sc: Option<(i32, i32)>| {
            let p = xray_proto::xray::transport::internet::splithttp::Config {
                sc_max_each_post_bytes: sc.map(|(from, to)| {
                    xray_proto::xray::transport::internet::splithttp::RangeConfig { from, to }
                }),
                ..Default::default()
            };
            let r = Config::from_proto(p)
                .expect("合法 scMaxEachPostBytes")
                .normalized_sc_max_each_post_bytes();
            (r.from, r.to)
        };
        for sc in [None, Some((0, 0)), Some((500_000, 0))] {
            assert_eq!(normalized(sc), (1_000_000, 1_000_000), "{sc:?}");
        }
        assert_eq!(normalized(Some((1, 1))), (1, 1));
        assert_eq!(normalized(Some((2_000_000, 2_000_000))), (2_000_000, 2_000_000));
        assert_eq!(normalized(Some((i32::MAX, i32::MAX))), (i32::MAX, i32::MAX));
    }

    /// bd m2mmm 收口（缺口 A）：**三条入口在「用户没填任何 xmux 字段」时产出同一份
    /// 物化 xmux**——JSON 入口（[`crate::register::parse_splithttp_config`]）、
    /// proto 入口（[`Config::from_proto`]）、[`Config::default`]。
    ///
    /// 禁两处漂移：proto 入口原先对 `p.xmux == None` 直接透传 `None` ⇒ 同一份配置
    /// 从两条入口进来拿到**不同**的缺省。
    #[test]
    fn three_entry_points_materialize_same_default_xmux() {
        let preset = crate::config::default_xmux_config();

        // ① JSON 入口（无 splithttpSettings）。
        let json = crate::register::parse_splithttp_config(None).expect("json entry");
        // ② proto 入口（proto 未带 xmux）。
        let proto =
            Config::from_proto(xray_proto::xray::transport::internet::splithttp::Config::default())
                .expect("proto entry");
        // ③ `Config::default()`。
        let default = Config::default();

        assert_eq!(json.xmux.as_ref(), Some(&preset));
        assert_eq!(proto.xmux.as_ref(), Some(&preset));
        assert_eq!(default.xmux.as_ref(), Some(&preset));
        assert_eq!(json.xmux, proto.xmux);
        assert_eq!(json.xmux, default.xmux);
    }

    /// 缺省预设内容：**每并发请求独占一条连接**（`maxConcurrency {1,1}`）+
    /// Go 一致的 `hMaxRequestTimes` / `hMaxReusableSecs`（bd m2mmm）。
    ///
    /// `maxConnections` 保持 `None` ⇒ 不触发 Go 的「maxConnections × maxConcurrency
    /// 互斥」硬错（Go 缺省预设只给 maxConnections）。
    #[test]
    fn default_xmux_preset_is_one_connection_per_request() {
        let xm = Config::default().xmux.expect("preset materialized");
        assert_eq!(xm.max_concurrency, Some(RangeConfig::new(1, 1)));
        assert!(xm.max_connections.is_none());
        assert_eq!(xm.h_max_request_times, Some(RangeConfig::new(600, 900)));
        assert_eq!(xm.h_max_reusable_secs, Some(RangeConfig::new(1800, 3000)));
    }

    /// proto 入口**给了** xmux ⇒ 原样透传，**不与缺省预设合并**。
    ///
    /// proto 是 Go conf 层已解析的**终值**（`infra/conf/transport_method.go:500-507`
    /// 逐字段填好）⇒ 合并会把用户的显式值与我们的缺省搅在一起（且可能凭空造出
    /// 「maxConnections × maxConcurrency」互斥）。
    #[test]
    fn proto_entry_with_explicit_xmux_is_verbatim_not_merged() {
        let p = xray_proto::xray::transport::internet::splithttp::Config {
            xmux: Some(xray_proto::xray::transport::internet::splithttp::XmuxConfig {
                max_connections: Some(
                    xray_proto::xray::transport::internet::splithttp::RangeConfig {
                        from: 7,
                        to: 9,
                    },
                ),
                ..Default::default()
            }),
            ..Default::default()
        };
        let cfg = Config::from_proto(p).expect("proto entry");
        let xm = cfg.xmux.expect("xmux present");
        assert_eq!(xm.max_connections, Some(RangeConfig::new(7, 9)));
        // 缺省预设**不**补进来（proto 侧是终值语义）。
        assert!(xm.max_concurrency.is_none());
        assert!(xm.h_max_request_times.is_none());
    }

    /// yvf8：uplinkDataPlacement 客户端编码。header → `{key}-N` 分块 base64 头 +
    /// 空 body；cookie → `{key}_N`；body/auto → payload 留 body（对齐 Go
    /// config.go:330-350 FillPacketRequest + :64-96 分块编码）。
    #[test]
    fn build_packet_request_header_placement_chunks_payload() {
        use base64::Engine as _;
        // 96B → base64 128 字符，chunk 64 → 2 块。
        let payload: Vec<u8> = (0..96u8).collect();
        let cfg = Config {
            uplink_data_placement: "header".into(),
            uplink_data_key: "d".into(),
            uplink_chunk_size: Some(RangeConfig::new(64, 64)),
            ..Config::default()
        };
        let meta =
            cfg.build_packet_request_meta("http://h/p", "sess", "0", payload.clone()).unwrap();
        assert!(meta.body.is_none(), "header placement → 无 body");
        let mut chunks: Vec<(u32, &str)> = Vec::new();
        for (k, v) in &meta.headers {
            if let Some(idx) = k.strip_prefix("d-") {
                chunks.push((idx.parse().unwrap(), v.as_str()));
            }
        }
        chunks.sort_by_key(|(i, _)| *i);
        assert_eq!(chunks.len(), 2, "128 字符应分 2 块");
        let joined: String = chunks.iter().map(|(_, v)| *v).collect();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&joined).unwrap();
        assert_eq!(decoded, payload, "分块 join 后 base64 解码还原 payload");
    }

    #[test]
    fn build_packet_request_cookie_placement_chunks_payload() {
        use base64::Engine as _;
        let payload: Vec<u8> = (0..96u8).collect();
        let cfg = Config {
            uplink_data_placement: "cookie".into(),
            uplink_data_key: "d".into(),
            uplink_chunk_size: Some(RangeConfig::new(64, 64)),
            ..Config::default()
        };
        let meta =
            cfg.build_packet_request_meta("http://h/p", "sess", "0", payload.clone()).unwrap();
        assert!(meta.body.is_none(), "cookie placement → 无 body");
        let mut chunks: Vec<(u32, &str)> = Vec::new();
        for (k, v) in &meta.cookies {
            if let Some(idx) = k.strip_prefix("d_") {
                chunks.push((idx.parse().unwrap(), v.as_str()));
            }
        }
        chunks.sort_by_key(|(i, _)| *i);
        assert_eq!(chunks.len(), 2);
        let joined: String = chunks.iter().map(|(_, v)| *v).collect();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&joined).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn build_packet_request_body_and_auto_keep_payload_in_body() {
        let payload = b"body-payload".to_vec();
        for placement in ["body", "auto"] {
            let cfg = Config {
                uplink_data_placement: placement.into(),
                uplink_data_key: "d".into(),
                ..Config::default()
            };
            let meta =
                cfg.build_packet_request_meta("http://h/p", "sess", "0", payload.clone()).unwrap();
            assert_eq!(meta.body.as_deref(), Some(payload.as_slice()));
            assert!(!meta.headers.iter().any(|(k, _)| k.starts_with("d-")));
            assert!(!meta.cookies.iter().any(|(k, _)| k.starts_with("d_")));
        }
    }
}
