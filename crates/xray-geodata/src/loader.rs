//! Geo data loader
//!
//! 对应 Go 版本 `common/geodata/geodat_loader`，提供 GeoIP/GeoSite
//! dat 文件的流式查找和加载功能。

use std::{
    collections::HashMap,
    io::{self, Read, Seek, SeekFrom},
    path::PathBuf,
    sync::Arc,
};

use crate::pb::{Domain, GeoIp, GeoSite};

/// 发布前候选构建用的资产覆盖表：key = 目标资产路径（`datadir.join(filename)`），
/// value = 仍在暂存中的 temp 路径（尚未 swap 到 target）。
///
/// 只有 prepare 阶段读取覆盖；发布后的工厂/加载器不携带覆盖（避免指向已 rename
/// 走的暂存件）。
pub type AssetOverrides = Arc<HashMap<PathBuf, PathBuf>>;

// ── 错误类型 ────────────────────────────────────────────────────

/// GeoData 加载错误类型。
#[derive(Debug, thiserror::Error)]
pub enum LoaderError {
    /// IO 错误
    #[error("IO 错误: {0}")]
    Io(#[from] io::Error),

    /// 未找到指定代码的条目
    #[error("未找到代码: {code}")]
    NotFound { code: String },

    /// Protobuf 解码错误
    #[error("protobuf 解码错误: {0}")]
    Decode(#[from] prost::DecodeError),

    /// Varint 溢出
    #[error("varint 溢出")]
    VarintOverflow,

    /// dat 文件结构非法（GH #420）：body 长度为零/超出剩余文件、或该有结构处
    /// 的 tag 不是 0x0a。fail-visible：坏文件不得当成 NotFound/空结果。
    #[error("geodata 文件结构非法: {reason}")]
    Malformed { reason: String },

    /// 池任务在发布结果前 panic（GH #412）：worker panic 被隔离后的结构化错误，
    /// 调用线程不崩。
    #[error("geodata 加载任务 panic: {message}")]
    WorkerPanicked { message: String },

    /// 池已关闭或 worker 创建失败（GH #722）：不再内联执行，显式失败。
    #[error("geodata 加载池不可用: {message}")]
    PoolUnavailable { message: String },
}

// 手动 Clone：`io::Error` 不可 Clone，按 kind + 消息重建（同类型、同展示文本），
// 其余变体逐字段复制。单飞闸需要把领导者失败原样广播给同 key 等待者（GH #671）。
impl Clone for LoaderError {
    fn clone(&self) -> Self {
        match self {
            Self::Io(err) => Self::Io(io::Error::new(err.kind(), err.to_string())),
            Self::NotFound { code } => Self::NotFound { code: code.clone() },
            Self::Decode(err) => Self::Decode(err.clone()),
            Self::VarintOverflow => Self::VarintOverflow,
            Self::Malformed { reason } => Self::Malformed { reason: reason.clone() },
            Self::WorkerPanicked { message } => Self::WorkerPanicked { message: message.clone() },
            Self::PoolUnavailable { message } => Self::PoolUnavailable { message: message.clone() },
        }
    }
}

// ── Varint 解码 ─────────────────────────────────────────────────

/// 从读取器解码 protobuf varint，同时返回消耗的字节数。
///
/// 对应 Go 版本 `decodeVarint`，读取变长整数，
/// 当移位超过 64 位时返回溢出错误。字节数用于 `find` 记账剩余文件长度。
fn decode_varint<R: Read>(reader: &mut R) -> Result<(u64, usize), LoaderError> {
    let mut x: u64 = 0;
    let mut shift: u32 = 0;
    let mut read = 0usize;
    loop {
        let mut buf = [0u8; 1];
        reader.read_exact(&mut buf)?;
        read += 1;
        let b = buf[0];
        if shift >= 64 {
            return Err(LoaderError::VarintOverflow);
        }
        // Go `decodeVarint`: tenth byte may carry only bit 0 of a u64; any
        // higher payload bit or continuation bit overflows 64 bits.
        if shift == 63 && b > 1 {
            return Err(LoaderError::VarintOverflow);
        }
        x |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            return Ok((x, read));
        }
    }
}

// ── find() 流式查找 ─────────────────────────────────────────────

/// 在 dat 文件中流式查找指定代码的条目。
///
/// 对应 Go 版本 `find()` 函数，逐条扫描 protobuf 编码的 dat 文件，
/// 匹配目标 code 后返回条目的 protobuf 字节。
///
/// # 参数
///
/// - `reader` - 支持 Seek 的读取器（dat 文件）
/// - `code` - 目标国家/地区代码
/// - `read_body` - 是否读取条目体（false 时仅验证存在性）
///
/// # 返回
///
/// - `read_body=true` 时返回条目的 protobuf 字节
/// - `read_body=false` 时返回空 Vec（仅验证存在性）
/// - 未找到时返回 `NotFound` 错误
pub fn find<R: Read + Seek>(
    reader: &mut R,
    code: &str,
    read_body: bool,
) -> Result<Vec<u8>, LoaderError> {
    let mut body = Vec::new();
    find_into(reader, code, read_body, &mut body)?;
    Ok(body)
}

/// [`find`] 的缓冲区复用形态：命中条目的 body 写进调用方的 `out`（GH #429——
/// 启动期加载不再整文件读入内存，借用池的缓冲只承载**选中条目**）。
///
/// `read_body=false` 时仅验证存在性并跳过 body，`out` 保持清空。
pub fn find_into<R: Read + Seek>(
    reader: &mut R,
    code: &str,
    read_body: bool,
    out: &mut Vec<u8>,
) -> Result<(), LoaderError> {
    out.clear();
    let body_len = seek_body(reader, code)?;
    if !read_body {
        reader.seek(SeekFrom::Current(body_len as i64))?;
        return Ok(());
    }
    out.reserve(usize::try_from(body_len).unwrap_or(usize::MAX));
    (&mut *reader).take(body_len).read_to_end(out)?;
    if out.len() as u64 != body_len {
        return Err(LoaderError::Malformed {
            reason: format!("entry body truncated: want {body_len}, got {}", out.len()),
        });
    }
    Ok(())
}

/// 在 dat 流中定位 `code` 条目，返回 body 长度；返回时 reader 停在 body 起点。
///
/// 对应 Go `seek(br, code, size)`：外层 entry 与内层 code 字段 tag 都必须是
/// `0x0a`，长度校验口径见 GH #420。
fn seek_body<R: Read + Seek>(reader: &mut R, code: &str) -> Result<u64, LoaderError> {
    let code_bytes = code.as_bytes();
    let code_len = code_bytes.len();

    // 前缀长度：内层 code 字段 tag(1) + code 长度(1) + code 字节
    let prefix_len = 2 + code_len;

    // body 长度校验基准 = 当前位置到文件末尾的字节数（Go seek 的 `size` 口径）。
    let start = reader.stream_position()?;
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(start))?;
    let mut remaining = end - start;

    let malformed = |reason: String| LoaderError::Malformed { reason };

    loop {
        if remaining == 0 {
            return Err(LoaderError::NotFound { code: code.to_string() });
        }
        // 读取外层 entry tag
        let mut tag_buf = [0u8; 1];
        match reader.read_exact(&mut tag_buf) {
            Ok(()) => {},
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(LoaderError::NotFound { code: code.to_string() });
            },
            Err(e) => return Err(LoaderError::Io(e)),
        }
        remaining -= 1;

        // 解码 body 长度（同时记账 varint 字节数）。tag 之后 EOF = 长度声明被截断
        // （dangling tag），按截断报 Malformed，不得落成 Io/NotFound（GH #429）。
        let (body_len, varint_len) = decode_varint(reader).map_err(|e| match e {
            LoaderError::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                malformed("truncated entry: body length varint cut off".to_string())
            },
            other => other,
        })?;
        remaining = remaining.checked_sub(varint_len as u64).ok_or_else(|| {
            malformed(format!("body length varint exceeds file size: {body_len}"))
        })?;

        // Go seek 的长度校验：0、超出剩余文件、超出 i64（seek 口径）均为坏文件。
        if body_len == 0 || body_len > remaining {
            return Err(malformed(format!("invalid body length: {body_len}")));
        }
        let body_len = i64::try_from(body_len)
            .map_err(|_| malformed(format!("invalid body length: {body_len}")))?;

        if (body_len as u64) < prefix_len as u64 {
            // body 太短，不可能是目标条目：整条跳过。
            reader.seek(SeekFrom::Current(body_len))?;
            remaining -= body_len as u64;
            continue;
        }

        // 读取前缀部分（body 长度已校验，必在文件内）
        let mut prefix = vec![0u8; prefix_len];
        reader.read_exact(&mut prefix)?;
        remaining -= prefix_len as u64;

        // Go seek 匹配谓词：外层 entry tag 与内层 code 字段 tag 都必须是 0x0a。
        // prefix[0] 是内层 code 字段 tag，prefix[1] 是 code 字符串长度，prefix[2..] 是 code。
        let matched = tag_buf[0] == 0x0a
            && prefix[0] == 0x0a
            && prefix[1] as usize == code_len
            && prefix[2..] == code_bytes[..];

        let remain_len = body_len - prefix_len as i64;

        if matched {
            // 前缀已消费：回退到 body 起点，调用方从这里读完整 body。
            reader.seek(SeekFrom::Current(-(prefix_len as i64)))?;
            return Ok(body_len as u64);
        } else {
            // 不匹配，跳过剩余
            if remain_len > 0 {
                reader.seek(SeekFrom::Current(remain_len))?;
                remaining -= remain_len as u64;
            }
        }
    }
}

/// 编码 varint 到缓冲区（roundtrip 测试锚点；生产编码在 proto 生成层）。
#[cfg(test)]
fn encode_varint(value: u64, buf: &mut Vec<u8>) {
    let mut v = value;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

// ── GeoDataLoader ───────────────────────────────────────────────

/// GeoData 文件加载器。
///
/// 对应 Go 版本的 `checkFile/loadFile/loadIP/loadSite` 系列函数，
/// 从指定目录加载 GeoIP/GeoSite dat 文件。
pub struct GeoDataLoader {
    datadir: std::path::PathBuf,
    overrides: AssetOverrides,
}

impl GeoDataLoader {
    /// 创建新的加载器，指定 dat 文件目录。
    pub fn new(datadir: std::path::PathBuf) -> Self {
        Self { datadir, overrides: Arc::new(HashMap::new()) }
    }

    /// 发布前候选构建：读取 staged 暂存件（`overrides` 命中时优先于 target/平台回退）。
    #[must_use]
    pub fn with_overrides(datadir: std::path::PathBuf, overrides: AssetOverrides) -> Self {
        Self { datadir, overrides }
    }

    /// 本加载器使用的 geodata 资产目录（注册表登记 matcher 时须带上同一目录，
    /// `reload` 才能读到同一处资产）。
    #[must_use]
    pub fn datadir(&self) -> &std::path::Path {
        &self.datadir
    }

    /// 检查 dat 文件中是否存在指定代码的条目。
    ///
    /// 对应 Go 版本 `checkFile`。
    fn asset_path(&self, filename: &str) -> std::path::PathBuf {
        let direct = self.datadir.join(filename);
        if let Some(staged) = self.overrides.get(&direct) {
            return staged.clone();
        }
        let resolved = xray_common::platform::resolve_geodata_file(&self.datadir, filename);
        if let Some(staged) = self.overrides.get(&resolved) {
            return staged.clone();
        }
        resolved
    }

    pub fn check_file(&self, filename: &str, code: &str) -> Result<(), LoaderError> {
        let path = self.asset_path(filename);
        let mut file = std::fs::File::open(&path)?;
        find(&mut file, code, false)?;
        Ok(())
    }

    /// 加载 dat 文件中指定代码的条目原始字节。
    ///
    /// 对应 Go 版本 `loadFile`。
    pub fn load_file(&self, filename: &str, code: &str) -> Result<Vec<u8>, LoaderError> {
        let path = self.asset_path(filename);
        let mut file = std::fs::File::open(&path)?;
        find(&mut file, code, true)
    }

    /// 加载 GeoIP 条目。
    ///
    /// 对应 Go 版本 `loadIP`，从 dat 文件中查找并解码 GeoIP。
    pub fn load_ip(&self, filename: &str, code: &str) -> Result<GeoIp, LoaderError> {
        let bytes = self.load_file(filename, code)?;
        let geo_ip = prost::Message::decode(bytes.as_slice())?;
        Ok(geo_ip)
    }

    /// 加载 GeoSite 条目。
    ///
    /// 对应 Go 版本 `loadSite`：流式解码整条 entry 的域名列表，**不物化整条
    /// GeoSite protobuf 消息**（GH #429）。属性在解码期不保留（Go `loadSite(fn)`
    /// 只把 type/value 交给消费方，从不暴露 Attribute）。
    pub fn load_site(&self, filename: &str, code: &str) -> Result<GeoSite, LoaderError> {
        self.load_site_with_attrs(filename, code, "")
    }

    /// 加载带属性过滤的 GeoSite 条目。
    ///
    /// 对应 Go 版本 `loadSite` + `siteDecoder`：每个 Domain 解码后立即按
    /// `@` 分隔的属性集过滤，不匹配的 payload 直接丢弃（GH #429）。返回的
    /// Domain 只含 type/value——与 Go 流式回调的可见字段一致。
    pub fn load_site_with_attrs(
        &self,
        filename: &str,
        code: &str,
        attrs: &str,
    ) -> Result<GeoSite, LoaderError> {
        let path = self.asset_path(filename);
        let mut file = std::fs::File::open(&path)?;
        find_geo_site_stream(&mut file, code, attrs)
    }
}

// ── AttributeMatcher ────────────────────────────────────────────

/// 属性匹配器 trait。
///
/// 对应 Go 版本 `AttributeMatcher`，检查 Domain 的属性是否匹配。
pub trait AttributeMatcher: Send + Sync {
    /// 判断 Domain 是否满足属性匹配条件。
    #[must_use]
    fn match_domain(&self, domain: &Domain) -> bool;
}

/// 单属性匹配器。
///
/// 对应 Go 版本 `HasAttrMatcher`，检查 Domain 的 Attribute 列表中
/// 是否存在指定 key 的属性。
pub struct HasAttrMatcher {
    key: String,
}

impl HasAttrMatcher {
    /// 创建新的单属性匹配器。
    pub fn new(key: &str) -> Self {
        Self { key: key.to_string() }
    }
}

impl AttributeMatcher for HasAttrMatcher {
    fn match_domain(&self, domain: &Domain) -> bool {
        domain.attribute.iter().any(|attr| attr.key == self.key)
    }
}

/// 全属性匹配器。
///
/// 对应 Go 版本 `AllAttrsMatcher`，要求 Domain 满足所有指定属性。
/// attrs 字符串以 "@" 分隔各属性 key。
pub struct AllAttrsMatcher {
    matchers: Vec<HasAttrMatcher>,
}

impl AllAttrsMatcher {
    /// 从 "@" 分隔的属性字符串创建全属性匹配器。
    ///
    /// 对应 Go 版本 `NewAllAttrsMatcher`。
    pub fn new(attrs: &str) -> Self {
        let matchers =
            attrs.split('@').filter(|s| !s.is_empty()).map(HasAttrMatcher::new).collect();
        Self { matchers }
    }
}

impl AttributeMatcher for AllAttrsMatcher {
    fn match_domain(&self, domain: &Domain) -> bool {
        self.matchers.iter().all(|m| m.match_domain(domain))
    }
}

// ── 辅助函数 ────────────────────────────────────────────────────

/// 从 dat 流中查找并**流式**解码 GeoSite（GH #429）。
///
/// 对应 Go `loadSite(file, code, attrs, fn)`：定位条目后逐字段解码，每个
/// Domain 解完立即按 `attrs`（`@` 分隔）过滤，不匹配的 payload 不构造
/// [`Domain`]。返回的 Domain 只含 type/value（Go 回调可见面）。
///
/// `attrs` 为空 = 保留全部域名（但仍不物化整条 entry）。
pub fn find_geo_site_stream<R: Read + Seek>(
    reader: &mut R,
    code: &str,
    attrs: &str,
) -> Result<GeoSite, LoaderError> {
    let body_len = seek_body(reader, code)?;
    decode_site(reader, body_len, attrs)
}

/// 解码一条 GeoSite entry（body）。
fn decode_site<R: Read>(
    reader: &mut R,
    mut remaining: u64,
    attrs: &str,
) -> Result<GeoSite, LoaderError> {
    let want: Vec<&str> = if attrs.is_empty() {
        Vec::new()
    } else {
        // 与 [`AllAttrsMatcher::new`] 同口径：忽略空段（`@tls` == `tls`）。
        attrs.split('@').filter(|s| !s.is_empty()).collect()
    };
    let mut site = GeoSite::default();
    while remaining > 0 {
        let tag = decode_varint_bounded(reader, &mut remaining)?;
        let field = tag >> 3;
        match (tag & 7) as u8 {
            // Varint 字段（Domain.Type 等）：读掉值即可，非目标字段忽略（Go 同）。
            0 => {
                let _ = decode_varint_bounded(reader, &mut remaining)?;
            },
            2 => {
                let len = decode_varint_bounded(reader, &mut remaining)?;
                match field {
                    // GeoSite.code
                    1 => {
                        let bytes = read_bytes_bounded(reader, len, &mut remaining)?;
                        site.code = utf8_field(bytes)?;
                    },
                    // GeoSite.domain
                    2 => {
                        if len > remaining {
                            return Err(malformed("domain field exceeds entry"));
                        }
                        remaining -= len;
                        if let Some(domain) = decode_domain(reader, len, &want)? {
                            site.domain.push(domain);
                        }
                    },
                    _ => skip_bytes_bounded(reader, len, &mut remaining)?,
                }
            },
            1 => skip_bytes_bounded(reader, 8, &mut remaining)?,
            5 => skip_bytes_bounded(reader, 4, &mut remaining)?,
            // 组类型（wire 3/4）是 proto2 遗产；prost 生成的消息不会出现，
            // 出现即坏数据（fail-visible，不静默接受）。
            other => {
                return Err(malformed(format!("unsupported wire type {other} in geosite entry")));
            },
        }
    }
    Ok(site)
}

/// 解码一条 Domain（恰好 `len` 字节），返回 `None` 表示不满足 `want` 属性。
///
/// 对应 Go `decodeDomain`：属性 key 逐个比对，全部命中才保留；value 的
/// UTF-8 校验与 Go 一致（无效即错，不静默替换）。
fn decode_domain<R: Read>(
    reader: &mut R,
    len: u64,
    want: &[&str],
) -> Result<Option<Domain>, LoaderError> {
    let mut remaining = len;
    let mut domain_type = 0i32;
    let mut value = String::new();
    let mut keys: Vec<String> = Vec::new();
    while remaining > 0 {
        let tag = decode_varint_bounded(reader, &mut remaining)?;
        let field = tag >> 3;
        match (tag & 7) as u8 {
            0 => {
                let v = decode_varint_bounded(reader, &mut remaining)?;
                if field == 1 {
                    domain_type = v as i32;
                }
            },
            2 => {
                let n = decode_varint_bounded(reader, &mut remaining)?;
                match field {
                    2 => {
                        let bytes = read_bytes_bounded(reader, n, &mut remaining)?;
                        value = utf8_field(bytes)?;
                    },
                    3 => {
                        if n > remaining {
                            return Err(malformed("geosite attribute field exceeds domain"));
                        }
                        remaining -= n;
                        if let Some(key) = decode_attribute_key(reader, n)? {
                            keys.push(key);
                        }
                    },
                    _ => skip_bytes_bounded(reader, n, &mut remaining)?,
                }
            },
            1 => skip_bytes_bounded(reader, 8, &mut remaining)?,
            5 => skip_bytes_bounded(reader, 4, &mut remaining)?,
            other => {
                return Err(malformed(format!("unsupported wire type {other} in geosite domain")));
            },
        }
    }
    if !want.iter().all(|w| keys.iter().any(|k| k == w)) {
        return Ok(None);
    }
    Ok(Some(Domain { r#type: domain_type, value, attribute: Vec::new() }))
}

/// 读取一条 Domain.Attribute 的 key（`len` 字节的子消息）。
fn decode_attribute_key<R: Read>(reader: &mut R, len: u64) -> Result<Option<String>, LoaderError> {
    let mut remaining = len;
    let mut key = None;
    while remaining > 0 {
        let tag = decode_varint_bounded(reader, &mut remaining)?;
        let field = tag >> 3;
        match (tag & 7) as u8 {
            0 => {
                let _ = decode_varint_bounded(reader, &mut remaining)?;
            },
            2 => {
                let n = decode_varint_bounded(reader, &mut remaining)?;
                let bytes = read_bytes_bounded(reader, n, &mut remaining)?;
                if field == 1 {
                    key = Some(utf8_field(bytes)?);
                }
            },
            1 => skip_bytes_bounded(reader, 8, &mut remaining)?,
            5 => skip_bytes_bounded(reader, 4, &mut remaining)?,
            other => {
                return Err(malformed(format!(
                    "unsupported wire type {other} in geosite attribute"
                )));
            },
        }
    }
    Ok(key)
}

fn malformed(reason: impl Into<String>) -> LoaderError {
    LoaderError::Malformed { reason: reason.into() }
}

/// 读 varint 并从当前消息的剩余字节里记账；截断按 Malformed（Go 的
/// `io.ErrUnexpectedEOF` 等价，不是 NotFound）。
fn decode_varint_bounded<R: Read>(reader: &mut R, remaining: &mut u64) -> Result<u64, LoaderError> {
    let (value, used) = decode_varint(reader).map_err(|e| match e {
        LoaderError::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            malformed("unexpected EOF in geosite entry")
        },
        other => other,
    })?;
    if used as u64 > *remaining {
        return Err(malformed("geosite field length exceeds entry"));
    }
    *remaining -= used as u64;
    Ok(value)
}

fn read_bytes_bounded<R: Read>(
    reader: &mut R,
    len: u64,
    remaining: &mut u64,
) -> Result<Vec<u8>, LoaderError> {
    if len > *remaining {
        return Err(malformed("geosite field length exceeds entry"));
    }
    let len =
        usize::try_from(len).map_err(|_| malformed("geosite field length overflows usize"))?;
    let mut buf = vec![0u8; len];
    // 字段预算已核对，这里 EOF 只可能是 reader 物理短读（如 seek(End) 之后文件被
    // 截短）：按截断报 Malformed，不泄漏为 Io（GH #429 截断语义）。
    reader.read_exact(&mut buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            malformed("geosite entry truncated")
        } else {
            LoaderError::Io(e)
        }
    })?;
    *remaining -= len as u64;
    Ok(buf)
}

fn skip_bytes_bounded<R: Read>(
    reader: &mut R,
    len: u64,
    remaining: &mut u64,
) -> Result<(), LoaderError> {
    if len > *remaining {
        return Err(malformed("geosite field length exceeds entry"));
    }
    let copied = io::copy(&mut (&mut *reader).take(len), &mut io::sink())?;
    if copied != len {
        return Err(malformed("geosite entry truncated"));
    }
    *remaining -= len;
    Ok(())
}

/// Go `errInvalidUTF8`：字符串字段必须是合法 UTF-8（不静默替换）。
fn utf8_field(bytes: Vec<u8>) -> Result<String, LoaderError> {
    String::from_utf8(bytes).map_err(|_| malformed("string field contains invalid UTF-8"))
}

/// 从内存中的 protobuf 字节查找并解码 GeoIP。
///
/// 不需要文件系统，直接在内存中操作。
pub fn find_geo_ip(data: &[u8], code: &str) -> Result<GeoIp, LoaderError> {
    let mut cursor = io::Cursor::new(data);
    let bytes = find(&mut cursor, code, true)?;
    let geo_ip = prost::Message::decode(bytes.as_slice())?;
    Ok(geo_ip)
}

/// 从内存中的 protobuf 字节查找并解码 GeoSite。
pub fn find_geo_site(data: &[u8], code: &str) -> Result<GeoSite, LoaderError> {
    let mut cursor = io::Cursor::new(data);
    let bytes = find(&mut cursor, code, true)?;
    let geo_site = prost::Message::decode(bytes.as_slice())?;
    Ok(geo_site)
}

/// 从内存中的 protobuf 字节检查代码是否存在。
pub fn check_code(data: &[u8], code: &str) -> Result<bool, LoaderError> {
    let mut cursor = io::Cursor::new(data);
    match find(&mut cursor, code, false) {
        Ok(_) => Ok(true),
        Err(LoaderError::NotFound { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        geosite::DomainAttribute,
        pb::{Cidr, GeoIpList, GeoSiteList},
    };

    // ── varint 编解码测试 ────────────────────────────────────

    #[test]
    fn decode_varint_single_byte() {
        let data = [0x01];
        let mut cursor = io::Cursor::new(&data[..]);
        let (val, used) = decode_varint(&mut cursor).unwrap();
        assert_eq!((val, used), (1, 1));
    }

    #[test]
    fn decode_varint_multi_byte() {
        // 150 = 0x96 = 10010110
        // 编码为: 10010110 00000001 = 0x96 0x01
        let data = [0x96, 0x01];
        let mut cursor = io::Cursor::new(&data[..]);
        let (val, used) = decode_varint(&mut cursor).unwrap();
        assert_eq!((val, used), (150, 2));
    }

    #[test]
    fn decode_varint_max_u64() {
        // u64::MAX = 0xFFFFFFFFFFFFFFFF
        // 编码: 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0x01
        let data = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut cursor = io::Cursor::new(&data[..]);
        let (val, used) = decode_varint(&mut cursor).unwrap();
        assert_eq!((val, used), (u64::MAX, 10));
    }

    /// GH #421：第十字节只允许 0x00/0x01；更大载荷或续位都必须判溢出，
    /// 不得静默截断成更小的长度。
    #[test]
    fn decode_varint_rejects_tenth_byte_overflow() {
        for tenth in [0x02u8, 0x7f, 0x80, 0x81, 0xff] {
            let mut data = [0xffu8; 10];
            data[9] = tenth;
            let mut cursor = io::Cursor::new(&data[..]);
            assert!(
                matches!(decode_varint(&mut cursor), Err(LoaderError::VarintOverflow)),
                "tenth byte 0x{tenth:02x} must overflow"
            );
        }
        // 合法 9 字节全续位 + 第十字节 0x00 仍是合法值（高 7 位为 1 的 63 位）。
        let mut data = [0xffu8; 10];
        data[9] = 0x00;
        let mut cursor = io::Cursor::new(&data[..]);
        assert_eq!(decode_varint(&mut cursor).unwrap(), ((1u64 << 63) - 1, 10));
        // 十一字节续位编码：第十字节 0x80 已溢出，不再接受续读。
        let mut cursor = io::Cursor::new(&[0x80u8; 11][..]);
        assert!(matches!(decode_varint(&mut cursor), Err(LoaderError::VarintOverflow)));
    }

    // ── find() 测试 ─────────────────────────────────────────

    #[test]
    fn find_geo_ip_in_list() {
        let geo_ip = GeoIp::new("CN")
            .with_cidr(Cidr::new(vec![10, 0, 0, 0], 8))
            .with_cidr(Cidr::new(vec![192, 168, 0, 0], 16));
        let list = GeoIpList::new()
            .with_entry(geo_ip)
            .with_entry(GeoIp::new("US").with_cidr(Cidr::new(vec![172, 16, 0, 0], 12)));

        let data = prost::Message::encode_to_vec(&list);
        let result = find_geo_ip(&data, "CN").unwrap();
        assert_eq!(result.code, "CN");
        assert_eq!(result.cidr.len(), 2);
    }

    #[test]
    fn find_geo_site_in_list() {
        let geo_site = GeoSite::new("CN")
            .with_domain(Domain::full("baidu.com"))
            .with_domain(Domain::domain("qq"));
        let list = GeoSiteList::new()
            .with_entry(geo_site)
            .with_entry(GeoSite::new("US").with_domain(Domain::full("google.com")));

        let data = prost::Message::encode_to_vec(&list);
        let result = find_geo_site(&data, "US").unwrap();
        assert_eq!(result.code, "US");
        assert_eq!(result.domain.len(), 1);
    }

    #[test]
    fn find_code_not_found() {
        let list = GeoIpList::new().with_entry(GeoIp::new("CN"));

        let data = prost::Message::encode_to_vec(&list);
        let result = check_code(&data, "JP");
        assert!(!result.unwrap());
    }

    #[test]
    fn check_code_exists() {
        let list = GeoIpList::new().with_entry(GeoIp::new("CN"));

        let data = prost::Message::encode_to_vec(&list);
        let result = check_code(&data, "CN");
        assert!(result.unwrap());
    }

    // ── GH #420：seek 谓词 / 长度校验与 Go 对齐 ──────────────

    /// 外层 entry tag 不是 0x0a：payload 恰好以 `0x0a <len> CODE` 开头也不得匹配。
    #[test]
    fn unknown_outer_field_with_code_prefix_does_not_match() {
        let data = [0x12, 0x04, 0x0a, 0x02, b'C', b'N'];
        assert!(!check_code(&data, "CN").unwrap());
        assert!(matches!(find_geo_ip(&data, "CN"), Err(LoaderError::NotFound { .. })));
    }

    /// 内层 code 字段 tag 不是 0x0a：长度与值都对得上也不得匹配。
    #[test]
    fn inner_code_tag_must_be_0x0a() {
        let data = [0x0a, 0x04, 0x12, 0x02, b'C', b'N'];
        assert!(!check_code(&data, "CN").unwrap());
    }

    /// 外层与内层 tag 都为 0x0a：照常命中，read_body 返回内层码流。
    #[test]
    fn exact_outer_and_inner_tags_match() {
        let data = [0x0a, 0x04, 0x0a, 0x02, b'C', b'N'];
        let ip = find_geo_ip(&data, "CN").unwrap();
        assert_eq!(ip.code, "CN");
        let mut cursor = io::Cursor::new(&data[..]);
        assert_eq!(find(&mut cursor, "CN", false).unwrap(), Vec::<u8>::new());
    }

    /// 长度 0 / 超出剩余文件 / 截断 → Malformed（fail-visible，不是 NotFound）。
    #[test]
    fn invalid_body_lengths_are_malformed_not_not_found() {
        let cases: [&[u8]; 3] = [
            &[0x0a, 0x00],             // body 长度为零
            &[0x0a, 0x05, 0x0a],       // 声明 5 字节，剩余不足
            &[0x0a, 0x04, 0x0a, 0x02], // body 被截断
        ];
        for data in cases {
            let err = find_geo_ip(data, "CN").unwrap_err();
            assert!(matches!(err, LoaderError::Malformed { .. }), "{data:?} → {err:?}");
            let err = check_code(data, "CN").unwrap_err();
            assert!(matches!(err, LoaderError::Malformed { .. }), "{data:?} → {err:?}");
        }
    }

    /// 跳过合法但不匹配的记录（含 body 短于 code 前缀的条目）后仍能命中目标。
    #[test]
    fn skips_nonmatching_records_then_matches() {
        let mut data = vec![0x0a, 0x02, 0x0a, 0x00]; // code 为空：body 短于目标前缀
        data.extend_from_slice(&[0x0a, 0x04, 0x0a, 0x02, b'U', b'S']);
        data.extend_from_slice(&[0x0a, 0x04, 0x0a, 0x02, b'C', b'N']);
        let ip = find_geo_ip(&data, "CN").unwrap();
        assert_eq!(ip.code, "CN");
        assert!(!check_code(&data, "XX").unwrap());
    }

    // ── AttributeMatcher 测试 ────────────────────────────────

    #[test]
    fn has_attr_matcher() {
        let domain = Domain::full("example.com")
            .with_attribute(DomainAttribute::bool_attr("tls", true))
            .with_attribute(DomainAttribute::int_attr("port", 443));

        let matcher = HasAttrMatcher::new("tls");
        assert!(matcher.match_domain(&domain));

        let matcher2 = HasAttrMatcher::new("http");
        assert!(!matcher2.match_domain(&domain));
    }

    #[test]
    fn all_attrs_matcher() {
        let domain = Domain::full("example.com")
            .with_attribute(DomainAttribute::bool_attr("tls", true))
            .with_attribute(DomainAttribute::int_attr("port", 443));

        // "@tls@port" - 两个属性都有
        let matcher = AllAttrsMatcher::new("@tls@port");
        assert!(matcher.match_domain(&domain));

        // "@tls@http" - 缺少 http
        let matcher2 = AllAttrsMatcher::new("@tls@http");
        assert!(!matcher2.match_domain(&domain));

        // 空字符串 - 匹配所有
        let matcher3 = AllAttrsMatcher::new("");
        assert!(matcher3.match_domain(&domain));
    }

    // ── encode_varint 测试 ───────────────────────────────────

    #[test]
    fn encode_varint_small() {
        let mut buf = Vec::new();
        encode_varint(1, &mut buf);
        assert_eq!(buf, vec![0x01]);
    }

    #[test]
    fn encode_varint_150() {
        let mut buf = Vec::new();
        encode_varint(150, &mut buf);
        assert_eq!(buf, vec![0x96, 0x01]);
    }

    // ── GH #429：GeoSite 流式解码 / 属性过滤 ────────────────

    /// 计数读取器：证明不相关条目被 `seek` 跳过而不是读进内存。
    struct CountingCursor {
        inner: io::Cursor<Vec<u8>>,
        bytes_read: usize,
    }

    impl CountingCursor {
        fn new(data: Vec<u8>) -> Self {
            Self { inner: io::Cursor::new(data), bytes_read: 0 }
        }
    }

    impl Read for CountingCursor {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read += n;
            Ok(n)
        }
    }

    impl Seek for CountingCursor {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    fn attr_domain(value: &str, attrs: &[&str]) -> Domain {
        let mut d = Domain::full(value);
        for key in attrs {
            d = d.with_attribute(DomainAttribute::bool_attr(key, true));
        }
        d
    }

    /// 属性在解码每个 Domain 时过滤：只保留全部属性命中的域名，顺序不变，
    /// 且返回的 Domain 不携带 Attribute（Go `loadSite(fn)` 同可见面）。
    #[test]
    fn stream_site_filters_domains_during_decode() {
        let mut site = GeoSite::new("CN");
        site.domain.push(attr_domain("keep-one.com", &["tls", "port"]));
        site.domain.push(attr_domain("drop-tls-only.com", &["tls"]));
        site.domain.push(Domain::full("drop-no-attr.com"));
        site.domain.push(attr_domain("keep-two.com", &["tls", "port"]));
        let data = prost::Message::encode_to_vec(
            &GeoSiteList::new()
                .with_entry(GeoSite::new("US").with_domain(Domain::full("us.com")))
                .with_entry(site),
        );

        let mut cursor = io::Cursor::new(data.as_slice());
        let got = find_geo_site_stream(&mut cursor, "CN", "tls@port").unwrap();
        assert_eq!(got.code, "CN");
        let values: Vec<&str> = got.domain.iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, vec!["keep-one.com", "keep-two.com"]);
        assert!(
            got.domain.iter().all(|d| d.attribute.is_empty()),
            "Go loadSite(fn) 只暴露 type/value，不保留 Attribute"
        );
    }

    /// 空 attrs = 保留全部域名（流式路径仍不物化整条 entry）。
    #[test]
    fn stream_site_without_attrs_keeps_every_domain_in_order() {
        let mut site = GeoSite::new("CN");
        for value in ["a.com", "b.com", "c.com"] {
            site.domain.push(attr_domain(value, &["tls"]));
        }
        let data = prost::Message::encode_to_vec(&GeoSiteList::new().with_entry(site));

        let mut cursor = io::Cursor::new(data.as_slice());
        let got = find_geo_site_stream(&mut cursor, "CN", "").unwrap();
        let values: Vec<&str> = got.domain.iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, vec!["a.com", "b.com", "c.com"]);
    }

    /// 大体积不相关条目被 `seek` 跳过：读取量只与目标条目相关，与文件大小无关。
    #[test]
    fn stream_site_seeks_over_large_unrelated_entries() {
        let filler = "a".repeat(1 << 20);
        let data = prost::Message::encode_to_vec(
            &GeoSiteList::new()
                .with_entry(GeoSite::new("XX").with_domain(Domain::full(&filler)))
                .with_entry(GeoSite::new("CN").with_domain(Domain::full("cn.com"))),
        );
        assert!(data.len() > 1 << 20);
        let mut cursor = CountingCursor::new(data);
        let got = find_geo_site_stream(&mut cursor, "CN", "").unwrap();
        assert_eq!(got.domain.len(), 1);
        assert!(
            cursor.bytes_read < 4096,
            "unrelated 1 MiB entry must be seeked over, read {} bytes",
            cursor.bytes_read
        );
    }

    /// 截断 / 坏 varint：fail-visible（Malformed），不静默返回空 GeoSite。
    ///
    /// fixture 必须带 `code="CN"` 前缀，`seek` 才会选中这条 entry——否则返回
    /// `NotFound` 是正确行为（entry 里没有 CN），测不到解码器。
    #[test]
    fn stream_site_rejects_truncated_entry() {
        // body = code "CN" + domain 字段声明 6 字节，entry 内只剩 4 字节：
        // 外层长度自洽（seek 放行），截断只能由解码器按字段预算识别。
        let data = [0x0a, 0x0a, 0x0a, 0x02, b'C', b'N', 0x12, 0x06, 0x0a, 0x03, b'a', b'b'];
        let mut cursor = io::Cursor::new(&data[..]);
        let err = find_geo_site_stream(&mut cursor, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "unexpected: {err:?}");

        // body 内 varint 被截断：code 前缀命中后，0x80 后没有后续字节。
        let data = [0x0a, 0x06, 0x0a, 0x02, b'C', b'N', 0x08, 0x80];
        let mut cursor = io::Cursor::new(&data[..]);
        let err = find_geo_site_stream(&mut cursor, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "unexpected: {err:?}");

        // 对照（CI 首版 fixture 的形态）：entry 的 body 以 domain 字段开头、没有
        // code="CN" 前缀 ⇒ 它不是 CN 条目，`seek` 报 NotFound 是正确行为，且与
        // 平台/read 分片无关。断言它不是为了放宽，而是把「为什么必须带 code 前缀」
        // 钉在测试里。
        let data = [0x0a, 0x06, 0x12, 0x05, 0x0a, 0x03, b'a', b'b'];
        let err = find_geo_site_stream(&mut io::Cursor::new(&data[..]), "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::NotFound { .. }), "no code prefix: {err:?}");
    }

    /// 每次最多交付 1 字节的 `Read + Seek`：解码器不得依赖「一次 read 读满」。
    struct OneByteAtATime<'a> {
        data: &'a [u8],
        pos: u64,
    }

    impl Read for OneByteAtATime<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.pos >= self.data.len() as u64 {
                return Ok(0);
            }
            buf[0] = self.data[self.pos as usize];
            self.pos += 1;
            Ok(1)
        }
    }

    impl Seek for OneByteAtATime<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let len = self.data.len() as u64;
            self.pos = match pos {
                SeekFrom::Start(n) => n,
                SeekFrom::Current(n) => (self.pos as i64 + n) as u64,
                SeekFrom::End(n) => (len as i64 + n) as u64,
            };
            Ok(self.pos)
        }
    }

    /// 合法单条目 dat：code "CN" + 1 个 domain（type=1，value="abc"）。
    fn valid_site_dat() -> Vec<u8> {
        let body = [0x0a, 0x02, b'C', b'N', 0x12, 0x07, 0x08, 0x01, 0x12, 0x03, b'a', b'b', b'c'];
        let mut dat = vec![0x0a, body.len() as u8];
        dat.extend_from_slice(&body);
        dat
    }

    /// 截断识别与 read 分片无关：逐字节 reader 下，除了「0 字节 = 列表为空 ⇒
    /// NotFound」，每一个截断点都报 `Malformed`，不会落成 NotFound；完整 fixture
    /// 必须是 `Ok` 且解码正确。
    #[test]
    fn stream_site_truncation_is_independent_of_read_chunking() {
        let dat = valid_site_dat();
        for cut in 0..dat.len() {
            let mut reader = OneByteAtATime { data: &dat[..cut], pos: 0 };
            let err = find_geo_site_stream(&mut reader, "CN", "").expect_err("truncated must err");
            if cut == 0 {
                assert!(matches!(err, LoaderError::NotFound { .. }), "cut 0: {err:?}");
            } else {
                assert!(
                    matches!(err, LoaderError::Malformed { .. }),
                    "cut {cut}: truncation must be Malformed, got {err:?}"
                );
            }
        }

        let mut reader = OneByteAtATime { data: &dat, pos: 0 };
        let site =
            find_geo_site_stream(&mut reader, "CN", "").expect("complete fixture must decode");
        assert_eq!(site.code, "CN");
        assert_eq!(site.domain.len(), 1);
        assert_eq!((site.domain[0].r#type, site.domain[0].value.as_str()), (1, "abc"));
    }

    /// 三个具名截断点，且都发生在**另一条完整 entry 之后**（证明条目边界之后的
    /// 截断不会被当成「列表正常结束」）：
    /// - 切断外层长度 varint（CN 只剩 tag）；
    /// - 切断 domain payload；
    /// - 截断点在 CN 条目边界之后（CN 完整，尾随半条 entry）⇒ 对照必须 `Ok`。
    #[test]
    fn stream_site_truncation_points_after_an_entry_boundary() {
        let us = [0x0a, 0x04, 0x0a, 0x02, b'U', b'S'];
        let cn = valid_site_dat();
        let mut dat = us.to_vec();
        dat.extend_from_slice(&cn);
        let cn_at = us.len();

        // ① CN 只剩外层 tag：长度 varint 被切断。
        let mut reader = OneByteAtATime { data: &dat[..cn_at + 1], pos: 0 };
        let err = find_geo_site_stream(&mut reader, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "varint cut: {err:?}");

        // ② 切在 domain value payload 中间。
        let mut reader = OneByteAtATime { data: &dat[..dat.len() - 2], pos: 0 };
        let err = find_geo_site_stream(&mut reader, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "payload cut: {err:?}");

        // ③ 截断点在 CN 条目边界之后：CN 自身完整，尾随半条 entry 不影响它。
        dat.extend_from_slice(&[0x0a, 0x05, 0x0a]);
        let mut reader = OneByteAtATime { data: &dat, pos: 0 };
        let site = find_geo_site_stream(&mut reader, "CN", "").expect("CN entry is complete");
        assert_eq!(site.code, "CN");
        assert_eq!(site.domain.len(), 1);
        assert_eq!(site.domain[0].value, "abc");
    }

    /// `seek(End)` 报告的长度大于实际可读字节（取长之后文件被截短）。
    struct OversizedReader<'a> {
        data: &'a [u8],
        declared_len: u64,
        pos: u64,
    }

    impl Read for OversizedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let offset = self.pos as usize;
            if buf.is_empty() || offset >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - offset);
            buf[..n].copy_from_slice(&self.data[offset..offset + n]);
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Seek for OversizedReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.pos = match pos {
                SeekFrom::Start(n) => n,
                SeekFrom::Current(n) => (self.pos as i64 + n) as u64,
                SeekFrom::End(n) => (self.declared_len as i64 + n) as u64,
            };
            Ok(self.pos)
        }
    }

    /// 字段预算（声明长度 > entry 内剩余字节）与 EOF（reader 物理短读）都报
    /// `Malformed`，不泄漏为 `Io`、更不泄漏为 `NotFound`。
    #[test]
    fn stream_site_truncated_field_budget_and_eof_are_malformed() {
        // 预算判定：声明 6 字节、entry 内只剩 4 字节。
        let over_declared =
            [0x0a, 0x0a, 0x0a, 0x02, b'C', b'N', 0x12, 0x06, 0x0a, 0x03, b'a', b'b'];
        let mut reader = OneByteAtATime { data: &over_declared, pos: 0 };
        let err = find_geo_site_stream(&mut reader, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "budget: {err:?}");

        // EOF 判定：各层长度声明自洽（按 declared_len 校验通过），但 value payload
        // 物理缺失（"abc" 只剩 "a"）。
        let whole = valid_site_dat();
        let mut reader = OversizedReader {
            data: &whole[..whole.len() - 2],
            declared_len: whole.len() as u64,
            pos: 0,
        };
        let err = find_geo_site_stream(&mut reader, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "eof: {err:?}");
    }

    /// 无效 UTF-8 的 value 与 Go `errInvalidUTF8` 同口径报错。
    #[test]
    fn stream_site_rejects_invalid_utf8_value() {
        // body: code="CN"，domain{type=1, value=[0xff]}
        let body = [0x0a, 0x02, b'C', b'N', 0x12, 0x05, 0x08, 0x01, 0x12, 0x01, 0xff];
        let mut dat = vec![0x0a, body.len() as u8];
        dat.extend_from_slice(&body);
        let mut cursor = io::Cursor::new(&dat[..]);
        let err = find_geo_site_stream(&mut cursor, "CN", "").unwrap_err();
        assert!(matches!(err, LoaderError::Malformed { .. }), "unexpected: {err:?}");
    }
}
