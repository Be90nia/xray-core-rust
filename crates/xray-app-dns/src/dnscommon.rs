//! DNS 通用功能：FQDN 规范化、IP 记录、缓存辅助。
//!
//! 对应 Go `app/dns/dnscommon.go`。
//!
//! **跳过范围**（IO 边界，依赖 DNS 协议层）：
//! - `genEDNS0Options`、`buildReqMsgs`：依赖 Go `golang.org/x/net/dns/dnsmessage` 的
//!   `Message`/`Question`/`OPTResource`/`Header`/`Resource`。Rust 生态等价品
//!   （`hickory-proto`）引入后可实现；此处保留 `DnsMessage` 类型别名与占位 trait，
//!   保证调用方签名稳定。

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use crate::{config::IpOption, error::DnsError};

/// DNS 标准返回码。对应 Go `dnsmessage.RCode`（u16 宽度足以覆盖实际值）。
pub type RCode = u16;

pub mod rcode {
    //! 常用 DNS RCode 常量。对应 Go `dnsmessage.RCode*`。
    use super::RCode;
    pub const NO_ERROR: RCode = 0;
    pub const FORM_ERR: RCode = 1;
    pub const SERV_FAIL: RCode = 2;
    pub const NX_DOMAIN: RCode = 3;
    pub const NOT_IMPL: RCode = 4;
    pub const REFUSED: RCode = 5;
}

/// DNS 请求 ID 生成器。对应 Go `reqIDGen func() uint16`。
pub trait ReqIdGen: Send + Sync {
    /// 返回下一个 16-bit DNS 请求 ID。
    fn next_id(&self) -> u16;
}

/// DNS 原始报文抽象。对应 Go `*dnsmessage.Message`。
///
/// 真正的 DNS 报文构造/解析引入 `hickory-proto` 或自研后实现。
pub trait DnsMessage: Send + Sync {
    /// 报文 ID。
    fn id(&self) -> u16;
    /// 序列化为 wire format 字节。
    fn to_wire(&self) -> Vec<u8>;
}

/// FQDN 规范化：确保以 `.` 结尾。
///
/// 对应 Go `app/dns/dnscommon.go::Fqdn`。
#[must_use]
pub fn fqdn(domain: &str) -> String {
    if domain.ends_with('.') { domain.to_string() } else { format!("{domain}.") }
}

/// 可缓存的 IP 记录。对应 Go `IPRecord`。
#[derive(Debug, Clone)]
pub struct IpRecord {
    /// 请求 ID（用于匹配响应）。
    pub req_id: u16,
    /// 解析得到的 IP 列表（可能为空）。
    pub ips: Vec<IpAddr>,
    /// 过期时间。
    pub expire: Instant,
    /// DNS RCode。
    pub rcode: RCode,
}

impl IpRecord {
    /// 按过期时间与 RCode 取出可用 IP 列表。
    ///
    /// 对应 Go `(*IPRecord).getIPs()`。返回 `(ips, ttl_seconds, result)`：
    /// - 记录过期：`(空, ttl=0, RecordNotFound)`
    /// - RCode 非 0：`(空, ttl, from_rcode(rcode))`
    /// - IP 为空：`(空, ttl, EmptyResponse)`
    /// - 正常：`(ips, ttl, Ok(ips))`
    pub fn get_ips(&self, now: Instant) -> Result<(Vec<IpAddr>, i32), DnsError> {
        let ttl = self.ttl_seconds(now);
        if ttl <= 0 {
            return Err(DnsError::RecordNotFound);
        }
        if self.rcode != rcode::NO_ERROR {
            return Err(DnsError::from_rcode(self.rcode));
        }
        if self.ips.is_empty() {
            return Err(DnsError::EmptyResponse);
        }
        Ok((self.ips.clone(), ttl))
    }

    /// 剩余 TTL（秒，向上取整）。对应 Go `int32(math.Ceil(untilExpire.Seconds()))`。
    #[must_use]
    pub fn ttl_seconds(&self, now: Instant) -> i32 {
        match self.expire.checked_duration_since(now) {
            Some(d) => i32::try_from((d.as_secs_f64().ceil()) as i64).unwrap_or(0),
            None => 0,
        }
    }

    /// 是否已过期。
    #[must_use]
    pub fn is_expired(&self, now: Instant) -> bool {
        self.expire <= now
    }
}

/// 构造带 TTL 的 `IpRecord`。
#[must_use]
pub fn ip_record(
    req_id: u16,
    ips: Vec<IpAddr>,
    ttl: Duration,
    rcode: RCode,
    now: Instant,
) -> IpRecord {
    IpRecord { req_id, ips, expire: now + ttl, rcode }
}

/// 同时缓存 A/AAAA 记录。对应 Go `record` struct。
#[derive(Debug, Clone, Default)]
pub struct Record {
    /// IPv4 (A) 记录。
    pub a: Option<IpRecord>,
    /// IPv6 (AAAA) 记录。
    pub aaaa: Option<IpRecord>,
}

impl Record {
    /// 是否两条记录都已过期。
    #[must_use]
    pub fn is_empty_or_expired(&self, now: Instant) -> bool {
        let a_expired = self.a.as_ref().is_none_or(|r| r.is_expired(now));
        let aaaa_expired = self.aaaa.as_ref().is_none_or(|r| r.is_expired(now));
        a_expired && aaaa_expired
    }
}

/// 记录的单家族展开。对应 Go `(*IPRecord).getIPs()`（dnscommon.go:56-75）：
/// `rec == None` → `(空, 0, RecordNotFound)`；rcode 错误/空 IP 各给对应错误。
/// 差异：**过期不坍缩为 RecordNotFound**——返回负 ttl（Go serveStale 依赖
/// `serveExpiredTTL < ttl` 的负值比较）；`IpRecord::get_ips` 保持旧语义
/// 供既有测试锚定。
fn record_ips(rec: Option<&IpRecord>, now: Instant) -> (Vec<IpAddr>, i32, Option<DnsError>) {
    let Some(r) = rec else {
        return (Vec::new(), 0, Some(DnsError::RecordNotFound));
    };
    let ttl = raw_ttl_seconds(r.expire, now);
    let err = if r.rcode != rcode::NO_ERROR {
        Some(DnsError::from_rcode(r.rcode))
    } else if r.ips.is_empty() {
        Some(DnsError::EmptyResponse)
    } else {
        None
    };
    (r.ips.clone(), ttl, err)
}

/// 真实剩余 TTL（秒，向上取整，过期时为负）。
#[must_use]
pub fn raw_ttl_seconds(expire: Instant, now: Instant) -> i32 {
    match expire.checked_duration_since(now) {
        Some(d) => d.as_secs_f64().ceil() as i32,
        None => {
            let overdue = now - expire;
            -(overdue.as_secs_f64().ceil() as i32)
        },
    }
}

/// 合并 A/AAAA 记录的 IP 列表。对应 Go `app/dns/dnscommon.go::merge`。
///
/// 返回 `(ips, ttl, err)` 三元组（Go 同形态）：**错误带 ttl**——负缓存
/// （rcode=3 / 空答案）命中时 ttl>0，query_ip 层据此 TTL 内直接返回、不打
/// 上游（Go nameserver_cached.go:27-32 cache HIT 分支）；双家族失败时
/// 失败家族的 ttl 同样参与 min；同类错误返回该错误，异类聚合成一条
/// （Go `errors.Combine`）。
#[must_use]
pub fn merge_records(
    option: IpOption,
    rec4: Option<&IpRecord>,
    rec6: Option<&IpRecord>,
    now: Instant,
) -> (Vec<IpAddr>, i32, Option<DnsError>) {
    const DEFAULT_TTL: i32 = 600;
    let merge_req = option.ipv4_enable && option.ipv6_enable;

    let mut all_ips: Vec<IpAddr> = Vec::new();
    let mut r_ttl: i32 = DEFAULT_TTL;
    let mut errs: Vec<DnsError> = Vec::new();

    for (enabled, rec) in [(option.ipv4_enable, rec4), (option.ipv6_enable, rec6)] {
        if !enabled {
            continue;
        }
        let (ips, ttl, err) = record_ips(rec, now);
        // Go merge：单家族查询或 RecordNotFound → 立即返回（带 ttl）。
        if !merge_req || matches!(err, Some(DnsError::RecordNotFound)) {
            return (ips, ttl, err);
        }
        // 失败家族的 ttl 同样参与 min（Go 无条件执行）。
        if ttl < r_ttl {
            r_ttl = ttl;
        }
        if let Some(e) = err {
            errs.push(e);
        }
        if !ips.is_empty() {
            all_ips.extend(ips);
        }
    }

    if !all_ips.is_empty() {
        return (all_ips, r_ttl, None);
    }
    match errs.len() {
        0 => (Vec::new(), r_ttl, None),
        // Go：双家族同类失败 → 返回该错误（errors.Is 相等）。
        // GH #290：相等判定必须感知载荷——`RCodeError(3)` ≠ `RCodeError(2)`
        // （Go `features/dns.RCodeError` 是 uint16 值类型，== 按值比较）。
        _ if errs.iter().skip(1).all(|e| errors_equivalent(e, &errs[0])) => {
            (Vec::new(), r_ttl, errs.into_iter().next())
        },
        // 异类 → 聚合（Go errors.Combine；SystemResolve 承载聚合报文，
        // 与 server.rs merge_query_errors 同款）。
        _ => {
            let combined = errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
            (Vec::new(), r_ttl, Some(DnsError::SystemResolve(combined)))
        },
    }
}

/// 错误等价判定（Go `errors.Is` 的等价面）：数值载荷变体按载荷比较，
/// 其余变体维持 discriminant 同类判定（字符串载荷在 Go 是 `errors.New`
/// 指针身份，跨次构造恒不等——Rust 侧无指针身份可依，保留同类折叠）。
fn errors_equivalent(a: &DnsError, b: &DnsError) -> bool {
    match (a, b) {
        (DnsError::RCodeError(x), DnsError::RCodeError(y)) => x == y,
        (DnsError::InvalidQueryStrategy(x), DnsError::InvalidQueryStrategy(y)) => x == y,
        (DnsError::InvalidClientIpLength(x), DnsError::InvalidClientIpLength(y)) => x == y,
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

// ---- DNS wire format helpers（hickory-proto 后端）----
//
// 提供 build_dns_query / parse_dns_response / AtomicReqIdGen，供 udp/tcp nameserver
// 直接调用。避免在多个 nameserver 文件里重复实现。

use std::sync::atomic::{AtomicU16, Ordering};

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};

/// 将 ResponseCode 转为项目 RCode (u16)。
///
/// hickory ResponseCode 是 enum，high/low 分别是 8-bit。
#[must_use]
pub fn response_code_to_u16(rc: ResponseCode) -> RCode {
    let low = u16::from(rc.low());
    let high = u16::from(rc.high());
    (high << 8) | low
}

/// 构造 DNS 查询 wire bytes。
///
/// 参数：
/// - `fqdn`: 已规范化的全限定域名（不以 `.` 结尾会被自动补上）
/// - `client_ip`: EDNS0 client subnet。空 Vec 表示不加 EDNS0； 长度 4 表示 IPv4 (/24)，长度 16 表示
///   IPv6 (/96)。 对齐 Go `app/dns/dnscommon.go:91` 注释 `// 24 for IPV4, 96 for IPv6` 和
///   `dnscommon.go:94 netmask = 96`：IPv6 默认 /96（v26.6.1 行为）。
///
/// 返回序列化后的 DNS wire bytes。
pub fn build_dns_query(
    fqdn: &str,
    record_type: RecordType,
    req_id: u16,
    client_ip: &[u8],
) -> Result<Vec<u8>, DnsError> {
    build_dns_query_with_padding(fqdn, record_type, req_id, client_ip, 0)
}

/// 构造查询 + EDNS0 OPT（ECS 可选 + PADDING 可选）并序列化。
///
/// 对齐 Go `genEDNS0Options(clientIP, padding)`（app/dns/dnscommon.go:72-124）与其
/// DoH 调用点 `genEDNS0Options(s.clientIP, int(crypto.RandBetween(100, 300)))`
/// （app/dns/nameserver_doh.go:153）：clientIP 空且 padding=0 → 无 OPT；否则 OPT 恒在
/// （DoH padding ≥100 ⇒ client_ip 为空也带 OPT，Go 同）。PADDING option =
/// code 12 + 全零数据（Go `Data: make([]byte, padding)`，dnscommon.go:120-123）。
pub fn build_dns_query_with_padding(
    fqdn: &str,
    record_type: RecordType,
    req_id: u16,
    client_ip: &[u8],
    padding: u32,
) -> Result<Vec<u8>, DnsError> {
    let mut msg = new_query_message(fqdn, record_type, req_id)?;

    let want_ecs = matches!(client_ip.len(), 4 | 16);
    if want_ecs || padding != 0 {
        let mut edns = attach_go_edns0(&mut msg);
        // EDNS0 client subnet（可选）。
        if want_ecs {
            let addr = if client_ip.len() == 4 {
                let mut b = [0u8; 4];
                b.copy_from_slice(client_ip);
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(b))
            } else {
                let mut b = [0u8; 16];
                b.copy_from_slice(client_ip);
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))
            };
            let source_prefix: u8 = if client_ip.len() == 4 { 24 } else { 96 };
            edns.options_mut().insert(EdnsOption::Subnet(ClientSubnet::new(
                addr,
                source_prefix,
                0,
            )));
        }
        // hickory 无 Padding 变体：code 12 走 Unknown，emit 出 code=12+len+data，wire 等价。
        if padding != 0 {
            edns.options_mut().insert(EdnsOption::Unknown(
                u16::from(EdnsCode::Padding),
                vec![0u8; padding as usize],
            ));
        }
        msg.set_edns(edns);
    }

    msg.to_vec().map_err(|e| DnsError::WireFormat(e.to_string()))
}

/// 构造「同一条查询 + EDNS0 OPT（无 option 数据）」的重发报文。
///
/// 对齐 Go `app/dns/nameserver_udp.go:122-129`：TC=1 后复制原查询 → `SetEDNS0(1350,
/// 0xfe00, true)` → `Body = &OPTResource{}`（空 options）→ 换新 req ID。
pub fn build_dns_query_with_opt(
    fqdn: &str,
    record_type: RecordType,
    req_id: u16,
) -> Result<Vec<u8>, DnsError> {
    let mut msg = new_query_message(fqdn, record_type, req_id)?;
    let edns = attach_go_edns0(&mut msg);
    msg.set_edns(edns);
    msg.to_vec().map_err(|e| DnsError::WireFormat(e.to_string()))
}

/// 查询报文骨架（RD=1 + 单个 question）。对应 Go `buildReqMsgs` 的 `Message` 初始化。
fn new_query_message(
    fqdn: &str,
    record_type: RecordType,
    req_id: u16,
) -> Result<Message, DnsError> {
    let name = name_from_fqdn(fqdn)?;
    let mut msg = Message::new(req_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, record_type));
    Ok(msg)
}

/// 挂上 Go 语义的 EDNS0 OPT 头（CLASS=1350 / DO=1 / TTL=0xE0008000），返回可继续填
/// option 的 [`Edns`]（尚未 `set_edns`）。
///
/// 对齐 Go `common.Must(opt.Header.SetEDNS0(1350, 0xfe00, true))`
/// （app/dns/dnscommon.go:72-81 `genEDNS0Options`）。 x/net 的 `uint32(extRCode)>>4<<24` 在
/// 32 位左移丢高位，实际落到 OPT 的 extRCodeHigh 是 0xE0（不是 0xFE0）——实测收包见
/// parity-sweep3-dns §9.2-C。 hickory 的 OPT TTL 高位取自 `metadata.response_code.high()`，
/// 故用 `Unknown(0xE00)` 承载：low 4 位仍为 0，查询头 RCODE 不受影响。
fn attach_go_edns0(msg: &mut Message) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(1350).set_dnssec_ok(true);
    msg.metadata.response_code = ResponseCode::Unknown(0xE00);
    edns
}

/// fqdn → hickory [`Name`]，label 按**原始字节**承载（不做 IDNA / 大小写规范化）。
///
/// Go 把 `domain` 直接交 `dnsmessage.NewName`（`buildReqMsgs`，app/dns/dnscommon.go:131），
/// 全链路无 lowercase——客户端发 `Q01.test` 时上游收到的仍是 `Q01`（D13）。`Name::parse`
/// 走 `LabelEncUtf8`（`to_lowercase` + IDNA），既改写大小写，也会对非 ASCII / 非法 UTF-8
/// label 报错或 punycode 化（D8 上游零收包）。`Label::from_raw_bytes` 原样承载字节。
///
/// 空 label 校验对齐 Go `dnsmessage.Name.pack`（GH #259）：root `.` 是唯一特例；空串、
/// 前导点、内部空 label、重复尾点（`""` / `.a` / `a..b` / `a..`）一律按 `errZeroSegLen`
/// 拒绝——Go `NewName` 返 err，这里返 [`DnsError::WireFormat`]，**不得静默折叠成另一个
/// 查询名**（畸形名被改写会造成日志/缓存键与上游 wire 查询不一致）。label >63 octet、
/// wire 总长 >255 仍由 [`Name::from_labels`] 校验（Go `errSegTooLong`/超长语义）。
///
/// shortcut: label 内嵌 `.` 的转义语法（`\.` / `\DDD`）不解析——Go 的 `NewName`
/// 支持，但语法来源只有配置里的域名；需要时再按 Go 的转义规则预处理。
fn name_from_fqdn(fqdn: &str) -> Result<Name, DnsError> {
    if fqdn.is_empty() {
        return Err(DnsError::WireFormat("zero-length domain name (Go errZeroSegLen)".to_string()));
    }
    // root 名特例（Go `Name.pack` 唯一接受的单点形态；查询 root 即 QNAME=0x00）。
    if fqdn == "." {
        return Ok(Name::root());
    }
    // 合法 FQDN 至多一个尾点（绝对名）；剩余部分禁任何空 label（前导点/内部/重复尾点）。
    let body = fqdn.strip_suffix('.').unwrap_or(fqdn);
    if body.split('.').any(|label| label.is_empty()) {
        return Err(DnsError::WireFormat(format!(
            "empty label in domain name (Go errZeroSegLen): {fqdn:?}"
        )));
    }
    // GH #287：Go 把字符串里的 UTF-8 字节原样写入 wire（dnsmessage.Name.pack），
    // Latin-1 编码会把 U+0080..U+00FF 折成单字节 ⇒ QNAME 与 Go 不同。ASCII 逐字节同形。
    let labels: Vec<Vec<u8>> = body.split('.').map(|label| label.as_bytes().to_vec()).collect();
    Name::from_labels(labels).map_err(|e| DnsError::WireFormat(e.to_string()))
}

/// DNS 响应解析结果。
#[derive(Debug, Clone)]
pub struct ParsedResponse {
    /// 请求 ID（与查询时的 req_id 匹配）。
    pub req_id: u16,
    /// 解析得到的 IP 列表（A 查询返回 IPv4，AAAA 查询返回 IPv6）。
    pub ips: Vec<IpAddr>,
    /// 最小 TTL（秒）。
    pub ttl_secs: u32,
    /// DNS RCode。
    pub rcode: RCode,
    /// Truncated 标志（UDP 包过大需重试 TCP）。
    pub truncated: bool,
}

/// 解析 DNS 响应。
///
/// 参数：
/// - `payload`: wire bytes
/// - `expected_req_id`: 预期请求 ID（不匹配返错）
/// - `expected_type`: A 或 AAAA（仅提取该类型记录）
/// - `now`: 当前时间（计算过期时间）
pub fn parse_dns_response(
    payload: &[u8],
    expected_req_id: u16,
    expected_type: RecordType,
    _now: Instant,
) -> Result<ParsedResponse, DnsError> {
    let msg = Message::from_vec(payload).map_err(|e| DnsError::WireFormat(e.to_string()))?;

    if msg.metadata.id != expected_req_id {
        return Err(DnsError::WireFormat(format!(
            "req_id mismatch: expected {}, got {}",
            expected_req_id, msg.metadata.id
        )));
    }

    let rcode = response_code_to_u16(msg.metadata.response_code);
    let truncated = msg.metadata.truncation;

    // 提取预期类型的 A/AAAA 记录进 IP cache；**所有** answer 的 TTL 都参与
    // Expire 计算（Go dnscommon.go:212-227：先读 AnswerHeader 的 TTL 再 switch
    // 记录类型）。TTL=0 提升 1s（Go dnscommon.go:221-223）。
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for rec in &msg.answers {
        let ttl = if rec.ttl == 0 { 1 } else { rec.ttl };
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        if rec.record_type() != expected_type {
            continue;
        }
        match &rec.data {
            RData::A(a) => {
                ips.push(IpAddr::V4(a.0));
            },
            RData::AAAA(aaaa) => {
                ips.push(IpAddr::V6(aaaa.0));
            },
            _ => continue,
        }
    }

    let ttl_secs = min_ttl.unwrap_or(0);

    Ok(ParsedResponse { req_id: expected_req_id, ips, ttl_secs, rcode, truncated })
}

/// 将 ParsedResponse 转为 IpRecord。
///
/// TTL 兜底对齐 Go dnscommon.go:203-208 defer：无任何有效 TTL（空答案）时
/// Expire = now + DefaultTTL（600s）。TTL=0 已在 parse 阶段提升为 1s。
#[must_use]
pub fn parsed_to_ip_record(parsed: &ParsedResponse, now: Instant) -> IpRecord {
    // Go features/dns DefaultTTL = 600（dns_feature.DefaultTTL）。
    const DEFAULT_TTL_SECS: u32 = 600;
    let ttl_secs = if parsed.ttl_secs > 0 { parsed.ttl_secs } else { DEFAULT_TTL_SECS };
    ip_record(
        parsed.req_id,
        parsed.ips.clone(),
        Duration::from_secs(u64::from(ttl_secs)),
        parsed.rcode,
        now,
    )
}

/// 原子计数请求 ID 生成器。对应 Go `reqIDGen`（基于 atomic counter）。
#[derive(Debug, Default)]
pub struct AtomicReqIdGen {
    counter: AtomicU16,
}

impl AtomicReqIdGen {
    #[must_use]
    pub const fn new() -> Self {
        Self { counter: AtomicU16::new(0) }
    }
}

impl ReqIdGen for AtomicReqIdGen {
    fn next_id(&self) -> u16 {
        // Go `newReqID`：`uint16(atomic.AddUint32(&s.reqID, 1))` 先加后取 → 首包 1
        // （app/dns/nameserver_udp.go:142-143）。`fetch_add` 是先取后加，必须再 +1（D7）。
        self.counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }
}

/// DNS over TCP 帧读写（RFC 1035 §4.2.2：2B 大端长度前缀 + 裸报文）。
///
/// TCP nameserver 与 UDP 的 TCP 兜底共用同一套帧机制；两处历史错误文案不同
/// （`tcp ...` / `tcp fallback ...`），故只把文案差异登记在 [`FrameCtx`](tcp_frame::FrameCtx)，
/// 机制与文案都不再各写一份。
pub mod tcp_frame {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use xray_frame::deadline::BudgetDeadline;

    use crate::error::DnsError;

    /// 单条应答长度上限（2B 长度前缀的最大值）。
    pub const RECV_MAX: usize = 65535;

    /// 调用点（决定错误文案；两处文案逐字保留）。
    #[derive(Clone, Copy)]
    pub enum FrameCtx {
        /// TCP nameserver：`tcp write len timeout` / `tcp read payload timeout` / `invalid tcp
        /// response length`。
        Tcp,
        /// UDP 的 TCP 兜底：`tcp fallback ...` / `tcp fallback invalid response length`。
        UdpFallback,
    }

    impl FrameCtx {
        fn prefix(self) -> &'static str {
            match self {
                Self::Tcp => "tcp",
                Self::UdpFallback => "tcp fallback",
            }
        }

        /// 读段名词：`tcp read payload` vs `tcp fallback read response`。
        fn read_noun(self) -> &'static str {
            match self {
                Self::Tcp => "payload",
                Self::UdpFallback => "response",
            }
        }

        /// 长度非法句：两处词序不同（`invalid tcp ...` / `tcp fallback invalid ...`）。
        fn invalid_len(self, resp_len: usize) -> String {
            match self {
                Self::Tcp => format!("invalid tcp response length: {resp_len}"),
                Self::UdpFallback => format!("tcp fallback invalid response length: {resp_len}"),
            }
        }
    }

    /// 2B 大端长度前缀；报文超 u16 上限即失败（TCP DNS 帧装不下）。
    pub fn len_prefix(payload: &[u8]) -> Result<[u8; 2], DnsError> {
        u16::try_from(payload.len())
            .map(u16::to_be_bytes)
            .map_err(|_| DnsError::WireFormat("query too large for TCP".to_string()))
    }

    /// 写一个帧：长度前缀 + 裸报文（不 flush，调用点自行决定）。
    pub async fn write<S: AsyncWrite + Unpin>(
        stream: &mut S,
        len_be: &[u8; 2],
        payload: &[u8],
        deadline: &BudgetDeadline,
        ctx: FrameCtx,
    ) -> Result<(), DnsError> {
        let p = ctx.prefix();
        deadline
            .timeout(stream.write_all(len_be))
            .await
            .map_err(|_| DnsError::WireFormat(format!("{p} write len timeout")))?
            .map_err(|e| DnsError::WireFormat(format!("{p} write len: {e}")))?;
        deadline
            .timeout(stream.write_all(payload))
            .await
            .map_err(|_| DnsError::WireFormat(format!("{p} write payload timeout")))?
            .map_err(|e| DnsError::WireFormat(format!("{p} write payload: {e}")))?;
        Ok(())
    }

    /// 读一个帧：长度前缀 + 裸报文（长度 0 或超 [`RECV_MAX`] 即失败）。
    pub async fn read<S: AsyncRead + Unpin>(
        stream: &mut S,
        deadline: &BudgetDeadline,
        ctx: FrameCtx,
    ) -> Result<Vec<u8>, DnsError> {
        let p = ctx.prefix();
        let mut len_buf = [0u8; 2];
        deadline
            .timeout(stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| DnsError::WireFormat(format!("{p} read len timeout")))?
            .map_err(|e| DnsError::WireFormat(format!("{p} read len: {e}")))?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len == 0 || resp_len > RECV_MAX {
            return Err(DnsError::WireFormat(ctx.invalid_len(resp_len)));
        }
        let noun = ctx.read_noun();
        let mut buf = vec![0u8; resp_len];
        deadline
            .timeout(stream.read_exact(&mut buf))
            .await
            .map_err(|_| DnsError::WireFormat(format!("{p} read {noun} timeout")))?
            .map_err(|e| DnsError::WireFormat(format!("{p} read {noun}: {e}")))?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "713x6：测试计时不得改语义（契约）——测试取时/等待窗口保持原语义，时钟禁令只约束生产路径"
    )]
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn fqdn_appends_dot_if_missing() {
        assert_eq!(fqdn("example.com"), "example.com.");
        assert_eq!(fqdn("example.com."), "example.com.");
        assert_eq!(fqdn(""), ".");
    }

    fn rec(req_id: u16, ips: Vec<IpAddr>, ttl_secs: u64, rcode: RCode) -> IpRecord {
        ip_record(req_id, ips, Duration::from_secs(ttl_secs), rcode, Instant::now())
    }

    #[test]
    fn ip_record_get_ips_normal() {
        let r = rec(1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], 60, rcode::NO_ERROR);
        let (ips, ttl) = r.get_ips(Instant::now()).unwrap();
        assert_eq!(ips.len(), 1);
        assert!(ttl > 0 && ttl <= 60);
    }

    #[test]
    fn ip_record_get_ips_expired() {
        let r = rec(1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], 0, rcode::NO_ERROR);
        // 构造已过期：expire 已是 now，加微小 Negative
        let expired = IpRecord {
            req_id: 1,
            ips: r.ips.clone(),
            expire: Instant::now() - Duration::from_secs(1),
            rcode: rcode::NO_ERROR,
        };
        assert!(matches!(expired.get_ips(Instant::now()), Err(DnsError::RecordNotFound)));
    }

    #[test]
    fn ip_record_get_ips_with_rcode() {
        let r = rec(1, vec![], 60, rcode::NX_DOMAIN);
        assert!(matches!(r.get_ips(Instant::now()), Err(DnsError::RCodeError(3))));
    }

    #[test]
    fn ip_record_get_ips_empty_when_no_rcode() {
        let r = rec(1, vec![], 60, rcode::NO_ERROR);
        assert!(matches!(r.get_ips(Instant::now()), Err(DnsError::EmptyResponse)));
    }

    #[test]
    fn merge_picks_min_ttl_across_v4_v6() {
        let now = Instant::now();
        let rec4 = IpRecord {
            req_id: 1,
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            expire: now + Duration::from_secs(120),
            rcode: rcode::NO_ERROR,
        };
        let rec6 = IpRecord {
            req_id: 2,
            ips: vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)],
            expire: now + Duration::from_secs(30),
            rcode: rcode::NO_ERROR,
        };
        let (ips, ttl, err) = merge_records(IpOption::all(), Some(&rec4), Some(&rec6), now);
        assert!(err.is_none());
        assert_eq!(ips.len(), 2);
        assert_eq!(ttl, 30);
    }

    #[test]
    fn merge_returns_immediately_when_one_record_missing() {
        // option 同时查 v4+v6，但 v4 缺失 → RecordNotFound 直接返回。
        let now = Instant::now();
        let (ips, ttl, err) = merge_records(IpOption::all(), None, None, now);
        assert!(ips.is_empty());
        assert_eq!(ttl, 0);
        assert!(matches!(err, Some(DnsError::RecordNotFound)));
    }

    /// bd wmdn① 回归：负缓存（rcode=3 空答案）TTL 内命中——merge 返回
    /// `(空, ttl>0, RCodeError)`，query_ip 层据此直接返回、不打上游。
    #[test]
    fn merge_negative_cache_hit_carries_positive_ttl() {
        let now = Instant::now();
        let rec = IpRecord {
            req_id: 1,
            ips: vec![],
            expire: now + Duration::from_secs(30),
            rcode: rcode::NX_DOMAIN,
        };
        let (ips, ttl, err) = merge_records(IpOption::all(), Some(&rec), Some(&rec), now);
        assert!(ips.is_empty());
        assert!(ttl > 0 && ttl <= 30, "负缓存命中必须带正 ttl（TTL 内直返依据）");
        assert!(matches!(err, Some(DnsError::RCodeError(3))));
    }

    /// bd rofg① 回归：双家族失败时失败家族的 ttl 参与 min——一条 rcode=3
    /// 剩 10s、一条正常剩 120s → r_ttl=min(10,120)=10（修复前失败 ttl 丢失）。
    #[test]
    fn merge_failed_family_ttl_participates_in_min() {
        let now = Instant::now();
        let neg = IpRecord {
            req_id: 1,
            ips: vec![],
            expire: now + Duration::from_secs(10),
            rcode: rcode::NX_DOMAIN,
        };
        let good = IpRecord {
            req_id: 2,
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            expire: now + Duration::from_secs(120),
            rcode: rcode::NO_ERROR,
        };
        let (ips, ttl, err) = merge_records(IpOption::all(), Some(&neg), Some(&good), now);
        // Go merge：一家族失败、另一家族成功 → 返回成功家族 ips + nil err；
        // 失败家族 ttl 仍参与 min（10 < 120 → rTTL=10，修复前失败 ttl 丢失）。
        assert!(err.is_none());
        assert_eq!(ips.len(), 1);
        assert!(ttl > 0 && ttl <= 10, "失败家族 ttl 应参与 min");
    }

    /// 构造 DNS 响应字节（hickory builder）。
    fn build_response(req_id: u16, answers: Vec<(RecordType, u32, Option<IpAddr>)>) -> Vec<u8> {
        use hickory_proto::rr::{
            Record,
            rdata::{A, AAAA},
        };
        let mut msg = Message::new(req_id, MessageType::Response, OpCode::Query);
        for (_rtype, ttl, ip) in answers {
            let Some(ip) = ip else { continue };
            let name = Name::parse("x.test.", None).unwrap();
            let rdata = match ip {
                IpAddr::V4(v4) => RData::A(A(v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
            };
            msg.add_answer(Record::from_rdata(name, ttl, rdata));
        }
        msg.to_vec().unwrap()
    }

    #[test]
    fn parse_response_lifts_ttl_zero_to_one() {
        // 对齐 Go dnscommon.go:221-223：TTL=0 → 1s（此前兜底 60s，陈旧窗口放大 60 倍）。
        let payload = build_response(
            7,
            vec![(RecordType::A, 0, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))))],
        );
        let parsed = parse_dns_response(&payload, 7, RecordType::A, Instant::now()).unwrap();
        assert_eq!(parsed.ttl_secs, 1);
    }

    #[test]
    fn parse_response_non_matching_answer_ttl_still_counts() {
        // 对齐 Go dnscommon.go:212-227：所有 answer 的 TTL 都参与 Expire 计算，
        // A 查询里的 AAAA 记录 TTL=5 也应压低 min_ttl。
        let payload = build_response(
            8,
            vec![
                (RecordType::AAAA, 5, Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))),
                (RecordType::A, 300, Some(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)))),
            ],
        );
        let parsed = parse_dns_response(&payload, 8, RecordType::A, Instant::now()).unwrap();
        assert_eq!(parsed.ips, vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]);
        assert_eq!(parsed.ttl_secs, 5);
    }

    #[test]
    fn parsed_to_ip_record_empty_answers_default_ttl_600() {
        // 对齐 Go dnscommon.go:203-208 defer：无任何有效 TTL → DefaultTTL 600s
        // （此前 60s）。
        let now = Instant::now();
        let parsed = ParsedResponse {
            req_id: 9,
            ips: vec![],
            ttl_secs: 0,
            rcode: rcode::NO_ERROR,
            truncated: false,
        };
        let rec = parsed_to_ip_record(&parsed, now);
        let remaining = rec.expire.checked_duration_since(now).unwrap();
        assert_eq!(remaining, Duration::from_secs(600));
    }

    /// D7：Go `newReqID` 是「先加后取」（app/dns/nameserver_udp.go:142-143）→ 首包 1。
    #[test]
    fn req_id_starts_at_one() {
        let ids = AtomicReqIdGen::new();
        assert_eq!(ids.next_id(), 1);
        assert_eq!(ids.next_id(), 2);
    }

    /// D13：上游 QNAME 大小写原样（Go `MustNewName(domain)` 无 lowercase）。
    #[test]
    fn build_query_preserves_qname_case() {
        let wire = build_dns_query(&fqdn("Q01.test"), RecordType::A, 1, &[]).unwrap();
        assert_eq!(wire[0..2], [0x00, 0x01], "req_id=1");
        assert_eq!(&wire[12..22], b"\x03Q01\x04test\x00");
    }

    /// D8 上游侧（GH #287 更正）：Rust `&str` 恒为 UTF-8，Go string 同——`ÿ`
    /// (U+00FF) 以 UTF-8 两字节 `C3 BF` 上 wire（Go `dnsmessage.Name.pack` 直写
    /// string 字节）。旧 Latin-1 单字节 `FF` 形态是错误契约，已随 GH #287 撤销。
    #[test]
    fn build_query_writes_utf8_label_bytes() {
        let wire = build_dns_query(&fqdn("q08\u{ff}.test"), RecordType::A, 1, &[]).unwrap();
        // \x05 len-prefixed label "q08" + C3 BF，随后 \x04test\x00。
        assert_eq!(&wire[12..23], b"\x05q08\xc3\xbf\x04test");
    }

    /// D4：`clientIp` 在场时的 OPT 头字节对齐 Go `SetEDNS0(1350, 0xfe00, true)`
    /// → CLASS=1350(0x0546)、TTL=0xE0008000（extRCodeHigh=0xE0、DO=1）。
    #[test]
    fn build_query_opt_header_matches_go() {
        let wire = build_dns_query(&fqdn("d02.test"), RecordType::A, 1, &[1, 2, 3, 4]).unwrap();
        // header(12) + qname(10) + qtype(2) + qclass(2)
        assert_eq!(wire[10..12], [0x00, 0x01], "ARCOUNT=1（OPT）");
        let opt = 12 + 10 + 4;
        assert_eq!(wire[opt], 0x00, "OPT 名字为 root");
        assert_eq!(&wire[opt + 1..opt + 3], [0x00, 0x29], "TYPE=OPT(41)");
        assert_eq!(&wire[opt + 3..opt + 5], [0x05, 0x46], "CLASS=1350");
        assert_eq!(&wire[opt + 5..opt + 9], [0xe0, 0x00, 0x80, 0x00], "TTL=0xE0008000");
    }

    /// TC=1 重发报文：同 Go `Body = &OPTResource{}`——OPT 无 option 数据，RDLENGTH=0。
    #[test]
    fn retry_query_opt_has_empty_rdata() {
        let wire = build_dns_query_with_opt(&fqdn("d02.test"), RecordType::A, 7).unwrap();
        assert_eq!(&wire[0..2], [0x00, 0x07], "重发用调用方给的新 req ID");
        assert_eq!(wire[10..12], [0x00, 0x01], "ARCOUNT=1（OPT）");
        let opt = 12 + 10 + 4;
        assert_eq!(
            &wire[opt..opt + 9],
            [0x00, 0x00, 0x29, 0x05, 0x46, 0xe0, 0x00, 0x80, 0x00],
            "root|TYPE=OPT(41)|CLASS=1350|TTL=0xE0008000"
        );
        assert_eq!(&wire[opt + 9..], [0x00, 0x00], "RDLENGTH=0（空 OPTResource）");
    }

    /// GH #87：DoH PADDING option wire 布局——RDLENGTH=len+4，option =
    /// code 12(0x000C) + len + 全零数据（Go `Data: make([]byte, padding)`）。
    #[test]
    fn build_query_padding_option_wire_layout() {
        let wire =
            build_dns_query_with_padding(&fqdn("d02.test"), RecordType::A, 1, &[], 123).unwrap();
        assert_eq!(wire[10..12], [0x00, 0x01], "ARCOUNT=1（OPT）");
        let opt = 12 + 10 + 4;
        assert_eq!(
            &wire[opt..opt + 9],
            [0x00, 0x00, 0x29, 0x05, 0x46, 0xE0, 0x00, 0x80, 0x00],
            "root|TYPE=OPT(41)|CLASS=1350|TTL=0xE0008000"
        );
        assert_eq!(&wire[opt + 9..opt + 11], [0x00, 0x7F], "RDLENGTH=4+123=127");
        assert_eq!(&wire[opt + 11..opt + 13], [0x00, 0x0C], "option code=12");
        assert_eq!(&wire[opt + 13..opt + 15], [0x00, 0x7B], "option len=123");
        assert!(wire[opt + 15..].iter().all(|&b| b == 0), "padding 数据全零");
        assert_eq!(wire.len(), opt + 15 + 123);
    }

    /// GH #87：ECS 与 PADDING 共存（Go DoH client_ip 在场时两 option 皆有；
    /// hickory OPT 保插入序：ECS(8) 先、PADDING(12) 后）。ECS data =
    /// family(2)+src(1)+scope(1)+3B 截断地址 = 7B（Go dnscommon.go:98-118 同长）。
    #[test]
    fn build_query_padding_and_ecs_coexist() {
        let wire =
            build_dns_query_with_padding(&fqdn("d02.test"), RecordType::A, 1, &[1, 2, 3, 4], 100)
                .unwrap();
        let rdata = &wire[12 + 10 + 4 + 11..]; // OPT 头(9) + RDLENGTH(2) 之后
        let mut options = Vec::new();
        let mut i = 0;
        while i + 4 <= rdata.len() {
            let code = u16::from_be_bytes([rdata[i], rdata[i + 1]]);
            let len = u16::from_be_bytes([rdata[i + 2], rdata[i + 3]]) as usize;
            options.push((code, len));
            i += 4 + len;
        }
        assert_eq!(i, rdata.len(), "option 区必须恰好耗尽");
        assert_eq!(options, vec![(8, 7), (12, 100)], "ECS(8) 先、PADDING(12) 后");
    }

    /// GH #87：既有行为不变——`build_dns_query`（padding=0）：client_ip 空无 OPT；
    /// 有 client_ip 仅 ECS、无 PADDING（udp/tcp/quic/dot 路径共用，Go 传 padding=0）。
    #[test]
    fn build_query_without_padding_unchanged() {
        let wire = build_dns_query(&fqdn("d02.test"), RecordType::A, 1, &[]).unwrap();
        assert_eq!(&wire[10..12], [0x00, 0x00], "ARCOUNT=0（无 OPT）");
        assert_eq!(wire.len(), 12 + 10 + 4);

        let wire = build_dns_query(&fqdn("d02.test"), RecordType::A, 1, &[1, 2, 3, 4]).unwrap();
        assert_eq!(&wire[10..12], [0x00, 0x01], "ARCOUNT=1（OPT）");
        let opt = 12 + 10 + 4;
        assert_eq!(&wire[opt + 9..opt + 11], [0x00, 0x0B], "RDLENGTH=4+7=11（仅 ECS）");
        assert_eq!(&wire[opt + 11..opt + 13], [0x00, 0x08], "option code=8（ECS）");
        assert_eq!(wire.len(), opt + 11 + 4 + 7, "无 PADDING option");
    }

    /// GH #259：`example.com` 与 `example.com.` 产生同一合法 wire question（尾点不改变 QNAME）。
    #[test]
    fn build_query_fqdn_trailing_dot_same_wire() {
        let rel = build_dns_query("example.com", RecordType::A, 1, &[]).unwrap();
        let abs = build_dns_query("example.com.", RecordType::A, 1, &[]).unwrap();
        assert_eq!(rel, abs);
        assert_eq!(&rel[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
    }

    /// GH #259：root `.` 按公开 API 语义显式测试——合法（Go `Name.pack` 的 root 特例），
    /// QNAME = 单个 0 字节（总长 12+1+4=17）。
    #[test]
    fn build_query_root_name_wires_as_root() {
        let wire = build_dns_query(".", RecordType::A, 1, &[]).unwrap();
        assert_eq!(wire.len(), 17);
        assert_eq!(&wire[12..], &[0x00, 0x00, 0x01, 0x00, 0x01]);
    }

    /// GH #259：空内部标签/前导点/重复尾点/空串按 Go `errZeroSegLen` 拒绝（wire-format/name
    /// 错误），且不改写成其他查询名——Err 返回 ⇒ 无 wire bytes 可发上游。
    #[test]
    fn build_query_rejects_empty_labels_without_rewrite() {
        for bad in ["a..example.com", ".example.com", "example.com..", "a..b", ".a", "a..", ""] {
            let err = build_dns_query(bad, RecordType::A, 1, &[]).expect_err(bad);
            assert!(
                matches!(&err, DnsError::WireFormat(s) if s.contains("errZeroSegLen")),
                "{bad:?} 应拒绝且错误可辨: {err:?}"
            );
        }
    }

    /// GH #259：label 长度与总长边界仍由 wire 层校验——63 octet label 合法、64 拒绝；
    /// wire 总长 255 合法、256 拒绝（hickory `Name::MAX_LENGTH`）。
    #[test]
    fn name_from_fqdn_length_boundaries() {
        let l63: String = "a".repeat(63);
        assert!(name_from_fqdn(&l63).is_ok());
        let l64: String = "a".repeat(64);
        assert!(matches!(name_from_fqdn(&l64), Err(DnsError::WireFormat(_))));
        // wire 长度 = Σ(len+1) + 1(root byte)：4 label 63+63+62+62=250 → 255 合法；
        // 63+63+63+62=251 → 256 拒绝。
        let ok: String = ["a".repeat(63), "a".repeat(63), "a".repeat(62), "a".repeat(62)].join(".");
        assert!(name_from_fqdn(&ok).is_ok());
        let too_long: String =
            ["a".repeat(63), "a".repeat(63), "a".repeat(63), "a".repeat(62)].join(".");
        assert!(matches!(name_from_fqdn(&too_long), Err(DnsError::WireFormat(_))));
    }

    /// GH #287：Unicode label 按 UTF-8 上 wire（Go `dnsmessage.Name.pack` 直写
    /// Go string 字节）——`é` = C3 A9 两字节，非 Latin-1 单字节 E9；ASCII 同形。
    #[test]
    fn name_from_fqdn_encodes_utf8_not_latin1() {
        let name = name_from_fqdn("é.example").unwrap();
        let labels: Vec<_> = name.iter().collect();
        assert_eq!(labels[0].to_vec(), vec![0xC3u8, 0xA9u8], "é must wire as UTF-8 C3 A9");
        // ASCII 逐字节不变。
        let ascii = name_from_fqdn("mail.example.com").unwrap();
        let got: Vec<Vec<u8>> = ascii.iter().map(|l| l.to_vec()).collect();
        assert_eq!(got, vec![b"mail".to_vec(), b"example".to_vec(), b"com".to_vec()]);
    }

    /// GH #290：合并 A/AAAA 失败时 RCodeError 按载荷比较——NXDOMAIN(3)+SERVFAIL(2)
    /// 不同类（聚合），NXDOMAIN+NXDOMAIN 同类（折叠为首条）。Go errors.Is 语义。
    #[test]
    fn merge_records_rcode_payload_aware_error_equivalence() {
        let now = Instant::now();
        let mk = |rcode: u16| IpRecord {
            req_id: 0,
            ips: Vec::new(),
            expire: now + std::time::Duration::from_secs(600),
            rcode,
        };
        let opt = IpOption::all();
        // 不同 rcode → 聚合（SystemResolve 组合串，两个错误文本都在）。
        let (_, _, e) = merge_records(opt, Some(&mk(3)), Some(&mk(2)), now);
        let msg = e.expect("distinct rcodes must aggregate").to_string();
        assert!(msg.contains("3") && msg.contains("2"), "aggregate must carry both: {msg}");
        // 同 rcode → 折叠为该错误本身。
        let (_, _, e) = merge_records(opt, Some(&mk(3)), Some(&mk(3)), now);
        assert!(matches!(e, Some(DnsError::RCodeError(3))), "same rcode must collapse: {e:?}");
    }
}
