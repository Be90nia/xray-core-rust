//! Hysteria 协议常量 + padding 生成器 + Status 枚举（对应 Go `config.go`）。
//!
//! Go 源：`transport/internet/hysteria/config.go`。

use std::sync::OnceLock;

use rand::Rng;

// ===== HTTP/3 错误码（HTTP/3 ErrCode） =====

/// HTTP/3 `ErrCodeNoError`（对应 Go `closeErrCodeOK = 0x100`）。
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const CLOSE_ERR_CODE_OK: u64 = 0x100;

/// HTTP/3 `ErrCodeGeneralProtocolError`（对应 Go `closeErrCodeProtocolError = 0x101`）。
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const CLOSE_ERR_CODE_PROTOCOL_ERROR: u64 = 0x101;

// ===== 服务端有界性常量（bd ral6w / nm37b） =====

/// 入站 h3 认证阶段的读超时（bd ral6w，**加固**：Go 侧同样无 deadline）。
///
/// 未认证连接可开一条 h3 请求后不发完 HEADERS 即挂住，长期占用 server task 与流；
/// 取 10s：真实客户端毫秒级送达请求头，慢链路余量充足。
///
/// GH #223：同一时限也包住 masq 面的**整个 body 聚合循环**（总时限，不是每次读
/// 重置）——否则客户端发完 HEADERS 后不发 body（或逐字节滴灌）可无限期占住
/// auth task / h3 流 / body Vec；到期按预认证失败关连接。
pub const AUTH_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 反代（masq）面**预认证**阶段的请求体聚合上限（bd nm37b）。
///
/// Go 把 `r.Body` 直接流式交给反代；本栈 h3 路径需先把数据帧汇总成 `Vec<u8>`
/// （`MasqueradeHandler::serve_request` 的 body 是 `Vec<u8>`），原实现无上限 ⇒
/// 恶意客户端可用大 body × 并发放大约 8MiB/流。超限回 413 并停止读流。
pub const MAX_MASQ_BODY_BYTES: usize = 8 * 1024 * 1024;

/// masq 文件体流式写出的单块上限（GH #238）。
///
/// GET 静态文件按本尺寸逐块读+写：每请求常驻内存 = 一块（外加 h3 流控窗），
/// 与文件大小无关；64 KiB 是吞吐/唤醒的常规折中。
pub const MASQ_STREAM_CHUNK: usize = 64 * 1024;

// ===== HTTP 头部常量 =====

/// HTTP Host（对应 Go `URLHost = "hysteria"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const URLHost: &str = "hysteria";

/// HTTP 路径（对应 Go `URLPath = "/auth"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const URLPath: &str = "/auth";

/// 请求头：鉴权 token（对应 Go `RequestHeaderAuth = "Hysteria-Auth"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const RequestHeaderAuth: &str = "Hysteria-Auth";

/// 响应头：是否启用 UDP（对应 Go `ResponseHeaderUDPEnabled = "Hysteria-UDP"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const ResponseHeaderUDPEnabled: &str = "Hysteria-UDP";

/// 公共头：Brutal 下行带宽（对应 Go `CommonHeaderCCRX = "Hysteria-CC-RX"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const CommonHeaderCCRX: &str = "Hysteria-CC-RX";

/// 公共头：padding（对应 Go `CommonHeaderPadding = "Hysteria-Padding"`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const CommonHeaderPadding: &str = "Hysteria-Padding";

// ===== Frame Type / 容量 =====

/// 鉴权 OK 的 HTTP 状态码（对应 Go `StatusAuthOK = 233`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const StatusAuthOK: u16 = 233;

/// TCP 请求 frame type（对应 Go `FrameTypeTCPRequest = 0x401`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const FrameTypeTCPRequest: u64 = 0x401;

/// QUIC datagram 最大字节数（对应 Go `MaxDatagramFrameSize = 1200`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const MaxDatagramFrameSize: usize = 1200;

/// quinn datagram 收包窗口的非帧记账开销（`size_of::<quinn_proto::frame::Datagram>()`，
/// 该结构只含一个 `Bytes`：4 字 = 32B）。
pub const QUINN_DATAGRAM_RX_OVERHEAD: usize = 32;

/// 对端单包 datagram payload 上限（最大 MTU 1500 − 1RTT 头 29 − 帧界 9）。
pub const PEER_MAX_DATAGRAM_PAYLOAD: usize = 1500 - 29 - 9;

/// 单个 wire datagram 缓冲上限（字节）：QUIC `max_udp_payload_size` 上限 64 KiB +
/// 混淆开销（salamander salt 8B）。
///
/// finalmask socket 家族（salamander / gecko / 通用链桥）收发包缓冲的**唯一事实源**；
/// 预算门按它派生每端点混淆队列账面上界（GH #230），改本值即账面跟着变。
pub const MAX_WIRE_DATAGRAM_BYTES: usize = 64 * 1024 + 8;

/// 交给 quinn 的 datagram 收包窗口 = TP `max_datagram_frame_size` 广告值。
///
/// **不能直接取 [`MaxDatagramFrameSize`]（bd x8vsd）**：quinn 的收包判据是
/// `payload + size_of::<Datagram>() > 窗口` 即 `PROTOCOL_VIOLATION("oversized datagram")`
/// 拆连（`vendor/quinn-proto/src/connection/datagrams.rs:145-149`），同一个窗口值又作为
/// TP 广告决定对端 payload 上限 `min(窗口-3, 对端MTU-37)`。取 1200 时实际可收 payload
/// 只有 1168，对端按 1200 发的满帧（payload ≤1197）就会拆连。
///
/// 取值 = [`PEER_MAX_DATAGRAM_PAYLOAD`] + [`QUINN_DATAGRAM_RX_OVERHEAD`]：可收 payload
/// 上限恰好等于对端物理上限，判据永不误伤。
pub const DATAGRAM_RECEIVE_WINDOW: usize = PEER_MAX_DATAGRAM_PAYLOAD + QUINN_DATAGRAM_RX_OVERHEAD;

/// quinn DATAGRAM 接收**队列总预算**（每 QUIC 连接，字节；GH #231）。
///
/// 与 [`DATAGRAM_RECEIVE_WINDOW`]（单帧上限，经 vendor patch 的
/// `TransportConfig::max_datagram_frame_size` 独立下发给 quinn）分离：单帧上限必须
/// 恰好覆盖对端物理满帧，而队列预算要容纳「应用接收泵两次调度之间到达的突发」。
/// 上游 quinn 两用同一个值 ⇒ 单帧窗口下一个 GRO 批次/背靠背两包就会把先到的包挤掉
/// （`DatagramState::received` 丢最旧），故审批票据要求拆成两个旋钮。
///
/// 64 KiB ≈ 44 个满帧（1462B payload）或 1024 个最小帧（含每帧 32B 记账）；quinn 按
/// 实际入队字节惰性占用，常态远小于此值。hysteria 的 UDP 下行本就是有损语义
/// （UDP relay），该预算只保证「一次突发不被应用泵调度延迟误杀」。
pub const DATAGRAM_RECEIVE_QUEUE_BUDGET: usize = 64 * 1024;

/// UDP session channel 缓冲大小（对应 Go `udpMessageChanSize = 1024`）。
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const UDP_MESSAGE_CHAN_SIZE: usize = 1024;

/// 空闲清理间隔（对应 Go `idleCleanupInterval = 1 * time.Second`）。
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub const IDLE_CLEANUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Padding 字符表（对应 Go `paddingChars`）。
const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// ===== Padding 范围（lazy 常量，对应 Go 包级 `var`） =====

/// padding 配置范围（对应 Go `padding{Min, Max int}`）。
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Padding {
    /// 最小长度（含）。
    pub min: usize,
    /// 最大长度（含）。
    pub max: usize,
}

impl Padding {
    /// 构造 padding 范围。
    #[must_use]
    #[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
    pub const fn new(min: usize, max: usize) -> Self {
        Self { min, max }
    }

    /// 生成长度在 `[min, max]` 内的随机 padding 字符串（对应 Go `padding.String()`）。
    ///
    /// Go 的 `rand.Intn(n)` 返回 `[0, n)`；这里 `min + [0, max-min]` 等价 `[min, max]`。
    #[must_use]
    pub fn generate(&self) -> String {
        debug_assert!(self.max >= self.min, "padding max < min");
        let mut rng = rand::rng();
        let n = self.min + rng.random_range(0..=(self.max - self.min));
        let mut bs = vec![0u8; n];
        rng.fill(&mut bs[..]);
        let mut out = String::with_capacity(n);
        for b in bs {
            // ponytail: 用单字节模运算从 PADDING_CHARS 选字符，等价于 Go `rand.Intn(len)`。
            let idx = (b as usize) % PADDING_CHARS.len();
            out.push(PADDING_CHARS[idx] as char);
        }
        out
    }
}

/// 鉴权请求 padding 范围（对应 Go `AuthRequestPadding = padding{256, 2048}`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub static AuthRequestPadding: LazyPadding = LazyPadding::new(Padding::new(256, 2048));

/// 鉴权响应 padding 范围（对应 Go `AuthResponsePadding = padding{256, 2048}`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub static AuthResponsePadding: LazyPadding = LazyPadding::new(Padding::new(256, 2048));

/// TCP 请求 padding 范围（对应 Go `TcpRequestPadding = padding{64, 512}`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub static TcpRequestPadding: LazyPadding = LazyPadding::new(Padding::new(64, 512));

/// TCP 响应 padding 范围（对应 Go `TcpResponsePadding = padding{128, 1024}`）。
#[allow(dead_code)] // Go 协议字面对齐：wire 常量全集保留（部分 header 当前链路未触达）
#[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
pub static TcpResponsePadding: LazyPadding = LazyPadding::new(Padding::new(128, 1024));

/// 静态 Padding 包装器，避免 `const fn` 中初始化 `OnceLock`。
///
/// 调用 `.get()` 拿到 `Padding` 值。
pub struct LazyPadding {
    inner: OnceLock<Padding>,
    value: Padding,
}

impl LazyPadding {
    /// 包裹一个 Padding 值。
    #[must_use]
    #[allow(non_upper_case_globals)] // 对齐 Go 协议字面命名
    pub const fn new(value: Padding) -> Self {
        Self { inner: OnceLock::new(), value }
    }

    /// 取出内部 Padding 值（拷贝）。
    #[must_use]
    pub fn get(&self) -> Padding {
        *self.inner.get_or_init(|| self.value)
    }
}

// ===== Status 枚举（对应 Go `type status int`） =====

/// 客户端状态（对应 Go `status`：StatusNull / StatusActive / StatusInactive）。
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum Status {
    /// 未建立。
    #[default]
    Null = 0,
    /// 已建立且活跃。
    Active = 1,
    /// 已关闭或失败，需 reset。
    Inactive = 2,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_go() {
        assert_eq!(CLOSE_ERR_CODE_OK, 0x100);
        assert_eq!(CLOSE_ERR_CODE_PROTOCOL_ERROR, 0x101);
        assert_eq!(URLHost, "hysteria");
        assert_eq!(URLPath, "/auth");
        assert_eq!(RequestHeaderAuth, "Hysteria-Auth");
        assert_eq!(ResponseHeaderUDPEnabled, "Hysteria-UDP");
        assert_eq!(CommonHeaderCCRX, "Hysteria-CC-RX");
        assert_eq!(CommonHeaderPadding, "Hysteria-Padding");
        assert_eq!(StatusAuthOK, 233);
        assert_eq!(FrameTypeTCPRequest, 0x401);
        assert_eq!(MaxDatagramFrameSize, 1200);
        assert_eq!(UDP_MESSAGE_CHAN_SIZE, 1024);
        assert_eq!(IDLE_CLEANUP_INTERVAL, std::time::Duration::from_secs(1));
    }

    #[test]
    fn padding_lengths_in_range() {
        let cases = [
            (AuthRequestPadding.get(), 256, 2048),
            (AuthResponsePadding.get(), 256, 2048),
            (TcpRequestPadding.get(), 64, 512),
            (TcpResponsePadding.get(), 128, 1024),
        ];
        for (p, lo, hi) in cases {
            for _ in 0..32 {
                let s = p.generate();
                assert!(
                    s.len() >= lo && s.len() <= hi,
                    "padding len {} out of [{}, {}]",
                    s.len(),
                    lo,
                    hi
                );
                assert!(s.bytes().all(|b| PADDING_CHARS.contains(&b)));
            }
        }
    }

    #[test]
    fn padding_equal_min_max_returns_exact_size() {
        let p = Padding::new(100, 100);
        for _ in 0..16 {
            assert_eq!(p.generate().len(), 100);
        }
    }

    #[test]
    fn padding_char_distribution_covers_alphabet() {
        // 大量样本下应该出现所有字符（避免模偏置灾难）。
        let p = Padding::new(0, 4000);
        // ponytail: 至少看到 50 个不同字符（共 62 个）即视为分布正常；
        // 多轮采样消除「随机长度恰好很小」的单样本偶现（实测单轮 0.1% 概率塌）。
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            let s = p.generate();
            for c in s.chars() {
                seen.insert(c);
            }
        }
        assert!(
            seen.len() >= 50,
            "padding char distribution skewed: only {} distinct chars",
            seen.len()
        );
    }

    #[test]
    fn status_default_is_null() {
        assert_eq!(Status::default(), Status::Null);
    }

    #[test]
    fn status_repr_matches_go_iota() {
        assert_eq!(Status::Null as i32, 0);
        assert_eq!(Status::Active as i32, 1);
        assert_eq!(Status::Inactive as i32, 2);
    }
}
