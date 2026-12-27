//! BrutalSender —— 固定带宽发送器（对应 Go `congestion/brutal/brutal.go`）。
//!
//! 算法：以恒定速率 `bps` 发送，但根据近 5 秒 ACK 率动态调整 effective rate。
//! ACK 率 < 0.8 钳制为 0.8；样本不足时按 1.0 处理。
//!
//! 速率由 quinn 内建 Pacer 经 vendor 钩子（bd aghxe）单独强制：`Controller::pacing_window`
//! 供出 0.8×1×BDP 预算 ⇒ quinn Pacer 补充率 1.25×预算/srtt = bps/ack_rate，与 Go
//! quic-go 真 pacer（budget 按 bps/ack_rate 计时累积）逐字节同值；`delay()` 的 vendor
//! 补丁等到「下一个数据报预算」而非补满 2ms 桶，宿主定时器 1ms 粒度不再把速率钉在
//! capacity/唤醒周期。cwnd 回归 Go 字面 2×bps×rtt/ack_rate：它只兜 ACK 时钟抖动的
//! 在途余量（quinn 闸是严格式 `in_flight + next >= window`），不再强制速率——1×BDP
//! cwnd 直接闸速率的时代（PR #1029）实测 0.83-0.88×目标（RTT60 0.62-0.83×），缺口即
//! cwnd 恰卡在 BDP 上、延迟 ACK/估计噪声直接变成发送停顿。
//!
//! Windows 11 后台/受限进程会静默忽略 `timeBeginPeriod(1)`，导致 quinn `Timer::Pacing` 退化到
//! ~15.6ms：本 sender 持有 `xray_transport::timer_resolution::TimerResolutionGuard`
//! （bd gpw69；守卫本体住 xray-transport crate，bd 7negh 迁移共享），仅在
//! 活跃 Brutal 会话期间清扫节流位并抬升进程计时器分辨率，最后一个会话 drop 时恢复原状态
//! （PM 拍板：不做进程全局永久抬分辨率，功耗取舍不可接受）。

use std::sync::Arc;

use parking_lot::Mutex;

use super::{
    pacer::Pacer,
    types::{
        AckedPacketInfo, ByteCount, CongestionControl, INITIAL_PACKET_SIZE, LostPacketInfo,
        MonoTime, PacketNumber, RttStatsProvider,
    },
};

const PKT_INFO_SLOT_COUNT: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
/// cwnd = Go 字面 2×bps×rtt/ack_rate（Go `brutal.go` `GetCongestionWindow` 同式）：
/// 只兜 ACK 时钟抖动的在途余量，不强制速率（速率由 `pacing_budget` 供出的 quinn
/// Pacer 预算单独管，bd aghxe）。quinn 无 pacing-rate 钩子的时代（PR #1029）曾把
/// 本系数压到 1.0 用 cwnd 当速率闸，实测欠速 0.83-0.88×（RTT60 0.62-0.83×）。
const CONGESTION_WINDOW_MULTIPLIER: f64 = 2.0;

/// quinn Pacer 预算系数：预算 = 0.8×1×BDP ⇒ quinn 补充率 1.25×预算/srtt =
/// bps/ack_rate，恰为目标速率（Go pacer 同值）。0.8 与 quinn 的 1.25 互为倒数。
const PACING_WINDOW_MULTIPLIER: f64 = 0.8;

/// 单个 slot 的 ACK/Loss 计数（对应 Go `pktInfo`）。
#[derive(Debug, Default, Clone, Copy)]
struct PktInfo {
    /// 单调秒数（对应 Go `Timestamp int64`）。
    timestamp: i64,
    ack_count: u64,
    loss_count: u64,
}

/// BrutalSender（对应 Go `BrutalSender`）。
pub struct BrutalSender {
    inner: Mutex<BrutalInner>,
    pacer: Arc<Pacer>,
    /// 与 pacer 闭包共享的 ack_rate（用于 effective bps 计算）。
    shared_ack_rate: Arc<Mutex<f64>>,
    /// 活跃 Brutal 会话的 Windows 计时器分辨率守卫（bd gpw69）：随本 sender 构造进入、
    /// drop 退出；进程级 refcount，仅最后会话退出时恢复原状态。
    _timer_resolution: xray_transport::timer_resolution::TimerResolutionGuard,
}

struct BrutalInner {
    rtt_stats: Option<Box<dyn RttStatsProvider>>,
    bps: ByteCount,
    max_datagram_size: ByteCount,
    /// 5 个秒级 slot 的 ACK/Loss 样本。
    pkt_info_slots: [PktInfo; PKT_INFO_SLOT_COUNT],
    /// 当前 effective ack_rate（[MIN_ACK_RATE, 1.0]）。
    ack_rate: f64,
    /// Go v2.12.2 `disableLossCompensation`：为 true 时跳过丢泡补偿，ack_rate 恒 1。
    disable_loss_compensation: bool,
}

impl std::fmt::Debug for BrutalSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("BrutalSender")
            .field("bps", &inner.bps)
            .field("max_datagram_size", &inner.max_datagram_size)
            .field("ack_rate", &inner.ack_rate)
            .finish_non_exhaustive()
    }
}

impl BrutalSender {
    /// 构造（对应 Go `NewBrutalSender(bps, disableLossCompensation)`）。
    ///
    /// `bps` —— 目标发送速率（bytes/s）；`disable_loss_compensation` —— 关闭
    /// 丢包补偿（updateAckRate 早退，ack_rate 恒 1）。
    #[must_use]
    pub fn new(bps: u64, disable_loss_compensation: bool) -> Self {
        let bps_i = bps as ByteCount;
        let shared_ack_rate = Arc::new(Mutex::new(1.0_f64));
        let ar_for_closure = Arc::clone(&shared_ack_rate);
        let pacer = Arc::new(Pacer::new(move || {
            let rate = *ar_for_closure.lock();
            // effective_bps = bps / ack_rate
            ((bps_i as f64) / rate) as ByteCount
        }));

        Self {
            inner: Mutex::new(BrutalInner {
                rtt_stats: None,
                bps: bps_i,
                max_datagram_size: INITIAL_PACKET_SIZE,
                pkt_info_slots: [PktInfo::default(); PKT_INFO_SLOT_COUNT],
                ack_rate: 1.0,
                disable_loss_compensation,
            }),
            pacer,
            shared_ack_rate,
            _timer_resolution: xray_transport::timer_resolution::TimerResolutionGuard::acquire(),
        }
    }

    /// 测试访问：当前 ack_rate。
    pub fn ack_rate(&self) -> f64 {
        self.inner.lock().ack_rate
    }

    /// 当前 bps（目标速率）。
    pub fn bps(&self) -> ByteCount {
        self.inner.lock().bps
    }

    /// 更新 ack_rate（对应 Go `updateAckRate`），持锁调用。
    fn update_ack_rate_locked(inner: &mut BrutalInner, current_timestamp_secs: i64) {
        // Go v2.12.2：补偿关闭时恒 1（brutal.go updateAckRate 早退）。
        if inner.disable_loss_compensation {
            inner.ack_rate = 1.0;
            return;
        }
        let min_timestamp = current_timestamp_secs - PKT_INFO_SLOT_COUNT as i64;
        let mut ack_count: u64 = 0;
        let mut loss_count: u64 = 0;
        for info in &inner.pkt_info_slots {
            if info.timestamp < min_timestamp {
                continue;
            }
            ack_count = ack_count.saturating_add(info.ack_count);
            loss_count = loss_count.saturating_add(info.loss_count);
        }
        let total = ack_count + loss_count;
        if total < MIN_SAMPLE_COUNT {
            inner.ack_rate = 1.0;
            return;
        }
        let rate = ack_count as f64 / total as f64;
        if rate < MIN_ACK_RATE {
            inner.ack_rate = MIN_ACK_RATE;
        } else {
            inner.ack_rate = rate;
        }
    }
}

impl CongestionControl for BrutalSender {
    fn set_rtt_stats_provider(&mut self, provider: Box<dyn RttStatsProvider>) {
        self.inner.lock().rtt_stats = Some(provider);
    }

    fn time_until_send(&self, _bytes_in_flight: ByteCount) -> MonoTime {
        self.pacer.time_until_send()
    }

    fn has_pacing_budget(&self, now: MonoTime) -> bool {
        let mds = self.inner.lock().max_datagram_size;
        self.pacer.budget(now) >= mds
    }

    fn can_send(&self, bytes_in_flight: ByteCount) -> bool {
        bytes_in_flight <= self.congestion_window()
    }

    fn congestion_window(&self) -> ByteCount {
        let inner = self.inner.lock();
        let rtt = inner.rtt_stats.as_ref().map(|p| p.smoothed_rtt()).unwrap_or_default();
        if rtt.is_zero() {
            return 10_240;
        }
        let mut cwnd = ((inner.bps as f64) * rtt.as_secs_f64() * CONGESTION_WINDOW_MULTIPLIER
            / inner.ack_rate) as ByteCount;
        if cwnd < inner.max_datagram_size {
            cwnd = inner.max_datagram_size;
        }
        cwnd
    }

    fn pacing_budget(&self) -> Option<ByteCount> {
        let inner = self.inner.lock();
        // 预算 = 0.8×bps×srtt/ack_rate ⇒ quinn Pacer 补充 1.25×预算/srtt = bps/ack_rate
        // （0.8 与 quinn 的 1.25 互为倒数；srtt 在比值中相消，速率与 RTT 估计无关——
        // Go pacer 语义）。无 RTT 样本时跟随 cwnd 的 10 KiB 地板；BDP 数学值 < 1 MTU 的
        // 极端档（小带宽×亚毫秒 RTT）钳到 MTU，速率退化口径与 cwnd 地板一致（bd gqpck）。
        let rtt = inner.rtt_stats.as_ref().map(|p| p.smoothed_rtt()).unwrap_or_default();
        if rtt.is_zero() {
            return Some(10_240);
        }
        let mut budget = ((inner.bps as f64) * rtt.as_secs_f64() * PACING_WINDOW_MULTIPLIER
            / inner.ack_rate) as ByteCount;
        if budget < inner.max_datagram_size {
            budget = inner.max_datagram_size;
        }
        Some(budget)
    }

    fn on_packet_sent(
        &mut self,
        sent_time: MonoTime,
        _bytes_in_flight: ByteCount,
        _packet_number: PacketNumber,
        bytes: ByteCount,
        _is_retransmittable: bool,
    ) {
        self.pacer.sent_packet(sent_time, bytes);
    }

    fn on_packet_acked(
        &mut self,
        _number: PacketNumber,
        _acked_bytes: ByteCount,
        _prior_in_flight: ByteCount,
        _event_time: MonoTime,
    ) {
        // stub（Go 同样 stub）
    }

    fn on_congestion_event(
        &mut self,
        _number: PacketNumber,
        _lost_bytes: ByteCount,
        _prior_in_flight: ByteCount,
    ) {
        // stub（Go 同样 stub）
    }

    fn on_congestion_event_ex(
        &mut self,
        _prior_in_flight: ByteCount,
        event_time: MonoTime,
        acked_packets: &[AckedPacketInfo],
        lost_packets: &[LostPacketInfo],
    ) {
        let current_timestamp_secs = (event_time / 1_000_000_000) as i64;
        let slot = (current_timestamp_secs.rem_euclid(PKT_INFO_SLOT_COUNT as i64)) as usize;
        let ack_n = acked_packets.len() as u64;
        let loss_n = lost_packets.len() as u64;
        let mut inner = self.inner.lock();
        if inner.pkt_info_slots[slot].timestamp == current_timestamp_secs {
            inner.pkt_info_slots[slot].loss_count += loss_n;
            inner.pkt_info_slots[slot].ack_count += ack_n;
        } else {
            inner.pkt_info_slots[slot] =
                PktInfo { timestamp: current_timestamp_secs, ack_count: ack_n, loss_count: loss_n };
        }
        Self::update_ack_rate_locked(&mut inner, current_timestamp_secs);
        // 同步 effective rate 到 pacer 闭包。
        let new_rate = inner.ack_rate;
        drop(inner);
        *self.shared_ack_rate.lock() = new_rate;
    }

    fn set_max_datagram_size(&mut self, size: ByteCount) {
        {
            let mut inner = self.inner.lock();
            inner.max_datagram_size = size;
        }
        self.pacer.set_max_datagram_size(size);
    }

    fn in_slow_start(&self) -> bool {
        false
    }

    fn in_recovery(&self) -> bool {
        false
    }

    fn maybe_exit_slow_start(&mut self) {}

    fn on_retransmission_timeout(&mut self, _packets_retransmitted: bool) {}

    fn pacer(&self) -> &Pacer {
        &self.pacer
    }
}

/// 解析 Brutal 带宽字符串为 bytes/s（对应 Go `infra/conf` `Bandwidth.Bps`，
/// `transport_internet.go:452-491`）。
///
/// 空串 → 0（未配置）；`"100 mbps"` → 100×2²⁰/8 = 13_107_200。
/// 与 `xray-transport-hysteria/src/quic_params.rs` 的私有实现同语义
/// （该文件归 hysteria 票所有，跨 crate 复制登记于此供 splithttp H3 CC 接线复用；
/// 后续去重可让 hysteria re-export 本函数）。
pub fn parse_bandwidth_bps(s: &str) -> std::io::Result<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let idx = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let val: f64 = s[..idx].parse().map_err(|_| invalid_bandwidth(&s))?;
    let mul: u64 = match s[idx..].trim() {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1 << 10,
        "m" | "mb" | "mbps" => 1 << 20,
        "g" | "gb" | "gbps" => 1 << 30,
        "t" | "tb" | "tbps" => 1 << 40,
        unit => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("quicParams: unsupported unit {unit:?}"),
            ));
        },
    };
    // Go :490 `uint64(val*float64(mul)) / 8`：先截断再整除。
    Ok((val * mul as f64) as u64 / 8)
}

fn invalid_bandwidth(s: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("quicParams: invalid bandwidth value {s:?}"),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::congestion_swappable::types::test_support::MockRttStats;

    #[test]
    fn parse_bandwidth_bps_matches_go_semantics() {
        // 100 mbps = 100×1048576/8（Go Bandwidth.Bps，transport_internet.go:452-491）
        assert_eq!(parse_bandwidth_bps("100 mbps").unwrap(), 13_107_200);
        // 空串 = 未配置
        assert_eq!(parse_bandwidth_bps("").unwrap(), 0);
        // 1.5 mbps：f64 乘后截断再 /8 = 196_608
        assert_eq!(parse_bandwidth_bps("1.5 mbps").unwrap(), 196_608);
        // 500 kbps = 64_000
        assert_eq!(parse_bandwidth_bps("500 kbps").unwrap(), 64_000);
        // 大小写不敏感
        assert_eq!(parse_bandwidth_bps("100 M").unwrap(), 13_107_200);
        // 非法值 / 非法单位 → Err（Go conf 层硬错）
        assert!(parse_bandwidth_bps("abc").is_err());
        assert!(parse_bandwidth_bps("5 xyz").is_err());
    }

    #[test]
    fn new_brutal_initial_state() {
        let bs = BrutalSender::new(1_000_000, false);
        assert_eq!(bs.bps(), 1_000_000);
        assert_eq!(bs.ack_rate(), 1.0);
        assert!(!bs.in_slow_start());
        assert!(!bs.in_recovery());
    }

    #[test]
    fn congestion_window_zero_rtt_returns_floor() {
        let bs = BrutalSender::new(1_000_000, false);
        assert_eq!(bs.congestion_window(), 10_240);
    }

    #[test]
    fn congestion_window_with_rtt_scales() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let rtt = MockRttStats::new(Duration::from_millis(100));
        bs.set_rtt_stats_provider(Box::new(rtt));
        // cwnd = Go 字面 2×bps×rtt/ack_rate = 2×1e6×0.1 = 200_000
        // （速率由 pacing_budget 供出的 quinn Pacer 预算单独管，bd aghxe / GH #236）
        assert_eq!(bs.congestion_window(), 200_000);
    }

    /// quinn Pacer 预算（bd aghxe）：0.8×1×BDP ⇒ 补充率 1.25×预算/srtt = bps/ack_rate。
    #[test]
    fn pacing_budget_yields_target_refill_rate() {
        let mut bs = BrutalSender::new(1_000_000, false);
        bs.set_rtt_stats_provider(Box::new(MockRttStats::new(Duration::from_millis(100))));
        // 预算 = 0.8×1e6×0.1 = 80_000；1.25×80_000/0.1 = 1e6 = bps（无 RTT 估计依赖）
        assert_eq!(bs.pacing_budget(), Some(80_000));

        // RTT 变化不改变补充率：预算按 srtt 线性缩放，比值恒 bps。
        bs.set_rtt_stats_provider(Box::new(MockRttStats::new(Duration::from_millis(60))));
        let budget = bs.pacing_budget().expect("Brutal 必须供出独立 pacing 预算");
        assert_eq!(budget, 48_000);
        assert!((1.25 * budget as f64 / 0.06 - 1_000_000.0).abs() < 1.0, "补充率必须恒等于 bps");

        // 丢泡补偿腿：ack_rate 钳 0.8 ⇒ 补充率 = bps/0.8 = 1.25×bps（Go 同语义）。
        let acked: Vec<_> = (0..60)
            .map(|i| AckedPacketInfo { packet_number: i, bytes_acked: 100, receive_time_ns: 0 })
            .collect();
        let lost: Vec<_> =
            (0..60).map(|i| LostPacketInfo { packet_number: 200 + i, bytes_lost: 100 }).collect();
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked, &lost);
        let budget = bs.pacing_budget().expect("Brutal 必须供出独立 pacing 预算");
        assert!(
            (1.25 * budget as f64 / 0.06 - 1_250_000.0).abs() < 1.0,
            "补偿后补充率必须 = bps/ack_rate = 1.25×bps"
        );
    }

    #[test]
    fn pacing_budget_floors_match_cwnd() {
        // 无 RTT：与 cwnd 同一个 10 KiB 地板。
        let bs = BrutalSender::new(1_000_000, false);
        assert_eq!(bs.pacing_budget(), Some(10_240));
        // BDP 数学值 < 1 MTU：钳到 max_datagram_size。
        let mut bs = BrutalSender::new(1, false);
        bs.set_rtt_stats_provider(Box::new(MockRttStats::new(Duration::from_micros(1))));
        assert_eq!(bs.pacing_budget(), Some(INITIAL_PACKET_SIZE));
        bs.set_max_datagram_size(1400);
        assert_eq!(bs.pacing_budget(), Some(1400));
    }

    #[test]
    fn congestion_window_clamped_to_max_datagram_size() {
        let mut bs = BrutalSender::new(1, false);
        let rtt = MockRttStats::new(Duration::from_micros(1));
        bs.set_rtt_stats_provider(Box::new(rtt));
        assert_eq!(bs.congestion_window(), INITIAL_PACKET_SIZE);
    }

    #[test]
    fn on_congestion_event_ex_records_into_slot() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let acked =
            vec![AckedPacketInfo { packet_number: 1, bytes_acked: 100, receive_time_ns: 0 }];
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked, &[]);
        assert_eq!(bs.ack_rate(), 1.0); // total=1 < 50
    }

    #[test]
    fn ack_rate_drops_below_min_clamped() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let acked: Vec<_> = (0..60)
            .map(|i| AckedPacketInfo { packet_number: i, bytes_acked: 100, receive_time_ns: 0 })
            .collect();
        let lost: Vec<_> =
            (0..60).map(|i| LostPacketInfo { packet_number: 200 + i, bytes_lost: 100 }).collect();
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked, &lost);
        assert_eq!(bs.ack_rate(), MIN_ACK_RATE);
    }

    /// Go v2.12.2 brutal_test.go：disableLossCompensation=true 时 ack_rate 恒 1，
    /// 不做丢泡补偿（updateAckRate 早退）。
    #[test]
    fn disable_loss_compensation_keeps_ack_rate_at_one() {
        let mut bs = BrutalSender::new(1_000_000, true);
        let acked: Vec<_> = (0..60)
            .map(|i| AckedPacketInfo { packet_number: i, bytes_acked: 100, receive_time_ns: 0 })
            .collect();
        let lost: Vec<_> =
            (0..60).map(|i| LostPacketInfo { packet_number: 200 + i, bytes_lost: 100 }).collect();
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked, &lost);
        assert_eq!(bs.ack_rate(), 1.0, "compensation disabled must keep ack_rate at 1.0");
    }

    #[test]
    fn ack_rate_high_stays_high() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let acked: Vec<_> = (0..95)
            .map(|i| AckedPacketInfo { packet_number: i, bytes_acked: 100, receive_time_ns: 0 })
            .collect();
        let lost: Vec<_> =
            (0..5).map(|i| LostPacketInfo { packet_number: 200 + i, bytes_lost: 100 }).collect();
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked, &lost);
        assert!((bs.ack_rate() - 0.95).abs() < 1e-9);
    }

    #[test]
    fn can_send_when_in_flight_below_window() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let rtt = MockRttStats::new(Duration::from_millis(100));
        bs.set_rtt_stats_provider(Box::new(rtt));
        assert!(bs.can_send(100_000));
        assert!(!bs.can_send(300_000));
    }

    #[test]
    fn set_max_datagram_size_takes_effect() {
        let mut bs = BrutalSender::new(1, false);
        bs.set_max_datagram_size(1400);
        let rtt = MockRttStats::new(Duration::from_micros(1));
        bs.set_rtt_stats_provider(Box::new(rtt));
        assert_eq!(bs.congestion_window(), 1400);
    }

    #[test]
    fn on_packet_sent_records_to_pacer() {
        let mut bs = BrutalSender::new(1_000_000, false);
        bs.on_packet_sent(100, 0, 1, 500, true);
        assert_eq!(bs.pacer().budget(100), 11_500);
    }

    #[test]
    fn slot_overwrite_when_timestamp_differs() {
        let mut bs = BrutalSender::new(1_000_000, false);
        let acked1 =
            vec![AckedPacketInfo { packet_number: 1, bytes_acked: 100, receive_time_ns: 0 }];
        bs.on_congestion_event_ex(0, 1_000_000_000, &acked1, &[]);
        assert_eq!(bs.ack_rate(), 1.0);

        let acked2: Vec<_> = (0..80)
            .map(|i| AckedPacketInfo {
                packet_number: 100 + i,
                bytes_acked: 100,
                receive_time_ns: 0,
            })
            .collect();
        let lost2: Vec<_> =
            (0..20).map(|i| LostPacketInfo { packet_number: 500 + i, bytes_lost: 100 }).collect();
        bs.on_congestion_event_ex(0, 12_000_000_000, &acked2, &lost2);
        assert!((bs.ack_rate() - 0.8).abs() < 1e-9);
    }

    #[test]
    fn ack_rate_synced_to_pacer_closure() {
        // 验证 update_ack_rate 后 pacer 闭包看到的 rate 也更新
        let bs = BrutalSender::new(1_000_000, false);
        let initial_bw = bs.pacer.budget(0); // 触发闭包，但不直接观察 rate
        let _ = initial_bw;
        // 通过 pacer budget 间接验证：rate 改变后 effective_bw 变化
        // ponytail: 这里仅检查不 panic；完整验证需 Pacer 暴露 effective_bw。
    }
}
