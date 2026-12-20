//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = window as f64 * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as _)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // quinn-proto local patch (bd aghxe / GH #236): wait only until the next
        // datagram's budget is available instead of refilling the whole burst
        // bucket. The old target (`capacity`) coupled the pacer to host timer
        // granularity: at 1x-BDP Brutal window (capacity = 2ms of traffic) a
        // ~2.5ms wake period pinned sustained throughput to capacity/period
        // ~0.62-0.85x of target. Waiting for one datagram lets the 1.25x refill
        // keep the bucket supplied while the 1x-BDP cwnd gate enforces the rate.
        // Red-line touch: vendor/quinn-proto (quinn-proto pacing patch).
        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(self.prev + (unscaled_delay / 5) * 4)
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = ((window as u128 * BURST_INTERVAL_NANOS) / rtt) as u64;

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

/// The burst interval
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1500, 1500, 3000, old_instant)
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Bucket drained (tokens == 0): delay until one datagram's budget is
        // available, not until the whole capacity refills.
        // 4/5 * rtt * mtu / window = 4/5 * 50ms * 1000 / 2_000_000 = 20us.
        let pace_duration = Duration::from_micros(20);

        assert_eq!(
            pacer
                .delay(rtt, mtu as u64, mtu, window, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Half of one datagram's budget: still delayed, deadline unchanged.
        let half = old_instant + pace_duration / 2;
        assert_eq!(
            pacer.delay(rtt, mtu as u64, mtu, window, half),
            Some(old_instant + pace_duration)
        );
        assert_eq!(pacer.tokens, mtu as u64 / 2);

        // One datagram's budget available: sendable immediately.
        assert_eq!(
            pacer.delay(rtt, mtu as u64, mtu, window, old_instant + pace_duration),
            None
        );
        assert_eq!(pacer.tokens, mtu as u64);
        pacer.on_transmit(mtu);
        assert_eq!(pacer.tokens, 0);

        // Refill all capacity by waiting for a full bucket refill.
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + Duration::from_millis(3)
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn delay_targets_next_datagram_budget() {
        // Production window: 100 Mbps ("100 mbps" = 104.86 Mbps) x 60 ms RTT.
        let target_rate = 13_107_200u64; // bytes/s
        let rtt = Duration::from_millis(60);
        let mtu = 1472u16;
        let window = target_rate * rtt.as_millis() as u64 / 1000;
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        while pacer.delay(rtt, mtu as u64, mtu, window, now).is_none() {
            pacer.on_transmit(mtu);
        }

        // Old implementation targeted refilling the whole 2 ms capacity
        // (~1.6 ms). The first datagram needs only mtu/window of an RTT:
        // 4/5 * 60ms * 1472 / 786432 ~= 90 us.
        let wait = pacer
            .delay(rtt, mtu as u64, mtu, window, now)
            .expect("must wait for next datagram budget")
            .duration_since(now);
        assert!(
            wait < Duration::from_millis(1),
            "next-datagram deadline must not wait for the full burst bucket: {wait:?}"
        );
    }

    /// Deterministic model of quinn's send loop: 1x-BDP cwnd gate, token-bucket
    /// pacing, ACK-every-2-packets with delayed-ACK timeout, and a coarse timer
    /// whose wake is rounded up to 1 ms and arrives `WAKE_LATENCY` late.
    ///
    /// Old pacer: draining the bucket delayed until the 2 ms bucket refilled
    /// (~1.6 ms deadline -> ~2.5 ms wake period), pinning throughput to
    /// capacity/period (~0.8x target). New pacer: deadline is one datagram's
    /// budget (~0.1 ms -> next 1 ms tick), so the 1.25x refill keeps up and the
    /// 1x-BDP cwnd gate enforces the target rate.
    #[test]
    fn coarse_timer_wake_preserves_target_rate() {
        use std::collections::VecDeque;

        const TARGET_RATE: u64 = 13_107_200; // bytes/s (100 Mbps binary)
        const MTU: u16 = 1472;
        const RTT: Duration = Duration::from_millis(20);
        const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
        const WAKE_LATENCY: Duration = Duration::from_micros(800);
        const SIM_DURATION: Duration = Duration::from_secs(3);
        const WARMUP: Duration = Duration::from_millis(500);

        let window = TARGET_RATE * RTT.as_millis() as u64 / 1000;
        let seg = u64::from(MTU);
        // Quinn's cwnd gate compares `in_flight + bytes_to_send >= window()`
        // where the bridge reports `cwnd + mtu`.
        let cwnd_window = window + seg;

        let epoch = Instant::now();
        let mut pacer = Pacer::new(RTT, cwnd_window, MTU, epoch);
        let mut now = Duration::ZERO;
        let mut in_flight = 0u64;
        let mut sent_total = 0u64;
        let mut sent_at_warmup = 0u64;
        // (sender receipt time, bytes acked)
        let mut acks: VecDeque<(Duration, u64)> = VecDeque::new();
        // Pending ACK at receiver: (packet count, bytes, first-arrival-at-receiver)
        let mut pending = (0u64, 0u64, None::<Duration>);
        let mut timer: Option<Duration> = None;

        let ceil_ms = |t: Duration| {
            Duration::from_millis(t.as_millis() as u64)
                + if t.subsec_nanos() % 1_000_000 == 0 {
                    Duration::ZERO
                } else {
                    Duration::from_millis(1)
                }
        };

        while now < SIM_DURATION {
            // Deliver ACKs due at `now`.
            while acks.front().is_some_and(|(due, _)| *due <= now) {
                let (_, bytes) = acks.pop_front().expect("front checked due");
                in_flight = in_flight.saturating_sub(bytes);
            }
            // Receiver max_ack_delay timeout for an odd pending packet:
            // timer fires MAX_ACK_DELAY after arrival, ACK needs RTT/2 back.
            if pending.0 > 0
                && pending
                    .2
                    .is_some_and(|first_arrival| now >= first_arrival + MAX_ACK_DELAY + RTT / 2)
            {
                in_flight = in_flight.saturating_sub(pending.1);
                pending = (0, 0, None);
            }
            // Poll transmit.
            loop {
                if in_flight + seg >= cwnd_window {
                    break;
                }
                match pacer.delay(RTT, seg, MTU, cwnd_window, epoch + now) {
                    None => {
                        pacer.on_transmit(MTU);
                        in_flight += seg;
                        sent_total += seg;
                        if pending.2.is_none() {
                            // First arrival at the receiver (RTT/2 one-way).
                            pending.2 = Some(now + RTT / 2);
                        }
                        pending.0 += 1;
                        pending.1 += seg;
                        if pending.0 > 1 {
                            // ACK due back at sender after one full RTT.
                            acks.push_back((now + RTT, pending.1));
                            pending = (0, 0, None);
                        }
                    }
                    Some(deadline) => {
                        let offset = deadline.saturating_duration_since(epoch).max(now);
                        timer = Some(ceil_ms(offset) + WAKE_LATENCY);
                        break;
                    }
                }
            }
            if sent_at_warmup == 0 && now >= WARMUP {
                sent_at_warmup = sent_total;
            }
            // Advance to the next event.
            let next_ack = acks.front().map(|(due, _)| *due);
            let next_max_ack = if pending.0 > 0 {
                pending.2.map(|first_arrival| first_arrival + MAX_ACK_DELAY + RTT / 2)
            } else {
                None
            };
            let next_timer = timer.filter(|t| *t > now);
            let next = [next_ack, next_max_ack, next_timer, Some(SIM_DURATION)]
                .into_iter()
                .flatten()
                .min()
                .expect("at least SIM_DURATION remains");
            now = if next > now { next } else { now + Duration::from_micros(1) };
        }

        let elapsed = (SIM_DURATION - WARMUP).as_secs_f64();
        let steady = (sent_total - sent_at_warmup) as f64 / elapsed;
        let ratio = steady / TARGET_RATE as f64;
        assert!(
            ratio >= 0.95,
            "coarse timer wakes must not pin throughput below target: {ratio:.3}x"
        );
        assert!(
            ratio <= 1.10,
            "cwnd gate must bound the rate near target: {ratio:.3}x"
        );
    }
}
