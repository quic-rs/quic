//! Multi-flow congestion-control fairness simulations on a shared finite-buffer bottleneck:
//! - BBRv3 vs BBRv3 (simultaneous and staggered arrival, Jain's fairness index).
//! - BBRv3 vs RFC 9438 CUBIC coexistence on both clean and lossy drop-tail bottlenecks.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use quic_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quic_core::{
    Connection, ConnectionConfig, ConnectionId, ConnectionState, Role, StreamDirection, StreamId,
};
use quic_crypto::{CipherSuite, QuicVersion, TrafficSecret};
use quic_sim::SimRng;

const SLOT_COUNT: usize = 256;
const SLOT_SIZE: usize = 1600;

#[derive(Debug, Eq, PartialEq)]
struct WirePacket {
    deliver_at: InstantNs,
    seq: u64,
    flow: usize,
    to_server: bool,
    ecn: EcnCodepoint,
    bytes: Vec<u8>,
}

impl Ord for WirePacket {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .deliver_at
            .cmp(&self.deliver_at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for WirePacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Shared FIFO drop-tail bottleneck link (forward path congested, reverse ACK path uncongested).
struct SharedBottleneck {
    bw_bps: u64,
    one_way_delay: DurationNs,
    queue_cap_bytes: u64,
    random_loss_ppm: u32,
    rng: SimRng,
    fwd_busy_until: InstantNs,
    next_seq: u64,
    wire: BinaryHeap<WirePacket>,
    dropped_tail: u64,
    dropped_random: u64,
}

impl SharedBottleneck {
    fn new(
        bw_bps: u64,
        one_way_delay: DurationNs,
        queue_cap_bytes: u64,
        random_loss_ppm: u32,
        seed: u64,
    ) -> Self {
        Self {
            bw_bps,
            one_way_delay,
            queue_cap_bytes,
            random_loss_ppm,
            rng: SimRng::new(seed),
            fwd_busy_until: InstantNs::ZERO,
            next_seq: 0,
            wire: BinaryHeap::new(),
            dropped_tail: 0,
            dropped_random: 0,
        }
    }

    fn enqueue(
        &mut self,
        arrival: InstantNs,
        flow: usize,
        to_server: bool,
        ecn: EcnCodepoint,
        bytes: Vec<u8>,
        allow_drop: bool,
    ) {
        if allow_drop && self.random_loss_ppm > 0 && self.rng.chance_ppm(self.random_loss_ppm) {
            self.dropped_random += 1;
            return;
        }

        let deliver_at = if to_server {
            // Forward direction passes through the shared finite-buffer bottleneck queue.
            let queued_ns = self
                .fwd_busy_until
                .saturating_duration_since(arrival)
                .as_nanos();
            let queued_bytes =
                ((queued_ns as u128 * self.bw_bps as u128) / 1_000_000_000u128) as u64;
            if allow_drop && queued_bytes.saturating_add(bytes.len() as u64) > self.queue_cap_bytes
            {
                self.dropped_tail += 1;
                return;
            }
            let tx_ns =
                ((bytes.len() as u128 * 1_000_000_000u128) / self.bw_bps as u128).max(1) as u64;
            let finish = self
                .fwd_busy_until
                .max(arrival)
                .saturating_add(DurationNs::from_nanos(tx_ns));
            self.fwd_busy_until = finish;
            finish.saturating_add(self.one_way_delay)
        } else {
            // Reverse path carries lightweight ACKs.
            arrival.saturating_add(self.one_way_delay)
        };

        self.next_seq += 1;
        self.wire.push(WirePacket {
            deliver_at,
            seq: self.next_seq,
            flow,
            to_server,
            ecn,
            bytes,
        });
    }
}

struct QrsFlow {
    client: Box<Connection<2, 128>>,
    server: Box<Connection<2, 128>>,
    pool: Box<SlabPool<SLOT_COUNT, SLOT_SIZE>>,
    stream_id: Option<StreamId>,
    start_at: InstantNs,
    next_client_tx_at: InstantNs,
    bytes_received: u64,
    bytes_in_window: u64,
}

impl QrsFlow {
    fn new(id: u8, start_at: InstantNs) -> Self {
        let c_cid =
            ConnectionId::try_from_slice(&[0x10 + id, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, id])
                .expect("client cid");
        let s_cid =
            ConnectionId::try_from_slice(&[0xa0 + id, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, id])
                .expect("server cid");

        let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
            .with_high_throughput_profile();
        let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
            .with_high_throughput_profile();
        let c_tp = c_cfg.local_transport_params;
        let s_tp = s_cfg.local_transport_params;

        let mut client = Box::new(Connection::new(c_cfg, s_cid, start_at).expect("client"));
        let mut server = Box::new(Connection::new(s_cfg, s_cid, start_at).expect("server"));

        let hs_c = TrafficSecret::new([0x21u8.wrapping_add(id); 32]);
        let hs_s = TrafficSecret::new([0x22u8.wrapping_add(id); 32]);
        let app_c = TrafficSecret::new([0x41u8.wrapping_add(id); 32]);
        let app_s = TrafficSecret::new([0x42u8.wrapping_add(id); 32]);
        let suite = CipherSuite::Aes128GcmSha256;

        client
            .install_handshake_keys(
                hs_c.derive_key_set(QuicVersion::V1, suite)
                    .expect("c hs tx"),
                hs_s.derive_key_set(QuicVersion::V1, suite)
                    .expect("c hs rx"),
            )
            .expect("c hs");
        server
            .install_handshake_keys(
                hs_s.derive_key_set(QuicVersion::V1, suite)
                    .expect("s hs tx"),
                hs_c.derive_key_set(QuicVersion::V1, suite)
                    .expect("s hs rx"),
            )
            .expect("s hs");
        client
            .install_application_secrets(suite, app_c, app_s)
            .expect("c app");
        server
            .install_application_secrets(
                suite,
                TrafficSecret::new([0x42u8.wrapping_add(id); 32]),
                TrafficSecret::new([0x41u8.wrapping_add(id); 32]),
            )
            .expect("s app");
        client.apply_peer_transport_params(s_tp).expect("c tp");
        server.apply_peer_transport_params(c_tp).expect("s tp");
        client.confirm_handshake().expect("c confirm");
        server.confirm_handshake().expect("s confirm");

        Self {
            client,
            server,
            pool: SlabPool::new_boxed(),
            stream_id: None,
            start_at,
            next_client_tx_at: start_at,
            bytes_received: 0,
            bytes_in_window: 0,
        }
    }

    fn step_tx(
        &mut self,
        now: InstantNs,
        flow_idx: usize,
        link: &mut SharedBottleneck,
        payload_chunk: &[u8],
    ) {
        if now < self.start_at {
            return;
        }
        let established = self.client.state() == ConnectionState::Established;
        if established && self.stream_id.is_none() {
            self.stream_id = Some(
                self.client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open uni stream"),
            );
        }
        if let Some(sid) = self.stream_id {
            let _ = self.client.stream_write(sid, payload_chunk, false);
        }

        // Respect BBRv3's EDT pacing schedule (2 ms SO_TXTIME horizon): do not poll new client
        // transmissions while the previously scheduled departure time is still beyond the horizon.
        let horizon = now.saturating_add(DurationNs::from_millis(2));
        if self.next_client_tx_at <= horizon {
            for _ in 0..32 {
                let Ok(Some(tx)) = self.client.poll_transmit(&self.pool, now) else {
                    break;
                };
                let bytes = self.pool.view(tx.buf).expect("view")[..usize::from(tx.len)].to_vec();
                let _ = self.pool.release(tx.buf);
                let depart = tx.tx_time.map_or(now, |p| p.instant().max(now));
                self.next_client_tx_at = depart;
                link.enqueue(depart, flow_idx, true, tx.ecn, bytes, established);
                if depart > horizon {
                    break;
                }
            }
        }
        for _ in 0..32 {
            let Ok(Some(tx)) = self.server.poll_transmit(&self.pool, now) else {
                break;
            };
            let bytes = self.pool.view(tx.buf).expect("view")[..usize::from(tx.len)].to_vec();
            let _ = self.pool.release(tx.buf);
            let depart = tx.tx_time.map_or(now, |p| p.instant().max(now));
            link.enqueue(depart, flow_idx, false, tx.ecn, bytes, established);
        }
    }

    fn deliver(
        &mut self,
        now: InstantNs,
        to_server: bool,
        ecn: EcnCodepoint,
        bytes: Vec<u8>,
        measure_from: InstantNs,
        scratch: &mut [u8],
    ) {
        let buf = self.pool.alloc().expect("alloc rx slot");
        {
            let mut v = self.pool.view_mut(buf).expect("view mut");
            v.extend_tail(bytes.len())
                .expect("extend tail")
                .copy_from_slice(&bytes);
        }
        let rx = RxDatagram {
            buf,
            len: bytes.len() as u16,
            path_id: 0,
            rx_time: now,
            ecn,
        };
        if to_server {
            let _ = self.server.on_rx_datagram(&self.pool, rx);
            if let Some(sid) = self.stream_id {
                while let Ok((n, _)) = self.server.read_stream(sid, scratch) {
                    if n == 0 {
                        break;
                    }
                    self.bytes_received += n as u64;
                    if now >= measure_from {
                        self.bytes_in_window += n as u64;
                    }
                }
            }
        } else {
            let _ = self.client.on_rx_datagram(&self.pool, rx);
        }
    }

    fn on_timeout(&mut self, now: InstantNs) {
        if now < self.start_at {
            return;
        }
        if self.client.next_timeout().is_some_and(|t| t <= now) {
            self.client.on_timeout(now);
        }
        if self.server.next_timeout().is_some_and(|t| t <= now) {
            self.server.on_timeout(now);
        }
    }
}

/// Faithful RFC 9438 CUBIC flow sharing the same `SharedBottleneck` packet queue.
struct CubicFlow {
    mss: u64,
    cwnd: f64,
    ssthresh: f64,
    w_max: f64,
    epoch_start: Option<InstantNs>,
    next_pn: u64,
    largest_acked: u64,
    recovery_end_pn: u64,
    in_flight: Vec<(u64, InstantNs, u64)>,
    bytes_in_flight: u64,
    bytes_received: u64,
    bytes_in_window: u64,
    rtt_ns: u64,
}

impl CubicFlow {
    fn new(mss: u64) -> Self {
        Self {
            mss,
            cwnd: (10 * mss) as f64,
            ssthresh: f64::MAX,
            w_max: 0.0,
            epoch_start: None,
            next_pn: 1,
            largest_acked: 0,
            recovery_end_pn: 0,
            in_flight: Vec::new(),
            bytes_in_flight: 0,
            bytes_received: 0,
            bytes_in_window: 0,
            rtt_ns: 20_000_000,
        }
    }

    fn step_tx(&mut self, now: InstantNs, flow_idx: usize, link: &mut SharedBottleneck) {
        // Detect time-based losses (RFC 9002 9/8 * RTT).
        let loss_delay = (self.rtt_ns * 9 / 8).max(1_000_000);
        let mut lost_any = false;
        let mut i = 0;
        while i < self.in_flight.len() {
            let (pn, sent_at, sz) = self.in_flight[i];
            let pkt_lost = self.largest_acked >= pn + 3;
            let time_lost = self.largest_acked > pn
                && now.saturating_duration_since(sent_at).as_nanos() >= loss_delay;
            if pkt_lost || time_lost {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(sz);
                self.in_flight.swap_remove(i);
                if pn > self.recovery_end_pn {
                    lost_any = true;
                }
            } else {
                i += 1;
            }
        }
        if lost_any {
            self.on_congestion_event(now);
        }

        // PTO fallback if completely stalled.
        if self.in_flight.is_empty() && self.bytes_in_flight == 0 {
            // Ready to transmit immediately.
        } else if let Some(&(_, oldest, _)) = self.in_flight.iter().min_by_key(|x| x.1)
            && now.saturating_duration_since(oldest).as_nanos() > self.rtt_ns.saturating_mul(3)
        {
            self.in_flight.clear();
            self.bytes_in_flight = 0;
            self.on_congestion_event(now);
        }

        let mut sent = 0;
        while self.bytes_in_flight + self.mss <= self.cwnd as u64 && sent < 32 {
            let pn = self.next_pn;
            self.next_pn += 1;
            self.in_flight.push((pn, now, self.mss));
            self.bytes_in_flight += self.mss;
            let mut pkt = vec![0u8; self.mss as usize];
            pkt[..8].copy_from_slice(&pn.to_be_bytes());
            link.enqueue(now, flow_idx, true, EcnCodepoint::NotEct, pkt, true);
            sent += 1;
        }
    }

    fn on_congestion_event(&mut self, now: InstantNs) {
        const BETA: f64 = 0.7;
        self.recovery_end_pn = self.next_pn.saturating_sub(1);
        self.w_max = self.cwnd;
        self.cwnd = (self.cwnd * BETA).max((2 * self.mss) as f64);
        self.ssthresh = self.cwnd;
        self.epoch_start = Some(now);
    }

    fn deliver(
        &mut self,
        now: InstantNs,
        flow_idx: usize,
        to_server: bool,
        bytes: Vec<u8>,
        measure_from: InstantNs,
        link: &mut SharedBottleneck,
    ) {
        if to_server {
            self.bytes_received += bytes.len() as u64;
            if now >= measure_from {
                self.bytes_in_window += bytes.len() as u64;
            }
            // Send 8-byte ACK carrying the received packet number.
            let ack = bytes[..8].to_vec();
            link.enqueue(now, flow_idx, false, EcnCodepoint::NotEct, ack, false);
        } else {
            let pn = u64::from_be_bytes(bytes[..8].try_into().expect("ack pn"));
            if pn > self.largest_acked {
                self.largest_acked = pn;
            }
            if let Some(pos) = self.in_flight.iter().position(|x| x.0 == pn) {
                let (_, sent_at, sz) = self.in_flight.swap_remove(pos);
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(sz);
                let sample_rtt = now
                    .saturating_duration_since(sent_at)
                    .as_nanos()
                    .max(1_000_000);
                self.rtt_ns = (self.rtt_ns * 7 + sample_rtt) / 8;

                if self.cwnd < self.ssthresh {
                    self.cwnd += sz as f64;
                } else {
                    // RFC 9438 CUBIC congestion avoidance.
                    const C: f64 = 0.4;
                    const BETA: f64 = 0.7;
                    let epoch = *self.epoch_start.get_or_insert(now);
                    let t_sec = now.saturating_duration_since(epoch).as_nanos() as f64 / 1e9;
                    let rtt_sec = (self.rtt_ns as f64 / 1e9).max(0.001);
                    let w_max_pkts = (self.w_max / self.mss as f64).max(2.0);
                    let k = (w_max_pkts * (1.0 - BETA) / C).cbrt();
                    let dt = t_sec + rtt_sec - k;
                    let w_cubic_pkts = C * dt * dt * dt + w_max_pkts;
                    let cwnd_pkts = (self.cwnd / self.mss as f64).max(2.0);
                    let target_pkts = w_cubic_pkts.max(cwnd_pkts + 1.0 / cwnd_pkts);
                    let inc_pkts = (target_pkts - cwnd_pkts).max(0.0) / cwnd_pkts;
                    self.cwnd += inc_pkts * self.mss as f64;
                }
            }
        }
    }
}

fn jains_fairness(a: f64, b: f64) -> f64 {
    let sum = a + b;
    let sq = a * a + b * b;
    if sq == 0.0 {
        0.0
    } else {
        (sum * sum) / (2.0 * sq)
    }
}

#[test]
fn bbrv3_vs_bbrv3_simultaneous_fairness_on_shared_bottleneck() {
    // 20 Mbps bottleneck (2.5 MB/s), 20 ms base RTT (BDP = 50 KB), 2 BDP = 100 KB queue.
    let bw_bps = 2_500_000u64;
    let one_way = DurationNs::from_millis(10);
    let queue_cap = 100_000u64;
    let mut link = SharedBottleneck::new(bw_bps, one_way, queue_cap, 0, 0xfeed_face_0001);

    let mut flows = [
        QrsFlow::new(1, InstantNs::ZERO),
        QrsFlow::new(2, InstantNs::ZERO),
    ];

    let measure_from = InstantNs::from_millis(1_000);
    let duration = InstantNs::from_millis(4_000);
    let chunk = vec![0xab; 16 * 1024];
    let mut scratch = vec![0u8; 64 * 1024];

    let mut now = InstantNs::ZERO;
    let step = DurationNs::from_millis(1);
    while now <= duration {
        for (idx, f) in flows.iter_mut().enumerate() {
            f.step_tx(now, idx, &mut link, &chunk);
        }
        while let Some(pkt) = link.wire.peek() {
            if pkt.deliver_at > now {
                break;
            }
            let pkt = link.wire.pop().expect("peeked");
            flows[pkt.flow].deliver(
                now,
                pkt.to_server,
                pkt.ecn,
                pkt.bytes,
                measure_from,
                &mut scratch,
            );
        }
        for f in &mut flows {
            f.on_timeout(now);
        }
        now = now.saturating_add(step);
    }

    let b0 = flows[0].bytes_in_window as f64;
    let b1 = flows[1].bytes_in_window as f64;
    let jfi = jains_fairness(b0, b1);
    let window_secs = 3.0;
    let utilization = (b0 + b1) / (bw_bps as f64 * window_secs);

    assert!(
        jfi >= 0.90,
        "BBRv3 vs BBRv3 simultaneous Jain's fairness must be >= 0.90, got {jfi:.3} (flow0={b0}, flow1={b1}, tail_drops={})",
        link.dropped_tail
    );
    assert!(
        utilization >= 0.70,
        "aggregate bottleneck utilization must be >= 70%, got {:.1}% (flow0={b0}, flow1={b1})",
        utilization * 100.0
    );
}

#[test]
fn bbrv3_vs_bbrv3_staggered_join_fairness() {
    // 20 Mbps bottleneck, 20 ms base RTT, 2 BDP queue; Flow 2 joins 1.5 s after Flow 1.
    let bw_bps = 2_500_000u64;
    let one_way = DurationNs::from_millis(10);
    let queue_cap = 100_000u64;
    let mut link = SharedBottleneck::new(bw_bps, one_way, queue_cap, 0, 0xfeed_face_0002);

    let mut flows = [
        QrsFlow::new(1, InstantNs::ZERO),
        QrsFlow::new(2, InstantNs::from_millis(1_500)),
    ];

    // Measure steady-state sharing in [2.5s .. 6.0s] (after 1.0s join convergence).
    let measure_from = InstantNs::from_millis(2_500);
    let duration = InstantNs::from_millis(6_000);
    let chunk = vec![0xcd; 16 * 1024];
    let mut scratch = vec![0u8; 64 * 1024];

    let mut now = InstantNs::ZERO;
    let step = DurationNs::from_millis(1);
    while now <= duration {
        for (idx, f) in flows.iter_mut().enumerate() {
            f.step_tx(now, idx, &mut link, &chunk);
        }
        while let Some(pkt) = link.wire.peek() {
            if pkt.deliver_at > now {
                break;
            }
            let pkt = link.wire.pop().expect("peeked");
            flows[pkt.flow].deliver(
                now,
                pkt.to_server,
                pkt.ecn,
                pkt.bytes,
                measure_from,
                &mut scratch,
            );
        }
        for f in &mut flows {
            f.on_timeout(now);
        }
        now = now.saturating_add(step);
    }

    let b0 = flows[0].bytes_in_window as f64;
    let b1 = flows[1].bytes_in_window as f64;
    let total = b0 + b1;
    let jfi = jains_fairness(b0, b1);
    let late_share = b1 / total.max(1.0);

    assert!(
        late_share >= 0.25 && jfi >= 0.80,
        "late-joining BBRv3 flow must claim fair share without starvation: share={:.1}%, JFI={jfi:.3} (flow0={b0}, flow1={b1}, tail_drops={})",
        late_share * 100.0,
        link.dropped_tail
    );
}

#[test]
fn bbrv3_vs_cubic_coexistence_on_clean_and_lossy_bottleneck() {
    for &(label, random_loss_ppm, min_cubic_share, min_bbr_share) in &[
        ("clean 20Mbps bottleneck", 0u32, 0.20f64, 0.20f64),
        (
            "1% random-loss 20Mbps bottleneck",
            10_000u32,
            0.05f64,
            0.45f64,
        ),
    ] {
        let bw_bps = 2_500_000u64;
        let one_way = DurationNs::from_millis(10);
        let queue_cap = 100_000u64;
        let mut link =
            SharedBottleneck::new(bw_bps, one_way, queue_cap, random_loss_ppm, 0x9988_7766);

        let mut bbr_flow = QrsFlow::new(3, InstantNs::ZERO);
        // Real QUIC connections measure path RTT during the Initial/Handshake exchange before
        // 1-RTT bulk transfer starts; allow one RTT for handshake RTT calibration, then start
        // bulk competition simultaneously at t = 40ms.
        let mut cubic_flow = CubicFlow::new(1400);

        let measure_from = InstantNs::from_millis(1_500);
        let duration = InstantNs::from_millis(6_000);
        let chunk = vec![0xef; 16 * 1024];
        let mut scratch = vec![0u8; 64 * 1024];

        let mut now = InstantNs::ZERO;
        let step = DurationNs::from_millis(1);
        while now <= duration {
            bbr_flow.step_tx(now, 0, &mut link, &chunk);
            if now >= InstantNs::from_millis(40) {
                cubic_flow.step_tx(now, 1, &mut link);
            }

            while let Some(pkt) = link.wire.peek() {
                if pkt.deliver_at > now {
                    break;
                }
                let pkt = link.wire.pop().expect("peeked");
                if pkt.flow == 0 {
                    bbr_flow.deliver(
                        now,
                        pkt.to_server,
                        pkt.ecn,
                        pkt.bytes,
                        measure_from,
                        &mut scratch,
                    );
                } else {
                    cubic_flow.deliver(now, 1, pkt.to_server, pkt.bytes, measure_from, &mut link);
                }
            }
            bbr_flow.on_timeout(now);
            now = now.saturating_add(step);
        }

        let b_bbr = bbr_flow.bytes_in_window as f64;
        let b_cubic = cubic_flow.bytes_in_window as f64;
        let total = b_bbr + b_cubic;
        let bbr_share = b_bbr / total.max(1.0);
        let cubic_share = b_cubic / total.max(1.0);
        let utilization = total / (bw_bps as f64 * 4.5);

        assert!(
            bbr_share >= min_bbr_share && cubic_share >= min_cubic_share,
            "[{label}] unhealthy BBRv3/CUBIC coexistence: bbr={:.1}%, cubic={:.1}%, util={:.1}% (tail_drops={}, rand_drops={})",
            bbr_share * 100.0,
            cubic_share * 100.0,
            utilization * 100.0,
            link.dropped_tail,
            link.dropped_random
        );
        assert!(
            utilization >= 0.65,
            "[{label}] aggregate utilization too low: {:.1}% (bbr={:.1}%, cubic={:.1}%, bbr_cwnd={}, bbr_pacing={}, tail_drops={}, rand_drops={})",
            utilization * 100.0,
            bbr_share * 100.0,
            cubic_share * 100.0,
            bbr_flow.client.metrics().cwnd_bytes,
            bbr_flow.client.metrics().pacing_rate_bps,
            link.dropped_tail,
            link.dropped_random,
        );
    }
}
