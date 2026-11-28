//! Deterministic discrete-event network simulator for [`quon-core`](quon_core).
//!
//! Drives two Sans-I/O [`Connection`] instances over virtual multi-path links with
//! configurable latency, jitter, bandwidth serialization delay, loss, reordering,
//! ECN-CE marking, and mid-flight blackholes while tracking every [`SlabPool`] buffer
//! handle for leak-free completion-first behavior.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};

use quon_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quon_core::{Connection, ConnectionEvent, PathId};

/// Default simulator slab pool slot count per endpoint.
pub const SIM_SLOTS: usize = 32;

/// Default simulator slab pool slot size in bytes.
pub const SIM_SLOT_SIZE: usize = 1500;

/// Deterministic SplitMix64 PRNG (zero external dependencies, platform-identical sequences).
#[derive(Debug, Clone)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    /// Creates a new PRNG seeded with `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns `true` with probability `ppm / 1_000_000`.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        (self.next_u64() % 1_000_000) < u64::from(ppm)
    }

    /// Returns a uniform random `u64` in `0..upper` (or `0` if `upper == 0`).
    pub fn range(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            0
        } else {
            self.next_u64() % upper
        }
    }
}

/// Configurable network characteristics for a single simulated multipath link.
#[derive(Debug, Clone, Copy)]
pub struct LinkProfile {
    /// One-way propagation delay.
    pub one_way_latency: DurationNs,
    /// Maximum additive uniform jitter per packet.
    pub jitter_max: DurationNs,
    /// Random packet drop probability in parts per million (`0..=1_000_000`).
    pub loss_rate_ppm: u32,
    /// Probability of delaying a packet by an extra `one_way_latency / 2` to induce reordering.
    pub reorder_rate_ppm: u32,
    /// Probability of marking an ECT packet as ECN Congestion Experienced (`CE`).
    pub ecn_ce_rate_ppm: u32,
    /// Optional bottleneck link bandwidth in bytes per second (adds serialization/queue delay).
    pub bandwidth_bps: Option<u64>,
    /// If `true`, all packets traversing this path are silently dropped (simulates outage).
    pub blackhole: bool,
}

impl Default for LinkProfile {
    fn default() -> Self {
        Self {
            one_way_latency: DurationNs::from_millis(10),
            jitter_max: DurationNs::ZERO,
            loss_rate_ppm: 0,
            reorder_rate_ppm: 0,
            ecn_ce_rate_ppm: 0,
            bandwidth_bps: None,
            blackhole: false,
        }
    }
}

/// Direction of an in-flight simulated datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From Client to Server.
    ClientToServer,
    /// From Server to Client.
    ServerToClient,
}

#[derive(Debug, Clone)]
struct InFlightPacket {
    deliver_at: InstantNs,
    seq: u64,
    direction: Direction,
    path_id: PathId,
    ecn: EcnCodepoint,
    bytes: Vec<u8>,
}

impl PartialEq for InFlightPacket {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}

impl Eq for InFlightPacket {}

impl PartialOrd for InFlightPacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InFlightPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering so `BinaryHeap` pops the earliest `(deliver_at, seq)` first.
        other
            .deliver_at
            .cmp(&self.deliver_at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// Summary metrics collected during a deterministic simulation run.
#[derive(Debug, Clone, Default)]
pub struct SimStats {
    /// Total packets emitted by the client.
    pub client_tx_packets: u64,
    /// Total packets emitted by the server.
    pub server_tx_packets: u64,
    /// Total packets dropped by simulated links (loss or blackhole).
    pub dropped_packets: u64,
    /// Total packets marked with ECN-CE by simulated links.
    pub ecn_ce_marked: u64,
    /// Deterministic FNV-1a digest of all transmitted/delivered packet metadata.
    pub trace_hash: u64,
    /// Last `SO_TXTIME` pacing timestamp emitted by the client per path (monotonicity check).
    pub last_client_tx_time: BTreeMap<PathId, InstantNs>,
    /// Whether any client pacing timestamp violated monotonicity.
    pub pacing_monotonic_violations: u64,
    /// Number of client `on_rx_datagram` calls that returned an error.
    pub client_rx_errors: u64,
    /// Number of server `on_rx_datagram` calls that returned an error.
    pub server_rx_errors: u64,
}

/// Deterministic two-endpoint QUIC simulator with per-endpoint `SlabPool`s and multipath links.
#[derive(Debug)]
pub struct SimHarness<const MAX_PATHS: usize = 4, const MAX_INFLIGHT: usize = 64> {
    /// Client Sans-I/O connection.
    pub client: Box<Connection<MAX_PATHS, MAX_INFLIGHT>>,
    /// Server Sans-I/O connection.
    pub server: Box<Connection<MAX_PATHS, MAX_INFLIGHT>>,
    /// Client zero-copy buffer pool.
    pub client_pool: Box<SlabPool<SIM_SLOTS, SIM_SLOT_SIZE>>,
    /// Server zero-copy buffer pool.
    pub server_pool: Box<SlabPool<SIM_SLOTS, SIM_SLOT_SIZE>>,
    /// Events observed on the client.
    pub client_events: Vec<ConnectionEvent>,
    /// Events observed on the server.
    pub server_events: Vec<ConnectionEvent>,
    /// Aggregate simulation telemetry and trace digest.
    pub stats: SimStats,

    now: InstantNs,
    rng: SimRng,
    next_seq: u64,
    links: BTreeMap<PathId, LinkProfile>,
    link_busy_until: BTreeMap<(PathId, bool), InstantNs>,
    wire: BinaryHeap<InFlightPacket>,
}

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> SimHarness<MAX_PATHS, MAX_INFLIGHT> {
    /// Creates a new deterministic simulator seeded with `seed`.
    #[must_use]
    pub fn new(
        client: Connection<MAX_PATHS, MAX_INFLIGHT>,
        server: Connection<MAX_PATHS, MAX_INFLIGHT>,
        seed: u64,
    ) -> Self {
        let mut links = BTreeMap::new();
        links.insert(PathId::PRIMARY, LinkProfile::default());
        Self {
            client: Box::new(client),
            server: Box::new(server),
            client_pool: Box::new(SlabPool::new()),
            server_pool: Box::new(SlabPool::new()),
            client_events: Vec::new(),
            server_events: Vec::new(),
            stats: SimStats {
                trace_hash: 0xcbf2_9ce4_8422_2325,
                ..SimStats::default()
            },
            now: InstantNs::ZERO,
            rng: SimRng::new(seed),
            next_seq: 0,
            links,
            link_busy_until: BTreeMap::new(),
            wire: BinaryHeap::new(),
        }
    }

    /// Returns the current virtual simulation timestamp.
    #[must_use]
    pub const fn now(&self) -> InstantNs {
        self.now
    }

    /// Configures or updates the link profile for `path_id`.
    pub fn set_link(&mut self, path_id: PathId, profile: LinkProfile) {
        self.links.insert(path_id, profile);
    }

    /// Toggles blackhole outage on `path_id`.
    pub fn set_blackhole(&mut self, path_id: PathId, blackhole: bool) {
        self.links.entry(path_id).or_default().blackhole = blackhole;
    }

    /// Advances the discrete-event simulation up to `deadline`, draining all transmissions,
    /// packet arrivals, and RFC 9002 timers deterministically.
    pub fn run_until(&mut self, deadline: InstantNs) {
        // Initial flush at current timestamp.
        self.flush_transmits();
        self.drain_events();

        loop {
            let next_pkt = self.wire.peek().map(|p| p.deliver_at);
            let next_client_timer = self.client.next_timeout();
            let next_server_timer = self.server.next_timeout();

            let next_event = [next_pkt, next_client_timer, next_server_timer]
                .into_iter()
                .flatten()
                .min();

            let Some(next_time) = next_event else {
                self.now = self.now.max(deadline);
                break;
            };
            if next_time > deadline {
                self.now = deadline;
                break;
            }

            self.now = self.now.max(next_time);

            // 1. Deliver all packets scheduled at or before `self.now`.
            while let Some(pkt) = self.wire.peek() {
                if pkt.deliver_at > self.now {
                    break;
                }
                let pkt = self.wire.pop().expect("peeked packet exists");
                self.deliver_packet(pkt);
            }

            // 2. Fire any expired client/server timeouts.
            if let Some(t) = self.client.next_timeout()
                && t <= self.now
            {
                self.client.on_timeout(self.now);
            }
            if let Some(t) = self.server.next_timeout()
                && t <= self.now
            {
                self.server.on_timeout(self.now);
            }

            // 3. Flush newly generated packets and collect events.
            self.flush_transmits();
            self.drain_events();
        }
    }

    fn flush_transmits(&mut self) {
        // Bound per-tick burst so a single tick cannot loop infinitely on misconfiguration.
        for _ in 0..64 {
            let mut progress = false;

            if let Ok(Some(tx)) = self.client.poll_transmit(&self.client_pool, self.now) {
                progress = true;
                self.stats.client_tx_packets += 1;
                let path_id = PathId(tx.path_id);
                if let Some(edt) = tx.tx_time {
                    if let Some(&prev) = self.stats.last_client_tx_time.get(&path_id)
                        && edt.instant() < prev
                    {
                        self.stats.pacing_monotonic_violations += 1;
                    }
                    self.stats
                        .last_client_tx_time
                        .insert(path_id, edt.instant());
                }
                let bytes = self
                    .client_pool
                    .view(tx.buf)
                    .expect("valid tx buf")
                    .to_vec();
                self.client_pool
                    .release(tx.buf)
                    .expect("release client tx buf");
                let depart_at = tx.tx_time.map_or(self.now, |p| p.instant().max(self.now));
                self.enqueue_wire(Direction::ClientToServer, path_id, depart_at, tx.ecn, bytes);
            }

            if let Ok(Some(tx)) = self.server.poll_transmit(&self.server_pool, self.now) {
                progress = true;
                self.stats.server_tx_packets += 1;
                let path_id = PathId(tx.path_id);
                let bytes = self
                    .server_pool
                    .view(tx.buf)
                    .expect("valid tx buf")
                    .to_vec();
                self.server_pool
                    .release(tx.buf)
                    .expect("release server tx buf");
                let depart_at = tx.tx_time.map_or(self.now, |p| p.instant().max(self.now));
                self.enqueue_wire(Direction::ServerToClient, path_id, depart_at, tx.ecn, bytes);
            }

            if !progress {
                break;
            }
        }
    }

    fn enqueue_wire(
        &mut self,
        direction: Direction,
        path_id: PathId,
        depart_at: InstantNs,
        mut ecn: EcnCodepoint,
        bytes: Vec<u8>,
    ) {
        self.mix_hash(depart_at.as_nanos());
        self.mix_hash(u64::from(path_id.as_u32()));
        self.mix_hash(bytes.len() as u64);

        let profile = self.links.get(&path_id).copied().unwrap_or_default();
        if profile.blackhole || self.rng.chance_ppm(profile.loss_rate_ppm) {
            self.stats.dropped_packets += 1;
            return;
        }

        if ecn.is_ect() && self.rng.chance_ppm(profile.ecn_ce_rate_ppm) {
            ecn = EcnCodepoint::Ce;
            self.stats.ecn_ce_marked += 1;
        }

        // Model optional bottleneck serialization queue.
        let dir_key = (path_id, matches!(direction, Direction::ClientToServer));
        let mut wire_start = depart_at;
        if let Some(bps) = profile.bandwidth_bps {
            let busy = self
                .link_busy_until
                .get(&dir_key)
                .copied()
                .unwrap_or(InstantNs::ZERO);
            wire_start = wire_start.max(busy);
            let ser_ns = ((bytes.len() as u128 * 1_000_000_000u128) / u128::from(bps.max(1)))
                .min(u64::MAX as u128) as u64;
            let finish = wire_start + DurationNs::from_nanos(ser_ns);
            self.link_busy_until.insert(dir_key, finish);
            wire_start = finish;
        }

        let jitter = DurationNs::from_nanos(self.rng.range(profile.jitter_max.as_nanos() + 1));
        let reorder = if self.rng.chance_ppm(profile.reorder_rate_ppm) {
            DurationNs::from_nanos(profile.one_way_latency.as_nanos() / 2)
        } else {
            DurationNs::ZERO
        };

        let deliver_at = wire_start + profile.one_way_latency + jitter + reorder;
        let seq = self.next_seq;
        self.next_seq += 1;

        self.wire.push(InFlightPacket {
            deliver_at,
            seq,
            direction,
            path_id,
            ecn,
            bytes,
        });
    }

    fn deliver_packet(&mut self, pkt: InFlightPacket) {
        self.mix_hash(pkt.deliver_at.as_nanos());
        self.mix_hash(u64::from(pkt.ecn.to_ip_bits()));

        match pkt.direction {
            Direction::ClientToServer => {
                let buf = self.server_pool.alloc().expect("server rx slab available");
                {
                    let mut view = self.server_pool.view_mut(buf).expect("server view");
                    view.append(&pkt.bytes).expect("rx fits in slab");
                }
                let rx = RxDatagram {
                    buf,
                    len: pkt.bytes.len() as u16,
                    path_id: pkt.path_id.as_u32(),
                    rx_time: self.now,
                    ecn: pkt.ecn,
                };
                if self.server.on_rx_datagram(&self.server_pool, rx).is_err() {
                    self.stats.server_rx_errors += 1;
                }
            }
            Direction::ServerToClient => {
                let buf = self.client_pool.alloc().expect("client rx slab available");
                {
                    let mut view = self.client_pool.view_mut(buf).expect("client view");
                    view.append(&pkt.bytes).expect("rx fits in slab");
                }
                let rx = RxDatagram {
                    buf,
                    len: pkt.bytes.len() as u16,
                    path_id: pkt.path_id.as_u32(),
                    rx_time: self.now,
                    ecn: pkt.ecn,
                };
                if self.client.on_rx_datagram(&self.client_pool, rx).is_err() {
                    self.stats.client_rx_errors += 1;
                }
            }
        }
    }

    fn drain_events(&mut self) {
        while let Some(ev) = self.client.poll_event() {
            self.client_events.push(ev);
        }
        while let Some(ev) = self.server.poll_event() {
            self.server_events.push(ev);
        }
    }

    fn mix_hash(&mut self, v: u64) {
        self.stats.trace_hash ^= v;
        self.stats.trace_hash = self.stats.trace_hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}
