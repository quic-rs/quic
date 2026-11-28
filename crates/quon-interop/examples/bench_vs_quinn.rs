//! Localhost bulk throughput & deterministic lossy-network BBRv3 benchmark comparing
//! `quic-rs` (pure-Rust TLS 1.3 + BBRv3 + `io_uring`/`PollUdp`) against `quinn-proto`
//! (Cubic and BBR).
//!
//! Run in release mode:
//! ```bash
//! cargo run --release -p quon-interop --example bench_vs_quinn
//! ```

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::congestion::{BbrConfig, CubicConfig};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig as QuinnClientConfig, Connection as QuinnConnection, Dir, Endpoint,
    EndpointConfig, Event as QuinnEvent, ServerConfig as QuinnServerConfig, TransportConfig,
    VarInt as QuinnVarInt,
};
use quon_buf::{EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quon_core::{
    Connection as QrsConnection, ConnectionConfig, ConnectionId, ConnectionState, Role,
    StreamDirection, StreamId,
};
use quon_crypto::{CipherSuite, PacketKey, QuicVersion};
#[cfg(feature = "hw-crypto")]
use quon_tls_rustls::hardware_accelerated_quic_provider_for_suite;
#[cfg(not(feature = "hw-crypto"))]
use quon_tls_rustls::pure_rust_quic_provider_for_suite;
use quon_tls_rustls::test_certs::generate_ed25519_cert;
use quon_tls_rustls::{ServerName, TlsSession};
use quon_uring::{CompletionDriver, IoCompletion, IoConfig, monotonic_now_ns};
use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
};

#[derive(Debug, Clone, Copy)]
struct BenchResult {
    label: &'static str,
    bytes: usize,
    elapsed_ms: f64,
    sim_ms: f64,
    packets_sent: u64,
    packets_dropped: u64,
}

impl BenchResult {
    fn mib_per_sec(&self) -> f64 {
        (self.bytes as f64 / (1024.0 * 1024.0)) / (self.elapsed_ms / 1000.0).max(1e-9)
    }
    fn sim_mbps(&self) -> f64 {
        (self.bytes as f64 * 8.0 / 1_000_000.0) / (self.sim_ms / 1000.0).max(1e-9)
    }
}

fn make_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect()
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn build_tls_pair(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> (RustlsClientConfig, RustlsServerConfig) {
    let id = generate_ed25519_cert(&["localhost"]);
    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("root");
    let mut c = RustlsClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"bench".to_vec()];
    let mut s = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("cert");
    s.alpn_protocols = vec![b"bench".to_vec()];
    (c, s)
}

fn build_quinn_configs(use_bbr: bool, stream_win: u32) -> (QuinnClientConfig, QuinnServerConfig) {
    let (c_tls, s_tls) = build_tls_pair(Arc::new(rustls::crypto::ring::default_provider()));
    let mut tp = TransportConfig::default();
    tp.stream_receive_window(QuinnVarInt::from_u32(stream_win));
    tp.receive_window(QuinnVarInt::from_u32(stream_win.max(2 * 1024 * 1024)));
    tp.send_window(u64::from(stream_win.max(2 * 1024 * 1024)));
    if use_bbr {
        tp.congestion_controller_factory(Arc::new(BbrConfig::default()));
    } else {
        tp.congestion_controller_factory(Arc::new(CubicConfig::default()));
    }
    let tp = Arc::new(tp);
    let mut client = QuinnClientConfig::new(Arc::new(
        QuicClientConfig::try_from(c_tls).expect("quinn client"),
    ));
    client.transport_config(tp.clone());
    let mut server = QuinnServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(s_tls).expect("quinn server"),
    ));
    server.transport_config(tp);
    (client, server)
}

type QrsPair = (
    Box<QrsConnection<4, 256>>,
    Box<QrsConnection<4, 256>>,
    TlsSession,
    TlsSession,
);

fn build_qrs_pair(c_cid: &[u8], s_cid: &[u8], now0: InstantNs, stream_win: usize) -> QrsPair {
    #[cfg(feature = "hw-crypto")]
    let provider = Arc::new(hardware_accelerated_quic_provider_for_suite(
        CipherSuite::Aes128GcmSha256,
    ));
    #[cfg(not(feature = "hw-crypto"))]
    let provider = Arc::new(pure_rust_quic_provider_for_suite(
        CipherSuite::Aes128GcmSha256,
    ));
    let (c_tls_cfg, s_tls_cfg) = build_tls_pair(provider);
    let c_cid = ConnectionId::try_from_slice(c_cid).expect("cid");
    let s_cid = ConnectionId::try_from_slice(s_cid).expect("cid");
    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
        .with_external_tls()
        .with_high_throughput_profile()
        .with_stream_buf_capacity(stream_win);
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
        .with_external_tls()
        .with_high_throughput_profile()
        .with_stream_buf_capacity(stream_win);
    let client = Box::new(QrsConnection::new(c_cfg, s_cid, now0).expect("client"));
    let server = Box::new(QrsConnection::new(s_cfg, s_cid, now0).expect("server"));
    let c_tls = TlsSession::new_client(
        &c_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        client.config().local_transport_params,
    )
    .expect("c tls");
    let s_tls = TlsSession::new_server(
        &s_tls_cfg,
        QuicVersion::V1,
        server.config().local_transport_params,
    )
    .expect("s tls");
    (client, server, c_tls, s_tls)
}

fn pump_qrs_drv(
    conn: &mut QrsConnection<4, 256>,
    drv: &mut CompletionDriver<256, 2048>,
    peer: SocketAddr,
    now: InstantNs,
    ev_buf: &mut Vec<IoCompletion>,
    packets_sent: &mut u64,
) {
    for _ in 0..64 {
        match conn.poll_transmit(drv.pool(), now) {
            Ok(Some(tx)) => {
                *packets_sent += 1;
                if drv.submit_send(tx, peer).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    ev_buf.clear();
    let _ = drv.poll_completions(0, ev_buf);
    for ev in ev_buf.drain(..) {
        if let IoCompletion::Rx(pkt) = ev {
            let _ = conn.on_rx_datagram(drv.pool(), pkt.datagram);
        }
    }
}

fn bench_qrs_localhost(payload: &[u8]) -> BenchResult {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut c_drv: CompletionDriver<256, 2048> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind c");
    let mut s_drv: CompletionDriver<256, 2048> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind s");
    let (c_addr, s_addr) = (c_drv.local_addr(), s_drv.local_addr());
    let (mut client, mut server, mut c_tls, mut s_tls) =
        build_qrs_pair(b"qrs_clnt", b"qrs_srvr", monotonic_now_ns(), 262_144);

    let mut ev_buf = Vec::with_capacity(64);
    let mut stream_id: Option<StreamId> = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut scratch = vec![0u8; 64 * 1024];
    let mut transfer_start: Option<Instant> = None;
    let mut packets_sent = 0u64;

    loop {
        let now = monotonic_now_ns();
        let _ = c_tls.drive(&mut client);
        let _ = s_tls.drive(&mut server);

        if client.state() == ConnectionState::Established && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open"),
            );
            transfer_start = Some(Instant::now());
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
        {
            let end = (sent_off + 32_768).min(payload.len());
            if let Ok(n) = client.stream_write(sid, &payload[sent_off..end], end == payload.len()) {
                sent_off += n;
            }
        }

        pump_qrs_drv(
            &mut client,
            &mut c_drv,
            s_addr,
            now,
            &mut ev_buf,
            &mut packets_sent,
        );
        pump_qrs_drv(
            &mut server,
            &mut s_drv,
            c_addr,
            now,
            &mut ev_buf,
            &mut packets_sent,
        );

        if let Some(sid) = stream_id {
            while let Ok((n, _)) = server.read_stream(sid, &mut scratch) {
                if n == 0 {
                    break;
                }
                recv_buf.extend_from_slice(&scratch[..n]);
            }
        }

        let now2 = monotonic_now_ns();
        client.on_timeout(now2);
        server.on_timeout(now2);
        if recv_buf.len() >= payload.len() {
            break;
        }
    }

    let elapsed_ms = transfer_start.expect("started").elapsed().as_secs_f64() * 1000.0;
    assert_eq!(recv_buf.len(), payload.len());
    assert_eq!(fnv1a(&recv_buf), fnv1a(payload));
    BenchResult {
        label: if cfg!(feature = "hw-crypto") {
            "quic-rs (localhost UDP, BBRv3, hw-crypto)"
        } else {
            "quic-rs (localhost UDP, BBRv3, pure-Rust)"
        },
        bytes: payload.len(),
        elapsed_ms,
        sim_ms: elapsed_ms,
        packets_sent,
        packets_dropped: 0,
    }
}

fn quinn_server_recv(
    s_ep: &mut Endpoint,
    server: &mut Option<QuinnConnection>,
    now: Instant,
    from: SocketAddr,
    pkt: &[u8],
    mut on_resp: impl FnMut(&[u8], SocketAddr),
) {
    let mut data = BytesMut::from(pkt);
    let mut resp = Vec::new();
    if let Some(ev) = s_ep.handle(now, from, None, None, data.split(), &mut resp) {
        match ev {
            quinn_proto::DatagramEvent::NewConnection(inc) => {
                if let Ok((_, conn)) = s_ep.accept(inc, now, &mut resp, None) {
                    *server = Some(conn);
                }
            }
            quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                if let Some(srv) = server.as_mut() {
                    srv.handle_event(ce);
                }
            }
            quinn_proto::DatagramEvent::Response(t) => on_resp(&resp[..t.size], t.destination),
        }
    }
}

fn quinn_poll_tx(
    conn: &mut QuinnConnection,
    now: Instant,
    max: usize,
    tx_buf: &mut Vec<u8>,
    mut on_tx: impl FnMut(&[u8], SocketAddr),
) {
    for _ in 0..max {
        tx_buf.clear();
        let Some(t) = conn.poll_transmit(now, 1, tx_buf) else {
            break;
        };
        on_tx(&tx_buf[..t.size], t.destination);
    }
}

fn quinn_drain_server_rx(
    srv: &mut QuinnConnection,
    stream_id: Option<quinn_proto::StreamId>,
    recv_buf: &mut Vec<u8>,
) {
    while srv.poll().is_some() {}
    while srv.streams().accept(Dir::Uni).is_some() {}
    if let Some(sid) = stream_id
        && let Ok(mut chunks) = srv.recv_stream(sid).read(true)
    {
        while let Ok(Some(ch)) = chunks.next(64 * 1024) {
            recv_buf.extend_from_slice(&ch.bytes);
        }
        let _ = chunks.finalize();
    }
}

fn bench_quinn_localhost(payload: &[u8], use_bbr: bool, label: &'static str) -> BenchResult {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let c_sock = UdpSocket::bind(loopback).expect("c sock");
    let s_sock = UdpSocket::bind(loopback).expect("s sock");
    c_sock.set_nonblocking(true).expect("nb");
    s_sock.set_nonblocking(true).expect("nb");
    let s_addr = s_sock.local_addr().expect("s addr");

    let (c_cfg, s_cfg) = build_quinn_configs(use_bbr, 256 * 1024);
    let mut c_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let mut s_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(s_cfg)),
        false,
        None,
    );
    let now0 = Instant::now();
    let (_, mut client) = c_ep
        .connect(now0, c_cfg, s_addr, "localhost")
        .expect("connect");
    let mut server: Option<QuinnConnection> = None;

    let mut tx_buf = Vec::with_capacity(2048);
    let mut rx_buf = vec![0u8; 4096];
    let mut stream_id = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut transfer_start: Option<Instant> = None;
    let mut packets_sent = 0u64;

    loop {
        let now = Instant::now();
        quinn_poll_tx(&mut client, now, 64, &mut tx_buf, |b, dst| {
            packets_sent += 1;
            let _ = c_sock.send_to(b, dst);
        });
        if let Some(ref mut srv) = server {
            quinn_poll_tx(srv, now, 64, &mut tx_buf, |b, dst| {
                packets_sent += 1;
                let _ = s_sock.send_to(b, dst);
            });
        }

        while let Ok((n, from)) = s_sock.recv_from(&mut rx_buf) {
            quinn_server_recv(&mut s_ep, &mut server, now, from, &rx_buf[..n], |b, dst| {
                let _ = s_sock.send_to(b, dst);
            });
        }
        while let Ok((n, from)) = c_sock.recv_from(&mut rx_buf) {
            let mut data = BytesMut::from(&rx_buf[..n]);
            let mut resp = Vec::new();
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                c_ep.handle(now, from, None, None, data.split(), &mut resp)
            {
                client.handle_event(ce);
            }
        }

        while let Some(ev) = client.poll() {
            if matches!(ev, QuinnEvent::Connected) && stream_id.is_none() {
                stream_id = client.streams().open(Dir::Uni);
                transfer_start = Some(Instant::now());
            }
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
            && let Ok(n) = client.send_stream(sid).write(&payload[sent_off..])
        {
            sent_off += n;
            if sent_off == payload.len() {
                let _ = client.send_stream(sid).finish();
            }
        }

        if let Some(ref mut srv) = server {
            quinn_drain_server_rx(srv, stream_id, &mut recv_buf);
            if srv.poll_timeout().is_some_and(|t| t <= now) {
                srv.handle_timeout(now);
            }
        }
        if client.poll_timeout().is_some_and(|t| t <= now) {
            client.handle_timeout(now);
        }

        if recv_buf.len() >= payload.len() {
            break;
        }
    }

    let elapsed_ms = transfer_start.expect("started").elapsed().as_secs_f64() * 1000.0;
    assert_eq!(recv_buf.len(), payload.len());
    assert_eq!(fnv1a(&recv_buf), fnv1a(payload));
    BenchResult {
        label,
        bytes: payload.len(),
        elapsed_ms,
        sim_ms: elapsed_ms,
        packets_sent,
        packets_dropped: 0,
    }
}

type PacketQueue = BinaryHeap<Reverse<(u64, u64, bool, Vec<u8>)>>;

struct LossyChannel {
    one_way_us: u64,
    loss_permille: u32,
    rng: u64,
    queue: PacketQueue,
    seq: u64,
    sent: u64,
    dropped: u64,
}

impl LossyChannel {
    fn new(one_way_us: u64, loss_permille: u32, seed: u64) -> Self {
        Self {
            one_way_us,
            loss_permille,
            rng: seed,
            queue: BinaryHeap::new(),
            seq: 0,
            sent: 0,
            dropped: 0,
        }
    }

    fn next_u32(&mut self) -> u32 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 32) as u32
    }

    fn send(&mut self, now_us: u64, to_server: bool, pkt: Vec<u8>, allow_drop: bool) {
        self.sent += 1;
        if allow_drop && (self.next_u32() % 1000) < self.loss_permille {
            self.dropped += 1;
            return;
        }
        self.seq += 1;
        let deliver_at = now_us + self.one_way_us;
        self.queue
            .push(Reverse((deliver_at, self.seq, to_server, pkt)));
    }

    fn pop_ready(&mut self, now_us: u64) -> Option<(bool, Vec<u8>)> {
        (self.queue.peek()?.0.0 <= now_us).then(|| {
            let Reverse((_, _, to_server, pkt)) = self.queue.pop().expect("peeked");
            (to_server, pkt)
        })
    }
}

fn bench_qrs_lossy(
    payload: &[u8],
    one_way_us: u64,
    loss_permille: u32,
    stream_win: usize,
    label: &'static str,
) -> BenchResult {
    let pool: Box<SlabPool<256, 2048>> = SlabPool::new_boxed();
    let mut now_us = 1_000u64;
    let (mut client, mut server, mut c_tls, mut s_tls) = build_qrs_pair(
        b"lossclnt",
        b"losssrvr",
        InstantNs::from_nanos(now_us * 1000),
        stream_win,
    );

    let mut ch = LossyChannel::new(one_way_us, loss_permille, 0x1234_5678_9abc_def0);
    let mut stream_id: Option<StreamId> = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut scratch = vec![0u8; 64 * 1024];
    let mut start_us = 0u64;
    let wall_start = Instant::now();

    for _ in 0..200_000 {
        let now_ns = InstantNs::from_nanos(now_us * 1000);
        let _ = c_tls.drive(&mut client);
        let _ = s_tls.drive(&mut server);

        let established = client.state() == ConnectionState::Established;
        if established && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open"),
            );
            start_us = now_us;
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
        {
            let end = (sent_off + 16_384).min(payload.len());
            if let Ok(n) = client.stream_write(sid, &payload[sent_off..end], end == payload.len()) {
                sent_off += n;
            }
        }

        for (to_srv, conn) in [(true, &mut *client), (false, &mut *server)] {
            for _ in 0..128 {
                let Ok(Some(tx)) = conn.poll_transmit(&pool, now_ns) else {
                    break;
                };
                let bytes = pool.view(tx.buf).expect("v")[..usize::from(tx.len)].to_vec();
                let _ = pool.release(tx.buf);
                ch.send(now_us, to_srv, bytes, established);
            }
        }

        while let Some((to_server, pkt)) = ch.pop_ready(now_us) {
            let buf = pool.alloc().expect("alloc");
            {
                let mut v = pool.view_mut(buf).expect("vm");
                v.extend_tail(pkt.len()).expect("ext").copy_from_slice(&pkt);
            }
            let rx = RxDatagram {
                buf,
                len: pkt.len() as u16,
                path_id: 0,
                rx_time: now_ns,
                ecn: EcnCodepoint::NotEct,
            };
            if to_server {
                let _ = server.on_rx_datagram(&pool, rx);
            } else {
                let _ = client.on_rx_datagram(&pool, rx);
            }
        }

        if let Some(sid) = stream_id {
            while let Ok((n, _)) = server.read_stream(sid, &mut scratch) {
                if n == 0 {
                    break;
                }
                recv_buf.extend_from_slice(&scratch[..n]);
            }
        }

        client.on_timeout(now_ns);
        server.on_timeout(now_ns);

        if recv_buf.len() >= payload.len() {
            break;
        }
        now_us += 500;
    }

    assert_eq!(recv_buf.len(), payload.len());
    assert_eq!(fnv1a(&recv_buf), fnv1a(payload));
    BenchResult {
        label,
        bytes: payload.len(),
        elapsed_ms: wall_start.elapsed().as_secs_f64() * 1000.0,
        sim_ms: (now_us - start_us) as f64 / 1000.0,
        packets_sent: ch.sent,
        packets_dropped: ch.dropped,
    }
}

fn bench_quinn_lossy(
    payload: &[u8],
    one_way_us: u64,
    loss_permille: u32,
    stream_win: u32,
    use_bbr: bool,
    label: &'static str,
) -> BenchResult {
    let (c_cfg, s_cfg) = build_quinn_configs(use_bbr, stream_win);
    let mut c_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let mut s_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(s_cfg)),
        false,
        None,
    );
    let c_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
    let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);

    let base = Instant::now();
    let mut now_us = 1_000u64;
    let (_, mut client) = c_ep
        .connect(
            base + Duration::from_micros(now_us),
            c_cfg,
            s_addr,
            "localhost",
        )
        .expect("connect");
    let mut server: Option<QuinnConnection> = None;

    let mut ch = LossyChannel::new(one_way_us, loss_permille, 0x1234_5678_9abc_def0);
    let mut tx_buf = Vec::with_capacity(2048);
    let mut stream_id = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut start_us = 0u64;
    let wall_start = Instant::now();

    for _ in 0..200_000 {
        let now = base + Duration::from_micros(now_us);
        let established = stream_id.is_some();

        quinn_poll_tx(&mut client, now, 32, &mut tx_buf, |b, _| {
            ch.send(now_us, true, b.to_vec(), established);
        });
        if let Some(ref mut srv) = server {
            quinn_poll_tx(srv, now, 32, &mut tx_buf, |b, _| {
                ch.send(now_us, false, b.to_vec(), established);
            });
        }

        while let Some((to_server, pkt)) = ch.pop_ready(now_us) {
            if to_server {
                quinn_server_recv(&mut s_ep, &mut server, now, c_addr, &pkt, |b, _| {
                    ch.send(now_us, false, b.to_vec(), false);
                });
            } else {
                let mut data = BytesMut::from(pkt.as_slice());
                let mut resp = Vec::new();
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                    c_ep.handle(now, s_addr, None, None, data.split(), &mut resp)
                {
                    client.handle_event(ce);
                }
            }
        }

        while let Some(ev) = client.poll() {
            if matches!(ev, QuinnEvent::Connected) && stream_id.is_none() {
                stream_id = client.streams().open(Dir::Uni);
                start_us = now_us;
            }
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
            && let Ok(n) = client.send_stream(sid).write(&payload[sent_off..])
        {
            sent_off += n;
            if sent_off == payload.len() {
                let _ = client.send_stream(sid).finish();
            }
        }

        if let Some(ref mut srv) = server {
            quinn_drain_server_rx(srv, stream_id, &mut recv_buf);
            if srv.poll_timeout().is_some_and(|t| t <= now) {
                srv.handle_timeout(now);
            }
        }
        if client.poll_timeout().is_some_and(|t| t <= now) {
            client.handle_timeout(now);
        }

        if recv_buf.len() >= payload.len() {
            break;
        }
        now_us += 500;
    }

    assert_eq!(recv_buf.len(), payload.len());
    assert_eq!(fnv1a(&recv_buf), fnv1a(payload));
    BenchResult {
        label,
        bytes: payload.len(),
        elapsed_ms: wall_start.elapsed().as_secs_f64() * 1000.0,
        sim_ms: (now_us - start_us) as f64 / 1000.0,
        packets_sent: ch.sent,
        packets_dropped: ch.dropped,
    }
}

fn bench_aead_key(label: &'static str, key: &PacketKey, rounds: usize) {
    let mut buf = [0x5au8; 1400];
    let aad = [0x43u8; 13];
    let start = Instant::now();
    let mut acc = 0u8;
    for pn in 0..rounds as u64 {
        let tag = key
            .encrypt_in_place(pn, &aad, &mut buf)
            .expect("aead encrypt");
        key.open_in_place(pn, &aad, &mut buf, &tag)
            .expect("aead open");
        acc ^= buf[0] ^ tag[0];
    }
    std::hint::black_box(acc);
    let elapsed_s = start.elapsed().as_secs_f64().max(1e-9);
    // Counts both encrypt and decrypt passes (2 * 1400 bytes per round).
    let mib_per_sec = ((rounds * buf.len() * 2) as f64 / (1024.0 * 1024.0)) / elapsed_s;
    println!(
        "  {:<50} | {:>7.1} ms | {:>7.1} MiB/s | hw={}",
        label,
        elapsed_s * 1000.0,
        mib_per_sec,
        key.is_hardware_accelerated()
    );
}

fn main() {
    let bulk_payload = make_payload(8 * 1024 * 1024);
    println!("=== 1. Localhost Real-UDP Bulk Transfer (8 MiB, 256 KiB stream window) ===");
    for res in [
        bench_qrs_localhost(&bulk_payload),
        bench_quinn_localhost(
            &bulk_payload,
            false,
            "quinn-proto (localhost UDP, Cubic, 256KiB win)",
        ),
        bench_quinn_localhost(
            &bulk_payload,
            true,
            "quinn-proto (localhost UDP, BBR, 256KiB win)",
        ),
    ] {
        println!(
            "  {:<50} | {:>7.1} ms | {:>7.1} MiB/s | pkts={}",
            res.label,
            res.elapsed_ms,
            res.mib_per_sec(),
            res.packets_sent
        );
    }

    let lossy_payload = make_payload(1024 * 1024);
    println!("\n=== 2. Deterministic Lossy Network (1 MiB, 2% random drop, 20 ms RTT) ===");
    for res in [
        bench_qrs_lossy(
            &lossy_payload,
            10_000,
            20,
            262_144,
            "quic-rs BBRv3 (2% loss, 20ms RTT)",
        ),
        bench_quinn_lossy(
            &lossy_payload,
            10_000,
            20,
            256 * 1024,
            false,
            "quinn-proto Cubic (2% loss, 20ms RTT)",
        ),
        bench_quinn_lossy(
            &lossy_payload,
            10_000,
            20,
            256 * 1024,
            true,
            "quinn-proto BBR (2% loss, 20ms RTT)",
        ),
    ] {
        println!(
            "  {:<50} | sim={:>7.1} ms | goodput={:>6.2} Mbps | pkts={} (dropped={})",
            res.label,
            res.sim_ms,
            res.sim_mbps(),
            res.packets_sent,
            res.packets_dropped
        );
    }

    let wan_payload = make_payload(4 * 1024 * 1024);
    println!("\n=== 3. High-BDP Clean WAN (4 MiB, 0% loss, 20 ms RTT, 2 MiB window) ===");
    for res in [
        bench_qrs_lossy(
            &wan_payload,
            10_000,
            0,
            2 * 1024 * 1024,
            "quic-rs BBRv3 (0% loss, 20ms RTT, 2MiB win)",
        ),
        bench_quinn_lossy(
            &wan_payload,
            10_000,
            0,
            2 * 1024 * 1024,
            false,
            "quinn-proto Cubic (0% loss, 20ms RTT, 2MiB win)",
        ),
        bench_quinn_lossy(
            &wan_payload,
            10_000,
            0,
            2 * 1024 * 1024,
            true,
            "quinn-proto BBR (0% loss, 20ms RTT, 2MiB win)",
        ),
    ] {
        println!(
            "  {:<50} | sim={:>7.1} ms | goodput={:>6.2} Mbps | pkts={}",
            res.label,
            res.sim_ms,
            res.sim_mbps(),
            res.packets_sent,
        );
    }

    println!("\n=== 4. QUIC AEAD Packet Protection (1400B in-place enc+dec, 64K packets) ===");
    let aes_pure = PacketKey::new_aes_128_gcm_pure_rust([0x11; 16], [0x22; 12]);
    let aes_active = PacketKey::new_aes_128_gcm([0x11; 16], [0x22; 12]);
    let chacha_pure = PacketKey::new_chacha20_poly1305_pure_rust([0x33; 32], [0x44; 12]);
    let chacha_active = PacketKey::new_chacha20_poly1305([0x33; 32], [0x44; 12]);
    bench_aead_key("AES-128-GCM (pure-Rust software)", &aes_pure, 65_536);
    if aes_active.is_hardware_accelerated() {
        bench_aead_key("AES-128-GCM (hw-crypto / graviola)", &aes_active, 65_536);
    }
    bench_aead_key(
        "ChaCha20-Poly1305 (pure-Rust software)",
        &chacha_pure,
        65_536,
    );
    if chacha_active.is_hardware_accelerated() {
        bench_aead_key(
            "ChaCha20-Poly1305 (hw-crypto / graviola)",
            &chacha_active,
            65_536,
        );
    }
}
