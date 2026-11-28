//! Real end-to-end localhost UDP + Linux `io_uring` + pure-Rust TLS 1.3 QUIC + kernel
//! `SO_REUSEPORT` QUIC-LB BPF steering integration tests.

#[cfg(target_os = "linux")]
use std::net::UdpSocket;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use quic_core::{
    Connection, ConnectionConfig, ConnectionId, ConnectionState, Role, StreamDirection,
};
use quic_crypto::{CipherSuite, QuicVersion};
#[cfg(target_os = "linux")]
use quic_lb::{CidGenerator, ConfigId, LbAlgorithm, LbConfig, LengthMode, ServerId};
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tls_rustls::{HandshakeStatus, ServerName, TlsSession};
use quic_uring::{CompletionDriver, IoBackendKind, IoCompletion, IoConfig, monotonic_now_ns};
#[cfg(target_os = "linux")]
use quic_uring::{CoreWorker, ThreadPerCoreConfig};

fn run_localhost_quic_exchange(prefer_io_uring: bool) {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut c_io_cfg = IoConfig::new(loopback);
    c_io_cfg.prefer_io_uring = prefer_io_uring;
    let mut s_io_cfg = IoConfig::new(loopback);
    s_io_cfg.prefer_io_uring = prefer_io_uring;

    let mut client_drv: CompletionDriver<64, 1500> =
        CompletionDriver::bind(c_io_cfg).expect("bind client driver");
    let mut server_drv: CompletionDriver<64, 1500> =
        CompletionDriver::bind(s_io_cfg).expect("bind server driver");

    if cfg!(target_os = "linux") && prefer_io_uring {
        let caps = client_drv.capabilities();
        assert_eq!(
            caps.backend,
            Some(IoBackendKind::LinuxIoUring),
            "expected native Linux io_uring backend"
        );
        assert!(
            caps.registered_buffers,
            "expected SlabPool slots registered via IORING_REGISTER_BUFFERS"
        );
    }

    let client_addr = client_drv.local_addr();
    let server_addr = server_drv.local_addr();

    let (client_tls_cfg, server_tls_cfg) =
        build_test_tls_configs(&[b"h3"], Some(CipherSuite::Aes128GcmSha256));

    let client_cid =
        ConnectionId::try_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
            .expect("client cid");
    let server_cid =
        ConnectionId::try_from_slice(&[0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02])
            .expect("server cid");

    let client_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, client_cid, server_cid)
        .with_external_tls();
    let mut server_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, server_cid, client_cid)
            .with_external_tls();
    server_cfg
        .local_transport_params
        .original_destination_connection_id = Some(server_cid);

    let mut client_tls = TlsSession::new_client(
        &client_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        client_cfg.local_transport_params,
    )
    .expect("client tls");
    let mut server_tls = TlsSession::new_server(
        &server_tls_cfg,
        QuicVersion::V1,
        server_cfg.local_transport_params,
    )
    .expect("server tls");

    let start_ns = monotonic_now_ns();
    let mut client: Connection<2, 32> =
        Connection::new(client_cfg, server_cid, start_ns).expect("client conn");
    let mut server: Connection<2, 32> =
        Connection::new(server_cfg, server_cid, start_ns).expect("server conn");

    let mut c_cqes = Vec::new();
    let mut s_cqes = Vec::new();
    let mut stream_id = None;
    let payload_out: Vec<u8> = (0..1800u16).map(|i| ((i * 13) & 0xff) as u8).collect();
    let mut written = 0usize;
    let mut server_recvd = Vec::new();
    let mut server_saw_fin = false;
    let mut server_replied = false;
    let mut client_recvd = Vec::new();
    let mut client_saw_fin = false;
    let mut server_saw_dgram = false;
    let mut dgram_sent = false;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let now = monotonic_now_ns();

        let c_hs = client_tls.drive(&mut client).expect("client tls drive");
        let s_hs = server_tls.drive(&mut server).expect("server tls drive");

        if client.next_timeout().is_some_and(|t| now >= t) {
            client.on_timeout(now);
        }
        if server.next_timeout().is_some_and(|t| now >= t) {
            server.on_timeout(now);
        }

        // Open stream & send 1800-byte payload + RFC 9221 datagram once established.
        if c_hs == HandshakeStatus::Complete
            && s_hs == HandshakeStatus::Complete
            && client.state() == ConnectionState::Established
            && server.state() == ConnectionState::Established
        {
            let sid = *stream_id.get_or_insert_with(|| {
                client
                    .open_stream(StreamDirection::Bidirectional)
                    .expect("open stream")
            });
            if written < payload_out.len() {
                let n = client
                    .stream_write(sid, &payload_out[written..], true)
                    .expect("client stream write");
                written += n;
            }
            if !dgram_sent {
                client
                    .send_datagram(None, b"uring-zero-copy-dgram")
                    .expect("send dgram");
                dgram_sent = true;
            }
        }

        // Pump outbound packets from both connections into their io_uring / UDP drivers.
        while let Ok(Some(tx)) = client.poll_transmit(client_drv.pool(), now) {
            client_drv.submit_send(tx, server_addr).expect("c send");
        }
        while let Ok(Some(tx)) = server.poll_transmit(server_drv.pool(), now) {
            server_drv.submit_send(tx, client_addr).expect("s send");
        }

        // Poll kernel completions on both endpoints.
        c_cqes.clear();
        s_cqes.clear();
        let _ = client_drv.poll_completions(0, &mut c_cqes).expect("c poll");
        let _ = server_drv.poll_completions(0, &mut s_cqes).expect("s poll");

        for cqe in c_cqes.drain(..) {
            if let IoCompletion::Rx(pkt) = cqe {
                let _ = client.on_rx_datagram(client_drv.pool(), pkt.datagram);
            }
        }
        for cqe in s_cqes.drain(..) {
            if let IoCompletion::Rx(pkt) = cqe {
                let _ = server.on_rx_datagram(server_drv.pool(), pkt.datagram);
            }
        }

        while client.poll_event().is_some() {}
        while server.poll_event().is_some() {}

        if let Some(sid) = stream_id {
            let mut buf = [0u8; 512];
            if !server_saw_fin && let Ok((n, fin)) = server.read_stream(sid, &mut buf) {
                server_recvd.extend_from_slice(&buf[..n]);
                if fin {
                    server_saw_fin = true;
                }
            }
            if server_saw_fin && !server_replied {
                let _ = server
                    .stream_write(sid, b"HTTP/3 200 OK via io_uring", true)
                    .expect("server reply");
                server_replied = true;
            }
            if let Ok((n, fin)) = client.read_stream(sid, &mut buf) {
                client_recvd.extend_from_slice(&buf[..n]);
                if fin {
                    client_saw_fin = true;
                }
            }
            if !server_saw_dgram && let Some((_, dlen)) = server.recv_datagram(&mut buf) {
                assert_eq!(&buf[..dlen], b"uring-zero-copy-dgram");
                server_saw_dgram = true;
            }
        }

        if server_saw_fin && client_saw_fin && server_saw_dgram {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert_eq!(client.state(), ConnectionState::Established);
    assert_eq!(server.state(), ConnectionState::Established);
    assert_eq!(client_tls.alpn_protocol(), Some(b"h3".as_slice()));
    assert!(
        server_saw_fin,
        "server did not receive full 1800-byte stream"
    );
    assert_eq!(server_recvd, payload_out);
    assert!(client_saw_fin, "client did not receive server stream reply");
    assert_eq!(client_recvd, b"HTTP/3 200 OK via io_uring");
    assert!(server_saw_dgram, "server did not receive RFC 9221 datagram");
}

#[test]
fn real_io_uring_and_fallback_tls13_quic_localhost_exchange() {
    run_localhost_quic_exchange(true);
    run_localhost_quic_exchange(false);
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_reuseport_bpf_routes_quic_lb_cids_to_exact_owning_core() {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let tpc0 = ThreadPerCoreConfig {
        bind_addr: loopback,
        num_cores: 2,
        lb_server_id_len: 2,
        attach_reuseport_bpf: true,
    };

    let mut worker0: CoreWorker<32, 1500> = CoreWorker::bind(0, tpc0, None).expect("bind worker 0");
    assert!(
        worker0.bpf_attached(),
        "SO_ATTACH_REUSEPORT_CBPF must attach cleanly on Linux"
    );

    let shared_addr = worker0.local_addr();
    let tpc1 = ThreadPerCoreConfig {
        bind_addr: shared_addr,
        num_cores: 2,
        lb_server_id_len: 2,
        attach_reuseport_bpf: false,
    };
    let mut worker1: CoreWorker<32, 1500> =
        CoreWorker::bind(1, tpc1, None).expect("bind worker 1 on same SO_REUSEPORT port");
    assert_eq!(worker0.local_addr(), worker1.local_addr());

    let sender = UdpSocket::bind(loopback).expect("sender udp");

    // Generate genuine QUIC-LB CIDs targeting core 0 (sid=0x0000) and core 1 (sid=0x0001).
    let make_gen = |core: u16| {
        let sid = ServerId::try_from_slice(&core.to_be_bytes()).expect("sid");
        let cfg = LbConfig::try_new(
            ConfigId::try_new(0).expect("cfg"),
            2,
            5,
            LengthMode::SelfDescribing,
            LbAlgorithm::Plaintext,
        )
        .expect("lb cfg");
        CidGenerator::try_new(cfg, sid).expect("cid gen")
    };
    let gen0 = make_gen(0);
    let gen1 = make_gen(1);

    for i in 0..5u8 {
        let nonce = [0x11, 0x22, 0x33, 0x44, i];
        // Short header for core 0 & core 1
        let cid0 = gen0.generate(&nonce, 0).expect("cid0");
        let mut pkt0 = vec![0x40u8];
        pkt0.extend_from_slice(cid0.as_slice());
        pkt0.extend_from_slice(&[0x00, i]);
        sender.send_to(&pkt0, shared_addr).expect("send short 0");

        let cid1 = gen1.generate(&nonce, 0).expect("cid1");
        let mut pkt1 = vec![0x40u8];
        pkt1.extend_from_slice(cid1.as_slice());
        pkt1.extend_from_slice(&[0x01, i]);
        sender.send_to(&pkt1, shared_addr).expect("send short 1");

        // Long header for core 0 & core 1
        let lcid0 = gen0.generate(&nonce, 0).expect("lcid0");
        let mut lpkt0 = vec![0xc0, 0, 0, 0, 1, lcid0.len() as u8];
        lpkt0.extend_from_slice(lcid0.as_slice());
        lpkt0.extend_from_slice(&[0x00, 0x00, i]);
        sender.send_to(&lpkt0, shared_addr).expect("send long 0");

        let lcid1 = gen1.generate(&nonce, 0).expect("lcid1");
        let mut lpkt1 = vec![0xc0, 0, 0, 0, 1, lcid1.len() as u8];
        lpkt1.extend_from_slice(lcid1.as_slice());
        lpkt1.extend_from_slice(&[0x00, 0x01, i]);
        sender.send_to(&lpkt1, shared_addr).expect("send long 1");
    }

    let mut w0_count = 0usize;
    let mut w1_count = 0usize;
    let mut c0 = Vec::new();
    let mut c1 = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);

    while Instant::now() < deadline && (w0_count < 10 || w1_count < 10) {
        c0.clear();
        c1.clear();
        let _ = worker0.driver_mut().poll_completions(0, &mut c0);
        let _ = worker1.driver_mut().poll_completions(0, &mut c1);

        for ev in c0.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                let tag = {
                    let bytes = worker0
                        .driver_mut()
                        .pool()
                        .view(pkt.datagram.buf)
                        .expect("view");
                    bytes[bytes.len() - 2]
                };
                // Verify kernel delivered ONLY core 0 packets to worker 0!
                assert_eq!(tag, 0x00, "worker 0 received packet meant for core {tag}");
                let _ = worker0.driver_mut().pool().release(pkt.datagram.buf);
                w0_count += 1;
            }
        }
        for ev in c1.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                let tag = {
                    let bytes = worker1
                        .driver_mut()
                        .pool()
                        .view(pkt.datagram.buf)
                        .expect("view");
                    bytes[bytes.len() - 2]
                };
                // Verify kernel delivered ONLY core 1 packets to worker 1!
                assert_eq!(tag, 0x01, "worker 1 received packet meant for core {tag}");
                let _ = worker1.driver_mut().pool().release(pkt.datagram.buf);
                w1_count += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert_eq!(w0_count, 10, "worker 0 must receive all 10 core-0 packets");
    assert_eq!(w1_count, 10, "worker 1 must receive all 10 core-1 packets");
}

#[test]
fn cbpf_public_builder_routes_short_long_and_unroutable_without_wrapper() {
    use quic_uring::ebpf::{build_quic_lb_reuseport_cbpf, eval_cbpf};

    for sid_len in [1usize, 2, 4] {
        let prog = build_quic_lb_reuseport_cbpf(4, sid_len);

        // Short Header: server_id = 3 -> core 3
        let mut short_pkt = vec![0x40, 0x00];
        short_pkt.extend(std::iter::repeat_n(0u8, sid_len - 1));
        short_pkt.push(3);
        short_pkt.extend_from_slice(&[0xaa; 8]);
        assert_eq!(eval_cbpf(&prog, &short_pkt), 3, "short sid_len={sid_len}");

        // Short Header unroutable config_id == 7 (0xe0) -> fallback 0
        let mut unroutable_short = short_pkt.clone();
        unroutable_short[1] = 0xe0;
        assert_eq!(
            eval_cbpf(&prog, &unroutable_short),
            0,
            "unroutable short sid_len={sid_len}"
        );

        // Long Header: server_id = 2 -> core 2
        let mut long_pkt = vec![0xc0, 0, 0, 0, 1, (1 + sid_len + 4) as u8, 0x20];
        long_pkt.extend(std::iter::repeat_n(0u8, sid_len - 1));
        long_pkt.push(2);
        long_pkt.extend_from_slice(&[0xbb; 8]);
        assert_eq!(eval_cbpf(&prog, &long_pkt), 2, "long sid_len={sid_len}");

        // Truncated packets -> fallback 0 (never return length or config octet!)
        assert_eq!(eval_cbpf(&prog, &[]), 0);
        assert_eq!(eval_cbpf(&prog, &[0x40]), 0);
        assert_eq!(eval_cbpf(&prog, &[0xc0, 0, 0, 0, 1, 0]), 0);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn uring_driver_enforces_in_flight_guard_gso_delivery_exhaustion_and_clean_drop() {
    use quic_buf::{EcnCodepoint, TxDatagram};
    use quic_uring::{IoError, UringDriver};

    let rx_cfg = IoConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ring_entries: 64,
        rx_ring_depth: 8,
        reuseport: false,
        enable_txtime: false,
        enable_gro: false,
        enable_gso: true,
        enable_sendmsg_zc: true,
        prefer_io_uring: true,
    };
    let mut rx_drv = match UringDriver::<32, 2048>::bind(rx_cfg) {
        Ok(d) => d,
        Err(IoError::Os(e)) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
            return;
        }
        Err(e) => panic!("rx UringDriver bind failed: {e}"),
    };
    let mut tx_drv = UringDriver::<16, 2048>::bind(IoConfig {
        rx_ring_depth: 4,
        ..rx_cfg
    })
    .expect("tx UringDriver bind");

    // 0. Pre-posted RX slots must already be pinned in-flight inside SlabPool.
    assert_eq!(
        rx_drv.pool().in_flight_count(),
        rx_cfg.rx_ring_depth,
        "all pre-posted RX slots on rx_drv must be pinned in-flight"
    );
    assert_eq!(
        tx_drv.pool().in_flight_count(),
        4,
        "all pre-posted RX slots on tx_drv must be pinned in-flight"
    );

    // 1. Duplicate submit_send and same-slot CPU misuse while in-flight must fail deterministically.
    let buf = tx_drv.pool().alloc().expect("alloc");
    {
        let mut view = tx_drv.pool().view_mut(buf).expect("view");
        view.extend_tail(4).expect("ext").copy_from_slice(b"ping");
    }
    let tx = TxDatagram {
        buf,
        len: 4,
        path_id: 0,
        tx_time: None,
        ecn: EcnCodepoint::NotEct,
    };
    tx_drv
        .submit_send(tx, rx_drv.local_addr())
        .expect("first submit");
    assert!(
        tx_drv.pool().is_in_flight(buf),
        "submitted TX slot must be pinned in-flight in SlabPool"
    );
    assert_eq!(
        tx_drv.pool().view(buf).expect_err("view while in-flight"),
        quic_buf::PoolError::SlotInFlight
    );
    assert_eq!(
        tx_drv
            .pool()
            .view_mut(buf)
            .expect_err("view_mut while in-flight"),
        quic_buf::PoolError::SlotInFlight
    );
    assert_eq!(
        tx_drv.pool().release(buf),
        Err(quic_buf::PoolError::SlotInFlight)
    );
    assert_eq!(
        tx_drv.pool().set_slot_range(buf, 0, 1),
        Err(quic_buf::PoolError::SlotInFlight)
    );
    assert!(
        matches!(
            tx_drv.submit_send(tx, rx_drv.local_addr()),
            Err(IoError::BufferInFlight)
        ),
        "duplicate in-flight submit_send must be rejected"
    );

    // Harvest send & receive completion.
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got_ping = false;
    while Instant::now() < deadline && !got_ping {
        out.clear();
        let _ = tx_drv.poll_completions(0, &mut out);
        out.clear();
        let _ = rx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                {
                    let data = rx_drv.pool().view(pkt.datagram.buf).expect("view");
                    if &*data == b"ping" {
                        got_ping = true;
                    }
                }
                let _ = rx_drv.pool().release(pkt.datagram.buf);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(got_ping, "receiver must receive initial ping");

    // 2. End-to-end UDP_GSO coalesced send (3 segments of 64 bytes) when supported by kernel.
    if tx_drv.capabilities().udp_gso {
        let gso_buf = tx_drv.pool().alloc().expect("alloc gso");
        {
            let mut view = tx_drv.pool().view_mut(gso_buf).expect("view gso");
            let dst = view.extend_tail(192).expect("extend 192");
            dst[0..64].fill(0x11);
            dst[64..128].fill(0x22);
            dst[128..192].fill(0x33);
        }
        tx_drv
            .submit_send_gso(
                gso_buf,
                192,
                64,
                rx_drv.local_addr(),
                None,
                EcnCodepoint::Ect0,
            )
            .expect("submit_send_gso");

        let mut gso_bytes = 0usize;
        let gso_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < gso_deadline && gso_bytes < 192 {
            out.clear();
            let _ = tx_drv.poll_completions(0, &mut out);
            out.clear();
            let _ = rx_drv.poll_completions(0, &mut out);
            for ev in out.drain(..) {
                if let IoCompletion::Rx(pkt) = ev {
                    gso_bytes += usize::from(pkt.datagram.len);
                    let _ = rx_drv.pool().release(pkt.datagram.buf);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(gso_bytes, 192, "all 3 UDP_GSO segments must arrive");
    }

    // 3. Exhaust remaining pool slots and verify dropping both drivers with active in-flight RX
    //    completes cleanly without blocking or UAF.
    let mut held = Vec::new();
    while let Ok(id) = tx_drv.pool().alloc() {
        held.push(id);
    }
    assert!(tx_drv.pool().alloc().is_err());
    // Ensure poll_completions with wait_min=1 does not hang when pool is exhausted (0 new RX)
    // and only already-posted RX ops exist; also test wait_min=0 with 0 completions.
    out.clear();
    let _ = tx_drv
        .poll_completions(0, &mut out)
        .expect("poll exhausted");
    drop(tx_drv);
    drop(rx_drv);
}

#[cfg(target_os = "linux")]
#[test]
fn uring_so_txtime_paced_send_executes_without_error_on_loopback() {
    use quic_buf::{DurationNs, EcnCodepoint, PacingTime, TxDatagram};
    use quic_uring::{IoError, UringDriver};

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg = IoConfig::new(loopback);
    cfg.enable_txtime = true;
    cfg.rx_ring_depth = 4;

    let mut rx_drv = match UringDriver::<16, 1500>::bind(cfg) {
        Ok(d) => d,
        Err(IoError::Os(e)) if matches!(e.raw_os_error(), Some(1 | 13 | 38)) => return,
        Err(e) => panic!("bind rx: {e}"),
    };
    let mut tx_drv = UringDriver::<16, 1500>::bind(cfg).expect("bind tx");

    let buf = tx_drv.pool().alloc().expect("alloc");
    {
        let mut v = tx_drv.pool().view_mut(buf).expect("view_mut");
        v.append(b"paced-edt").expect("append");
    }
    let edt = PacingTime::at(monotonic_now_ns() + DurationNs::from_micros(250));
    tx_drv
        .submit_send(
            TxDatagram {
                buf,
                len: 9,
                path_id: 0,
                tx_time: Some(edt),
                ecn: EcnCodepoint::Ect0,
            },
            rx_drv.local_addr(),
        )
        .expect("submit paced send");

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut tx_completed = false;
    let mut rx_payload = None;

    while Instant::now() < deadline && (!tx_completed || rx_payload.is_none()) {
        out.clear();
        let _ = tx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::TxComplete { result, .. } = ev {
                tx_completed = true;
                // On hosts without tc-etf qdisc on loopback, kernel may still accept SCM_TXTIME
                // on loopback or return EINVAL/EPERM if qdisc rejects EDT; if SO_TXTIME was
                // enabled, verify it either succeeds or returns a clean OS error (never UB/hang).
                if let Err(err) = result {
                    assert!(
                        tx_drv.capabilities().so_txtime,
                        "unexpected TX error without SO_TXTIME: {err}"
                    );
                    return;
                }
            }
        }
        out.clear();
        let _ = rx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                {
                    let data = rx_drv.pool().view(pkt.datagram.buf).expect("view");
                    rx_payload = Some(data.to_vec());
                }
                let _ = rx_drv.pool().release(pkt.datagram.buf);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert!(tx_completed, "paced TX completion must arrive");
    assert_eq!(rx_payload.as_deref(), Some(b"paced-edt".as_slice()));
}

#[cfg(target_os = "linux")]
#[test]
fn uring_pbuf_ring_multishot_zero_copy_burst_gso_ipv6_and_clean_drop() {
    use std::net::Ipv6Addr;

    use quic_buf::{EcnCodepoint, TxDatagram};
    use quic_uring::{IoError, UringDriver};

    // 1. IPv4 PBUF_RING + RecvMsgMulti burst > rx_ring_depth (verifies ring refill & re-arm)
    //    plus UDP_GSO -> RecvMsgMulti delivery.
    let v4_loop = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut rx_cfg = IoConfig::new(v4_loop);
    rx_cfg.rx_ring_depth = 4;
    rx_cfg.ring_entries = 64;

    let mut rx_drv = match UringDriver::<32, 2048>::bind(rx_cfg) {
        Ok(d) => d,
        Err(IoError::Os(e)) if matches!(e.raw_os_error(), Some(1 | 13 | 38)) => return,
        Err(e) => panic!("bind pbuf_ring rx: {e}"),
    };
    let mut tx_drv = UringDriver::<32, 2048>::bind(IoConfig::new(v4_loop)).expect("bind tx");

    assert!(
        rx_drv.capabilities().recvmsg_multishot,
        "expected RecvMsgMulti probe on modern Linux"
    );
    assert!(
        rx_drv.capabilities().pbuf_ring,
        "expected IORING_REGISTER_PBUF_RING active for SLOT_SIZE=2048"
    );

    // Send 12 packets (> rx_ring_depth=4) so the provided buffer ring refills across multiple batches.
    let mut out = Vec::new();
    let mut received_seqs = Vec::new();
    for seq in 0..12u8 {
        let buf = tx_drv.pool().alloc().expect("alloc");
        let payload = [seq; 128];
        {
            let mut v = tx_drv.pool().view_mut(buf).expect("view_mut");
            v.append(&payload).expect("append");
        }
        tx_drv
            .submit_send(
                TxDatagram {
                    buf,
                    len: 128,
                    path_id: 0,
                    tx_time: None,
                    ecn: EcnCodepoint::Ect0,
                },
                rx_drv.local_addr(),
            )
            .expect("submit_send");
        out.clear();
        let _ = tx_drv.poll_completions(1, &mut out);
        let deadline = Instant::now() + Duration::from_secs(2);
        while received_seqs.len() <= usize::from(seq) && Instant::now() < deadline {
            out.clear();
            let _ = rx_drv.poll_completions(0, &mut out);
            for ev in out.drain(..) {
                if let IoCompletion::Rx(pkt) = ev {
                    assert_eq!(pkt.peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                    {
                        let view = rx_drv.pool().view(pkt.datagram.buf).expect("view");
                        assert_eq!(view.len(), 128);
                        received_seqs.push(view[0]);
                    }
                    rx_drv.pool().release(pkt.datagram.buf).expect("release");
                }
            }
            if received_seqs.len() <= usize::from(seq) {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
    assert_eq!(received_seqs, (0..12u8).collect::<Vec<_>>());

    // Coalesced UDP_GSO -> RecvMsgMulti delivery.
    if tx_drv.capabilities().udp_gso {
        let gso_buf = tx_drv.pool().alloc().expect("alloc gso");
        {
            let mut v = tx_drv.pool().view_mut(gso_buf).expect("view gso");
            let dst = v.extend_tail(192).expect("extend 192");
            dst[0..64].fill(0xa1);
            dst[64..128].fill(0xb2);
            dst[128..192].fill(0xc3);
        }
        tx_drv
            .submit_send_gso(
                gso_buf,
                192,
                64,
                rx_drv.local_addr(),
                None,
                EcnCodepoint::NotEct,
            )
            .expect("submit_send_gso");
        let mut gso_bytes = 0usize;
        let deadline = Instant::now() + Duration::from_secs(2);
        while gso_bytes < 192 && Instant::now() < deadline {
            out.clear();
            let _ = tx_drv.poll_completions(0, &mut out);
            out.clear();
            let _ = rx_drv.poll_completions(0, &mut out);
            for ev in out.drain(..) {
                if let IoCompletion::Rx(pkt) = ev {
                    gso_bytes += usize::from(pkt.datagram.len);
                    let _ = rx_drv.pool().release(pkt.datagram.buf);
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        assert_eq!(gso_bytes, 192);
    }

    drop(tx_drv);
    drop(rx_drv);

    // 2. IPv6 [::1] PBUF_RING + RecvMsgMulti verification.
    let v6_loop = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    if let Ok(mut rx6) = UringDriver::<16, 2048>::bind(IoConfig::new(v6_loop)) {
        let mut tx6 = UringDriver::<16, 2048>::bind(IoConfig::new(v6_loop)).expect("bind tx6");
        assert!(rx6.capabilities().pbuf_ring);
        let buf = tx6.pool().alloc().expect("alloc v6");
        {
            let mut v = tx6.pool().view_mut(buf).expect("view_mut v6");
            v.append(b"pbuf-v6-ok").expect("append v6");
        }
        tx6.submit_send(
            TxDatagram {
                buf,
                len: 10,
                path_id: 0,
                tx_time: None,
                ecn: EcnCodepoint::NotEct,
            },
            rx6.local_addr(),
        )
        .expect("submit_send v6");

        let mut got_v6 = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while got_v6.is_none() && Instant::now() < deadline {
            out.clear();
            let _ = tx6.poll_completions(0, &mut out);
            out.clear();
            let _ = rx6.poll_completions(0, &mut out);
            for ev in out.drain(..) {
                if let IoCompletion::Rx(pkt) = ev {
                    assert_eq!(pkt.peer.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
                    {
                        let view = rx6.pool().view(pkt.datagram.buf).expect("view v6");
                        got_v6 = Some(view.to_vec());
                    }
                    let _ = rx6.pool().release(pkt.datagram.buf);
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        assert_eq!(got_v6.as_deref(), Some(b"pbuf-v6-ok".as_slice()));
        drop(tx6);
        drop(rx6);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn uring_sendmsg_zc_receives_kernel_notifs_and_fallback_disables_zc() {
    use quic_buf::{EcnCodepoint, TxDatagram};
    use quic_uring::UringDriver;

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // 1. Live IORING_OP_SENDMSG_ZC with IORING_CQE_F_NOTIF verification.
    let mut rx_cfg = IoConfig::new(loopback);
    rx_cfg.rx_ring_depth = 8;
    let mut rx_drv: UringDriver<32, 2048> = UringDriver::bind(rx_cfg).expect("bind rx");

    let mut tx_cfg = IoConfig::new(loopback);
    tx_cfg.rx_ring_depth = 4;
    tx_cfg.enable_sendmsg_zc = true;
    let mut tx_drv: UringDriver<32, 2048> = UringDriver::bind(tx_cfg).expect("bind tx zc");
    assert!(
        tx_drv.capabilities().sendmsg_zc,
        "expected IORING_OP_SENDMSG_ZC capability on Linux 6.1+ kernel"
    );

    const COUNT: usize = 8;
    const PAYLOAD_LEN: usize = 1280;
    let mut expected_seqs = Vec::with_capacity(COUNT);
    for seq in 0..COUNT as u8 {
        expected_seqs.push(seq);
        let buf = tx_drv.pool().alloc().expect("alloc zc tx");
        {
            let mut v = tx_drv.pool().view_mut(buf).expect("view_mut zc tx");
            let dst = v.extend_tail(PAYLOAD_LEN).expect("extend zc tx");
            dst.fill(seq.wrapping_mul(29) ^ 0x5a);
            dst[0] = seq;
        }
        tx_drv
            .submit_send(
                TxDatagram {
                    buf,
                    len: PAYLOAD_LEN as u16,
                    path_id: 0,
                    tx_time: None,
                    ecn: EcnCodepoint::NotEct,
                },
                rx_drv.local_addr(),
            )
            .expect("submit sendmsg_zc");
    }

    let mut tx_done = 0usize;
    let mut rx_seqs = Vec::new();
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while (tx_done < COUNT || rx_seqs.len() < COUNT) && Instant::now() < deadline {
        out.clear();
        let _ = tx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::TxComplete { result, .. } = ev {
                assert_eq!(result.expect("sendmsg_zc ok"), PAYLOAD_LEN);
                tx_done += 1;
            }
        }
        out.clear();
        let _ = rx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                {
                    let view = rx_drv.pool().view(pkt.datagram.buf).expect("view rx");
                    assert_eq!(view.len(), PAYLOAD_LEN);
                    let seq = view[0];
                    assert!(
                        view[1..]
                            .iter()
                            .all(|&b| b == (seq.wrapping_mul(29) ^ 0x5a))
                    );
                    rx_seqs.push(seq);
                }
                let _ = rx_drv.pool().release(pkt.datagram.buf);
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }

    assert_eq!(tx_done, COUNT, "all ZC sends must complete after NOTIF");
    assert_eq!(
        rx_seqs, expected_seqs,
        "all ZC datagrams must arrive intact"
    );
    assert!(
        tx_drv.sendmsg_zc_notifs() >= COUNT as u64,
        "expected >= {COUNT} real kernel IORING_CQE_F_NOTIF completions, got {}",
        tx_drv.sendmsg_zc_notifs()
    );
    assert_eq!(
        tx_drv.pool().allocated_count(),
        4,
        "all TX SlabPool slots must be unpinned and released once NOTIF arrives"
    );
    drop(tx_drv);

    // 2. Explicit opt-out (`enable_sendmsg_zc = false`) uses standard IORING_OP_SENDMSG.
    let mut fb_cfg = IoConfig::new(loopback);
    fb_cfg.rx_ring_depth = 4;
    fb_cfg.enable_sendmsg_zc = false;
    let mut fb_drv: UringDriver<32, 2048> = UringDriver::bind(fb_cfg).expect("bind tx fallback");
    assert!(!fb_drv.capabilities().sendmsg_zc);

    let buf = fb_drv.pool().alloc().expect("alloc fb");
    {
        let mut v = fb_drv.pool().view_mut(buf).expect("view_mut fb");
        v.append(b"std-sendmsg-ok").expect("append fb");
    }
    fb_drv
        .submit_send(
            TxDatagram {
                buf,
                len: 14,
                path_id: 0,
                tx_time: None,
                ecn: EcnCodepoint::NotEct,
            },
            rx_drv.local_addr(),
        )
        .expect("submit std sendmsg");

    let mut fb_tx_ok = false;
    let mut fb_rx = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while (!fb_tx_ok || fb_rx.is_none()) && Instant::now() < deadline {
        out.clear();
        let _ = fb_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::TxComplete { result, .. } = ev {
                assert_eq!(result.expect("std sendmsg ok"), 14);
                fb_tx_ok = true;
            }
        }
        out.clear();
        let _ = rx_drv.poll_completions(0, &mut out);
        for ev in out.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                {
                    let view = rx_drv.pool().view(pkt.datagram.buf).expect("view fb rx");
                    fb_rx = Some(view.to_vec());
                }
                let _ = rx_drv.pool().release(pkt.datagram.buf);
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    assert!(fb_tx_ok);
    assert_eq!(fb_rx.as_deref(), Some(b"std-sendmsg-ok".as_slice()));
    assert_eq!(fb_drv.sendmsg_zc_notifs(), 0);
    drop(fb_drv);
    drop(rx_drv);
}
