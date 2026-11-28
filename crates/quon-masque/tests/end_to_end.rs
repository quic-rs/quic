//! Full end-to-end pure-Rust TLS 1.3 + QUIC + HTTP/3 + MASQUE (CONNECT-UDP & CONNECT-IP) tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use quon_buf::{DurationNs, InstantNs};
use quon_core::{Connection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role};
use quon_crypto::{CipherSuite, QuicVersion};
use quon_masque::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, IpAddressEntry, IpRouteEntry, MasqueEndpoint,
    MasqueEvent, MasqueProtocol, encode_address_capsule, encode_route_capsule,
    parse_connect_udp_path,
};
use quon_sim::{LinkProfile, SimHarness};
use quon_tls_rustls::test_certs::build_test_tls_configs;
use quon_tls_rustls::{HandshakeStatus, ServerName, TlsSession};

fn establish_tls_pair(seed: u64) -> SimHarness {
    let (c_tls_cfg, s_tls_cfg) =
        build_test_tls_configs(&[b"h3"], Some(CipherSuite::Aes128GcmSha256));
    let c_cid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("c cid");
    let s_cid = ConnectionId::try_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).expect("s cid");

    let c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid).with_external_tls();
    let mut s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();
    s_cfg
        .local_transport_params
        .original_destination_connection_id = Some(s_cid);

    let mut c_tls = TlsSession::new_client(
        &c_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        c_cfg.local_transport_params,
    )
    .expect("c tls");
    let mut s_tls =
        TlsSession::new_server(&s_tls_cfg, QuicVersion::V1, s_cfg.local_transport_params)
            .expect("s tls");

    let mut client = Connection::new(c_cfg, s_cid, InstantNs::ZERO).expect("c");
    let mut server = Connection::new(s_cfg, s_cid, InstantNs::ZERO).expect("s");
    c_tls.drive(&mut client).expect("c init");
    s_tls.drive(&mut server).expect("s init");

    let mut sim = SimHarness::new(client, server, seed);
    sim.set_link(PathId::PRIMARY, LinkProfile::default());

    for _ in 0..80 {
        let cs = c_tls.drive(&mut sim.client).expect("c drive");
        let ss = s_tls.drive(&mut sim.server).expect("s drive");
        sim.run_until(sim.now() + DurationNs::from_millis(20));
        if cs == HandshakeStatus::Complete
            && ss == HandshakeStatus::Complete
            && sim.client.state() == ConnectionState::Established
            && sim.server.state() == ConnectionState::Established
        {
            return sim;
        }
    }
    panic!("TLS 1.3 handshake timed out");
}

#[test]
fn full_tls13_masque_connect_udp_datagram_and_capsule_fallback() {
    let mut sim = establish_tls_pair(303);
    let mut client_m = MasqueEndpoint::new();
    let mut server_m = MasqueEndpoint::new();

    let tunnel_sid = client_m
        .connect_udp(&mut sim.client, "proxy.example:443", "192.0.2.6", 53)
        .expect("connect-udp");

    let mut client_established = false;
    let mut server_packets = Vec::new();
    let mut client_packets = Vec::new();

    for _ in 0..80 {
        client_m.poll(&mut sim.client).expect("c poll");
        server_m.poll(&mut sim.server).expect("s poll");

        while let Some(ev) = server_m.poll_event() {
            match ev {
                MasqueEvent::TunnelRequest {
                    stream_id,
                    protocol,
                    path,
                    ..
                } => {
                    assert_eq!(stream_id, tunnel_sid);
                    assert_eq!(protocol, MasqueProtocol::ConnectUdp);
                    let path_str = std::str::from_utf8(&path).expect("utf8");
                    assert_eq!(
                        parse_connect_udp_path(path_str).expect("parse"),
                        (String::from("192.0.2.6"), 53)
                    );
                    server_m
                        .accept_tunnel(&mut sim.server, stream_id, protocol)
                        .expect("accept udp tunnel");
                }
                MasqueEvent::PacketReceived {
                    stream_id,
                    protocol,
                    payload,
                } => {
                    assert_eq!(stream_id, tunnel_sid);
                    assert_eq!(protocol, MasqueProtocol::ConnectUdp);
                    server_packets.push(payload.clone());
                    // Echo back via HTTP/3 Datagram!
                    server_m
                        .send_packet_datagram(&mut sim.server, stream_id, &payload)
                        .expect("proxy echo");
                }
                _ => {}
            }
        }

        while let Some(ev) = client_m.poll_event() {
            match ev {
                MasqueEvent::TunnelEstablished {
                    stream_id,
                    protocol,
                } => {
                    assert_eq!(stream_id, tunnel_sid);
                    assert_eq!(protocol, MasqueProtocol::ConnectUdp);
                    client_established = true;
                    // Send one UDP packet over RFC 9297 H3 Datagram and one over DATAGRAM capsule!
                    client_m
                        .send_packet_datagram(&mut sim.client, stream_id, b"dns-query-via-dgram")
                        .expect("send udp dgram");
                    client_m
                        .send_packet_capsule(&mut sim.client, stream_id, b"dns-query-via-capsule")
                        .expect("send udp capsule");
                }
                MasqueEvent::PacketReceived {
                    stream_id,
                    protocol,
                    payload,
                } => {
                    assert_eq!(stream_id, tunnel_sid);
                    assert_eq!(protocol, MasqueProtocol::ConnectUdp);
                    client_packets.push(payload);
                }
                _ => {}
            }
        }

        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if client_packets.len() == 2 {
            break;
        }
    }

    assert!(client_established);
    assert_eq!(server_packets.len(), 2);
    assert!(server_packets.contains(&b"dns-query-via-dgram".to_vec()));
    assert!(server_packets.contains(&b"dns-query-via-capsule".to_vec()));
    assert_eq!(client_packets.len(), 2);
    assert!(client_packets.contains(&b"dns-query-via-dgram".to_vec()));
    assert!(client_packets.contains(&b"dns-query-via-capsule".to_vec()));
}

#[test]
fn full_tls13_masque_connect_ip_capsules_and_raw_ip_tunnel() {
    let mut sim = establish_tls_pair(404);
    let mut client_m = MasqueEndpoint::new();
    let mut server_m = MasqueEndpoint::new();

    let ip_sid = client_m
        .connect_ip(
            &mut sim.client,
            "vpn.example:443",
            "/.well-known/masque/ip/*/*/",
        )
        .expect("connect-ip");

    let req_entry = IpAddressEntry {
        request_id: 7,
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_len: 0,
    };
    let assigned_entries = [
        IpAddressEntry {
            request_id: 7,
            ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            prefix_len: 24,
        },
        IpAddressEntry {
            request_id: 0,
            ip: IpAddr::V6(Ipv6Addr::new(0xfd88, 0, 0, 0, 0, 0, 0, 2)),
            prefix_len: 64,
        },
    ];
    let advertised_routes = [IpRouteEntry {
        start_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 0)),
        end_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 255)),
        ip_protocol: 0,
    }];
    // Minimal synthetic 28-byte IPv4/UDP packet payload.
    let raw_ipv4_pkt = [
        0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 88, 0, 2, 10,
        88, 0, 1, 0x04, 0xd2, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
    ];

    let mut client_assigned = None;
    let mut client_routes = None;
    let mut server_saw_ip_pkt = None;

    for _ in 0..80 {
        client_m.poll(&mut sim.client).expect("c poll");
        server_m.poll(&mut sim.server).expect("s poll");

        while let Some(ev) = server_m.poll_event() {
            match ev {
                MasqueEvent::TunnelRequest {
                    stream_id,
                    protocol,
                    ..
                } => {
                    assert_eq!(protocol, MasqueProtocol::ConnectIp);
                    server_m
                        .accept_tunnel(&mut sim.server, stream_id, protocol)
                        .expect("accept ip");
                }
                MasqueEvent::AddressRequest { stream_id, entries } => {
                    assert_eq!(entries, [req_entry]);
                    let assign = encode_address_capsule(CAPSULE_ADDRESS_ASSIGN, &assigned_entries)
                        .expect("assign");
                    let routes = encode_route_capsule(&advertised_routes).expect("routes");
                    server_m
                        .send_capsule(&mut sim.server, stream_id, &assign)
                        .expect("send assign");
                    server_m
                        .send_capsule(&mut sim.server, stream_id, &routes)
                        .expect("send routes");
                }
                MasqueEvent::PacketReceived {
                    stream_id,
                    protocol,
                    payload,
                } => {
                    assert_eq!(stream_id, ip_sid);
                    assert_eq!(protocol, MasqueProtocol::ConnectIp);
                    server_saw_ip_pkt = Some(payload);
                }
                _ => {}
            }
        }

        while let Some(ev) = client_m.poll_event() {
            match ev {
                MasqueEvent::TunnelEstablished {
                    stream_id,
                    protocol,
                } => {
                    assert_eq!(protocol, MasqueProtocol::ConnectIp);
                    let req =
                        encode_address_capsule(CAPSULE_ADDRESS_REQUEST, &[req_entry]).expect("req");
                    client_m
                        .send_capsule(&mut sim.client, stream_id, &req)
                        .expect("send req");
                }
                MasqueEvent::AddressAssign { stream_id, entries } => {
                    client_assigned = Some(entries);
                    client_m
                        .send_packet_datagram(&mut sim.client, stream_id, &raw_ipv4_pkt)
                        .expect("send ipv4 pkt");
                }
                MasqueEvent::RouteAdvertisement { routes, .. } => {
                    client_routes = Some(routes);
                }
                _ => {}
            }
        }

        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if server_saw_ip_pkt.is_some() && client_routes.is_some() {
            break;
        }
    }

    assert_eq!(
        client_assigned.as_deref(),
        Some(assigned_entries.as_slice())
    );
    assert_eq!(client_routes.as_deref(), Some(advertised_routes.as_slice()));
    assert_eq!(server_saw_ip_pkt.as_deref(), Some(raw_ipv4_pkt.as_slice()));
}

#[test]
fn masque_rejects_malformed_capsules_and_paths() {
    use quon_masque::{
        MasqueError, decode_address_capsule, decode_context_payload, decode_route_capsule,
        encode_address_capsule, encode_route_capsule, parse_connect_udp_path,
    };

    // Invalid prefix_len > 32 for IPv4 and > 128 for IPv6.
    assert_eq!(
        encode_address_capsule(
            0x01,
            &[IpAddressEntry {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                prefix_len: 33,
            }],
        ),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(
        decode_address_capsule(&[0x01, 4, 10, 0, 0, 1, 33]),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(
        decode_address_capsule(&[0x01, 9, 10, 0, 0, 1, 24]),
        Err(MasqueError::InvalidFormat)
    );

    // Inverted IPv4 route range (start > end) and mismatched IP families.
    assert_eq!(
        encode_route_capsule(&[IpRouteEntry {
            start_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            end_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ip_protocol: 0,
        }]),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(
        encode_route_capsule(&[IpRouteEntry {
            start_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            end_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip_protocol: 0,
        }]),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(
        decode_route_capsule(&[4, 10, 0, 0, 10, 10, 0, 0, 1, 0]),
        Err(MasqueError::InvalidFormat)
    );

    // Malformed CONNECT-UDP path and empty context payload.
    assert_eq!(
        parse_connect_udp_path("/bad/path"),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(
        parse_connect_udp_path("/.well-known/masque/udp/host/notaport/"),
        Err(MasqueError::InvalidFormat)
    );
    assert_eq!(decode_context_payload(&[]), Err(MasqueError::InvalidFormat));
}

#[test]
fn masque_zero_copy_slabpool_rx_to_tx_forwarding_reuses_same_buf_id() {
    use quon_buf::{EcnCodepoint, RxDatagram, SlabPool};
    use quon_masque::MasqueError;

    // Two independent TLS 1.3 QUIC hops connected through a zero-copy MASQUE proxy:
    //   client_a ---> [proxy_in  <-- same SlabPool BufId -->  proxy_out] ---> target_b
    let mut hop1 = establish_tls_pair(0xaa01);
    let mut hop2 = establish_tls_pair(0xbb02);

    let mut client_m = MasqueEndpoint::new();
    let mut proxy_in_m = MasqueEndpoint::new();
    let mut proxy_out_m = MasqueEndpoint::new();
    let mut target_m = MasqueEndpoint::new();

    // Establish CONNECT-UDP tunnel on hop 1 (with a distinct non-zero stream ID by opening an
    // earlier client bidi stream first so `in_sid != out_sid`) and hop 2.
    let _dummy_sid = hop1
        .client
        .open_stream(quon_core::StreamDirection::Bidirectional)
        .expect("dummy stream to offset in_sid");
    let in_sid = client_m
        .connect_udp(&mut hop1.client, "proxy.example", "198.51.100.7", 5353)
        .expect("hop1 connect_udp");
    let out_sid = proxy_out_m
        .connect_udp(&mut hop2.client, "upstream.example", "198.51.100.7", 5353)
        .expect("hop2 connect_udp");
    assert_ne!(
        in_sid, out_sid,
        "inbound and outbound MASQUE tunnel stream IDs must differ to verify independent lookup"
    );

    for _ in 0..40 {
        client_m.poll(&mut hop1.client).expect("c poll");
        proxy_in_m.poll(&mut hop1.server).expect("pin poll");
        while let Some(ev) = proxy_in_m.poll_event() {
            if let MasqueEvent::TunnelRequest {
                stream_id,
                protocol,
                ..
            } = ev
            {
                proxy_in_m
                    .accept_tunnel(&mut hop1.server, stream_id, protocol)
                    .expect("accept hop1");
            }
        }
        let _ = client_m.poll_event();
        hop1.run_until(hop1.now() + DurationNs::from_millis(15));

        proxy_out_m.poll(&mut hop2.client).expect("pout poll");
        target_m.poll(&mut hop2.server).expect("tgt poll");
        while let Some(ev) = target_m.poll_event() {
            if let MasqueEvent::TunnelRequest {
                stream_id,
                protocol,
                ..
            } = ev
            {
                target_m
                    .accept_tunnel(&mut hop2.server, stream_id, protocol)
                    .expect("accept hop2");
            }
        }
        let _ = proxy_out_m.poll_event();
        hop2.run_until(hop2.now() + DurationNs::from_millis(15));
    }

    // Shared proxy SlabPool: verify exact same BufId passes from RX through MASQUE re-framing to TX.
    let proxy_pool: SlabPool<32, 1600> = SlabPool::new();
    let payload = b"zero-copy-masque-udp-forwarding-payload-9298";

    // Client sends a MASQUE UDP datagram; capture the encrypted 1-RTT packet from hop1.client.
    let now = hop1.now() + DurationNs::from_millis(50);
    client_m
        .send_packet_datagram(&mut hop1.client, in_sid, payload)
        .expect("client send datagram");
    let c_tx = hop1
        .client
        .poll_transmit(&hop1.client_pool, now)
        .expect("poll client tx")
        .expect("datagram tx packet");
    let wire_bytes =
        hop1.client_pool.view(c_tx.buf).expect("view")[..usize::from(c_tx.len)].to_vec();
    hop1.client_pool.release(c_tx.buf).expect("release");

    // Load wire packet into proxy's SlabPool (simulating io_uring RX completion into `rx_buf`).
    let rx_buf = proxy_pool.alloc().expect("alloc proxy rx");
    {
        let mut v = proxy_pool.view_mut(rx_buf).expect("vm");
        v.extend_tail(wire_bytes.len())
            .expect("ext")
            .copy_from_slice(&wire_bytes);
    }
    let rx = RxDatagram {
        buf: rx_buf,
        len: wire_bytes.len() as u16,
        path_id: 0,
        rx_time: now,
        ecn: EcnCodepoint::NotEct,
    };

    // 1. Proxy receives with zero-copy ownership transfer (retains `rx_buf`).
    hop1.server
        .on_rx_datagram_zero_copy(&proxy_pool, rx)
        .expect("zero-copy rx");
    assert_eq!(
        proxy_pool.allocated_count(),
        1,
        "rx_buf must stay owned in proxy_pool until forwarded"
    );

    // 2. Proxy strips inbound H3+MASQUE headers via `advance()`, validates against `proxy_in_m`,
    //    prepends outbound headers via `prepend()`, and enqueues the SAME BufId on hop2.client.
    let (stripped_sid, forwarded_buf) = proxy_out_m
        .forward_datagram_zero_copy(
            &proxy_in_m,
            &mut hop1.server,
            &mut hop2.client,
            &proxy_pool,
            out_sid,
        )
        .expect("zero-copy forward")
        .expect("forwarded datagram");
    assert_eq!(stripped_sid, in_sid);
    assert_eq!(
        forwarded_buf, rx_buf,
        "MASQUE forwarding must hand off the exact same SlabPool BufId"
    );

    // 3. Outbound connection seals the 1-RTT packet IN PLACE inside `rx_buf`!
    let tx_now = hop2.now() + DurationNs::from_millis(50);
    let out_tx = hop2
        .client
        .poll_transmit(&proxy_pool, tx_now)
        .expect("poll outbound tx")
        .expect("outbound tx datagram");
    assert_eq!(
        out_tx.buf, rx_buf,
        "outbound poll_transmit must reuse the exact same RX BufId with zero payload copy"
    );
    assert_eq!(
        proxy_pool.allocated_count(),
        1,
        "zero extra slab slots should be allocated on the zero-copy fast path"
    );

    // 4. Deliver forwarded packet to target_b and verify exact payload decryption & delivery.
    let fwd_wire = proxy_pool.view(out_tx.buf).expect("view")[..usize::from(out_tx.len)].to_vec();
    proxy_pool.release(out_tx.buf).expect("release tx buf");
    assert_eq!(
        proxy_pool.allocated_count(),
        0,
        "proxy SlabPool must have zero leaks"
    );

    let tgt_rx_buf = hop2.server_pool.alloc().expect("alloc tgt rx");
    {
        let mut v = hop2.server_pool.view_mut(tgt_rx_buf).expect("vm");
        v.extend_tail(fwd_wire.len())
            .expect("ext")
            .copy_from_slice(&fwd_wire);
    }
    hop2.server
        .on_rx_datagram(
            &hop2.server_pool,
            RxDatagram {
                buf: tgt_rx_buf,
                len: fwd_wire.len() as u16,
                path_id: 0,
                rx_time: tx_now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("target rx");
    target_m.poll(&mut hop2.server).expect("target poll");
    let mut got_payload = None;
    while let Some(ev) = target_m.poll_event() {
        if let MasqueEvent::PacketReceived {
            stream_id,
            protocol,
            payload: p,
        } = ev
        {
            assert_eq!(stream_id, out_sid);
            assert_eq!(protocol, MasqueProtocol::ConnectUdp);
            got_payload = Some(p);
        }
    }
    assert_eq!(got_payload.as_deref(), Some(payload.as_slice()));

    // 5. Verify non-zero Context ID fails cleanly AND releases the SlabPool slot without leaking.
    let bad_buf = proxy_pool.alloc_with_headroom(32).expect("alloc bad");
    {
        let mut v = proxy_pool.view_mut(bad_buf).expect("vm");
        v.append(&[0x00, 0x07, 0xde, 0xad]).expect("append"); // qsid=0, ctx_id=7 (unsupported)
    }
    assert_eq!(
        MasqueEndpoint::strip_datagram_in_place(&proxy_pool, bad_buf),
        Err(MasqueError::UnsupportedContextId(7))
    );
    proxy_pool.release(bad_buf).expect("release bad");
    assert_eq!(proxy_pool.allocated_count(), 0);

    // 6. Verify fallback when caller passes a BufId with 0 headroom: still transmits cleanly
    //    and releases the input slot without leaking.
    let tight_buf = proxy_pool.alloc().expect("alloc tight");
    {
        let mut v = proxy_pool.view_mut(tight_buf).expect("vm");
        v.append(&[0x00, 0x00, b'o', b'k']).expect("append");
    }
    hop2.client
        .send_datagram_buf(None, tight_buf, 4)
        .expect("enqueue tight buf");
    let fb_tx = hop2
        .client
        .poll_transmit(&proxy_pool, tx_now + DurationNs::from_millis(5))
        .expect("poll fallback tx")
        .expect("fallback tx");
    proxy_pool.release(fb_tx.buf).expect("release fb tx");

    // 7. Tiny (0-, 1-, 2-, 3-byte) zero-copy datagrams must NOT suffer trailing 0x00 padding
    //    corruption when sealed in place with `0x30` DATAGRAM framing.
    for tiny in [
        &b""[..],
        &b"\x42"[..],
        &b"\xde\xad"[..],
        &b"\x01\x02\x03"[..],
    ] {
        let b = proxy_pool.alloc_with_headroom(40).expect("alloc tiny");
        {
            let mut v = proxy_pool.view_mut(b).expect("vm tiny");
            v.append(tiny).expect("append tiny");
        }
        hop2.client
            .send_datagram_buf(None, b, tiny.len() as u16)
            .expect("send tiny buf");
        let tx = hop2
            .client
            .poll_transmit(&proxy_pool, tx_now + DurationNs::from_millis(6))
            .expect("poll tiny tx")
            .expect("tiny tx");
        assert_eq!(tx.buf, b, "tiny datagram must still seal in place");
        let wire = proxy_pool.view(tx.buf).expect("view tiny")[..usize::from(tx.len)].to_vec();
        proxy_pool.release(tx.buf).expect("release tiny tx");

        let rx_b = hop2.server_pool.alloc().expect("alloc tiny rx");
        {
            let mut v = hop2.server_pool.view_mut(rx_b).expect("vm tiny rx");
            v.extend_tail(wire.len())
                .expect("ext tiny rx")
                .copy_from_slice(&wire);
        }
        hop2.server
            .on_rx_datagram_zero_copy(
                &hop2.server_pool,
                RxDatagram {
                    buf: rx_b,
                    len: wire.len() as u16,
                    path_id: 0,
                    rx_time: tx_now + DurationNs::from_millis(7),
                    ecn: EcnCodepoint::NotEct,
                },
            )
            .expect("rx tiny zero-copy");
        let got = hop2
            .server
            .recv_datagram_buf()
            .expect("recv tiny pooled dgram");
        assert_eq!(got.buf, rx_b);
        assert_eq!(
            hop2.server_pool.view(got.buf).expect("view got").as_slice(),
            tiny,
            "tiny zero-copy datagram payload must arrive bit-identical without trailing padding"
        );
        hop2.server_pool.release(got.buf).expect("release tiny rx");
    }

    // 8. `send_packet_datagram_zero_copy` rolls back prepended framing if `send_datagram_buf` fails.
    let big = proxy_pool.alloc_with_headroom(32).expect("alloc big");
    {
        let mut v = proxy_pool.view_mut(big).expect("vm big");
        v.extend_tail(1450).expect("ext big").fill(0x7e);
    }
    assert!(
        proxy_out_m
            .send_packet_datagram_zero_copy(&mut hop2.client, &proxy_pool, out_sid, big)
            .is_err(),
        "oversized payload must fail send_datagram_buf"
    );
    assert_eq!(
        proxy_pool.view(big).expect("view big").len(),
        1450,
        "failed send_packet_datagram_zero_copy must restore original active slice"
    );
    proxy_pool.release(big).expect("release big");

    // 9. Congestion control safety (RFC 9221 §5): zero-copy datagrams MUST respect cwnd and not
    //    transmit while cwnd is exhausted.
    let mut cwnd_exhausted = false;
    let drain_t = tx_now + DurationNs::from_millis(8);
    let fill_len = hop2
        .client
        .config()
        .effective_max_datagram_payload()
        .min(512);
    // Exhaust cwnd with max-allowed datagrams (bounded to MAX_INFLIGHT=64).
    for _ in 0..64 {
        let b = proxy_pool.alloc_with_headroom(32).expect("alloc fill");
        {
            let mut v = proxy_pool.view_mut(b).expect("vm fill");
            v.extend_tail(fill_len).expect("ext fill").fill(0x33);
        }
        hop2.client
            .send_datagram_buf(None, b, fill_len as u16)
            .expect("enqueue fill");
        match hop2.client.poll_transmit(&proxy_pool, drain_t) {
            Ok(Some(tx)) => {
                let _ = proxy_pool.release(tx.buf);
            }
            Ok(None) => {
                cwnd_exhausted = true;
                break;
            }
            Err(e) => panic!("unexpected poll_transmit error while filling cwnd: {e}"),
        }
    }
    assert!(
        cwnd_exhausted,
        "expected cwnd to saturate before 64 packets"
    );
    let blocked_buf = proxy_pool.alloc_with_headroom(32).expect("alloc blocked");
    {
        let mut v = proxy_pool.view_mut(blocked_buf).expect("vm blocked");
        v.append(b"must-wait-for-cwnd").expect("append blocked");
    }
    hop2.client
        .send_datagram_buf(None, blocked_buf, 18)
        .expect("enqueue while cwnd full");
    assert!(
        hop2.client
            .poll_transmit(&proxy_pool, drain_t)
            .expect("poll while cwnd full")
            .is_none(),
        "zero-copy datagram must not bypass BBRv3 cwnd when path is congestion-limited"
    );

    hop1.server.drain_datagram_bufs(&proxy_pool);
    hop2.client.drain_datagram_bufs(&proxy_pool);
    assert_eq!(
        proxy_pool.allocated_count(),
        0,
        "all slab slots cleanly reclaimed"
    );
}
