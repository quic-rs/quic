//! Full end-to-end pure-Rust TLS 1.3 + QUIC + HTTP/3 + MASQUE (CONNECT-UDP & CONNECT-IP) tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use quic_buf::{DurationNs, InstantNs};
use quic_core::{Connection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role};
use quic_crypto::{CipherSuite, QuicVersion};
use quic_masque::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, IpAddressEntry, IpRouteEntry, MasqueEndpoint,
    MasqueEvent, MasqueProtocol, encode_address_capsule, encode_route_capsule,
    parse_connect_udp_path,
};
use quic_sim::{LinkProfile, SimHarness};
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tls_rustls::{HandshakeStatus, ServerName, TlsSession};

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
    use quic_masque::{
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
