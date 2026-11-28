//! Full end-to-end pure-Rust TLS 1.3 + QUIC + HTTP/3 + WebTransport integration test.

use quic_buf::{DurationNs, InstantNs};
use quic_core::{Connection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role};
use quic_crypto::{CipherSuite, QuicVersion};
use quic_sim::{LinkProfile, SimHarness};
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tls_rustls::{HandshakeStatus, ServerName, TlsSession};
use quic_wt::{WebTransportEndpoint, WtEvent};

fn establish_tls_pair() -> SimHarness {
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

    let mut sim = SimHarness::new(client, server, 202);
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
fn full_tls13_webtransport_session_bidi_uni_datagram_and_close_capsule() {
    let mut sim = establish_tls_pair();
    let mut client_wt = WebTransportEndpoint::new();
    let mut server_wt = WebTransportEndpoint::new();

    // Initiate WebTransport Extended CONNECT session.
    let session_id = client_wt
        .connect(&mut sim.client, b"localhost", b"/realtime/game")
        .expect("wt connect");

    let mut established = false;
    let mut bidi_sid = None;
    let mut uni_sid = None;
    let mut server_bidi_sid = None;
    let mut server_uni_sid = None;
    let mut server_bidi_data = Vec::new();
    let mut server_uni_data = Vec::new();
    let mut server_echoed = false;
    let mut client_echo_data = Vec::new();
    let mut server_saw_dgram = false;
    let mut client_closed = false;
    let mut server_saw_close = None;

    for _ in 0..100 {
        client_wt.poll(&mut sim.client).expect("c wt poll");
        server_wt.poll(&mut sim.server).expect("s wt poll");

        while let Some(ev) = server_wt.poll_event() {
            match ev {
                WtEvent::SessionRequest {
                    session_id: sid,
                    authority,
                    path,
                } => {
                    assert_eq!(sid, session_id);
                    assert_eq!(authority, b"localhost");
                    assert_eq!(path, b"/realtime/game");
                    server_wt
                        .accept_session(&mut sim.server, sid)
                        .expect("accept wt");
                }
                WtEvent::BidiStreamOpened {
                    session_id: sid,
                    stream_id,
                } => {
                    assert_eq!(sid, session_id);
                    server_bidi_sid = Some(stream_id);
                }
                WtEvent::UniStreamOpened {
                    session_id: sid,
                    stream_id,
                } => {
                    assert_eq!(sid, session_id);
                    server_uni_sid = Some(stream_id);
                }
                WtEvent::DatagramReceived {
                    session_id: sid,
                    payload,
                } => {
                    assert_eq!(sid, session_id);
                    assert_eq!(payload, b"wt-unreliable-tick");
                    server_saw_dgram = true;
                }
                WtEvent::SessionClosed {
                    session_id: sid,
                    error_code,
                    reason,
                } => {
                    assert_eq!(sid, session_id);
                    server_saw_close = Some((error_code, reason));
                }
                _ => {}
            }
        }

        while let Some(ev) = client_wt.poll_event() {
            if let WtEvent::SessionEstablished(sid) = ev {
                assert_eq!(sid, session_id);
                established = true;
                // Open WebTransport bidi stream, uni stream, and send datagram!
                let bs = client_wt
                    .open_bidi_stream(&mut sim.client, sid)
                    .expect("open wt bidi");
                client_wt
                    .write_stream(&mut sim.client, bs, b"wt-bidi-ping", true)
                    .expect("write wt bidi");
                bidi_sid = Some(bs);

                let us = client_wt
                    .open_uni_stream(&mut sim.client, sid)
                    .expect("open wt uni");
                client_wt
                    .write_stream(&mut sim.client, us, b"wt-uni-telemetry", true)
                    .expect("write wt uni");
                uni_sid = Some(us);

                client_wt
                    .send_datagram(&mut sim.client, sid, b"wt-unreliable-tick")
                    .expect("wt dgram");
            }
        }

        // Read & echo on WebTransport streams.
        let mut buf = [0u8; 256];
        if let Some(s_bs) = server_bidi_sid
            && let Ok((n, fin)) = server_wt.read_stream(&mut sim.server, s_bs, &mut buf)
        {
            server_bidi_data.extend_from_slice(&buf[..n]);
            if fin && !server_echoed {
                server_wt
                    .write_stream(&mut sim.server, s_bs, b"wt-bidi-pong", true)
                    .expect("echo wt bidi");
                server_echoed = true;
            }
        }
        if let Some(s_us) = server_uni_sid
            && let Ok((n, _)) = server_wt.read_stream(&mut sim.server, s_us, &mut buf)
        {
            server_uni_data.extend_from_slice(&buf[..n]);
        }
        if let Some(c_bs) = bidi_sid
            && let Ok((n, fin)) = client_wt.read_stream(&mut sim.client, c_bs, &mut buf)
        {
            client_echo_data.extend_from_slice(&buf[..n]);
            if fin && !client_closed && server_saw_dgram && server_uni_data == b"wt-uni-telemetry" {
                client_wt
                    .close_session(&mut sim.client, session_id, 42, b"done")
                    .expect("close wt session");
                client_closed = true;
            }
        }

        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if server_saw_close.is_some() {
            break;
        }
    }

    assert!(established);
    assert!(uni_sid.is_some());
    assert_eq!(server_bidi_data, b"wt-bidi-ping");
    assert_eq!(client_echo_data, b"wt-bidi-pong");
    assert_eq!(server_uni_data, b"wt-uni-telemetry");
    assert!(server_saw_dgram);
    assert_eq!(server_saw_close, Some((42, b"done".to_vec())));
}

#[test]
fn webtransport_rejects_unknown_session_and_reads_empty_fin_stream() {
    use quic_core::{BufWriter, StreamDirection, VarInt};
    use quic_wt::WtError;

    // 1. Unknown session ID on incoming WebTransport bidi stream must fail with UnknownSession.
    let mut sim = establish_tls_pair();
    let mut server_wt = WebTransportEndpoint::new();
    let mut client_wt = WebTransportEndpoint::new();
    client_wt.poll(&mut sim.client).expect("c init");
    server_wt.poll(&mut sim.server).expect("s init");

    let rogue_bidi = sim
        .client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open rogue");
    let mut hdr = [0u8; 16];
    let mut w = BufWriter::new(&mut hdr);
    w.write_varint(VarInt::from(0x41u8)).expect("wt signal");
    w.write_varint(VarInt::try_from_u64(999).expect("999"))
        .expect("bad sess");
    let hdr_len = w.written();
    sim.client
        .stream_write(rogue_bidi, &hdr[..hdr_len], true)
        .expect("write rogue");

    let mut rejected = false;
    for _ in 0..15 {
        let _ = client_wt.poll(&mut sim.client);
        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if matches!(
            server_wt.poll(&mut sim.server),
            Err(WtError::UnknownSession)
        ) {
            rejected = true;
            break;
        }
    }
    assert!(
        rejected,
        "WebTransport stream for unknown session_id must be rejected"
    );

    // 2. Established session: zero-payload WebTransport bidi stream with immediate FIN returns Ok((0, true)).
    let mut sim2 = establish_tls_pair();
    let mut c_wt = WebTransportEndpoint::new();
    let mut s_wt = WebTransportEndpoint::new();
    let sess = c_wt
        .connect(&mut sim2.client, b"wt.example:443", b"/empty")
        .expect("connect");

    let mut established = false;
    let mut opened_empty_sid = None;
    let mut empty_fin_read = false;

    for _ in 0..40 {
        c_wt.poll(&mut sim2.client).expect("c2 poll");
        s_wt.poll(&mut sim2.server).expect("s2 poll");

        while let Some(ev) = s_wt.poll_event() {
            match ev {
                WtEvent::SessionRequest { session_id, .. } => {
                    s_wt.accept_session(&mut sim2.server, session_id)
                        .expect("accept");
                }
                WtEvent::BidiStreamOpened {
                    session_id,
                    stream_id,
                } if session_id == sess => {
                    opened_empty_sid = Some(stream_id);
                }
                _ => {}
            }
        }
        while let Some(ev) = c_wt.poll_event() {
            if ev == WtEvent::SessionEstablished(sess) && !established {
                established = true;
                let es = c_wt
                    .open_bidi_stream(&mut sim2.client, sess)
                    .expect("open empty");
                c_wt.write_stream(&mut sim2.client, es, &[], true)
                    .expect("send empty fin");
            }
        }

        if let Some(sid) = opened_empty_sid {
            let mut buf = [0u8; 16];
            if let Ok((n, fin)) = s_wt.read_stream(&mut sim2.server, sid, &mut buf)
                && n == 0
                && fin
            {
                empty_fin_read = true;
                break;
            }
        }
        sim2.run_until(sim2.now() + DurationNs::from_millis(15));
    }

    assert!(established);
    assert!(
        empty_fin_read,
        "zero-byte WebTransport stream with FIN must return Ok((0, true))"
    );
}
