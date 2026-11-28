//! Full end-to-end pure-Rust TLS 1.3 + QUIC + HTTP/3 + QPACK + RFC 9297 Datagram tests.

use quic_buf::{DurationNs, InstantNs};
use quic_core::{Connection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role};
use quic_crypto::{CipherSuite, QuicVersion};
use quic_h3::{H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3Settings, Header};
use quic_sim::{LinkProfile, SimHarness};
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tls_rustls::{HandshakeStatus, ServerName, TlsSession};

fn establish_tls_pair() -> (SimHarness, TlsSession, TlsSession) {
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

    let mut sim = SimHarness::new(client, server, 101);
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
            return (sim, c_tls, s_tls);
        }
    }
    panic!("TLS 1.3 QUIC handshake did not complete");
}

#[test]
fn full_tls13_quic_http3_request_response_datagram_and_goaway() {
    let (mut sim, c_tls, s_tls) = establish_tls_pair();
    assert_eq!(c_tls.alpn_protocol(), Some(b"h3".as_slice()));
    assert_eq!(s_tls.alpn_protocol(), Some(b"h3".as_slice()));

    let mut client_h3 = H3Connection::new(H3Settings::default());
    let mut server_h3 = H3Connection::new(H3Settings::default());

    // Exchange HTTP/3 Control streams & SETTINGS.
    for _ in 0..10 {
        client_h3.poll(&mut sim.client).expect("c h3");
        server_h3.poll(&mut sim.server).expect("s h3");
        sim.run_until(sim.now() + DurationNs::from_millis(15));
    }
    assert!(client_h3.peer_settings().is_some());
    assert!(server_h3.peer_settings().is_some());
    assert!(server_h3.peer_settings().expect("s").h3_datagram);

    // Send HTTP/3 POST request with QPACK headers + 1,100-byte body!
    let req_headers = [
        Header::new(b":method", b"POST"),
        Header::new(b":scheme", b"https"),
        Header::new(b":authority", b"localhost"),
        Header::new(b":path", b"/api/v1/echo"),
        Header::new(b"content-type", b"application/octet-stream"),
    ];
    let req_body: Vec<u8> = (0..1100u16).map(|i| ((i * 19) & 0xff) as u8).collect();
    let req_sid = client_h3
        .send_request(&mut sim.client, &req_headers, false)
        .expect("send req");
    client_h3
        .send_data(&mut sim.client, req_sid, &req_body, true)
        .expect("send body");

    // Also send an RFC 9297 H3 Datagram bound to req_sid.
    client_h3
        .send_datagram(&mut sim.client, req_sid, b"h3-dgram-payload")
        .expect("send h3 dgram");

    let mut server_req_headers = None;
    let mut server_req_body = Vec::new();
    let mut server_saw_fin = false;
    let mut server_saw_dgram = false;
    let mut server_responded = false;

    let mut client_resp_headers = None;
    let mut client_resp_body = Vec::new();
    let mut client_saw_fin = false;
    let mut client_saw_goaway = None;

    for _ in 0..80 {
        client_h3.poll(&mut sim.client).expect("c poll");
        server_h3.poll(&mut sim.server).expect("s poll");

        while let Some(ev) = server_h3.poll_event() {
            match ev {
                H3Event::Headers {
                    stream_id, headers, ..
                } if stream_id == req_sid => {
                    server_req_headers = Some(headers);
                }
                H3Event::Data {
                    stream_id,
                    data,
                    fin,
                } if stream_id == req_sid => {
                    server_req_body.extend_from_slice(&data);
                    if fin {
                        server_saw_fin = true;
                    }
                }
                H3Event::Finished(stream_id) if stream_id == req_sid => {
                    server_saw_fin = true;
                }
                H3Event::Datagram { stream_id, payload } if stream_id == req_sid => {
                    assert_eq!(payload, b"h3-dgram-payload");
                    server_saw_dgram = true;
                }
                _ => {}
            }
        }

        if server_saw_fin && !server_responded {
            let resp_headers = [
                Header::new(b":status", b"200"),
                Header::new(b"server", b"quic-rs-h3"),
            ];
            server_h3
                .send_headers(&mut sim.server, req_sid, &resp_headers, false)
                .expect("resp hdrs");
            server_h3
                .send_data(&mut sim.server, req_sid, b"echo-ok-1100", true)
                .expect("resp body");
            server_h3.send_goaway(&mut sim.server, 4).expect("goaway");
            server_responded = true;
        }

        while let Some(ev) = client_h3.poll_event() {
            match ev {
                H3Event::Headers {
                    stream_id, headers, ..
                } if stream_id == req_sid => {
                    client_resp_headers = Some(headers);
                }
                H3Event::Data {
                    stream_id,
                    data,
                    fin,
                } if stream_id == req_sid => {
                    client_resp_body.extend_from_slice(&data);
                    if fin {
                        client_saw_fin = true;
                    }
                }
                H3Event::Finished(stream_id) if stream_id == req_sid => {
                    client_saw_fin = true;
                }
                H3Event::GoAway(id) => {
                    client_saw_goaway = Some(id);
                }
                _ => {}
            }
        }

        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if client_saw_fin && server_saw_dgram && client_saw_goaway.is_some() {
            break;
        }
    }

    assert_eq!(server_req_headers.as_deref(), Some(req_headers.as_slice()));
    assert_eq!(server_req_body, req_body);
    assert!(server_saw_dgram);
    assert_eq!(
        client_resp_headers.as_deref(),
        Some(
            [
                Header::new(b":status", b"200"),
                Header::new(b"server", b"quic-rs-h3")
            ]
            .as_slice()
        )
    );
    assert_eq!(client_resp_body, b"echo-ok-1100");
    assert_eq!(client_saw_goaway, Some(4));
}

#[test]
fn h3_rejects_forbidden_h2_settings_and_frame_types() {
    // SETTINGS frame containing HTTP/2 reserved setting ID 0x02 (ENABLE_PUSH) -> SettingsError.
    let bad_settings = [0x04, 0x02, 0x02, 0x01];
    assert_eq!(
        H3Frame::decode(&bad_settings),
        Err(H3Error::Protocol(H3ErrorCode::SettingsError))
    );

    // HTTP/2 PRIORITY frame (0x02) forbidden in HTTP/3 -> FrameUnexpected.
    let bad_frame = [0x02, 0x00];
    assert_eq!(
        H3Frame::decode(&bad_frame),
        Err(H3Error::Protocol(H3ErrorCode::FrameUnexpected))
    );
}

#[test]
fn qpack_rejects_dynamic_references_violating_required_insert_count() {
    use quic_h3::qpack::{QpackDecoder, QpackEncoder};

    let mut dec = QpackDecoder::new(4096);
    let mut enc_stream = QpackEncoder::encode_set_capacity(256);
    enc_stream.extend_from_slice(&QpackEncoder::encode_insert_literal(
        b"x-secret",
        b"value",
        false,
    ));
    dec.decode_encoder_stream(&enc_stream).expect("insert 1");
    assert_eq!(dec.insert_count(), 1);

    // 1. RIC = 0, Sign = 0, DeltaBase = 1 -> base = 1, dynamic indexed line idx = 0 (abs = 0 >= RIC=0).
    let ric_zero_dyn = [0x00, 0x01, 0x80];
    assert_eq!(
        dec.decode_field_section(&ric_zero_dyn),
        Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))
    );

    // 2. Encoded RIC = 2 (RIC = 1), Sign = 0, DeltaBase = 0 (base = 1), post-base idx = 0 (abs = 1 >= RIC=1).
    let post_base_oob = [0x02, 0x00, 0x10];
    assert_eq!(
        dec.decode_field_section(&post_base_oob),
        Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))
    );

    // 3. Encoded RIC = 3 (RIC = 2 > insert_count = 1).
    let ric_too_high = [0x03, 0x00];
    assert_eq!(
        dec.decode_field_section(&ric_too_high),
        Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))
    );
}

#[test]
fn h3_rejects_duplicate_critical_streams_and_truncated_frame_on_fin() {
    let (mut sim, _c_tls, _s_tls) = establish_tls_pair();
    let mut client_h3 = H3Connection::new(H3Settings::default());
    let mut server_h3 = H3Connection::new(H3Settings::default());

    client_h3
        .ensure_initialized(&mut sim.client)
        .expect("c init");
    server_h3
        .ensure_initialized(&mut sim.server)
        .expect("s init");
    for _ in 0..10 {
        client_h3.poll(&mut sim.client).expect("c poll");
        server_h3.poll(&mut sim.server).expect("s poll");
        sim.run_until(sim.now() + DurationNs::from_millis(15));
    }

    // 1. Client opens a SECOND Control uni stream (0x00) -> server must return StreamCreationError.
    let dup_ctrl = sim
        .client
        .open_stream(quic_core::StreamDirection::Unidirectional)
        .expect("open dup ctrl");
    sim.client
        .stream_write(dup_ctrl, &[0x00, 0x04, 0x00], false)
        .expect("write dup ctrl");
    let mut saw_dup_err = false;
    for _ in 0..10 {
        sim.run_until(sim.now() + DurationNs::from_millis(15));
        if matches!(
            server_h3.poll(&mut sim.server),
            Err(H3Error::Protocol(H3ErrorCode::StreamCreationError))
        ) {
            saw_dup_err = true;
            break;
        }
    }
    assert!(
        saw_dup_err,
        "duplicate Control stream must fail with StreamCreationError"
    );

    // 2. Fresh connection: client sends a truncated DATA frame (type=0x00, len=10, only 3 bytes + FIN).
    let (mut sim2, _c2, _s2) = establish_tls_pair();
    let mut client2 = H3Connection::new(H3Settings::default());
    let mut server2 = H3Connection::new(H3Settings::default());
    client2
        .ensure_initialized(&mut sim2.client)
        .expect("c2 init");
    server2
        .ensure_initialized(&mut sim2.server)
        .expect("s2 init");
    let bad_req = sim2
        .client
        .open_stream(quic_core::StreamDirection::Bidirectional)
        .expect("open bad req");
    sim2.client
        .stream_write(bad_req, &[0x00, 0x0a, 0xaa, 0xbb, 0xcc], true)
        .expect("write truncated data");
    let mut saw_frame_err = false;
    for _ in 0..15 {
        let _ = client2.poll(&mut sim2.client);
        sim2.run_until(sim2.now() + DurationNs::from_millis(15));
        if matches!(
            server2.poll(&mut sim2.server),
            Err(H3Error::Protocol(H3ErrorCode::FrameError))
        ) {
            saw_frame_err = true;
            break;
        }
    }
    assert!(
        saw_frame_err,
        "truncated HTTP/3 frame terminated by FIN must fail with FrameError"
    );
}
