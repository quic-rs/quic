//! Real external HTTP/3 wire interoperability test: `curl --http3-only` (`ngtcp2` + `nghttp3` +
//! `OpenSSL`) against `quic-rs`'s pure-Rust HTTP/3 server (`quic-uring` + `quic-core` +
//! `quic-tls-rustls` + `quic-h3`) over localhost UDP.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use quic_core::packet::{LongHeader, LongPacketType, PacketHeader, parse_header_prefix};
use quic_core::{Connection, ConnectionConfig, ConnectionId, Role, StreamId};
use quic_crypto::CipherSuite;
use quic_h3::{H3Connection, H3Event, H3Settings, Header};
use quic_interop::encode_cert_pem;
use quic_tls_rustls::pure_rust_quic_provider_for_suite;
use quic_tls_rustls::test_certs::generate_ed25519_cert;
use quic_tls_rustls::{HandshakeStatus, TlsSession};
use quic_uring::{CompletionDriver, IoCompletion, IoConfig, monotonic_now_ns};
use rustls::ServerConfig;

fn curl_supports_http3() -> bool {
    Command::new("curl")
        .arg("--version")
        .output()
        .ok()
        .is_some_and(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout.contains("HTTP3")
        })
}

fn spawn_h3_server(
    server_tls_cfg: ServerConfig,
    stop: Arc<AtomicBool>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();

    let handle = thread::spawn(move || {
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut drv: CompletionDriver<64, 1500> =
            CompletionDriver::bind(IoConfig::new(loopback)).expect("bind h3 server");
        addr_tx.send(drv.local_addr()).expect("send local addr");
        let s_cid = ConnectionId::try_from_slice(&[0x48, 0x33, 0x53, 0x52, 0x56, 0x01, 0x02, 0x03])
            .expect("s_cid");
        let mut peer_addr: Option<SocketAddr> = None;
        let mut conn_state: Option<(Connection<4, 64>, TlsSession, H3Connection, bool)> = None;
        let mut req_method: Option<Vec<u8>> = None;
        let mut req_path: Option<Vec<u8>> = None;
        let mut req_body = Vec::new();
        let mut pending_response: Option<(StreamId, Vec<u8>)> = None;
        let mut completions = Vec::new();

        while !stop.load(Ordering::Relaxed) {
            let now_ns = monotonic_now_ns();
            completions.clear();
            let _ = drv.poll_completions(0, &mut completions);

            for ev in completions.drain(..) {
                if let IoCompletion::Rx(pkt) = ev {
                    if conn_state.is_none() {
                        let parsed = {
                            let view = drv.pool().view(pkt.datagram.buf).expect("view");
                            parse_header_prefix(&view, s_cid.len())
                        };
                        if let Ok(PacketHeader::Long(LongHeader {
                            version,
                            packet_type: LongPacketType::Initial,
                            dcid: odcid,
                            scid: client_scid,
                            ..
                        })) = parsed
                        {
                            let mut s_cfg =
                                ConnectionConfig::new(Role::Server, version, s_cid, client_scid)
                                    .with_external_tls();
                            s_cfg
                                .local_transport_params
                                .original_destination_connection_id = Some(odcid);
                            let mut tls = TlsSession::new_server(
                                &server_tls_cfg,
                                version,
                                s_cfg.local_transport_params,
                            )
                            .expect("h3 tls server");
                            let mut conn =
                                Connection::new(s_cfg, odcid, now_ns).expect("h3 quic conn");
                            let _ = tls.drive(&mut conn);
                            let h3 = H3Connection::new(H3Settings::default());
                            peer_addr = Some(pkt.peer);
                            conn_state = Some((conn, tls, h3, false));
                        }
                    }

                    if let Some((conn, tls, _, _)) = conn_state.as_mut() {
                        let _ = conn.on_rx_datagram(drv.pool(), pkt.datagram);
                        let _ = tls.drive(conn);
                    } else {
                        let _ = drv.pool().release(pkt.datagram.buf);
                    }
                }
            }

            if let Some((conn, tls, h3, h3_started)) = conn_state.as_mut() {
                if let Some(t) = conn.next_timeout()
                    && now_ns >= t
                {
                    conn.on_timeout(now_ns);
                }
                let status = tls.drive(conn);
                if matches!(status, Ok(HandshakeStatus::Complete)) && !*h3_started {
                    let _ = h3.ensure_initialized(conn);
                    *h3_started = true;
                }
                if *h3_started {
                    let _ = h3.poll(conn);
                    while let Some(ev) = h3.poll_event() {
                        match ev {
                            H3Event::Headers {
                                stream_id,
                                headers,
                                fin,
                            } => {
                                for h in headers {
                                    if h.name == b":method" {
                                        req_method = Some(h.value);
                                    } else if h.name == b":path" {
                                        req_path = Some(h.value);
                                    }
                                }
                                if fin {
                                    let method = req_method.as_deref().unwrap_or(b"GET");
                                    let path = req_path.as_deref().unwrap_or(b"/");
                                    let body = format!(
                                        "hello from quic-rs h3 {} {}",
                                        String::from_utf8_lossy(method),
                                        String::from_utf8_lossy(path)
                                    )
                                    .into_bytes();
                                    pending_response = Some((stream_id, body));
                                }
                            }
                            H3Event::Data {
                                stream_id,
                                data,
                                fin,
                            } => {
                                req_body.extend_from_slice(&data);
                                if fin {
                                    let mut body = b"echo:".to_vec();
                                    body.extend_from_slice(&req_body);
                                    pending_response = Some((stream_id, body));
                                }
                            }
                            H3Event::Finished(stream_id) if pending_response.is_none() => {
                                let mut body = b"echo:".to_vec();
                                body.extend_from_slice(&req_body);
                                pending_response = Some((stream_id, body));
                            }
                            _ => {}
                        }
                    }

                    if let Some((sid, body)) = pending_response.take() {
                        let len_str = body.len().to_string();
                        let resp_headers = [
                            Header::new(b":status", b"200"),
                            Header::new(b"x-quic-stack", b"quic-rs"),
                            Header::new(b"content-type", b"text/plain"),
                            Header::new(b"content-length", len_str.as_bytes()),
                        ];
                        let _ = h3.send_headers(conn, sid, &resp_headers, false);
                        let _ = h3.send_data(conn, sid, &body, true);
                    }
                    let _ = h3.flush_writes(conn);
                }

                if let Some(peer) = peer_addr {
                    for _ in 0..16 {
                        match conn.poll_transmit(drv.pool(), now_ns) {
                            Ok(Some(tx)) => {
                                if drv.submit_send(tx, peer).is_err() {
                                    let _ = drv.pool().release(tx.buf);
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }

            thread::sleep(Duration::from_millis(1));
        }
    });

    let addr = addr_rx.recv().expect("recv server addr");
    (addr, handle)
}

#[test]
fn curl_http3_get_and_post_interop_with_quic_rs_server() {
    if !curl_supports_http3() {
        return;
    }

    let id = generate_ed25519_cert(&["localhost"]);
    let cert_pem = encode_cert_pem(id.cert_der.as_ref());
    let cert_path = std::env::temp_dir().join(format!(
        "quic-rs-curl-h3-interop-{}.pem",
        std::process::id()
    ));
    std::fs::write(&cert_path, &cert_pem).expect("write temp cert pem");

    let provider = Arc::new(pure_rust_quic_provider_for_suite(
        CipherSuite::Aes128GcmSha256,
    ));
    let mut server_tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("server cert");
    server_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    // 1. Real HTTP/3 GET via curl (ngtcp2 + nghttp3 + OpenSSL).
    let stop_get = Arc::new(AtomicBool::new(false));
    let (addr_get, handle_get) = spawn_h3_server(server_tls_cfg.clone(), Arc::clone(&stop_get));
    let start = Instant::now();
    let get_out = Command::new("curl")
        .args([
            "--http3-only",
            "--silent",
            "--show-error",
            "--include",
            "--max-time",
            "5",
            "--cacert",
            cert_path.to_str().expect("utf8 path"),
            "--resolve",
            &format!("localhost:{}:127.0.0.1", addr_get.port()),
            &format!("https://localhost:{}/interop", addr_get.port()),
        ])
        .output()
        .expect("spawn curl GET");
    stop_get.store(true, Ordering::Relaxed);
    handle_get.join().expect("join GET server");

    let get_stdout = String::from_utf8_lossy(&get_out.stdout);
    let get_stderr = String::from_utf8_lossy(&get_out.stderr);
    assert!(
        get_out.status.success(),
        "curl --http3-only GET failed in {:?}: stderr={get_stderr}\nstdout={get_stdout}",
        start.elapsed()
    );
    assert!(
        get_stdout.contains("HTTP/3 200"),
        "expected HTTP/3 200 status, got: {get_stdout}"
    );
    assert!(
        get_stdout
            .to_ascii_lowercase()
            .contains("x-quic-stack: quic-rs"),
        "expected x-quic-stack header, got: {get_stdout}"
    );
    assert!(
        get_stdout.contains("hello from quic-rs h3 GET /interop"),
        "expected response body, got: {get_stdout}"
    );

    // 2. Real HTTP/3 POST with request body via curl (ngtcp2 + nghttp3 + OpenSSL).
    let stop_post = Arc::new(AtomicBool::new(false));
    let (addr_post, handle_post) = spawn_h3_server(server_tls_cfg, Arc::clone(&stop_post));
    let post_out = Command::new("curl")
        .args([
            "--http3-only",
            "--silent",
            "--show-error",
            "--include",
            "--max-time",
            "5",
            "--cacert",
            cert_path.to_str().expect("utf8 path"),
            "--resolve",
            &format!("localhost:{}:127.0.0.1", addr_post.port()),
            "-X",
            "POST",
            "--data-binary",
            "payload-from-curl-nghttp3",
            &format!("https://localhost:{}/echo", addr_post.port()),
        ])
        .output()
        .expect("spawn curl POST");
    stop_post.store(true, Ordering::Relaxed);
    handle_post.join().expect("join POST server");

    let _ = std::fs::remove_file(&cert_path);

    let post_stdout = String::from_utf8_lossy(&post_out.stdout);
    let post_stderr = String::from_utf8_lossy(&post_out.stderr);
    assert!(
        post_out.status.success(),
        "curl --http3-only POST failed: stderr={post_stderr}\nstdout={post_stdout}"
    );
    assert!(
        post_stdout.contains("HTTP/3 200"),
        "expected HTTP/3 200 status on POST, got: {post_stdout}"
    );
    assert!(
        post_stdout.contains("echo:payload-from-curl-nghttp3"),
        "expected echoed POST body, got: {post_stdout}"
    );
}
