//! End-to-end Tokio async QUIC server/client integration tests over `quic-tokio`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use quic_tls_rustls::ServerName;
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tokio::QuicEndpoint;
use quic_uring::EndpointConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_server_and_client_async_read_write_multi_stream_and_datagram() {
    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    let server = QuicEndpoint::server(EndpointConfig::new(localhost_ephemeral()), server_tls)
        .expect("start server");
    let server_addr = server.local_addr();
    let client = QuicEndpoint::client(EndpointConfig::new(localhost_ephemeral()), client_tls)
        .expect("start client");

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept client");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi stream");
        let mut req = Vec::new();
        recv.read_to_end(&mut req).await.expect("async read");
        assert_eq!(req.len(), 131_072);

        // Echo payload back using AsyncWriteExt!
        send.write_all(&req).await.expect("async write");
        send.shutdown().await.expect("async shutdown");

        // Receive full-MTU 1350B datagram and echo back.
        let dg = conn.recv_datagram().await.expect("recv dgram");
        assert_eq!(dg.len(), 1350);
        conn.send_datagram(dg).await.expect("echo dgram");
        server
    });

    let conn = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .await
        .expect("connect");

    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 241) as u8).collect();
    send.write_all_bytes(&payload)
        .await
        .expect("client write_all");
    send.finish().await.expect("client finish");

    let echoed = recv.read_all(256 * 1024).await.expect("client read_all");
    assert_eq!(
        echoed, payload,
        "128 KiB AsyncRead/AsyncWrite roundtrip must match"
    );

    let big_dg = vec![0x7e; 1350];
    conn.send_datagram(big_dg.clone())
        .await
        .expect("send 1350B datagram");
    let echoed_dg = conn.recv_datagram().await.expect("recv echoed datagram");
    assert_eq!(echoed_dg, big_dg);

    let server = server_task.await.expect("server task");
    client.shutdown();
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_stream_write_backpressure_preserves_fifo_order_with_finish_and_clean_drop() {
    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    let server = QuicEndpoint::server(EndpointConfig::new(localhost_ephemeral()), server_tls)
        .expect("start server");
    let server_addr = server.local_addr();
    let client = QuicEndpoint::client(EndpointConfig::new(localhost_ephemeral()), client_tls)
        .expect("start client");

    // Payload larger than the 256 KiB stream sliding window forces partial stream_write backpressure.
    let expected: Vec<u8> = (0..320_000u32).map(|i| ((i * 31) % 251) as u8).collect();
    let expected_srv = expected.clone();

    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        let (_send, mut recv) = conn.accept_bi().await.expect("accept bi");
        let got = recv.read_all(512 * 1024).await.expect("read_all");
        assert_eq!(got.len(), expected_srv.len());
        assert_eq!(got, expected_srv);
        // Drop server without calling shutdown() to verify weak-sender clean worker exit.
    });

    let conn = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .await
        .expect("connect");
    let (mut send, _recv) = conn.open_bi().await.expect("open_bi");

    // Write > 256 KiB followed by finish() — strict per-stream FIFO ordering must prevent
    // finish() from overtaking partial chunks in pending_writes.
    send.write_all(&expected).await.expect("write_all > 256KiB");
    send.shutdown().await.expect("shutdown/fin");

    server_task.await.expect("server task");
    // Drop client/conn/send without calling shutdown() to verify clean worker teardown.
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_idle_endpoint_wakes_immediately_from_eventfd_on_command_and_drop() {
    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    let server = QuicEndpoint::server(EndpointConfig::new(localhost_ephemeral()), server_tls)
        .expect("start server");
    let server_addr = server.local_addr();
    let client = QuicEndpoint::client(EndpointConfig::new(localhost_ephemeral()), client_tls)
        .expect("start client");

    // Let both workers settle into idle blocking `io_uring` wait (`drive_wait(None)`).
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    let server_task = tokio::spawn(async move {
        let conn = tokio::time::timeout(std::time::Duration::from_secs(3), server.accept())
            .await
            .expect("server accept must wake immediately")
            .expect("accepted");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi");
        let msg = recv.read_all(1024).await.expect("read");
        assert_eq!(msg, b"ping-eventfd");
        send.write_all(b"pong-eventfd").await.expect("write");
        send.shutdown().await.expect("fin");
        server.shutdown();
    });

    let conn = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        ),
    )
    .await
    .expect("client connect must wake immediately")
    .expect("connected");

    let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
    send.write_all(b"ping-eventfd").await.expect("write");
    send.shutdown().await.expect("fin");
    let reply = recv.read_all(1024).await.expect("read reply");
    assert_eq!(reply, b"pong-eventfd");
    server_task.await.expect("server task");

    // Start another completely idle endpoint (no connections, no timers) and drop it directly
    // to verify `CmdTxInner::drop` wakes the blocked `eventfd` worker without hanging.
    let (_c2, s2_tls) = build_test_tls_configs(&[b"h3"], None);
    let idle =
        QuicEndpoint::server(EndpointConfig::new(localhost_ephemeral()), s2_tls).expect("idle");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    drop(idle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_rapid_command_bursts_drop_churn_and_poll_udp_fallback() {
    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    // 1. Rapid concurrent command bursts across 8 bidirectional streams on Linux io_uring + eventfd.
    let server = QuicEndpoint::server(
        EndpointConfig::new(localhost_ephemeral()),
        server_tls.clone(),
    )
    .expect("start server");
    let server_addr = server.local_addr();
    let client = QuicEndpoint::client(
        EndpointConfig::new(localhost_ephemeral()),
        client_tls.clone(),
    )
    .expect("start client");

    let srv_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi");
            tasks.push(tokio::spawn(async move {
                let req = recv.read_all(4096).await.expect("read");
                send.write_all(&req).await.expect("echo");
                send.shutdown().await.expect("fin");
            }));
        }
        for t in tasks {
            t.await.expect("stream task");
        }
        server
    });

    let conn = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .await
        .expect("connect");

    let mut client_tasks = Vec::new();
    for i in 0u8..8 {
        let c = conn.clone();
        client_tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = c.open_bi().await.expect("open bi");
            let msg = vec![0x20 + i; 128];
            send.write_all(&msg).await.expect("write");
            send.shutdown().await.expect("fin");
            let got = recv.read_all(4096).await.expect("read reply");
            assert_eq!(got, msg);
        }));
    }
    for t in client_tasks {
        t.await.expect("client stream task");
    }
    let server = srv_task.await.expect("srv task");
    drop(conn);
    drop(client);
    drop(server);

    // 2. Rapid idle-endpoint creation & immediate drop churn (no hangs or lost disconnect wakeups).
    for _ in 0..6 {
        let ep = QuicEndpoint::server(
            EndpointConfig::new(localhost_ephemeral()),
            server_tls.clone(),
        )
        .expect("churn ep");
        drop(ep);
    }

    // 3. Explicit PollUdp fallback (`prefer_io_uring = false`) end-to-end verification on Linux.
    let mut srv_cfg = EndpointConfig::new(localhost_ephemeral());
    srv_cfg.io.prefer_io_uring = false;
    let mut cli_cfg = EndpointConfig::new(localhost_ephemeral());
    cli_cfg.io.prefer_io_uring = false;

    let fb_server = QuicEndpoint::server(srv_cfg, server_tls).expect("fb server");
    let fb_addr = fb_server.local_addr();
    let fb_client = QuicEndpoint::client(cli_cfg, client_tls).expect("fb client");

    let fb_srv_task = tokio::spawn(async move {
        let conn = tokio::time::timeout(std::time::Duration::from_secs(3), fb_server.accept())
            .await
            .expect("fb accept timeout")
            .expect("fb accepted");
        let (mut send, mut recv) = conn.accept_bi().await.expect("fb bi");
        let data = recv.read_all(1024).await.expect("fb read");
        assert_eq!(data, b"poll-udp-fallback");
        send.write_all(b"poll-udp-ok").await.expect("fb write");
        send.shutdown().await.expect("fb fin");
        fb_server.shutdown();
    });

    let fb_conn = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        fb_client.connect(fb_addr, ServerName::try_from("quic-rs.test").expect("sni")),
    )
    .await
    .expect("fb connect timeout")
    .expect("fb connected");
    let (mut send, mut recv) = fb_conn.open_bi().await.expect("fb open_bi");
    send.write_all(b"poll-udp-fallback").await.expect("fb send");
    send.shutdown().await.expect("fb fin");
    let reply = recv.read_all(1024).await.expect("fb reply");
    assert_eq!(reply, b"poll-udp-ok");
    fb_srv_task.await.expect("fb srv task");
    fb_client.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_bounded_backpressure_halts_sender_and_resumes_on_read() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);
    let server = QuicEndpoint::server(EndpointConfig::new(localhost_ephemeral()), server_tls)
        .expect("start server");
    let server_addr = server.local_addr();
    let client = QuicEndpoint::client(EndpointConfig::new(localhost_ephemeral()), client_tls)
        .expect("start client");

    let payload: Vec<u8> = (0usize..(2 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 4)) & 0xff) as u8)
        .collect();
    let expected = payload.clone();

    let (recv_ready_tx, recv_ready_rx) = tokio::sync::oneshot::channel();
    let srv_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("accept");
        let (_send, recv) = conn.accept_bi().await.expect("accept bi");
        let _ = recv_ready_tx.send((server, conn, recv));
    });

    let c_conn = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .await
        .expect("connect");
    let (mut send, _recv) = c_conn.open_bi().await.expect("open_bi");

    let sent_bytes = Arc::new(AtomicUsize::new(0));
    let sender_done = Arc::new(AtomicBool::new(false));
    let sent_bytes_w = Arc::clone(&sent_bytes);
    let sender_done_w = Arc::clone(&sender_done);

    let sender_task = tokio::spawn(async move {
        for chunk in payload.chunks(32 * 1024) {
            send.write_all(chunk).await.expect("write chunk");
            sent_bytes_w.fetch_add(chunk.len(), Ordering::Relaxed);
        }
        send.shutdown().await.expect("shutdown");
        sender_done_w.store(true, Ordering::Release);
    });

    let (server, _s_conn, mut s_recv) = recv_ready_rx.await.expect("recv handle");
    srv_task.await.expect("srv task");

    // Do not read from `s_recv`; bounded STREAM_RECV_CAP + QUIC receive window must halt sender.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !sender_done.load(Ordering::Acquire),
        "sender must block under bounded backpressure when receiver stops reading (sent={} B)",
        sent_bytes.load(Ordering::Relaxed)
    );

    // Now consume all 2 MiB; RecvStream waker resumes driver drain and unblocks sender cleanly.
    let mut got = Vec::with_capacity(expected.len());
    let mut chunk_buf = [0u8; 32 * 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s_recv.read(&mut chunk_buf))
            .await
            .expect("read timeout")
            .expect("read ok");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk_buf[..n]);
    }
    tokio::time::timeout(Duration::from_secs(5), sender_task)
        .await
        .expect("sender resume timeout")
        .expect("sender task ok");
    assert!(sender_done.load(Ordering::Acquire));
    assert_eq!(got.len(), expected.len());
    assert_eq!(got, expected);

    client.shutdown();
    server.shutdown();
}
