# quic-rs

A layered, pure-Rust QUIC stack designed around three unified pillars:

1. **Completion-first & Thread-per-Core Zero-Copy Core (`quic-buf`, `quic-lb`, `quic-uring`)**:
   Generational, fixed-capacity slab buffer pools (`SlabPool`) registered directly with Linux `io_uring` (`IORING_REGISTER_BUFFERS`), `UDP_GSO`/`UDP_GRO`, `SO_TXTIME` (`SCM_TXTIME`) pacing, cross-platform non-blocking/IOCP fallback, and stateless `draft-ietf-quic-load-balancers` (QUIC-LB) Connection ID routing with Linux kernel `SO_REUSEPORT` BPF steering.
2. **Strict `#![no_std]` Deterministic Sans-I/O Core (`quic-core`)**:
   Zero heap allocation (`no_std`, no `alloc`) and `< 32 KiB` embedded footprint (`Connection<2, 32>`), explicit illegal-state-unrepresentable state machines, RFC 9000/9369 packet/frame/transport-parameter codecs, reliable sliding-window `CRYPTO`/`STREAM` retransmission & ordered reassembly with `MAX_DATA`/`MAX_STREAM_DATA`/`MAX_STREAMS` flow control, non-dropping event backpressure, RFC 9002 recovery, per-path multipath PN spaces (`draft-ietf-quic-multipath`), and verified bare-metal `thumbv7em-none-eabihf` + `wasm32-unknown-unknown` compilation.
3. **Pure-Rust TLS 1.3 + Multipath + BBRv3 + Unified H3/WebTransport/MASQUE (`quic-crypto`, `quic-tls-rustls`, `quic-h3`, `quic-wt`, `quic-masque`)**:
   100% pure-Rust cryptography and TLS 1.3 (`rustls` + `rustls-pure` + `quic-crypto`, zero BoringSSL/C dependencies, post-quantum `X25519MLKEM768`), first-class multipath failover + BBRv3 pacing, and unified Sans-I/O HTTP/3 + QPACK (RFC 9114/9204), WebTransport over HTTP/3 (RFC 9220/9297), and MASQUE CONNECT-UDP/CONNECT-IP (RFC 9298/9484) directly over `quic-core`.

## Workspace Layout

| Crate | `no_std` | Role |
|---|---|---|
| `crates/quic-buf` | Yes (no `alloc`) | Generational zero-copy `SlabPool` with in-flight kernel pinning, `BufId`, `TxDatagram`/`RxDatagram`, `PacingTime` (`SO_TXTIME`), ECN |
| `crates/quic-crypto` | Yes (no `alloc`) | Pure-Rust RFC 9001/9369 HKDF, AES-128-GCM, ChaCha20-Poly1305, multipath nonces, header protection, key updates |
| `crates/quic-lb` | Yes (no `alloc`) | `draft-ietf-quic-load-balancers` CID generation & stateless routing (Plaintext, Block Cipher, 4-pass Feistel) |
| `crates/quic-core` | Yes (no `alloc`) | Sans-I/O QUIC wire/transport-param codecs, reliable `CRYPTO`/`STREAM` coalescing + full flow control (`MAX_*`/`*_BLOCKED`), CID rotation/Stateless Reset, `Retry`/`NEW_TOKEN`/`VersionNegotiation`, DPLPMTUD, `ACK_FREQUENCY`, per-path multipath PN spaces, RFC 9002 recovery, BBRv3, qlog/metrics |
| `crates/quic-tls-rustls` | `std` | Pure-Rust TLS 1.3 QUIC handshake (`rustls::quic` + `rustls-pure` + `quic-crypto`, zero C/BoringSSL) with 0-RTT early data |
| `crates/quic-uring` | `std` | Thread-per-core Linux `io_uring` registered-buffer data plane + `eventfd` wakeup, multi-connection `Endpoint` runtime (O(1) CID/Stateless Reset routing, `TimerWheel`, stateless `Retry`), native Windows IOCP overlapped UDP backend, `SO_TXTIME`, `UDP_GSO`/`UDP_GRO`, kernel `SO_REUSEPORT` QUIC-LB cBPF/eBPF verifier & loader, portable fallback |
| `crates/quic-tokio` | `std` | Ergonomic `Send + Sync` Tokio async adapter (`QuicEndpoint`, `QuicConnection`, `AsyncWrite`/`AsyncRead` streams, datagrams) over `quic-uring`'s zero-sleep `eventfd`-woken `Endpoint` worker |
| `crates/quic-h3` | Yes (`alloc`) | Sans-I/O HTTP/3 (RFC 9114), QPACK (RFC 9204 + RFC 7541 Huffman), HTTP Datagrams & Capsules (RFC 9297) |
| `crates/quic-wt` | Yes (`alloc`) | Sans-I/O WebTransport over HTTP/3 (Extended CONNECT, bidi/uni streams, datagrams, session close/drain capsules) |
| `crates/quic-masque` | Yes (`alloc`) | Sans-I/O MASQUE CONNECT-UDP (RFC 9298) & CONNECT-IP (RFC 9484, IPv4/IPv6 address/route capsules + IP datagrams) |
| `crates/quic-sim` | `std` | Deterministic discrete-event multipath network simulator & end-to-end verification harness |
| `crates/quic-interop` | `std` | External third-party wire interop suite (`quinn-proto` client & server + `curl --http3-only` / `ngtcp2` / `nghttp3` / `OpenSSL`) + `bench_vs_quinn` localhost/lossy-link benchmark |
| `fuzz/` | `std` | `cargo-fuzz` / `libfuzzer-sys` harnesses (`packet_parse`, `frame_decode`, `qpack_decode`, `h3_state_machine`) |

## Verification

Run the full local CI parity gate (`fmt`, `clippy -D warnings`, `nextest`, doctests, ARM Cortex-M4F `no_std`, WASM `no_std`, `cargo hack` feature powerset, `rustdoc -D warnings`, zero C/BoringSSL check, and `fuzz/` compile check):

```bash
just ci
```

Privileged Linux kernel verification (`BPF_PROG_TYPE_SK_REUSEPORT` + `SO_ATTACH_REUSEPORT_EBPF`, and `SO_TXTIME` with `tc qdisc fq` in isolated `CLONE_NEWNET` namespaces), benchmarks, plus additional target, MSRV, and aliasing checks:

```bash
# Live privileged Linux kernel eBPF & SO_TXTIME tests (requires passwordless sudo / CAP_BPF + CAP_NET_ADMIN)
just ci-privileged

# Localhost & deterministic lossy-link BBRv3 benchmark vs quinn-proto
just bench

# Check cargo-fuzz harnesses compile
just fuzz-check

# MSRV (Rust 1.89.0)
just msrv

# Windows cross-target check (IOCP/fallback data plane)
just windows-check

# Miri Stacked Borrows & Tree Borrows check on SlabPool and UringDriver slot states
just miri

# Verify zero C/BoringSSL/ring/aws-lc dependencies in production crates (excluding quic-interop test harness)
just pure-rust-check
```
