//! External third-party QUIC and HTTP/3 localhost wire interoperability harness for `quic-rs`.
//!
//! Integration tests in this crate exercise real localhost UDP (`io_uring` / `PollUdp`) wire
//! interoperability against independent third-party QUIC and HTTP/3 implementations:
//! - `quinn-proto` (client and server directions: TLS 1.3 handshake, transport parameters,
//!   bidirectional and unidirectional streams, RFC 9221 datagrams, and graceful close)
//! - `curl --http3-only` (`ngtcp2` + `nghttp3` + `OpenSSL`) against `quic-rs`'s pure-Rust
//!   HTTP/3 server (`quic-uring` + `quic-core` + `quic-tls-rustls` + `quic-h3`).

use std::fmt::Write as _;

/// Encodes a DER-encoded X.509 certificate into standard PEM (`-----BEGIN CERTIFICATE-----`).
///
/// Used by external TLS/HTTP/3 interop tests (such as `curl --http3-only --cacert`) so external
/// peers verify `quic-rs`'s pure-Rust Ed25519 certificates without disabling certificate checks.
#[must_use]
pub fn encode_cert_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }

    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        let _ = writeln!(pem, "{}", core::str::from_utf8(line).unwrap_or_default());
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}
