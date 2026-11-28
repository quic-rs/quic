//! Sans-I/O MASQUE implementation covering **CONNECT-UDP (RFC 9298)** and **CONNECT-IP
//! (RFC 9484)** directly over [`quon-h3`](quon_h3) and [`quon-core`](quon_core).
//!
//! Strictly `#![no_std]` (requiring `alloc`) with zero `unsafe` code:
//! - RFC 9298 CONNECT-UDP URI template formatting/parsing, Context ID `0` HTTP Datagram framing,
//!   and RFC 9297 `DATAGRAM` (`0x00`) capsule fallback.
//! - RFC 9484 CONNECT-IP Extended CONNECT negotiation, Context ID `0` IP packet datagrams, and
//!   `ADDRESS_ASSIGN` (`0x01`), `ADDRESS_REQUEST` (`0x02`), and `ROUTE_ADVERTISEMENT` (`0x03`)
//!   capsules for both IPv4 and IPv6 prefixes.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod codec;
mod endpoint;

use core::fmt;

use quon_buf::PoolError;
use quon_core::CoreError;
use quon_h3::H3Error;

pub use codec::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_DATAGRAM, CAPSULE_ROUTE_ADVERTISEMENT,
    CONTEXT_ID_RAW, IpAddressEntry, IpRouteEntry, decode_address_capsule, decode_context_payload,
    decode_route_capsule, encode_address_capsule, encode_context_payload, encode_route_capsule,
    format_connect_udp_path, parse_connect_udp_path,
};
pub use endpoint::{MasqueEndpoint, MasqueEvent};

/// Errors returned by MASQUE CONNECT-UDP / CONNECT-IP operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MasqueError {
    /// Underlying HTTP/3 error.
    H3(H3Error),
    /// Underlying QUIC transport error.
    Transport(CoreError),
    /// Underlying `SlabPool` buffer error during zero-copy datagram forwarding.
    Pool(PoolError),
    /// Referenced tunnel stream ID is unknown.
    UnknownTunnel,
    /// Malformed CONNECT-UDP URI template or IP/prefix capsule.
    InvalidFormat,
    /// Encountered unsupported HTTP Datagram Context ID (non-zero).
    UnsupportedContextId(u64),
}

impl From<H3Error> for MasqueError {
    fn from(value: H3Error) -> Self {
        Self::H3(value)
    }
}

impl From<CoreError> for MasqueError {
    fn from(value: CoreError) -> Self {
        Self::Transport(value)
    }
}

impl From<PoolError> for MasqueError {
    fn from(value: PoolError) -> Self {
        Self::Pool(value)
    }
}

impl fmt::Display for MasqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H3(e) => write!(f, "http/3 error: {e}"),
            Self::Transport(e) => write!(f, "quic error: {e}"),
            Self::Pool(e) => write!(f, "slab pool error: {e}"),
            Self::UnknownTunnel => f.write_str("unknown masque tunnel stream"),
            Self::InvalidFormat => f.write_str("invalid masque uri or capsule format"),
            Self::UnsupportedContextId(id) => write!(f, "unsupported masque context id {id}"),
        }
    }
}

impl core::error::Error for MasqueError {}

/// Tunnel mode negotiated on an Extended CONNECT stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueProtocol {
    /// RFC 9298 UDP proxying (`:protocol = connect-udp`).
    ConnectUdp,
    /// RFC 9484 IP proxying (`:protocol = connect-ip`).
    ConnectIp,
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn connect_udp_uri_and_rfc9484_capsules_roundtrip() {
        let path = format_connect_udp_path("192.0.2.6", 443);
        assert_eq!(path, "/.well-known/masque/udp/192.0.2.6/443/");
        assert_eq!(
            parse_connect_udp_path(&path).expect("parse"),
            (String::from("192.0.2.6"), 443)
        );
        assert_eq!(
            parse_connect_udp_path("/invalid"),
            Err(MasqueError::InvalidFormat)
        );

        let addrs = [
            IpAddressEntry {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                prefix_len: 24,
            },
            IpAddressEntry {
                request_id: 2,
                ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
                prefix_len: 64,
            },
        ];
        let cap = encode_address_capsule(CAPSULE_ADDRESS_ASSIGN, &addrs).expect("encode addr");
        assert_eq!(decode_address_capsule(&cap.value).expect("decode"), addrs);

        let routes = [IpRouteEntry {
            start_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            end_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)),
            ip_protocol: 0,
        }];
        let rcap = encode_route_capsule(&routes).expect("encode route");
        assert_eq!(decode_route_capsule(&rcap.value).expect("decode"), routes);
    }
}
