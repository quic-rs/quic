//! RFC 9298 CONNECT-UDP URI templates, Context ID framing, and RFC 9484 CONNECT-IP capsule codecs.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use quon_core::{BufReader, BufWriter, VarInt};
use quon_h3::Capsule;

use crate::MasqueError;

/// RFC 9297 / RFC 9298 / RFC 9484 `DATAGRAM` Capsule Type (`0x00`).
pub const CAPSULE_DATAGRAM: u64 = 0x00;
/// RFC 9484 §4.7.1 `ADDRESS_ASSIGN` Capsule Type (`0x01`).
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
/// RFC 9484 §4.7.2 `ADDRESS_REQUEST` Capsule Type (`0x02`).
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
/// RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` Capsule Type (`0x03`).
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Context ID `0` representing raw UDP payloads (RFC 9298) or raw IP packets (RFC 9484).
pub const CONTEXT_ID_RAW: u64 = 0;

/// An IPv4 or IPv6 address assignment / request entry (RFC 9484 §4.7.1–4.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpAddressEntry {
    /// Request correlation identifier (`0` for unsolicited assignment).
    pub request_id: u64,
    /// Assigned or requested IP address (v4 or v6).
    pub ip: IpAddr,
    /// Network prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

/// An IPv4 or IPv6 route range entry in `ROUTE_ADVERTISEMENT` (RFC 9484 §4.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRouteEntry {
    /// Inclusive start IP address.
    pub start_ip: IpAddr,
    /// Inclusive end IP address (must match `start_ip` address family).
    pub end_ip: IpAddr,
    /// IP protocol filter (`0` allows all IP protocols).
    pub ip_protocol: u8,
}

/// Encodes a CONNECT-UDP RFC 9298 well-known path `/.well-known/masque/udp/{host}/{port}/`.
#[must_use]
pub fn format_connect_udp_path(target_host: &str, target_port: u16) -> String {
    format!("/.well-known/masque/udp/{target_host}/{target_port}/")
}

/// Parses a CONNECT-UDP RFC 9298 path `/.well-known/masque/udp/{host}/{port}/`.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] if the path does not match the RFC 9298 template.
pub fn parse_connect_udp_path(path: &str) -> Result<(String, u16), MasqueError> {
    let rest = path
        .strip_prefix("/.well-known/masque/udp/")
        .ok_or(MasqueError::InvalidFormat)?;
    let trimmed = rest.trim_end_matches('/');
    let (host, port_str) = trimmed.rsplit_once('/').ok_or(MasqueError::InvalidFormat)?;
    if host.is_empty() {
        return Err(MasqueError::InvalidFormat);
    }
    let port: u16 = port_str.parse().map_err(|_| MasqueError::InvalidFormat)?;
    Ok((String::from(host), port))
}

/// Encodes a Context ID `0` payload (`0x00 || payload`) used by both CONNECT-UDP (RFC 9298 §5)
/// and CONNECT-IP (RFC 9484 §6).
///
/// # Errors
///
/// Returns [`MasqueError`] on varint encoding error.
pub fn encode_context_payload(context_id: u64, payload: &[u8]) -> Result<Vec<u8>, MasqueError> {
    let mut out = Vec::with_capacity(8 + payload.len());
    push_varint(&mut out, context_id)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a Context ID prefixed payload, returning `(context_id, payload)`.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] if the buffer lacks a valid Context ID varint.
pub fn decode_context_payload(raw: &[u8]) -> Result<(u64, &[u8]), MasqueError> {
    let mut r = BufReader::new(raw);
    let cid = r
        .read_varint()
        .map_err(|_| MasqueError::InvalidFormat)?
        .into_inner();
    let rem = r.remaining();
    let payload = r.read_bytes(rem).map_err(|_| MasqueError::InvalidFormat)?;
    Ok((cid, payload))
}

/// Encodes an RFC 9484 `ADDRESS_ASSIGN` (`0x01`) or `ADDRESS_REQUEST` (`0x02`) capsule.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] if any `prefix_len` exceeds its address family limit.
pub fn encode_address_capsule(
    capsule_type: u64,
    entries: &[IpAddressEntry],
) -> Result<Capsule, MasqueError> {
    let mut value = Vec::new();
    for entry in entries {
        push_varint(&mut value, entry.request_id)?;
        match entry.ip {
            IpAddr::V4(v4) => {
                if entry.prefix_len > 32 {
                    return Err(MasqueError::InvalidFormat);
                }
                value.push(4);
                value.extend_from_slice(&v4.octets());
                value.push(entry.prefix_len);
            }
            IpAddr::V6(v6) => {
                if entry.prefix_len > 128 {
                    return Err(MasqueError::InvalidFormat);
                }
                value.push(6);
                value.extend_from_slice(&v6.octets());
                value.push(entry.prefix_len);
            }
        }
    }
    Ok(Capsule {
        capsule_type,
        value,
    })
}

/// Decodes an RFC 9484 `ADDRESS_ASSIGN` or `ADDRESS_REQUEST` capsule payload.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] on truncated or invalid address entries.
pub fn decode_address_capsule(value: &[u8]) -> Result<Vec<IpAddressEntry>, MasqueError> {
    let mut r = BufReader::new(value);
    let mut entries = Vec::new();
    while !r.is_empty() {
        let request_id = r
            .read_varint()
            .map_err(|_| MasqueError::InvalidFormat)?
            .into_inner();
        let ver = r.read_u8().map_err(|_| MasqueError::InvalidFormat)?;
        let (ip, max_prefix) = match ver {
            4 => {
                let octets = r
                    .read_array::<4>()
                    .map_err(|_| MasqueError::InvalidFormat)?;
                (IpAddr::V4(Ipv4Addr::from(octets)), 32u8)
            }
            6 => {
                let octets = r
                    .read_array::<16>()
                    .map_err(|_| MasqueError::InvalidFormat)?;
                (IpAddr::V6(Ipv6Addr::from(octets)), 128u8)
            }
            _ => return Err(MasqueError::InvalidFormat),
        };
        let prefix_len = r.read_u8().map_err(|_| MasqueError::InvalidFormat)?;
        if prefix_len > max_prefix {
            return Err(MasqueError::InvalidFormat);
        }
        entries.push(IpAddressEntry {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(entries)
}

/// Encodes an RFC 9484 `ROUTE_ADVERTISEMENT` (`0x03`) capsule.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] if `start_ip` and `end_ip` have mismatched families
/// or `start_ip > end_ip`.
pub fn encode_route_capsule(routes: &[IpRouteEntry]) -> Result<Capsule, MasqueError> {
    let mut value = Vec::new();
    for route in routes {
        match (route.start_ip, route.end_ip) {
            (IpAddr::V4(s), IpAddr::V4(e)) if s <= e => {
                value.push(4);
                value.extend_from_slice(&s.octets());
                value.extend_from_slice(&e.octets());
                value.push(route.ip_protocol);
            }
            (IpAddr::V6(s), IpAddr::V6(e)) if s <= e => {
                value.push(6);
                value.extend_from_slice(&s.octets());
                value.extend_from_slice(&e.octets());
                value.push(route.ip_protocol);
            }
            _ => return Err(MasqueError::InvalidFormat),
        }
    }
    Ok(Capsule {
        capsule_type: CAPSULE_ROUTE_ADVERTISEMENT,
        value,
    })
}

/// Decodes an RFC 9484 `ROUTE_ADVERTISEMENT` capsule payload.
///
/// # Errors
///
/// Returns [`MasqueError::InvalidFormat`] on malformed or inverted IP ranges.
pub fn decode_route_capsule(value: &[u8]) -> Result<Vec<IpRouteEntry>, MasqueError> {
    let mut r = BufReader::new(value);
    let mut routes = Vec::new();
    while !r.is_empty() {
        let ver = r.read_u8().map_err(|_| MasqueError::InvalidFormat)?;
        let (start_ip, end_ip) = match ver {
            4 => {
                let s = Ipv4Addr::from(
                    r.read_array::<4>()
                        .map_err(|_| MasqueError::InvalidFormat)?,
                );
                let e = Ipv4Addr::from(
                    r.read_array::<4>()
                        .map_err(|_| MasqueError::InvalidFormat)?,
                );
                if s > e {
                    return Err(MasqueError::InvalidFormat);
                }
                (IpAddr::V4(s), IpAddr::V4(e))
            }
            6 => {
                let s = Ipv6Addr::from(
                    r.read_array::<16>()
                        .map_err(|_| MasqueError::InvalidFormat)?,
                );
                let e = Ipv6Addr::from(
                    r.read_array::<16>()
                        .map_err(|_| MasqueError::InvalidFormat)?,
                );
                if s > e {
                    return Err(MasqueError::InvalidFormat);
                }
                (IpAddr::V6(s), IpAddr::V6(e))
            }
            _ => return Err(MasqueError::InvalidFormat),
        };
        let ip_protocol = r.read_u8().map_err(|_| MasqueError::InvalidFormat)?;
        routes.push(IpRouteEntry {
            start_ip,
            end_ip,
            ip_protocol,
        });
    }
    Ok(routes)
}

fn push_varint(out: &mut Vec<u8>, v: u64) -> Result<(), MasqueError> {
    let vi = VarInt::try_from_u64(v)?;
    let mut tmp = [0u8; 8];
    let mut w = BufWriter::new(&mut tmp);
    w.write_varint(vi)?;
    let n = w.written();
    out.extend_from_slice(&tmp[..n]);
    Ok(())
}
