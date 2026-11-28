//! Cross-platform UDP socket option configuration (`SO_REUSEPORT`, `SO_TXTIME`, `UDP_GRO`,
//! `UDP_SEGMENT` / GSO, ECN `IP_TOS` / `IPV6_TCLASS`) and ancillary cmsg codecs.

use std::io;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::net::UdpSocket;

use crate::{IoConfig, SocketCapabilities};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

#[cfg(target_os = "linux")]
use quic_buf::{EcnCodepoint, PacingTime};

/// Linux `SOL_UDP` / `UDP_SEGMENT` / `UDP_GRO` / `SO_TXTIME` constants (stable Linux UAPI).
#[cfg(target_os = "linux")]
pub(crate) mod linux_uapi {
    pub(crate) const SOL_UDP: libc::c_int = 17;
    pub(crate) const UDP_SEGMENT: libc::c_int = 103;
    pub(crate) const UDP_GRO: libc::c_int = 104;
    pub(crate) const SO_TXTIME: libc::c_int = 61;
    pub(crate) const SCM_TXTIME: libc::c_int = SO_TXTIME;

    /// Linux `struct sock_txtime` (`include/uapi/linux/net_tstamp.h`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct SockTxtime {
        pub(crate) clockid: libc::clockid_t,
        pub(crate) flags: u32,
    }
}

/// Creates and binds a non-blocking UDP socket with requested kernel offloads enabled.
pub(crate) fn bind_udp_socket(config: IoConfig) -> io::Result<(UdpSocket, SocketCapabilities)> {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            unused_mut,
            reason = "Linux populates offload flags in SocketCapabilities"
        )
    )]
    let mut caps = SocketCapabilities::default();

    #[cfg(target_os = "linux")]
    let socket = {
        let domain = match config.bind_addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: Standard POSIX `socket(2)` call for a UDP datagram descriptor.
        let fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created owned socket descriptor from `libc::socket`.
        let sock = unsafe { <UdpSocket as std::os::fd::FromRawFd>::from_raw_fd(fd) };

        let one: libc::c_int = 1;
        // Enable SO_REUSEADDR unconditionally.
        let _ = setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one);

        if config.reuseport
            && setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one).is_ok()
        {
            caps.reuseport = true;
        }

        // Bind to requested local address.
        let (storage, addr_len) = socket_addr_to_raw(config.bind_addr);
        // SAFETY: `storage` is initialized by `socket_addr_to_raw` with valid `addr_len`.
        let rc = unsafe { libc::bind(fd, (&raw const storage).cast::<libc::sockaddr>(), addr_len) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        // Enable ECN receive metadata (`IP_RECVTOS` / `IPV6_RECVTCLASS`).
        let ecn_res = match config.bind_addr {
            SocketAddr::V4(_) => setsockopt_val(fd, libc::IPPROTO_IP, libc::IP_RECVTOS, &one),
            SocketAddr::V6(_) => {
                setsockopt_val(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, &one)
            }
        };
        caps.ecn_metadata = ecn_res.is_ok();

        // Enable UDP_GRO if requested and supported by the running kernel.
        if config.enable_gro
            && setsockopt_val(fd, linux_uapi::SOL_UDP, linux_uapi::UDP_GRO, &one).is_ok()
        {
            caps.udp_gro = true;
        }

        // Probe UDP_GSO support (Linux >= 4.18 supports per-send UDP_SEGMENT cmsg).
        if config.enable_gso {
            let zero: libc::c_int = 0;
            caps.udp_gso =
                setsockopt_val(fd, linux_uapi::SOL_UDP, linux_uapi::UDP_SEGMENT, &zero).is_ok();
        }

        // Enable SO_TXTIME (`CLOCK_MONOTONIC`) if requested and permitted by kernel/qdisc.
        if config.enable_txtime {
            let txtime = linux_uapi::SockTxtime {
                clockid: libc::CLOCK_MONOTONIC,
                flags: 0,
            };
            if setsockopt_val(fd, libc::SOL_SOCKET, linux_uapi::SO_TXTIME, &txtime).is_ok() {
                caps.so_txtime = true;
            }
        }

        sock
    };

    #[cfg(not(target_os = "linux"))]
    let socket = {
        let sock = UdpSocket::bind(config.bind_addr)?;
        sock.set_nonblocking(true)?;
        sock
    };

    Ok((socket, caps))
}

#[cfg(target_os = "linux")]
pub(crate) fn setsockopt_val<T>(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> io::Result<()> {
    // SAFETY: `val` is a valid reference of size `size_of::<T>()` passed read-only to `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            std::ptr::from_ref(val).cast::<libc::c_void>(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn socket_addr_to_raw(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: `sockaddr_storage` is a plain C POD struct valid when zero-initialized.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sockaddr_in` fits within `sockaddr_storage` and has compatible alignment.
            unsafe {
                std::ptr::write((&raw mut storage).cast::<libc::sockaddr_in>(), sin);
            }
            (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `sockaddr_in6` fits within `sockaddr_storage` and has compatible alignment.
            unsafe {
                std::ptr::write((&raw mut storage).cast::<libc::sockaddr_in6>(), sin6);
            }
            (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn raw_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: `ss_family == AF_INET` confirms the storage holds a `sockaddr_in`.
            let sin =
                unsafe { std::ptr::read(std::ptr::from_ref(storage).cast::<libc::sockaddr_in>()) };
            let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` confirms the storage holds a `sockaddr_in6`.
            let sin6 =
                unsafe { std::ptr::read(std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>()) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Control-message scratch buffer guaranteed to meet `libc::cmsghdr` alignment.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
pub(crate) struct AlignedCmsg(pub(crate) [u8; 96]);

#[cfg(target_os = "linux")]
impl AlignedCmsg {
    pub(crate) const fn zeroed() -> Self {
        Self([0u8; 96])
    }

    pub(crate) fn clear(&mut self) {
        self.0.fill(0);
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    pub(crate) const fn len(&self) -> usize {
        self.0.len()
    }
}

/// Encodes optional `SCM_TXTIME` (pacing EDT), `UDP_SEGMENT` (GSO), and `IP_TOS` (ECN)
/// control messages into `cmsg_buf` for `msghdr`, returning total `msg_controllen`.
#[cfg(target_os = "linux")]
pub(crate) fn encode_tx_cmsgs(
    cmsg_buf: &mut AlignedCmsg,
    tx_time: Option<PacingTime>,
    gso_segment_size: Option<u16>,
    ecn: EcnCodepoint,
    is_ipv4: bool,
) -> usize {
    cmsg_buf.clear();
    // SAFETY: Zeroed `msghdr` is a valid starting template for `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
    let mut dummy_hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    dummy_hdr.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    dummy_hdr.msg_controllen = cmsg_buf.len();

    let mut total_len = 0usize;
    // SAFETY: `dummy_hdr.msg_control` points to `cmsg_buf` with valid length `96`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&dummy_hdr) };

    if let Some(pt) = tx_time
        && !cmsg.is_null()
    {
        let ns: u64 = pt.as_txtime_nanos();
        // SAFETY: `cmsg` is non-null and within `cmsg_buf` (aligned via `CMSG_SPACE`).
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = linux_uapi::SCM_TXTIME;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<u64>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u64>(), ns);
            total_len += libc::CMSG_SPACE(size_of::<u64>() as u32) as usize;
            cmsg = libc::CMSG_NXTHDR(&dummy_hdr, cmsg);
        }
    }

    if let Some(seg) = gso_segment_size
        && seg > 0
        && !cmsg.is_null()
    {
        // SAFETY: `cmsg` is non-null and within `cmsg_buf`.
        unsafe {
            (*cmsg).cmsg_level = linux_uapi::SOL_UDP;
            (*cmsg).cmsg_type = linux_uapi::UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg);
            total_len += libc::CMSG_SPACE(size_of::<u16>() as u32) as usize;
            cmsg = libc::CMSG_NXTHDR(&dummy_hdr, cmsg);
        }
    }

    if ecn != EcnCodepoint::NotEct && !cmsg.is_null() {
        let tos_val: libc::c_int = i32::from(ecn.to_ip_bits());
        let (level, ty) = if is_ipv4 {
            (libc::IPPROTO_IP, libc::IP_TOS)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        };
        // SAFETY: `cmsg` is non-null and within `cmsg_buf`.
        unsafe {
            (*cmsg).cmsg_level = level;
            (*cmsg).cmsg_type = ty;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), tos_val);
            total_len += libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize;
        }
    }

    total_len
}

/// Parsed receive-side ancillary metadata (`IP_TOS`/`IPV6_TCLASS` ECN + `SOL_UDP`/`UDP_GRO`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RxCmsgMeta {
    pub(crate) ecn: EcnCodepoint,
    pub(crate) gro_segment_size: Option<u16>,
}

/// Extracts ECN codepoint and optional `UDP_GRO` segment size from received `msghdr` cmsgs.
#[cfg(target_os = "linux")]
pub(crate) fn decode_rx_cmsgs(hdr: &libc::msghdr) -> RxCmsgMeta {
    let mut meta = RxCmsgMeta {
        ecn: EcnCodepoint::NotEct,
        gro_segment_size: None,
    };
    if hdr.msg_control.is_null() || hdr.msg_controllen == 0 {
        return meta;
    }
    // SAFETY: `hdr` was populated by the kernel `IORING_OP_RECVMSG` inside our owned `cmsg_buf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid control header returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let (level, ty, cmsg_len) =
            unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        // SAFETY: `CMSG_LEN` is a pure size calculation.
        let min_u8_len = unsafe { libc::CMSG_LEN(1) } as usize;
        // SAFETY: `CMSG_LEN` is a pure size calculation.
        let min_u16_len = unsafe { libc::CMSG_LEN(size_of::<u16>() as u32) } as usize;
        // SAFETY: `CMSG_LEN` is a pure size calculation.
        let min_int_len = unsafe { libc::CMSG_LEN(size_of::<libc::c_int>() as u32) } as usize;

        if level == libc::IPPROTO_IP
            && (ty == libc::IP_TOS || ty == libc::IP_RECVTOS)
            && cmsg_len >= min_u8_len
        {
            // SAFETY: `cmsg_len >= CMSG_LEN(1)` guarantees at least 1 byte of payload.
            let tos = unsafe { *libc::CMSG_DATA(cmsg) };
            meta.ecn = EcnCodepoint::from_ip_bits(tos);
        } else if level == libc::IPPROTO_IPV6 && ty == libc::IPV6_TCLASS && cmsg_len >= min_int_len
        {
            // SAFETY: `cmsg_len >= CMSG_LEN(sizeof(c_int))` guarantees a full `c_int` payload.
            let tclass =
                unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>()) };
            meta.ecn = EcnCodepoint::from_ip_bits((tclass & 0xff) as u8);
        } else if level == linux_uapi::SOL_UDP
            && ty == linux_uapi::UDP_GRO
            && cmsg_len >= min_u16_len
        {
            // SAFETY: `cmsg_len >= CMSG_LEN(sizeof(u16))` guarantees a full `u16` GRO segment size.
            let seg = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>()) };
            if seg > 0 {
                meta.gro_segment_size = Some(seg);
            }
        }
        // SAFETY: Advances to next cmsg header within `hdr`.
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
    }
    meta
}

/// Extracts an [`EcnCodepoint`] from received `msghdr` control messages (`IP_TOS` / `IPV6_TCLASS`).
#[cfg(target_os = "linux")]
#[allow(dead_code, reason = "convenience wrapper over decode_rx_cmsgs")]
pub(crate) fn decode_rx_ecn(hdr: &libc::msghdr) -> EcnCodepoint {
    decode_rx_cmsgs(hdr).ecn
}

/// Decodes ECN and `UDP_GRO` metadata from raw `RecvMsgOut::control_data()` bytes by copying into
/// an aligned [`AlignedCmsg`] stack buffer.
#[cfg(target_os = "linux")]
pub(crate) fn decode_rx_cmsg_bytes(control_data: &[u8]) -> RxCmsgMeta {
    if control_data.is_empty() {
        return RxCmsgMeta {
            ecn: EcnCodepoint::NotEct,
            gro_segment_size: None,
        };
    }
    let mut aligned = AlignedCmsg::zeroed();
    let copy_len = control_data.len().min(aligned.len());
    aligned.0[..copy_len].copy_from_slice(&control_data[..copy_len]);
    // SAFETY: Zeroed `msghdr` populated immediately with `aligned` control slice of length `copy_len`.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_control = aligned.as_mut_ptr().cast::<libc::c_void>();
    hdr.msg_controllen = copy_len;
    decode_rx_cmsgs(&hdr)
}

/// Decodes a [`SocketAddr`] from raw `RecvMsgOut::name_data()` bytes.
#[cfg(target_os = "linux")]
pub(crate) fn name_bytes_to_socket_addr(name_data: &[u8]) -> Option<SocketAddr> {
    if name_data.len() < size_of::<libc::sockaddr_in>() {
        return None;
    }
    // SAFETY: `sockaddr_storage` is a plain C POD struct valid when zeroed.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let copy_len = name_data.len().min(size_of::<libc::sockaddr_storage>());
    // SAFETY: `copy_len <= size_of::<sockaddr_storage>()` and both regions do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_data.as_ptr(),
            (&raw mut storage).cast::<u8>(),
            copy_len,
        );
    }
    match i32::from(storage.ss_family) {
        libc::AF_INET if copy_len >= size_of::<libc::sockaddr_in>() => raw_to_socket_addr(&storage),
        libc::AF_INET6 if copy_len >= size_of::<libc::sockaddr_in6>() => {
            raw_to_socket_addr(&storage)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code, reason = "helper used by ebpf attachment tests")]
pub(crate) fn socket_raw_fd(sock: &UdpSocket) -> libc::c_int {
    sock.as_raw_fd()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use quic_buf::{EcnCodepoint, InstantNs, PacingTime};

    use super::*;

    #[test]
    fn tx_cmsg_encodes_scm_txtime_udp_segment_and_ecn_cleanly() {
        let mut cmsg_buf = AlignedCmsg::zeroed();
        let edt = PacingTime::at(InstantNs::from_nanos(123_456_789));
        let total_len = encode_tx_cmsgs(
            &mut cmsg_buf,
            Some(edt),
            Some(1200),
            EcnCodepoint::Ect0,
            true,
        );
        assert!(total_len > 0);
        assert!(total_len <= cmsg_buf.len());

        // Walk the encoded msghdr control buffer with libc CMSG macros to verify exact kernel ABI.
        // SAFETY: Zeroed `msghdr` populated with our valid `cmsg_buf` slice.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        hdr.msg_controllen = total_len;

        let mut saw_txtime = None;
        let mut saw_gso = None;
        let mut saw_ecn = None;

        // SAFETY: `hdr.msg_control` points to `cmsg_buf` of length `total_len`.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&hdr) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is within `cmsg_buf` as returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
            let (level, ty) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type) };
            if level == libc::SOL_SOCKET && ty == linux_uapi::SCM_TXTIME {
                // SAFETY: `encode_tx_cmsgs` wrote a `u64` nanosecond timestamp.
                saw_txtime =
                    Some(unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u64>()) });
            } else if level == linux_uapi::SOL_UDP && ty == linux_uapi::UDP_SEGMENT {
                // SAFETY: `encode_tx_cmsgs` wrote a `u16` segment size.
                saw_gso =
                    Some(unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>()) });
            } else if level == libc::IPPROTO_IP && ty == libc::IP_TOS {
                // SAFETY: `encode_tx_cmsgs` wrote a `c_int` IP_TOS value.
                let tos = unsafe {
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>())
                };
                saw_ecn = Some(EcnCodepoint::from_ip_bits((tos & 0xff) as u8));
            }
            // SAFETY: Advances to next cmsg header within `hdr`.
            cmsg = unsafe { libc::CMSG_NXTHDR(&hdr, cmsg) };
        }

        assert_eq!(saw_txtime, Some(123_456_789));
        assert_eq!(saw_gso, Some(1200));
        assert_eq!(saw_ecn, Some(EcnCodepoint::Ect0));
        assert_eq!(decode_rx_ecn(&hdr), EcnCodepoint::Ect0);
    }

    #[test]
    fn rx_cmsg_decodes_udp_gro_segment_size_and_ecn() {
        let mut cmsg_buf = AlignedCmsg::zeroed();
        // SAFETY: Zeroed `msghdr` populated with our valid `cmsg_buf` slice.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        hdr.msg_controllen = cmsg_buf.len();

        // Write IP_TOS (CE = 0x03) + SOL_UDP / UDP_GRO (1280).
        let mut total = 0usize;
        // SAFETY: `hdr.msg_control` points to `cmsg_buf` with valid length 96.
        unsafe {
            let c1 = libc::CMSG_FIRSTHDR(&hdr);
            assert!(!c1.is_null());
            (*c1).cmsg_level = libc::IPPROTO_IP;
            (*c1).cmsg_type = libc::IP_TOS;
            (*c1).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(c1) = 0x03u8;
            total += libc::CMSG_SPACE(1) as usize;

            let c2 = libc::CMSG_NXTHDR(&hdr, c1);
            assert!(!c2.is_null());
            (*c2).cmsg_level = linux_uapi::SOL_UDP;
            (*c2).cmsg_type = linux_uapi::UDP_GRO;
            (*c2).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c2).cast::<u16>(), 1280u16);
            total += libc::CMSG_SPACE(size_of::<u16>() as u32) as usize;
        }
        hdr.msg_controllen = total;

        let meta = decode_rx_cmsgs(&hdr);
        assert_eq!(meta.ecn, EcnCodepoint::Ce);
        assert_eq!(meta.gro_segment_size, Some(1280));
    }
}
