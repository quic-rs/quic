//! Linux kernel `bpf(2)` and `SO_ATTACH_REUSEPORT_*` syscall wrappers for QUIC-LB packet steering.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::aes128_bpf::{AES128_TABLE_MAP_VALUE_SIZE, build_aes128_ebpf_map_value};
use super::quic_lb_crypto::{QuicLbCryptoMode, build_encrypted_quic_lb_ebpf_program};
use super::{
    EbpfInsn, SockFilter, build_sk_reuseport_ebpf_program, build_verified_quic_lb_cbpf,
    verify_ebpf_program,
};

// Stable Linux UAPI constants (`include/uapi/linux/bpf.h` & `asm-generic/socket.h`).
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_PROG_LOAD: libc::c_long = 5;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;
const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;
const BPF_ANY: u64 = 0;

const SO_ATTACH_REUSEPORT_CBPF: libc::c_int = 51;
const SO_ATTACH_REUSEPORT_EBPF: libc::c_int = 52;

/// Attaches the verified QUIC-LB `SO_ATTACH_REUSEPORT_CBPF` packet steering program to a
/// Linux `SO_REUSEPORT` UDP socket group (works unprivileged).
pub(super) fn attach_cbpf(
    socket: &UdpSocket,
    num_cores: u32,
    server_id_len: usize,
) -> io::Result<()> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    let program = build_verified_quic_lb_cbpf(num_cores, server_id_len);
    let len = u16::try_from(program.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cbpf program too large"))?;
    let fprog = SockFprog {
        len,
        filter: program.as_ptr(),
    };

    // SAFETY: `fprog` points to `program` slice of length `fprog.len` for the duration of
    // the synchronous `setsockopt` call; kernel copies the filter bytecode before returning.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_ATTACH_REUSEPORT_CBPF,
            (&raw const fprog).cast::<libc::c_void>(),
            size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Owned Linux `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map used by `BPF_PROG_TYPE_SK_REUSEPORT`
/// programs via `bpf_sk_select_reuseport`.
#[derive(Debug)]
pub struct ReuseportSockArray {
    fd: OwnedFd,
    max_entries: u32,
}

impl ReuseportSockArray {
    /// Creates a new `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map with `max_entries` socket slots.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if `max_entries == 0`, or the OS error from
    /// `bpf(BPF_MAP_CREATE)` (e.g. `EPERM` without `CAP_BPF`/`CAP_SYS_ADMIN`).
    pub fn create(max_entries: u32) -> io::Result<Self> {
        if max_entries == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reuseport sockarray max_entries must be >= 1",
            ));
        }

        // Prefix of `union bpf_attr` for `BPF_MAP_CREATE` (`include/uapi/linux/bpf.h`).
        // `map_ifindex` fills bytes 44..48 so `align(8)` introduces zero uninitialized padding.
        #[repr(C, align(8))]
        struct BpfMapCreateAttr {
            map_type: u32,
            key_size: u32,
            value_size: u32,
            max_entries: u32,
            map_flags: u32,
            inner_map_fd: u32,
            numa_node: u32,
            map_name: [u8; 16],
            map_ifindex: u32,
        }
        const {
            assert!(size_of::<BpfMapCreateAttr>() == 48);
            assert!(std::mem::offset_of!(BpfMapCreateAttr, map_name) == 28);
            assert!(std::mem::offset_of!(BpfMapCreateAttr, map_ifindex) == 44);
        }

        let mut map_name = [0u8; 16];
        map_name[..13].copy_from_slice(b"quic_lb_socks");

        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
            key_size: size_of::<u32>() as u32,
            value_size: size_of::<u32>() as u32,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name,
            map_ifindex: 0,
        };

        // SAFETY: `attr` matches the Linux UAPI `BPF_MAP_CREATE` prefix layout and stays live
        // for the synchronous `SYS_bpf` syscall.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                (&raw const attr).cast::<libc::c_void>(),
                size_of::<BpfMapCreateAttr>(),
            )
        };
        if fd >= 0 {
            // SAFETY: `SYS_bpf(BPF_MAP_CREATE)` returned a newly created owned map descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
            Ok(Self {
                fd: owned,
                max_entries,
            })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Inserts or replaces `socket` at slot `index` inside this `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`.
    ///
    /// The socket must already be bound with `SO_REUSEPORT` before calling `update`.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if `index >= max_entries` or `socket` has an invalid
    /// descriptor, or the OS error from `bpf(BPF_MAP_UPDATE_ELEM)`.
    pub fn update(&self, index: u32, socket: &UdpSocket) -> io::Result<()> {
        if index >= self.max_entries {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "reuseport sockarray index {index} out of bounds (max_entries={})",
                    self.max_entries
                ),
            ));
        }

        let sock_fd = u32::try_from(socket.as_raw_fd())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative socket fd"))?;
        let map_fd = u32::try_from(self.fd.as_raw_fd())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative map fd"))?;

        // Prefix of `union bpf_attr` for `BPF_MAP_UPDATE_ELEM` (`include/uapi/linux/bpf.h`).
        // Explicit `_pad` and `align(8)` match `__aligned_u64` ABI on both 32-bit and 64-bit Linux.
        #[repr(C, align(8))]
        struct BpfMapUpdateAttr {
            map_fd: u32,
            _pad: u32,
            key: u64,
            value: u64,
            flags: u64,
        }
        const {
            assert!(size_of::<BpfMapUpdateAttr>() == 32);
            assert!(std::mem::offset_of!(BpfMapUpdateAttr, key) == 8);
            assert!(std::mem::offset_of!(BpfMapUpdateAttr, value) == 16);
            assert!(std::mem::offset_of!(BpfMapUpdateAttr, flags) == 24);
        }

        let attr = BpfMapUpdateAttr {
            map_fd,
            _pad: 0,
            key: (&raw const index) as u64,
            value: (&raw const sock_fd) as u64,
            flags: BPF_ANY,
        };

        // SAFETY: `attr`, `index`, and `sock_fd` stay live and properly aligned for the
        // duration of the synchronous `SYS_bpf(BPF_MAP_UPDATE_ELEM)` syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                (&raw const attr).cast::<libc::c_void>(),
                size_of::<BpfMapUpdateAttr>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Returns the borrowed file descriptor of this BPF map.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Returns the raw file descriptor of this BPF map for embedding in `LD_IMM64` bytecode.
    #[must_use]
    pub fn as_raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }

    /// Returns the configured maximum number of socket slots in this map.
    #[must_use]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }
}

impl AsFd for ReuseportSockArray {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

fn bpf_prog_load_raw(
    program: &[EbpfInsn],
    insn_cnt: u32,
    log_buf: Option<&mut [u8]>,
) -> io::Result<OwnedFd> {
    // Prefix of `union bpf_attr` for `BPF_PROG_LOAD` (`include/uapi/linux/bpf.h`).
    #[repr(C, align(8))]
    struct BpfProgLoadAttr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }
    const {
        assert!(size_of::<BpfProgLoadAttr>() == 72);
        assert!(std::mem::offset_of!(BpfProgLoadAttr, insns) == 8);
        assert!(std::mem::offset_of!(BpfProgLoadAttr, license) == 16);
        assert!(std::mem::offset_of!(BpfProgLoadAttr, log_buf) == 32);
        assert!(std::mem::offset_of!(BpfProgLoadAttr, prog_name) == 48);
        assert!(std::mem::offset_of!(BpfProgLoadAttr, expected_attach_type) == 68);
    }

    let license = b"Dual MIT/GPL\0";
    let mut name = [0u8; 16];
    name[..7].copy_from_slice(b"quon_lb");

    let (log_level, log_size, log_ptr) = match log_buf {
        Some(buf) => (1u32, buf.len() as u32, buf.as_mut_ptr() as u64),
        None => (0u32, 0u32, 0u64),
    };

    let attr = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SK_REUSEPORT,
        insn_cnt,
        insns: program.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level,
        log_size,
        log_buf: log_ptr,
        kern_version: 0,
        prog_flags: 0,
        prog_name: name,
        prog_ifindex: 0,
        expected_attach_type: 0,
    };

    // SAFETY: `attr` matches Linux UAPI `BPF_PROG_LOAD` prefix layout, and `program`, `license`,
    // and optional `log_buf` remain live for the duration of the synchronous `SYS_bpf` syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            (&raw const attr).cast::<libc::c_void>(),
            size_of::<BpfProgLoadAttr>(),
        )
    };
    if fd >= 0 {
        // SAFETY: `SYS_bpf(BPF_PROG_LOAD)` returned a newly created owned program descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Attempts to load a verified `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program into the Linux kernel
/// via `bpf(BPF_PROG_LOAD, ...)`, returning the loaded program FD on success.
///
/// The initial load runs with `log_level = 0` so valid programs never allocate a log buffer or
/// fail with `ENOSPC` on verbose verifier traces. Unprivileged processes without
/// `CAP_BPF`/`CAP_SYS_ADMIN` receive the raw OS `EPERM` error
/// (`err.raw_os_error() == Some(libc::EPERM)`). When the kernel verifier rejects bytecode (e.g.
/// `EACCES`), a diagnostic retry with `log_level = 1` captures the kernel verifier log and
/// returns `io::ErrorKind::InvalidData` so verifier rejections are never confused with
/// unprivileged `EPERM`.
///
/// # Errors
///
/// Returns `io::Error` if static pre-verification fails (`InvalidInput`), the caller lacks
/// privileges (`EPERM`), or the kernel verifier rejects the program (`InvalidData` with log).
pub fn try_load_sk_reuseport_ebpf(program: &[EbpfInsn]) -> io::Result<OwnedFd> {
    verify_ebpf_program(program).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let insn_cnt = u32::try_from(program.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ebpf program too large"))?;

    // First attempt with `log_level = 0`: avoids verifier log formatting overhead and prevents
    // valid programs from ever failing with `ENOSPC` when a verifier trace exceeds a fixed buffer.
    let os_err = match bpf_prog_load_raw(program, insn_cnt, None) {
        Ok(fd) => return Ok(fd),
        Err(err) => err,
    };

    if matches!(os_err.raw_os_error(), Some(libc::EPERM | libc::ENOSYS)) {
        return Err(os_err);
    }

    // Retry with `log_level = 1` to retrieve the kernel verifier diagnostic log (growing on ENOSPC).
    let mut log_buf = Vec::new();
    for cap in [64 * 1024usize, 256 * 1024, 1024 * 1024] {
        log_buf.clear();
        log_buf.resize(cap, 0u8);
        match bpf_prog_load_raw(program, insn_cnt, Some(&mut log_buf)) {
            Ok(fd) => return Ok(fd),
            Err(retry_err) if retry_err.raw_os_error() == Some(libc::ENOSPC) => continue,
            Err(_) => break,
        }
    }

    let end = log_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(log_buf.len());
    if end > 0 {
        let log = String::from_utf8_lossy(&log_buf[..end]);
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("eBPF verifier rejected program ({os_err}): {log}"),
        ))
    } else if os_err.raw_os_error() == Some(libc::EACCES) {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("eBPF verifier rejected program ({os_err})"),
        ))
    } else {
        Err(os_err)
    }
}

/// Attaches an already-loaded `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program FD to a Linux
/// `SO_REUSEPORT` UDP socket group via `SO_ATTACH_REUSEPORT_EBPF`.
///
/// # Errors
///
/// Returns `io::Error` if `setsockopt(SO_ATTACH_REUSEPORT_EBPF)` fails.
pub fn attach_quic_lb_reuseport_ebpf(
    socket: &UdpSocket,
    prog_fd: BorrowedFd<'_>,
) -> io::Result<()> {
    let raw_fd: libc::c_int = prog_fd.as_raw_fd();
    // SAFETY: `raw_fd` is a valid borrowed program FD passed by value pointer to `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_ATTACH_REUSEPORT_EBPF,
            (&raw const raw_fd).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Owned Linux `BPF_MAP_TYPE_ARRAY` file descriptor used to store in-kernel eBPF lookup tables
/// (such as AES-128 T-tables and round keys for encrypted QUIC-LB steering).
#[derive(Debug)]
pub struct BpfArrayMap {
    fd: OwnedFd,
    max_entries: u32,
    value_size: u32,
}

impl BpfArrayMap {
    /// Creates a `BPF_MAP_TYPE_ARRAY` with `max_entries` slots of `value_size` bytes each.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if arguments are zero or `bpf(BPF_MAP_CREATE)` fails.
    pub fn create(max_entries: u32, value_size: u32) -> io::Result<Self> {
        if max_entries == 0 || value_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BPF_MAP_TYPE_ARRAY max_entries and value_size must be non-zero",
            ));
        }

        #[repr(C, align(8))]
        struct BpfMapCreateAttr {
            map_type: u32,
            key_size: u32,
            value_size: u32,
            max_entries: u32,
            map_flags: u32,
            inner_map_fd: u32,
            numa_node: u32,
            map_name: [u8; 16],
            map_ifindex: u32,
        }
        const {
            assert!(size_of::<BpfMapCreateAttr>() == 48);
            assert!(std::mem::offset_of!(BpfMapCreateAttr, map_ifindex) == 44);
        }

        let mut map_name = [0u8; 16];
        map_name[..11].copy_from_slice(b"quic_lb_aes");
        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_ARRAY,
            key_size: 4,
            value_size,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name,
            map_ifindex: 0,
        };

        // SAFETY: `attr` matches Linux UAPI `BPF_MAP_CREATE` layout for the synchronous syscall.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                (&raw const attr).cast::<libc::c_void>(),
                size_of::<BpfMapCreateAttr>(),
            )
        };
        if fd >= 0 {
            // SAFETY: `SYS_bpf(BPF_MAP_CREATE)` returned a new owned file descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
            Ok(Self {
                fd: owned,
                max_entries,
                value_size,
            })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Updates array entry `index` with `value` (must equal `value_size` bytes).
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if `index >= max_entries`, `value.len() != value_size`, or
    /// `bpf(BPF_MAP_UPDATE_ELEM)` fails.
    pub fn update_bytes(&self, index: u32, value: &[u8]) -> io::Result<()> {
        if index >= self.max_entries || value.len() != self.value_size as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid BPF_MAP_TYPE_ARRAY index or value length",
            ));
        }

        #[repr(C, align(8))]
        struct BpfMapUpdateAttr {
            map_fd: u32,
            _pad: u32,
            key: u64,
            value: u64,
            flags: u64,
        }

        let key = index;
        let attr = BpfMapUpdateAttr {
            map_fd: self.fd.as_raw_fd() as u32,
            _pad: 0,
            key: (&raw const key) as u64,
            value: value.as_ptr() as u64,
            flags: BPF_ANY,
        };

        // SAFETY: `key` and `value` stay live for the synchronous `SYS_bpf(BPF_MAP_UPDATE_ELEM)` call.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                (&raw const attr).cast::<libc::c_void>(),
                size_of::<BpfMapUpdateAttr>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Returns the raw integer file descriptor of this `BPF_MAP_TYPE_ARRAY`.
    #[must_use]
    pub fn as_raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }
}

/// Attached QUIC-LB `BPF_PROG_TYPE_SK_REUSEPORT` steering handle owning the backing
/// [`ReuseportSockArray`] map, optional encrypted key table [`BpfArrayMap`], and loaded eBPF
/// program file descriptor.
#[derive(Debug)]
pub struct QuicLbReuseportEbpf {
    map: ReuseportSockArray,
    aes_table_map: Option<(BpfArrayMap, QuicLbCryptoMode)>,
    prog: OwnedFd,
}

impl QuicLbReuseportEbpf {
    /// Returns a reference to the backing `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map (e.g. to
    /// update socket slots dynamically).
    #[must_use]
    pub const fn map(&self) -> &ReuseportSockArray {
        &self.map
    }

    /// Returns the borrowed file descriptor of the attached `BPF_PROG_TYPE_SK_REUSEPORT` program.
    #[must_use]
    pub fn prog_fd(&self) -> BorrowedFd<'_> {
        self.prog.as_fd()
    }

    /// Performs hitless in-place AES-128 key rotation inside the kernel `BPF_MAP_TYPE_ARRAY`
    /// without detaching or reloading the eBPF program.
    ///
    /// # Errors
    ///
    /// Returns `io::ErrorKind::InvalidInput` if this handle was attached in plaintext mode, or
    /// the OS error if `bpf(BPF_MAP_UPDATE_ELEM)` fails.
    pub fn rotate_encrypted_key(&self, new_key: &[u8; 16]) -> io::Result<()> {
        let Some((aes_map, mode)) = &self.aes_table_map else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot rotate encryption key on plaintext QUIC-LB eBPF handle",
            ));
        };
        let table = build_aes128_ebpf_map_value(new_key, mode.uses_decrypt_table());
        aes_map.update_bytes(0, &table)
    }
}

/// Creates a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, populates it with `sockets[0..N]`, loads the
/// verified QUIC-LB `BPF_PROG_TYPE_SK_REUSEPORT` eBPF program referencing that map, and attaches
/// it to the `SO_REUSEPORT` socket group via `SO_ATTACH_REUSEPORT_EBPF`.
///
/// All sockets in `sockets` must already be bound to the same local address/port with
/// `SO_REUSEPORT` enabled.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidInput` if `sockets` is empty, exceeds `i32::MAX`,
/// `server_id_len` is not `1`, `2`, or `4`, or sockets are bound to different local addresses.
/// Returns the underlying OS error if map creation, map population, program loading (`EPERM` when
/// unprivileged, `InvalidData` on verifier rejection), or `SO_ATTACH_REUSEPORT_EBPF` fails.
pub fn attach_quic_lb_reuseport_ebpf_group(
    sockets: &[&UdpSocket],
    server_id_len: usize,
) -> io::Result<QuicLbReuseportEbpf> {
    let num_cores = u32::try_from(sockets.len())
        .ok()
        .filter(|&n| n > 0 && n <= i32::MAX as u32)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reuseport socket group must contain between 1 and i32::MAX sockets",
            )
        })?;
    if !matches!(server_id_len, 1 | 2 | 4) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported QUIC-LB eBPF server_id_len {server_id_len}; expected 1, 2, or 4"),
        ));
    }

    // Verify all sockets belong to the same bound address/port before creating BPF objects;
    // Linux `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` accepts mismatched sockets at update time and
    // would otherwise silently fail `bpf_sk_select_reuseport` at packet-arrival time.
    let group_addr = sockets[0].local_addr()?;
    for (idx, socket) in sockets.iter().enumerate().skip(1) {
        let addr = socket.local_addr()?;
        if addr != group_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "reuseport socket[{idx}] bound to {addr} does not match group address {group_addr}"
                ),
            ));
        }
    }

    let map = ReuseportSockArray::create(num_cores)?;
    for (idx, socket) in sockets.iter().enumerate() {
        map.update(idx as u32, socket)?;
    }

    let program = build_sk_reuseport_ebpf_program(num_cores, server_id_len, Some(map.as_raw_fd()));
    let prog = try_load_sk_reuseport_ebpf(&program)?;
    attach_quic_lb_reuseport_ebpf(sockets[0], prog.as_fd())?;

    Ok(QuicLbReuseportEbpf {
        map,
        aes_table_map: None,
        prog,
    })
}

/// Creates a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` + AES-128 T-table `BPF_MAP_TYPE_ARRAY`, loads
/// the verified in-kernel encrypted QUIC-LB `BPF_PROG_TYPE_SK_REUSEPORT` program (4-pass Feistel
/// or 16-byte BlockCipher, with `bpf_skb_load_bytes` non-linear skb slow path), and attaches it
/// to the `SO_REUSEPORT` socket group via `SO_ATTACH_REUSEPORT_EBPF`.
///
/// # Errors
///
/// Returns `io::Error` on invalid parameters, insufficient privileges (`EPERM`), kernel verifier
/// rejection (`InvalidData`), or `setsockopt` failure.
pub fn attach_encrypted_quic_lb_reuseport_ebpf_group(
    sockets: &[&UdpSocket],
    config_id: u8,
    server_id_len: usize,
    mode: QuicLbCryptoMode,
    key: &[u8; 16],
) -> io::Result<QuicLbReuseportEbpf> {
    if sockets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "encrypted QUIC-LB eBPF reuseport group requires at least one socket",
        ));
    }
    if config_id >= 7
        || !matches!(server_id_len, 1 | 2 | 4)
        || mode.cid_payload_len() < server_id_len + 1
        || mode.cid_payload_len() > 19
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid encrypted QUIC-LB eBPF config_id, server_id_len, or cid_payload_len",
        ));
    }
    let num_cores = u32::try_from(sockets.len())
        .ok()
        .filter(|&n| n <= i32::MAX as u32)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many sockets"))?;

    let expected_addr = sockets[0].local_addr()?;
    for sock in &sockets[1..] {
        if sock.local_addr()? != expected_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "all sockets in a QUIC-LB reuseport group must share the same local address",
            ));
        }
    }

    let map = ReuseportSockArray::create(num_cores)?;
    for (idx, sock) in sockets.iter().enumerate() {
        map.update(idx as u32, sock)?;
    }

    let aes_map = BpfArrayMap::create(1, AES128_TABLE_MAP_VALUE_SIZE)?;
    let table_bytes = build_aes128_ebpf_map_value(key, mode.uses_decrypt_table());
    aes_map.update_bytes(0, &table_bytes)?;

    let insns = build_encrypted_quic_lb_ebpf_program(
        num_cores,
        config_id,
        server_id_len,
        mode,
        aes_map.as_raw_fd(),
        Some(map.as_raw_fd()),
    );
    let prog = try_load_sk_reuseport_ebpf(&insns)?;
    attach_quic_lb_reuseport_ebpf(sockets[0], prog.as_fd())?;
    Ok(QuicLbReuseportEbpf {
        map,
        aes_table_map: Some((aes_map, mode)),
        prog,
    })
}
