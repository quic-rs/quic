//! Native Windows IOCP overlapped UDP driver backed by a heap-pinned [`SlabPool`].
//!
//! Uses Win32 `CreateIoCompletionPort`, overlapped `WSARecvFrom` / `WSASendMsg` (with `WSASendTo`
//! fallback), `GetQueuedCompletionStatusEx`, and `CancelIoEx`, following the same disjoint
//! per-slot raw-pointer and `SlabPool::pin_in_flight` soundness model as `UringDriver`.

use std::cell::UnsafeCell;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::ptr::{self, NonNull};

use quic_buf::{BufId, EcnCodepoint, RxDatagram, SlabPool, TxDatagram};
use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, LPFN_WSASENDMSG,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_UDP_CONNRESET, SO_REUSEADDR, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR, SOL_SOCKET,
    WSA_IO_PENDING, WSABUF, WSAECONNRESET, WSAGetLastError, WSAGetOverlappedResult,
    WSAID_WSASENDMSG, WSAIoctl, WSAMSG, WSARecvFrom, WSASendTo, setsockopt,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED, OVERLAPPED_ENTRY,
};

use crate::{
    IoBackendKind, IoCompletion, IoConfig, IoError, ReceivedPacket, SocketCapabilities,
    monotonic_now_ns,
};

const OP_RECV: u8 = 1;
const OP_SEND: u8 = 2;
const COMPLETION_BATCH: usize = 64;

/// Per-slot pinned Win32 overlapped I/O control block.
///
/// `#[repr(C)]` guarantees `overlapped` sits at offset 0 so `*mut OVERLAPPED` delivered by
/// `GetQueuedCompletionStatusEx` casts directly back to `*mut IocpSlotState`.
#[repr(C)]
struct IocpSlotState {
    overlapped: OVERLAPPED,
    slot_idx: u16,
    generation: u16,
    op: u8,
    wsabuf: WSABUF,
    wsamsg: WSAMSG,
    addr: SOCKADDR_STORAGE,
    addr_len: i32,
    flags: u32,
}

impl IocpSlotState {
    fn new(slot_idx: u16) -> Self {
        // SAFETY: All Win32 POD structs (`OVERLAPPED`, `WSABUF`, `WSAMSG`, `SOCKADDR_STORAGE`)
        // are valid when zero-initialized.
        unsafe {
            Self {
                overlapped: zeroed(),
                slot_idx,
                generation: 0,
                op: 0,
                wsabuf: zeroed(),
                wsamsg: zeroed(),
                addr: zeroed(),
                addr_len: size_of::<SOCKADDR_STORAGE>() as i32,
                flags: 0,
            }
        }
    }
}

/// Heap-pinned array of per-slot [`IocpSlotState`] blocks accessed exclusively via per-slot raw
/// pointers (`NonNull<UnsafeCell<IocpSlotState>>`), preventing `&mut [IocpSlotState]` aliasing
/// across sibling in-flight Win32 overlapped operations.
struct PinnedIocpSlotStates {
    ptr: NonNull<UnsafeCell<IocpSlotState>>,
    len: usize,
}

impl PinnedIocpSlotStates {
    fn new(len: usize) -> Self {
        let mut vec = Vec::with_capacity(len);
        for i in 0..len {
            vec.push(UnsafeCell::new(IocpSlotState::new(i as u16)));
        }
        let raw_slice: *mut [UnsafeCell<IocpSlotState>] = Box::into_raw(vec.into_boxed_slice());
        // SAFETY: `Box::into_raw` on a boxed slice always returns a non-null pointer.
        let ptr = unsafe { NonNull::new_unchecked(raw_slice.cast::<UnsafeCell<IocpSlotState>>()) };
        Self { ptr, len }
    }

    fn slot_ptr(&self, idx: usize) -> Option<*mut IocpSlotState> {
        if idx >= self.len {
            return None;
        }
        // SAFETY: `idx < self.len`, so `add(idx)` stays in bounds and `UnsafeCell::get` yields a
        // raw pointer with `SharedReadWrite` provenance for slot `idx` only.
        unsafe { Some((*self.ptr.as_ptr().add(idx)).get()) }
    }

    /// Reclaims the heap allocation.
    ///
    /// # Safety
    ///
    /// Must be called at most once, only after every overlapped Win32 I/O operation referencing
    /// any slot has completed or been cancelled and reaped.
    unsafe fn dealloc(&mut self) {
        let slice_ptr = ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
        // SAFETY: Reconstructs the exact boxed slice allocated in `Self::new`.
        unsafe {
            drop(Box::from_raw(slice_ptr));
        }
        self.len = 0;
    }
}

/// Native Windows IOCP overlapped UDP driver owning a heap-pinned [`SlabPool`].
pub struct IocpDriver<const SLOTS: usize, const SLOT_SIZE: usize> {
    socket: UdpSocket,
    iocp: HANDLE,
    wsa_send_msg: LPFN_WSASENDMSG,
    local_addr: SocketAddr,
    /// Heap-pinned [`SlabPool`] held behind `NonNull` so moving `Self` never retags in-flight
    /// Win32 overlapped buffers.
    pool: NonNull<SlabPool<SLOTS, SLOT_SIZE>>,
    slot_states: PinnedIocpSlotStates,
    /// CPU-only per-slot in-flight handle table.
    in_flight: Box<[Option<BufId>]>,
    caps: SocketCapabilities,
    rx_target_depth: usize,
    rx_in_flight: usize,
    tx_in_flight: usize,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> std::fmt::Debug for IocpDriver<SLOTS, SLOT_SIZE> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IocpDriver")
            .field("local_addr", &self.local_addr)
            .field("caps", &self.caps)
            .field("rx_in_flight", &self.rx_in_flight)
            .field("tx_in_flight", &self.tx_in_flight)
            .field("pool_allocated", &self.pool().allocated_count())
            .finish()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> IocpDriver<SLOTS, SLOT_SIZE> {
    /// Binds a UDP socket, associates it with a dedicated Win32 I/O Completion Port, loads the
    /// `WSASendMsg` extension pointer, and pre-posts `rx_ring_depth` overlapped `WSARecvFrom` ops.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if UDP binding or `CreateIoCompletionPort` fails.
    pub fn bind(config: IoConfig) -> Result<Self, IoError> {
        let socket = UdpSocket::bind(config.bind_addr)?;
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;

        let raw_sock = socket.as_raw_socket() as SOCKET;
        // Disable Windows UDP ICMP Port Unreachable -> WSAECONNRESET delivery on WSARecvFrom so
        // an unreachable peer cannot abort overlapped RX loops for other peers.
        disable_udp_connreset(raw_sock);
        let one: i32 = 1;
        // SAFETY: Sets boolean `SO_REUSEADDR` option on the newly bound UDP socket.
        let _ = unsafe {
            setsockopt(
                raw_sock,
                SOL_SOCKET,
                SO_REUSEADDR,
                (&raw const one).cast(),
                size_of::<i32>() as i32,
            )
        };

        // SAFETY: Associates `raw_sock` (cast to `HANDLE` per WinSock IOCP rules) with a new
        // single-core I/O completion port (`NumberOfConcurrentThreads = 1`).
        let iocp = unsafe { CreateIoCompletionPort(raw_sock as HANDLE, ptr::null_mut(), 0, 1) };
        if iocp.is_null() || iocp == INVALID_HANDLE_VALUE {
            return Err(IoError::Os(io::Error::last_os_error()));
        }

        let wsa_send_msg = query_wsa_send_msg(raw_sock);
        let caps = SocketCapabilities {
            backend: Some(IoBackendKind::WindowsIocp),
            ..SocketCapabilities::default()
        };

        let pool_raw = Box::into_raw(Box::new(SlabPool::<SLOTS, SLOT_SIZE>::new()));
        // SAFETY: `Box::into_raw` returns a valid non-null heap pointer.
        let pool = unsafe { NonNull::new_unchecked(pool_raw) };

        let rx_target_depth = config.rx_ring_depth.min(SLOTS / 2).max(1);
        let mut drv = Self {
            socket,
            iocp,
            wsa_send_msg,
            local_addr,
            pool,
            slot_states: PinnedIocpSlotStates::new(SLOTS),
            in_flight: vec![None; SLOTS].into_boxed_slice(),
            caps,
            rx_target_depth,
            rx_in_flight: 0,
            tx_in_flight: 0,
        };
        drv.replenish_rx()?;
        Ok(drv)
    }

    /// Returns the bound local UDP address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a reference to the underlying `UdpSocket`.
    #[must_use]
    pub const fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Returns the active backend capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> SocketCapabilities {
        self.caps
    }

    /// Returns a shared reference to the heap-pinned [`SlabPool`].
    #[must_use]
    pub fn pool(&self) -> &SlabPool<SLOTS, SLOT_SIZE> {
        // SAFETY: `self.pool` stays valid for the lifetime of `self` and is never mutably aliased.
        unsafe { self.pool.as_ref() }
    }

    /// Submits an overlapped zero-copy `WSASendMsg` (or `WSASendTo` fallback) for `tx` directly
    /// from its pinned `SlabPool` slot.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if `tx.buf` is invalid, borrowed, already in flight, or WinSock rejects
    /// the overlapped submission.
    pub fn submit_send(&mut self, tx: TxDatagram, peer: SocketAddr) -> Result<(), IoError> {
        let buf = tx.buf;
        let slot_idx = usize::from(buf.slot_index());
        if self.in_flight.get(slot_idx).is_some_and(Option::is_some) {
            return Err(IoError::BufferInFlight);
        }
        let (raw_ptr, active_len) = self.pool().slot_active_ptr(buf).map_err(|e| match e {
            quic_buf::PoolError::SlotInFlight => IoError::BufferInFlight,
            other => IoError::Pool(other),
        })?;
        let send_len = usize::from(tx.len).min(active_len);

        let Some(st_ptr) = self.slot_states.slot_ptr(slot_idx) else {
            return Err(IoError::Pool(quic_buf::PoolError::InvalidHandle));
        };
        if slot_idx >= self.in_flight.len() {
            return Err(IoError::Pool(quic_buf::PoolError::InvalidHandle));
        }

        self.pool().pin_in_flight(buf).map_err(|e| match e {
            quic_buf::PoolError::SlotInFlight => IoError::BufferInFlight,
            other => IoError::Pool(other),
        })?;

        let (addr_storage, addr_len) = socket_addr_to_win32(peer);
        let raw_sock = self.socket.as_raw_socket() as SOCKET;

        // SAFETY: `self.in_flight[slot_idx]` is `None` and `buf` is pinned in `SlabPool`. All
        // writes target only `*st_ptr` via raw pointer, avoiding sibling slice aliasing.
        // Per WinSock overlapped I/O rules, `lpNumberOfBytesSent` MUST be `NULL` when
        // `lpOverlapped` is non-NULL.
        let rc = unsafe {
            (*st_ptr).overlapped = zeroed();
            (*st_ptr).slot_idx = buf.slot_index();
            (*st_ptr).generation = buf.generation();
            (*st_ptr).op = OP_SEND;
            (*st_ptr).addr = addr_storage;
            (*st_ptr).addr_len = addr_len;
            (*st_ptr).wsabuf = WSABUF {
                len: send_len as u32,
                buf: raw_ptr,
            };
            (*st_ptr).wsamsg = WSAMSG {
                name: (&raw mut (*st_ptr).addr).cast::<SOCKADDR>(),
                namelen: addr_len,
                lpBuffers: &raw mut (*st_ptr).wsabuf,
                dwBufferCount: 1,
                Control: WSABUF {
                    len: 0,
                    buf: ptr::null_mut(),
                },
                dwFlags: 0,
            };

            if let Some(send_msg_fn) = self.wsa_send_msg {
                send_msg_fn(
                    raw_sock,
                    &raw mut (*st_ptr).wsamsg,
                    0,
                    ptr::null_mut(),
                    &raw mut (*st_ptr).overlapped,
                    None,
                )
            } else {
                WSASendTo(
                    raw_sock,
                    &raw const (*st_ptr).wsabuf,
                    1,
                    ptr::null_mut(),
                    0,
                    (&raw const (*st_ptr).addr).cast::<SOCKADDR>(),
                    addr_len,
                    &raw mut (*st_ptr).overlapped,
                    None,
                )
            }
        };

        if rc == SOCKET_ERROR {
            // SAFETY: Thread-local WinSock error code lookup immediately after failed call.
            let wsa_err = unsafe { WSAGetLastError() };
            if wsa_err != WSA_IO_PENDING {
                let _ = self.pool().unpin_in_flight(buf);
                return Err(IoError::Os(io::Error::from_raw_os_error(wsa_err)));
            }
        }

        // Note: Without `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, both `rc == 0` and `WSA_IO_PENDING`
        // deliver a completion packet to `self.iocp`.
        self.in_flight[slot_idx] = Some(buf);
        self.tx_in_flight += 1;
        Ok(())
    }

    /// Harvests completed overlapped RX/TX packets from the I/O Completion Port into `out` and
    /// replenishes RX slots.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on fatal IOCP failure.
    pub fn poll_completions(
        &mut self,
        wait_min: usize,
        out: &mut Vec<IoCompletion>,
    ) -> Result<usize, IoError> {
        self.replenish_rx()?;

        let mut entries: [OVERLAPPED_ENTRY; COMPLETION_BATCH] =
            // SAFETY: `OVERLAPPED_ENTRY` is a plain Win32 POD struct valid zeroed.
            unsafe { zeroed() };
        let mut removed: u32 = 0;
        let timeout_ms: u32 = if wait_min > 0 && (self.rx_in_flight + self.tx_in_flight) > 0 {
            1
        } else {
            0
        };

        // SAFETY: `self.iocp` is a valid IOCP handle and `entries` has length `COMPLETION_BATCH`.
        let ok = unsafe {
            GetQueuedCompletionStatusEx(
                self.iocp,
                entries.as_mut_ptr(),
                entries.len() as u32,
                &raw mut removed,
                timeout_ms,
                FALSE,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                return Ok(0);
            }
            return Err(IoError::Os(err));
        }

        let raw_sock = self.socket.as_raw_socket() as SOCKET;
        let now = monotonic_now_ns();
        let mut count = 0usize;

        for entry in &entries[..removed as usize] {
            if entry.lpOverlapped.is_null() {
                continue;
            }
            let st_ptr = entry.lpOverlapped.cast::<IocpSlotState>();
            // SAFETY: `IocpSlotState` is `#[repr(C)]` with `overlapped` at offset 0, and every
            // overlapped pointer posted on `self.iocp` originates from `self.slot_states`.
            let (slot_idx, expected_gen, op) = unsafe {
                (
                    usize::from((*st_ptr).slot_idx),
                    (*st_ptr).generation,
                    (*st_ptr).op,
                )
            };
            let Some(slot_entry) = self.in_flight.get_mut(slot_idx) else {
                continue;
            };
            let Some(buf) = *slot_entry else {
                continue;
            };
            if buf.generation() != expected_gen {
                continue;
            }
            *slot_entry = None;
            let _ = self.pool().unpin_in_flight(buf);

            // Use `WSAGetOverlappedResult(..., fWait = FALSE)` to extract the exact transferred
            // byte count and WinSock `WSAE*` error code (avoiding 64-bit `ULONG_PTR` sign issues
            // on raw `NTSTATUS` in `entry.Internal`).
            let mut transferred_u32: u32 = 0;
            let mut out_flags: u32 = 0;
            // SAFETY: `entry.lpOverlapped` just completed on `raw_sock` via IOCP, and `fWait` is
            // `FALSE`, so `WSAGetOverlappedResult` inspects the completed `OVERLAPPED` without blocking.
            let wsa_ok = unsafe {
                WSAGetOverlappedResult(
                    raw_sock,
                    entry.lpOverlapped,
                    &raw mut transferred_u32,
                    FALSE,
                    &raw mut out_flags,
                )
            };
            let io_result = if wsa_ok != 0 {
                Ok(transferred_u32 as usize)
            } else {
                // SAFETY: Immediately retrieves the translated WinSock `WSAE*` error code.
                let wsa_err = unsafe { WSAGetLastError() };
                Err(io::Error::from_raw_os_error(wsa_err))
            };

            match op {
                OP_SEND => {
                    self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                    let _ = self.pool().release(buf);
                    out.push(IoCompletion::TxComplete {
                        buf,
                        result: io_result,
                    });
                    count += 1;
                }
                OP_RECV => {
                    self.rx_in_flight = self.rx_in_flight.saturating_sub(1);
                    if let Ok(transferred) = io_result
                        && transferred > 0
                    {
                        let n = transferred.min(SLOT_SIZE);
                        // SAFETY: Kernel completed the RX op for `slot_idx` and `in_flight` is
                        // now `None`, so `*st_ptr` is exclusively owned by the CPU.
                        let peer_opt = unsafe { win32_to_socket_addr(&(*st_ptr).addr) };
                        if self.pool().set_slot_range(buf, 0, n).is_ok()
                            && let Some(peer) = peer_opt
                        {
                            out.push(IoCompletion::Rx(ReceivedPacket {
                                datagram: RxDatagram {
                                    buf,
                                    len: n as u16,
                                    path_id: 0,
                                    rx_time: now,
                                    ecn: EcnCodepoint::NotEct,
                                },
                                peer,
                            }));
                            count += 1;
                        } else {
                            let _ = self.pool().release(buf);
                        }
                    } else {
                        let _ = self.pool().release(buf);
                    }
                }
                _ => {}
            }
        }

        self.replenish_rx()?;
        Ok(count)
    }

    fn replenish_rx(&mut self) -> Result<(), IoError> {
        let raw_sock = self.socket.as_raw_socket() as SOCKET;
        let mut connreset_retries = 0usize;
        while self.rx_in_flight < self.rx_target_depth {
            let Ok(buf) = self.pool().alloc() else {
                break;
            };
            let slot_idx = usize::from(buf.slot_index());
            if self.in_flight.get(slot_idx).is_none_or(Option::is_some) {
                let _ = self.pool().release(buf);
                break;
            }
            let Some(slot_ptr) = self.pool().slot_ptr(slot_idx) else {
                let _ = self.pool().release(buf);
                break;
            };
            let Some(st_ptr) = self.slot_states.slot_ptr(slot_idx) else {
                let _ = self.pool().release(buf);
                break;
            };
            if self.pool().pin_in_flight(buf).is_err() {
                let _ = self.pool().release(buf);
                break;
            }

            // SAFETY: `in_flight[slot_idx]` is `None` and `buf` is pinned in `SlabPool`. All
            // pointers passed to `WSARecvFrom` live inside the heap-pinned `*st_ptr` and `pool`.
            // `lpNumberOfBytesRecvd` is `NULL` per WinSock overlapped I/O rules.
            let rc = unsafe {
                (*st_ptr).overlapped = zeroed();
                (*st_ptr).slot_idx = buf.slot_index();
                (*st_ptr).generation = buf.generation();
                (*st_ptr).op = OP_RECV;
                (*st_ptr).addr = zeroed();
                (*st_ptr).addr_len = size_of::<SOCKADDR_STORAGE>() as i32;
                (*st_ptr).flags = 0;
                (*st_ptr).wsabuf = WSABUF {
                    len: SLOT_SIZE as u32,
                    buf: slot_ptr,
                };
                WSARecvFrom(
                    raw_sock,
                    &raw mut (*st_ptr).wsabuf,
                    1,
                    ptr::null_mut(),
                    &raw mut (*st_ptr).flags,
                    (&raw mut (*st_ptr).addr).cast::<SOCKADDR>(),
                    &raw mut (*st_ptr).addr_len,
                    &raw mut (*st_ptr).overlapped,
                    None,
                )
            };

            if rc == SOCKET_ERROR {
                // SAFETY: Immediately inspects WinSock thread-local error after `WSARecvFrom`.
                let wsa_err = unsafe { WSAGetLastError() };
                if wsa_err != WSA_IO_PENDING {
                    let _ = self.pool().unpin_in_flight(buf);
                    let _ = self.pool().release(buf);
                    if wsa_err == WSAECONNRESET && connreset_retries < 8 {
                        connreset_retries += 1;
                        continue;
                    }
                    break;
                }
            }

            self.in_flight[slot_idx] = Some(buf);
            self.rx_in_flight += 1;
        }
        Ok(())
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> Drop for IocpDriver<SLOTS, SLOT_SIZE> {
    fn drop(&mut self) {
        if self.rx_in_flight + self.tx_in_flight > 0 {
            let raw_sock = self.socket.as_raw_socket() as HANDLE;
            // SAFETY: Cancels all pending overlapped operations issued on `self.socket`.
            let _ = unsafe { CancelIoEx(raw_sock, ptr::null()) };

            let mut entries: [OVERLAPPED_ENTRY; COMPLETION_BATCH] =
                // SAFETY: `OVERLAPPED_ENTRY` is POD valid zeroed.
                unsafe { zeroed() };
            // SAFETY: `self.pool` remains live until after all operations are reaped.
            let pool_ref = unsafe { self.pool.as_ref() };

            let mut spins = 0usize;
            while self.rx_in_flight + self.tx_in_flight > 0 && spins < 64 {
                spins += 1;
                let mut removed: u32 = 0;
                // SAFETY: Reaps cancelled completion packets before releasing pinned buffers.
                let ok = unsafe {
                    GetQueuedCompletionStatusEx(
                        self.iocp,
                        entries.as_mut_ptr(),
                        entries.len() as u32,
                        &raw mut removed,
                        10,
                        FALSE,
                    )
                };
                if ok == 0 || removed == 0 {
                    break;
                }
                for entry in &entries[..removed as usize] {
                    if entry.lpOverlapped.is_null() {
                        continue;
                    }
                    let st_ptr = entry.lpOverlapped.cast::<IocpSlotState>();
                    // SAFETY: `IocpSlotState` is `#[repr(C)]` with `overlapped` at offset 0.
                    let (slot_idx, expected_gen, op) = unsafe {
                        (
                            usize::from((*st_ptr).slot_idx),
                            (*st_ptr).generation,
                            (*st_ptr).op,
                        )
                    };
                    if let Some(slot) = self.in_flight.get_mut(slot_idx)
                        && let Some(buf) = *slot
                        && buf.generation() == expected_gen
                    {
                        *slot = None;
                        let _ = pool_ref.unpin_in_flight(buf);
                        if op == OP_SEND {
                            self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                        } else if op == OP_RECV {
                            self.rx_in_flight = self.rx_in_flight.saturating_sub(1);
                        }
                    }
                }
            }
        }

        // SAFETY: Closes owned IOCP handle exactly once.
        let _ = unsafe { CloseHandle(self.iocp) };

        // Only deallocate pinned memory once every overlapped operation has been reaped; leaking
        // on uncancelled kernel ops is sound whereas freeing would risk kernel UAF.
        if self.rx_in_flight + self.tx_in_flight == 0 {
            // SAFETY: Zero in-flight Win32 overlapped operations remain.
            unsafe {
                self.slot_states.dealloc();
                drop(Box::from_raw(self.pool.as_ptr()));
            }
        }
    }
}

fn disable_udp_connreset(sock: SOCKET) {
    let mut enable: i32 = FALSE;
    let mut bytes: u32 = 0;
    // SAFETY: Standard WinSock `SIO_UDP_CONNRESET` ioctl with a 4-byte `BOOL` (`FALSE`).
    let _ = unsafe {
        WSAIoctl(
            sock,
            SIO_UDP_CONNRESET,
            (&raw mut enable).cast(),
            size_of::<i32>() as u32,
            ptr::null_mut(),
            0,
            &raw mut bytes,
            ptr::null_mut(),
            None,
        )
    };
}

fn query_wsa_send_msg(sock: SOCKET) -> LPFN_WSASENDMSG {
    let mut guid = WSAID_WSASENDMSG;
    let mut func: LPFN_WSASENDMSG = None;
    let mut bytes: u32 = 0;
    // SAFETY: Standard WinSock extension function pointer query for `WSAID_WSASENDMSG`.
    let rc = unsafe {
        WSAIoctl(
            sock,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw mut guid).cast(),
            size_of::<windows_sys::core::GUID>() as u32,
            (&raw mut func).cast(),
            size_of::<LPFN_WSASENDMSG>() as u32,
            &raw mut bytes,
            ptr::null_mut(),
            None,
        )
    };
    if rc == 0 { func } else { None }
}

fn socket_addr_to_win32(addr: SocketAddr) -> (SOCKADDR_STORAGE, i32) {
    // SAFETY: `SOCKADDR_STORAGE` is a plain WinSock POD struct valid zeroed.
    let mut storage: SOCKADDR_STORAGE = unsafe { zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `SOCKADDR_IN` fits inside `SOCKADDR_STORAGE`.
            unsafe {
                (&raw mut storage).cast::<SOCKADDR_IN>().write(sin);
            }
            (storage, size_of::<SOCKADDR_IN>() as i32)
        }
        SocketAddr::V6(v6) => {
            let sin6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: v6.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: v6.scope_id(),
                },
            };
            // SAFETY: `SOCKADDR_IN6` fits inside `SOCKADDR_STORAGE`.
            unsafe {
                (&raw mut storage).cast::<SOCKADDR_IN6>().write(sin6);
            }
            (storage, size_of::<SOCKADDR_IN6>() as i32)
        }
    }
}

fn win32_to_socket_addr(storage: &SOCKADDR_STORAGE) -> Option<SocketAddr> {
    match storage.ss_family {
        AF_INET => {
            // SAFETY: `ss_family == AF_INET` guarantees `SOCKADDR_IN` layout.
            let sin = unsafe { *(&raw const *storage).cast::<SOCKADDR_IN>() };
            // SAFETY: Accessing IPv4 `S_addr` field of `IN_ADDR_0` union.
            let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        }
        AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` guarantees `SOCKADDR_IN6` layout.
            let sin6 = unsafe { *(&raw const *storage).cast::<SOCKADDR_IN6>() };
            // SAFETY: Accessing IPv6 `Byte` field of `IN6_ADDR_0` union.
            let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
            // SAFETY: Accessing `sin6_scope_id` field of `SOCKADDR_IN6_0` union.
            let scope_id = unsafe { sin6.Anonymous.sin6_scope_id };
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                scope_id,
            )))
        }
        _ => None,
    }
}
