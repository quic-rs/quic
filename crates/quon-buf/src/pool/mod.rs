//! Deterministic, zero-allocation generational slab buffer pool.
//!
//! Uses per-slot [`UnsafeCell`] data buffers and [`Cell`] metadata with runtime per-slot borrow
//! tracking so all allocation, release, and per-slot view operations take `&self`. This guarantees
//! that completion-first drivers (`io_uring` / IOCP) never construct `&mut SlabPool` while the
//! kernel concurrently holds raw pointers to unrelated in-flight slots, eliminating Stacked Borrows,
//! Tree Borrows, and LLVM `noalias` aliasing hazards without requiring `alloc`.

#[cfg(test)]
mod tests;
mod view;

pub use view::{SlotView, SlotViewMut};

use core::array;
use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::ptr::NonNull;

/// Sentinel value marking the end of the intrusive free list.
const FREE_LIST_END: u16 = u16::MAX;

/// Slot borrow state: no CPU references exist.
pub(super) const BORROW_NONE: u8 = 0;

/// Maximum concurrent shared (`SlotView`) borrows on a single slot.
pub(super) const BORROW_MAX_SHARED: u8 = u8::MAX - 1;

/// Slot borrow state: one exclusive (`SlotViewMut`) borrow is active.
pub(super) const BORROW_EXCLUSIVE: u8 = u8::MAX;

/// Generational handle identifying an allocated buffer slot in a [`SlabPool`].
///
/// A handle pairs a compact 16-bit slot index (directly usable as an `io_uring`
/// registered buffer index) with a 16-bit wrapping generation counter so stale
/// handles from completed or dropped operations are deterministically rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BufId {
    slot: u16,
    generation: u16,
}

impl BufId {
    /// Returns the raw zero-based slot index (compatible with `io_uring` buffer indices).
    #[must_use]
    pub const fn slot_index(self) -> u16 {
        self.slot
    }

    /// Returns the generation counter associated with this lease.
    #[must_use]
    pub const fn generation(self) -> u16 {
        self.generation
    }
}

impl fmt::Display for BufId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "buf#{}:g{}", self.slot, self.generation)
    }
}

/// Errors produced by [`SlabPool`] and slot buffer operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PoolError {
    /// All slots in the pool are currently leased.
    Exhausted,
    /// The supplied handle references a slot index outside this pool.
    InvalidHandle,
    /// The slot was released and reused; handle generation no longer matches.
    StaleGeneration,
    /// Attempted to access or release a slot that is not currently allocated.
    NotAllocated,
    /// The requested operation conflicts with an active [`SlotView`] or [`SlotViewMut`] borrow.
    SlotBorrowed,
    /// The slot is currently pinned for an asynchronous kernel I/O operation (`io_uring` / IOCP).
    SlotInFlight,
    /// Attempted to unpin a slot that is not currently pinned for in-flight I/O.
    SlotNotInFlight,
    /// Requested headroom exceeds slot capacity or available prefix space.
    InsufficientHeadroom,
    /// Requested write or resize exceeds the slot's remaining tailroom.
    InsufficientCapacity,
    /// Requested advance exceeds the active payload length.
    AdvanceOutOfBounds,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("slab pool exhausted"),
            Self::InvalidHandle => f.write_str("buffer handle index out of range"),
            Self::StaleGeneration => f.write_str("buffer handle generation is stale"),
            Self::NotAllocated => f.write_str("buffer slot is not allocated"),
            Self::SlotBorrowed => f.write_str("buffer slot is currently borrowed"),
            Self::SlotInFlight => f.write_str("buffer slot is pinned for in-flight io"),
            Self::SlotNotInFlight => f.write_str("buffer slot is not pinned for in-flight io"),
            Self::InsufficientHeadroom => f.write_str("insufficient buffer headroom"),
            Self::InsufficientCapacity => f.write_str("insufficient buffer capacity"),
            Self::AdvanceOutOfBounds => f.write_str("advance exceeds active buffer length"),
        }
    }
}

impl core::error::Error for PoolError {}

#[derive(Debug, Clone, Copy)]
pub(super) struct SlotMeta {
    generation: u16,
    occupied: bool,
    in_flight: bool,
    pub(super) borrow: u8,
    pub(super) head: u16,
    pub(super) tail: u16,
    next_free: u16,
}

impl SlotMeta {
    const EMPTY: Self = Self {
        generation: 0,
        occupied: false,
        in_flight: false,
        borrow: BORROW_NONE,
        head: 0,
        tail: 0,
        next_free: FREE_LIST_END,
    };
}

/// Fixed-capacity, `#![no_std]` slab buffer pool with O(1) allocation and release.
///
/// `SLOTS` must be less than `u16::MAX` (65,535) and `SLOT_SIZE` must fit in `u16`
/// (up to 65,535 bytes — sufficient for standard 1,200–1,500 B QUIC datagrams and
/// jumbo/GSO buffers up to 64 KiB).
///
/// All mutating operations take `&self` using single-thread interior mutability (`!Sync`),
/// allowing completion-based drivers to keep raw pointers to kernel-owned slots alive across
/// sibling allocations, views, and releases without ever creating `&mut SlabPool`.
pub struct SlabPool<const SLOTS: usize, const SLOT_SIZE: usize> {
    data: [UnsafeCell<[u8; SLOT_SIZE]>; SLOTS],
    meta: [Cell<SlotMeta>; SLOTS],
    free_head: Cell<u16>,
    allocated: Cell<usize>,
    in_flight: Cell<usize>,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> fmt::Debug for SlabPool<SLOTS, SLOT_SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabPool")
            .field("capacity", &SLOTS)
            .field("slot_size", &SLOT_SIZE)
            .field("allocated", &self.allocated.get())
            .field("in_flight", &self.in_flight.get())
            .field("available", &(SLOTS - self.allocated.get()))
            .finish()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> Default for SlabPool<SLOTS, SLOT_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> SlabPool<SLOTS, SLOT_SIZE> {
    /// Allocates a [`SlabPool`] directly on the heap without placing the `[SLOTS; SLOT_SIZE]`
    /// backing array on the call stack (safe for large high-throughput pools even in debug builds).
    ///
    /// # Panics
    ///
    /// Panics at compile time if `SLOTS >= u16::MAX as usize` or `SLOT_SIZE > u16::MAX as usize`,
    /// or aborts on out-of-memory allocation failure.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn new_boxed() -> std::boxed::Box<Self> {
        const {
            assert!(SLOTS < u16::MAX as usize, "SLOTS must be < 65535");
            assert!(SLOT_SIZE <= u16::MAX as usize, "SLOT_SIZE must fit in u16");
        }
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: `Self` is allocated with exact size & alignment via `alloc_zeroed`; all bytes of
        // `data` are valid zeroed `u8`s, and `meta`, `free_head`, `allocated`, and `in_flight` are
        // explicitly initialized via `ptr::addr_of_mut!` before creating the `Box<Self>`.
        unsafe {
            let raw = std::alloc::alloc_zeroed(layout).cast::<Self>();
            if raw.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            let meta_ptr = core::ptr::addr_of_mut!((*raw).meta).cast::<Cell<SlotMeta>>();
            for i in 0..SLOTS {
                let mut m = SlotMeta::EMPTY;
                m.next_free = if i + 1 < SLOTS {
                    (i + 1) as u16
                } else {
                    FREE_LIST_END
                };
                meta_ptr.add(i).write(Cell::new(m));
            }
            core::ptr::addr_of_mut!((*raw).free_head).write(Cell::new(if SLOTS > 0 {
                0
            } else {
                FREE_LIST_END
            }));
            core::ptr::addr_of_mut!((*raw).allocated).write(Cell::new(0));
            core::ptr::addr_of_mut!((*raw).in_flight).write(Cell::new(0));
            std::boxed::Box::from_raw(raw)
        }
    }

    /// Creates a new empty slab pool with all `SLOTS` available.
    ///
    /// # Panics
    ///
    /// Panics at compile time (via const assertion) if `SLOTS >= u16::MAX as usize`
    /// or `SLOT_SIZE > u16::MAX as usize`.
    #[must_use]
    pub fn new() -> Self {
        const {
            assert!(
                SLOTS < u16::MAX as usize,
                "SlabPool SLOTS must be strictly less than u16::MAX"
            );
            assert!(
                SLOT_SIZE <= u16::MAX as usize,
                "SlabPool SLOT_SIZE must fit within u16::MAX"
            );
        }

        let meta = array::from_fn(|i| {
            let mut m = SlotMeta::EMPTY;
            m.next_free = if i + 1 < SLOTS {
                (i + 1) as u16
            } else {
                FREE_LIST_END
            };
            Cell::new(m)
        });

        let free_head = if SLOTS == 0 { FREE_LIST_END } else { 0 };

        Self {
            data: array::from_fn(|_| UnsafeCell::new([0u8; SLOT_SIZE])),
            meta,
            free_head: Cell::new(free_head),
            allocated: Cell::new(0),
            in_flight: Cell::new(0),
        }
    }

    /// Returns the total number of buffer slots in the pool.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        SLOTS
    }

    /// Returns the fixed byte capacity of each individual slot.
    #[must_use]
    pub const fn slot_size(&self) -> usize {
        SLOT_SIZE
    }

    /// Returns the number of currently leased slots.
    #[must_use]
    pub fn allocated_count(&self) -> usize {
        self.allocated.get()
    }

    /// Returns the number of slots currently pinned for in-flight kernel I/O.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.get()
    }

    /// Returns the number of free slots available for allocation.
    #[must_use]
    pub fn available_count(&self) -> usize {
        SLOTS - self.allocated.get()
    }

    /// Allocates a buffer slot with zero initial headroom and zero active length.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::Exhausted`] if no slots are free.
    pub fn alloc(&self) -> Result<BufId, PoolError> {
        self.alloc_with_headroom(0)
    }

    /// Allocates a buffer slot with `headroom` bytes reserved at the front for
    /// zero-copy header prepending.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InsufficientHeadroom`] if `headroom > SLOT_SIZE`, or
    /// [`PoolError::Exhausted`] if all slots are currently leased.
    pub fn alloc_with_headroom(&self, headroom: usize) -> Result<BufId, PoolError> {
        if headroom > SLOT_SIZE {
            return Err(PoolError::InsufficientHeadroom);
        }
        let slot_idx = self.free_head.get();
        if slot_idx == FREE_LIST_END {
            return Err(PoolError::Exhausted);
        }

        let cell = &self.meta[usize::from(slot_idx)];
        let mut meta = cell.get();
        self.free_head.set(meta.next_free);
        meta.occupied = true;
        meta.in_flight = false;
        meta.borrow = BORROW_NONE;
        meta.next_free = FREE_LIST_END;
        let head = headroom as u16;
        meta.head = head;
        meta.tail = head;
        cell.set(meta);
        self.allocated.set(self.allocated.get() + 1);

        Ok(BufId {
            slot: slot_idx,
            generation: meta.generation,
        })
    }

    /// Releases a previously allocated slot back to the pool and bumps its generation.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InvalidHandle`], [`PoolError::NotAllocated`],
    /// [`PoolError::StaleGeneration`], [`PoolError::SlotInFlight`], or
    /// [`PoolError::SlotBorrowed`] if `id` is not an unpinned, unborrowed live lease.
    pub fn release(&self, id: BufId) -> Result<(), PoolError> {
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow != BORROW_NONE {
            return Err(PoolError::SlotBorrowed);
        }
        meta.occupied = false;
        meta.generation = meta.generation.wrapping_add(1);
        meta.head = 0;
        meta.tail = 0;
        meta.next_free = self.free_head.get();
        cell.set(meta);
        self.free_head.set(id.slot);
        self.allocated.set(self.allocated.get() - 1);
        Ok(())
    }

    /// Returns `true` if `id` refers to a currently leased slot with a matching generation.
    #[must_use]
    pub fn is_valid(&self, id: BufId) -> bool {
        self.validate_index(id).is_ok()
    }

    /// Returns `true` if `id` is a valid lease currently pinned for an in-flight kernel I/O op.
    #[must_use]
    pub fn is_in_flight(&self, id: BufId) -> bool {
        self.validate_index(id)
            .is_ok_and(|idx| self.meta[idx].get().in_flight)
    }

    /// Pins slot `id` for exclusive ownership by an asynchronous kernel I/O operation (such as
    /// `io_uring` `SENDMSG`/`RECVMSG` or Windows IOCP overlapped I/O).
    ///
    /// While pinned, all CPU-side [`Self::view`], [`Self::view_mut`], [`Self::set_slot_range`],
    /// [`Self::slot_active_ptr`], [`Self::release`], and duplicate [`Self::pin_in_flight`] calls
    /// on the same slot fail deterministically with [`PoolError::SlotInFlight`], while sibling
    /// slots remain unaffected.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::SlotBorrowed`] if a CPU view is currently active on `id`,
    /// [`PoolError::SlotInFlight`] if `id` is already pinned, or an invalid/stale handle error.
    pub fn pin_in_flight(&self, id: BufId) -> Result<(), PoolError> {
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow != BORROW_NONE {
            return Err(PoolError::SlotBorrowed);
        }
        meta.in_flight = true;
        cell.set(meta);
        self.in_flight.set(self.in_flight.get() + 1);
        Ok(())
    }

    /// Unpins slot `id` after its asynchronous kernel I/O operation has completed or been
    /// rolled back before submission.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::SlotNotInFlight`] if `id` is not pinned, or an invalid/stale error.
    pub fn unpin_in_flight(&self, id: BufId) -> Result<(), PoolError> {
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if !meta.in_flight {
            return Err(PoolError::SlotNotInFlight);
        }
        meta.in_flight = false;
        cell.set(meta);
        self.in_flight.set(self.in_flight.get() - 1);
        Ok(())
    }

    /// Returns an immutable RAII view of the active payload in `id`.
    ///
    /// Multiple shared views of the same slot may coexist concurrently, while any exclusive
    /// [`Self::view_mut`], [`Self::set_slot_range`], [`Self::pin_in_flight`], or [`Self::release`]
    /// on `id` is rejected with [`PoolError::SlotBorrowed`] until all views drop.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is invalid, stale, not allocated, pinned in-flight, exclusively
    /// borrowed, or already has the maximum number of concurrent shared borrows.
    pub fn view(&self, id: BufId) -> Result<SlotView<'_>, PoolError> {
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow >= BORROW_MAX_SHARED {
            return Err(PoolError::SlotBorrowed);
        }
        meta.borrow += 1;
        cell.set(meta);

        let ptr = self.slot_non_null(idx);
        Ok(SlotView {
            ptr,
            head: usize::from(meta.head),
            tail: usize::from(meta.tail),
            cap: SLOT_SIZE,
            meta: cell,
        })
    }

    /// Returns an exclusive RAII view of slot `id`, supporting zero-copy append, prepend,
    /// advance, and in-place encryption/decryption.
    ///
    /// Independent slots may be mutably viewed simultaneously without aliasing one another or
    /// any kernel-owned slot pointers.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is invalid, stale, not allocated, pinned in-flight, or borrowed.
    pub fn view_mut(&self, id: BufId) -> Result<SlotViewMut<'_>, PoolError> {
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow != BORROW_NONE {
            return Err(PoolError::SlotBorrowed);
        }
        meta.borrow = BORROW_EXCLUSIVE;
        cell.set(meta);

        let ptr = self.slot_non_null(idx);
        Ok(SlotViewMut {
            ptr,
            cap: SLOT_SIZE,
            meta: cell,
        })
    }

    /// Returns a raw mutable pointer to the start of backing slot `slot_index` (`SLOT_SIZE` bytes)
    /// without forming any `&mut` reference.
    ///
    /// Slot `i` corresponds directly to [`BufId::slot_index`] `== i`, enabling zero-copy kernel
    /// buffer registration (`IORING_REGISTER_BUFFERS`) and per-slot completion I/O. Callers must
    /// keep the [`SlabPool`] at a stable memory address until all kernel references are released
    /// and must never dereference or concurrently alias a slot while an async I/O or CPU view owns
    /// it.
    #[must_use]
    pub fn slot_ptr(&self, slot_index: usize) -> Option<*mut u8> {
        self.data
            .get(slot_index)
            .map(|cell| cell.get().cast::<u8>())
    }

    /// Returns `(ptr, len)` pointing to the active `[head..tail)` payload window of `id` without
    /// creating a `&mut` reference or casting a `&[u8]` (`SharedReadOnly`) pointer to `*mut u8`.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is invalid, stale, not allocated, pinned in-flight, or exclusively
    /// borrowed.
    pub fn slot_active_ptr(&self, id: BufId) -> Result<(*mut u8, usize), PoolError> {
        let idx = self.validate_index(id)?;
        let meta = self.meta[idx].get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow == BORROW_EXCLUSIVE {
            return Err(PoolError::SlotBorrowed);
        }
        let head = usize::from(meta.head);
        let tail = usize::from(meta.tail);
        let base = self.data[idx].get().cast::<u8>();
        // SAFETY: All metadata mutations enforce `head <= tail <= SLOT_SIZE`, so `base.add(head)`
        // stays within (or one-past-the-end of) the `SLOT_SIZE`-byte backing allocation of slot `idx`.
        let ptr = unsafe { base.add(head) };
        Ok((ptr, tail - head))
    }

    /// Directly sets the active `[head..tail)` window of an unborrowed allocated slot after a
    /// completion-based receive writes `tail - head` bytes directly into the registered slot.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError`] if `id` is invalid/stale/pinned/borrowed or `head > tail || tail > SLOT_SIZE`.
    pub fn set_slot_range(&self, id: BufId, head: usize, tail: usize) -> Result<(), PoolError> {
        if head > tail || tail > SLOT_SIZE {
            return Err(PoolError::InsufficientCapacity);
        }
        let idx = self.validate_index(id)?;
        let cell = &self.meta[idx];
        let mut meta = cell.get();
        if meta.in_flight {
            return Err(PoolError::SlotInFlight);
        }
        if meta.borrow != BORROW_NONE {
            return Err(PoolError::SlotBorrowed);
        }
        meta.head = head as u16;
        meta.tail = tail as u16;
        cell.set(meta);
        Ok(())
    }

    fn slot_non_null(&self, idx: usize) -> NonNull<u8> {
        // SAFETY: `self.data[idx]` is a live `UnsafeCell<[u8; SLOT_SIZE]>` whose pointer is
        // always non-null and aligned for `u8`.
        unsafe { NonNull::new_unchecked(self.data[idx].get().cast::<u8>()) }
    }

    fn validate_index(&self, id: BufId) -> Result<usize, PoolError> {
        let idx = usize::from(id.slot);
        let meta = self.meta.get(idx).ok_or(PoolError::InvalidHandle)?.get();
        if !meta.occupied {
            return Err(PoolError::NotAllocated);
        }
        if meta.generation != id.generation {
            return Err(PoolError::StaleGeneration);
        }
        Ok(idx)
    }
}
