//! RAII shared and exclusive per-slot views for [`SlabPool`](super::SlabPool).

use core::cell::Cell;
use core::fmt;
use core::ops::Deref;
use core::ptr::NonNull;
use core::slice;

use super::{BORROW_EXCLUSIVE, BORROW_MAX_SHARED, BORROW_NONE, PoolError, SlotMeta};

/// Immutable RAII view over an allocated [`SlabPool`](super::SlabPool) buffer slot.
pub struct SlotView<'a> {
    pub(super) ptr: NonNull<u8>,
    pub(super) head: usize,
    pub(super) tail: usize,
    pub(super) cap: usize,
    pub(super) meta: &'a Cell<SlotMeta>,
}

impl fmt::Debug for SlotView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotView")
            .field("head", &self.head)
            .field("tail", &self.tail)
            .field("cap", &self.cap)
            .field("len", &self.len())
            .finish()
    }
}

impl SlotView<'_> {
    /// Returns the active payload slice, lifetime-bound to this guard.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self` holds a shared borrow count in `self.meta`, preventing any mutable view,
        // range mutation, or slot release while `self` is alive, and `head <= tail <= cap`.
        let full = unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.cap) };
        &full[self.head..self.tail]
    }

    /// Returns the active payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tail - self.head
    }

    /// Returns `true` if the active payload is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns available prefix headroom bytes before the active payload.
    #[must_use]
    pub const fn headroom(&self) -> usize {
        self.head
    }

    /// Returns available suffix tailroom bytes after the active payload.
    #[must_use]
    pub const fn tailroom(&self) -> usize {
        self.cap - self.tail
    }

    /// Returns total fixed capacity of the underlying slot.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }
}

impl Deref for SlotView<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SlotView<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for SlotView<'_> {
    fn drop(&mut self) {
        let mut meta = self.meta.get();
        debug_assert!(meta.borrow > BORROW_NONE && meta.borrow <= BORROW_MAX_SHARED);
        meta.borrow = meta.borrow.saturating_sub(1);
        self.meta.set(meta);
    }
}

/// Exclusive RAII view over an allocated [`SlabPool`](super::SlabPool) buffer slot.
pub struct SlotViewMut<'a> {
    pub(super) ptr: NonNull<u8>,
    pub(super) cap: usize,
    pub(super) meta: &'a Cell<SlotMeta>,
}

impl fmt::Debug for SlotViewMut<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let meta = self.meta.get();
        f.debug_struct("SlotViewMut")
            .field("head", &meta.head)
            .field("tail", &meta.tail)
            .field("cap", &self.cap)
            .finish()
    }
}

impl SlotViewMut<'_> {
    /// Returns the active payload slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        let meta = self.meta.get();
        // SAFETY: `self` holds exclusive slot borrow (`BORROW_EXCLUSIVE`) and `&self` prevents
        // concurrent mutation through `self` while the returned slice is live.
        let full = unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.cap) };
        &full[usize::from(meta.head)..usize::from(meta.tail)]
    }

    /// Returns a mutable reference to the active payload slice.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let meta = self.meta.get();
        // SAFETY: `self` holds exclusive slot borrow (`BORROW_EXCLUSIVE`) and `&mut self` ensures
        // unique access to this slot's `cap` bytes without aliasing any other slot.
        let full = unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) };
        &mut full[usize::from(meta.head)..usize::from(meta.tail)]
    }

    /// Returns a mutable reference to the entire fixed backing buffer (`0..capacity`) for
    /// synchronous receives (e.g., non-blocking `recv_from`).
    #[must_use]
    pub fn raw_slot_mut(&mut self) -> &mut [u8] {
        // SAFETY: Same as [`Self::as_mut_slice`]: exclusive access to this single slot's `cap` bytes.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) }
    }

    /// Returns the active payload length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        let meta = self.meta.get();
        usize::from(meta.tail) - usize::from(meta.head)
    }

    /// Returns `true` if the active payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let meta = self.meta.get();
        meta.head == meta.tail
    }

    /// Returns available headroom bytes before the active payload.
    #[must_use]
    pub fn headroom(&self) -> usize {
        usize::from(self.meta.get().head)
    }

    /// Returns available tailroom bytes after the active payload.
    #[must_use]
    pub fn tailroom(&self) -> usize {
        self.cap - usize::from(self.meta.get().tail)
    }

    /// Returns total fixed capacity of the underlying slot.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Appends `bytes` to the end of the active payload without allocating.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InsufficientCapacity`] if `bytes.len() > self.tailroom()`.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), PoolError> {
        if bytes.len() > self.tailroom() {
            return Err(PoolError::InsufficientCapacity);
        }
        let mut meta = self.meta.get();
        let tail = usize::from(meta.tail);
        let new_tail = tail + bytes.len();
        self.raw_slot_mut()[tail..new_tail].copy_from_slice(bytes);
        meta.tail = new_tail as u16;
        self.meta.set(meta);
        Ok(())
    }

    /// Prepends `bytes` into the reserved headroom before the active payload.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InsufficientHeadroom`] if `bytes.len() > self.headroom()`.
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), PoolError> {
        if bytes.len() > self.headroom() {
            return Err(PoolError::InsufficientHeadroom);
        }
        let mut meta = self.meta.get();
        let head = usize::from(meta.head);
        let new_head = head - bytes.len();
        self.raw_slot_mut()[new_head..head].copy_from_slice(bytes);
        meta.head = new_head as u16;
        self.meta.set(meta);
        Ok(())
    }

    /// Advances the active payload start by `count` bytes (zero-copy header stripping).
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::AdvanceOutOfBounds`] if `count > self.len()`.
    pub fn advance(&mut self, count: usize) -> Result<(), PoolError> {
        if count > self.len() {
            return Err(PoolError::AdvanceOutOfBounds);
        }
        let mut meta = self.meta.get();
        meta.head = (usize::from(meta.head) + count) as u16;
        self.meta.set(meta);
        Ok(())
    }

    /// Truncates the active payload to `new_len` bytes if shorter than current length.
    pub fn truncate(&mut self, new_len: usize) {
        if new_len < self.len() {
            let mut meta = self.meta.get();
            meta.tail = (usize::from(meta.head) + new_len) as u16;
            self.meta.set(meta);
        }
    }

    /// Extends the active payload tail by `extra` bytes and returns a mutable slice
    /// covering the newly reserved suffix (e.g., for in-place AEAD tag writes or RX fills).
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InsufficientCapacity`] if `extra > self.tailroom()`.
    pub fn extend_tail(&mut self, extra: usize) -> Result<&mut [u8], PoolError> {
        if extra > self.tailroom() {
            return Err(PoolError::InsufficientCapacity);
        }
        let mut meta = self.meta.get();
        let old_tail = usize::from(meta.tail);
        let new_tail = old_tail + extra;
        meta.tail = new_tail as u16;
        self.meta.set(meta);
        Ok(&mut self.raw_slot_mut()[old_tail..new_tail])
    }

    /// Resets the active payload window to empty with `headroom` prefix bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::InsufficientHeadroom`] if `headroom > self.capacity()`.
    pub fn reset(&mut self, headroom: usize) -> Result<(), PoolError> {
        if headroom > self.cap {
            return Err(PoolError::InsufficientHeadroom);
        }
        let mut meta = self.meta.get();
        let head = headroom as u16;
        meta.head = head;
        meta.tail = head;
        self.meta.set(meta);
        Ok(())
    }
}

impl Drop for SlotViewMut<'_> {
    fn drop(&mut self) {
        let mut meta = self.meta.get();
        debug_assert_eq!(meta.borrow, BORROW_EXCLUSIVE);
        meta.borrow = BORROW_NONE;
        self.meta.set(meta);
    }
}
