//! Active stream table and datagram queue storage (`no_std` inline or `alloc` dynamic).

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::ops::{Index, IndexMut};

#[cfg(not(feature = "alloc"))]
use crate::connection::queue::InlineQueue;
use crate::error::CoreError;
#[cfg(not(feature = "alloc"))]
use crate::stream::MAX_ACTIVE_STREAMS;
use crate::stream::QuicStream;

/// Active stream table holding up to `limit` concurrent QUIC streams.
///
/// Uses a fixed `[Option<QuicStream>; MAX_ACTIVE_STREAMS]` array in zero-`alloc` `#![no_std]`
/// builds and a heap-allocated `Vec<Option<QuicStream>>` sized to `limit` when `alloc` is enabled.
#[derive(Debug)]
pub(super) struct StreamTable {
    #[cfg(not(feature = "alloc"))]
    slots: [Option<QuicStream>; MAX_ACTIVE_STREAMS],
    #[cfg(not(feature = "alloc"))]
    limit: usize,
    #[cfg(feature = "alloc")]
    slots: Vec<Option<QuicStream>>,
}

impl StreamTable {
    #[must_use]
    pub(super) fn new(limit: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            Self {
                slots: [const { None }; MAX_ACTIVE_STREAMS],
                limit: limit.min(MAX_ACTIVE_STREAMS),
            }
        }
        #[cfg(feature = "alloc")]
        {
            Self {
                slots: vec![None; limit.max(1)],
            }
        }
    }

    #[must_use]
    pub(super) fn as_slice(&self) -> &[Option<QuicStream>] {
        #[cfg(not(feature = "alloc"))]
        {
            &self.slots[..self.limit]
        }
        #[cfg(feature = "alloc")]
        {
            &self.slots
        }
    }

    #[must_use]
    pub(super) fn as_mut_slice(&mut self) -> &mut [Option<QuicStream>] {
        #[cfg(not(feature = "alloc"))]
        {
            &mut self.slots[..self.limit]
        }
        #[cfg(feature = "alloc")]
        {
            &mut self.slots
        }
    }

    pub(super) fn iter(&self) -> core::slice::Iter<'_, Option<QuicStream>> {
        self.as_slice().iter()
    }

    /// Resolves an ACKed or lost `STREAM` frame range directly on the matching stream slot.
    pub(super) fn resolve_stream_frame(
        &mut self,
        stream_id: crate::state::StreamId,
        offset: u64,
        len: u16,
        fin: bool,
        acked: bool,
    ) {
        if let Some(st) = self
            .as_mut_slice()
            .iter_mut()
            .flatten()
            .find(|st| st.id == stream_id)
        {
            if acked {
                st.send.on_ack(offset, usize::from(len), fin);
                if st.send.is_all_acked()
                    && matches!(
                        st.send_state,
                        crate::state::SendStreamState::DataSent { .. }
                    )
                {
                    let _ = st.send_state.on_all_data_acked();
                }
            } else {
                st.send.on_loss(offset, usize::from(len), fin);
            }
        }
    }

    pub(super) fn iter_mut(&mut self) -> core::slice::IterMut<'_, Option<QuicStream>> {
        self.as_mut_slice().iter_mut()
    }
}

impl Index<usize> for StreamTable {
    type Output = Option<QuicStream>;

    fn index(&self, index: usize) -> &Self::Output {
        &self.as_slice()[index]
    }
}

impl IndexMut<usize> for StreamTable {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.as_mut_slice()[index]
    }
}

impl<'a> IntoIterator for &'a StreamTable {
    type Item = &'a Option<QuicStream>;
    type IntoIter = core::slice::Iter<'a, Option<QuicStream>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a mut StreamTable {
    type Item = &'a mut Option<QuicStream>;
    type IntoIter = core::slice::IterMut<'a, Option<QuicStream>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

/// Bounded FIFO queue backed by [`InlineQueue`] in zero-`alloc` `#![no_std]` builds and
/// `VecDeque` when `alloc` is enabled.
#[derive(Debug)]
pub(super) struct BoundedQueue<T, const INLINE_CAP: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: InlineQueue<T, INLINE_CAP>,
    #[cfg(feature = "alloc")]
    inner: VecDeque<T>,
    #[cfg(feature = "alloc")]
    cap: usize,
}

impl<T, const INLINE_CAP: usize> BoundedQueue<T, INLINE_CAP> {
    #[must_use]
    pub(super) fn new(cap: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            let _ = cap;
            Self {
                inner: InlineQueue::new(),
            }
        }
        #[cfg(feature = "alloc")]
        {
            Self {
                inner: VecDeque::new(),
                cap: cap.max(1),
            }
        }
    }

    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    #[allow(dead_code, reason = "used by event queue capacity checks")]
    pub(super) fn remaining_capacity(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.remaining_capacity()
        }
        #[cfg(feature = "alloc")]
        {
            self.cap.saturating_sub(self.inner.len())
        }
    }

    pub(super) fn push(&mut self, item: T) -> Result<(), CoreError> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.push(item)
        }
        #[cfg(feature = "alloc")]
        {
            if self.inner.len() >= self.cap {
                return Err(CoreError::CapacityExceeded);
            }
            self.inner.push_back(item);
            Ok(())
        }
    }

    pub(super) fn pop(&mut self) -> Option<T> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.pop()
        }
        #[cfg(feature = "alloc")]
        {
            self.inner.pop_front()
        }
    }
}
