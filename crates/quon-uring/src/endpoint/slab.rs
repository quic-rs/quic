//! O(1) generational connection slab for [`Endpoint`](super::Endpoint).

use super::ConnHandle;

enum SlotEntry<T> {
    Free { next_free: usize },
    Occupied(T),
    Taken,
}

struct Slot<T> {
    generation: u32,
    entry: SlotEntry<T>,
}

/// Fixed-cost generational index slab backing per-core connection storage.
///
/// Packs `(generation << 32) | index` into [`ConnHandle`] so lookups, removals, and temporary
/// dirty-slot borrowing (`take_slot` / `put_slot`) run in O(1) without hashing or scanning idle
/// connections.
pub(super) struct ConnSlab<T> {
    slots: Vec<Slot<T>>,
    free_head: usize,
    len: usize,
}

impl<T> ConnSlab<T> {
    pub(super) fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_head: usize::MAX,
            len: 0,
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    fn decode(handle: ConnHandle) -> (usize, u32) {
        let raw = handle.as_u64();
        let idx = (raw & 0xffff_ffff) as usize;
        let gen_id = (raw >> 32) as u32;
        (idx, gen_id)
    }

    fn encode(idx: usize, generation: u32) -> ConnHandle {
        ConnHandle((u64::from(generation) << 32) | (idx as u64))
    }

    pub(super) fn insert(&mut self, value: T) -> ConnHandle {
        self.len += 1;
        if self.free_head != usize::MAX {
            let idx = self.free_head;
            let slot = &mut self.slots[idx];
            let SlotEntry::Free { next_free } = slot.entry else {
                unreachable!("free list pointed to non-free slot");
            };
            self.free_head = next_free;
            slot.entry = SlotEntry::Occupied(value);
            return Self::encode(idx, slot.generation);
        }
        let idx = self.slots.len();
        let generation = 1;
        self.slots.push(Slot {
            generation,
            entry: SlotEntry::Occupied(value),
        });
        Self::encode(idx, generation)
    }

    pub(super) fn get(&self, handle: ConnHandle) -> Option<&T> {
        let (idx, gen_id) = Self::decode(handle);
        let slot = self.slots.get(idx)?;
        if slot.generation != gen_id {
            return None;
        }
        match &slot.entry {
            SlotEntry::Occupied(v) => Some(v),
            SlotEntry::Free { .. } | SlotEntry::Taken => None,
        }
    }

    pub(super) fn get_mut(&mut self, handle: ConnHandle) -> Option<&mut T> {
        let (idx, gen_id) = Self::decode(handle);
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != gen_id {
            return None;
        }
        match &mut slot.entry {
            SlotEntry::Occupied(v) => Some(v),
            SlotEntry::Free { .. } | SlotEntry::Taken => None,
        }
    }

    pub(super) fn take_slot(&mut self, handle: ConnHandle) -> Option<T> {
        let (idx, gen_id) = Self::decode(handle);
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != gen_id || !matches!(slot.entry, SlotEntry::Occupied(_)) {
            return None;
        }
        let prev = std::mem::replace(&mut slot.entry, SlotEntry::Taken);
        match prev {
            SlotEntry::Occupied(v) => Some(v),
            _ => unreachable!(),
        }
    }

    pub(super) fn put_slot(&mut self, handle: ConnHandle, value: T) {
        let (idx, gen_id) = Self::decode(handle);
        if let Some(slot) = self.slots.get_mut(idx)
            && slot.generation == gen_id
            && matches!(slot.entry, SlotEntry::Taken)
        {
            slot.entry = SlotEntry::Occupied(value);
        }
    }

    pub(super) fn remove_taken(&mut self, handle: ConnHandle) -> bool {
        let (idx, gen_id) = Self::decode(handle);
        let Some(slot) = self.slots.get_mut(idx) else {
            return false;
        };
        if slot.generation != gen_id || !matches!(slot.entry, SlotEntry::Taken) {
            return false;
        }
        let mut next_gen = slot.generation.wrapping_add(1);
        if next_gen == 0 {
            next_gen = 1;
        }
        slot.generation = next_gen;
        slot.entry = SlotEntry::Free {
            next_free: self.free_head,
        };
        self.free_head = idx;
        self.len = self.len.saturating_sub(1);
        true
    }
}
