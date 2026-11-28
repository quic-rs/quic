use super::*;

#[test]
fn alloc_release_and_aba_protection() {
    let pool: SlabPool<2, 64> = SlabPool::new();
    assert_eq!(pool.capacity(), 2);
    assert_eq!(pool.available_count(), 2);

    let a = pool.alloc().expect("first alloc succeeds");
    let b = pool.alloc().expect("second alloc succeeds");
    assert_eq!(pool.alloc(), Err(PoolError::Exhausted));
    assert_eq!(pool.allocated_count(), 2);

    pool.release(a).expect("release a succeeds");
    assert_eq!(pool.release(a), Err(PoolError::NotAllocated));
    assert!(!pool.is_valid(a));

    // Re-allocating reuses slot index `a.slot_index()` with bumped generation.
    let a2 = pool.alloc().expect("realloc succeeds");
    assert_eq!(a2.slot_index(), a.slot_index());
    assert_eq!(a2.generation(), a.generation().wrapping_add(1));

    // Old handle `a` must be rejected with StaleGeneration while `a2` is live.
    assert_eq!(
        pool.view(a).expect_err("stale view"),
        PoolError::StaleGeneration
    );
    assert_eq!(pool.release(a), Err(PoolError::StaleGeneration));
    assert!(pool.is_valid(a2));

    pool.release(b).expect("release b succeeds");
    pool.release(a2).expect("release a2 succeeds");
    assert_eq!(pool.allocated_count(), 0);
    assert_eq!(pool.available_count(), 2);
}

#[test]
fn zero_copy_prepend_append_advance_and_truncate() {
    let pool: SlabPool<4, 128> = SlabPool::new();
    let id = pool.alloc_with_headroom(32).expect("alloc with headroom");

    {
        let mut view = pool.view_mut(id).expect("mutable view");
        assert_eq!(view.headroom(), 32);
        assert_eq!(view.tailroom(), 96);
        assert!(view.is_empty());

        view.append(b"payload").expect("append payload");
        view.prepend(b"HDR:").expect("prepend header");
        assert_eq!(view.as_slice(), b"HDR:payload");
        assert_eq!(view.headroom(), 28);

        let tag_slot = view.extend_tail(4).expect("reserve tag space");
        tag_slot.copy_from_slice(b"!TAG");
        assert_eq!(view.as_slice(), b"HDR:payload!TAG");

        view.advance(4).expect("strip header");
        assert_eq!(view.as_slice(), b"payload!TAG");

        view.truncate(7);
        assert_eq!(view.as_slice(), b"payload");
    }

    assert_eq!(
        pool.view(id).expect("immutable view").as_slice(),
        b"payload"
    );
}

#[test]
fn boundary_errors_are_reported() {
    let pool: SlabPool<1, 8> = SlabPool::new();
    assert_eq!(
        pool.alloc_with_headroom(9),
        Err(PoolError::InsufficientHeadroom)
    );
    let id = pool.alloc_with_headroom(2).expect("alloc");
    {
        let mut view = pool.view_mut(id).expect("view");
        assert_eq!(view.prepend(b"abc"), Err(PoolError::InsufficientHeadroom));
        assert_eq!(
            view.append(b"1234567"),
            Err(PoolError::InsufficientCapacity)
        );
        view.append(b"1234").expect("append fits");
        assert_eq!(view.advance(5), Err(PoolError::AdvanceOutOfBounds));
    }

    let bogus = BufId {
        slot: 99,
        generation: 0,
    };
    assert_eq!(
        pool.view(bogus).expect_err("invalid handle"),
        PoolError::InvalidHandle
    );
}

#[test]
fn generation_wraps_cleanly() {
    let pool: SlabPool<1, 16> = SlabPool::new();
    let mut last_gen = 0u16;
    for _ in 0..=u16::MAX {
        let id = pool.alloc().expect("alloc");
        last_gen = id.generation();
        pool.release(id).expect("release");
    }
    assert_eq!(last_gen, u16::MAX);
    let wrapped = pool.alloc().expect("alloc after wrap");
    assert_eq!(wrapped.generation(), 0);
}

#[test]
fn borrow_guards_prevent_aliasing_and_allow_disjoint_mutable_views() {
    let pool: SlabPool<3, 16> = SlabPool::new();
    let a = pool.alloc().expect("alloc a");
    let b = pool.alloc().expect("alloc b");

    // Multiple shared views of slot `a` may coexist; mut/release/range updates are blocked.
    {
        let v1 = pool.view(a).expect("v1");
        let v2 = pool.view(a).expect("v2");
        assert_eq!(v1.as_slice(), v2.as_slice());
        assert_eq!(
            pool.view_mut(a).expect_err("mut while shared"),
            PoolError::SlotBorrowed
        );
        assert_eq!(pool.release(a), Err(PoolError::SlotBorrowed));
        assert_eq!(pool.set_slot_range(a, 0, 2), Err(PoolError::SlotBorrowed));
        // Disjoint slot `b` remains independently mutable.
        let mut vb = pool.view_mut(b).expect("vb while a shared");
        vb.append(b"ok").expect("append b");
    }

    // Exclusive view of `a` blocks shared/exclusive views, release, and `slot_active_ptr` on `a`,
    // while disjoint slot `b` can hold its own exclusive `SlotViewMut` simultaneously.
    {
        let mut va = pool.view_mut(a).expect("va");
        let mut vb = pool.view_mut(b).expect("vb");
        assert_eq!(
            pool.view(a).expect_err("shared while mut"),
            PoolError::SlotBorrowed
        );
        assert_eq!(
            pool.view_mut(a).expect_err("double mut"),
            PoolError::SlotBorrowed
        );
        assert_eq!(pool.release(a), Err(PoolError::SlotBorrowed));
        assert_eq!(pool.slot_active_ptr(a), Err(PoolError::SlotBorrowed));

        va.append(b"slot-a").expect("append a");
        vb.append(b"-b").expect("append b");
        assert_eq!(va.as_slice(), b"slot-a");
        assert_eq!(vb.as_slice(), b"ok-b");
    }

    assert_eq!(&*pool.view(a).expect("final a"), b"slot-a");
    assert_eq!(&*pool.view(b).expect("final b"), b"ok-b");
    pool.release(a).expect("release a");
    pool.release(b).expect("release b");
}

#[test]
fn nonnull_uring_concurrent_kernel_write_survives_shared_pool_and_sibling_view_mut() {
    extern crate alloc;
    use alloc::boxed::Box;

    // Simulates `UringDriver`: heap-pinned `SlabPool` behind `NonNull`, accessed strictly via
    // `&SlabPool` from `bind()` until `Drop` (never forming `&mut SlabPool`).
    let raw = Box::into_raw(Box::new(SlabPool::<4, 16>::new()));
    // SAFETY: `Box::into_raw` returns a valid, aligned, non-null heap pointer.
    let pool = unsafe { NonNull::new_unchecked(raw) };

    // Step 1: `bind()` registers every slot pointer with `IORING_REGISTER_BUFFERS`.
    // SAFETY: `pool` is valid until freed at the end of this test.
    let reg_ptr_0 = unsafe { pool.as_ref() }.slot_ptr(0).expect("reg 0");

    // Step 2: `replenish_rx()` posts slot 0 to the kernel via `slot_ptr`.
    // SAFETY: `pool` is valid and accessed via shared reference only.
    let a = unsafe { pool.as_ref() }.alloc().expect("alloc a");
    // SAFETY: `pool` is valid and accessed via shared reference only.
    let kernel_rx_ptr = unsafe { pool.as_ref() }
        .slot_ptr(usize::from(a.slot_index()))
        .expect("rx 0");

    // Step 3: While slot 0 is in flight in the kernel, CPU code takes `&SlabPool`, allocates
    // sibling slots, holds an active `&mut [u8]` on slot 1, and concurrently the kernel writes
    // into slot 0 via `kernel_rx_ptr`.
    fn cpu_tx_while_kernel_writes_rx<const S: usize, const N: usize>(
        pool_ref: &SlabPool<S, N>,
        kernel_rx_ptr: *mut u8,
    ) -> BufId {
        let b = pool_ref.alloc().expect("alloc b");
        let c = pool_ref.alloc().expect("alloc c");
        {
            let mut view_b = pool_ref.view_mut(b).expect("view b");
            let dst_b = view_b.extend_tail(4).expect("extend b");
            dst_b.copy_from_slice(b"tx-b");

            // Kernel asynchronously completes RX into slot 0 while `pool_ref` AND `dst_b`
            // (exclusive `&mut [u8]` on slot 1) are both actively live on the stack!
            // SAFETY: `kernel_rx_ptr` points to slot 0, completely disjoint from slot 1 (`b`).
            unsafe {
                core::ptr::copy_nonoverlapping(b"rx-0".as_ptr(), kernel_rx_ptr, 4);
            }

            // Continue mutating `dst_b` and releasing sibling `c` after the kernel write.
            dst_b[3] = b'B';
            pool_ref.release(c).expect("release c");
        }
        b
    }

    // SAFETY: `pool` is valid and accessed via shared reference only.
    let b = cpu_tx_while_kernel_writes_rx(unsafe { pool.as_ref() }, kernel_rx_ptr);

    // Step 4: Registered buffer pointer and slot 0 view observe the kernel write intact.
    // SAFETY: Slot 0 is now idle (kernel CQE completed) and `reg_ptr_0` remains valid.
    unsafe {
        assert_eq!(*reg_ptr_0, b'r');
        assert_eq!(*reg_ptr_0.add(3), b'0');
    }
    // SAFETY: `pool` is valid and accessed via shared reference only.
    let pool_ref = unsafe { pool.as_ref() };
    pool_ref.set_slot_range(a, 0, 4).expect("set range a");
    assert_eq!(pool_ref.view(a).expect("view a").as_slice(), b"rx-0");
    assert_eq!(pool_ref.view(b).expect("view b").as_slice(), b"tx-B");
    let (active_ptr, active_len) = pool_ref.slot_active_ptr(b).expect("active ptr b");
    assert_eq!(active_len, 4);
    // SAFETY: `active_ptr` points to 4 initialized bytes in slot `b`.
    unsafe {
        assert_eq!(core::slice::from_raw_parts(active_ptr, active_len), b"tx-B");
    }

    // SAFETY: All references and kernel pointers are dead; reclaim original `Box`.
    unsafe {
        drop(Box::from_raw(pool.as_ptr()));
    }
}

#[test]
fn in_flight_pin_blocks_same_slot_misuse_and_allows_sibling_ops() {
    extern crate alloc;
    use alloc::boxed::Box;

    let raw = Box::into_raw(Box::new(SlabPool::<3, 32>::new()));
    // SAFETY: `Box::into_raw` returns a valid, aligned, non-null heap pointer.
    let pool_ptr = unsafe { NonNull::new_unchecked(raw) };
    // SAFETY: `pool_ptr` remains valid for the lifetime of this test.
    let pool = unsafe { pool_ptr.as_ref() };

    let a = pool.alloc().expect("alloc a");
    let b = pool.alloc().expect("alloc b");
    assert_eq!(pool.in_flight_count(), 0);
    assert!(!pool.is_in_flight(a));
    assert_eq!(pool.unpin_in_flight(a), Err(PoolError::SlotNotInFlight));

    // Active CPU views prevent pinning the slot for kernel I/O.
    {
        let _shared = pool.view(a).expect("shared view");
        assert_eq!(pool.pin_in_flight(a), Err(PoolError::SlotBorrowed));
    }
    {
        let mut excl = pool.view_mut(a).expect("excl view");
        excl.append(b"tx").expect("append");
        assert_eq!(pool.pin_in_flight(a), Err(PoolError::SlotBorrowed));
    }

    // Grab raw kernel pointer before pinning, then pin slot `a` for async I/O.
    let (kernel_ptr, active_len) = pool.slot_active_ptr(a).expect("active ptr");
    assert_eq!(active_len, 2);
    pool.pin_in_flight(a).expect("pin a");
    assert!(pool.is_in_flight(a));
    assert_eq!(pool.in_flight_count(), 1);

    // Every same-slot CPU access or double-pin must fail deterministically with `SlotInFlight`.
    assert_eq!(pool.pin_in_flight(a), Err(PoolError::SlotInFlight));
    assert_eq!(
        pool.view(a).expect_err("view while in flight"),
        PoolError::SlotInFlight
    );
    assert_eq!(
        pool.view_mut(a).expect_err("view_mut while in flight"),
        PoolError::SlotInFlight
    );
    assert_eq!(pool.release(a), Err(PoolError::SlotInFlight));
    assert_eq!(pool.set_slot_range(a, 0, 1), Err(PoolError::SlotInFlight));
    assert_eq!(pool.slot_active_ptr(a), Err(PoolError::SlotInFlight));

    // Sibling slot `b` remains fully usable while kernel reads/writes slot `a`.
    {
        let mut vb = pool.view_mut(b).expect("sibling view_mut");
        vb.append(b"sibling").expect("append b");
        // SAFETY: `kernel_ptr` points to slot `a`, completely disjoint from slot `b`.
        unsafe {
            assert_eq!(core::slice::from_raw_parts(kernel_ptr, 2), b"tx");
            core::ptr::copy_nonoverlapping(b"rx".as_ptr(), kernel_ptr, 2);
        }
        assert_eq!(vb.as_slice(), b"sibling");
    }

    // Unpinning restores full CPU ownership.
    pool.unpin_in_flight(a).expect("unpin a");
    assert!(!pool.is_in_flight(a));
    assert_eq!(pool.in_flight_count(), 0);
    assert_eq!(pool.unpin_in_flight(a), Err(PoolError::SlotNotInFlight));
    assert_eq!(pool.view(a).expect("view after unpin").as_slice(), b"rx");
    pool.release(a).expect("release a");
    pool.release(b).expect("release b");

    // SAFETY: All references and pointers are dead; reclaim original `Box`.
    unsafe {
        drop(Box::from_raw(pool_ptr.as_ptr()));
    }
}
