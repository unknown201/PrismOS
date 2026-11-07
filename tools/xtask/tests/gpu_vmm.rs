//! Run the production GPU page-table walker with simulated DMA frames. No card,
//! driver RPC or host physical memory is used by these tests.
extern crate alloc;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

#[derive(Default)]
pub struct Bar {
    writes: RefCell<Vec<(u32, u32)>>,
    stalled: Cell<bool>,
}
impl Bar {
    pub fn wr32(&self, offset: u32, value: u32) {
        self.writes.borrow_mut().push((offset, value));
    }
    pub fn rd32(&self, _: u32) -> u32 {
        if self.stalled.get() { 0x8000_0000 } else { 0 }
    }
}
mod falcon {
    pub fn wait(_: u64, mut ready: impl FnMut() -> bool) -> bool {
        ready()
    }
}

type Words = Rc<RefCell<Box<[u64; 512]>>>;
struct Frames {
    next: u64,
    live: BTreeMap<u64, Words>,
    remaining: Option<usize>,
}
thread_local! {
    static FRAMES: RefCell<Frames> = RefCell::new(Frames {
        next: 1 << 44, live: BTreeMap::new(), remaining: None,
    });
}
mod dma {
    use super::*;
    pub struct Dma {
        pub pa: u64,
        words: Words,
    }
    impl Dma {
        pub fn alloc(bytes: usize) -> Result<Self, String> {
            assert_eq!(bytes, 4096);
            FRAMES.with(|frames| {
                let mut frames = frames.borrow_mut();
                if let Some(remaining) = &mut frames.remaining {
                    if *remaining == 0 {
                        return Err("injected frame allocation failure".into());
                    }
                    *remaining -= 1;
                }
                let pa = frames.next;
                frames.next += 4096;
                let words = Rc::new(RefCell::new(Box::new([0; 512])));
                frames.live.insert(pa, words.clone());
                Ok(Self { pa, words })
            })
        }
        pub fn read_u64(&self, offset: usize) -> u64 {
            self.words.borrow()[offset / 8]
        }
        pub fn write_u64_volatile(&self, offset: usize, value: u64) {
            self.words.borrow_mut()[offset / 8] = value;
        }
    }
    impl Drop for Dma {
        fn drop(&mut self) {
            FRAMES.with(|frames| frames.borrow_mut().live.remove(&self.pa));
        }
    }
}

#[path = "../../../user/gpud/src/address.rs"]
mod address;
#[path = "../../../user/gpud/src/mmu.rs"]
mod mmu;
#[path = "../../../user/gpud/src/residency.rs"]
mod residency;
use mmu::{ADDRESS_LIMIT, RM_RESERVED_SIZE, RM_RESERVED_START, SHARED_WINDOW, Vmm};
const PAGE: u64 = 4096;
const START: u64 = 0x1000_0000;
const RM_END: u64 = RM_RESERVED_START + RM_RESERVED_SIZE;

fn word(physical: u64, index: usize) -> u64 {
    FRAMES.with(|frames| frames.borrow().live[&physical].borrow()[index])
}
fn pte(vmm: &Vmm, va: u64) -> u64 {
    let mut physical = vmm.root_pa();
    for index in [
        ((va >> 47) & 3),
        ((va >> 38) & 511),
        ((va >> 29) & 511),
        (((va >> 21) & 255) * 2 + 1),
    ] {
        let entry = word(physical, index as usize);
        if entry == 0 {
            return 0;
        }
        physical = (entry >> 8) << 12;
    }
    word(physical, ((va >> 12) & 511) as usize)
}

#[test]
fn invalid_reservations_do_not_advance_or_wrap_the_allocator() {
    let mut v = Vmm::new().unwrap();
    for (size, align) in [
        (0, PAGE),
        (1, PAGE),
        (PAGE, 0),
        (PAGE, 24),
        (PAGE, 2048),
        (PAGE, 1 << 63),
        (u64::MAX, PAGE),
        (ADDRESS_LIMIT, PAGE),
    ] {
        assert!(v.alloc_va(size, align).is_err(), "{size:#x}/{align:#x}");
    }
    assert_eq!(v.alloc_va(PAGE, PAGE).unwrap(), START);
    assert_eq!(v.alloc_va(PAGE, 65536).unwrap(), START + 65536);
    assert_eq!(v.alloc_va(PAGE, PAGE).unwrap(), START + 65536 + PAGE);
}

#[test]
fn reservations_skip_both_compute_windows_and_the_firmware_window() {
    assert_eq!(mmu::LOCAL_WINDOW, SHARED_WINDOW + (1 << 24));
    let mut v = Vmm::new().unwrap();
    assert_eq!(v.alloc_va(SHARED_WINDOW - START, PAGE).unwrap(), START);
    assert_eq!(v.alloc_va(PAGE, PAGE).unwrap(), RM_END);
    let mut crossing = Vmm::new().unwrap();
    assert_eq!(
        crossing
            .alloc_va(SHARED_WINDOW - START + PAGE, PAGE)
            .unwrap(),
        RM_END
    );
    let mut aligned = Vmm::new().unwrap();
    assert_eq!(aligned.alloc_va(PAGE, 1 << 32).unwrap(), 1 << 33);
}

#[test]
fn vram_rejects_invalid_regions() {
    for (base, end) in [
        (0, 0),
        (PAGE, 0),
        (1, PAGE),
        (0, PAGE + 1),
        (0, ADDRESS_LIMIT + PAGE),
        (u64::MAX, u64::MAX),
    ] {
        assert!(address::Vram::new(base, end).is_err());
    }
    assert!(address::Vram::new(0, PAGE).is_ok());
}

#[test]
fn vram_allocations_own_whole_pages_and_account_for_alignment() {
    let mut v = address::Vram::new(PAGE, 32 * PAGE).unwrap();
    assert_eq!(v.base, PAGE);
    assert_eq!(v.alloc(1, 1).unwrap(), PAGE);
    assert_eq!(v.used(), PAGE);
    assert_eq!(v.alloc(PAGE + 1, 4 * PAGE).unwrap(), 4 * PAGE);
    assert_eq!(v.used(), 5 * PAGE);
    assert_eq!(v.available(), 26 * PAGE);
    assert_eq!(v.alloc(PAGE, PAGE).unwrap(), 6 * PAGE);
}

#[test]
fn invalid_or_exhausted_vram_allocations_do_not_consume_memory() {
    let mut v = address::Vram::new(PAGE, 4 * PAGE).unwrap();
    for (bytes, align) in [
        (0, PAGE),
        (1, 0),
        (1, 24),
        (u64::MAX, PAGE),
        (4 * PAGE, PAGE),
        (PAGE, 8 * PAGE),
    ] {
        assert!(v.alloc(bytes, align).is_err());
        assert_eq!(v.used(), 0);
        assert_eq!(v.available(), 3 * PAGE);
    }
    assert_eq!(v.alloc(3 * PAGE, PAGE).unwrap(), PAGE);
    assert!(v.alloc(1, PAGE).is_err());
    assert_eq!(v.available(), 0);
}

#[test]
fn physical_address_limit_and_rounding_never_wrap() {
    let mut v = address::Vram::new(ADDRESS_LIMIT - PAGE, ADDRESS_LIMIT).unwrap();
    assert!(v.alloc(PAGE + 1, PAGE).is_err());
    assert_eq!(v.alloc(PAGE, PAGE).unwrap(), ADDRESS_LIMIT - PAGE);
    assert!(v.alloc(PAGE, PAGE).is_err());
    assert!(address::align_up(u64::MAX, PAGE).is_err());
    assert!(address::page_bytes(u64::MAX).is_err());
    assert_eq!(address::page_bytes(PAGE).unwrap(), PAGE);
}

#[test]
fn copy_addresses_preserve_all_49_bits_and_reject_overflowing_ranges() {
    let high = (1 << 48) | (1 << 40) | 0x1234_5678;
    assert_eq!(
        address::dma_address(high, PAGE).unwrap(),
        [0x10100, 0x1234_5678]
    );
    assert_eq!(
        address::dma_address(ADDRESS_LIMIT - 1, 1).unwrap(),
        [0x1ffff, u32::MAX]
    );
    assert!(address::dma_address(ADDRESS_LIMIT - 1, 2).is_err());
    assert!(address::dma_address(ADDRESS_LIMIT, 0).is_err());
    assert!(address::dma_address(u64::MAX, 1).is_err());
    assert!(address::dma_address(1, u64::MAX).is_err());
}

#[test]
fn address_space_exhaustion_never_aliases_low_addresses() {
    let mut v = Vmm::new().unwrap();
    v.alloc_va(SHARED_WINDOW - START, PAGE).unwrap();
    assert_eq!(
        v.alloc_va(ADDRESS_LIMIT - RM_END - PAGE, PAGE).unwrap(),
        RM_END
    );
    let last = v.alloc_va(PAGE, PAGE).unwrap();
    assert_eq!(last, ADDRESS_LIMIT - PAGE);
    v.map(last, 0x9000, PAGE, true, false, false).unwrap();
    assert_eq!(pte(&v, last), (0x9000 >> 4) | 1);
    assert!(v.alloc_va(PAGE, PAGE).is_err());
    assert!(
        v.map(ADDRESS_LIMIT, 0xa000, PAGE, true, false, false)
            .is_err()
    );
    assert_eq!(pte(&v, last), (0x9000 >> 4) | 1);
}

#[test]
fn mappings_require_a_reservation_in_the_same_address_space() {
    let mut a = Vmm::new().unwrap();
    let mut b = Vmm::new().unwrap();
    let va = a.alloc_va(PAGE, PAGE).unwrap();
    assert!(b.map(va, 0x2000, PAGE, true, false, false).is_err());
    assert_eq!(b.tables(), 1);
    assert_eq!(b.alloc_va(PAGE, PAGE).unwrap(), va);
    a.map(va, 0x2000, PAGE, true, false, false).unwrap();
    b.map(va, 0x3000, PAGE, true, false, false).unwrap();
    assert_ne!(a.root_pa(), b.root_pa());
    assert_ne!(pte(&a, va), pte(&b, va));
    a.alloc_va(PAGE, PAGE).unwrap();
    assert!(a.map(va, 0x4000, 2 * PAGE, true, false, false).is_err());
}

#[test]
fn invalid_mapping_ranges_leave_page_tables_unchanged() {
    let mut v = Vmm::new().unwrap();
    let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
    for (address, pa, len) in [
        (va, 0, 0),
        (va + 1, 0, PAGE),
        (va, 1, PAGE),
        (va, 0, PAGE + 1),
        (va, ADDRESS_LIMIT, PAGE),
        (va, ADDRESS_LIMIT - PAGE, 2 * PAGE),
        (va, u64::MAX - PAGE + 1, 2 * PAGE),
        (u64::MAX - PAGE + 1, 0, 2 * PAGE),
    ] {
        assert!(v.map(address, pa, len, false, false, false).is_err());
        assert_eq!(v.tables(), 1);
    }
    v.map(va, 0, PAGE, true, false, false).unwrap();
    assert_eq!(pte(&v, va), 1); // Physical page zero is valid; VA zero is unreserved.
}

#[test]
fn overlap_at_the_end_does_not_publish_earlier_pages() {
    let mut v = Vmm::new().unwrap();
    let va = v.alloc_va(3 * PAGE, PAGE).unwrap();
    v.map(va + 2 * PAGE, 0x9000, PAGE, true, true, true)
        .unwrap();
    let original = pte(&v, va + 2 * PAGE);
    assert_eq!(original, (0x9000 >> 4) | 1 | (1 << 5) | (1 << 6));
    assert!(v.map(va, 0x10000, 3 * PAGE, true, false, false).is_err());
    assert_eq!(pte(&v, va), 0);
    assert_eq!(pte(&v, va + PAGE), 0);
    assert_eq!(pte(&v, va + 2 * PAGE), original);

    // A collision in a later leaf table must also leave the first leaf empty.
    let mut crossing = Vmm::new().unwrap();
    crossing.alloc_va(0x20_0000 - PAGE, PAGE).unwrap();
    let va = crossing.alloc_va(2 * PAGE, PAGE).unwrap();
    crossing
        .map(va + PAGE, 0x9000, PAGE, true, false, false)
        .unwrap();
    assert!(
        crossing
            .map(va, 0x10000, 2 * PAGE, true, false, false)
            .is_err()
    );
    assert_eq!(pte(&crossing, va), 0);
    assert_eq!(pte(&crossing, va + PAGE), (0x9000 >> 4) | 1);
}

#[test]
fn table_allocation_failure_does_not_publish_a_partial_mapping() {
    let mut v = Vmm::new().unwrap();
    v.alloc_va(0x20_0000 - PAGE, PAGE).unwrap();
    let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
    FRAMES.with(|frames| frames.borrow_mut().remaining = Some(4));
    assert!(v.map(va, 0x10000, 2 * PAGE, true, false, false).is_err());
    assert_eq!(pte(&v, va), 0);
    assert_eq!(pte(&v, va + PAGE), 0);
    FRAMES.with(|frames| frames.borrow_mut().remaining = None);
    v.map(va, 0x10000, 2 * PAGE, true, false, false).unwrap();
    assert_eq!(pte(&v, va + PAGE), (0x11000 >> 4) | 1);
}

#[test]
fn mappings_cross_every_directory_boundary_without_aliasing() {
    for boundary in [0x1020_0000, 0x2000_0000, 1 << 38, 1 << 47] {
        let mut v = Vmm::new().unwrap();
        let target = boundary - PAGE;
        if target < SHARED_WINDOW {
            v.alloc_va(target - START, PAGE).unwrap();
        } else {
            v.alloc_va(SHARED_WINDOW - START, PAGE).unwrap();
            v.alloc_va(target - RM_END, PAGE).unwrap();
        }
        let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
        assert_eq!(va, target);
        v.map(va, 0x8000, 2 * PAGE, false, true, true).unwrap();
        let flags = 1 | (2 << 1) | (1 << 3) | (1 << 5) | (1 << 6);
        assert_eq!(pte(&v, va), (0x8000 >> 4) | flags);
        assert_eq!(pte(&v, va + PAGE), (0x9000 >> 4) | flags);
        assert_eq!(pte(&v, va - PAGE), 0);
        assert_eq!(pte(&v, va + 2 * PAGE), 0);
    }
}

#[test]
fn firmware_directory_entries_cannot_be_overwritten_by_regular_mappings() {
    let mut v = Vmm::new().unwrap();
    let levels = v.rm_levels().unwrap();
    assert_eq!(levels[0], (v.root_pa(), 32, 47));
    assert_eq!(levels[1].1, 4096);
    assert_eq!(levels[1].2, 38);
    assert_eq!(levels[2].1, 4096);
    assert_eq!(levels[2].2, 29);
    let index = (RM_RESERVED_START >> 29) as usize;
    FRAMES.with(|frames| frames.borrow().live[&levels[2].0].borrow_mut()[index] = 0xdead_beef);
    assert!(
        v.map(RM_RESERVED_START, 0x1000, PAGE, true, false, true)
            .is_err()
    );
    let va = v.alloc_va(PAGE, PAGE).unwrap();
    v.map(va, 0x1000, PAGE, true, false, false).unwrap();
    assert_eq!(word(levels[2].0, index), 0xdead_beef);
}

#[test]
fn flush_targets_the_full_root_address_and_reports_timeout() {
    let mut v = Vmm::new().unwrap();
    let bar = Bar::default();
    v.flush(&bar).unwrap();
    assert_eq!(
        *bar.writes.borrow(),
        [
            (0xb8_30a0, ((v.root_pa() >> 8) as u32) | 2),
            (0xb8_30a4, (v.root_pa() >> 40) as u32),
            (0xb8_30b0, 0x8000_0001),
        ]
    );
    bar.stalled.set(true);
    assert!(v.flush(&bar).is_err());
    assert!(!v.healthy());
    bar.stalled.set(false);
    let writes = bar.writes.borrow().len();
    assert!(v.flush(&bar).is_err());
    assert!(v.alloc_va(PAGE, PAGE).is_err());
    assert!(v.rm_levels().is_err());
    assert_eq!(bar.writes.borrow().len(), writes);
}

#[test]
fn revocation_preserves_neighbors_and_never_reuses_stale_addresses() {
    for boundary in [0x1020_0000, 0x2000_0000, 1 << 38, 1 << 47] {
        let mut v = Vmm::new().unwrap();
        let target = boundary - PAGE;
        if target < SHARED_WINDOW {
            v.alloc_va(target - START, PAGE).unwrap();
        } else {
            v.alloc_va(SHARED_WINDOW - START, PAGE).unwrap();
            v.alloc_va(target - RM_END, PAGE).unwrap();
        }
        let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
        let neighbor = v.alloc_va(PAGE, PAGE).unwrap();
        v.map(va, 0x8000, 2 * PAGE, false, false, false).unwrap();
        v.map(neighbor, 0xa000, PAGE, true, true, true).unwrap();
        let original = pte(&v, neighbor);
        let tables = v.tables();
        let bar = Bar::default();
        v.revoke(va, 2 * PAGE, &bar).unwrap();
        assert_eq!(pte(&v, va), 0);
        assert_eq!(pte(&v, va + PAGE), 0);
        assert_eq!(pte(&v, neighbor), original);
        assert!(v.tables() <= tables);
        assert_eq!(bar.writes.borrow().len(), 3);
        assert!(v.map(va, 0xc000, 2 * PAGE, true, false, false).is_err());
        assert!(v.revoke(va, 2 * PAGE, &bar).is_err());
        assert_eq!(v.alloc_va(PAGE, PAGE).unwrap(), neighbor + PAGE);
    }
}

#[test]
fn partial_foreign_and_invalid_revocations_do_not_modify_tables() {
    let mut v = Vmm::new().unwrap();
    let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
    v.map(va, 0x8000, 2 * PAGE, false, false, false).unwrap();
    let original = [pte(&v, va), pte(&v, va + PAGE)];
    let tables = v.tables();
    let bar = Bar::default();
    for (start, len) in [
        (va, PAGE),
        (va + PAGE, PAGE),
        (va, 3 * PAGE),
        (va, 0),
        (va + 1, 2 * PAGE),
        (RM_RESERVED_START, PAGE),
        (u64::MAX - PAGE + 1, 2 * PAGE),
    ] {
        assert!(v.revoke(start, len, &bar).is_err());
        assert_eq!([pte(&v, va), pte(&v, va + PAGE)], original);
        assert_eq!(v.tables(), tables);
        assert!(bar.writes.borrow().is_empty());
        assert!(v.healthy());
    }
}

#[test]
fn revocation_checks_all_pages_before_clearing_any() {
    let mut v = Vmm::new().unwrap();
    v.alloc_va(0x20_0000 - PAGE, PAGE).unwrap();
    let va = v.alloc_va(2 * PAGE, PAGE).unwrap();
    v.map(va, 0x8000, PAGE, false, false, false).unwrap();
    let original = pte(&v, va);
    let tables = v.tables();
    let bar = Bar::default();
    // The second leaf table has not even been allocated.
    assert!(v.revoke(va, 2 * PAGE, &bar).is_err());
    assert_eq!(v.tables(), tables);
    assert_eq!(pte(&v, va), original);
    assert!(bar.writes.borrow().is_empty());
    // A present leaf with a missing final PTE must behave the same way.
    v.map(va + PAGE, 0x9000, PAGE, false, false, false).unwrap();
    let other = v.alloc_va(PAGE, PAGE).unwrap();
    assert!(v.revoke(other, PAGE, &bar).is_err());
    assert_eq!(pte(&v, va), original);
    v.revoke(va, 2 * PAGE, &bar).unwrap();
}

fn live(physical: u64) -> bool {
    FRAMES.with(|f| f.borrow().live.contains_key(&physical))
}

#[test]
fn resident_frame_is_released_only_after_client_drop_and_completed_invalidation() {
    let mut v = Vmm::new().unwrap();
    let mut resident = residency::Residency::default();
    let frame = Rc::new(dma::Dma::alloc(PAGE as usize).unwrap());
    let physical = frame.pa;
    let va = v.alloc_va(PAGE, PAGE).unwrap();
    v.map(va, physical, PAGE, false, false, false).unwrap();
    resident.hold(frame.clone(), va, PAGE);
    assert_eq!(
        resident
            .collect(|_, _| panic!("live client was collected"))
            .unwrap(),
        0
    );
    drop(frame);
    let bar = Bar::default();
    assert_eq!(
        resident
            .collect(|address, bytes| {
                assert!(live(physical));
                v.revoke(address, bytes, &bar)?;
                assert!(live(physical), "frame freed before revocation returned");
                Ok(())
            })
            .unwrap(),
        1
    );
    assert!(!live(physical));
    assert_eq!(pte(&v, va), 0);
    assert!(resident.healthy());
}

#[test]
fn failed_invalidation_pins_frames_and_permanently_stops_mapping_and_collection() {
    let mut v = Vmm::new().unwrap();
    let mut resident = residency::Residency::default();
    let frame = Rc::new(dma::Dma::alloc(PAGE as usize).unwrap());
    let physical = frame.pa;
    let weak = Rc::downgrade(&frame);
    let va = v.alloc_va(PAGE, PAGE).unwrap();
    v.map(va, physical, PAGE, false, false, false).unwrap();
    resident.hold(frame, va, PAGE);
    let bar = Bar::default();
    bar.stalled.set(true);
    assert!(
        resident
            .collect(|address, bytes| v.revoke(address, bytes, &bar))
            .is_err()
    );
    assert!(live(physical));
    assert_eq!(pte(&v, va), 0); // Clearing CPU PTEs alone does not prove device revocation.
    assert!(!v.healthy() && !resident.healthy());
    assert!(v.alloc_va(PAGE, PAGE).is_err());
    assert!(v.map(va, 0x1000, PAGE, false, false, false).is_err());
    assert!(v.revoke(va, PAGE, &bar).is_err());
    assert!(
        resident
            .collect(|_, _| panic!("retried after uncertain DMA"))
            .is_err()
    );
    drop(resident);
    assert!(
        weak.upgrade().is_some(),
        "scope exit freed uncertain DMA memory"
    );
    assert!(live(physical));
}

#[test]
fn explicit_channel_failure_prevents_all_frame_retirement() {
    let mut resident = residency::Residency::default();
    let frame = Rc::new(dma::Dma::alloc(PAGE as usize).unwrap());
    let weak = Rc::downgrade(&frame);
    resident.hold(frame, START, PAGE);
    resident.poison();
    assert!(!resident.healthy());
    assert!(
        resident
            .collect(|_, _| panic!("retired after a channel timeout"))
            .is_err()
    );
    drop(resident);
    assert!(weak.upgrade().is_some());
}

#[test]
fn dropping_residency_without_revocation_does_not_free_mapped_memory() {
    let mut resident = residency::Residency::default();
    let frame = Rc::new(dma::Dma::alloc(PAGE as usize).unwrap());
    let weak = Rc::downgrade(&frame);
    resident.hold(frame, START, PAGE);
    drop(resident);
    assert!(weak.upgrade().is_some());
}

#[test]
fn collection_releases_completed_frames_but_preserves_the_failed_and_pending_frames() {
    let mut resident = residency::Residency::default();
    let mut frames = Vec::new();
    for i in 0..4 {
        let frame = Rc::new(dma::Dma::alloc(PAGE as usize).unwrap());
        frames.push(Rc::downgrade(&frame));
        resident.hold(frame, START + i * PAGE, PAGE);
    }
    let mut calls = 0;
    assert!(
        resident
            .collect(|_, _| {
                calls += 1;
                if calls == 2 {
                    Err("device error".into())
                } else {
                    Ok(())
                }
            })
            .is_err()
    );
    assert_eq!(calls, 2);
    assert_eq!(frames.iter().filter(|f| f.upgrade().is_none()).count(), 1);
    assert!(!resident.healthy());
    drop(resident);
    assert_eq!(frames.iter().filter(|f| f.upgrade().is_some()).count(), 3);
}

#[test]
fn repeated_mapping_revocation_reclaims_private_table_frames() {
    let mut v = Vmm::new().unwrap();
    let bar = Bar::default();
    let root = v.root_pa();
    for _ in 0..100 {
        let va = v.alloc_va(PAGE, 1 << 21).unwrap();
        v.map(va, 0x8000, PAGE, false, false, false).unwrap();
        assert_eq!(v.tables(), 5);
        v.revoke(va, PAGE, &bar).unwrap();
        assert_eq!(v.tables(), 1);
        assert_eq!(v.root_pa(), root);
        assert_eq!(pte(&v, va), 0);
    }
}

#[test]
fn revocation_keeps_firmware_directory_backing_even_when_empty() {
    let mut v = Vmm::new().unwrap();
    let levels = v.rm_levels().unwrap();
    let va = v.alloc_va(PAGE, PAGE).unwrap();
    v.map(va, 0x8000, PAGE, false, false, false).unwrap();
    v.revoke(va, PAGE, &Bar::default()).unwrap();
    assert_eq!(v.tables(), 3);
    assert_eq!(v.rm_levels().unwrap(), levels);
    for (physical, _, _) in levels {
        assert!(live(physical));
    }
}

#[test]
fn tlb_failure_retains_unlinked_table_backing_as_well_as_data() {
    let mut v = Vmm::new().unwrap();
    let va = v.alloc_va(PAGE, PAGE).unwrap();
    v.map(va, 0x8000, PAGE, false, false, false).unwrap();
    let tables = v.tables();
    let before = FRAMES.with(|f| f.borrow().live.keys().copied().collect::<Vec<_>>());
    let bar = Bar::default();
    bar.stalled.set(true);
    assert!(v.revoke(va, PAGE, &bar).is_err());
    assert!(!v.healthy());
    assert_eq!(v.tables(), tables);
    for physical in before {
        assert!(live(physical));
    }
}
