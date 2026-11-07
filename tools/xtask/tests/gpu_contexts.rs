extern crate alloc;

#[path = "../../../user/gpud/src/address.rs"]
mod address;
#[path = "../../../user/gpud/src/broker.rs"]
#[allow(dead_code)] // the other broker entry points are covered by gpu_buffers.rs
mod broker;
#[path = "../../../user/gpud/src/handles.rs"]
mod handles;

use broker::{Backend, Broker, Error};
use std::collections::{BTreeMap, BTreeSet};

const BASE: u64 = 0x1000_0000;
#[derive(Default)]
struct Memory {
    next: BTreeMap<u32, u64>,
    blocks: BTreeMap<(u32, u64), Vec<u8>>,
}
impl Memory {
    fn bytes(&mut self, space: u32, address: u64, bytes: u64) -> &mut [u8] {
        let ((_, base), data) = self
            .blocks
            .iter_mut()
            .find(|((s, base), data)| {
                *s == space && address >= *base && address + bytes <= *base + data.len() as u64
            })
            .unwrap();
        &mut data[(address - base) as usize..(address - base + bytes) as usize]
    }
}
impl Backend for Memory {
    fn allocate(&mut self, space: u32, bytes: u64) -> Result<u64, Error> {
        let next = self.next.entry(space).or_insert(BASE);
        let address = *next;
        *next += bytes;
        self.blocks
            .insert((space, address), vec![0xcd; bytes as usize]);
        Ok(address)
    }
    fn zero(&mut self, space: u32, address: u64, bytes: u64) -> Result<(), Error> {
        self.bytes(space, address, bytes).fill(0);
        Ok(())
    }
}

#[test]
fn equal_virtual_addresses_are_isolated_and_rebinding_scrubs_only_the_reused_space() {
    let mut b = Broker::default();
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let other = b.bind(16, 101).unwrap();
    let (sa, sb) = (b.space(a).unwrap(), b.space(other).unwrap());
    assert_ne!(sa, sb);
    let ba = b.allocate(a, 4096, &mut m).unwrap();
    let bb = b.allocate(other, 4096, &mut m).unwrap();
    assert_eq!(b.range(a, ba, 0, 4096), Ok(BASE));
    assert_eq!(b.range(other, bb, 0, 4096), Ok(BASE));
    m.bytes(sa, BASE, 4096).fill(0xaa);
    assert!(m.bytes(sb, BASE, 4096).iter().all(|v| *v == 0));
    m.bytes(sb, BASE, 4096).fill(0xbb);
    b.close(a).unwrap();
    assert_eq!(b.space(a), Err(Error::Handle));
    let replacement = b.bind(17, 102).unwrap();
    assert_eq!(b.space(replacement), Ok(sa));
    let bc = b.allocate(replacement, 4096, &mut m).unwrap();
    assert!(m.bytes(sa, BASE, 4096).iter().all(|v| *v == 0));
    assert!(m.bytes(sb, BASE, 4096).iter().all(|v| *v == 0xbb));
    assert_eq!(m.blocks.len(), 2);
    assert_ne!(ba, bc);
    assert_eq!(b.range(replacement, ba, 0, 1), Err(Error::Handle));
    assert_eq!(b.range(other, bc, 0, 1), Err(Error::Handle));
}

#[test]
fn adjacent_extents_from_different_spaces_never_coalesce_or_cross_the_pool_bound() {
    let mut b = Broker::new(8192, 8192);
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let other = b.bind(17, 101).unwrap();
    m.next.insert(b.space(other).unwrap(), BASE + 4096);
    let ba = b.allocate(a, 4096, &mut m).unwrap();
    let bb = b.allocate(other, 4096, &mut m).unwrap();
    b.release(a, ba).unwrap();
    b.release(other, bb).unwrap();
    assert_eq!(b.allocate(a, 8192, &mut m), Err(Error::Quota));
    assert!(b.healthy());
    b.allocate(a, 4096, &mut m).unwrap();
    b.allocate(other, 4096, &mut m).unwrap();
    assert_eq!(m.blocks.len(), 2);
}

#[test]
fn process_death_reuses_only_the_dead_space_and_never_its_context_identity() {
    let mut b = Broker::default();
    let mut contexts = Vec::new();
    let mut spaces = BTreeSet::new();
    for i in 0..64 {
        let context = b.bind(16 + i / 16, 100 + i).unwrap();
        assert!(spaces.insert(b.space(context).unwrap()));
        contexts.push(context);
    }
    let dead = contexts[27];
    let space = b.space(dead).unwrap();
    assert_eq!(b.reap(|process| process != 127), [127]);
    let replacement = b.bind(99, 1000).unwrap();
    assert_ne!(replacement, dead);
    assert_eq!(b.space(replacement), Ok(space));
    for (i, context) in contexts.iter().enumerate() {
        if i != 27 {
            assert_ne!(b.space(*context).unwrap(), space);
        }
    }
}

#[test]
fn channel_identities_have_private_userd_pages_and_unique_rm_handles() {
    let mut all = BTreeSet::from([
        handles::H_CLIENT,
        handles::H_DEVICE,
        handles::H_SUBDEVICE,
        handles::H_VASPACE,
        handles::H_VASPACE + 1,
        handles::H_THREED,
        handles::H_COMPUTE,
        handles::H_CE,
        handles::h_chan(0),
        handles::h_chan(1),
    ]);
    for space in 0..handles::PRIVATE_SPACES {
        let identity = handles::Private::for_space(space).unwrap();
        assert_eq!(identity.chid % 8, 0);
        assert_eq!(identity.chid / 8, space + 1);
        assert!(identity.chid / 8 < 512);
        for handle in [
            identity.vaspace,
            identity.compute,
            identity.copy,
            handles::h_chan(identity.chid),
        ] {
            assert!(all.insert(handle));
        }
    }
    assert!(handles::Private::for_space(64).is_none());
    assert!(handles::Private::for_space(u32::MAX).is_none());
}

#[test]
fn cloned_vram_allocators_share_a_cursor_without_overlapping_allocations() {
    let mut native = address::Vram::new(4096, 10 * 4096).unwrap();
    let mut a = native.clone();
    let mut b = native.clone();
    assert_eq!(a.alloc(1, 4096).unwrap(), 4096);
    assert_eq!(b.alloc(4096, 4096).unwrap(), 8192);
    assert_eq!(native.alloc(4096, 4096).unwrap(), 12288);
    assert_eq!(a.used(), 12288);
    assert_eq!(b.available(), 6 * 4096);
    assert!(a.alloc(u64::MAX, 4096).is_err());
    assert_eq!(native.used(), 12288);
    assert_eq!(address::page_bytes(1).unwrap(), 4096);
    assert_eq!(
        address::dma_address(address::ADDRESS_LIMIT - 1, 1).unwrap(),
        [0x1ffff, u32::MAX]
    );
}
