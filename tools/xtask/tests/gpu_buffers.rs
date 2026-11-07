extern crate alloc;

#[path = "../../../user/gpud/src/broker.rs"]
mod broker;

use broker::{Backend, Broker, Error};

#[derive(Default)]
struct Memory {
    blocks: Vec<(u64, Vec<u8>)>,
    allocate_error: Option<Error>,
    fail_scrub: bool,
}
impl Memory {
    fn bytes(&mut self, address: u64, len: u64) -> &mut [u8] {
        let (base, data) = self
            .blocks
            .iter_mut()
            .find(|(base, data)| address >= *base && address + len <= *base + data.len() as u64)
            .unwrap();
        &mut data[(address - *base) as usize..(address - *base + len) as usize]
    }
}
impl Backend for Memory {
    fn allocate(&mut self, _space: u32, bytes: u64) -> Result<u64, Error> {
        if let Some(error) = self.allocate_error {
            return Err(error);
        }
        let address = self
            .blocks
            .last()
            .map(|(base, data)| base + data.len() as u64)
            .unwrap_or(0x10000);
        self.blocks.push((address, vec![0xcd; bytes as usize]));
        Ok(address)
    }
    fn zero(&mut self, _space: u32, address: u64, bytes: u64) -> Result<(), Error> {
        if self.fail_scrub {
            return Err(Error::Fault);
        }
        self.bytes(address, bytes).fill(0);
        Ok(())
    }
}

#[test]
fn distinct_contexts_cannot_use_or_release_each_others_handles() {
    let mut b = Broker::default();
    assert_eq!(b.limits(), (256 << 20, 512 << 20));
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let other = b.bind(16, 101).unwrap();
    let buffer = b.allocate(a, 5, &mut m).unwrap();
    assert_eq!(b.owner(a), Ok(16));
    assert_eq!(b.range(other, buffer, 0, 1), Err(Error::Handle));
    assert_eq!(b.release(other, buffer), Err(Error::Handle));
    assert!(b.range(a, buffer, 0, 5).is_ok());
    assert_eq!(Error::Access.errno(), 13);
    assert!(!Error::Access.text().is_empty());
}

#[test]
fn ranges_do_not_expose_padding_or_wrap() {
    let mut b = Broker::default();
    let mut m = Memory::default();
    let c = b.bind(16, 100).unwrap();
    assert_eq!(b.allocate(c, 0, &mut m), Err(Error::Invalid));
    assert_eq!(b.allocate(c, u64::MAX, &mut m), Err(Error::Invalid));
    let buffer = b.allocate(c, 7, &mut m).unwrap();
    assert!(b.range(c, buffer, 6, 1).is_ok());
    assert!(b.range(c, buffer, 7, 0).is_ok());
    assert_eq!(b.range(c, buffer, 7, 1), Err(Error::Invalid));
    assert_eq!(b.range(c, buffer, u64::MAX, 1), Err(Error::Invalid));
}

#[test]
fn quotas_aggregate_by_principal_across_contexts() {
    let mut b = Broker::new(8192, 12288);
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let same_owner = b.bind(16, 101).unwrap();
    let other = b.bind(17, 102).unwrap();
    let buffer = b.allocate(a, 8192, &mut m).unwrap();
    assert_eq!(b.allocate(same_owner, 1, &mut m), Err(Error::Quota));
    b.allocate(other, 4096, &mut m).unwrap();
    assert_eq!(b.allocate(other, 1, &mut m), Err(Error::Quota));
    b.release(a, buffer).unwrap();
    // A free VA extent belongs to its hardware address space, even for one owner.
    assert_eq!(b.allocate(same_owner, 4096, &mut m), Err(Error::Quota));
    assert!(b.healthy());
    b.allocate(a, 4096, &mut m).unwrap();
    assert_eq!(m.blocks.len(), 2);
}

#[test]
fn recycled_memory_is_scrubbed_and_stale_handles_stay_invalid() {
    let mut b = Broker::new(8192, 8192);
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let first = b.allocate(a, 4096, &mut m).unwrap();
    let address = b.range(a, first, 0, 4096).unwrap();
    assert!(m.bytes(address, 4096).iter().all(|v| *v == 0));
    m.bytes(address, 4096).fill(0xff);
    b.close(a).unwrap();
    let c = b.bind(17, 101).unwrap();
    let next = b.allocate(c, 4096, &mut m).unwrap();
    assert_ne!(first, next);
    assert_eq!(b.range(c, next, 0, 4096), Ok(address));
    assert!(m.bytes(address, 4096).iter().all(|v| *v == 0));
    assert_eq!(b.range(c, first, 0, 1), Err(Error::Handle));
    assert_eq!(b.range(a, first, 0, 1), Err(Error::Handle));
    assert_eq!(m.blocks.len(), 1);
}

#[test]
fn free_extents_split_and_coalesce_without_growing_the_pool() {
    let mut b = Broker::new(12288, 12288);
    let mut m = Memory::default();
    let c = b.bind(16, 100).unwrap();
    let large = b.allocate(c, 12288, &mut m).unwrap();
    b.release(c, large).unwrap();
    let a = b.allocate(c, 4096, &mut m).unwrap();
    let middle = b.allocate(c, 4096, &mut m).unwrap();
    let last = b.allocate(c, 4096, &mut m).unwrap();
    b.release(c, middle).unwrap();
    b.release(c, a).unwrap();
    b.release(c, last).unwrap();
    b.allocate(c, 12288, &mut m).unwrap();
    assert_eq!(m.blocks.len(), 1);
}

#[test]
fn process_death_reclaims_contexts_and_owner_charges_once() {
    let mut b = Broker::default();
    let mut m = Memory::default();
    let a = b.bind(16, 100).unwrap();
    let live = b.bind(17, 101).unwrap();
    b.allocate(a, 4096, &mut m).unwrap();
    b.allocate(live, 4096, &mut m).unwrap();
    assert_eq!(b.reap(|process| process == 101), vec![100]);
    assert_eq!(b.usage(16), 0);
    assert_eq!(b.usage(17), 4096);
    assert!(b.reap(|process| process == 101).is_empty());
    assert_eq!(b.close(a), Err(Error::Handle));
}

#[test]
fn hardware_faults_quarantine_the_broker_instead_of_reusing_memory() {
    let mut b = Broker::default();
    let mut m = Memory::default();
    let c = b.bind(16, 100).unwrap();
    let buffer = b.allocate(c, 4096, &mut m).unwrap();
    m.fail_scrub = true;
    assert_eq!(b.allocate(c, 4096, &mut m), Err(Error::Fault));
    assert!(!b.healthy());
    assert_eq!(b.range(c, buffer, 0, 1), Err(Error::Fault));
    b.release(c, buffer).unwrap();
    assert_eq!(b.usage(16), 0);
    assert_eq!(b.allocate(c, 4096, &mut m), Err(Error::Fault));
}

#[test]
fn no_device_and_quota_errors_do_not_poison_the_driver() {
    let mut b = Broker::default();
    let c = b.bind(16, 100).unwrap();
    let mut m = Memory::default();
    for error in [Error::NoDevice, Error::Quota] {
        m.allocate_error = Some(error);
        assert_eq!(b.allocate(c, 4096, &mut m), Err(error));
        assert!(b.healthy());
    }
    m.allocate_error = Some(Error::Fault);
    assert_eq!(b.allocate(c, 4096, &mut m), Err(Error::Fault));
    assert!(!b.healthy());
}

#[test]
fn context_limits_are_bounded() {
    let mut b = Broker::default();
    for i in 0..16 {
        b.bind(16, i).unwrap();
    }
    assert_eq!(b.bind(16, 100), Err(Error::Full));
    for owner in 17..20 {
        for i in 0..16 {
            b.bind(owner, i).unwrap();
        }
    }
    assert_eq!(b.bind(20, 200), Err(Error::Full));
}
