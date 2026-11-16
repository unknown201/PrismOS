extern crate alloc;
#[path = "../../../kernel/src/cap/slots.rs"]
mod slots;
use slots::{Error, Slots};

#[test]
fn interpreter_workers_can_retain_many_frame_capabilities() {
    let mut table = Slots::new(65_536, 4096);
    for frame in 1..60_000 {
        assert_eq!(table.insert(0, frame), Ok(frame));
    }
    assert_eq!(table.len(), 59_999);
    assert_eq!(table.get(0), None);
    for frame in (1..60_000).step_by(3) { assert_eq!(table.remove(frame), Ok(frame)); }
    for frame in (1..60_000).step_by(3) { assert_eq!(table.insert(0, frame + 1), Ok(frame)); }
    assert_eq!(table.get(59_998), Some(&59_999));
}

#[test]
fn explicit_slots_preserve_holes_and_cannot_replace_live_caps() {
    let mut table = Slots::new(8, 4096);
    assert_eq!(table.insert(7, 70), Ok(7));
    assert_eq!(table.insert(7, 71), Err(Error::Busy));
    for i in 1..7 { assert_eq!(table.insert(0, i), Ok(i)); }
    assert_eq!(table.insert(0, 9), Err(Error::Full));
    assert_eq!(table.insert(8, 9), Err(Error::Full));
    assert_eq!(table.remove(0), Err(Error::Invalid));
    assert_eq!(table.remove(4), Ok(4));
    assert_eq!(table.remove(4), Err(Error::Invalid));
    assert_eq!(table.insert(4, 40), Ok(4));
    assert_eq!(table.insert(0, 9), Err(Error::Full));
    assert_eq!(table.len(), 7);
    assert_eq!(table.get(7), Some(&70));
}

#[test]
fn removing_a_capability_releases_its_object_once() {
    use std::{cell::Cell, rc::Rc};
    struct Held(Rc<Cell<u32>>);
    impl Drop for Held { fn drop(&mut self) { self.0.set(self.0.get() + 1); } }
    let count = Rc::new(Cell::new(0));
    let mut table = Slots::new(3, 4096);
    table.insert(0, Held(count.clone())).unwrap();
    table.insert(0, Held(count.clone())).unwrap();
    drop(table.remove(1).unwrap());
    assert_eq!(count.get(), 1);
    drop(table);
    assert_eq!(count.get(), 2);
}
