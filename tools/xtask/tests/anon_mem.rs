extern crate alloc;
#[path = "../../../kernel/src/mm/radix.rs"]
mod radix;
#[path = "../../../kernel/src/mm/share.rs"]
mod share;

use radix::{MAX_PAGES, PageTree};
use share::{ShareCounts, ShareError};

#[test]
fn sparse_pages_across_every_level() {
    let mut t = PageTree::new();
    let idx = [0u64, 1, 1023, 1024, (1 << 20) - 1, 1 << 20, 123_456_789, MAX_PAGES - 1];
    for (n, &i) in idx.iter().enumerate() {
        assert_eq!(t.set(i, n as u32 + 7), Some(0));
    }
    assert_eq!(t.present(), idx.len() as u64);
    for (n, &i) in idx.iter().enumerate() {
        assert_eq!(t.get(i), n as u32 + 7);
    }
    assert_eq!(t.get(2), 0);
    assert_eq!(t.get(MAX_PAGES), 0);
    assert_eq!(t.set(MAX_PAGES, 1), None);
    assert_eq!(t.set(5, 0), None, "0 is the empty entry");
    let mut seen = Vec::new();
    t.for_each(|i, e| seen.push((i, e)));
    assert_eq!(seen.iter().map(|s| s.0).collect::<Vec<_>>(), idx.to_vec(), "index order");
}

#[test]
fn replace_take_and_drain() {
    let mut t = PageTree::new();
    assert_eq!(t.set(42, 1), Some(0));
    assert_eq!(t.set(42, 2), Some(1));
    assert_eq!(t.present(), 1, "a replaced entry is not counted twice");
    assert_eq!(t.take(42), 2);
    assert_eq!(t.take(42), 0);
    assert_eq!(t.take(43), 0);
    assert_eq!(t.present(), 0);
    for i in 0..5000 {
        t.set(i * 7, i as u32 + 1);
    }
    for i in (0..5000).step_by(2) {
        assert_eq!(t.take(i * 7), i as u32 + 1);
    }
    assert_eq!(t.present(), 2500);
    let mut sum = 0u64;
    t.drain(|_, e| sum += e as u64);
    assert_eq!(sum, (1..=5000u64).filter(|v| v % 2 == 0).sum());
    assert_eq!(t.present(), 0);
    assert_eq!(t.get(7), 0);
    // Usable again after a drain.
    assert_eq!(t.set(7, 9), Some(0));
}

#[test]
fn share_counts_go_up_and_down_and_refuse_errors() {
    let c = ShareCounts::new(16);
    assert_eq!(c.get(3), 0);
    assert_eq!(c.inc(3), Ok(1));
    assert_eq!(c.inc(3), Ok(2));
    assert_eq!(c.dec(3), Ok(1));
    assert_eq!(c.dec(3), Ok(0));
    assert_eq!(c.dec(3), Err(ShareError::Underflow), "a page freed twice is caught");
    assert_eq!(c.get(3), 0);
    assert_eq!(c.inc(16), Err(ShareError::OutOfRange));
    assert_eq!(c.get(16), 0);
    for _ in 0..u16::MAX {
        c.inc(5).unwrap();
    }
    assert_eq!(c.inc(5), Err(ShareError::Saturated));
    assert_eq!(c.get(5), u16::MAX);
}

#[test]
fn share_counts_from_many_threads() {
    let c = std::sync::Arc::new(ShareCounts::new(4));
    let hs: Vec<_> = (0..8).map(|_| {
        let c = c.clone();
        std::thread::spawn(move || {
            for _ in 0..1000 {
                c.inc(1).unwrap();
            }
            for _ in 0..500 {
                c.dec(1).unwrap();
            }
        })
    }).collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(c.get(1), 4000);
}

#[test]
fn ranges_skip_absent_tables_and_take_only_their_part() {
    let mut t = PageTree::new();
    let idx = [3u64, 1023, 1024, 5000, 1 << 20, (1 << 20) + 1, MAX_PAGES - 1];
    for &i in &idx {
        t.set(i, i as u32 + 1);
    }
    let mut seen = Vec::new();
    t.for_each_in(1000, (1 << 20) + 1, |i, e| seen.push((i, e)));
    assert_eq!(seen, vec![(1023, 1024), (1024, 1025), (5000, 5001), (1 << 20, (1 << 20) + 1)]);
    seen.clear();
    t.for_each_in(0, MAX_PAGES + 5, |i, _| seen.push((i, 0)));
    assert_eq!(seen.len(), idx.len());
    seen.clear();
    t.for_each_in(4, 1023, |i, _| seen.push((i, 0)));
    assert!(seen.is_empty());
    let mut taken = Vec::new();
    t.take_in(1024, 1 << 21, |i, e| taken.push((i, e)));
    assert_eq!(taken.iter().map(|x| x.0).collect::<Vec<_>>(), vec![1024, 5000, 1 << 20, (1 << 20) + 1]);
    assert_eq!(t.present(), 3);
    assert_eq!(t.get(1023), 1024);
    assert_eq!(t.get(MAX_PAGES - 1), MAX_PAGES as u32);
}
