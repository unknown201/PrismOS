extern crate alloc;
#[path = "../../../user/linuxd/src/file_locks.rs"]
mod file_locks;
use file_locks::{Error, File, Lock, Range, Table};

fn lock(owner: u32, start: u64, end: Option<u64>, write: bool) -> Lock {
    Lock {
        owner,
        range: Range { start, end },
        write,
    }
}

#[test]
fn readers_share_but_writers_conflict_across_processes() {
    let mut t = Table::new();
    let f = File::Store(7);
    t.set(f, lock(1, 0, Some(10), false), false).unwrap();
    t.set(f, lock(2, 0, Some(10), false), false).unwrap();
    assert_eq!(
        t.set(f, lock(3, 5, Some(6), true), false),
        Err(Error::Conflict)
    );
    assert_eq!(
        t.conflict(f, lock(3, 0, None, true)).unwrap().range.start,
        0
    );
    assert!(t.conflict(f, lock(3, 10, Some(11), true)).is_none());
}

#[test]
fn partial_unlock_preserves_both_remaining_ranges_and_eof() {
    let mut t = Table::new();
    let f = File::Store(7);
    t.set(f, lock(1, 0, None, true), false).unwrap();
    t.set(f, lock(1, 10, Some(20), false), true).unwrap();
    assert!(t.conflict(f, lock(2, 10, Some(20), true)).is_none());
    assert!(t.conflict(f, lock(2, 9, Some(10), false)).is_some());
    assert_eq!(
        t.conflict(f, lock(2, 20, None, false)).unwrap().range,
        Range {
            start: 20,
            end: None
        }
    );
}

#[test]
fn changing_own_lock_type_preserves_neighbors() {
    let mut t = Table::new();
    let f = File::Store(7);
    t.set(f, lock(1, 0, Some(30), true), false).unwrap();
    t.set(f, lock(1, 10, Some(20), false), false).unwrap();
    t.set(f, lock(2, 10, Some(20), false), false).unwrap();
    assert!(t.conflict(f, lock(2, 0, Some(10), false)).is_some());
    assert!(t.conflict(f, lock(2, 20, Some(30), false)).is_some());
    assert!(t.conflict(f, lock(3, 10, Some(20), true)).is_some());
}

#[test]
fn inode_identity_and_private_namespaces_do_not_alias() {
    let mut t = Table::new();
    t.set(File::Store(7), lock(1, 0, None, true), false)
        .unwrap();
    for f in [File::Store(8), File::Private(1, 7), File::Shm(7)] {
        assert!(t.conflict(f, lock(2, 0, None, true)).is_none());
    }
}

#[test]
fn closing_any_fd_releases_only_that_processs_locks_on_the_inode() {
    let mut t = Table::new();
    t.set(File::Store(7), lock(1, 0, Some(10), false), false)
        .unwrap();
    t.set(File::Store(7), lock(2, 0, Some(10), false), false)
        .unwrap();
    t.set(File::Store(8), lock(1, 0, None, true), false)
        .unwrap();
    t.close(1, File::Store(7));
    assert!(t.holds(1));
    assert_eq!(
        t.conflict(File::Store(7), lock(3, 0, None, true))
            .unwrap()
            .owner,
        2
    );
    t.exit(1);
    assert!(!t.holds(1));
    assert!(t.holds(2));
}

#[test]
fn signed_lock_ranges_detect_negative_offsets_and_overflow() {
    assert_eq!(
        Range::from_offsets(100, -10, -20).unwrap(),
        Range {
            start: 70,
            end: Some(90)
        }
    );
    assert_eq!(
        Range::from_offsets(0, 10, 0).unwrap(),
        Range {
            start: 10,
            end: None
        }
    );
    assert_eq!(Range::from_offsets(0, -1, 1), Err(Error::Invalid));
    assert_eq!(Range::from_offsets(0, 1, -2), Err(Error::Invalid));
    assert_eq!(Range::from_offsets(u64::MAX, 1, 1), Err(Error::Invalid));
    assert_eq!(
        Range::from_offsets(i64::MAX as u64, 1, 0),
        Err(Error::Invalid)
    );
    assert_eq!(
        Range::from_offsets(0, i64::MAX, 1).unwrap().end,
        Some(1 << 63)
    );
}
