//! fsync's guarantee (casd's FSYNC on a node or 0 calls `Pool::durable`): data written and
//! then made durable is there after a crash and remount, with no commit in between; data
//! written without it is not (the control: without the durability point the same crash
//! loses it, so this test catches an fsync that stops reaching casd).
use prism_casfs::dev::MemDev;
use prism_casfs::layout::ChunkProfile;
use prism_casfs::pool::OpenFlags;
use prism_casfs::{FormatOptions, Pool};

const SECRET: &[u8] = b"a long host-supplied pool secret";

fn pool(m: &MemDev, d: &MemDev) -> Pool {
    let opts = FormatOptions {
        pool_id: [9; 16],
        profile: ChunkProfile::from_avg(64 << 10).unwrap(),
        seg_blocks: 1024,
        time: 1000,
        encrypt: Some((SECRET.to_vec(), [3; 28])),
    };
    let mut p = Pool::format(Box::new(m.clone()), Box::new(d.clone()), opts).unwrap();
    // No commit by the policy: only what durable() makes durable survives the crash.
    p.policy.dirty_bytes = u64::MAX;
    p
}

fn read(p: &mut Pool, path: &str) -> Option<Vec<u8>> {
    let id = match p.resolve(path) {
        Ok(prism_casfs::pool::Entry::Node(id)) => id,
        _ => return None,
    };
    let h = p.open(id, OpenFlags::default()).ok()?;
    let size = p.stat(id).ok()?.size as usize;
    let b = p.read(h, 0, size).ok();
    let _ = p.close(h);
    b
}

/// A database's transaction: a page appended to an open file, then (or not) fsync.
fn transaction(fsync: bool) -> Option<Vec<u8>> {
    let (m, d) = (MemDev::new(16384), MemDev::new(32768));
    let mut p = pool(&m, &d);
    let id = p.create(0, &["t"], Some("/db")).unwrap();
    // The file exists durably first (its creation is not what is tested).
    p.commit(prism_casfs::Trigger::Explicit).unwrap();
    let h = p.open(id, OpenFlags { write: true, ..OpenFlags::default() }).unwrap();
    p.write(h, 0, &[7u8; 4096]).unwrap();
    if fsync {
        p.durable(prism_casfs::Trigger::Explicit).unwrap();
    }
    // The crash: casd gone with the handle still open and no commit.
    drop(p);
    let mut q = Pool::mount_with(Box::new(m), Box::new(d), 5000, Some(SECRET)).unwrap();
    read(&mut q, "/db")
}

#[test]
fn data_made_durable_survives_a_crash() {
    assert_eq!(transaction(true).as_deref(), Some(&[7u8; 4096][..]), "fsync'ed data lost in a crash");
}

#[test]
fn data_not_made_durable_is_lost_in_a_crash() {
    let got = transaction(false);
    assert!(got.as_deref() != Some(&[7u8; 4096][..]), "unsynced data survived: the control does not test anything");
}
