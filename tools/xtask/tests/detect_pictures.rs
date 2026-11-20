//! detectd's picture store (user/detectd/src/pictures.rs): owners kept apart, limits per
//! owner and in all, pictures going when they are not put again.
extern crate alloc;

#[path = "../../../user/detectd/src/pictures.rs"]
mod pictures;

use pictures::Pictures;
use prism_abi::detect::{PICTURE_BYTES_PER_OWNER, PICTURE_BYTES_TOTAL, PICTURE_MAX_AGE_MS, PICTURES_PER_OWNER, PICTURES_TOTAL};

const A: u32 = 100;
const B: u32 = 101;

#[test]
fn an_owner_sees_only_its_own_pictures() {
    let mut p = Pictures::default();
    let pic = vec![7u8; 64 * 48 * 3 / 2];
    assert_eq!(p.put(A, "test", 64, 48, &pic, 0), Ok(1));
    // B asks for A's name: nothing there for B.
    let got = p.get(B, "test", 0, 1 << 20, 1);
    assert_eq!(got.sequence, 0);
    assert!(got.bytes.is_none());
    // B's put under the same name is B's own: A's stays as it was.
    assert_eq!(p.put(B, "test", 64, 48, &vec![9u8; 64 * 48 * 3 / 2], 2), Ok(1));
    let got = p.get(A, "test", 0, 1 << 20, 3);
    assert_eq!(got.sequence, 1);
    assert_eq!(got.bytes.unwrap()[0], 7);
    // Unchanged since the caller's sequence: not written again.
    assert!(p.get(A, "test", 1, 1 << 20, 4).bytes.is_none());
    // Too small a buffer: not written.
    assert!(p.get(A, "test", 0, 10, 4).bytes.is_none());
}

#[test]
fn pictures_per_owner_are_bounded() {
    let mut p = Pictures::default();
    for i in 0..PICTURES_PER_OWNER {
        assert!(p.put(A, &format!("n{i}"), 2, 2, &[0; 6], 0).is_ok());
    }
    assert!(p.put(A, "one-more", 2, 2, &[0; 6], 0).is_err());
    // Replacing one of them is fine; another owner is not affected.
    assert_eq!(p.put(A, "n0", 2, 2, &[1; 6], 0), Ok(2));
    assert!(p.put(B, "n0", 2, 2, &[0; 6], 0).is_ok());
}

#[test]
fn bytes_per_owner_are_bounded() {
    let mut p = Pictures::default();
    let big = vec![0u8; 8 << 20];
    let fit = PICTURE_BYTES_PER_OWNER / big.len();
    for i in 0..fit {
        assert!(p.put(A, &format!("big{i}"), 4096, 1366, &big, 0).is_ok(), "picture {i}");
    }
    assert_eq!(p.put(A, "big-more", 4096, 1366, &big, 0), Err("too many picture bytes for this owner"));
    // Replacing one counts its new size only.
    assert!(p.put(A, "big0", 4096, 1366, &big, 0).is_ok());
}

#[test]
fn totals_across_owners_are_bounded() {
    let mut p = Pictures::default();
    // Pictures in all: many owners with a few each.
    let mut owner = 1000;
    let mut kept = 0;
    while kept < PICTURES_TOTAL {
        for i in 0..4 {
            if kept < PICTURES_TOTAL {
                assert!(p.put(owner, &format!("n{i}"), 2, 2, &[0; 6], 0).is_ok());
                kept += 1;
            }
        }
        owner += 1;
    }
    assert_eq!(p.put(owner + 1, "x", 2, 2, &[0; 6], 0), Err("too many pictures kept"));
    // Bytes in all: owners each under their own limit, together over the total.
    let mut p = Pictures::default();
    let big = vec![0u8; 8 << 20];
    let mut put = 0;
    let mut owner = 2000;
    let refused = loop {
        let r = p.put(owner, "big", 4096, 1366, &big, 0);
        if r.is_err() {
            break r;
        }
        put += big.len();
        owner += 1;
    };
    assert_eq!(refused, Err("too many picture bytes kept"));
    assert!(put <= PICTURE_BYTES_TOTAL && put + big.len() > PICTURE_BYTES_TOTAL);
}

#[test]
fn pictures_not_put_again_go() {
    let mut p = Pictures::default();
    p.put(A, "test", 2, 2, &[0; 6], 0).unwrap();
    assert_eq!(p.get(A, "test", 0, 64, PICTURE_MAX_AGE_MS).sequence, 1);
    assert_eq!(p.get(A, "test", 0, 64, PICTURE_MAX_AGE_MS + 1).sequence, 0);
    assert_eq!(p.len(), 0);
}
